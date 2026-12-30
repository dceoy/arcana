//! One leased message from admission to its single terminal event.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use arcana_core::dlq;
use arcana_core::envelope::{Envelope, Refusal};
use arcana_core::json::Value;
use arcana_core::reason::Reason;
use arcana_core::retry::backoff_bounds;
use arcana_core::time::rfc3339;
use bytes::Bytes;
use http::Request;
use http_body_util::Full;
use tokio::time::Instant;

use crate::config::{Config, Route};
use crate::control::Control;
use crate::http_client::HttpClient;
use crate::limiter::{Limiter, Priority};
use crate::observe::{now_ms, nullable, Fault, Health, Log};
use crate::queue::{Class, Disposition, Failure, Message, Payload, QueueApi};

pub struct Agent {
    pub config: Config,
    pub http: Arc<HttpClient>,
    pub queue: QueueApi,
    pub limiter: Limiter,
    pub control: Control,
    pub health: Health,
    pub log: Log,
}

/// A leased message plus what validation learned about it.
struct Job {
    message: Message,
    lease_deadline: Instant,
    /// Known once the envelope passed the A4 grammar.
    envelope: Option<Box<Envelope>>,
    authenticated: bool,
    backoff_secs: u64,
}

/// Everything the terminal event reports beyond the job's identity.
struct Outcome {
    failure: Option<Reason>,
    target_status: Option<u16>,
    downstream_succeeded: Option<bool>,
    dlq_push: Option<&'static str>,
    lease_action: &'static str,
    lease: &'static str,
}

impl Outcome {
    fn new(failure: Option<Reason>) -> Self {
        Self {
            failure,
            target_status: None,
            downstream_succeeded: None,
            dlq_push: None,
            lease_action: "none",
            lease: "skipped",
        }
    }
}

/// The calls made for one disposition.
#[derive(Default)]
struct Calls {
    results: Vec<Result<(), Failure>>,
    /// The earliest possible next handoff when a budget guard refused it.
    refused_at: Option<Instant>,
}

impl Calls {
    fn confirmed(&self) -> bool {
        matches!(self.results.last(), Some(Ok(())))
    }
}

impl Agent {
    /// Processes one message. `pulled_at` is when its pull was handed to the transport.
    pub async fn deliver(&self, message: Message, pulled_at: Instant) {
        let admitted_at = Instant::now();
        let queue = &self.config.queue;
        let (low, cap) = backoff_bounds(
            message.attempt,
            queue.retry_base_delay_secs,
            queue.retry_min_delay_secs,
            queue.retry_max_delay_secs,
        );
        let (refusal, envelope, authenticated) = self.validate(&message.payload);
        let job = Job {
            message,
            lease_deadline: pulled_at + queue.visibility_timeout,
            envelope,
            authenticated,
            backoff_secs: fastrand::u64(low..=cap),
        };
        let outcome = self.process(&job, refusal).await;
        self.report(&job, &outcome, admitted_at.elapsed());
    }

    /// Steps A1-A7: the refusal reason, the parsed envelope and whether its MAC is valid.
    fn validate(&self, payload: &Payload) -> (Option<Reason>, Option<Box<Envelope>>, bool) {
        let Payload::Text(text) = payload else {
            return (Some(Reason::MalformedEnvelope), None, false);
        };
        match Envelope::open(text.as_bytes(), &self.config.mac_keys) {
            Ok(envelope) => {
                let known = self.config.routes.contains_key(&envelope.route_id);
                let refusal = (!known).then_some(Reason::UnknownRoute);
                (refusal, Some(Box::new(envelope)), true)
            }
            Err(Refusal {
                reason,
                envelope,
                mac_valid,
            }) => (Some(reason), envelope, mac_valid),
        }
    }

    async fn process(&self, job: &Job, refusal: Option<Reason>) -> Outcome {
        // Everything up to the first await below runs without yielding, so these observations
        // linearize with the transport handoff or the first limiter enqueue.
        let prepared = match refusal {
            Some(reason) => Err(reason),
            None => self.prepare(job).ok_or(Reason::DownstreamRequestBuildError),
        };
        if self.control.is_auth_stopped() {
            return Outcome::new(Some(Reason::AuthStopAbandoned));
        }
        if self.control.shutdown_deadline().is_some() {
            return self
                .retry(job, Outcome::new(Some(Reason::ShutdownDrain)), 0)
                .await;
        }
        let (request, route) = match prepared {
            Ok(prepared) => prepared,
            Err(reason) => {
                let mut outcome = Outcome::new(Some(reason));
                if !reason.is_poison() {
                    outcome.downstream_succeeded = Some(false);
                }
                return self.dead_letter(job, outcome).await;
            }
        };
        let remaining = job.lease_deadline.saturating_duration_since(Instant::now());
        if remaining < route.timeout + self.config.ack_margin {
            let outcome = Outcome::new(Some(Reason::LeaseBudgetInsufficient));
            return self.retry(job, outcome, 0).await;
        }

        let (failure, target_status, retry_after) = tokio::select! {
            biased;
            () = self.control.expired() => {
                return Outcome::new(Some(Reason::ShutdownDrain));
            }
            result = self.dispatch(request, route) => result,
        };
        let mut outcome = Outcome {
            target_status,
            downstream_succeeded: Some(failure.is_none()),
            ..Outcome::new(failure)
        };
        let expired = self.control.is_expired();
        match failure {
            None if expired => {
                outcome.failure = Some(Reason::ShutdownDrain);
                outcome
            }
            None => self.settle_lease(job, outcome, Disposition::Ack).await,
            Some(reason) if is_transient(reason) => {
                self.retry(job, outcome, self.downstream_delay(retry_after))
                    .await
            }
            Some(_) => self.dead_letter(job, outcome).await,
        }
    }

    /// Builds the downstream request, or `None` if the HTTP types reject it.
    fn prepare(&self, job: &Job) -> Option<(Request<Full<Bytes>>, &Route)> {
        let envelope = job.envelope.as_ref()?;
        let route = self.config.routes.get(&envelope.route_id)?;
        let is_injected = |name: &str| route.inject_headers.iter().any(|(n, _)| n == name);
        let mut request = Request::post(&route.target.path)
            .header("host", &route.target.authority)
            .header("connection", "close")
            .header("content-length", envelope.body.len())
            .header("x-arcana-delivery-id", &envelope.delivery_id);
        for (name, value) in &envelope.headers {
            if route.forward_headers.contains(name) && !is_injected(name) {
                request = request.header(name, value);
            }
        }
        if let Some(name) = &route.idempotency_header {
            request = request.header(name, &envelope.idempotency_key);
        }
        if let Some(value) = &envelope.content_type {
            request = request.header("content-type", value);
        }
        for (name, value) in &route.inject_headers {
            request = request.header(name, value);
        }
        let body = Full::new(Bytes::from(envelope.body.clone()));
        Some((request.body(body).ok()?, route))
    }

    /// Returns the failure reason, the final status and the requested retry delay.
    async fn dispatch(
        &self,
        request: Request<Full<Bytes>>,
        route: &Route,
    ) -> (Option<Reason>, Option<u16>, Option<u64>) {
        // Unused here: any failure after the handoff is transient, transmitted or not.
        let sent = AtomicBool::new(false);
        let exchange = self.http.send(&route.target, request, &sent);
        match tokio::time::timeout(route.timeout, exchange).await {
            Err(_) => (Some(Reason::DownstreamTimeout), None, None),
            Ok(Err(_)) => (Some(Reason::DownstreamNetworkError), None, None),
            Ok(Ok(response)) => match classify(response.status, route.treat_409_as_success) {
                Some(Reason::DownstreamNetworkError) => {
                    (Some(Reason::DownstreamNetworkError), None, None)
                }
                failure => (failure, Some(response.status), response.retry_after()),
            },
        }
    }

    fn downstream_delay(&self, retry_after: Option<u64>) -> u64 {
        let queue = &self.config.queue;
        retry_after.map_or(0, |secs| {
            secs.clamp(queue.retry_min_delay_secs, queue.retry_after_max_delay_secs)
        })
    }

    async fn retry(&self, job: &Job, outcome: Outcome, min_delay_secs: u64) -> Outcome {
        let delay_secs = job.backoff_secs.max(min_delay_secs);
        self.settle_lease(job, outcome, Disposition::Retry { delay_secs })
            .await
    }

    /// Publishes to the DLQ and acknowledges only after a confirmed push.
    async fn dead_letter(&self, job: &Job, mut outcome: Outcome) -> Outcome {
        let Some(reason) = outcome.failure else {
            return outcome;
        };
        let record = dlq::record(
            &dlq::Failure {
                reason,
                failed_at: rfc3339(now_ms()),
                attempts: job.message.attempt,
                target_status: outcome.target_status,
                queue_message_id: &job.message.id,
            },
            job.envelope.as_deref().filter(|_| job.authenticated),
            job.message.payload.as_bytes(),
        );
        let push = Disposition::DlqPush { record: &record };
        let calls = self.settle(job, push).await;
        outcome.dlq_push = Some(push_outcome(&calls));
        if outcome.dlq_push == Some("ambiguous") {
            self.anomaly(job, push, "push_ambiguous");
        }
        if calls.confirmed() {
            self.health.dlq_push_confirmed(&self.log);
            self.settle_lease(job, outcome, Disposition::Ack).await
        } else {
            self.retry(job, outcome, 0).await
        }
    }

    /// Performs the primary `ack` or `retry` and completes the outcome.
    async fn settle_lease(
        &self,
        job: &Job,
        mut outcome: Outcome,
        disposition: Disposition<'_>,
    ) -> Outcome {
        let calls = self.settle(job, disposition).await;
        let anomaly = match calls.results.last() {
            Some(result) => {
                outcome.lease_action = disposition.name();
                let (lease, anomaly) = match result {
                    Ok(()) => ("confirmed", None),
                    Err(failure) => match failure.class {
                        Class::Indeterminate => ("ambiguous", Some("ack_ambiguous")),
                        Class::Partial => ("ambiguous", Some("ack_partial_or_warning")),
                        _ => ("unresolved", Some("lease_unresolved")),
                    },
                };
                outcome.lease = lease;
                anomaly
            }
            None => {
                let delivered = outcome.downstream_succeeded == Some(true);
                if let Some(at) = calls.refused_at.filter(|_| delivered) {
                    // The lease would still have allowed the call, so only shutdown forbade it.
                    let lease_left = job.lease_deadline.saturating_duration_since(at);
                    if lease_left >= self.config.queue.api_timeout {
                        outcome.failure = Some(Reason::ShutdownDrain);
                    }
                }
                (calls.refused_at.is_some() || delivered).then_some("lease_budget_exhausted")
            }
        };
        if let Some(reason) = anomaly {
            self.anomaly(job, disposition, reason);
        }
        outcome
    }

    /// Makes at most two paced calls within the lease and shutdown budgets.
    async fn settle(&self, job: &Job, disposition: Disposition<'_>) -> Calls {
        let api_timeout = self.config.queue.api_timeout;
        let budget = match disposition {
            // Leaves room for the lease operation that follows.
            Disposition::DlqPush { .. } => 2 * api_timeout,
            _ => api_timeout,
        };
        let deadline = || {
            let shutdown = self.control.shutdown_deadline();
            Some(shutdown.map_or(job.lease_deadline, |d| d.min(job.lease_deadline)))
        };
        let mut calls = Calls::default();
        let mut not_before = Instant::now();
        for priority in [Priority::FirstDisposition, Priority::RetriedDisposition] {
            let permit = tokio::select! {
                biased;
                () = self.control.expired() => break,
                permit = self.limiter.permit(priority, not_before, budget, deadline) => permit,
            };
            if let Err(at) = permit {
                calls.refused_at = Some(at);
                break;
            }
            let sent = AtomicBool::new(false);
            let result = tokio::select! {
                biased;
                () = self.control.expired() => Err(Failure::transport(&sent)),
                result = self.queue.settle(disposition, &job.message.lease_id, &sent) => result,
            };
            let wait = result.as_ref().err().and_then(retry_wait);
            if let Err(failure) = &result {
                self.audit_disposition(job, disposition, calls.results.len() + 1, failure, wait);
            }
            calls.results.push(result);
            let next = wait.map(|wait| Instant::now().checked_add(wait));
            match next {
                Some(Some(at)) => not_before = at,
                _ => break,
            }
        }
        calls
    }

    fn audit_disposition(
        &self,
        job: &Job,
        disposition: Disposition<'_>,
        call_attempt: usize,
        failure: &Failure,
        wait: Option<Duration>,
    ) {
        if failure.class == Class::Auth {
            if matches!(disposition, Disposition::DlqPush { .. }) {
                self.health.fail(&self.log, Fault::DlqAuth);
            } else {
                self.control.stop_for_auth();
                self.health.fail(&self.log, Fault::PrimaryAckAuth);
            }
        }
        self.observe_rate_limit(failure);
        self.log.emit(
            "queue_api_error",
            [
                ("operation", Value::str(disposition.name())),
                ("scope", Value::str("operation")),
                ("call_attempt", Value::Int(call_attempt as i128)),
                ("queue_message_id", Value::str(&job.message.id)),
                ("delivery_id", job.delivery_id()),
                (
                    "http_status",
                    nullable(failure.http_status, |s| Value::Int(s.into())),
                ),
                ("failure_reason", Value::str(failure.reason.as_str())),
                (
                    "backoff_secs",
                    nullable(wait.filter(|_| call_attempt == 1), |w| {
                        Value::Int(w.as_secs().into())
                    }),
                ),
            ],
        );
    }

    /// A `429` pauses every Queue API operation.
    pub fn observe_rate_limit(&self, failure: &Failure) {
        if failure.class == Class::RateLimited {
            let secs = self.clamped_api_retry_after(failure);
            self.limiter
                .pause_until(Instant::now() + Duration::from_secs(secs));
        }
    }

    pub fn clamped_api_retry_after(&self, failure: &Failure) -> u64 {
        let max = self.config.verified.api_block_max_secs;
        failure.retry_after.unwrap_or(1).clamp(1, max)
    }

    fn anomaly(&self, job: &Job, disposition: Disposition<'_>, reason: &str) {
        let details = match reason {
            "push_ambiguous" => "the DLQ may already hold this record",
            "lease_budget_exhausted" => "no lease operation was initiated",
            _ => "the primary disposition is uncertain",
        };
        self.log.emit(
            "ack_outcome_anomaly",
            [
                ("operation", Value::str(disposition.name())),
                ("reason", Value::str(reason)),
                ("delivery_id", job.delivery_id()),
                ("queue_message_id", Value::str(&job.message.id)),
                ("details", Value::str(details)),
            ],
        );
    }

    fn report(&self, job: &Job, outcome: &Outcome, elapsed: Duration) {
        let final_attempt = self
            .config
            .baseline
            .is_final_attempt(job.message.attempt, self.config.queue.max_retries);
        let route_id = job.envelope.as_ref().map(|e| e.route_id.as_str());
        let common = [
            ("delivery_id", job.delivery_id()),
            ("queue_message_id", Value::str(&job.message.id)),
            ("route_id", nullable(route_id, Value::str)),
            ("attempt", Value::Int(job.message.attempt.into())),
            ("dlq_push_outcome", nullable(outcome.dlq_push, Value::str)),
            ("lease_action", Value::str(outcome.lease_action)),
            ("lease_outcome", Value::str(outcome.lease)),
            ("final_attempt", nullable(final_attempt, Value::Bool)),
            ("duration_ms", Value::Int(elapsed.as_millis() as i128)),
            (
                "failure_reason",
                nullable(outcome.failure, |r| Value::str(r.as_str())),
            ),
        ];
        if outcome.failure.is_some_and(Reason::is_poison) {
            self.log.emit("poison_pill_dlq", common);
            return;
        }
        let [a, b, c, d, e, f, g, h, i, j] = common;
        let status = (
            "target_status",
            nullable(outcome.target_status, |s| Value::Int(s.into())),
        );
        let succeeded = (
            "downstream_succeeded",
            nullable(outcome.downstream_succeeded, Value::Bool),
        );
        self.log.emit(
            "delivery_completed",
            [a, b, c, d, e, f, g, h, i, j, status, succeeded],
        );
    }
}

impl Job {
    fn delivery_id(&self) -> Value {
        nullable(self.envelope.as_ref(), |e| Value::str(&e.delivery_id))
    }
}

/// The failure reason for a final downstream status; `None` is success.
fn classify(status: u16, treat_409_as_success: bool) -> Option<Reason> {
    match status {
        200..=299 => None,
        300..=399 => Some(Reason::DownstreamRedirect3xx),
        409 if treat_409_as_success => None,
        409 => Some(Reason::Downstream409),
        408 | 425 | 429 => Some(Reason::DownstreamTransient4xx),
        400..=499 => Some(Reason::DownstreamPermanent4xx),
        500..=599 => Some(Reason::Downstream5xx),
        _ => Some(Reason::DownstreamNetworkError),
    }
}

fn is_transient(reason: Reason) -> bool {
    matches!(
        reason,
        Reason::DownstreamTransient4xx
            | Reason::Downstream5xx
            | Reason::DownstreamNetworkError
            | Reason::DownstreamTimeout
    )
}

/// How long to wait before the single retry; `None` when the failure must not be retried.
fn retry_wait(failure: &Failure) -> Option<Duration> {
    let secs = match failure.class {
        Class::Unsent => 1,
        Class::RateLimited | Class::Server => failure.retry_after.unwrap_or(1).max(1),
        _ => return None,
    };
    Some(Duration::from_secs(secs))
}

fn push_outcome(calls: &Calls) -> &'static str {
    let is_ambiguous = |result: &Result<(), Failure>| {
        result.as_ref().is_err_and(|f| {
            matches!(f.class, Class::Server | Class::Indeterminate)
                || f.reason == Reason::QueueInvalidResponse
        })
    };
    if calls.results.is_empty() {
        "skipped"
    } else if calls.confirmed() {
        "confirmed"
    } else if calls.results.iter().any(is_ambiguous) {
        "ambiguous"
    } else {
        "failed"
    }
}
