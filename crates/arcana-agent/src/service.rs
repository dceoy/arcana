//! The pull loop, health clock and graceful shutdown.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use arcana_core::json::Value;
use rustls::RootCertStore;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::config::Config;
use crate::control::Control;
use crate::delivery::Agent;
use crate::http_client::HttpClient;
use crate::limiter::{Limiter, Priority};
use crate::observe::{nullable, Fault, Health, Log};
use crate::queue::{Class, Failure, QueueApi};

const HEALTH_TICK: Duration = Duration::from_secs(1);

impl Agent {
    /// `api_base` is [`crate::queue::API_BASE`] everywhere except in tests.
    pub fn new(
        config: Config,
        api_base: &str,
        roots: RootCertStore,
        log: Log,
    ) -> Result<Self, String> {
        let http = Arc::new(HttpClient::new(roots)?);
        Ok(Self {
            queue: QueueApi::new(http.clone(), api_base, &config.queue, config.verified)?,
            http,
            limiter: Limiter::new(config.queue.call_interval),
            control: Control::default(),
            health: Health::new(stale_after(&config)),
            log,
            config,
        })
    }

    /// Starts draining. Work still unfinished after the drain timeout is abandoned.
    pub fn shut_down(&self) {
        self.control
            .shut_down(Instant::now() + self.config.drain_timeout);
        self.limiter.wake();
    }

    /// Runs until a shutdown has drained every admitted delivery.
    pub async fn run(self: Arc<Self>) {
        self.log.emit("process_started", []);
        let slots = Arc::new(Semaphore::new(self.config.max_concurrency));
        let mut deliveries = JoinSet::new();
        tokio::select! {
            () = self.pull_until_stopped(&slots, &mut deliveries) => {}
            () = self.watch_staleness(&slots) => {}
        }
        // After an auth-stop the process stays idle until it is restarted.
        self.control.shutdown_started().await;
        while deliveries.join_next().await.is_some() {}
    }

    async fn watch_staleness(&self, slots: &Semaphore) {
        loop {
            tokio::time::sleep(HEALTH_TICK).await;
            if slots.available_permits() > 0 {
                self.health.idled(&self.log, HEALTH_TICK);
            }
        }
    }

    async fn pull_until_stopped(self: &Arc<Self>, slots: &Arc<Semaphore>, tasks: &mut JoinSet<()>) {
        let mut not_before = Instant::now();
        let mut failure_streak = 0;
        loop {
            while tasks.try_join_next().is_some() {}
            let ready = async {
                // Only this loop takes slots, so a free one cannot disappear before the pull.
                drop(slots.acquire().await);
                self.limiter
                    .permit(Priority::Pull, not_before, Duration::ZERO, || None)
                    .await
            };
            tokio::select! {
                biased;
                () = self.control.stopped() => return,
                _ = ready => {}
            }
            let batch_size = self.config.queue.batch_size.min(slots.available_permits());
            let pulled_at = Instant::now();
            let sent = AtomicBool::new(false);
            let result = tokio::select! {
                biased;
                () = self.control.stopped() => return,
                result = self.queue.pull(batch_size, &sent) => result,
            };
            // Cancellation wins a tie: the result has no effect at all.
            if self.control.is_stopped() {
                return;
            }

            let failure = match result {
                Ok(batch) => {
                    for id in &batch.invalid {
                        self.audit_pull("entry", id.as_deref(), &invalid_response(), None);
                    }
                    if batch.messages.is_empty() && !batch.invalid.is_empty() {
                        invalid_response()
                    } else {
                        failure_streak = 0;
                        self.health.pull_succeeded(&self.log);
                        not_before = Instant::now();
                        if batch.messages.is_empty() {
                            not_before += self.config.queue.poll_interval;
                        }
                        for message in batch.messages {
                            let Ok(slot) = slots.clone().try_acquire_owned() else {
                                break;
                            };
                            let agent = self.clone();
                            tasks.spawn(async move {
                                agent.deliver(message, pulled_at).await;
                                drop(slot);
                            });
                        }
                        continue;
                    }
                }
                Err(failure) => failure,
            };
            failure_streak += 1;
            let backoff = self.pull_backoff_secs(failure_streak, &failure);
            not_before = Instant::now() + Duration::from_secs(backoff);
            self.observe_rate_limit(&failure);
            if failure.class == Class::Auth {
                self.health.fail(&self.log, Fault::PullAuth);
            }
            self.audit_pull("operation", None, &failure, Some(backoff));
        }
    }

    /// Equal jitter from one second up to the API block ceiling.
    fn pull_backoff_secs(&self, streak: u32, failure: &Failure) -> u64 {
        let max = self.config.verified.api_block_max_secs;
        let (low, cap) = arcana_core::retry::backoff_bounds(streak.into(), 1, 1, max);
        let requested = match failure.class {
            Class::RateLimited | Class::Server => self.clamped_api_retry_after(failure),
            _ => 0,
        };
        fastrand::u64(low..=cap).max(requested)
    }

    fn audit_pull(&self, scope: &str, id: Option<&str>, failure: &Failure, backoff: Option<u64>) {
        self.log.emit(
            "queue_api_error",
            [
                ("operation", Value::str("pull")),
                ("scope", Value::str(scope)),
                ("call_attempt", Value::Int(1)),
                ("queue_message_id", nullable(id, Value::str)),
                ("delivery_id", Value::Null),
                (
                    "http_status",
                    nullable(failure.http_status, |s| Value::Int(s.into())),
                ),
                ("failure_reason", Value::str(failure.reason.as_str())),
                ("backoff_secs", nullable(backoff, |s| Value::Int(s.into()))),
            ],
        );
    }
}

fn invalid_response() -> Failure {
    Failure {
        class: Class::NonRetryable,
        reason: arcana_core::reason::Reason::QueueInvalidResponse,
        http_status: Some(200),
        retry_after: None,
    }
}

/// How long pulls may fail to succeed while capacity is free.
fn stale_after(config: &Config) -> Duration {
    let queue = &config.queue;
    let block = Duration::from_secs(config.verified.api_block_max_secs);
    let pacing = queue.call_interval * (2 * config.max_concurrency as u32 + 1);
    (queue.poll_interval * 6).max(queue.poll_interval + block + 2 * queue.api_timeout)
        + Duration::from_secs(pacing.as_millis().div_ceil(1_000) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::baseline::{AttemptsBase, Baseline, EffectiveDelay, PushResult};

    #[test]
    fn staleness_threshold_at_defaults() {
        let baseline = Baseline {
            attempts_base: Some(AttemptsBase::One),
            push_result: Some(PushResult::Absent),
            max_supported_batch_size: Some(100),
            api_block_max_secs: Some(60),
            initial_delay_max_secs: Some(0),
            effective_delay: Some(EffectiveDelay::PerMessageOverrides),
            ..Baseline::default()
        };
        let source = include_str!("../../../fixtures/agent.ci.toml");
        let env = |_: &str| Some("synthetic".to_string());
        let config = crate::config::load(source, &env, baseline).unwrap().config;
        assert_eq!(stale_after(&config), Duration::from_secs(101));
    }
}
