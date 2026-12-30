//! The Cloudflare Queues HTTP API. Every wire assumption about it lives in this module and is
//! provisional until Gate A freezes the contract.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arcana_core::auth::is_visible;
use arcana_core::json::{get, parse, to_canonical, unique_keys, Object, Value};
use arcana_core::reason::Reason;
use base64::prelude::{Engine, BASE64_STANDARD};
use bytes::Bytes;
use http::Request;
use http_body_util::Full;

use crate::baseline::{PushResult, Verified};
use crate::config::QueueConfig;
use crate::http_client::{Exchange, HttpClient};
use crate::target::Target;

pub const API_BASE: &str = "https://api.cloudflare.com/client/v4";

/// Containers nested deeper than this make a whole response invalid.
const MAX_RESPONSE_DEPTH: usize = 127;
const SMALL_RESPONSE_BYTES: usize = 65_536;
const MAX_MESSAGE_BYTES: usize = 128_000;
/// JSON escaping expands one byte to at most six; the rest covers the entry's other fields.
const MAX_ENTRY_RESPONSE_BYTES: usize = MAX_MESSAGE_BYTES * 6 + 8_192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Category 1: demonstrably not transmitted.
    Unsent,
    /// Category 2: `429`.
    RateLimited,
    /// Category 2: `5xx`.
    Server,
    /// Category 3: `401`/`403`.
    Auth,
    /// Category 4.
    NonRetryable,
    /// Category 5: possibly transmitted, outcome unknown.
    Indeterminate,
    /// Category 6: accepted, but not for exactly this lease or with warnings.
    Partial,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Failure {
    pub class: Class,
    pub reason: Reason,
    pub http_status: Option<u16>,
    pub retry_after: Option<u64>,
}

impl Failure {
    pub fn transport(sent: &AtomicBool) -> Self {
        Self {
            class: if sent.load(Ordering::Relaxed) {
                Class::Indeterminate
            } else {
                Class::Unsent
            },
            reason: Reason::QueueTransportError,
            http_status: None,
            retry_after: None,
        }
    }

    fn status(class: Class, reason: Reason, status: u16) -> Self {
        Self {
            class,
            reason,
            http_status: Some(status),
            retry_after: None,
        }
    }

    fn invalid(status: u16) -> Self {
        Self::status(Class::NonRetryable, Reason::QueueInvalidResponse, status)
    }
}

/// A call that settles one leased message.
#[derive(Clone, Copy)]
pub enum Disposition<'a> {
    Ack,
    Retry { delay_secs: u64 },
    DlqPush { record: &'a str },
}

impl Disposition<'_> {
    pub fn name(&self) -> &'static str {
        match self {
            Disposition::Ack => "ack",
            Disposition::Retry { .. } => "retry",
            Disposition::DlqPush { .. } => "dlq_push",
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Payload {
    Text(String),
    /// Any other content type, decoded to its raw bytes. Never dispatched.
    Other(Vec<u8>),
}

impl Payload {
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Payload::Text(text) => text.as_bytes(),
            Payload::Other(bytes) => bytes,
        }
    }
}

/// `Debug` is limited to tests because lease IDs must never be logged.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct Message {
    pub id: String,
    pub lease_id: String,
    /// 1-based.
    pub attempt: u64,
    pub payload: Payload,
}

#[derive(Default)]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct Batch {
    pub messages: Vec<Message>,
    /// One element per rejected entry, holding its message ID when that is safe to log.
    pub invalid: Vec<Option<String>>,
}

pub struct QueueApi {
    http: Arc<HttpClient>,
    base: Target,
    primary: String,
    dlq: String,
    token: http::HeaderValue,
    timeout: Duration,
    visibility_timeout: Duration,
    verified: Verified,
}

impl QueueApi {
    /// `base` is [`API_BASE`] everywhere except in tests.
    pub fn new(
        http: Arc<HttpClient>,
        base: &str,
        config: &QueueConfig,
        verified: Verified,
    ) -> Result<Self, String> {
        let base = Target::parse(base).ok_or("the Queue API base URL is invalid")?;
        let mut token = http::HeaderValue::from_str(&format!("Bearer {}", config.api_token))
            .map_err(|_| "queue.api_token_env: must resolve to a valid token")?;
        token.set_sensitive(true);
        let messages = |queue: &str| {
            format!(
                "{}/accounts/{}/queues/{queue}/messages",
                base.path, config.account_id
            )
        };
        Ok(Self {
            primary: messages(&config.queue_id),
            dlq: messages(&config.dlq_queue_id),
            http,
            base,
            token,
            timeout: config.api_timeout,
            visibility_timeout: config.visibility_timeout,
            verified,
        })
    }

    pub async fn pull(&self, batch_size: usize, sent: &AtomicBool) -> Result<Batch, Failure> {
        let request = object([
            ("batch_size", Value::Int(batch_size as i128)),
            (
                "visibility_timeout_ms",
                Value::Int(self.visibility_timeout.as_millis() as i128),
            ),
        ]);
        let cap = batch_size * MAX_ENTRY_RESPONSE_BYTES + SMALL_RESPONSE_BYTES;
        let response = self
            .call(&format!("{}/pull", self.primary), request, cap, sent)
            .await?;
        self.parse_batch(&response, batch_size)
            .ok_or(Failure::invalid(200))
    }

    pub async fn settle(
        &self,
        disposition: Disposition<'_>,
        lease_id: &str,
        sent: &AtomicBool,
    ) -> Result<(), Failure> {
        let lease = ("lease_id", Value::str(lease_id));
        let (path, request) = match disposition {
            Disposition::DlqPush { record } => (
                self.dlq.clone(),
                object([
                    ("body", Value::str(record)),
                    ("content_type", Value::str("text")),
                ]),
            ),
            Disposition::Ack => (
                format!("{}/ack", self.primary),
                object([
                    ("acks", Value::Array(vec![object([lease])])),
                    ("retries", Value::Array(vec![])),
                ]),
            ),
            Disposition::Retry { delay_secs } => {
                let delay = ("delay_seconds", Value::Int(delay_secs.into()));
                (
                    format!("{}/ack", self.primary),
                    object([
                        ("acks", Value::Array(vec![])),
                        ("retries", Value::Array(vec![object([lease, delay])])),
                    ]),
                )
            }
        };
        let response = self
            .call(&path, request, SMALL_RESPONSE_BYTES, sent)
            .await?;
        match disposition {
            Disposition::DlqPush { .. } => self.check_push(&response),
            Disposition::Ack => check_count(&response, "ackCount"),
            Disposition::Retry { .. } => check_count(&response, "retryCount"),
        }
    }

    /// Performs one call and returns the root object of a structurally valid success response.
    async fn call(
        &self,
        path: &str,
        body: Value,
        cap: usize,
        sent: &AtomicBool,
    ) -> Result<Object, Failure> {
        let body = to_canonical(&body);
        let request = Request::post(path)
            .header("host", &self.base.authority)
            .header("authorization", &self.token)
            .header("content-type", "application/json")
            .header("content-length", body.len())
            .header("connection", "close")
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| Failure::transport(sent))?;
        let exchange = async {
            let transport = |_| Failure::transport(sent);
            let response = self
                .http
                .send(&self.base, request, sent)
                .await
                .map_err(transport)?;
            check_status(&response)?;
            response.read_body(cap).await.map_err(transport)
        };
        let body = tokio::time::timeout(self.timeout, exchange)
            .await
            .unwrap_or_else(|_| Err(Failure::transport(sent)))?;
        body.ok_or(Failure::invalid(200))
            .and_then(|body| check_envelope(&body))
    }

    fn check_push(&self, response: &Object) -> Result<(), Failure> {
        let valid = match (self.verified.push_result, get(response, "result")) {
            (PushResult::Absent, None | Some(Value::Null)) => true,
            (PushResult::Object, Some(Value::Object(result))) => unique_keys(result),
            _ => false,
        };
        valid.then_some(()).ok_or(Failure::invalid(200))
    }

    fn parse_batch(&self, response: &Object, batch_size: usize) -> Option<Batch> {
        let Value::Array(entries) = get(result(response)?, "messages")? else {
            return None;
        };
        if entries.len() > batch_size {
            return None;
        }
        // A lease named by several entries, even by an otherwise invalid one, is unusable.
        let mut holders = BTreeMap::<&str, usize>::new();
        for entry in entries {
            let leases: std::collections::BTreeSet<&str> = entry
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(key, _)| key == "lease_id")
                .filter_map(|(_, value)| value.as_str().filter(|s| is_lease_id(s)))
                .collect();
            for lease in leases {
                *holders.entry(lease).or_default() += 1;
            }
        }
        let mut batch = Batch::default();
        for entry in entries {
            let message = self
                .parse_entry(entry)
                .filter(|m| holders.get(m.lease_id.as_str()) == Some(&1));
            match message {
                Some(message) => batch.messages.push(message),
                None => batch.invalid.push(
                    entry
                        .as_object()
                        .and_then(|o| get(o, "id"))
                        .and_then(Value::as_str)
                        .filter(|id| is_visible(id, 1, 128))
                        .map(String::from),
                ),
            }
        }
        Some(batch)
    }

    fn parse_entry(&self, entry: &Value) -> Option<Message> {
        let object = entry.as_object().filter(|_| entry.is_strict())?;
        let text = |key| get(object, key).and_then(Value::as_str);
        let body = text("body")?;
        let content_type = get(object, "metadata")?.as_object()?;
        let payload = match get(content_type, "CF-Content-Type")?.as_str()? {
            "text" => Payload::Text(body.to_string()),
            "json" | "bytes" => Payload::Other(BASE64_STANDARD.decode(body).ok()?),
            _ => return None,
        };
        if payload.as_bytes().len() > MAX_MESSAGE_BYTES {
            return None;
        }
        Some(Message {
            id: text("id").filter(|id| is_visible(id, 1, 128))?.to_string(),
            lease_id: text("lease_id").filter(|id| is_lease_id(id))?.to_string(),
            attempt: self.verified.attempt(get(object, "attempts")?.as_u64()?)?,
            payload,
        })
    }
}

fn is_lease_id(id: &str) -> bool {
    is_visible(id, 1, 512)
}

fn object<const N: usize>(members: [(&str, Value); N]) -> Value {
    Value::Object(members.map(|(key, value)| (key.to_string(), value)).into())
}

fn check_status(response: &Exchange) -> Result<(), Failure> {
    let status = response.status;
    let (class, reason) = match status {
        200 => return Ok(()),
        401 | 403 => (Class::Auth, Reason::QueueAuthFailed),
        429 => (Class::RateLimited, Reason::QueueRateLimited),
        400..=499 => (Class::NonRetryable, Reason::QueueUnexpected4xx),
        500..=599 => (Class::Server, Reason::QueueServerError),
        _ => (Class::NonRetryable, Reason::QueueInvalidResponse),
    };
    Err(Failure {
        retry_after: response.retry_after(),
        ..Failure::status(class, reason, status)
    })
}

fn check_envelope(body: &[u8]) -> Result<Object, Failure> {
    let Some(Value::Object(root)) = parse(body, MAX_RESPONSE_DEPTH) else {
        return Err(Failure::invalid(200));
    };
    match get(&root, "success") {
        Some(Value::Bool(success)) if unique_keys(&root) => {
            if *success {
                Ok(root)
            } else {
                Err(Failure::status(
                    Class::NonRetryable,
                    Reason::QueueAppError,
                    200,
                ))
            }
        }
        _ => Err(Failure::invalid(200)),
    }
}

fn result(response: &Object) -> Option<&Object> {
    get(response, "result")?
        .as_object()
        .filter(|o| unique_keys(o))
}

fn check_count(response: &Object, field: &str) -> Result<(), Failure> {
    let counted = result(response).and_then(|result| {
        let count = get(result, field)?.as_u64()?;
        match get(result, "warnings") {
            None => Some((count, true)),
            Some(Value::Array(warnings)) => Some((count, warnings.is_empty())),
            Some(_) => None,
        }
    });
    match counted {
        None => Err(Failure::invalid(200)),
        Some((1, true)) => Ok(()),
        Some(_) => Err(Failure::status(
            Class::Partial,
            Reason::QueueInvalidResponse,
            200,
        )),
    }
}
