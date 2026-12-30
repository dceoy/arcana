//! `arcana_dlq_record` construction with bounded payload preservation.

use base64::prelude::{Engine, BASE64_STANDARD};

use crate::auth::sha256_hex;
use crate::envelope::{Envelope, MAX_ENVELOPE_BYTES};
use crate::json::{to_canonical, Value};
use crate::reason::Reason;

pub const MAX_RECORD_BYTES: usize = 126_000;
const TRUNCATED_BODY_BYTES: usize = 90_000;

pub struct Failure<'a> {
    pub reason: Reason,
    pub failed_at: String,
    pub attempts: u64,
    pub target_status: Option<u16>,
    pub queue_message_id: &'a str,
}

/// Serializes a record. `envelope` must be `Some` only for a MAC-authenticated payload; it is
/// replaced by bounded raw base64 whenever the semantic form does not fit.
pub fn record(failure: &Failure, envelope: Option<&Envelope>, payload: &[u8]) -> String {
    if let Some(envelope) = envelope.filter(|_| payload.len() <= MAX_ENVELOPE_BYTES) {
        let record = serialize(failure, envelope.to_value(), None);
        if record.len() <= MAX_RECORD_BYTES {
            return record;
        }
    }
    // Skip building a record that cannot fit even before its other fields are added.
    if payload.len() <= MAX_RECORD_BYTES {
        let record = serialize(failure, Value::Null, Some((payload, payload)));
        if record.len() <= MAX_RECORD_BYTES {
            return record;
        }
    }
    serialize(
        failure,
        Value::Null,
        Some((&payload[..TRUNCATED_BODY_BYTES], payload)),
    )
}

/// `raw` is the kept prefix and the complete payload.
fn serialize(failure: &Failure, envelope: Value, raw: Option<(&[u8], &[u8])>) -> String {
    let raw_field = |f: fn(&[u8], &[u8]) -> Value| raw.map_or(Value::Null, |(k, all)| f(k, all));
    to_canonical(&Value::Object(vec![
        ("kind".into(), Value::str("arcana_dlq_record")),
        ("dlq_version".into(), Value::Int(1)),
        ("failure_reason".into(), Value::str(failure.reason.as_str())),
        ("failed_at".into(), Value::str(&failure.failed_at)),
        ("attempts".into(), Value::Int(failure.attempts.into())),
        (
            "target_status".into(),
            failure
                .target_status
                .map_or(Value::Null, |s| Value::Int(s.into())),
        ),
        (
            "original_queue_message_id".into(),
            Value::str(failure.queue_message_id),
        ),
        ("envelope".into(), envelope),
        (
            "raw_body_base64".into(),
            raw_field(|kept, _| Value::Str(BASE64_STANDARD.encode(kept))),
        ),
        (
            "raw_body_truncated".into(),
            Value::Bool(raw.is_some_and(|(kept, all)| kept.len() < all.len())),
        ),
        (
            "raw_body_sha256".into(),
            raw_field(|_, all| Value::Str(sha256_hex(all))),
        ),
        (
            "original_size_bytes".into(),
            raw_field(|_, all| Value::Int(all.len() as i128)),
        ),
    ]))
}
