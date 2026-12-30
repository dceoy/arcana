//! The `v1` queue envelope: canonical MAC, serialization and A1-A6 validation.

use std::collections::BTreeMap;

use base64::prelude::{Engine, BASE64_STANDARD};

use crate::auth::{any_mac_matches, hex, hmac_sha256};
use crate::headers;
use crate::json::{self, get, Object, Value};
use crate::reason::Reason;
use crate::time::{parse_rfc3339, uuid_v7_ms};

pub const MAX_ENVELOPE_BYTES: usize = 115_000;
pub const MAX_BODY_BYTES: usize = 78_750;
const MAX_DEPTH: usize = 32;
const VERSION: u32 = 1;
const MAC_DOMAIN: &[u8] = b"arcana-envelope-v1\0";

pub const fn base64_len(n: usize) -> usize {
    n.div_ceil(3) * 4
}

/// `Debug` is deliberately absent: every field but the IDs is redacted from logs.
#[derive(Clone)]
pub struct Envelope {
    pub delivery_id: String,
    pub route_id: String,
    pub received_at: String,
    pub idempotency_key: String,
    pub content_type: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub mac: [u8; 32],
}

/// Why a message was refused, with whatever is safe to log and preserve.
pub struct Refusal {
    pub reason: Reason,
    /// Present once the A4 grammar passed, so its IDs are safe to log.
    pub envelope: Option<Box<Envelope>>,
    pub mac_valid: bool,
}

impl Refusal {
    fn unparsed(reason: Reason) -> Self {
        Self {
            reason,
            envelope: None,
            mac_valid: false,
        }
    }
}

impl Envelope {
    pub fn compute_mac(&self, key: &[u8]) -> [u8; 32] {
        let mut input = MAC_DOMAIN.to_vec();
        input.extend(VERSION.to_be_bytes());
        for field in [
            &self.delivery_id,
            &self.route_id,
            &self.received_at,
            &self.idempotency_key,
        ] {
            push_field(&mut input, field.as_bytes());
        }
        match &self.content_type {
            None => input.push(0),
            Some(value) => {
                input.push(1);
                push_field(&mut input, value.as_bytes());
            }
        }
        input.extend((self.headers.len() as u32).to_be_bytes());
        for (name, value) in &self.headers {
            push_field(&mut input, name.as_bytes());
            push_field(&mut input, value.as_bytes());
        }
        push_field(&mut input, &self.body);
        hmac_sha256(key, &[&input])
    }

    pub fn to_value(&self) -> Value {
        let headers = self
            .headers
            .iter()
            .map(|(name, value)| (name.clone(), Value::str(value)))
            .collect();
        Value::Object(vec![
            ("version".into(), Value::Int(VERSION.into())),
            ("delivery_id".into(), Value::str(&self.delivery_id)),
            ("route_id".into(), Value::str(&self.route_id)),
            ("received_at".into(), Value::str(&self.received_at)),
            ("idempotency_key".into(), Value::str(&self.idempotency_key)),
            (
                "content_type".into(),
                self.content_type.as_ref().map_or(Value::Null, Value::str),
            ),
            ("headers".into(), Value::Object(headers)),
            (
                "body".into(),
                Value::Str(BASE64_STANDARD.encode(&self.body)),
            ),
            ("mac".into(), Value::Str(hex(&self.mac))),
        ])
    }

    /// Validates a consumed `text` payload (A1-A6). A7 needs the agent's route table.
    pub fn open(text: &[u8], keys: &[String]) -> Result<Self, Refusal> {
        let malformed = || Refusal::unparsed(Reason::MalformedEnvelope);
        let value = json::parse(text, MAX_DEPTH).ok_or_else(malformed)?;
        if !value.is_strict() {
            return Err(malformed());
        }
        let object = value.as_object().ok_or_else(malformed)?;
        match get(object, "version") {
            Some(Value::Int(v)) if *v == i128::from(VERSION) => {}
            Some(Value::Int(_)) => return Err(Refusal::unparsed(Reason::UnknownVersion)),
            _ => return Err(malformed()),
        }
        let envelope = Self::from_object(object).ok_or_else(malformed)?;
        let mac_valid = any_mac_matches(
            &envelope.mac,
            keys.iter().map(|key| envelope.compute_mac(key.as_bytes())),
        );
        let reason = if text.len() > MAX_ENVELOPE_BYTES || !envelope.within_policy() {
            Reason::EnvelopePolicyViolation
        } else if !mac_valid {
            Reason::InvalidEnvelopeMac
        } else {
            return Ok(envelope);
        };
        Err(Refusal {
            reason,
            envelope: Some(Box::new(envelope)),
            mac_valid,
        })
    }

    /// A4: exact field set, types and grammars.
    fn from_object(object: &Object) -> Option<Self> {
        const FIELDS: usize = 9;
        let text = |key| get(object, key).and_then(Value::as_str);
        if object.len() != FIELDS {
            return None;
        }
        let content_type = match get(object, "content_type")? {
            Value::Null => None,
            Value::Str(value) => {
                headers::media_type(value)?;
                Some(value.clone())
            }
            _ => return None,
        };
        let mut forwarded = BTreeMap::new();
        for (name, value) in get(object, "headers")?.as_object()? {
            let value = value.as_str()?;
            if !headers::is_lowercase_name(name) || !headers::is_value(value) {
                return None;
            }
            forwarded.insert(name.clone(), value.to_string());
        }
        let envelope = Self {
            delivery_id: text("delivery_id")?.to_string(),
            route_id: text("route_id")?.to_string(),
            received_at: text("received_at")?.to_string(),
            idempotency_key: text("idempotency_key")?.to_string(),
            content_type,
            headers: forwarded,
            body: BASE64_STANDARD.decode(text("body")?).ok()?,
            mac: decode_lower_hex(text("mac")?)?,
        };
        let received_ms = parse_rfc3339(&envelope.received_at)?;
        (uuid_v7_ms(&envelope.delivery_id)? == received_ms
            && headers::is_route_id(&envelope.route_id)
            && headers::is_idempotency_key(&envelope.idempotency_key))
        .then_some(envelope)
    }

    /// A5 limits other than the serialized size.
    fn within_policy(&self) -> bool {
        self.content_type
            .as_ref()
            .is_none_or(|v| v.len() <= headers::MAX_CONTENT_TYPE_BYTES)
            && self.headers.len() <= headers::MAX_FORWARDED_HEADERS
            && header_bytes(&self.headers) <= headers::MAX_FORWARDED_HEADER_BYTES
            && self.body.len() <= MAX_BODY_BYTES
    }
}

pub fn header_bytes(headers: &BTreeMap<String, String>) -> usize {
    headers.iter().map(|(k, v)| k.len() + v.len()).sum()
}

fn push_field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u32).to_be_bytes());
    out.extend(bytes);
}

fn decode_lower_hex(s: &str) -> Option<[u8; 32]> {
    let lower = s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    lower.then(|| decode_hex(s))?
}

/// Case-insensitive decoding of exactly 64 hex characters.
pub fn decode_hex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}
