//! Platform-independent ingress decisions, in the normative E0-E10 order.

use std::collections::BTreeMap;

use arcana_core::auth::{self, any_mac_matches, any_token_matches, hmac_sha256};
use arcana_core::edge_config::{Auth, EdgeConfig, Encoding, Route, DEFAULT_CLOCK_SKEW_SECS};
use arcana_core::envelope::{decode_hex, header_bytes, Envelope};
use arcana_core::json::to_canonical;
use arcana_core::{headers, time};
use base64::prelude::{Engine, BASE64_STANDARD};

/// The Worker-observed request, minus its body.
pub struct Head<'a> {
    pub scheme: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub method: &'a str,
    /// Returns the comma-combined value of a lowercase header name.
    pub header: &'a dyn Fn(&str) -> Option<String>,
}

pub trait Bindings {
    fn has_queue(&self) -> bool;
    fn secret(&self, name: &str) -> Option<String>;
}

#[derive(Debug, PartialEq, Eq)]
pub struct Rejection {
    pub status: u16,
    pub code: &'static str,
    pub message: &'static str,
    pub allow: Option<&'static str>,
}

const fn rejection(status: u16, code: &'static str, message: &'static str) -> Rejection {
    Rejection {
        status,
        code,
        message,
        allow: None,
    }
}

const HTTPS_REQUIRED: Rejection = rejection(403, "https_required", "HTTPS is required");
pub const UNAVAILABLE: Rejection =
    rejection(503, "service_unavailable", "The service is unavailable");
const NOT_FOUND: Rejection = rejection(404, "route_not_found", "The route does not exist");
pub const BAD_REQUEST: Rejection = rejection(400, "bad_request", "The request is invalid");
const HEADERS_TOO_LARGE: Rejection = rejection(
    400,
    "headers_too_large",
    "The forwarded headers are too large",
);
const UNSUPPORTED_MEDIA: Rejection = rejection(
    415,
    "unsupported_media_type",
    "The content type or encoding is not supported",
);
const UNAUTHORIZED: Rejection = rejection(401, "unauthorized", "Authentication failed");
const TOO_LARGE: Rejection = rejection(413, "payload_too_large", "The payload is too large");
pub const INTERNAL: Rejection = rejection(500, "internal_error", "An internal error occurred");

const fn method_not_allowed(allow: &'static str) -> Rejection {
    Rejection {
        allow: Some(allow),
        ..rejection(405, "method_not_allowed", "The method is not allowed")
    }
}

pub enum Admission<'c> {
    Health,
    /// Every check that precedes the body passed.
    Ingress(Box<Admitted<'c>>),
}

pub struct Admitted<'c> {
    config: &'c EdgeConfig,
    route_id: &'c str,
    route: &'c Route,
    mac_key: String,
    secrets: Vec<String>,
    forwarded: BTreeMap<String, String>,
    idempotency_key: Option<String>,
    content_type: Option<String>,
    signature: Option<String>,
    timestamp: Option<String>,
}

pub struct Sealed {
    pub delivery_id: String,
    pub envelope: String,
}

/// The configured route that a request path names exactly.
pub fn find_route<'c>(config: &'c EdgeConfig, path: &str) -> Option<(&'c str, &'c Route)> {
    let id = path.strip_prefix("/v1/routes/")?;
    let (id, route) = config.routes.get_key_value(id)?;
    Some((id, route))
}

/// Steps E0-E7.
pub fn admit<'c>(
    config: Option<&'c EdgeConfig>,
    bindings: &impl Bindings,
    head: &Head,
) -> Result<Admission<'c>, Rejection> {
    if head.scheme != "https" {
        return Err(HTTPS_REQUIRED);
    }

    let config = config.ok_or(UNAVAILABLE)?;
    let mac_key = secret(bindings, &config.envelope_mac_secret_binding)?;
    if !bindings.has_queue() {
        return Err(UNAVAILABLE);
    }

    if head.path == "/healthz" {
        return match head.method {
            "GET" => Ok(Admission::Health),
            _ => Err(method_not_allowed("GET")),
        };
    }
    let (route_id, route) = find_route(config, head.path).ok_or(NOT_FOUND)?;

    if head.method != "POST" {
        return Err(method_not_allowed("POST"));
    }

    let bearer = matches!(route.auth, Auth::Bearer { .. });
    let secrets = route
        .auth
        .secret_bindings()
        .iter()
        .map(|name| secret(bindings, name))
        .collect::<Result<Vec<_>, _>>()?;
    if bearer && !secrets.iter().all(|token| auth::is_token(token)) {
        return Err(UNAVAILABLE);
    }

    if head.query.is_some_and(|query| !query.is_empty()) {
        return Err(BAD_REQUEST);
    }
    let nominated = headers::connection_nominations((head.header)("connection").as_deref());
    let is_nominated = |name: &str| nominated.iter().any(|n| n == name);
    // A nominated header must be treated as absent by whoever relies on it.
    let trusted = |name: &str| (head.header)(name).filter(|_| !is_nominated(name));

    let idempotency_key = match &route.idempotency_key_header {
        Some(name) if is_nominated(name) => return Err(BAD_REQUEST),
        Some(name) => (head.header)(name),
        None => None,
    };
    if idempotency_key
        .as_ref()
        .is_some_and(|key| !headers::is_idempotency_key(key))
        || is_nominated("content-type")
        || is_nominated("content-encoding")
    {
        return Err(BAD_REQUEST);
    }
    let forwarded: BTreeMap<_, _> = route
        .forward_headers
        .iter()
        .filter_map(|name| Some((name.clone(), trusted(name)?)))
        .collect();
    if !forwarded.values().all(|value| headers::is_value(value)) {
        return Err(BAD_REQUEST);
    }
    if forwarded.len() > config.max_forwarded_headers
        || header_bytes(&forwarded) > config.max_forwarded_header_bytes
    {
        return Err(HEADERS_TOO_LARGE);
    }

    if (head.header)("content-encoding").is_some_and(|v| !v.eq_ignore_ascii_case("identity")) {
        return Err(UNSUPPORTED_MEDIA);
    }
    let content_type = (head.header)("content-type");
    let media_type = match &content_type {
        Some(value) if value.len() > headers::MAX_CONTENT_TYPE_BYTES => {
            return Err(UNSUPPORTED_MEDIA)
        }
        Some(value) => Some(headers::media_type(value).ok_or(UNSUPPORTED_MEDIA)?),
        None => None,
    };
    if !route.allowed_content_types.is_empty()
        && !media_type.is_some_and(|m| route.allowed_content_types.contains(&m))
    {
        return Err(UNSUPPORTED_MEDIA);
    }

    let (signature, timestamp) = match &route.auth {
        Auth::Bearer { .. } => {
            let authorization = trusted("authorization").ok_or(UNAUTHORIZED)?;
            let token = authorization
                .strip_prefix("Bearer ")
                .filter(|token| auth::is_token(token))
                .ok_or(UNAUTHORIZED)?;
            if !any_token_matches(token, &secrets) {
                return Err(UNAUTHORIZED);
            }
            (None, None)
        }
        Auth::HmacSha256 {
            signature_header,
            timestamp_header,
            ..
        } => (
            trusted(signature_header),
            timestamp_header.as_ref().and_then(|name| trusted(name)),
        ),
    };

    Ok(Admission::Ingress(Box::new(Admitted {
        config,
        route_id,
        route,
        mac_key,
        secrets,
        forwarded,
        idempotency_key,
        content_type,
        signature,
        timestamp,
    })))
}

fn secret(bindings: &impl Bindings, name: &str) -> Result<String, Rejection> {
    bindings
        .secret(name)
        .filter(|value| (1..=auth::MAX_SECRET_BYTES).contains(&value.len()))
        .ok_or(UNAVAILABLE)
}

impl Admitted<'_> {
    /// Step E8: appends a chunk unless the observed body exceeds the route limit.
    pub fn append(&self, body: &mut Vec<u8>, chunk: &[u8]) -> Result<(), Rejection> {
        if body.len() + chunk.len() > self.route.max_body_bytes {
            return Err(TOO_LARGE);
        }
        body.extend_from_slice(chunk);
        Ok(())
    }

    /// Steps E9-E10.
    pub fn seal(self, body: Vec<u8>, now_ms: u64, random: [u8; 10]) -> Result<Sealed, Rejection> {
        self.verify_signature(&body, now_ms).ok_or(UNAUTHORIZED)?;

        let delivery_id = time::uuid_v7(now_ms, random);
        let mut envelope = Envelope {
            idempotency_key: self.idempotency_key.unwrap_or_else(|| delivery_id.clone()),
            delivery_id,
            route_id: self.route_id.to_string(),
            received_at: time::rfc3339(now_ms),
            content_type: self.content_type,
            headers: self.forwarded,
            body,
            mac: [0; 32],
        };
        envelope.mac = envelope.compute_mac(self.mac_key.as_bytes());
        let serialized = to_canonical(&envelope.to_value());
        if serialized.len() > self.config.max_envelope_bytes {
            return Err(TOO_LARGE);
        }
        Ok(Sealed {
            delivery_id: envelope.delivery_id,
            envelope: serialized,
        })
    }

    fn verify_signature(&self, body: &[u8], now_ms: u64) -> Option<()> {
        let Auth::HmacSha256 {
            signature_prefix,
            encoding,
            timestamp_header,
            max_clock_skew_secs,
            ..
        } = &self.route.auth
        else {
            return Some(());
        };
        let signature = self
            .signature
            .as_ref()?
            .strip_prefix(signature_prefix.as_str())?;
        let signature: [u8; 32] = match encoding {
            Encoding::Hex => decode_hex(signature)?,
            Encoding::Base64 => BASE64_STANDARD.decode(signature).ok()?.try_into().ok()?,
        };
        let mut signed: Vec<&[u8]> = Vec::with_capacity(3);
        if timestamp_header.is_some() {
            let timestamp = self.timestamp.as_ref()?;
            if timestamp.len() > 19 || !timestamp.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let timestamp_ms = u128::from(timestamp.parse::<u64>().ok()?) * 1_000;
            let skew_secs = max_clock_skew_secs.unwrap_or(DEFAULT_CLOCK_SKEW_SECS);
            if timestamp_ms.abs_diff(now_ms.into()) > u128::from(skew_secs) * 1_000 {
                return None;
            }
            signed.extend([timestamp.as_bytes(), b"."]);
        }
        signed.push(body);
        any_mac_matches(
            &signature,
            self.secrets
                .iter()
                .map(|key| hmac_sha256(key.as_bytes(), &signed)),
        )
        .then_some(())
    }
}
