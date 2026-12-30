//! `edge.toml` schema and static validation.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::config::{
    all_unique, check, check_caller_header, check_forward_headers, from_toml, is_reference,
};
use crate::{envelope, headers};

pub const PRIMARY_QUEUE_BINDING: &str = "ARCANA_PRIMARY_QUEUE";

/// Room reserved for everything in the envelope besides the base64 body.
const ENVELOPE_RESERVE_BYTES: usize = 10_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeConfig {
    pub envelope_mac_secret_binding: String,
    #[serde(default = "max_envelope_bytes")]
    pub max_envelope_bytes: usize,
    #[serde(default = "max_forwarded_headers")]
    pub max_forwarded_headers: usize,
    #[serde(default = "max_forwarded_header_bytes")]
    pub max_forwarded_header_bytes: usize,
    pub routes: BTreeMap<String, Route>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    #[serde(default = "max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default)]
    pub allowed_content_types: Vec<String>,
    #[serde(default)]
    pub forward_headers: Vec<String>,
    pub idempotency_key_header: Option<String>,
    pub auth: Auth,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Auth {
    Bearer {
        secret_bindings: Vec<String>,
    },
    HmacSha256 {
        secret_bindings: Vec<String>,
        signature_header: String,
        #[serde(default)]
        signature_prefix: String,
        encoding: Encoding,
        timestamp_header: Option<String>,
        max_clock_skew_secs: Option<u64>,
    },
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    Hex,
    Base64,
}

fn max_envelope_bytes() -> usize {
    envelope::MAX_ENVELOPE_BYTES
}

fn max_forwarded_headers() -> usize {
    32
}

fn max_forwarded_header_bytes() -> usize {
    headers::MAX_FORWARDED_HEADER_BYTES
}

fn max_body_bytes() -> usize {
    65_536
}

pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 300;

impl Auth {
    pub fn secret_bindings(&self) -> &[String] {
        match self {
            Auth::Bearer { secret_bindings }
            | Auth::HmacSha256 {
                secret_bindings, ..
            } => secret_bindings,
        }
    }
}

impl EdgeConfig {
    pub fn parse(source: &str) -> Result<Self, String> {
        let config: Self = from_toml(source)?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), String> {
        let mac = &self.envelope_mac_secret_binding;
        check(
            is_reference(mac) && mac != PRIMARY_QUEUE_BINDING,
            "envelope_mac_secret_binding",
            "must be an unreserved binding name",
        )?;
        check(
            (10_004..=envelope::MAX_ENVELOPE_BYTES).contains(&self.max_envelope_bytes),
            "max_envelope_bytes",
            "must be within 10004..=115000",
        )?;
        check(
            self.max_forwarded_headers <= headers::MAX_FORWARDED_HEADERS,
            "max_forwarded_headers",
            "must be within 0..=64",
        )?;
        check(
            self.max_forwarded_header_bytes <= headers::MAX_FORWARDED_HEADER_BYTES,
            "max_forwarded_header_bytes",
            "must be within 0..=8192",
        )?;
        check(!self.routes.is_empty(), "routes", "must not be empty")?;
        for (id, route) in &self.routes {
            check(
                headers::is_route_id(id),
                "routes",
                "contains an invalid route ID",
            )?;
            route.validate(&format!("routes.{id}"), self)?;
        }
        check(
            all_unique(
                self.routes
                    .values()
                    .flat_map(|route| route.auth.secret_bindings()),
            ),
            "routes.*.auth.secret_bindings",
            "must be unique within and across routes",
        )
    }
}

impl Route {
    fn validate(&self, path: &str, config: &EdgeConfig) -> Result<(), String> {
        check(
            (1..=envelope::MAX_BODY_BYTES).contains(&self.max_body_bytes)
                && envelope::base64_len(self.max_body_bytes) + ENVELOPE_RESERVE_BYTES
                    <= config.max_envelope_bytes,
            format!("{path}.max_body_bytes"),
            "must be within 1..=78750 and fit max_envelope_bytes",
        )?;
        for (i, allowed) in self.allowed_content_types.iter().enumerate() {
            check(
                headers::media_type(allowed).as_ref() == Some(allowed) && !allowed.contains('*'),
                format!("{path}.allowed_content_types[{i}]"),
                "must be a concrete lowercase type/subtype",
            )?;
        }
        check_forward_headers(&self.forward_headers, &format!("{path}.forward_headers"))?;

        let mut roles = Vec::new();
        if let Some(name) = &self.idempotency_key_header {
            roles.push(("idempotency_key_header", name));
        }
        if let Auth::HmacSha256 {
            signature_header,
            signature_prefix,
            timestamp_header,
            max_clock_skew_secs,
            ..
        } = &self.auth
        {
            roles.push(("auth.signature_header", signature_header));
            if let Some(name) = timestamp_header {
                roles.push(("auth.timestamp_header", name));
            }
            check(
                crate::auth::is_visible(signature_prefix, 0, 64) && !signature_prefix.contains(','),
                format!("{path}.auth.signature_prefix"),
                "must be 0..=64 visible ASCII bytes without commas",
            )?;
            check(
                max_clock_skew_secs
                    .is_none_or(|skew| timestamp_header.is_some() && (1..=3_600).contains(&skew)),
                format!("{path}.auth.max_clock_skew_secs"),
                "must be within 1..=3600 and requires timestamp_header",
            )?;
        }
        for (role, name) in &roles {
            let role = format!("{path}.{role}");
            check_caller_header(name, &role)?;
            check(
                !self.forward_headers.contains(name),
                role,
                "must not appear in forward_headers",
            )?;
        }
        check(
            all_unique(roles.iter().map(|(_, name)| *name)),
            path,
            "header roles must be distinct",
        )?;

        let bindings = self.auth.secret_bindings();
        let path = format!("{path}.auth.secret_bindings");
        check(
            (1..=2).contains(&bindings.len()),
            &path,
            "must hold 1..=2 names",
        )?;
        for (i, name) in bindings.iter().enumerate() {
            check(
                is_reference(name)
                    && name != PRIMARY_QUEUE_BINDING
                    && *name != config.envelope_mac_secret_binding,
                format!("{path}[{i}]"),
                "must be an unreserved binding name",
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
envelope_mac_secret_binding = "MAC"
[routes.a]
forward_headers = ["x-event-type"]
idempotency_key_header = "x-event-id"
allowed_content_types = ["application/json"]
auth = { type = "hmac_sha256", secret_bindings = ["A1", "A2"], signature_header = "x-sig", encoding = "hex", timestamp_header = "x-ts" }
[routes.b]
auth = { type = "bearer", secret_bindings = ["B1"] }
"#;

    #[test]
    fn valid_config_gets_defaults() {
        let config = EdgeConfig::parse(VALID).unwrap();
        assert_eq!(config.max_envelope_bytes, 115_000);
        assert_eq!(config.max_forwarded_headers, 32);
        assert_eq!(config.routes["b"].max_body_bytes, 65_536);
    }

    #[test]
    fn invalid_configs_name_the_field_but_not_the_value() {
        for (from, to, path) in [
            (
                "\"MAC\"",
                "\"ARCANA_PRIMARY_QUEUE\"",
                "envelope_mac_secret_binding",
            ),
            ("\"MAC\"", "\"mac\"", "envelope_mac_secret_binding"),
            ("\"MAC\"", "\"B1\"", "routes.b.auth.secret_bindings[0]"),
            ("[\"B1\"]", "[\"A2\"]", "routes.*.auth.secret_bindings"),
            ("[\"B1\"]", "[]", "routes.b.auth.secret_bindings"),
            (
                "[\"B1\"]",
                "[\"B1\", \"B2\", \"B3\"]",
                "routes.b.auth.secret_bindings",
            ),
            ("[\"B1\"]", "[\"B1\"], encoding = \"hex\"", "invalid TOML"),
            (
                "\"MAC\"",
                "\"MAC\"\nmax_envelope_bytes = 115001",
                "max_envelope_bytes",
            ),
            (
                "\"MAC\"",
                "\"MAC\"\nmax_envelope_bytes = 97383",
                "routes.a.max_body_bytes",
            ),
            (
                "\"MAC\"",
                "\"MAC\"\nmax_forwarded_headers = 65",
                "max_forwarded_headers",
            ),
            ("\"MAC\"", "\"MAC\"\nunknown = 1", "line 3"),
            ("[routes.b]", "[routes.a]", "invalid TOML"),
            ("[routes.b]", "[routes.B]", "routes"),
            (
                "[routes.b]",
                "[routes.b]\nmax_body_bytes = 78751",
                "routes.b.max_body_bytes",
            ),
            (
                "[\"x-event-type\"]",
                "[\"X-Event-Type\"]",
                "routes.a.forward_headers[0]",
            ),
            (
                "[\"x-event-type\"]",
                "[\"cookie\"]",
                "routes.a.forward_headers[0]",
            ),
            (
                "[\"x-event-type\"]",
                "[\"x-a\", \"x-a\"]",
                "routes.a.forward_headers",
            ),
            (
                "[\"x-event-type\"]",
                "[\"x-sig\"]",
                "routes.a.auth.signature_header",
            ),
            ("\"x-event-id\"", "\"x-ts\"", "routes.a"),
            (
                "\"x-event-id\"",
                "\"content-type\"",
                "routes.a.idempotency_key_header",
            ),
            (
                "\"application/json\"",
                "\"application/*\"",
                "routes.a.allowed_content_types[0]",
            ),
            (
                "\"application/json\"",
                "\"text/plain; a=b\"",
                "routes.a.allowed_content_types[0]",
            ),
            (
                ", timestamp_header = \"x-ts\"",
                ", max_clock_skew_secs = 5",
                "routes.a.auth.max_clock_skew_secs",
            ),
            (
                "encoding = \"hex\"",
                "encoding = \"base64url\"",
                "invalid TOML",
            ),
            (
                "encoding = \"hex\"",
                "encoding = \"hex\", signature_prefix = \"a,\"",
                "routes.a.auth.signature_prefix",
            ),
        ] {
            let source = VALID.replacen(from, to, 1);
            assert_ne!(source, VALID, "{from}");
            let error = EdgeConfig::parse(&source)
                .err()
                .unwrap_or_else(|| panic!("{to}"));
            assert!(error.contains(path), "{to}: {error}");
            assert!(
                !error.contains("B1") && !error.contains("cookie"),
                "{error}"
            );
        }
    }
}
