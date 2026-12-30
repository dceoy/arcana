//! E0-E10 ordering and boundaries against `fixtures/edge.ci.toml`.

use std::collections::BTreeMap;

use arcana_core::auth::{hex, hmac_sha256};
use arcana_core::edge_config::EdgeConfig;
use arcana_core::envelope::Envelope;
use arcana_edge::ingress::{admit, Admission, Bindings, Head, Sealed};
use base64::prelude::{Engine, BASE64_STANDARD};

const CONFIG: &str = include_str!("../../../fixtures/edge.ci.toml");
const NOW_MS: u64 = 1_798_588_800_123;
const NOW: &str = "1798588800";
const MAC_KEY: &str = "synthetic-mac";

struct Env(BTreeMap<&'static str, String>);

impl Bindings for Env {
    fn has_queue(&self) -> bool {
        self.0.contains_key("ARCANA_PRIMARY_QUEUE")
    }
    fn secret(&self, name: &str) -> Option<String> {
        self.0.get(name).cloned()
    }
}

struct Call {
    env: Env,
    scheme: &'static str,
    path: &'static str,
    query: Option<&'static str>,
    method: &'static str,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn call(path: &'static str, headers: &[(&str, &str)], body: &[u8]) -> Call {
    let secrets = [
        ("ARCANA_PRIMARY_QUEUE", ""),
        ("ENVELOPE_MAC_KEY", MAC_KEY),
        ("BEARER_OLD", "old-token"),
        ("BEARER_NEW", "new-token"),
        ("SIGNED_KEY", "signed-key"),
        ("BODY_SIGNED_KEY", "body-signed-key"),
    ];
    Call {
        env: Env(secrets.map(|(k, v)| (k, v.to_string())).into()),
        scheme: "https",
        path,
        query: None,
        method: "POST",
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body: body.to_vec(),
    }
}

fn bearer() -> Call {
    call(
        "/v1/routes/bearer",
        &[
            ("authorization", "Bearer new-token"),
            ("content-type", "Application/JSON; charset=utf-8"),
            ("x-event-id", "evt_1"),
            ("x-event-type", "a"),
        ],
        b"{\"a\":\"\\u0000\"}",
    )
}

impl Call {
    fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.insert(name.into(), value.into());
        self
    }

    fn without(mut self, name: &str) -> Self {
        self.headers.remove(name);
        self
    }

    fn binding(mut self, name: &'static str, value: &str) -> Self {
        self.env.0.insert(name, value.into());
        self
    }

    fn run(self) -> Result<Option<Sealed>, (u16, &'static str)> {
        self.run_with(Some(&EdgeConfig::parse(CONFIG).unwrap()))
    }

    fn run_with(self, config: Option<&EdgeConfig>) -> Result<Option<Sealed>, (u16, &'static str)> {
        let head = Head {
            scheme: self.scheme,
            path: self.path,
            query: self.query,
            method: self.method,
            header: &|name| self.headers.get(name).cloned(),
        };
        let admission = admit(config, &self.env, &head).map_err(|r| {
            assert_eq!(r.allow.is_some(), r.status == 405);
            (r.status, r.code)
        })?;
        let Admission::Ingress(admitted) = admission else {
            return Ok(None);
        };
        let mut body = Vec::new();
        for chunk in self.body.chunks(5) {
            admitted
                .append(&mut body, chunk)
                .map_err(|r| (r.status, r.code))?;
        }
        admitted
            .seal(body, NOW_MS, [7; 10])
            .map(Some)
            .map_err(|r| (r.status, r.code))
    }

    fn envelope(self) -> Envelope {
        let sealed = self.run().ok().flatten().expect("accepted");
        let envelope = Envelope::open(sealed.envelope.as_bytes(), &[MAC_KEY.into()])
            .ok()
            .expect("the agent accepts what the edge seals");
        assert_eq!(envelope.delivery_id, sealed.delivery_id);
        envelope
    }

    fn rejected(self) -> (u16, &'static str) {
        self.run().err().expect("rejected")
    }
}

#[test]
fn seals_an_envelope_the_agent_accepts() {
    let envelope = bearer().envelope();
    assert_eq!(envelope.route_id, "bearer");
    assert_eq!(envelope.received_at, "2026-12-30T00:00:00.123Z");
    assert_eq!(envelope.idempotency_key, "evt_1");
    assert_eq!(
        envelope.content_type.as_deref(),
        Some("Application/JSON; charset=utf-8")
    );
    assert_eq!(
        envelope.headers,
        [("x-event-type".into(), "a".into())].into()
    );
    assert_eq!(envelope.body, b"{\"a\":\"\\u0000\"}");

    let fallback = bearer().without("x-event-id").envelope();
    assert_eq!(fallback.idempotency_key, fallback.delivery_id);
    // Both rotation secrets are active.
    bearer()
        .header("authorization", "Bearer old-token")
        .envelope();
}

#[test]
fn health_and_routing() {
    let get = |path| Call {
        method: "GET",
        ..call(path, &[], b"")
    };
    assert!(matches!(get("/healthz").run(), Ok(None)));
    for (request, expected) in [
        (call("/healthz", &[], b""), (405, "method_not_allowed")),
        (get("/v1/routes/bearer"), (405, "method_not_allowed")),
        (get("/healthz/"), (404, "route_not_found")),
        (get("/"), (404, "route_not_found")),
        (get("/v1/routes/bearer/"), (404, "route_not_found")),
        (get("/v1/routes/%62earer"), (404, "route_not_found")),
        (get("/v1/routes/"), (404, "route_not_found")),
    ] {
        assert_eq!(request.rejected(), expected);
    }
}

#[test]
fn unavailable_without_valid_config_queue_or_mac_key() {
    let health = || Call {
        method: "PUT",
        ..call("/healthz", &[], b"")
    };
    let unavailable = (503, "service_unavailable");
    assert_eq!(health().run_with(None).err(), Some(unavailable));
    let mut no_queue = health();
    no_queue.env.0.remove("ARCANA_PRIMARY_QUEUE");
    assert_eq!(no_queue.rejected(), unavailable);
    for secret in ["", &"k".repeat(513)] {
        assert_eq!(
            health().binding("ENVELOPE_MAC_KEY", secret).rejected(),
            unavailable
        );
    }
}

/// Each request also violates every later step, so the earliest failure must win.
#[test]
fn earliest_failure_wins() {
    let mut request = bearer()
        .binding("ENVELOPE_MAC_KEY", "")
        .binding("BEARER_OLD", "not a token")
        .header("x-event-id", "a,b")
        .header("x-event-type", "caf\u{e9}")
        .header("x-a", &"v".repeat(100))
        .header("content-encoding", "gzip")
        .header("authorization", "Bearer wrong");
    request.scheme = "http";
    request.path = "/missing";
    request.method = "GET";
    request.query = Some("a=b");
    request.body = vec![0; 17];

    type Fix = fn(&mut Call);
    let steps: [((u16, &str), Fix); 11] = [
        ((403, "https_required"), |c| c.scheme = "https"),
        ((503, "service_unavailable"), |c| {
            c.env.0.insert("ENVELOPE_MAC_KEY", MAC_KEY.into());
        }),
        ((404, "route_not_found"), |c| c.path = "/v1/routes/bearer"),
        ((405, "method_not_allowed"), |c| c.method = "POST"),
        ((503, "service_unavailable"), |c| {
            c.env.0.insert("BEARER_OLD", "old-token".into());
        }),
        ((400, "bad_request"), |c| c.query = Some("")),
        ((400, "bad_request"), |c| {
            c.headers.insert("x-event-id".into(), "evt".into());
        }),
        ((400, "bad_request"), |c| {
            c.headers.insert("x-event-type".into(), "a".into());
        }),
        ((400, "headers_too_large"), |c| {
            c.headers.insert("x-a".into(), "v".into());
        }),
        ((415, "unsupported_media_type"), |c| {
            c.headers
                .insert("content-encoding".into(), "Identity".into());
        }),
        ((401, "unauthorized"), |c| {
            c.headers
                .insert("authorization".into(), "Bearer old-token".into());
        }),
    ];
    let config = EdgeConfig::parse(CONFIG).unwrap();
    let attempt = |c: &Call| {
        Call {
            env: Env(c.env.0.clone()),
            headers: c.headers.clone(),
            body: c.body.clone(),
            ..*c
        }
        .run_with(Some(&config))
        .err()
    };
    for (expected, fix) in steps {
        assert_eq!(attempt(&request), Some(expected));
        fix(&mut request);
    }
    assert_eq!(attempt(&request), Some((413, "payload_too_large")));
    request.body.pop();
    assert_eq!(attempt(&request), None);
    request.headers.insert("x-b".into(), "v".into());
    assert_eq!(attempt(&request), Some((400, "headers_too_large")));
}

#[test]
fn connection_nominations() {
    let nominate = |name: &str| bearer().header("connection", name);
    for name in ["x-event-id", "Content-Type", "close, content-encoding"] {
        assert_eq!(nominate(name).rejected(), (400, "bad_request"), "{name}");
    }
    assert_eq!(nominate("authorization").rejected(), (401, "unauthorized"));
    assert!(nominate("X-Event-Type").envelope().headers.is_empty());
    for name in ["x-signature", "x-timestamp"] {
        let request = signed(NOW, b"x").header("connection", name);
        assert_eq!(request.rejected(), (401, "unauthorized"), "{name}");
    }
}

#[test]
fn media_types_and_bearer_credentials() {
    let unsupported = (415, "unsupported_media_type");
    let unauthorized = (401, "unauthorized");
    for (name, value, expected) in [
        ("content-type", "text/plain", unsupported),
        (
            "content-type",
            "application/json, application/json",
            unsupported,
        ),
        ("content-encoding", "identity, identity", unsupported),
        ("content-encoding", "", unsupported),
        ("authorization", "bearer new-token", unauthorized),
        ("authorization", "Bearer  new-token", unauthorized),
        (
            "authorization",
            "Bearer new-token, Bearer new-token",
            unauthorized,
        ),
        ("authorization", "Bearer new-toke", unauthorized),
        ("authorization", "Bearer ", unauthorized),
        // Another route's credential does not authenticate here.
        ("authorization", "Bearer signed-key", unauthorized),
    ] {
        assert_eq!(bearer().header(name, value).rejected(), expected, "{value}");
    }
    let long = format!("application/json; a={}", "b".repeat(1_005));
    assert_eq!(
        bearer().header("content-type", &long).rejected(),
        unsupported
    );
    assert_eq!(bearer().without("content-type").rejected(), unsupported);
    assert_eq!(bearer().without("authorization").rejected(), unauthorized);
    // Syntax is checked even when a route allows every type.
    let request = signed(NOW, b"x").header("content-type", "json");
    assert_eq!(request.rejected(), unsupported);
}

fn signed(timestamp: &str, body: &[u8]) -> Call {
    let mac = hmac_sha256(b"signed-key", &[timestamp.as_bytes(), b".", body]);
    call(
        "/v1/routes/signed",
        &[
            ("x-timestamp", timestamp),
            ("x-signature", &format!("sha256={}", hex(&mac))),
        ],
        body,
    )
}

fn body_signed(body: &[u8]) -> Call {
    let mac = hmac_sha256(b"body-signed-key", &[body]);
    call(
        "/v1/routes/body-signed",
        &[("x-signature", &BASE64_STANDARD.encode(mac))],
        body,
    )
}

#[test]
fn hmac_with_timestamp() {
    let unauthorized = (401, "unauthorized");
    assert_eq!(signed(NOW, b"\x00\xff").envelope().body, b"\x00\xff");
    assert_eq!(signed(NOW, b"").envelope().body, b"");
    let upper = signed(NOW, b"x");
    let value = upper.headers["x-signature"].to_uppercase();
    let value = value.replace("SHA256=", "sha256=");
    upper.header("x-signature", &value).envelope();

    // NOW_MS is 123 ms past the second, which decides both 300 s boundaries.
    for (timestamp, ok) in [
        ("1798588501", true),
        ("1798588500", false),
        ("1798589100", true),
        ("1798589101", false),
        ("9999999999999999999", false),
        ("01798588800", true),
        ("+1798588800", false),
        ("1798588800.0", false),
        ("", false),
    ] {
        let result = signed(timestamp, b"x").run();
        assert_eq!(result.err(), (!ok).then_some(unauthorized), "{timestamp}");
    }
    for request in [
        signed(NOW, b"x").without("x-timestamp"),
        signed(NOW, b"x").without("x-signature"),
        signed(NOW, b"x").header("x-timestamp", "1798588801"),
        signed(NOW, b"x").header("x-signature", "sha256=00"),
        signed(NOW, b"x").header("x-signature", &value[7..]),
        signed(NOW, b"x").header("x-signature", &format!("{value}, {value}")),
    ] {
        assert_eq!(request.rejected(), unauthorized);
    }
}

#[test]
fn body_only_hmac() {
    let request = body_signed(b"x");
    let signature = request.headers["x-signature"].clone();
    let envelope = request.header("content-type", "image/png").envelope();
    assert_eq!(envelope.content_type.as_deref(), Some("image/png"));
    // Unsigned metadata does not affect authentication; this replay risk is accepted by contract.
    body_signed(b"x")
        .header("x-event-type", "changed")
        .envelope();

    let cross_route = body_signed(b"x");
    let cross_route = Call {
        path: "/v1/routes/signed",
        ..cross_route
    };
    assert_eq!(cross_route.rejected(), (401, "unauthorized"));
    for bad in [signature.trim_end_matches('=').to_string(), signature + "="] {
        let request = body_signed(b"x").header("x-signature", &bad);
        assert_eq!(request.rejected(), (401, "unauthorized"), "{bad}");
    }
}

#[test]
fn body_and_envelope_size_limits() {
    let too_large = (413, "payload_too_large");
    let envelope = body_signed(&vec![0xAB; 78_750]).envelope();
    assert_eq!(envelope.body.len(), 78_750);
    assert_eq!(body_signed(&vec![0; 78_751]).rejected(), too_large);
    // The largest body plus heavily escaped headers passes E8 but not E10.
    let config = CONFIG.replace("max_forwarded_header_bytes = 64", "");
    let config = EdgeConfig::parse(&config).unwrap();
    let request = body_signed(&vec![0; 78_750]).header("x-event-type", &"\"".repeat(8_000));
    assert_eq!(request.run_with(Some(&config)).err(), Some(too_large));
}
