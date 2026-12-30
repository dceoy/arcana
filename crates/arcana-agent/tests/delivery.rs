//! End-to-end agent behavior against local Queue API and LAN doubles that speak raw HTTP.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arcana_agent::baseline::{AttemptsBase, Baseline, EffectiveDelay, PushResult, RetryConvention};
use arcana_agent::config::{load, Config};
use arcana_agent::delivery::Agent;
use arcana_agent::observe::Log;
use arcana_agent::queue::{Message, Payload};
use arcana_core::envelope::Envelope;
use arcana_core::json::{get, parse, to_canonical, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const CONFIG: &str = include_str!("../../../fixtures/agent.ci.toml");
const FIXTURE: &str = include_str!("../../../fixtures/envelope.v1.json");
const KEY: &str = "synthetic-test-envelope-mac-key-v1";
const OK: &str = "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
/// Accepts the request and never answers.
const HANG: &str = "HANG";
/// Prefix that delays the rest of the response by 400 ms.
const SLOW: &str = "SLOW";

#[derive(Clone)]
struct Seen {
    path: String,
    head: String,
    body: Vec<u8>,
}

impl Seen {
    fn json(&self) -> Value {
        parse(&self.body, 32).expect("a JSON request")
    }

    /// Every value of a header, in order.
    fn header(&self, name: &str) -> Vec<&str> {
        self.head
            .lines()
            .filter_map(|line| line.split_once(": "))
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
            .collect()
    }
}

/// Serves scripted raw responses, one connection each.
struct Double {
    port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Double {
    async fn start(respond: impl Fn(&Seen) -> String + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let respond = Arc::new(respond);
        tokio::spawn({
            let seen = seen.clone();
            async move {
                loop {
                    let (stream, _) = listener.accept().await.unwrap();
                    let (seen, respond) = (seen.clone(), respond.clone());
                    tokio::spawn(async move {
                        let _ = serve(stream, &seen, &*respond).await;
                    });
                }
            }
        });
        Self { port, seen }
    }

    fn requests(&self, suffix: &str) -> Vec<Seen> {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .filter(|s| s.path.ends_with(suffix))
            .cloned()
            .collect()
    }
}

async fn serve(
    mut stream: TcpStream,
    seen: &Mutex<Vec<Seen>>,
    respond: &(dyn Fn(&Seen) -> String + Send + Sync),
) -> std::io::Result<()> {
    let mut raw = Vec::new();
    let head_end = loop {
        if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if stream.read_buf(&mut raw).await? == 0 {
            return Ok(());
        }
    };
    let mut request = Seen {
        head: String::from_utf8_lossy(&raw[..head_end]).into_owned(),
        path: String::new(),
        body: raw.split_off(head_end),
    };
    request.path = request.head.split(' ').nth(1).unwrap().to_string();
    let length: usize = request.header("content-length")[0].parse().unwrap();
    while request.body.len() < length {
        stream.read_buf(&mut request.body).await?;
    }
    let response = respond(&request);
    seen.lock().unwrap().push(request);
    if response == HANG {
        std::future::pending::<()>().await;
    }
    let response = match response.strip_prefix(SLOW) {
        Some(rest) => {
            tokio::time::sleep(Duration::from_millis(400)).await;
            rest
        }
        None => &response,
    };
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await?;
    // Let the client close first so that unread data never turns into a reset.
    let _ = stream.read_to_end(&mut Vec::new()).await;
    Ok(())
}

fn json(body: &str) -> String {
    let len = body.len();
    format!("HTTP/1.1 200 OK\r\ncontent-length: {len}\r\n\r\n{body}")
}

fn status(code: u16) -> String {
    format!("HTTP/1.1 {code} X\r\ncontent-length: 0\r\n\r\n")
}

fn pull_response(entries: &[String]) -> String {
    json(&format!(
        r#"{{"success":true,"result":{{"messages":[{}]}}}}"#,
        entries.join(",")
    ))
}

fn entry(id: &str, body: &str) -> String {
    typed_entry(id, "text", &to_canonical(&Value::str(body)))
}

fn typed_entry(id: &str, content_type: &str, raw_body: &str) -> String {
    format!(
        r#"{{"id":"{id}","lease_id":"lease-{id}","attempts":2,"metadata":{{"CF-Content-Type":"{content_type}"}},"body":{raw_body}}}"#
    )
}

fn signed(change: impl FnOnce(&mut Envelope)) -> String {
    let mut envelope = Envelope::open(FIXTURE.as_bytes(), &[KEY.into()])
        .ok()
        .unwrap();
    change(&mut envelope);
    envelope.mac = envelope.compute_mac(KEY.as_bytes());
    to_canonical(&envelope.to_value())
}

struct Scenario {
    pulls: Vec<String>,
    /// Shared by `ack` and `retry`.
    acks: Vec<String>,
    pushes: Vec<String>,
    lan: String,
    configure: fn(&mut Config),
    /// Stop once this many events of the kind were logged.
    until: (&'static str, usize),
    shut_down_after: Option<Duration>,
}

impl Default for Scenario {
    fn default() -> Self {
        Self {
            pulls: vec![pull_response(&[entry("m1", FIXTURE)])],
            acks: vec![],
            pushes: vec![],
            lan: OK.into(),
            configure: |_| (),
            until: ("terminal", 1),
            shut_down_after: None,
        }
    }
}

struct Observed {
    events: Vec<Value>,
    cloud: Double,
    lan: Double,
    drain: Duration,
}

impl Observed {
    fn all(&self, event: &str) -> Vec<&Value> {
        self.events
            .iter()
            .filter(|e| text(e, "event") == event)
            .collect()
    }

    /// The single terminal event as `(reason, push, action, lease, status, succeeded)`.
    fn terminal(&self) -> String {
        let events: Vec<_> = self.events.iter().filter(|e| is_terminal(e)).collect();
        assert_eq!(events.len(), 1, "{events:?}");
        [
            "failure_reason",
            "dlq_push_outcome",
            "lease_action",
            "lease_outcome",
            "target_status",
            "downstream_succeeded",
        ]
        .map(|name| text(events[0], name))
        .join(" ")
    }

    fn anomalies(&self) -> Vec<String> {
        self.all("ack_outcome_anomaly")
            .iter()
            .map(|e| text(e, "reason"))
            .collect()
    }

    fn retry_delay(&self) -> u64 {
        let requests = self.cloud.requests("/primary/messages/ack");
        let request = requests.last().unwrap().json();
        let Some(Value::Array(retries)) = get(request.as_object().unwrap(), "retries").cloned()
        else {
            panic!("no retries");
        };
        let retry = retries[0].as_object().unwrap();
        get(retry, "delay_seconds").unwrap().as_u64().unwrap()
    }
}

fn is_terminal(event: &Value) -> bool {
    ["delivery_completed", "poison_pill_dlq"].contains(&text(event, "event").as_str())
}

/// A field rendered without quotes; absent fields become `-`.
fn text(object: &Value, name: &str) -> String {
    match get(object.as_object().unwrap(), name) {
        None => "-".into(),
        Some(Value::Str(s)) => s.clone(),
        Some(other) => to_canonical(other),
    }
}

type Events = Arc<Mutex<Vec<Value>>>;

fn agent(cloud: &Double, lan: &Double, configure: fn(&mut Config)) -> (Arc<Agent>, Events) {
    let source = CONFIG
        .replace(
            "https://billing.lan.internal",
            &format!("http://127.0.0.1:{}", lan.port),
        )
        .replace(
            "[routes.billing-events]",
            "[routes.billing-events]\nallow_insecure_http = true",
        )
        .replace("synthetic-account", "account")
        .replace("synthetic-primary", "primary")
        .replace("synthetic-dlq", "dlq");
    let env = |name: &str| {
        Some(match name {
            "ENVELOPE_MAC_KEY" => KEY.to_string(),
            other => format!("value-of-{other}"),
        })
    };
    let baseline = Baseline {
        attempts_base: Some(AttemptsBase::One),
        push_result: Some(PushResult::Absent),
        max_supported_batch_size: Some(100),
        api_block_max_secs: Some(60),
        initial_delay_max_secs: Some(0),
        effective_delay: Some(EffectiveDelay::PerMessageOverrides),
        retry_convention: Some(RetryConvention::Redeliveries),
        ..Baseline::default()
    };
    let mut config = load(&source, &env, baseline).unwrap().config;
    config.queue.call_interval = Duration::from_millis(1);
    config.queue.poll_interval = Duration::from_millis(20);
    config.drain_timeout = Duration::from_millis(300);
    configure(&mut config);

    let events = Arc::new(Mutex::new(Vec::new()));
    let log = Log::new({
        let events = events.clone();
        Box::new(move |line| {
            events
                .lock()
                .unwrap()
                .push(parse(line.as_bytes(), 32).unwrap())
        })
    })
    .unwrap();
    let base = format!("http://127.0.0.1:{}/v4", cloud.port);
    let agent = Agent::new(config, &base, rustls::RootCertStore::empty(), log).unwrap();
    (Arc::new(agent), events)
}

async fn run(scenario: Scenario) -> Observed {
    let lan_response = scenario.lan;
    let lan = Double::start(move |_| lan_response.clone()).await;
    let queue = |responses: Vec<String>| Mutex::new(VecDeque::from(responses));
    let (pulls, acks, pushes) = (
        queue(scenario.pulls),
        queue(scenario.acks),
        queue(scenario.pushes),
    );
    let cloud = Double::start(move |request| {
        let scripted = match request.path.as_str() {
            "/v4/accounts/account/queues/primary/messages/pull" => &pulls,
            "/v4/accounts/account/queues/primary/messages/ack" => &acks,
            "/v4/accounts/account/queues/dlq/messages" => &pushes,
            other => panic!("unexpected path {other}"),
        };
        let next = scripted.lock().unwrap().pop_front();
        next.unwrap_or_else(|| match request.path.rsplit('/').next() {
            Some("pull") => pull_response(&[]),
            Some("ack") => json(r#"{"success":true,"result":{"ackCount":1,"retryCount":1}}"#),
            _ => json(r#"{"success":true}"#),
        })
    })
    .await;

    let (agent, events) = agent(&cloud, &lan, scenario.configure);
    let running = tokio::spawn(agent.clone().run());
    match scenario.shut_down_after {
        Some(delay) => tokio::time::sleep(delay).await,
        None => {
            let (kind, count) = scenario.until;
            let reached = || {
                let events = events.lock().unwrap();
                let matching = events
                    .iter()
                    .filter(|e| match kind {
                        "terminal" => is_terminal(e),
                        _ => text(e, "event") == kind,
                    })
                    .count();
                matching >= count
            };
            let wait = async {
                while !reached() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            let done = tokio::time::timeout(Duration::from_secs(10), wait).await;
            assert!(done.is_ok(), "{:?}", events.lock().unwrap());
        }
    }
    let shutdown = Instant::now();
    agent.shut_down();
    let drained = tokio::time::timeout(Duration::from_secs(5), running).await;
    drained.expect("drains in time").unwrap();
    let drain = shutdown.elapsed();

    let events = events.lock().unwrap().clone();
    for (i, event) in events.iter().enumerate() {
        assert_eq!(text(event, "event_seq"), (i + 1).to_string());
        let line = to_canonical(event);
        for secret in [KEY, "value-of", "lease-", "invoice", "evt_01", "\"mac\""] {
            assert!(!line.contains(secret), "{line}");
        }
    }
    Observed {
        events,
        cloud,
        lan,
        drain,
    }
}

#[tokio::test]
async fn delivers_with_policy_headers_and_acknowledges() {
    let envelope = signed(|e| {
        e.headers.insert("x-tenant".into(), "from-caller".into());
        e.headers.insert("x-not-allowed".into(), "v".into());
        e.body = vec![0, 255, 13, 10];
    });
    let observed = run(Scenario {
        pulls: vec![pull_response(&[entry("m1", &envelope)])],
        ..Scenario::default()
    })
    .await;
    assert_eq!(observed.terminal(), "null null ack confirmed 200 true");
    let requests = observed.lan.requests("/hooks");
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert!(request.head.starts_with("POST /hooks HTTP/1.1\r\n"));
    assert_eq!(request.body, [0, 255, 13, 10]);
    for (name, values) in [
        ("x-event-type", &["invoice.paid"][..]),
        ("x-tenant", &["value-of-BILLING_TENANT"]),
        ("authorization", &["value-of-BILLING_AUTHORIZATION"]),
        ("x-not-allowed", &[]),
        ("idempotency-key", &["evt_01JXYZ987654321"]),
        (
            "x-arcana-delivery-id",
            &["01a2c43f-1c7b-7a1c-8f2d-4b2c8e6f0a12"],
        ),
        ("content-type", &["application/json; charset=utf-8"]),
        ("content-length", &["4"]),
    ] {
        assert_eq!(request.header(name), values, "{name}");
    }
    assert_eq!(request.header("host").len(), 1);

    let pull = &observed.cloud.requests("/pull")[0];
    assert_eq!(
        pull.body,
        br#"{"batch_size":8,"visibility_timeout_ms":120000}"#
    );
    assert_eq!(
        pull.header("authorization"),
        ["Bearer value-of-QUEUE_API_TOKEN"]
    );
    let acks = observed.cloud.requests("/ack");
    assert_eq!(acks.len(), 1);
    assert_eq!(
        acks[0].body,
        br#"{"acks":[{"lease_id":"lease-m1"}],"retries":[]}"#
    );
    let started = &observed.events[0];
    assert_eq!(text(started, "event"), "process_started");
    assert_eq!(
        text(observed.all("health_changed")[0], "reason"),
        "startup_pull_ok"
    );
    let terminal = observed.all("delivery_completed")[0];
    assert_eq!(text(terminal, "attempt"), "2");
    assert_eq!(text(terminal, "final_attempt"), "false");
}

#[tokio::test]
async fn idempotency_key_and_conflicts_follow_route_policy() {
    let observed = run(Scenario {
        lan: status(409),
        configure: |c| {
            let route = c.routes.get_mut("billing-events").unwrap();
            route.treat_409_as_success = true;
            route.idempotency_header = None;
        },
        ..Scenario::default()
    })
    .await;
    assert_eq!(observed.terminal(), "null null ack confirmed 409 true");
    let request = &observed.lan.requests("/hooks")[0];
    assert!(request.header("idempotency-key").is_empty());
    assert_eq!(request.header("x-arcana-delivery-id").len(), 1);
}

#[tokio::test]
async fn classifies_downstream_outcomes() {
    let huge_header = format!("HTTP/1.1 200 OK\r\nx: {}\r\n\r\n", "a".repeat(200_000));
    let permanent =
        |reason: &str, code: u16| format!("{reason} confirmed ack confirmed {code} false");
    let transient =
        |reason: &str, code: &str| format!("{reason} null retry confirmed {code} false");
    let network = transient("downstream_network_error", "null");
    let mut scenarios = tokio::task::JoinSet::new();
    for (lan, expected) in [
        (status(204), "null null ack confirmed 204 true".into()),
        // The body is announced but never sent, so success cannot depend on it.
        (
            "HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n".into(),
            "null null ack confirmed 200 true".into(),
        ),
        (
            format!("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early\r\n\r\n{OK}"),
            "null null ack confirmed 200 true".into(),
        ),
        (status(302), permanent("downstream_redirect_3xx", 302)),
        (status(409), permanent("downstream_409", 409)),
        (status(400), permanent("downstream_permanent_4xx", 400)),
        (status(401), permanent("downstream_permanent_4xx", 401)),
        (status(408), transient("downstream_transient_4xx", "408")),
        (status(425), transient("downstream_transient_4xx", "425")),
        (status(429), transient("downstream_transient_4xx", "429")),
        (status(500), transient("downstream_5xx", "500")),
        (status(600), network.clone()),
        (status(99), network.clone()),
        (
            "HTTP/1.1 101 X\r\nconnection: upgrade\r\nupgrade: x\r\n\r\n".into(),
            network.clone(),
        ),
        ("HTTP/1.1 100 Continue\r\n\r\n".into(), network.clone()),
        ("garbage\r\n\r\n".into(), network.clone()),
        (String::new(), network.clone()),
        (huge_header, network.clone()),
        (HANG.into(), transient("downstream_timeout", "null")),
    ] {
        scenarios.spawn(async move {
            let label = lan.chars().take(40).collect::<String>();
            let observed = run(Scenario {
                lan,
                configure: |c| {
                    c.routes.get_mut("billing-events").unwrap().timeout = Duration::from_secs(1);
                },
                ..Scenario::default()
            })
            .await;
            assert_eq!(observed.terminal(), expected, "{label}");
            assert_eq!(observed.lan.requests("").len(), 1, "{label}");
            let pushes = observed.cloud.requests("/dlq/messages").len();
            assert_eq!(
                pushes,
                usize::from(expected.contains("confirmed ack")),
                "{label}"
            );
        });
    }
    scenarios.join_all().await;
}

#[tokio::test]
async fn retry_delay_honors_a_clamped_retry_after() {
    for (retry_after, delays) in [
        ("retry-after: 700\r\n", 700..=700),
        ("retry-after: 999999\r\n", 3_600..=3_600),
        // Attempt 2 backs off for 10..=20 seconds.
        ("retry-after: 0\r\n", 10..=20),
        ("retry-after: 700\r\nretry-after: 700\r\n", 10..=20),
        ("retry-after: 700, 700\r\n", 10..=20),
        ("", 10..=20),
    ] {
        let observed = run(Scenario {
            lan: format!("HTTP/1.1 503 X\r\n{retry_after}content-length: 0\r\n\r\n"),
            ..Scenario::default()
        })
        .await;
        let delay = observed.retry_delay();
        assert!(delays.contains(&delay), "{retry_after}: {delay}");
    }
}

#[tokio::test]
async fn poison_messages_reach_the_dlq_without_a_downstream_call() {
    let forged = FIXTURE.replace("evt_01", "evt_02");
    let oversized = signed(|e| e.content_type = Some(format!("a/{}", "b".repeat(1_023))));
    let unknown_route = signed(|e| e.route_id = "missing".into());
    for (entry, reason, semantic, route_id) in [
        (entry("m1", "not json"), "malformed_envelope", false, "null"),
        (
            entry("m1", &FIXTURE.replace("\"version\":1", "\"version\":2")),
            "unknown_version",
            false,
            "null",
        ),
        (
            entry("m1", &oversized),
            "envelope_policy_violation",
            true,
            "billing-events",
        ),
        (
            entry("m1", &forged),
            "invalid_envelope_mac",
            false,
            "billing-events",
        ),
        (
            entry("m1", &unknown_route),
            "unknown_route",
            true,
            "missing",
        ),
        (
            typed_entry("m1", "json", "\"e30=\""),
            "malformed_envelope",
            false,
            "null",
        ),
    ] {
        let observed = run(Scenario {
            pulls: vec![pull_response(&[entry])],
            ..Scenario::default()
        })
        .await;
        assert_eq!(
            observed.terminal(),
            format!("{reason} confirmed ack confirmed - -")
        );
        let event = observed.all("poison_pill_dlq")[0];
        assert_eq!(text(event, "route_id"), route_id);
        assert!(observed.lan.requests("").is_empty());
        let push = observed.cloud.requests("/dlq/messages")[0].json();
        assert_eq!(text(&push, "content_type"), "text");
        let record = parse(text(&push, "body").as_bytes(), 33).unwrap();
        assert_eq!(text(&record, "failure_reason"), reason);
        assert_eq!(text(&record, "original_queue_message_id"), "m1");
        assert_eq!(text(&record, "envelope") != "null", semantic, "{reason}");
        assert_eq!(
            text(&record, "raw_body_base64") == "null",
            semantic,
            "{reason}"
        );
    }
}

#[tokio::test]
async fn dlq_push_failures_never_acknowledge() {
    let mut scenarios = tokio::task::JoinSet::new();
    let truncated = "HTTP/1.1 200 OK\r\ncontent-length: 99\r\n\r\n{".to_string();
    for (pushes, outcome, action, calls, reasons) in [
        (
            vec![status(503)],
            "confirmed",
            "ack",
            2,
            "queue_server_error",
        ),
        (
            vec![status(503), status(429)],
            "ambiguous",
            "retry",
            2,
            "queue_server_error queue_rate_limited",
        ),
        (
            vec![status(429), status(404)],
            "failed",
            "retry",
            2,
            "queue_rate_limited queue_unexpected_4xx",
        ),
        (vec![status(403)], "failed", "retry", 1, "queue_auth_failed"),
        (
            vec![status(404)],
            "failed",
            "retry",
            1,
            "queue_unexpected_4xx",
        ),
        (
            vec![status(201)],
            "ambiguous",
            "retry",
            1,
            "queue_invalid_response",
        ),
        (
            vec![status(302)],
            "ambiguous",
            "retry",
            1,
            "queue_invalid_response",
        ),
        (
            vec![json(r#"{"success":false}"#)],
            "failed",
            "retry",
            1,
            "queue_app_error",
        ),
        // This baseline expects no `result` member.
        (
            vec![json(r#"{"success":true,"result":{}}"#)],
            "ambiguous",
            "retry",
            1,
            "queue_invalid_response",
        ),
        (
            vec![json(r#"{"success":true,"success":true}"#)],
            "ambiguous",
            "retry",
            1,
            "queue_invalid_response",
        ),
        (
            vec![truncated],
            "ambiguous",
            "retry",
            1,
            "queue_transport_error",
        ),
        (
            vec![String::new()],
            "ambiguous",
            "retry",
            1,
            "queue_transport_error",
        ),
    ] {
        scenarios.spawn(async move {
            let label = format!("{pushes:?}");
            let observed = run(Scenario {
                pushes,
                lan: status(400),
                ..Scenario::default()
            })
            .await;
            assert_eq!(
                observed.terminal(),
                format!("downstream_permanent_4xx {outcome} {action} confirmed 400 false"),
                "{label}"
            );
            assert_eq!(
                observed.cloud.requests("/dlq/messages").len(),
                calls,
                "{label}"
            );
            let errors: Vec<_> = observed
                .all("queue_api_error")
                .iter()
                .map(|e| text(e, "failure_reason"))
                .collect();
            assert_eq!(errors.join(" "), reasons, "{label}");
            let ambiguous = observed.anomalies() == ["push_ambiguous"];
            assert_eq!(ambiguous, outcome == "ambiguous", "{label}");
        });
    }
    scenarios.join_all().await;
}

#[tokio::test]
async fn lease_operation_failures() {
    let result = |fields: &str| json(&format!(r#"{{"success":true,"result":{{{fields}}}}}"#));
    let mut scenarios = tokio::task::JoinSet::new();
    for (acks, lease, anomaly, calls) in [
        (vec![status(500)], "confirmed", None, 2),
        (
            vec![status(500), status(500)],
            "unresolved",
            Some("lease_unresolved"),
            2,
        ),
        (
            vec![status(429), String::new()],
            "ambiguous",
            Some("ack_ambiguous"),
            2,
        ),
        (vec![status(404)], "unresolved", Some("lease_unresolved"), 1),
        (vec![status(401)], "unresolved", Some("lease_unresolved"), 1),
        (vec![result("")], "unresolved", Some("lease_unresolved"), 1),
        (
            vec![result(r#""ackCount":"1""#)],
            "unresolved",
            Some("lease_unresolved"),
            1,
        ),
        (
            vec![result(r#""ackCount":1,"warnings":{}"#)],
            "unresolved",
            Some("lease_unresolved"),
            1,
        ),
        (
            vec![result(r#""ackCount":1,"warnings":[]"#)],
            "confirmed",
            None,
            1,
        ),
        (
            vec![result(r#""ackCount":0"#)],
            "ambiguous",
            Some("ack_partial_or_warning"),
            1,
        ),
        (
            vec![result(r#""ackCount":2"#)],
            "ambiguous",
            Some("ack_partial_or_warning"),
            1,
        ),
        (
            vec![result(r#""ackCount":1,"warnings":["w"]"#)],
            "ambiguous",
            Some("ack_partial_or_warning"),
            1,
        ),
    ] {
        scenarios.spawn(async move {
            let label = format!("{acks:?}");
            let observed = run(Scenario {
                acks,
                ..Scenario::default()
            })
            .await;
            // A successful delivery is never reported as failed or retried.
            let expected = format!("null null ack {lease} 200 true");
            assert_eq!(observed.terminal(), expected, "{label}");
            assert_eq!(observed.anomalies(), Vec::from_iter(anomaly), "{label}");
            assert_eq!(observed.cloud.requests("/ack").len(), calls, "{label}");
        });
    }
    scenarios.join_all().await;
}

#[tokio::test]
async fn lease_auth_failure_stops_pulling_until_restart() {
    let observed = run(Scenario {
        pulls: vec![
            pull_response(&[entry("m1", FIXTURE)]),
            pull_response(&[entry("m2", FIXTURE)]),
        ],
        acks: vec![status(403)],
        configure: |c| c.max_concurrency = 1,
        shut_down_after: Some(Duration::from_millis(500)),
        ..Scenario::default()
    })
    .await;
    assert_eq!(observed.terminal(), "null null ack unresolved 200 true");
    // The second message was never pulled although it was waiting.
    assert_eq!(observed.cloud.requests("/pull").len(), 1);
    let health = observed.all("health_changed");
    assert_eq!(
        text(health.last().unwrap(), "reason"),
        "primary_ack_auth_failed"
    );
}

#[tokio::test]
async fn invalid_pull_entries_are_isolated() {
    let shared = |id: &str| entry(id, FIXTURE).replace(&format!("lease-{id}"), "lease-shared");
    let duplicate_key = entry("d", FIXTURE).replacen("{", "{\"lease_id\":\"lease-x\",", 1);
    let observed = run(Scenario {
        pulls: vec![pull_response(&[
            entry("ok1", FIXTURE),
            typed_entry("surrogate", "text", r#""\ud800""#),
            typed_entry("null", "text", "null"),
            typed_entry("b64", "bytes", "\"e30\""),
            typed_entry("v8", "v8", "\"e30=\""),
            shared("s1"),
            shared("s2"),
            entry("ok2", FIXTURE),
        ])],
        until: ("terminal", 2),
        ..Scenario::default()
    })
    .await;
    let errors = observed.all("queue_api_error");
    assert_eq!(errors.len(), 6);
    assert!(errors.iter().all(|e| text(e, "scope") == "entry"));
    assert_eq!(text(errors[0], "queue_message_id"), "surrogate");
    assert_eq!(observed.cloud.requests("/ack").len(), 2);

    // The lease of an entry with duplicate keys still poisons the entry that shares it.
    let holder = entry("h", FIXTURE).replace("lease-h", "lease-x");
    let observed = run(Scenario {
        pulls: vec![pull_response(&[duplicate_key, holder])],
        until: ("queue_api_error", 3),
        ..Scenario::default()
    })
    .await;
    let scopes: Vec<_> = observed
        .all("queue_api_error")
        .iter()
        .map(|e| text(e, "scope"))
        .collect();
    assert_eq!(scopes, ["entry", "entry", "operation"]);
    assert!(observed.lan.requests("").is_empty());
}

#[tokio::test]
async fn invalid_pull_responses_dispatch_nothing_and_back_off() {
    let nested = |depth: usize| {
        json(&format!(
            r#"{{"success":true,"result":{{"messages":[]}},"x":{}{}}}"#,
            "[".repeat(depth - 1),
            "]".repeat(depth - 1)
        ))
    };
    let too_many = vec![entry("m", FIXTURE); 9];
    let mut scenarios = tokio::task::JoinSet::new();
    for (response, reason) in [
        (json("[]"), "queue_invalid_response"),
        (json("{\"success\":1}"), "queue_invalid_response"),
        (json("{\"success\":true}"), "queue_invalid_response"),
        (json("{\"success\":false,\"result\":1}"), "queue_app_error"),
        (nested(128), "queue_invalid_response"),
        (pull_response(&too_many), "queue_invalid_response"),
        (json(&" ".repeat(7_000_000)), "queue_invalid_response"),
        (status(403), "queue_auth_failed"),
        (status(429), "queue_rate_limited"),
        (status(503), "queue_server_error"),
        (status(404), "queue_unexpected_4xx"),
        (String::new(), "queue_transport_error"),
    ] {
        scenarios.spawn(async move {
            let observed = run(Scenario {
                pulls: vec![response, pull_response(&[entry("m1", FIXTURE)])],
                ..Scenario::default()
            })
            .await;
            let errors = observed.all("queue_api_error");
            assert_eq!(errors.len(), 1);
            assert_eq!(text(errors[0], "failure_reason"), reason);
            assert_eq!(text(errors[0], "backoff_secs"), "1");
            assert_eq!(observed.terminal(), "null null ack confirmed 200 true");
        });
    }
    scenarios.join_all().await;
    let accepted = run(Scenario {
        pulls: vec![nested(127), pull_response(&[entry("m1", FIXTURE)])],
        ..Scenario::default()
    })
    .await;
    assert!(accepted.all("queue_api_error").is_empty());
}

#[tokio::test]
async fn insufficient_lease_retries_or_abandons_without_dispatching() {
    for (lease_secs, expected, anomalies) in [
        (
            54,
            "lease_budget_insufficient null retry confirmed null null",
            vec![],
        ),
        (
            9,
            "lease_budget_insufficient null none skipped null null",
            vec!["lease_budget_exhausted"],
        ),
    ] {
        let observed = run(Scenario {
            configure: if lease_secs == 54 {
                |c| c.queue.visibility_timeout = Duration::from_secs(54)
            } else {
                |c| c.queue.visibility_timeout = Duration::from_secs(9)
            },
            ..Scenario::default()
        })
        .await;
        assert_eq!(observed.terminal(), expected);
        assert_eq!(observed.anomalies(), anomalies);
        assert!(observed.lan.requests("").is_empty());
    }
}

#[tokio::test]
async fn success_with_an_exhausted_lease_is_not_retried() {
    let observed = run(Scenario {
        configure: |c| {
            // Leaves enough lease to dispatch but not for the acknowledgment.
            c.ack_margin = Duration::ZERO;
            c.queue.visibility_timeout = Duration::from_secs(5);
            c.routes.get_mut("billing-events").unwrap().timeout = Duration::from_secs(1);
        },
        ..Scenario::default()
    })
    .await;
    assert_eq!(observed.terminal(), "null null none skipped 200 true");
    assert_eq!(observed.anomalies(), ["lease_budget_exhausted"]);
    assert!(observed.cloud.requests("/ack").is_empty());
}

#[tokio::test]
async fn shutdown_interrupts_a_hanging_dispatch_at_the_deadline() {
    let observed = run(Scenario {
        lan: HANG.into(),
        shut_down_after: Some(Duration::from_millis(200)),
        ..Scenario::default()
    })
    .await;
    assert_eq!(
        observed.terminal(),
        "shutdown_drain null none skipped null null"
    );
    assert!(observed.cloud.requests("/ack").is_empty());
    assert!(
        observed.drain >= Duration::from_millis(300),
        "{:?}",
        observed.drain
    );
    assert!(
        observed.drain < Duration::from_millis(1_500),
        "{:?}",
        observed.drain
    );
}

#[tokio::test]
async fn shutdown_deadline_cancels_an_in_flight_push_as_ambiguous() {
    let observed = run(Scenario {
        lan: status(400),
        pushes: vec![HANG.into()],
        // Budgets must fit inside the drain window for the push to start at all.
        configure: |c| c.queue.api_timeout = Duration::from_millis(100),
        ..Scenario::default()
    })
    .await;
    // The push times out on its own first: transmitted, therefore ambiguous and never repeated.
    assert_eq!(
        observed.terminal(),
        "downstream_permanent_4xx ambiguous retry confirmed 400 false"
    );
    assert_eq!(observed.cloud.requests("/dlq/messages").len(), 1);

    let observed = run(Scenario {
        lan: status(400),
        pushes: vec![HANG.into()],
        shut_down_after: Some(Duration::from_millis(200)),
        ..Scenario::default()
    })
    .await;
    assert_eq!(
        observed.terminal(),
        "downstream_permanent_4xx ambiguous none skipped 400 false"
    );
    assert_eq!(observed.anomalies(), ["push_ambiguous"]);
    assert!(observed.cloud.requests("/ack").is_empty());
}

#[tokio::test]
async fn shutdown_deadline_cancels_an_in_flight_acknowledgment() {
    let observed = run(Scenario {
        acks: vec![HANG.into()],
        shut_down_after: Some(Duration::from_millis(200)),
        ..Scenario::default()
    })
    .await;
    assert_eq!(observed.terminal(), "null null ack ambiguous 200 true");
    assert_eq!(observed.anomalies(), ["ack_ambiguous"]);
}

#[tokio::test]
async fn shutdown_drops_a_disposition_retry_that_no_longer_fits() {
    let observed = run(Scenario {
        acks: vec![status(500)],
        shut_down_after: Some(Duration::from_millis(300)),
        ..Scenario::default()
    })
    .await;
    // The first call was initiated, so its outcome stands.
    assert_eq!(observed.terminal(), "null null ack unresolved 200 true");
    assert_eq!(observed.anomalies(), ["lease_unresolved"]);
    assert_eq!(observed.cloud.requests("/ack").len(), 1);
}

#[tokio::test]
async fn success_during_shutdown_without_budget_for_the_acknowledgment() {
    // The LAN answers after shutdown began, when the drain window cannot fit a 10 s call.
    let observed = run(Scenario {
        lan: format!("{SLOW}{OK}"),
        shut_down_after: Some(Duration::from_millis(200)),
        ..Scenario::default()
    })
    .await;
    assert_eq!(
        observed.terminal(),
        "shutdown_drain null none skipped 200 true"
    );
    assert_eq!(observed.anomalies(), ["lease_budget_exhausted"]);
    assert!(observed.cloud.requests("/ack").is_empty());
}

#[tokio::test]
async fn untouched_messages_yield_to_shutdown_and_auth_stop() {
    let forged = FIXTURE.replace("evt_01", "evt_02");
    for payload in [FIXTURE, &forged] {
        for (auth_stop, expected, calls) in [
            (false, "shutdown_drain null retry confirmed null null", 1),
            // Auth-stop takes precedence over a simultaneous shutdown.
            (true, "auth_stop_abandoned null none skipped null null", 0),
        ] {
            let lan = Double::start(|_| OK.into()).await;
            let cloud =
                Double::start(|_| json(r#"{"success":true,"result":{"retryCount":1}}"#)).await;
            let (agent, events) = agent(&cloud, &lan, |c| {
                c.queue.api_timeout = Duration::from_millis(100);
            });
            agent.shut_down();
            if auth_stop {
                agent.control.stop_for_auth();
            }
            let message = Message {
                id: "m1".into(),
                lease_id: "lease-m1".into(),
                attempt: 1,
                payload: Payload::Text(payload.into()),
            };
            agent.deliver(message, tokio::time::Instant::now()).await;
            let observed = Observed {
                events: events.lock().unwrap().clone(),
                cloud,
                lan,
                drain: Duration::ZERO,
            };
            assert_eq!(observed.terminal(), expected);
            assert_eq!(observed.cloud.requests("/ack").len(), calls);
            assert!(observed.cloud.requests("/dlq/messages").is_empty());
            assert!(observed.lan.requests("").is_empty());
        }
    }
}
