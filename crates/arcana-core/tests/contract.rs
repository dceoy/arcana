//! Envelope and DLQ contracts, anchored on the committed signed fixtures.

use arcana_core::dlq::{record, Failure, MAX_RECORD_BYTES};
use arcana_core::envelope::{Envelope, MAX_BODY_BYTES, MAX_ENVELOPE_BYTES};
use arcana_core::json::{get, parse, to_canonical, Value};
use arcana_core::reason::Reason;

/// Synthetic key that signed `fixtures/*.json`.
const KEY: &str = "synthetic-test-envelope-mac-key-v1";
const ENVELOPE: &str = include_str!("../../../fixtures/envelope.v1.json");
const DLQ_RECORD: &str = include_str!("../../../fixtures/dlq_record.v1.json");

fn keys() -> Vec<String> {
    vec!["another-active-key".into(), KEY.into()]
}

fn fixture() -> Envelope {
    Envelope::open(ENVELOPE.as_bytes(), &keys()).ok().unwrap()
}

fn signed(change: impl FnOnce(&mut Envelope)) -> String {
    let mut envelope = fixture();
    change(&mut envelope);
    envelope.mac = envelope.compute_mac(KEY.as_bytes());
    to_canonical(&envelope.to_value())
}

fn refusal(text: &[u8]) -> Option<(Reason, bool)> {
    Envelope::open(text, &keys())
        .err()
        .map(|r| (r.reason, r.mac_valid))
}

fn failure(reason: Reason) -> Failure<'static> {
    Failure {
        reason,
        failed_at: "2026-12-30T00:01:00.000Z".into(),
        attempts: 1,
        target_status: (reason == Reason::DownstreamPermanent4xx).then_some(400),
        queue_message_id: "1ad27d24c83de78953da635dc2ea208f",
    }
}

#[test]
fn fixtures_round_trip_byte_for_byte() {
    let envelope = fixture();
    assert_eq!(envelope.body, br#"{"invoice_id":"123"}"#);
    assert_eq!(to_canonical(&envelope.to_value()), ENVELOPE.trim_end());
    let failure = failure(Reason::DownstreamPermanent4xx);
    assert_eq!(
        record(&failure, Some(&envelope), ENVELOPE.trim_end().as_bytes()),
        DLQ_RECORD.trim_end()
    );
}

#[test]
fn any_active_key_opens_and_every_field_is_authenticated() {
    assert!(Envelope::open(ENVELOPE.as_bytes(), &[KEY.into()]).is_ok());
    assert!(Envelope::open(ENVELOPE.as_bytes(), &["wrong".into()]).is_err());
    for (from, to) in [
        ("4b2c8e6f0a12", "4b2c8e6f0a13"),
        ("billing-events", "billing-event2"),
        ("evt_01", "evt_02"),
        ("charset=utf-8", "charset=utf-9"),
        ("\"application/json; charset=utf-8\"", "null"),
        ("x-event-type", "x-event-typf"),
        ("invoice.paid", "invoice.void"),
        ("MTIzIn0=", "MTI0In0="),
        ("\"mac\":\"c", "\"mac\":\"d"),
    ] {
        let tampered = ENVELOPE.replacen(from, to, 1);
        assert_ne!(tampered, ENVELOPE, "{from}");
        assert_eq!(
            refusal(tampered.as_bytes()),
            Some((Reason::InvalidEnvelopeMac, false)),
            "{from}"
        );
    }
}

#[test]
fn malformed_and_unknown_versions() {
    use Reason::{MalformedEnvelope, UnknownVersion};
    for (from, to, reason) in [
        ("\"version\":1", "\"version\":2", UnknownVersion),
        ("\"version\":1", "\"version\":2,\"new\":{}", UnknownVersion),
        ("\"version\":1", "\"version\":1.0", MalformedEnvelope),
        ("\"version\":1", "\"version\":\"1\"", MalformedEnvelope),
        (
            "\"version\":1",
            "\"version\":2,\"n\":18446744073709551616",
            MalformedEnvelope,
        ),
        (
            "\"version\":1",
            "\"version\":1,\"v\\u0065rsion\":2",
            MalformedEnvelope,
        ),
        (",\"version\":1", "", MalformedEnvelope),
        (
            "\"version\":1",
            "\"version\":1,\"extra\":null",
            MalformedEnvelope,
        ),
        ("invoice.paid", "\\ud800", MalformedEnvelope),
        ("invoice.paid", "caf\u{e9}", MalformedEnvelope),
        ("x-event-type", "X-Event-Type", MalformedEnvelope),
        ("00:00:00.123Z", "00:00:00.124Z", MalformedEnvelope),
        ("-7a1c-", "-4a1c-", MalformedEnvelope),
        ("billing-events", "Billing", MalformedEnvelope),
        ("evt_01", "evt,01", MalformedEnvelope),
        ("application/json;", "application;", MalformedEnvelope),
        ("MTIzIn0=", "MTIzIn0", MalformedEnvelope),
        ("MTIzIn0=", "MTIzIn1=", MalformedEnvelope),
        ("c8312cdf", "C8312CDF", MalformedEnvelope),
        (
            "{\"x-event-type\":\"invoice.paid\"}",
            "[]",
            MalformedEnvelope,
        ),
    ] {
        let text = ENVELOPE.replacen(from, to, 1);
        assert_ne!(text, ENVELOPE, "{from}");
        assert_eq!(refusal(text.as_bytes()), Some((reason, false)), "{to}");
    }
    let too_deep = "[".repeat(33) + &"]".repeat(33);
    for text in [&b"\xff"[..], b"[]", b"", too_deep.as_bytes()] {
        assert_eq!(refusal(text), Some((MalformedEnvelope, false)));
    }
}

#[test]
fn policy_limits_precede_the_mac_verdict_but_report_it() {
    let headers = |count: usize, len: usize| {
        move |e: &mut Envelope| {
            e.headers = (0..count)
                .map(|i| (format!("x{i:03}"), "v".repeat(len)))
                .collect();
        }
    };
    let content_type = |len: usize| {
        move |e: &mut Envelope| e.content_type = Some(format!("a/{}", "b".repeat(len - 2)))
    };
    assert_eq!(refusal(signed(content_type(1_024)).as_bytes()), None);
    assert_eq!(refusal(signed(headers(64, 124)).as_bytes()), None);
    assert_eq!(
        refusal(signed(|e| e.body = vec![0; MAX_BODY_BYTES]).as_bytes()),
        None
    );
    let padded = format!("{ENVELOPE}{}", " ".repeat(MAX_ENVELOPE_BYTES));
    for text in [
        signed(content_type(1_025)),
        signed(headers(65, 1)),
        signed(headers(64, 125)),
        signed(|e| e.body = vec![0; MAX_BODY_BYTES + 1]),
        padded,
    ] {
        assert_eq!(
            refusal(text.as_bytes()),
            Some((Reason::EnvelopePolicyViolation, true))
        );
        let forged = text.replacen("evt_01", "evt_02", 1);
        assert_eq!(
            refusal(forged.as_bytes()),
            Some((Reason::EnvelopePolicyViolation, false))
        );
    }
}

#[test]
fn dlq_records_preserve_what_fits() {
    let field = |record: &str, name: &str| {
        let value = parse(record.as_bytes(), 33).unwrap();
        get(value.as_object().unwrap(), name).unwrap().clone()
    };
    // The largest accepted envelope keeps its semantic form.
    let largest = signed(|e| {
        e.body = vec![0; MAX_BODY_BYTES];
        e.headers = [("x".to_string(), "\\".repeat(4_800))].into();
    });
    assert!(
        (114_000..=MAX_ENVELOPE_BYTES).contains(&largest.len()),
        "{}",
        largest.len()
    );
    let envelope = Envelope::open(largest.as_bytes(), &keys()).ok().unwrap();
    let reason = Reason::DownstreamRequestBuildError;
    let kept = record(&failure(reason), Some(&envelope), largest.as_bytes());
    assert!(kept.len() <= MAX_RECORD_BYTES);
    assert!(field(&kept, "envelope").as_object().is_some());
    assert_eq!(field(&kept, "raw_body_base64"), Value::Null);

    for (size, truncated, base64_len) in [
        (0, false, 0),
        (90_000, false, 120_000),
        (94_000, false, 125_336),
        (94_500, true, 120_000),
        (128_000, true, 120_000),
    ] {
        let payload = vec![b'x'; size];
        let raw = record(&failure(Reason::MalformedEnvelope), None, &payload);
        assert!(raw.len() <= MAX_RECORD_BYTES);
        assert_eq!(field(&raw, "envelope"), Value::Null);
        assert_eq!(field(&raw, "raw_body_truncated"), Value::Bool(truncated));
        assert_eq!(field(&raw, "original_size_bytes"), Value::Int(size as i128));
        assert_eq!(
            field(&raw, "raw_body_base64").as_str().unwrap().len(),
            base64_len
        );
        assert_eq!(
            field(&raw, "raw_body_sha256").as_str().unwrap(),
            arcana_core::auth::sha256_hex(&payload)
        );
    }
}
