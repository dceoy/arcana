//! `agent.toml` validation and platform baseline gating.

use arcana_agent::baseline::{
    AttemptsBase, Baseline, EffectiveDelay, PushResult, RetryConvention, FROZEN,
};
use arcana_agent::config::{load, Loaded};

const VALID: &str = include_str!("../../../fixtures/agent.ci.toml");

const BASELINE: Baseline = Baseline {
    attempts_base: Some(AttemptsBase::One),
    push_result: Some(PushResult::Absent),
    max_supported_batch_size: Some(100),
    api_block_max_secs: Some(60),
    initial_delay_max_secs: Some(0),
    effective_delay: Some(EffectiveDelay::PerMessageOverrides),
    retry_convention: Some(RetryConvention::Redeliveries),
    terminal_delay: Some(false),
    extra_deliveries: Some(0),
    extra_delays: Some(0),
};

fn env(name: &str) -> Option<String> {
    Some(match name {
        "PADDED" => " padded".into(),
        "EMPTY" => String::new(),
        "LONG" => "v".repeat(4_097),
        "BIG_A" | "BIG_B" | "BIG_C" | "BIG_D" | "BIG_E" => "v".repeat(4_000),
        "MISSING" => return None,
        _ => format!("secret-{}", name.to_lowercase()),
    })
}

fn error(source: &str, baseline: Baseline) -> Option<String> {
    load(source, &env, baseline).err()
}

#[test]
fn valid_config_gets_defaults() {
    let Loaded { config, warnings } = load(VALID, &env, BASELINE).unwrap();
    assert!(warnings.is_empty());
    assert_eq!(config.queue.batch_size, 10);
    assert_eq!(config.queue.call_interval.as_millis(), 625);
    let route = &config.routes["billing-events"];
    assert_eq!(
        route.idempotency_header.as_ref().unwrap(),
        "idempotency-key"
    );
    let small = Baseline {
        max_supported_batch_size: Some(4),
        ..BASELINE
    };
    assert_eq!(load(VALID, &env, small).unwrap().config.queue.batch_size, 4);
}

#[test]
fn static_errors_precede_the_baseline_gate() {
    assert!(error(VALID, FROZEN)
        .unwrap()
        .starts_with("Gate A baseline is incomplete"));
    let invalid = VALID.replace("max_retries = 10", "max_retries = 0");
    assert!(error(&invalid, FROZEN)
        .unwrap()
        .starts_with("queue.max_retries"));
}

#[test]
fn each_blocker_is_required() {
    for (baseline, name) in [
        (
            Baseline {
                attempts_base: None,
                ..BASELINE
            },
            "attempts_base",
        ),
        (
            Baseline {
                push_result: None,
                ..BASELINE
            },
            "push_result",
        ),
        (
            Baseline {
                max_supported_batch_size: None,
                ..BASELINE
            },
            "max_supported_batch_size",
        ),
        (
            Baseline {
                api_block_max_secs: None,
                ..BASELINE
            },
            "api_block_max_secs",
        ),
        (
            Baseline {
                initial_delay_max_secs: None,
                ..BASELINE
            },
            "initial_delay_max_secs",
        ),
        (
            Baseline {
                effective_delay: None,
                ..BASELINE
            },
            "effective_delay",
        ),
    ] {
        assert!(error(VALID, baseline).unwrap().ends_with(name));
    }
}

#[test]
fn retention_must_strictly_exceed_the_full_retry_budget() {
    let with_retention = |secs: u64| {
        VALID.replace(
            "retention_secs = 345600",
            &format!("retention_secs = {secs}"),
        )
    };
    let unknown = Baseline {
        retry_convention: None,
        terminal_delay: None,
        extra_deliveries: None,
        extra_delays: None,
        ..BASELINE
    };
    for (baseline, budget) in [
        // 10 delays * 3600 + 11 deliveries * 120 + 3600
        (BASELINE, 40_920),
        (
            Baseline {
                initial_delay_max_secs: Some(7),
                ..BASELINE
            },
            40_927,
        ),
        (
            Baseline {
                extra_deliveries: Some(1),
                extra_delays: Some(2),
                ..BASELINE
            },
            48_240,
        ),
        // An unknown terminal delay is charged as one more delay.
        (unknown, 44_520),
    ] {
        let failure = error(&with_retention(budget), baseline).unwrap();
        assert!(failure.starts_with("queue.message_retention_secs"));
        let loaded = load(&with_retention(budget + 1), &env, baseline).unwrap();
        let is_nominal = baseline.retry_convention.is_none();
        assert_eq!(loaded.warnings.len(), usize::from(is_nominal));
    }
}

#[test]
fn invalid_configs_name_the_field_but_not_the_value() {
    let queue = "account_id = \"synthetic-account\"";
    let route = "target_url = \"https://billing.lan.internal/hooks\"";
    let inject = "Authorization = \"BILLING_AUTHORIZATION\"";
    let macs = "[\"ENVELOPE_MAC_KEY\"]";
    let cap = "\"1.6\"";
    let top = |line: &str| (macs.to_string(), format!("{macs}\n{line}"));
    let in_queue = |line: &str| (queue.to_string(), format!("{queue}\n{line}"));
    let in_route = |line: &str| (route.to_string(), format!("{route}\n{line}"));
    let swap = |from: &str, to: &str| (from.to_string(), to.to_string());
    for ((from, to), path) in [
        (top("unknown = 1"), "invalid TOML or schema at line 3"),
        (top("max_concurrency = 101"), "max_concurrency"),
        (
            top("max_concurrency = 9"),
            "drain_timeout_secs: must be at least 62",
        ),
        (top("ack_margin_secs = 19"), "ack_margin_secs"),
        (
            top("drain_timeout_secs = 54"),
            "drain_timeout_secs: must be at least 55",
        ),
        (top("drain_timeout_secs = 43201"), "drain_timeout_secs"),
        (swap(macs, "[]"), "envelope_mac_secret_envs"),
        (swap(macs, "[\"A\", \"A\"]"), "envelope_mac_secret_envs"),
        (
            swap(macs, "[\"QUEUE_API_TOKEN\"]"),
            "envelope_mac_secret_envs[0]",
        ),
        (swap(macs, "[\"EMPTY\"]"), "envelope_mac_secret_envs[0]"),
        (swap(macs, "[\"MISSING\"]"), "envelope_mac_secret_envs[0]"),
        (
            swap("\"QUEUE_API_TOKEN\"", "\"PADDED\""),
            "queue.api_token_env",
        ),
        (swap("synthetic-account", "a/b"), "queue.account_id"),
        (
            swap("synthetic-dlq", "Synthetic-Primary"),
            "queue.dlq_queue_id",
        ),
        (
            in_queue("visibility_timeout_secs = 65"),
            "queue.visibility_timeout_secs: must exceed 65",
        ),
        (
            in_queue("visibility_timeout_secs = 74"),
            "queue.visibility_timeout_secs: must be at least 75",
        ),
        (in_queue("batch_size = 101"), "queue.batch_size"),
        (
            in_queue("retry_min_delay_secs = 11"),
            "queue.retry_min_delay_secs",
        ),
        (
            in_queue("retry_after_max_delay_secs = 9"),
            "queue.retry_after_max_delay_secs",
        ),
        (
            in_queue("retention_safety_margin_secs = 18446744073709551615"),
            "queue.message_retention_secs",
        ),
        (
            in_queue("retention_safety_margin_secs = 9223372036854775807"),
            "queue.message_retention_secs",
        ),
        (swap(cap, "1.6"), "invalid TOML"),
        (swap(cap, "\"0\""), "queue.max_api_calls_per_sec"),
        (swap(cap, "\"01\""), "queue.max_api_calls_per_sec"),
        (swap(cap, "\"1.\""), "queue.max_api_calls_per_sec"),
        (swap(cap, "\"1000.1\""), "queue.max_api_calls_per_sec"),
        (swap(cap, "\"1.0000001\""), "queue.max_api_calls_per_sec"),
        (
            swap(cap, "\"0.000001\""),
            "queue.max_api_calls_per_sec: is infeasible",
        ),
        (
            swap("https://billing", "http://billing"),
            "routes.billing-events.target_url",
        ),
        (swap("/hooks\"", "\""), "routes.billing-events.target_url"),
        (
            in_route("timeout_secs = 301"),
            "routes.billing-events.timeout_secs",
        ),
        (
            in_route("idempotency_header = \"X-Event-Type\""),
            "routes.billing-events.idempotency_header",
        ),
        (
            in_route("idempotency_header = \"Host\""),
            "routes.billing-events.idempotency_header",
        ),
        (
            swap("\"x-event-type\"", "\"X-Event-Type\""),
            "routes.billing-events.forward_headers[0]",
        ),
        (
            swap("\"x-event-type\"", "\"authorization\""),
            "routes.billing-events.forward_headers[0]",
        ),
        (
            swap(inject, "Content-Type = \"A\""),
            "routes.billing-events.inject_headers_env[0]",
        ),
        (
            swap(inject, "Idempotency-Key = \"A\""),
            "routes.billing-events.inject_headers_env[0]",
        ),
        (
            swap(inject, "x-tenant = \"A\""),
            "routes.billing-events.inject_headers_env",
        ),
        (
            swap(inject, "A = \"QUEUE_API_TOKEN\""),
            "routes.billing-events.inject_headers_env[0]",
        ),
        (
            swap(inject, "A = \"ENVELOPE_MAC_KEY\""),
            "routes.billing-events.inject_headers_env[0]",
        ),
        (
            swap(inject, "A = \"PADDED\""),
            "routes.billing-events.inject_headers_env[0]",
        ),
        (
            swap(inject, "A = \"LONG\""),
            "routes.billing-events.inject_headers_env[0]",
        ),
        (
            swap(
                inject,
                "A = \"BIG_A\", B = \"BIG_B\", C = \"BIG_C\", D = \"BIG_D\", E = \"BIG_E\"",
            ),
            "routes.billing-events.inject_headers_env",
        ),
    ] {
        let source = VALID.replacen(&from, &to, 1);
        assert_ne!(source, VALID, "{from}");
        let error = error(&source, BASELINE).unwrap_or_else(|| panic!("accepted {to}"));
        assert!(error.starts_with(path), "{to}: {error}");
        for hidden in ["secret-", "PADDED", "BILLING", "QUEUE_API", "lan.internal"] {
            assert!(!error.contains(hidden), "{error}");
        }
    }
}

#[test]
fn insecure_targets_warn_about_injected_credentials() {
    let source = VALID.replace("https://billing", "http://billing").replace(
        "[routes.billing-events]",
        "[routes.billing-events]\nallow_insecure_http = true",
    );
    let loaded = load(&source, &env, BASELINE).unwrap();
    assert_eq!(loaded.warnings.len(), 1);
}
