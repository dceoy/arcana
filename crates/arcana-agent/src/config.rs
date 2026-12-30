//! `agent.toml` schema, static validation and credential resolution.

use std::collections::BTreeMap;
use std::time::Duration;

use arcana_core::auth;
use arcana_core::config::{all_unique, check, check_forward_headers, from_toml, is_reference};
use arcana_core::headers;
use http::{HeaderName, HeaderValue};
use serde::Deserialize;

use crate::baseline::{Baseline, Verified};
use crate::target::Target;

/// Platform ceilings, provisional until Gate A confirms them.
const MAX_VISIBILITY_SECS: u64 = 43_200;
const MAX_DELAY_SECS: u64 = 86_400;
const MAX_RETENTION_SECS: u64 = 1_209_600;

const MAX_INJECTED_HEADERS: usize = 32;
const MAX_INJECTED_VALUE_BYTES: usize = 4_096;
const MAX_INJECTED_BYTES: usize = 16_384;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    envelope_mac_secret_envs: Vec<String>,
    #[serde(default = "default::<8>")]
    max_concurrency: u64,
    #[serde(default = "default::<60>")]
    drain_timeout_secs: u64,
    #[serde(default = "default::<25>")]
    ack_margin_secs: u64,
    queue: QueueFile,
    routes: BTreeMap<String, RouteFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QueueFile {
    account_id: String,
    queue_id: String,
    dlq_queue_id: String,
    api_token_env: String,
    #[serde(default = "default::<10>")]
    api_timeout_secs: u64,
    #[serde(default = "default::<10>")]
    poll_interval_secs: u64,
    max_api_calls_per_sec: String,
    batch_size: Option<u64>,
    #[serde(default = "default::<120>")]
    visibility_timeout_secs: u64,
    max_retries: u64,
    message_retention_secs: u64,
    #[serde(default = "default::<3600>")]
    retention_safety_margin_secs: u64,
    #[serde(default = "default::<10>")]
    retry_base_delay_secs: u64,
    #[serde(default = "default::<10>")]
    retry_min_delay_secs: u64,
    #[serde(default = "default::<3600>")]
    retry_max_delay_secs: u64,
    #[serde(default = "default::<3600>")]
    retry_after_max_delay_secs: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteFile {
    target_url: String,
    #[serde(default = "default::<30>")]
    timeout_secs: u64,
    #[serde(default)]
    allow_insecure_http: bool,
    #[serde(default)]
    treat_409_as_success: bool,
    #[serde(default = "enabled")]
    forward_idempotency_key: bool,
    #[serde(default = "idempotency_header")]
    idempotency_header: String,
    #[serde(default)]
    forward_headers: Vec<String>,
    #[serde(default)]
    inject_headers_env: BTreeMap<String, String>,
}

fn default<const N: u64>() -> u64 {
    N
}

fn enabled() -> bool {
    true
}

fn idempotency_header() -> String {
    "Idempotency-Key".into()
}

/// A validated configuration with resolved credentials. Never printable.
pub struct Config {
    pub mac_keys: Vec<String>,
    pub max_concurrency: usize,
    pub drain_timeout: Duration,
    pub ack_margin: Duration,
    pub queue: QueueConfig,
    pub routes: BTreeMap<String, Route>,
    pub baseline: Baseline,
    pub verified: Verified,
}

pub struct QueueConfig {
    pub account_id: String,
    pub queue_id: String,
    pub dlq_queue_id: String,
    pub api_token: String,
    pub api_timeout: Duration,
    pub poll_interval: Duration,
    /// Spacing between Queue API handoffs.
    pub call_interval: Duration,
    pub batch_size: usize,
    pub visibility_timeout: Duration,
    pub max_retries: u64,
    pub retry_base_delay_secs: u64,
    pub retry_min_delay_secs: u64,
    pub retry_max_delay_secs: u64,
    pub retry_after_max_delay_secs: u64,
}

pub struct Route {
    pub target: Target,
    pub timeout: Duration,
    pub treat_409_as_success: bool,
    /// Set only when the key is forwarded.
    pub idempotency_header: Option<HeaderName>,
    pub forward_headers: Vec<String>,
    pub inject_headers: Vec<(HeaderName, HeaderValue)>,
}

pub struct Loaded {
    pub config: Config,
    pub warnings: Vec<String>,
}

/// Parses, validates and resolves `agent.toml`. `env` looks up environment variables.
pub fn load(
    source: &str,
    env: &dyn Fn(&str) -> Option<String>,
    baseline: Baseline,
) -> Result<Loaded, String> {
    let file: File = from_toml(source)?;
    file.check_references()?;
    file.check_bounds()?;
    let mut warnings = Vec::new();
    let mut routes = BTreeMap::new();
    for (id, route) in &file.routes {
        check(
            headers::is_route_id(id),
            "routes",
            "contains an invalid route ID",
        )?;
        let path = format!("routes.{id}");
        if route.allow_insecure_http && !route.inject_headers_env.is_empty() {
            warnings.push(format!(
                "{path}: injected credentials may travel over plain HTTP"
            ));
        }
        routes.insert(id.clone(), route.resolve(&path, env)?);
    }
    let call_interval = file.check_lease_and_drain()?;
    let mac_keys = file
        .envelope_mac_secret_envs
        .iter()
        .enumerate()
        .map(|(i, name)| {
            env(name)
                .filter(|v| (1..=auth::MAX_SECRET_BYTES).contains(&v.len()))
                .ok_or_else(|| {
                    format!("envelope_mac_secret_envs[{i}]: must resolve to 1..=512 bytes")
                })
        })
        .collect::<Result<_, _>>()?;
    let queue = file.queue;
    let api_token = env(&queue.api_token_env)
        .filter(|token| auth::is_token(token))
        .ok_or("queue.api_token_env: must resolve to 1..=512 visible ASCII bytes without commas")?;

    // Everything below depends on verified platform facts.
    let verified = baseline.verified()?;
    let max_batch = verified.max_supported_batch_size as u64;
    let batch_size = queue.batch_size.unwrap_or(max_batch.min(10));
    check(
        (1..=max_batch).contains(&batch_size),
        "queue.batch_size",
        "must be within the supported batch size",
    )?;
    let (deliveries, delays) = baseline.sizing_counts(queue.max_retries);
    let max_delay =
        verified.max_delay(queue.retry_max_delay_secs, queue.retry_after_max_delay_secs);
    let full_retry_budget = delays
        .checked_mul(max_delay)
        .zip(deliveries.checked_mul(queue.visibility_timeout_secs))
        .and_then(|(delay, lease)| delay.checked_add(lease))
        .and_then(|sum| sum.checked_add(verified.initial_delay_max_secs))
        .and_then(|sum| sum.checked_add(queue.retention_safety_margin_secs));
    check(
        full_retry_budget.is_some_and(|budget| budget < queue.message_retention_secs),
        "queue.message_retention_secs",
        "must exceed the full retry budget",
    )?;
    if !baseline.is_bounded() {
        warnings.push(
            "queue.message_retention_secs: nominal sizing (limited guarantee), \
             delivery bounds are not verified"
                .into(),
        );
    }

    let secs = Duration::from_secs;
    Ok(Loaded {
        config: Config {
            mac_keys,
            max_concurrency: file.max_concurrency as usize,
            drain_timeout: secs(file.drain_timeout_secs),
            ack_margin: secs(file.ack_margin_secs),
            queue: QueueConfig {
                account_id: queue.account_id,
                queue_id: queue.queue_id,
                dlq_queue_id: queue.dlq_queue_id,
                api_token,
                api_timeout: secs(queue.api_timeout_secs),
                poll_interval: secs(queue.poll_interval_secs),
                call_interval,
                batch_size: batch_size as usize,
                visibility_timeout: secs(queue.visibility_timeout_secs),
                max_retries: queue.max_retries,
                retry_base_delay_secs: queue.retry_base_delay_secs,
                retry_min_delay_secs: queue.retry_min_delay_secs,
                retry_max_delay_secs: queue.retry_max_delay_secs,
                retry_after_max_delay_secs: queue.retry_after_max_delay_secs,
            },
            routes,
            baseline,
            verified,
        },
        warnings,
    })
}

impl File {
    /// Credential roles must never share an environment variable.
    fn check_references(&self) -> Result<(), String> {
        let macs = &self.envelope_mac_secret_envs;
        let token = &self.queue.api_token_env;
        check(
            (1..=2).contains(&macs.len()) && all_unique(macs),
            "envelope_mac_secret_envs",
            "must hold 1..=2 unique names",
        )?;
        for (i, name) in macs.iter().enumerate() {
            check(
                is_reference(name) && name != token,
                format!("envelope_mac_secret_envs[{i}]"),
                "must be a variable name not used by another role",
            )?;
        }
        check(
            is_reference(token),
            "queue.api_token_env",
            "must be a variable name",
        )?;
        for (id, route) in &self.routes {
            for (i, name) in route.inject_headers_env.values().enumerate() {
                check(
                    is_reference(name) && name != token && !macs.contains(name),
                    format!("routes.{id}.inject_headers_env[{i}]"),
                    "must be a variable name not used by another role",
                )?;
            }
        }
        Ok(())
    }

    fn check_bounds(&self) -> Result<(), String> {
        let q = &self.queue;
        let is_id = |id: &str| {
            (1..=128).contains(&id.len())
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        };
        for (path, id) in [
            ("queue.account_id", &q.account_id),
            ("queue.queue_id", &q.queue_id),
            ("queue.dlq_queue_id", &q.dlq_queue_id),
        ] {
            check(is_id(id), path, "must be 1..=128 of [A-Za-z0-9_-]")?;
        }
        check(
            !q.queue_id.eq_ignore_ascii_case(&q.dlq_queue_id),
            "queue.dlq_queue_id",
            "must differ from queue.queue_id",
        )?;
        check(!self.routes.is_empty(), "routes", "must not be empty")?;
        for (path, value, min, max) in [
            ("max_concurrency", self.max_concurrency, 1, 100),
            (
                "drain_timeout_secs",
                self.drain_timeout_secs,
                1,
                MAX_VISIBILITY_SECS,
            ),
            (
                "ack_margin_secs",
                self.ack_margin_secs,
                1,
                MAX_VISIBILITY_SECS,
            ),
            ("queue.api_timeout_secs", q.api_timeout_secs, 1, 60),
            ("queue.poll_interval_secs", q.poll_interval_secs, 1, 300),
            (
                "queue.visibility_timeout_secs",
                q.visibility_timeout_secs,
                1,
                MAX_VISIBILITY_SECS,
            ),
            ("queue.max_retries", q.max_retries, 1, 100),
            (
                "queue.message_retention_secs",
                q.message_retention_secs,
                60,
                MAX_RETENTION_SECS,
            ),
            (
                "queue.retention_safety_margin_secs",
                q.retention_safety_margin_secs,
                60,
                u64::MAX,
            ),
            (
                "queue.retry_max_delay_secs",
                q.retry_max_delay_secs,
                1,
                MAX_DELAY_SECS,
            ),
            (
                "queue.retry_base_delay_secs",
                q.retry_base_delay_secs,
                1,
                q.retry_max_delay_secs,
            ),
            (
                "queue.retry_min_delay_secs",
                q.retry_min_delay_secs,
                1,
                q.retry_base_delay_secs,
            ),
            (
                "queue.retry_after_max_delay_secs",
                q.retry_after_max_delay_secs,
                q.retry_min_delay_secs,
                MAX_DELAY_SECS,
            ),
        ] {
            check(
                (min..=max).contains(&value),
                path,
                &format!("must be within {min}..={max}"),
            )?;
        }
        Ok(())
    }

    /// First-attempt lease and drain feasibility. Every operand is already bounded far below
    /// overflow. Returns the spacing between Queue API calls.
    fn check_lease_and_drain(&self) -> Result<Duration, String> {
        let q = &self.queue;
        let timeout = self
            .routes
            .values()
            .map(|r| r.timeout_secs)
            .max()
            .unwrap_or(0);
        check(
            2 * q.api_timeout_secs <= self.ack_margin_secs,
            "ack_margin_secs",
            "must be at least twice queue.api_timeout_secs",
        )?;
        let committed = q.api_timeout_secs + timeout + self.ack_margin_secs;
        check(
            q.visibility_timeout_secs > committed,
            "queue.visibility_timeout_secs",
            &format!("must exceed {committed}"),
        )?;
        let min_drain = timeout + self.ack_margin_secs;
        check(
            self.drain_timeout_secs >= min_drain,
            "drain_timeout_secs",
            &format!("must be at least {min_drain}"),
        )?;

        let interval_ms = call_interval_ms(&q.max_api_calls_per_sec).ok_or(
            "queue.max_api_calls_per_sec: must be a decimal string within 0.000001..=1000",
        )?;
        let pacing_secs = (2 * self.max_concurrency * interval_ms).div_ceil(1_000);
        let require = |path: &str, actual: u64, min: u64| {
            check(
                min <= MAX_VISIBILITY_SECS,
                "queue.max_api_calls_per_sec",
                "is infeasible with max_concurrency",
            )?;
            check(
                actual >= min,
                path,
                &format!("must be at least {min} at this API call rate"),
            )
        };
        require(
            "queue.visibility_timeout_secs",
            q.visibility_timeout_secs,
            committed + pacing_secs,
        )?;
        require(
            "drain_timeout_secs",
            self.drain_timeout_secs,
            timeout + 2 * q.api_timeout_secs + pacing_secs,
        )?;
        Ok(Duration::from_millis(interval_ms))
    }
}

/// Parses `^(0|[1-9][0-9]{0,3})(\.[0-9]{1,6})?$` within `(0, 1000]` into `ceil(1000 / cap)`.
fn call_interval_ms(cap: &str) -> Option<u64> {
    let (whole, fraction) = match cap.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (cap, None),
    };
    let digits =
        |s: &str, max: usize| (1..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(whole, 4)
        || (whole.len() > 1 && whole.starts_with('0'))
        || fraction.is_some_and(|f| !digits(f, 6))
    {
        return None;
    }
    let micros: u64 = format!("{whole}{:0<6}", fraction.unwrap_or_default())
        .parse()
        .ok()?;
    (1..=1_000_000_000)
        .contains(&micros)
        .then(|| 1_000_000_000_u64.div_ceil(micros))
}

impl RouteFile {
    fn resolve(&self, path: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<Route, String> {
        let target = Target::parse(&self.target_url)
            .ok_or_else(|| format!("{path}.target_url: must be a canonical URL"))?;
        check(
            target.https || self.allow_insecure_http,
            format!("{path}.target_url"),
            "requires https unless allow_insecure_http is set",
        )?;
        check(
            (1..=300).contains(&self.timeout_secs),
            format!("{path}.timeout_secs"),
            "must be within 1..=300",
        )?;
        check_forward_headers(&self.forward_headers, &format!("{path}.forward_headers"))?;

        let idempotency = self.idempotency_header.to_ascii_lowercase();
        check(
            headers::is_name(&idempotency) && !headers::is_forwarding_denied(&idempotency),
            format!("{path}.idempotency_header"),
            "must be a permitted RFC 9110 token of 1..=128 bytes",
        )?;
        let active_idempotency = self.forward_idempotency_key.then_some(idempotency);
        check(
            !active_idempotency
                .as_ref()
                .is_some_and(|name| self.forward_headers.contains(name)),
            format!("{path}.idempotency_header"),
            "must not appear in forward_headers",
        )?;

        let inject_path = format!("{path}.inject_headers_env");
        check(
            self.inject_headers_env.len() <= MAX_INJECTED_HEADERS,
            &inject_path,
            "must hold at most 32 headers",
        )?;
        let mut names = Vec::new();
        let mut inject_headers = Vec::new();
        let mut total = 0;
        for (i, (name, reference)) in self.inject_headers_env.iter().enumerate() {
            let path = format!("{inject_path}[{i}]");
            let name = name.to_ascii_lowercase();
            check(
                headers::is_name(&name)
                    && !headers::is_injection_denied(&name)
                    && active_idempotency.as_ref() != Some(&name),
                &path,
                "must be a permitted RFC 9110 token of 1..=128 bytes",
            )?;
            let value = env(reference)
                .filter(|v| {
                    (1..=MAX_INJECTED_VALUE_BYTES).contains(&v.len())
                        && headers::is_value(v)
                        && v.trim_matches([' ', '\t']).len() == v.len()
                })
                .ok_or_else(|| {
                    format!("{path}: must resolve to 1..=4096 trimmed printable ASCII bytes")
                })?;
            total += name.len() + value.len();
            inject_headers.push((header_name(&name)?, sensitive(&value)?));
            names.push(name);
        }
        check(
            all_unique(&names),
            &inject_path,
            "must not repeat a header under different case",
        )?;
        check(
            total <= MAX_INJECTED_BYTES,
            &inject_path,
            "must not exceed 16384 bytes in total",
        )?;

        Ok(Route {
            target,
            timeout: Duration::from_secs(self.timeout_secs),
            treat_409_as_success: self.treat_409_as_success,
            idempotency_header: active_idempotency.as_deref().map(header_name).transpose()?,
            forward_headers: self.forward_headers.clone(),
            inject_headers,
        })
    }
}

fn header_name(name: &str) -> Result<HeaderName, String> {
    HeaderName::from_bytes(name.as_bytes()).map_err(|_| "invalid header name".into())
}

fn sensitive(value: &str) -> Result<HeaderValue, String> {
    let mut value = HeaderValue::from_str(value).map_err(|_| "invalid header value")?;
    value.set_sensitive(true);
    Ok(value)
}
