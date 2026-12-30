//! Structured events and the health state machine.
//!
//! Callers pass only identifiers that passed grammar validation, never payloads or credentials.

use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use arcana_core::json::{to_canonical, Object, Value};
use arcana_core::time::{rfc3339, uuid_v7};

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Converts an optional field to its JSON value or `null`.
pub fn nullable<T>(value: Option<T>, convert: impl FnOnce(T) -> Value) -> Value {
    value.map_or(Value::Null, convert)
}

pub type Sink = Box<dyn Fn(&str) + Send + Sync>;

pub struct Log {
    instance: String,
    /// The last sequence number. Held while writing, so lines appear in sequence order.
    sequence: Mutex<u64>,
    sink: Sink,
}

impl Log {
    pub fn new(sink: Sink) -> Result<Self, String> {
        let mut random = [0; 10];
        getrandom::getrandom(&mut random).map_err(|_| "no system randomness available")?;
        Ok(Self {
            instance: uuid_v7(now_ms(), random),
            sequence: Mutex::new(0),
            sink,
        })
    }

    pub fn emit<const N: usize>(&self, event: &str, fields: [(&str, Value); N]) {
        let mut sequence = self.sequence.lock().expect("the log sink never panics");
        *sequence += 1;
        let mut object: Object = vec![
            ("event".into(), Value::str(event)),
            ("process_instance_id".into(), Value::str(&self.instance)),
            ("event_seq".into(), Value::Int((*sequence).into())),
        ];
        object.extend(fields.map(|(key, value)| (key.to_string(), value)));
        (self.sink)(&to_canonical(&Value::Object(object)));
    }
}

#[derive(Clone, Copy)]
pub enum Fault {
    PullAuth,
    PrimaryAckAuth,
    DlqAuth,
    PullStale,
}

struct State {
    pull: bool,
    primary_ack_auth: bool,
    dlq_auth: bool,
    ever_unhealthy: bool,
    last_pull_ms: Option<u64>,
    /// Unsaturated time since the last successful pull.
    idle: Duration,
}

impl State {
    fn is_healthy(&self) -> bool {
        self.pull && self.primary_ack_auth && self.dlq_auth
    }
}

pub struct Health {
    stale_after: Duration,
    state: Mutex<State>,
}

impl Health {
    pub fn new(stale_after: Duration) -> Self {
        Self {
            stale_after,
            state: Mutex::new(State {
                pull: true,
                primary_ack_auth: true,
                dlq_auth: true,
                ever_unhealthy: false,
                last_pull_ms: None,
                idle: Duration::ZERO,
            }),
        }
    }

    fn update(&self, log: &Log, change: impl FnOnce(&mut State) -> Option<(bool, &'static str)>) {
        let mut state = self.state.lock().expect("health state is never poisoned");
        if let Some((healthy, reason)) = change(&mut state) {
            log.emit(
                "health_changed",
                [
                    (
                        "state",
                        Value::str(if healthy { "healthy" } else { "unhealthy" }),
                    ),
                    ("reason", Value::str(reason)),
                    (
                        "last_successful_pull_at",
                        nullable(state.last_pull_ms, |ms| Value::Str(rfc3339(ms))),
                    ),
                ],
            );
        }
    }

    pub fn fail(&self, log: &Log, fault: Fault) {
        self.update(log, |state| {
            let (flag, reason) = match fault {
                Fault::PullAuth => (&mut state.pull, "pull_auth_failed"),
                Fault::PullStale => (&mut state.pull, "pull_stale"),
                Fault::PrimaryAckAuth => (&mut state.primary_ack_auth, "primary_ack_auth_failed"),
                Fault::DlqAuth => (&mut state.dlq_auth, "dlq_auth_failed"),
            };
            let was_healthy = std::mem::replace(flag, false);
            state.ever_unhealthy = true;
            was_healthy.then_some((false, reason))
        });
    }

    pub fn pull_succeeded(&self, log: &Log) {
        self.update(log, |state| {
            let first = state.last_pull_ms.replace(now_ms()).is_none();
            state.idle = Duration::ZERO;
            let recovered = !std::mem::replace(&mut state.pull, true);
            if recovered {
                state.is_healthy().then_some((true, "recovered"))
            } else {
                (first && !state.ever_unhealthy).then_some((true, "startup_pull_ok"))
            }
        });
    }

    pub fn dlq_push_confirmed(&self, log: &Log) {
        self.update(log, |state| {
            let recovered = !std::mem::replace(&mut state.dlq_auth, true);
            (recovered && state.is_healthy()).then_some((true, "recovered"))
        });
    }

    /// Accounts for `elapsed` time during which a delivery slot was free.
    pub fn idled(&self, log: &Log, elapsed: Duration) {
        let stale = {
            let mut state = self.state.lock().expect("health state is never poisoned");
            state.idle += elapsed;
            state.primary_ack_auth && state.idle > self.stale_after
        };
        if stale {
            self.fail(log, Fault::PullStale);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn health_transitions() {
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let log = Log::new({
            let lines = lines.clone();
            Box::new(move |line| lines.lock().unwrap().push(line.to_string()))
        })
        .unwrap();
        let expect = |reason: Option<&str>| {
            let events = std::mem::take(&mut *lines.lock().unwrap());
            assert_eq!(events.len(), usize::from(reason.is_some()), "{events:?}");
            if let Some(reason) = reason {
                assert!(
                    events[0].contains(&format!("\"reason\":\"{reason}\"")),
                    "{events:?}"
                );
            }
        };
        let second = Duration::from_secs(1);
        let health = Health::new(second);

        health.pull_succeeded(&log);
        expect(Some("startup_pull_ok"));
        health.pull_succeeded(&log);
        health.idled(&log, second);
        expect(None);
        health.idled(&log, second);
        expect(Some("pull_stale"));
        // Already unhealthy: no second transition.
        health.fail(&log, Fault::PullAuth);
        health.idled(&log, second);
        expect(None);
        health.fail(&log, Fault::DlqAuth);
        expect(Some("dlq_auth_failed"));
        health.pull_succeeded(&log);
        expect(None);
        health.dlq_push_confirmed(&log);
        expect(Some("recovered"));
        health.fail(&log, Fault::PrimaryAckAuth);
        expect(Some("primary_ack_auth_failed"));
        // Staleness is suppressed during auth-stop, and nothing clears that flag.
        health.idled(&log, second * 5);
        health.dlq_push_confirmed(&log);
        health.pull_succeeded(&log);
        expect(None);

        let log = Log::new(Box::new(|_| ())).unwrap();
        let unhealthy_first = Health::new(second);
        unhealthy_first.fail(&log, Fault::DlqAuth);
        unhealthy_first.pull_succeeded(&log);
        assert!(unhealthy_first.state.lock().unwrap().last_pull_ms.is_some());
    }
}
