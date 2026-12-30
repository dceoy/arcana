//! Evenly spaced Queue API handoffs with strict priorities and one shared `429` pause.

use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::{sleep_until, Instant};

/// Declaration order is the priority order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Priority {
    FirstDisposition,
    RetriedDisposition,
    Pull,
}

type Ticket = (Priority, u64);

pub struct Limiter {
    interval: Duration,
    state: Mutex<State>,
    changed: Notify,
}

struct State {
    next_handoff: Instant,
    paused_until: Instant,
    waiting: BTreeSet<Ticket>,
    issued: u64,
}

/// Leaves the queue when the caller obtains its permit, gives up or is cancelled.
struct Waiting<'a> {
    limiter: &'a Limiter,
    ticket: Ticket,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.limiter.lock().waiting.remove(&self.ticket);
        self.limiter.changed.notify_waiters();
    }
}

impl Limiter {
    pub fn new(interval: Duration) -> Self {
        let now = Instant::now();
        Self {
            interval,
            state: Mutex::new(State {
                next_handoff: now,
                paused_until: now,
                waiting: BTreeSet::new(),
                issued: 0,
            }),
            changed: Notify::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("limiter state is never poisoned")
    }

    /// Applies a Queue API `429` to every operation.
    pub fn pause_until(&self, until: Instant) {
        let mut state = self.lock();
        state.paused_until = state.paused_until.max(until);
        drop(state);
        self.wake();
    }

    /// Makes waiters re-evaluate their deadlines.
    pub fn wake(&self) {
        self.changed.notify_waiters();
    }

    /// Waits for permission to hand one call to the transport immediately afterwards.
    ///
    /// Gives up with the earliest possible handoff time as soon as `budget` no longer fits between
    /// that time and `deadline`.
    pub async fn permit(
        &self,
        priority: Priority,
        not_before: Instant,
        budget: Duration,
        deadline: impl Fn() -> Option<Instant>,
    ) -> Result<(), Instant> {
        let fits =
            |at: Instant| deadline().is_none_or(|d| d.saturating_duration_since(at) >= budget);
        // Not queued yet, so that a delayed retry never blocks other callers.
        while Instant::now() < not_before {
            let changed = self.changed.notified();
            if !fits(not_before) {
                return Err(not_before);
            }
            tokio::select! {
                () = changed => {}
                () = sleep_until(not_before) => {}
            }
        }

        let ticket = {
            let mut state = self.lock();
            state.issued += 1;
            let ticket = (priority, state.issued);
            state.waiting.insert(ticket);
            ticket
        };
        let _waiting = Waiting {
            limiter: self,
            ticket,
        };
        loop {
            let changed = self.changed.notified();
            let now = Instant::now();
            let wake_at = {
                let mut state = self.lock();
                let at = now.max(state.next_handoff).max(state.paused_until);
                if !fits(at) {
                    return Err(at);
                }
                if state.waiting.first() != Some(&ticket) {
                    // Wake just after the budget stops fitting if nothing changes earlier.
                    deadline().map(|d| d - budget + Duration::from_millis(1))
                } else if at > now {
                    Some(at)
                } else {
                    state.next_handoff = now + self.interval;
                    return Ok(());
                }
            };
            tokio::select! {
                () = changed => {}
                () = async {
                    match wake_at {
                        Some(at) => sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                } => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const INTERVAL: Duration = Duration::from_millis(100);

    fn millis(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[tokio::test(start_paused = true)]
    async fn spaces_handoffs_and_orders_by_priority() {
        let limiter = Arc::new(Limiter::new(INTERVAL));
        let start = Instant::now();
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut tasks = tokio::task::JoinSet::new();
        use Priority::{FirstDisposition, Pull, RetriedDisposition};
        for (name, priority) in [
            ("burst", Pull),
            ("pull", Pull),
            ("retry", RetriedDisposition),
            ("first-a", FirstDisposition),
            ("first-b", FirstDisposition),
        ] {
            let (limiter, order) = (limiter.clone(), order.clone());
            tasks.spawn(async move {
                limiter
                    .permit(priority, start, Duration::ZERO, || None)
                    .await
                    .unwrap();
                order
                    .lock()
                    .unwrap()
                    .push((name, start.elapsed().as_millis()));
            });
        }
        tasks.join_all().await;
        let expected = [
            ("burst", 0),
            ("first-a", 100),
            ("first-b", 200),
            ("retry", 300),
            ("pull", 400),
        ];
        let order = order.lock().unwrap();
        for (got, want) in order.iter().zip(expected) {
            assert_eq!(got.0, want.0);
            assert!((want.1..want.1 + 5).contains(&got.1), "{got:?}");
        }
        assert_eq!(order.len(), expected.len());
    }

    #[tokio::test(start_paused = true)]
    async fn gives_up_as_soon_as_the_budget_cannot_fit() {
        let limiter = Limiter::new(INTERVAL);
        let start = Instant::now();
        let permit = |not_before, budget, deadline: Option<Instant>| {
            limiter.permit(Priority::FirstDisposition, not_before, budget, move || {
                deadline
            })
        };
        assert_eq!(
            permit(start, INTERVAL, Some(start + INTERVAL)).await,
            Ok(())
        );
        // The next slot is at 100 ms and leaves only 99 ms of a 100 ms budget.
        let result = permit(start, INTERVAL, Some(start + millis(199))).await;
        assert_eq!(result, Err(start + INTERVAL));
        // A wait that cannot fit is refused before sleeping.
        let later = start + millis(500);
        assert_eq!(permit(later, INTERVAL, Some(later)).await, Err(later));
        assert_eq!(start.elapsed(), Duration::ZERO);

        limiter.pause_until(start + millis(1_000));
        assert_eq!(permit(start, INTERVAL, None).await, Ok(()));
        assert!(start.elapsed() >= millis(1_000));
    }

    #[tokio::test(start_paused = true)]
    async fn a_shorter_deadline_interrupts_waiting() {
        let limiter = Arc::new(Limiter::new(INTERVAL));
        limiter.pause_until(Instant::now() + millis(1_000));
        let deadline = Arc::new(Mutex::new(None));
        let waiter = tokio::spawn({
            let (limiter, deadline) = (limiter.clone(), deadline.clone());
            async move {
                let start = Instant::now();
                let result = limiter
                    .permit(Priority::Pull, start, INTERVAL, || {
                        *deadline.lock().unwrap()
                    })
                    .await;
                (result.is_err(), start.elapsed())
            }
        });
        tokio::time::sleep(millis(50)).await;
        *deadline.lock().unwrap() = Some(Instant::now() + millis(500));
        limiter.wake();
        let (gave_up, elapsed) = waiter.await.unwrap();
        assert!(gave_up && elapsed < millis(60), "{elapsed:?}");
    }
}
