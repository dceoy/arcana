//! Process-wide shutdown and primary auth-stop signals.

use tokio::sync::watch;
use tokio::time::{sleep_until, Instant};

#[derive(Clone, Copy, Default)]
struct State {
    shutdown_deadline: Option<Instant>,
    auth_stopped: bool,
}

pub struct Control(watch::Sender<State>);

impl Default for Control {
    fn default() -> Self {
        Self(watch::Sender::new(State::default()))
    }
}

impl Control {
    pub fn shut_down(&self, deadline: Instant) {
        self.0.send_modify(|s| s.shutdown_deadline = Some(deadline));
    }

    pub fn stop_for_auth(&self) {
        self.0.send_modify(|s| s.auth_stopped = true);
    }

    pub fn shutdown_deadline(&self) -> Option<Instant> {
        self.0.borrow().shutdown_deadline
    }

    pub fn is_auth_stopped(&self) -> bool {
        self.0.borrow().auth_stopped
    }

    /// Whether new work must not start.
    pub fn is_stopped(&self) -> bool {
        self.is_auth_stopped() || self.shutdown_deadline().is_some()
    }

    pub fn is_expired(&self) -> bool {
        self.shutdown_deadline()
            .is_some_and(|d| Instant::now() >= d)
    }

    async fn wait(&self, done: impl FnMut(&State) -> bool) {
        // The sender lives in `self`, so the channel cannot close while this future is polled.
        let _ = self.0.subscribe().wait_for(done).await;
    }

    pub async fn stopped(&self) {
        self.wait(|s| s.auth_stopped || s.shutdown_deadline.is_some())
            .await;
    }

    pub async fn shutdown_started(&self) {
        self.wait(|s| s.shutdown_deadline.is_some()).await;
    }

    /// Resolves at the shutdown deadline.
    pub async fn expired(&self) {
        self.shutdown_started().await;
        if let Some(deadline) = self.shutdown_deadline() {
            sleep_until(deadline).await;
        }
    }
}
