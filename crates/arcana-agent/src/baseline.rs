//! The frozen Gate A baseline: every Cloudflare fact the agent depends on.
//!
//! `None` means "not verified". Facts without a safe fallback block startup and `validate`.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptsBase {
    Zero,
    One,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryConvention {
    /// `max_retries` counts redeliveries only.
    Redeliveries,
    /// `max_retries` counts every delivery, including the first.
    TotalDeliveries,
}

/// How a queue-level default delay combines with an explicit per-message retry delay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectiveDelay {
    PerMessageOverrides,
}

/// The `result` member of a successful HTTP Push response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PushResult {
    Absent,
    Object,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Baseline {
    // Blockers.
    pub attempts_base: Option<AttemptsBase>,
    pub push_result: Option<PushResult>,
    pub max_supported_batch_size: Option<usize>,
    pub api_block_max_secs: Option<u64>,
    pub initial_delay_max_secs: Option<u64>,
    pub effective_delay: Option<EffectiveDelay>,
    // Facts with a conservative or nominal fallback.
    pub retry_convention: Option<RetryConvention>,
    pub terminal_delay: Option<bool>,
    /// Finite number of deliveries beyond the nominal count.
    pub extra_deliveries: Option<u64>,
    /// Finite number of delays beyond the nominal count.
    pub extra_delays: Option<u64>,
}

/// Gate A evidence is outstanding, so nothing is asserted yet and the agent refuses to start.
/// See `docs/gates.md` for the candidate values and the evidence each one needs.
pub const FROZEN: Baseline = Baseline {
    attempts_base: None,
    push_result: None,
    max_supported_batch_size: None,
    api_block_max_secs: None,
    initial_delay_max_secs: None,
    effective_delay: None,
    retry_convention: None,
    terminal_delay: None,
    extra_deliveries: None,
    extra_delays: None,
};

/// The blockers, once all of them are verified.
#[derive(Clone, Copy, Debug)]
pub struct Verified {
    pub attempts_base: AttemptsBase,
    pub push_result: PushResult,
    pub max_supported_batch_size: usize,
    pub api_block_max_secs: u64,
    pub initial_delay_max_secs: u64,
    pub effective_delay: EffectiveDelay,
}

impl Baseline {
    pub fn verified(&self) -> Result<Verified, String> {
        let missing: Vec<&str> = [
            ("attempts_base", self.attempts_base.is_none()),
            ("push_result", self.push_result.is_none()),
            (
                "max_supported_batch_size",
                self.max_supported_batch_size.is_none(),
            ),
            ("api_block_max_secs", self.api_block_max_secs.is_none()),
            (
                "initial_delay_max_secs",
                self.initial_delay_max_secs.is_none(),
            ),
            ("effective_delay", self.effective_delay.is_none()),
        ]
        .into_iter()
        .filter_map(|(name, missing)| missing.then_some(name))
        .collect();
        let error = || format!("Gate A baseline is incomplete: {}", missing.join(", "));
        Ok(Verified {
            attempts_base: self.attempts_base.ok_or_else(error)?,
            push_result: self.push_result.ok_or_else(error)?,
            max_supported_batch_size: self.max_supported_batch_size.ok_or_else(error)?,
            api_block_max_secs: self.api_block_max_secs.ok_or_else(error)?,
            initial_delay_max_secs: self.initial_delay_max_secs.ok_or_else(error)?,
            effective_delay: self.effective_delay.ok_or_else(error)?,
        })
    }

    /// Nominal `(deliveries, delays between deliveries)`.
    fn nominal_counts(&self, max_retries: u64) -> (u64, u64) {
        match self.retry_convention {
            Some(RetryConvention::TotalDeliveries) => (max_retries, max_retries.saturating_sub(1)),
            Some(RetryConvention::Redeliveries) | None => (max_retries + 1, max_retries),
        }
    }

    /// `(N_deliveries, N_delays)` for retention sizing. Unknown bounds contribute nothing extra.
    pub fn sizing_counts(&self, max_retries: u64) -> (u64, u64) {
        let (deliveries, delays) = self.nominal_counts(max_retries);
        (
            deliveries.saturating_add(self.extra_deliveries.unwrap_or(0)),
            delays
                .saturating_add(self.terminal_delay.unwrap_or(true).into())
                .saturating_add(self.extra_delays.unwrap_or(0)),
        )
    }

    pub fn is_bounded(&self) -> bool {
        self.retry_convention.is_some()
            && self.extra_deliveries.is_some()
            && self.extra_delays.is_some()
    }

    /// Unknown while the retry convention is undocumented.
    pub fn is_final_attempt(&self, attempt: u64, max_retries: u64) -> Option<bool> {
        self.retry_convention?;
        Some(attempt == self.nominal_counts(max_retries).0)
    }
}

impl Verified {
    /// Normalizes the wire `attempts` value to a 1-based delivery number.
    pub fn attempt(&self, wire: u64) -> Option<u64> {
        match self.attempts_base {
            AttemptsBase::Zero => wire.checked_add(1),
            AttemptsBase::One => (wire > 0).then_some(wire),
        }
    }

    pub fn max_delay(&self, retry_max: u64, retry_after_max: u64) -> u64 {
        match self.effective_delay {
            EffectiveDelay::PerMessageOverrides => retry_max.max(retry_after_max),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_baseline_blocks_startup() {
        let error = FROZEN.verified().unwrap_err();
        assert_eq!(
            error,
            "Gate A baseline is incomplete: attempts_base, push_result, \
             max_supported_batch_size, api_block_max_secs, initial_delay_max_secs, effective_delay"
        );
    }

    #[test]
    fn counts_and_final_attempt_fall_back_independently() {
        use RetryConvention::{Redeliveries, TotalDeliveries};
        let base = Baseline::default();
        for (baseline, counts, last) in [
            (base, (4, 4), None),
            (
                Baseline {
                    terminal_delay: Some(false),
                    ..base
                },
                (4, 3),
                None,
            ),
            (
                Baseline {
                    retry_convention: Some(Redeliveries),
                    extra_deliveries: Some(2),
                    ..base
                },
                (6, 4),
                Some(4),
            ),
            (
                Baseline {
                    retry_convention: Some(TotalDeliveries),
                    terminal_delay: Some(false),
                    extra_delays: Some(1),
                    ..base
                },
                (3, 3),
                Some(3),
            ),
        ] {
            assert_eq!(baseline.sizing_counts(3), counts);
            for attempt in 1..=5 {
                let expected = last.map(|last| attempt == last);
                assert_eq!(baseline.is_final_attempt(attempt, 3), expected);
            }
        }
    }
}
