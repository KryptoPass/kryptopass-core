//! When a failed Sync starts again on the same connection.

use std::time::{Duration, Instant};

const DELAYS: [Duration; 4] = [
    Duration::from_secs(5),
    Duration::from_secs(15),
    Duration::from_secs(60),
    Duration::from_secs(300),
];
/// What the peer sent before it knew of the failure has arrived by then.
const LATE_FRAMES: Duration = Duration::from_secs(2);

/// Waits longer after each failure in a row. A finished round starts over.
#[derive(Debug, Default)]
pub struct SyncRetry {
    failures: usize,
    failed_at: Option<Instant>,
}

impl SyncRetry {
    /// Notes a failure and returns how long to wait.
    pub fn failed(&mut self, now: Instant) -> Duration {
        self.failures = self.failures.saturating_add(1);
        self.failed_at = Some(now);
        self.delay()
    }

    fn delay(&self) -> Duration {
        DELAYS[self.failures.saturating_sub(1).min(DELAYS.len() - 1)]
    }

    #[must_use]
    pub const fn is_waiting(&self) -> bool {
        self.failed_at.is_some()
    }

    /// What is left to wait; zero once it is time.
    #[must_use]
    pub fn remaining(&self, now: Instant) -> Duration {
        self.failed_at.map_or(Duration::ZERO, |at| {
            self.delay()
                .saturating_sub(now.saturating_duration_since(at))
        })
    }

    /// Whether a hello that arrives now asks for a new round, and is not one
    /// sent before the failure.
    #[must_use]
    pub fn hears_peer(&self, now: Instant) -> bool {
        self.failed_at
            .is_none_or(|at| now.saturating_duration_since(at) >= LATE_FRAMES)
    }

    pub const fn resumed(&mut self) {
        self.failed_at = None;
    }

    pub const fn round_finished(&mut self) {
        self.failures = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_longer_each_time_until_a_round_finishes() {
        let start = Instant::now();
        let mut retry = SyncRetry::default();
        let waits = [5, 15, 60, 300, 300].map(Duration::from_secs);
        for wait in waits {
            assert_eq!(retry.failed(start), wait);
            assert!(!retry.hears_peer(start + Duration::from_secs(1)));
            assert!(retry.hears_peer(start + Duration::from_secs(2)));
            assert_eq!(retry.remaining(start + wait), Duration::ZERO);
            retry.resumed();
        }
        retry.round_finished();
        assert_eq!(retry.failed(start), waits[0]);
    }
}
