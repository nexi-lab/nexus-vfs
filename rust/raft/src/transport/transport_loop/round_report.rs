//! Which of the driver's rounds are worth a log line: a round that outlasts
//! the shortest election timeout keeps this member from its peers that long.
use crate::raft::Round;
use std::time::{Duration, Instant};

/// The least time between two reports while rounds stay slow.
const REPORT_EVERY: Duration = Duration::from_secs(10);

/// Slow rounds seen and not yet reported. In memory only.
#[derive(Default)]
pub(super) struct SlowRounds {
    reported_at: Option<Instant>,
    unreported: u32,
    slowest: Round,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct SlowRoundReport {
    /// Slow rounds since the previous report.
    pub(super) rounds: u32,
    pub(super) slowest: Round,
}

impl SlowRounds {
    /// Record `round` and return what is due for the log: the first slow
    /// round at once, then the count and the slowest of each interval.
    pub(super) fn observe(
        &mut self,
        round: &Round,
        limit: Duration,
        now: Instant,
    ) -> Option<SlowRoundReport> {
        if round.total >= limit {
            self.unreported += 1;
            if round.total > self.slowest.total {
                self.slowest = *round;
            }
        }
        let reported_lately = self
            .reported_at
            .is_some_and(|at| now.duration_since(at) < REPORT_EVERY);
        if self.unreported == 0 || reported_lately {
            return None;
        }
        self.reported_at = Some(now);
        Some(SlowRoundReport {
            rounds: std::mem::take(&mut self.unreported),
            slowest: std::mem::take(&mut self.slowest),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Duration = Duration::from_millis(100);

    fn round(total_ms: u64) -> Round {
        Round {
            total: Duration::from_millis(total_ms),
            ..Default::default()
        }
    }

    #[test]
    fn a_round_within_the_election_timeout_is_not_reported() {
        let mut rounds = SlowRounds::default();
        assert_eq!(rounds.observe(&round(99), LIMIT, Instant::now()), None);
    }

    #[test]
    fn the_first_slow_round_is_reported_at_once_and_later_ones_once_an_interval() {
        let start = Instant::now();
        let mut rounds = SlowRounds::default();
        assert_eq!(
            rounds.observe(&round(100), LIMIT, start),
            Some(SlowRoundReport {
                rounds: 1,
                slowest: round(100)
            })
        );
        for (after_ms, total_ms) in [(500, 300), (900, 700), (1_300, 200)] {
            let now = start + Duration::from_millis(after_ms);
            assert_eq!(rounds.observe(&round(total_ms), LIMIT, now), None);
        }
        // The interval ends on a fast round: what it held is still reported.
        assert_eq!(
            rounds.observe(&round(1), LIMIT, start + REPORT_EVERY),
            Some(SlowRoundReport {
                rounds: 3,
                slowest: round(700)
            })
        );
        assert_eq!(
            rounds.observe(&round(1), LIMIT, start + REPORT_EVERY * 2),
            None
        );
    }
}
