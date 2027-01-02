//! Local FIFO attribution from pinned fills. Never a custody or settlement row.
use serde::Serialize;
use std::collections::VecDeque;

const PER_MICRO: i128 = 100_000_000;

#[derive(Default)]
pub(crate) struct Fifo {
    lots: VecDeque<(u64, u64)>, // remaining BTC E8, entry price E6
    micros: i128,
    residual: i128,
}

#[derive(Serialize)]
pub(crate) struct Attribution {
    gross_realized_e6: String,
    gross_remainder_e14: String,
    net_after_all_fees_e6: String,
    net_remainder_e14: String,
}

// Truncate only the cumulative display toward zero, keeping the signed tail.
fn split(micros: i128, residual: i128) -> (String, String) {
    let mut whole = micros + residual / PER_MICRO;
    let mut tail = residual % PER_MICRO;
    if whole * tail.signum() < 0 {
        tail += whole.signum() * PER_MICRO;
        whole -= whole.signum();
    }
    (whole.to_string(), tail.to_string())
}

impl Fifo {
    pub(crate) fn record(&mut self, before: i64, delta: i64, price: u64) {
        let mut left = delta.unsigned_abs();
        if before.signum() != delta.signum() {
            while left > 0 {
                let Some((remaining, entry)) = self.lots.front_mut() else {
                    break;
                };
                let matched = left.min(*remaining);
                // Each match fits i128 (i64::MAX quantity times u64 price).
                // Split before summing so MAX_EVENTS products also fit.
                let change = (i128::from(price) - i128::from(*entry))
                    * i128::from(before.signum())
                    * i128::from(matched);
                self.micros += change / PER_MICRO;
                self.residual += change % PER_MICRO;
                left -= matched;
                *remaining -= matched;
                if *remaining == 0 {
                    self.lots.pop_front();
                }
            }
        }
        if left > 0 {
            self.lots.push_back((left, price));
        }
    }

    pub(crate) fn attribution(&self, fees: u64) -> Attribution {
        let (gross_realized_e6, gross_remainder_e14) = split(self.micros, self.residual);
        let (net_after_all_fees_e6, net_remainder_e14) =
            split(self.micros - i128::from(fees), self.residual);
        Attribution {
            gross_realized_e6,
            gross_remainder_e14,
            net_after_all_fees_e6,
            net_remainder_e14,
        }
    }
}

#[test]
fn flip_carries_submicro_pnl_and_opens_only_the_excess() {
    let mut fifo = Fifo::default();
    fifo.record(0, 1, 1);
    fifo.record(1, -3, 60_000_001);
    let partial = fifo.attribution(1);
    assert_eq!(partial.net_after_all_fees_e6, "0");
    assert_eq!(partial.net_remainder_e14, "-40000000");
    fifo.record(-2, 2, 40_000_001);
    let flat = fifo.attribution(1);
    assert!(fifo.lots.is_empty());
    assert_eq!(flat.gross_realized_e6, "1");
    assert_eq!(flat.net_remainder_e14, "0");
    assert_eq!(flat.net_after_all_fees_e6, "0");
}
