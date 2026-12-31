//! Advisory simulation only. No balance, order, collateral credit or hedge
//! offset is created by this module. Inputs are *post-action* projections.
use crate::Venue;

#[derive(Clone, Copy, Debug)]
pub enum Unit {
    HlCross,
    LighterCross,
    // Isolated positions are distinct liquidation units. Neither adapter
    // currently supports increasing risk in one.
    Isolated(Venue, u64),
}

#[derive(Clone, Copy, Debug)]
pub struct Exposure {
    pub unit: Unit,
    pub equity: i64,
    pub maintenance: u64,
    pub verified: bool,
    pub fresh: bool,
    /// Set on incomplete fills, stale order state or unknown exposure.
    pub unresolved: bool,
    /// Post-liquidation equity (including penalties) and maintenance of
    /// survivors. None means the single-leg stress test is missing.
    pub stress: Option<(i64, u64)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assessment {
    pub shortfall: u128,
    pub local_floor_met: bool,
    pub stress_met: bool,
    pub cancel_increases: bool,
    pub reduce_first: Option<usize>,
}

/// No cross-netting. A failed or stale observation can only decrease equity.
/// reduce_first is a suggestion to the caller, never an authorization.
pub fn assess(units: &[Exposure]) -> Assessment {
    let mut out = Assessment {
        shortfall: 0,
        local_floor_met: !units.is_empty(),
        stress_met: !units.is_empty(),
        cancel_increases: false,
        reduce_first: None,
    };
    let mut worst = 0;
    for (i, u) in units.iter().enumerate() {
        let reliable = u.verified && u.fresh && !u.unresolved;
        let equity = i128::from(if reliable { u.equity } else { u.equity.min(0) });
        let maintenance = i128::from(u.maintenance);
        out.shortfall += (maintenance - equity).max(0) as u128;
        let gap = 3 * maintenance - 2 * equity;
        out.local_floor_met &= reliable && gap <= 0 && !matches!(u.unit, Unit::Isolated(..));
        out.stress_met &= reliable
            && u.stress
                .is_some_and(|(e, m)| i128::from(e) >= i128::from(m));
        if gap > worst {
            worst = gap;
            out.reduce_first = Some(i);
        }
    }
    out.cancel_increases = !(out.local_floor_met && out.stress_met);
    out
}
