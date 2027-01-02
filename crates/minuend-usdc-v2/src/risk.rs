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

/// Offline scenario, not an observation authenticated by either venue.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct BtcCrossScenario {
    venue: Venue,
    account: String,
    commitment: String,
    pub(super) position_e8: String,
    equity_e6: String,
    maintenance_e6: crate::Units,
}

impl crate::AccountStatus {
    pub(crate) fn validate_risk_reserve(
        &self,
        scenario: BtcCrossScenario,
        permit: &crate::Permit,
        amount: crate::Units,
    ) -> crate::Result<()> {
        let (_, need) = self.evaluate_cross(scenario)?;
        crate::require(
            permit.action == crate::Action::ToCore
                && permit.max_fee.0 == 0
                && self.reserved.0 == 0
                && self.queued_to_core.0 == 0
                && self.queued_to_wallet.0 == 0
                && u128::from(amount.0) == need,
            "risk reservation mismatch",
        )
    }

    pub fn btc_cross_risk(&self, input: BtcCrossScenario) -> crate::Result<serde_json::Value> {
        Ok(self.evaluate_cross(input)?.0)
    }

    fn evaluate_cross(&self, input: BtcCrossScenario) -> crate::Result<(serde_json::Value, u128)> {
        let proof = &self.checkpoint.proof;
        crate::require(
            input.venue == proof.venue
                && input.account == proof.account
                && input.commitment == self.checkpoint.commitment,
            "scenario context mismatch",
        )?;
        let signed = |s: &str| {
            s.parse::<i64>()
                .ok()
                .filter(|v| v.to_string() == s)
                .ok_or("invalid scenario units")
        };
        crate::require(
            !self
                .eth_cross_v1
                .as_ref()
                .is_some_and(|m| m.position_e8 != "0"),
            "open ETH position requires portfolio-risk",
        )?;
        if let Some(cross) = &self.btc_cross_v1 {
            crate::require(
                cross.position_e8 == input.position_e8,
                "position disagrees with fill history",
            )?;
        }
        let size = signed(&input.position_e8)?;
        let equity = signed(&input.equity_e6)?;
        let result = assess(&[Exposure {
            unit: match proof.venue {
                Venue::Hl => Unit::HlCross,
                Venue::Lighter => Unit::LighterCross,
            },
            equity,
            maintenance: input.maintenance_e6.0,
            verified: false,
            fresh: false,
            unresolved: true,
            stress: None,
        }]);
        // A comparison only. Cash stays in its wallet and is never margin.
        let uncovered = result
            .shortfall
            .saturating_sub(u128::from(self.available.0));
        Ok((
            serde_json::json!({
                "domain": "minuend/usdc/btc-cross-scenario/v1",
                "ledger": self,
                "scenario": input,
                "verified": false,
                "side": match size.signum() { -1 => "short", 1 => "long", _ => "flat" },
                "conservative_shortfall_e6": result.shortfall.to_string(),
                "excess_over_wallet_available_e6": uncovered.to_string(),
                "cancel_increases": result.cancel_increases,
                "local_floor_met": result.local_floor_met,
                "stress_met": result.stress_met,
            }),
            result.shortfall,
        ))
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReserveRequest {
    scenario: BtcCrossScenario,
    permit: crate::Permit,
    block: u64,
}

impl crate::State {
    /// Rehearse the exact reserve transition on private state. The caller
    /// must explicitly apply the returned event to the same pinned snapshot.
    pub fn plan_risk(self, pin: &str, request: ReserveRequest) -> crate::Result<serde_json::Value> {
        use crate::{require, Action, Event, Mode, Units};
        let view = self.status(Mode::Rehearsal, pin)?;
        let ReserveRequest {
            scenario,
            permit,
            block,
        } = request;
        require(
            permit.action == Action::ToCore
                && permit.binding == self.binding
                && permit.recipient == self.binding.account
                && permit.max_fee == Units(0),
            "expected local zero-fee to_core permit",
        )?;
        let (risk, need) = view.evaluate_cross(scenario.clone())?;
        let (decision, event, preview) = if need == 0 {
            ("no_reservation", None, None)
        } else if view.reserved.0 > 0 || view.queued_to_core.0 > 0 || view.queued_to_wallet.0 > 0 {
            ("wait_for_open_transfer", None, None)
        } else if need > u128::from(view.available.0) {
            let action = if view.pending_return.0 > 0 || view.pending_refund.0 > 0 {
                "wait_for_delivery_or_reduce"
            } else {
                "insufficient_cash_review_reduction"
            };
            (action, None, None)
        } else {
            let amount = Units(need as u64);
            let event = if view.btc_cross_v1.is_some() {
                Event::RiskReserveV1 {
                    scenario,
                    permit,
                    amount,
                    block,
                }
            } else {
                Event::Reserve {
                    permit,
                    amount,
                    block,
                }
            };
            let (_, next) = self.advance(Mode::Rehearsal, pin, event.clone())?;
            ("reserve_local_cash", Some(event), Some(next.commitment))
        };
        Ok(serde_json::json!({
            "domain": "minuend/usdc/rehearsal/reserve-plan/v1",
            "risk": risk, "decision": decision, "event": event,
            "preview_commitment": preview, "published": false
        }))
    }
}

/// Cross-market stress inputs share one account equity and one wallet.
/// Market order is an explicit advisory priority, never an order or hold.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct PortfolioScenario {
    venue: Venue,
    account: String,
    commitment: String,
    equity_e6: String,
    markets: Vec<MarketInput>,
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct MarketInput {
    market: String,
    position_e8: String,
    maintenance_e6: crate::Units,
}

impl crate::AccountStatus {
    pub fn portfolio_risk(&self, input: PortfolioScenario) -> crate::Result<serde_json::Value> {
        Ok(self.allocate_portfolio(&input, false)?.0)
    }

    fn allocate_portfolio(
        &self,
        input: &PortfolioScenario,
        reserve: bool,
    ) -> crate::Result<(serde_json::Value, PortfolioAllocation)> {
        use crate::require;
        let proof = &self.checkpoint.proof;
        require(
            input.venue == proof.venue
                && input.account == proof.account
                && input.commitment == self.checkpoint.commitment,
            "portfolio context mismatch",
        )?;
        let equity = input
            .equity_e6
            .parse::<i64>()
            .map_err(|_| "invalid equity")?;
        require(equity.to_string() == input.equity_e6, "invalid equity")?;
        require(
            !input.markets.is_empty() && input.markets.len() <= 32,
            "invalid market count",
        )?;
        let mut seen = std::collections::BTreeSet::new();
        let deficit = u128::from(equity.min(0).unsigned_abs());
        let cash = u128::from(self.available.0);
        let mut remaining = cash.saturating_sub(deficit);
        let mut total = 0u128;
        let mut rows = Vec::new();
        let mut allocations = Vec::new();
        for m in &input.markets {
            require(
                !m.market.is_empty()
                    && m.market.len() <= 16
                    && m.market
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                    && seen.insert(m.market.as_str()),
                "invalid or duplicate market",
            )?;
            let size = m
                .position_e8
                .parse::<i64>()
                .map_err(|_| "invalid position")?;
            require(size.to_string() == m.position_e8, "invalid position")?;
            let history = match m.market.as_str() {
                "BTC" => self.btc_cross_v1.as_ref(),
                "ETH" => self.eth_cross_v1.as_ref(),
                _ => None,
            };
            let recorded = history.is_some();
            if reserve {
                require(
                    recorded && size != 0 && m.maintenance_e6.0 > 0,
                    "reservation requires recorded open markets and maintenance",
                )?;
            }
            if let Some(book) = history {
                require(
                    book.position_e8 == m.position_e8,
                    "position disagrees with fill history",
                )?;
            }
            let need = u128::from(m.maintenance_e6.0);
            let allocation = remaining.min(need);
            allocations.push(crate::Units(allocation as u64));
            remaining -= allocation;
            total += need;
            rows.push(serde_json::json!({
                "scenario": m, "position_from_replay": recorded,
                "allocated_e6": allocation.to_string(), "uncovered_e6": (need - allocation).to_string()
            }));
        }
        require(
            seen.contains("BTC")
                || !self
                    .btc_cross_v1
                    .as_ref()
                    .is_some_and(|b| b.position_e8 != "0"),
            "missing open BTC position",
        )?;
        require(
            seen.contains("ETH")
                || !self
                    .eth_cross_v1
                    .as_ref()
                    .is_some_and(|b| b.position_e8 != "0"),
            "missing open ETH position",
        )?;
        let report = serde_json::json!({
            "domain": "minuend/usdc/portfolio-risk/v1", "ledger": self, "markets": rows,
            "equity_e6": input.equity_e6, "maintenance_e6": total.to_string(),
            "deficit_allocation_e6": cash.min(deficit).to_string(),
            "conservative_shortfall_e6": (total + deficit).to_string(),
            "excess_over_wallet_available_e6": (total + deficit).saturating_sub(cash).to_string(),
            "unallocated_e6": remaining.to_string(), "verified": false,
            "cancel_increases": true, "read_only": true
        });
        // Each component is bounded by the same u64 wallet balance.
        Ok((
            report,
            PortfolioAllocation {
                deficit: crate::Units(cash.min(deficit) as u64),
                by_priority: allocations,
                total: crate::Units((cash - remaining) as u64),
            },
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortfolioAllocation {
    deficit: crate::Units,
    by_priority: Vec<crate::Units>,
    pub(super) total: crate::Units,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortfolioRequest {
    scenario: PortfolioScenario,
    permit: crate::Permit,
    block: u64,
}

impl crate::AccountStatus {
    pub(super) fn portfolio_hold(
        &self,
        scenario: &PortfolioScenario,
        permit: &crate::Permit,
    ) -> crate::Result<(serde_json::Value, PortfolioAllocation)> {
        crate::require(
            permit.action == crate::Action::ToCore
                && permit.max_fee.0 == 0
                && self.reserved.0 == 0
                && self.queued_to_core.0 == 0
                && self.queued_to_wallet.0 == 0,
            "expected local portfolio permit and no open transfer",
        )?;
        self.allocate_portfolio(scenario, true)
    }
}

impl crate::State {
    pub fn plan_portfolio(
        self,
        pin: &str,
        request: PortfolioRequest,
    ) -> crate::Result<serde_json::Value> {
        let view = self.status(crate::Mode::Rehearsal, pin)?;
        let PortfolioRequest {
            scenario,
            permit,
            block,
        } = request;
        let (risk, allocation) = view.portfolio_hold(&scenario, &permit)?;
        let event = crate::Event::PortfolioReserveV1 {
            scenario,
            permit,
            block,
            allocation,
        };
        let (_, next) = self.advance(crate::Mode::Rehearsal, pin, event.clone())?;
        Ok(serde_json::json!({
            "domain": "minuend/usdc/rehearsal/portfolio-plan/v1",
            "risk": risk, "event": event, "preview_commitment": next.commitment,
            "published": false, "cancel_increases": true
        }))
    }
}

/// Local funding purpose only. Cross margin on the venue is account-wide.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortfolioLeg {
    purpose: String,
    permit: crate::Permit,
}

impl crate::Book {
    pub(super) fn reserve_portfolio_legs(
        &mut self,
        binding: &crate::Binding,
        scenario: &PortfolioScenario,
        allocation: &PortfolioAllocation,
        legs: &[PortfolioLeg],
    ) -> crate::Result<()> {
        use crate::{require, Action};
        // Require the exact open positions, including any newly opened market.
        for (symbol, position) in [("BTC", self.btc.position), ("ETH", self.eth.position)] {
            let planned = scenario.markets.iter().find(|m| m.market == symbol);
            require(
                planned.map_or(position == 0, |m| m.position_e8 == position.to_string()),
                "portfolio positions changed",
            )?;
        }
        let expected = std::iter::once(("account_deficit", allocation.deficit))
            .chain(
                scenario
                    .markets
                    .iter()
                    .zip(&allocation.by_priority)
                    .map(|(m, amount)| (m.market.as_str(), *amount)),
            )
            .filter(|(_, amount)| amount.0 != 0);
        let mut supplied = legs.iter();
        let mut total = 0;
        for (purpose, amount) in expected {
            let leg = supplied.next().ok_or("missing portfolio leg")?;
            require(
                leg.purpose == purpose
                    && leg.permit.action == Action::ToCore
                    && leg.permit.max_fee.0 == 0
                    && leg.permit.limit == amount,
                "portfolio leg mismatch",
            )?;
            self.reserve(binding, &leg.permit, amount)?;
            total = crate::add(total, amount.0)?;
        }
        require(
            supplied.next().is_none() && total == allocation.total.0,
            "invalid portfolio split",
        )
    }
}
