//! External venues (unified account E2): bonded executors, user-signed
//! intents and executor-signed venue reports.
//!
//! The user's money stays at the venue (Hyperliquid, Lighter). The user
//! signs an INTENT on Coalesce (venue, market, side, quantity, limit price,
//! and which executor may act on it); a bonded EXECUTOR places the order at
//! the venue and reports back with a `VenueReport` that must cite the
//! intent. The chain only accepts a fill that the intent allows (enough
//! unfilled quantity, price inside the limit), so a report that disagrees
//! with the intent can never be applied — an operator that applies one
//! anyway is caught by the F6 predicate from the `int:` leaf and the `vr:`
//! op descriptor alone. What the chain cannot check is whether the
//! reported numbers are TRUE at the venue (Obyte cannot read Hyperliquid);
//! the executor's bond is what a later venue-side proof would slash.
//!
//! Each report also carries the venue account's equity and maintenance
//! margin (USD). The venue LIABILITY that health subtracts is the shortfall
//! `max(0, mm − equity)` per venue account: Coalesce collateral backs a
//! venue account that is under water, a surplus at the venue is not
//! counted (no cross-venue credit without a lock).

use crate::{ChainState, StateError};
use minuend_types::{AccountId, Height, Price, Usd, COLLATERAL_ASSET};
use std::collections::BTreeMap;

/// Minimum executor bond, in asset-0 units (1_000 USD).
pub const EXECUTOR_MIN_BOND: u128 = 1_000 * minuend_types::USD_SCALE as u128;
/// Heights between `UnbondExecutor` and the bond's return.
pub const EXECUTOR_UNBOND_HEIGHTS: Height = 256;
/// Open intents per account.
pub const MAX_INTENTS_PER_ACCOUNT: usize = 32;
/// Venue accounts per Coalesce account.
pub const MAX_VENUES_PER_ACCOUNT: usize = 4;
/// Open positions per venue account.
pub const MAX_VENUE_POSITIONS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Executor {
    /// Bond in asset-0 units.
    pub bond: u128,
    /// Height the bond returns at; `None` while active.
    pub unlock: Option<Height>,
}

impl Executor {
    pub fn active(&self) -> bool {
        self.unlock.is_none()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Intent {
    pub executor: AccountId,
    pub venue: u8,
    pub market: u32,
    pub buy: bool,
    pub qty: u64,
    /// Worst acceptable price (buy: highest, sell: lowest), `PRICE_SCALE`.
    pub limit: Price,
    /// Quantity already reported filled.
    pub filled: u64,
}

impl Intent {
    /// Whether a fill of `qty` at `px` is allowed by this intent.
    pub fn allows(&self, qty: u64, px: Price) -> bool {
        if qty == 0 {
            return true; // a pure balance refresh moves no position
        }
        let room = self.qty.saturating_sub(self.filled);
        let price_ok = if self.buy {
            px <= self.limit
        } else {
            px >= self.limit
        };
        qty <= room && px > 0 && price_ok
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VenueAccount {
    /// Executor that reports this venue account.
    pub executor: AccountId,
    /// Account value at the venue (USD, `USD_SCALE`).
    pub equity: Usd,
    /// Maintenance margin the venue requires (USD, `USD_SCALE`).
    pub mm: Usd,
    /// Height of the last report.
    pub height: Height,
    /// Signed position per venue market.
    pub positions: BTreeMap<u32, i64>,
}

impl VenueAccount {
    /// Shortfall Coalesce collateral has to cover.
    pub fn liability(&self) -> Usd {
        self.mm.saturating_sub(self.equity).max(0)
    }
}

/// One venue report (the `VenueReport` op's payload).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub venue: u8,
    pub intent: u64,
    pub fill_qty: u64,
    pub fill_px: Price,
    pub equity: Usd,
    pub mm: Usd,
}

impl ChainState {
    /// `BondExecutor`: lock `amount` of asset 0 as (more) executor bond.
    pub fn apply_bond_executor(&mut self, who: AccountId, amount: Usd) -> Result<(), StateError> {
        if amount <= 0 {
            return Err(StateError::Insufficient);
        }
        let mut ex = self.executors.get(&who).copied().unwrap_or(Executor {
            bond: 0,
            unlock: None,
        });
        if !ex.active() {
            return Err(StateError::Invalid);
        }
        ex.bond = ex
            .bond
            .checked_add(amount as u128)
            .ok_or(StateError::Overflow)?;
        if ex.bond < EXECUTOR_MIN_BOND {
            return Err(StateError::Insufficient);
        }
        let mut acct = self.account_copy(who);
        acct.debit_asset(COLLATERAL_ASSET, amount)?;
        if !self.health_of(&acct).is_healthy() {
            return Err(StateError::Unhealthy);
        }
        self.accounts.insert(who, acct);
        self.executors.insert(who, ex);
        Ok(())
    }

    /// `UnbondExecutor`: stop reporting; the bond returns after
    /// [`EXECUTOR_UNBOND_HEIGHTS`] (released by `release_executor_bonds`).
    pub fn apply_unbond_executor(&mut self, who: AccountId) -> Result<(), StateError> {
        let ex = self.executors.get_mut(&who).ok_or(StateError::NotFound)?;
        if !ex.active() {
            return Err(StateError::Invalid);
        }
        ex.unlock = Some(self.height.saturating_add(EXECUTOR_UNBOND_HEIGHTS));
        Ok(())
    }

    /// End-of-height hook: bonds whose unbonding finished go back to the
    /// executor's asset-0 balance.
    pub fn release_executor_bonds(&mut self, height: Height) {
        let due: Vec<(AccountId, u128)> = self
            .executors
            .iter()
            .filter(|(_, e)| matches!(e.unlock, Some(h) if h <= height))
            .map(|(a, e)| (*a, e.bond))
            .collect();
        for (who, bond) in due {
            self.executors.remove(&who);
            let bal = self.account_mut(who).collateral_mut();
            *bal = bal.saturating_add(i128::try_from(bond).unwrap_or(i128::MAX));
        }
    }

    fn executor_active(&self, who: &AccountId) -> bool {
        self.executors.get(who).is_some_and(|e| e.active())
    }

    /// `SubmitIntent`: the user authorizes `intent.executor` to trade.
    pub fn apply_submit_intent(
        &mut self,
        who: AccountId,
        id: u64,
        intent: Intent,
    ) -> Result<(), StateError> {
        if self.intents.contains_key(&(who, id)) {
            return Err(StateError::Exists);
        }
        if intent.qty == 0 || intent.filled != 0 || intent.limit <= 0 {
            return Err(StateError::Invalid);
        }
        if !self.executor_active(&intent.executor) {
            return Err(StateError::NotFound);
        }
        if self.open_intents(who) >= MAX_INTENTS_PER_ACCOUNT {
            return Err(StateError::TooMany);
        }
        self.intents.insert((who, id), intent);
        Ok(())
    }

    fn open_intents(&self, who: AccountId) -> usize {
        self.intents
            .range((who, 0)..)
            .take_while(|((a, _), _)| *a == who)
            .count()
    }

    /// `CancelIntent`: remove an intent (already reported fills stay).
    pub fn apply_cancel_intent(&mut self, who: AccountId, id: u64) -> Result<(), StateError> {
        self.intents
            .remove(&(who, id))
            .map(|_| ())
            .ok_or(StateError::NotFound)
    }

    /// `VenueReport`: an executor reports `who`'s venue account, citing
    /// one of `who`'s intents. A fill must be allowed by the intent and
    /// moves the position by ±`fill_qty`; equity and margin are replaced.
    pub fn apply_venue_report(
        &mut self,
        executor: AccountId,
        who: AccountId,
        r: Report,
    ) -> Result<(), StateError> {
        if !self.executor_active(&executor) {
            return Err(StateError::NotFound);
        }
        let mut intent = *self
            .intents
            .get(&(who, r.intent))
            .ok_or(StateError::NotFound)?;
        if intent.executor != executor || intent.venue != r.venue {
            return Err(StateError::NotManager);
        }
        if !intent.allows(r.fill_qty, r.fill_px) || r.mm < 0 {
            return Err(StateError::Invalid);
        }
        let key = (who, r.venue);
        let mut va = match self.venues.get(&key) {
            // A venue account is reported by one executor; another may
            // take over only once the first is no longer active.
            Some(v) if v.executor != executor && self.executor_active(&v.executor) => {
                return Err(StateError::NotManager);
            }
            Some(v) => v.clone(),
            None => {
                let held = self
                    .venues
                    .range((who, 0)..)
                    .take_while(|((a, _), _)| *a == who)
                    .count();
                if held >= MAX_VENUES_PER_ACCOUNT {
                    return Err(StateError::TooMany);
                }
                VenueAccount {
                    executor,
                    equity: 0,
                    mm: 0,
                    height: self.height,
                    positions: BTreeMap::new(),
                }
            }
        };
        if r.fill_qty > 0 {
            let delta = i64::try_from(r.fill_qty).map_err(|_| StateError::Overflow)?;
            let delta = if intent.buy { delta } else { -delta };
            let cur = va.positions.get(&intent.market).copied().unwrap_or(0);
            let next = cur.checked_add(delta).ok_or(StateError::Overflow)?;
            if next == 0 {
                va.positions.remove(&intent.market);
            } else {
                if cur == 0 && va.positions.len() >= MAX_VENUE_POSITIONS {
                    return Err(StateError::TooMany);
                }
                va.positions.insert(intent.market, next);
            }
            intent.filled += r.fill_qty;
        }
        va.executor = executor;
        va.equity = r.equity;
        va.mm = r.mm;
        va.height = self.height;
        self.venues.insert(key, va);
        self.intents.insert((who, r.intent), intent);
        Ok(())
    }

    /// Σ venue shortfalls of `who` (USD).
    pub fn venue_liability(&self, who: AccountId) -> Usd {
        self.venues
            .range((who, 0)..)
            .take_while(|((a, _), _)| *a == who)
            .fold(0i128, |s, (_, v)| s.saturating_add(v.liability()))
    }

    /// Witness strings for the venue books (also hashed into the state
    /// root):
    /// * `vex:{exec_hex}:{bond}:{unlock}` (unlock 0 = active)
    /// * `int:{acct_hex}:{id}:{exec_hex}:{venue}:{market}:{buy 1/0}:{qty}:
    ///   {limit}:{filled}`
    /// * `ven:{acct_hex}:{venue}:{exec_hex}:{equity}:{mm}:{height}`
    /// * `vpos:{acct_hex}:{venue}:{market}:{qty}`
    pub fn venue_wit_leaves(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (who, e) in &self.executors {
            out.push(format!(
                "vex:{}:{}:{}",
                hex::encode(who.0),
                e.bond,
                e.unlock.unwrap_or(0)
            ));
        }
        for ((who, id), i) in &self.intents {
            out.push(format!(
                "int:{}:{}:{}:{}:{}:{}:{}:{}:{}",
                hex::encode(who.0),
                id,
                hex::encode(i.executor.0),
                i.venue,
                i.market,
                u8::from(i.buy),
                i.qty,
                i.limit,
                i.filled
            ));
        }
        for ((who, venue), v) in &self.venues {
            let a = hex::encode(who.0);
            out.push(format!(
                "ven:{}:{}:{}:{}:{}:{}",
                a,
                venue,
                hex::encode(v.executor.0),
                v.equity,
                v.mm,
                v.height
            ));
            for (m, q) in &v.positions {
                out.push(format!("vpos:{a}:{venue}:{m}:{q}"));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use minuend_types::{PRICE_SCALE, USD_SCALE};

    fn ex() -> AccountId {
        AccountId([7; 32])
    }
    fn alice() -> AccountId {
        AccountId([1; 32])
    }
    const BOND: Usd = EXECUTOR_MIN_BOND as Usd;
    fn usd(n: i128) -> Usd {
        n * USD_SCALE as i128
    }
    fn px(n: i64) -> Price {
        n * PRICE_SCALE as i64
    }

    /// Bonded executor, alice with 100 USD of asset 0 (priced at $1) and
    /// a buy intent #1: up to 10 of market 5 on venue 1, limit $100.
    fn setup() -> ChainState {
        let mut st = ChainState::new();
        st.prices.insert(COLLATERAL_ASSET, px(1));
        st.account_mut(ex()).credit(BOND).unwrap();
        st.apply_bond_executor(ex(), BOND).unwrap();
        st.account_mut(alice()).credit(usd(100)).unwrap();
        st.apply_submit_intent(alice(), 1, intent(true, 10, px(100)))
            .unwrap();
        st
    }
    fn intent(buy: bool, qty: u64, limit: Price) -> Intent {
        Intent {
            executor: ex(),
            venue: 1,
            market: 5,
            buy,
            qty,
            limit,
            filled: 0,
        }
    }
    fn report(intent: u64, fill_qty: u64, fill_px: Price, equity: Usd, mm: Usd) -> Report {
        Report {
            venue: 1,
            intent,
            fill_qty,
            fill_px,
            equity,
            mm,
        }
    }

    #[test]
    fn executor_bond_lifecycle() {
        let mut st = ChainState::new();
        st.account_mut(ex()).credit(BOND).unwrap();
        // Below the minimum: refused, nothing written.
        assert_eq!(
            st.apply_bond_executor(ex(), BOND - 1),
            Err(StateError::Insufficient)
        );
        assert!(st.executors.is_empty());
        st.apply_bond_executor(ex(), BOND).unwrap();
        assert_eq!(st.accounts[&ex()].collateral(), 0);
        st.apply_unbond_executor(ex()).unwrap();
        assert_eq!(st.apply_unbond_executor(ex()), Err(StateError::Invalid));
        assert_eq!(st.apply_bond_executor(ex(), 1), Err(StateError::Invalid));
        // Not due yet, then due.
        st.release_executor_bonds(EXECUTOR_UNBOND_HEIGHTS - 1);
        assert!(st.executors.contains_key(&ex()));
        st.release_executor_bonds(EXECUTOR_UNBOND_HEIGHTS);
        assert!(st.executors.is_empty());
        assert_eq!(st.accounts[&ex()].collateral(), BOND);
    }

    #[test]
    fn reports_must_fit_the_cited_intent() {
        let mut st = setup();
        let before = st.state_root();
        // Over the intent's quantity, worse than the limit, a zero price,
        // the wrong venue or an unknown intent: all refused untouched.
        for (r, e) in [
            (report(1, 11, px(90), 0, 0), StateError::Invalid),
            (report(1, 5, px(101), 0, 0), StateError::Invalid),
            (report(1, 5, 0, 0, 0), StateError::Invalid),
            (report(2, 5, px(90), 0, 0), StateError::NotFound),
            (report(1, 0, 0, 0, -1), StateError::Invalid),
        ] {
            assert_eq!(st.apply_venue_report(ex(), alice(), r), Err(e));
        }
        let mut wrong_venue = report(1, 1, px(90), 0, 0);
        wrong_venue.venue = 2;
        assert_eq!(
            st.apply_venue_report(ex(), alice(), wrong_venue),
            Err(StateError::NotManager)
        );
        // Only the intent's executor may report against it.
        st.account_mut(AccountId([8; 32])).credit(BOND).unwrap();
        st.apply_bond_executor(AccountId([8; 32]), BOND).unwrap();
        assert_eq!(
            st.apply_venue_report(AccountId([8; 32]), alice(), report(1, 1, px(90), 0, 0)),
            Err(StateError::NotManager)
        );
        st.executors.remove(&AccountId([8; 32]));
        st.accounts.remove(&AccountId([8; 32]));
        assert_eq!(st.state_root(), before);
        // Two partial fills up to the full quantity, then a refresh.
        st.apply_venue_report(ex(), alice(), report(1, 4, px(99), usd(50), usd(10)))
            .unwrap();
        st.apply_venue_report(ex(), alice(), report(1, 6, px(100), usd(60), usd(12)))
            .unwrap();
        assert_eq!(st.intents[&(alice(), 1)].filled, 10);
        assert_eq!(
            st.apply_venue_report(ex(), alice(), report(1, 1, px(90), 0, 0)),
            Err(StateError::Invalid)
        );
        st.apply_venue_report(ex(), alice(), report(1, 0, 0, usd(61), usd(12)))
            .unwrap();
        let va = &st.venues[&(alice(), 1)];
        assert_eq!(va.positions[&5], 10);
        assert_eq!((va.equity, va.mm), (usd(61), usd(12)));
        // A sell intent reduces the position and respects a floor price.
        st.apply_submit_intent(alice(), 2, intent(false, 10, px(80)))
            .unwrap();
        assert_eq!(
            st.apply_venue_report(ex(), alice(), report(2, 10, px(79), 0, 0)),
            Err(StateError::Invalid)
        );
        st.apply_venue_report(ex(), alice(), report(2, 10, px(80), usd(70), 0))
            .unwrap();
        assert!(st.venues[&(alice(), 1)].positions.is_empty());
    }

    #[test]
    fn venue_shortfall_counts_against_health() {
        let mut st = setup();
        assert!(st.health(alice()).is_healthy());
        // Venue equity 20 against 150 of maintenance margin: 130 short,
        // more than alice's 100 of collateral.
        st.apply_venue_report(ex(), alice(), report(1, 1, px(100), usd(20), usd(150)))
            .unwrap();
        assert_eq!(st.venue_liability(alice()), usd(130));
        let h = st.health(alice());
        assert_eq!(h.health, usd(-30));
        assert!(!h.is_healthy());
        // A surplus at the venue is not counted.
        st.apply_venue_report(ex(), alice(), report(1, 0, 0, usd(500), usd(150)))
            .unwrap();
        assert_eq!(st.venue_liability(alice()), 0);
        assert_eq!(st.health(alice()).health, usd(100));
    }

    #[test]
    fn executor_takeover_and_caps() {
        let mut st = setup();
        st.apply_venue_report(ex(), alice(), report(1, 1, px(100), 0, 0))
            .unwrap();
        // A second executor cannot take over an active one's venue account.
        let ex2 = AccountId([8; 32]);
        st.account_mut(ex2).credit(BOND).unwrap();
        st.apply_bond_executor(ex2, BOND).unwrap();
        let mut i2 = intent(true, 5, px(100));
        i2.executor = ex2;
        st.apply_submit_intent(alice(), 3, i2).unwrap();
        assert_eq!(
            st.apply_venue_report(ex2, alice(), report(3, 1, px(100), 0, 0)),
            Err(StateError::NotManager)
        );
        // Once the first unbonds, the second may report it.
        st.apply_unbond_executor(ex()).unwrap();
        st.apply_venue_report(ex2, alice(), report(3, 1, px(100), 0, 0))
            .unwrap();
        assert_eq!(st.venues[&(alice(), 1)].executor, ex2);
        assert_eq!(st.venues[&(alice(), 1)].positions[&5], 2);
        // Intents: unknown executor, duplicate id, zero qty, cap.
        assert_eq!(
            st.apply_submit_intent(alice(), 9, intent(true, 1, px(1))),
            Err(StateError::NotFound),
            "unbonding executor takes no new intents"
        );
        assert_eq!(
            st.apply_submit_intent(alice(), 3, i2),
            Err(StateError::Exists)
        );
        let mut z = i2;
        z.qty = 0;
        assert_eq!(
            st.apply_submit_intent(alice(), 4, z),
            Err(StateError::Invalid)
        );
        for id in 10..(10 + MAX_INTENTS_PER_ACCOUNT as u64 - 2) {
            st.apply_submit_intent(alice(), id, i2).unwrap();
        }
        assert_eq!(
            st.apply_submit_intent(alice(), 99, i2),
            Err(StateError::TooMany)
        );
        st.apply_cancel_intent(alice(), 10).unwrap();
        st.apply_submit_intent(alice(), 99, i2).unwrap();
        assert_eq!(
            st.apply_cancel_intent(alice(), 10),
            Err(StateError::NotFound)
        );
    }

    #[test]
    fn venue_books_are_witnessed() {
        let mut st = setup();
        st.apply_venue_report(ex(), alice(), report(1, 3, px(99), usd(5), usd(2)))
            .unwrap();
        let leaves = crate::wit_leaves(&st);
        let (e, a) = (hex::encode(ex().0), hex::encode(alice().0));
        for want in [
            format!("vex:{e}:{BOND}:0"),
            format!("int:{a}:1:{e}:1:5:1:10:{}:3", px(100)),
            format!("ven:{a}:1:{e}:{}:{}:0", usd(5), usd(2)),
            format!("vpos:{a}:1:5:3"),
        ] {
            assert!(leaves.contains(&want), "missing {want}");
        }
        let root = st.state_root();
        st.venues.get_mut(&(alice(), 1)).unwrap().mm += 1;
        assert_ne!(st.state_root(), root);
    }
}
