//! Active triggers (unified account E4): the end-of-height pass that
//! checks health and liquidates on its own, plus user-registered
//! conditions ("when my health ratio drops below X, do Y").
//!
//! The pass runs in `Engine::commit_height` — the one deterministic point
//! of a height that every replay reaches identically — in two parts: the
//! user triggers FIRST (before the end-of-height prunes and bond
//! releases, so they see exactly the last unit's post state), the netting
//! LAST (after the bond releases). Both results are inside the committed
//! post-hook wit_root.
//!
//! Determinism and per-height work:
//! * the at-risk set is every account with a loan or a venue account, in
//!   account-id order (BTreeMap keys, no hashing order anywhere);
//! * user triggers (H14): EVERY at-risk account, every height: its health
//!   ratio is computed ONCE, on that state, and every trigger whose
//!   threshold it is below fires (id order) and is removed (one-shot).
//!   Nothing an account's triggers do moves another account's health, so
//!   "this trigger should (not) have fired" is one walk of the account
//!   over the last unit's post tree (`minuend_dispute_health.aa`, mode
//!   `trig`). The work is bounded like the netting: borrowers need a
//!   credit line, venue accounts an executor's report, and each account
//!   holds at most [`MAX_TRIGGERS_PER_ACCOUNT`] triggers;
//! * netting: EVERY account with a loan, every height, in id order: while
//!   it is liquidatable, each loan is netted against the account's own
//!   balance of the loan asset (`apply_liquidate(None, ..)`, no reward).
//!   The work is bounded by the borrowers (each needs a pool manager's
//!   credit line and must stay healthy when it borrows) times
//!   [`crate::lending::MAX_LOANS_PER_ACCOUNT`].
//!
//! Netting has no cap and no window on purpose: the F5 predicate ("should
//! have liquidated but did not") then needs no operator-reported count.
//! After an honest pass no account in the end-of-height tree is unhealthy
//! while it holds a positive balance of an asset it owes, so such an
//! account is fraud on its own. `trigger_stats` (witness leaf `trg:`) is
//! informational: nothing judges by it.

use crate::{ChainState, Intent, StateError};
use minuend_types::{AccountId, AssetId, Height, Price};

/// User triggers per account.
pub const MAX_TRIGGERS_PER_ACCOUNT: usize = 4;
/// Highest threshold a trigger may use (ratio 5.0).
pub const MAX_TRIGGER_BPS: u64 = 50_000;
/// Intent ids created by reduce triggers have this bit set (user ids
/// should stay below it).
pub const TRIGGER_INTENT_BIT: u64 = 1 << 63;

/// What a trigger does when it fires.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TriggerAction {
    /// Repay up to `amount` of the `asset` loan from the own balance.
    Repay { asset: AssetId, amount: u128 },
    /// Ask the venue's executor to reduce the `market` position by up to
    /// `qty`: creates a reduce intent (market order: no price limit).
    Reduce { venue: u8, market: u32, qty: u64 },
}

impl TriggerAction {
    /// Wire/witness form `(kind, a, b, c)`.
    pub fn parts(&self) -> (u8, u32, u32, u128) {
        match *self {
            TriggerAction::Repay { asset, amount } => (0, asset.0, 0, amount),
            TriggerAction::Reduce { venue, market, qty } => {
                (1, u32::from(venue), market, u128::from(qty))
            }
        }
    }

    /// Inverse of [`TriggerAction::parts`].
    pub fn from_parts(kind: u8, a: u32, b: u32, c: u128) -> Option<Self> {
        match kind {
            0 => Some(TriggerAction::Repay {
                asset: AssetId(a),
                amount: c,
            }),
            1 => Some(TriggerAction::Reduce {
                venue: u8::try_from(a).ok()?,
                market: b,
                qty: u64::try_from(c).ok()?,
            }),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Trigger {
    /// Fires when the health ratio (collateral value / liabilities, bps)
    /// is below this.
    pub below_bps: u64,
    pub action: TriggerAction,
}

/// What the last end-of-height pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TriggerStats {
    /// Accounts in the at-risk set.
    pub at_risk: u32,
    /// Accounts whose user triggers were checked this pass.
    pub checked: u32,
    /// Liquidation steps executed (every borrower is netted each pass).
    pub liquidations: u32,
    /// User triggers fired.
    pub fired: u32,
}

impl ChainState {
    /// Health ratio of `who` in bps (`u64::MAX` without liabilities, 0
    /// with an unpriced debt).
    pub fn health_ratio_bps(&self, who: AccountId) -> u64 {
        let h = self.health(who);
        if h.unpriced_debt {
            return 0;
        }
        if h.liabilities <= 0 {
            return u64::MAX;
        }
        let r = h.collateral_value.max(0).saturating_mul(10_000) / h.liabilities;
        u64::try_from(r).unwrap_or(u64::MAX)
    }

    /// `SetTrigger`: register (or replace) trigger `id` of `who`.
    pub fn apply_set_trigger(
        &mut self,
        who: AccountId,
        id: u8,
        trigger: Trigger,
    ) -> Result<(), StateError> {
        if trigger.below_bps == 0 || trigger.below_bps > MAX_TRIGGER_BPS {
            return Err(StateError::Invalid);
        }
        match trigger.action {
            TriggerAction::Repay { asset, amount } => {
                if amount == 0 || !self.assets.contains_key(&asset) {
                    return Err(StateError::Invalid);
                }
            }
            TriggerAction::Reduce { qty, .. } => {
                if qty == 0 {
                    return Err(StateError::Invalid);
                }
            }
        }
        let held = self
            .triggers
            .range((who, 0)..)
            .take_while(|((a, _), _)| *a == who)
            .count();
        if !self.triggers.contains_key(&(who, id)) && held >= MAX_TRIGGERS_PER_ACCOUNT {
            return Err(StateError::TooMany);
        }
        self.triggers.insert((who, id), trigger);
        Ok(())
    }

    /// `CancelTrigger`.
    pub fn apply_cancel_trigger(&mut self, who: AccountId, id: u8) -> Result<(), StateError> {
        self.triggers
            .remove(&(who, id))
            .map(|_| ())
            .ok_or(StateError::NotFound)
    }

    /// Accounts with a loan or a venue account, in id order.
    pub fn at_risk_accounts(&self) -> Vec<AccountId> {
        let mut v: Vec<AccountId> = self
            .loans
            .keys()
            .map(|(a, _)| *a)
            .chain(self.venues.keys().map(|(a, _)| *a))
            .collect();
        v.sort();
        v.dedup();
        v
    }

    /// Both parts of the pass back to back (tests; `commit_height` runs
    /// the bond releases between them).
    pub fn run_triggers(&mut self, height: Height) {
        self.run_user_triggers(height);
        self.run_netting();
    }

    /// User triggers of every at-risk account (see the module docs).
    pub fn run_user_triggers(&mut self, height: Height) {
        let all = self.at_risk_accounts();
        let mut stats = TriggerStats {
            at_risk: all.len() as u32,
            checked: all.len() as u32,
            ..TriggerStats::default()
        };
        for who in &all {
            stats.fired += self.fire_user_triggers(*who, height);
        }
        // No window any more (H14): the cursor stays empty.
        self.trigger_cursor = None;
        self.trigger_stats = stats;
    }

    /// Netting: every borrower, after the user triggers had their say.
    pub fn run_netting(&mut self) {
        let mut stats = self.trigger_stats;
        let mut borrowers: Vec<AccountId> = self.loans.keys().map(|(a, _)| *a).collect();
        borrowers.dedup();
        for who in &borrowers {
            let loans: Vec<AssetId> = self
                .loans
                .range((*who, AssetId(0))..)
                .take_while(|((a, _), _)| a == who)
                .map(|((_, asset), _)| *asset)
                .collect();
            for asset in loans {
                if !self.liquidatable(*who) {
                    break;
                }
                if self
                    .apply_liquidate(None, *who, asset, asset, u128::MAX)
                    .is_ok()
                {
                    stats.liquidations += 1;
                }
            }
        }
        self.trigger_stats = stats;
    }

    /// Fire `who`'s crossed triggers (id order, one-shot), all judged on
    /// the ratio before the first fires. Returns how many fired. A failing
    /// action (no balance, no position, intent cap) still consumes its
    /// trigger.
    fn fire_user_triggers(&mut self, who: AccountId, height: Height) -> u32 {
        let mine: Vec<(u8, Trigger)> = self
            .triggers
            .range((who, 0)..)
            .take_while(|((a, _), _)| *a == who)
            .map(|((_, id), t)| (*id, *t))
            .collect();
        let mut fired = 0;
        if mine.is_empty() {
            return 0;
        }
        let ratio = self.health_ratio_bps(who);
        for (id, t) in mine {
            if ratio >= t.below_bps {
                continue;
            }
            self.triggers.remove(&(who, id));
            fired += 1;
            let _ = match t.action {
                TriggerAction::Repay { asset, amount } => {
                    let bal = self.account_copy(who).balance(asset).max(0) as u128;
                    let pay = amount.min(bal).min(self.loan_owed(who, asset));
                    match i128::try_from(pay) {
                        Ok(p) if p > 0 => self.apply_repay(who, asset, p),
                        _ => Err(StateError::Insufficient),
                    }
                }
                TriggerAction::Reduce { venue, market, qty } => {
                    self.reduce_intent(who, id, height, venue, market, qty)
                }
            };
        }
        fired
    }

    /// Reduce intent for the venue account's executor: opposite side of the
    /// position, at most its size, no price limit.
    fn reduce_intent(
        &mut self,
        who: AccountId,
        trigger_id: u8,
        height: Height,
        venue: u8,
        market: u32,
        qty: u64,
    ) -> Result<(), StateError> {
        let va = self.venues.get(&(who, venue)).ok_or(StateError::NotFound)?;
        let pos = va.positions.get(&market).copied().unwrap_or(0);
        if pos == 0 {
            return Err(StateError::NotFound);
        }
        let buy = pos < 0;
        let intent = Intent {
            executor: va.executor,
            venue,
            market,
            buy,
            qty: qty.min(pos.unsigned_abs()),
            limit: if buy { Price::MAX } else { 1 },
            filled: 0,
        };
        let id = TRIGGER_INTENT_BIT | (height << 8) | u64::from(trigger_id);
        self.apply_submit_intent(who, id, intent)
    }

    /// Witness strings for triggers (also hashed into the state root):
    /// * `tg:{acct_hex}:{id}:{below_bps}:{kind}:{a}:{b}:{c}`
    /// * `trg:{cursor_hex or -}:{at_risk}:{checked}:{liquidations}:{fired}`
    ///   — the last pass (the post-hook wit_root of height h carries the
    ///   pass of height h; no height field, so a quiet height changes
    ///   nothing)
    pub fn trigger_wit_leaves(&self) -> Vec<String> {
        let mut out = Vec::new();
        for ((who, id), t) in &self.triggers {
            let (k, a, b, c) = t.action.parts();
            out.push(format!(
                "tg:{}:{}:{}:{}:{}:{}:{}",
                hex::encode(who.0),
                id,
                t.below_bps,
                k,
                a,
                b,
                c
            ));
        }
        let s = &self.trigger_stats;
        out.push(format!(
            "trg:{}:{}:{}:{}:{}",
            self.trigger_cursor
                .map(|c| hex::encode(c.0))
                .unwrap_or_else(|| "-".into()),
            s.at_risk,
            s.checked,
            s.liquidations,
            s.fired
        ));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VenueAccount;
    use minuend_types::{Usd, COLLATERAL_ASSET as A0, PRICE_SCALE, USD_SCALE};

    fn lp() -> AccountId {
        AccountId([1; 32])
    }
    fn bob() -> AccountId {
        AccountId([2; 32])
    }
    fn usd(n: i128) -> Usd {
        n * USD_SCALE as i128
    }

    /// Asset 0 at $1 with a 50% haircut; bob holds 300 and owes 200:
    /// value 150 vs 200 → unhealthy, ratio 7_500 bps.
    fn setup() -> ChainState {
        let mut st = ChainState::new();
        st.prices.insert(A0, PRICE_SCALE as i64);
        st.account_mut(lp()).credit(usd(1_000)).unwrap();
        st.apply_create_pool(lp(), A0, 0).unwrap();
        st.apply_pool_deposit(lp(), A0, usd(1_000)).unwrap();
        st.apply_set_credit_limit(lp(), A0, bob(), u128::MAX)
            .unwrap();
        st.account_mut(bob()).credit(usd(100)).unwrap();
        st.apply_borrow(bob(), A0, usd(200)).unwrap();
        st.assets.get_mut(&A0).unwrap().haircut_bps = 5_000;
        st
    }

    #[test]
    fn end_of_height_pass_nets_unhealthy_loans() {
        let mut st = setup();
        assert_eq!(st.health_ratio_bps(bob()), 7_500);
        st.run_triggers(1);
        // Netted all 300 it holds? No: 200 owed, so 200 repaid, 100 left.
        assert!(!st.loans.contains_key(&(bob(), A0)));
        assert_eq!(st.accounts[&bob()].collateral(), usd(100));
        assert_eq!(st.trigger_stats.liquidations, 1);
        assert_eq!(st.trigger_stats.checked, 1);
        // Nothing at risk any more: the next pass is quiet.
        st.run_triggers(2);
        assert_eq!(st.trigger_stats, TriggerStats::default());
        assert_eq!(st.trigger_cursor, None);
    }

    #[test]
    fn healthy_accounts_are_left_alone_and_quiet_passes_change_nothing() {
        let mut st = setup();
        st.assets.get_mut(&A0).unwrap().haircut_bps = 0; // 300 vs 200
        st.run_triggers(1);
        let leaves = crate::wit_leaves(&st);
        st.run_triggers(2);
        assert_eq!(crate::wit_leaves(&st), leaves);
        assert_eq!(st.loans[&(bob(), A0)].debt, usd(200) as u128);
        assert_eq!(st.trigger_stats.checked, 1);
        assert_eq!(st.trigger_stats.liquidations, 0);
    }

    #[test]
    fn user_repay_trigger_fires_once_before_liquidation() {
        let mut st = setup();
        st.assets.get_mut(&A0).unwrap().haircut_bps = 2_000; // 240/200 = 1.2
        let t = |below_bps, amount| Trigger {
            below_bps,
            action: TriggerAction::Repay { asset: A0, amount },
        };
        st.apply_set_trigger(bob(), 1, t(11_000, 1)).unwrap(); // not crossed
        st.apply_set_trigger(bob(), 2, t(13_000, usd(50) as u128))
            .unwrap();
        st.run_triggers(1);
        assert_eq!(st.trigger_stats.fired, 1);
        assert_eq!(st.loans[&(bob(), A0)].debt, usd(150) as u128);
        assert!(st.triggers.contains_key(&(bob(), 1)));
        assert!(!st.triggers.contains_key(&(bob(), 2)));
        assert_eq!(st.trigger_stats.liquidations, 0);
    }

    #[test]
    fn reduce_trigger_asks_the_executor_to_cut_the_position() {
        let mut st = setup();
        let ex = AccountId([7; 32]);
        st.executors.insert(
            ex,
            crate::Executor {
                bond: 1,
                unlock: None,
            },
        );
        st.venues.insert(
            (bob(), 1),
            VenueAccount {
                executor: ex,
                equity: 0,
                mm: 0,
                height: 0,
                positions: [(5u32, 8i64)].into(),
            },
        );
        st.apply_set_trigger(
            bob(),
            9,
            Trigger {
                below_bps: 20_000,
                action: TriggerAction::Reduce {
                    venue: 1,
                    market: 5,
                    qty: 100,
                },
            },
        )
        .unwrap();
        st.run_triggers(3);
        let id = TRIGGER_INTENT_BIT | (3 << 8) | 9;
        let i = st.intents[&(bob(), id)];
        assert!(!i.buy, "long position is sold");
        assert_eq!((i.qty, i.limit, i.executor), (8, 1, ex));
    }

    /// H14: every at-risk account's triggers are checked every height
    /// (no 256-account window), and an account's triggers are all judged
    /// on its ratio before the first one fires.
    #[test]
    fn every_at_risk_account_is_checked_each_height() {
        let mut st = setup();
        st.assets.get_mut(&A0).unwrap().haircut_bps = 2_000; // ratio 1.2
        let n = 300;
        for i in 0..n {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            st.venues.insert(
                (AccountId(id), 0),
                VenueAccount {
                    executor: lp(),
                    equity: 0,
                    mm: 0,
                    height: 0,
                    positions: Default::default(),
                },
            );
        }
        // bob sorts after all 300 venue accounts.
        let t = |below_bps, amount| Trigger {
            below_bps,
            action: TriggerAction::Repay { asset: A0, amount },
        };
        // Trigger 1 repays 60 (ratio after: 180/140 = 1.29); trigger 2
        // (below 1.25) still fires: judged on 1.2, before trigger 1.
        st.apply_set_trigger(bob(), 1, t(13_000, usd(60) as u128))
            .unwrap();
        st.apply_set_trigger(bob(), 2, t(12_500, usd(1) as u128))
            .unwrap();
        st.run_triggers(1);
        assert_eq!(st.trigger_stats.checked as usize, n + 1);
        assert_eq!(st.trigger_stats.at_risk as usize, n + 1);
        assert_eq!(st.trigger_stats.fired, 2);
        assert_eq!(st.loans[&(bob(), A0)].debt, usd(139) as u128);
        assert_eq!(st.trigger_cursor, None);
    }

    /// F5 needs no reported counts: past both old caps (256 checks, 64
    /// netting steps) every unhealthy borrower is still netted in the
    /// same pass, so none is left unhealthy with a balance of what it owes.
    #[test]
    fn every_borrower_is_netted_each_pass() {
        let mut st = setup();
        let n = 296;
        st.account_mut(lp()).credit(usd(10_000)).unwrap();
        st.apply_pool_deposit(lp(), A0, usd(10_000)).unwrap();
        st.assets.get_mut(&A0).unwrap().haircut_bps = 0;
        let mut who = Vec::new();
        for i in 0..n {
            let mut id = [9u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let a = AccountId(id);
            st.apply_set_credit_limit(lp(), A0, a, u128::MAX).unwrap();
            st.account_mut(a).credit(usd(10)).unwrap();
            st.apply_borrow(a, A0, usd(10)).unwrap();
            who.push(a);
        }
        st.assets.get_mut(&A0).unwrap().haircut_bps = 6_000; // 20 × 0.4 < 10
        st.run_triggers(1);
        assert_eq!(st.trigger_stats.checked as usize, n + 1);
        assert!(st.trigger_stats.liquidations as usize > n);
        for a in who.iter().chain([bob()].iter()) {
            assert!(!st.loans.contains_key(&(*a, A0)), "{a:?} still owes");
        }
    }

    #[test]
    fn set_trigger_validation_and_cap() {
        let mut st = setup();
        let t = Trigger {
            below_bps: 12_000,
            action: TriggerAction::Repay {
                asset: A0,
                amount: 1,
            },
        };
        let mut bad = t;
        bad.below_bps = MAX_TRIGGER_BPS + 1;
        assert_eq!(
            st.apply_set_trigger(bob(), 0, bad),
            Err(StateError::Invalid)
        );
        bad.below_bps = 0;
        assert_eq!(
            st.apply_set_trigger(bob(), 0, bad),
            Err(StateError::Invalid)
        );
        let zero = Trigger {
            below_bps: 12_000,
            action: TriggerAction::Repay {
                asset: A0,
                amount: 0,
            },
        };
        assert_eq!(
            st.apply_set_trigger(bob(), 0, zero),
            Err(StateError::Invalid)
        );
        for id in 0..MAX_TRIGGERS_PER_ACCOUNT as u8 {
            st.apply_set_trigger(bob(), id, t).unwrap();
        }
        assert_eq!(st.apply_set_trigger(bob(), 99, t), Err(StateError::TooMany));
        st.apply_set_trigger(bob(), 0, t).unwrap(); // replacing is fine
        st.apply_cancel_trigger(bob(), 0).unwrap();
        assert_eq!(st.apply_cancel_trigger(bob(), 0), Err(StateError::NotFound));
        assert!(TriggerAction::from_parts(2, 0, 0, 0).is_none());
        assert!(TriggerAction::from_parts(1, 256, 0, 1).is_none());
        let a = TriggerAction::Reduce {
            venue: 3,
            market: 4,
            qty: 5,
        };
        let (k, x, y, z) = a.parts();
        assert_eq!(TriggerAction::from_parts(k, x, y, z), Some(a));
        let leaves = crate::wit_leaves(&st);
        let b = hex::encode(bob().0);
        assert!(leaves.contains(&format!("tg:{b}:1:12000:0:0:0:1")));
        assert!(leaves.contains(&"trg:-:0:0:0:0".to_string()));
    }
}
