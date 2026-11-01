//! Health-factor liquidation (unified account E3).
//!
//! An account is LIQUIDATABLE when it is unhealthy (`health < 0`, or a debt
//! that cannot be priced) — the same line a withdrawal may not cross; the
//! asset haircuts are the buffer. Liquidation repays the account's
//! lending-pool loans first, out of its collateral:
//!
//! * **netting** (`seize_asset == debt_asset`): the loan is repaid straight
//!   from the target's own balance of the loan asset; the caller earns
//!   [`LIQ_REWARD_BPS`] of the repaid amount, also paid by the target;
//! * **purchase** (`seize_asset != debt_asset`): the caller pays the debt
//!   asset from its own balance and receives the target's `seize_asset`
//!   worth the repaid value plus [`LIQ_BONUS_BPS`] at oracle prices (both
//!   assets must be priced). When the target holds less, the repayment
//!   shrinks to what its balance covers.
//!
//! Venue shortfalls (E2) are NOT repaid here: the money is at the venue,
//! so reducing it is the executor's job (E4 reduce triggers); they still
//! count toward whether the account is liquidatable.

use crate::{ChainState, StateError};
use minuend_account::asset_value_usd;
use minuend_types::{
    AccountId, AssetId, Usd, LIQ_BONUS_BPS, LIQ_REWARD_BPS, PRICE_SCALE, USD_SCALE,
};

/// What one liquidation moved (for callers and tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Liquidation {
    /// Debt repaid to the pool.
    pub repaid: u128,
    /// Units of `seize_asset` taken from the target (netting: repaid +
    /// reward).
    pub seized: u128,
    /// Units the caller received (netting: the reward; purchase: seized).
    pub to_caller: u128,
}

/// Units of an asset with `decimals` worth `usd` at `price` (floor).
fn units_for_usd(usd: Usd, price: i64, decimals: u8) -> Option<u128> {
    if usd <= 0 || price <= 0 {
        return Some(0);
    }
    let unit = 10u128.checked_pow(u32::from(decimals))?;
    let num = (usd as u128)
        .checked_mul(unit)?
        .checked_mul(u128::from(PRICE_SCALE))?;
    num.checked_div((price as u128).checked_mul(u128::from(USD_SCALE))?)
}

impl ChainState {
    /// Whether `who` may be liquidated right now.
    pub fn liquidatable(&self, who: AccountId) -> bool {
        !self.health(who).is_healthy()
    }

    /// `Liquidate`: repay up to `max_repay` of `target`'s `debt_asset`
    /// loan, funded by `seize_asset` (see the module docs). `caller` is
    /// `None` for the automatic liquidation of the end-of-height trigger
    /// pass: netting only, no reward.
    pub fn apply_liquidate(
        &mut self,
        caller: Option<AccountId>,
        target: AccountId,
        debt_asset: AssetId,
        seize_asset: AssetId,
        max_repay: u128,
    ) -> Result<Liquidation, StateError> {
        if caller == Some(target) || max_repay == 0 {
            return Err(StateError::Invalid);
        }
        if !self.loans.contains_key(&(target, debt_asset)) {
            return Err(StateError::NotFound);
        }
        if !self.liquidatable(target) {
            return Err(StateError::Healthy);
        }
        let owed = self.loan_owed(target, debt_asset);
        let want = max_repay.min(owed);
        let mut tgt = self.account_copy(target);
        let held = |a: AssetId, acct: &minuend_account::Account| acct.balance(a).max(0) as u128;
        let out = if seize_asset == debt_asset {
            let have = held(debt_asset, &tgt);
            // With a caller, leave room in the balance for its reward.
            let cap = if caller.is_some() {
                have.saturating_mul(10_000) / (10_000 + u128::from(LIQ_REWARD_BPS))
            } else {
                have
            };
            let repaid = want.min(cap);
            if repaid == 0 {
                return Err(StateError::Insufficient);
            }
            let reward = if caller.is_some() {
                (repaid.saturating_mul(u128::from(LIQ_REWARD_BPS)) / 10_000).min(have - repaid)
            } else {
                0
            };
            let seized = repaid + reward;
            tgt.debit_asset(debt_asset, to_i(seized)?)?;
            Liquidation {
                repaid,
                seized,
                to_caller: reward,
            }
        } else {
            if caller.is_none() {
                return Err(StateError::Invalid);
            }
            let (Some(pd), Some(ps)) = (self.price(debt_asset), self.price(seize_asset)) else {
                return Err(StateError::NotFound);
            };
            let dec = |a: AssetId| self.assets.get(&a).map(|i| i.decimals).unwrap_or(0);
            let bonus = |v: Usd| v.saturating_mul(i128::from(10_000 + LIQ_BONUS_BPS)) / 10_000;
            let value = bonus(asset_value_usd(to_i(want)?, pd, dec(debt_asset)));
            let mut seized =
                units_for_usd(value, ps, dec(seize_asset)).ok_or(StateError::Overflow)?;
            let mut repaid = want;
            let have = held(seize_asset, &tgt);
            if seized > have {
                // Shrink the repayment to what the collateral covers.
                repaid = repaid.saturating_mul(have) / seized.max(1);
                seized = have;
            }
            if repaid == 0 || seized == 0 {
                return Err(StateError::Insufficient);
            }
            tgt.debit_asset(seize_asset, to_i(seized)?)?;
            Liquidation {
                repaid,
                seized,
                to_caller: seized,
            }
        };
        // Caller side: pays the debt in a purchase, receives reward or
        // seized collateral, and must stay healthy.
        let paid_by_caller = seize_asset != debt_asset;
        let mut clr = match caller {
            Some(c) => {
                let mut a = self.account_copy(c);
                if paid_by_caller {
                    a.debit_asset(debt_asset, to_i(out.repaid)?)?;
                }
                if out.to_caller > 0 {
                    a.credit_asset(seize_asset, to_i(out.to_caller)?)?;
                }
                Some(a)
            }
            None => None,
        };
        if let Some(a) = &clr {
            if !self.health_of(a).is_healthy() {
                return Err(StateError::Unhealthy);
            }
        }
        // Commit: pool books, then both accounts.
        self.reduce_loan(target, debt_asset, out.repaid)?;
        self.accounts.insert(target, tgt);
        if let Some(a) = clr.take() {
            self.accounts.insert(a.id, a);
        }
        Ok(out)
    }
}

fn to_i(v: u128) -> Result<Usd, StateError> {
    i128::try_from(v).map_err(|_| StateError::Overflow)
}

#[cfg(test)]
mod tests {
    use super::*;
    use minuend_types::{AssetInfo, COLLATERAL_ASSET as A0};

    const BTC: AssetId = AssetId(2);
    fn lp() -> AccountId {
        AccountId([1; 32])
    }
    fn bob() -> AccountId {
        AccountId([2; 32])
    }
    fn carol() -> AccountId {
        AccountId([3; 32])
    }
    fn usd(n: i128) -> Usd {
        n * USD_SCALE as i128
    }
    fn px(n: i64) -> i64 {
        n * PRICE_SCALE as i64
    }

    /// Asset 0 at $1 (USD_SCALE units), BTC (8 decimals, 20% haircut) at
    /// $100. Bob borrowed 700 USD against 10 BTC and moved the borrowed
    /// units away (balance 0): health = 10 × 100 × 0.8 − 700 = +100.
    fn setup() -> ChainState {
        let mut st = ChainState::new();
        let mut btc = AssetInfo::native("BTC", 8, lp(), u128::MAX, false);
        btc.collateral = true;
        btc.haircut_bps = 2_000;
        st.assets.insert(BTC, btc);
        st.prices.insert(A0, px(1));
        st.prices.insert(BTC, px(100));
        st.account_mut(lp()).credit(usd(10_000)).unwrap();
        st.apply_create_pool(lp(), A0, 0).unwrap();
        st.apply_pool_deposit(lp(), A0, usd(10_000)).unwrap();
        st.apply_set_credit_limit(lp(), A0, bob(), u128::MAX)
            .unwrap();
        st.account_mut(bob())
            .credit_asset(BTC, 10 * 100_000_000)
            .unwrap();
        st.apply_borrow(bob(), A0, usd(700)).unwrap();
        *st.account_mut(bob()).collateral_mut() = 0;
        st.account_mut(carol()).credit(usd(1_000)).unwrap();
        st
    }

    #[test]
    fn healthy_accounts_and_bad_calls_are_refused() {
        let mut st = setup();
        assert_eq!(st.health(bob()).health, usd(100));
        let root = st.state_root();
        assert_eq!(
            st.apply_liquidate(Some(carol()), bob(), A0, BTC, 1),
            Err(StateError::Healthy)
        );
        st.prices.insert(BTC, px(80)); // 640 − 700 < 0
        assert_eq!(
            st.apply_liquidate(Some(bob()), bob(), A0, BTC, 1),
            Err(StateError::Invalid)
        );
        assert_eq!(
            st.apply_liquidate(Some(carol()), bob(), BTC, BTC, 1),
            Err(StateError::NotFound),
            "no loan in that asset"
        );
        assert_eq!(
            st.apply_liquidate(None, bob(), A0, BTC, 1),
            Err(StateError::Invalid),
            "the automatic pass only nets"
        );
        assert_eq!(
            st.apply_liquidate(Some(carol()), bob(), A0, A0, 1),
            Err(StateError::Insufficient),
            "nothing to net: bob holds no asset 0"
        );
        st.prices.remove(&BTC);
        assert_eq!(
            st.apply_liquidate(Some(carol()), bob(), A0, BTC, 1),
            Err(StateError::NotFound),
            "an unpriced collateral cannot be bought"
        );
        st.prices.insert(BTC, px(100));
        assert_eq!(st.state_root(), root);
    }

    #[test]
    fn purchase_repays_the_pool_and_pays_the_bonus_in_collateral() {
        let mut st = setup();
        st.prices.insert(BTC, px(80));
        assert!(st.liquidatable(bob()));
        let out = st
            .apply_liquidate(Some(carol()), bob(), A0, BTC, usd(350) as u128)
            .unwrap();
        // 350 USD × 1.05 = 367.5 USD of BTC at $80 = 4.59375 BTC.
        assert_eq!(out.repaid, usd(350) as u128);
        assert_eq!(out.seized, 459_375_000);
        assert_eq!(st.loans[&(bob(), A0)].debt, usd(350) as u128);
        assert_eq!(
            st.accounts[&bob()].balance(BTC),
            1_000_000_000 - 459_375_000
        );
        assert_eq!(st.accounts[&carol()].collateral(), usd(650));
        assert_eq!(st.accounts[&carol()].balance(BTC), 459_375_000);
        let p = &st.pools[&A0];
        assert_eq!((p.cash, p.lent), (usd(9_650) as u128, usd(350) as u128));
        // When the target's collateral cannot cover the bonus value, the
        // repayment shrinks to what it covers and all of it is taken.
        st.prices.insert(BTC, px(10));
        let left = st.accounts[&bob()].balance(BTC) as u128; // 5.40625 BTC = $54.06
        let out = st
            .apply_liquidate(Some(carol()), bob(), A0, BTC, u128::MAX)
            .unwrap();
        assert_eq!(out.seized, left);
        assert!(out.repaid < usd(55) as u128 && out.repaid > usd(50) as u128);
        assert_eq!(st.accounts[&bob()].balance(BTC), 0);
    }

    #[test]
    fn netting_repays_from_the_targets_own_balance() {
        let mut st = setup();
        st.prices.insert(BTC, px(80));
        *st.account_mut(bob()).collateral_mut() = usd(202);
        // 640 + 202 − 700 > 0: healthy again; push it under.
        st.prices.insert(BTC, px(50)); // 400 + 202 − 700 < 0
        let out = st
            .apply_liquidate(Some(carol()), bob(), A0, A0, u128::MAX)
            .unwrap();
        // 202 covers 200 of debt plus the 1% reward.
        assert_eq!(out.repaid, usd(200) as u128);
        assert_eq!(out.to_caller, usd(2) as u128);
        assert_eq!(st.accounts[&bob()].collateral(), 0);
        assert_eq!(st.accounts[&carol()].collateral(), usd(1_002));
        assert_eq!(st.loans[&(bob(), A0)].debt, usd(500) as u128);
        // The automatic pass nets with no reward.
        // 400 (BTC) + 50 − 500 < 0.
        *st.account_mut(bob()).collateral_mut() = usd(50);
        let out = st.apply_liquidate(None, bob(), A0, A0, u128::MAX).unwrap();
        assert_eq!((out.repaid, out.to_caller), (usd(50) as u128, 0));
        assert_eq!(st.loans[&(bob(), A0)].debt, usd(450) as u128);
    }

    #[test]
    fn venue_shortfall_makes_an_account_liquidatable() {
        let mut st = setup();
        assert!(!st.liquidatable(bob()));
        st.venues.insert(
            (bob(), 1),
            crate::VenueAccount {
                executor: lp(),
                equity: 0,
                mm: usd(101),
                height: 0,
                positions: Default::default(),
            },
        );
        assert!(st.liquidatable(bob()));
        st.apply_liquidate(Some(carol()), bob(), A0, BTC, usd(100) as u128)
            .unwrap();
    }
}
