//! Lending pools (unified account E1).
//!
//! One pool per asset. Liquidity providers deposit the asset for pool
//! shares; borrowers draw it against their unified-account health, up to a
//! per-borrower credit limit the pool manager sets (cold start: the
//! manager grants small limits one user at a time).
//!
//! Interest is a FIXED per-height rate, accrued on a loan only when the
//! loan is touched (borrow, repay, liquidation): `owed = debt + debt × rate
//! × (now − since) / RATE_SCALE` (floor). Between touches nothing is
//! written, so the result does not depend on how often anyone looks.
//!
//! Pool books (`lent` is always `Σ loan.debt` at their last touch):
//! * `cash`  — units sitting in the pool, lendable or withdrawable;
//! * `lent`  — principal plus interest settled into loans;
//! * `shares` — LP shares outstanding; one share is worth
//!   `(cash + lent) / shares` (interest not yet settled is not counted).
//!
//! Every mutation validates on copies first and writes only on success,
//! so a rejected op leaves the state (and the witness tree) untouched.

use crate::{ChainState, StateError};
use minuend_types::{AccountId, AssetId, Height, Usd};
use std::collections::BTreeMap;

/// Fixed-point scale of `Pool::rate` (interest per height).
pub const RATE_SCALE: u128 = 1_000_000_000_000;
/// Highest per-height rate a pool may charge (1e-6 per height).
pub const MAX_POOL_RATE: u64 = 1_000_000;
/// Most pools the chain holds (one per asset).
pub const MAX_POOLS: usize = 64;
/// Most open loans per account: bounds the health sum an on-chain
/// predicate has to recompute.
pub const MAX_LOANS_PER_ACCOUNT: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Pool {
    /// Account that created the pool and sets credit limits.
    pub manager: AccountId,
    /// Interest per height, scaled by [`RATE_SCALE`].
    pub rate: u64,
    pub cash: u128,
    pub lent: u128,
    pub shares: u128,
}

impl Pool {
    /// Pool value backing the shares.
    pub fn value(&self) -> u128 {
        self.cash.saturating_add(self.lent)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Loan {
    /// Principal plus interest settled at `since`.
    pub debt: u128,
    /// Height of the last touch.
    pub since: Height,
}

/// One loan's end-of-height change (H15): debt before (`d0`), debt
/// after (`d1`, 0 when repaid in full) and the units it paid into the
/// pool's cash (`paid` = owed at h − d1, interest settled to h).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PoolFlow {
    pub d0: u128,
    pub d1: u128,
    pub paid: u128,
}

/// Interest accrued on `debt` at `rate` over `dh` heights (floor,
/// saturating: a value that large is far past any credit limit).
pub fn accrued(debt: u128, rate: u64, dh: Height) -> u128 {
    debt.saturating_mul(u128::from(rate))
        .saturating_mul(u128::from(dh))
        / RATE_SCALE
}

fn to_usd(v: u128) -> Result<Usd, StateError> {
    i128::try_from(v).map_err(|_| StateError::Overflow)
}

fn pos_amount(amount: Usd) -> Result<u128, StateError> {
    if amount <= 0 {
        return Err(StateError::Insufficient);
    }
    Ok(amount as u128)
}

impl ChainState {
    /// Amount owed on `(who, asset)` right now (0 without a loan).
    pub fn loan_owed(&self, who: AccountId, asset: AssetId) -> u128 {
        let Some(loan) = self.loans.get(&(who, asset)) else {
            return 0;
        };
        let rate = self.pools.get(&asset).map(|p| p.rate).unwrap_or(0);
        loan.debt.saturating_add(accrued(
            loan.debt,
            rate,
            self.height.saturating_sub(loan.since),
        ))
    }

    /// Loan and pool with the loan's interest settled to the current
    /// height (copies; nothing written).
    fn settled(&self, who: AccountId, asset: AssetId) -> Result<(Loan, Pool), StateError> {
        let mut pool = self
            .pools
            .get(&asset)
            .cloned()
            .ok_or(StateError::NotFound)?;
        let mut loan = self.loans.get(&(who, asset)).copied().unwrap_or(Loan {
            debt: 0,
            since: self.height,
        });
        let interest = accrued(loan.debt, pool.rate, self.height.saturating_sub(loan.since));
        loan.debt = loan
            .debt
            .checked_add(interest)
            .ok_or(StateError::Overflow)?;
        loan.since = self.height;
        pool.lent = pool
            .lent
            .checked_add(interest)
            .ok_or(StateError::Overflow)?;
        Ok((loan, pool))
    }

    fn write_loan(&mut self, who: AccountId, asset: AssetId, loan: Loan) {
        if loan.debt == 0 {
            self.loans.remove(&(who, asset));
        } else {
            self.loans.insert((who, asset), loan);
        }
    }

    /// `CreatePool`: open the pool for a registered asset at a fixed rate;
    /// the creator manages it.
    pub fn apply_create_pool(
        &mut self,
        creator: AccountId,
        asset: AssetId,
        rate: u64,
    ) -> Result<(), StateError> {
        if !self.assets.contains_key(&asset) {
            return Err(StateError::NotFound);
        }
        if self.pools.contains_key(&asset) {
            return Err(StateError::Exists);
        }
        if rate > MAX_POOL_RATE || self.pools.len() >= MAX_POOLS {
            return Err(StateError::Invalid);
        }
        self.pools.insert(
            asset,
            Pool {
                manager: creator,
                rate,
                cash: 0,
                lent: 0,
                shares: 0,
            },
        );
        Ok(())
    }

    /// `SetCreditLimit`: the pool manager sets how much `borrower` may owe
    /// (0 removes the line; an existing loan above it can still be repaid
    /// but not grown).
    pub fn apply_set_credit_limit(
        &mut self,
        manager: AccountId,
        asset: AssetId,
        borrower: AccountId,
        limit: u128,
    ) -> Result<(), StateError> {
        let pool = self.pools.get(&asset).ok_or(StateError::NotFound)?;
        if pool.manager != manager {
            return Err(StateError::NotManager);
        }
        if limit == 0 {
            self.credit_limits.remove(&(borrower, asset));
        } else {
            self.credit_limits.insert((borrower, asset), limit);
        }
        Ok(())
    }

    /// `PoolDeposit`: move `amount` of the account's balance into the pool
    /// for shares. The account must stay healthy (like a withdrawal).
    pub fn apply_pool_deposit(
        &mut self,
        who: AccountId,
        asset: AssetId,
        amount: Usd,
    ) -> Result<(), StateError> {
        let amt = pos_amount(amount)?;
        let mut pool = self
            .pools
            .get(&asset)
            .cloned()
            .ok_or(StateError::NotFound)?;
        let minted = if pool.shares == 0 {
            amt
        } else {
            amt.checked_mul(pool.shares).ok_or(StateError::Overflow)? / pool.value().max(1)
        };
        if minted == 0 {
            return Err(StateError::Insufficient);
        }
        let mut acct = self.account_copy(who);
        acct.debit_asset(asset, amount).map_err(StateError::from)?;
        if !self.health_of(&acct).is_healthy() {
            return Err(StateError::Unhealthy);
        }
        pool.cash = pool.cash.checked_add(amt).ok_or(StateError::Overflow)?;
        pool.shares = pool
            .shares
            .checked_add(minted)
            .ok_or(StateError::Overflow)?;
        let held = self.lp_shares.get(&(who, asset)).copied().unwrap_or(0);
        let held = held.checked_add(minted).ok_or(StateError::Overflow)?;
        self.accounts.insert(who, acct);
        self.pools.insert(asset, pool);
        self.lp_shares.insert((who, asset), held);
        Ok(())
    }

    /// `PoolWithdraw`: burn `shares` for their value, paid from pool cash.
    pub fn apply_pool_withdraw(
        &mut self,
        who: AccountId,
        asset: AssetId,
        shares: u128,
    ) -> Result<(), StateError> {
        let held = self.lp_shares.get(&(who, asset)).copied().unwrap_or(0);
        if shares == 0 || shares > held {
            return Err(StateError::Insufficient);
        }
        let mut pool = self
            .pools
            .get(&asset)
            .cloned()
            .ok_or(StateError::NotFound)?;
        let out = shares
            .checked_mul(pool.value())
            .ok_or(StateError::Overflow)?
            / pool.shares;
        if out == 0 || out > pool.cash {
            return Err(StateError::Insufficient);
        }
        let mut acct = self.account_copy(who);
        acct.credit_asset(asset, to_usd(out)?)
            .map_err(StateError::from)?;
        pool.cash -= out;
        pool.shares -= shares;
        self.accounts.insert(who, acct);
        self.pools.insert(asset, pool);
        if held == shares {
            self.lp_shares.remove(&(who, asset));
        } else {
            self.lp_shares.insert((who, asset), held - shares);
        }
        Ok(())
    }

    /// `Borrow`: draw `amount` from the pool into the account's balance.
    /// Interest is settled first; the new debt must fit the credit limit
    /// and the account must stay healthy with the debt counted.
    pub fn apply_borrow(
        &mut self,
        who: AccountId,
        asset: AssetId,
        amount: Usd,
    ) -> Result<(), StateError> {
        let amt = pos_amount(amount)?;
        let (mut loan, mut pool) = self.settled(who, asset)?;
        if !self.loans.contains_key(&(who, asset))
            && self
                .loans
                .range((who, AssetId(0))..)
                .take_while(|((a, _), _)| *a == who)
                .count()
                >= MAX_LOANS_PER_ACCOUNT
        {
            return Err(StateError::TooMany);
        }
        loan.debt = loan.debt.checked_add(amt).ok_or(StateError::Overflow)?;
        let limit = self.credit_limits.get(&(who, asset)).copied().unwrap_or(0);
        if loan.debt > limit {
            return Err(StateError::LimitExceeded);
        }
        if amt > pool.cash {
            return Err(StateError::Insufficient);
        }
        pool.cash -= amt;
        pool.lent = pool.lent.checked_add(amt).ok_or(StateError::Overflow)?;
        let mut acct = self.account_copy(who);
        acct.credit_asset(asset, amount).map_err(StateError::from)?;
        // Health with the new debt (and the borrowed units) counted.
        if !self
            .health_with_loan(&acct, Some((asset, loan.debt)))
            .is_healthy()
        {
            return Err(StateError::Unhealthy);
        }
        self.accounts.insert(who, acct);
        self.pools.insert(asset, pool);
        self.write_loan(who, asset, loan);
        Ok(())
    }

    /// `Repay`: pay down the loan from the account's own balance (at most
    /// what is owed; the excess stays in the balance).
    pub fn apply_repay(
        &mut self,
        who: AccountId,
        asset: AssetId,
        amount: Usd,
    ) -> Result<(), StateError> {
        let amt = pos_amount(amount)?;
        if !self.loans.contains_key(&(who, asset)) {
            return Err(StateError::NotFound);
        }
        let (mut loan, mut pool) = self.settled(who, asset)?;
        let pay = amt.min(loan.debt);
        let mut acct = self.account_copy(who);
        acct.debit_asset(asset, to_usd(pay)?)
            .map_err(StateError::from)?;
        loan.debt -= pay;
        pool.lent = pool.lent.saturating_sub(pay);
        pool.cash = pool.cash.checked_add(pay).ok_or(StateError::Overflow)?;
        self.accounts.insert(who, acct);
        self.pools.insert(asset, pool);
        self.write_loan(who, asset, loan);
        Ok(())
    }

    /// Settle `(who, asset)` interest, then take `pay` (≤ owed) off the
    /// loan into pool cash. The caller has already moved the units
    /// (liquidation, triggers). Validates before writing anything.
    pub(crate) fn reduce_loan(
        &mut self,
        who: AccountId,
        asset: AssetId,
        pay: u128,
    ) -> Result<(), StateError> {
        let (mut loan, mut pool) = self.settled(who, asset)?;
        if pay > loan.debt {
            return Err(StateError::Invalid);
        }
        let cash = pool.cash.checked_add(pay).ok_or(StateError::Overflow)?;
        loan.debt -= pay;
        pool.lent = pool.lent.saturating_sub(pay);
        pool.cash = cash;
        self.pools.insert(asset, pool);
        self.write_loan(who, asset, loan);
        Ok(())
    }

    /// End of height (H15): record what the hooks did to every loan
    /// (`before` = the loans after the last unit, interest settled at
    /// `self.height`). Replaces the previous height's record.
    pub fn record_pool_flows(&mut self, before: &BTreeMap<(AccountId, AssetId), Loan>) {
        let mut flows = BTreeMap::new();
        let keys: std::collections::BTreeSet<(AccountId, AssetId)> =
            before.keys().chain(self.loans.keys()).copied().collect();
        for (who, asset) in keys {
            let (b, a) = (before.get(&(who, asset)), self.loans.get(&(who, asset)));
            if b == a {
                continue;
            }
            let d0 = b.map_or(0, |l| l.debt);
            let d1 = a.map_or(0, |l| l.debt);
            let rate = self.pools.get(&asset).map_or(0, |p| p.rate);
            let owed = b.map_or(0, |l| {
                l.debt
                    .saturating_add(accrued(l.debt, rate, self.height.saturating_sub(l.since)))
            });
            flows.insert(
                (asset, who),
                PoolFlow {
                    d0,
                    d1,
                    paid: owed.saturating_sub(d1),
                },
            );
        }
        self.pool_flows = flows;
    }

    /// `pf:{asset}:{acct_hex}:{d0}:{d1}:{paid}:{S0}:{S1}:{SP}` per loan
    /// the last end-of-height step changed (H15), where S0/S1/SP are the
    /// running sums of d0/d1/paid over the asset's rows in account order
    /// (the leaf order). The last row of an asset carries the totals: the
    /// pool's cash grew by SP and its lent by S1 − S0.
    pub fn pool_flow_leaves(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut cur: Option<AssetId> = None;
        let (mut s0, mut s1, mut sp) = (0u128, 0u128, 0u128);
        for ((asset, who), f) in &self.pool_flows {
            if cur != Some(*asset) {
                cur = Some(*asset);
                (s0, s1, sp) = (0, 0, 0);
            }
            s0 = s0.saturating_add(f.d0);
            s1 = s1.saturating_add(f.d1);
            sp = sp.saturating_add(f.paid);
            out.push(format!(
                "pf:{}:{}:{}:{}:{}:{}:{}:{}",
                asset.0,
                hex::encode(who.0),
                f.d0,
                f.d1,
                f.paid,
                s0,
                s1,
                sp
            ));
        }
        out
    }

    /// Witness strings for the lending books (also hashed into the
    /// state root):
    /// * `pool:{asset}:{cash}:{lent}:{shares}:{rate}:{manager_hex}`
    /// * `loan:{acct_hex}:{asset}:{debt}:{since}`
    /// * `lp:{acct_hex}:{asset}:{shares}`
    /// * `cl:{acct_hex}:{asset}:{limit}`
    pub fn lending_wit_leaves(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (asset, p) in &self.pools {
            out.push(format!(
                "pool:{}:{}:{}:{}:{}:{}",
                asset.0,
                p.cash,
                p.lent,
                p.shares,
                p.rate,
                hex::encode(p.manager.0)
            ));
        }
        for ((who, asset), l) in &self.loans {
            out.push(format!(
                "loan:{}:{}:{}:{}",
                hex::encode(who.0),
                asset.0,
                l.debt,
                l.since
            ));
        }
        for ((who, asset), s) in &self.lp_shares {
            out.push(format!("lp:{}:{}:{}", hex::encode(who.0), asset.0, s));
        }
        for ((who, asset), lim) in &self.credit_limits {
            out.push(format!("cl:{}:{}:{}", hex::encode(who.0), asset.0, lim));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use minuend_types::{COLLATERAL_ASSET, PRICE_SCALE};

    const A0: AssetId = COLLATERAL_ASSET;
    fn lp() -> AccountId {
        AccountId([1; 32])
    }
    fn bob() -> AccountId {
        AccountId([2; 32])
    }

    /// Pool on asset 0 priced at $1, LP funded with 1_000 units, bob
    /// holding `bob_bal` units and a credit line of 500.
    fn setup(rate: u64, bob_bal: Usd) -> ChainState {
        let mut st = ChainState::new();
        st.prices.insert(A0, PRICE_SCALE as i64);
        st.account_mut(lp()).credit(1_000).unwrap();
        st.account_mut(bob()).credit(bob_bal).unwrap();
        st.apply_create_pool(lp(), A0, rate.min(MAX_POOL_RATE))
            .unwrap();
        // Tests may use a rate above the cap so interest shows on small
        // numbers.
        st.pools.get_mut(&A0).unwrap().rate = rate;
        st.apply_pool_deposit(lp(), A0, 1_000).unwrap();
        st.apply_set_credit_limit(lp(), A0, bob(), 500).unwrap();
        st
    }

    #[test]
    fn lp_borrow_interest_repay_withdraw_round_trip() {
        // 1% per height, so interest is visible at small numbers.
        let rate = (RATE_SCALE / 100) as u64;
        let mut st = setup(rate, 100);
        assert_eq!(st.lp_shares[&(lp(), A0)], 1_000);
        assert_eq!(st.accounts[&lp()].collateral(), 0);
        st.apply_borrow(bob(), A0, 200).unwrap();
        assert_eq!(st.accounts[&bob()].collateral(), 300);
        let p = &st.pools[&A0];
        assert_eq!((p.cash, p.lent), (800, 200));
        // 10 heights at 1%: 200 × 0.01 × 10 = 20 owed on top, nothing
        // written until the loan is touched.
        st.height += 10;
        assert_eq!(st.loan_owed(bob(), A0), 220);
        assert_eq!(st.loans[&(bob(), A0)].debt, 200);
        // Partial repay settles the interest first: 220 − 120 = 100 left.
        st.apply_repay(bob(), A0, 120).unwrap();
        assert_eq!(
            st.loans[&(bob(), A0)],
            Loan {
                debt: 100,
                since: 10
            }
        );
        let p = &st.pools[&A0];
        assert_eq!((p.cash, p.lent), (920, 100));
        // Over-repay pays only what is owed and closes the loan.
        st.apply_repay(bob(), A0, 1_000).unwrap();
        assert!(!st.loans.contains_key(&(bob(), A0)));
        assert_eq!(st.accounts[&bob()].collateral(), 300 - 220);
        let p = &st.pools[&A0];
        assert_eq!((p.cash, p.lent), (1_020, 0));
        // The LP's 1_000 shares are now worth the interest too.
        st.apply_pool_withdraw(lp(), A0, 1_000).unwrap();
        assert_eq!(st.accounts[&lp()].collateral(), 1_020);
        assert!(st.lp_shares.is_empty());
        assert_eq!(st.pools[&A0].shares, 0);
    }

    #[test]
    fn credit_limit_cash_and_health_bound_borrowing() {
        let mut st = setup(0, 100);
        // Limit 500: one unit over is refused, and nothing is written.
        let before = st.clone();
        assert_eq!(
            st.apply_borrow(bob(), A0, 501),
            Err(StateError::LimitExceeded)
        );
        assert_eq!(st.state_root(), before.state_root());
        // No line at all for someone else.
        st.account_mut(AccountId([3; 32])).credit(10).unwrap();
        assert_eq!(
            st.apply_borrow(AccountId([3; 32]), A0, 1),
            Err(StateError::LimitExceeded)
        );
        // Health: with a 50% haircut on asset 0, 100 units back 50 USD.
        // Borrowing x adds 0.5x of value and x of debt.
        st.assets.get_mut(&A0).unwrap().haircut_bps = 5_000;
        assert_eq!(st.apply_borrow(bob(), A0, 101), Err(StateError::Unhealthy));
        st.apply_borrow(bob(), A0, 100).unwrap();
        assert!(st.health(bob()).is_healthy());
        assert_eq!(st.health(bob()).health, 0);
        // An unpriced loan asset cannot be valued: borrowing is refused.
        st.prices.clear();
        assert_eq!(st.apply_borrow(bob(), A0, 1), Err(StateError::Unhealthy));
        // Pool cash bounds a borrow even under the limit.
        let mut st = setup(0, 10_000);
        st.apply_set_credit_limit(lp(), A0, bob(), 5_000).unwrap();
        assert_eq!(
            st.apply_borrow(bob(), A0, 1_001),
            Err(StateError::Insufficient)
        );
        // The LP cannot pull cash that is lent out.
        st.apply_borrow(bob(), A0, 900).unwrap();
        assert_eq!(
            st.apply_pool_withdraw(lp(), A0, 1_000),
            Err(StateError::Insufficient)
        );
        st.apply_pool_withdraw(lp(), A0, 100).unwrap();
    }

    #[test]
    fn pool_admin_rules() {
        let mut st = setup(0, 0);
        assert_eq!(st.apply_create_pool(bob(), A0, 0), Err(StateError::Exists));
        assert_eq!(
            st.apply_create_pool(bob(), AssetId(99), 0),
            Err(StateError::NotFound)
        );
        assert_eq!(
            st.apply_create_pool(bob(), minuend_types::PERP_ASSET_ID, MAX_POOL_RATE + 1),
            Err(StateError::Invalid)
        );
        assert_eq!(
            st.apply_set_credit_limit(bob(), A0, bob(), 1),
            Err(StateError::NotManager)
        );
        st.apply_set_credit_limit(lp(), A0, bob(), 0).unwrap();
        assert!(st.credit_limits.is_empty());
        // Zero amounts / shares are refused.
        assert_eq!(
            st.apply_pool_deposit(lp(), A0, 0),
            Err(StateError::Insufficient)
        );
        assert_eq!(
            st.apply_pool_withdraw(lp(), A0, 0),
            Err(StateError::Insufficient)
        );
        assert_eq!(st.apply_repay(bob(), A0, 1), Err(StateError::NotFound));
    }

    #[test]
    fn later_lp_buys_in_at_the_share_price() {
        let rate = (RATE_SCALE / 100) as u64;
        let mut st = setup(rate, 1_000);
        st.apply_borrow(bob(), A0, 100).unwrap();
        st.height += 10;
        st.apply_repay(bob(), A0, 110).unwrap(); // pool value 1_010
        let carol = AccountId([4; 32]);
        st.account_mut(carol).credit(101).unwrap();
        st.apply_pool_deposit(carol, A0, 101).unwrap();
        // 101 × 1_000 / 1_010 = 100 shares.
        assert_eq!(st.lp_shares[&(carol, A0)], 100);
        assert_eq!(st.pools[&A0].shares, 1_100);
    }

    #[test]
    fn loans_per_account_are_capped() {
        let mut st = ChainState::new();
        st.account_mut(bob()).credit(1_000_000).unwrap();
        for i in 2..(3 + MAX_LOANS_PER_ACCOUNT as u32) {
            let a = AssetId(i);
            let mut info = st.assets[&A0].clone();
            info.origin = minuend_types::AssetOrigin::Native;
            st.assets.insert(a, info);
            st.prices.insert(a, PRICE_SCALE as i64);
            st.account_mut(lp()).credit_asset(a, 10).unwrap();
            st.apply_create_pool(lp(), a, 0).unwrap();
            st.apply_pool_deposit(lp(), a, 10).unwrap();
            st.apply_set_credit_limit(lp(), a, bob(), 10).unwrap();
        }
        for i in 2..(2 + MAX_LOANS_PER_ACCOUNT as u32) {
            st.apply_borrow(bob(), AssetId(i), 1).unwrap();
        }
        let last = AssetId(2 + MAX_LOANS_PER_ACCOUNT as u32);
        assert_eq!(st.apply_borrow(bob(), last, 1), Err(StateError::TooMany));
        // Growing an existing loan is still fine.
        st.apply_borrow(bob(), AssetId(2), 1).unwrap();
    }

    #[test]
    fn lending_books_are_witnessed_and_committed() {
        let mut st = setup(7, 100);
        st.apply_borrow(bob(), A0, 50).unwrap();
        let leaves = crate::wit_leaves(&st);
        let lpx = hex::encode(lp().0);
        let bx = hex::encode(bob().0);
        for want in [
            format!("pool:0:950:50:1000:7:{lpx}"),
            format!("loan:{bx}:0:50:0"),
            format!("lp:{lpx}:0:1000"),
            format!("cl:{bx}:0:500"),
            "ast:0:6:10000".to_string(),
            "ast:1:0:0".to_string(),
        ] {
            assert!(leaves.contains(&want), "missing {want}");
        }
        let root = st.state_root();
        let mut changed = st.clone();
        changed.loans.get_mut(&(bob(), A0)).unwrap().debt += 1;
        assert_ne!(changed.state_root(), root, "loan debt is committed");
    }
}
