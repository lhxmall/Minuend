//! Unified-account health with every liability source counted (D2 + E1,
//! venue liabilities join in E2).

use crate::{Account, ChainState};
use minuend_account::{asset_value_usd, Health};
use minuend_types::{AccountId, AssetId, Usd};

impl ChainState {
    /// The account as stored, or a fresh one (not inserted).
    pub fn account_copy(&self, who: AccountId) -> Account {
        self.accounts
            .get(&who)
            .cloned()
            .unwrap_or_else(|| Account::new(who))
    }

    /// Full USD value of `who`'s loans at oracle prices (no haircut on
    /// debt), with `over = (asset, owed)` replacing that loan's amount
    /// (a pending borrow). The flag is set when a loan's asset has no
    /// price: such a debt cannot be valued and makes the account
    /// unhealthy.
    pub fn loan_liability(&self, who: AccountId, over: Option<(AssetId, u128)>) -> (Usd, bool) {
        let mut total: Usd = 0;
        let mut unpriced = false;
        let mut add = |asset: AssetId, owed: u128| {
            if owed == 0 {
                return;
            }
            let decimals = self.assets.get(&asset).map(|i| i.decimals).unwrap_or(0);
            match self.price(asset).filter(|p| *p > 0) {
                Some(px) => {
                    let owed = i128::try_from(owed).unwrap_or(i128::MAX);
                    total = total.saturating_add(asset_value_usd(owed, px, decimals));
                }
                None => unpriced = true,
            }
        };
        let mut seen_over = false;
        for ((_, asset), _) in self
            .loans
            .range((who, AssetId(0))..)
            .take_while(|((a, _), _)| *a == who)
        {
            match over {
                Some((oa, owed)) if oa == *asset => {
                    seen_over = true;
                    add(*asset, owed);
                }
                _ => add(*asset, self.loan_owed(who, *asset)),
            }
        }
        if let (Some((oa, owed)), false) = (over, seen_over) {
            add(oa, owed);
        }
        (total, unpriced)
    }

    /// Venue liabilities of `who` in USD (E2; none yet).
    pub fn venue_liability(&self, _who: AccountId) -> Usd {
        0
    }

    /// Health of `acct` (a stored account or a pending copy) with its
    /// loans — `over` replacing one of them — and venue liabilities.
    pub fn health_with_loan(&self, acct: &Account, over: Option<(AssetId, u128)>) -> Health {
        let (loans, unpriced) = self.loan_liability(acct.id, over);
        let ext = loans.saturating_add(self.venue_liability(acct.id));
        let mut h = acct.health(&self.prices, &self.assets, ext);
        h.unpriced_debt |= unpriced;
        h
    }

    /// Health of `acct` with every liability counted.
    pub fn health_of(&self, acct: &Account) -> Health {
        self.health_with_loan(acct, None)
    }

    /// Health of a stored account by id.
    pub fn health(&self, who: AccountId) -> Health {
        self.health_of(&self.account_copy(who))
    }
}
