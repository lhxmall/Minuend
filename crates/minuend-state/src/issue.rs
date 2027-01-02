//! Native assets and transfers (unified account E5).
//!
//! Anyone may issue an asset on Coalesce itself: a supply cap, whether the
//! issuer may mint more later, and an initial amount credited to the
//! issuer. A new asset gets the registry defaults of
//! [`AssetInfo::native`]: 100% haircut and `collateral: false`, so it adds
//! nothing to health until governance gives it a haircut (no external
//! price source or liquidity yet; an on-chain price could be gamed).
//! Native assets never move through the Obyte vault.
//!
//! `Transfer` moves any registered asset between two accounts; the sender
//! must stay healthy afterwards (a transfer is a withdrawal to another
//! account).

use crate::{ChainState, StateError};
use minuend_types::{AccountId, AssetId, AssetInfo, AssetOrigin, Usd};

/// Most assets the registry holds (genesis ones included): bounds state
/// growth from free issuance.
pub const MAX_REGISTERED_ASSETS: usize = 4_096;
/// Most decimal places an issued asset may declare.
pub const MAX_ISSUED_DECIMALS: u8 = 18;
/// Largest supply cap an issued asset may declare: 26 decimal digits, the
/// widest number the risk dispute AA adds and subtracts exactly (Oscript
/// keeps only 15 significant digits, so the AA works in 13-digit chunks).
/// Every balance, transfer and mint of the asset stays provable.
pub const MAX_NATIVE_SUPPLY: u128 = 99_999_999_999_999_999_999_999_999;

/// `IssueAsset` parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Issue {
    pub symbol: [u8; 16],
    pub decimals: u8,
    pub max_supply: u128,
    pub mintable: bool,
    pub initial: u128,
}

fn to_i(v: u128) -> Result<Usd, StateError> {
    i128::try_from(v).map_err(|_| StateError::Overflow)
}

impl ChainState {
    /// Id the next issued asset gets.
    pub fn next_asset_id(&self) -> AssetId {
        AssetId(self.assets.keys().next_back().map(|a| a.0 + 1).unwrap_or(0))
    }

    /// `IssueAsset`: register a native asset and credit `initial` to the
    /// issuer. Returns the new id.
    pub fn apply_issue_asset(
        &mut self,
        issuer: AccountId,
        p: Issue,
    ) -> Result<AssetId, StateError> {
        if self.assets.len() >= MAX_REGISTERED_ASSETS {
            return Err(StateError::TooMany);
        }
        if p.decimals > MAX_ISSUED_DECIMALS
            || p.max_supply == 0
            || p.initial > p.max_supply
            || p.max_supply > MAX_NATIVE_SUPPLY
            || p.symbol[0] == 0
        {
            return Err(StateError::Invalid);
        }
        let id = self.next_asset_id();
        let mut acct = self.account_copy(issuer);
        if p.initial > 0 {
            acct.credit_asset(id, to_i(p.initial)?)?;
        }
        let mut info = AssetInfo::native("", p.decimals, issuer, p.max_supply, p.mintable);
        info.symbol = p.symbol;
        self.assets.insert(id, info);
        self.native_supply.insert(id, p.initial);
        self.accounts.insert(issuer, acct);
        Ok(id)
    }

    /// `Mint`: the issuer of a mintable native asset adds `amount` to its
    /// own balance, never past the cap.
    pub fn apply_mint(
        &mut self,
        issuer: AccountId,
        asset: AssetId,
        amount: u128,
    ) -> Result<(), StateError> {
        let info = self.assets.get(&asset).ok_or(StateError::NotFound)?;
        if info.origin != AssetOrigin::Native || info.issuer != issuer {
            return Err(StateError::NotManager);
        }
        if !info.mintable || amount == 0 {
            return Err(StateError::Invalid);
        }
        let supply = self.native_supply.get(&asset).copied().unwrap_or(0);
        let next = supply.checked_add(amount).ok_or(StateError::Overflow)?;
        if next > info.max_supply {
            return Err(StateError::LimitExceeded);
        }
        let mut acct = self.account_copy(issuer);
        acct.credit_asset(asset, to_i(amount)?)?;
        self.accounts.insert(issuer, acct);
        self.native_supply.insert(asset, next);
        Ok(())
    }

    /// `Transfer`: move `amount` of `asset` from `from` to `to`.
    pub fn apply_transfer(
        &mut self,
        from: AccountId,
        to: AccountId,
        asset: AssetId,
        amount: Usd,
    ) -> Result<(), StateError> {
        if amount <= 0 || from == to {
            return Err(StateError::Invalid);
        }
        if !self.assets.contains_key(&asset) {
            return Err(StateError::NotFound);
        }
        let mut src = self.account_copy(from);
        src.debit_asset(asset, amount)?;
        let mut dst = self.account_copy(to);
        dst.credit_asset(asset, amount)?;
        if !self.health_of(&src).is_healthy() {
            return Err(StateError::Unhealthy);
        }
        self.accounts.insert(from, src);
        self.accounts.insert(to, dst);
        Ok(())
    }

    /// Witness strings for native supply (also hashed into the state
    /// root): `sup:{asset}:{supply}:{max_supply}:{mintable 1/0}:
    /// {issuer_hex}` per native asset, plus `nai:{next asset id}` so an
    /// issuance predicate knows which id the op created.
    pub fn issue_wit_leaves(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (asset, supply) in &self.native_supply {
            if let Some(info) = self.assets.get(asset) {
                out.push(format!(
                    "sup:{}:{}:{}:{}:{}",
                    asset.0,
                    supply,
                    info.max_supply,
                    u8::from(info.mintable),
                    hex::encode(info.issuer.0)
                ));
            }
        }
        out.push(format!("nai:{}", self.next_asset_id().0));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use minuend_types::{symbol16, COLLATERAL_ASSET as A0, FULL_HAIRCUT_BPS, PRICE_SCALE};

    fn alice() -> AccountId {
        AccountId([1; 32])
    }
    fn bob() -> AccountId {
        AccountId([2; 32])
    }
    fn issue(max_supply: u128, mintable: bool, initial: u128) -> Issue {
        Issue {
            symbol: symbol16("MINE"),
            decimals: 2,
            max_supply,
            mintable,
            initial,
        }
    }

    #[test]
    fn issue_mint_respects_cap_and_mintability() {
        let mut st = ChainState::new();
        let id = st
            .apply_issue_asset(alice(), issue(1_000, true, 600))
            .unwrap();
        assert_eq!(id, AssetId(2));
        let info = &st.assets[&id];
        assert_eq!(info.symbol_str(), "MINE");
        assert_eq!(info.origin, AssetOrigin::Native);
        assert_eq!(
            (info.haircut_bps, info.collateral),
            (FULL_HAIRCUT_BPS, false)
        );
        assert_eq!(st.accounts[&alice()].balance(id), 600);
        st.apply_mint(alice(), id, 400).unwrap();
        assert_eq!(st.native_supply[&id], 1_000);
        let root = st.state_root();
        assert_eq!(
            st.apply_mint(alice(), id, 1),
            Err(StateError::LimitExceeded)
        );
        assert_eq!(st.apply_mint(bob(), id, 1), Err(StateError::NotManager));
        assert_eq!(st.apply_mint(alice(), A0, 1), Err(StateError::NotManager));
        // Fixed supply: no minting at all.
        let fixed = st.apply_issue_asset(bob(), issue(10, false, 10)).unwrap();
        assert_eq!(fixed, AssetId(3));
        assert_eq!(st.apply_mint(bob(), fixed, 1), Err(StateError::Invalid));
        st.native_supply.remove(&fixed);
        st.assets.remove(&fixed);
        st.accounts.remove(&bob());
        assert_eq!(st.state_root(), root);
        // Bad parameters.
        for p in [
            issue(0, true, 0),
            issue(5, true, 6),
            Issue {
                decimals: 19,
                ..issue(5, true, 0)
            },
            Issue {
                symbol: [0; 16],
                ..issue(5, true, 0)
            },
            // Past the 26 digits the risk dispute AA can add exactly.
            issue(MAX_NATIVE_SUPPLY + 1, true, 0),
        ] {
            assert_eq!(st.apply_issue_asset(bob(), p), Err(StateError::Invalid));
        }
        assert!(st
            .apply_issue_asset(bob(), issue(MAX_NATIVE_SUPPLY, true, 0))
            .is_ok());
    }

    #[test]
    fn issued_assets_add_no_health_until_governance_says_so() {
        let mut st = ChainState::new();
        let id = st
            .apply_issue_asset(alice(), issue(1_000, false, 1_000))
            .unwrap();
        st.prices.insert(id, 1_000 * PRICE_SCALE as i64);
        assert_eq!(st.health(alice()).collateral_value, 0);
        let info = st.assets.get_mut(&id).unwrap();
        info.collateral = true;
        info.haircut_bps = 5_000;
        // 1_000 units × 2 decimals = 10 tokens × $1_000 × 50%.
        assert_eq!(
            st.health(alice()).collateral_value,
            5_000 * minuend_types::USD_SCALE as i128
        );
    }

    #[test]
    fn transfer_moves_balances_and_keeps_the_sender_healthy() {
        let mut st = ChainState::new();
        let id = st
            .apply_issue_asset(alice(), issue(1_000, false, 100))
            .unwrap();
        st.apply_transfer(alice(), bob(), id, 40).unwrap();
        assert_eq!(st.accounts[&alice()].balance(id), 60);
        assert_eq!(st.accounts[&bob()].balance(id), 40);
        // Emptying the row drops it from the sender.
        st.apply_transfer(bob(), alice(), id, 40).unwrap();
        assert!(!st.accounts[&bob()].balances.contains_key(&id));
        let root = st.state_root();
        assert_eq!(
            st.apply_transfer(alice(), bob(), id, 101),
            Err(StateError::Insufficient)
        );
        assert_eq!(
            st.apply_transfer(alice(), alice(), id, 1),
            Err(StateError::Invalid)
        );
        assert_eq!(
            st.apply_transfer(alice(), bob(), id, 0),
            Err(StateError::Invalid)
        );
        assert_eq!(
            st.apply_transfer(alice(), bob(), AssetId(77), 1),
            Err(StateError::NotFound)
        );
        assert_eq!(st.state_root(), root);
        // A sender with debt cannot transfer its collateral away.
        st.prices.insert(A0, PRICE_SCALE as i64);
        st.account_mut(bob()).credit(1_000).unwrap();
        st.apply_create_pool(bob(), A0, 0).unwrap();
        st.apply_pool_deposit(bob(), A0, 1_000).unwrap();
        st.apply_set_credit_limit(bob(), A0, alice(), 500).unwrap();
        st.account_mut(alice()).credit(100).unwrap();
        st.apply_borrow(alice(), A0, 300).unwrap(); // 400 held, 300 owed
        assert_eq!(
            st.apply_transfer(alice(), bob(), A0, 101),
            Err(StateError::Unhealthy)
        );
        st.apply_transfer(alice(), bob(), A0, 100).unwrap();
    }

    #[test]
    fn supply_is_witnessed() {
        let mut st = ChainState::new();
        assert!(crate::wit_leaves(&st).contains(&"nai:2".to_string()));
        let id = st
            .apply_issue_asset(alice(), issue(1_000, true, 5))
            .unwrap();
        let leaves = crate::wit_leaves(&st);
        let a = hex::encode(alice().0);
        assert!(leaves.contains(&format!("sup:{}:5:1000:1:{a}", id.0)));
        assert!(leaves.contains(&"nai:3".to_string()));
        assert!(leaves.contains(&format!("ast:{}:2:0", id.0)));
    }
}
