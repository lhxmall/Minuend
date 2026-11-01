use minuend_types::{
    AccountId, AssetId, AssetInfo, Price, Usd, COLLATERAL_ASSET, MAX_ASSETS_PER_ACCOUNT,
    PRICE_SCALE, USD_SCALE,
};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Account {
    pub id: AccountId,
    /// Per-asset balances in each asset's ledger units. Asset 0
    /// ([`COLLATERAL_ASSET`]) is the old single `collateral` and is always
    /// present. Balances are signed for the health math, but no current
    /// op drives one below zero. Positions live at external venues now
    /// (E2 `VenueAccount`); the in-account order-book positions and
    /// realized PnL are gone (E3).
    pub balances: BTreeMap<AssetId, Usd>,
}

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum AccountError {
    #[error("insufficient")]
    Insufficient,
    #[error("overflow")]
    Overflow,
    #[error("non-positive amount")]
    NonPositive,
    #[error("too many assets")]
    TooManyAssets,
}

/// Unified-account health (D2), in `USD_SCALE` units:
///
/// `health = Σ max(bal, 0) × price × (1 − haircut) − Σ max(−bal, 0) × price
///           − borrowed − venue_liability`
///
/// * an asset counts only through its collateral weight (`collateral`
///   flag and haircut; self-issued assets default to weight 0);
/// * an unpriced asset adds nothing; an unpriced NEGATIVE balance cannot
///   be valued at all and makes the account unhealthy (`unpriced_debt`);
/// * `borrowed` and `venue_liability` are the lending-pool debt (E1) and
///   the venue-reported liabilities (E2); both are zero until those land.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Health {
    /// Haircut value of every positive balance.
    pub collateral_value: Usd,
    /// Full value of negative balances plus the external liabilities.
    pub liabilities: Usd,
    /// `collateral_value − liabilities`.
    pub health: Usd,
    /// Some negative balance has no oracle price.
    pub unpriced_debt: bool,
}

impl Health {
    /// Healthy = non-negative health and every debt priced.
    pub fn is_healthy(&self) -> bool {
        self.health >= 0 && !self.unpriced_debt
    }
}

/// USD value (`USD_SCALE` units) of `amount` ledger units of an asset with
/// `decimals` places at `price` (USD per whole token × `PRICE_SCALE`).
/// Saturates instead of overflowing: values that large are far past any
/// real balance and only need to compare correctly.
pub fn asset_value_usd(amount: Usd, price: Price, decimals: u8) -> Usd {
    let unit = 10i128.checked_pow(u32::from(decimals)).unwrap_or(i128::MAX);
    let den = (PRICE_SCALE as i128).saturating_mul(unit);
    let num = amount
        .checked_mul(i128::from(price))
        .and_then(|v| v.checked_mul(USD_SCALE as i128));
    match num {
        Some(n) => n / den,
        // Divide first when the product would overflow (loses sub-unit
        // precision only for astronomically large positions).
        None => (amount / den)
            .saturating_mul(i128::from(price))
            .saturating_mul(USD_SCALE as i128),
    }
}

impl Account {
    pub fn new(id: AccountId) -> Self {
        let mut balances = BTreeMap::new();
        balances.insert(COLLATERAL_ASSET, 0);
        Self { id, balances }
    }

    /// Balance of `asset` (0 when the account never held it).
    pub fn balance(&self, asset: AssetId) -> Usd {
        self.balances.get(&asset).copied().unwrap_or(0)
    }

    /// Asset-0 balance (the old `collateral`).
    pub fn collateral(&self) -> Usd {
        self.balance(COLLATERAL_ASSET)
    }

    /// Mutable asset-0 balance.
    pub fn collateral_mut(&mut self) -> &mut Usd {
        self.balances.entry(COLLATERAL_ASSET).or_insert(0)
    }

    /// Add `amount` (>= 0) of `asset`. A new asset row is refused once
    /// the account already holds [`MAX_ASSETS_PER_ACCOUNT`] assets.
    pub fn credit_asset(&mut self, asset: AssetId, amount: Usd) -> Result<(), AccountError> {
        if amount < 0 {
            return Err(AccountError::NonPositive);
        }
        if !self.balances.contains_key(&asset) && self.balances.len() >= MAX_ASSETS_PER_ACCOUNT {
            return Err(AccountError::TooManyAssets);
        }
        let bal = self.balances.entry(asset).or_insert(0);
        *bal = bal.checked_add(amount).ok_or(AccountError::Overflow)?;
        Ok(())
    }

    /// Remove `amount` (> 0) of `asset`; never goes below zero (health is
    /// the caller's check). A non-collateral row that reaches zero
    /// is dropped so it stops counting against the asset cap (its `W`, if
    /// any, stays committed through the withdrawal ledger).
    pub fn debit_asset(&mut self, asset: AssetId, amount: Usd) -> Result<(), AccountError> {
        if amount <= 0 {
            return Err(AccountError::NonPositive);
        }
        let bal = self
            .balances
            .get_mut(&asset)
            .ok_or(AccountError::Insufficient)?;
        if *bal < amount {
            return Err(AccountError::Insufficient);
        }
        *bal -= amount;
        if *bal == 0 && asset != COLLATERAL_ASSET {
            self.balances.remove(&asset);
        }
        Ok(())
    }

    /// Health of the account at `prices` under the `assets` registry, with
    /// `external_liabilities` (lending debt + venue liabilities, USD) on
    /// top. See [`Health`].
    pub fn health(
        &self,
        prices: &BTreeMap<AssetId, Price>,
        assets: &BTreeMap<AssetId, AssetInfo>,
        external_liabilities: Usd,
    ) -> Health {
        let mut collateral_value: Usd = 0;
        let mut liabilities: Usd = external_liabilities.max(0);
        let mut unpriced_debt = false;
        for (asset, bal) in &self.balances {
            let price = prices.get(asset).copied().filter(|p| *p > 0);
            let info = assets.get(asset);
            let decimals = info.map(|i| i.decimals).unwrap_or(0);
            if *bal > 0 {
                let (Some(px), Some(info)) = (price, info) else {
                    continue; // unpriced or unregistered: no value
                };
                let value = asset_value_usd(*bal, px, decimals);
                let weighted =
                    value.saturating_mul(i128::from(info.collateral_weight_bps())) / 10_000;
                collateral_value = collateral_value.saturating_add(weighted);
            } else if *bal < 0 {
                match price {
                    Some(px) => {
                        liabilities =
                            liabilities.saturating_add(asset_value_usd(-*bal, px, decimals));
                    }
                    None => unpriced_debt = true,
                }
            }
        }
        Health {
            collateral_value,
            liabilities,
            health: collateral_value.saturating_sub(liabilities),
            unpriced_debt,
        }
    }

    pub fn credit(&mut self, amount: Usd) -> Result<(), AccountError> {
        self.credit_asset(COLLATERAL_ASSET, amount)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use minuend_types::{PRICE_SCALE, USD_SCALE};

    #[test]
    fn per_asset_balances_are_independent() {
        let mut a = Account::new(AccountId([1; 32]));
        assert_eq!(a.balances.len(), 1, "asset 0 always present");
        let perp = minuend_types::PERP_ASSET_ID;
        a.credit_asset(perp, 50).unwrap();
        a.credit(7).unwrap();
        assert_eq!(a.balance(perp), 50);
        assert_eq!(a.collateral(), 7);
        assert!(a.debit_asset(perp, 51).is_err());
        a.debit_asset(perp, 50).unwrap();
        assert_eq!(a.balance(perp), 0);
        assert_eq!(a.collateral(), 7);
        assert!(a.credit_asset(perp, -1).is_err());
    }

    fn px(usd: i64) -> Price {
        usd * PRICE_SCALE as i64
    }

    #[test]
    fn health_sums_haircut_values_minus_liabilities() {
        let mut assets = minuend_types::genesis_assets();
        // Asset 0 (6 decimals) at $1 with a 10% haircut; asset 2 is a
        // collateral token with 8 decimals at $50 and a 50% haircut.
        assets.get_mut(&COLLATERAL_ASSET).unwrap().haircut_bps = 1_000;
        let mut t2 = assets[&COLLATERAL_ASSET].clone();
        t2.decimals = 8;
        t2.haircut_bps = 5_000;
        assets.insert(AssetId(2), t2);
        let prices: BTreeMap<AssetId, Price> =
            [(COLLATERAL_ASSET, px(1)), (AssetId(2), px(50))].into();
        let mut a = Account::new(AccountId([1; 32]));
        a.credit(1_000 * USD_SCALE as i128).unwrap(); // $1000 → $900
        a.credit_asset(AssetId(2), 2 * 100_000_000).unwrap(); // 2 × $50 → $50
        let h = a.health(&prices, &assets, 0);
        assert_eq!(h.collateral_value, 950 * USD_SCALE as i128);
        assert_eq!(h.health, 950 * USD_SCALE as i128);
        assert!(h.is_healthy());
        // External liabilities (borrow + venue) come straight off.
        let h = a.health(&prices, &assets, 1_000 * USD_SCALE as i128);
        assert_eq!(h.health, -50 * USD_SCALE as i128);
        assert!(!h.is_healthy());
    }

    #[test]
    fn non_collateral_unpriced_and_self_issued_assets_add_nothing() {
        let mut assets = minuend_types::genesis_assets();
        assets.insert(
            AssetId(3),
            AssetInfo::native("MINE", 0, AccountId([9; 32]), 1_000_000, true),
        );
        let prices: BTreeMap<AssetId, Price> = [
            (minuend_types::PERP_ASSET_ID, px(10)),
            (AssetId(3), px(1_000)),
        ]
        .into();
        let mut a = Account::new(AccountId([1; 32]));
        a.credit(500).unwrap(); // asset 0 has no price here
        a.credit_asset(minuend_types::PERP_ASSET_ID, 7).unwrap(); // governance token
        a.credit_asset(AssetId(3), 100).unwrap(); // self-issued: 100% haircut
        let h = a.health(&prices, &assets, 0);
        assert_eq!(h.collateral_value, 0);
        assert!(h.is_healthy());
        // A negative balance with no price cannot be valued: unhealthy.
        *a.collateral_mut() = -1;
        let h = a.health(&prices, &assets, 0);
        assert!(h.unpriced_debt && !h.is_healthy());
        // Priced, it is a full-value liability (no haircut on debt).
        let prices2: BTreeMap<AssetId, Price> = [(COLLATERAL_ASSET, px(1))].into();
        *a.collateral_mut() = -2 * USD_SCALE as i128;
        let h = a.health(&prices2, &assets, 0);
        assert_eq!(h.liabilities, 2 * USD_SCALE as i128);
        assert_eq!(h.health, -2 * USD_SCALE as i128);
    }

    #[test]
    fn asset_value_handles_decimals_and_saturates() {
        // 1.5 whole tokens of a 2-decimal asset at $3 = $4.5.
        assert_eq!(asset_value_usd(150, px(3), 2), 4_500_000);
        // 0-decimal asset: one unit = one token.
        assert_eq!(asset_value_usd(2, px(7), 0), 14 * USD_SCALE as i128);
        // Huge amounts saturate instead of panicking.
        assert!(asset_value_usd(i128::MAX / 2, px(1_000_000), 0) > 0);
    }

    #[test]
    fn asset_rows_are_capped_and_emptied_rows_free_their_slot() {
        let mut a = Account::new(AccountId([1; 32]));
        // Asset 0 is always present: 15 more fit.
        for i in 1..MAX_ASSETS_PER_ACCOUNT as u32 {
            a.credit_asset(AssetId(i), 1).unwrap();
        }
        assert_eq!(a.balances.len(), MAX_ASSETS_PER_ACCOUNT);
        assert_eq!(
            a.credit_asset(AssetId(99), 1),
            Err(AccountError::TooManyAssets)
        );
        // Topping up an existing row is always fine.
        a.credit_asset(AssetId(5), 1).unwrap();
        // Emptying a row frees its slot; asset 0 is never dropped.
        a.debit_asset(AssetId(1), 1).unwrap();
        assert!(!a.balances.contains_key(&AssetId(1)));
        a.credit_asset(AssetId(99), 1).unwrap();
        a.credit(5).unwrap();
        a.debit_asset(COLLATERAL_ASSET, 5).unwrap();
        assert_eq!(a.balances.get(&COLLATERAL_ASSET), Some(&0));
    }
}
