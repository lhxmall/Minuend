use minuend_types::{
    bps, notional_usd, signed_notional_usd, AccountId, AssetId, MarketId, MarketParams, Price, Usd,
    COLLATERAL_ASSET, IM_RATE_BPS, LIQ_RATIO_BPS, MM_RATE_BPS, REDUCE_ONLY_RATIO_BPS,
};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Position {
    pub market: MarketId,
    pub qty: i64,
    pub entry_price: Price,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Account {
    pub id: AccountId,
    /// Per-asset balances in each asset's ledger units. Asset 0
    /// ([`COLLATERAL_ASSET`]) is the old single `collateral` and is always
    /// present (signed: funding/bad debt can drive it below zero).
    pub balances: BTreeMap<AssetId, Usd>,
    pub realized_pnl: Usd,
    /// Open positions. The order book that created them is gone (unified
    /// account phase 1); the structure stays until venue reports (E2)
    /// replace it.
    pub positions: BTreeMap<MarketId, Position>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RiskSnapshot {
    pub equity: Usd,
    pub mm: Usd,
    pub im: Usd,
    pub margin_ratio_bps: Option<u64>,
    pub liquidatable: bool,
    pub reduce_only: bool,
}

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum AccountError {
    #[error("insufficient")]
    Insufficient,
    #[error("overflow")]
    Overflow,
    #[error("qty too large")]
    QtyTooLarge,
    #[error("non-positive amount")]
    NonPositive,
}

impl Account {
    pub fn new(id: AccountId) -> Self {
        let mut balances = BTreeMap::new();
        balances.insert(COLLATERAL_ASSET, 0);
        Self {
            id,
            balances,
            realized_pnl: 0,
            positions: BTreeMap::new(),
        }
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

    /// Add `amount` (>= 0) of `asset`.
    pub fn credit_asset(&mut self, asset: AssetId, amount: Usd) -> Result<(), AccountError> {
        if amount < 0 {
            return Err(AccountError::NonPositive);
        }
        let bal = self.balances.entry(asset).or_insert(0);
        *bal = bal.checked_add(amount).ok_or(AccountError::Overflow)?;
        Ok(())
    }

    /// Remove `amount` (> 0) of a non-collateral `asset`; never goes below
    /// zero. Collateral withdrawals go through [`Account::debit`], which
    /// also runs the margin check.
    pub fn debit_asset(&mut self, asset: AssetId, amount: Usd) -> Result<(), AccountError> {
        if amount <= 0 {
            return Err(AccountError::NonPositive);
        }
        let bal = self.balances.entry(asset).or_insert(0);
        if *bal < amount {
            return Err(AccountError::Insufficient);
        }
        *bal -= amount;
        Ok(())
    }

    pub fn snapshot(
        &self,
        marks: &BTreeMap<MarketId, Price>,
        params: &BTreeMap<MarketId, MarketParams>,
    ) -> RiskSnapshot {
        let mut upnl: Usd = 0;
        let mut mm: Usd = 0;
        let mut im: Usd = 0;
        // Positions in markets without a mark are excluded from equity/margin
        // and force reduce-only: a zero mark would fabricate full-notional
        // "losses" (longs) or "profits" (shorts) while zeroing margin needs.
        let mut has_unmarked = false;
        for (m, pos) in &self.positions {
            let mark = match marks.get(m).copied() {
                Some(p) if p != 0 => p,
                _ => {
                    has_unmarked = true;
                    continue;
                }
            };
            let (u, m2, i2) = position_risk(pos, mark, params);
            upnl += u;
            mm += m2;
            im += i2;
        }
        // Realized PnL settles into `collateral` at close time, so equity is
        // collateral + unrealized. realized_pnl is a cumulative stat only.
        let equity = self.collateral() + upnl;
        let margin_ratio_bps = if mm == 0 {
            None
        } else if equity < 0 {
            Some(0)
        } else {
            Some((equity.saturating_mul(10_000) / mm) as u64)
        };
        let liquidatable = mm > 0 && equity * 10_000 <= mm * i128::from(LIQ_RATIO_BPS);
        let reduce_only =
            has_unmarked || (mm > 0 && equity * 10_000 <= mm * i128::from(REDUCE_ONLY_RATIO_BPS));
        RiskSnapshot {
            equity,
            mm,
            im,
            margin_ratio_bps,
            liquidatable,
            reduce_only,
        }
    }

    pub fn credit(&mut self, amount: Usd) -> Result<(), AccountError> {
        self.credit_asset(COLLATERAL_ASSET, amount)
    }

    pub fn debit(
        &mut self,
        amount: Usd,
        marks: &BTreeMap<MarketId, Price>,
        params: &BTreeMap<MarketId, MarketParams>,
    ) -> Result<(), AccountError> {
        if amount <= 0 {
            return Err(AccountError::NonPositive);
        }
        if self.collateral() < amount {
            return Err(AccountError::Insufficient);
        }
        *self.collateral_mut() -= amount;
        let snap = self.snapshot(marks, params);
        if snap.reduce_only {
            *self.collateral_mut() += amount;
            return Err(AccountError::Insufficient);
        }
        Ok(())
    }
}

/// Per-position (unrealized PnL, mm, im) at `mark`, verbatim from the
/// pooled `snapshot` math (notional-based).
fn position_risk(
    pos: &Position,
    mark: Price,
    params: &BTreeMap<MarketId, MarketParams>,
) -> (Usd, Usd, Usd) {
    let m = &pos.market;
    // Per-market margin rates; a market absent from the map (stale
    // book, e.g. unit tests) falls back to the genesis rates.
    let im_bps = params.get(m).map(|p| p.im_bps).unwrap_or(IM_RATE_BPS);
    let mm_bps = params.get(m).map(|p| p.mm_bps).unwrap_or(MM_RATE_BPS);
    let upnl = signed_notional_usd(pos.qty, mark) - signed_notional_usd(pos.qty, pos.entry_price);
    let abs_n = notional_usd(pos.qty.unsigned_abs(), mark).abs();
    (upnl, bps(abs_n, mm_bps), bps(abs_n, im_bps))
}

#[cfg(test)]
mod tests {
    use super::*;
    use minuend_types::{BTC_USD, PRICE_SCALE, QTY_SCALE, USD_SCALE};

    fn marks(px: Price) -> BTreeMap<MarketId, Price> {
        let mut m = BTreeMap::new();
        m.insert(BTC_USD, px);
        m
    }

    /// Seed a long position directly (no order book any more).
    fn with_long(a: &mut Account, qty: i64, entry: Price) {
        a.positions.insert(
            BTC_USD,
            Position {
                market: BTC_USD,
                qty,
                entry_price: entry,
            },
        );
    }

    #[test]
    fn long_then_mark_up_increases_equity() {
        let mut a = Account::new(AccountId([1; 32]));
        a.credit(10_000 * USD_SCALE as i128).unwrap();
        with_long(&mut a, QTY_SCALE as i64, 100_000 * PRICE_SCALE as i64);
        let before = a
            .snapshot(&marks(100_000 * PRICE_SCALE as i64), &BTreeMap::new())
            .equity;
        let after = a
            .snapshot(&marks(110_000 * PRICE_SCALE as i64), &BTreeMap::new())
            .equity;
        assert!(after > before);
    }

    #[test]
    fn negative_mark_keeps_margin_positive() {
        let mut a = Account::new(AccountId([1; 32]));
        a.credit(100_000 * USD_SCALE as i128).unwrap();
        with_long(&mut a, QTY_SCALE as i64, -100_000 * PRICE_SCALE as i64);
        // Long 1 @ -100k, mark -90k: upnl = (-90k) - (-100k) = +10k.
        let s = a.snapshot(&marks(-90_000 * PRICE_SCALE as i64), &BTreeMap::new());
        assert_eq!(s.equity, 110_000 * USD_SCALE as i128);
        // Margin is charged on |notional| = 90k: mm = 5% = 4500, im = 9000.
        assert_eq!(s.mm, 4_500 * USD_SCALE as i128);
        assert_eq!(s.im, 9_000 * USD_SCALE as i128);
        assert!(!s.reduce_only);
        assert!(!s.liquidatable);
    }

    #[test]
    fn margin_ratio_liq_boundary() {
        let mut a = Account::new(AccountId([1; 32]));
        with_long(&mut a, QTY_SCALE as i64, 2_000 * PRICE_SCALE as i64);
        let mark = 2_000 * PRICE_SCALE as i64;
        let mm = a.snapshot(&marks(mark), &BTreeMap::new()).mm;
        assert_eq!(mm, 100 * USD_SCALE as i128);
        *a.collateral_mut() = 105 * USD_SCALE as i128;
        assert!(a.snapshot(&marks(mark), &BTreeMap::new()).liquidatable);
        *a.collateral_mut() = 104 * USD_SCALE as i128;
        assert!(a.snapshot(&marks(mark), &BTreeMap::new()).liquidatable);
        *a.collateral_mut() = 106 * USD_SCALE as i128;
        assert!(!a.snapshot(&marks(mark), &BTreeMap::new()).liquidatable);
    }

    #[test]
    fn withdraw_blocked_in_reduce_only() {
        let mut a = Account::new(AccountId([1; 32]));
        a.credit(6 * USD_SCALE as i128).unwrap();
        with_long(&mut a, QTY_SCALE as i64, 100 * PRICE_SCALE as i64);
        let m = marks(100 * PRICE_SCALE as i64);
        assert!(a.snapshot(&m, &BTreeMap::new()).reduce_only);
        assert!(a.debit(1, &m, &BTreeMap::new()).is_err());
    }

    #[test]
    fn debit_without_positions() {
        let mut a = Account::new(AccountId([1; 32]));
        a.credit(20_000 * USD_SCALE as i128).unwrap();
        a.debit(
            20_000 * USD_SCALE as i128,
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(a.collateral(), 0);
        assert!(a.debit(1, &BTreeMap::new(), &BTreeMap::new()).is_err());
    }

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

    #[test]
    fn unmarked_position_forces_reduce_only() {
        let mut a = Account::new(AccountId([1; 32]));
        a.credit(10_000 * USD_SCALE as i128).unwrap();
        with_long(&mut a, QTY_SCALE as i64, 100_000 * PRICE_SCALE as i64);
        let s = a.snapshot(&BTreeMap::new(), &BTreeMap::new());
        assert_eq!(s.equity, 10_000 * USD_SCALE as i128);
        assert_eq!(s.mm, 0);
        assert!(s.reduce_only);
    }
}
