//! Multi-asset registry types (unified account, phase 1 / C1).
//!
//! Types only: nothing in the chain reads the registry yet. Asset 0 is the
//! collateral the vault AA holds today (Obyte base), asset 1 is PERP.

use crate::{AccountId, Bps, ObyteAssetId, PERP_ASSET};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Sidechain asset id: a small dense integer, assigned at registration.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AssetId(pub u32);

impl fmt::Debug for AssetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AssetId({})", self.0)
    }
}
impl fmt::Display for AssetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Asset 0: the collateral asset the vault AA holds today (Obyte base).
pub const COLLATERAL_ASSET: AssetId = AssetId(0);
/// Asset 1: the PERP governance token (an Obyte asset).
pub const PERP_ASSET_ID: AssetId = AssetId(1);
/// Haircut that gives an asset no collateral value at all.
pub const FULL_HAIRCUT_BPS: Bps = 10_000;
/// Issuer recorded for genesis assets (no user account issued them).
pub const SYSTEM_ISSUER: AccountId = AccountId([0u8; 32]);

/// Where an asset's real units live.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssetOrigin {
    /// Issued on Coalesce itself (future `IssueAsset`); no Obyte backing.
    Native,
    /// Obyte base currency held by the vault AA.
    ObyteBase,
    /// An Obyte asset held by the vault AA (asset id as in deposit evidence).
    ObyteAsset(ObyteAssetId),
}

/// One registry entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetInfo {
    /// Right-zero-padded ASCII symbol.
    pub symbol: [u8; 16],
    /// Decimal places of one ledger unit (display only).
    pub decimals: u8,
    /// Account that registered/issued the asset.
    pub issuer: AccountId,
    /// Supply cap in ledger units (`u128::MAX` = uncapped).
    pub max_supply: u128,
    /// Whether the issuer may mint more after creation.
    pub mintable: bool,
    /// Collateral haircut in bps (0 = full value, 10_000 = worthless).
    pub haircut_bps: Bps,
    /// Whether the asset may count toward collateral at all.
    pub collateral: bool,
    /// Native or vault-held Obyte asset.
    pub origin: AssetOrigin,
}

impl AssetInfo {
    /// A Coalesce-issued asset with the default risk settings: no collateral
    /// value at all (100% haircut, `collateral: false`). Self-issued assets
    /// have no external price source or liquidity yet, so they only count
    /// once governance gives them a haircut explicitly.
    pub fn native(
        symbol: &str,
        decimals: u8,
        issuer: AccountId,
        max_supply: u128,
        mintable: bool,
    ) -> Self {
        Self {
            symbol: symbol16(symbol),
            decimals,
            issuer,
            max_supply,
            mintable,
            haircut_bps: FULL_HAIRCUT_BPS,
            collateral: false,
            origin: AssetOrigin::Native,
        }
    }

    /// Fraction of an asset's market value that counts toward health, in
    /// bps (0 when the asset is not collateral or fully haircut).
    pub fn collateral_weight_bps(&self) -> Bps {
        if self.collateral {
            FULL_HAIRCUT_BPS.saturating_sub(self.haircut_bps)
        } else {
            0
        }
    }

    /// Whether the real units live outside Coalesce (in the Obyte vault).
    pub fn is_external(&self) -> bool {
        !matches!(self.origin, AssetOrigin::Native)
    }

    /// Symbol as text, trailing zero padding removed.
    pub fn symbol_str(&self) -> String {
        let end = self.symbol.iter().position(|b| *b == 0).unwrap_or(16);
        String::from_utf8_lossy(&self.symbol[..end]).into_owned()
    }
}

/// Right-zero-padded 16-byte symbol (longer input is truncated).
pub fn symbol16(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    let b = s.as_bytes();
    let n = b.len().min(16);
    out[..n].copy_from_slice(&b[..n]);
    out
}

/// Genesis registry: 0 = collateral (Obyte base), 1 = PERP.
///
/// Decimals follow the units the ledger already uses: collateral amounts
/// are `USD_SCALE` (6 decimals) units, PERP balances are whole tokens.
/// PERP is a governance token, so it gets no collateral value (full
/// haircut, `collateral: false`).
pub fn genesis_assets() -> BTreeMap<AssetId, AssetInfo> {
    let mut m = BTreeMap::new();
    m.insert(
        COLLATERAL_ASSET,
        AssetInfo {
            symbol: symbol16("BASE"),
            decimals: 6,
            issuer: SYSTEM_ISSUER,
            max_supply: u128::MAX,
            mintable: false,
            haircut_bps: 0,
            collateral: true,
            origin: AssetOrigin::ObyteBase,
        },
    );
    m.insert(
        PERP_ASSET_ID,
        AssetInfo {
            symbol: symbol16("PERP"),
            decimals: 0,
            issuer: SYSTEM_ISSUER,
            max_supply: u128::MAX,
            mintable: false,
            haircut_bps: FULL_HAIRCUT_BPS,
            collateral: false,
            origin: AssetOrigin::ObyteAsset(PERP_ASSET),
        },
    );
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_registry_has_collateral_and_perp() {
        let g = genesis_assets();
        assert_eq!(g.len(), 2);
        let c = &g[&COLLATERAL_ASSET];
        assert_eq!(c.symbol_str(), "BASE");
        assert!(c.collateral && c.is_external());
        assert_eq!(c.haircut_bps, 0);
        assert_eq!(c.origin, AssetOrigin::ObyteBase);
        let p = &g[&PERP_ASSET_ID];
        assert_eq!(p.symbol_str(), "PERP");
        assert!(!p.collateral && p.is_external());
        assert_eq!(p.haircut_bps, FULL_HAIRCUT_BPS);
        assert_eq!(p.origin, AssetOrigin::ObyteAsset(PERP_ASSET));
    }

    #[test]
    fn native_assets_default_to_no_collateral_value() {
        let n = AssetInfo::native("MINE", 2, AccountId([4; 32]), 1_000, true);
        assert_eq!(n.haircut_bps, FULL_HAIRCUT_BPS);
        assert!(!n.collateral && !n.is_external());
        assert_eq!(n.collateral_weight_bps(), 0);
        let g = genesis_assets();
        assert_eq!(g[&COLLATERAL_ASSET].collateral_weight_bps(), 10_000);
        assert_eq!(g[&PERP_ASSET_ID].collateral_weight_bps(), 0);
        // A collateral flag with a partial haircut keeps the remainder.
        let mut c = g[&COLLATERAL_ASSET].clone();
        c.haircut_bps = 2_500;
        assert_eq!(c.collateral_weight_bps(), 7_500);
    }

    #[test]
    fn native_asset_is_not_external_and_symbols_pad() {
        let info = AssetInfo {
            symbol: symbol16("A_VERY_LONG_SYMBOL_NAME"),
            decimals: 2,
            issuer: AccountId([9; 32]),
            max_supply: 1_000,
            mintable: true,
            haircut_bps: FULL_HAIRCUT_BPS,
            collateral: false,
            origin: AssetOrigin::Native,
        };
        assert!(!info.is_external());
        assert_eq!(info.symbol_str(), "A_VERY_LONG_SYMB");
        assert_eq!(symbol16("X")[1..], [0u8; 15]);
        // Serde round trip keeps every field.
        let back: AssetInfo = serde_json::from_str(&serde_json::to_string(&info).unwrap()).unwrap();
        assert_eq!(back, info);
    }
}
