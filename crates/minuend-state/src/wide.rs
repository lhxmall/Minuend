//! Exact purchase-liquidation amounts (H20) with a small 256-bit integer.
//!
//! The purchase branch of `Liquidate` turns the repaid debt into seized
//! collateral at oracle prices. Every step is an exact floor, so the
//! dispute AAs (`minuend_dispute_liqv.aa` rows, `minuend_dispute_liqm.aa`
//! arithmetic) can recompute it with decimal chunk math and no rounding:
//!
//! ```text
//! v0 = floor(want × pd / 10^(dd + 2))     USD value of the repaid debt
//! v  = floor(v0 × 21 / 20)                 plus the 5% bonus
//! F  = floor(v × 10^(ds + 2) / ps)         units of the seized asset
//! F ≤ have:  seized = F,    repaid = want
//! F > have:  seized = have, repaid = floor(want × have / F)
//! ```
//!
//! (`want × pd × USD_SCALE / (PRICE_SCALE × 10^dd)` and `v × 10^ds ×
//! PRICE_SCALE / (ps × USD_SCALE)` with the scales 1e6 / 1e8 cancelled.)
//! The engine refuses the purchase (no result) when a price is not
//! positive, a decimals value is above 18, `want` or `have` has more than
//! 26 digits, or either amount comes out 0. Inside those bounds every
//! intermediate fits 256 bits (N < 1.1e63).

use minuend_types::LIQ_BONUS_BPS;

/// Little-endian 256-bit unsigned integer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct U256([u64; 4]);

impl U256 {
    pub const ZERO: U256 = U256([0; 4]);

    pub fn from_u128(v: u128) -> Self {
        U256([v as u64, (v >> 64) as u64, 0, 0])
    }

    pub fn to_u128(self) -> Option<u128> {
        (self.0[2] == 0 && self.0[3] == 0)
            .then(|| u128::from(self.0[0]) | (u128::from(self.0[1]) << 64))
    }

    pub fn is_zero(self) -> bool {
        self.0 == [0; 4]
    }

    pub fn checked_mul(self, o: U256) -> Option<U256> {
        let mut r = [0u128; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let t = u128::from(self.0[i]) * u128::from(o.0[j]) + r[i + j] + carry;
                r[i + j] = t & u128::from(u64::MAX);
                carry = t >> 64;
            }
            r[i + 4] += carry;
        }
        if r[4..].iter().any(|&x| x != 0) {
            return None;
        }
        Some(U256([r[0] as u64, r[1] as u64, r[2] as u64, r[3] as u64]))
    }

    pub fn checked_add(self, o: U256) -> Option<U256> {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (i, w) in out.iter_mut().enumerate() {
            let t = u128::from(self.0[i]) + u128::from(o.0[i]) + carry;
            *w = t as u64;
            carry = t >> 64;
        }
        (carry == 0).then_some(U256(out))
    }

    fn sub(self, o: U256) -> U256 {
        let mut out = [0u64; 4];
        let mut borrow = 0i128;
        for (i, w) in out.iter_mut().enumerate() {
            let mut t = i128::from(self.0[i]) - i128::from(o.0[i]) - borrow;
            borrow = 0;
            if t < 0 {
                t += 1i128 << 64;
                borrow = 1;
            }
            *w = t as u64;
        }
        U256(out)
    }

    fn bit(self, i: usize) -> bool {
        (self.0[i / 64] >> (i % 64)) & 1 == 1
    }

    fn shl1(self) -> U256 {
        let mut out = [0u64; 4];
        for (i, w) in out.iter_mut().enumerate() {
            *w = (self.0[i] << 1) | if i > 0 { self.0[i - 1] >> 63 } else { 0 };
        }
        U256(out)
    }

    /// floor(self / d); `None` for d = 0.
    pub fn checked_div(self, d: U256) -> Option<U256> {
        self.checked_div_rem(d).map(|(q, _)| q)
    }

    /// (floor(self / d), self mod d); `None` for d = 0.
    pub fn checked_div_rem(self, d: U256) -> Option<(U256, U256)> {
        if d.is_zero() {
            return None;
        }
        let (mut q, mut r) = (U256::ZERO, U256::ZERO);
        for i in (0..256).rev() {
            // r < d before the shift, so r < 2^255 and shl1 cannot overflow
            // as long as d < 2^255 (always: our divisors are below 1e64).
            r = r.shl1();
            if self.bit(i) {
                r.0[0] |= 1;
            }
            if r >= d {
                r = r.sub(d);
                q.0[i / 64] |= 1 << (i % 64);
            }
        }
        Some((q, r))
    }

    pub fn pow10(e: u32) -> Option<U256> {
        (0..e).try_fold(U256::from_u128(1), |a, _| {
            a.checked_mul(U256::from_u128(10))
        })
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}

impl Ord for U256 {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        self.0.iter().rev().cmp(o.0.iter().rev())
    }
}

impl std::fmt::Display for U256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_zero() {
            return f.write_str("0");
        }
        let ten19 = U256::from_u128(10_000_000_000_000_000_000);
        let mut parts = Vec::new();
        let mut v = *self;
        while !v.is_zero() {
            let q = v.checked_div(ten19).unwrap_or_default();
            let rem = v.sub(q.checked_mul(ten19).unwrap_or_default());
            parts.push(rem.to_u128().unwrap_or(0));
            v = q;
        }
        let mut s = parts.pop().unwrap_or(0).to_string();
        for p in parts.iter().rev() {
            s.push_str(&format!("{p:019}"));
        }
        f.write_str(&s)
    }
}

/// Largest decimals value a purchase accepts.
pub const PURCHASE_MAX_DECIMALS: u8 = 18;
/// `want` and `have` must stay below this (26 digits, the AA's range).
pub const PURCHASE_MAX_AMOUNT: u128 = 100_000_000_000_000_000_000_000_000;

/// One purchase: the amounts and the exact intermediates the dispute AA
/// checks (`v`, `f` as above; `rq` = the shrunk repayment, or `want`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Purchase {
    pub repaid: u128,
    pub seized: u128,
    pub v: U256,
    pub f: U256,
}

/// The purchase amounts (module docs); `None` = the engine refuses it.
pub fn purchase_amounts(
    want: u128,
    pd: i64,
    dd: u8,
    ps: i64,
    ds: u8,
    have: u128,
) -> Option<Purchase> {
    if pd <= 0 || ps <= 0 {
        return None;
    }
    purchase_amounts_wide(
        want,
        pd as u128,
        u32::from(dd),
        ps as u128,
        u32::from(ds),
        have,
    )
}

/// [`purchase_amounts`] for any positive price below 1e19 (what the
/// dispute AA reads from a `px:` leaf) and any decimals value.
pub fn purchase_amounts_wide(
    want: u128,
    pd: u128,
    dd: u32,
    ps: u128,
    ds: u32,
    have: u128,
) -> Option<Purchase> {
    let maxd = u32::from(PURCHASE_MAX_DECIMALS);
    if pd == 0 || ps == 0 || pd >= 10_000_000_000_000_000_000 || ps >= 10_000_000_000_000_000_000 {
        return None;
    }
    if dd > maxd || ds > maxd {
        return None;
    }
    if want >= PURCHASE_MAX_AMOUNT || have >= PURCHASE_MAX_AMOUNT {
        return None;
    }
    let u = U256::from_u128;
    let v0 = u(want)
        .checked_mul(u(pd))?
        .checked_div(U256::pow10(dd + 2)?)?;
    let v = v0
        .checked_mul(u(u128::from(10_000 + LIQ_BONUS_BPS)))?
        .checked_div(u(10_000))?;
    let f = v.checked_mul(U256::pow10(ds + 2)?)?.checked_div(u(ps))?;
    let (repaid, seized) = if f <= u(have) {
        (want, f.to_u128()?)
    } else {
        let r = u(want).checked_mul(u(have))?.checked_div(f)?;
        (r.to_u128()?, have)
    };
    if repaid == 0 || seized == 0 {
        return None;
    }
    Some(Purchase {
        repaid,
        seized,
        v,
        f,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u256_basics() {
        let a = U256::from_u128(u128::MAX);
        let p = a.checked_mul(a).unwrap();
        assert_eq!(
            p.to_string(),
            "115792089237316195423570985008687907852589419931798687112530834793049593217025"
        );
        assert_eq!(p.checked_div(a).unwrap(), a);
        assert_eq!(
            U256::pow10(38).unwrap().to_string(),
            format!("1{}", "0".repeat(38))
        );
        assert!(U256::pow10(78).is_none());
        assert_eq!(
            U256::from_u128(7).checked_div(U256::from_u128(2)).unwrap(),
            U256::from_u128(3)
        );
        assert!(U256::from_u128(3) > U256::from_u128(2));
        assert_eq!(U256::ZERO.to_string(), "0");
    }

    #[test]
    fn purchase_matches_the_unit_math_and_shrinks() {
        // 350 USD of a 6-decimal $1 asset buys BTC (8 decimals) at $80:
        // 367.5 USD = 4.59375 BTC.
        let p =
            purchase_amounts(350_000_000, 100_000_000, 6, 8_000_000_000, 8, 1_000_000_000).unwrap();
        assert_eq!((p.repaid, p.seized), (350_000_000, 459_375_000));
        // Only 1 BTC left: the repayment shrinks to floor(want × have / F).
        let p =
            purchase_amounts(350_000_000, 100_000_000, 6, 8_000_000_000, 8, 100_000_000).unwrap();
        assert_eq!(p.seized, 100_000_000);
        assert_eq!(p.repaid, 350_000_000u128 * 100_000_000 / 459_375_000);
        // Big amounts stay exact (u128 would overflow want × have).
        let w = PURCHASE_MAX_AMOUNT - 1;
        let p = purchase_amounts(w, i64::MAX, 18, 1, 18, w).unwrap();
        assert_eq!(p.seized, w);
        assert!(p.repaid > 0 && p.repaid < w);
        // Refusals.
        assert!(purchase_amounts(1, 0, 6, 1, 6, 1).is_none());
        assert!(purchase_amounts(1, 1, 19, 1, 6, 1).is_none());
        assert!(purchase_amounts(PURCHASE_MAX_AMOUNT, 1, 6, 1, 6, 1).is_none());
        assert!(
            purchase_amounts(1, 1, 6, 100_000_000, 6, 10).is_none(),
            "nothing seized"
        );
    }
}
