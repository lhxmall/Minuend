//! H16 liquidation amounts (`L:{caller}:{target}:{debt}:{seize}:{max}`)
//! for `minuend_dispute_liq.aa` (the loan and pool books) and
//! `minuend_dispute_liqx.aa` (the balances). The op runs at
//! `state.height = h − 1`.
//!
//! * **liq** (books): the target's pre `loan:{t}:{D}:` exists; owed = d0 +
//!   floor(d0 × rate × (h − 1 − since) / 1e12) (rate: pre `pool:{D}:`);
//!   the post loan is gone (d1 = 0) or `{d1}:{h−1}` with d1 > 0; r = owed
//!   − d1 > 0 and r ≤ max; the post pool is `{cash + r}:{lent + owed −
//!   d0 − r (0 if negative)}` with shares, rate and manager kept.
//! * **liqx** (balances, r = post pool cash − pre pool cash, which `liq`
//!   pins): W never changes on the rows the op touches; caller ≠ target.
//!   Netting (D = S, target pays r plus the caller's reward): have = the
//!   target's pre D balance; r × 10100 ≤ have × 10000 (r ≤ the reward
//!   cap) and r = max, or the loan is gone, or have × 10000 < (r + 1) ×
//!   10100 (r is exactly the cap); reward = min(floor(r / 100), have −
//!   r); target D ends at have − r − reward, caller D at pre + reward.
//!   Purchase (D ≠ S): the caller pays exactly r of D (it had r); s =
//!   target S before − after > 0 arrives 1:1 at the caller's S; and r =
//!   max, or the loan is gone, or the target's S is now 0 (the repayment
//!   shrank to the collateral). How MANY units s the oracle prices give,
//!   and whether the target was liquidatable, are not judged here.
//!
//! Post values the operator wrote must be canonical decimals (≤ 26
//! digits); out-of-range pre values make the AA bounce (`None`).

use crate::prove::BuiltProof;
use crate::prove_risk::{aa_num, dig, header, interest, lt, row_leaf, MAX_AA_HEIGHT_GAP};
use minuend_settle::Batch;
use serde_json::Value;

/// Fields of an `L:` descriptor: caller, target, D, S, max.
pub fn liq_fields(op: &str) -> Option<(&str, &str, &str, &str, &str)> {
    let p: Vec<&str> = op.split(':').collect();
    if p.len() != 6 || p[0] != "L" || p[1].len() != 64 || p[2].len() != 64 {
        return None;
    }
    if p[3].is_empty() || p[4].is_empty() || !dig(p[5]) {
        return None;
    }
    Some((p[1], p[2], p[3], p[4], p[5]))
}

/// `pool:{x}:{cash}:{lent}:{shares}:{rate}:{manager}` → (cash, lent, the
/// rest after lent as text).
fn pool_parts(l: &str) -> Option<(u128, u128, String, u128)> {
    let f: Vec<&str> = l.split(':').collect();
    if f.len() != 7 || f[0] != "pool" || f[5].len() > 7 {
        return None;
    }
    Some((
        aa_num(f[2])?,
        aa_num(f[3])?,
        f[4..].join(":"),
        aa_num(f[5])?,
    ))
}

/// The book rule (`liq`).
pub fn liq_book_is_fraud(
    op: &str,
    h: u64,
    loan0: &str,
    pool0: &str,
    loan1: &str,
    pool1: &str,
) -> Option<bool> {
    let (_, t, d, _, max) = liq_fields(op)?;
    if loan0.is_empty() {
        return Some(true);
    }
    let (cash, lent, tail, rate) = pool_parts(pool0)?;
    let lk = format!("loan:{t}:{d}:");
    let g: Vec<&str> = loan0.get(lk.len()..)?.split(':').collect();
    if g.len() != 2 || !dig(g[1]) {
        return None;
    }
    let d0 = aa_num(g[0])?;
    let since: u64 = g[1].parse().ok()?;
    let now = h.checked_sub(1)?;
    let dh = now.checked_sub(since)?;
    if dh > MAX_AA_HEIGHT_GAP {
        return None;
    }
    let i = interest(d0, rate, dh.into())?;
    let owed = d0 + i;
    if owed.to_string().len() > 26 {
        return None;
    }
    let d1 = if loan1.is_empty() {
        0
    } else {
        match loan1
            .strip_prefix(&lk)
            .map(|r| r.split(':').collect::<Vec<_>>())
        {
            Some(v) if v.len() == 2 && v[1] == now.to_string() => match aa_num(v[0]) {
                Some(x) if x > 0 => x,
                _ => return Some(true),
            },
            _ => return Some(true),
        }
    };
    if d1 >= owed {
        return Some(true);
    }
    let r = owed - d1;
    if lt(max, &r.to_string()) {
        return Some(true);
    }
    let lent1 = (lent + i).saturating_sub(r);
    Some(pool1 != format!("pool:{d}:{}:{lent1}:{tail}", cash + r))
}

/// A balance row's (balance, W) as text (`("0", "0")` when absent);
/// `None` when not two fields.
fn bal_parts<'a>(l: &'a str, key: &str) -> Option<(&'a str, &'a str)> {
    if l.is_empty() {
        return Some(("0", "0"));
    }
    let v: Vec<&str> = l.get(key.len()..)?.split(':').collect();
    (v.len() == 2).then(|| (v[0], v[1]))
}

/// The balance rows a `liqx` claim proves, as leaves (`""` = absent).
#[derive(Default, Debug, Clone)]
pub struct LiqRows {
    pub pool0: String,
    pub pool1: String,
    pub loan1: String,
    pub td0: String,
    pub td1: String,
    pub cd0: String,
    pub cd1: String,
    pub ts0: String,
    pub ts1: String,
    pub cs0: String,
    pub cs1: String,
}

/// Shared start of the balance rules: (caller, target, D, S, max, r).
/// `None` (bounce) when r cannot be read from the pool rows.
fn liq_r<'a>(
    op: &'a str,
    w: &LiqRows,
) -> Option<(&'a str, &'a str, &'a str, &'a str, &'a str, u128)> {
    let (c, t, d, s, max) = liq_fields(op)?;
    // r comes from the pool cash (pinned by `liq`): a pool the books rule
    // rejects is not judged here.
    let cash = |l: &str| l.split(':').nth(2).and_then(aa_num);
    let (cash0, cash1) = (cash(&w.pool0)?, cash(&w.pool1)?);
    if cash1 <= cash0 {
        return None;
    }
    Some((c, t, d, s, max, cash1 - cash0))
}

/// A pre balance row: (balance, W); `None` when out of range.
fn pre_bal(l: &str, k: &str) -> Option<(u128, String)> {
    let (b, w) = bal_parts(l, k)?;
    Some((aa_num(b)?, w.to_string()))
}

/// A post balance row with W kept: the balance; `None` (fraud) when W
/// changed or the value is not canonical.
fn post_bal(l: &str, k: &str, w0: &str) -> Option<u128> {
    let (b, w) = bal_parts(l, k)?;
    if w != w0 {
        return None;
    }
    aa_num(b)
}

/// Netting target side (`liqx`).
pub fn liq_net_is_fraud(op: &str, w: &LiqRows) -> Option<bool> {
    let (c, t, d, s, max, r) = liq_r(op, w)?;
    if d != s {
        return None;
    }
    let tk = format!("bal:{t}:{d}:");
    let (have, tw) = pre_bal(&w.td0, &tk)?;
    if c == t {
        return Some(true);
    }
    let Some(td1) = post_bal(&w.td1, &tk, &tw) else {
        return Some(true);
    };
    if r > have {
        return Some(true);
    }
    let reward = (r / 100).min(have - r);
    let capped = r * 10_100 <= have * 10_000;
    let exact_cap = have * 10_000 < (r + 1) * 10_100;
    let max_is_r = max == r.to_string();
    Some(!capped || !(max_is_r || w.loan1.is_empty() || exact_cap) || td1 != have - r - reward)
}

/// The caller's debt-asset row (`liqp`): netting reward, or the purchase
/// payment with the target's D row untouched.
pub fn liq_pay_is_fraud(op: &str, w: &LiqRows) -> Option<bool> {
    let (c, t, d, s, _, r) = liq_r(op, w)?;
    let (tk, ck) = (format!("bal:{t}:{d}:"), format!("bal:{c}:{d}:"));
    let (have, _) = pre_bal(&w.td0, &tk)?;
    let (cd, cw) = pre_bal(&w.cd0, &ck)?;
    if c == t {
        return Some(true);
    }
    let Some(cd1) = post_bal(&w.cd1, &ck, &cw) else {
        return Some(true);
    };
    if d == s {
        if r > have {
            return Some(true);
        }
        return Some(cd1 != cd + (r / 100).min(have - r));
    }
    let same = bal_parts(&w.td0, &tk)? == bal_parts(&w.td1, &tk).unwrap_or(("", ""));
    Some(!same || r > cd || cd1 != cd - r)
}

/// Purchase seized side (`liqs`).
pub fn liq_seize_is_fraud(op: &str, w: &LiqRows) -> Option<bool> {
    let (c, t, d, s, max, r) = liq_r(op, w)?;
    if d == s {
        return None;
    }
    let (tsk, csk) = (format!("bal:{t}:{s}:"), format!("bal:{c}:{s}:"));
    let (ts, sw) = pre_bal(&w.ts0, &tsk)?;
    let (cs, csw) = pre_bal(&w.cs0, &csk)?;
    if c == t {
        return Some(true);
    }
    let (Some(ts1), Some(cs1)) = (post_bal(&w.ts1, &tsk, &sw), post_bal(&w.cs1, &csk, &csw)) else {
        return Some(true);
    };
    if ts1 >= ts {
        return Some(true);
    }
    let max_is_r = max == r.to_string();
    Some(cs1 != cs + (ts - ts1) || !(max_is_r || w.loan1.is_empty() || ts1 == 0))
}

/// The balance rule a `liqx` / `liqp` / `liqs` claim applies.
pub fn liq_bal_is_fraud(pred: &str, op: &str, w: &LiqRows) -> Option<bool> {
    match pred {
        "liqx" => liq_net_is_fraud(op, w),
        "liqp" => liq_pay_is_fraud(op, w),
        "liqs" => liq_seize_is_fraud(op, w),
        _ => None,
    }
}

/// Rows each claim proves: (claim field, pre side?, prefix).
fn claim_rows(op: &str, pred: &str) -> Option<Vec<(&'static str, bool, String)>> {
    let (c, t, d, s, _) = liq_fields(op)?;
    let b = |a: &str, x: &str| format!("bal:{a}:{x}:");
    let (pk, lk) = (format!("pool:{d}:"), format!("loan:{t}:{d}:"));
    let pool = vec![("pool0", true, pk.clone()), ("pool1", false, pk)];
    let mut v = match pred {
        "liq" => vec![("loan0", true, lk.clone()), ("loan1", false, lk)],
        "liqx" => vec![
            ("loan1", false, lk),
            ("td0", true, b(t, d)),
            ("td1", false, b(t, d)),
        ],
        "liqp" => vec![
            ("td0", true, b(t, d)),
            ("td1", false, b(t, d)),
            ("cd0", true, b(c, d)),
            ("cd1", false, b(c, d)),
        ],
        "liqs" => vec![
            ("loan1", false, lk),
            ("ts0", true, b(t, s)),
            ("ts1", false, b(t, s)),
            ("cs0", true, b(c, s)),
            ("cs1", false, b(c, s)),
        ],
        _ => return None,
    };
    v.extend(pool);
    Some(v)
}

/// The `liq` / `liqx` / `liqp` / `liqs` claim on an `L:` op at `k`,
/// whether or not it is fraud.
pub fn liq_claim(
    batch: &Batch,
    k: usize,
    op: &str,
    pre: &[String],
    pred: &str,
) -> Option<BuiltProof> {
    let post = batch.leaf_trace.get(k)?;
    let mut data = header(batch, k, op, pre)?;
    for (name, before, pfx) in claim_rows(op, pred)? {
        let leaves = if before { pre } else { post.as_slice() };
        data.insert(name.into(), row_leaf(leaves, &pfx)?.1);
    }
    Some(BuiltProof {
        pred: pred.into(),
        data: Value::Object(data),
    })
}

/// The rows of `op` as `liq_bal_is_fraud` reads them.
pub fn liq_rows(op: &str, pre: &[String], post: &[String]) -> Option<LiqRows> {
    let (c, t, d, s, _) = liq_fields(op)?;
    let g = |l: &[String], p: String| row_leaf(l, &p).map(|r| r.0);
    let b = |a: &str, x: &str| format!("bal:{a}:{x}:");
    Some(LiqRows {
        pool0: g(pre, format!("pool:{d}:"))?,
        pool1: g(post, format!("pool:{d}:"))?,
        loan1: g(post, format!("loan:{t}:{d}:"))?,
        td0: g(pre, b(t, d))?,
        td1: g(post, b(t, d))?,
        cd0: g(pre, b(c, d))?,
        cd1: g(post, b(c, d))?,
        ts0: g(pre, b(t, s))?,
        ts1: g(post, b(t, s))?,
        cs0: g(pre, b(c, s))?,
        cs1: g(post, b(c, s))?,
    })
}

/// First `liq` / `liqx` fraud on the `L:` op at `k`.
pub fn liq_proof(batch: &Batch, k: usize, op: &str, pre: &[String]) -> Option<BuiltProof> {
    let post = batch.leaf_trace.get(k)?;
    let (_, t, d, _, _) = liq_fields(op)?;
    let g = |l: &[String], p: String| row_leaf(l, &p).map(|r| r.0);
    let book = liq_book_is_fraud(
        op,
        batch.checkpoint.height,
        &g(pre, format!("loan:{t}:{d}:"))?,
        &g(pre, format!("pool:{d}:"))?,
        &g(post, format!("loan:{t}:{d}:"))?,
        &g(post, format!("pool:{d}:"))?,
    );
    if book == Some(true) {
        return liq_claim(batch, k, op, pre, "liq");
    }
    let w = liq_rows(op, pre, post)?;
    ["liqx", "liqp", "liqs"]
        .into_iter()
        .find(|p| liq_bal_is_fraud(p, op, &w) == Some(true))
        .and_then(|p| liq_claim(batch, k, op, pre, p))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(n: char) -> String {
        n.to_string().repeat(64)
    }

    #[test]
    fn books_follow_the_repayment() {
        let (c, t, m) = (a('1'), a('2'), a('9'));
        let op = format!("L:{c}:{t}:0:0:500");
        // h = 13 → op at height 12; since 10, rate 1e6: 1e9 owes 2000.
        let loan0 = format!("loan:{t}:0:1000000000:10");
        let pool0 = format!("pool:0:5:1000000000:1:1000000:{m}");
        let owed = 1_000_002_000u128;
        let loan1 = format!("loan:{t}:0:{}:12", owed - 500);
        let pool1 = format!(
            "pool:0:505:{}:1:1000000:{m}",
            1_000_000_000u128 + 2_000 - 500
        );
        assert_eq!(
            liq_book_is_fraud(&op, 13, &loan0, &pool0, &loan1, &pool1),
            Some(false)
        );
        // Cash inflated by one.
        let bad = format!("pool:0:506:{}:1:1000000:{m}", 1_000_000_000u128 + 1_500);
        assert_eq!(
            liq_book_is_fraud(&op, 13, &loan0, &pool0, &loan1, &bad),
            Some(true)
        );
        // Repaid more than max.
        let more = format!("loan:{t}:0:{}:12", owed - 501);
        let p501 = format!("pool:0:506:{}:1:1000000:{m}", 1_000_000_000u128 + 1_499);
        assert_eq!(
            liq_book_is_fraud(&op, 13, &loan0, &pool0, &more, &p501),
            Some(true)
        );
        // No loan at all.
        assert_eq!(
            liq_book_is_fraud(&op, 13, "", &pool0, &loan1, &pool1),
            Some(true)
        );
    }

    fn all_ok(op: &str, w: &LiqRows) -> bool {
        ["liqx", "liqp", "liqs"]
            .iter()
            .all(|p| liq_bal_is_fraud(p, op, w) != Some(true))
    }

    #[test]
    fn netting_and_purchase_balances() {
        let (c, t, m) = (a('1'), a('2'), a('9'));
        let rows = |r: u128| LiqRows {
            pool0: format!("pool:0:5:100000:1:1000000:{m}"),
            pool1: format!("pool:0:{}:100000:1:1000000:{m}", 5 + r),
            loan1: format!("loan:{t}:0:1:12"),
            ..Default::default()
        };
        // Netting r = 500 = max: reward 5 from the target (have 1000).
        let op = format!("L:{c}:{t}:0:0:500");
        let mut w = rows(500);
        w.td0 = format!("bal:{t}:0:1000:0");
        w.td1 = format!("bal:{t}:0:495:0");
        w.cd0 = format!("bal:{c}:0:7:3");
        w.cd1 = format!("bal:{c}:0:12:3");
        assert!(all_ok(&op, &w));
        let mut x = w.clone();
        x.cd1 = format!("bal:{c}:0:13:3");
        assert_eq!(liq_pay_is_fraud(&op, &x), Some(true), "extra reward");
        let mut x = w.clone();
        x.cd1 = format!("bal:{c}:0:12:4");
        assert_eq!(liq_pay_is_fraud(&op, &x), Some(true), "W changed");
        // r below max with the loan still open and the cap not binding.
        let op9 = format!("L:{c}:{t}:0:0:900");
        assert_eq!(liq_net_is_fraud(&op9, &w), Some(true), "short repayment");
        // Cap binding: have 101 → cap 100, reward 1.
        let mut w = rows(100);
        w.td0 = format!("bal:{t}:0:101:0");
        w.td1 = String::new();
        let opb = format!("L:{c}:{t}:0:0:900");
        w.cd1 = format!("bal:{c}:0:1:0");
        assert!(all_ok(&opb, &w));
        // Purchase: caller pays 500 of asset 0, takes 20 of asset 2.
        let op = format!("L:{c}:{t}:0:2:500");
        let mut w = rows(500);
        w.td0 = format!("bal:{t}:0:3:0");
        w.td1 = format!("bal:{t}:0:3:0");
        w.cd0 = format!("bal:{c}:0:600:0");
        w.cd1 = format!("bal:{c}:0:100:0");
        w.ts0 = format!("bal:{t}:2:50:0");
        w.ts1 = format!("bal:{t}:2:30:0");
        w.cs0 = String::new();
        w.cs1 = format!("bal:{c}:2:20:0");
        assert!(all_ok(&op, &w));
        let mut x = w.clone();
        x.cs1 = format!("bal:{c}:2:21:0");
        assert_eq!(liq_seize_is_fraud(&op, &x), Some(true), "seized created");
        let mut x = w.clone();
        x.cd1 = format!("bal:{c}:0:101:0");
        assert_eq!(liq_pay_is_fraud(&op, &x), Some(true), "caller underpaid");
    }
}
