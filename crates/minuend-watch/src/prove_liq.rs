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
//!   shrank to the collateral). How MANY units s the oracle prices give
//!   is `liqv` (H20, below); whether the target was liquidatable is the
//!   health walk (H18).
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
    /// H20 (`liqv`): the pre `px:` and `ast:` rows of D and S.
    pub pxd: String,
    pub pxs: String,
    pub astd: String,
    pub asts: String,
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

/// The hints step 2 of a `liqv` claim (minuend_dispute_liqm.aa) carries,
/// each checked there by one multiplication with its remainder:
/// v × 10^(ds+2) = f × ps + m1 (m1 < ps), and, when F > have,
/// want × have = q2 × F + m2 (m2 < F; "0" otherwise).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiqHints {
    pub f: String,
    pub m1: String,
    pub q2: String,
    pub m2: String,
}

/// H20 purchase value (`liqv`): the seized units and the repayment must
/// be the exact oracle-price amounts of `minuend_state::wide`:
/// want = min(max, d1 + r) (d1 = the post loan, r = the pool cash
/// gained, both pinned by `liq`); s = target S before − after. Fraud when
/// a price row is missing or not positive, a decimals value is above 18
/// (the engine refuses those purchases), or (s, r) ≠ the computed
/// (seized, repaid). `None` (bounce) when an input is out of range.
/// Returns the verdict and the hints the AA needs.
pub fn liq_value(op: &str, w: &LiqRows) -> Option<(bool, Option<LiqHints>)> {
    let (_, t, d, s, max, r) = liq_r(op, w)?;
    if d == s {
        return None;
    }
    let lk = format!("loan:{t}:{d}:");
    let d1 = if w.loan1.is_empty() {
        0
    } else {
        let rest = w.loan1.strip_prefix(&lk)?;
        aa_num(rest.split(':').next()?)?
    };
    let sum = d1 + r;
    let want: u128 = if lt(max, &sum.to_string()) {
        max.parse().ok()?
    } else {
        sum
    };
    if want.to_string().len() > 26 {
        return None;
    }
    let sk = format!("bal:{t}:{s}:");
    let first = |l: &str, k: &str, empty: &'static str| -> Option<String> {
        if l.is_empty() {
            return Some(empty.to_string());
        }
        Some(l.strip_prefix(k)?.split(':').next()?.to_string())
    };
    let ts = aa_num(&first(&w.ts0, &sk, "0")?)?;
    let ts1 = aa_num(&first(&w.ts1, &sk, "0")?)?;
    if ts1 >= ts {
        return None;
    }
    let pd = first(&w.pxd, &format!("px:{d}:"), "")?;
    let ps = first(&w.pxs, &format!("px:{s}:"), "")?;
    let dd = first(&w.astd, &format!("ast:{d}:"), "0")?;
    let ds = first(&w.asts, &format!("ast:{s}:"), "0")?;
    if !dig(&dd) || !dig(&ds) || pd.len() > 19 || ps.len() > 19 {
        return None;
    }
    let bad_px = |p: &str| !dig(p) || p == "0";
    let bad_dec = |x: &str| x.len() > 2 || x.parse::<u32>().unwrap_or(99) > 18;
    if bad_px(&pd) || bad_px(&ps) || bad_dec(&dd) || bad_dec(&ds) {
        return Some((true, None));
    }
    let hints = purchase_hints(want, &pd, &dd, &ps, &ds, ts);
    // None: the engine refuses a purchase that repays or seizes nothing.
    let fraud = minuend_state::wide::purchase_amounts_wide(
        want,
        pd.parse().ok()?,
        dd.parse().ok()?,
        ps.parse().ok()?,
        ds.parse().ok()?,
        ts,
    )
    .is_none_or(|p| ts - ts1 != p.seized || r != p.repaid);
    Some((fraud, hints))
}

/// The AA's hints: F with v × 10^(ds+2) mod ps, and (when F > have) the
/// shrunk repayment floor(want × have / F) with its remainder.
fn purchase_hints(
    want: u128,
    pd: &str,
    dd: &str,
    ps: &str,
    ds: &str,
    have: u128,
) -> Option<LiqHints> {
    use minuend_state::wide::U256;
    let u = U256::from_u128;
    let v0 = u(want)
        .checked_mul(u(pd.parse().ok()?))?
        .checked_div(U256::pow10(dd.parse::<u32>().ok()? + 2)?)?;
    let v = v0.checked_mul(u(21))?.checked_div(u(20))?;
    let (f, m1) = v
        .checked_mul(U256::pow10(ds.parse::<u32>().ok()? + 2)?)?
        .checked_div_rem(u(ps.parse().ok()?))?;
    let (q2, m2) = if f > u(have) {
        u(want).checked_mul(u(have))?.checked_div_rem(f)?
    } else {
        (U256::ZERO, U256::ZERO)
    };
    Some(LiqHints {
        f: f.to_string(),
        m1: m1.to_string(),
        q2: q2.to_string(),
        m2: m2.to_string(),
    })
}

/// `liqv` as a fraud verdict.
pub fn liq_value_is_fraud(op: &str, w: &LiqRows) -> Option<bool> {
    liq_value(op, w).map(|(f, _)| f)
}

/// The balance rule a `liqx` / `liqp` / `liqs` claim applies.
pub fn liq_bal_is_fraud(pred: &str, op: &str, w: &LiqRows) -> Option<bool> {
    match pred {
        "liqx" => liq_net_is_fraud(op, w),
        "liqp" => liq_pay_is_fraud(op, w),
        "liqs" => liq_seize_is_fraud(op, w),
        "liqv" => liq_value_is_fraud(op, w),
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
        "liqv" => vec![
            ("loan1", false, lk),
            ("ts0", true, b(t, s)),
            ("ts1", false, b(t, s)),
            ("pxd", true, format!("px:{d}:")),
            ("pxs", true, format!("px:{s}:")),
            ("astd", true, format!("ast:{d}:")),
            ("asts", true, format!("ast:{s}:")),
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
    if pred == "liqv" {
        // Step 2 hints, 'q'-prefixed so trigger.data keeps them strings.
        // A claim the AA would bounce still gets placeholders.
        let w = liq_rows(op, pre, post)?;
        let hs = liq_value(op, &w).and_then(|(_, h)| h).unwrap_or(LiqHints {
            f: "0".into(),
            m1: "0".into(),
            q2: "0".into(),
            m2: "0".into(),
        });
        for (k, v) in [("fq", hs.f), ("m1", hs.m1), ("q2", hs.q2), ("m2", hs.m2)] {
            data.insert(k.into(), Value::String(format!("q{v}")));
        }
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
        pxd: g(pre, format!("px:{d}:"))?,
        pxs: g(pre, format!("px:{s}:"))?,
        astd: g(pre, format!("ast:{d}:"))?,
        asts: g(pre, format!("ast:{s}:"))?,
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
    ["liqx", "liqp", "liqs", "liqv"]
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

    #[test]
    fn purchase_value_follows_the_oracle_prices() {
        let (c, t, m) = (a('1'), a('2'), a('9'));
        // D = 0 (6 decimals, $1), S = 2 (8 decimals, $80): 350 of debt
        // buys 367.5 USD = 4.59375 BTC.
        let rows = |r: u128, d1: u128, have: u128, left: u128| LiqRows {
            pool0: format!("pool:0:5:100000:1:1000000:{m}"),
            pool1: format!("pool:0:{}:100000:1:1000000:{m}", 5 + r),
            loan1: format!("loan:{t}:0:{d1}:12"),
            ts0: format!("bal:{t}:2:{have}:0"),
            ts1: format!("bal:{t}:2:{left}:0"),
            pxd: "px:0:100000000".into(),
            pxs: "px:2:8000000000".into(),
            astd: "ast:0:6:10000".into(),
            asts: "ast:2:8:8000".into(),
            ..Default::default()
        };
        let op = format!("L:{c}:{t}:0:2:350000000");
        let w = rows(350_000_000, 350_000_000, 1_000_000_000, 540_625_000);
        let (f, h) = liq_value(&op, &w).unwrap();
        assert!(!f);
        let h = h.unwrap();
        // v = 367500000; v × 10^10 / 8e9 = 459375000 exactly.
        assert_eq!((h.f.as_str(), h.m1.as_str()), ("459375000", "0"));
        assert_eq!((h.q2.as_str(), h.m2.as_str()), ("0", "0"));
        // One more unit seized, or one less repaid: fraud.
        assert_eq!(
            liq_value_is_fraud(
                &op,
                &rows(350_000_000, 350_000_000, 1_000_000_000, 540_624_999)
            ),
            Some(true)
        );
        assert_eq!(
            liq_value_is_fraud(
                &op,
                &rows(349_999_999, 350_000_001, 1_000_000_000, 540_625_000)
            ),
            Some(true)
        );
        // Shrink: 1 BTC left covers floor(350e6 × 1e8 / 459375000) of debt.
        let r = 350_000_000u128 * 100_000_000 / 459_375_000;
        let w = rows(r, 700_000_000 - r, 100_000_000, 0);
        let opm = format!("L:{c}:{t}:0:2:{}", u128::MAX);
        let (f, h) = liq_value(&opm, &w).unwrap();
        assert!(!f, "max above owed: want = d1 + r = 700e6");
        assert_eq!(h.unwrap().f, "918750000");
        let w = rows(r, 350_000_000 - r, 100_000_000, 0);
        let (f, h) = liq_value(&op, &w).unwrap();
        assert!(!f);
        let h = h.unwrap();
        assert_eq!(h.q2, r.to_string());
        assert_eq!(
            h.m2,
            (350_000_000u128 * 100_000_000 % 459_375_000).to_string()
        );
        assert_eq!(
            liq_value_is_fraud(&op, &rows(r + 1, 350_000_000 - r - 1, 100_000_000, 0)),
            Some(true)
        );
        // No price, a zero price, 19 decimals: the engine refuses.
        let mut x = rows(350_000_000, 350_000_000, 1_000_000_000, 540_625_000);
        x.pxs = String::new();
        assert_eq!(liq_value_is_fraud(&op, &x), Some(true));
        x.pxs = "px:2:0".into();
        assert_eq!(liq_value_is_fraud(&op, &x), Some(true));
        x.pxs = "px:2:8000000000".into();
        x.astd = "ast:0:19:10000".into();
        assert_eq!(liq_value_is_fraud(&op, &x), Some(true));
        // Out of range: bounce.
        x.astd = "ast:0:6:10000".into();
        x.pxs = format!("px:2:{}", "9".repeat(20));
        assert_eq!(liq_value_is_fraud(&op, &x), None);
    }
}
