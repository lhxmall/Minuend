//! End-of-height values (H11): the amounts in the rows the frame rules
//! (H7, [`crate::frame`]) let the end-of-height hooks change.
//!
//! The frame rules only say WHICH rows the hooks may touch. These rules
//! check what they wrote, one row (or one account/asset pair) per claim,
//! judged by `minuend_dispute_eval.aa`; `pre` is the last unit's post
//! tree, `post` the committed `wit_root_h` tree, `h` the height (the
//! hooks run with `state.height = h`, so interest settles at `h`).
//!
//! * **pair** `bal:{a}:{x}:` (repay triggers, netting, bond releases):
//!   with `bond` the released executor bond (x = 0, `vex:{a}:` unbonding
//!   with unlock ≤ h) or oracle bond (x = 1, `ob:{a}:`), else 0:
//!   - W never changes;
//!   - no loan before: balance = before + bond, and still no loan;
//!   - loan row unchanged: balance = before + bond;
//!   - loan row changed: owed = debt + floor(debt × rate × (h − since) /
//!     1e12) (rate from the pre `pool:{x}:` row); the post loan is gone or
//!     `{debt'}:{h}` with 0 < debt' < owed; and balance before + bond =
//!     balance after + (owed − debt'): every unit off the loan came out of
//!     the account's own balance of that asset.
//! * **pool** `pool:{x}:`: no pool is created or removed; shares, rate
//!   and manager stay; cash never shrinks (repayments only add cash).
//!   The cash and lent totals (a sum over every borrower of the asset)
//!   have no one-shot predicate.
//! * **intent** `int:{a}:{id}:` created by a reduce trigger
//!   (`id = 2^63 + h·256 + t`): trigger `tg:{a}:{t}:` existed with kind 1
//!   (`{below}:1:{venue}:{market}:{qty}`) and is gone; the intent is
//!   `{exec}:{venue}:{market}:{buy}:{q}:{limit}:0` with exec from the pre
//!   `ven:{a}:{venue}:` row, pos from the pre `vpos:{a}:{venue}:{market}:`
//!   row, buy = pos < 0, q = min(qty, |pos|), limit = i64::MAX when
//!   buying, else 1.
//!
//! Post values must be canonical decimals (≤ 26 digits): anything else
//! the operator wrote is fraud. Pre values come from a tree every earlier
//! predicate already guards; out-of-range ones make the AA bounce.

use crate::frame::{changed_rows, reduce_intent_base, row_of};

/// Largest decimal the AAs' string math takes.
const MAX_DIGITS: usize = 26;

fn dig(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
}

/// A canonical decimal the AA may add (≤ 26 digits).
fn num(s: &str) -> Option<u128> {
    (dig(s) && s.len() <= MAX_DIGITS)
        .then(|| s.parse().ok())
        .flatten()
}

/// Fields of a leaf after its key (`""` leaf → none).
fn rest<'a>(leaf: &'a str, key: &str) -> Vec<&'a str> {
    if leaf.is_empty() {
        return Vec::new();
    }
    leaf.get(key.len()..).unwrap_or("").split(':').collect()
}

/// `floor(debt × rate × dh / 1e12)`, exact (the AA uses 7-digit chunks).
pub fn interest(debt: u128, rate: u128, dh: u128) -> u128 {
    const S: u128 = 1_000_000_000_000;
    let q = debt * rate;
    (q / S) * dh + (q % S) * dh / S
}

/// Bond released to `bal:{a}:{x}:` at height `h` (from the pre `vex:` /
/// `ob:` row; `None` when its bond field is out of range).
fn released(x: &str, a: &str, pre: &[String], h: u64) -> Option<u128> {
    let fam = match x {
        "0" => "vex",
        "1" => "ob",
        _ => return Some(0),
    };
    let key = format!("{fam}:{a}:");
    let f = rest(row_of(pre, &key), &key);
    if f.len() < 2 {
        return Some(0);
    }
    let unlock: u64 = f[1].parse().unwrap_or(0);
    if f[1] == "0" || unlock > h {
        return Some(0);
    }
    num(f[0])
}

/// The pair rule for `bal:{a}:{x}:` (`Some(true)` fraud, `None` the AA
/// bounces: pre values out of range).
pub fn pair_is_fraud(a: &str, x: &str, pre: &[String], post: &[String], h: u64) -> Option<bool> {
    let bk = format!("bal:{a}:{x}:");
    let lk = format!("loan:{a}:{x}:");
    let (b0, b1) = (row_of(pre, &bk), row_of(post, &bk));
    let (l0, l1) = (row_of(pre, &lk), row_of(post, &lk));
    if b0 == b1 && l0 == l1 {
        return Some(false);
    }
    let (f0, f1) = (rest(b0, &bk), rest(b1, &bk));
    let (bal0, w0) = if b0.is_empty() {
        (0, "0")
    } else {
        (num(f0.first()?)?, *f0.get(1)?)
    };
    let (bal1, w1) = if b1.is_empty() {
        (0, "0")
    } else if f1.len() != 2 {
        return Some(true);
    } else {
        match num(f1[0]) {
            Some(v) => (v, f1[1]),
            None => return Some(true),
        }
    };
    if w0 != w1 {
        return Some(true);
    }
    let have = bal0 + released(x, a, pre, h)?;
    if l0.is_empty() {
        return Some(!l1.is_empty() || bal1 != have);
    }
    if l0 == l1 {
        return Some(bal1 != have);
    }
    let fl = rest(l0, &lk);
    let debt = num(fl.first()?)?;
    let since: u64 = fl.get(1)?.parse().ok()?;
    let pk = format!("pool:{x}:");
    let pool = rest(row_of(pre, &pk), &pk);
    let rate = pool.get(3)?;
    if rate.len() > 7 || since > h || h - since > 9_999_999 {
        return None;
    }
    let owed = debt + interest(debt, rate.parse().ok()?, u128::from(h - since));
    let left = if l1.is_empty() {
        0
    } else {
        let g = rest(l1, &lk);
        match (g.len(), g.first().and_then(|d| num(d))) {
            (2, Some(d)) if d > 0 && g[1] == h.to_string() => d,
            _ => return Some(true),
        }
    };
    if left >= owed {
        return Some(true);
    }
    Some(have != bal1 + (owed - left))
}

/// The pool rule for `pool:{x}:`.
pub fn pool_is_fraud(x: &str, pre: &[String], post: &[String]) -> Option<bool> {
    let pk = format!("pool:{x}:");
    let (p0, p1) = (row_of(pre, &pk), row_of(post, &pk));
    if p0 == p1 {
        return Some(false);
    }
    if p0.is_empty() || p1.is_empty() {
        return Some(true);
    }
    let (f0, f1) = (rest(p0, &pk), rest(p1, &pk));
    let cash0 = num(f0.first()?)?;
    if f1.len() != 5 || f0.len() != 5 {
        return Some(true);
    }
    let (Some(cash1), Some(_)) = (num(f1[0]), num(f1[1])) else {
        return Some(true);
    };
    Some(cash1 < cash0 || f1[2..] != f0[2..])
}

/// The intent a reduce trigger creates (the leaf), from the pre rows;
/// `None` when the trigger, venue account or position is missing (then
/// the hook could not have created it).
pub fn reduce_intent_leaf(a: &str, id: &str, pre: &[String], h: u64) -> Option<String> {
    let v: u128 = id.parse().ok()?;
    let base = reduce_intent_base(h);
    if v < base || v >= base + 256 {
        return None;
    }
    let t = v - base;
    let tk = format!("tg:{a}:{t}:");
    let g = rest(row_of(pre, &tk), &tk);
    // {below}:{kind}:{venue}:{market}:{qty}
    if g.len() != 5 || g[1] != "1" {
        return None;
    }
    let (venue, market, qty) = (g[2], g[3], g[4]);
    let vk = format!("ven:{a}:{venue}:");
    let exec = *rest(row_of(pre, &vk), &vk).first()?;
    let pk = format!("vpos:{a}:{venue}:{market}:");
    let pos = *rest(row_of(pre, &pk), &pk).first()?;
    let buy = pos.starts_with('-');
    let abs = pos.trim_start_matches('-');
    let lt = |p: &str, q: &str| p.len() < q.len() || (p.len() == q.len() && p < q);
    let q = if lt(qty, abs) { qty } else { abs };
    let limit = if buy {
        i64::MAX.to_string()
    } else {
        "1".into()
    };
    Some(format!(
        "int:{a}:{id}:{exec}:{venue}:{market}:{}:{q}:{limit}:0",
        u8::from(buy)
    ))
}

/// The intent rule for a created `int:{a}:{id}:` row.
pub fn intent_is_fraud(a: &str, id: &str, pre: &[String], post: &[String], h: u64) -> Option<bool> {
    let key = format!("int:{a}:{id}:");
    let (i0, i1) = (row_of(pre, &key), row_of(post, &key));
    if !i0.is_empty() || i1.is_empty() {
        // Not a creation: the frame rule judges removals and edits.
        return Some(false);
    }
    let tk = reduce_intent_base(h);
    let t = id.parse::<u128>().ok().and_then(|v| v.checked_sub(tk));
    let gone = t.is_some_and(|t| row_of(post, &format!("tg:{a}:{t}:")).is_empty());
    Some(!gone || reduce_intent_leaf(a, id, pre, h).as_deref() != Some(i1))
}

/// What the eval AA does with a claim on `key` (rows of both trees as
/// sorted leaf lists; only the rows the claim proves need be present).
pub fn eval_is_fraud(key: &str, pre: &[String], post: &[String], h: u64) -> Option<bool> {
    let p: Vec<&str> = key.split(':').collect();
    match (p.first().copied()?, p.len()) {
        ("bal", 4) if p[1].len() == 64 && !p[2].is_empty() => {
            pair_is_fraud(p[1], p[2], pre, post, h)
        }
        ("pool", 3) if !p[1].is_empty() => pool_is_fraud(p[1], pre, post),
        ("int", 4) if p[1].len() == 64 && !p[2].is_empty() => {
            intent_is_fraud(p[1], p[2], pre, post, h)
        }
        _ => None,
    }
}

/// First end-of-height row whose value breaks these rules, as the key to
/// claim (a changed `loan:{a}:{x}:` is claimed through `bal:{a}:{x}:`).
pub fn end_value_violation(pre: &[String], post: &[String], h: u64) -> Option<String> {
    changed_rows(pre, post).into_iter().find_map(|(k, _, _)| {
        let key = match k.strip_prefix("loan:") {
            Some(t) => format!("bal:{t}"),
            None => k,
        };
        (eval_is_fraud(&key, pre, post, h) == Some(true)).then_some(key)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(n: char) -> String {
        n.to_string().repeat(64)
    }

    fn sorted(mut v: Vec<String>) -> Vec<String> {
        v.sort();
        v
    }

    #[test]
    fn interest_is_exact_past_u128_products() {
        let d = 10u128.pow(26) - 1;
        // 1e26 × 1e6 × 1e7 overflows u128 as one product.
        let want = (d * 1_000_000 / 1_000_000_000_000) * 9_999_999
            + (d * 1_000_000 % 1_000_000_000_000) * 9_999_999 / 1_000_000_000_000;
        assert_eq!(interest(d, 1_000_000, 9_999_999), want);
        assert_eq!(interest(1_000, 1_000_000, 3), 0);
        assert_eq!(interest(10u128.pow(9), 1_000_000, 3), 3_000);
    }

    #[test]
    fn netting_must_come_out_of_the_own_balance() {
        let x = a('1');
        let pre = sorted(vec![
            format!("bal:{x}:0:1000:0"),
            format!("loan:{x}:0:1000000000:10"),
            format!("pool:0:5:1000000000:1:1000000:{}", a('9')),
        ]);
        // Owed at 12: 1e9 + 1e9 × 1e6 × 2 / 1e12 = 1e9 + 2000; pays 1000.
        let owed = 1_000_000_000u128 + 2_000;
        let honest = sorted(vec![
            format!("bal:{x}:0:0:0"),
            format!("loan:{x}:0:{}:12", owed - 1_000),
        ]);
        assert_eq!(pair_is_fraud(&x, "0", &pre, &honest, 12), Some(false));
        // One unit more taken from the balance than off the loan.
        let liar = sorted(vec![
            format!("bal:{x}:0:0:0"),
            format!("loan:{x}:0:{}:12", owed - 999),
        ]);
        assert_eq!(pair_is_fraud(&x, "0", &pre, &liar, 12), Some(true));
        // Interest not settled to h (since stays 10).
        let stale = sorted(vec![
            format!("bal:{x}:0:0:0"),
            format!("loan:{x}:0:{}:10", owed - 1_000),
        ]);
        assert_eq!(pair_is_fraud(&x, "0", &pre, &stale, 12), Some(true));
        // W rewritten.
        let w = sorted(vec![
            format!("bal:{x}:0:0:7"),
            format!("loan:{x}:0:{}:12", owed - 1_000),
        ]);
        assert_eq!(pair_is_fraud(&x, "0", &pre, &w, 12), Some(true));
        // A non-canonical balance is fraud, not a bounce.
        let junk = sorted(vec![
            format!("bal:{x}:0:-5:0"),
            format!("loan:{x}:0:{}:12", owed - 1_000),
        ]);
        assert_eq!(pair_is_fraud(&x, "0", &pre, &junk, 12), Some(true));
        // Loan untouched but the balance moved.
        let moved = sorted(vec![
            format!("bal:{x}:0:999:0"),
            format!("loan:{x}:0:1000000000:10"),
        ]);
        assert_eq!(pair_is_fraud(&x, "0", &pre, &moved, 12), Some(true));
    }

    #[test]
    fn bond_release_adds_exactly_the_bond() {
        let x = a('2');
        let pre = sorted(vec![format!("bal:{x}:0:5:0"), format!("vex:{x}:100:12")]);
        let ok = vec![format!("bal:{x}:0:105:0")];
        assert_eq!(pair_is_fraud(&x, "0", &pre, &ok, 12), Some(false));
        let more = vec![format!("bal:{x}:0:106:0")];
        assert_eq!(pair_is_fraud(&x, "0", &pre, &more, 12), Some(true));
        // Not due yet: nothing may arrive.
        assert_eq!(pair_is_fraud(&x, "0", &pre, &ok, 11), Some(true));
        // Oracle bond into asset 1, row created.
        let pre = vec![format!("ob:{x}:50000:12")];
        let ok = vec![format!("bal:{x}:1:50000:0")];
        assert_eq!(pair_is_fraud(&x, "1", &pre, &ok, 12), Some(false));
        assert_eq!(pair_is_fraud(&x, "0", &pre, &ok, 12), Some(false));
        let wrong = vec![format!("bal:{x}:0:50000:0")];
        assert_eq!(pair_is_fraud(&x, "0", &pre, &wrong, 12), Some(true));
    }

    #[test]
    fn pools_keep_their_terms_and_cash_only_grows() {
        let m = a('9');
        let pre = vec![format!("pool:0:5:100:7:10:{m}")];
        let ok = vec![format!("pool:0:9:96:7:10:{m}")];
        assert_eq!(pool_is_fraud("0", &pre, &ok), Some(false));
        for bad in [
            format!("pool:0:4:101:7:10:{m}"),
            format!("pool:0:9:96:8:10:{m}"),
            format!("pool:0:9:96:7:11:{m}"),
            format!("pool:0:9:96:7:10:{}", a('8')),
            format!("pool:0:9:x:7:10:{m}"),
        ] {
            assert_eq!(
                pool_is_fraud("0", &pre, std::slice::from_ref(&bad)),
                Some(true),
                "{bad}"
            );
        }
        assert_eq!(pool_is_fraud("0", &pre, &[]), Some(true));
        assert_eq!(pool_is_fraud("0", &[], &ok), Some(true));
    }

    #[test]
    fn reduce_intents_follow_their_trigger() {
        let (x, e) = (a('3'), a('4'));
        let h = 12;
        let id = (reduce_intent_base(h) + 2).to_string();
        let pre = sorted(vec![
            format!("tg:{x}:2:50000:1:1:5:10"),
            format!("ven:{x}:1:{e}:0:0:1"),
            format!("vpos:{x}:1:5:8"),
        ]);
        let want = format!("int:{x}:{id}:{e}:1:5:0:8:1:0");
        assert_eq!(reduce_intent_leaf(&x, &id, &pre, h).unwrap(), want);
        let post = vec![want.clone()];
        assert_eq!(intent_is_fraud(&x, &id, &pre, &post, h), Some(false));
        // Bigger than the position, the trigger still there, a short
        // position bought at a limit, another executor.
        let more = vec![format!("int:{x}:{id}:{e}:1:5:0:9:1:0")];
        assert_eq!(intent_is_fraud(&x, &id, &pre, &more, h), Some(true));
        let kept = sorted(vec![want.clone(), format!("tg:{x}:2:50000:1:1:5:10")]);
        assert_eq!(intent_is_fraud(&x, &id, &pre, &kept, h), Some(true));
        let other = vec![format!("int:{x}:{id}:{}:1:5:0:8:1:0", a('5'))];
        assert_eq!(intent_is_fraud(&x, &id, &pre, &other, h), Some(true));
        let short = sorted(vec![
            format!("tg:{x}:2:50000:1:1:5:10"),
            format!("ven:{x}:1:{e}:0:0:1"),
            format!("vpos:{x}:1:5:-30"),
        ]);
        assert_eq!(
            reduce_intent_leaf(&x, &id, &short, h).unwrap(),
            format!("int:{x}:{id}:{e}:1:5:1:10:{}:0", i64::MAX)
        );
        // No trigger behind it.
        let none = vec![format!("ven:{x}:1:{e}:0:0:1"), format!("vpos:{x}:1:5:8")];
        assert_eq!(intent_is_fraud(&x, &id, &none, &post, h), Some(true));
        // Repay trigger (kind 0) never creates an intent.
        let repay = sorted(vec![
            format!("tg:{x}:2:50000:0:0:0:10"),
            format!("ven:{x}:1:{e}:0:0:1"),
            format!("vpos:{x}:1:5:8"),
        ]);
        assert_eq!(intent_is_fraud(&x, &id, &repay, &post, h), Some(true));
    }
}
