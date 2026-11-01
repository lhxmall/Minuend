//! Pool books at the end of a height (H15): the cash and lent TOTALS.
//!
//! The end-of-height hooks (repay triggers, netting) can repay many loans
//! of one asset in one step, so a pool's change is a sum over every
//! borrower: no single row shows whether `pool:{x}:` grew by exactly what
//! the loans paid. The engine therefore commits one witness row per loan
//! the step changed (`ChainState::pool_flow_leaves`):
//!
//! `pf:{x}:{a}:{d0}:{d1}:{paid}:{S0}:{S1}:{SP}`
//!
//! with the running sums S0/S1/SP of d0/d1/paid over the rows of asset x
//! in leaf (account) order. Rows of one asset are adjacent leaves, so the
//! whole sum is a chain of one-shot checks, each judged on `pre` = the
//! last unit's post tree and `post` = the committed `wit_root_h` tree:
//!
//! * **row** (`minuend_dispute_pflow.aa`, one pf leaf): the six fields
//!   are canonical decimals (≤ 26 digits); the pre `loan:{a}:{x}:` row
//!   exists and d0 is its debt; d1 is the post debt (0 when the row is
//!   gone, else the row is `{d1}:{h}`); paid = owed − d1 with owed = d0 +
//!   floor(d0 × rate × (h − since) / 1e12) (rate: pre `pool:{x}:`).
//! * **chain** (`minuend_dispute_pfchain.aa`, one pf leaf and the leaf
//!   just before it): when the previous leaf is a pf row of x, its
//!   account sorts strictly before a and S = S(prev) + (d0, d1, paid),
//!   otherwise S = (d0, d1, paid).
//! * **last** (`minuend_dispute_pfsum.aa`, the last pf row of x: the next
//!   leaf is not one): post cash = pre cash + SP and post lent + S0 = pre
//!   lent + S1.
//! * **none** (pfsum): no pf row of x in `post` (adjacent pair around the
//!   prefix), yet `pool:{x}:` changed.
//! * **miss** (pfsum): `loan:{a}:{x}:` changed and `post` has no
//!   `pf:{x}:{a}:` row.
//!
//! Together: every changed loan has exactly one row (strict order, miss),
//! every row is that loan's real change (row), the sums add up (chain), and the pool moved by
//! exactly their sum (last / none) — the pool cannot be inflated at the
//! end of a height. Op steps (and the `pf:` rows they carry over) are
//! judged by F3 and the frame rule; `pf` is not a frame family, so its
//! rows are only read here, on `wit_root_h`.

use crate::endval::interest;
use crate::frame::row_of;

const MAX_DIGITS: usize = 26;

fn num(s: &str) -> Option<u128> {
    let ok = !s.is_empty()
        && s.len() <= MAX_DIGITS
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'));
    ok.then(|| s.parse().ok()).flatten()
}

/// Fields after `key` of a leaf (`""` → none).
fn rest<'a>(leaf: &'a str, key: &str) -> Vec<&'a str> {
    if leaf.is_empty() {
        return Vec::new();
    }
    leaf.get(key.len()..).unwrap_or("").split(':').collect()
}

/// The six numbers of a pf row after its key (`None`: not six canonical
/// decimals, which is fraud wherever the operator wrote it).
pub fn pf_fields(leaf: &str, key: &str) -> Option<[u128; 6]> {
    let f = rest(leaf, key);
    if f.len() != 6 {
        return None;
    }
    let mut out = [0u128; 6];
    for (o, s) in out.iter_mut().zip(&f) {
        *o = num(s)?;
    }
    Some(out)
}

/// `pf:{x}:{a}:` of a pf leaf (`None` for any other leaf).
pub fn pf_key(leaf: &str) -> Option<(String, String)> {
    let t = leaf.strip_prefix("pf:")?;
    let i = t.find(':')?;
    let (x, r) = (&t[..i], &t[i + 1..]);
    let a = r.get(..64)?;
    (!x.is_empty() && r.as_bytes().get(64) == Some(&b':')).then(|| (x.to_string(), a.to_string()))
}

/// Row rule for the pf leaf `row` (key `pf:{x}:{a}:`): its numbers are
/// the real change of its loan (the post loan row: [`post_loan_matches`]).
/// `Some(true)` fraud, `None` the AA bounces (pre values out of range).
pub fn row_is_fraud(row: &str, pre: &[String], h: u64) -> Option<bool> {
    let (x, a) = pf_key(row)?;
    let key = format!("pf:{x}:{a}:");
    let Some(f) = pf_fields(row, &key) else {
        return Some(true);
    };
    let lk = format!("loan:{a}:{x}:");
    let l0 = row_of(pre, &lk);
    if l0.is_empty() {
        return Some(true);
    }
    let g = rest(l0, &lk);
    let debt = num(g.first()?)?;
    let since: u64 = g.get(1)?.parse().ok()?;
    let pk = format!("pool:{x}:");
    let pool = rest(row_of(pre, &pk), &pk);
    let rate = *pool.get(3)?;
    if rate.len() > 7 || since > h || h - since > 9_999_999 {
        return None;
    }
    let owed = debt + interest(debt, rate.parse().ok()?, u128::from(h - since));
    let [d0, d1, paid, ..] = f;
    Some(d0 != debt || d1 > owed || paid != owed - d1)
}

/// Chain rule for the pf leaf `row`, `prev` = the leaf just before it in
/// `post` (`""` at index 0): when `prev` is a pf row of the same asset
/// its account sorts strictly before and S = S(prev) + (d0, d1, paid),
/// else S = (d0, d1, paid).
pub fn chain_is_fraud(row: &str, prev: &str) -> Option<bool> {
    let (x, a) = pf_key(row)?;
    let Some([d0, d1, paid, s0, s1, sp]) = pf_fields(row, &format!("pf:{x}:{a}:")) else {
        return Some(true);
    };
    let want = match pf_key(prev) {
        Some((px, pa)) if px == x => {
            if pa >= a {
                return Some(true);
            }
            // The AA reads only the previous row's sums.
            let f = rest(prev, &format!("pf:{x}:{pa}:"));
            let sums = (f.len() == 6)
                .then(|| Some([num(f[3])?, num(f[4])?, num(f[5])?]))
                .flatten();
            let Some(p) = sums else {
                return Some(true);
            };
            [p[0] + d0, p[1] + d1, p[2] + paid]
        }
        _ => [d0, d1, paid],
    };
    Some([s0, s1, sp] != want)
}

/// The post loan row a pf row's d1 claims: gone (d1 = 0) or `{d1}:{h}`.
pub fn post_loan_matches(row: &str, post: &[String], h: u64) -> bool {
    let Some((x, a)) = pf_key(row) else {
        return false;
    };
    let Some(f) = pf_fields(row, &format!("pf:{x}:{a}:")) else {
        return false;
    };
    let lk = format!("loan:{a}:{x}:");
    let l1 = row_of(post, &lk);
    if f[1] == 0 {
        l1.is_empty()
    } else {
        l1 == format!("{lk}{}:{h}", f[1])
    }
}

/// Last-row rule: `last` is the last pf row of x in `post` (or `""` when
/// x has none); the pool moved by exactly the sums.
pub fn pool_is_fraud(x: &str, last: &str, pre: &[String], post: &[String]) -> Option<bool> {
    let pk = format!("pool:{x}:");
    let (p0, p1) = (row_of(pre, &pk), row_of(post, &pk));
    if p0.is_empty() || p1.is_empty() {
        // Created / removed pools: the eint rule.
        return None;
    }
    if last.is_empty() {
        return Some(p0 != p1);
    }
    let (_, a) = pf_key(last)?;
    let Some(s) = pf_fields(last, &format!("pf:{x}:{a}:")) else {
        return Some(true);
    };
    let (f0, f1) = (rest(p0, &pk), rest(p1, &pk));
    let (cash0, lent0) = (num(f0.first()?)?, num(f0.get(1)?)?);
    let (Some(cash1), Some(lent1)) = (
        f1.first().and_then(|v| num(v)),
        f1.get(1).and_then(|v| num(v)),
    ) else {
        return Some(true);
    };
    Some(cash1 != cash0 + s[5] || lent1 + s[3] != lent0 + s[4])
}

/// Miss rule: `loan:{a}:{x}:` changed and there is no `pf:{x}:{a}:` row.
pub fn miss_is_fraud(a: &str, x: &str, pre: &[String], post: &[String]) -> bool {
    let lk = format!("loan:{a}:{x}:");
    row_of(pre, &lk) != row_of(post, &lk) && row_of(post, &format!("pf:{x}:{a}:")).is_empty()
}

/// A pool-flow claim the prover can post.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PfClaim {
    /// pflow on the pf leaf at this index of `post` (its loan).
    Row(usize),
    /// pfchain on the pf leaf at this index (its sums).
    Chain(usize),
    /// pfsum 'last' on the pf leaf at this index (last of its asset).
    Last(usize),
    /// pfsum 'none' on asset x.
    None(String),
    /// pfsum 'miss' on (a, x).
    Miss(String, String),
}

/// First pool-flow violation of the end-of-height step (`None`: honest).
pub fn violation(pre: &[String], post: &[String], h: u64) -> Option<PfClaim> {
    for (i, l) in post.iter().enumerate() {
        let Some((x, _)) = pf_key(l) else { continue };
        let prev = if i == 0 { "" } else { post[i - 1].as_str() };
        if row_is_fraud(l, pre, h) == Some(true) || !post_loan_matches(l, post, h) {
            return Some(PfClaim::Row(i));
        }
        if chain_is_fraud(l, prev) == Some(true) {
            return Some(PfClaim::Chain(i));
        }
        let next_same = post
            .get(i + 1)
            .and_then(|n| pf_key(n))
            .is_some_and(|(nx, _)| nx == x);
        if !next_same && pool_is_fraud(&x, l, pre, post) == Some(true) {
            return Some(PfClaim::Last(i));
        }
    }
    for l in pre.iter().chain(post) {
        if let Some(x) = l.strip_prefix("pool:").and_then(|t| t.split(':').next()) {
            if row_of(post, &format!("pf:{x}:")).is_empty()
                && pool_is_fraud(x, "", pre, post) == Some(true)
            {
                return Some(PfClaim::None(x.to_string()));
            }
        }
    }
    for l in pre.iter().chain(post) {
        if let Some(t) = l.strip_prefix("loan:") {
            let f: Vec<&str> = t.split(':').collect();
            if f.len() >= 2 && miss_is_fraud(f[0], f[1], pre, post) {
                return Some(PfClaim::Miss(f[0].to_string(), f[1].to_string()));
            }
        }
    }
    None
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

    /// Two loans of asset 0 netted at h = 12 (rate 1e6: 1e9 owes 2000
    /// interest over 2 heights), pool cash 5, lent 3e9.
    fn books() -> (Vec<String>, Vec<String>) {
        let (x, y, m) = (a('1'), a('2'), a('9'));
        let pre = sorted(vec![
            format!("loan:{x}:0:1000000000:10"),
            format!("loan:{y}:0:2000000000:10"),
            format!("pool:0:5:3000000000:1:1000000:{m}"),
        ]);
        // x pays 1000 (keeps owed - 1000), y repays in full (owed 2e9 + 4000).
        let dx1 = 1_000_000_000u128 + 2_000 - 1_000;
        let py = 2_000_000_000u128 + 4_000;
        let post = sorted(vec![
            format!("loan:{x}:0:{dx1}:12"),
            format!("pf:0:{x}:1000000000:{dx1}:1000:1000000000:{dx1}:1000"),
            format!("pf:0:{y}:2000000000:0:{py}:3000000000:{dx1}:{}", py + 1_000),
            format!(
                "pool:0:{}:{}:1:1000000:{m}",
                5 + py + 1_000,
                3_000_000_000u128 + dx1 - 3_000_000_000
            ),
        ]);
        (pre, post)
    }

    #[test]
    fn honest_books_have_no_violation() {
        let (pre, post) = books();
        assert_eq!(violation(&pre, &post, 12), None);
    }

    fn swap(post: &[String], pfx: &str, new: String) -> Vec<String> {
        let mut v: Vec<String> = post
            .iter()
            .filter(|l| !l.starts_with(pfx))
            .cloned()
            .collect();
        v.push(new);
        sorted(v)
    }

    #[test]
    fn inflated_pool_cash_is_the_last_row_claim() {
        let (pre, post) = books();
        let p = row_of(&post, "pool:0:").to_string();
        let f: Vec<&str> = p["pool:0:".len()..].split(':').collect();
        let cash: u128 = f[0].parse().unwrap();
        let bad = format!("pool:0:{}:{}", cash + 1, f[1..].join(":"));
        let post = swap(&post, "pool:0:", bad);
        let i = post
            .iter()
            .position(|l| l.starts_with(&format!("pf:0:{}", a('2'))))
            .unwrap();
        assert_eq!(violation(&pre, &post, 12), Some(PfClaim::Last(i)));
        // Lent left one unit high.
        let (pre, post) = books();
        let bad = format!(
            "pool:0:{}:{}:{}",
            f[0],
            f[1].parse::<u128>().unwrap() + 1,
            f[2..].join(":")
        );
        let post = swap(&post, "pool:0:", bad);
        assert!(matches!(violation(&pre, &post, 12), Some(PfClaim::Last(_))));
    }

    #[test]
    fn a_row_paying_more_than_its_loan_is_the_row_claim() {
        let (pre, post) = books();
        let x = a('1');
        let dx1 = 1_000_000_000u128 + 1_000;
        // paid +1 with every sum (and the pool) following: only the row
        // rule sees that the loan did not pay it.
        let mut v: Vec<String> = post
            .iter()
            .filter(|l| !l.starts_with("pf:") && !l.starts_with("pool:"))
            .cloned()
            .collect();
        let py = 2_000_000_000u128 + 4_000;
        v.push(format!(
            "pf:0:{x}:1000000000:{dx1}:1001:1000000000:{dx1}:1001"
        ));
        v.push(format!(
            "pf:0:{}:2000000000:0:{py}:3000000000:{dx1}:{}",
            a('2'),
            py + 1_001
        ));
        v.push(format!(
            "pool:0:{}:{}:1:1000000:{}",
            5 + py + 1_001,
            dx1,
            a('9')
        ));
        let post = sorted(v);
        let i = post
            .iter()
            .position(|l| l.starts_with(&format!("pf:0:{x}")))
            .unwrap();
        assert_eq!(violation(&pre, &post, 12), Some(PfClaim::Row(i)));
    }

    #[test]
    fn a_dropped_row_is_the_miss_claim() {
        let (pre, post) = books();
        let x = a('1');
        // x's row dropped, y's sums restarted and the pool booked without
        // x's payment: chain and pool agree, only the miss rule sees it.
        let py = 2_000_000_000u128 + 4_000;
        let mut v: Vec<String> = post
            .iter()
            .filter(|l| !l.starts_with("pf:") && !l.starts_with("pool:"))
            .cloned()
            .collect();
        v.push(format!(
            "pf:0:{}:2000000000:0:{py}:2000000000:0:{py}",
            a('2')
        ));
        v.push(format!("pool:0:{}:1000000000:1:1000000:{}", 5 + py, a('9')));
        let post = sorted(v);
        assert_eq!(
            violation(&pre, &post, 12),
            Some(PfClaim::Miss(x, "0".into()))
        );
    }

    #[test]
    fn pool_change_without_rows_and_bad_order() {
        let m = a('9');
        let pre = vec![format!("pool:0:5:0:1:10:{m}")];
        let post = vec![format!("pool:0:6:0:1:10:{m}")];
        assert_eq!(violation(&pre, &post, 12), Some(PfClaim::None("0".into())));
        assert_eq!(violation(&pre, &pre, 12), None);
        // Same account twice (sums doubled): strict order catches it.
        let (pre, post) = books();
        let r = row_of(&post, &format!("pf:0:{}", a('1'))).to_string();
        assert_eq!(row_is_fraud(&format!("{r}:7"), &pre, 12), Some(true));
        assert_eq!(row_is_fraud(&r, &pre, 12), Some(false));
        assert_eq!(chain_is_fraud(&r, ""), Some(false));
        assert_eq!(chain_is_fraud(&r, &r), Some(true));
        // A row for a loan that did not exist before.
        let ghost = format!("pf:0:{}:0:0:0:0:0:0", a('3'));
        assert_eq!(row_is_fraud(&ghost, &pre, 12), Some(true));
        // The second row's sums restarted.
        let y = row_of(&post, &format!("pf:0:{}", a('2'))).to_string();
        let f: Vec<&str> = y.split(':').collect();
        let restart = format!(
            "pf:0:{}:{}:{}:{}:{}:{}:{}",
            a('2'),
            f[3],
            f[4],
            f[5],
            f[3],
            f[4],
            f[5]
        );
        assert_eq!(chain_is_fraud(&restart, &r), Some(true));
        assert_eq!(chain_is_fraud(&y, &r), Some(false));
    }
}
