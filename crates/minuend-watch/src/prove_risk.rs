//! Risk fraud proofs (unified account F1–F6) for `minuend_dispute_risk.aa`.
//!
//! Every builder mirrors one arm of the risk dispute AA: it reads the same
//! posted op descriptor and the same witness leaves, applies the same exact
//! integer rules, and only emits a proof when the AA would return a verdict.
//!
//! Numbers: Oscript keeps 15 significant digits, so the AA never does plain
//! arithmetic on balances. Its getters split a decimal string into 13-digit
//! chunks and add/subtract exactly; inputs (pre-state values and op amounts)
//! may have at most [`MAX_AA_DIGITS`] digits. The posted post-state value is
//! never parsed, only compared as a string with the exact expected value.
//!
//! Row lookups: a value lives in the one leaf that starts with its row
//! prefix (`bal:{acct}:{asset}:`). A missing row reads as `0` and is proven
//! by two ADJACENT members around the prefix. Every witness tree has an
//! `ast:` leaf below and a `nai:` leaf above every `bal:` row, so an
//! adjacent pair always exists.

use crate::prove::{pre_wit_fields, proof_json, trace_roots, BuiltProof};
use minuend_settle::Batch;
use minuend_state::obyte_merkle;
use serde_json::{json, Map, Value};

/// Predicates the risk dispute AA judges (the poster routes these there).
pub const RISK_PREDS: &[&str] = &[
    "transfer", "supply", "borrow", "repay", "lpin", "lpout", "venue", "vpost", "vpos", "frame",
    "fend", "eval", "eint", "pflow", "pfchain", "pfsum", "liq", "liqx", "liqp", "liqs", "bond",
    "liqv",
];

/// Every risk dispute AA (the risk AA and its children).
pub const RISK_AA_FILES: &[&str] = &[
    "minuend_dispute_risk.aa",
    "minuend_dispute_supply.aa",
    "minuend_dispute_borrow.aa",
    "minuend_dispute_repay.aa",
    "minuend_dispute_lpin.aa",
    "minuend_dispute_lpout.aa",
    "minuend_dispute_health.aa",
    "minuend_dispute_hbal.aa",
    "minuend_dispute_hloan.aa",
    "minuend_dispute_venue.aa",
    "minuend_dispute_vpost.aa",
    "minuend_dispute_vpos.aa",
    "minuend_dispute_frame.aa",
    "minuend_dispute_fend.aa",
    "minuend_dispute_eval.aa",
    "minuend_dispute_eint.aa",
    "minuend_dispute_pflow.aa",
    "minuend_dispute_pfchain.aa",
    "minuend_dispute_pfsum.aa",
    "minuend_dispute_liq.aa",
    "minuend_dispute_liqx.aa",
    "minuend_dispute_liqp.aa",
    "minuend_dispute_liqs.aa",
    "minuend_dispute_bond.aa",
    "minuend_dispute_liqv.aa",
    "minuend_dispute_liqm.aa",
];

/// The AAs that also share the chunk-math getters (lending and the
/// health row AAs).
pub const LENDING_AA_FILES: &[&str] = &[
    "minuend_dispute_borrow.aa",
    "minuend_dispute_repay.aa",
    "minuend_dispute_lpin.aa",
    "minuend_dispute_lpout.aa",
    "minuend_dispute_hbal.aa",
    "minuend_dispute_hloan.aa",
];

/// Most decimal digits an AA input may have: two 13-digit chunks keep
/// every partial sum below 15 significant digits.
pub const MAX_AA_DIGITS: usize = 26;

/// Dispatch one posted op to its risk builder. `replay_pre` is the honest
/// pre-state of unit `k` from the watcher's replay.
pub fn risk_proof(batch: &Batch, k: usize, op: &str, replay_pre: &[String]) -> Option<BuiltProof> {
    let pre = posted_pre(batch, k, replay_pre);
    if op.starts_with("t:") {
        return transfer_proof(batch, k, op, &pre);
    }
    if op.starts_with("ia:") || op.starts_with("mi:") {
        return supply_proof(batch, k, op, &pre);
    }
    if op.starts_with("b:") || op.starts_with("r:") {
        return lend_proof(batch, k, op, &pre);
    }
    if op.starts_with("pd:") || op.starts_with("pw:") {
        return lp_proof(batch, k, op, &pre);
    }
    if op.starts_with("vr:") {
        return venue_proof(batch, k, op, &pre);
    }
    if op.starts_with("L:") {
        return crate::prove_liq::liq_proof(batch, k, op, &pre);
    }
    None
}

/// Pre-state leaves the AA proves against. For `k > 0` the AA binds the
/// pre root to the posted `trace[k-1]`, so the posted `leaf_trace[k-1]` is
/// the tree to prove in (the predicate judges this op's step on the posted
/// pre state; an earlier divergence is an earlier step's fraud). For
/// `k == 0` the anchor is the previous height's committed root, which the
/// replay reproduces.
pub(crate) fn posted_pre(batch: &Batch, k: usize, replay_pre: &[String]) -> Vec<String> {
    if k > 0 {
        if let (Some(l), Some(r)) = (batch.leaf_trace.get(k - 1), batch.trace.get(k - 1)) {
            if !l.is_empty() && &obyte_merkle::root(l) == r {
                return l.clone();
            }
        }
    }
    replay_pre.to_vec()
}

/// The fields every risk arm checks first: committed roots, the op at `k`
/// with its ops-tree proof, the pre wit anchor and the posted post wit.
pub(crate) fn header(
    batch: &Batch,
    k: usize,
    op: &str,
    pre: &[String],
) -> Option<Map<String, Value>> {
    let mut d = trace_roots(batch).as_object()?.clone();
    d.extend(pre_wit_fields(batch, k, pre).as_object()?.clone());
    d.insert("k".into(), k.into());
    d.insert("op".into(), op.into());
    d.insert("ops_proof".into(), proof_json(&batch.ops, k));
    d.insert("post_wit".into(), batch.trace.get(k)?.clone().into());
    d.insert("post_proof".into(), proof_json(&batch.trace, k));
    Some(d)
}

/// Row `pfx` in the sorted tree `leaves` as the AA's `$get` getter reads
/// it: `(member leaf, proof object)`, or `("", adjacent pair)` when no
/// leaf starts with the prefix.
pub(crate) fn row_leaf(leaves: &[String], pfx: &str) -> Option<(String, Value)> {
    if let Some(i) = leaves.iter().position(|l| l.starts_with(pfx)) {
        return Some((
            leaves[i].clone(),
            json!({"leaf": leaves[i], "proof": proof_json(leaves, i)}),
        ));
    }
    let pos = leaves.iter().position(|l| l.as_str() > pfx)?;
    if pos == 0 {
        return None;
    }
    Some((
        String::new(),
        json!({
            "left": leaves[pos - 1],
            "left_proof": proof_json(leaves, pos - 1),
            "right": leaves[pos],
            "right_proof": proof_json(leaves, pos),
        }),
    ))
}

/// The AA's `$fld`: first field after the prefix, `"0"` for an absent row.
pub(crate) fn fld(leaf: &str, pfx: &str) -> String {
    if leaf.is_empty() {
        return "0".into();
    }
    let t = leaf.get(pfx.len()..).unwrap_or("");
    t.split(':').next().unwrap_or("").to_string()
}

/// [`row_leaf`] reduced to the first field (`$get` + `$fld`).
pub(crate) fn row(leaves: &[String], pfx: &str) -> Option<(String, Value)> {
    let (l, o) = row_leaf(leaves, pfx)?;
    Some((fld(&l, pfx), o))
}

/// The AA's `$dig`: a canonical non-negative decimal of any length.
pub(crate) fn dig(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
}

/// The AA's `$lt` on canonical decimals of any length.
pub(crate) fn lt(a: &str, b: &str) -> bool {
    a.len() < b.len() || (a.len() == b.len() && a < b)
}

/// A canonical non-negative decimal the AA can take as an input.
pub(crate) fn aa_num(s: &str) -> Option<u128> {
    if dig(s) && s.len() <= MAX_AA_DIGITS {
        s.parse().ok()
    } else {
        None
    }
}

/// Fields of `t:{from}:{to}:{asset}:{amount}`.
fn transfer_fields(op: &str) -> Option<(&str, &str, &str, &str)> {
    let p: Vec<&str> = op.split(':').collect();
    if p.len() != 5 || p[0] != "t" || p[1].len() != 64 || p[2].len() != 64 || p[3].is_empty() {
        return None;
    }
    Some((p[1], p[2], p[3], p[4]))
}

/// F1 rule on one side of a transfer, exactly as the AA applies it:
/// the sender must have had `amount` and ends with `pre - amount`; the
/// receiver ends with `pre + amount`. `None` when an input is out of the
/// AA's range (no verdict possible either way).
pub fn transfer_side_is_fraud(
    pre: &str,
    amount: &str,
    post: &str,
    from_side: bool,
) -> Option<bool> {
    let (p, a) = (aa_num(pre)?, aa_num(amount)?);
    Some(if from_side {
        p < a || post != (p - a).to_string()
    } else {
        post != (p + a).to_string()
    })
}

/// Build the `transfer` claim for one side, whether or not it is fraud
/// (the E2E fixture also posts honest claims, which must bounce).
pub fn transfer_claim(
    batch: &Batch,
    k: usize,
    op: &str,
    pre: &[String],
    from_side: bool,
) -> Option<BuiltProof> {
    let (from, to, asset, _) = transfer_fields(op)?;
    let pfx = format!("bal:{}:{asset}:", if from_side { from } else { to });
    let (_, pre_obj) = row(pre, &pfx)?;
    let (_, post_obj) = row(batch.leaf_trace.get(k)?, &pfx)?;
    let mut d = header(batch, k, op, pre)?;
    d.insert("side".into(), if from_side { "from" } else { "to" }.into());
    d.insert("pre".into(), pre_obj);
    d.insert("post".into(), post_obj);
    Some(BuiltProof {
        pred: "transfer".into(),
        data: Value::Object(d),
    })
}

/// F1: a posted transfer whose sender or receiver balance row disagrees
/// with `pre ∓ amount` (or whose sender lacked the amount).
fn transfer_proof(batch: &Batch, k: usize, op: &str, pre: &[String]) -> Option<BuiltProof> {
    let (from, to, asset, amount) = transfer_fields(op)?;
    let post = batch.leaf_trace.get(k)?;
    for (from_side, acct) in [(true, from), (false, to)] {
        let pfx = format!("bal:{acct}:{asset}:");
        let (v0, _) = row(pre, &pfx)?;
        let (v1, _) = row(post, &pfx)?;
        if transfer_side_is_fraud(&v0, amount, &v1, from_side) == Some(true) {
            return transfer_claim(batch, k, op, pre, from_side);
        }
    }
    None
}

/// F2 rule for `ia:{issuer}:{decimals}:{max}:{mintable}:{initial}`: the
/// op must have been valid (cap 1..=26 digits, initial within it) and the
/// new asset's post `sup:` leaf (id = the pre `nai:` value) must be
/// exactly `sup:{id}:{initial}:{max}:{mintable}:{issuer}`. `None` when a
/// field is not a canonical decimal (the AA bounces).
pub fn issue_is_fraud(op: &str, id: &str, post_leaf: &str) -> Option<bool> {
    let p: Vec<&str> = op.split(':').collect();
    if p.len() != 6 || p[0] != "ia" {
        return Some(false);
    }
    let (max, initial) = (p[3], p[5]);
    if !dig(max) || !dig(initial) {
        return None;
    }
    let valid = max.len() <= MAX_AA_DIGITS && max != "0" && !lt(max, initial);
    let expected = format!("sup:{id}:{initial}:{max}:{}:{}", p[4], p[1]);
    Some(!(valid && post_leaf == expected))
}

/// F2 rule for `mi:{issuer}:{asset}:{amount}` on the pre/post `sup:`
/// leaves: minting needs a native asset ('' = no `sup:` row), mintable,
/// the right issuer, a non-zero amount within `max - supply`, and the post
/// leaf must be the pre leaf with `supply + amount`.
pub fn mint_is_fraud(op: &str, pre_leaf: &str, post_leaf: &str) -> Option<bool> {
    let p: Vec<&str> = op.split(':').collect();
    if p.len() != 4 || p[0] != "mi" {
        return Some(false);
    }
    let amount = p[3];
    if !dig(amount) {
        return None;
    }
    if pre_leaf.is_empty() {
        return Some(true);
    }
    let s: Vec<&str> = pre_leaf.split(':').collect();
    if s.len() < 6 {
        return None;
    }
    let (supply, max) = (aa_num(s[2])?, aa_num(s[3])?);
    if max < supply {
        return None;
    }
    let room = (max - supply).to_string();
    if s[4] != "1" || s[5] != p[1] || amount == "0" || lt(&room, amount) {
        return Some(true);
    }
    let next = supply + aa_num(amount)?;
    let expected = format!("sup:{}:{next}:{}:1:{}", p[2], s[3], s[5]);
    Some(post_leaf != expected)
}

/// The `supply` claim for an `ia:` or `mi:` op at `k`, fraud or not.
pub fn supply_claim(batch: &Batch, k: usize, op: &str, pre: &[String]) -> Option<BuiltProof> {
    let post = batch.leaf_trace.get(k)?;
    let mut d = header(batch, k, op, pre)?;
    let p: Vec<&str> = op.split(':').collect();
    if op.starts_with("ia:") {
        let (nai, nai_obj) = row_leaf(pre, "nai:")?;
        let (_, post_obj) = row_leaf(post, &format!("sup:{}:", fld(&nai, "nai:")))?;
        d.insert("nai".into(), nai_obj);
        d.insert("post".into(), post_obj);
    } else {
        let pfx = format!("sup:{}:", p.get(2)?);
        d.insert("pre".into(), row_leaf(pre, &pfx)?.1);
        d.insert("post".into(), row_leaf(post, &pfx)?.1);
    }
    Some(BuiltProof {
        pred: "supply".into(),
        data: Value::Object(d),
    })
}

/// F2: an applied issuance or mint that broke the supply rules.
fn supply_proof(batch: &Batch, k: usize, op: &str, pre: &[String]) -> Option<BuiltProof> {
    let post = batch.leaf_trace.get(k)?;
    let fraud = if op.starts_with("ia:") {
        let (nai, _) = row_leaf(pre, "nai:")?;
        let id = fld(&nai, "nai:");
        let (l1, _) = row_leaf(post, &format!("sup:{id}:"))?;
        issue_is_fraud(op, &id, &l1)
    } else {
        let pfx = format!("sup:{}:", op.split(':').nth(2)?);
        let (l0, _) = row_leaf(pre, &pfx)?;
        let (l1, _) = row_leaf(post, &pfx)?;
        mint_is_fraud(op, &l0, &l1)
    };
    if fraud == Some(true) {
        supply_claim(batch, k, op, pre)
    } else {
        None
    }
}

/// Largest height gap the AA multiplies interest by (one 7-digit chunk).
pub const MAX_AA_HEIGHT_GAP: u64 = 9_999_999;

/// `floor(debt × rate × dh / 1e12)` exactly (the AA: chunked products,
/// then the last 12 digits dropped). Matches `lending::accrued` wherever
/// that does not saturate.
pub fn interest(debt: u128, rate: u128, dh: u128) -> Option<u128> {
    let x = debt.checked_mul(rate)?;
    let (q, r) = (x / 1_000_000_000_000, x % 1_000_000_000_000);
    q.checked_mul(dh)?
        .checked_add(r.checked_mul(dh)? / 1_000_000_000_000)
}

/// Fields of `pool:{asset}:{cash}:{lent}:{shares}:{rate}:{manager}`.
fn pool_fields(l: &str) -> Option<(u128, u128, u128, u128, String)> {
    let f: Vec<&str> = l.split(':').collect();
    if f.len() != 7 || f[0] != "pool" || f[5].len() > 7 {
        return None;
    }
    Some((
        aa_num(f[2])?,
        aa_num(f[3])?,
        aa_num(f[4])?,
        aa_num(f[5])?,
        f[6].to_string(),
    ))
}

/// F3a rule for `b:`/`r:{acct}:{asset}:{amount}` at rollup height `h`
/// over the pre/post `pool:` and `loan:` rows and the pre `cl:` row
/// ("" = absent). Interest settles at `h - 1` (the height units of `h`
/// run at). Borrow: the pool must exist, amount in 1..=cash, the new debt
/// within the credit limit; post rows are exactly
/// `pool:{a}:{cash-amt}:{lent+i+amt}:..` and `loan:..:{debt+i+amt}:{h-1}`.
/// Repay: the loan must exist, amount > 0, `pay = min(amount, owed)`;
/// post `pool:{a}:{cash+pay}:{max(0, lent+i-pay)}:..` and the loan row
/// with `owed - pay` (removed at 0).
#[allow(clippy::too_many_arguments)]
pub fn lend_is_fraud(
    op: &str,
    h: u64,
    pool0: &str,
    loan0: &str,
    cl0: &str,
    pool1: &str,
    loan1: &str,
) -> Option<bool> {
    let p: Vec<&str> = op.split(':').collect();
    if p.len() != 4 || (p[0] != "b" && p[0] != "r") {
        return Some(false);
    }
    let borrow = p[0] == "b";
    let (acct, asset) = (p[1], p[2]);
    let amt = aa_num(p[3])?;
    if pool0.is_empty() || amt == 0 {
        return Some(true);
    }
    let (cash, lent, shares, rate, mgr) = pool_fields(pool0)?;
    let (debt, since) = if loan0.is_empty() {
        if !borrow {
            return Some(true);
        }
        (0, h.checked_sub(1)?)
    } else {
        let f: Vec<&str> = loan0.split(':').collect();
        if f.len() != 5 || !dig(f[4]) {
            return None;
        }
        (aa_num(f[3])?, f[4].parse().ok()?)
    };
    let dh = h.checked_sub(1)?.checked_sub(since)?;
    if dh > MAX_AA_HEIGHT_GAP {
        return None;
    }
    let i = interest(debt, rate, dh.into())?;
    if i.to_string().len() > MAX_AA_DIGITS {
        return None;
    }
    let owed = debt + i;
    let now = h - 1;
    let (cash1, lent1, debt1) = if borrow {
        let limit = if cl0.is_empty() {
            0
        } else {
            aa_num(&fld(cl0, &format!("cl:{acct}:{asset}:")))?
        };
        let d1 = owed + amt;
        if amt > cash || limit < d1 {
            return Some(true);
        }
        (cash - amt, lent + i + amt, d1)
    } else {
        let pay = amt.min(owed);
        (cash + pay, (lent + i).saturating_sub(pay), owed - pay)
    };
    let want_pool = format!("pool:{asset}:{cash1}:{lent1}:{shares}:{rate}:{mgr}");
    let want_loan = if debt1 == 0 {
        String::new()
    } else {
        format!("loan:{acct}:{asset}:{debt1}:{now}")
    };
    Some(pool1 != want_pool || loan1 != want_loan)
}

fn lend_rows(op: &str) -> Option<(String, String, String)> {
    let p: Vec<&str> = op.split(':').collect();
    let (acct, asset) = (p.get(1)?, p.get(2)?);
    Some((
        format!("pool:{asset}:"),
        format!("loan:{acct}:{asset}:"),
        format!("cl:{acct}:{asset}:"),
    ))
}

/// The `borrow`/`repay` claim for a `b:`/`r:` op at `k`, fraud or not.
pub fn lend_claim(batch: &Batch, k: usize, op: &str, pre: &[String]) -> Option<BuiltProof> {
    let post = batch.leaf_trace.get(k)?;
    let (pool, loan, cl) = lend_rows(op)?;
    let mut d = header(batch, k, op, pre)?;
    d.insert("pool0".into(), row_leaf(pre, &pool)?.1);
    d.insert("loan0".into(), row_leaf(pre, &loan)?.1);
    d.insert("cl0".into(), row_leaf(pre, &cl)?.1);
    d.insert("pool1".into(), row_leaf(post, &pool)?.1);
    d.insert("loan1".into(), row_leaf(post, &loan)?.1);
    Some(BuiltProof {
        pred: if op.starts_with("b:") {
            "borrow"
        } else {
            "repay"
        }
        .into(),
        data: Value::Object(d),
    })
}

fn lend_proof(batch: &Batch, k: usize, op: &str, pre: &[String]) -> Option<BuiltProof> {
    let post = batch.leaf_trace.get(k)?;
    let (pool, loan, cl) = lend_rows(op)?;
    let fraud = lend_is_fraud(
        op,
        batch.checkpoint.height,
        &row_leaf(pre, &pool)?.0,
        &row_leaf(pre, &loan)?.0,
        &row_leaf(pre, &cl)?.0,
        &row_leaf(post, &pool)?.0,
        &row_leaf(post, &loan)?.0,
    );
    (fraud == Some(true)).then(|| lend_claim(batch, k, op, pre))?
}

/// F3b rule for `pd:{acct}:{asset}:{amount}` / `pw:{acct}:{asset}:
/// {shares}` over the pre/post `pool:` and `lp:` rows. `q` is the
/// claimed quotient (the AA checks `q·D <= N < (q+1)·D`): for pd the
/// minted shares `floor(amount·shares / max(cash+lent, 1))` (= amount on
/// an empty pool), for pw the payout `floor(shares·(cash+lent) / pool
/// shares)`. pd: pool must exist, minted > 0; post pool
/// `{cash+amt}:{lent}:{shares+minted}`, lp `+minted`. pw: 0 < shares <=
/// held, 0 < out <= cash; post pool `{cash-out}:{lent}:{shares-burnt}`,
/// lp `-burnt` (removed at 0). `None` for a wrong `q` or out of range.
pub fn lp_is_fraud(
    op: &str,
    q: &str,
    pool0: &str,
    lp0: &str,
    pool1: &str,
    lp1: &str,
) -> Option<bool> {
    let p: Vec<&str> = op.split(':').collect();
    if p.len() != 4 || (p[0] != "pd" && p[0] != "pw") {
        return Some(false);
    }
    let deposit = p[0] == "pd";
    let (acct, asset) = (p[1], p[2]);
    let amt = aa_num(p[3])?;
    if pool0.is_empty() || amt == 0 {
        return Some(true);
    }
    let (cash, lent, shares, rate, mgr) = pool_fields(pool0)?;
    let held = if lp0.is_empty() {
        0
    } else {
        aa_num(&fld(lp0, &format!("lp:{acct}:{asset}:")))?
    };
    if !deposit && (amt > held || shares == 0) {
        return Some(true);
    }
    let value = cash + lent;
    let (n, dv) = if deposit {
        if shares == 0 {
            (amt, 1)
        } else {
            (amt.checked_mul(shares)?, value.max(1))
        }
    } else {
        (amt.checked_mul(value)?, shares)
    };
    let q = aa_num(q)?;
    let qd = q.checked_mul(dv)?;
    if qd > n || n >= qd.checked_add(dv)? {
        return None;
    }
    let (cash1, shares1, held1) = if deposit {
        if q == 0 {
            return Some(true);
        }
        (cash + amt, shares + q, held + q)
    } else {
        if q == 0 || q > cash {
            return Some(true);
        }
        (cash - q, shares - amt, held - amt)
    };
    let want_pool = format!("pool:{asset}:{cash1}:{lent}:{shares1}:{rate}:{mgr}");
    let want_lp = if held1 == 0 {
        String::new()
    } else {
        format!("lp:{acct}:{asset}:{held1}")
    };
    Some(pool1 != want_pool || lp1 != want_lp)
}

/// The honest quotient for an `lp` claim (pre rows only).
pub fn lp_quotient(op: &str, pool0: &str) -> Option<u128> {
    let p: Vec<&str> = op.split(':').collect();
    let amt = aa_num(p.get(3)?)?;
    let (cash, lent, shares, _, _) = pool_fields(pool0)?;
    Some(if p[0] == "pd" {
        if shares == 0 {
            amt
        } else {
            amt.checked_mul(shares)? / (cash + lent).max(1)
        }
    } else {
        amt.checked_mul(cash + lent)? / shares.max(1)
    })
}

/// The `lpin`/`lpout` claim for a `pd:`/`pw:` op at `k`, fraud or not.
pub fn lp_claim(batch: &Batch, k: usize, op: &str, pre: &[String]) -> Option<BuiltProof> {
    let post = batch.leaf_trace.get(k)?;
    let p: Vec<&str> = op.split(':').collect();
    let (pool, lp) = (
        format!("pool:{}:", p.get(2)?),
        format!("lp:{}:{}:", p.get(1)?, p[2]),
    );
    let (pool0, pool0_obj) = row_leaf(pre, &pool)?;
    let q = lp_quotient(op, &pool0).unwrap_or(0);
    let mut d = header(batch, k, op, pre)?;
    // `q` rides as "q" + quotient: the AA's trigger.data would turn a bare
    // number into a 15-significant-digit one.
    d.insert("q".into(), format!("q{q}").into());
    d.insert("pool0".into(), pool0_obj);
    d.insert("lp0".into(), row_leaf(pre, &lp)?.1);
    d.insert("pool1".into(), row_leaf(post, &pool)?.1);
    d.insert("lp1".into(), row_leaf(post, &lp)?.1);
    Some(BuiltProof {
        pred: if op.starts_with("pd:") {
            "lpin"
        } else {
            "lpout"
        }
        .into(),
        data: Value::Object(d),
    })
}

fn lp_proof(batch: &Batch, k: usize, op: &str, pre: &[String]) -> Option<BuiltProof> {
    let c = lp_claim(batch, k, op, pre)?;
    let post = batch.leaf_trace.get(k)?;
    let p: Vec<&str> = op.split(':').collect();
    let (pool, lp) = (format!("pool:{}:", p[2]), format!("lp:{}:{}:", p[1], p[2]));
    let fraud = lp_is_fraud(
        op,
        c.data["q"].as_str()?.strip_prefix('q')?,
        &row_leaf(pre, &pool)?.0,
        &row_leaf(pre, &lp)?.0,
        &row_leaf(post, &pool)?.0,
        &row_leaf(post, &lp)?.0,
    );
    (fraud == Some(true)).then_some(c)
}

/// The AA's `$f0`: everything before the first ':' (all of it without one).
fn f0(s: &str) -> &str {
    s.split(':').next().unwrap_or("")
}

/// The AA's `$cut`: everything after the first ':' ("" without one).
fn cut(s: &str) -> &str {
    s.split_once(':').map_or("", |(_, r)| r)
}

/// Pre-state `int:` row prefix of a `vr:` op (`None` if it is no `vr:`
/// op the AA can read).
pub fn venue_int_pfx(op: &str) -> Option<String> {
    if !op.starts_with("vr:") || op.get(67..68)? != ":" || op.get(132..133)? != ":" {
        return None;
    }
    let t = op.get(133..)?;
    Some(format!("int:{}:{}:", &op[68..132], f0(cut(t))))
}

/// F6 rule, exactly as the AA applies it to an applied
/// `vr:{exec}:{acct}:{venue}:{intent}:{fill_qty}:{fill_px}:{equity}:{mm}`
/// against the pre-state `int:{acct}:{intent}:` row ("" = absent): the
/// intent must exist, name this executor and venue, mm must not be
/// negative, and a fill (fill_qty > 0) must fit `qty - filled` at a
/// positive price within the limit (buy: px <= limit, sell: px >= limit).
/// Anything else is fraud. `None` when the AA bounces 'out of range'.
pub fn venue_is_fraud(op: &str, int0: &str) -> Option<bool> {
    let Some(pfx) = venue_int_pfx(op) else {
        return Some(false);
    };
    let t = &op[133..];
    let ven = f0(t);
    let t2 = cut(cut(t)); // qty:px:equity:mm
    let fq = f0(t2);
    let t3 = cut(t2);
    let px = f0(t3);
    let mm = cut(cut(t3));
    aa_num(fq)?;
    if int0.is_empty() {
        return Some(true);
    }
    // {exec}:{venue}:{market}:{buy}:{qty}:{limit}:{filled}
    let i = int0.get(pfx.len()..).unwrap_or("");
    let r = i.get(65..).unwrap_or("");
    let u = cut(cut(r));
    let (buy, u2) = (f0(u), cut(u));
    let (qty, u3) = (f0(u2), cut(u2));
    let (lim, filled) = (f0(u3), cut(u3));
    let fits = || -> bool {
        let (Some(q), Some(f), Some(n)) = (aa_num(qty), aa_num(filled), aa_num(fq)) else {
            return false;
        };
        dig(px)
            && px != "0"
            && f + n <= q
            && if buy == "1" {
                !lt(lim, px)
            } else {
                !lt(px, lim)
            }
    };
    let ok = i.get(..64) == op.get(3..67)
        && f0(r) == ven
        && !mm.starts_with('-')
        && (fq == "0" || fits());
    Some(!ok)
}

/// The `venue` claim for a `vr:` op at `k`, fraud or not.
pub fn venue_claim(batch: &Batch, k: usize, op: &str, pre: &[String]) -> Option<BuiltProof> {
    let pfx = venue_int_pfx(op)?;
    let mut d = header(batch, k, op, pre)?;
    d.insert("int0".into(), row_leaf(pre, &pfx)?.1);
    Some(BuiltProof {
        pred: "venue".into(),
        data: Value::Object(d),
    })
}

fn venue_proof(batch: &Batch, k: usize, op: &str, pre: &[String]) -> Option<BuiltProof> {
    let pfx = venue_int_pfx(op)?;
    match venue_is_fraud(op, &row_leaf(pre, &pfx)?.0)? {
        true => venue_claim(batch, k, op, pre),
        // The report fits its intent: judge the step's post state.
        false => vpost_proof(batch, k, op, pre),
    }
}

/// Row prefixes `vpost` reads for a `vr:` op: the intent
/// `int:{acct}:{intent}:` (pre and post), the executor `vex:{exec}:` (pre)
/// and the venue account `ven:{acct}:{venue}:` (post).
pub fn vpost_pfxs(op: &str) -> Option<(String, String, String)> {
    let int = venue_int_pfx(op)?;
    let t = op.get(133..)?;
    Some((
        int,
        format!("vex:{}:", &op[3..67]),
        format!("ven:{}:{}:", &op[68..132], f0(t)),
    ))
}

/// Prefixes of the rows `vpost` reads once the pre intent is known: the
/// pre-state `vex:` row of the venue account's previous executor (the
/// reporting executor's own when the account is new or already its), and
/// the position row `vpos:{acct}:{venue}:{market}:` of the intent's market.
/// `int0` must be a present `int:` row and `ven0` the pre `ven:` row ("" =
/// absent).
pub fn vpost_more_pfxs(op: &str, int0: &str, ven0: &str) -> Option<(String, String)> {
    let (ipfx, _, vpfx) = vpost_pfxs(op)?;
    let r = int0.get(ipfx.len()..)?;
    let market = f0(cut(cut(r)));
    let prev = if ven0.is_empty() {
        &op[3..67]
    } else {
        ven0.get(vpfx.len()..vpfx.len() + 64)?
    };
    Some((
        format!("vex:{prev}:"),
        format!("vpos:{}:{}:{}:", &op[68..132], f0(&op[133..]), market),
    ))
}

/// Rows of a `vpost` claim (each "" when absent): `int0`/`vex0`/`ven0`/
/// `vexo`/`pos0` in the pre state, `int1`/`ven1`/`pos1` in the post state.
#[derive(Clone, Debug, Default)]
pub struct VpostRows {
    pub int0: String,
    pub vex0: String,
    pub int1: String,
    pub ven1: String,
    pub ven0: String,
    pub vexo: String,
    pub pos0: String,
    pub pos1: String,
    /// Proven: the pre tree already holds 4 venue accounts of the account
    /// (`ven:{acct}:` rows) / 16 positions of the venue account.
    pub capv: bool,
    pub capp: bool,
}

/// Cap proof of a block of rows starting with `pfx` in `leaves`: two
/// members `d` apart (`{a, a_proof, b, b_proof}`), when the block has at
/// least `d + 1` rows.
pub fn cap_proof(leaves: &[String], pfx: &str, d: usize) -> Option<Value> {
    let i = leaves.iter().position(|l| l.starts_with(pfx))?;
    let b = leaves.get(i + d).filter(|l| l.starts_with(pfx))?;
    Some(serde_json::json!({
        "a": leaves[i],
        "a_proof": proof_json(leaves, i),
        "b": b,
        "b_proof": proof_json(leaves, i + d),
    }))
}

/// Is a `vex:{exec}:{bond}:{unlock}` row an active executor (unlock 0)?
fn vex_active(row: &str) -> bool {
    !row.is_empty() && row.get(4..).is_some_and(|x| cut(cut(x)) == "0")
}

/// F6 post-state rule (minuend_dispute_vpost.aa) for an applied
/// `vr:{exec}:{acct}:{venue}:{intent}:{fill_qty}:{fill_px}:{equity}:{mm}`
/// whose intent exists: the executor must be active in the pre state
/// (`vex:{exec}:{bond}:0`), the post intent row must be the pre row with
/// `filled + fill_qty`, and the post venue row must start
/// `ven:{acct}:{venue}:{exec}:{equity}:{mm}:` (height not judged). Reads
/// `int0`, `vex0`, `int1`, `ven1`. `Some(false)` when the intent is
/// missing (F6 `venue` judges that); `None` when the AA bounces 'out of
/// range'.
pub fn vpost_is_fraud(op: &str, w: &VpostRows) -> Option<bool> {
    let Some((ipfx, _, vpfx)) = vpost_pfxs(op) else {
        return Some(false);
    };
    let t2 = cut(cut(&op[133..])); // fill_qty:px:equity:mm
    let fq = f0(t2);
    let n = aa_num(fq)?;
    if w.int0.is_empty() {
        return Some(false);
    }
    let r = w.int0.get(ipfx.len()..).unwrap_or("");
    let fl = cut(cut(cut(cut(cut(cut(r))))));
    let f = aa_num(fl)?;
    let filled = if fq == "0" {
        fl.to_string()
    } else {
        (f + n).to_string()
    };
    let want_int = format!("{}{}", &w.int0[..w.int0.len() - fl.len()], filled);
    let want_ven = format!("{vpfx}{}:{}:", &op[3..67], cut(cut(t2)));
    let ven_ok = w.ven1.starts_with(&want_ven) && !w.ven1[want_ven.len()..].contains(':');
    Some(!(vex_active(&w.vex0) && w.int1 == want_int && ven_ok))
}

/// F6 takeover and position rule (minuend_dispute_vpos.aa) for the same
/// applied `vr:` op: a pre venue row reported by ANOTHER executor needs
/// that executor inactive in the pre state (`vexo`); the post position row
/// of the intent's market is the pre position plus the fill (buy) or minus
/// it (sell), no row at 0, within i64 (fill below 2^63). Reads `int0`,
/// `ven0`, `vexo`, `pos0`, `pos1`. Same `Some(false)`/`None` conventions as
/// [`vpost_is_fraud`].
pub fn vpos_is_fraud(op: &str, w: &VpostRows) -> Option<bool> {
    let Some((ipfx, _, vpfx)) = vpost_pfxs(op) else {
        return Some(false);
    };
    let fq = f0(cut(cut(&op[133..])));
    let n = aa_num(fq)?;
    if w.int0.is_empty() {
        return Some(false);
    }
    let r = w.int0.get(ipfx.len()..).unwrap_or("");
    let buy = f0(cut(cut(cut(r)))) != "0";
    let (_, ppfx) = vpost_more_pfxs(op, &w.int0, &w.ven0)?;
    let cur = if w.pos0.is_empty() {
        "0"
    } else {
        f0(&w.pos0[ppfx.len()..])
    };
    let cneg = cur.starts_with('-');
    let cm = aa_num(cur.strip_prefix('-').unwrap_or(cur))?;
    let (mag, neg) = if cneg != buy {
        // Same direction: the position grows.
        (cm + n, cneg)
    } else if cm < n {
        (n - cm, !buy)
    } else {
        (cm - n, cneg)
    };
    let limit: u128 = if neg { 1 << 63 } else { (1 << 63) - 1 };
    let want_pos = match mag {
        0 => String::new(),
        m => format!("{ppfx}{}{m}", if neg { "-" } else { "" }),
    };
    let exec = &op[3..67];
    let takeover_ok = w.ven0.is_empty()
        || w.ven0.get(vpfx.len()..vpfx.len() + 64) == Some(exec)
        || !vex_active(&w.vexo);
    let capped =
        (w.ven0.is_empty() && w.capv) || (w.pos0.is_empty() && !w.pos1.is_empty() && w.capp);
    Some(capped || !(takeover_ok && n < 1 << 63 && mag <= limit && w.pos1 == want_pos))
}

/// The rows the `vpost` and `vpos` claims read at step `k` (and proofs).
fn vpost_rows(
    batch: &Batch,
    k: usize,
    op: &str,
    pre: &[String],
) -> Option<(VpostRows, Map<String, Value>)> {
    let (int, vex, ven) = vpost_pfxs(op)?;
    let post = batch.leaf_trace.get(k)?;
    let mut d = Map::new();
    let mut w = VpostRows::default();
    for (key, tree, pfx, slot) in [
        ("int0", pre, &int, &mut w.int0),
        ("vex0", pre, &vex, &mut w.vex0),
        ("int1", post.as_slice(), &int, &mut w.int1),
        ("ven1", post.as_slice(), &ven, &mut w.ven1),
        ("ven0", pre, &ven, &mut w.ven0),
    ] {
        let (l, o) = row_leaf(tree, pfx)?;
        *slot = l;
        d.insert(key.into(), o);
    }
    // vexo and the position rows need a present intent; with none the AA
    // stops at 'no fraud' before reading them.
    if !w.int0.is_empty() {
        let (vexo, pos) = vpost_more_pfxs(op, &w.int0, &w.ven0)?;
        for (key, tree, pfx, slot) in [
            ("vexo", pre, &vexo, &mut w.vexo),
            ("pos0", pre, &pos, &mut w.pos0),
            ("pos1", post.as_slice(), &pos, &mut w.pos1),
        ] {
            let (l, o) = row_leaf(tree, pfx)?;
            *slot = l;
            d.insert(key.into(), o);
        }
        // Caps (engine: 4 venue accounts per account, 16 positions per
        // venue account).
        let acct = &op[68..132];
        let venue = f0(&op[133..]);
        let vmax = minuend_state::venue::MAX_VENUES_PER_ACCOUNT;
        let pmax = minuend_state::venue::MAX_VENUE_POSITIONS;
        if let Some(c) = cap_proof(pre, &format!("ven:{acct}:"), vmax - 1) {
            w.capv = true;
            d.insert("capv".into(), c);
        }
        if let Some(c) = cap_proof(pre, &format!("vpos:{acct}:{venue}:"), pmax - 1) {
            w.capp = true;
            d.insert("capp".into(), c);
        }
    }
    Some((w, d))
}

/// The `vpost` (`pos` false) or `vpos` (`pos` true) claim for a `vr:` op
/// at `k`, fraud or not.
fn vclaim(batch: &Batch, k: usize, op: &str, pre: &[String], pos: bool) -> Option<BuiltProof> {
    let (_, rows) = vpost_rows(batch, k, op, pre)?;
    let keys: &[&str] = if pos {
        &["int0", "ven0", "vexo", "pos0", "pos1", "capv", "capp"]
    } else {
        &["int0", "vex0", "int1", "ven1"]
    };
    let mut d = header(batch, k, op, pre)?;
    for key in keys {
        if let Some(v) = rows.get(*key) {
            d.insert((*key).into(), v.clone());
        }
    }
    Some(BuiltProof {
        pred: if pos { "vpos" } else { "vpost" }.into(),
        data: Value::Object(d),
    })
}

/// The `vpost` claim for a `vr:` op at `k`, fraud or not.
pub fn vpost_claim(batch: &Batch, k: usize, op: &str, pre: &[String]) -> Option<BuiltProof> {
    vclaim(batch, k, op, pre, false)
}

/// The `vpos` claim for a `vr:` op at `k`, fraud or not.
pub fn vpos_claim(batch: &Batch, k: usize, op: &str, pre: &[String]) -> Option<BuiltProof> {
    vclaim(batch, k, op, pre, true)
}

fn vpost_proof(batch: &Batch, k: usize, op: &str, pre: &[String]) -> Option<BuiltProof> {
    let (w, _) = vpost_rows(batch, k, op, pre)?;
    if vpost_is_fraud(op, &w) == Some(true) {
        return vpost_claim(batch, k, op, pre);
    }
    (vpos_is_fraud(op, &w) == Some(true))
        .then(|| vpos_claim(batch, k, op, pre))
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::{aa_verdict, tamper, transfer_chain};

    #[test]
    fn cap_proof_needs_a_full_block() {
        let a = "a".repeat(64);
        let mut leaves: Vec<String> = (1..=3).map(|v| format!("ven:{a}:{v}:x:0:0:1")).collect();
        leaves.push("vpos:z".into());
        leaves.insert(0, "ast:0:6:10000".into());
        let pfx = format!("ven:{a}:");
        assert!(cap_proof(&leaves, &pfx, 3).is_none(), "3 rows");
        leaves.insert(4, format!("ven:{a}:4:x:0:0:1"));
        let c = cap_proof(&leaves, &pfx, 3).expect("4 rows");
        assert_eq!(c["b_proof"]["index"].as_u64(), Some(4));
        // A neighbour of another account is not part of the block.
        leaves[4] = format!("ven:{}:4:x:0:0:1", "b".repeat(64));
        assert!(cap_proof(&leaves, &pfx, 3).is_none());
    }

    #[test]
    fn venue_rule_edges() {
        let (e, a) = ("e".repeat(64), "a".repeat(64));
        let op =
            |v: &str, fq: &str, px: &str, mm: &str| format!("vr:{e}:{a}:{v}:7:{fq}:{px}:5:{mm}");
        let int = |buy: &str, filled: &str| {
            format!("int:{a}:7:{e}:1:5:{buy}:20000000000000000001:300:{filled}")
        };
        assert_eq!(
            venue_int_pfx(&op("1", "1", "300", "0")).unwrap(),
            format!("int:{a}:7:")
        );
        // 19-digit room: exactly full is fine, one more is fraud.
        let f = "10000000000000000000";
        assert_eq!(
            venue_is_fraud(&op("1", "10000000000000000001", "300", "0"), &int("1", f)),
            Some(false)
        );
        assert_eq!(
            venue_is_fraud(&op("1", "10000000000000000002", "300", "0"), &int("1", f)),
            Some(true)
        );
        // Sell: px >= limit.
        assert_eq!(
            venue_is_fraud(&op("1", "1", "300", "0"), &int("0", "0")),
            Some(false)
        );
        assert_eq!(
            venue_is_fraud(&op("1", "1", "299", "0"), &int("0", "0")),
            Some(true)
        );
        // Buy: px <= limit, px > 0.
        assert_eq!(
            venue_is_fraud(&op("1", "1", "301", "0"), &int("1", "0")),
            Some(true)
        );
        assert_eq!(
            venue_is_fraud(&op("1", "1", "-1", "0"), &int("1", "0")),
            Some(true)
        );
        assert_eq!(
            venue_is_fraud(&op("1", "1", "0", "0"), &int("1", "0")),
            Some(true)
        );
        // A refresh needs no room or price; mm must not be negative.
        assert_eq!(
            venue_is_fraud(&op("1", "0", "0", "0"), &int("1", "20000000000000000001")),
            Some(false)
        );
        assert_eq!(
            venue_is_fraud(&op("1", "0", "0", "-1"), &int("1", "0")),
            Some(true)
        );
        // Wrong venue, wrong executor, missing intent.
        assert_eq!(
            venue_is_fraud(&op("2", "0", "0", "0"), &int("1", "0")),
            Some(true)
        );
        let other = format!("int:{a}:7:{}:1:5:1:9:300:0", "f".repeat(64));
        assert_eq!(venue_is_fraud(&op("1", "0", "0", "0"), &other), Some(true));
        assert_eq!(venue_is_fraud(&op("1", "0", "0", "0"), ""), Some(true));
        // Not a vr: op the AA can read: no verdict.
        assert_eq!(venue_is_fraud("vr:x", ""), Some(false));
        assert_eq!(
            venue_is_fraud(&op("1", "1.5", "300", "0"), &int("1", "0")),
            None
        );
    }

    #[test]
    fn honest_transfer_claims_bounce_on_both_sides() {
        let c = transfer_chain();
        let b = c.batch();
        assert!(b.ops[1].starts_with("t:"));
        for side in [true, false] {
            let p = transfer_claim(&b, 1, &b.ops[1], &b.leaf_trace[0], side).expect("claim");
            assert_eq!(aa_verdict("transfer", &p.data), Some(false), "side {side}");
        }
    }

    /// A liar that also rewrote the PRE state at k-1 is judged on its own
    /// posted pre tree (the AA binds pre wit to trace[k-1]), not on the
    /// replay's.
    #[test]
    fn proofs_use_the_posted_pre_tree() {
        let c = transfer_chain();
        let mut b = c.batch();
        let replay_pre = b.leaf_trace[0].clone();
        let al = b.ops[1].split(':').nth(1).unwrap().to_string();
        let pfx = format!("bal:{al}:0:");
        tamper(&mut b, 0, &pfx, "6000");
        tamper(&mut b, 1, &pfx, "4700");
        let p = risk_proof(&b, 1, &b.ops[1], &replay_pre).expect("proof");
        assert_eq!(p.pred, "transfer");
        assert_eq!(p.data["pre_wit"], b.trace[0].as_str());
        assert_eq!(p.data["pre"]["leaf"], format!("{pfx}6000:0").as_str());
        assert_eq!(aa_verdict("transfer", &p.data), Some(true));
    }

    /// post_challenge.js routes these predicates to the risk AA.
    #[test]
    fn poster_routes_every_risk_pred() {
        let js = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../obyte-local/post_challenge.js"
        ))
        .unwrap();
        let list: Vec<String> = RISK_PREDS.iter().map(|p| format!("\"{p}\"")).collect();
        let line = format!("const RISK_PREDS = [{}];", list.join(", "));
        assert!(js.contains(&line), "{line}");
    }

    /// split() turns a numeric-looking element into a 15-digit number: an
    /// account hex of all digits (or digits-e-digits, ~2^43 key grinds)
    /// comes back as "1.23456789012346e+63", so a prefix built from it
    /// misses its row and every claim on that account bounces. Only small
    /// fields (op kind, asset id, mintable flag, decimals, weight, rate)
    /// and 'q'-prefixed fields may be read from a split() array.
    #[test]
    fn risk_aas_read_no_hex_or_big_field_from_split() {
        let allowed: &[(&str, &str)] = &[
            ("$p", "0"),
            ("$p", "2"),
            ("$p", "4"),
            ("$ag", "2"),
            ("$ag", "3"),
            ("$pg", "5"),
            ("$f", "0"),
            ("$f", "1"),
            ("$f", "2"),
            ("$f", "3"),
            ("$f", "4"),
        ];
        let mut bad = Vec::new();
        for f in RISK_AA_FILES {
            let src = std::fs::read_to_string(format!(
                "{}/../../obyte-local/agents/{f}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap();
            let vars: Vec<&str> = src
                .match_indices(" = split(")
                .filter_map(|(i, _)| src[..i].rsplit(|c: char| c.is_whitespace()).next())
                .collect();
            for v in vars {
                for (i, _) in src.match_indices(&format!("{v}[")) {
                    let idx = src[i + v.len() + 1..].split(']').next().unwrap_or("");
                    if !allowed.contains(&(v, idx)) {
                        bad.push(format!("{f}: {v}[{idx}]"));
                    }
                }
            }
        }
        assert!(bad.is_empty(), "split() fields read raw: {bad:?}");
    }

    /// Every risk AA carries the same header, row and math getters.
    #[test]
    fn risk_aas_share_their_getters() {
        let shared = |f: &str, marker: &str| -> String {
            let src = std::fs::read_to_string(format!(
                "{}/../../obyte-local/agents/{f}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap();
            let a = src.find(&format!("// ---- {marker}")).expect(f);
            let b = src.find(&format!("// ---- end {marker}")).expect(f);
            src[a..b].to_string()
        };
        let base = shared("minuend_dispute_risk.aa", "shared risk getters");
        for f in RISK_AA_FILES {
            assert_eq!(
                shared(f, "shared risk getters"),
                base,
                "{f} drifted from minuend_dispute_risk.aa"
            );
        }
        let chunk = shared(LENDING_AA_FILES[0], "shared chunk getters");
        for f in LENDING_AA_FILES {
            assert_eq!(
                shared(f, "shared chunk getters"),
                chunk,
                "{f} chunk getters drifted"
            );
        }
    }

    /// `.e2e_*.aa` files are written by the E2E scripts from the sources
    /// and stay behind untracked; a stale one from an older run is not
    /// the code under test.
    fn is_generated(path: &std::path::Path) -> bool {
        path.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with('.'))
    }

    /// ocore caps an object assigned to a local at 4096 characters
    /// (isTooBigObj after the PEM-curves fix): `$d = trigger.data` makes
    /// every claim with a few deep proofs error out, so a real fraud on a
    /// big tree could not be proven. Claims are read in place.
    #[test]
    fn no_aa_copies_trigger_data_into_a_local() {
        let dir = format!("{}/../../obyte-local/agents", env!("CARGO_MANIFEST_DIR"));
        for e in std::fs::read_dir(&dir).unwrap() {
            let path = e.unwrap().path();
            if path.extension().and_then(|x| x.to_str()) != Some("aa") || is_generated(&path) {
                continue;
            }
            let src = std::fs::read_to_string(&path).unwrap();
            for (i, line) in src.lines().enumerate() {
                let t = line.trim();
                assert!(
                    !(t.starts_with('$') && t.ends_with("= trigger.data;")),
                    "{}:{}: {t}",
                    path.display(),
                    i + 1
                );
            }
        }
    }

    /// `$dig` must reject every non-digit: with only '.', 'e', '-', '+'
    /// excluded, a post value like `12a` passed it and the string math
    /// then errored, so the claim bounced instead of proving the lie.
    #[test]
    fn every_dig_is_digits_only() {
        let dir = format!("{}/../../obyte-local/agents", env!("CARGO_MANIFEST_DIR"));
        for e in std::fs::read_dir(&dir).unwrap() {
            let path = e.unwrap().path();
            if is_generated(&path) {
                continue;
            }
            let src = std::fs::read_to_string(&path).unwrap_or_default();
            if let Some(i) = src.find("$dig = ") {
                let def = &src[i..i + src[i..].find(';').unwrap()];
                assert!(def.contains("has_only($s, '0-9')"), "{}", path.display());
            }
        }
    }

    #[test]
    fn vpost_rule_edges() {
        let (e, a) = ("e".repeat(64), "a".repeat(64));
        let op = |fq: &str| format!("vr:{e}:{a}:1:7:{fq}:100:-5:30");
        let int0 = format!("int:{a}:7:{e}:1:5:1:9123456789012345678:100:9123456789012345000");
        let vex = format!("vex:{e}:1000:0");
        let ven = format!("ven:{a}:1:{e}:-5:30:41");
        let int_after = |f: &str| format!("int:{a}:7:{e}:1:5:1:9123456789012345678:100:{f}");
        // New venue account, honest position row (buy 678 from flat).
        let vp = |o: &str, int0: &str, vex0: &str, int1: &str, ven1: &str| {
            let fq = o.split(':').nth(5).unwrap();
            let pos1 = match fq {
                "0" => String::new(),
                q => format!("vpos:{a}:1:5:{q}"),
            };
            let w = VpostRows {
                int0: int0.into(),
                vex0: vex0.into(),
                int1: int1.into(),
                ven1: ven1.into(),
                pos1,
                ..Default::default()
            };
            vpost_is_fraud(o, &w)
        };
        // Honest fill (19-digit filled + 678) and honest refresh.
        assert_eq!(
            vp(
                &op("678"),
                &int0,
                &vex,
                &int_after("9123456789012345678"),
                &ven
            ),
            Some(false)
        );
        assert_eq!(vp(&op("0"), &int0, &vex, &int0, &ven), Some(false));
        // filled not advanced, or advanced by one too many.
        assert_eq!(vp(&op("678"), &int0, &vex, &int0, &ven), Some(true));
        assert_eq!(
            vp(
                &op("678"),
                &int0,
                &vex,
                &int_after("9123456789012345679"),
                &ven
            ),
            Some(true)
        );
        // Executor unbonding or unknown.
        let unb = format!("vex:{e}:1000:300");
        assert_eq!(vp(&op("0"), &int0, &unb, &int0, &ven), Some(true));
        assert_eq!(vp(&op("0"), &int0, "", &int0, &ven), Some(true));
        // Venue row: other equity, mm extended, missing; height is free.
        let bad = format!("ven:{a}:1:{e}:-6:30:41");
        assert_eq!(vp(&op("0"), &int0, &vex, &int0, &bad), Some(true));
        let ext = format!("ven:{a}:1:{e}:-5:30:41:9");
        assert_eq!(vp(&op("0"), &int0, &vex, &int0, &ext), Some(true));
        assert_eq!(vp(&op("0"), &int0, &vex, &int0, ""), Some(true));
        let other_h = format!("ven:{a}:1:{e}:-5:30:7");
        assert_eq!(vp(&op("0"), &int0, &vex, &int0, &other_h), Some(false));
        // A missing intent is F6 'venue' territory; bad numbers bounce.
        assert_eq!(vp(&op("0"), "", &vex, "", &ven), Some(false));
        assert_eq!(vp(&op("01"), &int0, &vex, &int0, &ven), None);
    }

    /// Takeover: another executor's venue account may be taken over only
    /// once that executor is inactive. Positions: pre ± fill, no row at 0,
    /// within i64, sign flips through zero.
    #[test]
    fn vpos_takeover_and_positions() {
        let (e, x, a) = ("e".repeat(64), "f".repeat(64), "a".repeat(64));
        let op = |fq: &str| format!("vr:{e}:{a}:1:7:{fq}:100:5:0");
        // A sell intent (buy 0) on market 5.
        let int0 = format!("int:{a}:7:{e}:1:5:0:100000000000000000000:100:0");
        let int1 = |f: &str| format!("int:{a}:7:{e}:1:5:0:100000000000000000000:100:{f}");
        let pos = |q: &str| format!("vpos:{a}:1:5:{q}");
        let rows = |fq: &str, ven0: &str, vexo: &str, pos0: &str, pos1: &str| VpostRows {
            int0: int0.clone(),
            vex0: format!("vex:{e}:1000:0"),
            int1: int1(fq),
            ven1: format!("ven:{a}:1:{e}:5:0:9"),
            ven0: ven0.into(),
            vexo: vexo.into(),
            pos0: pos0.into(),
            pos1: pos1.into(),
            ..Default::default()
        };
        let mine = format!("ven:{a}:1:{e}:1:0:3");
        let theirs = format!("ven:{a}:1:{x}:1:0:3");
        let (x_on, x_off) = (format!("vex:{x}:1000:0"), format!("vex:{x}:1000:77"));
        let f = |w: VpostRows, fq: &str| vpos_is_fraud(&op(fq), &w);
        // Prefixes follow the pre venue row.
        assert_eq!(
            vpost_more_pfxs(&op("1"), &int0, &theirs).unwrap(),
            (format!("vex:{x}:"), pos(""))
        );
        assert_eq!(
            vpost_more_pfxs(&op("1"), &int0, "").unwrap().0,
            format!("vex:{e}:")
        );
        // Refresh of its own account; takeover of an inactive or vanished
        // executor's account is fine, of an active one is fraud.
        assert_eq!(
            f(rows("0", &mine, &format!("vex:{e}:1000:0"), "", ""), "0"),
            Some(false)
        );
        assert_eq!(f(rows("0", &theirs, &x_off, "", ""), "0"), Some(false));
        assert_eq!(f(rows("0", &theirs, "", "", ""), "0"), Some(false));
        assert_eq!(f(rows("0", &theirs, &x_on, "", ""), "0"), Some(true));
        // Sell 3 from long 5 → 2; from long 3 → no row; from long 2 → -1;
        // from short -9 → -12 (19+ digit values exact).
        assert_eq!(f(rows("3", "", "", &pos("5"), &pos("2")), "3"), Some(false));
        assert_eq!(f(rows("3", "", "", &pos("3"), ""), "3"), Some(false));
        assert_eq!(f(rows("3", "", "", &pos("3"), &pos("0")), "3"), Some(true));
        assert_eq!(
            f(rows("3", "", "", &pos("2"), &pos("-1")), "3"),
            Some(false)
        );
        assert_eq!(
            f(rows("3", "", "", &pos("-9"), &pos("-12")), "3"),
            Some(false)
        );
        assert_eq!(
            f(rows("3", "", "", &pos("-9"), &pos("-6")), "3"),
            Some(true)
        );
        assert_eq!(
            f(rows("3", "", "", &pos("-9"), &pos("-9")), "3"),
            Some(true)
        );
        // A refresh leaves the position alone.
        assert_eq!(
            f(rows("0", "", "", &pos("-9"), &pos("-9")), "0"),
            Some(false)
        );
        assert_eq!(f(rows("0", "", "", &pos("-9"), ""), "0"), Some(true));
        // i64: a short may reach -2^63, never past; a fill past i64 is
        // rejected by the engine, so applying it is fraud.
        let big = "9223372036854775805";
        assert_eq!(
            f(
                rows(
                    "3",
                    "",
                    "",
                    &pos(&format!("-{big}")),
                    &pos("-9223372036854775808")
                ),
                "3"
            ),
            Some(false)
        );
        assert_eq!(
            f(
                rows(
                    "4",
                    "",
                    "",
                    &pos(&format!("-{big}")),
                    &pos("-9223372036854775809")
                ),
                "4"
            ),
            Some(true)
        );
        // Bad pre numbers bounce.
        assert_eq!(f(rows("3", "", "", &pos("-05"), ""), "3"), None);
    }

    #[test]
    fn aa_number_range() {
        assert_eq!(aa_num("0"), Some(0));
        assert_eq!(aa_num(&"9".repeat(26)), Some(10u128.pow(26) - 1));
        assert!(aa_num(&"1".repeat(27)).is_none());
        assert!(aa_num("01").is_none() && aa_num("-1").is_none() && aa_num("1e5").is_none());
        // Out-of-range inputs never claim fraud.
        assert_eq!(
            transfer_side_is_fraud(&"1".repeat(27), "1", "0", false),
            None
        );
        assert_eq!(transfer_side_is_fraud("5", "6", "0", true), Some(true));
    }
}
