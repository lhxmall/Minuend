//! F4/F5 health claims: the walk `minuend_dispute_health.aa` and its row
//! AAs (`minuend_dispute_hbal.aa`, `minuend_dispute_hloan.aa`) run, built
//! and judged here exactly as the AAs do it.
//!
//! Health is a sum over an account's rows, so the claim is a sequence of
//! triggers: `open` (the anchor and the leaf just below the account's
//! `bal:` block), then one trigger per leaf of the `bal:`, `loan:` and
//! `ven:` blocks in tree order, each block closed by the first leaf past
//! it (the wit tree ends with [`minuend_state::WIT_END_LEAF`], so that
//! leaf always exists). The AA keeps the running sums; closing the `ven:`
//! block judges.
//!
//! Values (the AA's exact integer math; `None` = outside the AA's range,
//! no verdict either way):
//! * `bal:` > 0: `floor(floor(bal × px / 10^(2+dec)) × weight / 1e4)`
//!   collateral when the asset has a positive `px:` and an `ast:` row;
//!   `bal:` < 0: `floor(|bal| × px / 10^(2+dec))` liability, unpriced
//!   debt without a price (`dec` 0 without an `ast:` row);
//! * `loan:`: `owed = debt + floor(debt × rate × (H − since) / 1e12)`
//!   (`rate` from `pool:`, 0 without one; `H` = h − 1 for an applied op,
//!   h for the end-of-height pass) valued like a negative balance; `net`
//!   when owed > 0 and the account holds a positive balance of the asset;
//! * `ven:`: `max(0, mm − equity)` liability.
//!
//! Every input and every running sum stays within 26 digits, a value's
//! amount and price within 30 digits together; in that range the result
//! equals `ChainState::health_of` (no saturation can occur).

use crate::prove::{proof_json, BuiltProof};
use crate::prove_risk::{aa_num, fld, header, lt, posted_pre, row_leaf, MAX_AA_DIGITS};
use minuend_settle::Batch;
use minuend_state::obyte_merkle;
use serde_json::{json, Map, Value};

/// Ops whose account must stay healthy after them, and where the
/// account sits in the descriptor (`t:` judges the sender).
pub fn health_account(op: &str) -> Option<&str> {
    let start = if op.starts_with("w:") || op.starts_with("b:") || op.starts_with("t:") {
        2
    } else if op.starts_with("pd:") || op.starts_with("eb:") {
        3
    } else {
        return None;
    };
    op.get(start..start + 64)
}

/// The result of walking one account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Walk {
    /// Index of the leaf just below the account's `bal:` block.
    pub left: usize,
    /// Every trigger after `open`: `{aa: "hbal"|"hloan"|"health", data}`.
    pub steps: Vec<Value>,
    pub collateral: u128,
    pub liabilities: u128,
    pub unpriced: bool,
    pub nettable: bool,
    /// A `loan:` or `ven:` row was walked (the account is in the at-risk
    /// set whose user triggers are checked).
    pub at_risk: bool,
}

impl Walk {
    /// The account fails the health line (the F4 rule).
    pub fn unhealthy(&self) -> bool {
        self.unpriced || self.collateral < self.liabilities
    }
}

fn digits(v: u128) -> usize {
    v.to_string().len()
}

/// `floor(v / 10^t)`; 0 once 10^t no longer fits (the AA: '0').
fn shift(v: u128, t: u32) -> u128 {
    10u128.checked_pow(t).map_or(0, |d| v / d)
}

/// The AA's price row: `(px, priced)`.
pub(crate) fn price(leaf: &str, pfx: &str) -> (String, bool) {
    let px = fld(leaf, pfx);
    let priced = !leaf.is_empty() && px != "0" && !px.starts_with('-');
    (px, priced)
}

/// `floor(amt × px / 10^(2 + dec))` with the AA's range checks.
pub(crate) fn value(amt: u128, px: &str, priced: bool, dec: u32) -> Option<u128> {
    if !priced || amt == 0 {
        return Some(0);
    }
    let p = aa_num(px)?;
    if digits(amt) + px.len() > 30 {
        return None;
    }
    Some(shift(amt.checked_mul(p)?, 2 + dec))
}

/// `(decimals, weight)` of an `ast:{asset}:{decimals}:{weight}` row
/// (`(0, 0)` when absent).
pub(crate) fn ast_fields(al: &str) -> Option<(u32, u128)> {
    if al.is_empty() {
        return Some((0, 0));
    }
    let g: Vec<&str> = al.split(':').collect();
    let (dec, w) = (g.get(2)?.parse().ok()?, g.get(3)?.parse().ok()?);
    // The AA multiplies by the weight as one 7-digit chunk.
    (w < 10_000_000).then_some((dec, w))
}

pub(crate) fn add26(a: u128, b: u128) -> Option<u128> {
    if digits(a) > MAX_AA_DIGITS || digits(b) > MAX_AA_DIGITS {
        return None;
    }
    let s = a + b;
    (digits(s) <= MAX_AA_DIGITS).then_some(s)
}

/// First index whose leaf sorts after `pfx` (every row of the block and
/// everything past it).
fn block_start(leaves: &[String], pfx: &str) -> Option<usize> {
    leaves.iter().position(|l| l.as_str() > pfx)
}

/// Walk `acct` (64 hex) through the sorted tree `leaves`, interest at
/// height `eval_h`.
pub fn health_walk(leaves: &[String], acct: &str, eval_h: u64) -> Option<Walk> {
    let pfxs = [
        format!("bal:{acct}:"),
        format!("loan:{acct}:"),
        format!("ven:{acct}:"),
    ];
    let first = block_start(leaves, &pfxs[0])?;
    if first == 0 {
        return None;
    }
    let mut w = Walk {
        left: first - 1,
        steps: Vec::new(),
        collateral: 0,
        liabilities: 0,
        unpriced: false,
        nettable: false,
        at_risk: false,
    };
    let mut n = first;
    for (ph, pfx) in pfxs.iter().enumerate() {
        while let Some(l) = leaves.get(n).filter(|l| l.starts_with(pfx.as_str())) {
            let f: Vec<&str> = l[pfx.len()..].split(':').collect();
            let mut d = json!({"leaf": l, "proof": proof_json(leaves, n)});
            w.at_risk |= ph > 0;
            match ph {
                0 | 1 => {
                    let asset = *f.first()?;
                    let xp = format!("px:{asset}:");
                    let (pxl, pxo) = row_leaf(leaves, &xp)?;
                    let (al, alo) = row_leaf(leaves, &format!("ast:{asset}:"))?;
                    d["px"] = pxo;
                    d["ast"] = alo;
                    let (px, priced) = price(&pxl, &xp);
                    let (dec, weight) = ast_fields(&al)?;
                    if ph == 0 {
                        let b = *f.get(1)?;
                        let neg = b.starts_with('-');
                        let amt = aa_num(if neg { &b[1..] } else { b })?;
                        let v = value(amt, &px, priced, dec)?;
                        if neg {
                            w.liabilities = add26(w.liabilities, v)?;
                            w.unpriced |= !priced;
                        } else if !al.is_empty() {
                            w.collateral = add26(w.collateral, v.checked_mul(weight)? / 10_000)?;
                        }
                    } else {
                        let pp = format!("pool:{asset}:");
                        let (po, poo) = row_leaf(leaves, &pp)?;
                        let bp = format!("bal:{acct}:{asset}:");
                        let (bl, blo) = row_leaf(leaves, &bp)?;
                        d["pool"] = poo;
                        d["bal"] = blo;
                        let rate = if po.is_empty() {
                            "0"
                        } else {
                            po.split(':').nth(5)?
                        };
                        let debt_s = *f.get(1)?;
                        let debt = aa_num(debt_s)?;
                        let dh = i128::from(eval_h) - f.get(2)?.parse::<i128>().ok()?;
                        if rate.len() > 7
                            || !(0..=9_999_999).contains(&dh)
                            || debt_s.len() + rate.len() + dh.to_string().len() > 38
                        {
                            return None;
                        }
                        let x = debt * rate.parse::<u128>().ok()? * dh as u128;
                        let i = x / 1_000_000_000_000;
                        if digits(i) > MAX_AA_DIGITS {
                            return None;
                        }
                        let owed = debt + i;
                        let v = value(owed, &px, priced, dec)?;
                        w.liabilities = add26(w.liabilities, v)?;
                        if owed != 0 {
                            w.unpriced |= !priced;
                            let bv = fld(&bl, &bp);
                            w.nettable |= bv != "0" && !bv.starts_with('-');
                        }
                    }
                    w.steps
                        .push(json!({"aa": if ph == 0 { "hbal" } else { "hloan" }, "data": d}));
                }
                _ => {
                    let (eq, mm) = (*f.get(2)?, *f.get(3)?);
                    let eneg = eq.starts_with('-');
                    let e = aa_num(if eneg { &eq[1..] } else { eq })?;
                    let m = aa_num(mm)?;
                    let vt = if eneg { m + e } else { m.saturating_sub(e) };
                    w.liabilities = add26(w.liabilities, vt)?;
                    w.steps.push(json!({"aa": "health", "data": d}));
                }
            }
            n += 1;
        }
        // The leaf past the block closes it (opening the next one).
        let l = leaves.get(n)?;
        let mut d = json!({"leaf": l, "proof": proof_json(leaves, n)});
        if let Some(next) = pfxs.get(ph + 1) {
            let s = block_start(leaves, next)?;
            if s == 0 {
                return None;
            }
            d["left"] = leaves[s - 1].clone().into();
            d["left_proof"] = proof_json(leaves, s - 1);
            n = s;
        }
        w.steps.push(json!({"aa": "health", "data": d}));
    }
    Some(w)
}

/// The open trigger's data plus the walk, as one claim: `{open, steps}`.
fn claim(open: Map<String, Value>, leaves: &[String], w: &Walk) -> BuiltProof {
    let mut open = open;
    open.insert("left".into(), leaves[w.left].clone().into());
    open.insert("left_proof".into(), proof_json(leaves, w.left));
    BuiltProof {
        pred: "health".into(),
        data: json!({"open": Value::Object(open), "steps": w.steps}),
    }
}

/// F4 claim for the op at `k` (honest or not): the walk of its account
/// over the posted post tree at `k`.
pub fn health_claim(
    batch: &Batch,
    k: usize,
    op: &str,
    pre: &[String],
) -> Option<(BuiltProof, Walk)> {
    let acct = health_account(op)?;
    let post = batch.leaf_trace.get(k)?;
    let w = health_walk(post, acct, batch.checkpoint.height.checked_sub(1)?)?;
    let mut open = header(batch, k, op, pre)?;
    open.insert("mode".into(), "op".into());
    Some((claim(open, post, &w), w))
}

/// F4: an applied op that left its account unhealthy.
pub fn health_proof(
    batch: &Batch,
    k: usize,
    op: &str,
    replay_pre: &[String],
) -> Option<BuiltProof> {
    health_account(op)?;
    let pre = posted_pre(batch, k, replay_pre);
    let (p, w) = health_claim(batch, k, op, &pre)?;
    w.unhealthy().then_some(p)
}

/// The target of an applied `L:{caller}:{target}:...` (the AA's
/// `substring($op, 67, 64)`).
pub fn liq_target(op: &str) -> Option<&str> {
    let t = op.strip_prefix("L:")?;
    if t.as_bytes().get(64) != Some(&b':') {
        return None;
    }
    t.get(65..129)
}

/// H18 claim for the applied `L:` at `k`: the walk of its target over the
/// posted PRE tree at `k` (where the engine judged it liquidatable),
/// interest at h − 1.
pub fn liq_target_claim(
    batch: &Batch,
    k: usize,
    op: &str,
    pre: &[String],
) -> Option<(BuiltProof, Walk)> {
    let acct = liq_target(op)?;
    let w = health_walk(pre, acct, batch.checkpoint.height.checked_sub(1)?)?;
    let mut open = header(batch, k, op, pre)?;
    open.insert("mode".into(), "liq".into());
    Some((claim(open, pre, &w), w))
}

/// H18: an applied liquidation whose target was healthy (the engine only
/// liquidates an account with `health < 0` or an unpriced debt).
pub fn liq_target_proof(
    batch: &Batch,
    k: usize,
    op: &str,
    replay_pre: &[String],
) -> Option<BuiltProof> {
    liq_target(op)?;
    let pre = posted_pre(batch, k, replay_pre);
    let (p, w) = liq_target_claim(batch, k, op, &pre)?;
    (!w.unhealthy()).then_some(p)
}

/// F5 claim: the end-of-height tree `end` (committed as wit_root_h) has
/// `acct` walked at height `h`. The pass nets every borrower every height
/// (minuend-state trigger.rs), so no reported count (`trg:`) is needed.
pub fn end_claim(end: &[String], h: u64, acct: &str) -> Option<(BuiltProof, Walk)> {
    let w = health_walk(end, acct, h)?;
    let mut open = Map::new();
    open.insert("mode".into(), "end".into());
    open.insert("acct".into(), acct.into());
    // Not read by the AA (it anchors at wit_root_h): the mirror's anchor.
    open.insert("end_wit".into(), obyte_merkle::root(end).into());
    Some((claim(open, end, &w), w))
}

/// The F5 rule on the end-of-height tree: after the pass `acct` is
/// unhealthy with a loan of an asset it holds. The pass's own counts
/// (`trg:`) play no part, so a pass that reports itself capped cannot
/// hide a skipped netting.
pub fn end_is_fraud(_end: &[String], w: &Walk) -> Option<bool> {
    Some(w.unhealthy() && w.nettable)
}

/// F5 over a batch's posted end-of-height leaves (DA): the first account
/// with a loan that the pass should have netted.
pub fn end_proof(batch: &Batch) -> Option<BuiltProof> {
    let end = &batch.end_leaves;
    if end.is_empty() || obyte_merkle::root(end) != batch.checkpoint.wit_root {
        return None;
    }
    let mut accts: Vec<&str> = end
        .iter()
        .filter_map(|l| l.strip_prefix("loan:"))
        .filter_map(|t| t.get(..64))
        .collect();
    accts.dedup();
    accts.into_iter().find_map(|a| {
        let (p, w) = end_claim(end, batch.checkpoint.height, a)?;
        (end_is_fraud(end, &w) == Some(true)).then_some(p)
    })
}

/// H14: whether a user trigger with threshold `below` (bps) fires for
/// the walked account (`ChainState::health_ratio_bps(who) < below` for
/// an at-risk account): unpriced debt (ratio 0), or liabilities > 0 and
/// `collateral × 1e4 < below × liabilities`.
pub fn trigger_fires(w: &Walk, below: u64) -> bool {
    w.at_risk
        && (w.unpriced
            || (w.liabilities > 0 && w.collateral * 10_000 < u128::from(below) * w.liabilities))
}

/// H14 claim on trigger row `tg` (in the last unit's post tree, where the
/// user triggers run): the walk of its account over that tree, and the
/// trigger's key in the end-of-height tree (absent = it fired).
pub fn trig_claim(batch: &Batch, tg: &str) -> Option<(BuiltProof, Walk, u64, bool)> {
    let n = batch.trace.len();
    let pre = batch.leaf_trace.get(n.checked_sub(1)?)?;
    let end = &batch.end_leaves;
    let rest = tg.strip_prefix("tg:")?;
    let acct = rest.get(..64)?;
    let mut f = rest.get(65..)?.split(':');
    let (id, below) = (f.next()?, f.next()?.parse::<u64>().ok()?);
    let i = pre.iter().position(|l| l == tg)?;
    let w = health_walk(pre, acct, batch.checkpoint.height)?;
    let tk = format!("tg:{acct}:{id}:");
    let (t1, t1o) = row_leaf(end, &tk)?;
    let mut open = Map::new();
    open.insert("mode".into(), "trig".into());
    open.insert("acct".into(), acct.into());
    open.insert("pre_wit".into(), batch.trace[n - 1].clone().into());
    open.insert("pre_proof".into(), proof_json(&batch.trace, n - 1));
    open.insert("tg".into(), tg.into());
    open.insert("tg_proof".into(), proof_json(pre, i));
    open.insert("tg1".into(), t1o);
    // Not read by the AA (it reads them from the rollup): the mirror's.
    open.insert(
        "trace_root".into(),
        batch.checkpoint.trace_root.clone().into(),
    );
    open.insert("end_wit".into(), batch.checkpoint.wit_root.clone().into());
    open.insert("unit_count".into(), n.into());
    Some((claim(open, pre, &w), w, below, t1.is_empty()))
}

/// H14: the first user trigger whose fate disagrees with its account's
/// ratio — it should have fired and is still there, or it is gone (fired)
/// though the ratio was not below its threshold.
pub fn trig_proof(batch: &Batch) -> Option<BuiltProof> {
    let n = batch.trace.len();
    let pre = batch.leaf_trace.get(n.checked_sub(1)?)?;
    let end = &batch.end_leaves;
    if pre.is_empty()
        || &obyte_merkle::root(pre) != batch.trace.get(n - 1)?
        || end.is_empty()
        || obyte_merkle::root(end) != batch.checkpoint.wit_root
    {
        return None;
    }
    pre.iter().filter(|l| l.starts_with("tg:")).find_map(|tg| {
        let (p, w, below, gone) = trig_claim(batch, tg)?;
        (trigger_fires(&w, below) != gone).then_some(p)
    })
}

/// The AA's `$lt` on two sums (exported for the mirror).
pub fn sums_lt(a: u128, b: u128) -> bool {
    lt(&a.to_string(), &b.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::{aa_health, acct_of, health_chain};

    /// The walk over the engine's own tree equals `ChainState::health_of`.
    #[test]
    fn walk_matches_engine_health() {
        let c = health_chain();
        let st = &c.eng.state;
        let leaves = minuend_state::wit_leaves(st);
        for who in [[1u8; 32], [3u8; 32]] {
            let id = acct_of(&who);
            let w = health_walk(&leaves, &hex::encode(id.0), st.height).expect("walk");
            let h = st.health(id);
            assert_eq!(w.collateral as i128, h.collateral_value);
            assert_eq!(w.liabilities as i128, h.liabilities);
            assert_eq!(w.unhealthy(), !h.is_healthy());
        }
    }

    fn tree(rows: &[&str]) -> Vec<String> {
        let mut l: Vec<String> = rows.iter().map(|s| s.to_string()).collect();
        l.push(minuend_state::WIT_END_LEAF.into());
        l.sort();
        l
    }

    /// Venue shortfalls count, a surplus does not; an unpriced loan is
    /// unhealthy outright; a loan of a held asset is nettable.
    #[test]
    fn venues_unpriced_loans_and_netting() {
        let a = "ab".repeat(32);
        let base = [
            "ast:0:6:10000",
            "ast:2:0:0",
            "px:0:100000000",
            "trg:0:1:1:0:0",
        ];
        let mut rows: Vec<String> = base.iter().map(|s| s.to_string()).collect();
        rows.push(format!("bal:{a}:0:5000000:0"));
        rows.push(format!("ven:{a}:1:{}:-1000000:500000:3", "cd".repeat(32)));
        rows.push(format!("ven:{a}:2:{}:9000000:500000:3", "cd".repeat(32)));
        let refs: Vec<&str> = rows.iter().map(String::as_str).collect();
        let l = tree(&refs);
        let w = health_walk(&l, &a, 10).unwrap();
        // $5 collateral; venue 1 short 1.5, venue 2 in surplus.
        assert_eq!((w.collateral, w.liabilities), (5_000_000, 1_500_000));
        assert!(!w.unhealthy() && !w.nettable);
        // A loan of unpriced asset 2 that the account also holds.
        rows.push(format!("loan:{a}:2:10:3"));
        rows.push(format!("bal:{a}:2:4:0"));
        let refs: Vec<&str> = rows.iter().map(String::as_str).collect();
        let l = tree(&refs);
        let w = health_walk(&l, &a, 10).unwrap();
        assert!(w.unpriced && w.unhealthy() && w.nettable);
        let (p, w2) = end_claim(&l, 10, &a).unwrap();
        assert_eq!(w2, w);
        assert_eq!(end_is_fraud(&l, &w), Some(true));
        let mut d = p.data.clone();
        d["open"]["end_wit"] = minuend_state::obyte_merkle::root(&l).into();
        assert_eq!(aa_health(&d, 10), Some(true));
        // Skipping a row breaks the walk.
        let mut skip = d.clone();
        skip["steps"].as_array_mut().unwrap().remove(0);
        assert_eq!(aa_health(&skip, 10), None);
        // A pass that reports itself capped (fewer checked than at risk,
        // 64 liquidations) still cannot hide it: the counts are not read.
        let capped: Vec<String> = l
            .iter()
            .map(|s| {
                if s.starts_with("trg:") {
                    "trg:0:2:1:64:0".into()
                } else {
                    s.clone()
                }
            })
            .collect();
        let mut capped = capped;
        capped.sort();
        assert_eq!(end_is_fraud(&capped, &w), Some(true));
        let (p, _) = end_claim(&capped, 10, &a).unwrap();
        let mut d = p.data.clone();
        d["open"]["end_wit"] = minuend_state::obyte_merkle::root(&capped).into();
        assert_eq!(aa_health(&d, 10), Some(true));
    }

    /// Out-of-range inputs give no walk (no verdict either way).
    #[test]
    fn liq_target_reads_the_second_account() {
        let (c, t) = ("c".repeat(64), "t".repeat(64));
        assert_eq!(liq_target(&format!("L:{c}:{t}:0:1:5")), Some(t.as_str()));
        assert_eq!(liq_target(&format!("R:{c}:{t}:0:1:5")), None);
        assert_eq!(liq_target(&format!("L:{c}x{t}:0:1:5")), None);
        assert_eq!(liq_target(&format!("L:{c}:abc")), None);
    }

    #[test]
    fn out_of_range_gives_no_walk() {
        let a = "ef".repeat(32);
        let big = format!("bal:{a}:0:{}:0", "9".repeat(25));
        let l = tree(&["ast:0:6:10000", "px:0:1000000000000", big.as_str()]);
        assert!(health_walk(&l, &a, 1).is_none(), "25 + 13 digits > 30");
        let ok = format!("bal:{a}:0:{}:0", "9".repeat(17));
        let l = tree(&["ast:0:6:10000", "px:0:1000000000000", ok.as_str()]);
        assert!(health_walk(&l, &a, 1).is_some());
    }
}
