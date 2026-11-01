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
pub const RISK_PREDS: &[&str] = &["transfer"];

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

/// Read row `pfx` in the sorted tree `leaves` the way the AA's `$val`
/// getter does: `(value, proof object)`. A member gives the field after
/// the prefix up to the next `:`; an absent row gives `"0"` with the
/// adjacent pair around the prefix.
pub(crate) fn row(leaves: &[String], pfx: &str) -> Option<(String, Value)> {
    if let Some(i) = leaves.iter().position(|l| l.starts_with(pfx)) {
        let v = leaves[i][pfx.len()..].split(':').next()?.to_string();
        return Some((
            v,
            json!({"leaf": leaves[i], "proof": proof_json(leaves, i)}),
        ));
    }
    let pos = leaves.iter().position(|l| l.as_str() > pfx)?;
    if pos == 0 {
        return None;
    }
    Some((
        "0".into(),
        json!({
            "left": leaves[pos - 1],
            "left_proof": proof_json(leaves, pos - 1),
            "right": leaves[pos],
            "right_proof": proof_json(leaves, pos),
        }),
    ))
}

/// A canonical non-negative decimal the AA can take as an input.
pub(crate) fn aa_num(s: &str) -> Option<u128> {
    let canonical = !s.is_empty()
        && s.len() <= MAX_AA_DIGITS
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'));
    if canonical {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::{aa_verdict, tamper, transfer_chain};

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
