//! Frame fraud proofs (H7) for `minuend_dispute_frame.aa` (an op step
//! changed a row its op may not change) and `minuend_dispute_fend.aa`
//! (the end-of-height step did). The rules are
//! `minuend_settle::frame`; these builders only package the rows.

use crate::prove::{proof_json, BuiltProof};
use crate::prove_risk::{header, row_leaf};
use minuend_settle::frame;
use minuend_settle::Batch;
use minuend_state::obyte_merkle;
use serde_json::Value;

/// `frame` claim on row `key` at unit `k` (pre = the posted pre tree),
/// whether or not it is fraud (the fixture also posts honest claims).
pub fn frame_claim(
    batch: &Batch,
    k: usize,
    op: &str,
    pre: &[String],
    key: &str,
) -> Option<BuiltProof> {
    let post = batch.leaf_trace.get(k)?;
    let (_, pre_obj) = row_leaf(pre, key)?;
    let (_, post_obj) = row_leaf(post, key)?;
    let mut d = header(batch, k, op, pre)?;
    d.insert("key".into(), key.into());
    d.insert("pre".into(), pre_obj);
    d.insert("post".into(), post_obj);
    // ia: the pre nai: leaf (the new asset's id); vr: the cited intent.
    let aux = if op.starts_with("ia:") {
        Some("nai:".to_string())
    } else if op.starts_with("vr:") {
        let f: Vec<&str> = op.split(':').collect();
        Some(format!("int:{}:{}:", f.get(2)?, f.get(4)?))
    } else {
        None
    };
    if let Some(pfx) = aux {
        let i = pre.iter().position(|l| l.starts_with(&pfx))?;
        d.insert("aux".into(), pre[i].clone().into());
        d.insert("aux_proof".into(), proof_json(pre, i));
    }
    Some(BuiltProof {
        pred: "frame".into(),
        data: Value::Object(d),
    })
}

/// First row unit `k` changed that its op may not change.
pub fn frame_proof(batch: &Batch, k: usize, op: &str, pre: &[String]) -> Option<BuiltProof> {
    let post = batch.leaf_trace.get(k)?;
    if post.is_empty() || &obyte_merkle::root(post) != batch.trace.get(k)? {
        return None;
    }
    let (key, _, _) = frame::op_violation(op, pre, post)?;
    frame_claim(batch, k, op, pre, &key)
}

/// `fend` claim on row `key` of the end-of-height step: the posted last
/// unit's tree against the posted end-of-height tree (`wit_root_h`).
pub fn fend_claim(batch: &Batch, key: &str) -> Option<BuiltProof> {
    let n = batch.trace.len();
    let pre = batch.leaf_trace.get(n.checked_sub(1)?)?;
    let post = &batch.end_leaves;
    let (_, pre_obj) = row_leaf(pre, key)?;
    let (_, post_obj) = row_leaf(post, key)?;
    let mut d = serde_json::Map::new();
    // Not read by the AA (it takes both from the rollup): the mirror's
    // anchors.
    d.insert(
        "trace_root".into(),
        batch.checkpoint.trace_root.clone().into(),
    );
    d.insert("end_wit".into(), batch.checkpoint.wit_root.clone().into());
    d.insert("pre_wit".into(), batch.trace[n - 1].clone().into());
    d.insert("pre_proof".into(), proof_json(&batch.trace, n - 1));
    d.insert("key".into(), key.into());
    d.insert("pre".into(), pre_obj);
    d.insert("post".into(), post_obj);
    if let Some(t) = key.strip_prefix("bal:") {
        let mut p = t.split(':');
        let (a, x) = (p.next()?, p.next()?);
        d.insert("loan".into(), row_leaf(pre, &format!("loan:{a}:{x}:"))?.1);
        if x == "0" || x == "1" {
            let fam = if x == "0" { "vex" } else { "ob" };
            d.insert("bond".into(), row_leaf(pre, &format!("{fam}:{a}:"))?.1);
        }
    }
    Some(BuiltProof {
        pred: "fend".into(),
        data: Value::Object(d),
    })
}

/// First row the end-of-height step changed that the hooks may not.
pub fn fend_proof(batch: &Batch) -> Option<BuiltProof> {
    let n = batch.trace.len();
    let pre = batch.leaf_trace.get(n.checked_sub(1)?)?;
    let post = &batch.end_leaves;
    if pre.is_empty()
        || &obyte_merkle::root(pre) != batch.trace.get(n - 1)?
        || post.is_empty()
        || obyte_merkle::root(post) != batch.checkpoint.wit_root
    {
        return None;
    }
    let (key, _, _) = frame::end_violation(pre, post, batch.checkpoint.height)?;
    fend_claim(batch, &key)
}

/// Mirror of the frame AA's judgement on a claim (rows already proven by
/// the caller's `$get` mirror): `l0`/`l1` the proven rows, `aux` the
/// proven aux leaf (or "").
pub fn frame_is_fraud(op: &str, key: &str, l0: &str, l1: &str, aux: &str) -> Option<bool> {
    if !frame::key_ok(key) {
        return None;
    }
    if l0 == l1 || frame::exempt(key, l0, l1) {
        return Some(false);
    }
    // The AA reads ia:/vr: context from the aux leaf only.
    let ctx: Vec<String> = if aux.is_empty() {
        vec![]
    } else {
        vec![aux.to_string()]
    };
    frame::op_allows(op, key, &ctx).map(|ok| !ok)
}

/// Mirror of the fend AA: `rows` = the proven pre/post rows of `key` and
/// the proven `loan` / `bond` rows of the pre tree (as leaves).
pub fn fend_is_fraud(key: &str, rows: &[String], post: &[String], h: u64) -> Option<bool> {
    if !frame::key_ok(key) {
        return None;
    }
    let (l0, l1) = (frame::row_of(rows, key), frame::row_of(post, key));
    if l0 == l1 || frame::exempt(key, l0, l1) {
        return Some(false);
    }
    Some(!frame::end_allows(key, rows, post, h))
}
