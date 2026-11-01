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
    // H12: cp: reads npi:, fp: its gp:{id}: row (either may be absent).
    if let Some(gk) = gov_row(op) {
        d.insert("gov".into(), row_leaf(pre, &gk)?.1);
    }
    Some(BuiltProof {
        pred: "frame".into(),
        data: Value::Object(d),
    })
}

/// Governance row a `cp:` / `fp:` descriptor reads from the pre tree.
pub fn gov_row(op: &str) -> Option<String> {
    if op.starts_with("cp:") {
        Some("npi:".into())
    } else if let Some(r) = op.strip_prefix("fp:") {
        Some(format!("gp:{}:", r.split(':').nth(1)?))
    } else {
        None
    }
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
/// proven aux leaf (or ""), `gov` the proven governance row (or "").
pub fn frame_is_fraud(
    op: &str,
    key: &str,
    l0: &str,
    l1: &str,
    aux: &str,
    gov: &str,
) -> Option<bool> {
    if !frame::key_ok(key) {
        return None;
    }
    if l0 == l1 || frame::exempt(key, l0, l1) {
        return Some(false);
    }
    // The AA reads ia:/vr: context from the aux leaf only.
    let ctx: Vec<String> = [aux, gov]
        .iter()
        .filter(|l| !l.is_empty())
        .map(|l| l.to_string())
        .collect();
    frame::op_row_ok(op, key, l0, l1, &ctx).map(|ok| !ok)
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

/// `eval` (`bal:{a}:{x}:`) or `eint` (`pool:{x}:`, `int:{a}:{id}:`) claim
/// on row `key` of the end-of-height step (H11, values in the rows the
/// hooks may change), whether or not it is fraud.
pub fn eval_claim(batch: &Batch, key: &str) -> Option<BuiltProof> {
    let n = batch.trace.len();
    let pre = batch.leaf_trace.get(n.checked_sub(1)?)?;
    let post = &batch.end_leaves;
    let mut d = serde_json::Map::new();
    d.insert(
        "trace_root".into(),
        batch.checkpoint.trace_root.clone().into(),
    );
    d.insert("end_wit".into(), batch.checkpoint.wit_root.clone().into());
    d.insert("pre_wit".into(), batch.trace[n - 1].clone().into());
    d.insert("pre_proof".into(), proof_json(&batch.trace, n - 1));
    d.insert("key".into(), key.into());
    let mut put = |name: &str, leaves: &[String], pfx: &str| -> Option<()> {
        d.insert(name.into(), row_leaf(leaves, pfx)?.1);
        Some(())
    };
    let p: Vec<&str> = key.split(':').collect();
    let pred = match *p.first()? {
        "bal" => {
            let (a, x) = (*p.get(1)?, *p.get(2)?);
            let lk = format!("loan:{a}:{x}:");
            put("bal0", pre, key)?;
            put("bal1", post, key)?;
            put("loan0", pre, &lk)?;
            put("loan1", post, &lk)?;
            put("pool", pre, &format!("pool:{x}:"))?;
            if x == "0" || x == "1" {
                let fam = if x == "0" { "vex" } else { "ob" };
                put("bond", pre, &format!("{fam}:{a}:"))?;
            }
            "eval"
        }
        "pool" => {
            put("pool0", pre, key)?;
            put("pool1", post, key)?;
            "eint"
        }
        "int" => {
            let (a, id) = (*p.get(1)?, *p.get(2)?);
            put("int0", pre, key)?;
            put("int1", post, key)?;
            let base = frame::reduce_intent_base(batch.checkpoint.height);
            if let Some(t) = id.parse::<u128>().ok().and_then(|v| v.checked_sub(base)) {
                let tk = format!("tg:{a}:{t}:");
                put("tg0", pre, &tk)?;
                put("tg1", post, &tk)?;
                // tg:{a}:{t}:{below}:{kind}:{venue}:{market}:{qty}
                let g = frame::row_of(pre, &tk).to_string();
                let f: Vec<&str> = g.get(tk.len()..).unwrap_or("").split(':').collect();
                if f.len() == 5 {
                    put("ven", pre, &format!("ven:{a}:{}:", f[2]))?;
                    put("pos", pre, &format!("vpos:{a}:{}:{}:", f[2], f[3]))?;
                }
            }
            "eint"
        }
        _ => return None,
    };
    Some(BuiltProof {
        pred: pred.into(),
        data: Value::Object(d),
    })
}

/// First end-of-height row whose value the hooks could not have written.
pub fn eval_proof(batch: &Batch) -> Option<BuiltProof> {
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
    let key = minuend_settle::endval::end_value_violation(pre, post, batch.checkpoint.height)?;
    eval_claim(batch, &key)
}

/// H15 pool-book claim (`pflow` / `pfchain` on one pf row, `pfsum`
/// last / none / miss) on the end-of-height step, whether or not it is fraud.
pub fn pflow_claim(batch: &Batch, c: &minuend_settle::poolflow::PfClaim) -> Option<BuiltProof> {
    use minuend_settle::poolflow::{pf_key, PfClaim};
    let n = batch.trace.len();
    let pre = batch.leaf_trace.get(n.checked_sub(1)?)?;
    let post = &batch.end_leaves;
    let mut d = serde_json::Map::new();
    d.insert(
        "trace_root".into(),
        batch.checkpoint.trace_root.clone().into(),
    );
    d.insert("end_wit".into(), batch.checkpoint.wit_root.clone().into());
    d.insert("pre_wit".into(), batch.trace[n - 1].clone().into());
    d.insert("pre_proof".into(), proof_json(&batch.trace, n - 1));
    let at = |i: usize| -> Option<Value> {
        Some(serde_json::json!({"leaf": post.get(i)?, "proof": proof_json(post, i)}))
    };
    let put = |d: &mut serde_json::Map<String, Value>,
               name: &str,
               leaves: &[String],
               pfx: &str|
     -> Option<()> {
        d.insert(name.into(), row_leaf(leaves, pfx)?.1);
        Some(())
    };
    let pred = match c {
        PfClaim::Chain(i) => {
            pf_key(post.get(*i)?)?;
            d.insert("row".into(), at(*i)?);
            if *i > 0 {
                d.insert("prev".into(), at(*i - 1)?);
            }
            "pfchain"
        }
        PfClaim::Row(i) => {
            let (x, a) = pf_key(post.get(*i)?)?;
            d.insert("row".into(), at(*i)?);
            let lk = format!("loan:{a}:{x}:");
            put(&mut d, "loan0", pre, &lk)?;
            put(&mut d, "loan1", post, &lk)?;
            put(&mut d, "pool", pre, &format!("pool:{x}:"))?;
            "pflow"
        }
        PfClaim::Last(i) => {
            let (x, _) = pf_key(post.get(*i)?)?;
            let pk = format!("pool:{x}:");
            d.insert("mode".into(), "last".into());
            d.insert("key".into(), pk.clone().into());
            d.insert("row".into(), at(*i)?);
            d.insert("next".into(), at(*i + 1)?);
            put(&mut d, "pool0", pre, &pk)?;
            put(&mut d, "pool1", post, &pk)?;
            "pfsum"
        }
        PfClaim::None(x) => {
            let pk = format!("pool:{x}:");
            d.insert("mode".into(), "none".into());
            d.insert("key".into(), pk.clone().into());
            put(&mut d, "pf", post, &format!("pf:{x}:"))?;
            put(&mut d, "pool0", pre, &pk)?;
            put(&mut d, "pool1", post, &pk)?;
            "pfsum"
        }
        PfClaim::Miss(a, x) => {
            let lk = format!("loan:{a}:{x}:");
            d.insert("mode".into(), "miss".into());
            d.insert("key".into(), lk.clone().into());
            put(&mut d, "loan0", pre, &lk)?;
            put(&mut d, "loan1", post, &lk)?;
            put(&mut d, "pf", post, &format!("pf:{x}:{a}:"))?;
            "pfsum"
        }
    };
    Some(BuiltProof {
        pred: pred.into(),
        data: Value::Object(d),
    })
}

/// First pool-book violation of the end-of-height step (H15).
pub fn pflow_proof(batch: &Batch) -> Option<BuiltProof> {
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
    let c = minuend_settle::poolflow::violation(pre, post, batch.checkpoint.height)?;
    pflow_claim(batch, &c)
}
