//! Watcher fraud-proof builder: locates the first divergence between a
//! posted batch and a local replay, then emits the `proof.json` payload the
//! dispute AAs verify one-shot on-chain.
//!
//! The builder never talks to the network. The caller supplies the posted
//! [`Batch`] (already rebuilt from temp_data DA), a replay [`Engine`] at the
//! batch's prev state, and the inbox pairs `(unit_id_hex, force_ts)` with the
//! rollup's `submitted_at` for staleness comparison.

use minuend_exec::Engine;
use minuend_settle::Batch;
use minuend_state::obyte_merkle;

/// A fraud proof ready for `post_challenge.js --pred PRED --proof PATH`.
#[derive(Clone, Debug)]
pub struct BuiltProof {
    /// Dispute predicate name (`deposit`, `withdraw`, `reject`, `omit` go
    /// to minuend_dispute.aa; the risk predicates in
    /// [`crate::prove_risk::RISK_PREDS`] go to minuend_dispute_risk.aa;
    /// `health` is a walk: `data = {open, steps}`, see
    /// [`crate::prove_health`]).
    pub pred: String,
    /// Exact `trigger.data` supplement (merged with `height`/`pred` by the
    /// poster): `k`, `op`, proofs, leaves, roots the AA stale-checks.
    pub data: serde_json::Value,
}

pub(crate) fn proof_json(elements: &[String], index: usize) -> serde_json::Value {
    let p = obyte_merkle::proof(elements, index);
    serde_json::json!({"root": p.root, "siblings": p.siblings, "index": p.index})
}

fn index_of(elements: &[String], needle: &str) -> Option<usize> {
    elements.iter().position(|e| e == needle)
}

/// Locate the first divergence and build the on-chain proof.
///
/// Returns `None` when the batch replays cleanly (honest) or when the
/// divergence is not predicate-expressible (watcher stays print-only).
pub fn build_proof(
    batch: &Batch,
    replay: &mut Engine,
    inbox: &[(String, u64)],
    submit_ts: u64,
) -> Option<BuiltProof> {
    let n = batch.units.len();
    if n == 0 || batch.checkpoint.unit_ids.len() != n || batch.ops.len() != n {
        return None;
    }
    let unit_hexes: Vec<String> = batch
        .checkpoint
        .unit_ids
        .iter()
        .map(|id| hex::encode(id.0))
        .collect();
    // 1. P-omit: forced id older than the submit but missing from the batch.
    for (id, ts) in inbox {
        if *ts < submit_ts && !unit_hexes.iter().any(|u| u == id) {
            return omit_proof(batch, &unit_hexes, id);
        }
    }
    // 2+. Walk units: ingest one at a time, compare wit root + ops string.
    for k in 0..n {
        let pre_leaves = minuend_state::wit_leaves(&replay.state);
        if replay.ingest(batch.units[k].clone()).is_err() {
            return None;
        }
        // The predicates run against the POSTED descriptor and trace; the
        // honest pre-state comes from this replay.
        let op = batch.ops.get(k)?.clone();
        if op.starts_with("R:") {
            if let Some(p) = reject_proof(batch, k, &op, &pre_leaves) {
                return Some(p);
            }
        } else if op.starts_with("d:") {
            if let Some(p) = deposit_proof(batch, k, &op, &pre_leaves, true) {
                return Some(p);
            }
        } else if op.starts_with("w:") {
            if let Some(p) = deposit_proof(batch, k, &op, &pre_leaves, false) {
                return Some(p);
            }
        } else if let Some(p) = crate::prove_risk::risk_proof(batch, k, &op, &pre_leaves) {
            return Some(p);
        }
        // F4: the op's own books add up, but it left its account
        // unhealthy (walked over the posted post tree).
        if let Some(p) = crate::prove_health::health_proof(batch, k, &op, &pre_leaves) {
            return Some(p);
        }
        // H18: a liquidation whose target was healthy before it.
        if let Some(p) = crate::prove_health::liq_target_proof(batch, k, &op, &pre_leaves) {
            return Some(p);
        }
        // H19: an executor/oracle bond op wrote amounts it could not.
        if let Some(p) = crate::prove_bond::bond_proof(batch, k, &op, &pre_leaves) {
            return Some(p);
        }
        // H7: the op's rows add up, but the step changed another row.
        let pre = crate::prove_risk::posted_pre(batch, k, &pre_leaves);
        if let Some(p) = crate::prove_frame::frame_proof(batch, k, &op, &pre) {
            return Some(p);
        }
    }
    // F5: every unit checks out, but the end-of-height pass left an
    // account it should have netted.
    if let Some(p) = crate::prove_health::end_proof(batch) {
        return Some(p);
    }
    // H7: the end-of-height step changed a row no hook may change.
    if let Some(p) = crate::prove_frame::fend_proof(batch) {
        return Some(p);
    }
    // H11: a row the hooks may change holds a value they could not write.
    if let Some(p) = crate::prove_frame::eval_proof(batch) {
        return Some(p);
    }
    // H14: a user trigger fired that should not have, or did not that
    // should have.
    if let Some(p) = crate::prove_health::trig_proof(batch) {
        return Some(p);
    }
    // H15: a pool moved by other than what its loans paid at the end.
    crate::prove_frame::pflow_proof(batch)
}

/// P-reject: the posted trace shows a different witness root after a unit
/// the posted ops tree labels rejected (`R:`).
fn reject_proof(batch: &Batch, k: usize, op: &str, pre_leaves: &[String]) -> Option<BuiltProof> {
    let pre_wit = obyte_merkle::root(pre_leaves);
    let post_wit = batch.trace.get(k)?.clone();
    if post_wit == pre_wit {
        return None; // honest: a rejected unit changed nothing
    }
    let mut data = trace_roots(batch);
    let obj = data.as_object_mut()?;
    obj.extend(pre_wit_fields(batch, k, pre_leaves).as_object()?.clone());
    obj.insert("k".into(), k.into());
    obj.insert("op".into(), op.into());
    obj.insert("ops_proof".into(), proof_json(&batch.ops, k));
    obj.insert("post_wit".into(), post_wit.into());
    obj.insert("post_proof".into(), proof_json(&batch.trace, k));
    Some(BuiltProof {
        pred: "reject".into(),
        data,
    })
}

pub(crate) fn trace_roots(batch: &Batch) -> serde_json::Value {
    serde_json::json!({
        "trace_root": batch.checkpoint.trace_root,
        "ops_root": batch.checkpoint.ops_root,
        "units_root": batch.checkpoint.units_root,
        "units_set_root": batch.checkpoint.units_set_root,
    })
}

pub(crate) fn pre_wit_fields(batch: &Batch, k: usize, pre_leaves: &[String]) -> serde_json::Value {
    let pre_wit = obyte_merkle::root(pre_leaves);
    if k == 0 {
        serde_json::json!({"pre_wit": pre_wit})
    } else {
        let pre_proof = proof_json(&batch.trace, k - 1);
        serde_json::json!({"pre_wit": pre_wit, "pre_proof": pre_proof})
    }
}

/// The dispute AA's deposit/withdraw rule on one asset row, exactly as
/// the AA applies it to decimal strings. `pre` and `post` are the row
/// tails `{balance}:{W}` ("0:0" for an absent pre row). A deposit adds
/// the amount and keeps W; a withdrawal needs a row that covers it (never
/// negative), subtracts the amount and adds it to W. `None` when an
/// input is out of the AA's range (no verdict either way): the amount, W
/// or the balance magnitude non-canonical or above [`MAX_AA_DIGITS`]
/// digits.
///
/// [`MAX_AA_DIGITS`]: crate::prove_risk::MAX_AA_DIGITS
pub fn deposit_is_fraud(pre: &str, amount: &str, post: &str, is_deposit: bool) -> Option<bool> {
    use crate::prove_risk::aa_num;
    let (b0, w0) = pre.split_once(':')?;
    if b0.is_empty() {
        return None;
    }
    let neg = b0.starts_with('-');
    let mag = aa_num(if neg { &b0[1..] } else { b0 })? as i128;
    let bal0 = if neg { -mag } else { mag };
    let (a, w0) = (aa_num(amount)? as i128, aa_num(w0)? as i128);
    // A malformed post row (no W field) can never equal the expectation.
    let (b1, w1) = post.split_once(':').unwrap_or(("", ""));
    Some(if is_deposit {
        a == 0 || b1 != (bal0 + a).to_string() || w1 != w0.to_string()
    } else {
        a == 0 || bal0 < a || b1 != (bal0 - a).to_string() || w1 != (w0 + a).to_string()
    })
}

fn deposit_proof(
    batch: &Batch,
    k: usize,
    op: &str,
    pre_leaves: &[String],
    is_deposit: bool,
) -> Option<BuiltProof> {
    // Parse op: d:{acct}:{asset}:{amount} or w:{acct}:{asset}:{amount}:{nonce}.
    let parts: Vec<&str> = op.split(':').collect();
    if parts.len() < 4 {
        return None;
    }
    let acct_hex = parts[1].to_string();
    let asset: u32 = parts[2].parse().ok()?;
    let amount = parts[3];
    // Each asset has its own `bal:{acct}:{asset}:{balance}:{W}` leaf, so
    // the predicate only ever reads the one leaf the op touches (mirrors
    // the dispute AA arm).
    let key = format!("bal:{acct_hex}:{asset}:");
    // Fresh row: no pre leaf — pre balance is 0, and the AA takes the
    // pre_absent non-membership geometry over the sorted pre leaves.
    let pre_hit = pre_leaves.iter().find(|l| l.starts_with(&key)).cloned();
    let (pre_row, pre_absent_fields): (String, serde_json::Value) = match pre_hit.clone() {
        Some(pre_leaf) => (pre_leaf[key.len()..].to_string(), serde_json::json!({})),
        None => {
            let mut sorted = pre_leaves.to_vec();
            sorted.sort();
            let pos = sorted
                .iter()
                .position(|s| s.as_str() > key.as_str())
                .unwrap_or(sorted.len());
            let mut f = serde_json::json!({"pre_absent": true});
            let obj = f.as_object_mut()?;
            if pos > 0 && pos < sorted.len() {
                obj.insert("left".into(), sorted[pos - 1].clone().into());
                obj.insert("left_proof".into(), {
                    let p = obyte_merkle::proof(&sorted, pos - 1);
                    serde_json::json!({"root": p.root, "siblings": p.siblings, "index": p.index})
                });
                obj.insert("right".into(), sorted[pos].clone().into());
                obj.insert("right_proof".into(), {
                    let p = obyte_merkle::proof(&sorted, pos);
                    serde_json::json!({"root": p.root, "siblings": p.siblings, "index": p.index})
                });
            } else if !sorted.is_empty() {
                let i = if pos == 0 { 0 } else { sorted.len() - 1 };
                obj.insert("left".into(), sorted[i].clone().into());
                obj.insert("left_proof".into(), {
                    let p = obyte_merkle::proof(&sorted, i);
                    serde_json::json!({"root": p.root, "siblings": p.siblings, "index": p.index})
                });
            } else {
                return None;
            }
            ("0:0".to_string(), f)
        }
    };
    let posted_post: Vec<String> = batch.leaf_trace.get(k)?.clone();
    let liar_leaf = posted_post.iter().find(|l| l.starts_with(&key))?.clone();
    if !deposit_is_fraud(&pre_row, amount, &liar_leaf[key.len()..], is_deposit)? {
        return None; // honest leg (or out of the AA's range) — keep scanning
    }
    let mut roots = trace_roots(batch);
    let pre_fields = pre_wit_fields(batch, k, pre_leaves);
    let post_wit = batch.trace.get(k)?.clone();
    let ops_proof = proof_json(&batch.ops, k);
    let post_proof = proof_json(&batch.trace, k);
    let post_idx = index_of(&posted_post, &liar_leaf)?;
    let post_leaf_proof = {
        let p = obyte_merkle::proof(&posted_post, post_idx);
        serde_json::json!({"root": p.root, "siblings": p.siblings, "index": p.index})
    };
    roots
        .as_object_mut()?
        .extend(pre_fields.as_object()?.clone());
    roots
        .as_object_mut()?
        .extend(pre_absent_fields.as_object()?.clone());
    let mut data = roots;
    let obj = data.as_object_mut()?;
    obj.insert("k".into(), k.into());
    obj.insert("op".into(), op.into());
    obj.insert("ops_proof".into(), ops_proof);
    obj.insert("post_wit".into(), post_wit.into());
    obj.insert("post_proof".into(), post_proof);
    obj.insert("post_leaf".into(), liar_leaf.into());
    obj.insert("post_leaf_proof".into(), post_leaf_proof);
    if let Some(pre_leaf) = pre_hit {
        let pre_idx = index_of(pre_leaves, &pre_leaf)?;
        obj.insert("pre_leaf".into(), pre_leaf.into());
        obj.insert("pre_leaf_proof".into(), {
            let p = obyte_merkle::proof(pre_leaves, pre_idx);
            serde_json::json!({"root": p.root, "siblings": p.siblings, "index": p.index})
        });
    }
    Some(BuiltProof {
        pred: if is_deposit {
            "deposit".into()
        } else {
            "withdraw".into()
        },
        data,
    })
}

fn omit_proof(batch: &Batch, unit_hexes: &[String], id: &str) -> Option<BuiltProof> {
    let mut sorted = unit_hexes.to_vec();
    sorted.sort();
    let n = sorted.len();
    // Adjacent pair straddling id, or outside min/max.
    let mut data = trace_roots(batch);
    let obj = data.as_object_mut()?;
    obj.insert("unit_id".into(), id.into());
    // Find insertion point.
    let pos = sorted.iter().position(|s| s.as_str() > id).unwrap_or(n);
    if pos > 0 && pos < n {
        let li = pos - 1;
        let ri = pos;
        obj.insert("left".into(), sorted[li].clone().into());
        obj.insert("left_proof".into(), proof_json(&sorted, li));
        obj.insert("right".into(), sorted[ri].clone().into());
        obj.insert("right_proof".into(), proof_json(&sorted, ri));
    } else if pos == 0 {
        obj.insert("left".into(), sorted[0].clone().into());
        obj.insert("left_proof".into(), proof_json(&sorted, 0));
    } else {
        obj.insert("left".into(), sorted[n - 1].clone().into());
        obj.insert("left_proof".into(), proof_json(&sorted, n - 1));
    }
    Some(BuiltProof {
        pred: "omit".into(),
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use minuend_dag::{genesis_id, sign_unit, unit_id, Op};
    use minuend_types::{account_id_from_pubkey, AccountId};

    fn sk(n: u8) -> [u8; 32] {
        [n; 32]
    }
    fn acct_of(secret: &[u8; 32]) -> AccountId {
        let pk = SigningKey::from_bytes(secret).verifying_key().to_bytes();
        account_id_from_pubkey(&pk)
    }
    fn test_addr() -> String {
        "A".repeat(32)
    }

    /// Exact string math above Oscript's 15 significant digits: the old
    /// arm compared floats, so an off-by-one post balance of an 18-digit
    /// row passed as honest.
    #[test]
    fn deposit_rule_is_exact_beyond_15_digits() {
        let big = "123456789012345678";
        assert_eq!(
            deposit_is_fraud(&format!("{big}:5"), "1", "123456789012345679:5", true),
            Some(false)
        );
        assert_eq!(
            deposit_is_fraud(&format!("{big}:5"), "1", &format!("{big}:5"), true),
            Some(true)
        );
        // Carry across the 13-digit chunk boundary.
        assert_eq!(
            deposit_is_fraud("9999999999999:0", "1", "10000000000000:0", true),
            Some(false)
        );
        assert_eq!(
            deposit_is_fraud(&format!("{big}:5"), "1", "123456789012345677:6", false),
            Some(false)
        );
        assert_eq!(
            deposit_is_fraud(&format!("{big}:5"), "1", "123456789012345676:6", false),
            Some(true)
        );
        // 26 digits is the AA's range; 27 is out of it (no verdict).
        let d26 = "9".repeat(26);
        assert_eq!(
            deposit_is_fraud(&format!("{d26}:0"), &d26, &format!("0:{d26}"), false),
            Some(false)
        );
        assert_eq!(
            deposit_is_fraud(&format!("1{d26}:0"), "1", "x:0", true),
            None
        );
        assert_eq!(deposit_is_fraud("5:0", "01", "6:0", true), None);
    }

    /// W is judged too: a withdrawal that leaves W behind lets the vault
    /// pay less than the debit (or a deposit that bumps W lets it pay
    /// more); a withdrawal from a row that could not cover it, a zero
    /// amount and a negative row are never honest.
    #[test]
    fn deposit_rule_checks_w_and_cover() {
        assert_eq!(deposit_is_fraud("100:7", "40", "60:7", false), Some(true));
        assert_eq!(deposit_is_fraud("100:7", "40", "60:47", false), Some(false));
        assert_eq!(deposit_is_fraud("100:7", "40", "140:8", true), Some(true));
        assert_eq!(deposit_is_fraud("0:0", "40", "-40:40", false), Some(true));
        assert_eq!(deposit_is_fraud("100:0", "0", "100:0", true), Some(true));
        assert_eq!(
            deposit_is_fraud("-500:0", "200", "-300:0", true),
            Some(false)
        );
        assert_eq!(
            deposit_is_fraud("-500:0", "700", "200:0", true),
            Some(false)
        );
        assert_eq!(deposit_is_fraud("-500:0", "500", "0:0", true), Some(false));
        assert_eq!(
            deposit_is_fraud("-500:0", "100", "-400:1", false),
            Some(true)
        );
        assert_eq!(deposit_is_fraud("100:0", "1", "101", true), Some(true));
    }

    #[test]
    fn deposit_mismatch_builds_proof() {
        let secret = sk(7);
        let acct = acct_of(&secret);
        let g = genesis_id();
        let aa = [9u8; 32];
        let u = sign_unit(
            vec![g],
            Op::AssetDeposit {
                asset: minuend_types::COLLATERAL_ASSET,
                account: acct,
                addr: test_addr(),
                amount: 100,
                aa_unit: aa,
            },
            &secret,
        );
        let id = unit_id(&u);
        let mut eng = Engine::new();
        eng.state
            .deposits_allowed
            .insert((aa, minuend_types::COLLATERAL_ASSET));
        eng.ingest(u).unwrap();
        let prev = minuend_state::ChainState::new();
        let mut eng2 = eng.clone();
        let mut batch = Batch::from_applied(&prev, &mut eng2, &[id]).expect("batch");
        // Tamper the posted post leaf: balance stays 0 despite +100 deposit.
        if let Some(leaves) = batch.leaf_trace.get_mut(0) {
            for l in leaves.iter_mut() {
                if l.starts_with(&format!("bal:{}:0:", hex::encode(acct.0))) {
                    let parts: Vec<&str> = l.split(':').collect();
                    *l = format!("bal:{}:0:0:{}", parts[1], parts[4]);
                }
            }
        }
        let mut replay = Engine::new();
        let proof = build_proof(&batch, &mut replay, &[], 0).expect("proof");
        assert_eq!(proof.pred, "deposit");
    }

    #[test]
    fn omit_missing_forced_id_builds_proof() {
        // Batch with one honest deposit unit; the forced id is absent.
        let secret = sk(7);
        let acct = acct_of(&secret);
        let g = genesis_id();
        let aa = [9u8; 32];
        let u = sign_unit(
            vec![g],
            Op::AssetDeposit {
                asset: minuend_types::COLLATERAL_ASSET,
                account: acct,
                addr: test_addr(),
                amount: 100,
                aa_unit: aa,
            },
            &secret,
        );
        let id = unit_id(&u);
        let mut eng = Engine::new();
        eng.state
            .deposits_allowed
            .insert((aa, minuend_types::COLLATERAL_ASSET));
        eng.ingest(u).unwrap();
        let prev = minuend_state::ChainState::new();
        let mut eng2 = eng.clone();
        let batch = Batch::from_applied(&prev, &mut eng2, &[id]).expect("batch");
        let forced = hex::encode([0xabu8; 32]);
        let mut replay = Engine::new();
        let proof = build_proof(&batch, &mut replay, &[(forced.clone(), 0)], 999).expect("proof");
        assert_eq!(proof.pred, "omit");
        assert_eq!(
            proof.data.get("unit_id").and_then(|v| v.as_str()),
            Some(forced.as_str())
        );
    }

    #[test]
    fn honest_batch_builds_no_proof() {
        // Clean deposit batch, no inbox, untampered leaves: None.
        let secret = sk(7);
        let acct = acct_of(&secret);
        let g = genesis_id();
        let aa = [9u8; 32];
        let u = sign_unit(
            vec![g],
            Op::AssetDeposit {
                asset: minuend_types::COLLATERAL_ASSET,
                account: acct,
                addr: test_addr(),
                amount: 100,
                aa_unit: aa,
            },
            &secret,
        );
        let id = unit_id(&u);
        let mut eng = Engine::new();
        eng.state
            .deposits_allowed
            .insert((aa, minuend_types::COLLATERAL_ASSET));
        eng.ingest(u).unwrap();
        let prev = minuend_state::ChainState::new();
        let mut eng2 = eng.clone();
        let batch = Batch::from_applied(&prev, &mut eng2, &[id]).expect("batch");
        let mut replay = Engine::new();
        // Replay on a fresh engine at genesis prev root: the deposit
        // replays honestly, no divergence.
        replay
            .state
            .deposits_allowed
            .insert((aa, minuend_types::COLLATERAL_ASSET));
        assert!(build_proof(&batch, &mut replay, &[], 0).is_none());
    }
    /// A rejected op is labelled `R:` and never judged by the deposit arm:
    /// before the label an honest batch carrying an unbacked deposit
    /// (rejected, balance unchanged) looked like deposit fraud. A posted
    /// trace that moves the wit root after an `R:` unit is reject fraud.
    #[test]
    fn rejected_unit_is_labelled_and_only_reject_fraud_proves() {
        let secret = sk(7);
        let acct = acct_of(&secret);
        let u = sign_unit(
            vec![genesis_id()],
            Op::AssetDeposit {
                asset: minuend_types::COLLATERAL_ASSET,
                account: acct,
                addr: test_addr(),
                amount: 100,
                aa_unit: [9u8; 32],
            },
            &secret,
        );
        let id = unit_id(&u);
        let mut eng = Engine::new(); // no deposit endorsement: rejected
        eng.ingest(u).unwrap();
        assert_eq!(eng.unit_applied(&id), Some(false));
        let prev = minuend_state::ChainState::new();
        let batch = Batch::from_applied(&prev, &mut eng, &[id]).expect("batch");
        assert_eq!(batch.ops[0], format!("R:{}", hex::encode(id.0)));
        assert!(build_proof(&batch, &mut Engine::new(), &[], 0).is_none());
        let mut liar = batch.clone();
        liar.trace[0] = liar.checkpoint.ops_root.clone();
        let proof = build_proof(&liar, &mut Engine::new(), &[], 0).expect("proof");
        assert_eq!(proof.pred, "reject");
        assert_eq!(proof.data["op"], batch.ops[0].as_str());
        assert!(proof.data.get("pre_wit").is_some() && proof.data.get("post_proof").is_some());
    }
}
