//! Risk dispute fixtures: real signed batches (honest and tampered) with
//! the claims the risk dispute AA must accept or bounce.
//!
//! The same scenarios drive the Rust tests (through [`aa_verdict`], a line
//! by line mirror of the AA arms) and the on-chain E2E
//! (`obyte-local/test_dispute_risk_aa.js`, fed by the
//! `gen_risk_fixture` example), so the AA and the prover are checked
//! against one set of batches.

use crate::prove::{build_proof, BuiltProof};
use crate::prove_risk::{self, transfer_side_is_fraud};
use ed25519_dalek::SigningKey;
use minuend_dag::{genesis_id, sign_unit, unit_id, Op};
use minuend_exec::Engine;
use minuend_settle::Batch;
use minuend_state::obyte_merkle::{self, Proof};
use minuend_types::{account_id_from_pubkey, AccountId, AssetId, UnitId, COLLATERAL_ASSET};
use serde_json::{json, Value};

/// Account id of a test signing key.
pub fn acct_of(secret: &[u8; 32]) -> AccountId {
    let pk = SigningKey::from_bytes(secret).verifying_key().to_bytes();
    account_id_from_pubkey(&pk)
}

/// Signs a chain of ops on one engine; everything ingested is one batch
/// at height 1 (prev = genesis).
#[derive(Clone)]
pub struct Chain {
    pub eng: Engine,
    parent: UnitId,
    pub ids: Vec<UnitId>,
}

impl Default for Chain {
    fn default() -> Self {
        Self::new()
    }
}

impl Chain {
    pub fn new() -> Self {
        Self {
            eng: Engine::new(),
            parent: genesis_id(),
            ids: Vec::new(),
        }
    }
    /// Sign and ingest `op`; true when it applied.
    pub fn run(&mut self, op: Op, who: &[u8; 32]) -> bool {
        let u = sign_unit(vec![self.parent], op, who);
        let id = unit_id(&u);
        self.parent = id;
        self.ids.push(id);
        self.eng.ingest(u).expect("ingest");
        self.eng.unit_applied(&id) == Some(true)
    }
    /// Endorsed vault deposit (must apply).
    pub fn deposit(&mut self, who: &[u8; 32], asset: AssetId, amount: i128) {
        let aa = [self.ids.len() as u8 + 100; 32];
        self.eng.state.deposits_allowed.insert((aa, asset));
        assert!(self.run(
            Op::AssetDeposit {
                asset,
                account: acct_of(who),
                addr: "A".repeat(32),
                amount,
                aa_unit: aa,
            },
            who,
        ));
    }
    /// The batch of everything ingested so far.
    pub fn batch(&self) -> Batch {
        let mut eng = self.eng.clone();
        Batch::from_applied(&minuend_state::ChainState::new(), &mut eng, &self.ids).expect("batch")
    }
    /// Fresh replay engine at genesis with the same deposit endorsements.
    pub fn replay(&self) -> Engine {
        let mut e = Engine::new();
        e.state.deposits_allowed = self.eng.state.deposits_allowed.clone();
        e
    }
}

/// Rewrite the value field of row `pfx` in the posted leaves at `k` and
/// re-commit the trace (what a lying operator posts).
pub fn tamper(b: &mut Batch, k: usize, pfx: &str, value: &str) {
    for l in b.leaf_trace[k].iter_mut() {
        if let Some(t) = l.strip_prefix(pfx) {
            let rest: Vec<&str> = t.splitn(2, ':').collect();
            *l = match rest.get(1) {
                Some(r) => format!("{pfx}{value}:{r}"),
                None => format!("{pfx}{value}"),
            };
        }
    }
    b.leaf_trace[k].sort();
    b.trace[k] = obyte_merkle::root(&b.leaf_trace[k]);
    b.checkpoint.trace_root = obyte_merkle::root(&b.trace);
}

/// The rollup submit fields a batch commits.
pub fn submit_fields(b: &Batch) -> Value {
    let c = &b.checkpoint;
    json!({
        "trace_root": c.trace_root,
        "ops_root": c.ops_root,
        "units_root": c.units_root,
        "units_set_root": c.units_set_root,
        "unit_count": c.unit_count,
        "wit_root": c.wit_root,
        "wit_count": c.wit_count,
    })
}

/// One E2E step: submit `submit`, then post `pred` + `data`; `verdict`
/// says whether the AA must fail the height (else it bounces 'no fraud').
#[derive(Clone, Debug)]
pub struct Scenario {
    pub name: String,
    pub pred: String,
    pub verdict: bool,
    pub submit: Value,
    pub data: Value,
}

impl Scenario {
    fn new(name: &str, b: &Batch, p: BuiltProof, verdict: bool) -> Self {
        Self {
            name: name.into(),
            pred: p.pred,
            verdict,
            submit: submit_fields(b),
            data: p.data,
        }
    }
    pub fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "pred": self.pred,
            "verdict": self.verdict,
            "submit": self.submit,
            "data": self.data,
        })
    }
}

fn al() -> [u8; 32] {
    [1u8; 32]
}
fn bob() -> [u8; 32] {
    [2u8; 32]
}

fn bal_pfx(who: &[u8; 32], asset: u32) -> String {
    format!("bal:{}:{asset}:", hex::encode(acct_of(who).0))
}

/// k=0 deposit 5000 to al, k=1 transfer 1200 al -> bob (bob has no row).
pub fn transfer_chain() -> Chain {
    let mut c = Chain::new();
    c.deposit(&al(), COLLATERAL_ASSET, 5_000);
    assert!(c.run(
        Op::Transfer {
            from: acct_of(&al()),
            to: acct_of(&bob()),
            asset: COLLATERAL_ASSET,
            amount: 1_200,
        },
        &al(),
    ));
    c
}

/// k=0 issue a 25-digit native asset to al, k=1 move all of it to bob
/// (al's row is dropped, bob's is new).
pub fn big_transfer_chain() -> Chain {
    let mut c = Chain::new();
    let all = 10u128.pow(25);
    assert!(c.run(
        Op::IssueAsset {
            issuer: acct_of(&al()),
            symbol: minuend_types::symbol16("GOLD"),
            decimals: 18,
            max_supply: all,
            mintable: false,
            initial: all,
        },
        &al(),
    ));
    assert!(c.run(
        Op::Transfer {
            from: acct_of(&al()),
            to: acct_of(&bob()),
            asset: AssetId(2),
            amount: all as i128,
        },
        &al(),
    ));
    c
}

fn claim(b: &Batch, k: usize, from_side: bool) -> BuiltProof {
    prove_risk::transfer_claim(b, k, &b.ops[k], &b.leaf_trace[k - 1], from_side).expect("claim")
}

fn proven(c: &Chain, b: &Batch) -> BuiltProof {
    build_proof(b, &mut c.replay(), &[], 0).expect("liar batch must prove")
}

/// F1 scenarios: honest claims on both sides (absent pre row, dropped
/// post row, 25-digit amounts) bounce; a mis-credited receiver, an
/// undebited sender and a one-unit error at 25 digits are verdicts.
pub fn transfer_scenarios() -> Vec<Scenario> {
    let mut out = Vec::new();
    let c = transfer_chain();
    let b = c.batch();
    assert!(
        build_proof(&b, &mut c.replay(), &[], 0).is_none(),
        "honest batch"
    );
    out.push(Scenario::new(
        "F1 honest receiver (fresh row)",
        &b,
        claim(&b, 1, false),
        false,
    ));
    out.push(Scenario::new(
        "F1 honest sender",
        &b,
        claim(&b, 1, true),
        false,
    ));
    let mut liar = b.clone();
    tamper(&mut liar, 1, &bal_pfx(&bob(), 0), "1201");
    out.push(Scenario::new(
        "F1 receiver credited 1201",
        &liar,
        proven(&c, &liar),
        true,
    ));
    let mut liar = b.clone();
    tamper(&mut liar, 1, &bal_pfx(&al(), 0), "5000");
    out.push(Scenario::new(
        "F1 sender not debited",
        &liar,
        proven(&c, &liar),
        true,
    ));

    let c = big_transfer_chain();
    let b = c.batch();
    assert!(
        build_proof(&b, &mut c.replay(), &[], 0).is_none(),
        "honest big batch"
    );
    out.push(Scenario::new(
        "F1 honest 25-digit sender (row dropped)",
        &b,
        claim(&b, 1, true),
        false,
    ));
    let mut liar = b.clone();
    tamper(
        &mut liar,
        1,
        &bal_pfx(&bob(), 2),
        "9999999999999999999999999",
    );
    out.push(Scenario::new(
        "F1 25-digit receiver one unit short",
        &liar,
        proven(&c, &liar),
        true,
    ));
    out
}

/// Every risk scenario in E2E order.
pub fn risk_scenarios() -> Vec<Scenario> {
    transfer_scenarios()
}

// ---- Rust mirror of the AA arms --------------------------------------

fn proof_of(p: &Value) -> Option<Proof> {
    Some(Proof {
        root: p["root"].as_str()?.into(),
        siblings: p["siblings"]
            .as_array()?
            .iter()
            .map(|s| s.as_str().map(String::from))
            .collect::<Option<_>>()?,
        index: p["index"].as_u64()? as u32,
    })
}

fn member(l: &Value, p: &Value, root: &str) -> Option<(String, Proof)> {
    let (l, p) = (l.as_str()?.to_string(), proof_of(p)?);
    (obyte_merkle::verify(&l, &p) && p.root == root).then_some((l, p))
}

/// Mirror of the AA `$val` getter.
pub fn aa_val(o: &Value, pfx: &str, root: &str) -> Option<String> {
    if o.get("leaf").is_some() {
        let (l, _) = member(&o["leaf"], &o["proof"], root)?;
        return Some(l.strip_prefix(pfx)?.split(':').next()?.to_string());
    }
    let (l, lp) = member(&o["left"], &o["left_proof"], root)?;
    let (r, rp) = member(&o["right"], &o["right_proof"], root)?;
    (rp.index == lp.index + 1 && l.as_str() < pfx && pfx < r.as_str() && !r.starts_with(pfx))
        .then(|| "0".into())
}

/// Mirror of the AA's shared header on the parts a batch alone decides
/// (op and post wit membership in the committed trees, pre wit at k-1).
fn aa_header(d: &Value) -> Option<()> {
    let k = d["k"].as_u64()?;
    let (_, op) = member(&d["op"], &d["ops_proof"], d["ops_root"].as_str()?)?;
    let (_, post) = member(&d["post_wit"], &d["post_proof"], d["trace_root"].as_str()?)?;
    if op.index as u64 != k || post.index as u64 != k {
        return None;
    }
    if k > 0 {
        let (_, pre) = member(&d["pre_wit"], &d["pre_proof"], d["trace_root"].as_str()?)?;
        if pre.index as u64 != k - 1 {
            return None;
        }
    }
    Some(())
}

/// What the risk dispute AA does with `data` for `pred`: `Some(true)` a
/// verdict, `Some(false)` 'no fraud', `None` any other bounce.
pub fn aa_verdict(pred: &str, d: &Value) -> Option<bool> {
    aa_header(d)?;
    match pred {
        "transfer" => {
            let p: Vec<&str> = d["op"].as_str()?.split(':').collect();
            if p.len() != 5 || p[0] != "t" {
                return Some(false);
            }
            let from_side = match d["side"].as_str()? {
                "from" => true,
                "to" => false,
                _ => return None,
            };
            let pfx = format!("bal:{}:{}:", if from_side { p[1] } else { p[2] }, p[3]);
            let b0 = aa_val(&d["pre"], &pfx, d["pre_wit"].as_str()?)?;
            let b1 = aa_val(&d["post"], &pfx, d["post_wit"].as_str()?)?;
            transfer_side_is_fraud(&b0, p[4], &b1, from_side)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_risk_scenario_gets_its_expected_answer() {
        let all = risk_scenarios();
        assert!(all.iter().any(|s| s.verdict) && all.iter().any(|s| !s.verdict));
        for s in all {
            assert_eq!(aa_verdict(&s.pred, &s.data), Some(s.verdict), "{}", s.name);
            // E2E anchors pre wit through the trace, never a previous height.
            assert!(s.data["k"].as_u64().unwrap() > 0, "{}", s.name);
            assert!(
                s.submit["unit_count"].as_u64().unwrap() >= 2,
                "{}: empty proof arrays",
                s.name
            );
        }
    }

    #[test]
    fn honest_transfer_never_proves() {
        for c in [transfer_chain(), big_transfer_chain()] {
            assert!(build_proof(&c.batch(), &mut c.replay(), &[], 0).is_none());
        }
    }

    #[test]
    fn transfer_sides_and_absence_shapes() {
        let s = transfer_scenarios();
        assert!(
            s[0].data["pre"].get("left").is_some(),
            "bob had no row before"
        );
        assert_eq!(s[2].data["side"], "to");
        assert_eq!(s[3].data["side"], "from");
        assert!(
            s[4].data["post"].get("left").is_some(),
            "al's GOLD row was dropped"
        );
        assert_eq!(s[5].data["side"], "to");
    }
}
