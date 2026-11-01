//! Risk dispute fixtures: real signed batches (honest and tampered) with
//! the claims the risk dispute AA must accept or bounce.
//!
//! The same scenarios drive the Rust tests (through [`aa_verdict`], a line
//! by line mirror of the AA arms) and the on-chain E2E
//! (`obyte-local/test_dispute_risk_aa.js`, fed by the
//! `gen_risk_fixture` example), so the AA and the prover are checked
//! against one set of batches.

use crate::prove::{build_proof, BuiltProof};
use crate::prove_risk::{
    self, fld, issue_is_fraud, lend_is_fraud, lp_is_fraud, mint_is_fraud, transfer_side_is_fraud,
};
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

/// Signs a chain of ops on one engine. Units since the last [`Chain::seal`]
/// form the batch of the next height (prev = the sealed state).
#[derive(Clone)]
pub struct Chain {
    pub eng: Engine,
    /// Engine as of the last sealed height (the batch's prev state).
    pub base: Engine,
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
            base: Engine::new(),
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
        let aa =
            [(self.eng.state.height as u8).wrapping_mul(16) ^ (self.ids.len() as u8 + 100); 32];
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
    /// Commit the pending units as one height, then `empty` heights with
    /// no units; later units go to the batch after them.
    pub fn seal(&mut self, empty: u64) {
        if !self.ids.is_empty() {
            Batch::from_applied(&self.base.state, &mut self.eng, &self.ids).expect("seal");
        }
        for _ in 0..empty {
            let h = self.eng.state.height + 1;
            self.eng.commit_height(h);
        }
        self.base = self.eng.clone();
        self.ids.clear();
    }
    /// The batch of everything since the last seal.
    pub fn batch(&self) -> Batch {
        let mut eng = self.eng.clone();
        Batch::from_applied(&self.base.state, &mut eng, &self.ids).expect("batch")
    }
    /// Replay engine at the batch's prev state with every endorsement.
    pub fn replay(&self) -> Engine {
        let mut e = self.base.clone();
        e.state
            .deposits_allowed
            .extend(self.eng.state.deposits_allowed.iter().copied());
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
    /// Rollup height the claim must be judged at (interest depends on
    /// it); `None` when the claim does not read the height.
    pub height: Option<u64>,
    pub pred: String,
    pub verdict: bool,
    pub submit: Value,
    pub data: Value,
}

impl Scenario {
    fn new(name: &str, b: &Batch, p: BuiltProof, verdict: bool) -> Self {
        let height = matches!(p.pred.as_str(), "borrow" | "repay").then_some(b.checkpoint.height);
        Self {
            name: name.into(),
            height,
            pred: p.pred,
            verdict,
            submit: submit_fields(b),
            data: p.data,
        }
    }
    pub fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "height": self.height,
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

/// Relabel unit `k` as applied with its real descriptor (a liar that
/// applied an op the engine rejected) and re-commit the ops root.
pub fn relabel_applied(b: &mut Batch, k: usize) {
    let hex = hex::encode(b.checkpoint.unit_ids[k].0);
    b.ops[k] = minuend_settle::ops_element(&hex, &b.units[k].op);
    b.checkpoint.ops_root = obyte_merkle::root(&b.ops);
}

fn issue_op(mintable: bool) -> Op {
    Op::IssueAsset {
        issuer: acct_of(&al()),
        symbol: minuend_types::symbol16("GOLD"),
        decimals: 2,
        max_supply: 1_000,
        mintable,
        initial: 600,
    }
}

fn mint_op(amount: u128) -> Op {
    Op::Mint {
        issuer: acct_of(&al()),
        asset: AssetId(2),
        amount,
    }
}

/// k=0 deposit, k=1 issue GOLD (id 2, cap 1000, mintable, 600), k=2 mint
/// 300 (applied), k=3 mint 500 (rejected: past the cap).
pub fn supply_chain() -> Chain {
    let mut c = Chain::new();
    c.deposit(&al(), COLLATERAL_ASSET, 5_000);
    assert!(c.run(issue_op(true), &al()));
    assert!(c.run(mint_op(300), &al()));
    assert!(!c.run(mint_op(500), &al()));
    c
}

/// k=0 deposit, k=1 issue a fixed-supply GOLD, k=2 mint 100 (rejected).
pub fn fixed_supply_chain() -> Chain {
    let mut c = Chain::new();
    c.deposit(&al(), COLLATERAL_ASSET, 5_000);
    assert!(c.run(issue_op(false), &al()));
    assert!(!c.run(mint_op(100), &al()));
    c
}

fn supply_claim_at(b: &Batch, k: usize) -> BuiltProof {
    prove_risk::supply_claim(b, k, &b.ops[k], &b.leaf_trace[k - 1]).expect("claim")
}

/// F2 scenarios: honest issue and mint claims bounce; a posted issuance
/// bigger than declared, a mint that hides part of the new supply, a mint
/// of a fixed-supply asset and a mint past the cap are verdicts.
pub fn supply_scenarios() -> Vec<Scenario> {
    let mut out = Vec::new();
    let c = supply_chain();
    let b = c.batch();
    assert!(build_proof(&b, &mut c.replay(), &[], 0).is_none());
    out.push(Scenario::new(
        "F2 honest issue",
        &b,
        supply_claim_at(&b, 1),
        false,
    ));
    out.push(Scenario::new(
        "F2 honest mint",
        &b,
        supply_claim_at(&b, 2),
        false,
    ));
    let mut liar = b.clone();
    tamper(&mut liar, 1, "sup:2:", "700");
    out.push(Scenario::new(
        "F2 issue posts 700 of 600",
        &liar,
        proven(&c, &liar),
        true,
    ));
    let mut liar = b.clone();
    tamper(&mut liar, 2, "sup:2:", "800");
    out.push(Scenario::new(
        "F2 mint hides supply (800 not 900)",
        &liar,
        proven(&c, &liar),
        true,
    ));
    let mut liar = b.clone();
    relabel_applied(&mut liar, 3);
    tamper(&mut liar, 3, "sup:2:", "1400");
    out.push(Scenario::new(
        "F2 mint past the cap applied",
        &liar,
        proven(&c, &liar),
        true,
    ));
    let c = fixed_supply_chain();
    let mut liar = c.batch();
    relabel_applied(&mut liar, 2);
    tamper(&mut liar, 2, "sup:2:", "700");
    out.push(Scenario::new(
        "F2 fixed-supply asset minted",
        &liar,
        proven(&c, &liar),
        true,
    ));
    out
}

fn carol() -> [u8; 32] {
    [3u8; 32]
}

/// Height-1 setup, 20 empty heights, then one batch at height 22:
/// carol manages and funds an asset-0 pool (rate 1e-6 per height), al
/// borrowed 400_000_000 at height 1.
/// k=0 deposit, k=1 al borrows 100_000_000 (interest on 21 heights),
/// k=2 al repays 200_000_000, k=3 carol deposits 1_000_000_000 to the
/// pool, k=4 carol withdraws 500_000_000 shares, k=5 al borrows
/// 2_000_000_000 (rejected: past the credit limit).
pub fn lend_chain() -> Chain {
    let mut c = Chain::new();
    c.eng
        .state
        .prices
        .insert(COLLATERAL_ASSET, minuend_types::PRICE_SCALE as i64);
    c.deposit(&al(), COLLATERAL_ASSET, 1_000_000_000);
    c.deposit(&carol(), COLLATERAL_ASSET, 5_000_000_000);
    let (a_al, a_carol) = (acct_of(&al()), acct_of(&carol()));
    let a0 = COLLATERAL_ASSET;
    assert!(c.run(
        Op::CreatePool {
            creator: a_carol,
            asset: a0,
            rate: 1_000_000
        },
        &carol()
    ));
    assert!(c.run(
        Op::PoolDeposit {
            account: a_carol,
            asset: a0,
            amount: 3_000_000_000
        },
        &carol()
    ));
    assert!(c.run(
        Op::SetCreditLimit {
            manager: a_carol,
            asset: a0,
            borrower: a_al,
            limit: 1_000_000_000
        },
        &carol(),
    ));
    assert!(c.run(
        Op::Borrow {
            account: a_al,
            asset: a0,
            amount: 400_000_000
        },
        &al()
    ));
    c.seal(20);
    c.deposit(&carol(), COLLATERAL_ASSET, 7);
    assert!(c.run(
        Op::Borrow {
            account: a_al,
            asset: a0,
            amount: 100_000_000
        },
        &al()
    ));
    assert!(c.run(
        Op::Repay {
            account: a_al,
            asset: a0,
            amount: 200_000_000
        },
        &al()
    ));
    assert!(c.run(
        Op::PoolDeposit {
            account: a_carol,
            asset: a0,
            amount: 1_000_000_000
        },
        &carol()
    ));
    assert!(c.run(
        Op::PoolWithdraw {
            account: a_carol,
            asset: a0,
            shares: 500_000_000
        },
        &carol()
    ));
    assert!(!c.run(
        Op::Borrow {
            account: a_al,
            asset: a0,
            amount: 2_000_000_000
        },
        &al()
    ));
    c
}

fn loan_pfx() -> String {
    format!("loan:{}:0:", hex::encode(acct_of(&al()).0))
}

/// F3 scenarios (verdicts at height 22 first: a live height takes no
/// other batch): honest borrow/repay/pool deposit/pool withdraw claims
/// bounce; a borrow that skips the interest, a repay that books the
/// wrong pool cash, a borrow past the credit limit, an LP deposit that
/// mints extra shares and an LP withdrawal that pays out too much are
/// verdicts.
pub fn lend_scenarios() -> Vec<Scenario> {
    let mut out = Vec::new();
    let c = lend_chain();
    let b = c.batch();
    assert_eq!(b.checkpoint.height, 22);
    assert!(
        build_proof(&b, &mut c.replay(), &[], 0).is_none(),
        "honest lend batch"
    );
    let lend = |b: &Batch, k| {
        prove_risk::lend_claim(b, k, &b.ops[k], &b.leaf_trace[k - 1]).expect("claim")
    };
    let lp =
        |b: &Batch, k| prove_risk::lp_claim(b, k, &b.ops[k], &b.leaf_trace[k - 1]).expect("claim");
    // Borrow with the 21-height interest dropped from the loan.
    let mut liar = b.clone();
    let owed_without = 400_000_000u128 + 100_000_000;
    tamper(&mut liar, 1, &loan_pfx(), &owed_without.to_string());
    out.push(Scenario::new(
        "F3 borrow skips interest",
        &liar,
        proven(&c, &liar),
        true,
    ));
    let mut liar = b.clone();
    let cash: u128 = fld(
        &prove_risk::row_leaf(&b.leaf_trace[2], "pool:0:").unwrap().0,
        "pool:0:",
    )
    .parse()
    .unwrap();
    tamper(&mut liar, 2, "pool:0:", &(cash - 1).to_string());
    out.push(Scenario::new(
        "F3 repay books 1 less pool cash",
        &liar,
        proven(&c, &liar),
        true,
    ));
    let mut liar = b.clone();
    relabel_applied(&mut liar, 5);
    tamper(&mut liar, 5, &loan_pfx(), "2400000000");
    out.push(Scenario::new(
        "F3 borrow past the credit limit applied",
        &liar,
        proven(&c, &liar),
        true,
    ));
    // Honest claims at height 22 share one submission, after the
    // height-22 verdicts (each re-submits the frozen height).
    out.push(Scenario::new(
        "F3 honest borrow with interest",
        &b,
        lend(&b, 1),
        false,
    ));
    out.push(Scenario::new("F3 honest repay", &b, lend(&b, 2), false));
    out.push(Scenario::new("F3 honest LP deposit", &b, lp(&b, 3), false));
    out.push(Scenario::new("F3 honest LP withdraw", &b, lp(&b, 4), false));
    let lp_pfx = format!("lp:{}:0:", hex::encode(acct_of(&carol()).0));
    let held: u128 = fld(
        &prove_risk::row_leaf(&b.leaf_trace[3], &lp_pfx).unwrap().0,
        &lp_pfx,
    )
    .parse()
    .unwrap();
    let mut liar = b.clone();
    tamper(&mut liar, 3, &lp_pfx, &(held + 1_000).to_string());
    out.push(Scenario::new(
        "F3 LP deposit mints extra shares",
        &liar,
        proven(&c, &liar),
        true,
    ));
    let cash: u128 = fld(
        &prove_risk::row_leaf(&b.leaf_trace[4], "pool:0:").unwrap().0,
        "pool:0:",
    )
    .parse()
    .unwrap();
    let mut liar = b.clone();
    tamper(&mut liar, 4, "pool:0:", &(cash - 5).to_string());
    out.push(Scenario::new(
        "F3 LP withdraw pays out 5 extra",
        &liar,
        proven(&c, &liar),
        true,
    ));
    out
}

/// Every risk scenario in E2E order (heights of height-bound claims grow).
pub fn risk_scenarios() -> Vec<Scenario> {
    let mut all = transfer_scenarios();
    all.extend(supply_scenarios());
    all.extend(lend_scenarios());
    all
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

/// Mirror of the AA `$get` getter: the proven member leaf, or "" for a
/// proven absence.
pub fn aa_get(o: &Value, pfx: &str, root: &str) -> Option<String> {
    if o.get("leaf").is_some() {
        let (l, _) = member(&o["leaf"], &o["proof"], root)?;
        return l.starts_with(pfx).then_some(l);
    }
    let (l, lp) = member(&o["left"], &o["left_proof"], root)?;
    let (r, rp) = member(&o["right"], &o["right_proof"], root)?;
    (rp.index == lp.index + 1 && l.as_str() < pfx && pfx < r.as_str() && !r.starts_with(pfx))
        .then(String::new)
}

/// Mirror of `$get` + `$fld`.
pub fn aa_val(o: &Value, pfx: &str, root: &str) -> Option<String> {
    Some(fld(&aa_get(o, pfx, root)?, pfx))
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
    aa_verdict_at(pred, d, 1)
}

/// [`aa_verdict`] for a claim judged at rollup height `h`.
pub fn aa_verdict_at(pred: &str, d: &Value, h: u64) -> Option<bool> {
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
        "supply" => {
            let op = d["op"].as_str()?;
            let (pre_wit, post_wit) = (d["pre_wit"].as_str()?, d["post_wit"].as_str()?);
            if op.starts_with("ia:") {
                let nai = aa_get(&d["nai"], "nai:", pre_wit)?;
                if nai.is_empty() {
                    return None;
                }
                let id = fld(&nai, "nai:");
                let l1 = aa_get(&d["post"], &format!("sup:{id}:"), post_wit)?;
                issue_is_fraud(op, &id, &l1)
            } else if op.starts_with("mi:") {
                let pfx = format!("sup:{}:", op.split(':').nth(2)?);
                let l0 = aa_get(&d["pre"], &pfx, pre_wit)?;
                let l1 = aa_get(&d["post"], &pfx, post_wit)?;
                mint_is_fraud(op, &l0, &l1)
            } else {
                Some(false)
            }
        }
        "borrow" | "repay" | "lpin" | "lpout" => {
            let op = d["op"].as_str()?;
            let p: Vec<&str> = op.split(':').collect();
            let (acct, asset) = (*p.get(1)?, *p.get(2)?);
            let (pre_wit, post_wit) = (d["pre_wit"].as_str()?, d["post_wit"].as_str()?);
            let pool = format!("pool:{asset}:");
            let pool0 = aa_get(&d["pool0"], &pool, pre_wit)?;
            let pool1 = aa_get(&d["pool1"], &pool, post_wit)?;
            if pred == "borrow" || pred == "repay" {
                let loan = format!("loan:{acct}:{asset}:");
                let cl = format!("cl:{acct}:{asset}:");
                lend_is_fraud(
                    op,
                    h,
                    &pool0,
                    &aa_get(&d["loan0"], &loan, pre_wit)?,
                    &aa_get(&d["cl0"], &cl, pre_wit)?,
                    &pool1,
                    &aa_get(&d["loan1"], &loan, post_wit)?,
                )
            } else {
                let lp = format!("lp:{acct}:{asset}:");
                lp_is_fraud(
                    op,
                    d["q"].as_str()?,
                    &pool0,
                    &aa_get(&d["lp0"], &lp, pre_wit)?,
                    &pool1,
                    &aa_get(&d["lp1"], &lp, post_wit)?,
                )
            }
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
            let h = s.height.unwrap_or(1);
            assert_eq!(
                aa_verdict_at(&s.pred, &s.data, h),
                Some(s.verdict),
                "{}",
                s.name
            );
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
    fn supply_claims_name_the_right_rows() {
        let s = supply_scenarios();
        assert!(s[0].data["nai"]["leaf"] == "nai:2");
        assert!(s[0].data["post"]["leaf"]
            .as_str()
            .unwrap()
            .starts_with("sup:2:600:1000:1:"));
        assert!(s[1].data["pre"]["leaf"]
            .as_str()
            .unwrap()
            .starts_with("sup:2:600:"));
        for f in &s[2..] {
            assert_eq!(f.pred, "supply");
        }
        // Rejected over-cap mint: honest batches label it R: and never prove.
        let b = supply_chain().batch();
        assert!(b.ops[3].starts_with("R:"));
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
