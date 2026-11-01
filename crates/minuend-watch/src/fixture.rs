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
    venue_int_pfx, venue_is_fraud, vpost_is_fraud, vpost_pfxs,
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
        let height = matches!(
            p.pred.as_str(),
            "borrow"
                | "repay"
                | "health"
                | "fend"
                | "eval"
                | "eint"
                | "pflow"
                | "pfsum"
                | "liq"
                | "bond"
        )
        .then_some(b.checkpoint.height);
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
    lend_chain_at(1, 20)
}

/// Every amount of [`lend_chain`] times `m` ([`BIG`] puts the pool past
/// Oscript's 15 significant digits), `empty` heights between setup and
/// the batch.
pub fn lend_chain_at(m: i128, empty: u64) -> Chain {
    let mu = m as u128;
    let mut c = Chain::new();
    c.eng
        .state
        .prices
        .insert(COLLATERAL_ASSET, minuend_types::PRICE_SCALE as i64);
    c.deposit(&al(), COLLATERAL_ASSET, 1_000_000_000 * m);
    c.deposit(&carol(), COLLATERAL_ASSET, 5_000_000_000 * m);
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
            amount: 3_000_000_000 * m
        },
        &carol()
    ));
    assert!(c.run(
        Op::SetCreditLimit {
            manager: a_carol,
            asset: a0,
            borrower: a_al,
            limit: 1_000_000_000 * mu
        },
        &carol(),
    ));
    assert!(c.run(
        Op::Borrow {
            account: a_al,
            asset: a0,
            amount: 400_000_000 * m
        },
        &al()
    ));
    c.seal(empty);
    c.deposit(&carol(), COLLATERAL_ASSET, 7);
    assert!(c.run(
        Op::Borrow {
            account: a_al,
            asset: a0,
            amount: 100_000_000 * m
        },
        &al()
    ));
    assert!(c.run(
        Op::Repay {
            account: a_al,
            asset: a0,
            amount: 200_000_000 * m
        },
        &al()
    ));
    assert!(c.run(
        Op::PoolDeposit {
            account: a_carol,
            asset: a0,
            amount: 1_000_000_000 * m
        },
        &carol()
    ));
    assert!(c.run(
        Op::PoolWithdraw {
            account: a_carol,
            asset: a0,
            shares: 500_000_000 * mu
        },
        &carol()
    ));
    assert!(!c.run(
        Op::Borrow {
            account: a_al,
            asset: a0,
            amount: 2_000_000_000 * m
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

/// Rewrite the whole tail (`{balance}:{W}` …) of row `pfx` in the posted
/// leaves at `k` and re-commit the trace.
pub fn tamper_row(b: &mut Batch, k: usize, pfx: &str, tail: &str) {
    for l in b.leaf_trace[k].iter_mut() {
        if l.starts_with(pfx) {
            *l = format!("{pfx}{tail}");
        }
    }
    b.leaf_trace[k].sort();
    b.trace[k] = obyte_merkle::root(&b.leaf_trace[k]);
    b.checkpoint.trace_root = obyte_merkle::root(&b.trace);
}

/// Setup at height 1, 30 empty heights, then one batch at height 32:
/// asset 0 at $1 (weight 100%), carol funds a pool (rate 1e-6 per
/// height), al holds 1000 and borrowed 800 at height 1. k=0 carol
/// deposits 7, k=1 al withdraws 150 (healthy), k=2 al withdraws 900
/// (rejected: unhealthy), k=3 al transfers 100 to carol (healthy).
pub fn health_chain() -> Chain {
    health_chain_at(1, 30)
}

/// Every amount of [`health_chain`] times `m`, `empty` heights between
/// setup and the batch.
pub fn health_chain_at(m: i128, empty: u64) -> Chain {
    let mu = m as u128;
    let mut c = Chain::new();
    c.eng
        .state
        .prices
        .insert(COLLATERAL_ASSET, minuend_types::PRICE_SCALE as i64);
    let (a_al, a_carol) = (acct_of(&al()), acct_of(&carol()));
    let a0 = COLLATERAL_ASSET;
    c.deposit(&al(), a0, 1_000_000_000 * m);
    c.deposit(&carol(), a0, 5_000_000_000 * m);
    for (op, who) in [
        (
            Op::CreatePool {
                creator: a_carol,
                asset: a0,
                rate: 1_000_000,
            },
            carol(),
        ),
        (
            Op::PoolDeposit {
                account: a_carol,
                asset: a0,
                amount: 3_000_000_000 * m,
            },
            carol(),
        ),
        (
            Op::SetCreditLimit {
                manager: a_carol,
                asset: a0,
                borrower: a_al,
                limit: 1_000_000_000 * mu,
            },
            carol(),
        ),
        (
            Op::Borrow {
                account: a_al,
                asset: a0,
                amount: 800_000_000 * m,
            },
            al(),
        ),
    ] {
        assert!(c.run(op, &who));
    }
    c.seal(empty);
    c.deposit(&carol(), a0, 7);
    let w = |amount, nonce| Op::AssetWithdraw {
        account: a_al,
        asset: a0,
        amount,
        nonce,
    };
    assert!(c.run(w(150_000_000 * m, 1), &al()));
    assert!(!c.run(w(900_000_000 * m, 2), &al()));
    assert!(c.run(
        Op::Transfer {
            from: a_al,
            to: a_carol,
            asset: a0,
            amount: 100_000_000 * m
        },
        &al()
    ));
    c
}

/// F4 scenarios at height 32: a withdrawal the engine refused for
/// health, relabelled applied with its books right (balance and W), is a
/// verdict; the honest withdrawal and transfer walks bounce 'no fraud'.
pub fn health_scenarios() -> Vec<Scenario> {
    let mut out = Vec::new();
    let c = health_chain();
    let b = c.batch();
    assert_eq!(b.checkpoint.height, 32);
    assert!(
        build_proof(&b, &mut c.replay(), &[], 0).is_none(),
        "honest health batch"
    );
    let mut liar = b.clone();
    relabel_applied(&mut liar, 2);
    let pfx = bal_pfx(&al(), 0);
    // After k=1: 1000 + 800 - 150 = 1650 held, W 150.
    tamper_row(&mut liar, 2, &pfx, "750000000:1050000000");
    let p = proven(&c, &liar);
    assert_eq!(
        p.pred, "health",
        "the withdraw books add up: only health proves"
    );
    out.push(Scenario::new(
        "F4 withdrawal past the health line applied",
        &liar,
        p,
        true,
    ));
    let honest = |k: usize| {
        crate::prove_health::health_claim(&b, k, &b.ops[k], &b.leaf_trace[k - 1])
            .expect("claim")
            .0
    };
    out.push(Scenario::new(
        "F4 honest withdrawal walk",
        &b,
        honest(1),
        false,
    ));
    out.push(Scenario::new(
        "F4 honest transfer walk",
        &b,
        honest(3),
        false,
    ));
    out
}

/// Setup as [`health_chain`] (al: 1000 held + 800 borrowed at height 1),
/// 40 empty heights, then governance-like haircut of 60% on asset 0
/// (written into both engines: the batch's prev state carries it), and a
/// batch at height 42 with two deposits. The end-of-height pass finds al
/// at 1800 × 40% = 720 against 800 owed and nets the loan from al's own
/// asset-0 balance.
pub fn end_chain() -> Chain {
    let mut c = Chain::new();
    c.eng
        .state
        .prices
        .insert(COLLATERAL_ASSET, minuend_types::PRICE_SCALE as i64);
    let (a_al, a_carol) = (acct_of(&al()), acct_of(&carol()));
    let a0 = COLLATERAL_ASSET;
    c.deposit(&al(), a0, 1_000_000_000);
    c.deposit(&carol(), a0, 5_000_000_000);
    for (op, who) in [
        (
            Op::CreatePool {
                creator: a_carol,
                asset: a0,
                rate: 1_000_000,
            },
            carol(),
        ),
        (
            Op::PoolDeposit {
                account: a_carol,
                asset: a0,
                amount: 3_000_000_000,
            },
            carol(),
        ),
        (
            Op::SetCreditLimit {
                manager: a_carol,
                asset: a0,
                borrower: a_al,
                limit: 1_000_000_000,
            },
            carol(),
        ),
        (
            Op::Borrow {
                account: a_al,
                asset: a0,
                amount: 800_000_000,
            },
            al(),
        ),
    ] {
        assert!(c.run(op, &who));
    }
    c.seal(40);
    for e in [&mut c.eng, &mut c.base] {
        e.state.assets.get_mut(&a0).unwrap().haircut_bps = 6_000;
    }
    c.deposit(&carol(), a0, 7);
    c.deposit(&carol(), a0, 8);
    c
}

/// [`end_chain`] with a second borrower: bob also holds 1000 and borrows
/// 800 at height 1; 41 empty heights, so the batch is at height 43 (after
/// the F5 scenarios at 42, before the big lending ones at 44), and the
/// end-of-height pass nets BOTH loans: two adjacent pf:0: rows.
pub fn pf2_chain() -> Chain {
    let mut c = Chain::new();
    c.eng
        .state
        .prices
        .insert(COLLATERAL_ASSET, minuend_types::PRICE_SCALE as i64);
    let (a_al, a_bob, a_carol) = (acct_of(&al()), acct_of(&bob()), acct_of(&carol()));
    let a0 = COLLATERAL_ASSET;
    c.deposit(&al(), a0, 1_000_000_000);
    c.deposit(&bob(), a0, 1_000_000_000);
    c.deposit(&carol(), a0, 5_000_000_000);
    let mut ops = vec![
        (
            Op::CreatePool {
                creator: a_carol,
                asset: a0,
                rate: 1_000_000,
            },
            carol(),
        ),
        (
            Op::PoolDeposit {
                account: a_carol,
                asset: a0,
                amount: 3_000_000_000,
            },
            carol(),
        ),
    ];
    for (who, key) in [(a_al, al()), (a_bob, bob())] {
        ops.push((
            Op::SetCreditLimit {
                manager: a_carol,
                asset: a0,
                borrower: who,
                limit: 1_000_000_000,
            },
            carol(),
        ));
        ops.push((
            Op::Borrow {
                account: who,
                asset: a0,
                amount: 800_000_000,
            },
            key,
        ));
    }
    for (op, who) in ops {
        assert!(c.run(op, &who));
    }
    c.seal(41);
    for e in [&mut c.eng, &mut c.base] {
        e.state.assets.get_mut(&a0).unwrap().haircut_bps = 6_000;
    }
    c.deposit(&carol(), a0, 7);
    c.deposit(&carol(), a0, 8);
    c
}

/// H15 on [`pf2_chain`] (height 43, two netted loans): both rows (the
/// second one chained to the first) and the last row bounce; the second
/// row's sums restarted (and the pool booked with only the second
/// payment) is a verdict on that row.
pub fn pflow2_scenarios() -> Vec<Scenario> {
    use crate::prove_frame::pflow_claim;
    use minuend_settle::poolflow::{violation, PfClaim};
    let c = pf2_chain();
    let b = c.batch();
    let h = b.checkpoint.height;
    assert_eq!(h, 43);
    assert!(
        build_proof(&b, &mut c.replay(), &[], 0).is_none(),
        "honest pf2 batch"
    );
    let n = b.ops.len();
    let last = b.leaf_trace[n - 1].clone();
    let end = b.end_leaves.clone();
    let rows = pf_rows(&end, "0");
    assert_eq!(rows.len(), 2, "both loans netted");
    let at: Vec<usize> = end
        .iter()
        .enumerate()
        .filter(|(_, l)| l.starts_with("pf:0:"))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(at[1], at[0] + 1, "adjacent rows");
    let mut out = vec![
        Scenario::new(
            "H15 honest first of two pool-flow rows",
            &b,
            pflow_claim(&b, &PfClaim::Row(at[0])).unwrap(),
            false,
        ),
        Scenario::new(
            "H15 honest second pool-flow row",
            &b,
            pflow_claim(&b, &PfClaim::Row(at[1])).unwrap(),
            false,
        ),
        Scenario::new(
            "H15 honest first row's sums",
            &b,
            pflow_claim(&b, &PfClaim::Chain(at[0])).unwrap(),
            false,
        ),
        Scenario::new(
            "H15 honest second row's sums (chained)",
            &b,
            pflow_claim(&b, &PfClaim::Chain(at[1])).unwrap(),
            false,
        ),
        Scenario::new(
            "H15 honest last of two rows against the pool",
            &b,
            pflow_claim(&b, &PfClaim::Last(at[1])).unwrap(),
            false,
        ),
    ];
    let pk = "pool:0:";
    let p = minuend_settle::frame::row_of(&end, pk).to_string();
    let f: Vec<&str> = p[pk.len()..].split(':').collect();
    let (cash1, lent1): (u128, u128) = (f[0].parse().unwrap(), f[1].parse().unwrap());
    let mut liar = b.clone();
    let (r0, r1) = (rows[0].1, rows[1].1);
    liar.end_leaves
        .retain(|l| !l.starts_with("pf:0:") && !l.starts_with(pk));
    liar.end_leaves.push(format!(
        "{pk}{}:{}:{}",
        cash1 - r0[2],
        lent1 + r0[0] - r0[1],
        f[2..].join(":")
    ));
    liar.end_leaves.push(format!(
        "pf:0:{}:{}:{}:{}:{}:{}:{}",
        rows[0].0, r0[0], r0[1], r0[2], r0[0], r0[1], r0[2]
    ));
    liar.end_leaves.push(format!(
        "pf:0:{}:{}:{}:{}:{}:{}:{}",
        rows[1].0, r1[0], r1[1], r1[2], r1[0], r1[1], r1[2]
    ));
    liar.end_leaves.sort();
    liar.checkpoint.wit_root = obyte_merkle::root(&liar.end_leaves);
    liar.checkpoint.wit_count = liar.end_leaves.len() as u32;
    assert!(minuend_settle::frame::end_violation(&last, &liar.end_leaves, h).is_none());
    assert!(minuend_settle::endval::end_value_violation(&last, &liar.end_leaves, h).is_none());
    assert_eq!(
        violation(&last, &liar.end_leaves, h),
        Some(PfClaim::Chain(at[1]))
    );
    let pr = build_proof(&liar, &mut c.replay(), &[], 0).expect("pf2 liar");
    assert_eq!(pr.pred, "pfchain");
    out.push(Scenario::new(
        "H15 second row's sums restarted (first payment dropped from the pool)",
        &liar,
        pflow_claim(&liar, &PfClaim::Chain(at[1])).unwrap(),
        true,
    ));
    out
}

/// F5 scenarios at height 42: an end-of-height tree that claims a full
/// scan with no liquidation while al stays unhealthy with a nettable loan
/// is a verdict; al's walk in the honest tree (netted, healthy) bounces.
pub fn end_scenarios() -> Vec<Scenario> {
    use crate::prove_health::{end_claim, end_is_fraud};
    let c = end_chain();
    let b = c.batch();
    assert_eq!(b.checkpoint.height, 42);
    assert!(
        build_proof(&b, &mut c.replay(), &[], 0).is_none(),
        "honest end batch"
    );
    let acct = hex::encode(acct_of(&al()).0);
    let trg = prove_risk::row_leaf(&b.end_leaves, "trg:").unwrap().0;
    let g: Vec<&str> = trg.split(':').collect();
    assert!(g[4] != "0", "the honest pass netted: {trg}");
    // The liar skips the netting; one reports a full scan, the other
    // claims the pass was capped (nothing checked, 64 liquidations). The
    // pass nets every borrower, so neither count can hide it.
    let liar_with = |stats: minuend_state::TriggerStats| {
        let mut st = c.eng.state.clone();
        st.height = b.checkpoint.height;
        st.trigger_stats = stats;
        st.trigger_cursor = st.at_risk_accounts().last().copied();
        let mut liar = b.clone();
        liar.end_leaves = minuend_state::wit_leaves(&st);
        liar.checkpoint.wit_root = obyte_merkle::root(&liar.end_leaves);
        liar.checkpoint.wit_count = liar.end_leaves.len() as u32;
        let p = proven(&c, &liar);
        assert_eq!(p.pred, "health");
        let (_, w) = end_claim(&liar.end_leaves, 42, &acct).unwrap();
        assert_eq!(end_is_fraud(&liar.end_leaves, &w), Some(true));
        (liar, p)
    };
    let n = c.eng.state.at_risk_accounts().len() as u32;
    let (full, pf) = liar_with(minuend_state::TriggerStats {
        at_risk: n,
        checked: n,
        liquidations: 0,
        fired: 0,
    });
    let (capped, pc) = liar_with(minuend_state::TriggerStats {
        at_risk: n + 300,
        checked: 0,
        liquidations: 64,
        fired: 0,
    });
    let honest = end_claim(&b.end_leaves, 42, &acct).unwrap().0;
    vec![
        Scenario::new(
            "F5 unhealthy nettable loan left by the pass",
            &full,
            pf,
            true,
        ),
        Scenario::new(
            "F5 skipped netting behind a capped-pass report",
            &capped,
            pc,
            true,
        ),
        Scenario::new("F5 honest netted account walk", &b, honest, false),
    ]
}

/// Value of row `pfx` in the posted leaves at `k`.
fn row_val(b: &Batch, k: usize, pfx: &str) -> u128 {
    fld(&prove_risk::row_leaf(&b.leaf_trace[k], pfx).unwrap().0, pfx)
        .parse()
        .unwrap()
}

/// Scale of the big-value chains: pool cash, shares, loans and balances
/// land at 18-19 digits with no trailing zeros, past Oscript's 15
/// significant digits (a leaf field read as a number would come back
/// rounded). The engine's u128 share math (amount × shares) caps how
/// far the pool can go.
pub const BIG: i128 = 1_234_567_891;

/// F3 at 18-19 digits, batch at height 44: the honest borrow, repay and
/// LP deposit/withdraw claims bounce; one unit off in the low digits of
/// the loan, the pool cash or the LP shares is a verdict.
pub fn big_lend_scenarios() -> Vec<Scenario> {
    let mut out = Vec::new();
    let c = lend_chain_at(BIG, 42);
    let b = c.batch();
    assert_eq!(b.checkpoint.height, 44);
    assert!(
        build_proof(&b, &mut c.replay(), &[], 0).is_none(),
        "honest big lend batch"
    );
    assert!(row_val(&b, 3, "pool:0:") > 10u128.pow(18));
    let lend = |b: &Batch, k| {
        prove_risk::lend_claim(b, k, &b.ops[k], &b.leaf_trace[k - 1]).expect("claim")
    };
    let lp =
        |b: &Batch, k| prove_risk::lp_claim(b, k, &b.ops[k], &b.leaf_trace[k - 1]).expect("claim");
    let liar_at = |k: usize, pfx: &str, v: u128, pred: &str, name: &str| {
        let mut liar = b.clone();
        tamper(&mut liar, k, pfx, &v.to_string());
        let p = proven(&c, &liar);
        assert_eq!(p.pred, pred, "{name}");
        Scenario::new(name, &liar, p, true)
    };
    // Height-bound verdicts first (each re-submits the frozen height 44).
    let owed = row_val(&b, 1, &loan_pfx());
    out.push(liar_at(
        1,
        &loan_pfx(),
        owed - 1,
        "borrow",
        "F3 big borrow books 1 unit less debt",
    ));
    let cash = row_val(&b, 2, "pool:0:");
    out.push(liar_at(
        2,
        "pool:0:",
        cash - 1,
        "repay",
        "F3 big repay books 1 less pool cash",
    ));
    out.push(Scenario::new(
        "F3 big honest borrow with interest",
        &b,
        lend(&b, 1),
        false,
    ));
    out.push(Scenario::new("F3 big honest repay", &b, lend(&b, 2), false));
    out.push(Scenario::new(
        "F3 big honest LP deposit",
        &b,
        lp(&b, 3),
        false,
    ));
    out.push(Scenario::new(
        "F3 big honest LP withdraw",
        &b,
        lp(&b, 4),
        false,
    ));
    let lp_pfx = format!("lp:{}:0:", hex::encode(acct_of(&carol()).0));
    let held = row_val(&b, 3, &lp_pfx);
    out.push(liar_at(
        3,
        &lp_pfx,
        held + 1,
        "lpin",
        "F3 big LP deposit mints 1 extra share",
    ));
    let cash = row_val(&b, 4, "pool:0:");
    out.push(liar_at(
        4,
        "pool:0:",
        cash - 1,
        "lpout",
        "F3 big LP withdraw pays out 1 extra",
    ));
    out
}

/// F4 at 18-19 digits, batch at height 47: the refused withdrawal
/// relabelled applied is a verdict; the honest withdrawal and transfer
/// walks (bal: and loan: rows past 15 digits) bounce.
pub fn big_health_scenarios() -> Vec<Scenario> {
    let m = BIG as u128;
    let mut out = Vec::new();
    let c = health_chain_at(BIG, 45);
    let b = c.batch();
    assert_eq!(b.checkpoint.height, 47);
    assert!(
        build_proof(&b, &mut c.replay(), &[], 0).is_none(),
        "honest big health batch"
    );
    let mut liar = b.clone();
    relabel_applied(&mut liar, 2);
    tamper_row(
        &mut liar,
        2,
        &bal_pfx(&al(), 0),
        &format!("{}:{}", 750_000_000 * m, 1_050_000_000 * m),
    );
    let p = proven(&c, &liar);
    assert_eq!(p.pred, "health");
    out.push(Scenario::new(
        "F4 big withdrawal past the health line applied",
        &liar,
        p,
        true,
    ));
    let honest = |k: usize| {
        crate::prove_health::health_claim(&b, k, &b.ops[k], &b.leaf_trace[k - 1])
            .expect("claim")
            .0
    };
    out.push(Scenario::new(
        "F4 big honest withdrawal walk",
        &b,
        honest(1),
        false,
    ));
    out.push(Scenario::new(
        "F4 big honest transfer walk",
        &b,
        honest(3),
        false,
    ));
    out
}

fn exec_key() -> [u8; 32] {
    [7u8; 32]
}
fn exec2_key() -> [u8; 32] {
    [8u8; 32]
}

/// Intent size of [`venue_chain`]: 19 digits (u64; fills move an i64
/// position), past Oscript's 15 significant digits.
pub const VENUE_QTY: u64 = 9_123_456_789_012_345_678;

/// k=0 deposit the executor's bond, k=1 bond, k=2 al's buy intent 1
/// (venue 1, market 5, qty [`VENUE_QTY`], limit $100), k=3 a fill leaving
/// 678 of room (applied), then rejected reports: k=4 a fill of 679
/// (past the room), k=5 a fill above the limit, k=6 intent 1 cited for
/// venue 2, k=7 a missing intent 9; k=8 a balance refresh with no fill
/// (applied).
pub fn venue_chain() -> Chain {
    let mut c = Chain::new();
    let (ex, a_ex, a_al) = (exec_key(), acct_of(&exec_key()), acct_of(&al()));
    let bond = minuend_state::venue::EXECUTOR_MIN_BOND as i128;
    c.deposit(&ex, COLLATERAL_ASSET, bond);
    assert!(c.run(
        Op::BondExecutor {
            account: a_ex,
            amount: bond
        },
        &ex
    ));
    let px = 100 * minuend_types::PRICE_SCALE as i64;
    assert!(c.run(
        Op::SubmitIntent {
            account: a_al,
            id: 1,
            executor: a_ex,
            venue: 1,
            market: 5,
            buy: true,
            qty: VENUE_QTY,
            limit: px,
        },
        &al()
    ));
    let report = |venue, intent, fill_qty, fill_px| Op::VenueReport {
        executor: a_ex,
        account: a_al,
        venue,
        intent,
        fill_qty,
        fill_px,
        equity: 12_345_678_901_234_567_891,
        mm: 3_000_000,
    };
    assert!(c.run(report(1, 1, VENUE_QTY - 678, px), &ex));
    assert!(!c.run(report(1, 1, 679, px), &ex));
    assert!(!c.run(report(1, 1, 1, px + 1), &ex));
    assert!(!c.run(report(2, 1, 1, px), &ex));
    assert!(!c.run(report(1, 9, 1, px), &ex));
    assert!(c.run(report(1, 1, 0, 0), &ex));
    // k 9-13: a second executor takes over al's venue-1 account once the
    // first is unbonding, selling 1000 of the long (a takeover while the
    // first is active is rejected).
    let ex2 = exec2_key();
    let a_ex2 = acct_of(&ex2);
    c.deposit(&ex2, COLLATERAL_ASSET, bond);
    assert!(c.run(
        Op::BondExecutor {
            account: a_ex2,
            amount: bond
        },
        &ex2
    ));
    assert!(c.run(
        Op::SubmitIntent {
            account: a_al,
            id: 2,
            executor: a_ex2,
            venue: 1,
            market: 5,
            buy: false,
            qty: 5_000,
            limit: 1,
        },
        &al()
    ));
    let takeover = Op::VenueReport {
        executor: a_ex2,
        account: a_al,
        venue: 1,
        intent: 2,
        fill_qty: 1_000,
        fill_px: px,
        equity: 7,
        mm: 0,
    };
    assert!(
        !c.run(takeover.clone(), &ex2),
        "first executor still active"
    );
    assert!(c.run(Op::UnbondExecutor { account: a_ex }, &ex));
    assert!(c.run(takeover, &ex2));
    c
}

/// Index of the honest takeover report in [`venue_chain`].
pub const VENUE_TAKEOVER_K: usize = 14;

/// F6 scenarios: the honest fill and the honest refresh bounce; each
/// rejected report relabelled applied (fill one past the room at 19
/// digits, price above the buy limit, intent cited for another venue,
/// missing intent) is a verdict.
pub fn venue_scenarios() -> Vec<Scenario> {
    let mut out = Vec::new();
    let c = venue_chain();
    let b = c.batch();
    assert!(
        build_proof(&b, &mut c.replay(), &[], 0).is_none(),
        "honest venue batch"
    );
    let honest =
        |k: usize| prove_risk::venue_claim(&b, k, &b.ops[k], &b.leaf_trace[k - 1]).expect("claim");
    out.push(Scenario::new("F6 honest fill", &b, honest(3), false));
    out.push(Scenario::new("F6 honest refresh", &b, honest(8), false));
    for (k, name) in [
        (4, "F6 fill one past the intent's room applied"),
        (5, "F6 fill above the buy limit applied"),
        (6, "F6 report on another venue applied"),
        (7, "F6 report citing a missing intent applied"),
    ] {
        let mut liar = b.clone();
        relabel_applied(&mut liar, k);
        let p = proven(&c, &liar);
        assert_eq!(p.pred, "venue", "{name}");
        assert_eq!(p.data["k"], k, "{name}");
        out.push(Scenario::new(name, &liar, p, true));
    }
    // F6 post state (minuend_dispute_vpost.aa): the honest fill and
    // refresh bounce; a fill whose intent row keeps its old filled, a
    // refresh whose venue row carries other equity, and a fill by an
    // executor the posted pre state shows unbonding are verdicts.
    let vpost = |b: &Batch, k: usize| {
        prove_risk::vpost_claim(b, k, &b.ops[k], &b.leaf_trace[k - 1]).expect("vpost claim")
    };
    out.push(Scenario::new(
        "F6 post honest fill",
        &b,
        vpost(&b, 3),
        false,
    ));
    out.push(Scenario::new(
        "F6 post honest refresh",
        &b,
        vpost(&b, 8),
        false,
    ));
    let (int, vex, ven) = vpost_pfxs(&b.ops[3]).expect("vr op");
    let row = |b: &Batch, k: usize, pfx: &str| -> String {
        b.leaf_trace[k]
            .iter()
            .find(|l| l.starts_with(pfx))
            .expect("row")[pfx.len()..]
            .to_string()
    };
    {
        // filled stays at its pre value 0.
        let mut liar = b.clone();
        let tail = row(&liar, 3, &int);
        let kept = format!("{}0", &tail[..tail.rfind(':').unwrap() + 1]);
        tamper_row(&mut liar, 3, &int, &kept);
        let p = proven(&c, &liar);
        assert_eq!((p.pred.as_str(), p.data["k"].as_u64()), ("vpost", Some(3)));
        out.push(Scenario::new(
            "F6 post fill leaves filled unchanged",
            &liar,
            p,
            true,
        ));
    }
    {
        let mut liar = b.clone();
        let tail = row(&liar, 8, &ven);
        let f: Vec<&str> = tail.split(':').collect();
        tamper_row(&mut liar, 8, &ven, &format!("{}:1:{}:{}", f[0], f[2], f[3]));
        let p = proven(&c, &liar);
        assert_eq!((p.pred.as_str(), p.data["k"].as_u64()), ("vpost", Some(8)));
        out.push(Scenario::new(
            "F6 post refresh rewrites venue equity",
            &liar,
            p,
            true,
        ));
    }
    {
        // F6 takeover/position (minuend_dispute_vpos.aa): the fill's
        // position row books one unit less than the fill.
        let mut liar = b.clone();
        let (_, pos) =
            prove_risk::vpost_more_pfxs(&b.ops[3], &row_leaf_full(&b, 2, &int), "").unwrap();
        let tail = row(&liar, 3, &pos);
        let short = (tail.parse::<u128>().unwrap() - 1).to_string();
        tamper_row(&mut liar, 3, &pos, &short);
        let p = proven(&c, &liar);
        assert_eq!((p.pred.as_str(), p.data["k"].as_u64()), ("vpos", Some(3)));
        out.push(Scenario::new(
            "F6 position row one unit short of the fill",
            &liar,
            p,
            true,
        ));
    }
    {
        // Takeover: honest once the first executor is unbonding (sell
        // 1000 from the long); the posted pre state showing the first
        // executor still active makes the same takeover fraud.
        let k = VENUE_TAKEOVER_K;
        assert!(b.ops[k].starts_with("vr:"), "{}", b.ops[k]);
        let vpos = |b: &Batch, k: usize| {
            prove_risk::vpos_claim(b, k, &b.ops[k], &b.leaf_trace[k - 1]).expect("vpos claim")
        };
        out.push(Scenario::new(
            "F6 honest takeover from an unbonding executor",
            &b,
            vpos(&b, k),
            false,
        ));
        out.push(Scenario::new(
            "F6 post honest takeover from an unbonding executor",
            &b,
            vpost(&b, k),
            false,
        ));
        let mut liar = b.clone();
        let bond = row(&liar, k - 1, &vex_of(&exec_key()));
        tamper_row(
            &mut liar,
            k - 1,
            &vex_of(&exec_key()),
            &format!("{}:0", f0_of(&bond)),
        );
        let p = vpos(&liar, k);
        assert_eq!(aa_verdict(&p.pred, &p.data), Some(true));
        out.push(Scenario::new(
            "F6 takeover from an active executor",
            &liar,
            p,
            true,
        ));
    }
    {
        // The posted pre state of k=3 shows the executor unbonding.
        let mut liar = b.clone();
        let bond = row(&liar, 2, &vex);
        tamper_row(&mut liar, 2, &vex, &format!("{}:300", f0_of(&bond)));
        let p = vpost(&liar, 3);
        out.push(Scenario::new(
            "F6 post report by an unbonding executor",
            &liar,
            p,
            true,
        ));
    }
    out
}

fn vex_of(key: &[u8; 32]) -> String {
    format!("vex:{}:", hex::encode(acct_of(key).0))
}

/// The full `pfx` row at trace step `k`.
fn row_leaf_full(b: &Batch, k: usize, pfx: &str) -> String {
    b.leaf_trace[k]
        .iter()
        .find(|l| l.starts_with(pfx))
        .expect("row")
        .clone()
}

fn f0_of(s: &str) -> &str {
    s.split(':').next().unwrap_or("")
}

// ---- H7 frame rules -----------------------------------------------------

fn oracle_key(n: u8) -> [u8; 32] {
    [20 + n; 32]
}

/// Height of the [`frame_chain`] batch.
pub const FRAME_HEIGHT: u64 = 12;

/// Every op kind the frame rules name, and an end-of-height step that
/// runs every hook. Setup at height 1 (carol's asset-0 pool, al borrows,
/// an executor fill gives al a venue-1 market-5 long, three oracles
/// stake PERP, a second executor bonds), 10 empty heights, then (state
/// edited on both engines like [`end_chain`]: asset 0 at a 60% haircut
/// makes al liquidatable, the second executor and oracle B unbond at
/// height 12) the batch at height 12: k=0 deposit, k=1 bob pays carol
/// 100, k=2 oracle A reports 1.01, k=3 oracle A unstakes, k=4/5 al sets a
/// repay and a reduce trigger, k=6/7 sets and cancels a third, k=8/9
/// submits and cancels intent 7, k=10 bob liquidates 1000 of al's loan,
/// k=11 oracle C stakes. End of height: al's triggers fire (repay; a
/// reduce intent), netting, the second executor's and oracle B's bonds
/// come back.
pub fn frame_chain() -> Chain {
    let mut c = Chain::new();
    c.eng
        .state
        .prices
        .insert(COLLATERAL_ASSET, minuend_types::PRICE_SCALE as i64);
    let (a_al, a_bob, a_carol) = (acct_of(&al()), acct_of(&bob()), acct_of(&carol()));
    let (ex, ex2) = (exec_key(), exec2_key());
    let (a_ex, a_ex2) = (acct_of(&ex), acct_of(&ex2));
    let a0 = COLLATERAL_ASSET;
    let perp = minuend_types::PERP_ASSET_ID;
    let bond = minuend_state::venue::EXECUTOR_MIN_BOND as i128;
    c.deposit(&al(), a0, 1_000_000_000);
    c.deposit(&carol(), a0, 5_000_000_000);
    c.deposit(&bob(), a0, 1_000_000_000);
    c.deposit(&ex, a0, bond);
    c.deposit(&ex2, a0, bond);
    for n in 0..3 {
        c.deposit(
            &oracle_key(n),
            perp,
            minuend_types::ORACLE_BOND_PERP as i128,
        );
    }
    let px = 100 * minuend_types::PRICE_SCALE as i64;
    for (op, who) in [
        (
            Op::CreatePool {
                creator: a_carol,
                asset: a0,
                rate: 1_000_000,
            },
            carol(),
        ),
        (
            Op::PoolDeposit {
                account: a_carol,
                asset: a0,
                amount: 3_000_000_000,
            },
            carol(),
        ),
        (
            Op::SetCreditLimit {
                manager: a_carol,
                asset: a0,
                borrower: a_al,
                limit: 1_000_000_000,
            },
            carol(),
        ),
        (
            Op::Borrow {
                account: a_al,
                asset: a0,
                amount: 800_000_000,
            },
            al(),
        ),
        (
            Op::BondExecutor {
                account: a_ex,
                amount: bond,
            },
            ex,
        ),
        (
            Op::BondExecutor {
                account: a_ex2,
                amount: bond,
            },
            ex2,
        ),
        (
            Op::SubmitIntent {
                account: a_al,
                id: 1,
                executor: a_ex,
                venue: 1,
                market: 5,
                buy: true,
                qty: 1_000,
                limit: px,
            },
            al(),
        ),
        (
            Op::VenueReport {
                executor: a_ex,
                account: a_al,
                venue: 1,
                intent: 1,
                fill_qty: 1_000,
                fill_px: px,
                equity: 1_000_000,
                mm: 0,
            },
            ex,
        ),
        (
            Op::StakeOracle {
                account: acct_of(&oracle_key(0)),
            },
            oracle_key(0),
        ),
        (
            Op::StakeOracle {
                account: acct_of(&oracle_key(1)),
            },
            oracle_key(1),
        ),
    ] {
        assert!(c.run(op.clone(), &who), "{op:?}");
    }
    c.seal(10);
    let ob = acct_of(&oracle_key(1));
    for e in [&mut c.eng, &mut c.base] {
        e.state.assets.get_mut(&a0).unwrap().haircut_bps = 6_000;
        e.state.executors.get_mut(&a_ex2).unwrap().unlock = Some(FRAME_HEIGHT);
        e.state.oracle_unbonding.insert(ob, FRAME_HEIGHT);
    }
    c.deposit(&carol(), a0, 7);
    let trig = |id: u8, kind: u8, a: u32, b: u32, cc: u128| Op::SetTrigger {
        account: a_al,
        id,
        below_bps: 50_000,
        kind,
        a,
        b,
        c: cc,
    };
    let oa = acct_of(&oracle_key(0));
    for (op, who) in [
        (
            Op::Transfer {
                from: a_bob,
                to: a_carol,
                asset: a0,
                amount: 100,
            },
            bob(),
        ),
        (
            Op::ReportPrice {
                oracle: oa,
                asset: a0,
                price: 101_000_000,
            },
            oracle_key(0),
        ),
        (Op::UnstakeOracle { account: oa }, oracle_key(0)),
        (trig(1, 0, 0, 0, 1_000), al()),
        (trig(2, 1, 1, 5, 10), al()),
        (trig(3, 0, 0, 0, 5), al()),
        (
            Op::CancelTrigger {
                account: a_al,
                id: 3,
            },
            al(),
        ),
        (
            Op::SubmitIntent {
                account: a_al,
                id: 7,
                executor: a_ex,
                venue: 1,
                market: 5,
                buy: true,
                qty: 5,
                limit: px,
            },
            al(),
        ),
        (
            Op::CancelIntent {
                account: a_al,
                id: 7,
            },
            al(),
        ),
        (
            Op::Liquidate {
                caller: a_bob,
                target: a_al,
                debt_asset: a0,
                seize_asset: a0,
                max_repay: 1_000,
            },
            bob(),
        ),
        (
            Op::StakeOracle {
                account: acct_of(&oracle_key(2)),
            },
            oracle_key(2),
        ),
        // H14: a trigger al's ratio does not cross (below 1 bps).
        (
            Op::SetTrigger {
                account: a_al,
                id: 4,
                below_bps: 1,
                kind: 0,
                a: 0,
                b: 0,
                c: 5,
            },
            al(),
        ),
    ] {
        assert!(c.run(op.clone(), &who), "{op:?}");
    }
    c
}

/// Rewrite (or add, or with `None` drop) row `key` of the posted
/// end-of-height tree and re-commit `wit_root_h`.
pub fn tamper_end(b: &mut Batch, key: &str, leaf: Option<String>) {
    b.end_leaves.retain(|l| !l.starts_with(key));
    if let Some(l) = leaf {
        b.end_leaves.push(l);
    }
    b.end_leaves.sort();
    b.checkpoint.wit_root = obyte_merkle::root(&b.end_leaves);
    b.checkpoint.wit_count = b.end_leaves.len() as u32;
}

/// Rewrite (or add) row `key` of the posted leaves at `k` and re-commit
/// the trace.
pub fn tamper_leaf(b: &mut Batch, k: usize, key: &str, leaf: String) {
    b.leaf_trace[k].retain(|l| !l.starts_with(key));
    b.leaf_trace[k].push(leaf);
    b.leaf_trace[k].sort();
    b.trace[k] = obyte_merkle::root(&b.leaf_trace[k]);
    b.checkpoint.trace_root = obyte_merkle::root(&b.trace);
}

/// Rows of asset `x` as (account, [d0, d1, paid]) from a leaf list.
fn pf_rows(leaves: &[String], x: &str) -> Vec<(String, [u128; 3])> {
    use minuend_settle::poolflow::{pf_fields, pf_key};
    leaves
        .iter()
        .filter_map(|l| {
            let (lx, a) = pf_key(l)?;
            let f = pf_fields(l, &format!("pf:{lx}:{a}:"))?;
            (lx == x).then(|| (a, [f[0], f[1], f[2]]))
        })
        .collect()
}

/// Replace the end tree's pf rows of `x` with `rows` (sums recomputed)
/// and its pool row's cash / lent with the given values.
fn set_pf(b: &mut Batch, x: &str, rows: &[(String, [u128; 3])], cash: u128, lent: u128) {
    let pk = format!("pool:{x}:");
    let pool = b
        .end_leaves
        .iter()
        .find(|l| l.starts_with(&pk))
        .expect("pool")
        .clone();
    let f: Vec<&str> = pool[pk.len()..].split(':').collect();
    let pool = format!("{pk}{cash}:{lent}:{}", f[2..].join(":"));
    let fx = format!("pf:{x}:");
    b.end_leaves
        .retain(|l| !l.starts_with(&fx) && !l.starts_with(&pk));
    b.end_leaves.push(pool);
    let mut s = [0u128; 3];
    for (a, r) in rows {
        for i in 0..3 {
            s[i] += r[i];
        }
        b.end_leaves.push(format!(
            "pf:{x}:{a}:{}:{}:{}:{}:{}:{}",
            r[0], r[1], r[2], s[0], s[1], s[2]
        ));
    }
    b.end_leaves.sort();
    b.checkpoint.wit_root = obyte_merkle::root(&b.end_leaves);
    b.checkpoint.wit_count = b.end_leaves.len() as u32;
}

/// H15 scenarios on [`frame_chain`] (judged at [`FRAME_HEIGHT`]): the
/// netting and the repay trigger change loans of asset 0, so the end tree
/// carries pf:0: rows. Honest: every row (pflow), the last row against
/// the pool, and a changed loan's row present (pfsum miss) bounce.
/// Verdicts the frame and value rules cannot see: pool cash or lent
/// inflated by 1 (last), a row paying 1 more than its loan with every
/// sum and the pool following (row), a changed loan's row dropped with
/// the pool booked without it (miss), the rows dropped with the pool
/// still moved (none).
pub fn pflow_scenarios() -> Vec<Scenario> {
    use crate::prove_frame::pflow_claim;
    use minuend_settle::endval::end_value_violation;
    use minuend_settle::poolflow::{violation, PfClaim};
    let c = frame_chain();
    let b = c.batch();
    let h = b.checkpoint.height;
    let n = b.ops.len();
    let last = b.leaf_trace[n - 1].clone();
    let end = b.end_leaves.clone();
    let rows = pf_rows(&end, "0");
    assert!(!rows.is_empty(), "the end step repays asset-0 loans");
    assert_eq!(violation(&last, &end, h), None);
    let pk = "pool:0:";
    let pool_nums = |l: &[String]| -> (u128, u128) {
        let p = minuend_settle::frame::row_of(l, pk);
        let f: Vec<&str> = p[pk.len()..].split(':').collect();
        (f[0].parse().unwrap(), f[1].parse().unwrap())
    };
    let (cash0, lent0) = pool_nums(&last);
    let (cash1, lent1) = pool_nums(&end);
    let mut out = Vec::new();
    let idx = |l: &[String], a: &str| {
        l.iter()
            .position(|x| x.starts_with(&format!("pf:0:{a}:")))
            .unwrap()
    };
    for (a, _) in &rows {
        out.push(Scenario::new(
            &format!("H15 honest pool-flow row {}", &a[..6]),
            &b,
            pflow_claim(&b, &PfClaim::Row(idx(&end, a))).unwrap(),
            false,
        ));
    }
    let (al_a, _) = rows.last().unwrap().clone();
    out.push(Scenario::new(
        "H15 honest last row against the pool",
        &b,
        pflow_claim(&b, &PfClaim::Last(idx(&end, &al_a))).unwrap(),
        false,
    ));
    out.push(Scenario::new(
        "H15 honest changed loan has its row",
        &b,
        pflow_claim(&b, &PfClaim::Miss(rows[0].0.clone(), "0".into())).unwrap(),
        false,
    ));
    let mut lie = |name: &str, want: &dyn Fn(&[String]) -> PfClaim, edit: &dyn Fn(&mut Batch)| {
        let mut liar = b.clone();
        edit(&mut liar);
        assert!(
            minuend_settle::frame::end_violation(&last, &liar.end_leaves, h).is_none(),
            "{name}: the frame rule must not see it"
        );
        assert!(
            end_value_violation(&last, &liar.end_leaves, h).is_none(),
            "{name}: the value rules must not see it"
        );
        let w = want(&liar.end_leaves);
        assert_eq!(
            violation(&last, &liar.end_leaves, h),
            Some(w.clone()),
            "{name}"
        );
        let p = build_proof(&liar, &mut c.replay(), &[], 0).expect(name);
        assert!(p.pred == "pflow" || p.pred == "pfsum", "{name}: {}", p.pred);
        out.push(Scenario::new(
            name,
            &liar,
            pflow_claim(&liar, &w).unwrap(),
            true,
        ));
    };
    let last_of = |l: &[String]| {
        let i = l.iter().rposition(|x| x.starts_with("pf:0:")).unwrap();
        PfClaim::Last(i)
    };
    lie(
        "H15 pool cash inflated at the end of the height",
        &last_of,
        &|x: &mut Batch| set_pf(x, "0", &rows, cash1 + 1, lent1),
    );
    lie(
        "H15 pool lent inflated at the end of the height",
        &last_of,
        &|x: &mut Batch| set_pf(x, "0", &rows, cash1, lent1 + 1),
    );
    let first = rows[0].0.clone();
    lie(
        "H15 pool-flow row pays more than its loan",
        &|l: &[String]| PfClaim::Row(idx(l, &first)),
        &|x: &mut Batch| {
            let mut r = rows.clone();
            r[0].1[2] += 1;
            set_pf(x, "0", &r, cash1 + 1, lent1)
        },
    );
    let dropped = rows[0].clone();
    lie(
        "H15 changed loan booked without its pool-flow row",
        &|_: &[String]| PfClaim::Miss(dropped.0.clone(), "0".into()),
        &|x: &mut Batch| {
            let r = rows[1..].to_vec();
            let d = dropped.1;
            set_pf(x, "0", &r, cash1 - d[2], lent1 + d[0] - d[1])
        },
    );
    if cash1 != cash0 || lent1 != lent0 {
        lie(
            "H15 pool moved with no pool-flow rows",
            &|_: &[String]| PfClaim::None("0".into()),
            &|x: &mut Batch| set_pf(x, "0", &[], cash1, lent1),
        );
    }
    out
}

/// Purchase liquidation chain (H16). Asset 0 and PERP at $1; PERP made
/// collateral at a 50% haircut on both engines. Height 1: al deposits
/// 2000 PERP, carol funds an asset-0 pool (3000) and gives al a line, al
/// borrows 900 and pays it all to carol, bob deposits 500. 46 empty
/// heights, then the PERP haircut goes to 60% (al: 800 against ~900
/// owed) and the batch at height 48: bob buys 100 of al's debt for PERP
/// (105 PERP at the 5% bonus).
pub fn liq_chain() -> Chain {
    let mut c = Chain::new();
    let (a0, perp) = (COLLATERAL_ASSET, minuend_types::PERP_ASSET_ID);
    for e in [&mut c.eng, &mut c.base] {
        e.state.prices.insert(a0, minuend_types::PRICE_SCALE as i64);
        e.state
            .prices
            .insert(perp, minuend_types::PRICE_SCALE as i64);
        let p = e.state.assets.get_mut(&perp).unwrap();
        p.collateral = true;
        p.haircut_bps = 5_000;
    }
    let (a_al, a_bob, a_carol) = (acct_of(&al()), acct_of(&bob()), acct_of(&carol()));
    c.deposit(&al(), perp, 2_000);
    c.deposit(&carol(), a0, 5_000_000_000);
    c.deposit(&bob(), a0, 500_000_000);
    for (op, who) in [
        (
            Op::CreatePool {
                creator: a_carol,
                asset: a0,
                rate: 1_000_000,
            },
            carol(),
        ),
        (
            Op::PoolDeposit {
                account: a_carol,
                asset: a0,
                amount: 3_000_000_000,
            },
            carol(),
        ),
        (
            Op::SetCreditLimit {
                manager: a_carol,
                asset: a0,
                borrower: a_al,
                limit: 2_000_000_000,
            },
            carol(),
        ),
        (
            Op::Borrow {
                account: a_al,
                asset: a0,
                amount: 900_000_000,
            },
            al(),
        ),
        (
            Op::Transfer {
                from: a_al,
                to: a_carol,
                asset: a0,
                amount: 900_000_000,
            },
            al(),
        ),
    ] {
        assert!(c.run(op, &who));
    }
    c.seal(46);
    for e in [&mut c.eng, &mut c.base] {
        e.state.assets.get_mut(&perp).unwrap().haircut_bps = 6_000;
    }
    assert!(c.eng.state.liquidatable(a_al));
    // A unit first so the liquidation is not at k = 0.
    c.deposit(&carol(), a0, 9);
    assert!(c.run(
        Op::Liquidate {
            caller: a_bob,
            target: a_al,
            debt_asset: a0,
            seize_asset: perp,
            max_repay: 100_000_000,
        },
        &bob(),
    ));
    c
}

/// Liar copy of `b` with row `key` of the post tree at `k` rewritten by
/// `f` (the field after the key, as a number).
fn bump_row(b: &Batch, k: usize, key: &str, field: usize, d: i128) -> Batch {
    let mut liar = b.clone();
    let l = minuend_settle::frame::row_of(&liar.leaf_trace[k], key).to_string();
    let mut f: Vec<String> = l[key.len()..].split(':').map(String::from).collect();
    let v: i128 = f[field].parse().unwrap();
    f[field] = (v + d).to_string();
    tamper_leaf(&mut liar, k, key, format!("{key}{}", f.join(":")));
    liar
}

/// H16 scenarios. Netting on [`frame_chain`] (k = 10, bob nets 1000 of
/// al's loan at FRAME_HEIGHT): the books and the balances bounce; the
/// pool cash one high (liq) and bob's reward one high (liqx) are
/// verdicts. Purchase on [`liq_chain`] (height 48): books and balances
/// bounce; bob credited one PERP more than al lost (liqx) and the pool
/// lent one high (liq) are verdicts.
pub fn liq_net_scenarios() -> Vec<Scenario> {
    liq_scenarios_on(frame_chain(), "netting")
}

/// The purchase half of [`liq_net_scenarios`] (height 48).
pub fn liq_buy_scenarios() -> Vec<Scenario> {
    liq_scenarios_on(liq_chain(), "purchase")
}

fn liq_scenarios_on(c: Chain, tag: &str) -> Vec<Scenario> {
    use crate::prove_liq::{liq_claim, liq_proof};
    let mut out = Vec::new();
    {
        let b = c.batch();
        let k = b
            .ops
            .iter()
            .position(|o| o.starts_with("L:"))
            .expect("an L: op");
        assert!(k > 0);
        let op = b.ops[k].clone();
        let pre = b.leaf_trace[k - 1].clone();
        assert!(
            liq_proof(&b, k, &op, &pre).is_none(),
            "honest {tag} liquidation"
        );
        let preds: &[&str] = if tag == "netting" {
            &["liq", "liqx", "liqp"]
        } else {
            &["liq", "liqp", "liqs", "liqv"]
        };
        for pred in preds {
            out.push(Scenario::new(
                &format!("H16 honest {tag} liquidation ({pred})"),
                &b,
                liq_claim(&b, k, &op, &pre, pred).unwrap(),
                false,
            ));
        }
        // H18: the target was unhealthy before the op (honest: bounce).
        let (p, w) = crate::prove_health::liq_target_claim(&b, k, &op, &pre).unwrap();
        assert!(w.unhealthy(), "honest {tag} target");
        out.push(Scenario::new(
            &format!("H18 honest {tag} liquidation of an unhealthy target"),
            &b,
            p,
            false,
        ));
        let (cl, tg, d, s, _) = crate::prove_liq::liq_fields(&op).unwrap();
        let (cl, tg, d, s) = (cl.to_string(), tg.to_string(), d.to_string(), s.to_string());
        if tag == "purchase" {
            // H18 lie: the pre tree at k still holds PERP's 50% haircut, so
            // al (1000 PERP of collateral against ~900 owed) was healthy
            // and the purchase took collateral from a healthy account.
            let ak = format!("ast:{s}:");
            let row = minuend_settle::frame::row_of(&b.leaf_trace[k - 1], &ak).to_string();
            let f: Vec<&str> = row[ak.len()..].split(':').collect();
            assert_eq!(f[1], "4000", "PERP weight at 60% haircut");
            let mut liar = b.clone();
            tamper_leaf(&mut liar, k - 1, &ak, format!("{ak}{}:5000", f[0]));
            let lpre = liar.leaf_trace[k - 1].clone();
            let p = crate::prove_health::liq_target_proof(&liar, k, &op, &lpre)
                .expect("H18 healthy target");
            assert_eq!(p.pred, "health");
            out.push(Scenario::new(
                &format!("H18 {tag} liquidation of a healthy target"),
                &liar,
                p,
                true,
            ));
        }
        let pk = format!("pool:{d}:");
        // (name, expected pred, row, field, delta)
        let lies: Vec<(String, &str, String, usize, i128)> = if tag == "netting" {
            vec![
                (format!("H16 {tag}: pool cash one high"), "liq", pk, 0, 1),
                (
                    format!("H16 {tag}: target debited one more"),
                    "liqx",
                    format!("bal:{tg}:{d}:"),
                    0,
                    -1,
                ),
                (
                    format!("H16 {tag}: liquidator reward one more"),
                    "liqp",
                    format!("bal:{cl}:{d}:"),
                    0,
                    1,
                ),
            ]
        } else {
            vec![
                (format!("H16 {tag}: pool lent one high"), "liq", pk, 1, 1),
                (
                    format!("H16 {tag}: liquidator paid one less"),
                    "liqp",
                    format!("bal:{cl}:{d}:"),
                    0,
                    1,
                ),
                (
                    format!("H16 {tag}: liquidator credited one more"),
                    "liqs",
                    format!("bal:{cl}:{s}:"),
                    0,
                    1,
                ),
            ]
        };
        for (name, pred, key, field, delta) in lies {
            let liar = bump_row(&b, k, &key, field, delta);
            assert!(
                minuend_settle::frame::op_violation(
                    &op,
                    &liar.leaf_trace[k - 1],
                    &liar.leaf_trace[k]
                )
                .is_none(),
                "{name}: the frame rule must not see it"
            );
            let p = liq_proof(&liar, k, &op, &pre).expect(&name);
            assert_eq!(p.pred, pred, "{name}");
            out.push(Scenario::new(&name, &liar, p, true));
        }
        if tag == "purchase" {
            // H20: one more PERP moves from al to bob. The transfer adds up
            // (liqs bounces) but 105 PERP is what 100 of debt buys at $1
            // with the 5% bonus, so only the price check sees it.
            let name = format!("H20 {tag}: one more PERP seized than the price gives");
            let liar = bump_row(&b, k, &format!("bal:{tg}:{s}:"), 0, -1);
            let liar = bump_row(&liar, k, &format!("bal:{cl}:{s}:"), 0, 1);
            assert!(minuend_settle::frame::op_violation(
                &op,
                &liar.leaf_trace[k - 1],
                &liar.leaf_trace[k]
            )
            .is_none());
            let w = crate::prove_liq::liq_rows(&op, &pre, &liar.leaf_trace[k]).unwrap();
            assert_eq!(crate::prove_liq::liq_seize_is_fraud(&op, &w), Some(false));
            let p = liq_proof(&liar, k, &op, &pre).expect(&name);
            assert_eq!(p.pred, "liqv", "{name}");
            out.push(Scenario::new(&name, &liar, p, true));
            out.extend(liq_shrink_scenarios(&b, k, &op));
        }
    }
    out
}

/// H20 shrink: al's pre PERP is cut to half of the F units the debt buys,
/// so the engine takes all of it and repays floor(want × have / F) (the
/// pool cash grows by that and the loan keeps the rest, so want is
/// unchanged). That step bounces; one more repaid (cash + 1, loan − 1) is
/// the verdict, which only the remainder-checked q2 hint sees.
fn liq_shrink_scenarios(b: &Batch, k: usize, op: &str) -> Vec<Scenario> {
    use crate::prove_liq::{liq_claim, liq_rows, liq_value};
    let (_, tg, d, s, max) = crate::prove_liq::liq_fields(op).unwrap();
    let max: u128 = max.parse().unwrap();
    let first = |leaves: &[String], key: &str| -> u128 {
        let l = minuend_settle::frame::row_of(leaves, key);
        l[key.len()..].split(':').next().unwrap().parse().unwrap()
    };
    let set = |liar: &mut Batch, i: usize, key: &str, v: u128| {
        let l = minuend_settle::frame::row_of(&liar.leaf_trace[i], key).to_string();
        let mut f: Vec<String> = l[key.len()..].split(':').map(String::from).collect();
        f[0] = v.to_string();
        tamper_leaf(liar, i, key, format!("{key}{}", f.join(":")));
    };
    let (tk, pk, lk) = (
        format!("bal:{tg}:{s}:"),
        format!("pool:{d}:"),
        format!("loan:{tg}:{d}:"),
    );
    let (pre, post) = (&b.leaf_trace[k - 1], &b.leaf_trace[k]);
    let w = liq_rows(op, pre, post).unwrap();
    let f: u128 = liq_value(op, &w).unwrap().1.unwrap().f.parse().unwrap();
    let cash0 = first(pre, &pk);
    let r = first(post, &pk) - cash0;
    let d1 = first(post, &lk);
    let want = max.min(d1 + r);
    let have = f / 2;
    let rq = want * have / f;
    assert!(rq > 0 && rq < r, "a real shrink");
    let mut out = Vec::new();
    for (name, extra, verdict) in [
        // The verdict first: it frees its height for the honest batch (the
        // E2E stays under 50 heights).
        (
            "H20 purchase shrink: one more repaid than the collateral covers",
            1,
            true,
        ),
        (
            "H20 honest purchase shrink: al holds half the price",
            0,
            false,
        ),
    ] {
        let mut liar = b.clone();
        set(&mut liar, k - 1, &tk, have);
        set(&mut liar, k, &tk, 0);
        set(&mut liar, k, &pk, cash0 + rq + extra);
        set(&mut liar, k, &lk, d1 + r - rq - extra);
        let lpre = liar.leaf_trace[k - 1].clone();
        let w = liq_rows(op, &lpre, &liar.leaf_trace[k]).unwrap();
        let (fraud, hs) = liq_value(op, &w).unwrap();
        assert_eq!(fraud, verdict, "{name}");
        assert_eq!(hs.unwrap().q2, rq.to_string(), "{name}");
        let p = liq_claim(&liar, k, op, &lpre, "liqv").unwrap();
        out.push(Scenario::new(name, &liar, p, verdict));
    }
    out
}

/// H19 scenarios on [`frame_chain`] (judged at [`FRAME_HEIGHT`]): every
/// bond op there (k > 0) bounces honest; the oracle stake booking a bond
/// one PERP bigger than it took, and the oracle unstake moving the unlock
/// one height later, are verdicts the frame rule cannot see.
pub fn bond_scenarios() -> Vec<Scenario> {
    use crate::prove_bond::{bond_claim, bond_keys, bond_proof};
    let c = frame_chain();
    let b = c.batch();
    let mut out = Vec::new();
    let mut lies = Vec::new();
    for k in 1..b.ops.len() {
        let op = b.ops[k].clone();
        let Some((ty, _, _, rk, _)) = bond_keys(&op) else {
            continue;
        };
        let pre = b.leaf_trace[k - 1].clone();
        assert!(bond_proof(&b, k, &op, &pre).is_none(), "honest {op}");
        out.push(Scenario::new(
            &format!("H19 honest {ty} bond rows"),
            &b,
            bond_claim(&b, k, &op, &pre).unwrap(),
            false,
        ));
        let lie = match ty {
            "os" => Some((format!("H19 {ty} books a bond one PERP bigger"), 0)),
            "ou" => Some((format!("H19 {ty} unlocks one height later"), 1)),
            "eb" => Some((format!("H19 {ty} books a bond one unit bigger"), 0)),
            _ => None,
        };
        if let Some((name, field)) = lie {
            let liar = bump_row(&b, k, &rk, field, 1);
            assert!(
                minuend_settle::frame::op_violation(
                    &op,
                    &liar.leaf_trace[k - 1],
                    &liar.leaf_trace[k]
                )
                .is_none(),
                "{name}: the frame rule must not see it"
            );
            let p = bond_proof(&liar, k, &op, &pre).expect(&name);
            lies.push(Scenario::new(&name, &liar, p, true));
        }
    }
    assert!(lies.len() >= 2, "frame_chain has os and ou ops");
    out.extend(lies);
    out
}

/// H7 scenarios. End of height (judged at [`FRAME_HEIGHT`]): bob credited
/// with no loan or bond to explain it, and oracle A paid back a bond that
/// only unlocks at height 266, are verdicts; the second executor's bond
/// release and al's reduce-trigger intent bounce. Op steps: the transfer
/// also crediting al, and the price report adding a price for asset 1,
/// are verdicts; the honest transfer and report rows bounce, and so do an
/// issuance's new rows and a fill's position row (the aux leaves).
pub fn frame_scenarios() -> Vec<Scenario> {
    use crate::prove_frame::{fend_claim, frame_claim};
    let c = frame_chain();
    let b = c.batch();
    assert_eq!(b.checkpoint.height, FRAME_HEIGHT);
    assert!(
        build_proof(&b, &mut c.replay(), &[], 0).is_none(),
        "honest frame batch"
    );
    let (al_h, bob_h, carol_h) = (
        hex::encode(acct_of(&al()).0),
        hex::encode(acct_of(&bob()).0),
        hex::encode(acct_of(&carol()).0),
    );
    let ex2_h = hex::encode(acct_of(&exec2_key()).0);
    let oa_h = hex::encode(acct_of(&oracle_key(0)).0);
    let n = b.ops.len();
    let last = b.leaf_trace[n - 1].clone();
    let mut out = Vec::new();
    // End of height: bob's balance grows with nothing to explain it.
    let bob0 = format!("bal:{bob_h}:0:");
    let bl = prove_risk::row_leaf(&b.end_leaves, &bob0).unwrap().0;
    let bv: u128 = fld(&bl, &bob0).parse().unwrap();
    let mut liar = b.clone();
    tamper_end(
        &mut liar,
        &bob0,
        Some(bl.replacen(&format!("{bob0}{bv}:"), &format!("{bob0}{}:", bv + 5), 1)),
    );
    let p = proven(&c, &liar);
    assert_eq!(
        (p.pred.as_str(), p.data["key"].as_str()),
        ("fend", Some(bob0.as_str()))
    );
    out.push(Scenario::new(
        "H7 end of height credits a bystander",
        &liar,
        p,
        true,
    ));
    // Oracle A unstaked at height 12: its bond unlocks at 11 + 256.
    let oa1 = format!("bal:{oa_h}:1:");
    assert!(prove_risk::row_leaf(&last, &format!("ob:{oa_h}:"))
        .unwrap()
        .0
        .ends_with(":267"));
    let mut liar = b.clone();
    tamper_end(&mut liar, &format!("ob:{oa_h}:"), None);
    tamper_end(&mut liar, &oa1, Some(format!("{oa1}50000:0")));
    let p = proven(&c, &liar);
    assert_eq!(p.pred, "fend");
    out.push(Scenario::new(
        "H7 end of height returns a bond before its unlock",
        &liar,
        p,
        true,
    ));
    // Honest end rows.
    let ex2_0 = format!("bal:{ex2_h}:0:");
    assert_ne!(
        prove_risk::row_leaf(&last, &ex2_0).unwrap().0,
        prove_risk::row_leaf(&b.end_leaves, &ex2_0).unwrap().0
    );
    out.push(Scenario::new(
        "H7 honest executor bond release",
        &b,
        fend_claim(&b, &ex2_0).unwrap(),
        false,
    ));
    let int = b
        .end_leaves
        .iter()
        .find(|l| l.starts_with(&format!("int:{al_h}:9")))
        .expect("reduce intent");
    let ik = minuend_settle::frame::row_key(int).unwrap();
    out.push(Scenario::new(
        "H7 honest reduce-trigger intent",
        &b,
        fend_claim(&b, &ik).unwrap(),
        false,
    ));
    // Op steps on the same batch: honest rows bounce.
    let carol0 = format!("bal:{carol_h}:0:");
    let pre = |b: &Batch, k: usize| b.leaf_trace[k - 1].clone();
    out.push(Scenario::new(
        "H7 honest transfer row",
        &b,
        frame_claim(&b, 1, &b.ops[1], &pre(&b, 1), &carol0).unwrap(),
        false,
    ));
    assert!(b.ops[2].starts_with("rp:"));
    out.push(Scenario::new(
        "H7 honest price row",
        &b,
        frame_claim(&b, 2, &b.ops[2], &pre(&b, 2), "px:0:").unwrap(),
        false,
    ));
    // The transfer also credits al.
    let al0 = format!("bal:{al_h}:0:");
    let al_leaf = prove_risk::row_leaf(&b.leaf_trace[1], &al0).unwrap().0;
    let av: u128 = fld(&al_leaf, &al0).parse().unwrap();
    let mut liar = b.clone();
    tamper_leaf(
        &mut liar,
        1,
        &al0,
        al_leaf.replacen(&format!("{al0}{av}:"), &format!("{al0}{}:", av + 9), 1),
    );
    let p = proven(&c, &liar);
    assert_eq!(
        (p.pred.as_str(), p.data["key"].as_str()),
        ("frame", Some(al0.as_str()))
    );
    out.push(Scenario::new(
        "H7 transfer credits a third account",
        &liar,
        p,
        true,
    ));
    // The price report also invents a price for asset 1.
    let mut liar = b.clone();
    tamper_leaf(&mut liar, 2, "px:1:", "px:1:5".into());
    let p = proven(&c, &liar);
    assert_eq!(
        (p.pred.as_str(), p.data["key"].as_str()),
        ("frame", Some("px:1:"))
    );
    out.push(Scenario::new(
        "H7 price report adds another asset's price",
        &liar,
        p,
        true,
    ));
    // aux leaves: an issuance's new supply row, a fill's position row.
    let sb = supply_chain().batch();
    assert!(sb.ops[1].starts_with("ia:"));
    out.push(Scenario::new(
        "H7 honest issuance supply row",
        &sb,
        frame_claim(&sb, 1, &sb.ops[1], &pre(&sb, 1), "sup:2:").unwrap(),
        false,
    ));
    let vb = venue_chain().batch();
    out.push(Scenario::new(
        "H7 honest fill position row",
        &vb,
        frame_claim(
            &vb,
            3,
            &vb.ops[3],
            &pre(&vb, 3),
            &format!("vpos:{al_h}:1:5:"),
        )
        .unwrap(),
        false,
    ));
    out
}

/// H11 scenarios on the [`frame_chain`] end-of-height step (judged at
/// [`FRAME_HEIGHT`]): honest rows of every kind bounce (al's balance and
/// loan after the repay trigger and netting, the second executor's and
/// oracle B's bond releases, the pool, al's reduce intent); verdicts: al
/// netted one unit more than came off the loan, the executor bond
/// released with 5 extra, al's loan left one unit higher, the pool's rate
/// rewritten, pool cash below its pre value, and the reduce intent one
/// unit bigger than the position.
pub fn eval_scenarios() -> Vec<Scenario> {
    use crate::prove_frame::eval_claim;
    use minuend_settle::endval::end_value_violation;
    let c = frame_chain();
    let b = c.batch();
    let h = b.checkpoint.height;
    let al_h = hex::encode(acct_of(&al()).0);
    let ex2_h = hex::encode(acct_of(&exec2_key()).0);
    let ob_h = hex::encode(acct_of(&oracle_key(1)).0);
    let n = b.ops.len();
    let last = b.leaf_trace[n - 1].clone();
    let end = b.end_leaves.clone();
    let row = |l: &[String], k: &str| minuend_settle::frame::row_of(l, k).to_string();
    let (al0, lk) = (format!("bal:{al_h}:0:"), format!("loan:{al_h}:0:"));
    assert_ne!(
        row(&last, &lk),
        row(&end, &lk),
        "al's loan moves at the end"
    );
    let int = end
        .iter()
        .find(|l| l.starts_with(&format!("int:{al_h}:9")))
        .expect("reduce intent")
        .clone();
    let ik = minuend_settle::frame::row_key(&int).unwrap();
    let mut out = Vec::new();
    for (name, key) in [
        ("H11 honest netting row", al0.clone()),
        ("H11 honest executor bond amount", format!("bal:{ex2_h}:0:")),
        ("H11 honest oracle bond amount", format!("bal:{ob_h}:1:")),
        ("H11 honest pool row", "pool:0:".to_string()),
        ("H11 honest reduce intent", ik.clone()),
    ] {
        assert_ne!(row(&last, &key), row(&end, &key), "{name}: row changes");
        out.push(Scenario::new(
            name,
            &b,
            eval_claim(&b, &key).unwrap(),
            false,
        ));
    }
    // A liar's end tree (only the end step changes) and the claim on `key`.
    let mut lie = |name: &str, key: &str, edit: &dyn Fn(&mut Batch)| {
        let mut liar = b.clone();
        edit(&mut liar);
        assert!(
            minuend_settle::frame::end_violation(&last, &liar.end_leaves, h).is_none(),
            "{name}: the frame rule must not see it"
        );
        let v = end_value_violation(&last, &liar.end_leaves, h);
        assert_eq!(v.as_deref(), Some(key), "{name}");
        assert!(
            build_proof(&liar, &mut c.replay(), &[], 0).is_some(),
            "{name}"
        );
        out.push(Scenario::new(
            name,
            &liar,
            eval_claim(&liar, key).unwrap(),
            true,
        ));
    };
    let bump = |l: &str, key: &str, d: i128| -> String {
        let v: i128 = fld(l, key).parse().unwrap();
        l.replacen(&format!("{key}{v}"), &format!("{key}{}", v + d), 1)
    };
    let a1 = row(&end, &al0);
    lie(
        "H11 netting takes more than it repays",
        &al0,
        &|x: &mut Batch| tamper_end(x, &al0, Some(bump(&a1, &al0, -1))),
    );
    let e2 = format!("bal:{ex2_h}:0:");
    let e1 = row(&end, &e2);
    lie(
        "H11 executor bond released with extra",
        &e2,
        &|x: &mut Batch| tamper_end(x, &e2, Some(bump(&e1, &e2, 5))),
    );
    let l1 = row(&end, &lk);
    let al0c = al0.clone();
    if l1.is_empty() {
        // Fully netted: a one-unit loan left behind.
        lie(
            "H11 loan left higher than repaid",
            &al0c,
            &|x: &mut Batch| tamper_end(x, &lk, Some(format!("{lk}1:{h}"))),
        );
    } else {
        lie(
            "H11 loan left higher than repaid",
            &al0c,
            &|x: &mut Batch| tamper_end(x, &lk, Some(bump(&l1, &lk, 1))),
        );
    }
    // H17: a post value with a letter. The AA's old $dig let it through
    // and its string math then errored (bounce), so the lie stood.
    let al0n = al0.clone();
    let a1n = a1.clone();
    lie(
        "H17 netting balance written with a letter",
        &al0n,
        &|x: &mut Batch| {
            let v = fld(&a1n, &al0n);
            let w = a1n[al0n.len() + v.len()..].to_string();
            tamper_end(x, &al0n, Some(format!("{al0n}{v}a{w}")))
        },
    );
    let p1 = row(&end, "pool:0:");
    let pf: Vec<&str> = p1["pool:0:".len()..].split(':').collect();
    let p0 = row(&last, "pool:0:");
    let cash0: u128 = fld(&p0, "pool:0:").parse().unwrap();
    let rerate = format!("pool:0:{}:{}:{}:7:{}", pf[0], pf[1], pf[2], pf[4]);
    lie("H11 pool rate rewritten", "pool:0:", &|x: &mut Batch| {
        tamper_end(x, "pool:0:", Some(rerate.clone()))
    });
    let shrunk = format!(
        "pool:0:{}:{}:{}:{}:{}",
        cash0 - 1,
        pf[1],
        pf[2],
        pf[3],
        pf[4]
    );
    lie(
        "H11 pool cash below its pre value",
        "pool:0:",
        &|x: &mut Batch| tamper_end(x, "pool:0:", Some(shrunk.clone())),
    );
    // int:{a}:{id}:{exec}:{venue}:{market}:{buy}:{qty}:{limit}:{filled}
    let f: Vec<&str> = int[ik.len()..].split(':').collect();
    let q: u64 = f[4].parse().unwrap();
    let big = format!(
        "{ik}{}:{}:{}:{}:{}:{}:0",
        f[0],
        f[1],
        f[2],
        f[3],
        q + 1,
        f[5]
    );
    lie(
        "H11 reduce intent bigger than the position",
        &ik,
        &|x: &mut Batch| tamper_end(x, &ik, Some(big.clone())),
    );
    out
}

/// Governance (H12): height 1 al takes PERP, proposes a 25% haircut on
/// asset 0 (proposal 1) and votes yes; the deadline is reached (state
/// edited on both engines); the batch at height 2: k=0 deposit, k=1
/// finalize proposal 1 (asset 0 weight 10000 → 7500, gp:1 removed), k=2
/// al proposes a haircut on asset 1 (gp:2, npi 2 → 3).
pub fn gov_chain() -> Chain {
    let mut c = Chain::new();
    let perp = minuend_types::PERP_ASSET_ID;
    let a_al = acct_of(&al());
    c.deposit(&al(), perp, 5_000);
    let propose = |asset: u32| Op::CreateProposal {
        creator: a_al,
        asset: AssetId(asset),
        key: 0,
        value: 2_500,
    };
    assert!(c.run(propose(0), &al()));
    assert!(c.run(
        Op::Vote {
            voter: a_al,
            proposal_id: 1,
            approve: true
        },
        &al()
    ));
    c.seal(0);
    for e in [&mut c.eng, &mut c.base] {
        e.state.seq = e.state.proposals[&1].deadline_seq;
    }
    c.deposit(&bob(), COLLATERAL_ASSET, 10);
    assert!(c.run(
        Op::FinalizeProposal {
            caller: acct_of(&bob()),
            proposal_id: 1
        },
        &bob()
    ));
    assert!(c.run(propose(1), &al()));
    assert_eq!(c.eng.state.assets[&COLLATERAL_ASSET].haircut_bps, 2_500);
    c
}

/// H12 scenarios (frame AA, governance rows): honest finalize rows (the
/// asset's ast: row, the removed gp:1) and create rows (gp:2, npi:)
/// bounce; verdicts: finalize also moving another asset's ast: row,
/// finalize writing a weight the proposal does not set, finalize changing
/// the decimals, create writing a proposal row for another asset.
pub fn gov_scenarios() -> Vec<Scenario> {
    use crate::prove_frame::frame_claim;
    let c = gov_chain();
    let b = c.batch();
    assert!(b.ops[1].starts_with("fp:") && b.ops[2].starts_with("cp:"));
    let pre = |b: &Batch, k: usize| b.leaf_trace[k - 1].clone();
    let mut out = Vec::new();
    for (name, k, key) in [
        ("H12 honest finalize asset row", 1, "ast:0:"),
        ("H12 honest finalize removes the proposal", 1, "gp:1:"),
        ("H12 honest proposal row", 2, "gp:2:"),
        ("H12 honest next proposal id", 2, "npi:"),
    ] {
        let p = frame_claim(&b, k, &b.ops[k], &pre(&b, k), key).unwrap();
        assert_ne!(
            minuend_settle::frame::row_of(&b.leaf_trace[k - 1], key),
            minuend_settle::frame::row_of(&b.leaf_trace[k], key),
            "{name}"
        );
        out.push(Scenario::new(name, &b, p, false));
    }
    let ast = |b: &Batch, k: usize, a: u32| {
        minuend_settle::frame::row_of(&b.leaf_trace[k], &format!("ast:{a}:")).to_string()
    };
    assert_eq!(ast(&b, 1, 0), "ast:0:6:7500");
    let a1 = ast(&b, 1, 1);
    let mut lie = |name: &str, k: usize, key: &str, leaf: String| {
        let mut liar = b.clone();
        tamper_leaf(&mut liar, k, key, leaf);
        let v =
            minuend_settle::frame::op_violation(&liar.ops[k], &pre(&liar, k), &liar.leaf_trace[k]);
        assert_eq!(v.map(|v| v.0).as_deref(), Some(key), "{name}");
        let p = frame_claim(&liar, k, &liar.ops[k], &pre(&liar, k), key).unwrap();
        out.push(Scenario::new(name, &liar, p, true));
    };
    let w1: u64 = a1.rsplit(':').next().unwrap().parse().unwrap();
    let a1_moved = format!(
        "{}{}",
        a1.strip_suffix(&w1.to_string()).unwrap(),
        if w1 == 0 { 1 } else { w1 - 1 }
    );
    lie(
        "H12 finalize moves another asset's row",
        1,
        "ast:1:",
        a1_moved,
    );
    lie(
        "H12 finalize writes a weight the proposal does not set",
        1,
        "ast:0:",
        "ast:0:6:7000".into(),
    );
    lie(
        "H12 finalize changes the decimals",
        1,
        "ast:0:",
        "ast:0:5:7500".into(),
    );
    lie(
        "H12 proposal row for another asset",
        2,
        "gp:2:",
        "gp:2:0:0:2500".into(),
    );
    out
}

/// H14 scenarios on the [`frame_chain`] end of height (judged at
/// [`FRAME_HEIGHT`]): al's repay and reduce triggers (below 5.0) fire,
/// trigger 4 (below 1 bps) does not; all three honest claims bounce.
/// Verdicts: the reduce trigger kept with its intent dropped (should have
/// fired), trigger 4 removed (fired though the ratio was above it).
pub fn trig_scenarios() -> Vec<Scenario> {
    use crate::prove_health::{trig_claim, trig_proof, trigger_fires};
    let c = frame_chain();
    let b = c.batch();
    let al_h = hex::encode(acct_of(&al()).0);
    let n = b.ops.len();
    let last = b.leaf_trace[n - 1].clone();
    let tg = |id: u8| {
        last.iter()
            .find(|l| l.starts_with(&format!("tg:{al_h}:{id}:")))
            .unwrap()
            .clone()
    };
    let mut out = Vec::new();
    assert!(trig_proof(&b).is_none(), "honest triggers");
    for (name, id, fires) in [
        ("H14 honest repay trigger fired", 1u8, true),
        ("H14 honest reduce trigger fired", 2, true),
        ("H14 honest trigger left in place", 4, false),
    ] {
        let (p, w, below, gone) = trig_claim(&b, &tg(id)).unwrap();
        assert_eq!((trigger_fires(&w, below), gone), (fires, fires), "{name}");
        out.push(Scenario::new(name, &b, p, false));
    }
    // Should have fired: tg 2 kept, its reduce intent never created.
    let mut liar = b.clone();
    let int = liar
        .end_leaves
        .iter()
        .find(|l| l.starts_with(&format!("int:{al_h}:9")))
        .unwrap()
        .clone();
    let ik = minuend_settle::frame::row_key(&int).unwrap();
    tamper_end(&mut liar, &ik, None);
    tamper_end(&mut liar, &format!("tg:{al_h}:2:"), Some(tg(2)));
    let p = proven(&c, &liar);
    assert_eq!(p.pred, "health");
    assert_eq!(p.data["open"]["mode"], "trig");
    out.push(Scenario::new(
        "H14 trigger should have fired",
        &liar,
        p,
        true,
    ));
    // Fired though not crossed: tg 4 removed.
    let mut liar = b.clone();
    tamper_end(&mut liar, &format!("tg:{al_h}:4:"), None);
    let p = proven(&c, &liar);
    assert_eq!(p.data["open"]["mode"], "trig");
    out.push(Scenario::new(
        "H14 trigger fired above its threshold",
        &liar,
        p,
        true,
    ));
    out
}

/// Venue caps (4 venue accounts per account, 16 positions per venue
/// account): k=0 deposit, k=1 bond; al fills 16 markets on venue 1 (one
/// intent and report each, k=2..33) and one market on venues 2-4
/// (k=34..39); then reports the engine rejects: k=41 a 17th market on
/// venue 1, k=43 a fifth venue (their intents at k=40 and k=42 apply).
pub fn cap_chain() -> Chain {
    let mut c = Chain::new();
    let (ex, a_ex, a_al) = (exec_key(), acct_of(&exec_key()), acct_of(&al()));
    let bond = minuend_state::venue::EXECUTOR_MIN_BOND as i128;
    c.deposit(&ex, COLLATERAL_ASSET, bond);
    assert!(c.run(
        Op::BondExecutor {
            account: a_ex,
            amount: bond
        },
        &ex
    ));
    let px = 100 * minuend_types::PRICE_SCALE as i64;
    let fill = |c: &mut Chain, id: u64, venue: u8, market: u32| {
        assert!(c.run(
            Op::SubmitIntent {
                account: a_al,
                id,
                executor: a_ex,
                venue,
                market,
                buy: true,
                qty: 10,
                limit: px,
            },
            &al()
        ));
        c.run(
            Op::VenueReport {
                executor: a_ex,
                account: a_al,
                venue,
                intent: id,
                fill_qty: 10,
                fill_px: px,
                equity: 500,
                mm: 0,
            },
            &ex,
        )
    };
    for m in 0..16 {
        assert!(fill(&mut c, u64::from(m), 1, m));
    }
    for v in 2..=4u8 {
        assert!(fill(&mut c, 100 + u64::from(v), v, 0));
    }
    assert!(!fill(&mut c, 200, 1, 99), "17th position");
    assert!(!fill(&mut c, 201, 5, 0), "fifth venue");
    c
}

/// What the engine would have posted for the rejected report at `k`
/// without the cap: the op labelled applied, the intent filled, the
/// venue row (new for a new venue, at the batch's state height) and the
/// new position row.
fn uncapped(b: &Batch, k: usize, venue: u8, id: u64, market: u32) -> Batch {
    let mut liar = b.clone();
    relabel_applied(&mut liar, k);
    let a = hex::encode(acct_of(&al()).0);
    let ex = hex::encode(acct_of(&exec_key()).0);
    let ik = format!("int:{a}:{id}:");
    let int0 = prove_risk::row_leaf(&b.leaf_trace[k], &ik).unwrap().0;
    let int1 = format!("{}10", int0.strip_suffix('0').unwrap());
    tamper_leaf(&mut liar, k, &ik, int1);
    let ven1 = prove_risk::row_leaf(&b.leaf_trace[k], &format!("ven:{a}:1:"))
        .unwrap()
        .0;
    let height = ven1.rsplit(':').next().unwrap();
    tamper_leaf(
        &mut liar,
        k,
        &format!("ven:{a}:{venue}:"),
        format!("ven:{a}:{venue}:{ex}:500:0:{height}"),
    );
    tamper_leaf(
        &mut liar,
        k,
        &format!("vpos:{a}:{venue}:{market}:"),
        format!("vpos:{a}:{venue}:{market}:10"),
    );
    liar
}

/// Cap scenarios: a 17th position and a fifth venue account posted as
/// if the engine had applied them are verdicts (their books are
/// otherwise right, so only the cap catches them); the 16th honest fill
/// bounces.
pub fn cap_scenarios() -> Vec<Scenario> {
    let c = cap_chain();
    let b = c.batch();
    assert!(
        build_proof(&b, &mut c.replay(), &[], 0).is_none(),
        "honest cap batch"
    );
    let mut out = Vec::new();
    for (k, venue, id, market, cap, name) in [
        (
            41,
            1u8,
            200u64,
            99u32,
            "capp",
            "F6 17th position on a venue account",
        ),
        (43, 5, 201, 0, "capv", "F6 fifth venue account"),
    ] {
        let liar = uncapped(&b, k, venue, id, market);
        let p = proven(&c, &liar);
        assert_eq!(
            (p.pred.as_str(), p.data["k"].as_u64()),
            ("vpos", Some(k as u64)),
            "{name}"
        );
        assert!(p.data.get(cap).is_some(), "{name}");
        out.push(Scenario::new(name, &liar, p, true));
    }
    let honest = prove_risk::vpos_claim(&b, 33, &b.ops[33], &b.leaf_trace[32]).unwrap();
    assert!(honest.data.get("capp").is_none());
    out.push(Scenario::new("F6 honest 16th position", &b, honest, false));
    out
}

/// Every risk scenario in E2E order (heights of height-bound claims grow;
/// the rollup keeps at most 50 heights unfinalized, so claims that read
/// no height go before the first height-bound batch at 22).
pub fn risk_scenarios() -> Vec<Scenario> {
    let mut all = transfer_scenarios();
    all.extend(supply_scenarios());
    all.extend(venue_scenarios());
    all.extend(at_one_height(
        [
            eval_scenarios(),
            trig_scenarios(),
            pflow_scenarios(),
            liq_net_scenarios(),
            bond_scenarios(),
            frame_scenarios(),
        ]
        .concat(),
    ));
    all.extend(gov_scenarios());
    all.extend(cap_scenarios());
    all.extend(lend_scenarios());
    all.extend(health_scenarios());
    all.extend(end_scenarios());
    all.extend(at_one_height(pflow2_scenarios()));
    all.extend(big_lend_scenarios());
    all.extend(big_health_scenarios());
    all.extend(at_one_height(liq_buy_scenarios()));
    all
}

/// Scenarios judged at one fixed height (FRAME_HEIGHT) next to ones that
/// read no height. A live honest batch at that height moves the E2E past
/// it, while a verdict freezes it and the next batch re-submits it: so
/// every verdict at the height goes first, then the honest claims there
/// (one shared batch), then the rest, each group in its own order.
fn at_one_height(v: Vec<Scenario>) -> Vec<Scenario> {
    let (fixed, rest): (Vec<_>, Vec<_>) = v.into_iter().partition(|s| s.height.is_some());
    let (lies, honest): (Vec<_>, Vec<_>) = fixed.into_iter().partition(|s| s.verdict);
    [lies, honest, rest].concat()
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
/// First field after `key` of a row (`"0"` when absent).
fn row_first(l: &str, key: &str) -> String {
    l.strip_prefix(key)
        .and_then(|r| r.split(':').next())
        .unwrap_or("0")
        .to_string()
}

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

/// Mirror of the vpos AA's `$twin` (two members `d` apart sharing `pfx`).
fn aa_twin(o: &Value, pfx: &str, d: u32, root: &str) -> bool {
    let (Some((a, ap)), Some((b, bp))) = (
        member(&o["a"], &o["a_proof"], root),
        member(&o["b"], &o["b_proof"], root),
    ) else {
        return false;
    };
    bp.index == ap.index + d && a.starts_with(pfx) && b.starts_with(pfx)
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

/// Mirror of the health walk (minuend_dispute_health.aa with its row
/// AAs) over a claim `{open, steps}` judged at height `h`: every step
/// must land (`None` otherwise); the last one is the verdict
/// (`Some(true)`) or 'no fraud' (`Some(false)`). An end-of-height claim
/// carries the committed root it proves against as `open.end_wit`.
pub fn aa_health(d: &Value, h: u64) -> Option<bool> {
    use crate::prove_health::{add26, ast_fields, health_account, liq_target, price, value};
    let o = &d["open"];
    let mode = o["mode"].as_str()?;
    let end = match mode {
        "end" | "trig" => true,
        "op" | "liq" => false,
        _ => return None,
    };
    let liq = mode == "liq";
    let trig = mode == "trig";
    // H14: the trigger row in the walked tree, its key in the end tree.
    let mut trig_at = (0u64, false);
    let (wit, acct) = if trig {
        let (pre, pp) = member(&o["pre_wit"], &o["pre_proof"], o["trace_root"].as_str()?)?;
        if pp.index as u64 + 1 != o["unit_count"].as_u64()? {
            return None;
        }
        let acct = o["acct"].as_str()?.to_string();
        let (tg, _) = member(&o["tg"], &o["tg_proof"], &pre)?;
        let tp = format!("tg:{acct}:");
        let rest = tg.strip_prefix(&tp)?;
        let id = rest.split(':').next()?;
        let below = rest.split(':').nth(1)?;
        if !prove_risk::dig(below) || below.len() > 6 {
            return None;
        }
        let t1 = aa_get(&o["tg1"], &format!("{tp}{id}:"), o["end_wit"].as_str()?)?;
        trig_at = (below.parse().ok()?, t1.is_empty());
        (pre, acct)
    } else if end {
        let wit = o["end_wit"].as_str()?.to_string();
        (wit, o["acct"].as_str()?.to_string())
    } else {
        aa_header(o)?;
        let op = o["op"].as_str()?;
        let acct = match if liq {
            liq_target(op)
        } else {
            health_account(op)
        } {
            Some(a) => a.to_string(),
            None => return Some(false),
        };
        let wit = if liq { &o["pre_wit"] } else { &o["post_wit"] };
        (wit.as_str()?.to_string(), acct)
    };
    let eval_h = if end { h } else { h - 1 };
    let (left, lp) = member(&o["left"], &o["left_proof"], &wit)?;
    if left >= format!("bal:{acct}:") {
        return None;
    }
    let mut n = lp.index as u64 + 1;
    let mut ph = 1;
    let (mut cv, mut lv, mut unp, mut net) = (0u128, 0u128, false, false);
    let mut at_risk = false;
    let steps = d["steps"].as_array()?;
    for (i, st) in steps.iter().enumerate() {
        let s = &st["data"];
        let (leaf, p) = member(&s["leaf"], &s["proof"], &wit)?;
        if p.index as u64 != n {
            return None;
        }
        let pfx = format!("{}{acct}:", ["bal:", "loan:", "ven:"][ph - 1]);
        let inb = leaf.starts_with(&pfx);
        let f: Vec<&str> = if inb {
            leaf[pfx.len()..].split(':').collect()
        } else {
            Vec::new()
        };
        match (st["aa"].as_str()?, inb) {
            ("hbal", true) if ph == 1 => {
                let xp = format!("px:{}:", f[0]);
                let (px, priced) = price(&aa_get(&s["px"], &xp, &wit)?, &xp);
                let al = aa_get(&s["ast"], &format!("ast:{}:", f[0]), &wit)?;
                let (dec, w) = ast_fields(&al)?;
                let neg = f.get(1)?.starts_with('-');
                let amt = prove_risk::aa_num(f[1].trim_start_matches('-'))?;
                let v = value(amt, &px, priced, dec)?;
                if neg {
                    lv = add26(lv, v)?;
                    unp |= !priced;
                } else if !al.is_empty() {
                    cv = add26(cv, v * w / 10_000)?;
                }
                n += 1;
            }
            ("hloan", true) if ph == 2 => {
                at_risk = true;
                let asset = f[0];
                let xp = format!("px:{asset}:");
                let (px, priced) = price(&aa_get(&s["px"], &xp, &wit)?, &xp);
                let (dec, _) = ast_fields(&aa_get(&s["ast"], &format!("ast:{asset}:"), &wit)?)?;
                let po = aa_get(&s["pool"], &format!("pool:{asset}:"), &wit)?;
                let bp = format!("bal:{acct}:{asset}:");
                let bv = fld(&aa_get(&s["bal"], &bp, &wit)?, &bp);
                let rate = if po.is_empty() {
                    "0"
                } else {
                    po.split(':').nth(5)?
                };
                let debt = prove_risk::aa_num(f.get(1)?)?;
                let dh = i128::from(eval_h) - f.get(2)?.parse::<i128>().ok()?;
                if rate.len() > 7 || !(0..=9_999_999).contains(&dh) {
                    return None;
                }
                let owed =
                    debt + debt * rate.parse::<u128>().ok()? * dh as u128 / 1_000_000_000_000;
                lv = add26(lv, value(owed, &px, priced, dec)?)?;
                if owed > 0 {
                    unp |= !priced;
                    net |= bv != "0" && !bv.starts_with('-');
                }
                n += 1;
            }
            ("health", true) if ph == 3 => {
                at_risk = true;
                let (eq, mm) = (*f.get(2)?, prove_risk::aa_num(f.get(3)?)?);
                let e = prove_risk::aa_num(eq.trim_start_matches('-'))?;
                let vt = if eq.starts_with('-') {
                    mm + e
                } else {
                    mm.saturating_sub(e)
                };
                lv = add26(lv, vt)?;
                n += 1;
            }
            ("health", false) => {
                if leaf.as_str() < pfx.as_str() {
                    return None;
                }
                if ph == 3 {
                    if i + 1 != steps.len() {
                        return None;
                    }
                    if trig {
                        let w = crate::prove_health::Walk {
                            left: 0,
                            steps: Vec::new(),
                            collateral: cv,
                            liabilities: lv,
                            unpriced: unp,
                            nettable: net,
                            at_risk,
                        };
                        let fire = crate::prove_health::trigger_fires(&w, trig_at.0);
                        return Some(fire != trig_at.1);
                    }
                    if liq {
                        return Some(!(unp || cv < lv));
                    }
                    return Some((unp || cv < lv) && (!end || net));
                }
                let (l, lp) = member(&s["left"], &s["left_proof"], &wit)?;
                if l >= format!("{}{acct}:", ["loan:", "ven:"][ph - 1]) {
                    return None;
                }
                n = lp.index as u64 + 1;
                ph += 1;
            }
            _ => return None,
        }
    }
    None
}

/// What the risk dispute AA does with `data` for `pred`: `Some(true)` a
/// verdict, `Some(false)` 'no fraud', `None` any other bounce.
/// Mirror of minuend_dispute_fend.aa on the parts a batch decides: the
/// claim carries the committed end root as `end_wit` and the trace root
/// as `trace_root` (the AA reads both from the rollup).
fn aa_fend(d: &Value, h: u64) -> Option<bool> {
    let key = d["key"].as_str()?;
    if !minuend_settle::frame::key_ok(key) {
        return None;
    }
    let (w0, _) = member(&d["pre_wit"], &d["pre_proof"], d["trace_root"].as_str()?)?;
    let w1 = d["end_wit"].as_str()?;
    let l0 = aa_get(&d["pre"], key, &w0)?;
    let l1 = aa_get(&d["post"], key, w1)?;
    let mut rows: Vec<String> = vec![l0];
    if let Some(t) = key.strip_prefix("bal:") {
        let mut p = t.split(':');
        let (a, x) = (p.next()?, p.next()?);
        rows.push(aa_get(&d["loan"], &format!("loan:{a}:{x}:"), &w0)?);
        if x == "0" || x == "1" {
            let fam = if x == "0" { "vex" } else { "ob" };
            rows.push(aa_get(&d["bond"], &format!("{fam}:{a}:"), &w0)?);
        }
    }
    rows.retain(|r| !r.is_empty());
    rows.sort();
    let post: Vec<String> = if l1.is_empty() { vec![] } else { vec![l1] };
    crate::prove_frame::fend_is_fraud(key, &rows, &post, h)
}

/// Mirror of minuend_dispute_eval.aa / _eint.aa: every proven row goes
/// into the pre or post list, then the endval rules judge the key.
fn aa_eval(pred: &str, d: &Value, h: u64) -> Option<bool> {
    let key = d["key"].as_str()?;
    let (w0, _) = member(&d["pre_wit"], &d["pre_proof"], d["trace_root"].as_str()?)?;
    let w1 = d["end_wit"].as_str()?.to_string();
    let fam = key.split(':').next()?;
    if (pred == "eval") != (fam == "bal") {
        return None;
    }
    let (mut pre, mut post) = (Vec::new(), Vec::new());
    let mut row = |name: &str, pfx: &str, post_side: bool| -> Option<()> {
        if d.get(name).is_none() {
            return Some(());
        }
        let l = aa_get(&d[name], pfx, if post_side { &w1 } else { &w0 })?;
        if !l.is_empty() {
            if post_side {
                post.push(l)
            } else {
                pre.push(l)
            }
        }
        Some(())
    };
    let p: Vec<&str> = key.split(':').collect();
    match fam {
        "bal" => {
            let (a, x) = (*p.get(1)?, *p.get(2)?);
            let lk = format!("loan:{a}:{x}:");
            row("bal0", key, false)?;
            row("bal1", key, true)?;
            row("loan0", &lk, false)?;
            row("loan1", &lk, true)?;
            row("pool", &format!("pool:{x}:"), false)?;
            if x == "0" || x == "1" {
                let fam = if x == "0" { "vex" } else { "ob" };
                row("bond", &format!("{fam}:{a}:"), false)?;
            }
        }
        "pool" => {
            row("pool0", key, false)?;
            row("pool1", key, true)?;
        }
        "int" => {
            let a = *p.get(1)?;
            row("int0", key, false)?;
            row("int1", key, true)?;
            let id: u128 = p.get(2)?.parse().unwrap_or(0);
            if let Some(t) = id.checked_sub(minuend_settle::frame::reduce_intent_base(h)) {
                let tk = format!("tg:{a}:{t}:");
                row("tg0", &tk, false)?;
                row("tg1", &tk, true)?;
                let g = aa_get(&d["tg0"], &tk, &w0).unwrap_or_default();
                let f: Vec<&str> = g.get(tk.len()..).unwrap_or("").split(':').collect();
                if f.len() == 5 {
                    row("ven", &format!("ven:{a}:{}:", f[2]), false)?;
                    row("pos", &format!("vpos:{a}:{}:{}:", f[2], f[3]), false)?;
                }
            }
        }
        _ => return None,
    }
    pre.sort();
    post.sort();
    minuend_settle::endval::eval_is_fraud(key, &pre, &post, h)
}

/// Mirror of minuend_dispute_pflow.aa / _pfsum.aa (H15).
fn aa_pflow(pred: &str, d: &Value, h: u64) -> Option<bool> {
    use minuend_settle::poolflow as pf;
    let (w0, _) = member(&d["pre_wit"], &d["pre_proof"], d["trace_root"].as_str()?)?;
    let w1 = d["end_wit"].as_str()?.to_string();
    let get = |name: &str, pfx: &str, root: &str| aa_get(&d[name], pfx, root);
    let list = |l: String| if l.is_empty() { vec![] } else { vec![l] };
    if pred == "pfchain" {
        let (row, rp) = member(&d["row"]["leaf"], &d["row"]["proof"], &w1)?;
        let prev = if rp.index > 0 {
            let (p, pp) = member(&d["prev"]["leaf"], &d["prev"]["proof"], &w1)?;
            (pp.index + 1 == rp.index).then_some(p)?
        } else {
            String::new()
        };
        return pf::chain_is_fraud(&row, &prev);
    }
    if pred == "pflow" {
        let (row, _) = member(&d["row"]["leaf"], &d["row"]["proof"], &w1)?;
        let (x, a) = pf::pf_key(&row)?;
        let lk = format!("loan:{a}:{x}:");
        let mut pre = list(get("loan0", &lk, &w0)?);
        pre.extend(list(get("pool", &format!("pool:{x}:"), &w0)?));
        pre.sort();
        let post = list(get("loan1", &lk, &w1)?);
        return Some(pf::row_is_fraud(&row, &pre, h)? || !pf::post_loan_matches(&row, &post, h));
    }
    let key = d["key"].as_str()?;
    match d["mode"].as_str()? {
        "miss" => {
            let p: Vec<&str> = key.split(':').collect();
            let (a, x) = (*p.get(1)?, *p.get(2)?);
            let pre = list(get("loan0", key, &w0)?);
            let mut post = list(get("loan1", key, &w1)?);
            post.extend(list(get("pf", &format!("pf:{x}:{a}:"), &w1)?));
            post.sort();
            Some(pf::miss_is_fraud(a, x, &pre, &post))
        }
        mode => {
            let x = key.strip_prefix("pool:")?.strip_suffix(':')?;
            let pre = list(get("pool0", key, &w0)?);
            let post = list(get("pool1", key, &w1)?);
            if mode == "none" {
                if !get("pf", &format!("pf:{x}:"), &w1)?.is_empty() {
                    return None;
                }
                return pf::pool_is_fraud(x, "", &pre, &post);
            }
            let (row, rp) = member(&d["row"]["leaf"], &d["row"]["proof"], &w1)?;
            let (nx, np) = member(&d["next"]["leaf"], &d["next"]["proof"], &w1)?;
            let ok = mode == "last"
                && pf::pf_key(&row)?.0 == x
                && np.index == rp.index + 1
                && !nx.starts_with(&format!("pf:{x}:"));
            if !ok {
                return None;
            }
            pf::pool_is_fraud(x, &row, &pre, &post)
        }
    }
}

pub fn aa_verdict(pred: &str, d: &Value) -> Option<bool> {
    aa_verdict_at(pred, d, 1)
}

/// [`aa_verdict`] for a claim judged at rollup height `h`.
pub fn aa_verdict_at(pred: &str, d: &Value, h: u64) -> Option<bool> {
    if pred == "health" {
        return aa_health(d, h);
    }
    if pred == "fend" {
        return aa_fend(d, h);
    }
    if pred == "eval" || pred == "eint" {
        return aa_eval(pred, d, h);
    }
    if pred == "pflow" || pred == "pfchain" || pred == "pfsum" {
        return aa_pflow(pred, d, h);
    }
    aa_header(d)?;
    if pred == "bond" {
        let op = d["op"].as_str()?;
        let Some((_, _, _, rk, bk)) = crate::prove_bond::bond_keys(op) else {
            return Some(false);
        };
        let (w0, w1) = (d["pre_wit"].as_str()?, d["post_wit"].as_str()?);
        return crate::prove_bond::bond_is_fraud(
            op,
            h,
            &aa_get(&d["r0"], &rk, w0)?,
            &aa_get(&d["r1"], &rk, w1)?,
            &aa_get(&d["b0"], &bk, w0)?,
            &aa_get(&d["b1"], &bk, w1)?,
        );
    }
    match pred {
        "venue" => {
            let op = d["op"].as_str()?;
            let Some(pfx) = venue_int_pfx(op) else {
                return Some(false);
            };
            venue_is_fraud(op, &aa_get(&d["int0"], &pfx, d["pre_wit"].as_str()?)?)
        }
        "vpost" => {
            let op = d["op"].as_str()?;
            let Some((int, vex, ven)) = vpost_pfxs(op) else {
                return Some(false);
            };
            let (pre_wit, post_wit) = (d["pre_wit"].as_str()?, d["post_wit"].as_str()?);
            let w = prove_risk::VpostRows {
                int0: aa_get(&d["int0"], &int, pre_wit)?,
                vex0: aa_get(&d["vex0"], &vex, pre_wit)?,
                int1: aa_get(&d["int1"], &int, post_wit)?,
                ven1: aa_get(&d["ven1"], &ven, post_wit)?,
                ..Default::default()
            };
            vpost_is_fraud(op, &w)
        }
        "vpos" => {
            let op = d["op"].as_str()?;
            let Some((int, _, ven)) = vpost_pfxs(op) else {
                return Some(false);
            };
            let (pre_wit, post_wit) = (d["pre_wit"].as_str()?, d["post_wit"].as_str()?);
            let mut w = prove_risk::VpostRows {
                int0: aa_get(&d["int0"], &int, pre_wit)?,
                ..Default::default()
            };
            if w.int0.is_empty() {
                return Some(false);
            }
            w.ven0 = aa_get(&d["ven0"], &ven, pre_wit)?;
            let (vexo, pos) = prove_risk::vpost_more_pfxs(op, &w.int0, &w.ven0)?;
            w.vexo = aa_get(&d["vexo"], &vexo, pre_wit)?;
            w.pos0 = aa_get(&d["pos0"], &pos, pre_wit)?;
            w.pos1 = aa_get(&d["pos1"], &pos, post_wit)?;
            let acct = &op[68..132];
            let venue = op[133..].split(':').next()?;
            w.capv = aa_twin(&d["capv"], &format!("ven:{acct}:"), 3, pre_wit);
            w.capp = aa_twin(&d["capp"], &format!("vpos:{acct}:{venue}:"), 15, pre_wit);
            prove_risk::vpos_is_fraud(op, &w)
        }
        "frame" => {
            let (op, key) = (d["op"].as_str()?, d["key"].as_str()?);
            if !minuend_settle::frame::key_ok(key) {
                return None;
            }
            let l0 = aa_get(&d["pre"], key, d["pre_wit"].as_str()?)?;
            let l1 = aa_get(&d["post"], key, d["post_wit"].as_str()?)?;
            let aux = if op.starts_with("ia:") || op.starts_with("vr:") {
                let (a, _) = member(&d["aux"], &d["aux_proof"], d["pre_wit"].as_str()?)?;
                a
            } else {
                String::new()
            };
            let gov = match crate::prove_frame::gov_row(op) {
                Some(gk) => aa_get(&d["gov"], &gk, d["pre_wit"].as_str()?)?,
                None => String::new(),
            };
            crate::prove_frame::frame_is_fraud(op, key, &l0, &l1, &aux, &gov)
        }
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
                    d["q"].as_str()?.strip_prefix('q')?,
                    &pool0,
                    &aa_get(&d["lp0"], &lp, pre_wit)?,
                    &pool1,
                    &aa_get(&d["lp1"], &lp, post_wit)?,
                )
            }
        }
        "liq" | "liqx" | "liqp" | "liqs" | "liqv" => {
            let op = d["op"].as_str()?;
            let (c, t, x, s, _) = crate::prove_liq::liq_fields(op)?;
            let (w0, w1) = (d["pre_wit"].as_str()?, d["post_wit"].as_str()?);
            let g = |name: &str, pfx: String, root: &str| aa_get(&d[name], &pfx, root);
            let (pk, lk) = (format!("pool:{x}:"), format!("loan:{t}:{x}:"));
            if pred == "liq" {
                return crate::prove_liq::liq_book_is_fraud(
                    op,
                    h,
                    &g("loan0", lk.clone(), w0)?,
                    &g("pool0", pk.clone(), w0)?,
                    &g("loan1", lk, w1)?,
                    &g("pool1", pk, w1)?,
                );
            }
            let b = |a: &str, y: &str| format!("bal:{a}:{y}:");
            // Rows the claim does not carry stay empty (the rule for this
            // pred never reads them).
            let opt = |name: &str, pfx: String, root: &str| -> Option<String> {
                if d.get(name).is_some() {
                    g(name, pfx, root)
                } else {
                    Some(String::new())
                }
            };
            let w = crate::prove_liq::LiqRows {
                pool0: g("pool0", pk.clone(), w0)?,
                pool1: g("pool1", pk, w1)?,
                loan1: opt("loan1", lk, w1)?,
                td0: opt("td0", b(t, x), w0)?,
                td1: opt("td1", b(t, x), w1)?,
                cd0: opt("cd0", b(c, x), w0)?,
                cd1: opt("cd1", b(c, x), w1)?,
                ts0: opt("ts0", b(t, s), w0)?,
                ts1: opt("ts1", b(t, s), w1)?,
                cs0: opt("cs0", b(c, s), w0)?,
                cs1: opt("cs1", b(c, s), w1)?,
                pxd: opt("pxd", format!("px:{x}:"), w0)?,
                pxs: opt("pxs", format!("px:{s}:"), w0)?,
                astd: opt("astd", format!("ast:{x}:"), w0)?,
                asts: opt("asts", format!("ast:{s}:"), w0)?,
            };
            if pred == "liqv" {
                // Step 2 (minuend_dispute_liqm.aa) bounces a claim whose
                // hints are not the exact quotients and remainders; q2/m2
                // only count when F > have.
                let (fraud, hints) = crate::prove_liq::liq_value(op, &w)?;
                if let Some(hs) = hints {
                    let q = |n: &str| {
                        d[n].as_str()
                            .and_then(|v| v.strip_prefix('q'))
                            .map(String::from)
                    };
                    if q("fq")? != hs.f || q("m1")? != hs.m1 {
                        return None;
                    }
                    let shrink = crate::prove_risk::lt(&row_first(&w.ts0, &b(t, s)), &hs.f);
                    if shrink && (q("q2")? != hs.q2 || q("m2")? != hs.m2) {
                        return None;
                    }
                }
                return Some(fraud);
            }
            crate::prove_liq::liq_bal_is_fraud(pred, op, &w)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The E2E submission rule (test_dispute_risk_aa.js): claims on the
    /// live batch share it; a height-bound claim fills placeholder heights
    /// up to its height and fails when that height is already past; a
    /// verdict freezes its height and the next batch re-submits it. The
    /// rollup keeps at most 50 heights unfinalized.
    #[test]
    fn e2e_heights_never_pass_and_stay_under_50() {
        let (mut h, mut live): (u64, Option<(u64, String)>) = (1, None);
        for s in risk_scenarios() {
            let key = s.submit.to_string();
            let at = match &live {
                Some((lh, k)) if *k == key => *lh,
                _ => {
                    if let Some(sh) = s.height {
                        assert!(h <= sh, "{}: height {sh} already passed (h{h})", s.name);
                        h = sh;
                    }
                    live = Some((h, key));
                    h += 1;
                    h - 1
                }
            };
            assert!(at < 50, "{}: h{at}", s.name);
            if s.verdict {
                h = at;
                live = None;
            }
        }
    }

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
            if s.data["open"]["mode"] == "op"
                || s.data["open"]["mode"] == "liq"
                || (s.data["open"]["mode"].is_null()
                    && !matches!(
                        s.pred.as_str(),
                        "fend" | "eval" | "eint" | "pflow" | "pfchain" | "pfsum"
                    ))
            {
                let k = s.data["k"].as_u64().or(s.data["open"]["k"].as_u64());
                assert!(k.unwrap() > 0, "{}", s.name);
            }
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
#[cfg(test)]
mod bond_tests {
    /// H19 on the executor bonds of [`super::venue_chain`] (eb twice, eu):
    /// the honest rows never read as fraud.
    #[test]
    fn honest_executor_bonds_bounce() {
        let b = super::venue_chain().batch();
        let mut n = 0;
        for (k, op) in b.ops.iter().enumerate().skip(1) {
            if crate::prove_bond::bond_keys(op).is_some() {
                let pre = b.leaf_trace[k - 1].clone();
                assert!(
                    crate::prove_bond::bond_proof(&b, k, op, &pre).is_none(),
                    "{op}"
                );
                n += 1;
            }
        }
        assert!(n >= 3);
    }
}
