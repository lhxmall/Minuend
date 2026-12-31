use minuend_dag::Unit;
use minuend_exec::Engine;
use minuend_state::{verify_proof, MerkleProof};
use minuend_types::{
    sha256, AccountId, Height, Seq, UnitId, Usd, ASSERTION_VERSION, BATCH_MAX_UNITS, CHAIN_ID,
    VAULT_AA_ADDRESS,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub mod deposit_verify;
pub mod endval;
pub mod frame;
pub mod obyte_hash;
pub mod poolflow;
pub mod usdc_v2;
pub use minuend_state::obyte_merkle;
/// Test-only vault payee: matches the `payment_joint` fixture payee
/// ("B"*32) so evidence fixtures verify without env manipulation
/// (env mutation is process-global and unsafe under parallel tests).
#[cfg(test)]
pub const TEST_VAULT_ADDRESS: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
/// Expected vault AA payee for deposit evidences. Env `MINUEND_VAULT_AA`
/// wins (operator-set at deploy); else the baked `VAULT_AA_ADDRESS` when
/// non-empty; else "" (pre-deploy: batches without evidences skip the
/// check, batches carrying evidences are rejected). Tests fall back to
/// `TEST_VAULT_ADDRESS` instead of "" so fixtures stay deterministic.
pub fn expected_vault() -> String {
    if let Ok(v) = std::env::var("MINUEND_VAULT_AA") {
        if !v.is_empty() {
            return v;
        }
    }
    if !VAULT_AA_ADDRESS.is_empty() {
        return VAULT_AA_ADDRESS.to_string();
    }
    #[cfg(test)]
    {
        TEST_VAULT_ADDRESS.to_string()
    }
    #[cfg(not(test))]
    {
        String::new()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositEvidence {
    /// Hex 64 — must equal unit_hash(joint).
    pub aa_unit: String,
    /// Registry asset the joint paid (must equal the op's `asset`; the
    /// registry's origin decides which Obyte asset the payment must carry).
    pub asset: minuend_types::AssetId,
    /// Decimal string as it appears in vault ledger.
    pub amount: String,
    /// Obyte vault AA address that must be the payee.
    pub vault_address: String,
    /// Obyte payer: must equal BOTH `joint.authors[0].address` and the
    /// sidechain op's bound `addr`, so a real payment can only credit the
    /// sidechain account its on-chain payer designated (#8 payer binding).
    pub payer: String,
    /// Full Obyte joint as returned by hub getJoint (unit + messages + authors).
    pub joint: serde_json::Value,
    /// G1, native assets only: the vault AA's response unit that defined the
    /// asset's Obyte mirror (its unit hash IS the mirror asset id). It must
    /// be authored by the vault and carry an `asset` message plus a `data`
    /// message `{mirror: <sidechain asset id>}`; the vault defines at most
    /// one mirror per id, so this binds the paid Obyte asset to the op's
    /// sidechain asset without trusting the operator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror_def: Option<serde_json::Value>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub height: Height,
    pub prev_state_hash: [u8; 32],
    pub state_root: [u8; 32],
    /// 16 per-shard hex-domain merkle roots (Phase 5.2): the operator
    /// concatenates them into the on-chain `aa_forest`; `aa_root` below is
    /// the 64-hex forest hash over that concatenation. Withdrawal proofs
    /// verify within one shard's tree (see minuend_state::aa_shard_of).
    pub aa_shard_roots: [String; minuend_state::AA_SHARD_COUNT],
    /// 64-hex forest hash: sha256 over the concatenated `aa_shard_roots`.
    pub aa_root: String,
    pub last_unit: UnitId,
    pub seq: Seq,
    pub unit_ids: Vec<UnitId>,
    /// Dispute-predicate commitment (rollup v2): always ASSERTION_VERSION.
    pub assertion_version: u32,
    /// Witness root after the last unit (44-char base64, Obyte-merkle domain).
    pub wit_root: String,
    /// Merkle roots over per-unit descriptor strings in batch order
    /// (44-char base64 each): trace = post-unit wit roots, units = unit-id
    /// hex, units_set = same ids sorted, ops = op descriptors.
    pub trace_root: String,
    pub units_root: String,
    pub units_set_root: String,
    pub ops_root: String,
    /// Merkle root over per-unit witness-leaf counts (decimal strings, batch
    /// order): makes intermediate pre-tree sizes provable for non-membership.
    pub counts_root: String,
    /// Number of units in the batch (== unit_ids.len()).
    pub unit_count: u32,
    /// Number of witness leaves committed by wit_root (bounds non-membership).
    pub wit_count: u32,
    /// Optional 64-hex validity proof hash (sha256 of validate_against trace).
    /// None on legacy batches; Some(64 hex) when fraud-provable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validity_proof_hash: Option<String>,
    /// Optional perp burned total audit field (mirrors ChainState.perp_burned).
    /// On the wire (temp_data JSON) it is a decimal string, not a number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perp_burned: Option<u128>,
}

/// Max canonical source bytes for one `{"package_blob":...}` temp_data
/// object (OIP-0007 envelope). Must stay comfortably below Obyte's ~5MB
/// unit ceiling; the 10k-node wall is closed by base64 frames, this cap is
/// the remaining DA bound (plus the 24h temp_data purge).
pub const PACK_SOURCE_CAP: usize = 4_000_000;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    pub chain_id: String,
    pub checkpoint: Checkpoint,
    pub units: Vec<Unit>,
    #[allow(dead_code)]
    pub deposit_evidences: Vec<DepositEvidence>,
    /// DA arrays for watchers (AA stores only the roots): per-unit wit roots
    /// in batch order, op descriptors in batch order.
    pub trace: Vec<String>,
    pub ops: Vec<String>,
    /// Per-unit witness-leaf counts in batch order (DA for counts_root).
    pub counts: Vec<String>,
    /// Per-unit full witness leaf sets in batch order (DA for watcher
    /// proof building). Empty on oversize batches (>4MB serialized source).
    /// `validate_against` checks each entry against the replay when present.
    pub leaf_trace: Vec<Vec<String>>,
    /// The witness leaves behind `wit_root` (after the end-of-height
    /// hooks: the F5 predicate walks accounts in them). DA like
    /// `leaf_trace`: carried as `w` on the last frame, empty when stripped.
    pub end_leaves: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TempDataPayload {
    pub data_length: u64,
    /// Obyte-canonical hex hash: sha256 of getJsonSource(data) (Phase 4.1).
    pub data_hash: String,
    pub data: serde_json::Value,
}

#[derive(Clone, Debug)]
pub struct PostedBatch {
    pub batch: Batch,
    pub obyte_unit: [u8; 32],
    pub mci: Option<u64>,
    pub stable: bool,
}

#[derive(Clone, Debug)]
pub struct WithdrawClaim {
    pub account: AccountId,
    /// Asset being withdrawn (one claim per asset).
    pub asset: minuend_types::AssetId,
    pub amount: Usd,
    pub proof: MerkleProof,
}

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum SettleError {
    #[error("empty batch")]
    Empty,
    #[error("too many units")]
    TooManyUnits,
    #[error("chain id mismatch")]
    ChainMismatch,
    #[error("prev root mismatch")]
    PrevMismatch,
    #[error("state root mismatch")]
    RootMismatch,
    #[error("replay failed")]
    Replay,
    #[error("bad merkle")]
    BadMerkle,
    #[error("amount exceeds balance")]
    AmountExceedsBalance,
    #[error("deposit anchor missing")]
    DepositAnchorMissing,
    #[error("deposit content mismatch")]
    DepositContentMismatch,
    #[error("deposit kind mismatch")]
    DepositKindMismatch,
    #[error("deposit evidence invalid")]
    DepositEvidence,
    #[error("deposit duplicate anchor")]
    DepositDuplicateAnchor,
    #[error("deposit evidence too large")]
    DepositEvidenceTooLarge,
    #[error("gov wal flush failed")]
    WalFlush,
}

/// Op descriptor of a unit as committed by `ops_root`: the op's own
/// descriptor when it applied, `R:{unit_hex}` when it was rejected. A
/// rejected op changes nothing, so the per-op predicates (which check op
/// math between pre and post leaves) must never judge it; the dispute AA's
/// `reject` arm instead proves an `R:` unit left the witness tree as it was.
pub fn ops_element_for(unit_hex: &str, op: &minuend_dag::Op, applied: bool) -> String {
    if applied {
        ops_element(unit_hex, op)
    } else {
        format!("R:{unit_hex}")
    }
}

/// Op-descriptor string of an APPLIED op (dispute predicates parse these;
/// `unit_hex` covers non-financial ops verbatim).
pub fn ops_element(unit_hex: &str, op: &minuend_dag::Op) -> String {
    use minuend_dag::Op::*;
    match op {
        AssetDeposit {
            account,
            asset,
            amount,
            ..
        } => {
            format!("d:{}:{}:{}", hex::encode(account.0), asset.0, amount)
        }
        AssetWithdraw {
            account,
            asset,
            amount,
            nonce,
        } => {
            format!(
                "w:{}:{}:{}:{}",
                hex::encode(account.0),
                asset.0,
                amount,
                nonce
            )
        }
        // E3: F5/F4 read the target and assets from here.
        Liquidate {
            caller,
            target,
            debt_asset,
            seize_asset,
            max_repay,
        } => format!(
            "L:{}:{}:{}:{}:{}",
            hex::encode(caller.0),
            hex::encode(target.0),
            debt_asset.0,
            seize_asset.0,
            max_repay
        ),
        // Lending (E1): the F3 pool-books predicate parses these.
        CreatePool {
            creator,
            asset,
            rate,
        } => format!("pc:{}:{}:{}", hex::encode(creator.0), asset.0, rate),
        SetCreditLimit {
            manager,
            asset,
            borrower,
            limit,
        } => format!(
            "pl:{}:{}:{}:{}",
            hex::encode(manager.0),
            asset.0,
            hex::encode(borrower.0),
            limit
        ),
        PoolDeposit {
            account,
            asset,
            amount,
        } => format!("pd:{}:{}:{}", hex::encode(account.0), asset.0, amount),
        PoolWithdraw {
            account,
            asset,
            shares,
        } => format!("pw:{}:{}:{}", hex::encode(account.0), asset.0, shares),
        Borrow {
            account,
            asset,
            amount,
        } => format!("b:{}:{}:{}", hex::encode(account.0), asset.0, amount),
        Repay {
            account,
            asset,
            amount,
        } => format!("r:{}:{}:{}", hex::encode(account.0), asset.0, amount),
        // Venues (E2): the F6 predicate compares a `vr:` fill with the
        // cited `int:` leaf.
        BondExecutor { account, amount } => {
            format!("eb:{}:{}", hex::encode(account.0), amount)
        }
        UnbondExecutor { account } => format!("eu:{}", hex::encode(account.0)),
        SubmitIntent {
            account,
            id,
            executor,
            venue,
            market,
            buy,
            qty,
            limit,
        } => format!(
            "in:{}:{}:{}:{}:{}:{}:{}:{}",
            hex::encode(account.0),
            id,
            hex::encode(executor.0),
            venue,
            market,
            u8::from(*buy),
            qty,
            limit
        ),
        CancelIntent { account, id } => format!("ic:{}:{}", hex::encode(account.0), id),
        VenueReport {
            executor,
            account,
            venue,
            intent,
            fill_qty,
            fill_px,
            equity,
            mm,
        } => format!(
            "vr:{}:{}:{}:{}:{}:{}:{}:{}",
            hex::encode(executor.0),
            hex::encode(account.0),
            venue,
            intent,
            fill_qty,
            fill_px,
            equity,
            mm
        ),
        // Triggers (E4).
        SetTrigger {
            account,
            id,
            below_bps,
            kind,
            a,
            b,
            c,
        } => format!(
            "ts:{}:{}:{}:{}:{}:{}:{}",
            hex::encode(account.0),
            id,
            below_bps,
            kind,
            a,
            b,
            c
        ),
        CancelTrigger { account, id } => format!("tc:{}:{}", hex::encode(account.0), id),
        // Native assets (E5): F1 (transfer) and F2 (over-issuance) parse
        // these; the new asset's id is the pre-state `nai:` leaf.
        IssueAsset {
            issuer,
            decimals,
            max_supply,
            mintable,
            initial,
            ..
        } => format!(
            "ia:{}:{}:{}:{}:{}",
            hex::encode(issuer.0),
            decimals,
            max_supply,
            u8::from(*mintable),
            initial
        ),
        Mint {
            issuer,
            asset,
            amount,
        } => format!("mi:{}:{}:{}", hex::encode(issuer.0), asset.0, amount),
        Transfer {
            from,
            to,
            asset,
            amount,
        } => format!(
            "t:{}:{}:{}:{}",
            hex::encode(from.0),
            hex::encode(to.0),
            asset.0,
            amount
        ),
        // Oracles and governance (H7): the frame rule reads the rows these
        // may touch (px:, bal:{acct}:1:, ob:, ast:).
        ReportPrice {
            oracle,
            asset,
            price,
        } => format!("rp:{}:{}:{}", hex::encode(oracle.0), asset.0, price),
        StakeOracle { account } => format!("os:{}", hex::encode(account.0)),
        UnstakeOracle { account } => format!("ou:{}", hex::encode(account.0)),
        SlashOracle {
            challenger,
            target,
            asset,
        } => format!(
            "ox:{}:{}:{}",
            hex::encode(challenger.0),
            hex::encode(target.0),
            asset.0
        ),
        FinalizeProposal {
            caller,
            proposal_id,
        } => format!("fp:{}:{}", hex::encode(caller.0), proposal_id),
        // H12: the proposal row gp:{npi}:{asset}:{key}:{value} (npi from
        // the pre tree, absent = 1).
        CreateProposal {
            creator,
            asset,
            key,
            value,
        } => format!(
            "cp:{}:{}:{}:{}",
            hex::encode(creator.0),
            asset.0,
            key,
            value
        ),
        // Vote, UpdateExternalPrice change no witness row.
        _ => format!("x:{unit_hex}"),
    }
}
impl Batch {
    pub fn from_applied(
        prev: &minuend_state::ChainState,
        engine: &mut Engine,
        applied: &[UnitId],
    ) -> Result<Self, SettleError> {
        if applied.is_empty() {
            return Err(SettleError::Empty);
        }
        if applied.len() > BATCH_MAX_UNITS as usize {
            return Err(SettleError::TooManyUnits);
        }
        let mut units = Vec::with_capacity(applied.len());
        for id in applied {
            let u = engine.dag.get(*id).cloned().ok_or(SettleError::Replay)?;
            units.push(u);
        }
        if engine.wit_trace.len() < applied.len() || engine.wit_count_trace.len() < applied.len() {
            return Err(SettleError::Replay);
        }
        let trace: Vec<String> =
            engine.wit_trace[engine.wit_trace.len() - applied.len()..].to_vec();
        let counts: Vec<String> = engine.wit_count_trace
            [engine.wit_count_trace.len() - applied.len()..]
            .iter()
            .map(|n| n.to_string())
            .collect();
        let unit_hexes: Vec<String> = applied.iter().map(|id| hex::encode(id.0)).collect();
        let mut units_set_sorted = unit_hexes.clone();
        units_set_sorted.sort();
        let mut ops = Vec::with_capacity(units.len());
        for ((u, h), id) in units.iter().zip(unit_hexes.iter()).zip(applied) {
            let ok = engine.unit_applied(id).ok_or(SettleError::Replay)?;
            ops.push(ops_element_for(h, &u.op, ok));
        }
        let trace_root = obyte_merkle::root(&trace);
        let units_root = obyte_merkle::root(&unit_hexes);
        let units_set_root = obyte_merkle::root(&units_set_sorted);
        let ops_root = obyte_merkle::root(&ops);
        let counts_root = obyte_merkle::root(&counts);
        // Height binding: adopt the next height BEFORE hashing state, so
        // meta_leaf commits the batch height and the checkpoint root is only
        // reproducible by a replay that lands on that same height
        // (validate_against enforces exactly that). `commit_height` also runs
        // every end-of-height hook (window prunes, bond releases).
        #[cfg(debug_assertions)]
        let pre_end = minuend_state::wit_leaves(&engine.state);
        engine.commit_height(prev.height + 1);
        let height = engine.state.height;
        // The committed wit_root is the witness root AFTER the hooks: it is
        // the pre-state of the next height's first unit (the dispute AA
        // anchors k == 0 at wit_root_<h-1>). Committing the last trace entry
        // instead let a hook that moves a balance (bond release) make an
        // honest k == 0 op look fraudulent.
        let post_leaves = minuend_state::wit_leaves(&engine.state);
        // H7: every honest step changes only the rows the frame rules
        // allow (the frame dispute AAs slash anything else).
        #[cfg(debug_assertions)]
        {
            let lt = &engine.wit_leaf_trace[engine.wit_leaf_trace.len() - applied.len()..];
            let pt = &engine.wit_pre_trace[engine.wit_pre_trace.len() - applied.len()..];
            for (k, op) in ops.iter().enumerate() {
                let v = frame::op_violation(op, &pt[k], &lt[k]);
                debug_assert!(v.is_none(), "frame: op {op} changed {v:?}");
            }
            let v = frame::end_violation(&pre_end, &post_leaves, height);
            debug_assert!(v.is_none(), "frame: end of height {height} changed {v:?}");
            let v = endval::end_value_violation(&pre_end, &post_leaves, height);
            debug_assert!(v.is_none(), "endval: end of height {height} wrote {v:?}");
            let v = poolflow::violation(&pre_end, &post_leaves, height);
            debug_assert!(v.is_none(), "poolflow: end of height {height} booked {v:?}");
        }
        let wit_root = obyte_merkle::root(&post_leaves);
        let wit_count = post_leaves.len() as u32;
        // H2: gov-nonce WAL hits disk exactly here, at batch commit — not at
        // ingest. If the batch is abandoned, the buffered nonces are dropped
        // with it (nothing burned on uncommitted batches).
        engine
            .flush_nonce_wal()
            .map_err(|_| SettleError::WalFlush)?;
        // gap 11: persistence hooks fire on the production commit path only
        // (replay validators run store-less engines, where both are no-ops).
        // Best-effort per the design's failure-mode table: a failed snapshot
        // write keeps the in-memory state authoritative and is retried at
        // the next cadence window; journal compaction is likewise non-fatal
        // (the WAL itself is fsynced synchronously inside gov_withdraw).
        let _ = engine.maybe_flush_snapshot();
        let _ = engine.compact_journal_if_needed();
        let last_unit = *applied.last().unwrap();
        let aa_shard_roots = minuend_state::aa_sharded_roots_of_state(&engine.state);
        Ok(Self {
            chain_id: CHAIN_ID.to_string(),
            checkpoint: Checkpoint {
                height,
                prev_state_hash: prev.state_root(),
                state_root: engine.state.state_root(),
                aa_root: minuend_state::aa_forest_hash(&aa_shard_roots),
                last_unit,
                seq: engine.state.seq,
                unit_ids: applied.to_vec(),
                aa_shard_roots,
                assertion_version: ASSERTION_VERSION,
                wit_root,
                trace_root,
                units_root,
                units_set_root,
                ops_root,
                counts_root,
                unit_count: applied.len() as u32,
                wit_count,
                validity_proof_hash: None,
                perp_burned: Some(engine.state.perp_burned),
            },
            units,
            deposit_evidences: Vec::new(),
            trace,
            ops,
            counts,
            leaf_trace: engine.wit_leaf_trace[engine.wit_leaf_trace.len() - applied.len()..]
                .to_vec(),
            end_leaves: post_leaves,
        })
    }
    pub fn temp_data_payload(&self) -> TempDataPayload {
        let (data, _) = self
            .temp_data_packages()
            .expect("batch must pack within PACK_SOURCE_CAP");
        // Canonical Obyte form (Phase 4.1): data_hash = hex(sha256(getJsonSource(data))),
        // data_length = UTF-8 byte length of that source — same contract as
        // obyte-local/post_batch.js `obyteDataHash`.
        let source = crate::obyte_hash::get_json_source(&data);
        let hash = crate::obyte_hash::get_data_hash(&data);
        TempDataPayload {
            data_length: source.len() as u64,
            data_hash: hex::encode(hash),
            data,
        }
    }
    /// One JSON string per applied unit: `{"u":unit,"t":trace,"o":ops,
    /// "c":counts,"l"?:leaves,"e"?:evidence}`. Include `e` iff
    /// AssetDeposit with a matching
    /// evidence by `aa_unit`; omit `l` iff that unit's leaf-trace entry is
    /// empty.
    pub fn frames(&self) -> Vec<String> {
        let mut evidence_by_anchor: HashMap<String, &DepositEvidence> = HashMap::new();
        for ev in &self.deposit_evidences {
            evidence_by_anchor.insert(ev.aa_unit.to_lowercase(), ev);
        }
        let mut out = Vec::with_capacity(self.units.len());
        for (k, u) in self.units.iter().enumerate() {
            let unit_json = serde_json::json!({
                "parents": u.parents.iter().map(|p| hex::encode(p.0)).collect::<Vec<_>>(),
                "op": serde_json::to_value(&u.op).unwrap(),
                "pubkey": hex::encode(u.pubkey),
                "sig": hex::encode(u.sig),
            });
            let mut frame = serde_json::Map::new();
            frame.insert("u".to_string(), unit_json);
            if let Some(t) = self.trace.get(k) {
                frame.insert("t".to_string(), serde_json::Value::String(t.clone()));
            }
            if let Some(o) = self.ops.get(k) {
                frame.insert("o".to_string(), serde_json::Value::String(o.clone()));
            }
            if let Some(c) = self.counts.get(k) {
                frame.insert("c".to_string(), serde_json::Value::String(c.clone()));
            }
            if let Some(l) = self.leaf_trace.get(k) {
                if !l.is_empty() {
                    frame.insert("l".to_string(), serde_json::to_value(l).unwrap());
                }
            }
            if k + 1 == self.units.len() && !self.end_leaves.is_empty() {
                frame.insert(
                    "w".to_string(),
                    serde_json::to_value(&self.end_leaves).unwrap(),
                );
            }
            let anchor: Option<[u8; 32]> = match &u.op {
                minuend_dag::Op::AssetDeposit { aa_unit, .. } => Some(*aa_unit),
                _ => None,
            };
            if let Some(a) = anchor {
                if let Some(ev) = evidence_by_anchor.get(&hex::encode(a).to_lowercase()) {
                    frame.insert("e".to_string(), serde_json::to_value(ev).unwrap());
                }
            }
            out.push(serde_json::to_string(&frame).unwrap());
        }
        out
    }
    /// Header scalars for the new wire: per-unit arrays are gone, only
    /// unchanged scalars plus blob/package pointers.
    pub fn header_json(&self) -> serde_json::Value {
        let mut data = serde_json::json!({
            "chain_id": self.chain_id,
            "height": self.checkpoint.height,
            "prev_state_hash": hex::encode(self.checkpoint.prev_state_hash),
            "state_root": hex::encode(self.checkpoint.state_root),
            "aa_root": self.checkpoint.aa_root,
            "aa_shard_roots": self.checkpoint.aa_shard_roots,
            "last_unit": hex::encode(self.checkpoint.last_unit.0),
            "seq": self.checkpoint.seq,
            "assertion_version": self.checkpoint.assertion_version,
            "wit_root": self.checkpoint.wit_root,
            "trace_root": self.checkpoint.trace_root,
            "units_root": self.checkpoint.units_root,
            "units_set_root": self.checkpoint.units_set_root,
            "unit_count": self.checkpoint.unit_count,
            "wit_count": self.checkpoint.wit_count,
            "ops_root": self.checkpoint.ops_root,
            "counts_root": self.checkpoint.counts_root,
        });
        if let Some(v) = &self.checkpoint.validity_proof_hash {
            data["validity_proof_hash"] = serde_json::Value::String(v.clone());
        }
        if let Some(v) = self.checkpoint.perp_burned {
            data["perp_burned"] = serde_json::json!(v.to_string());
        }
        data
    }
    /// Frames → packages → header+blobs. Single-package callers inline
    /// `frames_blob`; multi-package headers list the package **unit hashes**
    /// (filled by the poster after posting each package unit — Rust cannot
    /// know them), so watchers can `get_joint` each entry. Here `packages`
    /// is an empty placeholder array of the right length; the poster
    /// replaces it with real unit hashes before submitting the header.
    pub fn temp_data_packages(&self) -> Result<(serde_json::Value, Vec<String>), SettleError> {
        let frames = self.frames();
        if frames.is_empty() {
            return Err(SettleError::Empty);
        }
        let mut blobs = pack_frames(&frames);
        let over = blobs.iter().any(|b| {
            let obj = serde_json::json!({"package_blob": b});
            crate::obyte_hash::get_json_source(&obj).len() > PACK_SOURCE_CAP
        });
        if over {
            let stripped: Vec<String> = frames
                .iter()
                .map(|f| {
                    let mut v: serde_json::Value =
                        serde_json::from_str(f).unwrap_or(serde_json::Value::Null);
                    if let Some(m) = v.as_object_mut() {
                        m.remove("l");
                        m.remove("w");
                    }
                    serde_json::to_string(&v).unwrap()
                })
                .collect();
            blobs = pack_frames(&stripped);
            // Still over cap with all leaves stripped: print-only. The
            // oversize package cannot land on-chain (ocore rejects it), so
            // the header's packages can never assemble — watchers back off
            // on the missing joints instead of mis-challenging. Return the
            // data as-is rather than erroring (same posture as the legacy
            // 4MB leaf_trace cap).
        }
        let raw: Vec<Vec<u8>> = blobs
            .iter()
            .map(|b| decode_package_blob(b).unwrap_or_default())
            .collect();
        let root = data_root_hex(&raw);
        let mut header = self.header_json();
        if blobs.len() == 1 {
            header["frames_blob"] = serde_json::Value::String(blobs[0].clone());
            header["data_root"] = serde_json::Value::String(root);
        } else {
            header["packages"] = serde_json::to_value(vec![String::new(); blobs.len()]).unwrap();
            header["data_root"] = serde_json::Value::String(root);
        }
        Ok((header, blobs))
    }
    /// Validate this batch against `prev_root` with every ingest and check
    /// running on a scratch clone of `replay` (#14): an Err leaves the
    /// caller's engine exactly as it was (the watcher feeds its persistent
    /// engine through candidate batches), an Ok commits the replayed state
    /// back.
    pub fn validate_against(
        &self,
        prev_root: [u8; 32],
        replay: &mut Engine,
    ) -> Result<(), SettleError> {
        if self.chain_id != CHAIN_ID {
            return Err(SettleError::ChainMismatch);
        }
        let mut scratch = replay.clone();
        let result = self.validate_inner(prev_root, &mut scratch);
        if result.is_ok() {
            *replay = scratch;
        }
        result
    }

    fn validate_inner(&self, prev_root: [u8; 32], replay: &mut Engine) -> Result<(), SettleError> {
        if self.units.is_empty() {
            return Err(SettleError::Empty);
        }
        // H2: validation replays must never write gov nonces to the WAL —
        // only the committing engine (`from_applied`) persists them.
        replay.validating = true;
        replay.seed_replay_nonces();
        if replay.state.state_root() != prev_root {
            return Err(SettleError::PrevMismatch);
        }
        // Deposits the producer REJECTED are posted as `R:` and carry no
        // evidence (often there is no vault payment at all). Only the
        // deposits posted as applied need evidence and an endorsement; a
        // rejected one is replayed unendorsed, so it is rejected again
        // whatever the validator's own AA feed saw. (Demanding evidence for
        // every deposit unit let one bogus deposit unit jam an honest
        // batch, and endorsing every one replayed a deposit the producer
        // rejected for a lagging endorsement as applied.) A lying label
        // cannot help the producer: the replayed descriptors must match
        // the posted ops root.
        let posted_rejected =
            |i: usize| self.ops.len() == self.units.len() && self.ops[i].starts_with("R:");
        let applied_units: Vec<minuend_dag::Unit> = self
            .units
            .iter()
            .enumerate()
            .filter(|(i, _)| !posted_rejected(*i))
            .map(|(_, u)| u.clone())
            .collect();
        if applied_units
            .iter()
            .any(|u| matches!(u.op, minuend_dag::Op::AssetDeposit { .. }))
        {
            // H2: deposit anchors are no longer self-attested — every batch
            // carrying applied AssetDeposit ops must present independently
            // verifiable evidence (joint pays the vault the claimed amount
            // in the claimed asset). Any failure maps to DepositEvidence.
            // Pre-deploy (empty expected vault) evidence checks skip when
            // there are no evidences; evidences against an empty vault
            // string are rejected.
            let vault = expected_vault();
            if vault.is_empty() && !self.deposit_evidences.is_empty() {
                return Err(SettleError::DepositEvidence);
            }
            deposit_verify::verify_all(
                &applied_units,
                &self.deposit_evidences,
                &vault,
                &replay.state.assets,
            )
            .map_err(|_| SettleError::DepositEvidence)?;
        }
        // The endorsement is keyed by asset, so an anchor that paid one
        // asset can never credit another.
        // (A rejected duplicate of an applied deposit keeps the endorsement.)
        let key = |u: &minuend_dag::Unit| match &u.op {
            minuend_dag::Op::AssetDeposit { aa_unit, asset, .. } => Some((*aa_unit, *asset)),
            _ => None,
        };
        let endorsed: HashSet<([u8; 32], minuend_types::AssetId)> =
            applied_units.iter().filter_map(key).collect();
        for (i, u) in self.units.iter().enumerate() {
            if let Some(k) = key(u).filter(|k| posted_rejected(i) && !endorsed.contains(k)) {
                replay.state.deposits_allowed.remove(&k);
            }
        }
        replay.state.deposits_allowed.extend(endorsed);
        for u in &self.units {
            replay.ingest(u.clone()).map_err(|_| SettleError::Replay)?;
        }
        // Assertion commitment: version gate plus descriptor roots recomputed
        // from the replay (trace from the replay wit_trace, ops/units from
        // the batch units).
        if self.checkpoint.assertion_version != ASSERTION_VERSION {
            return Err(SettleError::RootMismatch);
        }
        if replay.wit_trace.len() < self.units.len()
            || replay.wit_count_trace.len() < self.units.len()
        {
            return Err(SettleError::Replay);
        }
        let replay_trace: Vec<String> =
            replay.wit_trace[replay.wit_trace.len() - self.units.len()..].to_vec();
        let replay_counts: Vec<String> = replay.wit_count_trace
            [replay.wit_count_trace.len() - self.units.len()..]
            .iter()
            .map(|n| n.to_string())
            .collect();
        let unit_hexes: Vec<String> = self
            .checkpoint
            .unit_ids
            .iter()
            .map(|id| hex::encode(id.0))
            .collect();
        let mut units_set_sorted = unit_hexes.clone();
        units_set_sorted.sort();
        let mut replay_ops = Vec::with_capacity(self.units.len());
        for ((u, h), id) in self
            .units
            .iter()
            .zip(unit_hexes.iter())
            .zip(&self.checkpoint.unit_ids)
        {
            let ok = replay.unit_applied(id).ok_or(SettleError::Replay)?;
            replay_ops.push(ops_element_for(h, &u.op, ok));
        }
        if obyte_merkle::root(&replay_trace) != self.checkpoint.trace_root
            || obyte_merkle::root(&unit_hexes) != self.checkpoint.units_root
            || obyte_merkle::root(&units_set_sorted) != self.checkpoint.units_set_root
            || obyte_merkle::root(&replay_ops) != self.checkpoint.ops_root
            || obyte_merkle::root(&replay_counts) != self.checkpoint.counts_root
        {
            return Err(SettleError::RootMismatch);
        }
        if self.checkpoint.unit_count as usize != self.units.len()
            || self.checkpoint.unit_count as usize != self.checkpoint.unit_ids.len()
        {
            return Err(SettleError::RootMismatch);
        }
        // Height + last-unit binding: the replay must land exactly one block
        // below the claimed checkpoint height and end on the same last unit;
        // then it adopts the checkpoint height so meta_leaf — which commits
        // state.height — can match the producer's root.
        if self.checkpoint.height != replay.state.height + 1 {
            return Err(SettleError::RootMismatch);
        }
        // M3/#37-15: the same end-of-height hooks as `from_applied` (same
        // height, same windows), so a replayed state and a produced state
        // carry identical pruned ledgers and released bonds.
        replay.commit_height(self.checkpoint.height);
        // wit_root commits the post-hook witness tree (see from_applied).
        let post_leaves = minuend_state::wit_leaves(&replay.state);
        if obyte_merkle::root(&post_leaves) != self.checkpoint.wit_root
            || post_leaves.len() as u32 != self.checkpoint.wit_count
        {
            return Err(SettleError::RootMismatch);
        }
        if self.checkpoint.last_unit != replay.state.last_unit {
            return Err(SettleError::RootMismatch);
        }
        // Sharded forest check (Phase 5.2): the replay must reproduce all
        // 16 shard roots exactly, and the committed aa_root must be the
        // forest hash over them — catches W divergence (ScoutDeposit) and
        // any per-shard leaf tampering before state_root is compared.
        let replay_shards = minuend_state::aa_sharded_roots_of_state(&replay.state);
        if replay_shards != self.checkpoint.aa_shard_roots
            || minuend_state::aa_forest_hash(&replay_shards) != self.checkpoint.aa_root
        {
            return Err(SettleError::RootMismatch);
        }
        if replay.state.state_root() != self.checkpoint.state_root {
            return Err(SettleError::RootMismatch);
        }
        // Witness arbor: leaf count matches, and the DA arrays carried for
        // watchers hash back to the committed roots.
        if obyte_merkle::root(&self.trace) != self.checkpoint.trace_root
            || obyte_merkle::root(&self.ops) != self.checkpoint.ops_root
            || obyte_merkle::root(&self.counts) != self.checkpoint.counts_root
        {
            return Err(SettleError::RootMismatch);
        }
        // `leaf_trace` (watcher DA): when present, each entry must equal the
        // replayed witness leaves after that unit — catches a liar post leaf
        // set before the watcher builds a predicate on it.
        if !self.leaf_trace.is_empty() {
            if self.leaf_trace.len() != self.units.len() {
                return Err(SettleError::RootMismatch);
            }
            let base = replay.wit_leaf_trace.len() - self.units.len();
            for (i, leaves) in self.leaf_trace.iter().enumerate() {
                if *leaves != replay.wit_leaf_trace[base + i] {
                    return Err(SettleError::RootMismatch);
                }
            }
        }
        // `end_leaves` (watcher DA): the replay's post-hook leaves, which
        // hash to the committed wit_root.
        if !self.end_leaves.is_empty()
            && (self.end_leaves != minuend_state::wit_leaves(&replay.state)
                || obyte_merkle::root(&self.end_leaves) != self.checkpoint.wit_root)
        {
            return Err(SettleError::RootMismatch);
        }
        Ok(())
    }
}

/// Recover deposit evidences from a posted `TempDataPayload.data` value.
/// The watcher replay path calls this before `Batch::validate_against` so
/// batches rebuilt from temp_data carry the same evidence set the operator
/// posted. Absent key → empty vec (legacy batches without deposits).
pub fn evidences_from_payload(
    data: &serde_json::Value,
) -> Result<Vec<DepositEvidence>, SettleError> {
    match data.get("deposit_evidences") {
        None | Some(serde_json::Value::Null) => Ok(Vec::new()),
        Some(v) => {
            serde_json::from_value(v.clone()).map_err(|_| SettleError::DepositContentMismatch)
        }
    }
}
/// Greedy pack: frames inside each package are joined by `\n`; every package
/// after the first starts with `\n`, and no package ends with `\n`. Thus
/// concatenating gunzipped packages yields newline-delimited frames without a
/// trailing empty frame, which remains readable by the pre-PR watcher.
/// `data_root` hashes the exact gunzipped package bytes before any consumer-side
/// legacy-boundary normalization. The source cap includes the prefix byte.
pub fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(raw).expect("gzip encode");
    enc.finish().expect("gzip finish")
}
pub fn gunzip_bytes(gz: &[u8]) -> Result<Vec<u8>, SettleError> {
    use flate2::read::GzDecoder;
    use std::io::Read;
    let mut dec = GzDecoder::new(gz);
    let mut out = Vec::new();
    dec.read_to_end(&mut out)
        .map_err(|_| SettleError::RootMismatch)?;
    Ok(out)
}
pub fn pack_frames_with_cap(frames: &[String], cap: usize) -> Vec<String> {
    use base64::Engine as _;
    if frames.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    let mut cur: Vec<&String> = Vec::new();
    let raw_for = |items: &[&String], package_index: usize| -> Vec<u8> {
        let mut raw = Vec::new();
        if package_index > 0 {
            raw.push(b'\n');
        }
        for (index, frame) in items.iter().enumerate() {
            if index > 0 {
                raw.push(b'\n');
            }
            raw.extend_from_slice(frame.as_bytes());
        }
        raw
    };
    let source_len = |items: &[&String], package_index: usize| -> usize {
        let gz = gzip_bytes(&raw_for(items, package_index));
        let b64 = base64::engine::general_purpose::STANDARD.encode(&gz);
        let obj = serde_json::json!({"package_blob": b64});
        crate::obyte_hash::get_json_source(&obj).len()
    };
    let flush = |cur: &mut Vec<&String>, out: &mut Vec<String>| {
        if cur.is_empty() {
            return;
        }
        let raw = raw_for(cur, out.len());
        let gz = gzip_bytes(&raw);
        out.push(base64::engine::general_purpose::STANDARD.encode(&gz));
        cur.clear();
    };
    for f in frames {
        let mut candidate = cur.clone();
        candidate.push(f);
        if !cur.is_empty() && source_len(&candidate, out.len()) > cap {
            flush(&mut cur, &mut out);
        }
        cur.push(f);
    }
    flush(&mut cur, &mut out);
    out
}
/// Pack with [`PACK_SOURCE_CAP`].
pub fn pack_frames(frames: &[String]) -> Vec<String> {
    pack_frames_with_cap(frames, PACK_SOURCE_CAP)
}
/// `data_root` = hex(sha256 of concatenated gunzipped blob bytes in package order).
pub fn data_root_hex(blobs: &[Vec<u8>]) -> String {
    let mut all = Vec::new();
    for b in blobs {
        all.extend_from_slice(b);
    }
    hex::encode(sha256(&all))
}
/// Decode one package blob: base64 → gunzip → raw frame bytes. Invalid gzip
/// maps to `BindingMismatch` at the caller (`RootMismatch` here).
pub fn decode_package_blob(b64: &str) -> Result<Vec<u8>, SettleError> {
    use base64::Engine as _;
    let gz = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| SettleError::RootMismatch)?;
    gunzip_bytes(&gz)
}
/// Parse one frame `{"u","t","o","c","l"?,"e"?}`. Returns
/// (unit, trace, ops, counts, leaves, evidence).
#[allow(clippy::type_complexity)]
pub fn unit_frame_from_json(
    v: &serde_json::Value,
) -> Result<
    (
        Unit,
        String,
        String,
        String,
        Vec<String>,
        Option<DepositEvidence>,
    ),
    SettleError,
> {
    let obj = v.as_object().ok_or(SettleError::Replay)?;
    let u = obj.get("u").ok_or(SettleError::Replay)?;
    let parents_json = u
        .get("parents")
        .and_then(|x| x.as_array())
        .ok_or(SettleError::Replay)?;
    let mut parents = Vec::with_capacity(parents_json.len());
    for p in parents_json {
        let s = p.as_str().ok_or(SettleError::Replay)?;
        let bytes = hex::decode(s).map_err(|_| SettleError::Replay)?;
        if bytes.len() != 32 {
            return Err(SettleError::Replay);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        parents.push(UnitId(arr));
    }
    let op: minuend_dag::Op =
        serde_json::from_value(u.get("op").cloned().ok_or(SettleError::Replay)?)
            .map_err(|_| SettleError::Replay)?;
    let pubkey_s = u
        .get("pubkey")
        .and_then(|x| x.as_str())
        .ok_or(SettleError::Replay)?;
    let sig_s = u
        .get("sig")
        .and_then(|x| x.as_str())
        .ok_or(SettleError::Replay)?;
    let pubkey_b = hex::decode(pubkey_s).map_err(|_| SettleError::Replay)?;
    let sig_b = hex::decode(sig_s).map_err(|_| SettleError::Replay)?;
    if pubkey_b.len() != 32 || sig_b.len() != 64 {
        return Err(SettleError::Replay);
    }
    let mut pubkey = [0u8; 32];
    let mut sig = [0u8; 64];
    pubkey.copy_from_slice(&pubkey_b);
    sig.copy_from_slice(&sig_b);
    let unit = Unit {
        parents,
        op,
        pubkey,
        sig,
    };
    let t = obj
        .get("t")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let o = obj
        .get("o")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let c = obj
        .get("c")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let l: Vec<String> = match obj.get("l") {
        None => Vec::new(),
        Some(v) => serde_json::from_value(v.clone()).map_err(|_| SettleError::RootMismatch)?,
    };
    let e: Option<DepositEvidence> = match obj.get("e") {
        None => None,
        Some(v) => Some(
            serde_json::from_value(v.clone()).map_err(|_| SettleError::DepositContentMismatch)?,
        ),
    };
    Ok((unit, t, o, c, l, e))
}
/// Rebuild a [`Batch`] from a header JSON plus decoded frame strings.
/// Header carries scalars (no per-unit arrays); frames carry units/trace/
/// ops/counts/leaves/evidences. `unit_ids` are re-derived via
/// `unit_id()`; a legacy header carrying `unit_ids` is cross-checked.
pub fn check_legacy_header(header: &serde_json::Value) -> Result<(), SettleError> {
    if header.get("chain_id").and_then(|v| v.as_str()) != Some(CHAIN_ID)
        || [
            "ledger_version",
            "domain",
            "genesis",
            "version",
            "binding",
            "anchor",
            "body",
            "nodes",
            "commitment",
            "units",
        ]
        .iter()
        .any(|&k| header.get(k).is_some())
    {
        return Err(SettleError::ChainMismatch);
    }
    if header.get("assertion_version").and_then(|v| v.as_u64())
        != Some(u64::from(ASSERTION_VERSION))
    {
        return Err(SettleError::RootMismatch);
    }
    Ok(())
}

pub fn batch_from_frames(
    header: &serde_json::Value,
    frames: &[String],
) -> Result<Batch, SettleError> {
    check_legacy_header(header)?;
    let chain_id = header
        .get("chain_id")
        .and_then(|v| v.as_str())
        .ok_or(SettleError::ChainMismatch)?
        .to_string();
    let height = header
        .get("height")
        .and_then(|v| v.as_u64())
        .ok_or(SettleError::RootMismatch)?;
    let prev_state_hash = header
        .get("prev_state_hash")
        .and_then(|v| v.as_str())
        .ok_or(SettleError::RootMismatch)?;
    let prev_bytes = hex::decode(prev_state_hash).map_err(|_| SettleError::RootMismatch)?;
    if prev_bytes.len() != 32 {
        return Err(SettleError::RootMismatch);
    }
    let mut prev_state_hash_arr = [0u8; 32];
    prev_state_hash_arr.copy_from_slice(&prev_bytes);
    let state_root_s = header
        .get("state_root")
        .and_then(|v| v.as_str())
        .ok_or(SettleError::RootMismatch)?;
    let state_root_b = hex::decode(state_root_s).map_err(|_| SettleError::RootMismatch)?;
    if state_root_b.len() != 32 {
        return Err(SettleError::RootMismatch);
    }
    let mut state_root = [0u8; 32];
    state_root.copy_from_slice(&state_root_b);
    let get_s = |k: &str| {
        header
            .get(k)
            .and_then(|v| v.as_str())
            .ok_or(SettleError::RootMismatch)
            .map(|s| s.to_string())
    };
    let aa_root = get_s("aa_root")?;
    let wit_root = get_s("wit_root")?;
    let trace_root = get_s("trace_root")?;
    let units_root = get_s("units_root")?;
    let units_set_root = get_s("units_set_root")?;
    let ops_root = get_s("ops_root")?;
    let counts_root = get_s("counts_root")?;
    let get_u = |k: &str| {
        header
            .get(k)
            .and_then(|v| v.as_u64())
            .ok_or(SettleError::RootMismatch)
    };
    // #37-20: a header count is an untrusted u64 from the batch JSON. A
    // truncating `as u32` would silently wrap (> 2^32 units hashes a
    // different corpus than the one committed), so the cast is checked and
    // the header is rejected instead. `seq` stays u64 by construction.
    let get_u32 = |k: &str| {
        let v = get_u(k)?;
        u32::try_from(v).map_err(|_| SettleError::RootMismatch)
    };
    let seq = get_u("seq")?;
    let assertion_version = get_u32("assertion_version")?;
    let unit_count = get_u32("unit_count")?;
    let wit_count = get_u32("wit_count")?;
    let last_unit_s = get_s("last_unit")?;
    let last_unit_b = hex::decode(&last_unit_s).map_err(|_| SettleError::RootMismatch)?;
    if last_unit_b.len() != 32 {
        return Err(SettleError::RootMismatch);
    }
    let mut last_unit_arr = [0u8; 32];
    last_unit_arr.copy_from_slice(&last_unit_b);
    let shards_json = header
        .get("aa_shard_roots")
        .and_then(|v| v.as_array())
        .ok_or(SettleError::RootMismatch)?;
    if shards_json.len() != minuend_state::AA_SHARD_COUNT {
        return Err(SettleError::RootMismatch);
    }
    let mut aa_shard_roots: [String; minuend_state::AA_SHARD_COUNT] = Default::default();
    for (i, s) in shards_json.iter().enumerate() {
        aa_shard_roots[i] = s.as_str().ok_or(SettleError::RootMismatch)?.to_string();
    }
    let validity_proof_hash = header
        .get("validity_proof_hash")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let perp_burned = header
        .get("perp_burned")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<u128>().ok());
    let mut units = Vec::with_capacity(frames.len());
    let mut trace = Vec::with_capacity(frames.len());
    let mut ops = Vec::with_capacity(frames.len());
    let mut counts = Vec::with_capacity(frames.len());
    let mut leaf_trace: Vec<Vec<String>> = Vec::with_capacity(frames.len());
    let mut deposit_evidences: Vec<DepositEvidence> = Vec::new();
    let mut derived_ids: Vec<UnitId> = Vec::with_capacity(frames.len());
    let mut end_leaves: Vec<String> = Vec::new();
    for f in frames {
        let v: serde_json::Value = serde_json::from_str(f).map_err(|_| SettleError::Replay)?;
        if let Some(w) = v.get("w") {
            end_leaves = serde_json::from_value(w.clone()).map_err(|_| SettleError::Replay)?;
        }
        let (unit, t, o, c, l, e) = unit_frame_from_json(&v)?;
        derived_ids.push(minuend_dag::unit_id(&unit));
        units.push(unit);
        trace.push(t);
        ops.push(o);
        counts.push(c);
        leaf_trace.push(l);
        if let Some(ev) = e {
            deposit_evidences.push(ev);
        }
    }
    if unit_count as usize != units.len() {
        return Err(SettleError::RootMismatch);
    }
    if let Some(header_ids) = header.get("unit_ids").and_then(|v| v.as_array()) {
        if header_ids.len() != derived_ids.len() {
            return Err(SettleError::RootMismatch);
        }
        for (i, h) in header_ids.iter().enumerate() {
            let s = h.as_str().ok_or(SettleError::RootMismatch)?;
            if s.to_lowercase() != hex::encode(derived_ids[i].0) {
                return Err(SettleError::RootMismatch);
            }
        }
    }
    Ok(Batch {
        chain_id,
        checkpoint: Checkpoint {
            height,
            prev_state_hash: prev_state_hash_arr,
            state_root,
            aa_shard_roots,
            aa_root,
            last_unit: UnitId(last_unit_arr),
            seq,
            unit_ids: derived_ids,
            assertion_version,
            wit_root,
            trace_root,
            units_root,
            units_set_root,
            ops_root,
            counts_root,
            unit_count,
            wit_count,
            validity_proof_hash,
            perp_burned,
        },
        units,
        deposit_evidences,
        trace,
        ops,
        counts,
        leaf_trace,
        end_leaves,
    })
}

pub fn pick_stable_winner(height: Height, posts: &[PostedBatch]) -> Option<&PostedBatch> {
    posts
        .iter()
        .filter(|p| p.stable && p.mci.is_some() && p.batch.checkpoint.height == height)
        .min_by(|a, b| {
            a.mci
                .unwrap()
                .cmp(&b.mci.unwrap())
                .then_with(|| a.obyte_unit.cmp(&b.obyte_unit))
        })
}

pub fn check_withdraw(claim: &WithdrawClaim, finalized_root: [u8; 32]) -> Result<(), SettleError> {
    if claim.proof.root != finalized_root {
        return Err(SettleError::BadMerkle);
    }
    if !verify_proof(&claim.proof) {
        return Err(SettleError::BadMerkle);
    }
    if claim.proof.account != claim.account {
        return Err(SettleError::BadMerkle);
    }
    // Bind the claimed amounts to the committed leaf preimage: rebuild the
    // binary account leaf from the proof's own fields and require it to hash
    // to proof.leaf. Without this, a forged-but-internally-consistent proof
    // (e.g. inflated collateral with matching siblings) would verify.
    let mut acct = minuend_account::Account::new(claim.proof.account);
    acct.balances = claim
        .proof
        .balances
        .iter()
        .map(|(a, (bal, _))| (*a, *bal))
        .collect();
    let leaf = minuend_state::account_leaf(&acct, &claim.proof.balances);
    if leaf != claim.proof.leaf {
        return Err(SettleError::BadMerkle);
    }
    // Claims are bounded by the proven balance of the claimed asset.
    let bal = claim
        .proof
        .balances
        .get(&claim.asset)
        .map(|(b, _)| *b)
        .unwrap_or(0);
    if claim.amount <= 0 || claim.amount > bal {
        return Err(SettleError::AmountExceedsBalance);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use minuend_dag::{genesis_id, sign_unit, unit_id, Op};
    use minuend_types::{account_id_from_pubkey, ExecStatus, COLLATERAL_ASSET, USD_SCALE};
    use std::collections::HashSet;

    fn sk(n: u8) -> [u8; 32] {
        [n; 32]
    }
    fn acct_of(secret: &[u8; 32]) -> AccountId {
        let pk = SigningKey::from_bytes(secret).verifying_key().to_bytes();
        account_id_from_pubkey(&pk)
    }

    /// 32-char uppercase [A-Z2-7] Obyte-style test address, varied by `n`.
    fn test_addr(n: u8) -> String {
        let mut bytes = vec![b'A'; 32];
        bytes[0] = b'A' + (n % 26);
        String::from_utf8(bytes).unwrap()
    }

    /// Minimal Obyte joint paying `amount` of `asset` (None = base collateral).
    /// `n` salts the timestamp so two joints never collide on unit hash;
    /// `payer` is the first author — must equal the sidechain op's bound
    /// `addr` for the evidence to verify (#8).
    fn payment_joint(n: u8, amount: u64, asset: Option<&str>, payer: &str) -> serde_json::Value {
        let outputs = serde_json::json!([{
            "address": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
            "amount": amount,
        }]);
        // The vault's deposit case reads trigger.data: {deposit:1} for base,
        // {deposit:1, asset:1} for the PERP stand-in (every asset-paying
        // fixture here is asset 1).
        let (payload, data) = match asset {
            None => (
                serde_json::json!({ "outputs": outputs }),
                serde_json::json!({ "deposit": 1 }),
            ),
            Some(a) => (
                serde_json::json!({ "outputs": outputs, "asset": a }),
                serde_json::json!({ "deposit": 1, "asset": 1 }),
            ),
        };
        serde_json::json!({
            "version": "4.0dev",
            "alt": "3",
            "authors": [{ "address": payer }],
            "messages": [
                { "app": "payment", "payload": payload },
                { "app": "data", "payload": data }
            ],
            "parent_units": [
                "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
            ],
            "last_ball": "abc",
            "last_ball_unit": "def",
            "timestamp": 1_234_567_890u64 + u64::from(n)
        })
    }

    /// Build an evidence whose aa_unit is the real hash of `joint`; the
    /// payer is taken from the joint's first author (verify_one demands
    /// author == payer == op.addr).
    fn evidence_from(
        joint: &serde_json::Value,
        amount: String,
        asset: minuend_types::AssetId,
    ) -> DepositEvidence {
        let h = obyte_hash::get_unit_hash(joint).unwrap();
        let payer = joint
            .get("authors")
            .and_then(|a| a.get(0))
            .and_then(|a| a.get("address"))
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        DepositEvidence {
            aa_unit: hex::encode(h),
            asset,
            amount,
            vault_address: crate::TEST_VAULT_ADDRESS.to_string(),
            payer,
            joint: joint.clone(),
            mirror_def: None,
        }
    }

    fn seed_batch() -> (Engine, Engine, Vec<UnitId>, [u8; 32], Vec<DepositEvidence>) {
        let mut eng = Engine::new();
        eng.state.deposits_allowed = (0u8..=255)
            .flat_map(|b| {
                [
                    ([b; 32], minuend_types::COLLATERAL_ASSET),
                    ([b; 32], minuend_types::PERP_ASSET_ID),
                ]
            })
            .collect();
        let prev_root = eng.state.state_root();
        let pre = eng.clone();
        let g = genesis_id();
        let alice = sk(1);
        let bob = sk(2);
        let mut applied = Vec::new();
        // Evidence-consistent deposit anchors: the joint is hashed with the same
        // getUnitHash port the verifier uses, so evidence and op agree by construction.
        let j1 = payment_joint(1, 10_000 * USD_SCALE, None, &test_addr(1));
        let a1: [u8; 32] = obyte_hash::get_unit_hash(&j1).unwrap();
        // The AA feed endorses exactly these unit hashes (arbitrary bytes, not
        // covered by the blanket [b; 32] preseed below).
        eng.state
            .deposits_allowed
            .insert((a1, minuend_types::COLLATERAL_ASSET));
        let d1 = sign_unit(
            vec![g],
            Op::AssetDeposit {
                asset: minuend_types::COLLATERAL_ASSET,
                account: acct_of(&alice),
                addr: test_addr(1),
                amount: 10_000 * USD_SCALE as i128,
                aa_unit: a1,
            },
            &alice,
        );
        applied.push(unit_id(&d1));
        eng.ingest(d1).unwrap();
        let j2 = payment_joint(2, 10_000 * USD_SCALE, None, &test_addr(2));
        let a2: [u8; 32] = obyte_hash::get_unit_hash(&j2).unwrap();
        eng.state
            .deposits_allowed
            .insert((a2, minuend_types::COLLATERAL_ASSET));
        let d2 = sign_unit(
            vec![applied[0]],
            Op::AssetDeposit {
                asset: minuend_types::COLLATERAL_ASSET,
                account: acct_of(&bob),
                addr: test_addr(2),
                amount: 10_000 * USD_SCALE as i128,
                aa_unit: a2,
            },
            &bob,
        );
        applied.push(unit_id(&d2));
        eng.ingest(d2).unwrap();
        // Two withdrawals (the order book is gone; these exercise the
        // ops/trace commitments with non-deposit ops).
        let wb = sign_unit(
            vec![applied[1]],
            Op::AssetWithdraw {
                asset: minuend_types::COLLATERAL_ASSET,
                account: acct_of(&bob),
                amount: 1_000 * USD_SCALE as i128,
                nonce: 1,
            },
            &bob,
        );
        applied.push(unit_id(&wb));
        eng.ingest(wb).unwrap();
        let wa = sign_unit(
            vec![applied[2]],
            Op::AssetWithdraw {
                asset: minuend_types::COLLATERAL_ASSET,
                account: acct_of(&alice),
                amount: 2_000 * USD_SCALE as i128,
                nonce: 1,
            },
            &alice,
        );
        applied.push(unit_id(&wa));
        eng.ingest(wa).unwrap();
        let evidences = vec![
            evidence_from(
                &j1,
                (10_000 * USD_SCALE as i128).to_string(),
                minuend_types::COLLATERAL_ASSET,
            ),
            evidence_from(
                &j2,
                (10_000 * USD_SCALE as i128).to_string(),
                minuend_types::COLLATERAL_ASSET,
            ),
        ];
        (eng, pre, applied, prev_root, evidences)
    }

    #[test]
    fn replay_batch_same_root() {
        let (mut eng, mut pre, applied, prev_root, evidences) = seed_batch();
        let mut batch = Batch::from_applied(&pre.state, &mut eng, &applied).unwrap();
        batch.deposit_evidences = evidences;
        batch.validate_against(prev_root, &mut pre).unwrap();
        assert_eq!(pre.state.state_root(), eng.state.state_root());
    }
    #[test]
    fn assertion_roots_committed_and_verified() {
        let (mut eng, mut pre, applied, prev_root, evidences) = seed_batch();
        let mut batch = Batch::from_applied(&pre.state, &mut eng, &applied).unwrap();
        batch.deposit_evidences = evidences;
        let cp = &batch.checkpoint;
        assert_eq!(cp.assertion_version, minuend_types::ASSERTION_VERSION);
        for r in [
            &cp.wit_root,
            &cp.trace_root,
            &cp.units_root,
            &cp.units_set_root,
            &cp.ops_root,
        ] {
            assert_eq!(r.len(), minuend_types::OBYTE_MERKLE_ROOT_LEN);
        }
        assert_eq!(cp.unit_count as usize, applied.len());
        assert_eq!(cp.unit_count as usize, batch.trace.len());
        assert_eq!(cp.unit_count as usize, batch.ops.len());
        assert_eq!(
            cp.wit_count as usize,
            minuend_state::wit_leaves(&eng.state).len()
        );
        // No end-of-height hook moved anything here, so the post-hook
        // root equals the last trace entry.
        assert_eq!(cp.wit_root, *batch.trace.last().unwrap());
        let payload = batch.temp_data_payload();
        for k in [
            "assertion_version",
            "wit_root",
            "trace_root",
            "units_root",
            "units_set_root",
            "unit_count",
            "wit_count",
            "ops_root",
            "frames_blob",
            "data_root",
        ] {
            assert!(payload.data.get(k).is_some(), "missing temp_data key {k}");
        }
        batch.validate_against(prev_root, &mut pre).unwrap();
    }
    #[test]
    fn tampered_assertion_roots_are_root_mismatch() {
        for field in ["trace", "wit", "count"] {
            let (mut eng, mut pre, applied, prev_root, evidences) = seed_batch();
            let mut batch = Batch::from_applied(&pre.state, &mut eng, &applied).unwrap();
            batch.deposit_evidences = evidences;
            match field {
                "trace" => batch.checkpoint.trace_root = batch.checkpoint.ops_root.clone(),
                "wit" => batch.checkpoint.wit_root = batch.checkpoint.trace_root.clone(),
                _ => batch.checkpoint.unit_count += 1,
            }
            assert_eq!(
                batch.validate_against(prev_root, &mut pre),
                Err(SettleError::RootMismatch),
                "field {field} must be committed"
            );
        }
    }

    #[test]
    fn mutated_state_root_mismatches() {
        let (mut eng, mut pre, applied, prev_root, evidences) = seed_batch();
        let mut batch = Batch::from_applied(&pre.state, &mut eng, &applied).unwrap();
        batch.deposit_evidences = evidences;
        batch.checkpoint.state_root[0] ^= 0xff;
        assert_eq!(
            batch.validate_against(prev_root, &mut pre),
            Err(SettleError::RootMismatch)
        );
    }

    #[test]
    fn merkle_and_withdraw() {
        let (eng, _, _, _, _) = seed_batch();
        let alice = acct_of(&sk(1));
        let proof = eng.state.account_proof(alice);
        assert!(verify_proof(&proof));
        let root = eng.state.state_root();
        let claim = WithdrawClaim {
            account: alice,
            asset: COLLATERAL_ASSET,
            amount: 1,
            proof: proof.clone(),
        };
        check_withdraw(&claim, root).unwrap();
        let mut bad = claim;
        bad.amount = proof.balances[&COLLATERAL_ASSET].0 + 1;
        assert_eq!(
            check_withdraw(&bad, root),
            Err(SettleError::AmountExceedsBalance)
        );
        // An asset the account never held proves a zero balance.
        let mut perp_claim = bad.clone();
        perp_claim.asset = minuend_types::PERP_ASSET_ID;
        perp_claim.amount = 1;
        assert_eq!(
            check_withdraw(&perp_claim, root),
            Err(SettleError::AmountExceedsBalance)
        );
        let other = acct_of(&sk(9));
        let p2 = eng.state.account_proof(other);
        assert_ne!(p2.leaf, proof.leaf);
        let fail = WithdrawClaim {
            account: other,
            asset: COLLATERAL_ASSET,
            amount: 1,
            proof: proof.clone(),
        };
        assert!(check_withdraw(&fail, root).is_err());
    }

    #[test]
    fn pick_stable_winner_rules() {
        let (mut eng, pre, applied, _, _) = seed_batch();
        let batch = Batch::from_applied(&pre.state, &mut eng, &applied).unwrap();
        let a = PostedBatch {
            batch: batch.clone(),
            obyte_unit: [1; 32],
            mci: Some(10),
            stable: false,
        };
        let b = PostedBatch {
            batch: batch.clone(),
            obyte_unit: [2; 32],
            mci: Some(20),
            stable: true,
        };
        let h = batch.checkpoint.height;
        assert_eq!(
            pick_stable_winner(h, &[a.clone(), b.clone()])
                .unwrap()
                .obyte_unit,
            [2; 32]
        );
        let a2 = PostedBatch {
            batch: batch.clone(),
            obyte_unit: [1; 32],
            mci: Some(10),
            stable: true,
        };
        assert_eq!(pick_stable_winner(h, &[a2, b]).unwrap().obyte_unit, [1; 32]);
        let none = PostedBatch {
            batch,
            obyte_unit: [3; 32],
            mci: Some(1),
            stable: false,
        };
        assert!(pick_stable_winner(h, &[none]).is_none());
    }

    #[test]
    fn events_are_optimistic() {
        let (eng, _, _, _, _) = seed_batch();
        for e in &eng.log {
            if let minuend_exec::ExecEvent::Applied { status, .. } = e {
                assert_eq!(*status, ExecStatus::Optimistic);
            }
        }
    }

    #[test]
    fn optimistic_then_checkpoint() {
        let (mut eng, mut pre, applied, prev_root, evidences) = seed_batch();
        let alice = acct_of(&sk(1));
        let bob = acct_of(&sk(2));
        assert_eq!(
            eng.state.accounts.get(&alice).unwrap().collateral(),
            8_000 * USD_SCALE as i128
        );
        assert_eq!(
            eng.state.accounts.get(&bob).unwrap().collateral(),
            9_000 * USD_SCALE as i128
        );
        let applied_n = eng
            .log
            .iter()
            .filter(|e| match e {
                minuend_exec::ExecEvent::Applied { status, .. } => {
                    assert_eq!(*status, ExecStatus::Optimistic);
                    true
                }
                _ => false,
            })
            .count();
        assert_eq!(applied_n, 4);
        let mut batch = Batch::from_applied(&pre.state, &mut eng, &applied).unwrap();
        batch.deposit_evidences = evidences;
        batch.validate_against(prev_root, &mut pre).unwrap();
    }

    #[test]
    fn rejected_deposit_in_an_honest_batch_validates() {
        // A deposit the producer rejected (its vault payment was not
        // endorsed when it applied: watcher lag, a bounced payment, or no
        // payment at all) is posted as R: with no evidence. Replay used to
        // demand evidence for EVERY deposit unit and endorse every one, so
        // the honest batch failed validation (anyone could jam the
        // operator with one bogus deposit unit), and a lagging deposit
        // with evidence replayed as applied.
        for with_evidence in [false, true] {
            let (mut eng, pre, mut applied, prev_root, mut evidences) = seed_batch();
            let j3 = payment_joint(3, 500 * USD_SCALE, None, &test_addr(3));
            let a3: [u8; 32] = obyte_hash::get_unit_hash(&j3).unwrap();
            let d3 = sign_unit(
                vec![*applied.last().unwrap()],
                Op::AssetDeposit {
                    asset: minuend_types::COLLATERAL_ASSET,
                    account: acct_of(&sk(3)),
                    addr: test_addr(3),
                    amount: 500 * USD_SCALE as i128,
                    aa_unit: a3,
                },
                &sk(3),
            );
            let id3 = unit_id(&d3);
            applied.push(id3);
            eng.ingest(d3).unwrap();
            assert_eq!(eng.unit_applied(&id3), Some(false), "not endorsed");
            if with_evidence {
                evidences.push(evidence_from(
                    &j3,
                    (500 * USD_SCALE as i128).to_string(),
                    minuend_types::COLLATERAL_ASSET,
                ));
            }
            let mut batch = Batch::from_applied(&pre.state, &mut eng, &applied).unwrap();
            assert!(batch.ops[4].starts_with("R:"));
            batch.deposit_evidences = evidences;
            let mut replay = pre.clone();
            assert_eq!(
                batch.validate_against(prev_root, &mut replay),
                Ok(()),
                "evidence {with_evidence}"
            );
        }
        // A rejected duplicate of an applied deposit (same anchor) must not
        // take the applied one's endorsement away.
        let (mut eng, pre, mut applied, prev_root, evidences) = seed_batch();
        let j1 = payment_joint(1, 10_000 * USD_SCALE, None, &test_addr(1));
        let a1: [u8; 32] = obyte_hash::get_unit_hash(&j1).unwrap();
        let dup = sign_unit(
            vec![*applied.last().unwrap()],
            Op::AssetDeposit {
                asset: minuend_types::COLLATERAL_ASSET,
                account: acct_of(&sk(1)),
                addr: test_addr(1),
                amount: 10_000 * USD_SCALE as i128,
                aa_unit: a1,
            },
            &sk(1),
        );
        let did = unit_id(&dup);
        applied.push(did);
        eng.ingest(dup).unwrap();
        assert_eq!(eng.unit_applied(&did), Some(false), "duplicate anchor");
        let mut batch = Batch::from_applied(&pre.state, &mut eng, &applied).unwrap();
        batch.deposit_evidences = evidences;
        let mut replay = pre.clone();
        assert_eq!(batch.validate_against(prev_root, &mut replay), Ok(()));
    }

    #[test]
    fn reused_withdraw_nonce_replays_rejected_like_production() {
        // Batch 1 commits alice's withdrawal nonce 1. In batch 2 alice signs
        // a new withdrawal reusing nonce 1: the producer rejects it
        // (DuplicateNonce). A validator replaying batch 2 from the batch-1
        // state (a clone of the producer, or a restored snapshot) used to
        // judge nonces only by its replay-local watermark, which starts
        // empty there, so it applied the withdrawal and the honest batch
        // failed validation.
        let (mut eng, pre, applied, _, evidences) = seed_batch();
        let mut b1 = Batch::from_applied(&pre.state, &mut eng, &applied).unwrap();
        b1.deposit_evidences = evidences;
        let prev2 = eng.clone();
        let w = sign_unit(
            vec![*applied.last().unwrap()],
            Op::AssetWithdraw {
                asset: minuend_types::COLLATERAL_ASSET,
                account: acct_of(&sk(1)),
                amount: 3 * USD_SCALE as i128,
                nonce: 1,
            },
            &sk(1),
        );
        let wid = unit_id(&w);
        eng.ingest(w).unwrap();
        assert_eq!(eng.unit_applied(&wid), Some(false), "nonce 1 reused");
        let b2 = Batch::from_applied(&prev2.state, &mut eng, &[wid]).unwrap();
        let mut replay = prev2.clone();
        assert_eq!(
            b2.validate_against(prev2.state.state_root(), &mut replay),
            Ok(())
        );
    }

    #[test]
    fn unbacked_gov_deposit_bounces() {
        // A PERP AssetDeposit whose aa_unit was never posted on-chain bounces exactly
        // like a collateral Deposit instead of crediting PERP.
        let mut eng = Engine::new();
        // NOTE: deliberately NOT endorsing [0; 32] — the test asserts the
        // unbacked PERP AssetDeposit bounce path.
        eng.state.deposits_allowed = (1u8..=255)
            .flat_map(|b| {
                [
                    ([b; 32], minuend_types::COLLATERAL_ASSET),
                    ([b; 32], minuend_types::PERP_ASSET_ID),
                ]
            })
            .collect();
        let g = genesis_id();
        let alice = acct_of(&sk(1));
        let d = sign_unit(
            vec![g],
            Op::AssetDeposit {
                asset: minuend_types::COLLATERAL_ASSET,
                account: alice,
                addr: test_addr(1),
                amount: 10_000 * USD_SCALE as i128,
                aa_unit: [1; 32],
            },
            &sk(1),
        );
        let did = unit_id(&d);
        eng.ingest(d).unwrap();
        let gov = sign_unit(
            vec![did],
            Op::AssetDeposit {
                asset: minuend_types::PERP_ASSET_ID,
                account: alice,
                addr: test_addr(1),
                amount: 5_000,
                aa_unit: [0; 32],
            },
            &sk(1),
        );
        let evs = eng.ingest(gov).unwrap();
        assert!(evs.iter().any(|e| matches!(
            e,
            minuend_exec::ExecEvent::Rejected {
                reason: minuend_exec::RejectReason::UnbackedDeposit,
                ..
            }
        )));
        assert_eq!(eng.state.perp_balance(alice), 0);
    }

    #[test]
    fn gov_deposit_replay_requires_carried_unit() {
        // The validator injects aa_units ONLY from PERP AssetDeposit units the batch
        // actually carries. Strip the unit and the claimed PERP credit is no
        // longer reproducible: validate_against must fail.
        let (mut eng, mut pre, mut applied, prev_root, mut evidences) = seed_batch();
        let alice = acct_of(&sk(1));
        // PERP joint paying exactly the governed asset id.
        let gj = payment_joint(
            3,
            5_000,
            Some(&hex::encode(minuend_types::PERP_ASSET)),
            &test_addr(1),
        );
        let ga: [u8; 32] = obyte_hash::get_unit_hash(&gj).unwrap();
        evidences.push(evidence_from(
            &gj,
            5_000.to_string(),
            minuend_types::PERP_ASSET_ID,
        ));
        // Production side: the AA feed endorsed this PERP unit too.
        eng.state
            .deposits_allowed
            .insert((ga, minuend_types::PERP_ASSET_ID));
        let gov = sign_unit(
            vec![*applied.last().unwrap()],
            Op::AssetDeposit {
                asset: minuend_types::PERP_ASSET_ID,
                account: alice,
                addr: test_addr(1),
                amount: 5_000,
                aa_unit: ga,
            },
            &sk(1),
        );
        let gid = unit_id(&gov);
        applied.push(gid);
        eng.ingest(gov).unwrap();
        let mut batch = Batch::from_applied(&pre.state, &mut eng, &applied).unwrap();
        batch.deposit_evidences = evidences;
        // validate_against consumes the replay engine, so prove the intact
        // batch against a copy and the stripped batch against the original.
        let mut intact = pre.clone();
        batch.validate_against(prev_root, &mut intact).unwrap();
        batch.units.retain(|u| unit_id(u) != gid);
        assert!(batch.validate_against(prev_root, &mut pre).is_err());
    }

    #[test]
    fn aa_root_balance_leaves_match_hand_computed() {
        use minuend_state::AaLeaf;
        let leaf = |addr: &str, asset: u32, bal: Usd, w: i128| AaLeaf {
            addr: addr.to_string(),
            asset: minuend_types::AssetId(asset),
            balance: bal,
            withdrawn: w,
        };
        let pairs = vec![leaf("ADDRB", 0, 700, 5), leaf("ADDRA", 1, 20, 0)];
        let root = minuend_state::aa_root_of(&pairs);
        // Hand-compute over the same tree the AA reconstructs in Oscript:
        // leaf = sha256_hex("bal:" || addr || ":" || asset || ":" || balance
        //                    || ":" || withdrawn),
        // leaves sorted, parent = sha256_hex(left || right).
        let mut leaves: Vec<String> = [
            "bal:ADDRB:0:700:5".to_string(),
            "bal:ADDRA:1:20:0".to_string(),
        ]
        .iter()
        .map(|s| hex::encode(sha256(s.as_bytes())))
        .collect();
        leaves.sort();
        let expected = hex::encode(sha256(format!("{}{}", leaves[0], leaves[1]).as_bytes()));
        assert_eq!(root, expected);
        // Golden vector (pinned): any drift in the leaf preimage format
        // breaks the vault AA's recomputation, so the bytes are frozen here.
        assert_eq!(pairs[0].hash(), hex::encode(sha256(b"bal:ADDRB:0:700:5")));
    }

    #[test]
    fn tampered_aa_shard_roots_are_root_mismatch() {
        // Phase 5.2: a watcher replay must reproduce all 16 shard roots;
        // flipping one entry of the committed forest fails validation.
        let (mut eng, mut pre, applied, prev_root, evidences) = seed_batch();
        let mut batch = Batch::from_applied(&pre.state, &mut eng, &applied).unwrap();
        batch.deposit_evidences = evidences;
        batch.checkpoint.aa_shard_roots[3] = "0".repeat(64);
        assert_eq!(
            batch.validate_against(prev_root, &mut pre),
            Err(SettleError::RootMismatch)
        );
    }
    #[test]
    fn tampered_aa_root_is_root_mismatch() {
        let (mut eng, mut pre, applied, prev_root, evidences) = seed_batch();
        let mut batch = Batch::from_applied(&pre.state, &mut eng, &applied).unwrap();
        batch.deposit_evidences = evidences;
        batch.checkpoint.aa_root.push('0');
        assert_eq!(
            batch.validate_against(prev_root, &mut pre),
            Err(SettleError::RootMismatch)
        );
    }

    #[test]
    fn forged_proof_fields_fail_leaf_recompute() {
        // A proof whose declared collateral was inflated no longer hashes to
        // its own committed leaf: check_withdraw must reject it before any
        // amount check can pass.
        let (eng, _, _, _, _) = seed_batch();
        // Bind an address so the account enters the AA tree.
        let alice = acct_of(&sk(1));
        assert!(eng.state.aa_addresses.contains_key(&alice));
        let proof = eng.state.account_proof(alice);
        let claim = WithdrawClaim {
            account: alice,
            asset: COLLATERAL_ASSET,
            amount: 1,
            proof,
        };
        check_withdraw(&claim, claim.proof.root).unwrap();

        let (eng2, _, _, _, _) = seed_batch();
        let alice2 = acct_of(&sk(1));
        let mut bad_proof = eng2.state.account_proof(alice2);
        bad_proof.balances.get_mut(&COLLATERAL_ASSET).unwrap().0 += 1; // forge one extra USD of collateral
        let forged = WithdrawClaim {
            account: alice2,
            asset: COLLATERAL_ASSET,
            amount: 1,
            proof: bad_proof,
        };
        assert_eq!(
            check_withdraw(&forged, forged.proof.root),
            Err(SettleError::BadMerkle)
        );
    }

    // -----------------------------------------------------------------------
    // Phase 1: pruning consistency (M3) + deposit evidence verification (H2)

    /// Fixture: engine with one endorsed base deposit applied; returns the
    /// pre-ingest snapshot (replay seed), the unit, its id and evidence.
    fn one_deposit_fixture() -> (Engine, Engine, Unit, UnitId, DepositEvidence) {
        let mut eng = Engine::new();
        let j = payment_joint(9, 5_000_000_000, None, &test_addr(4));
        let a: [u8; 32] = obyte_hash::get_unit_hash(&j).unwrap();
        eng.state
            .deposits_allowed
            .insert((a, minuend_types::COLLATERAL_ASSET));
        let pre = eng.clone();
        let secret = sk(4);
        let d = sign_unit(
            vec![genesis_id()],
            Op::AssetDeposit {
                asset: minuend_types::COLLATERAL_ASSET,
                account: acct_of(&secret),
                addr: test_addr(4),
                amount: 5_000_000_000,
                aa_unit: a,
            },
            &secret,
        );
        let id = unit_id(&d);
        eng.ingest(d.clone()).unwrap();
        let ev = evidence_from(
            &j,
            5_000_000_000i128.to_string(),
            minuend_types::COLLATERAL_ASSET,
        );
        (eng, pre, d, id, ev)
    }

    #[test]
    fn legal_evidence_passes_validate_against() {
        let (mut eng, pre, _, id, ev) = one_deposit_fixture();
        let batch = Batch::from_applied(&pre.state, &mut eng, &[id]).unwrap();
        let mut batch_with_ev = batch;
        batch_with_ev.deposit_evidences = vec![ev];
        let mut rp = pre.clone();
        batch_with_ev
            .validate_against(pre.state.state_root(), &mut rp)
            .unwrap();
        assert_eq!(rp.state.state_root(), eng.state.state_root());
    }

    #[test]
    fn tampered_amount_is_rejected() {
        let (mut eng, pre, _, id, mut ev) = one_deposit_fixture();
        ev.amount = "5000000001".to_string();
        let mut batch = Batch::from_applied(&pre.state, &mut eng, &[id]).unwrap();
        batch.deposit_evidences = vec![ev];
        assert_eq!(
            batch.validate_against(pre.state.state_root(), &mut pre.clone()),
            Err(SettleError::DepositEvidence)
        );
    }

    #[test]
    fn missing_joint_is_rejected() {
        let (mut eng, pre, _, id, _) = one_deposit_fixture();
        let mut batch = Batch::from_applied(&pre.state, &mut eng, &[id]).unwrap();
        batch.deposit_evidences = vec![]; // no joint at all
        assert_eq!(
            batch.validate_against(pre.state.state_root(), &mut pre.clone()),
            Err(SettleError::DepositEvidence)
        );
    }

    #[test]
    fn payee_mismatch_is_rejected() {
        let (mut eng, pre, _, id, mut ev) = one_deposit_fixture();
        ev.vault_address = "SOMEBODYELSE".to_string(); // != expected vault
        let mut batch = Batch::from_applied(&pre.state, &mut eng, &[id]).unwrap();
        batch.deposit_evidences = vec![ev];
        assert_eq!(
            batch.validate_against(pre.state.state_root(), &mut pre.clone()),
            Err(SettleError::DepositEvidence)
        );
    }

    #[test]
    fn perp_asset_mismatch_is_rejected() {
        // PERP-class evidence whose joint pays some OTHER asset id.
        let mut eng = Engine::new();
        let wrong_asset = hex::encode([7u8; 32]); // != PERP_ASSET ([0u8;32])
        let j = payment_joint(8, 5_000, Some(&wrong_asset), &test_addr(5));
        let a: [u8; 32] = obyte_hash::get_unit_hash(&j).unwrap();
        eng.state
            .deposits_allowed
            .insert((a, minuend_types::PERP_ASSET_ID));
        let pre = eng.clone();
        let secret = sk(5);
        let g = sign_unit(
            vec![genesis_id()],
            Op::AssetDeposit {
                asset: minuend_types::PERP_ASSET_ID,
                account: acct_of(&secret),
                addr: test_addr(5),
                amount: 5_000,
                aa_unit: a,
            },
            &secret,
        );
        let id = unit_id(&g);
        eng.ingest(g).unwrap();
        let mut batch = Batch::from_applied(&pre.state, &mut eng, &[id]).unwrap();
        batch.deposit_evidences = vec![evidence_from(
            &j,
            5_000i128.to_string(),
            minuend_types::PERP_ASSET_ID,
        )];
        assert_eq!(
            batch.validate_against(pre.state.state_root(), &mut pre.clone()),
            Err(SettleError::DepositEvidence)
        );
    }

    #[test]
    fn asset_ops_descriptors_carry_the_asset() {
        let a = AccountId([0xab; 32]);
        let hexa = hex::encode(a.0);
        let d = Op::AssetDeposit {
            account: a,
            asset: minuend_types::PERP_ASSET_ID,
            addr: test_addr(1),
            amount: 42,
            aa_unit: [1; 32],
        };
        assert_eq!(ops_element("ff", &d), format!("d:{hexa}:1:42"));
        let w = Op::AssetWithdraw {
            account: a,
            asset: COLLATERAL_ASSET,
            amount: 7,
            nonce: 9,
        };
        assert_eq!(ops_element("ff", &w), format!("w:{hexa}:0:7:9"));
        let l = Op::Liquidate {
            caller: a,
            target: AccountId([0xcd; 32]),
            debt_asset: COLLATERAL_ASSET,
            seize_asset: minuend_types::AssetId(2),
            max_repay: 5,
        };
        assert_eq!(
            ops_element("ff", &l),
            format!("L:{hexa}:{}:0:2:5", hex::encode([0xcdu8; 32]))
        );
        let t = Op::Transfer {
            from: a,
            to: AccountId([0xcd; 32]),
            asset: minuend_types::AssetId(3),
            amount: 9,
        };
        assert_eq!(
            ops_element("ff", &t),
            format!("t:{hexa}:{}:3:9", hex::encode([0xcdu8; 32]))
        );
        let i = Op::IssueAsset {
            issuer: a,
            symbol: [b'X'; 16],
            decimals: 2,
            max_supply: 100,
            mintable: false,
            initial: 7,
        };
        assert_eq!(ops_element("ff", &i), format!("ia:{hexa}:2:100:0:7"));
        // Rejected: the op's fields are never committed, only the unit.
        assert_eq!(ops_element_for("ff", &w, false), "R:ff");
        assert_eq!(ops_element_for("ff", &w, true), ops_element("ff", &w));
    }

    /// The vault AA's fixed asset table (C4) must mirror every vault-held
    /// entry of the genesis registry: a sidechain asset the vault cannot
    /// map would be creditable but never withdrawable, and vice versa.
    #[test]
    fn vault_asset_table_mirrors_genesis_registry() {
        let src = include_str!("../../../obyte-local/agents/minuend_vault.aa");
        let mut entries: Vec<String> = minuend_types::genesis_assets()
            .iter()
            .filter_map(|(id, info)| match info.origin {
                minuend_types::AssetOrigin::ObyteBase => Some(format!("'{}': 'base'", id.0)),
                minuend_types::AssetOrigin::ObyteAsset(a) => {
                    assert_eq!(a, minuend_types::PERP_ASSET, "only PERP is vault-held");
                    Some(format!(
                        "'{}': '{}'",
                        id.0,
                        minuend_types::PERP_ASSET_PLACEHOLDER
                    ))
                }
                minuend_types::AssetOrigin::Native => None,
            })
            .collect();
        entries.sort();
        let table = format!("$assets = {{{}}};", entries.join(", "));
        // Mirror-definition, deposit and withdraw cases carry the same table.
        assert_eq!(src.matches(&table).count(), 3, "vault table != {table}");
    }

    #[test]
    fn evidence_asset_must_match_op_asset() {
        // A base payment declared as collateral, but the op claims PERP.
        let secret = sk(4);
        let j = payment_joint(9, 5_000, None, &test_addr(4));
        let a: [u8; 32] = obyte_hash::get_unit_hash(&j).unwrap();
        let ev = evidence_from(&j, 5_000i128.to_string(), COLLATERAL_ASSET);
        let mk = |asset| {
            sign_unit(
                vec![genesis_id()],
                Op::AssetDeposit {
                    asset,
                    account: acct_of(&secret),
                    addr: test_addr(4),
                    amount: 5_000,
                    aa_unit: a,
                },
                &secret,
            )
        };
        let reg = minuend_types::genesis_assets();
        assert_eq!(
            deposit_verify::verify_all(
                &[mk(minuend_types::PERP_ASSET_ID)],
                std::slice::from_ref(&ev),
                crate::TEST_VAULT_ADDRESS,
                &reg
            ),
            Err(SettleError::DepositKindMismatch)
        );
        // Matching asset verifies and reports the asset it endorsed.
        let ok = deposit_verify::verify_all(
            &[mk(COLLATERAL_ASSET)],
            std::slice::from_ref(&ev),
            crate::TEST_VAULT_ADDRESS,
            &reg,
        )
        .unwrap();
        assert_eq!(ok.get(&a), Some(&COLLATERAL_ASSET));
        // Evidence naming an unregistered asset never verifies.
        let mut ghost = ev.clone();
        ghost.asset = minuend_types::AssetId(99);
        assert_eq!(
            deposit_verify::verify_all(
                &[mk(minuend_types::AssetId(99))],
                &[ghost],
                crate::TEST_VAULT_ADDRESS,
                &reg
            ),
            Err(SettleError::DepositKindMismatch)
        );
    }

    /// Verifies one AssetDeposit of `amount` in `asset` backed by `joint`
    /// (payer test_addr(4)), with an optional native-mirror definition.
    fn verify_dep(
        joint: &serde_json::Value,
        asset: minuend_types::AssetId,
        amount: u64,
        mirror_def: Option<serde_json::Value>,
        reg: &std::collections::BTreeMap<minuend_types::AssetId, minuend_types::AssetInfo>,
    ) -> Result<(), SettleError> {
        let secret = sk(4);
        let a: [u8; 32] = obyte_hash::get_unit_hash(joint).unwrap();
        let mut ev = evidence_from(joint, amount.to_string(), asset);
        ev.mirror_def = mirror_def;
        let u = sign_unit(
            vec![genesis_id()],
            Op::AssetDeposit {
                asset,
                account: acct_of(&secret),
                addr: test_addr(4),
                amount: amount as i128,
                aa_unit: a,
            },
            &secret,
        );
        deposit_verify::verify_all(&[u], &[ev], crate::TEST_VAULT_ADDRESS, reg).map(|_| ())
    }

    /// A deposit joint with explicit payment messages `(asset, amount)` to
    /// the vault and an optional first data message.
    fn deposit_joint(
        n: u8,
        pays: &[(Option<&str>, u64)],
        data: Option<serde_json::Value>,
    ) -> serde_json::Value {
        let mut msgs: Vec<serde_json::Value> = pays
            .iter()
            .map(|(asset, amount)| {
                let outputs = serde_json::json!([{ "address": crate::TEST_VAULT_ADDRESS, "amount": amount }]);
                match asset {
                    None => serde_json::json!({ "app": "payment", "payload": { "outputs": outputs } }),
                    Some(a) => serde_json::json!({ "app": "payment", "payload": { "outputs": outputs, "asset": a } }),
                }
            })
            .collect();
        if let Some(d) = data {
            msgs.push(serde_json::json!({ "app": "data", "payload": d }));
        }
        serde_json::json!({
            "version": "4.0dev",
            "alt": "3",
            "authors": [{ "address": test_addr(4) }],
            "messages": msgs,
            "parent_units": ["CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"],
            "last_ball": "abc",
            "last_ball_unit": "def",
            "timestamp": 1_300_000_000u64 + u64::from(n)
        })
    }

    /// Bug (found in the G-round audit): the sidechain credited any joint
    /// that paid the vault, but the vault AA bounces — refunds — a deposit
    /// whose data routes elsewhere (no `deposit`, or another asset id) or
    /// that sends base beside an asset ('mixed deposit'). Crediting those
    /// paid the deposit twice. Evidence must match the vault's own routing.
    #[test]
    fn deposits_the_vault_would_bounce_are_not_credited() {
        let reg = minuend_types::genesis_assets();
        let perp = hex::encode(minuend_types::PERP_ASSET);
        let base = minuend_types::COLLATERAL_ASSET;
        let p1 = minuend_types::PERP_ASSET_ID;
        let dep = |a: serde_json::Value| Some(serde_json::json!({ "deposit": 1, "asset": a }));
        // Honest shapes verify.
        let ok = deposit_joint(
            1,
            &[(None, 15_000)],
            Some(serde_json::json!({ "deposit": 1 })),
        );
        assert_eq!(verify_dep(&ok, base, 5_000, None, &reg), Ok(()));
        let ok = deposit_joint(2, &[(Some(&perp), 700), (None, 10_000)], dep(1.into()));
        assert_eq!(verify_dep(&ok, p1, 700, None, &reg), Ok(()));
        let ok = deposit_joint(3, &[(Some(&perp), 700)], dep("1".into()));
        assert_eq!(verify_dep(&ok, p1, 700, None, &reg), Ok(()));
        // No data message / no deposit flag: the vault never credits it.
        let bad = deposit_joint(4, &[(None, 15_000)], None);
        assert!(verify_dep(&bad, base, 5_000, None, &reg).is_err());
        let bad = deposit_joint(
            5,
            &[(None, 15_000)],
            Some(serde_json::json!({ "withdraw": 1 })),
        );
        assert!(verify_dep(&bad, base, 5_000, None, &reg).is_err());
        // PERP paid but data says asset 0: the vault computes base - fee <= 0
        // and bounces, refunding the PERP.
        let bad = deposit_joint(
            6,
            &[(Some(&perp), 700)],
            Some(serde_json::json!({ "deposit": 1 })),
        );
        assert!(verify_dep(&bad, p1, 700, None, &reg).is_err());
        let bad = deposit_joint(7, &[(Some(&perp), 700)], dep("01".into()));
        assert!(verify_dep(&bad, p1, 700, None, &reg).is_err());
        // Mixed deposit: asset plus more base than the bounce fee.
        let bad = deposit_joint(8, &[(Some(&perp), 700), (None, 10_001)], dep(1.into()));
        assert!(verify_dep(&bad, p1, 700, None, &reg).is_err());
        // Amount is the vault's SUM over outputs, not the first output.
        let two = deposit_joint(9, &[(Some(&perp), 700), (Some(&perp), 5)], dep(1.into()));
        assert!(verify_dep(&two, p1, 700, None, &reg).is_err());
        assert_eq!(verify_dep(&two, p1, 705, None, &reg), Ok(()));
    }

    /// The vault's response unit that defined native asset `id`'s mirror.
    fn mirror_def_unit(author: &str, id: serde_json::Value, n: u8) -> serde_json::Value {
        serde_json::json!({
            "version": "4.0dev",
            "alt": "3",
            "authors": [{ "address": author }],
            "messages": [
                { "app": "asset", "payload": {
                    "is_private": false, "is_transferrable": true, "auto_destroy": true,
                    "fixed_denominations": false, "issued_by_definer_only": true,
                    "cosigned_by_definer": false, "spender_attested": false } },
                { "app": "data", "payload": { "mirror": id } }
            ],
            "parent_units": ["DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"],
            "last_ball": "abc",
            "last_ball_unit": "def",
            "timestamp": 1_400_000_000u64 + u64::from(n)
        })
    }

    /// G1: a native asset is deposited back as its vault-defined mirror; the
    /// evidence carries the mirror's definition unit, which must be the
    /// vault's and name this asset.
    #[test]
    fn native_deposit_needs_the_vault_mirror_definition() {
        let mut reg = minuend_types::genesis_assets();
        let nat = minuend_types::AssetId(2);
        reg.insert(
            nat,
            minuend_types::AssetInfo::native("NAT", 0, AccountId([3; 32]), 1_000, true),
        );
        let def = mirror_def_unit(crate::TEST_VAULT_ADDRESS, 2.into(), 1);
        let mirror = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .encode(obyte_hash::get_unit_hash(&def).unwrap())
        };
        let data = Some(serde_json::json!({ "deposit": 1, "asset": 2 }));
        let j = deposit_joint(20, &[(Some(&mirror), 40), (None, 10_000)], data.clone());
        assert_eq!(verify_dep(&j, nat, 40, Some(def.clone()), &reg), Ok(()));
        // No definition, or a definition the vault did not author.
        assert!(verify_dep(&j, nat, 40, None, &reg).is_err());
        let forged = mirror_def_unit(&test_addr(9), 2.into(), 1);
        let fj = {
            use base64::Engine as _;
            let m = base64::engine::general_purpose::STANDARD
                .encode(obyte_hash::get_unit_hash(&forged).unwrap());
            deposit_joint(21, &[(Some(&m), 40)], data.clone())
        };
        assert!(verify_dep(&fj, nat, 40, Some(forged), &reg).is_err());
        // The vault's mirror of ANOTHER native asset cannot credit this one.
        let other = mirror_def_unit(crate::TEST_VAULT_ADDRESS, 3.into(), 2);
        assert!(verify_dep(&j, nat, 40, Some(other), &reg).is_err());
        // The right definition but a payment in some other asset.
        let wrong = deposit_joint(22, &[(Some(&hex::encode([7u8; 32])), 40)], data);
        assert!(verify_dep(&wrong, nat, 40, Some(def.clone()), &reg).is_err());
        // A mirror definition never rides a vault-held asset's evidence.
        let ok = deposit_joint(
            23,
            &[(None, 15_000)],
            Some(serde_json::json!({ "deposit": 1 })),
        );
        assert!(verify_dep(&ok, minuend_types::COLLATERAL_ASSET, 5_000, Some(def), &reg).is_err());
    }

    #[test]
    fn payer_mismatch_is_rejected() {
        // #8: evidence whose payer is not the joint's first author must
        // not verify — the batch cannot vouch for someone else's payment.
        let secret = sk(3);
        let j = payment_joint(6, 5_000, None, &test_addr(6));
        let a: [u8; 32] = obyte_hash::get_unit_hash(&j).unwrap();
        let mut ev = evidence_from(&j, 5_000i128.to_string(), minuend_types::COLLATERAL_ASSET);
        assert_eq!(ev.payer, test_addr(6));
        ev.payer = "SOMEBODYELSE".to_string(); // != authors[0].address
        let u = sign_unit(
            vec![genesis_id()],
            Op::AssetDeposit {
                asset: minuend_types::COLLATERAL_ASSET,
                account: acct_of(&secret),
                addr: test_addr(6),
                amount: 5_000,
                aa_unit: a,
            },
            &secret,
        );
        assert_eq!(
            deposit_verify::verify_all(
                &[u],
                &[ev],
                crate::TEST_VAULT_ADDRESS,
                &minuend_types::genesis_assets()
            ),
            Err(SettleError::DepositContentMismatch)
        );
        // payer == authors[0] but != the sidechain op's addr: rejected too.
        let ev2 = evidence_from(&j, 5_000i128.to_string(), minuend_types::COLLATERAL_ASSET);
        let u2 = sign_unit(
            vec![genesis_id()],
            Op::AssetDeposit {
                asset: minuend_types::COLLATERAL_ASSET,
                account: acct_of(&secret),
                addr: test_addr(7),
                amount: 5_000,
                aa_unit: a,
            },
            &secret,
        );
        assert_eq!(
            deposit_verify::verify_all(
                &[u2],
                &[ev2],
                crate::TEST_VAULT_ADDRESS,
                &minuend_types::genesis_assets()
            ),
            Err(SettleError::DepositContentMismatch)
        );
    }

    #[test]
    fn deposit_recredit_after_window_is_rejected() {
        // #24: consumed_deposits is never pruned — the same payment must
        // stay rejected 2049 heights later (after seen_aa_units lapses),
        // and a batch carrying the second credit cannot validate.
        let mut eng = Engine::new();
        let anchor = [42u8; 32];
        eng.state
            .deposits_allowed
            .insert((anchor, minuend_types::COLLATERAL_ASSET));
        let pre = eng.clone();
        let secret = sk(2);
        let alice = acct_of(&secret);
        let d1 = sign_unit(
            vec![genesis_id()],
            Op::AssetDeposit {
                asset: minuend_types::COLLATERAL_ASSET,
                account: alice,
                addr: test_addr(2),
                amount: 5_000_000,
                aa_unit: anchor,
            },
            &secret,
        );
        let id1 = unit_id(&d1);
        eng.ingest(d1).unwrap();
        let mut batch = Batch::from_applied(&pre.state, &mut eng, &[id1]).unwrap();
        assert!(eng.state.consumed_deposits.contains(&anchor));
        // Window lapses: seen/deposits_allowed prune, the nullifier does not.
        eng.state.height = 2049;
        eng.state.prune_aa_units(eng.state.height);
        eng.state.prune_deposits_allowed(eng.state.height);
        assert!(eng.state.seen_aa_units.is_empty());
        assert!(eng.state.deposits_allowed.is_empty());
        // The on-chain feed still shows the payment: re-endorse and retry.
        eng.state
            .deposits_allowed
            .insert((anchor, minuend_types::COLLATERAL_ASSET));
        let d2 = sign_unit(
            vec![id1],
            Op::AssetDeposit {
                asset: minuend_types::COLLATERAL_ASSET,
                account: alice,
                addr: test_addr(2),
                amount: 5_000_000,
                aa_unit: anchor,
            },
            &secret,
        );
        let evs = eng.ingest(d2.clone()).unwrap();
        assert!(
            evs.iter().any(|e| matches!(
                e,
                minuend_exec::ExecEvent::Rejected {
                    reason: minuend_exec::RejectReason::DuplicateDeposit,
                    ..
                }
            )),
            "second credit must hit the nullifier: {evs:?}"
        );
        assert_eq!(eng.state.accounts[&alice].collateral(), 5_000_000);
        // A batch that assumed the second credit cannot validate: the
        // watcher's replay refuses the re-credit before any root compare.
        batch.units.push(d2);
        assert!(batch
            .validate_against(pre.state.state_root(), &mut pre.clone())
            .is_err());
    }

    #[test]
    fn failed_validate_leaves_engine_untouched() {
        // #14: a bad posted root must not leave the caller's engine
        // half-replayed — state_root stays exactly the pre-call value.
        let (mut eng, pre, _, id, ev) = one_deposit_fixture();
        let mut batch = Batch::from_applied(&pre.state, &mut eng, &[id]).unwrap();
        batch.deposit_evidences = vec![ev];
        let good_root = batch.checkpoint.state_root;
        batch.checkpoint.state_root = [0xAB; 32]; // corrupt the posted root
        let mut watcher = pre.clone();
        let before = watcher.state.state_root();
        assert!(batch
            .validate_against(pre.state.state_root(), &mut watcher)
            .is_err());
        assert_eq!(
            watcher.state.state_root(),
            before,
            "failed validation must not mutate the engine"
        );
        // The intact batch still validates and commits its state back.
        batch.checkpoint.state_root = good_root;
        assert!(batch
            .validate_against(pre.state.state_root(), &mut watcher)
            .is_ok());
        assert_eq!(watcher.state.state_root(), eng.state.state_root());
    }

    #[test]
    fn evidences_roundtrip_through_payload() {
        let (mut eng, pre, _, id, ev) = one_deposit_fixture();
        let mut batch = Batch::from_applied(&pre.state, &mut eng, &[id]).unwrap();
        batch.deposit_evidences = vec![ev];
        let (header, blobs) = batch.temp_data_packages().unwrap();
        assert_eq!(blobs.len(), 1);
        let raw = decode_package_blob(&blobs[0]).unwrap();
        let text = String::from_utf8(raw).unwrap();
        let frames: Vec<String> = text.lines().map(str::to_string).collect();
        let rebuilt = batch_from_frames(&header, &frames).unwrap();
        assert_eq!(rebuilt.deposit_evidences.len(), 1);
        assert_eq!(
            rebuilt.deposit_evidences[0].aa_unit,
            batch.deposit_evidences[0].aa_unit
        );
        assert_eq!(rebuilt.deposit_evidences[0], batch.deposit_evidences[0]);
        // Absent key → empty vec.
        assert!(evidences_from_payload(&serde_json::json!({}))
            .unwrap()
            .is_empty());
    }

    /// #37-20: header counts are untrusted u64 from the batch JSON. A
    /// truncating `as u32` wrapped silently (> 2^32 units), so a
    /// tampered header could post a count the committed corpus does not
    /// match while still parsing. The parse must reject it.
    #[test]
    fn oversized_header_counts_are_rejected_not_wrapped() {
        let (mut eng, pre, _, id, ev) = one_deposit_fixture();
        let mut batch = Batch::from_applied(&pre.state, &mut eng, &[id]).unwrap();
        batch.deposit_evidences = vec![ev];
        let (header, blobs) = batch.temp_data_packages().unwrap();
        let raw = decode_package_blob(&blobs[0]).unwrap();
        let text = String::from_utf8(raw).unwrap();
        let frames: Vec<String> = text.lines().map(str::to_string).collect();

        // Baseline: the untouched header round-trips.
        assert!(batch_from_frames(&header, &frames).is_ok());

        for (field, value) in [
            ("chain_id", serde_json::json!("usdc-v2")),
            ("ledger_version", serde_json::json!(2)),
            ("domain", serde_json::json!("minuend/usdc/signed-state/v2")),
            ("assertion_version", serde_json::json!(2)),
        ] {
            let mut mixed = header.clone();
            mixed[field] = value;
            assert!(batch_from_frames(&mixed, &frames).is_err());
        }
        // 2^32 and 2^32-1 both matter: the boundary stays legal, one past it
        // does not (that is where the old `as u32` wrapped to 0).
        for (key, at_max, over) in [
            ("unit_count", u32::MAX, u64::from(u32::MAX) + 1),
            ("wit_count", u32::MAX, u64::from(u32::MAX) + 1),
            ("assertion_version", u32::MAX, u64::from(u32::MAX) + 1),
        ] {
            let mut h = header.clone();
            h[key] = serde_json::json!(at_max);
            let legal = batch_from_frames(&h, &frames);
            // u32::MAX parses (it is a valid count); downstream root checks
            // may still reject, but it must NOT be a truncation artifact.
            assert!(
                legal.is_ok() || matches!(legal, Err(SettleError::RootMismatch)),
                "{key}={at_max} rejected for the wrong reason"
            );
            let mut h2 = header.clone();
            h2[key] = serde_json::json!(over);
            assert!(
                matches!(
                    batch_from_frames(&h2, &frames),
                    Err(SettleError::RootMismatch)
                ),
                "{key} above u32::MAX must be rejected, not truncated: {:?}",
                batch_from_frames(&h2, &frames)
            );
        }
    }

    #[test]
    fn replay_prunes_identically_to_from_applied() {
        // M3: validate_against must prune withdrawals / seen_aa_units /
        // deposits_allowed exactly like from_applied does, else a watcher's
        // replayed state diverges from the operator's committed state once
        // the batch crosses the dedup window.

        let build = || -> (Engine, Engine, Vec<UnitId>, Vec<DepositEvidence>) {
            let mut eng = Engine::new();
            eng.state.deposits_allowed = (0u8..=255)
                .flat_map(|b| {
                    [
                        ([b; 32], minuend_types::COLLATERAL_ASSET),
                        ([b; 32], minuend_types::PERP_ASSET_ID),
                    ]
                })
                .collect();
            let g = genesis_id();
            let secret = sk(6);
            let acct = acct_of(&secret);
            let j = payment_joint(7, 10_000 * USD_SCALE, None, &test_addr(6));
            let a: [u8; 32] = obyte_hash::get_unit_hash(&j).unwrap();
            let ev = evidence_from(
                &j,
                (10_000 * USD_SCALE as i128).to_string(),
                minuend_types::COLLATERAL_ASSET,
            );
            eng.state
                .deposits_allowed
                .insert((a, minuend_types::COLLATERAL_ASSET));
            let pre = eng.clone();
            let d = sign_unit(
                vec![g],
                Op::AssetDeposit {
                    asset: minuend_types::COLLATERAL_ASSET,
                    account: acct,
                    addr: test_addr(6),
                    amount: 10_000 * USD_SCALE as i128,
                    aa_unit: a,
                },
                &secret,
            );
            let did = unit_id(&d);
            eng.ingest(d).unwrap();
            let w = sign_unit(
                vec![did],
                Op::AssetWithdraw {
                    asset: minuend_types::COLLATERAL_ASSET,
                    account: acct,
                    amount: 100 * USD_SCALE as i128,
                    nonce: 1,
                },
                &secret,
            );
            let wid = unit_id(&w);
            eng.ingest(w).unwrap();
            (eng, pre, vec![did, wid], vec![ev])
        };

        // --- Batch A: records withdrawal + aa-unit entries at height 0. ---
        let (mut eng, pre_a, units_a, evidences_a) = build();
        let prev_root_a = pre_a.state.state_root();
        let mut batch_a = Batch::from_applied(&pre_a.state, &mut eng, &units_a).unwrap();
        batch_a.deposit_evidences = evidences_a;
        let mut rp = pre_a.clone();
        batch_a.validate_against(prev_root_a, &mut rp).unwrap();

        // Producer and replay agree AND actually hold window entries.
        assert!(!eng.state.withdrawals.is_empty());
        assert!(!eng.state.seen_aa_units.is_empty());
        assert_eq!(rp.state.withdrawals.len(), eng.state.withdrawals.len());

        // --- Fast-forward both sides past the 2048-height window. ---
        eng.state.height = 2100;
        rp.state.height = 2100;

        // --- Batch B: one filler unit; commit prunes old entries on the
        // producer side (min_height 2101). ---
        let prev_b = eng.clone();
        let prev_root_b = prev_b.state.state_root();
        let f = sign_unit(
            vec![*units_a.last().unwrap()],
            // Always-rejected filler (Liquidate is disabled in phase 1):
            // it changes no ledger, only the batch/height bookkeeping.
            Op::Liquidate {
                caller: acct_of(&sk(6)),
                target: acct_of(&sk(1)),
                debt_asset: minuend_types::COLLATERAL_ASSET,
                seize_asset: minuend_types::COLLATERAL_ASSET,
                max_repay: 1,
            },
            &sk(6),
        );
        let fid = unit_id(&f);
        eng.ingest(f).unwrap();
        let batch_b = Batch::from_applied(&prev_b.state, &mut eng, &[fid]).unwrap();

        // Replay must prune identically before hashing the final root.
        batch_b.validate_against(prev_root_b, &mut rp).unwrap();

        // The three maps must be key-equal across producer and replay — and
        // demonstrably pruned (old entries dropped on BOTH sides).
        assert_eq!(rp.state.withdrawals.len(), eng.state.withdrawals.len());
        assert_eq!(rp.state.seen_aa_units.len(), eng.state.seen_aa_units.len());
        assert_eq!(
            rp.state.deposits_allowed.len(),
            eng.state.deposits_allowed.len()
        );
        let wk_r: HashSet<_> = rp.state.withdrawals.keys().collect();
        let wk_p: HashSet<_> = eng.state.withdrawals.keys().collect();
        assert_eq!(wk_r, wk_p);
        let ak_r: HashSet<_> = rp.state.seen_aa_units.keys().collect();
        let ak_p: HashSet<_> = eng.state.seen_aa_units.keys().collect();
        assert_eq!(ak_r, ak_p);
        assert!(
            eng.state.withdrawals.is_empty(),
            "height-0 entries must be gone"
        );
        assert!(
            eng.state.seen_aa_units.is_empty(),
            "height-0 entries must be gone"
        );
        assert_eq!(rp.state.state_root(), eng.state.state_root());
    }

    /// #37-15: `prune_oracle_unbonding` was dead code. An oracle bond whose
    /// unlock height passed stayed locked in `oracle_bonds` forever and its
    /// `oracle_unbonding` entry never cleared, so the reporter could neither
    /// re-bond nor spend the returned PERP. Both the batch commit path and
    /// the replay path now call it; this pins the release, the history wipe
    /// and the producer/replay agreement.
    #[test]
    fn oracle_unbonding_release_is_wired_on_both_paths() {
        use minuend_types::PRICE_SCALE;
        let build = || -> (Engine, Engine, Vec<UnitId>) {
            let mut eng = Engine::new();
            let g = genesis_id();
            let secret = sk(6);
            let acct = acct_of(&secret);
            let d = sign_unit(
                vec![g],
                Op::AssetDeposit {
                    asset: minuend_types::COLLATERAL_ASSET,
                    account: acct,
                    addr: test_addr(6),
                    amount: 10_000 * USD_SCALE as i128,
                    aa_unit: [6u8; 32],
                },
                &secret,
            );
            let did = unit_id(&d);
            eng.state
                .deposits_allowed
                .insert(([6u8; 32], minuend_types::COLLATERAL_ASSET));
            eng.ingest(d).unwrap();
            // Bond an oracle, then queue it for unbonding at a low height so
            // the very next batch commit is past due.
            let oracle = acct_of(&sk(9));
            eng.state.oracle_bonds.insert(oracle, 5_000);
            eng.state.oracle_unbonding.insert(oracle, 5);
            eng.state
                .oracle_reports
                .insert((COLLATERAL_ASSET, oracle), PRICE_SCALE as i64);
            eng.state
                .oracle_report_history
                .insert((COLLATERAL_ASSET, oracle), Default::default());
            let pre = eng.clone();
            (eng, pre, vec![did])
        };

        // --- Batch A: commit at height 1 (oracle still locked). ---
        let (mut eng, pre_a, units_a) = build();
        assert_eq!(pre_a.state.oracle_bonds.len(), 1);
        let batch_a = Batch::from_applied(&pre_a.state, &mut eng, &units_a).unwrap();
        assert!(
            !eng.state.oracle_unbonding.is_empty(),
            "unbonding entry cleared before its unlock height"
        );

        // --- Fast-forward past the unlock height and commit a filler batch. ---
        eng.state.height = 100;
        let prev_b = eng.clone();
        let prev_root_b = prev_b.state.state_root();
        let f = sign_unit(
            vec![*units_a.last().unwrap()],
            // Always-rejected filler (Liquidate is disabled in phase 1):
            // it changes no ledger, only the batch/height bookkeeping.
            Op::Liquidate {
                caller: acct_of(&sk(6)),
                target: acct_of(&sk(1)),
                debt_asset: minuend_types::COLLATERAL_ASSET,
                seize_asset: minuend_types::COLLATERAL_ASSET,
                max_repay: 1,
            },
            &sk(6),
        );
        let fid = unit_id(&f);
        eng.ingest(f).unwrap();
        let batch_b = Batch::from_applied(&prev_b.state, &mut eng, &[fid]).unwrap();

        // Producer side: bond returned to the reporter's balance, maps wiped.
        assert!(
            eng.state.oracle_unbonding.is_empty(),
            "unbonding entry survived"
        );
        assert!(
            !eng.state.oracle_bonds.contains_key(&acct_of(&sk(9))),
            "expired oracle bond never returned"
        );
        assert!(
            eng.state.oracle_reports.is_empty() && eng.state.oracle_report_history.is_empty(),
            "reporter history survived the bond release"
        );
        let bal = eng.state.perp_balance(acct_of(&sk(9)));
        assert_eq!(bal, 5_000, "returned bond missing from the balance");

        // Replay side must land on the identical state (the prune is mirrored).
        let mut rp = prev_b.clone();
        batch_b.validate_against(prev_root_b, &mut rp).unwrap();
        assert_eq!(rp.state.state_root(), eng.state.state_root());
        assert!(rp.state.oracle_bonds.is_empty());
        assert_eq!(rp.state.perp_balance(acct_of(&sk(9))), 5_000);
        // The committed wit_root is the post-release tree (the next
        // height's k == 0 pre-state), NOT the last trace entry: the trace
        // still shows the reporter without its returned PERP row.
        let post = minuend_state::wit_leaves(&eng.state);
        assert_eq!(batch_b.checkpoint.wit_root, obyte_merkle::root(&post));
        assert_eq!(batch_b.checkpoint.wit_count as usize, post.len());
        assert_ne!(batch_b.checkpoint.wit_root, *batch_b.trace.last().unwrap());
        let row = format!("bal:{}:1:5000:0", hex::encode(acct_of(&sk(9)).0));
        assert!(post.contains(&row), "released bond missing from wit leaves");
        let _ = batch_a;
    }

    /// Lending ops replay to the producer's roots, carry their own
    /// descriptors, and a rejected borrow is committed as `R:`.
    #[test]
    fn lending_batch_replays_and_labels_ops() {
        use minuend_types::PRICE_SCALE;
        let mut eng = Engine::new();
        eng.state
            .prices
            .insert(COLLATERAL_ASSET, PRICE_SCALE as i64);
        let (lp, bob) = (sk(1), sk(2));
        let (a_lp, a_bob) = (acct_of(&lp), acct_of(&bob));
        // Balances seeded directly: deposits would need AA evidence.
        for a in [a_lp, a_bob] {
            eng.state.account_mut(a).credit(1_000).unwrap();
        }
        let pre = eng.clone();
        let mut parent = genesis_id();
        let mut ids = Vec::new();
        let ops: Vec<(Op, [u8; 32])> = vec![
            (
                Op::CreatePool {
                    creator: a_lp,
                    asset: COLLATERAL_ASSET,
                    rate: 5,
                },
                lp,
            ),
            (
                Op::PoolDeposit {
                    account: a_lp,
                    asset: COLLATERAL_ASSET,
                    amount: 600,
                },
                lp,
            ),
            (
                Op::SetCreditLimit {
                    manager: a_lp,
                    asset: COLLATERAL_ASSET,
                    borrower: a_bob,
                    limit: 300,
                },
                lp,
            ),
            (
                Op::Borrow {
                    account: a_bob,
                    asset: COLLATERAL_ASSET,
                    amount: 300,
                },
                bob,
            ),
            (
                Op::Borrow {
                    account: a_bob,
                    asset: COLLATERAL_ASSET,
                    amount: 1,
                },
                bob,
            ),
        ];
        for (op, who) in ops {
            let u = sign_unit(vec![parent], op, &who);
            parent = unit_id(&u);
            ids.push(parent);
            eng.ingest(u).unwrap();
        }
        let prev_root = pre.state.state_root();
        let batch = Batch::from_applied(&pre.state, &mut eng, &ids).unwrap();
        let bx = hex::encode(a_bob.0);
        assert_eq!(batch.ops[3], format!("b:{bx}:0:300"));
        assert_eq!(batch.ops[4], format!("R:{}", hex::encode(ids[4].0)));
        assert!(batch.ops[0].starts_with("pc:") && batch.ops[1].starts_with("pd:"));
        let mut rp = pre.clone();
        batch.validate_against(prev_root, &mut rp).unwrap();
        assert_eq!(rp.state.state_root(), eng.state.state_root());
        assert_eq!(rp.state.loans[&(a_bob, COLLATERAL_ASSET)].debt, 300);
        // A tampered descriptor (a rejected op claimed as applied) fails.
        let mut liar = batch.clone();
        liar.ops[4] = format!("b:{bx}:0:1");
        liar.checkpoint.ops_root = minuend_state::obyte_merkle::root(&liar.ops);
        assert_eq!(
            liar.validate_against(prev_root, &mut pre.clone()),
            Err(SettleError::RootMismatch)
        );
    }

    /// Venue flow through signed ops and two batches: bond, intent,
    /// report (with a rejected over-fill), unbond; the bond comes back in
    /// the end-of-height hook of a later batch on producer and replay
    /// alike, and the committed wit_root already shows it.
    #[test]
    fn venue_batch_replays_and_releases_executor_bond() {
        use minuend_state::venue::{EXECUTOR_MIN_BOND, EXECUTOR_UNBOND_HEIGHTS};
        use minuend_types::PRICE_SCALE;
        let mut eng = Engine::new();
        let (ex, al) = (sk(7), sk(1));
        let (a_ex, a_al) = (acct_of(&ex), acct_of(&al));
        let bond = EXECUTOR_MIN_BOND as i128;
        eng.state.account_mut(a_ex).credit(bond).unwrap();
        let pre = eng.clone();
        let px = 100 * PRICE_SCALE as i64;
        let ops: Vec<(Op, [u8; 32])> = vec![
            (
                Op::BondExecutor {
                    account: a_ex,
                    amount: bond,
                },
                ex,
            ),
            (
                Op::SubmitIntent {
                    account: a_al,
                    id: 1,
                    executor: a_ex,
                    venue: 1,
                    market: 5,
                    buy: true,
                    qty: 10,
                    limit: px,
                },
                al,
            ),
            (
                Op::VenueReport {
                    executor: a_ex,
                    account: a_al,
                    venue: 1,
                    intent: 1,
                    fill_qty: 4,
                    fill_px: px,
                    equity: 7,
                    mm: 3,
                },
                ex,
            ),
            (
                Op::VenueReport {
                    executor: a_ex,
                    account: a_al,
                    venue: 1,
                    intent: 1,
                    fill_qty: 7,
                    fill_px: px,
                    equity: 7,
                    mm: 3,
                },
                ex,
            ),
            (Op::UnbondExecutor { account: a_ex }, ex),
        ];
        let mut parent = genesis_id();
        let mut ids = Vec::new();
        for (op, who) in ops {
            let u = sign_unit(vec![parent], op, &who);
            parent = unit_id(&u);
            ids.push(parent);
            eng.ingest(u).unwrap();
        }
        let batch = Batch::from_applied(&pre.state, &mut eng, &ids).unwrap();
        assert!(batch.ops[2].starts_with("vr:") && batch.ops[3].starts_with("R:"));
        assert!(batch.ops[1].starts_with("in:") && batch.ops[4].starts_with("eu:"));
        let mut rp = pre.clone();
        batch
            .validate_against(pre.state.state_root(), &mut rp)
            .unwrap();
        assert_eq!(rp.state.venues[&(a_al, 1)].positions[&5], 4);
        // Fast-forward past the unlock and commit a filler batch.
        eng.state.height = EXECUTOR_UNBOND_HEIGHTS + 5;
        rp.state.height = eng.state.height;
        let prev = eng.clone();
        let f = sign_unit(
            vec![parent],
            Op::CancelIntent {
                account: a_ex,
                id: 9,
            },
            &ex,
        );
        let fid = unit_id(&f);
        eng.ingest(f).unwrap();
        let b2 = Batch::from_applied(&prev.state, &mut eng, &[fid]).unwrap();
        assert!(eng.state.executors.is_empty());
        assert_eq!(eng.state.accounts[&a_ex].collateral(), bond);
        let post = minuend_state::wit_leaves(&eng.state);
        assert_eq!(
            b2.checkpoint.wit_root,
            minuend_state::obyte_merkle::root(&post)
        );
        b2.validate_against(prev.state.state_root(), &mut rp)
            .unwrap();
        assert_eq!(rp.state.state_root(), eng.state.state_root());
    }

    /// E4: the end-of-height trigger pass liquidates an account that is
    /// under the line at commit — on the producer and on every replay —
    /// and the committed wit_root is the post-liquidation tree.
    #[test]
    fn end_of_height_liquidation_is_deterministic_and_committed() {
        use minuend_types::PRICE_SCALE;
        let mut eng = Engine::new();
        let (lp, bob) = (sk(1), sk(2));
        let (a_lp, a_bob) = (acct_of(&lp), acct_of(&bob));
        let st = &mut eng.state;
        st.prices.insert(COLLATERAL_ASSET, PRICE_SCALE as i64);
        st.account_mut(a_lp).credit(1_000).unwrap();
        st.apply_create_pool(a_lp, COLLATERAL_ASSET, 0).unwrap();
        st.apply_pool_deposit(a_lp, COLLATERAL_ASSET, 1_000)
            .unwrap();
        st.apply_set_credit_limit(a_lp, COLLATERAL_ASSET, a_bob, 1_000)
            .unwrap();
        st.account_mut(a_bob).credit(100).unwrap();
        st.apply_borrow(a_bob, COLLATERAL_ASSET, 200).unwrap();
        // A 50% haircut puts bob under the line (150 vs 200).
        st.assets.get_mut(&COLLATERAL_ASSET).unwrap().haircut_bps = 5_000;
        let pre = eng.clone();
        let f = sign_unit(
            vec![genesis_id()],
            Op::CancelTrigger {
                account: a_lp,
                id: 1,
            },
            &lp,
        );
        let fid = unit_id(&f);
        eng.ingest(f).unwrap();
        // Units alone never liquidate: the loan is still open here.
        assert!(eng.state.loans.contains_key(&(a_bob, COLLATERAL_ASSET)));
        let batch = Batch::from_applied(&pre.state, &mut eng, &[fid]).unwrap();
        assert!(eng.state.loans.is_empty());
        assert_eq!(eng.state.trigger_stats.liquidations, 1);
        let post = minuend_state::wit_leaves(&eng.state);
        assert_eq!(
            batch.checkpoint.wit_root,
            minuend_state::obyte_merkle::root(&post)
        );
        assert_ne!(batch.checkpoint.wit_root, *batch.trace.last().unwrap());
        let mut rp = pre.clone();
        batch
            .validate_against(pre.state.state_root(), &mut rp)
            .unwrap();
        assert_eq!(rp.state.state_root(), eng.state.state_root());
        assert!(rp.state.loans.is_empty());
    }

    /// The dispute AA anchors a k == 0 predicate at height 1 on the
    /// GENESIS witness root (there is no wit_root_0). It used to compare
    /// against the empty-tree sentinel, but the genesis state is not
    /// empty (insurance balance, asset registry, trigger stats), so no
    /// fraud in the first unit of height 1 could ever be proven. Pin the
    /// constant in both arms to the real genesis root.
    #[test]
    fn dispute_aa_pins_the_genesis_wit_root() {
        let genesis = minuend_state::wit_root(&minuend_state::ChainState::new());
        let aa = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../obyte-local/agents/minuend_dispute.aa"
        ))
        .unwrap();
        let pinned = format!("if ($pre_wit != '{genesis}') bounce('bad pre wit');");
        assert_eq!(aa.matches(&pinned).count(), 2, "genesis wit root {genesis}");
        let empty = minuend_state::obyte_merkle::root(&[]);
        assert!(!aa.contains(&format!("'{empty}'")), "stale empty sentinel");
        // The risk dispute AAs anchor their shared header the same way.
        for f in [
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
        ] {
            // (crates/minuend-watch RISK_AA_FILES)
            let risk = std::fs::read_to_string(format!(
                "{}/../../obyte-local/agents/{f}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap();
            assert_eq!(
                risk.matches(&pinned).count(),
                1,
                "{f}: genesis wit root {genesis}"
            );
        }
    }

    #[test]
    fn frames_roundtrip_batch_equality() {
        let (mut eng, pre, applied, prev_root, evidences) = seed_batch();
        let mut batch = Batch::from_applied(&pre.state, &mut eng, &applied).unwrap();
        batch.deposit_evidences = evidences;
        let frames = batch.frames();
        assert_eq!(frames.len(), batch.units.len());
        let (header, blobs) = batch.temp_data_packages().unwrap();
        assert_eq!(blobs.len(), 1);
        let raw = decode_package_blob(&blobs[0]).unwrap();
        let split: Vec<String> = String::from_utf8(raw)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(split, frames);
        let rebuilt = batch_from_frames(&header, &split).unwrap();
        assert_eq!(rebuilt.units, batch.units);
        assert_eq!(rebuilt.trace, batch.trace);
        assert_eq!(rebuilt.ops, batch.ops);
        assert_eq!(rebuilt.counts, batch.counts);
        assert_eq!(rebuilt.leaf_trace, batch.leaf_trace);
        // The post-hook leaves ride the last frame (F5 DA).
        assert!(!batch.end_leaves.is_empty());
        assert_eq!(rebuilt.end_leaves, batch.end_leaves);
        assert_eq!(rebuilt.deposit_evidences, batch.deposit_evidences);
        assert_eq!(rebuilt.checkpoint, batch.checkpoint);
        let mut rp = pre.clone();
        rebuilt.validate_against(prev_root, &mut rp).unwrap();
    }
    #[test]
    fn pack_frames_preserves_compatible_boundaries_and_cap_edges() {
        use base64::Engine as _;
        use sha2::Digest as _;
        let frames = vec![
            "{\"a\":\"α\"}".to_string(),
            "{\"b\":\"β\"}".to_string(),
            "{\"c\":\"γ\"}".to_string(),
        ];
        assert!(pack_frames_with_cap(&[], 1000).is_empty());

        // A generous cap keeps multiple frames inside one package.
        let packs = pack_frames_with_cap(&frames, 1000);
        assert_eq!(packs.len(), 1);
        let raw = decode_package_blob(&packs[0]).unwrap();
        assert_eq!(raw, frames.join("\n").as_bytes());
        let object_source =
            crate::obyte_hash::get_json_source(&serde_json::json!({"package_blob": &packs[0]}));
        assert!(object_source.len() <= 1000);

        // Select a cap that fits every one-frame package (including a later
        // package's prefix) but not two frames together; all emitted packages
        // must still satisfy the exact JSON-source cap.
        let entropy = |seed: u8| {
            let mut bytes = Vec::new();
            for counter in 0u8..32 {
                bytes.extend_from_slice(&sha2::Sha256::digest([seed, counter]));
            }
            hex::encode(bytes)
        };
        let cap_frames: Vec<String> = (1..=3)
            .map(|seed| format!("{{\"data\":\"{}\"}}", entropy(seed)))
            .collect();
        let source_len = |raw: &[u8]| {
            let blob = base64::engine::general_purpose::STANDARD.encode(gzip_bytes(raw));
            crate::obyte_hash::get_json_source(&serde_json::json!({"package_blob": blob})).len()
        };
        let cap = [
            source_len(cap_frames[0].as_bytes()),
            source_len(format!("\n{}", cap_frames[1]).as_bytes()),
            source_len(format!("\n{}", cap_frames[2]).as_bytes()),
        ]
        .into_iter()
        .max()
        .unwrap();
        assert!(source_len(format!("{}\n{}", cap_frames[0], cap_frames[1]).as_bytes()) > cap);
        assert!(source_len(format!("\n{}\n{}", cap_frames[1], cap_frames[2]).as_bytes()) > cap);
        let capped = pack_frames_with_cap(&cap_frames, cap);
        assert_eq!(capped.len(), cap_frames.len());
        for (index, blob) in capped.iter().enumerate() {
            let object_source =
                crate::obyte_hash::get_json_source(&serde_json::json!({"package_blob": blob}));
            assert!(object_source.len() <= cap);
            let raw = decode_package_blob(blob).unwrap();
            if index > 0 {
                assert_eq!(raw.first(), Some(&b'\n'));
            }
        }

        // A tiny cap forces one frame per package. Only subsequent package
        // prefixes carry the separator; no package adds a trailing newline.
        let packs = pack_frames_with_cap(&frames, 1);
        assert_eq!(packs.len(), frames.len());
        let raws: Vec<_> = packs
            .iter()
            .map(|p| decode_package_blob(p).unwrap())
            .collect();
        assert_eq!(raws[0], frames[0].as_bytes());
        for (index, raw) in raws.iter().enumerate().skip(1) {
            assert_eq!(raw.first(), Some(&b'\n'));
            assert_eq!(&raw[1..], frames[index].as_bytes());
        }
        let joined: Vec<u8> = raws.into_iter().flatten().collect();
        assert_eq!(joined, frames.join("\n").as_bytes());
        assert_ne!(joined.last(), Some(&b'\n'));

        // The cap is measured over the encoded package object, including the
        // prefix. An indivisible oversized frame remains one oversized package.
        let oversize = vec![format!("{{\"large\":\"{}\"}}", "x".repeat(256))];
        let oversize_pack = pack_frames_with_cap(&oversize, 1);
        assert_eq!(oversize_pack.len(), 1);
        let source = crate::obyte_hash::get_json_source(
            &serde_json::json!({"package_blob": oversize_pack[0]}),
        );
        assert!(source.len() > 1);
        assert_eq!(
            decode_package_blob(&oversize_pack[0]).unwrap(),
            oversize[0].as_bytes()
        );
    }
    #[test]
    fn data_root_golden() {
        let blobs = vec![b"ab".to_vec(), b"cd".to_vec()];
        let got = data_root_hex(&blobs);
        let expected = hex::encode(sha256(b"abcd"));
        assert_eq!(got, expected);
    }
}
