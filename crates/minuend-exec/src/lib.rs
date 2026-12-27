pub mod runtime;
pub mod v2;
use minuend_account::AccountError;
use minuend_dag::{unit_id, Dag, DagError, Op, SigVerifier, Unit};
use minuend_state::journal::{GovNonceJournal, GovNonceRecord};
use minuend_state::persist;
use minuend_state::{ChainState, Proposal};
use minuend_types::{
    valid_obyte_addr, AccountId, AssetId, ExecStatus, ParamKey, Price, Seq, UnitId, Usd,
    PERP_ASSET_ID, PROPOSAL_DURATION_SEQS, PROPOSAL_MIN_STAKE_PERP, PROPOSAL_QUORUM_DEN,
    PROPOSAL_QUORUM_NUM,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Withdrawal ledger bound: once this many (account, nonce) entries are
/// pending, further withdrawals are rejected with Risk until entries clear.
/// Keeps ChainState.withdrawals bounded.
const WITHDRAWALS_CAP: usize = 65_536;
/// Largest cumulative withdrawn total the vault AA can pay against: it
/// takes the leaf's `withdrawn` column (and keeps its `wd_` watermark) as
/// exact decimal text of up to 26 digits (H13; 15 before, as a number).
pub const MAX_VAULT_W: i128 = 99_999_999_999_999_999_999_999_999;

#[derive(Clone, Debug)]
pub struct Engine {
    pub dag: Dag,
    pub state: ChainState,
    pub log: Vec<ExecEvent>,
    /// Cached pubkey -> VerifyingKey decompression for ingest verification.
    pub sig_verifier: SigVerifier,
    /// Persistence root (`gap 11 v1`). `None` = ephemeral engine (tests,
    /// replay validators). When set: gov-nonce WAL + optional snapshots.
    pub store_dir: Option<PathBuf>,
    /// Replay-validation mode (H2): while validating a batch, gov-withdraw
    /// nonces are NOT written to the WAL — only `Batch::from_applied` on the
    /// production path persists them, at batch-commit time.
    pub validating: bool,
    /// Gov-withdraw nonces awaiting durable commit. Pushed at ingest,
    /// flushed to the WAL by [`Engine::flush_nonce_wal`] when the batch
    /// commits (`Batch::from_applied`); dropped (never persisted) if the
    /// batch is abandoned — no more burning nonces on uncommitted batches.
    pub pending_nonce_wal: Vec<(AccountId, u64)>,
    /// #37-14: replay-local withdraw nonce watermark (see asset_withdraw).
    pub replay_withdraw_nonces: std::collections::BTreeMap<AccountId, u64>,
    /// Whether `replay_withdraw_nonces` already holds the committed
    /// watermarks of the state replay starts from: a restored engine
    /// seeds it from the snapshot (never from the WAL, which may be ahead
    /// of the snapshot); any other engine seeds it from its own state the
    /// first time it validates (`seed_replay_nonces`).
    pub replay_seeded: bool,
    /// Per-unit witness roots in log order (one `wit_root` per `apply_one`,
    /// applied or rejected). `Batch::from_applied` takes the last
    /// `applied.len()` entries as the batch trace.
    pub wit_trace: Vec<String>,
    /// #37-14: bounded ring of recently applied unit ids, persisted with
    /// snapshots so a restarted node can treat pre-snapshot parents as
    /// known instead of buffering every post-snapshot child as an orphan.
    pub recent_units: std::collections::VecDeque<UnitId>,
    /// Leaf counts paired with `wit_trace` (one per `apply_one`, in order).
    /// Lets dispute predicates prove witness-tree non-membership at any unit.
    pub wit_count_trace: Vec<u32>,
    /// Full witness leaf sets paired with `wit_trace` (one per `apply_one`,
    /// in order). `Batch::from_applied` takes the last `applied.len()`
    /// entries as `leaf_trace` DA for watcher proof building. Unbounded
    /// per-unit growth is capped by pruning alongside `wit_trace`.
    pub wit_leaf_trace: Vec<Vec<String>>,
    /// Debug builds only (empty in release): each unit's witness leaves
    /// BEFORE it applied, so the frame-rule self-check (H7) compares the
    /// exact pre and post trees of every step.
    pub wit_pre_trace: Vec<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecEvent {
    Applied {
        unit: UnitId,
        seq: Seq,
        status: ExecStatus,
    },
    Rejected {
        unit: UnitId,
        reason: RejectReason,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RejectReason {
    BadSig,
    BadAccount,
    DuplicateDeposit,
    /// Deposit op referencing an AA unit not in the batch's on-chain deposit set.
    UnbackedDeposit,
    DuplicateNonce,
    Risk,
    Insufficient,
    NotFound,
    NotLiquidatable,
    /// Vote/FinalizeProposal referencing an unknown proposal id.
    NoProposal,
    NotBonded,
    AlreadyBonded,
    Unbonding,
    SlashNotEligible,
}
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum ExecError {
    #[error("bad signature")]
    BadSig,
    #[error("dag: {0}")]
    Dag(#[from] DagError),
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine {
    pub fn new() -> Self {
        Self {
            dag: Dag::new(),
            state: ChainState::new(),
            log: Vec::new(),
            sig_verifier: SigVerifier::new(),
            store_dir: None,
            validating: false,
            pending_nonce_wal: Vec::new(),
            replay_withdraw_nonces: std::collections::BTreeMap::new(),
            replay_seeded: false,
            recent_units: std::collections::VecDeque::new(),
            wit_trace: Vec::new(),
            wit_count_trace: Vec::new(),
            wit_leaf_trace: Vec::new(),
            wit_pre_trace: Vec::new(),
        }
    }

    /// Restart recovery (gap 11): load the newest `chainstate.<height>.snap`
    /// from `dir` (genesis state when none exists), then max-merge the
    /// gov-nonce WAL over it. The DAG and event log restart empty — finalized
    /// batches newer than the snapshot must be replayed via
    /// `Batch::validate_against` by the caller, exactly as the design's
    /// recovery sequence prescribes.
    pub fn load_or_genesis(dir: &Path) -> std::io::Result<Self> {
        runtime::require_legacy_store(dir)?;
        let (mut state, anchors) = match persist::load_latest_with_anchors(dir)? {
            Some((_, s, anchors)) => (s, anchors),
            None => (ChainState::new(), Vec::new()),
        };
        // The snapshot's own watermarks are committed history: a validating
        // replay from here must reject a reused nonce exactly like the
        // producer did. WAL nonces may belong to batches newer than the
        // snapshot (those batches are what the replay re-runs), so they
        // only feed production.
        let snapshot_nonces: std::collections::BTreeMap<AccountId, u64> = state
            .withdraw_nonces
            .iter()
            .map(|(a, n)| (*a, *n))
            .collect();
        let journal = GovNonceJournal::open(dir)?;
        for GovNonceRecord { account, nonce, .. } in journal.read_all()? {
            let cur = state.withdraw_nonces.get(&account).copied().unwrap_or(0);
            if nonce > cur {
                state.withdraw_nonces.insert(account, nonce);
            }
        }
        // #37-14: the snapshot carries state, not the DAG. Seed every
        // persisted anchor as an already-executed ancestor so a batch
        // replayed after the snapshot can link parents that predate it
        // (otherwise those children sit in the orphan buffer forever).
        let mut dag = Dag::new();
        let mut recent_units = std::collections::VecDeque::new();
        for id in anchors {
            let unit_id = UnitId(id);
            dag.mark_ancestor_known(unit_id);
            recent_units.push_back(unit_id);
        }
        Ok(Self {
            dag,
            state,
            log: Vec::new(),
            sig_verifier: SigVerifier::new(),
            store_dir: Some(dir.to_path_buf()),
            validating: false,
            pending_nonce_wal: Vec::new(),
            replay_withdraw_nonces: snapshot_nonces,
            replay_seeded: true,
            recent_units,
            wit_trace: Vec::new(),
            wit_count_trace: Vec::new(),
            wit_leaf_trace: Vec::new(),
            wit_pre_trace: Vec::new(),
        })
    }

    /// #37-14: bounded recent-unit ring feeding snapshot DAG anchors.
    fn note_recent_unit(&mut self, id: UnitId) {
        self.recent_units.push_back(id);
        while self.recent_units.len() > persist::DAG_ANCHOR_LIMIT {
            self.recent_units.pop_front();
        }
    }

    /// Write a snapshot of the current state to the store dir. No-op for
    /// ephemeral engines. Compacts the gov-nonce WAL into the same atomic
    /// checkpoint.
    pub fn flush_snapshot(&mut self) -> std::io::Result<Option<PathBuf>> {
        let Some(dir) = self.store_dir.clone() else {
            return Ok(None);
        };
        runtime::require_legacy_store(&dir)?;
        let anchors: Vec<[u8; 32]> = self.recent_units.iter().map(|u| u.0).collect();
        persist::save_snapshot_with_anchors(&dir, &self.state, &anchors).map(Some)
    }

    /// Cadence wrapper: flush every [`persist::SNAPSHOT_EVERY`] heights.
    /// Returns whether a snapshot was written this call.
    pub fn maybe_flush_snapshot(&mut self) -> std::io::Result<bool> {
        if self.store_dir.is_none()
            || self.state.height == 0
            || self.state.height % persist::SNAPSHOT_EVERY != 0
        {
            return Ok(false);
        }
        self.flush_snapshot()?;
        Ok(true)
    }

    /// Durably persist every gov-withdraw nonce buffered since the last
    /// flush, then clear the buffer. Called at batch commit
    /// (`Batch::from_applied`) so an abandoned/uncommitted batch never burns
    /// nonces on disk (H2). No-op on ephemeral or validating engines.
    pub fn flush_nonce_wal(&mut self) -> std::io::Result<()> {
        let Some(dir) = self.store_dir.clone() else {
            self.pending_nonce_wal.clear();
            return Ok(());
        };
        if self.validating {
            self.pending_nonce_wal.clear();
            return Ok(());
        }
        if self.pending_nonce_wal.is_empty() {
            return Ok(());
        }
        runtime::require_legacy_store(&dir)?;
        let j = GovNonceJournal::open(&dir)?;
        for (account, nonce) in &self.pending_nonce_wal {
            j.append(*account, *nonce, self.state.height)?;
        }
        self.pending_nonce_wal.clear();
        Ok(())
    }

    /// WAL-checkpoint the gov-nonce journal once it exceeds the compaction
    /// threshold. Called after batch commits; cheap no-op below 1 MB.
    pub fn compact_journal_if_needed(&mut self) -> std::io::Result<()> {
        let Some(dir) = self.store_dir.clone() else {
            return Ok(());
        };
        runtime::require_legacy_store(&dir)?;
        let j = GovNonceJournal::open(&dir)?;
        if j.should_compact() {
            j.compact(&self.state.withdraw_nonces)?;
        }
        Ok(())
    }

    /// Seed the validating watermarks from this engine's state the first
    /// time it replays a batch (see `replay_seeded`): a validator that
    /// starts from a producer's state must see the nonces that state
    /// already consumed, or it applies a reused nonce the producer
    /// rejected.
    pub fn seed_replay_nonces(&mut self) {
        if self.replay_seeded {
            return;
        }
        for (a, n) in &self.state.withdraw_nonces {
            let cur = self.replay_withdraw_nonces.entry(*a).or_insert(0);
            *cur = (*cur).max(*n);
        }
        self.replay_seeded = true;
    }

    /// End-of-height transition, shared by the producer
    /// (`Batch::from_applied`) and every replay (`Batch::validate_against`):
    /// adopt `height`, then run the hooks in a fixed order. Batches are the
    /// only height clock, so this is the one deterministic place for work
    /// that is due "at a height" rather than triggered by a unit.
    pub fn commit_height(&mut self, height: minuend_types::Height) {
        self.state.height = height;
        // H15: the loans after the last unit, to record what the hooks
        // did to each (the pf: rows).
        let loans_before = self.state.loans.clone();
        // E4/H14: user triggers first, on exactly the last unit's post
        // state (so "should have fired" is one walk over that tree).
        self.state.run_user_triggers(height);
        // Ledger hygiene: withdrawal entries and AA-unit dedup marks only
        // need to block replay across the window.
        self.state.prune_withdrawals(height);
        self.state.prune_aa_units(height);
        self.state.prune_deposits_allowed(height);
        // #37-15: oracle bonds whose unbonding finished go back to PERP.
        self.state.prune_oracle_unbonding(height);
        // E2: executor bonds whose unbonding finished go back to asset 0.
        self.state.release_executor_bonds(height);
        // E4: automatic liquidation (netting) — last, so it sees every
        // other end-of-height change.
        self.state.run_netting();
        self.state.record_pool_flows(&loans_before);
    }

    /// Whether `id` applied (`Some(true)`) or was rejected (`Some(false)`),
    /// from the event log; `None` when the log no longer holds it.
    pub fn unit_applied(&self, id: &UnitId) -> Option<bool> {
        self.log.iter().rev().find_map(|e| match e {
            ExecEvent::Applied { unit, .. } if unit == id => Some(true),
            ExecEvent::Rejected { unit, .. } if unit == id => Some(false),
            _ => None,
        })
    }

    pub fn ingest(&mut self, unit: Unit) -> Result<Vec<ExecEvent>, ExecError> {
        // Hash exactly once: the signature is verified against this id and
        // the same id is handed to the DAG, skipping its recomputation.
        let id = unit_id(&unit);
        if !self.sig_verifier.verify_by_id(&unit, &id) {
            return Err(ExecError::BadSig);
        }
        self.dag.insert_verified(unit, id)?;
        Ok(self.apply_ready())
    }

    pub fn apply_ready(&mut self) -> Vec<ExecEvent> {
        let ready = self.dag.ready_linearized();
        let mut out = Vec::new();
        for id in ready {
            let ev = self.apply_one(id);
            self.log.push(ev.clone());
            out.push(ev);
        }
        out
    }

    /// Drop log entries for units already settled in a batch. Call after
    /// cutting a batch so the log stays bounded without losing pending events.
    pub fn prune_below(&mut self, unit_ids: &[UnitId]) {
        let gone: HashSet<UnitId> = unit_ids.iter().copied().collect();
        let before = self.log.len();
        self.log.retain(|e| match e {
            ExecEvent::Applied { unit, .. } => !gone.contains(unit),
            ExecEvent::Rejected { unit, .. } => !gone.contains(unit),
        });
        // wit_trace stays aligned with the log (one entry per apply_one, in
        // order): batches commit oldest-first, so drop the same count from
        // the front.
        let dropped = before.saturating_sub(self.log.len());
        if dropped > 0 {
            let n = dropped.min(self.wit_trace.len());
            self.wit_trace.drain(..n);
            let m = dropped.min(self.wit_count_trace.len());
            self.wit_count_trace.drain(..m);
            let l = dropped.min(self.wit_leaf_trace.len());
            self.wit_leaf_trace.drain(..l);
            let p = dropped.min(self.wit_pre_trace.len());
            self.wit_pre_trace.drain(..p);
        }
    }

    /// Promote log entries for units contained in a FINALIZED batch height
    /// from Optimistic to Final (local node view; the AA finalize event is
    /// observed off-engine). Returns the number of promoted entries. Log
    /// statuses are not part of state_root, so replay determinism is intact.
    pub fn promote_finalized(&mut self, unit_ids: &[UnitId]) -> usize {
        let fin: HashSet<UnitId> = unit_ids.iter().copied().collect();
        let mut n = 0;
        for e in self.log.iter_mut() {
            if let ExecEvent::Applied { unit, status, .. } = e {
                if *status == ExecStatus::Optimistic && fin.contains(unit) {
                    *status = ExecStatus::Final;
                    n += 1;
                }
            }
        }
        n
    }

    pub fn note_finalized(&mut self, root: [u8; 32], height: minuend_types::Height) {
        self.state.note_finalized(root, height);
        // Step9: rotate the DAG EVICTION salt to
        // sha256(ORDERING_SALT_DOMAIN || finalized_root || epoch_le), where
        // epoch = height / ORDERING_EPOCH_UNITS. Deriving from (root, epoch)
        // — not the raw root — keeps eviction stable within an epoch and
        // forces rotation at epoch boundaries even if the same root were
        // re-finalized. The salt deliberately does NOT influence execution
        // order anymore (desalted, user-approved): `Dag::ready_linearized`
        // uses plain lex order; only orphan eviction stays salted.
        let epoch = (height / minuend_types::ORDERING_EPOCH_UNITS).to_le_bytes();
        let mut buf = Vec::with_capacity(minuend_types::ORDERING_SALT_DOMAIN.len() + 64);
        buf.extend_from_slice(minuend_types::ORDERING_SALT_DOMAIN);
        buf.extend_from_slice(&root);
        buf.extend_from_slice(&epoch);
        let salt = minuend_types::sha256(&buf);
        self.dag.set_eviction_salt(salt);
    }

    fn apply_one(&mut self, id: UnitId) -> ExecEvent {
        let unit = self.dag.get(id).cloned().expect("unit in dag");
        // seq counts only APPLIED units: dispatch runs against the current
        // counter and it advances solely on success, so a rejected unit never
        // consumes a sequence number (deterministic across replays — every
        // validator rejects identically). last_unit updates either way.
        // A rejected op must leave the witness tree untouched: the ops tree
        // labels it `R:` and the dispute AA's `reject` arm slashes any
        // rejected unit whose post wit differs from its pre wit. Every
        // dispatch path validates on copies before writing; this pins it.
        #[cfg(debug_assertions)]
        let pre_wit = {
            let pre = minuend_state::wit_leaves(&self.state);
            let root = minuend_state::obyte_merkle::root(&pre);
            self.wit_pre_trace.push(pre);
            root
        };
        let event = match self.dispatch(self.state.seq, &unit.op) {
            Ok(()) => {
                let seq = self.state.seq;
                self.state.seq += 1;
                ExecEvent::Applied {
                    unit: id,
                    seq,
                    status: ExecStatus::Optimistic,
                }
            }
            Err(reason) => ExecEvent::Rejected { unit: id, reason },
        };
        self.dag.mark_executed(id);
        self.state.last_unit = id;
        self.note_recent_unit(id);
        let wit = minuend_state::wit_root(&self.state);
        #[cfg(debug_assertions)]
        if matches!(event, ExecEvent::Rejected { .. }) {
            debug_assert_eq!(wit, pre_wit, "rejected op changed the witness tree");
        }
        self.wit_trace.push(wit);
        let leaves = minuend_state::wit_leaves(&self.state);
        self.wit_count_trace.push(leaves.len() as u32);
        self.wit_leaf_trace.push(leaves);
        event
    }

    fn dispatch(&mut self, seq: Seq, op: &Op) -> Result<(), RejectReason> {
        match op {
            Op::AssetDeposit {
                account,
                asset,
                addr,
                amount,
                aa_unit,
            } => self.asset_deposit(*account, *asset, addr, *amount, *aa_unit),
            Op::AssetWithdraw {
                account,
                asset,
                amount,
                nonce,
            } => self.asset_withdraw(*account, *asset, *amount, *nonce),
            Op::Liquidate {
                caller,
                target,
                debt_asset,
                seize_asset,
                max_repay,
            } => self
                .state
                .apply_liquidate(
                    Some(*caller),
                    *target,
                    *debt_asset,
                    *seize_asset,
                    *max_repay,
                )
                .map(|_| ())
                .map_err(map_state),
            Op::ReportPrice {
                oracle,
                asset,
                price,
            } => {
                // Bond gate: only PERP-bonded accounts may report prices,
                // and only for registered assets.
                if !self.state.oracle_bonds.contains_key(oracle) {
                    return Err(RejectReason::BadAccount);
                }
                if !self.state.assets.contains_key(asset) {
                    return Err(RejectReason::NotFound);
                }
                // Doc 06 §2.7: pass the pre-increment global seq so TWAP
                // samples carry intra-height ordering without wall clocks.
                let caller_seq = self.state.seq;
                self.state
                    .apply_report(*oracle, *asset, *price, caller_seq)
                    .map_err(map_state)?;
                Ok(())
            }
            Op::CreateProposal {
                creator,
                asset,
                key,
                value,
            } => self.create_proposal(*creator, *asset, *key, *value, seq),
            Op::Vote {
                voter,
                proposal_id,
                approve,
            } => self.vote(*voter, *proposal_id, *approve, seq),
            Op::FinalizeProposal {
                caller,
                proposal_id,
            } => self.finalize_proposal(*caller, *proposal_id, seq),
            Op::StakeOracle { account } => self.stake_oracle(*account),
            Op::UnstakeOracle { account } => self.unstake_oracle(*account),
            Op::SlashOracle {
                challenger,
                target,
                asset,
            } => self.slash_oracle(*challenger, *target, *asset),
            Op::UpdateExternalPrice {
                source,
                asset,
                price,
                source_id,
            } => {
                let caller_seq = self.state.seq;
                self.update_external_price(*source, *asset, *price, *source_id, caller_seq)
            }
            Op::CreatePool {
                creator,
                asset,
                rate,
            } => self
                .state
                .apply_create_pool(*creator, *asset, *rate)
                .map_err(map_state),
            Op::SetCreditLimit {
                manager,
                asset,
                borrower,
                limit,
            } => self
                .state
                .apply_set_credit_limit(*manager, *asset, *borrower, *limit)
                .map_err(map_state),
            Op::PoolDeposit {
                account,
                asset,
                amount,
            } => self
                .state
                .apply_pool_deposit(*account, *asset, *amount)
                .map_err(map_state),
            Op::PoolWithdraw {
                account,
                asset,
                shares,
            } => self
                .state
                .apply_pool_withdraw(*account, *asset, *shares)
                .map_err(map_state),
            Op::Borrow {
                account,
                asset,
                amount,
            } => self
                .state
                .apply_borrow(*account, *asset, *amount)
                .map_err(map_state),
            Op::Repay {
                account,
                asset,
                amount,
            } => self
                .state
                .apply_repay(*account, *asset, *amount)
                .map_err(map_state),
            Op::BondExecutor { account, amount } => self
                .state
                .apply_bond_executor(*account, *amount)
                .map_err(map_state),
            Op::UnbondExecutor { account } => self
                .state
                .apply_unbond_executor(*account)
                .map_err(map_state),
            Op::SubmitIntent {
                account,
                id,
                executor,
                venue,
                market,
                buy,
                qty,
                limit,
            } => self
                .state
                .apply_submit_intent(
                    *account,
                    *id,
                    minuend_state::Intent {
                        executor: *executor,
                        venue: *venue,
                        market: *market,
                        buy: *buy,
                        qty: *qty,
                        limit: *limit,
                        filled: 0,
                    },
                )
                .map_err(map_state),
            Op::SetTrigger {
                account,
                id,
                below_bps,
                kind,
                a,
                b,
                c,
            } => {
                let action = minuend_state::TriggerAction::from_parts(*kind, *a, *b, *c)
                    .ok_or(RejectReason::Risk)?;
                self.state
                    .apply_set_trigger(
                        *account,
                        *id,
                        minuend_state::Trigger {
                            below_bps: *below_bps,
                            action,
                        },
                    )
                    .map_err(map_state)
            }
            Op::IssueAsset {
                issuer,
                symbol,
                decimals,
                max_supply,
                mintable,
                initial,
            } => self
                .state
                .apply_issue_asset(
                    *issuer,
                    minuend_state::issue::Issue {
                        symbol: *symbol,
                        decimals: *decimals,
                        max_supply: *max_supply,
                        mintable: *mintable,
                        initial: *initial,
                    },
                )
                .map(|_| ())
                .map_err(map_state),
            Op::Mint {
                issuer,
                asset,
                amount,
            } => self
                .state
                .apply_mint(*issuer, *asset, *amount)
                .map_err(map_state),
            Op::Transfer {
                from,
                to,
                asset,
                amount,
            } => self
                .state
                .apply_transfer(*from, *to, *asset, *amount)
                .map_err(map_state),
            Op::CancelTrigger { account, id } => self
                .state
                .apply_cancel_trigger(*account, *id)
                .map_err(map_state),
            Op::CancelIntent { account, id } => self
                .state
                .apply_cancel_intent(*account, *id)
                .map_err(map_state),
            Op::VenueReport {
                executor,
                account,
                venue,
                intent,
                fill_qty,
                fill_px,
                equity,
                mm,
            } => self
                .state
                .apply_venue_report(
                    *executor,
                    *account,
                    minuend_state::Report {
                        venue: *venue,
                        intent: *intent,
                        fill_qty: *fill_qty,
                        fill_px: *fill_px,
                        equity: *equity,
                        mm: *mm,
                    },
                )
                .map_err(map_state),
        }
    }

    /// Registry gate shared by deposits and withdrawals: the asset must be
    /// registered. Vault-held assets move as themselves; native assets
    /// (G1) leave as the vault's Obyte mirror asset (issued on withdrawal)
    /// and come back as that mirror (destroyed on receipt). Returns whether
    /// the asset is native.
    fn vault_asset(&self, asset: AssetId) -> Result<bool, RejectReason> {
        match self.state.assets.get(&asset) {
            Some(info) => Ok(!info.is_external()),
            None => Err(RejectReason::NotFound),
        }
    }

    fn asset_deposit(
        &mut self,
        account: AccountId,
        asset: AssetId,
        addr: &str,
        amount: Usd,
        aa_unit: [u8; 32],
    ) -> Result<(), RejectReason> {
        if amount <= 0 {
            return Err(RejectReason::Insufficient);
        }
        self.vault_asset(asset)?;
        if self.state.seen_aa_units.contains_key(&aa_unit)
            || self.state.consumed_deposits.contains(&aa_unit)
        {
            return Err(RejectReason::DuplicateDeposit);
        }
        // The deposit must reference a real AA deposit event in this batch
        // window, endorsed for THIS asset: an anchor that paid collateral
        // can never credit another asset (and vice versa).
        if !self.state.deposits_allowed.contains(&(aa_unit, asset)) {
            return Err(RejectReason::UnbackedDeposit);
        }
        // The withdrawal address must be a well-formed Obyte address: it is
        // the key of this account's AA-side merkle leaves (every asset).
        if !valid_obyte_addr(addr) {
            return Err(RejectReason::BadAccount);
        }
        // First deposit binds the address; rebinding to a different one would
        // orphan or duplicate the account's AA leaves.
        let bind = match self.state.aa_addresses.get(&account) {
            Some(bound) if bound != addr => return Err(RejectReason::BadAccount),
            Some(_) => false,
            None => true,
        };
        // PERP keeps its redeemable-supply counter (governance quorum).
        let new_supply = if asset == PERP_ASSET_ID {
            Some(
                self.state
                    .perp_supply
                    .checked_add(amount as u128)
                    .ok_or(RejectReason::Risk)?,
            )
        } else {
            None
        };
        // Credit a copy first: a rejected deposit (overflow, asset cap)
        // must leave no trace — before D2 the address was bound even when
        // the credit then failed.
        let mut acct = self.state.account_copy(account);
        acct.credit_asset(asset, amount).map_err(map_acct)?;
        self.state.accounts.insert(account, acct);
        if bind {
            self.state.aa_addresses.insert(account, addr.to_string());
        }
        if let Some(v) = new_supply {
            self.state.perp_supply = v;
        }
        self.state.seen_aa_units.insert(aa_unit, self.state.height);
        self.state.consumed_deposits.insert(aa_unit);
        Ok(())
    }

    fn asset_withdraw(
        &mut self,
        account: AccountId,
        asset: AssetId,
        amount: Usd,
        nonce: u64,
    ) -> Result<(), RejectReason> {
        if amount <= 0 {
            return Err(RejectReason::Insufficient);
        }
        // Registered assets only (native or Obyte-backed).
        self.vault_asset(asset)?;
        // Strictly increasing nonce watermark per account, shared by every
        // asset: any nonce at or below the highest consumed one is a
        // replay, and gaps are allowed.
        let watermark = if self.validating {
            // #37-14: a restored snapshot+WAL can hold nonces from batches
            // NEWER than the snapshot. Comparing against that watermark
            // rejects the very batches being replayed, so validation keeps
            // its own strictly-increasing watermark instead (a genuine
            // duplicate inside the replayed stream still fails).
            self.replay_withdraw_nonces
                .get(&account)
                .copied()
                .unwrap_or(0)
        } else {
            self.state
                .withdraw_nonces
                .get(&account)
                .copied()
                .unwrap_or(0)
        };
        if nonce <= watermark {
            return Err(RejectReason::DuplicateNonce);
        }
        if self.state.withdrawals.len() >= WITHDRAWALS_CAP {
            return Err(RejectReason::Risk);
        }
        // G1/H13: an asset's cumulative W must stay payable by the vault
        // (26-digit decimal cap on `withdrawn`; each payout is a separate
        // claim below Obyte's 9e15 output cap); a W past it would be
        // debited here but never redeemable.
        let w_prev = self
            .state
            .withdrawn_total
            .get(&(account, asset))
            .copied()
            .unwrap_or(0);
        if w_prev.saturating_add(amount) > MAX_VAULT_W {
            return Err(RejectReason::Risk);
        }
        // Debit a copy, then require the account to stay healthy (D2):
        // a withdrawal may never leave health below zero or an unpriced
        // debt behind. Nothing is written unless both checks pass.
        let mut acct = self.state.account_copy(account);
        acct.debit_asset(asset, amount).map_err(map_acct)?;
        // Lending debt (E1) and venue liabilities (E2) count too.
        if !self.state.health_of(&acct).is_healthy() {
            return Err(RejectReason::Risk);
        }
        self.state.accounts.insert(account, acct);
        if asset == PERP_ASSET_ID {
            self.state.perp_supply = self.state.perp_supply.saturating_sub(amount as u128);
        }
        // Both watermarks advance only on success, so a rejected withdrawal
        // burns its nonce neither live nor in a validation replay (the two
        // used to disagree: replay consumed the nonce before the balance
        // check, live did not).
        if self.validating {
            self.replay_withdraw_nonces.insert(account, nonce);
        }
        self.state.withdraw_nonces.insert(account, nonce);
        // Durability (H2, low-D19): the nonce is buffered here and fsynced
        // to the WAL only when the batch commits (`flush_nonce_wal` from
        // `Batch::from_applied`). Uncommitted batches — crash after ingest,
        // or validation replays — never persist the nonce.
        if self.store_dir.is_some() && !self.validating {
            self.pending_nonce_wal.push((account, nonce));
        }
        // Cumulative signed-withdrawal ledger committed as `W` in the
        // asset's AA leaf: the vault AA enforces "this claim + prior claims
        // <= W".
        *self
            .state
            .withdrawn_total
            .entry((account, asset))
            .or_insert(0) += amount;
        self.state.withdrawals.insert(
            (account, nonce),
            minuend_state::Withdrawal {
                asset,
                amount,
                pending: true,
                height: self.state.height,
            },
        );
        Ok(())
    }

    fn create_proposal(
        &mut self,
        creator: AccountId,
        asset: AssetId,
        key: u8,
        value: u64,
        seq: Seq,
    ) -> Result<(), RejectReason> {
        let key = ParamKey::from_u8(key).ok_or(RejectReason::Risk)?;
        if !self.state.assets.contains_key(&asset) {
            return Err(RejectReason::NotFound);
        }
        // The value must be legal for the key; an illegal one could never
        // be applied at finalize.
        if !key.value_ok(value) {
            return Err(RejectReason::Risk);
        }
        // Threshold check only — the stake is not locked or escrowed.
        let bal = self.state.perp_balance(creator);
        if bal < PROPOSAL_MIN_STAKE_PERP {
            return Err(RejectReason::Insufficient);
        }
        // Step10: bounded proposal table — unbounded growth is a state-bloat
        // DoS. 64 concurrent proposals is ample for governance throughput.
        if self.state.proposals.len() >= 64 {
            return Err(RejectReason::Risk);
        }
        let id = self.state.next_proposal_id;
        self.state.next_proposal_id += 1;
        self.state.proposals.insert(
            id,
            Proposal {
                creator,
                asset,
                key,
                value,
                created_seq: seq,
                deadline_seq: seq + PROPOSAL_DURATION_SEQS,
                supply_at_create: self.state.perp_supply,
                yes: 0,
                no: 0,
                voted: HashSet::new(),
                // Voting weight is frozen at creation: burning or moving
                // PERP afterwards can neither boost nor dodge a ballot, and
                // the quorum denominator stays fixed. Zero balances are
                // dropped from the snapshot (they vote 0 anyway — tally
                // reads use `unwrap_or(0)`), keeping proposal payloads slim.
                weight_snapshot: self.state.perp_holders(),
            },
        );
        Ok(())
    }

    fn vote(
        &mut self,
        voter: AccountId,
        proposal_id: u64,
        approve: bool,
        seq: Seq,
    ) -> Result<(), RejectReason> {
        let p = self
            .state
            .proposals
            .get_mut(&proposal_id)
            .ok_or(RejectReason::NoProposal)?;
        if seq >= p.deadline_seq {
            return Err(RejectReason::Risk);
        }
        if !p.voted.insert(voter) {
            return Err(RejectReason::Risk);
        }
        // Weight comes from the creation-time snapshot, never the live
        // balance: burning PERP after creating the proposal can neither
        // boost nor dodge a ballot.
        let w = p.weight_snapshot.get(&voter).copied().unwrap_or(0);
        if approve {
            p.yes += w;
        } else {
            p.no += w;
        }
        Ok(())
    }

    fn finalize_proposal(
        &mut self,
        caller: AccountId,
        proposal_id: u64,
        seq: Seq,
    ) -> Result<(), RejectReason> {
        // Permissionless finalization: `caller` only signs the unit.
        let _ = caller;
        let (pass, asset, key, value) = {
            let p = self
                .state
                .proposals
                .get(&proposal_id)
                .ok_or(RejectReason::NoProposal)?;
            if seq < p.deadline_seq {
                return Err(RejectReason::Risk);
            }
            let pass = p.yes > p.no
                && p.yes * PROPOSAL_QUORUM_DEN >= p.supply_at_create * PROPOSAL_QUORUM_NUM;
            (pass, p.asset, p.key, p.value)
        };
        if pass && key.value_ok(value) {
            if let Some(info) = self.state.assets.get_mut(&asset) {
                key.apply(info, value);
            }
        }
        // Remove the proposal either way — it can no longer be voted on or
        // re-finalized. Ids are never reused: next_proposal_id is monotonic
        // and committed inside meta_leaf.
        self.state.proposals.remove(&proposal_id);
        Ok(())
    }

    fn stake_oracle(&mut self, account: AccountId) -> Result<(), RejectReason> {
        self.state.apply_stake(account).map_err(map_state)?;
        Ok(())
    }

    fn unstake_oracle(&mut self, account: AccountId) -> Result<(), RejectReason> {
        self.state.apply_unstake(account).map_err(map_state)?;
        Ok(())
    }

    fn slash_oracle(
        &mut self,
        challenger: AccountId,
        target: AccountId,
        asset: AssetId,
    ) -> Result<(), RejectReason> {
        self.state
            .apply_slash(challenger, target, asset)
            .map_err(map_state)?;
        Ok(())
    }

    /// External keeper price intake (doc 06 §2.6): gated on the
    /// AggregatedExternal source selection, the governance allowlist, and a
    /// registered asset. Writes only the sidechain-internal ring.
    fn update_external_price(
        &mut self,
        source: AccountId,
        asset: AssetId,
        price: Price,
        source_id: u8,
        caller_seq: Seq,
    ) -> Result<(), RejectReason> {
        if self.state.funding_source != minuend_types::FundingSourceKind::AggregatedExternal {
            return Err(RejectReason::NotFound);
        }
        if !self.state.external_sources.contains(&source) {
            return Err(RejectReason::BadAccount);
        }
        if !self.state.assets.contains_key(&asset) || price == 0 {
            return Err(RejectReason::NotFound);
        }
        self.state
            .apply_external_price(source, asset, price, source_id, caller_seq);
        Ok(())
    }
}

fn map_acct(e: AccountError) -> RejectReason {
    match e {
        AccountError::Insufficient | AccountError::NonPositive => RejectReason::Insufficient,
        AccountError::Overflow | AccountError::TooManyAssets => RejectReason::Risk,
    }
}

fn map_state(e: minuend_state::StateError) -> RejectReason {
    match e {
        minuend_state::StateError::InsufficientPerp => RejectReason::Insufficient,
        minuend_state::StateError::AlreadyBonded => RejectReason::AlreadyBonded,
        minuend_state::StateError::NotBonded => RejectReason::NotBonded,
        minuend_state::StateError::Unbonding => RejectReason::Unbonding,
        minuend_state::StateError::SlashNotEligible => RejectReason::SlashNotEligible,
        minuend_state::StateError::NotFound => RejectReason::NotFound,
        minuend_state::StateError::Insufficient => RejectReason::Insufficient,
        minuend_state::StateError::NotManager => RejectReason::BadAccount,
        minuend_state::StateError::Exists
        | minuend_state::StateError::LimitExceeded
        | minuend_state::StateError::TooMany
        | minuend_state::StateError::Unhealthy
        | minuend_state::StateError::Overflow
        | minuend_state::StateError::Invalid => RejectReason::Risk,
        minuend_state::StateError::Healthy => RejectReason::NotLiquidatable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use minuend_dag::{genesis_id, sign_unit, unit_id, Op};
    use minuend_types::{
        account_id_from_pubkey, COLLATERAL_ASSET, ORACLE_BOND_PERP, PRICE_SCALE, USD_SCALE,
    };

    /// Tests/examples run standalone (no AA feed): admit every deposit of
    /// BOTH asset kinds and seed the BTC_USD market with genesis params.
    /// Production replay injects real sets via `ChainState::deposits_allowed`
    /// keyed by (unit, asset).
    fn allow_all(eng: &mut Engine) {
        eng.state.deposits_allowed = (0u8..=255)
            .flat_map(|b| {
                [
                    ([b; 32], minuend_types::COLLATERAL_ASSET),
                    ([b; 32], minuend_types::PERP_ASSET_ID),
                ]
            })
            .collect();
    }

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

    fn deposit(parents: Vec<UnitId>, secret: &[u8; 32], amount: Usd, aa: u8) -> Unit {
        let account = acct_of(secret);
        sign_unit(
            parents,
            Op::AssetDeposit {
                asset: minuend_types::COLLATERAL_ASSET,
                account,
                addr: test_addr(aa),
                amount,
                aa_unit: [aa; 32],
            },
            secret,
        )
    }

    #[test]
    fn deposit_then_withdraw() {
        let mut eng = Engine::new();
        allow_all(&mut eng);
        let g = genesis_id();
        let alice = sk(1);
        let d1 = deposit(vec![g], &alice, 10_000 * USD_SCALE as i128, 1);
        let id1 = unit_id(&d1);
        eng.ingest(d1).unwrap();
        let account = acct_of(&alice);
        let w = sign_unit(
            vec![id1],
            Op::AssetWithdraw {
                asset: minuend_types::COLLATERAL_ASSET,
                account,
                amount: 1_000 * USD_SCALE as i128,
                nonce: 1,
            },
            &alice,
        );
        let evs = eng.ingest(w).unwrap();
        assert!(evs.iter().any(|e| matches!(e, ExecEvent::Applied { .. })));
        assert_eq!(
            eng.state.accounts.get(&account).unwrap().collateral(),
            9_000 * USD_SCALE as i128
        );
    }

    #[test]
    fn unbacked_deposit_rejected() {
        let mut eng = Engine::new();
        allow_all(&mut eng);
        eng.state.deposits_allowed.clear(); // simulate empty AA feed
        let g = genesis_id();
        let d = deposit(vec![g], &sk(3), 1_000 * USD_SCALE as i128, 9);
        let evs = eng.ingest(d).unwrap();
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::UnbackedDeposit,
                ..
            }
        )));
    }

    #[test]
    fn duplicate_withdraw_nonce_rejected() {
        let mut eng = Engine::new();
        allow_all(&mut eng);
        let g = genesis_id();
        let alice = sk(1);
        let d1 = deposit(vec![g], &alice, 10_000 * USD_SCALE as i128, 1);
        let id1 = unit_id(&d1);
        eng.ingest(d1).unwrap();
        let account = acct_of(&alice);
        // first withdraw with nonce 7 applies
        let w1 = sign_unit(
            vec![id1],
            Op::AssetWithdraw {
                asset: minuend_types::COLLATERAL_ASSET,
                account,
                amount: 100 * USD_SCALE as i128,
                nonce: 7,
            },
            &alice,
        );
        let id2 = unit_id(&w1);
        let evs1 = eng.ingest(w1).unwrap();
        assert!(evs1.iter().any(|e| matches!(e, ExecEvent::Applied { .. })));
        // second withdraw with the SAME nonce is classified DuplicateNonce
        let w2 = sign_unit(
            vec![id2],
            Op::AssetWithdraw {
                asset: minuend_types::COLLATERAL_ASSET,
                account,
                amount: 100 * USD_SCALE as i128,
                nonce: 7,
            },
            &alice,
        );
        let evs2 = eng.ingest(w2).unwrap();
        assert!(evs2.iter().any(|e| matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::DuplicateNonce,
                ..
            }
        )));
    }

    #[test]
    fn finalize_promotes_log_status() {
        let mut eng = Engine::new();
        allow_all(&mut eng);
        let g = genesis_id();
        let alice = sk(1);
        let d1 = deposit(
            vec![g],
            &alice,
            10_000 * minuend_types::USD_SCALE as i128,
            1,
        );
        let id1 = unit_id(&d1);
        eng.ingest(d1).unwrap();
        // All applied events start Optimistic.
        assert!(eng.log.iter().all(
            |e| !matches!(e, ExecEvent::Applied { status, .. } if *status == ExecStatus::Final)
        ));
        // Operator observes the AA finalizing height 1 (containing id1).
        let promoted = eng.promote_finalized(&[id1]);
        assert_eq!(promoted, 1);
        assert!(eng
            .log
            .iter()
            .any(|e| matches!(e, ExecEvent::Applied { unit, status, .. }
                if *unit == id1 && *status == ExecStatus::Final)));
        // Idempotent: promoting again is a no-op.
        assert_eq!(eng.promote_finalized(&[id1]), 0);
    }
    #[test]
    fn unauthorized_oracle_rejected() {
        let mut eng = Engine::new();
        allow_all(&mut eng);
        // No bonds injected: any ReportPrice must bounce.
        let o = sign_unit(
            vec![genesis_id()],
            Op::ReportPrice {
                oracle: acct_of(&sk(5)),
                asset: COLLATERAL_ASSET,
                price: 100_000 * PRICE_SCALE as i64,
            },
            &sk(5),
        );
        let evs = eng.ingest(o).unwrap();
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::BadAccount,
                ..
            }
        )));
    }

    fn gov_dep(parents: Vec<UnitId>, secret: &[u8; 32], amount: i128, aa: u8) -> Unit {
        sign_unit(
            parents,
            Op::AssetDeposit {
                asset: minuend_types::PERP_ASSET_ID,
                account: acct_of(secret),
                addr: test_addr(aa),
                amount,
                aa_unit: [aa; 32],
            },
            secret,
        )
    }

    fn gov_with(parents: Vec<UnitId>, secret: &[u8; 32], amount: i128, nonce: u64) -> Unit {
        sign_unit(
            parents,
            Op::AssetWithdraw {
                asset: minuend_types::PERP_ASSET_ID,
                account: acct_of(secret),
                amount,
                nonce,
            },
            secret,
        )
    }

    fn propose(parents: Vec<UnitId>, secret: &[u8; 32], key: u8, value: u64) -> Unit {
        sign_unit(
            parents,
            Op::CreateProposal {
                creator: acct_of(secret),
                asset: COLLATERAL_ASSET,
                key,
                value,
            },
            secret,
        )
    }

    fn cast_vote(parents: Vec<UnitId>, secret: &[u8; 32], proposal_id: u64, approve: bool) -> Unit {
        sign_unit(
            parents,
            Op::Vote {
                voter: acct_of(secret),
                proposal_id,
                approve,
            },
            secret,
        )
    }

    fn finalize(parents: Vec<UnitId>, secret: &[u8; 32], proposal_id: u64) -> Unit {
        sign_unit(
            parents,
            Op::FinalizeProposal {
                caller: acct_of(secret),
                proposal_id,
            },
            secret,
        )
    }

    fn rejected_with(evs: &[ExecEvent], want: RejectReason) -> bool {
        evs.iter()
            .any(|e| matches!(e, ExecEvent::Rejected { reason, .. } if *reason == want))
    }

    fn asset_dep(secret: &[u8; 32], asset: AssetId, amount: Usd, aa: u8) -> Unit {
        sign_unit(
            vec![genesis_id()],
            Op::AssetDeposit {
                account: acct_of(secret),
                asset,
                addr: test_addr(1),
                amount,
                aa_unit: [aa; 32],
            },
            secret,
        )
    }

    fn asset_wd(secret: &[u8; 32], asset: AssetId, amount: Usd, nonce: u64) -> Unit {
        sign_unit(
            vec![genesis_id()],
            Op::AssetWithdraw {
                account: acct_of(secret),
                asset,
                amount,
                nonce,
            },
            secret,
        )
    }

    #[test]
    fn deposit_endorsement_is_bound_to_its_asset() {
        // An anchor endorsed for collateral cannot credit PERP.
        let mut eng = Engine::new();
        eng.state
            .deposits_allowed
            .insert(([3; 32], COLLATERAL_ASSET));
        let evs = eng.ingest(asset_dep(&sk(1), PERP_ASSET_ID, 10, 3)).unwrap();
        assert!(rejected_with(&evs, RejectReason::UnbackedDeposit));
        assert_eq!(eng.state.perp_balance(acct_of(&sk(1))), 0);
        // The same anchor credits the asset it was endorsed for.
        eng.ingest(asset_dep(&sk(1), COLLATERAL_ASSET, 10, 3))
            .unwrap();
        assert_eq!(eng.state.accounts[&acct_of(&sk(1))].collateral(), 10);
    }

    #[test]
    fn unregistered_assets_cannot_move_through_the_vault() {
        let mut eng = Engine::new();
        allow_all(&mut eng);
        let ghost = AssetId(77);
        eng.state.deposits_allowed.insert(([4; 32], ghost));
        let evs = eng.ingest(asset_dep(&sk(1), ghost, 10, 4)).unwrap();
        assert!(rejected_with(&evs, RejectReason::NotFound));
        // Non-positive amounts bounce before anything else.
        let evs = eng
            .ingest(asset_dep(&sk(1), COLLATERAL_ASSET, 0, 6))
            .unwrap();
        assert!(rejected_with(&evs, RejectReason::Insufficient));
    }

    /// G1: a native asset leaves as the vault's Obyte mirror and comes back
    /// as it; its W is capped where the vault can still pay it.
    #[test]
    fn native_assets_move_through_the_vault_mirror() {
        let mut eng = Engine::new();
        allow_all(&mut eng);
        let native = AssetId(2);
        let info = minuend_types::AssetInfo::native("NAT", 0, acct_of(&sk(9)), u128::MAX, true);
        eng.state.assets.insert(native, info);
        eng.state.deposits_allowed.insert(([5; 32], native));
        eng.ingest(asset_dep(&sk(1), native, 10, 5)).unwrap();
        assert_eq!(eng.state.accounts[&acct_of(&sk(1))].balance(native), 10);
        eng.state
            .account_mut(acct_of(&sk(1)))
            .credit_asset(native, MAX_VAULT_W)
            .unwrap();
        eng.ingest(asset_wd(&sk(1), native, 5, 1)).unwrap();
        assert_eq!(eng.state.withdrawn_total[&(acct_of(&sk(1)), native)], 5);
        // W may reach the vault's 26-digit cap but not pass it.
        let evs = eng
            .ingest(asset_wd(&sk(1), native, MAX_VAULT_W - 4, 2))
            .unwrap();
        assert!(rejected_with(&evs, RejectReason::Risk));
        eng.ingest(asset_wd(&sk(1), native, MAX_VAULT_W - 5, 3))
            .unwrap();
        assert_eq!(
            eng.state.withdrawn_total[&(acct_of(&sk(1)), native)],
            MAX_VAULT_W
        );
    }

    #[test]
    fn withdraw_nonce_is_shared_across_assets() {
        let mut eng = Engine::new();
        allow_all(&mut eng);
        eng.ingest(asset_dep(&sk(1), COLLATERAL_ASSET, 100, 1))
            .unwrap();
        eng.ingest(asset_dep(&sk(1), PERP_ASSET_ID, 100, 2))
            .unwrap();
        eng.ingest(asset_wd(&sk(1), PERP_ASSET_ID, 10, 5)).unwrap();
        // Nonce 5 is spent for the account, whatever the asset.
        let evs = eng
            .ingest(asset_wd(&sk(1), COLLATERAL_ASSET, 10, 5))
            .unwrap();
        assert!(rejected_with(&evs, RejectReason::DuplicateNonce));
        eng.ingest(asset_wd(&sk(1), COLLATERAL_ASSET, 10, 6))
            .unwrap();
        let a = acct_of(&sk(1));
        assert_eq!(eng.state.withdrawn(a, COLLATERAL_ASSET), 10);
        assert_eq!(eng.state.withdrawn(a, PERP_ASSET_ID), 10);
        assert_eq!(eng.state.withdrawals[&(a, 5)].asset, PERP_ASSET_ID);
        assert_eq!(eng.state.withdrawals[&(a, 6)].asset, COLLATERAL_ASSET);
    }

    #[test]
    fn rejected_withdraw_burns_no_nonce_live_or_replayed() {
        // Bug fixed in C3: validation replay used to advance its nonce
        // watermark before the balance check, so an over-withdrawal that
        // bounced live still consumed the nonce in replay, and the next
        // (valid) withdrawal with that nonce diverged between the two.
        for validating in [false, true] {
            let mut eng = Engine::new();
            allow_all(&mut eng);
            eng.validating = validating;
            eng.ingest(asset_dep(&sk(1), PERP_ASSET_ID, 100, 1))
                .unwrap();
            let evs = eng.ingest(asset_wd(&sk(1), PERP_ASSET_ID, 500, 1)).unwrap();
            assert!(rejected_with(&evs, RejectReason::Insufficient));
            let evs = eng.ingest(asset_wd(&sk(1), PERP_ASSET_ID, 50, 1)).unwrap();
            assert!(
                evs.iter().all(|e| matches!(e, ExecEvent::Applied { .. })),
                "validating={validating}: {evs:?}"
            );
            assert_eq!(eng.state.perp_balance(acct_of(&sk(1))), 50);
        }
    }

    #[test]
    fn deposit_past_the_asset_cap_is_rejected_without_side_effects() {
        let mut eng = Engine::new();
        let who = acct_of(&sk(1));
        // Fill the account to the cap with 15 extra registered vault assets.
        for i in 2..=(minuend_types::MAX_ASSETS_PER_ACCOUNT as u32) {
            let mut info = minuend_types::genesis_assets()[&PERP_ASSET_ID].clone();
            info.origin = minuend_types::AssetOrigin::ObyteAsset([i as u8; 32]);
            eng.state.assets.insert(AssetId(i), info);
            eng.state
                .account_mut(who)
                .credit_asset(AssetId(i), 1)
                .unwrap();
        }
        assert_eq!(
            eng.state.accounts[&who].balances.len(),
            minuend_types::MAX_ASSETS_PER_ACCOUNT
        );
        eng.state.deposits_allowed.insert(([8; 32], PERP_ASSET_ID));
        let evs = eng.ingest(asset_dep(&sk(1), PERP_ASSET_ID, 10, 8)).unwrap();
        assert!(rejected_with(&evs, RejectReason::Risk));
        // Rejected = no trace: no address binding, no consumed anchor.
        assert!(!eng.state.aa_addresses.contains_key(&who));
        assert!(!eng.state.consumed_deposits.contains(&[8; 32]));
        assert_eq!(eng.state.perp_supply, 0);
        assert_eq!(eng.state.perp_balance(who), 0);
    }

    #[test]
    fn withdrawal_must_leave_the_account_healthy() {
        let mut eng = Engine::new();
        allow_all(&mut eng);
        let who = acct_of(&sk(1));
        eng.ingest(asset_dep(&sk(1), PERP_ASSET_ID, 100, 1))
            .unwrap();
        // Bad debt in collateral, priced at $1: PERP has no collateral
        // weight, so health = -$5 and nothing may leave the account.
        *eng.state.account_mut(who).collateral_mut() = -5 * USD_SCALE as i128;
        eng.state
            .prices
            .insert(COLLATERAL_ASSET, PRICE_SCALE as i64);
        let evs = eng.ingest(asset_wd(&sk(1), PERP_ASSET_ID, 10, 1)).unwrap();
        assert!(rejected_with(&evs, RejectReason::Risk));
        assert_eq!(eng.state.perp_balance(who), 100);
        assert_eq!(eng.state.withdrawn(who, PERP_ASSET_ID), 0);
        // Debt repaid (balance back to zero): the same withdrawal passes.
        *eng.state.account_mut(who).collateral_mut() = 0;
        eng.ingest(asset_wd(&sk(1), PERP_ASSET_ID, 10, 2)).unwrap();
        assert_eq!(eng.state.perp_balance(who), 90);
    }

    #[test]
    fn gov_perp_deposit_withdraw_roundtrip() {
        let mut eng = Engine::new();
        allow_all(&mut eng);
        let g = genesis_id();
        let d = gov_dep(vec![g], &sk(1), 5_000, 7);
        eng.ingest(d).unwrap();
        assert_eq!(eng.state.perp_balance(acct_of(&sk(1))), 5_000);
        assert_eq!(eng.state.perp_supply, 5_000);
        // Unbacked PERP deposits bounce like unbacked collateral ones.
        eng.state.deposits_allowed.clear();
        let bad = gov_dep(vec![g], &sk(2), 1, 9);
        let evs = eng.ingest(bad).unwrap();
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::UnbackedDeposit,
                ..
            }
        )));
        eng.state.deposits_allowed = (0u8..=255)
            .flat_map(|b| {
                [
                    ([b; 32], minuend_types::COLLATERAL_ASSET),
                    ([b; 32], minuend_types::PERP_ASSET_ID),
                ]
            })
            .collect();
        let w = gov_with(vec![g], &sk(1), 2_000, 1);
        eng.ingest(w).unwrap();
        assert_eq!(eng.state.perp_balance(acct_of(&sk(1))), 3_000);
        assert_eq!(eng.state.perp_supply, 3_000);
        // Per-asset W: the PERP row records the debit, collateral W untouched.
        assert_eq!(eng.state.withdrawn(acct_of(&sk(1)), PERP_ASSET_ID), 2_000);
        assert_eq!(eng.state.withdrawn(acct_of(&sk(1)), COLLATERAL_ASSET), 0);
        // A spent nonce cannot be replayed even with different amounts.
        let replay = gov_with(vec![g], &sk(1), 1_000, 1);
        let evs = eng.ingest(replay).unwrap();
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::DuplicateNonce,
                ..
            }
        )));
        // Over-withdrawal bounces.
        let over = gov_with(vec![g], &sk(1), 9_999, 2);
        let evs = eng.ingest(over).unwrap();
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::Insufficient,
                ..
            }
        )));
        assert_eq!(eng.state.perp_balance(acct_of(&sk(1))), 3_000);
    }

    #[test]
    fn duplicate_vote_rejected() {
        let mut eng = Engine::new();
        allow_all(&mut eng);
        let g = genesis_id();
        let d = gov_dep(vec![g], &sk(1), 2_000, 7);
        let tip = unit_id(&d);
        eng.ingest(d).unwrap();
        let p = propose(vec![tip], &sk(1), 0, 10);
        let tip = unit_id(&p);
        eng.ingest(p).unwrap();
        let v1 = cast_vote(vec![tip], &sk(1), 1, true);
        let tip = unit_id(&v1);
        eng.ingest(v1).unwrap();
        assert_eq!(eng.state.proposals[&1].yes, 2_000);
        // Second ballot from the same voter flips to a rejection.
        let v2 = cast_vote(vec![tip], &sk(1), 1, false);
        let evs = eng.ingest(v2).unwrap();
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::Risk,
                ..
            }
        )));
        assert_eq!(eng.state.proposals[&1].yes, 2_000);
        assert_eq!(eng.state.proposals[&1].no, 0);
        assert_eq!(eng.state.proposals[&1].voted.len(), 1);
    }

    #[test]
    fn pre_deadline_and_unknown_finalize_rejected() {
        let mut eng = Engine::new();
        allow_all(&mut eng);
        let g = genesis_id();
        let d = gov_dep(vec![g], &sk(1), 2_000, 7);
        let tip = unit_id(&d);
        eng.ingest(d).unwrap();
        let p = propose(vec![tip], &sk(1), 0, 10);
        eng.ingest(p).unwrap();
        // Finalizing before the voting window closes bounces.
        let early = finalize(vec![g], &sk(2), 1);
        let evs = eng.ingest(early).unwrap();
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::Risk,
                ..
            }
        )));
        // Still open before the deadline — removal happens only at finalize.
        assert!(eng.state.proposals.contains_key(&1));
        // Unknown proposal id bounces with NoProposal.
        let ghost = finalize(vec![g], &sk(2), 99);
        let evs = eng.ingest(ghost).unwrap();
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::NoProposal,
                ..
            }
        )));
    }

    #[test]
    fn quorum_fail_keeps_params_intact() {
        let mut eng = Engine::new();
        allow_all(&mut eng);
        let g = genesis_id();
        // Supply 100_000; only 1_000 (1%) votes yes — below the 10% quorum.
        let da = gov_dep(vec![g], &sk(1), 1_000, 7);
        let db = gov_dep(vec![g], &sk(2), 99_000, 8);
        eng.ingest(da).unwrap();
        eng.ingest(db).unwrap();
        let p = propose(vec![g], &sk(1), 0, 1500);
        eng.ingest(p).unwrap();
        let v = cast_vote(vec![g], &sk(1), 1, true);
        eng.ingest(v).unwrap();
        eng.state.seq = eng.state.proposals[&1].deadline_seq;
        let fin = finalize(vec![g], &sk(2), 1);
        let _evs = eng.ingest(fin).unwrap();
        // The failed proposal is removed at finalize; params stay intact.
        assert!(!eng.state.proposals.contains_key(&1));
        // Genesis haircut untouched.
        assert_eq!(eng.state.assets[&COLLATERAL_ASSET].haircut_bps, 0);
    }

    #[test]
    fn illegal_asset_param_proposal_rejected() {
        let mut eng = Engine::new();
        allow_all(&mut eng);
        let g = genesis_id();
        let da = gov_dep(vec![g], &sk(1), 1_000, 7);
        eng.ingest(da).unwrap();
        // A haircut above 100% (and an unknown key) is illegal: the
        // proposal itself must be rejected, not merely dropped at finalize.
        let bad_key = propose(vec![g], &sk(1), 2, 0);
        assert!(rejected_with(
            &eng.ingest(bad_key).unwrap(),
            RejectReason::Risk
        ));
        let p = propose(vec![g], &sk(1), 0, 10_001);
        let evs = eng.ingest(p).unwrap();
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::Risk,
                ..
            }
        )));
        assert!(eng.state.proposals.is_empty());
        assert_eq!(eng.state.assets[&COLLATERAL_ASSET].haircut_bps, 0);
    }

    #[test]
    fn rejected_unit_does_not_consume_seq() {
        let mut eng = Engine::new();
        allow_all(&mut eng);
        let g = genesis_id();
        let alice = sk(1);
        let d = deposit(vec![g], &alice, 10_000 * USD_SCALE as i128, 1);
        let mut tip = unit_id(&d);
        eng.ingest(d).unwrap();
        let applied_before = eng.state.seq;
        // A withdrawal larger than the balance is rejected...
        let bad = sign_unit(
            vec![tip],
            Op::AssetWithdraw {
                asset: minuend_types::COLLATERAL_ASSET,
                account: acct_of(&alice),
                amount: 20_000 * USD_SCALE as i128,
                nonce: 1,
            },
            &alice,
        );
        tip = unit_id(&bad);
        let evs = eng.ingest(bad).unwrap();
        assert!(evs.iter().any(|e| matches!(e, ExecEvent::Rejected { .. })));
        // ...and must not advance the sequence counter.
        assert_eq!(eng.state.seq, applied_before);
        // The next valid unit still gets exactly the next seq number.
        let good = sign_unit(
            vec![tip],
            Op::AssetWithdraw {
                asset: minuend_types::COLLATERAL_ASSET,
                account: acct_of(&alice),
                amount: 1_000 * USD_SCALE as i128,
                nonce: 2,
            },
            &alice,
        );
        eng.ingest(good).unwrap();
        assert_eq!(eng.state.seq, applied_before + 1);
    }

    #[test]
    fn vote_uses_creation_weight_snapshot() {
        let mut eng = Engine::new();
        allow_all(&mut eng);
        let g = genesis_id();
        let d = gov_dep(vec![g], &sk(1), 2_000, 7);
        let tip = unit_id(&d);
        eng.ingest(d).unwrap();
        let p = propose(vec![tip], &sk(1), 0, 10);
        let tip = unit_id(&p);
        eng.ingest(p).unwrap();
        // The creator burns her whole balance AFTER proposal creation.
        let burn = gov_with(vec![tip], &sk(1), 2_000, 1);
        eng.ingest(burn).unwrap();
        assert_eq!(eng.state.perp_balance(acct_of(&sk(1))), 0);
        // Her ballot still carries the snapshot weight of 2_000 PERP.
        let v = cast_vote(vec![tip], &sk(1), 1, true);
        eng.ingest(v).unwrap();
        assert_eq!(eng.state.proposals[&1].yes, 2_000);
        // Finalize consumes the proposal entirely.
        eng.state.seq = eng.state.proposals[&1].deadline_seq;
        let fin = finalize(vec![g], &sk(2), 1);
        let fin_id = unit_id(&fin);
        eng.ingest(fin).unwrap();
        assert!(!eng.state.proposals.contains_key(&1));
        // A second finalize finds nothing and bounces. Its parent set includes
        // the consumed finalize so it is a distinct unit, not a DAG duplicate.
        let mut ps = vec![g, fin_id];
        ps.sort();
        let again = finalize(ps, &sk(2), 1);
        let evs = eng.ingest(again).unwrap();
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::NoProposal,
                ..
            }
        )));
    }

    #[test]
    fn deposit_kinds_are_endorsed_separately() {
        let mut eng = Engine::new();
        // Only a collateral endorsement for unit 5 exists — no PERP one.
        eng.state.deposits_allowed = [([5u8; 32], minuend_types::COLLATERAL_ASSET)]
            .into_iter()
            .collect();
        let g = genesis_id();
        eng.ingest(deposit(vec![g], &sk(1), 1_000 * USD_SCALE as i128, 5))
            .unwrap();
        assert_eq!(
            eng.state.accounts[&acct_of(&sk(1))].collateral(),
            1_000 * USD_SCALE as i128
        );
        // The same unit must NOT be reusable as a PERP endorsement: the
        // shared seen-unit ledger rejects the exact replay first...
        let evs = eng.ingest(gov_dep(vec![g], &sk(1), 5_000, 5)).unwrap();
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::DuplicateDeposit,
                ..
            }
        )));
        assert_eq!(eng.state.perp_supply, 0);
        // ...and a fresh unit endorsed only for collateral is not PERP-backed
        // either: the (unit, kind) pair binds endorsements to one asset.
        let evs = eng.ingest(gov_dep(vec![g], &sk(2), 5_000, 6)).unwrap();
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::UnbackedDeposit,
                ..
            }
        )));
        assert_eq!(eng.state.perp_supply, 0);
    }

    #[test]
    fn deposit_addr_binding_enforced() {
        let mut eng = Engine::new();
        allow_all(&mut eng);
        let g = genesis_id();
        let account = acct_of(&sk(1));
        // Malformed address bounces outright.
        let bad_addr = sign_unit(
            vec![g],
            Op::AssetDeposit {
                asset: minuend_types::COLLATERAL_ASSET,
                account,
                addr: "NOT_AN_OBYTE_ADDR".to_string(),
                amount: 100 * USD_SCALE as i128,
                aa_unit: [1; 32],
            },
            &sk(1),
        );
        let evs = eng.ingest(bad_addr).unwrap();
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::BadAccount,
                ..
            }
        )));
        // First valid deposit binds B...
        eng.ingest(deposit(vec![g], &sk(1), 1_000 * USD_SCALE as i128, 1))
            .unwrap();
        assert_eq!(eng.state.aa_addresses.get(&account).unwrap(), &test_addr(1));
        // ...and rebinding to a different address is refused.
        let rebind = sign_unit(
            vec![g],
            Op::AssetDeposit {
                asset: minuend_types::COLLATERAL_ASSET,
                account,
                addr: test_addr(2),
                amount: 100 * USD_SCALE as i128,
                aa_unit: [2; 32],
            },
            &sk(1),
        );
        let evs = eng.ingest(rebind).unwrap();
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::BadAccount,
                ..
            }
        )));
        assert_eq!(eng.state.aa_addresses.get(&account).unwrap(), &test_addr(1));
    }

    #[test]
    fn gov_withdraw_nonce_watermark_is_strict() {
        let mut eng = Engine::new();
        allow_all(&mut eng);
        let g = genesis_id();
        eng.ingest(gov_dep(vec![g], &sk(1), 10_000, 7)).unwrap();
        // nonce 3 applies and lifts the watermark to 3...
        eng.ingest(gov_with(vec![g], &sk(1), 1_000, 3)).unwrap();
        // ...so nonces 1 and 2 (below the watermark) are replays even though
        // they were never used, while nonce 4 is fine.
        for stale in [1u64, 2u64, 3u64] {
            let evs = eng.ingest(gov_with(vec![g], &sk(1), 100, stale)).unwrap();
            assert!(evs.iter().any(|e| matches!(
                e,
                ExecEvent::Rejected {
                    reason: RejectReason::DuplicateNonce,
                    ..
                }
            )));
        }
        eng.ingest(gov_with(vec![g], &sk(1), 100, 4)).unwrap();
        assert_eq!(eng.state.withdraw_nonces[&acct_of(&sk(1))], 4);
    }

    /// Gap 11 acceptance: the gov-nonce watermark survives a node restart
    /// via the WAL, so replays below it keep bouncing.
    #[test]
    fn gov_nonce_watermark_survives_restart() {
        let dir = std::env::temp_dir().join(format!("minuend-g11-wal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut eng = Engine::load_or_genesis(&dir).unwrap();
        allow_all(&mut eng);
        let g = genesis_id();
        eng.ingest(gov_dep(vec![g], &sk(1), 10_000, 7)).unwrap();
        // WAL record is fsynced inside gov_withdraw before the watermark moves.
        eng.ingest(gov_with(vec![g], &sk(1), 1_000, 5)).unwrap();
        assert_eq!(eng.state.withdraw_nonces[&acct_of(&sk(1))], 5);

        // Snapshot balances/dedup maps, then crash: the journal alone covers
        // the watermark, the snapshot covers everything else.
        eng.flush_snapshot().unwrap();
        let mut eng2 = Engine::load_or_genesis(&dir).unwrap();
        allow_all(&mut eng2);
        assert_eq!(eng2.state.withdraw_nonces[&acct_of(&sk(1))], 5);
        // Lower nonce still rejected; higher nonce applies and re-journals.
        let evs = eng2.ingest(gov_with(vec![g], &sk(1), 50, 4)).unwrap();
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::DuplicateNonce,
                ..
            }
        )));
        eng2.ingest(gov_with(vec![g], &sk(1), 50, 6)).unwrap();
        assert_eq!(eng2.state.withdraw_nonces[&acct_of(&sk(1))], 6);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #37-14a: after restoring a snapshot, a batch whose units' parents
    /// predate the snapshot (cross-batch parent) must still link instead of
    /// sitting in the orphan buffer as MissingParent. The DAG anchors the
    /// snapshot wrote are treated as executed ancestors.
    #[test]
    fn snapshot_restore_rebuilds_dag_ancestors_for_cross_batch_parents() {
        let dir = std::env::temp_dir().join(format!("minuend-g14-dag-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut eng = Engine::load_or_genesis(&dir).unwrap();
        allow_all(&mut eng);
        let g = genesis_id();
        // Unit A (parent = genesis) becomes a pre-snapshot ancestor.
        let a = unit_id(&gov_dep(vec![g], &sk(1), 10_000, 7));
        eng.ingest(gov_dep(vec![g], &sk(1), 10_000, 7)).unwrap();
        // Unit B points at A and is applied AFTER the snapshot point; the
        // fresh DAG does not know A, so it links only if A is remembered.
        let b = unit_id(&gov_dep(vec![a], &sk(2), 20_000, 8));
        eng.ingest(gov_dep(vec![a], &sk(2), 20_000, 8)).unwrap();
        eng.flush_snapshot().unwrap();

        // Restart: the fresh engine has neither A nor B in its DAG.
        let mut eng2 = Engine::load_or_genesis(&dir).unwrap();
        allow_all(&mut eng2);
        assert!(
            eng2.dag.is_known(a),
            "snapshot DAG anchor A missing after restore"
        );
        assert!(
            eng2.dag.is_known(b),
            "snapshot DAG anchor B missing after restore"
        );
        // A child of A (post-snapshot replay shape) must not be orphaned.
        // sk(3): the sk(2) account is already bound to its own AA address, so
        // reusing it here would be BadAccount, not the DAG path under test.
        let c = gov_dep(vec![a], &sk(3), 30_000, 9);
        let cid = unit_id(&c);
        let evs_c = eng2.ingest(c).unwrap();
        assert!(
            evs_c.iter().any(|e| matches!(e, ExecEvent::Applied { .. })),
            "child of a pre-snapshot parent was not applied"
        );
        assert!(
            eng2.dag.is_known(cid),
            "child of a pre-snapshot parent was orphaned"
        );
        assert!(
            eng2.dag.get_orphan(cid).is_none(),
            "cross-batch parent child stayed orphaned"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #37-14b: a restored snapshot+WAL may hold withdraw nonces from
    /// batches NEWER than the snapshot. Replaying those batches (validating
    /// mode) must not spuriously DuplicateNonce against the persisted
    /// watermark, while a true replay duplicate still bounces.
    #[test]
    fn validating_replay_ignores_wal_nonces_newer_than_snapshot() {
        let dir = std::env::temp_dir().join(format!("minuend-g14-wal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut eng = Engine::load_or_genesis(&dir).unwrap();
        allow_all(&mut eng);
        let g = genesis_id();
        eng.ingest(gov_dep(vec![g], &sk(1), 10_000, 7)).unwrap();
        // Snapshot BEFORE the withdrawal; its nonce reaches only the WAL
        // (the batch that consumed it commits after the snapshot).
        eng.flush_snapshot().unwrap();
        eng.ingest(gov_with(vec![g], &sk(1), 1_000, 5)).unwrap();
        eng.flush_nonce_wal().unwrap();
        assert_eq!(eng.state.withdraw_nonces[&acct_of(&sk(1))], 5);
        // The WAL watermark is 5. A FRESH unit (different parent so it
        // is not the same DAG unit) carrying nonce 5 must still be accepted
        // in validating mode: the WAL watermark is from a batch newer
        // than the snapshot, and replay is catching up to it.
        let mut replayer = Engine::load_or_genesis(&dir).unwrap();
        assert_eq!(replayer.state.withdraw_nonces[&acct_of(&sk(1))], 5);
        allow_all(&mut replayer);
        replayer.validating = true;
        // Use a parent that is ancestor-known (the gov_dep unit) so the
        // fresh child links, but the unit itself is new.
        let dep_id = unit_id(&gov_dep(vec![g], &sk(1), 10_000, 7));
        let evs = replayer
            .ingest(gov_with(vec![dep_id], &sk(1), 1_000, 5))
            .unwrap();
        assert!(
            evs.iter().any(|e| matches!(e, ExecEvent::Applied { .. })),
            "replayed gov-withdraw was wrongly rejected as DuplicateNonce"
        );
        // A SECOND replay of the same nonce within the same stream is a real
        // duplicate and must still bounce: same nonce, a different unit shape
        // (amount differs) so the DAG does not short-circuit on duplicate id.
        let evs2 = replayer.ingest(gov_with(vec![g], &sk(1), 999, 5)).unwrap();
        assert!(evs2.iter().any(|e| matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::DuplicateNonce,
                ..
            }
        )));
        // A snapshot that already holds nonce 5 is committed history: a
        // validating replay from it rejects a reused nonce like production.
        eng.flush_snapshot().unwrap();
        let mut restored = Engine::load_or_genesis(&dir).unwrap();
        allow_all(&mut restored);
        restored.validating = true;
        restored.seed_replay_nonces();
        let evs3 = restored
            .ingest(gov_with(vec![dep_id], &sk(1), 777, 3))
            .unwrap();
        assert!(evs3.iter().any(|e| matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::DuplicateNonce,
                ..
            }
        )));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Gap 11 acceptance: collateral withdrawals and PERP deposits deduped by
    /// `withdrawals` / `seen_aa_units` survive a restart via snapshot load.
    #[test]
    fn withdraw_and_deposit_dedup_survive_restart() {
        let dir = std::env::temp_dir().join(format!("minuend-g11-snap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut eng = Engine::load_or_genesis(&dir).unwrap();
        allow_all(&mut eng);
        let g = genesis_id();
        let alice = sk(1);
        let account = acct_of(&alice);
        eng.ingest(deposit(vec![g], &alice, 10_000 * USD_SCALE as i128, 1))
            .unwrap();
        // Withdraw collateral (nonce 7) and deposit PERP (distinct aa unit,
        // same bound address).
        let wd = sign_unit(
            vec![g],
            Op::AssetWithdraw {
                asset: minuend_types::COLLATERAL_ASSET,
                account,
                amount: 100 * USD_SCALE as i128,
                nonce: 7,
            },
            &alice,
        );
        eng.ingest(wd).unwrap();
        let gd = sign_unit(
            vec![g],
            Op::AssetDeposit {
                asset: minuend_types::PERP_ASSET_ID,
                account,
                addr: test_addr(1), // must match the account's bound address
                amount: 500,
                aa_unit: [9u8; 32],
            },
            &alice,
        );
        let evs_gd = eng.ingest(gd).unwrap();
        assert!(evs_gd
            .iter()
            .any(|e| matches!(e, ExecEvent::Applied { .. })));

        // Snapshot + restart.
        eng.flush_snapshot().unwrap();
        let mut eng2 = Engine::load_or_genesis(&dir).unwrap();
        allow_all(&mut eng2);
        assert!(eng2.state.withdrawals.contains_key(&(account, 7)));

        // Same withdraw nonce after restart → DuplicateNonce.
        let dup = sign_unit(
            vec![g],
            Op::AssetWithdraw {
                asset: minuend_types::COLLATERAL_ASSET,
                account,
                amount: 100 * USD_SCALE as i128,
                nonce: 7,
            },
            &alice,
        );
        let evs = eng2.ingest(dup).unwrap();
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::DuplicateNonce,
                ..
            }
        )));
        // Reused aa_unit after restart → DuplicateDeposit (collateral kind).
        let dep2 = deposit(vec![g], &sk(3), 100 * USD_SCALE as i128, 9);
        let evs = eng2.ingest(dep2).unwrap();
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::DuplicateDeposit,
                ..
            }
        )));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Reference implementation of the Phase-2 salt derivation contract:
    /// sha256(ORDERING_SALT_DOMAIN || finalized_root || epoch_le).
    fn derived_salt(root: [u8; 32], height: u64) -> [u8; 32] {
        let epoch = (height / minuend_types::ORDERING_EPOCH_UNITS).to_le_bytes();
        let mut buf = Vec::with_capacity(minuend_types::ORDERING_SALT_DOMAIN.len() + 64);
        buf.extend_from_slice(minuend_types::ORDERING_SALT_DOMAIN);
        buf.extend_from_slice(&root);
        buf.extend_from_slice(&epoch);
        minuend_types::sha256(&buf)
    }

    #[test]
    fn note_finalized_salt_stable_per_root_and_epoch() {
        // Same root + same epoch → same salt (stability).
        let mut e1 = Engine::new();
        let mut e2 = Engine::new();
        let root = [0xABu8; 32];
        e1.note_finalized(root, 0);
        e2.note_finalized(root, minuend_types::ORDERING_EPOCH_UNITS - 1);
        assert_eq!(e1.dag.eviction_salt(), derived_salt(root, 0));
        assert_eq!(e2.dag.eviction_salt(), derived_salt(root, 0));
        assert_eq!(e1.dag.eviction_salt(), e2.dag.eviction_salt());

        // Different epoch (same root) → different salt (rotation).
        let mut e3 = Engine::new();
        e3.note_finalized(root, minuend_types::ORDERING_EPOCH_UNITS);
        assert_ne!(e1.dag.eviction_salt(), e3.dag.eviction_salt());
        assert_eq!(
            e3.dag.eviction_salt(),
            derived_salt(root, minuend_types::ORDERING_EPOCH_UNITS)
        );

        // Different root → different salt.
        let mut e4 = Engine::new();
        e4.note_finalized([0xCDu8; 32], 0);
        assert_ne!(e1.dag.eviction_salt(), e4.dag.eviction_salt());
    }

    #[test]
    fn eviction_rotation_is_deterministic_and_epoch_bound() {
        use minuend_dag::{genesis_id, unit_id};
        // Build an engine holding several ready units, then check that the
        // post-finalization ordering is a pure function of (root, epoch):
        // two engines with the same finalize inputs produce identical order,
        // and crossing an epoch boundary rotates it deterministically.
        let mk = |eng: &mut Engine| -> Vec<minuend_types::UnitId> {
            allow_all(eng);
            let g = genesis_id();
            let mut ids = Vec::new();
            let mut prev = g;
            for n in 1u8..=6 {
                let secret = [n; 32];
                let account = acct_of(&secret);
                let u = sign_unit(
                    vec![prev],
                    Op::AssetWithdraw {
                        asset: minuend_types::COLLATERAL_ASSET,
                        account,
                        amount: i128::from(n),
                        nonce: u64::from(n),
                    },
                    &secret,
                );
                prev = unit_id(&u);
                ids.push(prev);
                eng.ingest(u).unwrap();
            }
            eng.apply_ready();
            ids
        };
        let mut a = Engine::new();
        let _ = mk(&mut a);
        let mut b = Engine::new();
        let _ = mk(&mut b);
        let root = [7u8; 32];
        a.note_finalized(root, 10);
        b.note_finalized(root, 10);
        let ord_a = a.apply_ready();
        let ord_b = b.apply_ready();
        assert_eq!(ord_a, ord_b, "same (root, epoch) must give same order");
        assert_eq!(a.dag.eviction_salt(), derived_salt(root, 10));

        // Same root, next epoch: deterministic rotation.
        let mut c = Engine::new();
        let _ = mk(&mut c);
        c.note_finalized(root, 10 + minuend_types::ORDERING_EPOCH_UNITS);
        let ord_c1 = c.apply_ready();
        let mut d = Engine::new();
        let _ = mk(&mut d);
        d.note_finalized(root, 10 + minuend_types::ORDERING_EPOCH_UNITS);
        assert_eq!(ord_c1, d.apply_ready());
    }

    /// Fresh engine with deposit admission open.
    fn activated_engine() -> Engine {
        let mut eng = Engine::new();
        allow_all(&mut eng);
        eng
    }

    // -------------------------------------------------------------------
    // Funding external-anchor wiring (doc 06 §2.6/§2.7)

    fn report_unit(parents: Vec<UnitId>, secret: &[u8; 32], px: Price) -> Unit {
        sign_unit(
            parents,
            Op::ReportPrice {
                oracle: acct_of(secret),
                asset: COLLATERAL_ASSET,
                price: px,
            },
            secret,
        )
    }

    fn external_price_unit(
        parents: Vec<UnitId>,
        secret: &[u8; 32],
        px: Price,
        source_id: u8,
    ) -> Unit {
        external_price_on(parents, secret, COLLATERAL_ASSET, px, source_id)
    }

    fn external_price_on(
        parents: Vec<UnitId>,
        secret: &[u8; 32],
        asset: AssetId,
        px: Price,
        source_id: u8,
    ) -> Unit {
        sign_unit(
            parents,
            Op::UpdateExternalPrice {
                source: acct_of(secret),
                asset,
                price: px,
                source_id,
            },
            secret,
        )
    }

    /// Two bonded reporters primed at `px` across distinct heights so the
    /// bonded-median funding TWAP converges to `px`.
    fn prime_bonded_twap(
        eng: &mut Engine,
        tip: &mut UnitId,
        oa: &[u8; 32],
        ob: &[u8; 32],
        px: Price,
        heights: u64,
    ) {
        for _ in 0..heights {
            eng.state.height += 1;
            let r1 = report_unit(vec![*tip], oa, px);
            *tip = unit_id(&r1);
            eng.ingest(r1).unwrap();
            let r2 = report_unit(vec![*tip], ob, px);
            *tip = unit_id(&r2);
            eng.ingest(r2).unwrap();
        }
    }

    #[test]
    fn external_anchor_wiring_overrides_price_index_when_active() {
        let mut eng = activated_engine();
        eng.state.height = minuend_types::FUNDING_TWAP_ACTIVATION_HEIGHT;
        eng.state.funding_source = minuend_types::FundingSourceKind::AggregatedExternal;
        let oa = sk(5);
        let ob = sk(6);
        let keeper = sk(9);
        // Bond reporters so funding ticks fire; allowlist the keeper.
        eng.state
            .oracle_bonds
            .insert(acct_of(&oa), ORACLE_BOND_PERP);
        eng.state
            .oracle_bonds
            .insert(acct_of(&ob), ORACLE_BOND_PERP);
        eng.state.external_sources.insert(acct_of(&keeper));

        let mut tip = genesis_id();
        prime_bonded_twap(&mut eng, &mut tip, &oa, &ob, 90_000 * PRICE_SCALE as i64, 4);
        assert_eq!(
            eng.state.compute_twap(COLLATERAL_ASSET),
            Some(90_000 * PRICE_SCALE as i64)
        );

        // Keeper posts an external anchor at 95k through the real dispatch
        // path; it lands in the ring but needs >= MIN_SAMPLES to drive index.
        let e1 = external_price_unit(vec![tip], &keeper, 95_000 * PRICE_SCALE as i64, 0);
        tip = unit_id(&e1);
        let events = eng.ingest(e1).unwrap();
        assert!(matches!(events.last(), Some(ExecEvent::Applied { .. })));
        let e2 = external_price_unit(vec![tip], &keeper, 95_000 * PRICE_SCALE as i64, 0);
        let _ = unit_id(&e2);
        eng.ingest(e2).unwrap();
        assert_eq!(
            eng.state.external_twap(COLLATERAL_ASSET),
            Some(95_000 * PRICE_SCALE as i64)
        );
        assert_eq!(
            eng.state
                .index_price(COLLATERAL_ASSET, 90_000 * PRICE_SCALE as i64),
            95_000 * PRICE_SCALE as i64,
            "fresh external ring must override the bonded-median TWAP"
        );

        // Feed dies: after MAX_STALENESS heights the index falls back to the
        // bonded TWAP so the index never freezes (doc §2.6 rule 2).
        eng.state.height += minuend_types::FUNDING_EXTERNAL_MAX_STALENESS + 1;
        assert_eq!(
            eng.state
                .index_price(COLLATERAL_ASSET, 90_000 * PRICE_SCALE as i64),
            90_000 * PRICE_SCALE as i64
        );
    }

    #[test]
    fn unallowlisted_or_gate_blocked_external_prices_rejected() {
        let mut eng = activated_engine();
        eng.state.height = minuend_types::FUNDING_TWAP_ACTIVATION_HEIGHT;
        eng.state.funding_source = minuend_types::FundingSourceKind::AggregatedExternal;
        let keeper = sk(9);
        let stranger = sk(11);
        eng.state.external_sources.insert(acct_of(&keeper));
        // Not on the allowlist.
        let u = external_price_unit(
            vec![genesis_id()],
            &stranger,
            95_000 * PRICE_SCALE as i64,
            0,
        );
        let events = eng.ingest(u).unwrap();
        assert!(matches!(
            events.last(),
            Some(ExecEvent::Rejected {
                reason: RejectReason::BadAccount,
                ..
            })
        ));
        // BondedMedianTwap (default source): UpdateExternalPrice rejected so
        // v1 replay stays byte-identical.
        let mut eng2 = activated_engine();
        eng2.state.height = minuend_types::FUNDING_TWAP_ACTIVATION_HEIGHT;
        eng2.state.external_sources.insert(acct_of(&keeper));
        let u2 = external_price_unit(vec![genesis_id()], &keeper, 95_000 * PRICE_SCALE as i64, 0);
        let events2 = eng2.ingest(u2).unwrap();
        assert!(matches!(
            events2.last(),
            Some(ExecEvent::Rejected {
                reason: RejectReason::NotFound,
                ..
            })
        ));
        assert!(eng2.state.external_price_ring.is_empty());
    }
    /// Lending through signed ops: LP funds the pool, the manager grants a
    /// line, the borrower borrows, and the loan then blocks a collateral
    /// withdrawal that would leave the account unhealthy. Rejected lending
    /// ops leave the witness tree untouched (apply_one debug-asserts it).
    #[test]
    fn lending_ops_end_to_end_and_withdraw_counts_debt() {
        use minuend_types::{COLLATERAL_ASSET as A0, PRICE_SCALE};
        let mut eng = Engine::new();
        allow_all(&mut eng);
        eng.state.prices.insert(A0, PRICE_SCALE as i64);
        // 50% haircut: 1 unit of collateral backs 0.5 units of debt.
        eng.state.assets.get_mut(&A0).unwrap().haircut_bps = 5_000;
        let (lp, bob) = (sk(1), sk(2));
        let d1 = deposit(vec![genesis_id()], &lp, 1_000, 1);
        let d2 = deposit(vec![unit_id(&d1)], &bob, 100, 2);
        let mut parent = unit_id(&d2);
        eng.ingest(d1).unwrap();
        eng.ingest(d2).unwrap();
        let mut run = |eng: &mut Engine, op: Op, who: &[u8; 32]| -> ExecEvent {
            let u = sign_unit(vec![parent], op, who);
            parent = unit_id(&u);
            eng.ingest(u).unwrap().pop().unwrap()
        };
        let (a_lp, a_bob) = (acct_of(&lp), acct_of(&bob));
        let ok = |e: &ExecEvent| matches!(e, ExecEvent::Applied { .. });
        assert!(ok(&run(
            &mut eng,
            Op::CreatePool {
                creator: a_lp,
                asset: A0,
                rate: 0
            },
            &lp
        )));
        assert!(ok(&run(
            &mut eng,
            Op::PoolDeposit {
                account: a_lp,
                asset: A0,
                amount: 1_000
            },
            &lp
        )));
        // No line yet: rejected.
        let e = run(
            &mut eng,
            Op::Borrow {
                account: a_bob,
                asset: A0,
                amount: 10,
            },
            &bob,
        );
        assert!(matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::Risk,
                ..
            }
        ));
        // Only the manager sets lines.
        let e = run(
            &mut eng,
            Op::SetCreditLimit {
                manager: a_bob,
                asset: A0,
                borrower: a_bob,
                limit: 1_000,
            },
            &bob,
        );
        assert!(matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::BadAccount,
                ..
            }
        ));
        assert!(ok(&run(
            &mut eng,
            Op::SetCreditLimit {
                manager: a_lp,
                asset: A0,
                borrower: a_bob,
                limit: 1_000
            },
            &lp
        )));
        assert!(ok(&run(
            &mut eng,
            Op::Borrow {
                account: a_bob,
                asset: A0,
                amount: 80
            },
            &bob
        )));
        // 180 units back 90 USD against 80 debt: withdrawing 21 leaves
        // 159 × 0.5 = 79.5 < 80 → refused; 20 is exactly at the line.
        let e = run(
            &mut eng,
            Op::AssetWithdraw {
                account: a_bob,
                asset: A0,
                amount: 21,
                nonce: 1,
            },
            &bob,
        );
        assert!(matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::Risk,
                ..
            }
        ));
        assert!(ok(&run(
            &mut eng,
            Op::AssetWithdraw {
                account: a_bob,
                asset: A0,
                amount: 20,
                nonce: 2
            },
            &bob
        )));
        assert!(ok(&run(
            &mut eng,
            Op::Repay {
                account: a_bob,
                asset: A0,
                amount: 80
            },
            &bob
        )));
        assert!(eng.state.loans.is_empty());
        assert!(ok(&run(
            &mut eng,
            Op::PoolWithdraw {
                account: a_lp,
                asset: A0,
                shares: 1_000
            },
            &lp
        )));
        assert_eq!(eng.state.accounts[&a_lp].collateral(), 1_000);
        assert_eq!(eng.state.accounts[&a_bob].collateral(), 80);
    }
    /// Governance moves an asset's haircut, which tips a borrower under
    /// the line; a keeper then liquidates it by netting through the op.
    #[test]
    fn haircut_proposal_then_liquidate_op() {
        use minuend_types::{COLLATERAL_ASSET as A0, PRICE_SCALE};
        let mut eng = Engine::new();
        allow_all(&mut eng);
        eng.state.prices.insert(A0, PRICE_SCALE as i64);
        let (lp, bob, carol) = (sk(1), sk(2), sk(3));
        let (a_lp, a_bob, a_carol) = (acct_of(&lp), acct_of(&bob), acct_of(&carol));
        let g = genesis_id();
        for u in [
            deposit(vec![g], &lp, 1_000, 1),
            deposit(vec![g], &bob, 100, 2),
            gov_dep(vec![g], &carol, 2_000, 3),
        ] {
            eng.ingest(u).unwrap();
        }
        let mut parent = g;
        let mut run = |eng: &mut Engine, op: Op, who: &[u8; 32]| -> ExecEvent {
            let u = sign_unit(vec![parent], op, who);
            parent = unit_id(&u);
            eng.ingest(u).unwrap().pop().unwrap()
        };
        let ok = |e: &ExecEvent| matches!(e, ExecEvent::Applied { .. });
        let liq = |max| Op::Liquidate {
            caller: a_carol,
            target: a_bob,
            debt_asset: A0,
            seize_asset: A0,
            max_repay: max,
        };
        for (op, who) in [
            (
                Op::CreatePool {
                    creator: a_lp,
                    asset: A0,
                    rate: 0,
                },
                lp,
            ),
            (
                Op::PoolDeposit {
                    account: a_lp,
                    asset: A0,
                    amount: 1_000,
                },
                lp,
            ),
            (
                Op::SetCreditLimit {
                    manager: a_lp,
                    asset: A0,
                    borrower: a_bob,
                    limit: 1_000,
                },
                lp,
            ),
            (
                Op::Borrow {
                    account: a_bob,
                    asset: A0,
                    amount: 400,
                },
                bob,
            ),
            (
                Op::AssetWithdraw {
                    account: a_bob,
                    asset: A0,
                    amount: 100,
                    nonce: 1,
                },
                bob,
            ),
        ] {
            assert!(ok(&run(&mut eng, op, &who)));
        }
        // 400 held against 400 owed: healthy, so no liquidation.
        let e = run(&mut eng, liq(1_000), &carol);
        assert!(matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::NotLiquidatable,
                ..
            }
        ));
        // Governance: 10% haircut on asset 0 → 360 − 400 < 0.
        assert!(ok(&run(
            &mut eng,
            Op::CreateProposal {
                creator: a_carol,
                asset: A0,
                key: 0,
                value: 1_000
            },
            &carol
        )));
        assert!(ok(&run(
            &mut eng,
            Op::Vote {
                voter: a_carol,
                proposal_id: 1,
                approve: true
            },
            &carol
        )));
        eng.state.seq = eng.state.proposals[&1].deadline_seq;
        assert!(ok(&run(
            &mut eng,
            Op::FinalizeProposal {
                caller: a_lp,
                proposal_id: 1
            },
            &lp
        )));
        assert_eq!(eng.state.assets[&A0].haircut_bps, 1_000);
        assert!(eng.state.liquidatable(a_bob));
        // Netting: 400 × 100/101 = 396 repaid, 3 to the keeper.
        assert!(ok(&run(&mut eng, liq(10_000), &carol)));
        assert_eq!(eng.state.loans[&(a_bob, A0)].debt, 4);
        assert_eq!(eng.state.accounts[&a_bob].collateral(), 1);
        assert_eq!(eng.state.accounts[&a_carol].collateral(), 3);
    }
    /// Issue, mint and transfer through signed ops; a native asset never
    /// leaves through the vault.
    #[test]
    fn issue_mint_transfer_ops() {
        let mut eng = Engine::new();
        let (al, bob) = (sk(1), sk(2));
        let (a_al, a_bob) = (acct_of(&al), acct_of(&bob));
        let mut parent = genesis_id();
        let mut run = |eng: &mut Engine, op: Op, who: &[u8; 32]| -> ExecEvent {
            let u = sign_unit(vec![parent], op, who);
            parent = unit_id(&u);
            eng.ingest(u).unwrap().pop().unwrap()
        };
        let ok = |e: &ExecEvent| matches!(e, ExecEvent::Applied { .. });
        let issue = Op::IssueAsset {
            issuer: a_al,
            symbol: minuend_types::symbol16("GOLD"),
            decimals: 0,
            max_supply: 100,
            mintable: true,
            initial: 60,
        };
        assert!(ok(&run(&mut eng, issue, &al)));
        let gold = AssetId(2);
        assert!(ok(&run(
            &mut eng,
            Op::Mint {
                issuer: a_al,
                asset: gold,
                amount: 40
            },
            &al
        )));
        let e = run(
            &mut eng,
            Op::Mint {
                issuer: a_al,
                asset: gold,
                amount: 1,
            },
            &al,
        );
        assert!(matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::Risk,
                ..
            }
        ));
        let e = run(
            &mut eng,
            Op::Mint {
                issuer: a_bob,
                asset: gold,
                amount: 1,
            },
            &bob,
        );
        assert!(matches!(
            e,
            ExecEvent::Rejected {
                reason: RejectReason::BadAccount,
                ..
            }
        ));
        assert!(ok(&run(
            &mut eng,
            Op::Transfer {
                from: a_al,
                to: a_bob,
                asset: gold,
                amount: 30
            },
            &al
        )));
        assert_eq!(eng.state.accounts[&a_al].balance(gold), 70);
        assert_eq!(eng.state.accounts[&a_bob].balance(gold), 30);
        // G1: a native asset withdraws to the vault's Obyte mirror.
        assert!(ok(&run(
            &mut eng,
            Op::AssetWithdraw {
                account: a_bob,
                asset: gold,
                amount: 1,
                nonce: 1,
            },
            &bob,
        )));
        assert_eq!(eng.state.accounts[&a_bob].balance(gold), 29);
        assert_eq!(eng.state.withdrawn_total[&(a_bob, gold)], 1);
    }
}
