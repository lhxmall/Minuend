//! Local, non-broadcast settlement material. Never convert to legacy Batch.
//! No AA assertion, submission authority, external funding or finality implied.
use minuend_exec::runtime::SignedStore;
use minuend_state::v2::signed::{DagStep, Head, SignedState};
use minuend_types::sha256;
use serde::Serialize;
use std::io;

/// Output only. No caller-supplied roots, operation counts or DA verdicts.
#[derive(Serialize)]
pub struct LocalRecord {
    domain: &'static str,
    ledger_version: u8,
    genesis: String,
    pub height: usize,
    previous_commitment: String,
    commitment: String,
    previous_balance_root: String,
    balance_root: String,
    entry_id: String,
    pub operation_count: usize,
    snapshot_sha256: String,
}

pub fn prepare(store: &SignedStore, snapshot: &[u8], pin: &str) -> io::Result<LocalRecord> {
    let next = store.verify_stored_next(snapshot, pin)?;
    record(store.head(), &next, snapshot)
}

fn record(prev: &Head, next: &Head, snapshot: &[u8]) -> io::Result<LocalRecord> {
    // Only policy transitions are eligible. Keep this gate even if a future
    // executor gains a deposit operation. Equality alone permits funded states.
    if prev.genesis != next.genesis
        || prev.proof != next.proof
        || next.proof.domain != "minuend/usdc/signed-state/v2"
        || next.proof.rows.iter().any(|(_, value)| value != "0")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "staging requires unchanged, empty signed USDC balances",
        ));
    }
    let count = next
        .operations
        .checked_sub(prev.operations)
        .filter(|n| *n > 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty transition"))?;
    Ok(LocalRecord {
        domain: "minuend/usdc/local-stage/v2",
        ledger_version: 2,
        genesis: next.genesis.clone(),
        height: next.height,
        previous_commitment: prev.commitment.clone(),
        commitment: next.commitment.clone(),
        previous_balance_root: prev.proof.root.clone(),
        balance_root: next.proof.root.clone(),
        entry_id: next.parent.clone(),
        operation_count: count,
        snapshot_sha256: hex::encode(sha256(snapshot)),
    })
}

// Keep the original stage-next trace encoding. Never derive a pin from the
// supplied trace. Only a complete signed replay can produce the expected bytes.
fn replay_trace(snapshot: &[u8], record: &LocalRecord) -> io::Result<(SignedState, Vec<DagStep>)> {
    let state: SignedState = serde_json::from_slice(snapshot)?;
    let steps = state
        .last_dag_trace(&record.commitment)
        .map_err(io::Error::other)?;
    if steps.len() != record.operation_count {
        return Err(io::Error::other("trace count mismatch"));
    }
    Ok((state, steps))
}

fn encode_trace(record: &LocalRecord, steps: &[DagStep]) -> io::Result<String> {
    Ok(serde_json::to_string(&serde_json::json!({
        "domain": "minuend/usdc/local-dag-trace/v1",
        "record": record, "steps": steps
    }))?)
}

pub fn staged_trace(snapshot: &[u8], record: &LocalRecord) -> io::Result<String> {
    let (_, steps) = replay_trace(snapshot, record)?;
    encode_trace(record, &steps)
}

/// Read-only verification also works on a replica with just the predecessor.
/// An opening is a local replay excerpt, never an authenticated inclusion proof.
pub fn verify_trace(
    store: &SignedStore,
    snapshot: &[u8],
    pin: &str,
    claim: &[u8],
    index: Option<usize>,
) -> io::Result<String> {
    let prev = store.head();
    let next = store.verify_next(snapshot, pin)?;
    let material = record(prev, &next, snapshot)?;
    let (state, steps) = replay_trace(snapshot, &material)?;
    let expected = encode_trace(&material, &steps)?;
    if claim.strip_suffix(b"\n").unwrap_or(claim) != expected.as_bytes() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trace differs from signed replay",
        ));
    }
    let Some(k) = index else {
        return Ok(serde_json::to_string(&next)?);
    };
    let step = steps
        .get(k)
        .ok_or_else(|| io::Error::other("step out of range"))?;
    let previous = k.checked_sub(1).map(|i| &steps[i]);
    let node = state
        .last_dag()
        .and_then(|b| b.nodes.get(k))
        .ok_or_else(|| io::Error::other("missing canonical node"))?;
    if node.id(&prev.commitment).map_err(io::Error::other)? != step.operation_id {
        return Err(io::Error::other("operation mismatch"));
    }
    // Serialize the typed node directly. A JSON map would reorder parents/op
    // and break the canonical bytes used to recompute its ID.
    #[derive(Serialize)]
    struct Opening<'a, N> {
        domain: &'static str,
        record: LocalRecord,
        index: usize,
        node: N,
        previous_step: Option<&'a DagStep>,
        step: &'a DagStep,
        before: &'a Head,
        after: Head,
    }
    Ok(serde_json::to_string(&Opening {
        domain: "minuend/usdc/local-dag-opening/v1",
        record: material,
        index: k,
        node,
        previous_step: previous,
        step,
        before: prev,
        after: next,
    })?)
}
