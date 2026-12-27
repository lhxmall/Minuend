use minuend_state::v2::{Checkpoint, Event, Mode, State};

pub fn execute(
    state: State,
    mode: Mode,
    head: &str,
    op: Option<Event>,
) -> Result<(State, Checkpoint), &'static str> {
    if let Some(event) = op {
        return state.advance(mode, head, event);
    }
    let checkpoint = state.replay(mode)?;
    if checkpoint.commitment != head {
        return Err("replay commitment mismatch");
    }
    Ok((state, checkpoint))
}

use minuend_state::v2::signed::{Head, ReviewBatch, SignedState, SignedUnit};

pub fn execute_signed(
    state: SignedState,
    head: &str,
    unit: Option<SignedUnit>,
) -> Result<(SignedState, Head), &'static str> {
    if let Some(unit) = unit {
        return state.advance(head, unit);
    }
    let checkpoint = state.replay()?;
    if checkpoint.commitment != head {
        return Err("stale signed commitment mismatch");
    }
    Ok((state, checkpoint))
}

/// All nodes are applied to private state before the caller can publish a snapshot.
pub fn execute_signed_dag(
    state: SignedState,
    head: &str,
    batch: ReviewBatch,
) -> Result<(SignedState, Head), &'static str> {
    state.advance_dag(head, batch)
}
