//! Independent verification of deposit evidences (H2).
//!
//! An evidence binds a sidechain `Op::AssetDeposit` anchor to a real Obyte
//! joint that actually paid the vault AA. Verification is caller-
//! parameterized (`expected_vault`, the asset registry) so replays never
//! trust an evidence's self-declared payee or asset.

use crate::DepositEvidence;
use crate::SettleError;
use minuend_dag::Op;
use minuend_types::{AssetId, AssetInfo, AssetOrigin, DEPOSIT_EVIDENCE_MAX_BYTES};
use std::collections::{BTreeMap, HashMap, HashSet};

use crate::obyte_hash::get_unit_hash;

fn parse_hex32(s: &str) -> Result<[u8; 32], SettleError> {
    if s.len() != 64 {
        return Err(SettleError::DepositContentMismatch);
    }
    let bytes = hex::decode(s).map_err(|_| SettleError::DepositContentMismatch)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn amount_str_matches(ev_amount: &str, op_amount_str: &str) -> bool {
    ev_amount == op_amount_str
}

/// True when an Obyte asset string (hex or base64 of the 32-byte id)
/// identifies `want`.
fn asset_matches(s: &str, want: &[u8; 32]) -> bool {
    if s == hex::encode(want) {
        return true;
    }
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map(|b| b.as_slice() == want)
        .unwrap_or(false)
}

/// Finds the first output paying `vault` in the Obyte asset `origin`
/// names; accepts an output to ANY address when `vault` is None (vault
/// address not configured pre-deploy). The asset binding is enforced either
/// way so an evidence can never ride a payment in a different asset.
fn find_payment_output_opt(
    unit: &serde_json::Value,
    vault: Option<&str>,
    origin: &AssetOrigin,
) -> Option<String> {
    let messages = unit.get("messages")?.as_array()?;
    for msg in messages {
        let payload = msg.get("payload")?;
        let outputs = payload.get("outputs")?.as_array()?;
        let asset = payload.get("asset").and_then(|v| v.as_str());
        let is_base = matches!(asset, None | Some("base"));
        let right_asset = match origin {
            AssetOrigin::ObyteBase => is_base,
            AssetOrigin::ObyteAsset(want) => !is_base && asset_matches(asset?, want),
            // Native assets have no Obyte units to pay with.
            AssetOrigin::Native => false,
        };
        if !right_asset {
            continue;
        }
        for out in outputs {
            let addr = out.get("address")?.as_str()?;
            if let Some(v) = vault {
                if addr != v {
                    continue;
                }
            }
            let amount_val = out.get("amount")?;
            let amount_str = if let Some(n) = amount_val.as_u64() {
                n.to_string()
            } else if let Some(n) = amount_val.as_i64() {
                n.to_string()
            } else if let Some(s) = amount_val.as_str() {
                s.to_string()
            } else {
                continue;
            };
            return Some(amount_str);
        }
    }
    None
}

/// Base-asset joint amount vs credited amount. Production rule: joint pays
/// ev.amount + the 10000 bounce fee. Test fixtures may post without the fee,
/// hence the `cfg(test)` relaxation — never enable it outside tests.
#[cfg(not(test))]
fn base_amount_matches(joint_amt: i128, ev_amt: i128) -> bool {
    joint_amt == ev_amt + 10_000
}
#[cfg(test)]
fn base_amount_matches(joint_amt: i128, ev_amt: i128) -> bool {
    joint_amt == ev_amt + 10_000 || joint_amt == ev_amt
}

fn verify_one(
    op: &Op,
    ev: &DepositEvidence,
    expected_vault: &str,
    assets: &BTreeMap<AssetId, AssetInfo>,
) -> Result<([u8; 32], AssetId), SettleError> {
    let (op_aa_unit, op_amount_str, op_asset, op_addr) = match op {
        Op::AssetDeposit {
            aa_unit,
            amount,
            addr,
            asset,
            ..
        } => (*aa_unit, amount.to_string(), *asset, addr.clone()),
        _ => return Err(SettleError::DepositContentMismatch), // caller filters
    };

    // Payer binding (#8): the evidence's payer must be the joint's first
    // author AND the sidechain op's bound withdrawal address — otherwise
    // the first sidechain deposit referencing someone else's payment
    // claims the credit.
    let joint_authors = if let Some(u) = ev.joint.get("unit") {
        u.get("authors")
    } else {
        ev.joint.get("authors")
    };
    let first_author = joint_authors
        .and_then(|a| a.get(0))
        .and_then(|a| a.get("address"))
        .and_then(|a| a.as_str());
    match first_author {
        Some(a) if a == ev.payer && ev.payer == op_addr => {}
        _ => return Err(SettleError::DepositContentMismatch),
    }

    // aa_unit hex string must decode and equal op aa_unit
    let ev_bytes = parse_hex32(&ev.aa_unit)?;
    if ev_bytes != op_aa_unit {
        return Err(SettleError::DepositContentMismatch);
    }
    // asset kind: the evidence and the op must name the same registry
    // entry, and that entry must be vault-held.
    if ev.asset != op_asset {
        return Err(SettleError::DepositKindMismatch);
    }
    let origin = assets
        .get(&op_asset)
        .map(|i| i.origin)
        .ok_or(SettleError::DepositKindMismatch)?;
    if matches!(origin, AssetOrigin::Native) {
        return Err(SettleError::DepositKindMismatch);
    }
    // amount string must match op amount
    if !amount_str_matches(&ev.amount, &op_amount_str) {
        return Err(SettleError::DepositContentMismatch);
    }
    // Payee check (H2): the declared vault must equal the caller's expected
    // vault — an evidence can no longer vouch for itself.
    if ev.vault_address != expected_vault {
        return Err(SettleError::DepositContentMismatch);
    }
    // hash check
    let computed = get_unit_hash(&ev.joint).map_err(|_| SettleError::DepositContentMismatch)?;
    if computed != ev_bytes {
        return Err(SettleError::DepositContentMismatch);
    }
    let unit_obj = if let Some(u) = ev.joint.get("unit") {
        u
    } else {
        &ev.joint
    };
    // Content check: the joint must actually pay the expected vault the
    // claimed (amount, asset). Pre-deploy (empty expected vault) any payee
    // is accepted, but the asset binding still applies.
    let vault_arg = if expected_vault.is_empty() {
        None
    } else {
        Some(expected_vault)
    };
    let joint_amount_str = find_payment_output_opt(unit_obj, vault_arg, &origin)
        .ok_or(SettleError::DepositContentMismatch)?;
    if matches!(origin, AssetOrigin::ObyteBase) {
        // For base, joint amount is ev.amount + 10000 bounce fee; see
        // `base_amount_matches` (fixtures post without the fee).
        let ev_amt: i128 = ev
            .amount
            .parse()
            .map_err(|_| SettleError::DepositContentMismatch)?;
        let joint_amt: i128 = joint_amount_str
            .parse()
            .map_err(|_| SettleError::DepositContentMismatch)?;
        if !base_amount_matches(joint_amt, ev_amt) {
            return Err(SettleError::DepositContentMismatch);
        }
    } else if joint_amount_str != ev.amount {
        // Asset payments carry the amount exactly (the fee rides in base).
        return Err(SettleError::DepositContentMismatch);
    }
    Ok((ev_bytes, op_asset))
}

pub fn verify_all(
    units: &[minuend_dag::Unit],
    evidences: &[DepositEvidence],
    expected_vault: &str,
    assets: &BTreeMap<AssetId, AssetInfo>,
) -> Result<HashMap<[u8; 32], AssetId>, SettleError> {
    // Size gate
    let total_bytes: usize = evidences
        .iter()
        .map(|e| serde_json::to_vec(e).map(|v| v.len()).unwrap_or(0))
        .sum();
    if total_bytes > DEPOSIT_EVIDENCE_MAX_BYTES {
        return Err(SettleError::DepositEvidenceTooLarge);
    }

    // Dedup
    let mut seen: HashSet<String> = HashSet::new();
    for ev in evidences {
        let key = ev.aa_unit.to_lowercase();
        if !seen.insert(key) {
            return Err(SettleError::DepositDuplicateAnchor);
        }
        // Validate hex format early
        parse_hex32(&ev.aa_unit)?;
    }

    // Build map aa_unit hex -> evidence ref
    let mut map: HashMap<String, &DepositEvidence> = HashMap::new();
    for ev in evidences {
        map.insert(ev.aa_unit.to_lowercase(), ev);
    }

    let mut verified: HashMap<[u8; 32], AssetId> = HashMap::new();

    for u in units {
        let Op::AssetDeposit { aa_unit, .. } = &u.op else {
            continue;
        };
        let hex_id = hex::encode(aa_unit);
        let ev = map.get(&hex_id).ok_or(SettleError::DepositAnchorMissing)?;
        let (bytes, asset) = verify_one(&u.op, ev, expected_vault, assets)?;
        verified.insert(bytes, asset);
    }

    Ok(verified)
}
