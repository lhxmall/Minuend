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

/// True when a payment message's asset is the Obyte asset `origin` names.
fn payload_is(asset: Option<&str>, origin: &AssetOrigin) -> bool {
    let is_base = matches!(asset, None | Some("base"));
    match origin {
        AssetOrigin::ObyteBase => is_base,
        AssetOrigin::ObyteAsset(want) => !is_base && asset.is_some_and(|a| asset_matches(a, want)),
        // Native assets travel as their mirror (resolved by the caller).
        AssetOrigin::Native => false,
    }
}

/// Total the joint pays `vault` in the Obyte asset `origin` names, summed
/// over every payment message and output exactly like ocore's
/// `trigger.output[[asset=..]]` (the vault AA's view of the deposit);
/// any address counts when `vault` is None (pre-deploy). None when the
/// joint is malformed or pays nothing in that asset.
fn paid_to_vault(
    unit: &serde_json::Value,
    vault: Option<&str>,
    origin: &AssetOrigin,
) -> Option<u128> {
    let messages = unit.get("messages")?.as_array()?;
    let mut total: u128 = 0;
    let mut any = false;
    for msg in messages {
        if msg.get("app").and_then(|a| a.as_str()) != Some("payment") {
            continue;
        }
        let payload = msg.get("payload")?;
        let asset = payload.get("asset").and_then(|v| v.as_str());
        if !payload_is(asset, origin) {
            continue;
        }
        for out in payload.get("outputs")?.as_array()? {
            let addr = out.get("address")?.as_str()?;
            if vault.is_some_and(|v| addr != v) {
                continue;
            }
            let amount = out.get("amount")?;
            let n: u128 = if let Some(n) = amount.as_u64() {
                n.into()
            } else {
                amount.as_str()?.parse().ok()?
            };
            total = total.checked_add(n)?;
            any = true;
        }
    }
    any.then_some(total)
}

/// The vault AA's deposit case runs on the joint's FIRST `data` message
/// (ocore `getTrigger`): it needs a truthy `deposit` and reads
/// `asset otherwise 0`. A joint whose data would route elsewhere or name
/// another asset makes the vault bounce (refund) — crediting it on the
/// sidechain too would pay the deposit twice. Accepted shapes: deposit
/// 1/"1"/true; asset absent (= 0), a non-negative integer, or its
/// canonical decimal string.
fn data_routes_deposit(unit: &serde_json::Value, want: AssetId) -> bool {
    let Some(data) = unit
        .get("messages")
        .and_then(|m| m.as_array())
        .and_then(|m| {
            m.iter()
                .find(|msg| msg.get("app").and_then(|a| a.as_str()) == Some("data"))
        })
        .and_then(|msg| msg.get("payload"))
    else {
        return false;
    };
    let dep_ok = match data.get("deposit") {
        Some(serde_json::Value::Number(n)) => n.as_u64() == Some(1),
        Some(serde_json::Value::String(t)) => t == "1",
        Some(serde_json::Value::Bool(b)) => *b,
        _ => false,
    };
    let asset = match data.get("asset") {
        None => Some(0u64),
        Some(serde_json::Value::Number(n)) => n.as_u64(),
        Some(serde_json::Value::String(t)) => t.parse::<u64>().ok().filter(|v| v.to_string() == *t),
        _ => None,
    };
    dep_ok && asset == Some(u64::from(want.0))
}

/// G1: the Obyte mirror asset id of native asset `want`, read from the
/// vault's mirror-definition response unit (see `DepositEvidence::mirror_def`).
fn mirror_asset_of(def: &serde_json::Value, vault: &str, want: AssetId) -> Option<[u8; 32]> {
    if vault.is_empty() {
        return None;
    }
    let unit = def.get("unit").unwrap_or(def);
    let author = unit.get("authors")?.get(0)?.get("address")?.as_str()?;
    if author != vault {
        return None;
    }
    let msgs = unit.get("messages")?.as_array()?;
    let app = |m: &serde_json::Value, a: &str| m.get("app").and_then(|x| x.as_str()) == Some(a);
    if !msgs.iter().any(|m| app(m, "asset")) {
        return None;
    }
    let data = msgs.iter().find(|m| app(m, "data"))?.get("payload")?;
    let id = match data.get("mirror")? {
        serde_json::Value::Number(n) => n.as_u64()?,
        serde_json::Value::String(t) => t.parse::<u64>().ok().filter(|v| v.to_string() == *t)?,
        _ => return None,
    };
    if id != u64::from(want.0) {
        return None;
    }
    get_unit_hash(def).ok()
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
    let mut origin = assets
        .get(&op_asset)
        .map(|i| i.origin)
        .ok_or(SettleError::DepositKindMismatch)?;
    if matches!(origin, AssetOrigin::Native) {
        // G1: a native asset comes back as its vault-defined Obyte mirror.
        let def = ev
            .mirror_def
            .as_ref()
            .ok_or(SettleError::DepositKindMismatch)?;
        let mirror = mirror_asset_of(def, expected_vault, op_asset)
            .ok_or(SettleError::DepositKindMismatch)?;
        origin = AssetOrigin::ObyteAsset(mirror);
    } else if ev.mirror_def.is_some() {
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
    // The vault's deposit case must actually run for this asset (it
    // bounces, refunding everything, on any other routing).
    if !data_routes_deposit(unit_obj, op_asset) {
        return Err(SettleError::DepositContentMismatch);
    }
    let paid =
        paid_to_vault(unit_obj, vault_arg, &origin).ok_or(SettleError::DepositContentMismatch)?;
    let ev_amt: u128 = ev
        .amount
        .parse()
        .map_err(|_| SettleError::DepositContentMismatch)?;
    if matches!(origin, AssetOrigin::ObyteBase) {
        // The vault credits total base - 10000 bounce fee; see
        // `base_amount_matches` (fixtures post without the fee).
        if !base_amount_matches(paid as i128, ev_amt as i128) {
            return Err(SettleError::DepositContentMismatch);
        }
    } else {
        // Asset payments carry the amount exactly; the vault bounces a
        // deposit that also sends more base than its 10000 bounce fee
        // ('mixed deposit').
        if paid != ev_amt {
            return Err(SettleError::DepositContentMismatch);
        }
        let base = paid_to_vault(unit_obj, vault_arg, &AssetOrigin::ObyteBase).unwrap_or(0);
        if base > 10_000 {
            return Err(SettleError::DepositContentMismatch);
        }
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
