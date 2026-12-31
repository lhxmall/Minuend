//! Proposed verifier profile only. Never dispatched by the V2 Ed25519 runtime.
use base64::{engine::general_purpose::STANDARD, Engine};
use k256::{
    ecdsa::{signature::Verifier, Signature, VerifyingKey},
    pkcs8::DecodePublicKey,
};
use minuend_usdc_v2::signed::{BoundGenesis, Genesis, SignedState};
use serde::Deserialize;

const DOMAIN: &str = "minuend/usdc/aa-batch-auth/secp256k1/v1";
const SCHEME: &str = "secp256k1-sha256-compact-low-s";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stage {
    domain: String,
    ledger_version: u8,
    genesis: String,
    height: u16,
    previous_commitment: String,
    commitment: String,
    previous_balance_root: String,
    balance_root: String,
    entry_id: String,
    operation_count: u16,
    snapshot_sha256: String,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Authorization {
    domain: String,
    scheme: String,
    record: Stage,
    signature: String,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    config: Genesis,
    owner_spki: String,
    genesis: String,
    pre: String,
}
#[derive(Deserialize)]
struct Vector {
    params: Params,
    address: String,
    request: Authorization,
    digest: String,
    wrong_key: String,
    wrong_domain: String,
    high: String,
    alternate: String,
}
fn hex_field(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
}

// Trusted instance address and parameters come from the verifier's context.
// Consumption is per instance and predecessor, independent of signature bytes.
fn consume(slot: &mut Option<String>, address: &str, p: &Params, a: &Authorization) -> Option<()> {
    let initial = SignedState::new_bound(BoundGenesis {
        genesis: p.config.clone(),
        owner_spki: p.owner_spki.clone(),
    })
    .replay()
    .ok()?;
    if initial.genesis != p.genesis
        || initial.commitment != p.pre
        || initial.proof.root != a.record.balance_root
    {
        return None;
    }
    let r = &a.record;
    if slot.is_some()
        || a.domain != DOMAIN
        || a.scheme != SCHEME
        || r.domain != "minuend/usdc/local-stage/v2"
        || r.ledger_version != 2
        || r.height != 1
        || r.genesis != p.genesis
        || r.previous_commitment != p.pre
        || r.commitment == p.pre
        || r.balance_root != r.previous_balance_root
        || !(1..=256).contains(&r.operation_count)
        || ![
            &r.genesis,
            &r.previous_commitment,
            &r.commitment,
            &r.balance_root,
            &r.entry_id,
            &r.snapshot_sha256,
        ]
        .iter()
        .all(|s| hex_field(s, 64))
        || !hex_field(&a.signature, 128)
        || p.owner_spki.len() != 120
        || !p.owner_spki.starts_with("MFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAE")
    {
        return None;
    }
    let key = VerifyingKey::from_public_key_der(&STANDARD.decode(&p.owner_spki).ok()?).ok()?;
    let signature = Signature::from_slice(&hex::decode(&a.signature).ok()?).ok()?;
    if signature.normalize_s().is_some() {
        return None;
    }
    let msg = serde_json::to_vec(&(
        DOMAIN,
        SCHEME,
        address,
        &r.domain,
        r.ledger_version,
        &r.genesis,
        r.height,
        &r.previous_commitment,
        &r.commitment,
        &r.previous_balance_root,
        &r.balance_root,
        &r.entry_id,
        r.operation_count,
        &r.snapshot_sha256,
    ))
    .ok()?;
    key.verify(&msg, &signature).ok()?;
    *slot = Some(hex::encode(minuend_types::sha256(&msg)));
    Some(())
}

#[test]
fn same_staged_batch_as_oscript() {
    let cases: Vec<Vector> = serde_json::from_str(include_str!(
        "../../../obyte-local/experimental/batch_vectors.json"
    ))
    .unwrap();
    assert_eq!(cases.len(), 2);
    for v in &cases {
        let mut slot = None;
        let mut other = v.params.clone();
        other.owner_spki.clone_from(&v.wrong_key);
        assert!(consume(&mut slot, &v.address, &other, &v.request).is_none());
        assert!(consume(&mut slot, "wrong-instance", &v.params, &v.request).is_none());
        let mut bad = v.request.clone();
        bad.record.snapshot_sha256.clone_from(&v.params.genesis);
        assert!(consume(&mut slot, &v.address, &v.params, &bad).is_none());
        let mut bad = v.request.clone();
        bad.scheme = "ed25519".into();
        assert!(consume(&mut slot, &v.address, &v.params, &bad).is_none());
        let mut bad = v.request.clone();
        bad.record.operation_count -= 1;
        assert!(consume(&mut slot, &v.address, &v.params, &bad).is_none());
        for sig in [
            &v.high,
            &v.wrong_domain,
            &v.request.signature.to_uppercase(),
            &"00".repeat(64),
        ] {
            let mut bad = v.request.clone();
            bad.signature.clone_from(sig);
            assert!(consume(&mut slot, &v.address, &v.params, &bad).is_none());
        }
        assert!(slot.is_none());
        consume(&mut slot, &v.address, &v.params, &v.request).unwrap();
        let mut alt = v.request.clone();
        alt.signature.clone_from(&v.alternate);
        assert_ne!(alt.signature, v.request.signature);
        consume(&mut None, &v.address, &v.params, &alt).unwrap();
        for request in [&alt, &v.request] {
            assert!(consume(&mut slot, &v.address, &v.params, request).is_none());
            assert_eq!(slot.as_ref(), Some(&v.digest));
        }
    }
}
