//! Version 4 is local, empty and policy-only. A user proves possession of
//! their operation key, never ownership of the external account in binding.
use super::*;
use k256::ecdsa::{signature::Verifier, Signature, VerifyingKey};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserGenesis {
    binding: Binding,
    instance: String,
    user_spki: String,
    batch_spki: String,
    signature: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserUnit {
    nonce: u64,
    op: Command,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deployment_sig: Option<String>,
    signature: String,
}

fn key(spki: &str) -> Result<VerifyingKey> {
    require(
        spki.len() == 120 && spki.starts_with("MFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAE"),
        "wrong user profile key type",
    )?;
    let der = STANDARD.decode(spki).map_err(|_| "bad user profile key")?;
    require(STANDARD.encode(&der) == spki, "noncanonical profile key")?;
    VerifyingKey::from_public_key_der(&der).map_err(|_| "bad secp256k1 key")
}

fn verify(k: &VerifyingKey, message: &impl Serialize, text: &str) -> Result<()> {
    require(hex_id(text, 128), "invalid compact user signature")?;
    let bytes = hex::decode(text).map_err(|_| "bad user signature")?;
    let sig = Signature::from_slice(&bytes).map_err(|_| "invalid signature scalar")?;
    require(sig.normalize_s().is_none(), "high S user signature")?;
    let msg = serde_json::to_vec(message).map_err(|_| "invalid user encoding")?;
    k.verify(&msg, &sig).map_err(|_| "invalid user signature")
}

impl UserGenesis {
    fn identity(&self) -> String {
        hash(&("minuend/usdc/user-id/secp256k1/v1", &self.user_spki))
    }

    fn authenticate(&self, config: &Genesis) -> Result<(String, VerifyingKey)> {
        require(
            self.binding == config.binding
                && self.instance == config.instance
                && self.identity() == config.owner,
            "user identity mismatch",
        )?;
        let user = key(&self.user_spki)?;
        require(
            user != key(&self.batch_spki)?,
            "batch and user keys must differ",
        )?;
        let b = &self.binding;
        let message = (
            "minuend/usdc/user-register/secp256k1/v1",
            2u8,
            4u8,
            USDC,
            DECIMALS,
            (&b.venue, b.chain, &b.token, &b.account, &b.epoch),
            &self.instance,
            &self.user_spki,
            &self.batch_spki,
        );
        verify(&user, &message, &self.signature)?;
        Ok((hash(&message), user))
    }
}

impl SignedState {
    pub fn new_user(reg: UserGenesis) -> Self {
        Self {
            version: 4,
            genesis: Genesis {
                binding: reg.binding.clone(),
                owner: reg.identity(),
                instance: reg.instance.clone(),
            },
            owner_spki: None,
            registration: Some(reg),
            units: vec![],
        }
    }

    pub fn is_user_profile(&self) -> bool {
        self.version == 4
    }

    pub(super) fn rebuild_user(&self) -> Result<(Policy, Head)> {
        require(self.owner_spki.is_none(), "mixed signature profiles")?;
        let reg = self
            .registration
            .as_ref()
            .ok_or("missing user registration")?;
        let (genesis, user) = reg.authenticate(&self.genesis)?;
        let mut policy = Policy::default();
        let mut head = policy.head(&reg.binding, &genesis, &genesis, 0, 0);
        for entry in &self.units {
            let Entry::User { user_unit: u } = entry else {
                return Err("legacy entry in user profile");
            };
            require(u.nonce == head.operations as u64 + 1, "wrong user nonce")?;
            require(
                matches!(
                    u.op,
                    Command::SetLimit { .. } | Command::RevokeThrough { .. }
                ),
                "user funding disabled",
            )?;
            let message = (
                "minuend/usdc/user-policy/secp256k1/v1",
                2u8,
                4u8,
                &genesis,
                &head.commitment,
                u.nonce,
                &u.op,
            );
            verify(&user, &message, &u.signature)?;
            policy.apply_node(&reg.binding, u.nonce, &u.op)?;
            let id = hash(&("minuend/usdc/user-unit-id/v1", message, &u.signature));
            head = policy.head(
                &reg.binding,
                &genesis,
                &id,
                head.height + 1,
                head.operations + 1,
            );
        }
        Ok((policy, head))
    }

    /// Check a first-step signature against independently pinned offline context.
    /// The verifier must derive expected_aa from the reviewed definition and params
    /// outside the candidate. This authenticates no live network or AA deployment.
    pub fn verify_offline_user_deployment(
        &self,
        expected_genesis: &str,
        expected_aa: &str,
        signature: &str,
    ) -> Result<()> {
        require(
            self.is_user_profile() && self.units.len() == 1,
            "expected v4 first step",
        )?;
        require(
            expected_aa.len() == 32
                && expected_aa
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || matches!(b, b'2'..=b'7')),
            "bad offline AA pin",
        )?;
        let post = self.replay()?;
        require(post.genesis == expected_genesis, "wrong offline genesis")?;
        let reg = self
            .registration
            .as_ref()
            .ok_or("missing user registration")?;
        let pre = Policy::default().head(&reg.binding, &post.genesis, &post.genesis, 0, 0);
        let message = (
            "minuend/usdc/user-deployment/test-v1",
            "offline-A",
            expected_aa,
            post.genesis,
            pre.commitment,
            post.commitment,
        );
        verify(&key(&reg.user_spki)?, &message, signature)
    }

    /// Mandatory store check. Only the independently supplied offline context
    /// may select the expected address. Never read it from a candidate.
    pub fn check_user_store(&self, pins: Option<(&str, &str)>) -> Result<()> {
        if !self.is_user_profile() || self.units.is_empty() {
            return require(pins.is_none(), "unexpected deployment context");
        }
        let (genesis, aa) = pins.ok_or("missing offline deployment context")?;
        let [Entry::User { user_unit }] = self.units.as_slice() else {
            return Err("only the first user step is supported");
        };
        let sig = user_unit
            .deployment_sig
            .as_deref()
            .ok_or("missing deployment signature")?;
        self.verify_offline_user_deployment(genesis, aa, sig)
    }

    pub fn advance_user(mut self, pin: &str, unit: UserUnit) -> Result<(Self, Head)> {
        require(
            self.is_user_profile() && self.replay()?.commitment == pin,
            "wrong user profile or pin",
        )?;
        self.units.push(Entry::User { user_unit: unit });
        let head = self.replay()?;
        Ok((self, head))
    }
}

// Offline differential test only. The companion ocore test derives the two
// immutable fixture pins from the AA definition, never from a submitted address.
#[test]
fn deployment_matches_oscript() {
    for fixture in [
        include_str!("../../../../obyte-local/experimental/hl_deploy.json"),
        include_str!("../../../../obyte-local/experimental/lighter_deploy.json"),
    ] {
        let v: serde_json::Value = serde_json::from_str(fixture).unwrap();
        let state: SignedState = serde_json::from_value(v["saved"].clone()).unwrap();
        let before = serde_json::to_vec(&state).unwrap();
        let pin = v["pinned"].as_str().unwrap();
        let good = v["good"].as_str().unwrap();
        let genesis = state.replay().unwrap().genesis;
        let check = |sig: &str| state.verify_offline_user_deployment(&genesis, pin, sig);
        check(good).unwrap();
        assert!(check("").is_err());
        assert!(state
            .verify_offline_user_deployment("bad", pin, good)
            .is_err());
        assert!(state
            .verify_offline_user_deployment(&genesis, "bad", good)
            .is_err());
        let wrong = v["wrong"].as_array().unwrap();
        assert_eq!(wrong.len(), 6);
        for sig in wrong {
            assert!(check(sig.as_str().unwrap()).is_err());
        }
        assert_eq!(serde_json::to_vec(&state).unwrap(), before);
        let mut empty = state;
        empty.units.clear();
        assert!(empty
            .verify_offline_user_deployment(&genesis, pin, good)
            .is_err());
    }
}
