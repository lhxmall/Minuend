//! USDC V2. One ordered owner lane, with one mandatory parent per unit.
//! No legacy Op, asset deposit, venue report or unsigned fallback.
use ed25519_dalek::{Signature, VerifyingKey};
use minuend_types::sha256;
use serde::{Deserialize, Serialize};

pub mod review;
const DOMAIN: &str = "minuend/usdc/signed-unit/v2";
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Op<A> {
    SetLimit { limit: A },
    RevokeThrough { through: u64 },
    Reserve { id: String, amount: A },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Body<A> {
    pub genesis: String,
    pub parent: String,
    pub nonce: u64,
    pub op: Op<A>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unit<A> {
    pub body: Body<A>,
    pub signature: String,
}

fn decode<const N: usize>(input: &str) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    hex::decode_to_slice(input, &mut bytes).map_err(|_| "invalid hex length or encoding")?;
    if input != hex::encode(bytes) {
        return Err("noncanonical hex");
    }
    Ok(bytes)
}

pub fn owner_key(owner: &str) -> Result<VerifyingKey> {
    let key = VerifyingKey::from_bytes(&decode(owner)?).map_err(|_| "invalid owner key")?;
    if key.is_weak() {
        return Err("weak owner key");
    }
    Ok(key)
}

fn verify(key: &VerifyingKey, message: &[u8], sig: &str) -> Result<()> {
    key.verify_strict(message, &Signature::from_bytes(&decode(sig)?))
        .map_err(|_| "invalid V2 signature")
}

impl<A: Serialize> Body<A> {
    pub fn message(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&(DOMAIN, self)).map_err(|_| "invalid unit encoding")
    }
}

impl<A: Serialize> Unit<A> {
    pub fn verify_link(
        &self,
        key: &VerifyingKey,
        genesis: &str,
        parent: &str,
        nonce: u64,
    ) -> Result<String> {
        if self.body.genesis != genesis
            || self.body.parent != parent
            || self.body.nonce != nonce
            || nonce == 0
        {
            return Err("wrong genesis, parent or nonce");
        }
        verify(key, &self.body.message()?, &self.signature)?;
        let bytes = serde_json::to_vec(&("minuend/usdc/unit-id/v2", self))
            .map_err(|_| "invalid unit encoding")?;
        Ok(hex::encode(sha256(&bytes)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // RFC 8032 section 7.1, test 1. Only published public material.
    const PK: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const SIG: &str = concat!(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    );

    #[test]
    fn published_vector_and_domain_separation() {
        let key = owner_key(PK).unwrap();
        verify(&key, b"", SIG).unwrap();
        assert!(verify(&key, b"v2", SIG).is_err());
        assert!(owner_key(&"00".repeat(32)).is_err());
        assert!(owner_key(&PK.to_uppercase()).is_err());
    }

    #[test]
    fn links_checked_before_authorization() {
        let key = owner_key(PK).unwrap();
        let unit = Unit {
            body: Body {
                genesis: "g".into(),
                parent: "p".into(),
                nonce: 1,
                op: Op::RevokeThrough::<String> { through: 4 },
            },
            signature: SIG.into(),
        };
        for (g, p, n) in [("other", "p", 1), ("g", "other", 1), ("g", "p", 2)] {
            assert_eq!(
                unit.verify_link(&key, g, p, n),
                Err("wrong genesis, parent or nonce")
            );
        }
        assert_eq!(
            unit.verify_link(&key, "g", "p", 1),
            Err("invalid V2 signature")
        );
    }
}
