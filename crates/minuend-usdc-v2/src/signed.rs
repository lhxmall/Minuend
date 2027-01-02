//! Signed V2 state. Funding and transport are intentionally unrepresentable.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use k256::{pkcs8::DecodePublicKey, PublicKey};
use minuend_dag::v2::{owner_key, Body, Op, Unit};

mod user;
pub use user::{UserGenesis, UserUnit};

pub type Command = Op<Units>;
pub type SignedUnit = Unit<Units>;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Genesis {
    pub binding: Binding,
    pub owner: String,
    pub instance: String,
}

/// Explicit opt-in for an empty new ledger only. The operational key stays Ed25519.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundGenesis {
    pub genesis: Genesis,
    pub owner_spki: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedState {
    version: u8,
    genesis: Genesis,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner_spki: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    registration: Option<UserGenesis>,
    units: Vec<Entry>,
}

// Preserve the exact wire representation of pre-batch single-unit histories.
#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Entry {
    Single(SignedUnit),
    User { user_unit: UserUnit },
    Dag { batch: ReviewBatch },
}

#[derive(Serialize)]
pub struct Head {
    pub genesis: String,
    pub parent: String,
    pub height: usize,
    pub operations: usize,
    pub limit: Units,
    pub revoked: u64,
    pub proof: Proof,
    pub commitment: String,
}

#[derive(Serialize)]
pub struct Draft {
    pub body: Body<Units>,
    pub message_hex: String,
}

/// Diagnostic replay only. A step cannot be submitted as a signed head.
#[derive(Serialize)]
pub struct DagStep {
    pub operation_id: String,
    pub operations: usize,
    pub limit: Units,
    pub revoked: String,
    pub step_commitment: String,
}

#[derive(Default)]
struct Policy {
    limit: u64,
    book: Book,
}

impl Policy {
    fn apply_node(&mut self, binding: &Binding, nonce: u64, op: &Command) -> Result<()> {
        require(
            !matches!(op, Command::Reserve { .. }),
            "DAG balance operations disabled",
        )?;
        self.apply(binding, nonce, op)
    }

    fn head(
        &self,
        binding: &Binding,
        genesis: &str,
        parent: &str,
        height: usize,
        operations: usize,
    ) -> Head {
        let proof = self.book.proof(binding, "minuend/usdc/signed-state/v2");
        let limit = Units(self.limit);
        let revoked = self.book.revoked;
        let commitment = hash(&(
            "minuend/usdc/signed-head/v2",
            genesis,
            parent,
            height,
            limit,
            revoked,
            &proof.root,
        ));
        Head {
            genesis: genesis.to_owned(),
            parent: parent.to_owned(),
            height,
            operations,
            limit,
            revoked,
            proof,
            commitment,
        }
    }

    fn apply(&mut self, binding: &Binding, nonce: u64, op: &Command) -> Result<()> {
        match op {
            Op::SetLimit { limit } => self.limit = limit.0,
            Op::RevokeThrough { through } => {
                require(*through > self.book.revoked, "non-increasing revocation")?;
                self.book.revoked = *through;
            }
            Op::Reserve { id, amount } => {
                require(
                    amount.0 > 0 && amount.0 <= self.limit,
                    "reservation exceeds per-operation cap",
                )?;
                // Local custody lock only. No EVM clock, delivery or transport authorization.
                let permit = Permit {
                    action: Action::ToCore,
                    binding: binding.clone(),
                    recipient: binding.account.clone(),
                    id: id.clone(),
                    nonce,
                    limit: Units(self.limit),
                    max_fee: Units(0),
                    deadline: self.book.block,
                };
                self.book.reserve(binding, &permit, *amount)?;
            }
        }
        self.book.check_supply()
    }
}

impl SignedState {
    pub fn new(genesis: Genesis) -> Self {
        Self {
            version: 2,
            genesis,
            owner_spki: None,
            registration: None,
            units: vec![],
        }
    }
    pub fn new_bound(config: BoundGenesis) -> Self {
        Self {
            version: 3,
            genesis: config.genesis,
            owner_spki: Some(config.owner_spki),
            registration: None,
            units: vec![],
        }
    }

    pub fn height(&self) -> usize {
        self.units.len()
    }

    fn rebuild(&self) -> Result<(Policy, Head)> {
        self.rebuild_with_trace(None)
    }

    /// Raw snapshot data. The caller must replay before using this batch.
    pub fn last_dag(&self) -> Option<&ReviewBatch> {
        match self.units.last()? {
            Entry::Dag { batch } => Some(batch),
            Entry::Single(_) | Entry::User { .. } => None,
        }
    }

    /// Only return a complete, verified final DAG. A failed replay drops all steps.
    pub fn last_dag_trace(&self, expected: &str) -> Result<Vec<DagStep>> {
        require(self.last_dag().is_some(), "trace requires a DAG")?;
        let mut steps = Vec::new();
        let (_, head) = self.rebuild_with_trace(Some(&mut steps))?;
        require(head.commitment == expected, "trace head mismatch")?;
        Ok(steps)
    }

    fn rebuild_with_trace(&self, mut trace: Option<&mut Vec<DagStep>>) -> Result<(Policy, Head)> {
        require(
            self.height() <= MAX_EVENTS,
            "wrong version or too many units",
        )?;
        let config = &self.genesis;
        config.binding.check()?;
        require(hex_id(&config.instance, 64), "invalid instance")?;
        if self.is_user_profile() {
            return self.rebuild_user();
        }
        require(self.registration.is_none(), "mixed signature profiles")?;
        let key = owner_key(&config.owner)?;
        let base = hash(&("minuend/usdc/genesis/v2", 2u8, USDC, DECIMALS, config));
        let genesis = match (self.version, &self.owner_spki) {
            (2, None) => base,
            (3, Some(spki)) => {
                require(
                    spki.len() == 120 && spki.starts_with("MFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAE"),
                    "wrong batch key type",
                )?;
                let der = STANDARD
                    .decode(spki)
                    .map_err(|_| "invalid batch key encoding")?;
                PublicKey::from_public_key_der(&der).map_err(|_| "invalid batch public key")?;
                hash(&(
                    "minuend/usdc/bound-genesis/v1",
                    3u8,
                    base,
                    "secp256k1-sha256-compact-low-s",
                    spki,
                ))
            }
            _ => return Err("wrong version or inconsistent signed genesis version"),
        };
        let mut parent = genesis.clone();
        let mut policy = Policy::default();
        let mut operations = 0usize;
        for (height, entry) in self.units.iter().enumerate() {
            match entry {
                Entry::User { .. } => return Err("user operation on legacy profile"),
                Entry::Single(unit) => {
                    operations += 1;
                    require(operations <= MAX_EVENTS, "history limit exceeded")?;
                    let nonce = operations as u64;
                    parent = unit.verify_link(&key, &genesis, &parent, nonce)?;
                    policy.apply(&config.binding, nonce, &unit.body.op)?;
                }
                Entry::Dag { batch } => {
                    require(
                        batch.nodes.len() <= MAX_EVENTS - operations,
                        "DAG exceeds history bound",
                    )?;
                    // Recompute the predecessor from verified history, never from
                    // the supplied batch. Reject reordered or forged snapshots.
                    let prev = policy.head(&config.binding, &genesis, &parent, height, operations);
                    let canonical = batch.clone().canonical_commit(&key, &prev.commitment)?;
                    require(&canonical == batch, "noncanonical persisted DAG")?;
                    let mut sink = trace.as_deref_mut().filter(|_| height + 1 == self.height());
                    for node in &canonical.nodes {
                        operations += 1;
                        policy.apply_node(&config.binding, operations as u64, &node.op)?;
                        if let Some(steps) = sink.as_deref_mut() {
                            let operation_id = node.id(&prev.commitment)?;
                            let prior = steps
                                .last()
                                .map_or(&prev.commitment, |s| &s.step_commitment);
                            let limit = Units(policy.limit);
                            let revoked = policy.book.revoked.to_string();
                            let root = policy
                                .book
                                .proof(&config.binding, "minuend/usdc/signed-state/v2")
                                .root;
                            let step_commitment = hash(&(
                                "minuend/usdc/local-dag-step/v1",
                                &genesis,
                                &prev.commitment,
                                height + 1,
                                steps.len(),
                                operations,
                                prior,
                                &operation_id,
                                limit,
                                &revoked,
                                root,
                            ));
                            steps.push(DagStep {
                                operation_id,
                                operations,
                                limit,
                                revoked,
                                step_commitment,
                            });
                        }
                    }
                    parent = hash(&("minuend/usdc/committed-batch-id/v2", operations, &canonical));
                }
            }
        }
        let head = policy.head(
            &config.binding,
            &genesis,
            &parent,
            self.height(),
            operations,
        );
        Ok((policy, head))
    }

    /// Replay the entire segment before the store can publish its first entry.
    pub fn checked_segment(&mut self, entries: Vec<Entry>, pin: &str) -> Result<Vec<Entry>> {
        require(!self.is_user_profile(), "user sync disabled")?;
        let base = self.height();
        self.units.extend(entries);
        let result = self.replay();
        let entries = self.units.split_off(base);
        require(result?.commitment == pin, "segment target mismatch")?;
        Ok(entries)
    }

    /// Extract history after an exact local prefix. Callers must replay these entries.
    pub fn into_suffix(mut self, base: &Self) -> Result<Vec<Entry>> {
        require(
            !self.is_user_profile() && !base.is_user_profile(),
            "user sync disabled",
        )?;
        require(self.height() >= base.height(), "sync target behind base")?;
        let suffix = self.units.split_off(base.height());
        require(
            serde_json::to_vec(&self).map_err(|_| "bad sync prefix")?
                == serde_json::to_vec(base).map_err(|_| "bad sync base")?,
            "different sync prefix",
        )?;
        Ok(suffix)
    }

    /// Recheck the complete candidate and its immediate predecessor.
    /// Never accept a merely same-height fork or a self-reported prior head.
    pub fn verify_successor(mut self, previous: &str, expected: &str) -> Result<Head> {
        let next = self.replay()?;
        require(next.commitment == expected, "candidate commitment mismatch")?;
        self.units.pop().ok_or("candidate has no predecessor")?;
        require(self.replay()?.commitment == previous, "candidate fork")?;
        Ok(next)
    }

    pub fn advance_dag(mut self, pin: &str, batch: ReviewBatch) -> Result<(Self, Head)> {
        require(
            !self.is_user_profile(),
            "legacy route disabled for user profile",
        )?;
        require(self.replay()?.commitment == pin, "stale DAG commit head")?;
        let batch = batch.canonical_commit(&owner_key(&self.genesis.owner)?, pin)?;
        self.units.push(Entry::Dag { batch });
        let head = self.replay()?;
        Ok((self, head))
    }

    pub fn replay(&self) -> Result<Head> {
        Ok(self.rebuild()?.1)
    }

    pub fn draft(&self, pin: &str, op: Command) -> Result<Draft> {
        require(
            !self.is_user_profile(),
            "legacy route disabled for user profile",
        )?;
        let (mut policy, head) = self.rebuild()?;
        require(
            head.commitment == pin && head.operations < MAX_EVENTS,
            "stale or full state",
        )?;
        let nonce = head.operations as u64 + 1;
        policy.apply(&self.genesis.binding, nonce, &op)?;
        let body = Body {
            genesis: head.genesis,
            parent: head.parent,
            nonce,
            op,
        };
        let message_hex = hex::encode(body.message()?);
        Ok(Draft { body, message_hex })
    }

    pub fn advance(mut self, pin: &str, unit: SignedUnit) -> Result<(Self, Head)> {
        require(
            !self.is_user_profile(),
            "legacy route disabled for user profile",
        )?;
        require(self.replay()?.commitment == pin, "stale or untrusted head")?;
        self.units.push(Entry::Single(unit));
        let head = self.replay()?;
        Ok((self, head))
    }
}

pub type ReviewBatch = minuend_dag::v2::review::Batch<Units>;

/// No snapshot, spend authorization or new head is returned by this endpoint.
#[derive(Serialize)]
pub struct Review {
    pub review_only: bool,
    pub anchor: String,
    pub order: Vec<String>,
    pub projected_limit: Units,
    pub projected_revoked: u64,
}

impl SignedState {
    pub fn review_dag(&self, pin: &str, batch: ReviewBatch) -> Result<Review> {
        require(
            !self.is_user_profile(),
            "legacy route disabled for user profile",
        )?;
        let (mut policy, head) = self.rebuild()?;
        require(head.commitment == pin, "stale DAG review head")?;
        let ordered = batch.ordered(&owner_key(&self.genesis.owner)?, pin)?;
        require(
            head.operations + ordered.len() <= MAX_EVENTS,
            "DAG exceeds history bound",
        )?;
        let mut order = Vec::with_capacity(ordered.len());
        for (offset, (id, op)) in ordered.into_iter().enumerate() {
            policy.apply_node(
                &self.genesis.binding,
                (head.operations + offset + 1) as u64,
                &op,
            )?;
            order.push(id);
        }
        Ok(Review {
            review_only: true,
            anchor: head.commitment,
            order,
            projected_limit: Units(policy.limit),
            projected_revoked: policy.book.revoked,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn binding() -> Binding {
        Binding {
            venue: Venue::Lighter,
            chain: 19529,
            token: "0x53364c499376d259a9c4332255cbfaf3ea14d678".into(),
            account: format!("0x{}", "11".repeat(20)),
            epoch: "c805de65c9bc3d4069873815d1055d52e0549d72721f8fa99251cd44fd43b16b".into(),
        }
    }
    #[test]
    fn cap_revocation_and_custody() {
        let b = binding();
        let mut p = Policy::default();
        let reserve = Command::Reserve {
            id: "deposit".into(),
            amount: Units(7),
        };
        assert!(p.apply(&b, 1, &reserve).is_err());
        p.apply(&b, 1, &Command::SetLimit { limit: Units(7) })
            .unwrap();
        p.apply(&b, 2, &Command::RevokeThrough { through: 3 })
            .unwrap();
        assert!(p.apply(&b, 3, &reserve).is_err());
        assert!(p
            .apply(&b, 4, &Command::RevokeThrough { through: 2 })
            .is_err());
        // Only the external receipt is simulated. No signed snapshot can import it.
        p.book
            .apply(
                &b,
                &Event::SimulateFunding {
                    receipt: Receipt {
                        binding: b.clone(),
                        tx: format!("0x{}", "aa".repeat(32)),
                        index: 0,
                        block: 1,
                    },
                    amount: Units(7),
                    wallet: Delta {
                        before: Units(0),
                        after: Units(7),
                    },
                },
            )
            .unwrap();
        p.apply(&b, 4, &reserve).unwrap();
        assert_eq!(p.book.available, 0);
        assert_eq!(p.book.holds["deposit"].amount, 7);
        assert!(p.apply(&b, 5, &reserve).is_err());
    }
    #[test]
    fn cap_does_not_mint() {
        let mut p = Policy::default();
        let b = binding();
        p.apply(
            &b,
            1,
            &Command::SetLimit {
                limit: Units(u64::MAX),
            },
        )
        .unwrap();
        assert!(p
            .apply(
                &b,
                2,
                &Command::Reserve {
                    id: "deposit".into(),
                    amount: Units(1)
                }
            )
            .is_err());
        assert_eq!(p.book.deposited, 0);
    }
}
