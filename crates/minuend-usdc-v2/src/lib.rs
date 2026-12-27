//! Shared USDC accounting and offline journal verification. There is deliberately no conversion
//! from ChainState, legacy DAG operations, AA deposits or VenueReports.
use minuend_types::sha256;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub mod risk;
pub mod signed;

pub const DOMAIN: &str = "minuend/usdc/sim/v2";
pub const DECIMALS: u8 = 6;
pub const SCALE: u64 = 1_000_000;
pub const MAX_EVENTS: usize = 4096;

// Distinct from phase one's Obyte AssetId, even at the same numeric index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetId(pub u32);
pub const USDC: AssetId = AssetId(0);

type Result<T> = std::result::Result<T, &'static str>;
fn require(ok: bool, reason: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(reason)
    }
}

// Wire amounts are canonical decimal *strings* of micro-USDC. Never round
// through a JS Number, scientific notation or a display-denominated float.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Units(pub u64);
impl From<Units> for String {
    fn from(v: Units) -> Self {
        v.0.to_string()
    }
}
impl TryFrom<String> for Units {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self> {
        let v: u64 = s.parse().map_err(|_| "invalid units")?;
        require(s == v.to_string(), "noncanonical units")?;
        Ok(Self(v))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Venue {
    Hl,
    Lighter,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub venue: Venue,
    pub chain: u32,
    pub token: String,
    pub account: String,
    pub epoch: String,
}

fn hex_id(s: &str, size: usize) -> bool {
    s.len() == size
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        && s.bytes().any(|c| c != b'0')
}
fn prefixed(s: &str, size: usize) -> bool {
    s.strip_prefix("0x").is_some_and(|v| hex_id(v, size))
}
fn valid_id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-".contains(&c))
}

impl Binding {
    fn check(&self) -> Result<()> {
        let (chain, token, epoch) = match self.venue {
            Venue::Hl => (
                998,
                "0x2b3370ee501b4a559b57d449569354196457d8ab",
                "8689c4801653330c9f9ba6e42e8f0ff26bf675d6ad48c5911409f69c6a4eb801",
            ),
            Venue::Lighter => (
                19529,
                "0x53364c499376d259a9c4332255cbfaf3ea14d678",
                "c805de65c9bc3d4069873815d1055d52e0549d72721f8fa99251cd44fd43b16b",
            ),
        };
        require(
            self.chain == chain
                && self.token == token
                && self.epoch == epoch
                && prefixed(&self.account, 40),
            "unsupported deployment or account",
        )
    }
}

/// Normalized observation on a single EVM deployment. Core readbacks use
/// the EVM block at which the result was observed, not a Core block height.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub binding: Binding,
    pub tx: String,
    pub index: u32,
    pub block: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    ToCore,
    ToWallet,
    Payout,
}

/// A local policy fixture, never a signature or a remote spending authority.
/// The action fixes the allowed route. Venue transfers stay at the bound address. A payout names its payee.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permit {
    pub recipient: String,
    pub binding: Binding,
    pub action: Action,
    pub id: String,
    pub nonce: u64,
    pub limit: Units,
    pub max_fee: Units,
    pub deadline: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delta {
    pub before: Units,
    pub after: Units,
}

impl Delta {
    fn check(&self, before: u64, after: u64) -> Result<()> {
        require(
            (self.before.0, self.after.0) == (before, after),
            "unreconciled balance delta",
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Executed,
    RejectedFinal,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    /// Local faucet fixture only. No external evidence verifier is installed.
    SimulateFunding {
        receipt: Receipt,
        amount: Units,
        wallet: Delta,
    },
    RevokeThrough {
        nonce: u64,
        block: u64,
    },
    Reserve {
        permit: Permit,
        amount: Units,
        block: u64,
    },
    /// EVM acceptance. For a deposit, USDC has left the wallet. For a
    /// withdrawal, Core has not yet processed the request.
    Queue {
        id: String,
        receipt: Receipt,
        request: String,
        wallet: Delta,
    },
    /// An observation of the result for a particular queued request.
    CoreResult {
        id: String,
        request: String,
        block: u64,
        outcome: Outcome,
        accepted: Units,
        fee: Units,
        /// Lighter event_info.reh or .eh for any pending EVM delivery.
        scheduled_tx: Option<String>,
        core: Delta,
    },
    /// An independent EVM observation, after Core. The identifier and
    /// request must still match an outstanding obligation.
    Deliver {
        id: String,
        request: String,
        receipt: Receipt,
        amount: Units,
        wallet: Delta,
    },
    /// Simulated irreversible delivery failure, never a timeout.
    DeliveryLost {
        id: String,
        request: String,
        receipt: Receipt,
        wallet: Delta,
    },
    /// A simulated pre-dispatch cancellation must exclude late execution.
    CancelUnsent {
        id: String,
        receipt: Receipt,
        nonce_invalidated: bool,
        wallet: Delta,
    },
    /// Local model of withdrawal to the recipient specified by the permit.
    Paid {
        id: String,
        receipt: Receipt,
        recipient: String,
        amount: Units,
        wallet: Delta,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub domain: String,
    pub asset: AssetId,
    pub decimals: u8,
    pub binding: Binding,
    pub events: Vec<Event>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub domain: String,
    pub asset: AssetId,
    pub decimals: u8,
    pub venue: Venue,
    pub chain: u32,
    pub token: String,
    pub account: String,
    pub epoch: String,
    pub rows: Vec<(String, String)>,
    pub root: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub proof: Proof,
    /// Covers the entire replay, including consumed nonces, event identities,
    /// deployment, reservation history and terminal outcomes.
    pub commitment: String,
}

fn hash<T: Serialize>(value: &T) -> String {
    hex::encode(sha256(
        &serde_json::to_vec(value).expect("typed journal is JSON"),
    ))
}

#[derive(Clone, Debug)]
enum Phase {
    Reserved,
    Queued(String, u64),
    Refund(String, u64),
    Returning(String, u64),
}
#[derive(Clone, Debug)]
struct Hold {
    permit: Permit,
    amount: u64,
    phase: Phase,
}

#[derive(Default)]
struct Book {
    available: u64,
    core: u64,
    deposited: u64,
    paid: u64,
    fees: u64,
    lost: u64,
    wallet: u64,
    core_balance: u64,
    block: u64,
    nonce: u64,
    revoked: u64,
    holds: BTreeMap<String, Hold>,
    ids: BTreeSet<String>,
    receipts: BTreeSet<(String, u32)>,
    requests: BTreeSet<String>,
    scheduled: BTreeMap<String, String>,
    observed_txs: BTreeSet<String>,
}

fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b).ok_or("amount overflow")
}
fn sub(a: u64, b: u64) -> Result<u64> {
    a.checked_sub(b)
        .ok_or("insufficient or inconsistent amount")
}

impl Book {
    fn observe(&mut self, block: u64) -> Result<()> {
        require(block > 0 && block >= self.block, "out-of-order observation")?;
        self.block = block;
        Ok(())
    }
    fn receipt(&mut self, binding: &Binding, r: &Receipt) -> Result<()> {
        require(
            &r.binding == binding && prefixed(&r.tx, 64),
            "wrong receipt scope",
        )?;
        self.observe(r.block)?;
        self.observed_txs.insert(r.tx.clone());
        require(
            self.receipts.insert((r.tx.clone(), r.index)),
            "duplicate receipt",
        )
    }
    fn take(&mut self, id: &str) -> Result<Hold> {
        self.holds.remove(id).ok_or("unknown or closed reservation")
    }
    fn reserve(&mut self, binding: &Binding, permit: &Permit, amount: Units) -> Result<()> {
        let recipient_ok = match permit.action {
            Action::Payout => {
                prefixed(&permit.recipient, 40) && permit.recipient != binding.account
            }
            _ => permit.recipient == binding.account,
        };
        require(
            recipient_ok
                && &permit.binding == binding
                && permit.nonce > self.nonce
                && permit.nonce > self.revoked
                && permit.deadline >= self.block
                && amount.0 > 0
                && amount.0 <= permit.limit.0
                && permit.max_fee.0 <= amount.0,
            "invalid permit",
        )?;
        require(
            valid_id(&permit.id) && self.ids.insert(permit.id.clone()),
            "invalid or duplicate id",
        )?;
        self.nonce = permit.nonce;
        let source = match permit.action {
            Action::ToCore | Action::Payout => &mut self.available,
            Action::ToWallet => &mut self.core,
        };
        *source = sub(*source, amount.0)?;
        self.holds.insert(
            permit.id.clone(),
            Hold {
                permit: permit.clone(),
                amount: amount.0,
                phase: Phase::Reserved,
            },
        );
        Ok(())
    }
    fn authorized(&self, h: &Hold) -> Result<()> {
        require(
            h.permit.nonce > self.revoked && self.block <= h.permit.deadline,
            "revoked or expired authorization",
        )
    }

    // A failure discards the entire private replay. No partially applied book
    // can be published or persisted, including on arithmetic or proof errors.
    fn apply(&mut self, binding: &Binding, event: &Event) -> Result<()> {
        match event {
            Event::SimulateFunding { receipt, .. }
            | Event::CancelUnsent { receipt, .. }
            | Event::Queue { receipt, .. }
            | Event::Paid { receipt, .. } => {
                require(
                    !self.scheduled.contains_key(&receipt.tx),
                    "delivery reused for another operation",
                )?;
            }
            Event::Deliver { receipt, id, .. } | Event::DeliveryLost { receipt, id, .. }
                if binding.venue == Venue::Lighter =>
            {
                require(
                    self.scheduled.get(&receipt.tx) == Some(id),
                    "unscheduled delivery transaction",
                )?;
            }
            _ => {}
        }
        match event {
            Event::SimulateFunding {
                receipt,
                amount,
                wallet,
            } => {
                self.receipt(binding, receipt)?;
                require(amount.0 > 0, "zero funding")?;
                let next = add(self.wallet, amount.0)?;
                wallet.check(self.wallet, next)?;
                self.wallet = next;
                self.deposited = add(self.deposited, amount.0)?;
                self.available = add(self.available, amount.0)?;
            }
            Event::RevokeThrough { nonce, block } => {
                self.observe(*block)?;
                require(*nonce > self.revoked, "non-increasing revocation")?;
                self.revoked = *nonce;
            }
            Event::Reserve {
                permit,
                amount,
                block,
            } => {
                self.observe(*block)?;
                self.reserve(binding, permit, *amount)?;
            }
            Event::CancelUnsent {
                id,
                receipt,
                nonce_invalidated,
                wallet,
            } => {
                self.receipt(binding, receipt)?;
                let h = self.take(id)?;
                require(
                    matches!(h.phase, Phase::Reserved)
                        && *nonce_invalidated
                        && h.permit.nonce <= self.revoked,
                    "late dispatch not excluded",
                )?;
                wallet.check(self.wallet, self.wallet)?;
                self.restore(&h)?;
            }
            Event::Queue {
                id,
                receipt,
                request,
                wallet,
            } => {
                self.receipt(binding, receipt)?;
                let mut h = self.take(id)?;
                self.authorized(&h)?;
                require(
                    matches!(h.phase, Phase::Reserved) && h.permit.action != Action::Payout,
                    "unexpected queue",
                )?;
                require(
                    match binding.venue {
                        Venue::Lighter => Units::try_from(request.clone()).is_ok(),
                        Venue::Hl => request == &receipt.tx[2..],
                    } && self.requests.insert(request.clone()),
                    "invalid or duplicate request",
                )?;
                let next = if h.permit.action == Action::ToCore {
                    sub(self.wallet, h.amount)?
                } else {
                    self.wallet
                };
                wallet.check(self.wallet, next)?;
                self.wallet = next;
                h.phase = Phase::Queued(request.clone(), receipt.block);
                self.holds.insert(id.clone(), h);
            }
            Event::CoreResult {
                id,
                request,
                block,
                outcome,
                accepted,
                fee,
                scheduled_tx,
                core,
            } => {
                self.observe(*block)?;
                let mut h = self.take(id)?;
                require(
                    matches!(&h.phase, Phase::Queued(req,queued) if req == request && block > queued),
                    "no matching earlier request",
                )?;
                require(fee.0 <= h.permit.max_fee.0, "fee exceeds authorization")?;
                let net = accepted.0;
                let used = add(net, fee.0)?;
                let remainder = sub(h.amount, used)?;
                match outcome {
                    Outcome::RejectedFinal => require(
                        h.permit.action == Action::ToWallet && used == 0,
                        "invalid final rejection",
                    )?,
                    Outcome::Executed => require(
                        h.permit.action == Action::ToCore || used > 0,
                        "ambiguous Core result",
                    )?,
                }
                let next = match h.permit.action {
                    Action::ToCore => {
                        require(
                            binding.venue == Venue::Lighter || remainder == 0,
                            "unsupported HL partial deposit",
                        )?;
                        self.core = add(self.core, net)?;
                        h.phase = Phase::Refund(request.clone(), *block);
                        h.amount = remainder;
                        add(self.core_balance, net)?
                    }
                    Action::ToWallet if used == 0 => {
                        self.restore(&h)?;
                        h.amount = 0;
                        self.core_balance
                    }
                    Action::ToWallet => {
                        require(remainder == 0 && net > 0, "partial Core debit unsupported")?;
                        h.phase = Phase::Returning(request.clone(), *block);
                        h.amount = net;
                        sub(self.core_balance, used)?
                    }
                    Action::Payout => return Err("unexpected Core payout"),
                };
                core.check(self.core_balance, next)?;
                self.core_balance = next;
                self.fees = add(self.fees, fee.0)?;
                if h.amount > 0 && binding.venue == Venue::Lighter {
                    let tx = scheduled_tx
                        .as_ref()
                        .ok_or("missing scheduled transaction")?;
                    require(
                        prefixed(tx, 64)
                            && !self.observed_txs.contains(tx)
                            && self.scheduled.insert(tx.clone(), id.clone()).is_none(),
                        "invalid or repeated scheduled transaction",
                    )?;
                } else {
                    require(scheduled_tx.is_none(), "unexpected scheduled transaction")?;
                }
                if h.amount > 0 {
                    self.holds.insert(id.clone(), h);
                }
            }
            Event::Deliver {
                id,
                request,
                receipt,
                wallet,
                ..
            }
            | Event::DeliveryLost {
                id,
                request,
                receipt,
                wallet,
            } => {
                self.receipt(binding, receipt)?;
                let h = self.take(id)?;
                require(
                    matches!(&h.phase, Phase::Refund(req,b) | Phase::Returning(req,b)
                    if req == request && receipt.block >= *b),
                    "no matching obligation",
                )?;
                if let Event::Deliver { amount, .. } = event {
                    require(h.amount == amount.0, "wrong delivery amount")?;
                    let next = add(self.wallet, h.amount)?;
                    wallet.check(self.wallet, next)?;
                    self.wallet = next;
                    self.available = add(self.available, h.amount)?;
                } else {
                    wallet.check(self.wallet, self.wallet)?;
                    self.lost = add(self.lost, h.amount)?;
                }
            }
            Event::Paid {
                id,
                receipt,
                recipient,
                amount,
                wallet,
            } => {
                self.receipt(binding, receipt)?;
                let h = self.take(id)?;
                self.authorized(&h)?;
                require(
                    &h.permit.recipient == recipient
                        && h.permit.action == Action::Payout
                        && matches!(h.phase, Phase::Reserved)
                        && h.amount == amount.0,
                    "wrong payout",
                )?;
                let next = sub(self.wallet, h.amount)?;
                wallet.check(self.wallet, next)?;
                self.wallet = next;
                self.paid = add(self.paid, h.amount)?;
            }
        }
        Ok(())
    }
    fn restore(&mut self, h: &Hold) -> Result<()> {
        let source = match h.permit.action {
            Action::ToWallet => &mut self.core,
            _ => &mut self.available,
        };
        *source = add(*source, h.amount)?;
        Ok(())
    }
}

impl Book {
    // Reconstruct both custody balances independently of the aggregate
    // conservation equation. Locks stay at their source until the debit.
    fn check_supply(&self) -> Result<()> {
        let mut wallet = self.available;
        let mut core = self.core;
        let mut total = 0;
        for amount in [self.available, self.core, self.fees, self.lost, self.paid] {
            total = add(total, amount)?;
        }
        for h in self.holds.values() {
            total = add(total, h.amount)?;
            match (&h.phase, h.permit.action) {
                (Phase::Reserved | Phase::Queued(..), Action::ToWallet) => {
                    core = add(core, h.amount)?
                }
                (Phase::Reserved, _) => wallet = add(wallet, h.amount)?,
                _ => (),
            }
        }
        require(
            total == self.deposited && wallet == self.wallet && core == self.core_balance,
            "custody or supply mismatch",
        )
    }
    fn proof(&self, b: &Binding, domain: &str) -> Proof {
        let mut rows: Vec<_> = [
            ("available", self.available),
            ("core", self.core),
            ("deposited", self.deposited),
            ("fees", self.fees),
            ("lost", self.lost),
            ("paid", self.paid),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_string()))
        .collect();
        for (id, h) in &self.holds {
            let kind = match h.phase {
                Phase::Refund(..) => "refund",
                Phase::Returning(..) => "return",
                _ if h.permit.action == Action::Payout => "payout",
                _ => "locked",
            };
            rows.push((format!("{kind}:{id}"), h.amount.to_string()));
        }
        rows.sort_unstable();
        let root = hash(&(
            domain, USDC, DECIMALS, b.venue, b.chain, &b.token, &b.account, &b.epoch, &rows,
        ));
        Proof {
            domain: domain.to_owned(),
            asset: USDC,
            decimals: DECIMALS,
            venue: b.venue,
            chain: b.chain,
            token: b.token.clone(),
            account: b.account.clone(),
            epoch: b.epoch.clone(),
            rows,
            root,
        }
    }
}

/// Deterministic offline state reconstruction. An externally supplied
/// "verified" flag, RPC report or old witness is never a funding operation.
pub fn simulate(journal: &Journal) -> Result<Checkpoint> {
    require(
        journal.domain == DOMAIN && journal.asset == USDC && journal.decimals == DECIMALS,
        "wrong asset or journal version",
    )?;
    journal.binding.check()?;
    require(journal.events.len() <= MAX_EVENTS, "too many events")?;
    let mut book = Book {
        block: if journal.binding.venue == Venue::Hl {
            0x45de406
        } else {
            0
        },
        ..Book::default()
    };
    for event in &journal.events {
        book.apply(&journal.binding, event)?;
        book.check_supply()?;
    }
    let proof = book.proof(&journal.binding, DOMAIN);
    let commitment = hash(&("minuend/usdc/replay/v2", journal, &proof.root));
    Ok(Checkpoint { proof, commitment })
}

/// Compare against an independently pinned replay commitment, never a root
/// vouched for by the same untrusted party as the balance rows.
pub fn verify(journal: &Journal, claimed: &Checkpoint, pinned: &str) -> Result<()> {
    require(
        claimed.commitment == pinned && *claimed == simulate(journal)?,
        "checkpoint mismatch",
    )
}

/// Execution domain is supplied independently of the persisted input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Guarded,
    Rehearsal,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    version: u8,
    mode: Mode,
    binding: Binding,
    events: Vec<Event>,
}

impl State {
    pub fn genesis(mode: Mode, binding: Binding) -> Result<Self> {
        binding.check()?;
        Ok(Self {
            version: 2,
            mode,
            binding,
            events: vec![],
        })
    }

    pub fn height(&self) -> usize {
        self.events.len()
    }

    pub fn replay(&self, expected: Mode) -> Result<Checkpoint> {
        require(
            self.version == 2 && self.mode == expected,
            "wrong version or mode",
        )?;
        self.binding.check()?;
        require(self.height() <= MAX_EVENTS, "too many events")?;
        // No owner verifier or external proof adapter installed yet.
        // Guard both admission and replay of untrusted snapshots.
        require(
            expected == Mode::Rehearsal || self.events.is_empty(),
            "authorization unavailable",
        )?;
        let domain = match expected {
            Mode::Guarded => "minuend/usdc/state/v2",
            Mode::Rehearsal => "minuend/usdc/rehearsal/v2",
        };
        let mut book = Book {
            block: if self.binding.venue == Venue::Hl {
                0x45de406
            } else {
                0
            },
            ..Book::default()
        };
        for event in &self.events {
            book.apply(&self.binding, event)?;
            book.check_supply()?;
        }
        let proof = book.proof(&self.binding, domain);
        let commitment = hash(&(domain, self, &proof.root));
        Ok(Checkpoint { proof, commitment })
    }

    pub fn advance(mut self, mode: Mode, pin: &str, op: Event) -> Result<(Self, Checkpoint)> {
        require(
            self.replay(mode)?.commitment == pin,
            "stale or untrusted head",
        )?;
        self.events.push(op);
        let next = self.replay(mode)?;
        Ok((self, next))
    }
}
