//! Shared USDC accounting and offline journal verification. There is deliberately no conversion
//! from ChainState, legacy DAG operations, AA deposits or VenueReports.
use minuend_types::sha256;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

mod pnl;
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
    /// Replace one revoked, unsent portfolio hold with exact local slices.
    PortfolioSplitV1 {
        id: String,
        receipt: Receipt,
        nonce_invalidated: bool,
        wallet: Delta,
        legs: Vec<risk::PortfolioLeg>,
    },
    PortfolioReserveV1 {
        scenario: risk::PortfolioScenario,
        permit: Permit,
        block: u64,
        allocation: risk::PortfolioAllocation,
    },
    RiskReserveV1 {
        scenario: risk::BtcCrossScenario,
        permit: Permit,
        block: u64,
        amount: Units,
    },
    /// Non-settling BTC cross execution journal, local rehearsal only.
    BtcCrossFillV1 {
        binding: Binding,
        fill_id: String,
        block: u64,
        buy: bool,
        reduce_only: bool,
        start_e8: String,
        size_e8: Units,
        price_e6: Units,
        fee_e6: Units,
    },
    EthCrossFillV1 {
        binding: Binding,
        fill_id: String,
        block: u64,
        buy: bool,
        reduce_only: bool,
        start_e8: String,
        size_e8: Units,
        price_e6: Units,
        fee_e6: Units,
    },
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
struct CrossBook {
    fills: BTreeSet<String>,
    position: i64,
    execution_fees: u64,
    fifo: pnl::Fifo,
}

#[derive(Default)]
struct Book {
    btc: CrossBook,
    eth: CrossBook,
    available: u64,
    core: u64,
    deposited: u64,
    paid: u64,
    fees: u64,
    lost: u64,
    wallet: u64,
    core_balance: u64,
    // Replay-only flows, not balances. MAX_EVENTS * u64::MAX fits in u128.
    refunded: u128,
    returned: u128,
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
            Event::PortfolioSplitV1 { .. }
            | Event::PortfolioReserveV1 { .. }
            | Event::RiskReserveV1 { .. } => {
                return Err("risk reservation requires pinned rehearsal")
            }
            Event::BtcCrossFillV1 {
                binding: scope,
                fill_id,
                block,
                buy,
                reduce_only,
                start_e8,
                size_e8,
                price_e6,
                fee_e6,
            }
            | Event::EthCrossFillV1 {
                binding: scope,
                fill_id,
                block,
                buy,
                reduce_only,
                start_e8,
                size_e8,
                price_e6,
                fee_e6,
            } => {
                self.observe(*block)?;
                let (market, other) = if matches!(event, Event::BtcCrossFillV1 { .. }) {
                    (&mut self.btc, &self.eth)
                } else {
                    (&mut self.eth, &self.btc)
                };
                require(
                    scope == binding
                        && valid_id(fill_id)
                        && !other.fills.contains(fill_id)
                        && market.fills.insert(fill_id.clone()),
                    "wrong scope or duplicate fill",
                )?;
                require(
                    *start_e8 == market.position.to_string() && price_e6.0 > 0 && size_e8.0 > 0,
                    "invalid fill or starting position",
                )?;
                let qty = i64::try_from(size_e8.0).map_err(|_| "fill too large")?;
                let delta = if *buy { qty } else { -qty };
                if *reduce_only {
                    require(
                        market.position.signum() != delta.signum()
                            && size_e8.0 <= market.position.unsigned_abs(),
                        "invalid reduce-only fill",
                    )?;
                }
                market.fifo.record(market.position, delta, price_e6.0);
                market.position = market
                    .position
                    .checked_add(delta)
                    .ok_or("position overflow")?;
                market.execution_fees = add(market.execution_fees, fee_e6.0)?;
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
                    if matches!(h.phase, Phase::Refund(..)) {
                        self.refunded += u128::from(h.amount);
                    } else {
                        self.returned += u128::from(h.amount);
                    }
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
        for (name, market) in [("btc", &self.btc), ("eth", &self.eth)] {
            if !market.fills.is_empty() {
                rows.push((
                    format!("{name}_cross_v1:position_e8"),
                    market.position.to_string(),
                ));
                rows.push((
                    format!("{name}_cross_v1:fees_e6"),
                    market.execution_fees.to_string(),
                ));
                rows.push((
                    format!("{name}_cross_v1:count"),
                    market.fills.len().to_string(),
                ));
            }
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
        require(
            !matches!(
                event,
                Event::BtcCrossFillV1 { .. } | Event::EthCrossFillV1 { .. }
            ),
            "fill requires native rehearsal",
        )?;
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

/// Read-only view of one pinned snapshot. Custody includes reservations.
/// Delivered totals are cumulative flows and must not be added to balances.
#[derive(Serialize)]
pub struct AccountStatus {
    #[serde(skip_serializing_if = "Option::is_none")]
    active_holds_v1: Option<Vec<ActiveHold>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    transfer_events_v1: Vec<Event>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    btc_fills_v1: Vec<Event>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    eth_fills_v1: Vec<Event>,
    #[serde(skip_serializing_if = "Option::is_none")]
    eth_cross_v1: Option<CrossStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unsent_risk_hold: Option<RiskHoldStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    btc_cross_v1: Option<CrossStatus>,
    height: usize,
    previous_commitment: Option<String>,
    mode: Mode,
    checkpoint: Checkpoint,
    wallet_balance: Units,
    core_balance: Units,
    available: Units,
    core_available: Units,
    reserved: Units,
    queued_to_core: Units,
    queued_to_wallet: Units,
    pending_refund: Units,
    pending_return: Units,
    refunded_total: String,
    returned_total: String,
}

/// Amount still outstanding at the pinned height, never additional cash.
#[derive(Serialize)]
struct ActiveHold {
    id: String,
    action: Action,
    phase: &'static str,
    amount_e6: Units,
    request: Option<String>,
    phase_block: Option<String>,
}

/// A subset of reserved cash. Its original scenario is never current evidence.
#[derive(Serialize)]
struct RiskHoldStatus {
    id: String,
    amount_e6: Units,
    reserved_at_height: usize,
    scenario_at_reservation: risk::BtcCrossScenario,
    position_matches: bool,
    revoked: bool,
    expired_at_observed_block: bool,
}

#[derive(Serialize)]
struct CrossStatus {
    position_e8: String,
    reported_fees_e6: Units,
    fifo_v1: pnl::Attribution,
    attribution_source: &'static str,
    fee_source: &'static str,
    venue_realized_pnl: Option<String>,
    settlement_eligible: bool,
    fill_count: usize,
    settled: bool,
}

impl CrossBook {
    fn status(&self) -> Option<CrossStatus> {
        (!self.fills.is_empty()).then(|| CrossStatus {
            position_e8: self.position.to_string(),
            reported_fees_e6: Units(self.execution_fees),
            fifo_v1: self.fifo.attribution(self.execution_fees),
            attribution_source: "local_fifo_replay",
            fee_source: "unverified_rehearsal_fills",
            venue_realized_pnl: None,
            settlement_eligible: false,
            fill_count: self.fills.len(),
            settled: false,
        })
    }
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
        self.replay_book(expected).map(|(_, checkpoint)| checkpoint)
    }

    /// Only the ordered test inputs from a pinned rehearsal, never a trusted balance.
    pub fn rehearsal_events(&self, pin: &str) -> Result<&[Event]> {
        let head = self.replay(Mode::Rehearsal)?;
        require(head.commitment == pin, "history commitment mismatch")?;
        Ok(&self.events)
    }

    /// Derive a bounded page and its closing pin from the same verified head.
    pub fn rehearsal_page(mut self, pin: &str, start: usize) -> Result<(Vec<Event>, String)> {
        self.rehearsal_events(pin)?;
        require(start <= self.height(), "future checkpoint")?;
        self.events.truncate(start.saturating_add(64));
        let end = self.replay(Mode::Rehearsal)?;
        Ok((self.events.split_off(start), end.commitment))
    }

    /// Verify the selected history before replaying its exact prefix. Never
    /// take an unrelated snapshot at the same height as evidence of ancestry.
    pub fn status_at(
        self,
        expected: Mode,
        head_pin: &str,
        height: usize,
        prefix_pin: &str,
    ) -> Result<AccountStatus> {
        self.status_at_detail(expected, head_pin, height, prefix_pin, false)
    }

    pub fn status_at_detail(
        mut self,
        expected: Mode,
        head_pin: &str,
        height: usize,
        prefix_pin: &str,
        holds: bool,
    ) -> Result<AccountStatus> {
        require(height <= self.height(), "future checkpoint")?;
        let head = self.replay(expected)?;
        require(head.commitment == head_pin, "history commitment mismatch")?;
        self.events.truncate(height);
        self.status_detail(expected, prefix_pin, holds)
    }

    pub fn status(&self, expected: Mode, pin: &str) -> Result<AccountStatus> {
        self.status_detail(expected, pin, false)
    }

    pub fn status_with_holds(&self, expected: Mode, pin: &str) -> Result<AccountStatus> {
        self.status_detail(expected, pin, true)
    }

    fn status_detail(&self, expected: Mode, pin: &str, holds: bool) -> Result<AccountStatus> {
        let (book, checkpoint) = self.replay_book(expected)?;
        require(checkpoint.commitment == pin, "replay commitment mismatch")?;
        // Recover the exact predecessor from this pinned history, even if
        // another local directory contains a different branch at height - 1.
        let previous_commitment = if let Some((_, prefix)) = self.events.split_last() {
            let previous = Self {
                version: self.version,
                mode: self.mode,
                binding: self.binding.clone(),
                events: prefix.to_vec(),
            };
            Some(previous.replay(expected)?.commitment)
        } else {
            None
        };
        let mut view = self.status_from_replay(&book, checkpoint, previous_commitment)?;
        if holds {
            let mut rows = Vec::with_capacity(book.holds.len());
            for (id, hold) in book.holds {
                let (phase, request, block) = match hold.phase {
                    Phase::Reserved => ("reserved", None, None),
                    Phase::Queued(req, b) => {
                        let key = if hold.permit.action == Action::ToCore {
                            "queued_to_core"
                        } else {
                            "queued_to_wallet"
                        };
                        (key, Some(req), Some(b))
                    }
                    Phase::Refund(req, b) => ("pending_refund", Some(req), Some(b)),
                    Phase::Returning(req, b) => ("pending_return", Some(req), Some(b)),
                };
                rows.push(ActiveHold {
                    id,
                    action: hold.permit.action,
                    phase,
                    amount_e6: Units(hold.amount),
                    request,
                    phase_block: block.map(|b| b.to_string()),
                });
            }
            view.active_holds_v1 = Some(rows);
        }
        Ok(view)
    }

    fn status_from_replay(
        &self,
        book: &Book,
        checkpoint: Checkpoint,
        previous_commitment: Option<String>,
    ) -> Result<AccountStatus> {
        let mut view = Self::view(
            book,
            checkpoint,
            previous_commitment,
            self.height(),
            self.mode,
        )?;
        // Expose only fills from this exact replay, never a second file read.
        view.transfer_events_v1 = self
            .events
            .iter()
            .filter(|event| {
                matches!(
                    event,
                    Event::Reserve { .. }
                        | Event::RiskReserveV1 { .. }
                        | Event::PortfolioReserveV1 { .. }
                        | Event::PortfolioSplitV1 { .. }
                        | Event::Queue { .. }
                        | Event::CoreResult { .. }
                        | Event::Deliver { .. }
                        | Event::DeliveryLost { .. }
                        | Event::CancelUnsent { .. }
                )
            })
            .cloned()
            .collect();
        view.btc_fills_v1 = self
            .events
            .iter()
            .filter(|event| matches!(event, Event::BtcCrossFillV1 { .. }))
            .cloned()
            .collect();
        view.eth_fills_v1 = self
            .events
            .iter()
            .filter(|event| matches!(event, Event::EthCrossFillV1 { .. }))
            .cloned()
            .collect();
        // Replay forbids another risk reservation while one is still reserved.
        // Revocation alone does not free the hold. Release requires CancelUnsent.
        for (index, event) in self.events.iter().enumerate().rev() {
            if let Event::RiskReserveV1 {
                scenario, permit, ..
            } = event
            {
                if let Some(hold) = book.holds.get(&permit.id) {
                    if matches!(hold.phase, Phase::Reserved) {
                        view.unsent_risk_hold = Some(RiskHoldStatus {
                            id: permit.id.clone(),
                            amount_e6: Units(hold.amount),
                            reserved_at_height: index + 1,
                            scenario_at_reservation: scenario.clone(),
                            position_matches: scenario.position_e8 == book.btc.position.to_string(),
                            revoked: permit.nonce <= book.revoked,
                            expired_at_observed_block: book.block > permit.deadline,
                        });
                    }
                }
                break;
            }
        }
        Ok(view)
    }

    fn view(
        book: &Book,
        checkpoint: Checkpoint,
        previous_commitment: Option<String>,
        height: usize,
        expected: Mode,
    ) -> Result<AccountStatus> {
        let mut view = AccountStatus {
            active_holds_v1: None,
            transfer_events_v1: Vec::new(),
            btc_fills_v1: Vec::new(),
            unsent_risk_hold: None,
            eth_fills_v1: Vec::new(),
            btc_cross_v1: book.btc.status(),
            eth_cross_v1: book.eth.status(),
            previous_commitment,
            height,
            mode: expected,
            checkpoint,
            wallet_balance: Units(book.wallet),
            core_balance: Units(book.core_balance),
            available: Units(book.available),
            core_available: Units(book.core),
            reserved: Units(0),
            queued_to_core: Units(0),
            queued_to_wallet: Units(0),
            pending_refund: Units(0),
            pending_return: Units(0),
            refunded_total: book.refunded.to_string(),
            returned_total: book.returned.to_string(),
        };
        for hold in book.holds.values() {
            let bucket = match hold.phase {
                Phase::Reserved => &mut view.reserved,
                Phase::Queued(..) if hold.permit.action == Action::ToCore => {
                    &mut view.queued_to_core
                }
                Phase::Queued(..) => &mut view.queued_to_wallet,
                Phase::Refund(..) => &mut view.pending_refund,
                Phase::Returning(..) => &mut view.pending_return,
            };
            bucket.0 = add(bucket.0, hold.amount)?;
        }
        Ok(view)
    }

    /// Collect a bounded interval while validating the entire pinned journal.
    /// No partial result escapes if a later event or either pin is invalid.
    pub fn cash_window(
        &self,
        head_pin: &str,
        start: usize,
        start_pin: &str,
    ) -> Result<(&[Event], Vec<AccountStatus>)> {
        self.cash_windows(head_pin, start, start_pin, 1)
    }

    /// Consecutive pages share one immutable target and one full replay.
    pub fn cash_windows(
        &self,
        head_pin: &str,
        start: usize,
        start_pin: &str,
        pages: usize,
    ) -> Result<(&[Event], Vec<AccountStatus>)> {
        require((1..=4).contains(&pages), "invalid cash page count")?;
        require(start <= self.height(), "future checkpoint")?;
        let end = (start + 64 * pages).min(self.height());
        let mut views = Vec::with_capacity(end - start + 1);
        let mut previous = None;
        let (_, head) = self.replay_observing(Mode::Rehearsal, |height, book, domain| {
            if !(start..=end).contains(&height) {
                return Ok(());
            }
            let Checkpoint { proof, commitment } = self.prefix_checkpoint(height, book, domain);
            if height == start {
                require(commitment == start_pin, "opening commitment mismatch")?;
            }
            let parent = previous.replace(commitment.clone());
            views.push(Self::view(
                book,
                Checkpoint { proof, commitment },
                parent,
                height,
                self.mode,
            )?);
            Ok(())
        })?;
        require(head.commitment == head_pin, "history commitment mismatch")?;
        Ok((&self.events[start..end], views))
    }

    fn prefix_checkpoint(&self, height: usize, book: &Book, domain: &str) -> Checkpoint {
        let prefix = Self {
            version: self.version,
            mode: self.mode,
            binding: self.binding.clone(),
            events: self.events[..height].to_vec(),
        };
        let proof = book.proof(&self.binding, domain);
        let commitment = hash(&(domain, &prefix, &proof.root));
        Checkpoint { proof, commitment }
    }

    /// Verify from local genesis without publishing or trusting a supplied snapshot.
    /// replay_observing checks supply before exposing each post-event book.
    pub fn verify_rehearsal_history(
        mut self,
        events: Vec<Event>,
        pins: &[String],
    ) -> std::result::Result<AccountStatus, String> {
        require(self.height() == 0, "requires rehearsal genesis")?;
        require(pins.len() == events.len() + 1, "wrong checkpoint count")?;
        self.events = events;
        let end = self.height();
        let mut previous = None;
        let mut mismatch = None;
        let (book, head) = self
            .replay_observing(Mode::Rehearsal, |height, book, domain| {
                // The executor computes the last commitment on the full State below.
                if height < end {
                    let point = self.prefix_checkpoint(height, book, domain);
                    if point.commitment != pins[height] {
                        mismatch = Some(height);
                        return Err("checkpoint mismatch");
                    }
                    previous = Some(point.commitment);
                }
                Ok(())
            })
            .map_err(|reason| match mismatch {
                Some(height) => format!("{reason} at {height}"),
                None => reason.to_owned(),
            })?;
        if head.commitment != pins[end] {
            return Err(format!("checkpoint mismatch at {end}"));
        }
        self.status_from_replay(&book, head, previous)
            .map_err(str::to_owned)
    }

    fn replay_book(&self, expected: Mode) -> Result<(Book, Checkpoint)> {
        self.replay_observing(expected, |_, _, _| Ok(()))
    }

    fn replay_observing(
        &self,
        expected: Mode,
        mut observe: impl FnMut(usize, &Book, &str) -> Result<()>,
    ) -> Result<(Book, Checkpoint)> {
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
        observe(0, &book, domain)?;
        for (height, event) in self.events.iter().enumerate() {
            if matches!(
                event,
                Event::RiskReserveV1 { .. } | Event::PortfolioReserveV1 { .. }
            ) {
                let prefix = Self {
                    version: self.version,
                    mode: expected,
                    binding: self.binding.clone(),
                    events: self.events[..height].to_vec(),
                };
                let proof = book.proof(&self.binding, domain);
                let commitment = hash(&(domain, &prefix, &proof.root));
                let view = Self::view(
                    &book,
                    Checkpoint { proof, commitment },
                    None,
                    height,
                    expected,
                )?;
                let (permit, block, amount) = match event {
                    Event::RiskReserveV1 {
                        scenario,
                        permit,
                        block,
                        amount,
                    } => {
                        require(!book.btc.fills.is_empty(), "missing fill history")?;
                        view.validate_risk_reserve(scenario.clone(), permit, *amount)?;
                        (permit, *block, *amount)
                    }
                    Event::PortfolioReserveV1 {
                        scenario,
                        permit,
                        block,
                        allocation,
                    } => {
                        let (_, expected) = view.portfolio_hold(scenario, permit)?;
                        require(expected == *allocation, "portfolio allocation mismatch")?;
                        (permit, *block, expected.total)
                    }
                    _ => unreachable!(),
                };
                book.observe(block)?;
                book.reserve(&self.binding, permit, amount)?;
            } else if let Event::PortfolioSplitV1 {
                id,
                receipt,
                nonce_invalidated,
                wallet,
                legs,
            } = event
            {
                // The parent must have passed the original pinned allocation check.
                // This private replay publishes neither an intermediate release nor
                // a subset of the replacement holds if any child fails.
                let (scenario, allocation) = self.events[..height]
                    .iter()
                    .find_map(|e| match e {
                        Event::PortfolioReserveV1 {
                            permit,
                            scenario,
                            allocation,
                            ..
                        } if permit.id == *id => Some((scenario, allocation)),
                        _ => None,
                    })
                    .ok_or("unknown portfolio reservation")?;
                book.apply(
                    &self.binding,
                    &Event::CancelUnsent {
                        id: id.clone(),
                        receipt: receipt.clone(),
                        nonce_invalidated: *nonce_invalidated,
                        wallet: wallet.clone(),
                    },
                )?;
                book.reserve_portfolio_legs(&self.binding, scenario, allocation, legs)?;
            } else {
                book.apply(&self.binding, event)?;
            }
            book.check_supply()?;
            observe(height + 1, &book, domain)?;
        }
        let proof = book.proof(&self.binding, domain);
        let commitment = hash(&(domain, self, &proof.root));
        Ok((book, Checkpoint { proof, commitment }))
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
