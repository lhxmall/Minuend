English | [简体中文](README.zh-CN.md)

> **USDC V2 development checkpoint (not production):** [current scope and release gates](docs/USDC-V2-STATUS.md), [documentation index](docs/README.md), [unified account design](UNIFIED-ACCOUNT.md). Legacy phase-one protocol remains separate; no external funds or finalization are enabled in the experimental V2 path.

# Coalesce — a unified-account chain settling to Obyte

Coalesce was previously called Minuend. Existing commands, crate names and protocol identifiers such as `minuend-watch` and `minuend-v2` remain unchanged.

> [Run the HL and Lighter walkthrough](tools/ua/README.md#从空目录跑通双场所组合预留和回款) on separate persistent V2 ledgers with simulated inputs. [Local nodes](tools/ua/README.md#同时跟随演练资金与签名策略) replay custody and signed policy histories independently over loopback. Policy sync cannot move funds. The phase-one chain described below still uses Obyte base and lending.

> **Primary repository: [lhxmall/coalesce](https://github.com/lhxmall/coalesce)** on GitHub. Use GitHub for issues, pull requests and CI. The historical Radicle mirror is retained as a reference.
> Clone: `git clone --recurse-submodules https://github.com/lhxmall/coalesce.git`

Coalesce is a research implementation of a **unified-account chain**: an
optimistic DAG sidechain where every account holds many assets in one
balance sheet — deposits from Obyte, assets issued on the chain itself,
loans from lending pools and positions held at external venues
(Hyperliquid, Lighter) reported by bonded executors — and one health
number decides what the account may do. Periodic state roots settle to the
[Obyte](https://obyte.org) ledger through autonomous agents (AAs);
withdrawals are **proof-gated** against a finalized root, and any wrong
state transition can be proven on Obyte with a **one-shot predicate** that
slashes the operator and reopens the height.

There is no native order book any more (it was removed in the unified-
account refactor): trading happens at external venues through signed
intents, and an order book can come back later as a contract.

> **Status: research code, not deployed.** Workspace tests green; devnet
> E2E covers submit → fraud predicates → finalize → proof withdrawal for
> every predicate family. Fund nothing before an AA audit and an
> independent watcher.

```
cargo test --workspace                           # all green
cd obyte-local && node aa_plan.js --check        # resolve every AA address (needs vendor/aa-testkit)
cd obyte-local && node test_settlement_aa.js     # rollup + dispute lifecycle (Linux)
cd obyte-local && node test_vault_withdraw_aa.js # vault: multi-asset, native mirrors
cd obyte-local && node test_dispute_risk_aa.js   # risk predicates F1–F6
cd obyte-local && node deploy_mainnet.js         # deploy all 28 AAs (needs MINUEND_DEPLOY_MNEMONIC, PERP_ASSET_ID)
```

## Architecture

```
                    ┌──────────────────────────────────────────────────┐
 users (ed25519)    │              SIDECHAIN (Rust)                    │
 ── AssetDeposit ──►│  DAG (units, ≤2 parents) → deterministic order   │
 ── AssetWithdraw ─►│   ├─ asset registry (Obyte base, PERP, natives)  │
 ── Transfer ──────►│   ├─ multi-asset accounts (≤16 assets each)      │
 ── Borrow/Repay ──►│   ├─ lending pools (fixed rate, credit lines)    │
 ── SubmitIntent ──►│   ├─ executors + venue reports (HL / Lighter)    │
 ── IssueAsset ────►│   ├─ health = Σ bal·px·weight − debt − venue gap │
 executors ────────►│   ├─ liquidation + end-of-height triggers        │
 oracles ──────────►│   └─ bonded per-asset price oracle, governance   │
                    │  every height: checkpoint {state_root, aa_forest,│
                    │   wit/trace/units/ops/counts roots}              │
                    └──────────────────┬───────────────────────────────┘
                                       │ temp_data (frames) + submit
                                       ▼
                    ┌──────────────────────────────────────────────────┐
                    │ OBYTE SETTLEMENT (Oscript, CHAIN_ID=minuend-v2)  │
                    │ rollup   submit / finalize / verdict / pool      │
                    │ dispute  deposit, withdraw, reject predicates    │
                    │ risk     F1–F6 + frame rules (children: supply,  │
                    │          borrow, repay, lpin, lpout, venue,      │
                    │          vpost, vpos, frame, fend, eval, eint,   │
                    │          pflow, pfchain, pfsum, liq, liqx,       │
                    │          liqp, liqs, bond, liqv, liqm,           │
                    │          health, hbal, hloan)                    │
                    │ vault    custody: deposit / proof-gated withdraw │
                    │          / Obyte mirrors of native assets        │
                    └──────────────────────────────────────────────────┘
```

### Workspace crates

| Crate | Role |
|---|---|
| `minuend-types` | Constants, ids (`AccountId = sha256(pubkey)`), fixed-point math, `AssetId` and the asset registry types |
| `minuend-account` | Multi-asset account: balances per asset (≤16), cumulative withdrawn per asset |
| `minuend-state` | `ChainState`: accounts, registry, oracle, lending, venues, triggers, issuance; byte-level Merkle `state_root`, hex-domain `aa_forest`, witness tree |
| `minuend-dag` | Unit DAG, strict ed25519 verification, orphan buffer with salted eviction, deterministic linearization; the `Op` enum and its canonical encoding |
| `minuend-exec` | The engine: ingest → apply → events; intake validation for every op; end-of-height hooks |
| `minuend-settle` | Batches and checkpoints, `validate_against` replay, deposit-evidence verification, ops descriptors, temp_data framing |
| `minuend-gossip` | WantUnits/HaveUnits orphan sync between operators (P2P only, never consensus) |
| `minuend-watch` | Independent watcher: replays posted heights and builds predicate proofs (`prove.rs`, `prove_risk.rs`, `prove_health.rs`) |

## How it works

### 1. One DAG, one total order

Every action is a signed **unit** with up to 2 parents. The engine executes
ready units in ascending `unit_id` order — a deterministic total order every
replica reproduces without consensus traffic. Units with unknown parents are
buffered (cap 4096, salted eviction rotating per epoch) and recovered with
WantUnits gossip. Signatures use ed25519 `verify_strict`; every op binds its
owner's key (executors sign venue reports, liquidators sign liquidations).

### 2. Assets and accounts

The **asset registry** (`AssetInfo`: symbol, decimals, issuer, cap,
mintable, haircut, collateral flag, origin) starts with `0` = Obyte base
(collateral) and `1` = PERP (governance, no collateral value). Anyone can
`IssueAsset` a **native** asset (cap ≤ 26 digits, optionally mintable) and
`Transfer` any asset between accounts. Native assets have no collateral
value until governance gives them a haircut (no external price or depth
yet).

An account holds up to 16 assets. `AssetDeposit` credits a vault-held asset
backed by an Obyte payment (the batch carries the full Obyte joint as
evidence and every watcher re-checks it); `AssetWithdraw` debits the
balance and raises that asset's cumulative withdrawn total `W`, which the
vault pays against. Native assets travel to Obyte as **mirrors**: the vault
defines one Obyte asset per native id and issues it on withdrawal; sent
back, the mirror is credited and destroyed.

### 3. Health

```
health = Σ positive balance × price × collateral weight
       − Σ negative balances at full price
       − Σ loans (principal + accrued interest) at full price
       − Σ venue gaps  max(0, maintenance margin − venue equity)
```

Prices come from a **bonded per-asset oracle** (50 000 PERP stake, banded
median, TWAP, mark moving at most 10% per height towards the median,
deviation-streak slashing). Unpriced debt makes an account unhealthy.
Withdrawals, borrows, pool deposits and transfers must leave the account
healthy.

### 4. Lending, venues, triggers, liquidation

- **Lending pools** (one per asset): a manager opens the pool at a fixed
  per-height rate and sets credit lines; LPs deposit for shares; borrowers
  draw within their line (≤4 loans per account); interest accrues into the
  principal whenever the loan is touched.
- **Executors and venues**: an executor bonds ≥1000 USD of asset 0, users
  sign intents (venue, market, side, quantity, limit, executor), and the
  executor reports fills plus the venue account's equity and maintenance
  margin. A report must cite a live intent, stay within the unfilled
  quantity and respect the limit.
- **Triggers**: each end of height nets every unhealthy borrower's loans
  against its own balances (all borrowers, every height, so F5 needs no
  reported counts) and, first, fires the user triggers of every at-risk
  account (a loan or a venue account), each account's triggers judged on
  its ratio in the last unit's post state, so "should (not) have fired"
  is one health walk (`health` mode `trig`). Users can register up to 4
  triggers (repay or reduce a venue position when the health ratio drops
  below a threshold).
- **Liquidate**: anyone may liquidate an unhealthy account; netting first
  (1% reward), else the liquidator repays and takes collateral at oracle
  price plus 5%.

### 5. Settlement: roots and commitments

Every height produces a `Checkpoint`: `state_root` (byte-level Merkle tree
over all consensus state), the 16-shard hex-domain `aa_forest` the vault
folds withdrawal proofs against (`leaf = sha256("bal:" + address + ":" +
asset + ":" + balance + ":" + W)`), and the predicate commitments:
`wit_root` (the witness tree of every unit's pre/post leaves — `bal:`,
`sup:`, `pool:`, `loan:`, `lp:`, `int:`, `ven:`, `px:`, `ast:`, `trg:` …),
`trace_root`, `units_root`, `ops_root` (one descriptor per unit: `d:`, `w:`,
`t:`, `ia:`, `mi:`, `b:`, `r:`, `pd:`, `pw:`, `vr:` …; a rejected op is
always `R:<unit>`) and `counts_root`. `Batch::validate_against` replays the
posted units through a fresh engine, re-verifies deposit evidence, and
compares every root — any replica can audit the operator.

### 6. Settlement AAs

Seventeen AAs, all resolved and posted by `obyte-local/aa_plan.js`:

1. **rollup** — standing pool (≥1000 GBYTE); `submit` posts height `h ==
   last_submitted + 1` with its roots; a live height cannot be resubmitted;
   after 3600 s without a verdict anyone may `finalize` (race reward);
   `escape_finalize` after 7 days of stall. A proven fraud slashes 5e11
   bytes off the operator's pool and reopens the height.
2. **dispute** (slot 1) — deposit, withdraw (balance and `W`) and `reject`
   predicates. P-omit is disabled.
3. **risk** (slot 2) with children — F1 transfer, F2 over-issuance
   (`supply`), F3 lending bookkeeping (`borrow`, `repay`, `lpin`, `lpout`),
   F4 health/haircut and F5 missed liquidation (`health`, a multi-trigger
   walk over the account's rows via `hbal`/`hloan`), F6 venue report vs the
   signed intent (`venue`), the report's post state (`vpost`) and the
   takeover rule and position row (`vpos`), and the frame rules: a row
   an op step may not change (`frame`: each descriptor names the row keys
   it may touch) or the end-of-height step may not change (`fend`: stats,
   pools, shrinking loans, fired triggers, due bond releases, reduce
   intents, the balances those explain), and the end-of-height values
   (`eval`: each account/asset balance and loan — W unchanged, every unit
   off the loan, interest settled to h, came out of the own balance, bond
   releases add exactly the bond; `eint`: pools keep shares/rate/manager
   and never lose cash, a reduce intent is exactly its trigger's). All large numbers are compared as strings in 13-digit or
   7-digit chunks (Oscript numbers carry 15 significant digits).
4. **vault** — custody only, no owner key: deposits of table assets
   (`{deposit:1, asset}`), proof-gated withdrawals (`amount + wd_ ≤ W`),
   `define_mirror` for native assets.

No in-place upgrade exists: a new deployment means withdrawing against a
finalized root and depositing into the new one.

## Repository layout

```
crates/                         Rust workspace (8 crates, table above)
obyte-local/
  agents/minuend_rollup.aa      assertion chain, pool, finalize, verdicts
  agents/minuend_dispute.aa     deposit / withdraw / reject predicates
  agents/minuend_dispute_risk.aa  F1, F6 + router for the risk children
  agents/minuend_dispute_*.aa   supply, borrow, repay, lpin, lpout, venue, vpost, vpos, frame, fend, eval, eint, pflow, pfchain, pfsum, liq, liqx, liqp, liqs, bond, liqv, liqm, health, hbal, hloan
  agents/minuend_vault.aa       custody + native mirrors
  aa_plan.js                    which AA hardcodes which address
  deploy_mainnet.js / deploy_testnet.js  deploy all AAs and bind both dispute slots
  test_*.js                     devnet E2E (aa-testkit)
  post_batch.js / post_challenge.js  local poster / challenge drills
docs/PROTOCOL.md / MECHANISMS.md / ROLLUP-UPGRADE.md
```

## Build prerequisites

- Rust ≥ 1.85 (`rustup`), Node.js ≥ 20 for `obyte-local`.
- The vendored aa-testkit needs native `rocksdb`/`sqlite3` (on Windows:
  Visual Studio Build Tools, "Desktop development with C++").

## Limitations

1. **External venue positions are not provable on Obyte.** A report that
   contradicts the signed intent is fraud (F6), but whether the venue
   position really exists cannot be checked from Obyte; that check belongs
   to a future HyperEVM lock contract.
2. **Oracle prices are trusted inputs.** Predicates check that the signed
   price was used, not that it was right; a colluding bond majority can
   bias the median between slashes.
3. **Executor state in F6.** F6 judges a report against its intent
   (`venue`), the step's post state (`vpost`: executor still bonded,
   intent `filled` advanced, venue row equity/mm) and the takeover rule and
   position row (`vpos`, which also judges the per-account caps: a new
   venue account past 4, a new position past 16).
4. **AA budgets.** Every AA must keep 150 of its 2000 ops spare
   (`tools/check_aa_complexity.js` exits 3 otherwise).
5. **Order is UnitId-lexicographic**, hence grindable; orphan eviction can
   briefly differ between replicas until DA replay converges them.
6. **No audit, no production watcher.** `post_challenge.js` is a local
   aa-testkit CLI; `temp_data` bodies vanish after 24 h.
7. **Frame rules judge which rows change, not every amount.** A step
   that rewrites a row its op does not name (a third account's balance,
   another asset's price) is fraud (`frame`, `fend`); end-of-height
   amounts are judged per account/asset (`eval`) and per pool / reduce
   intent (`eint`). A pool's cash and lent TOTALS are a chain of one-shot
   checks: the end-of-height step commits one `pf:{x}:{a}:{d0}:{d1}:{paid}:
   {S0}:{S1}:{SP}` row per loan it changed, with running sums in leaf
   order (`pflow`: the row is its loan's real change; `pfchain`: the sums
   add up; `pfsum`: the last row matches the pool, no changed loan lacks a
   row). How much a repay trigger moved versus netting within one loan is
   not separated (whether a user trigger should have fired is judged:
   `health` mode `trig`). An op-step liquidation (`L:`) is judged for its
   loan and pool books (`liq`), the netting debit and reward (`liqx`,
   `liqp`) and the purchase's payment and 1:1 transfer of the seized units
   (`liqp`, `liqs`), the exact number of units the oracle prices give in a
   purchase (`liqv` + `liqm`, H20) and whether the target was unhealthy before the
   op (`health` mode `liq`, H18).
   Governance proposals are witness rows (`gp:{id}:{asset}:{key}:{value}`,
   `npi:`): a finalize may only change its proposal's `ast:` row, to the
   weight the proposal sets; whether the vote passed (tallies are not
   leaves) is not judged.

## License

MIT
