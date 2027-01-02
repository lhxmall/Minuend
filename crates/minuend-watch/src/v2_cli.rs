use anyhow::{anyhow, bail, ensure, Result};
use minuend_state::v2::{Event, Mode, State};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

const TAIL: &str = "minuend/usdc/rehearsal-tail/v1";
const HISTORY: &str = "minuend/usdc/rehearsal-events/v1";

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct History {
    domain: String,
    events: Vec<minuend_state::v2::Event>,
}

const MAX: u64 = 8 << 20;

fn read(input: impl Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input.take(MAX + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= MAX, "oversized state");
    Ok(bytes)
}

// Publish a complete immutable snapshot. A second writer at this height loses.
fn publish(dir: &Path, height: usize, state: &impl serde::Serialize) -> Result<()> {
    let data = serde_json::to_vec(state)?;
    ensure!(data.len() as u64 <= MAX, "oversized state");
    let tmp = dir.join(format!(".pending-{}", std::process::id()));
    let mut file = File::create_new(&tmp)?;
    let result = (|| -> Result<()> {
        file.write_all(&data)?;
        file.sync_all()?;
        fs::hard_link(&tmp, dir.join(format!("{height}.json")))?;
        File::open(dir)?.sync_all()?;
        Ok(())
    })();
    let _ = fs::remove_file(tmp);
    result
}

pub fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(2).collect();
    ensure!(
        args.len() >= 3,
        "v2 cash-window|cash-page|export-tail|import-tail|catch-up-history|export-history|verify-history|import-history|init|init-bound|init-user|apply-user|draft|apply|status|status-holds|status-at|status-holds-at|risk|portfolio-risk|plan-portfolio|plan-risk|reserve-portfolio|reserve-risk|replay|review-dag|apply-dag signed|guarded|rehearsal DIR [HEIGHT PIN]\nreserve-risk|reserve-portfolio rehearsal DIR HEIGHT PIN PREVIEW < request.json\nrevoke-through rehearsal DIR HEIGHT PIN NONCE BLOCK\nsplit-portfolio rehearsal DIR HEIGHT PIN ID --nonce-invalidated BEFORE_E6 AFTER_E6 < split.json\ncancel-unsent rehearsal DIR HEIGHT PIN ID --nonce-invalidated BEFORE_E6 AFTER_E6 < receipt.json\nreserve-withdrawal rehearsal DIR HEIGHT PIN BLOCK AMOUNT_E6 < permit.json\nsimulate-funding rehearsal DIR HEIGHT PIN AMOUNT_E6 BEFORE_E6 AFTER_E6 < receipt.json\ncore-result rehearsal DIR HEIGHT PIN ID REQUEST BLOCK executed|rejected_final ACCEPTED_E6 FEE_E6 CORE_BEFORE_E6 CORE_AFTER_E6 [SCHEDULED_TX]\nqueue rehearsal DIR HEIGHT PIN ID REQUEST BEFORE_E6 AFTER_E6 < receipt.json\ndeliver rehearsal DIR HEIGHT PIN ID REQUEST AMOUNT_E6 BEFORE_E6 AFTER_E6 < receipt.json\nrecord-fill rehearsal DIR HEIGHT PIN BTC|ETH ID BLOCK buy|sell regular|reduce-only START_E8 SIZE_E8 PRICE_E6 FEE_E6 < binding.json"
    );
    if args[1] == "signed" {
        return signed(&args);
    }
    let mode = match args[1].as_str() {
        "guarded" => Mode::Guarded,
        "rehearsal" => Mode::Rehearsal,
        _ => bail!("unknown mode"),
    };
    minuend_exec::runtime::require_usdc_store(Path::new(&args[2]))?;
    let dir = Path::new(&args[2]).join("usdc-v2").join(&args[1]);
    let err = |reason: &'static str| anyhow!(reason);
    let checkpoint = match (args[0].as_str(), args.len()) {
        ("init", 3) => {
            let binding = serde_json::from_slice(&read(std::io::stdin())?)?;
            let state = State::genesis(mode, binding).map_err(err)?;
            let checkpoint = state.replay(mode).map_err(err)?;
            fs::create_dir_all(&dir)?;
            publish(&dir, state.height(), &state)?;
            checkpoint
        }
        ("revoke-through" | "reserve-withdrawal", 7)
        | ("cancel-unsent" | "split-portfolio" | "queue", 9)
        | ("deliver", 10)
        | ("simulate-funding", 8)
        | ("core-result", 13 | 14)
        | ("record-fill", 14)
        | ("reserve-risk" | "reserve-portfolio", 6)
        | ("status-at" | "status-holds-at", 7)
        | ("cash-window", 7 | 8)
        | ("export-tail" | "cash-page", 6)
        | (
            "apply" | "replay" | "status" | "status-holds" | "risk" | "portfolio-risk"
            | "plan-portfolio" | "plan-risk" | "export-history" | "verify-history"
            | "import-history" | "catch-up-history" | "import-tail",
            5,
        ) => {
            let catch_up = args[0] == "catch-up-history";
            let import_tail = args[0] == "import-tail";
            let height: usize = if catch_up || import_tail {
                0
            } else {
                args[3].parse()?
            };
            let bytes = read(File::open(dir.join(format!("{height}.json")))?)?;
            let state: State = serde_json::from_slice(&bytes)?;
            ensure!(
                state.height() == height && serde_json::to_vec(&state)? == bytes,
                "bad snapshot"
            );
            if args[0] == "cash-window" {
                ensure!(mode == Mode::Rehearsal, "rehearsal only");
                let pages = args
                    .get(7)
                    .map(|n| n.parse::<usize>())
                    .transpose()?
                    .unwrap_or(1);
                let page = state
                    .cash_windows(&args[4], args[5].parse()?, &args[6], pages)
                    .map_err(err)?;
                println!("{}", serde_json::to_string(&page)?);
                return Ok(());
            }
            if args[0] == "cash-page" {
                ensure!(mode == Mode::Rehearsal, "rehearsal only");
                let page = state
                    .rehearsal_page(&args[4], args[5].parse()?)
                    .map_err(err)?;
                println!("{}", serde_json::to_string(&page)?);
                return Ok(());
            }
            if matches!(args[0].as_str(), "export-history" | "export-tail") {
                ensure!(mode == Mode::Rehearsal, "rehearsal only");
                let (domain, start) = if args[0] == "export-tail" {
                    (TAIL, args[5].parse::<usize>()?)
                } else {
                    (HISTORY, 0)
                };
                ensure!(start <= height, "invalid history start");
                let history = History {
                    domain: domain.into(),
                    events: state.rehearsal_events(&args[4]).map_err(err)?[start..].to_vec(),
                };
                let data = serde_json::to_vec(&history)?;
                ensure!(data.len() as u64 <= MAX, "oversized history");
                std::io::stdout().write_all(&data)?;
                return Ok(());
            }
            if catch_up
                || import_tail
                || matches!(args[0].as_str(), "verify-history" | "import-history")
            {
                ensure!(
                    mode == Mode::Rehearsal && height == 0,
                    "requires rehearsal genesis"
                );
                let pins: Vec<String> = serde_json::from_slice(&read(File::open(&args[4])?)?)?;
                let history: History = if import_tail {
                    let start: usize = args[3].parse()?;
                    ensure!(start < pins.len(), "missing start commitment");
                    let tail: History = serde_json::from_slice(&read(std::io::stdin())?)?;
                    ensure!(tail.domain == TAIL, "wrong rehearsal tail domain");
                    ensure!(
                        tail.events.len() == pins.len() - start - 1,
                        "wrong tail length"
                    );
                    let prefix: State = serde_json::from_slice(&read(File::open(
                        dir.join(format!("{start}.json")),
                    )?)?)?;
                    ensure!(prefix.height() == start, "wrong prefix height");
                    let mut events = prefix.rehearsal_events(&pins[start]).map_err(err)?.to_vec();
                    events.extend(tail.events);
                    History {
                        domain: HISTORY.into(),
                        events,
                    }
                } else if catch_up {
                    // Only the independently supplied pins choose a target. If present,
                    // validate our entire prefix without opening the source at all.
                    let target = pins
                        .len()
                        .checked_sub(1)
                        .ok_or_else(|| anyhow!("missing pins"))?;
                    let name = format!("{target}.json");
                    let mut path = dir.join(&name);
                    if !path.try_exists()? {
                        let source = Path::new(&args[3]);
                        minuend_exec::runtime::require_usdc_store(source)?;
                        path = source.join("usdc-v2/rehearsal").join(name);
                    }
                    let data = read(File::open(path)?)?;
                    let snapshot: State = serde_json::from_slice(&data)?;
                    ensure!(
                        snapshot.height() == target && serde_json::to_vec(&snapshot)? == data,
                        "bad history snapshot"
                    );
                    History {
                        domain: HISTORY.into(),
                        events: snapshot
                            .rehearsal_events(&pins[target])
                            .map_err(err)?
                            .to_vec(),
                    }
                } else {
                    serde_json::from_slice(&read(std::io::stdin())?)?
                };
                ensure!(history.domain == HISTORY, "wrong history domain");
                ensure!(
                    pins.len() == history.events.len() + 1,
                    "wrong checkpoint count"
                );
                if args[0] == "verify-history" {
                    let view = state
                        .verify_rehearsal_history(history.events, &pins)
                        .map_err(anyhow::Error::msg)?;
                    println!("{}", serde_json::to_string(&view)?);
                    return Ok(());
                }
                // Preflight all transitions and the exact local prefix before publishing.
                let importing = catch_up || import_tail || args[0] == "import-history";
                let mut retained = 0;
                let mut retained_bytes = bytes;
                let mut cursor = state;
                for (i, event) in history.events.iter().enumerate() {
                    let (next, head) =
                        minuend_exec::v2::execute(cursor, mode, &pins[i], Some(event.clone()))
                            .map_err(err)?;
                    ensure!(
                        head.commitment == pins[i + 1],
                        "checkpoint mismatch at {}",
                        i + 1
                    );
                    if importing {
                        let path = dir.join(format!("{}.json", i + 1));
                        let data = serde_json::to_vec(&next)?;
                        ensure!(data.len() as u64 <= MAX, "oversized snapshot");
                        if path.try_exists()? {
                            ensure!(retained == i, "non-contiguous rehearsal history");
                            ensure!(read(File::open(path)?)? == data, "local history mismatch");
                            retained_bytes = data;
                            retained += 1;
                        }
                    }
                    cursor = next;
                }
                let view = cursor.status(mode, &pins[cursor.height()]).map_err(err)?;
                if importing && retained < cursor.height() {
                    // Resume from the exact bytes just recomputed and compared with
                    // the immutable local prefix. Only the missing suffix is published.
                    let mut local: State = serde_json::from_slice(&retained_bytes)?;
                    for (i, event) in history.events.into_iter().enumerate().skip(retained) {
                        let (next, head) =
                            minuend_exec::v2::execute(local, mode, &pins[i], Some(event))
                                .map_err(err)?;
                        ensure!(head.commitment == pins[i + 1], "history changed");
                        publish(&dir, i + 1, &next)?;
                        local = next;
                    }
                }
                if catch_up || import_tail {
                    let report = serde_json::json!({
                        "mode": "rehearsal", "start": retained, "end": cursor.height(),
                        "written": cursor.height() - retained, "commitment": pins[cursor.height()],
                        "settlement_eligible": false
                    });
                    println!("{report}");
                    return Ok(());
                }
                println!("{}", serde_json::to_string(&view)?);
                return Ok(());
            }
            if matches!(
                args[0].as_str(),
                "plan-portfolio" | "plan-risk" | "reserve-portfolio" | "reserve-risk"
            ) {
                ensure!(mode == Mode::Rehearsal, "rehearsal only");
                let request = read(std::io::stdin())?;
                let plan = if args[0].ends_with("-portfolio") {
                    state.plan_portfolio(&args[4], serde_json::from_slice(&request)?)
                } else {
                    state.plan_risk(&args[4], serde_json::from_slice(&request)?)
                }
                .map_err(err)?;
                if args[0].starts_with("plan-") {
                    println!("{plan}");
                    return Ok(());
                }
                // The planner consumes its snapshot. Execute the derived event on the
                // exact same bytes and compare both results before publishing once.
                ensure!(!plan["event"].is_null(), "no local reservation");
                ensure!(
                    plan["preview_commitment"].as_str() == Some(args[5].as_str()),
                    "reservation preview mismatch"
                );
                let event = serde_json::from_value(plan["event"].clone())?;
                let (next, checkpoint) = minuend_exec::v2::execute(
                    serde_json::from_slice(&bytes)?,
                    mode,
                    &args[4],
                    Some(event),
                )
                .map_err(err)?;
                ensure!(
                    checkpoint.commitment == args[5],
                    "reservation result mismatch"
                );
                publish(&dir, next.height(), &next)?;
                println!("{}", serde_json::to_string(&checkpoint)?);
                return Ok(());
            }
            if args[0] == "portfolio-risk" {
                ensure!(mode == Mode::Rehearsal, "rehearsal only");
                let view = state.status(mode, &args[4]).map_err(err)?;
                let scenario = serde_json::from_slice(&read(std::io::stdin())?)?;
                println!("{}", view.portfolio_risk(scenario).map_err(err)?);
                return Ok(());
            }
            if args[0] == "risk" {
                let view = state.status(mode, &args[4]).map_err(err)?;
                let scenario = serde_json::from_slice(&read(std::io::stdin())?)?;
                println!("{}", view.btc_cross_risk(scenario).map_err(err)?);
                return Ok(());
            }
            if matches!(args[0].as_str(), "status-at" | "status-holds-at") {
                let view = state
                    .status_at_detail(
                        mode,
                        &args[4],
                        args[5].parse()?,
                        &args[6],
                        args[0] == "status-holds-at",
                    )
                    .map_err(err)?;
                println!("{}", serde_json::to_string(&view)?);
                return Ok(());
            }
            if args[0] == "status-holds" {
                let view = state.status_with_holds(mode, &args[4]).map_err(err)?;
                println!("{}", serde_json::to_string(&view)?);
                return Ok(());
            }
            if args[0] == "status" {
                let view = state.status(mode, &args[4]).map_err(err)?;
                println!("{}", serde_json::to_string(&view)?);
                return Ok(());
            }
            // Keep revocation and release separate. Revocation can affect several
            // permits and must never be inferred from one reservation ID.
            let event = match args[0].as_str() {
                "record-fill" => {
                    ensure!(mode == Mode::Rehearsal, "rehearsal only");
                    let op = match args[5].as_str() {
                        "BTC" => "btc_cross_fill_v1",
                        "ETH" => "eth_cross_fill_v1",
                        _ => bail!("expected BTC or ETH"),
                    };
                    let block: u64 = args[7].parse()?;
                    ensure!(block.to_string() == args[7], "expected canonical block");
                    let buy = match args[8].as_str() {
                        "buy" => true,
                        "sell" => false,
                        _ => bail!("expected buy or sell"),
                    };
                    let reduce_only = match args[9].as_str() {
                        "regular" => false,
                        "reduce-only" => true,
                        _ => bail!("expected regular or reduce-only"),
                    };
                    // Require the independent fixture scope and starting position.
                    // Keep amounts as strings for the existing Event decoder.
                    let binding: minuend_state::v2::Binding =
                        serde_json::from_slice(&read(std::io::stdin())?)?;
                    Some(serde_json::from_value(serde_json::json!({
                        "op": op, "binding": binding, "fill_id": args[6], "block": block,
                        "buy": buy, "reduce_only": reduce_only, "start_e8": args[10],
                        "size_e8": args[11], "price_e6": args[12], "fee_e6": args[13],
                    }))?)
                }
                "simulate-funding" => {
                    ensure!(mode == Mode::Rehearsal, "rehearsal only");
                    Some(Event::SimulateFunding {
                        receipt: serde_json::from_slice(&read(std::io::stdin())?)?,
                        amount: args[5].clone().try_into().map_err(err)?,
                        wallet: serde_json::from_value(serde_json::json!({
                            "before": args[6], "after": args[7]
                        }))?,
                    })
                }
                "core-result" => {
                    ensure!(mode == Mode::Rehearsal, "rehearsal only");
                    let block: u64 = args[7].parse()?;
                    ensure!(block.to_string() == args[7], "expected canonical block");
                    // The fixture supplies the observed delta and scheduled transaction.
                    // Never infer either from the outstanding request.
                    Some(Event::CoreResult {
                        id: args[5].clone(),
                        request: args[6].clone(),
                        block,
                        outcome: serde_json::from_value(serde_json::Value::String(
                            args[8].clone(),
                        ))?,
                        accepted: args[9].clone().try_into().map_err(err)?,
                        fee: args[10].clone().try_into().map_err(err)?,
                        core: serde_json::from_value(serde_json::json!({
                            "before": args[11], "after": args[12]
                        }))?,
                        scheduled_tx: args.get(13).cloned(),
                    })
                }
                "reserve-withdrawal" => {
                    ensure!(mode == Mode::Rehearsal, "rehearsal only");
                    let block: u64 = args[5].parse()?;
                    ensure!(block.to_string() == args[5], "expected canonical block");
                    let permit: minuend_state::v2::Permit =
                        serde_json::from_slice(&read(std::io::stdin())?)?;
                    ensure!(
                        permit.action == minuend_state::v2::Action::ToWallet,
                        "expected to_wallet permit"
                    );
                    Some(Event::Reserve {
                        permit,
                        amount: args[6].clone().try_into().map_err(err)?,
                        block,
                    })
                }
                "revoke-through" => {
                    ensure!(mode == Mode::Rehearsal, "rehearsal only");
                    let nonce: u64 = args[5].parse()?;
                    let block: u64 = args[6].parse()?;
                    ensure!(
                        nonce.to_string() == args[5] && block.to_string() == args[6],
                        "expected canonical nonce and block"
                    );
                    Some(Event::RevokeThrough { nonce, block })
                }
                // Keep the observed request, amount and wallet delta independent
                // of the pending hold. The executor must reconcile all of them.
                "queue" => {
                    ensure!(mode == Mode::Rehearsal, "rehearsal only");
                    Some(Event::Queue {
                        id: args[5].clone(),
                        request: args[6].clone(),
                        wallet: serde_json::from_value(serde_json::json!({
                            "before": args[7], "after": args[8]
                        }))?,
                        receipt: serde_json::from_slice(&read(std::io::stdin())?)?,
                    })
                }
                "deliver" => {
                    ensure!(mode == Mode::Rehearsal, "rehearsal only");
                    Some(Event::Deliver {
                        id: args[5].clone(),
                        request: args[6].clone(),
                        amount: args[7].clone().try_into().map_err(err)?,
                        wallet: serde_json::from_value(serde_json::json!({
                            "before": args[8], "after": args[9]
                        }))?,
                        receipt: serde_json::from_slice(&read(std::io::stdin())?)?,
                    })
                }
                "split-portfolio" => {
                    ensure!(mode == Mode::Rehearsal, "rehearsal only");
                    ensure!(
                        args[6] == "--nonce-invalidated",
                        "confirm simulated invalidation"
                    );
                    // Decode the original receipt and child permits without inferring
                    // authorizations or amounts from the parent reservation.
                    #[derive(serde::Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct SplitInput<R, L> {
                        receipt: R,
                        legs: Vec<L>,
                    }
                    let SplitInput { receipt, legs } =
                        serde_json::from_slice(&read(std::io::stdin())?)?;
                    Some(Event::PortfolioSplitV1 {
                        id: args[5].clone(),
                        receipt,
                        legs,
                        nonce_invalidated: true,
                        wallet: serde_json::from_value(serde_json::json!({
                            "before": args[7], "after": args[8]
                        }))?,
                    })
                }
                "cancel-unsent" => {
                    ensure!(mode == Mode::Rehearsal, "rehearsal only");
                    ensure!(
                        args[6] == "--nonce-invalidated",
                        "confirm simulated invalidation"
                    );
                    Some(Event::CancelUnsent {
                        id: args[5].clone(),
                        receipt: serde_json::from_slice(&read(std::io::stdin())?)?,
                        nonce_invalidated: true,
                        wallet: serde_json::from_value(serde_json::json!({
                            "before": args[7], "after": args[8]
                        }))?,
                    })
                }
                "apply" => Some(serde_json::from_slice(&read(std::io::stdin())?)?),
                "replay" => None,
                _ => bail!("invalid V2 command"),
            };
            let apply = event.is_some();
            let (next, checkpoint) =
                minuend_exec::v2::execute(state, mode, &args[4], event).map_err(err)?;
            if apply {
                publish(&dir, next.height(), &next)?;
            }
            checkpoint
        }
        _ => bail!("invalid V2 command"),
    };
    println!("{}", serde_json::to_string(&checkpoint)?);
    Ok(())
}

fn signed(args: &[String]) -> Result<()> {
    use minuend_exec::{
        runtime::{Recovery, Runtime, SignedStore},
        Engine,
    };
    let root = Path::new(&args[2]);
    let err = |reason: &'static str| anyhow!(reason);
    let store = match (args[0].as_str(), args.len()) {
        ("sync-local", 8) | ("export-segment" | "import-segment", 7) => {
            let route = Recovery::SignedUsdcV2 {
                height: args[3].parse()?,
                commitment: &args[4],
            };
            let Runtime::Signed(store) = Engine::open_versioned(root, route)? else {
                bail!("wrong ledger")
            };
            match args[0].as_str() {
                "export-segment" => {
                    std::io::stdout()
                        .write_all(&store.export_segment(args[5].parse()?, &args[6])?)?;
                    return Ok(());
                }
                "import-segment" => {
                    store.import_segment(&read(std::io::stdin())?, args[5].parse()?, &args[6])?
                }
                _ => store.sync_local(Path::new(&args[5]), args[6].parse()?, &args[7])?,
            }
        }
        ("init", 3) => {
            SignedStore::initialize(root, serde_json::from_slice(&read(std::io::stdin())?)?)?
        }
        ("init-user", 3) => {
            SignedStore::initialize_user(root, serde_json::from_slice(&read(std::io::stdin())?)?)?
        }
        ("init-bound", 3) => {
            SignedStore::initialize_bound(root, serde_json::from_slice(&read(std::io::stdin())?)?)?
        }
        ("replay", 8) if args[3] == "1" && args[5] == "offline-A" => {
            SignedStore::reopen_offline_user(root, &args[4], (&args[6], &args[7]))?
        }
        ("preview-user", 5) | ("apply-user", 8) | ("verify-next", 9)
            if args[3] == "0" && (args.len() == 5 || args[args.len() - 3] == "offline-A") =>
        {
            let input = read(std::io::stdin())?;
            let route = Recovery::SignedUsdcV2 {
                height: 0,
                commitment: &args[4],
            };
            let Runtime::Signed(store) = Engine::open_versioned(root, route)? else {
                bail!("wrong ledger")
            };
            if args[0] == "preview-user" {
                let state = serde_json::from_slice::<minuend_state::v2::signed::SignedState>(
                    &serde_json::to_vec(store.state())?,
                )?;
                let (_, head) = state
                    .advance_user(&args[4], serde_json::from_slice(&input)?)
                    .map_err(err)?;
                println!("{}", serde_json::to_string(&head)?);
                return Ok(());
            }
            if args[0] == "verify-next" {
                let head =
                    store.verify_offline_user_next(&input, &args[5], (&args[7], &args[8]))?;
                println!("{}", serde_json::to_string(&head)?);
                return Ok(());
            }
            store.apply_user(serde_json::from_slice(&input)?, (&args[6], &args[7]))?
        }
        ("draft" | "apply" | "apply-dag" | "review-dag" | "replay", 5)
        | ("verify-next" | "stage-next", 6)
        | ("stage-next", 7)
        | ("verify-next", 8 | 10)
            if args.len() <= 6
                || (args[6] == "--trace" && (args.len() != 10 || args[8] == "--step")) =>
        {
            // Drain bounded input before rejecting stale pins so pipe writers
            // reliably receive the ledger error rather than EPIPE.
            let input = if args[0] == "replay" {
                Vec::new()
            } else {
                read(std::io::stdin())?
            };
            let route = Recovery::SignedUsdcV2 {
                height: args[3].parse()?,
                commitment: &args[4],
            };
            let Runtime::Signed(store) = Engine::open_versioned(root, route)? else {
                bail!("wrong ledger")
            };
            match args[0].as_str() {
                "stage-next" => {
                    let record = minuend_settle::usdc_v2::prepare(&store, &input, &args[5])?;
                    // Keep the persisted 11-field record byte-compatible. The
                    // optional local trace replays the exact bytes verified above.
                    let output = if args.len() == 7 {
                        minuend_settle::usdc_v2::staged_trace(&input, &record)?
                    } else {
                        serde_json::to_string(&record)?
                    };
                    let dir = root.join("usdc-v2").join("staged");
                    fs::create_dir_all(&dir)?;
                    publish(&dir, record.height, &record)?;
                    println!("{output}");
                    return Ok(());
                }
                "verify-next" if args.len() >= 8 => {
                    let file = File::open(&args[7])?;
                    ensure!(file.metadata()?.is_file(), "expected a trace file");
                    let claim = read(file)?;
                    let index = if args.len() == 10 {
                        let k: usize = args[9].parse()?;
                        ensure!(args[9] == k.to_string(), "noncanonical step index");
                        Some(k)
                    } else {
                        None
                    };
                    let output = minuend_settle::usdc_v2::verify_trace(
                        &store, &input, &args[5], &claim, index,
                    )?;
                    println!("{output}");
                    return Ok(());
                }
                "verify-next" => {
                    let next = store.verify_next(&input, &args[5])?;
                    println!("{}", serde_json::to_string(&next)?);
                    return Ok(());
                }
                "replay" => *store,
                "apply" => store.apply(serde_json::from_slice(&input)?)?,
                "apply-dag" => store.apply_batch(serde_json::from_slice(&input)?)?,
                "draft" => {
                    let op = serde_json::from_slice(&input)?;
                    let draft = store.state().draft(&args[4], op).map_err(err)?;
                    println!("{}", serde_json::to_string(&draft)?);
                    return Ok(());
                }
                "review-dag" => {
                    let batch = serde_json::from_slice(&input)?;
                    let review = store.state().review_dag(&args[4], batch).map_err(err)?;
                    println!("{}", serde_json::to_string(&review)?);
                    return Ok(());
                }
                _ => bail!("invalid route"),
            }
        }
        _ => bail!("invalid signed command"),
    };
    println!("{}", serde_json::to_string(store.head())?);
    Ok(())
}
