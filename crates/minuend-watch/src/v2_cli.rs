use anyhow::{anyhow, bail, ensure, Result};
use minuend_state::v2::{Mode, State};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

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
        "v2 init|init-bound|init-user|apply-user|draft|apply|replay|review-dag|apply-dag signed|guarded|rehearsal DIR [HEIGHT PIN]"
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
        ("apply" | "replay", 5) => {
            let height: usize = args[3].parse()?;
            let bytes = read(File::open(dir.join(format!("{height}.json")))?)?;
            let state: State = serde_json::from_slice(&bytes)?;
            ensure!(
                state.height() == height && serde_json::to_vec(&state)? == bytes,
                "bad snapshot"
            );
            let apply = args[0] == "apply";
            let event = if apply {
                Some(serde_json::from_slice(&read(std::io::stdin())?)?)
            } else {
                None
            };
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
        ("init", 3) => {
            SignedStore::initialize(root, serde_json::from_slice(&read(std::io::stdin())?)?)?
        }
        ("init-user", 3) => {
            SignedStore::initialize_user(root, serde_json::from_slice(&read(std::io::stdin())?)?)?
        }
        ("init-bound", 3) => {
            SignedStore::initialize_bound(root, serde_json::from_slice(&read(std::io::stdin())?)?)?
        }
        ("draft" | "apply" | "apply-user" | "apply-dag" | "review-dag" | "replay", 5)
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
                "apply-user" => store.apply_user(serde_json::from_slice(&input)?)?,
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
