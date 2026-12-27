//! Offline replay and pinned verification. Reads one journal from stdin.
//! No key material, environment credentials, network or live mode.
use minuend_usdc_v2::{simulate, Journal};
use std::io::{self, Read};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let expected = match args.as_slice() {
        [cmd] if cmd == "simulate" => None,
        [cmd, pin] if cmd == "verify" => Some(pin),
        _ => {
            return Err(
                "usage: minuend-usdc-v2 simulate | verify EXPECTED_COMMITMENT < journal.json"
                    .into(),
            )
        }
    };
    const LIMIT: u64 = 8 * 1024 * 1024;
    let mut input = Vec::new();
    io::stdin().take(LIMIT + 1).read_to_end(&mut input)?;
    if input.len() as u64 > LIMIT {
        return Err("journal too large".into());
    }
    let journal: Journal = serde_json::from_slice(&input)?;
    let checkpoint = simulate(&journal)?;
    if expected.is_some_and(|pin| pin != &checkpoint.commitment) {
        return Err("unexpected replay commitment".into());
    }
    println!("{}", serde_json::to_string_pretty(&checkpoint)?);
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("V2 simulation rejected: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
