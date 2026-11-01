//! Prints the risk dispute E2E fixture: a JSON array of scenarios
//! `{name, pred, verdict, submit, data}` (see `minuend_watch::fixture`).
//! Every scenario is checked against the Rust mirror of the AA first, so
//! the E2E only ever disagrees with Rust when the AA itself does.
//!
//! Usage: cargo run -q -p minuend-watch --example gen_risk_fixture > fixture.json
use minuend_watch::fixture::{aa_verdict_at, risk_scenarios};

fn main() {
    let all: Vec<serde_json::Value> = risk_scenarios()
        .into_iter()
        .map(|s| {
            assert_eq!(
                aa_verdict_at(&s.pred, &s.data, s.height.unwrap_or(1)),
                Some(s.verdict),
                "{}",
                s.name
            );
            s.to_json()
        })
        .collect();
    println!("{}", serde_json::to_string_pretty(&all).expect("json"));
}
