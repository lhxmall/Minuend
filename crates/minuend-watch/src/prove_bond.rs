//! H19 bond amounts for `minuend_dispute_bond.aa`: the executor bond ops
//! (`eb:{a}:{amount}`, `eu:{a}`) and the oracle bond ops (`os:{a}`,
//! `ou:{a}`, `ox:{challenger}:{target}:{asset}`). The frame rule (H7)
//! only says which rows they may touch; the end-of-height pass later pays
//! a due bond back from the `vex:` / `ob:` row, so an inflated bond row is
//! money printed at release. The op runs at `state.height = h − 1`.
//!
//! Rows: the bond row `vex:{a}:{bond}:{unlock}` (eb, eu) or
//! `ob:{a}:{bond}:{unlock}` (os, ou; ox: the target's), unlock 0 = not
//! unbonding; the balance row `bal:{a}:{x}:{D}:{W}` (x = 0 for eb, 1 for
//! os and for the ox challenger; absent rows read `0:0`). Honest:
//!
//! * eb: pre unlock 0; post bond row `{bond0 + amount}:0` and that bond ≥
//!   [`minuend_state::venue::EXECUTOR_MIN_BOND`]; D = D0 − amount
//!   (D0 ≥ amount), W kept;
//! * eu: pre row present with unlock 0; post `{bond0}:{h − 1 + 256}`;
//! * os: no pre row; post `{ORACLE_BOND_PERP}:0`; D = D0 − ORACLE_BOND_PERP
//!   (D0 ≥ it), W kept;
//! * ou: pre row present with unlock 0; post `{bond0}:{h − 1 + 256}`;
//! * ox: pre target row present, post absent; the challenger's D = D0 +
//!   (B − floor(B × SLASH_REWARD_BPS / 1e4)), W kept. (Whether the reports
//!   made the slash eligible is not judged: the report history is not in
//!   the tree.)
//!
//! Anything else is fraud; post balances must be canonical decimals.
//! Pre values out of the AA's range (> 26 digits, a negative D, a bond
//! over 11 digits for ox) bounce (`None`).

use crate::prove::BuiltProof;
use crate::prove_risk::{aa_num, dig, header, row_leaf};
use minuend_settle::Batch;
use serde_json::Value;

/// Heights an executor (and an oracle) bond stays locked after unbonding.
pub const UNBOND_HEIGHTS: u64 = 256;

/// `(type, account, target, bond row key, balance row key)` of a bond op.
pub fn bond_keys(op: &str) -> Option<(&str, &str, &str, String, String)> {
    let ty = op.get(..2)?;
    if op.as_bytes().get(2) != Some(&b':') {
        return None;
    }
    let a = op.get(3..67)?;
    if a.contains(':') {
        return None;
    }
    let t = match ty {
        "eb" => {
            if op.as_bytes().get(67) != Some(&b':') {
                return None;
            }
            a
        }
        "eu" | "os" | "ou" => {
            if op.len() != 67 {
                return None;
            }
            a
        }
        "ox" => {
            let t = op.get(68..132)?;
            if op.as_bytes().get(67) != Some(&b':')
                || op.as_bytes().get(132) != Some(&b':')
                || t.contains(':')
            {
                return None;
            }
            t
        }
        _ => return None,
    };
    let fam = if ty.starts_with('e') { "vex" } else { "ob" };
    let x = if ty == "eb" { "0" } else { "1" };
    Some((ty, a, t, format!("{fam}:{t}:"), format!("bal:{a}:{x}:")))
}

/// First field and the rest of a row after `key` (`0`, `0` when absent).
fn split2<'a>(row: &'a str, key: &str) -> Option<(&'a str, &'a str)> {
    if row.is_empty() {
        return Some(("0", "0"));
    }
    let t = row.get(key.len()..)?;
    Some(match t.find(':') {
        Some(i) => (&t[..i], &t[i + 1..]),
        None => (t, ""),
    })
}

/// The H19 rule on the bond row and balance row before (`r0`, `b0`) and
/// after (`r1`, `b1`) the op (full leaves, `""` = absent).
pub fn bond_is_fraud(op: &str, h: u64, r0: &str, r1: &str, b0: &str, b1: &str) -> Option<bool> {
    let (ty, _, _, rk, bk) = bond_keys(op)?;
    let (bond0, un0) = split2(r0, &rk)?;
    let (d0, w0) = split2(b0, &bk)?;
    let (d1, w1) = split2(b1, &bk)?;
    if bond0.len() > 26 || d0.len() > 26 {
        return None;
    }
    let bond0n = aa_num(bond0)?;
    let d0n = aa_num(d0)?;
    let d1n = if dig(d1) { aa_num(d1) } else { None };
    let unlock = (h.checked_sub(1)? + UNBOND_HEIGHTS).to_string();
    let bal_after = |want: Option<u128>| -> bool {
        match (want, d1n) {
            (Some(w), Some(d)) => w == d && w1 == w0,
            _ => false,
        }
    };
    let honest = match ty {
        "eb" => {
            let amt = op.get(68..)?;
            if !dig(amt) || amt.len() > 26 {
                return None;
            }
            let amt = aa_num(amt)?;
            let nb = bond0n.checked_add(amt)?;
            if nb.to_string().len() > 26 {
                return None;
            }
            un0 == "0"
                && nb >= minuend_state::venue::EXECUTOR_MIN_BOND
                && r1 == format!("{rk}{nb}:0")
                && bal_after(d0n.checked_sub(amt))
        }
        "eu" | "ou" => !r0.is_empty() && un0 == "0" && r1 == format!("{rk}{bond0}:{unlock}"),
        "os" => {
            let b = minuend_types::ORACLE_BOND_PERP;
            r0.is_empty() && r1 == format!("{rk}{b}:0") && bal_after(d0n.checked_sub(b))
        }
        "ox" => {
            if r0.is_empty() {
                false
            } else {
                if bond0.len() > 11 {
                    return None;
                }
                let burn = bond0n * u128::from(minuend_types::SLASH_REWARD_BPS) / 10_000;
                let reward = bond0n - burn;
                let want = d0n.checked_add(reward)?;
                if want.to_string().len() > 26 {
                    return None;
                }
                r1.is_empty() && bal_after(Some(want))
            }
        }
        _ => return None,
    };
    Some(!honest)
}

/// H19 claim on the bond op at `k`: the bond and balance rows before and
/// after it (`r0`, `r1`, `b0`, `b1`).
pub fn bond_claim(batch: &Batch, k: usize, op: &str, pre: &[String]) -> Option<BuiltProof> {
    let (_, _, _, rk, bk) = bond_keys(op)?;
    let post = batch.leaf_trace.get(k)?;
    let mut data = header(batch, k, op, pre)?;
    data.insert("r0".into(), row_leaf(pre, &rk)?.1);
    data.insert("r1".into(), row_leaf(post, &rk)?.1);
    data.insert("b0".into(), row_leaf(pre, &bk)?.1);
    data.insert("b1".into(), row_leaf(post, &bk)?.1);
    Some(BuiltProof {
        pred: "bond".into(),
        data: Value::Object(data),
    })
}

/// The rows `bond_is_fraud` reads, from the posted trees.
pub fn bond_rows(op: &str, pre: &[String], post: &[String]) -> Option<[String; 4]> {
    let (_, _, _, rk, bk) = bond_keys(op)?;
    let g = |l: &[String], p: &str| row_leaf(l, p).map(|r| r.0);
    Some([g(pre, &rk)?, g(post, &rk)?, g(pre, &bk)?, g(post, &bk)?])
}

/// H19: the applied bond op at `k` wrote amounts it could not write.
pub fn bond_proof(batch: &Batch, k: usize, op: &str, replay_pre: &[String]) -> Option<BuiltProof> {
    bond_keys(op)?;
    let pre = crate::prove_risk::posted_pre(batch, k, replay_pre);
    let post = batch.leaf_trace.get(k)?;
    let [r0, r1, b0, b1] = bond_rows(op, &pre, post)?;
    if bond_is_fraud(op, batch.checkpoint.height, &r0, &r1, &b0, &b1)? {
        bond_claim(batch, k, op, &pre)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slash_and_oracle_bond_rules() {
        let (c, t) = ("c".repeat(64), "t".repeat(64));
        let ox = format!("ox:{c}:{t}:2");
        let (rk, bk) = (format!("ob:{t}:"), format!("bal:{c}:1:"));
        let r0 = format!("{rk}50000:0");
        // Half burned, half to the challenger.
        let ok = bond_is_fraud(
            &ox,
            9,
            &r0,
            "",
            &format!("{bk}7:3"),
            &format!("{bk}25007:3"),
        );
        assert_eq!(ok, Some(false));
        let more = bond_is_fraud(
            &ox,
            9,
            &r0,
            "",
            &format!("{bk}7:3"),
            &format!("{bk}25008:3"),
        );
        assert_eq!(more, Some(true));
        assert_eq!(
            bond_is_fraud(
                &ox,
                9,
                &r0,
                &r0,
                &format!("{bk}7:3"),
                &format!("{bk}25007:3")
            ),
            Some(true),
            "the bond row must go"
        );
        assert_eq!(
            bond_is_fraud(&ox, 9, &r0, "", "", &format!("{bk}25000:0")),
            Some(false),
            "an absent row reads 0:0"
        );
        let os = format!("os:{c}");
        let ob = format!("ob:{c}:");
        assert_eq!(
            bond_is_fraud(
                &os,
                9,
                "",
                &format!("{ob}50000:0"),
                &format!("{bk}60000:0"),
                &format!("{bk}10000:0")
            ),
            Some(false)
        );
        assert_eq!(
            bond_is_fraud(
                &os,
                9,
                "",
                &format!("{ob}60000:0"),
                &format!("{bk}60000:0"),
                &format!("{bk}10000:0")
            ),
            Some(true),
            "a bigger bond than was taken"
        );
        let ou = format!("ou:{c}");
        assert_eq!(
            bond_is_fraud(
                &ou,
                9,
                &format!("{ob}50000:0"),
                &format!("{ob}50000:264"),
                "",
                ""
            ),
            Some(false)
        );
        assert_eq!(
            bond_is_fraud(
                &ou,
                9,
                &format!("{ob}50000:0"),
                &format!("{ob}50001:264"),
                "",
                ""
            ),
            Some(true)
        );
        assert_eq!(bond_keys(&format!("ox:{c}x{t}:2")), None);
        assert_eq!(bond_keys(&format!("eu:{c}:1")), None);
        assert_eq!(bond_keys(&format!("t:{c}")), None);
    }

    #[test]
    fn executor_bond_rules() {
        let a = "a".repeat(64);
        let (rk, bk) = (format!("vex:{a}:"), format!("bal:{a}:0:"));
        let min = minuend_state::venue::EXECUTOR_MIN_BOND;
        let eb = format!("eb:{a}:{min}");
        let b0 = format!("{bk}{}:5", min + 9);
        let b1 = format!("{bk}9:5");
        assert_eq!(
            bond_is_fraud(&eb, 9, "", &format!("{rk}{min}:0"), &b0, &b1),
            Some(false)
        );
        assert_eq!(
            bond_is_fraud(&eb, 9, "", &format!("{rk}{}:0", min + 1), &b0, &b1),
            Some(true),
            "bond one high"
        );
        assert_eq!(
            bond_is_fraud(
                &eb,
                9,
                "",
                &format!("{rk}{min}:0"),
                &b0,
                &format!("{bk}10:5")
            ),
            Some(true),
            "debited one less"
        );
        let small = format!("eb:{a}:5");
        assert_eq!(
            bond_is_fraud(
                &small,
                9,
                "",
                &format!("{rk}5:0"),
                &format!("{bk}9:0"),
                &format!("{bk}4:0")
            ),
            Some(true),
            "below the minimum bond"
        );
        assert_eq!(
            bond_is_fraud(
                &eb,
                9,
                &format!("{rk}5:300"),
                &format!("{rk}{}:0", min + 5),
                &b0,
                &b1
            ),
            Some(true),
            "an unbonding executor cannot bond"
        );
    }
}
