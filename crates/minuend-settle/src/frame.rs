//! Frame rules (H7): which witness rows one step may change.
//!
//! Every one-shot predicate (F1–F6) checks the rows its op is about. The
//! frame rules close the rest: a step may only change the rows its op
//! names (for an applied unit) or the rows the end-of-height hooks may
//! touch (between the last unit's post tree and `wit_root_h`). A row is
//! one witness leaf, identified by its KEY: the family and the key fields,
//! each followed by `:` (`bal:{acct}:{asset}:`, `nai:`). A row that
//! differs between the two trees (present in one only, or two different
//! leaves) and is not allowed is fraud — judged by
//! `minuend_dispute_frame.aa` (op steps) and `minuend_dispute_fend.aa`
//! (the end-of-height step), which mirror the functions below.
//!
//! The engine pins the rules: `Batch::from_applied` asserts (debug builds,
//! so every test and fixture run) that each honest step only changes
//! allowed rows.

/// Witness row families and their number of key fields.
pub const FAMILIES: &[(&str, usize)] = &[
    ("bal", 2),
    ("px", 1),
    ("ast", 1),
    ("pool", 1),
    ("loan", 2),
    ("lp", 2),
    ("cl", 2),
    ("vex", 1),
    ("int", 2),
    ("ven", 2),
    ("vpos", 3),
    ("tg", 2),
    ("trg", 0),
    ("sup", 1),
    ("nai", 0),
    ("ob", 1),
    ("gp", 1),
    ("npi", 0),
];

fn family_fields(f: &str) -> Option<usize> {
    FAMILIES.iter().find(|(n, _)| *n == f).map(|(_, k)| *k)
}

/// Row key of a witness leaf (`None` for the `zz:end` sentinel or a leaf
/// of no known family).
pub fn row_key(leaf: &str) -> Option<String> {
    let fam = leaf.split(':').next()?;
    let n = family_fields(fam)?;
    let mut end = 0;
    for _ in 0..=n {
        end += leaf[end..].find(':')? + 1;
    }
    Some(leaf[..end].to_string())
}

/// The AA's key check: a known family, exactly `fields + 1` colons, and
/// the key ends with `:` (so exactly one leaf can start with it).
pub fn key_ok(key: &str) -> bool {
    let Some(fam) = key.split(':').next() else {
        return false;
    };
    match family_fields(fam) {
        Some(n) => key.ends_with(':') && key.matches(':').count() == n + 1,
        None => false,
    }
}

/// Row `key` in a sorted leaf list: its leaf, or `""` when absent.
pub fn row_of<'a>(leaves: &'a [String], key: &str) -> &'a str {
    leaves
        .iter()
        .find(|l| l.starts_with(key))
        .map(String::as_str)
        .unwrap_or("")
}

/// Never fraud: an absent row becoming `bal:{acct}:0:0:0`, the empty
/// collateral row every new account object carries (`Account::new`).
pub fn exempt(key: &str, pre: &str, post: &str) -> bool {
    pre.is_empty() && key.starts_with("bal:") && key.ends_with(":0:") && post == format!("{key}0:0")
}

/// Rows that differ between two trees, as `(key, pre leaf, post leaf)`,
/// without the exempt ones.
pub fn changed_rows(pre: &[String], post: &[String]) -> Vec<(String, String, String)> {
    let mut keys: Vec<String> = pre.iter().chain(post).filter_map(|l| row_key(l)).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .filter_map(|k| {
            let (a, b) = (row_of(pre, &k), row_of(post, &k));
            (a != b && !exempt(&k, a, b)).then(|| (k.clone(), a.to_string(), b.to_string()))
        })
        .collect()
}

/// The AA's descriptor cut: type and the next four fields (strings).
fn fields(op: &str) -> [&str; 5] {
    let mut out = [""; 5];
    let mut rest = Some(op);
    for o in out.iter_mut() {
        if let Some(r) = rest {
            match r.find(':') {
                Some(i) => {
                    *o = &r[..i];
                    rest = Some(&r[i + 1..]);
                }
                None => {
                    *o = r;
                    rest = None;
                }
            }
        }
    }
    out
}

/// Next proposal id in a tree (`npi:` row, absent = 1).
pub fn next_proposal(pre: &[String]) -> String {
    match row_of(pre, "npi:") {
        "" => "1".into(),
        l => l[4..].to_string(),
    }
}

/// What the step of applied descriptor `op` may change: the exact keys.
/// `None` when the rule needs a pre-state row that is missing (`ia:`
/// without `nai:`, `vr:` citing an intent that does not exist — F6
/// `venue` judges that case); the AA cannot judge then.
pub fn op_allowed(op: &str, pre: &[String]) -> Option<Vec<String>> {
    let [t, a, b, c, e] = fields(op);
    let bal = |x: &str, y: &str| format!("bal:{x}:{y}:");
    let keys = match t {
        "d" | "w" => vec![bal(a, b)],
        "t" => vec![bal(a, c), bal(b, c)],
        "L" => vec![
            bal(b, c),
            bal(b, e),
            bal(a, c),
            bal(a, e),
            format!("loan:{b}:{c}:"),
            format!("pool:{c}:"),
        ],
        "pc" => vec![format!("pool:{b}:")],
        "pl" => vec![format!("cl:{c}:{b}:")],
        "pd" | "pw" => vec![bal(a, b), format!("pool:{b}:"), format!("lp:{a}:{b}:")],
        "b" | "r" => vec![bal(a, b), format!("pool:{b}:"), format!("loan:{a}:{b}:")],
        "eb" => vec![bal(a, "0"), format!("vex:{a}:")],
        "eu" => vec![format!("vex:{a}:")],
        "in" | "ic" => vec![format!("int:{a}:{b}:")],
        "vr" => {
            let ik = format!("int:{b}:{e}:");
            let int0 = row_of(pre, &ik);
            if int0.is_empty() {
                return None;
            }
            // int:{acct}:{id}:{exec}:{venue}:{market}:...
            let rest = int0.get(ik.len()..)?;
            let market = rest.split(':').nth(2)?;
            vec![
                format!("ven:{b}:{c}:"),
                ik.clone(),
                format!("vpos:{b}:{c}:{market}:"),
            ]
        }
        "ts" | "tc" => vec![format!("tg:{a}:{b}:")],
        "ia" => {
            let nai = pre.iter().find(|l| l.starts_with("nai:"))?;
            let n = &nai[4..];
            vec![
                "nai:".to_string(),
                format!("sup:{n}:"),
                format!("ast:{n}:"),
                bal(a, n),
            ]
        }
        "mi" => vec![format!("sup:{b}:"), bal(a, b)],
        "rp" => vec![format!("px:{b}:")],
        "os" => vec![bal(a, "1"), format!("ob:{a}:")],
        "ou" => vec![format!("ob:{a}:")],
        "ox" => vec![bal(a, "1"), format!("ob:{b}:")],
        // H12: cp:{creator}:{asset}:{key}:{value} adds proposal npi;
        // fp:{caller}:{id} removes gp:{id}: and may set its asset's ast:.
        "cp" => vec!["npi:".to_string(), format!("gp:{}:", next_proposal(pre))],
        "fp" => {
            let gk = format!("gp:{b}:");
            match row_of(pre, &gk) {
                "" => vec![],
                g => vec![
                    gk.clone(),
                    format!("ast:{}:", g[gk.len()..].split(':').next()?),
                ],
            }
        }
        _ => vec![],
    };
    Some(keys)
}

/// The op-step rule: may applied descriptor `op` change row `key`?
pub fn op_allows(op: &str, key: &str, pre: &[String]) -> Option<bool> {
    Some(op_allowed(op, pre)?.iter().any(|k| k == key))
}

/// Value rules of the governance rows (H12), for a row `op_allows`
/// already lets change from `l0` to `l1` (`pre` holds the `npi:` / `gp:`
/// rows the descriptor reads):
/// * `cp:` — `npi:` becomes the next id; the new `gp:{n}:` row is
///   `gp:{n}:{asset}:{key}:{value}` of the descriptor;
/// * `fp:` — `gp:{id}:` is removed; `ast:{asset}:{dec}:{w}` keeps its
///   decimals and its weight stays, or becomes what the proposal sets:
///   key 0 (haircut v): 10000 − v; key 1 (collateral): v = 0 → 0, v = 1 →
///   any weight up to 10000 when it was 0 (the haircut is not a leaf).
pub fn gov_value_ok(op: &str, key: &str, l0: &str, l1: &str, pre: &[String]) -> bool {
    let [t, _, b, c, e] = fields(op);
    let n = next_proposal(pre);
    match t {
        "cp" if key == "npi:" => n
            .parse::<u64>()
            .is_ok_and(|v| l1 == format!("npi:{}", v + 1)),
        "cp" => l0.is_empty() && l1 == format!("gp:{n}:{b}:{c}:{e}"),
        "fp" if key.starts_with("gp:") => l1.is_empty(),
        "fp" => {
            let gk = format!("gp:{b}:");
            let g: Vec<&str> = row_of(pre, &gk)
                .get(gk.len()..)
                .unwrap_or("")
                .split(':')
                .collect();
            let (Some(k), Some(v)) = (g.get(1), g.get(2)) else {
                return false;
            };
            let w0 = l0.rsplit(':').next().unwrap_or("");
            let Some(stem) = l0.strip_suffix(w0) else {
                return false;
            };
            let Some(w1) = l1.strip_prefix(stem) else {
                return false;
            };
            let v: u64 = v.parse().unwrap_or(u64::MAX);
            let canon = !w1.is_empty()
                && w1.bytes().all(|x| x.is_ascii_digit())
                && (w1 == "0" || !w1.starts_with('0'))
                && w1.len() <= 5
                && w1.parse::<u64>().is_ok_and(|x| x <= 10_000);
            !l0.is_empty()
                && (w1 == w0
                    || (*k == "0" && v <= 10_000 && w1 == (10_000 - v).to_string())
                    || (*k == "1" && v == 0 && w1 == "0")
                    || (*k == "1" && v == 1 && w0 == "0" && canon))
        }
        _ => true,
    }
}

/// [`op_allows`] and the value rules: may `op` change row `key` from
/// `l0` to `l1`?
pub fn op_row_ok(op: &str, key: &str, l0: &str, l1: &str, pre: &[String]) -> Option<bool> {
    Some(op_allows(op, key, pre)? && gov_value_ok(op, key, l0, l1, pre))
}

/// Unlock height of a `vex:` / `ob:` leaf (`{family}:{acct}:{bond}:
/// {unlock}`, 0 = not unbonding).
fn unlock_of(leaf: &str) -> u64 {
    leaf.rsplit(':')
        .next()
        .and_then(|u| u.parse().ok())
        .unwrap_or(0)
}

fn releasing(leaf: &str, h: u64) -> bool {
    let u = unlock_of(leaf);
    !leaf.is_empty() && u >= 1 && u <= h
}

/// First id of a reduce intent a trigger creates at height `h`
/// (`TRIGGER_INTENT_BIT | h << 8 | trigger id`).
pub fn reduce_intent_base(h: u64) -> u128 {
    (1u128 << 63) + u128::from(h) * 256
}

/// The end-of-height rule (prunes, bond releases, user triggers,
/// netting) for row `key` between the last unit's post tree `pre` and the
/// committed `wit_root_h` tree `post`:
/// * `trg:` (pass stats) and `pool:` rows may change;
/// * `loan:{a}:{x}:` only when it existed (netting and repay triggers
///   shrink loans, never open one);
/// * `tg:` only removed (a fired trigger is one-shot);
/// * `vex:{a}:` / `ob:{a}:` only removed, when the row was unbonding with
///   unlock ≤ h;
/// * `int:{a}:{id}:` only created, with a reduce-trigger id of height h;
/// * `bal:{a}:{x}:` when `{a}` owed asset `{x}` (netting, repay trigger),
///   or `{x}` = 0 / 1 while `{a}`'s executor / oracle bond is released.
pub fn end_allows(key: &str, pre: &[String], post: &[String], h: u64) -> bool {
    let (l0, l1) = (row_of(pre, key), row_of(post, key));
    let fam = key.split(':').next().unwrap_or("");
    match fam {
        "trg" | "pool" => true,
        "loan" => !l0.is_empty(),
        "tg" => !l0.is_empty() && l1.is_empty(),
        "vex" | "ob" => releasing(l0, h) && l1.is_empty(),
        "int" => {
            let id = key.trim_end_matches(':').rsplit(':').next().unwrap_or("");
            let base = reduce_intent_base(h);
            l0.is_empty()
                && id
                    .parse::<u128>()
                    .is_ok_and(|v| v >= base && v < base + 256)
                && (id == "0" || !id.starts_with('0'))
        }
        "bal" => {
            let mut p = key.split(':');
            let (a, x) = (p.nth(1).unwrap_or(""), p.next().unwrap_or(""));
            !row_of(pre, &format!("loan:{a}:{x}:")).is_empty()
                || (x == "0" && releasing(row_of(pre, &format!("vex:{a}:")), h))
                || (x == "1" && releasing(row_of(pre, &format!("ob:{a}:")), h))
        }
        _ => false,
    }
}

/// First row of an op step that breaks the frame rule:
/// `(key, pre leaf, post leaf)`.
pub fn op_violation(op: &str, pre: &[String], post: &[String]) -> Option<(String, String, String)> {
    changed_rows(pre, post)
        .into_iter()
        .find(|(k, l0, l1)| op_row_ok(op, k, l0, l1, pre) == Some(false))
}

/// First row of the end-of-height step that breaks the frame rule.
pub fn end_violation(pre: &[String], post: &[String], h: u64) -> Option<(String, String, String)> {
    changed_rows(pre, post)
        .into_iter()
        .find(|(k, _, _)| !end_allows(k, pre, post, h))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(n: char) -> String {
        n.to_string().repeat(64)
    }

    #[test]
    fn keys_cover_every_family() {
        let x = a('a');
        assert_eq!(
            row_key(&format!("bal:{x}:3:10:0")).unwrap(),
            format!("bal:{x}:3:")
        );
        assert_eq!(row_key("nai:7").unwrap(), "nai:");
        assert_eq!(row_key("trg:-:0:0:0:0").unwrap(), "trg:");
        assert_eq!(
            row_key(&format!("vpos:{x}:1:9:-5")).unwrap(),
            format!("vpos:{x}:1:9:")
        );
        assert_eq!(row_key("zz:end"), None);
        assert!(key_ok(&format!("bal:{x}:3:")));
        assert!(!key_ok(&format!("bal:{x}:")));
        assert!(!key_ok(&format!("bal:{x}:3:4:")));
        assert!(!key_ok(&format!("bal:{x}:3")));
        assert!(key_ok("nai:") && key_ok("trg:") && !key_ok("zz:"));
    }

    #[test]
    fn transfer_may_not_touch_a_third_account() {
        let (f, t, z) = (a('1'), a('2'), a('3'));
        let op = format!("t:{f}:{t}:0:5");
        let mut pre = vec![
            format!("bal:{f}:0:10:0"),
            format!("bal:{z}:0:1:0"),
            "nai:2".to_string(),
        ];
        pre.sort();
        let mut honest = vec![
            format!("bal:{f}:0:5:0"),
            format!("bal:{t}:0:5:0"),
            format!("bal:{z}:0:1:0"),
            "nai:2".to_string(),
        ];
        honest.sort();
        assert_eq!(op_violation(&op, &pre, &honest), None);
        let mut liar = honest.clone();
        liar.retain(|l| !l.starts_with(&format!("bal:{z}:")));
        liar.push(format!("bal:{z}:0:9:0"));
        liar.sort();
        let v = op_violation(&op, &pre, &liar).unwrap();
        assert_eq!(v.0, format!("bal:{z}:0:"));
        // The sender's other asset is not the transfer's row either.
        let mut liar2 = honest.clone();
        liar2.push(format!("bal:{f}:4:1:0"));
        liar2.sort();
        assert_eq!(
            op_violation(&op, &pre, &liar2).unwrap().0,
            format!("bal:{f}:4:")
        );
    }

    #[test]
    fn new_account_collateral_row_is_exempt_only_when_empty() {
        let z = a('3');
        let k = format!("bal:{z}:0:");
        assert!(exempt(&k, "", &format!("bal:{z}:0:0:0")));
        assert!(!exempt(&k, "", &format!("bal:{z}:0:1:0")));
        assert!(!exempt(
            &format!("bal:{z}:10:"),
            "",
            &format!("bal:{z}:10:0:0")
        ));
    }

    #[test]
    fn end_rules() {
        let x = a('4');
        let pre = vec![
            format!("bal:{x}:0:10:0"),
            format!("loan:{x}:2:5:1"),
            format!("vex:{x}:100:7"),
            "zz:end".to_string(),
        ];
        let post: Vec<String> = vec!["zz:end".into()];
        assert!(end_allows(&format!("bal:{x}:2:"), &pre, &post, 7));
        assert!(end_allows(&format!("bal:{x}:0:"), &pre, &post, 7));
        assert!(!end_allows(&format!("bal:{x}:0:"), &pre, &post, 6));
        assert!(!end_allows(&format!("bal:{x}:3:"), &pre, &post, 7));
        assert!(end_allows(&format!("vex:{x}:"), &pre, &post, 7));
        assert!(!end_allows(&format!("lp:{x}:2:"), &pre, &post, 7));
        let base = reduce_intent_base(7);
        assert!(end_allows(
            &format!("int:{x}:{}:", base + 3),
            &pre,
            &post,
            7
        ));
        assert!(!end_allows(
            &format!("int:{x}:{}:", base + 256),
            &pre,
            &post,
            7
        ));
        assert!(!end_allows(&format!("int:{x}:5:"), &pre, &post, 7));
    }

    #[test]
    fn governance_rejects_and_unnamed_ops() {
        let x = a('5');
        // fp: only its proposal's ast: row (and the proposal row).
        let gp = vec!["gp:3:9:0:2500".to_string()];
        assert_eq!(op_allows(&format!("fp:{x}:3"), "ast:9:", &gp), Some(true));
        assert_eq!(op_allows(&format!("fp:{x}:3"), "ast:8:", &gp), Some(false));
        assert_eq!(op_allows(&format!("fp:{x}:3"), "ast:9:", &[]), Some(false));
        assert_eq!(op_allows(&format!("fp:{x}:3"), "px:9:", &gp), Some(false));
        // Rejected ops and ops with no witness rows change nothing.
        for op in [format!("R:{x}"), format!("x:{x}")] {
            assert_eq!(op_allows(&op, &format!("bal:{x}:0:"), &[]), Some(false));
        }
        // ia needs the pre nai: row, vr the cited intent.
        assert_eq!(op_allows(&format!("ia:{x}:2:100:1:7"), "nai:", &[]), None);
        let pre = vec!["nai:4".to_string()];
        assert_eq!(
            op_allows(&format!("ia:{x}:2:100:1:7"), &format!("bal:{x}:4:"), &pre),
            Some(true)
        );
        assert_eq!(
            op_allows(&format!("ia:{x}:2:100:1:7"), &format!("bal:{x}:3:"), &pre),
            Some(false)
        );
        let e = a('6');
        let op = format!("vr:{e}:{x}:1:9:5:100:7:0");
        assert_eq!(op_allows(&op, &format!("ven:{x}:1:"), &[]), None);
        let pre = vec![format!("int:{x}:9:{e}:1:42:1:10:100:0")];
        assert_eq!(op_allows(&op, &format!("vpos:{x}:1:42:"), &pre), Some(true));
        assert_eq!(
            op_allows(&op, &format!("vpos:{x}:1:43:"), &pre),
            Some(false)
        );
        assert_eq!(op_allows(&op, &format!("ven:{x}:2:"), &pre), Some(false));
    }

    #[test]
    fn governance_rows_and_values() {
        let x = a('7');
        let fp = format!("fp:{x}:3");
        let gp = vec!["gp:3:9:0:2500".to_string()];
        // Haircut 2500 on a collateral asset: weight 7500.
        assert!(gov_value_ok(
            &fp,
            "ast:9:",
            "ast:9:6:10000",
            "ast:9:6:7500",
            &gp
        ));
        // A failed proposal leaves the weight.
        assert!(gov_value_ok(
            &fp,
            "ast:9:",
            "ast:9:6:10000",
            "ast:9:6:10000",
            &gp
        ));
        // Any other weight, or new decimals.
        assert!(!gov_value_ok(
            &fp,
            "ast:9:",
            "ast:9:6:10000",
            "ast:9:6:7000",
            &gp
        ));
        assert!(!gov_value_ok(
            &fp,
            "ast:9:",
            "ast:9:6:10000",
            "ast:9:5:7500",
            &gp
        ));
        assert!(!gov_value_ok(&fp, "ast:9:", "ast:9:6:10000", "", &gp));
        // Collateral switched on: any weight up to 10000 from 0.
        let on = vec!["gp:3:9:1:1".to_string()];
        assert!(gov_value_ok(
            &fp,
            "ast:9:",
            "ast:9:6:0",
            "ast:9:6:6000",
            &on
        ));
        assert!(!gov_value_ok(
            &fp,
            "ast:9:",
            "ast:9:6:0",
            "ast:9:6:10001",
            &on
        ));
        assert!(!gov_value_ok(
            &fp,
            "ast:9:",
            "ast:9:6:5000",
            "ast:9:6:6000",
            &on
        ));
        let off = vec!["gp:3:9:1:0".to_string()];
        assert!(gov_value_ok(
            &fp,
            "ast:9:",
            "ast:9:6:5000",
            "ast:9:6:0",
            &off
        ));
        assert!(!gov_value_ok(
            &fp,
            "ast:9:",
            "ast:9:6:5000",
            "ast:9:6:1",
            &off
        ));
        // The proposal row only goes away.
        assert!(gov_value_ok(&fp, "gp:3:", "gp:3:9:0:2500", "", &gp));
        assert!(!gov_value_ok(
            &fp,
            "gp:3:",
            "gp:3:9:0:2500",
            "gp:3:9:0:2400",
            &gp
        ));
        // cp: the next id and the descriptor's content.
        let cp = format!("cp:{x}:9:0:2500");
        assert_eq!(op_allows(&cp, "gp:1:", &[]), Some(true));
        assert_eq!(op_allows(&cp, "gp:2:", &[]), Some(false));
        assert!(gov_value_ok(&cp, "gp:1:", "", "gp:1:9:0:2500", &[]));
        assert!(!gov_value_ok(&cp, "gp:1:", "", "gp:1:8:0:2500", &[]));
        assert!(gov_value_ok(&cp, "npi:", "", "npi:2", &[]));
        let pre = vec!["npi:5".to_string()];
        assert_eq!(op_allows(&cp, "gp:5:", &pre), Some(true));
        assert!(gov_value_ok(&cp, "npi:", "npi:5", "npi:6", &pre));
        assert!(!gov_value_ok(&cp, "npi:", "npi:5", "npi:7", &pre));
    }
}
