"use strict";

// MINUEND AA deployment plan — the one place that knows which AA hardcodes
// which address. Every address is a pure function of the sources, so the
// whole set is resolved before anything is posted:
//
//   hbal, hloan                     (health row AAs, no addresses)
//   health                          <- hbal, hloan
//   supply, borrow, repay, lpin, lpout, venue, vpost, vpos, frame, fend,
//   eval, eint, pflow, pfchain,
//   pfsum, liq, liqx, liqp, liqs,
//   bond                            (risk children)
//   liqv                            (H20 purchase-value rows, step 1)
//   liqm                            <- liqv (step 2, a risk child)
//   risk                            <- the twenty-one children above + health
//   dispute                         (first dispute AA, no addresses)
//   rollup                          <- dispute (slot 1), risk (slot 2)
//   vault                           <- rollup, PERP asset id
//
// After posting, the two dispute AAs are bound to the rollup with
// {bind:1, rollup} (rollup vars dispute_aa / dispute2_aa). The risk
// children and the health row AAs need no bind: the risk AA and the
// health AA accept verdicts / row reports only from the addresses they
// hardcode (liqm reads the claims liqv stored, by its hardcoded address).
//
//   node aa_plan.js --check [PERP_ASSET_ID]   # resolve and print the plan

const fs = require("fs");
const path = require("path");

// name -> [file, { placeholder: name of the AA whose address fills it }]
const PLAN = [
  ["hbal", "minuend_dispute_hbal.aa", {}],
  ["hloan", "minuend_dispute_hloan.aa", {}],
  ["health", "minuend_dispute_health.aa", { HEALTH_BAL_AA_HERE: "hbal", HEALTH_LOAN_AA_HERE: "hloan" }],
  ["supply", "minuend_dispute_supply.aa", {}],
  ["borrow", "minuend_dispute_borrow.aa", {}],
  ["repay", "minuend_dispute_repay.aa", {}],
  ["lpin", "minuend_dispute_lpin.aa", {}],
  ["lpout", "minuend_dispute_lpout.aa", {}],
  ["venue", "minuend_dispute_venue.aa", {}],
  ["vpost", "minuend_dispute_vpost.aa", {}],
  ["vpos", "minuend_dispute_vpos.aa", {}],
  ["frame", "minuend_dispute_frame.aa", {}],
  ["fend", "minuend_dispute_fend.aa", {}],
  ["eval", "minuend_dispute_eval.aa", {}],
  ["eint", "minuend_dispute_eint.aa", {}],
  ["pflow", "minuend_dispute_pflow.aa", {}],
  ["pfchain", "minuend_dispute_pfchain.aa", {}],
  ["pfsum", "minuend_dispute_pfsum.aa", {}],
  ["liq", "minuend_dispute_liq.aa", {}],
  ["liqx", "minuend_dispute_liqx.aa", {}],
  ["liqp", "minuend_dispute_liqp.aa", {}],
  ["liqs", "minuend_dispute_liqs.aa", {}],
  ["bond", "minuend_dispute_bond.aa", {}],
  ["liqv", "minuend_dispute_liqv.aa", {}],
  ["liqm", "minuend_dispute_liqm.aa", { LIQV_AA_HERE: "liqv" }],
  ["risk", "minuend_dispute_risk.aa", {
    RISK_SUPPLY_AA_HERE: "supply",
    RISK_BORROW_AA_HERE: "borrow",
    RISK_REPAY_AA_HERE: "repay",
    RISK_LPIN_AA_HERE: "lpin",
    RISK_LPOUT_AA_HERE: "lpout",
    RISK_HEALTH_AA_HERE: "health",
    RISK_VENUE_AA_HERE: "venue",
    RISK_VPOST_AA_HERE: "vpost",
    RISK_VPOS_AA_HERE: "vpos",
    RISK_FRAME_AA_HERE: "frame",
    RISK_FEND_AA_HERE: "fend",
    RISK_EVAL_AA_HERE: "eval",
    RISK_EINT_AA_HERE: "eint",
    RISK_PFLOW_AA_HERE: "pflow",
    RISK_PFCHAIN_AA_HERE: "pfchain",
    RISK_PFSUM_AA_HERE: "pfsum",
    RISK_LIQ_AA_HERE: "liq",
    RISK_LIQX_AA_HERE: "liqx",
    RISK_LIQP_AA_HERE: "liqp",
    RISK_LIQS_AA_HERE: "liqs",
    RISK_BOND_AA_HERE: "bond",
    RISK_LIQM_AA_HERE: "liqm",
  }],
  ["dispute", "minuend_dispute.aa", {}],
  ["rollup", "minuend_rollup.aa", { DISPUTE_AA_HERE: "dispute", DISPUTE2_AA_HERE: "risk" }],
  ["vault", "minuend_vault.aa", { ROLLUP_AA_HERE: "rollup", PERP_ASSET_ID_HERE: "$perp" }],
];

// Dispute AAs bound to the rollup after posting: [name, rollup var].
const BINDS = [["dispute", "dispute_aa"], ["risk", "dispute2_aa"]];

function readAa(file) {
  return fs.readFileSync(path.join(__dirname, "agents", file), "utf8");
}

// Strip // comments so a placeholder named in prose is not mistaken for a
// live one (the risk AA mentions DISPUTE2_AA_HERE in its header).
function code(src) {
  return src.split("\n").map((l) => l.replace(/^\s*\/\/.*$/, "")).join("\n");
}

/// Resolves every AA: returns { name: { file, src, address } } in PLAN
/// order. `chashOf(src)` is the caller's definition-address function.
function resolvePlan(perpAssetId, chashOf) {
  if (!perpAssetId || perpAssetId === "PERP_ASSET_ID_HERE")
    throw new Error("PERP asset id required");
  const out = {};
  for (const [name, file, subs] of PLAN) {
    let src = readAa(file);
    for (const [ph, from] of Object.entries(subs)) {
      if (!code(src).includes(ph)) throw new Error(`${file}: placeholder ${ph} not found`);
      const v = from === "$perp" ? perpAssetId : out[from] && out[from].address;
      if (!v) throw new Error(`${file}: ${ph} needs ${from}, which is not resolved yet`);
      src = src.split(ph).join(v);
    }
    const left = code(src).match(/[A-Z0-9_]+_HERE/g);
    if (left) throw new Error(`${file}: unresolved placeholders ${[...new Set(left)].join(", ")}`);
    out[name] = { file, src, address: chashOf(src) };
  }
  return out;
}

/// chash of an .aa source via ocore's ojson parser (sync callback).
function makeChashOf(parseOjson, objectHash) {
  return (src) => {
    let def = null;
    parseOjson(src, (err, res) => {
      if (err) throw new Error(err);
      def = res[1];
    });
    return objectHash.getChash160(["autonomous agent", def]);
  };
}

module.exports = { PLAN, BINDS, resolvePlan, makeChashOf };

if (require.main === module && process.argv[2] === "--check") {
  const aaRoot = path.join(__dirname, "..", "vendor", "aa-testkit");
  const nm = path.join(aaRoot, "node_modules");
  const parseOjson = require(path.join(nm, "ocore/formula/parse_ojson")).parse;
  const objectHash = require(path.join(nm, "ocore/object_hash.js"));
  // Any 44-char id stands in for PERP when none is given.
  const perp = process.argv[3] || "A".repeat(43) + "=";
  const plan = resolvePlan(perp, makeChashOf(parseOjson, objectHash));
  const names = Object.keys(plan);
  if (names.length !== PLAN.length || new Set(names.map((n) => plan[n].address)).size !== names.length)
    throw new Error("plan addresses not distinct");
  for (const n of names) console.log(n.padEnd(8), plan[n].address, plan[n].file);
  console.log("plan OK:", names.length, "AAs; binds:", BINDS.map(([n, v]) => `${n}->${v}`).join(", "));
}
