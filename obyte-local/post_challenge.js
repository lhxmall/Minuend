"use strict";

// MINUEND dispute prover — posts a one-shot fraud predicate to the dispute AA
// instead of the legacy pay-to-kill {challenge:1}. A failed predicate
// bounces ('no fraud') and coins return; a proven one forwards
// {verdict:'fraud', height, challenger} to the rollup AA which fails the
// height and slashes half the submit bond to the challenger.
//
// Usage: cd obyte-local && node post_challenge.js \
//          --height 1 --pred deposit --proof proof.json
//
// proof.json carries everything the predicate needs: k, op, ops_proof,
// pre_wit, pre_proof (k>0), post_wit, post_proof, pre_leaf, post_leaf,
// pre_leaf_proof, post_leaf_proof (shape per agents/minuend_dispute.aa).
// The watcher builds these from the temp_data DA package.

const path = require("path");
const fs = require("fs");

const aaRoot = path.join(__dirname, "..", "vendor", "aa-testkit");
const nm = path.join(aaRoot, "node_modules");
process.env.NODE_PATH = [nm, process.env.NODE_PATH].filter(Boolean).join(path.delimiter);
require("module").Module._initPaths();

const { Testkit } = require(path.join(aaRoot, "main.js"));
const { Network } = Testkit({
  TESTDATA_DIR: path.join(__dirname, "testdata-challenger"),
});

function arg(name, def) {
  const i = process.argv.indexOf("--" + name);
  return i > -1 && process.argv[i + 1] ? process.argv[i + 1] : def;
}

let network;

async function main() {
  const deploy = JSON.parse(fs.readFileSync(path.join(__dirname, "deployment.json"), "utf8"));
  const height = Number(arg("height"));
  const pred = arg("pred", "deposit");
  // Risk predicates (crates/minuend-watch/src/prove_risk.rs RISK_PREDS)
  // live in minuend_dispute_risk.aa, bound to the rollup's second slot.
  // Predicates of a child risk AA go to that child, which passes the
  // verdict through the risk AA (named in the claim as `risk`).
  const RISK_PREDS = ["transfer", "supply", "borrow", "repay", "lpin", "lpout", "venue", "vpost", "vpos", "frame", "fend", "eval", "eint", "pflow", "pfchain", "pfsum", "liq", "liqx", "liqp", "liqs", "bond", "liqv"];
  const RISK_CHILD_KEYS = {
    supply: "dispute_supply_aa_address",
    borrow: "dispute_borrow_aa_address",
    repay: "dispute_repay_aa_address",
    lpin: "dispute_lpin_aa_address",
    lpout: "dispute_lpout_aa_address",
    venue: "dispute_venue_aa_address",
    vpost: "dispute_vpost_aa_address",
    vpos: "dispute_vpos_aa_address",
    frame: "dispute_frame_aa_address",
    fend: "dispute_fend_aa_address",
    eval: "dispute_eval_aa_address",
    eint: "dispute_eint_aa_address",
    pflow: "dispute_pflow_aa_address",
    pfchain: "dispute_pfchain_aa_address",
    pfsum: "dispute_pfsum_aa_address",
    liq: "dispute_liq_aa_address",
    liqx: "dispute_liqx_aa_address",
    liqp: "dispute_liqp_aa_address",
    liqs: "dispute_liqs_aa_address",
    bond: "dispute_bond_aa_address",
    liqv: "dispute_liqv_aa_address",
  };
  // F4/F5 'health' is a walk ({open, steps}, crates/minuend-watch/src/
  // prove_health.rs): open and the ven:/closing rows go to the health AA,
  // bal:/loan: rows to its row AAs; the last row carries the verdict.
  const HEALTH_KEYS = {
    health: "dispute_health_aa_address",
    hbal: "dispute_hbal_aa_address",
    hloan: "dispute_hloan_aa_address",
  };
  const isHealth = pred === "health";
  const isRisk = RISK_PREDS.includes(pred) || isHealth;
  const riskAa = deploy.dispute_risk_aa_address || process.env.MINUEND_DISPUTE_RISK_AA;
  const childKey = isHealth ? HEALTH_KEYS.health : RISK_CHILD_KEYS[pred];
  const dispute = childKey
    ? deploy[childKey]
    : isRisk
      ? riskAa
      : deploy.dispute_aa_address || process.env.MINUEND_DISPUTE_AA;
  const rollup = deploy.rollup_aa_address || process.env.MINUEND_ROLLUP_AA;
  if (!dispute || !rollup) throw new Error("deployment.json dispute(_risk)_aa_address/rollup_aa_address missing");
  const proofFile = arg("proof");
  if (!height || !proofFile) throw new Error("usage: node post_challenge.js --height N --pred deposit --proof proof.json");
  // #37-2: the proof path used to be stored and never read — the script
  // then referenced an undefined `proof` and threw ReferenceError before
  // sending anything. Read and shape-check it here.
  const proof = (() => {
    const parsed = JSON.parse(fs.readFileSync(proofFile, "utf8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed))
      throw new Error(`proof file ${proofFile} must contain a JSON object`);
    return parsed;
  })();
  // #37-2: this script only drives a local aa-testkit devnet. The watcher
  // passes --hub / mnemonic for a production submit; accepting those
  // silently would report a local drill as if it were a live challenge.
  const hubArg = arg("hub");
  const mnemonicArg = arg("mnemonic") || process.env.MINUEND_WATCH_MNEMONIC;
  if (hubArg || mnemonicArg) {
    console.error(
      "post_challenge.js is not wired to a live hub: --hub/mnemonic are unsupported " +
      "(this script runs a local aa-testkit network only). Refusing to run rather than " +
      "reporting a local drill as a production challenge.",
    );
    process.exit(1);
  }

  network = await Network.create()
    .with.wallet({ challenger: 1e7 })
    .run();
  const challenger = network.wallet.challenger;
  console.log("dispute", dispute, "height", height, "pred", pred);

  // Bind only when the rollup has no dispute AA registered yet (double
  // bind bounces 'not authorized' — the rollup keeps the first binder).
  const rv = await challenger.readAAStateVars(rollup);
  const rvars = rv.vars || rv;
  const boundKey = isRisk ? "dispute2_aa" : "dispute_aa";
  if (!rvars[boundKey]) {
    const bind = await challenger.triggerAaWithData({
      toAddress: dispute,
      amount: 20000,
      data: { rollup, bind: 1 },
    });
    if (bind.error) throw new Error("bind failed: " + bind.error);
    await network.witnessUntilStable(bind.unit);
    console.log("dispute bound");
  } else {
    console.log("dispute already bound:", rvars[boundKey]);
  }

  // The rollup address rides every challenge (#13: the rollup hardcodes
  // the dispute addresses, the disputes reference the rollup per-trigger).
  let r;
  if (isHealth) {
    const send = async (to, d, amount) => {
      const t = await challenger.triggerAaWithData({ toAddress: to, amount, data: d });
      if (t.error) throw new Error("health step failed: " + t.error);
      await network.witnessUntilStable(t.unit);
      return t;
    };
    r = await send(dispute, Object.assign({ pred, step: "open", height, rollup }, proof.open), 10000);
    for (let i = 0; i < proof.steps.length; i++) {
      const s = proof.steps[i];
      const last = i === proof.steps.length - 1;
      if (s.aa === "health")
        r = await send(dispute, Object.assign({ pred, step: "row", risk: riskAa }, s.data), last ? 30000 : 10000);
      else r = await send(deploy[HEALTH_KEYS[s.aa]], Object.assign({ health: dispute }, s.data), 20000);
    }
  } else if (pred === "liqv") {
    // H20 is two triggers from the same address: the rows to liqv (it
    // stores them), then the hints to liqm, which does the arithmetic and
    // sends the verdict through the risk AA.
    const liqm = deploy.dispute_liqm_aa_address;
    if (!liqm) throw new Error("deployment.json dispute_liqm_aa_address missing");
    const t = await challenger.triggerAaWithData({ toAddress: dispute, amount: 10000, data: Object.assign({ height, pred, rollup }, proof) });
    if (t.error) throw new Error("liqv rows failed: " + t.error);
    await network.witnessUntilStable(t.unit);
    const d2 = { pred: "liqm", risk: riskAa, astd: proof.astd, fq: proof.fq, m1: proof.m1, q2: proof.q2, m2: proof.m2 };
    r = await challenger.triggerAaWithData({ toAddress: liqm, amount: 30000, data: d2 });
    if (r.error) throw new Error("challenge failed: " + r.error);
    await network.witnessUntilStable(r.unit);
  } else {
    const data = Object.assign({ height, pred, rollup }, childKey ? { risk: riskAa } : {}, proof);
    r = await challenger.triggerAaWithData({
      toAddress: dispute,
      amount: childKey ? 30000 : 20000,
      data,
    });
    if (r.error) throw new Error("challenge failed: " + r.error);
    await network.witnessUntilStable(r.unit);
  }
  await new Promise((res) => setTimeout(res, 3000));
  const v = await challenger.readAAStateVars(rollup);
  const vars_ = v.vars || v;
  const frozen = vars_["frozen_" + height];
  console.log("challenge posted:", r.unit, "frozen_" + height + "=", frozen);
  if (Number(frozen) === 2) {
    console.log("VERDICT: fraud accepted, height failed. slash_reward_ claimable by challenger.");
  } else {
    console.log("predicate bounced ('no fraud' path) — assertion stands, coins returned.");
  }
  await network.stop();
  process.exit(0);
}

main().catch(async (e) => {
  console.error("CHALLENGE FAILED:", e && e.stack ? e.stack : e);
  try { if (network) await network.stop(); } catch (_) {}
  process.exit(1);
});
