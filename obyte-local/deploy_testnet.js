"use strict";

// MINUEND AA deployment — Obyte TESTNET drill (aa-testkit network).
//
// Deploys EVERY settlement AA in dependency order (aa_plan.js): health row
// AAs, health AA, the eight risk children, the risk AA (second dispute
// slot), the first dispute AA, the rollup and the vault; binds both
// dispute AAs to the rollup and checks the rollup boot state.
//
// Prerequisites:
//   - testnet data dir / node reachable by aa-testkit (see vendor/aa-testkit)
//   - run from obyte-local/:  PERP_ASSET_ID=<44-char id> node deploy_testnet.js
//
// This script does NOT post batches or move real user funds. Mainnet
// deployment (deploy_mainnet.js) needs a formal AA audit first.

const path = require("path");
const fs = require("fs");

const aaRoot = path.join(__dirname, "..", "vendor", "aa-testkit");
const nm = path.join(aaRoot, "node_modules");
process.env.NODE_PATH = [nm, process.env.NODE_PATH].filter(Boolean).join(path.delimiter);
require("module").Module._initPaths();
process.env.testnet = "1";
delete process.env.devnet;

const { Testkit } = require(path.join(aaRoot, "main.js"));
const objectHash = require("ocore/object_hash.js");
const parseOjson = require("ocore/formula/parse_ojson").parse;
const { BINDS, resolvePlan, makeChashOf } = require("./aa_plan.js");
const { Network } = Testkit({
  TESTDATA_DIR: path.join(__dirname, "testdata-testnet"),
});

// Chain id baked into the AA definitions and echoed into deployment info.
const CHAIN_ID = "minuend-v2";
const PERP_ASSET_ID = process.env.PERP_ASSET_ID || "PERP_ASSET_ID_HERE";

async function main() {
  if (PERP_ASSET_ID === "PERP_ASSET_ID_HERE" || PERP_ASSET_ID.length !== 44)
    throw new Error("Set PERP_ASSET_ID (44-char issued asset id) before deploying");
  const plan = resolvePlan(PERP_ASSET_ID, makeChashOf(parseOjson, objectHash));
  console.log(`deploying ${Object.keys(plan).length} AAs to TESTNET ...`);

  const network = await Network.create().with.wallet({ operator: 1e14 }).run();
  const operator = network.wallet.operator;
  const addr = {};
  for (const [name, aa] of Object.entries(plan)) {
    // aa-testkit deploys from a file: materialize the resolved source.
    const file = path.join(__dirname, "agents", `.testnet_${name}.aa`);
    fs.writeFileSync(file, aa.src);
    const r = await network.deployer.deployAgent(file);
    if (r.error) throw new Error(`${name} deploy failed: ${r.error}`);
    if (r.address !== aa.address) throw new Error(`${name}: deployed ${r.address}, planned ${aa.address}`);
    await network.witnessUntilStable(r.unit);
    addr[name] = r.address;
    console.log(`${name.padEnd(8)} ${r.address}`);
  }

  // Bind both dispute AAs; the rollup refuses verdicts from any other
  // address afterwards.
  for (const [name] of BINDS) {
    const { unit, error } = await operator.triggerAaWithData({
      toAddress: addr[name],
      amount: 20000,
      data: { bind: 1, rollup: addr.rollup },
    });
    if (error || !unit) throw new Error(`${name} bind failed: ` + error);
    await network.witnessUntilStable(unit);
  }
  const v = await operator.readAAStateVars(addr.rollup);
  const vars_ = v.vars || v;
  for (const [name, key] of BINDS) {
    if (String(vars_[key]) !== String(addr[name]))
      throw new Error(`${key} not bound to ${name}: ` + JSON.stringify(vars_[key]));
  }
  if (Number(vars_.last_submitted || 0) !== 0) throw new Error("boot last_submitted wrong");
  if (Number(vars_.last_finalized || 0) !== 0) throw new Error("boot last_finalized wrong");
  console.log("both dispute AAs bound");

  const info = {
    network: "testnet",
    rollup_aa_address: addr.rollup,
    dispute_aa_address: addr.dispute,
    // Keys post_challenge.js reads: the risk AA (second dispute slot) and
    // every child it routes predicates to.
    dispute_risk_aa_address: addr.risk,
    vault_aa_address: addr.vault,
    ...Object.fromEntries(
      ["supply", "borrow", "repay", "lpin", "lpout", "venue", "vpost", "vpos", "frame", "fend", "eval", "eint", "pflow", "pfchain", "pfsum", "liq", "liqx", "liqp", "liqs", "bond", "liqv", "liqm", "health", "hbal", "hloan"].map((n) => [`dispute_${n}_aa_address`, addr[n]])
    ),
    perp_asset_id: PERP_ASSET_ID,
    challenge_secs: 3600,
    chain_id: CHAIN_ID,
    pool_fund_gross: 10000000010000,
    deployed_at: new Date().toISOString(),
  };
  console.log(JSON.stringify(info, null, 2));
  console.log("NOTE: mainnet deployment requires a formal AA audit.");
  await network.stop();
  process.exit(0);
}

main().catch(async (e) => {
  console.error("DEPLOY FAILED:", e && e.stack ? e.stack : e);
  process.exit(1);
});
