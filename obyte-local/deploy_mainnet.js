"use strict";

// MINUEND AA deployment — Obyte MAINNET (GBYTE collateral).
//
// Posts EVERY settlement AA in dependency order (aa_plan.js): the health
// row AAs, the health AA, the eight risk children, the risk AA (second
// dispute slot), the first dispute AA, the rollup and the vault; binds
// both dispute AAs to the rollup, smoke-triggers the vault, and writes
// obyte-local/deployment.json.
//
//   MINUEND_DEPLOY_MNEMONIC="word word ... " PERP_ASSET_ID=<44-char id> \
//     node obyte-local/deploy_mainnet.js   # run issue_perp.js FIRST
//
// Needs funded GBYTE (definition posts + 2 x 20000 binds + smoke). Does NOT
// fund the 1000 GBYTE standing pool here — the operator funds {pool:1} after
// verifying deployment.json addresses against the audited sources.

const path = require("path");
const fs = require("fs");

const { boot } = require("./mainnet_wallet.js");
const parseOjson = require("ocore/formula/parse_ojson").parse;
const { BINDS, resolvePlan, makeChashOf } = require("./aa_plan.js");

const PERP_ASSET_ID = process.env.PERP_ASSET_ID;
if (!PERP_ASSET_ID || PERP_ASSET_ID === "PERP_ASSET_ID_HERE" || PERP_ASSET_ID.length !== 44)
  throw new Error("PERP_ASSET_ID env (44-char base64 asset id) required — run issue_perp.js first");

const CHAIN_ID = "minuend-v2";
const POOL_FUND_GROSS = 10000000010000; // POOL_MIN 1e12 + 10000 fee for {pool:1}
const CHALLENGE_SECS = 3600;

function parseAa(src, file) {
  return new Promise((resolve, reject) =>
    parseOjson(src, (err, res) => (err ? reject(new Error(`${file}: ${err}`)) : resolve(res[1])))
  );
}

async function main() {
  const { wallet, address: fromAddress, composer, network, objectHash } = await boot();
  console.log("deployer:", fromAddress);

  async function postDefinition(defObj, label) {
    // Payload: app "definition", definition = ["autonomous agent", obj] —
    // the array form ocore wants (HeadlessWalletChild.deployAgent).
    const payload = { address: objectHash.getChash160(defObj), definition: defObj };
    const message = {
      app: "definition",
      payload_location: "inline",
      payload_hash: objectHash.getBase64Hash(payload),
      payload,
    };
    const objJoint = await new Promise((resolve, reject) => {
      composer.composeJoint({
        paying_addresses: [fromAddress],
        outputs: [{ address: fromAddress, amount: 0 }],
        messages: [message],
        signer: wallet.signer,
        callbacks: composer.getSavingCallbacks({ ifNotEnoughFunds: reject, ifError: reject, ifOk: resolve }),
      });
    });
    network.broadcastJoint(objJoint);
    console.log(`${label} posted: unit=${objJoint.unit.unit} address=${payload.address}`);
    return { unit: objJoint.unit.unit, address: payload.address };
  }

  function triggerAa({ to, amount, data }, label) {
    // Single multi-payment carrying the data message.
    return new Promise((resolve, reject) => {
      const messages = [{
        app: "data",
        payload_location: "inline",
        payload_hash: objectHash.getBase64Hash(data),
        payload: data,
      }];
      wallet.issueChangeAddressAndSendMultiPayment(
        { to_address: to, amount, messages },
        (err, unit) => (err ? reject(new Error(`${label} failed: ${err}`)) : (console.log(`${label}: ${unit}`), resolve(unit)))
      );
    });
  }

  function readAaState(address) {
    return network.requestFromLightVendor("light/get_aa_state_vars", { address });
  }

  function waitBeat(unit, label) {
    // Light client: no local stability signal; fixed beat so the unit
    // propagates before the next step that depends on it.
    console.log(`waiting 30s for ${label} ${unit} to propagate...`);
    return new Promise((r) => setTimeout(r, 30000));
  }

  // 1. Resolve every address up front (pure function of the sources),
  // then post in dependency order: no definition hardcodes an address
  // that is posted after it, so there is no chash cycle (#13).
  const plan = resolvePlan(PERP_ASSET_ID, makeChashOf(parseOjson, objectHash));
  const posted = {};
  for (const [name, aa] of Object.entries(plan)) {
    const def = ["autonomous agent", await parseAa(aa.src, aa.file)];
    const r = await postDefinition(def, name);
    if (r.address !== aa.address) throw new Error(`${name}: posted ${r.address}, planned ${aa.address}`);
    posted[name] = r;
    await waitBeat(r.unit, name);
  }

  // 2. Bind both dispute AAs (20000 each, rollup address in trigger data);
  // assert via the rollup's state.
  for (const [name] of BINDS) {
    await triggerAa(
      { to: posted[name].address, amount: 20000, data: { bind: 1, rollup: posted.rollup.address } },
      `${name} bind`
    );
  }
  await waitBeat("binds", "binds");
  const state = await readAaState(posted.rollup.address);
  for (const [name, v] of BINDS) {
    if (String(state[v]) !== String(posted[name].address))
      throw new Error(`${v} not bound to ${name}: ` + JSON.stringify(state[v]));
  }
  console.log("both dispute AAs bound");

  // 3. Write deployment.json.
  const info = {
    network: "mainnet",
    rollup_aa_address: posted.rollup.address,
    dispute_aa_address: posted.dispute.address,
    // Keys post_challenge.js reads: the risk AA (second dispute slot) and
    // every child it routes predicates to.
    dispute_risk_aa_address: posted.risk.address,
    vault_aa_address: posted.vault.address,
    ...Object.fromEntries(
      ["supply", "borrow", "repay", "lpin", "lpout", "venue", "vpost", "vpos", "frame", "fend", "eval", "eint", "pflow", "pfchain", "pfsum", "liq", "liqx", "liqp", "liqs", "bond", "liqv", "liqm", "health", "hbal", "hloan"].map((n) => [`dispute_${n}_aa_address`, posted[n].address])
    ),
    perp_asset_id: PERP_ASSET_ID,
    chain_id: CHAIN_ID,
    pool_fund_gross: POOL_FUND_GROSS,
    challenge_secs: CHALLENGE_SECS,
    deployed_at: new Date().toISOString(),
  };
  fs.writeFileSync(path.join(__dirname, "deployment.json"), JSON.stringify(info, null, 2));
  console.log("deployment.json written");

  // Smoke: 10000+1 byte {deposit:1} to vault. #37-2: a send/network error
  // is NOT evidence the AA responded — the old catch-all printed OK either
  // way. Record the real outcome and only claim the deployment verified
  // when the AA actually accepted the deposit.
  let smokeOutcome;
  try {
    const unit = await triggerAa({ to: posted.vault.address, amount: 10001, data: { deposit: 1 } }, "vault smoke");
    // Wait a beat, then confirm the vault AA state still answers (the AA
    // existed before the smoke, so a bounced deposit is not detectable from
    // state; the honest claim is "submitted and propagated").
    await waitBeat(unit, "vault smoke");
    smokeOutcome = "submitted";
    console.log("vault smoke submitted:", unit);
  } catch (e) {
    smokeOutcome = "unknown";
    console.warn("vault smoke NOT VERIFIED:", String(e).slice(0, 200));
  }
  if (smokeOutcome === "submitted") {
    console.log("OK: mainnet deploy complete (vault smoke submitted). Fund the 1000 GBYTE standing pool with {pool:1} before submitting.");
  } else {
    console.warn("PARTIAL: definitions deployed and deployment.json written, but the vault smoke did not go through — verify the vault AA manually.");
  }
  process.exit(smokeOutcome === "submitted" ? 0 : 2);
}

main().catch((e) => {
  console.error("DEPLOY FAILED:", e && e.stack ? e.stack : e);
  process.exit(1);
});
