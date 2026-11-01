"use strict";

// MINUEND settlement E2E — three-agent lifecycle (rollup + dispute + vault).
//
// This is the settlement-v2 harness. The vault is pure custody (no submit /
// lock / challenge / finalize), the rollup AA stores bonded assertions,
// and the dispute AA is the only party that can fail a height — via
// one-shot Oscript-verified fraud predicates, never a pay-to-kill bond.
//
// Agent addresses are deterministic (chash160 of the definition), so the
// rollup address is precomputed with the same ocore call the testkit uses
// (objectHash.getChash160(['autonomous agent', def])) and substituted into
// the dispute/vault sources BEFORE Network.create — a single network start.
//
// Scenarios:
//  1.  bind dispute → rollup dispute_aa set; double bind and the unbound
//      second dispute slot (set_dispute2) bounce
//  2.  pool gate: no pool → 'need pool'; {pool:1} funds standing pool
//  3.  combined submit height 1 (10000 fee) → last_submitted=1; resubmit 'bad submit'
//  4.  {lock:1} / {challenge:1} have NO cases → auto-bounce, nothing frozen
//  5.  finalize before 3600s → 'cannot finalize'; after → last_finalized=1, no sbond credit
//  6. omit (forced id missing) now bounces 'no fraud' (#23: force pins a
//      timestamp only, never an existence claim)
//  7. dishonest post collateral → verdict fires: frozen=2, last_submitted
//      rolls back, slash_reward_ 500000000000 claimable, pool slashed 5e11
//  8. honest deposit → 'no fraud', height stays live
//  9-10. finalize h2, submit h3 (fill_math/ghost/skip predicates and the
//      fill dispute AA were removed in the unified-account refactor)
//  14. two-package (gzip) height deposit fraud → frozen=3
//  15. re-submit + finalize after fraud works
//  16. pipeline h4+h5 with no inter-finalize, then finalize in order
//  17. pool claim: 'pool busy' while live, full claim when idle
//  ... (18-34 inline below)
//  35-40. deposit/withdraw on an 18-digit row: exact string math (honest
//      +1/-1 bounce, off-by-one and a W left behind are verdicts, a
//      27-digit amount is 'out of range')

// Windows: aa-testkit's runChild replaces the child env wholesale and never
// sets APPDATA, which ocore's desktop_app reads on win32 — the genesis node
// crashes before the network starts. The plan gates e2e on CI (ubuntu);
// skip gracefully on win32 rather than fail.
if (process.platform === "win32") {
  console.log("SKIP: e2e requires a POSIX env (aa-testkit child env omits APPDATA on win32); see CI e2e job.");
  process.exit(0);
}

const fs = require("fs");
const crypto = require("crypto");
const zlib = require("zlib");
const path = require("path");
const aaRoot = path.join(__dirname, "..", "vendor", "aa-testkit");
const nm = path.join(aaRoot, "node_modules");
process.env.NODE_PATH = [nm, process.env.NODE_PATH].filter(Boolean).join(path.delimiter);
require("module").Module._initPaths();
const { Testkit } = require(path.join(aaRoot, "main.js"));
const { Network } = Testkit({
  TESTDATA_DIR: path.join(__dirname, "testdata-settlement"),
  NETWORK_PORT: 16615,
});
const objectHash = require("ocore/object_hash.js");
const parseOjson = require("ocore/formula/parse_ojson").parse;

const PERP_ASSET = "base"; // devnet: no issued asset; the vault refuses asset 1 when it maps to base

function sha256Hex(s) {
  return crypto.createHash("sha256").update(s, "utf8").digest("hex");
}
const merkle = require("ocore/merkle.js");

// ---- agent bootstrap ------------------------------------------------------

function readDef(file) {
  const src = fs.readFileSync(path.join(__dirname, "agents", file), "utf8");
  return src;
}

function chashOf(aaSource) {
  let parsed = null;
  parseOjson(aaSource, (err, res) => {
    if (err) throw err;
    parsed = res[1];
  });
  return objectHash.getChash160(["autonomous agent", parsed]);
}

function writeResolved(file, subs, out) {
  let src = readDef(file);
  for (const [k, v] of Object.entries(subs)) src = src.split(k).join(v);
  const p = path.join(__dirname, "agents", out);
  fs.writeFileSync(p, src);
  return p;
}

// Precompute the rollup address from its definition (no placeholders).
// #13: the rollup hardcodes the dispute address (anti-hijack), so it
// hashes FIRST. The dispute AA carries no rollup address in its definition —
// binds and challenges pass it in trigger data — which is what breaks the
// chash cycle (each address would otherwise be a hash input of the other).
const DISPUTE_SRC = writeResolved("minuend_dispute.aa", {}, ".e2e_dispute.aa");
const DISPUTE_ADDR = chashOf(fs.readFileSync(DISPUTE_SRC, "utf8"));
const ROLLUP_SRC = writeResolved("minuend_rollup.aa", {
  DISPUTE_AA_HERE: DISPUTE_ADDR,
  // Second dispute slot: unbound (invalid all-zero address, no signer).
  DISPUTE2_AA_HERE: "00000000000000000000000000000000",
}, ".e2e_rollup.aa");
const ROLLUP_ADDR = chashOf(fs.readFileSync(ROLLUP_SRC, "utf8"));
const VAULT_SRC = writeResolved("minuend_vault.aa", { ROLLUP_AA_HERE: ROLLUP_ADDR, PERP_ASSET_ID_HERE: PERP_ASSET }, ".e2e_vault.aa");
const POOL_FUND_GROSS = 50000000010000; // 50x POOL_MIN net: survives all fraud slashes in this run
const SUBMIT_FEE = 10000; // submits pay only the bounce fee; pool gates
const RACE_REWARD = 20000;
const SLASH_HALF = 500000000000;

let network;
let failures = 0;
async function trigger(wallet, to, data, amount) {
  const r = await wallet.triggerAaWithData({ toAddress: to, amount, data });
  if (r.error) throw new Error(`trigger ${JSON.stringify(data).slice(0, 60)}: ${r.error}`);
  await network.witnessUntilStable(r.unit);
  return r;
}

async function triggerBounce(wallet, to, data, amount, needle) {
  const r = await wallet.triggerAaWithData({ toAddress: to, amount, data });
  if (r.error) {
    // Direct composer/wallet error already carries the bounce reason.
    if (String(r.error).includes(needle)) {
      console.log(`bounce ok: '${needle}'`);
      return r;
    }
    failures++;
    console.error(`FAIL: expected bounce '${needle}' got error ${r.error} for ${JSON.stringify(data).slice(0, 80)}`);
    return r;
  }
  await network.witnessUntilStable(r.unit);
  // Bounces surface on the AA response unit, not the trigger result.
  const res = await network.getAaResponseToUnit(r.unit).catch(() => null);
  const log = JSON.stringify(res || {});
  if (log.includes(needle)) {
    console.log(`bounce ok: '${needle}'`);
    return r;
  }
  failures++;
  console.error(`FAIL: expected bounce '${needle}' got response ${log.slice(0, 200)} for ${JSON.stringify(data).slice(0, 80)}`);
  console.error(`FULL RESPONSE: ${log.slice(0, 2000)}`);
  return r;
}

async function vars(aa) {
  const v = await (network.wallet.operator || network.wallet.challenger).readAAStateVars(aa);
  return v.vars || v;
}

// Full bounce diagnostics: reason first, then the response (never sliced
// short — CI failures must be diagnosable from one log line).
function bounceDetail(res) {
  const r = (res && res.response) || {};
  const reason = r.bounce_message || r.response_error || "";
  return (reason ? reason + " :: " : "") + JSON.stringify(r).slice(0, 1500);
}

// Genesis witness tree: the height-1 submit commits WIT_ROOT, so every
// k==0 predicate (pre_wit == wit_root_1) proves leaves against this tree.
// Deposit scenario uses DEP_ACCT (old account, pre col 1000000); the h3
// filler tree uses FILL_TAKER (flat) + META1. All proofs below are real
// merkle.getMerkleProof paths — no dummy self-proofs.
const DEP_ACCT = "a".repeat(64);
const DEP_PRE = `bal:${DEP_ACCT}:0:1000000:0`;
const FILL_TAKER = "b".repeat(64);
const FILL_TAKER_PRE = `bal:${FILL_TAKER}:0:0:0`;
const META1 = `meta:1:1:1000:500:5:100:0:100:0:0`;
const META2 = `meta:2:1:1000:500:5:100:0:100:0:0`;
const POS2 = `pos:${FILL_TAKER}:2:50000000:90000000`;
const GENESIS_LEAVES = [DEP_PRE, FILL_TAKER_PRE, META1, META2, POS2].sort();
const WIT_ROOT = merkle.getMerkleRoot(GENESIS_LEAVES);
const GEN_WIT_COUNT = GENESIS_LEAVES.length;
// ocore canonical JSON bans empty arrays: a single-leaf merkle proof has
// `"siblings":[]` and the whole trigger is uncomposable. Pad every proof
// array to >= 2 leaves so every proof carries >= 1 sibling. 'pad:' sorts
// after all leaf domains (acct/meta/pos), keeping after-max geometry.
function pad2(arr, tag) {
  if (arr.length >= 2) return arr;
  return arr.concat([`pad:${tag}:${"z".repeat(16)}`]);
}
function b6444(seed) {
  const h = crypto.createHash("sha256").update(seed, "utf8").digest("base64");
  return h; // exactly 44 chars
}

const TRACE_ROOT = b6444("trace-root");
const UNITS_ROOT = b6444("units-root");
const UNITS_SET_ROOT = b6444("units-set-root");
const OPS_ROOT = b6444("ops-root");
const COUNTS_ROOT = b6444("counts-root");
const STATE_ROOT = sha256Hex("state-1");
const PREV_ROOT = sha256Hex("genesis");
const FOREST = sha256Hex("f0").repeat(16); // 1024 hex

function submitData(height, stateRoot, prev) {
  return {
    submit: 1,
    chain_id: "minuend-v2",
    assertion_version: 1,
    height,
    state_root: stateRoot,
    prev_state_hash: prev,
    aa_forest: FOREST,
    // #37-4: real fold binding — forest hash must equal sha256(forest).
    aa_root: sha256Hex(FOREST),
    wit_root: WIT_ROOT,
    trace_root: TRACE_ROOT,
    units_root: UNITS_ROOT,
    units_set_root: UNITS_SET_ROOT,
    ops_root: OPS_ROOT,
    counts_root: COUNTS_ROOT,
    unit_count: 1,
    wit_count: GEN_WIT_COUNT,
  };
}
// Single-package inline DA: full header scalars + frames_blob (gzip of the
// `\n`-joined frames, base64). Derived from the submit so header roots match
// the commitment; the AA only reads the submit, but the blob path is exercised.
function headerFromSubmit(sd, frameOp) {
  const frame = JSON.stringify({ u: { op: "x" }, t: sd.trace_root, o: frameOp || "x", c: "1" });
  const blob = zlib.gzipSync(Buffer.from(frame, "utf8")).toString("base64");
  const raw = zlib.gunzipSync(Buffer.from(blob, "base64"));
  return {
    chain_id: sd.chain_id || "minuend-v2",
    height: sd.height,
    prev_state_hash: sd.prev_state_hash,
    state_root: sd.state_root,
    aa_root: sha256Hex(sd.aa_forest || ""),
    aa_shard_roots: Array(16).fill(sha256Hex("shard")),
    last_unit: sha256Hex("last"),
    seq: sd.height,
    assertion_version: sd.assertion_version || 1,
    wit_root: sd.wit_root,
    trace_root: sd.trace_root,
    units_root: sd.units_root,
    units_set_root: sd.units_set_root,
    unit_count: sd.unit_count,
    wit_count: sd.wit_count,
    ops_root: sd.ops_root,
    counts_root: sd.counts_root,
    frames_blob: blob,
    data_root: crypto.createHash("sha256").update(raw).digest("hex"),
  };
}
function tempDataMsg(data) {
  return {
    app: "temp_data",
    payload_location: "inline",
    payload: {
      data_length: require("ocore/object_length.js").getLength(data, true),
      data_hash: require("ocore/object_hash.js").getBase64Hash(data, true),
      data,
    },
  };
}
async function sendCombinedSubmit(wallet, height, stateRoot, prev) {
  const sd = submitData(height, stateRoot, prev);
  const header = headerFromSubmit(sd);
  const r = await wallet.sendMulti({
    messages: [
      tempDataMsg(header),
      { app: "data", payload: sd },
    ],
    base_outputs: [{ address: ROLLUP_ADDR, amount: SUBMIT_FEE }],
  });
  if (r.error) throw new Error("combined submit failed: " + r.error);
  await network.witnessUntilStable(r.unit);
  // sendMulti reports composer errors only; the AA bounce surfaces on the
  // response unit — fail fast here instead of cascading 'no height' later.
  const res = await network.getAaResponseToUnit(r.unit).catch(() => null);
  const log = JSON.stringify(res || {});
  if (log.includes('"bounced":true')) {
    throw new Error("combined submit bounced: " + log.slice(0, 1500));
  }
  return r;
}

async function main() {
  console.log("rollup address (precomputed):", ROLLUP_ADDR);
  console.log("dispute address (precomputed):", DISPUTE_ADDR);

  network = await Network.create()
    .with.agent({ rollup: ROLLUP_SRC })
    .with.agent({ dispute: DISPUTE_SRC })
    .with.agent({ vault: VAULT_SRC })
    .with.wallet({ operator: 2e14 })
    .with.wallet({ challenger: 1e13 })
    .run();
  const { operator, challenger } = network.wallet;
  const rollup = network.agent.rollup;
  const dispute = network.agent.dispute;
  const vault = network.agent.vault;
  if (rollup !== ROLLUP_ADDR) throw new Error(`rollup address mismatch: ${rollup} != ${ROLLUP_ADDR}`);
  console.log("network up:", { rollup, dispute, vault });

  // ---- 1. bind dispute ------------------------------------------------------
  await trigger(operator, dispute, { bind: 1, rollup: ROLLUP_ADDR }, 20000);
  let st = await vars(rollup);
  if (String(st.dispute_aa) !== dispute) throw new Error("dispute_aa not set: " + JSON.stringify(st.dispute_aa));
  if (st.dispute2_aa) throw new Error("second dispute slot must stay unbound: " + JSON.stringify(st.dispute2_aa));
  console.log("1. bind ok — dispute_aa set, dispute2_aa unbound");
  // #13: a foreign sender (wallet or any other AA) cannot set_dispute —
  // the rollup only accepts the two addresses hardcoded into its def.
  await triggerBounce(operator, rollup, { set_dispute: 1 }, 20000, "not authorized");
  await triggerBounce(operator, rollup, { set_dispute2: 1 }, 20000, "not authorized");
  // A second bind succeeds on the dispute AA (it just re-forwards), but the
  // rollup bounces the secondary 'not authorized' verdict — dispute_aa var
  // must be unchanged afterwards.
  await trigger(operator, dispute, { bind: 1, rollup: ROLLUP_ADDR }, 20000);
  st = await vars(rollup);
  if (String(st.dispute_aa) !== dispute) throw new Error("double bind overwrote dispute_aa!");

  // ---- 2. pool gate: no pool → 'need pool'; fund {pool:1} → gate passes ----
  const sd = submitData(1, STATE_ROOT, PREV_ROOT);
  await triggerBounce(operator, rollup, Object.assign({}, sd, { height: 1 }), 20000, "need pool");
  await trigger(operator, rollup, { pool: 1 }, POOL_FUND_GROSS);
  st = await vars(rollup);
  if (Number(st["pool_" + (await operator.getAddress())] || 0) < 1000000000000)
    throw new Error("pool not funded: " + JSON.stringify(st["pool_" + (await operator.getAddress())]));
  console.log("2. pool gate ok — funded standing pool");

  // ---- 3. combined submit height 1 --------------------------------------
  await sendCombinedSubmit(operator, 1, STATE_ROOT, PREV_ROOT);
  st = await vars(rollup);
  if (Number(st.last_submitted) !== 1) throw new Error("last_submitted != 1: " + st.last_submitted);
  if (st.state_root_1 !== STATE_ROOT) throw new Error("state_root_1 mismatch");
  if (st.da_unit_1 === undefined) throw new Error("da_unit_1 not pinned");
  // resubmit same height → 'bad submit' (h != last_submitted+1; the
  // 'height taken' gate only applies to a fresh h == last_submitted+1)
  await triggerBounce(operator, rollup, submitData(1, STATE_ROOT, PREV_ROOT), SUBMIT_FEE, "bad submit");
  console.log("3. combined submit ok, resubmit rejected");

  // ---- 4. lock/challenge are dead paths ---------------------------------
  await triggerBounce(operator, rollup, { lock: 1, height: 1 }, 20000, "neither case is true in messages");
  await triggerBounce(operator, rollup, { challenge: 1, height: 1 }, 1000000000000, "neither case is true in messages");
  st = await vars(rollup);
  if (Number(st.frozen_1 || 0) !== 0) throw new Error("height 1 frozen by dead path!");
  console.log("4. lock/challenge have no cases — assertion untouched");

  // ---- 5. finalize windows ----------------------------------------------
  await triggerBounce(operator, rollup, { finalize: 1, height: 1 }, 20000, "cannot finalize");
  await network.timetravel({ shift: "3600s" });
  await trigger(operator, rollup, { finalize: 1, height: 1 }, 20000);
  st = await vars(rollup);
  if (Number(st.last_finalized) !== 1) throw new Error("last_finalized != 1");
  if (Number(st["reward_" + (await operator.getAddress())] || 0) !== RACE_REWARD)
    throw new Error("operator race reward not accrued");
  console.log("5. finalize ok, race reward accrued, no sbond credit");
  if (Number(st["sbond_" + (await operator.getAddress())] || 0) !== 0)
    throw new Error("finalize must not credit sbond under pool model");

  // ---- 6. honest deposit predicate bounces 'no fraud' --------------------
  // All proofs are real merkle.getMerkleProof paths. post_wit commits a
  // single-leaf post tree [postLeaf]; pre leaves prove in GENESIS_LEAVES.
  const acct = DEP_ACCT;
  const opD = "d:" + acct + ":0:100000";
  const preLeaf = DEP_PRE;
  const postLeaf = `bal:${acct}:0:1100000:0`;
  const OPS1 = pad2([opD], "ops1");
  const POST1 = pad2([postLeaf], "post1");
  const POST_WIT1 = merkle.getMerkleRoot(POST1);
  const TRACE1 = pad2([POST_WIT1], "trace1");
  const OPS_ROOT1 = merkle.getMerkleRoot(OPS1);
  const TRACE_ROOT1 = merkle.getMerkleRoot(TRACE1);
  // Height 2 submit carrying the REAL roots the predicates stale-check.
  // Each scenario needs a FRESH height-2 candidate: a second submit to the
  // same live height bounces 'height taken' and the AA keeps the ORIGINAL
  // committed roots, so every predicate would stale-root. Pattern: submit →
  // prove fraud (frozen=2, height reopens) → next scenario re-submits.
  async function submitH2(opsRoot, traceRoot, unitsSetRoot, witRoot, witCount) {
    const sd = submitData(2, STATE_ROOT, STATE_ROOT);
    sd.ops_root = opsRoot;
    sd.trace_root = traceRoot;
    sd.units_root = UNITS_SET_ROOT;
    sd.units_set_root = unitsSetRoot;
    sd.unit_count = 1;
    sd.wit_root = witRoot || WIT_ROOT;
    sd.wit_count = witCount || GEN_WIT_COUNT;
    const h2header = headerFromSubmit(sd);
    const r = await operator.sendMulti({
      messages: [
        tempDataMsg(h2header),
        { app: "data", payload: sd },
      ],
      base_outputs: [{ address: rollup, amount: SUBMIT_FEE }],
    });
    if (r.error) throw new Error("h2 submit failed: " + r.error);
    await network.witnessUntilStable(r.unit);
    const res = await network.getAaResponseToUnit(r.unit).catch(() => null);
    if (res && res.response && res.response.bounced)
      throw new Error("h2 submit bounced: " + bounceDetail(res));
  }
  // H3 pre-tree (genesis leaves + one padding account) is hoisted here because
  // scenario 8's honest h2 submit must ALREADY commit it as wit_root_2:
  // every h3 k=0 predicate anchors pre_wit on wit_root_2.
  const PAD_ACCT = `bal:${"c".repeat(64)}:0:5:0`;
  const H3_PRE = [DEP_PRE, FILL_TAKER_PRE, META1, META2, POS2, PAD_ACCT].sort();
  const H3_PRE_WIT = merkle.getMerkleRoot(H3_PRE);
  const H3_PRE_IDX = {};
  H3_PRE.forEach((l, i) => { H3_PRE_IDX[l] = i; });
  // h3 commits ONE real unit: predicates bind a unit to units_root via
  // units_proof (index == k), so the committed root must be a genuine
  // merkle root over a unit-hex array, not a seed hash.
  const H3_UNIT_HEX = sha256Hex("h3-unit");
  const UNITS3 = pad2([H3_UNIT_HEX], "units3");
  const UNITS3_ROOT = merkle.getMerkleRoot(UNITS3);
  const UNITS3_PROOF = merkle.getMerkleProof(UNITS3, 0);
  async function triggerVerdict(wallet, to, data, amount, what) {
    const t = await trigger(wallet, to, data, amount);
    const r = await network.getAaResponseToUnit(t.unit).catch(() => null);
    const inner = r && r.response && (r.response.response || r.response);
    if (r && r.response && r.response.bounced)
      throw new Error(what + " bounced: " + bounceDetail(r));
    await network.witnessUntilStable(r.response.response_unit);
  }
  const forcedOmit = sha256Hex("forced-unit");
  await trigger(operator, rollup, { force: 1, unit_id: forcedOmit }, 20000);
  await network.timetravel({ shift: "60s" }); // force ts strictly < inbox_upto_2
  const otherId = sha256Hex("other-unit");
  const SET1 = pad2([otherId], "set1");
  const SET_ROOT1 = merkle.getMerkleRoot(SET1);
  // ---- 6. omit: force empty hole (#23) → 'no fraud', height stays live ----
  // The LIAR trace commits here once: scenario 6 cannot freeze, and 7 must
  // not re-submit the same live height ('height taken').
  const LIAR_POST1 = pad2([`bal:${acct}:0:1000000:0`], "liar1");
  const LIAR_WIT1 = merkle.getMerkleRoot(LIAR_POST1);
  const LIAR_TRACE1 = pad2([LIAR_WIT1], "liartrace1");
  const LIAR_TRACE_ROOT1 = merkle.getMerkleRoot(LIAR_TRACE1);
  await submitH2(OPS_ROOT1, LIAR_TRACE_ROOT1, SET_ROOT1);
  const omitProof = {
    rollup: ROLLUP_ADDR,
    trace_root: LIAR_TRACE_ROOT1,
    ops_root: OPS_ROOT1,
    units_root: UNITS_SET_ROOT,
    units_set_root: SET_ROOT1,
    unit_id: forcedOmit,
    left: otherId,
    left_proof: merkle.getMerkleProof(SET1, 0),
  };
  await triggerBounce(challenger, dispute, Object.assign({ pred: "omit", height: 2 }, omitProof), 20000, "no fraud");
  st = await vars(rollup);
  if (Number(st.frozen_2 || 0) !== 0) throw new Error("omit force-hole froze the height!");
  console.log("6. omit force-hole bounced 'no fraud' — height live");

  const depPreIdx = GENESIS_LEAVES.indexOf(preLeaf);

  // ---- 7. deposit fraud on the committed LIAR trace → verdict, slash ----
  const fraudProof = {
    rollup: ROLLUP_ADDR,
    k: 0,
    op: opD,
    ops_proof: merkle.getMerkleProof(OPS1, 0),
    trace_root: LIAR_TRACE_ROOT1,
    ops_root: OPS_ROOT1,
    units_root: UNITS_SET_ROOT,
    units_set_root: SET_ROOT1,
    pre_wit: WIT_ROOT,
    post_wit: LIAR_WIT1,
    post_proof: merkle.getMerkleProof(LIAR_TRACE1, 0),
    pre_leaf: preLeaf,
    post_leaf: LIAR_POST1[0], // col unchanged despite +100 deposit
    pre_leaf_proof: merkle.getMerkleProof(GENESIS_LEAVES, depPreIdx),
    post_leaf_proof: merkle.getMerkleProof(LIAR_POST1, 0),
  };
  await triggerVerdict(challenger, dispute, Object.assign({ pred: "deposit", height: 2 }, fraudProof), 20000, "deposit fraud predicate");
  st = await vars(rollup);
  // Batch-B scenarios re-commit the SAME LIAR fixture at later fresh
  // heights, so the deposit predicate's stale-root check passes.
  async function submitLiarAt(hh) {
    const sd = submitData(hh, STATE_ROOT, STATE_ROOT);
    sd.ops_root = OPS_ROOT1;
    sd.trace_root = LIAR_TRACE_ROOT1;
    sd.units_root = UNITS_SET_ROOT;
    sd.units_set_root = SET_ROOT1;
    sd.wit_root = WIT_ROOT;
    sd.wit_count = GEN_WIT_COUNT;
    const header = headerFromSubmit(sd);
    const r = await operator.sendMulti({
      messages: [tempDataMsg(header), { app: "data", payload: sd }],
      base_outputs: [{ address: rollup, amount: SUBMIT_FEE }],
    });
    if (r.error) throw new Error(`h${hh} LIAR submit failed: ` + r.error);
    await network.witnessUntilStable(r.unit);
    const res = await network.getAaResponseToUnit(r.unit).catch(() => null);
    if (res && res.response && res.response.bounced)
      throw new Error(`h${hh} LIAR submit bounced: ` + bounceDetail(res));
  }
  const chAddr = await challenger.getAddress();
  // First verdict of the run (scenario 6 no longer pays out).
  if (Number(st["slash_reward_" + chAddr] || 0) !== SLASH_HALF)
    throw new Error("slash reward wrong: " + JSON.stringify(st["slash_reward_" + chAddr]));
  // Verdict slashes the standing pool by 5e11 per fraud (1 so far).
  const opAddr = await operator.getAddress();
  const poolNet = POOL_FUND_GROSS - 10000; // {pool:1} credits net of bounce fee
  if (Number(st["pool_" + opAddr] || 0) !== Number(poolNet - SLASH_HALF))
    throw new Error("pool not slashed by fraud: " + JSON.stringify(st["pool_" + opAddr]));
  // Challenger withdraws the banked slash: payout + zeroed key (no double-claim).
  await trigger(challenger, rollup, { claim: "slash" }, 20000);
  st = await vars(rollup);
  if (Number(st["slash_reward_" + chAddr] || 0) !== 0) throw new Error("slash not paid out");
  console.log("7. deposit fraud verdict: height failed, slashed, challenger paid");

  // ---- 8. honest deposit → 'no fraud' (height stays live) ------------------
  // This assertion ALSO commits wit_root_2 = H3_PRE_WIT: every h3 k=0
  // predicate anchors pre_wit on it.
  await submitH2(OPS_ROOT1, TRACE_ROOT1, SET_ROOT1, H3_PRE_WIT, H3_PRE.length);
  const honestProof = {
    rollup: ROLLUP_ADDR,
    k: 0,
    op: opD,
    ops_proof: merkle.getMerkleProof(OPS1, 0),
    trace_root: TRACE_ROOT1,
    ops_root: OPS_ROOT1,
    units_root: UNITS_SET_ROOT,
    units_set_root: SET_ROOT1,
    pre_wit: WIT_ROOT, // k=0, h=2 -> wit_root_1 (genesis tree)
    post_wit: POST_WIT1,
    post_proof: merkle.getMerkleProof(TRACE1, 0),
    pre_leaf: preLeaf,
    post_leaf: postLeaf,
    pre_leaf_proof: merkle.getMerkleProof(GENESIS_LEAVES, depPreIdx),
    post_leaf_proof: merkle.getMerkleProof(POST1, 0),
  };
  await triggerBounce(challenger, dispute, Object.assign({ pred: "deposit", height: 2 }, honestProof), 20000, "no fraud");
  st = await vars(rollup);
  if (Number(st.frozen_2 || 0) !== 0) throw new Error("honest predicate froze the height!");
  console.log("8. honest deposit predicate bounced 'no fraud' — height live");

  // ---- 9. finalize h2, proceed on h3 with real trees -----------------------
  await network.timetravel({ shift: "3600s" });
  await trigger(operator, rollup, { finalize: 1, height: 2 }, 20000);
  st = await vars(rollup);
  // ---- 10. submit h3 committing the honest post tree (taker col -500) ----
  // h3 commits the H3_PRE wit tree; scenario 14 (h4, k=0) anchors its
  // pre_wit on it.
  const takerH = FILL_TAKER;
  // h3 commits a non-financial op at k (x:); deposit heights (h2) keep
  // OPS_ROOT1's d: op.
  const H3_OP = `x:${H3_UNIT_HEX}`;
  const OPS3 = pad2([H3_OP], "ops3");
  const OPS3_ROOT = merkle.getMerkleRoot(OPS3);
  const OPS3_PROOF = merkle.getMerkleProof(OPS3, 0);
  const POST_H = [`bal:${takerH}:0:-500:0`, META1, `pos:${takerH}:1:100000000:100000000`].sort();
  const POST_H_WIT = merkle.getMerkleRoot(POST_H);
  const TRACE_H = pad2([POST_H_WIT], "traceh");
  const TRACE_H_ROOT = merkle.getMerkleRoot(TRACE_H);
  const sd3 = submitData(3, STATE_ROOT, STATE_ROOT);
  sd3.wit_root = H3_PRE_WIT;
  sd3.wit_count = H3_PRE.length;
  sd3.trace_root = TRACE_H_ROOT;
  sd3.ops_root = OPS3_ROOT;
  sd3.units_root = UNITS3_ROOT;
  {
    const h3data = { chain_id: "minuend-v2", height: 3 };
    const r = await operator.sendMulti({
      messages: [
        { app: "temp_data", payload_location: "inline", payload: {
          data_length: require("ocore/object_length.js").getLength(h3data, true),
          data_hash: require("ocore/object_hash.js").getBase64Hash(h3data, true),
          data: h3data } },
        { app: "data", payload: sd3 },
      ],
      base_outputs: [{ address: rollup, amount: SUBMIT_FEE }],
    });
    if (r.error) throw new Error("h3 submit failed: " + r.error);
    await network.witnessUntilStable(r.unit);
    const res = await network.getAaResponseToUnit(r.unit).catch(() => null);
    if (res && res.response && res.response.bounced)
      throw new Error("h3 submit bounced: " + bounceDetail(res));
  }

  // ---- 14. two-package height: deposit-fraud predicate fires, height fails --
  // Scenario 10 left last_submitted=3 (live), so the two-package assertion
  // goes to h4: prev=STATE_ROOT == state_root_3.
  // Two 1-unit packages post first (JS join+base64, no helper binary), then
  // the da_unit header nails the real package hashes + data_root. The fraud
  // verdict proves the multi-package DA reveal feeds the same predicate path
  // as single-package inline.
  const PKG_OP = "d:" + DEP_ACCT + ":0:100000";
  const PKG_OPS = pad2([PKG_OP], "pkgops");
  const PKG_OPS_ROOT = merkle.getMerkleRoot(PKG_OPS);
  const PKG_POST = pad2([`bal:${DEP_ACCT}:0:1000000:0`], "pkgpost");
  const PKG_WIT = merkle.getMerkleRoot(PKG_POST);
  const PKG_TRACE = pad2([PKG_WIT], "pkgtrace");
  const PKG_TRACE_ROOT = merkle.getMerkleRoot(PKG_TRACE);
  const frameA = JSON.stringify({ u: { op: "a" }, t: PKG_TRACE_ROOT, o: PKG_OP, c: "1" });
  const frameB = JSON.stringify({ u: { op: "b" }, t: PKG_TRACE_ROOT, o: PKG_OP, c: "1" });
  const blobA = zlib.gzipSync(Buffer.from(frameA, "utf8")).toString("base64");
  const blobB = zlib.gzipSync(Buffer.from(frameB, "utf8")).toString("base64");
  const rawA = zlib.gunzipSync(Buffer.from(blobA, "base64"));
  const rawB = zlib.gunzipSync(Buffer.from(blobB, "base64"));
  const shaHex = (b) => crypto.createHash("sha256").update(b).digest("hex");
  const sd4pkg = submitData(4, STATE_ROOT, STATE_ROOT);
  sd4pkg.ops_root = PKG_OPS_ROOT;
  sd4pkg.trace_root = PKG_TRACE_ROOT;
  sd4pkg.units_root = UNITS_SET_ROOT;
  sd4pkg.units_set_root = SET_ROOT1;
  // Full header scalars from the submit (same helper as single-package),
  // then packages = REAL package unit hashes (pr.unit) so watchers can
  // get_joint each entry; data_root = sha256 of concatenated blob bytes.
  const h4pkg = headerFromSubmit(sd4pkg, PKG_OP);
  h4pkg.data_root = shaHex(Buffer.concat([rawA, rawB]));
  {
    const pkgMsg = (blob) => ({ app: "temp_data", payload_location: "inline", payload: {
      data_length: require("ocore/object_length.js").getLength({ package_blob: blob }, true),
      data_hash: require("ocore/object_hash.js").getBase64Hash({ package_blob: blob }, true),
      data: { package_blob: blob } } });
    const pr1 = await operator.sendMulti({
      messages: [pkgMsg(blobA)],
      base_outputs: [{ address: await operator.getAddress(), amount: 10000 }],
    });
    if (pr1.error) throw new Error("package 1 post failed: " + pr1.error);
    await network.witnessUntilStable(pr1.unit);
    const pr2 = await operator.sendMulti({
      messages: [pkgMsg(blobB)],
      base_outputs: [{ address: await operator.getAddress(), amount: 10000 }],
    });
    if (pr2.error) throw new Error("package 2 post failed: " + pr2.error);
    await network.witnessUntilStable(pr2.unit);
    delete h4pkg.frames_blob;
    h4pkg.packages = [pr1.unit, pr2.unit];
    const r3p = await operator.sendMulti({
      messages: [
        tempDataMsg(h4pkg),
        { app: "data", payload: sd4pkg },
      ],
      base_outputs: [{ address: rollup, amount: SUBMIT_FEE }],
    });
    if (r3p.error) throw new Error("h4 2-package submit failed: " + r3p.error);
    await network.witnessUntilStable(r3p.unit);
    const res3p = await network.getAaResponseToUnit(r3p.unit).catch(() => null);
    if (res3p && res3p.response && res3p.response.bounced)
      throw new Error("h4 2-package submit bounced: " + bounceDetail(res3p));
  }
  const pkgFraud = {
    rollup: ROLLUP_ADDR,
    k: 0,
    op: PKG_OP,
    ops_proof: merkle.getMerkleProof(PKG_OPS, 0),
    trace_root: PKG_TRACE_ROOT,
    ops_root: PKG_OPS_ROOT,
    units_root: UNITS_SET_ROOT,
    units_set_root: SET_ROOT1,
    pre_wit: H3_PRE_WIT,
    post_wit: PKG_WIT,
    post_proof: merkle.getMerkleProof(PKG_TRACE, 0),
    pre_leaf: DEP_PRE,
    post_leaf: PKG_POST[0],
    pre_leaf_proof: merkle.getMerkleProof(H3_PRE, H3_PRE_IDX[DEP_PRE]),
    post_leaf_proof: merkle.getMerkleProof(PKG_POST, 0),
  };
  await triggerVerdict(challenger, dispute, Object.assign({ pred: "deposit", height: 4 }, pkgFraud), 20000, "2-package deposit fraud predicate");
  st = await vars(rollup);
  if (Number(st.frozen_4) !== 2) throw new Error("2-package fraud did not freeze height");
  console.log("14. 2-package height deposit fraud → frozen=4");
  // ---- 15. re-submit + finalize after fraud works -------------------------
  await sendCombinedSubmit(operator, 4, STATE_ROOT, STATE_ROOT);
  await network.timetravel({ shift: "3600s" });
  // Heights finalize in order: h3 (never frauded away) first, then the
  // re-submitted h4.
  await trigger(operator, rollup, { finalize: 1, height: 3 }, 20000);
  await trigger(operator, rollup, { finalize: 1, height: 4 }, 20000);
  st = await vars(rollup);
  if (Number(st.last_finalized) !== 4) throw new Error("re-finalize after fraud failed");
  console.log("15. re-submit + finalize after fraud ok");
  // ---- 16. pipeline: h5 + h6 with no finalize between ---------------------
  // Occupancy is last_submitted-last_finalized = 2 < 50, so the second submit
  // must NOT bounce. Then timetravel once, finalize in order.
  await sendCombinedSubmit(operator, 5, STATE_ROOT, STATE_ROOT);
  await sendCombinedSubmit(operator, 6, STATE_ROOT, STATE_ROOT);
  st = await vars(rollup);
  if (Number(st.last_submitted) !== 6) throw new Error("pipeline submits failed: " + st.last_submitted);
  if (Number(st.last_finalized) !== 4) throw new Error("pipeline must not finalize early");
  console.log("16. pipeline h5+h6 submitted with no inter-finalize");
  await network.timetravel({ shift: "3600s" });
  await trigger(operator, rollup, { finalize: 1, height: 5 }, 20000);
  await trigger(operator, rollup, { finalize: 1, height: 6 }, 20000);
  st = await vars(rollup);
  if (Number(st.last_finalized) !== 6) throw new Error("pipelined finalize failed");
  console.log("16a. pipelined h5+h6 finalized in order");
  // ---- 17. pool claim when chain idle; pool busy otherwise -----------------
  // Chain idle (ls==lf==6): operator claims the standing pool back.
  const poolBefore = Number(st["pool_" + (await operator.getAddress())] || 0);
  if (!(poolBefore >= 1000000000000)) throw new Error("pool below floor after slashes: " + poolBefore);
  await sendCombinedSubmit(operator, 7, STATE_ROOT, STATE_ROOT);
  await triggerBounce(operator, rollup, { claim: "pool" }, 20000, "pool busy");
  await network.timetravel({ shift: "3600s" });
  await trigger(operator, rollup, { finalize: 1, height: 7 }, 20000);
  await trigger(operator, rollup, { claim: "pool" }, 20000);
  st = await vars(rollup);
  if (Number(st["pool_" + (await operator.getAddress())] || 0) !== 0)
    throw new Error("pool not zeroed after claim");
  console.log("17. pool claim ok when idle, busy otherwise");
  // ---- 18. depleted pool: drained operator bounces 'need pool' --------------
  // Scenario 17 claimed the operator pool to zero — the same state a
  // slash-depleted operator lands in. Its next submit must bounce
  // 'need pool' until a fresh {pool:1} top-up; then the gate reopens.
  await triggerBounce(operator, rollup, submitData(8, STATE_ROOT, STATE_ROOT), 20000, "need pool");
  await trigger(operator, rollup, { pool: 1 }, POOL_FUND_GROSS);
  await sendCombinedSubmit(operator, 8, STATE_ROOT, STATE_ROOT);
  st = await vars(rollup);
  if (Number(st.last_submitted) !== 8) throw new Error("re-submit after pool top-up failed");
  console.log("18. depleted pool bounces 'need pool'; top-up reopens submit");

  // ---- 19. plain h9 submit (the fill_math exact-identity drills that used
  // h9 were removed with the fill dispute AA) -----------------------------
  await sendCombinedSubmit(operator, 9, STATE_ROOT, STATE_ROOT);
  st = await vars(rollup);
  if (Number(st.last_submitted) !== 9) throw new Error("h9 submit did not land");
  console.log("19. h9 submitted");

  // ===== Batch B (#37): 4 aa_root binding / 6 slash debt cap / 7 ls pins //
  // ===== + pool drain / 11 vault balance formula + freshness lock       //
  // ---- 20. aa_root fold binding: bogus (forest, root) pair bounces -----
  // The 1024-hex forest is bound to one sha256 fold the operator cannot
  // decouple (pre-fix the submit gate only length-checked aa_root and
  // stored any pair; finalize/vault trusted the stored 1024-hex forest,
  // letting a detached corpus pay the vault — #37-4's exploit).
  {
    const sdWrong = submitData(10, STATE_ROOT, STATE_ROOT);
    sdWrong.aa_root = sha256Hex("wrong-fold"); // length ok, fold wrong
    await triggerBounce(operator, rollup, sdWrong, SUBMIT_FEE, "bad submit");
    // The right fold stays the same FOREST everywhere else: every other
    // submit in this run (helper submitData) already carries the real
    // fold — assert a correct one is ACCEPTED here, h10 fresh.
    st = await vars(rollup);
    if (Number(st.last_submitted) !== 9) throw new Error("h10 wrong-fold submit must not advance ls: " + st.last_submitted);
    await sendCombinedSubmit(operator, 10, STATE_ROOT, STATE_ROOT);
    st = await vars(rollup);
    if (Number(st.last_submitted) !== 10) throw new Error("h10 honest submit failed");
    if (st.aa_root_10 !== sha256Hex(FOREST)) throw new Error("aa_root_10 fold not stored");
  }
  console.log("20. aa_root fold bound at submit: bogus pair bounces, honest pair lands");

  // ---- 21. slash debt is bounded by the ACTUALLY-seized pool (#37-6) ----
  // Verdict credit must be exactly min(5e11, pool-before-verdict):
  //  21a. pool 50e12 → v(h11) seizes 5e11 (debt 5e11, pool 49.5e12);
  //  21b. drain-by-claim: resubmit h11 honestly (frozen branch), finalize
  //       8..11 so the chain turns idle, {claim:'pool'} drains to 0;
  //  21c. partial-seize needle: pool = 1.4e12; verdicts at h12/h13 seize
  //       5e11 each; verdict at h14 hits a 4e11 pool and must move the
  //       debt by EXACTLY 4e11 (pre-fix credited the fixed 5e11 — the
  //       delta 1e11 = the very overpayment that drained honest pools).
  // Challenger debt baseline: 1 unclaimed earlier verdict (scenario 14) = 5e11.
  let debt = 5e11;
  let pool = 50e12;
  async function oneFraud(hh, preDebt, prePool) {
    await submitLiarAt(hh);
    await triggerVerdict(
      challenger,
      dispute,
      Object.assign({ pred: "deposit", height: hh }, fraudProof),
      20000,
      "deposit fraud predicate h" + hh
    );
    st = await vars(rollup);
    if (Number(st["frozen_" + hh]) !== 2) throw new Error("h" + hh + " verdict did not freeze");
    const seized = Math.min(SLASH_HALF, prePool);
    const afterDebt = Number(st["slash_reward_" + chAddr] || 0);
    const afterPool = Number(st["pool_" + opAddr] || 0);
    if (afterDebt !== preDebt + seized)
      throw new Error(`h${hh} debt ${afterDebt} != banked ${preDebt} + seized ${seized} (pool was ${prePool})`);
    if (afterPool !== prePool - seized)
      throw new Error(`h${hh} pool ${afterPool} != ${prePool} - ${seized}`);
    console.log(`21. h${hh}: seized ${seized}, debt ${afterDebt}, pool ${afterPool}`);
    return [afterDebt, afterPool];
  }
  // Verdict WITHOUT the submit (heights were pipelined earlier).
  async function oneVerdictOnly(hh, preDebt, prePool) {
    await triggerVerdict(
      challenger,
      dispute,
      Object.assign({ pred: "deposit", height: hh }, fraudProof),
      20000,
      "deposit fraud predicate h" + hh
    );
    st = await vars(rollup);
    if (Number(st["frozen_" + hh]) !== 2) throw new Error("h" + hh + " verdict did not freeze");
    const seized = Math.min(SLASH_HALF, prePool);
    const afterDebt = Number(st["slash_reward_" + chAddr] || 0);
    const afterPool = Number(st["pool_" + opAddr] || 0);
    if (afterDebt !== preDebt + seized)
      throw new Error(`h${hh} debt ${afterDebt} != banked ${preDebt} + seized ${seized} (pool was ${prePool})`);
    if (afterPool !== prePool - seized)
      throw new Error(`h${hh} pool ${afterPool} != ${prePool} - ${seized}`);
    console.log(`21. h${hh}: seized ${seized}, debt ${afterDebt}, pool ${afterPool}`);
    return [afterDebt, afterPool];
  }

  [debt, pool] = await oneFraud(11, debt, 50e12);
  // 21b. resubmit h11 honestly, finalize 8..11, claim the pool to 0.
  await sendCombinedSubmit(operator, 11, STATE_ROOT, STATE_ROOT);
  st = await vars(rollup);
  if (Number(st["frozen_11"] || 0) !== 0) throw new Error("h11 resubmit did not un-freeze");
  await network.timetravel({ shift: "3600s" });
  for (const fh of [8, 9, 10, 11]) await trigger(operator, rollup, { finalize: 1, height: fh }, 20000);
  await trigger(operator, rollup, { claim: "pool" }, 20000);
  st = await vars(rollup);
  pool = Number(st["pool_" + opAddr] || 0);
  if (pool !== 0) throw new Error("pool not drained by claim: " + pool);
  console.log("21. pool drained to 0 via idle-chain claim");
  // 21c. PIPELINED multi-height drill (the red-green needle): fund 1e12,
  // submit THREE adjacent LIAR heights (12/13/14) with no interim verdict,
  // then challenge them TOP-DOWN. verdicts seize min(5e11, pool):
  //   v(12): seize 5e11 → pool .5e12;
  //   v(13): seize the residual 5e11 → pool 0;
  //   v(14): pool is EMPTY — must credit ZERO (pre-fix minted a fixed 5e11
  //   out of the shared pool — the run goes red there on debt).
  await trigger(operator, rollup, { pool: 1 }, 1000000010000); // gross 1e12+fee → net +1e12
  pool += 1e12;
  await submitLiarAt(12);
  await submitLiarAt(13);
  await submitLiarAt(14);
  [debt, pool] = await oneVerdictOnly(12, debt, pool);
  [debt, pool] = await oneVerdictOnly(13, debt, pool);
  [debt, pool] = await oneVerdictOnly(14, debt, pool);
  if (pool !== 0 || debt !== 1e12 + 5e11 + 5e11)
    throw new Error(`empty-pool debt wrong: pool=${pool} debt=${debt}`);
  console.log("21. empty-pool verdict credits zero; debt == cumulative seizure");
  // Close out: bank the challenger debt (== cumulative seizure).
  await trigger(challenger, rollup, { claim: "slash" }, 20000);
  st = await vars(rollup);
  if (Number(st["slash_reward_" + chAddr] || 0) !== 0) throw new Error("debt claim did not zero");
  console.log("21. debt paid == cumulative seizure; claim zeroes the ledger");
  // Leave the chain recoverable for scenario 22: the last verdict froze
  // h13; 22's prep resubmits it and finalizes through it.

  // ---- 22. failed height pins the pool; stale heights are dead (#37-7) ---
  // Prep: h12/h13/h14 sit frozen from scenario 21 — resubmit them BOTTOM-UP
  // (each frozen branch binds prev to the predecessor's resubmitted root),
  // finalize 12..14 so lf == 14 == h15-1, then prove:
  //  22a. verdict at h15 keeps last_submitted = 15 (no rollback);
  //  22b. {claim:'pool'} BOUNCES 'pool busy' while the top height is
  //       fraud-failed (pre-fix: ls rolled back to 14 == lf, gate passed,
  //       the pool backing the chain was drained);
  //  22c. a fresh FORWARD submit at h16 is refused while h15 is failed
  //       (pre-fix let a submit chain resume past the failed top);
  //  22d. honest h15 resubmit un-freezes, finalizes, and pool claims work
  //       again.
  await trigger(operator, rollup, { pool: 1 }, POOL_FUND_GROSS); // fund for resubmits
  await sendCombinedSubmit(operator, 12, STATE_ROOT, STATE_ROOT);
  await sendCombinedSubmit(operator, 13, STATE_ROOT, STATE_ROOT);
  await sendCombinedSubmit(operator, 14, STATE_ROOT, STATE_ROOT);
  await network.timetravel({ shift: "3600s" });
  await trigger(operator, rollup, { finalize: 1, height: 12 }, 20000);
  await trigger(operator, rollup, { finalize: 1, height: 13 }, 20000);
  await trigger(operator, rollup, { finalize: 1, height: 14 }, 20000);
  await trigger(operator, rollup, { claim: "pool" }, 20000); // idle chain: drain
  st = await vars(rollup);
  if (Number(st.last_finalized) !== 14) throw new Error("prep finalize failed: " + st.last_finalized);
  await trigger(operator, rollup, { pool: 1 }, 10000000010000); // 10e12 fund (any >= floor works)
  // h15 commits the LIAR fixture → verdict.
  await submitLiarAt(15);
  await triggerVerdict(challenger, dispute, Object.assign({ pred: "deposit", height: 15 }, fraudProof), 20000, "h15 verdict");
  st = await vars(rollup);
  if (Number(st["frozen_15"]) !== 2) throw new Error("h15 verdict did not freeze");
  if (Number(st.last_submitted) !== 15) throw new Error("verdict must PIN last_submitted at 15, got " + st.last_submitted);
  // 22b. pool claim refused while the failed top stands.
  await triggerBounce(operator, rollup, { claim: "pool" }, 20000, "pool busy");
  // 22c. forward submit past the failed top is refused.
  await triggerBounce(operator, rollup, submitData(16, STATE_ROOT, STATE_ROOT), SUBMIT_FEE, "prev mismatch");
  // 22d. resubmit h15 honestly (frozen branch, prev == state_root_14).
  await sendCombinedSubmit(operator, 15, STATE_ROOT, STATE_ROOT);
  st = await vars(rollup);
  if (Number(st["frozen_15"] || 0) !== 0) throw new Error("h15 resubmit did not un-freeze");
  if (Number(st.last_submitted) !== 15) throw new Error("h15 resubmit lost the height");
  await network.timetravel({ shift: "3600s" });
  await trigger(operator, rollup, { finalize: 1, height: 15 }, 20000);
  await trigger(operator, rollup, { claim: "pool" }, 20000);
  st = await vars(rollup);
  if (Number(st.last_finalized) !== 15) throw new Error("h15 finalize failed");
  if (Number(st["pool_" + opAddr] || 0) !== 0) throw new Error("pool claim after recovery failed");
  console.log("22. failed top pins ls, blocks pool drain and forward submits; resubmit recovers");
  // Scenario 22 drained the pool to 0 — fund the floor for 24..32.
  await trigger(operator, rollup, { pool: 1 }, POOL_FUND_GROSS);
  // ---- 24. honest PERP deposits never freeze (#37-5) ----------------------
  // d:{acct}:1:{amount} moves PERP = asset 1, a separate bal: row. DEP_ACCT has no asset-1
  // row in the genesis tree, so the pre leg is a pre_absent proof: the
  // row key `bal:{acct}:1:` sorts between the ADJACENT genesis members
  // DEP_PRE (index 0) and FILL_TAKER_PRE (index 1).
  // Fixture: no PERP row → post bal:{acct}:1:50000:0 with op
  // d:{acct}:1:50000, committed at fresh h16.
  // LIAR first (verdict freezes h16), honest second (frozen-branch
  // resubmit, then 'no fraud'): a live height cannot be submitted twice.
  const govAcct = DEP_ACCT;
  const govOp = "d:" + govAcct + ":1:50000";
  const GOV_OPS = pad2([govOp], "govops");
  const GOV_OPS_ROOT = merkle.getMerkleRoot(GOV_OPS);
  const GOV_POST = pad2([`bal:${govAcct}:1:50000:0`], "govpost");
  const GOV_WIT = merkle.getMerkleRoot(GOV_POST);
  const GOV_TRACE = pad2([GOV_WIT], "govtrace");
  const GOV_TRACE_ROOT = merkle.getMerkleRoot(GOV_TRACE);
  const GOV_LIAR = pad2([`bal:${govAcct}:1:50001:0`], "govliar");
  const GOV_LIAR_WIT = merkle.getMerkleRoot(GOV_LIAR);
  const GOV_LIAR_TRACE = pad2([GOV_LIAR_WIT], "govliartrace");
  const GOV_LIAR_TRACE_ROOT = merkle.getMerkleRoot(GOV_LIAR_TRACE);
  async function submitGovAt(traceRoot) {
    const sd = submitData(16, STATE_ROOT, STATE_ROOT);
    sd.ops_root = GOV_OPS_ROOT;
    sd.trace_root = traceRoot;
    sd.units_root = UNITS_SET_ROOT;
    sd.units_set_root = SET_ROOT1;
    sd.wit_root = WIT_ROOT;
    sd.wit_count = GEN_WIT_COUNT;
    const header = headerFromSubmit(sd);
    const r = await operator.sendMulti({
      messages: [tempDataMsg(header), { app: "data", payload: sd }],
      base_outputs: [{ address: rollup, amount: SUBMIT_FEE }],
    });
    if (r.error) throw new Error("h16 gov submit failed: " + r.error);
    await network.witnessUntilStable(r.unit);
    const res = await network.getAaResponseToUnit(r.unit).catch(() => null);
    if (res && res.response && res.response.bounced)
      throw new Error("h16 gov submit bounced: " + bounceDetail(res));
  }
  const govHonest = {
    rollup: ROLLUP_ADDR,
    k: 0,
    op: govOp,
    ops_proof: merkle.getMerkleProof(GOV_OPS, 0),
    trace_root: GOV_TRACE_ROOT,
    ops_root: GOV_OPS_ROOT,
    units_root: UNITS_SET_ROOT,
    units_set_root: SET_ROOT1,
    pre_wit: WIT_ROOT,
    post_wit: GOV_WIT,
    post_proof: merkle.getMerkleProof(GOV_TRACE, 0),
    pre_absent: true,
    left: GENESIS_LEAVES[GENESIS_LEAVES.indexOf(DEP_PRE)],
    left_proof: merkle.getMerkleProof(GENESIS_LEAVES, GENESIS_LEAVES.indexOf(DEP_PRE)),
    right: GENESIS_LEAVES[GENESIS_LEAVES.indexOf(DEP_PRE) + 1],
    right_proof: merkle.getMerkleProof(GENESIS_LEAVES, GENESIS_LEAVES.indexOf(DEP_PRE) + 1),
    post_leaf: GOV_POST[0],
    post_leaf_proof: merkle.getMerkleProof(GOV_POST, 0),
  };
  if (GENESIS_LEAVES.indexOf(DEP_PRE) !== 0 || GENESIS_LEAVES[1] !== FILL_TAKER_PRE)
    throw new Error("gov fixture expects DEP_PRE, FILL_TAKER_PRE adjacent at 0,1");
  // ---- 25. forged gov leg verdicts (#37-5) --------------------------------
  // The LIAR commitment goes first: proven post PERP 50001 (off by one).
  await submitGovAt(GOV_LIAR_TRACE_ROOT);
  // A non-adjacent "absence" pair (index 0 and 2) proves nothing: the
  // challenger cannot fake a fresh row to frame an honest leg.
  await triggerBounce(challenger, dispute, Object.assign({ pred: "deposit", height: 16 }, govHonest, {
    trace_root: GOV_LIAR_TRACE_ROOT,
    post_wit: GOV_LIAR_WIT,
    post_proof: merkle.getMerkleProof(GOV_LIAR_TRACE, 0),
    post_leaf: GOV_LIAR[0],
    post_leaf_proof: merkle.getMerkleProof(GOV_LIAR, 0),
    right: GENESIS_LEAVES[2],
    right_proof: merkle.getMerkleProof(GENESIS_LEAVES, 2),
  }), 20000, "no fraud");
  console.log("25a. non-adjacent absence pair bounces 'no fraud'");
  await triggerVerdict(challenger, dispute, Object.assign({ pred: "deposit", height: 16 }, govHonest, {
    trace_root: GOV_LIAR_TRACE_ROOT,
    post_wit: GOV_LIAR_WIT,
    post_proof: merkle.getMerkleProof(GOV_LIAR_TRACE, 0),
    post_leaf: GOV_LIAR[0],
    post_leaf_proof: merkle.getMerkleProof(GOV_LIAR, 0),
  }), 20000, "gov liar predicate");
  st = await vars(rollup);
  if (Number(st.frozen_16) !== 2) throw new Error("forged gov PERP did not freeze h16");
  console.log("25. forged gov PERP (+1) → frozen=16");
  // ---- 24. honest PERP deposit resubmit never freezes (#37-5) ------------
  // Frozen-branch resubmit of the honest roots, then the same proof shape
  // bounces 'no fraud' — the pre-fix AA judged PERP ops by collateral math and
  // froze this height.
  await submitGovAt(GOV_TRACE_ROOT);
  await triggerBounce(challenger, dispute, Object.assign({ pred: "deposit", height: 16 }, govHonest), 20000, "no fraud");
  st = await vars(rollup);
  if (Number(st.frozen_16 || 0) !== 0) throw new Error("honest gov deposit froze h16!");
  console.log("24. honest PERP deposit bounces 'no fraud' — the arm reads the op's asset-1 row");
  // ---- 26-31: plain submits at h17..h22 (the k=1 fill_math/skip drills
  // that used these heights were removed with the fill predicates) --------
  for (let hh = 17; hh <= 22; hh++) await sendCombinedSubmit(operator, hh, STATE_ROOT, STATE_ROOT);
  st = await vars(rollup);
  if (Number(st.last_submitted) !== 22) throw new Error("h17..h22 submits failed: " + st.last_submitted);
  console.log("26-31. h17..h22 submitted");
  // ---- 32. adjacent heights fraud in turn, then recover in order (#37-8) --
  // h23/h24 pipeline LIAR submits, verdicts top-down (h23 then h24):
  // last_submitted pins at each failed height, then both resubmit honestly
  // bottom-up and finalize in order. Pre-fix the rollback left ls on a
  // zeroed root and the resubmit bounced, stalling finalize forever.
  await trigger(operator, rollup, { pool: 1 }, POOL_FUND_GROSS);
  await submitLiarAt(23);
  await submitLiarAt(24);
  await triggerVerdict(challenger, dispute, Object.assign({ pred: "deposit", height: 23 }, fraudProof), 20000, "h23 verdict");
  st = await vars(rollup);
  if (Number(st.frozen_23) !== 2) throw new Error("h23 verdict did not freeze");
  if (Number(st.last_submitted) !== 23) throw new Error("h23 verdict must pin ls=23, got " + st.last_submitted);
  await triggerVerdict(challenger, dispute, Object.assign({ pred: "deposit", height: 24 }, fraudProof), 20000, "h24 verdict");
  st = await vars(rollup);
  if (Number(st.frozen_24) !== 2) throw new Error("h24 verdict did not freeze");
  if (Number(st.last_submitted) !== 24) throw new Error("h24 verdict must pin ls=24, got " + st.last_submitted);
  console.log("32. h23+h24 fraud in turn, ls pins 23 then 24");
  // Recover bottom-up: h23 first (prev == state_root_22 resubmitted below), then h24
  // (prev == the RESUBMITTED state_root_23).
  await sendCombinedSubmit(operator, 23, STATE_ROOT, STATE_ROOT);
  st = await vars(rollup);
  if (Number(st.frozen_23 || 0) !== 0) throw new Error("h23 resubmit did not un-freeze");
  await sendCombinedSubmit(operator, 24, STATE_ROOT, STATE_ROOT);
  st = await vars(rollup);
  if (Number(st.frozen_24 || 0) !== 0) throw new Error("h24 resubmit did not un-freeze");
  await network.timetravel({ shift: "3600s" });
  // Heights 16..22 were never finalized: advance last_finalized in order
  // before 23/24 can finalize.
  for (let fh = 16; fh <= 22; fh++) {
    await trigger(operator, rollup, { finalize: 1, height: fh }, 20000);
  }
  await trigger(operator, rollup, { finalize: 1, height: 23 }, 20000);
  await trigger(operator, rollup, { finalize: 1, height: 24 }, 20000);
  st = await vars(rollup);
  if (Number(st.last_finalized) !== 24) throw new Error("post-recovery finalize stalled at " + st.last_finalized);
  console.log("32. resubmit bottom-up + finalize in order — chain recovers");
  // ---- 33. P-reject: a rejected ('R:') unit must leave the wit tree as is --
  // h25 honest: post wit == pre wit (wit_root_24 = WIT_ROOT) → 'no fraud'.
  // h26 liar: the R: unit's trace entry differs from wit_root_25 → verdict.
  const R_OP = "R:" + sha256Hex("rejected-unit");
  const R_OPS = pad2([R_OP], "rops");
  async function submitRejectAt(hh, traceArr) {
    const sd = submitData(hh, STATE_ROOT, STATE_ROOT);
    sd.ops_root = merkle.getMerkleRoot(R_OPS);
    sd.trace_root = merkle.getMerkleRoot(traceArr);
    const header = headerFromSubmit(sd, R_OP);
    const r = await operator.sendMulti({
      messages: [tempDataMsg(header), { app: "data", payload: sd }],
      base_outputs: [{ address: rollup, amount: SUBMIT_FEE }],
    });
    if (r.error) throw new Error(`h${hh} reject submit failed: ` + r.error);
    await network.witnessUntilStable(r.unit);
    const res = await network.getAaResponseToUnit(r.unit).catch(() => null);
    if (res && res.response && res.response.bounced)
      throw new Error(`h${hh} reject submit bounced: ` + bounceDetail(res));
  }
  const rejectProof = (traceArr) => ({
    rollup: ROLLUP_ADDR,
    k: 0,
    op: R_OP,
    ops_proof: merkle.getMerkleProof(R_OPS, 0),
    trace_root: merkle.getMerkleRoot(traceArr),
    ops_root: merkle.getMerkleRoot(R_OPS),
    pre_wit: WIT_ROOT,
    post_wit: traceArr[0],
    post_proof: merkle.getMerkleProof(traceArr, 0),
  });
  const R_HONEST = pad2([WIT_ROOT], "rtrace");
  await submitRejectAt(25, R_HONEST);
  await triggerBounce(challenger, dispute, Object.assign({ pred: "reject", height: 25 }, rejectProof(R_HONEST)), 20000, "no fraud");
  st = await vars(rollup);
  if (Number(st.frozen_25 || 0) !== 0) throw new Error("honest rejected unit froze h25!");
  console.log("33. honest R: unit (wit unchanged) bounces 'no fraud'");
  const R_LIAR = pad2([b6444("moved-by-rejected-unit")], "rtrace");
  await submitRejectAt(26, R_LIAR);
  await triggerVerdict(challenger, dispute, Object.assign({ pred: "reject", height: 26 }, rejectProof(R_LIAR)), 20000, "reject fraud predicate");
  st = await vars(rollup);
  if (Number(st.frozen_26) !== 2) throw new Error("reject verdict did not freeze h26: " + st.frozen_26);
  console.log("34. R: unit that moved the wit tree → reject verdict, h26 frozen");
  // ---- 35-40. deposit/withdraw math beyond Oscript's 15 digits -----------
  // An 18-digit row: the old arm compared floats, so a post balance off by
  // one passed as honest. Every height from h26 commits BIG_ROOT as its
  // wit_root, so each k==0 claim at h27+ proves its pre row there.
  const BIG_ACCT = "d".repeat(64);
  const BIG_PRE = `bal:${BIG_ACCT}:0:123456789012345678:5`;
  const BIG_LEAVES = [BIG_PRE, DEP_PRE].sort();
  const BIG_ROOT = merkle.getMerkleRoot(BIG_LEAVES);
  async function submitBigAt(hh, opsArr, traceArr) {
    const sd = submitData(hh, STATE_ROOT, STATE_ROOT);
    sd.ops_root = merkle.getMerkleRoot(opsArr);
    sd.trace_root = merkle.getMerkleRoot(traceArr);
    sd.wit_root = BIG_ROOT;
    sd.wit_count = BIG_LEAVES.length;
    const header = headerFromSubmit(sd, opsArr[0]);
    const r = await operator.sendMulti({
      messages: [tempDataMsg(header), { app: "data", payload: sd }],
      base_outputs: [{ address: rollup, amount: SUBMIT_FEE }],
    });
    if (r.error) throw new Error(`h${hh} big submit failed: ` + r.error);
    await network.witnessUntilStable(r.unit);
    const res = await network.getAaResponseToUnit(r.unit).catch(() => null);
    if (res && res.response && res.response.bounced)
      throw new Error(`h${hh} big submit bounced: ` + bounceDetail(res));
  }
  // Submit op at hh with the post row postLeaf; returns the claim.
  async function bigAt(hh, op, postLeaf, tag) {
    const ops = pad2([op], "bops" + tag);
    const post = pad2([postLeaf], "bpost" + tag);
    const trace = pad2([merkle.getMerkleRoot(post)], "btrace" + tag);
    await submitBigAt(hh, ops, trace);
    return {
      rollup: ROLLUP_ADDR,
      height: hh,
      k: 0,
      op,
      ops_proof: merkle.getMerkleProof(ops, 0),
      trace_root: merkle.getMerkleRoot(trace),
      ops_root: merkle.getMerkleRoot(ops),
      units_root: UNITS_ROOT,
      units_set_root: UNITS_SET_ROOT,
      pre_wit: BIG_ROOT,
      pre_leaf: BIG_PRE,
      pre_leaf_proof: merkle.getMerkleProof(BIG_LEAVES, BIG_LEAVES.indexOf(BIG_PRE)),
      post_wit: trace[0],
      post_proof: merkle.getMerkleProof(trace, 0),
      post_leaf: postLeaf,
      post_leaf_proof: merkle.getMerkleProof(post, 0),
    };
  }
  async function expectFrozen(hh, what) {
    st = await vars(rollup);
    if (Number(st["frozen_" + hh]) !== 2) {
      failures++;
      console.error(`FAIL: ${what}: h${hh} not frozen (${st["frozen_" + hh]})`);
    }
  }
  async function expectLive(hh, what) {
    st = await vars(rollup);
    if (Number(st["frozen_" + hh] || 0) !== 0) {
      failures++;
      console.error(`FAIL: ${what}: h${hh} frozen`);
    }
  }
  // h26 (frozen by 34) re-submits as the anchor that commits BIG_ROOT.
  await submitBigAt(26, R_OPS, R_HONEST);
  const bigDep = "d:" + BIG_ACCT + ":0:1";
  let c = await bigAt(27, bigDep, `bal:${BIG_ACCT}:0:123456789012345679:5`, "35");
  await triggerBounce(challenger, dispute, Object.assign({ pred: "deposit" }, c), 20000, "no fraud");
  await expectLive(27, "honest big deposit");
  console.log("35. honest +1 deposit on an 18-digit row bounces 'no fraud'");
  c = await bigAt(28, bigDep, BIG_PRE, "36");
  await triggerVerdict(challenger, dispute, Object.assign({ pred: "deposit" }, c), 20000, "big deposit liar");
  await expectFrozen(28, "big deposit liar");
  console.log("36. 18-digit row unchanged after +1 deposit → verdict, h28 frozen");
  const bigWd = "w:" + BIG_ACCT + ":0:1:1";
  c = await bigAt(28, bigWd, `bal:${BIG_ACCT}:0:123456789012345677:6`, "37");
  await triggerBounce(challenger, dispute, Object.assign({ pred: "withdraw" }, c), 20000, "no fraud");
  await expectLive(28, "honest big withdraw");
  console.log("37. honest -1 withdraw (W 5→6) on an 18-digit row bounces 'no fraud'");
  c = await bigAt(29, bigWd, `bal:${BIG_ACCT}:0:123456789012345676:6`, "38");
  await triggerVerdict(challenger, dispute, Object.assign({ pred: "withdraw" }, c), 20000, "big withdraw liar");
  await expectFrozen(29, "big withdraw liar");
  console.log("38. 18-digit withdraw off by one → verdict, h29 frozen");
  c = await bigAt(29, bigWd, `bal:${BIG_ACCT}:0:123456789012345677:5`, "39");
  await triggerVerdict(challenger, dispute, Object.assign({ pred: "withdraw" }, c), 20000, "withdraw W liar");
  await expectFrozen(29, "withdraw W liar");
  console.log("39. withdraw that leaves W behind → verdict, h29 frozen");
  c = await bigAt(29, "w:" + BIG_ACCT + ":0:" + "1".repeat(27) + ":2", `bal:${BIG_ACCT}:0:0:5`, "40");
  await triggerBounce(challenger, dispute, Object.assign({ pred: "withdraw" }, c), 20000, "out of range");
  await expectLive(29, "27-digit amount");
  console.log("40. 27-digit amount bounces 'out of range' (no verdict either way)");
  // Scenario 23 (vault W-watermark drill, #37-11) lives in the standalone
  // test_vault_withdraw_aa.js: its own short chain (h1..h3 with REAL
  // forests) keeps this suite inside the 20-minute CI job.


  process.exit(failures === 0 ? 0 : 1);
}

// Oscript is_valid_merkle_proof accepts object proofs {root, siblings, index}.
function mkProof(element, index, root) {
  return { root, index, siblings: [] };
}

main().catch(async (e) => {
  console.error("E2E FAILED:", e && e.stack ? e.stack : e);
  try { if (network) await network.stop(); } catch (_) {}
  process.exit(1);
});
