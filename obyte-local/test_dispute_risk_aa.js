"use strict";
// MINUEND risk dispute E2E — minuend_dispute_risk.aa bound to the rollup's
// second dispute slot, judging REAL batches.
//
// Every scenario comes from the Rust fixture (crates/minuend-watch/src/
// fixture.rs via the gen_risk_fixture example): a signed batch built by
// the engine, honest or tampered by a lying operator, plus the claim the
// watcher's prover builds. Rust has already checked each claim against its
// mirror of the AA; this test checks the AA agrees on-chain.
//
// Child AAs (supply F2; borrow, repay, lpin, lpout F3; health F4/F5 with
// its row AAs hbal/hloan, a multi-trigger walk) prove their predicates and
// send the verdict through the risk AA, the only one the rollup trusts.
//
// Flow: bind the risk AA (set_dispute2), fund the submit pool, then per
// scenario submit the batch's roots at the next height and post the claim.
//   verdict: the height is frozen (2), the challenger is credited the slash,
//            and the next scenario re-submits the same height.
//   honest:  the claim bounces 'no fraud', the height stays live; claims on
//            the same batch share it, the next batch goes on top of it.
// Header negatives (stale roots, bad ops proof, bad side, unbound sender)
// run against the first live honest height.
//
// Windows: aa-testkit cannot start nodes on win32 (see test_settlement_aa.js).
if (process.platform === "win32") {
  console.log("skip: aa-testkit e2e is not supported on win32");
  process.exit(0);
}

const fs = require("fs");
const crypto = require("crypto");
const path = require("path");
const { execFileSync } = require("child_process");
const aaRoot = path.join(__dirname, "..", "vendor", "aa-testkit");
const nm = path.join(aaRoot, "node_modules");
process.env.NODE_PATH = [nm, process.env.NODE_PATH].filter(Boolean).join(path.delimiter);
require("module").Module._initPaths();
const { Testkit } = require(path.join(aaRoot, "main.js"));
const TESTDATA = path.join(__dirname, "testdata-risk");
const { Network } = Testkit({ TESTDATA_DIR: TESTDATA, NETWORK_PORT: 16625 });
const objectHash = require("ocore/object_hash.js");
const parseOjson = require("ocore/formula/parse_ojson").parse;

function sha256Hex(s) {
  return crypto.createHash("sha256").update(s, "utf8").digest("hex");
}
function chashOf(src) {
  let parsed = null;
  parseOjson(src, (err, res) => {
    if (err) throw err;
    parsed = res[1];
  });
  return objectHash.getChash160(["autonomous agent", parsed]);
}
function writeResolved(file, subs, out) {
  let src = fs.readFileSync(path.join(__dirname, "agents", file), "utf8");
  for (const [k, v] of Object.entries(subs)) src = src.split(k).join(v);
  const p = path.join(__dirname, "agents", out);
  fs.writeFileSync(p, src);
  return p;
}

// The rollup hardcodes the risk AA as its second dispute AA; the first
// slot stays unbound here (minuend_dispute.aa has its own E2E).
// Children hash first (they carry no addresses), the risk AA hardcodes
// them, the rollup hardcodes the risk AA.
// pred -> placeholder in the risk AA; each child is minuend_dispute_<pred>.aa
const CHILDREN = {
  supply: "RISK_SUPPLY_AA_HERE",
  borrow: "RISK_BORROW_AA_HERE",
  repay: "RISK_REPAY_AA_HERE",
  lpin: "RISK_LPIN_AA_HERE",
  lpout: "RISK_LPOUT_AA_HERE",
  health: "RISK_HEALTH_AA_HERE",
  venue: "RISK_VENUE_AA_HERE",
  vpost: "RISK_VPOST_AA_HERE",
  vpos: "RISK_VPOS_AA_HERE",
  frame: "RISK_FRAME_AA_HERE",
  fend: "RISK_FEND_AA_HERE",
  eval: "RISK_EVAL_AA_HERE",
  eint: "RISK_EINT_AA_HERE",
  pflow: "RISK_PFLOW_AA_HERE",
  pfchain: "RISK_PFCHAIN_AA_HERE",
  pfsum: "RISK_PFSUM_AA_HERE",
  liq: "RISK_LIQ_AA_HERE",
  liqx: "RISK_LIQX_AA_HERE",
  liqp: "RISK_LIQP_AA_HERE",
  liqs: "RISK_LIQS_AA_HERE",
  bond: "RISK_BOND_AA_HERE",
  liqm: "RISK_LIQM_AA_HERE",
};
// The health AA (F4/F5 walk) hardcodes its two row AAs, and liqm (H20
// step 2) the liqv row AA: those hash first.
const ROW_SRC = {
  hbal: writeResolved("minuend_dispute_hbal.aa", {}, ".e2e_risk_hbal.aa"),
  hloan: writeResolved("minuend_dispute_hloan.aa", {}, ".e2e_risk_hloan.aa"),
  liqv: writeResolved("minuend_dispute_liqv.aa", {}, ".e2e_risk_liqv.aa"),
};
const ROW_ADDR = {
  hbal: chashOf(fs.readFileSync(ROW_SRC.hbal, "utf8")),
  hloan: chashOf(fs.readFileSync(ROW_SRC.hloan, "utf8")),
  liqv: chashOf(fs.readFileSync(ROW_SRC.liqv, "utf8")),
};
const CHILD_SRC = {};
for (const pred of Object.keys(CHILDREN))
  CHILD_SRC[pred] = writeResolved(
    `minuend_dispute_${pred}.aa`,
    pred === "health" ? { HEALTH_BAL_AA_HERE: ROW_ADDR.hbal, HEALTH_LOAN_AA_HERE: ROW_ADDR.hloan }
      : pred === "liqm" ? { LIQV_AA_HERE: ROW_ADDR.liqv } : {},
    `.e2e_risk_${pred}.aa`,
  );
const childSubs = {};
for (const [pred, ph] of Object.entries(CHILDREN)) childSubs[ph] = chashOf(fs.readFileSync(CHILD_SRC[pred], "utf8"));
const RISK_SRC = writeResolved("minuend_dispute_risk.aa", childSubs, ".e2e_risk.aa");
const RISK_ADDR = chashOf(fs.readFileSync(RISK_SRC, "utf8"));
const ROLLUP_SRC = writeResolved("minuend_rollup.aa", {
  DISPUTE_AA_HERE: "00000000000000000000000000000000",
  DISPUTE2_AA_HERE: RISK_ADDR,
}, ".e2e_risk_rollup.aa");
const ROLLUP_ADDR = chashOf(fs.readFileSync(ROLLUP_SRC, "utf8"));

const SUBMIT_FEE = 10000;
const CHALLENGE_FEE = 20000;
const CHILD_FEE = 30000; // child AAs pass 20000 on to the risk AA
const SLASH_HALF = 500000000000;
const FOREST = sha256Hex("f0").repeat(16);

function fixture() {
  fs.mkdirSync(TESTDATA, { recursive: true });
  const out = execFileSync("cargo", ["run", "-q", "-p", "minuend-watch", "--example", "gen_risk_fixture"], {
    cwd: path.join(__dirname, ".."),
    maxBuffer: 64 << 20,
  }).toString();
  fs.writeFileSync(path.join(TESTDATA, "fixture.json"), out);
  return JSON.parse(out);
}

let network;
let failures = 0;
function fail(msg) {
  failures++;
  console.error("FAIL: " + msg);
}

async function send(wallet, to, data, amount) {
  const r = await wallet.triggerAaWithData({ toAddress: to, amount, data });
  if (r.error) return { error: String(r.error) };
  await network.witnessUntilStable(r.unit);
  const res = await network.getAaResponseToUnit(r.unit).catch(() => null);
  const resp = (res && res.response) || {};
  if (resp.response_unit) await network.witnessUntilStable(resp.response_unit);
  return { resp, log: JSON.stringify(res || {}) };
}
async function expectBounce(wallet, to, data, amount, needle, what) {
  const r = await send(wallet, to, data, amount);
  const text = r.error || r.log;
  if (text.includes(needle) && (r.error || r.resp.bounced)) {
    console.log(`  bounce ok: '${needle}' (${what})`);
  } else {
    fail(`${what}: expected bounce '${needle}', got ${String(text).slice(0, 1500)}`);
  }
}
async function vars(aa) {
  const v = await network.wallet.operator.readAAStateVars(aa);
  return v.vars || v;
}

async function main() {
  const scenarios = fixture();
  console.log(`fixture: ${scenarios.length} scenarios`);
  let net = Network.create()
    .with.agent({ rollup: ROLLUP_SRC })
    .with.agent({ risk: RISK_SRC });
  for (const pred of Object.keys(CHILDREN)) net = net.with.agent({ [pred]: CHILD_SRC[pred] });
  for (const k of Object.keys(ROW_SRC)) net = net.with.agent({ [k]: ROW_SRC[k] });
  network = await net
    .with.wallet({ operator: 2e14 })
    .with.wallet({ challenger: 1e10 })
    .run();
  const { operator, challenger } = network.wallet;
  const rollup = network.agent.rollup;
  const risk = network.agent.risk;
  if (rollup !== ROLLUP_ADDR || risk !== RISK_ADDR) throw new Error("address precompute mismatch");
  const childAa = {};
  for (const [pred, ph] of Object.entries(CHILDREN)) {
    childAa[pred] = network.agent[pred];
    if (childAa[pred] !== childSubs[ph]) throw new Error(`child ${pred} address mismatch`);
  }
  // Where a claim goes: risk-AA predicates to the risk AA, the rest to
  // their child with the risk AA named in the data.
  function target(pred, data) {
    if (!childAa[pred]) return [risk, data, CHALLENGE_FEE];
    return [childAa[pred], Object.assign({ risk }, data), CHILD_FEE];
  }
  for (const k of Object.keys(ROW_SRC))
    if (network.agent[k] !== ROW_ADDR[k]) throw new Error(`row AA ${k} address mismatch`);
  const challengerAddr = await challenger.getAddress();
  // F4/F5 walk: open, then one trigger per leaf (row AAs value bal:/loan:
  // rows and report to the health AA). Every step but the last must land;
  // the last one's response is returned (verdict or 'no fraud' bounce).
  async function walk(s, at) {
    const hl = childAa.health;
    let r = await send(challenger, hl, Object.assign({ pred: "health", step: "open", height: at, rollup }, s.data.open), 10000);
    if (r.error || r.resp.bounced) return { error: "open: " + (r.error || r.log) };
    const steps = s.data.steps;
    for (let i = 0; i < steps.length; i++) {
      const st = steps[i];
      const last = i === steps.length - 1;
      const n0 = Number((await vars(hl))["n_" + challengerAddr]);
      if (st.aa === "health") {
        r = await send(challenger, hl, Object.assign({ pred: "health", step: "row", risk }, st.data), last ? CHILD_FEE : 10000);
      } else {
        r = await send(challenger, network.agent[st.aa], Object.assign({ health: hl }, st.data), 20000);
      }
      if (last) return r;
      if (r.error || r.resp.bounced) return { error: `step ${i} (${st.aa}): ` + (r.error || r.log) };
      const n1 = Number((await vars(hl))["n_" + challengerAddr]);
      if (n1 <= n0) return { error: `step ${i} (${st.aa}) did not advance the walk (n ${n0} -> ${n1})` };
    }
    return { error: "empty walk" };
  }
  const operatorAddr = await operator.getAddress();

  // ---- 1. bind ----------------------------------------------------------
  let r = await send(operator, risk, { bind: 1, rollup }, 20000);
  if (r.error || r.resp.bounced) throw new Error("bind failed: " + (r.error || r.log));
  let st = await vars(rollup);
  if (st.dispute2_aa !== risk) throw new Error("dispute2_aa not bound: " + JSON.stringify(st.dispute2_aa));
  await expectBounce(operator, risk, { bind: 1, rollup: "not-an-address" }, 20000, "bad rollup", "bind with a bad rollup");
  // A wallet cannot send verdicts: only the bound dispute addresses can.
  await expectBounce(operator, rollup, { verdict: "fraud", height: 1, challenger: challengerAddr }, 20000, "not dispute", "verdict from a wallet");
  await expectBounce(operator, risk, { verdict: "fraud", rollup, height: 1, challenger: challengerAddr }, 20000, "not a risk child", "forged child verdict");
  console.log("1. risk AA bound to the second dispute slot");

  // ---- 2. pool ----------------------------------------------------------
  await send(operator, rollup, { pool: 1 }, 20 * 1000000000000 + 10000);
  console.log("2. submit pool funded");

  // ---- 3. scenarios -------------------------------------------------------
  let h = 1;
  const roots = { 0: sha256Hex("genesis") }; // state root per height
  let seq = 0;
  let firstHonest = null;
  let firstChild = false;
  async function submit(sub) {
    seq++;
    // Every verdict slashes 5e11 from the operator's pool and a submit
    // needs 1e12 left: top it up so the scenario count is not capped.
    if (Number((await vars(rollup))["pool_" + operatorAddr] || 0) < 2 * 1000000000000)
      await send(operator, rollup, { pool: 1 }, 20 * 1000000000000 + 10000);
    const stateRoot = sha256Hex("state-" + seq);
    const sd = Object.assign({
      submit: 1,
      chain_id: "minuend-v2",
      assertion_version: 1,
      height: h,
      state_root: stateRoot,
      prev_state_hash: roots[h - 1],
      aa_forest: FOREST,
      aa_root: sha256Hex(FOREST),
      counts_root: sub.trace_root,
    }, sub);
    const res = await send(operator, rollup, sd, SUBMIT_FEE);
    if (res.error || res.resp.bounced) throw new Error(`submit h${h} failed: ` + (res.error || res.log).slice(0, 1500));
    roots[h] = stateRoot;
  }
  // h: the next height to submit at. Claims on the batch that is already
  // live at a height share that submission (honest claims stack); a
  // verdict freezes the height, so the next batch re-submits it.
  let live = null;
  for (const s of scenarios) {
    const key = JSON.stringify(s.submit);
    let at;
    if (live && live.key === key) {
      at = live.h;
    } else {
      // Height-bound claims (interest) are judged at their batch height:
      // fill the gap with live placeholder heights.
      if (s.height != null) {
        if (h > s.height) throw new Error(`${s.name}: fixture height ${s.height} already passed (h${h})`);
        while (h < s.height) {
          await submit({
            trace_root: crypto.createHash("sha256").update("fill" + h).digest("base64"),
            ops_root: crypto.createHash("sha256").update("fill-ops" + h).digest("base64"),
            units_root: crypto.createHash("sha256").update("fill-u" + h).digest("base64"),
            units_set_root: crypto.createHash("sha256").update("fill-s" + h).digest("base64"),
            unit_count: 1,
            wit_root: crypto.createHash("sha256").update("fill-w" + h).digest("base64"),
            wit_count: 1,
          });
          h++;
        }
      }
      await submit(s.submit);
      at = h;
      live = { h, key };
      h++;
    }
    if (s.pred === "health") {
      const before = Number((await vars(rollup))["slash_reward_" + challengerAddr] || 0);
      const res = await walk(s, at);
      st = await vars(rollup);
      if (!s.verdict) {
        const text = res.error || res.log || "";
        if (res.error && !String(res.error).includes("no fraud")) fail(`${s.name}: ${String(text).slice(0, 1500)}`);
        else if (!res.error && !(res.resp.bounced && text.includes("no fraud"))) fail(`${s.name}: expected 'no fraud', got ${text.slice(0, 1500)}`);
        else if (Number(st["frozen_" + at] || 0) !== 0) fail(`${s.name}: honest h${at} frozen`);
        else console.log(`3. h${at} ${s.name}: honest walk bounced 'no fraud' (${s.data.steps.length + 1} triggers)`);
        continue;
      }
      if (res.error || res.resp.bounced || Number(st["frozen_" + at]) !== 2) {
        fail(`${s.name}: expected a verdict on h${at}, got ${(res.error || res.log).slice(0, 1500)}`);
        continue;
      }
      if (Number(st["slash_reward_" + challengerAddr] || 0) - before !== SLASH_HALF) fail(`${s.name}: slash credit`);
      if ((await vars(risk))["fraud_" + at] !== challengerAddr) fail(`${s.name}: fraud_${at} not recorded by the risk AA`);
      console.log(`3. h${at} ${s.name}: walk verdict (${s.data.steps.length + 1} triggers), h${at} frozen`);
      h = at;
      live = null;
      continue;
    }
    let [aa, data, fee] = target(s.pred, Object.assign({ pred: s.pred, height: at, rollup }, s.data));
    if (s.pred === "liqv") {
      // H20: the rows go to liqv (stored under the challenger), then the
      // hints to liqm, which judges and sends the verdict.
      const r1 = await send(challenger, network.agent.liqv, Object.assign({ pred: "liqv", height: at, rollup }, s.data), 10000);
      if (r1.error || r1.resp.bounced) {
        fail(`${s.name}: liqv rows did not land: ${(r1.error || r1.log).slice(0, 1500)}`);
        continue;
      }
      const d = s.data;
      [aa, data, fee] = [childAa.liqm, { pred: "liqm", risk, astd: d.astd, fq: d.fq, m1: d.m1, q2: d.q2, m2: d.m2 }, CHILD_FEE];
    }
    if (!s.verdict) {
      if (!firstHonest && s.pred !== "liqv") {
        firstHonest = { h: at, aa, data, fee };
        // Header negatives against this live height.
        await expectBounce(challenger, aa, Object.assign({}, data, { trace_root: s.data.ops_root }), fee, "stale roots", "wrong trace root");
        await expectBounce(challenger, aa, Object.assign({}, data, { k: 0 }), fee, "bad ops proof", "k does not match the ops proof");
        await expectBounce(challenger, aa, Object.assign({}, data, { side: "up" }), fee, "bad side", "unknown side");
        await expectBounce(challenger, aa, Object.assign({}, data, { height: at + 70 }), fee, "no height", "height never submitted");
      }
      if (childAa[s.pred] && !firstChild) {
        firstChild = true;
        await expectBounce(challenger, aa, Object.assign({}, data, { risk: "nope" }), fee, "bad risk", "child claim without a risk AA");
      }
      await expectBounce(challenger, aa, data, fee, "no fraud", s.name);
      st = await vars(rollup);
      if (Number(st["frozen_" + at] || 0) !== 0) fail(`${s.name}: honest h${at} frozen`);
      console.log(`3. h${at} ${s.name}: honest claim bounced`);
    } else {
      const before = Number((await vars(rollup))["slash_reward_" + challengerAddr] || 0);
      const res = await send(challenger, aa, data, fee);
      st = await vars(rollup);
      if (res.error || res.resp.bounced || Number(st["frozen_" + at]) !== 2) {
        fail(`${s.name}: expected a verdict on h${at}, got ${(res.error || res.log).slice(0, 1500)}`);
        continue;
      }
      const after = Number(st["slash_reward_" + challengerAddr] || 0);
      if (after - before !== SLASH_HALF) fail(`${s.name}: slash credit ${after - before}`);
      const rv = await vars(risk);
      if (rv["fraud_" + at] !== challengerAddr) fail(`${s.name}: fraud_${at} not recorded by the risk AA`);
      console.log(`3. h${at} ${s.name}: verdict, h${at} frozen`);
      // The frozen height is re-submitted by the next batch.
      h = at;
      live = null;
    }
  }

  // ---- 4. a frozen height cannot be judged twice --------------------------
  st = await vars(rollup);
  if (Number(st.last_submitted) !== h && Number(st.last_submitted) !== h - 1)
    fail("last_submitted drifted: " + st.last_submitted + " h" + h);
  if (firstHonest) {
    await network.timetravel({ shift: "3601s" });
    await expectBounce(challenger, firstHonest.aa, firstHonest.data, firstHonest.fee, "challenge not possible", "claim after the window");
  }
  console.log(`4. done: ${scenarios.length} scenarios, pool left ${(await vars(rollup))["pool_" + operatorAddr]}`);
  await network.stop();
  process.exit(failures === 0 ? 0 : 1);
}

main().catch(async (e) => {
  console.error("E2E FAILED:", e && e.stack ? e.stack : e);
  try { if (network) await network.stop(); } catch (_) {}
  process.exit(1);
});
