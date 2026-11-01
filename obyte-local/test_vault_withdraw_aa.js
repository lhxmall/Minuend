"use strict";

// MINUEND vault withdrawal E2E — #37 items 4 (forest↔hash fold) + 11 (W watermark).
//
// Standalone from test_settlement_aa.js: the withdraw drill needs its own
// short chain (submit h1..h3 carrying REAL sharded forests, finalize in
// order, then withdraw against the finalized forest). Running it inside
// the settlement suite pushes the shared 20-minute CI job over its limit,
// so it lives here with per-step logging.
//
// Flow (all amounts in micro-base; the vault is seeded with a 1 USD deposit):
//   h1: forest F1 leaf (wdAcct, col=1000000, W=0)   → finalize
//       claim {700000 @ W=0} must bounce 'bad claim amount' (nothing debited)
//   h2: forest F2 leaf (wdAcct, col=300000, W=700000) → finalize
//       claim {700000 @ W=700000} PAYS (the issue's shape: sidechain had
//       already debited the 700000; the old min(col,W) gate refused it)
//       → wd_ == 700000
//       replay F1 leaf (W=0, amount 0) → bounces (watermark)
//   h3: forest F3 leaf (wdAcct, col=0, W=1000000)     → finalize
//       claim {300000 @ W=1000000} PAYS → wd_ == 1000000 (no dead-end)
//       replay F3 leaf (amount 1) → bounces 'bad claim amount'
//   multi-asset (C4): a real issued asset stands in for PERP (asset 1).
//       deposits {deposit:1, asset:1} → dep_1_<addr>; mixed base+asset
//       and unknown asset ids bounce.
//   h4: forest F4 adds (wdAcct, asset 1, bal=200, W=300) → finalize
//       asset-1 claim pays the ASSET (wd_1_ == 300, wd_0_ untouched);
//       asset-1 claim built from the asset-0 row bounces 'bad merkle root';
//       asset-1 replay bounces 'bad claim amount'.
//   G1 native mirror: {define_mirror:5} defines the vault's mirror asset
//       (table ids, bad ids, low fee and a second define bounce);
//   h5: forest F5 adds (wdAcct, asset 5, bal=26 digits, W=400) → finalize
//       asset-5 claim pays 400 of the MIRROR (issued) when the 26-digit
//       balance rides as "q<digits>" (plain digits bounce: ocore reads
//       them as a lossy number); replay bounces;
//       the mirror deposited back credits dep_5_ (and is destroyed); the
//       mirror declared as asset 1 bounces.
//
// The forests are built in JS with the SAME fold the vault AA runs
// (leaf = sha256('bal:a:asset:b:w'), node = sha256_hex(left||right), odd
// levels duplicate the last element; empty shards commit sha256("empty:i")).
// A decoy peer keeps every touched bucket at >= 2 members (ocore bans
// empty arrays in trigger data).

if (process.platform === "win32") {
  console.log("SKIP: e2e requires a POSIX env (aa-testkit child env omits APPDATA on win32); see CI e2e job.");
  process.exit(0);
}

const fs = require("fs");
const crypto = require("crypto");
const path = require("path");
const aaRoot = path.join(__dirname, "..", "vendor", "aa-testkit");
const nm = path.join(aaRoot, "node_modules");
process.env.NODE_PATH = [nm, process.env.NODE_PATH].filter(Boolean).join(path.delimiter);
require("module").Module._initPaths();
const { Testkit } = require(path.join(aaRoot, "main.js"));
const { Network } = Testkit({
  TESTDATA_DIR: path.join(__dirname, "testdata-vault-withdraw"),
  NETWORK_PORT: 16617,
});
const objectHash = require("ocore/object_hash.js");
const parseOjson = require("ocore/formula/parse_ojson").parse;

function sha256Hex(s) {
  return crypto.createHash("sha256").update(s, "utf8").digest("hex");
}
function readDef(file) {
  return fs.readFileSync(path.join(__dirname, "agents", file), "utf8");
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
  const p = path.join(__dirname, out);
  fs.writeFileSync(p, src);
  return p;
}

const ROLLUP_ADDR = chashOf(
  readDef("minuend_rollup.aa")
    .split("DISPUTE_AA_HERE").join("00000000000000000000000000000000")
    .split("DISPUTE2_AA_HERE").join("00000000000000000000000000000000")
);
const ROLLUP_SRC = writeResolved("minuend_rollup.aa", {
  DISPUTE_AA_HERE: "00000000000000000000000000000000",
  DISPUTE2_AA_HERE: "00000000000000000000000000000000",
}, ".e2e_vault_rollup.aa");
// The vault's asset table needs the real PERP stand-in id, which exists
// only once the network has issued it: the vault is deployed after run().
const vaultSrcFor = (perp) =>
  writeResolved("minuend_vault.aa", { ROLLUP_AA_HERE: ROLLUP_ADDR, PERP_ASSET_ID_HERE: perp }, ".e2e_vault_withdraw.aa");

const SUBMIT_FEE = 10000;
const STATE_ROOT = sha256Hex("state-1");
const PREV_ROOT = sha256Hex("genesis");
// 44-char witness roots: content-free here (no dispute predicates run).
const b64root = (s) => Buffer.from(sha256Hex(s), "hex").toString("base64");

function submitData(height, stateRoot, prev, forest) {
  return {
    submit: 1,
    chain_id: "minuend-v2",
    assertion_version: 1,
    height,
    state_root: stateRoot,
    prev_state_hash: prev,
    aa_forest: forest,
    aa_root: sha256Hex(forest),
    wit_root: b64root("wit-" + height),
    trace_root: b64root("trace-" + height),
    units_root: b64root("units-" + height),
    units_set_root: b64root("set-" + height),
    ops_root: b64root("ops-" + height),
    counts_root: b64root("counts-" + height),
    unit_count: 1,
    wit_count: 1,
  };
}

let network;
let failures = 0;
async function trigger(wallet, to, data, amount) {
  console.log("trigger:", JSON.stringify(data).slice(0, 90));
  const r = await wallet.triggerAaWithData({ toAddress: to, amount, data });
  if (r.error) throw new Error(`trigger ${JSON.stringify(data).slice(0, 60)}: ${r.error}`);
  await network.witnessUntilStable(r.unit);
  console.log("  stable:", r.unit);
  return r;
}
async function triggerBounce(wallet, to, data, amount, needle) {
  console.log("expect bounce:", needle, JSON.stringify(data).slice(0, 90));
  const r = await wallet.triggerAaWithData({ toAddress: to, amount, data });
  if (r.error) {
    if (String(r.error).includes(needle)) {
      console.log(`  bounce ok (composer): '${needle}'`);
      return r;
    }
    failures++;
    console.error(`FAIL: expected bounce '${needle}' got error ${r.error}`);
    return r;
  }
  await network.witnessUntilStable(r.unit);
  const res = await network.getAaResponseToUnit(r.unit).catch(() => null);
  const log = JSON.stringify(res || {});
  if (log.includes(needle)) {
    console.log(`  bounce ok: '${needle}'`);
    return r;
  }
  failures++;
  console.error(`FAIL: expected bounce '${needle}' got response ${log.slice(0, 1500)}`);
  return r;
}
async function vars(aa) {
  const v = await network.wallet.operator.readAAStateVars(aa);
  return v.vars || v;
}
function bounceDetail(res) {
  const r = (res && res.response) || {};
  const reason = r.bounce_message || r.response_error || "";
  return (reason ? reason + " :: " : "") + JSON.stringify(r).slice(0, 1500);
}

// wd_ watermarks are stored as "q<digits>" (H13: exact past 15 digits).
const wdOf = (v) => (v === undefined || v === null ? "0" : String(v).replace(/^q/, ""));
// --- hex-domain sharded forest (mirrors minuend_state aa_* fns) ---
const wdShard = (addr) => parseInt(sha256Hex(addr).slice(0, 2), 16) & 15;
// Rows are [addr, balance, asset, W]; leaf = sha256('bal:addr:asset:balance:W').
const hexLeafOf = (addr, bal, asset, w) => sha256Hex(`bal:${addr}:${asset}:${bal}:${w}`);
const foldLR = (l, r) => sha256Hex(l + r);
function shardRoot(bucket, addr, wantAsset = 0) {
  let level = bucket.map(([a, c, p, w]) => hexLeafOf(a, c, p, w)).sort();
  // Prove the address's row for the asset being withdrawn.
  const leaf = hexLeafOf(addr, ...bucket.find(([a, , asset]) => a === addr && asset === wantAsset).slice(1));
  let idx = level.indexOf(leaf);
  const sibs = [];
  while (level.length > 1) {
    if (level.length % 2 === 1) level.push(level[level.length - 1]);
    const pairIdx = idx ^ 1;
    sibs.push({ hash: level[pairIdx], right: pairIdx > idx });
    const nxt = [];
    for (let j = 0; j < level.length; j += 2) nxt.push(foldLR(level[j], level[j + 1]));
    level = nxt;
    idx = idx >> 1;
  }
  return [level[0], sibs];
}
function buildForest(pairs, wdAddr, wantAsset = 0) {
  // ocore fatals on EMPTY arrays in trigger data, so the withdrawer's
  // shard bucket must hold >= 2 members for a non-empty proof (same
  // bucket-padding rule as gen_withdraw_proof.rs): deterministic PAD
  // decoys fill whichever shard lacks a second member.
  const all = pairs.slice();
  let pad = 0;
  const inShard = (a, s) => wdShard(a) === s;
  while (!all.some(([a]) => a !== wdAddr && inShard(a, wdShard(wdAddr)))) {
    pad += 1;
    all.push([`PAD${pad}`.padEnd(32, "0"), 500, 0, 0]);
  }
  const buckets = Array.from({ length: 16 }, () => []);
  for (const pr of all) buckets[wdShard(pr[0])].push(pr);
  const wdBucket = buckets[wdShard(wdAddr)];
  const [wdRoot, sibs] = shardRoot(wdBucket, wdAddr, wantAsset);
  if (sibs.length === 0) throw new Error("withdrawer shard proof is empty after padding");
  const roots = [];
  for (let i = 0; i < 16; i++) {
    if (buckets[i].length === 0) { roots[i] = sha256Hex("empty:" + i); continue; }
    const [r] = shardRoot(buckets[i], buckets[i][0][0], buckets[i][0][2]);
    roots[i] = r;
  }
  roots[wdShard(wdAddr)] = wdRoot;
  return { roots, sibs, shard: wdShard(wdAddr) };
}

async function main() {
  network = await Network.create()
    .with.asset({ perp: {} })
    .with.agent({ rollup: ROLLUP_SRC })
    .with.wallet({ operator: { base: 2e14, perp: 1e9 } })
    .run();
  const { operator } = network.wallet;
  const rollup = network.agent.rollup;
  const perp = network.asset.perp;
  const dv = await network.deployer.deployAgent(vaultSrcFor(perp));
  if (dv.error) throw new Error("vault deploy failed: " + dv.error);
  await network.witnessUntilStable(dv.unit);
  const vault = dv.address;
  console.log("perp stand-in asset:", perp);
  if (rollup !== ROLLUP_ADDR) throw new Error(`rollup address mismatch: ${rollup} != ${ROLLUP_ADDR}`);
  console.log("network up:", { rollup, vault });
  const wdAcct = await operator.getAddress();
  const DECOY = "5B7BJSCMFQYUOLDLJHROMOKC5QCLPZLK3UEE4O25";
  console.log("withdrawer:", wdAcct, "shard:", wdShard(wdAcct));

  console.log("step 1: fund pool + seed vault deposit");
  await trigger(operator, rollup, { pool: 1 }, 10000000010000);
  const dep = await operator.triggerAaWithData({
    toAddress: vault, amount: 1000000 + 10000, data: { deposit: 1 },
  });
  if (dep.error) throw new Error("vault deposit failed: " + dep.error);
  await network.witnessUntilStable(dep.unit);
  console.log("  vault seeded");

  async function submitForest(hh, pairs, wantAsset = 0) {
    const forest = buildForest(pairs, wdAcct, wantAsset);
    console.log(`step: submit h${hh} forest (shard ${forest.shard}, ${forest.sibs.length} siblings)`);
    const sd = submitData(hh, STATE_ROOT, hh === 1 ? PREV_ROOT : STATE_ROOT, forest.roots.join(""));
    await trigger(operator, rollup, sd, SUBMIT_FEE);
    const st = await vars(rollup);
    if (Number(st.last_submitted) !== hh) throw new Error(`h${hh} did not land`);
    if (st["aa_root_" + hh] !== sha256Hex(forest.roots.join("")))
      throw new Error(`aa_root_${hh} not stored`);
    return forest;
  }
  async function finalize(hh) {
    await network.timetravel({ shift: "3600s" });
    await trigger(operator, rollup, { finalize: 1, height: hh }, 20000);
    const st = await vars(rollup);
    if (Number(st.last_finalized) !== hh) throw new Error(`h${hh} not finalized`);
    console.log(`  h${hh} finalized`);
  }
  async function withdrawOk(forest, amount, withdrawn, col, wantWd, asset = 0) {
    console.log(`step: withdraw asset=${asset} amount=${amount} withdrawn=${withdrawn} col=${col}`);
    const r = await operator.triggerAaWithData({
      toAddress: vault, amount: 20000,
      data: {
        withdraw: 1, asset, amount, withdrawn, leaf_account: wdAcct,
        balance: String(col), shard: forest.shard, proof: forest.sibs,
      },
    });
    if (r.error) throw new Error("withdraw trigger failed: " + r.error);
    await network.witnessUntilStable(r.unit);
    const res = await network.getAaResponseToUnit(r.unit).catch(() => null);
    if (JSON.stringify(res || {}).includes('"bounced":true'))
      throw new Error("withdraw bounced: " + bounceDetail(res));
    const st = await vars(vault);
    const key = `wd_${asset}_${wdAcct}`;
    if (wdOf(st[key]) !== String(wantWd))
      throw new Error(`${key} == ${st[key]}, want ${wantWd}`);
    console.log(`  paid, ${key} == ${wantWd}`);
    return r;
  }

  // h1: (col=1e6, W=0) — nothing debited, nothing payable.
  const f1 = await submitForest(1, [[wdAcct, 1000000, 0, 0], [DECOY, 500, 0, 0]]);
  await finalize(1);
  await triggerBounce(operator, vault, {
    withdraw: 1, amount: 700000, withdrawn: 0, leaf_account: wdAcct,
    balance: "1000000", shard: f1.shard, proof: f1.sibs,
  }, 20000, "bad claim amount");
  console.log("  h1: zero-W claim refused");

  // h2: (col=300000, W=700000) — the issue's shape pays its pending 700k.
  // The withdrawer also holds an asset-1 (PERP) row in the same shard: the
  // asset-0 proof must fold past it, and the asset-1 row cannot pay base.
  const f2 = await submitForest(2, [[wdAcct, 300000, 0, 700000], [wdAcct, 50, 1, 700000], [DECOY, 500, 0, 0]]);
  await finalize(2);
  // Claiming with the asset-1 row's numbers: the vault rebuilds an asset-0
  // leaf from them, which is not in the forest.
  await triggerBounce(operator, vault, {
    withdraw: 1, amount: 700000, withdrawn: 700000, leaf_account: wdAcct,
    balance: "50", shard: f2.shard, proof: f2.sibs,
  }, 20000, "bad merkle root");
  console.log("  h2: asset-1 row cannot pay base");
  await withdrawOk(f2, 700000, 700000, 300000, 700000);
  console.log("  h2: issue shape (col=300k, W=700k) pays — no brick");
  await triggerBounce(operator, vault, {
    withdraw: 1, amount: 0, withdrawn: 0, leaf_account: wdAcct,
    balance: "1000000", shard: f1.shard, proof: f1.sibs,
  }, 20000, "bad claim amount");
  console.log("  h2: stale-leaf replay bounces (watermark)");

  // h3: (col=0, W=1000000) — residual 300k pays, no dead-end.
  const f3 = await submitForest(3, [[wdAcct, 0, 0, 1000000], [DECOY, 500, 0, 0]]);
  await finalize(3);
  await withdrawOk(f3, 300000, 1000000, 0, 1000000);
  console.log("  h3: residual pays, deposit fully drained");
  await triggerBounce(operator, vault, {
    withdraw: 1, amount: 1, withdrawn: 1000000, leaf_account: wdAcct,
    balance: "0", shard: f3.shard, proof: f3.sibs,
  }, 20000, "bad claim amount");
  console.log("  h3: post-drain replay bounces");

  // ---- multi-asset deposits (C4) ----
  console.log("step: asset-1 deposit");
  async function assetDeposit(amount, baseAmount, data) {
    return operator.sendMulti({
      asset: perp,
      asset_outputs: [{ address: vault, amount }],
      base_outputs: [{ address: vault, amount: baseAmount }],
      messages: [{ app: "data", payload: data }],
      change_address: wdAcct,
      // The vendored ocore 0.4.8 pre-send AA check queries a column that
      // does not exist (`assets.asset`, aa_addresses.js checkAAOutputs) and
      // crashes on ANY asset payment to an AA; it only computes bounce-fee
      // hints, so skip it — the vault still enforces its own fee rules.
      aa_addresses_checked: true,
    });
  }
  {
    const r = await assetDeposit(5000, 10000, { deposit: 1, asset: 1 });
    if (r.error) throw new Error("asset deposit failed: " + r.error);
    await network.witnessUntilStable(r.unit);
    const res = await network.getAaResponseToUnit(r.unit).catch(() => null);
    if (JSON.stringify(res || {}).includes('"bounced":true'))
      throw new Error("asset deposit bounced: " + bounceDetail(res));
    const st = await vars(vault);
    if (Number(st["dep_1_" + wdAcct] || 0) !== 5000)
      throw new Error("dep_1_ not credited: " + st["dep_1_" + wdAcct]);
    if (Number(st["dep_0_" + wdAcct] || 0) !== 1000000)
      throw new Error("dep_0_ (base seed) wrong: " + st["dep_0_" + wdAcct]);
    console.log("  asset-1 deposit credited dep_1_ = 5000");
  }
  async function depositBounce(amount, baseAmount, data, needle) {
    const r = await assetDeposit(amount, baseAmount, data);
    if (r.error) throw new Error("deposit send failed: " + r.error);
    await network.witnessUntilStable(r.unit);
    const res = await network.getAaResponseToUnit(r.unit).catch(() => null);
    const log = JSON.stringify(res || {});
    if (!log.includes(needle)) {
      failures++;
      console.error(`FAIL: expected bounce '${needle}' got ${log.slice(0, 300)}`);
    } else console.log(`  bounce ok: '${needle}'`);
  }
  await depositBounce(100, 50000, { deposit: 1, asset: 1 }, "mixed deposit");
  await depositBounce(100, 10000, { deposit: 1, asset: 7 }, "unknown asset");
  await triggerBounce(operator, vault, { deposit: 1, asset: 7 }, 20000, "unknown asset");

  // ---- h4: asset-1 withdrawal against its own leaf (C4) ----
  const f4 = await submitForest(4, [[wdAcct, 0, 0, 1000000], [wdAcct, 200, 1, 300], [DECOY, 500, 0, 0]], 1);
  await finalize(4);
  // The asset-0 row's numbers cannot pay asset 1: the vault rebuilds an
  // asset-1 leaf from them, which is not in the forest.
  await triggerBounce(operator, vault, {
    withdraw: 1, asset: 1, amount: 300, withdrawn: 1000000, leaf_account: wdAcct,
    balance: "0", shard: f4.shard, proof: f4.sibs,
  }, 20000, "bad merkle root");
  console.log("  h4: asset-0 row cannot pay asset 1");
  const wr = await withdrawOk(f4, 300, 300, 200, 300, 1);
  {
    const st = await vars(vault);
    if (wdOf(st["wd_0_" + wdAcct]) !== "1000000")
      throw new Error("asset-1 payout moved wd_0_: " + st["wd_0_" + wdAcct]);
    const res = await network.getAaResponseToUnit(wr.unit).catch(() => null);
    const respUnit = res && (res.response_unit || (res.response && res.response.response_unit));
    if (!respUnit) throw new Error("asset-1 withdrawal produced no response unit");
    const { unitObj } = await operator.getUnitInfo({ unit: respUnit });
    const paid = (unitObj.messages || []).some((m) =>
      m.app === "payment" && m.payload && m.payload.asset === perp
      && (m.payload.outputs || []).some((o) => o.address === wdAcct && o.amount === 300));
    if (!paid) throw new Error("asset-1 withdrawal did not pay 300 of the asset: " + JSON.stringify(unitObj.messages).slice(0, 600));
    console.log("  h4: asset-1 claim paid 300 of the asset; wd_0_ untouched");
  }
  await triggerBounce(operator, vault, {
    withdraw: 1, asset: 1, amount: 1, withdrawn: 300, leaf_account: wdAcct,
    balance: "200", shard: f4.shard, proof: f4.sibs,
  }, 20000, "bad claim amount");
  console.log("  h4: asset-1 replay bounces");

  // ---- G1: native asset 5 leaves as the vault's Obyte mirror ----
  // Table ids (0 matches no case at all, being falsy), non-numbers and a
  // short fee bounce. (ocore turns the digit string "5" in trigger.data
  // into the number 5, so that one would define asset 5 like 5 does.)
  await triggerBounce(operator, vault, { define_mirror: 1 }, 20000, "bad asset");
  await triggerBounce(operator, vault, { define_mirror: 0 }, 20000, "bounce");
  await triggerBounce(operator, vault, { define_mirror: "x5" }, 20000, "bad asset");
  await triggerBounce(operator, vault, { define_mirror: 4294967296 }, 20000, "bad asset");
  await triggerBounce(operator, vault, { define_mirror: 5 }, 15000, "fee");
  const dm = await trigger(operator, vault, { define_mirror: 5 }, 20000);
  let mirror;
  {
    const st = await vars(vault);
    mirror = st.mir_5;
    if (!mirror) throw new Error("mir_5 not recorded");
    const res = await network.getAaResponseToUnit(dm.unit).catch(() => null);
    const respUnit = res && (res.response_unit || (res.response && res.response.response_unit));
    if (respUnit !== mirror) throw new Error(`mir_5 ${mirror} != response unit ${respUnit}`);
    const { unitObj } = await operator.getUnitInfo({ unit: respUnit });
    const msgs = unitObj.messages || [];
    const def = msgs.find((m) => m.app === "asset");
    const tag = msgs.find((m) => m.app === "data");
    if (!def || !def.payload.auto_destroy || !def.payload.issued_by_definer_only || def.payload.cap)
      throw new Error("mirror definition wrong: " + JSON.stringify(def));
    if (!tag || Number(tag.payload.mirror) !== 5) throw new Error("mirror data tag wrong: " + JSON.stringify(tag));
    console.log("  G1: mir_5 defined:", mirror);
  }
  await triggerBounce(operator, vault, { define_mirror: 5 }, 20000, "mirror exists");
  await triggerBounce(operator, vault, { deposit: 1, asset: 6 }, 20000, "unknown asset");

  // h5: native asset 5 row (bal 26 digits — only hashed, W=400) pays 400
  // of the mirror (issued on the spot).
  const BIG = "12345678901234567890123456";
  const f5 = await submitForest(5, [[wdAcct, 0, 0, 1000000], [wdAcct, BIG, 5, 400], [DECOY, 500, 0, 0]], 5);
  await finalize(5);
  // Sent as a plain digit string, ocore reads the 26-digit balance as a
  // lossy number and the leaf no longer matches; "q<digits>" is exact.
  await triggerBounce(operator, vault, {
    withdraw: 1, asset: 5, amount: 400, withdrawn: 400, leaf_account: wdAcct,
    balance: BIG, shard: f5.shard, proof: f5.sibs,
  }, 20000, "bad merkle root");
  const mw = await withdrawOk(f5, 400, 400, "q" + BIG, 400, 5);
  {
    const res = await network.getAaResponseToUnit(mw.unit).catch(() => null);
    const respUnit = res && (res.response_unit || (res.response && res.response.response_unit));
    const { unitObj } = await operator.getUnitInfo({ unit: respUnit });
    const paid = (unitObj.messages || []).some((m) =>
      m.app === "payment" && m.payload && m.payload.asset === mirror
      && (m.payload.outputs || []).some((o) => o.address === wdAcct && o.amount === 400));
    if (!paid) throw new Error("native withdrawal did not pay 400 of the mirror: " + JSON.stringify(unitObj.messages).slice(0, 600));
    console.log("  h5: native asset 5 paid 400 of its mirror");
  }
  await triggerBounce(operator, vault, {
    withdraw: 1, asset: 5, amount: 1, withdrawn: 400, leaf_account: wdAcct,
    balance: "q" + BIG, shard: f5.shard, proof: f5.sibs,
  }, 20000, "bad claim amount");

  // h6 (H13): W past 15 digits rides as "q<digits>" and the wd_ watermark
  // stays exact past 15 digits: two 5e15 payouts take wd_5 from 400 to
  // 10000000000000400 (17 digits); W = 10000000000000401 then admits 1
  // more and refuses 2. A plain-number W is lossy and misses the leaf.
  const W6 = "10000000000000401";
  const f6 = await submitForest(6, [[wdAcct, 0, 0, 1000000], [wdAcct, BIG, 5, W6], [DECOY, 500, 0, 0]], 5);
  await finalize(6);
  await triggerBounce(operator, vault, {
    withdraw: 1, asset: 5, amount: 1, withdrawn: Number(W6), leaf_account: wdAcct,
    balance: "q" + BIG, shard: f6.shard, proof: f6.sibs,
  }, 20000, "bad merkle root");
  await withdrawOk(f6, 5000000000000000, "q" + W6, "q" + BIG, "5000000000000400", 5);
  await withdrawOk(f6, 5000000000000000, "q" + W6, "q" + BIG, "10000000000000400", 5);
  await triggerBounce(operator, vault, {
    withdraw: 1, asset: 5, amount: 2, withdrawn: "q" + W6, leaf_account: wdAcct,
    balance: "q" + BIG, shard: f6.shard, proof: f6.sibs,
  }, 20000, "bad claim amount");
  await withdrawOk(f6, 1, "q" + W6, "q" + BIG, W6, 5);
  console.log("  h6: 17-digit W and wd_ stay exact");

  // Deposit the mirror back: credited to dep_5_ and destroyed.
  async function mirrorDeposit(amount, data) {
    return operator.sendMulti({
      asset: mirror,
      asset_outputs: [{ address: vault, amount }],
      base_outputs: [{ address: vault, amount: 10000 }],
      messages: [{ app: "data", payload: data }],
      change_address: wdAcct,
      aa_addresses_checked: true,
    });
  }
  {
    const r = await mirrorDeposit(150, { deposit: 1, asset: 5 });
    if (r.error) throw new Error("mirror deposit failed: " + r.error);
    await network.witnessUntilStable(r.unit);
    const res = await network.getAaResponseToUnit(r.unit).catch(() => null);
    if (JSON.stringify(res || {}).includes('"bounced":true'))
      throw new Error("mirror deposit bounced: " + bounceDetail(res));
    const st = await vars(vault);
    if (Number(st["dep_5_" + wdAcct] || 0) !== 150)
      throw new Error("dep_5_ not credited: " + st["dep_5_" + wdAcct]);
    console.log("  G1: mirror deposit credited dep_5_ = 150");
  }
  // The mirror declared as another asset bounces (amount 0 of that one).
  {
    const r = await mirrorDeposit(10, { deposit: 1, asset: 1 });
    if (r.error) throw new Error("mirror send failed: " + r.error);
    await network.witnessUntilStable(r.unit);
    const res = await network.getAaResponseToUnit(r.unit).catch(() => null);
    if (!JSON.stringify(res || {}).includes("deposit too small")) {
      failures++;
      console.error("FAIL: mirror declared as asset 1 did not bounce: " + JSON.stringify(res || {}).slice(0, 300));
    } else console.log("  bounce ok: mirror cannot credit asset 1");
  }

  await network.stop();
  process.exit(failures === 0 ? 0 : 1);
}

main().catch(async (e) => {
  console.error("VAULT E2E FAILED:", e && e.stack ? e.stack : e);
  try { if (network) await network.stop(); } catch (_) {}
  process.exit(1);
});
