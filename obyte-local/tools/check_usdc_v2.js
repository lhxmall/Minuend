"use strict";

// Offline full-row checks for simulation or a pinned, signed executor replay.
// Obtain trusted = {venue, chain, token, account, epoch, root} independently
// (e.g. from a local replay). Neither an RPC response nor a self-reported
// root authenticates an external receipt. This is never a vault credential.
const { createHash } = require("node:crypto");
const { readFileSync } = require("node:fs");

const BINDING = ["venue", "chain", "token", "account", "epoch"];
const SUMMARY = ["available", "core", "deposited", "fees", "lost", "paid"];
const ROUTES = new Map([
  ["hl", [998, "0x2b3370ee501b4a559b57d449569354196457d8ab",
    "8689c4801653330c9f9ba6e42e8f0ff26bf675d6ad48c5911409f69c6a4eb801"]],
  ["lighter", [19529, "0x53364c499376d259a9c4332255cbfaf3ea14d678",
    "c805de65c9bc3d4069873815d1055d52e0549d72721f8fa99251cd44fd43b16b"]],
]);
const U64_MAX = (1n << 64n) - 1n;

function check(ok, message) {
  if (!ok) throw new Error(message);
}

function exactFields(obj, names) {
  check(obj && Object.getPrototypeOf(obj) === Object.prototype &&
    Object.keys(obj).length === names.length && names.every((key) => Object.hasOwn(obj, key)),
    "missing or unexpected fields");
}

function checkRows(rows) {
  // Each pending row requires a distinct reservation in the bounded journal.
  check(Array.isArray(rows) && rows.length <= 4096 + SUMMARY.length, "invalid row count");
  const ids = new Set();
  const required = new Set(SUMMARY);
  let last = "";
  let total = 0n;
  let deposited;
  for (const row of rows) {
    check(Array.isArray(row) && row.length === 2, "invalid row");
    const [key, text] = row;
    check(typeof key === "string" && key > last, "duplicate or unordered key");
    last = key;
    check(typeof text === "string" && /^(0|[1-9][0-9]{0,19})$/.test(text), "invalid amount");
    const amount = BigInt(text);
    check(amount <= U64_MAX, "amount exceeds u64");
    if (!required.delete(key)) {
      const match = /^(?:locked|refund|return|payout):([a-z0-9_-]{1,64})$/.exec(key);
      check(match && amount > 0n, "unknown or inactive pending row");
      check(!ids.has(match[1]), "id already pending");
      ids.add(match[1]);
    }
    if (key === "deposited") deposited = amount;
    else total += amount;
  }
  check(required.size === 0, "incomplete balance sheet");
  check(total === deposited, "USDC supply mismatch");
}

function verifyBalanceProof(proof, trusted) {
  return verifyRowsForDomain(proof, trusted, "minuend/usdc/sim/v2");
}

function verifyRowsForDomain(proof, trusted, expectedDomain) {
  exactFields(trusted, [...BINDING, "root"]);
  exactFields(proof, ["domain", "asset", "decimals", ...BINDING, "rows", "root"]);
  const { domain, asset, decimals, venue, chain, token, account, epoch, rows, root } = proof;
  check(domain === expectedDomain && Object.is(asset, 0) && decimals === 6,
    "wrong ledger domain or asset");
  const route = ROUTES.get(venue);
  check(route && route[0] === chain && route[1] === token, "unknown test route");
  check(typeof account === "string" && /^0x[0-9a-f]{40}$/.test(account) &&
    account !== "0x" + "0".repeat(40), "invalid account");
  check(route[2] === epoch, "invalid deployment epoch");
  check(BINDING.every((key) => proof[key] === trusted[key]), "untrusted binding");
  check(typeof root === "string" && root === trusted.root, "untrusted root");
  checkRows(rows);
  const message = JSON.stringify([domain, asset, decimals, venue, chain, token, account, epoch, rows]);
  check(createHash("sha256").update(message).digest("hex") === root, "root mismatch");
  return true;
}

// Cross-check commitments only, after verify-next authenticates the canonical
// snapshot, signatures and predecessor. This is not a transition verifier.
function checkSignedCommitments(snapshot, output, height, after) {
  const { version, genesis, units, owner_spki } = JSON.parse(snapshot);
  const head = JSON.parse(output);
  exactFields(head, ["genesis", "parent", "height", "operations", "limit", "revoked", "proof", "commitment"]);
  check((version === 2 && owner_spki === undefined || version === 3 &&
    typeof owner_spki === "string" && /^MFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAE[A-Za-z0-9+/]{86}==$/.test(owner_spki)) &&
    units.length === height && head.height === height &&
    head.commitment === after, "wrong signed head");
  const operations = units.reduce((n, unit) => n + (unit.batch ? unit.batch.nodes.length : 1), 0);
  check(operations === head.operations && operations <= 4096, "wrong operation count");
  const hash = text => createHash("sha256").update(text).digest("hex");
  const base = hash(JSON.stringify(["minuend/usdc/genesis/v2", 2, 0, 6, genesis]));
  const origin = version === 2 ? base : hash(JSON.stringify(["minuend/usdc/bound-genesis/v1", 3,
    base, "secp256k1-sha256-compact-low-s", owner_spki]));
  check(origin === head.genesis, "wrong signed genesis");
  verifyRowsForDomain(head.proof, { ...genesis.binding, root: head.proof.root }, "minuend/usdc/signed-state/v2");

  // Rust writes revoked as a JSON u64. Preserve its exact digits on Node 20,
  // where converting through a Number would conflate adjacent large nonces.
  const match = /,"revoked":(0|[1-9][0-9]{0,19}),"proof":/.exec(output.toString("utf8"));
  check(match && BigInt(match[1]) <= U64_MAX, "invalid revocation watermark");
  const prefix = JSON.stringify(["minuend/usdc/signed-head/v2", origin, head.parent, height, head.limit]);
  const message = prefix.slice(0, -1) + "," + match[1] + "," + JSON.stringify(head.proof.root) + "]";
  check(hash(message) === after, "signed commitment mismatch");
  return match[1]; // exact u64 text, never the rounded JSON.parse value
}

// Trust the locally installed watcher and independent pins, never an executable
// or commitment supplied by the candidate document.
function verifySigned(dir, height, before, after, snapshot, claim, staged, legacyProjection = false) {
  const { spawnSync } = require("node:child_process");
  const { statSync } = require("node:fs");
  check(/^(0|[1-9][0-9]{0,3})$/.test(height) && Number(height) < 4096, "invalid height");
  for (const pin of [before, after]) check(/^[0-9a-f]{64}$/.test(pin), "invalid commitment");
  for (const file of (staged === undefined ? [snapshot, claim] : [snapshot, claim, staged])) {
    const stat = statSync(file);
    check(stat.isFile() && stat.size <= 8 * 1024 * 1024, "invalid evidence file");
  }
  const candidate = readFileSync(snapshot);
  // The old predicate has no batch key or signed snapshot digest. Gate the
  // same bytes passed to verify-next, before emitting any reduced evidence.
  if (legacyProjection) {
    const envelope = JSON.parse(candidate);
    check(envelope.version === 2 && !Object.hasOwn(envelope, "owner_spki"),
      "legacy Oscript projection requires an unbound version 2 snapshot");
  }
  const replay = spawnSync("minuend-watch", ["v2", "verify-next", "signed", dir, height, before, after],
    { input: candidate, maxBuffer: 8 * 1024 * 1024 });
  check(!replay.error && replay.status === 0, "signed successor replay failed");
  // Exact executor bytes avoid accepting duplicate keys or rounding a u64 nonce.
  const raw = readFileSync(claim);
  check(raw.equals(replay.stdout) || Buffer.concat([raw, Buffer.from("\n")]).equals(replay.stdout),
    "claim differs from signed replay");
  const revoked = checkSignedCommitments(candidate, replay.stdout, Number(height) + 1, after);
  if (staged === undefined) return;

  // Reconstruct the local material from two pinned heads, not its own fields.
  const prior = spawnSync("minuend-watch", ["v2", "replay", "signed", dir, height, before],
    { maxBuffer: 8 * 1024 * 1024 });
  check(!prior.error && prior.status === 0, "signed predecessor replay failed");
  const prev = JSON.parse(prior.stdout);
  const next = JSON.parse(replay.stdout);
  check(prev.commitment === before && prev.height === Number(height) && prev.genesis === next.genesis &&
    next.operations > prev.operations && prev.proof.root === next.proof.root &&
    next.proof.rows.every(([, value]) => value === "0"), "ineligible staged transition");
  const expected = {
    domain: "minuend/usdc/local-stage/v2", ledger_version: 2,
    genesis: next.genesis, height: next.height, previous_commitment: before, commitment: after,
    previous_balance_root: prev.proof.root, balance_root: next.proof.root,
    entry_id: next.parent, operation_count: next.operations - prev.operations,
    snapshot_sha256: createHash("sha256").update(candidate).digest("hex"),
  };
  check(readFileSync(staged).equals(Buffer.from(JSON.stringify(expected))), "staged material mismatch");

  // Project only after checking the entire record, including the two fields
  // omitted by the experimental Oscript predicate. No pins come from its input.
  const { operation_count, snapshot_sha256, ...projection } = expected;
  return { ...projection, limit_text: "n" + next.limit, revoked_text: "n" + revoked };
}

module.exports = { verifyBalanceProof, checkSignedCommitments };

if (require.main === module) {
  try {
    if (process.argv[2] === "--oscript-input") {
      check(process.argv.length === 8, "usage: --oscript-input DIR HEIGHT PRE_PIN POST_PIN CLAIM");
      const { join } = require("node:path");
      const [dir, height, before, after, claim] = process.argv.slice(3);
      const file = String(Number(height) + 1) + ".json";
      const local = kind => join(dir, "usdc-v2", kind, file);
      const data = verifySigned(dir, height, before, after, local("signed"), claim, local("staged"), true);
      console.log(JSON.stringify(data));
      return;
    }
    if (process.argv[2] === "--staged") {
      check(process.argv.length === 10, "usage: --staged DIR HEIGHT PRE_PIN POST_PIN SNAPSHOT CLAIM RECORD");
      verifySigned(...process.argv.slice(3));
      console.log("Local material matches signed replay. No AA submission or finality verified.");
      return;
    }
    if (process.argv[2] === "--signed") {
      check(process.argv.length === 9, "usage: --signed DIR HEIGHT PRE_PIN POST_PIN SNAPSHOT CLAIM");
      verifySigned(...process.argv.slice(3));
      console.log("Signed local replay and balance rows match. No external settlement or finality verified.");
      return;
    }
    check(process.argv.length === 4, "usage: node check_usdc_v2.js <proof.json> <trusted.json>");
    function read(file) {
      const source = readFileSync(file, "utf8");
      const parsed = JSON.parse(source);
      // Valid keys and values use only whitespace-free, unescaped ASCII.
      // Reject duplicates and numeric spellings that JSON.parse would collapse.
      check(source.replace(/[ \t\r\n]+/g, "") === JSON.stringify(parsed), "noncanonical JSON");
      return parsed;
    }
    verifyBalanceProof(read(process.argv[2]), read(process.argv[3]));
    console.log("USDC simulation balance commitment OK. External settlement unverified.");
  } catch (e) {
    console.error(e.message);
    process.exitCode = 1;
  }
}
