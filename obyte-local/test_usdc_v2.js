"use strict";

// node --test obyte-local/test_usdc_v2.js
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { verifyBalanceProof } = require("./tools/check_usdc_v2");

// Fixed independent vectors (SHA-256 of compact JSON arrays). Synthetic IDs.
const genesis = {
  domain: "minuend/usdc/sim/v2", asset: 0, decimals: 6,
  account: "0x" + "ab".repeat(20), epoch: "8689c4801653330c9f9ba6e42e8f0ff26bf675d6ad48c5911409f69c6a4eb801",
  venue: "hl", chain: 998, token: "0x2b3370ee501b4a559b57d449569354196457d8ab",
  rows: [["available", "0"], ["core", "0"], ["deposited", "0"], ["fees", "0"], ["lost", "0"], ["paid", "0"]],
  root: "9d06bf91d0bc7462c0600bba08acdaab159729a3ee376bdfadcaa57db857e4e3",
};
const partial = {
  ...genesis,
  epoch: "c805de65c9bc3d4069873815d1055d52e0549d72721f8fa99251cd44fd43b16b",
  venue: "lighter", chain: 19529, token: "0x53364c499376d259a9c4332255cbfaf3ea14d678",
  rows: [
    ["available", "500000000"], ["core", "1200000000"], ["deposited", "2000000000"],
    ["fees", "0"], ["lost", "0"], ["paid", "0"], ["refund:partial_1", "300000000"],
  ],
  root: "5108fcd5c7708fd3fbdd57ae64631da17c3c09dad2971c53636c216b54a86d99",
};

function anchor({ venue, chain, token, account, epoch, root }) {
  return { venue, chain, token, account, epoch, root };
}

// Recommit malformed sheets to test validation independently of hash checking.
function checkRecommitted(patch) {
  const p = { ...partial, ...patch };
  const data = [p.domain, p.asset, p.decimals, p.venue, p.chain, p.token, p.account, p.epoch, p.rows];
  p.root = createHash("sha256").update(JSON.stringify(data)).digest("hex");
  return verifyBalanceProof(p, anchor(p));
}

test("empty HL genesis and Lighter partial with an outstanding refund", () => {
  assert.equal(verifyBalanceProof(genesis, anchor(genesis)), true);
  assert.equal(verifyBalanceProof(partial, anchor(partial)), true);
});

test("full u64 amounts, fees, losses, payouts and returns use integer units", () => {
  const rows = [
    ["available", "18446744073709551587"], ["core", "1"], ["deposited", "18446744073709551615"],
    ["fees", "2"], ["locked:order_2", "3"], ["lost", "4"], ["paid", "5"], ["payout:order-3", "6"],
    ["return:order4", "7"],
  ];
  assert.equal(checkRecommitted({ rows }), true);
  rows[0][1] = "18446744073709551588";
  assert.throws(() => checkRecommitted({ rows }), /supply/);
});

test("unknown domains, retired token, wrong chain, account and epoch fail closed", () => {
  for (const patch of [
    { domain: "minuend/usdc/v1" }, { asset: 1 }, { asset: -0 }, { decimals: 18 },
    { venue: "other" }, { chain: 998 }, { chain: 300 }, { token: genesis.token },
    { token: "0x10846f5b52bf7962fabac54ebbf981a03acdbe1a" },
    { account: "0x" + "0".repeat(40) }, { account: "0xabc" }, { account: [partial.account] },
    { epoch: genesis.epoch }, { epoch: "0".repeat(64) }, { epoch: "AB".repeat(32) }, { epoch: null },
    { aa_unit: "legacy" }, { VenueReport: {} }, { nonce: 1 },
  ]) assert.throws(() => checkRecommitted(patch));
});

test("mandatory independent root and binding, even for internally balanced sheets", () => {
  const trusted = anchor(partial);
  assert.throws(() => verifyBalanceProof(partial));
  assert.throws(() => verifyBalanceProof(partial, partial));
  for (const field of Object.keys(trusted)) {
    assert.throws(() => verifyBalanceProof(partial, { ...trusted, [field]: null }), /untrusted/);
  }
  const rows = structuredClone(partial.rows);
  rows[0][1] = "800000000";
  rows.pop(); // silently release the refund
  assert.throws(() => verifyBalanceProof({ ...partial, rows }, trusted), /root mismatch/);
  assert.throws(() => verifyBalanceProof({ ...partial, root: genesis.root }, trusted), /untrusted/);
});

test("cannot double credit pending funds, omit a row or introduce lending or old credentials", () => {
  const rows = partial.rows;
  assert.throws(() => checkRecommitted({ rows: [["available", "800000000"], ...rows.slice(1)] }), /supply/);
  assert.throws(() => checkRecommitted({ rows: rows.filter(([k]) => k !== "fees") }), /incomplete/);
  assert.throws(() => checkRecommitted({ rows: [...rows, rows.at(-1)] }), /duplicate/);
  assert.throws(() => checkRecommitted({ rows: [...rows].reverse() }), /unordered/);
  assert.throws(() => checkRecommitted({ rows: [...rows, ["return:partial_1", "1"]] }), /id already/);
  for (const key of ["pool", "loan:x", "lp:x", "cl:x", "aa_unit", "insurance", "W",
    "locked:", "return:Z", "refund:a:b", "payout:" + "x".repeat(65)]) {
    assert.throws(() => checkRecommitted({ rows: [...rows, [key, "1"]].sort() }), /unknown/);
  }
  assert.throws(() => checkRecommitted({ rows: [...rows, ["return:x", "0"]] }), /inactive/);
});

test("no floating point coercion, overflow, negatives or aliases for zero", () => {
  for (const value of [0, 1e6, "", "-1", "+1", "-0", "01", "1.0", "1e3", "1 ", "1\n",
    ["0"], null, "18446744073709551616", "9".repeat(1000)]) {
    const rows = [["available", value], ...genesis.rows.slice(1)];
    assert.throws(() => checkRecommitted({ rows }), /amount/);
  }
});
