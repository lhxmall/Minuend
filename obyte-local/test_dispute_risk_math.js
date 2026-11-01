"use strict";
// Offline check of the risk dispute AA's exact decimal-string getters
// ($add, $sub, $lt, $num in agents/minuend_dispute_risk.aa): evaluates them
// with ocore's own Oscript evaluator (15-significant-digit Decimal) against
// BigInt on edge cases and random inputs up to 26 digits.
// Usage: cd obyte-local && node test_dispute_risk_math.js
const path = require("path");
const fs = require("fs");
const ocore = path.join(__dirname, "..", "vendor", "aa-testkit", "node_modules", "ocore");
const ev = require(path.join(ocore, "formula", "evaluation.js"));
const src = fs.readFileSync(path.join(__dirname, "agents", "minuend_dispute_risk.aa"), "utf8");
// The pure math getters sit between '$num = ' and the end of the getters block.
const getters = src.slice(src.indexOf("$num = "), src.indexOf('}",\n\tmessages'));
function run(expr) {
  return new Promise((res) => {
    ev.evaluate({
      conn: null,
      formula: getters + "\n" + expr,
      trigger: { data: {} },
      locals: {},
      stateVars: {},
      responseVars: {},
      objValidationState: { last_ball_mci: 1e9, last_ball_timestamp: 1e9 },
      address: "MXMEKGN37H5QO2AWHT7XRG6LHJVVTAWU",
    }, (e, r) => res(e ? "ERR " + e : r));
  });
}
const B = BigInt;
const LIMIT = B("100000000000000000000000000"); // 10^26
function rnd() {
  const n = 1 + Math.floor(Math.random() * 26);
  let s = String(1 + Math.floor(Math.random() * 9));
  for (let j = 1; j < n; j++) s += Math.floor(Math.random() * 10);
  return s;
}
(async () => {
  let bad = 0;
  const check = (what, got, want) => {
    if (String(got) !== String(want)) { bad++; console.error(`FAIL ${what}: got ${got} want ${want}`); }
  };
  const pairs = [["0", "0"], ["9999999999999", "1"], ["1", "9999999999999"], ["10000000000000", "1"],
    ["99999999999999999999999999", "0"], ["12345678901234567890123", "98765432109876543210"], ["5", "5"],
    ["10000000000000000000000000", "1"], ["1234567890123457", "1"]];
  for (let i = 0; i < 400; i++) pairs.push([rnd(), rnd()]);
  for (let [a, b] of pairs) {
    if (B(a) + B(b) < LIMIT) check(`add ${a} ${b}`, await run(`return $add('${a}', '${b}');`), B(a) + B(b));
    if (B(a) < B(b)) [a, b] = [b, a];
    check(`sub ${a} ${b}`, await run(`return $sub('${a}', '${b}');`), B(a) - B(b));
    check(`lt ${b} ${a}`, await run(`return $lt('${b}', '${a}');`), B(b) < B(a));
    check(`lt ${a} ${b}`, await run(`return $lt('${a}', '${b}');`), false);
  }
  for (const [s, want] of [["0", true], ["01", false], ["1e5", false], ["-1", false], ["1.5", false],
    ["9".repeat(26), true], ["9".repeat(27), false], ["", false]])
    check(`num '${s}'`, await run(`return $num('${s}');`), want);
  console.log(`risk AA math: ${pairs.length} pairs, ${bad} failures`);
  process.exit(bad ? 1 : 0);
})();
