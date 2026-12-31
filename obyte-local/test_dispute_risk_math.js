"use strict";
// Offline check of the risk dispute AA's exact decimal-string getters
// ($add, $sub, $lt, $num, $f0, $cut in agents/minuend_dispute_risk.aa):
// evaluates them with ocore's own Oscript evaluator (15-significant-digit
// Decimal) against BigInt on edge cases and random inputs up to 26
// digits, and checks that $f0/$cut keep a 20-digit field a string where
// split() turns it into a rounded number.
// Usage: cd obyte-local && node test_dispute_risk_math.js
const path = require("path");
const fs = require("fs");
const ocore = path.join(__dirname, "..", "vendor", "aa-testkit", "node_modules", "ocore");
const ev = require(path.join(ocore, "formula", "evaluation.js"));
const src = fs.readFileSync(path.join(__dirname, "agents", "minuend_dispute_risk.aa"), "utf8");
// The pure math getters sit between '$dig = ' and the end of the getters
// block. evaluate(opts, astTrace, xpath, callback); the formula is the
// getters followed by one expression (its value is the result).
const getters = src.slice(src.indexOf("$dig = "), src.indexOf('}",\n\tmessages'));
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
    }, [], "", (e, r) => res(e ? "ERR " + JSON.stringify(e) : r));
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
    if (B(a) + B(b) < LIMIT) check(`add ${a} ${b}`, await run(`$add('${a}', '${b}')`), B(a) + B(b));
    if (B(a) < B(b)) [a, b] = [b, a];
    check(`sub ${a} ${b}`, await run(`$sub('${a}', '${b}')`), B(a) - B(b));
    check(`lt ${b} ${a}`, await run(`$lt('${b}', '${a}')`), B(b) < B(a));
    check(`lt ${a} ${b}`, await run(`$lt('${a}', '${b}')`), false);
  }
  for (const [s, want] of [["0", true], ["01", false], ["1e5", false], ["-1", false], ["1.5", false],
    ["9".repeat(26), true], ["9".repeat(27), false], ["", false]])
    check(`num '${s}'`, await run(`$num('${s}')`), want);
  // Fields cut as strings stay exact; split() rounds them (the F2/F3 bug).
  const big = "12345678901234567890";
  check("f0 big", await run(`$f0('${big}:7:x')`), big);
  check("cut big", await run(`$cut('x:${big}')`), big);
  check("f0 cut big", await run(`$f0($cut('x:${big}:y'))`), big);
  check("f0 no colon", await run(`$f0('${big}')`), big);
  check("cut no colon", await run(`$cut('${big}')`), "");
  check("split rounds", await run(`$s = split('x:${big}', ':'); $s[1] || ''`), "12345678901234600000");
  console.log(`risk AA math: ${pairs.length} pairs, ${bad} failures`);
  process.exit(bad ? 1 : 0);
})();
