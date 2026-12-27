"use strict";
const fs = require("node:fs");

// The old Obyte CHAIN_ID itself contains "v2". Only its assertion format
// is accepted here. Check before loading testkit or any wallet backend.
function readLegacy(file, kind) {
  const obj = JSON.parse(fs.readFileSync(file, "utf8"));
  const reserved = ["ledger_version", "version", "binding", "domain", "genesis", "body",
    "anchor", "nodes", "commitment", "units", "message_hex", "review_only"];
  if (!obj || typeof obj !== "object" || Array.isArray(obj) ||
      reserved.some(key => Object.hasOwn(obj, key)) ||
      (obj.chain_id !== undefined && obj.chain_id !== "minuend-v2") ||
      (obj.assertion_version !== undefined && obj.assertion_version !== 1) ||
      (kind === "batch" && (obj.chain_id !== "minuend-v2" || obj.assertion_version !== 1 ||
        !Array.isArray(obj.frames) || !obj.frames.length))) {
    throw new Error("Expected legacy Obyte input. USDC V2 publishing disabled");
  }
  return obj;
}
module.exports = { readLegacy };
