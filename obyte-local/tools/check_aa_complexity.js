// Validates each .aa with ocore's own AA validator (the exact check a
// definition unit goes through) and reports the AA's complexity and op
// count. ocore accumulates both over the WHOLE definition — getters and
// every case — so these are the numbers the network enforces against
// MAX_COMPLEXITY (100) and MAX_OPS (2000). Getter functions are inlined at
// every call site for both counts. Exit 1 on an invalid AA, 2 over a limit,
// 3 when an AA leaves less than OPS_HEADROOM ops spare (the next predicate
// fix must not have to start with a rewrite to fit).
// Usage: node tools/check_aa_complexity.js agents/*.aa
const fs = require('fs');
const path = require('path');
const ocoreRoot = path.join(__dirname, '..', '..', 'vendor', 'aa-testkit', 'node_modules', 'ocore');
const parseOjson = require(path.join(ocoreRoot, 'formula', 'parse_ojson')).parse;
const aaValidation = require(path.join(ocoreRoot, 'aa_validation.js'));
const constants = require(path.join(ocoreRoot, 'constants.js'));

// Deploy-time placeholders get syntactically valid stand-ins.
const SUBSTITUTIONS = {
	PERP_ASSET_ID_HERE: 'n9y3VghJdrwhU4nWem6P78yNc2NVFywqMdFcaXGBTeE=',
	ROLLUP_AA_HERE: 'MXMEKGN37H5QO2AWHT7XRG6LHJVVTAWU',
	LIQV_AA_HERE: 'MXMEKGN37H5QO2AWHT7XRG6LHJVVTAWU',
};

// ocore logs every function it validates; keep the report readable.
const log = console.log;
const OPS_HEADROOM = 150;
async function check(f) {
	let src = fs.readFileSync(f, 'utf8');
	for (const [k, v] of Object.entries(SUBSTITUTIONS)) src = src.split(k).join(v);
	const [, def] = await new Promise((resolve, reject) =>
		parseOjson(src, (err, res) => (err ? reject(new Error(`${f}: ${err}`)) : resolve(res)))
	);
	const [err, res] = await new Promise((resolve) => {
		console.log = () => {};
		aaValidation.validateAADefinition(['autonomous agent', def], (e, r) => {
			console.log = log;
			resolve([e, r]);
		});
	});
	if (err) {
		console.error(`${f}: INVALID ${err}`);
		return 1;
	}
	const tight = res.count_ops > constants.MAX_OPS - OPS_HEADROOM;
	log(`${f}: complexity ${res.complexity}/${constants.MAX_COMPLEXITY}, ops ${res.count_ops}/${constants.MAX_OPS}${tight ? ` — less than ${OPS_HEADROOM} ops spare` : ''}`);
	if (res.complexity > constants.MAX_COMPLEXITY || res.count_ops > constants.MAX_OPS) return 2;
	return tight ? 3 : 0;
}

(async () => {
	let rc = 0;
	for (const f of process.argv.slice(2)) rc = Math.max(rc, await check(f));
	process.exit(rc);
})();
