'use strict'
// Real ocore is_valid_sig backend. Keep wallet, storage and feeds blocked.
const root = require('./offline.cjs')
const { join } = require('node:path')
delete require.cache[require.resolve(join(root, 'signature.js'))]
const { test } = require('node:test')
const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const { mkdtempSync, readFileSync, writeFileSync, rmSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { parse } = require(join(root, 'formula/parse_ojson'))
const { evaluate } = require(join(root, 'formula/evaluation'))
const { getChash160 } = require(join(root, 'object_hash'))
const { pemCurvesFixMci } = require(join(root, 'constants'))
const vectors = require('./batch_vectors.json')
const definition = new Promise((resolve, reject) =>
  parse(readFileSync(join(__dirname, 'batch_auth_legacy.aa.txt'), 'utf8'), (e, r) => e ? reject(e) : resolve(r)))

for (const v of vectors) test(v.config.binding.venue + ' real DAG to Oscript secp256k1 authorization', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'usdc-auth-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const run = (op, args, input) => JSON.parse(execFileSync('minuend-watch',
    ['v2', op, 'signed', dir, ...args], { input: op === 'replay' ? undefined : Buffer.isBuffer(input) ? input : JSON.stringify(input) }))
  const bound = { genesis: v.config, owner_spki: v.params.owner_spki }
  assert.throws(() => run('init-bound', [], { ...bound, owner_spki: v.config.owner }), /wrong batch key/)
  assert.throws(() => run('init', [], bound), /unknown field/)
  const pre = run('init-bound', [], bound)
  assert.equal(pre.genesis, v.params.genesis)
  assert.equal(pre.commitment, v.params.pre)
  assert.ok(pre.proof.rows.every(([, value]) => value === '0'))
  const origin = join(dir, 'usdc-v2/signed/0.json')
  const original = readFileSync(origin)
  const saved = JSON.parse(original)
  assert.equal(saved.version, 3)
  assert.equal(saved.owner_spki, bound.owner_spki)
  const duplicate = /already exists|File exists|os error 17/
  assert.throws(() => run('init', [], v.config), duplicate)
  assert.throws(() => run('init-bound', [], { ...bound, owner_spki: v.wrong_key }), duplicate)
  assert.deepEqual(readFileSync(origin), original)
  const { owner_spki, ...stripped } = saved
  for (const patch of [{ ...saved, owner_spki: v.wrong_key }, { ...saved, version: 2 },
    stripped, { ...stripped, version: 2 }]) {
    writeFileSync(origin, JSON.stringify(patch))
    assert.throws(() => run('replay', ['0', pre.commitment], ''), /genesis version|stale signed commitment mismatch/)
  }
  writeFileSync(origin, original)
  const oldDir = mkdtempSync(join(tmpdir(), 'usdc-old-'))
  t.after(() => rmSync(oldDir, { recursive: true, force: true }))
  const old = (cmd, obj) => JSON.parse(execFileSync('minuend-watch', ['v2', cmd, 'signed', oldDir],
    { input: JSON.stringify(obj) }))
  const legacy = old('init', v.config)
  assert.notEqual(legacy.genesis, pre.genesis)
  assert.throws(() => old('init-bound', bound), duplicate)
  // This AA authorization must never substitute for the runtime's Ed25519 batch.
  assert.throws(() => run('apply-dag', ['0', pre.commitment],
    { ...v.batch, signature: v.request.signature }), /invalid V2 signature/)
  assert.deepEqual(run('replay', ['0', pre.commitment], ''), pre)
  const post = run('apply-dag', ['0', pre.commitment], v.batch)
  const record = run('stage-next', ['0', pre.commitment, post.commitment],
    readFileSync(join(dir, 'usdc-v2/signed/1.json')))
  assert.deepEqual(record, v.request.record)
  const claim = join(dir, 'claim.json')
  writeFileSync(claim, JSON.stringify(post))
  execFileSync(process.execPath, [join(__dirname, '../tools/check_usdc_v2.js'), '--staged',
    dir, '0', pre.commitment, post.commitment, join(dir, 'usdc-v2/signed/1.json'), claim,
    join(dir, 'usdc-v2/staged/1.json')])
  const def = await definition
  const address = getChash160(['autonomous agent', { base_aa: getChash160(def), params: v.params }])
  assert.equal(address, v.address)
  const formula = def[1].messages[0].state.slice(1, -1)
  const empty = () => Object.fromEntries(['authorization_digest', 'pending', 'balance_root',
    'entry_id', 'submitted_at', 'challenger', 'expired_' + v.digest, 'expired_' + v.bad_digest, 'rejected_' + v.bad_digest, 'rejected_' + v.digest].map(k => [k, { value: false }]))
  const challenger = 'MXMEKGN37H5QO2AWHT7XRG6LHJVVTAWU'
  let time = 1e9
  const state = empty()
  const execute = async (patch, error, params = v.params, target = address, vars = state) => {
    const before = JSON.stringify(vars)
    const evalResult = new Promise((resolve, reject) => {
      evaluate({ address: target, params, formula, trigger: { address: challenger, data: patch.action ? patch : { ...v.request, ...patch } },
        stateVars: { [target]: vars }, bStateVarAssignmentAllowed: true, bStatementsOnly: true,
        objValidationState: { last_ball_mci: pemCurvesFixMci + 1, last_ball_timestamp: time } },
      [], '/messages/0/state', (err, result) => err ? reject(Error(JSON.stringify(err))) : resolve(result))
    })
    if (error) {
      await assert.rejects(evalResult, error)
      assert.equal(JSON.stringify(vars), before)
    } else {
      await evalResult
      if (!patch.action) assert.equal(vars.authorization_digest.value, patch === v.bad ? v.bad_digest : v.digest)
    }
  }
  await execute({ scheme: 'ed25519' }, /wrong authorization type/)
  await execute({ domain: 'minuend/usdc/commit-batch/v2' }, /wrong authorization type/)
  await execute({ signature: v.wrong_domain }, /invalid signature/)
  await execute({}, /genesis mismatch/, { ...v.params, owner_spki: v.wrong_key })
  for (const patch of [{ instance: 'cd'.repeat(32) }, { owner: 'ab'.repeat(32) },
    { binding: { ...v.config.binding, account: '0x' + 'aa'.repeat(20) } }]) {
    await execute({}, /genesis mismatch/, { ...v.params, config: { ...v.config, ...patch } })
  }
  await execute({ owner_spki: v.wrong_key }, /wrong authorization type/)
  await execute({}, /wrong key type/, { ...v.params, owner_spki: v.config.owner })
  await execute({}, /invalid signature/, v.params, vectors.find(other => other !== v).address)
  await execute({ record: { ...record, ledger_version: 1 } }, /wrong authorization record/)
  await execute({ record: { ...record, previous_commitment: record.commitment } }, /wrong authorization record/)
  await execute({ record: { ...record, operation_count: 3 } }, /invalid signature/)
  await execute({ record: { ...record, snapshot_sha256: record.genesis } }, /invalid signature/)
  await execute({ signature: v.batch.signature }, /invalid signature|noncanonical signature/)
  for (const signature of [v.high, v.request.signature.toUpperCase(), v.request.signature.slice(2)]) {
    await execute({ signature }, /noncanonical signature/)
  }
  await execute({})
  await execute({}, /slot already consumed/)
  await execute({ signature: v.alternate }, /slot already consumed/)
  await execute({ signature: v.alternate }, null, v.params, address, empty())
  const opening = { domain: v.request.domain, action: 'challenge', digest: v.digest,
    entry_id: post.parent, limit_text: 'n' + post.limit, revoked_text: 'n' + post.revoked }
  const close = { domain: opening.domain, action: 'expire', digest: v.digest }
  await execute(opening, /no entry mismatch/)
  await execute({ ...opening, entry_id: pre.genesis }, /wrong opening/)
  await execute(close, /cannot close/)
  await execute({ ...close, action: 'finalize' }, /cannot close/)
  const invalid = empty()
  const adjudicate = (request, error) => execute(request, error, v.params, address, invalid)
  await adjudicate(v.bad)
  assert.equal(invalid.pending.value, post.commitment)
  await adjudicate(opening, /stale authorization/)
  time += 3599
  await adjudicate({ ...opening, digest: v.bad_digest })
  assert.equal(invalid.challenger.value, challenger)
  assert.equal(invalid['rejected_' + v.bad_digest].value, challenger)
  assert.equal(invalid.pending.value, false)
  await adjudicate(v.bad, /rejected authorization/)
  await adjudicate({ signature: v.wrong_domain }, /invalid signature/)
  await adjudicate({})
  assert.equal(invalid.pending.value, post.commitment)
  assert.equal(invalid.authorization_digest.value, v.digest)
  await adjudicate({ ...opening, digest: v.bad_digest }, /stale authorization/)
  await adjudicate({ signature: v.alternate }, /slot already consumed/)
  time++
  await adjudicate(opening, /no entry mismatch/)
  await adjudicate(close, /cannot close/)
  await execute(opening, /challenge closed/)
  await execute(close)
  assert.equal(state['expired_' + v.digest].value, post.commitment)
  for (const field of ['pending', 'entry_id', 'authorization_digest', 'submitted_at', 'balance_root'])
    assert.equal(state[field].value, false)
  await execute({}, /expired authorization/)
  await execute({ signature: v.alternate }, /expired authorization/)
  await execute({ ...close, action: 'finalize' }, /stale authorization/)

  // No verdict on the first candidate. A correction with the same head but
  // a different signed entry gets its own full challenge interval.
  const timed = empty()
  const retry = (patch, error) => execute(patch, error, v.params, address, timed)
  await retry(v.bad)
  const oldClose = { ...close, digest: v.bad_digest }
  time += 3599
  await retry(oldClose, /cannot close/)
  time++
  await retry(oldClose)
  await retry(v.bad, /expired authorization/)
  await retry({})
  await retry(oldClose, /stale authorization/)
  await retry({ ...opening, digest: v.bad_digest }, /stale authorization/)
  time += 3599
  await retry(close, /cannot close/)
  await retry(opening, /no entry mismatch/)
  time++
  await retry(opening, /challenge closed/)
  await retry({ ...close, action: 'finalize' }, /cannot close/)
  await retry(close)
  await retry(v.bad, /expired authorization/)
  assert.equal(timed.pending.value, false)
  assert.equal(timed.challenger.value, false)

  await t.test('rejected submissions and false openings preserve the original deadline', async () => {
    const slot = empty()
    const tryCase = (patch, error) => execute(patch, error, v.params, address, slot)
    const other = vectors.find(x => x.address !== address)
    await tryCase({ signature: v.wrong_domain }, /invalid signature/)
    await tryCase(other.request, /wrong authorization record/)
    assert.deepEqual(slot, empty())
    const start = time
    await tryCase({})
    const admitted = JSON.stringify(slot)
    time = start + 1800
    await tryCase({ signature: v.wrong_domain }, /slot already consumed/)
    await tryCase(other.request, /slot already consumed/)
    await tryCase({ ...opening, digest: other.digest }, /stale authorization/)
    await tryCase({ ...opening, revoked_text: 'n1' }, /wrong opening/)
    time = start + 3599
    await tryCase(close, /cannot close/)
    await tryCase(opening, /no entry mismatch/)
    assert.equal(JSON.stringify(slot), admitted)
    assert.equal(slot.pending.value, post.commitment)
    assert.equal(slot.authorization_digest.value, v.digest)
    assert.equal(Number(slot.submitted_at.value), start)
    time = start + 3600
    await tryCase(opening, /challenge closed/)
    await tryCase(close)
    assert.equal(slot['expired_' + v.digest].value, post.commitment)
    assert.equal(slot.pending.value, false)
  })
})
