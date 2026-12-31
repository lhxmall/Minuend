'use strict'
const root = require('./offline.cjs')
const { join } = require('node:path')
const { test } = require('node:test')
const assert = require('node:assert/strict')
const { createHash, generateKeyPairSync, sign } = require('node:crypto')
const { execFileSync, spawnSync } = require('node:child_process')
const { mkdtempSync, readFileSync, writeFileSync, rmSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { parse } = require(join(root, 'formula/parse_ojson'))
const { evaluate } = require(join(root, 'formula/evaluation'))
const { Decimal } = require(join(root, 'formula/common'))
const { getChash160 } = require(join(root, 'object_hash'))
const definition = new Promise((resolve, reject) =>
  parse(readFileSync(join(__dirname, 'usdc_head.aa'), 'utf8'), (e, r) => e ? reject(e) : resolve(r)))

for (const venue of ['hl', 'lighter']) test(venue + ' pinned Oscript head from signed stage-next', async t => {
  const def = await definition
  const address = getChash160(def)
  const formula = def[1].messages[0].state.slice(1, -1)
  const dir = mkdtempSync(join(tmpdir(), 'usdc-oscript-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const { demoJournal } = await import('../../tools/ua/journal.mjs')
  const { binding } = demoJournal(venue)
  const keys = generateKeyPairSync('ed25519')
  const owner = Buffer.from(keys.publicKey.export({ format: 'jwk' }).x, 'base64url').toString('hex')
  const config = { binding, owner, instance: 'ab'.repeat(32) }
  const run = (cmd, args, input) => JSON.parse(execFileSync('minuend-watch',
    ['v2', cmd, 'signed', dir, ...args], { input }))
  const pre = run('init', [], JSON.stringify(config))
  const body = { genesis: pre.genesis, parent: pre.parent, nonce: 1,
    op: { kind: 'set_limit', limit: '18446744073709551615' } }
  const signature = sign(null, Buffer.from(JSON.stringify(['minuend/usdc/signed-unit/v2', body])),
    keys.privateKey).toString('hex')
  const post = run('apply', ['0', pre.commitment], JSON.stringify({ body, signature }))
  const snapshot = readFileSync(join(dir, 'usdc-v2/signed/1.json'))
  const claim = join(dir, 'claim.json')
  const project = (height, before, after, error) => {
    const r = spawnSync(process.execPath, [join(__dirname, '../tools/check_usdc_v2.js'),
      '--oscript-input', dir, String(height), before, after, claim], { encoding: 'utf8' })
    assert.ifError(r.error)
    assert.equal(r.status, error ? 1 : 0, r.stderr)
    if (!error) return JSON.parse(r.stdout)
    assert.equal(r.stdout, '')
    assert.match(r.stderr, error)
  }
  writeFileSync(claim, JSON.stringify(post))
  project(0, pre.commitment, post.commitment, /ENOENT/)
  const record = run('stage-next', ['0', pre.commitment, post.commitment], snapshot)
  const data = project(0, pre.commitment, post.commitment)
  const { operation_count, snapshot_sha256, ...projection } = record
  assert.deepEqual(data, { ...projection, limit_text: 'n' + post.limit, revoked_text: 'n0' })
  const staged = join(dir, 'usdc-v2/staged/1.json')
  const original = readFileSync(staged)
  try {
    for (const patch of [{ operation_count: 2 }, { snapshot_sha256: pre.genesis }, { aa_unit: 'old' }]) {
      writeFileSync(staged, JSON.stringify({ ...record, ...patch }))
      project(0, pre.commitment, post.commitment, /staged material mismatch/)
    }
  } finally {
    writeFileSync(staged, original)
  }
  project(0, pre.commitment, pre.commitment, /replay failed/)
  writeFileSync(claim, JSON.stringify(pre))
  project(0, pre.commitment, post.commitment, /claim differs/)
  const pins = { venue, account: binding.account, owner, instance: config.instance,
    genesis: pre.genesis, pre: pre.commitment, post: post.commitment,
    prior_height: new Decimal(0), empty_root: pre.proof.root, checked: false }
  const state = (overrides = {}) => Object.fromEntries(Object.entries({ ...pins, ...overrides })
    .map(([name, value]) => [name, { value }]))
  const execute = (vars, d) => new Promise((resolve, reject) => {
    evaluate({ address, formula, trigger: { data: d }, stateVars: { [address]: vars },
      bStateVarAssignmentAllowed: true, bStatementsOnly: true,
      objValidationState: { last_ball_mci: 1e9, last_ball_timestamp: 1e9 } },
    [], '/messages/0/state', (err, result) => err ? reject(Error(JSON.stringify(err))) : resolve(result))
  })
  const ok = state()
  await execute(ok, data)
  assert.equal(ok.checked.value, post.commitment)
  await assert.rejects(execute(ok, data), /already checked/)
  assert.equal(ok.checked.value, post.commitment)
  for (const [patch, reason] of [
    [{ ledger_version: 1 }, /wrong V2/], [{ domain: 'minuend-v2' }, /wrong V2/],
    [{ aa_unit: 'obsolete' }, /wrong V2/], [{ credited: '1' }, /wrong V2/],
    [{ previous_commitment: post.commitment }, /unbound/], [{ height: 2 }, /unbound/],
    [{ entry_id: pre.genesis }, /head mismatch/], [{ balance_root: pre.genesis }, /unverified/],
    [{ limit_text: 'n18446744073709551614' }, /head mismatch/],
    [{ limit_text: 'n18446744073709551616' }, /bad head/],
    [{ revoked_text: 'n01' }, /bad head/]
  ]) {
    const vars = state()
    await assert.rejects(execute(vars, { ...data, ...patch }), reason)
    assert.equal(vars.checked.value, false)
  }
  const other = mkdtempSync(join(tmpdir(), 'usdc-other-'))
  t.after(() => rmSync(other, { recursive: true, force: true }))
  const alt = JSON.parse(execFileSync('minuend-watch', ['v2', 'init', 'signed', other],
    { input: JSON.stringify({ ...config, binding: { ...binding, account: '0x' + 'cc'.repeat(20) } }) }))
  assert.notEqual(alt.genesis, pre.genesis)
  await assert.rejects(execute(state({ genesis: alt.genesis }), data), /unbound/)
  await assert.rejects(execute(state({ empty_root: alt.proof.root }), data), /unverified/)

  // Matching bad pins and trigger data must not bypass genesis derivation.
  for (const [overrides, patch, reason] of [
    [{ account: '0x' + 'cc'.repeat(20) }, {}, /genesis mismatch/],
    [{ instance: '12'.repeat(32) }, {}, /genesis mismatch/],
    [{ owner: 'ef'.repeat(32) }, {}, /genesis mismatch/],
    [{ venue: venue === 'hl' ? 'lighter' : 'hl' }, {}, /genesis mismatch/],
    [{ instance: false }, {}, /missing ledger configuration/],
    [{ pre: alt.commitment }, { previous_commitment: alt.commitment }, /initial head mismatch/],
    [{ empty_root: alt.proof.root }, { previous_balance_root: alt.proof.root,
      balance_root: alt.proof.root }, /empty root mismatch/]
  ]) {
    const vars = state(overrides)
    await assert.rejects(execute(vars, { ...data, ...patch }), reason)
    assert.equal(vars.checked.value, false)
  }

  // In a parameterized AA the definition fixes the instance. No head, winner,
  // genesis or policy values are preloaded into storage.
  const params = { venue, account: binding.account, owner, instance: config.instance }
  const instanceAddress = p => getChash160(['autonomous agent', { base_aa: address, params: p }])
  const outsider = { ...params, account: '0x' + 'cc'.repeat(20) }
  assert.notEqual(instanceAddress(params), instanceAddress(outsider))
  const digest = (value, format = 'hex') => createHash('sha256').update(JSON.stringify(value)).digest(format)
  const wrong = { ...data, limit_text: 'n7' }
  wrong.commitment = digest(['minuend/usdc/signed-head/v2', pre.genesis, post.parent,
    1, '7', 0, pre.proof.root])
  const absent = ['pending', 'candidate', 'computed', 'submitted_at', 'failed_unit', 'expired_unit',
    'rejected_' + wrong.commitment, 'rejected_' + post.commitment]
  const vars = Object.fromEntries(absent.map(k => [k, { value: false }]))
  const sender = getChash160(['sig', { pubkey: Buffer.alloc(33, 1).toString('base64') }])
  const challenger = getChash160(['sig', { pubkey: Buffer.alloc(33, 2).toString('base64') }])
  let seq = 0
  const invoke = async (request, time, error, p = params) => {
    const aa = instanceAddress(p)
    const unit = digest([aa, ++seq], 'base64')
    const before = JSON.stringify(vars)
    const evaluation = new Promise((resolve, reject) => evaluate({
      address: aa, params: p, formula, trigger: { data: request, unit,
        address: request.action === 'challenge' ? challenger : sender },
      stateVars: { [aa]: vars }, bStateVarAssignmentAllowed: true, bStatementsOnly: true,
      objValidationState: { last_ball_mci: 1e9, last_ball_timestamp: time }
    }, [], '/messages/0/state', (err, result) => err ? reject(Error(JSON.stringify(err))) : resolve(result)))
    if (error) {
      await assert.rejects(evaluation, error)
      assert.equal(JSON.stringify(vars), before)
    } else await evaluation
    return unit
  }
  const domain = { ledger_version: 2, domain: data.domain }
  const submit = { ...domain, action: 'submit', head: data, kind: 'set_limit',
    value_text: data.limit_text, signature }
  const fake = { ...submit, head: wrong }
  const action = (action, unit, commitment) => ({ ...domain, action, unit, commitment })
  const now = 1000000000
  await invoke(submit, now, /genesis mismatch/, outsider)
  await invoke({ ...submit, ledger_version: 1 }, now, /wrong case domain/)
  await invoke({ ...submit, head: { ...data, previous_commitment: alt.commitment } }, now, /initial head/)
  await invoke({ ...submit, head: { ...data, height: 2 } }, now, /unbound/)
  await invoke({ ...submit, signature: 'ff'.repeat(64) }, now, /unit mismatch/)
  await invoke({ ...submit, value_text: 'n7' }, now, /unit mismatch/)
  await invoke({ ...submit, kind: 'reserve' }, now, /bad policy/)
  await invoke({ ...submit, verified: true }, now, /wrong case fields/)
  const badId = await invoke(fake, now)
  assert.equal(vars.candidate.value, wrong.commitment)
  assert.equal(vars.computed.value, post.commitment)
  await invoke(submit, now, /pending case/)
  await invoke(action('challenge', badId, post.commitment), now, /stale case/)
  await invoke(action('challenge', badId, wrong.commitment), now + 3599)
  assert.equal(vars.failed_unit.value, badId)
  assert.equal(vars['rejected_' + wrong.commitment].value, challenger)
  assert.equal(vars.pending.value, false)
  await invoke(fake, now + 3600, /rejected branch/)
  const goodId = await invoke(submit, now + 3600)
  assert.equal(vars.computed.value, post.commitment)
  await invoke(action('challenge', badId, wrong.commitment), now + 3601, /stale case/)
  await invoke(action('challenge', goodId, post.commitment), now + 7199, /no policy mismatch/)
  await invoke(action('expire', goodId, post.commitment), now + 7199, /challenge open/)
  await invoke(action('challenge', goodId, post.commitment), now + 7200, /challenge closed/)
  await invoke(action('finalize', goodId, post.commitment), now + 7200, /authorization unavailable/)
  await invoke(action('expire', goodId, post.commitment), now + 7200)
  assert.equal(vars.expired_unit.value, goodId)
  assert.equal(vars.pending.value, false)
  assert.equal(vars.candidate.value, false)
  const again = await invoke(submit, now + 7201)
  await invoke(action('challenge', goodId, post.commitment), now + 7202, /stale case/)
  await invoke(action('expire', again, post.commitment), now + 10801)
  assert.equal(vars['rejected_' + post.commitment].value, false)
  assert.deepEqual(Object.keys(vars), absent)
  // A fabricated signature can have internally consistent hashes. It must
  // never obtain an authorized result, even in an uncontested window.
  const forged = 'ff'.repeat(64)
  const forgedEntry = digest(['minuend/usdc/unit-id/v2', { body, signature: forged }])
  const forgedPost = digest(['minuend/usdc/signed-head/v2', pre.genesis, forgedEntry, 1, post.limit, 0, pre.proof.root])
  vars['rejected_' + forgedPost] = { value: false }
  const forgedId = await invoke({ ...submit, signature: forged,
    head: { ...data, entry_id: forgedEntry, commitment: forgedPost } }, now + 10802)
  await invoke(action('finalize', forgedId, forgedPost), now + 14402, /authorization unavailable/)
  await invoke(action('expire', forgedId, forgedPost), now + 14402)

  // Alternate first policy operation from a separate real runtime at genesis.
  const branch = mkdtempSync(join(tmpdir(), 'usdc-first-revoke-'))
  t.after(() => rmSync(branch, { recursive: true, force: true }))
  const branchRun = (cmd, args, input) => JSON.parse(execFileSync('minuend-watch',
    ['v2', cmd, 'signed', branch, ...args], { input }))
  assert.deepEqual(branchRun('init', [], JSON.stringify(config)), pre)
  const revoke = { ...body, op: { kind: 'revoke_through', through: 17 } }
  const revSig = sign(null, Buffer.from(JSON.stringify(['minuend/usdc/signed-unit/v2', revoke])),
    keys.privateKey).toString('hex')
  const rev = branchRun('apply', ['0', pre.commitment], JSON.stringify({ body: revoke, signature: revSig }))
  const revRecord = branchRun('stage-next', ['0', pre.commitment, rev.commitment],
    readFileSync(join(branch, 'usdc-v2/signed/1.json')))
  const { operation_count: count, snapshot_sha256: checksum, ...revHead } = revRecord
  assert.equal(count, 1)
  assert.equal(checksum.length, 64)
  vars['rejected_' + rev.commitment] = { value: false }
  const revokeId = await invoke({ ...submit, signature: revSig, kind: 'revoke_through', value_text: 'n17',
    head: { ...revHead, limit_text: 'n0', revoked_text: 'n17' } }, now + 14403)
  assert.equal(vars.computed.value, rev.commitment)
  await invoke(action('challenge', revokeId, rev.commitment), now + 14404, /no policy mismatch/)
  await invoke(action('expire', revokeId, rev.commitment), now + 18003)
  assert.equal(vars.pending.value, false)

  // Sign an exact integer token beyond Number.MAX_SAFE_INTEGER. Do not
  // reserialize the executor's raw second claim through a JS Number.
  const max = '18446744073709551615'
  const rawBody = JSON.stringify({ genesis: pre.genesis, parent: post.parent, nonce: 2,
    op: { kind: 'revoke_through', through: 'MAX' } }).replace('"MAX"', max)
  const sig = sign(null, Buffer.from('["minuend/usdc/signed-unit/v2",' + rawBody + ']'),
    keys.privateKey).toString('hex')
  const head = execFileSync('minuend-watch', ['v2', 'apply', 'signed', dir, '1', post.commitment],
    { input: '{"body":' + rawBody + ',"signature":"' + sig + '"}' })
  const last = JSON.parse(head).commitment
  run('stage-next', ['1', post.commitment, last], readFileSync(join(dir, 'usdc-v2/signed/2.json')))
  writeFileSync(claim, head)
  const second = project(1, post.commitment, last)
  assert.equal(second.revoked_text, 'n' + max)
  const nextPins = { prior_height: new Decimal(1), pre: post.commitment, post: last }
  const secondState = state(nextPins)
  await assert.rejects(execute(secondState, data), /unbound/)
  assert.equal(secondState.checked.value, false)
  await assert.rejects(execute(secondState, { ...second, revoked_text: 'n18446744073709551614' }), /head mismatch/)
  assert.equal(secondState.checked.value, false)
  await execute(secondState, second)
  assert.equal(secondState.checked.value, last)
  writeFileSync(claim, JSON.stringify(JSON.parse(head)))
  project(1, post.commitment, last, /claim differs/)
})
