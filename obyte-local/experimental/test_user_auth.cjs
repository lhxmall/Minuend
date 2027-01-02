'use strict'
// Ephemeral offline identities. Only the real signature backend is enabled.
const root = require('./offline.cjs')
const { join } = require('node:path')
delete require.cache[require.resolve(join(root, 'signature.js'))]
const { evaluate } = require(join(root, 'formula/evaluation'))
const { parse } = require(join(root, 'formula/parse_ojson'))
const { getChash160 } = require(join(root, 'object_hash'))
const definition = new Promise((resolve, reject) =>
  parse(require('node:fs').readFileSync(join(__dirname, 'user_policy.aa'), 'utf8'),
    (e, r) => e ? reject(e) : resolve(r)))
const { pemCurvesFixMci } = require(join(root, 'constants'))
const { test } = require('node:test')
const assert = require('node:assert/strict')
const { spawnSync } = require('node:child_process')
const { createHash, generateKeyPairSync, sign } = require('node:crypto')
const { closeSync, existsSync, mkdtempSync, openSync, readdirSync, readFileSync, rmSync, writeFileSync } = require('node:fs')
const { tmpdir } = require('node:os')

const key = () => generateKeyPairSync('ec', { namedCurve: 'secp256k1' })
const spki = pair => pair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64')
const halfOrder = '7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0'
function signature(pair, message, high = false) {
  let sig
  do {
    sig = sign('sha256', Buffer.from(JSON.stringify(message)),
      { key: pair.privateKey, dsaEncoding: 'ieee-p1363' }).toString('hex')
  } while ((sig.slice(64) > halfOrder) !== high)
  return sig
}

// Test the primitive with the verifier's key, never a key selected by an operation.
function oscript(message, pubkey, sig) {
  return new Promise((resolve, reject) => evaluate({
    address: 'MXMEKGN37H5QO2AWHT7XRG6LHJVVTAWU',
    formula: 'is_valid_sig(trigger.data.message, trigger.data.pubkey, trigger.data.sig)',
    trigger: { data: { message: JSON.stringify(message), pubkey, sig } },
    stateVars: {}, objValidationState: { last_ball_mci: pemCurvesFixMci + 1, last_ball_timestamp: 1e9 }
  }, [], '', (err, result) => err ? reject(Error(JSON.stringify(err))) : resolve(result)))
}

for (const { config } of require('./batch_vectors.json')) for (const kind of ['set_limit', 'revoke_through']) test(config.binding.venue + ' independent user policy ' + kind, async t => {
  const dir = mkdtempSync(join(tmpdir(), 'usdc-user-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const store = join(dir, 'usdc-v2', 'signed')
  const disk = () => existsSync(store) ? readdirSync(store).sort().map(f => [f, readFileSync(join(store, f))]) : []
  function run(cmd, args, input, reject = false, target = dir) {
    const before = disk()
    // A rejected command can exit before spawnSync writes its stdin pipe.
    // Pre-fill stdin outside the store so early exits retain their real status.
    const path = join(dir, 'request.json')
    writeFileSync(path, input === undefined ? '' : JSON.stringify(input), { mode: 0o600 })
    const fd = openSync(path, 'r')
    let r
    try {
      r = spawnSync('minuend-watch', ['v2', cmd, 'signed', target, ...args],
        { stdio: [fd, 'pipe', 'pipe'], encoding: 'utf8' })
    } finally {
      closeSync(fd)
    }
    assert.ifError(r.error)
    if (!reject) {
      assert.equal(r.status, 0, r.stderr)
      return JSON.parse(r.stdout)
    }
    assert.equal(r.status, 1, r.stderr)
    assert.equal(r.stdout, '')
    assert.deepEqual(disk(), before)
  }
  const user = key()
  const batch = key()
  const user_spki = spki(user)
  const batch_spki = spki(batch)
  const { binding, instance } = config
  const { venue, chain, token, account, epoch } = binding
  const registration = ['minuend/usdc/user-register/secp256k1/v1', 2, 4, 0, 6,
    [venue, chain, token, account, epoch], instance, user_spki, batch_spki]
  const init = { binding, instance, user_spki, batch_spki, signature: signature(user, registration) }
  assert.equal(await oscript(registration, user_spki, init.signature), true)
  assert.equal(await oscript(registration, batch_spki, init.signature), false)
  run('init-user', [], { ...init, signature: signature(batch, registration) }, true)
  run('init-user', [], { ...init, instance: 'ce'.repeat(32) }, true)
  run('init-user', [], { ...init, binding: { ...binding, account: '0x' + 'cc'.repeat(20) } }, true)
  run('init-user', [], { ...init, batch_spki: user_spki,
    signature: signature(user, [...registration.slice(0, -1), user_spki]) }, true)
  const pre = run('init-user', [], init)
  const genesis = createHash('sha256').update(JSON.stringify(registration)).digest('hex')
  assert.equal(pre.genesis, genesis)
  assert.ok(pre.proof.rows.every(([, n]) => n === '0'))
  run('init-user', [], init, true)
  const op = kind === 'set_limit' ? { kind, limit: '18446744073709551615' } : { kind, through: 7 }
  const message = ['minuend/usdc/user-policy/secp256k1/v1', 2, 4, genesis, pre.commitment, 1, op]
  const initial = JSON.parse(readFileSync(join(store, '0.json')))
  const { signature: registration_signature, ...fixed } = initial.registration
  const params = { ...fixed, genesis: pre.genesis }
  const def = await definition
  const pinned = getChash160(['autonomous agent', { base_aa: getChash160(def), params }])
  const ctx = ['offline-A', genesis, pinned]
  const args = ['0', pre.commitment]
  function bind(signed, target = dir) {
    const head = run('preview-user', args, signed, false, target)
    signed.deployment_sig = signature(user, ['minuend/usdc/user-deployment/test-v1',
      'offline-A', pinned, genesis, pre.commitment, head.commitment])
  }
  // Sign a permissive limit before the main policy (including revoke_through).
  const olderOp = { kind: 'set_limit', limit: '99' }
  const earlier = { nonce: 1, op: olderOp, signature: signature(user, [...message.slice(0, -1), olderOp]) }
  bind(earlier)
  const request = { nonce: 1, op, signature: signature(user, message) }
  assert.equal(await oscript(message, user_spki, request.signature), true)
  assert.equal(await oscript(message, batch_spki, request.signature), false)
  bind(request)
  for (const patch of [
    { signature: signature(batch, message) },
    { signature: signature(user, message, true) },
    { signature: signature(user, ['minuend/usdc/aa-batch-auth/secp256k1/v1', ...message.slice(1)]) },
    { signature: signature(user, ['minuend/usdc/signed-unit/v2', ...message.slice(1)]) },
    { signature: signature(user, [...message.slice(0, 4), genesis, 1, op]) },
    { op: { ...op, limit: '5' } }, { nonce: 2 }, { user_spki: batch_spki }
  ]) run('apply-user', [...args, ...ctx], { ...request, ...patch }, true)
  run('apply', args, request, true)
  run('draft', args, op, true)
  run('apply-dag', args, { anchor: pre.commitment, nodes: [{ parents: [pre.commitment], op }],
    signature: request.signature }, true)
  const post = run('apply-user', [...args, ...ctx], request)
  assert.equal(post.limit, op.limit ?? '0')
  assert.equal(post.revoked, op.through ?? 0)
  assert.equal(post.height, 1)
  assert.deepEqual(post.proof, pre.proof)
  const saved = JSON.parse(readFileSync(join(store, '1.json')))
  assert.equal(saved.version, 4)
  const verifyArgs = [...args, post.commitment]
  assert.deepEqual(run('verify-next', [...verifyArgs, ...ctx], saved), post)
  run('verify-next', [...verifyArgs, ...ctx], { ...saved, version: 3 }, true)
  run('verify-next', [...verifyArgs, ...ctx], { ...saved, registration: { ...saved.registration, user_spki: batch_spki } }, true)
  run('stage-next', verifyArgs, saved, true)
  assert.equal(existsSync(join(dir, 'usdc-v2', 'staged')), false)
  run('apply-user', ['1', post.commitment], request, true)
  assert.deepEqual(run('replay', ['1', post.commitment, ...ctx]), post)

  // The formula receives no caller-constructed message or caller-selected keys.
  // Derive the instance from the actual registration and the independent pre-pin.
  const unit = saved.units[0].user_unit
  const data = { version: saved.version, ledger_version: 2, genesis: post.genesis,
    previous_commitment: pre.commitment, commitment: post.commitment,
    nonce: unit.nonce, kind: unit.op.kind, value_text: 'n' + (unit.op.limit ?? unit.op.through),
    registration_signature, signature: unit.signature }
  // Produce competing first steps in independent, immutable Rust stores.
  const digest = msg => createHash('sha256').update(JSON.stringify(msg)).digest('hex')
  function alternative(nextOp, prepared) {
    const branch = mkdtempSync(join(tmpdir(), 'usdc-user-branch-'))
    t.after(() => rmSync(branch, { recursive: true, force: true }))
    assert.deepEqual(run('init-user', [], init, false, branch), pre)
    const msg = [...message.slice(0, -1), nextOp]
    const signed = prepared ?? { nonce: 1, op: nextOp, signature: signature(user, msg) }
    if (!prepared) bind(signed, branch)
    const head = run('apply-user', [...args, ...ctx], signed, false, branch)
    const stored = JSON.parse(readFileSync(join(branch, 'usdc-v2/signed/1.json')))
    assert.deepEqual(stored.units[0].user_unit, signed)
    const persisted = stored.units[0].user_unit
    return { head, digest: digest(msg), data: { ...data, kind: nextOp.kind, signature: persisted.signature,
      deployment_sig: persisted.deployment_sig,
      commitment: head.commitment, value_text: 'n' + (nextOp.limit ?? nextOp.through) } }
  }
  const older = alternative(olderOp, earlier)
  const resigned = alternative(op)
  const fresh = alternative(kind === 'set_limit' ? { kind, limit: '8' } : { kind, through: 8 })
  assert.notEqual(resigned.head.commitment, post.commitment)
  assert.equal(resigned.digest, digest(message))
  assert.notEqual(fresh.digest, resigned.digest)
  const fields = ['user_digest', 'entry_id', 'pending', 'submitted_at', 'balance_root']
  const emptyState = () => Object.fromEntries([...fields, 'closed_first_slot', 'closed_' + older.digest, 'closed_' + resigned.digest, 'closed_' + fresh.digest]
    .map(k => [k, { value: false }]))
  let vars = emptyState()
  let now = 1e9
  const relay = 'MXMEKGN37H5QO2AWHT7XRG6LHJVVTAWU'
  const derive = (base, p) => getChash160(['autonomous agent', { base_aa: getChash160(base), params: p }])
  const variant = [def[0], { ...def[1], bounce_fees: { base: 20000 } }]
  const other = derive(variant, params)
  assert.equal(pinned, derive(def, { binding, instance, user_spki, batch_spki, genesis }))
  assert.notEqual(pinned, derive(def, { ...params, instance: 'ce'.repeat(32) }))
  assert.notEqual(pinned, other)
  for (const address of [pinned, other]) {
    const actual = await new Promise((resolve, reject) => evaluate({
      address, params, formula: 'this_address', trigger: { data }, stateVars: {},
      objValidationState: { last_ball_mci: pemCurvesFixMci + 1, last_ball_timestamp: now }
    }, [], '', (err, result) => err ? reject(Error(JSON.stringify(err))) : resolve(result)))
    assert.equal(actual, address)
  }
  async function execute(patch, error, fixedParams = params, base = def) {
    const address = derive(base, fixedParams)
    const before = JSON.stringify(vars)
    const result = new Promise((resolve, reject) => evaluate({ address, params: fixedParams, formula: base[1].messages[0].state.slice(1, -1),
      trigger: { address: relay, data: ['challenge', 'expire'].includes(patch.action) ? patch : { ...data, ...patch } },
      stateVars: { [address]: vars }, bStateVarAssignmentAllowed: true, bStatementsOnly: true,
      objValidationState: { last_ball_mci: pemCurvesFixMci + 1, last_ball_timestamp: now }
    }, [], '/messages/0/state', err => err ? reject(Error(JSON.stringify(err))) : resolve()))
    if (!error) return result
    await assert.rejects(result, error)
    assert.equal(JSON.stringify(vars), before)
  }
  await execute({}, /wrong user profile/)
  const deployment = ['minuend/usdc/user-deployment/test-v1', 'offline-A', pinned, genesis,
    pre.commitment, post.commitment]
  data.deployment_sig = unit.deployment_sig
  await execute({}, /wrong user genesis/, { ...params, instance: 'ce'.repeat(32) })
  await execute({}, /wrong user genesis/, { ...params, binding: { ...binding, account: '0x' + 'cc'.repeat(20) } })
  await execute({}, /wrong deployment/, { ...params, binding: { ...binding, chain: String(chain) } })
  await execute({}, /bad role keys/, { ...params, batch_spki: user_spki })
  await execute({}, /wrong user genesis/, { ...params, user_spki: batch_spki, batch_spki: user_spki })
  for (const patch of [{ version: 3 }, { ledger_version: 1 }, { nonce: 2 }, { nonce: '1' }, { version: '4' }, { ledger_version: '2' },
    { user_spki: batch_spki }, { action: 'finalize' }]) await execute(patch, /wrong user profile/)
  await execute({ genesis: pre.commitment }, /wrong user genesis/)
  await execute({ previous_commitment: genesis }, /wrong prior head/)
  await execute({ registration_signature: signature(batch, registration) }, /invalid registration/)
  await execute({ registration_signature: signature(user, registration, true) }, /bad signature encoding/)
  await execute({ signature: signature(user, message, true) }, /bad signature encoding/)
  await execute({ signature: request.signature.toUpperCase() }, /bad signature encoding/)
  await execute({ signature: signature(batch, message) }, /invalid user signature/)
  await execute({ signature: signature(user, ['minuend/usdc/aa-batch-auth/secp256k1/v1', ...message.slice(1)]) },
    /invalid user signature/)
  for (const value_text of ['n01', 'n18446744073709551616', 'n-1', 7]) {
    await execute({ value_text }, /invalid user policy/)
  }
  await execute({ kind: 'reserve' }, /invalid user policy/)
  await execute({ value_text: 'n8' }, /invalid user signature/)
  await execute({ commitment: genesis }, /wrong user head/)
  const denied = /invalid deployment signature/
  await execute({}, denied, params, variant)
  await execute({ deployment_sig: signature(batch, deployment) }, denied)
  await execute({ deployment_sig: signature(user, deployment, true) }, denied)
  for (const [i, value] of [[1, 'offline-B'], [3, pre.commitment], [4, genesis], [5, fresh.head.commitment]]) {
    const changed = [...deployment]
    changed[i] = value
    await execute({ deployment_sig: signature(user, changed) }, denied)
  }
  await execute({})
  assert.equal(vars.user_digest.value, createHash('sha256').update(JSON.stringify(message)).digest('hex'))
  assert.equal(vars.pending.value, post.commitment)
  assert.equal(vars.entry_id.value, post.parent)
  await execute({}, /occupied user slot/)
  await execute({ signature: signature(batch, message) }, /occupied user slot/)
  await execute({ action: 'finalize' }, /wrong user profile/)
  const close = { action: 'expire', domain: message[0], digest: digest(message), commitment: post.commitment }
  const challenge = { ...close, action: 'challenge', entry_id: post.parent,
    limit_text: 'n' + post.limit, revoked_text: 'n' + post.revoked }
  await execute({ ...close, domain: 'minuend/usdc/aa-batch-auth/secp256k1/v1' }, /stale user candidate/)
  await execute({ ...challenge, entry_id: genesis }, /wrong user opening/)
  await execute({ ...close, commitment: resigned.head.commitment }, /stale user candidate/)
  now += 3599
  await execute(older.data, /occupied user slot/)
  await execute(fresh.data, /occupied user slot/)
  await execute(close, /cannot expire/)
  await execute(challenge, /no user entry mismatch/)
  now++
  await execute(challenge, /user challenge closed/)
  await execute({ ...close, extra: 1 }, /cannot expire/)
  await execute(close)
  for (const field of fields) assert.equal(vars[field].value, false)
  assert.equal(vars['closed_' + close.digest].value, 'expired:' + post.commitment)
  await execute({}, /spent user authorization/)
  await execute(resigned.data, /spent user authorization/)
  await execute({ ...fresh.data, signature: signature(batch, message) }, /invalid user signature/)
  await execute(older.data, /ambiguous user nonce/)
  assert.equal(vars.closed_first_slot.value, close.digest)
  await execute(fresh.data, /ambiguous user nonce/)
  now += 7200
  await execute(older.data, /ambiguous user nonce/)
  await execute(close, /stale user candidate/)
  await execute(challenge, /stale user candidate/)
  assert.equal(vars.pending.value, false)
  // Counterexample in an independent execution: a relay withholds the newer
  // policy and submits the earlier signature first. No recovery exists in v4.
  vars = emptyState()
  await execute(older.data)
  assert.equal(vars.pending.value, older.head.commitment)
  await execute({}, /occupied user slot/)
  await execute({ action: 'unlock' }, /wrong user profile/)
  await execute(close, /stale user candidate/)
  now += 3600
  await execute({ ...close, digest: older.digest, commitment: older.head.commitment })
  await execute({}, /ambiguous user nonce/)
  await execute({ auth_epoch: 1 }, /wrong user profile/)
  assert.equal(vars.closed_first_slot.value, older.digest)
  assert.equal(vars.pending.value, false)
  assert.deepEqual(run('replay', ['1', post.commitment, ...ctx]), post)
})

test('deployment regression pins derive from the reviewed AA and Rust registrations', async () => {
  for (const venue of ['hl', 'lighter']) {
    const { saved, pinned } = require('./' + venue + '_deploy.json')
    const { signature: _, ...params } = saved.registration
    const { binding: b, instance, user_spki, batch_spki } = params
    assert.equal(b.venue, venue)
    params.genesis = createHash('sha256').update(JSON.stringify([
      'minuend/usdc/user-register/secp256k1/v1', 2, 4, 0, 6,
      [b.venue, b.chain, b.token, b.account, b.epoch], instance, user_spki, batch_spki
    ])).digest('hex')
    assert.equal(getChash160(['autonomous agent', { base_aa: getChash160(await definition), params }]), pinned)
  }
})
