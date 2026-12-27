'use strict'
// Real ocore is_valid_sig backend. Keep wallet, storage and feeds blocked.
const root = require('./offline.cjs')
const { join } = require('node:path')
delete require.cache[require.resolve(join(root, 'signature.js'))]
const { test } = require('node:test')
const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const { mkdtempSync, readFileSync, rmSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { parse } = require(join(root, 'formula/parse_ojson'))
const { evaluate } = require(join(root, 'formula/evaluation'))
const { getChash160 } = require(join(root, 'object_hash'))
const { pemCurvesFixMci } = require(join(root, 'constants'))
const vectors = require('./batch_vectors.json')
const definition = new Promise((resolve, reject) =>
  parse(readFileSync(join(__dirname, 'batch_auth.aa'), 'utf8'), (e, r) => e ? reject(e) : resolve(r)))

const { generateKeyPairSync, sign, createHash } = require('node:crypto')
const json = obj => Buffer.from(JSON.stringify(obj))
const hash = obj => createHash('sha256').update(json(obj)).digest('hex')
for (const v of vectors) test(v.config.binding.venue + ' stage-next requires a complete policy opening', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'usdc-opening-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const run = (op, args, input) => JSON.parse(execFileSync('minuend-watch',
    ['v2', op, 'signed', dir, ...args], { input: input === undefined || Buffer.isBuffer(input) ? input : json(input) }))
  // Ephemeral offline keys only. The AA address changes with every definition.
  const ed = generateKeyPairSync('ed25519')
  const ec = generateKeyPairSync('ec', { namedCurve: 'secp256k1' })
  const spki = pair => pair.publicKey.export({ type: 'spki', format: 'der' })
  const config = { ...v.config, owner: spki(ed).subarray(-32).toString('hex') }
  const owner_spki = spki(ec).toString('base64')
  const pre = run('init-bound', [], { genesis: config, owner_spki })
  const anchor = pre.commitment
  const params = { config, owner_spki, genesis: pre.genesis, pre: anchor }
  const op = config.binding.venue === 'hl' ? { kind: 'set_limit', limit: '4' }
    : { kind: 'revoke_through', through: 7 }
  const node = { parents: [anchor], op }
  const id = hash(['minuend/usdc/review-node/v2', anchor, node])
  const message = json(['minuend/usdc/commit-batch/v2', anchor, [id]])
  const signature = sign(null, message, ed.privateKey).toString('hex')
  const foreign = sign(null, message, generateKeyPairSync('ed25519').privateKey).toString('hex')
  const origin = join(dir, 'usdc-v2/signed/0.json')
  const initial = readFileSync(origin)
  assert.throws(() => run('apply-dag', ['0', anchor],
    { anchor, nodes: [node], signature: foreign }), /invalid V2 signature/)
  assert.deepEqual(readFileSync(origin), initial)
  const post = run('apply-dag', ['0', anchor], { anchor, nodes: [node], signature })
  const record = run('stage-next', ['0', anchor, post.commitment], readFileSync(join(dir, 'usdc-v2/signed/1.json')))
  const def = await definition
  const address = getChash160(['autonomous agent', { base_aa: getChash160(def), params }])
  const formula = def[1].messages[0].state.slice(1, -1)
  const { domain, scheme } = v.request
  const opening = { batch_signature: signature, limit_text: 'n' + post.limit, revoked_text: 'n' + post.revoked }
  function authorize(r) {
    const msg = [domain, scheme, address, r.domain, 2, r.genesis, 1, anchor, r.commitment,
      r.previous_balance_root, r.balance_root, r.entry_id, r.operation_count, r.snapshot_sha256]
    let sig
    do {
      sig = sign('sha256', json(msg), { key: ec.privateKey, dsaEncoding: 'ieee-p1363' }).toString('hex')
    } while (sig.slice(64) > '7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0')
    return { digest: hash(msg), data: { domain, scheme, record: r, signature: sig, opening } }
  }
  const vars = Object.fromEntries(['authorization_digest', 'pending', 'balance_root', 'entry_id',
    'submitted_at'].map(k => [k, { value: false }]))
  let time = 1e9
  async function execute({ digest, data }, error, varsForCase = vars) {
    for (const k of ['expired_', 'rejected_']) varsForCase[k + digest] ??= { value: false }
    const before = JSON.stringify(varsForCase)
    const result = new Promise((resolve, reject) => evaluate({ address, params, formula,
      trigger: { address: 'MXMEKGN37H5QO2AWHT7XRG6LHJVVTAWU', data },
      stateVars: { [address]: varsForCase }, bStateVarAssignmentAllowed: true, bStatementsOnly: true,
      objValidationState: { last_ball_mci: pemCurvesFixMci + 1, last_ball_timestamp: time }
    }, [], '/messages/0/state', err => err ? reject(Error(JSON.stringify(err))) : resolve()))
    if (!error) return result
    await assert.rejects(result, error)
    assert.equal(JSON.stringify(varsForCase), before)
  }
  await t.test('a pending AA envelope cannot establish Ed25519 ownership or finality', async () => {
    // Characterize the cross-verifier gap using only temporary test identities.
    // This is a separate interpreter store. Never publish this candidate.
    const isolated = structuredClone(vars)
    const file = join(dir, 'usdc-v2/signed/1.json')
    const original = readFileSync(file)
    const snapshot = JSON.parse(original)
    const batch = snapshot.units[0].batch
    batch.signature = foreign
    const entry_id = hash(['minuend/usdc/committed-batch-id/v2', 1, batch])
    const commitment = hash(['minuend/usdc/signed-head/v2', pre.genesis, entry_id,
      1, post.limit, post.revoked, record.balance_root])
    const envelope = authorize({ ...record, entry_id, commitment, snapshot_sha256: hash(snapshot) })
    envelope.data.opening = { ...opening, batch_signature: foreign }
    // Known limitation of this definition. Retire the pending expectation
    // when an independently authenticated operation profile is introduced.
    await execute(envelope, null, isolated)
    assert.equal(isolated.pending.value, commitment)
    const { digest } = envelope
    const action = (action, error) => execute({ digest, data: { action, domain, digest } }, error, isolated)
    await action('finalize', /cannot close/)
    time += 3600
    await action('finalize', /cannot close/)
    await action('expire')
    assert.equal(isolated.pending.value, false)
    assert.deepEqual(readFileSync(file), original)
    assert.deepEqual(run('replay', ['1', post.commitment]), post)
  })
  const good = authorize(record)
  const { opening: omitted, ...bare } = good.data
  await execute({ ...good, data: bare }, /wrong authorization type/)
  await execute({ ...good, data: { ...good.data, signature: v.request.signature } }, /invalid signature/)
  await execute(authorize({ ...record, commitment: record.genesis }), /policy head mismatch/)
  const falseHead = hash(['minuend/usdc/signed-head/v2', record.genesis, record.entry_id, 1,
    '9', 0, record.balance_root])
  const falseClaim = authorize({ ...record, commitment: falseHead })
  await execute(falseClaim, /policy head mismatch/)
  falseClaim.data.opening = { ...opening, limit_text: 'n9', revoked_text: 'n0' }
  await execute(falseClaim, /batch mismatch/)
  await execute(authorize({ ...record, snapshot_sha256: anchor }), /snapshot mismatch/)
  await execute(authorize({ ...record, entry_id: anchor }), /batch mismatch/)
  await execute(authorize({ ...record, operation_count: 2 }), /wrong authorization record/)
  await execute({ ...good, data: { ...good.data, opening: { ...opening, limit_text: 'n00' } } }, /bad policy/)
  await execute({ ...good, data: { ...good.data, opening: { ...opening, revoked_text: 'n18446744073709551616' } } }, /bad policy/)
  await execute(authorize({ ...record, previous_commitment: record.genesis }), /wrong authorization record/)
  await execute(good)
  assert.equal(vars.pending.value, post.commitment)
  assert.equal(vars.authorization_digest.value, good.digest)
  await execute(good, /slot already consumed/)
  const close = { digest: good.digest, data: { action: 'expire', domain, digest: good.digest } }
  const challenge = { action: 'challenge', domain, digest: good.digest, entry_id: record.entry_id,
    limit_text: opening.limit_text, revoked_text: opening.revoked_text }
  await execute({ digest: good.digest, data: challenge }, /no entry mismatch/)
  await execute({ digest: good.digest, data: { ...challenge, entry_id: anchor } }, /wrong opening/)
  await execute({ digest: good.digest, data: { ...close.data, action: 'finalize' } }, /cannot close/)
  await execute(close, /cannot close/)
  time += 3600
  await execute(close)
  assert.equal(vars.pending.value, false)
  await execute(good, /expired authorization/)
})
