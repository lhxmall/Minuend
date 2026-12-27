import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, spawnSync, execFileSync } from 'node:child_process'
import { cpSync, mkdtempSync, rmSync, writeFileSync, readFileSync, existsSync, readdirSync } from 'node:fs'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { checkSignedCommitments } from '../../obyte-local/tools/check_usdc_v2.js'
import { demoJournal } from './journal.mjs'

const build = execFileSync('cargo', ['build', '--locked', '-p', 'minuend-watch', '--message-format=json'], { encoding: 'utf8' })
const bin = build.trim().split('\n').map(JSON.parse).find(a => a.executable && a.target.name === 'minuend-watch').executable
for (const venue of ['hl', 'lighter']) test(venue + ' V2 restart, isolation and replay', t => {
  const dir = mkdtempSync(join(tmpdir(), 'v2-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const { binding, events } = demoJournal(venue)
  const run = (cmd, input, height, pin, ok = true, mode = 'rehearsal') => {
    const args = ['v2', cmd, mode, dir]
    if (height !== undefined) args.push(String(height), pin)
    const r = spawnSync(bin, args, { input: JSON.stringify(input), encoding: 'utf8' })
    assert.ifError(r.error)
    assert.equal(r.status, ok ? 0 : 1, r.stderr)
    if (ok) return JSON.parse(r.stdout)
    assert.equal(r.stdout, '')
  }
  const guarded = run('init', binding, undefined, undefined, true, 'guarded')
  let head = run('init', binding)
  assert.notEqual(guarded.commitment, head.commitment)
  assert.ok(head.proof.rows.every(([, v]) => v === '0'))
  run('apply', events[0], 0, guarded.commitment, false, 'guarded')
  run('apply', events[1], 0, head.commitment, false)
  run('apply', { op: 'borrow' }, 0, head.commitment, false)
  run('apply', { op: 'deposit', asset: 0 }, 0, head.commitment, false)
  run('apply', events[0], 0, guarded.commitment, false)
  for (const [i, event] of events.entries()) {
    const prev = head.commitment
    head = run('apply', event, i, prev)
    assert.deepEqual(run('replay', undefined, i + 1, head.commitment), head)
    run('apply', event, i + 1, head.commitment, false)
    if (!i) run('apply', event, 0, prev, false)
    if (i === 1) assert.equal(Object.fromEntries(head.proof.rows)['locked:deposit'], event.amount)
  }
  const rows = Object.fromEntries(head.proof.rows)
  assert.equal(rows.available, events[0].amount)
  assert.equal(rows.core, '0')
  const file = join(dir, 'usdc-v2', 'rehearsal', events.length + '.json')
  const data = JSON.parse(readFileSync(file))
  data.events[0].amount = '1'
  writeFileSync(file, JSON.stringify(data))
  run('replay', undefined, events.length, head.commitment, false)
  console.log(venue, events.length, head.commitment, rows)
})


// Negative cases reuse the published RFC 8032 test 1 signature.
const owner = 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'
const signature = 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155' +
  '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'
const digest = x => createHash('sha256').update(JSON.stringify(x)).digest('hex')
for (const venue of ['hl', 'lighter']) test(venue + ' V2 signed command admission and snapshot validation', t => {
  const dir = mkdtempSync(join(tmpdir(), 'v2-auth-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const { binding, events } = demoJournal(venue)
  const config = { binding, owner, instance: 'ab'.repeat(32) }
  const path = i => join(dir, 'usdc-v2', 'signed', i + '.json')
  let pin
  function call(action, input, reject, height = 0, expected = pin) {
    const args = ['v2', action, 'signed', dir]
    if (action !== 'init') args.push(String(height), expected)
    const r = spawnSync(bin, args, { input: JSON.stringify(input), encoding: 'utf8' })
    assert.ifError(r.error)
    assert.equal(r.status, reject ? 1 : 0, r.stderr)
    if (!reject) return JSON.parse(r.stdout)
    assert.equal(r.stdout, '')
    assert.match(r.stderr, reject)
  }
  call('init', { ...config, owner: '00'.repeat(32) }, /weak owner/)
  call('init', { ...config, instance: '00'.repeat(32) }, /invalid instance/)
  const head = call('init', config)
  pin = head.commitment
  const genesis = digest(['minuend/usdc/genesis/v2', 2, 0, 6, config])
  assert.equal(head.genesis, genesis)
  assert.equal(head.parent, genesis)
  assert.equal(head.limit, '0')
  assert.ok(head.proof.rows.every(([, v]) => v === '0'))
  const op = { kind: 'set_limit', limit: '1000000' }
  const draft = call('draft', op)
  const body = { genesis, parent: genesis, nonce: 1, op }
  assert.deepEqual(draft.body, body)
  assert.equal(Buffer.from(draft.message_hex, 'hex').toString(), JSON.stringify(['minuend/usdc/signed-unit/v2', body]))
  assert.notEqual(call('draft', { kind: 'revoke_through', through: 1 }).message_hex, draft.message_hex)
  call('draft', { kind: 'reserve', id: 'a', amount: '1' }, /cap/)
  call('draft', op, /stale/, 0, 'ff'.repeat(32))
  for (const bad of [events[0], { kind: 'asset_deposit' }, { kind: 'borrow' },
    { ...op, limit: 1 }, { ...op, limit: '01' }, { ...op, verified: true }]) {
    call('draft', bad, /Error/)
  }
  call('apply', events[0], /Error/)
  call('apply', { body }, /missing field/)
  call('apply', { body, signature }, /invalid V2 signature/)
  for (const change of [{ nonce: 2 }, { parent: pin }, { genesis: pin }]) {
    call('apply', { body: { ...body, ...change }, signature }, /wrong genesis, parent or nonce/)
  }
  assert.equal(existsSync(path(1)), false)
  assert.deepEqual(call('replay'), head)
  const snapshot = JSON.parse(readFileSync(path(0)))
  snapshot.units.push({ body, signature })
  writeFileSync(path(1), JSON.stringify(snapshot))
  call('replay', undefined, /invalid V2 signature/, 1)
  snapshot.units = []
  snapshot.genesis.instance = 'cd'.repeat(32)
  writeFileSync(path(0), JSON.stringify(snapshot))
  call('replay', undefined, /commitment mismatch/)
})


// Ephemeral Ed25519 identities only. No environment, wallet, key files or RPC.
// Sign only independently constructed test messages, never arbitrary CLI output.
function offlineLedger(t, venue) {
  const dir = mkdtempSync(join(tmpdir(), 'minuend-offline-only-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const store = join(dir, 'usdc-v2', 'signed')
  const keys = generateKeyPairSync('ed25519')
  const owner = Buffer.from(keys.publicKey.export({ format: 'jwk' }).x, 'base64url').toString('hex')
  const config = { binding: demoJournal(venue).binding, owner, instance: digest(['offline-test-only', venue, owner]) }
  const disk = () => readdirSync(store).sort().map(file => [file, readFileSync(join(store, file), 'hex')])
  const signed = (body, domain = 'minuend/usdc/signed-unit/v2', key = keys.privateKey) => ({
    body, signature: sign(null, Buffer.from(JSON.stringify([domain, body])), key).toString('hex')
  })
  let head
  function run(action, input, reject, pin = head?.commitment) {
    const args = ['v2', action, 'signed', dir]
    if (action !== 'init') args.push(String(head.height), pin)
    const prior = reject ? disk() : null
    const r = spawnSync(bin, args, { input: JSON.stringify(input), encoding: 'utf8' })
    assert.ifError(r.error)
    assert.equal(r.status, reject ? 1 : 0, r.stderr)
    if (!reject) return JSON.parse(r.stdout)
    assert.match(r.stderr, reject)
    assert.equal(r.stdout, '')
    assert.deepEqual(disk(), prior, 'failed operation changed persistent state')
    assert.deepEqual(run('replay'), head)
  }
  head = run('init', config)
  const body = op => ({ genesis: head.genesis, parent: head.parent, nonce: head.operations + 1, op })
  function commit(op) {
    const expected = body(op)
    const draft = run('draft', op)
    assert.deepEqual(draft.body, expected)
    assert.equal(draft.message_hex, Buffer.from(JSON.stringify(['minuend/usdc/signed-unit/v2', expected])).toString('hex'))
    const unit = signed(expected)
    const prev = head
    head = run('apply', unit)
    assert.equal(head.height, prev.height + 1)
    assert.equal(head.parent, digest(['minuend/usdc/unit-id/v2', unit]))
    assert.equal(head.commitment, digest(['minuend/usdc/signed-head/v2', head.genesis, head.parent,
      head.height, head.limit, head.revoked, head.proof.root]))
    assert.deepEqual(head.proof, prev.proof)
    assert.deepEqual(run('replay'), head)
    return unit
  }
  function batch(nodes, domain = 'minuend/usdc/review-batch/v2') {
    const anchor = head.commitment
    const ids = nodes.map(n => digest(['minuend/usdc/review-node/v2', anchor, n])).sort()
    const signature = sign(null, Buffer.from(JSON.stringify([domain, anchor, ids])), keys.privateKey).toString('hex')
    return { anchor, nodes, signature }
  }
  const authorize = nodes => batch(nodes, 'minuend/usdc/commit-batch/v2')
  function applyDag(input) {
    const prev = head
    head = run('apply-dag', input)
    assert.equal(head.height, prev.height + 1)
    assert.equal(head.operations, prev.operations + input.nodes.length)
    assert.deepEqual(head.proof, prev.proof)
    assert.deepEqual(run('replay'), head)
    return head
  }
  return { run, body, signed, commit, disk, current: () => head, store, batch, authorize, applyDag, dir }
}

for (const venue of ['hl', 'lighter']) test(venue + ' signed writes survive restarts and failed operations are atomic', t => {
  const { run, body, signed, commit, current, store } = offlineLedger(t, venue)
  const cap = { kind: 'set_limit', limit: '1000000' }
  const initial = current()
  const first = commit(cap)
  assert.equal(current().limit, cap.limit)
  run('apply', first, /wrong genesis, parent or nonce/)
  const revoke = { kind: 'revoke_through', through: 3 }
  const next = body(revoke)
  run('apply', signed(next, 'minuend/usdc/signed-unit/v1'), /invalid V2 signature/)
  run('apply', signed(next, undefined, generateKeyPairSync('ed25519').privateKey), /invalid V2 signature/)
  run('apply', { ...signed(next), body: body(cap) }, /invalid V2 signature/)
  run('apply', signed({ ...next, nonce: 1 }), /wrong genesis, parent or nonce/)
  run('apply', signed({ ...next, parent: initial.parent }), /wrong genesis, parent or nonce/)
  run('apply', signed(next), /stale/, initial.commitment)
  run('apply', signed(body({ kind: 'reserve', id: 'a', amount: '1' })), /insufficient/)
  run('apply', signed(body({ kind: 'asset_deposit', amount: '1' })), /unknown variant/)
  commit(revoke)
  assert.equal(current().revoked, 3)
  run('apply', signed(body(revoke)), /non-increasing/)
  run('apply', signed(body({ kind: 'reserve', id: 'b', amount: '1' })), /invalid permit/)
  commit({ kind: 'set_limit', limit: '0' })
  assert.equal(current().limit, '0')
  assert.ok(current().proof.rows.every(([, v]) => v === '0'))
  // Mutate an earlier signed operation in the newest snapshot, then restore the test file.
  const file = join(store, '3.json')
  const original = readFileSync(file)
  const forged = JSON.parse(original)
  forged.units[0].body.op.limit = '2000000'
  writeFileSync(file, JSON.stringify(forged))
  try {
    const result = spawnSync(bin, ['v2', 'replay', 'signed', join(store, '..', '..'), '3', current().commitment], { encoding: 'utf8' })
    assert.equal(result.status, 1)
    assert.match(result.stderr, /invalid V2 signature/)
  } finally {
    writeFileSync(file, original)
  }
  assert.deepEqual(run('replay'), current())
})

for (const venue of ['hl', 'lighter']) test(venue + ' two-parent signed review is deterministic and cannot publish', t => {
  const { run, commit, disk, current, batch } = offlineLedger(t, venue)
  const limit = limit => ({ kind: 'set_limit', limit })
  commit(limit('5'))
  const anchor = current().commitment
  const id = n => digest(['minuend/usdc/review-node/v2', anchor, n])
  const root = { parents: [anchor], op: limit('6') }
  const a = { parents: [id(root)], op: limit('7') }
  const b = { parents: [id(root)], op: limit('8') }
  const parents = [id(a), id(b)].sort()
  const join = { parents, op: { kind: 'revoke_through', through: 6 } }
  const signed = batch([join, b, root, a])
  const before = disk()
  const result = run('review-dag', signed)
  assert.deepEqual(result, {
    review_only: true, anchor, order: [id(root), ...parents, id(join)],
    projected_limit: parents[1] === id(a) ? '7' : '8', projected_revoked: 6
  })
  assert.deepEqual(run('review-dag', { ...signed, nodes: [a, root, join, b] }), result)
  assert.deepEqual(disk(), before)
  assert.deepEqual(run('replay'), current())
  run('apply', signed, /unknown field/)
  run('review-dag', { ...signed, nodes: [root, a, b] }, /invalid V2 signature/)
  run('review-dag', batch([root], 'minuend/usdc/signed-unit/v2'), /invalid V2 signature/)
  run('review-dag', batch([]), /anchor or size/)
  run('review-dag', batch([join, root, a]), /missing DAG parent/)
  run('review-dag', batch([root, root]), /duplicate DAG node/)
  for (const invalid of [[], [id(a), id(a)], [...parents].reverse(), [...parents, id(root)].sort(), [anchor, id(a)].sort()]) {
    run('review-dag', batch([root, a, b, { ...join, parents: invalid }]), /noncanonical DAG parents/)
  }
  run('review-dag', batch([{ parents: [anchor], op: { kind: 'reserve', id: 'deposit', amount: '1' } }]), /balance operations disabled/)
  run('review-dag', batch([root, a, b, join, { parents: [id(join)], op: { kind: 'revoke_through', through: 5 } }]), /non-increasing/)
  commit(limit('9'))
  run('review-dag', signed, /wrong DAG anchor/)
})

for (const mixed of [false, true]) test((mixed ? 'batch and single' : 'two single') + ' writes at one height publish only one intact snapshot', async t => {
  const { current, signed, body, store, disk, authorize } = offlineLedger(t, 'hl')
  const dir = join(store, '..', '..')
  const genesis = current()
  const units = ['20', '30'].map(limit => signed(body({ kind: 'set_limit', limit })))
  if (mixed) units[1] = authorize(diamond(genesis.commitment).nodes)
  const apply = unit => new Promise((resolve, reject) => {
    const child = spawn(bin, ['v2', unit.nodes ? 'apply-dag' : 'apply', 'signed', dir, '0', genesis.commitment])
    let stdout = '', stderr = ''
    child.stdout.on('data', chunk => { stdout += chunk })
    child.stderr.on('data', chunk => { stderr += chunk })
    child.on('error', reject)
    child.on('close', code => resolve({ code, stdout, stderr, unit }))
    child.stdin.end(JSON.stringify(unit))
  })
  const outcomes = await Promise.all(units.map(apply))
  assert.deepEqual(outcomes.map(r => r.code).sort(), [0, 1])
  const winner = outcomes.find(r => r.code === 0)
  const loser = outcomes.find(r => r.code === 1)
  assert.equal(loser.stdout, '')
  assert.match(loser.stderr, /already exists|File exists|os error 17/)
  const head = JSON.parse(winner.stdout)
  const saved = JSON.parse(readFileSync(join(store, '1.json'))).units
  assert.equal(saved.length, 1)
  if (winner.unit.nodes) {
    assert.equal(head.operations, 4)
    assert.equal(saved[0].batch.signature, winner.unit.signature)
    assert.equal(head.revoked, 4)
  } else {
    assert.equal(head.limit, winner.unit.body.op.limit)
    assert.deepEqual(saved, [winner.unit])
  }
  assert.deepEqual(disk().map(([name]) => name), ['0.json', '1.json'])
  const replay = execFileSync(bin, ['v2', 'replay', 'signed', dir, '1', head.commitment])
  assert.deepEqual(JSON.parse(replay), head)
})

function diamond(anchor) {
  const id = node => digest(['minuend/usdc/review-node/v2', anchor, node])
  const cap = limit => ({ kind: 'set_limit', limit })
  const root = { parents: [anchor], op: cap('10') }
  const left = { parents: [id(root)], op: cap('20') }
  const right = { parents: [id(root)], op: cap('30') }
  const parents = [id(left), id(right)].sort()
  const joinNode = { parents, op: { kind: 'revoke_through', through: 4 } }
  return { root, left, right, joinNode, id, nodes: [joinNode, right, left, root] }
}

for (const venue of ['hl', 'lighter']) test(venue + ' committed DAG has canonical bytes, replay and mixed single-unit nonces', t => {
  const { run, current, store, dir, batch, commit, authorize, applyDag } = offlineLedger(t, venue)
  commit({ kind: 'set_limit', limit: '2' })
  const prev = current()
  const { nodes, id, left, right, root, joinNode } = diamond(prev.commitment)
  const input = authorize(nodes)
  const review = run('review-dag', batch(nodes))
  const replica = mkdtempSync(join(tmpdir(), 'minuend-replica-'))
  t.after(() => rmSync(replica, { recursive: true, force: true }))
  cpSync(dir, replica, { recursive: true })
  const head = applyDag(input)
  assert.equal(head.height, 2)
  assert.equal(head.operations, 5)
  assert.equal(head.limit, review.projected_limit)
  assert.equal(head.revoked, 4)
  assert.equal(head.limit, id(left) < id(right) ? '30' : '20')
  const file = join(store, '2.json')
  const original = readFileSync(file)
  const persisted = JSON.parse(original).units[1].batch
  assert.deepEqual(persisted.nodes.map(id), review.order)
  assert.equal(head.parent, digest(['minuend/usdc/committed-batch-id/v2', 5, persisted]))
  assert.equal(head.commitment, digest(['minuend/usdc/signed-head/v2', head.genesis, head.parent,
    2, head.limit, 4, head.proof.root]))
  const other = execFileSync(bin, ['v2', 'apply-dag', 'signed', replica, '1', prev.commitment],
    { input: JSON.stringify({ ...input, nodes: [root, left, joinNode, right] }) })
  assert.deepEqual(JSON.parse(other), head)
  assert.deepEqual(readFileSync(join(replica, 'usdc-v2', 'signed', '2.json')), original)
  run('apply-dag', input, /wrong DAG anchor/)
  run('apply-dag', input, /stale/, prev.commitment)
  const next = commit({ kind: 'set_limit', limit: '60' })
  assert.equal(next.body.nonce, 6)
  assert.equal(next.body.parent, head.parent)
  const anchor = current().commitment
  const another = applyDag(authorize([{ parents: [anchor], op: { kind: 'revoke_through', through: 7 } }]))
  assert.equal(another.operations, 7)
  assert.equal(another.height, 4)
  const latest = join(store, '4.json')
  const clean = readFileSync(latest)
  // Replay must recheck historical batches, even when later units mask their policy values.
  for (const [mutate, error] of [
    [b => b.nodes.reverse(), /noncanonical persisted DAG/],
    [b => { b.nodes[0].op.limit = '123' }, /invalid V2 signature/],
    [b => { b.anchor = anchor }, /wrong DAG anchor/],
    [b => { b.signature = '00'.repeat(64) }, /invalid V2 signature/]
  ]) {
    const snapshot = JSON.parse(clean)
    mutate(snapshot.units[1].batch)
    writeFileSync(latest, JSON.stringify(snapshot))
    try {
      const r = spawnSync(bin, ['v2', 'replay', 'signed', dir, '4', another.commitment], { encoding: 'utf8' })
      assert.equal(r.status, 1)
      assert.match(r.stderr, error)
      assert.equal(r.stdout, '')
    } finally {
      writeFileSync(latest, clean)
    }
  }
  assert.deepEqual(run('replay'), another)
})

test('DAG commits reject incomplete, unauthorized or partially invalid sets without any write', t => {
  const { run, current, batch, authorize, applyDag } = offlineLedger(t, 'hl')
  const { root, left, right, joinNode, nodes, id } = diamond(current().commitment)
  const good = authorize(nodes)
  run('apply-dag', batch(nodes), /invalid V2 signature/)
  run('review-dag', good, /invalid V2 signature/)
  run('apply-dag', { ...good, nodes: [root, left, right] }, /invalid V2 signature/)
  run('apply-dag', authorize([root, left, joinNode]), /missing DAG parent/)
  run('apply-dag', authorize([root, root]), /duplicate DAG node/)
  run('apply-dag', authorize([]), /anchor or size/)
  run('apply-dag', authorize(Array(257).fill(root)), /anchor or size/)
  for (const parents of [[], [id(left), id(left)], [...joinNode.parents].reverse(), [id(left), id(right), id(root)].sort()]) {
    run('apply-dag', authorize([root, left, right, { ...joinNode, parents }]), /noncanonical DAG parents/)
  }
  const tail = op => authorize([...nodes, { parents: [id(joinNode)], op }])
  run('apply-dag', tail({ kind: 'revoke_through', through: 3 }), /non-increasing/)
  run('apply-dag', tail({ kind: 'reserve', id: 'a', amount: '1' }), /balance operations disabled/)
  for (const kind of ['borrow', 'asset_deposit', 'simulate_funding']) {
    run('apply-dag', tail({ kind }), /unknown variant/)
  }
  assert.equal(applyDag(good).height, 1)
})

test('history bound applies to operations, not batch count', { timeout: 90000 }, t => {
  const { current, run, authorize, applyDag, commit } = offlineLedger(t, 'lighter')
  const op = { kind: 'set_limit', limit: '7' }
  const nodes = count => Array.from({ length: count }, (_, i) => ({
    parents: [current().commitment], op: { kind: 'set_limit', limit: String(i) }
  }))
  for (let i = 0; i < 15; i++) applyDag(authorize(nodes(256)))
  applyDag(authorize(nodes(255)))
  assert.equal(current().operations, 4095)
  run('apply-dag', authorize(nodes(2)), /history bound/)
  commit(op)
  assert.equal(current().operations, 4096)
  assert.equal(current().height, 17)
  run('draft', op, /full state/)
  run('apply-dag', authorize(nodes(1)), /history bound/)
})

test('native engine routes refuse legacy money, credentials, lending, and unverified credit', t => {
  const { run, body, signed, dir, current, store } = offlineLedger(t, 'hl')
  for (const kind of ['borrow', 'repay', 'pool_deposit', 'pool_withdraw', 'set_credit_limit',
    'asset_deposit', 'asset_withdraw', 'simulate_funding', 'venue_report', 'update_external_price']) {
    run('apply', signed(body({ kind, asset: 0, amount: '1', aa_unit: 'A'.repeat(44), verified: true })), /unknown variant/)
  }
  run('apply', { parents: [], op: { AssetDeposit: { asset: 0, amount: 100, aa_unit: 'A'.repeat(44) } } }, /unknown field/)
  const file = join(store, '0.json')
  const original = readFileSync(file)
  for (const bytes of [Buffer.from([4, 0, 0, 0]), JSON.stringify({ ...JSON.parse(original), version: 1 })]) {
    writeFileSync(file, bytes)
    const check = spawnSync(bin, ['v2', 'replay', 'signed', dir, '0', current().commitment], { encoding: 'utf8' })
    assert.equal(check.status, 1)
    assert.equal(check.stdout, '')
    assert.deepEqual(readFileSync(file), Buffer.from(bytes))
  }
  writeFileSync(file, original)
  assert.deepEqual(run('replay'), current())
  for (const marker of ['chainstate.1.snap', 'gov_nonces.journal']) {
    const legacy = mkdtempSync(join(tmpdir(), 'minuend-v1-'))
    t.after(() => rmSync(legacy, { recursive: true, force: true }))
    writeFileSync(join(legacy, marker), 'legacy')
    const r = spawnSync(bin, ['v2', 'init', 'signed', legacy], { input: JSON.stringify(JSON.parse(original).genesis), encoding: 'utf8' })
    assert.equal(r.status, 1)
    assert.match(r.stderr, /legacy Obyte state/)
    assert.deepEqual(readdirSync(legacy), [marker])
  }
})

test('legacy publishers reject signed snapshots before testkit loads', async t => {
  const { dir, store, current } = offlineLedger(t, 'lighter')
  const { readLegacy } = (await import('../../obyte-local/tools/legacy_input.js')).default
  const file = join(dir, 'mixed.json')
  const header = { chain_id: 'minuend-v2', assertion_version: 1, frames: ['{}'] }
  writeFileSync(file, JSON.stringify(header))
  assert.deepEqual(readLegacy(file, 'batch'), header)
  writeFileSync(file, JSON.stringify({ ...header, ...current() }))
  const block = join(dir, 'no-wallet.cjs')
  writeFileSync(block, "const M=require('module'), load=M._load; M._load=function(id,...args){if(id.includes('aa-testkit')) throw Error('backend reached');return load.call(this,id,...args)}")
  for (const input of [file, join(store, '0.json')]) {
    for (const args of [['post_batch.js', input], ['post_challenge.js', '--proof', input, '--height', '1']]) {
      const r = spawnSync(process.execPath, ['--require', block, ...args], { cwd: join(process.cwd(), 'obyte-local'), encoding: 'utf8' })
      assert.equal(r.status, 1)
      assert.match(r.stderr, /USDC V2 publishing disabled/)
      assert.doesNotMatch(r.stderr, /backend reached/)
    }
  }
})

test('verify-next checks a signed DAG successor against local history without publishing', t => {
  const { current, dir, store, commit, applyDag, authorize, disk } = offlineLedger(t, 'hl')
  commit({ kind: 'set_limit', limit: '2' })
  const prev = current()
  const head = applyDag(authorize(diamond(prev.commitment).nodes))
  const snapshot = readFileSync(join(store, '2.json'))
  const before = disk()
  const verify = (input, pin, failure) => {
    const r = spawnSync(bin, ['v2', 'verify-next', 'signed', dir, '1', prev.commitment, pin], { input, encoding: 'utf8' })
    assert.equal(r.status, failure ? 1 : 0, r.stderr)
    if (failure) assert.match(r.stderr, failure)
    else assert.deepEqual(JSON.parse(r.stdout), head)
    assert.deepEqual(disk(), before)
  }
  verify(snapshot, head.commitment)
  verify(snapshot, prev.commitment, /candidate commitment mismatch/)
  verify(readFileSync(join(store, '1.json')), head.commitment, /bad candidate height/)
  const peer = offlineLedger(t, 'hl')
  peer.commit({ kind: 'set_limit', limit: '4' })
  peer.commit({ kind: 'set_limit', limit: '5' })
  verify(readFileSync(join(peer.store, '2.json')), peer.current().commitment, /candidate fork/)
})

test('verify-next refuses two valid owner-signed children of one pinned predecessor', t => {
  const { current, dir, disk, body, signed, commit } = offlineLedger(t, 'lighter')
  const peer = mkdtempSync(join(tmpdir(), 'minuend-offline-fork-'))
  t.after(() => rmSync(peer, { recursive: true, force: true }))
  cpSync(dir, peer, { recursive: true })
  const pin = current().commitment
  const unit = signed(body({ kind: 'set_limit', limit: '23' }))
  const child = JSON.parse(execFileSync(bin, ['v2', 'apply', 'signed', peer, '0', pin], { input: JSON.stringify(unit) }))
  const input = readFileSync(join(peer, 'usdc-v2', 'signed', '1.json'))
  const args = ['v2', 'verify-next', 'signed', dir, '0', pin, child.commitment]
  const genesis = disk()
  assert.deepEqual(JSON.parse(execFileSync(bin, args, { input })), child)
  assert.deepEqual(disk(), genesis)
  commit({ kind: 'set_limit', limit: '24' })
  assert.notEqual(child.commitment, current().commitment)
  const before = disk()
  const rejected = spawnSync(bin, args, { input, encoding: 'utf8' })
  assert.equal(rejected.status, 1)
  assert.equal(rejected.stdout, '')
  assert.match(rejected.stderr, /conflicts with local successor/)
  assert.deepEqual(disk(), before)
})

test('dispute commitment cross-check rejects substituted policy, genesis and DAG count despite the same balance root', t => {
  const { current, store, authorize, applyDag, disk } = offlineLedger(t, 'hl')
  const prev = current()
  const post = applyDag(authorize(diamond(prev.commitment).nodes))
  const snapshot = readFileSync(join(store, '1.json'))
  const prior = disk()
  assert.equal(prev.proof.root, post.proof.root)
  const verify = (head, bytes = snapshot) =>
    checkSignedCommitments(bytes, Buffer.from(JSON.stringify(head)), 1, post.commitment)
  verify(post)
  for (const changes of [{ limit: '999' }, { revoked: 5 }, { parent: prev.parent }]) {
    assert.throws(() => verify({ ...post, ...changes }), /signed commitment mismatch/)
  }
  assert.throws(() => verify({ ...post, operations: 1 }), /wrong operation count/)
  const other = JSON.parse(snapshot)
  other.genesis.instance = 'ef'.repeat(32)
  assert.throws(() => verify(post, JSON.stringify(other)), /wrong signed genesis/)
  assert.deepEqual(disk(), prior)
})

test('signed dispute preserves adjacent u64 revocation watermarks above JS safe integers', t => {
  const dir = mkdtempSync(join(tmpdir(), 'minuend-u64-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const keys = generateKeyPairSync('ed25519')
  const owner = Buffer.from(keys.publicKey.export({ format: 'jwk' }).x, 'base64url').toString('hex')
  const config = { binding: demoJournal('hl').binding, owner, instance: digest(['offline-u64', owner]) }
  const prev = JSON.parse(execFileSync(bin, ['v2', 'init', 'signed', dir], { input: JSON.stringify(config) }))
  const max = '18446744073709551615'
  const body = JSON.stringify({ genesis: prev.genesis, parent: prev.parent, nonce: 1,
    op: { kind: 'revoke_through', through: 'MAX' } }).replace('"MAX"', max)
  const message = Buffer.from('["minuend/usdc/signed-unit/v2",' + body + ']')
  const sig = sign(null, message, keys.privateKey).toString('hex')
  const output = execFileSync(bin, ['v2', 'apply', 'signed', dir, '0', prev.commitment],
    { input: '{"body":' + body + ',"signature":"' + sig + '"}' })
  const snapshot = readFileSync(join(dir, 'usdc-v2', 'signed', '1.json'))
  const pin = JSON.parse(output).commitment
  checkSignedCommitments(snapshot, output, 1, pin)
  const altered = output.toString().replace(max, '18446744073709551614')
  assert.equal(JSON.parse(altered).revoked, JSON.parse(output).revoked)
  assert.throws(() => checkSignedCommitments(snapshot, altered, 1, pin), /signed commitment mismatch/)
})

for (const venue of ['hl', 'lighter']) test(venue + ' offline dispute checker binds full signed output to pinned replay', t => {
  const { dir, store, disk, current, commit, applyDag, authorize } = offlineLedger(t, venue)
  commit({ kind: 'set_limit', limit: '2' })
  const pre = current()
  const post = applyDag(authorize(diamond(pre.commitment).nodes))
  const initial = disk()
  const claim = join(dir, 'claim.json')
  const snapshot = join(dir, 'candidate.json')
  const raw = readFileSync(join(store, '2.json'))
  writeFileSync(snapshot, raw)
  const check = (value, error, before = pre.commitment, after = post.commitment) => {
    writeFileSync(claim, typeof value === 'string' ? value : JSON.stringify(value))
    const r = spawnSync(process.execPath, ['obyte-local/tools/check_usdc_v2.js', '--signed', dir,
      '1', before, after, snapshot, claim], { encoding: 'utf8', env: { ...process.env, PATH: join(bin, '..') + ':' + process.env.PATH } })
    assert.equal(r.status, error ? 1 : 0, r.stderr)
    if (error) assert.match(r.stderr, error)
    else assert.match(r.stdout, /No external settlement/)
    assert.deepEqual(disk(), initial)
  }
  check(post)
  assert.equal(pre.proof.root, post.proof.root)
  check(pre, /claim differs/)
  check({ ...post, limit: '999' }, /claim differs/)
  check({ ...post, proof: { ...post.proof, domain: 'minuend/usdc/sim/v2' } }, /claim differs/)
  const altered = structuredClone(post)
  altered.proof.rows[0][1] = '1'
  check(altered, /claim differs/)
  check(JSON.stringify(post).replace('"height":2', '"height":1,"height":2'), /claim differs/)
  check(post, /replay failed/, post.commitment)
  check(post, /replay failed/, pre.commitment, pre.commitment)
  writeFileSync(snapshot, JSON.stringify({ ...JSON.parse(raw), version: 1 }))
  check(post, /replay failed/)
  const forged = JSON.parse(raw)
  forged.units[1].batch.signature = '00'.repeat(64)
  writeFileSync(snapshot, JSON.stringify(forged))
  check(post, /replay failed/)
})

for (const venue of ['hl', 'lighter']) test(venue + ' stage-next --trace hashes the canonical final DAG only', t => {
  const { dir, store, current, commit, applyDag, authorize, disk } = offlineLedger(t, venue)
  const genesis = current()
  commit({ kind: 'set_limit', limit: '1' })
  const prev = current()
  const { root, left, right, joinNode, nodes, id } = diamond(prev.commitment)
  const post = applyDag(authorize(nodes))
  const before = disk()
  const staged = join(dir, 'usdc-v2', 'staged')
  const trace = (a, b, error) => {
    const result = spawnSync(bin, ['v2', 'stage-next', 'signed', dir, String(a.height), a.commitment,
      b.commitment, '--trace'], { input: readFileSync(join(store, b.height + '.json')), encoding: 'utf8' })
    assert.ifError(result.error)
    assert.deepEqual(disk(), before)
    assert.equal(result.status, error ? 1 : 0, result.stderr)
    if (!error) return JSON.parse(result.stdout)
    assert.equal(result.stdout, '')
    assert.match(result.stderr, error)
  }
  trace(genesis, prev, /trace requires a DAG/)
  trace(prev, { ...post, commitment: prev.commitment }, /candidate commitment mismatch/)
  assert.equal(existsSync(staged), false)
  const { domain, record, steps } = trace(prev, post)
  assert.equal(domain, 'minuend/usdc/local-dag-trace/v1')
  assert.deepEqual(record, JSON.parse(readFileSync(join(staged, '2.json'))))
  assert.equal(record.commitment, post.commitment)
  const siblings = id(left) < id(right) ? [left, right] : [right, left]
  let prior = prev.commitment
  let limit = prev.limit
  let revoked = String(prev.revoked)
  const expected = [root, ...siblings, joinNode].map(({ parents, op }, i) => {
    const operation_id = id({ parents, op })
    const operations = prev.operations + i + 1
    if (op.kind === 'set_limit') limit = op.limit
    else revoked = String(op.through)
    prior = digest(['minuend/usdc/local-dag-step/v1', prev.genesis, prev.commitment,
      post.height, i, operations, prior, operation_id, limit, revoked, prev.proof.root])
    return { operation_id, operations, limit, revoked, step_commitment: prior }
  })
  assert.deepEqual(steps, expected)
  assert.equal(limit, post.limit)
  assert.equal(revoked, String(post.revoked))
  assert.notEqual(prior, post.commitment)
  trace(prev, post, /already exists|File exists|os error 17/)
})

for (const venue of ['hl', 'lighter']) test(venue + ' verify-next --trace replays every step before opening any index', t => {
  const ledger = offlineLedger(t, venue)
  const replica = mkdtempSync(join(tmpdir(), 'trace-replica-'))
  t.after(() => rmSync(replica, { recursive: true, force: true }))
  cpSync(ledger.dir, replica, { recursive: true })
  const path = join(replica, 'claim.json')
  function stage(l) {
    const pre = l.current()
    const { nodes } = diamond(pre.commitment)
    if (pre.height) nodes[0].op.through = 8
    const post = l.applyDag(l.authorize(nodes))
    const snapshot = readFileSync(join(l.store, post.height + '.json'))
    const trace = execFileSync(bin, ['v2', 'stage-next', 'signed', l.dir, String(pre.height),
      pre.commitment, post.commitment, '--trace'], { input: snapshot, encoding: 'utf8' })
    return { pre, post, snapshot, trace }
  }
  const first = stage(ledger)
  const other = stage(offlineLedger(t, venue))
  const later = stage(ledger)
  const check = (candidate, claim, index, error, dir = replica) => {
    writeFileSync(path, claim)
    const { pre, post, snapshot } = candidate
    const args = ['v2', 'verify-next', 'signed', dir, String(pre.height),
      pre.commitment, post.commitment, '--trace', path]
    if (index !== undefined) args.push('--step', String(index))
    const r = spawnSync(bin, args, { input: snapshot, encoding: 'utf8' })
    assert.ifError(r.error)
    assert.equal(r.status, error ? 1 : 0, r.stderr)
    if (!error) return JSON.parse(r.stdout)
    assert.equal(r.stdout, '')
    assert.match(r.stderr, error)
  }
  const { pre, post, snapshot, trace } = first
  const { record, steps } = JSON.parse(trace)
  assert.deepEqual(check(first, trace), post)
  for (const k of [0, 1, 3]) {
    const opened = check(first, trace.trimEnd(), k)
    assert.equal(opened.domain, 'minuend/usdc/local-dag-opening/v1')
    assert.deepEqual(opened.before, pre)
    assert.deepEqual(opened.after, post)
    assert.deepEqual(opened.record, record)
    assert.equal(opened.index, k)
    assert.deepEqual(opened.previous_step, steps[k - 1] ?? null)
    assert.deepEqual(opened.step, steps[k])
    assert.deepEqual(opened.node, JSON.parse(snapshot).units[0].batch.nodes[k])
    assert.equal(digest(['minuend/usdc/review-node/v2', pre.commitment, opened.node]), steps[k].operation_id)
  }
  check(first, trace, 4, /out of range/)
  check(first, trace, '01', /noncanonical/)
  const mismatch = /trace differs/
  for (const change of [
    x => x.steps.pop(), x => x.steps.reverse(), x => x.steps.splice(1, 0, x.steps[0]),
    x => { x.steps[2].operation_id = x.steps[1].operation_id },
    x => { x.steps[2].limit = '8' }, x => { x.steps[3].step_commitment = post.commitment },
    x => { x.record.previous_balance_root = pre.genesis }, x => { x.record.balance_root = post.parent },
    x => { x.record.commitment = pre.commitment }, x => { x.record.previous_commitment = post.commitment }
  ]) {
    const wrong = JSON.parse(trace)
    change(wrong)
    check(first, JSON.stringify(wrong), 0, mismatch)
  }
  check(first, other.trace, 0, mismatch)
  check(first, later.trace, 0, mismatch)
  check(later, trace, 0, mismatch, ledger.dir)
  assert.deepEqual(check(later, later.trace, undefined, null, ledger.dir), later.post)
  assert.deepEqual(readdirSync(join(replica, 'usdc-v2', 'signed')), ['0.json'])
  assert.equal(existsSync(join(replica, 'usdc-v2', 'staged')), false)
})

for (const venue of ['hl', 'lighter']) test(venue + ' stage-next binds committed bytes, rejects replay and cannot enter legacy AA', async t => {
  const { dir, store, current, disk, commit, applyDag, authorize } = offlineLedger(t, venue)
  const genesis = current()
  const staged = join(dir, 'usdc-v2', 'staged')
  const peer = mkdtempSync(join(tmpdir(), 'minuend-before-stage-'))
  t.after(() => rmSync(peer, { recursive: true, force: true }))
  cpSync(dir, peer, { recursive: true })
  commit({ kind: 'set_limit', limit: '10' })
  const prev = current()
  const post = applyDag(authorize(diamond(prev.commitment).nodes))
  const initial = disk()
  const call = (root, pre, next, input, error) => {
    const r = spawnSync(bin, ['v2', 'stage-next', 'signed', root, String(pre.height), pre.commitment, next.commitment],
      { input, encoding: 'utf8' })
    assert.ifError(r.error)
    assert.equal(r.status, error ? 1 : 0, r.stderr)
    assert.deepEqual(disk(), initial)
    if (!error) return JSON.parse(r.stdout)
    assert.equal(r.stdout, '')
    assert.match(r.stderr, error)
  }
  const one = readFileSync(join(store, '1.json'))
  const file = join(store, '2.json')
  const two = readFileSync(file)
  call(peer, genesis, prev, one, /not committed locally/)
  assert.equal(existsSync(join(peer, 'usdc-v2', 'staged')), false)
  call(dir, prev, prev, two, /candidate commitment mismatch/)
  call(dir, prev, post, JSON.stringify({ ...JSON.parse(two), version: 1 }), /wrong version/)
  call(dir, prev, post, JSON.stringify({ ...JSON.parse(two), aa_unit: 'old', verified: true }), /unknown field/)
  assert.equal(existsSync(staged), false)
  assert.equal(call(dir, genesis, prev, one).operation_count, 1)
  const record = call(dir, prev, post, two)
  assert.deepEqual(record, {
    domain: 'minuend/usdc/local-stage/v2', ledger_version: 2, genesis: post.genesis, height: 2,
    previous_commitment: prev.commitment, commitment: post.commitment,
    previous_balance_root: prev.proof.root, balance_root: post.proof.root,
    entry_id: post.parent, operation_count: 4, snapshot_sha256: createHash('sha256').update(two).digest('hex')
  })
  const path = join(staged, '2.json')
  const original = readFileSync(path)
  call(dir, prev, post, two, /already exists|File exists|os error 17/)
  assert.deepEqual(readdirSync(staged).sort(), ['1.json', '2.json'])
  assert.deepEqual(readFileSync(path), original)
  const { readLegacy } = (await import('../../obyte-local/tools/legacy_input.js')).default
  for (const kind of ['batch', 'challenge']) assert.throws(() => readLegacy(path, kind), /publishing disabled/)
  const claim = join(dir, 'head.json')
  writeFileSync(claim, JSON.stringify(post))
  const check = (material, fail = false) => {
    const r = spawnSync(process.execPath, ['obyte-local/tools/check_usdc_v2.js', '--staged',
      dir, '1', prev.commitment, post.commitment, file, claim, material],
    { encoding: 'utf8', env: { ...process.env, PATH: join(bin, '..') + ':' + process.env.PATH } })
    assert.equal(r.status, fail ? 1 : 0, r.stderr)
    if (fail) assert.match(r.stderr, /staged material mismatch/)
    else assert.match(r.stdout, /No AA submission/)
  }
  check(path)
  const projected = JSON.parse(execFileSync(process.execPath, ['obyte-local/tools/check_usdc_v2.js',
    '--oscript-input', dir, '1', prev.commitment, post.commitment, claim],
  { env: { ...process.env, PATH: join(bin, '..') + ':' + process.env.PATH } }))
  const { operation_count, snapshot_sha256, ...fields } = record
  assert.equal(operation_count, 4)
  assert.equal(snapshot_sha256, createHash('sha256').update(two).digest('hex'))
  assert.deepEqual(projected, { ...fields, limit_text: 'n' + post.limit, revoked_text: 'n4' })
  const fake = join(dir, 'fake.json')
  for (const patch of [{ previous_commitment: genesis.commitment }, { snapshot_sha256: record.entry_id },
    { domain: 'minuend-v2' }, { operation_count: 1 }, { submit: 1 }]) {
    writeFileSync(fake, JSON.stringify({ ...record, ...patch }))
    check(fake, true)
  }
  assert.deepEqual(disk(), initial)
})

test('stage-next concurrent retries share a single immutable slot even for a valid competing fork', async t => {
  const { dir, store, current, signed, body, disk, commit } = offlineLedger(t, 'hl')
  const peer = mkdtempSync(join(tmpdir(), 'minuend-stage-fork-'))
  t.after(() => rmSync(peer, { recursive: true, force: true }))
  cpSync(dir, peer, { recursive: true })
  const prev = current()
  const other = JSON.parse(execFileSync(bin, ['v2', 'apply', 'signed', peer, '0', prev.commitment], {
    input: JSON.stringify(signed(body({ kind: 'set_limit', limit: '8' })))
  }))
  commit({ kind: 'set_limit', limit: '7' })
  const before = disk()
  const args = ['v2', 'stage-next', 'signed', dir, '0', prev.commitment]
  const fork = spawnSync(bin, [...args, other.commitment], {
    input: readFileSync(join(peer, 'usdc-v2', 'signed', '1.json')), encoding: 'utf8'
  })
  assert.equal(fork.status, 1)
  assert.match(fork.stderr, /conflicts with local successor/)
  const staged = join(dir, 'usdc-v2', 'staged')
  assert.equal(existsSync(staged), false)
  const submit = () => new Promise((resolve, reject) => {
    const child = spawn(bin, [...args, current().commitment])
    let stdout = '', stderr = ''
    child.stdout.on('data', chunk => { stdout += chunk })
    child.stderr.on('data', chunk => { stderr += chunk })
    child.on('error', reject)
    child.on('close', code => resolve({ code, stdout, stderr }))
    child.stdin.end(readFileSync(join(store, '1.json')))
  })
  const results = await Promise.all([submit(), submit()])
  assert.deepEqual(results.map(r => r.code).sort(), [0, 1])
  assert.match(results.find(r => r.code === 1).stderr, /already exists|File exists|os error 17/)
  assert.deepEqual(readdirSync(staged), ['1.json'])
  assert.equal(readFileSync(join(staged, '1.json'), 'utf8'), results.find(r => !r.code).stdout.trimEnd())
  assert.deepEqual(disk(), before)
})
