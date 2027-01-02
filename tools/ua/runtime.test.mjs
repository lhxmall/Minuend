import { createInterface } from 'node:readline'
import { createServer, createConnection } from 'node:net'
import { once } from 'node:events'
import { pipeline } from 'node:stream/promises'
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, spawnSync, execFileSync } from 'node:child_process'
import { renameSync, watch, cpSync, statSync, mkdtempSync, rmSync, writeFileSync, readFileSync, existsSync, readdirSync } from 'node:fs'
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
  return { config, run, body, signed, commit, disk, current: () => head, store, batch, authorize, applyDag, dir }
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

for (const venue of ['hl', 'lighter']) test(venue + ' independent stores catch up from signed inputs and replay each checkpoint', t => {
  const source = offlineLedger(t, venue)
  const peer = mkdtempSync(join(tmpdir(), 'minuend-catchup-'))
  t.after(() => rmSync(peer, { recursive: true, force: true }))
  const invoke = (root, action, args, input) => JSON.parse(execFileSync(bin,
    ['v2', action, 'signed', root, ...args], { input }))
  const pin = head => [String(head.height), head.commitment]
  const bytes = (root, height, kind = 'signed') =>
    readFileSync(join(root, 'usdc-v2', kind, height + '.json'))
  const genesis = source.current()
  assert.deepEqual(invoke(peer, 'init', [], JSON.stringify(source.config)), genesis)
  // Source advances while peer is offline. Never copy a store or private key.
  const first = source.commit({ kind: 'set_limit', limit: '2' })
  const prev = source.current()
  const batch = source.authorize(diamond(prev.commitment).nodes)
  const post = source.applyDag(batch)
  const last = source.commit({ kind: 'set_limit', limit: '60' })
  const heads = [genesis, prev, post, source.current()]
  const stage = root => invoke(root, 'stage-next', [...pin(prev), post.commitment, '--trace'], bytes(root, 2))
  const trace = stage(source.dir)
  const claim = join(peer, 'source-trace.json')
  writeFileSync(claim, JSON.stringify(trace))
  const original = source.disk()
  for (const [i, input] of [first, { ...batch, nodes: [...batch.nodes].reverse() }, last].entries()) {
    const [before, after] = heads.slice(i, i + 2)
    const args = [...pin(before), after.commitment]
    const candidate = bytes(source.dir, after.height)
    assert.deepEqual(invoke(peer, 'verify-next', args, candidate), after)
    if (i === 1) {
      const checked = invoke(peer, 'verify-next', [...args, '--trace', claim], candidate)
      assert.deepEqual(checked, post)
    }
    assert.equal(existsSync(join(peer, 'usdc-v2', 'signed', after.height + '.json')), false)
    assert.deepEqual(invoke(peer, i === 1 ? 'apply-dag' : 'apply', pin(before), JSON.stringify(input)), after)
    assert.deepEqual(bytes(peer, after.height), candidate)
    assert.deepEqual(invoke(peer, 'replay', pin(after)), after)
  }
  assert.deepEqual(stage(peer), trace)
  assert.deepEqual(bytes(peer, 2, 'staged'), bytes(source.dir, 2, 'staged'))
  for (const head of heads) {
    assert.deepEqual(bytes(peer, head.height), bytes(source.dir, head.height))
    for (const root of [source.dir, peer]) assert.deepEqual(invoke(root, 'replay', pin(head)), head)
  }
  assert.deepEqual(source.disk(), original)
})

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

for (const venue of ['hl', 'lighter']) test(venue + ' sync-local resumes and retries signed history without replacing files', t => {
  const src = offlineLedger(t, venue)
  const peer = mkdtempSync(join(tmpdir(), 'minuend-sync-'))
  t.after(() => rmSync(peer, { recursive: true, force: true }))
  const run = (cmd, args, input) => JSON.parse(execFileSync(bin, ['v2', cmd, 'signed', peer, ...args], { input }))
  const pin = head => [String(head.height), head.commitment]
  const sync = (from, to) => run('sync-local', [...pin(from), src.dir, ...pin(to)])
  const base = run('init', [], JSON.stringify(src.config))
  src.commit({ kind: 'set_limit', limit: '2' })
  const first = src.current()
  const second = src.applyDag(src.authorize(diamond(first.commitment).nodes))
  src.commit({ kind: 'set_limit', limit: '60' })
  const last = src.current()
  const dir = join(peer, 'usdc-v2', 'signed')
  const files = () => readdirSync(dir).sort().map(f => [f, statSync(join(dir, f)).ino, readFileSync(join(dir, f))])
  assert.deepEqual(sync(base, first), first)
  const partial = files()
  assert.equal(partial.length, 2)
  assert.deepEqual(sync(first, last), last)
  const done = files()
  assert.deepEqual(done.slice(0, 2), partial)
  assert.equal(done.length, 4)
  assert.deepEqual(sync(base, last), last)
  assert.deepEqual(sync(last, last), last)
  assert.deepEqual(files(), done)
  for (const head of [base, first, second, last]) {
    assert.deepEqual(run('replay', pin(head)), head)
    assert.deepEqual(done[head.height][2], readFileSync(join(src.store, head.height + '.json')))
  }
})

for (const venue of ['hl', 'lighter']) test(venue + ' segment transfer resumes after truncated input', t => {
  const src = offlineLedger(t, venue)
  const peer = mkdtempSync(join(tmpdir(), 'minuend-segment-'))
  t.after(() => rmSync(peer, { recursive: true, force: true }))
  const genesis = src.current()
  execFileSync(bin, ['v2', 'init', 'signed', peer], { input: JSON.stringify(src.config) })
  const unit = src.commit({ kind: 'set_limit', limit: '2' })
  const first = src.current()
  src.applyDag(src.authorize(diamond(first.commitment).nodes))
  src.commit({ kind: 'set_limit', limit: '60' })
  const last = src.current()
  const args = (cmd, root, a, b) => ['v2', cmd, 'signed', root,
    String(a.height), a.commitment, String(b.height), b.commitment]
  const send = (a, b) => execFileSync(bin, args('export-segment', src.dir, a, b))
  const receive = (a, b, input) => JSON.parse(execFileSync(bin, args('import-segment', peer, a, b), { input }))
  assert.deepEqual(receive(genesis, first, send(genesis, first)), first)
  const data = send(first, last)
  assert.equal(data.includes(unit.signature), false)
  assert.equal(JSON.parse(data)[4].length, 2)
  const dir = join(peer, 'usdc-v2', 'signed')
  const cut = spawnSync(bin, args('import-segment', peer, first, last), { input: data.subarray(0, data.length - 1) })
  assert.ifError(cut.error)
  assert.equal(cut.status, 1)
  assert.deepEqual(readdirSync(dir).sort(), ['0.json', '1.json'])
  assert.deepEqual(receive(first, last, data), last)
  const file = join(dir, '3.json')
  const inode = statSync(file).ino
  assert.deepEqual(receive(first, last, data), last)
  assert.equal(statSync(file).ino, inode)
  assert.deepEqual(readFileSync(file), readFileSync(join(src.store, '3.json')))
})

for (const venue of ['hl', 'lighter']) test(venue + ' segment recovery after importer SIGKILL', {
  skip: process.platform !== 'linux', timeout: 30000
}, async t => {
  const src = offlineLedger(t, venue)
  const peer = mkdtempSync(join(tmpdir(), 'minuend-restart-'))
  t.after(() => rmSync(peer, { recursive: true, force: true }))
  execFileSync(bin, ['v2', 'init', 'signed', peer], { input: JSON.stringify(src.config) })
  const heads = [src.current()]
  src.commit({ kind: 'set_limit', limit: '2' })
  heads.push(src.current())
  heads.push(src.applyDag(src.authorize(diamond(src.current().commitment).nodes)))
  for (const limit of ['60', '70', '80']) {
    src.commit({ kind: 'set_limit', limit })
    heads.push(src.current())
  }
  const last = heads.at(-1)
  const pin = h => [String(h.height), h.commitment]
  const send = h => execFileSync(bin, ['v2', 'export-segment', 'signed', src.dir, ...pin(h), ...pin(last)])
  const args = h => ['v2', 'import-segment', 'signed', peer, ...pin(h), ...pin(last)]
  const replay = h => JSON.parse(execFileSync(bin, ['v2', 'replay', 'signed', peer, ...pin(h)]))
  const dir = join(peer, 'usdc-v2', 'signed')
  const path = h => join(dir, h.height + '.json')
  const full = send(heads[0])
  const child = spawn(bin, args(heads[0]))
  const stopped = new Promise((resolve, reject) => {
    child.once('error', reject)
    child.once('close', (code, signal) => resolve({ code, signal }))
  })
  // Watch the published hard link, never the pending file or an elapsed delay.
  const watcher = watch(dir, (_, file) => {
    if (file === '1.json' && !child.killed) child.kill('SIGKILL')
  })
  try {
    child.stdin.end(full)
    assert.deepEqual(await stopped, { code: null, signal: 'SIGKILL' })
  } finally {
    watcher.close()
  }
  const checkpoint = heads.filter(h => existsSync(path(h))).at(-1)
  assert.ok(checkpoint.height > 0 && checkpoint.height < last.height)
  assert.deepEqual(replay(checkpoint), checkpoint)
  t.diagnostic(venue + ' SIGKILL checkpoint ' + checkpoint.height + ', resume to ' + last.height)
  const inode = statSync(path(checkpoint)).ino
  const remaining = send(checkpoint)
  assert.ok(remaining.length < full.length)
  assert.deepEqual(JSON.parse(execFileSync(bin, args(checkpoint), { input: remaining })), last)
  const published = heads.map(h => statSync(path(h)).ino)
  assert.equal(published[checkpoint.height], inode)
  assert.deepEqual(JSON.parse(execFileSync(bin, args(heads[0]), { input: full })), last)
  assert.deepEqual(heads.map(h => statSync(path(h)).ino), published)
  for (const head of heads) {
    assert.deepEqual(replay(head), head)
    assert.deepEqual(readFileSync(path(head)), readFileSync(join(src.store, head.height + '.json')))
  }
})

// One ephemeral loopback connection per attempt. Only exported test bytes cross it.
async function transferSegment(args, payload) {
  const host = '127.0.0.1'
  const server = createServer(socket => socket.end(payload))
  server.maxConnections = 1
  server.listen(0, host)
  await once(server, 'listening')
  const socket = createConnection({ host, port: server.address().port })
  socket.setTimeout(5000, () => socket.destroy(Error('loopback timeout')))
  const child = spawn(bin, args)
  const output = [], errors = []
  child.stdout.on('data', part => output.push(part))
  child.stderr.on('data', part => errors.push(part))
  try {
    const [[code, signal]] = await Promise.all([once(child, 'close'), pipeline(socket, child.stdin)])
    assert.equal(signal, null)
    assert.equal(socket.bytesRead, payload.length)
    return { code, stdout: Buffer.concat(output).toString(), stderr: Buffer.concat(errors).toString() }
  } finally {
    socket.destroy()
    if (child.exitCode === null && child.signalCode === null) child.kill()
    await new Promise(resolve => server.close(resolve))
  }
}

for (const venue of ['hl', 'lighter']) test(venue + ' loopback reconnect imports only the missing segment', async t => {
  const src = offlineLedger(t, venue)
  const peer = mkdtempSync(join(tmpdir(), 'minuend-loopback-'))
  t.after(() => rmSync(peer, { recursive: true, force: true }))
  const genesis = src.current()
  execFileSync(bin, ['v2', 'init', 'signed', peer], { input: JSON.stringify(src.config) })
  src.commit({ kind: 'set_limit', limit: '2' })
  const first = src.current()
  const dag = src.applyDag(src.authorize(diamond(first.commitment).nodes))
  src.commit({ kind: 'set_limit', limit: '60' })
  const last = src.current()
  const pin = h => [String(h.height), h.commitment]
  const dir = join(peer, 'usdc-v2', 'signed')
  const replay = h => JSON.parse(execFileSync(bin, ['v2', 'replay', 'signed', peer, ...pin(h)]))
  async function send(a, b, interrupt = false) {
    const range = [...pin(a), ...pin(b)]
    const data = execFileSync(bin, ['v2', 'export-segment', 'signed', src.dir, ...range])
    const payload = interrupt ? data.subarray(0, Math.floor(data.length / 2)) : data
    const result = await transferSegment(['v2', 'import-segment', 'signed', peer, ...range], payload)
    t.diagnostic(venue + ' ' + a.height + '->' + b.height + ' TCP bytes ' + payload.length + '/' + data.length + ' exit ' + result.code)
    assert.equal(result.code, interrupt ? 1 : 0, result.stderr)
    if (interrupt) assert.equal(result.stdout, '')
    else assert.deepEqual(JSON.parse(result.stdout), b)
  }
  await send(genesis, first)
  const inode = statSync(join(dir, '1.json')).ino
  await send(first, last, true)
  assert.deepEqual(readdirSync(dir).sort(), ['0.json', '1.json'])
  assert.deepEqual(replay(first), first)
  await send(first, last)
  assert.equal(statSync(join(dir, '1.json')).ino, inode)
  for (const h of [genesis, first, dag, last]) {
    assert.deepEqual(replay(h), h)
    assert.deepEqual(readFileSync(join(dir, h.height + '.json')), readFileSync(join(src.store, h.height + '.json')))
  }
})

for (const venue of ['hl', 'lighter']) test(venue + ' catch-up discovers local prefix and skips complete history', t => {
  const src = offlineLedger(t, venue)
  const dest = mkdtempSync(join(tmpdir(), 'minuend-auto-'))
  t.after(() => rmSync(dest, { recursive: true, force: true }))
  execFileSync(bin, ['v2', 'init', 'signed', dest], { input: JSON.stringify(src.config) })
  const pins = [src.current().commitment]
  const run = () => JSON.parse(execFileSync(process.execPath, ['tools/ua/cli.mjs', 'catch-up', dest, src.dir],
    { input: JSON.stringify(pins), env: { ...process.env, PATH: join(bin, '..') + ':' + process.env.PATH } }))
  src.commit({ kind: 'set_limit', limit: '2' })
  pins.push(src.current().commitment)
  assert.equal(run().start, 0)
  src.applyDag(src.authorize(diamond(src.current().commitment).nodes))
  pins.push(src.current().commitment)
  src.commit({ kind: 'set_limit', limit: '60' })
  pins.push(src.current().commitment)
  const actual = run()
  const missing = execFileSync(bin, ['v2', 'export-segment', 'signed', src.dir, '1', pins[1], '3', pins[3]])
  assert.deepEqual(actual, { start: 1, end: 3, transferred: missing.length, head: src.current() })
  assert.deepEqual(run(), { start: 3, end: 3, transferred: 0, head: src.current() })
  for (const file of readdirSync(src.store)) {
    assert.deepEqual(readFileSync(join(dest, 'usdc-v2', 'signed', file)), readFileSync(join(src.store, file)))
  }
})

for (const venue of ['hl', 'lighter']) test(venue + ' two CLI processes request the missing signed suffix', { timeout: 30000 }, async t => {
  const src = offlineLedger(t, venue)
  const dest = mkdtempSync(join(tmpdir(), 'minuend-peer-'))
  t.after(() => rmSync(dest, { recursive: true, force: true }))
  const heads = [src.current()]
  execFileSync(bin, ['v2', 'init', 'signed', dest], { input: JSON.stringify(src.config) })
  const unit = src.commit({ kind: 'set_limit', limit: '2' })
  heads.push(src.current())
  execFileSync(bin, ['v2', 'apply', 'signed', dest, '0', heads[0].commitment], { input: JSON.stringify(unit) })
  heads.push(src.applyDag(src.authorize(diamond(src.current().commitment).nodes)))
  src.commit({ kind: 'set_limit', limit: '60' })
  heads.push(src.current())
  const input = JSON.stringify(heads.map(h => h.commitment))
  const env = { ...process.env, PATH: join(bin, '..') + ':' + process.env.PATH }
  const cli = 'tools/ua/cli.mjs'
  const server = spawn(process.execPath, [cli, 'serve-once', src.dir], { env })
  t.after(() => { if (server.exitCode === null && !server.signalCode) server.kill() })
  const closed = once(server, 'close')
  const errors = []
  server.stderr.on('data', chunk => errors.push(chunk))
  server.stdin.end(input)
  const [ready] = await Promise.race([once(server.stdout, 'data'), closed.then(() => [])])
  assert.ok(ready, Buffer.concat(errors).toString())
  const { host, port, domain } = JSON.parse(ready)
  assert.equal(host, '127.0.0.1')
  assert.equal(domain, 'minuend/usdc/loopback-segments/v1')
  const response = []
  server.stdout.on('data', chunk => response.push(chunk))
  const pull = () => JSON.parse(execFileSync(process.execPath, [cli, 'pull-local', dest, String(port)],
    { env, input, timeout: 15000 }))
  let actual
  try {
    actual = pull()
  } catch (error) {
    await closed
    t.diagnostic(Buffer.concat(errors).toString())
    throw error
  }
  assert.deepEqual(await closed, [0, null], Buffer.concat(errors).toString())
  const sent = JSON.parse(Buffer.concat(response))
  assert.equal(sent.start, 1)
  assert.equal(sent.end, 3)
  assert.ok(sent.transferred > 0)
  assert.deepEqual(actual, { ...sent, head: heads[3] })
  assert.deepEqual(pull(), { start: 3, end: 3, transferred: 0, head: heads[3] })
  for (const h of heads) {
    const file = h.height + '.json'
    assert.deepEqual(readFileSync(join(dest, 'usdc-v2', 'signed', file)), readFileSync(join(src.store, file)))
    assert.deepEqual(JSON.parse(execFileSync(bin, ['v2', 'replay', 'signed', dest, String(h.height), h.commitment])), h)
  }
  t.diagnostic(venue + ' CLI transfer ' + JSON.stringify(sent))
})

function localNodes(t, pins, filename = 'pins.json') {
  function publish(dir) {
    writeFileSync(join(dir, 'next.json'), JSON.stringify(pins))
    renameSync(join(dir, 'next.json'), join(dir, filename))
  }
  function launch(cmd, dir, ...ports) {
    const args = ['tools/ua/cli.mjs', cmd, dir, join(dir, filename)]
    args.push(...ports.map(String))
    const proc = spawn(process.execPath, args, { env: { ...process.env, PATH: join(bin, '..') + ':' + process.env.PATH } })
    const closed = once(proc, 'close')
    const lines = createInterface({ input: proc.stdout })[Symbol.asyncIterator]()
    const errors = []
    proc.stderr.on('data', chunk => errors.push(chunk))
    t.after(() => { if (proc.exitCode === null && !proc.signalCode) proc.kill('SIGKILL') })
    async function event(expected) {
      for (;;) {
        const line = await lines.next()
        assert.ok(!line.done, cmd + ' closed: ' + Buffer.concat(errors).toString())
        const value = JSON.parse(line.value)
        if (value.event === 'retry' && expected === 'progress') continue
        assert.equal(value.event, expected)
        return value
      }
    }
    return { event, async stop(signal) {
      proc.kill(signal)
      await event('stopped')
      assert.deepEqual(await closed, [0, null])
    } }
  }
  return { launch, publish }
}

for (const venue of ['hl', 'lighter']) test(venue + ' continuous local follower resumes when the serving node returns', { timeout: 30000 }, async t => {
  const src = offlineLedger(t, venue)
  const dest = mkdtempSync(join(tmpdir(), 'minuend-follow-'))
  t.after(() => rmSync(dest, { recursive: true, force: true }))
  execFileSync(bin, ['v2', 'init', 'signed', dest], { input: JSON.stringify(src.config) })
  const pins = [src.current().commitment]
  const { launch, publish } = localNodes(t, pins)
  src.commit({ kind: 'set_limit', limit: '2' })
  pins.push(src.current().commitment)
  publish(src.dir)
  publish(dest)
  const server = launch('serve-local', src.dir)
  const { host, port } = await server.event('listening')
  assert.equal(host, '127.0.0.1')
  let follower = launch('follow-local', dest, port)
  function checkPosition(value, status, height) {
    assert.equal(value.status, status)
    assert.equal(value.localHeight, height)
    assert.equal(value.localCommitment, pins[height])
    assert.equal(value.targetHeight, pins.length - 1)
    assert.equal(value.targetCommitment, pins.at(-1))
    assert.equal(value.remaining, pins.length - 1 - height)
  }
  function inspect() {
    return JSON.parse(execFileSync(process.execPath,
      ['tools/ua/cli.mjs', 'sync-status', dest, join(dest, 'pins.json')],
      { env: { ...process.env, PATH: join(bin, '..') + ':' + process.env.PATH } }))
  }
  async function synced(sender, start) {
    const sent = await sender.event('served')
    for (let i = start; i < pins.length - 1; i++) {
      checkPosition(await follower.event('progress'), 'syncing', i)
    }
    const got = await follower.event('synced')
    checkPosition(got, 'caught-up', pins.length - 1)
    assert.equal(got.start, start)
    assert.equal(got.end, pins.length - 1)
    assert.deepEqual(got.head, src.current())
    assert.ok(sent.transferred > 0)
    assert.equal(got.transferred, sent.transferred)
    t.diagnostic(venue + ' received ' + start + ' -> ' + got.end)
  }
  await synced(server, 0)
  src.applyDag(src.authorize(diamond(src.current().commitment).nodes))
  pins.push(src.current().commitment)
  publish(src.dir)
  publish(dest)
  await synced(server, 1)
  await server.stop('SIGTERM')
  const file = h => join(dest, 'usdc-v2', 'signed', h + '.json')
  const prior = pins.map((_, i) => statSync(file(i)).ino)
  for (const limit of ['60', '70']) {
    src.commit({ kind: 'set_limit', limit })
    pins.push(src.current().commitment)
  }
  publish(dest)
  const retry = await follower.event('retry')
  assert.match(retry.reason, /ECONNREFUSED/)
  checkPosition(retry, 'offline', 2)
  assert.ok(retry.retryMs >= 500)
  checkPosition(inspect(), 'behind', 2)
  assert.equal(existsSync(file(3)), false)
  publish(src.dir)
  const returned = launch('serve-local', src.dir, port)
  assert.equal((await returned.event('listening')).port, port)
  await synced(returned, 2)
  await follower.stop('SIGINT')
  // Receiver restarts after a fifth height appeared while it was offline.
  const beforeRestart = pins.map((_, i) => statSync(file(i)).ino)
  src.commit({ kind: 'set_limit', limit: '90' })
  pins.push(src.current().commitment)
  publish(src.dir)
  publish(dest)
  follower = launch('follow-local', dest, port)
  await synced(returned, 4)
  await follower.stop('SIGTERM')
  await returned.stop('SIGTERM')
  // A caught-up receiver must also start normally without any live source.
  follower = launch('follow-local', dest, port)
  const idle = await follower.event('synced')
  assert.deepEqual([idle.start, idle.end, idle.transferred], [5, 5, 0])
  checkPosition(idle, 'caught-up', 5)
  checkPosition(inspect(), 'caught-up', 5)
  await follower.stop('SIGINT')
  assert.deepEqual(beforeRestart.map((_, i) => statSync(file(i)).ino), beforeRestart)
  assert.deepEqual(prior.map((_, i) => statSync(file(i)).ino), prior)
  for (let i = 0; i < pins.length; i++) {
    assert.deepEqual(readFileSync(file(i)), readFileSync(join(src.store, i + '.json')))
  }
})

for (const venue of ['hl', 'lighter']) test(venue + ' three local nodes switch sources without restarting the follower', { timeout: 30000 }, async t => {
  const src = offlineLedger(t, venue)
  const pins = [src.current().commitment]
  const { launch, publish } = localNodes(t, pins)
  function replica() {
    const dir = mkdtempSync(join(tmpdir(), 'minuend-multi-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    execFileSync(bin, ['v2', 'init', 'signed', dir], { input: JSON.stringify(src.config) })
    return dir
  }
  const backup = replica()
  const dest = replica()
  function mirror(from) {
    execFileSync(bin, ['v2', 'sync-local', 'signed', backup, String(from), pins[from],
      src.dir, String(pins.length - 1), pins.at(-1)])
    for (const dir of [src.dir, backup, dest]) publish(dir)
  }
  src.commit({ kind: 'set_limit', limit: '2' })
  pins.push(src.current().commitment)
  mirror(0)
  const a = launch('serve-local', src.dir)
  const portA = (await a.event('listening')).port
  const alternate = '127.0.0.2:' + portA
  const b = launch('serve-local', backup, alternate)
  const listening = await b.event('listening')
  assert.deepEqual([listening.host, listening.port], ['127.0.0.2', portA])
  const client = launch('follow-local', dest, portA, alternate)
  async function receive(sender, port, start) {
    const address = sender === b ? '127.0.0.2' : '127.0.0.1'
    const served = await sender.event('served')
    for (let i = start; i < pins.length - 1; i++) {
      const progress = await client.event('progress')
      assert.deepEqual([progress.sourcePort, progress.localHeight], [port, i])
    }
    const done = await client.event('synced')
    assert.equal(done.sourceHost, address)
    assert.equal(done.sourcePort, port)
    assert.equal(done.start, start)
    assert.deepEqual(done.head, src.current())
    assert.equal(done.transferred, served.transferred)
    t.diagnostic(venue + ' ' + address + ':' + port + ' ' + start + ' -> ' + done.end)
  }
  await receive(a, portA, 0)
  await a.stop('SIGTERM')
  const file = i => join(dest, 'usdc-v2', 'signed', i + '.json')
  const first = statSync(file(1)).ino
  src.applyDag(src.authorize(diamond(src.current().commitment).nodes))
  pins.push(src.current().commitment)
  src.commit({ kind: 'set_limit', limit: '60' })
  pins.push(src.current().commitment)
  mirror(1)
  const sw = await client.event('failover')
  assert.deepEqual([sw.status, sw.sourceHost, sw.sourcePort, sw.nextHost, sw.nextPort, sw.localHeight, sw.targetHeight],
    ['offline', '127.0.0.1', portA, '127.0.0.2', portA, 1, 3])
  await receive(b, portA, 1)
  const back = launch('serve-local', src.dir, portA)
  assert.equal((await back.event('listening')).port, portA)
  src.commit({ kind: 'set_limit', limit: '70' })
  pins.push(src.current().commitment)
  mirror(3)
  await receive(back, portA, 3)
  await client.stop('SIGINT')
  await b.stop('SIGTERM')
  await back.stop('SIGTERM')
  assert.equal(statSync(file(1)).ino, first)
  for (let i = 0; i < pins.length; i++) {
    assert.deepEqual(readFileSync(file(i)), readFileSync(join(src.store, i + '.json')))
  }
})

test('local endpoint configuration rejects non-loopback and duplicate sources before startup', () => {
  for (const args of [['0.0.0.0:43121'], ['192.168.1.2:43121'], ['localhost:43121'],
    ['127.0.0.2:65536'], ['43121', '127.0.0.1:43121']]) {
    const result = spawnSync(process.execPath,
      ['tools/ua/cli.mjs', 'follow-local', 'unused', 'unused', ...args], { encoding: 'utf8', timeout: 3000 })
    assert.equal(result.status, 1)
    assert.match(result.stderr, /expected (distinct )?loopback/)
  }
})

for (const venue of ['hl', 'lighter']) test(venue + ' account panel reads positions, pending cash and separate signed progress', async t => {
  const src = offlineLedger(t, venue)
  const other = offlineLedger(t, venue === 'hl' ? 'lighter' : 'hl')
  const { binding, events } = demoJournal(venue, venue === 'hl' ? 'default' : 'refund-last')
  const dest = mkdtempSync(join(tmpdir(), 'minuend-panel-peer-'))
  t.after(() => rmSync(dest, { recursive: true, force: true }))
  const run = (cmd, args, input, dir = src.dir) => JSON.parse(execFileSync(bin,
    ['v2', cmd, 'rehearsal', dir, ...args], { input: JSON.stringify(input) }))
  let head = run('init', [], binding)
  let height = 0
  const pin = () => [String(height), head.commitment]
  const fill = { binding, block: events[0].receipt.block, start_e8: '0', size_e8: '1000',
    reduce_only: false, fee_e6: '5', price_e6: '60000000000' }
  const history = [events[0],
    { ...fill, op: 'btc_cross_fill_v1', fill_id: 'btc', buy: true },
    { ...fill, op: 'eth_cross_fill_v1', fill_id: 'eth', buy: false, price_e6: '3000000000' },
    ...events.slice(1, 7)]
  const custody = [head]
  for (const event of history) {
    head = run('apply', pin(), event)
    custody.push(head)
    height++
  }
  const raw = run('status', pin())
  const file = join(dest, 'panel-pins.json')
  const env = { ...process.env, PATH: join(bin, '..') + ':' + process.env.PATH }
  const cli = 'tools/ua/cli.mjs'
  execFileSync(bin, ['v2', 'init', 'signed', dest], { input: JSON.stringify(src.config) })
  const pins = [src.current().commitment]
  src.commit({ kind: 'set_limit', limit: '2' })
  pins.push(src.current().commitment)
  // Positive rehearsal balances do not fund a reservation in the signed store.
  const hold = { kind: 'reserve', id: 'local', amount: '1' }
  src.run('apply', src.signed(src.body(hold)), /insufficient/)
  for (const kind of ['btc_cross_fill_v1', 'eth_cross_fill_v1', 'portfolio_reserve_v1', 'core_result', 'deliver']) {
    src.run('draft', { kind }, /unknown variant/)
  }
  src.applyDag(src.authorize(diamond(src.current().commitment).nodes))
  pins.push(src.current().commitment)
  writeFileSync(file, JSON.stringify(pins))
  const pull = () => JSON.parse(execFileSync(process.execPath, [cli, 'catch-up', dest, src.dir],
    { env, input: JSON.stringify(pins) }))
  const imported = pull()
  assert.deepEqual(imported.head, src.current())
  assert.ok(imported.transferred > 0)
  const replay = () => JSON.parse(execFileSync(bin, ['v2', 'replay', 'signed', dest, '2', pins[2]]))
  assert.deepEqual(replay(), src.current())
  assert.equal(existsSync(join(dest, 'usdc-v2', 'rehearsal')), false)
  const missing = spawnSync(process.execPath, [cli, 'status', venue, 'rehearsal', dest, ...pin(),
    '--sync', dest, file], { env, encoding: 'utf8' })
  assert.equal(missing.status, 1)
  assert.equal(missing.stdout, '')
  // Independently execute identical external fixtures, never copy a custody snapshot.
  assert.deepEqual(run('init', [], binding, dest), custody[0])
  const local = join(dest, 'usdc-v2', 'rehearsal')
  const genesis = readFileSync(join(local, '0.json'))
  const anchors = join(dest, 'custody-pins.json')
  const verify = (data, expected, reject = false) => {
    writeFileSync(anchors, JSON.stringify(expected))
    const r = spawnSync(bin, ['v2', 'verify-history', 'rehearsal', dest, '0', anchors],
      { input: JSON.stringify(data), encoding: 'utf8' })
    assert.equal(r.status, reject ? 1 : 0, r.stderr)
    assert.deepEqual(readdirSync(local), ['0.json'])
    assert.deepEqual(readFileSync(join(local, '0.json')), genesis)
    if (reject) return assert.equal(r.stdout, '')
    return JSON.parse(r.stdout)
  }
  const expected = custody.map(c => c.commitment)
  const exported = run('export-history', pin())
  assert.equal(exported.domain, 'minuend/usdc/rehearsal-events/v1')
  assert.deepEqual(exported.events, history)
  assert.deepEqual(verify(exported, expected), raw)
  // Each pin comes from the independent per-event apply path. Check the
  // complete serialized status at every prefix, including empty genesis.
  for (let h = 0; h < expected.length; h++) {
    const data = { ...exported, events: exported.events.slice(0, h) }
    assert.deepEqual(verify(data, expected.slice(0, h + 1)), run('status', [String(h), expected[h]]))
    verify(exported, expected.map((p, i) => i === h ? '0'.repeat(64) : p), true)
  }
  const heldPin = ['4', expected[4]]
  assert.deepEqual(verify(run('export-history', heldPin), expected.slice(0, 5)), run('status', heldPin))
  verify(exported, expected.map((p, i) => i === 4 ? expected[3] : p), true)
  verify({ ...exported, events: exported.events.slice(1) }, expected, true)
  verify({ ...exported, domain: 'signed' }, expected, true)
  const altered = structuredClone(exported)
  altered.events[1].fee_e6 = '6'
  verify(altered, expected, true)
  t.diagnostic(venue + ' verified custody heights 0..9, only genesis persisted')
  const importCash = (data, pins, reject = false) => {
    writeFileSync(anchors, JSON.stringify(pins))
    const r = spawnSync(bin, ['v2', 'import-history', 'rehearsal', dest, '0', anchors],
      { input: JSON.stringify(data), encoding: 'utf8' })
    assert.equal(r.status, reject ? 1 : 0, r.stderr)
    if (reject) return assert.equal(r.stdout, '')
    return JSON.parse(r.stdout)
  }
  const snapshots = (root = local) => readdirSync(root).sort().map(name => {
    const path = join(root, name)
    const { ino, mtimeNs } = statSync(path, { bigint: true })
    return [name, ino, mtimeNs, readFileSync(path)]
  })
  // Exercise the one-command path from a fresh, separately initialized genesis.
  const peer = mkdtempSync(join(tmpdir(), 'minuend-cash-catch-'))
  t.after(() => rmSync(peer, { recursive: true, force: true }))
  const peerStore = join(peer, 'usdc-v2', 'rehearsal')
  assert.deepEqual(run('init', [], binding, peer), custody[0])
  const catchCash = (from, to, source = src.dir, override = null) => {
    const target = join(peer, 'custody-pins.json')
    writeFileSync(target, JSON.stringify(override ?? expected.slice(0, to + 1)))
    const r = spawnSync(bin, ['v2', 'catch-up-history', 'rehearsal', peer, source, target], { encoding: 'utf8' })
    if (override) {
      assert.equal(r.status, 1)
      return assert.equal(r.stdout, '')
    }
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(JSON.parse(r.stdout), { mode: 'rehearsal', start: from, end: to,
      commitment: expected[to], written: to - from, settlement_eligible: false })
    const at = [String(to), expected[to]]
    assert.deepEqual(run('replay', at, undefined, peer), custody[to])
    assert.deepEqual(run('status', at, undefined, peer), run('status', at))
    t.diagnostic(venue + ' catch-up-history ' + from + ' -> ' + to + ' wrote ' + (to - from))
  }
  catchCash(0, 4)
  const retained = snapshots(peerStore)
  catchCash(4, 9, src.dir, expected.map((p, i) => i === 8 ? expected[7] : p))
  assert.deepEqual(snapshots(peerStore), retained)
  const sendFile = join(src.dir, 'cash-send.json')
  const recvFile = join(peer, 'cash-recv.json')
  writeFileSync(sendFile, JSON.stringify(expected))
  writeFileSync(recvFile, JSON.stringify(expected))
  const server = spawn(process.execPath, [cli, 'serve-rehearsal', src.dir, sendFile], { env })
  t.after(() => { if (server.exitCode === null && !server.signalCode) server.kill() })
  const closed = once(server, 'close')
  const lines = createInterface({ input: server.stdout })[Symbol.asyncIterator]()
  const { host, port, domain } = JSON.parse((await lines.next()).value)
  assert.equal(host, '127.0.0.1')
  assert.equal(domain, 'minuend/usdc/rehearsal-loopback/v1')
  const fetchCash = () => JSON.parse(execFileSync(process.execPath,
    [cli, 'pull-rehearsal', peer, recvFile, String(port)], { env, timeout: 15000 }))
  assert.equal(spawnSync(process.execPath, [cli, 'pull-rehearsal', peer, file, String(port)], { env }).status, 1)
  assert.deepEqual(snapshots(peerStore), retained)
  const got = fetchCash()
  let response = ''
  for await (const line of lines) response += line
  assert.deepEqual(await closed, [0, null])
  const tail = run('export-tail', [...pin(), '4'])
  assert.deepEqual(tail.events, history.slice(4))
  const sent = JSON.parse(response)
  assert.deepEqual(sent, { start: 4, end: 9, transferred: Buffer.byteLength(JSON.stringify(tail)) })
  assert.deepEqual(got, { ...sent, written: 5, mode: 'rehearsal', commitment: expected[9], settlement_eligible: false })
  assert.deepEqual(run('status', pin(), undefined, peer), raw)
  assert.deepEqual(run('replay', pin(), undefined, peer), head)
  t.diagnostic(venue + ' cash loopback ' + JSON.stringify(got))
  const finalFiles = snapshots(peerStore)
  assert.deepEqual(finalFiles.slice(0, 5), retained)
  assert.equal(finalFiles.length, 10)
  catchCash(9, 9, join(peer, 'offline'))
  assert.deepEqual(fetchCash(), { ...got, start: 9, written: 0, transferred: 0 })
  assert.deepEqual(snapshots(peerStore), finalFiles)
  assert.equal(existsSync(join(peer, 'usdc-v2', 'signed')), false)
  const partial = importCash(run('export-history', heldPin), expected.slice(0, 5))
  assert.deepEqual(partial, run('status', heldPin))
  const prefix = snapshots()
  assert.equal(prefix.length, 5)
  // Even the final wrong commitment must prevent all suffix publication.
  importCash(exported, [...expected.slice(0, -1), expected[0]], true)
  assert.deepEqual(snapshots(), prefix)
  assert.deepEqual(importCash(exported, expected), raw)
  const completed = snapshots()
  assert.equal(completed.length, 10)
  assert.deepEqual(completed.slice(0, 5), prefix)
  assert.deepEqual(importCash(exported, expected), raw)
  assert.deepEqual(snapshots(), completed)
  for (const [i, checkpoint] of custody.entries()) {
    assert.deepEqual(run('replay', [String(i), expected[i]], undefined, dest), checkpoint)
  }
  t.diagnostic(venue + ' imported 0 -> 4 -> 9, late mismatch wrote nothing, retry unchanged')
  const held = run('status', ['4', custody[4].commitment], undefined, dest)
  assert.equal(held.reserved, venue === 'hl' ? '2000000' : '1500000000')
  assert.deepEqual(run('replay', pin(), undefined, dest), head)
  assert.deepEqual(run('status', pin(), undefined, dest), raw)
  assert.equal(pull().transferred, 0)
  assert.deepEqual(replay(), imported.head)
  const panel = (dir, path, at = pin()) => execFileSync(process.execPath,
    [cli, 'status', venue, 'rehearsal', dest, ...at, '--sync', dir, path], { env, stdio: 'pipe' })
  const peerFiles = () => readdirSync(join(dest, 'usdc-v2'), { recursive: true, withFileTypes: true })
    .filter(e => e.isFile()).map(e => join(e.parentPath ?? e.path, e.name)).sort().map(f => [f, readFileSync(f)])
  const before = peerFiles()
  const reserved = JSON.parse(panel(dest, file, ['4', custody[4].commitment]))
  assert.equal(reserved.custody.reserved, held.reserved)
  assert.equal(reserved.custody.available, held.available)
  const output = panel(dest, file)
  const result = JSON.parse(output)
  assert.deepEqual(reserved.policy_sync, result.policy_sync)
  assert.equal(result.settlement_eligible, false)
  assert.equal(result.custody.commitment, head.commitment)
  assert.equal(result.custody.available, venue === 'hl' ? '1000000' : '0')
  assert.equal(result.custody.pending_refund, venue === 'hl' ? '0' : '300000000')
  assert.equal(result.custody.pending_return, venue === 'hl' ? '2000000' : '1200000000')
  assert.deepEqual(result.markets, { BTC: raw.btc_cross_v1, ETH: raw.eth_cross_v1 })
  assert.deepEqual([result.markets.BTC.position_e8, result.markets.ETH.position_e8], ['1000', '-1000'])
  assert.equal(result.policy_sync.includes_custody_history, false)
  assert.equal(result.policy_sync.operations, imported.head.operations)
  assert.equal(result.policy_sync.limit_e6, imported.head.limit)
  assert.equal(result.policy_sync.policy_root, imported.head.proof.root)
  assert.equal(result.policy_sync.localHeight, 2)
  assert.equal(result.policy_sync.localCommitment, pins[2])
  assert.equal(result.policy_sync.status, 'caught-up')
  assert.deepEqual(panel(dest, file), output)
  assert.deepEqual(run('status', pin(), undefined, dest), raw)
  const wrong = join(other.dir, 'panel-pins.json')
  writeFileSync(wrong, JSON.stringify([other.current().commitment]))
  assert.throws(() => panel(other.dir, wrong), e => !e.stdout.length && /scope mismatch/.test(e.stderr))
  assert.deepEqual(peerFiles(), before)
  assert.deepEqual(run('status', pin()), raw)
  t.diagnostic(JSON.stringify(result))
})

for (const venue of ['hl', 'lighter']) test(venue + ' continuous rehearsal follows local pins across a source outage', { timeout: 30000 }, async t => {
  const root = mkdtempSync(join(tmpdir(), 'minuend-continuous-cash-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const src = join(root, 'source')
  const dest = join(root, 'receiver')
  const { binding, events } = demoJournal(venue, venue === 'hl' ? 'default' : 'refund-last')
  const pins = []
  const { launch, publish } = localNodes(t, pins)
  const native = (dir, cmd, input, h = pins.length - 1) => JSON.parse(execFileSync(bin,
    ['v2', cmd, 'rehearsal', dir, ...(cmd === 'init' ? [] : [String(h), pins[h]])],
    { input: JSON.stringify(input) }))
  const initial = native(src, 'init', binding)
  assert.deepEqual(native(dest, 'init', binding), initial)
  pins.push(initial.commitment)
  const path = h => join(dest, 'usdc-v2', 'rehearsal', h + '.json')
  function advance(to) {
    while (pins.length <= to) pins.push(native(src, 'apply', events[pins.length - 1]).commitment)
    publish(src)
  }
  advance(2)
  publish(dest)
  advance(4) // Source can already serve more than the receiver selected.
  const server = launch('serve-rehearsal-local', src)
  const { port, host, domain } = await server.event('listening')
  assert.equal(host, '127.0.0.1')
  assert.equal(domain, 'minuend/usdc/rehearsal-loopback/v1')
  const follower = launch('follow-rehearsal', dest, port)
  async function synced(sender, start, end) {
    const sent = await sender.event('served')
    const progress = await follower.event('progress')
    assert.equal(progress.localHeight, start)
    assert.equal(progress.targetHeight, end)
    const got = await follower.event('synced')
    assert.equal(got.mode, 'rehearsal')
    assert.equal(got.settlement_eligible, false)
    assert.equal(got.localCommitment, pins[end])
    assert.equal(got.written, end - start)
    assert.ok(got.transferred > 0)
    assert.deepEqual(sent, { event: 'served', start, end, transferred: got.transferred })
    assert.deepEqual(native(dest, 'status', undefined, end), native(src, 'status', undefined, end))
    t.diagnostic(venue + ' rehearsal ' + JSON.stringify(sent))
  }
  await synced(server, 0, 2)
  assert.equal(existsSync(path(3)), false)
  publish(dest)
  await synced(server, 2, 4)
  await server.stop('SIGTERM')
  const prefix = pins.map((_, i) => statSync(path(i)).ino)
  advance(events.length)
  publish(dest)
  const retry = await follower.event('retry')
  assert.equal(retry.status, 'offline')
  assert.equal(retry.localHeight, 4)
  assert.equal(existsSync(path(5)), false)
  const back = launch('serve-rehearsal-local', src, port)
  assert.equal((await back.event('listening')).port, port)
  await synced(back, 4, events.length)
  await follower.stop('SIGINT')
  await back.stop('SIGTERM')
  assert.deepEqual(prefix.map((_, i) => statSync(path(i)).ino), prefix)
  assert.deepEqual(native(dest, 'replay'), native(src, 'replay'))
  assert.equal(existsSync(join(dest, 'usdc-v2', 'signed')), false)
})

for (const venue of ['hl', 'lighter']) test(venue + ' node panel requires both local histories', { timeout: 30000 }, async t => {
  const src = offlineLedger(t, venue)
  const dest = mkdtempSync(join(tmpdir(), 'minuend-dual-'))
  t.after(() => rmSync(dest, { recursive: true, force: true }))
  const { binding, events } = demoJournal(venue, venue === 'hl' ? 'default' : 'refund-last')
  const native = (dir, cmd, args, input) => JSON.parse(execFileSync(bin,
    ['v2', cmd, 'rehearsal', dir, ...args], { input: JSON.stringify(input) }))
  const genesis = native(src.dir, 'init', [], binding)
  assert.deepEqual(native(dest, 'init', [], binding), genesis)
  execFileSync(bin, ['v2', 'init', 'signed', dest], { input: JSON.stringify(src.config) })
  const funds = [genesis.commitment]
  const policy = [src.current().commitment]
  const cash = localNodes(t, funds, 'funds.json')
  const signed = localNodes(t, policy, 'policy.json')
  const fill = { binding, block: events[0].receipt.block, start_e8: '0', size_e8: '1000',
    reduce_only: false, fee_e6: '5', price_e6: '60000000000' }
  const history = [events[0],
    { ...fill, op: 'btc_cross_fill_v1', fill_id: 'btc', buy: true },
    { ...fill, op: 'eth_cross_fill_v1', fill_id: 'eth', buy: false, price_e6: '3000000000' },
    ...events.slice(1)]
  const at = h => [String(h), funds[h]]
  function advance(end) {
    while (funds.length <= end) {
      const h = funds.length - 1
      funds.push(native(src.dir, 'apply', at(h), history[h]).commitment)
    }
    cash.publish(src.dir)
    cash.publish(dest)
  }
  advance(9)
  src.commit({ kind: 'set_limit', limit: '12' })
  policy.push(src.current().commitment)
  signed.publish(src.dir)
  signed.publish(dest)
  const inspect = (...extra) => JSON.parse(execFileSync(process.execPath, ['tools/ua/cli.mjs', 'status', venue,
    'rehearsal', dest, '--sync', join(dest, 'funds.json'), join(dest, 'policy.json'), ...extra],
  { env: { ...process.env, PATH: join(bin, '..') + ':' + process.env.PATH }, stdio: 'pipe' }))
  function check(c, p, expected) {
    const panel = inspect()
    const detailed = inspect('--holds')
    const rows = detailed.custody.active_holds_v1
    assert.ok(Array.isArray(rows))
    assert.deepEqual(rows, native(src.dir, 'status-holds', at(c)).active_holds_v1)
    delete detailed.custody.active_holds_v1
    assert.deepEqual(detailed, panel)
    assert.equal(panel.node_sync.status, expected)
    assert.equal(panel.settlement_eligible, false)
    for (const [state, pins, h] of [[panel.custody_sync, funds, c], [panel.policy_sync, policy, p]]) {
      assert.equal(state.localHeight, h)
      assert.equal(state.localCommitment, pins[h])
      assert.equal(state.targetHeight, pins.length - 1)
      assert.equal(state.targetCommitment, pins.at(-1))
      assert.equal(state.status, h === pins.length - 1 ? 'caught-up' : 'behind')
    }
    const raw = native(src.dir, 'status', at(c))
    assert.deepEqual(native(dest, 'status', at(c)), raw)
    assert.deepEqual(panel.markets, { BTC: raw.btc_cross_v1 ?? null, ETH: raw.eth_cross_v1 ?? null })
    for (const key of ['available', 'reserved', 'pending_refund', 'pending_return', 'returned_total']) {
      assert.equal(panel.custody[key], raw[key])
    }
    t.diagnostic(venue + ' custody ' + c + '/' + (funds.length - 1) + ' policy ' + p + '/1 ' + expected)
  }
  async function connect(nodes, serve, follow) {
    const sender = nodes.launch(serve, src.dir)
    const { port } = await sender.event('listening')
    const client = nodes.launch(follow, dest, port)
    await client.event('progress')
    const got = await client.event('synced')
    const sent = await sender.event('served')
    assert.ok(sent.transferred > 0)
    assert.deepEqual([sent.start, sent.end, sent.transferred], [got.start, got.end, got.transferred])
    return async () => {
      await client.stop('SIGINT')
      await sender.stop('SIGTERM')
    }
  }
  check(0, 0, 'behind')
  const stopCash = await connect(cash, 'serve-rehearsal-local', 'follow-rehearsal')
  await stopCash()
  check(9, 0, 'behind')
  advance(history.length)
  const stopPolicy = await connect(signed, 'serve-local', 'follow-local')
  await stopPolicy()
  check(9, 1, 'behind')
  const finish = await connect(cash, 'serve-rehearsal-local', 'follow-rehearsal')
  await finish()
  check(history.length, 1, 'caught-up')
  assert.deepEqual(native(dest, 'replay', at(history.length)), native(src.dir, 'replay', at(history.length)))
  assert.deepEqual(JSON.parse(execFileSync(bin, ['v2', 'replay', 'signed', dest, '1', policy[1]])), src.current())
  writeFileSync(join(dest, 'funds.json'), JSON.stringify(funds.map((pin, h) => h === 3 ? funds[2] : pin)))
  assert.throws(inspect, e => !e.stdout.length && /checkpoint mismatch/.test(e.stderr))
})

for (const venue of ['hl', 'lighter']) test(venue + ' follow-node continues policy during a custody outage', { timeout: 30000 }, async t => {
  const src = offlineLedger(t, venue)
  const dir = mkdtempSync(join(tmpdir(), 'minuend-follow-node-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const { binding, events } = demoJournal(venue)
  const native = (dest, cmd, args, input) => JSON.parse(execFileSync(bin,
    ['v2', cmd, 'rehearsal', dest, ...args], { input: JSON.stringify(input) }))
  const genesis = native(src.dir, 'init', [], binding)
  assert.deepEqual(native(dir, 'init', [], binding), genesis)
  execFileSync(bin, ['v2', 'init', 'signed', dir], { input: JSON.stringify(src.config) })
  const funds = [genesis.commitment]
  const policy = [src.current().commitment]
  const cash = localNodes(t, funds, 'funds.json')
  const signed = localNodes(t, policy, 'policy.json')
  function publish(limit) {
    const h = funds.length - 1
    funds.push(native(src.dir, 'apply', [String(h), funds[h]], events[h]).commitment)
    src.commit({ kind: 'set_limit', limit })
    policy.push(src.current().commitment)
    for (const nodes of [cash, signed]) {
      nodes.publish(src.dir)
      nodes.publish(dir)
    }
  }
  publish('10')
  const sender = cash.launch('serve-rehearsal-local', src.dir)
  const { port } = await sender.event('listening')
  const signer = signed.launch('serve-local', src.dir)
  const policyPort = (await signer.event('listening')).port
  const cli = 'tools/ua/cli.mjs'
  const files = [join(dir, 'funds.json'), join(dir, 'policy.json')]
  const env = { ...process.env, PATH: join(bin, '..') + ':' + process.env.PATH }
  const client = spawn(process.execPath, [cli, 'follow-node', dir, ...files, String(port), String(policyPort)], { env })
  const closed = once(client, 'close')
  t.after(() => { if (client.exitCode === null && !client.signalCode) client.kill('SIGKILL') })
  const lines = createInterface({ input: client.stdout })[Symbol.asyncIterator]()
  const errors = []
  client.stderr.on('data', chunk => errors.push(chunk))
  async function waitFor(...expected) {
    const pending = new Set(expected)
    while (pending.size) {
      const line = await lines.next()
      assert.ok(!line.done, Buffer.concat(errors).toString())
      const e = JSON.parse(line.value)
      if (e.event === 'stopped') {
        assert.deepEqual([...pending], ['stopped'])
        return
      }
      assert.ok(['custody', 'policy'].includes(e.history))
      if (e.event === 'progress') continue
      if (e.event === 'retry') assert.equal(e.status, 'offline')
      const key = e.history + '/' + e.event
      if (e.event === 'retry' && !pending.has(key)) continue
      assert.ok(pending.delete(key), key)
      if (e.event === 'synced') assert.equal(e.localHeight, e.history === 'policy' ? policy.length - 1 : funds.length - 1)
    }
  }
  function check(c, p, status) {
    const panel = JSON.parse(execFileSync(process.execPath, [cli, 'status', venue, 'rehearsal', dir, '--sync', ...files], { env }))
    assert.deepEqual([panel.custody_sync.localHeight, panel.policy_sync.localHeight, panel.node_sync.status], [c, p, status])
    assert.equal(panel.custody.commitment, funds[c])
    assert.equal(panel.policy_sync.localCommitment, policy[p])
    assert.equal(panel.settlement_eligible, false)
    t.diagnostic(venue + ' custody=' + c + ' policy=' + p + ' ' + status)
  }
  await waitFor('custody/synced', 'policy/synced')
  check(1, 1, 'caught-up')
  await sender.event('served')
  await signer.event('served')
  await sender.stop('SIGTERM')
  publish('20')
  await waitFor('custody/retry', 'policy/synced')
  await signer.event('served')
  check(1, 2, 'behind')
  const back = cash.launch('serve-rehearsal-local', src.dir, port)
  await back.event('listening')
  await waitFor('custody/synced')
  assert.equal((await back.event('served')).start, 1)
  check(2, 2, 'caught-up')
  client.kill(venue === 'hl' ? 'SIGTERM' : 'SIGINT')
  await waitFor('custody/follower-stopped', 'policy/follower-stopped')
  await waitFor('stopped')
  assert.deepEqual(await closed, [0, null])
  await back.stop('SIGTERM')
  await signer.stop('SIGTERM')
  assert.deepEqual(native(dir, 'status', ['2', funds[2]]), native(src.dir, 'status', ['2', funds[2]]))
  assert.deepEqual(JSON.parse(execFileSync(bin, ['v2', 'replay', 'signed', dir, '2', policy[2]])), src.current())
})

function nodePairFixture(t, venue) {
  const src = offlineLedger(t, venue)
  const dest = mkdtempSync(join(tmpdir(), 'minuend-pair-'))
  t.after(() => rmSync(dest, { recursive: true, force: true }))
  const { binding, events } = demoJournal(venue, venue === 'hl' ? 'default' : 'refund-last')
  const run = (dir, cmd, args, input) => JSON.parse(execFileSync(bin,
    ['v2', cmd, 'rehearsal', dir, ...args], { input: JSON.stringify(input) }))
  const genesis = run(src.dir, 'init', [], binding)
  assert.deepEqual(run(dest, 'init', [], binding), genesis)
  execFileSync(bin, ['v2', 'init', 'signed', dest], { input: JSON.stringify(src.config) })
  const funds = [genesis.commitment]
  const policy = [src.current().commitment]
  const files = dir => [join(dir, 'funds.json'), join(dir, 'policy.json')]
  const cli = 'tools/ua/cli.mjs'
  const env = { ...process.env, PATH: join(bin, '..') + ':' + process.env.PATH }
  function launch(command, dir, ports) {
    const child = spawn(process.execPath, [cli, command, dir, ...files(dir), ...ports.map(String)], { env })
    const closed = once(child, 'close')
    t.after(() => { if (child.exitCode === null && !child.signalCode) child.kill('SIGKILL') })
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]()
    const errors = []
    child.stderr.on('data', chunk => errors.push(chunk))
    async function next() {
      const line = await lines.next()
      assert.ok(!line.done, Buffer.concat(errors).toString())
      return JSON.parse(line.value)
    }
    async function pair(event) {
      const result = {}
      while (!result.custody || !result.policy) {
        const item = await next()
        if (item.event === 'progress' && event === 'synced') continue
        assert.equal(item.event, event)
        assert.ok(['custody', 'policy'].includes(item.history) && !result[item.history])
        result[item.history] = item
      }
      return result
    }
    return { next, pair, async stop(kind) {
      child.kill('SIGTERM')
      await pair(kind + '-stopped')
      assert.deepEqual(await next(), { event: 'stopped' })
      assert.deepEqual(await closed, [0, null])
    } }
  }
  return { src, dest, binding, genesis, events, funds, policy, run, files, cli, env, launch }
}

for (const venue of ['hl', 'lighter']) test(venue + ' serve-node and follow-node restart from both persisted heads', { timeout: 30000 }, async t => {
  const { src, dest, events, funds, policy, run, files, cli, env, launch } = nodePairFixture(t, venue)
  let ports = []
  for (const end of [4, events.length]) {
    const start = funds.length - 1
    for (let i = start; i < end; i++) funds.push(run(src.dir, 'apply', [String(i), funds[i]], events[i]).commitment)
    src.commit({ kind: 'set_limit', limit: String(end) })
    policy.push(src.current().commitment)
    for (const dir of [src.dir, dest]) {
      const [cashFile, policyFile] = files(dir)
      writeFileSync(cashFile, JSON.stringify(funds))
      writeFileSync(policyFile, JSON.stringify(policy))
    }
    const source = launch('serve-node', src.dir, ports)
    const listening = await source.pair('listening')
    const bound = [listening.custody.port, listening.policy.port]
    for (const item of Object.values(listening)) assert.equal(item.host, '127.0.0.1')
    assert.notEqual(bound[0], bound[1])
    if (ports.length) assert.deepEqual(bound, ports)
    ports = bound
    const receiver = launch('follow-node', dest, ports)
    const sent = await source.pair('served')
    const got = await receiver.pair('synced')
    assert.deepEqual([sent.custody.start, sent.custody.end], [start, end])
    assert.deepEqual([sent.policy.start, sent.policy.end], [policy.length - 2, policy.length - 1])
    for (const key of ['custody', 'policy']) {
      assert.equal(got[key].transferred, sent[key].transferred)
      assert.equal(got[key].remaining, 0)
    }
    await receiver.stop('follower')
    await source.stop('server')
    const at = [String(end), funds[end]]
    assert.deepEqual(run(dest, 'status', at), run(src.dir, 'status', at))
    assert.deepEqual(JSON.parse(execFileSync(bin, ['v2', 'replay', 'signed', dest,
      String(policy.length - 1), policy.at(-1)])), src.current())
    const panel = JSON.parse(execFileSync(process.execPath, [cli, 'status', venue, 'rehearsal', dest, '--sync', ...files(dest)], { env }))
    assert.equal(panel.node_sync.status, 'caught-up')
    assert.equal(panel.settlement_eligible, false)
    t.diagnostic(venue + ' custody ' + start + ' -> ' + end + ', policy ' + sent.policy.start + ' -> ' + sent.policy.end)
  }
})

for (const venue of ['hl', 'lighter']) test(venue + ' follow-node switches both histories to a second local source', { timeout: 30000 }, async t => {
  const { src, dest, binding, genesis, events, funds, policy, run, files, cli, env, launch } = nodePairFixture(t, venue)
  const backup = mkdtempSync(join(tmpdir(), 'minuend-backup-'))
  t.after(() => rmSync(backup, { recursive: true, force: true }))
  assert.deepEqual(run(backup, 'init', [], binding), genesis)
  execFileSync(bin, ['v2', 'init', 'signed', backup], { input: JSON.stringify(src.config) })
  for (const [i, event] of events.entries()) {
    const checkpoint = run(src.dir, 'apply', [String(i), funds[i]], event)
    assert.deepEqual(run(backup, 'apply', [String(i), funds[i]], event), checkpoint)
    funds.push(checkpoint.commitment)
  }
  for (const limit of ['10', '20']) {
    src.commit({ kind: 'set_limit', limit })
    policy.push(src.current().commitment)
  }
  execFileSync(process.execPath, [cli, 'catch-up', backup, src.dir], { env, input: JSON.stringify(policy) })
  function publish(file, pins) {
    writeFileSync(file + '.next', JSON.stringify(pins))
    renameSync(file + '.next', file)
  }
  for (const dir of [src.dir, backup]) {
    publish(files(dir)[0], funds)
    publish(files(dir)[1], policy)
  }
  const [cashFile, policyFile] = files(dest)
  publish(cashFile, funds.slice(0, 5))
  publish(policyFile, policy.slice(0, 2))
  const primary = launch('serve-node', src.dir, [])
  const alternate = launch('serve-node', backup, [])
  const first = await primary.pair('listening')
  const second = await alternate.pair('listening')
  const ports = [first, second].flatMap(node => [node.custody.port, node.policy.port])
  const receiver = launch('follow-node', dest, ports)
  const initial = await receiver.pair('synced')
  await primary.pair('served')
  for (const key of ['custody', 'policy']) assert.equal(initial[key].sourcePort, first[key].port)
  assert.deepEqual([initial.custody.end, initial.policy.end], [4, 1])
  await primary.stop('server')
  // Only one local target advances at a time. The backup already has both.
  async function advance(key, file, pins, start) {
    publish(file, pins)
    const change = await receiver.next()
    assert.deepEqual([change.history, change.event, change.status, change.sourcePort, change.nextPort],
      [key, 'failover', 'offline', first[key].port, second[key].port])
    const progress = await receiver.next()
    assert.deepEqual([progress.history, progress.event, progress.localHeight], [key, 'progress', start])
    const sent = await alternate.next()
    const got = await receiver.next()
    assert.deepEqual([sent.history, sent.event, sent.start, sent.end], [key, 'served', start, pins.length - 1])
    assert.deepEqual([got.history, got.event, got.sourcePort, got.localCommitment],
      [key, 'synced', second[key].port, pins.at(-1)])
    assert.equal(got.transferred, sent.transferred)
    t.diagnostic(venue + ' ' + key + ' backup ' + start + ' -> ' + got.end)
  }
  await advance('custody', cashFile, funds, 4)
  const inspect = () => JSON.parse(execFileSync(process.execPath,
    [cli, 'status', venue, 'rehearsal', dest, '--sync', ...files(dest)], { env }))
  assert.equal(inspect().policy_sync.localHeight, 1)
  assert.equal(existsSync(join(dest, 'usdc-v2', 'signed', '2.json')), false)
  await advance('policy', policyFile, policy, 1)
  await receiver.stop('follower')
  await alternate.stop('server')
  const panel = inspect()
  assert.equal(panel.node_sync.status, 'caught-up')
  assert.equal(panel.settlement_eligible, false)
  const at = [String(events.length), funds.at(-1)]
  assert.deepEqual(run(dest, 'status', at), run(src.dir, 'status', at))
  assert.deepEqual(JSON.parse(execFileSync(bin, ['v2', 'replay', 'signed', dest, '2', policy[2]])), src.current())
})

// Opt-in because this publishes hundreds of immutable local snapshots per node.
// All checkpoints are retained separately from the history transport.
if (process.env.UA_LONG_HISTORY === '1') test('long rehearsal node restart and pinned cash queries', { timeout: 120000 }, async t => {
  const { src, dest, binding, events, funds, policy, run, files, cli, env, launch } = nodePairFixture(t, 'lighter')
  const block = events[0].receipt.block
  events.splice(1, 0, ...Array.from({ length: 300 }, (_, i) => ({
    op: 'btc_cross_fill_v1', binding, block, fill_id: 'long' + i, buy: i % 2 === 0,
    reduce_only: i % 2 !== 0, start_e8: i % 2 ? '1000' : '0', size_e8: '1000',
    price_e6: '60000000000', fee_e6: '1' })))
  const at = n => [String(n), funds[n]]
  const elapsed = start => Math.round(performance.now() - start)
  for (const end of [304, events.length]) {
    const start = funds.length - 1
    const buildStart = performance.now()
    for (let i = start; i < end; i++) funds.push(run(src.dir, 'apply', at(i), events[i]).commitment)
    const applyMs = elapsed(buildStart)
    src.commit({ kind: 'set_limit', limit: String(end) })
    policy.push(src.current().commitment)
    for (const dir of [src.dir, dest]) {
      const [cash, signed] = files(dir)
      writeFileSync(cash, JSON.stringify(funds))
      writeFileSync(signed, JSON.stringify(policy))
    }
    const boot = performance.now()
    const server = launch('serve-node', src.dir, [])
    const listening = await server.pair('listening')
    const serveMs = elapsed(boot)
    const follow = performance.now()
    const receiver = launch('follow-node', dest, [listening.custody.port, listening.policy.port])
    const got = await receiver.pair('synced')
    const followMs = elapsed(follow)
    const sent = await server.pair('served')
    assert.deepEqual([sent.custody.start, sent.custody.end], [start, end])
    assert.equal(got.custody.transferred, sent.custody.transferred)
    assert.equal(got.custody.remaining, 0)
    assert.equal(got.policy.remaining, 0)
    await receiver.stop('follower')
    await server.stop('server')
    const status = run(dest, 'status', at(end))
    assert.deepEqual(status, run(src.dir, 'status', at(end)))
    assert.equal(status.pending_refund, end === 304 ? '300000000' : '0')
    assert.equal(status.btc_cross_v1.reported_fees_e6, '300')
    assert.equal(Object.fromEntries(status.checkpoint.proof.rows).fees, '0')
    t.diagnostic(JSON.stringify({ start, end, applyMs, serveMs, followMs, cashBytes: sent.custody.transferred }))
  }
  const end = events.length
  const begin = performance.now()
  const historical = run(dest, 'status-at', [...at(end), ...at(304)])
  const historicalMs = elapsed(begin)
  assert.deepEqual(historical, run(src.dir, 'status', at(304)))
  const pageStart = performance.now()
  const pages = []
  let cursor = at(0)
  do {
    const batch = JSON.parse(execFileSync(process.execPath,
      [cli, 'cash-flow', 'lighter', 'rehearsal', dest, ...cursor, ...at(end), '--pages', '4'], { env }))
    pages.push(...batch)
    cursor = batch.at(-1).next?.slice(0, 2)
  } while (cursor)
  const cashMs = elapsed(pageStart)
  assert.deepEqual(pages.flatMap(p => p.rows.map(row => row.commitment)), funds.slice(1))
  assert.equal(pages.flatMap(p => p.unsettled).length, 300)
  assert.equal(pages.at(-1).closing.available, '1500000000')
  assert.equal(pages.at(-1).closing.fees, '0')
  const panelStart = performance.now()
  const panel = JSON.parse(execFileSync(process.execPath,
    [cli, 'status', 'lighter', 'rehearsal', dest, '--sync', ...files(dest)], { env }))
  const panelMs = elapsed(panelStart)
  assert.equal(panel.node_sync.status, 'caught-up')
  assert.equal(panel.settlement_eligible, false)
  t.diagnostic(JSON.stringify({ historicalMs, cashMs, panelMs, pages: pages.length, head: funds[end] }))
})
