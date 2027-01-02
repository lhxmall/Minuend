// Only external observations are fixtures. Every transition and restart uses
// the application CLI, with independently specified expected micro-USDC rows.
import { demo as lighterDemo } from './lighter.mjs'
import { demo as hlDemo } from './hl.mjs'
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { closeSync, mkdtempSync, openSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const cwd = fileURLToPath(new URL('../../', import.meta.url))
const build = execFileSync('cargo', ['build', '--locked', '-p', 'minuend-watch', '--message-format=json'], { cwd, encoding: 'utf8' })
const bin = build.trim().split('\n').map(JSON.parse).find(x => x.executable && x.target.name === 'minuend-watch').executable
const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex')

function fillArgs(pin, fill) {
  return [...pin, fill.op === 'btc_cross_fill_v1' ? 'BTC' : 'ETH', fill.fill_id, String(fill.block),
    fill.buy ? 'buy' : 'sell', fill.reduce_only ? 'reduce-only' : 'regular',
    fill.start_e8, fill.size_e8, fill.price_e6, fill.fee_e6]
}

function resultArgs(pin, e) {
  return [...pin, e.id, e.request, String(e.block), e.outcome, e.accepted, e.fee,
    e.core.before, e.core.after, ...(e.scheduled_tx == null ? [] : [e.scheduled_tx])]
}

function queueArgs(pin, event) {
  return [...pin, event.id, event.request, event.wallet.before, event.wallet.after]
}

function activeHolds(venue, dir, view, head) {
  const pin = [String(view.height), view.checkpoint.commitment]
  const { active_holds_v1: rows, readOnly, settlementEligible, collateralCredit, ...status } = JSON.parse(
    execFileSync(process.execPath, ['tools/ua/cli.mjs', 'status', venue, 'rehearsal', dir,
      ...(head ?? pin), '--holds', ...(head ? ['--at', ...pin] : [])],
    { cwd, env: { ...process.env, PATH: dirname(bin) + delimiter + process.env.PATH } }))
  assert.deepEqual(status, view)
  assert.deepEqual([readOnly, settlementEligible, collateralCredit], [true, false, '0'])
  for (const key of ['reserved', 'queued_to_core', 'queued_to_wallet', 'pending_return', 'pending_refund']) {
    const total = rows.filter(r => r.phase === key).reduce((n, r) => n + BigInt(r.amount_e6), 0n)
    assert.equal(String(total), view[key])
  }
  return rows
}

function cashFlow(venue, dir, start, end) {
  return JSON.parse(execFileSync(process.execPath,
    ['tools/ua/cli.mjs', 'cash-flow', venue, 'rehearsal', dir, ...start, ...end],
    { cwd, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, PATH: dirname(bin) + delimiter + process.env.PATH } }))
}

for (const venue of ['hl', 'lighter']) test(venue + ' custody lifecycle survives each restart and credits only the original account', t => {
  const dir = mkdtempSync(join(tmpdir(), 'usdc-lifecycle-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const partial = venue === 'lighter'
  const options = partial ? ['--refund-last'] : []
  const { binding, events } = JSON.parse(execFileSync(process.execPath,
    ['tools/ua/cli.mjs', 'journal', venue, ...options], { cwd, encoding: 'utf8' }))
  if (!partial) {
    const invalid = spawnSync(process.execPath, ['tools/ua/cli.mjs', 'journal', venue, '--refund-last'],
      { cwd, encoding: 'utf8' })
    assert.equal(invalid.status, 1)
    assert.equal(invalid.stdout, '')
  }
  const account = '0x' + '1'.repeat(40)
  assert.equal(binding.account, account)
  const total = partial ? '1500000000' : '3000000'
  const sent = partial ? total : '2000000'
  const net = partial ? '1200000000' : sent
  const free = partial ? '0' : '1000000'
  const refund = partial ? { 'refund:deposit': '300000000' } : {}
  const expected = [
    ['simulate_funding', total, '0', {}],
    ['reserve', free, '0', { 'locked:deposit': sent }],
    ['queue', free, '0', { 'locked:deposit': sent }],
    ['core_result', free, net, refund],
    ['reserve', free, '0', { ...refund, 'locked:withdrawal': net }],
    ['queue', free, '0', { ...refund, 'locked:withdrawal': net }],
    ['core_result', free, '0', { ...refund, 'return:withdrawal': net }],
    ['deliver', partial ? net : total, '0', refund]
  ]
  if (partial) expected.push(['deliver', total, '0', {}])
  assert.equal(events.length, expected.length)

  const store = mode => join(dir, 'usdc-v2', mode)
  const disk = mode => readdirSync(store(mode)).sort().map(f => [f, readFileSync(join(store(mode), f))])
  function run(cmd, mode, args, input, error) {
    const before = error && disk(mode)
    // Either mode may reject CLI arguments before reading stdin. A file keeps the exact
    // input available without racing a pipe write against an early rejection.
    const argv = ['v2', cmd, mode, dir, ...args]
    let r
    if (input !== undefined && (mode === 'guarded' || error)) {
      const file = join(dir, 'command-input.json')
      writeFileSync(file, JSON.stringify(input))
      const fd = openSync(file, 'r')
      try {
        r = spawnSync(bin, argv, { stdio: [fd, 'pipe', 'pipe'], encoding: 'utf8' })
      } finally {
        closeSync(fd)
      }
    } else {
      r = spawnSync(bin, argv, { input: JSON.stringify(input), encoding: 'utf8' })
    }
    assert.ifError(r.error)
    assert.equal(r.status, error ? 1 : 0, r.stderr)
    if (!error) return JSON.parse(r.stdout)
    assert.match(r.stderr, error)
    assert.equal(r.stdout, '')
    assert.deepEqual(disk(mode), before)
  }
  const queue = (args, e, error, mode = 'rehearsal') => run('queue', mode, queueArgs(args, e), e.receipt, error)
  const deliver = (args, e, error, mode = 'rehearsal') => run('deliver', mode,
    [...args, e.id, e.request, e.amount, e.wallet.before, e.wallet.after], e.receipt, error)
  const fund = (args, e, error, mode = 'rehearsal') =>
    run('simulate-funding', mode, [...args, e.amount, e.wallet.before, e.wallet.after], e.receipt, error)
  const result = (args, e, error, mode = 'rehearsal') =>
    run('core-result', mode, resultArgs(args, e), undefined, error)
  const guarded = run('init', 'guarded', [], binding)
  fund(['0', guarded.commitment], events[0], /rehearsal only/, 'guarded')
  result(['0', guarded.commitment], events[3], /rehearsal only/, 'guarded')
  queue(['0', guarded.commitment], events[2], /rehearsal only/, 'guarded')
  deliver(['0', guarded.commitment], events[7], /rehearsal only/, 'guarded')
  run('apply', 'guarded', ['0', guarded.commitment], events[0], /authorization unavailable/)
  const history = [run('init', 'rehearsal', [], binding)]
  const domain = 'minuend/usdc/rehearsal/v2'
  const wrongAccount = '0x' + '2'.repeat(40)
  for (const [i, event] of events.entries()) {
    const [op, available, core, holds] = expected[i]
    assert.equal(event.op, op)
    const args = [String(i), history[i].commitment]
    const reject = (event, error) => run('apply', 'rehearsal', args, event, error)
    if (op === 'simulate_funding') {
      fund(args, { ...event, amount: '0' }, /zero funding/)
      fund(args, { ...event, wallet: { before: '0', after: '0' } }, /unreconciled balance delta/)
    }
    if (op === 'core_result') {
      result(args, { ...event, request: event.request + '0' }, /no matching earlier request/)
      result(args, { ...event, block: '0' + event.block }, /expected canonical block/)
      result(args, { ...event, fee: '1' }, /fee exceeds authorization/)
      const after = String(BigInt(event.core.after) + 1n)
      result(args, { ...event, core: { ...event.core, after } }, /unreconciled balance delta/)
      if (partial) result(args, { ...event, scheduled_tx: null }, /missing scheduled transaction/)
      else result(args, { ...event, scheduled_tx: events[0].receipt.tx }, /unexpected scheduled transaction/)
    }
    if (op === 'reserve') {
      assert.equal(event.permit.recipient, account)
      reject({ ...event, permit: { ...event.permit, recipient: wrongAccount } }, /invalid permit/)
    }
    if (op === 'queue') {
      const receipt = { ...event.receipt, binding: { ...binding, account: wrongAccount } }
      queue(args, { ...event, receipt }, /wrong receipt scope/)
      queue(args, { ...event, request: 'invalid' }, /invalid or duplicate request/)
      const after = String(BigInt(event.wallet.after) + 1n)
      queue(args, { ...event, wallet: { ...event.wallet, after } }, /unreconciled balance delta/)
    }
    if (op === 'deliver') {
      // Neither a scheduled return nor an outstanding refund can be spent.
      // Ask for exactly one micro-USDC more than the wallet has right now.
      const amount = String(BigInt(event.wallet.before) + 1n)
      const block = event.receipt.block
      const permit = { ...events[1].permit, id: 'pending_use', nonce: 3, limit: amount, deadline: block + 1 }
      reject({ op: 'reserve', block, amount, permit }, /insufficient or inconsistent amount/)
      assert.equal(event.id, i === 7 ? 'withdrawal' : 'deposit')
      const receipt = { ...event.receipt, binding: { ...binding, account: wrongAccount } }
      reject({ ...event, receipt }, /wrong receipt scope/)
      reject({ ...event, amount: String(BigInt(event.amount) - 1n) }, /wrong delivery amount/)
      deliver(args, { ...event, receipt }, /wrong receipt scope/)
      deliver(args, { ...event, request: event.request + '0' }, /no matching obligation/)
      deliver(args, { ...event, amount: String(BigInt(event.amount) - 1n) }, /wrong delivery amount/)
      deliver(args, { ...event, amount: '0' + event.amount }, /noncanonical units/)
      deliver(args, { ...event, wallet: { ...event.wallet, after: '0' } }, /unreconciled balance delta/)
      if (i === 8) {
        reject(events[7], /duplicate receipt/)
        deliver(args, events[7], /duplicate receipt/)
      }
    }
    const submit = { simulate_funding: fund, queue, core_result: result, deliver }[op]
    const head = submit ? submit(args, event) : run('apply', 'rehearsal', args, event)
    if (op === 'simulate_funding') fund([String(i + 1), head.commitment], event, /duplicate receipt/)
    if (op === 'queue') queue([String(i + 1), head.commitment], event, /duplicate receipt/)
    const rows = Object.entries({ available, core, deposited: total, fees: '0', lost: '0', paid: '0', ...holds }).sort()
    const root = hash([domain, 0, 6, venue, binding.chain, binding.token, account, binding.epoch, rows])
    assert.deepEqual(head.proof, { ...binding, domain, asset: 0, decimals: 6, rows, root })
    const snapshot = JSON.parse(readFileSync(join(store('rehearsal'), (i + 1) + '.json')))
    assert.deepEqual(snapshot, { version: 2, mode: 'rehearsal', binding, events: events.slice(0, i + 1) })
    assert.equal(head.commitment, hash([domain, snapshot, root]))
    assert.notEqual(head.commitment, history[i].commitment)
    history.push(head)
  }
  // Both commands read the same committed file and must not publish anything.
  const original = disk('rehearsal')
  function status(selected, mode, height, pin, reject = false) {
    const r = spawnSync(process.execPath, ['tools/ua/cli.mjs', 'status', selected, mode, dir, String(height), pin],
      { cwd, encoding: 'utf8', env: { ...process.env, PATH: dirname(bin) + delimiter + process.env.PATH } })
    assert.ifError(r.error)
    assert.equal(r.status, reject ? 1 : 0, r.stderr)
    if (reject) return assert.equal(r.stdout, '')
    return JSON.parse(r.stdout)
  }
  const at = h => [String(h), history[h].commitment]
  const full = cashFlow(venue, dir, at(0), at(events.length))
  assert.deepEqual(full.rows.map(r => r.commitment), history.slice(1).map(h => h.commitment))
  assert.deepEqual(cashFlow(venue, dir, at(3), at(3)).opening, cashFlow(venue, dir, at(0), at(3)).closing)
  assert.equal(full.reportType, 'cash-flow')
  assert.equal(full.schemaVersion, 1)
  assert.equal(full.asset, 'USDC')
  assert.equal(full.decimals, 6)
  assert.equal(full.settlementEligible, false)
  assert.deepEqual(full.rows.map(r => r.op), events.map(e => e.op))
  assert.equal(full.opening.total, '0')
  assert.equal(full.closing.total, total)
  assert.equal(full.change.available, total)
  assert.equal(full.change.returned_total, net)
  assert.equal(full.change.refunded_total, partial ? '300000000' : '0')
  assert.equal(full.rows[1].change.reserved, sent)
  assert.equal(full.rows[2].change.queued_to_core, sent)
  const middle = cashFlow(venue, dir, at(3), at(7))
  assert.equal(middle.opening.queued_to_core, sent)
  assert.equal(middle.closing.pending_return, net)
  assert.equal(middle.closing.pending_refund, partial ? '300000000' : '0')
  assert.equal(middle.change.total, '0')
  assert.deepEqual(middle.rows, full.rows.slice(3, 7))
  for (const [key, opening] of Object.entries(full.opening)) {
    const sum = full.rows.reduce((n, r) => n + BigInt(r.change[key] ?? '0'), BigInt(opening))
    assert.equal(String(sum), full.closing[key])
  }
  assert.throws(() => cashFlow(venue, dir, ['3', history[2].commitment], at(7)))
  assert.deepEqual(disk('rehearsal'), original)
  // Historical snapshots must still reproduce even after all holds have cleared.
  for (const [height, head] of history.entries()) {
    const args = [String(height), head.commitment]
    assert.deepEqual(run('replay', 'rehearsal', args), head)
    const view = status(venue, 'rehearsal', height, head.commitment)
    assert.deepEqual(view, run('status', 'rehearsal', args))
    const holds = activeHolds(venue, dir, view)
    assert.deepEqual(activeHolds(venue, dir, view, at(events.length)), holds)
    if (height === 2 || height === 3) {
      const preview = () => JSON.parse(execFileSync(process.execPath,
        ['tools/ua/cli.mjs', 'status', venue, 'rehearsal', dir, ...args, '--preview', 'deposit'],
        { cwd, env: { ...process.env, PATH: dirname(bin) + delimiter + process.env.PATH }, stdio: 'pipe' }))
      if (height === 2) {
        assert.equal(holds[0].request, null)
        const p = preview()
        assert.deepEqual([p.venue, p.account, p.targetChainId, p.reservationId, p.amountE6, p.commitment],
          [venue, account, binding.chain, 'deposit', sent, head.commitment])
        assert.deepEqual([p.unsigned, p.readOnly, p.executable, p.settlementEligible, p.collateralCredit,
          p.vault, p.deadline, p.association], [true, true, false, false, '0', null, null, 'unlinked'])
      } else assert.throws(preview, /expected an unsent to_core reservation/)
      assert.deepEqual(run('replay', 'rehearsal', args), head)
    }
    if (height === 3) assert.equal(holds[0].request, events[2].request)
    if (height === 7) {
      const back = holds.find(row => row.id === 'withdrawal')
      assert.equal(back.request, events[5].request)
      assert.equal(back.phase_block, String(events[6].block))
    }
    if (height === events.length) assert.deepEqual(holds, [])
    const h = height
    const [, available, core] = expected[h - 1] ?? [null, '0', '0']
    assert.deepEqual(view, {
      ...(height >= 2 ? { transfer_events_v1: events.slice(1, height) } : {}),
      height, previous_commitment: history[h - 1]?.commitment ?? null, mode: 'rehearsal', checkpoint: head,
      wallet_balance: h === 2 ? total : available,
      core_balance: h >= 4 && h <= 6 ? net : '0',
      available, core_available: core,
      reserved: h === 2 ? sent : h === 5 ? net : '0',
      queued_to_core: h === 3 ? sent : '0',
      queued_to_wallet: h === 6 ? net : '0',
      pending_refund: partial && h >= 4 && h < 9 ? '300000000' : '0',
      pending_return: h === 7 ? net : '0',
      refunded_total: h === 9 ? '300000000' : '0',
      returned_total: h >= 8 ? net : '0'
    })
  }
  // Only the external BTC cross scenario is supplied. Cash and holds
  // must come from the independently replayed snapshot at this height.
  for (const h of [3, 7, 8]) {
    const args = [String(h), history[h].commitment]
    const scenario = { venue, account, commitment: args[1], position_e8: partial ? '-1000' : '1000',
      equity_e6: partial ? '-500000' : '9000000', maintenance_e6: '2000000' }
    const report = run('risk', 'rehearsal', args, scenario)
    assert.deepEqual(report.ledger, run('status', 'rehearsal', args))
    assert.equal(report.side, partial ? 'short' : 'long')
    assert.equal(report.verified, false)
    assert.equal(report.cancel_increases, true)
    assert.equal(report.conservative_shortfall_e6, partial ? '2500000' : '2000000')
    assert.equal(report.excess_over_wallet_available_e6, h === 8 ? '0' : partial ? '2500000' : '1000000')
    if (h === 3) {
      for (const change of [{ account: wrongAccount }, { commitment: history[1].commitment },
        { venue: partial ? 'hl' : 'lighter' }, { verified: true }, { equity_e6: '01' },
        { maintenance_e6: '-1' }, { position_e8: '-0' }]) {
        run('risk', 'rehearsal', args, { ...scenario, ...change }, /mismatch|unknown field|units/)
      }
    }
  }
  status(partial ? 'hl' : 'lighter', 'rehearsal', 1, history[1].commitment, true)
  status(venue, 'rehearsal', 1, history[0].commitment, true)
  status(venue, 'guarded', 0, history[0].commitment, true)
  assert.deepEqual(status(venue, 'guarded', 0, guarded.commitment).checkpoint, guarded)
  // Compare the same pinned history with independent, read-only venue reports.
  const evidence = JSON.parse(execFileSync(process.execPath, ['tools/ua/cli.mjs', 'fixture', venue], { cwd }))
  function compare(height, id, report, reject = false) {
    const r = spawnSync(process.execPath, ['tools/ua/cli.mjs', 'match-transfer', venue, 'rehearsal',
      dir, String(height), history[height].commitment], { cwd, encoding: 'utf8',
      input: JSON.stringify({ id, evidence: report }),
      env: { ...process.env, PATH: dirname(bin) + delimiter + process.env.PATH } })
    assert.equal(r.status, reject ? 1 : 0, r.stderr)
    if (reject) return assert.equal(r.stdout, '')
    const out = JSON.parse(r.stdout)
    assert.equal(out.settlementEligible, false)
    assert.equal(out.collateralCredit, '0')
    return out
  }
  const pending = structuredClone(evidence)
  for (const key of ['credit', 'queue', 'debit', 'withdrawal', 'delivery', 'refund']) delete pending[key]
  delete pending.deposit.result
  const queued = compare(3, 'deposit', pending)
  assert.equal(queued.localPhase, 'pending_core')
  assert.equal(queued.executorVerified, false)
  assert.equal(queued.reportState, 'pending_core')
  assert.equal(queued.observed.accepted, null)
  assert.deepEqual(queued.differences, [])
  pending.deposit.logIndex++
  assert.deepEqual(compare(3, 'deposit', pending).differences, ['index'])
  if (partial) {
    evidence.delivery.before = '0'
    evidence.delivery.after = net
    evidence.refund.block = evidence.delivery.block + 1
    evidence.refund.before = net
    evidence.refund.after = total
    const waiting = compare(8, 'deposit', { ...evidence, refund: undefined })
    assert.equal(waiting.reportState, 'pending_delivery')
    assert.equal(waiting.observed.due, '300000000')
    assert.equal(waiting.observed.delivered, null)
    assert.deepEqual(waiting.differences, [])
    const failed = structuredClone(evidence)
    delete failed.delivery
    delete failed.refund
    const { reqId, chainId, genesis, operation, issued, block } = failed.withdrawal.result
    failed.withdrawal.result = { reqId, chainId, genesis, operation, issued, block, status: 2, errorCode: 1 }
    assert.equal(compare(7, 'withdrawal', failed).reportState, 'failed')
  }
  const depositView = compare(events.length, 'deposit', evidence)
  assert.equal(depositView.observed.accepted, net)
  assert.equal(depositView.observed.delivered, partial ? '300000000' : null)
  assert.deepEqual(depositView.differences, [])
  const returned = compare(8, 'withdrawal', evidence)
  assert.deepEqual(returned.differences, [])
  assert.equal(returned.observed.delivered, net)
  compare(8, 'withdrawal', { ...evidence, delivery: { ...evidence.delivery, to: wrongAccount } }, true)
  assert.deepEqual(disk('rehearsal'), original)
  assert.deepEqual(run('replay', 'guarded', ['0', guarded.commitment]), guarded)
  assert.deepEqual(readdirSync(store('guarded')), ['0.json'])

  // Preview uses only cash at the pin. Apply separately and check restart.
  const block = events.at(-1).receipt.block + 1
  const permit = { ...events[1].permit, id: 'risk-reserve', nonce: 3, limit: total, deadline: block + 1 }
  function plan(h, patch = {}, error) {
    const scenario = { venue, account, commitment: history[h].commitment,
      position_e8: '1000', equity_e6: '9000000000', maintenance_e6: sent }
    return run('plan-risk', 'rehearsal', [String(h), scenario.commitment],
      { scenario, block, permit, ...patch }, error)
  }
  assert.equal(plan(0).decision, 'insufficient_cash_review_reduction')
  assert.equal(plan(3).decision, 'wait_for_open_transfer')
  const waiting = plan(7)
  assert.equal(waiting.decision, 'wait_for_delivery_or_reduce')
  assert.equal(waiting.event, null)
  if (partial) assert.equal(plan(8).event, null)
  const h = events.length
  plan(h, { permit: { ...permit, nonce: 1 } }, /invalid permit/)
  plan(h, { permit: { ...permit, action: 'payout' } }, /to_core permit/)
  plan(h, { permit: { ...permit, limit: '1' } }, /invalid permit/)
  run('plan-risk', 'guarded', ['0', guarded.commitment], {}, /rehearsal only/)
  for (const cmd of ['reserve-risk', 'reserve-portfolio']) {
    run(cmd, 'guarded', ['0', guarded.commitment, guarded.commitment], {}, /rehearsal only/)
  }
  run('revoke-through', 'guarded', ['0', guarded.commitment, '1', '1'], {}, /rehearsal only/)
  run('cancel-unsent', 'guarded', ['0', guarded.commitment, 'extra', '--nonce-invalidated', '0', '0'],
    {}, /rehearsal only/)
  run('split-portfolio', 'guarded', ['0', guarded.commitment, 'extra', '--nonce-invalidated', '0', '0'],
    {}, /rehearsal only/)
  const planned = plan(h)
  assert.equal(planned.decision, 'reserve_local_cash')
  assert.equal(planned.published, false)
  assert.deepEqual(planned.event, { op: 'reserve', permit, amount: sent, block })
  assert.deepEqual(disk('rehearsal'), original)
  const applied = run('apply', 'rehearsal', [String(h), history[h].commitment], planned.event)
  assert.equal(applied.commitment, planned.preview_commitment)
  const after = run('status', 'rehearsal', [String(h + 1), applied.commitment])
  assert.equal(after.reserved, sent)
  assert.equal(after.available, free)
  assert.equal(after.wallet_balance, total)
  assert.equal(after.core_balance, '0')
})

test('overview keeps independent pinned venues and rejects incomplete reconciliation', t => {
  const root = mkdtempSync(join(tmpdir(), 'usdc-overview-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const env = { ...process.env, PATH: dirname(bin) + delimiter + process.env.PATH }
  function create(venue, mode, height) {
    const dir = join(root, venue)
    const args = ['tools/ua/cli.mjs', 'journal', venue]
    if (venue === 'lighter') args.push('--refund-last')
    const { binding, events } = JSON.parse(execFileSync(process.execPath, args, { cwd }))
    function run(cmd, args, data) {
      return JSON.parse(execFileSync(bin, ['v2', cmd, mode, dir, ...args], { input: JSON.stringify(data) }))
    }
    let previous = null
    let head = run('init', [], binding)
    const history = []
    for (let h = 0; h <= height; ++h) {
      if (h) {
        previous = head.commitment
        head = run('apply', [String(h - 1), previous], events[h - 1])
      }
      history.push({ dir, mode, height: h, account: binding.account, pin: head.commitment, previous })
    }
    return history
  }
  const hl = create('hl', 'rehearsal', 8)
  const lighter = create('lighter', 'rehearsal', 9)
  const [empty] = create('hl', 'guarded', 0)
  function overview(refs, fail = false, flags = []) {
    const r = spawnSync(process.execPath, ['tools/ua/cli.mjs', 'overview', ...flags],
      { cwd, env, input: JSON.stringify(refs), encoding: 'utf8' })
    assert.ifError(r.error)
    assert.equal(r.status, fail ? 1 : 0, r.stderr)
    if (fail) return assert.equal(r.stdout, '')
    return JSON.parse(r.stdout)
  }
  const files = () => readdirSync(root, { recursive: true, withFileTypes: true })
    .filter(e => e.isFile()).map(e => join(e.parentPath ?? e.path, e.name)).sort().map(f => [f, readFileSync(f)])
  const before = files()
  const refs = { hl: hl[3], lighter: lighter[7] }
  const report = overview(refs)
  assert.equal(report.ownership_verified, false)
  assert.equal(report.shared_margin, false)
  assert.equal(Object.hasOwn(report, 'available'), false)
  assert.deepEqual(report.awaiting_wallet_venues, ['lighter'])
  assert.equal(report.venues.hl.queued_total, '2000000')
  assert.equal(report.venues.hl.available, '1000000')
  assert.equal(report.venues.lighter.awaiting_wallet, '1500000000')
  assert.equal(report.venues.lighter.available, '0')
  for (const [venue, ref] of Object.entries(refs)) {
    const { source, asset, simulation, awaiting_wallet, queued_total, ...status } = report.venues[venue]
    assert.deepEqual(source, { kind: 'local-v2-snapshot', dir: ref.dir })
    assert.equal(asset, 'USDC')
    assert.equal(simulation, true)
    assert.deepEqual(status, JSON.parse(execFileSync(bin,
      ['v2', 'status', ref.mode, ref.dir, String(ref.height), ref.pin])))
  }
  // Both venues use the same local deposit ID, at different phases and amounts.
  const detailed = overview(refs, false, ['--holds'])
  for (const [venue, ref] of Object.entries(refs)) {
    const { active_holds_v1: rows, ...plain } = detailed.venues[venue]
    assert.deepEqual(plain, report.venues[venue])
    const native = JSON.parse(execFileSync(bin,
      ['v2', 'status-holds', ref.mode, ref.dir, String(ref.height), ref.pin]))
    assert.deepEqual(rows, native.active_holds_v1)
  }
  const entries = view => view.active_holds_v1.map(r => [r.id, r.phase, r.amount_e6])
  assert.deepEqual(entries(detailed.venues.hl), [['deposit', 'queued_to_core', '2000000']])
  assert.deepEqual(entries(detailed.venues.lighter), [
    ['deposit', 'pending_refund', '300000000'], ['withdrawal', 'pending_return', '1200000000']
  ])
  assert.equal(detailed.shared_margin, false)
  assert.equal(detailed.ownership_verified, false)
  assert.equal(Object.hasOwn(detailed, 'available'), false)
  const cleared = overview({ hl: empty, lighter: lighter[9] }, false, ['--holds'])
  assert.deepEqual(entries(cleared.venues.hl), [])
  assert.deepEqual(entries(cleared.venues.lighter), [])
  overview({ ...refs, lighter: { ...lighter[7], previous: lighter[5].pin } }, true, ['--holds'])
  overview(refs, true, ['--holds', '--extra'])
  const outbound = overview({ hl: hl[6], lighter: lighter[6] })
  assert.equal(outbound.venues.hl.queued_total, '2000000')
  assert.equal(outbound.venues.hl.queued_to_core, '0')
  assert.equal(outbound.venues.hl.queued_to_wallet, '2000000')
  const mixed = overview({ hl: empty, lighter: lighter[8] })
  assert.equal(mixed.venues.hl.simulation, false)
  assert.equal(mixed.venues.hl.available, '0')
  assert.equal(mixed.venues.lighter.awaiting_wallet, '300000000')
  assert.equal(mixed.venues.lighter.returned_total, '1200000000')
  const done = overview({ hl: hl[8], lighter: lighter[9] })
  assert.deepEqual(done.awaiting_wallet_venues, [])
  assert.equal(done.venues.hl.available, '3000000')
  assert.equal(done.venues.lighter.available, '1500000000')
  overview({ hl: hl[3] }, true)
  overview({ hl: hl[3], lighter: hl[3] }, true)
  for (const patch of [{ pin: hl[3].pin }, { previous: lighter[5].pin }, { height: 8 },
    { account: '0x' + '2'.repeat(40) }, { mode: 'guarded' }, { mode: 'signed' }, { balance: '1' }]) {
    overview({ ...refs, lighter: { ...refs.lighter, ...patch } }, true)
  }
  assert.deepEqual(files(), before)
})

for (const venue of ['hl', 'lighter']) test(venue + ' BTC fills replay without cash settlement', t => {
  const dir = mkdtempSync(join(tmpdir(), 'usdc-fills-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const { binding, events } = JSON.parse(execFileSync(process.execPath,
    ['tools/ua/cli.mjs', 'journal', venue], { cwd }))
  const buy = venue === 'hl'
  const sign = buy ? 1 : -1
  const block = events[0].receipt.block
  const base = { op: 'btc_cross_fill_v1', binding, block, buy, reduce_only: false,
    size_e8: '1000', price_e6: '60000000000', fee_e6: '10', start_e8: '0', fill_id: 'first' }
  function invoke(cmd, mode, args, input, reject = false) {
    const argv = ['v2', cmd, mode, dir, ...args]
    let r
    // Invalid CLI arguments may be rejected before stdin is consumed.
    // Preserve the exact JSON and existing assertions, avoiding an EPIPE race.
    if (input !== undefined && reject) {
      const file = join(dir, 'fill-command-input.json')
      writeFileSync(file, JSON.stringify(input))
      const fd = openSync(file, 'r')
      try {
        r = spawnSync(bin, argv, { stdio: [fd, 'pipe', 'pipe'], encoding: 'utf8' })
      } finally {
        closeSync(fd)
      }
    } else {
      r = spawnSync(bin, argv, { encoding: 'utf8', input: JSON.stringify(input) })
    }
    assert.ifError(r.error)
    assert.equal(r.status, reject ? 1 : 0, r.stderr)
    if (reject) return assert.equal(r.stdout, '')
    return JSON.parse(r.stdout)
  }
  const guarded = invoke('init', 'guarded', [], binding)
  invoke('apply', 'guarded', ['0', guarded.commitment], base, true)
  invoke('record-fill', 'guarded', fillArgs(['0', guarded.commitment], base), binding, true)
  let head = invoke('init', 'rehearsal', [], binding)
  let start = '0'
  for (const [i, qty] of [1000, 500, -400, -1100].entries()) {
    const pin = [String(i), head.commitment]
    const price_e6 = ['60000000000', '61000000000', '62000000001', '63000000000'][i]
    const fill = { ...base, price_e6, start_e8: start, fill_id: 'fill-' + i, buy: qty > 0 ? buy : !buy,
      reduce_only: qty < 0, size_e8: String(Math.abs(qty)) }
    if (i === 1) {
      for (const patch of [{ fill_id: 'fill-0' }, { start_e8: '0' }, { reduce_only: true },
        { buy: !buy, size_e8: '1001', reduce_only: true }, { binding: { ...binding, venue: buy ? 'lighter' : 'hl' } }]) {
        invoke('apply', 'rehearsal', pin, { ...fill, ...patch }, true)
        invoke('record-fill', 'rehearsal', fillArgs(pin, { ...fill, ...patch }), patch.binding ?? binding, true)
      }
      for (const [index, value] of [[2, 'SOL'], [5, 'bid'], [6, 'reduce'], [8, '1.5'], [10, '01']]) {
        const args = fillArgs(pin, fill)
        args[index] = value
        invoke('record-fill', 'rehearsal', args, binding, true)
      }
      invoke('record-fill', 'rehearsal', fillArgs(pin, fill), { trade: fill }, true)
    }
    head = invoke('record-fill', 'rehearsal', fillArgs(pin, fill), binding)
    start = String(Number(start) + sign * qty)
    const args = [String(i + 1), head.commitment]
    const view = invoke('status', 'rehearsal', args)
    // First close matches 400 @ 60000. Final close matches 600 @
    // 60000 and 500 @ 61000. The micro-price tick leaves a signed tail.
    const gross = sign * [0, 0, 8000, 36000][i]
    const fees = (i + 1) * 10
    const tail = String(i < 2 ? 0 : sign * 400)
    const fifo_v1 = { gross_realized_e6: String(gross), gross_remainder_e14: tail,
      net_after_all_fees_e6: String(gross - fees), net_remainder_e14: tail }
    assert.equal(view.wallet_balance, '0')
    assert.equal(view.core_balance, '0')
    assert.equal(Object.fromEntries(head.proof.rows).fees, '0')
    assert.deepEqual(view.btc_cross_v1, { position_e8: start, reported_fees_e6: String(fees), fifo_v1,
      attribution_source: 'local_fifo_replay', fee_source: 'unverified_rehearsal_fills',
      venue_realized_pnl: null, settlement_eligible: false, fill_count: i + 1, settled: false })
    assert.equal(view.available, '0')
    assert.equal(view.core_available, '0')
    assert.deepEqual(invoke('replay', 'rehearsal', args), head)
    assert.equal(Object.fromEntries(head.proof.rows)['btc_cross_v1:position_e8'], start)
    const scenario = { venue, account: binding.account, commitment: head.commitment,
      position_e8: start, equity_e6: '0', maintenance_e6: '100' }
    invoke('risk', 'rehearsal', args, { ...scenario, position_e8: '123' }, true)
    assert.equal(invoke('risk', 'rehearsal', args, scenario).verified, false)
  }
  const file = join(dir, 'usdc-v2', 'rehearsal', '4.json')
  const original = readFileSync(file)
  function compare(reports, reject = false) {
    const r = spawnSync(process.execPath, ['tools/ua/cli.mjs', 'match-fills', venue, 'rehearsal', dir, '4', head.commitment],
      { cwd, encoding: 'utf8', input: JSON.stringify({ account: binding.account, reports }),
        env: { ...process.env, PATH: dirname(bin) + delimiter + process.env.PATH } })
    assert.equal(r.status, reject ? 1 : 0, r.stderr)
    if (reject) return assert.equal(r.stdout, '')
    return JSON.parse(r.stdout)
  }
  function sample(changed) {
    const sz = changed ? '0.00002' : '0.00001'
    const px = changed ? '60001' : '60000'
    const tid = changed ? 43 : 42
    if (!buy) return { market: { symbol: 'BTC', market_type: 'perp', market_id: 1, quote_multiplier: 1,
      supported_size_decimals: 5, supported_price_decimals: 1, supported_quote_decimals: 6 },
      accountIndex: '7', trade: { market_id: 1, type: 'trade', trade_id: tid, ask_account_id: 7,
        bid_account_id: 8, is_maker_ask: true, maker_fee: 10, size: sz, price: px,
        usd_amount: changed ? '1.200020' : '0.600000' } }
    const { account, evidence } = hlDemo()
    const intent = { account, cloid: '0x' + '1'.repeat(32), side: 'B', limitPx: px, origSz: sz, reduceOnly: false }
    const state = time => ({ time, crossMarginSummary: { accountValue: '1' }, crossMaintenanceMarginUsed: '0',
      assetPositions: time === 5 ? [] : [{ position: { coin: 'BTC', szi: sz, leverage: { type: 'cross' } } }] })
    const readyBlock = Number(evidence.checkpoint.number)
    return { intent, evidence: { ...evidence, readyBlock, queueBlock: readyBlock + 1, before: state(5), after: state(15),
      orderStatus: { status: 'order', order: { status: 'filled', order: { ...intent, coin: 'BTC',
        orderType: 'Limit', oid: 9, timestamp: 10, sz: '0' } } },
      fills: [{ tid, oid: 9, time: 11, coin: 'BTC', side: 'B', startPosition: '0', px, sz,
        feeToken: 'USDC', fee: changed ? '0.000011' : '0.000010' }] } }
  }
  const first = { fillId: 'fill-0', tid: 42, order: sample(false) }
  const other = { fillId: 'absent', tid: 43, order: sample(true) }
  const result = compare([first, other])
  assert.equal(result.localPositionE8, '0')
  assert.equal(result.settlementEligible, false)
  assert.deepEqual(result.rows.map(r => r.status),
    ['matched_comparable', 'missing_local', 'missing_report', 'missing_report', 'missing_report'])
  if (!buy) assert.ok(result.rows[0].unverified.includes('feeUnit'))
  const diff = compare([{ ...other, fillId: first.fillId }]).rows[0]
  assert.equal(diff.status, 'different')
  assert.deepEqual(Object.keys(diff.differences), ['sizeBtcE8', 'priceUsdE6', ...(buy ? ['feeUsdcE6'] : [])])
  compare([first, { ...first, fillId: 'fill-1' }], true)
  assert.deepEqual(readFileSync(file), original)
  assert.deepEqual(invoke('replay', 'rehearsal', ['4', head.commitment]), head)
  assert.equal(start, '0')
})

for (const venue of ['hl', 'lighter']) test(venue + ' funded trade, risk hold, close and return share one history', t => {
  const dir = mkdtempSync(join(tmpdir(), 'linked-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const { binding, events } = JSON.parse(execFileSync(process.execPath, ['tools/ua/cli.mjs', 'journal', venue], { cwd }))
  const call = (cmd, args, input) => JSON.parse(execFileSync(bin, ['v2', cmd, 'rehearsal', dir, ...args],
    { input: JSON.stringify(input), stdio: ['pipe', 'pipe', 'pipe'] }))
  let head = call('init', [], binding), height = 0
  const pin = () => [String(height), head.commitment]
  function apply(event) {
    head = event.op === 'btc_cross_fill_v1'
      ? call('record-fill', fillArgs(pin(), event), event.binding)
      : call('apply', pin(), event)
    height++
    assert.deepEqual(call('replay', pin()), head)
    return call('status', pin())
  }
  const exit = events.findIndex(e => e.op === 'reserve' && e.id === undefined && e.permit.id === 'withdrawal')
  for (const e of events.slice(0, exit)) apply(e)
  const block = events[exit].block
  const buy = venue === 'hl'
  const open = { op: 'btc_cross_fill_v1', binding, block, buy, reduce_only: false, fill_id: 'open',
    start_e8: '0', size_e8: '1000', price_e6: '60000000000', fee_e6: '10' }
  const before = apply(open)
  const scenario = { venue, account: binding.account, position_e8: buy ? '1000' : '-1000',
    commitment: head.commitment, equity_e6: '0', maintenance_e6: '500000' }
  const permit = { ...events[1].permit, id: 'extra', nonce: 2, deadline: block + 1 }
  const plan = call('plan-risk', pin(), { scenario, permit, block })
  assert.deepEqual(plan.risk, call('risk', pin(), scenario))
  assert.deepEqual(plan.event.scenario, scenario)
  assert.throws(() => call('apply', pin(), { ...plan.event, amount: '1' }))
  const original = pin()
  const reserve = (preview, input) => call('reserve-risk', [...original, preview], input)
  const request = { scenario, permit, block }
  assert.throws(() => reserve(head.commitment, request), /reservation preview mismatch/)
  assert.throws(() => reserve(plan.preview_commitment,
    { ...request, scenario: { ...scenario, maintenance_e6: '0', equity_e6: '0' } }), /no local reservation/)
  assert.deepEqual(call('status', original), before)
  head = reserve(plan.preview_commitment, request)
  height++
  assert.deepEqual(call('replay', pin()), head)
  const held = call('status', pin())
  assert.throws(() => reserve(plan.preview_commitment, request))
  const holdPin = pin()
  assert.equal(held.reserved, '500000')
  assert.equal(head.commitment, plan.preview_commitment)
  assert.equal(BigInt(held.available), BigInt(before.available) - 500000n)
  // Both legs compete for the same remaining wallet after the BTC hold.
  const cash = BigInt(held.available)
  const markets = [
    { market: 'BTC', position_e8: scenario.position_e8, maintenance_e6: String(cash - 100n) },
    { market: 'ETH', position_e8: '-1234', maintenance_e6: '300' }
  ]
  const portfolio = { venue, account: binding.account, commitment: head.commitment, markets, equity_e6: '9999999999' }
  const risk = patch => call('portfolio-risk', pin(), { ...portfolio, ...patch })
  const report = risk({})
  assert.deepEqual(report.ledger, held)
  assert.deepEqual(report.markets.map(m => m.allocated_e6), [String(cash - 100n), '100'])
  assert.deepEqual(report.markets.map(m => m.position_from_replay), [true, false])
  assert.equal(report.excess_over_wallet_available_e6, '200')
  assert.equal(report.unallocated_e6, '0')
  const stress = risk({ equity_e6: '-50' })
  assert.equal(stress.excess_over_wallet_available_e6, '250')
  assert.equal(stress.markets[1].allocated_e6, '50')
  for (const patch of [{ venue: buy ? 'lighter' : 'hl' }, { markets: markets.slice(1) },
    { markets: [...markets, markets[0]] }, { markets: [{ ...markets[0], position_e8: '0' }] }]) {
    assert.throws(() => risk(patch))
  }
  assert.deepEqual(call('replay', pin()), head)
  const closed = apply({ ...open, buy: !buy, start_e8: scenario.position_e8, reduce_only: true,
    fill_id: 'close', price_e6: '61000000000' })
  assert.equal(closed.btc_cross_v1.fifo_v1.gross_realized_e6, buy ? '10000' : '-10000')
  assert.equal(closed.reserved, held.reserved)
  const wallet = closed.wallet_balance
  const receipt = { binding, tx: '0x' + '9'.repeat(64), index: 0, block }
  const cancel = (after = wallet, flag = '--nonce-invalidated') =>
    call('cancel-unsent', [...pin(), 'extra', flag, wallet, after], receipt)
  assert.throws(() => cancel(), /late dispatch not excluded/)
  head = call('revoke-through', [...pin(), String(permit.nonce), String(block)])
  height++
  assert.deepEqual(call('replay', pin()), head)
  const revoked = call('status', pin())
  assert.equal(revoked.reserved, held.reserved)
  assert.equal(revoked.available, held.available)
  assert.equal(revoked.unsent_risk_hold.revoked, true)
  assert.throws(() => cancel(wallet, '--unconfirmed'), /confirm simulated invalidation/)
  assert.throws(() => cancel('0'), /unreconciled balance delta/)
  assert.deepEqual(call('status', pin()), revoked)
  head = cancel()
  height++
  assert.deepEqual(call('replay', pin()), head)
  const released = call('status', pin())
  assert.equal(released.available, before.available)
  assert.equal(released.reserved, '0')
  assert.equal(released.wallet_balance, wallet)
  assert.equal(released.core_balance, closed.core_balance)
  assert.equal(released.unsent_risk_hold, undefined)
  assert.throws(() => cancel(), /duplicate receipt/)
  events[exit].permit.nonce = 3
  let final
  for (const e of events.slice(exit)) final = apply(e)
  assert.equal(final.available, events[0].amount)
  assert.equal(final.core_balance, '0')
  assert.equal(final.btc_cross_v1.position_e8, '0')
  const statement = cashFlow(venue, dir, holdPin, pin())
  assert.deepEqual(statement.unsettled.map(r => [r.fillId, r.reportedFeeE6]), [['close', '10']])
  assert.equal(statement.change.fees, '0')
  assert.equal(statement.change.reserved, '-500000')
  assert.equal(statement.closing.available, final.available)
  assert.equal(statement.change.total, '0')
  assert.deepEqual(call('replay', pin()), head)
  assert.equal(final.btc_cross_v1.settled, false)
  assert.deepEqual(call('status', holdPin), held)
})

test('lighter splits withdrawals while a refund and a fill-linked hold coexist', t => {
  const dir = mkdtempSync(join(tmpdir(), 'split-return-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const { binding, events } = JSON.parse(execFileSync(process.execPath,
    ['tools/ua/cli.mjs', 'journal', 'lighter', '--refund-last'], { cwd }))
  const call = (cmd, args, data) => JSON.parse(execFileSync(bin, ['v2', cmd, 'rehearsal', dir, ...args],
    { input: JSON.stringify(data) }))
  let head = call('init', [], binding)
  let height = 0
  const pin = () => [String(height), head.commitment]
  function apply(event) {
    head = event.op === 'deliver'
      ? call('deliver', [...pin(), event.id, event.request, event.amount, event.wallet.before, event.wallet.after], event.receipt)
      : call('apply', pin(), event)
    height++
    assert.deepEqual(call('replay', pin()), head)
    const view = call('status', pin())
    // Wallet custody already contains unsent holds. A queued withdrawal
    // stays in Core custody until its distinct Core result.
    const custody = ['wallet_balance', 'core_balance', 'queued_to_core', 'pending_refund', 'pending_return']
    assert.equal(custody.reduce((n, key) => n + BigInt(view[key]), 0n), 1500000000n)
    return view
  }
  for (const event of events.slice(0, 4)) apply(event)
  const fill = { op: 'btc_cross_fill_v1', binding, block: 11, fill_id: 'short', buy: false,
    reduce_only: false, start_e8: '0', size_e8: '1000', price_e6: '60000000000', fee_e6: '10' }
  apply(fill)
  apply({ ...fill, fill_id: 'trim', buy: true, reduce_only: true, start_e8: '-1000',
    size_e8: '400', price_e6: '59000000000' })
  const [withdraw, queue, result, deliver, refund] = events.slice(4)
  const first = '700000000', rest = '500000000'
  apply({ ...withdraw, amount: first })
  apply(queue)
  const due = apply({ ...result, accepted: first, core: { before: result.core.before, after: rest } })
  assert.deepEqual(activeHolds('lighter', dir, due).map(r => [r.id, r.phase, r.amount_e6]), [
    ['deposit', 'pending_refund', '300000000'], ['withdrawal', 'pending_return', first]])
  assert.equal(due.pending_return, first)
  assert.equal(due.pending_refund, '300000000')
  assert.equal(due.available, '0')
  const received = apply({ ...deliver, amount: first, wallet: { before: '0', after: first } })
  assert.equal(received.available, first)
  assert.equal(received.core_available, rest)
  assert.equal(received.returned_total, first)
  assert.equal(received.btc_cross_v1.fifo_v1.gross_realized_e6, '4000')
  assert.equal(received.btc_cross_v1.reported_fees_e6, '20')
  assert.equal(received.btc_cross_v1.venue_realized_pnl, null)
  const permit = { ...events[1].permit, id: 'cash', nonce: 3, deadline: 16 }
  const scenario = { venue: 'lighter', account: binding.account, commitment: head.commitment,
    position_e8: '-600', equity_e6: '5000000000', maintenance_e6: first }
  const wait = call('plan-risk', pin(), { permit, block: 15,
    scenario: { ...scenario, maintenance_e6: '700000001' } })
  assert.equal(wait.decision, 'wait_for_delivery_or_reduce')
  assert.equal(wait.event, null)
  assert.equal(wait.risk.excess_over_wallet_available_e6, '1')
  const plan = call('plan-risk', pin(), { permit, block: 15, scenario })
  const held = apply(plan.event)
  const heldPin = pin()
  assert.equal(head.commitment, plan.preview_commitment)
  assert.equal(held.available, '0')
  assert.equal(held.pending_refund, '300000000')
  assert.deepEqual(held.unsent_risk_hold, { id: 'cash', amount_e6: first, reserved_at_height: height,
    scenario_at_reservation: scenario, position_matches: true, revoked: false, expired_at_observed_block: false })
  const refunded = apply({ ...refund, wallet: { before: first, after: '1000000000' } })
  assert.equal(refunded.reserved, first)
  assert.equal(refunded.available, '300000000')
  assert.equal(refunded.pending_refund, '0')
  const flat = apply({ ...fill, block: 17, fill_id: 'flat', buy: true, reduce_only: true,
    start_e8: '-600', size_e8: '600' })
  assert.equal(flat.unsent_risk_hold.position_matches, false)
  assert.equal(flat.unsent_risk_hold.expired_at_observed_block, true)
  const revoked = apply({ op: 'revoke_through', nonce: 3, block: 17 })
  assert.equal(revoked.unsent_risk_hold.revoked, true)
  assert.equal(revoked.reserved, first)
  const receipt = (digit, block) => ({ binding, tx: '0x' + digit.repeat(64), index: 0, block })
  const wallet = { before: '1000000000', after: '1000000000' }
  const released = apply({ op: 'cancel_unsent', id: 'cash', nonce_invalidated: true, receipt: receipt('6', 17), wallet })
  assert.equal(activeHolds('lighter', dir, revoked)[0].id, 'cash')
  assert.deepEqual(activeHolds('lighter', dir, released), [])
  assert.equal(released.unsent_risk_hold, undefined)
  assert.equal(released.available, wallet.after)
  const id = 'remainder', request = '23'
  apply({ ...withdraw, block: 18, amount: rest, permit: { ...withdraw.permit, id, nonce: 4, deadline: 20 } })
  apply({ ...queue, id, request, receipt: receipt('7', 19), wallet })
  apply({ ...result, id, request, block: 20, accepted: rest, core: { before: rest, after: '0' },
    scheduled_tx: receipt('8', 21).tx })
  const final = apply({ ...deliver, id, request, amount: rest, receipt: receipt('8', 21),
    wallet: { before: wallet.after, after: '1500000000' } })
  assert.equal(final.available, '1500000000')
  assert.equal(final.returned_total, '1200000000')
  assert.equal(final.refunded_total, '300000000')
  assert.equal(final.btc_cross_v1.settled, false)
  assert.deepEqual(call('status', heldPin), held)
})

for (const venue of ['hl', 'lighter']) test(venue + ' independent BTC and ETH books survive native replay', t => {
  const dir = mkdtempSync(join(tmpdir(), 'dual-book-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const { binding, events } = JSON.parse(execFileSync(process.execPath, ['tools/ua/cli.mjs', 'journal', venue], { cwd }))
  const call = (cmd, pin, data) => JSON.parse(execFileSync(bin, ['v2', cmd, 'rehearsal', dir, ...pin],
    { input: JSON.stringify(data), stdio: ['pipe', 'pipe', 'pipe'] }))
  const genesis = call('init', [], binding)
  const btc = { op: 'btc_cross_fill_v1', binding, block: events[0].receipt.block, fill_id: 'btc',
    buy: true, reduce_only: false, start_e8: '0', size_e8: '1000', price_e6: '60000000000', fee_e6: '7' }
  const first = call('record-fill', fillArgs(['0', genesis.commitment], btc), binding)
  const oldPin = ['1', first.commitment]
  const old = call('status', oldPin)
  assert.equal(old.eth_cross_v1, undefined)
  const eth = { ...btc, op: 'eth_cross_fill_v1', buy: false, fill_id: 'eth',
    size_e8: '20000', price_e6: '3000000000', fee_e6: '11' }
  const both = call('record-fill', fillArgs(oldPin, eth), binding)
  const mixed = call('status', ['2', both.commitment])
  assert.deepEqual(mixed.btc_fills_v1, [btc])
  assert.deepEqual(mixed.eth_fills_v1, [eth])
  assert.equal(mixed.available, old.available)
  assert.equal(mixed.wallet_balance, old.wallet_balance)
  const pin = ['2', both.commitment]
  assert.deepEqual(call('replay', pin), both)
  const markets = [{ market: 'BTC', position_e8: '1000', maintenance_e6: '50' },
    { market: 'ETH', position_e8: '-20000', maintenance_e6: '30' }]
  const input = { commitment: pin[1], account: binding.account, venue, equity_e6: '500', markets }
  const risk = call('portfolio-risk', pin, input)
  assert.deepEqual(risk.markets.map(x => x.position_from_replay), [true, true])
  assert.equal(risk.excess_over_wallet_available_e6, '80')
  assert.throws(() => call('portfolio-risk', pin, { ...input, markets: markets.slice(0, 1) }))
  // Same venue trade ID and timestamp, different markets. No live accounts.
  function sample(coin, changed = false) {
    const isEth = coin === 'ETH'
    const sz = isEth ? (changed ? '0.0003' : '0.0002') : '0.00001'
    const px = isEth ? (changed ? '3000.01' : '3000') : '60000'
    const fillId = coin.toLowerCase()
    if (venue === 'lighter') {
      const market_id = isEth ? 0 : 1
      const market = { market_id, symbol: coin, market_type: 'perp', quote_multiplier: 1,
        supported_size_decimals: isEth ? 4 : 5, supported_price_decimals: isEth ? 2 : 1,
        supported_quote_decimals: 6 }
      const trade = { market_id, type: 'trade', trade_id: 42, ask_account_id: isEth ? 7 : 8,
        bid_account_id: isEth ? 8 : 7, is_maker_ask: true, maker_fee: 22,
        size: sz, price: px, usd_amount: changed ? '0.900003' : '0.600000' }
      return { fillId, order: { market, trade, accountIndex: '7' } }
    }
    const { account, evidence } = hlDemo()
    const intent = { account, coin, cloid: '0x' + (isEth ? '2' : '1').repeat(32), side: isEth ? 'A' : 'B',
      limitPx: px, origSz: sz, reduceOnly: false }
    const pos = (coin, szi) => ({ position: { coin, szi, leverage: { type: 'cross' } } })
    const state = time => ({ time, crossMarginSummary: { accountValue: '1' }, crossMaintenanceMarginUsed: '0',
      assetPositions: [...(isEth ? [pos('BTC', '0.00001')] : []), ...(time === 15 ? [pos(coin, isEth ? '-' + sz : sz)] : [])] })
    const readyBlock = Number(evidence.checkpoint.number)
    const oid = isEth ? 11 : 10
    return { fillId, tid: 42, order: { intent, evidence: { ...evidence, readyBlock, queueBlock: readyBlock + 1,
      before: state(5), after: state(15), orderStatus: { status: 'order', order: { status: 'filled',
        order: { ...intent, coin, orderType: 'Limit', oid, timestamp: 10, sz: '0' } } },
      fills: [{ tid: 42, oid, time: 11, coin, side: intent.side, startPosition: '0', px, sz,
        feeToken: 'USDC', fee: isEth ? (changed ? '0.000012' : '0.000011') : '0.000007' }] } } }
  }
  const compare = reports => JSON.parse(execFileSync(process.execPath,
    ['tools/ua/cli.mjs', 'match-fills', venue, 'rehearsal', dir, ...pin],
    { cwd, input: JSON.stringify({ account: binding.account, reports }), stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, PATH: dirname(bin) + delimiter + process.env.PATH } }))
  const file = join(dir, 'usdc-v2', 'rehearsal', '2.json')
  const original = readFileSync(file)
  const funding = data => JSON.parse(execFileSync(process.execPath,
    ['tools/ua/cli.mjs', 'match-funding', venue, 'rehearsal', dir, ...pin],
    { cwd, input: JSON.stringify(data), stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, PATH: dirname(bin) + delimiter + process.env.PATH } }))
  const scope = venue === 'hl' ? { user: binding.account } : { accountIndex: '7' }
  const reports = ['BTC', 'ETH'].map((coin, i) => venue === 'hl'
    ? { time: 1681222254710, hash: '0x' + 'a'.repeat(64), delta: { type: 'funding', coin,
        fundingRate: '0.0000417', szi: i ? '0.0002' : '0.00001', usdc: i ? '0.0000001' : ' -0.000003' } }
    : { timestamp: 123, funding_id: 12, market_id: 1 - i, position_side: 'long',
        position_size: i ? '0.0002' : '0.00001', change: '-3', discount: '0', rate: '0.01' })
  const request = { account: binding.account, ...scope, reports }
  const result = funding(request)
  assert.deepEqual(result.rows.map(x => x.sideMatchesSnapshot), [true, false])
  assert.deepEqual(result.rows.map(x => x.sizeMatchesSnapshot), venue === 'hl' ? [true, false] : [null, null])
  assert.deepEqual(result.rows.map(x => x.report.reportedUsdcE6), [venue === 'hl' ? '-3' : null, null])
  if (venue === 'lighter') assert.equal(result.rows[0].report.changeRaw, '-3')
  assert.equal(result.localFundingUsdcE6, null)
  assert.equal(result.collateralCredit, '0')
  assert.equal(result.settlementEligible, false)
  assert.throws(() => funding({ ...request, reports: [...reports, reports[0]] }))
  assert.throws(() => funding({ ...request, account: 'wrong' }))
  assert.throws(() => funding({ ...request, reports: [{ fundingRate: '0.01' }] }))
  assert.deepEqual(call('portfolio-risk', pin, input), risk)
  const matched = compare([sample('BTC'), sample('ETH')])
  assert.deepEqual(matched.localPositionsE8, { BTC: '1000', ETH: '-20000' })
  assert.deepEqual(matched.rows.map(r => [r.market, r.status]), [['BTC', 'matched_comparable'], ['ETH', 'matched_comparable']])
  assert.equal(matched.rows[1].report.sizeEthE8, '20000')
  assert.equal(matched.settlementEligible, false)
  const missing = compare([{ ...sample('ETH'), fillId: 'unknown' }])
  assert.deepEqual(missing.rows.map(r => [r.market, r.status]),
    [['ETH', 'missing_local'], ['BTC', 'missing_report'], ['ETH', 'missing_report']])
  const differences = compare([sample('ETH', true)]).rows[0].differences
  assert.deepEqual(Object.keys(differences), ['sizeEthE8', 'priceUsdE6', ...(venue === 'hl' ? ['feeUsdcE6'] : [])])
  assert.throws(() => compare([{ ...sample('BTC'), fillId: 'eth' }]))
  assert.throws(() => compare([sample('ETH'), { ...sample('ETH'), fillId: 'other' }]))
  const wrong = sample('ETH')
  if (venue === 'hl') wrong.order.evidence.fills[0].coin = 'BTC'
  else wrong.order.trade.market_id = 1
  assert.throws(() => compare([wrong]))
  assert.deepEqual(readFileSync(file), original)
  assert.deepEqual(call('replay', pin), both)
  const trim = { ...eth, fill_id: 'trim', start_e8: '-20000', size_e8: '10000',
    price_e6: '2900000000', buy: true, reduce_only: true }
  assert.throws(() => call('apply', pin, { ...trim, start_e8: '1000' }))
  const next = call('apply', pin, trim)
  const final = call('status', ['3', next.commitment])
  assert.deepEqual(final.btc_cross_v1, old.btc_cross_v1)
  assert.deepEqual(final.eth_fills_v1, [eth, trim])
  assert.equal(final.eth_cross_v1.position_e8, '-10000')
  assert.equal(final.eth_cross_v1.reported_fees_e6, '22')
  assert.equal(final.eth_cross_v1.fifo_v1.gross_realized_e6, '10000')
  const statement = overrides => JSON.parse(execFileSync(process.execPath,
    ['tools/ua/cli.mjs', 'pnl', venue, 'rehearsal', dir, '3', next.commitment],
    { cwd, stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env, PATH: dirname(bin) + delimiter + process.env.PATH },
      input: JSON.stringify({ account: binding.account, ...scope, fills: [sample('BTC'), sample('ETH')],
        funding: reports, checkpoints: [first, both].map((h, i) => ({ height: i + 1, commitment: h.commitment })),
        ...overrides }) }))
  const summary = statement({})
  assert.equal(summary.reportType, 'pnl')
  assert.equal(summary.schemaVersion, 1)
  assert.equal(summary.asset, 'USDC')
  assert.equal(summary.decimals, 6)
  const { BTC, ETH } = summary.markets
  assert.deepEqual(ETH.local, final.eth_cross_v1)
  assert.equal(ETH.local.fifo_v1.net_after_all_fees_e6, '9978')
  assert.equal(ETH.fills.missingReport, 1)
  assert.equal(ETH.fills.pairedLocalFeesE6, venue === 'hl' ? '11' : null)
  assert.equal(ETH.fills.unknownFee, venue === 'hl' ? 0 : 1)
  assert.equal(ETH.funding.unknownAmount, 1)
  assert.equal(ETH.funding.reportedSubtotalE6, null)
  assert.equal(BTC.funding.reportedSubtotalE6, venue === 'hl' ? '-3' : null)
  assert.equal(BTC.funding.references[0].height, 1)
  assert.equal(ETH.funding.references[0].height, 2)
  assert.equal(summary.settlementEligible, false)
  assert.equal(summary.collateralCredit, '0')
  if (venue === 'lighter') assert.throws(() => statement({ accountIndex: '8' }))
  else {
    const changed = sample('BTC')
    changed.order.evidence.fills[0].fee = '0.000009'
    const other = statement({ fills: [changed, sample('ETH', true)] })
    assert.equal(other.markets.BTC.fills.reportedMinusLocalE6, '2')
    assert.equal(other.markets.ETH.fills.comparable, 0)
  }
  assert.deepEqual(call('status', ['3', next.commitment]), final)
  assert.equal(final.available, '0')
  assert.deepEqual(call('status', oldPin), old)
})

for (const venue of ['hl', 'lighter']) test(venue + ' one persisted portfolio hold across BTC and ETH', t => {
  const dir = mkdtempSync(join(tmpdir(), 'portfolio-hold-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const { binding, events } = JSON.parse(execFileSync(process.execPath, ['tools/ua/cli.mjs', 'journal', venue], { cwd }))
  const call = (cmd, pin, data) => JSON.parse(execFileSync(bin, ['v2', cmd, 'rehearsal', dir, ...pin],
    { input: JSON.stringify(data), stdio: ['pipe', 'pipe', 'pipe'] }))
  const block = events[0].receipt.block
  const start = call('init', [], binding)
  const funding = call('apply', ['0', start.commitment], events[0])
  const btc = { op: 'btc_cross_fill_v1', binding, block, fill_id: 'btc', buy: true, reduce_only: false,
    start_e8: '0', size_e8: '1000', price_e6: '60000000000', fee_e6: '5' }
  const first = call('record-fill', fillArgs(['1', funding.commitment], btc), binding)
  const eth = { ...btc, op: 'eth_cross_fill_v1', fill_id: 'eth', buy: false, price_e6: '3000000000' }
  const both = call('record-fill', fillArgs(['2', first.commitment], eth), binding)
  const pin = ['3', both.commitment]
  const before = call('status', pin)
  const scenario = { venue, account: binding.account, commitment: pin[1],
    equity_e6: venue === 'hl' ? '500000000' : '-100000', markets: [
      { market: 'ETH', position_e8: '-1000', maintenance_e6: '2000000' },
      { market: 'BTC', position_e8: '1000', maintenance_e6: '1500000' }
    ] }
  const permit = { ...events[1].permit, id: 'portfolio', limit: before.available }
  const request = { scenario, permit, block }
  const plan = call('plan-portfolio', pin, request)
  assert.equal(plan.published, false)
  assert.deepEqual(call('status', pin), before)
  const { event } = plan
  const expected = venue === 'hl' ? '3000000' : '3600000'
  assert.equal(event.op, 'portfolio_reserve_v1')
  assert.deepEqual(event.allocation, { total: expected, deficit: venue === 'hl' ? '0' : '100000',
    by_priority: ['2000000', venue === 'hl' ? '1000000' : '1500000'] })
  const apply = e => call('apply', pin, e)
  assert.throws(() => apply({ ...event, allocation: { ...event.allocation, total: '1' } }))
  assert.throws(() => apply({ ...event, allocation: { ...event.allocation,
    by_priority: [...event.allocation.by_priority].reverse() } }))
  for (const patch of [{ markets: scenario.markets.slice(1) }, { venue: venue === 'hl' ? 'lighter' : 'hl' },
    { commitment: first.commitment }, { markets: [...scenario.markets, { ...scenario.markets[0], market: 'SOL' }] }]) {
    assert.throws(() => apply({ ...event, scenario: { ...scenario, ...patch } }))
  }
  const reserve = data => call('reserve-portfolio', [...pin, plan.preview_commitment], data)
  assert.throws(() => reserve({ ...request, scenario: { ...scenario,
    markets: [...scenario.markets].reverse() } }), /reservation preview mismatch/)
  assert.deepEqual(call('status', pin), before)
  const head = reserve(request)
  assert.equal(head.commitment, plan.preview_commitment)
  const held = ['4', head.commitment]
  const view = call('status', held)
  assert.equal(view.reserved, expected)
  assert.equal(BigInt(view.available) + BigInt(view.reserved), BigInt(before.available))
  assert.equal(view.wallet_balance, before.wallet_balance)
  assert.deepEqual(view.transfer_events_v1.at(-1), event)
  assert.throws(() => call('apply', held, event))
  assert.throws(() => call('plan-portfolio', held, { ...request, scenario: { ...scenario, commitment: held[1] },
    permit: { ...permit, nonce: 2, id: 'again' } }))
  assert.deepEqual(call('replay', held), head)
  assert.deepEqual(call('status', held), view)
  assert.deepEqual(call('replay', pin), both)

  // Replace the revoked parent atomically. Only the ETH slice is sent.
  let cursor = held
  let current = view
  function advance(op) {
    const next = op.op === 'queue'
      ? call('queue', queueArgs(cursor, op), op.receipt)
      : op.op === 'core_result' ? call('core-result', resultArgs(cursor, op))
        : call('apply', cursor, op)
    cursor = [String(Number(cursor[0]) + 1), next.commitment]
    assert.deepEqual(call('replay', cursor), next)
    current = call('status', cursor)
    return current
  }
  const reject = op => assert.throws(() => call('apply', cursor, op))
  const lighter = venue === 'lighter'
  const receipt = (digit, height) => ({ binding, block: height, tx: '0x' + digit.repeat(64), index: 0 })
  const wallet = amount => ({ before: amount, after: amount })
  const total = before.available
  const legs = (lighter ? ['account_deficit', 'ETH', 'BTC'] : ['ETH', 'BTC']).map((purpose, i) => ({
    purpose, permit: { ...permit, nonce: i + 2, deadline: block + 10, id: purpose.toLowerCase(),
      limit: purpose === 'account_deficit' ? '100000' : purpose === 'ETH' ? '2000000' : event.allocation.by_priority[1] }
  }))
  const split = { op: 'portfolio_split_v1', id: permit.id, legs, receipt: receipt('8', block),
    nonce_invalidated: true, wallet: wallet(total) }
  const input = { receipt: split.receipt, legs }
  const splitViaCli = (data, flag = '--nonce-invalidated', after = total) =>
    call('split-portfolio', [...cursor, permit.id, flag, total, after], data)
  assert.throws(() => splitViaCli(input))
  reject(split)
  assert.equal(advance({ op: 'revoke_through', nonce: 1, block }).reserved, expected)
  reject({ ...split, legs: legs.slice(0, -1) })
  reject({ ...split, legs: [...legs].reverse() })
  reject({ ...split, legs: [...legs, legs[0]] })
  const changed = structuredClone(split)
  changed.legs.at(-1).permit.limit = '1'
  reject(changed)
  assert.throws(() => splitViaCli(input, '--unknown'), /confirm simulated invalidation/)
  assert.throws(() => splitViaCli(input, '--nonce-invalidated', '0'))
  assert.throws(() => splitViaCli({ ...input, legs: changed.legs }))
  assert.throws(() => splitViaCli(split), /unknown field/)
  assert.deepEqual(call('status', cursor), current)
  const splitHead = splitViaCli(input)
  cursor = [String(Number(cursor[0]) + 1), splitHead.commitment]
  assert.deepEqual(call('replay', cursor), splitHead)
  const divided = call('status', cursor)
  assert.deepEqual(divided.transfer_events_v1.at(-1), split)
  assert.throws(() => splitViaCli(input))
  assert.equal(divided.available, view.available)
  assert.equal(divided.reserved, expected)
  assert.equal(Object.fromEntries(divided.checkpoint.proof.rows)['locked:eth'], '2000000')
  reject(split)
  const evidence = lighter ? lighterDemo(binding.account, 2000000n).evidence : hlDemo().evidence
  for (const key of ['credit', 'queue', 'debit', 'withdrawal', 'delivery', 'refund']) delete evidence[key]
  delete evidence.deposit.result
  const tx = { ...receipt('a', block + 1), tx: evidence.deposit.txHash, index: evidence.deposit.logIndex }
  const req = lighter ? evidence.deposit.reqId : tx.tx.slice(2)
  const left = String(BigInt(total) - 2000000n)
  const queue = { op: 'queue', id: 'eth', receipt: tx, request: req, wallet: { before: total, after: left } }
  reject({ ...queue, id: permit.id })
  assert.equal(advance(queue).queued_to_core, '2000000')
  assert.equal(current.reserved, String(BigInt(expected) - 2000000n))
  if (lighter) Object.assign(evidence.deposit, { before: total, after: left })
  const match = id => JSON.parse(execFileSync(process.execPath,
    ['tools/ua/cli.mjs', 'match-transfer', venue, 'rehearsal', dir, ...cursor],
    { cwd, input: JSON.stringify({ id, evidence }), stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, PATH: dirname(bin) + delimiter + process.env.PATH } }))
  const compared = match('eth')
  assert.deepEqual(compared.differences, [])
  assert.equal(compared.localPurpose, 'ETH')
  assert.equal(compared.portfolioId, permit.id)
  assert.throws(() => match(permit.id))
  const revoke = call('revoke-through', [...cursor, String(legs.at(-1).permit.nonce), String(block + 1)])
  cursor = [String(Number(cursor[0]) + 1), revoke.commitment]
  assert.deepEqual(call('replay', cursor), revoke)
  const cancel = { op: 'cancel_unsent', id: 'btc', nonce_invalidated: true,
    receipt: receipt('7', block + 1), wallet: wallet(left) }
  const cancelLeg = id => call('cancel-unsent', [...cursor, id, '--nonce-invalidated', left, left], cancel.receipt)
  assert.throws(() => cancelLeg('eth'), /late dispatch not excluded/)
  const released = cancelLeg('btc')
  cursor = [String(Number(cursor[0]) + 1), released.commitment]
  assert.deepEqual(call('replay', cursor), released)
  current = call('status', cursor)
  assert.equal(current.queued_to_core, '2000000')
  assert.equal(current.wallet_balance, left)
  assert.deepEqual(current.transfer_events_v1.at(-1), cancel)
  reject(cancel)
  if (lighter) advance({ ...cancel, id: 'account_deficit', receipt: receipt('6', block + 1) })
  assert.equal(current.available, left)
  assert.equal(current.reserved, '0')
  const accepted = lighter ? '1200000' : '2000000'
  const result = { op: 'core_result', id: 'eth', request: req, block: block + 2, outcome: 'executed',
    accepted, fee: '0', core: { before: '0', after: accepted }, scheduled_tx: lighter ? receipt('b', block + 3).tx : null }
  if (!lighter) reject({ ...result, accepted: '1200000', core: { before: '0', after: '1200000' } })
  advance(result)
  assert.equal(current.available, left)
  assert.equal(current.pending_refund, lighter ? '800000' : '0')
  assert.equal(current.core_balance, accepted)
  if (lighter) {
    const refund = { op: 'deliver', id: 'eth', request: req, receipt: receipt('b', block + 3),
      amount: '800000', wallet: { before: left, after: String(BigInt(left) + 800000n) } }
    reject({ ...refund, id: 'btc' })
    const delivered = call('deliver', [...cursor, refund.id, refund.request, refund.amount,
      refund.wallet.before, refund.wallet.after], refund.receipt)
    cursor = [String(Number(cursor[0]) + 1), delivered.commitment]
    assert.deepEqual(call('replay', cursor), delivered)
    current = call('status', cursor)
    assert.equal(current.refunded_total, refund.amount)
    assert.equal(current.available, refund.wallet.after)
    assert.equal(current.reserved, '0')
    assert.deepEqual(current.transfer_events_v1.at(-1), refund)
    reject(refund)
  }
  assert.equal(current.pending_refund, '0')
  assert.equal(BigInt(current.available) + BigInt(current.core_balance), BigInt(total))
  const fresh = call('plan-portfolio', cursor, { scenario: { ...scenario, commitment: cursor[1] },
    permit: { ...permit, id: 'fresh', nonce: 6, deadline: block + 6 }, block: block + 4 })
  assert.equal(fresh.event.allocation.total, lighter ? '3600000' : '1000000')
  assert.deepEqual(call('status', cursor), current)
  assert.deepEqual(call('status', held), view)
  assert.deepEqual(call('replay', pin), both)

  // Return only the amount accepted by Core. The earlier refund is already liquid.
  const [withdraw, outgoing, settled, returned] = events.slice(-4)
  const liquid = current.available
  const preReturn = current
  const exitPermit = { ...withdraw.permit, nonce: 6, limit: accepted }
  const reserveExit = (data, amount = accepted) =>
    call('reserve-withdrawal', [...cursor, String(block + 3), amount], data)
  assert.throws(() => reserveExit({ ...exitPermit, action: 'to_core' }), /expected to_wallet permit/)
  assert.throws(() => reserveExit(exitPermit, '0' + accepted), /noncanonical units/)
  assert.throws(() => reserveExit(exitPermit, String(BigInt(accepted) + 1n)))
  assert.deepEqual(call('status', cursor), preReturn)
  const exitHead = reserveExit(exitPermit)
  cursor = [String(Number(cursor[0]) + 1), exitHead.commitment]
  assert.deepEqual(call('replay', cursor), exitHead)
  const locked = call('status', cursor)
  assert.equal(locked.core_available, '0')
  assert.equal(locked.core_balance, accepted)
  assert.equal(locked.available, liquid)
  assert.equal(locked.pending_return, '0')
  assert.deepEqual(locked.transfer_events_v1.at(-1), {
    ...withdraw, permit: exitPermit, amount: accepted, block: block + 3 })
  assert.throws(() => reserveExit(exitPermit))
  advance({ ...outgoing, wallet: wallet(liquid) })
  const pending = advance({ ...settled, accepted, core: { before: accepted, after: '0' } })
  assert.equal(pending.pending_return, accepted)
  assert.equal(pending.available, liquid)
  const end = call('deliver', [...cursor, returned.id, returned.request, accepted, liquid, total], returned.receipt)
  cursor = [String(Number(cursor[0]) + 1), end.commitment]
  assert.deepEqual(call('replay', cursor), end)
  current = call('status', cursor)
  assert.equal(current.returned_total, accepted)
  assert.equal(current.refunded_total, lighter ? '800000' : '0')
  assert.equal(current.available, total)
  assert.equal(current.wallet_balance, total)
  for (const key of ['reserved', 'queued_to_core', 'queued_to_wallet', 'pending_refund', 'pending_return', 'core_balance']) {
    assert.equal(current[key], '0', key)
  }
  assert.deepEqual(current.btc_cross_v1, before.btc_cross_v1)
  assert.deepEqual(current.eth_cross_v1, before.eth_cross_v1)
  assert.equal(activeHolds(venue, dir, view, cursor).length, 1)
  assert.equal(activeHolds(venue, dir, preReturn, cursor).length, 0)
  assert.deepEqual(activeHolds(venue, dir, pending, cursor).map(r => [r.id, r.phase, r.amount_e6]),
    [[returned.id, 'pending_return', accepted]])
  assert.equal(activeHolds(venue, dir, current).length, 0)
  assert.deepEqual(call('replay', held), head)
  assert.deepEqual(call('status', cursor), current)
})

for (const venue of ['hl', 'lighter']) test(venue + ' funding follows explicit historical positions after closing', t => {
  const dir = mkdtempSync(join(tmpdir(), 'funding-history-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const { binding, events } = JSON.parse(execFileSync(process.execPath, ['tools/ua/cli.mjs', 'journal', venue], { cwd }))
  const call = (cmd, args, input) => JSON.parse(execFileSync(bin, ['v2', cmd, 'rehearsal', dir, ...args],
    { input: JSON.stringify(input), stdio: ['pipe', 'pipe', 'pipe'] }))
  let head = call('init', [], binding)
  const pin = () => [String(checkpoints.length), head.commitment]
  const checkpoints = [], reports = [], positions = []
  for (const [coin, sign] of [['BTC', 1], ['ETH', -1]]) {
    let start = 0
    for (const delta of [10000, 20000, -10000, -20000]) {
      const height = checkpoints.length + 1
      head = call('apply', pin(), { op: coin.toLowerCase() + '_cross_fill_v1', binding,
        block: events[0].receipt.block, fill_id: 'fill' + height, buy: delta * sign > 0,
        reduce_only: delta < 0, start_e8: String(start), size_e8: String(Math.abs(delta)),
        price_e6: '3000000000', fee_e6: '2' })
      start += delta * sign
      positions.push(String(start))
      checkpoints.push({ height, commitment: head.commitment })
      // Deliberately reversed external times. Last report still shows the pre-close size.
      const size = (Math.abs(start) || 20000) === 10000 ? '0.0001' : Math.abs(start) === 30000 ? '0.0003' : '0.0002'
      reports.push(venue === 'hl'
        ? { time: 1000 - height, hash: '0x' + 'a'.repeat(64), delta: { type: 'funding', coin,
            fundingRate: '0.00001', szi: (sign < 0 ? '-' : '') + size, usdc: '1' } }
        : { timestamp: 1000 - height, funding_id: height, market_id: sign > 0 ? 1 : 0,
            position_side: sign > 0 ? 'long' : 'short', position_size: size, change: '1', discount: '0', rate: '0.01' })
    }
  }
  const query = refs => JSON.parse(execFileSync(process.execPath,
    ['tools/ua/cli.mjs', 'match-funding', venue, 'rehearsal', dir, ...pin()],
    { cwd, stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env, PATH: dirname(bin) + delimiter + process.env.PATH },
      input: JSON.stringify({ account: binding.account, ...(venue === 'hl' ? { user: binding.account } : { accountIndex: '7' }),
        reports, checkpoints: refs }) }))
  const before = call('status', pin())
  const result = query(checkpoints)
  assert.deepEqual(result.rows.map(x => x.localPositionE8), positions)
  assert.deepEqual(result.rows.map(x => [x.localHeight, x.localCommitment]), checkpoints.map(x => [x.height, x.commitment]))
  for (const [i, row] of result.rows.entries()) {
    assert.equal(row.sideMatchesSnapshot, positions[i] !== '0')
    assert.equal(row.sizeMatchesSnapshot, venue === 'hl' ? positions[i] !== '0' : null)
    assert.equal(row.timeMappingVerified, false)
  }
  assert.equal(result.collateralCredit, '0')
  assert.throws(() => query(checkpoints.slice(1)))
  assert.throws(() => query([{ ...checkpoints[0], commitment: head.commitment }, ...checkpoints.slice(1)]))
  assert.throws(() => query([{ height: 9, commitment: head.commitment }, ...checkpoints.slice(1)]))
  assert.deepEqual(call('status', pin()), before)
  assert.deepEqual(call('replay', pin()), head)
})

test('cash-flow pages pin a 69-event Lighter history through a pending refund', t => {
  const dir = mkdtempSync(join(tmpdir(), 'cash-pages-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const { binding, events } = JSON.parse(execFileSync(process.execPath,
    ['tools/ua/cli.mjs', 'journal', 'lighter', '--refund-last'], { cwd }))
  const call = (cmd, args, input) => JSON.parse(execFileSync(bin, ['v2', cmd, 'rehearsal', dir, ...args],
    { input: JSON.stringify(input), stdio: ['pipe', 'pipe', 'pipe'] }))
  const pins = [call('init', [], binding).commitment]
  const at = i => [String(i), pins[i]]
  const fills = Array.from({ length: 60 }, (_, i) => ({
    op: 'btc_cross_fill_v1', binding, block: events[0].receipt.block, fill_id: 'fill' + i,
    buy: i % 2 === 0, reduce_only: i % 2 !== 0, start_e8: i % 2 ? '1000' : '0',
    size_e8: '1000', price_e6: '60000000000', fee_e6: '7' }))
  events.splice(1, 0, ...fills)
  for (const [i, event] of events.entries()) pins.push(call('apply', at(i), event).commitment)
  const store = join(dir, 'usdc-v2', 'rehearsal')
  const disk = () => readdirSync(store).sort().map(f => hash(readFileSync(join(store, f))))
  const before = disk()
  const page = args => cashFlow('lighter', dir, [], args)
  const start = [...at(0), ...at(69), '--page']
  const a = page(start), b = page(a.next)
  assert.throws(() => page([...at(0), '69', pins[68], '--page']))
  assert.deepEqual(a.next, [...at(64), ...at(69), '--page'])
  assert.equal(b.next, null)
  assert.equal(a.endPin, b.startPin)
  assert.equal(b.endPin, pins[69])
  assert.deepEqual(a.closing, b.opening)
  assert.equal(a.closing.pending_refund, '300000000')
  assert.equal(a.unsettled.length, 60)
  assert.equal(a.change.fees, '0')
  assert.deepEqual([...a.rows, ...b.rows].map(r => r.height), events.map((_, i) => i + 1))
  const end = call('replay', at(69))
  assert.equal(end.commitment, b.endPin)
  assert.equal(b.closing.available, Object.fromEntries(end.proof.rows).available)
  for (const [k, v] of Object.entries(a.opening)) {
    assert.equal(String(BigInt(v) + BigInt(a.change[k]) + BigInt(b.change[k])), b.closing[k])
  }
  assert.deepEqual(page(a.next), b)
  assert.throws(() => page([...at(0), ...at(69)]))
  assert.throws(() => page(['64', pins[63], ...at(69), '--page']))
  assert.deepEqual(disk(), before)
})

for (const venue of ['hl', 'lighter']) test(venue + ' long cash history reconciles every page against persisted checkpoints', t => {
  const dir = mkdtempSync(join(tmpdir(), 'cash-history-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const { binding, events } = JSON.parse(execFileSync(process.execPath,
    ['tools/ua/cli.mjs', 'journal', venue, ...(venue === 'lighter' ? ['--refund-last'] : [])], { cwd }))
  const call = (cmd, args, input) => JSON.parse(execFileSync(bin, ['v2', cmd, 'rehearsal', dir, ...args],
    { input: JSON.stringify(input), stdio: ['pipe', 'pipe', 'pipe'] }))
  const pins = [call('init', [], binding).commitment]
  const at = i => [String(i), pins[i]]
  // Put the first delivery result at 64 and an outbound queue at 128.
  const fills = (offset, length, block) => Array.from({ length }, (_, i) => ({
    op: 'btc_cross_fill_v1', binding, block, fill_id: 'long' + (offset + i),
    buy: i % 2 === 0, reduce_only: i % 2 !== 0, start_e8: i % 2 ? '1000' : '0',
    size_e8: '1000', price_e6: '60000000000', fee_e6: String(1 + i) }))
  events.splice(4, 0, ...fills(60, 62, events[3].block))
  events.splice(1, 0, ...fills(0, 60, events[0].receipt.block))
  for (const [i, event] of events.entries()) pins.push(call('apply', at(i), event).commitment)
  const end = events.length
  const query = args => cashFlow(venue, dir, [], args)
  const pages = []
  const started = performance.now()
  for (let args = [...at(0), ...at(end), '--page']; args; ) {
    const page = query(args)
    assert.equal(page.from, pages.length * 64)
    assert.equal(page.to, Math.min(page.from + 64, end))
    pages.push(page)
    args = page.next
  }
  t.diagnostic(venue + ' single pages ms ' + Math.round(performance.now() - started))
  assert.equal(pages.length, 3)
  const batchStart = performance.now()
  const batch = query([...at(0), ...at(end), '--pages', '3'])
  t.diagnostic(venue + ' batched pages ms ' + Math.round(performance.now() - batchStart))
  assert.deepEqual(batch, pages)
  const partial = query([...at(0), ...at(end), '--pages', '2'])
  assert.deepEqual(partial, pages.slice(0, 2))
  assert.deepEqual(query(partial.at(-1).next), pages[2])
  assert.deepEqual(query([...at(64), ...at(end), '--pages', '4']), pages.slice(1))
  assert.throws(() => query([...at(0), String(end), pins[end - 1], '--pages', '2']))
  assert.throws(() => query([...at(0), ...at(end), '--pages', '5']))
  const expectedFees = events.flatMap((e, i) => e.fill_id
    ? [{ height: i + 1, market: 'BTC', fillId: e.fill_id, reportedFeeE6: e.fee_e6 }] : [])
  assert.deepEqual(pages.flatMap(p => p.unsettled), expectedFees)
  assert.deepEqual(pages.flatMap(p => p.rows.map(r => r.commitment)), pins.slice(1))
  const balances = i => {
    const v = call('status', at(i))
    assert.equal(v.checkpoint.commitment, pins[i])
    const rows = Object.fromEntries(v.checkpoint.proof.rows)
    return Object.fromEntries(Object.keys(pages[0].opening).map(k => [k,
      k === 'total' ? String(BigInt(rows.deposited) - BigInt(rows.paid) - BigInt(rows.fees) - BigInt(rows.lost)) : v[k] ?? rows[k]]))
  }
  let previous = balances(0)
  for (const page of pages) {
    assert.equal(page.targetPin, pins[end])
    assert.equal(page.startPin, pins[page.from])
    assert.equal(page.endPin, pins[page.to])
    assert.deepEqual(page.opening, previous)
    previous = balances(page.to)
    assert.deepEqual(page.closing, previous)
    assert.equal(page.change.fees, '0')
    assert.equal(page.settlementEligible, false)
    for (const [key, value] of Object.entries(previous)) {
      const delta = page.rows.reduce((n, row) => n + BigInt(row.change[key] ?? '0'), 0n)
      assert.equal(String(delta), page.change[key])
      assert.equal(String(BigInt(page.opening[key]) + delta), value)
    }
  }
  assert.equal(call('replay', at(end)).commitment, pages.at(-1).endPin)
})

test('documented portfolio roundtrip verifies both venues through the native CLI', t => {
  const dir = mkdtempSync(join(tmpdir(), 'portfolio-cli-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const output = execFileSync(process.execPath, ['tools/ua/examples/portfolio-roundtrip.mjs'], {
    cwd, encoding: 'utf8', env: { ...process.env, TMPDIR: dir, TMP: dir, TEMP: dir,
      PATH: dirname(bin) + delimiter + process.env.PATH }
  })
  const rows = output.trim().split('\n').map(line => JSON.parse(line))
  const verified = rows.filter(row => row.verifiedHeight !== undefined)
  assert.deepEqual(verified.map(row => [row.venue, row.verifiedHeight]), [['hl', 14], ['lighter', 16]])
  for (const { venue, verifiedHeight, final } of verified) {
    const steps = rows.filter(row => row.venue === venue && row.cmd)
    assert.deepEqual(steps.map(row => row.height), Array.from({ length: verifiedHeight }, (_, i) => i + 1))
    assert.ok(steps.every(row => row.cmd !== 'apply'))
    assert.equal(steps.at(-1).commitment, final)
    assert.equal(steps.at(-1).available, venue === 'hl' ? '3000000' : '1500000000')
    t.diagnostic(venue + ' verified height ' + verifiedHeight + ', commitment ' + final)
  }
})
