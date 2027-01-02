// Consume cash, funding and FIFO reports at one persisted rehearsal head.
// External reports are fixtures. All balances come from minuend-watch.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const cwd = fileURLToPath(new URL('../../', import.meta.url))
const build = execFileSync('cargo', ['build', '--locked', '-p', 'minuend-watch', '--message-format=json'], { cwd, encoding: 'utf8' })
const bin = build.trim().split('\n').map(JSON.parse).find(x => x.executable && x.target.name === 'minuend-watch').executable
const env = { ...process.env, PATH: dirname(bin) + delimiter + process.env.PATH }

for (const venue of ['hl', 'lighter']) test(venue + ' cash and PnL reconcile across a funding checkpoint on each side of a batch boundary', t => {
  const dir = mkdtempSync(join(tmpdir(), 'reports-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const run = (program, args, data) => JSON.parse(execFileSync(program, args,
    { cwd, env, input: JSON.stringify(data), stdio: ['pipe', 'pipe', 'pipe'] }))
  const native = (cmd, args, data) => run(bin, ['v2', cmd, 'rehearsal', dir, ...args], data)
  const cli = (cmd, args, data) => run(process.execPath, ['tools/ua/cli.mjs', cmd, venue, ...args], data)
  const hl = venue === 'hl'
  const { binding, events } = cli('journal', hl ? [] : ['--refund-last'])
  const pins = [native('init', [], binding).commitment]
  const at = height => [String(height), pins[height]]
  // At 128 ETH is open. It closes at 129, then BTC reopens at 130.
  const fills = Array.from({ length: 130 }, (_, i) => {
    const eth = i >= 64 && i < 128
    const buy = i % 2 === 0
    const size = eth ? '10000' : '1000'
    return { op: eth ? 'eth_cross_fill_v1' : 'btc_cross_fill_v1', binding,
      block: events[0].receipt.block, fill_id: 'trade' + i, buy, reduce_only: !buy,
      start_e8: buy ? '0' : size, size_e8: size, fee_e6: '1',
      price_e6: eth ? (buy ? '3000000000' : '2999000000') : (buy ? '60000000000' : '60010000000') }
  })
  events.splice(1, 0, ...fills)
  for (const [i, event] of events.entries()) pins.push(native('apply', at(i), event).commitment)
  const end = events.length
  const head = at(end)
  const store = join(dir, 'usdc-v2', 'rehearsal')
  const disk = () => readdirSync(store).sort().map(file => [file,
    createHash('sha256').update(readFileSync(join(store, file))).digest('hex')])
  const original = disk()
  const cash = start => cli('cash-flow', ['rehearsal', dir, ...start, ...head, '--pages', '2'])
  const first = cash(at(0))
  const second = cash(first.at(-1).next.slice(0, 2))
  assert.equal(first.at(-1).to, 128)
  assert.equal(first.at(-1).endPin, second[0].startPin)
  assert.deepEqual(first.at(-1).closing, second[0].opening)
  const pages = [...first, ...second]
  assert.deepEqual(pages.flatMap(p => p.rows.map(r => r.commitment)), pins.slice(1))
  assert.equal(pages.at(-1).next, null)
  const checkpoints = [128, 130].map(height => ({ height, commitment: pins[height] }))
  const scope = { account: binding.account, checkpoints, ...(hl ? { user: binding.account } : { accountIndex: '7' }) }
  const reports = ['ETH', 'BTC'].map((coin, i) => {
    const size = i ? '0.00001' : '0.0001'
    return hl
      ? { time: 900 - i, hash: '0x' + 'a'.repeat(64), delta: { type: 'funding', coin, szi: size,
          usdc: i ? '0.000001' : '-0.000003', fundingRate: '0.00001' } }
      : { timestamp: 900 - i, market_id: i, funding_id: i + 1, position_side: 'long',
          position_size: size, change: i ? '1' : '-3', discount: '0', rate: '0.01' }
  })
  const query = ['rehearsal', dir, ...head]
  const funding = cli('match-funding', query, { ...scope, reports })
  const pnl = cli('pnl', query, { ...scope, fills: [], funding: reports })
  for (const result of [pnl, funding, ...pages]) {
    assert.equal(result.commitment ?? result.targetPin, pins[end])
    assert.equal(result.account, binding.account)
    assert.equal(result.settlementEligible, false)
    assert.equal(result.collateralCredit, '0')
  }
  assert.equal(funding.localFundingUsdcE6, null)
  assert.deepEqual(funding.rows.map(r => r.localPositionE8), ['10000', '1000'])
  for (const [i, market] of ['ETH', 'BTC'].entries()) {
    const row = funding.rows[i]
    const summary = pnl.markets[market]
    const fees = pages.flatMap(p => p.unsettled).filter(f => f.market === market)
      .reduce((total, f) => total + BigInt(f.reportedFeeE6), 0n)
    assert.equal(fees, i ? 66n : 64n)
    assert.equal(summary.local.reported_fees_e6, String(fees))
    assert.equal(summary.local.position_e8, '0')
    assert.equal(summary.local.fifo_v1.gross_realized_e6, i ? '3300' : '-3200')
    assert.equal(summary.local.fifo_v1.net_after_all_fees_e6, i ? '3234' : '-3264')
    assert.equal(summary.funding.references[0].commitment, row.localCommitment)
    assert.equal(row.localCommitment, checkpoints[i].commitment)
    assert.equal(summary.funding.timeMappingVerified, false)
    assert.equal(summary.funding.reportedSubtotalE6, hl ? (i ? '1' : '-3') : null)
  }
  const closing = pages.at(-1).closing
  assert.equal(closing.fees, '0')
  assert.equal(closing.available, hl ? '3000000' : '1500000000')
  assert.equal(closing.available, Object.fromEntries(native('replay', head).proof.rows).available)
  assert.deepEqual(disk(), original)
  t.diagnostic(venue + ' heights 128/130, head ' + end + ', cash ' + closing.available + ' micro-USDC')
})

test('overview holds reconcile both markets with historical status and a cash page boundary', t => {
  const root = mkdtempSync(join(tmpdir(), 'overview-cash-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const cli = (args, input) => JSON.parse(execFileSync(process.execPath, ['tools/ua/cli.mjs', ...args],
    { cwd, env, input: JSON.stringify(input) }))
  const venues = ['hl', 'lighter']
  function writeHistory(venue) {
    const dir = join(root, venue)
    const { binding, events } = cli(['journal', venue, ...(venue === 'lighter' ? ['--refund-last'] : [])])
    const run = (cmd, args, data) => JSON.parse(execFileSync(bin, ['v2', cmd, 'rehearsal', dir, ...args],
      { input: JSON.stringify(data) }))
    // 27 BTC round trips, one long BTC and two short ETH fills. The outbound
    // result is event 64 on each ledger. Fees remain report-only.
    const fills = Array.from({ length: 57 }, (_, i) => {
      const eth = i >= 55
      const trim = !eth && i % 2 === 1
      return { op: eth ? 'eth_cross_fill_v1' : 'btc_cross_fill_v1', binding,
        block: events[3].block, fill_id: 'fill' + i, buy: !eth && !trim, reduce_only: trim,
        start_e8: trim ? '1000' : i === 56 ? '-10000' : '0', size_e8: eth ? '10000' : '1000',
        price_e6: eth ? '3000000000' : '60000000000', fee_e6: '1' }
    })
    events.splice(4, 0, ...fills)
    const pins = [run('init', [], binding).commitment]
    const at = h => [String(h), pins[h]]
    for (const [i, event] of events.entries()) pins.push(run('apply', at(i), event).commitment)
    const ref = height => ({ dir, mode: 'rehearsal', account: binding.account, height,
      pin: pins[height], previous: pins[height - 1] ?? null })
    return { at, ref, end: events.length, dir }
  }
  const books = Object.fromEntries(venues.map(v => [v, writeHistory(v)]))
  const disk = () => readdirSync(root, { recursive: true, withFileTypes: true }).filter(f => f.isFile())
    .map(f => join(f.parentPath, f.name)).sort().map(path => [path, createHash('sha256').update(readFileSync(path)).digest('hex')])
  const before = disk()
  const overview = (h, l) => cli(['overview', '--holds'], { hl: books.hl.ref(h), lighter: books.lighter.ref(l) })
  const boundary = overview(64, 64)
  const partial = overview(65, 65)
  const done = overview(65, 66)
  assert.deepEqual(boundary.awaiting_wallet_venues, venues)
  assert.deepEqual(partial.awaiting_wallet_venues, ['lighter'])
  assert.deepEqual(done.awaiting_wallet_venues, [])
  assert.deepEqual(overview(0, 64).venues.hl.active_holds_v1, [])
  assert.deepEqual(partial.venues.hl.active_holds_v1, [])
  assert.equal(partial.venues.lighter.returned_total, '1200000000')
  assert.equal(partial.venues.lighter.available, '1200000000')
  assert.deepEqual(partial.venues.lighter.active_holds_v1.map(x => [x.id, x.phase, x.amount_e6]),
    [['deposit', 'pending_refund', '300000000']])
  assert.equal(done.venues.lighter.refunded_total, '300000000')
  for (const venue of venues) {
    const { dir, at, end } = books[venue]
    const args = [venue, 'rehearsal', dir]
    const first = cli(['cash-flow', ...args, ...at(0), ...at(end), '--page'])
    const second = cli(['cash-flow', ...args, ...first.next])
    assert.deepEqual(second.opening, first.closing)
    assert.equal(second.startPin, first.endPin)
    assert.equal(second.next, null)
    assert.equal(first.unsettled.length, 57)
    assert.equal(first.change.fees, '0')
    for (const [h, report] of [[64, boundary], [65, partial], [end, done]]) {
      if (h === end && report === partial) continue
      const { source, asset, simulation, awaiting_wallet, queued_total, ...state } = report.venues[venue]
      const { readOnly, settlementEligible, collateralCredit, ...historical } =
        cli(['status', ...args, ...at(end), '--holds', '--at', ...at(h)])
      assert.deepEqual(state, historical)
      assert.deepEqual([readOnly, settlementEligible, collateralCredit], [true, false, '0'])
      assert.equal(state.btc_cross_v1.position_e8, '1000')
      assert.equal(state.eth_cross_v1.position_e8, '-20000')
      assert.equal(awaiting_wallet, String(BigInt(state.pending_return) + BigInt(state.pending_refund)))
      if (h === 64) {
        const withdrawal = state.active_holds_v1.find(row => row.id === 'withdrawal')
        assert.equal(withdrawal.amount_e6, venue === 'hl' ? '2000000' : '1200000000')
      }
      if (h === 64 || h === end) {
        const page = h === 64 ? first : second
        assert.equal(page.endPin, state.checkpoint.commitment)
        for (const key of ['available', 'pending_refund', 'pending_return', 'returned_total', 'refunded_total']) {
          assert.equal(page.closing[key], state[key])
        }
      }
    }
  }
  assert.deepEqual(disk(), before)
})
