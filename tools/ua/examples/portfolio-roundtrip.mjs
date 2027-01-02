// Offline acceptance only. Each invocation starts a new native CLI process.
// No generic apply, imported snapshot, live wallet or external request.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, writeFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { fileURLToPath } from 'node:url'

const cli = fileURLToPath(new URL('../cli.mjs', import.meta.url))
for (const venue of ['hl', 'lighter']) {
  const root = mkdtempSync(join(tmpdir(), 'coalesce-' + venue + '-'))
  const source = join(root, 'source')
  const check = join(root, 'check')
  const lighter = venue === 'lighter'
  const { binding, events } = JSON.parse(execFileSync(process.execPath, [cli, 'journal', venue]))
  const [fund, deposit, inbound] = events
  const [withdraw, outbound, debit, delivery] = events.slice(-4)
  const block = fund.receipt.block
  const total = lighter ? '1500000000' : '3000000'
  const left = lighter ? '1498000000' : '1000000'
  const net = lighter ? '1200000' : '2000000'
  const liquid = lighter ? '1498800000' : left
  const receipt = (digit, offset) => ({ binding, block: block + offset, tx: '0x' + digit.repeat(64), index: 0 })
  const run = (dir, cmd, args = [], data) => JSON.parse(execFileSync('minuend-watch',
    ['v2', cmd, 'rehearsal', dir, ...args.map(String)], { input: JSON.stringify(data) }))
  const genesis = run(source, 'init', [], binding)
  assert.deepEqual(run(check, 'init', [], binding), genesis)
  const pins = [genesis.commitment]
  const pin = (i = pins.length - 1) => [i, pins[i]]
  function step(cmd, args, data) {
    const head = run(source, cmd, [...pin(), ...args], data)
    pins.push(head.commitment)
    assert.deepEqual(run(source, 'replay', pin()), head)
    const status = run(source, 'status', pin())
    const { height, available, reserved, queued_to_core, pending_refund, pending_return, core_balance } = status
    console.log(JSON.stringify({ venue, height, cmd, available, reserved, queued_to_core,
      pending_refund, pending_return, core_balance, commitment: head.commitment }))
    return status
  }
  step('simulate-funding', [total, '0', total], fund.receipt)
  step('record-fill', ['BTC', 'btc', block, 'buy', 'regular', 0, 1000, '60000000000', 5], binding)
  step('record-fill', ['ETH', 'eth', block, 'sell', 'regular', 0, 1000, '3000000000', 5], binding)
  const permit = { ...deposit.permit, id: 'portfolio', limit: total }
  const scenario = { venue, account: binding.account, commitment: pins.at(-1),
    equity_e6: lighter ? '-100000' : '500000000', markets: [
      { market: 'ETH', position_e8: '-1000', maintenance_e6: '2000000' },
      { market: 'BTC', position_e8: '1000', maintenance_e6: '1500000' }
    ] }
  const request = { scenario, permit, block }
  const plan = run(source, 'plan-portfolio', pin(), request)
  const held = step('reserve-portfolio', [plan.preview_commitment], request)
  assert.equal(held.reserved, lighter ? '3600000' : '3000000')
  step('revoke-through', [1, block])
  // Fixed test permits, independent of the plan output.
  const amounts = lighter ? [['account_deficit', '100000'], ['ETH', '2000000'], ['BTC', '1500000']]
    : [['ETH', '2000000'], ['BTC', '1000000']]
  const legs = amounts.map(([purpose, limit], i) => ({ purpose,
    permit: { ...permit, id: purpose.toLowerCase(), nonce: i + 2, deadline: block + 10, limit } }))
  const split = step('split-portfolio', [permit.id, '--nonce-invalidated', total, total],
    { receipt: receipt('8', 0), legs })
  assert.equal(split.reserved, held.reserved)
  step('queue', ['eth', inbound.request, total, left], inbound.receipt)
  step('revoke-through', [legs.at(-1).permit.nonce, block + 1])
  step('cancel-unsent', ['btc', '--nonce-invalidated', left, left], receipt('7', 1))
  if (lighter) step('cancel-unsent', ['account_deficit', '--nonce-invalidated', left, left], receipt('6', 1))
  const refund = receipt('b', 3)
  const credited = step('core-result', ['eth', inbound.request, block + 2, 'executed', net, 0, 0, net,
    ...(lighter ? [refund.tx] : [])])
  assert.equal(credited.pending_refund, lighter ? '800000' : '0')
  assert.equal(credited.available, left)
  if (lighter) step('deliver', ['eth', inbound.request, '800000', left, liquid], refund)
  step('reserve-withdrawal', [block + 3, net], { ...withdraw.permit, nonce: 6, limit: net })
  step('queue', [outbound.id, outbound.request, liquid, liquid], outbound.receipt)
  const pending = step('core-result', [debit.id, debit.request, debit.block, 'executed', net, 0, net, 0,
    ...(lighter ? [debit.scheduled_tx] : [])])
  assert.equal(pending.available, liquid)
  assert.equal(pending.pending_return, net)
  const end = step('deliver', [delivery.id, delivery.request, net, liquid, total], delivery.receipt)
  assert.equal(end.available, total)
  assert.equal(end.returned_total, net)
  assert.equal(end.refunded_total, lighter ? '800000' : '0')
  for (const key of ['reserved', 'queued_to_core', 'queued_to_wallet', 'core_balance', 'pending_return', 'pending_refund']) {
    assert.equal(end[key], '0', key)
  }
  assert.equal(end.btc_cross_v1.position_e8, '1000')
  assert.equal(end.eth_cross_v1.position_e8, '-1000')
  assert.deepEqual(run(source, 'status-at', [...pin(), ...pin(4)]), held)
  assert.deepEqual(run(source, 'status-at', [...pin(), ...pin(pins.length - 2)]), pending)
  // Fixed reference from the earlier b585cea generic-event rehearsal.
  // This is a regression vector, never a production checkpoint.
  assert.deepEqual(pin(), lighter
    ? [16, '8ae4b1830f9c779787152021528a863f5eb00176ec3a6e47bd6b6d5babbeaec4']
    : [14, '2a30758bfd2c0d82ec0c2f15b7e83d26d2da0e2747791207294878ad656374ec'])
  // Retain each test commitment before exporting. This checks reproducibility only.
  const path = join(root, 'pins.json')
  writeFileSync(path, JSON.stringify(pins))
  const history = run(source, 'export-history', pin())
  assert.deepEqual(run(check, 'verify-history', [0, path], history), end)
  assert.deepEqual(readdirSync(join(check, 'usdc-v2', 'rehearsal')), ['0.json'])
  console.log(JSON.stringify({ venue, root, verifiedHeight: pins.length - 1, final: pins.at(-1) }))
}
