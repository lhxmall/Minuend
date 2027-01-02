import { test } from 'node:test'
import assert from 'node:assert/strict'
import { demo, plan, reconcile, decodeOrder, decodeResult, probe, observe } from './lighter.mjs'

const account = '0x' + '2'.repeat(40)
const mock = (amount = 1500000000n) => demo(account, amount).evidence
const audit = e => reconcile(account, BigInt(e.amount), e)
const tuple = (...values) => '0x' + values.map(n => BigInt(n).toString(16).padStart(64, '0')).join('')
const pending = tuple(0, 64, 0)

test('same-account ERC-20 and Perps, withdrawal deferred to accepted base units', () => {
  const p = plan(account, 1200001n)
  assert.equal(p.dryRun, true)
  assert.deepEqual(p.approve.args, [p.deposit.to, '1200001'])
  assert.deepEqual(p.deposit.args, [3, account, false, '1200001', 0])
  assert.deepEqual(p.withdraw.args, ['$accountIndex', 3, account, 0, '$acceptedAmount'])
  assert.equal(p.withdraw.to, p.deposit.to)
  assert.equal(p.withdraw.maxBaseAmount, '1200001')
  assert.doesNotThrow(() => JSON.stringify(p))
  for (const n of [0n, -2n, 1, 2 ** 53, '500', 2n ** 64n]) assert.throws(() => plan(account, n))
  for (const addr of ['0x' + '0'.repeat(40), '0xabc', p.token, p.deposit.to]) {
    assert.throws(() => plan(addr, 1n))
  }
})

test('READ_CORE status is operation-specific and the payload must be canonical', () => {
  const ok = tuple(1, 64, 32, 0)
  const failed = tuple(2, 64, 32, 7003)
  assert.deepEqual(decodeResult(pending, 'sendToCore'), { status: 0 })
  assert.deepEqual(decodeResult(ok, 'sendToCore'), { status: 1, acceptedAmount: '0' })
  assert.deepEqual(decodeResult(ok, 'sendToEvm'), { status: 1 })
  assert.deepEqual(decodeResult(failed, 'sendToEvm'), { status: 2, errorCode: 7003 })
  assert.throws(() => decodeResult(failed, 'sendToCore'))
  assert.throws(() => decodeResult(ok, 'createOrder')) // obsolete orderIndex response
  assert.deepEqual(decodeResult(tuple(1, 64, 0), 'createOrder'), { status: 1 })
  for (const data of ['0x', pending + '00', tuple(1, 32, 32, 1), tuple(1, 64, 32),
    tuple(1, 64, 32, 2n ** 64n), tuple(3, 64, 0), tuple(0, 64, 32, 0)]) {
    assert.throws(() => decodeResult(data, 'sendToCore'))
  }
})

test('terminal order states do not imply matched volume', () => {
  assert.deepEqual(decodeOrder(pending), { found: false })
  assert.equal(decodeOrder(tuple(1, 64, 160, 3, 0, 90, 5, 0)).filledBaseAmount, '0')
  assert.equal(decodeOrder(tuple(1, 64, 160, 4, 3, 90, 5, 0)).filledBaseAmount, '3')
  assert.throws(() => decodeOrder(tuple(1, 64, 160, 5, 3, 90, 5, 0)))
})

test('offline replay conserves units, cannot mint margin and is idempotent', () => {
  for (const amount of [1n, 4n, 5n, 1500000000n, 2n ** 64n - 1n]) {
    const e = mock(amount)
    const r = audit(e)
    assert.deepEqual(r, audit(JSON.parse(JSON.stringify(e))))
    assert.equal(r.status, 'roundtrip')
    assert.equal(BigInt(r.returned) + BigInt(r.refunded), amount)
    assert.equal(r.accepted, r.returned)
    assert.equal(r.lost, '0')
    assert.equal(r.collateralCredit, '0')
    assert.equal(r.roundTripVerified, false)
    assert.equal(r.reduceOnlyVerified, false)
    assert.equal(r.fillsVerified, false)
  }
})

test('deposit pending, partial credit, refund pending and Core debit pending delivery', () => {
  const e = mock()
  delete e.delivery
  assert.equal(audit(e).returnPending, '1200000000')
  assert.equal(audit(e).coreRemaining, '0')
  assert.equal(audit(e).returned, '0')
  delete e.withdrawal.result
  assert.equal(audit(e).status, 'pending')
  assert.equal(audit(e).coreRemaining, '1200000000')
  delete e.withdrawal
  assert.equal(audit(e).status, 'on-core')
  delete e.refund
  assert.equal(audit(e).refundPending, '300000000')
  assert.equal(audit(e).refunded, '0')
  const { reqId, chainId, genesis, issued, operation, block } = e.deposit.result
  e.deposit.result = { reqId, chainId, genesis, issued, operation, block, status: 0 }
  assert.equal(audit(e).depositPending, e.amount)
  assert.equal(audit(e).refundDue, '0')
  delete e.deposit.result
  assert.equal(audit(e).depositPending, e.amount)
})

test('Core may accept zero and refund the entire transfer', () => {
  const e = mock()
  delete e.withdrawal
  delete e.delivery
  const c = e.deposit.result
  c.after = c.acceptedAmount = c.eventInfo.c = '0'
  e.refund.after = e.refund.amount = e.amount
  assert.equal(audit(e).status, 'refunded')
  assert.equal(audit(e).returned, '0')
})

test('withdrawal failure keeps funds on Core, no invented return', () => {
  const e = mock()
  const { reqId, chainId, genesis, issued, operation, block } = e.withdrawal.result
  e.withdrawal.result = { reqId, chainId, genesis, issued, operation, block, status: 2, errorCode: 7003 }
  assert.throws(() => audit(e))
  delete e.delivery
  assert.equal(audit(e).status, 'failed')
  assert.equal(audit(e).coreRemaining, '1200000000')
  assert.equal(audit(e).returned, '0')
})

test('refund can follow delivery, reverted EVM sends become losses', () => {
  const e = mock()
  e.refund.block = 17
  e.refund.before = e.delivery.after = e.delivery.amount
  e.delivery.before = '0'
  e.refund.after = e.amount
  assert.equal(audit(e).status, 'roundtrip')
  e.refund.status = 0
  delete e.refund.logIndex
  assert.throws(() => audit(e))
  e.refund.after = e.refund.before
  assert.equal(audit(e).lost, '300000000')
  assert.equal(audit(e).refunded, '0')
  e.delivery.status = 0
  delete e.delivery.logIndex
  e.delivery.after = e.refund.before = e.refund.after = '0'
  assert.equal(audit(e).lost, e.amount)
  assert.equal(audit(e).status, 'loss')
})

test('wrong deployment, route, request or forged receipt rejected', () => {
  for (const mutate of [
    e => { e.token = '0x10846f5b52bf7962fabac54ebbF981a03acdbe1a'.toLowerCase() },
    e => { e.coreChainId = e.chainId },
    e => { e.genesis = e.delivery.txHash },
    e => { e.tickSize = '100' },
    e => { e.deposit.sender = e.token },
    e => { e.deposit.result.positions = 1 },
    e => { e.deposit.result.accountIndex = String(2n ** 47n) },
    e => { e.deposit.result.isL1Account = true },
    e => { e.deposit.result.block = e.deposit.block },
    e => { e.deposit.result.acceptedAmount = String(BigInt(e.amount) + 1n) },
    e => { e.deposit.result.issued = false },
    e => { e.deposit.result.reqId = e.withdrawal.reqId },
    e => { e.deposit.result.eventInfo.a = '1' },
    e => { e.deposit.result.eventInfo.c = Number(e.deposit.result.eventInfo.c) },
    e => { e.deposit.result.acceptedAmount = '01200000000' },
    e => { e.withdrawal.result.reqId = Number(e.withdrawal.reqId) },
    e => { e.refund.block = e.withdrawal.block },
    e => { e.delivery.block = e.withdrawal.block - 1 },
    e => { e.delivery.block = e.withdrawal.block },
    e => { e.refund.block = e.deposit.block - 1 },
    e => { e.delivery.txHash = e.withdrawal.result.eventInfo.eh = '0x' + '0'.repeat(64) },
    e => { e.delivery.txHash = e.withdrawal.result.eventInfo.eh = e.deposit.txHash },
    e => { e.deposit.amount = Number(e.amount) },
    e => { e.deposit.after = '1' },
    e => { e.withdrawal.reqId = e.withdrawal.result.reqId = e.deposit.reqId },
    e => { e.withdrawal.routeType = 1 },
    e => { e.withdrawal.result.eventInfo.eh = e.refund.txHash },
    e => { e.withdrawal.result.eventInfo.er = e.token },
    e => { e.withdrawal.result.after = '1' },
    e => { e.withdrawal.baseAmount = e.amount },
    e => { e.refund.chainId = 998 },
    e => { e.refund.reqId = e.withdrawal.reqId },
    e => { e.refund.to = e.token },
    e => { e.delivery.txHash = e.refund.txHash },
    e => { e.delivery.amount = '0' },
    e => { e.delivery.logIndex = -1 },
    e => { e.delivery.from = account },
    e => { e.delivery.after = '0' },
    e => { delete e.deposit.result },
    e => { delete e.withdrawal }
  ]) {
    const e = mock()
    mutate(e)
    assert.throws(() => audit(e), Error, String(mutate))
  }
})

test('evidence cannot replace the requested account or amount', () => {
  const { account, amount, evidence } = demo()
  assert.equal(reconcile(account, BigInt(amount), evidence).status, 'roundtrip')
  assert.throws(() => reconcile('0x' + '4'.repeat(40), BigInt(amount), evidence))
  assert.throws(() => reconcile(account, BigInt(amount) + 1n, evidence))
})

test('probe and READ_CORE only query pinned endpoints, no book or unknown ID proves a fill', async t => {
  const e = mock()
  let config = tuple(1, e.token, e.gateway, 1)
  let info = tuple(1, 64, 192, 0, 42, 42, 0, account, 2n ** 256n - 3n)
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    if (options.method == null) {
      const base = 'https://core-api.devnet.lighterevm.axiom.xyz/api/v1/'
      if (url === base + 'orderBookDetails') return Response.json({ code: 200,
        order_book_details: [{ symbol: 'BTC', market_id: 42, market_type: 'perp', status: 'active',
          supported_size_decimals: 5, supported_price_decimals: 1 }] })
      assert.equal(url, base + 'orderBookOrders?market_id=42&limit=10')
      return Response.json({ code: 200, asks: [], bids: [] })
    }
    assert.equal(url, 'https://evm-rpc.devnet.lighterevm.axiom.xyz')
    const { method, params } = JSON.parse(options.body)
    const results = {
      eth_chainId: '0x4c49', eth_getBlockByNumber: { hash: e.genesis },
      eth_blockNumber: '0x20', eth_getCode: '0x6000'
    }
    let value = results[method]
    if (method === 'eth_call') {
      assert.equal(params[1], '0x20')
      value = {
        ['0x7a0569b5' + '3'.padStart(64, '0')]: config, '0x313ce567': tuple(6),
        ['0x0001' + account.slice(2) + '00']: info,
        ['0x70a08231' + account.slice(2).padStart(64, '0')]: tuple(123456),
        '0x8997ce4e': tuple(30), '0x0000000000000000001e': pending,
        '0x000a000000000000001e': pending, '0x0000000000000000001d': pending
      }[params[0].data]
    }
    assert.notEqual(value, undefined)
    return Response.json({ id: 1, jsonrpc: '2.0', result: value })
  })
  const snapshot = await probe()
  assert.equal(snapshot.market.marketId, 42)
  assert.equal(snapshot.market.bids, 0)
  assert.equal(snapshot.fillsVerified, false)
  assert.equal(snapshot.reduceOnlyVerified, false)
  const result = await observe('30', 'createOrder')
  assert.equal(result.issued, false)
  assert.equal(result.order.found, false)
  assert.equal((await observe('29', 'sendToCore')).issued, true)
  const snapshotWithAccount = await observe('29', 'sendToCore', account)
  assert.deepEqual(snapshotWithAccount.balances, { account, evmBalance: '123456', found: true,
    accountIndex: '42', collateralBaseAmount: '-3' })
  info = tuple(1, 64, 192, 0, 42, 42, account, 0, 1000)
  await assert.rejects(observe('29', 'sendToCore', account), /wrong EVM master/)
  info = pending
  assert.equal((await observe('29', 'sendToCore', account)).balances.found, false)
  config = tuple(1, e.gateway, e.token, 1)
  await assert.rejects(probe, /asset config/)
})

test('public devnet messages distinguish withdrawal ordinal, log index and payload differences', async () => {
  const { readFileSync } = await import('node:fs')
  const { spawnSync } = await import('node:child_process')
  const { fileURLToPath } = await import('node:url')
  const run = input => spawnSync(process.execPath, [fileURLToPath(new URL('cli.mjs', import.meta.url)),
    'withdrawal-report', 'lighter'], { input, encoding: 'utf8' })
  for (const batch of [25, 28]) {
    const input = readFileSync(new URL('./examples/lighter-message-' + batch + '.json', import.meta.url), 'utf8')
    const result = run(input)
    assert.equal(result.status, 0, result.stderr)
    const r = JSON.parse(result.stdout)
    assert.equal(r.reportedBatch, batch)
    assert.equal(r.withdrawalIndex, 0)
    assert.equal(r.logIndex, batch === 25 ? '0x0' : '0x1')
    assert.equal(r.kind, batch === 25 ? 'SendTokenInfo' : 'User')
    assert.deepEqual(r.differences, batch === 25 ? ['data'] : [])
    assert.deepEqual([r.proofVerified, r.finalityVerified, r.settlementEligible, r.collateralCredit],
      [false, false, false, '0'])
    const bad = JSON.parse(input)
    bad.request.params[1] = 1
    assert.equal(run(JSON.stringify(bad)).status, 1)
  }
})
