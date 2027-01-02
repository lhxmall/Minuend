import test from 'node:test'
import assert from 'node:assert/strict'
import { auditCrossTopUp, auditOrder, demo, observe, plan, probe, reconcile } from './hl.mjs'

const { account, amount } = demo()
const n = BigInt(amount)
const run = e => reconcile(account, n, e)
const other = '0x' + 'a'.repeat(40)

test('exact allowance, default perps and uint64 sendAsset units to same owner', () => {
  const p = plan(account, 1_000_001n)
  assert.deepEqual(p.approve.args, [p.deposit.to, '1000001'])
  assert.deepEqual(p.deposit.args, ['1000001', 0])
  assert.equal(p.withdraw.recipient, account)
  assert.deepEqual(p.withdraw.action, {
    version: 1, id: 13, destination: '0x2' + '0'.repeat(39),
    subAccount: '0x' + '0'.repeat(40), sourceDex: 0, destinationDex: 4294967295,
    token: 0, wei: '100000100'
  })
  const max = ((1n << 64n) - 1n) / 100n
  assert.equal(plan(account, max).withdraw.action.wei, String(max * 100n))
  for (const bad of [0n, -1n, max + 1n, 1.1, '2']) assert.throws(() => plan(account, bad))
  for (const bad of [null, '0x00', p.token, p.withdraw.to, p.deposit.to, p.withdraw.action.subAccount]) {
    assert.throws(() => plan(bad, n))
  }
})

test('replaying each prefix preserves principal, including after Core withdrawal is queued', () => {
  const e = JSON.parse(JSON.stringify(demo().evidence))
  for (const [key, stage] of [
    ['delivery', 'returned'], ['debit', 'debited'], ['queue', 'queued'],
    ['credit', 'credited'], ['deposit', 'sent'], ['before', 'reserved']
  ]) {
    const result = run(e)
    assert.deepEqual(run(e), result)
    assert.equal(result.stage, stage)
    assert.equal(result.collateralCredit, '0')
    assert.equal(result.returned, stage === 'returned' ? amount : '0')
    assert.equal(BigInt(result.atAccount) + BigInt(result.atCore) + BigInt(result.inTransit), n)
    assert.equal(result.inTransit, ['sent', 'debited'].includes(stage) ? amount : '0')
    delete e[key]
  }
})

test('rejects substitutions, gaps, unactivated accounts, stale or unrelated receipts', () => {
  for (const change of [
    e => { e.chainId = 999 }, e => { e.checkpoint.hash = other }, e => { e.token = other },
    e => { e.account = other }, e => { e.mode = 'isolated' }, e => { e.activated = false },
    e => { e.before.evm = '1999999' }, e => { e.before.openOrders = 1 },
    e => { e.abstraction = 'unifiedAccount' }, e => { e.deposit.call.method = 'transfer' },
    e => { e.deposit.status = 0 }, e => { e.queue.status = 0 }, e => { e.delivery.status = 0 },
    e => { e.deposit.from = other }, e => { e.deposit.amount = '2.0' },
    e => { e.credit.positions = 1 }, e => { e.credit.core = '0' },
    e => { e.credit.withdrawable = '1999999' }, e => { e.credit.depositTxHash = e.queue.txHash },
    e => { e.queue.block = e.credit.block }, e => { e.queue.writer = other },
    e => { e.queue.action.destination = other }, e => { e.queue.action.wei = amount },
    e => { e.debit.queueTxHash = e.deposit.txHash }, e => { delete e.debit },
    e => { e.debit.core = amount }, e => { e.delivery.to = other },
    e => { e.delivery.token = other }, e => { e.delivery.txHash = e.deposit.txHash },
    e => { e.delivery.evm = '2999999' }, e => { e.delivery.logIndex = -1 }
  ]) {
    const e = demo().evidence
    change(e)
    assert.throws(() => run(e), /HL:/, String(change))
  }
})

function state(szi, time) {
  return {
    time, crossMarginSummary: { accountValue: '20', totalRawUsd: '20' },
    crossMaintenanceMarginUsed: '1.1',
    assetPositions: szi === '0' ? [] : [{ position: { coin: 'BTC', szi, leverage: { type: 'cross' } } }]
  }
}

function orderFixture() {
  const { chainId, checkpoint } = demo().evidence
  const intent = { account, cloid: '0x' + '1'.repeat(32), side: 'A', limitPx: '70000',
    origSz: '0.002', reduceOnly: true }
  const { cloid, side, limitPx, origSz, reduceOnly } = intent
  const order = { cloid, side, limitPx, origSz, reduceOnly, timestamp: 10,
    coin: 'BTC', oid: 9, sz: '0.001', orderType: 'Limit' }
  const e = {
    chainId, checkpoint, account, activated: true, mode: 'cross', abstraction: 'disabled',
    readyBlock: Number(checkpoint.number), queueBlock: Number(checkpoint.number) + 1,
    before: state('0.002', 5), after: state('0.001', 15),
    orderStatus: { status: 'order', order: { order, status: 'open' } },
    fills: [{ oid: 9, tid: 42, side, coin: 'BTC', px: '70001', sz: '0.001', time: 11,
      startPosition: '0.002', fee: '0.01', feeToken: 'USDC' }]
  }
  return { e, intent }
}

test('resting order, partial reduction, close and fees from actual fill quantities', () => {
  const { e, intent } = orderFixture()
  assert.equal(auditOrder(intent, e).stage, 'partial')
  const [first] = e.fills
  e.fills = []
  e.after = state('0.002', 15)
  e.orderStatus.order.order.sz = intent.origSz
  assert.equal(auditOrder(intent, e).reduceOnlyFilled, false)
  e.orderStatus.order.status = 'filled'
  assert.throws(() => auditOrder(intent, e), /inconsistent/)
  e.fills = [first, { ...first, tid: 43, time: 12, startPosition: '0.001' }]
  e.after = state('0', 15)
  e.orderStatus.order.order.sz = '0'
  const close = auditOrder(intent, e)
  assert.equal(close.stage, 'filled')
  assert.equal(close.positionE8, '0')
  assert.equal(close.feesE6, '20000')
  assert.equal(close.collateralCredit, '0')
})

test('reject same-block orders, isolated margin, duplicate fills and reverse exposure', () => {
  for (const change of [
    e => { e.queueBlock = e.readyBlock }, e => { e.orderStatus.order.order.cloid = null },
    e => { e.before.assetPositions[0].position.leverage.type = 'isolated' },
    e => { e.fills.push(e.fills[0]) }, e => { e.fills[0].px = '69999' },
    e => { e.fills[0].oid = 8 }, e => { e.fills[0].sz = '0.003' },
    e => { e.after = state('0', 15) }, e => { e.orderStatus.order.order.reduceOnly = false }
  ]) {
    const { e, intent } = orderFixture()
    change(e)
    assert.throws(() => auditOrder(intent, e), /HL:/)
  }
})

test('cross top-up needs a deposit, matched Core cash increase and unchanged position', () => {
  const e = demo().evidence
  e.before = { ...e.before, ...state('0.001', 5) }
  e.after = { ...state('0.001', 15), block: e.credit.block }
  e.credit.amount = amount
  e.after.crossMarginSummary.accountValue = '22'
  assert.throws(() => auditCrossTopUp(account, n, e), /missing cross credit/)
  e.after.crossMarginSummary.totalRawUsd = '22'
  assert.equal(auditCrossTopUp(account, n, e).credited, amount)
  e.after.assetPositions[0].position.leverage.type = 'isolated'
  assert.throws(() => auditCrossTopUp(account, n, e), /isolated/)
})

test('probe resolves BTC by name, pins reads, fails closed on network or metadata drift', async t => {
  const { checkpoint, deposit } = demo().evidence
  const responses = {
    eth_chainId: '0x3e6', eth_getBlockByNumber: checkpoint, eth_blockNumber: '0x45de999',
    eth_getCode: '0x6001', eth_call: '0x' + '6'.padStart(64, '0'),
    spotMeta: { tokens: [{ index: 0, name: 'USDC', weiDecimals: 8, isCanonical: true,
      evmContract: { address: deposit.to, evm_extra_wei_decimals: -2 } }] },
    meta: { universe: [{ name: 'ETH' }, { name: 'BTC', szDecimals: 5 }] },
    l2Book: { coin: 'BTC', time: 1, levels: [[], []] }
  }
  t.mock.method(globalThis, 'fetch', async (url, req) => {
    const { method, params, type } = JSON.parse(req.body)
    assert.equal(url, type ? 'https://api.hyperliquid-testnet.xyz/info' : 'https://rpc.hyperliquid-testnet.xyz/evm')
    assert.equal(req.redirect, 'error')
    assert.ok(Object.hasOwn(responses, type || method))
    if (['eth_getCode', 'eth_call'].includes(method)) assert.equal(params.at(-1), responses.eth_blockNumber)
    return Response.json(type ? responses[type] : { id: 1, jsonrpc: '2.0', result: responses[method] })
  })
  const result = await probe()
  assert.equal(result.market.asset, 1)
  assert.equal(result.fillsVerified, false)
  for (const [key, invalid] of [
    ['eth_chainId', '0x3e7'], ['eth_getBlockByNumber', { ...checkpoint, hash: '0x0' }],
    ['eth_call', '0x08'], ['eth_getCode', '0x'], ['spotMeta', { tokens: [{ name: 'BTC' }] }],
    ['meta', { universe: [{ name: 'BTC', onlyIsolated: true }] }]
  ]) {
    const original = responses[key]
    responses[key] = invalid
    await assert.rejects(probe(), /HL:/)
    responses[key] = original
  }
})

test('observe reads public account state, filters fills and rejects EOAs', async t => {
  const { e, intent } = orderFixture()
  const responses = {
    eth_chainId: '0x3e6', eth_getBlockByNumber: e.checkpoint, eth_blockNumber: '0x45de999',
    eth_getCode: '0x6001', eth_call: '0x' + '1'.padStart(64, '0'), userAbstraction: 'disabled',
    clearinghouseState: e.after, openOrders: [], orderStatus: e.orderStatus,
    userFills: [...e.fills, { ...e.fills[0], oid: 99 }]
  }
  t.mock.method(globalThis, 'fetch', async (_, req) => {
    const { method, type, user, oid } = JSON.parse(req.body)
    if (type) assert.equal(user, account)
    if (type === 'orderStatus') assert.equal(oid, intent.cloid)
    assert.ok(Object.hasOwn(responses, type || method))
    return Response.json(type ? responses[type] : { id: 1, jsonrpc: '2.0', result: responses[method] })
  })
  const out = await observe(account, intent.cloid)
  assert.equal(out.evm, '1')
  assert.equal(out.coreExists, true)
  assert.deepEqual(out.recentFills, e.fills)
  assert.equal(out.collateralCredit, '0')
  responses.eth_getCode = '0x'
  await assert.rejects(observe(account), /smart account/)
  await assert.rejects(observe(account, '0x00'), /invalid cloid/)
})

test('preserve HL reported PnL separately and count builder fee only once', () => {
  const { e, intent } = orderFixture()
  assert.equal(auditOrder(intent, e).venueReport.fills[0].closedPnlRaw, null)
  Object.assign(e.fills[0], { closedPnl: '-0.000001', fee: '0.010001', builderFee: '0.003' })
  const report = auditOrder(intent, e)
  assert.equal(report.feesE6, '10001')
  assert.deepEqual(report.venueReport, { source: 'unverified_hl_user_fills', settlementEligible: false,
    fills: [{ tid: 42, sizeBtcE8: '100000', priceUsdE6: '70001000000', notionalUsdE6: '70001000',
      builderFeeUsdcE6: '3000', closedPnlRaw: '-0.000001', feeUsdcE6: '10001' }] })
  assert.equal(report.collateralCredit, '0')
  e.fills[0].feeToken = 'OTHER'
  assert.throws(() => auditOrder(intent, e))
})

test('opening entry uses actual fill weights and is absent on reductions', () => {
  const { e, intent } = orderFixture()
  assert.equal(auditOrder(intent, e).localExecution.openingEntryUsdE6Ratio, null)
  intent.reduceOnly = e.orderStatus.order.order.reduceOnly = false
  e.before.assetPositions = []
  e.after = state('-0.001', 15)
  Object.assign(e.fills[0], { startPosition: '0', sz: '0.0003' })
  e.fills.push({ ...e.fills[0], tid: 43, px: '70003', sz: '0.0007', startPosition: '-0.0003' })
  assert.deepEqual(auditOrder(intent, e).localExecution, { notionalUsdE6: '70002400',
    openingEntryUsdE6Ratio: { numerator: '7000240000000000', denominator: '100000' } })
})
