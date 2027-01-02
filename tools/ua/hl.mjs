// Hyperliquid testnet only. No signing, exchange endpoint or submit path.
// https://developers.circle.com/cctp/references/hypercore-contract-addresses
// https://developers.circle.com/stablecoins/usdc-contract-addresses
// https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/hyperevm/interacting-with-hypercore
import { inspect } from './receipt.mjs'
import { createHash } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'

const rpcURL = 'https://rpc.hyperliquid-testnet.xyz/evm'
const infoURL = 'https://api.hyperliquid-testnet.xyz/info'
const chainId = 998
// eth_getBlockByNumber(0) is not served on this testnet. This historical
// observation guards against accidental reuse after a reset. It is not genesis.
const checkpoint = Object.freeze({
  number: '0x45de406',
  hash: '0x8689c4801653330c9f9ba6e42e8f0ff26bf675d6ad48c5911409f69c6a4eb801'
})
const token = '0x2b3370ee501b4a559b57d449569354196457d8ab'
const wallet = '0x0b80659a4076e9e93c7dbe0f10675a16a3e5c206'
const writer = '0x3333333333333333333333333333333333333333'
const system = '0x2000000000000000000000000000000000000000'
const zero = '0x' + '0'.repeat(40)
const u64 = (1n << 64n) - 1n

function check(condition, message) {
  if (!condition) throw new Error('HL: ' + message)
}

function address(value) {
  check(typeof value === 'string' && /^0x[\da-f]{40}$/i.test(value), 'invalid address')
  return value.toLowerCase()
}

function owner(value) {
  const a = address(value)
  check(![zero, system, wallet, token, writer].includes(a), 'invalid smart account')
  return a
}

const index = n => Number.isSafeInteger(n) && n >= 0

async function post(url, body) {
  const res = await fetch(url, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body), signal: AbortSignal.timeout(20000), redirect: 'error'
  })
  check(res.ok, 'read failed: HTTP ' + res.status)
  return res.json()
}

async function rpc(method, params = []) {
  const r = await post(rpcURL, { jsonrpc: '2.0', id: 1, method, params })
  check(r.jsonrpc === '2.0' && r.id === 1 && !r.error &&
    (r.result != null || (method === 'eth_getTransactionReceipt' && r.result === null)), 'invalid ' + method)
  return r.result
}

// Code fingerprints identify observed bytecode, not proxy implementations or state proofs.
async function pinnedBlock() {
  check(await rpc('eth_chainId') === '0x3e6', 'wrong chain')
  const [block, anchor] = await Promise.all([
    rpc('eth_blockNumber'), rpc('eth_getBlockByNumber', [checkpoint.number, false])
  ])
  check(anchor.number === checkpoint.number && anchor.hash === checkpoint.hash, 'checkpoint mismatch')
  check(/^0x[1-9a-f][\da-f]*$/.test(block) && BigInt(block) >= BigInt(checkpoint.number), 'invalid block')
  return block
}

export async function probe() {
  const block = await pinnedBlock()
  const addresses = { token, wallet, writer }
  const codes = Object.entries(addresses).map(async ([name, to]) => {
    const code = await rpc('eth_getCode', [to, block])
    check(/^0x(?:[\da-f]{2})+$/i.test(code) && !/^0x0+$/.test(code), 'missing ' + name)
    return [name, createHash('sha256').update(Buffer.from(code.slice(2), 'hex')).digest('hex')]
  })
  const [fingerprints, decimals, spot, meta, book] = await Promise.all([
    Promise.all(codes), rpc('eth_call', [{ to: token, data: '0x313ce567' }, block]),
    post(infoURL, { type: 'spotMeta' }), post(infoURL, { type: 'meta' }),
    post(infoURL, { type: 'l2Book', coin: 'BTC' })
  ])
  check(decimals === '0x' + '6'.padStart(64, '0'), 'wrong decimals')
  const usdc = spot.tokens[0]
  check(usdc.index === 0 && usdc.name === 'USDC' && usdc.isCanonical === true &&
    usdc.weiDecimals === 8 && address(usdc.evmContract.address) === wallet &&
    usdc.evmContract.evm_extra_wei_decimals === -2, 'USDC mapping changed')
  const btc = meta.universe.filter(a => a.name === 'BTC')
  check(btc.length === 1 && !btc[0].isDelisted && !btc[0].onlyIsolated &&
    index(btc[0].szDecimals) && btc[0].szDecimals <= 6, 'no cross BTC market')
  check(book.coin === 'BTC' && index(book.time) && Array.isArray(book.levels) &&
    book.levels.length === 2 && book.levels.every(Array.isArray), 'invalid BTC book')
  return {
    chainId, checkpoint, block, ...addresses, codeSha256: Object.fromEntries(fingerprints),
    decimals: 6, coreToken: usdc.index, weiDecimals: usdc.weiDecimals,
    market: { coin: 'BTC', asset: meta.universe.indexOf(btc[0]), szDecimals: btc[0].szDecimals,
      bookTime: book.time, bids: book.levels[0].length, asks: book.levels[1].length },
    mode: 'cross', readOnly: true, roundTripVerified: false, fillsVerified: false, reduceOnlyVerified: false
  }
}

const cloidValid = s => typeof s === 'string' && /^0x[\da-f]{32}$/.test(s) && BigInt(s) > 0n

// https://github.com/hyperliquid-dev/hyper-evm-lib/blob/main/src/common/HLConstants.sol
// https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/api/info-endpoint
// /info is sampled separately from the pinned EVM state. The recent fills
// window can be incomplete. Existence alone does not demonstrate activation.
export async function observe(account, cloid) {
  const user = owner(account)
  if (cloid !== undefined) check(cloidValid(cloid), 'invalid cloid')
  const block = await pinnedBlock()
  const arg = user.slice(2).padStart(64, '0')
  const call = (to, data) => rpc('eth_call', [{ to, data }, block])
  const [code, balance, exists, abstraction, state, orders] = await Promise.all([
    rpc('eth_getCode', [user, block]), call(token, '0x70a08231' + arg),
    call('0x0000000000000000000000000000000000000810', '0x' + arg),
    post(infoURL, { type: 'userAbstraction', user }),
    post(infoURL, { type: 'clearinghouseState', user }),
    post(infoURL, { type: 'openOrders', user })
  ])
  check(/^0x(?:[\da-f]{2})+$/i.test(code) && !/^0x0+$/.test(code), 'expected deployed smart account')
  check(/^0x[\da-f]{64}$/i.test(balance) && /^0x0{63}[01]$/.test(exists), 'invalid account data')
  check(index(state.time) && Array.isArray(orders) && typeof abstraction === 'string', 'invalid /info')
  const out = {
    chainId, checkpoint, token, account: user, block: Number(block), evm: BigInt(balance).toString(),
    coreExists: BigInt(exists) === 1n, abstraction, state, orders, readOnly: true, collateralCredit: '0'
  }
  if (cloid !== undefined) {
    const status = await post(infoURL, { type: 'orderStatus', user, oid: cloid })
    out.orderStatus = status
    if (status.status === 'order') {
      const { oid, coin, cloid: found } = status.order.order
      check(index(oid) && coin === 'BTC' && found === cloid, 'wrong order')
      const fills = await post(infoURL, { type: 'userFills', user, aggregateByTime: false })
      out.recentFills = fills.filter(f => f.oid === oid && f.coin === coin)
    } else check(status.status === 'unknownOid', 'invalid order response')
  }
  return out
}

// https://developers.circle.com/cctp/references/coredepositwallet-contract-interface
// https://developers.circle.com/cctp/howtos/withdraw-usdc-from-hypercore-to-hyperevm
// https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/api/activation-gas-fee
// https://github.com/hyperliquid-dev/hyper-evm-lib/blob/main/src/CoreWriterLib.sol
// This experiment starts with an activated empty contract account. Never assume
// first deposit alone grants CoreWriter access, or pay an activation fee from it.
export function plan(account, amount) {
  account = owner(account)
  check(typeof amount === 'bigint' && amount > 0n && amount <= u64 / 100n, 'invalid USDC amount')
  const units = amount.toString()
  return {
    chainId, checkpoint, account, token, mode: 'cross', dryRun: true, amount: units,
    requires: ['probe', 'activated smart account with abstraction disabled', 'HYPE gas on Core and EVM',
      'zero positions and open orders', 'zero initial allowance'],
    approve: { to: token, method: 'approve(address,uint256)', args: [wallet, units] },
    deposit: { to: wallet, method: 'deposit(uint256,uint32)', args: [units, 0] },
    withdraw: {
      after: 'later block with confirmed full Core credit and withdrawable amount',
      to: writer, method: 'sendRawAction(bytes)', recipient: account,
      // Action 13 ABI field order. Core USDC wei has 8 decimals, EVM has 6.
      action: { version: 1, id: 13, destination: system, subAccount: zero,
        sourceDex: 0, destinationDex: 0xffffffff, token: 0, wei: (amount * 100n).toString() }
    }
  }
}

function units(n) {
  check(typeof n === 'string' && /^(0|[1-9]\d{0,19})$/.test(n) && BigInt(n) <= u64, 'bad USDC units')
  return BigInt(n)
}

function cross(account, e) {
  check(e.chainId === chainId && address(e.account) === owner(account), 'wrong network or account')
  check(isDeepStrictEqual(e.checkpoint, checkpoint), 'wrong testnet deployment')
  // https://hyperliquid.gitbook.io/hyperliquid-docs/trading/account-abstraction-modes
  check(e.abstraction === 'disabled' && e.activated === true && e.mode === 'cross', 'requires an activated cross account')
}

function isReceipt(r) {
  return r.status === 1 && typeof r.txHash === 'string' && /^0x[\da-f]{64}$/.test(r.txHash) &&
    !/^0x0+$/.test(r.txHash) && index(r.logIndex)
}

function checkDeposit(account, amount, evm, d) {
  check(isDeepStrictEqual(d.call, plan(account, amount).deposit) &&
    address(d.token) === token && address(d.from) === account &&
    address(d.to) === wallet && units(d.amount) === amount &&
    units(d.evm) === evm - amount, 'deposit mismatch')
}

// A single, isolated, fee-free (in USDC) rehearsal. All block fields are EVM
// observation heights, even for Core snapshots. The queue/debit links and
// balances are supplied observations, never proofs. Only accept a contiguous
// prefix. Replaying the same prefix recomputes totals without mutating a ledger.
export function reconcile(account, amount, e) {
  const intent = plan(account, amount)
  account = intent.account
  cross(account, e)
  check(address(e.token) === token, 'wrong asset')
  const { before, deposit, credit, queue, debit, delivery } = e
  const evm = units(before.evm)
  const core = units(before.core)
  check(index(before.block) && before.block >= Number(checkpoint.number) &&
    address(before.account) === account && before.positions === 0 && before.openOrders === 0 &&
    evm >= amount && core + amount <= u64, 'invalid starting state')
  const steps = [before, deposit, credit, queue, debit, delivery]
  const seen = new Set()
  let last = 0
  for (let i = 1; i < steps.length; i++) {
    const step = steps[i]
    if (step === undefined) continue
    check(last === i - 1 && index(step.block) && step.block > steps[last].block, 'gap or stale observation')
    last = i
    if (i % 2 === 1) {
      check(isReceipt(step) && !seen.has(step.txHash), 'invalid receipt')
      seen.add(step.txHash)
    } else {
      check(address(step.account) === account && step.positions === 0 && step.openOrders === 0,
        'wrong or non-flat Core account')
    }
  }
  if (deposit) checkDeposit(account, amount, evm, deposit)
  if (credit) {
    check(credit.depositTxHash === deposit.txHash && units(credit.core) === core + amount &&
      units(credit.withdrawable) >= amount && units(credit.withdrawable) <= core + amount,
    'Core credit or withdrawable mismatch')
  }
  if (queue) {
    check(address(queue.account) === account && address(queue.writer) === writer &&
      isDeepStrictEqual(queue.action, intent.withdraw.action), 'wrong withdrawal action')
  }
  if (debit) {
    check(debit.queueTxHash === queue.txHash && units(debit.core) === core, 'Core debit mismatch')
  }
  if (delivery) {
    check(delivery.queueTxHash === queue.txHash && address(delivery.token) === token &&
      address(delivery.from) === wallet && address(delivery.to) === account &&
      units(delivery.amount) === amount && units(delivery.evm) === evm, 'return mismatch')
  }
  const at = n => last >= n ? intent.amount : '0'
  return {
    stage: ['reserved', 'sent', 'credited', 'queued', 'debited', 'returned'][last],
    // Cumulative flows, followed by disjoint locations of this principal.
    sent: at(1), credited: at(2), debited: at(4), returned: at(5),
    atAccount: last === 0 || last === 5 ? intent.amount : '0',
    atCore: last === 2 || last === 3 ? intent.amount : '0',
    inTransit: last === 1 || last === 4 ? intent.amount : '0',
    simulationOnly: true, roundTripVerified: false, fillsVerified: false, reduceOnlyVerified: false, collateralCredit: '0'
  }
}

export function demo() {
  const account = '0x' + '1'.repeat(40)
  const amount = '2000000'
  const tx = n => '0x' + n.repeat(64)
  const flat = { account, positions: 0, openOrders: 0 }
  const transfer = { amount, token, logIndex: 0, status: 1 }
  const base = Number(checkpoint.number)
  const evidence = {
    chainId, checkpoint: { ...checkpoint }, token, account, mode: 'cross', abstraction: 'disabled', activated: true,
    before: { ...flat, block: base, evm: '3000000', core: '0' },
    deposit: { ...transfer, call: plan(account, BigInt(amount)).deposit,
      block: base + 1, txHash: tx('1'), from: account, to: wallet, evm: '1000000' },
    credit: { ...flat, block: base + 2, depositTxHash: tx('1'), core: amount, withdrawable: amount },
    queue: { status: 1, block: base + 3, txHash: tx('2'), logIndex: 1, account, writer,
      action: plan(account, BigInt(amount)).withdraw.action },
    debit: { ...flat, block: base + 4, queueTxHash: tx('2'), core: '0' },
    delivery: { ...transfer, block: base + 5, txHash: tx('3'), queueTxHash: tx('2'),
      from: wallet, to: account, evm: '3000000' }
  }
  return { account, amount, evidence }
}

// /info returns decimal strings (userFills, orderStatus, clearinghouseState).
// Keep Core prices and sizes as integers at 1e8 scale, and dollars at 1e6.
function fixed(s, places = 8) {
  check(typeof s === 'string' && /^-?(0|[1-9]\d{0,19})(?:\.\d{1,8})?$/.test(s), 'bad decimal')
  const [whole, frac = ''] = s.replace(/^-/, '').split('.')
  check(frac.length <= places, 'excess precision')
  return (s.startsWith('-') ? -1n : 1n) * BigInt(whole + frac.padEnd(places, '0'))
}

// /info userFunding, not fundingHistory (rates only). Keep sub-micro
// payments raw rather than rounding them into a USDC amount.
export function fundingRow({ delta: d, time, hash }) {
  check(d?.type === 'funding' && ['BTC', 'ETH'].includes(d.coin) &&
    Number.isSafeInteger(time) && time >= 0 && typeof hash === 'string' &&
    /^0x[0-9a-f]{64}$/i.test(hash), 'invalid userFunding row')
  const decimal = x => typeof x === 'string' && /^-?\d+(\.\d+)?$/.test(x)
  const amount = typeof d.usdc === 'string' ? d.usdc.trim() : null
  check(decimal(amount) && decimal(d.fundingRate), 'invalid funding amount or rate')
  const size = fixed(d.szi)
  const exact = (amount.split('.')[1]?.length ?? 0) <= 6
  return { market: d.coin, time, hash, rateRaw: d.fundingRate, positionE8: String(size),
    side: size < 0n ? 'short' : size > 0n ? 'long' : 'flat',
    usdcRaw: d.usdc, reportedUsdcE6: exact ? String(fixed(amount, 6)) : null }
}

function tradeAmounts(t) {
  const size = fixed(t.sz)
  const price = fixed(t.px, 6)
  const product = price * size
  check(size > 0n && price > 0n && product % 100000000n === 0n, 'invalid execution or inexact USD notional')
  // Testnet meta: BTC szDecimals=5, ETH=4. Perps have 6-szDecimals price places.
  const eth = t.coin === 'ETH'
  check((eth || t.coin === 'BTC') && size % (eth ? 10000n : 1000n) === 0n &&
    price % (eth ? 10000n : 100000n) === 0n, 'unsupported market precision')
  return { [eth ? 'sizeEthE8' : 'sizeBtcE8']: String(size), priceUsdE6: String(price), notionalUsdE6: String(product / 100000000n) }
}

// Public market trades cannot identify an account fill or its charges.
export function reportTrade(t) {
  check(['BTC', 'ETH'].includes(t?.coin) && ['A', 'B'].includes(t.side) && index(t.tid) && index(t.time), 'invalid perp trade')
  return { source: 'unverified_hl_recent_trades', coin: t.coin, time: t.time, tradeId: String(t.tid),
    side: t.side === 'A' ? 'ask' : 'bid', ...tradeAmounts(t), feeUsdcE6: null, closedPnlRaw: null,
    settlementEligible: false, collateralCredit: '0', fillsVerified: false, readOnly: true }
}

function snapshot(state, market) {
  check(index(state.time) && Array.isArray(state.assetPositions) &&
    state.assetPositions.length <= (market ? 2 : 1), 'unexpected cross account')
  const sizes = new Map()
  for (const { position: p } of state.assetPositions) {
    check((p?.coin === 'BTC' || (market && p?.coin === 'ETH')) && p.leverage.type === 'cross' &&
      !sizes.has(p.coin), 'duplicate, isolated or unsupported position')
    sizes.set(p.coin, fixed(p.szi))
  }
  const equity = fixed(state.crossMarginSummary.accountValue, 6)
  const maintenance = fixed(state.crossMaintenanceMarginUsed, 6)
  check(maintenance >= 0n, 'negative maintenance')
  return { size: sizes.get(market ?? 'BTC') ?? 0n, equity, maintenance,
    other: sizes.get(market === 'ETH' ? 'BTC' : 'ETH') ?? 0n }
}

// Only check a single order within a quiet interval. Supply fills for its oid
// in execution order. A consistent result cannot attest venue execution.
export function auditOrder(intent, e) {
  cross(intent.account, e)
  check(index(e.readyBlock) && e.readyBlock >= Number(checkpoint.number) &&
    index(e.queueBlock) && e.queueBlock > e.readyBlock, 'Core account not ready in earlier block')
  check(cloidValid(intent.cloid) &&
    ['A', 'B'].includes(intent.side) && typeof intent.reduceOnly === 'boolean', 'invalid intent')
  const coin = intent.coin === undefined ? 'BTC' : intent.coin
  check(coin === 'BTC' || coin === 'ETH', 'unsupported market')
  const before = snapshot(e.before, coin)
  const after = snapshot(e.after, coin)
  check(before.other === after.other, 'other market changed during order')
  const { order, status } = e.orderStatus.order
  const size = fixed(intent.origSz)
  const limit = fixed(intent.limitPx)
  check(e.orderStatus.status === 'order' && ['open', 'filled', 'canceled'].includes(status) &&
    order.coin === coin && order.orderType === 'Limit' && order.cloid === intent.cloid &&
    index(order.oid) && order.side === intent.side && order.reduceOnly === intent.reduceOnly &&
    size > 0n && size === fixed(order.origSz) && limit > 0n && limit === fixed(order.limitPx),
  'missing or mismatched limit order')
  check(index(order.timestamp) && order.timestamp > e.before.time && order.timestamp < e.after.time &&
    Array.isArray(e.fills), 'order outside observation window')
  const buy = order.side === 'B'
  const seen = new Set()
  let position = before.size
  let filled = 0n
  let fees = 0n
  let notional = 0n
  const venueFills = []
  let time = order.timestamp
  for (const fill of e.fills) {
    check(index(fill.tid) && !seen.has(fill.tid) && fill.oid === order.oid &&
      fill.side === order.side && fill.coin === coin && fill.feeToken === 'USDC' &&
      index(fill.time) && fill.time >= time && fill.time < e.after.time &&
      fixed(fill.startPosition) === position, 'duplicate or unrelated fill')
    seen.add(fill.tid)
    time = fill.time
    const px = fixed(fill.px)
    const sz = fixed(fill.sz)
    check(sz > 0n && px > 0n && (buy ? px <= limit : px >= limit), 'invalid execution')
    if (order.reduceOnly) check(buy ? position <= -sz : position >= sz, 'reduce-only violation')
    position += buy ? sz : -sz
    filled += sz
    // HL fee already includes builderFee. Preserve closedPnl verbatim,
    // without inferring its fee treatment or treating missing as zero.
    const fee = fixed(fill.fee, 6)
    fees += fee
    if (fill.closedPnl !== undefined) fixed(fill.closedPnl)
    const amounts = tradeAmounts(fill)
    notional += BigInt(amounts.notionalUsdE6)
    venueFills.push({ tid: fill.tid, ...amounts, feeUsdcE6: fee.toString(),
      builderFeeUsdcE6: fill.builderFee === undefined ? null : String(fixed(fill.builderFee, 6)),
      closedPnlRaw: fill.closedPnl ?? null })
  }
  check(position === after.size && filled <= size && (status === 'filled') === (filled === size) &&
    (status !== 'open' || fixed(order.sz) === size - filled), 'inconsistent fills or position')
  return {
    // Only a flat start makes the order VWAP an opening entry. Keep an exact ratio.
    localExecution: { notionalUsdE6: String(notional), openingEntryUsdE6Ratio: before.size === 0n && filled > 0n
      ? { numerator: String(notional * 100000000n), denominator: String(filled) } : null },
    venueReport: { source: 'unverified_hl_user_fills', settlementEligible: false, fills: venueFills },
    market: coin, stage: filled === size ? 'filled' : filled ? 'partial' : 'unfilled',
    filledE8: filled.toString(), positionE8: position.toString(), feesE6: fees.toString(),
    reduceOnlyFilled: order.reduceOnly && filled > 0n, simulationOnly: true, roundTripVerified: false, fillsVerified: false, reduceOnlyVerified: false, collateralCredit: '0',
    crossEquityE6: after.equity.toString(), crossMaintenanceE6: after.maintenance.toString()
  }
}

// Quiet BTC-only interval, excluding funding, fills and any other transfers.
// Market moves can change accountValue even when principal is unchanged.
export function auditCrossTopUp(account, amount, e) {
  const intent = plan(account, amount)
  cross(intent.account, e)
  const { before, after, deposit, credit } = e
  const start = snapshot(before)
  const end = snapshot(after)
  check(before.time < after.time && start.size !== 0n && start.size === end.size, 'position changed')
  check(address(e.token) === token && index(before.block) && before.block >= Number(checkpoint.number) &&
    isReceipt(deposit) && index(deposit.block) && deposit.block > before.block &&
    index(after.block) && after.block > deposit.block, 'invalid deposit interval')
  checkDeposit(intent.account, amount, units(before.evm), deposit)
  check(credit.block > deposit.block && credit.block <= after.block && index(credit.block) &&
    credit.depositTxHash === deposit.txHash && address(credit.account) === intent.account &&
    units(credit.amount) === amount &&
    fixed(after.crossMarginSummary.totalRawUsd, 6) -
      fixed(before.crossMarginSummary.totalRawUsd, 6) === amount, 'missing cross credit')
  return {
    mode: 'cross', credited: intent.amount, simulationOnly: true, roundTripVerified: false, fillsVerified: false, reduceOnlyVerified: false, collateralCredit: '0',
    equityBefore: start.equity.toString(), equityAfter: end.equity.toString(),
    maintenanceBefore: start.maintenance.toString(), maintenanceAfter: end.maintenance.toString()
  }
}

export function receipt(txHash) {
  return inspect(txHash, { rpc, chainId, token, snapshot: pinnedBlock, epoch: checkpoint.hash, first: Number(checkpoint.number) })
}
