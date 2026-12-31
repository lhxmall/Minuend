// Lighter EVM devnet 1.4.0 only. Re-pin after every reset, even if the chain ID is unchanged.
// https://docs.lighter.xyz/evm/changelog
// https://docs.lighter.xyz/evm/chain-info
// https://docs.lighter.xyz/evm/interop/tokens/token-transfers
import { inspect } from './receipt.mjs'
import { createHash } from 'node:crypto'

const rpcURL = 'https://evm-rpc.devnet.lighterevm.axiom.xyz'
const api = 'https://core-api.devnet.lighterevm.axiom.xyz/api/v1/'
const chainId = 19529
const coreChainId = 300 // shared with another environment, never use by itself
const genesis = '0xc805de65c9bc3d4069873815d1055d52e0549d72721f8fa99251cd44fd43b16b'
const token = '0x53364c499376d259a9c4332255cbfaf3ea14d678'
const gateway = '0xf305609fd49d553c5e0d64ce330bb8e7457ecf39'
const readCore = '0x6600000000000000000000000000000000000000'
const manager = '0x6600000000000000000000000000000000000001'
const messenger = '0x6600000000000000000000000000000000000003'
const entrypoint = '0x6600000000000000000000000000000000000009'
const system = '0x7' + 'f'.repeat(39)
const deployment = { chainId, coreChainId, genesis, token, gateway, assetIndex: 3, tickSize: '1', decimals: 6 }
const unverified = { roundTripVerified: false, fillsVerified: false, reduceOnlyVerified: false }
const isIndex = n => Number.isSafeInteger(n) && n >= 0

function check(condition, message) {
  if (!condition) throw new Error('Lighter: ' + message)
}

function owner(value) {
  check(typeof value === 'string' && /^0x[\da-f]{40}$/i.test(value), 'invalid address')
  const account = value.toLowerCase()
  check(BigInt(account) !== 0n && ![token, gateway, readCore, manager, messenger, entrypoint, system]
    .includes(account), 'invalid smart account')
  return account
}

// Use canonical decimal strings for identifiers and amounts, never JSON numbers.
function uint(value, bits = 64) {
  check(typeof value === 'string' && /^(0|[1-9]\d{0,77})$/.test(value) &&
    BigInt(value) < (1n << BigInt(bits)), 'invalid uint' + bits)
  return BigInt(value)
}

function words(data) {
  check(typeof data === 'string' && /^0x(?:[\da-fA-F]{64})+$/.test(data), 'invalid ABI words')
  return data.slice(2).match(/.{64}/g).map(w => BigInt('0x' + w))
}

async function json(url, options) {
  const r = await fetch(url, { ...options, signal: AbortSignal.timeout(20000), redirect: 'error' })
  check(r.ok, 'HTTP ' + r.status)
  return r.json()
}

async function rpc(method, params = []) {
  const r = await json(rpcURL, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params })
  })
  check(r.jsonrpc === '2.0' && r.id === 1 && !r.error &&
    (r.result != null || (method === 'eth_getTransactionReceipt' && r.result === null)), 'invalid ' + method)
  return r.result
}

const call = (to, data, block) => rpc('eth_call', [{ to, data }, block])

async function snapshot() {
  const [chain, origin, block] = await Promise.all([
    rpc('eth_chainId'), rpc('eth_getBlockByNumber', ['0x0', false]), rpc('eth_blockNumber')
  ])
  check(chain === '0x4c49' && origin.hash === genesis, 'unexpected network or devnet reset')
  check(/^0x[1-9a-f][\da-f]*$/.test(block) && isIndex(Number(block)), 'invalid block')
  return block
}

export async function probe() {
  const block = await snapshot()
  const contracts = { token, gateway, manager, messenger, entrypoint }
  const codes = Object.entries(contracts).map(async ([name, to]) => {
    const code = await rpc('eth_getCode', [to, block])
    check(/^0x(?:[\da-f]{2})+$/i.test(code) && !/^0x0+$/.test(code), 'no code at ' + name)
    // Fingerprint deployed bytecode for audit. This does not authenticate proxy implementations.
    return [name, createHash('sha256').update(Buffer.from(code.slice(2), 'hex')).digest('hex')]
  })
  const [fingerprints, config, decimals, details] = await Promise.all([
    Promise.all(codes),
    call(manager, '0x7a0569b5' + '3'.padStart(64, '0'), block), // getAssetConfig(uint32)
    call(token, '0x313ce567', block), // decimals()
    json(api + 'orderBookDetails')
  ])
  const cfg = words(config) // CanonicalDomain.L1, evmToken, evmGateway, tickSize
  check(cfg.length === 4 && cfg[0] === 1n && cfg[1] === BigInt(token) &&
    cfg[2] === BigInt(gateway) && cfg[3] === BigInt(deployment.tickSize), 'asset config changed')
  check(decimals === '0x' + '6'.padStart(64, '0'), 'unexpected decimals')
  const markets = details.order_book_details.filter(m => m.symbol === 'BTC' && m.market_type === 'perp')
  const m = markets[0]
  check(details.code === 200 && markets.length === 1 && m.status === 'active' &&
    isIndex(m.market_id) && m.market_id < 255 && isIndex(m.supported_size_decimals) &&
    isIndex(m.supported_price_decimals), 'missing active BTC perpetual')
  const book = await json(api + 'orderBookOrders?market_id=' + m.market_id + '&limit=10')
  check(book.code === 200 && Array.isArray(book.bids) && Array.isArray(book.asks), 'invalid BTC book')
  return {
    ...deployment, ...contracts, block, codeSha256: Object.fromEntries(fingerprints),
    market: { coin: m.symbol, marketId: m.market_id, szDecimals: m.supported_size_decimals,
      pxDecimals: m.supported_price_decimals, bids: book.bids.length, asks: book.asks.length },
    readOnly: true, ...unverified
  }
}

// https://docs.lighter.xyz/evm/interop/reading-core-from-evm
// READ_CORE uses packed inputs but ABI-encoded (uint8 or bool, bytes) outputs.
function unpack(hex) {
  const [status, offset, length, ...data] = words(hex)
  check(offset === 64n && length === BigInt(data.length * 32) && status <= 2n, 'bad READ_CORE tuple')
  return { status: Number(status), data }
}

export function decodeResult(hex, operation) {
  check(['sendToCore', 'sendToEvm', 'createOrder'].includes(operation), 'unexpected write')
  const { status, data } = unpack(hex)
  if (status === 0 || (status === 1 && operation === 'createOrder')) {
    check(data.length === 0, 'expected empty response')
    return { status }
  }
  check(data.length === 1, 'expected one response word')
  if (status === 2) {
    // registerSendToCore has no status-2 response in 1.4.0. Zero acceptance is status 1.
    check(operation !== 'sendToCore' && data[0] > 0n && data[0] < 2n ** 32n, 'invalid failure')
    return { status, errorCode: Number(data[0]) }
  }
  if (operation === 'sendToEvm') {
    check(data[0] === 0n, 'unexpected sendToEvm response')
    return { status }
  }
  return { status, acceptedAmount: String(uint(String(data[0]))) }
}

export function decodeOrder(hex) {
  const { status, data } = unpack(hex)
  if (status === 0) {
    check(data.length === 0, 'unexpected missing order data')
    return { found: false }
  }
  check(status === 1 && data.length === 5 && data[0] <= 4n, 'bad order status')
  const [state, filled, size, price, trigger] = data
  check(filled < 2n ** 48n && size < 2n ** 48n && price < 2n ** 32n &&
    trigger < 2n ** 32n, 'bad order fields')
  // Even a terminal "filled" order can have less than the requested quantity traded.
  return { found: true, state: Number(state), filledBaseAmount: String(filled),
    amount: String(size), price: String(price), triggerPrice: String(trigger) }
}

// Read the EVM-controlled master only. Unified collateral is signed, excludes unrealized
// PnL and isolated margin, and is not a measure of withdrawable USDC.
async function balances(account, block) {
  const address = account.slice(2)
  const [rawCore, rawEvm] = await Promise.all([
    call(readCore, '0x0001' + address + '00', block), // isL1Account=false
    call(token, '0x70a08231' + address.padStart(64, '0'), block) // balanceOf(address)
  ])
  const evm = words(rawEvm)
  check(evm.length === 1, 'invalid EVM balance')
  const out = { account, evmBalance: String(evm[0]) }
  const { status, data } = unpack(rawCore)
  if (!status) {
    check(data.length === 0, 'unexpected master account')
    return { ...out, found: false }
  }
  const [type, index, master, l1, evmOwner, collateral] = data
  check(status === 1 && data.length === 6 && type === 0n && index < 2n ** 47n &&
    master < 2n ** 48n && l1 === 0n && evmOwner === BigInt(account), 'wrong EVM master')
  const signed = BigInt.asIntN(256, collateral)
  check(BigInt.asIntN(128, signed) === signed, 'invalid collateral')
  return { ...out, found: true, accountIndex: String(index), collateralBaseAmount: String(signed) }
}

// A public observation, never proof of the request's sender, operation, fill or delivery.
export async function observe(reqId, operation, account) {
  if (account !== undefined) account = owner(account)
  check(['sendToCore', 'sendToEvm', 'createOrder'].includes(operation), 'unexpected write')
  const id = uint(reqId)
  const packed = id.toString(16).padStart(16, '0')
  const block = await snapshot()
  const [status, counter] = await Promise.all([
    call(readCore, '0x0000' + packed, block), call(messenger, '0x8997ce4e', block) // reqId()
  ])
  const next = words(counter)
  check(next.length === 1 && next[0] < 2n ** 64n, 'bad request counter')
  const result = decodeResult(status, operation)
  check(!result.status || id < next[0], 'unissued request')
  const out = { chainId, genesis, reqId, operation, block: Number(block), ...result,
    issued: id < next[0], readOnly: true, ...unverified }
  if (operation === 'createOrder') {
    out.order = decodeOrder(await call(readCore, '0x000a' + packed, block))
    check(out.order.found === (result.status === 1), 'inconsistent order status')
  }
  if (account !== undefined) out.balances = await balances(account, block)
  return out
}

// https://docs.lighter.xyz/evm/interop/tokens/token-transfers/evm-and-core
// Descriptions only. The withdrawal size and master index cannot be decided at deposit time.
export function plan(account, amount) {
  account = owner(account)
  const units = String(amount)
  const tick = BigInt(deployment.tickSize)
  check(typeof amount === 'bigint' && amount > 0n && amount % tick === 0n &&
    amount / tick < 2n ** 64n, 'invalid USDC amount')
  return {
    ...deployment, account, dryRun: true, amount: units,
    requires: ['probe', 'empty smart account on Core', 'EVM gas', 'zero initial allowance'],
    approve: { to: token, method: 'approve(address,uint256)', args: [manager, units] },
    deposit: { to: manager, method: 'sendToCore(uint32,address,bool,uint256,uint8)',
      args: [3, account, false, units, 0], value: '0' },
    withdraw: { to: manager, method: 'sendToEvm(uint48,uint32,address,uint8,uint64)',
      after: 'later READ_CORE success, EVM master lookup, positive acceptedAmount and available balance',
      args: ['$accountIndex', 3, account, 0, '$acceptedAmount'], maxBaseAmount: String(amount / tick) }
  }
}

function hash(value) {
  check(typeof value === 'string' && /^0x[\da-f]{64}$/.test(value) && BigInt(value) !== 0n,
    'invalid transaction hash')
  return value
}

// One isolated, zero-fee, no-trade experiment. Inputs are normalized evidence, including
// decoded WriteToCore events, READ_CORE results, event_info and balance observations.
// This checks consistency only. It cannot authenticate the inputs or credit the ledger.
export function reconcile(expectedAccount, expectedAmount, e) {
  const intent = plan(expectedAccount, expectedAmount)
  check(intent.account === e.account && intent.amount === e.amount, 'wrong intent')
  for (const [key, value] of Object.entries(deployment)) check(e[key] === value, 'wrong ' + key)
  const { account, deposit: d, withdrawal: w, refund, delivery } = e
  const amount = uint(e.amount)
  const tick = uint(e.tickSize)
  check(owner(account) === account && amount > 0n && amount % tick === 0n, 'bad plan')
  const seen = new Set()
  function receipt(r) {
    check(r.chainId === chainId && r.genesis === genesis && r.token === token &&
      isIndex(r.block) && r.block > 0 && isIndex(r.txIndex) && r.manager === manager &&
      !seen.has(hash(r.txHash)), 'wrong or repeated EVM receipt')
    const slot = r.block + '/' + r.txIndex
    check(!seen.has(slot), 'duplicate EVM slot')
    seen.add(slot)
    seen.add(r.txHash)
  }

  function request(r, operation) {
    receipt(r)
    uint(r.reqId)
    check(r.operation === operation && r.status === 1 && isIndex(r.logIndex) &&
      r.messenger === messenger && r.sender === account && r.to === account &&
      r.routeType === 0 && r.assetIndex === 3 && r.isL1Account === false, 'wrong write')
    const result = r.result
    if (result === undefined) return 0
    check(result.reqId === r.reqId && result.chainId === chainId && result.genesis === genesis &&
      result.operation === operation && result.issued === true && isIndex(result.block) &&
      result.block > r.block && [0, 1, 2].includes(result.status), 'unbound or premature result')
    if (result.status !== 1) {
      check(result.eventInfo == null && result.acceptedAmount == null &&
        result.before == null && result.after == null, 'unexpected credit')
      if (!result.status) check(result.errorCode == null, 'pending with failure')
      if (result.status === 2) {
        check(operation === 'sendToEvm' && isIndex(result.errorCode) &&
          result.errorCode > 0 && result.errorCode < 2 ** 32, 'invalid failure')
      }
    } else {
      check(result.errorCode == null && result.evmAddress === account &&
        result.isL1Account === false && result.accountType === 0 && result.positions === 0 &&
        result.openOrders === 0, 'wrong or non-flat Core account')
      uint(result.accountIndex, 47)
    }
    return result.status
  }

  const ds = request(d, 'sendToCore')
  check(d.amount === e.amount && uint(d.before, 256) - uint(d.after, 256) === amount,
    'EVM debit mismatch')
  let accepted = 0n, due = 0n, scheduled = 0n, ws = 0
  if (ds === 1) {
    const c = d.result
    const info = c.eventInfo
    accepted = uint(c.acceptedAmount) * tick
    check(accepted <= amount && info.a === c.accountIndex && info.c === c.acceptedAmount &&
      uint(c.before) === 0n && c.after === c.acceptedAmount, 'Core credit mismatch')
    due = amount - accepted
    if (due) check(hash(info.reh) !== d.txHash, 'refund reuses deposit')
    else check(info.reh === '', 'unexpected refund hash')
  }
  if (w !== undefined) {
    check(accepted > 0n && w.block > d.result.block && uint(w.reqId) > uint(d.reqId) &&
      w.txHash !== d.result.eventInfo.reh &&
      w.accountIndex === d.result.accountIndex && w.baseAmount === d.result.acceptedAmount,
    'withdrawal does not match confirmed credit')
    ws = request(w, 'sendToEvm')
    if (ws === 1) {
      const c = w.result
      const info = c.eventInfo
      check(c.accountIndex === w.accountIndex && c.before === w.baseAmount && c.after === '0' &&
        info.er === account && info.c === w.baseAmount && info.ae === '' &&
        !seen.has(hash(info.eh)) && info.eh !== d.result.eventInfo.reh, 'Core debit mismatch')
      scheduled = accepted
    }
  }

  // The two deliveries can arrive in either order. Require both the Core-scheduled
  // transaction hash and an independent EVM receipt and balance delta for each.
  let lost = 0n
  function received(r, origin, expected, txHash) {
    if (r === undefined) return 0n
    receipt(r)
    check(expected > 0n && r.reqId === origin.reqId && r.txHash === txHash &&
      r.block > origin.block && r.from === system && r.to === account &&
      r.amount === String(expected), 'unexpected delivery')
    const delta = uint(r.after, 256) - uint(r.before, 256)
    if (r.status === 0) {
      check(delta === 0n && r.logIndex == null, 'reverted transfer has credit')
      lost += expected // No automatic retry on this deployment.
      return 0n
    }
    check(r.status === 1 && isIndex(r.logIndex) && delta === expected, 'EVM delivery mismatch')
    return delta
  }
  const refunded = received(refund, d, due, d.result?.eventInfo?.reh)
  const returned = received(delivery, w, scheduled, w?.result?.eventInfo?.eh)
  const credits = [refund, delivery].filter(Boolean)
    .sort((a, b) => a.block - b.block || a.txIndex - b.txIndex)
  let last = d
  for (const r of credits) {
    check((r.block > last.block || (r.block === last.block && r.txIndex > last.txIndex)) &&
      r.before === last.after, 'non-contiguous EVM balances')
    last = r
  }
  const depositPending = ds ? 0n : amount
  const refundPending = refund ? 0n : due
  const returnPending = delivery ? 0n : scheduled
  const coreRemaining = accepted - scheduled
  const pending = depositPending + refundPending + returnPending
  check(pending + coreRemaining + lost + refunded + returned === amount, 'non-conserving record')
  const status = lost ? 'loss' : ws === 2 ? 'failed' : pending || (w && !ws) ? 'pending'
    : coreRemaining ? 'on-core' : returned ? 'roundtrip' : 'refunded'
  return {
    venue: 'lighter', account, status, amount: e.amount, accepted: String(accepted),
    refundDue: String(due), refunded: String(refunded), returned: String(returned),
    depositPending: String(depositPending), refundPending: String(refundPending),
    returnPending: String(returnPending), coreRemaining: String(coreRemaining), lost: String(lost),
    ...unverified, tradingVerified: false, simulationOnly: true, collateralCredit: '0'
  }
}

// Synthetic fixture, with a partial credit, a refund and a separate return.
export function demo(account = '0x' + '1'.repeat(40), amount = 1500000000n) {
  const p = plan(account, amount)
  account = p.account
  const due = amount / 5n
  const base = String((amount - due) / uint(p.tickSize))
  const index = '70368744177664'
  const tx = n => '0x' + n.repeat(64)
  const evm = { chainId, genesis, token, manager, to: account, status: 1, logIndex: 1, txIndex: 0 }
  const write = { ...evm, sender: account, messenger, routeType: 0, assetIndex: 3, isL1Account: false }
  const read = { chainId, genesis, issued: true, status: 1, accountIndex: index,
    evmAddress: account, accountType: 0, isL1Account: false, positions: 0, openOrders: 0 }
  const evidence = {
    ...deployment, account, amount: p.amount,
    deposit: { ...write, operation: 'sendToCore', reqId: '20', block: 10, txHash: tx('a'),
      amount: p.amount, before: p.amount, after: '0',
      result: { ...read, operation: 'sendToCore', reqId: '20', block: 11, before: '0', after: base,
        acceptedAmount: base, eventInfo: { a: index, c: base, reh: due ? tx('b') : '' } } },
    ...(due ? { refund: { ...evm, reqId: '20', block: 12, txHash: tx('b'), from: system,
      amount: String(due), before: '0', after: String(due) } } : {}),
    withdrawal: { ...write, operation: 'sendToEvm', reqId: '22', block: 13, txHash: tx('c'),
      accountIndex: index, baseAmount: base,
      result: { ...read, operation: 'sendToEvm', reqId: '22', block: 14, before: base, after: '0',
        eventInfo: { er: account, c: base, ae: '', eh: tx('d') } } },
    delivery: { ...evm, reqId: '22', block: 15, txHash: tx('d'), from: system,
      amount: String(amount - due), before: String(due), after: p.amount }
  }
  return { account, amount: p.amount, evidence }
}

export function receipt(txHash) {
  return inspect(txHash, { rpc, chainId, token, snapshot, epoch: genesis })
}
