// https://eips.ethereum.org/EIPS/eip-20#transfer-1
// https://ethereum.org/developers/docs/apis/json-rpc/#eth_gettransactionreceipt
const transfer = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'
const hash = s => typeof s === 'string' && /^0x[0-9a-f]{64}$/.test(s) && BigInt(s) !== 0n
function check(ok) {
  if (!ok) throw new Error('invalid, removed or inconsistent EVM receipt')
}
function index(s) {
  check(typeof s === 'string' && /^0x(?:0|[1-9a-f][0-9a-f]*)$/.test(s) && Number.isSafeInteger(Number(s)))
  return Number(s)
}
function address(topic) {
  check(typeof topic === 'string' && /^0x0{24}[0-9a-f]{40}$/i.test(topic))
  return '0x' + topic.slice(-40).toLowerCase()
}

// Keep all matching token logs separate. A single successful EVM transaction
// can precede several independent Core outcomes. No finality or account credit.
export async function inspect(txHash, { rpc, snapshot, chainId, token, epoch, first = 0 }) {
  check(hash(txHash))
  const head = index(await snapshot())
  const r = await rpc('eth_getTransactionReceipt', [txHash])
  const out = { chainId, token, epoch, txHash, head, readOnly: true, finalityVerified: false,
    coreVerified: false, collateralCredit: '0', transfers: [] }
  if (r === null) return { ...out, found: false }
  const block = index(r.blockNumber)
  const txIndex = index(r.transactionIndex)
  const status = index(r.status)
  check(r.transactionHash === txHash && hash(r.blockHash) && block >= first && block <= head &&
    Array.isArray(r.logs) && (status === 1 || (status === 0 && !r.logs.length)))
  const at = await rpc('eth_getBlockByNumber', [r.blockNumber, false])
  check(at.hash === r.blockHash && at.number === r.blockNumber && Array.isArray(at.transactions) &&
    at.transactions.indexOf(txHash) === txIndex && at.transactions.lastIndexOf(txHash) === txIndex)
  const seen = new Set()
  for (const log of r.logs) {
    const logIndex = index(log.logIndex)
    check(!seen.has(logIndex) && log.removed === false && log.transactionHash === txHash &&
      log.blockHash === r.blockHash && log.blockNumber === r.blockNumber &&
      log.transactionIndex === r.transactionIndex && Array.isArray(log.topics))
    seen.add(logIndex)
    if (log.address.toLowerCase() !== token || log.topics[0] !== transfer) continue
    check(log.topics.length === 3 && typeof log.data === 'string' && /^0x[0-9a-f]{64}$/i.test(log.data))
    out.transfers.push({ logIndex, from: address(log.topics[1]), to: address(log.topics[2]),
      amount: BigInt(log.data).toString() })
  }
  return { ...out, found: true, block, blockHash: r.blockHash, txIndex, status }
}

// Match a prior expectation against one event, never the sum of a transaction.
// ERC-20 endpoints do not identify the native account or prove settlement.
export async function matchTransfer(api, txHash, blockHash, logIndex, from, to, amount) {
  const endpoint = s => typeof s === 'string' && /^0x[0-9a-f]{40}$/.test(s) && BigInt(s) !== 0n
  check(hash(blockHash) && typeof logIndex === 'string' && /^(0|[1-9]\d{0,15})$/.test(logIndex) &&
    Number.isSafeInteger(Number(logIndex)) && endpoint(from) && endpoint(to) && from !== to &&
    typeof amount === 'string' && /^[1-9]\d{0,19}$/.test(amount) && BigInt(amount) < 2n ** 64n)
  const { transfers, ...observation } = await api.receipt(txHash)
  check(observation.found && observation.status === 1 && observation.txHash === txHash &&
    observation.blockHash === blockHash)
  const event = transfers.find(t => t.logIndex === Number(logIndex))
  check(event && event.from === from && event.to === to && event.amount === amount)
  return { ...observation, transfer: event }
}

// Display only. No external observation supplies the local execution stage.
export function localExecutionPhase(local, cancelled) {
  if (cancelled) return 'cancelled_unsent'
  if (local.delivery) return local.delivery
  if (local.outcome === 'failed') return 'core_rejected'
  if (local.outcome === 'executed') return local.due === '0' ? 'core_executed' : 'pending_delivery'
  return local.request == null ? 'reserved' : 'pending_core'
}
