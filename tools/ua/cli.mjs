// Node 20+. No signer, generic RPC method, custom endpoint or broadcast mode.
import { catchUp, serveCash, pullCash, serveOnce, runLocal, runRehearsal, serveNode, followNode, rehearsalStatus, syncStatus } from './sync.mjs'
import { spawnSync } from 'node:child_process'
import * as hl from './hl.mjs'
import * as lighter from './lighter.mjs'
import { demoJournal } from './journal.mjs'
import { localExecutionPhase, matchTransfer } from './receipt.mjs'

const usage = `node tools/ua/cli.mjs COMMAND hl|lighter [ARGS]
  sync-status DIR PINS               replay local signed prefix up to the pinned target
  serve-local SOURCE PINS [ENDPOINT]     serve loopback requests until SIGINT/SIGTERM
  serve-node SOURCE CASH_PINS POLICY_PINS [CASH_PORT POLICY_PORT]  serve both histories locally
  follow-node DEST CASH_PINS POLICY_PINS CASH_PORT POLICY_PORT [CASH_PORT POLICY_PORT ...]  follow ordered sources
  follow-local DEST PINS ENDPOINT [ENDPOINT ...]  use PORT or 127.x.x.x:PORT in order
  serve-rehearsal-local SOURCE CASH_PINS [PORT]  persistent loopback source
  follow-rehearsal DEST CASH_PINS PORT [PORT ...]  follow local rehearsal checkpoints
  serve-rehearsal SOURCE CASH_PINS   one local rehearsal request
  pull-rehearsal DEST CASH_PINS PORT missing rehearsal events only
  serve-once SOURCE                  one V2 loopback request, pins on stdin
  pull-local DEST ENDPOINT               request missing signed heights, pins on stdin
  catch-up DEST SOURCE               read ordered signed commitments from genesis on stdin
  overview [--holds]                 read {hl,lighter} snapshot references from stdin
  demo | fixture | journal            offline examples only
  journal lighter --refund-last       offline return before refund
  status rehearsal DIR --sync CASH_PINS POLICY_PINS [--holds]  local progress for both histories
  status MODE DIR HEIGHT PIN [--holds [--at HEIGHT PIN]]  read one pinned rehearsal or guarded snapshot
  status rehearsal DIR HEIGHT PIN --preview ID   unsigned reserved to_core funds only
  status MODE DIR HEIGHT PIN --sync SIGNED_DIR PINS   compact account and separate policy sync
  match-transfer rehearsal DIR HEIGHT PIN --local-evm  separate {id,evidence,localEvm} panel
  match-transfer MODE DIR HEIGHT PIN  compare {id,evidence} with a pinned transfer
  cash-flow rehearsal DIR FROM FROM_PIN TO TO_PIN [--page | --pages 2..4]   reconcile (FROM, TO] in micro-USDC
  pnl MODE DIR HEIGHT PIN             per-market local FIFO, fill fees and funding reports
  match-funding MODE DIR HEIGHT PIN   compare perpetual funding reports with pinned positions
  match-fills MODE DIR HEIGHT PIN     compare {account,reports} with pinned BTC/ETH fills
  plan ACCOUNT MICRO_USDC             unsigned description
  reconcile ACCOUNT MICRO_USDC        read one evidence object from stdin
  order lighter                       read {market,trade,accountIndex,account?} from stdin
  order hl                            read {trade} or {intent,evidence} from stdin
  topup hl ACCOUNT MICRO_USDC          read cross evidence from stdin
  withdrawal-report lighter          compare archived EVM event and L1 message fields only
  receipt TX_HASH                     read-only EVM transfer logs
  receipt TX_HASH BLOCK_HASH LOG_INDEX FROM TO MICRO_USDC   match one EVM event only
  probe                               read-only deployment and BTC snapshot
  observe hl ACCOUNT [CLOID]          read-only account and optional order
  observe lighter REQ_ID OPERATION [ACCOUNT]   read-only sendToCore/sendToEvm/createOrder`

async function input() {
  const chunks = []
  let bytes = 0
  for await (const chunk of process.stdin) {
    bytes += chunk.length
    if (bytes > 1024 * 1024) throw new Error('evidence exceeds 1 MiB')
    chunks.push(chunk)
  }
  const source = Buffer.concat(chunks).toString('utf8')
  const obj = JSON.parse(source)
  // Normalized vectors use unescaped ASCII. Refuse duplicate properties
  // and lossy numeric spellings, especially for blocks and event indices.
  if (source.replace(/\s+|"(?:[^"\\]|\\.)*"/g, s => s.startsWith('"') ? s : '') !== JSON.stringify(obj)) {
    throw new Error('noncanonical evidence JSON')
  }
  return obj
}

function readStatus(venue, args, at, holds = false) {
  const [mode, dir, height, pin] = args
  if (args.length !== 4 || !['guarded', 'rehearsal'].includes(mode) ||
      !/^(0|[1-9][0-9]{0,3})$/.test(height) || !/^[0-9a-f]{64}$/.test(pin)) throw new Error(usage)
  const query = at ? [holds ? 'status-holds-at' : 'status-at', ...args, String(at.height), at.commitment] : [holds ? 'status-holds' : 'status', ...args]
  const view = nativeRead(query)
  if (view.checkpoint.proof.venue !== venue || view.mode !== mode ||
      view.height !== (at?.height ?? Number(height)) || view.checkpoint.commitment !== (at?.commitment ?? pin)) throw new Error('snapshot context mismatch')
  return view
}

function nativeRead(query) {
  const result = spawnSync('minuend-watch', ['v2', ...query],
    { encoding: 'utf8', maxBuffer: 8 << 20, stdio: ['ignore', 'pipe', 'pipe'] })
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error(result.stderr.trim() || 'status failed')
  return JSON.parse(result.stdout)
}

// Balances at custody locations overlap some holds. Only the disjoint
// columns below count toward the conservation equation.
function cashFlow(venue, [mode, dir, from, startPin, to, endPin, ...extra]) {
  const first = Number(from), target = Number(to)
  const batch = extra.length === 2 && extra[0] === '--pages' && /^[2-4]$/.test(extra[1])
  const paged = batch || (extra.length === 1 && extra[0] === '--page')
  if (mode !== 'rehearsal' || (extra.length && !paged) || !/^(0|[1-9][0-9]{0,3})$/.test(from) ||
      !Number.isInteger(target) || first > target || (!paged && target - first > 64)) throw new Error(usage)
  if (!/^(0|[1-9][0-9]{0,3})$/.test(to) || ![startPin, endPin].every(p => /^[0-9a-f]{64}$/.test(p))) throw new Error(usage)
  const end = Math.min(first + 64 * (batch ? Number(extra[1]) : 1), target)
  const [events, views] = nativeRead(['cash-window', mode, dir, to, endPin, from, startPin, ...(batch ? [extra[1]] : [])])
  if (events.length !== end - first || views.length !== events.length + 1) throw new Error('incomplete cash history')
  const pages = []
  // Keep the boundary view in both slices. A zero-length range still has one opening.
  let offset = 0
  do {
    const prior = pages.at(-1)
    const page = cashStatement(venue, mode, first + offset, prior?.endPin ?? startPin, target, endPin, paged,
      events.slice(offset, offset + 64), views.slice(offset, offset + 65))
    if (prior && prior.account !== page.account) throw new Error('account mismatch')
    pages.push(page)
    offset += 64
  } while (offset < events.length)
  return batch ? pages : pages[0]
}

function cashStatement(venue, mode, first, startPin, target, endPin, paged, events, views) {
  const last = first + events.length
  let view = views.at(-1)
  const { account } = view.checkpoint.proof
  const pagePin = view.checkpoint.commitment
  if (last === target && pagePin !== endPin) throw new Error('closing commitment mismatch')
  for (const [i, v] of views.entries()) {
    if (v.height !== first + i || v.mode !== mode || v.checkpoint.proof.venue !== venue ||
        v.checkpoint.proof.account !== account || (i && v.previous_commitment !== views[i - 1].checkpoint.commitment)) {
      throw new Error('snapshot context mismatch')
    }
  }
  const buckets = ['available', 'core_available', 'reserved', 'queued_to_core', 'queued_to_wallet',
    'pending_refund', 'pending_return']
  function balances(v) {
    const { deposited, paid, fees, lost } = Object.fromEntries(v.checkpoint.proof.rows)
    const total = buckets.reduce((n, k) => n + BigInt(v[k]), 0n)
    if (total + BigInt(paid) + BigInt(fees) + BigInt(lost) !== BigInt(deposited)) {
      throw new Error('unbalanced custody history')
    }
    return { ...Object.fromEntries(buckets.map(k => [k, v[k]])), total: String(total),
      deposited, paid, fees, lost, refunded_total: v.refunded_total, returned_total: v.returned_total,
      wallet_balance: v.wallet_balance, core_balance: v.core_balance }
  }
  const delta = (a, b) => Object.fromEntries(Object.keys(a).map(k => [k, String(BigInt(b[k]) - BigInt(a[k]))]))
  const closing = balances(view)
  let after = closing
  const rows = []
  const unsettled = []
  for (let height = last; height > first; height--) {
    const event = events[height - first - 1]
    const commitment = view.checkpoint.commitment
    view = views[height - first - 1]
    const before = balances(view)
    const change = delta(before, after)
    rows.push({ height, commitment, op: event.op, id: event.id ?? event.permit?.id ?? event.fill_id ?? null,
      change: Object.fromEntries(Object.entries(change).filter(([, amount]) => amount !== '0')) })
    if (['btc_cross_fill_v1', 'eth_cross_fill_v1'].includes(event.op)) {
      unsettled.push({ height, market: event.op === 'btc_cross_fill_v1' ? 'BTC' : 'ETH',
        fillId: event.fill_id, reportedFeeE6: event.fee_e6 })
    }
    after = before
  }
  if (view.checkpoint.commitment !== startPin) throw new Error('opening commitment mismatch')
  return { reportType: 'cash-flow', schemaVersion: 1, venue, account, mode, asset: 'USDC', decimals: 6, from: first, startPin, to: last, endPin: pagePin,
    ...(paged ? { target, targetPin: endPin,
      next: last < target ? [String(last), pagePin, String(target), endPin, '--page'] : null } : {}),
    opening: after, rows: rows.reverse(), change: delta(after, closing), closing,
    unsettled: unsettled.reverse(), readOnly: true, settlementEligible: false, collateralCredit: '0' }
}

// These modes have independent histories even when their venue bindings match.
function nodePanel(venue, dir, cashPins, policyPins, holds = false) {
  const { view, sync } = rehearsalStatus(dir, cashPins)
  if (view.checkpoint.proof.venue !== venue) throw new Error('snapshot context mismatch')
  const panel = accountPanel(venue, view, dir, policyPins)
  if (holds) {
    const detail = readStatus(venue, ['rehearsal', dir, String(view.height), view.checkpoint.commitment], undefined, true)
    panel.custody.active_holds_v1 = detail.active_holds_v1
  }
  const complete = !sync.remaining && !panel.policy_sync.remaining
  return {
    ...panel, domain: 'minuend/usdc/account-panel/v2',
    custody_sync: sync, node_sync: { status: complete ? 'caught-up' : 'behind', scope: 'local-checkpoints' }
  }
}

function accountPanel(venue, view, signedDir, policyPins) {
  const { proof, commitment } = view.checkpoint
  const sync = syncStatus(signedDir, policyPins, proof)
  const { wallet_balance, core_balance, available, core_available, reserved, queued_to_core,
    queued_to_wallet, pending_refund, pending_return, refunded_total, returned_total } = view
  return {
    domain: 'minuend/usdc/account-panel/v1', venue, account: proof.account,
    asset: 'USDC', decimals: proof.decimals, settlement_eligible: false,
    custody: { mode: view.mode, height: view.height, commitment, previous: view.previous_commitment,
      wallet_balance, core_balance, available, core_available, reserved, queued_to_core,
      queued_to_wallet, pending_refund, pending_return, refunded_total, returned_total },
    markets: { BTC: view.btc_cross_v1 ?? null, ETH: view.eth_cross_v1 ?? null },
    policy_sync: { mode: 'signed', independent_history: true, ...sync }
  }
}

// Read both pinned histories before printing anything. A venue's balance is
// never a credit against obligations held at the other venue.
function overview(refs, holds) {
  const exact = (obj, fields) => obj && Object.getPrototypeOf(obj) === Object.prototype &&
    Object.keys(obj).length === fields.length && fields.every(key => Object.hasOwn(obj, key))
  if (!exact(refs, ['hl', 'lighter'])) throw new Error('expected hl and lighter references')
  const venues = {}
  const awaitingWallet = []
  for (const venue of ['hl', 'lighter']) {
    const ref = refs[venue]
    if (!exact(ref, ['mode', 'dir', 'height', 'pin', 'previous', 'account']) ||
        typeof ref.dir !== 'string' || !ref.dir || !Number.isSafeInteger(ref.height) ||
        typeof ref.pin !== 'string') throw new Error(venue + ': invalid snapshot reference')
    const view = readStatus(venue, [ref.mode, ref.dir, String(ref.height), ref.pin], undefined, holds)
    const { proof } = view.checkpoint
    if (proof.account !== ref.account || view.previous_commitment !== ref.previous ||
        proof.asset !== 0 || proof.decimals !== 6) throw new Error(venue + ': account, predecessor or asset mismatch')
    const due = BigInt(view.pending_return) + BigInt(view.pending_refund)
    if (due > 0n) awaitingWallet.push(venue)
    venues[venue] = {
      source: { kind: 'local-v2-snapshot', dir: ref.dir },
      asset: 'USDC', simulation: view.mode === 'rehearsal',
      awaiting_wallet: String(due),
      queued_total: String(BigInt(view.queued_to_core) + BigInt(view.queued_to_wallet)),
      ...view
    }
  }
  return {
    domain: 'minuend/usdc/overview/v1', shared_margin: false, ownership_verified: false,
    awaiting_wallet_venues: awaitingWallet, venues
  }
}

// A checkpoint is a reference position, not proof of the position at a
// funding timestamp. An absent position book is not a zero position.
function matchFunding(venue, args, api, { account, user, accountIndex, reports, checkpoints }, view = readStatus(venue, args)) {
  const { proof, commitment } = view.checkpoint
  if (account !== proof.account || !Array.isArray(reports) ||
      (api === hl ? user !== account || accountIndex !== undefined
        : user !== undefined || typeof accountIndex !== 'string' ||
          !/^(0|[1-9]\d{0,14})$/.test(accountIndex) || BigInt(accountIndex) >= 1n << 48n)) {
    throw new Error('invalid funding scope')
  }
  if (checkpoints !== undefined && (!Array.isArray(checkpoints) || checkpoints.length !== reports.length)) {
    throw new Error('one checkpoint per funding report required')
  }
  const cache = new Map([[view.height, view]])
  function reference(at) {
    if (!Number.isSafeInteger(at?.height) || at.height < 0 || at.height > view.height ||
        typeof at.commitment !== 'string' || !/^[0-9a-f]{64}$/.test(at.commitment)) {
      throw new Error('invalid funding checkpoint')
    }
    if (!cache.has(at.height)) {
      if (cache.size > 32) throw new Error('too many distinct historical checkpoints')
      const { checkpoint, height, btc_cross_v1, eth_cross_v1 } = readStatus(venue, args, at)
      cache.set(height, { checkpoint, height, btc_cross_v1, eth_cross_v1 })
    }
    const snapshot = cache.get(at.height)
    if (snapshot.checkpoint.commitment !== at.commitment) throw new Error('conflicting checkpoint')
    return snapshot
  }
  const seen = new Set()
  const rows = reports.map((event, i) => {
    const report = api.fundingRow(event)
    const key = JSON.stringify([report.market, api === hl ? report.time : report.fundingId])
    if (seen.has(key)) throw new Error('duplicate or ambiguous funding interval')
    seen.add(key)
    const snapshot = checkpoints === undefined ? view : reference(checkpoints[i])
    const book = report.market === 'BTC' ? snapshot.btc_cross_v1 : snapshot.eth_cross_v1
    const localPositionE8 = book?.position_e8 ?? null
    const size = book ? BigInt(localPositionE8) : null
    const localSide = !book ? null : size < 0n ? 'short' : size > 0n ? 'long' : 'flat'
    return { report, localPositionE8, localSide,
      localHeight: snapshot.height, localCommitment: snapshot.checkpoint.commitment,
      timeMappingVerified: false,
      sideMatchesSnapshot: book ? localSide === report.side : null,
      sizeMatchesSnapshot: book && report.positionE8 !== null ? localPositionE8 === report.positionE8 : null }
  })
  return { venue: proof.venue, account, mode: view.mode, height: view.height, commitment,
    source: api === hl ? 'userFunding' : 'positionFunding', accountIndex: accountIndex ?? null,
    rows, localFundingUsdcE6: null, fundingAtEventVerified: false, ownershipVerified: false,
    readOnly: true, settlementEligible: false, collateralCredit: '0' }
}

// Totals cover only the supplied comparable rows. A missing amount is
// unknown, never zero. No venue PnL or funding is folded into local FIFO.
function pnl(venue, args, api, { account, user, accountIndex, fills, funding, checkpoints }) {
  const view = readStatus(venue, args)
  const trades = matchFills(view, { account, reports: fills })
  const payments = matchFunding(venue, args, api, { account, user, accountIndex, reports: funding, checkpoints }, view)
  if (api === lighter && trades.rows.some(r => r.report && r.report.accountIndex !== accountIndex)) {
    throw new Error('different Lighter report accounts')
  }
  const sum = amounts => amounts.length ? String(amounts.reduce((n, x) => n + BigInt(x), 0n)) : null
  const markets = {}
  for (const market of ['BTC', 'ETH']) {
    const local = view[market.toLowerCase() + '_cross_v1'] ?? null
    const rows = trades.rows.filter(r => r.market === market)
    const intervals = payments.rows.filter(r => r.report.market === market)
    // Only pair fees when the proposed trade agrees on side, size and price.
    const pairs = rows.filter(r => r.fill && r.report?.feeUsdcE6 != null &&
      Object.keys(r.differences).every(k => k === 'feeUsdcE6'))
    const amounts = intervals.map(r => r.report.reportedUsdcE6).filter(x => x != null)
    markets[market] = {
      local,
      fills: {
        matched: rows.filter(r => r.status === 'matched_comparable').length,
        different: rows.filter(r => r.status === 'different').length,
        missingReport: rows.filter(r => r.status === 'missing_report').length,
        missingLocal: rows.filter(r => r.status === 'missing_local').length,
        unknownFee: rows.filter(r => r.report && r.report.feeUsdcE6 == null).length,
        comparable: pairs.length,
        pairedLocalFeesE6: sum(pairs.map(r => r.fill.fee_e6)),
        pairedReportedFeesE6: sum(pairs.map(r => r.report.feeUsdcE6)),
        reportedMinusLocalE6: sum(pairs.map(r => BigInt(r.report.feeUsdcE6) - BigInt(r.fill.fee_e6))),
        unverified: [...new Set(rows.flatMap(r => r.unverified ?? []))]
      },
      funding: {
        supplied: intervals.length, unknownAmount: intervals.length - amounts.length,
        reportedSubtotalE6: sum(amounts), timeMappingVerified: false,
        references: intervals.map(r => ({ height: r.localHeight, commitment: r.localCommitment,
          sideMatches: r.sideMatchesSnapshot, sizeMatches: r.sizeMatchesSnapshot,
          reportedUsdcE6: r.report.reportedUsdcE6, timeRaw: r.report.time ?? r.report.timestampRaw }))
      }
    }
  }
  return { reportType: 'pnl', schemaVersion: 1, asset: 'USDC', decimals: 6,
    venue, account, accountIndex: payments.accountIndex, mode: view.mode,
    height: view.height, commitment: view.checkpoint.commitment, markets,
    reportCoverageVerified: false, ownershipVerified: false, readOnly: true,
    settlementEligible: false, collateralCredit: '0' }
}

// Local fill IDs are application labels. The proposed pairing is always
// explicit, never inferred from similar amounts, timestamps or account IDs.
function matchFills(view, { account, reports }) {
  const { proof, commitment } = view.checkpoint
  if (proof.account !== account || !Array.isArray(reports)) throw new Error('invalid fill scope')
  const local = new Map()
  const localPositionsE8 = {}
  for (const market of ['BTC', 'ETH']) {
    const prefix = market.toLowerCase()
    const book = view[prefix + '_cross_v1']
    const fills = view[prefix + '_fills_v1'] ?? []
    if (fills.length !== (book?.fill_count ?? 0)) throw new Error('incomplete fill history')
    localPositionsE8[market] = book?.position_e8 ?? null
    for (const fill of fills) {
      if (fill.op !== prefix + '_cross_fill_v1' || local.has(fill.fill_id)) throw new Error('ambiguous local fill')
      local.set(fill.fill_id, { market, fill })
    }
  }
  const seen = new Set()
  const paired = new Set()
  let lighterIndex
  const rows = reports.map(({ fillId, order, tid }) => {
    if (typeof fillId !== 'string' || !fillId || paired.has(fillId)) throw new Error('invalid fill pairing')
    paired.add(fillId)
    let report
    if (proof.venue === 'hl') {
      const { intent, evidence } = order
      const { market, venueReport: audited } = hl.auditOrder(intent, evidence)
      const i = audited.fills.findIndex(f => f.tid === tid)
      if (intent.account.toLowerCase() !== account || i < 0) throw new Error('unrelated HL fill')
      report = { ...audited.fills[i], market, source: audited.source, tradeId: String(tid),
        time: evidence.fills[i].time, side: intent.side === 'B' ? 'bid' : 'ask' }
    } else {
      report = lighter.reportTrade(order)
      lighterIndex ??= report.accountIndex
      if (lighterIndex !== report.accountIndex) throw new Error('mixed Lighter indices')
    }
    const { market } = report
    const key = JSON.stringify([market, report.time ?? null, report.tradeId])
    if (seen.has(key)) throw new Error('duplicate venue trade')
    seen.add(key)
    const entry = local.get(fillId)
    if (entry && entry.market !== market) throw new Error('wrong market for local fill')
    const fill = entry?.fill
    const sizeKey = market === 'ETH' ? 'sizeEthE8' : 'sizeBtcE8'
    const unverified = ['ownership', 'fillPairing', 'settlement', 'realizedPnl']
    if (proof.venue === 'lighter') unverified.push('accountIndexBinding', 'feeUnit', 'integratorFeeUnit', 'entryQuoteBeforeUnit')
    if (!fill) return { market, fillId, status: 'missing_local', report, unverified }
    local.delete(fillId)
    const differences = {}
    for (const [name, expected, observed] of [
      ['side', fill.buy ? 'bid' : 'ask', report.side],
      [sizeKey, fill.size_e8, report[sizeKey]],
      ['priceUsdE6', fill.price_e6, report.priceUsdE6],
      ['feeUsdcE6', fill.fee_e6, report.feeUsdcE6]
    ]) {
      if (observed != null && observed !== expected) differences[name] = { local: expected, reported: observed }
    }
    return { market, fillId, status: Object.keys(differences).length ? 'different' : 'matched_comparable',
      fill, report, differences, unverified }
  })
  for (const [fillId, { market, fill }] of local) rows.push({ market, fillId, status: 'missing_report', fill })
  return { venue: proof.venue, account, mode: view.mode, height: view.height, commitment,
    localPositionE8: localPositionsE8.BTC, localPositionsE8, rows,
    ownershipVerified: false, readOnly: true, settlementEligible: false, collateralCredit: '0' }
}

// One local permit, one isolated venue round-trip report. A queued request
// or a scheduled EVM transaction alone never establishes a delivered amount.
function matchTransferReport(view, api, { id, evidence: e }) {
  const { commitment, proof } = view.checkpoint
  const events = view.transfer_events_v1 ?? []
  const splits = events.filter(x => x.op === 'portfolio_split_v1')
  if (splits.some(x => x.id === id)) throw new Error('portfolio split: select a child permit')
  const parent = splits.find(x => x.legs.some(leg => leg.permit.id === id))
  const leg = parent?.legs.find(x => x.permit.id === id)
  const reserve = leg ? { permit: leg.permit, amount: leg.permit.limit } : events.find(x => x.permit?.id === id && ['reserve', 'risk_reserve_v1', 'portfolio_reserve_v1'].includes(x.op))
  if (!reserve || !['to_core', 'to_wallet'].includes(reserve.permit.action)) throw new Error('unknown transfer')
  const deposit = reserve.permit.action === 'to_core'
  const isHL = proof.venue === 'hl'
  const summary = api.reconcile(proof.account, BigInt(e.deposit.amount), e)
  const write = deposit ? e.deposit : isHL ? e.queue : e.withdrawal
  if (!write) throw new Error('missing request observation')
  const result = isHL ? (deposit ? e.credit : e.debit) : write.result
  const receipt = deposit ? (isHL ? undefined : e.refund) : e.delivery
  const executed = isHL ? !!result : result?.status === 1
  const rejected = !isHL && result?.status === 2
  const amount = deposit || isHL ? e.deposit.amount : summary.accepted
  const accepted = !executed ? null : isHL ? amount : summary.accepted
  const due = !executed ? null : deposit ? (isHL ? '0' : summary.refundDue) : accepted
  const observed = {
    request: isHL ? write.txHash.slice(2) : write.reqId,
    tx: write.txHash, index: write.logIndex, block: write.block,
    recipient: isHL ? e.account : write.to, amount,
    outcome: executed ? 'executed' : rejected ? 'failed' : null,
    accepted, due, scheduled: isHL ? null : (deposit ? result?.eventInfo?.reh : result?.eventInfo?.eh) || null,
    delivery: receipt ? (receipt.status === 1 ? 'deliver' : 'delivery_lost') : null,
    deliveryTx: receipt?.txHash ?? null, delivered: receipt?.status === 1 ? receipt.amount : null,
    deliveryIndex: receipt?.logIndex ?? null, deliveryBlock: receipt?.block ?? null
  }
  const related = events.filter(x => x.id === id)
  const queue = related.find(x => x.op === 'queue')
  const core = related.find(x => x.op === 'core_result')
  const end = related.find(x => ['deliver', 'delivery_lost'].includes(x.op))
  const local = {
    request: queue?.request ?? null, tx: queue?.receipt.tx ?? null,
    index: queue?.receipt.index ?? null, block: queue?.receipt.block ?? null,
    recipient: reserve.permit.recipient, amount: reserve.amount ?? reserve.allocation.total,
    outcome: core?.outcome === 'rejected_final' ? 'failed' : core?.outcome ?? null, accepted: core?.accepted ?? null,
    due: core?.outcome !== 'executed' ? null : deposit
      ? String(BigInt(reserve.amount ?? reserve.allocation.total) - BigInt(core.accepted) - BigInt(core.fee)) : core.accepted,
    scheduled: core?.scheduled_tx ?? null, delivery: end?.op ?? null,
    deliveryTx: end?.receipt.tx ?? null, delivered: end?.amount ?? null,
    deliveryIndex: end?.receipt.index ?? null, deliveryBlock: end?.receipt.block ?? null
  }
  const differences = Object.keys(local).filter(k => local[k] !== observed[k])
  const reportState = rejected ? 'failed' : !executed ? 'pending_core' : due === '0' ? 'no_delivery_due'
    : !receipt ? 'pending_delivery' : observed.delivery
  return { venue: proof.venue, account: proof.account, mode: view.mode, height: view.height, commitment,
    id, action: reserve.permit.action, local, observed, differences, reportState,
    ...(leg ? { portfolioId: parent.id, localPurpose: leg.purpose } : {}),
    localPhase: localExecutionPhase(local, related.some(x => x.op === 'cancel_unsent')), executorVerified: false,
    cancelledLocally: related.some(x => x.op === 'cancel_unsent'),
    source: isHL ? 'unverified_hl_observations' : 'unverified_lighter_observations',
    readOnly: true, settlementEligible: false, collateralCredit: '0' }
}

// The local contract and native permit have no authenticated common ID.
// Chain equality only selects the display context. Never join their balances.
function localExecutionPanel(view, api, input) {
  const transfer = matchTransferReport(view, api, input)
  const { chain, venue } = view.checkpoint.proof
  const r = input.localEvm
  const addr = x => typeof x === 'string' && /^0x[0-9a-f]{40}$/.test(x) && BigInt(x) !== 0n
  const word = x => typeof x === 'string' && /^0x[0-9a-f]{64}$/.test(x) && BigInt(x) !== 0n
  if (!r || r.mode !== 'local-evm' || r.chainId !== chain ||
      r.coreSubmitted !== false || r.settlementEligible !== false ||
      ![r.owner, r.adapter, r.vault, r.firstSubmitter].every(addr) ||
      !word(r.id) || !word(r.operation) || typeof r.amountE6 !== 'string' ||
      !/^[1-9][0-9]{0,19}$/.test(r.amountE6) || BigInt(r.amountE6) >= 2n ** 64n ||
      r.lockedAfterE6 !== r.amountE6 || r.results !== 1 || !Array.isArray(r.submissions) ||
      !r.submissions.every(x => addr(x?.node) && typeof x.recorded === 'boolean') ||
      r.submissions.filter(x => x.recorded).length !== 1 ||
      r.submissions.find(x => x.recorded).node !== r.firstSubmitter) {
    throw new Error('invalid local EVM report for this chain')
  }
  return {
    reportType: 'transfer-execution', schemaVersion: 1, venue, chainId: chain, decimals: 6,
    association: 'unlinked', transfer,
    localEvm: {
      source: 'unverified-local-evm', localOnly: true, vault: r.vault, adapter: r.adapter,
      owner: r.owner, id: r.id, operation: r.operation, amountE6: r.amountE6,
      lockedAfterE6: r.lockedAfterE6, firstSubmitter: r.firstSubmitter, results: r.results,
      submissions: r.submissions.map(({node, recorded}) => ({node, recorded})),
      coreSubmitted: false
    },
    executorVerified: false, coreVerified: false, deliveryVerified: false,
    obyteFinalityVerified: false, readOnly: true, settlementEligible: false, collateralCredit: '0'
  }
}

async function run(command, venue, ...args) {
  if (command === 'sync-status' && venue && args.length === 1) return syncStatus(venue, args[0])
  if (command === 'serve-local' && venue && [1, 2].includes(args.length)) return runLocal(true, venue, ...args)
  if (command === 'serve-node' && venue && [2, 4].includes(args.length)) return serveNode(venue, ...args)
  if (command === 'follow-node' && venue && args.length >= 4) return followNode(venue, ...args)
  if (command === 'follow-local' && venue && args.length >= 2) return runLocal(false, venue, ...args)
  if (command === 'serve-rehearsal-local' && venue && [1, 2].includes(args.length)) return runRehearsal(true, venue, ...args)
  if (command === 'follow-rehearsal' && venue && args.length >= 2) return runRehearsal(false, venue, ...args)
  if (command === 'serve-rehearsal' && venue && args.length === 1) return serveCash(venue, args[0])
  if (command === 'pull-rehearsal' && venue && args.length === 2) return pullCash(venue, ...args)
  if (command === 'serve-once' && venue && !args.length) return serveOnce(venue, await input())
  if (command === 'pull-local' && venue && args.length === 1) return catchUp(venue, null, await input(), args[0])
  if (command === 'catch-up' && venue && args.length === 1) return catchUp(venue, args[0], await input())
  if (command === 'overview') {
    if (args.length || (venue !== undefined && venue !== '--holds')) throw new Error(usage)
    return overview(await input(), venue === '--holds')
  }
  const api = venue === 'hl' ? hl : venue === 'lighter' ? lighter : null
  if (!api) throw new Error(usage)
  if (command === 'match-transfer' && args[4] === '--local-evm') {
    if (args.length !== 5 || args[0] !== 'rehearsal') throw new Error(usage)
    return localExecutionPanel(readStatus(venue, args.slice(0, 4)), api, await input())
  }
  if (command === 'match-transfer') return matchTransferReport(readStatus(venue, args), api, await input())
  if (command === 'cash-flow') return cashFlow(venue, args)
  if (command === 'pnl') return pnl(venue, args, api, await input())
  if (command === 'match-funding') return matchFunding(venue, args, api, await input())
  if (command === 'match-fills') return matchFills(readStatus(venue, args), await input())
  if (command === 'status' && args[0] === 'rehearsal' && args[2] === '--sync' &&
      (args.length === 5 || (args.length === 6 && args[5] === '--holds'))) {
    return nodePanel(venue, args[1], args[3], args[4], args.length === 6)
  }
  if (command === 'status' && args.length === 7 && args[4] === '--sync') {
    return accountPanel(venue, readStatus(venue, args.slice(0, 4)), args[5], args[6])
  }
  if (command === 'status' && args[4] === '--preview') {
    if (args.length !== 6 || args[0] !== 'rehearsal') throw new Error(usage)
    const view = readStatus(venue, args.slice(0, 4), undefined, true)
    const hold = view.active_holds_v1.find(row => row.id === args[5])
    if (hold?.phase !== 'reserved' || hold.action !== 'to_core')
      throw new Error('expected an unsent to_core reservation')
    const { proof, commitment } = view.checkpoint
    return {
      reportType: 'funding-intent-preview', schemaVersion: 1, mode: view.mode,
      venue, height: view.height, commitment, account: proof.account, epoch: proof.epoch,
      reservationId: hold.id, operation: hold.action, amountE6: hold.amount_e6,
      decimals: proof.decimals, token: proof.token, targetChainId: proof.chain,
      vault: null, deadline: null, pendingBindings: ['vault', 'deadline', 'walletAuthorization'],
      unsigned: true, executable: false, readOnly: true, association: 'unlinked',
      settlementEligible: false, collateralCredit: '0'
    }
  }
  if (command === 'status' && args[4] === '--holds') {
    let at
    if (args.length !== 5) {
      if (args.length !== 8 || args[5] !== '--at' || !/^(0|[1-9][0-9]{0,3})$/.test(args[6]) ||
          !/^[0-9a-f]{64}$/.test(args[7])) throw new Error(usage)
      at = { height: Number(args[6]), commitment: args[7] }
    }
    const view = readStatus(venue, args.slice(0, 4), at, true)
    return { ...view, readOnly: true, settlementEligible: false, collateralCredit: '0' }
  }
  if (command === 'status') return readStatus(venue, args)
  const [account, units] = args
  if (!args.length) {
    if (command === 'withdrawal-report' && api === lighter) return lighter.withdrawalReport(await input())
    if (command === 'probe') return api.probe()
    if (command === 'fixture') return api.demo().evidence
    if (command === 'journal') return demoJournal(venue)
    if (command === 'demo') {
      const { account, amount, evidence } = api.demo()
      return api.reconcile(account, BigInt(amount), evidence)
    }
    if (command === 'order' && api === lighter) return lighter.reportTrade(await input())
    if (command === 'order' && api === hl) {
      const data = await input()
      if (Object.hasOwn(data, 'trade') && Object.keys(data).length === 1) return hl.reportTrade(data.trade)
      return hl.auditOrder(data.intent, data.evidence)
    }
  }
  if (command === 'journal' && venue === 'lighter' && args.length === 1 && args[0] === '--refund-last') {
    return demoJournal(venue, 'refund-last')
  }
  if (command === 'receipt' && args.length === 1) return api.receipt(args[0])
  if (command === 'receipt' && args.length === 6) return matchTransfer(api, ...args)
  if (command === 'observe' && (args.length === 2 || (api === hl ? args.length === 1 : args.length === 3))) {
    return api.observe(...args)
  }
  if (args.length === 2 && /^[1-9]\d{0,19}$/.test(units)) {
    const amount = BigInt(units)
    if (command === 'plan') return api.plan(account, amount)
    if (command === 'reconcile') return api.reconcile(account, amount, await input())
    if (command === 'topup' && api === hl) return hl.auditCrossTopUp(account, amount, await input())
  }
  throw new Error(usage)
}

try {
  const result = await run(...process.argv.slice(2))
  if (result !== undefined) console.log(JSON.stringify(result, null, 2))
} catch (error) {
  console.error(error.message)
  process.exitCode = 1
}
