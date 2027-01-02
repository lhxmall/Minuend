// A one-way bridge from *built-in test vectors only* to the isolated Rust
// simulator. Never accept external receipts or a reported balance as funding.
import * as hl from './hl.mjs'
import * as lighter from './lighter.mjs'

export function demoJournal(venue, scenario = 'default') {
  const isHL = venue === 'hl'
  if (!isHL && venue !== 'lighter') throw new Error('unsupported venue')
  const adapter = isHL ? hl : lighter
  const { account, amount, evidence: e } = adapter.demo()
  const refundLast = scenario === 'refund-last'
  if (scenario !== 'default' && (!refundLast || isHL)) throw new Error('unsupported scenario')
  if (refundLast) {
    // The same two scheduled transfers, with the wallet return mined first.
    // Keep both request identities and reconcile the new balance observations.
    e.delivery.before = e.deposit.after
    e.delivery.after = String(BigInt(e.delivery.before) + BigInt(e.delivery.amount))
    e.refund.block = e.delivery.block + 1
    e.refund.before = e.delivery.after
    e.refund.after = String(BigInt(e.refund.before) + BigInt(e.refund.amount))
  }
  const result = adapter.reconcile(account, BigInt(amount), e)
  if ((isHL ? result.stage !== 'returned' : result.status !== 'roundtrip') ||
      !result.simulationOnly || result.collateralCredit !== '0') throw new Error('incomplete fixture')
  const binding = {
    venue, chain: e.chainId, token: e.token, account,
    epoch: (isHL ? e.checkpoint.hash : e.genesis).slice(2)
  }
  const events = []
  const receipt = r => ({ binding, tx: r.txHash, index: r.logIndex, block: r.block })
  const delta = (before, after) => ({ before, after })
  // HL uses a single action per synthetic transaction here. Lighter reqId
  // is independent of txHash because a tx can contain multiple writes.
  const ref = r => isHL ? r.txHash.slice(2) : r.reqId
  const d = e.deposit
  const w = isHL ? e.queue : e.withdrawal
  const initial = isHL ? e.before.evm : d.before
  let wallet = isHL ? d.evm : d.after
  const net = isHL ? result.credited : result.accepted
  events.push({
    op: 'simulate_funding', amount: initial, wallet: delta('0', initial),
    receipt: receipt({ txHash: '0x' + 'f'.repeat(64), logIndex: 0, block: d.block - 1 })
  })
  function send(id, action, nonce, amount, write, before, after, result, core) {
    const permit = { id, binding, action, nonce, recipient: account, limit: amount,
      max_fee: '0', deadline: write.block + 1 }
    events.push(
      { op: 'reserve', permit, amount, block: write.block - 1 },
      { op: 'queue', id, receipt: receipt(write), request: ref(write), wallet: delta(before, after) },
      { op: 'core_result', id, request: ref(write), block: result.block, outcome: 'executed',
        accepted: net, fee: '0', core,
        scheduled_tx: isHL ? null : (result.eventInfo.reh || result.eventInfo.eh || null) }
    )
  }
  function deliver(id, origin, r) {
    const after = isHL ? r.evm : r.after
    events.push({ op: 'deliver', id, request: ref(origin), receipt: receipt(r),
      amount: r.amount, wallet: delta(wallet, after) })
    wallet = after
  }
  send('deposit', 'to_core', 1, amount, d, initial, wallet, isHL ? e.credit : d.result,
    isHL ? delta(e.before.core, e.credit.core) : delta(d.result.before, d.result.after))
  if (e.refund && !refundLast) deliver('deposit', d, e.refund)
  send('withdrawal', 'to_wallet', 2, net, w, wallet, wallet, isHL ? e.debit : w.result,
    isHL ? delta(e.credit.core, e.debit.core) : delta(w.result.before, w.result.after))
  deliver('withdrawal', w, e.delivery)
  if (refundLast) deliver('deposit', d, e.refund)
  return { domain: 'minuend/usdc/sim/v2', asset: 0, decimals: 6, binding, events }
}
