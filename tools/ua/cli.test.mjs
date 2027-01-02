import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import verifier from '../../obyte-local/tools/check_usdc_v2.js'

const cwd = fileURLToPath(new URL('../../', import.meta.url))
const account = '0x' + '1'.repeat(40)
function invoke(cmd, args, input = '', success = true) {
  const run = spawnSync(cmd, args, { cwd, input, encoding: 'utf8', timeout: 120000, maxBuffer: 8 << 20 })
  assert.ifError(run.error)
  assert.equal(run.status, success ? 0 : 1, run.stderr)
  if (!success) assert.equal(run.stdout, '')
  return run.stdout
}
const cli = (args, ...rest) => invoke(process.execPath, ['tools/ua/cli.mjs', ...args], ...rest)

// Build once, then exercise the actual stdin/stdout boundary for every prefix.
const build = invoke('cargo', ['build', '--locked', '-p', 'minuend-usdc-v2', '--message-format=json'])
const bin = build.trim().split('\n').map(line => JSON.parse(line))
  .find(a => a.executable && a.target.name === 'minuend-usdc-v2').executable
const vectors = {
  hl: {
    amount: '2000000', balance: '3000000',
    root: '2ab1ce2c750da7062e8b743a75a99527755e52d8ad90575248a28cb2aa5ef41f',
    commitment: 'b736d3d329b82a0c202a6b341e31e45ad4d3317a38765f847ed33a6055b171a8'
  },
  lighter: {
    amount: '1500000000', balance: '1500000000',
    root: '01600c951fb4dbb5e9d2a0cd040e54dc4342615ffa7305e5f70de612f210ed12',
    commitment: '8b30ac5816b91a9526e37bf53e480cdb721010427adfc9178f72600caef9e912'
  }
}

for (const [venue, v] of Object.entries(vectors)) {
  test(venue + ': dry run, replay normalized evidence and refuse recipient substitution', () => {
    const plan = JSON.parse(cli(['plan', venue, account, v.amount]))
    assert.equal(plan.dryRun, true)
    const evidence = cli(['fixture', venue])
    const actual = cli(['reconcile', venue, account, v.amount], evidence)
    assert.deepEqual(JSON.parse(actual), JSON.parse(cli(['demo', venue])))
    assert.equal(JSON.parse(actual).collateralCredit, '0')
    const fake = JSON.parse(evidence)
    fake.delivery.to = '0x' + '2'.repeat(40)
    cli(['reconcile', venue, account, v.amount], JSON.stringify(fake), false)
    cli(['reconcile', venue, account, v.amount], evidence.replace('{', '{"account":"other",'), false)
    cli(['plan', venue, account, '1.0'], '', false)
  })

  test(venue + ': verify pinned journal and recompute every balance sheet independently', () => {
    const input = cli(['journal', venue])
    const j = JSON.parse(input)
    const checkpoint = JSON.parse(invoke(bin, ['verify', v.commitment], input))
    assert.equal(checkpoint.proof.root, v.root)
    assert.equal(Object.fromEntries(checkpoint.proof.rows).available, v.balance)
    for (let i = 0; i <= j.events.length; ++i) {
      const prefix = JSON.stringify({ ...j, events: j.events.slice(0, i) })
      const { proof } = JSON.parse(invoke(bin, ['simulate'], prefix))
      assert.equal(verifier.verifyBalanceProof(proof, { ...j.binding, root: proof.root }), true)
      const rows = Object.fromEntries(proof.rows)
      if (i === 0) assert.equal(rows.deposited, '0')
      if (i === 4 && venue === 'lighter') assert.equal(rows['refund:deposit'], '300000000')
      if (i === j.events.length - 1) assert.equal(rows['return:withdrawal'],
        venue === 'hl' ? '2000000' : '1200000000')
    }
    // Same balances, different history. A balance digest alone is insufficient.
    j.events[1].permit.deadline++
    invoke(bin, ['verify', v.commitment], JSON.stringify(j), false)
    j.events.push(j.events.at(-1))
    invoke(bin, ['simulate'], JSON.stringify(j), false)
  })
}

test('no live, legacy import, arbitrary RPC or credential entry point', () => {
  cli(['broadcast', 'hl'], '', false)
  cli(['probe', 'mainnet'], '', false)
  cli(['probe', 'lighter', 'https://example.com/'], '', false)
  invoke(bin, ['simulate'], '{"aa_unit":"old"}', false)
  invoke(bin, ['live'], '', false)
})

test('Lighter BTC trade 137059: exact decimal notional, report-only position and fees', () => {
  const market = { market_id: 1, symbol: 'BTC', market_type: 'perp', quote_multiplier: 1,
    supported_size_decimals: 5, supported_price_decimals: 1, supported_quote_decimals: 6 }
  // Projected from devnet recentTrades. Extra PnL and fee cases below are synthetic.
  const trade = { market_id: 1, trade_id: 137059, type: 'trade', size: '0.00017', price: '49855.2',
    usd_amount: '8.475384', ask_account_id: 70368744177738, bid_account_id: 70368744177664,
    is_maker_ask: false, taker_entry_quote_before: '8.493853' }
  const input = { market, trade, accountIndex: String(trade.ask_account_id) }
  const run = (changes = {}, ok = true) => cli(['order', 'lighter'], JSON.stringify({ ...input, ...changes }), ok)
  const view = JSON.parse(run())
  assert.deepEqual([view.side, view.role, view.sizeBtcE8, view.priceUsdE6, view.notionalUsdE6],
    ['ask', 'taker', '17000', '49855200000', '8475384'])
  assert.equal(view.tradeFeeRaw, null)
  assert.equal(view.tradeRealizedPnlRaw, null)
  assert.equal(view.settlementEligible, false)
  assert.equal(view.collateralCredit, '0')
  const other = JSON.parse(run({ accountIndex: String(trade.bid_account_id),
    trade: { ...trade, maker_fee: 8, taker_fee: 12, bid_account_pnl: '-0.01', ask_account_pnl: '0.02' },
    account: { index: trade.bid_account_id, positions: [{ market_id: 1, symbol: 'BTC', realized_pnl: '1.20' }] } }))
  assert.equal(other.role, 'maker')
  assert.equal(other.tradeFeeRaw, 8)
  assert.equal(other.tradeRealizedPnlRaw, '-0.01')
  assert.equal(other.positionRaw.cumulativeRealizedPnl, '1.20')
  run({ accountIndex: '42' }, false)
  run({ market: { ...market, supported_price_decimals: 2 } }, false)
  run({ trade: { ...trade, usd_amount: '8.475385' } }, false)
  run({ trade: { ...trade, size: '0.000171' } }, false)
})

test('HL testnet public BTC trade reports only exact market notional', () => {
  const trade = { coin: 'BTC', side: 'B', tid: 16429203439684, time: 1798727828459, px: '50736.0', sz: '0.0003' }
  const run = (extra, ok = true) => cli(['order', 'hl'], JSON.stringify({ trade: { ...trade, ...extra } }), ok)
  const view = JSON.parse(run({ fee: '9', closedPnl: '1' }))
  assert.deepEqual([view.sizeBtcE8, view.priceUsdE6, view.notionalUsdE6], ['30000', '50736000000', '15220800'])
  assert.deepEqual([view.feeUsdcE6, view.closedPnlRaw, view.settlementEligible, view.collateralCredit],
    [null, null, false, '0'])
  run({ coin: 'SOL' }, false)
  assert.equal(JSON.parse(run({ coin: 'ETH' })).sizeEthE8, '30000')
  run({ px: '50736.000001' }, false)
})

test('Lighter ETH 139388 keeps trade and integrator fees separate with unknown units', () => {
  const market = { market_id: 0, symbol: 'ETH', market_type: 'perp', quote_multiplier: 1,
    supported_size_decimals: 4, supported_price_decimals: 2, supported_quote_decimals: 6 }
  // Devnet public amounts with synthetic account indices and optional fees.
  const trade = { market_id: 0, trade_id: 139388, type: 'trade', size: '0.0082', price: '1624.62',
    usd_amount: '13.321884', ask_account_id: 7, bid_account_id: 8, is_maker_ask: false,
    taker_entry_quote_before: '13.335332', maker_entry_quote_before: '13.335332' }
  const read = (accountIndex, fields) => JSON.parse(cli(['order', 'lighter'],
    JSON.stringify({ market, trade: { ...trade, ...fields }, accountIndex })))
  const actual = read('7', {})
  assert.equal(actual.notionalUsdE6, '13321884')
  assert.equal(actual.entryQuoteBeforeRaw, '13.335332')
  assert.deepEqual([actual.tradeFeeRaw, actual.integratorFeeRaw, actual.tradeRealizedPnlRaw], [null, null, null])
  const fields = { maker_fee: 7, taker_fee: 11, integrator_maker_fee: 0, integrator_taker_fee: 3 }
  for (const [index, fee, extra] of [['7', 11, 3], ['8', 7, 0]]) {
    const result = read(index, fields)
    assert.deepEqual([result.tradeFeeRaw, result.integratorFeeRaw], [fee, extra])
    assert.deepEqual([result.feeUsdcE6, result.collateralCredit, result.settlementEligible], [null, '0', false])
  }
})
