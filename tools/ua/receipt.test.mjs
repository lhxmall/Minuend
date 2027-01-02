import test from 'node:test'
import assert from 'node:assert/strict'
import * as hl from './hl.mjs'
import * as lighter from './lighter.mjs'
import { localExecutionPhase, matchTransfer } from './receipt.mjs'
import { spawnSync } from 'node:child_process'

for (const api of [hl, lighter]) {
  test((api === hl ? 'hl' : 'lighter') + ': separate EVM transfers, missing receipts, reverts and reorgs', async t => {
    const { evidence: e } = api.demo()
    const tx = e.deposit.txHash
    const hash = '0x' + '4'.repeat(64)
    const block = '0x5000000'
    const topics = ['0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
      '0x' + e.account.slice(2).padStart(64, '0'), '0x' + '0'.repeat(24) + 'a'.repeat(40)]
    const ref = { transactionHash: tx, blockHash: hash, blockNumber: block, transactionIndex: '0x0' }
    const log = { ...ref, removed: false, logIndex: '0x1', topics, address: e.token,
      data: '0x' + 'f'.repeat(64) }
    const receipt = { ...ref, status: '0x1', logs: [
      log, { ...log, logIndex: '0x2' }, { ...log, logIndex: '0x3', address: e.account }
    ] }
    const at = { number: block, hash, transactions: [tx] }
    let result = null
    t.mock.method(globalThis, 'fetch', async (_, { body }) => {
      const { method, params } = JSON.parse(body)
      const responses = {
        eth_chainId: '0x' + e.chainId.toString(16), eth_blockNumber: block,
        eth_getBlockByNumber: params[0] === block ? at : e.checkpoint ?? { hash: e.genesis },
        eth_getTransactionReceipt: result
      }
      assert.ok(Object.hasOwn(responses, method))
      return Response.json({ jsonrpc: '2.0', id: 1, result: responses[method] })
    })
    assert.equal((await api.receipt(tx)).found, false)
    result = receipt
    const read = await api.receipt(tx)
    assert.equal(read.transfers.length, 2)
    assert.equal(read.transfers[0].amount, String(2n ** 256n - 1n))
    assert.equal(read.transfers[0].from, e.account)
    assert.equal(read.coreVerified, false)
    assert.equal(read.finalityVerified, false)
    assert.equal(read.collateralCredit, '0')
    const to = '0x' + 'a'.repeat(40)
    const expected = [tx, hash, '1', e.account, to, '7']
    const match = (...args) => matchTransfer(api, ...args)
    await assert.rejects(match(...expected)) // uint256 max is not seven micro-USDC
    result = { ...receipt, logs: [{ ...log, data: '0x' + '7'.padStart(64, '0') }, receipt.logs[1]] }
    const selected = await match(...expected)
    assert.deepEqual(selected.transfer, { logIndex: 1, from: e.account, to, amount: '7' })
    assert.equal(selected.collateralCredit, '0')
    assert.equal(selected.coreVerified, false)
    assert.equal(selected.finalityVerified, false)
    const other = '0x' + 'b'.repeat(40)
    for (const [field, value] of [[0, hash], [1, tx], [2, '2'], [2, '01'], [3, other],
      [4, other], [5, '8'], [5, '07'], [5, '18446744073709551616']]) {
      await assert.rejects(match(...expected.with(field, value)))
    }
    at.transactions.push(tx)
    await assert.rejects(match(...expected))
    at.transactions.pop()
    // Exercise the user-facing command with only JSON-RPC transport substituted.
    const preload = `globalThis.fetch = async (_, {body}) => {
      const {method, params} = JSON.parse(body)
      return Response.json({jsonrpc:'2.0', id:1, result:{
        eth_chainId:'0x${e.chainId.toString(16)}', eth_blockNumber:'${block}',
        eth_getBlockByNumber: params[0] === '${block}' ? ${JSON.stringify(at)} :
          ${JSON.stringify(e.checkpoint ?? { hash: e.genesis })},
        eth_getTransactionReceipt:${JSON.stringify(result)}
      }[method]})
    }`
    const cli = spawnSync(process.execPath, ['--import', 'data:text/javascript;base64,' +
      Buffer.from(preload).toString('base64'), 'tools/ua/cli.mjs', 'receipt',
      api === hl ? 'hl' : 'lighter', ...expected], { encoding: 'utf8' })
    assert.equal(cli.status, 0, cli.stderr)
    assert.deepEqual(JSON.parse(cli.stdout), selected)
    result = { ...receipt, status: '0x0' }
    await assert.rejects(api.receipt(tx))
    result.logs = []
    assert.equal((await api.receipt(tx)).status, 0)
    result = { ...receipt, logs: [log, log] }
    await assert.rejects(api.receipt(tx))
    result = { ...receipt, logs: [{ ...log, removed: true }] }
    await assert.rejects(api.receipt(tx))
    result = receipt
    at.hash = tx
    await assert.rejects(api.receipt(tx))
    await assert.rejects(api.receipt('0x0'))
  })
}

test('local transfer stages separate queue, Core and receipt', () => {
  const phase = localExecutionPhase
  assert.equal(phase({}, false), 'reserved')
  assert.equal(phase({}, true), 'cancelled_unsent')
  assert.equal(phase({ request: 'q' }, false), 'pending_core')
  assert.equal(phase({ outcome: 'failed' }, false), 'core_rejected')
  assert.equal(phase({ outcome: 'executed', due: '0' }, false), 'core_executed')
  assert.equal(phase({ outcome: 'executed', due: '1' }, false), 'pending_delivery')
  assert.equal(phase({ delivery: 'deliver' }, false), 'deliver')
  assert.equal(phase({ delivery: 'delivery_lost' }, false), 'delivery_lost')
})
