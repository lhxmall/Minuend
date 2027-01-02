import { runFlow } from './flow.mjs'
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createEVM } from '@ethereumjs/evm'
import { createCustomCommon, Mainnet } from '@ethereumjs/common'
import { createAddressFromString } from '@ethereumjs/util'
import { scenario } from './compile.mjs'

for (const [chainId, amount] of [[998, 3000001], [19529, 9999999]]) {
  test('local source reserve and cancellation on ' + chainId, async () => {
    const evm = await createEVM({common: createCustomCommon({chainId}, Mainnet)})
    const to = createAddressFromString('0x' + '12'.repeat(20))
    await evm.stateManager.putCode(to, Buffer.from(scenario, 'hex'))
    const data = Buffer.from(amount.toString(16).padStart(64, '0'), 'hex')
    const {execResult} = await evm.runCall({to, data, gasLimit: 10000000n})
    assert.equal(execResult.exceptionError, undefined)
    assert.equal(execResult.logs.length, 4)
  })
}

for (const [chainId, amount] of [[998, 3000001], [19529, 7200003]]) {
  test('link source hold to exactly one local record on ' + chainId, async () => {
    const result = await runFlow(chainId, amount)
    assert.equal(result.amountE6, String(amount))
    assert.equal(result.lockedAfterE6, result.amountE6)
    assert.equal(result.results, 1)
    assert.deepEqual(result.submissions.map(x => x.recorded), [true, false, false])
    assert.equal(result.firstSubmitter, result.submissions[0].node)
    assert.notEqual(result.firstSubmitter, result.submissions[1].node)
    assert.equal(result.settlementEligible, false)
  })
}
