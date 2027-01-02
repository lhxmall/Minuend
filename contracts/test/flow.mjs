import assert from 'node:assert/strict'
import { createEVM } from '@ethereumjs/evm'
import { createCustomCommon, Mainnet } from '@ethereumjs/common'
import { createAddressFromString } from '@ethereumjs/util'
import { vault, adapter, fixture } from './compile.mjs'

const address = hex => createAddressFromString('0x' + hex.repeat(20))
const word = s => Buffer.from(s).toString('hex').padEnd(64, '0')
const account = a => a.toString().slice(2).padStart(64, '0')
const hex = bytes => Buffer.from(bytes).toString('hex')
const uint = n => BigInt(n).toString(16).padStart(64, '0')

export async function runFlow(chainId, amount) {
  const evm = await createEVM({common: createCustomCommon({chainId}, Mainnet)})
  const owner = address('31')
  const [a, b] = [address('41'), address('42')]
  const [first, second] = chainId === 998 ? [a, b] : [b, a]
  await evm.stateManager.putCode(owner, Buffer.from(fixture.evm.deployedBytecode.object, 'hex'))
  async function call(to, caller, contract, method, args, reject = false) {
    const data = Buffer.from(contract.evm.methodIdentifiers[method] + args, 'hex')
    const {execResult: r} = await evm.runCall({to, caller, data, gasLimit: 10000000n})
    assert.equal(r.exceptionError?.error, reject ? 'revert' : undefined, method)
    if (reject) assert.equal(r.logs.length, 0)
    return r
  }
  const setup = await call(owner, a, fixture, 'prepare(uint64)', uint(amount))
  const output = hex(setup.returnValue)
  assert.equal(output.length, 192)
  const target = createAddressFromString('0x' + output.slice(24, 64))
  const reserved = output.slice(64, 128)
  const recorded = output.slice(128)
  const read = async (to, contract, method, args = '') =>
    hex((await call(to, a, contract, method, args)).returnValue)
  assert.equal(await read(target, adapter, 'sourceChain()'), uint(chainId))
  const source = createAddressFromString('0x' + (await read(target, adapter, 'vault()')).slice(-40))
  const key = account(owner) + word('active')
  const holds = setup.logs.filter(([from, topics]) =>
    '0x' + hex(from) === source.toString() && hex(topics[0]) === reserved &&
    topics.slice(1).map(hex).join('') === key)
  assert.equal(holds.length, 1)
  const raw = hex(holds[0][2])
  assert.equal(raw, uint(amount))
  const lock = () => read(source, vault, 'amountOf(address,bytes32)', key)
  assert.equal(await lock(), raw)
  const request = () => read(target, adapter, 'requests(address,bytes32)', key)
  assert.equal(await request(), word('fixed') + raw + uint(0))
  const submit = (node, id, op, reject) => call(target, node, adapter,
    'record(address,bytes32,bytes32)', account(owner) + word(id) + word(op), reject)
  const check = who => call(owner, a, fixture, 'check(address,uint64)', account(who) + uint(amount))
  await submit(second, 'unsigned', 'fixed', true)
  await submit(second, 'cancelled', 'fixed', true)
  await submit(second, 'active', 'changed', true)
  await check(address('00'))
  const submissions = []
  const results = []
  for (const node of [first, second, first]) {
    const response = await submit(node, 'active', 'fixed', submissions.length > 0)
    submissions.push({node: node.toString(), recorded: !response.exceptionError})
    results.push(...response.logs)
    await check(first)
  }
  assert.equal(results.length, 1)
  const [emitter, topics, payload] = results[0]
  assert.equal('0x' + hex(emitter), target.toString())
  assert.deepEqual(topics.map(hex), [recorded, account(owner), word('active'), account(first)])
  assert.equal(hex(payload), word('fixed') + raw)
  assert.equal(await request(), hex(payload) + hex(topics[3]))
  const remaining = await lock()
  assert.equal(remaining, raw)
  return {
    chainId, vault: source.toString(), adapter: target.toString(), owner: owner.toString(),
    id: '0x' + hex(topics[2]), operation: '0x' + hex(payload).slice(0, 64),
    amountE6: BigInt('0x' + raw).toString(), submissions,
    results: results.length, firstSubmitter: '0x' + hex(topics[3]).slice(-40),
    lockedAfterE6: BigInt('0x' + remaining).toString(),
    mode: 'local-evm', coreSubmitted: false, settlementEligible: false
  }
}
