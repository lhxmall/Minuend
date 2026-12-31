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
