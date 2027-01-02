// Cross-module acceptance. Reuse the real portfolio CLI and the Solidity run.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { fileURLToPath } from 'node:url'

const root = mkdtempSync(join(tmpdir(), 'coalesce-panel-'))
const cwd = fileURLToPath(new URL('../../', import.meta.url))
const node = (args, data, dir = cwd) => execFileSync(process.execPath, args, {
  cwd: dir, env: {...process.env, TMPDIR: root}, input: JSON.stringify(data),
  encoding: 'utf8', stdio: 'pipe'
})
const cli = (args, data) => JSON.parse(node(['tools/ua/cli.mjs', ...args], data))
try {
  const rows = JSON.parse(node(['test/report.mjs'], undefined, join(cwd, 'contracts')))
  const history = node(['tools/ua/examples/portfolio-roundtrip.mjs']).trim().split('\n').map(JSON.parse)
  const panels = []
  for (const [venue, chain] of [['hl', 998], ['lighter', 19529]]) {
    const end = history.find(x => x.venue === venue && x.verifiedHeight)
    const dir = join(end.root, 'source')
    const store = join(dir, 'usdc-v2', 'rehearsal')
    const disk = () => readdirSync(store).sort().map(name => [name, readFileSync(join(store, name))])
    const before = disk()
    const args = ['match-transfer', venue, 'rehearsal', dir, String(end.verifiedHeight), end.final]
    const input = {id: 'eth', evidence: cli(['fixture', venue])}
    const original = cli(args, input)
    const show = localEvm => cli([...args, '--local-evm'], {...input, localEvm})
    const row = rows.find(x => x.chainId === chain)
    const panel = show(row)
    assert.equal(panel.reportType, 'transfer-execution')
    assert.equal(panel.schemaVersion, 1)
    assert.equal(panel.venue, venue)
    assert.equal(panel.chainId, chain)
    assert.equal(panel.decimals, 6)
    assert.equal(panel.readOnly, true)
    assert.equal(panel.transfer.id, input.id)
    assert.equal(panel.transfer.local.amount, '2000000')
    assert.equal(panel.localEvm.localOnly, true)
    assert.equal(panel.localEvm.source, 'unverified-local-evm')
    assert.equal(panel.localEvm.coreSubmitted, false)
    for (const key of ['vault', 'adapter', 'owner', 'operation', 'lockedAfterE6', 'results', 'submissions'])
      assert.deepEqual(panel.localEvm[key], row[key])
    assert.deepEqual(panel.transfer, original)
    assert.equal(panel.transfer.commitment, end.final)
    assert.equal(panel.association, 'unlinked')
    assert.equal(panel.localEvm.id, row.id)
    assert.equal(panel.localEvm.amountE6, row.amountE6)
    assert.equal(panel.localEvm.firstSubmitter, row.firstSubmitter)
    assert.equal(panel.collateralCredit, '0')
    for (const k of ['coreVerified', 'deliveryVerified', 'executorVerified', 'obyteFinalityVerified', 'settlementEligible'])
      assert.equal(panel[k], false)
    for (const bad of [rows.find(x => x.chainId !== chain), {...row, amountE6: Number(row.amountE6)},
      {...row, settlementEligible: true}, {...row, results: 2}])
      assert.throws(() => show(bad), /invalid local EVM report/)
    assert.deepEqual(disk(), before)
    panels.push(panel)
  }
  // The two isolated EVM fixtures deliberately reuse the same local ID.
  assert.equal(panels[0].localEvm.id, panels[1].localEvm.id)
  assert.notEqual(panels[0].chainId, panels[1].chainId)
  assert.notEqual(panels[0].localEvm.amountE6, panels[1].localEvm.amountE6)
  console.log(JSON.stringify(panels, null, 2))
} finally {
  rmSync(root, {recursive: true, force: true})
}
