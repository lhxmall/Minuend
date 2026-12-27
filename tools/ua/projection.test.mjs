import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const base = new URL('../../obyte-local/', import.meta.url)
const vectors = JSON.parse(readFileSync(new URL('experimental/batch_vectors.json', base)))
const checker = fileURLToPath(new URL('tools/check_usdc_v2.js', base))
for (const v of vectors) test(v.config.binding.venue + ' rejects bound snapshots at the old Oscript export', t => {
  const root = mkdtempSync(join(tmpdir(), 'v2-projection-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const { binding, owner, instance } = v.config
  // Restore the two fixed DAG fixtures in their executor order.
  const order = binding.venue === 'hl' ? [3, 2, 1, 0] : [3, 1, 2, 0]
  const batch = { ...v.batch, nodes: order.map(i => v.batch.nodes[i]) }
  const snapshot = { version: 3, genesis: { binding, owner, instance },
    owner_spki: v.params.owner_spki, units: [{ batch }] }
  const record = v.request.record
  assert.equal(createHash('sha256').update(JSON.stringify(snapshot)).digest('hex'), record.snapshot_sha256)
  const path = kind => join(root, 'usdc-v2', kind, '1.json')
  for (const kind of ['signed', 'staged']) mkdirSync(join(root, 'usdc-v2', kind), { recursive: true })
  writeFileSync(path('staged'), JSON.stringify(record))
  const claim = join(root, 'claim.json')
  writeFileSync(claim, '{}') // rejection must precede replay or claim handling
  for (const version of [3, 2]) {
    const input = JSON.stringify({ ...snapshot, version })
    writeFileSync(path('signed'), input)
    const r = spawnSync(process.execPath, [checker, '--oscript-input', root, '0',
      record.previous_commitment, record.commitment, claim], { encoding: 'utf8', env: { PATH: '' } })
    assert.equal(r.status, 1)
    assert.match(r.stderr, /requires an unbound version 2 snapshot/)
    assert.equal(r.stdout, '')
    assert.equal(readFileSync(path('signed'), 'utf8'), input)
  }
})
