'use strict'
const {test} = require('node:test')
const assert = require('node:assert/strict')
const {spawnSync} = require('node:child_process')
const fs = require('node:fs')
const {join} = require('node:path')
for (const venue of ['hl','lighter']) test(venue + ' offline v4 persistence', t => {
  const dir = fs.mkdtempSync(join(require('node:os').tmpdir(), 'v4-'))
  t.after(() => fs.rmSync(dir, {recursive:true, force:true}))
  const folder = join(dir, 'usdc-v2/signed')
  const disk = () => fs.existsSync(folder) ? fs.readdirSync(folder).map(f => [f, fs.readFileSync(join(folder,f))]) : []
  function run(cmd, args, data, reject=false) {
    const before = disk()
    const r = spawnSync('minuend-watch', ['v2',cmd,'signed',dir,...args], {input:JSON.stringify(data),encoding:'utf8'})
    assert.equal(r.status, reject ? 1 : 0, r.stderr)
    if (reject) return assert.deepEqual(disk(), before)
    return JSON.parse(r.stdout)
  }
  const {saved,pinned,good,wrong} = require('./'+venue+'_deploy.json')
  const pre = run('init-user',[],saved.registration)
  const unit = saved.units[0].user_unit
  const args = ['0',pre.commitment]
  const ctx = ['offline-A',pre.genesis,pinned]
  const post = run('preview-user',args,unit)
  const signed = {...unit,deployment_sig:good}
  const bad = [[], ['mainnet',pre.genesis,pinned], ['offline-A',pre.genesis,'A'.repeat(32)], ['offline-A','0'.repeat(64),pinned]]
  for (const pins of bad) run('apply-user',[...args,...pins],signed,true)
  for (const deployment_sig of [undefined,...wrong]) run('apply-user',[...args,...ctx],{...unit,deployment_sig},true)
  assert.deepEqual(run('apply-user',[...args,...ctx],signed),post)
  const file = join(folder,'1.json')
  const snapshot = JSON.parse(fs.readFileSync(file))
  const restart = ['1',post.commitment]
  for (const pins of bad) run('replay',[...restart,...pins],undefined,true)
  assert.deepEqual(run('verify-next',[...args,post.commitment,...ctx],snapshot),post)
  assert.deepEqual(run('replay',[...restart,...ctx]),post)
  for (const deployment_sig of [undefined,...wrong]) {
    snapshot.units[0].user_unit.deployment_sig = deployment_sig
    fs.writeFileSync(file,JSON.stringify(snapshot))
    run('replay',[...restart,...ctx],undefined,true)
  }
})
