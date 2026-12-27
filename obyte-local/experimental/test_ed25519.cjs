'use strict'
// Separate process. Use real ocore PEM validation, forbid the unrelated native
// secp256k1 backend and all wallet/storage calls. No signature is generated.
const { test } = require('node:test')
const assert = require('node:assert/strict')
const { join } = require('node:path')
const { createPublicKey, verify } = require('node:crypto')
const Module = require('node:module')
const root = require('./offline.cjs')
const filename = require.resolve(join(root, 'signature.js'))
delete require.cache[filename]
const load = Module._load
try {
  Module._load = function (name, parent, ...args) {
    if (name === 'secp256k1' && parent.filename === filename) {
      return new Proxy({}, { get() { throw Error('unexpected secp256k1 access') } })
    }
    return load.call(this, name, parent, ...args)
  }
  require(filename)
} finally {
  Module._load = load
}
const { evaluate } = require(join(root, 'formula/evaluation'))
test('ocore is_valid_sig rejects RFC 8032 section 7.1 vector 2 at PEM admission', async () => {
  const pub = '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c'
  const key = createPublicKey({ key: Buffer.from('302a300506032b6570032100' + pub, 'hex'), type: 'spki', format: 'der' })
  const pem = key.export({ type: 'spki', format: 'der' }).toString('base64')
  const sig = '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da' +
    '085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00'
  assert.equal(verify(null, Buffer.from('r'), key, Buffer.from(sig, 'hex')), true)
  const err = await new Promise(resolve => evaluate({
    address: 'MXMEKGN37H5QO2AWHT7XRG6LHJVVTAWU',
    formula: "is_valid_sig('r','" + pem + "','" + sig + "')",
    trigger: { data: {} }, stateVars: {},
    objValidationState: { last_ball_mci: 1e9, last_ball_timestamp: 1e9 }
  }, [], '', e => resolve(e)))
  assert.match(JSON.stringify(err), /bad PEM key in is_valid_sig: wrong identifiers length5/)
})
