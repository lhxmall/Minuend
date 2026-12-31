'use strict'
// Test process only. The pure Oscript evaluator imports these backends eagerly.
// Abort on any access, including an unexpected state read outside the fixture.
const { join } = require('node:path')
const root = process.env.OCORE_ROOT || join(__dirname, '../../vendor/aa-testkit/node_modules/ocore')
for (const name of ['storage', 'data_feeds', 'signature', 'signed_message']) {
  const id = require.resolve(join(root, name + '.js'))
  if (require.cache[id]) throw Error('backend already loaded')
  require.cache[id] = { loaded: true, exports: new Proxy({}, {
    get() { throw Error('offline formula attempted ' + name) }
  }) }
}
module.exports = root
