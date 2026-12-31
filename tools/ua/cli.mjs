// Node 20+. No signer, generic RPC method, custom endpoint or broadcast mode.
import * as hl from './hl.mjs'
import * as lighter from './lighter.mjs'
import { demoJournal } from './journal.mjs'
import { matchTransfer } from './receipt.mjs'

const usage = `node tools/ua/cli.mjs COMMAND hl|lighter [ARGS]
  demo | fixture | journal            offline examples only
  plan ACCOUNT MICRO_USDC             unsigned description
  reconcile ACCOUNT MICRO_USDC        read one evidence object from stdin
  order hl                            read {intent,evidence} from stdin
  topup hl ACCOUNT MICRO_USDC          read cross evidence from stdin
  receipt TX_HASH                     read-only EVM transfer logs
  receipt TX_HASH BLOCK_HASH LOG_INDEX FROM TO MICRO_USDC   match one EVM event only
  probe                               read-only deployment and BTC snapshot
  observe hl ACCOUNT [CLOID]          read-only account and optional order
  observe lighter REQ_ID OPERATION [ACCOUNT]   read-only sendToCore/sendToEvm/createOrder`

async function input() {
  const chunks = []
  let bytes = 0
  for await (const chunk of process.stdin) {
    bytes += chunk.length
    if (bytes > 1024 * 1024) throw new Error('evidence exceeds 1 MiB')
    chunks.push(chunk)
  }
  const source = Buffer.concat(chunks).toString('utf8')
  const obj = JSON.parse(source)
  // Normalized vectors use unescaped ASCII. Refuse duplicate properties
  // and lossy numeric spellings, especially for blocks and event indices.
  if (source.replace(/\s+|"(?:[^"\\]|\\.)*"/g, s => s.startsWith('"') ? s : '') !== JSON.stringify(obj)) {
    throw new Error('noncanonical evidence JSON')
  }
  return obj
}

async function run(command, venue, ...args) {
  const api = venue === 'hl' ? hl : venue === 'lighter' ? lighter : null
  if (!api) throw new Error(usage)
  const [account, units] = args
  if (!args.length) {
    if (command === 'probe') return api.probe()
    if (command === 'fixture') return api.demo().evidence
    if (command === 'journal') return demoJournal(venue)
    if (command === 'demo') {
      const { account, amount, evidence } = api.demo()
      return api.reconcile(account, BigInt(amount), evidence)
    }
    if (command === 'order' && api === hl) {
      const { intent, evidence } = await input()
      return hl.auditOrder(intent, evidence)
    }
  }
  if (command === 'receipt' && args.length === 1) return api.receipt(args[0])
  if (command === 'receipt' && args.length === 6) return matchTransfer(api, ...args)
  if (command === 'observe' && (args.length === 2 || (api === hl ? args.length === 1 : args.length === 3))) {
    return api.observe(...args)
  }
  if (args.length === 2 && /^[1-9]\d{0,19}$/.test(units)) {
    const amount = BigInt(units)
    if (command === 'plan') return api.plan(account, amount)
    if (command === 'reconcile') return api.reconcile(account, amount, await input())
    if (command === 'topup' && api === hl) return hl.auditCrossTopUp(account, amount, await input())
  }
  throw new Error(usage)
}

try {
  console.log(JSON.stringify(await run(...process.argv.slice(2)), null, 2))
} catch (error) {
  console.error(error.message)
  process.exitCode = 1
}
