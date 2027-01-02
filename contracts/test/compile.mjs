import { readFileSync, mkdirSync, writeFileSync } from 'node:fs'
import solc from 'solc'

const sources = Object.fromEntries(['src/SourceVault.sol', 'test/Scenario.sol', 'src/LocalExecutionAdapter.sol', 'test/AdapterFixture.sol'].map(path =>
  [path, { content: readFileSync(path, 'utf8') }]))
const output = JSON.parse(solc.compile(JSON.stringify({
  language: 'Solidity', sources,
  settings: { evmVersion: 'paris', outputSelection: { '*': { '*': ['abi', 'evm.methodIdentifiers', 'evm.bytecode.object', 'evm.deployedBytecode.object'] } } }
})))
for (const m of output.errors ?? []) {
  if (m.severity === 'error') throw Error(m.formattedMessage)
  console.warn(m.formattedMessage)
}
mkdirSync('out', { recursive: true })
writeFileSync('out/SourceVault.json', JSON.stringify(output.contracts['src/SourceVault.sol'].SourceVault))
console.error(solc.version())
export const scenario = output.contracts['test/Scenario.sol'].Scenario.evm.deployedBytecode.object
export const adapter = output.contracts['src/LocalExecutionAdapter.sol'].LocalExecutionAdapter
export const fixture = output.contracts['test/AdapterFixture.sol'].AdapterFixture
writeFileSync('out/LocalExecutionAdapter.json', JSON.stringify(adapter))
export const vault = output.contracts['src/SourceVault.sol'].SourceVault
