// Separate offline policy and rehearsal histories. Neither endpoint chooses the other endpoint's pins.
import { tmpdir } from 'node:os'
import { existsSync, mkdtempSync, rmSync, writeFileSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import { createConnection, createServer, isIPv4 } from 'node:net'
import { once } from 'node:events'
import { setTimeout as delay } from 'node:timers/promises'

const host = '127.0.0.1'
const domain = 'minuend/usdc/loopback-segments/v1'
const maxBytes = 8 * 1024 * 1024

function checkpoints(pins) {
  if (!Array.isArray(pins) || !pins.length || pins.length > 4097 ||
      pins.some(pin => typeof pin !== 'string' || !/^[0-9a-f]{64}$/.test(pin))) throw new Error('expected checkpoint pins')
  return i => [String(i), pins[i]]
}

const invoke = (action, dir, args, input, mode = 'signed') => {
  const r = spawnSync('minuend-watch', ['v2', action, mode, dir, ...args],
    { input, maxBuffer: maxBytes })
  if (r.error) throw r.error
  if (r.status !== 0) throw new Error(r.stderr.toString() || 'native sync failed')
  return r.stdout
}

function verifiedPrefix(dest, pin, end) {
  let start = 0
  while (start < end && existsSync(join(dest, 'usdc-v2', 'signed', (start + 1) + '.json'))) start++
  // Check each retained predecessor before requesting only the missing suffix.
  for (let i = 0; i < start; i++) {
    invoke('export-segment', dest, [...pin(i), ...pin(i + 1)])
  }
  return JSON.parse(invoke('replay', dest, pin(start)))
}

function position(head, pins) {
  const targetHeight = pins.length - 1
  return {
    localHeight: head.height, localCommitment: head.commitment,
    targetHeight, targetCommitment: pins[targetHeight], remaining: targetHeight - head.height
  }
}

export function syncStatus(dir, file, expectedScope) {
  return policyProgress(dir, pinReader(file)(), expectedScope)
}

function policyProgress(dir, pins, expectedScope) {
  const head = verifiedPrefix(dir, checkpoints(pins), pins.length - 1)
  const at = position(head, pins)
  if (expectedScope) {
    const fields = ['asset', 'decimals', 'venue', 'chain', 'token', 'account', 'epoch']
    if (fields.some(key => !Object.hasOwn(head.proof, key) || head.proof[key] !== expectedScope[key])) {
      throw new Error('signed policy and custody scope mismatch')
    }
    at.genesis = head.genesis
    at.operations = head.operations
    at.limit_e6 = head.limit
    at.policy_root = head.proof.root
    at.includes_custody_history = false
  }
  return { status: at.remaining ? 'behind' : 'caught-up', ...at }
}

function endpoint(value) {
  const text = String(value)
  const split = text.lastIndexOf(':')
  const address = split < 0 ? host : text.slice(0, split)
  const port = text.slice(split + 1)
  if (!isIPv4(address) || !address.startsWith('127.') ||
      !/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65535) {
    throw new Error('expected loopback [127.x.x.x:]port from 1 to 65535')
  }
  return { host: address, port: Number(port) }
}

export async function catchUp(dest, source, pins, port, observe) {
  const pin = checkpoints(pins)
  const peer = port === undefined ? null : endpoint(port)
  const end = pins.length - 1
  const head = verifiedPrefix(dest, pin, end)
  const start = head.height
  if (start === end) return { start, end, transferred: 0, head }
  if (peer) return pull(dest, peer, pin, start, end, observe)
  for (let i = start; i < end - 1; i++) {
    invoke('export-segment', source, [...pin(i), ...pin(i + 1)])
  }
  const range = [...pin(start), ...pin(end)]
  const segment = invoke('export-segment', source, range)
  const imported = JSON.parse(invoke('import-segment', dest, range, segment))
  return { start, end, transferred: segment.length, head: imported }
}

// The sender accepts one bounded request terminated by TCP half-close.
// Each response line is an unchanged compact native segment for one height.
export async function serveOnce(source, pins) {
  const pin = checkpoints(pins)
  const end = pins.length - 1
  invoke('replay', source, pin(end))
  return listenOnce(domain, socket => respond(socket, source, pin, end, false))
}

async function listenOnce(domain, handler) {
  const server = createServer({ allowHalfOpen: true })
  server.maxConnections = 1
  let socket
  try {
    server.listen(0, host)
    await once(server, 'listening')
    const connection = once(server, 'connection', { signal: AbortSignal.timeout(30000) })
    console.log(JSON.stringify({ domain, host, port: server.address().port }))
    ;[socket] = await connection
    server.close()
    return await handler(socket)
  } finally {
    if (server.listening) server.close()
    socket?.destroy()
  }
}

async function pull(dest, { host, port }, pin, start, end, observe) {
  const socket = createConnection({ host, port })
  socket.setTimeout(15000, () => socket.destroy(Error('response timed out')))
  let height = start
  let transferred = 0
  let pending = Buffer.alloc(0)
  try {
    await once(socket, 'connect')
    observe?.(start)
    socket.end(JSON.stringify([domain, start, pin(start)[1], ...pin(end)]))
    for await (const chunk of socket) {
      pending = Buffer.concat([pending, chunk])
      let newline
      while ((newline = pending.indexOf(10)) !== -1) {
        if (height >= end || newline > maxBytes) throw new Error('unexpected segment')
        const data = pending.subarray(0, newline)
        invoke('import-segment', dest, [...pin(height), ...pin(height + 1)], data)
        height++
        if (height < end) observe?.(height)
        transferred += data.length
        pending = pending.subarray(newline + 1)
      }
      if (pending.length > maxBytes) throw new Error('oversized segment')
    }
    if (pending.length || height !== end) throw new Error('incomplete history at height ' + height)
    return { start, end, transferred, head: JSON.parse(invoke('replay', dest, pin(end))) }
  } finally {
    socket.destroy()
  }
}

async function requestRange(socket, pin, latest, allowEarlier, domain) {
  socket.setTimeout(10000, () => socket.destroy(Error('request timed out')))
  let request = Buffer.alloc(0)
  socket.on('data', chunk => {
    if (request.length + chunk.length > 512) return socket.destroy(Error('oversized request'))
    request = Buffer.concat([request, chunk])
  })
  await once(socket, 'end')
  const [, start, , target] = JSON.parse(request.toString())
  const end = Number(target)
  if (!Number.isSafeInteger(end) || end > latest || (!allowEarlier && end !== latest) ||
      !Number.isSafeInteger(start) || start < 0 || start >= end ||
      request.toString() !== JSON.stringify([domain, start, pin(start)[1], ...pin(end)])) {
    throw new Error('wrong request or checkpoint range')
  }
  return { start, end }
}

async function respond(socket, source, pin, latest, allowEarlier) {
  const { start, end } = await requestRange(socket, pin, latest, allowEarlier, domain)
  let transferred = 0
  for (let i = start; i < end; i++) {
    const data = invoke('export-segment', source, [...pin(i), ...pin(i + 1)])
    transferred += data.length
    if (!socket.write(Buffer.concat([data, Buffer.from('\n')]))) await once(socket, 'drain')
  }
  const finished = once(socket, 'finish')
  socket.end()
  await finished
  return { start, end, transferred }
}

// Pins remain local to each operator. The peer can supply history but cannot
// advance the follow target. Replace the file atomically to extend the array.
function pinReader(file) {
  let previous = []
  return () => {
    const info = statSync(file)
    if (!info.isFile() || info.size > 1024 * 1024) throw new Error('invalid pin file')
    const pins = JSON.parse(readFileSync(file, 'utf8'))
    checkpoints(pins)
    if (previous.some((value, i) => pins[i] !== value)) throw new Error('checkpoint prefix changed')
    previous = pins
    return pins
  }
}

const report = event => console.log(JSON.stringify(event))

async function serveLocal(source, readPins, { host, port }, signal, protocol, emit = report) {
  const initial = readPins()
  protocol.invoke('replay', source, checkpoints(initial)(initial.length - 1))
  const server = createServer({ allowHalfOpen: true }, async socket => {
    try {
      const pins = readPins()
      const result = await protocol.respond(socket, source, checkpoints(pins), pins.length - 1, true)
      emit({ event: 'served', ...result })
    } catch (error) {
      emit({ event: 'request-error', reason: error.message })
    } finally {
      socket.destroy()
    }
  })
  server.maxConnections = 1
  server.listen(port, host)
  await once(server, 'listening')
  emit({ event: 'listening', domain: protocol.domain, host, port: server.address().port })
  if (!signal.aborted) await once(signal, 'abort')
  // Stop accepting connections and drain the active bounded request.
  await new Promise(resolve => server.close(resolve))
}

// Freeze one locally provided target for the whole round. On failure each
// attempt reopens the published prefix, including any complete frames already
// imported from the previous source. No peer participates in target selection.
async function followLocal(dest, readPins, ports, signal, protocol, emit = report) {
  let completed = -1
  let failures = 0
  while (!signal.aborted) {
    const pins = readPins()
    const target = pins.length - 1
    let allRefused = true
    for (const [index, port] of ports.entries()) {
      if (signal.aborted || target <= completed) break
      const { host: sourceHost, port: sourcePort } = endpoint(port)
      try {
        const result = await protocol.receive(dest, pins, port, height => {
          const at = position({ height, commitment: pins[height] }, pins)
          emit({ event: 'progress', status: 'syncing', sourceHost, sourcePort, ...at })
        })
        completed = result.end
        failures = 0
        emit({ event: 'synced', status: 'caught-up',
          sourceHost: result.transferred ? sourceHost : null, sourcePort: result.transferred ? sourcePort : null,
          ...position(result.head, pins), ...result })
        break
      } catch (error) {
        // If local replay fails, stop instead of asking another source to fix it.
        const head = protocol.prefix(dest, checkpoints(pins), target)
        const offline = error.code === 'ECONNREFUSED'
        allRefused &&= offline
        const detail = { sourceHost, sourcePort, ...position(head, pins), target, reason: error.message }
        if (signal.aborted) break
        if (index + 1 < ports.length) {
          emit({ event: 'failover', status: offline ? 'offline' : 'retrying',
            nextHost: endpoint(ports[index + 1]).host, nextPort: endpoint(ports[index + 1]).port, ...detail })
          continue
        }
        failures = Math.min(failures + 1, 5)
        emit({ event: 'retry', status: allRefused ? 'offline' : 'retrying',
          retryMs: 250 * 2 ** failures, ...detail })
      }
    }
    try {
      await delay(250 * 2 ** failures, undefined, { signal })
    } catch (error) {
      if (!signal.aborted) throw error
    }
  }
}

const signedHistory = {
  domain, invoke, respond, prefix: verifiedPrefix,
  receive: (dest, pins, port, observe) => catchUp(dest, null, pins, port, observe)
}

export function runLocal(...args) {
  return runContinuous(signedHistory, ...args)
}

function validatePeers(serving, ports) {
  const peers = ports.map(endpoint)
  const unique = new Set(peers.map(peer => peer.host + ':' + peer.port))
  if ((serving ? peers.length > 1 : !peers.length) || unique.size !== peers.length) {
    throw new Error('expected distinct loopback endpoints')
  }
  return peers
}

async function runContinuous(protocol, serving, dir, file, ...ports) {
  const peers = validatePeers(serving, ports)
  const readPins = pinReader(file)
  return untilStopped(({ signal }) => serving
    ? serveLocal(dir, readPins, peers[0] ?? { host, port: 0 }, signal, protocol)
    : followLocal(dir, readPins, ports, signal, protocol))
}

async function untilStopped(run) {
  const controller = new AbortController()
  const stop = () => controller.abort()
  process.on('SIGINT', stop)
  process.on('SIGTERM', stop)
  try {
    await run(controller)
    report({ event: 'stopped' })
  } finally {
    process.off('SIGINT', stop)
    process.off('SIGTERM', stop)
  }
}

const cashDomain = 'minuend/usdc/rehearsal-loopback/v1'
const cash = (action, dir, args, input) => invoke(action, dir, args, input, 'rehearsal')

export async function serveCash(source, file) {
  const pins = pinReader(file)()
  const pin = checkpoints(pins)
  const latest = pins.length - 1
  cash('replay', source, pin(latest))
  return listenOnce(cashDomain, socket => respondCash(socket, source, pin, latest, false))
}

async function respondCash(socket, source, pin, latest, allowEarlier) {
  const { start, end } = await requestRange(socket, pin, latest, allowEarlier, cashDomain)
  const data = cash('export-tail', source, [...pin(end), String(start)])
  const finished = once(socket, 'finish')
  socket.end(data)
  await finished
  return { start, end, transferred: data.length }
}

function cashPrefix(dest, pin, end) {
  let start = 0
  while (start < end && existsSync(join(dest, 'usdc-v2', 'rehearsal', (start + 1) + '.json'))) start++
  cash('replay', dest, pin(start))
  return { height: start, commitment: pin(start)[1] }
}

// The node panel reports only the contiguous, independently pinned prefix.
// Verify every retained event against the matching local pin, without importing.
export function rehearsalStatus(dir, file) {
  return custodyProgress(dir, pinReader(file)())
}

function custodyProgress(dir, pins) {
  const pin = checkpoints(pins)
  const head = cashPrefix(dir, pin, pins.length - 1)
  const at = position(head, pins)
  const history = cash('export-history', dir, pin(head.height))
  const temp = mkdtempSync(join(tmpdir(), 'minuend-status-'))
  try {
    const frozen = join(temp, 'prefix.json')
    writeFileSync(frozen, JSON.stringify(pins.slice(0, head.height + 1)))
    const view = JSON.parse(cash('verify-history', dir, ['0', frozen], history))
    if (view.mode !== 'rehearsal' || view.height !== head.height ||
        view.checkpoint.commitment !== head.commitment) throw new Error('rehearsal prefix mismatch')
    return { view, sync: { mode: 'rehearsal', status: at.remaining ? 'behind' : 'caught-up', ...at } }
  } finally {
    rmSync(temp, { recursive: true, force: true })
  }
}

export function pullCash(dest, file, port) {
  return receiveCash(dest, pinReader(file)(), port)
}

const cashHistory = {
  domain: cashDomain, invoke: cash, respond: respondCash, prefix: cashPrefix,
  async receive(dest, pins, port, observe) {
    const result = await receiveCash(dest, pins, port, observe)
    return { ...result, head: { height: result.end, commitment: result.commitment } }
  }
}

export function runRehearsal(...args) {
  return runContinuous(cashHistory, ...args)
}

export function followNode(...args) {
  return runNode(false, ...args)
}

export function serveNode(...args) {
  return runNode(true, ...args)
}

function runNode(serving, dir, cashFile, policyFile, ...ports) {
  const peers = serving && !ports.length
    ? [{ host, port: 0 }, { host, port: 0 }]
    : validatePeers(false, ports)
  if (peers.length % 2 || (serving && peers.length !== 2)) {
    throw new Error('expected custody and policy port pairs')
  }
  // Each source contributes one pair. A retry on either stream must not
  // switch the other stream or offer it a port for a different history.
  const sources = [[], []]
  ports.forEach((port, index) => sources[index % 2].push(port))
  const funds = pinReader(cashFile)
  const policy = pinReader(policyFile)
  // Check both scopes before either service starts. A source must already
  // have both targets, while a follower can start at any verified prefix.
  const { view, sync } = custodyProgress(dir, funds())
  const signed = policyProgress(dir, policy(), view.checkpoint.proof)
  if (serving && (sync.remaining || signed.remaining)) throw new Error('incomplete source history')
  return untilStopped(async controller => {
    async function run(history, reader, index, protocol) {
      const emit = event => report({ history, ...event })
      try {
        if (serving) await serveLocal(dir, reader, peers[index], controller.signal, protocol, emit)
        else await followLocal(dir, reader, sources[index], controller.signal, protocol, emit)
      } finally {
        // A fatal local error ends both loops. Drain any active requests.
        controller.abort()
        emit({ event: serving ? 'server-stopped' : 'follower-stopped' })
      }
    }
    const results = await Promise.allSettled([
      run('custody', funds, 0, cashHistory),
      run('policy', policy, 1, signedHistory)
    ])
    const failure = results.find(result => result.status === 'rejected')
    if (failure) throw failure.reason
  })
}

async function receiveCash(dest, pins, port, observe) {
  const peer = endpoint(port)
  const pin = checkpoints(pins)
  const end = pins.length - 1
  const { height: start } = cashPrefix(dest, pin, end)
  // Preserve exactly the local checkpoints selected before the request.
  const temp = mkdtempSync(join(tmpdir(), 'minuend-cash-'))
  const frozen = join(temp, 'pins.json')
  try {
    writeFileSync(frozen, JSON.stringify(pins))
    if (start === end) {
      return { ...JSON.parse(cash('catch-up-history', dest, [dest, frozen])), transferred: 0 }
    }
    const socket = createConnection(peer)
    socket.setTimeout(15000, () => socket.destroy(Error('response timed out')))
    try {
      await once(socket, 'connect')
      observe?.(start)
      socket.end(JSON.stringify([cashDomain, start, pin(start)[1], ...pin(end)]))
      const chunks = []
      let transferred = 0
      for await (const chunk of socket) {
        transferred += chunk.length
        if (transferred > maxBytes) throw new Error('oversized rehearsal tail')
        chunks.push(chunk)
      }
      const report = cash('import-tail', dest, [String(start), frozen], Buffer.concat(chunks))
      return { ...JSON.parse(report), transferred }
    } finally {
      socket.destroy()
    }
  } finally {
    rmSync(temp, { recursive: true, force: true })
  }
}
