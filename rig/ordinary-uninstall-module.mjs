#!/usr/bin/env node
// Fixed exec/reply pipe for the existing idle package owner; never owns SSH.
import fs from 'node:fs'
import path from 'node:path'
import { pathToFileURL } from 'node:url'
import readline from 'node:readline'
import { parseArgs } from 'node:util'
import crypto from 'node:crypto'

const { values } = parseArgs({ options: { runtime: { type: 'string' }, 'runtime-sha256': { type: 'string' }, seconds: { type: 'string' } } })
const seconds = Number(values.seconds)
if (!Number.isInteger(seconds) || seconds < 1 || seconds > 390) throw Error('Original owner action budget required')
const hash = p => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex')
if (!values.runtime || !path.isAbsolute(values.runtime) || !/^[a-f0-9]{64}$/.test(values['runtime-sha256'] ?? '') ||
    fs.statSync(values.runtime).size > (2 << 20) || hash(values.runtime) !== values['runtime-sha256']) throw Error('Exact prepared runtime required')
const runtime = JSON.parse(fs.readFileSync(values.runtime, 'utf8'))
if (runtime.complete !== true || runtime.schema !== 1 || runtime.hostTarget !== 'node22' ||
    Object.keys(runtime.outputs ?? {}).sort().join(',') !== 'host.mjs,module.mjs') throw Error('Fixed prepared runtime schema')
const outputPaths = Object.fromEntries(Object.entries(runtime.outputs).map(([name, row]) => {
  const p = path.join(path.dirname(values.runtime), name), s = fs.lstatSync(p)
  if (!s.isFile() || s.isSymbolicLink() || s.size !== row.bytes || s.size > (4 << 20) || hash(p) !== row.sha256) throw Error('Prepared output drift')
  return [name, p]
}))
const activate = (await import(pathToFileURL(outputPaths['module.mjs']).href)).default
const { activatedUninstall } = await import(pathToFileURL(outputPaths['host.mjs']).href)
const runtimeClosing = () => {
  if (hash(values.runtime) !== values['runtime-sha256'] || Object.entries(outputPaths).some(([name, p]) => hash(p) !== runtime.outputs[name].sha256)) throw Error('Prepared runtime closing drift')
  return fs.readFileSync('/proc/self/maps', 'utf8')
}
const pending = new Map()
let sequence = 0, total = 0, inputBytes = 0, began = false, terminal = false
let timer
const write = row => {
  const body = JSON.stringify(row) + '\n'
  if (Buffer.byteLength(body) > (1 << 20) || (total += Buffer.byteLength(body)) > (8 << 20)) throw Error('Fixed bridge artifact cap')
  process.stdout.write(body)
}
const transport = (command, options = {}) => new Promise((resolve, reject) => {
  if (terminal || pending.size >= 4 || typeof command !== 'string' || Buffer.byteLength(command) > 65536 ||
      Object.keys(options).some(key => !['stdin', 'timeoutMs'].includes(key)) ||
      (options.stdin != null && (typeof options.stdin !== 'string' || Buffer.byteLength(options.stdin) > 65536))) {
    reject(Error('Unexpected fixed uninstall exec frame')); return
  }
  const id = ++sequence
  pending.set(id, { resolve, reject })
  write({ kind: 'exec', id, command, options })
})
const input = readline.createInterface({ input: process.stdin, crlfDelay: Infinity })
const fail = error => {
  if (terminal) return
  terminal = true
  clearTimeout(timer)
  for (const item of pending.values()) item.reject(error)
  pending.clear()
  write({ kind: 'failed', error: String(error), ambiguousExecution: sequence > 0 })
  // readline.close() pauses before a piped EOF can arrive. Close only our
  // terminal input; stdout and the SDK's pending cleanup must finish normally.
  process.exitCode = 1; input.close(); process.stdin.destroy()
}
process.stdin.on('data', chunk => {
  inputBytes += chunk.length
  if (inputBytes > (8 << 20)) fail(Error('Fixed bridge input byte cap'))
})
input.on('line', line => {
  try {
    if (Buffer.byteLength(line) > (1 << 20)) throw Error('Reply frame cap')
    const frame = JSON.parse(line)
    if (!began) {
      if (JSON.stringify(frame) !== '{"kind":"begin"}') throw Error('Fixed begin frame required')
      began = true
      timer = setTimeout(() => fail(Error('Original owner bridge deadline')), seconds * 1000)
      activatedUninstall(activate, transport, Date.now() + seconds * 1000,
        value => write({ kind: 'receipt', value })).then(result => {
          if (pending.size) throw Error('Pending exec at module closure')
          const maps = runtimeClosing()
          terminal = true; clearTimeout(timer); write({ kind: 'result', value: result, nativeMapsClosing: maps }); input.close(); process.stdin.destroy()
        }).catch(fail)
      return
    }
    if (terminal || Object.keys(frame).sort().join(',') !== 'id,result' || !Number.isInteger(frame.id) || !pending.has(frame.id) ||
        !frame.result || Object.keys(frame.result).sort().join(',') !== 'code,stderr,stdout' ||
        !Number.isInteger(frame.result.code) || typeof frame.result.stdout !== 'string' || typeof frame.result.stderr !== 'string') throw Error('Unknown, stale or malformed exec reply')
    const item = pending.get(frame.id); pending.delete(frame.id); item.resolve(frame.result)
  } catch (error) { fail(error) }
})
input.on('close', () => { if (!terminal) fail(Error('Owner pipe closed before known module closure')) })
write({ kind: 'ready', moduleSha256: runtime.outputs['module.mjs'].sha256, hostSha256: runtime.outputs['host.mjs'].sha256,
  runtimeSha256: values['runtime-sha256'], nativeMapsOpening: runtimeClosing() })
