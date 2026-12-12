#!/usr/bin/env node
// Fixed read-only calls; no arbitrary RPC method or target argument.
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { target, prepareOutput, readPassword, redact } from './luci_case.mjs'
import { readJsonHttp, rpcValues, loginLuciSession, destroyLuciSession } from './http_rpc.mjs'

const { values: opts } = parseArgs({ options: {
  profile: { type: 'string' }, out: { type: 'string' }, 'password-file': { type: 'string' },
  'wsl-distro': { type: 'string' }, help: { type: 'boolean' },
} })
if (opts.help) {
  console.log('node rig/rpc-http.mjs --profile /private/scale.json --out /private/http-01 --password-file /private/root-password [--wsl-distro Ubuntu]')
  process.exit(0)
}
for (const key of ['profile', 'out', 'password-file']) if (!opts[key]) throw Error('--' + key + ' required')
if (opts['wsl-distro'] && (!/^[A-Za-z0-9_.-]+$/.test(opts['wsl-distro']) || !opts['password-file'].startsWith('/')))
  throw Error('WSL credentials need a distro name and an absolute Linux file')
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const vm = target(JSON.parse(fs.readFileSync(opts.profile, 'utf8')))
const out = prepareOutput(opts.out, root)
const hash = file => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')
const sources = () => Object.fromEntries(['rig/rpc-http.mjs', 'rig/http_rpc.mjs', 'rig/luci_case.mjs'].map(p => [p, hash(path.join(root, p))]))
const report = { schema: 1, case: 'http-rpc', target: vm, complete: false, startedAt: new Date().toISOString(),
  calls: [], sourceHashes: sources(), profileSha256: hash(opts.profile), sessionDestroyed: false }
const save = () => fs.writeFileSync(path.join(out, 'result.json'), JSON.stringify(report, null, 2) + '\n', { mode: 0o600 })
const call = (id, sid, object, method, args = {}) => ({ jsonrpc: '2.0', id, method: 'call', params: [sid, object, method, args] })
let password = '', sid = '0'.repeat(32)
async function ask(label, payload) {
  const requests = Array.isArray(payload) ? payload : [payload]
  const row = { label, methods: requests.map(x => [x.params[1], x.params[2]]) }
  report.calls.push(row); save()
  try {
    const answer = await readJsonHttp(vm.http + '/ubus/', payload)
    row.http = answer.facts
    const values = rpcValues(answer.value, requests.map(x => x.id))
    row.ok = true
    return values
  } catch (error) {
    row.http = error.facts ?? row.http
    row.ok = false; row.error = redact(error.message, password)
    throw error
  } finally { save() }
}
try {
  password = readPassword(opts)
  if (!password) throw Error('Password file empty')
  const login = await loginLuciSession(vm.http, password)
  sid = login.sid
  report.login = login.facts
  const [board] = await ask('identity', call(2, sid, 'system', 'board'))
  if (board.hostname !== vm.hostname || board.release?.target !== 'x86/64' || !board.model?.includes('QEMU'))
    throw Error('HTTP board does not match lab profile')
  report.board = board
  const methods = [['bm.agent', 'info'], ['bm.agent', 'capacity'], ['luci-rpc', 'getDHCPLeases'],
    ['bm.agent', 'update_status'], ['bm.agent', 'readiness'], ['bm.agent', 'config_list'], ['bm.agent', 'tune_get']]
  for (let index = 0; index < methods.length; index++) {
    const [object, method] = methods[index]
    const [value] = await ask(object + '.' + method, call(10 + index, sid, object, method))
    fs.writeFileSync(path.join(out, object + '.' + method + '.json'), JSON.stringify(value, null, 2) + '\n', { mode: 0o600 })
  }
  const batch = await ask('combined', methods.map(([object, method], index) => call(20 + index, sid, object, method)))
  report.batchValues = batch.map(value => ({ jsonBytes: Buffer.byteLength(JSON.stringify(value)) }))
  await ask('maintenance', ['update_status', 'readiness', 'config_list', 'tune_get', 'capacity']
    .map((method, index) => call(40 + index, sid, 'bm.agent', method)))
  for (let round = 0; round < 3; round++) {
    await Promise.all([0, 1].map(lane => ask('overlap-' + round + '-' + lane,
      ['update_status', 'readiness', 'config_list', 'tune_get', 'capacity']
        .map((method, index) => call(100 + round * 20 + lane * 5 + index, sid, 'bm.agent', method)))))
  }
  if (JSON.stringify(sources()) !== JSON.stringify(report.sourceHashes) || hash(opts.profile) !== report.profileSha256)
    throw Error('Runner/profile changed during request')
  report.complete = true
} catch (error) {
  report.error = redact(error.message, password)
  process.exitCode = 1
} finally {
  if (sid !== '0'.repeat(32)) {
    try { report.logout = await destroyLuciSession(vm.http, sid); report.sessionDestroyed = true }
    catch (error) { report.complete = false; report.logoutError = redact(error.message, password); process.exitCode = 1 }
  }
  report.finishedAt = new Date().toISOString(); save()
  sid = ''; password = ''
  console.log(JSON.stringify({ target: vm, complete: report.complete, error: report.error, result: path.join(out, 'result.json') }))
}
