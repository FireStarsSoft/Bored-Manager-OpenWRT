#!/usr/bin/env node
// Run the complete Python rig suite with the real ucode/validator dependencies.
// Usage: node --import tsx rig/check-local-tests.mjs --help
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'
import { parseArgs } from 'node:util'
import { BUNDLE_VALIDATE_UCODE } from '../openwrt/main/agent/bundle-archive.ts'
import { uninstallLocalReplies } from '../tests/helpers/uninstall.ts'
import { verifySnapshot } from './check-candidate.mjs'

const { values: args } = parseArgs({ options: {
  out: { type: 'string' }, 'ucode-bin': { type: 'string' }, 'ucode-fs-dir': { type: 'string' },
  'wsl-distro': { type: 'string' }, help: { type: 'boolean' },
  'guard-uci-runtime': { type: 'string' },
  'uninstall-node': { type: 'string' }, 'uninstall-node-sha256': { type: 'string' },
  'uninstall-runtime': { type: 'string' }, 'uninstall-runtime-sha256': { type: 'string' },
  'uninstall-node-providers': { type: 'string' }, 'uninstall-node-providers-sha256': { type: 'string' },
} })
if (args.help) {
  console.log('node --import tsx rig/check-local-tests.mjs --out /private/new-run --ucode-bin /pinned/ucode --ucode-fs-dir /pinned/runtime --guard-uci-runtime /pinned/guard-musl-bundle --uninstall-node /pinned/node --uninstall-node-sha256 SHA --uninstall-node-providers /private/node-providers.json --uninstall-node-providers-sha256 SHA --uninstall-runtime /private/prepared/runtime.json --uninstall-runtime-sha256 SHA [--wsl-distro Ubuntu]')
  process.exit(0)
}
for (const key of ['out', 'ucode-bin', 'ucode-fs-dir', 'guard-uci-runtime', 'uninstall-node', 'uninstall-node-sha256', 'uninstall-runtime', 'uninstall-runtime-sha256','uninstall-node-providers','uninstall-node-providers-sha256']) if (!args[key]) throw Error('--' + key + ' is required')
for (const key of ['uninstall-node-sha256','uninstall-runtime-sha256','uninstall-node-providers-sha256']) if (!/^[a-f0-9]{64}$/.test(args[key])) throw Error('Exact '+key+' required')
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..'), out = path.resolve(args.out)
const relative = path.relative(root, out)
if (!relative || (!relative.startsWith('..' + path.sep) && !path.isAbsolute(relative))) throw Error('Evidence must be outside the public repository')
if (process.platform === 'win32' && !args['wsl-distro']) throw Error('Windows requires --wsl-distro for real POSIX tests')
if (args['wsl-distro'] && (process.platform !== 'win32' || !/^[A-Za-z0-9_.-]+$/.test(args['wsl-distro']))) throw Error('Invalid WSL execution mode')
fs.mkdirSync(out, { recursive: false, mode: 0o700 })
const hash = file => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')
const hashes = () => Object.fromEntries(fs.readdirSync(path.join(root, 'rig')).filter(p => /\.(py|uc|sh|mjs|json|template|ts)$/.test(p))
  .sort().map(p => [p, hash(path.join(root, 'rig', p))]))
const report = { schema: 1, complete: false, startedAt: new Date().toISOString(), toolHashes: hashes(),
  bundleSourceSha256: hash(path.join(root, 'openwrt/main/agent/bundle-archive.ts')),
  scope: 'local Python rig suite; privileged network-namespace opt-in stays disabled; not VM acceptance' }
const save = () => fs.writeFileSync(path.join(out, 'result.json'), JSON.stringify(report, null, 2) + '\n')
const wsl = ['--distribution', args['wsl-distro'], '--user', 'root']
function linuxPath(value) {
  if (!args['wsl-distro']) return value
  const got = spawnSync('wsl.exe', [...wsl, '--exec', 'wslpath', '-a', '-u', value], { encoding: 'utf8', windowsHide: true })
  if (got.status !== 0) throw Error('Could not translate workspace path to WSL')
  return got.stdout.trim()
}
const run = (command, env, stdio) => args['wsl-distro']
  ? spawnSync('wsl.exe', [...wsl, '--cd', linuxPath(root), '--exec', 'env', ...Object.entries(env).map(([k, v]) => k + '=' + v), ...command], { stdio, windowsHide: true })
  : spawnSync(command[0], command.slice(1), { cwd: root, env: { ...process.env, ...env }, stdio })
let fd
try {
  save()
  if (hash(args['uninstall-runtime']) !== args['uninstall-runtime-sha256']) throw Error('Prepared uninstall runtime receipt drift')
  const prepared = JSON.parse(fs.readFileSync(args['uninstall-runtime'],'utf8'))
  if (prepared.complete !== true) throw Error('Complete offline uninstall preparation required')
  report.sourceSnapshot = verifySnapshot(path.dirname(root),prepared.sourceManifestSha256)
  if (path.resolve(report.sourceSnapshot.root) !== root) throw Error('Run the complete local suite from the exact frozen candidate')
  const validator = path.join(out, 'bundle-validator.uc')
  fs.writeFileSync(validator, BUNDLE_VALIDATE_UCODE, { flag: 'wx', mode: 0o600 })
  report.validatorSha256 = hash(validator)
  const localReplies = path.join(out, 'uninstall-local-replies.json')
  fs.writeFileSync(localReplies, JSON.stringify(uninstallLocalReplies()) + '\n', { flag: 'wx', mode: 0o600 })
  const env = { UCODE_BIN: args['ucode-bin'], UCODE_FS_DIR: args['ucode-fs-dir'], BUNDLE_VALIDATOR: linuxPath(validator),
    GUARD_UCI_RUNTIME: args['guard-uci-runtime'], GUARD_CASE_RECORDS: linuxPath(path.join(out, 'ordinary-guard-native-cases')),
    UNINSTALL_NODE: args['uninstall-node'], UNINSTALL_NODE_SHA256: args['uninstall-node-sha256'],
    UNINSTALL_RUNTIME: linuxPath(args['uninstall-runtime']), UNINSTALL_RUNTIME_SHA256: args['uninstall-runtime-sha256'],
    UNINSTALL_NODE_PROVIDERS: linuxPath(args['uninstall-node-providers']), UNINSTALL_NODE_PROVIDERS_SHA256: args['uninstall-node-providers-sha256'],
    UNINSTALL_LOCAL_REPLIES: linuxPath(localReplies),
    UNINSTALL_PROTOCOL_RECORDS: linuxPath(path.join(out, 'uninstall-protocol-records.json')),
    UNINSTALL_CARRIER_RECORDS: linuxPath(path.join(out, 'uninstall-carrier-records.json')),
    BM_RENEW_NETNS_TEST: '0', BM_TOPOLOGY_NETNS_TEST: '0' }
  const probe = run([args['ucode-bin'], '-L', args['ucode-fs-dir'] + '/*.so', '-e', "import { readfile } from 'fs'; if (readfile('/proc/sys/kernel/random/boot_id') == null) die('filesystem read unavailable'); print('ready');"], env, ['ignore', 'pipe', 'pipe'])
  if (probe.status !== 0 || probe.stdout?.toString() !== 'ready') throw Error('Pinned ucode filesystem probe failed: ' + probe.stderr?.toString())
  const runtime = run(['sha256sum', args['ucode-bin'], args['ucode-fs-dir'] + '/fs.so'], env, ['ignore', 'pipe', 'pipe'])
  if (runtime.status !== 0) throw Error('Runtime hash read failed')
  report.runtimeHashes = runtime.stdout.toString()
  fd = fs.openSync(path.join(out, 'tests.log'), 'wx', 0o600)
  const result = run(['python3', '-m', 'unittest', 'discover', '-s', 'rig', '-p', 'test_*.py', '-v'], env, ['ignore', fd, fd])
  report.exitCode = result.status
  report.sourceUnchanged = JSON.stringify(report.toolHashes) === JSON.stringify(hashes())
    && report.bundleSourceSha256 === hash(path.join(root, 'openwrt/main/agent/bundle-archive.ts'))
  verifySnapshot(path.dirname(root),report.sourceSnapshot.manifestSha256)
  report.complete = result.status === 0 && report.sourceUnchanged
  if (result.error) report.error = result.error.message
} catch (error) { report.error = error.message }
finally {
  if (fd !== undefined) fs.closeSync(fd)
  report.finishedAt = new Date().toISOString(); save()
}
console.log(JSON.stringify({ complete: report.complete, exitCode: report.exitCode, error: report.error, result: path.join(out, 'result.json') }))
process.exitCode = report.complete ? 0 : 1
