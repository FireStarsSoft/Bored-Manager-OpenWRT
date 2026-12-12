#!/usr/bin/env node
// Serial local gates on a freeze-source.mjs snapshot; never writes a router.
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { parseArgs } from 'node:util'
import { pathToFileURL } from 'node:url'

const hash = file => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')
export function verifySnapshot(snapshot, expected) {
  const manifest = path.join(snapshot, 'source-hashes.json'), root = path.join(snapshot, 'source')
  const digest = hash(manifest)
  if (expected && digest !== expected) throw Error('Snapshot manifest changed')
  const files = JSON.parse(fs.readFileSync(manifest, 'utf8'))
  if (!files || Array.isArray(files) || typeof files !== 'object' || !Object.keys(files).length) throw Error('Empty source manifest')
  for (const [name, digest] of Object.entries(files)) {
    if (path.isAbsolute(name) || /(^|[\\/])\.\.([\\/]|$)/.test(name) || !/^[0-9a-f]{64}$/.test(digest)) throw Error('Invalid source manifest entry')
    const target = path.join(root, name), relative = path.relative(fs.realpathSync(root), fs.realpathSync(target))
    if (relative.startsWith('..' + path.sep) || path.isAbsolute(relative) || fs.lstatSync(target).isSymbolicLink()) throw Error('Source escaped snapshot')
    if (hash(target) !== digest) throw Error('Source differs from snapshot: ' + name)
  }
  return { root, manifestSha256: digest, files: Object.keys(files).length }
}

export function commands(kind, workers) {
  const test = ['node_modules/vitest/vitest.mjs', 'run', '--maxWorkers', String(workers)]
  if (kind === 'app') return [
    ['licenses', 'scripts/licenses.mjs'],
    ['typecheck-node', 'node_modules/typescript/bin/tsc', '--noEmit', '-p', 'tsconfig.node.json'],
    ['typecheck-web', 'node_modules/typescript/bin/tsc', '--noEmit', '-p', 'tsconfig.web.json'],
    ['typecheck-test', 'node_modules/typescript/bin/tsc', '--noEmit', '-p', 'tsconfig.test.json'],
    ['unit', ...test, 'tests/unit'], ['integration', ...test, 'tests/integration'],
    ['protocol', '--import', 'tsx', 'scripts/check-protocol-contract.ts'],
    ['module-specs', '--import', 'tsx', 'scripts/check-specs.mjs'],
    ['module-compile', '--import', 'tsx', 'scripts/compile-modules.mjs'],
    ['build-renderer', 'node_modules/vite/bin/vite.js', 'build'],
    ['build-server', 'node_modules/vite/bin/vite.js', 'build', '--config', 'vite.config.server.ts'],
  ]
  if (kind !== 'module') throw Error('Unknown candidate kind')
  return [
    ['sdk', 'scripts/sync-sdk.mjs', '--check'], ['contract', 'scripts/check-contract.mjs'],
    ['layering', 'scripts/check-layering.mjs'], ['acceptance-map', 'scripts/check-acceptance.mjs'],
    ['docs', 'scripts/check-docs.mjs'], ['api-docs', 'scripts/gen-api-docs.mjs', '--check'],
    ['api-coverage-map', 'scripts/gen-api-coverage.mjs', '--check'], ['teeth-inventory', 'scripts/check-teeth.mjs'],
    ['typecheck-module', 'node_modules/typescript/bin/tsc', '--noEmit', '-p', 'tsconfig.json'],
    ['typecheck-ui', 'node_modules/typescript/bin/tsc', '--noEmit', '-p', 'tsconfig.ui.json'],
    ['module-tests', ...test], ['ui-tests', ...test, '-c', 'vitest.ui.config.ts'],
    ['ui-bundle', 'scripts/check-ui.mjs'], ['specs', '--import', 'tsx', 'scripts/check-specs.mjs'],
    ['size', 'scripts/check-size.mjs'], ['requirements', 'scripts/check-requirements.mjs'],
    ['packages', 'scripts/check-packages.mjs'], ['compile', '--import', 'tsx', 'scripts/compile-module.mjs'],
  ]
}

export function main() {
  const { values: args } = parseArgs({ options: {
    snapshot: { type: 'string' }, kind: { type: 'string' }, out: { type: 'string' },
    'posix-bin': { type: 'string' },
    workers: { type: 'string', default: '1' }, 'heap-mib': { type: 'string', default: '3072' }, help: { type: 'boolean' },
  } })
  if (args.help) {
    console.log('node rig/check-candidate.mjs --snapshot /private/frozen --kind module|app --out /private/new-results [--workers 1] [--heap-mib 3072] [--posix-bin /path/to/sh-and-awk]')
    return
  }
  for (const key of ['snapshot', 'out', 'kind']) if (!args[key]) throw Error('--' + key + ' is required')
  const workers = Number(args.workers), heap = Number(args['heap-mib'])
  if (!Number.isInteger(workers) || workers < 1 || workers > 2 || !Number.isInteger(heap) || heap < 1024 || heap > 4096) throw Error('workers 1..2 and heap 1024..4096 MiB required')
  const snapshot = fs.realpathSync(args.snapshot), out = path.resolve(args.out), prefix = path.relative(snapshot, out)
  if (!prefix || (!prefix.startsWith('..' + path.sep) && !path.isAbsolute(prefix))) throw Error('Evidence must be outside the frozen snapshot')
  const source = verifySnapshot(snapshot), gates = commands(args.kind, workers)
  const env = { ...process.env, NODE_OPTIONS: '--max-old-space-size=' + heap }
  // Use the existing PATH casing on Windows; duplicate Path/PATH keys can
  // otherwise select the old value when Node creates a child environment.
  const pathKeys = Object.keys(env).filter(key => key.toLowerCase() === 'path')
  const inheritedPath = pathKeys.length ? env[pathKeys[0]] : ''
  for (const key of pathKeys) delete env[key]
  env.PATH = (args['posix-bin'] ? fs.realpathSync(args['posix-bin']) + path.delimiter : '') + inheritedPath
  const shell = spawnSync('sh', ['-c', 'command -v sh && command -v awk'], { env, encoding: 'utf8', windowsHide: true, timeout: 10000 })
  if (shell.status !== 0) throw Error('POSIX sh/awk are required; set --posix-bin instead of accepting skipped shell tests')
  const dependencies = path.join(source.root, 'node_modules', '.package-lock.json')
  if (!fs.existsSync(dependencies)) throw Error('Install locked dependencies for this snapshot before running gates')
  fs.mkdirSync(out, { recursive: false, mode: 0o700 })
  const report = { schema: 1, kind: args.kind, snapshot, source, complete: false, releaseAccepted: false,
    startedAt: new Date().toISOString(), checks: [], runnerSha256: hash(new URL(import.meta.url)),
    installedDependenciesSha256: hash(dependencies),
    posixTools: shell.stdout.trim().split(/\r?\n/), posixBin: args['posix-bin'] || null,
    node: { executable: process.execPath, version: process.version, sha256: hash(process.execPath), heapMiBPerProcess: heap, maxWorkers: workers },
    limitations: ['Local gates only. Real ucode probes, SDK package builds, mutation matrix and VM/router acceptance are separate.',
      'Inventory/coverage-map checkers do not prove runtime behaviour. Release checksum pins require actual final artifacts.'] }
  const save = () => fs.writeFileSync(path.join(out, 'result.json'), JSON.stringify(report, null, 2) + '\n')
  try {
    save()
    for (const [name, ...argv] of gates) {
      const log = path.join(out, name + '.log'), fd = fs.openSync(log, 'wx', 0o600)
      const started = performance.now()
      let result
      try {
        result = spawnSync(process.execPath, argv, { cwd: source.root, stdio: ['ignore', fd, fd], windowsHide: true,
          env, timeout: 20 * 60 * 1000 })
      } finally { fs.closeSync(fd) }
      const row = { name, argv, exitCode: result.status, signal: result.signal, error: result.error?.message,
        passed: result.status === 0, elapsedSeconds: (performance.now() - started) / 1000, log: name + '.log', logSha256: hash(log) }
      report.checks.push(row); save(); console.log(JSON.stringify(row))
    }
    verifySnapshot(snapshot, source.manifestSha256)
    if (hash(dependencies) !== report.installedDependenciesSha256) throw Error('Installed dependency lock changed')
    report.sourceUnchanged = true
    report.complete = report.checks.every(row => row.passed)
  } catch (error) { report.error = error.message }
  finally { report.finishedAt = new Date().toISOString(); save() }
  if (!report.complete) process.exitCode = 1
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) main()
