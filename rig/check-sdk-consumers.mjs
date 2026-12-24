#!/usr/bin/env node
// Validate existing module sources against one frozen app's actual SDK/compiler.
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { createRequire } from 'node:module'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { spawnSync } from 'node:child_process'
import { verifySnapshot } from './check-candidate.mjs'

const { values: args } = parseArgs({ options: {
  'app-snapshot': { type: 'string' }, consumer: { type: 'string', multiple: true, default: [] },
  out: { type: 'string' }, help: { type: 'boolean' },
} })
if (args.help) {
  console.log('node rig/check-sdk-consumers.mjs --app-snapshot /private/app --consumer /private/module-snapshot [--consumer ...] --out /private/new-report')
  process.exit(0)
}
if (!args['app-snapshot'] || !args.consumer.length || !args.out) throw Error('Frozen app, at least one consumer and new output directory required')
const hash = file => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')
const appSnapshot = fs.realpathSync(args['app-snapshot']), app = verifySnapshot(appSnapshot)
const consumers = args.consumer.map(value => {
  const snapshot = fs.realpathSync(value), source = verifySnapshot(snapshot)
  return { snapshot, source }
})
if (new Set(consumers.map(row => row.snapshot)).size !== consumers.length) throw Error('Duplicate consumer snapshot')
const out = path.resolve(args.out), repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
for (const root of [repo, appSnapshot, ...consumers.map(row => row.snapshot)]) {
  const relative = path.relative(root, out)
  if (!relative || !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative)) throw Error('Evidence must be outside source repositories/snapshots')
}
const requireApp = createRequire(path.join(app.root, 'package.json'))
const tsx = requireApp.resolve('tsx')
const dependencyLock = path.join(app.root, 'node_modules/.package-lock.json')
fs.mkdirSync(out, { recursive: false, mode: 0o700 })
const helper = path.join(app.root, 'scripts/check-module-consumers.mjs')
const report = { schema: 1, complete: false, startedAt: new Date().toISOString(), app, appSnapshot,
  consumers, runnerSha256: hash(fileURLToPath(import.meta.url)), helperSha256: hash(helper),
  dependencySha256: hash(dependencyLock), checks: [],
  limits: { workerProcesses: 1, heapMiB: 3072, timeoutSecondsPerModule: 180 },
  scope: 'Current app manifest/UI validators, TypeScript SDK and guarded compiler. No module handlers or device commands executed; not hardware/runtime acceptance.' }
const save = () => fs.writeFileSync(path.join(out, 'result.json'), JSON.stringify(report, null, 2) + '\n')
try {
  save()
  for (const consumer of consumers) {
    const folders = fs.readdirSync(consumer.source.root, { withFileTypes: true })
      .filter(entry => entry.isDirectory() && entry.name !== 'node_modules'
        && fs.existsSync(path.join(consumer.source.root, entry.name, 'module.json')))
      .map(entry => path.join(consumer.source.root, entry.name))
    if (!folders.length) throw Error('No top-level module found in '+consumer.snapshot)
    for (const folder of folders) {
      const name = path.basename(folder)
      if (!/^[a-z][a-z0-9-]*$/.test(name) || report.checks.some(row => row.name === name)) throw Error('Invalid/duplicate module folder')
      const directory = path.join(out, name)
      const stdout = fs.openSync(path.join(out, name + '-stdout.log'), 'wx')
      const stderr = fs.openSync(path.join(out, name + '-stderr.log'), 'wx')
      let child
      try {
        child = spawnSync(process.execPath, ['--import', pathToFileURL(tsx).href, helper,
          '--module', folder, '--out', directory], {
          cwd: app.root, windowsHide: true, timeout: 180000, stdio: ['ignore', stdout, stderr],
          env: { ...process.env, BM_APP_ROOT: app.root, TSX_TSCONFIG_PATH: path.join(app.root, 'tsconfig.node.json'), NODE_OPTIONS: '--max-old-space-size=3072' },
        })
      } finally { fs.closeSync(stdout); fs.closeSync(stderr) }
      const file = path.join(directory, 'result.json'), value = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : null
      const row = value?.modules?.[0]
      report.checks.push({ name, snapshot: consumer.snapshot, exitCode: child.status, signal: child.signal,
        complete: child.status === 0 && value?.complete === true, resultSha256: value ? hash(file) : null,
        error: child.error?.message || value?.error || null, problems: row?.problems,
        specCount: row?.specs?.length, typecheck: row?.typecheck, compile: row?.compile })
      save()
      console.log(JSON.stringify(report.checks.at(-1)))
    }
  }
  verifySnapshot(appSnapshot, app.manifestSha256)
  for (const row of consumers) verifySnapshot(row.snapshot, row.source.manifestSha256)
  if (hash(dependencyLock) !== report.dependencySha256 || hash(helper) !== report.helperSha256
      || hash(fileURLToPath(import.meta.url)) !== report.runnerSha256) throw Error('Dependencies or checker changed')
  report.sourceUnchanged = true
  report.complete = report.checks.length > 0 && report.checks.every(row => row.complete)
} catch (error) { report.error = error.stack }
finally { report.finishedAt = new Date().toISOString(); save() }
process.exitCode = report.complete ? 0 : 1
