#!/usr/bin/env node
// Recover only the journal of a stopped, identified mutation snapshot.
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { verifySnapshot } from './check-candidate.mjs'

const { values: args } = parseArgs({ options: { result: { type: 'string' }, out: { type: 'string' } } })
if (!args.result || !args.out) throw Error('--result and --out required')
const hash = file => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')
const file = fs.realpathSync(args.result), prior = JSON.parse(fs.readFileSync(file, 'utf8'))
if (!Number.isSafeInteger(prior.pid) || prior.pid <= 1 || !prior.snapshot || !prior.source?.manifestSha256)
  throw Error('Identified mutation-run result required')
try { process.kill(prior.pid, 0); throw Error('Runner is still alive; do not recover its source') }
catch (error) { if (error.code !== 'ESRCH') throw error }
const snapshot = fs.realpathSync(prior.snapshot), root = path.join(snapshot, 'source')
const manifestFile = path.join(snapshot, 'source-hashes.json')
if (hash(manifestFile) !== prior.source.manifestSha256 || fs.realpathSync(prior.source.root) !== root)
  throw Error('Snapshot identity differs')
const manifest = JSON.parse(fs.readFileSync(manifestFile, 'utf8'))
if (hash(path.join(root, 'scripts/teeth.mjs')) !== manifest['scripts/teeth.mjs'])
  throw Error('Recovery implementation changed')
const out = path.resolve(args.out), relative = path.relative(snapshot, out)
if (!relative.startsWith('..' + path.sep) && !path.isAbsolute(relative)) throw Error('Recovery evidence must be outside snapshot')
const report = { schema: 1, complete: false, matrixComplete: false, sourceRestored: false,
  priorResult: file, priorSha256: hash(file), priorFinishedCases: prior.finishedCases, priorPassed: prior.passed,
  snapshot, manifestSha256: prior.source.manifestSha256, interrupted: !prior.finishedAt,
  note: 'Recovery does not complete or change the interrupted mutation report.' }
fs.writeFileSync(out, JSON.stringify(report, null, 2) + '\n', { flag: 'wx', mode: 0o600 })
let held = false
try {
  const journal = await import(pathToFileURL(path.join(root, 'scripts/teeth.mjs')))
  journal.acquireRunLock(); held = true
  try {
    report.recovery = journal.recoverJournal({ log() {} })
    if (journal.blockingRecords(report.recovery).length) throw Error('Journal has conflicts; no further edits permitted')
    report.source = verifySnapshot(snapshot, prior.source.manifestSha256)
    report.sourceRestored = true; report.complete = true
  } finally { journal.releaseRunLock(); held = false }
} catch (error) { report.error = error.message }
finally {
  report.finishedAt = new Date().toISOString()
  fs.writeFileSync(out, JSON.stringify(report, null, 2) + '\n')
}
console.log(JSON.stringify({ complete: report.complete, matrixComplete: false, sourceRestored: report.sourceRestored, error: report.error }))
process.exitCode = report.complete ? 0 : 1
