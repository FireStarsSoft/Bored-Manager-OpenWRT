#!/usr/bin/env node
// Run the existing mutation oracle on one frozen copy; retain every outcome.
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { parseArgs } from 'node:util'
import { pathToFileURL } from 'node:url'
import { verifySnapshot } from './check-candidate.mjs'

const hash = file => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')
export function classify(probe) {
  return probe.endsWith('.uc') ? 'ucode' : /^scripts\/[^/]+\.mjs$/.test(probe) ? 'gate' : 'vitest'
}

export function selectProbes(cases, probes) {
  if (!probes.length) return cases
  const requested = new Set(probes)
  if (requested.size !== probes.length) throw Error('Duplicate probe selection')
  for (const probe of requested) {
    if (typeof probe !== 'string' || !/^[A-Za-z0-9_/.-]+\.(uc|ts|tsx|mjs)$/.test(probe)
      || path.isAbsolute(probe) || probe.split('/').some(part => !part || part === '.' || part === '..'))
      throw Error('Repository-relative probe required')
    if (!cases.some(row => row.probe === probe)) throw Error('No selected-kind cases for probe: ' + probe)
  }
  return cases.filter(row => requested.has(row.probe))
}

export function harnessRetries(directory, cases, environment) {
  const resultFile = path.join(directory, 'result.json'), casesFile = path.join(directory, 'cases.jsonl')
  const prior = JSON.parse(fs.readFileSync(resultFile, 'utf8'))
  if (!prior.finishedAt || prior.sourceUnchanged !== true || prior.finishedCases !== cases.length
    || prior.caseCount !== cases.length || prior.runsPerCase !== 3 || prior.retryOf)
    throw Error('Retry requires a finished full matrix with restored source')
  if (prior.source.manifestSha256 !== environment.source.manifestSha256
    || fs.realpathSync(prior.source.root) !== fs.realpathSync(environment.source.root)
    || prior.dependencySha256 !== environment.dependencySha256 || prior.runtimeSha256 !== environment.runtimeSha256)
    throw Error('Retry source, installed dependencies or interpreter differ')
  if (hash(casesFile) !== prior.casesSha256) throw Error('Original case log changed')
  const entries = fs.readFileSync(casesFile, 'utf8').trim().split('\n').map(JSON.parse)
  const key = row => JSON.stringify(Object.keys(row).sort().map(k => [k, row[k]]))
  const declared = new Map(cases.map(row => [key(row), row])), seen = new Set(), selected = []
  if (declared.size !== cases.length || entries.length !== cases.length) throw Error('Incomplete or duplicate case inventory')
  let passed = 0
  for (const entry of entries) {
    const id = key(entry.kase)
    if (!declared.has(id) || seen.has(id)) throw Error('Original case identity differs or repeats')
    seen.add(id)
    if (entry.ok === true) {
      if (!Array.isArray(entry.outcomes) || entry.outcomes.length !== 3
        || entry.outcomes.some(row => row.verdict !== 'red-at-expected')) throw Error('Passed case lacks three expected failures')
      passed++
    }
    else if (entry.ok === false && entry.kind === 'harness') selected.push(declared.get(id))
    else throw Error('A non-harness failure needs review, not an automatic retry')
  }
  if (!selected.length || passed !== prior.passed || selected.length !== prior.failures.length)
    throw Error('Original verdict totals disagree or no harness case needs retry')
  return { cases: selected, provenance: { result: resultFile, resultSha256: hash(resultFile),
    casesSha256: prior.casesSha256, originalCases: cases.length, originallyProved: passed,
    note: 'Original infrastructure failures remain recorded; only these missing verdicts are rerun x3 on the same restored snapshot.' } }
}

export async function main() {
  const { values: args } = parseArgs({ options: {
    snapshot: { type: 'string' }, out: { type: 'string' },
    kinds: { type: 'string', default: 'gate,vitest,ucode' }, 'ucode-work': { type: 'string' },
    'retry-harness-from': { type: 'string' },
    probe: { type: 'string', multiple: true, default: [] },
    'wsl-distro': { type: 'string', default: 'Ubuntu' }, 'posix-bin': { type: 'string' }, help: { type: 'boolean' },
  } })
  if (args.help) {
    console.log('node rig/check-mutations.mjs --snapshot /private/frozen-copy --out /private/results --ucode-work /pinned/bm-ucode [--kinds gate,vitest,ucode] [--probe packages/ci/probes/example.uc ...] [--wsl-distro Ubuntu] [--posix-bin /git/usr/bin] [--retry-harness-from /private/finished-matrix]')
    return
  }
  for (const name of ['snapshot', 'out', 'ucode-work']) if (!args[name]) throw Error('--' + name + ' required')
  if (!/^\/[A-Za-z0-9_/.\-]+$/.test(args['ucode-work']) || !/^[A-Za-z0-9_.-]+$/.test(args['wsl-distro'])) throw Error('Explicit POSIX interpreter directory and WSL name required')
  const kinds = new Set(args.kinds.split(','))
  if (!kinds.size || [...kinds].some(k => !['gate', 'vitest', 'ucode'].includes(k))) throw Error('Invalid mutation kinds')
  if (args.probe.length && args['retry-harness-from']) throw Error('Explicit probe selection is separate from full-matrix harness reconciliation')
  const snapshot = fs.realpathSync(args.snapshot), out = path.resolve(args.out)
  const relative = path.relative(snapshot, out)
  if (!relative || (!relative.startsWith('..' + path.sep) && !path.isAbsolute(relative))) throw Error('Evidence must be outside snapshot')
  const source = verifySnapshot(snapshot), lock = path.join(source.root, 'node_modules/.package-lock.json')
  const pathKeys = Object.keys(process.env).filter(k => k.toLowerCase() === 'path')
  const inheritedPath = pathKeys.length ? process.env[pathKeys[0]] : ''
  for (const key of pathKeys) delete process.env[key]
  process.env.PATH = (args['posix-bin'] ? fs.realpathSync(args['posix-bin']) + path.delimiter : '') + inheritedPath
  process.env.NODE_OPTIONS = '--max-old-space-size=3072'
  process.env.UCODE_WORK = args['ucode-work']; process.env.UCODE_WSL_DISTRO = args['wsl-distro']
  if (spawnSync('sh', ['-c', 'command -v sh && command -v awk'], { windowsHide: true }).status !== 0) throw Error('POSIX sh/awk required')
  const runtime = process.env.UCODE_WORK + '/build/ucode'
  // Never allow check-ucode.sh to fall through to building an interpreter.
  const invoke = process.platform === 'win32'
    ? ['wsl.exe', ['-d', args['wsl-distro'], '--', 'bash', '-lc', 'test -x ' + runtime + ' && test -w ' + process.env.UCODE_WORK + ' && sha256sum ' + runtime]]
    : ['sh', ['-c', 'test -x "$1" && test -w "$2" && sha256sum "$1"', 'runtime', runtime, process.env.UCODE_WORK]]
  const probe = spawnSync(invoke[0], invoke[1], { encoding: 'utf8', windowsHide: true })
  if (probe.status !== 0) throw Error('Existing ucode runtime/work directory required: ' + probe.stderr)
  const teeth = await import(pathToFileURL(path.join(source.root, 'scripts/teeth.mjs')))
  let cases = teeth.discoverCaseFiles().flatMap(teeth.loadCasesFromFile).filter(row => kinds.has(classify(row.probe)))
  cases = selectProbes(cases, args.probe)
  if (!cases.length) throw Error('No mutation cases selected')
  const needsNodeDependencies = cases.some(row => classify(row.probe) !== 'ucode')
  const environment = { source, dependencySha256: needsNodeDependencies ? hash(lock) : null,
    runtimeSha256: probe.stdout.trim().split(/\s+/)[0] }
  const retry = args['retry-harness-from'] ? harnessRetries(fs.realpathSync(args['retry-harness-from']), cases, environment) : null
  if (retry) cases = retry.cases
  fs.mkdirSync(out, { recursive: false, mode: 0o700 })
  const report = { schema: 1, complete: false, sourceUnchanged: false, snapshot, source, selectedKinds: [...kinds],
    selectedProbes: args.probe,
    caseCount: cases.length, finishedCases: 0, passed: 0, failures: [], runsPerCase: 3,
    runnerSha256: hash(new URL(import.meta.url)), dependencySha256: environment.dependencySha256, runtimeSha256: environment.runtimeSha256,
    nodeDependenciesUsed: needsNodeDependencies,
    startedAt: new Date().toISOString(), pid: process.pid, nodeVersion: process.version,
    scope: 'One fixed candidate, selected mutation kinds/probes x3; a probe subset is not the full matrix. Separate from VM, firmware and release acceptance.' }
  if (retry) report.retryOf = retry.provenance
  const save = () => {
    const stage = path.join(out, 'result.json.tmp')
    fs.writeFileSync(stage, JSON.stringify(report, null, 2) + '\n'); fs.renameSync(stage, path.join(out, 'result.json'))
  }
  const casesFile = path.join(out, 'cases.jsonl'), fd = fs.openSync(casesFile, 'wx', 0o600)
  try {
    save()
    // Catch stale generated docs and invalid package/probe bindings before
    // an expensive whole-matrix run. Focused historical reruns stay scoped.
    if (!retry && !args.probe.length && kinds.size === 3) {
      report.preflight = []
      for (const argv of [['scripts/check-packages.mjs'], ['scripts/gen-api-docs.mjs', '--check'],
        ['scripts/gen-api-coverage.mjs', '--check'], ['scripts/check-teeth.mjs']]) {
        const name = path.basename(argv[0], '.mjs')
        const got = spawnSync(process.execPath, argv, { cwd: source.root, encoding: 'utf8', windowsHide: true, timeout: 120000 })
        const log = path.join(out, 'preflight-' + name + '.log')
        fs.writeFileSync(log, (got.stdout || '') + (got.stderr || ''), { flag: 'wx', mode: 0o600 })
        report.preflight.push({ name, exitCode: got.status, logSha256: hash(log) }); save()
        if (got.status !== 0) throw Error('Mutation preflight failed: ' + name + '; no case has run')
      }
    }
    const result = await teeth.runTeeth(cases, { runs: 3, onCaseDone(entry) {
      fs.writeSync(fd, JSON.stringify(entry) + '\n'); fs.fsyncSync(fd)
      report.finishedCases++; if (entry.ok) report.passed++
      else report.failures.push({ label: entry.kase.label, kind: entry.kind, detail: entry.detail })
      save()
      if (!entry.ok || report.finishedCases % 25 === 0) console.log(JSON.stringify({ finished: report.finishedCases, total: report.caseCount, passed: report.passed, last: entry.kase.label, ok: entry.ok }))
    } })
    verifySnapshot(snapshot, source.manifestSha256)
    if (needsNodeDependencies && hash(lock) !== report.dependencySha256) throw Error('Installed dependencies changed')
    const after = spawnSync(invoke[0], invoke[1], { encoding: 'utf8', windowsHide: true })
    if (after.status !== 0 || after.stdout.trim().split(/\s+/)[0] !== report.runtimeSha256) throw Error('Interpreter identity could not be confirmed after the matrix')
    report.sourceUnchanged = true
    report.complete = result.ok && report.finishedCases === report.caseCount
    if (retry) {
      report.totalProvedOnSameSnapshot = retry.provenance.originallyProved + report.passed
      report.reconciledMatrixComplete = report.complete && report.totalProvedOnSameSnapshot === retry.provenance.originalCases
    }
  } catch (error) { report.error = error.stack }
  finally {
    fs.closeSync(fd); report.casesSha256 = hash(casesFile); report.finishedAt = new Date().toISOString(); save()
  }
  console.log(JSON.stringify({ complete: report.complete, passed: report.passed, total: report.caseCount, error: report.error }))
  process.exitCode = report.complete ? 0 : 1
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) await main()
