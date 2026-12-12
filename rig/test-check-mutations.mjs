import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'
import { harnessRetries, selectProbes } from './check-mutations.mjs'

test('probe selection retains every case for that probe and rejects unknown or ambiguous scope', () => {
  const cases = [{ probe: 'packages/ci/probes/a.uc', label: 'first' },
    { probe: 'packages/ci/probes/b.uc', label: 'second' }, { probe: 'packages/ci/probes/a.uc', label: 'third' }]
  assert.deepEqual(selectProbes(cases, ['packages/ci/probes/a.uc']), [cases[0], cases[2]])
  assert.deepEqual(selectProbes(cases, []), cases)
  for (const probes of [['missing.uc'], ['../a.uc'], ['/tmp/a.uc'], ['packages/ci/probes/a.uc', 'packages/ci/probes/a.uc']])
    assert.throws(() => selectProbes(cases, probes))
})

test('only missing harness verdicts from one finished unchanged candidate can be retried', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'bm-retry-'))
  try {
    const cases = [{ label: 'first', probe: 'a.uc' }, { label: 'second', probe: 'b.uc' }]
    const environment = { source: { root, manifestSha256: 'source' }, dependencySha256: 'dependencies', runtimeSha256: 'runtime' }
    const entries = [{ kase: cases[0], ok: true, kind: 'teeth', outcomes: Array.from({ length: 3 }, () => ({ verdict: 'red-at-expected' })) },
      { kase: cases[1], ok: false, kind: 'harness' }]
    const prior = { ...environment, caseCount: 2, finishedCases: 2, runsPerCase: 3, passed: 1,
      finishedAt: 'finished', sourceUnchanged: true, failures: [{ label: 'second', kind: 'harness' }] }
    function save(rows = entries, report = prior) {
      const raw = rows.map(row => JSON.stringify(row)+'\n').join('')
      fs.writeFileSync(path.join(root, 'cases.jsonl'), raw)
      fs.writeFileSync(path.join(root, 'result.json'), JSON.stringify({ ...report,
        casesSha256: crypto.createHash('sha256').update(raw).digest('hex') }))
    }
    save()
    const retry = harnessRetries(root, cases, environment)
    assert.deepEqual(retry.cases, [cases[1]])
    assert.equal(retry.provenance.originallyProved, 1)
    for (const change of [{ finishedAt: null }, { sourceUnchanged: false }, { finishedCases: 1 },
      { dependencySha256: 'different' }, { runtimeSha256: 'different' }, { passed: 2 }, { retryOf: {} }]) {
      save(entries, { ...prior, ...change }); assert.throws(() => harnessRetries(root, cases, environment))
    }
    for (const rows of [[entries[0]], [entries[0], entries[0]],
      [{ ...entries[0], outcomes: [] }, entries[1]],
      [entries[0], { ...entries[1], kind: 'toothless' }],
      [entries[0], { ...entries[1], kase: { ...cases[1], find: 'different mutation' } }]]) {
      save(rows); assert.throws(() => harnessRetries(root, cases, environment))
    }
    save(); fs.appendFileSync(path.join(root, 'cases.jsonl'), ' ')
    assert.throws(() => harnessRetries(root, cases, environment), /log changed/)
  } finally {
    const relative = path.relative(fs.realpathSync(os.tmpdir()), fs.realpathSync(root))
    assert.ok(relative && !relative.startsWith('..') && !path.isAbsolute(relative))
    fs.rmSync(root, { recursive: true })
  }
})
