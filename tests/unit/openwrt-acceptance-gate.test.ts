import { spawnSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'

const checker = readFileSync(resolve('scripts/check-acceptance.mjs'))
const currentAcceptance = JSON.parse(readFileSync(resolve('packages/ci/acceptance.json'), 'utf8'))
const scopeIds = [
  'router-7', 'router-35', 'router-37', 'router-45', 'router-56',
  'support-counts', 'support-boundary', 'support-soak', 'support-resources',
  'native-compatibility', 'native-ab', 'support-recovery'
]
const scopeFields = ['releaseScope', 'acceptanceScopes', 'operationMode',
  'intentionalFaults', 'historicalRequirement', 'scopeNote']
const roots: string[] = []
afterEach(() => {
  for (const root of roots.splice(0)) {
    // Only the exact fixture directory returned by mkdtempSync is removed.
    expect(root.startsWith(join(tmpdir(), 'bm-acceptance-'))).toBe(true)
    rmSync(root, { recursive: true, force: true })
  }
})
function fixture(requirements: Record<string, string>, automated?: unknown) {
  const root = mkdtempSync(join(tmpdir(), 'bm-acceptance-'))
  roots.push(root)
  const put = (file: string, body: string | Buffer) => {
    const target = join(root, file)
    mkdirSync(resolve(target, '..'), { recursive: true })
    writeFileSync(target, body)
  }
  put('scripts/check-acceptance.mjs', checker)
  put('tests/unit/proof.ts', 'export {}\n')
  put('packages/contract/current.json', '{}\n')
  const checks = ['3.6.0', '3.7.0'].flatMap(version => Array.from({ length: 7 }, (_, i) => ({
    id: `module-${version}-${i + 1}`, behaviour: 'Retained behavior', router: 'Real router check', automated: ['tests/unit/proof.ts']
  })))
  // Synthetic citation/parser rows carry actual scope metadata, not hardware proofs.
  const scopedChecks = scopeIds.map(id => {
    const row = currentAcceptance.checks.find((row: { id: string }) => row.id === id)
    expect(row).toBeDefined()
    return { id, group: row.group, requirements: { action: 'Retained scope parser fixture.' },
      automated: ['tests/unit/proof.ts'],
      ...Object.fromEntries(scopeFields.filter(key => row[key] !== undefined).map(key => [key, row[key]])) }
  })
  expect(scopedChecks).toHaveLength(12)
  const putInventory = (router: Record<string, unknown>) => put('packages/ci/acceptance.json', JSON.stringify({
    schema: 1, supportProfile: currentAcceptance.supportProfile, checks: [...checks, ...scopedChecks, router]
  }))
  const run = () => {
    const got = spawnSync(process.execPath, [join(root, 'scripts/check-acceptance.mjs')], { encoding: 'utf8', timeout: 10_000, windowsHide: true })
    return { status: got.status, output: got.stdout + got.stderr }
  }
  putInventory({ id: 'router-1', group: 'hardware', requirements: { action: 'Valid citation parser baseline.' },
    automated: ['tests/unit/proof.ts'] })
  const baseline = run()
  expect(baseline.status).toBe(0)
  expect(baseline.output).toContain('27 acceptance requirements')
  expect(baseline.output).not.toMatch(/^FAIL  /m)
  putInventory({ id: 'router-1', group: 'hardware', requirements,
    ...(automated === undefined ? {} : { automated }) })
  return () => {
    const got = run()
    // The targeted router-row negatives cannot pass because of scope/setup errors.
    expect(got.output.split(/\r?\n/).filter(line => line.startsWith('FAIL  '))
      .every(line => line.startsWith('FAIL  router-1:'))).toBe(true)
    return got
  }
}
describe('acceptance inventory references', () => {
  it('accepts real source citations with line numbers and complete JSON filenames', () => {
    const got = fixture({ action: 'Read `packages/contract/current.json:1` and `tests/unit/proof.ts:1`.' }, ['tests/unit/proof.ts'])()
    expect(got.status).toBe(0)
    expect(got.output).toContain('27 acceptance requirements')
  })
  it('rejects a missing automated probe on a router row', () => {
    const got = fixture({ action: 'Inspect the real router.' }, ['tests/unit/removed.ts'])()
    expect(got.status).toBe(1)
    expect(got.output).toContain('router-1: missing or invalid evidence tests/unit/removed.ts')
  })
  it('rejects a removed UI source cited only in prose', () => {
    const got = fixture({ action: 'Use `packages/luci-app-bm/maintenance.js:65`.' })()
    expect(got.status).toBe(1)
    expect(got.output).toContain('missing or invalid evidence packages/luci-app-bm/maintenance.js')
  })
  it('refuses an evidence directory and an escape from the repository', () => {
    const got = fixture({ action: 'Inspect state.' }, ['tests/unit', '../outside.ts'])()
    expect(got.status).toBe(1)
    expect(got.output).toContain('missing or invalid evidence tests/unit')
    expect(got.output).toContain('missing or invalid evidence ../outside.ts')
  })
  it('refuses private task history and malformed evidence lists', () => {
    const got = fixture({ action: 'Deferred to T66 in OpenWRT-Refactor-Status.md.' }, 'tests/unit/proof.ts')()
    expect(got.status).toBe(1)
    expect(got.output).toContain('private refactor history')
    expect(got.output).toContain('automated evidence must be an array')
  })
})
