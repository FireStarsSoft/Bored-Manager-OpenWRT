import { spawnSync } from 'node:child_process'
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterAll, describe, expect, it } from 'vitest'

/**
 * The teeth matrix is split over the `teeth` jobs of packages.yml, and a case
 * that no job runs looks the same on GitHub as one that passed. So the split is
 * worked out here from the real workflow, the real case files and the selection
 * code of scripts/teeth.mjs, and every case has to land in exactly one job.
 *
 * The workflow is read line by line, without a YAML parser (none is a declared
 * dependency). The reader accepts only the shape the job has today and throws
 * on anything else, so a rewrite of the job fails here instead of going unread.
 */
const root = fileURLToPath(new URL('../..', import.meta.url))
const teethDir = join(root, 'packages/ci/teeth')
const workflow = readFileSync(join(root, '.github/workflows/packages.yml'), 'utf8').replaceAll('\r\n', '\n')

const temps: string[] = []
afterAll(() => { for (const dir of temps) rmSync(dir, { recursive: true, force: true }) })

interface Row { kind: string, shard: string }

function teethJob() {
  const lines = workflow.split('\n').filter(line => line.trim() !== '' && !line.trimStart().startsWith('#'))
  const from = lines.indexOf('  teeth:')
  if (from === -1) throw new Error('packages.yml has no teeth job')
  const length = lines.slice(from + 1).findIndex(line => /^ {0,2}\S/.test(line))
  const job = lines.slice(from + 1, length === -1 ? undefined : from + 1 + length)

  const matrix = job.indexOf('      matrix:')
  const steps = job.indexOf('    steps:')
  if (matrix === -1 || steps < matrix || job[matrix + 1] !== '        include:') {
    throw new Error('the teeth matrix is not a list under include')
  }
  const rows = job.slice(matrix + 2, steps).map((line): Row => {
    const row = /^ {10}- \{ kind: (\S+), shard: (\S+) \}$/.exec(line)
    if (!row) throw new Error('not a row of the teeth matrix: ' + line)
    return { kind: row[1], shard: row[2] }
  })

  const stepLines: string[][] = []
  for (const line of job.slice(steps + 1)) {
    if (line.startsWith('      - ')) stepLines.push([])
    stepLines[stepLines.length - 1].push(line.slice(8))
  }
  const field = (step: string[], name: string) => step.find(line => line.startsWith(name + ': '))?.slice(name.length + 2)
  return { job, rows, steps: stepLines.map(step => ({ run: field(step, 'run'), if: field(step, 'if') })) }
}

const TEETH_RUN = 'node scripts/teeth.mjs --kinds ${{ matrix.kind }} --shard ${{ matrix.shard }}'

/** Every case on disk, `file.json[index]` to its probe, read without teeth.mjs. */
function casesOnDisk() {
  const cases = new Map<string, string>()
  for (const name of readdirSync(teethDir, { recursive: true, encoding: 'utf8' })) {
    if (!name.endsWith('.json')) continue
    const list = [JSON.parse(readFileSync(join(teethDir, name), 'utf8'))].flat()
    list.forEach((kase, i) => cases.set(`${name}[${i}]`, kase.probe))
  }
  return cases
}

/**
 * What teeth.mjs runs for each row, as the same ids. In a child: importing
 * teeth.mjs installs its signal handlers in the process that does it.
 */
function selected(rows: Row[]): string[][] {
  const code = `
    import { basename } from 'node:path'
    import { discoverCaseFiles, loadCasesFromFile, parseArgs, selectCases } from './scripts/teeth.mjs'
    const ids = new Map()
    for (const file of discoverCaseFiles()) loadCasesFromFile(file).forEach((kase, i) => ids.set(kase, basename(file) + '[' + i + ']'))
    const rows = JSON.parse(process.env.TEETH_ROWS)
    console.log(JSON.stringify(rows.map(({ kind, shard }) =>
      selectCases([...ids.keys()], parseArgs(['--kinds', kind, '--shard', shard])).map(kase => ids.get(kase)))))`
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', code], {
    cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, env: { ...process.env, TEETH_ROWS: JSON.stringify(rows) }
  })
  if (child.status !== 0) throw new Error(child.stderr)
  return JSON.parse(child.stdout)
}

/** The cases that belong to no job, and those that belong to more than one. */
function misplaced(rows: Row[]) {
  const times = new Map([...casesOnDisk().keys()].map(id => [id, 0]))
  for (const id of selected(rows).flat()) times.set(id, (times.get(id) ?? 0) + 1)
  const ids = [...times.keys()].sort()
  return { missing: ids.filter(id => times.get(id) === 0), repeated: ids.filter(id => times.get(id)! > 1) }
}

describe('the teeth jobs of the package workflow', () => {
  it('run every case in exactly one job', () => {
    expect(casesOnDisk().size).toBeGreaterThan(0)
    expect(misplaced(teethJob().rows)).toEqual({ missing: [], repeated: [] })
  })

  // The same count over a changed list of jobs: it has to notice.
  it('would miss the cases of a row taken out, and repeat those of a row written twice', () => {
    const { rows } = teethJob()
    const first = selected(rows)[0].sort()
    expect(misplaced(rows.slice(1))).toEqual({ missing: first, repeated: [] })
    expect(misplaced([...rows, rows[0]])).toEqual({ missing: [], repeated: first })
  })

  it('give the shards of a kind the same number of cases, give or take one', () => {
    const { rows } = teethJob()
    const counts = selected(rows).map(ids => ids.length)
    for (const kind of new Set(rows.map(row => row.kind))) {
      const own = counts.filter((_, i) => rows[i].kind === kind)
      expect(Math.max(...own) - Math.min(...own), `${kind}: ${own.join(' ')}`).toBeLessThanOrEqual(1)
    }
  })

  // A few probes take minutes a case, so no shard may get them all.
  it('share the cases of each probe between the shards of its kind', () => {
    const { rows } = teethJob()
    const probes = casesOnDisk()
    const parts = selected(rows)
    for (const kind of new Set(rows.map(row => row.kind))) {
      const own = parts.filter((_, i) => rows[i].kind === kind).map(ids => ids.map(id => probes.get(id)!))
      for (const probe of new Set(own.flat())) {
        const counts = own.map(list => list.filter(one => one === probe).length)
        expect(Math.max(...counts) - Math.min(...counts), `${probe}: ${counts.join(' ')}`).toBeLessThanOrEqual(1)
      }
    }
  })

  it('run the shard of their row, with nothing that could skip it or forgive it', () => {
    const { job, steps } = teethJob()
    expect(steps.filter(step => step.run?.includes('teeth.mjs'))).toEqual([{ run: TEETH_RUN, if: undefined }])
    expect(job.filter(line => /^ {4}if:|continue-on-error/.test(line))).toEqual([])
    expect(job).toContain('      fail-fast: false')
  })

  it('build and check ucode first wherever a ucode case runs', () => {
    const { rows, steps } = teethJob()
    const probes = casesOnDisk()
    const parts = selected(rows)
    const kinds = rows.filter((_, i) => parts[i].some(id => probes.get(id)!.endsWith('.uc'))).map(row => row.kind)
    const build = steps.findIndex(step => step.run === 'sh scripts/check-ucode.sh')
    // The condition of that step is true for exactly these rows.
    expect(new Set(kinds)).toEqual(new Set(['ucode']))
    expect(steps[build]?.if).toBe("matrix.kind == 'ucode'")
    expect(build).toBeLessThan(steps.findIndex(step => step.run === TEETH_RUN))
  })
})

describe('teeth.mjs --shard', () => {
  // teeth.mjs works on the tree it lies in, so a copy keeps its journal and its
  // lock away from this checkout.
  function shard(value: string, cases: number) {
    const dir = mkdtempSync(join(tmpdir(), 'bm-teeth-shards-'))
    temps.push(dir)
    mkdirSync(join(dir, 'scripts'))
    mkdirSync(join(dir, 'packages/ci/teeth'), { recursive: true })
    cpSync(join(root, 'scripts/teeth.mjs'), join(dir, 'scripts/teeth.mjs'))
    writeFileSync(join(dir, 'state.txt'), 'good')
    writeFileSync(join(dir, 'scripts/check-state.mjs'), [
      "import { readFileSync } from 'node:fs'",
      "if (readFileSync('state.txt', 'utf8') !== 'good') { console.log('FAIL  the state is bad'); process.exitCode = 1 }"
    ].join('\n'))
    if (cases > 0) {
      writeFileSync(join(dir, 'packages/ci/teeth/state.json'), JSON.stringify(Array.from({ length: cases }, (_, i) => ({
        label: `case ${i}`, file: 'state.txt', find: 'good', replace: 'bad', probe: 'scripts/check-state.mjs', expect: 'the state is bad'
      }))))
    }
    return spawnSync(process.execPath, ['scripts/teeth.mjs', '--kinds', 'gate', '--shard', value], { cwd: dir, encoding: 'utf8' })
  }

  it('runs its own part of the cases and no other', () => {
    const run = shard('2/2', 3)
    expect(run.stdout).toContain('ok    case 1 - ')
    expect(run.stdout).toContain('1/1 case(s) proved teeth')
    expect(run.status).toBe(0)
  })

  it.each([['3/3', 2], ['1/1', 0]])('fails when shard %s of %i case(s) has nothing to run', (value, cases) => {
    const run = shard(value, cases)
    expect(run.stderr).toContain(`--shard ${value} has nothing to run`)
    expect(run.status).toBe(2)
  })

  it.each(['0/5', '6/5', '1/0', '2', '1/5x', ''])('refuses "%s" as a shard', value => {
    const run = shard(value, 1)
    expect(run.stderr).toContain('--shard must be I/N')
    expect(run.status).toBe(2)
  })
})
