import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

/**
 * §6a's paging table, pinned against the contract files that carry it (T31).
 *
 * `bm/model/paging.uc` deliberately holds no method name and no row count:
 * `normalize(args, spec)` takes the `paging` block of a method's contract
 * entry verbatim, so the numbers live in `packages/contract/*.json` and
 * nowhere else. That is the right split and it leaves one hole - nothing
 * machine-checks that those blocks still say what the design says. The ucode
 * probe cannot close it: `packages/ci/probes/model/paging.uc` copies the seven
 * specs into itself because a probe run by `check-ucode.sh` has no reliable
 * working directory to read a repo file from. So this file closes it from the
 * node side, where the working directory is known.
 *
 * What is pinned is §6a's own sentence:
 *
 *   "a request with no `limit` key gets today's reply - `assignments`,
 *    `bindings`, `wans`, `layout` unbounded (service.uc:1228-1260,
 *    2794-2830), `waiting` 500 default / 2000 max (service.uc:264-265),
 *    `sessions` 500 cap (LuCI pppoe.js:203 sends no limit), `rules`
 *    2000 / 5000"
 *
 * A `legacy` value that moves here without the design moving is a red gate,
 * and so is a list verb that grows a `paging` block nobody wrote down.
 */

const ROOT = fileURLToPath(new URL('../..', import.meta.url))

type Paging = {
  rows: string
  default?: number
  max?: number
  legacy?: number | string
  filterFields?: string[]
  sortKeys?: string[]
}

type Method = { paging?: Paging }
type Contract = { object: string; methods: Record<string, Method> }

function contract(name: string): Contract {
  return JSON.parse(readFileSync(join(ROOT, 'packages', 'contract', `${name}.json`), 'utf8')) as Contract
}

/**
 * §6a's table at the 3.0.0 cut-over, transcribed once.
 *
 * `legacy` IS GONE FROM EVERY VERB, and that is what the cut-over is. Until
 * 3.0.0 it recorded what a request with no `limit` key got, so that LuCI 2.5.0
 * and module 3.5.0 kept their exact replies; from 3.0.0 an absent `limit` is
 * the default page like any other window (design §6a, "At 3.0.0 an absent
 * `limit` means the default page and `rules` caps at 500"). Five verbs used to
 * answer EVERY row for an absent key - `assignments`, `bindings`, `wans`,
 * `layout` and `carriers` - and each now states the window it always applied
 * to a caller that did ask, rather than omitting it.
 */
const EXPECTED: Record<string, Record<string, { default: number; max: number }>> = {
  'bm.wanbind': {
    assignments: { default: 500, max: 500 },
    bindings: { default: 500, max: 500 },
    wans: { default: 500, max: 500 },
    layout: { default: 500, max: 500 },
    options: { default: 50, max: 500 },
    waiting: { default: 500, max: 2000 },
    // R14: 2000/5000 until the cut-over. Both callers that existed before it
    // already paged at 500, so the number that changed is the one a
    // third-party caller got for sending no `limit` at all.
    rules: { default: 500, max: 500 },
    // New at apiVersion 4 (T64): the controller's own page of 50, and one
    // ring of 200 is the most a page can carry.
    events: { default: 50, max: 200 },
  },
  'bm.pppoe': {
    sessions: { default: 500, max: 500 },
    carriers: { default: 500, max: 500 },
  },
  'bm.agent': {
    devices: { default: 500, max: 500 },
    interfaces: { default: 500, max: 500 },
  },
}

describe('§6a paging table', () => {
  for (const [object, wanted] of Object.entries(EXPECTED)) {
    const doc = contract(object)

    it(`${object} declares paging on exactly the verbs §6a names`, () => {
      const found = Object.entries(doc.methods)
        .filter(([, m]) => m.paging !== undefined)
        .map(([name]) => name)
        .sort()

      expect(found).toEqual(Object.keys(wanted).sort())
    })

    for (const [method, spec] of Object.entries(wanted)) {
      it(`${object} ${method} carries no legacy value`, () => {
        const paging = doc.methods[method]?.paging
        expect(paging, `${object}.${method} has no paging block`).toBeDefined()
        expect(paging!.legacy).toBeUndefined()
      })

      it(`${object} ${method} keeps §6a's default and max`, () => {
        const paging = doc.methods[method]!.paging!
        expect(paging.default).toBe(spec.default)
        expect(paging.max).toBe(spec.max)
      })
    }
  }

  /**
   * The same claim as the loop above, written out once with a literal title.
   *
   * `scripts/check-teeth.mjs` matches a vitest case's `expect` against a test
   * TITLE by equality and cannot read one built from a template string, so a
   * looped test can carry no teeth. This is the one the teeth case plants
   * against - `packages/ci/teeth/model-findings-paging.json`, the rules legacy
   * value moved from 2000 to 500 - and it is also the first teeth case in the
   * tree that plants into a file under `packages/` from the vitest side
   * (O60(c): all 23 before it planted into `scripts/`).
   */
  it('bm.wanbind rules answers an absent limit with its default page of 500', () => {
    const paging = contract('bm.wanbind').methods.rules?.paging
    expect(paging?.legacy).toBeUndefined()
    expect(paging?.default).toBe(500)
    expect(paging?.max).toBe(500)
  })

  /**
   * The four that used to answer every row now state the window they apply.
   *
   * They omitted `default`/`max` while `legacy: 'unbounded'` stood, and the
   * omission was load-bearing then: `normalize` fell back to its own 500 for
   * both. It is not load-bearing now, and leaving it would put the one number
   * a caller is held to in a ucode constant instead of in the contract, which
   * is the file the generator, the gate and the daemon all read.
   */
  it('a verb that used to answer every row now states its window', () => {
    const doc = contract('bm.wanbind')

    for (const method of ['assignments', 'bindings', 'wans', 'layout']) {
      const paging = doc.methods[method]!.paging!
      expect(paging.legacy, method).toBeUndefined()
      expect(paging.default, method).toBe(500)
      expect(paging.max, method).toBe(500)
    }
  })

  /**
   * Every `paging` block names the reply key its rows go under, because
   * `paging.guard`'s `limitHint` is measured by weighing the reply with that
   * key emptied - a wrong or missing name costs the hint, not the refusal.
   */
  it('every paging block names its rows key, and that key is in the reply', () => {
    for (const object of ['bm.wanbind', 'bm.pppoe']) {
      const doc = contract(object)

      for (const [method, entry] of Object.entries(doc.methods)) {
        if (!entry.paging) continue
        const rows = entry.paging.rows
        expect(typeof rows, `${object}.${method}`).toBe('string')
        expect(rows.length, `${object}.${method}`).toBeGreaterThan(0)
        const reply = (entry as { reply?: Record<string, unknown> }).reply ?? {}
        expect(Object.keys(reply), `${object}.${method} rows key`).toContain(rows)
      }
    }
  })

  /**
   * `filterFields` and `sortKeys` exist twice - here, and as a `PAGE` literal
   * in the controller the method names, because a controller cannot read a
   * JSON contract at run time. Nothing compared the two until T50.
   *
   * BOTH WAYS OF DISAGREEING ARE SILENT, which is why this is a gate and not a
   * convention. `paging.normalize` ignores a `sort` key its spec does not list
   * and echoes `sort: ''` back instead of refusing, so a controller whose list
   * drifted sorts nothing and says nothing; `paging.matches` reads `row[field]`
   * and `searchable(null)` is `''`, so a `filterFields` naming a key no row
   * carries answers an EMPTY page for every filter. T42 met the first of those
   * by hand - `bm/agent/ctl/metrics.uc:712-714` records it.
   *
   * A controller with no `export const PAGE` is SKIPPED AND NAMED rather than
   * passed over in silence: bm.agent's two paged verbs hard-code their lists
   * at the call site today, so they are visibly not covered here.
   *
   * ONE FILE CAN SERVE TWO PAGED VERBS, and then one `PAGE` cannot be both
   * lists. `bm/wanbind/ctl/seats.uc` answers `assignments` and `waiting`,
   * `ctl/info.uc` answers `layout` and `wans` (T64). Such a file names each
   * literal after the export it pages - `PAGE_ASSIGNMENTS`, `PAGE_WANLIST` -
   * and this reads that name first, falling back to the bare `PAGE`; reading
   * the first `PAGE` in the file for both verbs would compare one of them
   * against the other's lists and red on a file that is right.
   */
  it('every paged controller reads the same two lists off the controller as the contract declares', () => {
    const skipped: string[] = []
    const checked: string[] = []

    for (const object of ['bm.wanbind', 'bm.pppoe', 'bm.agent']) {
      const doc = contract(object)

      for (const [method, entry] of Object.entries(doc.methods)) {
        const paging = entry.paging
        if (!paging) continue
        if (!paging.filterFields && !paging.sortKeys) continue

        const controller = (entry as { controller?: string }).controller ?? ''
        if (!controller || controller.startsWith('pending:')) {
          skipped.push(`${object}.${method} (controller ${controller || 'unset'})`)
          continue
        }

        const parts = controller.split('.')
        const exportName = parts.pop() as string
        const suffix = join(...parts) + '.uc'
        const target = ['bm-agent', 'bm-pppoe-pool', 'bm-wanbind', 'luci-app-bm']
          .map((pkg) => join(ROOT, 'packages', pkg, 'files', 'usr', 'share', 'ucode', suffix))
          .find((one) => existsSync(one))

        expect(target, `${object}.${method}: controller ${controller} names no file`).toBeTruthy()

        const src = readFileSync(target as string, 'utf8')
        const named = new RegExp(`export const PAGE_${exportName.toUpperCase()} = \\{([\\s\\S]*?)\\n\\};`).exec(src)
        const literal = named ?? /export const PAGE = \{([\s\S]*?)\n\};/.exec(src)

        if (!literal) {
          skipped.push(`${object}.${method} (${controller} has no \`export const PAGE\`)`)
          continue
        }

        const listOf = (key: string): string[] | null => {
          const m = new RegExp(`${key}:\\s*\\[([^\\]]*)\\]`).exec(literal[1])
          if (!m) return null
          return m[1]
            .split(',')
            .map((one) => one.trim())
            .filter((one) => one.length > 0)
            .map((one) => one.replace(/^'/, '').replace(/'$/, ''))
        }

        const rows = /rows:\s*'([^']*)'/.exec(literal[1])
        expect(rows?.[1], `${object}.${method} PAGE.rows`).toBe(paging.rows)

        if (paging.filterFields) {
          expect(listOf('filterFields'), `${object}.${method} filterFields`).toEqual(paging.filterFields)
        }
        if (paging.sortKeys) {
          expect(listOf('sortKeys'), `${object}.${method} sortKeys`).toEqual(paging.sortKeys)
        }

        checked.push(`${object}.${method}`)
      }
    }

    // Said out loud, both halves: a run that checked nothing and a run that
    // checked everything print the same `pass` otherwise.
    expect(checked.length, `checked: ${checked.join(', ')} | skipped: ${skipped.join(', ')}`).toBeGreaterThan(0)
  })
})
