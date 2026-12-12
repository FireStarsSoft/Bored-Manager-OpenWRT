import { execFileSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { afterAll, describe, expect, it } from 'vitest'

/**
 * One emitter per output of `scripts/gen-contract.mjs` (T03), each proven
 * against a small fixed contract rather than the real 63-method one - the real
 * contract's own shape is what `scripts/check-contract.mjs` (T04) polices, and
 * what this file is for is the *generator*: given a contract, does each
 * emitter produce the right text, does it produce the same text twice, and
 * does every format that can carry a header carry one.
 *
 * The script is run as a child process rather than imported (the idiom
 * `tests/unit/packages-bundle.test.ts` already uses for a `scripts/*.mjs`
 * tool): `.mjs` files sit outside `tsconfig.json`'s `include`, so importing
 * one from a `.ts` test would need `allowJs`, which nothing else here turns
 * on. A subprocess also happens to be the most honest test of a CLI - it is
 * exactly how `check-ucode.sh`'s recording probes and every other generator in
 * this repo are actually invoked.
 */

const ROOT = fileURLToPath(new URL('../..', import.meta.url))
const SCRIPT = join(ROOT, 'scripts', 'gen-contract.mjs')

const temps: string[] = []
function workspace(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  temps.push(dir)
  return dir
}

afterAll(() => {
  for (const dir of temps) rmSync(dir, { recursive: true, force: true })
})

function run(args: string[]): { status: number; stdout: string; stderr: string } {
  try {
    const stdout = execFileSync(process.execPath, [SCRIPT, ...args], { encoding: 'utf8' })
    return { status: 0, stdout, stderr: '' }
  } catch (error) {
    const e = error as { status: number | null; stdout: string; stderr: string }
    return { status: e.status ?? 1, stdout: e.stdout, stderr: e.stderr }
  }
}

function read(root: string, relPath: string): string {
  return readFileSync(join(root, ...relPath.split('/')), 'utf8')
}

/**
 * `bm.fixture` - one method of each shape §6a's schema distinguishes: a bare
 * read (`ping`), a paged read whose reply names both a record array and an
 * enum (`list`), a write that arms the guard (`write`), and a method the ACL
 * grants nobody (`hidden`, `access:"none"`, `ui:false`) - the D1 three-valued
 * `access` field T02 recorded that the design excerpt does not have.
 */
const FIXTURE_CONTRACT = {
  object: 'bm.fixture',
  apiVersion: 1,
  contractRev: 1,
  feature: 'bm-fixture',
  methods: {
    ping: {
      access: 'read',
      since: 1,
      ui: true,
      app: true,
      guard: 'never',
      args: {},
      reply: { ok: 'bool' },
      controller: 'pending:bm.fixture.ctl.ping.ping'
    },
    list: {
      access: 'read',
      since: 1,
      ui: true,
      app: true,
      guard: 'never',
      args: { offset: 'int', limit: 'int' },
      required: [],
      // A choice, not a key: the pair is what `emitArgsTs` has to leave optional
      // and say in prose instead (README.md "required and requiredOneOf").
      requiredOneOf: [['offset', 'limit']],
      // `declaredBefore` (T70): `offset` is exercised as a key this method
      // took before `pagingSince` itself - the same shape as the real
      // `bm.wanbind waiting`/`rules` and `bm.pppoe sessions` blocks.
      paging: { rows: 'rows', default: 50, max: 100, legacy: 'unbounded', pagingSince: 2, declaredBefore: ['offset'] },
      reply: { rows: 'Row[]', total: 'int', state: 'fixtureState' },
      controller: 'pending:bm.fixture.ctl.rows.list'
    },
    write: {
      access: 'write',
      since: 1,
      ui: true,
      app: false,
      guard: 'arm',
      guardSince: 3,
      args: { id: 'string', enabled: 'bool' },
      required: ['id'],
      requiredOneOf: [],
      reply: { ok: 'bool', row: 'Row', reason: 'string' },
      controller: 'pending:bm.fixture.ctl.rows.write',
      note: 'A note to check docs rendering.'
    },
    hidden: {
      access: 'none',
      since: 1,
      ui: false,
      app: false,
      guard: 'never',
      args: { secret: 'string' },
      required: [],
      requiredOneOf: [],
      reply: { ok: 'bool' },
      controller: 'pending:bm.fixture.ctl.hidden.run'
    },
    // `access:"none"` with `ui:true` - a combination the real contract
    // never carries (README.md "access": "none" implies ui:false", check 6),
    // but the generator's own validation does not forbid it, and
    // `emitAcl`/`emitClientTs` must both still withhold this method (T03
    // review - the old fixture's only `access:"none"` method was also
    // `ui:false`, so the ACL test's flag guard alone explained a green result
    // and this exact case went unchecked).
    ghost: {
      access: 'none',
      since: 1,
      ui: true,
      app: false,
      guard: 'never',
      args: {},
      reply: { ok: 'bool' },
      controller: 'pending:bm.fixture.ctl.ghost.run'
    },
    // T70: `reply` widened to exactly the `records` field vocabulary -
    // every form this fixture's `Row` does not already exercise through a
    // reply key (`double`, the four primitive arrays, `Name?`, `enumName|''`)
    // named directly on a method's own `reply`, one method covering all four.
    wide: {
      access: 'read',
      since: 1,
      ui: true,
      app: true,
      guard: 'never',
      args: {},
      reply: {
        rate: 'double',
        ids: 'string[]',
        counts: 'int[]',
        rates: 'double[]',
        flags: 'bool[]',
        maybeRow: 'Row?',
        kind: "fixtureState|''"
      },
      controller: 'pending:bm.fixture.ctl.wide.wide'
    }
  },
  // `records` (T70): `Row` is already referenced twice above (`list.reply.rows`
  // is `Row[]`, `write.reply.row` is `Row`) - unchanged from before T70 -
  // and now carries a real shape that exercises every form of the record
  // vocabulary in one pass: every bare primitive including `double`, a
  // nullable primitive, all four primitive arrays, a bare and an arrayed enum,
  // `enumName|''`, and a same-object record reference bare/arrayed/nullable.
  // `Detail` exists only to be that reference, and is itself referenced only
  // from `Row` - proving a record need not appear in any `reply` at all.
  records: {
    Row: {
      builtBy: ['packages/bm-fixture/model/rows.uc:10-20 pushRow()'],
      fields: {
        id: 'string',
        count: 'int',
        enabled: 'bool',
        tags: 'array',
        meta: 'object',
        rate: 'double',
        note: 'string?',
        state: 'fixtureState',
        states: 'fixtureState[]',
        kind: "fixtureState|''",
        ids: 'string[]',
        counts: 'int[]',
        rates: 'double[]',
        flags: 'bool[]',
        detail: 'Detail',
        details: 'Detail[]',
        maybeDetail: 'Detail?'
      },
      optional: ['note', 'details', 'maybeDetail'],
      note: 'Exercises every field-type form the record vocabulary carries.'
    },
    Detail: {
      builtBy: ['packages/bm-fixture/model/rows.uc:30-40 detail()'],
      fields: { label: 'string' },
      optional: []
    }
  },
  enums: { fixtureState: ['on', 'off'] }
}

const FIXTURE_ENUMS = {
  about: 'Fixture registry for the golden tests.',
  enums: {
    fixtureState: {
      members: ['on', 'off'],
      direction: 'reply',
      describes: 'bm.fixture list -> state',
      emittedBy: ['fixture:1'],
      renderedBy: ['fixture-view:1'],
      labelClasses: 'bmui.dot (ok, busy, bad, idle)',
      // One member with a label and one without, because both reach the
      // emitter: a member the view renders as a sentence, and a member no
      // view renders at all, which falls back to its own token. The
      // apostrophe is the real `bindingState.fallback` case - "out on the
      // router's own connection" - inside a single-quoted `_()`.
      labels: {
        on: { label: "on, and the router's own", class: 'ok', from: 'fixture-view:1' }
      }
    }
  }
}

/** Every emitter disabled - each test turns on only the one it is testing. */
const FIXTURE_GEN = {
  docs: false,
  ts: false,
  contractCopy: false,
  methods: false,
  acl: false,
  ui: false,
  cutover: false
}

function contractDir(overrides: { gen?: Record<string, boolean> } = {}): string {
  const dir = workspace('bm-contract-fixture-')
  writeFileSync(join(dir, 'bm.fixture.json'), JSON.stringify(FIXTURE_CONTRACT, null, '\t'))
  writeFileSync(join(dir, 'enums.json'), JSON.stringify(FIXTURE_ENUMS, null, '\t'))
  writeFileSync(join(dir, 'gen.json'), JSON.stringify({ ...FIXTURE_GEN, ...overrides.gen }, null, '\t'))
  return dir
}

/** `--only` bypasses `gen.json` for one run, which is what every test below uses. */
function generate(only: string, contractDirOverride?: string): string {
  const dir = contractDirOverride ?? contractDir()
  const out = workspace('bm-contract-out-')
  const result = run(['--contract-dir', dir, '--root', out, '--only', only, '--quiet'])
  expect(result.status).toBe(0)
  return out
}

describe('emitDocs', () => {
  it('renders a section per method with its flags, args, paging, reply and note', () => {
    const out = generate('docs')
    const md = read(out, 'packages/docs/contract/bm-fixture.md')

    expect(md.startsWith('# bm.fixture\n')).toBe(true)
    expect(md).toContain('GENERATED by scripts/gen-contract.mjs from `packages/contract/bm.fixture.json`.')
    expect(md).toContain('Edit the contract, not this file - see packages/contract/README.md.')
    expect(md).toContain('apiVersion 1 · contractRev 1 · feature `bm-fixture`')

    // A bare read: no args, one reply key, no paging section, no note.
    expect(md).toContain('## ping\n\naccess `read` · since 1 · ui `true` · app `true` · guard `never`')
    expect(md).toContain('**args**\n\n_(none)_')

    // A paged read: its own table, and the record/enum reply types spelled
    // exactly as the contract names them (Row[], fixtureState) - the docs
    // emitter is the one reader that keeps the raw contract vocabulary rather
    // than translating it into a TS or ucode type.
    expect(md).toContain('| offset | int |')
    expect(md).toContain('**paging**\n\n| key | type |\n| --- | --- |\n| rows | "rows" |')
    expect(md).toContain('| pagingSince | 2 |')
    // T70: `declaredBefore` renders like any other paging key - no special
    // case in `emitDocs`, which walks `Object.entries(method.paging)`.
    expect(md).toContain('| declaredBefore | ["offset"] |')
    expect(md).toContain('| rows | Row[] |')
    expect(md).toContain('| state | fixtureState |')

    // An arming write: guardSince rendered beside guard, and the note printed.
    expect(md).toContain('guard `arm` (guardSince 3)')
    expect(md).toContain('note: A note to check docs rendering.')

    // access:"none" still gets a section - the docs emitter is not the ACL.
    expect(md).toContain('## hidden\n\naccess `none`')

    expect(md).toContain('## enums used here')
    expect(md).toContain('`fixtureState`: `on`, `off`')

    // `records` (T70): a `### Name` section per record, in the contract
    // file's own order (Row then Detail, like `methods` this is table
    // order, not alphabetical - only the TS emitter sorts), the note, a
    // `built by:` line, and the field table with an optional key spelled
    // `key (optional)`. Each `built by:` entry is `builtByCitation`'s split
    // (T70): only the `path:lines` token in backticks, the function
    // name left as plain text after it - the whole entry in one backtick
    // span, as this generator first rendered it, is citation-SHAPED
    // to `scripts/check-docs.mjs` but never matches its anchored citation
    // regex, so it was set aside and never actually checked.
    expect(md).toContain('## records\n\n### Row')
    expect(md).toContain('### Row\n\nExercises every field-type form the record vocabulary carries.\n\nbuilt by: `packages/bm-fixture/model/rows.uc:10-20` pushRow()')
    expect(md).toContain('| note (optional) | string? |')
    expect(md).toContain('| details (optional) | Detail[] |')
    expect(md).toContain('| id | string |')
    // A literal `|` inside a table cell is a markdown column separator, not a
    // character - `enumName|''` is escaped `\|` so the table stays two columns.
    expect(md).toContain('| kind | fixtureState\\|\'\' |')
    // `records` renders before `## enums used here`, mirroring the contract's
    // own key order (methods, records, enums).
    expect(md.indexOf('## records')).toBeLessThan(md.indexOf('## enums used here'))
  })

  it('states what the handler refuses on under the args table, including the choice TypeScript cannot carry', () => {
    const out = generate('docs')
    const md = read(out, 'packages/docs/contract/bm-fixture.md')

    expect(md).toContain('**required**: `id`')
    // `ui` is rendered for every method, access:"none" included: the docs
    // are the whole file (T75 dropped `luciName`, which used to ride here).
    expect(md).toContain('## hidden\n\naccess `none` · since 1 · ui `false` · app `false`')
    expect(md).not.toContain('declared as')
    expect(md).toContain('**required, one of**: `offset` or `limit`')
    // "every key is optional" is the surprising half of this contract, so a
    // method that refuses on nothing says so rather than leaving a reader to
    // infer it from a heading that is not there.
    expect(md).toContain('_The handler refuses on no absent key: every argument is optional._')
    // …and a method with no argument at all says neither: there is nothing
    // for optionality to be about.
    expect(md).toContain('## ping\n\naccess `read`')
    expect(md.split('## ping')[1].split('---')[0]).not.toContain('every argument is optional')
  })
})

describe('emitTs — args', () => {
  it('interfaces the non-empty templates and Record<string, never> for the empty one', () => {
    const out = generate('ts')
    const ts = read(out, 'openwrt/main/agent/contract/bm-fixture.args.gen.ts')

    expect(ts).toContain('GENERATED by scripts/gen-contract.mjs from `packages/contract/bm.fixture.json` (`args`).')
    expect(ts).toContain('export type PingArgs = Record<string, never>')
    // Optional unless the handler refuses without it. At the ubus protocol
    // level every declared key is optional and the handler decides - marking
    // them all required contradicted `tune_set` and `instance_set`, which read
    // an absent key as "leave it as it is" (README.md "required and
    // requiredOneOf"). `list` requires nothing; `write` requires `id`.
    expect(ts).toContain('export interface ListArgs {\n  offset?: number\n  limit?: number\n}')
    expect(ts).toContain('export interface WriteArgs {\n  id: string\n  enabled?: boolean\n}')
    // A `requiredOneOf` choice has no TypeScript spelling, so it is said in
    // the one doc comment above the interface and nowhere else.
    expect(ts).toContain('Also refused without `offset` or `limit`')
    expect(ts).not.toContain('/** Also refused')
    // args never names a type (README.md "args" section) - every field here is
    // one of the five ubus.c:1742-1800 primitives, never an enum or a record.
    expect(ts).not.toContain('FixtureState')
    expect(ts).not.toContain(': Row')
    // "since apiVersion N" used to read as a `>=` compatibility promise an
    // additive method cannot back (adding a method moves contractRev alone,
    // README.md "What a contract file states") - the doc comment now says so
    // rather than implying the number alone is a safe gate (T03 review).
    expect(ts).toContain('present from apiVersion 1; an additive method does not move apiVersion')
  })
})

describe('emitTs — replies', () => {
  it('inlines the enum union rather than importing it', () => {
    const out = generate('ts')
    const ts = read(out, 'openwrt/main/agent/contract/bm-fixture.replies.gen.ts')

    // Enums are never imported from `./enums.gen`: each block is derived
    // fresh from the same `enums.json` entry `enums.gen.ts` reads, in the
    // same generator run, so the two copies cannot drift from one another.
    expect(ts).not.toContain("from './enums.gen'")
    expect(ts).toContain("export type FixtureState = 'on' | 'off'")
  })

  it("imports the record names a reply key uses from the object's own <slug>.records.gen file", () => {
    // `records` moved to their own kind file in T70: `agent/contract/` is
    // ONE folder (two levels deep), so this is a same-folder import -
    // `scripts/check-size.mjs`'s barrel rule only refuses a REACH past a
    // folder (`targetDir !== own`), and allows a target in the same
    // directory outright (`targetDir === own`); see
    // `tests/unit/openwrt-layer-gate.test.ts` "a folder may import its own
    // files directly" for that same rule proven against the real gate. This
    // replaces the old claim that a sibling import here was
    // something `scripts/check-size.mjs` could not yet tell from a
    // reach-past-the-folder import - it can, and always could.
    const out = generate('ts')
    const ts = read(out, 'openwrt/main/agent/contract/bm-fixture.replies.gen.ts')

    // `Row` is named directly by `list`/`write`/`wide`'s own reply keys;
    // `Detail` is referenced only from inside `Row`'s own fields (in the
    // records file), never by a reply key directly, so it has nothing to
    // import here.
    expect(ts).toContain("import type { Row } from './bm-fixture.records.gen'")
    expect(ts).not.toContain('Detail')
    // No interface declared in THIS file any more - `emitRecordsTs` owns it.
    expect(ts).not.toContain('export interface Row')
  })

  it('keeps the untyped Record<string, unknown> stub, and writes no <slug>.records.gen.ts file, for an object with no records block at all', () => {
    // The old, pre-T70 behaviour, still exercised for an object that never
    // opts into `records` - README.md "Uppercase": "nothing changes for it".
    const dir = workspace('bm-contract-fixture-norecords-')
    const contract = {
      object: 'bm.norecords',
      apiVersion: 1,
      contractRev: 1,
      feature: 'bm-norecords',
      methods: {
        list: {
          access: 'read',
          since: 1,
          ui: true,
          app: true,
          guard: 'never',
          args: {},
          reply: { widgets: 'Widget[]' },
          controller: 'pending:bm.norecords.ctl.list.list'
        }
      },
      enums: {}
    }
    writeFileSync(join(dir, 'bm.norecords.json'), JSON.stringify(contract, null, '\t'))
    writeFileSync(join(dir, 'enums.json'), JSON.stringify({ about: '', enums: {} }, null, '\t'))
    writeFileSync(join(dir, 'gen.json'), JSON.stringify(FIXTURE_GEN, null, '\t'))

    const out = generate('ts', dir)
    const ts = read(out, 'openwrt/main/agent/contract/bm-norecords.replies.gen.ts')

    expect(ts).toContain(
      '/** No structural definition at 2.5.0 (packages/contract/README.md, "Uppercase"). */\nexport type Widget = Record<string, unknown>'
    )
    expect(ts).not.toContain('export interface Widget')
    expect(ts).not.toMatch(/^import /m)
    // `emitRecordsTs` returns `null` for an object with no `records` key at
    // all - no file, so `scripts/check-contract.mjs`'s orphan check never
    // has one sitting in the tree that this run did not produce.
    expect(existsSync(join(out, 'openwrt/main/agent/contract/bm-norecords.records.gen.ts'))).toBe(false)
  })

  describe('widened to the record vocabulary', () => {
    // `wide`'s reply names every new-to-`reply` form in one method: `double`,
    // the four primitive arrays, a nullable record reference and
    // `enumName|''` - `reply` used to have its own, narrower parser and
    // refused every one of these (`method instance_check reply pool has type
    // "string[]"` was the real contract's own version of this refusal,
    // at T70). `generate()` already asserts a
    // clean exit, so a successful read here is itself proof none of them are
    // refused any more.
    it('accepts a bare "double" reply field', () => {
      const out = generate('ts')
      const ts = read(out, 'openwrt/main/agent/contract/bm-fixture.replies.gen.ts')
      expect(ts).toContain('rate?: number')
    })

    it('accepts string[]/int[]/double[]/bool[] reply fields', () => {
      const out = generate('ts')
      const ts = read(out, 'openwrt/main/agent/contract/bm-fixture.replies.gen.ts')
      expect(ts).toContain('ids?: string[]')
      expect(ts).toContain('counts?: number[]')
      expect(ts).toContain('rates?: number[]')
      expect(ts).toContain('flags?: boolean[]')
    })

    it('accepts a nullable record reference ("Name?") reply field', () => {
      const out = generate('ts')
      const ts = read(out, 'openwrt/main/agent/contract/bm-fixture.replies.gen.ts')
      expect(ts).toContain('maybeRow?: Row | null')
    })

    it('accepts an "enumName|\'\'" reply field', () => {
      const out = generate('ts')
      const ts = read(out, 'openwrt/main/agent/contract/bm-fixture.replies.gen.ts')
      expect(ts).toContain("kind?: FixtureState | ''")
    })
  })

  it('marks every reply field optional - the contract records the union of every branch\'s keys, not one branch\'s shape', () => {
    const out = generate('ts')
    const ts = read(out, 'openwrt/main/agent/contract/bm-fixture.replies.gen.ts')

    expect(ts).toContain('export interface PingReply {\n  ok?: boolean\n}')
    expect(ts).toContain('export interface ListReply {\n  rows?: Row[]\n  total?: number\n  state?: FixtureState\n}')
    expect(ts).toContain('export interface WriteReply {\n  ok?: boolean\n  row?: Row\n  reason?: string\n}')
  })

  it('renders a "?"-suffixed primitive as a nullable, still-optional field', () => {
    // The suffix the four bm.agent fields named in the T03 review need
    // (newer/verified/running/flowOffload, all `T | null` at update.uc/
    // tune.uc) - nothing in the committed contract uses it yet, so this is
    // the fixture proving the mechanism rather than the real contract.
    const dir = workspace('bm-contract-fixture-nullable-')
    const contract = {
      object: 'bm.fixture',
      apiVersion: 1,
      contractRev: 1,
      feature: 'bm-fixture',
      methods: {
        check: {
          access: 'read',
          since: 1,
          ui: true,
          app: true,
          guard: 'never',
          args: {},
          reply: { verified: 'bool?', detail: 'string?' },
          controller: 'pending:bm.fixture.ctl.check.check'
        }
      },
      enums: {}
    }
    writeFileSync(join(dir, 'bm.fixture.json'), JSON.stringify(contract, null, '\t'))
    writeFileSync(join(dir, 'enums.json'), JSON.stringify({ about: '', enums: {} }, null, '\t'))
    writeFileSync(join(dir, 'gen.json'), JSON.stringify(FIXTURE_GEN, null, '\t'))

    const out = generate('ts', dir)
    const ts = read(out, 'openwrt/main/agent/contract/bm-fixture.replies.gen.ts')

    expect(ts).toContain('export interface CheckReply {\n  verified?: boolean | null\n  detail?: string | null\n}')
  })
})

describe('emitTs — records (records\' own kind file)', () => {
  it('declares a real interface for every record the object defines, alphabetical, after the inlined enums', () => {
    // `records` (T70): `bm.fixture` carries `Row`/`Detail`, so both get a
    // real `export interface` here instead of the old untyped stub - see
    // `emitTs — replies`'s stub test for an object that still gets it.
    // Since T70 these interfaces live in their own `<slug>.records.gen.ts`
    // file, not inside `<slug>.replies.gen.ts` - `scripts/check-size.mjs`
    // caps every `*.gen.ts` at 600 lines with no allowlist, and
    // `bm-wanbind.replies.gen.ts` was already 649 at 19 records before the
    // real contract's 39.
    const out = generate('ts')
    const ts = read(out, 'openwrt/main/agent/contract/bm-fixture.records.gen.ts')

    expect(ts).toContain('GENERATED by scripts/gen-contract.mjs from `packages/contract/bm.fixture.json` (`records`).')
    // No untyped stub anywhere - `meta: Record<string, unknown>` below is the
    // legitimate TS spelling of the record's own `"object"` field, not a
    // stand-in for a record this file could not define.
    expect(ts).not.toContain('No structural definition at 2.5.0')
    expect(ts).toContain(
      "/** Exercises every field-type form the record vocabulary carries. Built by: `packages/bm-fixture/model/rows.uc:10-20` pushRow(). */\n" +
        'export interface Row {\n' +
        '  id: string\n' +
        '  count: number\n' +
        '  enabled: boolean\n' +
        '  tags: unknown[]\n' +
        '  meta: Record<string, unknown>\n' +
        '  rate: number\n' +
        '  note?: string | null\n' +
        '  state: FixtureState\n' +
        '  states: FixtureState[]\n' +
        "  kind: FixtureState | ''\n" +
        '  ids: string[]\n' +
        '  counts: number[]\n' +
        '  rates: number[]\n' +
        '  flags: boolean[]\n' +
        '  detail: Detail\n' +
        '  details?: Detail[]\n' +
        '  maybeDetail?: Detail | null\n' +
        '}'
    )
    expect(ts).toContain(
      '/** Built by: `packages/bm-fixture/model/rows.uc:30-40` detail(). */\nexport interface Detail {\n  label: string\n}'
    )
    // `Detail` before `Row`: alphabetical, not reply-reference order.
    expect(ts.indexOf('export interface Detail')).toBeLessThan(ts.indexOf('export interface Row'))
    // Both after the enum union this file inlines for itself.
    const enumAt = ts.indexOf("export type FixtureState = 'on' | 'off'")
    const detailAt = ts.indexOf('export interface Detail')
    expect(enumAt).toBeLessThan(detailAt)
  })

  it("stays inside check-size.mjs's 600-line cap alongside the other two kinds", () => {
    const out = generate('ts')
    const lines = read(out, 'openwrt/main/agent/contract/bm-fixture.records.gen.ts').split('\n').length
    expect(lines).toBeLessThanOrEqual(600)
  })
})

describe('emitTs — enums and the *_API constants', () => {
  it('emits a union type and a members array per registry enum', () => {
    const out = generate('ts')
    const ts = read(out, 'openwrt/main/agent/contract/enums.gen.ts')

    expect(ts).toContain("export type FixtureState = 'on' | 'off'")
    expect(ts).toContain("export const FIXTURE_STATE_MEMBERS: FixtureState[] = ['on', 'off']")
  })

  it('emits both floors independently - paging from pagingSince, guard from guardSince, neither preferred over the other', () => {
    // `write`'s guardSince is 3; `list`'s pagingSince is 2 - T70 made these
    // two independent constants rather than one name chosen over the other
    // (packages/contract/README.md "guard and guardSince"), so both must
    // appear, each with its own source value.
    const out = generate('ts')
    const ts = read(out, 'openwrt/main/agent/contract/enums.gen.ts')

    expect(ts).toContain('export const FIXTURE_PAGING_API = 2')
    expect(ts).toContain('export const FIXTURE_GUARD_API = 3')
  })

  it('omits a constant, with a comment naming which field is missing, for whichever floor an object carries neither method of', () => {
    const dir = workspace('bm-contract-fixture-plain-')
    const plain = {
      object: 'bm.plain',
      apiVersion: 1,
      contractRev: 1,
      feature: 'bm-plain',
      methods: {
        read_only: {
          access: 'read',
          since: 1,
          ui: true,
          app: true,
          guard: 'never',
          args: {},
          reply: { ok: 'bool' },
          controller: 'pending:bm.plain.ctl.info.info'
        }
      },
      enums: {}
    }
    writeFileSync(join(dir, 'bm.plain.json'), JSON.stringify(plain, null, '\t'))
    writeFileSync(join(dir, 'enums.json'), JSON.stringify({ about: '', enums: {} }, null, '\t'))
    writeFileSync(join(dir, 'gen.json'), JSON.stringify(FIXTURE_GEN, null, '\t'))

    const out = generate('ts', dir)
    const ts = read(out, 'openwrt/main/agent/contract/enums.gen.ts')

    expect(ts).not.toMatch(/export const PLAIN_/)
    expect(ts).toContain('// PLAIN_PAGING_API not emitted: bm.plain carries no paging.pagingSince.')
    expect(ts).toContain('// PLAIN_GUARD_API not emitted: bm.plain carries no guardSince.')

    // And a method-less "enums used here" gap: the docs emitter must not
    // print an empty section for an object whose own `enums` block is `{}`.
    const docsOut = generate('docs', dir)
    const md = read(docsOut, 'packages/docs/contract/bm-plain.md')
    expect(md).not.toContain('## enums used here')
  })

  it('every generated .gen.ts file stays inside check-size.mjs\'s 600-line cap', () => {
    const out = generate('ts')
    for (const relPath of [
      'bm-fixture.args.gen.ts',
      'bm-fixture.records.gen.ts',
      'bm-fixture.replies.gen.ts',
      'enums.gen.ts'
    ]) {
      const lines = read(out, `openwrt/main/agent/contract/${relPath}`).split('\n').length
      expect(lines).toBeLessThanOrEqual(600)
    }
  })
})

describe('emitContractCopy', () => {
  it('copies the whole object under an added "about" header field, valid JSON, nothing dropped', () => {
    const out = generate('contractCopy')
    const path = 'packages/bm-agent/files/usr/share/bm/contract/bm.fixture.json'
    const copy = JSON.parse(read(out, path)) as Record<string, unknown>

    expect(copy.about).toContain('GENERATED by scripts/gen-contract.mjs from packages/contract/bm.fixture.json')
    expect(copy.object).toBe('bm.fixture')
    expect(copy.apiVersion).toBe(1)
    expect(copy.methods).toEqual(FIXTURE_CONTRACT.methods)
    // "about" is the header; every field of the source object is still there.
    expect(Object.keys(copy)).toEqual(['about', ...Object.keys(FIXTURE_CONTRACT)])
  })
})

describe('emitMethodsUc', () => {
  it('is a pure data table: no imports, a dot-free basename, ubus_rpc_session on every method', () => {
    const out = generate('methods')
    const path = 'packages/bm-fixture/files/usr/share/ucode/bm/fixture/view/methods_gen.uc'
    const uc = read(out, path)

    expect(path.split('/').pop()).toBe('methods_gen.uc')
    expect(/^[a-z0-9_]+\.uc$/.test(path.split('/').pop() as string)).toBe(true)
    expect(uc).not.toContain('import ')
    expect(uc).not.toContain('require(')
    expect(uc.trimEnd().endsWith('};')).toBe(true)

    // Every one of the six methods - including `hidden` and `ghost`, whose
    // access:"none" keeps them out of the ACL but not off the bus (§1.3: the
    // daemon still publishes them) - carries ubus_rpc_session and the access
    // it actually has.
    for (const [name, access] of [
      ['ping', 'read'],
      ['list', 'read'],
      ['write', 'write'],
      ['hidden', 'none'],
      ['ghost', 'none'],
      ['wide', 'read']
    ]) {
      expect(uc).toContain(`\t${name}: {`)
      expect(uc).toContain(`access: '${access}'`)
    }
    expect((uc.match(/ubus_rpc_session: ''/g) ?? []).length).toBe(6)

    // The paged method carries its paging block; the rest do not.
    expect(uc).toContain("paging: {\n\t\t\trows: 'rows',")
    expect(uc.split('paging:').length - 1).toBe(1)
  })
})

describe('emitAcl', () => {
  it('grants only ui:true methods, splits them by access, grants no uci and never grants access:"none"', () => {
    const out = generate('acl')
    const acl = JSON.parse(read(out, 'packages/bm-ui/files/usr/share/rpcd/acl.d/bm-ui.json')) as Record<
      string,
      { description: string; read: { ubus: Record<string, string[]> }; write: { ubus: Record<string, string[]> } }
    >

    // One group, the package's own: rpcd hands out every group in the file.
    expect(Object.keys(acl)).toEqual(['bm-ui'])
    const grants = acl['bm-ui']
    expect(grants.read.ubus['bm.fixture']).toEqual(['ping', 'list', 'wide'])
    expect(grants.write.ubus['bm.fixture']).toEqual(['write'])
    // T75 (design §6b): the router UI never reads a uci file itself, so the
    // `uci` bucket the LuCI-era file carried is gone from the generated one.
    expect(grants.read).not.toHaveProperty('uci')
    // `hidden` (access:"none", ui:false) and `ghost` (access:"none", ui:true)
    // must both reach neither bucket - D1 (Decisions.md). `ghost` is the case
    // the flag alone cannot explain (T03 review).
    expect(JSON.stringify(grants)).not.toContain('hidden')
    expect(JSON.stringify(grants)).not.toContain('ghost')
  })

  it('the committed ACL is exactly what the emitter writes from the real contract, and grants exactly the ui:true methods', () => {
    // `emitAcl` writes this file from `packages/contract/*.json` and
    // `scripts/check-contract.mjs` check 1 regenerates it on every gate run.
    // This is the emitter's golden case on the real contract: the committed
    // file really is what the real contract produces, byte for byte, and its
    // grant set is the contract's `ui:true` set, each from its own bucket.
    const out = workspace('bm-contract-acl-real-')
    const result = run(['--root', out, '--force', 'acl', '--quiet'])
    expect(result.status).toBe(0)

    const relPath = 'packages/bm-ui/files/usr/share/rpcd/acl.d/bm-ui.json'
    const generated = read(out, relPath)
    const real = readFileSync(join(ROOT, ...relPath.split('/')), 'utf8')
    expect(generated).toBe(real)

    const doc = JSON.parse(real) as Record<
      string,
      { description: string; read: { ubus: Record<string, string[]> }; write: { ubus: Record<string, string[]> } }
    >
    const granted = new Set<string>()
    for (const side of ['read', 'write'] as const) {
      for (const [object, methods] of Object.entries(doc['bm-ui'][side].ubus)) {
        for (const method of methods) granted.add(`${side} ${object} ${method}`)
      }
    }

    const expected = new Set<string>()
    for (const file of ['bm.agent', 'bm.wanbind', 'bm.pppoe', 'bm.status']) {
      const contract = JSON.parse(readFileSync(join(ROOT, 'packages', 'contract', `${file}.json`), 'utf8')) as {
        methods: Record<string, { ui: boolean; access: string }>
      }
      for (const [name, method] of Object.entries(contract.methods)) {
        if (method.ui && method.access !== 'none') expected.add(`${method.access} ${file} ${name}`)
      }
    }
    expect([...granted].sort()).toEqual([...expected].sort())

    // `description` is the package's own prose (`ACL_DESCRIPTION` in
    // gen-contract.mjs), not derived from any contract field.
    expect(doc['bm-ui'].description).toContain("the router's root password")
  })
})

describe('emitClientTs', () => {
  it('writes one typed function per ui:true, access-bearing method - args optional only when nothing is required', () => {
    const out = generate('ui')
    const src = read(out, 'packages/bm-ui/src/api/client.gen.ts')

    expect(src).toContain("import { call } from './ubus'")
    expect(src).toContain("import type * as FixtureArgs from '@contract/bm-fixture.args.gen'")
    expect(src).toContain("import type * as FixtureReplies from '@contract/bm-fixture.replies.gen'")
    expect(src).toContain('export const fixture = {')
    expect(src).toContain('  ping: (args: FixtureArgs.PingArgs = {}): Promise<FixtureReplies.PingReply> =>')
    expect(src).toContain("    call<FixtureReplies.PingReply>('bm.fixture', 'ping', args)")
    // `write` requires `id` and `list` requires one of `offset`/`limit`: a
    // default of `{}` would let a page call either with nothing at all.
    expect(src).toContain('  write: (args: FixtureArgs.WriteArgs): Promise<FixtureReplies.WriteReply> =>')
    expect(src).toContain('  list: (args: FixtureArgs.ListArgs): Promise<FixtureReplies.ListReply> =>')
    // `hidden` is ui:false; `ghost` is ui:true but access:"none" - the ACL
    // withholds it, and the client must reach the same answer on its own.
    expect(src).not.toMatch(/\bhidden\b/)
    expect(src).not.toMatch(/\bghost\b/)
  })

  it('carries ARGS, PAGING, GUARD and SINCE for the ui:true methods only', () => {
    const out = generate('ui')
    const src = read(out, 'packages/bm-ui/src/api/client.gen.ts')

    expect(src).toContain("    write: { args: { id: 'string', enabled: 'bool' }, required: ['id'], requiredOneOf: [] }")
    expect(src).toContain("    list: { args: { offset: 'int', limit: 'int' }, required: [], requiredOneOf: [['offset', 'limit']] }")
    expect(src).toContain(
      "export const PAGING = {\n  'bm.fixture': {\n    list: { rows: 'rows', default: 50, max: 100, legacy: 'unbounded', pagingSince: 2, declaredBefore: ['offset'] }\n  }\n} as const"
    )
    expect(src).toContain("export const GUARD = {\n  'bm.fixture': {\n    write: 3\n  }\n} as const")
    expect(src).toContain("export const SINCE = {\n  'bm.fixture': {\n    ping: 1,\n    list: 1,\n    write: 1,\n    wide: 1\n  }\n} as const")
  })

  it('type-checks against the args/replies files emitTs writes, through the @contract alias', () => {
    // The strongest reading of "one copy of every type": compile the client
    // with the module-side files it imports, the way tsconfig.ui.json does.
    const out = generate('ts,ui')
    writeFileSync(
      join(out, 'packages', 'bm-ui', 'src', 'api', 'ubus.ts'),
      'export function call<R>(object: string, method: string, args: object): Promise<R> {\n  return Promise.resolve({ object, method, args } as unknown as R)\n}\n'
    )
    writeFileSync(
      join(out, 'packages', 'bm-ui', 'src', 'i18n', 't.ts'),
      'export function N_(key: string): string {\n  return key\n}\nexport function t(key: string): string {\n  return key\n}\n'
    )
    const program = ts.createProgram(
      [join(out, 'packages', 'bm-ui', 'src', 'api', 'client.gen.ts'), join(out, 'packages', 'bm-ui', 'src', 'i18n', 'vocab.gen.ts')],
      {
        strict: true,
        noEmit: true,
        noUnusedLocals: true,
        target: ts.ScriptTarget.ES2022,
        module: ts.ModuleKind.ESNext,
        moduleResolution: ts.ModuleResolutionKind.Bundler,
        lib: ['lib.es2022.d.ts'],
        types: [],
        paths: { '@contract/*': [join(out, 'openwrt', 'main', 'agent', 'contract', '*')] }
      }
    )
    const diagnostics = ts.getPreEmitDiagnostics(program).map((d) => ts.flattenDiagnosticMessageText(d.messageText, '\n'))
    expect(diagnostics).toEqual([])
  })

  it('names every function camelCase(method) - there is no override field any more', () => {
    const dir = workspace('bm-contract-fixture-names-')
    const contract = {
      object: 'bm.fixture',
      apiVersion: 1,
      contractRev: 1,
      feature: 'bm-fixture',
      methods: {
        config_list: { access: 'read', since: 1, ui: true, app: true, guard: 'never', args: {}, reply: { ok: 'bool' }, controller: 'pending:bm.fixture.ctl.a.b' }
      },
      enums: {}
    }
    writeFileSync(join(dir, 'bm.fixture.json'), JSON.stringify(contract, null, '\t'))
    writeFileSync(join(dir, 'enums.json'), JSON.stringify({ about: '', enums: {} }, null, '\t'))
    writeFileSync(join(dir, 'gen.json'), JSON.stringify(FIXTURE_GEN, null, '\t'))

    const src = read(generate('ui', dir), 'packages/bm-ui/src/api/client.gen.ts')
    expect(src).toContain('  configList: (args: FixtureArgs.ConfigListArgs = {}): Promise<FixtureReplies.ConfigListReply> =>')
    expect(src).toContain("call<FixtureReplies.ConfigListReply>('bm.fixture', 'config_list', args)")
  })

  it('an object with no ui:true method is an empty namespace that imports no types', () => {
    const dir = workspace('bm-contract-fixture-empty-')
    const contract = {
      object: 'bm.fixture',
      apiVersion: 2,
      contractRev: 5,
      feature: 'bm-fixture',
      methods: {
        ping: { access: 'read', since: 1, ui: false, app: true, guard: 'never', args: {}, reply: { ok: 'bool' }, controller: 'pending:bm.fixture.ctl.a.b' }
      },
      enums: {}
    }
    writeFileSync(join(dir, 'bm.fixture.json'), JSON.stringify(contract, null, '\t'))
    writeFileSync(join(dir, 'enums.json'), JSON.stringify({ about: '', enums: {} }, null, '\t'))
    writeFileSync(join(dir, 'gen.json'), JSON.stringify(FIXTURE_GEN, null, '\t'))

    const src = read(generate('ui', dir), 'packages/bm-ui/src/api/client.gen.ts')
    expect(src).toContain('/** `bm.fixture` - apiVersion 2, contractRev 5; no `ui:true` method yet. */\nexport const fixture = {} as const')
    expect(src).not.toContain('import type')
    expect(src).toContain('export const ARGS = {} as const')
    expect(src).toContain('export const SINCE = {} as const')
  })

  it('SINCE against the real contract: every ui:true method with its own since, and nothing else', () => {
    // Against the REAL contract, executed rather than pattern-matched: the
    // file is transpiled and run with `./ubus` stubbed, and the table read
    // straight off the module.
    const out = workspace('bm-contract-since-real-')
    expect(run(['--root', out, '--force', 'ui', '--quiet']).status).toBe(0)
    const src = read(out, 'packages/bm-ui/src/api/client.gen.ts')
    const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText
    const exports: Record<string, unknown> = {}
    new Function('require', 'exports', js)((name: string) => (name === './ubus' ? { call: () => null } : {}), exports)
    const since = exports.SINCE as Record<string, Record<string, number>>

    for (const file of ['bm.agent', 'bm.wanbind', 'bm.pppoe', 'bm.status']) {
      const contract = JSON.parse(readFileSync(join(ROOT, 'packages', 'contract', `${file}.json`), 'utf8')) as {
        methods: Record<string, { ui: boolean; access: string; since: number }>
      }
      for (const [name, method] of Object.entries(contract.methods)) {
        if (method.ui && method.access !== 'none') expect(since[file]?.[name]).toBe(method.since)
        else expect(since[file]?.[name]).toBeUndefined()
      }
    }
  })
})

describe('emitVocabTs', () => {
  it('marks each labelled member with N_() and leaves an unlabelled one to read as its token', () => {
    const out = generate('ui')
    const src = read(out, 'packages/bm-ui/src/i18n/vocab.gen.ts')

    expect(src).toContain("import { N_, t } from './t'")
    // The label is the catalogue key; the apostrophe of the real
    // `bindingState.fallback` case is escaped for the single-quoted literal.
    // `off` has no label and is left out: `label()` answers its token.
    expect(src).toContain("  fixtureState: {\n    on: N_('on, and the router\\'s own')\n  }")
    expect(src).not.toMatch(/\boff\b/)
    expect(src).toContain('export function label(enumName: LabelledEnum, member: string): string {')
    // The severity class is not emitted: the design system maps a state to a
    // token (design-tokens.json), and a class read off enums.json would be a second
    // vocabulary for the same idea.
    expect(src).not.toContain('bmui')
    expect(src).not.toContain("'ok'")
  })

  it('carries exactly one N_( per labelled member - nothing else in the file spells the marker', () => {
    // scripts/check-ui.mjs collects every N_('...') literal as a catalogue key;
    // a stray `N_(` in a comment would not be a key, but a stray call would.
    const out = generate('ui')
    const src = read(out, 'packages/bm-ui/src/i18n/vocab.gen.ts')
    const labelled = Object.values(FIXTURE_ENUMS.enums).reduce((n, entry) => n + Object.keys(entry.labels ?? {}).length, 0)
    expect((src.match(/N_\(/g) ?? []).length).toBe(labelled)
  })

  it('label() translates at render time and falls back to the token', () => {
    const out = generate('ui')
    const src = read(out, 'packages/bm-ui/src/i18n/vocab.gen.ts')
    const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText
    const exports: Record<string, unknown> = {}
    const fakeT = { N_: (key: string) => key, t: (key: string) => `vi:${key}` }
    new Function('require', 'exports', js)((name: string) => (name === './t' ? fakeT : {}), exports)
    const label = exports.label as (enumName: string, member: string) => string

    expect(label('fixtureState', 'on')).toBe("vi:on, and the router's own")
    expect(label('fixtureState', 'off')).toBe('off')
  })
})


describe('every generated file names itself as generated, JSON with a real external reader excepted', () => {
  it('docs, ts, ucode and the router UI\'s ts all carry the header; only the rpcd ACL cannot', () => {
    const out = generate('docs,ts,contractCopy,methods,acl,ui')
    const needle = 'GENERATED by scripts/gen-contract.mjs'

    expect(read(out, 'packages/docs/contract/bm-fixture.md')).toContain(needle)
    expect(read(out, 'openwrt/main/agent/contract/bm-fixture.args.gen.ts')).toContain(needle)
    expect(read(out, 'openwrt/main/agent/contract/enums.gen.ts')).toContain(needle)
    expect(read(out, 'packages/bm-fixture/files/usr/share/ucode/bm/fixture/view/methods_gen.uc')).toContain(needle)
    expect(read(out, 'packages/bm-ui/src/api/client.gen.ts')).toContain(needle)
    expect(read(out, 'packages/bm-ui/src/i18n/vocab.gen.ts')).toContain(needle)
    expect(
      JSON.parse(read(out, 'packages/bm-agent/files/usr/share/bm/contract/bm.fixture.json')).about
    ).toContain('GENERATED by scripts/gen-contract.mjs')

    // JSON cannot carry a comment (packages/contract/README.md "JSON has no
    // comments") and the ACL has a real external reader (rpcd) this task must
    // reproduce byte-for-byte - see the emitAcl describe block above. An
    // embedded header there would be a field rpcd was never asked to expect.
    const acl = read(out, 'packages/bm-ui/files/usr/share/rpcd/acl.d/bm-ui.json')
    expect(acl).not.toContain('GENERATED')
  })
})

describe('determinism', () => {
  it('produces byte-identical output across two separate runs of every emitter', () => {
    const dir = contractDir()
    const outA = workspace('bm-contract-det-a-')
    const outB = workspace('bm-contract-det-b-')
    const only = 'docs,ts,contractCopy,methods,acl,ui'

    expect(run(['--contract-dir', dir, '--root', outA, '--only', only, '--quiet']).status).toBe(0)
    expect(run(['--contract-dir', dir, '--root', outB, '--only', only, '--quiet']).status).toBe(0)

    for (const relPath of [
      'packages/docs/contract/bm-fixture.md',
      'openwrt/main/agent/contract/bm-fixture.args.gen.ts',
      'openwrt/main/agent/contract/bm-fixture.records.gen.ts',
      'openwrt/main/agent/contract/bm-fixture.replies.gen.ts',
      'openwrt/main/agent/contract/enums.gen.ts',
      'packages/bm-agent/files/usr/share/bm/contract/bm.fixture.json',
      'packages/bm-fixture/files/usr/share/ucode/bm/fixture/view/methods_gen.uc',
      'packages/bm-ui/files/usr/share/rpcd/acl.d/bm-ui.json',
      'packages/bm-ui/src/api/client.gen.ts',
      'packages/bm-ui/src/i18n/vocab.gen.ts'
    ]) {
      expect(read(outA, relPath)).toBe(read(outB, relPath))
    }
  })

  it('writes LF only, no trailing whitespace, one trailing newline', () => {
    const out = generate('docs,ts,contractCopy,methods,acl,ui')
    for (const relPath of [
      'packages/docs/contract/bm-fixture.md',
      'openwrt/main/agent/contract/bm-fixture.records.gen.ts',
      'openwrt/main/agent/contract/enums.gen.ts',
      'packages/bm-fixture/files/usr/share/ucode/bm/fixture/view/methods_gen.uc',
      'packages/bm-ui/files/usr/share/rpcd/acl.d/bm-ui.json',
      'packages/bm-ui/src/api/client.gen.ts',
      'packages/bm-ui/src/i18n/vocab.gen.ts'
    ]) {
      const content = read(out, relPath)
      expect(content).not.toContain('\r')
      expect(content.endsWith('\n') && !content.endsWith('\n\n')).toBe(true)
      for (const line of content.split('\n')) expect(line).not.toMatch(/[ \t]$/)
    }
  })
})

describe('--out redirects every write off the real tree', () => {
  it('leaves nothing behind under the repo root for a run outside it', () => {
    const out = generate('docs,ts,contractCopy,methods,acl,ui')
    expect(out.startsWith(ROOT)).toBe(false)
    expect(existsSync(join(ROOT, 'packages', 'bm-fixture'))).toBe(false)
  })
})

describe('--i18n', () => {
  it('is refused as an unknown argument - the catalogue is JSON since T75, and nothing here runs gettext', () => {
    // The router UI's sentences are keys of packages/bm-ui/src/i18n/vi.json,
    // gated by scripts/check-ui.mjs on plain Node (D438). The mode that shelled
    // out to luci-src/build/i18n-*.pl went with the LuCI views; a caller still
    // asking for it is told so rather than getting a silent no-op.
    const result = run(['--i18n'])

    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('unknown argument --i18n')
  })
})

describe('an unknown --outputs value', () => {
  it('rejects an unrecognised argument rather than silently ignoring it', () => {
    const result = run(['--not-a-real-flag'])
    expect(result.status).not.toBe(0)
  })
})

describe('an unknown --only/--force emitter name', () => {
  it('rejects --only naming an emitter that does not exist, rather than writing nothing and exiting 0', () => {
    // Before this fix: `--only ACL` (or any typo) wrote zero files and still
    // printed `ok`, exit 0 - a tool driven entirely by name had no name
    // validation (T03 review).
    const out = workspace('bm-contract-badonly-')
    const result = run(['--root', out, '--only', 'bogus', '--quiet'])
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('unknown emitter')
    expect(result.stderr).toContain('bogus')
  })

  it('rejects --force naming an emitter that does not exist, rather than silently no-op adding it', () => {
    const out = workspace('bm-contract-badforce-')
    const result = run(['--root', out, '--force', 'bogus', '--quiet'])
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('unknown emitter')
    expect(result.stderr).toContain('bogus')
  })
})

describe('a contract naming a type nothing downstream can render', () => {
  it('refuses the whole run on a bad arg type, before any file is written', () => {
    // `emitMethodsUc`'s `ucTemplateLiteral` used to write the JS token
    // `undefined` straight into a router-installed .uc file for exactly this
    // input, and the generator still exited 0 (T03 review).
    const dir = workspace('bm-contract-fixture-badarg-')
    const contract = {
      object: 'bm.badtype',
      apiVersion: 1,
      contractRev: 1,
      feature: 'bm-badtype',
      methods: {
        x: {
          access: 'read',
          since: 1,
          ui: true,
          app: true,
          guard: 'never',
          args: { n: 'strng' },
          reply: { ok: 'bool' },
          controller: 'pending:bm.badtype.ctl.x.x'
        }
      },
      enums: {}
    }
    writeFileSync(join(dir, 'bm.badtype.json'), JSON.stringify(contract, null, '\t'))
    writeFileSync(join(dir, 'enums.json'), JSON.stringify({ about: '', enums: {} }, null, '\t'))
    writeFileSync(join(dir, 'gen.json'), JSON.stringify(FIXTURE_GEN, null, '\t'))

    const out = workspace('bm-contract-badarg-out-')
    const result = run(['--contract-dir', dir, '--root', out, '--only', 'methods', '--quiet'])

    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('packages/contract/bm.badtype.json')
    expect(result.stderr).toContain('arg n has type "strng"')
    expect(existsSync(join(out, 'packages'))).toBe(false)
  })

  it('refuses the whole run on a bad reply type', () => {
    const dir = workspace('bm-contract-fixture-badreply-')
    const contract = {
      object: 'bm.badtype',
      apiVersion: 1,
      contractRev: 1,
      feature: 'bm-badtype',
      methods: {
        x: {
          access: 'read',
          since: 1,
          ui: true,
          app: true,
          guard: 'never',
          args: {},
          reply: { state: 'notARealEnum' },
          controller: 'pending:bm.badtype.ctl.x.x'
        }
      },
      enums: {}
    }
    writeFileSync(join(dir, 'bm.badtype.json'), JSON.stringify(contract, null, '\t'))
    writeFileSync(join(dir, 'enums.json'), JSON.stringify({ about: '', enums: {} }, null, '\t'))
    writeFileSync(join(dir, 'gen.json'), JSON.stringify(FIXTURE_GEN, null, '\t'))

    const out = workspace('bm-contract-badreply-out-')
    const result = run(['--contract-dir', dir, '--root', out, '--only', 'docs', '--quiet'])

    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('reply state has type "notARealEnum"')
    expect(existsSync(join(out, 'packages'))).toBe(false)
  })
})

describe('a contract whose required/ui/labels name something that is not there', () => {
  function badContract(dir: string, method: Record<string, unknown>, enums = { about: '', enums: {} }) {
    const contract = {
      object: 'bm.badreq',
      apiVersion: 1,
      contractRev: 1,
      feature: 'bm-badreq',
      methods: { x: { access: 'read', since: 1, ui: true, app: true, guard: 'never', reply: { ok: 'bool' }, controller: 'pending:bm.badreq.ctl.x.x', ...method } },
      enums: {}
    }
    writeFileSync(join(dir, 'bm.badreq.json'), JSON.stringify(contract, null, '\t'))
    writeFileSync(join(dir, 'enums.json'), JSON.stringify(enums, null, '\t'))
    writeFileSync(join(dir, 'gen.json'), JSON.stringify(FIXTURE_GEN, null, '\t'))
  }

  it('refuses a `required` key that is not in that method\'s args', () => {
    // Silent otherwise: the emitted interface would stay all-optional and the
    // contract would read as though the requirement had been checked.
    const dir = workspace('bm-contract-fixture-badreq-')
    badContract(dir, { args: { id: 'string' }, required: ['di'], requiredOneOf: [] })

    const out = workspace('bm-contract-badreq-out-')
    const result = run(['--contract-dir', dir, '--root', out, '--only', 'ts', '--quiet'])

    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('method x requires "di", which is not one of its args')
    expect(existsSync(join(out, 'openwrt'))).toBe(false)
  })

  it('refuses a `requiredOneOf` group naming a key that is not in that method\'s args', () => {
    const dir = workspace('bm-contract-fixture-badoneof-')
    badContract(dir, { args: { ip: 'string', mac: 'string' }, required: [], requiredOneOf: [['ip', 'nac']] })

    const out = workspace('bm-contract-badoneof-out-')
    const result = run(['--contract-dir', dir, '--root', out, '--only', 'docs', '--quiet'])

    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('method x requiredOneOf names "nac", which is not one of its args')
    expect(existsSync(join(out, 'packages'))).toBe(false)
  })

  it('refuses a `requiredOneOf` group of fewer than two keys - a choice of one is a `required`', () => {
    const dir = workspace('bm-contract-fixture-oneofone-')
    badContract(dir, { args: { ip: 'string' }, required: [], requiredOneOf: [['ip']] })

    const out = workspace('bm-contract-oneofone-out-')
    const result = run(['--contract-dir', dir, '--root', out, '--only', 'docs', '--quiet'])

    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('requiredOneOf entries are arrays of at least two arg names')
  })

  it('refuses two methods deriving one client function name - the second would overwrite the first', () => {
    const dir = workspace('bm-contract-fixture-dupname-')
    const contract = {
      object: 'bm.dup',
      apiVersion: 1,
      contractRev: 1,
      feature: 'bm-dup',
      methods: {
        foo_bar: { access: 'read', since: 1, ui: true, app: true, guard: 'never', args: {}, required: [], requiredOneOf: [], reply: { ok: 'bool' }, controller: 'pending:bm.dup.ctl.a.one' },
        foo__bar: { access: 'read', since: 1, ui: true, app: true, guard: 'never', args: {}, required: [], requiredOneOf: [], reply: { ok: 'bool' }, controller: 'pending:bm.dup.ctl.a.two' }
      },
      enums: {}
    }
    writeFileSync(join(dir, 'bm.dup.json'), JSON.stringify(contract, null, '\t'))
    writeFileSync(join(dir, 'enums.json'), JSON.stringify({ about: '', enums: {} }, null, '\t'))
    writeFileSync(join(dir, 'gen.json'), JSON.stringify(FIXTURE_GEN, null, '\t'))

    const out = workspace('bm-contract-dupname-out-')
    const result = run(['--contract-dir', dir, '--root', out, '--only', 'ui', '--quiet'])

    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('methods foo_bar and foo__bar both derive the client function name fooBar')
    expect(existsSync(join(out, 'packages'))).toBe(false)
  })

  it('refuses a method still carrying the retired luci or luciName key', () => {
    for (const retired of [{ luci: true }, { luciName: 'configList' }]) {
      const dir = workspace('bm-contract-fixture-retired-')
      badContract(dir, { args: {}, required: [], requiredOneOf: [], ...retired })

      const out = workspace('bm-contract-retired-out-')
      const result = run(['--contract-dir', dir, '--root', out, '--only', 'docs', '--quiet'])

      expect(result.status).not.toBe(0)
      expect(result.stderr).toContain(`method x carries "${Object.keys(retired)[0]}", which T75 retired`)
      expect(existsSync(join(out, 'packages'))).toBe(false)
    }
  })

  it('refuses a ui flag that is not a boolean - the ACL would read it as absent', () => {
    for (const ui of [undefined, 'true', 1]) {
      const dir = workspace('bm-contract-fixture-uiflag-')
      badContract(dir, { args: {}, required: [], requiredOneOf: [], ui })

      const out = workspace('bm-contract-uiflag-out-')
      const result = run(['--contract-dir', dir, '--root', out, '--only', 'acl', '--quiet'])

      expect(result.status).not.toBe(0)
      expect(result.stderr).toContain('method x has ui')
      expect(result.stderr).toContain('not true or false')
      expect(existsSync(join(out, 'packages'))).toBe(false)
    }
  })

  it('refuses a label keyed on a member the enum does not have', () => {
    const dir = workspace('bm-contract-fixture-badlabel-')
    badContract(dir, { args: {}, required: [], requiredOneOf: [] }, {
      about: '',
      enums: {
        fixtureState: {
          members: ['on', 'off'],
          direction: 'reply',
          describes: 'x',
          emittedBy: [],
          renderedBy: [],
          labelClasses: null,
          labels: { onn: { label: 'switched on', class: null, from: 'fixture:1' } }
        }
      }
    })

    const out = workspace('bm-contract-badlabel-out-')
    const result = run(['--contract-dir', dir, '--root', out, '--only', 'ui', '--quiet'])

    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('enum fixtureState has a label for "onn", which is not one of its members')
    expect(existsSync(join(out, 'packages'))).toBe(false)
  })
})

describe('records validation (T70)', () => {
  /** A one-method, one-record contract: `x`'s reply always names `Row` (so
   * the "unused record" rule never fires by accident in a test aimed at a
   * different rule), and the caller supplies `records`/`replyExtra`/`enums`
   * to break exactly the one thing each test is checking. */
  function recordsContract(
    dir: string,
    records: Record<string, unknown>,
    replyExtra: Record<string, string> = {},
    enums: Record<string, unknown> = { about: '', enums: {} }
  ) {
    const contract = {
      object: 'bm.recbad',
      apiVersion: 1,
      contractRev: 1,
      feature: 'bm-recbad',
      methods: {
        x: {
          access: 'read',
          since: 1,
          ui: true,
          app: true,
          guard: 'never',
          args: {},
          required: [],
          requiredOneOf: [],
          reply: { row: 'Row', ...replyExtra },
          controller: 'pending:bm.recbad.ctl.x.x'
        }
      },
      records,
      enums: {}
    }
    writeFileSync(join(dir, 'bm.recbad.json'), JSON.stringify(contract, null, '\t'))
    writeFileSync(join(dir, 'enums.json'), JSON.stringify(enums, null, '\t'))
    writeFileSync(join(dir, 'gen.json'), JSON.stringify(FIXTURE_GEN, null, '\t'))
  }

  function runOn(dir: string) {
    const out = workspace('bm-contract-recbad-out-')
    return run(['--contract-dir', dir, '--root', out, '--only', 'docs', '--quiet'])
  }

  it('refuses a record with no builtBy', () => {
    const dir = workspace('bm-contract-fixture-recnobuiltby-')
    recordsContract(dir, { Row: { fields: { id: 'string' }, optional: [] } })

    const result = runOn(dir)
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('record Row has no builtBy (a non-empty array of strings)')
  })

  it('refuses a record with no fields', () => {
    const dir = workspace('bm-contract-fixture-recnofields-')
    recordsContract(dir, { Row: { builtBy: ['fixture.uc:1'], fields: {}, optional: [] } })

    const result = runOn(dir)
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('record Row has no fields (a non-empty object)')
  })

  it('refuses an `optional` entry naming a key not in `fields`', () => {
    const dir = workspace('bm-contract-fixture-recbadoptional-')
    recordsContract(dir, { Row: { builtBy: ['fixture.uc:1'], fields: { id: 'string' }, optional: ['nope'] } })

    const result = runOn(dir)
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('record Row optional names "nope", which is not one of its fields')
  })

  it('refuses a field type outside the record vocabulary', () => {
    // An empty string matches none of the vocabulary's forms - not a `[]`,
    // `?` or `|''` suffix, not one of the five primitives or `double`, and
    // neither a lowercase (enum) nor an Uppercase (record) name. A lowercase
    // word that just isn't a REGISTERED enum (`noSuchEnum`, below) is a
    // different, more specific refusal - this one is for a type the
    // vocabulary itself does not recognise the shape of.
    const dir = workspace('bm-contract-fixture-recbadtype-')
    recordsContract(dir, { Row: { builtBy: ['fixture.uc:1'], fields: { id: '' }, optional: [] } })

    const result = runOn(dir)
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('record Row field id has type "", not one of the record type vocabulary')
  })

  it('refuses a record field enum name that is not in enums.json at all', () => {
    const dir = workspace('bm-contract-fixture-recunknownenum-')
    recordsContract(dir, { Row: { builtBy: ['fixture.uc:1'], fields: { id: 'string', state: 'noSuchEnum' }, optional: [] } })

    const result = runOn(dir)
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('record Row field state names enum "noSuchEnum", which is not in enums.json with direction "reply" or "both"')
  })

  it('refuses a record field naming an enum whose direction is "request"', () => {
    const dir = workspace('bm-contract-fixture-recrequestenum-')
    recordsContract(
      dir,
      { Row: { builtBy: ['fixture.uc:1'], fields: { id: 'string', act: 'fixtureAction' }, optional: [] } },
      {},
      {
        about: '',
        enums: {
          fixtureAction: { members: ['go'], direction: 'request', describes: 'x -> act', emittedBy: [], renderedBy: [] }
        }
      }
    )

    const result = runOn(dir)
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('record Row field act names enum "fixtureAction", which is not in enums.json with direction "reply" or "both"')
  })

  it('refuses a `|\'\'` suffix on anything but a lowercase enum name - an Uppercase record name here', () => {
    const dir = workspace('bm-contract-fixture-recbadsuffix-')
    recordsContract(dir, { Row: { builtBy: ['fixture.uc:1'], fields: { id: 'string', n: "Row|''" }, optional: [] } })

    const result = runOn(dir)
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('record Row field n has type "Row|\'\'", not one of the record type vocabulary')
  })

  it('refuses a record name a FIELD references that the object does not define', () => {
    const dir = workspace('bm-contract-fixture-recfieldref-')
    recordsContract(dir, { Row: { builtBy: ['fixture.uc:1'], fields: { id: 'string', detail: 'Ghost' }, optional: [] } })

    const result = runOn(dir)
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('record Row field detail references record Ghost, which packages/contract/bm.recbad.json does not define')
  })

  it('refuses a record name a method\'s REPLY references that the object does not define', () => {
    const dir = workspace('bm-contract-fixture-recreplyref-')
    recordsContract(dir, { Row: { builtBy: ['fixture.uc:1'], fields: { id: 'string' }, optional: [] } }, { ghost: 'Ghost' })

    const result = runOn(dir)
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('method x reply ghost references record Ghost, which packages/contract/bm.recbad.json does not define')
  })

  it('refuses a defined record that nothing references - not a field, not a reply', () => {
    const dir = workspace('bm-contract-fixture-recunused-')
    recordsContract(dir, {
      Row: { builtBy: ['fixture.uc:1'], fields: { id: 'string' }, optional: [] },
      Orphan: { builtBy: ['fixture.uc:2'], fields: { id: 'string' }, optional: [] }
    })

    const result = runOn(dir)
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('record Orphan is defined but nothing references it (not a field, not a reply)')
  })

  it('an object with no `records` key at all keeps validating exactly as before', () => {
    // bm.agent today: no `records` block, and a reply naming an Uppercase
    // type it never defines is not refused - the pre-T70 behaviour.
    const dir = workspace('bm-contract-fixture-norecordskey-')
    const contract = {
      object: 'bm.norecordskey',
      apiVersion: 1,
      contractRev: 1,
      feature: 'bm-norecordskey',
      methods: {
        x: {
          access: 'read',
          since: 1,
          ui: true,
          app: true,
          guard: 'never',
          args: {},
          required: [],
          requiredOneOf: [],
          reply: { widget: 'Widget' },
          controller: 'pending:bm.norecordskey.ctl.x.x'
        }
      },
      enums: {}
    }
    writeFileSync(join(dir, 'bm.norecordskey.json'), JSON.stringify(contract, null, '\t'))
    writeFileSync(join(dir, 'enums.json'), JSON.stringify({ about: '', enums: {} }, null, '\t'))
    writeFileSync(join(dir, 'gen.json'), JSON.stringify(FIXTURE_GEN, null, '\t'))

    const result = runOn(dir)
    expect(result.status).toBe(0)
  })
})

describe('paging.declaredBefore validation (T70)', () => {
  /** A one-method contract whose `args` carries all four paging keys, so a
   * test can name any of them in `declaredBefore` and it is always "one of
   * its args" unless the test itself narrows `args`. */
  function pagingContract(dir: string, paging: Record<string, unknown>, args: Record<string, string> = { offset: 'int', limit: 'int', filter: 'string', sort: 'string' }) {
    const contract = {
      object: 'bm.pagebad',
      apiVersion: 1,
      contractRev: 1,
      feature: 'bm-pagebad',
      methods: {
        x: {
          access: 'read',
          since: 1,
          ui: true,
          app: true,
          guard: 'never',
          args,
          required: [],
          requiredOneOf: [],
          paging: { rows: 'rows', legacy: 'unbounded', ...paging },
          reply: { rows: 'array' },
          controller: 'pending:bm.pagebad.ctl.x.x'
        }
      },
      enums: {}
    }
    writeFileSync(join(dir, 'bm.pagebad.json'), JSON.stringify(contract, null, '\t'))
    writeFileSync(join(dir, 'enums.json'), JSON.stringify({ about: '', enums: {} }, null, '\t'))
    writeFileSync(join(dir, 'gen.json'), JSON.stringify(FIXTURE_GEN, null, '\t'))
  }

  function runOn(dir: string) {
    const out = workspace('bm-contract-pagebad-out-')
    return run(['--contract-dir', dir, '--root', out, '--only', 'docs', '--quiet'])
  }

  it('accepts a declaredBefore naming distinct paging keys that are all in the method\'s args', () => {
    const dir = workspace('bm-contract-fixture-declbefore-ok-')
    pagingContract(dir, { declaredBefore: ['offset', 'limit'] })

    const result = runOn(dir)
    expect(result.status).toBe(0)
  })

  it('refuses an empty declaredBefore', () => {
    const dir = workspace('bm-contract-fixture-declbefore-empty-')
    pagingContract(dir, { declaredBefore: [] })

    const result = runOn(dir)
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('method x paging.declaredBefore must be a non-empty array of distinct paging key names')
  })

  it('refuses a declaredBefore that is not an array', () => {
    const dir = workspace('bm-contract-fixture-declbefore-notarray-')
    pagingContract(dir, { declaredBefore: 'offset' })

    const result = runOn(dir)
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('method x paging.declaredBefore must be a non-empty array of distinct paging key names')
  })

  it('refuses a declaredBefore entry named twice - not distinct', () => {
    const dir = workspace('bm-contract-fixture-declbefore-dup-')
    pagingContract(dir, { declaredBefore: ['offset', 'offset'] })

    const result = runOn(dir)
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('method x paging.declaredBefore names "offset" more than once')
  })

  it('refuses a declaredBefore entry outside offset/limit/filter/sort', () => {
    const dir = workspace('bm-contract-fixture-declbefore-notpaging-')
    pagingContract(dir, { declaredBefore: ['reasons'] })

    const result = runOn(dir)
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('method x paging.declaredBefore names "reasons", not one of offset/limit/filter/sort')
  })

  it('refuses a declaredBefore entry that is not one of the method\'s own args', () => {
    const dir = workspace('bm-contract-fixture-declbefore-notarg-')
    // `sort` is a paging key, but this method's own args do not carry it.
    pagingContract(dir, { declaredBefore: ['sort'] }, { offset: 'int', limit: 'int' })

    const result = runOn(dir)
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('method x paging.declaredBefore names "sort", which is not one of its args')
  })
})

describe('pagingApiConstant/guardApiConstant disagreement', () => {
  it('withholds only the offending constant, still writes every other file, and exits nonzero', () => {
    const dir = workspace('bm-contract-fixture-disagree-')
    const disagreeing = {
      object: 'bm.other',
      apiVersion: 1,
      contractRev: 1,
      feature: 'bm-other',
      methods: {
        a: {
          access: 'write',
          since: 1,
          ui: true,
          app: true,
          guard: 'arm',
          guardSince: 3,
          args: {},
          reply: { ok: 'bool' },
          controller: 'pending:bm.other.ctl.a.a'
        },
        b: {
          access: 'write',
          since: 1,
          ui: true,
          app: true,
          guard: 'arm',
          guardSince: 9,
          args: {},
          reply: { ok: 'bool' },
          controller: 'pending:bm.other.ctl.b.b'
        }
      },
      enums: {}
    }
    writeFileSync(join(dir, 'bm.fixture.json'), JSON.stringify(FIXTURE_CONTRACT, null, '\t'))
    writeFileSync(join(dir, 'bm.other.json'), JSON.stringify(disagreeing, null, '\t'))
    writeFileSync(join(dir, 'enums.json'), JSON.stringify(FIXTURE_ENUMS, null, '\t'))
    writeFileSync(join(dir, 'gen.json'), JSON.stringify(FIXTURE_GEN, null, '\t'))

    const out = workspace('bm-contract-disagree-out-')
    const result = run(['--contract-dir', dir, '--root', out, '--only', 'ts', '--quiet'])

    // Reported, not swallowed - but every file still gets written below.
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('bm.other')
    expect(result.stderr).toContain('guardSince')

    const enumsTs = read(out, 'openwrt/main/agent/contract/enums.gen.ts')
    expect(enumsTs).toContain('OTHER_GUARD_API not emitted: bm.other methods disagree on guardSince')
    expect(enumsTs).not.toContain('OTHER_GUARD_API =')
    // bm.other has no paged method at all - its (unaffected) PAGING_API
    // constant is simply absent, independent of the GUARD_API disagreement.
    expect(enumsTs).toContain('// OTHER_PAGING_API not emitted: bm.other carries no paging.pagingSince.')
    // bm.fixture is a different object entirely - its own constants are
    // unaffected by bm.other's disagreement.
    expect(enumsTs).toContain('FIXTURE_PAGING_API = 2')
    expect(enumsTs).toContain('FIXTURE_GUARD_API = 3')

    // And both objects' args/replies files were written - one object's bad
    // data does not take the whole `ts` emitter down with it (T03 review;
    // before this fix the exception propagated out of `emitTs` and nothing
    // in the `ts` bucket was written for any object).
    expect(existsSync(join(out, 'openwrt/main/agent/contract/bm-fixture.args.gen.ts'))).toBe(true)
    expect(existsSync(join(out, 'openwrt/main/agent/contract/bm-other.args.gen.ts'))).toBe(true)
  })
})
