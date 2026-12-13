/**
 * One reading of `packages/contract/*.json`, shared by `fakeWanbind`,
 * `fakeAgent` and `fakePppoe`.
 *
 * Three things live here because all three fakes need exactly one copy of
 * each: the ubus policy a real daemon checks before a handler ever runs
 * (`policyRefusal`), the paging arithmetic `bm.model.paging` runs on the
 * router (`pagingAsked`/`pagingNormalize`/`pagingWindow`, and the two
 * higher-level composers `page`/`rulesPage`), and a last-resort reply for a
 * method the contract lists but no fake has bothered to script
 * (`minimalReply`). Nothing here talks to a router; it is the contract files
 * read once and a few pure functions over what they say.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { ModuleExecResult } from '@shared/modules'

const ROOT = fileURLToPath(new URL('../..', import.meta.url))

export type ContractObject = 'bm.agent' | 'bm.wanbind' | 'bm.pppoe'

type WireType = 'string' | 'int' | 'bool' | 'array' | 'object'

interface ContractPaging {
  rows: string
  default?: number
  max?: number
  legacy: number | 'unbounded'
  filterFields?: string[]
  sortKeys?: string[]
  pagingSince?: number
  declaredBefore?: string[]
}

interface ContractMethod {
  access: string
  since: number
  args: Record<string, WireType>
  guard: 'never' | 'arm'
  guardSince?: number
  paging?: ContractPaging
  reply: Record<string, string>
}

interface ContractRecord {
  fields: Record<string, string>
  optional?: string[]
}

interface ContractFile {
  object: string
  apiVersion: number
  methods: Record<string, ContractMethod>
  records?: Record<string, ContractRecord>
  enums: Record<string, string[]>
}

const FILES: Record<ContractObject, string> = {
  'bm.agent': 'bm.agent.json',
  'bm.wanbind': 'bm.wanbind.json',
  'bm.pppoe': 'bm.pppoe.json'
}

function load(object: ContractObject): ContractFile {
  return JSON.parse(
    readFileSync(join(ROOT, 'packages', 'contract', FILES[object]), 'utf8')
  ) as ContractFile
}

/** Read once, the way `openwrt-paging-contract.test.ts` reads the same three files. */
const CONTRACTS: Record<ContractObject, ContractFile> = {
  'bm.agent': load('bm.agent'),
  'bm.wanbind': load('bm.wanbind'),
  'bm.pppoe': load('bm.pppoe')
}

/** The object file's own `apiVersion` - what a fake defaults its seed to. */
export function contractApiVersion(object: ContractObject): number {
  return CONTRACTS[object].apiVersion
}

/**
 * The release the packages are at, read from the one file that decides it.
 *
 * A fake's `release` and its `apiVersion` describe the same router, and until
 * T85 they came from different places: `apiVersion` from the contract,
 * `release` from a string typed into `tests/helpers/agent.ts`. The 3.0.0
 * cut-over moved `bm.agent` to apiVersion 4 and left that string at `2.6.0`,
 * so every fake built without an explicit release modelled a router that
 * cannot exist - one that answers `2.6.0` and declares a key only 3.0.0 has.
 * A test can pass against a shape no router will ever present.
 *
 * `scripts/check-packages.mjs` already holds `packages/version.json` to every
 * `PKG_VERSION` and every daemon `RELEASE`, so reading it here puts the fake
 * on the same one source rather than a second spelling of it.
 */
export function packageRelease(): string {
  const raw = JSON.parse(
    readFileSync(join(ROOT, 'packages', 'version.json'), 'utf8')
  ) as { release?: unknown }
  if (typeof raw.release !== 'string' || raw.release.length === 0) {
    throw new Error('packages/version.json carries no release string')
  }
  return raw.release
}

/** Every method name the contract lists for `object`, table order. */
export function methodNames(object: ContractObject): string[] {
  return Object.keys(CONTRACTS[object].methods)
}

/** The subset of `methodNames` that carries a `paging` block. */
export function pagedMethodNames(object: ContractObject): string[] {
  return Object.entries(CONTRACTS[object].methods)
    .filter(([, method]) => method.paging !== undefined)
    .map(([name]) => name)
}

/** §5.2's closed arming list for one object: `guard: "arm"` and nothing else. */
export function guardedMethodNames(object: ContractObject): string[] {
  return Object.entries(CONTRACTS[object].methods)
    .filter(([, method]) => method.guard === 'arm')
    .map(([name]) => name)
}

// ------------------------------------------------------------- the guard bus

/**
 * The half of the guard that lives in `bm.agent`, as the other two daemons see
 * it.
 *
 * On a router there is one guard record, in one process, and `bm.wanbind` and
 * `bm.pppoe` reach it over the bus (`bm/ctl/guarded.uc` calls `bm.agent
 * guard_arm` and `guard_status`). The fakes are three separate objects in one
 * test, so this is the seam: `fakeAgent` publishes its own record through this
 * shape and the other two are handed it, which is what keeps a job's arm and
 * its writes talking about the SAME snapshot.
 */
export interface GuardBus {
  /** `bm.api.guard.policy()`: what a daemon does when the caller says nothing. */
  policy: 'auto' | 'off'
  arm(reason: string): { ok: boolean; snapshot: string; reason: string }
  status(): { armed: boolean; snapshot: string }
}

/** What a guarded verb hangs off its reply, or the refusal it answers instead. */
export interface GuardStep {
  guard?: Record<string, unknown>
  refuse?: string
}

/**
 * `bm/ctl/guarded.uc route()`, as the fakes run it.
 *
 * Four rows and they are the whole of the behaviour this module has to get
 * right: no `guard` key takes the router's policy, `'off'` runs unguarded,
 * `'arm'` arms, and anything else is a snapshot id to JOIN - which holds only
 * where that snapshot is the one actually armed, and is `guard-mismatch`
 * otherwise.
 */
export function guardRoute(
  bus: GuardBus | null,
  method: string,
  args: Record<string, unknown>,
  object: ContractObject,
  apiVersion: number
): GuardStep {
  if (!guardedMethodNames(object).includes(method)) return {}
  // Below the release that declared the key there is no wrapper either: the
  // arming list and the `guard` argument arrived together, so an older daemon
  // simply runs the verb. Without this a 2.5.0 fake would arm a guard the real
  // 2.5.0 daemon has no code to arm, and every job write against it would be
  // refused for a reason no router has ever given.
  const since = CONTRACTS[object].methods[method]?.guardSince
  if (typeof since === 'number' && apiVersion < since) return {}
  const sent = typeof args.guard === 'string' ? args.guard.trim() : ''
  const word = sent.toLowerCase()
  const policy = bus?.policy ?? 'off'

  if (word === 'off') return { guard: { armed: false } }
  if (sent === '' && policy !== 'auto') return { guard: { armed: false } }

  if (sent === '' || word === 'arm') {
    if (!bus) return { guard: { armed: false, reason: 'bm.agent did not answer guard_arm' } }
    const armed = bus.arm(method)
    if (!armed.ok) {
      if (armed.reason === 'a guard is already armed - confirm or cancel it first') {
        return { refuse: armed.reason }
      }
      return { guard: { armed: false, reason: armed.reason } }
    }
    return { guard: { armed: true, snapshot: armed.snapshot } }
  }

  const standing = bus?.status() ?? { armed: false, snapshot: '' }
  if (!standing.armed || standing.snapshot !== sent) return { refuse: 'guard-mismatch' }
  return { guard: { armed: true, joined: true, snapshot: standing.snapshot } }
}

// --------------------------------------------------------- command parsing

export interface UbusCall {
  verb: string
  args: Record<string, unknown>
}

/**
 * The verb and its one JSON document, out of the command line the client
 * built for `object` (`openwrt/main/agent/client.ts` `ubusCommand`).
 *
 * `shQuote` wraps the payload in single quotes and escapes an inner one as
 * `'\''`, so this undoes exactly that - the same routine
 * `tests/helpers/wanbind.ts`'s own `parseCall` used to carry alone, pulled out
 * here so `fakeAgent` and `fakePppoe` do not each grow a second copy of it.
 */
export function parseUbusCall(object: ContractObject, command: string): UbusCall | null {
  const prefix = `ubus -S call ${object} `
  const at = command.indexOf(prefix)
  if (at < 0) return null
  const rest = command.slice(at + prefix.length)
  const space = rest.indexOf(' ')
  const verb = space < 0 ? rest.trim() : rest.slice(0, space).trim()
  if (!verb) return null

  const quoted = space < 0 ? '' : rest.slice(space + 1).trim()
  if (!quoted.startsWith("'") || !quoted.endsWith("'")) return { verb, args: {} }
  const json = quoted.slice(1, -1).split(`'\\''`).join("'")
  try {
    const parsed: unknown = JSON.parse(json)
    return {
      verb,
      args:
        parsed && typeof parsed === 'object' && !Array.isArray(parsed)
          ? (parsed as Record<string, unknown>)
          : {}
    }
  } catch {
    return { verb, args: {} }
  }
}

// ------------------------------------------------------------ ubus policy

/**
 * The exit a real `ubus -S call` never returns on a policy refusal (the CLI
 * itself is not vendored in this tree - `openwrt/main/agent/client.ts`'s own
 * "Command failed: ..." parsing of stderr is the one thing checkable here),
 * kept in `tests/helpers/wanbind.ts`'s existing METHOD_NOT_FOUND shape so a
 * fake's "no such verb" and "wrong argument" both read as the module already
 * expects a ubus refusal to read.
 */
const METHOD_NOT_FOUND: ModuleExecResult = { code: 1, stdout: '', stderr: 'Command failed: Not found' }
const INVALID_ARGUMENT: ModuleExecResult = { code: 1, stdout: '', stderr: 'Command failed: Invalid argument' }

function wireTypeMatches(value: unknown, wireType: WireType): boolean {
  switch (wireType) {
    case 'string':
      return typeof value === 'string'
    case 'int':
      return typeof value === 'number' && Number.isInteger(value)
    case 'bool':
      return typeof value === 'boolean'
    case 'array':
      return Array.isArray(value)
    case 'object':
      return typeof value === 'object' && value !== null && !Array.isArray(value)
    default:
      return true
  }
}

/**
 * The refusal a real daemon's ubus answers before `method`'s handler ever
 * runs, or `null` when the call would reach it.
 *
 * `uc_ubus_object_call_args` (`ucode-src/lib/ubus.c:1440-1502`) walks every
 * attribute the caller sent: a name the method's policy does not declare
 * (`:1489-1491`) or a declared name whose blob type does not match
 * (`:1481-1483`) both `goto inval` - `UBUS_STATUS_INVALID_ARGUMENT`, 2 - before
 * a single line of the handler runs. A method name the object's table does
 * not have at all answers `UBUS_STATUS_METHOD_NOT_FOUND` at `:1459-1460`,
 * one step earlier.
 *
 * "Declared at apiVersion" is `packages/contract/README.md` "guard and
 * guardSince" and "paging": the method's `args` minus `guard` when
 * `guardSince > apiVersion`, minus `offset`/`limit`/`filter`/`sort` together
 * when `paging.pagingSince > apiVersion` - a daemon older than the key never
 * had it in its policy template at all. `paging.declaredBefore` (T70) is the
 * exception to that last rule: a key it names was in the policy template
 * since the method's own `since`, which the `entry.since > apiVersion` check
 * above has already confirmed this apiVersion is at or past, so that key is
 * never deleted for `pagingSince` alone.
 */
export function policyRefusal(
  object: ContractObject,
  method: string,
  args: Record<string, unknown>,
  apiVersion: number
): ModuleExecResult | null {
  const entry = CONTRACTS[object].methods[method]
  if (!entry || entry.since > apiVersion) return METHOD_NOT_FOUND

  const declared = new Set(Object.keys(entry.args))
  if (entry.guard === 'arm' && typeof entry.guardSince === 'number' && entry.guardSince > apiVersion) {
    declared.delete('guard')
  }
  if (entry.paging && typeof entry.paging.pagingSince === 'number' && entry.paging.pagingSince > apiVersion) {
    const declaredBefore = new Set(entry.paging.declaredBefore ?? [])
    for (const key of ['offset', 'limit', 'filter', 'sort']) {
      if (!declaredBefore.has(key)) declared.delete(key)
    }
  }

  for (const key of Object.keys(args)) {
    if (!declared.has(key)) return INVALID_ARGUMENT
    if (!wireTypeMatches(args[key], entry.args[key]!)) return INVALID_ARGUMENT
  }

  return null
}

// -------------------------------------------------------- minimal replies

/**
 * The narrowest value the type vocabulary (`packages/contract/README.md`
 * "The type vocabulary") allows for one field: `''`/`0`/`false`/`[]`/`{}` for
 * a primitive, `null` for anything nullable (checked first, so a nullable
 * primitive or record answers `null` rather than its own empty value), `''`
 * for an `enumName|''` field, the first member for a bare enum, and - for an
 * Uppercase record name - every one of ITS non-optional fields, recursively,
 * the same way `records.*.optional` says a row is built (README.md
 * "`records`"). A record name this object's own `records` block does not
 * define (every `bm.agent` reply key, since it carries no block) or a cycle
 * already being built answers `{}`, the same untyped stub the generator
 * itself falls back to for an object with no `records` key.
 */
function minimalValue(
  type: string,
  records: Record<string, ContractRecord>,
  enums: Record<string, string[]>,
  building: ReadonlySet<string>
): unknown {
  if (type.endsWith('[]')) return []

  let base = type
  if (base.endsWith('?')) return null

  switch (base) {
    case 'string':
      return ''
    case 'int':
    case 'double':
      return 0
    case 'bool':
      return false
    case 'array':
      return []
    case 'object':
      return {}
  }

  if (base.endsWith(`|''`)) return ''

  if (/^[A-Z]/.test(base)) {
    const record = records[base]
    if (!record || building.has(base)) return {}
    const nested = new Set(building)
    nested.add(base)
    const row: Record<string, unknown> = {}
    for (const [key, fieldType] of Object.entries(record.fields)) {
      if (record.optional?.includes(key)) continue
      row[key] = minimalValue(fieldType, records, enums, nested)
    }
    return row
  }

  // A lowercase name is an enum key; its first member is the frozen list's
  // own "nothing decided yet" word as often as not, and always a real one.
  return enums[base]?.[0] ?? ''
}

/**
 * A reply for `method` built from nothing but its contract shape - honest in
 * that every key it carries is a key the reply map really lists, and empty in
 * that no call was actually run. The fallback for a contract verb no fake
 * bothers to script by hand, so that verb still answers something other than
 * `METHOD_NOT_FOUND` rather than one this task quietly left unreachable.
 */
export function minimalReply(object: ContractObject, method: string): Record<string, unknown> {
  const contract = CONTRACTS[object]
  const entry = contract.methods[method]
  if (!entry) return {}
  const records = contract.records ?? {}
  const enums = contract.enums ?? {}
  const out: Record<string, unknown> = {}
  for (const [key, type] of Object.entries(entry.reply)) {
    out[key] = minimalValue(type, records, enums, new Set())
  }
  return out
}

// ------------------------------------------------------------------ paging
//
// A TypeScript reading of `packages/bm-agent/files/usr/share/ucode/bm/model/
// paging.uc`'s three exports - `asked`, `normalize`, `window` - over the SAME
// contract `paging` block a controller reads, so a fake's page can be argued
// with the way its `WanbindState`/`PppoeState`/`AgentState` rows already are.

export interface Page {
  offset: number
  limit: number
  windowed: boolean
  filter: string
  sort: string
  sortKey: string
  descending: boolean
}

export interface WindowResult {
  rows: unknown[]
  total: number
  filtered: number
  offset: number
  limit: number
  capped: boolean
  truncated: boolean
  sort: string
}

const DEFAULT_PAGE = 500

/** `sent()`, `paging.uc:99-101`: present AND not `null` - the same test a CLI's own `limit:null` has to pass. */
function sentKey(args: Record<string, unknown> | undefined, key: string): boolean {
  return typeof args === 'object' && args !== null && key in args && (args as Record<string, unknown>)[key] !== null
}

/** `asked()`, `paging.uc:128-130`: true the moment any of the four keys was sent, whatever it was sent as. */
export function pagingAsked(args: Record<string, unknown> | undefined): boolean {
  return sentKey(args, 'offset') || sentKey(args, 'limit') || sentKey(args, 'filter') || sentKey(args, 'sort')
}

/** `rows()`, `paging.uc:82-86`: a whole non-negative number, or the fallback. */
function asCount(value: unknown, fallback: number): number {
  if (typeof value === 'number' && Number.isFinite(value)) {
    const truncated = Math.trunc(value)
    if (truncated >= 0) return truncated
  }
  return fallback
}

/** `normalize()`, `paging.uc:143-206`. */
export function pagingNormalize(
  args: Record<string, unknown> | undefined,
  spec: Pick<ContractPaging, 'default' | 'max' | 'legacy' | 'sortKeys'> | undefined
): Page {
  const plan = spec ?? { legacy: 'unbounded' as const }
  const fallback = typeof plan.default === 'number' ? plan.default : DEFAULT_PAGE
  const ceiling = typeof plan.max === 'number' ? plan.max : fallback
  const legacy = plan.legacy

  const page: Page = {
    offset: asCount(args?.offset, 0),
    limit: fallback,
    windowed: true,
    filter: '',
    sort: '',
    sortKey: '',
    descending: false
  }

  if (sentKey(args, 'limit')) {
    const wanted = asCount(args?.limit, 0)
    // 0 is the documented spelling of "give me the default page" - not the
    // same as an absent key, and must not fall to the legacy road.
    page.limit = wanted > 0 ? wanted : fallback
    if (ceiling > 0 && page.limit > ceiling) page.limit = ceiling
  } else if (legacy === 'unbounded') {
    page.limit = 0
    page.windowed = false
  } else if (typeof legacy === 'number') {
    page.limit = asCount(legacy, fallback)
    page.windowed = false
  } else if (ceiling > 0 && page.limit > ceiling) {
    page.limit = ceiling
  }

  const wantedFilter = typeof args?.filter === 'string' ? args.filter : ''
  if (wantedFilter.length) page.filter = wantedFilter.toLowerCase()

  const askedSort = typeof args?.sort === 'string' ? args.sort : ''
  const descending = askedSort.startsWith('-')
  const key = descending ? askedSort.slice(1) : askedSort
  const allowed = plan.sortKeys ?? []
  // A sort key the contract does not list is ignored, not refused - `sort` is
  // echoed back as `''` so a caller can see it was not honoured.
  if (key.length && allowed.includes(key)) {
    page.sortKey = key
    page.descending = descending
    page.sort = askedSort
  }

  return page
}

function searchable(value: unknown): string {
  if (typeof value === 'string') return value.toLowerCase()
  if (value === null || typeof value === 'object') return ''
  return String(value).toLowerCase()
}

function compareValues(a: unknown, b: unknown): number {
  if (typeof a === 'number' && typeof b === 'number') return a < b ? -1 : a > b ? 1 : 0
  const left = searchable(a)
  const right = searchable(b)
  return left < right ? -1 : left > right ? 1 : 0
}

/** `window()`, `paging.uc:267-326`: total before filtering, filtered after, then the slice. */
export function pagingWindow(
  list: readonly unknown[],
  page: Page,
  filterFields: readonly string[] = []
): WindowResult {
  const all = Array.isArray(list) ? list : []
  const total = all.length
  let kept = all

  if (page.filter.length && filterFields.length) {
    kept = all.filter((row) => {
      if (typeof row !== 'object' || row === null) return false
      const rec = row as Record<string, unknown>
      return filterFields.some((field) => searchable(rec[field]).includes(page.filter))
    })
  }

  const filtered = kept.length

  if (page.sortKey.length) {
    const sign = page.descending ? -1 : 1
    kept = [...kept].sort((a, b) => {
      const av = typeof a === 'object' && a !== null ? (a as Record<string, unknown>)[page.sortKey] : null
      const bv = typeof b === 'object' && b !== null ? (b as Record<string, unknown>)[page.sortKey] : null
      return sign * compareValues(av, bv)
    })
  }

  const from = page.offset < filtered ? page.offset : filtered
  const to = page.limit > 0 ? Math.min(from + page.limit, filtered) : filtered
  const rows = kept.slice(from, to)
  const capped = to < filtered

  return { rows, total, filtered, offset: page.offset, limit: page.limit, capped, truncated: capped, sort: page.sort }
}

// --------------------------------------------------------- reply envelopes

export interface PagedReply {
  rows: unknown[]
  envelope: Record<string, unknown>
}

/**
 * Which of the shapes a paged verb's OWN controller builds its reply in -
 * read off each controller directly, not guessed from the `paging` block
 * alone, because two verbs can share `legacy: 'unbounded'` and still answer
 * differently (`bm.wanbind bindings` omits the whole envelope on the legacy
 * road; `bm.pppoe carriers` never omits it). `bm.wanbind rules` carries none
 * of the four - see `rulesPage` below.
 *
 * - `gated-unbounded` (`assignments`/`bindings`/`wans`/`layout` - the name is
 *   history from 3.0.0: the four window every request and answer the whole
 *   envelope, and what they are still gated on is the daemon's own apiVersion,
 *   below which a 2.5.0 router had no paging at all -
 *   `bm.wanbind.ctl.seats.assignments` `packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl/seats.uc:191-241`,
 *   `bind.bindings` `.../ctl/bind.uc:1141-1317`, `info.wanList` and
 *   `info.interfaces` `.../ctl/info.uc:433-469,536-753`): `pagingAsked(args)`
 *   gated the WHOLE envelope until T84 - not asked answered exactly the source
 *   rows and nothing else; every request now gets the window and
 *   `total`/`filteredCount`/`offset`/`limit`/`capped`/`sort` with it.
 * - `gated-window` (`waiting` - `.../ctl/seats.uc:244-390`): always windows
 *   to `legacy` rows when not asked, and always carries `total`/`offset`/
 *   `limit`/`capped`; `filteredCount`/`sort` are added only when asked.
 * - `always-minimal` (`events` - `.../ctl/events.uc:130-152`): always windows,
 *   never gains `filteredCount`/`sort` at all - `PAGE.filterFields`/
 *   `.sortKeys` are both empty, so there is nothing for either key to answer.
 * - `always-filtered` (`bm.pppoe sessions`/`carriers`, `bm.agent devices`/
 *   `interfaces` - none of the four ever call `pagingAsked`, they run
 *   `window()` unconditionally and answer every one of its keys, spelling the
 *   post-filter count `filtered` rather than `filteredCount`) - `.../pppoe/ctl/sessions.uc:194-293`,
 *   `.../pppoe/ctl/carriers.uc:50-98`, `.../bm-agent/.../ctl/metrics.uc:620-753`.
 */
type PagedFamily = 'gated-unbounded' | 'gated-window' | 'always-filtered' | 'always-minimal'

const PAGED_FAMILY: Record<string, PagedFamily> = {
  'bm.wanbind assignments': 'gated-unbounded',
  'bm.wanbind bindings': 'gated-unbounded',
  'bm.wanbind wans': 'gated-unbounded',
  'bm.wanbind layout': 'gated-unbounded',
  'bm.wanbind options': 'gated-unbounded',
  'bm.wanbind waiting': 'gated-window',
  'bm.wanbind events': 'always-minimal',
  'bm.pppoe sessions': 'always-filtered',
  'bm.pppoe carriers': 'always-filtered',
  'bm.agent devices': 'always-filtered',
  'bm.agent interfaces': 'always-filtered'
}

/**
 * The reply half a paged verb adds: the windowed rows, and the envelope keys
 * that go beside them under whichever family `object method` belongs to
 * (above). The caller merges `rows` under the verb's own reply key and
 * spreads `envelope` alongside whatever else that verb always answers
 * (`counts`, `band`, `read`, ...) - this function knows nothing about those.
 */
export function page(
  object: ContractObject,
  method: string,
  args: Record<string, unknown>,
  rows: readonly unknown[],
  /**
   * The apiVersion the daemon being modelled answers, when the caller knows
   * it. It decides one thing: whether the four `gated-unbounded` verbs still
   * have the legacy road (below their `pagingSince`, which is the daemon that
   * had not learned to page at all) or window every request (at or above it,
   * which is every daemon from 2.6.0 on and is what the 3.0.0 cut-over left).
   * Omitted means "the release in the contract", which is the cut-over.
   */
  apiVersion?: number
): PagedReply {
  const entry = CONTRACTS[object].methods[method]
  const spec = entry?.paging
  if (!spec) throw new Error(`${object} ${method} carries no paging block in the contract`)
  const family = PAGED_FAMILY[`${object} ${method}`]
  if (!family) {
    throw new Error(`${object} ${method} has no family registered in tests/helpers/contract.ts`)
  }
  const filterFields = spec.filterFields ?? []
  const asked = pagingAsked(args)

  if (family === 'gated-unbounded') {
    // ALWAYS WINDOWED, AND ALWAYS WITH THE ENVELOPE, FROM 3.0.0 (T84, D2).
    // Until the cut-over a request that named no paging key got every row and
    // no envelope at all; the four controllers dropped that early return
    // whole, so `asked` decides nothing for this family any more.
    //
    // A DAEMON BELOW `pagingSince` KEEPS THE OLD ROAD, because it is a daemon
    // that never learned to page: a module meeting a 2.5.0 router still gets
    // the whole list in one call, and the compatibility matrix reads that here.
    const since = spec.pagingSince
    if (!asked && typeof apiVersion === 'number' && typeof since === 'number' && apiVersion < since) {
      return { rows: [...rows], envelope: {} }
    }
    const planned = pagingNormalize(args, spec)
    const w = pagingWindow(rows, planned, filterFields)
    // AND THE ENVELOPE TRAVELS WITH THEM, asked for or not. Windowing the rows
    // while withholding `total` would leave a caller that named nothing
    // holding 500 rows with no way to learn there are 5,000 - the worst of
    // both roads. The controllers answer it unconditionally from 3.0.0 and so
    // does this.
    return {
      rows: w.rows,
      envelope: {
        total: w.total,
        filteredCount: w.filtered,
        offset: w.offset,
        limit: w.limit,
        capped: w.capped,
        sort: w.sort
      }
    }
  }

  const planned = pagingNormalize(args, spec)
  const w = pagingWindow(rows, planned, filterFields)

  if (family === 'gated-window') {
    const envelope: Record<string, unknown> = { total: w.total, offset: w.offset, limit: w.limit, capped: w.capped }
    if (asked) {
      envelope.filteredCount = w.filtered
      envelope.sort = w.sort
    }
    return { rows: w.rows, envelope }
  }

  if (family === 'always-minimal') {
    return { rows: w.rows, envelope: { total: w.total, offset: w.offset, limit: w.limit, capped: w.capped } }
  }

  // 'always-filtered'
  return {
    rows: w.rows,
    envelope: {
      total: w.total,
      filtered: w.filtered,
      offset: w.offset,
      limit: w.limit,
      capped: w.capped,
      sort: w.sort,
      truncated: w.truncated
    }
  }
}

export interface RulesPageResult {
  rows: unknown[]
  envelope: {
    count: number
    raw: number
    offset: number
    limit: number
    capped: boolean
    filteredCount?: number
    sort?: string
  }
}

/**
 * `bm.wanbind rules`'s own envelope, which none of the four families above
 * fit: `count` is the collapsed row count BEFORE filtering, `raw` is the
 * uncollapsed rule count, and there is no `total` key at all -
 * `monitor_report.uc:620-777` says why in its own comment at `:624-628`.
 * `filteredCount`/`sort` are added only when `asked.paged` is true
 * (`:642-645`); `reasonsOmitted`/`bands`/`main`/`tables` are the caller's,
 * this only shapes the page.
 */
export function rulesPage(
  args: Record<string, unknown>,
  allRows: readonly unknown[],
  rawCount: number
): RulesPageResult {
  const spec = CONTRACTS['bm.wanbind'].methods.rules!.paging!
  const planned = pagingNormalize(args, spec)
  const w = pagingWindow(allRows, planned, spec.filterFields ?? [])
  const envelope: RulesPageResult['envelope'] = {
    count: allRows.length,
    raw: rawCount,
    offset: w.offset,
    limit: w.limit,
    capped: w.capped
  }
  if (pagingAsked(args)) {
    envelope.filteredCount = w.filtered
    envelope.sort = w.sort
  }
  return { rows: w.rows, envelope }
}
