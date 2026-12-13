/**
 * The per-instance event ring: what goes in it, and how it gets there.
 *
 * From 3.6.0 it comes from the daemon's own ring - `bm.wanbind events`, two
 * hundred transitions per instance, written where a seat actually changes. The
 * daemon is the one party that sees each transition as it happens, and that is
 * the whole difference: a diff of two `assignments` replies cannot say WHEN a
 * device moved or which line it came off, misses every change that happened and
 * un-happened between two polls, and reports every client on the router as
 * newly seated the first time it runs against a cold cache.
 *
 * The diff is still here, and it is not dead code: `events` arrived with
 * `bm-wanbind` apiVersion 4, so a router on the older package has no ring to
 * read and the comparison is the only history available on it. Which road a
 * tick takes is decided per tick off the capability, like every other version
 * question in this module - an `apk add` lands between two readiness cycles.
 *
 * WHAT THE RING IS FOR, ON EITHER ROAD. It is history, which is the one thing a
 * table of live state cannot give: the Assignments table says a device is on
 * `wan3`, and only the ring says it was moved there at twenty past four after
 * `wan2` failed.
 */
import {
  WANBIND_PAGING_API,
  wanbindApi,
  wanbindEventsAll,
  type WanbindAssignment,
  type WanbindEvent,
  type WanbindInfo
} from '../agent'
import { routerMs, routerNow } from './clock'
import { agentDeps } from './runtime'
import type { BindingRuntime } from './types'

/** One line of history, already attributed to the instance whose ring it is. */
export interface BindingEvent {
  instanceId: string
  /** App-clock ms. The daemon's own clock is the router's and is not this one. */
  t: number
  kind: string
  text: string
}

/**
 * How many lines one pass may add per instance.
 *
 * The ring is small and shared between every instance on the router, so one
 * unusual pass must not be able to evict the history of all the others. A
 * router that has just come back up seats every client it has in a single pass;
 * two hundred `assigned` lines would say nothing that "200 devices were seated"
 * does not, and would cost every line written before them.
 */
const MAX_PER_INSTANCE = 20

/** How many of one batch reach the live log, which is a window and not a record. */
const EMIT_LIMIT = 8

/**
 * The daemon's four words, in this module's own vocabulary.
 *
 * Three of them are the words the diff has written into the ring since 3.3.0,
 * so the rows a surface already holds keep reading the same way; `held` is the
 * fourth and has no older spelling, because a diff of two snapshots could never
 * see it - a device taken out of the queue by hand leaves the assignment list
 * exactly as one whose lease expired does.
 */
const KIND: Readonly<Record<string, string>> = {
  bound: 'assigned',
  moved: 'remapped',
  released: 'released',
  held: 'held'
}

/**
 * Single-lined and bounded, because a hostname and an interface name from the
 * router can end up quoted in one of these, and a ring entry is kept.
 */
function safe(text: string): string {
  return text.replace(/[\r\n\t]+/g, ' ').trim().slice(0, 500)
}

function assignmentKey(entry: WanbindAssignment): string {
  return `${entry.instance}|${entry.mac.toLowerCase()}`
}

function index(list: readonly WanbindAssignment[]): Map<string, WanbindAssignment> {
  const byKey = new Map<string, WanbindAssignment>()
  for (const entry of list) {
    if (!entry.instance || !entry.mac) continue
    byKey.set(assignmentKey(entry), entry)
  }
  return byKey
}

function where(entry: { mac: string; ip: string }): string {
  return entry.ip ? `${entry.mac} (${entry.ip})` : entry.mac
}

/**
 * What changed between two `assignments` replies.
 *
 * Keyed on the instance *and* the MAC rather than the MAC alone, so a device
 * that moved from one instance's LAN to another's reads as a release from the
 * first and an assignment on the second - which is what happened, and which is
 * the only account that can be written, since the ring is per instance and a
 * line has to belong to exactly one of them.
 *
 * The caller decides what "previous" means, and there is one way to get it
 * wrong: the empty list a cache carries before its first fetch is not a router
 * with nobody seated on it, and comparing against it would report every client
 * on the router as newly assigned. Compare two replies that both happened.
 */
export function diffAssignments(
  previous: readonly WanbindAssignment[],
  current: readonly WanbindAssignment[]
): BindingEvent[] {
  const before = index(previous)
  const after = index(current)
  const now = Date.now()
  const events: BindingEvent[] = []
  const used = new Map<string, number>()
  const omitted = new Map<string, number>()

  const push = (instanceId: string, kind: string, text: string): void => {
    const count = used.get(instanceId) ?? 0
    if (count >= MAX_PER_INSTANCE) {
      omitted.set(instanceId, (omitted.get(instanceId) ?? 0) + 1)
      return
    }
    used.set(instanceId, count + 1)
    events.push({ instanceId, t: now, kind, text: safe(text) })
  }

  for (const [key, entry] of after) {
    const was = before.get(key)
    if (!was) {
      push(entry.instance, 'assigned', `${where(entry)} assigned to ${entry.wan}`)
      continue
    }
    if (was.wan !== entry.wan) {
      push(entry.instance, 'remapped', `${where(entry)} moved from ${was.wan} to ${entry.wan}`)
    }
  }

  for (const [key, entry] of before) {
    if (after.has(key)) continue
    // Why it left is not in this reply, and guessing would be worse than not
    // saying: a client that was unassigned by hand, one whose lease expired and
    // one whose WAN failed all leave the assignment list the same way. The
    // waiting table says which, for as long as it is still true.
    push(entry.instance, 'released', `${where(entry)} released ${entry.wan}`)
  }

  for (const [instanceId, count] of omitted) {
    events.push({
      instanceId,
      t: now,
      kind: 'omitted',
      text: `${count} further change(s) in this pass are not listed`
    })
  }

  return events
}

/** The router's own line for one transition, in this module's vocabulary. */
function sentence(entry: WanbindEvent): string {
  const who = where(entry)
  if (entry.kind === 'moved') {
    return entry.from
      ? `${who} moved from ${entry.from} to ${entry.wan}`
      : `${who} moved to ${entry.wan}`
  }
  if (entry.kind === 'released') return `${who} released ${entry.wan}`
  // `held` carries no WAN: the daemon records it where a seat is taken out of
  // the pool by hand, and the device is not on one afterwards.
  if (entry.kind === 'held') return `${who} held out of the queue`
  return `${who} assigned to ${entry.wan}`
}

/** What tells one row of a ring from every other, including its neighbours. */
function ringKey(entry: WanbindEvent): string {
  return `${entry.at}|${entry.kind}|${entry.mac}|${entry.wan}|${entry.from}`
}

/**
 * The daemon's ring for one instance, as the lines this module has not seen.
 *
 * The rows arrive newest first, so they are taken until the one this module
 * last recorded turns up and then reversed - which is exact rather than
 * approximate, and does not depend on the two clocks agreeing. When that row is
 * nowhere in the ring - a daemon that restarted, or two hundred transitions in
 * one poll interval - everything in the reply is new by definition, and the cap
 * below is what stops one instance's catch-up evicting every other's history.
 */
function unseen(rows: readonly WanbindEvent[], last: string): WanbindEvent[] {
  const fresh: WanbindEvent[] = []
  for (const entry of rows) {
    if (ringKey(entry) === last) break
    fresh.push(entry)
  }
  return fresh.reverse()
}

/**
 * When something the router says happened `at` happened, on this clock.
 *
 * Not `routerMs(at)` on its own: that is the router's wall clock, and on a
 * router with no working NTP it is 1970 - which is the router somebody is most
 * likely to have this page open to fix. What is comparable between the two
 * machines is how long ago it was, so the age is measured on the router's clock
 * and then laid on this one.
 */
function appClock(entry: WanbindEvent, routerAt: number, now: number): number {
  const age = Math.max(0, routerAt - routerMs(entry.at))
  return now - age
}

/**
 * Read every instance's ring and record what is new in it.
 *
 * One walk per instance, which is one round trip each on the ordinary router:
 * the ring is two hundred long and the default page is fifty, so an instance
 * that has been quiet answers in one page and one that has just reseated a LAN
 * answers in four. Instances are asked one after another rather than at once -
 * a router with four instances would otherwise open four SSH channels for a
 * table nobody may have open.
 */
async function fromDaemon(
  runtime: BindingRuntime,
  info: WanbindInfo | null
): Promise<BindingEvent[]> {
  const deps = agentDeps(runtime)
  // THIS tick's reply, not the cache. The cache is not replaced until every
  // call is in, so on the first tick of a connection it still says the router
  // has no instances - and a ring nobody asked for is a ring whose first
  // transitions are lost.
  const routerAt = routerNow(info)
  const now = Date.now()
  const out: BindingEvent[] = []

  for (const instance of info?.configured ?? []) {
    const id = instance.id
    if (!id) continue
    const walk = await wanbindEventsAll(deps, id)
    // A refusal is not an empty ring. Writing nothing and remembering nothing
    // is right for it: the rows already in the store stay, and the next tick
    // asks again from wherever this instance had got to.
    if (!walk.ok) continue

    // An EMPTY ring is remembered, as the empty mark. It is a real place to be
    // - a daemon that has just started has seated nobody - and treating it as
    // "never read" instead would make the next pass learn the end again and
    // drop the first transitions this router ever had.
    const last = runtime.eventsSeen.get(id)
    runtime.eventsSeen.set(id, walk.rows.length ? ringKey(walk.rows[0]) : '')
    // The first pass on a connection reads the ring only to learn where it is.
    // Recording it would put an instance's whole history into the log at the
    // moment somebody opened the page, dated to now - the same mistake the
    // diff makes against a cold cache, made with better data.
    if (last === undefined || walk.rows.length === 0) continue

    const fresh = unseen(walk.rows, last)
    const kept = fresh.slice(-MAX_PER_INSTANCE)
    if (fresh.length > kept.length) {
      out.push({
        instanceId: id,
        t: now,
        kind: 'omitted',
        text: `${fresh.length - kept.length} further change(s) in this pass are not listed`
      })
    }
    for (const entry of kept) {
      out.push({
        instanceId: id,
        t: appClock(entry, routerAt, now),
        kind: KIND[entry.kind] ?? entry.kind,
        text: sentence(entry)
      })
    }
  }

  return out
}

/** The instance's own name for the log line, or its id when it has none. */
function instanceName(runtime: BindingRuntime, id: string): string {
  const configured = runtime.cache.info?.configured ?? []
  return configured.find((entry) => entry.id === id)?.name || id
}

/**
 * The store's own write, for the road that already has its lines.
 *
 * Exported because both roads end here and only the ring road is async: a test
 * that builds a batch by hand puts it in through this, exactly as the diff
 * road's own tests do.
 */

/**
 * One instance's history, newest first.
 *
 * The store is this module's own record of what the daemon reported, and it is
 * the one thing about binding this side still keeps: the ring on the router is
 * two hundred long and lives in one process's memory, so nothing there can
 * answer "what happened to this instance yesterday". The index goes into the
 * row id because two events in the same millisecond are ordinary on a router
 * seating a LAN at once, and a table with duplicate keys drops rows.
 */
export function eventRows(runtime: BindingRuntime, idRaw: unknown) {
  const id = String(idRaw ?? '')
  return runtime.store
    .read()
    .events.map((entry, index) => ({ entry, index }))
    .filter(({ entry }) => entry[0] === id)
    .reverse()
    .map(({ entry, index }) => ({
      id: `${entry[1]}-${index}`,
      when: new Date(entry[1]).toISOString(),
      t: entry[1],
      kind: entry[2],
      text: entry[3]
    }))
}

/**
 * Put whatever happened since the last tick in the ring, and the tail of it in
 * the live log.
 *
 * Which witness answers is decided here: the daemon's own ring where the
 * package has one, and a comparison of the two `assignments` replies the caller
 * already holds where it does not.
 *
 * The store is the record and takes everything; the log is a window somebody
 * has open on one instance, so only the last few of a large batch are pushed to
 * it, with a line saying how many were skipped. Without that line a burst reads
 * as a quiet moment on a router that just reseated two hundred clients.
 */
export async function recordEvents(
  runtime: BindingRuntime,
  /** This tick's `info`, which is where the instance list and the clock come from. */
  info: WanbindInfo | null,
  previous: readonly WanbindAssignment[],
  current: readonly WanbindAssignment[],
  /**
   * Whether `previous` is a reply that actually happened.
   *
   * The empty list a cache carries before its first fetch is not a router with
   * nobody seated on it, so the DIFF road cannot run on the first tick. The
   * ring road can and does: it has its own first-sight rule, and skipping the
   * whole tick for it would cost a second tick before anything was recorded.
   */
  comparable: boolean
): Promise<void> {
  const capability = runtime.agent?.()
  if (capability && wanbindApi(capability) >= WANBIND_PAGING_API) {
    store(runtime, await fromDaemon(runtime, info))
    return
  }
  if (!comparable) return
  store(runtime, diffAssignments(previous, current))
}

/** Exported for the fallback road's own tests, and for nothing else. */
export function store(runtime: BindingRuntime, events: readonly BindingEvent[]): void {
  if (events.length === 0) return

  runtime.store.update((data) => {
    for (const event of events) {
      data.events.push([event.instanceId, event.t, event.kind, safe(event.text)])
    }
  })

  const byInstance = new Map<string, BindingEvent[]>()
  for (const event of events) {
    const batch = byInstance.get(event.instanceId) ?? []
    batch.push(event)
    byInstance.set(event.instanceId, batch)
  }

  for (const [instanceId, batch] of byInstance) {
    const name = instanceName(runtime, instanceId)
    if (batch.length > EMIT_LIMIT) {
      runtime.ctx.emit('bindingLog', {
        id: instanceId,
        data: `${new Date().toISOString()} [${name}] ${batch.length - EMIT_LIMIT} earlier event(s) omitted from the live log`
      })
    }
    for (const event of batch.slice(-EMIT_LIMIT)) {
      runtime.ctx.emit('bindingLog', {
        id: instanceId,
        data: `${new Date(event.t).toISOString()} [${name}] ${event.text}`
      })
    }
  }
}
