/**
 * The tick: one fetch from the daemon per fast sample, and the two snapshots
 * every surface renders from.
 *
 * The cache is the whole trick of this domain, exactly as it is next door in
 * `pppoe/`. Every surface reads it synchronously and one fetch per tick
 * refreshes it over the connection the module already has, so a page repaints
 * without a round trip of its own and a router that stops answering keeps its
 * last answers with `stale` set - a table somebody can still read rather than
 * one that went blank at the exact moment they went looking for the reason.
 *
 * Nothing in this file writes to the router. Not one call here changes
 * anything, and there is no fall back to writing: from 3.4.0 the daemon owns
 * the instances, the bindings and every ip rule, and a module that wrote one
 * anyway is what the whole rearrangement exists to remove. A failed call means
 * the rows are one tick stale, and the snapshot says so.
 */
import type { DirectRow } from './types'
import { recordEvents } from './events'
import { handoverPending } from './handover'
import { handoverNotice } from './handover-notice'
import {
  wanbindAssignmentsAll,
  wanbindBindingsAll,
  wanbindInfo,
  wanbindWaitingAll,
  type WanbindBindingsReply,
  type WanbindInfo
} from '../agent'
import { aggregateWans } from './pool'
import { routerNow } from './clock'
import { bindingRows, countDirectTotals, instanceRows } from './rows'
import { agentDeps, daemonProblem, daemonReady, emptyCache } from './runtime'
import type {
  BindingRuntime,
  BindingSnapshot,
  BindingWanAggregate,
  DirectSnapshot,
  DirectTotals
} from './types'

/** How old the cache may be before a view-triggered read refetches, ms. */
const CACHE_TTL_MS = 2_000

/** The sentence a call that failed without one gets, so no surface shows ''. */
const NO_ANSWER = 'The router did not answer.'

/**
 * The first call in this tick that did not work.
 *
 * One sentence rather than a joined list: the three calls go to one daemon over
 * one connection, so when a second one fails it has almost always failed for
 * the reason the first did, and a panel reading "X. X. X." is three copies of
 * one fact taking the room the fact needed.
 */
function firstError(
  ...results: ReadonlyArray<{ ok: boolean; error: string | null } | null>
): string {
  for (const result of results) {
    if (result && !result.ok) return result.error ?? NO_ANSWER
  }
  return ''
}

/**
 * Whether anybody is unseated, which decides the third round trip.
 *
 * `waiting` and `held` are the queue and the devices somebody took out of it.
 * The last clause is the one that is not obvious and is not decoration: a
 * device the instance is deliberately leaving alone because a one-to-one
 * binding already decides its address is in neither counter, and it is in the
 * daemon's waiting list with the sentence explaining itself. Asking only about
 * the two counters left the hardest question on the page - "this device has a
 * lease, is on the LAN, and is in none of these tables; where is it?" -
 * answered by an empty table.
 */
function anybodyUnseated(info: WanbindInfo): boolean {
  return info.instances.some(
    (state) => state.waiting > 0 || state.held > 0 || state.devices > state.bound
  )
}

/**
 * Fetch the daemon's answers, once, whatever the number of callers.
 *
 * Three round trips on a router with anybody unseated and two on one without,
 * because `waiting` is the only call whose answer is usually empty and it is
 * the only one that can be skipped from another call's own counts. `info`,
 * `assignments` and `bindings` go together: they describe one moment, and
 * fetching them in series would have the instance table and the seats it counts
 * come from two different passes.
 *
 * A call that fails keeps the slice already in the cache. Rows that are one
 * tick old are worth far more than an empty table, because the table is what
 * somebody is looking at to work out why the router has gone quiet, and
 * blanking it answers that with "there is nothing on this router" - the one
 * thing this module must never say by accident.
 */
export function refreshCache(runtime: BindingRuntime, force = false): Promise<void> {
  if (runtime.fetching) return runtime.fetching
  if (!force && Date.now() - runtime.cache.fetchedAt < CACHE_TTL_MS) return Promise.resolve()

  runtime.fetchStartedAt = Date.now()

  const generation = runtime.generation

  const run = async (): Promise<void> => {
    // Held before anything replaces it: the per-instance history is written
    // from the difference between two replies, and the cache below is the only
    // copy of the older one.
    const previous = runtime.cache

    if (!runtime.ctx.connected) {
      // Stale, not empty, and only once there is something to be stale about:
      // these are still this router's rows, and they become right again the
      // moment it answers. Emptying them would report a disconnected machine as
      // a router with no binding on it.
      if (runtime.cache.fetchedAt) {
        runtime.cache.stale = true
        runtime.cache.error = 'The router is not connected.'
      }
      return
    }

    // Before anything is read, and after the connection is known.
    //
    // This module used to write instances and one-to-one bindings itself and
    // kept a record of each. The router owns both now, and the daemon sweeps
    // its own priority bands - so on a machine upgraded from 3.3.x, every
    // binding in that document is a rule the daemon will remove within thirty
    // seconds and a section nothing will ever create. Offering them here is the
    // whole of what makes that upgrade keep working, and it has to happen
    // before the refresh decides what the router has.
    //
    // It answers rather than raises: a handover that could not finish is a
    // sentence on the page and another attempt on the next tick, not a reason
    // to abandon the rows.
    const handed = await handoverPending(runtime)

    if (generation !== runtime.generation) return

    runtime.handover = handed

    if (!daemonReady(runtime)) {
      // No daemon is not staleness: there is nothing to be stale about, and the
      // rows that were here belong to a router that has since had the package
      // removed or replaced. The sentence goes on the snapshot's `daemon`
      // field, which is the only thing that can tell an empty table on a router
      // with no instances from one on a router with no daemon to have any.
      //
      // The handover verdict above survives it, on the runtime rather than in
      // this cache: "there are no packages on this router, so the bindings you
      // remember are ones nothing is maintaining" is exactly the sentence a
      // cleared cache would throw away.
      runtime.cache = emptyCache()
      return
    }

    const deps = agentDeps(runtime)
    // Walked, not asked once. From 2.6.0 both of these answer a window of five
    // hundred rows, and a router with four instances over a five-thousand
    // session pool has more seats than that - so one call is the first page of
    // the assignments and a bindings table missing every section past it. The
    // walk costs a round trip per five hundred rows and nothing at all on the
    // ordinary router, which fits in one.
    const [info, assignments, bindings] = await Promise.all([
      wanbindInfo(deps),
      wanbindAssignmentsAll(deps),
      wanbindBindingsAll(deps)
    ])

    if (generation !== runtime.generation) return

    if (!info.ok || !info.data) {
      // `info` is the one call the rest is built around - the instance rows,
      // the per-instance warning thresholds, and the decision about the third
      // round trip all come from it - so without it there is no tick, and
      // whatever the other two returned describes a router this module could
      // not otherwise account for.
      runtime.cache.stale = true
      runtime.cache.error = info.error ?? NO_ANSWER
      return
    }

    // Asked of the reply rather than of the cache, which is not fussiness: the
    // cache is not replaced until every call is in, so writing this answer into
    // it first would leave a surface reading between the two awaits a set of
    // fresh counts under the previous tick's timestamp.
    // `includeReserved`, because the table shows them: a device an instance is
    // deliberately leaving alone, because a one-to-one binding already decides
    // its address, is the hardest row on that page to account for without a
    // line saying so. The router leaves them out by default - on a machine
    // with five hundred bindings under four instances they were most of the
    // answer, and none of them is waiting for anything.
    const waiting = anybodyUnseated(info.data)
      ? await wanbindWaitingAll(deps, '', { includeReserved: true })
      : null

    if (generation !== runtime.generation) return

    // What changed between this reply and the last one, before the cache stops
    // holding the last one.
    //
    // `fetchedAt` is what makes this safe rather than a nicety: the empty list
    // a cache carries before its first fetch is not a router with nobody
    // seated on it, and diffing against it would write "assigned" into the
    // history for every client on the router - once per reconnect, once per
    // module reset, once per switch back to a machine.
    if (assignments.ok) {
      await recordEvents(
        runtime,
        info.data,
        previous.assignments,
        assignments.rows,
        previous.fetchedAt > 0 && previous.info !== null
      )
    }

    runtime.cache = {
      info: info.data,
      assignments: assignments.ok ? assignments.rows : runtime.cache.assignments,
      // An empty list rather than the previous one when the call was skipped:
      // it was skipped precisely because the daemon says nobody is unseated,
      // which makes empty the answer rather than the absence of one.
      waiting: waiting ? (waiting.ok ? waiting.rows : runtime.cache.waiting) : [],
      // The first page's reply with every page's rows in it: the counts, the
      // priority band and the per-instance bands describe the router rather
      // than the window, and the rows are now all of them.
      bindings:
        bindings.ok && bindings.first
          ? { ...bindings.first, bindings: bindings.rows }
          : runtime.cache.bindings,
      fetchedAt: Date.now(),
      stale: false,
      error: firstError(assignments, bindings, waiting)
    }
  }

  const fetching = run()
    .catch((error) => {
      if (generation !== runtime.generation) return
      runtime.cache.stale = true
      runtime.cache.error = error instanceof Error ? error.message : String(error)
    })
    .finally(() => {
      if (runtime.fetching === fetching) {
        runtime.fetching = null
        runtime.fetchStartedAt = 0
      }
    })

  runtime.fetching = fetching
  return fetching
}

// ------------------------------------------------------------------ snapshots

/**
 * Whether this router keeps its own WAN Binding, as the page has to read it.
 *
 * Gated on the connection because a machine nobody is talking to has no verdict
 * about it: `bindingDaemonProblem` would answer for the empty capability and
 * the page would open on "there is no binding daemon on this router" about a
 * router that has not been asked. The empty problem is what `runtime.ts` uses
 * for "not looked yet", and this is the other place that state is real.
 */
function daemonState(runtime: BindingRuntime): { ready: boolean; problem: string } {
  if (!runtime.ctx.connected) return { ready: false, problem: '' }
  const ready = daemonReady(runtime)
  return { ready, problem: ready ? '' : daemonProblem(runtime) }
}

/**
 * Something the operator has to be told that is not a failed call.
 *
 * Both of these are a router answering perfectly and disagreeing, which is why
 * they are not `lastError`: folding them in would have the page's error panel
 * report silence from a router that is talking. The switched-off half comes
 * first because it explains every other number on the page at once - no client
 * is being seated, and every instance reads `stopped` for one reason rather
 * than for its own.
 */
function bindingNotice(runtime: BindingRuntime): string {
  // Built before every branch below and joined in front of whatever else this
  // half has to say. The handover sentence is about records this module is
  // still holding, which is true whether or not the router answered - and on
  // the one router where it matters most, the one with no packages on it yet,
  // every branch below has nothing to say at all.
  //
  // `'instance'`, because this is the instance half's notice. It asked for the
  // one-to-one wording, which meant a 3.3.x user with instances was told
  // nothing at all about them - and a user with both kinds read the one-to-one
  // count on the instance tab.
  const handed = handoverNotice(runtime.handover, 'instance')
  const info = runtime.cache.info

  if (!info) return handed

  if (!info.enabled && info.configured.length > 0) {
    return join(
      handed,
      "The instance half of the router's binding daemon is switched off, so no client is being seated. One-to-one bindings are still maintained."
    )
  }

  const refused = info.configured.filter((config) => !config.usable).length

  if (refused > 0) {
    return join(
      handed,
      refused === 1
        ? 'The router refused one instance; its row says why.'
        : `The router refused ${refused} instances; each row says why.`
    )
  }

  return handed
}

/** Two sentences, or whichever of them there is. */
function join(first: string, second: string): string {
  if (!first) return second
  if (!second) return first
  return `${first} ${second}`
}

/**
 * The same for the one-to-one half, and the first line is the one that stops
 * work rather than merely describing it: while the band is unusable the daemon
 * will not allocate a priority, so every create is going to be refused after
 * somebody has typed an address into a form.
 */
function directNotice(runtime: BindingRuntime): string {
  const handed = handoverNotice(runtime.handover, 'binding')
  const reply = runtime.cache.bindings

  if (!reply) return handed

  if (!reply.band.usable) {
    return join(
      handed,
      `The router will not allocate one-to-one rule priorities: ${reply.band.reason ?? 'it did not say why'}`
    )
  }

  if (!reply.maintained) {
    return join(
      handed,
      'The router is not maintaining one-to-one bindings, so the rows below are sections rather than rules in force.'
    )
  }

  const core = runtime.cache.info?.core

  return join(handed, core && !core.ready && core.reason ? core.reason : '')
}

/**
 * Build the instance half's payload and keep it on the runtime.
 *
 * `t` is the cache's own timestamp rather than the moment this ran, which is
 * the whole reason it lives on the cache: a failed fetch leaves it where it
 * was, and stamping these rows with the time of the failure would make the
 * staleness indicator report fresh data about a router that has moved on.
 *
 * `hookOk` is false for a partial answer as readily as for a total one. Two of
 * the three calls landing is still a call that failed, and the rows built from
 * the third are the previous tick's.
 *
 * No clock is taken. Nothing on an instance row counts from a moment - the
 * durations are all in the drawer tables and the one-to-one rows - so a `now`
 * here would only be a second timestamp for one tick to be inconsistent about.
 */
export function bindingSnapshot(runtime: BindingRuntime): BindingSnapshot {
  const cache = runtime.cache
  const rows = instanceRows(cache.info, runtime.service.latestModel(), cache.assignments)
  const notice = bindingNotice(runtime)
  runtime.latestBinding = {
    t: cache.fetchedAt,
    hookOk: !cache.stale && cache.error === '',
    lastError: cache.error,
    rows,
    wans: aggregateWans(rows.map((row) => row.wan)),
    daemon: daemonState(runtime),
    // Omitted rather than sent empty: the page's only test for "is there
    // anything to say here" is `exists`, which an empty string passes - and a
    // note with a blank sentence under it is worse than no note.
    ...(notice ? { notice } : {})
  }
  return runtime.latestBinding
}

export function directSnapshot(runtime: BindingRuntime): DirectSnapshot {
  const cache = runtime.cache
  const notice = directNotice(runtime)
  runtime.latestDirect = {
    t: cache.fetchedAt,
    hookOk: !cache.stale && cache.error === '',
    lastError: cache.error,
    totals: countDirectTotals(directRows(runtime)),
    ...(notice ? { notice } : {})
  }
  return runtime.latestDirect
}

/**
 * The one-to-one rows, built once per fetch.
 *
 * Memoised on the cache's own timestamp rather than on a clock: two readers in
 * one tick - the totals above and the table's own fetch - would otherwise build
 * five hundred rows twice, and every tick would rebuild them whether or not the
 * router had answered since.
 */
export function directRows(runtime: BindingRuntime): DirectRow[] {
  const at = runtime.cache.fetchedAt

  if (runtime.directRows && runtime.directRows.at === at) return runtime.directRows.rows

  // The router's clock, not this machine's: every `since` in that reply came
  // from the router, and the two can disagree by years on a box with no NTP.
  const rows = bindingRows(runtime.cache.bindings, routerNow(runtime.cache.info))
  runtime.directRows = { at, rows }
  return rows
}

/**
 * Push both payloads on the two streams the pages already listen on.
 *
 * Emitted together, because the instance table and the one-to-one table are two
 * halves of one router: they are built from one cache and a tick that sent one
 * without the other would show a seat and the binding reserving its address as
 * belonging to different moments.
 */
export function emitSnapshots(runtime: BindingRuntime): void {
  runtime.ctx.emit('binding', bindingSnapshot(runtime))
  runtime.ctx.emit('direct', directSnapshot(runtime))
}

/**
 * A fetch that has been outstanding longer than a whole interval.
 *
 * The case this exists for is a router that accepts the connection and then
 * says nothing: the call does not fail, it simply never comes back, and every
 * tick after it would emit nothing at all. Marking the cache stale here is what
 * puts the sentence on the page at the tick it stopped answering rather than at
 * the tick the transport finally gives up.
 */
function fetchHung(runtime: BindingRuntime, now: number): boolean {
  if (!runtime.fetching || runtime.fetchStartedAt <= 0) return false

  const budget = Math.max(1_000, runtime.ctx.fastIntervalMs('openwrt'))

  if (now - runtime.fetchStartedAt <= budget) return false
  if (runtime.cache.stale) return false

  const waited = Math.round((now - runtime.fetchStartedAt) / 1_000)

  runtime.cache.stale = true
  runtime.cache.error = `The router has not answered for ${waited}s.`
  return true
}

/**
 * Called after the fast sweep replaced its model: refresh from the daemon and
 * emit when it lands.
 *
 * One emit per tick, on each of the two streams. It used to be two - one
 * immediately and one when the fetch landed - which at five hundred bindings
 * meant every tick pushed two full payloads onto a stream where the second
 * differed from the first only in having newer numbers. The case the immediate
 * emit was there for is a fetch that hangs, and `fetchHung` covers that one
 * without paying for it on every tick that does not.
 */
export function onSample(runtime: BindingRuntime): void {
  if (fetchHung(runtime, Date.now())) {
    emitSnapshots(runtime)
    return
  }

  void refreshCache(runtime).then(() => emitSnapshots(runtime))
}

// ------------------------------------------------------------- what others ask

/** Every instance's pool as one set of counts; see `BindingWanAggregate`. */
export function totals(runtime: BindingRuntime): BindingWanAggregate {
  return runtime.latestBinding.wans
}

export function directTotals(runtime: BindingRuntime): DirectTotals {
  return runtime.latestDirect.totals
}

/** Which line one device leaves by, and whose doing that is. */
export interface BindingDeviceView {
  wan: string
  /** Empty for an address a hand-placed binding decides; see `deviceView`. */
  instanceId: string
  instanceName: string
}

/**
 * Address -> the WAN it leaves by, for the dashboard's device table.
 *
 * Both halves, keyed by address, because the question that table asks of every
 * lease is "which line does this device use" and a hand-bound device uses one.
 * It used to be answered by reading the ip rules back out of the sweep and
 * filtering them to the instance band, which meant a one-to-one binding showed
 * as no WAN at all - and on 3.4.0 there are no rules of this module's to read
 * anyway.
 *
 * A manual binding's `instanceId` is empty and that is load-bearing rather than
 * missing: the row offers Reassign and Unassign from it, and both are
 * meaningless for an address somebody pinned by hand. Derived seats are left to
 * the assignments, which name their instance and win any address the two
 * somehow both claim.
 */
export function deviceView(runtime: BindingRuntime): Map<string, BindingDeviceView> {
  const names = new Map<string, string>()
  for (const config of runtime.cache.info?.configured ?? []) {
    names.set(config.id, config.name || config.id)
  }

  const view = new Map<string, BindingDeviceView>()
  for (const binding of runtime.cache.bindings?.bindings ?? []) {
    // Enabled and on an address, whatever state it is in. A held binding still
    // decides where that device goes - nowhere - and reporting it as unbound
    // would put it back among the devices nothing has claimed.
    if (binding.source !== 'manual' || !binding.enabled || !binding.ip) continue
    view.set(binding.ip, { wan: binding.wan, instanceId: '', instanceName: '' })
  }
  for (const seat of runtime.cache.assignments) {
    if (!seat.ip) continue
    view.set(seat.ip, {
      wan: seat.wan,
      instanceId: seat.instance,
      instanceName: names.get(seat.instance) ?? seat.instance
    })
  }
  return view
}

/**
 * What the rule monitor needs to tell this module's own rules from everybody
 * else's.
 *
 * All three lists are the router's own answers rather than anything kept here,
 * which is the point: this module holds no record of an instance or a binding
 * any more, so a monitor working from records would have called every rule the
 * daemon wrote a foreign one - in this module's own voice, about its own
 * daemon's work, with advice to go and remove it.
 */
export interface BindingMonitorInput {
  /** Each instance's priority band and catch-all, as the daemon allocated it. */
  instances: WanbindBindingsReply['instances']
  /** The one-to-one rules the daemon is holding, with the address each is on. */
  bindings: Array<{ id: string; name: string; wan: string; ip: string; pref: number }>
  /** Every address an instance has seated, and where. */
  assignments: Array<{ ip: string; wan: string; instance: string }>
}

export function monitorInput(runtime: BindingRuntime): BindingMonitorInput {
  const reply = runtime.cache.bindings
  return {
    instances: reply?.instances ?? [],
    bindings: (reply?.bindings ?? [])
      // A rule the daemon has actually written: an address, and a priority it
      // managed to allocate. A refused or disabled section holds nothing, and
      // claiming its address would have the monitor attribute somebody else's
      // rule on that address to this module.
      .filter((binding) => binding.enabled && binding.ip && binding.pref > 0)
      .map((binding) => ({
        id: binding.id,
        name: binding.name || binding.id,
        wan: binding.wan,
        ip: binding.ip,
        pref: binding.pref
      })),
    assignments: runtime.cache.assignments
      .filter((seat) => seat.ip)
      .map((seat) => ({ ip: seat.ip, wan: seat.wan, instance: seat.instance }))
  }
}
