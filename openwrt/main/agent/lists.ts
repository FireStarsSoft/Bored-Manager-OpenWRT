/**
 * Every list this module reads off the router, read to the end of it.
 *
 * One function per paged verb, each one `walkPages` with the two things only
 * this side knows: which key the rows arrive under, and which arguments the
 * verb takes besides the window. They live together rather than beside their
 * own object's wrappers because the property that matters is shared - a
 * surface asking for "the bindings" gets the bindings, not the first five
 * hundred of them - and one file is where that can be checked at a glance.
 *
 * There is no single-page wrapper left beside these. `wanbind-api.ts` and
 * `pppoe.ts` had one for each of these verbs; every one of them answered the
 * first five hundred rows and called that the router, so T73's review took them
 * out rather than leave the shorter name within reach of the next caller.
 *
 * `rules` is not here. The rule monitor has walked its own pages since 3.5.0
 * with a cap of its own (`scan/engine.ts`), because it merges band and table
 * fields across pages that no other list carries.
 */
import {
  AGENT_OBJECT,
  PPPOE_OBJECT,
  WANBIND_OBJECT,
  type AgentDeps
} from './client'
import { walkPages, type PageWalk, type WalkOptions } from './paging'
import type {
  AgentRecords,
  AgentReplies,
  PppoeReplies,
  WanbindRecords,
  WanbindReplies
} from './contract'
import type {
  WanbindAssignment,
  WanbindBinding,
  WanbindBindingsReply,
  WanbindLayoutReply,
  WanbindVerdict,
  WanbindWan,
  WanbindWansReply
} from './wanbind-types'
import type { WanbindWaitingReply } from './wanbind-monitor-types'
import type { PoolCarrier, PoolRow, PoolSessionsReply } from './pppoe'

/** One line of an instance's own history, as the daemon keeps it. */
export type WanbindEvent = WanbindRecords.Event

export type WanbindEventsReply = WanbindReplies.EventsReply

// ------------------------------------------------------------------ bm.wanbind

/** Who is on which WAN. `id` empty means every instance. */
export function wanbindAssignmentsAll(
  deps: AgentDeps,
  id = '',
  options: WalkOptions = {}
): Promise<PageWalk<WanbindAssignment, WanbindReplies.AssignmentsReply>> {
  return walkPages<WanbindAssignment, WanbindReplies.AssignmentsReply>(
    deps,
    WANBIND_OBJECT,
    'assignments',
    { instance: id },
    (reply) => ({ rows: reply.assignments, total: reply.total }),
    options
  )
}

/**
 * And who is not, with their place in the queue.
 *
 * `includeReserved` is off on the router and on here, because the table shows
 * them: a device an instance is deliberately leaving alone, because a
 * one-to-one binding already decides its address, is the hardest row on that
 * page to account for without a line saying so.
 */
export function wanbindWaitingAll(
  deps: AgentDeps,
  id = '',
  options: WalkOptions & { includeReserved?: boolean } = {}
): Promise<PageWalk<WanbindRecords.WaitingRow, WanbindWaitingReply>> {
  const { includeReserved, ...walk } = options
  return walkPages<WanbindRecords.WaitingRow, WanbindWaitingReply>(
    deps,
    WANBIND_OBJECT,
    'waiting',
    { instance: id, include_reserved: includeReserved === true },
    (reply) => ({ rows: reply.waiting, total: reply.total }),
    walk
  )
}

/**
 * Every binding the router has, refused and disabled ones included.
 *
 * Nothing is filtered on this side, which is why walking it matters: a section
 * the daemon will not accept installs no rule and appears nowhere else at all,
 * so a binding that fell off the end of page one would be one the operator
 * created, cannot see and cannot delete.
 */
export function wanbindBindingsAll(
  deps: AgentDeps,
  id = '',
  source = '',
  options: WalkOptions = {}
): Promise<PageWalk<WanbindBinding, WanbindBindingsReply>> {
  return walkPages<WanbindBinding, WanbindBindingsReply>(
    deps,
    WANBIND_OBJECT,
    'bindings',
    { id, source },
    (reply) => ({ rows: reply.bindings, total: reply.total }),
    options
  )
}

/** The router's own reading of its interfaces, with the evidence for each. */
export function wanbindLayoutAll(
  deps: AgentDeps,
  options: WalkOptions = {}
): Promise<PageWalk<WanbindVerdict, WanbindLayoutReply>> {
  return walkPages<WanbindVerdict, WanbindLayoutReply>(
    deps,
    WANBIND_OBJECT,
    'layout',
    {},
    (reply) => ({ rows: reply.interfaces, total: reply.total }),
    options
  )
}

/** The interfaces a WAN port or a carrier could be, for the forms that ask. */
export function wanbindWansAll(
  deps: AgentDeps,
  options: WalkOptions = {}
): Promise<PageWalk<WanbindWan, WanbindWansReply>> {
  return walkPages<WanbindWan, WanbindWansReply>(
    deps,
    WANBIND_OBJECT,
    'wans',
    {},
    (reply) => ({ rows: reply.wans, total: reply.total }),
    options
  )
}

/**
 * One instance's ring of transitions, newest first.
 *
 * New at `bm-wanbind` apiVersion 4 and there is no older spelling of it: the
 * ring is the daemon's, and before it existed this module built its own by
 * comparing two `assignments` replies. `wanbind/events.ts` is where the two
 * roads meet.
 */
export function wanbindEventsAll(
  deps: AgentDeps,
  id: string,
  options: WalkOptions = {}
): Promise<PageWalk<WanbindEvent, WanbindEventsReply>> {
  return walkPages<WanbindEvent, WanbindEventsReply>(
    deps,
    WANBIND_OBJECT,
    'events',
    { instance: id },
    (reply) => ({ rows: reply.events, total: reply.total }),
    options
  )
}

// -------------------------------------------------------------------- bm.pppoe

/** Every session of one pool, or of all of them. */
export function poolSessionsAll(
  deps: AgentDeps,
  id = '',
  scope: 'attention' | 'up' | 'down' | 'all' = 'all',
  options: WalkOptions = {}
): Promise<PageWalk<PoolRow, PoolSessionsReply>> {
  return walkPages<PoolRow, PoolSessionsReply>(
    deps,
    PPPOE_OBJECT,
    'sessions',
    { id, scope },
    (reply) => ({ rows: reply.sessions, total: reply.total }),
    options
  )
}

/** The devices a pool could dial over, as the router lists them. */
export function poolCarriersAll(
  deps: AgentDeps,
  options: WalkOptions = {}
): Promise<PageWalk<PoolCarrier, PppoeReplies.CarriersReply>> {
  return walkPages<PoolCarrier, PppoeReplies.CarriersReply>(
    deps,
    PPPOE_OBJECT,
    'carriers',
    {},
    (reply) => ({ rows: reply.carriers as PoolCarrier[] | undefined, total: reply.total }),
    options
  )
}

// -------------------------------------------------------------------- bm.agent
//
// ASK WHETHER THE VERB IS THERE BEFORE CALLING EITHER OF THESE. `devices` and
// `interfaces` arrived at 2.6.0 without moving the agent's `apiVersion`, so
// this object's paging floor - which is that same number - says "pages" on a
// 2.5.0 agent that has neither verb. The call then fails as an unknown method,
// which is a refusal rather than a wrong answer, but the sentence a surface
// gets is the shell's rather than this module's. `service/poll.ts`'s
// `usePollRoad` is the shape to copy: gate on the published method list.

/** Every lease the router is holding, joined with what the binder says of it. */
export function agentDevicesAll(
  deps: AgentDeps,
  options: WalkOptions = {}
): Promise<PageWalk<AgentRecords.DeviceRow, AgentReplies.DevicesReply>> {
  return walkPages<AgentRecords.DeviceRow, AgentReplies.DevicesReply>(
    deps,
    AGENT_OBJECT,
    'devices',
    {},
    (reply) => ({ rows: reply.devices, total: reply.total }),
    options
  )
}

/** The agent's own bounded netifd store, with the last sample's rates on it. */
export function agentInterfacesAll(
  deps: AgentDeps,
  options: WalkOptions = {}
): Promise<PageWalk<AgentRecords.IfaceRow, AgentReplies.InterfacesReply>> {
  return walkPages<AgentRecords.IfaceRow, AgentReplies.InterfacesReply>(
    deps,
    AGENT_OBJECT,
    'interfaces',
    {},
    (reply) => ({ rows: reply.interfaces, total: reply.total }),
    options
  )
}

export type { PageWalk, WalkOptions }
