/**
 * `bm.agent capacity`: what the router has, against what its configuration
 * needs.
 *
 * The arithmetic is on the router and stays there. This module renders one
 * reply; it does not size anything itself, and it must not - a second model on
 * this side would be a second answer, and the two would differ on the day
 * somebody most needs one of them.
 *
 * Additive, so the agent's `apiVersion` did not move for it. An agent from
 * before 2.4.0 answers "Method not found", which the manager turns into the
 * sentence naming the update rather than into a failed call.
 *
 * Every top-level key is optional, because a refusal answers `{ok:false,
 * reason}` and nothing else; inside a part, a fact the router could not read
 * arrives as null rather than absent, and the records say which ones can.
 * `normalize.ts` is where null becomes something a page can render, and it is
 * the only place that decides what an absent fact looks like.
 */
import { AGENT_OBJECT, objectCall, type AgentCallResult, type AgentDeps } from './client'
import type { AgentRecords, AgentReplies } from './contract'

/** The first packages release whose agent publishes `capacity`. */
export const CAPACITY_AGENT_RELEASE = '2.4.0'

/**
 * Reading the router is a dozen small files, four uci packages and up to six
 * ubus calls, and the daemons answer on a two-second timeout of their own. A
 * refresh somebody pressed is worth waiting a little longer for than a poll.
 */
const CAPACITY_TIMEOUT_MS = 20_000

/**
 * The reply and its parts, as the contract records them.
 *
 * Generated since T83 (O114), not written here: the records are measured off
 * `ctl/capacity.uc`, `ctl/hardware.uc` and `model/capacity_*.uc`, and the
 * hand copy this replaced had drifted from them in the direction that costs
 * most - it said `load1` was always a number (the router sends null when
 * `/proc/loadavg` will not parse), and it had no room for the table band,
 * the per-port list or `swapKb`, which the router sends on every call.
 */
export type RawCapacity = AgentReplies.CapacityReply
export type RawCapacityFinding = AgentRecords.CapacityFinding
export type RawCapacityFix = AgentRecords.CapacityFix
export type RawCapacityTier = AgentRecords.CapacityTier
export type RawCapacityDimension = AgentRecords.CapacityDimension

/** Ask the router. `refresh` skips the agent's own ten-second cache. */
export function agentCapacity(
  deps: AgentDeps,
  refresh = false
): Promise<AgentCallResult<RawCapacity>> {
  return objectCall<RawCapacity>(
    deps,
    AGENT_OBJECT,
    'capacity',
    { refresh },
    CAPACITY_TIMEOUT_MS
  )
}
