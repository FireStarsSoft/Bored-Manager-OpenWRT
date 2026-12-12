/**
 * The router-wide scale limits, driven through the agent.
 *
 * `tune_get`/`tune_set` arrived with packages 2.1.0, and the agent's
 * `apiVersion` deliberately did not move for them: bumping it would make every
 * 3.0.x module in the field read the new agent as unusable and lose the pool
 * daemon with it. So these calls are gated on the agent's *release*, which the
 * probe already carries, and an agent that answers "Method not found" anyway
 * is translated into the sentence that names the fix.
 *
 * What travels is an allowlist mirrored from `bm.tune` on the router:
 * conntrack_max, the three neighbour-cache thresholds, and fw4's flow
 * offload. The daemon validates bounds and ordering again - this side's
 * checks exist so a typo is refused while the person is still looking at the
 * form, not in a notification.
 */
import type { AgentCapability } from '../probe'
import { AGENT_OBJECT, objectCall, type AgentCallResult, type AgentDeps } from './client'
import { releaseAtLeast } from './release'
import type { AgentRecords, AgentReplies } from './contract'

/** The first packages release whose agent publishes tune_get/tune_set. */
export const TUNE_AGENT_RELEASE = '2.1.0'

/** Writing sysctls is instant; the fw4 reload behind flow_offload is not. */
const TUNE_TIMEOUT_MS = 60_000

/**
 * Whether the agent's release is at least `minimum`, part by part. An
 * unparseable part reads as older, because "cannot tell" must never unlock a
 * call the router may not have.
 *
 * The comparison itself is `agent/release.ts releaseAtLeast`; this adds the
 * one thing a capability brings with it, that an unusable agent is never at
 * least anything. Until T85 the loop was written out here a second time.
 */
export function agentAtLeast(capability: AgentCapability, minimum: string): boolean {
  if (!capability.usable) return false
  return releaseAtLeast(String(capability.release ?? ''), minimum)
}

/**
 * What the router holds right now; null where it could not be read.
 *
 * The contract's own record since T83 (O114), not a copy of it: this file used
 * to spell the three reply shapes out by hand, and a hand copy is the one that
 * drifts - the contract measures each field off `ctl/tune.uc`, and
 * `contract:check` holds that measurement to the recorded replies.
 */
export type TuneValues = AgentRecords.TuneValues

/** `tune_get`: the values, what the drop-in pins across reboots, and where. */
export type TuneState = AgentReplies.TuneGetReply

/** `tune_set`: the limits it wrote (their read-back) and the flow-offload flag, if one was asked for. */
export type TuneApplied = AgentReplies.TuneSetReply

/** The subset a caller wants changed. Absent keys are left alone. */
export interface TuneWanted {
  conntrackMax?: number
  gcThresh1?: number
  gcThresh2?: number
  gcThresh3?: number
  flowOffload?: boolean
}

export function tuneGet(deps: AgentDeps): Promise<AgentCallResult<TuneState>> {
  return objectCall<TuneState>(deps, AGENT_OBJECT, 'tune_get')
}

export function tuneSet(deps: AgentDeps, wanted: TuneWanted): Promise<AgentCallResult<TuneApplied>> {
  const args: Record<string, unknown> = {}
  if (typeof wanted.conntrackMax === 'number') args.conntrack_max = Math.trunc(wanted.conntrackMax)
  if (typeof wanted.gcThresh1 === 'number') args.gc_thresh1 = Math.trunc(wanted.gcThresh1)
  if (typeof wanted.gcThresh2 === 'number') args.gc_thresh2 = Math.trunc(wanted.gcThresh2)
  if (typeof wanted.gcThresh3 === 'number') args.gc_thresh3 = Math.trunc(wanted.gcThresh3)
  if (typeof wanted.flowOffload === 'boolean') args.flow_offload = wanted.flowOffload

  return objectCall<TuneApplied>(deps, AGENT_OBJECT, 'tune_set', args, TUNE_TIMEOUT_MS)
}
