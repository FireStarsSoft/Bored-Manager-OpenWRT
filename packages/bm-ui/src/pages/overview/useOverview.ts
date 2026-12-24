import { agent, pppoe, wanbind } from '../../api/client.gen'
import { ask, type Asked } from '../../api/run'
import { provides, type AgentInfo } from '../../app/agent'
import { usePoll } from '../../app/usePoll'
import type { StatsReply as AgentStats } from '@contract/bm-agent.replies.gen'
import type { InfoReply as PppoeInfo, StatsReply as PppoeStats } from '@contract/bm-pppoe.replies.gen'
import type { InfoReply as WanbindInfo, StatsReply as WanbindStats } from '@contract/bm-wanbind.replies.gen'

/**
 * The Overview's reads, on the page's five-second poll (design §6b).
 *
 * Every daemon is asked on its own, and an answer is kept per daemon, because
 * the page's first job is to say which of them is doing its work - one that
 * does not answer is a card saying so, never a hole in the page. A feature is
 * asked only when `info.provides` says its package is installed: a router
 * without bm-wanbind has nothing to ask, and asking would read as "not
 * answering" about a daemon that was never there.
 */
export const OVERVIEW_POLL_MS = 5000

export type Daemons = {
  agentStats: Asked<AgentStats> | null
  wanbind: Asked<WanbindInfo> | null
  wanbindStats: Asked<WanbindStats> | null
  pppoe: Asked<PppoeInfo> | null
  pppoeStats: Asked<PppoeStats> | null
}

/**
 * One round of the daemons' own reads; `null` for a feature that is not
 * installed. The pool daemon's `info` - which carries account names - is
 * asked only on the 2.5.0 road (`legacy`), where it is the only place the
 * session counts are; the page never draws a name from it.
 */
export async function readDaemons(info: AgentInfo | null, legacy: boolean): Promise<Daemons> {
  const binding = provides(info, 'binding')
  const pool = provides(info, 'pppoe')
  const [agentStats, wanbindInfo, wanbindStats, pppoeInfo, pppoeStats] = await Promise.all([
    ask(agent.stats, {}),
    binding ? ask(wanbind.info, {}) : null,
    binding ? ask(wanbind.stats, {}) : null,
    pool && legacy ? ask(pppoe.info, { members: false }) : null,
    pool ? ask(pppoe.stats, {}) : null
  ])
  return { agentStats, wanbind: wanbindInfo, wanbindStats, pppoe: pppoeInfo, pppoeStats }
}

export function useDaemons(info: AgentInfo | null, legacy: boolean): Daemons | null {
  return usePoll(() => readDaemons(info, legacy), OVERVIEW_POLL_MS)
}

/**
 * `bm.agent dashboard` with `watch: true` - it arms the agent's five-second
 * sampler for sixty seconds, so the series keeps filling while this page is
 * open and stops a minute after it closes. Only asked when the agent names the
 * verb (O115, `agentCan`).
 */
export function useDashboard(enabled: boolean) {
  return usePoll(async () => {
    if (!enabled) return null
    const answer = await ask(agent.dashboard, { watch: true })
    // Capture once on receipt: unrelated renders must not move old samples.
    return { ...answer, receivedAt: Date.now() }
  }, OVERVIEW_POLL_MS)
}

/** The snapshot history, which is the router's own record of what changed it - asked every thirty seconds. */
export function useSnapshots() {
  return usePoll(() => ask(agent.configList, {}), 30_000)
}
