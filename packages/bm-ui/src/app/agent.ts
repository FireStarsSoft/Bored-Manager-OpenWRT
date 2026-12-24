import { create } from 'zustand'

import { agent } from '../api/client.gen'
import { ask, supports } from '../api/run'
import { usePoll } from './usePoll'
import type { InfoReply } from '@contract/bm-agent.replies.gen'

/**
 * What `bm.agent info` last said, for the whole shell: the release in the top
 * bar, the features installed (`provides`), and `methods[]` - the list the
 * pages ask before calling a verb that arrived after 2.5.0 (O115: a method is
 * gated on the router naming it, never on `apiVersion` alone, because
 * `bm.agent` answers 3 at both 2.5.0 and 2.6.0).
 *
 * Asked when the shell mounts and every thirty seconds after; a page that
 * changes what the router runs (an update, an install) asks again at once.
 */
export type AgentInfo = InfoReply

type AgentStore = {
  info: AgentInfo | null
  /** The last ask's failure, or null when it answered. */
  error: string | null
}

export const useAgent = create<AgentStore>(() => ({ info: null, error: null }))

export const AGENT_POLL_MS = 30_000

let asking: Promise<void> | null = null

export function refreshAgent(): Promise<void> {
  if (asking) return asking
  asking = (async () => {
    const answer = await ask(agent.info, {})
    if (answer.ok) useAgent.setState({ info: answer.data, error: null })
    else useAgent.setState({ error: answer.error })
  })().finally(() => {
    asking = null
  })
  return asking
}

export function useAgentPoll(): void {
  usePoll(async () => {
    await refreshAgent()
    return Date.now()
  }, AGENT_POLL_MS)
}

/** Whether an installed feature package claims `capability` (`info.provides`). */
export function provides(info: AgentInfo | null, capability: string): boolean {
  return Array.isArray(info?.provides) && info.provides.includes(capability)
}

/**
 * How long a feature's first read waits for the agent's first answer. The
 * agent answers `info` from memory in milliseconds; this only bounds the case
 * where it is as slow as everything else, so a page's wait is not doubled.
 */
export const AGENT_WAIT_MS = 3000

/**
 * Whether a feature's daemon is worth asking at all: false once the agent has
 * answered without listing `capability`, because a router without the package
 * has no such object and every poll of it would fail. Until the agent's first
 * answer or failure that answer is waited for - sharing the shell's own ask,
 * for at most `AGENT_WAIT_MS` - so a page opened by its address asks nothing
 * of a daemon that was never installed. A router whose agent has not answered
 * is asked anyway: nothing says the daemon is missing.
 */
export async function worthAsking(capability: string): Promise<boolean> {
  const { info, error } = useAgent.getState()
  if (!info && error === null) {
    let timer: ReturnType<typeof setTimeout> | undefined
    await Promise.race([refreshAgent(), new Promise<void>((resolve) => (timer = setTimeout(resolve, AGENT_WAIT_MS)))])
    clearTimeout(timer)
  }
  const known = useAgent.getState().info
  return !known || provides(known, capability)
}

/** Whether this router's agent publishes `method` - O115's gate for everything newer than 2.5.0. */
export function agentCan(info: AgentInfo | null, method: string): boolean {
  return Array.isArray(info?.methods) && supports(info, 'bm.agent', method)
}
