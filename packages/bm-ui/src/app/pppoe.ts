import type { InfoReply as PppoeInfo } from '@contract/bm-pppoe.replies.gen'
import { create } from 'zustand'

import { agent, pppoe } from '../api/client.gen'
import { ask, type RunOptions } from '../api/run'
import { useAgent, worthAsking } from './agent'
import { refreshGuard } from './guard'
import { usePoll } from './usePoll'

/**
 * The pool daemon's `info`, asked for without its member lists
 * (`members:false`), shared by the two PPPoE pages: the list and a pool's own
 * page both draw from it, and the pool page asks for one pool's member VLANs
 * only when its editor opens. Asked every five seconds while a page shows it.
 */
type PppoeStore = { info: PppoeInfo | null; error: string | null }

export const usePppoe = create<PppoeStore>(() => ({ info: null, error: null }))

let asking: Promise<void> | null = null

export function refreshPppoe(): Promise<void> {
  if (asking) return asking
  asking = (async () => {
    // A router without bm-pppoe-pool has no bm.pppoe to ask; the pages say so from the agent's answer instead.
    if (!(await worthAsking('pppoe'))) return
    const answer = await ask(pppoe.info, { members: false })
    if (answer.ok) usePppoe.setState({ info: answer.data, error: null })
    else usePppoe.setState({ error: answer.error })
  })().finally(() => {
    asking = null
  })
  return asking
}

export const PPPOE_POLL_MS = 5000

export function usePppoePoll(): void {
  usePoll(async () => {
    await refreshPppoe()
    return Date.now()
  }, PPPOE_POLL_MS)
}

/**
 * `run()`'s guard option for a write on `bm.pppoe` (design §6b, F08): the key
 * is the pool daemon's (its `apiVersion` decides whether the verb takes
 * `guard`), the policy is the agent's (the one guard on the router), and a
 * write that armed is kept only after `info` has come back.
 */
export function pppoeGuard(method: string): NonNullable<RunOptions['guard']> {
  return {
    object: 'bm.pppoe',
    method,
    info: { apiVersion: usePppoe.getState().info?.apiVersion, guardPolicy: useAgent.getState().info?.guardPolicy },
    confirm: async () => {
      await agent.info({})
      await agent.guardConfirm({})
      await refreshGuard()
    }
  }
}
