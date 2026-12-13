import type { InstanceConfig, InstanceState } from '@contract/bm-wanbind.records.gen'
import type { InfoReply as WanbindInfo } from '@contract/bm-wanbind.replies.gen'
import { create } from 'zustand'

import { agent, wanbind } from '../api/client.gen'
import { ask, supports, version, type RunOptions } from '../api/run'
import { useAgent, worthAsking } from './agent'
import { refreshGuard } from './guard'
import { usePoll } from './usePoll'

/**
 * What `bm.wanbind info` last said, shared by the binding pages: the
 * instances as configured and as running, the hand-placed half's totals, the
 * kernel's verdict on the last writes, and whether the WAN facts every one of
 * those numbers is decided from have been read whole. Asked every five
 * seconds while a binding page is on screen, and at once after a write.
 */
type WanbindStore = { info: WanbindInfo | null; error: string | null }

export const useWanbind = create<WanbindStore>(() => ({ info: null, error: null }))

let asking: Promise<void> | null = null

export function refreshWanbind(): Promise<void> {
  if (asking) return asking
  asking = (async () => {
    // A router without bm-wanbind has no bm.wanbind to ask; the pages say so from the agent's answer instead.
    if (!(await worthAsking('binding'))) return
    const answer = await ask(wanbind.info, {})
    if (answer.ok) useWanbind.setState({ info: answer.data, error: null })
    else useWanbind.setState({ error: answer.error })
  })().finally(() => {
    asking = null
  })
  return asking
}

export const WANBIND_POLL_MS = 5000

export function useWanbindPoll(): void {
  usePoll(async () => {
    await refreshWanbind()
    return Date.now()
  }, WANBIND_POLL_MS)
}

/**
 * `run()`'s guard option for a write on `bm.wanbind` (design §6b, F08): the
 * key is the binder's (its `apiVersion` decides whether the verb takes
 * `guard`), the policy is the agent's (the one guard on the router), and a
 * write that armed is kept only after `info` has come back.
 */
export function wanbindGuard(method: string): NonNullable<RunOptions['guard']> {
  return {
    object: 'bm.wanbind',
    method,
    info: { apiVersion: useWanbind.getState().info?.apiVersion, guardPolicy: useAgent.getState().info?.guardPolicy },
    confirm: async () => {
      await agent.info({})
      await agent.guardConfirm({})
      await refreshGuard()
    }
  }
}

/**
 * Whether this bm-wanbind serves `method`. Its `info` carries no `methods[]`,
 * so the floor is the contract's `since` against the daemon's `apiVersion`.
 */
export function wanbindCan(info: WanbindInfo | null, method: string): boolean {
  return supports(info, 'bm.wanbind', method)
}

/**
 * Whether the daemon pages its lists (apiVersion 4, 2.6.0). An older one
 * answers each list whole to a call without the four paging keys - and would
 * refuse the call that carried them - so a page asks it the old way and pages
 * what came back itself.
 */
export function pagesItsLists(info: WanbindInfo | null): boolean {
  const v = version(info)
  return v !== null && v >= 4
}

/**
 * Whether instances and bindings are written from these pages: a 2.6.0 binder
 * or newer (apiVersion 4). The forms pick from the paged `wans` and `layout`,
 * which an older binder answers only whole - a pool's five hundred sessions in
 * one reply - so against an older one the pages show what is running and say
 * what to update, as the retired page did below 2.4.0.
 */
export function canEdit(info: WanbindInfo | null): boolean {
  return pagesItsLists(info)
}

/**
 * `auditing` off `info`: how far the binder has got reading the router's
 * interfaces while it has not read them whole (T79 added the key; a daemon
 * without it has always read them whole or said nothing).
 */
export function auditOf(info: WanbindInfo | null): { done: number; total: number } | null {
  const a = info?.auditing
  if (!a || typeof a !== 'object') return null
  const done = Number((a as { done?: unknown }).done)
  const total = Number((a as { total?: unknown }).total)
  return Number.isFinite(done) && Number.isFinite(total) && total > 0 ? { done, total } : null
}

/** False only when the daemon says outright that its WAN facts are not read whole - absent is an older daemon. */
export function factsRead(info: WanbindInfo | null): boolean {
  return info?.read !== false
}

/** One instance as a row: what the file says, and what the daemon is doing with it (null when nothing). */
export type InstanceRow = { id: string; config: InstanceConfig; live: InstanceState | null }

/**
 * `configured` joined with `instances` by id. `configured` is the whole file -
 * refused and switched-off sections included, which have no entry in
 * `instances` because neither has any state - so it is the list, and the live
 * half is hung off it.
 */
export function instancesOf(info: WanbindInfo | null): InstanceRow[] {
  const live = new Map<string, InstanceState>()
  for (const one of Array.isArray(info?.instances) ? info.instances : []) if (one && typeof one.id === 'string') live.set(one.id, one)
  const out: InstanceRow[] = []
  for (const one of Array.isArray(info?.configured) ? info.configured : []) {
    if (!one || typeof one.id !== 'string') continue
    out.push({ id: one.id, config: one, live: live.get(one.id) ?? null })
  }
  return out
}

/** The six figures over the binding pages (the retired page's tiles, less "Rules we wrote", which is the monitor's). */
export type Figures = { bound: number; held: number; waiting: number; byHand: number; instances: number; unverified: number | null }

/**
 * Both halves of the router added up, off one `info` reply so they are one
 * tick of one clock. Held is every binding that is neither on its own WAN nor
 * queued for one - parked, stranded, falling back, or shadowed - plus the
 * clients an instance holds out of its pool: four sentences in the table, and
 * none of them quietly left out of the count.
 */
export function figuresOf(info: WanbindInfo | null): Figures | null {
  if (!info) return null
  const core = info.core
  let bound = core ? core.bound : 0
  let held = core ? core.held + core.stranded + core.fallback + core.shadowed : 0
  let waiting = core ? core.waiting : 0
  for (const one of Array.isArray(info.instances) ? info.instances : []) {
    bound += one.bound
    held += one.held
    waiting += one.waiting
  }
  return {
    bound,
    held,
    waiting,
    byHand: core ? core.bindings : 0,
    instances: Array.isArray(info.configured) ? info.configured.length : 0,
    unverified: info.netlink ? info.netlink.unverified : null
  }
}

export function useWanbindInfo(): WanbindInfo | null {
  return useWanbind((state) => state.info)
}
