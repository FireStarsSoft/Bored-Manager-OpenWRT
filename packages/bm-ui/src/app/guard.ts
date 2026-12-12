import { useEffect, useState } from 'react'
import { create } from 'zustand'

import { agent } from '../api/client.gen'
import { ask, run, type RunOptions } from '../api/run'
import { useAgent } from './agent'
import { usePoll } from './usePoll'

/**
 * The commit-confirm guard as the page knows it (design §5.2, §6b; design-tokens.json
 * §6 `GuardBar`). Two clocks, doing different things, as the retired LuCI
 * banner had them: every five seconds the router is ASKED (`guard_status`);
 * every second the page only does arithmetic on the answer it already has,
 * so the countdown moves once a second without a call once a second. The
 * number it counts down is the router's own `remaining`, worked out against
 * the router's clock - a browser whose clock disagrees still sees the right
 * number of seconds.
 *
 * A poll that fails keeps the last reading and says so (`silent`): a
 * countdown that vanished because one poll failed would be the single most
 * alarming thing these pages could do, and it would be a lie.
 */

export const GUARD_POLL_MS = 5000
/** Under this many seconds the countdown is drawn as expiring. */
export const GUARD_EXPIRING_S = 30

export type GuardReading = {
  armed: boolean
  snapshot: string | null
  reason: string | null
  /** Seconds left when the router answered. */
  remaining: number
}

type GuardStore = {
  reading: GuardReading | null
  /** When that reading arrived, by this page's clock. */
  readAt: number
  /** The sentence of the last poll that failed, or null when the last one answered. */
  silent: string | null
}

export const useGuardStore = create<GuardStore>(() => ({ reading: null, readAt: 0, silent: null }))

type StatusReply = { armed?: unknown; snapshot?: unknown; reason?: unknown; remaining?: unknown }

export function readingOf(reply: StatusReply): GuardReading {
  const text = (value: unknown) => (typeof value === 'string' && value.trim() ? value : null)
  return {
    armed: reply.armed === true,
    snapshot: text(reply.snapshot),
    reason: text(reply.reason),
    remaining: typeof reply.remaining === 'number' && Number.isFinite(reply.remaining) ? reply.remaining : 0
  }
}

let asking: Promise<void> | null = null

/** Asks the router now - after a write that may have armed it, or a Keep/Undo. One call at a time. */
export function refreshGuard(): Promise<void> {
  if (asking) return asking
  asking = (async () => {
    const answer = await ask(agent.guardStatus, {})
    if (answer.ok) useGuardStore.setState({ reading: readingOf(answer.data), readAt: Date.now(), silent: null })
    else useGuardStore.setState({ silent: answer.error })
  })().finally(() => {
    asking = null
  })
  return asking
}

/** Keeps the pending change: `guard_confirm`, then a fresh reading. */
export async function keepChanges() {
  const ran = await run(agent.guardConfirm, {})
  await refreshGuard()
  return ran
}

/** Puts the configuration back now: `guard_cancel`, then a fresh reading. */
export async function undoChanges() {
  const ran = await run(agent.guardCancel, {})
  await refreshGuard()
  return ran
}

/**
 * `run()`'s guard option for a write on `bm.agent` (design §6b, F08, F20): the
 * write is armed when the router can be asked to (its `guardPolicy` and an
 * `apiVersion` that carries the key), and a write that armed is kept only
 * after an `info` read has come back - a change that cut this page off from
 * the router is never confirmed from it, and the countdown puts it back.
 */
export function agentGuard(method: string): NonNullable<RunOptions['guard']> {
  return {
    object: 'bm.agent',
    method,
    info: useAgent.getState().info,
    confirm: async () => {
      await agent.info({})
      await agent.guardConfirm({})
      await refreshGuard()
    }
  }
}

/** The five-second poll - mounted once, by the shell. Paused while the page is hidden (`usePoll`). */
export function useGuardPoll(): void {
  usePoll(async () => {
    await refreshGuard()
    return Date.now()
  }, GUARD_POLL_MS)
}

export type GuardStatus = 'unknown' | 'silent' | 'idle' | 'armed' | 'expiring' | 'expired'

export type GuardView = {
  status: GuardStatus
  /** Seconds left, recomputed every second while armed. */
  remaining: number
  snapshot: string | null
  reason: string | null
  /** The last poll's failure while a reading is still shown, or null. */
  stale: string | null
}

export function viewOf(reading: GuardReading | null, readAt: number, silent: string | null, now: number): GuardView {
  if (!reading) {
    return { status: silent ? 'silent' : 'unknown', remaining: 0, snapshot: null, reason: null, stale: silent }
  }
  const remaining = reading.remaining - Math.max(0, now - readAt) / 1000
  const status: GuardStatus = !reading.armed ? 'idle' : remaining <= 0 ? 'expired' : remaining < GUARD_EXPIRING_S ? 'expiring' : 'armed'
  return { status, remaining: Math.max(0, remaining), snapshot: reading.snapshot, reason: reading.reason, stale: silent }
}

/** The guard as the bar draws it, repainted every second while it is armed. */
export function useGuardView(): GuardView {
  const reading = useGuardStore((s) => s.reading)
  const readAt = useGuardStore((s) => s.readAt)
  const silent = useGuardStore((s) => s.silent)
  const [now, setNow] = useState(() => Date.now())
  const armed = reading?.armed === true
  useEffect(() => {
    setNow(Date.now())
    if (!armed) return
    const timer = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [armed, readAt])
  return viewOf(reading, readAt, silent, Math.max(now, readAt))
}
