import { useEffect, useRef, useState } from 'react'

import { usePageVisible, useSession } from '../api/session'

/**
 * Reads only while the host and document are visible, including the first
 * request. Returning to view reads immediately. `read` must not reject
 * (`ask()` never does). Replies from a stopped effect cannot update the page.
 *
 * A page behind the sign-in dialog is not on screen either (T77): once a
 * session has ended, every poll holds its last answer instead of asking a
 * router that would refuse each call, and asks again the moment the person
 * has signed back in.
 *
 * Answers arrive in order: one call at a time, the next scheduled only after
 * the previous one returned, so a slow router is never asked twice at once.
 */
export function usePoll<T>(read: () => Promise<T>, intervalMs: number): T | null {
  const onScreen = usePageVisible((state) => state.visible)
  const ended = useSession((state) => state.ended !== null)
  const visible = onScreen && !ended
  const [answer, setAnswer] = useState<T | null>(null)
  const latest = useRef(read)
  latest.current = read

  useEffect(() => {
    let stopped = false
    let timer: ReturnType<typeof setTimeout> | undefined
    const tick = async () => {
      const value = await latest.current()
      if (stopped) return
      setAnswer(value)
      if (visible) timer = setTimeout(() => void tick(), intervalMs)
    }
    if (visible) void tick()
    return () => {
      stopped = true
      if (timer !== undefined) clearTimeout(timer)
    }
  }, [visible, intervalMs])

  return answer
}
