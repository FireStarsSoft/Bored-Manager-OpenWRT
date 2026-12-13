import { useCallback, useEffect, useRef, useState } from 'react'

import { usePageVisible, useSession } from '../api/session'

/**
 * A read asked when the component mounts, again on demand (`refresh`), and -
 * with `everyMs` - on a slow clock while the page is on screen and signed in
 * (`usePoll`'s rule). For reads too costly for the page's five-second poll:
 * the requirements read a dozen router facts, and a capacity report reads a
 * dozen files, four uci packages and up to six ubus calls (the agent holds an
 * answer ten seconds of its own). `refresh(true)` passes `force` to the read -
 * capacity's `refresh:true`.
 *
 * The latest question wins: a refresh asked while an earlier one is still out
 * supersedes it, and the earlier answer is dropped when it lands, so a slow
 * reply can never paint over a newer one.
 */
export function useAsk<T>(read: (force: boolean) => Promise<T>, everyMs?: number): [T | null, (force?: boolean) => void] {
  const [answer, setAnswer] = useState<T | null>(null)
  const latest = useRef(read)
  latest.current = read
  const sequence = useRef(0)
  const onScreen = usePageVisible((state) => state.visible)
  const ended = useSession((state) => state.ended !== null)
  const visible = onScreen && !ended

  const refresh = useCallback((force = false) => {
    const mine = ++sequence.current
    void latest.current(force).then((value) => {
      if (mine === sequence.current) setAnswer(value)
    })
  }, [])

  useEffect(() => {
    refresh(false)
  }, [refresh])

  useEffect(() => {
    if (!everyMs || !visible) return
    const timer = setInterval(() => refresh(false), everyMs)
    return () => clearInterval(timer)
  }, [everyMs, visible, refresh])

  return [answer, refresh]
}
