import { useCallback, useRef, useState } from 'react'

import { refusal as refusalOf, type Refusal } from '../api/describe'
import { ask, run, type RunOptions } from '../api/run'
import type { Finding } from '../components/Findings'

/**
 * A form's life (the UI contract `FieldsFromArgs`): pristine, editing, checking
 * (the `*_check` verb in flight), findings (the check answered with at least
 * one error, or refused), saving, saved - and refused, when the WRITE was.
 * Save is gated behind the check the way the daemon gates it (`pool_check`
 * before `pool_set`, `bind_check` before `bind`): a spec the router would
 * refuse is shown its findings before anything is written, and one it would
 * only warn about is written with the warnings still on screen.
 */
export type FormPhase = 'pristine' | 'editing' | 'checking' | 'findings' | 'confirm' | 'saving' | 'saved' | 'refused'

type CheckReply = { ok?: unknown; reason?: unknown; findings?: unknown }
type WriteReply = CheckReply & { guard?: { armed?: unknown } | null }

export function findingsIn(reply: CheckReply | null | undefined): Finding[] {
  return Array.isArray(reply?.findings) ? (reply.findings as Finding[]) : []
}

export function hasError(findings: readonly Finding[]): boolean {
  return findings.some((one) => one && one.level === 'error')
}

/**
 * `more.hold`: a check that passed but carries something the reader has to
 * see before the write - an instance edit whose `moves` take bound clients
 * off their route for a pass (T79) - stops at `confirm`; `proceed()` writes
 * what was checked, `touch()` (an edit) drops it. `more.onWritten` hears the
 * write's own reply, which the page needs for its sentence (the numbers the
 * router stamped) and `saved` cannot give it until the next render.
 */
export function useCheckThenWrite<A extends object, C extends CheckReply, W extends WriteReply>(
  check: (args: A) => Promise<C>,
  write: (args: A) => Promise<W>,
  options: RunOptions = {},
  more: { hold?: (checked: C) => boolean; onWritten?: (reply: W, args: A) => void } = {}
) {
  const [phase, setPhase] = useState<FormPhase>('pristine')
  const [findings, setFindings] = useState<Finding[]>([])
  const [refusal, setRefusal] = useState<Refusal | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState<W | null>(null)
  const [checked, setChecked] = useState<{ args: A; reply: C } | null>(null)
  const extra = useRef(more)
  extra.current = more

  const touch = useCallback(() => {
    setChecked(null)
    setPhase((p) => (p === 'checking' || p === 'saving' ? p : 'editing'))
  }, [])

  const writeIt = useCallback(
    async (args: A): Promise<boolean> => {
      setPhase('saving')
      const ran = await run(write, args, options)
      if (ran.status === 'failed') {
        setError(ran.error)
        setPhase('editing')
        return false
      }
      if (ran.status === 'refused') {
        setRefusal(ran.refusal)
        setFindings(findingsIn(ran.data))
        setPhase('refused')
        return false
      }
      setSaved(ran.data)
      if (ran.unconfirmed) setError(ran.unconfirmed)
      setPhase('saved')
      extra.current.onWritten?.(ran.data, args)
      return true
    },
    [write, options]
  )

  /** Checks, then writes if nothing in the check is an error. Resolves true once the router has written it. */
  const submit = useCallback(
    async (args: A): Promise<boolean> => {
      setError(null)
      setRefusal(null)
      setPhase('checking')
      const checked = await ask(check, args)
      if (!checked.ok) {
        setError(checked.error)
        setPhase('editing')
        return false
      }
      const found = findingsIn(checked.data)
      setFindings(found)
      if (checked.data.ok === false || hasError(found)) {
        if (checked.data.ok === false) setRefusal(refusalOf(checked.data))
        setPhase('findings')
        return false
      }
      if (extra.current.hold?.(checked.data)) {
        setChecked({ args, reply: checked.data })
        setPhase('confirm')
        return false
      }
      return writeIt(args)
    },
    [check, writeIt]
  )

  /** Writes what the held check was about; false when nothing is held. */
  const proceed = useCallback(async (): Promise<boolean> => {
    if (!checked) return false
    const args = checked.args
    setChecked(null)
    return writeIt(args)
  }, [checked, writeIt])

  return { phase, findings, refusal, error, saved, checked: checked?.reply ?? null, submit, proceed, touch }
}
