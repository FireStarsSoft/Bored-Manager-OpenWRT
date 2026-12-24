import type { PoolSettings } from '@contract/bm-pppoe.records.gen'
import { useEffect, useState, type FormEvent } from 'react'
import { toast } from 'sonner'

import { ARGS, pppoe } from '../../api/client.gen'
import { run } from '../../api/run'
import { pppoeGuard, refreshPppoe } from '../../app/pppoe'
import { useUnsavedGuard } from '../../app/useUnsavedGuard'
import { FieldsFromArgs, type FieldSpec, type FieldValue } from '../../components/FieldsFromArgs'
import type { Finding } from '../../components/Findings'
import { Notice } from '../../components/Notice'
import { Button } from '../../components/ui/button'
import { t } from '../../i18n/t'

/** The daemon's own bounds for each number (`bm/pppoe/model/settings.uc` `BOUNDS`). */
const BOUNDS: Readonly<Record<string, readonly [number, number]>> = { counter_interval: [1, 300], redial_after: [0, 86400], redial_batch: [1, 500] }
const NUMBERS = Object.keys(BOUNDS)

/** Built at render, in the page's language - a `t()` at module load would stay English. */
const fieldsOf = (): Record<string, FieldSpec> => ({
  enabled: { label: t('The dialer is on') },
  counter_interval: { label: t('Counter interval (seconds)'), help: t('1 to 300. How often /proc/net/dev is read and the dump corrected.') },
  redial_after: { label: t('Redial after (seconds)'), help: t('0 to 86400. How long a session may stay down before the watchdog redials it; 0 leaves every retry to netifd.') },
  redial_batch: { label: t('Redial batch'), help: t('1 to 500. The most redials one watchdog pass starts.') }
})

/**
 * The pool daemon's own numbers - the counter pass and the watchdog (the
 * retired page's "Daemon settings", kept). Drawn from `settings_set`'s
 * arguments like every other form here, and written with the countdown when
 * the router can be asked to arm it. A number out of bounds is said under its
 * own box before the router is asked; a refusal from the router, under the
 * form.
 */
export function DaemonSettings({ settings }: { settings: PoolSettings }) {
  const [values, setValues] = useState<Record<string, FieldValue>>(() => ({ ...settings }))
  const [errors, setErrors] = useState<Record<string, Finding[]>>({})
  const [refused, setRefused] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  // The form follows the router until somebody edits it: the poll lands every
  // five seconds, and a form that reset itself under the reader would lose
  // what they were typing.
  const [edited, setEdited] = useState(false)
  useUnsavedGuard(edited)
  const FIELDS = fieldsOf()
  useEffect(() => {
    if (!edited) setValues({ ...settings })
  }, [settings, edited])

  function change(name: string, value: FieldValue) {
    setEdited(true)
    setErrors((before) => {
      if (!(name in before)) return before
      const next = { ...before }
      delete next[name]
      return next
    })
    setValues((before) => ({ ...before, [name]: value }))
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const wanted: Record<string, number | boolean> = { enabled: values.enabled === true }
    const wrong: Record<string, Finding[]> = {}
    for (const [key, [low, high]] of Object.entries(BOUNDS)) {
      const value = Number(values[key])
      if (!Number.isInteger(value) || value < low || value > high) {
        wrong[key] = [{ level: 'error', label: t('%s has to be a whole number from %d to %d.', FIELDS[key].label, low, high), detail: '' }]
      } else wanted[key] = value
    }
    setErrors(wrong)
    setRefused(null)
    if (Object.keys(wrong).length) return
    setSaving(true)
    const ran = await run(pppoe.settingsSet, wanted, { guard: pppoeGuard('settings_set') })
    setSaving(false)
    if (ran.status === 'done') {
      setEdited(false)
      toast.success(t('Daemon settings applied.'))
      void refreshPppoe()
    } else setRefused(ran.status === 'refused' ? ran.refusal.sentence : ran.error)
  }

  return (
    <section aria-labelledby="pppoe-settings" className="flex min-w-0 flex-col gap-3 rounded-lg border bg-card p-3 text-card-foreground md:p-4">
      <header>
        <h2 id="pppoe-settings" className="text-lg font-semibold">
          {t('Daemon settings')}
        </h2>
        <p className="max-w-prose text-sm text-muted-foreground">{t('The watchdog redials sessions netifd has given up on.')}</p>
      </header>
      <form className="flex max-w-3xl flex-col gap-3" onSubmit={(event) => void submit(event)} noValidate>
        {/* The switch on its own line, the three numbers side by side under it: a
            toggle sharing a row with a number and its help left a hole beside it. */}
        <FieldsFromArgs spec={ARGS['bm.pppoe'].settings_set} fields={FIELDS} values={values} onChange={change} mode="edit" omit={['guard', ...NUMBERS]} findings={errors} disabled={saving} />
        <FieldsFromArgs
          spec={ARGS['bm.pppoe'].settings_set}
          fields={FIELDS}
          values={values}
          onChange={change}
          mode="edit"
          omit={['guard', 'enabled']}
          findings={errors}
          disabled={saving}
          className="sm:grid-cols-3"
        />
        {refused && (
          <div role="alert">
            <Notice tone="bad" live={false}>
              {refused}
            </Notice>
          </div>
        )}
        <div>
          <Button type="submit" disabled={saving} aria-busy={saving || undefined}>
            {saving ? t('Working…') : t('Apply')}
          </Button>
        </div>
      </form>
    </section>
  )
}
