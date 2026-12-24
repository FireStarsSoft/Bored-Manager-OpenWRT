import type { SettingsSetArgs } from '@contract/bm-wanbind.args.gen'
import type { SettingsGetReply } from '@contract/bm-wanbind.replies.gen'
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import { toast } from 'sonner'

import { ARGS, wanbind } from '../../api/client.gen'
import { ask, run } from '../../api/run'
import { provides, useAgent } from '../../app/agent'
import { useUnsavedGuard } from '../../app/useUnsavedGuard'
import { refreshWanbind, useWanbind, useWanbindPoll, wanbindCan, wanbindGuard } from '../../app/wanbind'
import { Confirm } from '../../components/Confirm'
import { FieldsFromArgs, type FieldValue } from '../../components/FieldsFromArgs'
import type { Finding } from '../../components/Findings'
import { Notice } from '../../components/Notice'
import { PageTitle } from '../../components/PageTitle'
import { Empty, ErrorState, Loading } from '../../components/states'
import { Button } from '../../components/ui/button'
import { t } from '../../i18n/t'
import { formatNumber } from '../../lib/format'
import { BindingTabs } from './BindingTabs'
import { BOUNDS, fieldOfRefusal, KEYS, NUMBERING, SWITCHES, settingsFields, TIMERS } from './settingsFields'

type Values = Record<string, FieldValue>

function valuesOf(settings: SettingsGetReply): Values {
  const out: Values = {}
  for (const key of KEYS) out[key] = (settings as unknown as Record<string, FieldValue>)[key] ?? null
  return out
}

/**
 * The form as `settings_set`'s arguments - only what differs from what the
 * router said, because an absent key is the daemon's "leave it as it is" and
 * a value read a minute ago must not overwrite a change made since - or the
 * fields that are not whole numbers in their range.
 */
function changesOf(values: Values, before: Values, label: (key: string) => string): { args: Record<string, number | boolean>; errors: Record<string, Finding[]> } {
  const args: Record<string, number | boolean> = {}
  const errors: Record<string, Finding[]> = {}
  for (const key of SWITCHES) if (values[key] !== before[key]) args[key] = values[key] === true
  for (const [key, [low, high]] of Object.entries(BOUNDS)) {
    const raw = typeof values[key] === 'number' ? String(values[key]) : String(values[key] ?? '').trim()
    const value = Number(raw)
    if (!raw || !Number.isInteger(value) || value < low || value > high) {
      errors[key] = [{ level: 'error', label: t('%s has to be a whole number from %s to %s.', label(key), formatNumber(low), formatNumber(high)), detail: '' }]
      continue
    }
    if (value !== before[key]) args[key] = value
  }
  return { args, errors }
}

/** What switching the instances off does to the clients they seat, from the `info` in hand. */
function stopWords(instances: ReadonlyArray<{ bound: number; waiting: number }>): string {
  const bound = formatNumber(instances.reduce((sum, one) => sum + one.bound, 0))
  const waiting = formatNumber(instances.reduce((sum, one) => sum + one.waiting, 0))
  return instances.length === 1
    ? t('Stops the running instance and takes its rules off the router first: bound clients lose their WAN (%s) and waiting ones stop waiting for one (%s). Hand-placed bindings stay in force.', bound, waiting)
    : t(
        'Stops the %s running instances and takes their rules off the router first: bound clients lose their WAN (%s) and waiting ones stop waiting for one (%s). Hand-placed bindings stay in force.',
        formatNumber(instances.length),
        bound,
        waiting
      )
}

/**
 * `#/wanbind/settings` (design T80): the daemon's own numbers - the pass
 * timer, the three graces, and the bases every instance written after this
 * is cut from - drawn from `settings_set`'s arguments and written with the
 * commit-confirm countdown when the router can arm it (the retired page's
 * "Daemon settings", kept). An instance already on the router keeps the
 * numbers stamped on its own section: changing these never moves a rule
 * that exists.
 */
export default function WanSettings() {
  const agentInfo = useAgent((state) => state.info)
  const info = useWanbind((state) => state.info)
  const infoError = useWanbind((state) => state.error)
  useWanbindPoll()
  const [settings, setSettings] = useState<SettingsGetReply | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [values, setValues] = useState<Values>({})
  const [errors, setErrors] = useState<Record<string, Finding[]>>({})
  const [refused, setRefused] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [stopping, setStopping] = useState<Record<string, number | boolean> | null>(null)
  // Apply pressed with nothing to send: said beside the button, which stays pressable (web-design-guidelines).
  const [unchanged, setUnchanged] = useState(false)
  const submitButton = useRef<HTMLButtonElement>(null)
  const fields = settingsFields()
  const before = useMemo(() => (settings ? valuesOf(settings) : null), [settings])
  const dirty = before !== null && KEYS.some((key) => String(values[key] ?? '') !== String(before[key] ?? ''))
  useUnsavedGuard(dirty)
  const can = wanbindCan(info, 'settings_get')

  const load = useCallback(async () => {
    setLoadError(null)
    const answer = await ask(wanbind.settingsGet, {})
    if (answer.ok) {
      setSettings(answer.data)
      setValues(valuesOf(answer.data))
    } else setLoadError(answer.error)
  }, [])
  useEffect(() => {
    if (can) void load()
  }, [can, load])

  function change(name: string, value: FieldValue) {
    setValues((previous) => ({ ...previous, [name]: value }))
    setErrors((previous) => {
      if (!(name in previous)) return previous
      const next = { ...previous }
      delete next[name]
      return next
    })
    setRefused(null)
    setUnchanged(false)
  }

  async function write(args: Record<string, number | boolean>): Promise<void> {
    setSaving(true)
    setRefused(null)
    const ran = await run(wanbind.settingsSet, args as SettingsSetArgs, { guard: wanbindGuard('settings_set') })
    setSaving(false)
    if (ran.status === 'done') {
      toast.success(t('WAN Binding settings applied.'))
      if (ran.data.settings) {
        setSettings(ran.data.settings as unknown as SettingsGetReply)
        setValues(valuesOf(ran.data.settings as unknown as SettingsGetReply))
      } else void load()
      void refreshWanbind()
      return
    }
    const sentence = ran.status === 'refused' ? ran.refusal.sentence : ran.error
    const field = ran.status === 'refused' ? fieldOfRefusal(sentence) : null
    if (field) setErrors({ [field]: [{ level: 'error', label: sentence, detail: '' }] })
    else setRefused(sentence)
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!before) return
    const { args, errors: wrong } = changesOf(values, before, (key) => fields[key]?.label ?? key)
    setErrors(wrong)
    setRefused(null)
    setUnchanged(false)
    if (Object.keys(wrong).length) return
    if (!Object.keys(args).length) {
      setUnchanged(true)
      return
    }
    const running = Array.isArray(info?.instances) ? info.instances : []
    if (args.enabled === false && running.length > 0) {
      setStopping(args)
      return
    }
    await write(args)
  }

  const header = (
    <>
      <PageTitle sentence={t('The pass timer, and the numbers every instance written after this is cut from. An instance already on this router keeps the numbers stamped on its own section: changing these never moves a rule that exists.')}>
        {t('WAN Binding')}
      </PageTitle>
      <BindingTabs at="settings" />
    </>
  )

  if (agentInfo && !provides(agentInfo, 'binding')) {
    return (
      <div className="flex flex-col gap-4">
        {header}
        <Empty
          title={t('bm-wanbind is not installed')}
          sentence={t('Without it there is no WAN Binding on this router: nothing hands a client its own WAN, and nothing keeps a hand-placed binding in force. Install it from Router packages in the Bored Manager app, or with “apk add bm-wanbind” on this router.')}
        />
      </div>
    )
  }

  if (!info && infoError) {
    return (
      <div className="flex flex-col gap-4">
        {header}
        <Notice tone="bad" title={t('The bm-wanbind service is not answering')}>
          {t('%s Its settings are in /etc/config/bm_wanbind, section “main”. Start it with “/etc/init.d/bm-wanbind start” at a console.', infoError)}
        </Notice>
      </div>
    )
  }

  if (!info || (can && !settings && !loadError)) {
    return (
      <div className="flex flex-col gap-4">
        {header}
        <Loading label={t('Asking the router for its settings…')} rows={5} />
      </div>
    )
  }

  if (!can) {
    return (
      <div className="flex flex-col gap-4">
        {header}
        <Notice tone="warn" title={t('This bm-wanbind cannot show its settings')}>
          {t('Reading and writing them from a page arrived with 2.4.0. Update the router packages from the Bored Manager app, or with “apk add bm-wanbind” on this router.')}
        </Notice>
      </div>
    )
  }

  if (!settings) {
    return (
      <div className="flex flex-col gap-4">
        {header}
        <ErrorState sentence={loadError ?? t('The router did not answer.')} onRetry={() => void load()} />
      </div>
    )
  }

  const spec = ARGS['bm.wanbind'].settings_set
  const band = settings.band
  const local = settings.local
  const numberingWrong = NUMBERING.some((key) => key in errors)
  const running = Array.isArray(info.instances) ? info.instances : []

  return (
    <div className="flex flex-col gap-4">
      {header}
      {band && band.usable === false && (
        <Notice tone="bad" title={t('Hand-placed bindings have nowhere to sit')}>
          {band.reason ?? t('The priority band for hand-placed bindings is not usable.')}
        </Notice>
      )}
      {band?.fallbackReason && <Notice tone="warn">{band.fallbackReason}</Notice>}
      {local && local.usable === false && (
        <Notice tone="warn" title={t('The LAN-local escapes cannot be written')}>
          {local.reason ?? t('Their priority band is not usable.')}
        </Notice>
      )}
      <section aria-labelledby="wanbind-settings" className="flex min-w-0 flex-col gap-3 rounded-lg border bg-card p-3 text-card-foreground md:p-4">
        <header className="flex flex-col gap-0.5">
          <h2 id="wanbind-settings" className="text-lg font-semibold">
            {t('Daemon settings')}
          </h2>
          {band && band.usable !== false && (
            <p className="max-w-prose text-sm text-muted-foreground tabular-nums">
              {t('Hand-placed bindings live in priorities %s to %s. Nothing outside the bands below is ever read or written by this package.', String(band.base), String(band.top))}
            </p>
          )}
        </header>
        <form className="flex max-w-3xl flex-col gap-4" onSubmit={(event) => void submit(event)} noValidate>
          <FieldsFromArgs spec={spec} fields={fields} values={values} onChange={change} mode="edit" omit={['guard', ...TIMERS, ...NUMBERING]} findings={errors} disabled={saving} />
          <fieldset className="flex flex-col gap-2">
            <legend className="mb-1 text-sm font-semibold">{t('Timers')}</legend>
            <FieldsFromArgs
              spec={spec}
              fields={fields}
              values={values}
              onChange={change}
              mode="edit"
              omit={['guard', ...SWITCHES, ...NUMBERING]}
              findings={errors}
              disabled={saving}
              className="sm:grid-cols-2"
            />
          </fieldset>
          <details className="rounded-md border p-3" open={numberingWrong || undefined}>
            <summary className="cursor-pointer text-sm font-semibold">{t('Numbering')}</summary>
            <p className="mt-2 max-w-prose text-sm text-muted-foreground">
              {t('Moved only to step out of the way of something else on this router that numbers in the same place. Each band has to end below the next: LAN-local escapes, then hand-placed bindings, then the instances.')}
            </p>
            <FieldsFromArgs
              className="mt-3 sm:grid-cols-2"
              spec={spec}
              fields={fields}
              values={values}
              onChange={change}
              mode="edit"
              omit={['guard', ...SWITCHES, ...TIMERS]}
              findings={errors}
              disabled={saving}
            />
          </details>
          {refused && (
            <div role="alert">
              <Notice tone="bad" live={false}>
                {refused}
              </Notice>
            </div>
          )}
          <div className="flex flex-wrap items-center gap-3">
            <Button ref={submitButton} type="submit" disabled={saving} aria-busy={saving || undefined}>
              {saving ? t('Working…') : t('Apply')}
            </Button>
            <span role="status" className="text-sm text-muted-foreground">
              {unchanged ? t('Nothing changed yet.') : ''}
            </span>
          </div>
        </form>
      </section>
      <Confirm
        open={stopping !== null}
        onOpenChange={(open) => !open && setStopping(null)}
        returnFocus={submitButton}
        title={t('Switch the instances off?')}
        consequence={stopWords(running)}
        verb={t('Switch them off')}
        onConfirm={async () => {
          const args = stopping
          if (!args) return true
          await write(args)
          setStopping(null)
          return true
        }}
      />
    </div>
  )
}
