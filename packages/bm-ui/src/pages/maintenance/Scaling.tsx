import { Ruler } from 'lucide-react'
import { useEffect, useId, useState, type FormEvent } from 'react'
import { toast } from 'sonner'

import { agent } from '../../api/client.gen'
import { ask, run } from '../../api/run'
import { TUNE_BOUNDS, type CapacityView } from '../../app/capacity'
import { useAsk } from '../../app/useAsk'
import { Notice } from '../../components/Notice'
import { StatusDot, type Tone } from '../../components/Status'
import { ErrorState, Loading } from '../../components/states'
import { Button } from '../../components/ui/button'
import { Checkbox } from '../../components/ui/checkbox'
import { Input } from '../../components/ui/input'
import { t } from '../../i18n/t'
import { formatNumber } from '../../lib/format'
import type { TuneSetArgs } from '@contract/bm-agent.args.gen'

type Key = keyof typeof TUNE_BOUNDS
const KEYS: readonly Key[] = ['conntrack_max', 'gc_thresh1', 'gc_thresh2', 'gc_thresh3']
type Values = Record<Key, string>
type Errors = Partial<Record<Key | 'flow_offload' | 'form', string>>

const num = (value: unknown): number | null => (typeof value === 'number' && Number.isFinite(value) ? value : null)

/**
 * Which field a refusal of `tune_set` is about. The agent's sentences start
 * with the key they refuse (`bm/agent/ctl/tune.uc` `refusal()`: "conntrack_max
 * 4096 is below the 5210 connections this router is tracking right now…",
 * "gc_thresh1 cannot be above gc_thresh2"), so the sentence goes under that
 * field; anything else goes under the form.
 */
export function refusedField(sentence: string): keyof Errors {
  const first = sentence.split(/\s/, 1)[0]
  return (KEYS as readonly string[]).includes(first) || first === 'flow_offload' ? (first as keyof Errors) : 'form'
}

function Field({ id, name, label, hint, error, value, onChange }: { id: string; name: string; label: string; hint: string; error?: string; value: string; onChange: (value: string) => void }) {
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <label htmlFor={id} className="text-sm font-medium">
        {label}
      </label>
      <Input
        id={id}
        name={name}
        inputMode="numeric"
        autoComplete="off"
        spellCheck={false}
        value={value}
        onChange={(event) => onChange(event.target.value.trim())}
        aria-invalid={error ? true : undefined}
        aria-describedby={`${id}-hint${error ? ` ${id}-error` : ''}`}
        className="min-h-[44px] tabular-nums"
      />
      <p id={`${id}-hint`} className="text-xs text-muted-foreground">
        {hint}
      </p>
      {error && (
        <p id={`${id}-error`} className="text-sm text-bad-text">
          {error}
        </p>
      )}
    </div>
  )
}

/**
 * The kernel limits (the retired page's "Scaling", a 2.5.0 control that
 * survives by name [B5]): the two tables that overflow first at thousands of
 * sessions or clients - conntrack and the neighbour cache - and fw4's software
 * flow offload. Read live (`tune_get`), written through the agent
 * (`tune_set`), which applies them at once and pins them under
 * `/etc/sysctl.d/`. "Sized for this router" fills the form with what the
 * capacity report says this configuration needs - the router's own
 * arithmetic, not a table in the page. A limit below the connections the
 * router is tracking now is refused by the router, and the refusal is said
 * under the field.
 */
export function Scaling({ capacity }: { capacity: CapacityView | null }) {
  const ids = { conntrack: useId(), t1: useId(), t2: useId(), t3: useId(), offload: useId() }
  const [answer, refresh] = useAsk(() => ask(agent.tuneGet, {}))
  const [values, setValues] = useState<Values | null>(null)
  const [offload, setOffload] = useState(false)
  const [errors, setErrors] = useState<Errors>({})
  const [note, setNote] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)

  const live = answer?.ok && answer.data.ok !== false ? answer.data : null
  const read = (live?.values ?? {}) as Record<string, unknown>
  // The form shows what the router holds, each time it is read again.
  useEffect(() => {
    if (!live) return
    const held = (live.values ?? {}) as Record<string, unknown>
    const shown: Values = { conntrack_max: '', gc_thresh1: '', gc_thresh2: '', gc_thresh3: '' }
    for (const key of KEYS) shown[key] = num(held[key]) === null ? '' : String(held[key])
    setValues(shown)
    setOffload(held.flow_offload === true)
  }, [live])

  if (answer === null || (live && values === null)) return <Section><Loading label={t('Asking the router…')} rows={4} /></Section>
  if (!answer.ok) return <Section><ErrorState sentence={answer.error} onRetry={() => refresh()} /></Section>
  if (!live || values === null) return <Section><Notice tone="bad">{String((answer.data as { reason?: unknown }).reason || t('The router would not read its limits, and did not say why.'))}</Notice></Section>

  const count = num(read.conntrack_count)
  const max = num(read.conntrack_max)
  const usage = count !== null && max ? Math.round((count / max) * 100) : null
  const tone: Tone = usage === null ? 'idle' : usage >= 80 ? 'bad' : usage >= 60 ? 'busy' : 'ok'
  const set = (key: Key) => (value: string) => setValues({ ...values, [key]: value })
  const FIELD_ID: Record<Key, string> = { conntrack_max: ids.conntrack, gc_thresh1: ids.t1, gc_thresh2: ids.t2, gc_thresh3: ids.t3 }

  function sized() {
    const needed = capacity?.needed
    if (!needed) {
      setNote(t('The router did not work out a recommendation. Its capacity report on the Overview says why.'))
      return
    }
    setValues({
      conntrack_max: String(needed.conntrackMax),
      gc_thresh1: String(needed.gcThresh1),
      gc_thresh2: String(needed.gcThresh2),
      gc_thresh3: String(needed.gcThresh3)
    })
    setErrors({})
    setNote(
      needed.memCapped
        ? t("Filled in from what this router says it needs. The table is held down by this router's memory: a full one at 320 bytes an entry would be an eighth of its RAM.")
        : t('Filled in from what this router says it needs. Press Apply and persist to write them.')
    )
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const found: Errors = {}
    const wanted: TuneSetArgs = {}
    for (const key of KEYS) {
      const [low, high] = TUNE_BOUNDS[key]
      const value = Number(values![key])
      if (!/^\d+$/.test(values![key]) || value < low || value > high) found[key] = t('%s has to be a whole number from %s to %s.', key, formatNumber(low), formatNumber(high))
      else wanted[key] = value
    }
    setErrors(found)
    const first = KEYS.find((key) => found[key])
    if (first) {
      document.getElementById(FIELD_ID[first])?.focus()
      return
    }
    wanted.flow_offload = offload
    setSaving(true)
    const ran = await run(agent.tuneSet, wanted)
    setSaving(false)
    if (ran.status === 'done') {
      setNote(null)
      toast.success(t('Applied, and pinned under /etc/sysctl.d/ so it survives a reboot.'))
      refresh()
      return
    }
    const sentence = ran.status === 'refused' ? ran.refusal.sentence : ran.error
    setErrors({ [ran.status === 'refused' ? refusedField(sentence) : 'form']: sentence })
  }

  return (
    <Section>
      <p className="flex flex-wrap items-center gap-x-2 text-sm">
        <span>
          {t('Connection tracking: %s of %s entries in use.', count === null ? '?' : formatNumber(count), max === null ? '?' : formatNumber(max))}
        </span>
        <StatusDot tone={tone}>{usage === null ? t('unknown') : t('%d%% used', usage)}</StatusDot>
      </p>
      {usage !== null && usage >= 80 && (
        <Notice tone="warn">{t('The conntrack table is nearly full. When it fills, the kernel drops new connections with only a dmesg line to show for it - raise the limit below.')}</Notice>
      )}
      <form className="flex max-w-3xl flex-col gap-4" onSubmit={(event) => void submit(event)} noValidate>
        <Field
          id={ids.conntrack}
          name="conntrack_max"
          label={t('Connection tracking table (conntrack max)')}
          hint={t('Entries the table can hold, about 300 bytes of kernel memory each; 262144 suits a few thousand busy clients. It cannot go below what the router is tracking now.')}
          error={errors.conntrack_max}
          value={values.conntrack_max}
          onChange={set('conntrack_max')}
        />
        <fieldset className="flex flex-col gap-2">
          <legend className="text-sm font-medium">{t('Neighbour cache thresholds')}</legend>
          <p className="text-xs text-muted-foreground">
            {t('The kernel starts pruning at the first, prunes hard at the second and refuses new neighbours at the third. Keep the third above twice the expected clients, and the three in order.')}
          </p>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field id={ids.t1} name="gc_thresh1" label={t('Start pruning (gc_thresh1)')} hint={t('A floor the cache is never pruned below.')} error={errors.gc_thresh1} value={values.gc_thresh1} onChange={set('gc_thresh1')} />
            <Field id={ids.t2} name="gc_thresh2" label={t('Prune hard (gc_thresh2)')} hint={t('Above this, entries older than five seconds go.')} error={errors.gc_thresh2} value={values.gc_thresh2} onChange={set('gc_thresh2')} />
            <Field id={ids.t3} name="gc_thresh3" label={t('Refuse new (gc_thresh3)')} hint={t('The hard ceiling: a client past it gets no answer.')} error={errors.gc_thresh3} value={values.gc_thresh3} onChange={set('gc_thresh3')} />
          </div>
        </fieldset>
        <div className="flex flex-col gap-1">
          <label htmlFor={ids.offload} className="flex min-h-[44px] cursor-pointer items-center gap-2 text-sm font-medium">
            <Checkbox id={ids.offload} name="flow_offload" checked={offload} onCheckedChange={(value) => setOffload(value === true)} aria-describedby={`${ids.offload}-hint`} />
            {t('Software flow offload')}
          </label>
          <p id={`${ids.offload}-hint`} className="text-xs text-muted-foreground">
            {t('fw4 fastpath for established flows. Cuts per-packet rule lookups at thousands of rules; written to the firewall config and reloaded.')}
          </p>
          {errors.flow_offload && <p className="text-sm text-bad-text">{errors.flow_offload}</p>}
        </div>
        {note && <Notice tone="info">{note}</Notice>}
        {errors.form && (
          <div role="alert">
            <Notice tone="bad" live={false}>
              {errors.form}
            </Notice>
          </div>
        )}
        <div className="flex flex-wrap gap-2">
          <Button type="button" variant="outline" onClick={sized}>
            <Ruler aria-hidden="true" />
            {t('Sized for this router')}
          </Button>
          <Button type="submit" disabled={saving} aria-busy={saving || undefined}>
            {saving ? t('Working…') : t('Apply and persist')}
          </Button>
        </div>
      </form>
      <p className="text-xs text-muted-foreground">
        {t(
          'Persisted in %s. Snapshots deliberately leave this file out, so a restore never quietly shrinks a capacity fix. At a console: “bmctl tune”.',
          String(live.file || '/etc/sysctl.d/60-bm-scale.conf')
        )}
      </p>
    </Section>
  )
}

function Section({ children }: { children: React.ReactNode }) {
  return (
    <section aria-labelledby="maintenance-scaling" className="flex min-w-0 flex-col gap-3 rounded-lg border bg-card p-3 text-card-foreground md:p-4">
      <header className="min-w-0">
        <h2 id="maintenance-scaling" className="text-lg font-semibold">
          {t('Scaling')}
        </h2>
        <p className="max-w-prose text-sm text-muted-foreground">
          {t('The two kernel tables that overflow first at thousands of sessions or clients, and the fw4 flow offload that keeps rule lookups off the CPU. Values apply at once and survive a reboot.')}
        </p>
      </header>
      {children}
    </section>
  )
}
