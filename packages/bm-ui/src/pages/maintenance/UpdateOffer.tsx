import { useId, useState } from 'react'

import { agent } from '../../api/client.gen'
import { ask } from '../../api/run'
import { Confirm } from '../../components/Confirm'
import { Notice } from '../../components/Notice'
import { Button } from '../../components/ui/button'
import { Checkbox } from '../../components/ui/checkbox'
import { Input } from '../../components/ui/input'
import { t } from '../../i18n/t'
import { formatBytes } from '../../lib/format'
import type { UpdateCheckReply } from '@contract/bm-agent.replies.gen'

type Check = UpdateCheckReply
type Offered = { name?: unknown; version?: unknown; size?: unknown }

/** The countdown's own bounds (`bm/agent/ctl/guard.uc` MIN_TIMEOUT/MAX_TIMEOUT). */
export const GUARD_TIMEOUT = { min: 15, max: 3600, initial: 180 } as const

export type UpdateArgs = { guard: boolean; timeout: number }

/**
 * The checkbox, as the wire spells it from agent apiVersion 4.
 *
 * `guard` was a bool on these two verbs and is a string from the 3.0.0
 * cut-over (T84): `'arm'` and `'off'` are the two words they take, and an
 * absent key still means arm. The checkbox stays a boolean because that is
 * what it is; the translation happens here, once, rather than at each of the
 * three calls that would otherwise each pick their own spelling.
 */
export function guardWord(on: boolean): string {
  return on ? 'arm' : 'off'
}

/**
 * A newer release than this router runs (the retired page's offer): what it
 * is, who signed it and where it came from, the packages and their sizes, the
 * release notes, and the two ways on - the router's own dry run, and the
 * update itself, which `onUpdate` starts as a job. The countdown is on by
 * default: an update replaces the daemon that keeps the routing rules, and a
 * router that stops answering afterwards should put itself back.
 */
export function UpdateOffer({ offer, busy, onUpdate }: { offer: Check; busy: boolean; onUpdate: (args: UpdateArgs) => void }) {
  const ids = { guard: useId(), timeout: useId(), timeoutError: useId() }
  const [guard, setGuard] = useState(true)
  const [timeout, setTimeoutText] = useState(String(GUARD_TIMEOUT.initial))
  const [dry, setDry] = useState<{ tone: 'info' | 'bad'; sentence: string } | null>(null)
  const [asking, setAsking] = useState(false)
  const seconds = Number(timeout)
  const timeoutOk = !guard || (Number.isInteger(seconds) && seconds >= GUARD_TIMEOUT.min && seconds <= GUARD_TIMEOUT.max)
  const args: UpdateArgs = { guard, timeout: guard && timeoutOk ? seconds : GUARD_TIMEOUT.initial }
  const packages = (Array.isArray(offer.packages) ? offer.packages : []) as Offered[]
  const latest = String(offer.latest ?? '?')

  async function dryRun() {
    setAsking(true)
    setDry(null)
    const answer = await ask(agent.updateApply, { dry_run: true, guard: guardWord(args.guard), timeout: args.timeout })
    setAsking(false)
    if (!answer.ok) setDry({ tone: 'bad', sentence: answer.error })
    else if (answer.data.ok === false) setDry({ tone: 'bad', sentence: [answer.data.reason, answer.data.hint].filter(Boolean).join(' ') || t('The router would not do it, and did not say why.') })
    else {
      const fetched = (Array.isArray(answer.data.packages) ? answer.data.packages : []).map((one) => (typeof one === 'string' ? one : String((one as Offered)?.name ?? '?')))
      setDry({ tone: 'info', sentence: t('Nothing was installed. It would have fetched: %s.', fetched.join(', ') || '-') })
    }
  }

  return (
    <section aria-labelledby="update-offer" className="flex flex-col gap-3 rounded-md border p-3">
      <h3 id="update-offer" className="font-semibold">
        {t('%s is available', latest)}
      </h3>
      <p className="text-sm break-words">
        {t('This router is on %s. Signed by key %s, fetched from %s.', String(offer.current ?? '?'), String(offer.key ?? '?'), String(offer.url ?? '?'))}
      </p>
      {packages.length > 0 && (
        <ul className="flex flex-col gap-0.5 text-sm" translate="no">
          {packages.map((one, i) => (
            <li key={`${String(one.name)}-${i}`} className="tabular-nums">
              {String(one.name ?? '?')} {String(one.version ?? '?')}
              {typeof one.size === 'number' && <span className="text-muted-foreground"> · {formatBytes(one.size)}</span>}
            </li>
          ))}
        </ul>
      )}
      {typeof offer.notes === 'string' && offer.notes && (
        <details className="text-sm">
          <summary className="cursor-pointer font-medium">{t('Release notes')}</summary>
          <pre className="mt-1 max-h-48 overflow-auto overscroll-contain rounded-md bg-muted p-2 font-sans whitespace-pre-wrap break-words">{offer.notes}</pre>
        </details>
      )}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <label htmlFor={ids.guard} className="flex min-h-[44px] cursor-pointer items-center gap-2 text-sm">
          <Checkbox id={ids.guard} name="guard" checked={guard} onCheckedChange={(value) => setGuard(value === true)} />
          {t('Put the router back if nobody confirms')}
        </label>
        <div className="flex items-center gap-2">
          <span aria-hidden="true" className="text-sm">
            {t('after')}
          </span>
          <Input
            id={ids.timeout}
            name="timeout"
            aria-label={t('Seconds before the router puts itself back')}
            inputMode="numeric"
            autoComplete="off"
            disabled={!guard}
            value={timeout}
            onChange={(event) => setTimeoutText(event.target.value.trim())}
            aria-invalid={!timeoutOk || undefined}
            aria-describedby={!timeoutOk ? ids.timeoutError : undefined}
            className="min-h-[44px] w-20 tabular-nums"
          />
          <span aria-hidden="true" className="text-sm">
            {t('seconds')}
          </span>
        </div>
      </div>
      {!timeoutOk && (
        <p id={ids.timeoutError} className="text-sm text-bad-text">
          {t('The countdown runs %d to %d seconds, whole seconds only.', GUARD_TIMEOUT.min, GUARD_TIMEOUT.max)}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" disabled={asking || busy || !timeoutOk} aria-busy={asking || undefined} onClick={() => void dryRun()}>
          {asking ? t('Asking the router…') : t('Show what would happen')}
        </Button>
        <Confirm
          trigger={
            <Button type="button" disabled={busy || !timeoutOk}>
              {t('Update now…')}
            </Button>
          }
          title={t('Install %s now?', latest)}
          consequence={t(
            "Installs %s on this router with apk. The services being replaced include the one that maintains this router's routing rules, so the router may stop answering this page for a minute while they restart.",
            latest
          )}
          verb={t('Update now')}
          destructive={false}
          onConfirm={() => onUpdate(args)}
        />
      </div>
      {dry && <Notice tone={dry.tone}>{dry.sentence}</Notice>}
    </section>
  )
}
