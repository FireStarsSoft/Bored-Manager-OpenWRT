import { RefreshCw, Undo2 } from 'lucide-react'
import { useState } from 'react'

import { agent } from '../../api/client.gen'
import { ask, type Asked } from '../../api/run'
import { refreshAgent, type AgentInfo } from '../../app/agent'
import { refreshGuard } from '../../app/guard'
import { isRunning, startJob, useJob, type JobSnapshot } from '../../app/jobs'
import { allSteps, updateJob } from '../../app/updates'
import { useAsk } from '../../app/useAsk'
import { Confirm } from '../../components/Confirm'
import { Notice } from '../../components/Notice'
import { Stat } from '../../components/Stat'
import { StatusDot } from '../../components/Status'
import { Button } from '../../components/ui/button'
import { When } from '../../components/When'
import { t } from '../../i18n/t'
import { UpdateOffer, guardWord, type UpdateArgs } from './UpdateOffer'
import type { UpdateCheckReply, UpdateStatusReply } from '@contract/bm-agent.replies.gen'

type Check = UpdateCheckReply
type Status = UpdateStatusReply

/** One update or rollback at a time, the way the agent runs them - so one job id for both. */
export const UPDATE_JOB = 'update'

/** Every package on the router, by what the capacity report reads off their descriptors (`packages.ui` since T77). */
const PACKAGES: ReadonlyArray<[string, string]> = [
  ['agent', 'bm-agent'],
  ['pppoe', 'bm-pppoe-pool'],
  ['wanbind', 'bm-wanbind'],
  ['ui', 'bm-ui'],
  ['luci', 'luci-app-bm']
]

function CheckResult({ found, busy, onUpdate }: { found: Asked<Check>; busy: boolean; onUpdate: (args: UpdateArgs) => void }) {
  if (!found.ok) return <Notice tone="bad">{found.error}</Notice>
  const data = found.data
  if (data.ok === false) return <Notice tone="warn">{[data.reason, data.hint].filter(Boolean).join(' ') || t('The router would not say why.')}</Notice>
  if (data.caBundle === false) {
    return <Notice tone="warn">{t("This router has no CA bundle, so it cannot verify the release server's certificate. Install ca-bundle before updating over the network.")}</Notice>
  }
  if (data.comparable === false) {
    return (
      <Notice tone="warn">
        {t('The release server offers %s and this router answers %s, and the two cannot be compared. Nothing will be installed on a guess.', String(data.latest ?? '?'), String(data.current ?? '?'))}
      </Notice>
    )
  }
  if (data.newer !== true) {
    return (
      <Notice tone="info" title={t('Up to date')}>
        {t('The release server offers %s; this router is on %s. Signed by key %s.', String(data.latest ?? '?'), String(data.current ?? '?'), String(data.key ?? '?'))}
      </Notice>
    )
  }
  return <UpdateOffer offer={data} busy={busy} onUpdate={onUpdate} />
}

function LastUpdate({ status, now }: { status: Asked<Status> | null; now: number }) {
  if (status === null || !status.ok) return null
  const record = status.data
  if (!record.at) {
    return <p className="text-sm text-muted-foreground">{t('No update has been applied on this router. A first install done from the Bored Manager app does not count as one.')}</p>
  }
  const packages = (Array.isArray(record.packages) ? record.packages : []).map(String).join(', ') || '-'
  return (
    <div className="flex flex-col gap-1 text-sm">
      <p>
        {record.direction === 'rollback' ? t('Last rollback:') : t('Last update:')} <When at={record.at} now={now} />
        {', '}
        <span translate="no">{t('%s to %s', String(record.from ?? '?'), String(record.to ?? '?'))}</span>
        {'. '}
        {t('Packages: %s.', packages)}
      </p>
      {record.state === 'failed' ? (
        <p className="text-bad-text">{String(record.reason || record.detail || t('It stopped and the router did not say why. Check “logread -e bm-agent”.'))}</p>
      ) : record.migrated === false ? (
        <p className="text-warn-text">{t('The schema migration did not finish. Run “bmctl schema” at a console to see why.')}</p>
      ) : null}
    </div>
  )
}

/**
 * The updater (the retired page's "Updates"): this router checks for a new
 * release only when somebody asks it to, and installs one only under the
 * countdown. An update or a rollback runs as a job (design §6b, F03) - the
 * verb is sent and watched through `update_status` (`app/updates.ts`), because
 * apk replaces the daemon that would answer it.
 */
export function Updates({ info, packages, now }: { info: AgentInfo; packages: Record<string, string | null> | null; now: number }) {
  const [status, refreshStatus] = useAsk(() => ask(agent.updateStatus, {}), 30_000)
  const [found, setFound] = useState<Asked<Check> | null>(null)
  const [checking, setChecking] = useState(false)
  const job = useJob(UPDATE_JOB)
  const busy = isRunning(job)

  async function check() {
    setChecking(true)
    setFound(null)
    setFound(await ask(agent.updateCheck, {}))
    setChecking(false)
  }

  async function start(kind: 'update' | 'rollback', send: Parameters<typeof updateJob>[2]) {
    // The record as it stands now: the job id it carries is the LAST update's,
    // which the reader must never mistake for this one's result.
    const before = await ask(agent.updateStatus, {})
    const previous = before.ok ? (before.data.job ?? null) : null
    const settled = (snapshot: JobSnapshot) => {
      void refreshAgent()
      void refreshGuard()
      refreshStatus()
      if (snapshot.state === 'done') setFound(null)
    }
    startJob(UPDATE_JOB, kind === 'update' ? t('Update to %s', String(found?.ok ? (found.data.latest ?? '') : '')) : t('Roll back to the previous set'), updateJob(kind, previous, send), settled)
  }

  const latest = found?.ok && found.data.ok !== false ? String(found.data.latest ?? '?') : null
  return (
    <section aria-labelledby="maintenance-updates" className="flex min-w-0 flex-col gap-3 rounded-lg border bg-card p-3 text-card-foreground md:p-4">
      <header className="min-w-0">
        <h2 id="maintenance-updates" className="text-lg font-semibold">
          {t('Updates')}
        </h2>
        <p className="max-w-prose text-sm text-muted-foreground">
          {t('This router checks for a new release only when somebody asks it to, and installs one only under the countdown.')}
        </p>
      </header>
      <div className="grid grid-cols-2 gap-2 lg:grid-cols-4">
        <Stat label={t('Installed')} value={<span translate="no">{info.release || '?'}</span>} />
        <Stat label={t('Latest')} value={<span translate="no">{latest ?? '-'}</span>} sentence={latest ? undefined : t('Not asked yet')} />
        <Stat label={t('Data schema')} value={`${info.dataSchema ?? '?'} / ${info.schema ?? '?'}`} sentence={info.dataSchema == null ? t('Not stamped yet') : undefined} />
        <Stat label={t('Update source')} value={info.updateUrl ? t('configured') : t('not set')} />
      </div>
      {packages && (
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-0.5 text-sm">
          {PACKAGES.map(([key, name]) => (
            <div key={key} className="contents">
              <dt className="text-muted-foreground" translate="no">
                {name}
              </dt>
              <dd className="tabular-nums">{packages[key] ? <span translate="no">{packages[key]}</span> : <span className="text-muted-foreground">{t('not installed')}</span>}</dd>
            </div>
          ))}
        </dl>
      )}
      <div className="flex flex-wrap gap-2">
        <Button type="button" onClick={() => void check()} disabled={checking || busy} aria-busy={checking || undefined}>
          <RefreshCw aria-hidden="true" />
          {checking ? t('Asking the release server…') : t('Check for updates')}
        </Button>
        <Confirm
          trigger={
            <Button type="button" variant="outline" disabled={busy}>
              <Undo2 aria-hidden="true" />
              {t('Roll back to the previous set…')}
            </Button>
          }
          title={t('Put the previous set of packages back?')}
          consequence={t(
            'Reinstalls the packages this router ran before its last update, kept on the router, so nothing is downloaded. The countdown puts the current set back unless you keep the change within three minutes.'
          )}
          verb={t('Roll back')}
          onConfirm={() => start('rollback', () => ask(agent.updateRollback, { guard: guardWord(true), timeout: 180 }))}
        />
      </div>
      {busy && job?.snapshot?.step && (
        <p className="text-sm" aria-live="polite">
          <StatusDot tone="busy">{job.snapshot.step}</StatusDot>
        </p>
      )}
      {!busy && job?.snapshot?.state === 'failed' && <Notice tone="bad">{job.snapshot.reason || t('It stopped and the router did not say why.')}</Notice>}
      {found && <CheckResult found={found} busy={busy} onUpdate={(args) => void start('update', () => ask(agent.updateApply, { dry_run: false, guard: guardWord(args.guard), timeout: args.timeout }))} />}
      <LastUpdate status={status} now={now} />
      <details className="text-sm">
        <summary className="cursor-pointer font-medium">{t('What an update does, step by step')}</summary>
        <ol className="mt-2 list-decimal space-y-0.5 pl-6">
          {allSteps().map((step) => (
            <li key={step}>{step}</li>
          ))}
        </ol>
        <p className="mt-2 text-muted-foreground">
          {t('Each step is written to the system log as it happens. At a console: “logread -e bm-agent”, or “bmctl version” for what this router answers now.')}
        </p>
      </details>
    </section>
  )
}
