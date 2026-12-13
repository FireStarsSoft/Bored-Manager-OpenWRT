import { RotateCw } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'

import { agent } from '../../api/client.gen'
import { run, type Asked } from '../../api/run'
import { capacityOf, TUNE_BOUNDS, type CapacityRow } from '../../app/capacity'
import { Support } from './Support'
import { Native } from './Native'
import { Confirm } from '../../components/Confirm'
import { findingTone } from '../../components/Findings'
import { Notice } from '../../components/Notice'
import { StatusDot, type Tone } from '../../components/Status'
import { Loading } from '../../components/states'
import { Button } from '../../components/ui/button'
import { t } from '../../i18n/t'
import { label } from '../../i18n/vocab.gen'
import { formatBytes, formatNumber } from '../../lib/format'
import type { CapacityReply } from '@contract/bm-agent.replies.gen'

type Capacity = CapacityReply

const LEVEL: Readonly<Record<string, [Tone, () => string]>> = {
  stable: ['ok', () => t('stable')],
  'at-risk': ['busy', () => t('at risk')],
  unstable: ['bad', () => t('unstable')],
  unknown: ['idle', () => t('unknown')]
}

/**
 * The call a finding's `fix` names, with its arguments checked here rather
 * than passed through (the retired overview's `capacityFix`): the report
 * arrives over a wire and its fixes name write calls on somebody's router. A
 * tune fix may carry only figures inside the tunable's own bounds, or
 * `flow_offload: true`; anything else renders as a row with no button, its
 * own detail still saying what to do by hand.
 */
function tuneFix(row: CapacityRow): { args: Record<string, number | boolean>; what: string } | null {
  if (row.fix?.kind !== 'tune_set') return null
  const args: Record<string, number | boolean> = {}
  const named: string[] = []
  for (const [key, value] of Object.entries(row.fix.args)) {
    if (key === 'flow_offload') {
      if (value !== true) return null
      args.flow_offload = true
      named.push(t('fw4 software flow offload on, and the firewall reloaded'))
      continue
    }
    const bounds = (TUNE_BOUNDS as Record<string, readonly [number, number]>)[key]
    if (!bounds || typeof value !== 'number' || value < bounds[0] || value > bounds[1]) return null
    args[key] = value
    named.push(`${key} = ${formatNumber(value)}`)
  }
  return named.length ? { args, what: named.join(', ') } : null
}

function Row({ row, onFixed }: { row: CapacityRow; onFixed: () => void }) {
  const fix = tuneFix(row)
  const [error, setError] = useState<string | null>(null)
  return (
    <li className="flex flex-wrap items-start justify-between gap-2 text-sm">
      <div className="min-w-0 flex-1 basis-60">
        <StatusDot tone={findingTone(row.level)} className="font-medium">
          {String(row.label)}
        </StatusDot>
        <p className="pl-3.5 break-words text-muted-foreground">
          {label('findingLevel', String(row.level))} - {String(row.detail)}
        </p>
        {error && <p className="pl-3.5 text-bad-text">{error}</p>}
      </div>
      {fix && (
        <Confirm
          trigger={
            <Button type="button" variant="outline" size="sm">
              {t('Fix')}
            </Button>
          }
          title={t('Apply this fix on the router now?')}
          consequence={t('%s. The values apply at once and are pinned under /etc/sysctl.d/, so they survive a reboot.', fix.what)}
          verb={t('Apply')}
          destructive={false}
          onConfirm={async () => {
            const ran = await run(agent.tuneSet, fix.args)
            if (ran.status === 'done') {
              toast.success(t('Applied. Asking the router again.'))
              setError(null)
              onFixed()
            } else setError(ran.status === 'refused' ? ran.refusal.sentence : ran.error)
          }}
        />
      )}
    </li>
  )
}

/** What this router has, against what its configuration needs, and roughly where it stops. */
export function CapacityCard({ answer, onRecheck }: { answer: Asked<Capacity> | null; onRecheck: (force: boolean) => void }) {
  let level = 'unknown'
  let body: React.ReactNode
  if (answer === null) body = <Loading label={t('Asking the router…')} rows={3} />
  else if (!answer.ok) body = <Notice tone="warn">{answer.error}</Notice>
  else if (answer.data.ok === false)
    body = <Notice tone="warn">{String(answer.data.reason || t('The router would not work out a capacity report, and did not say why.'))}</Notice>
  else {
    const view = capacityOf(answer.data)
    level = view.level
    const about = (value: number | null) => (value === null ? '-' : `~${formatNumber(value)}`)
    const mb = (kb: number | null) => (kb === null ? '-' : formatBytes(kb * 1024))
    body = (
      <div className="flex flex-col gap-3">
        <Support data={answer.data.support} />
        <Native data={answer.data.software?.native} />
        <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-sm sm:grid-cols-3">
          {(
            [
              [t('Sessions'), `${view.sessions === null ? '-' : formatNumber(view.sessions)} / ${about(view.ceilingSessions)}`],
              [t('Bindings'), `${view.bindings === null ? '-' : formatNumber(view.bindings)} / ${about(view.ceilingBindings)}`],
              [t('Memory needed'), mb(view.neededMemKb)],
              [t('Memory available'), mb(view.haveMemKb)],
              [t('Tier'), view.tierLabel || '-'],
              [t('Next tier at'), view.tierNextAt === null ? '-' : formatNumber(view.tierNextAt)]
            ] as const
          ).map(([term, value]) => (
            <div key={term} className="flex flex-col">
              <dt className="text-xs text-muted-foreground">{term}</dt>
              <dd className="font-medium tabular-nums">{value}</dd>
            </div>
          ))}
        </dl>
        {view.reason && <p className="text-sm">{view.reason}</p>}
        {view.limitedBy && <p className="text-sm text-muted-foreground">{t('Limited first by %s.', view.limitedBy)}</p>}
        {view.rows.length > 0 && (
          <ul className="flex flex-col gap-2">
            {view.rows.map((row) => (
              <Row key={row.key} row={row} onFixed={() => onRecheck(true)} />
            ))}
          </ul>
        )}
      </div>
    )
  }
  const [tone, word] = LEVEL[level] ?? LEVEL.unknown
  return (
    <section aria-label={t('Capacity')} className="flex min-w-0 flex-col gap-2 rounded-lg border bg-card p-3 text-card-foreground md:p-4">
      <header className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h2 className="text-lg font-semibold">{t('Capacity')}</h2>
          <p className="text-sm text-muted-foreground">
            {t('Router-wide support counts and separate estimates of hardware capacity. Qualification depends on the machine and firmware.')}
          </p>
        </div>
        <StatusDot tone={tone} className="shrink-0 text-sm font-medium">
          {word()}
        </StatusDot>
      </header>
      {body}
      <div>
        <Button type="button" variant="ghost" size="sm" onClick={() => onRecheck(true)}>
          <RotateCw aria-hidden="true" />
          {t('Re-check')}
        </Button>
      </div>
    </section>
  )
}
