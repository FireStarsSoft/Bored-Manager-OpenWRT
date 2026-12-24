import { RotateCw } from 'lucide-react'

import type { Asked } from '../../api/run'
import { Notice } from '../../components/Notice'
import { StatusDot, type Tone } from '../../components/Status'
import { Loading } from '../../components/states'
import { Button } from '../../components/ui/button'
import { t } from '../../i18n/t'
import { label } from '../../i18n/vocab.gen'
import { GroupInstall } from '../maintenance/GroupInstall'
import type { ReadinessReply } from '@contract/bm-agent.replies.gen'

type Readiness = ReadinessReply

const STATUS_TONE: Readonly<Record<string, Tone>> = { ok: 'ok', warn: 'busy', bad: 'bad', unknown: 'idle' }
const STATE_TONE: Readonly<Record<string, Tone>> = { ready: 'ok', attention: 'busy', blocked: 'bad' }

/**
 * What every feature needs from this router, asked live (`bm.agent
 * readiness`, the same verdict the app's readiness page draws). A card whose
 * rows are all fine is one line; a row that is not says which and why, and a
 * gap a package group would close offers that group's install as a job
 * (`GroupInstall`, the same control the Maintenance page offers it with).
 */
export function ReadinessCard({ answer, onRecheck, onInstalled }: { answer: Asked<Readiness> | null; onRecheck: () => void; onInstalled: () => void }) {
  let body: React.ReactNode
  let state: string | null = null
  if (answer === null) body = <Loading label={t('Asking the router…')} rows={3} />
  else if (!answer.ok) body = <Notice tone="warn">{answer.error}</Notice>
  else if (answer.data.ok === false)
    body = <Notice tone="warn">{String(answer.data.problem || t('The router would not work out what it is missing, and did not say why.'))}</Notice>
  else {
    const data = answer.data
    state = typeof data.state === 'string' ? data.state : null
    const groups = new Map((data.groups ?? []).map((group) => [group.key, group]))
    body = (
      <div className="flex flex-col gap-3">
        {(data.cards ?? []).map((card) => {
          const rows = (data.rows ?? []).filter((row) => row.card === card.key)
          const problems = rows.filter((row) => row.status !== 'ok')
          return (
            <div key={card.key} className="flex flex-col gap-1.5">
              <h3 className="text-sm font-semibold">{card.title}</h3>
              {problems.length === 0 ? (
                <p className="text-sm text-muted-foreground">{card.okNote}</p>
              ) : (
                <ul className="flex flex-col gap-2">
                  {problems.map((row) => {
                    const group = row.group ? groups.get(row.group) : undefined
                    return (
                      <li key={row.key} className="flex flex-wrap items-start justify-between gap-2 text-sm">
                        <div className="min-w-0 flex-1 basis-60">
                          <StatusDot tone={STATUS_TONE[row.status] ?? 'idle'} className="font-medium">
                            {row.title}
                          </StatusDot>
                          <p className="pl-3.5 break-words text-muted-foreground">
                            {label('readinessStatus', row.status)} - {row.detail}
                          </p>
                        </div>
                        {group && <GroupInstall group={group} onSettled={onInstalled} />}
                      </li>
                    )
                  })}
                </ul>
              )}
            </div>
          )
        })}
        {data.hookArmed && data.hookArmed.armed === false && data.hookArmed.read !== false && (
          <Notice tone="warn">{t('dnsmasq is not calling the lease hook, so new DHCP leases are not seen until the next full pass.')}</Notice>
        )}
      </div>
    )
  }
  return (
    <section aria-label={t('Requirements')} className="flex min-w-0 flex-col gap-2 rounded-lg border bg-card p-3 text-card-foreground md:p-4">
      <header className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h2 className="text-lg font-semibold">{t('Requirements')}</h2>
          <p className="text-sm text-muted-foreground">
            {t('What every feature needs from this router, asked live. A missing piece is a feature that breaks - this row is where it says so first.')}
          </p>
        </div>
        {state && (
          <StatusDot tone={STATE_TONE[state] ?? 'idle'} className="shrink-0 text-sm font-medium">
            {label('readinessState', state)}
          </StatusDot>
        )}
      </header>
      {body}
      <div>
        <Button type="button" variant="ghost" size="sm" onClick={onRecheck}>
          <RotateCw aria-hidden="true" />
          {t('Re-check')}
        </Button>
      </div>
    </section>
  )
}
