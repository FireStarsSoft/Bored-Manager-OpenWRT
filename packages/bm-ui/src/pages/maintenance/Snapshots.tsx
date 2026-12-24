import { Camera } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'

import { agent } from '../../api/client.gen'
import { ask, run } from '../../api/run'
import { isGuard, reasonText, snapshotsOf } from '../../app/snapshots'
import { useAsk } from '../../app/useAsk'
import { Notice } from '../../components/Notice'
import { Empty, ErrorState, Loading } from '../../components/states'
import { Button } from '../../components/ui/button'
import { When } from '../../components/When'
import { t } from '../../i18n/t'
import { formatBytes } from '../../lib/format'
import { SnapshotActions } from './SnapshotActions'

/**
 * The router's own safety net (the retired maintenance page's "Snapshots"):
 * a copy of its configuration taken before every change it makes, which it
 * can put back without anybody being able to reach it. Two classes are kept
 * (R20) - ten ordinary ones and three the countdown took - plus the baseline,
 * so the list is short and drawn whole rather than paged.
 */
export function Snapshots({ now }: { now: number }) {
  const [answer, refresh] = useAsk(() => ask(agent.configList, {}), 10_000)
  const [taking, setTaking] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function take() {
    setTaking(true)
    setError(null)
    const ran = await run(agent.configSnapshot, { reason: 'manual' })
    setTaking(false)
    if (ran.status === 'done') {
      toast.success(t('Snapshot taken.'))
      refresh()
    } else setError(ran.status === 'refused' ? ran.refusal.sentence : ran.error)
  }

  let body: React.ReactNode
  if (answer === null) body = <Loading label={t('Asking the router for its snapshots…')} rows={3} />
  else if (!answer.ok) body = <ErrorState sentence={answer.error} onRetry={() => refresh()} />
  else {
    const list = snapshotsOf(answer.data)
    body = list.length ? (
      <div className="overflow-x-auto rounded-md border">
        <table className="w-full border-collapse text-sm">
          <caption className="sr-only">{t('Snapshots')}</caption>
          <thead className="border-b bg-muted text-xs text-muted-foreground">
            <tr>
              <th scope="col" className="px-2.5 py-2 text-left font-medium">
                {t('Taken')}
              </th>
              <th scope="col" className="px-2.5 py-2 text-left font-medium">
                {t('Why')}
              </th>
              <th scope="col" className="hidden px-2.5 py-2 text-left font-medium sm:table-cell">
                {t('Release')}
              </th>
              <th scope="col" className="hidden px-2.5 py-2 text-right font-medium lg:table-cell">
                {t('Size')}
              </th>
              <th scope="col" className="w-12 px-1">
                <span className="sr-only">{t('Actions')}</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {list.map((entry) => (
              <tr key={entry.id} className="border-b last:border-0">
                <td className="px-2.5 py-1.5 whitespace-nowrap">
                  <When at={entry.at} now={now} />
                  {entry.baseline && <span className="ml-2 text-xs font-medium text-muted-foreground">{t('baseline')}</span>}
                </td>
                <td className="px-2.5 py-1.5">
                  {reasonText(entry)}
                  {isGuard(entry) && <span className="sr-only"> {t('(kept in the countdown class)')}</span>}
                </td>
                <td className="hidden px-2.5 py-1.5 tabular-nums sm:table-cell" translate="no">
                  {entry.release || '-'}
                </td>
                <td className="hidden px-2.5 py-1.5 text-right tabular-nums lg:table-cell">{formatBytes(entry.size)}</td>
                <td className="px-1 text-right">
                  <SnapshotActions entry={entry} onChanged={() => refresh()} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    ) : (
      <Empty
        title={t('This router has taken no snapshot yet.')}
        sentence={t('One is taken automatically before the next change; the button above takes one now.')}
      />
    )
  }

  return (
    <section aria-labelledby="maintenance-snapshots" className="flex min-w-0 flex-col gap-3 rounded-lg border bg-card p-3 text-card-foreground md:p-4">
      <header className="flex flex-wrap items-end justify-between gap-2">
        <div className="min-w-0">
          <h2 id="maintenance-snapshots" className="text-lg font-semibold">
            {t('Snapshots')}
          </h2>
          <p className="max-w-prose text-sm text-muted-foreground">
            {t('The router keeps a copy of its own configuration before every change it makes, and can put one back without anybody being able to reach it.')}
          </p>
        </div>
        <Button type="button" onClick={() => void take()} disabled={taking} aria-busy={taking || undefined}>
          <Camera aria-hidden="true" />
          {taking ? t('Working…') : t('Take a snapshot now')}
        </Button>
      </header>
      {error && <Notice tone="bad">{error}</Notice>}
      {body}
      <p className="max-w-prose text-sm text-muted-foreground">
        {t(
          'The ten most recent snapshots taken by hand or before a restore are kept, and the baseline, which nothing ever deletes. The ones the countdown takes before each change are kept apart - the three most recent - so a busy day of changes never pushes out one you took yourself. When all of them together pass 2 MB, the oldest go, countdown snapshots first.'
        )}
      </p>
    </section>
  )
}
