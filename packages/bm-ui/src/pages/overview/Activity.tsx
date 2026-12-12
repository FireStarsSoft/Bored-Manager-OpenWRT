import type { Asked } from '../../api/run'
import { reasonText, snapshotsOf } from '../../app/snapshots'
import { hrefOf } from '../../app/useHash'
import { Notice } from '../../components/Notice'
import { Empty, Loading } from '../../components/states'
import { When } from '../../components/When'
import { t } from '../../i18n/t'

/**
 * Recent activity, built from the snapshot history - the router's own record
 * of what changed it (the retired overview's "Recent activity"). A list the
 * router did not answer with is said to be that, never "no snapshot yet":
 * that sentence would send somebody to take a baseline they already have.
 */
export function Activity({ answer, now }: { answer: Asked<{ snapshots?: unknown }> | null; now: number }) {
  let body: React.ReactNode
  if (answer === null) body = <Loading label={t('Asking the router for its snapshot history…')} rows={2} />
  else if (!answer.ok)
    body = <Notice tone="warn">{t('The router did not answer with its snapshot list, so nothing is listed here. This is not a router with no history: %s', answer.error)}</Notice>
  else {
    const list = snapshotsOf(answer.data).slice(0, 8)
    body = list.length ? (
      <ul className="flex flex-col divide-y text-sm">
        {list.map((entry) => (
          <li key={entry.id} className="flex flex-wrap items-baseline justify-between gap-x-4 py-1.5">
            <span className="min-w-0">
              {reasonText(entry)}
              {entry.baseline && <span className="ml-2 text-xs text-muted-foreground">{t('(baseline)')}</span>}
            </span>
            <span className="text-muted-foreground">
              <When at={entry.at} now={now} />
            </span>
          </li>
        ))}
      </ul>
    ) : (
      <Empty title={t('No snapshot has been taken on this router yet.')} sentence={t('One is taken automatically before the next change.')} />
    )
  }
  return (
    <section aria-label={t('Recent activity')} className="flex min-w-0 flex-col gap-2 rounded-lg border bg-card p-3 text-card-foreground md:p-4">
      <header className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="text-lg font-semibold">{t('Recent activity')}</h2>
        <a href={hrefOf('/maintenance')} className="text-sm text-primary underline-offset-2 hover:underline pointer-coarse:inline-flex pointer-coarse:min-h-[44px] pointer-coarse:items-center">
          {t('All snapshots')}
        </a>
      </header>
      <p className="text-sm text-muted-foreground">
        {t('Built from the snapshot history, which is the router\'s own record of what changed it. The full log is “logread -e bm-” at a console.')}
      </p>
      {body}
    </section>
  )
}
