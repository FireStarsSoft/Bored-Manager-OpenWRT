import type { PoolLegacyEntry } from '@contract/bm-pppoe.records.gen'

import { Button } from '../../components/ui/button'
import { t } from '../../i18n/t'
import { formatNumber } from '../../lib/format'
import type { Deleting } from './DeletePool'

/**
 * Pools an earlier release made as numbered session runs (the retired page's
 * "Pools from the old model", a 2.5.0 control that survives by name [B5]).
 * This release neither edits nor watches them: each can only be deleted, and
 * made again as a pool. Deleting one goes through the same typed dialog, with
 * the same Force, as a pool of the new model (`DeletePool`, `pool_delete`).
 */
export function LegacyPools({ legacy, onDelete }: { legacy: readonly PoolLegacyEntry[]; onDelete: (deleting: Deleting) => void }) {
  if (!legacy.length) return null
  return (
    <section aria-labelledby="pppoe-legacy" className="flex min-w-0 flex-col gap-3 rounded-lg border bg-card p-3 text-card-foreground md:p-4">
      <header>
        <h2 id="pppoe-legacy" className="text-lg font-semibold">
          {t('Pools from the old model')}
        </h2>
        <p className="max-w-prose text-sm text-muted-foreground">
          {t('An earlier release made these as numbered runs of sessions. This release neither edits nor watches them: delete each one and create it again as a pool.')}
        </p>
      </header>
      <div className="overflow-x-auto rounded-md border">
        <table className="w-full border-collapse text-sm">
          <caption className="sr-only">{t('Pools from the old model')}</caption>
          <thead className="border-b bg-muted text-xs text-muted-foreground">
            <tr>
              <th scope="col" className="px-2.5 py-2 text-left font-medium">
                {t('Pool')}
              </th>
              <th scope="col" className="hidden px-2.5 py-2 text-left font-medium sm:table-cell">
                {t('Carrier')}
              </th>
              <th scope="col" className="px-2.5 py-2 text-right font-medium">
                {t('Sessions')}
              </th>
              <th scope="col" className="w-24 px-1">
                <span className="sr-only">{t('Actions')}</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {legacy.map((one) => (
              <tr key={one.id} className="border-b last:border-0">
                <td className="px-2.5 py-1.5" translate="no">
                  {one.id}{' '}
                  <span className="text-muted-foreground">
                    ({one.prefix}
                    {one.seqFrom}-{one.prefix}
                    {one.seqTo})
                  </span>
                </td>
                <td className="hidden px-2.5 py-1.5 sm:table-cell" translate="no">
                  {one.carrier}
                </td>
                <td className="px-2.5 py-1.5 text-right tabular-nums">{formatNumber(one.count)}</td>
                <td className="px-1 py-1 text-right">
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="text-bad-text"
                    aria-label={t('Delete the old pool %s…', one.id)}
                    onClick={(event) => onDelete({ id: one.id, label: one.id, sessions: one.count, legacy: true, from: event.currentTarget })}
                  >
                    {t('Delete…')}
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}
