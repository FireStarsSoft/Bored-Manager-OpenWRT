import type { Figures } from '../../app/wanbind'
import { Stat } from '../../components/Stat'
import { t } from '../../i18n/t'
import { formatNumber } from '../../lib/format'

/**
 * Six figures over the binding pages - the retired page's tiles, both halves
 * of the router added up off one `info` reply. The last is the one nobody
 * thinks to look for: a write the kernel accepted and then did not have, which
 * is what a second tool writing into these priorities looks like from here.
 * `null` is the binder not answering, said as that and never as zero.
 */
export function BindingFigures({ figures }: { figures: Figures | null }) {
  const notRead = figures === null
  const n = (value: number | null | undefined) => (typeof value === 'number' ? formatNumber(value) : '-')
  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
      <Stat label={t('Bound')} value={n(figures?.bound)} notRead={notRead} sentence={t('clients on a WAN of their own')} />
      <Stat label={t('Held')} value={n(figures?.held)} notRead={notRead} sentence={t('neither on their WAN nor queued for one')} />
      <Stat label={t('Waiting')} value={n(figures?.waiting)} notRead={notRead} sentence={t('clients with no WAN yet')} />
      <Stat label={t('By hand')} value={n(figures?.byHand)} notRead={notRead} sentence={t('bindings placed by hand')} />
      <Stat label={t('Instances')} value={n(figures?.instances)} notRead={notRead} sentence={t('in the configuration, running or not')} />
      <Stat
        label={t('Unverified writes')}
        value={figures?.unverified === null ? '-' : n(figures?.unverified)}
        notRead={notRead}
        sentence={figures && (figures.unverified ?? 0) > 0 ? t('rules the kernel took and then did not have - something else writes these priorities') : t('rules the kernel took and then did not have')}
      />
    </div>
  )
}
