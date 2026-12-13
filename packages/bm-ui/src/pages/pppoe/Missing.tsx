import { PageTitle } from '../../components/PageTitle'
import { Empty } from '../../components/states'
import { t } from '../../i18n/t'

/**
 * What both PPPoE pages draw on a router whose agent does not list
 * bm-pppoe-pool (`provides`): the package, what the router goes without and
 * where to install it. Neither page asks the pool daemon anything then - it is
 * not there to answer.
 */
export function PppoeMissing({ sentence }: { sentence?: string }) {
  return (
    <div className="flex flex-col gap-4">
      <PageTitle sentence={sentence}>{t('PPPoE Dialer')}</PageTitle>
      <Empty
        title={t('bm-pppoe-pool is not installed')}
        sentence={t('Without it this router dials no pools. Install it from Router packages in the Bored Manager app, or with “apk add bm-pppoe-pool” on this router.')}
      />
    </div>
  )
}
