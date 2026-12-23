import { agent } from '../../api/client.gen'
import { ask } from '../../api/run'
import { useAgent } from '../../app/agent'
import { capacityOf } from '../../app/capacity'
import { useAsk } from '../../app/useAsk'
import { PageTitle } from '../../components/PageTitle'
import { ErrorState, Loading } from '../../components/states'
import { t } from '../../i18n/t'
import { routerNow } from '../../lib/format'
import { Packages } from './Packages'
import { Scaling } from './Scaling'
import { Snapshots } from './Snapshots'
import { Updates } from './Updates'

/**
 * `#/maintenance` (design §6b): looking after the router underneath the
 * features, on one page - the updater and the packages the features need, the
 * snapshots and the way back, and the kernel limits that decide how far it
 * scales. Everything here is bm-agent's; a router whose agent does not answer
 * gets that sentence and nothing that would only fail.
 */
export default function Maintenance() {
  const info = useAgent((state) => state.info)
  const error = useAgent((state) => state.error)
  // One capacity report for the page: the package releases Updates lists and
  // the figures "Sized for this router" fills in come from the same answer.
  const [capacity] = useAsk(() => ask(agent.capacity, {}), 60_000)
  const view = capacity?.ok && capacity.data.ok !== false ? capacityOf(capacity.data) : null

  let body: React.ReactNode
  if (info) {
    const now = routerNow(info)
    body = (
      <>
        <div className="grid items-start gap-4 xl:grid-cols-2">
          <Updates info={info} packages={view?.packages ?? null} now={now} />
          <Packages info={info} />
        </div>
        <Snapshots now={now} />
        <Scaling capacity={view} />
      </>
    )
  } else if (error) {
    body = <ErrorState sentence={t("Snapshots, updates and tuning are bm-agent's, and it did not answer: %s", error)} />
  } else body = <Loading label={t('Asking the router…')} rows={6} />

  return (
    <div className="flex flex-col gap-4">
      <PageTitle
        sentence={t(
          "The router's own safety net and upkeep: the snapshots it can put back without anybody reaching it, the updater it runs only when asked, and the kernel limits that decide how far it scales."
        )}
      >
        {t('Maintenance')}
      </PageTitle>
      {body}
    </div>
  )
}
