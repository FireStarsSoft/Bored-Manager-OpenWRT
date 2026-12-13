import { RotateCw } from 'lucide-react'

import { agent } from '../../api/client.gen'
import { ask } from '../../api/run'
import { agentCan, type AgentInfo } from '../../app/agent'
import { useAsk } from '../../app/useAsk'
import { Notice } from '../../components/Notice'
import { Loading } from '../../components/states'
import { Button } from '../../components/ui/button'
import { t } from '../../i18n/t'
import { GroupInstall } from './GroupInstall'

/**
 * Installing what a feature is missing (design §6b: installs as jobs, R19).
 * The groups are the router's own - the ones `bm.agent readiness` says would
 * still change an answer, each with the packages it installs - so this page
 * never carries a list of package names of its own. A router whose agent
 * predates the verb (O115) says so rather than offering a button it could
 * not follow through.
 */
export function Packages({ info }: { info: AgentInfo }) {
  const can = agentCan(info, 'readiness') && agentCan(info, 'install_package')
  const [answer, refresh] = useAsk(() => (can ? ask(agent.readiness, {}) : Promise.resolve(null)))

  let body: React.ReactNode
  if (!can) body = <Notice tone="warn">{t("This router's agent predates installs from this page; update the router packages first, from Updates above.")}</Notice>
  else if (answer === null) body = <Loading label={t('Asking the router what it is missing…')} rows={2} />
  else if (!answer.ok) body = <Notice tone="bad">{answer.error}</Notice>
  else if (answer.data.ok === false) body = <Notice tone="bad">{String(answer.data.problem || t('The router would not work out what it is missing, and did not say why.'))}</Notice>
  else {
    const groups = answer.data.groups ?? []
    body = groups.length ? (
      <ul className="flex flex-col gap-3">
        {groups.map((group) => (
          <li key={group.key} className="flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0 flex-1 basis-56">
              <p className="text-sm font-medium">{group.title}</p>
              <p className="text-sm text-muted-foreground">
                {group.purpose} · <span translate="no">{group.packages.join(', ')}</span>
              </p>
            </div>
            <GroupInstall group={group} onSettled={() => refresh()} />
          </li>
        ))}
      </ul>
    ) : (
      <p className="text-sm text-muted-foreground">{t('Every package the installed features need is on the router.')}</p>
    )
  }

  return (
    <section aria-labelledby="maintenance-packages" className="flex min-w-0 flex-col gap-3 rounded-lg border bg-card p-3 text-card-foreground md:p-4">
      <header className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h2 id="maintenance-packages" className="text-lg font-semibold">
            {t('Packages the features need')}
          </h2>
          <p className="max-w-prose text-sm text-muted-foreground">
            {t('What the router is missing for a feature to work, installed with apk as a job that keeps running if you leave the page.')}
          </p>
        </div>
        {can && (
          <Button type="button" variant="ghost" size="sm" onClick={() => refresh()}>
            <RotateCw aria-hidden="true" />
            {t('Re-check')}
          </Button>
        )}
      </header>
      {body}
    </section>
  )
}
