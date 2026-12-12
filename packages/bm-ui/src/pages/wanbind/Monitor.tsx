import { useCallback, useState } from 'react'

import { provides, useAgent } from '../../app/agent'
import { pagesItsLists, refreshWanbind, useWanbind, useWanbindPoll, wanbindCan } from '../../app/wanbind'
import { Notice } from '../../components/Notice'
import { PageTitle } from '../../components/PageTitle'
import { Empty, Loading } from '../../components/states'
import { t } from '../../i18n/t'
import { MonitorToolbar } from './MonitorToolbar'
import type { RulesAround } from './rulesSource'
import { RulesView } from './RulesView'
import { WanbindNotices } from './WanbindNotices'

/**
 * `#/wanbind/monitor` (design T80): every ip rule on the router, ours and
 * everybody's, read straight off netlink - the question LuCI's own Routing
 * page cannot answer, because it reads /etc/config/network, where none of
 * these are. One page of rules from the router, each explained when it is
 * opened; the whole router counted by owner and by band; the routing tables
 * every rule points into; and the three verbs somebody with a router in a bad
 * state came here to press.
 */
export default function Monitor() {
  const agentInfo = useAgent((state) => state.info)
  const info = useWanbind((state) => state.info)
  const error = useWanbind((state) => state.error)
  const [around, setAround] = useState<RulesAround | null>(null)
  // Moves when the page has changed something: the rules are asked for again, the page keeps its place.
  const [version, setVersion] = useState(0)
  useWanbindPoll()
  const changed = useCallback(() => {
    setVersion((n) => n + 1)
    void refreshWanbind()
  }, [])

  const header = (
    <PageTitle sentence={t('The whole ip rule table as the kernel holds it, not as any configuration file describes it. LuCI’s own Routing page reads /etc/config/network, where none of these are.')}>
      {t('Rules on this router')}
    </PageTitle>
  )

  if (agentInfo && !provides(agentInfo, 'binding')) {
    return (
      <div className="flex flex-col gap-4">
        {header}
        <Empty
          title={t('bm-wanbind is not installed')}
          sentence={t('Without it nothing on this router writes a binding rule, and this page has nothing of its own to show. Install it from Router packages in the Bored Manager app, or with “apk add bm-wanbind” on this router.')}
        />
      </div>
    )
  }

  if (!info && error) {
    return (
      <div className="flex flex-col gap-4">
        {header}
        <Notice tone="bad" title={t('The bm-wanbind service is not answering')}>
          {t('%s Its rules stay on the router as they are; “ip -4 rule show” at a console lists them without the owners. Start it with “/etc/init.d/bm-wanbind start”.', error)}
        </Notice>
      </div>
    )
  }

  if (!info) {
    return (
      <div className="flex flex-col gap-4">
        {header}
        <Loading label={t('Asking the router for its rules…')} rows={6} />
      </div>
    )
  }

  const canList = wanbindCan(info, 'rules')
  const paged = pagesItsLists(info)

  return (
    <div className="flex flex-col gap-4">
      {header}
      <MonitorToolbar owners={around?.owners ?? null} interval={typeof info.interval === 'number' ? info.interval : null} canVerify={wanbindCan(info, 'verify')} onChanged={changed} />
      <WanbindNotices info={info} />
      {canList ? (
        // Mounted once the binder's version is known, so the first question is
        // asked the way this binder answers it: a page from one that pages, the
        // whole list (cut here) from one that does not.
        <RulesView key={paged ? 'paged' : 'whole'} paged={paged} version={version} around={around} onAround={setAround} info={info} />
      ) : (
        // Older than 2.4.0: it cannot read its rule table out to a page, but it
        // has always been able to run a pass and to take its rules off - the
        // two things somebody with a router in a bad state came here for.
        <Notice tone="warn" title={t('This bm-wanbind cannot list its rules')}>
          {t('Reading the rule table out to a page arrived with 2.4.0; “ip -4 rule show” at a console is the same list without the owners.')}
        </Notice>
      )}
    </div>
  )
}
