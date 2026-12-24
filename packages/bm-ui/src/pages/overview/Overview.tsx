import { useEffect, useState } from 'react'

import { agent } from '../../api/client.gen'
import { ask } from '../../api/run'
import { UbusError } from '../../api/ubus'
import { agentCan, provides, useAgent, type AgentInfo } from '../../app/agent'
import { useAsk } from '../../app/useAsk'
import { PageTitle } from '../../components/PageTitle'
import { Loading } from '../../components/states'
import { t } from '../../i18n/t'
import { routerNow } from '../../lib/format'
import { Activity } from './Activity'
import { CapacityCard } from './Capacity'
import { DaemonCards } from './Daemons'
import { Fallback } from './Fallback'
import { Charts, Tiles } from './Figures'
import { fromDaemons, fromDashboard, type Figures } from './figureData'
import { ReadinessCard } from './Readiness'
import { useDaemons, useDashboard, useSnapshots, type Daemons } from './useOverview'

/** Five minutes of throughput at the five-second poll, for the 2.5.0 road that has no sampler of its own. */
const SAMPLES = 60

type Sample = { t: number; rx: number; tx: number }

/** A reply that failed because the daemon has no such method - status 3, the 2.5.0 agent's answer to a 2.6.0 verb. */
function missingMethod(answer: { ok: boolean; cause?: unknown } | null): boolean {
  return !!answer && !answer.ok && answer.cause instanceof UbusError && answer.cause.kind === 'status' && answer.cause.code === 3
}

/**
 * The 2.5.0 road's own throughput history: one sample per poll the pool
 * daemon answered, stamped with the router's clock. A poll it did not answer
 * adds nothing - a nought would draw the line to the floor, which reads as
 * the traffic having stopped.
 */
function useHistory(daemons: Daemons | null, enabled: boolean): Sample[] {
  const [history, setHistory] = useState<Sample[]>([])
  useEffect(() => {
    if (!enabled || !daemons?.pppoe?.ok) return
    const now = fromDaemons(daemons, []).throughput
    if (!now) return
    const at = routerNow(daemons.pppoe.data)
    setHistory((before) => (before.at(-1)?.t === at ? before : [...before, { t: at, ...now }].slice(-SAMPLES)))
  }, [daemons, enabled])
  return history
}

/**
 * The numbers and the daemons, on one road: the dashboard's, or the 2.5.0
 * reads'. Keyed by the road in `Body`, so a change of road is a fresh mount
 * and the new road's first read is asked at once rather than at the next
 * five-second tick.
 */
function Road({ info, live, dashboard }: { info: AgentInfo; live: boolean; dashboard: ReturnType<typeof useDashboard> }) {
  const daemons = useDaemons(info, !live)
  const history = useHistory(daemons, !live)
  const figures: Figures = (live && dashboard?.ok ? fromDashboard(dashboard.data, dashboard.receivedAt) : null) ?? fromDaemons(daemons, history)
  const installed = { binding: provides(info, 'binding'), pppoe: provides(info, 'pppoe') }
  return (
    <>
      <Tiles figures={figures} />
      <Charts figures={figures} daemons={daemons} />
      <DaemonCards info={info} daemons={daemons} installed={installed} />
    </>
  )
}

function Body({ info }: { info: AgentInfo }) {
  // O115: `dashboard` is asked only when the agent names it in `methods[]`,
  // and a status 3 on it (a daemon older than its list) falls back to the
  // reads 2.5.0 answers - the same page, drawn the old way. `readiness` no
  // longer forks this way: packages/bm-ui/Makefile:47 pins EXTRA_DEPENDS to
  // a bm-agent >= this release, and every agent from 2.6.0 on names
  // `readiness`, so the agent this page runs beside always has it.
  const canDashboard = agentCan(info, 'dashboard')
  const dashboard = useDashboard(canDashboard)
  const live = canDashboard && !missingMethod(dashboard)
  const snapshots = useSnapshots()
  const canReadiness = agentCan(info, 'readiness')
  const [readiness, recheck] = useAsk(() => (canReadiness ? ask(agent.readiness, {}) : Promise.resolve(null)))
  const [capacity, recapacity] = useAsk((force) => ask(agent.capacity, { refresh: force }), 60_000)

  return (
    <div className="flex flex-col gap-4">
      <Road key={live ? 'dashboard' : 'daemons'} info={info} live={live} dashboard={dashboard} />
      <div className="grid items-start gap-3 lg:grid-cols-2">
        <ReadinessCard answer={readiness} onRecheck={() => recheck()} onInstalled={() => recheck()} />
        <CapacityCard answer={capacity} onRecheck={(force) => recapacity(force)} />
      </div>
      <Activity answer={snapshots} now={routerNow(info)} />
    </div>
  )
}

/**
 * `#/` (design §6b): whether the router is doing its work, on one page - the
 * three daemons, the numbers that say how much, what every feature needs,
 * how far the router scales, and what changed it recently. When bm-agent
 * itself does not answer - its last `info` failed, whatever it said before -
 * the page is drawn from `bm.status` instead, which rpcd answers with every
 * daemon stopped.
 */
export default function Overview() {
  const info = useAgent((state) => state.info)
  const error = useAgent((state) => state.error)
  return (
    <div className="flex flex-col gap-4">
      <PageTitle sentence={t('What the three router daemons are doing, what every feature needs, and how far this router scales. The app drives the same calls; nothing here is a second opinion.')}>
        {t('Overview')}
      </PageTitle>
      {error ? <Fallback /> : info ? <Body info={info} /> : <Loading label={t('Asking the router…')} rows={4} />}
    </div>
  )
}
