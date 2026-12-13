import { BarList } from '../../components/charts/BarList'
import { TimeSeries } from '../../components/charts/Chart'
import { Stat } from '../../components/Stat'
import { t } from '../../i18n/t'
import { label } from '../../i18n/vocab.gen'
import { formatNumber, formatRate, locale } from '../../lib/format'
import type { Figures } from './figureData'
import type { Daemons } from './useOverview'

const clock = (value: string | number | null) =>
  typeof value === 'number' ? new Intl.DateTimeFormat(locale(), { timeStyle: 'short' }).format(new Date(value * 1000)) : '-'

/** The Stats row (the UI contract "page shape"): the figure first, the sentence under it, a dash for what nobody read. */
export function Tiles({ figures }: { figures: Figures }) {
  const { sessions, clients, wans, throughput } = figures
  return (
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
      <Stat
        label={t('PPPoE sessions up')}
        notRead={!sessions}
        value={sessions ? formatNumber(sessions.up) : undefined}
        sentence={sessions ? t('%s dialing, %s in error, of %s', formatNumber(sessions.dialing), formatNumber(sessions.error), formatNumber(sessions.total)) : undefined}
      />
      <Stat
        label={t('Clients bound')}
        notRead={!clients}
        value={clients ? formatNumber(clients.bound) : undefined}
        sentence={clients ? t('%s waiting for a WAN', formatNumber(clients.waiting)) : undefined}
      />
      <Stat
        label={t('WANs up')}
        notRead={!wans}
        value={wans ? formatNumber(wans.up) : undefined}
        sentence={wans ? t('%s in error', formatNumber(wans.error)) : undefined}
      />
      <Stat
        label={t('Throughput')}
        notRead={!throughput}
        value={throughput ? formatRate(throughput.rx + throughput.tx) : undefined}
        sentence={throughput ? t('%s down, %s up', formatRate(throughput.rx), formatRate(throughput.tx)) : undefined}
      />
    </div>
  )
}

const BINDING_STATES = ['bound', 'held', 'fallback', 'stranded', 'shadowed', 'waiting', 'disabled', 'refused'] as const
const SESSION_STATES = [
  ['up', 'download'],
  ['dialing', 'disk'],
  ['error', 'net'],
  ['stopped', 'mem']
] as const

/** The charts: throughput over time across the row, then sessions and bindings by state side by side. */
export function Charts({ figures, daemons }: { figures: Figures; daemons: Daemons | null }) {
  const core = daemons?.wanbind?.ok ? (daemons.wanbind.data.core ?? null) : null
  const sessions = figures.sessions
  return (
    <div className="grid gap-3 lg:grid-cols-2">
      <TimeSeries
        className="lg:col-span-2"
        title={t('Throughput, last five minutes')}
        sentence={t('The sum of every pool on this router, sampled each time this page refreshes.')}
        read={figures.throughput !== null}
        data={figures.series}
        x="t"
        xLabel={t('Time')}
        series={[
          { key: 'rx', label: t('Received'), colour: 'download' },
          { key: 'tx', label: t('Sent'), colour: 'upload' }
        ]}
        formatX={clock}
        formatY={formatRate}
      />
      <BarList
        title={t('Sessions by state')}
        sentence={t('Every PPPoE session on this router, by what it is doing now.')}
        read={sessions !== null}
        rows={SESSION_STATES.map(([state, colour]) => ({ key: state, label: label('sessionStatus', state), value: sessions?.[state] ?? 0, colour }))}
        format={formatNumber}
        empty={t('This router has no PPPoE session.')}
      />
      <BarList
        title={t('Bindings by state')}
        sentence={t('Every binding placed by hand, by what the router is doing with it.')}
        read={core !== null}
        rows={BINDING_STATES.map((state) => ({ key: state, label: label('bindingState', state), value: core?.[state] ?? 0 }))}
        format={formatNumber}
        empty={t('No binding has been placed by hand.')}
        hideZero
      />
    </div>
  )
}
