import type { AgentInfo } from '../../app/agent'
import { StatusDot, type Tone } from '../../components/Status'
import { t } from '../../i18n/t'
import { formatBytes, formatDuration, formatNumber, formatWhen, routerNow } from '../../lib/format'
import type { Daemons } from './useOverview'

/** A term and its value, in the card's two columns. */
function Row({ term, value }: { term: string; value: React.ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{term}</dt>
      <dd className="min-w-0 truncate text-right tabular-nums">{value}</dd>
    </>
  )
}

type Facts = ReadonlyArray<[string, React.ReactNode]>

/**
 * One daemon, whether or not it is there (the retired overview's
 * `daemonCard`). A daemon that did not answer, or is not installed, is a
 * card saying which, with what it would do and what to run - never a card of
 * zeros, which would be a reading nobody took.
 */
function DaemonCard({ title, what, facts, missing, state, note }: { title: string; what: string; facts: Facts | null; missing: string; state: { tone: Tone; word: string }; note?: string | null }) {
  return (
    <section aria-label={title} className="flex min-w-0 flex-col gap-2 rounded-lg border bg-card p-3 text-card-foreground md:p-4">
      <header className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <h2 className="text-lg font-semibold">{title}</h2>
          <p className="text-sm text-muted-foreground">{what}</p>
        </div>
        <StatusDot tone={state.tone} className="shrink-0 text-sm font-medium">
          {state.word}
        </StatusDot>
      </header>
      {facts ? (
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1 text-sm">
          {facts.map(([term, value]) => (
            <Row key={term} term={term} value={value} />
          ))}
        </dl>
      ) : (
        <p className="text-sm text-muted-foreground">{missing}</p>
      )}
      {note && <p className="text-sm text-warn-text">{note}</p>}
    </section>
  )
}

const RUNNING = (): { tone: Tone; word: string } => ({ tone: 'ok', word: t('running') })
const SILENT = (): { tone: Tone; word: string } => ({ tone: 'idle', word: t('not answering') })
const ABSENT = (): { tone: Tone; word: string } => ({ tone: 'idle', word: t('not installed') })

const memory = (rssKb: unknown) => (typeof rssKb === 'number' && rssKb >= 0 ? formatBytes(rssKb * 1024) : t('not reported'))

/** A package's release off `bm.agent info`'s feature list - how the PPPoE card names its version without asking the pool daemon for its pools. */
export function featureRelease(info: AgentInfo | null, name: string): string | null {
  const features = Array.isArray(info?.features) ? (info.features as Array<{ name?: unknown; version?: unknown }>) : []
  const found = features.find((one) => one && one.name === name)
  return found && typeof found.version === 'string' && found.version ? found.version : null
}

/**
 * The three daemons, agent first - the one every other page is drawn from.
 * The PPPoE card is drawn from `bm.pppoe stats` and the agent's feature list:
 * the pool daemon's `info` carries account names (the contract's CREDENTIAL
 * note), and this page asks for it only on a 2.5.0 router, whose agent has
 * no dashboard to count the sessions instead.
 */
export function DaemonCards({ info, daemons, installed }: { info: AgentInfo | null; daemons: Daemons | null; installed: { binding: boolean; pppoe: boolean } }) {
  const agentStats = daemons?.agentStats?.ok ? daemons.agentStats.data : null
  const wanbind = daemons?.wanbind?.ok ? daemons.wanbind.data : null
  const wanbindStats = daemons?.wanbindStats?.ok ? daemons.wanbindStats.data : null
  const poolStats = daemons?.pppoeStats?.ok ? daemons.pppoeStats.data : null
  const poolInfo = daemons?.pppoe?.ok ? daemons.pppoe.data : null
  const core = wanbind?.core ?? null
  // `enabled` is the instance half's switch alone: hand-placed bindings are
  // kept either way, and the daemon says so itself (`bindingsMaintained`).
  const halved = wanbind?.enabled === false && wanbind?.bindingsMaintained === true
  const unverified = wanbind?.netlink?.unverified ?? 0
  const poolRelease = featureRelease(info, 'bm-pppoe-pool')

  return (
    <div className="grid gap-3 lg:grid-cols-3">
      <DaemonCard
        title={t('Agent')}
        what={t('Snapshots, the countdown, and the updater')}
        state={info ? RUNNING() : SILENT()}
        facts={
          info && [
            [t('Version'), t('%s, ubus API %d', String(info.release || '?'), Number(info.apiVersion ?? 0))],
            [t('Uptime'), formatDuration(Number(info.uptime ?? 0))],
            [t('Memory'), memory(agentStats?.rssKb)],
            [t('Router clock'), formatWhen(routerNow(info))]
          ]
        }
        missing={t('bm-agent did not answer. Check “logread -e bm-agent”.')}
      />
      <DaemonCard
        title={t('WAN Binding')}
        what={t('One DHCP client, one WAN')}
        state={!installed.binding ? ABSENT() : !wanbind ? SILENT() : halved ? { tone: 'busy', word: t('pools stopped') } : wanbind.enabled === false ? { tone: 'busy', word: t('switched off') } : RUNNING()}
        facts={
          wanbind && [
            [t('Bound by hand'), core ? (core.bindings ? t('%d of %d', core.bound ?? 0, core.bindings) : t('none')) : '-'],
            [t('Version'), t('%s, ubus API %d', String(wanbind.release || '?'), Number(wanbind.apiVersion ?? 0))],
            [t('Uptime'), formatDuration(Number(wanbind.uptime ?? 0))],
            [t('Memory'), memory(wanbindStats?.rssKb)]
          ]
        }
        missing={
          installed.binding
            ? t('bm-wanbind is installed but is not answering. Check “logread -e bm-wanbind”.')
            : t('bm-wanbind is not installed. Without it there is no WAN Binding on this router: nothing hands a client its own WAN, and nothing keeps a hand-placed binding in force. Install it from Router packages in the app, or with “apk add bm-wanbind”.')
        }
        note={
          halved
            ? t('The instance half is switched off, so no pool hands a client a WAN of its own. Bindings placed by hand are not an instance and are still being kept in force.')
            : unverified > 0
              ? t('%d rule(s) this router wrote are not in the kernel a moment later. Something else here is removing them - a Bored Manager module older than 3.4.0 does exactly that while the app is connected. The WAN Binding page names them.', unverified)
              : null
        }
      />
      <DaemonCard
        title={t('PPPoE Dialer')}
        what={t('Many sessions over one carrier')}
        state={!installed.pppoe ? ABSENT() : !poolStats ? SILENT() : RUNNING()}
        facts={
          poolStats && [
            [t('Sessions'), formatNumber(poolStats.sessions ?? 0)],
            ...(poolInfo ? ([[t('Pools'), formatNumber(poolInfo.pools?.length ?? 0)]] as Facts) : []),
            [t('Version'), poolRelease ?? String(poolInfo?.release || '?')],
            [t('Uptime'), formatDuration(Number(poolStats.uptime ?? 0))],
            [t('Memory'), memory(poolStats.rssKb)]
          ]
        }
        missing={
          installed.pppoe
            ? t('bm-pppoe-pool is installed but is not answering. Check “logread -e bm-pppoe”.')
            : t('bm-pppoe-pool is not installed. Without it this router dials no pools.')
        }
      />
    </div>
  )
}
