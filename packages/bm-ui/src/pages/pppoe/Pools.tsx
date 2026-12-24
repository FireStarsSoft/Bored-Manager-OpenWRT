import type { PoolInfoEntry } from '@contract/bm-pppoe.records.gen'
import { Plus, RefreshCw, Zap } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { toast } from 'sonner'

import { agent, pppoe } from '../../api/client.gen'
import { ask, run } from '../../api/run'
import { provides, useAgent } from '../../app/agent'
import { legacyOf, poolsOf, type Pool } from '../../app/pools'
import { refreshPppoe, usePppoe, usePppoePoll } from '../../app/pppoe'
import { navigate } from '../../app/useHash'
import { usePagedSource, type PageFetch } from '../../app/usePagedSource'
import { BarList } from '../../components/charts/BarList'
import { Confirm } from '../../components/Confirm'
import { Notice } from '../../components/Notice'
import { PageTitle } from '../../components/PageTitle'
import { PagedTable, type Column } from '../../components/PagedTable'
import { Stat } from '../../components/Stat'
import { ErrorState, Loading } from '../../components/states'
import { Button } from '../../components/ui/button'
import { t } from '../../i18n/t'
import { label } from '../../i18n/vocab.gen'
import { formatNumber, formatRate } from '../../lib/format'
import { ActionConfirm, type Pending } from './ActionConfirm'
import { DaemonSettings } from './DaemonSettings'
import { DeletePool, type Deleting } from './DeletePool'
import { LegacyPools } from './LegacyPools'
import { PppoeMissing } from './Missing'
import { PoolEditor } from './PoolEditor'

const FILTERED = (pools: readonly Pool[], filter: string) => {
  const want = filter.toLowerCase()
  return want ? pools.filter((one) => [one.id, one.label, one.carrier].some((text) => text.toLowerCase().includes(want))) : pools
}

const SORTS: Readonly<Record<string, (a: Pool, b: Pool) => number>> = {
  id: (a, b) => a.id.localeCompare(b.id),
  members: (a, b) => a.members - b.members,
  up: (a, b) => a.up - b.up,
  error: (a, b) => a.error - b.error
}

/**
 * The pools as a paged table. The daemon answers its pools whole (`info`, a
 * few dozen at most - a pool is up to 500 sessions), so this list is paged in
 * the browser, from the answer already in hand; the sessions of a pool are
 * paged by the router, on the pool's own page.
 */
function poolSource(pools: readonly Pool[]): PageFetch<Pool> {
  return async ({ offset, limit, filter, sort }) => {
    const kept = FILTERED(pools, filter)
    const key = sort.replace(/^-/, '')
    const order = key in SORTS ? SORTS[key] : undefined
    const sorted = order ? [...kept].sort((a, b) => (sort.startsWith('-') ? -order(a, b) : order(a, b))) : kept
    return { ok: true, data: { rows: sorted.slice(offset, offset + limit), total: pools.length, matching: kept.length, capped: false, read: true, auditing: null, sort: order ? sort : '' } }
  }
}

/**
 * A pool's members, asked for only when its editor opens (`info {members:
 * true}`): the editor needs their VLANs, and nothing else in that answer is
 * kept - its account names stay where they arrived (`vlansOf`).
 */
export async function membersOf(id: string): Promise<PoolInfoEntry | undefined> {
  const answer = await ask(pppoe.info, { members: true })
  return answer.ok ? answer.data.pools?.find((one) => one.id === id) : undefined
}

/**
 * `#/pppoe` (design T78): every pool on the router, what its sessions are
 * doing, and the controls that survive from 2.5.0 by name [B5] - Create a
 * pool, Refresh from netifd (`reconcile`), Enable flow offload
 * (`tune_set {flow_offload:true}`), the delete-only block for pools an earlier
 * release made, and the daemon's own settings. No account name is drawn
 * anywhere on it.
 */
export default function Pools() {
  const agentInfo = useAgent((state) => state.info)
  const info = usePppoe((state) => state.info)
  const error = usePppoe((state) => state.error)
  const [creating, setCreating] = useState(false)
  const [editing, setEditing] = useState<{ pool: Pool; memberInfo: PoolInfoEntry | undefined } | null>(null)
  const [pending, setPending] = useState<Pending | null>(null)
  const [deleting, setDeleting] = useState<Deleting | null>(null)
  const [refused, setRefused] = useState<string | null>(null)
  usePppoePoll()
  const pools = poolsOf(info)
  const read = info?.read !== false
  // Pool definitions remain readable when the separate network-state read fails.
  // Keep their links and controls; only the state columns below become unknown.
  const fetchPage = useCallback((query: Parameters<PageFetch<Pool>>[0]) => poolSource(pools)(query), [pools])
  const source = usePagedSource(fetchPage, { pageSize: 50, sort: 'id', url: true })
  // The rows are the `info` in hand, so each new answer is a new page to cut -
  // no call to the router, only the slice asked for again.
  const { refresh } = source
  useEffect(() => refresh(), [info, refresh])

  const installed = provides(agentInfo, 'pppoe')
  const sentence = t('A pool is one carrier and a list of members, each dialling its own PPPoE session with its own routing table.')
  if (agentInfo && !installed) return <PppoeMissing sentence={sentence} />

  const totals = pools.reduce(
    (sum, one) => ({ members: sum.members + one.members, up: sum.up + one.up, dialing: sum.dialing + one.dialing, error: sum.error + one.error, stopped: sum.stopped + one.stopped, rx: sum.rx + one.rxBps * 8, tx: sum.tx + one.txBps * 8 }),
    { members: 0, up: 0, dialing: 0, error: 0, stopped: 0, rx: 0, tx: 0 }
  )
  const offloaded = info?.router?.flowOffload === true

  async function edit(pool: Pool) {
    setEditing({ pool, memberInfo: await membersOf(pool.id) })
  }

  const columns: ReadonlyArray<Column<Pool>> = [
    {
      id: 'pool',
      header: t('Pool'),
      sortKey: 'id',
      titleOf: (row) => row.id,
      cell: (row) => (
        <a className="font-medium text-primary underline-offset-2 hover:underline pointer-coarse:flex pointer-coarse:min-h-[44px] pointer-coarse:items-center" href={`#/pppoe/${encodeURIComponent(row.id)}`}>
          {row.label}
        </a>
      )
    },
    { id: 'mode', header: t('Accounts'), priority: 3, cell: (row) => label('poolMode', row.mode) },
    { id: 'carrier', header: t('Carrier'), priority: 2, cell: (row) => <span translate="no">{row.carrier}</span> },
    { id: 'members', header: t('Sessions'), sortKey: 'members', numeric: true, cell: (row) => formatNumber(row.members) },
    { id: 'up', header: t('Up'), sortKey: 'up', numeric: true, cell: (row) => read ? formatNumber(row.up) : '—' },
    { id: 'error', header: t('In error'), sortKey: 'error', numeric: true, priority: 2, cell: (row) => read ? formatNumber(row.error) : '—' },
    { id: 'rate', header: t('Throughput'), numeric: true, priority: 3, cell: (row) => formatRate((row.rxBps + row.txBps) * 8) }
  ]

  return (
    <div className="flex flex-col gap-4">
      <PageTitle
        sentence={sentence}
        actions={
          <>
            <Button type="button" onClick={() => setCreating(true)}>
              <Plus aria-hidden="true" />
              {t('Create a pool')}
            </Button>
            <RefreshFromNetifd onRefused={setRefused} />
            <EnableOffload offloaded={offloaded} sessions={totals.members} />
          </>
        }
      >
        {t('PPPoE Dialer')}
      </PageTitle>
      {refused && (
        <div role="alert">
          <Notice
            tone="bad"
            live={false}
            title={t('The router did not refresh from netifd')}
            action={
              <Button type="button" variant="outline" size="sm" onClick={() => setRefused(null)}>
                {t('Dismiss')}
              </Button>
            }
          >
            {refused}
          </Notice>
        </div>
      )}
      {info?.blind && (
        <Notice tone="warn">
          {t('netifd is not answering this daemon’s interface dump (%d failed attempts). Every state below is the last one it saw.', info.blind.failures)}
        </Notice>
      )}
      {!read && info?.reason && <Notice tone="warn">{info.reason}</Notice>}
      {info === null && error ? <ErrorState sentence={error} onRetry={() => void refreshPppoe()} /> : info === null ? <Loading rows={4} /> : null}
      {info && (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <Stat label={t('Pools')} value={formatNumber(pools.length)} />
            <Stat label={t('Sessions')} value={formatNumber(totals.members)} sentence={read ? t('%s up, %s dialing', formatNumber(totals.up), formatNumber(totals.dialing)) : undefined} />
            <Stat label={t('In error')} value={read ? formatNumber(totals.error) : '—'} sentence={read ? t('%s stopped', formatNumber(totals.stopped)) : undefined} />
            <Stat label={t('Throughput')} value={formatRate(totals.rx + totals.tx)} sentence={t('%s down, %s up', formatRate(totals.rx), formatRate(totals.tx))} />
          </div>
          <PagedTable
            source={source}
            columns={columns}
            rowKey={(row) => row.id}
            rowLabel={(row) => row.label}
            caption={t('Pools')}
            filterLabel={t('Filter the pools')}
            filterPlaceholder={t('Name, label or carrier…')}
            empty={{ title: t('This router has no pools yet'), sentence: t('Create one with the button above, from the Bored Manager app, or with “bmpppoe create” at a console.') }}
            rowActions={(row) => [
              { label: t('Open'), onSelect: () => navigate(`/pppoe/${encodeURIComponent(row.id)}`) },
              { label: t('Edit…'), onSelect: () => void edit(row) },
              { label: label('poolAction', 'up'), onSelect: (_row, from) => setPending({ verb: 'up', pool: row, sections: null, from }) },
              { label: `${label('poolAction', 'down')}…`, destructive: true, onSelect: (_row, from) => setPending({ verb: 'down', pool: row, sections: null, from }) },
              { label: `${label('poolAction', 'redial')}…`, destructive: true, onSelect: (_row, from) => setPending({ verb: 'redial', pool: row, sections: null, from }) },
              { label: t('Delete…'), destructive: true, onSelect: (_row, from) => setDeleting({ id: row.id, label: row.label, sessions: row.members, legacy: false, from }) }
            ]}
            onOpen={(row) => navigate(`/pppoe/${encodeURIComponent(row.id)}`)}
          />
          <BarList
            title={t('Sessions by state')}
            read={read}
            sentence={t('Every PPPoE session on this router, by what it is doing now.')}
            rows={(['up', 'dialing', 'error', 'stopped'] as const).map((state) => ({ key: state, label: label('sessionStatus', state), value: totals[state] }))}
            format={formatNumber}
            empty={t('This router has no PPPoE session.')}
          />
          <LegacyPools legacy={legacyOf(info)} onDelete={setDeleting} />
          {info.settings && <DaemonSettings settings={info.settings} />}
        </>
      )}
      {pending && (
        <ActionConfirm
          pending={pending}
          onClose={() => setPending(null)}
          onDone={() => {
            setPending(null)
            void refreshPppoe()
          }}
        />
      )}
      {deleting && (
        <DeletePool
          deleting={deleting}
          onClose={() => setDeleting(null)}
          onDone={() => {
            setDeleting(null)
            void refreshPppoe()
          }}
        />
      )}
      {creating && (
        <PoolEditor
          pool={null}
          open
          onOpenChange={setCreating}
          onSaved={(id) => {
            setCreating(false)
            void refreshPppoe()
            navigate(`/pppoe/${encodeURIComponent(id)}`)
          }}
        />
      )}
      {editing && (
        <PoolEditor
          pool={editing.pool}
          memberInfo={editing.memberInfo}
          open
          onOpenChange={(open) => !open && setEditing(null)}
          onSaved={() => {
            setEditing(null)
            void refreshPppoe()
          }}
        />
      )}
    </div>
  )
}

/**
 * Refresh from netifd - the 2.5.0 control, kept by name [B5]: the daemon
 * re-reads every session's interface and the counters (`reconcile`). A
 * refusal is said under the page title, beside the button that asked, never
 * as a toast that is gone before it is read (the UI contract).
 */
function RefreshFromNetifd({ onRefused }: { onRefused: (sentence: string | null) => void }) {
  const [busy, setBusy] = useState(false)
  return (
    <Button
      type="button"
      variant="outline"
      disabled={busy}
      aria-busy={busy || undefined}
      onClick={async () => {
        setBusy(true)
        onRefused(null)
        const ran = await run(pppoe.reconcile, {})
        setBusy(false)
        if (ran.status === 'done') {
          toast.success(t('The router has re-read netifd and the counters.'))
          void refreshPppoe()
        } else onRefused(ran.status === 'refused' ? ran.refusal.sentence : ran.error)
      }}
    >
      <RefreshCw aria-hidden="true" />
      {busy ? t('Refreshing…') : t('Refresh from netifd')}
    </Button>
  )
}

/**
 * Enable flow offload - the 2.5.0 control, kept by name [B5]; the router's
 * own `tune_set`, which commits the firewall and reloads fw4. Shown only while
 * offload is off. A refusal is said inside the dialog, which stays open.
 */
function EnableOffload({ offloaded, sessions }: { offloaded: boolean; sessions: number }) {
  const [error, setError] = useState<string | null>(null)
  if (offloaded) return null
  return (
    <Confirm
      trigger={
        <Button type="button" variant="outline" onClick={() => setError(null)}>
          <Zap aria-hidden="true" />
          {t('Enable flow offload')}
        </Button>
      }
      title={t('Turn on fw4 software flow offload?')}
      consequence={t(
        'Commits the firewall config and reloads fw4, which briefly interrupts new connections. With %s sessions it keeps rule lookups off the CPU for traffic already flowing.',
        formatNumber(sessions)
      )}
      verb={t('Enable flow offload')}
      destructive={false}
      onConfirm={async () => {
        setError(null)
        const ran = await run(agent.tuneSet, { flow_offload: true })
        if (ran.status === 'done') {
          toast.success(t('Flow offload is on and the firewall was reloaded.'))
          void refreshPppoe()
          return true
        }
        setError(ran.status === 'refused' ? ran.refusal.sentence : ran.error)
        return false
      }}
    >
      {error && (
        <div role="alert">
          <Notice tone="bad" live={false}>
            {error}
          </Notice>
        </div>
      )}
    </Confirm>
  )
}
