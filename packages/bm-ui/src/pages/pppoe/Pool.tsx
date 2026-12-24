import type { SessionRow } from '@contract/bm-pppoe.records.gen'
import { useCallback, useRef, useState } from 'react'

import { pppoe } from '../../api/client.gen'
import { ask } from '../../api/run'
import { provides, useAgent, worthAsking } from '../../app/agent'
import type { PageProps } from '../../app/routes'
import { poolOf, type Pool as PoolRecord } from '../../app/pools'
import { refreshPppoe, usePppoe, usePppoePoll } from '../../app/pppoe'
import { navigate } from '../../app/useHash'
import { usePagedSource, type PageFetch } from '../../app/usePagedSource'
import { usePoll } from '../../app/usePoll'
import { PageTitle } from '../../components/PageTitle'
import { PagedTable, type Column } from '../../components/PagedTable'
import { Stat } from '../../components/Stat'
import { Notice } from '../../components/Notice'
import { StatusDot, type Tone } from '../../components/Status'
import { Empty, ErrorState, Loading } from '../../components/states'
import { Button } from '../../components/ui/button'
import { t } from '../../i18n/t'
import { label } from '../../i18n/vocab.gen'
import { formatDuration, formatNumber, formatRate } from '../../lib/format'
import { ActionConfirm, type Pending } from './ActionConfirm'
import { DeletePool, type Deleting } from './DeletePool'
import { PppoeMissing } from './Missing'
import { PoolEditor } from './PoolEditor'

export const SESSIONS_POLL_MS = 10_000

const TONE: Readonly<Record<string, Tone>> = { up: 'ok', dialing: 'busy', error: 'bad', unwritten: 'bad', stopped: 'idle', down: 'idle' }

/** A pool's sessions, 500 to a page, sorted and filtered by the router (`sessions`, design T78). */
function sessionSource(id: string): PageFetch<SessionRow> {
  return async ({ offset, limit, filter, sort }) => {
    if (!(await worthAsking('pppoe'))) return { ok: false, error: t('bm-pppoe-pool is not installed'), cause: null }
    const answer = await ask(pppoe.sessions, { id, scope: 'all', offset, limit, filter, sort })
    if (!answer.ok) return answer
    const data = answer.data
    if (data.ok === false) return { ok: false, error: String(data.reason || t('The router would not list those sessions, and did not say why.')), cause: null }
    const auditing = data.auditing && typeof data.auditing === 'object' && 'total' in data.auditing ? (data.auditing as { done: number; total: number }) : null
    return {
      ok: true,
      data: {
        rows: data.sessions ?? [],
        total: typeof data.total === 'number' ? data.total : null,
        matching: typeof data.filtered === 'number' ? data.filtered : null,
        capped: data.capped === true || data.truncated === true,
        read: data.read !== false,
        auditing,
        sort: typeof data.sort === 'string' ? data.sort : ''
      }
    }
  }
}

/**
 * `#/pppoe/<id>` on a router whose agent does not list bm-pppoe-pool says so,
 * as the list does, and mounts nothing that would ask the pool daemon.
 */
export default function Pool(props: PageProps) {
  const agentInfo = useAgent((state) => state.info)
  if (agentInfo && !provides(agentInfo, 'pppoe')) return <PppoeMissing />
  return <PoolPage {...props} />
}

/**
 * `#/pppoe/<id>` (design T78): one pool - what its sessions are doing, 500 to
 * a page (a pool holds at most 500, so a whole pool is one page), each
 * session's own actions and the pool's in bulk, and the editor. The account
 * a session dials with is not a column: the row carries it (the contract's
 * CREDENTIAL note) and these pages never draw one.
 */
function PoolPage({ params }: PageProps) {
  const id = params.id ?? ''
  const info = usePppoe((state) => state.info)
  const error = usePppoe((state) => state.error)
  const [pending, setPending] = useState<Pending | null>(null)
  const [deleting, setDeleting] = useState<Deleting | null>(null)
  const [editing, setEditing] = useState<{ memberInfo: Parameters<typeof PoolEditor>[0]['memberInfo'] } | null>(null)
  usePppoePoll()
  const entry = info?.pools?.find((one) => one.id === id)
  const pool: PoolRecord | null = entry ? poolOf(entry) : null
  const read = info?.read !== false
  const fetchPage = useCallback((query: Parameters<PageFetch<SessionRow>>[0]) => sessionSource(id)(query), [id])
  const source = usePagedSource(fetchPage, { pageSize: 500, sort: 'vlan', url: true })

  // The sessions move while the page is open: the same page is asked for
  // again every ten seconds - half as often as the pool's own numbers, since
  // a page of 500 rows costs the router a great deal more than `info` - and
  // like every poll, not while the tab is hidden or the session has ended.
  const { refresh } = source
  const first = useRef(true)
  usePoll(async () => {
    if (first.current) first.current = false
    else refresh()
    return Date.now()
  }, SESSIONS_POLL_MS)

  async function openEditor() {
    const answer = await ask(pppoe.info, { members: true })
    const withMembers = answer.ok ? answer.data.pools?.find((one) => one.id === id) : undefined
    // Only the VLANs of the members are taken from this answer (`vlansOf`);
    // their account names are left where they arrived.
    setEditing({ memberInfo: withMembers })
  }

  if (info && !entry) {
    return (
      <div className="flex flex-col gap-4">
        <PageTitle>{t('No pool called %s', id)}</PageTitle>
        <Empty title={t('This router has no pool by that name')} sentence={t('It may have been deleted, or the address typed by hand.')} action={<a className="font-medium text-primary underline underline-offset-2 hover:no-underline pointer-coarse:inline-flex pointer-coarse:min-h-[44px] pointer-coarse:items-center" href="#/pppoe">{t('All pools')}</a>} />
      </div>
    )
  }

  const columns: ReadonlyArray<Column<SessionRow>> = [
    { id: 'section', header: t('Session'), sortKey: 'section', titleOf: (row) => row.section, cell: (row) => <span translate="no">{row.section}</span> },
    { id: 'vlan', header: pool?.carrierMode === 'direct' ? t('Slot') : t('VLAN'), sortKey: 'vlan', numeric: true, cell: (row) => row.vlan },
    { id: 'status', header: t('State'), sortKey: 'status', cell: (row) => <StatusDot tone={TONE[row.status] ?? 'idle'}>{label('sessionStatus', row.status)}</StatusDot> },
    { id: 'ip', header: t('IPv4'), sortKey: 'ip', priority: 2, titleOf: (row) => row.ip, cell: (row) => <span translate="no">{row.ip || '-'}</span> },
    { id: 'uptime', header: t('Uptime'), sortKey: 'uptime', numeric: true, priority: 2, cell: (row) => (row.uptime ? formatDuration(row.uptime) : '-') },
    { id: 'error', header: t('Error'), priority: 2, titleOf: (row) => row.errorCode, cell: (row) => <span translate="no">{row.errorCode || '-'}</span> },
    { id: 'device', header: t('Device'), priority: 3, titleOf: (row) => row.device, cell: (row) => <span translate="no">{row.device}</span> },
    { id: 'table', header: t('Table'), numeric: true, priority: 3, cell: (row) => row.table },
    { id: 'rate', header: t('Throughput'), numeric: true, priority: 3, cell: (row) => formatRate((row.rxBps + row.txBps) * 8) }
  ]

  return (
    <div className="flex flex-col gap-4">
      <nav aria-label={t('Breadcrumb')} className="text-sm">
        <a className="text-primary underline-offset-2 hover:underline pointer-coarse:inline-flex pointer-coarse:min-h-[44px] pointer-coarse:items-center" href="#/pppoe">
          {t('PPPoE Dialer')}
        </a>
        <span aria-hidden="true" className="px-1.5 text-muted-foreground">/</span>
        <span aria-current="page">{pool?.label ?? id}</span>
      </nav>
      <PageTitle
        sentence={pool ? t('%s over %s. %s.', label('poolMode', pool.mode), pool.carrier, label('carrierMode', pool.carrierMode)) : undefined}
        actions={
          pool && (
            <>
              <Button type="button" onClick={() => void openEditor()}>
                {t('Edit')}
              </Button>
              <Button type="button" variant="outline" onClick={(event) => setPending({ verb: 'up', pool, sections: null, from: event.currentTarget })}>
                {label('poolAction', 'up')}
              </Button>
              <Button type="button" variant="outline" onClick={(event) => setPending({ verb: 'down', pool, sections: null, from: event.currentTarget })}>
                {label('poolAction', 'down')}
              </Button>
              <Button type="button" variant="outline" onClick={(event) => setPending({ verb: 'redial', pool, sections: null, from: event.currentTarget })}>
                {label('poolAction', 'redial')}
              </Button>
              <Button type="button" variant="destructive" onClick={(event) => setDeleting({ id: pool.id, label: pool.label, sessions: pool.members, legacy: false, from: event.currentTarget })}>
                {t('Delete…')}
              </Button>
            </>
          )
        }
      >
        {pool?.label ?? id}
      </PageTitle>
      {!read && info?.reason && <Notice tone="warn">{info.reason}</Notice>}
      {info === null && error ? <ErrorState sentence={error} onRetry={() => void refreshPppoe()} /> : info === null ? <Loading rows={4} /> : null}
      {pool && (
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Stat label={t('Sessions')} value={formatNumber(pool.members)} />
          <Stat label={t('Up')} value={read ? formatNumber(pool.up) : '—'} sentence={read ? t('%s dialing', formatNumber(pool.dialing)) : undefined} />
          <Stat label={t('In error')} value={read ? formatNumber(pool.error) : '—'} sentence={read ? t('%s stopped', formatNumber(pool.stopped)) : undefined} />
          <Stat label={t('Throughput')} value={formatRate((pool.rxBps + pool.txBps) * 8)} />
        </div>
      )}
      {pool && (
        <PagedTable
          source={source}
          columns={columns}
          rowKey={(row) => row.section}
          rowLabel={(row) => row.section}
          caption={t('Sessions of %s', pool.label)}
          filterLabel={t('Filter the sessions')}
          filterPlaceholder={t('Section, device, state, address or error…')}
          empty={{ title: t('This pool has no sessions'), sentence: t('Add members to it with Edit.') }}
          rowActions={(row) => [
            { label: t('Start'), onSelect: (_row, from) => setPending({ verb: 'up', pool, sections: [row.section], from }) },
            { label: t('Stop…'), onSelect: (_row, from) => setPending({ verb: 'down', pool, sections: [row.section], from }) },
            { label: t('Redial…'), onSelect: (_row, from) => setPending({ verb: 'redial', pool, sections: [row.section], from }) },
            row.autostart
              ? { label: t('Disable…'), destructive: true, onSelect: (_row, from) => setPending({ verb: 'disable', pool, sections: [row.section], from }) }
              : { label: t('Enable'), onSelect: (_row, from) => setPending({ verb: 'enable', pool, sections: [row.section], from }) }
          ]}
        />
      )}
      {pending && (
        <ActionConfirm
          pending={pending}
          onClose={() => setPending(null)}
          onDone={() => {
            setPending(null)
            void refreshPppoe()
            source.refresh()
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
            navigate('/pppoe')
          }}
        />
      )}
      {pool && editing && (
        <PoolEditor pool={pool} memberInfo={editing.memberInfo} open onOpenChange={(open) => !open && setEditing(null)} onSaved={() => { setEditing(null); void refreshPppoe(); source.refresh() }} />
      )}
    </div>
  )
}
