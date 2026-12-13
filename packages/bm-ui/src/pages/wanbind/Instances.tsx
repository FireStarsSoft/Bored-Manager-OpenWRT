import { Plus } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'

import { provides, useAgent } from '../../app/agent'
import { usePagedSource, type PageFetch } from '../../app/usePagedSource'
import { navigate } from '../../app/useHash'
import { canEdit, figuresOf, instancesOf, refreshWanbind, useWanbind, useWanbindPoll, type InstanceRow } from '../../app/wanbind'
import { Notice } from '../../components/Notice'
import { PageTitle } from '../../components/PageTitle'
import { PagedTable, type Column, type RowAction } from '../../components/PagedTable'
import { StatusDot, type Tone } from '../../components/Status'
import { When } from '../../components/When'
import { Empty, Loading } from '../../components/states'
import { Button } from '../../components/ui/button'
import { t } from '../../i18n/t'
import { formatNumber, routerNow } from '../../lib/format'
import { BindingFigures } from './BindingFigures'
import { BindingTabs } from './BindingTabs'
import { InstanceConfirm, type InstanceChange } from './InstanceConfirm'
import { InstanceEditor } from './InstanceEditor'
import { InstanceFallback } from './InstanceFallback'
import { SeatBar } from './SeatBar'
import { WanbindNotices } from './WanbindNotices'
import { perWanText, scopeText } from './words'

/**
 * One instance's state, the refusal first: it is the one state where nothing
 * works and nothing else on the row explains why. A section the daemon
 * answered about and did not name is a real fault, in red; one that is
 * switched off is idle.
 */
function stateOf(row: InstanceRow): { tone: Tone; text: string } {
  if (row.config.reason) return { tone: 'bad', text: row.config.reason }
  if (!row.config.enabled) return { tone: 'idle', text: t('switched off') }
  if (!row.live) return { tone: 'bad', text: t('configured, but the daemon has no state for it') }
  if (!row.live.ready) return { tone: 'busy', text: row.live.reason || t('not ready') }
  return { tone: 'ok', text: t('binding') }
}

const SORTS: Readonly<Record<string, (a: InstanceRow, b: InstanceRow) => number>> = {
  id: (a, b) => a.id.localeCompare(b.id),
  bound: (a, b) => (a.live?.bound ?? -1) - (b.live?.bound ?? -1),
  waiting: (a, b) => (a.live?.waiting ?? -1) - (b.live?.waiting ?? -1)
}

/**
 * The instances, paged in the browser from the `info` already in hand: a
 * router has a handful (one per LAN or LAN range), and `info` carries every
 * one of them with its live numbers on the same tick.
 */
function instanceSource(rows: readonly InstanceRow[]): PageFetch<InstanceRow> {
  return async ({ offset, limit, filter, sort }) => {
    const want = filter.toLowerCase()
    const kept = want ? rows.filter((one) => [one.id, one.config.name, one.config.lan, one.config.carrier].some((text) => text.toLowerCase().includes(want))) : rows
    const key = sort.replace(/^-/, '')
    const order = key in SORTS ? SORTS[key] : undefined
    const sorted = order ? [...kept].sort((a, b) => (sort.startsWith('-') ? -order(a, b) : order(a, b))) : kept
    return { ok: true, data: { rows: sorted.slice(offset, offset + limit), total: rows.length, matching: kept.length, capped: false, read: true, auditing: null, sort: order ? sort : '' } }
  }
}

/**
 * `#/wanbind/instances` (design T79): every instance in the file - refused
 * and switched-off ones included, because those are the rows somebody opens
 * the page to fix - with its seats as a bar, and Add, Edit, Stop or Start,
 * and Delete, each saying what it does to the clients it binds. When the
 * binder is silent the rows come from the file through `bm.status`.
 */
export default function Instances() {
  const agentInfo = useAgent((state) => state.info)
  const info = useWanbind((state) => state.info)
  const error = useWanbind((state) => state.error)
  const [editor, setEditor] = useState<{ row: InstanceRow | null } | null>(null)
  const [change, setChange] = useState<InstanceChange | null>(null)
  useWanbindPoll()
  const rows = instancesOf(info)
  const fetchPage = useCallback((query: Parameters<PageFetch<InstanceRow>>[0]) => instanceSource(rows)(query), [rows])
  const source = usePagedSource(fetchPage, { pageSize: 50, sort: 'id', url: true })
  // The rows are the `info` in hand, so each answer is a new page to cut - no call to the router (T78's lesson).
  const { refresh } = source
  useEffect(() => refresh(), [info, refresh])
  const editable = canEdit(info)
  const now = routerNow(info)

  const sentence = t('One instance is one LAN, or one range of it, and one pool of WANs on one carrier. The router writes everything an instance needs - the routing tables, the firewall forwardings, the fail-closed catch-all - when it is saved.')
  const header = (
    <>
      <PageTitle
        sentence={sentence}
        actions={
          editable ? (
            <Button type="button" onClick={() => setEditor({ row: null })}>
              <Plus aria-hidden="true" />
              {t('Add an instance')}
            </Button>
          ) : undefined
        }
      >
        {t('WAN Binding')}
      </PageTitle>
      <BindingTabs at="instances" />
    </>
  )

  if (agentInfo && !provides(agentInfo, 'binding')) {
    return (
      <div className="flex flex-col gap-4">
        {header}
        <Empty
          title={t('bm-wanbind is not installed')}
          sentence={t('Without it there is no WAN Binding on this router: nothing hands a client its own WAN, and nothing keeps a hand-placed binding in force. Install it from Router packages in the Bored Manager app, or with “apk add bm-wanbind” on this router.')}
        />
      </div>
    )
  }

  if (!info && error) {
    return (
      <div className="flex flex-col gap-4">
        {header}
        <Notice tone="bad" title={t('The bm-wanbind service is not answering')}>
          {t('%s What is configured is shown from the file. Start it with “/etc/init.d/bm-wanbind start” at a console.', error)}
        </Notice>
        <InstanceFallback />
      </div>
    )
  }

  if (!info) {
    return (
      <div className="flex flex-col gap-4">
        {header}
        <Loading label={t('Asking the router about its instances…')} rows={4} />
      </div>
    )
  }

  const columns: ReadonlyArray<Column<InstanceRow>> = [
    {
      id: 'instance',
      header: t('Instance'),
      sortKey: 'id',
      titleOf: (row) => row.id,
      cell: (row) => (
        <span className="flex flex-col">
          <span className="font-medium" translate="no">
            {row.id}
          </span>
          {row.config.name && <span className="text-xs text-muted-foreground">{row.config.name}</span>}
        </span>
      )
    },
    {
      id: 'state',
      header: t('State'),
      cell: (row) => {
        const state = stateOf(row)
        return <StatusDot tone={state.tone}>{state.text}</StatusDot>
      }
    },
    {
      id: 'seats',
      header: t('Seats'),
      sortKey: 'bound',
      cell: (row) => (row.live ? <SeatBar bound={row.live.bound} held={row.live.held} waiting={row.live.waiting} seats={row.live.seats} /> : '-')
    },
    { id: 'lan', header: t('LAN'), priority: 2, cell: (row) => <span translate="no">{row.config.lan || '-'}</span> },
    { id: 'carrier', header: t('Carrier'), priority: 2, cell: (row) => <span translate="no">{row.config.carrier || '-'}</span> },
    { id: 'scope', header: t('Scope'), priority: 3, cell: (row) => scopeText(row.config.rangeFrom, row.config.rangeTo) },
    { id: 'perWan', header: t('Per WAN'), priority: 3, numeric: true, cell: (row) => perWanText(row.config.clientsPerWan) },
    { id: 'waiting', header: t('Waiting'), sortKey: 'waiting', numeric: true, priority: 2, cell: (row) => (row.live ? formatNumber(row.live.waiting) : '-') },
    { id: 'free', header: t('Free WANs'), numeric: true, priority: 3, cell: (row) => (row.live ? formatNumber(row.live.free) : '-') },
    { id: 'devices', header: t('Clients seen'), numeric: true, priority: 3, cell: (row) => (row.live ? formatNumber(row.live.devices) : '-') },
    { id: 'pass', header: t('Last pass'), priority: 3, cell: (row) => (row.live ? <When at={row.live.lastPassAt} now={now} /> : '-') }
  ]

  const actions = (row: InstanceRow): ReadonlyArray<RowAction<InstanceRow>> => {
    const list: RowAction<InstanceRow>[] = [{ label: t('Show its bindings'), onSelect: () => navigate(`/wanbind/bindings?source=${encodeURIComponent(row.id)}`) }]
    if (!editable) return list
    list.push({ label: t('Edit…'), onSelect: () => setEditor({ row }) })
    list.push(
      row.config.enabled
        ? { label: t('Stop…'), destructive: true, onSelect: (_, from) => setChange({ verb: 'stop', row, from }) }
        : { label: t('Start…'), onSelect: (_, from) => setChange({ verb: 'start', row, from }) }
    )
    list.push({ label: t('Delete…'), destructive: true, onSelect: (_, from) => setChange({ verb: 'delete', row, from }) })
    return list
  }

  return (
    <div className="flex flex-col gap-4">
      {header}
      <WanbindNotices info={info} />
      <BindingFigures figures={figuresOf(info)} />
      <PagedTable
        source={source}
        columns={columns}
        rowKey={(row) => row.id}
        rowLabel={(row) => row.id}
        caption={t('Instances')}
        filterLabel={t('Filter the instances')}
        empty={{
          title: t('There is no instance yet'),
          sentence: t('An instance hands each client on a LAN a WAN of its own from a pool. “bmwan instances” reads them back from a console.'),
          action: editable ? (
            <Button type="button" onClick={() => setEditor({ row: null })}>
              {t('Add an instance')}
            </Button>
          ) : undefined
        }}
        rowActions={actions}
        onOpen={editable ? (row) => setEditor({ row }) : undefined}
      />
      {editor && (
        <InstanceEditor
          key={editor.row?.id ?? 'new'}
          instance={editor.row?.config ?? null}
          open
          onOpenChange={(open) => !open && setEditor(null)}
          onSaved={() => {
            setEditor(null)
            void refreshWanbind()
          }}
        />
      )}
      {change && (
        <InstanceConfirm
          change={change}
          onClose={() => setChange(null)}
          onDone={() => {
            setChange(null)
            void refreshWanbind()
          }}
        />
      )}
    </div>
  )
}
