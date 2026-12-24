import type { Band, Binding, BindingCounts } from '@contract/bm-wanbind.records.gen'
import { useCallback, useEffect, useState } from 'react'

import { wanbind } from '../../api/client.gen'
import { ask } from '../../api/run'
import { usePagedSource, type PageFetch } from '../../app/usePagedSource'
import { canEdit, pagesItsLists, useWanbind } from '../../app/wanbind'
import { Notice } from '../../components/Notice'
import { PagedTable, type Column, type RowAction } from '../../components/PagedTable'
import { StatusDot } from '../../components/Status'
import { When } from '../../components/When'
import { t } from '../../i18n/t'
import { formatNumber, routerNow } from '../../lib/format'
import { addressOf, instanceOf, isManual, type BindingChange } from './BindingConfirm'
import { pageLocally } from './pageLocally'
import { stateText, stateTone } from './words'

const FILTER_FIELDS = ['id', 'name', 'label', 'ip', 'wan', 'lan', 'state', 'source']
const SORT_KEYS = ['id', 'wan', 'state', 'pref']

/** What a reply says about the whole router beside its rows - read for the sentences around the table. */
type Around = { counts: BindingCounts | null; band: Band | null; maintained: boolean | null }

/**
 * `bindings`, a page at a time: the router's own window from a 2.6.0 binder,
 * a page cut here from the whole list an older one answers. `source` narrows
 * it to the hand-placed ones (`manual`) or to one instance's.
 */
function bindingSource(source: string, paged: boolean, onAround: (around: Around) => void): PageFetch<Binding> {
  return async (query) => {
    const narrowed = source ? { source } : {}
    const answer = await ask(wanbind.bindings, paged ? { ...narrowed, offset: query.offset, limit: query.limit, filter: query.filter, sort: query.sort } : narrowed)
    if (!answer.ok) return answer
    const data = answer.data
    if (data.ok === false) return { ok: false, error: data.reason ?? t('The router would not list its bindings, and did not say why.'), cause: data }
    onAround({ counts: data.counts ?? null, band: data.band ?? null, maintained: typeof data.maintained === 'boolean' ? data.maintained : null })
    const rows = Array.isArray(data.bindings) ? data.bindings : []
    if (!paged) return { ok: true, data: pageLocally(rows, query, FILTER_FIELDS, SORT_KEYS) }
    return {
      ok: true,
      data: {
        rows,
        total: typeof data.total === 'number' ? data.total : null,
        matching: typeof data.filteredCount === 'number' ? data.filteredCount : null,
        capped: false,
        read: true,
        auditing: null,
        sort: typeof data.sort === 'string' ? data.sort : ''
      }
    }
  }
}

/**
 * Every binding the router holds, whichever way it got there - one table and
 * not two, because a hand-placed binding and one an instance grew from a lease
 * are the same rule at different priorities, and the table's most useful fact
 * is that the hand-placed one wins (the retired page's reasoning, kept). What
 * can be done to a row depends on who made it: a hand-placed binding is a
 * section - edited, switched, deleted; an instance's client is a decision -
 * moved, pinned or held.
 */
export function BindingsTable({ source, version, sourceLabel, onEdit, onChange, onPin, toolbar }: {
  source: string
  /** Moves when the page has written something: the same page is asked for again, the rows keep their place. */
  version: number
  sourceLabel: string
  onEdit: (row: Binding) => void
  onChange: (change: BindingChange) => void
  onPin: (row: Binding, from: HTMLElement | null) => void
  toolbar?: React.ReactNode
}) {
  const info = useWanbind((state) => state.info)
  const [around, setAround] = useState<Around>({ counts: null, band: null, maintained: null })
  const paged = pagesItsLists(info)
  const editable = canEdit(info)
  const fetchPage = useCallback((query: Parameters<PageFetch<Binding>>[0]) => bindingSource(source, paged, setAround)(query), [source, paged])
  const table = usePagedSource(fetchPage, { pageSize: 50, sort: 'id', url: true })
  const { refresh } = table
  useEffect(() => {
    if (version) refresh()
  }, [version, refresh])
  const now = routerNow(info)

  const columns: ReadonlyArray<Column<Binding>> = [
    {
      id: 'binding',
      header: t('Binding'),
      sortKey: 'id',
      titleOf: (row) => row.id,
      // A hand-placed binding is a section, named by its id (and its label, when it has one); a client an
      // instance seated is its host, or its MAC - the id the daemon makes for it only repeats the MAC.
      cell: (row) => (
        <span translate="no">
          {isManual(row) ? (row.name && row.name !== row.id ? `${row.name} (${row.id})` : row.id) : row.host || row.mac || row.id}
        </span>
      )
    },
    {
      id: 'source',
      header: t('Source'),
      priority: 2,
      cell: (row) => (isManual(row) ? t('by hand') : <span translate="no">{instanceOf(row)}</span>)
    },
    { id: 'address', header: t('Address'), priority: 2, titleOf: (row) => addressOf(row), cell: (row) => <span translate="no">{addressOf(row)}</span> },
    { id: 'wan', header: t('WAN'), sortKey: 'wan', titleOf: (row) => row.wan, cell: (row) => <span translate="no">{row.wan || '-'}</span> },
    {
      id: 'state',
      header: t('State'),
      sortKey: 'state',
      cell: (row) => (
        <span className="flex flex-col">
          <StatusDot tone={stateTone(row.state)}>{stateText(row.state)}</StatusDot>
          {row.verified === false && <StatusDot tone="bad">{t('not in the kernel')}</StatusDot>}
        </span>
      )
    },
    { id: 'lan', header: t('LAN'), priority: 2, cell: (row) => <span translate="no">{row.lan || '-'}</span> },
    { id: 'host', header: t('Host'), priority: 3, titleOf: (row) => row.host ?? '', cell: (row) => <span translate="no">{row.host || '-'}</span> },
    { id: 'pref', header: t('Rule'), sortKey: 'pref', numeric: true, priority: 3, cell: (row) => (row.pref ? row.pref : '-') },
    { id: 'table', header: t('Table'), numeric: true, priority: 3, cell: (row) => (row.table ? row.table : '-') },
    { id: 'since', header: t('Since'), priority: 3, cell: (row) => <When at={row.since} now={now} /> },
    { id: 'reason', header: t('Reason'), priority: 3, titleOf: (row) => row.reason, cell: (row) => row.reason || '' }
  ]

  const actions = (row: Binding): ReadonlyArray<RowAction<Binding>> => {
    if (!editable) return []
    if (isManual(row)) {
      return [
        { label: t('Edit…'), onSelect: () => onEdit(row) },
        row.enabled
          ? { label: t('Disable…'), destructive: true, onSelect: (_row, from) => onChange({ verb: 'disable', row, from }) }
          : { label: t('Enable…'), onSelect: (_row, from) => onChange({ verb: 'enable', row, from }) },
        { label: t('Delete…'), destructive: true, onSelect: (_row, from) => onChange({ verb: 'delete', row, from }) }
      ]
    }
    if (!instanceOf(row) || !row.mac) return []
    return [
      { label: t('Move…'), onSelect: (_row, from) => onChange({ verb: 'move', row, from }) },
      { label: t('Pin…'), onSelect: (_row, from) => onPin(row, from) },
      { label: t('Hold…'), destructive: true, onSelect: (_row, from) => onChange({ verb: 'hold', row, from }) }
    ]
  }

  // An empty list under a filter is not a router with no bindings, and the
  // counts say how many the router holds in all (the retired page's three
  // empty sentences, kept).
  const all = around.counts ? around.counts.manual + around.counts.derived : null
  const empty = !source
    ? { title: t('This router holds no binding'), sentence: t('Add one by hand, or add an instance and let a lease grow them.') }
    : all
      ? { title: t('Nothing matched %s', sourceLabel), sentence: t('This is not a router with no bindings: it holds %s in all, and “All bindings” lists every one.', formatNumber(all)) }
      : { title: t('Nothing matched %s', sourceLabel), sentence: t('The list is narrowed to one filter; “All bindings” widens it.') }

  return (
    <div className="flex min-w-0 flex-col gap-3">
      {around.band && around.band.usable === false && (
        <Notice tone="bad" title={t('Hand-placed bindings have nowhere to sit')}>
          {around.band.reason ?? t('The priority band for hand-placed bindings is not usable.')}
        </Notice>
      )}
      {around.band?.fallbackReason && <Notice tone="warn">{around.band.fallbackReason}</Notice>}
      {around.maintained === false && (
        <Notice tone="warn" title={t('Nothing is keeping these in force')}>
          {t('The rows below are intentions, not the state of the router.')}
        </Notice>
      )}
      <PagedTable
        source={table}
        columns={columns}
        rowKey={(row) => `${row.source}:${row.id}`}
        rowLabel={(row) => (isManual(row) ? row.id : (row.mac ?? row.id))}
        caption={t('Bindings')}
        filterLabel={t('Filter the bindings')}
        filterPlaceholder={t('Name, address, WAN, LAN or state…')}
        empty={empty}
        rowActions={editable ? actions : undefined}
        toolbar={toolbar}
      />
    </div>
  )
}
