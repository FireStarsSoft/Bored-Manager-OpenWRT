import type { WaitingCounts, WaitingRow } from '@contract/bm-wanbind.records.gen'
import { useCallback, useEffect, useRef, useState } from 'react'
import { toast } from 'sonner'

import { wanbind } from '../../api/client.gen'
import { ask, run } from '../../api/run'
import { usePagedSource, type PageFetch } from '../../app/usePagedSource'
import { canEdit, pagesItsLists, refreshWanbind, useWanbind } from '../../app/wanbind'
import { Confirm } from '../../components/Confirm'
import { Notice } from '../../components/Notice'
import { PagedTable, type Column } from '../../components/PagedTable'
import { StatusDot } from '../../components/Status'
import { When } from '../../components/When'
import { t } from '../../i18n/t'
import { formatNumber, routerNow } from '../../lib/format'
import { pageLocally } from './pageLocally'
import { whyText, whyTone } from './words'

const FILTER_FIELDS = ['instance', 'mac', 'ip', 'host', 'why']
const SORT_KEYS = ['instance', 'mac', 'ip', 'since']

/**
 * The queue, a page at a time - every client with no WAN, in the order it
 * asked, or (`held`) only the clients held out of the pool by hand.
 *
 * `waiting` has no argument that picks the held rows, and its `filter` is a
 * substring over five columns: the held tab asks for "held" (the `why` of
 * every held row) and drops what else the substring caught - a host called
 * "handheld" - so the page shows held clients only, and `counts.held`, which
 * the reply carries for the whole router, is the count it says.
 */
function waitingSource(instance: string, held: boolean, paged: boolean, onCounts: (counts: WaitingCounts | null) => void): PageFetch<WaitingRow> {
  return async (query) => {
    const narrowed = instance ? { instance } : {}
    const filter = held && !query.filter ? 'held' : query.filter
    const answer = await ask(wanbind.waiting, paged ? { ...narrowed, offset: query.offset, limit: query.limit, filter, sort: query.sort } : narrowed)
    if (!answer.ok) return answer
    const data = answer.data
    if (data.ok === false) return { ok: false, error: data.reason ?? t('The router would not list its queue, and did not say why.'), cause: data }
    onCounts(data.counts ?? null)
    const all = Array.isArray(data.waiting) ? data.waiting : []
    const rows = held ? all.filter((row) => row.held === true) : all
    if (!paged) return { ok: true, data: pageLocally(rows, query, FILTER_FIELDS, SORT_KEYS) }
    const counted = held && !query.filter && data.counts ? data.counts.held : typeof data.filteredCount === 'number' ? data.filteredCount : null
    return {
      ok: true,
      data: { rows, total: typeof data.total === 'number' ? data.total : null, matching: counted, capped: false, read: true, auditing: null, sort: typeof data.sort === 'string' ? data.sort : '' }
    }
  }
}

/**
 * Clients with no WAN, and the ones held out of the pool by hand (the retired
 * page's Waiting section, over two tabs). A held client has "Let back in"
 * (`release`); a queued one waits for a WAN to come free, and the table says
 * why when the reason is not the queue - a priority range used up, a binding
 * placed by hand that already decides the address.
 */
export function WaitingTable({ instance, held, version }: { instance: string; held: boolean; version: number }) {
  const info = useWanbind((state) => state.info)
  const [counts, setCounts] = useState<WaitingCounts | null>(null)
  const [letIn, setLetIn] = useState<{ row: WaitingRow; from: HTMLElement | null } | null>(null)
  const paged = pagesItsLists(info)
  const fetchPage = useCallback((query: Parameters<PageFetch<WaitingRow>>[0]) => waitingSource(instance, held, paged, setCounts)(query), [instance, held, paged])
  const table = usePagedSource(fetchPage, { pageSize: 50, url: true })
  const { refresh } = table
  useEffect(() => {
    if (version) refresh()
  }, [version, refresh])
  const now = routerNow(info)

  const columns: ReadonlyArray<Column<WaitingRow>> = [
    { id: 'client', header: t('Client'), sortKey: 'mac', titleOf: (row) => row.mac, cell: (row) => <span translate="no">{row.mac}</span> },
    { id: 'instance', header: t('Instance'), sortKey: 'instance', priority: 2, cell: (row) => <span translate="no">{row.instance}</span> },
    { id: 'ip', header: t('IPv4'), sortKey: 'ip', priority: 2, cell: (row) => <span translate="no">{row.ip || '-'}</span> },
    { id: 'host', header: t('Host'), priority: 3, titleOf: (row) => row.host, cell: (row) => <span translate="no">{row.host || '-'}</span> },
    ...(held ? [] : [{ id: 'place', header: t('Place'), numeric: true, priority: 3, cell: (row: WaitingRow) => (row.held ? '-' : formatNumber(row.order)) } as Column<WaitingRow>]),
    { id: 'since', header: t('Since'), sortKey: 'since', priority: 3, cell: (row) => (row.held ? '-' : <When at={row.since} now={now} />) },
    { id: 'why', header: t('Why'), cell: (row) => <StatusDot tone={whyTone(row.why)}>{whyText(row.why)}</StatusDot> }
  ]

  const empty = held
    ? { title: t('Nobody is held out of the pool'), sentence: t('A client held by hand from the bindings table waits here until it is let back in.') }
    : instance
      ? { title: t('Nobody is waiting in instance %s', instance), sentence: t('This list is narrowed to it and says nothing about the other instances.') }
      : info && !(info.instances ?? []).length
        ? { title: t('No instance is handing out WANs'), sentence: t('So nothing is queueing for one: clients are routed the way the rest of the router routes them.') }
        : { title: t('Nobody is waiting'), sentence: t('Every client the router has seen has a WAN.') }

  return (
    <div className="flex min-w-0 flex-col gap-3">
      {counts && !held && counts.held > 0 && <Notice tone="info">{t('%s client(s) held out of the pool by hand are listed with the queue; the Held tab shows only them.', formatNumber(counts.held))}</Notice>}
      <PagedTable
        source={table}
        columns={columns}
        rowKey={(row) => `${row.instance}:${row.mac}`}
        rowLabel={(row) => row.mac}
        caption={held ? t('Held out of the pool') : t('Waiting for a WAN')}
        filterLabel={held ? t('Filter the held clients') : t('Filter the queue')}
        filterPlaceholder={t('MAC, address, host or instance…')}
        empty={empty}
        rowActions={canEdit(info) ? (row) => (row.held ? [{ label: t('Let back in…'), onSelect: (_row, from) => setLetIn({ row, from }) }] : []) : undefined}
      />
      {letIn && (
        <LetBackIn
          row={letIn.row}
          from={letIn.from}
          onClose={() => setLetIn(null)}
          onDone={() => {
            setLetIn(null)
            table.refresh()
            void refreshWanbind()
          }}
        />
      )}
    </div>
  )
}

/** `release`: a held client goes back in its instance's queue. */
function LetBackIn({ row, from, onClose, onDone }: { row: WaitingRow; from: HTMLElement | null; onClose: () => void; onDone: () => void }) {
  const [error, setError] = useState<string | null>(null)
  const back = useRef<HTMLElement | null>(from)
  return (
    <Confirm
      open
      onOpenChange={(open) => !open && onClose()}
      returnFocus={back}
      title={t('Let %s back into the pool?', row.mac)}
      consequence={t('It joins the back of %s’s queue and is given the next WAN that comes free.', row.instance)}
      verb={t('Let back in')}
      destructive={false}
      onConfirm={async () => {
        setError(null)
        const ran = await run(wanbind.release, row.instance ? { instance: row.instance, mac: row.mac } : { mac: row.mac })
        if (ran.status !== 'done') {
          setError(ran.status === 'refused' ? ran.refusal.sentence : ran.error)
          return false
        }
        toast.success(t('%s is back in the pool.', row.mac))
        onDone()
        return true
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
