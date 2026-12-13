import type { Event } from '@contract/bm-wanbind.records.gen'
import { useCallback } from 'react'

import { wanbind } from '../../api/client.gen'
import { ask } from '../../api/run'
import { usePagedSource, type PageFetch } from '../../app/usePagedSource'
import { useWanbind, wanbindCan } from '../../app/wanbind'
import { PagedTable, type Column } from '../../components/PagedTable'
import { StatusDot } from '../../components/Status'
import { When } from '../../components/When'
import { Empty } from '../../components/states'
import { t } from '../../i18n/t'
import { label } from '../../i18n/vocab.gen'
import { routerNow } from '../../lib/format'
import { eventTone } from './words'

/** One instance's ring of transitions, newest first, a page at a time (`events` has no filter and no sort). */
function eventSource(instance: string, asked: boolean): PageFetch<Event> {
  return async (query) => {
    // Nothing to ask without an instance, or of a binder with no `events`: the table below is not drawn then.
    if (!asked) return { ok: true, data: { rows: [], total: 0, matching: null, capped: false, read: true, auditing: null, sort: '' } }
    const answer = await ask(wanbind.events, { instance, offset: query.offset, limit: query.limit })
    if (!answer.ok) return answer
    const data = answer.data
    if (data.ok === false) return { ok: false, error: t('The router would not list what happened in %s.', instance), cause: data }
    return {
      ok: true,
      data: { rows: Array.isArray(data.events) ? data.events : [], total: typeof data.total === 'number' ? data.total : null, matching: null, capped: false, read: true, auditing: null, sort: '' }
    }
  }
}

/**
 * What happened to one instance's clients, and when - seated, moved, released,
 * held - from the daemon's own record of each transition (`events`, 2.6.0),
 * which replaces the diff of two `assignments` replies the app used to keep.
 * One ring per instance, so the table asks for an instance to be chosen.
 */
export function EventsTable({ instance }: { instance: string }) {
  const info = useWanbind((state) => state.info)
  const can = wanbindCan(info, 'events')
  const fetchPage = useCallback((query: Parameters<PageFetch<Event>>[0]) => eventSource(instance, can && instance !== '')(query), [instance, can])
  const table = usePagedSource(fetchPage, { pageSize: 50, url: true })
  const now = routerNow(info)

  if (!can) {
    return <Empty title={t('This bm-wanbind keeps no record of transitions')} sentence={t('The events list arrived with bm-wanbind 2.6.0. Update the router packages to see it.')} />
  }
  if (!instance) {
    return <Empty title={t('Choose an instance')} sentence={t('Each instance keeps its own record of the last two hundred transitions. Pick one with the filter above.')} />
  }

  const columns: ReadonlyArray<Column<Event>> = [
    { id: 'at', header: t('When'), cell: (row) => <When at={row.at} now={now} /> },
    { id: 'kind', header: t('What'), cell: (row) => <StatusDot tone={eventTone(row.kind)}>{label('eventKind', row.kind)}</StatusDot> },
    { id: 'client', header: t('Client'), titleOf: (row) => row.mac, cell: (row) => <span translate="no">{row.mac}</span> },
    { id: 'ip', header: t('IPv4'), priority: 2, cell: (row) => <span translate="no">{row.ip || '-'}</span> },
    {
      id: 'wan',
      header: t('WAN'),
      cell: (row) =>
        row.kind === 'moved' && row.from ? (
          <span translate="no">{t('%s, from %s', row.wan, row.from)}</span>
        ) : (
          <span translate="no">{row.wan || '-'}</span>
        )
    }
  ]

  return (
    <PagedTable
      source={table}
      columns={columns}
      rowKey={(row) => `${row.at}:${row.mac}:${row.kind}:${row.wan}`}
      rowLabel={(row) => row.mac}
      caption={t('What happened in %s', instance)}
      empty={{ title: t('Nothing has happened in %s yet', instance), sentence: t('The record starts when the daemon does: a client seated, moved, released or held since then is listed here.') }}
    />
  )
}
