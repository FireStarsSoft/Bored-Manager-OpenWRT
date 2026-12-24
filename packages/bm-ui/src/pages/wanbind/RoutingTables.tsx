import type { MainRoute, Table } from '@contract/bm-wanbind.records.gen'
import { useCallback, useEffect } from 'react'

import { usePagedSource, type PageFetch } from '../../app/usePagedSource'
import { Notice } from '../../components/Notice'
import { PagedTable, type Column } from '../../components/PagedTable'
import { StatusDot } from '../../components/Status'
import { t } from '../../i18n/t'
import { pageLocally } from './pageLocally'
import { roleText, tableDefault } from './ruleWords'

const FILTER_FIELDS = ['table', 'wan', 'role', 'device', 'gateway']
const SORT_KEYS = ['table', 'wan', 'role']

/**
 * Every routing table a rule on the router names, and what each does with a
 * packet (the retired page's second table, kept). `tables` arrives whole with
 * every `rules` reply - one entry per routed interface, five hundred on a
 * router dialling five hundred sessions - so it is paged here, in the
 * browser, and cut again whenever a new reply brings a new list.
 */
export function RoutingTables({ tables, main, answered }: { tables: readonly Table[]; main: MainRoute | null; answered: boolean }) {
  const fetchPage = useCallback<PageFetch<Table>>(async (query) => ({ ok: true, data: pageLocally(tables, query, FILTER_FIELDS, SORT_KEYS) }), [tables])
  const source = usePagedSource(fetchPage, { pageSize: 50, sort: 'table' })
  const { refresh } = source
  // A new list is a new page to cut, with no question to the router (T78's lesson).
  useEffect(() => refresh(), [tables, refresh])

  const columns: ReadonlyArray<Column<Table>> = [
    { id: 'table', header: t('Table'), sortKey: 'table', numeric: true, cell: (one) => one.table },
    { id: 'wan', header: t('WAN'), sortKey: 'wan', titleOf: (one) => one.wan, cell: (one) => <span translate="no">{one.wan || '-'}</span> },
    { id: 'role', header: t('Role'), sortKey: 'role', priority: 2, cell: (one) => roleText(one.role) },
    {
      id: 'default',
      header: t('Default route'),
      cell: (one) => {
        const said = tableDefault(one)
        return <StatusDot tone={said.tone}>{said.text}</StatusDot>
      }
    }
  ]

  return (
    <section aria-labelledby="routing-tables" className="flex min-w-0 flex-col gap-3">
      <header className="flex flex-col gap-0.5">
        <h2 id="routing-tables" className="text-lg font-semibold">
          {t('Routing tables')}
        </h2>
        <p className="max-w-prose text-sm text-muted-foreground">{t('Where each rule sends a packet, and whether that table has a way out.')}</p>
      </header>
      {/* Null is not "not checked": past the read, an answer with no main
          route is a router whose main table has no default route - the one
          reason every binding can look right and still reach nothing. */}
      {answered &&
        (main ? (
          <p className="text-sm text-muted-foreground">
            {main.gateway ? t('The router’s own default route leaves by %s via %s.', main.device || '?', main.gateway) : t('The router’s own default route leaves by %s.', main.device || '?')}
          </p>
        ) : (
          <Notice tone="warn" title={t('The main table has no default route')}>
            {t('Every address this package does not claim - and every one it hands back when a WAN goes down - is looked up there and finds nothing.')}
          </Notice>
        ))}
      <PagedTable
        source={source}
        columns={columns}
        rowKey={(one) => String(one.table)}
        rowLabel={(one) => t('table %s', String(one.table))}
        caption={t('Routing tables')}
        filterLabel={t('Filter the routing tables')}
        filterPlaceholder={t('Number, WAN, role or device…')}
        empty={
          source.query.filter
            ? { title: t('No table matches “%s”', source.query.filter), sentence: t('The filter looks at the number, the WAN, the role and the device.') }
            : {
                title: t('No routing table named'),
                sentence: t('The router answered and named no routing table at all, not even its own main one, which is worth a look at a console.')
              }
        }
      />
    </section>
  )
}
