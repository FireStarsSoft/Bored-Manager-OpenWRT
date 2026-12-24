import type { RuleMismatch } from '@contract/bm-wanbind.records.gen'
import { X } from 'lucide-react'
import { useCallback, useMemo } from 'react'

import { usePagedSource, type PageFetch } from '../../app/usePagedSource'
import { Notice } from '../../components/Notice'
import { PagedTable, type Column } from '../../components/PagedTable'
import { StatusDot } from '../../components/Status'
import { Button } from '../../components/ui/button'
import { t } from '../../i18n/t'
import { formatNumber } from '../../lib/format'
import type { Verified } from './MonitorToolbar'
import { pageLocally } from './pageLocally'

type Row = RuleMismatch & { which: 'missing' | 'extra'; key: string }

const FILTER_FIELDS = ['which', 'pref', 'cidr', 'dst', 'table', 'id', 'source']
const SORT_KEYS = ['which', 'pref', 'table']

function MismatchTable({ rows }: { rows: readonly Row[] }) {
  const fetchPage = useCallback<PageFetch<Row>>(async (query) => ({ ok: true, data: pageLocally(rows, query, FILTER_FIELDS, SORT_KEYS) }), [rows])
  const source = usePagedSource(fetchPage, { pageSize: 50, sort: 'pref' })
  const columns: ReadonlyArray<Column<Row>> = [
    {
      id: 'which',
      header: t('What'),
      sortKey: 'which',
      cell: (row) => (row.which === 'missing' ? <StatusDot tone="bad">{t('not in the kernel')}</StatusDot> : <StatusDot tone="busy">{t('not written by this package')}</StatusDot>)
    },
    { id: 'pref', header: t('Priority'), sortKey: 'pref', numeric: true, cell: (row) => row.pref },
    { id: 'match', header: t('Matches'), titleOf: (row) => row.cidr || row.dst, cell: (row) => <span translate="no">{row.cidr ? `from ${row.cidr}` : row.dst ? `to ${row.dst}` : 'from all'}</span> },
    { id: 'table', header: t('Table'), sortKey: 'table', numeric: true, priority: 2, cell: (row) => row.table },
    { id: 'whose', header: t('Binding'), priority: 2, titleOf: (row) => row.id, cell: (row) => <span translate="no">{row.id || row.source || '-'}</span> }
  ]
  return (
    <PagedTable
      source={source}
      columns={columns}
      rowKey={(row) => row.key}
      rowLabel={(row) => t('rule %s', String(row.pref))}
      caption={t('Rules that do not match')}
      filterLabel={t('Filter the differences')}
      empty={{ title: t('No difference matches “%s”', source.query.filter) }}
    />
  )
}

/**
 * The answer to Verify, beside the button that asked - never a toast, which
 * would be gone before a list of priorities could be read (the UI contract
 * `Findings`). Three answers, and `read:false` is checked first: it arrives
 * in exactly the shape of a router in perfect order - both lists empty - and
 * "every rule is in place" said about a comparison that never ran is the most
 * misleading sentence this page could say (the retired page's `verifyNow`).
 */
export function VerifyResult({ verified, onClose }: { verified: Verified; onClose: () => void }) {
  const rows = useMemo<Row[]>(() => {
    if (verified.kind !== 'answer') return []
    const missing = Array.isArray(verified.data.missing) ? verified.data.missing : []
    const extra = Array.isArray(verified.data.extra) ? verified.data.extra : []
    return [
      ...missing.map((one, i) => ({ ...one, which: 'missing' as const, key: `m${i}` })),
      ...extra.map((one, i) => ({ ...one, which: 'extra' as const, key: `e${i}` }))
    ]
  }, [verified])

  let body: React.ReactNode
  if (verified.kind === 'failed') {
    body = (
      <Notice tone="bad" live={false}>
        {verified.error}
      </Notice>
    )
  } else if (verified.data.read === false) {
    body = (
      <Notice tone="bad" live={false} title={t('Nothing was compared')}>
        <p>{verified.data.reason || t('The router could not read its ip rules.')}</p>
        <p>{t('This is not a router whose rules are all in place. What the kernel holds is unknown until the read works; “logread -e bm-wanbind” says why it did not.')}</p>
      </Notice>
    )
  } else {
    const missing = rows.filter((row) => row.which === 'missing').length
    const extra = rows.length - missing
    body =
      rows.length === 0 ? (
        <Notice tone="info" live={false} title={t('Every rule is in place')}>
          {t('All %s rules the router meant to write are in the kernel, and it holds nothing extra in these priorities.', formatNumber(verified.data.checked ?? 0))}
        </Notice>
      ) : (
        <>
          <Notice tone="warn" live={false} title={t('%s missing, %s unexpected', formatNumber(missing), formatNumber(extra))}>
            <p>{t('%s rules the router wrote are not in the kernel, and %s it did not write sit in its priorities.', formatNumber(missing), formatNumber(extra))}</p>
            {missing > 0 && <p>{t('A pass writes the missing ones again - “Run a pass now” does it at once.')}</p>}
            {extra > 0 && <p>{t('Something else on this router is writing into these priorities. A Bored Manager module older than 3.4.0 does exactly that, every two seconds, while the app is connected.')}</p>}
          </Notice>
          <MismatchTable rows={rows} />
        </>
      )
  }

  return (
    <section aria-labelledby="verify-result" className="flex min-w-0 flex-col gap-2 rounded-lg border bg-card p-3 text-card-foreground md:p-4">
      <header className="flex items-center justify-between gap-2">
        <h2 id="verify-result" className="text-base font-semibold">
          {t('What the kernel holds, against what the router meant to write')}
        </h2>
        <Button type="button" variant="ghost" size="icon-sm" onClick={onClose} aria-label={t('Hide the comparison')}>
          <X aria-hidden="true" />
        </Button>
      </header>
      <div aria-live="polite" className="flex min-w-0 flex-col gap-3">
        {body}
      </div>
    </section>
  )
}
