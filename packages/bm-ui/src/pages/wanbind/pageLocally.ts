import type { Page, PageQuery } from '../../app/usePagedSource'

/**
 * One page cut in the browser from a list an older binder answered whole (a
 * 2.5.0 `bm.wanbind` has no paging keys, and refuses a call that sends them).
 * The same rules as the router's own window (`bm.model.paging.window`): the
 * filter is a case-blind substring over the named fields, a sort key the list
 * does not name is ignored and echoed back as `''`, numbers sort as numbers.
 */
export function pageLocally<Row>(rows: readonly Row[], query: PageQuery, filterFields: readonly string[], sortKeys: readonly string[]): Page<Row> {
  const needle = query.filter.toLowerCase()
  const field = (row: Row, key: string) => (row as Record<string, unknown>)[key]
  const kept = needle ? rows.filter((row) => filterFields.some((key) => String(field(row, key) ?? '').toLowerCase().includes(needle))) : rows
  const key = query.sort.replace(/^-/, '')
  const honoured = sortKeys.includes(key) ? query.sort : ''
  const sorted = honoured
    ? [...kept].sort((a, b) => {
        const x = field(a, key)
        const y = field(b, key)
        const order = typeof x === 'number' && typeof y === 'number' ? x - y : String(x ?? '').localeCompare(String(y ?? ''))
        return honoured.startsWith('-') ? -order : order
      })
    : kept
  return {
    rows: sorted.slice(query.offset, query.offset + query.limit),
    total: rows.length,
    matching: kept.length,
    capped: false,
    read: true,
    auditing: null,
    sort: honoured
  }
}
