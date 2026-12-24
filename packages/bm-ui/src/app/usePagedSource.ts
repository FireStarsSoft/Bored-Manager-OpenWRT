import { useCallback, useEffect, useMemo, useRef, useState } from 'react'

import type { Asked } from '../api/run'
import { replaceRouteQuery } from '../api/host'

/**
 * One page of a list the ROUTER pages (design §6a's envelope; the UI contract
 * `PagedTable`). Sort, filter and paging are the router's: the page sends
 * `offset`/`limit`/`filter`/`sort` and draws what comes back, so a pool of
 * 5000 sessions costs the browser one page of them. `limit` is always sent -
 * a request without it takes a verb's 2.5.0 legacy road (design §6a).
 */
export type PageQuery = { offset: number; limit: number; filter: string; sort: string }

/**
 * A page as the table draws it. Each page adapts its verb's reply to this
 * (the verbs spell it `filtered` or `filteredCount`, `sessions` or `rules`),
 * so the table has one vocabulary and the adaptation sits beside the verb.
 */
export type Page<Row> = {
  rows: readonly Row[]
  /** Every row the router holds for this list, before the filter; null when it did not say. */
  total: number | null
  /** The rows the filter kept; null when it did not say (then `total` stands for it). */
  matching: number | null
  /** The router stopped at `rows.length` and did not say how many more there are. */
  capped: boolean
  /** False when the daemon has not read this list at all yet - not an empty list (the UI contract). */
  read: boolean
  /** The daemon is still checking this list against the kernel. */
  auditing: { done: number; total: number } | null
  /** The sort the router honoured - `''` when it ignored the one sent. */
  sort: string
}

export type PageFetch<Row> = (query: PageQuery) => Promise<Asked<Page<Row>>>

export const PAGE_SIZES = [50, 100, 500] as const
export const FILTER_DEBOUNCE_MS = 250

export type PagedSource<Row> = {
  query: PageQuery
  /** What is typed in the filter box; it reaches `query.filter` 250 ms after the last key. */
  filterText: string
  setFilterText: (text: string) => void
  setSort: (sort: string) => void
  setOffset: (offset: number) => void
  setPageSize: (limit: number) => void
  /** The last page that arrived - kept on screen while the next one is asked for. */
  page: Page<Row> | null
  /** The last question's failure, in the sentence `describe()` made of it. */
  error: string | null
  loading: boolean
  /** Asks the same question again (Retry, or a poll). */
  refresh: () => void
}

/**
 * A paged list's state and its questions. Every question carries a sequence
 * number and an answer to anything but the latest one is dropped: a slow
 * reply to "filter: e" landing after the reply to "filter: eth" would
 * otherwise put the wrong rows under the right filter.
 */
/**
 * The query a list keeps in the address (O119, T78): `#/pppoe/fpt?filter=up&offset=500&sort=-vlan`,
 * so a reload or a pasted link opens the same slice. Only what differs from
 * the list's defaults is written; a `limit` that is not one of the page sizes
 * is not believed.
 */
function fromAddress(defaults: PageQuery): PageQuery {
  if (typeof window === 'undefined') return defaults
  const params = new URLSearchParams(window.location.hash.split('?')[1] ?? '')
  const offset = Number(params.get('offset'))
  const limit = Number(params.get('limit'))
  return {
    offset: Number.isInteger(offset) && offset > 0 ? offset : defaults.offset,
    limit: (PAGE_SIZES as readonly number[]).includes(limit) ? limit : defaults.limit,
    filter: params.get('filter') ?? defaults.filter,
    sort: params.get('sort') ?? defaults.sort
  }
}

/** Writes the query into the address without a new history entry - a keystroke is not a place to go Back to. */
function toAddress(query: PageQuery, defaults: PageQuery): void {
  const [path, raw = ''] = window.location.hash.replace(/^#/, '').split('?')
  const params = new URLSearchParams(raw)
  for (const key of ['filter', 'offset', 'limit', 'sort'] as const) {
    if (query[key] === defaults[key]) params.delete(key)
    else params.set(key, String(query[key]))
  }
  const next = params.toString()
  replaceRouteQuery(`${path || '/'}${next ? `?${next}` : ''}`)
}

export function usePagedSource<Row>(fetchPage: PageFetch<Row>, options: { pageSize?: number; sort?: string; url?: boolean } = {}): PagedSource<Row> {
  const defaults = useMemo<PageQuery>(() => ({ offset: 0, limit: options.pageSize ?? PAGE_SIZES[0], filter: '', sort: options.sort ?? '' }), [options.pageSize, options.sort])
  const [query, setQuery] = useState<PageQuery>(() => (options.url ? fromAddress(defaults) : defaults))
  const [filterText, setFilterText] = useState(() => query.filter)
  const [page, setPage] = useState<Page<Row> | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [asked, setAsked] = useState(0)
  const sequence = useRef(0)
  const latest = useRef(fetchPage)
  latest.current = fetchPage

  useEffect(() => {
    if (filterText === query.filter) return
    const timer = setTimeout(() => setQuery((q) => ({ ...q, filter: filterText, offset: 0 })), FILTER_DEBOUNCE_MS)
    return () => clearTimeout(timer)
  }, [filterText, query.filter])

  useEffect(() => {
    const mine = ++sequence.current
    setLoading(true)
    void latest.current(query).then((answer) => {
      if (mine !== sequence.current) return
      setLoading(false)
      if (answer.ok) {
        setPage(answer.data)
        setError(null)
      } else {
        setError(answer.error)
      }
    })
    return () => { sequence.current++ }
  }, [query, asked])

  const setSort = useCallback((sort: string) => setQuery((q) => ({ ...q, sort, offset: 0 })), [])
  const setOffset = useCallback((offset: number) => setQuery((q) => ({ ...q, offset: Math.max(0, offset) })), [])
  const setPageSize = useCallback((limit: number) => setQuery((q) => ({ ...q, limit, offset: 0 })), [])
  const refresh = useCallback(() => setAsked((n) => n + 1), [])

  const url = options.url === true
  useEffect(() => {
    if (!url) return
    const restore = () => {
      const next = fromAddress(defaults)
      setFilterText(next.filter)
      setQuery(previous => (Object.keys(next) as Array<keyof PageQuery>).every(key => next[key] === previous[key]) ? previous : next)
    }
    window.addEventListener('hashchange', restore)
    return () => window.removeEventListener('hashchange', restore)
  }, [url, defaults])
  useEffect(() => {
    if (url) toAddress(query, defaults)
  }, [url, query, defaults])

  return { query, filterText, setFilterText, setSort, setOffset, setPageSize, page, error, loading, refresh }
}

/** The next sort after a header press on `key`: ascending, then descending, then the router's own order. */
export function nextSort(current: string, key: string): string {
  if (current === key) return `-${key}`
  if (current === `-${key}`) return ''
  return key
}
