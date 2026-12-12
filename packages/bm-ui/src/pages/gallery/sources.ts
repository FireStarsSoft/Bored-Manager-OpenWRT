/**
 * Made-up lists for the gallery (`/#/_gallery`, dev only) and the component
 * tests: rows shaped like `bm.pppoe sessions`, filtered, sorted and paged the
 * way `bm/model/paging.uc` does it - a lower-cased substring over the filter
 * fields, `key`/`-key` over the sort keys, `offset`/`limit` - so a table is
 * looked at against the router's rules, not a friendlier imitation of them.
 */
import type { Asked } from '../../api/run'
import type { Page, PageQuery } from '../../app/usePagedSource'
import type { OptionPage } from '../../components/PagedCombobox'

export type SessionRow = { section: string; pool: string; device: string; status: string; ip: string; uptime: number; vlan: number }

const STATUSES = ['up', 'up', 'up', 'up', 'dialing', 'error', 'stopped', 'down'] as const

export function sessionRows(count: number): SessionRow[] {
  return Array.from({ length: count }, (_, i) => {
    const pool = `pool-${String.fromCharCode(97 + (i % 3))}`
    const status = STATUSES[i % STATUSES.length]
    return {
      section: `${pool}_${String(i + 1).padStart(4, '0')}`,
      pool,
      device: `pppoe-${pool.slice(-1)}${i + 1}`,
      status,
      ip: status === 'up' ? `100.64.${Math.floor(i / 250)}.${(i % 250) + 1}` : '',
      uptime: status === 'up' ? 60 + ((i * 7919) % 864000) : 0,
      vlan: 100 + i
    }
  })
}

const FILTER_FIELDS: ReadonlyArray<keyof SessionRow> = ['section', 'pool', 'device', 'status', 'ip']
const SORT_KEYS: ReadonlyArray<keyof SessionRow> = ['section', 'pool', 'vlan', 'status', 'uptime', 'ip']

/** The router's paging over `rows` - `bm/model/paging.uc`'s `normalize` + `window`, in TypeScript. */
export function pageOf(rows: readonly SessionRow[], query: PageQuery): { rows: SessionRow[]; total: number; matching: number; sort: string } {
  const want = query.filter.toLowerCase()
  const kept = want ? rows.filter((row) => FILTER_FIELDS.some((field) => String(row[field]).toLowerCase().includes(want))) : [...rows]
  const descending = query.sort.startsWith('-')
  const key = (descending ? query.sort.slice(1) : query.sort) as keyof SessionRow
  const honoured = SORT_KEYS.includes(key)
  if (honoured) {
    const sign = descending ? -1 : 1
    kept.sort((a, b) => (a[key] < b[key] ? -sign : a[key] > b[key] ? sign : 0))
  }
  return {
    rows: kept.slice(query.offset, query.offset + query.limit),
    total: rows.length,
    matching: kept.length,
    sort: honoured ? query.sort : ''
  }
}

export type SourceShape = {
  /** How the answer comes back: the rows, a list the daemon has not read, or a failure. */
  outcome?: 'rows' | 'not-read' | 'fails'
  auditing?: boolean
  /** Stop at the page and do not say how many more there are. */
  capped?: boolean
  delayMs?: number
}

/** A `PageFetch` over `rows` shaped like one of the page's states. */
export function sessionSource(rows: readonly SessionRow[], shape: SourceShape = {}) {
  return async (query: PageQuery): Promise<Asked<Page<SessionRow>>> => {
    if (shape.delayMs) await new Promise((resolve) => setTimeout(resolve, shape.delayMs))
    if (shape.outcome === 'fails') return { ok: false, error: 'The router did not answer. The connection may have gone.', cause: null }
    if (shape.outcome === 'not-read') {
      return { ok: true, data: { rows: [], total: null, matching: null, capped: false, read: false, auditing: null, sort: '' } }
    }
    const page = pageOf(rows, query)
    return {
      ok: true,
      data: {
        rows: page.rows,
        total: shape.capped ? null : page.total,
        matching: shape.capped ? null : page.matching,
        capped: shape.capped ? true : query.offset + page.rows.length < page.matching,
        read: true,
        auditing: shape.auditing ? { done: 312, total: rows.length } : null,
        sort: page.sort
      }
    }
  }
}

/** WANs for a combobox: 500 of them, paged and filtered like `bm.wanbind wans`. */
export function wanOptions(count = 500) {
  const all = Array.from({ length: count }, (_, i) => ({
    value: `wan${i + 1}`,
    label: `wan${i + 1} (pppoe-a${i + 1})`,
    hint: i % 7 === 0 ? 'error' : 'free'
  }))
  return async ({ filter, offset, limit }: { filter: string; offset: number; limit: number }): Promise<Asked<OptionPage>> => {
    const want = filter.toLowerCase()
    const kept = want ? all.filter((one) => one.label.toLowerCase().includes(want)) : all
    return { ok: true, data: { options: kept.slice(offset, offset + limit), total: kept.length } }
  }
}
