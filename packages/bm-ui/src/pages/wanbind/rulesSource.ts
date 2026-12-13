import type { MainRoute, Occupancy, OwnerCount, Rule, RuleBands, Table } from '@contract/bm-wanbind.records.gen'

import { wanbind } from '../../api/client.gen'
import { ask } from '../../api/run'
import type { PageFetch } from '../../app/usePagedSource'
import { t } from '../../i18n/t'
import { pageLocally } from './pageLocally'

/** The seven columns `rules` filters by and the four it sorts by (the contract's paging block). */
const FILTER_FIELDS = ['owner', 'id', 'instance', 'cidr', 'dst', 'table', 'pref']
const SORT_KEYS = ['pref', 'table', 'owner', 'id']

/**
 * What a `rules` reply says about the whole router beside its page of rows -
 * read for the figures, the two charts, the routing tables and the notices.
 * `read` false is the kernel refusing the dump, never a router with no rules.
 */
export type RulesAround = {
  read: boolean
  /** Rules the kernel holds (`raw`), and rows after netifd's three became one (`count`). */
  raw: number
  count: number
  bands: RuleBands | null
  main: MainRoute | null
  tables: readonly Table[]
  /** Counted over the whole table (T80); null from a binder that does not count them. */
  owners: readonly OwnerCount[] | null
  occupancy: Occupancy | null
  /** Rows the page asked for that the router cut (a binder that does not page answers 2,000 at most). */
  capped: boolean
}

/**
 * `rules`, one page at a time, without the sentences and with netifd's three
 * rules per interface as one row - the retired page asked for every row in
 * pages of 500 every ten seconds; this asks for the one page on screen. A
 * binder that does not page its lists (older than 2.6.0) answers the first
 * 2,000 rows whole, and the page is cut from those here.
 */
export function rulesSource(paged: boolean, onAround: (around: RulesAround) => void): PageFetch<Rule> {
  /**
   * The routing-table panel from whichever page last carried one.
   *
   * Page two onwards does not ask for it (below), and a reply that was not
   * asked carries only the main table - so without this the panel would shrink
   * to one row the moment somebody turned a page. It is held here rather than
   * in the page's own state because it belongs to the router, not to the page,
   * and one source serves one table.
   */
  let held: readonly Table[] = []

  return async (query) => {
    const answer = await ask(
      wanbind.rules,
      // `tables` only on the FIRST page (O120, agent 3.0.0). The panel is not a
      // page: the daemon builds it from every rule on the router before it
      // windows anything, so page one already names every table a later page
      // could point at, and asking on each page sent the same few thousand rows
      // again every time somebody paged.
      paged
        ? { offset: query.offset, limit: query.limit, filter: query.filter, sort: query.sort, reasons: false, collapse: true, tables: query.offset === 0 }
        : { reasons: false, collapse: true, tables: true }
    )
    if (!answer.ok) return answer
    const data = answer.data
    const read = data.read !== false
    if (!read) {
      onAround({ read: false, raw: 0, count: 0, bands: data.bands ?? null, main: null, tables: [], owners: null, occupancy: null, capped: false })
      return { ok: true, data: { rows: [], total: null, matching: null, capped: false, read: false, auditing: null, sort: '' } }
    }
    if (data.ok === false) return { ok: false, error: t('The router would not list its rules, and did not say why.'), cause: data }
    const rows = Array.isArray(data.rules) ? data.rules : []
    // Only a reply that ASKED for the panel replaces it. One that did not
    // carries the main table alone, which is not the panel shrinking - it is
    // this page not having asked.
    const answered = Array.isArray(data.tables) ? (data.tables as readonly Table[]) : []
    if (answered.length > 1 || held.length === 0) held = answered
    onAround({
      read: true,
      raw: typeof data.raw === 'number' ? data.raw : rows.length,
      count: typeof data.count === 'number' ? data.count : rows.length,
      bands: data.bands ?? null,
      main: data.main ?? null,
      tables: held,
      owners: Array.isArray(data.owners) ? data.owners : null,
      occupancy: data.occupancy ?? null,
      capped: !paged && data.capped === true
    })
    if (!paged) return { ok: true, data: pageLocally(rows, query, FILTER_FIELDS, SORT_KEYS) }
    return {
      ok: true,
      data: {
        rows,
        total: typeof data.count === 'number' ? data.count : null,
        matching: typeof data.filteredCount === 'number' ? data.filteredCount : null,
        capped: false,
        read: true,
        auditing: null,
        sort: typeof data.sort === 'string' ? data.sort : ''
      }
    }
  }
}

/** The key a rule's explanation is kept under: the four things `rule_explain` matches on. */
export function ruleKey(row: Pick<Rule, 'pref' | 'cidr' | 'dst' | 'table'>): string {
  return `${row.pref}|${row.cidr}|${row.dst}|${row.table}`
}
