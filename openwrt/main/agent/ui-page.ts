import type { DataPage, PageQuery } from '@shared/module-ui'
import { isRecord } from '../util'
import { objectCall, pagingOf, type AgentDeps } from './client'
import { releaseAtLeast } from './release'

/** Additive picker/projection arguments first ship in the 3.0 package set. */
export function hasUiProjection(deps: AgentDeps): boolean {
  return deps.capability().features.some(feature => feature.provides.includes('binding') && releaseAtLeast(feature.version, '3.0.0'))
}

/** Compatibility for old packages without the projected router method only. */
export function legacyPage<Row extends object>(rows: readonly Row[], raw: unknown, fields: readonly (keyof Row)[]): DataPage<Row> {
  const query = pageQuery(raw), filter = query.filter.toLocaleLowerCase()
  let matching = rows.filter(row => !filter || fields.some(key => String(row[key] ?? '').toLocaleLowerCase().includes(filter)))
  const field = query.sort.replace(/^-/, '') as keyof Row
  if (field && fields.includes(field)) matching = [...matching].sort((a, b) => {
    const x = a[field], y = b[field]
    const order = typeof x === 'number' && typeof y === 'number' ? x - y : String(x ?? '').localeCompare(String(y ?? ''))
    return query.sort.startsWith('-') ? -order : order
  })
  return { rows: matching.slice(query.offset, query.offset + query.limit), total: rows.length, matching: matching.length,
    capped: query.offset + query.limit < matching.length, read: true, auditing: null, sort: query.sort }
}

export function isPageQuery(value: unknown): value is PageQuery {
  return isRecord(value) && 'offset' in value && 'limit' in value && 'filter' in value && 'sort' in value
}

export function pageQuery(value: unknown): PageQuery {
  if (!isPageQuery(value) || !Number.isSafeInteger(value.offset) || value.offset < 0 ||
      !Number.isSafeInteger(value.limit) || value.limit < 1 || value.limit > 500 ||
      typeof value.filter !== 'string' || typeof value.sort !== 'string') throw new Error('Invalid page query')
  return { offset: value.offset, limit: value.limit, filter: value.filter.slice(0, 512), sort: value.sort }
}

/** A single bounded router read. Complete business scans use walkPages separately. */
export async function uiPage<Row, Reply extends object = Record<string, unknown>>(
  deps: AgentDeps, object: string, method: string, key: string, args: Record<string, unknown>, raw: unknown,
  aliases: Record<string, string> = {}
): Promise<{ page: DataPage<Row>; reply: Reply }> {
  const query = pageQuery(raw)
  if (!pagingOf(deps.capability(), object, method).pages) throw new Error('Update the router packages to use this paged view.')
  const descending = query.sort.startsWith('-')
  const column = query.sort.replace(/^-/, '')
  const sort = column ? (descending ? '-' : '') + (aliases[column] ?? column) : ''
  const response = await objectCall<Record<string, unknown>>(deps, object, method, { ...args, ...query, sort })
  if (!response.ok || !response.data) throw new Error(response.error ?? 'The router did not answer this page.')
  const reply = response.data
  if (reply.ok === false) throw new Error(String(reply.reason ?? 'The router refused this page.'))
  if (!Array.isArray(reply[key])) throw new Error(`The router did not return ${key}.`)
  if (reply[key].length > query.limit) throw new Error('The router returned more than the requested page.')
  const count = (n: unknown): number | null => typeof n === 'number' && Number.isSafeInteger(n) && n >= 0 ? n : null
  const read = reply.read !== false
  const total = read ? count(reply.total ?? reply.count) : null
  const matching = read ? count(reply.filteredCount ?? (typeof reply.filtered === 'number' ? reply.filtered : undefined)) ?? total : null
  const audit = isRecord(reply.auditing) ? reply.auditing : null
  const done = count(audit?.done), auditTotal = count(audit?.total)
  return {
    page: {
      rows: read ? reply[key] as Row[] : [], total, matching, read,
      capped: reply.capped === true || reply.truncated === true || (matching != null && query.offset + reply[key].length < matching),
      auditing: done != null && auditTotal != null ? { done, total: auditTotal } : null,
      sort: typeof reply.sort === 'string' ? reply.sort : ''
    },
    reply: reply as Reply
  }
}
