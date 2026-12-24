import type { Verdict, Wan } from '@contract/bm-wanbind.records.gen'

import { wanbind } from '../../api/client.gen'
import { ask, type Asked } from '../../api/run'
import type { Option, OptionFetch, OptionPage } from '../../components/PagedCombobox'
import { t } from '../../i18n/t'
import { label } from '../../i18n/vocab.gen'
import { formatNumber } from '../../lib/format'

/**
 * The option loaders the binding forms pick from - each over the verb the
 * router pages (`wans`, `layout`), so a pool of five thousand sessions costs
 * the browser one page of fifty at a time. The windowed replies carry `read`
 * and `auditing` (T79): a list the binder has not read whole says so above
 * its options, instead of passing a partial router off as the whole one.
 */

type Windowed = { read?: boolean; auditing?: { done?: number; total?: number } | null; total?: number; filteredCount?: number; ok?: boolean; reason?: string | null }

function noticeOf(reply: Windowed): string | null {
  if (reply.read !== false) return null
  const a = reply.auditing
  return a && typeof a.total === 'number' && a.total > 0
    ? t('The router has read %s of %s interfaces so far - this list may be short.', formatNumber(a.done ?? 0), formatNumber(a.total))
    : t('The router has not read its interfaces whole yet - this list may be short.')
}

function totalOf(reply: Windowed): number | null {
  return typeof reply.filteredCount === 'number' ? reply.filteredCount : typeof reply.total === 'number' ? reply.total : null
}

function refusedOf(reply: Windowed): Asked<OptionPage> | null {
  return reply.ok === false ? { ok: false, error: reply.reason ?? t('The router would not say why.'), cause: reply } : null
}

/** One WAN as a line in a picker: what it is, and what the router reads it as. */
export function wanOption(one: Wan): Option {
  if (one.role === 'lan') {
    const why = one.evidence.join('; ')
    return { value: one.name, label: one.name, hint: why ? t('a LAN: %s', why) : t('this router reads it as a LAN'), disabled: true }
  }
  const parts: string[] = []
  if (one.table) parts.push(t('table %s', String(one.table)))
  if (one.device) parts.push(one.device)
  parts.push(label('wanState', one.state))
  if (one.instance) parts.push(t('in %s’s pool', one.instance))
  else if (one.pool) parts.push(t('PPPoE pool %s', one.pool))
  return { value: one.name, label: one.name, hint: parts.join(' · ') }
}

/**
 * The WANs, the router's order unless a query narrows them. `inPool` marks the
 * WANs of one instance's pool as the choices (the pin dialog): a WAN outside
 * it is listed and cannot be chosen, and says why - the daemon would refuse
 * it, and saying so here saves somebody the round trip.
 */
export function loadWans(inPool?: string): OptionFetch {
  return async ({ filter, offset, limit }) => {
    const answer = await ask(wanbind.wans, { filter: filter || inPool || '', offset, limit, sort: 'name' })
    if (!answer.ok) return answer
    const refused = refusedOf(answer.data)
    if (refused) return refused
    const rows = Array.isArray(answer.data.wans) ? answer.data.wans : []
    const options = rows.map((one) => {
      const option = wanOption(one)
      if (inPool && !option.disabled && one.instance !== inPool) return { ...option, disabled: true, hint: t('not in %s’s pool', inPool) }
      return option
    })
    return { ok: true, data: { options, total: totalOf(answer.data), notice: noticeOf(answer.data) } }
  }
}

/**
 * The interfaces this router reads as a LAN first (`layout` sorted by role,
 * and `lan` sorts first), each with the evidence that made it think so. An
 * interface read as an uplink is listed and cannot be chosen as a LAN.
 */
export function loadLans(): OptionFetch {
  return async ({ filter, offset, limit }) => {
    const answer = await ask(wanbind.layout, { filter, offset, limit, sort: 'role' })
    if (!answer.ok) return answer
    const refused = refusedOf(answer.data)
    if (refused) return refused
    const rows: Verdict[] = Array.isArray(answer.data.interfaces) ? answer.data.interfaces : []
    const options = rows.map((one): Option => {
      const lan = one.role === 'lan'
      const evidence = (lan ? one.lanEvidence : one.uplinkEvidence).join('; ')
      const where = one.cidr ? `${one.cidr} · ` : ''
      return {
        value: one.name,
        label: one.name,
        hint: `${where}${label('interfaceRole', one.role)}${evidence ? `: ${evidence}` : ''}`,
        disabled: one.role === 'uplink'
      }
    })
    return { ok: true, data: { options, total: totalOf(answer.data), notice: noticeOf(answer.data) } }
  }
}

/**
 * The carriers - the devices WANs sit on. Every `wans` reply carries the whole
 * list whatever its window (`ctl/info.uc` `wanList`), so one row of WANs is
 * asked for and the carriers are paged here; a router has a handful.
 */
export function loadCarriers(): OptionFetch {
  return async ({ filter, offset, limit }) => {
    const answer = await ask(wanbind.wans, { offset: 0, limit: 1 })
    if (!answer.ok) return answer
    const refused = refusedOf(answer.data)
    if (refused) return refused
    const needle = filter.trim().toLowerCase()
    const all = (Array.isArray(answer.data.carriers) ? answer.data.carriers : []).filter((one) => !needle || one.device.toLowerCase().includes(needle))
    const options = all.slice(offset, offset + limit).map((one): Option => ({
      value: one.device,
      label: one.device,
      hint: t('%s WAN(s), %s', formatNumber(one.wans.length), one.up ? t('up') : t('down'))
    }))
    return { ok: true, data: { options, total: all.length, notice: noticeOf(answer.data) } }
  }
}

/** "Use “eth9”" - what a picker offers for a name the router does not list (yet). */
export function typedOption(query: string): Option {
  return { value: query, label: t('Use “%s”', query), hint: t('not on this router’s list') }
}
