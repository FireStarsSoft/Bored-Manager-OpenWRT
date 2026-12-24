import { WANBIND_OBJECT, uiPage, hasUiProjection, legacyPage, wanbindAssignmentsAll, type WanbindAssignment, type WanbindBindingsReply, type WanbindWaiting } from '../agent'
import type { FormFieldOption } from '@shared/module-ui'
import { wanPortOptions, lanOptions, bindingLanOptions, carrierOptions } from './options'
import { assignmentRows, bindingRows, waitingRows } from './rows'
import { routerNow } from './clock'
import { agentDeps } from './runtime'
import type { BindingRuntime } from './types'

export async function assignmentPage(runtime: BindingRuntime, id: unknown, query: unknown, scope?: unknown) {
  if (scope === 'attention' && !hasUiProjection(agentDeps(runtime))) {
    const all = await wanbindAssignmentsAll(agentDeps(runtime), String(id ?? ''))
    if (!all.ok || all.capped) throw new Error(all.error ?? 'The router did not read every assignment. Update its packages to use the paged attention view.')
    const rows = assignmentRows(runtime.cache.info, runtime.service.latestModel(), all.rows, routerNow(runtime.cache.info))
    return legacyPage(rows.filter(row => row.wanStatus !== 'bound'), query, ['host', 'mac', 'ip', 'wan', 'assignedAt'])
  }
  const { page } = await uiPage<WanbindAssignment>(agentDeps(runtime), WANBIND_OBJECT, 'assignments', 'assignments',
    { instance: String(id ?? ''), ...(scope === 'attention' ? { scope: 'attention' } : {}) }, query)
  return { ...page, rows: assignmentRows(runtime.cache.info, runtime.service.latestModel(), page.rows, routerNow(runtime.cache.info)) }
}

export async function optionPage(runtime: BindingRuntime, kind: unknown, query: unknown) {
  const readers = { 'wan-ports': wanPortOptions, 'lan-ifaces': lanOptions, 'binding-lans': bindingLanOptions, 'binding-carriers': carrierOptions }
  if (typeof kind !== 'string' || !(kind in readers)) throw new Error('Unknown option source')
  if (!hasUiProjection(agentDeps(runtime))) {
    const rows = await readers[kind as keyof typeof readers](runtime, true)
    return legacyPage(rows, query, ['value', 'label'])
  }
  const { page } = await uiPage<FormFieldOption>(agentDeps(runtime), WANBIND_OBJECT, 'options', 'options', { kind }, query)
  return page
}

export async function waitingPage(runtime: BindingRuntime, id: unknown, query: unknown) {
  const { page } = await uiPage<WanbindWaiting>(agentDeps(runtime), WANBIND_OBJECT, 'waiting', 'waiting',
    { instance: String(id ?? ''), include_reserved: true }, query, { waitingSince: 'since' })
  const names = new Map((runtime.cache.info?.configured ?? []).map(one => [one.id, one.name || one.id]))
  return { ...page, rows: waitingRows(page.rows, routerNow(runtime.cache.info)).map((row, index) => ({
    ...row, instance: names.get(row.instanceId) ?? row.instanceId,
    // Old packages do not report a rank before paging; do not invent one.
    position: page.rows[index]?.position ?? null
  })) }
}

export async function directPage(runtime: BindingRuntime, query: unknown) {
  const { page, reply } = await uiPage<WanbindBindingsReply['bindings'][number], WanbindBindingsReply>(
    agentDeps(runtime), WANBIND_OBJECT, 'bindings', 'bindings', {}, query)
  return { ...page, rows: bindingRows(reply, routerNow(runtime.cache.info)) }
}
