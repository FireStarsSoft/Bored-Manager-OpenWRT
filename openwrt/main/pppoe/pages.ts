import type { DataPage, FormFieldOption } from '@shared/module-ui'
import { PPPOE_OBJECT, uiPage, type PoolRow, type PoolCarrier } from '../agent'
import { agentDeps, type PppoeRuntime } from './runtime'
import { displayRow } from './view'
import type { PppoeDisplayRow } from './types'

export async function sessionPage(runtime: PppoeRuntime, id: unknown, scope: unknown, query: unknown): Promise<DataPage<PppoeDisplayRow>> {
  const { page } = await uiPage<PoolRow>(agentDeps(runtime), PPPOE_OBJECT, 'sessions', 'sessions',
    { id: String(id ?? ''), scope: String(scope ?? 'all') }, query, { name: 'section', upSince: 'uptime' })
  const titles = new Map((runtime.cache.info?.pools ?? []).map(pool => [pool.id, pool.label || pool.id]))
  return { ...page, rows: page.rows.map(row => displayRow(row, titles.get(row.pool) ?? row.pool, Date.now())) }
}

export async function carrierPage(runtime: PppoeRuntime, query: unknown): Promise<DataPage<FormFieldOption>> {
  const { page } = await uiPage<PoolCarrier>(agentDeps(runtime), PPPOE_OBJECT, 'carriers', 'carriers', {}, query)
  return { ...page, rows: page.rows.map(row => ({ value: row.name, label: `${row.name}${row.up ? '' : ' (down)'}${row.macaddr ? ` — ${row.macaddr}` : ''}` })) }
}
