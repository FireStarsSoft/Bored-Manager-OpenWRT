import { describe, expect, it } from 'vitest'
import type { ModuleContext } from '@shared/modules'
import { uiPage, pageQuery, type AgentDeps } from '../../openwrt/main/agent'
import { bindingCapability, fakeWanbind, wanbindClient, wan } from '../helpers/wanbind'

describe('single-page module sources', () => {
  it('forwards the complete query exactly once and retains counts beyond 500', async () => {
    const rows = Array.from({ length: 1201 }, (_, i) => ({ instance: 'home', mac: `mac-${i}`, host: `host-${i}`, ip: '10.0.0.1', wan: 'wan', assignedAt: i, pref: i, table: 100, sticky: false }))
    const daemon = fakeWanbind({ assignments: rows })
    const capability = bindingCapability({ features: [{ name: 'bm-wanbind', version: '3.0.0', apiVersion: 4, provides: ['binding', 'direct'] }] })
    const deps: AgentDeps = { ctx: { connected: true, exec: async (command: string) => daemon.answer(command), log() {} } as unknown as ModuleContext, capability: () => capability }
    const { page } = await uiPage(deps, 'bm.wanbind', 'assignments', 'assignments', { instance: 'home' }, { offset: 500, limit: 50, filter: '', sort: '-mac' })
    expect(daemon.payloads('assignments')).toEqual([{ instance: 'home', offset: 500, limit: 50, filter: '', sort: '-mac' }])
    expect(page.rows).toHaveLength(50)
    expect(page).toMatchObject({ total: 1201, matching: 1201, capped: true, read: true })
  })

  it('keeps unread and auditing explicit and refuses malformed replies', async () => {
    const capability = bindingCapability()
    let reply: unknown = { devices: [], total: 0, filtered: 0, read: false, auditing: { done: 1, total: 9 } }
    const deps: AgentDeps = { ctx: { connected: true, exec: async () => ({ code: 0, stderr: '', stdout: JSON.stringify(reply) }), log() {} } as unknown as ModuleContext, capability: () => ({ ...capability, apiVersion: 4 }) }
    const query = { offset: 0, limit: 50, filter: '', sort: '' }
    expect((await uiPage(deps, 'bm.agent', 'devices', 'devices', {}, query)).page).toMatchObject({ read: false, total: null, matching: null, auditing: { done: 1, total: 9 } })
    reply = { ok: false, reason: 'lease file unavailable' }
    await expect(uiPage(deps, 'bm.agent', 'devices', 'devices', {}, query)).rejects.toThrow('lease file unavailable')
    reply = { total: 0 }
    await expect(uiPage(deps, 'bm.agent', 'devices', 'devices', {}, query)).rejects.toThrow('did not return devices')
  })

  it('validates bounds before any router call', () => {
    expect(() => pageQuery({ offset: -1, limit: 50, filter: '', sort: '' })).toThrow('Invalid page query')
    expect(() => pageQuery({ offset: 0, limit: 501, filter: '', sort: '' })).toThrow('Invalid page query')
  })

  it('queries the projected picker once on 3.0 and does not apply a second local filter', async () => {
    const daemon = fakeWanbind()
    daemon.on('options', () => ({ ok: true, options: [{ value: 'late-wan', label: 'WAN' }], total: 2001, filteredCount: 20, read: true, capped: true }))
    const capability = bindingCapability({ features: [{ name: 'bm-wanbind', version: '3.0.0', apiVersion: 4, provides: ['binding', 'direct'] }] })
    const client = wanbindClient({ daemon, capability })
    const query = { offset: 0, limit: 50, filter: 'matches-router-evidence', sort: '' }
    const result = await client.manager.optionPage('wan-ports', query)
    expect(result).toMatchObject({ total: 2001, matching: 20, rows: [{ value: 'late-wan' }] })
    expect(daemon.payloads('options')).toEqual([{ kind: 'wan-ports', ...query }])
    expect(daemon.payloads('wans')).toHaveLength(0)
    client.dispose()
  })

  it('does not silently discard the 501st option in the legacy projection adapter', async () => {
    const daemon = fakeWanbind({ wans: Array.from({ length: 601 }, (_, i) => wan({ name: `wan-${String(i).padStart(4, '0')}` })) })
    const client = wanbindClient({ daemon, capability: bindingCapability({ features: [{ name: 'bm-wanbind', version: '2.6.0', apiVersion: 4, provides: ['binding', 'direct'] }] }) })
    const result = await client.manager.optionPage('wan-ports', { offset: 600, limit: 50, filter: '', sort: 'value' })
    expect(result).toMatchObject({ total: 601, matching: 601, capped: false, rows: [{ value: 'wan-0600' }] })
    expect(daemon.payloads('options')).toHaveLength(0)
    client.dispose()
  })
})
