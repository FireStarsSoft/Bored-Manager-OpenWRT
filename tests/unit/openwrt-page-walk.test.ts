import { describe, expect, it } from 'vitest'
import type { ModuleContext, ModuleExecResult } from '@shared/modules'
import {
  agentDevicesAll,
  poolSessionsAll,
  wanbindAssignmentsAll,
  wanbindBindingsAll,
  type AgentDeps
} from '../../openwrt/main/agent'
import type { AgentCapability } from '../../openwrt/main/probe'
import { fakeAgent, type AgentDeviceRow } from '../helpers/agent'
import { bindingCapability, fakeWanbind, type WanbindDaemon } from '../helpers/wanbind'
import { fakePppoe, poolSessionRow } from '../helpers/pppoe'

/**
 * Reading a list off a router that answers one page at a time.
 *
 * The number in every assertion here is a COUNT OF CALLS, because that is the
 * whole of what a page walk is: the rows are the daemon's and this side only
 * has to fetch all of them, once each, and stop. The 1200-row source is the
 * shape the design names - two full pages and a short third - and it is the
 * one that catches both ends of the loop, a walk that stops at the first page
 * and a walk that never stops at all.
 */

const ok = (stdout = '', stderr = '', code = 0): ModuleExecResult => ({ code, stdout, stderr })

/** A context whose `exec` is the fake's answer, and which counts the calls. */
function contextFor(answer: (command: string) => ModuleExecResult | null): {
  ctx: ModuleContext
  commands: string[]
} {
  const commands: string[] = []
  const ctx = {
    connected: true,
    exec: async (command: string) => {
      commands.push(command)
      return answer(command) ?? ok('')
    },
    log: () => {}
  } as unknown as ModuleContext
  return { ctx, commands }
}

function depsOver(
  daemon: { answer(command: string): ModuleExecResult | null },
  capability: AgentCapability
): { deps: AgentDeps; commands: string[] } {
  const { ctx, commands } = contextFor((command) => daemon.answer(command))
  return { deps: { ctx, capability: () => capability }, commands }
}

/**
 * A router carrying packages 2.6.0 - which is what makes the walk a walk.
 *
 * The feature descriptor's own `apiVersion` is the number that decides it, not
 * the agent's: `bm.wanbind` declared `limit`/`offset` on these verbs at its
 * apiVersion 4, and a router with the 2.4.0 package is asked once and answered
 * unbounded.
 */
function paging(over: Partial<AgentCapability> = {}): AgentCapability {
  return bindingCapability({
    release: '2.6.0',
    provides: ['binding', 'direct', 'pppoe'],
    features: [
      { name: 'bm-wanbind', version: '2.6.0', apiVersion: 4, provides: ['binding', 'direct'] },
      { name: 'bm-pppoe-pool', version: '2.6.0', apiVersion: 6, provides: ['pppoe'] }
    ],
    ...over
  })
}

function assignments(count: number): WanbindDaemon['state']['assignments'] {
  return Array.from({ length: count }, (_, index) => ({
    instance: 'bmi_home',
    mac: `02:00:00:00:${Math.floor(index / 256).toString(16).padStart(2, '0')}:${(index % 256).toString(16).padStart(2, '0')}`,
    ip: `10.0.${Math.floor(index / 256)}.${index % 256}`,
    host: `host${index}`,
    wan: 'wan1',
    assignedAt: 1_700_000_000,
    sticky: false,
    pref: 19_000 + index,
    table: 10_000 + index
  }))
}

function devices(count: number): AgentDeviceRow[] {
  return Array.from({ length: count }, (_, index) => ({
    host: `host${index}`,
    mac: `02:00:00:00:${Math.floor(index / 256).toString(16).padStart(2, '0')}:${(index % 256).toString(16).padStart(2, '0')}`,
    ip: `10.0.${Math.floor(index / 256)}.${index % 256}`,
    lan: 'lan',
    wan: 'wan1',
    state: 'bound',
    expires: 1_700_003_600
  }))
}

describe('a source bigger than one page', () => {
  it('is read in three calls, and every row arrives', async () => {
    // 1200 rows at 500 a page: 500, 500, 200. The third page is what proves
    // the loop ends on the router's own total rather than on a short page
    // happening to be empty.
    const daemon = fakeWanbind({ assignments: assignments(1_200) })
    const { deps, commands } = depsOver(daemon, paging())

    const walk = await wanbindAssignmentsAll(deps)

    expect(walk.ok).toBe(true)
    expect(walk.pages).toBe(3)
    expect(commands).toHaveLength(3)
    expect(walk.rows).toHaveLength(1_200)
    expect(walk.total).toBe(1_200)
    expect(walk.capped).toBe(false)
    // Every row, once: a walk that re-asked the same offset would answer with
    // the right count and the wrong rows.
    expect(new Set(walk.rows.map((row) => row.mac)).size).toBe(1_200)
    // And the offsets it asked for, in order.
    expect(daemon.payloads('assignments').map((args) => args.offset)).toEqual([
      undefined,
      500,
      1_000
    ])
  })

  it('reads a list that fits in one page with one call', async () => {
    const daemon = fakeWanbind({ assignments: assignments(4) })
    const { deps, commands } = depsOver(daemon, paging())

    const walk = await wanbindAssignmentsAll(deps)

    expect(walk.rows).toHaveLength(4)
    expect(commands).toHaveLength(1)
  })

  it('does the same for the agent\'s own device table', async () => {
    const agent = fakeAgent({ release: '2.6.0', devices: devices(1_200) })
    const { deps, commands } = depsOver(agent, paging({ methods: agent.state.methods }))

    const walk = await agentDevicesAll(deps)

    expect(walk.rows).toHaveLength(1_200)
    expect(commands).toHaveLength(3)
  })

  it('and for a pool with more sessions than one call answers', async () => {
    const daemon = fakePppoe({ sessions: sessions(1_200) })
    const { deps, commands } = depsOver(daemon, paging())

    const walk = await poolSessionsAll(deps, '', 'all')

    expect(walk.rows).toHaveLength(1_200)
    expect(commands).toHaveLength(3)
  })
})

describe('a router too old to page', () => {
  it('is asked once, with no window keys at all', async () => {
    // `bm.wanbind bindings` gained `limit`/`offset` at apiVersion 4. ubus
    // refuses the WHOLE call for an argument a method's template does not
    // declare, so a walk that sent one to a 2.5.0 daemon would read nothing at
    // all rather than a short list - and the reply it does not send them to is
    // unbounded anyway, because that is what those verbs were before.
    const daemon = fakeWanbind({ apiVersion: 3, bindings: [] })
    const older = bindingCapability({
      release: '2.5.0',
      features: [{ name: 'bm-wanbind', version: '2.5.0', apiVersion: 3, provides: ['binding', 'direct'] }]
    })
    const { deps, commands } = depsOver(daemon, older)

    const walk = await wanbindBindingsAll(deps)

    expect(walk.ok).toBe(true)
    expect(commands).toHaveLength(1)
    const args = daemon.payloads('bindings').at(-1) ?? {}
    expect(args).not.toHaveProperty('limit')
    expect(args).not.toHaveProperty('offset')
  })
})

describe('a walk that cannot finish', () => {
  it('keeps the rows it read and says why it stopped', async () => {
    const daemon = fakeWanbind({ assignments: assignments(1_200) })
    let asked = 0
    daemon.on('assignments', (args, state) => {
      asked += 1
      if (asked > 1) return { code: 1, stdout: '', stderr: 'Command failed: Connection failed' }
      const offset = typeof args.offset === 'number' ? args.offset : 0
      return {
        assignments: state.assignments.slice(offset, offset + 500),
        total: state.assignments.length,
        offset,
        limit: 500,
        capped: true
      }
    })
    const { deps } = depsOver(daemon, paging())

    const walk = await wanbindAssignmentsAll(deps)

    expect(walk.ok).toBe(false)
    // Five hundred rows and a sentence beats nothing and a sentence: the table
    // can show what it has, and the banner says the rest did not arrive.
    expect(walk.rows).toHaveLength(500)
    expect(walk.error).toContain('Connection failed')
  })

  it('stops at its own bound rather than asking for ever', async () => {
    // A daemon whose total does not agree with its own list. The walk has to
    // end somewhere, and `capped` is how it says the table is short.
    const daemon = fakeWanbind({ assignments: assignments(500) })
    daemon.on('assignments', (args, state) => ({
      assignments: state.assignments.slice(0, 500),
      // Says there are ten thousand and answers the same five hundred for
      // every offset.
      total: 10_000,
      offset: typeof args.offset === 'number' ? args.offset : 0,
      limit: 500,
      capped: true
    }))
    const { deps, commands } = depsOver(daemon, paging())

    const walk = await wanbindAssignmentsAll(deps)

    expect(commands).toHaveLength(10)
    expect(walk.capped).toBe(true)
    expect(walk.total).toBe(10_000)
  })
})

function sessions(count: number) {
  return Array.from({ length: count }, (_, index) =>
    poolSessionRow({ section: `fpt${index}`, vlan: index, device: `eth1.${index}`, table: 10_000 + index })
  )
}
