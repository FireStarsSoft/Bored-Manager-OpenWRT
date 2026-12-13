import { describe, expect, it } from 'vitest'
import type { ModuleContext, ModuleExecResult } from '@shared/modules'
import {
  AGENT_OBJECT,
  PPPOE_OBJECT,
  WANBIND_OBJECT,
  guardArgs,
  objectApi,
  pagingOf,
  wanbindAssignmentsAll,
  wanbindSettingsSet,
  type AgentDeps
} from '../../openwrt/main/agent'
import { AGENT_API, judgeAgent, type AgentCapability, type AgentFacts } from '../../openwrt/main/probe'
import { usePollRoad } from '../../openwrt/main/service'
import { fakeAgent } from '../helpers/agent'
import { fakeWanbind } from '../helpers/wanbind'

/**
 * Synthetic contract-generation matrix for module compatibility decisions.
 * The agent method list, each feature's apiVersion and the agent apiVersion
 * independently select collectors, pagination, guard arguments and usability.
 * These constructed facts test those decisions together; they are not captured
 * replies from historical packages or evidence that each version was released.
 * In particular, no complete packages 2.6.0 artifact/source snapshot is available
 * for runtime acceptance. Package transitions and device checks need separate
 * evidence; passing this matrix does not fill that gap.
 */

const ok = (stdout = '', stderr = '', code = 0): ModuleExecResult => ({ code, stdout, stderr })

/** Constructed facts for the intended 2.6.0 contract generation. */
function factsFor(over: Partial<AgentFacts> = {}): AgentFacts {
  return {
    installed: true,
    running: true,
    release: '2.6.0',
    apiVersion: 3,
    schema: 2,
    dataSchema: 2,
    provides: ['binding', 'direct', 'pppoe'],
    features: [
      { name: 'bm-wanbind', version: '2.6.0', apiVersion: 4, provides: ['binding', 'direct'] },
      { name: 'bm-pppoe-pool', version: '2.6.0', apiVersion: 6, provides: ['pppoe'] }
    ],
    methods: ['info', 'readiness', 'dashboard', 'devices', 'interfaces'],
    guard: null,
    ...over
  }
}

/**
 * The router this tree builds: packages 3.0.0, `bm.agent` at apiVersion 4.
 *
 * `bm.wanbind` and `bm.pppoe` do not move at 3.0.0 - their contracts were
 * already 4 and 6 at 2.6.0 - so the only number that changes between this
 * fixture and `factsFor()` is the agent's own, and it is the one that decides
 * whether this module sends `bm.agent` a `guard` key at all.
 */
function newest(): AgentFacts {
  return factsFor({
    release: '3.0.0',
    apiVersion: 4,
    features: [
      { name: 'bm-wanbind', version: '3.0.0', apiVersion: 4, provides: ['binding', 'direct'] },
      { name: 'bm-pppoe-pool', version: '3.0.0', apiVersion: 6, provides: ['pppoe'] }
    ]
  })
}

/**
 * Constructed older facts: no method list and older feature contracts.
 * R17 (module 3.7.0
 * manages packages 2.6.0 and newer) refuses it outright, whatever `apiVersion`
 * it answers, so this fixture is for the one test that proves that refusal.
 */
function older(): AgentFacts {
  return factsFor({
    release: '2.5.0',
    methods: [],
    features: [
      { name: 'bm-wanbind', version: '2.5.0', apiVersion: 3, provides: ['binding', 'direct'] },
      { name: 'bm-pppoe-pool', version: '2.5.0', apiVersion: 5, provides: ['pppoe'] }
    ]
  })
}

/**
 * A router that cleared R17 on `bm-agent` alone: the agent itself is 2.6.0,
 * publishing `dashboard` and other intended methods, beside older feature
 * descriptors. This is an inconsistent-state fixture, not a claim about the
 * installer's transaction order. Object-level gating (`objectApi`,
 * `pagingOf`, `guardArgs`) reads the FEATURE descriptor's own `apiVersion`,
 * which R17 never touches, so this is what still exercises the old side of
 * that gate now that `older()` above is refused before reaching it.
 */
function staleFeatures(): AgentFacts {
  return factsFor({
    features: [
      { name: 'bm-wanbind', version: '2.5.0', apiVersion: 3, provides: ['binding', 'direct'] },
      { name: 'bm-pppoe-pool', version: '2.5.0', apiVersion: 5, provides: ['pppoe'] }
    ]
  })
}

/** What each of the four gates answers about one router, in one row. */
function row(capability: AgentCapability): {
  usable: boolean
  dashboard: boolean
  wanbindApi: number
  pppoeApi: number
  windowsBindings: boolean
  guardsWanbindWrite: boolean
  guardsAgentWrite: boolean
} {
  return {
    usable: capability.usable,
    dashboard: usePollRoad(capability),
    wanbindApi: objectApi(capability, WANBIND_OBJECT),
    pppoeApi: objectApi(capability, PPPOE_OBJECT),
    windowsBindings: pagingOf(capability, WANBIND_OBJECT, 'bindings').pages,
    guardsWanbindWrite: 'guard' in guardArgs(capability, WANBIND_OBJECT, 'settings_set', 'snap-1'),
    guardsAgentWrite: 'guard' in guardArgs(capability, AGENT_OBJECT, 'config_restore', 'snap-1')
  }
}

describe('one module build, against the router generations R17 still meets', () => {
  it('refuses packages 2.5.0 outright, under the R17 release floor', () => {
    // Not a degraded road: this module manages nothing over a second
    // transport any more, so a router this old is refused, full stop, however
    // new an `apiVersion` it happens to answer - 2.5.0 and 2.6.0 both answer
    // 3, and only one of them is a router 3.7.0 will drive at all.
    const capability = judgeAgent(older())

    expect(capability.usable).toBe(false)
    expect(capability.problem).toContain('2.6.0')
    expect(usePollRoad(capability)).toBe(false)
  })

  it('drives packages 2.6.0 down the new ones', () => {
    expect(row(judgeAgent(factsFor()))).toEqual({
      usable: true,
      dashboard: true,
      wanbindApi: 4,
      pppoeApi: 6,
      windowsBindings: true,
      guardsWanbindWrite: true,
      // `bm.agent`'s own guarded verbs declare the key from apiVersion 4 and
      // the agent is at 3, so this module never sends it one - which is what
      // 3.6.0 promises and what a router would refuse if it did not.
      guardsAgentWrite: false
    })
  })

  /**
   * T85: the release this tree builds, as a row of its own.
   *
   * Until 3.0.0 `bm.agent` answered apiVersion 3, so `guardArgs` never sent it
   * a `guard` key and `guardsAgentWrite` was false on every router that
   * existed. 3.0.0 crosses `AGENT_GUARD_API`, which makes this the first row
   * where all three objects take the key - and the first router where sending
   * it is required rather than forbidden.
   */
  it('drives packages 3.0.0, where bm.agent takes the guard key too', () => {
    expect(row(judgeAgent(newest()))).toEqual({
      usable: true,
      dashboard: true,
      wanbindApi: 4,
      pppoeApi: 6,
      windowsBindings: true,
      guardsWanbindWrite: true,
      guardsAgentWrite: true
    })
  })

  it('drives the object-level gate off the feature package, not off R17', () => {
    // The realistic mid-upgrade router: `bm-agent` cleared R17 on its own,
    // and `bm-wanbind`/`bm-pppoe-pool` beside it have not been updated yet.
    // `objectApi`/`pagingOf`/`guardArgs` read the FEATURE descriptor's own
    // `apiVersion`, which R17 never touches, so this router still takes the
    // old object-level roads while being fully usable and on the dashboard.
    expect(row(judgeAgent(staleFeatures()))).toEqual({
      usable: true,
      // `dashboard` is the AGENT's own published method, cleared regardless
      // of what the feature packages beside it answer.
      dashboard: true,
      wanbindApi: 3,
      pppoeApi: 5,
      // `bindings` gained `limit`/`offset` at bm-wanbind 4. Sending one here
      // would have the whole call refused by ubus.
      windowsBindings: false,
      // And `guard` arrived with them.
      guardsWanbindWrite: false,
      guardsAgentWrite: false
    })
  })

  it('accepts an agent one contract generation newer than it has met', () => {
    // `AGENT_API.max` is 4. A module that refused anything above what it was
    // written against would take a working router away from somebody who
    // updated their packages first, which is the ordinary order.
    const next = judgeAgent(factsFor({ apiVersion: AGENT_API.max }))

    expect(next.usable).toBe(true)
    expect(next.problem).toBeNull()
    expect(next.warning).toBeUndefined()
    expect(next.canGuard).toBe(true)
    // And at that generation `bm.agent`'s own guarded verbs do take the key.
    expect(guardArgs(next, AGENT_OBJECT, 'config_restore', 'snap-1')).toEqual({ guard: 'snap-1' })
  })

  it('drives one past that too, with a warning instead of a refusal', () => {
    const ahead = judgeAgent(factsFor({ apiVersion: AGENT_API.max + 1 }))

    // Not a refusal: everything this module recognises at `AGENT_API.max` is
    // still driven, and the warning is the only thing that changes - an app
    // from last month must not stop a router from working because somebody
    // updated its packages first.
    expect(ahead.usable).toBe(true)
    expect(ahead.problem).toBeNull()
    expect(ahead.warning).toContain('Update Bored Manager')
    expect(usePollRoad(ahead)).toBe(true)
  })
})

describe('a write to each generation, over the wire the fake checks', () => {
  function depsOver(
    daemon: { answer(command: string): ModuleExecResult | null },
    capability: AgentCapability,
    guard = ''
  ): AgentDeps {
    const ctx = {
      connected: true,
      exec: async (command: string) => daemon.answer(command) ?? ok(''),
      log: () => {}
    } as unknown as ModuleContext
    return { ctx, capability: () => capability, guard: () => guard }
  }

  it('lands on a 2.5.0-contract bm-wanbind with policy checking on, and is not refused', () => {
    // The shape the compatibility matrix exists for. The fake refuses an
    // undeclared argument exactly as ubus does - status 2, the whole call - so
    // a module that sent `guard` to this daemon would not write a weaker
    // change here, it would write nothing, on every router whose bm-wanbind
    // has not been updated since.
    const agent = fakeAgent({ release: '2.6.0' })
    const daemon = fakeWanbind({ apiVersion: 3, guard: agent.guardBus('auto') })
    const capability = judgeAgent(staleFeatures())

    return wanbindSettingsSet(depsOver(daemon, capability, 'snap-1'), { interval: 30 }).then(
      (reply) => {
        expect(reply.ok).toBe(true)
        expect(daemon.payloads('settings_set').at(-1)).not.toHaveProperty('guard')
        expect(daemon.state.settings.interval).toBe(30)
      }
    )
  })

  it('and on a 2.6.0 daemon carries the id, and is let in on it', async () => {
    const agent = fakeAgent({ release: '2.6.0' })
    const bus = agent.guardBus('auto')
    const armed = bus.arm('binding-prepare')
    const daemon = fakeWanbind({ apiVersion: 4, guard: bus })
    const capability = judgeAgent(factsFor())

    const reply = await wanbindSettingsSet(
      depsOver(daemon, capability, armed.snapshot),
      { interval: 45 }
    )

    expect(reply.ok).toBe(true)
    expect(daemon.payloads('settings_set').at(-1)?.guard).toBe(armed.snapshot)
    expect(daemon.state.settings.interval).toBe(45)
  })

  /**
   * T85's own row: a module one release back, meeting the router this tree
   * builds, with the guard default now `auto`.
   *
   * The worry the row exists for is real: from 3.0.0 a router arms a guard
   * around a write nobody asked to be guarded, and a module that never
   * confirms it would have its change put back two minutes later. Module
   * 3.6.0 cannot know apiVersion 4 exists, so what does it leave behind?
   *
   * Nothing, and the reason is the type change rather than any care 3.6.0
   * takes. `bm.agent`'s arming list is three verbs. `config_restore` had no
   * caller in 3.6.0 at all. The other two take `guard` as a BOOL in 3.6.0 and
   * as a string from apiVersion 4 - and ubus checks a call against the
   * method's argument template before any handler runs, so the bool is
   * refused on the wire and the update never starts. A write that never ran
   * arms nothing.
   *
   * That is R5's floor read from the router's side: module 3.7.0 is the floor
   * for packages 3.0.0, and the failure mode for an older one is a refusal
   * with a sentence, not a silent rollback.
   */
  it('refuses a 3.6.0 module the bool guard on a 3.0.0 router, so nothing is left armed', () => {
    const agent = fakeAgent({ release: '3.0.0', apiVersion: 4 })

    // What module 3.6.0 sends: the bool, because that is what `bm.agent`
    // declared for these two verbs at every apiVersion it knew.
    const refused = agent.answer(
      "ubus -S call bm.agent update_apply '" +
        JSON.stringify({ dry_run: false, guard: true, timeout: 180 }) +
        "'"
    )

    expect(refused?.code).not.toBe(0)
    expect(refused?.stderr).toContain('Invalid argument')
    expect(agent.state.guard.armed).toBe(false)
    expect(agent.count('guard_arm')).toBe(0)
  })

  it('reads a long list in one call on a 2.5.0 contract and in pages on 2.6.0', async () => {
    const rows = Array.from({ length: 1_200 }, (_, index) => ({
      instance: 'bmi_home',
      mac: `02:00:00:00:${Math.floor(index / 256).toString(16).padStart(2, '0')}:${(index % 256).toString(16).padStart(2, '0')}`,
      ip: `10.0.${Math.floor(index / 256)}.${index % 256}`,
      host: `host${index}`,
      wan: 'wan1',
      pref: 19_000 + index,
      table: 10_000 + index,
      assignedAt: 1_700_000_000
    }))

    const legacy = fakeWanbind({ apiVersion: 3, assignments: rows })
    const legacyWalk = await wanbindAssignmentsAll(depsOver(legacy, judgeAgent(staleFeatures())))
    // One call, and the whole list - which is what that daemon answered before
    // it learned to page.
    expect(legacy.count('assignments')).toBe(1)
    expect(legacyWalk.rows).toHaveLength(1_200)

    const modern = fakeWanbind({ apiVersion: 4, assignments: rows })
    const modernWalk = await wanbindAssignmentsAll(depsOver(modern, judgeAgent(factsFor())))
    // Three calls, and the same whole list.
    expect(modern.count('assignments')).toBe(3)
    expect(modernWalk.rows).toHaveLength(1_200)
  })
})
