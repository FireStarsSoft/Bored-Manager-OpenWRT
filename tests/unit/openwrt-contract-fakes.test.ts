import { describe, expect, it } from 'vitest'
import type { ModuleExecResult } from '@shared/modules'
import { ubusCommand } from '../../openwrt/main/agent/client'
import { fakeAgent, type AgentDaemon, type AgentDeviceRow, type AgentInterfaceRow } from '../helpers/agent'
import { contractApiVersion, methodNames, pagedMethodNames, type ContractObject } from '../helpers/contract'
import { fakePppoe, type PppoeDaemon } from '../helpers/pppoe'
import { fakeWanbind, type RouterEvent, type RouterRule, type WanbindDaemon } from '../helpers/wanbind'

/**
 * The fakes prove their own honesty.
 *
 * Every property here is one `packages/contract/*.json` already states and a
 * real daemon already enforces (`ucode-src/lib/ubus.c:1440-1502` for the
 * policy, `bm/model/paging.uc` for the page): a fake that got one of these
 * wrong would pass a test against a call the router would refuse, or refuse
 * one the router would answer. `tests/helpers/contract.ts` is the one reading
 * all three fakes share; this file is what proves that reading against
 * itself, not against a router.
 */

type Daemon = WanbindDaemon | AgentDaemon | PppoeDaemon

function call(object: ContractObject, daemon: Daemon, method: string, args: Record<string, unknown> = {}): ModuleExecResult {
  const result = daemon.answer(ubusCommand(object, method, args))
  if (!result) throw new Error(`${object} ${method}: the fake did not recognise its own command line`)
  return result
}

function body(result: ModuleExecResult): Record<string, unknown> {
  return result.stdout ? (JSON.parse(result.stdout) as Record<string, unknown>) : {}
}

function isInvalidArgument(result: ModuleExecResult): boolean {
  return result.code !== 0 && result.stderr.includes('Invalid argument')
}

function isMethodNotFound(result: ModuleExecResult): boolean {
  return result.code !== 0 && result.stderr.includes('Not found')
}

// ------------------------------------------------------------------ policy

describe('policyRefusal: an undeclared key is refused before any handler runs', () => {
  it('bm.wanbind pin refuses an argument its template does not declare', () => {
    const daemon = fakeWanbind()
    const result = call('bm.wanbind', daemon, 'pin', { mac: 'aa:bb:cc:dd:ee:ff', wan: 'wan1', bogus: 1 })
    expect(isInvalidArgument(result)).toBe(true)
  })

  it('bm.pppoe carriers refuses an argument its template does not declare', () => {
    const daemon = fakePppoe()
    const result = call('bm.pppoe', daemon, 'carriers', { bogus: 1 })
    expect(isInvalidArgument(result)).toBe(true)
  })

  it('bm.agent capacity refuses an argument its template does not declare', () => {
    const daemon = fakeAgent()
    const result = call('bm.agent', daemon, 'capacity', { bogus: 1 })
    expect(isInvalidArgument(result)).toBe(true)
  })
})

describe('policyRefusal: a declared key sent as the wrong wire type is refused', () => {
  it('bm.wanbind pin refuses a string argument sent as a number', () => {
    const daemon = fakeWanbind()
    const result = call('bm.wanbind', daemon, 'pin', { mac: 123, wan: 'wan1' })
    expect(isInvalidArgument(result)).toBe(true)
  })

  it('bm.pppoe carriers refuses an int argument sent as a string', () => {
    const daemon = fakePppoe()
    const result = call('bm.pppoe', daemon, 'carriers', { limit: 'ten' })
    expect(isInvalidArgument(result)).toBe(true)
  })

  it('bm.agent capacity refuses a bool argument sent as a string', () => {
    const daemon = fakeAgent()
    const result = call('bm.agent', daemon, 'capacity', { refresh: 'yes' })
    expect(isInvalidArgument(result)).toBe(true)
  })
})

describe('policyRefusal: guard below guardSince is refused, and accepted at it', () => {
  it('bm.wanbind unbind refuses `guard` below apiVersion 4 and accepts it at 4', () => {
    const old = fakeWanbind({ apiVersion: 3 })
    expect(isInvalidArgument(call('bm.wanbind', old, 'unbind', { id: 'bmdir_a1', guard: 'arm' }))).toBe(true)

    const current = fakeWanbind({ apiVersion: 4 })
    const result = call('bm.wanbind', current, 'unbind', { id: 'bmdir_a1', guard: 'arm' })
    expect(result.code).toBe(0)
  })

  it('bm.pppoe pool_delete refuses `guard` below apiVersion 6 and accepts it at 6', () => {
    const old = fakePppoe({ apiVersion: 5 })
    expect(isInvalidArgument(call('bm.pppoe', old, 'pool_delete', { id: 'fpt1', guard: 'arm' }))).toBe(true)

    const current = fakePppoe({ apiVersion: 6 })
    const result = call('bm.pppoe', current, 'pool_delete', { id: 'fpt1', guard: 'arm' })
    expect(result.code).toBe(0)
  })

  /**
   * `bm.agent` is the one object where this is not the same test twice over.
   * `config_restore`'s own args carry no `guard` key at all - the arming list
   * marks it `guard:"arm"` because the commit-confirm MECHANISM may wrap the
   * call, not because it takes the argument. Only `update_apply`/
   * `update_rollback` carry a `guard` key, and it has been a bool since
   * apiVersion 3 - the README's own "Undecided" section resolves the
   * ambiguity by recording `guardSince: 4` as the version at which a caller
   * MAY send it at all, which is what `AGENT_GUARD_API` gates and what this
   * models, rather than the wire type's own older history.
   */
  it('bm.agent update_apply refuses `guard` below apiVersion 4 and accepts the word at 4', () => {
    const old = fakeAgent({ apiVersion: 3 })
    expect(isInvalidArgument(call('bm.agent', old, 'update_apply', { guard: 'arm' }))).toBe(true)

    // And at 4 it is a STRING. The type moved with the version (T84), and ubus
    // checks a call against the argument template before any handler runs - so
    // the bool this verb took until now is refused here exactly as a real
    // daemon refuses it, which is the edge R5 draws between packages 3.0.0 and
    // a module older than 3.7.0.
    const current = fakeAgent({ apiVersion: 4 })
    expect(call('bm.agent', current, 'update_apply', { guard: 'arm' }).code).toBe(0)
    expect(isInvalidArgument(call('bm.agent', current, 'update_apply', { guard: true }))).toBe(true)
  })
})

describe('policyRefusal: a paging key below pagingSince is refused', () => {
  it('bm.wanbind bindings refuses `limit` below apiVersion 4 and accepts it at 4', () => {
    const old = fakeWanbind({ apiVersion: 3 })
    expect(isInvalidArgument(call('bm.wanbind', old, 'bindings', { limit: 10 }))).toBe(true)

    const current = fakeWanbind({ apiVersion: 4 })
    expect(call('bm.wanbind', current, 'bindings', { limit: 10 }).code).toBe(0)
  })

  it('bm.pppoe sessions refuses `filter` below apiVersion 6 and accepts it at 6', () => {
    const old = fakePppoe({ apiVersion: 5 })
    expect(isInvalidArgument(call('bm.pppoe', old, 'sessions', { filter: 'x' }))).toBe(true)

    const current = fakePppoe({ apiVersion: 6 })
    expect(call('bm.pppoe', current, 'sessions', { filter: 'x' }).code).toBe(0)
  })

  /**
   * `bm.agent devices`/`interfaces` are new at their own `since` (3), the same
   * apiVersion as `pagingSince` - there has never been a router old enough to
   * have the method without the paging keys, so there is no gap to send a
   * paging key INTO. The refusal code path is the same shared
   * `policyRefusal` the two tests above already exercise; this just confirms
   * a paging key reaches the handler at the one apiVersion this object has
   * ever answered `devices` at.
   */
  it('bm.agent devices accepts `limit` at its own apiVersion (3), the only one it has', () => {
    const daemon = fakeAgent({ apiVersion: 3 })
    expect(call('bm.agent', daemon, 'devices', { limit: 10 }).code).toBe(0)
  })
})

/**
 * T70: three methods' `paging.declaredBefore` names a paging key their 2.5.0
 * method table already carried, older than the object's own `pagingSince`
 * (`packages/contract/README.md` "`paging`"). `waiting`/`rules` declared
 * `limit`/`offset` since their own `since` (1/2); `sessions` declared `offset`
 * since its own `since` (1) - each below `bm.wanbind`'s `pagingSince: 4` and
 * `bm.pppoe`'s `pagingSince: 6`. A key NOT in `declaredBefore` (`filter` for
 * `waiting`, `limit` for `sessions`) still waits for `pagingSince`, which is
 * the contrast each pair below proves.
 */
describe('policyRefusal: a declaredBefore key is gated by the method\'s own since, not pagingSince', () => {
  it('bm.wanbind waiting accepts `limit`/`offset` at apiVersion 2, below its pagingSince of 4', () => {
    const daemon = fakeWanbind({ apiVersion: 2 })
    expect(call('bm.wanbind', daemon, 'waiting', { limit: 10, offset: 0 }).code).toBe(0)
  })

  it('bm.wanbind rules accepts `limit`/`offset` at apiVersion 2, below its pagingSince of 4', () => {
    const daemon = fakeWanbind({ apiVersion: 2 })
    expect(call('bm.wanbind', daemon, 'rules', { limit: 10, offset: 0 }).code).toBe(0)
  })

  it('bm.wanbind waiting refuses `filter` below apiVersion 4 and accepts it at 4 - not in declaredBefore', () => {
    const old = fakeWanbind({ apiVersion: 2 })
    expect(isInvalidArgument(call('bm.wanbind', old, 'waiting', { filter: 'x' }))).toBe(true)

    const current = fakeWanbind({ apiVersion: 4 })
    expect(call('bm.wanbind', current, 'waiting', { filter: 'x' }).code).toBe(0)
  })

  it('bm.pppoe sessions accepts `offset` at apiVersion 5, below its pagingSince of 6', () => {
    const daemon = fakePppoe({ apiVersion: 5 })
    expect(call('bm.pppoe', daemon, 'sessions', { offset: 0 }).code).toBe(0)
  })

  it('bm.pppoe sessions refuses `limit` at apiVersion 5 and accepts it at 6 - not in declaredBefore', () => {
    const old = fakePppoe({ apiVersion: 5 })
    expect(isInvalidArgument(call('bm.pppoe', old, 'sessions', { limit: 10 }))).toBe(true)

    const current = fakePppoe({ apiVersion: 6 })
    expect(call('bm.pppoe', current, 'sessions', { limit: 10 }).code).toBe(0)
  })
})

// -------------------------------------------------- every method answers

describe('every contract method answers something other than METHOD_NOT_FOUND', () => {
  const cases: Array<{ object: ContractObject; makeDaemon: () => Daemon }> = [
    { object: 'bm.wanbind', makeDaemon: () => fakeWanbind() },
    { object: 'bm.pppoe', makeDaemon: () => fakePppoe() },
    { object: 'bm.agent', makeDaemon: () => fakeAgent() }
  ]

  for (const { object, makeDaemon } of cases) {
    const apiVersion = contractApiVersion(object)
    for (const method of methodNames(object)) {
      it(`${object} ${method} answers something at apiVersion ${apiVersion} (its own current version)`, () => {
        const daemon = makeDaemon()
        const result = call(object, daemon, method, {})
        expect(isMethodNotFound(result)).toBe(false)
      })
    }
  }
})

// --------------------------------------------------------- paged verbs

/** `count` rows, half-and-half between a needle every third row and a unique filler. */
function syntheticRows(filterField: string, sortField: string, count: number): Array<Record<string, unknown>> {
  const rows: Array<Record<string, unknown>> = []
  for (let i = 0; i < count; i++) {
    const row: Record<string, unknown> = {}
    row[filterField] = i % 3 === 0 ? 'needle-match' : `plain-${i}`
    row[sortField] = i
    rows.push(row)
  }
  return rows
}

interface PagedVerbCase {
  object: ContractObject
  method: string
  rowsKey: string
  args?: Record<string, unknown>
  /** Rows an absent paging key answers: the verb's default page from 3.0.0. */
  page: number
  filterField: string
  sortField: string
  /** `filteredCount` (every wanbind paged verb) or `filtered` (pppoe/agent - `window()`'s own field name, carried straight through). */
  filteredKey: string
  makeDaemon: (rows: Array<Record<string, unknown>>) => Daemon
}

const PAGED_CASES: PagedVerbCase[] = [
  {
    object: 'bm.wanbind', method: 'options', rowsKey: 'options', page: 50, args: { kind: 'wan-ports' },
    filterField: 'label', sortField: 'value', filteredKey: 'filteredCount',
    makeDaemon: rows => fakeWanbind({ options: rows as never })
  },
  {
    object: 'bm.wanbind',
    method: 'assignments',
    rowsKey: 'assignments',
    page: 500,
    filterField: 'mac',
    sortField: 'wan',
    filteredKey: 'filteredCount',
    makeDaemon: (rows) => fakeWanbind({ assignments: rows as never })
  },
  {
    object: 'bm.wanbind',
    method: 'bindings',
    rowsKey: 'bindings',
    page: 500,
    filterField: 'id',
    sortField: 'pref',
    filteredKey: 'filteredCount',
    makeDaemon: (rows) => fakeWanbind({ bindings: rows as never })
  },
  {
    object: 'bm.wanbind',
    method: 'wans',
    rowsKey: 'wans',
    page: 500,
    filterField: 'name',
    sortField: 'table',
    filteredKey: 'filteredCount',
    makeDaemon: (rows) => fakeWanbind({ wans: rows as never })
  },
  {
    object: 'bm.wanbind',
    method: 'layout',
    rowsKey: 'interfaces',
    page: 500,
    filterField: 'name',
    sortField: 'device',
    filteredKey: 'filteredCount',
    makeDaemon: (rows) => fakeWanbind({ interfaces: rows as never })
  },
  {
    object: 'bm.wanbind',
    method: 'waiting',
    rowsKey: 'waiting',
    page: 500,
    filterField: 'mac',
    sortField: 'since',
    filteredKey: 'filteredCount',
    makeDaemon: (rows) => fakeWanbind({ waiting: rows as never })
  },
  {
    object: 'bm.pppoe',
    method: 'sessions',
    rowsKey: 'sessions',
    page: 500,
    filterField: 'section',
    sortField: 'uptime',
    filteredKey: 'filtered',
    makeDaemon: (rows) => fakePppoe({ sessions: rows as never })
  },
  {
    object: 'bm.pppoe',
    method: 'carriers',
    rowsKey: 'carriers',
    page: 500,
    filterField: 'name',
    sortField: 'up',
    filteredKey: 'filtered',
    makeDaemon: (rows) => fakePppoe({ carriers: rows as never })
  },
  {
    object: 'bm.agent',
    method: 'devices',
    rowsKey: 'devices',
    page: 500,
    filterField: 'host',
    sortField: 'wan',
    filteredKey: 'filtered',
    makeDaemon: (rows) => fakeAgent({ devices: rows as unknown as AgentDeviceRow[] })
  },
  {
    object: 'bm.agent',
    method: 'interfaces',
    rowsKey: 'interfaces',
    page: 500,
    filterField: 'name',
    sortField: 'device',
    filteredKey: 'filtered',
    makeDaemon: (rows) => fakeAgent({ interfaces: rows as unknown as AgentInterfaceRow[] })
  }
]

describe('every paged verb honours both paging halves', () => {
  for (const paged of PAGED_CASES) {
    const rows = syntheticRows(paged.filterField, paged.sortField, 1200)

    it(`${paged.object} ${paged.method}: an absent paging key answers the default page`, () => {
      // The cut-over (T84): `legacy` left the contract, so a request that
      // names no paging key is windowed like any other. Four of these verbs
      // used to answer all 1200 rows here.
      const daemon = paged.makeDaemon(rows)
      const result = body(call(paged.object, daemon, paged.method, paged.args ?? {}))
      const got = result[paged.rowsKey] as unknown[]
      expect(got).toHaveLength(Math.min(1200, paged.page))
    })

    it(`${paged.object} ${paged.method}: limit:500 walks three pages of a 1200-row source`, () => {
      const daemon = paged.makeDaemon(rows)
      const page1 = body(call(paged.object, daemon, paged.method, { ...paged.args, limit: 500, offset: 0 }))
      const page2 = body(call(paged.object, daemon, paged.method, { ...paged.args, limit: 500, offset: 500 }))
      const page3 = body(call(paged.object, daemon, paged.method, { ...paged.args, limit: 500, offset: 1000 }))

      expect(page1.total).toBe(1200)
      expect(page1[paged.rowsKey]).toHaveLength(500)
      expect(page1.capped).toBe(true)

      expect(page2.total).toBe(1200)
      expect(page2[paged.rowsKey]).toHaveLength(500)
      expect(page2.capped).toBe(true)

      expect(page3.total).toBe(1200)
      expect(page3[paged.rowsKey]).toHaveLength(200)
      expect(page3.capped).toBe(false)
    })

    it(`${paged.object} ${paged.method}: a filter narrows and reports the post-filter count`, () => {
      const daemon = paged.makeDaemon(rows)
      const matches = rows.filter((row) => row[paged.filterField] === 'needle-match').length
      const result = body(call(paged.object, daemon, paged.method, { ...paged.args, filter: 'needle-match' }))
      expect(result[paged.filteredKey]).toBe(matches)
    })

    it(`${paged.object} ${paged.method}: an unknown sort key echoes ''`, () => {
      const daemon = paged.makeDaemon(rows)
      const result = body(call(paged.object, daemon, paged.method, { ...paged.args, limit: 10, sort: 'not-a-real-key' }))
      expect(result.sort).toBe('')
    })
  }
})

/**
 * `bm.wanbind events` is paged but carries neither `filterFields` nor
 * `sortKeys` at all (`ctl/events.uc:54-61`) and its `max` (200) is below the
 * 500 the loop above walks in three pages - both of which make it a poor fit
 * for `PAGED_CASES`, so it gets its own block.
 */
describe('bm.wanbind events: the one paged verb with no filter, no sort, and a 200-row ceiling', () => {
  function ring(count: number): RouterEvent[] {
    return Array.from({ length: count }, (_, i) => ({
      instance: 'bmi_aaa001',
      at: i,
      kind: 'bound',
      mac: `mac-${i}`,
      ip: '',
      wan: '',
      from: ''
    }))
  }

  it('an absent limit answers the legacy 50-row page, newest first', () => {
    const daemon = fakeWanbind({ events: ring(1200) })
    const result = body(call('bm.wanbind', daemon, 'events', { instance: 'bmi_aaa001' }))
    expect(result.events).toHaveLength(50)
    expect(result.total).toBe(1200)
    expect((result.events as Array<{ at: number }>)[0]?.at).toBe(1199)
  })

  it('a limit above the 200-row ring ceiling is clamped to it', () => {
    const daemon = fakeWanbind({ events: ring(1200) })
    const result = body(call('bm.wanbind', daemon, 'events', { instance: 'bmi_aaa001', limit: 500 }))
    expect(result.limit).toBe(200)
    expect(result.events).toHaveLength(200)
    expect(result.capped).toBe(true)
  })

  it('never carries filteredCount or sort, asked or not', () => {
    const daemon = fakeWanbind({ events: ring(1200) })
    const legacy = body(call('bm.wanbind', daemon, 'events', { instance: 'bmi_aaa001' }))
    const asked = body(call('bm.wanbind', daemon, 'events', { instance: 'bmi_aaa001', limit: 10 }))
    expect(legacy.filteredCount).toBeUndefined()
    expect(legacy.sort).toBeUndefined()
    expect(asked.filteredCount).toBeUndefined()
    expect(asked.sort).toBeUndefined()
  })
})

/**
 * `bm.wanbind rules` is paged but answers `count`/`raw` rather than `total`,
 * and never gains `filteredCount`/`sort` on the legacy road
 * (`monitor_report.uc:620-777`) - the one paged verb `rulesPage` rather than
 * `page()` composes, so it gets its own block instead of `PAGED_CASES`.
 */
describe('bm.wanbind rules: count/raw rather than total', () => {
  function rows(count: number): RouterRule[] {
    return Array.from({ length: count }, (_, i) => ({
      pref: i,
      cidr: '',
      dst: '',
      table: 0,
      action: 0,
      selector: '',
      owner: 'manual',
      id: i % 3 === 0 ? 'needle-match' : `r${i}`,
      instance: ''
    }))
  }

  it('an absent limit answers the 500-row default page, not every one of 1200 rules', () => {
    // R14 at the cut-over: `rules` was 2000 default / 5000 max with a legacy
    // road that handed back 2000 for an absent key, and is 500/500 with no
    // legacy road at all.
    const daemon = fakeWanbind({ rules: rows(1200) })
    const result = body(call('bm.wanbind', daemon, 'rules', {}))
    expect(result.rules).toHaveLength(500)
    expect(result.count).toBe(1200)
    expect(result.raw).toBe(1200)
    expect(result.total).toBeUndefined()
    expect(result.filteredCount).toBeUndefined()
  })

  it('limit:500 walks three pages, count staying 1200 on each', () => {
    const daemon = fakeWanbind({ rules: rows(1200) })
    const page1 = body(call('bm.wanbind', daemon, 'rules', { limit: 500, offset: 0 }))
    const page2 = body(call('bm.wanbind', daemon, 'rules', { limit: 500, offset: 500 }))
    const page3 = body(call('bm.wanbind', daemon, 'rules', { limit: 500, offset: 1000 }))

    expect(page1.rules).toHaveLength(500)
    expect(page1.capped).toBe(true)
    expect(page1.count).toBe(1200)

    expect(page2.rules).toHaveLength(500)
    expect(page2.capped).toBe(true)

    expect(page3.rules).toHaveLength(200)
    expect(page3.capped).toBe(false)
  })

  it("a filter narrows and reports filteredCount, and an unknown sort key echoes ''", () => {
    const daemon = fakeWanbind({ rules: rows(1200) })
    const matches = rows(1200).filter((row) => row.id === 'needle-match').length
    const filtered = body(call('bm.wanbind', daemon, 'rules', { filter: 'needle-match' }))
    expect(filtered.filteredCount).toBe(matches)

    const sorted = body(call('bm.wanbind', daemon, 'rules', { limit: 10, sort: 'not-a-real-key' }))
    expect(sorted.sort).toBe('')
  })
})

describe('every paged verb the contract lists is covered by a test above', () => {
  // `events` and `rules` are covered by their own dedicated blocks rather
  // than `PAGED_CASES` (see the comments above each) - named here so this
  // stays a completeness check rather than a copy of the table it checks.
  const dedicated: Record<ContractObject, string[]> = {
    'bm.wanbind': ['events', 'rules'],
    'bm.pppoe': [],
    'bm.agent': []
  }

  for (const object of ['bm.wanbind', 'bm.pppoe', 'bm.agent'] as ContractObject[]) {
    it(`${object}: every paged method in the contract is exercised above, and none extra`, () => {
      const inLoop = PAGED_CASES.filter((one) => one.object === object).map((one) => one.method)
      const covered = [...inLoop, ...dedicated[object]].sort()
      expect(covered).toEqual([...pagedMethodNames(object)].sort())
    })
  }
})
