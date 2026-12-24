/**
 * The per-instance history, which nothing was writing.
 *
 * An instance's log is the account of who was seated where and when it moved -
 * the one record of a WAN failing over that outlives the failure. It is built
 * from the difference between two `assignments` replies, and until this file
 * existed the two functions that build it had no caller: the ring was empty on
 * every router, the live log never emitted, and the store's own reader dropped
 * whatever did reach it.
 */
import { describe, expect, it } from 'vitest'
import {
  assignment,
  bindingCapability,
  instanceConfig,
  instanceState,
  wanbindClient
} from '../helpers/wanbind'
import { fakeWanbind } from '../helpers/wanbind'

/** A router carrying `bm-wanbind` 2.6.0, which is where the ring lives. */
const RINGED = bindingCapability({
  release: '2.6.0',
  features: [{ name: 'bm-wanbind', version: '2.6.0', apiVersion: 4, provides: ['binding', 'direct'] }]
})

function daemonWith(wan: string) {
  const daemon = fakeWanbind()
  daemon.state.configured = [instanceConfig({ id: 'bmi_aaa001' })]
  daemon.state.instances = [instanceState({ id: 'bmi_aaa001' })]
  daemon.state.assignments = [
    assignment({ instance: 'bmi_aaa001', mac: 'aa:bb:cc:dd:ee:01', wan })
  ]
  return daemon
}

describe('an instance keeps an account of what it did', () => {
  it('writes nothing on the first reply, and the move on the second', async () => {
    const daemon = daemonWith('pd00001')
    const client = wanbindClient({ daemon })

    try {
      await client.tick()

      // The empty list a cache carries before its first fetch is not a router
      // with nobody seated on it. Diffing against it would write "assigned"
      // for every client on the router - on every reconnect, every reset, and
      // every switch back to this machine.
      expect(client.store.read().events).toHaveLength(0)

      daemon.state.assignments = [
        assignment({ instance: 'bmi_aaa001', mac: 'aa:bb:cc:dd:ee:01', wan: 'pd00002' })
      ]

      await client.tick()

      const events = client.store.read().events
      expect(events).toHaveLength(1)
      expect(events[0]?.[0]).toBe('bmi_aaa001')
      expect(events[0]?.[2]).toBe('remapped')
      expect(events[0]?.[3]).toContain('moved from pd00001 to pd00002')
    } finally {
      client.dispose()
    }
  })

  it('and the rows a page reads come back out of it', async () => {
    const daemon = daemonWith('pd00001')
    const client = wanbindClient({ daemon })

    try {
      await client.tick()

      daemon.state.assignments = [
        assignment({ instance: 'bmi_aaa001', mac: 'aa:bb:cc:dd:ee:01', wan: 'pd00002' })
      ]

      await client.tick()

      const rows = client.manager.eventRows('bmi_aaa001')
      expect(rows).toHaveLength(1)
      expect(rows[0]?.kind).toBe('remapped')
    } finally {
      client.dispose()
    }
  })

  it('and a client that went away is recorded as released', async () => {
    const daemon = daemonWith('pd00001')
    const client = wanbindClient({ daemon })

    try {
      await client.tick()
      daemon.state.assignments = []
      await client.tick()

      const events = client.store.read().events
      expect(events).toHaveLength(1)
      expect(events[0]?.[2]).toBe('released')
    } finally {
      client.dispose()
    }
  })
})

/**
 * From 3.6.0 the account comes from the daemon's own ring rather than from a
 * comparison of two snapshots.
 *
 * The difference is not a refinement. A diff cannot say WHEN something
 * happened - only that it had happened by the time this module looked - it
 * misses every change that happened and un-happened between two polls, and it
 * cannot see a device taken out of the queue by hand at all, because that
 * leaves the assignment list exactly as an expired lease does.
 */
describe('the ring the daemon keeps', () => {
  function ringed(): ReturnType<typeof fakeWanbind> {
    const daemon = daemonWith('pd00001')
    daemon.state.apiVersion = 4
    // `info.started + info.uptime` is the router's own now, in seconds; the
    // ring's `at` is on the same clock.
    daemon.state.started = 1_700_000_000
    daemon.state.uptime = 600
    return daemon
  }

  it('is read instead of the diff, and the first pass only learns where it ends', async () => {
    const daemon = ringed()
    daemon.state.events = [
      { instance: 'bmi_aaa001', at: 1_700_000_500, kind: 'bound', mac: 'aa:bb:cc:dd:ee:01', ip: '10.0.0.5', wan: 'pd00001', from: '' }
    ]
    const client = wanbindClient({ daemon, capability: RINGED })

    try {
      await client.tick()
      // Nothing recorded: the ring is two hundred long and a router that has
      // been up for a week has a week of history in it. Writing it down at the
      // moment somebody opened the page, dated to now, is the same mistake the
      // diff makes against a cold cache - made with better data.
      expect(client.store.read().events).toHaveLength(0)
      expect(daemon.count('events')).toBeGreaterThan(0)

      daemon.state.events = [
        ...daemon.state.events,
        { instance: 'bmi_aaa001', at: 1_700_000_560, kind: 'moved', mac: 'aa:bb:cc:dd:ee:01', ip: '10.0.0.5', wan: 'pd00002', from: 'pd00001' }
      ]
      await client.tick()

      const events = client.store.read().events
      expect(events).toHaveLength(1)
      expect(events[0]?.[2]).toBe('remapped')
      // The daemon knows which line it came off. A diff never did.
      expect(events[0]?.[3]).toContain('moved from pd00001 to pd00002')
    } finally {
      client.dispose()
    }
  })

  it('carries the word a diff of two snapshots could never produce', async () => {
    const daemon = ringed()
    const client = wanbindClient({ daemon, capability: RINGED })

    try {
      await client.tick()
      daemon.state.events = [
        { instance: 'bmi_aaa001', at: 1_700_000_560, kind: 'held', mac: 'aa:bb:cc:dd:ee:01', ip: '10.0.0.5', wan: '', from: '' }
      ]
      await client.tick()

      const rows = client.manager.eventRows('bmi_aaa001')
      expect(rows).toHaveLength(1)
      expect(rows[0]?.kind).toBe('held')
      expect(rows[0]?.text).toContain('held out of the queue')
    } finally {
      client.dispose()
    }
  })

  it('dates each line on this clock, from how long ago the router says it was', async () => {
    // The router's `at` is its own wall clock, and a router with no working NTP
    // is the one somebody is most likely to have this page open to fix. What is
    // comparable between the two machines is the AGE.
    const daemon = ringed()
    const client = wanbindClient({ daemon, capability: RINGED })

    try {
      await client.tick()
      // Sixty seconds before the router's own now (started + uptime).
      daemon.state.events = [
        { instance: 'bmi_aaa001', at: 1_700_000_540, kind: 'bound', mac: 'aa:bb:cc:dd:ee:01', ip: '10.0.0.5', wan: 'pd00001', from: '' }
      ]
      const before = Date.now()
      await client.tick()

      const at = client.store.read().events[0]?.[1] ?? 0
      expect(at).toBeGreaterThan(before - 61_000)
      expect(at).toBeLessThanOrEqual(before)
    } finally {
      client.dispose()
    }
  })

  it('falls back to the diff on a package with no ring to read', async () => {
    // `events` arrived with `bm-wanbind` apiVersion 4. On anything older the
    // comparison is the only history there is, and it still runs.
    const daemon = daemonWith('pd00001')
    const client = wanbindClient({ daemon })

    try {
      await client.tick()
      daemon.state.assignments = [
        assignment({ instance: 'bmi_aaa001', mac: 'aa:bb:cc:dd:ee:01', wan: 'pd00002' })
      ]
      await client.tick()

      expect(daemon.count('events')).toBe(0)
      expect(client.store.read().events[0]?.[2]).toBe('remapped')
    } finally {
      client.dispose()
    }
  })
})
