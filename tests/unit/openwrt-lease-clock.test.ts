import { describe, expect, it } from 'vitest'
import type { ModuleExecResult } from '@shared/modules'
import { ConfigStore } from '../../openwrt/main/config'
import { FastSweep } from '../../openwrt/main/service'
import { HostStore } from '../../openwrt/main/store'
import type { Lease } from '../../openwrt/main/types'
import { fakeAgent } from '../helpers/agent'
import { moduleHarness, sharedModuleConfig } from '../helpers/module-harness'
import { bindingCapability } from '../helpers/wanbind'

/**
 * Whose clock a DHCP lease expiry is measured against.
 *
 * `bm.agent devices` answers `expires` on the router's own clock, and
 * `service/model.ts` rebases it onto ours through `runtime.routerClock` -
 * `bm.agent info`'s `started + uptime` at the moment a slow tick last read it
 * (`service/reading.ts sampleSlow`, or the bootstrap's own reading of the
 * same call - `probe/bootstrap.ts agentFactsFrom`). A router that has not
 * answered either yet has no offset to rebase by - exactly the router most
 * likely to be freshly booted and handing out leases. The raw router epoch
 * used to be passed on as though it were ours: a router sitting at 1970 made
 * every lease read "expired", and every device on it read as a client with no
 * lease.
 *
 * There is no offset to recover when there is no clock, so nothing pretends
 * there is: the flag says the expiry is unreadable rather than passed, and
 * `queries.ts` renders the device table from it.
 *
 * The half of this that used to live below - what the module's own binding
 * planner made of an undatable lease - went to the router with everything else
 * in 3.4.0. `bm-wanbind` reads its own leases on the clock that wrote them, so
 * there is no rebasing to get wrong on that side and nothing left here to
 * assert about it.
 */

const ok = (stdout = ''): ModuleExecResult => ({ code: 0, stdout, stderr: '' })

async function sweepLeases(options: {
  /** Omitted means the router's clock is never read at all. */
  routerSec?: number
  leaseExpires: number
}): Promise<Lease[]> {
  const agent = fakeAgent({
    devices: [
      {
        host: 'laptop',
        mac: '00:11:22:33:44:55',
        ip: '192.168.1.50',
        lan: 'lan',
        wan: '',
        state: '',
        expires: options.leaseExpires
      }
    ]
  })
  // `sampleSlow` only ever reads `started`/`uptime` off the reply, so a
  // minimal override is enough to stand in for the router's own clock -
  // present and comparable, or absent the way a stopped service's
  // `bmctl info --json` answers it (`started:null`).
  if (options.routerSec !== undefined) {
    const routerSec = options.routerSec
    agent.on('info', () => ({ started: routerSec - 600, uptime: 600 }))
  } else {
    agent.on('info', () => ({}))
  }
  const capability = bindingCapability({ methods: ['dashboard'] })
  const harness = moduleHarness('openwrt', (command) => agent.answer(command) ?? ok(), {
    config: sharedModuleConfig(null)
  })
  const config = new ConfigStore(harness.ctx)
  const store = new HostStore(harness.ctx, () => config.effectiveRules())
  const sweep = new FastSweep(harness.ctx, config, store, { agent: () => capability })
  // The slow tick reads `bm.agent info` and puts the router clock on the
  // runtime; the model half then rebases the lease expiry onto it.
  await sweep.runSlow()
  await sweep.run()
  return sweep.latest?.leases ?? []
}

describe('a DHCP lease whose expiry is on the router clock', () => {
  it('a lease expiry is moved onto this clock with the router clock from info', async () => {
    const routerSec = 1_700_000_000
    const before = Math.floor(Date.now() / 1_000)

    const [lease] = await sweepLeases({ routerSec, leaseExpires: routerSec + 3_600 })

    expect(lease.expiresUnknown).toBeUndefined()
    // `routerNowSec` carries the (sub-second) time elapsed since the clock was
    // read, so `expires` is not necessarily a whole number of seconds - the
    // tolerance allows for that rather than for any real drift.
    expect(lease.expires).toBeGreaterThanOrEqual(before + 3_600 - 1)
    expect(lease.expires).toBeLessThanOrEqual(Math.floor(Date.now() / 1_000) + 3_600)
  })

  /**
   * The regression: a router that booted recently and never reached NTP - or
   * whose agent has not answered `info` yet - reports no clock at all, and the
   * raw router epoch would otherwise read as expired in January 1970.
   */
  it('a lease with no router clock reads unknown', async () => {
    const [lease] = await sweepLeases({ leaseExpires: 4_000 })

    expect(lease).toBeDefined()
    expect(lease.expiresUnknown).toBe(true)
    expect(lease.mac).toBe('00:11:22:33:44:55')
  })

  it('still drops a lease that really has expired, when the clock is comparable', async () => {
    const routerSec = 1_700_000_000

    const leases = await sweepLeases({ routerSec, leaseExpires: routerSec - 1 })

    expect(leases).toEqual([])
  })

  /** A static lease is `0` on any clock, and was never the problem. */
  it('leaves an infinite lease alone either way', async () => {
    const routerSec = 1_700_000_000
    const withClock = await sweepLeases({ routerSec, leaseExpires: 0 })
    const without = await sweepLeases({ leaseExpires: 0 })

    expect(withClock[0]).toMatchObject({ expires: 0 })
    expect(withClock[0].expiresUnknown).toBeUndefined()
    expect(without[0]).toMatchObject({ expires: 0 })
    expect(without[0].expiresUnknown).toBeUndefined()
  })
})
