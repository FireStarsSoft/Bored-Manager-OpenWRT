/**
 * The dashboard's device table, which is the router's lease list with one
 * column saying where each machine goes out.
 *
 * That column is the only thing on it the daemon owns, and it was being worked
 * out here instead: from this module's own document, which holds no instances
 * any more, and from a window of ip rule priorities that excludes the one-to-one
 * band entirely. So a machine pinned to a WAN by hand read as unmanaged, and so
 * did every client an instance had seated.
 */
import { describe, expect, it } from 'vitest'
import {
  assignment,
  binding,
  fakeWanbind,
  instanceConfig,
  instanceState,
  wanbindClient
} from '../helpers/wanbind'
import { Queries } from '../../openwrt/main/queries'
import { ConfigStore } from '../../openwrt/main/config'
import { HostStore } from '../../openwrt/main/store'
import type { RouterModel } from '../../openwrt/main/types'

const MODEL: RouterModel = {
  t: 0,
  sys: { uptimeSec: 1, load1: 0, memTotal: 1, memFree: 1 },
  ifaces: [
    {
      name: 'lan',
      proto: 'static',
      device: 'br-lan',
      l3Device: 'br-lan',
      up: true,
      pending: false,
      ipv4: { addr: '10.0.0.1', mask: 24 },
      uptimeSec: 100,
      errorCode: '',
      ip4Table: 0
    },
    {
      name: 'wan1',
      proto: 'pppoe',
      device: 'eth1',
      l3Device: 'pppoe-wan1',
      up: true,
      pending: false,
      ipv4: { addr: '203.0.113.5', mask: 32 },
      uptimeSec: 100,
      errorCode: '',
      ip4Table: 101
    }
  ],
  leases: [
    { mac: 'aa:bb:cc:dd:ee:01', ip: '10.0.0.11', host: 'workshop', expires: 1_900_000_000 },
    { mac: 'aa:bb:cc:dd:ee:02', ip: '10.0.0.12', host: 'desk', expires: 1_900_000_000 }
  ]
}

async function rowsFrom(daemon: ReturnType<typeof fakeWanbind>) {
  const client = wanbindClient({ daemon })
  await client.tick()

  const config = new ConfigStore(client.harness.ctx)
  const store = new HostStore(client.harness.ctx, () => config.effectiveRules())
  const queries = new Queries(
    () => MODEL,
    store,
    {
      answered: () => client.manager.answered(),
      deviceView: () => client.manager.deviceView(),
      heldKeys: () => client.manager.heldKeys(),
      instanceLans: () => client.manager.instanceLans()
    }
  )

  const rows = queries.deviceRows()
  store.dispose()
  client.dispose()
  return rows
}

describe('a device row says where that machine actually goes out', () => {
  it('names the WAN a one-to-one binding pinned it to, and no instance', async () => {
    const daemon = fakeWanbind()
    daemon.state.bindings = [
      binding({ id: 'bmdir_a1', ip: '10.0.0.11', wan: 'wan1', state: 'bound' })
    ]

    const rows = await rowsFrom(daemon)
    const row = rows.find((one) => one.ip === '10.0.0.11')

    expect(row?.wan).toBe('wan1')
    expect(row?.bindingStatus).toBe('bound')

    // No instance, because none of this was an instance's decision - and a row
    // that named one would send somebody to a page that cannot change it.
    expect(row?.instanceId ?? '').toBe('')
  })

  it('and names the instance that seated it when one did', async () => {
    const daemon = fakeWanbind()
    daemon.state.configured = [instanceConfig({ id: 'bmi_aaa001', lan: 'lan' })]
    daemon.state.instances = [instanceState({ id: 'bmi_aaa001' })]
    daemon.state.assignments = [
      assignment({ instance: 'bmi_aaa001', mac: 'aa:bb:cc:dd:ee:01', ip: '10.0.0.11', wan: 'wan1' })
    ]

    const rows = await rowsFrom(daemon)
    const row = rows.find((one) => one.ip === '10.0.0.11')

    expect(row?.wan).toBe('wan1')
    expect(row?.bindingStatus).toBe('bound')
    expect(row?.instanceId).toBe('bmi_aaa001')
  })

  it('and says a client on a running instance is waiting rather than unmanaged', async () => {
    const daemon = fakeWanbind()
    daemon.state.configured = [instanceConfig({ id: 'bmi_aaa001', lan: 'lan' })]
    daemon.state.instances = [instanceState({ id: 'bmi_aaa001' })]

    const rows = await rowsFrom(daemon)
    const row = rows.find((one) => one.ip === '10.0.0.12')

    // Waiting is a state somebody can act on - there is an instance, it is
    // running, and this machine has not been given a WAN yet. Unmanaged means
    // nothing is even trying, which is a different page and a different button.
    expect(row?.bindingStatus).toBe('waiting')
  })

  it('falls back to the lease\'s own wan when the binder has not answered', async () => {
    // The client is built but never ticked, so `manager.answered()` reads
    // false - the state a router is in for the few seconds between
    // activation and this module's first read of `bm.wanbind`. Before T83
    // the fallback here was a window of `ip rule` priorities this module read
    // off its own shell sweep; the router's own join on the lease
    // (`bm.agent devices` `wan`) is what is left to fall back to.
    const client = wanbindClient({ daemon: fakeWanbind() })
    const config = new ConfigStore(client.harness.ctx)
    const store = new HostStore(client.harness.ctx, () => config.effectiveRules())
    const model: RouterModel = {
      ...MODEL,
      leases: [
        { mac: 'aa:bb:cc:dd:ee:03', ip: '10.0.0.13', host: 'printer', expires: 0, wan: 'wan1' }
      ]
    }
    const queries = new Queries(() => model, store, {
      answered: () => client.manager.answered(),
      deviceView: () => client.manager.deviceView(),
      heldKeys: () => client.manager.heldKeys(),
      instanceLans: () => client.manager.instanceLans()
    })

    const [row] = queries.deviceRows()

    // `wan1` is up with a live address in `MODEL`, so the router's own join
    // is enough to read this device as bound, the same as the daemon would
    // answer it - before the daemon has ever been asked.
    expect(row?.wan).toBe('wan1')
    expect(row?.bindingStatus).toBe('bound')
    store.dispose()
    client.dispose()
  })
})
