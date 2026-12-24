/**
 * The three dropdowns on the binding forms, filled by the router.
 *
 * This is what `openwrt-carrier-options` used to be, and the difference is the
 * whole of 3.4.0. That file handed a `RouterModel` and a store document to a
 * pure function and checked which device names came back: the module read a
 * `ubus network.interface dump` it had fetched over SSH, decided for itself
 * which interfaces were LANs and which were ways out, and offered the answer.
 *
 * It cannot do that any more, and should never have: the router is the half
 * that knows. So the lists come from `wans` and `layout`, and what this module
 * does with them is *order* them - likeliest first, with the daemon's own
 * evidence in the label - rather than decide which ones a person is allowed to
 * see. That distinction is most of what is asserted below: a LAN offered as a
 * WAN port sits last with the reason attached, and is not silently missing,
 * because a router this module has misread is a router somebody still has to be
 * able to drive.
 */
import { describe, expect, it } from 'vitest'
import type { WanbindVerdict } from '../../openwrt/main/agent'
import { fakeWanbind, poolWan, wan, wanbindClient } from '../helpers/wanbind'

function verdict(over: Partial<WanbindVerdict> = {}): WanbindVerdict {
  return {
    name: 'lan',
    role: 'lan',
    cidr: '192.0.2.0/24',
    device: 'eth1',
    zone: 'lan',
    zoneMasquerades: false,
    lanEvidence: ['it hands out DHCP leases'],
    uplinkEvidence: [],
    ...over
  }
}

describe('the binding form dropdowns', () => {
  it('puts the ways out of the router first and its own LANs last', async () => {
    const client = wanbindClient({
      daemon: fakeWanbind({
        wans: [
          wan({ name: 'lan', role: 'lan', device: 'eth1', up: true }),
          wan({ name: 'WAN0', role: 'uplink', device: 'eth2', table: 10000, up: true })
        ]
      })
    })

    const ports = await client.manager.options('wan-ports')

    expect(ports.map((one) => one.value)).toEqual(['WAN0', 'lan'])
    client.dispose()
  })

  it('says of the LAN why it is last, rather than leaving it out', async () => {
    // Leaving it out is the tempting version and the wrong one. If the router
    // has misread an interface - a second modem behind a switch reads as a LAN
    // on plenty of real boxes - then a list that hides it is a list somebody
    // cannot use to fix anything, and nothing on screen says why.
    const client = wanbindClient({
      daemon: fakeWanbind({
        wans: [
          wan({
            name: 'lan',
            role: 'lan',
            device: 'eth1',
            up: true,
            evidence: ['it hands out DHCP leases on 192.0.2.0/24']
          })
        ]
      })
    })

    const [only] = await client.manager.options('wan-ports')

    expect(only.value).toBe('lan')
    expect(only.label).toMatch(/DHCP leases/)
    client.dispose()
  })

  it('reads the LAN list off layout, LANs first', async () => {
    const daemon = fakeWanbind()
    daemon.on('layout', () => ({
      ok: true,
      stated: true,
      interfaces: [
        verdict({ name: 'WAN0', role: 'uplink', device: 'eth2', cidr: '192.168.1.0/24', zone: 'wan' }),
        verdict({ name: 'lan', role: 'lan', device: 'eth1' }),
        verdict({ name: 'LAN_WIRED', role: 'lan', device: 'eth0', cidr: '198.51.100.0/24' })
      ]
    }))

    const client = wanbindClient({ daemon })
    const lans = await client.manager.options('lan-ifaces')

    expect(lans.map((one) => one.value)).toEqual(['lan', 'LAN_WIRED', 'WAN0'])
    expect(lans[0].label).toContain('192.0.2.0/24')
    client.dispose()
  })

  it('tells one session of a pool from the next, and says which are taken', async () => {
    // Thirty-two sessions of one pool, named by a prefix and a VLAN, differing
    // in nothing else a picker showed - so the list was thirty-two
    // indistinguishable lines and the number that decides where the traffic
    // goes was not among them. Two of them already carry a binding, which the
    // picker could not say either: `instance` and `holders` were built from
    // binding instances alone.
    const sessions = Array.from({ length: 32 }, (_, i) =>
      poolWan({
        name: `f0${i + 1}`,
        device: `eth4m${i + 1}`,
        l3Device: `pppoe-f0${i + 1}`,
        table: 10_001 + i,
        ipv4: { addr: `100.64.1.${3 + i}`, mask: 32 },
        ...(i === 1
          ? {
              bindings: [
                {
                  id: 'bmdir_till',
                  name: 'Till',
                  label: '198.51.100.10',
                  enabled: true,
                  usable: true,
                  state: 'bound'
                }
              ],
              state: 'bound' as const
            }
          : {})
      })
    )

    const daemon = fakeWanbind()
    daemon.on('wans', () => ({
      ok: true,
      reason: null,
      wans: [wan({ name: 'WAN0', table: 9_000 }), ...sessions],
      carriers: []
    }))

    const client = wanbindClient({ daemon })
    const ports = await client.manager.options('wan-ports')

    const labels = new Map(ports.map((one) => [one.value, one.label]))
    expect(labels.get('f01')).toContain('table 10001')
    expect(labels.get('f01')).toContain('pool f0')
    expect(labels.get('f02')).toContain('table 10002')
    // Every line names its own table, which is the whole complaint: thirty-two
    // sessions that differed in nothing a picker showed.
    //
    // Not the size of the label set - that assertion cannot fail. The name
    // leads the label and the names differ, so the set was already thirty-three
    // strings before this release and would still be thirty-three with the
    // table and the pool taken back out.
    for (const [i, session] of sessions.entries()) {
      expect(labels.get(session.name)).toContain(`table ${10_001 + i}`)
    }

    // The one already carrying a binding says so, and sinks below the free
    // sessions - not hidden, because two addresses may share a line on purpose.
    expect(labels.get('f02')).toContain('carries Till')
    expect(labels.get('f02')).toContain('(bound)')
    const order = ports.map((one) => one.value)
    expect(order.indexOf('f02')).toBeGreaterThan(order.indexOf('f03'))

    client.dispose()
  })

  it('offers a one-to-one binding the same LANs, and letting the router decide first', async () => {
    // The empty option is the answer almost everybody wants and the one the
    // daemon acts on: no `lan` means the router places the address on whichever
    // of its own LANs carries the subnet. It is first because a select opens on
    // its first option, and its label carries the explanation because the page
    // spec refuses `help` on a field.
    const daemon = fakeWanbind()
    daemon.on('layout', () => ({
      ok: true,
      stated: true,
      interfaces: [
        verdict({ name: 'lan', role: 'lan', device: 'eth1' }),
        verdict({ name: 'LAN_WIRED', role: 'lan', device: 'eth0', cidr: '198.51.100.0/24' })
      ]
    }))

    const client = wanbindClient({ daemon })
    const lans = await client.manager.options('binding-lans')

    expect(lans.map((one) => one.value)).toEqual(['', 'lan', 'LAN_WIRED'])
    expect(lans[0].label).toBe('Let the router work it out')
    client.dispose()
  })

  it('still offers it on a router that would not answer about its interfaces', async () => {
    // An empty dropdown with no option at all is a form somebody cannot submit.
    // Leaving the LAN to the router is always available, because the router is
    // the thing that decides it.
    const daemon = fakeWanbind()
    daemon.on('layout', () => ({ ok: false, reason: 'no', interfaces: [], stated: false }))

    const client = wanbindClient({ daemon })
    const lans = await client.manager.options('binding-lans')

    expect(lans).toHaveLength(1)
    expect(lans[0].value).toBe('')
    client.dispose()
  })

  it('offers one carrier per device, whatever is riding on it', async () => {
    // The reason this list exists at all. A pool is chosen by the device its
    // WANs share, so thirty-two PPPoE sessions over eth1 are one choice and not
    // thirty-two - and a dropdown that listed them one by one would be asking
    // somebody to pick a session when the question is which port.
    const daemon = fakeWanbind()
    daemon.on('wans', () => ({
      ok: true,
      wans: [],
      carriers: [
        { device: 'eth1', up: true, wans: ['pd00001', 'pd00002', 'pd00003', 'pd00004'] },
        { device: 'eth2', up: false, wans: ['WAN0'] }
      ]
    }))

    const client = wanbindClient({ daemon })
    const carriers = await client.manager.options('binding-carriers')

    expect(carriers.map((one) => one.value)).toEqual(['eth1', 'eth2'])
    expect(carriers[0].label).toMatch(/4 interfaces/)
    expect(carriers[0].label).toMatch(/and 1 more/)
    expect(carriers[1].label).toMatch(/\(down\)/)
    client.dispose()
  })

  it('offers nothing at all when the router will not answer', async () => {
    // Not a shorter list: no list. Everything this module could put here would
    // be invented, and a form filled from an invention is a create the daemon
    // refuses after somebody has typed the rest of it.
    const daemon = fakeWanbind()
    daemon.on('wans', () => ({ code: 1, stdout: '', stderr: 'Command failed: Not found' }))
    daemon.on('layout', () => ({ code: 1, stdout: '', stderr: 'Command failed: Not found' }))

    const client = wanbindClient({ daemon })

    expect(await client.manager.options('wan-ports')).toEqual([])
    expect(await client.manager.options('binding-carriers')).toEqual([])
    expect(await client.manager.options('lan-ifaces')).toEqual([])
    client.dispose()
  })

  it('offers nothing for a list it has never heard of', async () => {
    const client = wanbindClient()

    expect(await client.manager.options('something-else')).toEqual([])
    expect(await client.manager.options(undefined)).toEqual([])
    client.dispose()
  })
})
