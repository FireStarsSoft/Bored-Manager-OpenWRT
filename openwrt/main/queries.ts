import { statusBadges } from './badges'
import type { HostStore } from './store'
import type { IfaceState, Lease, RouterModel } from './types'
import { ifaceIndex, sameSubnet } from './util'
import { AGENT_OBJECT, uiPage, type AgentDeps } from './agent'
import type { AgentRecords } from './agent/contract'

function ifaceStatus(iface: IfaceState): string {
  if (iface.up && iface.ipv4) return 'up'
  if (iface.errorCode) return 'error'
  if (iface.pending) return 'dialing'
  return 'stopped'
}

function expiryLabel(lease: Lease, nowSec: number): string {
  if (lease.expires === 0) return 'never'
  // The router's clock is not ours to subtract from; see Lease.expiresUnknown.
  if (lease.expiresUnknown) return 'unknown'
  const expires = lease.expires
  const remaining = expires - nowSec
  if (remaining <= 0) return 'expired'
  if (remaining < 60) return `${remaining}s`
  if (remaining < 3_600) return `${Math.ceil(remaining / 60)}m`
  return `${Math.ceil(remaining / 3_600)}h`
}

/**
 * The same expiry as an absolute time the renderer can print in the viewer's
 * own locale - 0 whenever there is no such moment to print. That covers both a
 * static lease, which never expires, and one whose expiry could not be rebased
 * onto our clock; `expires` still carries the word for those two cases.
 */
function expiresAt(lease: Lease): number {
  if (lease.expires === 0 || lease.expiresUnknown) return 0
  return lease.expires * 1_000
}

/**
 * What the binding half is asked, for the one table that is about devices
 * rather than about bindings.
 *
 * Declared here rather than imported so this file does not depend on
 * `wanbind/`: the dashboard's device table is the router's lease list with a
 * column saying where each machine goes out, and where it goes out is the one
 * thing only the daemon knows.
 */
export interface DeviceBindingReader {
  /** Whether the daemon has answered at all. */
  answered(): boolean
  /** Address -> the WAN it leaves by, and whose decision that was. */
  deviceView(): Map<string, { wan: string; instanceId: string; instanceName: string }>
  /** Addresses an instance is holding out of its pool by hand. */
  heldKeys(): Set<string>
  /** LAN -> the instance serving it, and whether it is running. */
  instanceLans(): Map<string, { id: string; running: boolean }>
}

/** Builders for potentially-thousands-row invoke tables; every source is RAM. */
export class Queries {
  constructor(
    private model: () => RouterModel | null,
    private store: HostStore,
    private binding: DeviceBindingReader,
    private deps?: AgentDeps
  ) {}

  async devicePage(query: unknown) {
    if (!this.deps) throw new Error('Router connection is unavailable')
    const { page } = await uiPage<AgentRecords.DeviceRow>(this.deps, AGENT_OBJECT, 'devices', 'devices', {}, query, { bindingStatus: 'state' })
    const at = Date.now(), now = at / 1_000, clock = this.deps.capability().clock
    const lans = this.binding.instanceLans(), seats = this.binding.deviceView(), held = this.binding.heldKeys()
    const ifaces = [...(this.model()?.ifaces ?? [])].filter(iface => iface.name !== 'loopback' && iface.ipv4)
      .sort((a, b) => Number(lans.has(b.name)) - Number(lans.has(a.name)) || (b.ipv4?.mask ?? 0) - (a.ipv4?.mask ?? 0))
    return { ...page, rows: page.rows.map(row => {
      const lan = row.lan || ifaces.find(iface => iface.ipv4 && sameSubnet(iface.ipv4.addr, row.ip, iface.ipv4.mask))?.name || ''
      const instance = lans.get(lan)
      const state = (row.state === 'bound' && row.wanStatus ? row.wanStatus : row.state) || (held.has(row.ip) ? 'held' : instance?.running ? 'waiting' : 'unmanaged')
      const lease: Lease = { ...row, expires: row.expires === 0 ? 0 : clock ? now + row.expires - (clock.routerSec + (at - clock.at) / 1_000) : row.expires,
        expiresUnknown: row.expires !== 0 && !clock }
      return { host: row.host, mac: row.mac, ip: row.ip, lan, wan: row.wan, bindingStatus: state,
        bindingBadges: statusBadges(state), expires: expiryLabel(lease, now), expiresAt: expiresAt(lease),
        instanceId: row.instance || seats.get(row.ip)?.instanceId || instance?.id || '' }
    }) }
  }

  deviceRows(): Array<Record<string, unknown>> {
    const model = this.model()
    if (!model) return []
    const data = this.store.read()
    const byName = ifaceIndex(model)

    // From the daemon, not from this module's own document.
    //
    // The instances live on the router now, so `data.instances` is empty on
    // every 3.4.0 machine - and with it empty this table drew every client on
    // the LAN as unmanaged, whichever WAN it was actually leaving by, because
    // the only other source was a rule window that excludes the one-to-one
    // band entirely. T83 removed that window along with the shell sweep it
    // was read from; the fallback for a router whose binder has not answered
    // yet is the lease's own `wan` below - the router's own join.
    const answered = this.binding.answered()
    const seats = answered ? this.binding.deviceView() : new Map()
    const held = answered ? this.binding.heldKeys() : new Set<string>()
    const lans = answered ? this.binding.instanceLans() : new Map()
    const configuredLans = new Set(
      answered ? [...lans.keys()] : data.instances.map((instance) => instance.lan)
    )
    const lanIfaces = model.ifaces
      .filter(
        (iface) =>
          iface.ipv4 &&
          iface.name !== 'loopback' &&
          (configuredLans.has(iface.name) || iface.proto === 'static')
      )
      .sort(
        (a, b) =>
          Number(configuredLans.has(b.name)) - Number(configuredLans.has(a.name)) ||
          (b.ipv4?.mask ?? 0) - (a.ipv4?.mask ?? 0)
      )
    const nowSec = Math.floor(Date.now() / 1_000)
    return model.leases.map((lease) => {
      const lan =
        lanIfaces.find(
          (iface) =>
            iface.ipv4 != null &&
            sameSubnet(iface.ipv4.addr, lease.ip, iface.ipv4.mask)
        )?.name ?? ''
      const instance = answered
        ? lans.get(lan)
        : data.instances.find((entry) => entry.lan === lan)

      // The daemon's answer where there is one, and the router's own join
      // (`bm.agent devices` `wan`, carried on the lease) only as a fallback
      // for a router whose binder has not answered yet.
      const seat = seats.get(lease.ip)
      const wan = seat?.wan ?? lease.wan ?? ''
      const wanIface = wan ? byName.get(wan) : undefined
      const status = wan
        ? !wanIface || ifaceStatus(wanIface) !== 'up'
          ? 'wan-error'
          : 'bound'
        : held.has(lease.ip)
          ? 'held'
          : instance?.running
            ? 'waiting'
            : 'unmanaged'
      return {
        host: lease.host,
        mac: lease.mac,
        ip: lease.ip,
        lan,
        expires: expiryLabel(lease, nowSec),
        expiresAt: expiresAt(lease),
        wan,
        bindingStatus: status,
        bindingBadges: statusBadges(status),
        // Carried so the table can offer Reassign/Unassign on the row itself:
        // both take the instance the device belongs to, and until now the only
        // way to reach them was to find that instance on the Connection page.
        instanceId: instance?.id ?? ''
      }
    })
  }
}
