/**
 * Which of the fixes a capacity report offers this module will actually run.
 *
 * A reply is data, not instructions. The router works out what is wrong with
 * itself and names a way to put each thing right, and every one of those is a
 * write - to sysctl, to the firewall, to another daemon's configuration. So the
 * kind has to be one of five this module knows how to perform, and the arguments
 * have to be ones that kind is allowed to carry: a reply asking for
 * `enabled: false` under a settings fix would be asking this module to switch
 * the binding daemon off through a button labelled "fix".
 *
 * Split out of `normalize.ts` because it is the one part of reading a reply
 * that decides whether to *act* on it, and because that file had grown past
 * what one file may hold.
 */
import type { CapacityFixKind } from './types'

const FIX_KINDS: ReadonlySet<string> = new Set<CapacityFixKind>([
  'tune_set',
  'wanbind_reconcile',
  'wanbind_settings_set',
  'wanbind_instance_set',
  'pool_reconcile'
])

/** `bm.tune`'s own bounds, mirrored so a bad figure is refused before it travels. */
const TUNE_BOUNDS: Readonly<Record<string, { min: number; max: number }>> = {
  conntrack_max: { min: 16_384, max: 4_194_304 },
  gc_thresh1: { min: 128, max: 1_048_576 },
  gc_thresh2: { min: 128, max: 1_048_576 },
  gc_thresh3: { min: 128, max: 1_048_576 }
}

function text(value: unknown): string {
  return typeof value === 'string' ? value.trim() : ''
}

function figure(value: unknown): number | null {
  if (typeof value !== 'number' || !Number.isFinite(value)) return null
  return Math.trunc(value)
}

/** Whether a reply's `kind` is one of the five this module can perform. */
export function isFixKind(value: unknown): value is CapacityFixKind {
  return typeof value === 'string' && FIX_KINDS.has(value)
}

/**
 * Whether a fix's arguments are ones its kind is allowed to carry.
 *
 * The allowlist is per kind rather than per key, because the kinds are not
 * interchangeable: `wanbind_settings_set` may carry exactly one setting and
 * `wanbind_instance_set` may carry exactly one instance's raise. A reply that
 * asked for `enabled: false` under a settings fix would be asking this module
 * to switch the daemon off through a button labelled "fix".
 */
export function fixArgs(
  kind: CapacityFixKind,
  args: Record<string, unknown>,
  instances: ReadonlySet<string>
): Record<string, string | number | boolean> | null {
  if (kind === 'wanbind_reconcile' || kind === 'pool_reconcile') return {}

  if (kind === 'wanbind_settings_set') {
    if (Object.keys(args).length !== 1) return null

    // Exactly one setting, and only these two. A reply asking for `enabled:
    // false` under a settings fix would be asking this module to switch the
    // daemon off through a button labelled "fix".
    if (args.lan_local === true) return { lan_local: true }

    // The band bm-wanbind hands out WAN routing tables from. Offered when it
    // overlaps a PPPoE pool's window, which is two daemons writing routes into
    // one table - and bounded here as well as on the router, because a number
    // out of range would be refused by the daemon after the button had already
    // said it was doing something.
    if (args.wan_table_base !== undefined) {
      const base = figure(args.wan_table_base)
      if (base === null || base < 1_000 || base > 25_000) return null
      return { wan_table_base: base }
    }

    return null
  }

  if (kind === 'wanbind_instance_set') {
    const id = text(args.id)
    if (!id || args.raise_dhcp_limits !== true) return null
    if (Object.keys(args).length !== 2) return null
    // Named in this same report, or it is an instance this module cannot see -
    // and a button that writes to one it cannot see is a button nobody can
    // check before pressing.
    if (!instances.has(id)) return null
    return { id, raise_dhcp_limits: true }
  }

  const out: Record<string, string | number | boolean> = {}

  for (const [key, value] of Object.entries(args)) {
    if (key === 'flow_offload') {
      if (value !== true) return null
      out.flow_offload = true
      continue
    }

    const bounds = TUNE_BOUNDS[key]
    if (!bounds) return null

    const number = figure(value)
    if (number === null || number < bounds.min || number > bounds.max) return null
    out[key] = number
  }

  return Object.keys(out).length > 0 ? out : null
}
