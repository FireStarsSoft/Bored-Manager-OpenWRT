import type { Finding } from '../components/Findings'
import type { CapacityReply } from '@contract/bm-agent.replies.gen'

/**
 * `bm.agent capacity`, read through ONE function (the retired overview's
 * `readCapacity`): the daemon owns these names, and reading them in one place
 * makes a rename on the router one edit here rather than six places quietly
 * reading `undefined` and rendering a dash. Nothing here sizes anything - the
 * whole report is worked out on the router, and a second model in the browser
 * would be a second answer.
 */
type Capacity = CapacityReply

export type CapacityRow = Finding & { key: string; fix: { kind: string; args: Record<string, unknown> } | null }

export type CapacityView = {
  level: 'stable' | 'at-risk' | 'unstable' | 'unknown'
  reason: string
  sessions: number | null
  bindings: number | null
  ceilingSessions: number | null
  ceilingBindings: number | null
  limitedBy: string | null
  neededMemKb: number | null
  haveMemKb: number | null
  tierLabel: string
  tierNextAt: number | null
  /** What `Sized for this router` fills the Scaling form with, or null when the router worked out none. */
  needed: { conntrackMax: number; gcThresh1: number; gcThresh2: number; gcThresh3: number; memCapped: boolean } | null
  /** Errors first, then warnings, then the rest - one row per key. */
  rows: CapacityRow[]
  /** The installed packages' releases, as the router reads them - `packages.ui` since 2.7.0. */
  packages: Record<string, string | null>
}

const rec = (value: unknown): Record<string, unknown> => (value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {})
const num = (value: unknown): number | null => (typeof value === 'number' && Number.isFinite(value) ? value : null)
const str = (value: unknown): string => (typeof value === 'string' ? value : '')

const ORDER: Readonly<Record<string, number>> = { error: 0, warning: 1, info: 2, pass: 3 }

export function capacityOf(data: Capacity): CapacityView {
  const ceiling = rec(data.ceiling)
  const load = rec(rec(data.load).configured)
  const stability = rec(data.stability)
  const tiers = rec(rec(data.tiers).sessions)
  const needed = rec(data.needed)
  const level = str(stability.level)
  const seen = new Set<string>()
  const rows: CapacityRow[] = []
  for (const raw of [...(Array.isArray(data.requirements) ? data.requirements : []), ...(Array.isArray(data.issues) ? data.issues : [])]) {
    const row = rec(raw)
    const key = str(row.key)
    if (!key || seen.has(key)) continue
    seen.add(key)
    const fix = rec(row.fix)
    rows.push({
      key,
      level: str(row.level) || 'info',
      label: str(row.label),
      detail: str(row.detail),
      fix: str(fix.kind) ? { kind: str(fix.kind), args: rec(fix.args) } : null
    })
  }
  rows.sort((a, b) => (ORDER[String(a.level)] ?? 4) - (ORDER[String(b.level)] ?? 4))
  const packages: Record<string, string | null> = {}
  for (const [name, version] of Object.entries(rec(rec(data.software).packages))) packages[name] = typeof version === 'string' ? version : null
  const conntrackMax = num(needed.conntrackMax)
  return {
    level: level === 'stable' || level === 'at-risk' || level === 'unstable' ? level : 'unknown',
    reason: str(stability.reason),
    sessions: num(load.members),
    bindings: num(load.bindings),
    ceilingSessions: num(ceiling.sessions),
    ceilingBindings: num(ceiling.bindings),
    limitedBy: str(rec(ceiling.limitedBy).sessions) || null,
    neededMemKb: num(needed.memKb),
    haveMemKb: num(rec(data.hardware).memAvailableKb),
    tierLabel: str(tiers.label),
    tierNextAt: num(rec(tiers.next).at),
    needed:
      conntrackMax === null
        ? null
        : {
            conntrackMax,
            gcThresh1: num(needed.gcThresh1) ?? 0,
            gcThresh2: num(needed.gcThresh2) ?? 0,
            gcThresh3: num(needed.gcThresh3) ?? 0,
            memCapped: needed.conntrackMemCapped === true
          },
    rows,
    packages
  }
}

/** The bounds the agent's own `tune_set` allowlist holds each figure to (`bm/agent/view/ubus.uc`). */
export const TUNE_BOUNDS = {
  conntrack_max: [16384, 4194304],
  gc_thresh1: [128, 1048576],
  gc_thresh2: [128, 1048576],
  gc_thresh3: [128, 1048576]
} as const satisfies Record<string, readonly [number, number]>
