/**
 * What a Fix row says it will do, and who does it.
 *
 * Both halves are on the row because a button that writes to somebody's router
 * has to be readable before it is pressed. "Set conntrack max to 262144 and
 * gc_thresh3 to 8192, pinned in /etc/sysctl.d/60-bm-scale.conf" is a sentence
 * somebody can decide about; "Fix" is not.
 *
 * The writer matters as much as the action, because different rows go through
 * different router-side daemons and those fail differently: `tune_set` through
 * the router's own bm-agent, a WAN Binding fix through bm-wanbind, a PPPoE fix
 * through bm-pppoe-pool. A `tune_set` fix used to be able to go out over SSH
 * instead, when the router's agent predated the call; that fallback is gone,
 * so every fix this table offers is the router's own doing now, and `writer`
 * says which daemon rather than which transport.
 */
import type { AgentCapability } from '../probe'
import type { TuneWanted } from '../agent'
import type { CapacityFixRow } from './types'

/** The agent's snake_case, translated to what `tuneSet` takes. */
export function translateTune(args: Record<string, string | number | boolean>): TuneWanted {
  const out: TuneWanted = {}

  if (typeof args.conntrack_max === 'number') out.conntrackMax = args.conntrack_max
  if (typeof args.gc_thresh1 === 'number') out.gcThresh1 = args.gc_thresh1
  if (typeof args.gc_thresh2 === 'number') out.gcThresh2 = args.gc_thresh2
  if (typeof args.gc_thresh3 === 'number') out.gcThresh3 = args.gc_thresh3
  if (args.flow_offload === true) out.flowOffload = true

  return out
}

function tuneAction(args: Record<string, string | number | boolean>): string {
  const parts: string[] = []

  if (typeof args.conntrack_max === 'number') parts.push(`conntrack max to ${args.conntrack_max}`)
  if (typeof args.gc_thresh1 === 'number') parts.push(`gc_thresh1 to ${args.gc_thresh1}`)
  if (typeof args.gc_thresh2 === 'number') parts.push(`gc_thresh2 to ${args.gc_thresh2}`)
  if (typeof args.gc_thresh3 === 'number') parts.push(`gc_thresh3 to ${args.gc_thresh3}`)

  const sysctls = parts.length
    ? `Set ${parts.join(', ')}, pinned in /etc/sysctl.d/60-bm-scale.conf so a reboot keeps them.`
    : ''

  // Both halves, when the fix carries both. Returning early on the offload
  // named one thing and wrote several - the row is the sentence somebody reads
  // before pressing a button that changes their router, and a fix that does
  // more than it says is the one kind of row this table must never produce.
  if (args.flow_offload !== true) return sysctls

  const offload =
    'Switch on fw4 software flow offload and reload the firewall, which briefly interrupts new connections. Established ones are re-evaluated once.'

  return sysctls ? `${offload} ${sysctls}` : offload
}

/** The row's two sentences, filled in from the kind and what this router has. */
export function describeFix(
  row: CapacityFixRow,
  // No branch here reads this any more: `tune_set` was the one kind whose
  // writer depended on it, and it no longer has a second writer to choose
  // between. Kept in the signature so `describeFixes` below still has one
  // capability to read per list rather than one per row kind, which is the
  // shape a caller building `CapacityFixRow[]` from one report expects.
  _capability: AgentCapability
): { action: string; writer: string } {
  if (row.kind === 'tune_set') {
    return {
      action: tuneAction(row.args),
      writer: "the router's own bm-agent (tune_set)"
    }
  }

  if (row.kind === 'wanbind_reconcile') {
    return {
      action:
        'Ask bm-wanbind for a full pass now: it re-reads its configuration, re-checks every rule against the kernel and puts back whatever is missing.',
      writer: 'bm-wanbind, on the router'
    }
  }

  if (row.kind === 'wanbind_settings_set') {
    if (typeof row.args.wan_table_base === 'number') {
      return {
        action: `Move the band bm-wanbind gives WAN routing tables out of to ${row.args.wan_table_base}, clear of every PPPoE pool's window. Tables already stamped keep their numbers; only the next WAN needing one is affected.`,
        writer: 'bm-wanbind, on the router'
      }
    }

    return {
      action:
        "Turn LAN-local rules back on, so a bound address still reaches this router's other networks instead of being sent out of its WAN addressed to a private network.",
      writer: 'bm-wanbind, on the router'
    }
  }

  if (row.kind === 'wanbind_instance_set') {
    const id = typeof row.args.id === 'string' ? row.args.id : 'the instance'

    return {
      action: `Raise dnsmasq's lease ceiling for ${id}'s LAN to the number of seats it can hand out. dnsmasq restarts, so clients renewing at that moment retry.`,
      writer: 'bm-wanbind, on the router'
    }
  }

  return {
    action:
      'Ask bm-pppoe-pool to re-read netifd, its counters and its firewall zones. A zone still naming its sessions one by one moves to one device pattern; the firewall reloads only if something changed.',
    writer: 'bm-pppoe-pool, on the router'
  }
}

/** The same, over a whole list. */
export function describeFixes(
  rows: CapacityFixRow[],
  capability: AgentCapability
): CapacityFixRow[] {
  return rows.map((row) => ({ ...row, ...describeFix(row, capability) }))
}
