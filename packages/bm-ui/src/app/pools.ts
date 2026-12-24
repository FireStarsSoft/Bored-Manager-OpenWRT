import type { InfoReply as PppoeInfo } from '@contract/bm-pppoe.replies.gen'
import type { PoolInfoEntry, PoolLegacyEntry } from '@contract/bm-pppoe.records.gen'

import { t } from '../i18n/t'

/**
 * The pool daemon's `info`, read for the pages through ONE door. It carries
 * account names (the contract's CREDENTIAL note: `pools[].username` for a
 * shared-account pool, `memberList[].username` with `members:true`), and the
 * PPPoE pages never draw one (design T78: a pool's credentials never reach the
 * page's DOM). So nothing below hands a page a username: `Pool` has no such
 * field, and a member is its VLAN.
 */
export type Pool = {
  id: string
  label: string
  mode: 'multi' | 'single'
  carrierMode: 'vlan' | 'direct'
  carrier: string
  members: number
  up: number
  dialing: number
  error: number
  stopped: number
  down: number
  unwritten: number
  rxBps: number
  txBps: number
  /** Whether the router holds a password for it - a fact, never the password. */
  hasPassword: boolean
  /** Everything `pool_set` can change but the credentials, for the editor to start from. */
  spec: Record<string, unknown>
}

/** The keys of a pool record that are credentials: never copied into anything a page draws. */
export const CREDENTIAL_KEYS: readonly string[] = ['username', 'password']

/** The keys of `PoolInfoEntry` that are counts and rates, not settings. */
const TALLY_KEYS = new Set(['memberList', 'members', 'up', 'dialing', 'down', 'error', 'stopped', 'unwritten', 'createdAt', 'rate', 'created', 'hasPassword'])

export function poolOf(entry: PoolInfoEntry): Pool {
  const spec: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(entry)) {
    if (CREDENTIAL_KEYS.includes(key) || TALLY_KEYS.has(key)) continue
    spec[key] = value
  }
  return {
    id: entry.id,
    label: entry.label || entry.id,
    mode: entry.mode === 'single' ? 'single' : 'multi',
    carrierMode: entry.carrier_mode === 'direct' ? 'direct' : 'vlan',
    carrier: entry.carrier,
    members: entry.members ?? 0,
    up: entry.up ?? 0,
    dialing: entry.dialing ?? 0,
    error: entry.error ?? 0,
    stopped: entry.stopped ?? 0,
    down: entry.down ?? 0,
    unwritten: entry.unwritten ?? 0,
    rxBps: entry.rate?.rxBps ?? 0,
    txBps: entry.rate?.txBps ?? 0,
    hasPassword: entry.hasPassword === true,
    spec
  }
}

export function poolsOf(reply: PppoeInfo | null | undefined): Pool[] {
  return Array.isArray(reply?.pools) ? reply.pools.map(poolOf) : []
}

export function legacyOf(reply: PppoeInfo | null | undefined): PoolLegacyEntry[] {
  return Array.isArray(reply?.legacy) ? reply.legacy : []
}

/** The VLANs of a pool's members, and nothing else of them - `memberList` carries account names. */
export function vlansOf(entry: PoolInfoEntry | undefined): number[] {
  return (entry?.memberList ?? []).map((one) => one.vlan).filter((vlan) => Number.isInteger(vlan)).sort((a, b) => a - b)
}

/** `[101, 102, 103, 200]` as `101-103,200` - how the retired page wrote a VLAN list back. */
export function compressVlans(vlans: readonly number[]): string {
  const out: string[] = []
  let start = -1
  let last = -1
  for (const vlan of [...vlans].sort((a, b) => a - b)) {
    if (vlan === last + 1 && start >= 0) {
      last = vlan
      continue
    }
    if (start >= 0) out.push(start === last ? String(start) : `${start}-${last}`)
    start = vlan
    last = vlan
  }
  if (start >= 0) out.push(start === last ? String(start) : `${start}-${last}`)
  return out.join(',')
}

export type MemberRow = { vlan: number; user: string; pass: string }

/**
 * The members box, read the way the retired page read it: a line of VLANs and
 * ranges (`101-150,200`), or a line of `VLAN, account, password` separated by
 * a comma, tab, semicolon, pipe or spaces; `#` starts a comment. A VLAN with
 * no account keeps the one the router holds - on an edit that is how a member
 * is kept without anybody retyping a password.
 */
export function parseMembers(text: string, direct: boolean): { rows: MemberRow[]; errors: string[] } {
  const rows: MemberRow[] = []
  const errors: string[] = []
  const seen = new Set<number>()
  const low = direct ? 1 : 0
  const add = (vlan: number, user: string, pass: string, where: string) => {
    if (!Number.isInteger(vlan) || vlan < low || vlan > 4094) errors.push(t('%s: %s is outside %d-4094', where, String(vlan), low))
    else if (seen.has(vlan)) errors.push(t('%s: VLAN %d appears twice', where, vlan))
    else {
      seen.add(vlan)
      rows.push({ vlan, user, pass })
    }
  }
  text.split(/\r?\n/).forEach((raw, index) => {
    const where = t('line %d', index + 1)
    const line = raw.replace(/#.*$/, '').trim()
    if (!line) return
    const words = line.split(/[\s,;|\t]+/).filter(Boolean)
    if (words.length === 3 && /^\d+$/.test(words[0]) && !/^\d+(-\d+)?$/.test(words[1])) {
      add(Number(words[0]), words[1], words[2], where)
      return
    }
    for (const word of words) {
      const range = /^(\d+)-(\d+)$/.exec(word)
      if (range) {
        const from = Number(range[1])
        const to = Number(range[2])
        if (to < from || to - from > 4094) errors.push(t('%s: %s is not a range', where, word))
        else for (let vlan = from; vlan <= to; vlan++) add(vlan, '', '', where)
      } else if (/^\d+$/.test(word)) add(Number(word), '', '', where)
      else errors.push(t('%s: expected VLANs, or VLAN, account and password', where))
    }
  })
  return { rows: rows.sort((a, b) => a.vlan - b.vlan), errors }
}
