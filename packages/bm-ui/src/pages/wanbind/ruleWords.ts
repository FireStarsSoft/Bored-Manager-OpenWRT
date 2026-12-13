import type { OwnerCount, Rule, RuleOwner, Table } from '@contract/bm-wanbind.records.gen'

import type { SeriesColour } from '../../components/charts/Chart'
import type { Tone } from '../../components/Status'
import { t } from '../../i18n/t'
import { label } from '../../i18n/vocab.gen'

/**
 * The tone each owner is drawn in - the retired page's `OWNERS` classes,
 * kept: this package's own rules are fine, the catch-all and a hold are
 * working around something, netifd's, the kernel's and the LAN-local escapes
 * are the router doing its job, and a rule nobody here wrote is the one worth
 * a look.
 */
const OWNER_TONE: Readonly<Record<RuleOwner, Tone>> = {
  manual: 'ok',
  client: 'ok',
  'catch-all': 'busy',
  hold: 'busy',
  netifd: 'idle',
  local: 'idle',
  kernel: 'idle',
  foreign: 'bad'
}

export function ownerTone(owner: string): Tone {
  return (OWNER_TONE as Readonly<Record<string, Tone>>)[owner] ?? 'idle'
}

export function ownerText(owner: string): string {
  return label('ruleOwner', owner)
}

/**
 * The owners this package writes (the module's `MANAGED_OWNERS`, the retired
 * page's `OURS`): a hold is a stranger's rule with a clue attached and is not
 * one of them, netifd's is the router routing itself.
 */
export const OURS: readonly RuleOwner[] = ['manual', 'client', 'catch-all', 'local']

/** What `flush` takes off with no instance named (`ctl/flush.uc` `TAKEN`, and every catch-all): this package's own, and the holds. */
export const FLUSHED: readonly RuleOwner[] = [...OURS, 'hold']

/**
 * The two charts' colours, one meaning each: this package's rules in the
 * bindings blue, somebody else's in the orange, the router's own (netifd, the
 * kernel) in the neutral purple. Not the rules token for this package's: in
 * the light theme `--metric-disk` and `--warning` are the same brown, and a
 * band bar drawn in both said nothing.
 */
export const OURS_COLOUR: SeriesColour = 'cpu'
export const OTHERS_COLOUR: SeriesColour = 'upload'
const ROUTER_COLOUR: SeriesColour = 'chart-2'

/** The bar colour of each owner in the rules-by-owner list. */
export function ownerColour(owner: string): SeriesColour {
  if ((OURS as readonly string[]).includes(owner)) return OURS_COLOUR
  if (owner === 'foreign' || owner === 'hold') return OTHERS_COLOUR
  return ROUTER_COLOUR
}

/** `owners` as a count per owner - 0 for an owner the reply did not name. */
export function ownerCount(owners: readonly OwnerCount[] | null | undefined, wanted: readonly string[]): number {
  let sum = 0
  for (const one of owners ?? []) if (wanted.includes(one.owner)) sum += one.rules
  return sum
}

/** What a rule matches, as `ip rule` would print its selector - or netifd's three as one row. */
export function matchText(row: Rule): string {
  if (row.selector) return row.selector
  if (row.cidr) return `from ${row.cidr}`
  if (row.dst) return `to ${row.dst}`
  return 'from all'
}

/**
 * The table a rule hands a packet to, or the plain fact that it hands it to
 * none: `action` is an FR_ACT constant and printing it put a bare "6" in the
 * column (the retired page's `ruleTableCell`).
 */
export function ruleTableText(row: Rule): string {
  return row.table > 0 ? String(row.table) : t('looks up no table')
}

/** Who a rule is for: the binding or client it carries, and the instance. */
export function ruleWhose(row: Rule): string {
  if (!row.id) return ''
  return row.instance && row.instance !== row.id ? `${row.id} (${row.instance})` : row.id
}

/** A routing table's role in words; empty is the daemon saying it could not tell, which is a real answer. */
export function roleText(role: string): string {
  return role ? label('tableRole', role) : '-'
}

/**
 * What a routing table does with a packet handed to it - three different
 * things rather than degrees of one (the retired page's `tableDefault`).
 */
export function tableDefault(one: Table): { tone: Tone; text: string } {
  if (one.unreachable) return { tone: 'busy', text: t('unreachable default - a client landing here is blocked') }
  if (one.hasDefault) {
    if (one.gateway && one.device) return { tone: 'ok', text: t('via %s on %s', one.gateway, one.device) }
    if (one.device) return { tone: 'ok', text: t('out of %s, with the link itself as the next hop', one.device) }
    return { tone: 'ok', text: t('a default route, on a device the router did not name') }
  }
  return { tone: 'idle', text: t('no default route - a lookup here finds nothing and carries on down the rule list') }
}
