import type { FieldSpec } from '../../components/FieldsFromArgs'
import { t } from '../../i18n/t'

/**
 * Each number's bounds as the daemon checks them before it arms anything
 * (`bm/wanbind/ctl/settings.uc` `refusalOf`: MIN_INTERVAL 5, MAX_INTERVAL
 * 3600, MAX_GRACE 86400, MAX_TABLE 65535, MAX_PREF 0x7fffffff). Only whether
 * each is a whole number in its range is asked here; how the bands sit
 * against each other is the daemon's arithmetic, and its refusal - which
 * costs nothing, it comes before the guard - is shown under the field it
 * names.
 */
export const BOUNDS: Readonly<Record<string, readonly [number, number]>> = {
  interval: [5, 3600],
  wan_warn_uptime: [0, 86400],
  wan_error_grace: [0, 86400],
  release_grace: [0, 86400],
  direct_pref_base: [1, 2147483647],
  rule_pref_base: [1, 2147483647],
  catch_all_pref_base: [1, 2147483647],
  local_pref_base: [1, 2147483647],
  catch_all_table: [1, 65535],
  wan_table_base: [1, 65535]
}

export const SWITCHES = ['enabled', 'lan_local'] as const
export const TIMERS = ['interval', 'wan_warn_uptime', 'wan_error_grace', 'release_grace'] as const
export const NUMBERING = ['direct_pref_base', 'rule_pref_base', 'catch_all_pref_base', 'catch_all_table', 'wan_table_base', 'local_pref_base'] as const

/** Every key the form writes - `settings_set`'s arguments but `guard`. */
export const KEYS: readonly string[] = [...SWITCHES, ...TIMERS, ...NUMBERING]

/** Built at render, in the page's language - a `t()` at module load would stay English. */
export function settingsFields(): Record<string, FieldSpec> {
  return {
    enabled: {
      label: t('Hand out WANs to clients'),
      help: t('Off stops every instance and takes their rules off the router first. Bindings placed by hand are not an instance and stay in force.')
    },
    lan_local: {
      label: t('Keep LAN traffic local'),
      help: t('On by default. One rule per LAN - “to <LAN subnet> lookup main” - read before every binding rule, so a bound device still reaches the devices beside it. Off, a binding sends every packet from that address out of its WAN, the ones for its own LAN included.')
    },
    interval: { label: t('Pass interval (seconds)'), help: t('5 to 3600. How often the router re-reads its leases and its rules; a lease arriving is acted on at once whatever this says.') },
    wan_warn_uptime: { label: t('WAN settle time (seconds)'), help: t('0 to 86400. How long a WAN has to have been up before a client is handed to it.') },
    wan_error_grace: { label: t('Failure grace (seconds)'), help: t('0 to 86400. How long a WAN has to have been failing before its clients are moved off it.') },
    release_grace: { label: t('Lease grace (seconds)'), help: t('0 to 86400. How long a client keeps its WAN after its lease disappears.') },
    direct_pref_base: {
      label: t('Binding priority base'),
      help: t('Where hand-placed bindings are numbered from - a band of 1,000, below every instance, so the kernel reads them first.')
    },
    rule_pref_base: { label: t('Client priority base'), help: t('Where the first instance’s client rules start.') },
    catch_all_pref_base: {
      label: t('Catch-all priority base'),
      help: t('Where the first instance’s fail-closed rule sits: at least 64 above the client base, and that gap is the most clients one instance can seat.')
    },
    catch_all_table: { label: t('Catch-all table'), help: t('The first instance’s “unreachable default” table - never 254 or 255, the router’s own main and local tables.') },
    wan_table_base: {
      label: t('WAN table base'),
      help: t('Where routing tables are handed out from, a thousand of them, for WANs that have none. It must not meet a PPPoE pool’s table window.')
    },
    local_pref_base: {
      label: t('LAN-local priority base'),
      help: t('18000 by default. The band is 64 wide and has to end below the binding priority base.')
    }
  }
}

/**
 * The field a refusal from the daemon is about: every sentence
 * `settings_set` refuses with names its key first ("interval 3 is outside
 * 5-3600"), except the one about the gap between the client and catch-all
 * bases, which opens with how few priorities there are. Null when the
 * sentence names none - it is then said under the form.
 */
export function fieldOfRefusal(sentence: string): string | null {
  const first = /^([a-z_]+) /.exec(sentence)?.[1]
  if (first && KEYS.includes(first)) return first
  if (sentence.startsWith('only ') && sentence.includes('catch_all_pref_base')) return 'catch_all_pref_base'
  return null
}
