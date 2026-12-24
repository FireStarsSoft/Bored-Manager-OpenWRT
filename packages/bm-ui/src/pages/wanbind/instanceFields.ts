import type { FieldSpec } from '../../components/FieldsFromArgs'
import { t } from '../../i18n/t'

/** Drawn open; the rest of `instance_set`'s arguments sit under "Advanced". */
export const BASIC_KEYS: readonly string[] = ['id', 'name', 'enabled', 'lan', 'carrier', 'clients_per_wan', 'range_from', 'range_to', 'sticky', 'remap']

/** Never a field: `run()` adds the guard. */
export const NEVER: readonly string[] = ['guard']

/**
 * Each number's bounds, the daemon's own (`bm/wanbind/model/config_instances.uc`
 * and the retired page's `optionalNumber` calls): out of them the form says so
 * before the router is asked.
 */
export const BOUNDS: Readonly<Record<string, readonly [number, number]>> = {
  clients_per_wan: [0, 4096],
  rule_pref_base: [1, 2147483647],
  catch_all_pref: [1, 2147483647],
  catch_all_table: [1, 65535],
  wan_warn_uptime: [0, 86400],
  wan_error_grace: [0, 86400],
  release_grace: [0, 86400]
}

/** The numbers an empty box leaves to the router - absent from the spec, which is not zero. */
export const ROUTER_PICKS: readonly string[] = ['rule_pref_base', 'catch_all_pref', 'catch_all_table', 'wan_warn_uptime', 'wan_error_grace', 'release_grace']

/**
 * `instance_set`'s arguments in the page's words (the retired page's own,
 * kept). Built at render, in the page's language.
 */
export function instanceFields(editing: boolean): Record<string, FieldSpec> {
  const picks = t('the router picks')
  return {
    id: {
      label: t('Name'),
      help: editing
        ? t('The section name. It cannot be changed.')
        : t('Letters, digits and underscores, up to 32. This is the section name, and what every other surface calls this instance by.'),
      placeholder: 'home'
    },
    name: { label: t('Label'), help: t('Only for people; shown wherever the instance is.'), placeholder: t('optional') },
    enabled: { label: t('Running'), help: t('Off takes its rules off the router and keeps the section.') },
    lan: { label: t('LAN interface'), help: t('The interface whose clients are bound. Its subnet is read from the router.') },
    carrier: { label: t('Carrier device'), help: t('The device the WAN pool sits on. Every interface on it, or on a VLAN of it, is in the pool.') },
    clients_per_wan: {
      label: t('Clients per WAN'),
      help: t('1 gives every client a WAN of its own. A larger number is how many may share one. 0 is no limit, which is how everybody leaves by the same line when only one is up.'),
      placeholder: '1'
    },
    range_from: {
      label: t('Address range from'),
      help: t('Leave both ends empty to bind the whole LAN. A range lets a second instance take the rest of it.'),
      placeholder: t('whole LAN')
    },
    range_to: { label: t('Address range to'), help: t('Both ends or neither, both inside the LAN’s own subnet.'), placeholder: t('whole LAN') },
    sticky: { label: t('Remember each client’s WAN'), help: t('Give a client the same WAN back when it returns, if that WAN is free.') },
    remap: { label: t('Move a client off a failing WAN'), help: t('Off means it waits for its own WAN to come back.') },
    rule_pref_base: {
      label: t('Client rule priority'),
      help: t('Client rules are written from here upwards. The distance to the catch-all is also the most clients this instance can seat.'),
      placeholder: picks
    },
    catch_all_pref: { label: t('Catch-all priority'), help: t('Where the fail-closed rule sits. Nothing outside this range is ever touched.'), placeholder: picks },
    catch_all_table: {
      label: t('Catch-all table'),
      help: t('The routing table holding “unreachable default”. A client with no WAN lands here and is blocked, rather than leaking out of whichever WAN the router would have picked.'),
      placeholder: picks
    },
    wan_warn_uptime: {
      label: t('WAN settle time (seconds)'),
      help: t('Seconds a WAN has to have been up before it is handed to a client. Freshly dialled PPPoE sessions come up before they carry traffic.'),
      placeholder: '5'
    },
    wan_error_grace: { label: t('Failure grace (seconds)'), help: t('Seconds a WAN has to have been failing before a client is moved off it.'), placeholder: '20' },
    release_grace: {
      label: t('Lease grace (seconds)'),
      help: t('Seconds a client keeps its WAN after its lease disappears. Covers a reboot, a cable pulled for a minute, and dnsmasq restarting.'),
      placeholder: '120'
    },
    raise_dhcp_limits: {
      label: t('Raise dnsmasq lease limits'),
      help: t('Widen this LAN’s DHCP pool and lease limit if they are smaller than the pool of WANs. Off leaves /etc/config/dhcp exactly as it is.')
    }
  }
}
