import type { FieldSpec } from '../../components/FieldsFromArgs'
import { t } from '../../i18n/t'
import { label, type LabelledEnum } from '../../i18n/vocab.gen'

/** The settings a pool is first made with; the rest sit under "More settings". */
export const BASIC_KEYS: readonly string[] = ['id', 'mode', 'label', 'prefix', 'carrier', 'carrier_mode', 'mac_mode', 'username', 'password', 'members']

/** Never a field: `guard` is `run()`'s to add, and `source` names a file on the router a browser cannot place. */
export const NEVER: readonly string[] = ['guard', 'source']

/** Drawn beside Save rather than among the settings: it is about this write, not about the pool. */
export const WRITE_KEYS: readonly string[] = ['force']

const choice = (group: LabelledEnum, values: readonly string[]) => values.map((value) => ({ value, label: label(group, value) }))

/**
 * The words for every argument of `pool_set` and `pool_add` (design T78: the
 * editor is built from the contract's `ARGS`, never from a hand list - a key
 * this table has no words for still draws, under its wire name). What each
 * says is the retired page's help, kept.
 */
export function poolFields(editing: boolean): Record<string, FieldSpec> {
  return {
    id: { label: t('Pool name'), help: t('Letters, digits and _, starting with a letter. It names the pool on the router and cannot change once the pool exists.'), fixedOnEdit: true },
    force: {
      label: t('Write it even if a binding uses what this changes'),
      help: t('The router refuses an edit that moves the carrier out from under a WAN Binding instance, or drops members a binding names. This writes it anyway, and those bindings are left holding an address with no way out.')
    },
    mode: { label: t('Accounts'), kind: 'choice', options: choice('poolMode', ['multi', 'single']) },
    label: { label: t('Label'), help: t('How these pages name the pool. Optional.') },
    prefix: { label: t('Interface prefix'), help: t('The start of every member’s interface name. Empty uses the pool name.') },
    carrier: { label: t('Carrier'), help: t('The device the sessions dial over.') },
    carrier_mode: { label: t('Carrier mode'), kind: 'choice', options: choice('carrierMode', ['vlan', 'direct']) },
    mac_mode: { label: t('MAC addresses'), kind: 'choice', options: choice('macMode', ['auto', 'inherit']) },
    username: {
      label: t('Shared account'),
      help: editing ? t('The one account every member dials with, for a shared-account pool. Leave empty to keep the one the router holds.') : t('The one account every member dials with, for a shared-account pool.')
    },
    password: { label: t('Shared account password'), kind: 'secret', help: editing ? t('Leave empty to keep the stored password.') : undefined },
    members: {
      label: t('Members'),
      kind: 'lines',
      help: t('VLANs and ranges (101-150,200), or one member per line as VLAN, account, password. # starts a comment. A VLAN without an account keeps the one the router holds.')
    },
    table_base: { label: t('Routing table base'), help: t('Each member’s table is this plus its VLAN. 1 to 65535.') },
    service: { label: t('Service name'), help: t('Empty unless the ISP asks for one.') },
    ac: { label: t('Access concentrator'), help: t('Empty to take the first that answers.') },
    ac_mac: { label: t('Access concentrator MAC'), help: t('Empty to take the first that answers.') },
    mtu: { label: t('MTU'), help: t('576 to 9200, or 0 for the default.') },
    keepalive: { label: t('Keepalive'), help: t('LCP echo failures and interval, as pppd takes them: “5 1”. Empty for the default.') },
    ipv6: { label: t('IPv6'), kind: 'choice', options: choice('ipv6Mode', ['auto', '0', '1']) },
    peerdns: { label: t('Use the DNS servers the ISP sends') },
    dns: { label: t('DNS servers'), help: t('One per line, used when the ISP’s are not.') },
    defaultroute: { label: t('Add a default route') },
    host_uniq: { label: t('Host-Uniq'), help: t('Empty unless the ISP requires it.') },
    demand: { label: t('Dial on demand after (seconds)'), help: t('0 keeps every session up.') },
    padi_attempts: { label: t('Discovery attempts'), help: t('0 for pppd’s default.') },
    padi_timeout: { label: t('Discovery timeout (seconds)'), help: t('0 for pppd’s default.') },
    pppd_options: { label: t('Extra pppd options'), help: t('Passed to pppd as they are. Empty unless you know you need one.') },
    zone: { label: t('Firewall zone'), help: t('The zone every member joins.') },
    masq: { label: t('Masquerade traffic out of these sessions') },
    mtu_fix: { label: t('Clamp the TCP MSS to the path MTU') },
    lan_forward: { label: t('Let the LAN forward out of these sessions') }
  }
}
