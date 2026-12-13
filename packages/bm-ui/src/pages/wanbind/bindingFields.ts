import type { FieldSpec } from '../../components/FieldsFromArgs'
import { t } from '../../i18n/t'
import { label } from '../../i18n/vocab.gen'

/** Drawn open; `pref` and `table` - the router's to pick - sit under "Advanced". */
export const BASIC_KEYS: readonly string[] = ['id', 'name', 'ip', 'mac', 'wan', 'lan', 'when_down', 'enabled']

/** Never a field: `run()` adds the guard. */
export const NEVER: readonly string[] = ['guard']

/** The two numbers an empty box leaves to the router, with their bounds (`bm/wanbind/model/config_bindings.uc`). */
export const NUMBERS: Readonly<Record<string, readonly [number, number]>> = { pref: [1, 2147483647], table: [1, 65535] }

/**
 * `bind`'s arguments in the page's words (the retired page's own, kept).
 * Built at render, in the page's language.
 */
export function bindingFields(editing: boolean): Record<string, FieldSpec> {
  const picks = t('the router picks')
  return {
    id: {
      label: t('Name'),
      help: editing ? t('The section name. It cannot be changed.') : t('Letters, digits and underscores, up to 32. This is the section name.'),
      placeholder: 'laptop'
    },
    name: { label: t('Label'), help: t('Only for people; shown wherever the binding is.'), placeholder: t('optional') },
    ip: {
      label: t('Address'),
      help: t('An IPv4 address binds whatever holds it. Fill in the address or the device, not both.'),
      placeholder: '192.168.1.50'
    },
    mac: {
      label: t('Device (MAC)'),
      help: t('A device binds one MAC and follows it to whichever address its lease gives it.'),
      placeholder: 'aa:bb:cc:dd:ee:ff'
    },
    wan: { label: t('WAN'), help: t('Where this address leaves by. An interface this router reads as a LAN cannot be chosen, and says what made it think so.') },
    lan: { label: t('LAN'), help: t('Which side of the router this address is on. Empty lets the router work it out from its own subnets.') },
    when_down: {
      label: t('While its WAN is down'),
      kind: 'choice',
      options: (['hold', 'fallback'] as const).map((value) => ({ value, label: label('whenDown', value) })),
      help: t('Hold is fail-closed: nothing leaves rather than leaving by a line this binding exists to avoid.')
    },
    enabled: { label: t('In force'), help: t('Off keeps the section and takes its rule off the router.') },
    pref: {
      label: t('Rule priority'),
      help: t('Empty lets the router pick one in its band for hand-placed bindings, and keep it.'),
      placeholder: picks
    },
    table: {
      label: t('Routing table'),
      help: t('Empty keeps the table the binding has, or uses the WAN’s own - one the router allocates when the WAN has none.'),
      placeholder: picks
    }
  }
}
