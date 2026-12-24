// The trigger set `ctl/wans.uc`'s fold now consults instead of procd reading
// `20-bm-wanbind` - driven rather than read.
//
// T66. `rebuild` is asked through the real `ctl/reload.uc` doors - `load()` and
// `reloadConfig()` - on a plain `/etc/config/bm_wanbind`, so what this proves
// is the WIRING as much as the arithmetic: nothing here calls
// `triggers.rebuild` directly. `shouldPass` is asked on hand-built
// `model/wans.normalise`-shaped entries, the way `ctl/wans.uc`'s fold hands
// them over - no bus, no netlink, because none of the six roads below reads
// the router for anything else.

import { cursor } from 'uci';

import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as triggers from 'bm.wanbind.ctl.triggers';

import { check, report } from 'probe';

const PACKAGE = 'bm_wanbind';

let uci = cursor();

/** One `model/wans.normalise`-shaped entry, for `shouldPass`'s `before`/
 * `after` - only the four fields this file reads. */
function iface(up, device, l3Device) {
	return { name: '', proto: 'dhcp', device: device, l3Device: l3Device,
		up: up, pending: false, ipv4: null, uptime: 900, errorCode: '', table: null };
}

uci.set(PACKAGE, 'main', 'wanbind');

// `home`: enabled, usable - the one instance this router actually runs.
uci.set(PACKAGE, 'home', 'instance');
uci.set(PACKAGE, 'home', 'lan', 'lan');
uci.set(PACKAGE, 'home', 'carrier', 'eth4');
uci.set(PACKAGE, 'home', 'rule_pref_base', '20000');
uci.set(PACKAGE, 'home', 'catch_all_pref', '30000');
uci.set(PACKAGE, 'home', 'catch_all_table', '253');

// `guest`: switched off. Usable on its own numbers, and irrelevant here for
// exactly that reason - it never gets an engine state, so its lan and its
// carrier must not be in the set either.
uci.set(PACKAGE, 'guest', 'instance');
uci.set(PACKAGE, 'guest', 'enabled', '0');
uci.set(PACKAGE, 'guest', 'lan', 'lan_guest');
uci.set(PACKAGE, 'guest', 'carrier', 'eth5');
uci.set(PACKAGE, 'guest', 'rule_pref_base', '21000');
uci.set(PACKAGE, 'guest', 'catch_all_pref', '31000');
uci.set(PACKAGE, 'guest', 'catch_all_table', '250');

// `desk`: a one-to-one binding with no `pref`/`table` at all, so `refuseDirect`
// throws it out - and its wan/lan must be in the set anyway, the way the shell
// hook's own `uci show | sed` never asked whether a section was usable.
uci.set(PACKAGE, 'desk', 'direct');
uci.set(PACKAGE, 'desk', 'ip', '203.0.113.5');
uci.set(PACKAGE, 'desk', 'wan', 'wan2');
uci.set(PACKAGE, 'desk', 'lan', 'lan3');

reloadCtl.load();

// --------------------------------------------------------------- after load()

// The full set, rather than one name at a time: this is also the assertion
// that a disabled instance's lan (`lan_guest`) is NOT in it.
check('a refused binding\'s wan and lan are in the set anyway, and a disabled instance\'s lan is not',
	sprintf('%J', triggers.names()), '[ "lan", "lan3", "wan2" ]');

// -------------------------------------------------------- after an edit + reload

// `side`: a second enabled instance, added rather than changing `home` - a
// changed `home` would take `flushCtl.flush` down a road this probe attaches
// no bus or netlink for.
uci.set(PACKAGE, 'side', 'instance');
uci.set(PACKAGE, 'side', 'lan', 'lan4');
uci.set(PACKAGE, 'side', 'carrier', 'eth6');
uci.set(PACKAGE, 'side', 'rule_pref_base', '22000');
uci.set(PACKAGE, 'side', 'catch_all_pref', '32000');
uci.set(PACKAGE, 'side', 'catch_all_table', '249');

uci.set(PACKAGE, 'porch', 'direct');
uci.set(PACKAGE, 'porch', 'ip', '203.0.113.6');
uci.set(PACKAGE, 'porch', 'wan', 'wan5');

reloadCtl.reloadConfig();

check('the rebuilt set carries the new binding and the new instance\'s lan',
	sprintf('%J', triggers.names()), '[ "lan", "lan3", "lan4", "wan2", "wan5" ]');

// ------------------------------------------------------------- each shouldPass road

// A binding's own wan: the name alone decides it, whatever the interface
// actually is - `before` null is the arrival `fold()` hands an appeared
// interface.
check('a named direct wan passes on arrival', triggers.shouldPass('wan2', null, iface(true, 'eth9', 'eth9')), true);

// An enabled instance's own lan: `after` null is the departure `fold()` hands
// a vanished interface.
check('a named instance lan passes on departure', triggers.shouldPass('lan4', iface(true, 'br-lan4', 'br-lan4'), null), true);

// A pool WAN nothing names: only its carrier says it matters, read off
// `before` because `after` is null for this notify too - the VLAN tag on
// `side`'s carrier, matching through `l3Device`.
check('an unnamed pool WAN passes by carrier, off the last-known l3Device',
	triggers.shouldPass('f1', iface(true, '', 'eth6.101'), null), true);

// An interface neither named nor on any enabled instance's carrier.
check('an interface on no carrier this daemon runs does not pass',
	triggers.shouldPass('f9', iface(false, 'eth7', 'eth7'), iface(true, 'eth7', 'eth7')), false);

// The named wan again, but the two entries agree on `up` - counters or an
// address changed and nothing this package watches did.
check('a named wan with no up/down edge does not pass',
	triggers.shouldPass('wan2', iface(true, 'eth9', 'eth9'), iface(true, 'eth9', 'eth9')), false);

// `guest` is disabled, so its carrier was never recorded - a macvlan slot of
// it must not pass even though it just came up.
check('a carrier belonging only to a disabled instance does not pass',
	triggers.shouldPass('g1', null, iface(true, 'eth5m1', 'eth5m1')), false);

// An arrival, so `before` is null and only `after` has anything to read a
// device off - reads the wrong side here and there is nothing left to match
// the carrier against.
check('an unnamed pool WAN passes by carrier on arrival, off the fresh device',
	triggers.shouldPass('f2', null, iface(true, 'eth6.201', 'eth6.201')), true);

report();
