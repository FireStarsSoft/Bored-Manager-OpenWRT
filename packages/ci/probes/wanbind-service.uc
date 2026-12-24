// The router-owned write path, run rather than read.
//
// `bind`, `unbind`, `bindings`, `layout`, `reconcile` and the plain `flush` are
// the half of bm-wanbind where the router is the source of truth: they do not
// report on state this process is holding, they edit /etc/config/bm_wanbind and
// then ask `bm.wanbind.config` to read it back and say whether what they wrote
// is a binding this router can act on. Until this file existed every one of
// them had been compiled and none of them had ever run - the one probe that
// imports this module calls `info()` and a `flush` naming an instance, and the
// instance name is exactly what makes it skip the binding half.
//
// So the assertions here are about the file and not about the return value. A
// method that answered `{ ok: true }` and wrote nothing, wrote the wrong section
// type, or cleared a field it was not asked about would satisfy every check
// that read only what it handed back - and the operator would find out when an
// address stopped going out of the port they chose. `uci.get` is therefore the
// witness throughout: what the cursor holds after the call, including the
// section's *type*, which is how a `bind` that turned a whole LAN's instance
// into a one-address binding would be caught.
//
// The router below is the one the two probes next door are written against, so
// all three halves of this package are checked against one box rather than
// three imaginary ones.

import { seed } from 'fs';
import { cursor } from 'uci';

import { WAN_TABLE_BASE_DEFAULT } from 'bm.model.tables';

import * as rtnl from 'rtnl';
import * as pools from 'bm.wanbind.ctl.pools';

// `bm.wanbind.service` is gone from this probe: every verb it used to forward
// is called on its own controller now, the same controllers the door itself
// calls (`bm/wanbind/service.uc:7080-7262`, its own `methods` table), and the seven arming writes go through
// `ubusView.call(name, args)` exactly as `service.uc` still does.
import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as prepareCtl from 'bm.wanbind.ctl.prepare';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as infoCtl from 'bm.wanbind.ctl.info';
import * as seatsCtl from 'bm.wanbind.ctl.seats';
import * as leaseEvents from 'bm.wanbind.ctl.lease_events';
import * as flushCtl from 'bm.wanbind.ctl.flush';
import * as bindCtl from 'bm.wanbind.ctl.bind';
import * as ubusView from 'bm.wanbind.view.ubus';
import * as bindCheckCtl from 'bm.wanbind.ctl.bind_check';
import * as findingsCtl from 'bm.wanbind.ctl.instance_findings';
import * as engineCtl from 'bm.wanbind.ctl.engine';

import { check, report, says } from 'probe';

const PACKAGE = 'bm_wanbind';

let uci = cursor();

// ------------------------------------------------------------- the interfaces

function lanEntry(name, device, addr, table) {
	let entry = {
		interface: name,
		proto: 'static',
		device: device,
		l3_device: device,
		up: true,
		uptime: 4000,
		'ipv4-address': [ { address: addr, mask: 24 } ]
	};

	if (table)
		entry.ip4table = sprintf('%d', table);

	return entry;
};

function wanEntry(name, device, addr, table) {
	let entry = {
		interface: name,
		proto: 'dhcp',
		device: device,
		l3_device: device,
		up: true,
		uptime: 900,
		'ipv4-address': [ { address: addr, mask: 24 } ]
	};

	if (table)
		entry.ip4table = sprintf('%d', table);

	return entry;
};

let router = [
	lanEntry('lan', 'eth1', '192.0.2.1', 10004),
	lanEntry('LAN_WIRED', 'eth0', '198.51.100.1', 0),
	wanEntry('WAN0', 'eth2', '203.0.113.10', 10000),
	wanEntry('WAN1', 'eth3', '203.0.113.20', 10001),
	wanEntry('WAN2', 'eth4', '203.0.113.30', 10002),
	// Up, healthy, and with no routing table of its own. `bind` has to refuse a
	// binding onto it rather than stamp one with a table nothing routes.
	wanEntry('WAN3', 'eth5', '203.0.113.40', 0)
];

// netifd, and the one call `direct.run` makes back at it when it has given a
// WAN a routing table. Answering it is not decoration: a reload the fixture
// refused would raise inside the pass rather than being reported.
let reloaded = 0;

let bus = {
	call: function(object, method, args) {
		if (object == 'network' && method == 'reload') {
			reloaded++;
			return {};
		}

		if (object != 'network.interface' || method != 'dump')
			return null;

		return { interface: router };
	}
};

// The kernel: one default route out of eth2, which is what settles WAN0 as an
// uplink, and no ip rules at all. Both readings come off this one list - the
// rule dump throws away anything with no priority and no source, which is every
// route here, so a router with a default route and no rules is what the daemon
// sees.
rtnl.setRoutes([
	{ family: 2, type: 1, oif: 'eth2', gateway: '203.0.113.1', table: 254 }
]);

// ------------------------------------------------------------ /etc/config/*

uci.set('network', 'lan', 'interface');
uci.set('network', 'lan', 'proto', 'static');
uci.set('network', 'lan', 'device', 'eth1');
uci.set('network', 'lan', 'ipaddr', '192.0.2.1');
uci.set('network', 'lan', 'ip6assign', '60');

uci.set('network', 'LAN_WIRED', 'interface');
uci.set('network', 'LAN_WIRED', 'proto', 'static');
uci.set('network', 'LAN_WIRED', 'device', 'eth0');
uci.set('network', 'LAN_WIRED', 'ipaddr', '198.51.100.1');
uci.set('network', 'LAN_WIRED', 'gateway', '198.18.0.1');

for (let i = 0; i < 4; i++) {
	let name = sprintf('WAN%d', i);
	uci.set('network', name, 'interface');
	uci.set('network', name, 'proto', 'dhcp');
	uci.set('network', name, 'device', sprintf('eth%d', i + 2));
}

uci.set('network', 'WAN0', 'ip4table', '10000');
uci.set('network', 'WAN1', 'ip4table', '10001');
uci.set('network', 'WAN2', 'ip4table', '10002');

uci.set('dhcp', 'lan', 'dhcp');
uci.set('dhcp', 'lan', 'interface', 'lan');
uci.set('dhcp', 'lan', 'limit', '200');

uci.set('dhcp', 'LAN_WIRED', 'dhcp');
uci.set('dhcp', 'LAN_WIRED', 'interface', 'LAN_WIRED');
uci.set('dhcp', 'LAN_WIRED', 'limit', '250');

uci.set('firewall', 'lanzone', 'zone');
uci.set('firewall', 'lanzone', 'name', 'lan');
uci.set('firewall', 'lanzone', 'network', [ 'lan', 'LAN_WIRED' ]);

uci.set('firewall', 'wanzone', 'zone');
uci.set('firewall', 'wanzone', 'name', 'wan');
uci.set('firewall', 'wanzone', 'network', [ 'WAN0', 'WAN1', 'WAN2', 'WAN3' ]);
uci.set('firewall', 'wanzone', 'masq', '1');

uci.set(PACKAGE, 'main', 'wanbind');
uci.set(PACKAGE, 'main', 'interval', '30');
uci.set(PACKAGE, 'main', 'direct_pref_base', '19000');

uci.set(PACKAGE, 'home', 'instance');
uci.set(PACKAGE, 'home', 'lan', 'lan');
uci.set(PACKAGE, 'home', 'carrier', 'eth9');
uci.set(PACKAGE, 'home', 'rule_pref_base', '20000');
uci.set(PACKAGE, 'home', 'catch_all_pref', '30000');
uci.set(PACKAGE, 'home', 'catch_all_table', '253');

seed('/tmp/dhcp.leases', '0 aa:bb:cc:dd:ee:01 192.0.2.41 laptop *\n');

// ------------------------------------------------------------- the daemon

// The runner for the one command in this package that is not a ubus call.
// Recorded rather than counted, because the claim worth making is *which*
// command ran: `attachSystem` was once written, documented and never handed in,
// and every forwarding the daemon wrote was committed and never put in force
// while the row read `ok`.
let ran = [];

wansCtl.attach(bus);
prepareCtl.attachSystem((command, timeout) => {
	push(ran, command);
	return 0;
});

reloadCtl.load();

function lastRan() {
	return length(ran) ? ran[length(ran) - 1] : '';
};

/**
 * What the KERNEL is holding, which is the only thing a client's traffic obeys.
 *
 * Several of the faults this file now covers are cases where the daemon's own
 * account and the router disagreed - rules left on after a Stop, a sibling
 * instance's rules taken off by a flush that could not tell them apart - so an
 * assertion that asks the daemon proves nothing about them.
 */
function clientRules(prefix) {
	let n = 0;

	for (let one in rtnl.kernelRules()) {
		if (one.priority < 20000 || one.priority >= 30000)
			continue;

		if (substr('' + one.src, 0, length(prefix)) == prefix)
			n++;
	}

	return n;
};

/** Whether the fail-closed catch-all for one LAN is on the router. */
function hasCatchAll(cidr) {
	for (let one in rtnl.kernelRules()) {
		if (one.priority >= 30000 && ('' + one.src) == cidr)
			return true;
	}

	return false;
};

/** How many rules sit at exactly this priority - for a catch-all that moved. */
function catchAllAt(pref) {
	let n = 0;

	for (let one in rtnl.kernelRules()) {
		if (one.priority == pref)
			n++;
	}

	return n;
};

/** The row `assignments` answers for one client, or null. The row source every
 * pin, unassign and reassign button hangs off in both LuCI and the app. */
/**
 * How many routes one table is holding.
 *
 * The catch-all table is what makes an instance fail CLOSED: the rule sends
 * every unassigned address on that LAN to a table whose only default is
 * `unreachable`. Empty the table and the rule matches nothing, the address
 * falls through to `main`, and the LAN quietly leaves by the router's own WAN
 * - which is the failure the fence exists to prevent, so the count is worth a
 * reader of its own.
 */
function tableRoutes(table) {
	let n = 0;

	for (let one in rtnl.kernelRoutes()) {
		if (one.table == table)
			n++;
	}

	return n;
}

function rowFor(id, mac) {
	for (let one in seatsCtl.assignments(id).assignments) {
		if (one.mac == mac)
			return one;
	}

	return null;
};

function roleOf(list, name) {
	for (let one in list) {
		if (one.name == name)
			return one.role;
	}

	return '';
};

function zoneOf(list, name) {
	for (let one in list) {
		if (one.name == name)
			return one.zone;
	}

	return '';
};

// --------------------------------------------------------------- the layout
//
// What the module asks before it offers an address to bind. It has to be the
// answer the daemon itself acts on, or a surface offers a binding that cannot
// be made.

let seen = infoCtl.interfaces();

check('the layout verb answers', seen.ok, true);
check('and says the router was read, not merely guessed at', seen.stated, true);
check('WAN0 is on the way out', roleOf(seen.interfaces, 'WAN0'), 'uplink');
check('the wired LAN is one of the router\'s own', roleOf(seen.interfaces, 'LAN_WIRED'), 'lan');
check('and lan is too', roleOf(seen.interfaces, 'lan'), 'lan');
check('the zone a forwarding would run from is carried', zoneOf(seen.interfaces, 'lan'), 'lan');
check('and the one it would run to', zoneOf(seen.interfaces, 'WAN0'), 'wan');

// A refusal rather than an empty list. An empty list says this router has no
// interfaces at all, and every surface reading it would act on that.
wansCtl.attach(null);
let blind = infoCtl.interfaces();
check('with netifd silent the layout verb refuses', blind.ok, false);
says('and says what to try', blind.reason, /ubus call network.interface dump/);

wansCtl.attach(bus);

// ------------------------------------------------------------------ creating

let made = ubusView.call('bind', {
	id: 'desk',
	name: 'Front desk',
	ip: '192.0.2.40',
	wan: 'WAN0',
	lan: 'lan',
	when_down: 'fallback'
});

check('a binding is created', made.ok, true);
check('and the answer carries the row for it', made.binding ? made.binding.id : '', 'desk');

// What the file holds, which is the only thing that outlives this process.
check('the section is a binding and not an instance', uci.get(PACKAGE, 'desk'), 'direct');
check('it follows the address it was given', uci.get(PACKAGE, 'desk', 'ip'), '192.0.2.40');
check('and no mac beside it, which the reader would refuse', uci.get(PACKAGE, 'desk', 'mac'), null);
check('it leaves by the WAN it was given', uci.get(PACKAGE, 'desk', 'wan'), 'WAN0');
check('from the LAN it was given', uci.get(PACKAGE, 'desk', 'lan'), 'lan');
check('under the name it was given', uci.get(PACKAGE, 'desk', 'name'), 'Front desk');
check('with the word it was given for its WAN being down', uci.get(PACKAGE, 'desk', 'when_down'), 'fallback');
check('it is on', uci.get(PACKAGE, 'desk', 'enabled'), '1');

// The two numbers nobody sent. The priority is the lowest free one in the band,
// and the table is what netifd says WAN0 is using right now - not what
// /etc/config/network says it will use after the next reload.
check('a free priority was taken out of the band', uci.get(PACKAGE, 'desk', 'pref'), '19000');
check('and the table came from netifd', uci.get(PACKAGE, 'desk', 'table'), '10000');

// The pass `bind` runs before it answers, so that somebody watching the address
// they just bound sees it work now rather than in half a minute.
check('the pass wrote the firewall path', uci.get('firewall', 'bmz_0', 'src'), 'lan');
check('to the WAN\'s zone', uci.get('firewall', 'bmz_0', 'dest'), 'wan');
check('and fw4 was actually reloaded rather than the path being left unread',
	lastRan(), '/etc/init.d/firewall reload');
// The other reload, which must not have happened: WAN0 already had its own
// routing table, and bouncing netifd on a router carrying live sessions to
// write a number that was already there is not a thing a create may do.
check('netifd was left alone, because WAN0 already had its table', reloaded, 0);

// ------------------------------------------------------------- and editing
//
// One method for both, because the router is the source of truth: the module
// says what the section should contain and this makes the file say it. What
// that must not mean is that a field nobody mentioned is taken away.

let before = uci.get_all(PACKAGE, 'desk');
check('the section before the edit has the name it was given', before.name, 'Front desk');
check('and the LAN', before.lan, 'lan');
check('and the word for its WAN being down', before.when_down, 'fallback');

let edited = ubusView.call('bind', { id: 'desk', ip: '192.0.2.41', wan: 'WAN0' });

check('an edit is accepted', edited.ok, true);
check('the address it was given is in force', uci.get(PACKAGE, 'desk', 'ip'), '192.0.2.41');
check('and there is still one section, not two', uci.get(PACKAGE, 'desk'), 'direct');

// The numbers the rule already on the router was written against. Allocating
// again here would leave the real rule behind, unowned and still carrying
// traffic.
check('the priority is kept rather than allocated again', uci.get(PACKAGE, 'desk', 'pref'), '19000');
check('and so is the table', uci.get(PACKAGE, 'desk', 'table'), '10000');

// The fields an absent argument must not clear. Each of these is a working
// binding quietly becoming a different one: no name is a row nobody recognises,
// no lan is a binding with no firewall path from the network its address is on,
// and when_down reverting is an address that was told it would fall back being
// held off the network instead.
check('an edit that said nothing about the name did not take it away',
	uci.get(PACKAGE, 'desk', 'name'), before.name);
check('nor about the lan', uci.get(PACKAGE, 'desk', 'lan'), before.lan);
check('nor about when_down', uci.get(PACKAGE, 'desk', 'when_down'), before.when_down);

// The same claim for the one field where getting it wrong puts an address back
// on a WAN somebody deliberately took it off.
check('a binding can be switched off through the same call',
	ubusView.call('bind', { id: 'desk', ip: '192.0.2.41', wan: 'WAN0', enabled: false }).ok, true);
check('and the file says so', uci.get(PACKAGE, 'desk', 'enabled'), '0');

ubusView.call('bind', { id: 'desk', ip: '192.0.2.41', wan: 'WAN0' });
check('an edit that said nothing about enabled did not switch it back on',
	uci.get(PACKAGE, 'desk', 'enabled'), '0');

// Everything said out loud again, so what follows starts from a section this
// file wrote in full rather than from whatever the checks above left behind.
check('and it can be switched back on', ubusView.call('bind', {
	id: 'desk',
	name: 'Front desk',
	ip: '192.0.2.41',
	wan: 'WAN0',
	lan: 'lan',
	when_down: 'fallback',
	enabled: true
}).ok, true);
check('the file agrees', uci.get(PACKAGE, 'desk', 'enabled'), '1');

// ------------------------------------------- the LAN the router works out

// The field that used to be asked of whoever filled in the form. The module's
// form had none, so every binding it made was written without one - and a
// binding with no LAN gets its rule and no firewall path: bound, verified,
// green, and dropped by fw4 with nothing on any surface saying so.

function findingOn(found, label) {
	for (let one in found.findings) {
		if (one.label == label)
			return one;
	}

	return null;
}

function lanFinding(found) {
	for (let one in found.findings) {
		if (one.label == 'lan')
			return one;
	}

	return null;
}

// Every finding on one field rather than the first, because a question with
// three answers puts three of them under one label and `findingOn` would report
// on whichever branch happened to come first.
function detailsOn(found, label) {
	let out = [];

	for (let one in found.findings) {
		if (one.label == label)
			push(out, one.detail);
	}

	return join(' | ', out);
}

let placed = bindCheckCtl.bindCheck({ id: 'wired', ip: '198.51.100.10', wan: 'WAN0' });

check('a check with no LAN named still passes', placed.ok, true);
check('and says which LAN it placed the address on', lanFinding(placed).level, 'pass');
says('naming the LAN, its subnet and the zone the forwarding comes from',
	lanFinding(placed).detail, /198\.51\.100\.10 is on LAN_WIRED \(198\.51\.100\.0\/24, zone lan\)/);

// And the write agrees with the check, which is the whole point of them sharing
// one decision: a check that answered a different question from the write it
// precedes is a check that says yes to a binding the write then refuses.
check('the binding is created', ubusView.call('bind', { id: 'wired', ip: '198.51.100.10', wan: 'WAN0' }).ok, true);
check('with the LAN written into the section like one somebody typed',
	uci.get(PACKAGE, 'wired', 'lan'), 'LAN_WIRED');

// An address on none of this router's networks. Not refused - the rule is what
// was asked for and it still goes in - but the firewall half says why it cannot
// follow, and names what was looked in.
// An address that is not one. `lanFor` cannot parse it either, so it came back
// as the ordinary warning about an address on no LAN of this router, the Save
// button appeared, and the write committed the section and then rolled it back
// on its own read-back.
let malformed = bindCheckCtl.bindCheck({ id: 'broken', ip: '192.168.1', wan: 'WAN0' });

check('an address that is not one is refused before the write', malformed.ok, false);
says('and the refusal says what the field wants',
	findingOn(malformed, 'ip').detail, /192\.168\.1 is not one host/);

// The two addresses that parse and name nobody. The reader refuses both; the
// check's own half of that test was `validIp` alone, which takes them.
check('an address that names every host is refused too',
	bindCheckCtl.bindCheck({ id: 'everyone', ip: '0.0.0.0', wan: 'WAN0' }).ok, false);
check('and the broadcast address',
	bindCheckCtl.bindCheck({ id: 'shout', ip: '255.255.255.255', wan: 'WAN0' }).ok, false);
check('as is a device address that names nobody',
	bindCheckCtl.bindCheck({ id: 'nobody', mac: '00:00:00:00:00:00', wan: 'WAN0' }).ok, false);

// The same device written with dashes. The reader normalises both spellings to
// one label and refuses the second binding on the read-back - after the write
// has already committed to flash - so a check comparing raw text said yes.
uci.set(PACKAGE, 'dashed', 'direct');
uci.set(PACKAGE, 'dashed', 'mac', 'AA-BB-CC-DD-EE-07');
uci.set(PACKAGE, 'dashed', 'wan', 'WAN0');
uci.set(PACKAGE, 'dashed', 'lan', 'lan');
uci.set(PACKAGE, 'dashed', 'pref', '19100');
uci.set(PACKAGE, 'dashed', 'table', '10000');

let spelled = bindCheckCtl.bindCheck({ id: 'colons', mac: 'aa:bb:cc:dd:ee:07', wan: 'WAN1' });

check('one device in two spellings is one device', spelled.ok, false);
says('and the refusal names the binding that has it',
	findingOn(spelled, 'target').detail, /binding dashed already follows/);

// A section switched off claims nothing - the reader skips it - so a check that
// counted it refused what the write accepts.
uci.set(PACKAGE, 'dashed', 'enabled', '0');

check('a binding switched off does not hold the address against a new one',
	bindCheckCtl.bindCheck({ id: 'colons', mac: 'aa:bb:cc:dd:ee:07', wan: 'WAN1' }).ok, true);

uci.delete(PACKAGE, 'dashed');

// And the other direction, which is the one that was broken: dashes in the
// *argument*. `bindableMac` matched colons only, so a MAC pasted out of
// `ipconfig /all` was refused as "not one device's address" in the very same
// reply that said which address that device is on right now - while `bind` with
// the same payload wrote it without complaint.
let typed = bindCheckCtl.bindCheck({ id: 'pasted', mac: 'AA-BB-CC-DD-EE-09', wan: 'WAN1' });

check('a device address written with dashes is one this check takes', typed.ok, true);
check('and no finding calls it malformed', findingOn(typed, 'mac').level, 'info');

// The half that a one-line repair of `bindableMac` would have left broken. Past
// that predicate the argument reaches the duplicate scan, which normalised with
// `leases.normalizeMac` alone - a function that answers the empty string for a
// dash - so it compared nothing against every section and matched none of them.
// The check would have said yes, and the write would have committed to flash and
// refused itself on the read-back.
uci.set(PACKAGE, 'colonised', 'direct');
uci.set(PACKAGE, 'colonised', 'mac', 'aa:bb:cc:dd:ee:09');
uci.set(PACKAGE, 'colonised', 'wan', 'WAN0');
uci.set(PACKAGE, 'colonised', 'lan', 'lan');
uci.set(PACKAGE, 'colonised', 'pref', '19100');
uci.set(PACKAGE, 'colonised', 'table', '10000');

let clashing = bindCheckCtl.bindCheck({ id: 'pasted', mac: 'AA-BB-CC-DD-EE-09', wan: 'WAN1' });

check('and a dashed argument is weighed against the sections as one device',
	clashing.ok, false);
says('so the refusal names the binding that already has it',
	findingOn(clashing, 'target').detail, /binding colonised already follows/);

// A binding created switched off claims nothing, exactly as an existing one
// switched off claims nothing. The check applied that rule to every section but
// the one in front of it, so it refused a write `bind` performs.
check('a binding created switched off is not refused for an address in use',
	bindCheckCtl.bindCheck({ id: 'pasted', mac: 'AA-BB-CC-DD-EE-09', wan: 'WAN1', enabled: false }).ok, true);

uci.delete(PACKAGE, 'colonised');

// The three routing tables `refuseDirect` refuses outright. Sent explicitly they
// reach the write untouched, so a check that did not test them promised a write
// that commits to flash, fails its own read-back and commits a second time to
// undo itself.
check('the router\'s own main table is refused before the write',
	bindCheckCtl.bindCheck({ id: 'mistyped', ip: '192.0.2.44', wan: 'WAN0', table: 254 }).ok, false);
check('and the local table', bindCheckCtl.bindCheck({ id: 'mistyped', ip: '192.0.2.44', wan: 'WAN0', table: 255 }).ok, false);
check('and a number no routing table can have',
	bindCheckCtl.bindCheck({ id: 'mistyped', ip: '192.0.2.44', wan: 'WAN0', table: 70000 }).ok, false);
says('naming the ceiling the kernel keeps',
	findingOn(bindCheckCtl.bindCheck({ id: 'mistyped', ip: '192.0.2.44', wan: 'WAN0', table: 70000 }), 'table').detail,
	/the highest is 65535/);

// And the ip rule priority ceiling, which was a warning - and `hasError` does
// not count warnings, so the check said the write would go through.
// A number below one, which `count` hands straight through when it arrives as a
// JSON integer rather than as text. Truthy, it skipped every branch that would
// have resolved a real number and none of the ceilings tested it: the check said
// the write would go through, and the read-back refused it.
check('a routing table below one is refused',
	bindCheckCtl.bindCheck({ id: 'mistyped', ip: '192.0.2.44', wan: 'WAN0', table: -1 }).ok, false);
check('and so is a priority below one',
	bindCheckCtl.bindCheck({ id: 'mistyped', ip: '192.0.2.44', wan: 'WAN0', pref: -1 }).ok, false);

// The same pair of questions on a router whose netifd is not answering.
// `allocateWanTable` reads the file first and then refuses rather than guessing -
// a number chosen against a dump that failed could be one another interface
// already uses - so with no dump and nothing in the file the write refuses. The
// check asked no table question at all in that state and answered ok, which is
// the Save button appearing for a call `bind` turns away in the same breath.
wansCtl.attach(null);

let unaskable = bindCheckCtl.bindCheck({ id: 'nodump', ip: '192.0.2.45', wan: 'WAN3' });

check('a bind that cannot be given a table is refused while netifd is silent',
	unaskable.ok, false);
says('and says to try again once it answers',
	findingOn(unaskable, 'table').detail, /netifd did not answer/);

wansCtl.attach(bus);

// Asserted on the finding rather than on `ok`, because on this router an
// instance's `rule_pref_base` refuses that number anyway - so `ok` is false
// either way and an assertion on it could never go red.
let steep = bindCheckCtl.bindCheck({ id: 'mistyped', ip: '192.0.2.44', wan: 'WAN0', pref: 3000000000 });

check('a priority above what an ip rule can carry is an error, not the band warning',
	findingOn(steep, 'pref').level, 'error');
says('in the kernel\'s own terms', findingOn(steep, 'pref').detail, /is above 2147483647/);

// And an address somebody else already follows. `bind` learns this from its own
// read-back - after committing to flash - and restores; the check said nothing,
// so a Save was offered that could only fail.
let twin = bindCheckCtl.bindCheck({ id: 'twin', ip: '192.0.2.41', wan: 'WAN0' });

check('an address another binding follows is refused', twin.ok, false);
says('and the refusal names the binding that has it',
	findingOn(twin, 'target').detail, /binding desk already follows 192\.0\.2\.41/);

let adrift = bindCheckCtl.bindCheck({ id: 'adrift', ip: '10.9.9.9', wan: 'WAN0' });

check('an address on no LAN of this router is a warning, not a refusal', adrift.ok, true);
says('and the sentence does not send the operator to name one, which is refused',
	lanFinding(adrift).detail, /Naming a LAN here is refused too/);

// The loop that sentence used to open. Told "name that LAN", the operator names
// one, and every LAN on the router fails the same containment test - so the
// remedy the check gave was one the check itself refuses.
let named = bindCheckCtl.bindCheck({ id: 'adrift', ip: '10.9.9.9', wan: 'WAN0', lan: 'lan' });

check('and naming one really is refused', named.ok, false);
check('and the LAN row says so', lanFinding(adrift).level, 'warning');
says('naming the subnets that were looked in', lanFinding(adrift).detail, /192\.0\.2\.0\/24/);
says('both of them', lanFinding(adrift).detail, /198\.51\.100\.0\/24/);

// A LAN named that does not hold the address. Refused, because the next pass
// would park the binding as moved off its LAN the moment it was written - and
// the sentence names the LAN that does hold it.
let wrongLan = bindCheckCtl.bindCheck({ id: 'crossed', ip: '198.51.100.13', wan: 'WAN0', lan: 'lan' });

check('a LAN that does not hold the address is refused', wrongLan.ok, false);
says('and the refusal names both', lanFinding(wrongLan).detail, /not inside lan \(192\.0\.2\.0\/24\)/);
says('with the one that does hold it', lanFinding(wrongLan).detail, /LAN_WIRED \(198\.51\.100\.0\/24\)/);

check('and the write refuses it in the same words',
	ubusView.call('bind', { id: 'crossed', ip: '198.51.100.13', wan: 'WAN0', lan: 'lan' }).ok, false);
check('leaving no section behind', uci.get(PACKAGE, 'crossed'), null);

// The same mismatch on a section that already names that LAN. Nobody changed
// the field: LuCI and the app resend a section's own LAN on every Save, so
// gating on the value sent rather than on the change refuses an edit nobody
// made - a LAN renumbered last week would make the binding uneditable.
let resent = bindCheckCtl.bindCheck({ id: 'wired', ip: '192.0.2.60', wan: 'WAN0', lan: 'LAN_WIRED' });

check('resending the LAN a section already has is not refused', resent.ok, true);
check('and it is said as a warning rather than an error', lanFinding(resent).level, 'warning');
says('in the same words the refusal uses', lanFinding(resent).detail, /not inside LAN_WIRED/);

// A LAN that is one of this router's ways out. A forwarding written from its
// zone lets nothing through.
let outward = bindCheckCtl.bindCheck({ id: 'outward', ip: '198.51.100.11', wan: 'WAN0', lan: 'WAN1' });

check('naming a way out as the LAN is refused', outward.ok, false);
says('and says which way out it is', lanFinding(outward).detail, /WAN1 is one of this router's ways out/);

// A name netifd has never heard of.
// A LAN netifd gives no IPv4 address: disabled, IPv6-only, or a bridge that is
// down. Both pickers offer these on purpose, labelled `no IPv4 subnet`, so it is
// a name a person chooses from a list - and the containment test used to skip it
// for want of a subnet and answer `pass`, after which the pass wrote a forwarding
// from that zone and fw4 dropped everything while the row read bound.
push(router, {
	interface: 'darkside', proto: 'static', device: 'eth9', l3_device: 'eth9',
	up: true, uptime: 100, 'ipv4-address': []
});

uci.set('network', 'darkside', 'interface');
uci.set('network', 'darkside', 'proto', 'static');
uci.set('network', 'darkside', 'device', 'eth9');
uci.set('firewall', 'lanzone', 'network', [ 'lan', 'LAN_WIRED', 'darkside' ]);

let dark = bindCheckCtl.bindCheck({ id: 'dark', ip: '198.51.100.14', wan: 'WAN0', lan: 'darkside' });

check('a LAN this router has no address on is refused', dark.ok, false);
says('and the refusal says why nothing can confirm it',
	lanFinding(dark).detail, /netifd names no IPv4 address on darkside/);

// The same LAN on a device with no lease. The first form of this guard asked for
// an address in hand, and a MAC nothing has a lease for has none - so the branch
// was skipped, the containment test with it, and the answer fell through to
// `pass` with an empty subnet printed in the sentence.
let darkMac = bindCheckCtl.bindCheck({ id: 'darkmac', mac: 'ee:ff:00:11:22:33', wan: 'WAN0', lan: 'darkside' });

check('and refused for a device with no lease too', darkMac.ok, false);
says('in the same words', lanFinding(darkMac).detail, /netifd names no IPv4 address on darkside/);

uci.set('firewall', 'lanzone', 'network', [ 'lan', 'LAN_WIRED' ]);

let unknown = bindCheckCtl.bindCheck({ id: 'unknown', ip: '198.51.100.12', wan: 'WAN0', lan: 'nope' });

check('a LAN netifd does not know is refused', unknown.ok, false);
says('and says what the field wants', lanFinding(unknown).detail, /knows no interface called nope/);

// A MAC, placed by the address its lease holds rather than by the MAC itself.
// A second lease, on the other LAN, so the placement cannot be right by there
// being only one LAN to be right about.
seed('/tmp/dhcp.leases',
	'0 aa:bb:cc:dd:ee:01 192.0.2.41 laptop *' + chr(10) +
	'0 aa:bb:cc:dd:ee:02 198.51.100.77 roamer *' + chr(10));

let leased = bindCheckCtl.bindCheck({ id: 'leased', mac: 'aa:bb:cc:dd:ee:02', wan: 'WAN0' });

check('a device with a lease is placed by that lease', lanFinding(leased).level, 'pass');
says('and the sentence says which address placed it',
	lanFinding(leased).detail, /aa:bb:cc:dd:ee:02 answers to 198\.51\.100\.77, which is on LAN_WIRED/);

// A MAC nothing has a lease for has no address to place. Deferred rather than
// failed: the pass works it out the moment the device appears, which is the
// same contract its rule has.
let absent = bindCheckCtl.bindCheck({ id: 'absent', mac: 'aa:bb:cc:dd:ee:09', wan: 'WAN0' });

check('a device with no lease is not a warning', lanFinding(absent).level, 'info');
says('and says when the LAN is worked out', lanFinding(absent).detail, /worked out from the lease when the device appears/);
check('the binding is still creatable', absent.ok, true);

// And an edit of a section that carries no LAN leaves it carrying none. The
// worked-out name is stamped on a *new* binding and re-derived every pass for an
// old one; freezing it into the file on an unrelated edit is what stops the
// binding following its device to another LAN.
check('a binding with no LAN is written', ubusView.call('bind', { id: 'roamer', mac: 'aa:bb:cc:dd:ee:09', wan: 'WAN0' }).ok, true);
check('and carries none', uci.get(PACKAGE, 'roamer', 'lan'), null);

check('an unrelated edit goes through',
	ubusView.call('bind', { id: 'roamer', mac: 'aa:bb:cc:dd:ee:02', wan: 'WAN0', name: 'Roamer' }).ok, true);
check('and still carries none', uci.get(PACKAGE, 'roamer', 'lan'), null);
check('while the name it was given is there', uci.get(PACKAGE, 'roamer', 'name'), 'Roamer');

ubusView.call('unbind', { id: 'roamer' });
check('and is written with no LAN yet',
	ubusView.call('bind', { id: 'absent', mac: 'aa:bb:cc:dd:ee:09', wan: 'WAN0' }).ok, true);
check('so the section carries none', uci.get(PACKAGE, 'absent', 'lan'), null);

uci.delete(PACKAGE, 'wired');
uci.delete(PACKAGE, 'absent');

// --------------------------------- a band that lands on a pool's own window

// `bm.facts` says both daemons refuse a configuration that puts the two table
// windows on top of each other. The pool's half was written first and this one
// was not, so a base could be set that every candidate falls inside - and then
// every bind failed with a refusal naming a remedy that makes it worse.
uci.set('bm_pppoe', 'edge', 'pool');
uci.set('bm_pppoe', 'edge', 'mode', 'multi');
uci.set('bm_pppoe', 'edge', 'prefix', 'edg');
uci.set('bm_pppoe', 'edge', 'table_base', '12000');

let onPool = ubusView.call('settings_set', { wan_table_base: 12500 });

check('a band inside a pool\'s window is refused', onPool.ok, false);
says('and the refusal names the pool and its window', onPool.reason, /edge.*12000-16094/);

// A real move to a real base. 9000 is what the file already holds by default, so
// asking for it is not a move at all - the gate is on the change, and a call
// that changes nothing never reaches it.
let clearOfPools = ubusView.call('settings_set', { wan_table_base: 8000 });

check('and one clear of every pool is accepted', clearOfPools.ok, true);
check('and it is the number now in force', infoCtl.info().settings.wan_table_base, 8000);

// A base already on disk that overlaps. The gate is on the change, not on the
// value: reading the value, an unrelated settings save - or the capacity
// report's own button for turning LAN-local rules back on - was refused on a
// router whose band had been overlapping since before the operator touched it.
uci.set(PACKAGE, 'main', 'wan_table_base', '12500');

let other = ubusView.call('settings_set', { interval: 45 });

check('a settings change that does not move the band is not refused by it', other.ok, true);
check('and the band on disk is left exactly as it was',
	uci.get(PACKAGE, 'main', 'wan_table_base'), '12500');

let moveIt = ubusView.call('settings_set', { wan_table_base: 12600 });

check('while moving it onto a pool window still is', moveIt.ok, false);

ubusView.call('settings_set', { interval: 30 });

uci.delete('bm_pppoe', 'edge');

// ------------------------------- the priority band, once it is already broken
//
// Two readers of one number. The gate above the write compares direct_pref_base
// against the MAIN section's rule_pref_base; `bandFrom` compares it against every
// instance's own, which can be lower - so a base that passes the first still
// comes back unusable from the read-back. Gated on the band having *been* usable,
// a save that moved it from one unusable number to another went through
// unrefused, and the router kept a band no binding can be numbered in.
uci.set(PACKAGE, 'home', 'rule_pref_base', '19500');
reloadCtl.load();

check('an unrelated save is not refused by a band that was already broken',
	ubusView.call('settings_set', { interval: 45 }).ok, true);

let stillBroken = ubusView.call('settings_set', { direct_pref_base: 18900 });

check('while a move to another number it cannot use is refused', stillBroken.ok, false);
says('naming the instance the band would reach', stillBroken.reason, /instance home/);
check('and the base on disk is exactly as it was',
	uci.get(PACKAGE, 'main', 'direct_pref_base'), '19000');

// While a move that clears the instance is taken, which is what keeps the line
// above from being satisfied by a gate that refuses every move.
check('a move that clears it is accepted',
	ubusView.call('settings_set', { direct_pref_base: 18400 }).ok, true);

uci.set(PACKAGE, 'home', 'rule_pref_base', '20000');
reloadCtl.load();
ubusView.call('settings_set', { direct_pref_base: 19000, interval: 30 });

check('and the band is back where the rest of this file expects it',
	uci.get(PACKAGE, 'main', 'direct_pref_base'), '19000');

// ------------------------------------------------- what the WAN picker reads

// `wanList` had no probe at all, which is how three separate faults shipped in
// one release: a filter on a key the rows do not carry, so no WAN ever reported
// a binding; `state` that could never say `bound`; and an exclusion every
// surface applied and the pass did not.

uci.set('bm_pppoe', 'f0', 'pool');
uci.set('bm_pppoe', 'f0', 'mode', 'multi');
uci.set('bm_pppoe', 'f0', 'prefix', 'f0');
uci.set('bm_pppoe', 'f0', 'zone', 'bmwanpool');
uci.set('bm_pppoe', 'f0', 'carrier', 'eth4');
uci.set('bm_pppoe', 'f0', 'table_base', '10000');
uci.set('bm_pppoe', 'f0', 'carrier_mode', 'direct');

function wanRow(list, name) {
	for (let one in list.wans) {
		if (one.name == name)
			return one;
	}

	return null;
}

ubusView.call('bind', { id: 'picker', ip: '192.0.2.44', wan: 'WAN2', lan: 'lan' });

let picker = infoCtl.wanList();

check('the picker answers', picker.ok, true);

let carried = wanRow(picker, 'WAN2');

check('a WAN carrying a binding says which one', length(carried.bindings), 1);
check('by name', carried.bindings[0].id, 'picker');
check('and says it is taken rather than free', carried.state, 'bound');

let free = wanRow(picker, 'WAN1');

check('a WAN carrying none says so', length(free.bindings), 0);
check('and stays available', free.state, 'available');

// A binding the reader refused. It is switched on and it writes no rule, so
// nothing leaves by that WAN on its account and no instance is kept off it -
// and the picker used to call the WAN taken anyway, on the same list of rows
// `reservedWans` reads and rejects. Two readers, one list, two answers, and the
// one on the page was the wrong one: an operator avoided a free line.
uci.set(PACKAGE, 'twinned', 'direct');
uci.set(PACKAGE, 'twinned', 'ip', '192.0.2.45');
uci.set(PACKAGE, 'twinned', 'wan', 'WAN1');
uci.set(PACKAGE, 'twinned', 'lan', 'lan');
uci.set(PACKAGE, 'twinned', 'pref', '19000');
uci.set(PACKAGE, 'twinned', 'table', '10001');

// A pass, because `wanList` reads the rows the last one produced rather than the
// file - so a section written and never looked at is not a binding yet.
passCtl.pass();

let refusedRow = wanRow(infoCtl.wanList(), 'WAN1');

check('the refused section reaches the row list', length(refusedRow.bindings), 1);

check('a binding the reader refused does not make its WAN taken',
	refusedRow.state, 'available');

uci.delete(PACKAGE, 'twinned');
check('neither of them belongs to a pool this router has not got', carried.pool, '');

// ------------------------------- a pool session, and an instance over it
//
// Three things had no probe between them and a router. `pool` on a picker row
// was only ever asserted to be empty, so the branch that names a pool could
// have been deleted whole. `reservedWans` was wired into five call sites and
// asserted at none. And `instance_set` had never been run at all - which is how
// a call left on an old five-argument signature reached a release: it raised
// inside a ubus handler with no try/catch, on the first pool WAN with no
// `option ip4table`, which is what a stock router looks like.

push(router, wanEntry('f0101', 'eth4m1', '100.64.1.3', 10101));
push(router, wanEntry('f0102', 'eth4m2', '100.64.1.4', 0));

// On the same carrier and in no pool: `f0` is the prefix, and `spare9` starts
// with none of it. This is the WAN the binder's own band is for.
push(router, wanEntry('spare9', 'eth4m3', '100.64.1.9', 0));

uci.set('network', 'f0101', 'interface');
uci.set('network', 'f0101', 'proto', 'pppoe');
uci.set('network', 'f0101', 'device', 'eth4m1');
uci.set('network', 'f0101', 'ip4table', '10101');

uci.set('network', 'f0102', 'interface');
uci.set('network', 'f0102', 'proto', 'pppoe');
uci.set('network', 'f0102', 'device', 'eth4m2');

uci.set('network', 'spare9', 'interface');
uci.set('network', 'spare9', 'proto', 'dhcp');
uci.set('network', 'spare9', 'device', 'eth4m3');

let pooled = wanRow(infoCtl.wanList(), 'f0101');

check('a session of a pool says which pool', pooled.pool, 'f0');
check('and carries the table that pool gave it', pooled.table, 10101);

// A band that is not the compiled-in default, so that an allocator ignoring the
// setting is caught rather than agreeing with it by coincidence.
check('the band is moved off its default', ubusView.call('settings_set', { wan_table_base: 8000 }).ok, true);

// A band with nothing left in it. `settingsSet` refuses a new base that lands on
// a pool window; a base already in the file was never re-tested, so the check
// promised a number and the write then refused to hand one out, blaming the
// interface. Written straight into UCI because that is how such a router gets
// one - a settings Save on 2.4.x, when the band's default was 10000.
uci.set(PACKAGE, 'main', 'wan_table_base', '10000');

let stuck = bindCheckCtl.bindCheck({ id: 'stuck', ip: '192.0.2.48', wan: 'WAN3' });

check('a band with no number left in it is an error, not an offer', stuck.ok, false);
says('and the sentence names the band and the pool window it is inside',
	findingOn(stuck, 'table').detail, /10000-10999.*f0 \(10000-14094\)/);

// A session of a pool, on the same router with the same band. The pool derives
// this one's number and the band has nothing to do with it, so the check that
// refuses WAN3 must not refuse this - and must not promise a file edit either.
let sessionCheck = bindCheckCtl.bindCheck({ id: 'onpool', ip: '192.0.2.49', wan: 'f0102' });

check('a pool session is bindable however the band is set', sessionCheck.ok, true);
says('and the check names the pool and the number it derives',
	findingOn(sessionCheck, 'table').detail, /slot 102 of pool f0.*10102/);
says('and says the pool owns the number rather than this band',
	findingOn(sessionCheck, 'table').detail, /rather than one out of this band/);

// A LAN name gets the refusal and nothing else. The table sentence under it
// described `option ip4table` and a netifd reload on the interface that refusal
// exists to protect - the one write this daemon has that can take a subnet off
// the router.
let onLan = bindCheckCtl.bindCheck({ id: 'inward', ip: '192.0.2.70', wan: 'LAN_WIRED' });

// A WAN named by its device rather than by its section. `refuseDirect` refuses
// it for ever, and every other WAN finding here sits behind a live netifd dump -
// so on a silent router it passed outright, and on an answering one it was told
// only that netifd knows no such interface, which is a warning.
let deviceWan = bindCheckCtl.bindCheck({ id: 'bydevice', ip: '192.0.2.71', wan: 'br-lan' });

check('a WAN named by its device is refused', deviceWan.ok, false);
says('in the words the reader refuses it in',
	findingOn(deviceWan, 'wan').detail, /is not a UCI interface name/);

check('naming a LAN as the WAN is refused', onLan.ok, false);
check('and no table is promised for it', findingOn(onLan, 'table'), null);


let refusedWrite = ubusView.call('bind', { id: 'stuck', ip: '192.0.2.48', wan: 'WAN3' });

check('and the write refuses in the same words', refusedWrite.ok, false);
says('rather than sending anybody to edit the interface',
	refusedWrite.reason, /every number in it is inside a PPPoE pool.*f0 \(10000-14094\)/);
check('leaving no section behind', uci.get(PACKAGE, 'stuck'), null);

// A base no allocator can start from. `settingsSet` refuses it, and a file can
// hold it anyway - by hand, or from a restore - so the two readers of the band
// have to agree about it rather than one falling back to the shipped number
// while the other scans from zero and reports every WAN unnumberable.
uci.set(PACKAGE, 'main', 'wan_table_base', '0');

let zeroed = ubusView.call('bind', { id: 'zeroed', ip: '192.0.2.52', wan: 'WAN3' });

check('a band of zero does not stop this router numbering a WAN', zeroed.ok, true);
check('the WAN is numbered from the shipped band instead',
	int(uci.get('network', 'WAN3', 'ip4table')) >= 9000, true);

ubusView.call('unbind', { id: 'zeroed' });
uci.delete('network', 'WAN3', 'ip4table');

// Back to the band the rest of this file is written against.
uci.set(PACKAGE, 'main', 'wan_table_base', '8000');

// An edit carries the section's own table forward and never reaches the
// allocator, so the check must not answer for one either. WAN3 is the case that
// shows it: its option is taken away after the bind, so a check that asked the
// router instead of the section would offer to allocate all over again - and on
// a router whose band sits on a pool window it would refuse an edit outright.
ubusView.call('bind', { id: 'kept', ip: '192.0.2.53', wan: 'WAN3' });
uci.delete('network', 'WAN3', 'ip4table');

let keptCheck = bindCheckCtl.bindCheck({ id: 'kept', ip: '192.0.2.54', wan: 'WAN3' });

check('an edit is checked against the table its section already holds',
	findingOn(keptCheck, 'table'), null);

// And an edit that moves the binding to another WAN does not carry that number
// across. Carried, the preparation writes it onto the new interface too, and two
// WANs put their default routes in one table while every row reads bound.
let keptTable = uci.get(PACKAGE, 'kept', 'table');

check('the binding is stamped with a table on its first WAN', keptTable != null, true);

ubusView.call('bind', { id: 'kept', ip: '192.0.2.53', wan: 'WAN1' });

check('moving it to another WAN takes the number that WAN owns',
	uci.get(PACKAGE, 'kept', 'table'), '10001');
check('and not the one the old WAN owned',
	uci.get(PACKAGE, 'kept', 'table') != keptTable, true);

ubusView.call('unbind', { id: 'kept' });

// The priority half of the same rule. A section keeps its number for as long as
// it exists, so a check that searched for a free one named a number the write
// would not use - and, on a band with nothing free in it, refused an edit that
// `bind` accepts.
ubusView.call('bind', { id: 'first', ip: '192.0.2.55', wan: 'WAN0', lan: 'lan' });
ubusView.call('bind', { id: 'second', ip: '192.0.2.56', wan: 'WAN0', lan: 'lan' });

let firstPref = uci.get(PACKAGE, 'first', 'pref');
let secondPref = uci.get(PACKAGE, 'second', 'pref');

check('two bindings take two priorities', firstPref != secondPref, true);

ubusView.call('unbind', { id: 'first' });

let heldPref = bindCheckCtl.bindCheck({ id: 'second', ip: '192.0.2.57', wan: 'WAN0', lan: 'lan' });

check('an edit is not offered a new priority at all', findingOn(heldPref, 'pref'), null);

// While a create still is, which is what keeps the assertion above from being
// satisfied by a branch that never speaks.
let fresh = bindCheckCtl.bindCheck({ id: 'fresh', ip: '192.0.2.58', wan: 'WAN0', lan: 'lan' });

says('and a create is told the number it would be stamped with',
	findingOn(fresh, 'pref').detail, /stamped with ip rule priority [0-9]+/);

ubusView.call('unbind', { id: 'second' });

// A write that takes a priority a *later* section already holds. `readDirect`
// settles a collision by file order - first keeps the claim, the reason goes on
// the one after it - so the section written here reads back perfectly clean and
// the other one stops reading. `bind` verified only its own section, printed its
// receipt and answered ok; the neighbour lost its rule at the next pass and the
// only trace anywhere was one syslog line. `bind_check` refuses this case, so
// the check and the write disagreed about the one thing they exist to agree on.
ubusView.call('bind', { id: 'earlier', ip: '192.0.2.61', wan: 'WAN0', lan: 'lan', pref: 19500 });
ubusView.call('bind', { id: 'later', ip: '192.0.2.62', wan: 'WAN0', lan: 'lan', pref: 19501 });

let stolen = ubusView.call('bind', { id: 'earlier', ip: '192.0.2.61', wan: 'WAN0', lan: 'lan', pref: 19501 });

check('a write that would take another binding off the router is refused', stolen.ok, false);
says('and names the binding it would have taken', stolen.reason, /binding later/);
check('and the section it tried to write is put back as it was',
	uci.get(PACKAGE, 'earlier', 'pref'), '19500');

// And put back *where* it was. libuci appends a section it is asked to create,
// so a restore that deleted the section first moved it behind the one it had
// been refused for colliding with - and `readDirect` awards a contested
// priority to whichever it reaches first. A call answering "was not written"
// used to hand the priority to the other binding, which at the next pass took
// the rule off one address and gave it to the other: a failure caused by an
// edit the operator had been told had failed.
let order = [];
uci.foreach(PACKAGE, 'direct', (section) => {
	push(order, section['.name']);
});

check('and in the place it was, not at the end of the file',
	index(order, 'earlier') < index(order, 'later'), true);

// And carrying exactly what it carried, which is both halves of one loop. An
// option the section held is put back; an option the refused write *added* is
// taken away again. Named field by field, the restore knew only the options this
// package models - so it dropped whatever else was on the section and invented
// `option enabled` and `option when_down` on one that had neither.
uci.delete(PACKAGE, 'earlier', 'name');

let dropped = ubusView.call('bind', { id: 'earlier', name: 'Renamed', ip: '192.0.2.61', wan: 'WAN0', lan: 'lan', pref: 19501 });

check('a second refused edit is still refused', dropped.ok, false);
check('and the option that write added is gone with it',
	uci.get(PACKAGE, 'earlier', 'name'), null);

ubusView.call('unbind', { id: 'earlier' });
ubusView.call('unbind', { id: 'later' });

// A LAN name that is a device rather than a section. `refuseDirect` refuses it
// on the read-back for ever, and the only gate the write had was `lanChoice`'s
// unknown-interface finding - which is deliberately a *warning* on an edit that
// resends the section's own value, so a LAN renamed last week does not lock
// somebody out of the row. A section carrying `option lan 'br-lan'` is exactly
// the row an operator opens, because the reader has already refused it: the
// check said yes, the write committed to flash and rolled itself back.
uci.set(PACKAGE, 'bridged', 'direct');
uci.set(PACKAGE, 'bridged', 'ip', '192.0.2.63');
uci.set(PACKAGE, 'bridged', 'wan', 'WAN0');
uci.set(PACKAGE, 'bridged', 'lan', 'br-lan');
uci.set(PACKAGE, 'bridged', 'pref', '19510');
uci.set(PACKAGE, 'bridged', 'table', '10000');

let bridged = bindCheckCtl.bindCheck({ id: 'bridged', ip: '192.0.2.63', wan: 'WAN0', lan: 'br-lan' });

check('a LAN that names a device rather than a section is refused', bridged.ok, false);
says('in the words the reader refuses it in',
	findingOn(bridged, 'lan').detail, /br-lan is not a UCI interface name/);
check('and the write refuses it too',
	ubusView.call('bind', { id: 'bridged', ip: '192.0.2.63', wan: 'WAN0', lan: 'br-lan' }).ok, false);

uci.delete(PACKAGE, 'bridged');

// The word a section already carries, which an edit that says nothing about it
// carries forward. Read only when the caller sent one, the check answered
// "nothing to refuse" about a section whose own `when_down` the write would
// commit back and then refuse itself on.
uci.set(PACKAGE, 'dropper', 'direct');
uci.set(PACKAGE, 'dropper', 'ip', '192.0.2.64');
uci.set(PACKAGE, 'dropper', 'wan', 'WAN0');
uci.set(PACKAGE, 'dropper', 'lan', 'lan');
uci.set(PACKAGE, 'dropper', 'when_down', 'drop');
uci.set(PACKAGE, 'dropper', 'pref', '19511');
uci.set(PACKAGE, 'dropper', 'table', '10000');

let keptWord = bindCheckCtl.bindCheck({ id: 'dropper', ip: '192.0.2.64', wan: 'WAN0' });

check('a word the section carries is checked even when the call does not send one',
	keptWord.ok, false);
says('naming the two answers there are',
	findingOn(keptWord, 'when_down').detail, /neither hold nor fallback/);

uci.delete(PACKAGE, 'dropper');

// The one sentence about the band that a person reads. Every other reader was
// moved onto the setting and this one went on quoting the compiled-in constant,
// so a router whose band had been moved was told a number nothing on it uses.
let unnumbered = bindCheckCtl.bindCheck({ id: 'later', ip: '192.0.2.47', wan: 'WAN3' });

says('the check names the band this router allocates from',
	findingOn(unnumbered, 'table').detail, /from 8000 upwards/);

// eth4 carries four WANs: WAN2 on the port itself, and f0101, f0102 and spare9
// on macvlan slots of it. WAN2 is bound one to one by `picker` above, so an
// instance over that carrier gets the other three and not the WAN somebody
// reserved.
// On the other LAN, because `home` above already binds the whole of `lan` and
// two instances deciding one address is a refusal in its own right.
// What the check promises about routing tables, which the write does not decide
// one way for every WAN. `ensureWanTable` asks `pools.memberOf` before it asks
// the band, and leaves an `option ip4table` already in the file exactly where it
// is - while this sentence interpolated `wan_table_base` for all of them, so a
// pool member was promised a number out of a band its pool owns nothing in. The
// binding half of that was repaired in this release and the instance half was
// left quoting the setting.
uci.set('network', 'spare9', 'ip4table', '8500');

let promised = findingsCtl.instanceCheck({ id: 'pooled', lan: 'LAN_WIRED', carrier: 'eth4' });

says('a WAN already numbered in the file keeps that number and is not rewritten',
	detailsOn(promised, 'tables'), /spare9 \(8500\)/);
says('and a pool session is promised the number its own pool derives',
	detailsOn(promised, 'tables'), /f0102 \(pool f0, table 10102\)/);

uci.delete('network', 'spare9', 'ip4table');

says('while a WAN in no pool is promised one out of the band in force',
	detailsOn(findingsCtl.instanceCheck({ id: 'pooled', lan: 'LAN_WIRED', carrier: 'eth4' }), 'tables'),
	/spare9. Each is given one from 8000 upwards/);

// And nothing at all is promised when the band has nothing left in it. The same
// question `bindCheck` asks before it offers a number, and the allocator asks
// before it hands one out - unasked here, the check said ok, the page said the
// router had prepared the instance, and the preparation then stopped on the first
// WAN there was nothing to give. A router upgraded from 2.4.x is exactly this:
// `wan_table_base 10000` beside a pool whose window starts at 10000.
uci.set(PACKAGE, 'main', 'wan_table_base', '10000');

let noBand = findingsCtl.instanceCheck({ id: 'pooled', lan: 'LAN_WIRED', carrier: 'eth4' });

check('an instance is refused when the band has nothing left to give', noBand.ok, false);
says('and the sentence names the band and the window it is inside',
	detailsOn(noBand, 'tables'), /10000-10999.*f0 \(10000-14094\)/);

// And switched off it is a warning, like the other six errors about running. A
// section written off is never handed to `prepareInstance` and allocates no table
// at all - so as an error this refused every edit of an instance whose pool held
// one untabled WAN, the Stop included, on a router upgraded from 2.4.x into a
// band a pool window had swallowed. Over a number the instance form cannot reach.
let noBandOff = findingsCtl.instanceCheck({ id: 'pooled', lan: 'LAN_WIRED', carrier: 'eth4', enabled: false });

check('a band with nothing left in it does not refuse a switched-off instance',
	noBandOff.ok, true);
says('while the row still says what is wrong',
	detailsOn(noBandOff, 'tables'), /10000-10999.*f0 \(10000-14094\)/);

uci.set(PACKAGE, 'main', 'wan_table_base', '8000');

let over = ubusView.call('instance_set', { id: 'pooled', lan: 'LAN_WIRED', carrier: 'eth4' });

// A carrier that also carries one of this router's own LANs. Every binding path
// refuses that interface; the instance path handed it to the pool as a WAN and
// `prepareInstance` would have given it `option ip4table` and reloaded netifd -
// which takes the LAN's subnet out of the main table and cuts it off from the
// router and from every other LAN.
let ontoLan = findingsCtl.instanceCheck({ id: 'wrongside', lan: 'lan', carrier: 'eth0' });

check('an instance whose carrier carries a LAN of this router is refused', ontoLan.ok, false);
says('and the refusal names the LAN and why it is one',
	findingOn(ontoLan, 'carrier').detail, /LAN_WIRED sits on eth0/);

// And the other half of that gate, which this release got wrong in the shape
// that matters most: the refusal was unconditional, and every path that stops an
// instance resends the carrier the section already has - the module reloads the
// section before writing it, LuCI's toggle posts the whole row, and `bmwan
// instance set --off` merges onto the previous section. So the one instance the
// warning exists for became the one instance nobody could switch off, on a
// router where 2.4.x could. A section that is off has no pool, is never handed
// to `prepareInstance` and stamps no `option ip4table` on anything.
//
// Every error here is about what an instance would do while it is running, and
// a section written switched off does none of it - so all of them are warnings
// while it is off, not just the carrier one. That is the whole class rather than
// its first instance: the carrier was found in one round and the range overlap
// with `home` in the next, and both are the same sentence about a section the
// pass will not look at.
//
// `home` stays on deliberately, so `wrongside` on `lan` collides with it too and
// the spec below carries at least two errors while it is in force.
let offCheck = findingsCtl.instanceCheck({ id: 'wrongside', lan: 'lan', carrier: 'eth0', enabled: false });

check('the same instance switched off is not refused for its carrier',
	findingOn(offCheck, 'carrier').level, 'warning');
check('nor for the LAN another instance already holds',
	findingOn(offCheck, 'range_from').level, 'warning');
check('so a check of it passes', offCheck.ok, true);

check('while in force it is refused',
	findingsCtl.instanceCheck({ id: 'wrongside', lan: 'lan', carrier: 'eth0', enabled: true }).ok, false);

uci.set(PACKAGE, 'wrongside', 'instance');
uci.set(PACKAGE, 'wrongside', 'enabled', '1');
uci.set(PACKAGE, 'wrongside', 'lan', 'lan');
uci.set(PACKAGE, 'wrongside', 'carrier', 'eth0');
// Its own priority group and catch-all table, because a section written by hand
// without them takes the shipped defaults and collides with `home` - and while
// that collision is one more error this write has to survive, a fixture whose
// numbers are nobody's is one fewer thing to explain.
uci.set(PACKAGE, 'wrongside', 'rule_pref_base', '21000');
uci.set(PACKAGE, 'wrongside', 'catch_all_pref', '31000');
uci.set(PACKAGE, 'wrongside', 'catch_all_table', '240');

let stopped = ubusView.call('instance_set', { id: 'wrongside', lan: 'lan', carrier: 'eth0', enabled: false });

check('and it can be stopped, which is what this release had made impossible', stopped.ok, true);
check('with the file saying so', uci.get(PACKAGE, 'wrongside', 'enabled'), '0');

uci.delete(PACKAGE, 'wrongside');
reloadCtl.load();

// A section the reader has already thrown out claims nothing - the rule
// `config.uc` applies to this same comparison. Counted here, an appended bare
// `config instance` took the shipped catch-all default, was refused for it, and
// from then on every edit of the instance that legitimately holds that number was
// refused too, the Stop included.
//
// `home` is switched off around this so that `ghost` is refused for its own
// fields and for nothing else: on the same LAN and in force, the reader refuses
// it for the scope instead, which is a different sentence and a different test.
uci.set(PACKAGE, 'home', 'enabled', '0');

uci.set(PACKAGE, 'ghost', 'instance');
uci.set(PACKAGE, 'ghost', 'lan', 'lan');
uci.set(PACKAGE, 'ghost', 'carrier', 'eth0');
uci.set(PACKAGE, 'ghost', 'catch_all_pref', '30000');
uci.set(PACKAGE, 'ghost', 'rule_pref_base', '20000');
// Refused by the reader on its own fields, so it claims nothing.
uci.set(PACKAGE, 'ghost', 'catch_all_table', '999999');

reloadCtl.load();

check('a section the reader refuses does not hold a catch-all priority',
	findingOn(findingsCtl.instanceCheck({ id: 'home', lan: 'lan', carrier: 'eth9' }), 'catch_all_pref'), null);

// While a section that is in force still does, which keeps the line above from
// being satisfied by a comparison that never fires.
uci.delete(PACKAGE, 'ghost', 'catch_all_table');
reloadCtl.load();

says('while one that is in force does',
	findingOn(findingsCtl.instanceCheck({ id: 'home', lan: 'lan', carrier: 'eth9' }), 'catch_all_pref').detail,
	/already instance ghost/);

uci.delete(PACKAGE, 'ghost');
uci.set(PACKAGE, 'home', 'enabled', '1');
reloadCtl.load();

// But only the findings that are about running. The reader's own `refuse()` has
// no `enabled` gate at all, so a section it will reject has to be rejected here
// too whatever the switch says - lowered wholesale, `instance_check` answered ok
// for a section that can never be written, and `instance_set` committed it to
// flash, failed its own read-back and committed a second time to undo itself.
let offButBroken = findingsCtl.instanceCheck({ id: 'nocarrier', lan: 'LAN_WIRED', carrier: '', enabled: false });

check('a switched-off spec the reader would refuse is still refused', offButBroken.ok, false);
says('in the words the field itself uses',
	findingOn(offButBroken, 'carrier').detail, /no carrier is set/);

// And the disagreement between netifd and the file is a warning, not a refusal.
// It is not a property of the spec, nothing on this page writes
// /etc/config/network, and the write itself only logs it - as an error it
// refused every edit of a running instance and `start` with it, so an instance
// could be stopped and never started again over a number this form cannot reach.
uci.set('network', 'f0101', 'ip4table', '10999');

let disagreeing = findingsCtl.instanceCheck({ id: 'pooled', lan: 'LAN_WIRED', carrier: 'eth4' });

check('a WAN numbered two ways does not refuse the instance', disagreeing.ok, true);
says('and the row says which WAN and both numbers',
	detailsOn(disagreeing, 'tables'), /f0101 \(netifd 10101, the file 10999\)/);

uci.set('network', 'f0101', 'ip4table', '10101');

check('an instance over a carrier that carries something is written', over.ok, true);
check('and the section is an instance', uci.get(PACKAGE, 'pooled'), 'instance');

// What fw4 will render, not what is in the file.
//
// `prepareInstance` is reached only by an instance that is on, and a switched-off
// one still reports what the router holds for it - so a `bmw_` section somebody
// had switched off by hand was counted, and the reply said one firewall
// forwarding let the LAN out over the pool while fw4 was dropping every packet.
uci.set('firewall', 'bmw_pooled_0', 'forwarding');
uci.set('firewall', 'bmw_pooled_0', 'src', 'lan');
uci.set('firewall', 'bmw_pooled_0', 'dest', 'wan');
uci.set('firewall', 'bmw_pooled_0', 'enabled', '0');

let countedOff = ubusView.call('instance_set', { id: 'pooled', lan: 'LAN_WIRED', carrier: 'eth4', enabled: false });

check('a section fw4 would drop is not counted as a forwarding',
	countedOff.prepared.forwardings, 0);

// While the same section fw4 would render is, which is what keeps the line above
// from being satisfied by a count that is always nought.
uci.delete('firewall', 'bmw_pooled_0', 'enabled');

let countedOn = ubusView.call('instance_set', { id: 'pooled', lan: 'LAN_WIRED', carrier: 'eth4', enabled: false });

check('while one it would render is', countedOn.prepared.forwardings, 1);

// And an instance that is on is the only one whose sections are rewritten at all:
// this pool sits in no firewall zone, so there is nothing here to forward and the
// section goes.
let swept = ubusView.call('instance_set', { id: 'pooled', lan: 'LAN_WIRED', carrier: 'eth4', enabled: true });

check('an instance that is on counts what it wrote', swept.prepared.forwardings, 0);
check('and the section nothing wanted is gone', uci.get('firewall', 'bmw_pooled_0'), null);

// The whole of the crash, and the whole of the band plumbing behind it. Two
// WANs on one carrier, neither with a table, and they must be numbered by
// different rules: the pool's session takes the pool's own number, because the
// pool derives it and would overwrite anything else on its next pass, and the
// WAN that belongs to nobody takes one out of the band in force.
check('a pool session is given the number the pool derives for it',
	uci.get('network', 'f0102', 'ip4table'), '10102');

let gave = int(uci.get('network', 'spare9', 'ip4table'));

check('a WAN in no pool is given one too', gave > 0, true);
check('out of the band this router allocates from, not the shipped one',
	gave >= 8000 && gave < 9000, true);

let overList = infoCtl.wanList();

check('the instance is given the sessions on its carrier',
	wanRow(overList, 'f0101').instance, 'pooled');
check('and not the WAN a one-to-one binding holds',
	wanRow(overList, 'WAN2').instance, '');

// And the pass itself, which is the half none of this was ever proved on. The
// exclusion reached every surface and the line that actually hands WANs to
// clients had no fixture behind it: `wanbind-scale.uc` runs a pass with
// instances in it and seats nobody, so the one line the feature lives on was the
// one line with no teeth.
//
// eth4 carries four WANs - WAN2, f0101, f0102 and spare9 - and `picker` holds
// WAN2 one to one, so the pool the pass computes has three in it. Four means the
// pass is still handing out a line somebody reserved.
let passed = passCtl.pass();
let ours = null;

for (let one in passed) {
	if (one.instance == 'pooled')
		ours = one;
}

check('the pass reaches the new instance', ours != null, true);
check('and it works on the LAN it was given', ours.lan, '198.51.100.0/24');
check('with every WAN on the carrier but the one a binding reserved', ours.wans, 3);

// ------------------------------------------------ pinning a client to a line
//
// `pin`, `reassign`, `unassign`, `release` and `assignments` had no probe at all.
// The ubus surface a person actually presses was the half of this daemon nothing
// was driving, which is how the two faults below sat here unseen.
//
// Two more lines in this pool given routing tables by netifd, so that there is
// somewhere else for a client to go. With one usable line the fall-through below
// cannot happen at all, and the probe would be exercising the empty-pool refusal
// while claiming to test the receipt.
for (let one in router) {
	if (one.interface == 'f0102')
		one.ip4table = '10102';

	if (one.interface == 'spare9')
		one.ip4table = '8500';
}

passCtl.pass();

// A pin onto a line that can take the client, first - so that the refusal below
// cannot be satisfied by a `pin` that fails for some other reason, which is how
// this probe would otherwise have passed while proving nothing. It caught two
// wrong fixtures already: a line taken DOWN loses its table and is refused a
// dozen lines earlier, at a branch that has nothing to do with any of this.
// Onto f0101, deliberately NOT the line the refusal below asks for: `pin` starts
// by unbinding the client, which hands its OWN line back to the free pool, so a
// client pinned to the line it is already sitting on can never diverge and the
// probe would prove nothing.
let takes = seatsCtl.pin({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02', wan: 'f0101' });

check('a pin onto a line that can take the client is taken', takes.ok, true);
check('and the receipt names that line', takes.wan, 'f0101');

// And now one that cannot. `st.tables` carries every WAN in the pool that has a
// routing table, including the ones `wans.usable()` refuses - down, dialling, or
// up for less than `wan_warn_uptime` - so the table test at the top of `pin` is
// not a promise that the line can seat anybody. `engine.bind` treats `prefer` as
// a preference: `poolPickNamed` answers null for a line that is not free and it
// falls straight through to `poolTakeAny`.
//
// Answered with the name it was ASKED for, `pin` reported a move that had not
// happened and logged it as done, while the only durable record - `st.sticky` -
// held the line the engine had really chosen. So no later pass ever moved the
// client to where the button said it already was, and the row went on showing it
// there.
// Dialling: the session has dropped and is coming back, which for a PPPoE pool
// is the ordinary state of a line several times a day. It keeps its routing
// table, so it stays in `st.tables` - the second loop in `drain` adds a table for
// every pool WAN that has one, handed out or not - and `wans.usable()` refuses
// it, because a session that is redialling carries nothing yet. That gap between
// the two is exactly what the table test at the top of `pin` does not close.
for (let one in router) {
	if (one.interface == 'f0102')
		one.pending = true;
}

passCtl.pass();

let elsewhere = seatsCtl.pin({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02', wan: 'f0102' });

check('a pin onto a line that cannot take the client is not reported as taken',
	elsewhere.ok, false);
check('and the receipt names the line it is on, not the one that was asked for',
	elsewhere.wan != 'f0102', true);
says('and says why that line could not have it',
	elsewhere.reason, /not one of the lines this instance can hand out right now/);

// And the same question again with somebody sitting on the line, which is the
// whole shape of the fault: `engine.unbind` hands a line back to the free pool
// unconditionally, so evicting the occupant of a line the daemon will not hand
// out made that line pickable and the pin was GRANTED - while the identical pin
// onto the identical line was refused when it was empty. Whether a client could
// be put somewhere it cannot work depended on whether somebody else happened to
// be sitting there, and that somebody was taken off a working line to do it.
seed('/tmp/dhcp.leases',
	'0 aa:bb:cc:dd:ee:01 192.0.2.41 laptop *' + chr(10) +
	'0 aa:bb:cc:dd:ee:02 198.51.100.77 roamer *' + chr(10) +
	'0 aa:bb:cc:dd:ee:04 198.51.100.78 second *' + chr(10));

for (let one in router) {
	if (one.interface == 'f0102')
		delete one.pending;
}

passCtl.pass();

let holder = seatsCtl.pin({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:04', wan: 'f0102' });

check('a second client takes the line', holder.ok, true);

for (let one in router) {
	if (one.interface == 'f0102')
		one.pending = true;
}

passCtl.pass();

let occupied = seatsCtl.pin({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02', wan: 'f0102' });

check('a pin onto a dialling line is refused when somebody is sitting on it too',
	occupied.ok, false);
check('and nobody was evicted to find that out', occupied.evicted, null);

// The healthy version of the same press: the line is usable, somebody is on it,
// and the pin displaces them. Both halves of that displacement were invisible -
// the reply described only the pinned client, and the evicted one was left in
// the queue for the timer, blackholed by the fail-closed catch-all, while the
// line the pinned client had just vacated sat free and healthy.
for (let one in router) {
	if (one.interface == 'f0102')
		delete one.pending;
}

passCtl.pass();

let displacing = seatsCtl.pin({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02', wan: 'f0102' });

check('a pin onto an occupied line is taken', displacing.ok, true);
check('and the reply says who was moved off it to make room',
	displacing.evicted, 'aa:bb:cc:dd:ee:04');

// `reassign` answers `from` only for a client that has a WAN, which is the
// cheapest way to ask whether the evicted one was seated again.
check('and that client has a line again rather than waiting for the timer',
	seatsCtl.reassign({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:04' }).from != null, true);

// And the line a client is moved OFF must not be handed to the next arrival when
// the pass had refused to hand it out.
//
// `engine.unbind` returns a client's line to the free pool, and `pin`, `reassign`
// and `unassign` all unbind without running a pass afterwards - so a line the
// pass had deliberately kept out came straight back the moment somebody moved off
// it. Worse, it came back at the FRONT: `poolTakeAt` swaps the tail into the
// vacated slot, so the readmitted line is the next one handed out. Every reader
// drew from that pool - `pin`'s own re-seat of the client it had just evicted, and
// `reconcile.lease`, which runs on every DHCP lease this router hands out. Gating
// `pin` alone left the fact with several judges; it belongs to `poolPut`.
//
// ee:02 is on f0102 from the pin above. f0102 starts redialling, and ee:02 is
// pinned away onto f0101 - which is the unbind that used to poison the pool.
for (let one in router) {
	if (one.interface == 'f0102')
		one.pending = true;
}

passCtl.pass();

seatsCtl.pin({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02', wan: 'f0101' });

let arriving = leaseEvents.lease({ action: 'add', mac: 'aa:bb:cc:dd:ee:05', ip: '198.51.100.79' });

let seatedOn = '';
let acted = '';
for (let one in (arriving.handled ?? [])) {
	if (one.instance == 'pooled') {
		seatedOn = one.wan;
		acted = one.action;
	}
}

check('an arriving client is not seated on the line a pin just emptied',
	seatedOn == 'f0102', false);

// Every healthy line in this pool is carrying somebody, so the honest answer is
// that the client waits. Asserted as the ACTION rather than as "seated
// somewhere": with the readmitted line in the pool this said `bound`, and a test
// that only asked "not f0102" would have passed the day the fast path stopped
// seating anybody at all.
check('and the fast path queues it instead of inventing a line', acted, 'queued');

for (let one in router) {
	if (one.interface == 'f0102')
		delete one.pending;
}

passCtl.pass();

seed('/tmp/dhcp.leases',
	'0 aa:bb:cc:dd:ee:01 192.0.2.41 laptop *' + chr(10) +
	'0 aa:bb:cc:dd:ee:02 198.51.100.77 roamer *' + chr(10));

// --------------- a reassign that had nowhere to go, and the pass that seats it
//
// `reassign` is "forget the sticky choice, and ask for anything but the line it
// has". When there is nowhere to put the client it defers - `ok:true` with
// `wan:null`, which the module reports as one client now waiting - and the second
// half of that instruction is all that is left. It lived on `device.avoid`, which
// `remap` also sets and relies on a later pass honouring, and which `drain` and
// `reconcile.lease` both clear only AFTER a bind that succeeded.
//
// `reassign` cleared it unconditionally, before it had even tested whether the
// bind worked - so the one press that had nowhere to go was answered "moved" and
// the next pass put the client straight back on the line it was moved off.
//
// The other two clients are held out so the pass below has exactly one client to
// seat: which line a queue of three gets is the pool order's business, and
// pinning that here would test something else.
seatsCtl.unassign({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:04' });
seatsCtl.unassign({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:05' });

check('the client is on the line it will be moved off',
	seatsCtl.pin({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02', wan: 'f0101' }).ok, true);

for (let one in router) {
	if (one.interface == 'f0101' || one.interface == 'f0102' || one.interface == 'spare9')
		one.pending = true;
}

passCtl.pass();

let deferred = seatsCtl.reassign({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02' });

check('a reassign with every line dialling has nowhere to put the client',
	deferred.wan, null);
check('and says which line it came off', deferred.from, 'f0101');

for (let one in router) {
	if (one.interface == 'f0101' || one.interface == 'f0102' || one.interface == 'spare9')
		delete one.pending;
}

passCtl.pass();

// `from` is the line it is on now. Read through `reassign` because that is the
// only surface here that reports a client's current line, and this one is the
// last word on it in this block.
check('the pass that seats it in the end still avoids the line it was moved off',
	seatsCtl.reassign({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02' }).from != 'f0101', true);

seatsCtl.release({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:04' });
seatsCtl.release({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:05' });

passCtl.pass();

// ------------------------- every line in the pool dialling at the same time
//
// The state the pool's gate exists for, and the state it used to disarm itself
// in. `drain` writes `st.usableWans` from the lines `wans.usable()` accepts, so
// a pass where none of them qualify stores an EMPTY map - and an emptiness test
// cannot tell "nobody has looked yet" from "the answer is none of them". Read
// that way the gate switched off exactly here, one `unassign` handed the dead
// line straight back to the pool, and the next arrival was bound onto a table
// with no default route and reported bound on every surface.
//
// `pin` was never the way in: its own gate refuses every line when the map is
// empty. `unassign` has no gate of its own, which is why this is the press that
// reaches it. This is the round-19 probe with the second healthy line taken away,
// which is the fixture that would have caught it the first time.
for (let one in router) {
	if (one.interface == 'f0101' || one.interface == 'f0102' || one.interface == 'spare9')
		one.pending = true;
}

passCtl.pass();

seatsCtl.unassign({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02' });

let deadPool = leaseEvents.lease({ action: 'add', mac: 'aa:bb:cc:dd:ee:06', ip: '198.51.100.80' });

let deadAction = '';
for (let one in (deadPool.handled ?? [])) {
	if (one.instance == 'pooled')
		deadAction = one.action;
}

check('with every line in the pool dialling, an arriving client is not bound to one',
	deadAction, 'queued');

seatsCtl.release({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02' });

for (let one in router) {
	if (one.interface == 'f0101' || one.interface == 'f0102' || one.interface == 'spare9')
		delete one.pending;
}

passCtl.pass();

// ------------------------------- the pools switched off through the other door
//
// `settingsSet` turning the switch off flushes every instance, and `flush()`
// clears `st.ready`, which is what makes the fast path refuse. `reloadConfig` is
// the other door onto the same switch - `reload_service` over ubus, and so
// `/sbin/reload_config`, a hand `uci commit bm_wanbind`, and LuCI's Save & Apply
// - and it keeps every instance's state verbatim, `st.ready` included. So the
// pass did nothing while the fast path went on seating every client that asked.
let ruledBefore = length(rtnl.kernelRules());

uci.set(PACKAGE, 'main', 'enabled', '0');
reloadCtl.reloadConfig();

// The rules come off, whichever door the switch is reached through. `settingsSet`
// always did this; this door kept every instance's state verbatim and flushed
// nothing, which was merely untidy while the fast path still seated clients - and
// became an outage the moment that path was closed, because then NOTHING was left
// to maintain a LAN that was still fenced into a table nobody was filling.
check('switching the pools off through this door takes the rules off too',
	length(rtnl.kernelRules()) < ruledBefore, true);

// And the seating that described them goes with them. `flush` cleared `st.ready`,
// which stops the pass and the fast path, and left `devices`, `wanOwners` and the
// pool exactly as the last pass built them - so every read-only surface went on
// answering out of a router that no longer exists, and `assignments` is the row
// source the pin and reassign buttons hang off.
check('and the seating that described them is dropped with them',
	length(seatsCtl.assignments('pooled').assignments), 0);

let switchedOff = leaseEvents.lease({ action: 'add', mac: 'aa:bb:cc:dd:ee:07', ip: '198.51.100.81' });

let offAction = '';
for (let one in (switchedOff.handled ?? [])) {
	if (one.instance == 'pooled')
		offAction = one.action;
}

check('with the pools switched off, the fast path seats nobody', offAction, '');

// And the buttons that write refuse too. `pass()` skips the instance half while
// the switch is off, so a rule written now outlives every later pass - and it is
// written over a router whose fail-closed catch-all has just been taken off.
check('a pin refuses while the pools are switched off',
	seatsCtl.pin({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02', wan: 'f0101' }).ok, false);
check('and so does a reassign',
	seatsCtl.reassign({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02' }).ok, false);

// ------------------------- lifting a hold on a client nobody remembers
//
// Lifting a hold has to work with the pools off - it is a decision, not a rule,
// and `unassign` is not gated for the same reason. But the flush that switching
// off ran emptied the device table, so `release` enqueued a MAC the daemon knows
// nothing about, and `waiting()` then listed a row with no address and no host
// on a page that offers Pin and Reassign against it.
check('the seating is empty here, which is the case this is about',
	length(seatsCtl.assignments('pooled').assignments), 0);

seatsCtl.unassign({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:04' });

let lifted = seatsCtl.release({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:04' });

check('a hold on a client the daemon no longer remembers is lifted', lifted.ok, true);
check('and it says the client was not queued', lifted.queued, false);
check('and no ghost row is waiting', seatsCtl.waiting('pooled', {}).counts.queued, 0);
check('and the hold is gone', seatsCtl.waiting('pooled', {}).counts.held, 0);
check('releasing a client that is not held is still refused',
	seatsCtl.release({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:04' }).ok, false);

// On `ok` alone those two prove nothing here: the flush that switching off ran
// emptied the device table, so both calls fall out one test LATER on a MAC the
// daemon no longer remembers. The gate is only witnessed by what it SAYS.
says('and says it is the switch, not the client',
	seatsCtl.pin({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02', wan: 'f0101' }).reason,
	/pools are switched off/);
says('the reassign too',
	seatsCtl.reassign({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02' }).reason,
	/pools are switched off/);
says('and it is asked before the client is looked up at all',
	seatsCtl.pin({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:ff', wan: 'f0101' }).reason,
	/pools are switched off/);

uci.set(PACKAGE, 'main', 'enabled', '1');
reloadCtl.reloadConfig();

// A flush leaves nothing seated, so the pass is what puts the router back - which
// is exactly what the switch coming back on has to mean.
passCtl.pass();

// And with it back on the same event is answered, which is what keeps the line
// above from being satisfied by a fast path that has stopped working.
let backOn = leaseEvents.lease({ action: 'add', mac: 'aa:bb:cc:dd:ee:07', ip: '198.51.100.81' });

let onAction = '';
for (let one in (backOn.handled ?? [])) {
	if (one.instance == 'pooled')
		onAction = one.action;
}

check('and with it back on the same event is answered', length(onAction) > 0, true);

for (let one in router) {
	if (one.interface == 'f0102') {
		delete one.pending;
		delete one.ip4table;
	}

	if (one.interface == 'spare9')
		delete one.ip4table;
}

passCtl.pass();

// `reassign` on a pool with no other line free. `engine.unbind` hands the
// client's own line straight back to the free pool, and `poolTakeAny` avoids it
// only when there is an alternative - `length(st.freeWans) > 1` - so with one
// entry the client lands exactly where it started. This answered `ok` with
// `from` and `wan` naming the same WAN, logged "moved from f0101 to f0101", and
// `bmwan` printed that and exited 0. The same shape `pin` was repaired for.
//
// Not a no-op either: the rule is torn down and rewritten, and `st.sticky` is
// deleted before the bind so the engine reads the client as moved and re-stamps
// `st.assignedAt` - restarting the "assigned since" clock on every surface for a
// client that never went anywhere.
// Seated first, on the one line left with a routing table. `reassign` refuses a
// client that has no WAN a dozen lines earlier, and both assertions below pass
// on that answer while proving nothing - which is exactly what they did.
check('the client is on the one line left with a table',
	seatsCtl.pin({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02', wan: 'f0101' }).ok, true);

// ---------------- an instance that is not ready because the LAN lost its address
//
// The other family the gate is for, and the one it was never asked about. A pass
// that cannot read the LAN's subnet sets `ready = false` and returns BEFORE
// `refreshDevices`, so the device table, the routing tables and the pool are all
// still exactly as the last good pass left them - the client is still seated and
// its rule is still on the router. The old sentence told the operator there were
// no rules on the router and the next pass would seat it, and both halves were
// false: the next pass takes the same early return until the LAN comes back.
let rulesBeforeNoLan = clientRules('198.51.100.');
let savedLan = null;

for (let one in router) {
	if (one.interface == 'LAN_WIRED') {
		savedLan = one['ipv4-address'];
		delete one['ipv4-address'];
	}
}

passCtl.pass();

check('the last pass\'s seating is still remembered while the LAN has no address',
	rowFor('pooled', 'aa:bb:cc:dd:ee:02') != null, true);
check('and its rule is still on the router', clientRules('198.51.100.') >= 1, true);

let noLan = seatsCtl.pin({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02', wan: 'f0101' });

check('a pin is refused while the LAN has no address', noLan.ok, false);
says('and the sentence says why the instance is not ready',
	noLan.reason, /LAN_WIRED has no IPv4 address/);
check('rather than claiming there are no rules on the router',
	match(noLan.reason, /has no rules on the router/) == null, true);
check('and nothing was written', clientRules('198.51.100.'), rulesBeforeNoLan);
says('and a reassign says the same',
	seatsCtl.reassign({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02' }).reason,
	/LAN_WIRED has no IPv4 address/);

// The same fact, asked through the door an operator actually looks at.
//
// `pin` is a button pressed once. The instance list is what somebody READS to
// decide whether to press it, and everything that draws it - `bmwan status`,
// `bmwan instances`, the app's rows - comes through `summary()`. That published
// `lastReason`, which only ever holds why a SEATING attempt failed: a pool with
// no free line, a WAN with no table of its own. It says nothing about an
// instance that is not ready at all, and it goes stale the moment the world
// moves. So the button and the list described the same router in two different
// ways, and the one a person reads first was the wrong one.
let listed = null;

for (let one in infoCtl.info().instances) {
	if (one.id == 'pooled')
		listed = one;
}

check('the instance is in the list at all', listed != null, true);
check('the list agrees it is not ready', listed.ready, false);
says('and gives the reason the button gave', listed.reason,
	/LAN_WIRED has no IPv4 address/);
check('not the last seating failure it happens to remember',
	match(listed.reason, /pool is full or unusable/) == null, true);

for (let one in router) {
	if (one.interface == 'LAN_WIRED')
		one['ipv4-address'] = savedLan;
}

passCtl.pass();

check('and with the address back a pin is taken again',
	seatsCtl.pin({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02', wan: 'f0101' }).ok, true);

let nowhere = seatsCtl.reassign({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02' });

check('a reassign with nowhere to go is not reported as a move', nowhere.ok, false);
check('and it says where the client still is', nowhere.wan, nowhere.from);
says('naming the pool rather than the client',
	nowhere.reason, /no other line free in this pool right now/);
check('and the client really is still on it', nowhere.from, 'f0101');

// A hold released by `pin` has to survive a restart.
//
// `engine.persist` returns on `!st.dirty` BEFORE it looks at `force` - `force`
// only bypasses the sixty-second interval, not the dirty gate. So a pin that did
// not otherwise move the client, which is exactly the case after `unassign` on
// the line it was already on, wrote nothing at all: the hold came back at the
// next restart and the client this call had just seated was held out of the pool
// again, by a decision the operator had already undone. `release()` next door
// does the same delete and sets `st.dirty` first, with a comment saying why.
let heldRules = clientRules('198.51.100.77');

check('the client has a rule on the router before the hold', heldRules >= 1, true);

seatsCtl.unassign({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02' });

check('the client is held out of the pool', seatsCtl.waiting('pooled', {}).counts.held, 1);

// A hold means no rule - that is what holding is - so the router has to agree,
// not just the device table.
check('and its rule is off the router', clientRules('198.51.100.77'), 0);
check('and its row is gone', rowFor('pooled', 'aa:bb:cc:dd:ee:02'), null);

seatsCtl.pin({ instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02', wan: 'f0101' });

check('and pinning it releases the hold', seatsCtl.waiting('pooled', {}).counts.held, 0);

// Rebuilt from /etc/bm/state, which is what procd does to this daemon whenever
// /etc/config/bm_wanbind changes.
reloadCtl.load();

check('and the hold is still gone after a restart',
	seatsCtl.waiting('pooled', {}).counts.held, 0);

// -------------------------- a flush of one instance, twice, on a two-instance
//                            router where both share a priority band
//
// `st.lanCidr` is the ONLY thing that tells one instance's rules from another's:
// `ruleset.flush` hands it to `ownedClientRules`, which without it keeps nothing
// but the priority range - and the reader refuses two instances sharing a
// `catch_all_pref` while permitting them to share `rule_pref_base`, which is
// 20000 for every instance this package creates. So a flush that has lost the
// subnet is the wide flush `bmwan flush --instance` refuses to perform, and it
// takes the sibling's clients off the router.
//
// The second press is the one that mattered: the first flush nulled the subnet
// on its way out, so the same button, pressed twice on a page that still shows
// the sibling's rows, was scoped and then blind.
passCtl.pass();

let siblingRules = clientRules('198.51.100.');

check('the sibling has client rules on the router to lose', siblingRules >= 1, true);
check('and home has a catch-all of its own', hasCatchAll('192.0.2.0/24'), true);

let siblingRows = length(seatsCtl.assignments('pooled').assignments);

let once = flushCtl.flush({ instance: 'home' });

check('flushing home once is taken', once.ok, true);
check('and leaves the sibling alone', clientRules('198.51.100.'), siblingRules);

// And the sibling's FENCE, which is not a rule and which nothing has ever
// looked at. `home` names table 253 and `pooled` takes the same one by default
// - config refuses a shared catch_all_pref and has never refused a shared
// catch_all_table, because sharing it is ordinary and intended. So the flush
// above emptied the table both instances point at, and `pooled`'s catch-all
// rule is still on the router pointing into nothing: every unassigned client
// on 198.51.100.0/24 now falls through to `main` and leaves by the router's own
// WAN, which is the one outcome the fail-closed default exists to make
// impossible.
check('the sibling\'s catch-all is still on the router', hasCatchAll('198.51.100.0/24'), true);
check('and the table it points into still fences the LAN',
	tableRoutes(253) >= 1, true);

// With netifd silent, so the ladder's second rung cannot answer either. This is
// the state the remembered subnet exists for: what the rules were written
// against is still known even when nothing else can say it. Without it the flush
// falls to the last rung, and on a router where nothing is actually wrong a Stop
// would be refused - or, worse, widened onto the sibling.
wansCtl.attach(null);

let twice = flushCtl.flush({ instance: 'home' });

check('a second flush of the same instance is still taken', twice.ok, true);
check('and still leaves the sibling alone', clientRules('198.51.100.'), siblingRules);
check('and the sibling\'s rows are still answered',
	length(seatsCtl.assignments('pooled').assignments), siblingRows);

wansCtl.attach(bus);
passCtl.pass();

check('and home\'s catch-all is back after the pass', hasCatchAll('192.0.2.0/24'), true);

// ---- and the same two presses on the instance that actually seats clients
//
// `home` fences its LAN and seats nobody, so a flush of it removes the fence
// and no client rules either way - which makes it unable to show what the
// remembered subnet is FOR. `pooled` has clients on the router, and there the
// two paths part: remembered, the flush is scoped to its own subnet and takes
// its own rules off; forgotten, rung 3 finds rules in the band that nothing can
// attribute - its own - and refuses the flush outright.
//
// So this is the press that a Stop, a Delete or a pool switch-off makes on a
// real router, and without the remembered subnet the second one does nothing at
// all on exactly the instance being stopped.
let ownRules = clientRules('198.51.100.');

check('the instance that seats clients has rules of its own', ownRules >= 1, true);

let ownOnce = flushCtl.flush({ instance: 'pooled' });

check('flushing it once is taken', ownOnce.ok, true);
check('and its own client rules come off', clientRules('198.51.100.'), 0);

passCtl.pass();

check('and a pass seats them again', clientRules('198.51.100.') >= 1, true);

wansCtl.attach(null);

let ownTwice = flushCtl.flush({ instance: 'pooled' });

check('a second flush with netifd silent is still taken', ownTwice.ok, true);
check('and takes its own client rules off as well', clientRules('198.51.100.'), 0);

wansCtl.attach(bus);
passCtl.pass();

check('and the pass puts them back', clientRules('198.51.100.'), ownRules);

// ------------------- and a flush that has no subnet to scope by at all
//
// `load()` builds every instance fresh, so `st.lanCidr` is null until the first
// pass fills it - while the rules that instance wrote are still on the router.
// The daemon has to reach for netifd the way `bmwan flush --instance` does
// rather than fall back to the priority range, which on this two-instance router
// is the sibling's rules as well.
reloadCtl.load();

let afterLoad = flushCtl.flush({ instance: 'home' });

check('a flush of a freshly loaded instance is taken', afterLoad.ok, true);
check('and is scoped by what netifd says, not by the priority range',
	clientRules('198.51.100.'), siblingRules);

passCtl.pass();

// And when netifd will not answer either, there is nothing left to scope by. The
// CLI refuses this outright rather than widen; the daemon has to say the same,
// because LuCI and the app only have the daemon.
wansCtl.attach(null);
reloadCtl.load();

let blindFlush = flushCtl.flush({ instance: 'home' });

check('with no subnet to scope by, a named flush refuses', blindFlush.ok, false);
says('and says why, in the words the CLI already uses',
	blindFlush.reason, /cannot be told from those of another instance/);
check('and took nothing off', clientRules('198.51.100.'), siblingRules);
check('not even its own catch-all', hasCatchAll('192.0.2.0/24'), true);

wansCtl.attach(bus);
passCtl.pass();

// --------- and the same router with one LAN down rather than netifd silent
//
// The refusal above is right because nothing could say whose rules those were.
// This is the ordinary version of that router: netifd is answering, `pooled`'s
// LAN is up and its subnet readable, and only `home`'s LAN has lost its
// address. `home` has written no client rule - it never seated anybody - but it
// shares `rule_pref_base` 20000 with `pooled`, as every instance this package
// creates does, so the whole of the sibling's band sits inside its own.
//
// Refusing here refuses Stop, Delete and every edit for an instance whose LAN
// is down, on exactly the router somebody is trying to tidy - and sends them to
// `bmwan flush` with no `--instance`, which takes the sibling's rules and fence
// off and causes the outage the refusal exists to prevent.
let homeAddress = null;

for (let one in router) {
	if (one.interface == 'lan') {
		homeAddress = one['ipv4-address'];
		delete one['ipv4-address'];
	}
}

// `load()` so neither instance has a remembered subnet: what tells them apart
// now is only what netifd can still say, which is the sibling's LAN and not
// this one's.
reloadCtl.load();

let bandRules = clientRules('198.51.100.');

check('the sibling has its client rules on the router', bandRules >= 1, true);
check('and they sit in the band this instance would flush blind',
	clientRules('') >= bandRules, true);

let downLan = flushCtl.flush({ instance: 'home' });

check('an instance whose LAN is down can still be stopped beside a healthy sibling',
	downLan.ok, true);
check('and the sibling keeps every client rule', clientRules('198.51.100.'), bandRules);
check('and the sibling keeps its fence', hasCatchAll('198.51.100.0/24'), true);

for (let one in router) {
	if (one.interface == 'lan')
		one['ipv4-address'] = homeAddress;
}

reloadCtl.load();
passCtl.pass();

// And the list a picker offers as carriers. `wans.carrierMatches` learned that
// `eth4m1` is a slot of `eth4` and this grouping did not, so a pool in direct
// carrier mode was offered as thirty-two carriers of one session each and never
// as the one name that hands out the whole pool. The module's carrier field is a
// select with no free-text entry, so a value missing here cannot be chosen at all.
function carrierRow(list, name) {
	for (let one in list.carriers) {
		if (one.device == name)
			return one;
	}

	return null;
}

let grouped = infoCtl.wanList();

check('every slot of a carrier is offered under the carrier',
	length(carrierRow(grouped, 'eth4').wans), 4);
check('and the slot itself is not offered as a carrier of its own',
	carrierRow(grouped, 'eth4m1'), null);

// And only where a pool says the port carries slots. `m<digits>` is not a shape
// only macvlans have - `ptm0` is what a VDSL router routes over - so stripping
// it everywhere would offer a carrier called `pt` that nothing answers to.
push(router, wanEntry('dsl', 'ptm0', '203.0.113.77', 0));

let dsl = infoCtl.wanList();

check('a device that merely looks like a slot keeps its own name',
	carrierRow(dsl, 'ptm0') != null, true);
check('and no carrier is invented by cutting it in half',
	carrierRow(dsl, 'pt'), null);

// Delete is the other door onto the same wide flush: it takes the instance's
// rules off by the OLD numbers before the section goes, and with netifd silent
// it had nothing to scope by either. A delete that cannot tell this instance's
// rules from a sibling's must not proceed - the section is still there to try
// again with, and the rules are still doing their job.
// ----------- an instance the new file no longer runs, reached through reload
//
// `reload_service` over ubus is what `/sbin/reload_config`, a hand `uci commit
// bm_wanbind` and LuCI's Save & Apply all reach, and it is the supported way to
// edit this file. `reloadConfig` rebuilds `state.instances` from the new
// snapshot and drops whatever the new file does not name - and dropped nothing
// off the router. The daemon then had no way to name those rules again: `pass()`
// walks the instances it holds, and `flush({})` walks those plus the sections
// the file still has. A section switched off keeps its fail-closed catch-all,
// pointing a whole LAN at a table holding an unreachable default, and a section
// DELETED keeps it past every pass, past a full flush, and past `apk del`.
passCtl.pass();

let pooledPref = int(uci.get(PACKAGE, 'pooled', 'catch_all_pref'));

check('pooled has its catch-all on the router before the reload', hasCatchAll('198.51.100.0/24'), true);
check('and at least one client rule', clientRules('198.51.100.') >= 1, true);

let homeHad = hasCatchAll('192.0.2.0/24');

uci.set(PACKAGE, 'pooled', 'enabled', '0');
reloadCtl.reloadConfig();

check('switching an instance off through reload takes its catch-all off',
	hasCatchAll('198.51.100.0/24'), false);
check('and its client rules with it', clientRules('198.51.100.'), 0);
check('and its rows', length(seatsCtl.assignments('pooled').assignments), 0);
check('while the sibling keeps its catch-all', hasCatchAll('192.0.2.0/24'), homeHad);

uci.set(PACKAGE, 'pooled', 'enabled', '1');
reloadCtl.reloadConfig();
passCtl.pass();

check('and switching it back on seats it again', clientRules('198.51.100.') >= 1, true);

// And the numbers moving is the same fault wearing a different hat: the rules on
// the router were written against the OLD catch-all priority, so an engine
// rebuilt on the new one can no longer name them. `instanceSet` flushes by the
// old numbers for exactly this reason; the hand-edited path has to as well.
uci.set(PACKAGE, 'pooled', 'catch_all_pref', sprintf('%d', pooledPref + 7));
reloadCtl.reloadConfig();

check('a hand-edited catch_all_pref takes the old catch-all off on reload',
	catchAllAt(pooledPref), 0);

passCtl.pass();

check('and the pass installs the new one', catchAllAt(pooledPref + 7) >= 1, true);

uci.set(PACKAGE, 'pooled', 'catch_all_pref', sprintf('%d', pooledPref));
reloadCtl.reloadConfig();
passCtl.pass();

check('the instance is in the file before the blind delete', uci.get(PACKAGE, 'pooled'), 'instance');

wansCtl.attach(null);
reloadCtl.load();

let blindDelete = ubusView.call('instance_delete', { id: 'pooled' });

check('deleting an instance whose subnet cannot be read is refused', blindDelete.ok, false);
says('in the same words', blindDelete.reason, /cannot be told from those of another instance/);
check('and the section is still in the file', uci.get(PACKAGE, 'pooled'), 'instance');
check('and the sibling\'s catch-all was not taken', hasCatchAll('192.0.2.0/24'), true);

wansCtl.attach(bus);
passCtl.pass();

check('the instance goes again', ubusView.call('instance_delete', { id: 'pooled' }).ok, true);

ubusView.call('unbind', { id: 'picker' });

check('and the WAN is free again once the binding goes',
	wanRow(infoCtl.wanList(), 'WAN2').state, 'available');

uci.delete('bm_pppoe', 'f0');

// ------------------------------------------------------- what is refused
//
// Every one of these has to leave the file exactly as it found it, which is the
// half a return value cannot show.

check('a nameless binding is refused', ubusView.call('bind', { ip: '192.0.2.42', wan: 'WAN0' }).ok, false);

says('a name no UCI section can have is refused',
	ubusView.call('bind', { id: 'front-desk', ip: '192.0.2.42', wan: 'WAN0' }).reason,
	/is not a name a binding can have here/);
check('and no section by it was written', uci.get(PACKAGE, 'front-desk'), null);

says('the package\'s own settings section is not a binding',
	ubusView.call('bind', { id: 'main', ip: '192.0.2.42', wan: 'WAN0' }).reason,
	/main is this package/);
check('and it is still the settings section', uci.get(PACKAGE, 'main'), 'wanbind');
check('with its interval intact', uci.get(PACKAGE, 'main', 'interval'), '30');

// The one that would be a whole LAN's pool of WANs deleted by a call that was
// adding one address.
says('an instance\'s name is refused',
	ubusView.call('bind', { id: 'home', ip: '192.0.2.42', wan: 'WAN0' }).reason,
	/already an instance/);
check('and the instance is still an instance', uci.get(PACKAGE, 'home'), 'instance');
check('with its priority range intact', uci.get(PACKAGE, 'home', 'rule_pref_base'), '20000');

says('a binding cannot follow both an address and a device',
	ubusView.call('bind', { id: 'both', ip: '192.0.2.42', mac: 'aa:bb:cc:dd:ee:01', wan: 'WAN0' }).reason,
	/not both/);
check('and nothing was written for it', uci.get(PACKAGE, 'both'), null);

says('nor neither',
	ubusView.call('bind', { id: 'neither', wan: 'WAN0' }).reason,
	/nothing for this binding to follow/);

says('and a binding with no WAN has no port to leave through',
	ubusView.call('bind', { id: 'nowan', ip: '192.0.2.42' }).reason,
	/name the WAN/);
check('and nothing was written for that either', uci.get(PACKAGE, 'nowan'), null);

// The one that cost a router a subnet.
//
// `bind` took the WAN name on trust. Told to bind an address to LAN_WIRED - a
// name a person can reach for, because it is the LAN the address is on and it
// reads like an interface - it found no `option ip4table` there, allocated one,
// wrote it and reloaded netifd. That LAN's connected route moved out of `main`
// into a table nothing else consults, and the 198.51.100.0/24 subnet stopped
// being reachable from the other LAN, from the router's own services, and from
// the person who had just run the command. Thirty-five devices re-ran DHCP.
// The reply said `ok: true`.
//
// So the assertion that matters here is the last one. A refusal that still
// wrote the option would satisfy the first two and cut the router off exactly
// as before.
says('a LAN is not a WAN, and binding to one is refused',
	ubusView.call('bind', { id: 'wrongside', ip: '198.51.100.240', wan: 'LAN_WIRED' }).reason,
	/one of this router.s own LANs/);
check('and no binding was written', uci.get(PACKAGE, 'wrongside'), null);
check('and that LAN still has no routing table of its own',
	uci.get('network', 'LAN_WIRED', 'ip4table'), null);

// The same name through the check verb, which is what a form asks before it
// offers a Save button.
says('and the check verb says so before anything is typed',
	bindCheckCtl.bindCheck({ id: 'wrongside', ip: '198.51.100.240', wan: 'LAN_WIRED' }).findings[0].detail,
	/one of this router.s own LANs/);

// An interface netifd has never heard of is refused for the same reason and at
// the same point: the name is what the table would have been written against.
says('an interface this router does not have is refused',
	ubusView.call('bind', { id: 'ghost', ip: '192.0.2.42', wan: 'WAN9' }).reason,
	/knows no interface called WAN9/);
check('and nothing was written for it', uci.get(PACKAGE, 'ghost'), null);

// A WAN with no routing table of its own is given one.
//
// This used to be a refusal, and on a real router that made the whole feature
// unreachable: `option ip4table` is not part of a stock OpenWrt WAN, so every
// `bmwan bind` at a shell answered with an instruction to go and hand-edit
// /etc/config/network - on the one path that is supposed to work without the
// app. The number is allocated here, from the same base the app's own half
// numbers WAN tables from, and written to the interface section.
//
// The rule still may not point at a table nothing is filling: a rule whose
// table has no route does not fail, it falls through to main, and the binding
// would read bound while the address left over the default connection. That is
// what the table being *written to the WAN* prevents - netifd fills it once it
// re-reads the section.
let shed = ubusView.call('bind', { id: 'shed', ip: '192.0.2.99', wan: 'WAN3' });
check('a WAN with no routing table of its own is given one', shed.ok, true);
check('the section is written', uci.get(PACKAGE, 'shed'), 'direct');
// Asserted between the two places the number has to agree, rather than through
// the reply. That is the invariant worth holding: the interface carries the
// table the binding points at. A rule pointing at a table netifd is not filling
// does not fail - it falls through to main - so a binding whose two numbers
// disagree reads bound while the address leaves over the default connection.
let shedTable = uci.get(PACKAGE, 'shed', 'table');
check('the binding is stamped with a table', shedTable != null && shedTable != '0', true);
check('and the WAN carries the same one', uci.get('network', 'WAN3', 'ip4table'), shedTable);
// From the base in force rather than from a number written down here, and the
// two are not the same any more: the shipped base moved off 10000 because that
// is where a PPPoE pool's own window starts, and a WAN handed a number out of
// that window has its routes replaced by a session the pool dials later.
let inForce = infoCtl.info().settings.wan_table_base;

check('numbered from the base in force', int(shedTable) >= inForce, true);
check('and inside the band that base opens', int(shedTable) < inForce + 1000, true);
// The shipped default against the pool base a pool daemon ships with, both read
// as constants rather than as numbers this probe set. Two earlier forms of this
// line could not fail: one restated `inForce`, which the probe itself had set,
// and the next asked `inWindow` at a point where every pool section had been
// deleted, so it answered null for any number at all.
uci.set('bm_pppoe', 'shipped', 'pool');
uci.set('bm_pppoe', 'shipped', 'prefix', 'shp');
uci.set('bm_pppoe', 'shipped', 'table_base', '10000');

check('the band this package ships clears the window a stock pool reserves',
	pools.inWindow(pools.windows(pools.read()), WAN_TABLE_BASE_DEFAULT), null);
check('and the pool section really is there to be cleared',
	length(pools.windows(pools.read())), 1);

uci.delete('bm_pppoe', 'shipped');

// Taken straight back off, so the counts further down still mean what they say.
// The alternative was to raise four numbers in three sections, which is how a
// probe stops describing anything.
ubusView.call('unbind', { id: 'shed' });
check('and the file is back to what it was', uci.get(PACKAGE, 'shed'), null);

// ------------------------------------------- a write the reader would not take
//
// The section is written, read back, refused, and put back the way it was. This
// is the path that turns a rejected edit into a binding that was working before
// the call and writes no rule after it.

let bad = ubusView.call('bind', { id: 'desk', ip: '192.0.2.41', wan: 'WAN0', when_down: 'drop' });

check('a third answer to when_down is refused', bad.ok, false);
says('in the reader\'s own words', bad.reason, /neither hold nor fallback/);

check('and the binding that was working is put back', uci.get(PACKAGE, 'desk', 'when_down'), 'fallback');
check('with its address', uci.get(PACKAGE, 'desk', 'ip'), '192.0.2.41');
check('its name', uci.get(PACKAGE, 'desk', 'name'), 'Front desk');
check('its LAN', uci.get(PACKAGE, 'desk', 'lan'), 'lan');
check('its priority', uci.get(PACKAGE, 'desk', 'pref'), '19000');
check('and its table', uci.get(PACKAGE, 'desk', 'table'), '10000');

// ------------------------------------------ a section no pass has reached
//
// Written by hand a moment ago, or written while netifd was not answering.
// Disproportionately the row somebody opened a list to find, so it has to be in
// it - with everything the file can say about it and nothing invented.

uci.set(PACKAGE, 'shop', 'direct');
uci.set(PACKAGE, 'shop', 'ip', '192.0.2.50');
uci.set(PACKAGE, 'shop', 'wan', 'WAN1');
uci.set(PACKAGE, 'shop', 'lan', 'lan');
uci.set(PACKAGE, 'shop', 'when_down', 'fallback');
uci.set(PACKAGE, 'shop', 'pref', '19005');
uci.set(PACKAGE, 'shop', 'table', '10001');

let cold = bindCtl.bindings('shop');
check('the section is listed', length(cold.bindings), 1);

let row = cold.bindings[0];
check('by its section name', row.id, 'shop');
check('with no state, because nothing has looked at the router for it', row.state, '');
says('and the row says exactly that', row.reason, /no pass has reached this binding yet/);
check('the priority is the one written in the file', row.pref, 19005);
check('the stamped table is reported as stamped', row.stampedTable, 10001);
check('and no table is claimed to be in force', row.table, 0);
check('an address binding is its own address', row.ip, '192.0.2.50');
check('and no rule is claimed to have been written', row.since, 0);

let both = bindCtl.bindings('', '');
check('naming nothing lists every binding in the file', length(both.bindings), 2);
check('the band rides along for a caller about to add one', both.band.base, 19000);
check('and says whether it may take any at all', both.band.usable, true);

// ------------------------------------------------- one list, two kinds of row
//
// An instance is a generator of bindings rather than a different kind of thing:
// what it puts on the wire is the same address-to-table rule a hand-placed
// binding is. So both belong in one list, told apart by `source` - and a
// surface asking "what is bound on this router" gets the answer rather than
// half of it and a second call to make.

check('every row somebody placed says so', both.bindings[0].source, 'manual');
check('and the counts separate the two kinds', both.counts.manual, 2);
check('with none seated by an instance on this router yet', both.counts.derived, 0);
check('and an unfiltered list says it was not narrowed', both.filtered, false);

let states = both.counts.byState;
check('the states are counted', type(states) == 'object', true);

// The distinction the whole reply hangs on: an empty list after a filter is not
// a router with nothing on it. Nothing else in the answer could tell them
// apart, and a page that could not would state a fact about the whole router
// while showing a view that can never hold a row.
let none = bindCtl.bindings('', 'home');

check('a filter that matches nothing answers an empty list', length(none.bindings), 0);
check('and says the list was narrowed', none.filtered, true);
check('while the counts still describe the router', none.counts.manual, 2);

let one = bindCtl.bindings('desk', '');

check('an id narrows to that binding', length(one.bindings), 1);
check('and it is the one asked for', one.bindings[0].id, 'desk');
check('and that is narrowed too', one.filtered, true);

// Every band a rule could legitimately sit in, so a reader does not have to
// know this daemon's numbering to tell a binding from an instance's client.
check('the instance bands ride along', length(both.instances), 1);
check('named', both.instances[0].id, 'home');
check('with the range its clients are numbered in', both.instances[0].base, 20000);
check('and the priority its fence sits at', both.instances[0].catchAllPref, 30000);

// ------------------------------------------------------------------ removing

let gone = ubusView.call('unbind', { id: 'shop' });

check('the binding is removed', gone.ok, true);
check('and there is nothing left for anybody to do by hand', gone.reason, null);
check('the section is gone from the file', uci.get(PACKAGE, 'shop'), null);
check('and the binding beside it is untouched', uci.get(PACKAGE, 'desk', 'ip'), '192.0.2.41');
check('one binding left', length(bindCtl.bindings('').bindings), 1);

says('a name that is not there is refused', ubusView.call('unbind', { id: 'nosuch' }).reason,
	/no binding called nosuch/);
says('and so is no name at all', ubusView.call('unbind', {}).reason, /name the binding to remove/);
check('and neither of those took the binding that is there',
	uci.get(PACKAGE, 'desk'), 'direct');

// ------------------------------------------------ the names a section can have
//
// O47/D66/D73 held every name this daemon creates to `^[a-z0-9]{1,32}$`: one rule
// governed bindings and instances alike, and an instance's sticky WAN choices
// live in a file whose name is `'wanbind-' + id`, which `bm/api/state.uc` then
// took only as `^[a-z0-9-]{1,48}$`. T67 (O110) widened `api/state` to
// `^[A-Za-z0-9_-]{1,48}$` and split the rule, but kept an instance's own
// alphabet closed to uppercase - D73's reason, by then already gone. M6 (T69)
// restored it on the user's decision: a binding and an instance both take
// UCI's own `^[A-Za-z0-9_]{1,32}$` again, the rule 2.5.0 held both to.
//
// Both halves are asserted, because a rule that only refuses is a rule that
// could be refusing everything, and one that only accepts could accept anything.

check('a binding named the way the app names one goes in',
	ubusView.call('bind', { id: 'bmd_ab12cd', ip: '192.0.2.60', wan: 'WAN0' }).ok, true);
check('the section it wrote is there', uci.get(PACKAGE, 'bmd_ab12cd'), 'direct');
check('and it comes back off', ubusView.call('unbind', { id: 'bmd_ab12cd' }).ok, true);
check('so does a binding with an uppercase letter - nothing is built out of its name but its section',
	ubusView.call('bind', { id: 'bmUpper', ip: '192.0.2.61', wan: 'WAN0' }).ok, true);
check('and that one comes back off too', ubusView.call('unbind', { id: 'bmUpper' }).ok, true);

let appInstance = ubusView.call('instance_set', { id: 'bmi_ab12cd', lan: 'LAN_WIRED', carrier: 'eth4', enabled: false });
let appInstanceReason = (type(appInstance) == 'object' && type(appInstance.reason) == 'string') ? appInstance.reason : '';

check('an instance named the way the app names one is not refused for its name',
	match(appInstanceReason, /is not a name an instance can have here/) == null, true);

let shoutyInstance = ubusView.call('instance_set', { id: 'Home_1', lan: 'LAN_WIRED', carrier: 'eth4', enabled: false });
let shoutyReason = (type(shoutyInstance) == 'object' && type(shoutyInstance.reason) == 'string') ? shoutyInstance.reason : '';

check('an instance name takes uppercase as 2.5.0 did - Home_1 is not refused for its name',
	match(shoutyReason, /is not a name an instance can have here/) == null, true);

let hyphenInstance = ubusView.call('instance_set', { id: 'home-1', lan: 'LAN_WIRED', carrier: 'eth4', enabled: false });
let hyphenReason = (type(hyphenInstance) == 'object' && type(hyphenInstance.reason) == 'string') ? hyphenInstance.reason : '';

says('but a hyphen is still refused - UCI does not accept one in a section name',
	hyphenReason, /letters, digits and underscores/);
says('the refusal names the state file, so the reason is findable', hyphenReason, /wanbind-/);
check('AND THE REFUSAL WROTE NOTHING', uci.get(PACKAGE, 'home-1'), null);

if (uci.get(PACKAGE, 'bmi_ab12cd') != null)
	ubusView.call('instance_delete', { id: 'bmi_ab12cd' });

if (uci.get(PACKAGE, 'Home_1') != null)
	ubusView.call('instance_delete', { id: 'Home_1' });

// ------------------------------------------------- a priority outside the band
//
// The pass sweeps the band and nothing else, so a binding somebody numbered
// below it leaves a rule this daemon has no claim to. The section still goes;
// what must not happen is the removal reporting itself finished.

uci.set(PACKAGE, 'stray', 'direct');
uci.set(PACKAGE, 'stray', 'ip', '192.0.2.60');
uci.set(PACKAGE, 'stray', 'wan', 'WAN1');
uci.set(PACKAGE, 'stray', 'lan', 'lan');
uci.set(PACKAGE, 'stray', 'when_down', 'fallback');
uci.set(PACKAGE, 'stray', 'pref', '18000');
uci.set(PACKAGE, 'stray', 'table', '10001');

let strayGone = ubusView.call('unbind', { id: 'stray' });

check('the section goes just the same', strayGone.ok, true);
check('and it is gone', uci.get(PACKAGE, 'stray'), null);
says('but the rule out there is said to be somebody\'s to remove',
	strayGone.reason, /outside the 19000-19999 band this daemon sweeps/);
says('and the sentence says how to find it', strayGone.reason, /ip -4 rule show/);

// --------------------------------------------------------------- reconciling

// `wait` is what a person pressing a button sends. Without it the request is
// folded into the pass that is already due - which is what the hotplug hooks
// want and what the scale probe next door measures.
let now = passCtl.reconcileNow({ wait: true });

check('a pass with nothing named runs', now.ok, true);

// The escapes, which this path did not write. Turning LAN-local on and pressing
// `Run a pass now` left a bound machine unable to reach the printer beside it
// until the timer came round - up to an hour at the longest interval. Taken off
// the kernel first, because an earlier pass in this file has already put them
// there and a count would otherwise be counting that one's work.
function escapeCount() {
	let seen = 0;

	for (let one in rtnl.kernelRules()) {
		if (one.priority >= 18000 && one.priority < 18064)
			seen++;
	}

	return seen;
}

let held = [];

for (let one in rtnl.kernelRules()) {
	if (one.priority < 18000 || one.priority >= 18064)
		push(held, one);
}

rtnl.setRules(held);

check('the escapes really are off the kernel first', escapeCount(), 0);

passCtl.reconcileNow({ wait: true });

check('and a pass run by hand puts them back, one per LAN it serves', escapeCount(), 2);
check('over the one instance', length(now.passes), 1);
check('and over the bindings, which belong to no instance', now.core ? now.core.ok : false, true);
check('all one of them', now.core ? now.core.bindings : 0, 1);

let narrow = passCtl.reconcileNow({ instance: 'home' });

check('naming an instance still runs it', narrow.ok, true);
check('over that instance', length(narrow.passes), 1);
// Deliberately: a binding belongs to no instance, and reconciling one is not
// part of what somebody asked about the other.
check('and deliberately leaves the bindings alone', narrow.core, null);

// Switched off, the instance half does nothing here either. `pass()` gates its
// own loop and says so in a doc block; this path did not, so the one verb a
// person presses fenced every scoped LAN and seated clients on a router whose
// configuration said the pools were off - and the timer, which skips instances
// while disabled, took none of it back.
uci.set(PACKAGE, 'main', 'enabled', '0');
reloadCtl.load();

let offPass = passCtl.reconcileNow({ wait: true });

check('with the instance half off, no instance is reconciled', length(offPass.passes), 0);
check('while the bindings still are', offPass.core ? offPass.core.ok : false, true);

let offNamed = passCtl.reconcileNow({ instance: 'home' });

check('and naming one says why it did nothing', offNamed.ok, false);
says('rather than claiming there is no such instance',
	offNamed.reason, /instance half is switched off/);

uci.set(PACKAGE, 'main', 'enabled', '1');
reloadCtl.load();

// And back to a router that has run a pass, because what follows reads the rows
// one leaves behind.
passCtl.reconcileNow({ wait: true });

says('a name that is not an instance is refused',
	passCtl.reconcileNow({ instance: 'nope' }).reason, /no instance by that name/);

// An empty result means three different routers and this answered for one of
// them. `each()` walks what `load()` kept, and `load()` drops a section carrying
// `option enabled 0`; the reader drops one it refuses; and a name nobody wrote
// is in neither. So with the main switch on, asking to reconcile a switched-off
// instance was told there is no instance by that name - about a section visible
// on the page the request came from.
uci.set(PACKAGE, 'home', 'enabled', '0');
reloadCtl.load();

says('a switched-off instance is not reported as one that does not exist',
	passCtl.reconcileNow({ instance: 'home' }).reason, /instance home is switched off/);

uci.set(PACKAGE, 'home', 'enabled', '1');
reloadCtl.load();

// And the mirror of it. With the main switch off, a name nobody ever wrote was
// told the instance half is switched off - which asserts an instance that is not
// there, and sends somebody to turn a switch back on for nothing.
uci.set(PACKAGE, 'main', 'enabled', '0');
reloadCtl.load();

says('and with the instance half off, a name nobody wrote is still no such instance',
	passCtl.reconcileNow({ instance: 'nope' }).reason, /no instance by that name/);

uci.set(PACKAGE, 'main', 'enabled', '1');
reloadCtl.load();
passCtl.reconcileNow({ wait: true });

// The router below has the conflict built into it: `desk` is a binding on
// 192.0.2.41, `home` is an instance over the LAN that address is on, and
// /tmp/dhcp.leases hands 192.0.2.41 to aa:bb:cc:dd:ee:01. So a pass either
// leaves that device to the binding or seats it as one of the instance's
// clients, and which one it does is the whole of this check.
//
// It has to be asserted here rather than only against `reconcile.run`, because
// what was wrong was neither the instance half nor the binding half but the
// wiring between them: the thirty-second timer built the list of addresses
// already spoken for and handed it over, and this method - the one behind
// `Run a pass now`, the module's reconcile action and `bmwan reconcile` - did
// not build it at all. Every address on the router read as free, so a button
// undid what the timer had just decided, on a router where nothing was
// misconfigured and nothing was logged.
// `include_reserved`, because the devices an instance is deliberately leaving
// alone are not devices waiting for anything - and on a router with five
// hundred bindings under four instances, listing them by default made the
// answer to "who is waiting for a WAN" two thousand rows of people who are not.
let leftAlone = seatsCtl.waiting('', { include_reserved: true });
let spokenFor = null;

for (let one in leftAlone.waiting) {
	if (one.why == 'reserved')
		spokenFor = one;
}

check('a pass run by hand leaves the address a binding already decides',
	spokenFor ? spokenFor.ip : '', '192.0.2.41');
check('and knows the device by its MAC, not by the address it was keyed under',
	spokenFor ? spokenFor.mac : '', 'aa:bb:cc:dd:ee:01');
says('and says why rather than dropping it off every table',
	spokenFor ? spokenFor.reason : '', /already decides this address/);

// --------------------------------------------------------------- the uninstall
//
// `flush` naming an instance is the first half of stopping that instance.
// `flush` naming none is `apk del bm-wanbind`, and it has to leave nothing
// behind - which for a binding means the rule and the firewall path, and does
// not mean the section.

// A forwarding whose binding has gone, so the sweep has one of each to find.
uci.set('firewall', 'bmd_ghost', 'forwarding');
uci.set('firewall', 'bmd_ghost', 'src', 'lan');
uci.set('firewall', 'bmd_ghost', 'dest', 'wan');

let justHome = flushCtl.flush({ instance: 'home' });

check('flushing one instance succeeds', justHome.ok, true);
check('and takes no binding rule off', justHome.bindings, 0);
check('nor any forwarding', justHome.forwardings, 0);
check('so the binding\'s path is exactly where it was', uci.get('firewall', 'bmz_0', 'dest'), 'wan');
check('and so is the orphan, which is nobody\'s business until the uninstall',
	uci.get('firewall', 'bmd_ghost', 'dest'), 'wan');

let all = flushCtl.flush({});

check('the uninstall flush succeeds', all.ok, true);
check('with nothing to say went wrong', all.reason, null);
// The binding above really has a rule in the kernel by now - `bind` runs a pass
// before it answers - so this is the count that says `apk del` leaves nothing
// steering traffic, rather than a zero that only meant nothing was ever there.
check('the rule the binding had comes off with it', all.removed, 1);
check('and the kernel is holding nothing this package wrote',
	length(rtnl.kernelRules()), 0);
check('both firewall paths come off', all.forwardings, 2);
// `bmz_0`, which is the section this pass actually wrote and which this file
// has already named twice. `bmd_desk` is the shape a release before 2.4.0 used;
// nothing writes it now, so asserting its absence asserted nothing.
check('the binding\'s', uci.get('firewall', 'bmz_0'), null);
check('and the orphan\'s', uci.get('firewall', 'bmd_ghost'), null);
check('and fw4 was reloaded, or they would still be in force', lastRan(), '/etc/init.d/firewall reload');

// The line between taking the rules off and deleting somebody's configuration.
// `apk del` removes a package; it does not remove the bindings from a file the
// operator wrote, and a reinstall has to find them still there.
check('the binding is still in the file', uci.get(PACKAGE, 'desk'), 'direct');
check('with its priority', uci.get(PACKAGE, 'desk', 'pref'), '19000');
check('and it is still listed', length(bindCtl.bindings('').bindings), 1);
says('with no pass behind it any more',
	bindCtl.bindings('desk').bindings[0].reason, /no pass has reached this binding yet/);

// --------------- and the way out, so that a LAN which is down is not a trap
//
// The refusal above is about losing a sibling's rules. An instance that wrote
// nothing has no sibling to lose them to: a wide flush of nothing is nothing. So
// Stop and Delete still work on an instance whose LAN never came up, which is
// exactly the router somebody is trying to tidy when they reach for them.
wansCtl.attach(null);
reloadCtl.load();

let bare = flushCtl.flush({ instance: 'home' });

check('with nothing on the router to take, a blind named flush is not refused', bare.ok, true);
check('and it removes nothing', bare.removed, 0);

// And the same instance once it has actually fenced its LAN.
//
// The block above runs on a router whose rule table had just been emptied, so
// it proves the way out only for an instance with no fence - the one shape
// where the guard could not fire anyway. An instance that HAS fenced its LAN
// and seated nobody is the ordinary case: it is what every instance looks like
// between the pass that installed its catch-all and the first client that
// appears, and it is exactly what somebody reaches for Stop or Delete on when
// the LAN turns out to be misconfigured.
//
// The fence is this instance's by construction - `config.uc` refuses a shared
// `catch_all_pref` - and `ruleset.flush` takes it off whether or not there is a
// subnet to scope by. So it is never a sibling's to lose and must not be what
// decides the refusal.
wansCtl.attach(bus);
passCtl.pass();

check('the instance has fenced its LAN', hasCatchAll('192.0.2.0/24'), true);
check('and has seated nobody, so its band is empty', clientRules(''), 0);

wansCtl.attach(null);
reloadCtl.load();

let fenced = flushCtl.flush({ instance: 'home' });

check('an instance holding only its own fence can still be flushed', fenced.ok, true);
check('and the fence comes off', hasCatchAll('192.0.2.0/24'), false);

wansCtl.attach(bus);

// ------------------------- a named flush that matched nothing at all
//
// Both loops are skipped when the name is in neither the held states nor the
// file, and falling out of the bottom returned ok with `removed: 0` - a success
// for work that was never done and could not have been.
//
// It is not a hypothetical: it is what an operator is told to run when the
// reload drop loop's own flush was refused ("run `bmwan flush --instance X` by
// hand"), so the one recovery the daemon names answers ok while the rules it
// was supposed to take off are still on the router.
let nobody = flushCtl.flush({ instance: 'no-such-instance' });

check('a flush naming an instance that does not exist is refused', nobody.ok, false);
says('and says the name is the problem', nobody.reason, /no-such-instance/);

// ------------------------------------------- what an app-named instance remembers
//
// O110, end to end. The sticky WAN choices and the holds are the one state no
// rule on the router records, and they live in `/etc/bm/state/wanbind-<id>.json`.
// Until T67 `ctl/engine.uc` wrote that file through the unfiltered `bm/state.uc`
// shim, because `bm.api.state` refused the underscore in `bmi_` + six characters -
// the id the app generates. It writes through the api now, so this is the one
// place the whole road is asserted with the app's own shape of name: the ctl, the
// api's filter, the file, and the read back a restart makes.
let appNamed = { id: 'bmi_ab12cd', lan: 'lan', carrier: 'eth4', rulePrefBase: 20000,
	catchAllPref: 20005, clientsPerWan: 1, sticky: true, wanWarnUptime: 30 };
let remembering = engineCtl.create(appNamed);

remembering.sticky['aa:bb:cc:dd:ee:01'] = 'WAN1';
remembering.dirty = true;

check('an instance the app named persists its sticky choices', engineCtl.persist(remembering, time(), true), true);
check('and a restart reads them back out of its own state file',
	engineCtl.create(appNamed).sticky['aa:bb:cc:dd:ee:01'], 'WAN1');

report();
