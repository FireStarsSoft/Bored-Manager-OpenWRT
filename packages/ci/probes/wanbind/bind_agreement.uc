// `bind_check` and `bind`, asked the same question and made to give one answer.
//
// This is the probe T56 exists to make possible. The two halves are one promise
// - the check says whether a write would go through, the write goes through -
// and until T56 they were two bodies of code kept in step by hand: `bindPlan`
// decided what to write, `bindCheck` decided what to say, and neither called the
// other. Every release since 3.3.0 found another field where they had drifted,
// and the shape never changed: the check said yes, the Save button appeared, the
// section went to flash, the read-back turned it away and a second commit took
// it off again. Two flash writes for an answer the check already had.
//
// So the assertion here is not about any one field. It is the PROPERTY: for
// every fixture below, `bindCheck(args).ok` and `bind(args).ok` are the same
// value, and when they refuse, the write's reason is one of the sentences the
// check showed. `wanbind-service.uc` asserts what each of them says; this
// asserts that there is one of them.
//
// The router is the one `wanbind-service.uc`, `wanbind-direct.uc` and
// `wanbind-scale.uc` are written against, so all four are checked against one
// box rather than four imaginary ones.

import { seed } from 'fs';
import { cursor } from 'uci';

import * as rtnl from 'rtnl';
import * as cfg from 'bm.wanbind.ctl.config';
import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as prepareCtl from 'bm.wanbind.ctl.prepare';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as bindCheckCtl from 'bm.wanbind.ctl.bind_check';
import * as ubusView from 'bm.wanbind.view.ubus';

import { check, report } from 'probe';

const PACKAGE = 'bm_wanbind';

let uci = cursor();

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
	// Up, healthy, and with no routing table of its own.
	wanEntry('WAN3', 'eth5', '203.0.113.40', 0)
];

let bus = {
	call: function(object, method, args) {
		if (object == 'network' && method == 'reload')
			return {};

		if (object != 'network.interface' || method != 'dump')
			return null;

		return { interface: router };
	}
};

rtnl.setRoutes([
	{ family: 2, type: 1, oif: 'eth2', gateway: '203.0.113.1', table: 254 }
]);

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

// The DHCP pools, which are what settle `LAN_WIRED` as a LAN rather than as an
// interface this router cannot place: it carries `option gateway`, and without
// a pool on it the classifier reads that as a way out.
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

wansCtl.attach(bus);
prepareCtl.attachSystem((command, timeout) => 0);
reloadCtl.load();

/** Every error sentence the check showed, in one string. */
function refusals(verdict) {
	let all = '';

	for (let one in verdict.findings) {
		if (one.level == 'error')
			all = all + '\n' + one.detail;
	}

	return all;
}

/**
 * Ask both halves the same question and hold them to one answer.
 *
 * Three things, in the order they matter. The two `ok`s are the same value -
 * which is the promise. When they refuse, the sentence the write reports is one
 * the check had already shown, so an operator who ran the check has read the
 * refusal they are about to get. And when they agree, nothing about the file
 * disagrees: a refusal writes no section, an acceptance writes one.
 */
let cases = 0;

function agree(label, args, wanted) {
	cases++;

	let before = cfg.snapshot();
	let told = bindCheckCtl.bindCheck(args);
	let done = ubusView.call('bind', args);

	check(label + ': the check and the write agree', told.ok, done.ok);
	check(label + ': and that answer is the one this fixture is for', done.ok, wanted);

	if (!done.ok) {
		check(label + ': the write\'s reason is one the check showed',
			index(refusals(told), done.reason) >= 0, true);
		// With guard enabled the preflight can return before the write planner.
		// Exercise the direct write path too, with the same unchanged config.
		let direct = ubusView.call('bind', { ...args, guard: 'off' });
		check(label + ': without guard, the write still refuses', direct.ok, false);
		check(label + ': without guard, the write\'s reason is one the check showed',
			index(refusals(told), direct.reason) >= 0, true);
	}

	// And the file. A refused call leaves the section exactly as it was; an
	// accepted one leaves a `direct` section behind, which is the check that
	// catches a `bind` answering ok and writing a `config instance`.
	let id = args.id;
	let after = cfg.snapshot();
	let was = before.directById[id] ?? null;
	let now = after.directById[id] ?? null;

	if (!done.ok) {
		check(label + ': and the file is exactly as it was',
			(was == null) ? (now == null) : (now != null && now.pref == was.pref && now.ip == was.ip),
			true);
	}
	else {
		check(label + ': the section is there and reads', now != null && now.reason == null, true);
		check(label + ': as a binding rather than an instance',
			uci.get(PACKAGE, id) , 'direct');
	}
}

/** Put the router back the way this file found it. */
function drop(id) {
	ubusView.call('unbind', { id: id });
}

// =========================================================================
// Every shape the bind half of `wanbind-service.uc` drives
// =========================================================================

agree('a plain create', { id: 'desk', ip: '192.0.2.40', wan: 'WAN0', lan: 'lan' }, true);
agree('an edit of it', { id: 'desk', ip: '192.0.2.40', wan: 'WAN1', lan: 'lan' }, true);
agree('switching it off', { id: 'desk', ip: '192.0.2.40', wan: 'WAN1', enabled: false }, true);
agree('and on again', { id: 'desk', ip: '192.0.2.40', wan: 'WAN1', enabled: true }, true);

agree('a second address on one WAN', { id: 'wired', ip: '198.51.100.10', wan: 'WAN0', lan: 'LAN_WIRED' }, true);
agree('an address another binding already follows',
	{ id: 'thief', ip: '192.0.2.40', wan: 'WAN0', lan: 'lan' }, false);
agree('a priority another binding already holds',
	{ id: 'clash', ip: '192.0.2.44', wan: 'WAN0', lan: 'lan', pref: 19000 }, false);

agree('no name at all', { ip: '192.0.2.44', wan: 'WAN0' }, false);
agree('a name no section can have', { id: 'front-desk', ip: '192.0.2.44', wan: 'WAN0' }, false);
agree('the settings section', { id: 'main', ip: '192.0.2.44', wan: 'WAN0' }, false);
agree('a name an instance already has', { id: 'home', ip: '192.0.2.44', wan: 'WAN0' }, false);

agree('an address and a device together',
	{ id: 'both', ip: '192.0.2.44', mac: 'aa:bb:cc:dd:ee:02', wan: 'WAN0' }, false);
agree('neither', { id: 'neither', wan: 'WAN0' }, false);
agree('an address that is not one host', { id: 'partial', ip: '192.0.2', wan: 'WAN0' }, false);
agree('the broadcast address', { id: 'bcast', ip: '255.255.255.255', wan: 'WAN0' }, false);
agree('a device address that is not one', { id: 'badmac', mac: 'aa:bb:cc', wan: 'WAN0' }, false);

agree('no WAN', { id: 'nowan', ip: '192.0.2.44' }, false);
agree('a device name where an interface name belongs',
	{ id: 'dev', ip: '192.0.2.44', wan: 'eth1.101' }, false);
agree('a WAN netifd knows nothing about', { id: 'ghost', ip: '192.0.2.44', wan: 'WAN9' }, false);
agree('one of this router\'s own LANs', { id: 'inward', ip: '192.0.2.44', wan: 'lan' }, false);

agree('a third answer for when_down',
	{ id: 'drop', ip: '192.0.2.44', wan: 'WAN0', when_down: 'drop' }, false);

agree('the router\'s own main table',
	{ id: 'mistyped', ip: '192.0.2.44', wan: 'WAN0', table: 254 }, false);
agree('the local table', { id: 'mistyped', ip: '192.0.2.44', wan: 'WAN0', table: 255 }, false);
agree('a number no routing table can have',
	{ id: 'mistyped', ip: '192.0.2.44', wan: 'WAN0', table: 70000 }, false);
agree('the instance\'s catch-all table',
	{ id: 'mistyped', ip: '192.0.2.44', wan: 'WAN0', table: 253 }, false);
agree('a table below one', { id: 'mistyped', ip: '192.0.2.44', wan: 'WAN0', table: -1 }, false);

agree('a priority at the instance\'s own band',
	{ id: 'swallowed', ip: '192.0.2.44', wan: 'WAN0', pref: 20000 }, false);
agree('a priority above the kernel\'s ceiling',
	{ id: 'huge', ip: '192.0.2.44', wan: 'WAN0', pref: 2147483647 }, false);
agree('a priority below one', { id: 'zero', ip: '192.0.2.44', wan: 'WAN0', pref: 0 }, true);

agree('a LAN that is a bridge device rather than a section',
	{ id: 'bridged', ip: '192.0.2.44', wan: 'WAN0', lan: 'br-lan' }, false);
agree('a LAN this router reads as a way out',
	{ id: 'outward', ip: '192.0.2.44', wan: 'WAN0', lan: 'WAN0' }, false);

agree('a device with a lease', { id: 'roam', mac: 'aa:bb:cc:dd:ee:01', wan: 'WAN0' }, true);
agree('a device with none', { id: 'absent', mac: 'aa:bb:cc:dd:ee:09', wan: 'WAN0' }, true);

// The WAN with no routing table of its own, which is the one fixture where the
// plan writes to /etc/config/network. Both halves have to agree BEFORE that
// write, which is the change T56 made: the allocator used to run in the middle
// of the plan.
check('WAN3 has no table before this', uci.get('network', 'WAN3', 'ip4table'), null);

// The check is the call a form makes on every Save. It has to reach the same
// answer as the write about a WAN with no table - including the number - and
// touch nothing while doing it.
let peek = bindCheckCtl.bindCheck({ id: 'peek', ip: '192.0.2.46', wan: 'WAN3', lan: 'lan' });
check('the check on an untabled WAN answers yes', peek.ok, true);
check('and writes none of it', uci.get('network', 'WAN3', 'ip4table'), null);

agree('a WAN that has to be given a table', { id: 'fresh', ip: '192.0.2.45', wan: 'WAN3', lan: 'lan' }, true);
check('and it was given one', uci.get('network', 'WAN3', 'ip4table') != null, true);

drop('desk');
drop('wired');
drop('roam');
drop('absent');
drop('fresh');
drop('zero');

// =========================================================================
// The resurrection edge case, which the binding resurrection regression named as still open
// =========================================================================
//
// Until T56 this was the one place the two halves were KNOWN to differ: when a
// write brings a refused section back into force and that section then takes a
// priority or an address off a binding that is reading now, `bind_check` warned
// and `bind` refused. Deliberately - answering it properly meant a second copy
// of the reader's collision pass, which is two readers of one file, the fault
// this package has already paid for twice. The plan answers it by splicing the
// section the write would leave into the list the reader already read and
// handing it back to that same reader.
//
// In file order. `revb` is written by hand because `bind` would refuse it,
// which is the whole point of it: it is a section the reader throws out.
ubusView.call('bind', { id: 'revc', ip: '192.0.2.50', wan: 'WAN0', lan: 'lan', pref: 19940 });

uci.set(PACKAGE, 'revb', 'direct');
uci.set(PACKAGE, 'revb', 'ip', '192.0.2.51');
uci.set(PACKAGE, 'revb', 'wan', 'WAN0');
uci.set(PACKAGE, 'revb', 'lan', 'lan');
uci.set(PACKAGE, 'revb', 'pref', '19940');
uci.set(PACKAGE, 'revb', 'table', '10000');
uci.commit(PACKAGE);

ubusView.call('bind', { id: 'revv', ip: '192.0.2.51', wan: 'WAN1', lan: 'lan', pref: 19941 });

check('the section that lost the priority is refused', cfg.directBinding('revb'), null);
check('so it holds no address either, and the third binding reads',
	cfg.directBinding('revv') != null, true);

// A legal edit of the section that beat it. Nothing in this call names `revb` or
// `revv`, and it takes `revv` off the router.
agree('an edit that revives a refused section',
	{ id: 'revc', ip: '192.0.2.50', wan: 'WAN0', lan: 'lan', pref: 19942 }, false);

check('the binding that was reading before the call still reads',
	cfg.directBinding('revv') != null, true);
check('and the write that would have displaced it kept its own number',
	uci.get(PACKAGE, 'revc', 'pref'), '19940');

// The same case the other way up, which has to stay allowed: an edit that
// revives nothing is an ordinary edit.
agree('an edit that revives nothing', { id: 'revv', ip: '192.0.2.51', wan: 'WAN2', lan: 'lan' }, true);

check('every fixture above asked both halves', cases >= 36, true);

for (let i = 0; i < 501; i++) {
	uci.set('network', 'support' + i, 'interface');
	uci.set('network', 'support' + i, 'proto', 'dhcp');
}
uci.commit('network');
let overSupport = bindCheckCtl.bindCheck({ id: 'more', ip: '192.0.2.99', wan: 'WAN0', lan: 'lan' });
check('binding preflight reports the router-wide support warning',
	length(filter(overSupport.findings, (one) => one.label == 'support' && one.level == 'warning')), 1);
check('binding preflight remains allowed above the support target', overSupport.ok, true);

report();
