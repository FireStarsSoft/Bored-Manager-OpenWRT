// Two doors reach one flush - `bmwan flush`, in a process that never loaded
// the daemon, and `bm.wanbind flush`, over the published table with the
// daemon's own state - and T65 asks only the question neither door's own
// probe asks: whether they leave the same kernel. `packages/ci/probes/
// wanbind/ctl_flush.uc` proves each door's own sentences at length, calling
// `bm.wanbind.ctl.flush.flush` directly; this file proves the two REAL doors
// agree, against the same stranded-instance fixture, copied here rather than
// imported so this file stands on its own (Design §11 T65 [recheck]).
//
// THE FIXTURE is `ctl_flush.uc`'s: two instances, `home` and `side`, sharing
// one LAN with disjoint ranges, one client band (20000) and one catch-all
// table (253); `side` dropped from `/etc/config/bm_wanbind` while the
// kernel's rules are unreadable, so the reload's own flush of it is refused
// and its fence and its client are stranded on the router with nothing in
// the file naming them any more; and three survivors planted beside them - a
// stranger's rule, and netifd's own two shapes (a source rule and a bare
// one) - which no flush, from either door, may ever touch.
//
// DOOR 1, `bmwan flush`, drives `bm.wanbind.view.cli.main` through
// `bm.wanbind.ctl.offline.attach`, wired the way the real shim
// (`/usr/share/bm/bmwan.uc`) wires it and `packages/ci/probes/cli/
// bmwan_offline.uc` proves at length - a connect function handed in and
// never opened until the first write needs it, and none of this process's
// own daemon bookkeeping consulted: `bm.wanbind.ctl.flush.flush` runs in its
// no-state mode, reading the file, netifd and the kernel instead of what a
// daemon would remember.
//
// DOOR 2, `bm.wanbind flush`, calls the published table's own handler over
// the real bus - `bm.api.ubus.serve('bm.wanbind', ...)` then `.call(...)`,
// the way `packages/ci/probes/view/wanbind_ubus.uc` reaches every verb -
// with this SAME process's daemon state still holding `side` stranded, so
// the daemon mode runs instead: `bm.wanbind.ctl.flush.stranded()` and the
// seats this process holds, not the file's own guesses.
//
// The kernel is restored to the pre-door-1 fixture between the two doors, so
// what door 2 is measured against is never "the kernel however door 1 left
// it" but the exact snapshot both doors started from - and each door is
// proved idempotent against itself before the other one ever runs.

import { cursor } from 'uci';
import { seed } from 'fs';

import * as fakeBus from 'ubus';
import * as rtnl from 'rtnl';

import * as apiUbus from 'bm.api.ubus';

import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as prepareCtl from 'bm.wanbind.ctl.prepare';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as flushCtl from 'bm.wanbind.ctl.flush';
import { attach as offlineAttach } from 'bm.wanbind.ctl.offline';
import { main as cliMain } from 'bm.wanbind.view.cli';
import { table as wanbindTable } from 'bm.wanbind.view.ubus';

import { check, report } from 'probe';

const PACKAGE = 'bm_wanbind';

let uci = cursor();

// --------------------------------------------------------------- the router

function entry(name, proto, device, addr, table) {
	let one = {
		interface: name,
		proto: proto,
		device: device,
		l3_device: device,
		up: true,
		uptime: 900,
		'ipv4-address': [ { address: addr, mask: 24 } ]
	};

	if (table)
		one.ip4table = sprintf('%d', table);

	return one;
};

let router = [
	entry('lan', 'static', 'eth1', '192.0.2.1', 0),
	entry('wan', 'dhcp', 'eth2', '203.0.113.10', 0),
	entry('f1', 'dhcp', 'eth4.101', '100.64.1.3', 10101),
	entry('f2', 'dhcp', 'eth4.102', '100.64.1.4', 10102),
	entry('g1', 'dhcp', 'eth5.201', '100.64.2.3', 10201),
	entry('g2', 'dhcp', 'eth5.202', '100.64.2.4', 10202)
];

let netifdAnswers = true;

// A real connection, not a `{ call: ... }` literal: door 2 needs
// `bm.api.ubus.serve`/`.call` to reach a published object, and every
// `fakeBus.connect()` in this process shares one in-memory bus, the way
// `packages/ci/probes/view/wanbind_ubus.uc`'s header explains.
let conn = fakeBus.connect();

check('network.interface publishes on the real bus', (conn.publish('network.interface', {
	dump: { args: {}, call: function(request) { return netifdAnswers ? { interface: router } : null; } }
}) !== null), true);

check('network reload publishes too', (conn.publish('network', {
	reload: { args: {}, call: function(request) { return {}; } }
}) !== null), true);

for (let one in router) {
	uci.set('network', one.interface, 'interface');
	uci.set('network', one.interface, 'proto', one.proto);
	uci.set('network', one.interface, 'device', one.device);

	if (one.ip4table)
		uci.set('network', one.interface, 'ip4table', one.ip4table);
}

uci.set('network', 'wan', 'gateway', '203.0.113.1');
uci.set('dhcp', 'lan', 'dhcp');
uci.set('dhcp', 'lan', 'interface', 'lan');
uci.set('firewall', 'lanzone', 'zone');
uci.set('firewall', 'lanzone', 'name', 'lan');
uci.set('firewall', 'lanzone', 'network', [ 'lan' ]);
uci.set('firewall', 'wanzone', 'zone');
uci.set('firewall', 'wanzone', 'name', 'wan');
uci.set('firewall', 'wanzone', 'network', [ 'wan', 'f1', 'f2', 'g1', 'g2' ]);
uci.set('firewall', 'wanzone', 'masq', '1');

uci.set(PACKAGE, 'main', 'wanbind');

// Two instances sharing one LAN with disjoint ranges, one band (20000) and one
// catch-all table (253) - the router on which a flush that cannot tell whose
// a client rule is would take the sibling's.
uci.set(PACKAGE, 'home', 'instance');
uci.set(PACKAGE, 'home', 'lan', 'lan');
uci.set(PACKAGE, 'home', 'carrier', 'eth4');
uci.set(PACKAGE, 'home', 'range_from', '192.0.2.2');
uci.set(PACKAGE, 'home', 'range_to', '192.0.2.99');
uci.set(PACKAGE, 'home', 'rule_pref_base', '20000');
uci.set(PACKAGE, 'home', 'catch_all_pref', '30000');
uci.set(PACKAGE, 'home', 'catch_all_table', '253');

uci.set(PACKAGE, 'side', 'instance');
uci.set(PACKAGE, 'side', 'lan', 'lan');
uci.set(PACKAGE, 'side', 'carrier', 'eth5');
uci.set(PACKAGE, 'side', 'range_from', '192.0.2.100');
uci.set(PACKAGE, 'side', 'range_to', '192.0.2.199');
uci.set(PACKAGE, 'side', 'rule_pref_base', '20000');
uci.set(PACKAGE, 'side', 'catch_all_pref', '30001');
uci.set(PACKAGE, 'side', 'catch_all_table', '253');

seed('/tmp/dhcp.leases',
	'0 aa:bb:cc:dd:ee:01 192.0.2.50 one *\n' +
	'0 aa:bb:cc:dd:ee:02 192.0.2.150 two *\n');

wansCtl.attach(conn);
prepareCtl.attachSystem((command, timeout) => 0);
reloadCtl.load();
passCtl.pass();

function rulesAt(pref) {
	let n = 0;

	for (let one in rtnl.kernelRules()) {
		if (one.priority == pref)
			n++;
	}

	return n;
};

function ruleFor(src) {
	for (let one in rtnl.kernelRules()) {
		if (('' + one.src) == src)
			return one;
	}

	return null;
};

check('home fences its range', rulesAt(30000) >= 1, true);
check('side fences its own', rulesAt(30001) >= 1, true);
check('home seats its client', ruleFor('192.0.2.50/32') != null, true);
check('side seats its client in the same band', ruleFor('192.0.2.150/32') != null, true);

// ------------------------------------------------------------- side is stranded
//
// `side` leaves the file while the kernel's rules are unreadable, so the
// reload's own flush of it is refused and its fence, its client and the
// table behind them stay on the router with nothing in the file naming them.

uci.delete(PACKAGE, 'side');
rtnl.setRulesReadable(false);

reloadCtl.reloadConfig();

rtnl.setRulesReadable(true);

check('the reload could not take side off, so it is owed a flush', sprintf('%J', flushCtl.stranded()), '[ "side" ]');
check('side\'s fence is still on the router', rulesAt(30001) >= 1, true);
check('side\'s client rule survives the reload too', ruleFor('192.0.2.150/32') != null, true);

// A stranger's rule and netifd's own two shapes, which no flush may touch.
let planted = rtnl.kernelRules();

push(planted, { priority: 15000, src: '10.99.0.0/16', dst: '', table: 100, action: 1, family: 2 });
push(planted, { priority: 10000, src: '100.64.1.3/32', dst: '', table: 10101, action: 1, family: 2 });
push(planted, { priority: 90004, src: '', dst: '', table: 10101, action: 1, family: 2 });
rtnl.setRules(planted);

function survivors(when) {
	check(when + 'a planted foreign rule is left exactly where it is', ruleFor('10.99.0.0/16') != null, true);
	check(when + 'and netifd\'s source rule too', ruleFor('100.64.1.3/32') != null, true);
	check(when + 'and netifd\'s bare one too', rulesAt(90004), 1);
};

// The exact snapshot both doors are measured against - captured as arrays for
// `rtnl.setRules`/`setRoutes` to restore from, and as `%J` text for `check`.
let fixtureRulesArr = rtnl.kernelRules();
let fixtureRoutesArr = rtnl.kernelRoutes();
let fixtureRulesJson = sprintf('%J', fixtureRulesArr);
let fixtureRoutesJson = sprintf('%J', fixtureRoutesArr);

survivors('before either door runs, ');

// ============================================================== door 1: bmwan

function newIo() {
	let out = [];
	let err = [];

	return {
		out: function(chunk) { push(out, chunk); },
		err: function(chunk) { push(err, chunk); },
		outLines: out,
		errLines: err
	};
};

// Wired once, exactly the way `/usr/share/bm/bmwan.uc` wires it - before door
// 1 opens any connection at all.
check('the offline shim wiring attaches, the way /usr/share/bm/bmwan.uc wires it', offlineAttach({
	connect: () => fakeBus.connect(),
	runner: (command, timeout) => 0
}), true);

let code1 = cliMain([ 'flush' ], newIo());

check('door 1 exits 0 with no daemon state', code1, 0);
check('door 1 takes the stranded instance\'s catch-all off', rulesAt(30001), 0);
check('door 1 takes the stranded instance\'s client rule off', ruleFor('192.0.2.150/32'), null);
check('door 1 takes home\'s fence off', rulesAt(30000), 0);
check('door 1 takes home\'s client rule off', ruleFor('192.0.2.50/32'), null);

survivors('after door 1, ');

let door1Rules = sprintf('%J', rtnl.kernelRules());
let door1Routes = sprintf('%J', rtnl.kernelRoutes());

// Idempotency, door 1: the same router, flushed a second time in a row.
let code1b = cliMain([ 'flush' ], newIo());

check('door 1\'s second flush also exits 0', code1b, 0);
check('door 1\'s second flush removes no further rules', sprintf('%J', rtnl.kernelRules()), door1Rules);
check('door 1\'s second flush removes no further routes', sprintf('%J', rtnl.kernelRoutes()), door1Routes);

// ------------------------------------------------------------- restore, once
//
// Door 2 has to answer for the SAME fixture door 1 did, not for whatever
// door 1 already flushed it down to.

rtnl.setRules(fixtureRulesArr);
rtnl.setRoutes(fixtureRoutesArr);

check('the restored rules match the fixture door 1 started from', sprintf('%J', rtnl.kernelRules()), fixtureRulesJson);
check('the restored routes match the fixture door 1 started from', sprintf('%J', rtnl.kernelRoutes()), fixtureRoutesJson);

// Door 1's no-state flush never touched this process's own bookkeeping (it is
// not allowed to - see the header) - restoring the kernel does not touch it
// either, so `side` is still exactly as owed as it was before door 1 ran.
check('restoring the kernel leaves the daemon\'s stranded book untouched', sprintf('%J', flushCtl.stranded()), '[ "side" ]');

// ============================================================ door 2: bm.wanbind

let served = apiUbus.serve('bm.wanbind', wanbindTable());

check('the generated table publishes onto the bus', (served !== null), true);

function callFlush(args) {
	return apiUbus.call('bm.wanbind', 'flush', args, { timeoutSec: 2 });
};

let full1 = callFlush({ instance: '' });

check('door 2 is answered over the bus', full1.ok, true);

let daemon = (type(full1) == 'object' && full1.ok === true && type(full1.data) == 'object') ? full1.data : {};

check('door 2 answers ok', daemon.ok, true);
check('door 2 leaves the identical rule set door 1 left', sprintf('%J', rtnl.kernelRules()), door1Rules);
check('door 2 leaves the identical route set door 1 left', sprintf('%J', rtnl.kernelRoutes()), door1Routes);

survivors('after door 2, ');

check('door 2 clears the stranded book it no longer needs', sprintf('%J', flushCtl.stranded()), '[ ]');

// Idempotency, door 2: the same router, flushed a second time over the bus.
let full2 = callFlush({ instance: '' });

check('door 2\'s second flush is answered over the bus too', full2.ok, true);

let daemonAgain = (type(full2) == 'object' && full2.ok === true && type(full2.data) == 'object') ? full2.data : {};

check('door 2\'s second flush still answers ok', daemonAgain.ok, true);
check('door 2\'s second flush leaves the rule set unchanged again', sprintf('%J', rtnl.kernelRules()), door1Rules);
check('door 2\'s second flush leaves the route set unchanged again', sprintf('%J', rtnl.kernelRoutes()), door1Routes);

report();
