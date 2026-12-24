// The flush that serves two doors, the reload that takes rules off first, and
// the seven writes that arm a guard - driven rather than read.
//
// `wanbind/ctl/flush.uc`, `ctl/reload.uc` and the door's `guarded` are T63.
// `probes/wanbind-service.uc` already drives every flush sentence through the
// daemon; this file is for what T63 made TRUE that was not:
//
//   one flush       with no daemon state (`bmwan flush`, the service stopped) a
//                   full flush takes off a stranded instance's fence, its
//                   clients and its route - by what they are on the router -
//                   and leaves a stranger's rule and netifd's own; the
//                   daemon's full flush leaves the same kernel; and a second
//                   flush takes nothing.
//   no widening     a named flush with no state still cannot take a sibling's
//                   clients on a shared LAN.
//   reload order    an instance edited to new numbers keeps its old rules until
//                   `reload`, and loses them before its new ones exist.
//   the guard       O109: `bind`, `bind_many`, `unbind`, `unbind_many`,
//                   `instance_set`, `instance_delete` and `settings_set` arm
//                   under `auto`; a call they refuse arms nothing; and `flush`,
//                   `reconcile`, `reload` and `verify` never arm.

import { cursor } from 'uci';
import { seed } from 'fs';

import * as rtnl from 'rtnl';

import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as prepareCtl from 'bm.wanbind.ctl.prepare';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as verifyCtl from 'bm.wanbind.ctl.verify';
import * as ubusView from 'bm.wanbind.view.ubus';
import * as seats from 'bm.wanbind.ctl.seats';
import * as flushCtl from 'bm.wanbind.ctl.flush';

import { check, report, says } from 'probe';

const methods = ubusView.table();

const PACKAGE = 'bm_wanbind';

let uci = cursor();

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

let calls = { guard: 0 };
let netifdAnswers = true;

let bus = {
	call: function(object, method, args) {
		if (object == 'network.interface' && method == 'dump')
			return netifdAnswers ? { interface: router } : null;

		if (object == 'bm.agent' && method == 'guard_arm') {
			calls.guard++;
			return { ok: true, snapshot: 'guard-' + args.reason, deadline: 120 };
		}

		if (object == 'network' && method == 'reload')
			return {};

		return null;
	}
};

rtnl.setRoutes([
	{ family: 2, type: 1, oif: 'eth2', gateway: '203.0.113.1', table: 254 }
]);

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
uci.set('dhcp', 'dns', 'dnsmasq');
uci.set('firewall', 'lanzone', 'zone');
uci.set('firewall', 'lanzone', 'name', 'lan');
uci.set('firewall', 'lanzone', 'network', [ 'lan' ]);
uci.set('firewall', 'wanzone', 'zone');
uci.set('firewall', 'wanzone', 'name', 'wan');
uci.set('firewall', 'wanzone', 'network', [ 'wan', 'f1', 'f2', 'g1', 'g2' ]);
uci.set('firewall', 'wanzone', 'masq', '1');

uci.set(PACKAGE, 'main', 'wanbind');

// Two instances sharing one LAN with disjoint ranges, one band (20000) and one
// catch-all table (253): the router on which a flush that cannot tell whose a
// client rule is takes the sibling's.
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

wansCtl.attach(bus);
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

function unreachableIn(table) {
	for (let one in rtnl.kernelRoutes()) {
		if (one.table == table && one.type == 7)
			return true;
	}

	return false;
};

check('home fences its range', rulesAt(30000) >= 1, true);
check('side fences its own', rulesAt(30001) >= 1, true);
check('home seats its client', ruleFor('192.0.2.50/32') != null, true);
check('side seats its client in the same band', ruleFor('192.0.2.150/32') != null, true);
check('and table 253 holds the unreachable default both point into', unreachableIn(253), true);

// ------------------------------------------------ a named flush, no state
//
// `bmwan flush --instance home` with the service stopped. The subnet comes from
// netifd and the siblings' claims from the file, so side's client - same LAN,
// same priority band, same table - is not home's to take.

let keptRegistry = seats.all();
let keptIds = seats.ids();

seats.replace({}, []);

let named = flushCtl.flush({ instance: 'home' }, { state: null });

check('a named flush with no daemon state is taken', named.ok, true);
check('and takes home\'s client', ruleFor('192.0.2.50/32'), null);
check('and home\'s fence', rulesAt(30000), 0);
check('a named flush with no state leaves a sibling on the same LAN its client', ruleFor('192.0.2.150/32') != null, true);
check('and its fence', rulesAt(30001) >= 1, true);
check('and the table the sibling still points into', unreachableIn(253), true);

seats.replace(keptRegistry, keptIds);
passCtl.pass();

// And with netifd silent there is nothing to scope by and something that may be
// home's - so it is refused rather than widened.
netifdAnswers = false;
seats.replace({}, []);

let blind = flushCtl.flush({ instance: 'home' }, { state: null });

check('with netifd silent and a sibling in the band, it is refused rather than widened', blind.ok, false);
says('in the words the daemon uses', blind.reason, /could not be read/);
check('and nothing came off', ruleFor('192.0.2.150/32') != null && ruleFor('192.0.2.50/32') != null, true);

netifdAnswers = true;
seats.replace(keptRegistry, keptIds);

// ---------------------------------------------------- a stranded instance
//
// `side` leaves the file and the reload's flush of it is refused - the rules
// could not be read at that moment - so its fence, its client and the route
// behind them stay on the router with nothing in the file naming them. That is
// `stranded`, and it is exactly what `apk del` meets.

uci.delete(PACKAGE, 'side');
rtnl.setRulesReadable(false);

reloadCtl.reloadConfig();

rtnl.setRulesReadable(true);

check('the reload could not take side off, so it is owed a flush', sprintf('%J', flushCtl.stranded()), '[ "side" ]');
check('side\'s fence is still on the router', rulesAt(30001) >= 1, true);
check('and its client', ruleFor('192.0.2.150/32') != null, true);

// A stranger's rule and netifd's own three shapes, which no flush may touch.
let planted = rtnl.kernelRules();

push(planted, { priority: 15000, src: '10.99.0.0/16', dst: '', table: 100, action: 1, family: 2 });
push(planted, { priority: 10000, src: '100.64.1.3/32', dst: '', table: 10101, action: 1, family: 2 });
push(planted, { priority: 90004, src: '', dst: '', table: 10101, action: 1, family: 2 });
rtnl.setRules(planted);

let beforeRules = rtnl.kernelRules();
let beforeRoutes = rtnl.kernelRoutes();
let beforeRegistry = seats.all();
let beforeIds = seats.ids();

// The no-state full flush: a fresh process, which holds neither the registry nor
// the stranded book.
seats.replace({}, []);

let offline = flushCtl.flush({}, { state: null });
let offlineRules = sprintf('%J', rtnl.kernelRules());
let offlineRoutes = sprintf('%J', rtnl.kernelRoutes());

check('the no-state full flush is taken', offline.ok, true);
check('a no-state full flush takes a stranded instance\'s catch-all off', rulesAt(30001), 0);
check('and its client, which nothing in the file names', ruleFor('192.0.2.150/32'), null);
check('and the unreachable default its fence pointed into', unreachableIn(253), false);
check('and home, which the file does name', rulesAt(30000), 0);
check('a planted foreign rule is left exactly where it is', ruleFor('10.99.0.0/16') != null, true);
check('and netifd\'s source rule', ruleFor('100.64.1.3/32') != null, true);
check('and netifd\'s bare one', rulesAt(90004), 1);
check('and the main table\'s default route', length(filter(rtnl.kernelRoutes(), (r) => r.table == 254)), 1);

let again = flushCtl.flush({}, { state: null });

check('flush is idempotent: a second one is taken', again.ok, true);
check('and takes nothing', again.removed, 0);
check('leaving the same kernel', sprintf('%J', rtnl.kernelRules()), offlineRules);

// The daemon's door, from the same router: the rules and routes put back, the
// registry and the book as they were.
rtnl.setRules(beforeRules);
rtnl.setRoutes(beforeRoutes);
seats.replace(beforeRegistry, beforeIds);

check('the no-state flush left the book alone - it has no book to clear', sprintf('%J', flushCtl.stranded()), '[ "side" ]');

let daemon = flushCtl.flush({});

check('the daemon\'s full flush is taken', daemon.ok, true);
check('the two doors leave the same kernel rules', sprintf('%J', rtnl.kernelRules()), offlineRules);
check('and the same routes', sprintf('%J', rtnl.kernelRoutes()), offlineRoutes);
check('and the daemon clears the book it no longer needs', sprintf('%J', flushCtl.stranded()), '[ ]');
check('and a second daemon flush takes nothing either', flushCtl.flush({}).removed, 0);

// ------------------------------------------------------------ reload order

rtnl.setRules([]);
reloadCtl.load();
passCtl.pass();

check('home is fenced at 30000 again', rulesAt(30000) >= 1, true);

// Edited by hand, as a `uci commit` does - and nothing asked for a reload.
uci.set(PACKAGE, 'home', 'catch_all_pref', '30500');

passCtl.pass();

check('a config change without reload changes nothing: the old fence stays', rulesAt(30000) >= 1, true);
check('and no fence is written at the new number', rulesAt(30500), 0);

let reloaded = reloadCtl.reloadConfig();

check('reload is taken', reloaded.ok, true);
check('and rebuilds the edited instance', reloaded.rebuilt, 1);
check('a renumbered instance\'s old rules are gone once reload answers', rulesAt(30000), 0);
check('before its new ones exist', rulesAt(30500), 0);

passCtl.pass();

check('and the pass after it writes them', rulesAt(30500) >= 1, true);

// ------------------------------------------------------------- the guard (O109)

uci.set('bm_agent', 'main', 'agent');
uci.set('bm_agent', 'main', 'guard', 'auto');

calls.guard = 0;

flushCtl.flush({ instance: 'home' });
passCtl.pass();
passCtl.reconcileNow({ wait: true });
reloadCtl.reloadConfig();
verifyCtl.verify({});

check('flush, reconcile, reload and verify reach no guard_arm under auto', calls.guard, 0);

let bound = ubusView.call('bind', { id: 'desk', ip: '192.0.2.230', wan: 'g2', lan: 'lan' });

check('bind arms a guard under auto', calls.guard, 1);
check('and says so in its reply', (type(bound.guard) == 'object') ? bound.guard.armed : null, true);
check('beside the row a surface draws', (type(bound.binding) == 'object' && bound.binding != null) ? bound.binding.id : '', 'desk');

let refusedBind = ubusView.call('bind', { id: 'bad-name', ip: '192.0.2.231', wan: 'g2', lan: 'lan' });

check('a bind the plan refuses is refused', refusedBind.ok, false);
check('a refused bind arms nothing', calls.guard, 1);

ubusView.call('unbind', { id: 'desk' });
check('unbind arms', calls.guard, 2);

ubusView.call('unbind', { id: 'nosuch' });
check('an unbind naming nothing arms nothing', calls.guard, 2);

ubusView.call('bind_many', { bindings: [ { id: 'desk2', ip: '192.0.2.232', wan: 'g2', lan: 'lan' } ] });
check('bind_many arms', calls.guard, 3);

ubusView.call('bind_many', { bindings: [] });
check('an empty batch arms nothing', calls.guard, 3);

ubusView.call('unbind_many', { ids: [ 'desk2' ] });
check('unbind_many arms', calls.guard, 4);

let made = ubusView.call('instance_set', { id: 'lab', lan: 'wan', carrier: 'eth5', enabled: false });

check('instance_set arms', calls.guard, 5);
check('and is written', made.ok, true);

let refusedSet = ubusView.call('instance_set', { id: 'nolan', carrier: 'eth5' });

check('an instance spec the findings refuse is refused', refusedSet.ok, false);
check('with its findings', length(refusedSet.findings) > 0, true);
check('a refused instance_set arms nothing', calls.guard, 5);

ubusView.call('instance_delete', { id: 'lab' });
check('instance_delete arms', calls.guard, 6);

ubusView.call('instance_delete', { id: 'nosuch' });
check('a delete naming nothing arms nothing', calls.guard, 6);

let settled = ubusView.call('settings_set', { interval: 45 });

check('settings_set arms', calls.guard, 7);
check('and is written', settled.ok, true);

let refusedSettings = ubusView.call('settings_set', { interval: 1 });

check('a settings_set out of range is refused', refusedSettings.ok, false);
check('and arms nothing', calls.guard, 7);

// Through the published table, which is the door every caller over ubus takes.
let viaTable = methods.bind.call({ args: { id: 'viatable', ip: '192.0.2.234', wan: 'g2', lan: 'lan' } });

check('the table hands the request down and the write still arms', calls.guard, 8);
check('answering with the receipt the door composes', (type(viaTable) == 'object' && type(viaTable.binding) == 'object' && viaTable.binding != null) ? viaTable.binding.id : '', 'viatable');
check('and the guard record', (type(viaTable) == 'object' && type(viaTable.guard) == 'object') ? viaTable.guard.armed : null, true);

// The shipped policy: nothing arms unless the caller asks.
uci.set('bm_agent', 'main', 'guard', 'off');

let quiet = ubusView.call('bind', { id: 'quiet', ip: '192.0.2.233', wan: 'g2', lan: 'lan' });

check('under off, a write arms nothing', calls.guard, 8);
check('and its reply says it ran unguarded', (type(quiet.guard) == 'object') ? quiet.guard.armed : null, false);

let asked = ubusView.call('unbind', { id: 'quiet', guard: 'arm' });

check('and a caller that asks for one gets one', calls.guard, 9);
check('said in the reply', (type(asked.guard) == 'object') ? asked.guard.armed : null, true);

report();
