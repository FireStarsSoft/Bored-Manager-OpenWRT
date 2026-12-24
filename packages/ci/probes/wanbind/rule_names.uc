// A rule library that drops the interface names of rules changes no write.
//
// `ucode-mod-rtnl` of both builds OpenWrt 25.12 serves answers a rule without
// its `iif` and `oif` (`packages/bm-agent/files/usr/share/bm/native-compat.json`
// names them), and rule work continues on it. This file is the reason that is
// allowed: one router is driven through every rule writer twice, once with a
// library that returns the names and once with one that does not, and the
// writes are compared one by one - the ones sent, not only the kernel left
// behind.
//
// The rules planted here carry an interface name at every place this package
// reads or removes rules: both client bands, both fences' priorities, the
// one-to-one band, the LAN-local band, a parked table and netifd's own.
//
// What DOES differ is pinned at the end as known limits: one delete that is not
// sent when the name is missing, and the monitor's wrong statements about a rule
// whose name it cannot see, which are text and not writes.

import { cursor } from 'uci';
import { seed } from 'fs';

import * as rtnl from 'rtnl';

import * as rules from 'bm.api.rtnl_rules';
import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as prepareCtl from 'bm.wanbind.ctl.prepare';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as directCtl from 'bm.wanbind.ctl.direct';
import * as flushCtl from 'bm.wanbind.ctl.flush';
import * as seats from 'bm.wanbind.ctl.seats';
import * as ubusView from 'bm.wanbind.view.ubus';
import * as classifier from 'bm.wanbind.model.monitor_classify';
import * as model from 'bm.wanbind.model.monitor_report';
import * as log from 'bm.lib.log';

import { check, report } from 'probe';

log.capture();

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

wansCtl.attach({
	call: function(object, method, args) {
		if (object == 'network.interface' && method == 'dump')
			return { interface: router };

		return (object == 'network' && method == 'reload') ? {} : null;
	}
});
prepareCtl.attachSystem((command, timeout) => 0);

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

/** Two instances on one LAN, in one band and with one fence table. */
function instance(id, carrier, from, to, fence) {
	uci.set(PACKAGE, id, 'instance');
	uci.set(PACKAGE, id, 'lan', 'lan');
	uci.set(PACKAGE, id, 'carrier', carrier);
	uci.set(PACKAGE, id, 'range_from', from);
	uci.set(PACKAGE, id, 'range_to', to);
	uci.set(PACKAGE, id, 'rule_pref_base', '20000');
	uci.set(PACKAGE, id, 'catch_all_pref', fence);
	uci.set(PACKAGE, id, 'catch_all_table', '253');
};

/** One rule as the library dumps it: a selector the rule does not have is a key
 * that is not there. */
function rule(pref, src, dst, table, iif, oif) {
	let one = { priority: pref, table: table, action: 1, family: 2 };

	if (src) one.src = src;
	if (dst) one.dst = dst;
	if (iif) one.iif = iif;
	if (oif) one.oif = oif;

	return one;
};

let planted = [
	// The kernel's own three, and netifd's three for one WAN.
	rule(0, null, null, 255),
	rule(32766, null, null, 254),
	rule(32767, null, null, 253),
	rule(10000, '100.64.1.3/32', null, 10101),
	rule(20000, null, '100.64.1.3/24', 10101),
	rule(90004, null, null, 10101, 'lo'),

	// Strangers, before and behind everything this package writes.
	rule(100, null, null, 254, 'wg0'),
	rule(500, null, null, 100, 'wg0'),
	rule(600, null, null, 100, null, 'tun0'),
	rule(700, '192.0.2.0/24', null, 100, 'wg0'),
	rule(40000, '10.99.0.0/16', null, 100, 'wg0', 'tun0'),

	// The same in the LAN-local band, the one-to-one band and the client band.
	rule(18010, null, '198.51.100.0/24', 254, 'wg0'),
	rule(18011, null, '198.51.101.0/24', 10102, null, 'tun0'),
	rule(19500, '192.0.2.60/32', null, 10101, 'wg0'),
	rule(19501, null, null, 10101, 'wg0'),
	rule(20700, '192.0.2.77/32', null, 10101, 'wg0'),
	rule(20701, '192.0.2.177/32', null, 10201, null, 'tun0'),
	rule(20702, '192.0.2.50/32', null, 10102, 'wg0'),

	// At a fence's own number, at one no section names, and over the parked table.
	rule(30000, '10.98.0.0/16', null, 253, 'wg0'),
	rule(30500, '10.97.0.0/16', null, 253, 'wg0'),
	rule(41000, null, '198.51.102.0/24', 253, 'wg0'),
	rule(41001, null, null, 253, 'wg0')
];

let routes = [ { family: 2, type: 1, oif: 'eth2', gateway: '203.0.113.1', table: 254 } ];

/** Every rule write one step asked for, as text. */
function writesOf(step) {
	rtnl.resetRuleWrites();
	step();

	return map(rtnl.ruleWritesAsked(), (one) => sprintf('%J', one));
};

function leases(first) {
	seed('/tmp/dhcp.leases',
		'0 aa:bb:cc:dd:ee:01 ' + first + ' one *\n' +
		'0 aa:bb:cc:dd:ee:02 192.0.2.150 two *\n');
};

/** The router as planted, no daemon state, and the file as it was. */
function begin(extra) {
	for (let id in [ 'home', 'side', 'desk', 'many' ])
		uci.delete(PACKAGE, id);

	instance('home', 'eth4', '192.0.2.2', '192.0.2.99', '30000');
	instance('side', 'eth5', '192.0.2.100', '192.0.2.199', '30001');
	leases('192.0.2.50');
	rtnl.setRules([ ...planted, ...(extra ?? []) ]);
	rtnl.setRoutes(routes);
	directCtl.reset();
	reloadCtl.load();
};

// Each step starts on what the one before it left, which is how a router meets
// them. The flushes at the end start from a fresh plant, so that they and not an
// earlier pass meet the rules carrying a name.
const STEPS = [
	[ 'the first pass, which adopts and sweeps', () => passCtl.pass() ],
	[ 'a pass after a client changed address', () => { leases('192.0.2.51'); passCtl.pass(); } ],
	[ 'a pass after rules somebody deleted', () => {
		rtnl.setRules(filter(rtnl.kernelRules(), (one) => one.priority < 18000 || one.priority > 30100));
		rtnl.setRules([ ...rtnl.kernelRules(), rule(20703, '192.0.2.78/32', null, 10101, 'wg0') ]);
		rtnl.resetRuleWrites();
		passCtl.pass();
	} ],
	// Each with the pass that follows it: whether the verb runs one itself or
	// leaves it to the timer depends on when the last one ran.
	[ 'bind', () => {
		ubusView.call('bind', { id: 'desk', ip: '192.0.2.230', wan: 'g2', lan: 'lan' });
		passCtl.pass();
	} ],
	[ 'unbind', () => { ubusView.call('unbind', { id: 'desk' }); passCtl.pass(); } ],
	[ 'bind_many', () => {
		ubusView.call('bind_many', { bindings: [ { id: 'many', ip: '192.0.2.232', wan: 'g2', lan: 'lan' } ] });
		passCtl.pass();
	} ],
	[ 'a renumbered fence, reloaded', () => {
		uci.set(PACKAGE, 'home', 'catch_all_pref', '30600');
		reloadCtl.reloadConfig();
		passCtl.pass();
	} ],
	[ 'a flush of one instance', () => flushCtl.flush({ instance: 'home' }) ],
	[ 'instance_delete', () => { passCtl.pass(); rtnl.resetRuleWrites(); ubusView.call('instance_delete', { id: 'side' }); } ],
	[ 'the one-to-one flush', () => { begin(); rtnl.resetRuleWrites(); directCtl.flush(); } ],
	[ 'the daemon\'s full flush', () => { begin(); passCtl.pass(); rtnl.resetRuleWrites(); flushCtl.flush({}); } ],
	[ 'a flush of one instance with no daemon', () => {
		begin();
		seats.replace({}, []);
		rtnl.resetRuleWrites();
		flushCtl.flush({ instance: 'home' }, { state: null });
	} ],
	[ 'the full flush with no daemon', () => {
		begin();
		seats.replace({}, []);
		rtnl.resetRuleWrites();
		flushCtl.flush({}, { state: null });
	} ]
];

function drive(names) {
	rtnl.setRuleNamesReadable(names);
	begin();

	return map(STEPS, (step) => ({ writes: writesOf(step[1]), kernel: sprintf('%J', rtnl.kernelRules()) }));
};

// ------------------------------------------------- the two libraries differ

rtnl.setRules(planted);
rtnl.setRuleNamesReadable(true);
let told = rules.allRules();
rtnl.setRuleNamesReadable(false);
let untold = rules.allRules();

check('a library that returns names returns every planted one',
	length(filter(told, (one) => length(one.iif) || length(one.oif))), 17);
check('and the other returns none of them',
	length(filter(untold, (one) => length(one.iif) || length(one.oif))), 0);
check('the rules are otherwise the same rules',
	sprintf('%J', map(told, (one) => ({ ...one, iif: '', oif: '' }))) == sprintf('%J', untold), true);

// ---------------------------------------------------- and the writes do not

let named = drive(true);
let nameless = drive(false);

// Driven a third time, so that an equal pair is a fact about the library and
// not about a run that could have gone either way.
let again = drive(true);

/** Where two lists of writes part, or the empty string. */
function parting(got, wanted) {
	for (let i = 0; i < length(got) || i < length(wanted); i++) {
		if (got[i] != wanted[i])
			return sprintf('write %d: %s, not %s', i, got[i], wanted[i]);
	}

	return '';
};

let deleted = {};

for (let i = 0; i < length(STEPS); i++) {
	let what = STEPS[i][0];

	check(what + ' writes rules at all', length(named[i].writes) > 0, true);
	check(what + ' is the same on a second run', parting(again[i].writes, named[i].writes), '');
	check(what + ' writes the same without names', parting(nameless[i].writes, named[i].writes), '');
	check(what + ' leaves the same kernel without names', nameless[i].kernel == named[i].kernel, true);

	for (let one in named[i].writes) {
		let write = json(one);

		if (write[0] == 'del')
			deleted[sprintf('%d', write[1].priority)] = true;
	}
}

// Not a comparison of two runs that never met such a rule: these are the
// planted ones carrying a name that some step above did delete.
check('and rules that carry a name are among the ones deleted',
	join(',', map(filter(planted, (one) => (one.iif || one.oif) && deleted[sprintf('%d', one.priority)]), (one) => one.priority)),
	'18010,18011,19500,20700,20701,20702,30000,30500,41000');

// ------------------------------------------------ the one write that differs

// The kernel's own `default` rule is told from a stranger's at the same number
// by having no selector, and a destination is not one of the selectors asked
// about. So `to <network> iif wg0 lookup default` at 32767 is left alone when
// the name is missing, and taken for a rule over the parked table 253 - and
// removed by a full flush - when it is there. Fewer deletes, never more.
let corner = rule(32767, null, '198.51.103.0/24', 253, 'wg0');

function flushWithCorner(names) {
	rtnl.setRuleNamesReadable(names);
	begin([ corner ]);
	seats.replace({}, []);

	return writesOf(() => flushCtl.flush({}, { state: null }));
};

let atKernels = (one) => json(one)[1].priority == 32767;
let withName = flushWithCorner(true);
let withoutName = flushWithCorner(false);

check('KNOWN LIMIT: with its name, a stranger\'s rule at the kernel\'s 32767 is flushed', length(filter(withName, atKernels)), 1);
check('without its name it is left where it is', length(filter(withoutName, atKernels)), 0);
check('and every other write is the same', parting(withoutName, filter(withName, (one) => !atKernels(one))), '');

// ----------------------------------- what the monitor says without the names

function monitor(names) {
	rtnl.setRuleNamesReadable(names);
	rtnl.setRules(planted);

	let out = model.report({
		rules: rules.allRules(),
		routes: [],
		collapse: false,
		band: { base: 19000, top: 19999 },
		local: { base: 18000, top: 18063 },
		instances: [ { id: 'home', usable: true, rangeFrom: '', rangeTo: '',
			rulePrefBase: 20000, catchAllPref: 30000, catchAllTable: 253 } ],
		interfaces: [ { name: 'f1', table: 10101, ipv4: { addr: '100.64.1.3', mask: 24 } } ]
	});

	let at = {};

	for (let one in out.rules)
		at[sprintf('%d', one.pref)] = one;

	return { at: at, outranking: out.bands.outranking, main: classifier.mainRulePref(rules.rules4().all()) };
};

let sees = monitor(true);
let blind = monitor(false);

check('netifd\'s own `iif lo` rule is netifd\'s with its name', sees.at['90004'].owner, 'netifd');
check('and without it', blind.at['90004'].owner, 'netifd');

check('the main table is consulted at 32766', sees.main, 32766);
check('KNOWN LIMIT: without names `iif wg0 lookup main` at 100 is read as the main rule', blind.main, 100);

check('of the five strangers before our rules, only the one with a source outranks them', sees.outranking.count, 1);
check('KNOWN LIMIT: without names the four that select on an interface are counted too', blind.outranking.count, 5);

check('a rule is listed with its interface', sees.at['500'].selector, 'iif wg0');
check('KNOWN LIMIT: without names it is listed as selecting everything', blind.at['500'].selector, 'everything');

report();
