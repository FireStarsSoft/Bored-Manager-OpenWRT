// Who gets which WAN, and how many of them fit on one.
//
// The seating half of an instance has never had a probe of its own, which is
// awkward for something whose whole job is arithmetic nobody can see: a client
// that ends up on the wrong line still has internet, still shows green on every
// surface, and is only wrong in the one way the feature was bought to be right.
// Every claim here is checked against the rules the kernel is holding rather
// than against what the pass reported, because those are two different things
// and only one of them decides where a packet goes.
//
// `clients_per_wan` is the new option and most of this file is about it, but
// the default - one client per WAN, which is every instance written before
// 2.4.0 and what most routers want - is checked first and hardest. A release
// that seated two people on one line by accident would be a far worse failure
// than one that refused to seat anybody.

import { readfile, seed, unlink } from 'fs';
import { cursor } from 'uci';
import * as rtnl from 'rtnl';

import * as cfg from 'bm.wanbind.ctl.config';
import * as engine from 'bm.wanbind.ctl.engine';
import * as reconcile from 'bm.wanbind.ctl.reconcile';

import { check, report, says } from 'probe';

const PACKAGE = 'bm_wanbind';

let uci = cursor();

// ----------------------------------------------------------------- the router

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

function wanEntry(name, device, addr, table, up) {
	let entry = {
		interface: name,
		proto: 'dhcp',
		device: device,
		l3_device: device,
		up: up,
		uptime: up ? 900 : 0,
		'ipv4-address': up ? [ { address: addr, mask: 24 } ] : []
	};

	if (table)
		entry.ip4table = sprintf('%d', table);

	if (!up)
		entry.errors = [ { subsystem: 'dhcp', code: 'NO_LEASE' } ];

	return entry;
};

// Three WANs on one carrier, so the pool is small enough to run out on purpose.
let wan2Up = true;

function router() {
	return [
		lanEntry('lan', 'br-lan', '10.9.0.1', 0),
		wanEntry('WAN0', 'eth1.10', '203.0.113.10', 10000, true),
		wanEntry('WAN1', 'eth1.11', '203.0.113.20', 10001, true),
		wanEntry('WAN2', 'eth1.12', '203.0.113.30', 10002, wan2Up)
	];
};

let bus = {
	call: function(object, method, args) {
		if (object == 'network' && method == 'reload')
			return {};

		if (object != 'network.interface' || method != 'dump')
			return null;

		return { interface: router() };
	}
};

uci.set('network', 'lan', 'interface');
uci.set('network', 'lan', 'proto', 'static');
uci.set('network', 'lan', 'device', 'br-lan');
uci.set('network', 'lan', 'ipaddr', '10.9.0.1');

for (let i = 0; i < 3; i++) {
	let name = sprintf('WAN%d', i);
	uci.set('network', name, 'interface');
	uci.set('network', name, 'proto', 'dhcp');
	uci.set('network', name, 'device', sprintf('eth1.%d', 10 + i));
	uci.set('network', name, 'ip4table', sprintf('%d', 10000 + i));
}

uci.set('dhcp', 'lan', 'dhcp');
uci.set('dhcp', 'lan', 'interface', 'lan');

uci.set('firewall', 'lanzone', 'zone');
uci.set('firewall', 'lanzone', 'name', 'lan');
uci.set('firewall', 'lanzone', 'network', [ 'lan' ]);

uci.set('firewall', 'wanzone', 'zone');
uci.set('firewall', 'wanzone', 'name', 'wan');
uci.set('firewall', 'wanzone', 'network', [ 'WAN0', 'WAN1', 'WAN2' ]);
uci.set('firewall', 'wanzone', 'masq', '1');

// One default route, out of the first WAN, so the classifier has something
// decisive to read and does not have to guess which side of the router the
// interfaces are on.
rtnl.setRoutes([
	{ family: 2, type: 1, oif: 'eth1.10', gateway: '203.0.113.1', table: 254 }
]);

// ------------------------------------------------------------------- helpers

function leases(list) {
	let text = '';
	for (let one in list)
		text = text + sprintf('0 %s %s %s *\n', one[0], one[1], one[2]);

	seed('/tmp/dhcp.leases', text);
};

function instance(id, extra) {
	uci.set(PACKAGE, id, 'instance');
	uci.set(PACKAGE, id, 'lan', 'lan');
	uci.set(PACKAGE, id, 'carrier', 'eth1');
	uci.set(PACKAGE, id, 'rule_pref_base', '20000');
	uci.set(PACKAGE, id, 'catch_all_pref', '30000');
	uci.set(PACKAGE, id, 'catch_all_table', '253');
	uci.set(PACKAGE, id, 'wan_error_grace', '20');

	for (let key in extra)
		uci.set(PACKAGE, id, key, extra[key]);
};

function sectionFor(id) {
	for (let one in cfg.configured()) {
		if (one.id == id)
			return one;
	}

	return null;
};

/**
 * A fresh engine over the current configuration, and a pass.
 *
 * `preRules` is what the router is already holding when the pass starts. It has
 * to be applied HERE, between the reset and the pass, because a caller that sets
 * rules before calling this has them wiped by the reset on the first line - so
 * the pass never saw them, and every assertion about what it did with them held
 * for the wrong reason.
 */
function runFresh(id, now, reserved, preRules) {
	rtnl.setRules(type(preRules) == 'array' ? preRules : []);
	rtnl.setRulesReadable(true);

	let st = engine.create(sectionFor(id));
	let out = reconcile.run(st, { bus: bus, now: now, reserved: reserved });

	return { st: st, out: out };
};

/** The client rules the kernel is holding, as `<ip> -> <table>`, sorted. */
function seated() {
	let out = [];

	for (let one in rtnl.kernelRules()) {
		// The catch-all sits at 30000 and is about a subnet, not a client.
		if (one.priority < 20000 || one.priority >= 30000)
			continue;

		push(out, sprintf('%s->%d', one.src, one.table));
	}

	return join(' ', sort(out));
};

/** How many of them there are. */
function seats() {
	let n = 0;

	for (let one in rtnl.kernelRules()) {
		if (one.priority >= 20000 && one.priority < 30000)
			n++;
	}

	return n;
};

/** The catch-all group, as `<cidr>` blocks, sorted. */
function fence() {
	let out = [];

	for (let one in rtnl.kernelRules()) {
		if (one.priority == 30000)
			push(out, one.src);
	}

	return join(' ', sort(out));
};

// ------------------------------------------------- one client per WAN, the default

leases([
	[ 'aa:bb:cc:00:00:01', '10.9.0.101', 'one' ],
	[ 'aa:bb:cc:00:00:02', '10.9.0.102', 'two' ],
	[ 'aa:bb:cc:00:00:03', '10.9.0.103', 'three' ],
	[ 'aa:bb:cc:00:00:04', '10.9.0.104', 'four' ]
]);

instance('solo', {});

let solo = runFresh('solo', 1000);

check('a pass over a readable router works', solo.out.ok, true);
check('three WANs seat three of the four clients', solo.out.bound, 3);
check('and the kernel is holding exactly three client rules', seats(), 3);
check('the fourth is waiting', length(solo.st.waiting), 1);
check('each client is on a WAN of its own',
	length(engine.wanHolders(solo.st, 'WAN0')) +
	length(engine.wanHolders(solo.st, 'WAN1')) +
	length(engine.wanHolders(solo.st, 'WAN2')), 3);
check('and no WAN carries two', engine.wanLoad(solo.st, 'WAN0'), 1);
check('nor does the next', engine.wanLoad(solo.st, 'WAN1'), 1);
check('the pool has nothing left to give', length(solo.st.freeWans), 0);
check('the whole LAN is fenced', fence(), '10.9.0.0/24');

// ------------------------------------------------------------- two to a WAN

instance('pair', { clients_per_wan: '2', catch_all_pref: '30000' });
uci.delete(PACKAGE, 'solo');

let pair = runFresh('pair', 2000);

check('two per WAN seats all four', pair.out.bound, 4);
check('and the kernel holds four client rules', seats(), 4);
check('with nobody waiting', length(pair.st.waiting), 0);

// Even, rather than two stacked on the first WAN and none on the third. A pool
// that fills front-first is a pool where the last line is idle while the first
// carries everybody.
let loads = sort([
	engine.wanLoad(pair.st, 'WAN0'),
	engine.wanLoad(pair.st, 'WAN1'),
	engine.wanLoad(pair.st, 'WAN2')
]);
check('and the pool fills evenly', join(',', loads), '1,1,2');

// Which WAN ended up carrying two is the pool order's business rather than
// anything worth pinning; that two of the three still have room, and that the
// full one does not, is the claim.
let roomy = 0;
for (let name in [ 'WAN0', 'WAN1', 'WAN2' ]) {
	if (engine.wanRoom(pair.st, name))
		roomy++;
}

check('the two WANs carrying one client each still have room', roomy, 2);
check('and both of them are still in the pool', length(pair.st.freeWans), 2);

// ------------------------------------------------------- no limit at all

instance('crowd', { clients_per_wan: '0', catch_all_pref: '30000' });
uci.delete(PACKAGE, 'pair');

let crowd = runFresh('crowd', 3000);

check('no limit seats everybody', crowd.out.bound, 4);
check('and the kernel holds four rules', seats(), 4);
check('a WAN always has room', engine.wanRoom(crowd.st, 'WAN0'), true);
check('so the pool never empties', length(crowd.st.freeWans) > 0, true);

// The thing people ask a multi-WAN router for that the old model could not do
// at all: every device on a LAN out of one chosen line, with the fail-closed
// catch-all still underneath.
uci.set(PACKAGE, 'crowd', 'carrier', 'eth1.11');

let single = runFresh('crowd', 3100);

check('a one-WAN pool with no limit seats everybody on it', single.out.bound, 4);
check('all of them on the same line', engine.wanLoad(single.st, 'WAN1'), 4);
check('and every rule points at that WAN table',
	seated(),
	'10.9.0.101/32->10001 10.9.0.102/32->10001 10.9.0.103/32->10001 10.9.0.104/32->10001');

uci.set(PACKAGE, 'crowd', 'carrier', 'eth1');

// --------------------------------------------------------------- an address range
//
// The half that decides which devices an instance may touch at all. A block
// covering one address more than the range does is a device fenced off the
// internet by an instance that will never give it a WAN.

instance('scoped', { range_from: '10.9.0.101', range_to: '10.9.0.102', catch_all_pref: '30000' });
uci.delete(PACKAGE, 'crowd');

let scoped = runFresh('scoped', 4000);

check('a scoped instance seats only what is inside it', scoped.out.bound, 2);
check('and the kernel holds two client rules', seats(), 2);

// ------------------------------------- and the DHCP hotplug path, which is the
// one that answers FIRST and runs on every single lease.
//
// `run()` decides membership three ways - the LAN's subnet, the instance's own
// address range, and the addresses a hand-placed binding reserves. `lease()`
// applied ONE of them, the subnet, and `st.lanCidr` is the whole LAN. So every
// lease for an address the operator had deliberately scoped OUT of the pool was
// seated on a pool WAN with a rule at this instance's priority - and `lease()`
// asks for no pass, so the correction waited for the periodic timer, up to
// `interval` seconds, every single time. This is the highest-frequency surface
// the package publishes and it had no probe.
let scopedSeats = seats();

let outside = reconcile.lease(scoped.st,
	{ action: 'add', mac: 'aa:bb:cc:00:9f:01', ip: '10.9.0.150' }, { now: 4100 });

check('a lease outside the instance\'s range is not seated', outside.ok, false);
says('and says why', outside.reason, /outside the range this instance hands out/);
check('and no rule was written for it', seats(), scopedSeats);

// While an address inside the range is still seated, which is what keeps the
// line above from being satisfied by a fast path that now seats nobody at all.
// .101 and .102 are the range and both are already taken by the pass above, so
// this asserts the refusal is about the RANGE and not about the address: an
// address inside the LAN and inside no range at all is what `unscoped` gets.
let stillWorks = reconcile.lease(scoped.st,
	{ action: 'add', mac: 'aa:bb:cc:00:00:01', ip: '10.9.0.101' }, { now: 4110 });

check('while an address inside it is still answered for', stillWorks.ok, true);
// The addresses are the claim. Which of the three WANs each of them landed on
// is the pool order's business, and pinning it here would make this probe fail
// the next time somebody changes how a free WAN is chosen - which is a decision
// this file has no opinion about.
let addresses = [];
let tables = {};
for (let one in rtnl.kernelRules()) {
	if (one.priority < 20000 || one.priority >= 30000)
		continue;

	push(addresses, one.src);
	tables[sprintf('%d', one.table)] = true;
}

check('the two inside the range', join(' ', sort(addresses)), '10.9.0.101/32 10.9.0.102/32');
check('on a WAN each', length(keys(tables)), 2);
check('nobody outside it is waiting either', length(scoped.st.waiting), 0);
check('and the fence covers exactly the range', fence(), '10.9.0.101/32 10.9.0.102/32');

// The device outside the range must be able to leave by the router's ordinary
// routing, which is what "no rule at all for it" means.
check('the address outside the range has no rule of its own',
	index(seated(), '10.9.0.103'), -1);

// A settled router writes nothing. The catch-all is a group of several rules
// now, and a comparison that cared about the order they came back in would tear
// it down and rebuild it on every pass - with a window each time where the LAN
// is not fenced at all.
let before = seats();
let again = reconcile.run(scoped.st, { bus: bus, now: 4030 });

check('a second pass over a settled router works', again.ok, true);
check('and writes nothing', again.bound, 0);
check('the fence is still exactly the range', fence(), '10.9.0.101/32 10.9.0.102/32');
check('and the seats are untouched', seats(), before);

// ----------------------------------------------------------- a WAN that fails

instance('failing', { clients_per_wan: '2', catch_all_pref: '30000' });
uci.delete(PACKAGE, 'scoped');

let failing = runFresh('failing', 5000);
check('everybody is seated to start with', failing.out.bound, 4);

let carried = length(engine.wanHolders(failing.st, 'WAN2'));

// WAN2 goes down, and stays down past the grace. Every client on it moves, not
// the first one: above one client per WAN a failing line is several people off
// the internet.
wan2Up = false;

reconcile.run(failing.st, { bus: bus, now: 5001 });
let moved = reconcile.run(failing.st, { bus: bus, now: 5100 });

check('the clients on a failed WAN are moved off it', engine.wanLoad(failing.st, 'WAN2'), 0);
check('all of them', moved.remapped, carried);
check('and the kernel is holding a rule for each of them somewhere else', seats(), 4);

wan2Up = true;

// ------------------------------------------------- bound by hand, so left alone
//
// A hand-placed binding's rule sits below this instance's whole client range,
// so the kernel reaches it first. An instance that seated the same device
// anyway would write a second rule nothing ever gets to, and would hold one of
// its WANs open for traffic leaving by the binding's - a client reported bound
// to a line it does not use, and one fewer WAN for everybody actually waiting.

instance('shared2', { clients_per_wan: '1', catch_all_pref: '30000' });
uci.delete(PACKAGE, 'failing');

// .102 is bound by hand. .101, .103 and .104 are not.
let held = { 'aa:bb:cc:00:00:02': '10.9.0.102' };

let reserved = runFresh('shared2', 6000, held);

check('the reserved device is not seated', engine.wanLoad(reserved.st, 'WAN0') +
	engine.wanLoad(reserved.st, 'WAN1') + engine.wanLoad(reserved.st, 'WAN2'), 3);
check('and the kernel holds no rule for its address',
	index(seated(), '10.9.0.102'), -1);
check('while the other three are seated', reserved.out.bound, 3);
check('and it is not sitting in the queue either', length(reserved.st.waiting), 0);
check('the pool has nothing left over', length(reserved.st.freeWans), 0);

// And the same guard on the hotplug path. `fillQueue` builds `st.reservedMacs`
// so an instance keeps its hands off an address a one-to-one binding decides -
// the binding's rule sits below this instance's whole range, so the kernel
// reaches it first and a client rule under it steers nothing while holding a
// WAN open that nobody can use. `lease()` never read it, so a lease event for
// the bound device took a pool line anyway.
// A seat freed first. This pool is full - the line above asserts exactly that,
// `length(reserved.st.freeWans) == 0` - and with no free WAN `engine.bind` gives
// up before it reaches `netlink.add`, so the two rule assertions below held
// whether the reserved guard existed or not. Only the `action` one had teeth.
engine.unbind(reserved.st, 'aa:bb:cc:00:00:01');

let reservedSeats = seats();

let claimed = reconcile.lease(reserved.st,
	{ action: 'add', mac: 'aa:bb:cc:00:00:02', ip: '10.9.0.102' }, { now: 6010 });

check('a lease for an address a binding already decides takes no line',
	claimed.action, 'reserved');
check('and writes no rule', seats(), reservedSeats);
check('and the kernel still holds no rule for that address',
	index(seated(), '10.9.0.102'), -1);

// The same thing keyed the way it is keyed on a real router, which is where
// this went wrong.
//
// `ctl/pass.pass()` keys a binding that follows a MAC by that MAC, and one that
// follows an address by the address - it has nothing else to key it by, because
// a binding on a typed address need never have seen a lease. Every assertion
// above hands in a MAC, and every reader in `reconcile.uc` was a lookup into a
// table of MACs, so the MAC case worked and passed. The address case - which is
// what `bmwan bind --ip` and the app's own one-to-one form both produce, and so
// very nearly all of them - missed on every pass. The instance seated the
// address anyway: two rules, the binding's winning on priority, and one of the
// pool's WANs held open for traffic that left by another.
//
// The three checks are the same three, and they are the ones that were green
// with the fault in place.
let byAddress = runFresh('shared2', 6050, { '10.9.0.102': '10.9.0.102' });

check('a binding keyed by its address reserves too', engine.wanLoad(byAddress.st, 'WAN0') +
	engine.wanLoad(byAddress.st, 'WAN1') + engine.wanLoad(byAddress.st, 'WAN2'), 3);
check('and the kernel holds no client rule for it',
	index(seated(), '10.9.0.102'), -1);
check('and it is not queued behind anybody either', length(byAddress.st.waiting), 0);
check('and it is reported as reserved rather than missing',
	byAddress.st.reservedMacs['aa:bb:cc:00:00:02'], '10.9.0.102');

// The other direction, which is the one that actually happens: the device is
// seated first and the binding is written afterwards. Its WAN has to come back.
let later = runFresh('shared2', 6100, {});
check('with nothing reserved all four compete for three WANs', later.out.bound, 3);

let took = engine.wanHolders(later.st, 'WAN0');
let victim = length(took) ? took[0] : '';

check('somebody holds WAN0', length(victim) > 0, true);

let after = reconcile.run(later.st, { bus: bus, now: 6200,
	reserved: { [victim]: later.st.devices[victim].ip } });

check('a pass after the binding is written gives the WAN back', after.ok, true);
check('and that device is no longer on it', engine.onWan(later.st, 'WAN0', victim), false);
check('nor anywhere else', later.st.devices[victim].wan, null);
check('and the kernel is not holding a rule for its address',
	index(seated(), later.st.devices[victim].ip), -1);

// A rule left behind from before the binding existed is a stray, not something
// to adopt - or the instance would take it back on the very next pass.
//
// Handed to `runFresh` rather than set before it: its first line resets the rule
// table, so a rule installed out here was gone before the pass could read it and
// both assertions below held whatever the pass did.
let adopting = runFresh('shared2', 6300, held,
	[ { priority: 20099, src: '10.9.0.102/32', table: 10001, action: 1 } ]);

check('an existing rule for a reserved address is not adopted',
	engine.wanLoad(adopting.st, 'WAN0') + engine.wanLoad(adopting.st, 'WAN1') +
	engine.wanLoad(adopting.st, 'WAN2'), 3);
check('and it is taken off the router', index(seated(), '10.9.0.102/32'), -1);

// ------------------------------- an address handed to somebody else, in the
//                                  window where the last holder is remembered
//
// `expire` keeps a departed client's record - address and all - for
// `release_grace`, because a client that will be back in twenty seconds must not
// lose its seat. dnsmasq can hand that address to somebody else inside that
// window, and then `st.devices` holds TWO records claiming one address.
//
// `adopt` re-derived ownership from `device.ip` alone. That map is many-to-one
// with no tie-break and object keys are insertion-ordered, so the record that
// happened to be created later won - and when that was the departed one, the rule
// belonging to the client actually on the LAN was adopted onto a ghost.
// `fillQueue` then re-queued the live client and `drain` bound it again: two
// client rules for one /32 into two different tables. The kernel takes the lower
// priority, so traffic left by a WAN nobody had chosen while every surface named
// the other, and a two-line pool had both lines eaten by one client.
//
// The order matters and is the whole fixture: `ghost2` has to be created BEFORE
// `ghost1` so that the departed record is the later key.
instance('recycle', { clients_per_wan: '1', catch_all_pref: '30000' });
uci.delete(PACKAGE, 'shared2');

leases([
	[ 'aa:bb:cc:00:00:22', '10.9.0.122', 'ghost2' ]
]);

let recycle = runFresh('recycle', 7000, {});

check('the first client is seated', recycle.out.bound, 1);

// The second arrives and is seated too, so its record is created after the first.
leases([
	[ 'aa:bb:cc:00:00:22', '10.9.0.122', 'ghost2' ],
	[ 'aa:bb:cc:00:00:21', '10.9.0.121', 'ghost1' ]
]);

reconcile.run(recycle.st, { bus: bus, now: 7010, reserved: {} });

check('and so is the second', seats(), 2);

// The second goes home and dnsmasq gives its address to the first, which is one
// ordinary lease renewal. The departed record is kept for the grace.
leases([
	[ 'aa:bb:cc:00:00:22', '10.9.0.121', 'ghost2' ]
]);

reconcile.run(recycle.st, { bus: bus, now: 7020, reserved: {} });

let onThatAddress = 0;
for (let one in rtnl.kernelRules()) {
	if (one.priority >= 20000 && one.priority < 30000 && one.src == '10.9.0.121/32')
		onThatAddress++;
}

check('one address carries one client rule, not two', onThatAddress, 1);

// And the client that is actually on the LAN is the one holding it.
check('and the client the lease file names holds it',
	recycle.st.devices['aa:bb:cc:00:00:22'].ip, '10.9.0.121');
check('while the record kept for the departed one holds no line',
	recycle.st.devices['aa:bb:cc:00:00:21'].wan, null);

// ------------------------------- a lease file that cannot be read at all
//
// `leases.fromFile()` answers null for a file it could not read, and its own
// docstring says the caller must treat that as "no information" rather than
// "nobody is here" - the second would unbind every client on the LAN because a
// file was briefly missing during a dnsmasq restart. `expire`, `refreshDevices`
// and `fillQueue` all honour it.
//
// `adopt` did not: it turned null into an empty map, found no owner for any
// address, called every client rule a stray and deleted it - and the fail-closed
// catch-all installed earlier in the same pass stayed up, so the whole LAN went
// dark behind it. The only trace was a `debug` line, which prints under an
// environment variable the daemon is never started with. Permanent wherever
// `option leasefile` has been moved, or DHCPv4 is served by odhcpd or a relay so
// /tmp/dhcp.leases never exists at all.
instance('blind', { clients_per_wan: '1', catch_all_pref: '30000' });
uci.delete(PACKAGE, 'recycle');

leases([
	[ 'aa:bb:cc:00:00:31', '10.9.0.131', 'one' ],
	[ 'aa:bb:cc:00:00:32', '10.9.0.132', 'two' ]
]);

let blind = runFresh('blind', 8000, {});

check('two clients are seated before the file goes', blind.out.bound, 2);

let seatedBefore = seated();

unlink('/tmp/dhcp.leases');

check('and the lease file really cannot be read', readfile('/tmp/dhcp.leases'), null);

let noFile = reconcile.run(blind.st, { bus: bus, now: 8010, reserved: {} });

check('a pass with no lease file still completes', noFile.ok, true);
check('and takes nobody off the router', seated(), seatedBefore);
check('and calls nothing a stray, because it learned nothing', noFile.removedStrays, 0);
check('and the seat is still remembered',
	blind.st.devices['aa:bb:cc:00:00:31'].wan != null, true);

// ------------------------------- and a lease that has simply gone, in the grace
//
// `expire` keeps a departed client's record and its WAN for `release_grace`,
// because most of the time a lease disappearing is a laptop closing its lid, and
// handing the line to the next person in the queue every time would make the
// queue the only thing anybody ever experienced. Reading the lease file as the
// list of who may own an address undid that: the record stayed and its rule was
// swept, which is the same thing with extra steps.
leases([[ 'aa:bb:cc:00:00:31', '10.9.0.131', 'one' ]]);

reconcile.run(blind.st, { bus: bus, now: 8030, reserved: {} });

check('the departed client is still remembered inside the grace',
	blind.st.devices['aa:bb:cc:00:00:32'] != null, true);
check('and keeps its seat', index(seated(), '10.9.0.132/32') >= 0, true);
check('and its WAN', blind.st.devices['aa:bb:cc:00:00:32'].wan != null, true);

// Past the grace it goes, which is what keeps the two lines above from being
// satisfied by a daemon that never releases anybody.
reconcile.run(blind.st, { bus: bus, now: 8030 + 121, reserved: {} });

check('and past the grace it is released', index(seated(), '10.9.0.132/32'), -1);

// ------------------------------------------- a renewal with nowhere to put it
//
// `engine.readdress` has exactly one production caller: `reconcile.lease`'s
// 'update' path, taken when a bound client's lease reports an address its
// rule does not already name. Nothing else in the package reaches it, so
// without a case here a regression there - the wrong rule kept, the wrong one
// dropped, the WAN let go by mistake - would turn nothing red.
//
// The window is one priority wide on purpose. Every other case in this file
// has ten thousand slots of room, which never exercises the branch a router
// running its own range to the edge actually takes: with nothing free to
// overlap onto, readdress takes the old rule off and writes the new one at
// the SAME priority instead of handing the client a fresh one.
instance('renew', { rule_pref_base: '29999' });
uci.delete(PACKAGE, 'blind');

leases([[ 'aa:bb:cc:00:00:41', '10.9.0.141', 'renew' ]]);

let renew = runFresh('renew', 9000, {});

check('the one priority in the window seats the one client', renew.out.bound, 1);

let beforeRenewal = renew.st.devices['aa:bb:cc:00:00:41'];
let renewPref = beforeRenewal.pref;
let renewTable = beforeRenewal.table;
let renewWan = beforeRenewal.wan;

let renewed = reconcile.lease(renew.st,
	{ action: 'update', mac: 'aa:bb:cc:00:00:41', ip: '10.9.0.142' }, { now: 9010 });

check('a renewal with no priority left over is still readdressed, not rebound',
	renewed.action, 'readdressed');
check('and still reports the WAN it already had', renewed.wan, renewWan);

let afterRenewal = renew.st.devices['aa:bb:cc:00:00:41'];
check('the device record moves onto the new address', afterRenewal.ip, '10.9.0.142');
check('at the very priority it already held', afterRenewal.pref, renewPref);
check('through the very table it already had', afterRenewal.table, renewTable);

check('the kernel carries the new address at that priority and table',
	index(seated(), sprintf('10.9.0.142/32->%d', renewTable)) >= 0, true);
check('and no longer carries the address it renewed away from',
	index(seated(), '10.9.0.141/32'), -1);
check('one rule moved rather than a second one appearing', seats(), 1);

// A missing rule below the highest surviving priority is free space, even
// after adoption or process restart. Three clients in a three-slot band make
// forgetting that hole observable immediately instead of after days of churn.
uci.delete(PACKAGE, 'renew');
instance('churn', { rule_pref_base: '29997' });
leases([
	[ 'aa:bb:cc:00:00:51', '10.9.0.151', 'first' ],
	[ 'aa:bb:cc:00:00:52', '10.9.0.152', 'second' ],
	[ 'aa:bb:cc:00:00:53', '10.9.0.153', 'third' ]
]);
let churn = runFresh('churn', 10000, {});
check('three clients fill the three-slot band', churn.out.bound, 3);
let destinations = seated();
for (let cycle = 0; cycle < 8; cycle++) {
	let kept = [];
	for (let one in rtnl.kernelRules()) {
		if (one.priority != 29997)
			push(kept, one);
	}
	rtnl.setRules(kept);
	if (cycle == 4)
		churn.st = engine.create(sectionFor('churn'));
	let recovered = reconcile.run(churn.st, { bus: bus, now: 10030 + cycle * 30, reserved: {} });
	check(sprintf('churn %d reuses the hole and binds every client', cycle), seats(), 3);
	check(sprintf('churn %d preserves every client-to-WAN table', cycle), seated(), destinations);
	check(sprintf('churn %d leaves no client waiting on a falsely full band', cycle), recovered.waiting, 0);
}

// An acknowledged kernel failure leaves the number occupied. Do not turn
// freeing a hole into allocating over a stray that could not be removed.
let occupiedAfterFailure = [];
for (let one in rtnl.kernelRules()) {
	if (one.priority != 29997)
		push(occupiedAfterFailure, one);
}
push(occupiedAfterFailure, { priority: 29997, src: '10.9.0.199/32', dst: '', table: 123,
	action: 1, family: 2 });
push(occupiedAfterFailure, { priority: 29998, src: '192.0.2.22/32', dst: '', table: 321,
	action: 1, family: 2 });
rtnl.setRules(occupiedAfterFailure);
rtnl.setRejectDeletes(true);
let refusedRemoval = reconcile.run(churn.st, { bus: bus, now: 10400, reserved: {} });
check('a failed removal is not reported as removed', refusedRemoval.removedStrays, 0);
check('a failed removal does not free its occupied slot', refusedRemoval.waiting, 1);
check('no additional rule appears over the failed removal', seats(), 4);
rtnl.setRejectDeletes(false);
let retriedRemoval = reconcile.run(churn.st, { bus: bus, now: 10430, reserved: {} });
check('a successful later removal is reported', retriedRemoval.removedStrays, 1);
check('the freed slot binds the waiting client in the same pass', retriedRemoval.waiting, 0);
check('foreign source rules survive priority reuse',
	index(seated(), '192.0.2.22/32->321') >= 0, true);
check('the deleted stray is not left behind', index(seated(), '10.9.0.199/32'), -1);

report();
