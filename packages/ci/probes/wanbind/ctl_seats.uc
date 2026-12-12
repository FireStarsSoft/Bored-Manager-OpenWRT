// The seats, the history ring and the lease queue, driven rather than read.
//
// `wanbind/ctl/seats.uc`, `ctl/events.uc` and `ctl/lease_events.uc` are T63.
// `probes/wanbind-service.uc` drives `pin`, `reassign`, `unassign` and `release`
// through the ubus door already; what this file holds is the three things T63
// ADDED rather than moved:
//
//   the ring        every seat change is written down where it happens - bound,
//                   moved with the line it came off, released, held - two
//                   hundred per instance, newest first, and gone with the
//                   instance.
//   the queue       a lease that arrives while the WAN facts are not read whole
//                   is held, newest wins per MAC, 1024 MACs at most, and applied
//                   the moment the store completes [P15].
//   the unarmed     `pin`, `reassign`, `unassign`, `release` and `lease` reach no
//                   `guard_arm` whatever the policy says (§5.2).

import { cursor } from 'uci';
import { seed } from 'fs';

import * as rtnl from 'rtnl';

import * as prepareCtl from 'bm.wanbind.ctl.prepare';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as seatsCtl from 'bm.wanbind.ctl.seats';
import * as events from 'bm.wanbind.ctl.events';
import * as leaseEvents from 'bm.wanbind.ctl.lease_events';
import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as setCtl from 'bm.wanbind.ctl.instance_set';

import { check, report, says } from 'probe';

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
	entry('f3', 'dhcp', 'eth4.103', '100.64.1.5', 10103)
];

let calls = { guard: 0 };

let bus = {
	call: function(object, method, args) {
		if (object == 'network.interface' && method == 'dump')
			return { interface: router };

		if (object == 'bm.agent' && method == 'guard_arm') {
			calls.guard++;
			return { ok: true, snapshot: 'guard-probe', deadline: 120 };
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
uci.set('firewall', 'lanzone', 'zone');
uci.set('firewall', 'lanzone', 'name', 'lan');
uci.set('firewall', 'lanzone', 'network', [ 'lan' ]);
uci.set('firewall', 'wanzone', 'zone');
uci.set('firewall', 'wanzone', 'name', 'wan');
uci.set('firewall', 'wanzone', 'network', [ 'wan', 'f1', 'f2', 'f3' ]);
uci.set('firewall', 'wanzone', 'masq', '1');

uci.set(PACKAGE, 'main', 'wanbind');
uci.set(PACKAGE, 'home', 'instance');
uci.set(PACKAGE, 'home', 'lan', 'lan');
uci.set(PACKAGE, 'home', 'carrier', 'eth4');
uci.set(PACKAGE, 'home', 'rule_pref_base', '20000');
uci.set(PACKAGE, 'home', 'catch_all_pref', '30000');
uci.set(PACKAGE, 'home', 'catch_all_table', '253');

// The guard policy the never-arming verbs are held to: `auto`, which arms every
// write on the closed list that sends nothing.
uci.set('bm_agent', 'main', 'agent');
uci.set('bm_agent', 'main', 'guard', 'auto');

seed('/tmp/dhcp.leases',
	'0 aa:bb:cc:dd:ee:01 192.0.2.50 one *\n' +
	'0 aa:bb:cc:dd:ee:02 192.0.2.51 two *\n');

wansCtl.attach(bus);
prepareCtl.attachSystem((command, timeout) => 0);
reloadCtl.load();
events.reset();
passCtl.pass();

function ruleFor(ip) {
	for (let one in rtnl.kernelRules()) {
		if (('' + one.src) == ip + '/32')
			return one;
	}

	return null;
};

function wanOf(mac) {
	for (let one in seatsCtl.assignments('home').assignments) {
		if (one.mac == mac)
			return one.wan;
	}

	return '';
};

function newest(n) {
	let page = events.list('home', { limit: n });

	return (length(page.events) >= n) ? page.events[n - 1] : { kind: '', wan: '', from: '', mac: '' };
};

// ------------------------------------------------------------------ the ring

let seated = events.list('home', {});

check('the pass seated both leases and the ring says so', seated.total, 2);
check('as bound', sprintf('%J', map(seated.events, (e) => e.kind)), '[ "bound", "bound" ]');
check('naming the line each took', length(newest(1).wan) > 0, true);

let was = wanOf('aa:bb:cc:dd:ee:01');
let free = null;

for (let name in [ 'f1', 'f2', 'f3' ]) {
	if (name != was && name != wanOf('aa:bb:cc:dd:ee:02'))
		free = name;
}

let pinned = seatsCtl.pin({ instance: 'home', mac: 'aa:bb:cc:dd:ee:01', wan: free });

check('a pin onto the free line is taken', pinned.ok, true);
check('a pin to another line is recorded as moved', newest(1).kind, 'moved');
check('onto the line it was pinned to', newest(1).wan, free);
check('from the line it came off', newest(1).from, was);
check('and the release that made room is recorded before it', newest(2).kind, 'released');
check('newest first: the release names the line given up', newest(2).wan, was);

let held = seatsCtl.unassign({ instance: 'home', mac: 'aa:bb:cc:dd:ee:02' });

check('a client taken off its line is held', held.ok, true);
check('and the ring records the hold', newest(1).kind, 'held');
check('after the release it began with', newest(2).kind, 'released');
check('the hold is what waiting counts', seatsCtl.waiting('home', {}).counts.held, 1);

let lifted = seatsCtl.release({ instance: 'home', mac: 'aa:bb:cc:dd:ee:02' });

check('lifting the hold queues the client', lifted.queued, true);

passCtl.pass();

check('and the next pass seats it, recorded as bound again', newest(1).kind, 'bound');
check('with a rule for it on the router', ruleFor('192.0.2.51') != null, true);

check('none of the four seat verbs, nor the pass, reached bm.agent under auto', calls.guard, 0);

// The ring's bound, on an instance of its own so the rows above are not what is
// counted. Two hundred kept, the fifty oldest gone, newest first.
for (let i = 0; i < 250; i++)
	events.record('bounded', 'bound', { mac: sprintf('02:00:00:00:%02x:%02x', i >> 8, i & 255), wan: 'f1' });

let bounded = events.list('bounded', { limit: 10 });

check('a ring keeps two hundred transitions', bounded.total, 200);
check('the newest first', bounded.events[0].mac, '02:00:00:00:00:f9');
check('and the oldest kept is the fifty-first recorded',
	events.list('bounded', { offset: 199, limit: 1 }).events[0].mac, '02:00:00:00:00:32');
check('a page past the end is not capped', events.list('bounded', { offset: 190, limit: 50 }).capped, false);
check('a page short of the end is', bounded.capped, true);
check('a word that is not a transition records nothing', events.record('bounded', 'flushed', {}), false);

// ----------------------------------------------------------------- the queue
//
// netifd goes away: `lost()` drops `complete`, which is the state a router past
// the dump ceiling is in for the hundred seconds its first sweep takes.

wansCtl.lost();

check('the facts are no longer read whole', wansCtl.complete(), false);

let early = leaseEvents.lease({ action: 'add', mac: 'aa:bb:cc:dd:ee:03', ip: '192.0.2.52', host: 'three' });

check('a lease during the fill is held', early.action, 'queued');
says('and says why', early.reason, /not been read whole/);
check('no rule is written for it before the store completes', ruleFor('192.0.2.52'), null);

let renewed = leaseEvents.lease({ action: 'add', mac: 'aa:bb:cc:dd:ee:03', ip: '192.0.2.53', host: 'three' });

check('the same MAC again is still one held event', leaseEvents.pending().held, 1);
check('whose content is the newer one', renewed.action, 'queued');

wansCtl.fill({ atStart: true });

check('the store completes', wansCtl.complete(), true);
check('a lease held during the fill is applied once the store completes', ruleFor('192.0.2.53') != null, true);
check('as its newest event, not the one it replaced', ruleFor('192.0.2.52'), null);
check('the ring is empty again', leaseEvents.pending().held, 0);
check('and says it drained one', leaseEvents.pending().drained, 1);

// Bounded: 1030 MACs while the store is incomplete, all off the LAN so applying
// them changes nothing, and the six oldest are the ones that go.
leaseEvents.reset();
wansCtl.lost();

for (let i = 0; i < 1030; i++) {
	leaseEvents.lease({ action: 'add', mac: sprintf('02:00:00:01:%02x:%02x', i >> 8, i & 255),
		ip: sprintf('198.51.%d.%d', i >> 8, i & 255), host: '' });
}

check('the ring holds 1024 MACs', leaseEvents.pending().held, 1024);
check('and drops the oldest past that', leaseEvents.pending().dropped, 6);

wansCtl.fill({ atStart: true });

check('all of them are drained on completion', leaseEvents.pending().drained, 1024);
check('the lease fast path reached bm.agent never', calls.guard, 0);

// ------------------------------------------------------ gone with the instance

check('the instance has history before it is deleted', events.list('home', {}).total > 0, true);

uci.set('bm_agent', 'main', 'guard', 'off');

let deleted = setCtl.instanceDelete({ id: 'home' });

check('the instance is deleted', deleted.ok, true);
check('and its history goes with it', events.list('home', {}).total, 0);

report();
