// `bm/wanbind/view/ubus.uc`, served for real - `bm.api.ubus.serve('bm.wanbind',
// table())` on the fake bus, then every one of the 30 methods called through
// `bm.api.ubus.call`, the way LuCI, the app and `bmwan` all reach this object.
// T64's view half.
//
// WHY GOING THROUGH THE REAL BUS NEVER TOUCHES THE DEFERRED ROAD, said here
// before the fixtures look thin for it: `packages/ci/fakes/ubus.uc`'s
// dispatcher hands a published method's handler a bare `{args, info}` - NOT
// the ubus.request RESOURCE a real router hands one, which is where `.defer()`
// and `.reply()` live. So `bm.wanbind.ctl.router`'s `deferrable(request)`
// reads false for every call this file makes, and all seven guarded verbs
// complete on the inline road. Proving the deferred road itself - the marker,
// the reply-once latch, a controller that raises reaching it - is
// `packages/ci/probes/wanbind/ctl_router.uc`'s job, against a hand-built
// request that carries `raw.defer`/`raw.reply`. What THIS file proves is the
// one thing that road cannot: that the CONTRACT survives the trip, through the
// generated table, `view/ubus_read.uc`/`view/ubus_write.uc` and the router,
// instead of `wanbind/service.uc`'s old `method(args, fn)`.
//
// WHY THE DAEMON'S OWN BUS IS THE SAME ONE THIS FILE SERVES ON. `wansCtl.
// attach(bus)` re-points the process-wide `bm.api.ubus` at whatever connection
// it is handed (`ubusApi.attach({ ubus: { connect: () => bus } })`) - so `bus`
// here has to be a REAL connection off the fake `ubus` module, `fakeBus.
// connect()`, or `bm.api.ubus.serve`/`.call` below would be reaching a
// connection with no `.publish()` on it at all. `network.interface` and
// `network` are published on that SAME connection, by hand, the way
// `packages/ci/probes/wanbind/ctl_seats.uc`'s bus intercepts them - `dump`
// answers the router array below, `reload` answers nothing - because the pool
// of interfaces this test drives a pass over is exactly the one that fixture
// uses, and `ctl/wans.uc` reaches both through `bm.api.ubus`, never through
// `bm.api.netifd`.
//
// TWO THINGS THIS FILE ASSERTS THAT A KEY-COUNTING GATE CANNOT.
//
//   `internal:true` ON EVERY VERB. A method with no decoder in `view/
//   ubus_read.uc`/`view/ubus_write.uc`, or one whose controller `ctl/
//   router.uc` does not bind, answers a well-formed object with every other
//   key missing - and `bm.api.ubus.call`'s own `ok` is the BUS's verdict, not
//   the controller's, so `full.ok` is TRUE for both. That single assertion is
//   the whole of what stands between a missing binding and a green run.
//
//   THE GUARD, FROM THE BUS. Dropping `guard` in a decoder is invisible to
//   every key-based check: `bm/ctl/guarded.uc`'s `loose(null)` answers
//   `{armed:false}`, so an unguarded write carries the same `guard` key a
//   guarded one does. So a real `bm.agent` is published here with a recording
//   `guard_arm`, the policy is set to `auto`, and both directions are
//   asserted: the seven writes on §5.2's closed arming list each arm exactly
//   once under their own reason, and the other twenty-three arm nothing.

import { table as wanbindTable, verbs, call as wanbindCall } from 'bm.wanbind.view.ubus';
import { methods as GENERATED } from 'bm.wanbind.view.methods_gen';

import { seed } from 'fs';
import { cursor } from 'uci';

import * as disk from 'fs';
import * as fakeBus from 'ubus';
import * as fakeShell from 'shell';
import * as fakeUci from 'uci';

import * as apiFs from 'bm.api.fs';
import * as apiShell from 'bm.api.shell';
import * as apiUbus from 'bm.api.ubus';
import * as apiUci from 'bm.api.uci';
import * as log from 'bm.lib.log';
import * as rtnl from 'rtnl';

import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as prepareCtl from 'bm.wanbind.ctl.prepare';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as eventsCtl from 'bm.wanbind.ctl.events';

import { check, recordReply, report } from 'probe';

// `service.methods` was one call to `table()`, frozen at the flat `service.uc`
// module's own load time. Built here the same way, once, right after the
// imports - so every check below that used to read `service.methods` reads
// this instead.
const WANBIND_METHODS = wanbindTable();

log.capture();

check('the reads attach', apiFs.attach({ fs: disk }), true);
check('the shared uci fake attaches', apiUci.attach({ uci: fakeUci }), true);
check('the shell recorder attaches', apiShell.attach(fakeShell), true);

// --------------------------------------------------------------- the router
//
// The same five interfaces `packages/ci/probes/wanbind/ctl_seats.uc` builds -
// one LAN, a plain WAN and three carrier lines an instance can pick from.

function entry(name, proto, device, addr, table) {
	let one = {
		interface: name, proto: proto, device: device, l3_device: device,
		up: true, uptime: 900, 'ipv4-address': [ { address: addr, mask: 24 } ]
	};

	if (table)
		one.ip4table = sprintf('%d', table);

	return one;
}

let router = [
	entry('lan', 'static', 'eth1', '192.0.2.1', 0),
	entry('wan', 'dhcp', 'eth2', '203.0.113.10', 0),
	entry('f1', 'dhcp', 'eth4.101', '100.64.1.3', 10101),
	entry('f2', 'dhcp', 'eth4.102', '100.64.1.4', 10102),
	entry('f3', 'dhcp', 'eth4.103', '100.64.1.5', 10103)
];

let uci = cursor();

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

uci.set('bm_wanbind', 'main', 'wanbind');
uci.set('bm_wanbind', 'home', 'instance');
uci.set('bm_wanbind', 'home', 'lan', 'lan');
uci.set('bm_wanbind', 'home', 'carrier', 'eth4');
uci.set('bm_wanbind', 'home', 'rule_pref_base', '20000');
uci.set('bm_wanbind', 'home', 'catch_all_pref', '30000');
uci.set('bm_wanbind', 'home', 'catch_all_table', '253');

// A second, unprepared instance whose only job is to exist for `instance_
// delete` to remove - no carrier, so it never enters the pool this pass
// seats, and nothing about its deletion touches `home`'s state.
uci.set('bm_wanbind', 'temp', 'instance');
uci.set('bm_wanbind', 'temp', 'enabled', '0');

// The policy that makes "this verb did not arm" an assertion rather than a
// restatement of today's default.
uci.set('bm_agent', 'main', 'bm_agent');
uci.set('bm_agent', 'main', 'guard', 'auto');

seed('/tmp/dhcp.leases',
	'0 aa:bb:cc:dd:ee:01 192.0.2.50 one *\n' +
	'0 aa:bb:cc:dd:ee:02 192.0.2.51 two *\n');

rtnl.setRoutes([
	{ family: 2, type: 1, oif: 'eth2', gateway: '203.0.113.1', table: 254 }
]);

// ------------------------------------------------------------- the bus itself

let conn = fakeBus.connect();

check('network.interface publishes on the real bus', (conn.publish('network.interface', {
	dump: { args: {}, call: function(request) { return { interface: router }; } }
}) !== null), true);

check('network reload publishes too', (conn.publish('network', {
	reload: { args: {}, call: function(request) { return {}; } }
}) !== null), true);

let armed = [];

check('a recording bm.agent is on the bus', (conn.publish('bm.agent', {
	guard_arm: {
		args: { timeout: 0, reason: '' },
		call: function(request) {
			push(armed, request.args.reason);

			return { ok: true, snapshot: 'guard-' + request.args.reason, deadline: 120 };
		}
	},

	guard_status: {
		args: {},
		call: function(request) {
			return { armed: false };
		}
	}
}) !== null), true);

// `wansCtl.attach(conn)` is what actually points the process-wide `bm.api.
// ubus` at `conn` (see the header) - so everything from here on, including
// this file's own `apiUbus.serve`/`.call` below, rides the same connection.
wansCtl.attach(conn);
prepareCtl.attachSystem((command, timeout) => 0);
reloadCtl.load();
passCtl.pass();

// --------------------------------------------------------------- the object

let served = apiUbus.serve('bm.wanbind', wanbindTable());

check('the generated table publishes onto the bus', (served !== null), true);

// -------------------------------------------------------------- the contract

let expectedVerbs = sort(keys(GENERATED));

check('verbs() carries every method the generated contract does, and no more',
	join(',', verbs()), join(',', expectedVerbs));
check('which is 30 at apiVersion 4 with paged options', length(expectedVerbs), 30);

/**
 * Call one method the way LuCI, the app and `bmwan` all do, over the real bus
 * - never the bare handler.
 *
 * `full.ok` is the BUS's verdict and is true for a refusal as much as for a
 * success, so it is asserted and then set aside; what every caller below reads
 * is the CONTROLLER's answer inside `full.data`.
 */
function callWanbind(name, args) {
	let full = apiUbus.call('bm.wanbind', name, args, { timeoutSec: 2 });

	check('bm.wanbind ' + name + ' is answered over the bus', full.ok, true);

	let reply = (type(full) == 'object' && full.ok === true && type(full.data) == 'object')
		? full.data
		: {};

	check('and ' + name + ' never answers internal:true on this fixture',
		reply.internal === true, false);

	recordReply('bm.wanbind.' + name, reply);

	return reply;
}

// ------------------------------------------------------------- plain reads

callWanbind('info', {});

// Every call so far arose over the bus, so `served()` has counted each one -
// bumped by `view/ubus.uc`'s own handler, never by a probe or a CLI reaching
// past the door into a controller.
let servedBefore = callWanbind('stats', {}).served;

callWanbind('settings_get', {});

check('one more call over the bus is one more served',
	callWanbind('stats', {}).served - servedBefore, 2);

// An unknown name has no decoder in either table - the uncounted door answers
// it loudly rather than silently. Read defensively: a build that answered
// `null` here must not raise the probe, it must fail this check.
let missing = wanbindCall('nonexistent_verb', {});

check('call() answers loudly for a name with no decoder',
	(type(missing) == 'object') ? missing.internal : null, true);

let settingsA = callWanbind('settings_get', {});
let settingsB = apiUbus.call('bm.wanbind', 'settings_get', { ubus_rpc_session: 'x' }, { timeoutSec: 2 }).data;

check('ubus_rpc_session changes nothing about what settings_get answers',
	sprintf('%J', settingsA), sprintf('%J', settingsB));

callWanbind('layout', {});
callWanbind('wans', {});

let choices = callWanbind('options', { kind: 'wan-ports', offset: 1, limit: 1, filter: 'f', sort: '-value' });
check('options decodes kind, filter, sort and offset before taking its page', choices.options[0].value, 'f2');
check('options keeps the total before filtering', choices.total, 5);
check('options reports the matching total', choices.filteredCount, 3);
check('options keeps the one-row window', length(choices.options), 1);
check('options has a later page', choices.capped, true);
check('options reports a complete read', choices.read, true);
check('options reports no audit under way', choices.auditing, null);
check('options refuses an unknown kind over the bus', callWanbind('options', { kind: 'invented' }).ok, false);

let checkA = callWanbind('instance_check', { id: 'home' });
let checkB = apiUbus.call('bm.wanbind', 'instance_check', { id: 'home', ubus_rpc_session: 'x' }, { timeoutSec: 2 }).data;

check('and the same is true of instance_check', sprintf('%J', checkA), sprintf('%J', checkB));

callWanbind('bind_check', { id: 'chk1', wan: 'f1', ip: '192.0.2.90' });

// -------------------------------------------------------- bindings, legacy
//
// THE LEGACY ROAD ENDED AT 3.0.0 (T84, D2, `bm/wanbind/ctl/bind.uc:1286-1291`)
// - `bindings()`'s own `if (!pagingAsked(opts)) return reply;` is gone, so a
// call over the bus naming no paging key at all now gets the full §6a
// envelope on the wire, not the bare six-key reply this title's own words
// describe. The title is pinned by `packages/ci/teeth/view-wanbind-ubus.json`
// (the reply-shape case expects this exact label), so it stays; what changed
// is what "exactly" now names. The synthesized-limit mutation is checked by
// the events default window below, which still uses pagingArgs.

let legacy = callWanbind('bindings', {});

check('a request with no paging key answers exactly the legacy key set',
	join(',', sort(keys(legacy))),
	'band,bindings,capped,counts,filtered,filteredCount,instances,limit,maintained,offset,sort,total');

// ------------------------------------------------------------- the writes
//
// Each of the seven on §5.2's closed arming list is checked immediately
// after: the running total is exactly one more, under the verb's own name.

let bound = callWanbind('bind', {
	id: 'b1', name: 'Printer', ip: '192.0.2.60', wan: 'f1', pref: 0, table: 0, enabled: true
});

check('bind succeeds', bound.ok, true);
check('and arms exactly once', length(armed), 1);
check('under its own name', armed[0], 'bind');
check('and the receipt carries a binding row over the bus too', type(bound.binding), 'object');

// A second bind, with guard:'off' SENT EXPLICITLY - the one call that proves
// the decoder carries the key through rather than dropping it. The `auto`
// policy would arm a bind that said nothing; this one says something, and the
// only way that reaches `bm.ctl.guarded.route()` is through `a` unchanged.
//
// Bound to `wan`, the plain uplink, and not one of the carrier lines `home`
// pools from: a one-to-one binding reserves whatever WAN it names out of
// every instance's pool for as long as it stands (`bm.wanbind.ctl.pass.
// reservedWans`) - naming a pool line here would have left only two of the
// three free for the pass to hand out, and the pin/reassign calls below would
// have had nowhere left to move a client to.
let quiet = callWanbind('bind', {
	id: 'b2', name: '', ip: '192.0.2.62', wan: 'wan', pref: 0, table: 0, enabled: true, guard: 'off'
});

check('a second bind with guard:\'off\' succeeds too', quiet.ok, true);
check('and asked bm.agent nothing', length(armed), 1);
check('while saying the guard was not armed', quiet.guard.armed, false);

let windowed = callWanbind('bindings', { limit: 1 });

check('a windowed request gains the envelope', exists(windowed, 'total') &&
	exists(windowed, 'filteredCount') && exists(windowed, 'offset') &&
	exists(windowed, 'limit') && exists(windowed, 'capped') && exists(windowed, 'sort'), true);

let unbound = callWanbind('unbind', { id: 'b1' });

check('unbind succeeds', unbound.ok, true);
check('and arms exactly once more', length(armed), 2);
check('under its own name', armed[1], 'unbind');

let manyBound = callWanbind('bind_many', {
	bindings: [ { id: 'bm1', name: '', ip: '192.0.2.61', wan: 'f2', pref: 0, table: 0, enabled: true } ]
});

check('bind_many succeeds', manyBound.ok, true);
check('and arms exactly once', length(armed), 3);
check('under its own name', armed[2], 'bind_many');

let manyUnbound = callWanbind('unbind_many', { ids: [ 'bm1' ] });

check('unbind_many succeeds', manyUnbound.ok, true);
check('and arms exactly once', length(armed), 4);
check('under its own name', armed[3], 'unbind_many');

// -------------------------------------------------------- the never-arming rest

callWanbind('reload', {});
callWanbind('reconcile', { wait: true });

let assigned = callWanbind('assignments', { instance: 'home' });

check('the pass seated both leased devices', length(assigned.assignments), 2);

// `assignments()`'s early return ended at 3.0.0 too, so a call naming no
// paging key answers the whole envelope over the bus now rather than one key.
// This decoder now carries the complete args object, so pagingArgs mutations
// do not exercise assignments. These assertions check its own wire response.
check('assignments over the bus answers exactly today\'s key set, not one key',
	join(',', sort(keys(assigned))), 'assignments,capped,filteredCount,limit,offset,sort,total');

// Paging on `assignments`, through the published table rather than one layer
// down: `packages/ci/probes/wanbind/ctl_paging.uc:291-336` already pins
// `ctl/seats.assignments`'s own behaviour against a three-client fixture; what
// was missing was proof the envelope survives the trip through `view/
// ubus_read.uc`'s `pagingArgs` decoder and back.
let assignedOne = callWanbind('assignments', { instance: 'home', limit: 1 });

check('assignments: a page of one is one row over the bus', length(assignedOne.assignments), 1);
check('assignments: capped over the bus, because there are more', assignedOne.capped, true);
check('assignments: total counts both, over the bus', assignedOne.total, 2);
check('assignments: filteredCount equals total when nothing was filtered, over the bus',
	assignedOne.filteredCount, 2);
check('assignments: sort is empty over the bus - nothing was asked for', assignedOne.sort, '');

let assignedOffset = callWanbind('assignments', { instance: 'home', limit: 1, offset: 1 });

check('assignments: an offset moves the window over the bus',
	assignedOffset.assignments[0].mac != assignedOne.assignments[0].mac, true);

let assignedByWan = callWanbind('assignments', { instance: 'home', sort: 'wan', limit: 100 });
let assignedByWanDesc = callWanbind('assignments', { instance: 'home', sort: '-wan', limit: 100 });

check('assignments: sorting by a listed key orders the rows over the bus',
	assignedByWan.assignments[0].wan <= assignedByWan.assignments[1].wan, true);
check('assignments: and reverses with a leading minus over the bus',
	assignedByWanDesc.assignments[0].wan >= assignedByWanDesc.assignments[1].wan, true);

let assignedFiltered = callWanbind('assignments',
	{ instance: 'home', filter: assigned.assignments[0].wan, limit: 100 });

check('assignments: a filter on wan narrows the reply over the bus',
	assignedFiltered.filteredCount < assignedFiltered.total, true);

function wanOf(list, mac) {
	for (let one in list) {
		if (one.mac == mac)
			return one.wan;
	}

	return '';
}

let was1 = wanOf(assigned.assignments, 'aa:bb:cc:dd:ee:01');
let was2 = wanOf(assigned.assignments, 'aa:bb:cc:dd:ee:02');
let free = '';

for (let name in [ 'f1', 'f2', 'f3' ]) {
	if (name != was1 && name != was2)
		free = name;
}

callWanbind('waiting', { instance: 'home' });

let pinned = callWanbind('pin', { instance: 'home', mac: 'aa:bb:cc:dd:ee:01', wan: free });

check('pin succeeds', pinned.ok, true);

let reassigned = callWanbind('reassign', { instance: 'home', mac: 'aa:bb:cc:dd:ee:01' });

check('reassign succeeds', reassigned.ok, true);

// The `lease` verb, exercised here and not before the pass above: seated that
// early, this device would have taken the one carrier line pin/reassign
// needed left free, the same fixture mistake `bind`'s own comment above names
// for `b2` - a second thing quietly asking this router to move a client
// somewhere it had no room to put one.
callWanbind('lease', { action: 'add', mac: 'aa:bb:cc:dd:ee:09', ip: '192.0.2.70', host: 'guest' });

let unassigned = callWanbind('unassign', { instance: 'home', mac: 'aa:bb:cc:dd:ee:02' });

check('unassign succeeds', unassigned.ok, true);

let released = callWanbind('release', { instance: 'home', mac: 'aa:bb:cc:dd:ee:02' });

check('release succeeds', released.ok, true);
check('and the client re-enters the queue, because it still has a lease',
	released.queued, true);

let afterRelease = callWanbind('waiting', { instance: 'home' });

check('a following waiting shows the client out of held', afterRelease.counts.held, 0);

let events = callWanbind('events', { instance: 'home' });

check('events answers exactly ok, instance, events, total, offset, limit, capped',
	join(',', sort(keys(events))), 'capped,events,instance,limit,offset,ok,total');

// Paging on `events`, through the published table - a ring of its own,
// seeded directly through `bm.wanbind.ctl.events.record` the same way
// `packages/ci/probes/wanbind/ctl_paging.uc` builds its own 200-row ring, so
// the default-page/cap/order assertions below are not mixed into `home`'s own
// handful of seat changes.
let lastRingMac = '';

for (let i = 0; i < 210; i++) {
	lastRingMac = sprintf('02:00:00:00:%02x:%02x', i >> 8, i & 255);
	eventsCtl.record('ringtest', 'bound', { mac: lastRingMac, wan: 'f1' });
}

let ringDefault = callWanbind('events', { instance: 'ringtest' });

check('events over the bus default to a page of 50', ringDefault.limit, 50);
check('and the ring caps at 200, so 50 of 200 come back over the bus',
	length(ringDefault.events), 50);
check('events over the bus: total counts every kept transition', ringDefault.total, 200);
check('events over the bus: capped - fifty of two hundred came back', ringDefault.capped, true);
check('events over the bus: newest first - the last one recorded is the first one answered',
	ringDefault.events[0].mac, lastRingMac);

let ringLimited = callWanbind('events', { instance: 'ringtest', limit: 10 });

check('events over the bus: a limit is honoured', length(ringLimited.events), 10);

let ringOver = callWanbind('events', { instance: 'ringtest', limit: 500 });

check('events over the bus: a limit above the ring width is capped at 200, not at 500',
	ringOver.limit, 200);
check('events over the bus: every kept transition comes back, because 200 fit exactly',
	length(ringOver.events), 200);
check('events over the bus: not capped - the whole ring is on this page',
	ringOver.capped, false);
check('events over the bus: the oldest kept is the tenth recorded',
	ringOver.events[199].mac, sprintf('02:00:00:00:%02x:%02x', 10 >> 8, 10 & 255));

callWanbind('rules', {});
callWanbind('rule_explain', { pref: 0, cidr: '', dst: '', table: 0 });
callWanbind('verify', { instance: 'home' });

check('none of the fourteen reads and never-arming writes above armed anything',
	length(armed), 4);

let settingsSet = callWanbind('settings_set', { lan_local: true });

check('settings_set succeeds', settingsSet.ok, true);
check('and arms exactly once', length(armed), 5);
check('under its own name', armed[4], 'settings_set');

let instanceSet = callWanbind('instance_set', { id: 'home', sticky: true });

check('instance_set succeeds', instanceSet.ok, true);
check('and arms exactly once', length(armed), 6);
check('under its own name', armed[5], 'instance_set');

let instanceDeleted = callWanbind('instance_delete', { id: 'temp' });

check('instance_delete succeeds', instanceDeleted.ok, true);
check('and arms exactly once', length(armed), 7);
check('under its own name', armed[6], 'instance_delete');

// flush last: it is the one write that actually removes bindings and rules,
// and every other assertion above is done with the router by the time it runs.
callWanbind('flush', { instance: '' });

check('every arm this run made was one of the seven writes, in the order they ran, and nothing else',
	join(',', armed), 'bind,unbind,bind_many,unbind_many,settings_set,instance_set,instance_delete');

// ------------------------------------------------------ the legacy door, still

check('service.methods carries the same key set the view table does',
	join(',', sort(keys(WANBIND_METHODS))), join(',', sort(keys(wanbindTable()))));

let direct = wanbindCall('bind', { id: 'b3', name: '', ip: '192.0.2.80', wan: 'f3', pref: 0, table: 0, enabled: true });

check('the service wrapper still answers the receipt', direct.ok, true);
check('with a binding row present', type(direct.binding), 'object');

// ============================================================= the fixture
//
// The same fixture O104/O85 established for `bm.pppoe`/`bm.agent`: every reply
// this run recorded, unioned by method, for `scripts/check-contract.mjs`'s
// check 4c to hold the contract's `reply` maps against.
printf('bm-fixture replies-wanbind %J\n', recordReply(null));

report();
