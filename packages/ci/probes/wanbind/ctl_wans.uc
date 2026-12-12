// The WAN facts store, driven rather than read.
//
// `bm/wanbind/ctl/wans.uc` is T60's answer to [F16], [N4], [P6] and [P15], and
// every one of those is a claim about a router in a state it is hard to be in:
// netifd past the dump ceiling, netifd restarting, a notify arriving between
// two reads, an interface that went away. None of them can be asserted by
// reading the file, and none of them was reachable at all before this task -
// the fixtures in this package were `{ call: function(...) }` doubles, which
// can answer a question and cannot deliver an `interface.down`.
//
// So the bus here is `packages/ci/fakes/scale.busFor`, which is a ubus
// CONNECTION: it answers `call`, reports a status through `error(true)` the way
// the C module does, registers a `subscriber(notify, remove, patterns)`, and
// gives this file three levers a table of replies cannot - `notify(msg)`,
// `dropObject()` and `set(entries)`.
//
// WHAT EACH BLOCK IS FOR:
//
//   the fill        a dump that answered is the store read whole; one that was
//                   REFUSED for being too large is policy and switches the
//                   reading to the audit; one that answered nothing is netifd
//                   silent, and takes the store's evidence with it while
//                   keeping its rows.
//   the audit       the sweep that finishes is what makes the store complete
//                   again, and a sweep in which any name went dark is not a
//                   sweep. Fifty names a tick means the sweep takes
//                   ceil(names/50) of them, and this file ticks that through
//                   on the smallest router that is past the dump ceiling
//                   rather than quoting the arithmetic.
//   the subscriber  every notify is ingested, whoever it is about [P6]. A
//                   notify is not a read of the router and never makes the
//                   store complete.
//   losing netifd   the aggregate object going away drops `complete` and keeps
//                   the rows; notifies that arrive before the re-subscribe are
//                   not there to be had, and the re-fill is what puts the
//                   store right [N4].
//   the read-back   `status(name)` folds its answer into the store, which is
//                   [N2]: a `network reload` after an `ip4table` write emits no
//                   notify at all.

import { cursor } from 'uci';

import * as netifd from 'bm.api.netifd';
import * as apiUci from 'bm.api.uci';
import * as scale from 'scale';
import * as model from 'bm.wanbind.model.wans';
import * as store from 'bm.wanbind.ctl.wans';
import * as direct from 'bm.wanbind.ctl.direct';

import { check, report, says } from 'probe';

let uci = cursor();

// ----------------------------------------------------------------- the router

function lan(name, device, addr) {
	return {
		interface: name,
		proto: 'static',
		device: device,
		l3_device: device,
		up: true,
		uptime: 40000,
		ip4table: '0',
		'ipv4-address': [ { address: addr, mask: 24 } ]
	};
};

function wan(name, device, addr, table, up, err) {
	let entry = {
		interface: name,
		proto: 'pppoe',
		device: device,
		l3_device: device,
		up: (up !== false),
		uptime: 900,
		'ipv4-address': (up !== false) ? [ { address: addr, mask: 32 } ] : []
	};

	if (table)
		entry.ip4table = sprintf('%d', table);

	if (length(err))
		entry.errors = [ { subsystem: 'pppoe', code: err } ];

	return entry;
};

let router = [
	lan('lan', 'br-lan', '10.9.0.1'),
	wan('p001', 'pppoe-p001', '203.0.113.1', 10001, true, ''),
	wan('p002', 'pppoe-p002', '203.0.113.2', 10002, true, ''),
	// Up, dialled, and with no routing table of its own. The api's record
	// spells that `table: 0` where this package's own normaliser spelled it
	// `null`, and `model/wans.tableOf` is where the two were made one.
	wan('p003', 'pppoe-p003', '203.0.113.3', 0, true, '')
];

uci.set('network', 'lan', 'interface');
uci.set('network', 'lan', 'proto', 'static');
uci.set('network', 'lan', 'device', 'br-lan');
uci.set('network', 'lan', 'ipaddr', '10.9.0.1');

for (let i = 1; i <= 3; i++) {
	let name = sprintf('p%03d', i);

	uci.set('network', name, 'interface');
	uci.set('network', name, 'proto', 'pppoe');
	uci.set('network', name, 'device', sprintf('pppoe-%s', name));
}

// An interface /etc/config/network names and netifd does not. The audit has to
// sweep it - that is the only way a name can ever come back - and netifd
// answering NOT_FOUND for it is an interface that has GONE rather than a bus
// that was busy.
uci.set('network', 'p009', 'interface');
uci.set('network', 'p009', 'proto', 'pppoe');
uci.set('network', 'p009', 'device', 'pppoe-p009');

// =========================================================================
// THE FILL

let bus = scale.busFor(router, {});

scale.resetBusCounts();
store.reset();
check('a store nothing has filled is not evidence', store.complete(), false);
check('and it holds no interfaces', length(store.list()), 0);
check('and its reply says read:false', store.readState().read, false);

check('the bus is accepted', store.attach(bus), true);

let filled = store.fill({ atStart: true });

check('a dump that answered fills the store', filled.ok, true);
check('by dump rather than by audit', filled.source, 'dump');
check('every interface netifd named is in it', length(store.list()), 4);
check('and it is evidence now', store.complete(), true);
check('the reply says so in the envelope word', store.readState().read, true);
check('nothing is being audited while it is complete', store.readState().auditing, null);
check('it cost one dump', scale.busCounts().dump, 1);

// The two spellings T60 made one. `api/netifd.normalise` answers `table: 0`
// and `errorCode: null` where this package's own answered `null` and `''`, and
// every reader here was written against the second - so a WAN with no routing
// table read `available` off the api's record and was handed to a client whose
// rule then pointed at a table the kernel has never heard of.
check('a WAN with a table answers its number', model.tableOf(store.entry('p001')), 10001);
check('a WAN with none answers null, not zero', model.tableOf(store.entry('p003')), null);
check('and is therefore not available', model.state(store.entry('p003'), 5), 'warning');
check('while one with a table is', model.state(store.entry('p001'), 5), 'available');
check('a WAN with no error answers the empty string, not null',
	model.errorOf(store.entry('p001')), '');

// =========================================================================
// THE SUBSCRIBER: EVERY NOTIFY INGESTED [P6]

check('nothing is subscribed after a bare fill', store.subscribed(), false);

let began = store.begin(null);

check('begin subscribes', began.subscribed, true);
check('and the store is live', store.subscribed(), true);
check('one subscriber is registered on the bus', bus.subscribers(), 1);

// `begin` subscribes and then fills, in that order - [N4]'s bootstrap rule -
// so the dump it just made is counted before the notify block starts. Zeroed
// here, so the claim below is "these notifies cost NO netifd traffic" rather
// than "they cost one fewer than the number above".
scale.resetBusCounts();

// An interface no section of this package names, and no instance's carrier
// matches. It is ingested anyway: the facts are about the ROUTER, and a store
// that held only what a binding had named would be complete while knowing
// nothing about the LAN it is on.
bus.notify({ type: 'interface.update',
	data: { interface: 'guest', proto: 'static', device: 'br-guest',
		up: true, uptime: 10, 'ipv4-address': [ { address: '10.9.9.1', mask: 24 } ] } });

check('a notify about an interface nothing here names is folded in',
	store.entry('guest') != null, true);
check('and the store grew by exactly it', length(store.list()), 5);
check('a notify is not a read of the router, so it costs no dump',
	scale.busCounts().dump, 0);

// A pool WAN going down, which is the whole of [P6]'s requirement: the fact has
// to reach `model/wans.state()` inside ONE loop turn, so that `remap` can run
// after `wan_error_grace` with no dump at all.
bus.notify({ type: 'interface.down',
	data: { interface: 'p002', proto: 'pppoe', device: 'pppoe-p002', up: false,
		errors: [ { subsystem: 'pppoe', code: 'AUTH_FAILED' } ] } });

check('a down notify reaches the facts in one turn',
	model.state(store.entry('p002'), 5), 'error');
check('with the code netifd recorded', model.errorOf(store.entry('p002')), 'AUTH_FAILED');
check('the interface is still in the store - down is not gone',
	store.entry('p002') != null, true);
check('and still no dump was made', scale.busCounts().dump, 0);

// A notify carrying no interface name is not an interface, and is dropped by
// `api/netifd` before it ever reaches the fold.
let before = length(store.list());

bus.notify({ type: 'interface.update', data: { proto: 'pppoe' } });
check('a notify with no name changes nothing', length(store.list()), before);

bus.notify({ type: 'something.else', data: { interface: 'p001' } });
check('and neither does a notify of another kind', length(store.list()), before);

// =========================================================================
// THE READ-BACK [N2]

// `network reload` after an `ip4table` write emits no notify at all - the
// `reload_ip` branch re-applies the addresses and the rules silently - so the
// only way the new table reaches the facts is a `status(name)` read that is
// FOLDED IN. Read and thrown away, every question after the write answers off
// the row from before it.
bus.set([
	lan('lan', 'br-lan', '10.9.0.1'),
	wan('p001', 'pppoe-p001', '203.0.113.1', 10001, true, ''),
	wan('p002', 'pppoe-p002', '203.0.113.2', 10002, true, ''),
	wan('p003', 'pppoe-p003', '203.0.113.3', 10003, true, '')
]);

let read = store.status('p003');

check('a status read answers', read.ok, true);
check('and the answer carries the new table', read.iface.table, 10003);
check('which is in the store, not only in the reply',
	model.tableOf(store.entry('p003')), 10003);
check('so the WAN is available now', model.state(store.entry('p003'), 5), 'available');
check('one status call, not a dump', scale.busCounts().status, 1);
check('and no dump at all since the store was filled', scale.busCounts().dump, 0);

let missing = store.status('p404');

check('a status for a name netifd does not have is not an answer', missing.ok, false);
check('and says so as NOT_FOUND rather than as silence', missing.status, 4);

// =========================================================================
// LOSING NETIFD [N4]

// The aggregate object going away is a netifd restart. What the store holds is
// still the last thing netifd said and is still the best answer available - but
// it is no longer evidence that the router looks like this.
let held = length(store.list());

bus.dropObject();

check('the object going away drops the evidence', store.complete(), false);
check('and every reply says so', store.readState().read, false);
check('while the rows are kept - a failed read never empties the store',
	length(store.list()), held);
check('and nothing is subscribed any more', store.subscribed(), false);

// Notifies that arrive while nothing is subscribed are not there to be had.
// This is the race the design names and does not deny: netifd came back and
// brought two interfaces up before anything re-subscribed.
bus.set([
	lan('lan', 'br-lan', '10.9.0.1'),
	wan('p001', 'pppoe-p001', '203.0.113.1', 10001, true, ''),
	wan('p002', 'pppoe-p002', '203.0.113.2', 10002, true, ''),
	wan('p003', 'pppoe-p003', '203.0.113.3', 10003, true, ''),
	wan('p004', 'pppoe-p004', '203.0.113.4', 10004, true, '')
]);
bus.addObject();
bus.notify({ type: 'interface.update',
	data: { interface: 'p004', proto: 'pppoe', device: 'pppoe-p004', up: true,
		uptime: 900, ip4table: '10004' } });

check('a notify nothing is subscribed to reaches nobody', store.entry('p004'), null);
check('and the store is still not evidence', store.complete(), false);

// A WAN that is in the store and is not confirmed may not take a client, and
// that is [F16] at the one line where a WAN becomes a seat.
check('no WAN is usable off a store that has not been read whole',
	model.usable(store.entry('p001'), 5, store.facts()), false);
check('though the same WAN read without a store still answers as it always did',
	model.usable(store.entry('p001'), 5, null), true);

let again = store.begin(null);

check('subscribing again lands', again.subscribed, true);
check('the re-fill is what puts the store right', store.complete(), true);
check('and the interface the missed notify was about is there now',
	model.tableOf(store.entry('p004')), 10004);

// A FILL IS THE WHOLE ROUTER AND REPLACES THE LIST, which is why `guest` -
// which only ever existed as a notify - is not in the store afterwards. That
// is right and is worth pinning: a fill that MERGED would keep an interface
// netifd has stopped naming for the life of the process, and the one thing a
// complete store promises is that it is the router.
check('a fill replaces the list rather than merging into it',
	length(store.list()), 5);
check('so an interface the dump does not name is not in it', store.entry('guest'), null);

// =========================================================================
// ABOVE THE DUMP CEILING: THE AUDIT IS THE READING [F16, P15]

// A router past `dump_max` has its dump REFUSED by `api/netifd` - policy, not
// failure - and the store is filled by the one-second audit instead. Fifty
// names a tick is the api's own budget, so the sweep takes ceil(names/50)
// ticks, and NO SEAT MOVES until the one that covers all of them has finished.
//
// TWELVE HUNDRED INTERFACES, NOT FIVE THOUSAND, and the reason is worth
// writing down rather than leaving as a number somebody trims later. The
// ceiling is 1160 (`api/netifd.uc`'s `DUMP_MAX`), so 1200 is the SMALLEST
// router that takes this road at all - which is what makes it the right
// fixture for a mechanism. The arithmetic the design states is the same line:
// five thousand interfaces at fifty a second is about a hundred seconds, and
// twelve hundred is twenty-five. What five thousand would add here is fifty
// seconds of CPU on every one of the teeth cases that reds this file, for a
// claim that is already made - the sweep is what completes the store, and the
// binding half refuses for every tick before it.
let big = [];

for (let i = 1; i <= 1200; i++)
	push(big, wan(sprintf('q%04d', i), sprintf('pppoe-q%04d', i), '203.0.113.9', 20000 + i, true, ''));

let bigBus = scale.busFor(big, {});

for (let i = 1; i <= 1200; i++) {
	let name = sprintf('q%04d', i);

	uci.set('network', name, 'interface');
	uci.set('network', name, 'proto', 'pppoe');
}

store.reset();
scale.resetBusCounts();
store.attach(bigBus);

let refused = store.fill({ atStart: true });

check('a router past the ceiling has its dump refused', refused.ok, false);
check('and the reading becomes the audit', refused.source, 'audit');
check('which is policy and not silence, so nothing is blind',
	store.readState().blind, null);
check('the store is not evidence yet', store.complete(), false);
check('and it holds nothing at all, because the dump was refused before it landed',
	length(store.list()), 0);

// Five names from the top of this file and twelve hundred below it. The audit
// is the only channel by which a name can ever come back above the ceiling, so
// it sweeps what /etc/config/network says as well as what the store holds - and
// it is never filtered by what a binding or an instance's carrier names [P6].
check('the audit sweeps every name /etc/config/network carries', length(store.names()), 1205);

// The binding half refuses for every tick before the sweep finishes, which is
// the "no seat moves" half of the claim asked of the code that would move one.
let early = null;
let completedAt = 0;

for (let t = 1; t <= 40; t++) {
	store.tick();

	if (t == 1)
		early = direct.run({ facts: store.facts(), now: 100 });

	if (store.complete() && !completedAt)
		completedAt = t;
}

check('a binding pass over a half-read store changes nothing', early.ok, false);
check('and says so as a read rather than as a failure', early.read, false);
says('with a sentence that says how far the audit has got', early.reason,
	/the audit is at [0-9]+ of [0-9]+ interface/);

check('the sweep completes on the tick that reaches the last name', completedAt, 25);
check('and the store is evidence from then on', store.complete(), true);
check('every interface netifd answered for is in it', length(store.list()), 1200);
check('the one /etc/config/network names and netifd does not is not',
	store.entry('p009'), null);
check('the reading is recorded as the audit', store.readState().source, 'audit');
check('and no oversized dump was sent at boot or afterward', scale.busCounts().dump, 0);

// =========================================================================
// WHAT A READING SAYS ABOUT ITSELF (T79, design §5.4)
//
// `readNow()` is the list `dumpNow()` hands a reader, with the two words the
// `wans` and `layout` replies carry: `read`, the list is the whole router,
// and `auditing`, how far the sweep has got when it is not. Asked of a store
// above the ceiling part way through its sweep, and again once it has finished.
store.reset();
scale.resetBusCounts();
store.attach(bigBus);
store.fill({ atStart: true });

for (let t = 1; t <= 10; t++)
	store.tick();

let partway = store.readNow();

check('a reading of a half-swept store above the ceiling is not the whole router', partway.read, false);
check('and says how far the sweep has got',
	(type(partway.auditing) == 'object' && partway.auditing.done > 0 && partway.auditing.done < partway.auditing.total), true);
check('over every name the audit sweeps', partway.auditing.total, 1205);
check('while it still hands the rows it has, not nothing',
	(length(partway.list) > 0 && length(partway.list) < 1200), true);
check('the list is the one dumpNow hands a reader that predates the two words',
	length(store.dumpNow()), length(partway.list));

for (let t = 11; t <= 40; t++)
	store.tick();

let swept = store.readNow();

check('once the sweep has finished, the reading is the whole router', swept.read, true);
check('and nothing is being audited any more', swept.auditing, null);
check('with every interface netifd answered for', length(swept.list), 1200);

// =========================================================================
// NETIFD SILENT

// The next block is a small router again, in both UCI and netifd. Keeping the
// 1,200 old sections here would correctly trigger the new cold-start guard.
for (let i = 1; i <= 1200; i++)
	uci.delete('network', sprintf('q%04d', i));
apiUci.invalidate('network');

// A STORE THAT HAS SOMETHING TO LOSE, which is the whole of why this block
// fills from a bus that answers before it swaps in one that does not. Asserted
// against a store that had just been reset, "it is not evidence" and "`dumpNow`
// answers null" are both true BEFORE the failing dump as well as after it - the
// shape of case that runs, goes green, and proves nothing (D305). The claim is
// that a read which did not happen TAKES the evidence away while KEEPING the
// rows, and only a store holding rows and reading as evidence can carry it.
store.reset();
store.attach(scale.busFor(router, {}));
store.fill({ atStart: true });

check('a store filled from a bus that answered is evidence', store.complete(), true);
check('and holds the rows netifd named', length(store.list()), 4);

let deaf = scale.busFor(router, { dumpNull: true });

store.attach(deaf);

let blind = store.fill({ atStart: false });

check('a dump that answered nothing is not a fill', blind.ok, false);
check('and it is recorded as blindness, not as policy',
	store.readState().blind != null, true);
check('the store stops being evidence', store.complete(), false);
check('while the rows it had are kept - a failed read never empties a store',
	length(store.list()), 4);
check('and `dumpNow` answers null rather than the rows it is holding',
	store.dumpNow(), null);

// New configured interfaces must be discovered without any netifd notify.
// More than one audit tick, and names BEFORE the old cursor, expose both a
// frozen name list and premature completeness after its scope changes.
store.reset();
let changedBus = scale.busFor(router, {});
store.attach(changedBus);
store.fill({ atStart: true });
for (let t = 0; t < 25; t++) store.tick();
let changed = [...router];
for (let i = 0; i < 75; i++) {
	let name = sprintf('late%03d', i);
	uci.set('network', name, 'interface');
	uci.set('network', name, 'proto', 'pppoe');
	push(changed, wan(name, 'eth2.101', '203.0.113.7', 15000 + i, true, ''));
}
apiUci.invalidate('network');
changedBus.set(changed);
scale.resetBusCounts();
store.tick();
check('new unnotified names make the expanded audit incomplete', store.complete(), false);
check('expanded audit keeps its fifty-status tick budget', scale.busCounts().status, 50);
check('the old rows survive discovery', store.entry('p001') !== null, true);
for (let t = 0; t < 30; t++) store.tick();
check('an unnotified interface is found by the correction sweep', store.entry('late074')?.table, 15074);
check('the expanded sweep eventually restores completeness', store.complete(), true);
check('discovery uses no aggregate dump', scale.busCounts().dump, 0);

// Cold boot before netifd is published: no dump and NOT_FOUND for every
// configured name. Do not turn those answers into a successful empty sweep.
store.reset();
let notStartedOptions = { dumpNull: true };
let notStarted = scale.busFor([], notStartedOptions);
notStarted.dropObject();
store.attach(notStarted);
check('cold WAN store cannot subscribe before netifd exists', store.begin(null).subscribed, false);
let coldStatuses = scale.busCounts().status;
for (let i = 0; i < 5; i++) store.tick();
check('COLD WAN STORE DOES NOT AUDIT AN ABSENT NETIFD', scale.busCounts().status, coldStatuses);
check('COLD WAN STORE REMAINS UNREAD UNTIL NETIFD RETURNS', store.complete(), false);
notStarted.set(changed);
notStarted.addObject();
check('cold WAN store subscribes when netifd first appears', store.begin(null).subscribed, true);
for (let i = 0; i < 5; i++) store.tick();
check('cold WAN store completes the real audit after joining', store.complete(), true);
check('cold WAN store recovers the actual LAN address', store.entry('lan').ipv4.addr, '10.9.0.1');

let heldBeforePartial = length(store.list());
notStartedOptions.networkAbsent = true;
notStarted.set([]);
store.tick();
check('PARTIAL NETIFD MAKES THE WAN STORE UNREAD', store.complete(), false);
check('partial netifd registration keeps the last WAN facts', length(store.list()), heldBeforePartial);
notStartedOptions.networkAbsent = false;
notStarted.set(changed);
for (let i = 0; i < 5; i++) store.tick();
check('WAN store finishes a fresh sweep after partial registration recovers', store.complete(), true);

report();
