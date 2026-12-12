// `bm/agent/ctl/iface_store.uc` against a netifd that is really on the bus.
//
// THE FAKE IS A ROUTER, NOT A RETURN VALUE. `packages/ci/fakes/netifd.uc`
// publishes `network`, `network.interface`, `network.interface.<name>` and
// `network.device` on `packages/ci/fakes/ubus.uc`'s bus, so every read below
// goes through `api/ubus.call` and `api/netifd` for real - and every notify is
// a real `ubus.notify` on the aggregate object, delivered to whatever
// `api/netifd.subscribe` registered. A probe that called `store.fold()`
// directly would prove the fold and nothing about the subscription.
//
// WHAT THIS FILE IS FOR, in one line each:
//
//   - the eleven fields, and the two the design's list forgot;
//   - `uptime` arriving as `uptimeSec`, which nothing else in the tree checks;
//   - `complete` moving only on a WHOLE read, never on a notify;
//   - a refused dump and an unanswered dump being different things;
//   - the audit seed coming from uci, so a router above `DUMP_MAX` does not
//     report itself completely read with no interfaces in it.

import * as store from 'bm.agent.ctl.iface_store';
import * as netifd from 'bm.api.netifd';
import * as apiUbus from 'bm.api.ubus';
import * as uciApi from 'bm.api.uci';
import * as log from 'bm.lib.log';

import * as fakeBus from 'ubus';
import * as fakeUci from 'uci';
import * as fakeNetifd from 'netifd';

import { check, says, report } from 'probe';

log.capture();

let seed = fakeUci.cursor();

check('the fake bus attaches to api/ubus', apiUbus.attach({ ubus: fakeBus }), true);
check('and connects', apiUbus.connect(2), true);
check('the uci fake attaches, because dump_max and the audit seed are uci reads',
	uciApi.attach({ uci: fakeUci }), true);
check('api/netifd takes api/ubus, not the C module', netifd.attach({ bus: apiUbus }), true);

let served = fakeBus.connect();

/** One `config interface` section, which is what netifd instantiates from. */
function configure(name) {
	seed.set('network', name, 'interface');
	seed.commit('network');
}

/** One interface on the router: the uci section AND netifd's own entry. */
function interfaceUp(name, table) {
	configure(name);
	fakeNetifd.seed({
		interface: name, proto: 'pppoe', device: 'eth1.7', l3_device: 'pppoe-' + name,
		up: true, pending: false, available: true, autostart: true, uptime: 900,
		ip4table: table, zone: 'wan',
		'ipv4-address': [ { address: '100.70.0.9', mask: 32 } ]
	});
}

configure('lan');
fakeNetifd.seed({
	interface: 'lan', proto: 'static', device: 'br-lan', l3_device: 'br-lan',
	up: true, pending: false, available: true, autostart: true, uptime: 4000,
	'ipv4-address': [ { address: '10.9.0.1', mask: 24 } ]
});

interfaceUp('fpt0001', 10001);

configure('wan6');
fakeNetifd.seed({
	interface: 'wan6', proto: 'dhcp', up: false, pending: true, available: true,
	autostart: true, errors: [ { subsystem: 'dhcp', code: 'NO_DEVICE' } ]
});

fakeNetifd.publish(served);

// ----------------------------------------------------- subscribe, then fill

let began = store.begin(null);

check('the store subscribed before it filled', began.subscribed, true);
check('the fill came from one dump', began.source, 'dump');
check('and it landed, so the store is read', began.read, true);
check('three interfaces are held', store.count(), 3);
check('one dump was made and no per-name status at all',
	netifd.stats().dumps + ':' + netifd.stats().statuses, '1:0');

// ------------------------------------------------------------ the bound row

let rows = store.rows();
let one = null;

for (let row in rows) {
	if (row.name == 'fpt0001')
		one = row;
}

check('the session is in the store', type(one), 'object');
check('ELEVEN FIELDS AND NOT FIFTEEN', length(keys(one)), 11);
check('and they are exactly these', join(',', sort(keys(one))),
	'autostart,device,errorCode,ipv4,l3Device,name,pending,proto,table,up,uptimeSec');

// The three that are dropped, named one at a time - a count alone would pass
// for eleven of the wrong fields.
check('the errors ARRAY never enters the store', exists(one, 'errors'), false);
check('nor does available', exists(one, 'available'), false);
check('nor does zone, which is api/firewall to answer', exists(one, 'zone'), false);
check('and errorLast is carried under the one name errorCode, never beside it', exists(one, 'errorLast'), false);

// THE RENAME. `api/netifd.normalise` hands back `uptime`;
// `bm/agent/model/dashboard.uc` reads `uptimeSec`. Nothing else in the tree
// joins those two names, so nothing else would notice the day it stopped.
check('netifd uptime arrives as the model uptimeSec', one.uptimeSec, 900);
check('and the netifd spelling is gone, so there is one name for it',
	exists(one, 'uptime'), false);
check('the errorCode survives as a single string', one.errorCode, null);
check('and the table came through', one.table, 10001);
check('the ipv4 address is kept whole - three scalars, not a list',
	sprintf('%J', one.ipv4), '{ "addr": "100.70.0.9", "mask": 32, "ptp": null }');

let down = null;

for (let row in store.rows()) {
	if (row.name == 'wan6')
		down = row;
}

check('an interface that is down carries netifd error code', down.errorCode, 'NO_DEVICE');
check('and autostart, which stateOf branches on', down.autostart, true);
check('and pending, which it branches on next', down.pending, true);

// ---------------------------------------------------------------- a notify

netifd.resetStats();

fakeNetifd.seed({
	interface: 'fpt0001', proto: 'pppoe', device: 'eth1.7', up: false, pending: false,
	available: true, autostart: true,
	// Two entries, oldest first, the way netifd lists them (`netifd-src/ubus.c:500`): the
	// line dropped for a dead peer once, and the redial was then refused.
	errors: [ { subsystem: 'pppoe', code: 'PEER_DEAD' }, { subsystem: 'pppoe', code: 'AUTH_FAILED' } ]
});
fakeNetifd.notifyDown('fpt0001');

let after = null;

for (let row in store.rows()) {
	if (row.name == 'fpt0001')
		after = row;
}

// `after === null` is spelled out rather than left to raise: a store that
// treated `interface.down` as a REMOVAL would make this a property read on
// null, the probe would die here, and a teeth case for that defect could
// never red at a named assertion. The guard turns a dead probe into a
// failing one.
check('THE NOTIFY REACHED THE STORE IN ONE TURN - no read, no timer',
	(after === null) ? '<the row was removed>' : after.up, false);
check('carrying the code that took it down', after.errorCode, 'AUTH_FAILED');
check('A SESSION THAT FAILED TWICE SHOWS THE NEWER REASON, not the one before it (O101)',
	(after === null) ? '<the row was removed>' : after.errorCode, 'AUTH_FAILED');
check('an interface.down is a WRITE and not a delete', store.count(), 3);
check('and the fold cost no bus read at all',
	netifd.stats().dumps + ':' + netifd.stats().statuses, '0:0');

// A notify for a name the store has never seen ADDS it - which is the only way
// a new interface can arrive on a router above DUMP_MAX.
interfaceUp('fpt0002', 10002);
fakeNetifd.notifyUpdate('fpt0002');

check('a notify for an unknown name adds it', store.count(), 4);
check('the store counted two folds', store.stats().folds, 2);
check('AND A FOLD DOES NOT MAKE THE STORE COMPLETE OR INCOMPLETE',
	store.snapshot().read, true);

// A nameless notify is dropped rather than stored under an empty key.
fakeNetifd.notifyNameless('interface.update');

check('a notify with no interface name is dropped', store.count(), 4);

// ------------------------------------------------- netifd goes away and back

let lost = store.lost();

check('a lost netifd drops the read flag', lost.read, false);
check('AND KEEPS EVERY ROW - the last thing netifd said is still the best answer',
	lost.held, 4);
check('the snapshot says so too', store.snapshot().read, false);
check('and it says which source it is on', store.snapshot().source, 'none');

// [U15] WHICH RE-ATTACH PATH FIRED. `lost()` marks the state `waiting` and
// counts the loss; a NOTIFY arriving before anything calls `resubscribed()`
// is netifd's own `new_obj_cb` doing the reconnect, unprompted.
check('lost() marks the rejoin state waiting', store.rejoin().how, 'waiting');
check('and counts one loss', store.rejoin().lost, 1);
check('at the moment it happened, not zero', (store.rejoin().at > 0), true);

// ---------------------------------------------- netifd ITSELF gone [F16, T43]
//
// Not simulated anywhere above: `network restart` removes the AGGREGATE
// object AND every PER-NAME one, so a `status()` call for ANY of the four
// rows above now answers NOT_FOUND - identically to a section netifd simply
// never instantiated. D169's own rule ("NOT_FOUND is netifd answering, and a
// row that goes") cannot tell those two apart, and until now nothing stopped
// the 1 s audit from reading it as the second one: found by T43's runtime
// probe and confirmed on an instrumented run - an empty router, "fully
// read", five seconds after the restart. Same technique
// `packages/ci/probes/runtime/agent_daemon.uc` uses for the identical
// restart: drop the aggregate AND every per-name object `fakeNetifd.publish`
// made, because dropping only the aggregate leaves every per-name object
// still answering and proves nothing.

fakeBus.dropObject('network.interface');
fakeBus.dropObject('network.interface.lan');
fakeBus.dropObject('network.interface.fpt0001');
fakeBus.dropObject('network.interface.wan6');
fakeBus.dropObject('network.interface.fpt0002');

let sweepsBeforeDetachedTicks = store.stats().sweeps;

store.tick();
store.tick();
store.tick();

check('NEITHER ROW WAS DROPPED WHILE NETIFD ITSELF IS GONE - a store that cannot tell "this section was removed" from "the answerer is gone" must not guess',
	store.count(), 4);
check('complete stays false through every tick netifd cannot answer for',
	store.snapshot().complete, false);
check('and read says the same', store.snapshot().read, false);
check('no sweep was counted either - ticking against no answerer is not auditing',
	store.stats().sweeps, sweepsBeforeDetachedTicks);
check('snapshot names the fact outright: netifd itself is what is missing',
	store.snapshot().detached, true);
check('and stats carries the same fact, for a probe and for selftest',
	store.stats().detached, true);

// The runtime's rejoin timer calls begin() again every REJOIN_MS regardless
// of whether anything has changed - while netifd is still fully gone the
// subscribe fails again, and detached must not clear on a failed retry.
let stillGone = store.begin(null);

check('a begin() while netifd is still gone does not subscribe',
	stillGone.subscribed, false);
check('and the store stays detached', store.snapshot().detached, true);
check('still not complete - the retry answered nothing either',
	store.snapshot().complete, false);

// netifd re-registers every object with a fresh internal id, exactly the
// restart-recovery `packages/ci/probes/runtime/agent_daemon.uc` models by
// calling `publish()` again - it re-walks every name it still remembers.
fakeNetifd.publish(served);

let backWithDump = store.begin(null);

check('begin() subscribes once the aggregate is back', backWithDump.subscribed, true);
check('detached clears the moment the subscribe itself lands, not when a read does',
	store.snapshot().detached, false);
check('and a dump that lands completes the store on its own evidence',
	store.snapshot().complete, true);
check('every row survived the whole outage', store.count(), 4);

// THE OTHER HALF [F16]: netifd is back, but this router is bigger than
// dump_max, so the DUMP ITSELF is policy-refused - the exact road the design
// exists for - and the audit has to be able to finish a sweep now that
// `detached` is not holding every tick to a no-op. Nothing needs dropping
// again: this models a begin() that runs once netifd has already returned.
store.lost();

check('lost() again puts the store back in the same state the first outage did',
	store.snapshot().detached, true);

seed.set('bm_agent', 'main', 'dump_max', '2');
seed.commit('bm_agent');

let backRefused = store.begin(null);

check('begin() subscribes even though the dump it also tries is refused',
	backRefused.subscribed, true);
check('detached clears on the subscribe landing, regardless of what the dump did',
	store.snapshot().detached, false);
check('the refused dump moves the store to the audit, as it always has',
	backRefused.source, 'audit');
check('not complete yet - only the subscribe landed just now, not a read',
	store.snapshot().complete, false);

let sweptBack = store.tick();

check('and the audit completes a sweep now that ticking means something again',
	sweptBack.sweep, 1);
check('so the store reads complete off the audit, the way it always has',
	store.snapshot().complete, true);
check('and every row is still there - a resumed audit is not a fresh one',
	store.count(), 4);

seed.set('bm_agent', 'main', 'dump_max', '1160');
seed.commit('bm_agent');

fakeNetifd.seed({
	interface: 'lan', proto: 'static', device: 'br-lan', l3_device: 'br-lan',
	up: true, pending: false, available: true, autostart: true, uptime: 4100,
	'ipv4-address': [ { address: '10.9.0.1', mask: 24 } ]
});
fakeNetifd.notifyUpdate('lan');

check('a notify arriving while waiting turns the rejoin state new_obj_cb - netifd\'s own callback did the reconnect, nobody asked it to',
	store.rejoin().how, 'new_obj_cb');

// A resubscribe that lands AFTER new_obj_cb already fired did not do the
// reconnecting - crediting it here would name the wrong mechanism.
check('resubscribed() does not overwrite new_obj_cb once that has already fired',
	store.resubscribed(), true);
check('the rejoin state stays new_obj_cb', store.rejoin().how, 'new_obj_cb');

let refill = store.fill(null);

check('a re-fill lands', refill.ok, true);
check('and the store is read again', store.snapshot().read, true);

// --------------------------------------------- a dump refused by policy [F16]

store.reset();
netifd.resetStats();
seed.set('bm_agent', 'main', 'agent');
seed.set('bm_agent', 'main', 'dump_max', '2');
seed.commit('bm_agent');

let refused = store.fill({ atStart: true });

check('four interfaces against a dump_max of two is REFUSED, not failed', refused.ok, false);
check('and the refusal names itself', refused.reason, 'too-large');
check('the store moves to the audit', refused.source, 'audit');
check('it is counted as a refusal and not as a blind read',
	store.stats().refused + ':' + store.stats().blind, '1:0');
check('AND THE STORE IS NOT COMPLETE - nothing has been read yet',
	store.snapshot().read, false);
check('with nothing in it', store.count(), 0);

// THE SEED. `api/netifd.audit` counts an EMPTY list as a finished sweep, and
// it is right to at that layer. If this store seeded the auditor from its own
// (empty) names, the very next tick would answer `complete:true` with no
// interfaces on a router with four - which is the reading [F16] exists to
// prevent. The seed is uci's `config interface` sections.
let swept = store.tick();

check('the first audit tick walked the uci sections, not an empty list', swept.total, 4);
check('and read all four in one tick, because the budget is fifty', swept.read, 4);
check('one whole sweep landed', swept.sweep, 1);
check('SO THE STORE IS COMPLETE, and it has the interfaces to show for it',
	store.snapshot().read, true);
check('all four of them', store.count(), 4);
check('and it says it was read by audit', store.snapshot().source, 'audit');
check('no dump was made on this road', netifd.stats().dumps, 0);

// A section uci names that netifd does not have is NOT_FOUND, which is netifd
// answering - so the row goes, and the sweep still counts.
configure('ghost');
store.tick();
let sweptAgain = store.tick();

check('a configured interface netifd does not have is dropped, not kept dark',
	store.count(), 4);
check('and the sweep still finished', (sweptAgain.sweep >= 2) ? true : false, true);

// ---------------------------------------- a fold while the store is blind
//
// A notify is one interface. It must not turn `complete` on: a store that
// became complete on its first notify would answer `read:true` with one row
// on a router with five thousand, which is the reading [F16] is for. This is
// the only place in this file where a fold happens while the store is NOT
// complete, and it is here on purpose.

store.reset();
seed.set('bm_agent', 'main', 'agent');
seed.set('bm_agent', 'main', 'dump_max', '2');
seed.commit('bm_agent');
store.fill({ atStart: true });

check('the store starts this block blind', store.snapshot().read, false);

fakeNetifd.notifyUpdate('lan');

check('the notify landed', store.count(), 1);
check('AND ONE INTERFACE IS NOT THE WHOLE ROUTER - the store is still not read',
	store.snapshot().read, false);

// ------------------------------------------------ a tick that went dark

fakeNetifd.silence('status', true);

let dark = store.tick();

// FOUR DARK AND ONE MISSING, out of the five names uci carries. `ghost` has
// no per-name object on the bus at all, so ubus answers NOT_FOUND and
// `api/netifd.audit` puts it in `missing` - netifd ANSWERING "there is no
// such interface" - while the four that exist answer nothing because
// `status` is muted. Keeping those two apart is the whole reason the auditor
// reports three lists rather than two, and it is what lets the store remove
// the first and not the second.
check('four of the five went dark', dark.dark, 4);
check('and the one netifd never had is a different answer entirely', dark.missing, 1);
check('not one was read', dark.read, 0);
check('A DARK TICK REMOVES NOTHING - a bus that was down is not a router whose interfaces went away',
	store.count(), 1);
check('and the sweep does not count, because a pass that could not read itself is not evidence',
	dark.sweep, 0);
check('so the store is still not read', store.snapshot().read, false);

fakeNetifd.silence('status', false);

seed.set('bm_agent', 'main', 'dump_max', '1160');
seed.commit('bm_agent');

// --------------------------------------------------- a dump netifd ignored

store.reset();
seed.set('bm_agent', 'main', 'dump_max', '1160');
seed.commit('bm_agent');

check('a plain fill lands first', store.fill({ atStart: true }).ok, true);
check('with four rows', store.count(), 4);

fakeNetifd.silence('dump', true);

let blind = store.fill(null);

check('a dump netifd did not answer is not ok', blind.ok, false);
check('and it is NOT a refusal - the reason says so', blind.reason, 'no-answer');
check('it is counted as blind rather than refused', store.stats().blind, 1);
check('AND THE ROWS SURVIVE IT - a failed read never empties the store',
	store.count(), 4);
says('and it is loud, because this one is an error rather than a policy',
	log.find(/did not answer network.interface dump/), /the audit corrects it/);

fakeNetifd.silence('dump', false);

// ------------------------------------------------------ auditing, out loud

store.reset();
seed.set('bm_agent', 'main', 'dump_max', '2');
seed.commit('bm_agent');
store.fill({ atStart: true });

let mid = store.snapshot();

check('while incomplete the snapshot carries auditing', type(mid.auditing), 'object');
check('naming how far it has got', mid.auditing.done, 0);
check('out of how many', mid.auditing.total, 5);

store.tick();

check('and once complete there is nothing to report', store.snapshot().auditing, null);

seed.set('bm_agent', 'main', 'dump_max', '1160');
seed.commit('bm_agent');

// -------------------------------------------------- rejoin, the OTHER path
//
// The mirror of the notify-driven `new_obj_cb` proven above: the runtime's
// OWN timer succeeding, with no notify in between. `rearm()` is exercised
// here too - `bm.agent.ctl.info.reload`'s own door onto this store's auditor.

check('the rejoin state starts this block never-lost - every earlier reset() put it back',
	store.rejoin().how, null);

let anotherLoss = store.lost();

check('lost() drops the read flag the same way it did the first time', anotherLoss.read, false);
check('and the rejoin state is waiting again', store.rejoin().how, 'waiting');
check('counting one loss since the last reset() cleared the counter - resets in between are why this is 1 and not the running total across the whole file',
	store.rejoin().lost, 1);

store.resubscribed();

// THE LABEL SAYS "credits the runtime's OWN timer", SO THE CHECK IS THE
// CREDIT ITSELF - `how` becoming `resubscribe` - and not `resubscribed()`'s
// return value, which is `true` on every road including the one where the
// guard silently declines to credit anything. A version of this assertion
// that checked the return value instead was proved by nothing: a mutated
// guard that never sets `resubscribe` still returns `true`, and the mutation
// reddened four assertions below this one but not this one - found on a gate
// run and fixed here.
check('resubscribed() credits the runtime\'s OWN timer when nothing else answered first',
	store.rejoin().how, 'resubscribe');
check('and calling it again, once already resolved, changes nothing', store.resubscribed(), true);
check('the state stays resubscribe', store.rejoin().how, 'resubscribe');

let copy = store.rejoin();

copy.how = 'tampered';

check('rejoin() answers a COPY - writing into what it returned does not reach back into the store',
	store.rejoin().how, 'resubscribe');

let progress = store.rearm();

check('rearm() re-points the auditor and answers an object, not null - armAudit() always leaves one behind',
	type(progress), 'object');
check('naming how far the current sweep has got', type(progress.done), 'int');
check('and out of how many total names', type(progress.total), 'int');

store.reset();

check('reset() puts the rejoin state back to its initial value too', store.rejoin().how, null);
check('with the loss counter back at zero', store.rejoin().lost, 0);
check('and no timestamp left over from the last one', store.rejoin().at, 0);

// A correction channel must learn a UCI addition without any notify or reload.
// Finish the old sweep first, then grow by more than one tick's budget.
store.begin(null);
let oldTotal = store.rearm().total;
for (let i = 0; i < int((oldTotal + 49) / 50); i++) store.tick();
for (let i = 0; i < 75; i++) interfaceUp(sprintf('late%03d', i), 15000 + i);
uciApi.invalidate('network');
store.tick();
check('agent marks a changed audit scope unread until its new sweep finishes', store.snapshot().complete, false);
let grownTotal = oldTotal + 75;
for (let i = 0; i < int((grownTotal + 49) / 50) + 1; i++) store.tick();
let late = filter(store.rows(), row => row.name == 'late074');
check('agent discovers a configured interface whose notification was lost', late[0]?.table, 15074);
check('agent becomes complete after the expanded sweep', store.snapshot().complete, true);

// Cold start has no successful subscription to lose. NOT_FOUND for every
// per-name object must not become evidence of an empty, fully read router.
fakeBus.dropObject('network.interface');
for (let row in store.rows())
	fakeBus.dropObject('network.interface.' + row.name);
store.reset();
check('cold agent cannot subscribe before netifd exists', store.begin(null).subscribed, false);
let coldStatuses = netifd.stats().statuses;
for (let i = 0; i < 5; i++) store.tick();
check('COLD AGENT DOES NOT AUDIT AN ABSENT NETIFD', netifd.stats().statuses, coldStatuses);
check('COLD AGENT REMAINS UNREAD UNTIL NETIFD RETURNS', store.snapshot().read, false);
check('a failed first subscription does not invent a loss', store.rejoin().lost, 0);
fakeNetifd.publish(served);
check('cold agent subscribes when netifd first appears', store.begin(null).subscribed, true);
for (let i = 0; i < 5; i++) store.tick();
check('cold agent completes the real audit after joining', store.snapshot().read, true);
check('joining for the first time is not credited as recovery', store.rejoin().how, null);

let heldBeforePartial = store.count();
fakeBus.dropObject('network');
fakeBus.dropObject('network.interface.late074');
store.tick();
check('PARTIAL NETIFD MAKES THE AGENT UNREAD', store.snapshot().read, false);
check('partial netifd registration keeps the last known rows', store.count(), heldBeforePartial);
fakeNetifd.publish(served);
for (let i = 0; i < 5; i++) store.tick();
check('agent finishes a fresh sweep after partial registration recovers', store.snapshot().read, true);

report();
