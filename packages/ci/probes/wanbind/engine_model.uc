// One instance's memory, asked with nothing underneath it.
//
// WHAT THIS ASKS THAT `packages/ci/probes/wanbind-generator.uc` DOES NOT. That
// one drives `bm.wanbind.engine` end to end - a fake netlink under it, a state
// file behind it - and it is the parity witness: every sentence it asserted
// before T55 it still asserts, through the same entry points. This one asks
// `bm.wanbind.model.engine`, `model.engine_pool` and `model.engine_queue`
// DIRECTLY, with no fake of any kind attached:
//
//   THEY ARE PURE. No `bm.state`, no netlink, no clock, no bus. `create()`
//   used to READ the saved record itself, so the shape of a fresh instance
//   could not be asked for without a filesystem; `persist()` used to write,
//   so "has anything moved, and has it been long enough" could only be tested
//   by watching for a file. Both are arithmetic here.
//   THE TWO THINGS A FLUSH MUST NOT THROW AWAY. `sticky` and `held` are the
//   decisions no rule on the router records - a hold IS the absence of a rule
//   - and `lanCidr` is the only thing that tells one instance's rules from
//   another's. Clearing that third one turned `bmwan flush --instance` into
//   the wide flush it refuses to perform, and took a sibling's clients off the
//   router. All three are asserted here as survivors, one at a time.
//   THE GATE ON THE FREE POOL. `poolPut` refuses a line the last pass would
//   not have handed out, and the flag it reads is `usableKnown` and not
//   `length(usableWans)` - because that map is empty in TWO states, and the
//   second one is a pool where every line is dialling, which is the state the
//   gate exists for.
//   THE PRIORITY RANGE AS A RANGE. `prefTake` answers null at the catch-all
//   rather than writing a client rule at the priority the fail-closed default
//   holds.
//
// NO CLOCK ANYWHERE. Every `now` below is a number written here.

import * as shape from 'bm.wanbind.model.engine';
import * as pool from 'bm.wanbind.model.engine_pool';
import * as queue from 'bm.wanbind.model.engine_queue';

import { check, report } from 'probe';

/** One instance record, the shape `bm.wanbind.config` answers with. */
function instanceOf(extra) {
	let one = {
		id: 'home',
		lan: 'lan',
		carrier: 'eth4',
		rulePrefBase: 20000,
		catchAllPref: 20005,
		clientsPerWan: 1,
		sticky: true,
		wanWarnUptime: 30
	};

	for (let key in extra)
		one[key] = extra[key];

	return one;
}

function stateOf(extra) {
	return shape.create(instanceOf(extra));
}

// =========================================================================
// the shape, and what is persisted of it
// =========================================================================

check('a state file is named after its instance', shape.stateName({ id: 'home' }), 'wanbind-home');

let fresh = stateOf({});

check('a fresh instance holds no client', length(fresh.devices), 0);
check('remembers no choice', length(fresh.sticky), 0);
check('holds nobody', length(fresh.held), 0);
check('has an empty free pool', length(fresh.freeWans), 0);
check('has nobody waiting', length(fresh.waitOrder), 0);
check('fences nothing yet', length(fresh.scope), 0);
check('is not ready', fresh.ready, false);
check('and says why in the words a surface can print',
	fresh.notReady, 'no pass has reached this instance yet');
check('a fresh instance has no invented read failure', fresh.readReason, '');
check('its first priority is the instance-s own base', fresh.prefNext, 20000);
check('its arrival counter starts at one, so order zero is never a real place',
	fresh.nextOrder, 1);
check('nothing is owed to the state file yet', fresh.dirty, false);
check('AND NO PASS HAS SAID WHICH LINES ARE USABLE - which is not the same as none being usable',
	fresh.usableKnown, false);
check('with the map that answers it empty', length(fresh.usableWans), 0);
check('a fresh instance has no previous WAN facts', fresh.facts, null);
check('or reserved WANs', length(fresh.reservedWans), 0);

// REMEMBER. The caller read the file; this decides what of it may be believed.
let taking = stateOf({});
check('a record from this build is believed',
	shape.remember(taking, { schema: 1, sticky: { 'aa:bb': 'wan1' }, assignedAt: { 'aa:bb': 90 },
		held: { 'cc:dd': true } }),
	true);
check('the sticky choice comes back', taking.sticky['aa:bb'], 'wan1');
check('the assignment time comes back', taking.assignedAt['aa:bb'], 90);
check('AND THE HOLD COMES BACK - the one decision no rule on the router records',
	taking.held['cc:dd'], true);

let wrongSchema = stateOf({});
check('a record from a schema this build does not know is not believed',
	shape.remember(wrongSchema, { schema: 2, sticky: { 'aa:bb': 'wan1' } }), false);
check('and nothing of it is taken - guessing wrong points rules at tables that mean something else',
	length(wrongSchema.sticky), 0);

let nothingSaved = stateOf({});
check('no file at all is not an error', shape.remember(nothingSaved, null), false);
check('and leaves the fresh state exactly as it was', length(nothingSaved.sticky), 0);

let halfSaved = stateOf({});
check('a record whose sticky map is not a map is still a record',
	shape.remember(halfSaved, { schema: 1, sticky: 'wan1', held: { 'cc:dd': true } }), true);
check('the unreadable half is skipped', length(halfSaved.sticky), 0);
check('and the readable half is still taken', halfSaved.held['cc:dd'], true);

// FORGET ALL. What a flush has just made untrue, and the three things it has
// not.
let flushed = stateOf({});
flushed.devices = { 'aa:bb': { mac: 'aa:bb', wan: 'wan1', pref: 20001 } };
flushed.wanOwners = { wan1: { 'aa:bb': true } };
flushed.wanCount = { wan1: 1 };
flushed.freeWans = [ 'wan2' ];
flushed.freePos = { wan2: 0 };
flushed.waiting = { 'ee:ff': { enqueuedAt: 1, order: 1 } };
flushed.waitOrder = [ 'ee:ff' ];
flushed.waitHead = 0;
flushed.reserved = { 'aa:bb': '10.0.0.9' };
flushed.reservedMacs = { 'aa:bb': true };
flushed.tables = { wan1: 100 };
flushed.facts = { complete: true, byName: { wan1: {} } };
flushed.reservedWans = { wan2: true };
flushed.allocationRefresh = true;
flushed.usableWans = { wan1: true };
flushed.usableKnown = true;
flushed.scope = [ '10.0.0.0/24' ];
flushed.prefFree = [ 20003 ];
flushed.prefNext = 20004;
flushed.lanCidr = '10.0.0.0/24';
flushed.sticky = { 'aa:bb': 'wan1' };
flushed.held = { 'cc:dd': true };
flushed.readReason = 'the WAN facts have not been read whole yet';

shape.forgetAll(flushed);

check('a flush forgets every client it had seated', length(flushed.devices), 0);
check('and who was on which line', length(flushed.wanOwners), 0);
check('and the free pool', length(flushed.freeWans), 0);
check('and the queue', length(flushed.waitOrder), 0);
check('and what was reserved', length(flushed.reserved), 0);
check('a flush forgets the previous read failure', flushed.readReason, '');
check('and the routing tables it had found', length(flushed.tables), 0);
check('and the previous WAN store', flushed.facts, null);
check('and reserved WANs', length(flushed.reservedWans), 0);
check('and any pending allocation refresh', flushed.allocationRefresh, false);
check('and which lines were usable', length(flushed.usableWans), 0);
check('AND THAT ANYTHING WAS EVER SAID ABOUT USABILITY - or the pool gate would read a stale yes',
	flushed.usableKnown, false);
check('the scope goes, because the catch-all it described is off the router',
	length(flushed.scope), 0);
check('the priority range starts again at the instance-s base', flushed.prefNext, 20000);
check('THE STICKY MAP SURVIVES - no rule on the router records it', flushed.sticky['aa:bb'], 'wan1');
check('THE HELD SET SURVIVES - a hold IS the absence of a rule', flushed.held['cc:dd'], true);
check('AND SO DOES THE LAN SUBNET - it is the only thing telling this instance-s rules from a sibling-s',
	flushed.lanCidr, '10.0.0.0/24');

// PERSIST, as a decision rather than as a file.
let clean = stateOf({});
check('a state nothing has moved is not written, however long it has been',
	shape.duePersist(clean, 9000, false), false);
check('nor even when the caller insists', shape.duePersist(clean, 9000, true), false);

let moved = stateOf({});
moved.dirty = true;
moved.persistedAt = 100;
check('a state that has moved is not written again straight away',
	shape.duePersist(moved, 130, false), false);
check('but is when the interval has passed', shape.duePersist(moved, 200, false), true);
check('and exactly at the interval counts as passed, not as one second short of it',
	shape.duePersist(moved, 160, false), true);
check('while one second short of it does not', shape.duePersist(moved, 159, false), false);
check('and a caller that insists is answered at once', shape.duePersist(moved, 101, true), true);

moved.sticky = { 'aa:bb': 'wan1' };
moved.assignedAt = { 'aa:bb': 90 };
moved.held = { 'cc:dd': true };
let record = shape.persistRecord(moved);
check('what is written carries the schema this build wrote it with', record.schema, 1);
check('the sticky map', record.sticky['aa:bb'], 'wan1');
check('the assignment times', record.assignedAt['aa:bb'], 90);
check('and the holds', record.held['cc:dd'], true);
check('AND NOTHING ELSE - which WAN a client holds is written on the router, in the rules',
	length(keys(record)), 4);

shape.persisted(moved, 400);
check('once the write landed nothing is owed', moved.dirty, false);
check('and the clock is stamped where the write happened', moved.persistedAt, 400);
check('so the next question answers no', shape.duePersist(moved, 401, true), false);

// SEEN, the device record.
let leases = stateOf({});
let made = shape.seen(leases, 'aa:bb', '10.0.0.9', 'laptop', 50);
check('a client nobody has seen before gets a record', made.mac, 'aa:bb');
check('with what the lease said', made.ip, '10.0.0.9');
check('and its name', made.host, 'laptop');
check('and when', made.lastSeenAt, 50);

let again = shape.seen(leases, 'aa:bb', '10.0.0.9', 'laptop', 90);
check('the same client is the same record, not a second one', length(leases.devices), 1);
check('and the clock moves', again.lastSeenAt, 90);

shape.seen(leases, 'aa:bb', '', '', 120);
check('a lease that said no address does not erase the one on file',
	leases.devices['aa:bb'].ip, '10.0.0.9');
check('nor the name', leases.devices['aa:bb'].host, 'laptop');
check('while the clock still moves - it is what "seen" means', leases.devices['aa:bb'].lastSeenAt, 120);

// =========================================================================
// the free-WAN pool and the ip rule priorities
// =========================================================================

let seats = stateOf({});

check('an empty line carries nobody', pool.wanLoad(seats, 'wan1'), 0);
check('and has room', pool.wanRoom(seats, 'wan1'), true);

pool.claimWan(seats, 'wan1', 'aa:bb');
check('a claim is recorded', pool.wanLoad(seats, 'wan1'), 1);
check('and the client is on it', pool.onWan(seats, 'wan1', 'aa:bb'), true);
check('but nobody else is', pool.onWan(seats, 'wan1', 'cc:dd'), false);
check('one client per WAN is the default, so it has no room now',
	pool.wanRoom(seats, 'wan1'), false);
check('the holder can be named', pool.wanHolder(seats, 'wan1'), 'aa:bb');
check('and listed', length(pool.wanHolders(seats, 'wan1')), 1);

pool.claimWan(seats, 'wan1', 'aa:bb');
check('claiming twice is not two clients', pool.wanLoad(seats, 'wan1'), 1);

pool.releaseWan(seats, 'wan1', 'aa:bb');
check('a release empties it', pool.wanLoad(seats, 'wan1'), 0);
check('and takes the line out of the owner map rather than leaving a zero behind',
	length(seats.wanOwners), 0);
pool.releaseWan(seats, 'wan1', 'zz:zz');
check('releasing somebody who was never on it changes nothing', pool.wanLoad(seats, 'wan1'), 0);

let shared = stateOf({ clientsPerWan: 3 });
pool.claimWan(shared, 'wan1', 'aa:bb');
check('a line with room left still has room', pool.wanRoom(shared, 'wan1'), true);
pool.claimWan(shared, 'wan1', 'cc:dd');
pool.claimWan(shared, 'wan1', 'ee:ff');
check('and stops having it at the limit', pool.wanRoom(shared, 'wan1'), false);

let unlimited = stateOf({ clientsPerWan: 0 });
pool.claimWan(unlimited, 'wan1', 'aa:bb');
check('a limit of zero is no limit - everybody out of that one line',
	pool.wanRoom(unlimited, 'wan1'), true);

// THE POOL ITSELF.
let free = stateOf({});
pool.poolReset(free, [ 'wan1', 'wan2', 'wan3' ]);
check('a reset fills the pool in the order it was given', join(',', free.freeWans), 'wan1,wan2,wan3');
check('and every entry can be found', pool.poolHas(free, 'wan2'), true);
check('a line that is not in it is not in it', pool.poolHas(free, 'wan9'), false);
check('the first entry is at position zero, and that is a position and not an absence',
	free.freePos.wan1, 0);
check('and the entry AT position zero is found by a null test, not a truth test',
	pool.poolHas(free, 'wan1'), true);

check('taking a named line hands it back', pool.poolTakeNamed(free, 'wan1'), 'wan1');
check('and it is gone from the pool', pool.poolHas(free, 'wan1'), false);
check('THE TAIL WAS SWAPPED INTO THE HOLE, so removal is one operation and not a walk',
	join(',', free.freeWans), 'wan3,wan2');
check('and the swapped entry knows where it is now', free.freePos.wan3, 0);
check('taking a line that is not there is null, not a raise', pool.poolTakeNamed(free, 'wan1'), null);

check('picking a named line does not take it out', pool.poolPickNamed(free, 'wan2'), 'wan2');
check('and it is still there', pool.poolHas(free, 'wan2'), true);
check('picking one that is not in the pool is null', pool.poolPickNamed(free, 'wan1'), null);

check('any line is the front one, which is the cheapest answer to explain',
	pool.poolTakeAny(free, null), 'wan3');
check('unless that is the one being moved away from', pool.poolTakeAny(free, 'wan3'), 'wan2');
check('an empty pool has nothing to hand out', pool.poolTakeAny(stateOf({}), null), null);

// ABOVE ONE CLIENT PER WAN it is the least loaded, so a pool fills evenly.
let spread = stateOf({ clientsPerWan: 4 });
pool.poolReset(spread, [ 'wan1', 'wan2' ]);
pool.claimWan(spread, 'wan1', 'aa:bb');
pool.claimWan(spread, 'wan1', 'cc:dd');
pool.claimWan(spread, 'wan2', 'ee:ff');
check('the emptier line is the one handed out', pool.poolTakeAny(spread, null), 'wan2');

// THE GATE. A line the last pass would not have handed out does not come back
// into the pool the moment somebody moves off it.
let gated = stateOf({});
gated.usableKnown = true;
gated.usableWans = { wan1: true };
pool.poolPut(gated, 'wan1');
check('a line the last pass would hand out goes back in the pool', pool.poolHas(gated, 'wan1'), true);
pool.poolPut(gated, 'wan2');
check('A LINE IT WOULD NOT DOES NOT - a redialling session readmitted at the front is the next one handed out',
	pool.poolHas(gated, 'wan2'), false);

let unsaid = stateOf({});
pool.poolPut(unsaid, 'wan2');
check('and before any pass has said anything at all, the old unconditional answer stands',
	pool.poolHas(unsaid, 'wan2'), true);

// AND THE STATE THE GATE WAS WRITTEN FOR: a pass that ran and found that
// NOTHING is usable. `usableWans` is empty in that state and in the one above,
// which is why the gate reads a flag and not `length()` - read that way it
// disarmed itself on precisely the pass where every line was dialling.
let allDialing = stateOf({});
allDialing.usableKnown = true;
pool.poolPut(allDialing, 'wan1');
check('A PASS THAT FOUND NOTHING USABLE REFUSES EVERY LINE, though its map looks like the fresh one',
	pool.poolHas(allDialing, 'wan1'), false);

let twice = stateOf({});
pool.poolPut(twice, 'wan1');
pool.poolPut(twice, 'wan1');
check('putting a line back twice does not put it in twice', length(twice.freeWans), 1);

// THE PRIORITY RANGE.
let prefs = stateOf({});
check('the first priority is the instance-s base', pool.prefTake(prefs), 20000);
check('then the next', pool.prefTake(prefs), 20001);
pool.prefPut(prefs, 20000);
check('A RETURNED PRIORITY IS REUSED BEFORE A FRESH ONE - a dense range is what keeps a churning router inside it',
	pool.prefTake(prefs), 20000);
check('and the fresh counter has not moved backwards', pool.prefTake(prefs), 20002);
pool.prefPut(prefs, 19999);
check('a priority outside the range is not accepted back', length(prefs.prefFree), 0);
pool.prefPut(prefs, 20005);
check('and neither is the catch-all-s own', length(prefs.prefFree), 0);

let ceiling = stateOf({ rulePrefBase: 20000, catchAllPref: 20002 });
check('a two-priority range hands out its first', pool.prefTake(ceiling), 20000);
check('and its second', pool.prefTake(ceiling), 20001);
check('AND THEN NULL - never the catch-all-s own priority, which is the fail-closed default',
	pool.prefTake(ceiling), null);

let claimed = stateOf({});
check('a priority the router already holds a rule at can be claimed', pool.prefClaim(claimed, 20002), true);
check('and nothing at or below it is fresh any more', claimed.prefNext, 20003);
check('a priority outside the range is refused', pool.prefClaim(claimed, 19999), false);
check('so is the catch-all-s', pool.prefClaim(claimed, 20005), false);
check('and so is something that is not a number at all', pool.prefClaim(claimed, '20002'), false);

let reclaim = stateOf({});
pool.prefPut(reclaim, 20003);
pool.prefPut(reclaim, 20004);
pool.prefClaim(reclaim, 20003);
check('claiming a priority that was on the free stack takes it off', length(reclaim.prefFree), 1);
check('and leaves the other one there', reclaim.prefFree[0], 20004);

let rebuilt = stateOf({});
pool.prefRebuild(rebuilt, [ 20004, 20002, 20004, '20001', 19999, 20005 ]);
check('rebuilding leaves surviving priorities untouched', rebuilt.prefNext, 20005);
check('rebuilding reuses the lowest hole first', pool.prefTake(rebuilt), 20000);
check('rebuilding also finds an interior hole', pool.prefTake(rebuilt), 20001);
check('rebuilding skips duplicate occupied entries', pool.prefTake(rebuilt), 20003);
check('rebuilding never allocates an occupied slot or catch-all', pool.prefTake(rebuilt), null);
pool.prefRebuild(rebuilt, []);
check('a complete empty reading recovers the whole range', pool.prefTake(rebuilt), 20000);

// =========================================================================
// the waiting queue
// =========================================================================

let line = stateOf({});
queue.enqueue(line, 'aa:bb', 10);
queue.enqueue(line, 'cc:dd', 20);
queue.enqueue(line, 'ee:ff', 30);

check('everybody who asked is waiting', length(line.waitOrder), 3);
check('and the first to ask is the first answered', queue.nextWaiting(line), 'aa:bb');
check('then the second', queue.nextWaiting(line), 'cc:dd');

queue.enqueue(line, 'aa:bb', 40);
check('somebody already in the queue does not join it twice', length(line.waitOrder), 3);

let heldQueue = stateOf({});
heldQueue.held = { 'cc:dd': true };
queue.enqueue(heldQueue, 'cc:dd', 10);
check('A HELD CLIENT NEVER JOINS THE QUEUE - a hold is a decision to leave it unbound',
	length(heldQueue.waitOrder), 0);

let leaving = stateOf({});
queue.enqueue(leaving, 'aa:bb', 10);
queue.enqueue(leaving, 'cc:dd', 20);
queue.dequeue(leaving, 'aa:bb');
check('LEAVING THE QUEUE COSTS NOTHING - the array entry is left where it is',
	length(leaving.waitOrder), 2);
check('and is skipped when it is reached', queue.nextWaiting(leaving), 'cc:dd');

let drained = stateOf({});
queue.enqueue(drained, 'aa:bb', 10);
queue.nextWaiting(drained);
check('a queue walked to the end is null', queue.nextWaiting(drained), null);
check('and the array is started again rather than growing for the life of the process',
	length(drained.waitOrder), 0);
check('with the head back at the front', drained.waitHead, 0);

// COMPACTION rebuilds from the MAP, which is the only form of this that cannot
// lose the client the drain loop took off the front and could not seat.
let drifted = stateOf({});
queue.enqueue(drifted, 'aa:bb', 10);
queue.enqueue(drifted, 'cc:dd', 20);
queue.enqueue(drifted, 'ee:ff', 30);
queue.nextWaiting(drifted);
queue.nextWaiting(drifted);
check('two have been taken off the front', drifted.waitHead, 2);
queue.compactQueue(drifted);
check('AND COMPACTION PUTS THEM BACK - they are still in the map, which is what waiting means',
	length(drifted.waitOrder), 3);
check('in arrival order', join(',', drifted.waitOrder), 'aa:bb,cc:dd,ee:ff');
check('with the head at the front again', drifted.waitHead, 0);

let compacted = stateOf({});
queue.enqueue(compacted, 'aa:bb', 10);
queue.enqueue(compacted, 'cc:dd', 20);
queue.dequeue(compacted, 'aa:bb');
queue.compactQueue(compacted);
check('while somebody who genuinely left is not put back', length(compacted.waitOrder), 1);
check('and the one still waiting is the one in it', compacted.waitOrder[0], 'cc:dd');

// PURITY: two fresh states of the same instance are the same object, and
// nothing here remembers between calls.
check('create is a function of its argument alone',
	sprintf('%J', shape.create(instanceOf({}))), sprintf('%J', shape.create(instanceOf({}))));

report();
