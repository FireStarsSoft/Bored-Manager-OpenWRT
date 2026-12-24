// The two things one instance's memory cannot do for itself: remember across a
// restart, and tell the kernel.
//
// The structures moved at T55. `bm/wanbind/model/engine.uc` is the shape and
// what is persisted of it, `model/engine_pool.uc` is the free-WAN pool and
// the ip rule priorities, `model/engine_queue.uc` is the arrival-order FIFO -
// all three pure, all three askable with an object and nothing else. Read
// those three for why the shape is what it is; what is left here is the I/O
// they were wrapped around:
//
//   `create` reads /etc/bm/state/ through `bm.api.state` and hands the record
//   to the model, which decides what of it may be believed.
//   `persist` asks the model whether anything has moved and what to write,
//   writes it, and tells the model only once the write landed. Through
//   `bm.api.state` since T67 (O110): until then this file read and wrote
//   through the unfiltered `bm/state.uc` shim, because the api's name filter
//   refused the `wanbind-bmi_...` names the app's instances carry.
//   `bind`, `unbind` and `readdress` each write an ip rule over netlink,
//   and a write that fails is half of what each of them is about: the
//   priority goes back, the WAN goes back, and the client goes round the
//   queue again. That is why they did not move into the model - a rule write
//   is not a decision about a shape - and why this file is a controller: T65
//   moved it here from the flat `wanbind/engine.uc`, where it sat until then.
//
// Every other name below is one line onto a model, because T55 was a move
// rather than a rewrite of its callers and T65 kept the surface they call.
//
// Nothing here reads the router's CONFIGURATION. It is given what the router
// said and returns what should be done about it, which is what lets
// reconcile.uc be the only file that has to think about ordering.

import { debug, notice } from 'bm.lib.log';
import { isRefusal } from 'bm.lib.errors';
import { read as readState, write as writeState } from 'bm.api.state';

import * as rtnl from 'bm.api.rtnl';

import * as shape from 'bm.wanbind.model.engine';
import * as pool from 'bm.wanbind.model.engine_pool';
import * as queue from 'bm.wanbind.model.engine_queue';
import * as wans from 'bm.wanbind.model.wans';

// The history ring. `bind` and `unbind` are the two places a seat changes,
// whoever asked for it - the pass, a lease, a pin, a remap - so they are where
// a transition is written down (T63).
import * as events from 'bm.wanbind.ctl.events';

export function stateName(instance) {
	return shape.stateName(instance);
};

/**
 * Fresh, empty, for one instance - with whatever the last run remembered.
 *
 * The read is here and the believing is the model's. The line it logs is said
 * here too, because only this half knows whether there was a file at all.
 */
export function create(instance) {
	let st = shape.create(instance);

	if (shape.remember(st, readState(shape.stateName(instance))))
		debug('instance ' + instance.id + ': remembered ' + length(st.sticky) +
			' sticky choice(s) and ' + length(st.held) + ' hold(s)');

	return st;
};

/** Everything a flush has just made untrue, dropped in one place.
 * `bm.wanbind.model.engine.forgetAll` since T55. */
export function forgetAll(st) {
	return shape.forgetAll(st);
};

/**
 * Write the remembered state back, if the model says it has moved and it has
 * been long enough. `st.dirty` is cleared only when the write landed.
 */
export function persist(st, now, force) {
	if (!shape.duePersist(st, now, force))
		return false;

	let ok = writeState(shape.stateName(st.instance), shape.persistRecord(st));

	// `bm.api.state.write` answers `true`, `false` for a write that did not land,
	// or a REFUSAL for a name its filter will not take - and a refusal is an
	// object, so it is truthy. Only `true` is a write that landed. A refused name
	// is marked as settled all the same: no later scan can store it either, and
	// retrying would put the same refusal in `logread` every interval. Only a
	// name longer than `api/state`'s 48 reaches that road, which no caller can
	// create (`bm.wanbind.model.bind_plan.INSTANCE_NAME`).
	if (ok === true || isRefusal(ok))
		shape.persisted(st, now);

	return ok === true;
};

/** Record what a lease said, whether or not anything is done about it.
 * `bm.wanbind.model.engine.seen` since T55. */
export function seen(st, mac, ip, host, now) {
	return shape.seen(st, mac, ip, host, now);
};

// ---------------------------------------------------------------------------
// The free-WAN pool and the ip rule priorities, one line each onto
// `bm.wanbind.model.engine_pool`.

export function wanLoad(st, name) {
	return pool.wanLoad(st, name);
};

export function wanRoom(st, name) {
	return pool.wanRoom(st, name);
};

export function wanHolders(st, name) {
	return pool.wanHolders(st, name);
};

export function onWan(st, name, mac) {
	return pool.onWan(st, name, mac);
};

export function poolReset(st, names) {
	return pool.poolReset(st, names);
};

export function claimWan(st, name, mac) {
	return pool.claimWan(st, name, mac);
};

export function prefClaim(st, pref) {
	return pool.prefClaim(st, pref);
};

export function prefRebuild(st, occupied) {
	return pool.prefRebuild(st, occupied);
};

// ---------------------------------------------------------------------------
// The waiting queue, one line each onto `bm.wanbind.model.engine_queue`.

export function enqueue(st, mac, now) {
	return queue.enqueue(st, mac, now);
};

export function dequeue(st, mac) {
	return queue.dequeue(st, mac);
};

export function nextWaiting(st) {
	return queue.nextWaiting(st);
};

export function compactQueue(st) {
	return queue.compactQueue(st);
};

// ---------------------------------------------------------------------------
// Binding and unbinding. Both are constant time and both do exactly one thing
// to the router.

/** Refresh only a named candidate, never scan WANs on the lease path. The
 * pass cache can lag a same-up audit: a sticky WAN now usable must not be
 * mistaken for a full/unusable line and replaced by an arbitrary fallback. */
function refreshWan(st, name, tables) {
	if (type(st.facts) != 'object')
		return pool.poolHas(st, name);

	let one = wans.entry(st.facts, name);
	let usable = wans.poolMember(one, st.instance, st.reservedWans) &&
		wans.usable(one, st.instance.wanWarnUptime, st.facts);
	st.usableWans[name] = usable;

	if (!usable || !pool.wanRoom(st, name)) {
		pool.poolTakeNamed(st, name);
		return false;
	}

	tables[name] = wans.tableOf(one);
	pool.poolPut(st, name);
	return true;
}

/**
 * Give `mac` a WAN. Returns the WAN name, or null with the reason recorded.
 *
 * `options.prefer` is a hand-placed pin and outranks everything, including the
 * sticky choice: it is a request about this device rather than a policy about
 * all of them. `options.avoid` is what remap passes - the WAN that just failed.
 */
export function bind(st, mac, wanTables, options) {
	st.allocationRefresh = false;
	let device = st.devices[mac];
	if (!device || !length(device.ip))
		return null;

	if (device.wan)
		return device.wan;

	if (type(st.facts) == 'object' && st.facts.complete !== true) {
		st.lastReason = 'the WAN facts have not been read whole yet';
		return null;
	}

	let opts = type(options) == 'object' ? options : {};
	let wan = null;

	if (opts.prefer && refreshWan(st, opts.prefer, wanTables))
		wan = pool.poolPickNamed(st, opts.prefer);

	if (!wan && !opts.prefer && st.instance.sticky && st.sticky[mac] &&
	    refreshWan(st, st.sticky[mac], wanTables))
		wan = pool.poolPickNamed(st, st.sticky[mac]);

	if (!wan) {
		wan = pool.poolTakeAny(st, opts.avoid);
		if (wan && !refreshWan(st, wan, wanTables)) {
			// Do not chase stale pool entries per lease. Keep the client's place
			// and saved choice; one coalesced pass rebuilds the whole pool.
			st.allocationRefresh = true;
			st.lastReason = 'the free WAN pool needs a pass against current facts';
			return null;
		}
	}

	if (!wan) {
		st.lastReason = 'every WAN in the pool is full or unusable';
		return null;
	}

	let table = wanTables[wan];
	if (type(table) != 'int') {
		// Nothing to put back: picking does not remove, and a WAN with no
		// routing table of its own cannot carry a rule.
		st.lastReason = wan + ' has no routing table of its own';
		return null;
	}

	let pref = pool.prefTake(st);
	if (pref === null) {
		st.lastReason = sprintf('no ip rule priority left between %d and %d',
			st.instance.rulePrefBase, st.instance.catchAllPref);
		return null;
	}

	if (!rtnl.add(pref, device.ip + '/32', table)) {
		pool.prefPut(st, pref);
		st.lastReason = 'the router refused the ip rule';
		return null;
	}

	// The clock is stamped only when the WAN is actually different. A client
	// that reconnects to the same line has not started a new session as far as
	// anybody reading the table is concerned, and resetting the counter every
	// time a laptop woke up would make "how long has this been bound" useless.
	let previous = st.sticky[mac];
	let moved = previous != wan;

	device.wan = wan;
	device.pref = pref;
	device.table = table;
	pool.claimWan(st, wan, mac);
	queue.dequeue(st, mac);

	if (moved) {
		st.sticky[mac] = wan;
		st.dirty = true;
	}

	if (moved || type(st.assignedAt[mac]) != 'int') {
		st.assignedAt[mac] = opts.now;
		st.dirty = true;
	}

	st.assigns = st.assigns + 1;

	// `moved` in the history only when there WAS a line before and it was a
	// different one. `st.sticky` is the one record of the last line there is,
	// and it is read above, before it is overwritten.
	let cameFrom = (type(previous) == 'string' && length(previous) && previous != wan) ? previous : '';

	events.record(st.instance.id, length(cameFrom) ? 'moved' : 'bound',
		{ mac: mac, ip: device.ip, wan: wan, from: cameFrom });

	return wan;
};

/**
 * Take `mac`'s WAN away and put both it and the priority back in the pools.
 *
 * The rule goes first. A WAN handed back to the pool while its old rule is
 * still on the router is a WAN two clients can hold, which is the one thing
 * one-to-one binding must never do.
 */
export function unbind(st, mac) {
	let device = st.devices[mac];
	if (!device || !device.wan)
		return false;

	if (type(device.pref) == 'int' && length(device.ip))
		rtnl.remove(device.pref, device.ip + '/32', device.table);

	pool.releaseWan(st, device.wan, mac);
	pool.poolPut(st, device.wan);
	pool.prefPut(st, device.pref);

	let was = device.wan;

	delete device.wan;
	delete device.pref;
	delete device.table;

	st.releases = st.releases + 1;

	events.record(st.instance.id, 'released', { mac: mac, ip: device.ip, wan: was, from: '' });

	return true;
};

/** The tidy-up when a rule write failed half way and nothing is on the router. */
function unbindAfterFailure(st, mac) {
	let device = st.devices[mac];
	if (!device)
		return;

	if (device.wan) {
		pool.releaseWan(st, device.wan, mac);
		pool.poolPut(st, device.wan);
	}

	pool.prefPut(st, device.pref);
	delete device.wan;
	delete device.pref;
	delete device.table;
	st.lastReason = 'a rule write failed and the client was put back in the queue';
}

/**
 * Move a bound client onto a new address without letting go of its WAN.
 *
 * A client that renews onto a different address has not changed anything about
 * which line it should be on, so releasing and rebinding would put its WAN back
 * in the pool for an instant and hand it to whoever was next in the queue. The
 * new rule is written before the old one is removed, so at no moment does the
 * client have none.
 */
export function readdress(st, mac, ip) {
	let device = st.devices[mac];
	if (!device || !device.wan || device.ip == ip)
		return false;

	let pref = pool.prefTake(st);
	if (pref === null) {
		// No room for the overlap. Correctness over elegance: take the old rule
		// off and write the new one at the same priority, which leaves a gap of
		// microseconds rather than leaving the client on its old address.
		rtnl.remove(device.pref, device.ip + '/32', device.table);
		if (rtnl.add(device.pref, ip + '/32', device.table)) {
			device.ip = ip;
			return true;
		}

		// Neither rule is on the router now. Give everything back and let the
		// client go round the queue again rather than pretending it is bound.
		// The address is recorded either way: the next pass has to try with
		// where the client actually is, not with where it used to be.
		device.ip = ip;
		unbindAfterFailure(st, mac);
		return false;
	}

	if (!rtnl.add(pref, ip + '/32', device.table)) {
		pool.prefPut(st, pref);
		return false;
	}

	rtnl.remove(device.pref, device.ip + '/32', device.table);
	pool.prefPut(st, device.pref);

	device.ip = ip;
	device.pref = pref;
	notice(sprintf('instance %s: %s moved to %s, still on %s', st.instance.id, mac, ip, device.wan));
	return true;
};

/** Forget a client entirely: its rule, its WAN, its place in the queue. */
export function forget(st, mac) {
	unbind(st, mac);
	queue.dequeue(st, mac);
	delete st.devices[mac];
};
