// The free WANs, and the ip rule priorities - the two pools a seating draws
// from, as arithmetic.
//
// Both are the same trick and it is the reason this package can seat a client
// in constant time: an array with a position index beside it, so taking a
// named entry, taking any entry and putting one back are all one operation
// each rather than a walk. Nothing here reads the router, writes a rule or
// looks at a clock; it is handed the state `model/engine.uc` made and moves
// entries between its structures.
//
// `prefTake` and `prefPut` are exported where they used to be private to
// `engine.uc`. They are the two halves of one invariant - a priority taken by
// a rule write that then failed has to go back, or the range leaks - and the
// three verbs that hold that invariant (`bind`, `unbind`, `readdress`) are
// in the file next door until T61 makes them a controller. Exported, they are
// also assertable: the probe beside this one can take the last priority in a
// range and watch the answer be null rather than a rule at a number that
// belongs to the catch-all.

// ---------------------------------------------------------------------------
// The free-WAN pool. Array plus position index: take-named, take-any and
// put-back are all constant time, and the order is netifd's rather than
// anything this file invents.

/**
 * How many clients one WAN may carry: 1 by default, N, or 0 for no limit.
 *
 * The default is what every instance written before 2.4.0 meant and is still
 * what most people want - a line each. 0 with a one-WAN pool is the other thing
 * a multi-WAN router gets bought for: everybody out of that one, with the
 * instance still owning the fail-closed catch-all underneath.
 */
function limitOf(st) {
	let limit = st.instance.clientsPerWan;
	return (type(limit) == 'int' && limit >= 0) ? limit : 1;
}

/** How many clients are on one WAN right now. */
export function wanLoad(st, name) {
	let count = st.wanCount[name];
	return (type(count) == 'int') ? count : 0;
};

/** Whether one more client would fit on it. */
export function wanRoom(st, name) {
	let limit = limitOf(st);
	return (limit == 0) || (wanLoad(st, name) < limit);
};

/** Who is on one WAN, in no particular order. */
export function wanHolders(st, name) {
	let out = [];

	for (let mac in (type(st.wanOwners[name]) == 'object' ? st.wanOwners[name] : {}))
		push(out, mac);

	return out;
};

/** Whether one particular client is already on one particular WAN. */
export function onWan(st, name, mac) {
	let held = st.wanOwners[name];
	return (type(held) == 'object') && (held[mac] === true);
};

/** The one client on a WAN, or null - for the surfaces that predate capacity. */
export function wanHolder(st, name) {
	let held = wanHolders(st, name);
	return length(held) ? held[0] : null;
};

/** Whether `name` is currently sitting in the free-WAN pool - a null test on
 * `st.freePos[name]`, not a truth test, since `0` is a real position (the
 * first slot of `st.freeWans`). A key `st.freePos` has never held, same as
 * one `poolTakeAt()` has just deleted, reads back as `null`, so this answers
 * `false` for both "never free" and "already taken" alike. Guards `poolPut()`
 * and `poolTakeNamed()` below against re-adding or re-removing an entry, and
 * backs `poolPickNamed()` further down, which answers the name itself rather
 * than a boolean. */
export function poolHas(st, name) {
	// A key that is not there reads as null, and `0` is a real position - so
	// this is a null test and not a truth test.
	return st.freePos[name] !== null;
};

/**
 * Back into the free pool - if the last pass would actually hand this line out.
 *
 * `drain` builds the pool from `wans.usable()` and this is the only thing that
 * adds to it between passes, so without the test a line the pass had deliberately
 * kept out - a PPPoE session that is redialling, which `wans.state` calls
 * `dialing` - came back the moment anybody moved off it. And it came back at the
 * FRONT: `poolTakeAt` swaps the tail into the vacated slot, so the readmitted
 * line is the next thing handed out.
 *
 * Every one of `pin`, `reassign` and `unassign` unbinds without running a pass
 * afterwards, and every reader then drew from the poisoned pool - `pin`'s own
 * re-seat of the client it had just evicted, and `reconcile.lease`, which is the
 * highest-frequency surface this package has. Gating the readers one at a time is
 * how one fact ends up with several judges; the fact belongs here.
 *
 * `st.usableKnown` guards the window before the first pass has recorded anything:
 * with nothing said either way the old unconditional behaviour is the right one,
 * and nothing reads the pool before `drain` has set `st.ready`.
 *
 * It is a flag and not `length(st.usableWans)`, which is the same test for the
 * wrong question. That map is empty in TWO states, and the second one is a pool
 * where every line is dialling - so the emptiness test disarmed this gate on
 * precisely the pass it was written for. One `bmwan unassign` then handed the
 * dead line back, at the front, and the next lease was bound onto a table with no
 * default route. `st.ready` is not a substitute either: it is true on that pass.
 */
export function poolPut(st, name) {
	if (poolHas(st, name))
		return;

	if (st.usableKnown && st.usableWans[name] !== true)
		return;

	st.freePos[name] = length(st.freeWans);
	push(st.freeWans, name);
};

/** Rebuilds the free-WAN pool from scratch: empties `st.freeWans`/`st.freePos`
 * and calls `poolPut()` above once per entry of `names`, so anything
 * `st.usableKnown` and `st.usableWans` already say is not usable today is
 * filtered out exactly as an ordinary `poolPut()` would filter it. Re-exported
 * by `bm.wanbind.ctl.engine` under the same name; `bm.wanbind.ctl.reconcile`
 * calls it once per pass to reseat the pass's fresh `wans.usable()` list.
 * `names` is walked with a `for...in`, so a `names` that is not an array
 * (`null`, a string) simply iterates nothing and leaves the pool empty. */
export function poolReset(st, names) {
	st.freeWans = [];
	st.freePos = {};

	for (let name in names)
		poolPut(st, name);
};

function poolTakeAt(st, index) {
	let name = st.freeWans[index];
	if (type(name) != 'string')
		return null;

	// Swap the last entry into the hole rather than shifting everything after
	// it. The order of a free pool is not a promise, and this is what makes
	// removal constant time rather than linear.
	let last = pop(st.freeWans);
	delete st.freePos[name];

	if (last != name) {
		st.freeWans[index] = last;
		st.freePos[last] = index;
	}

	return name;
}

/** Takes `name` out of the free-WAN pool and answers it back, or null if it
 * was not in it. The null case is ordinary, not a failure: `claimWan()` below
 * calls this only after deciding the WAN just became full, and a WAN that was
 * never in the pool answers null exactly like one just emptied by an earlier
 * call would. */
export function poolTakeNamed(st, name) {
	if (!poolHas(st, name))
		return null;

	return poolTakeAt(st, st.freePos[name]);
};

/**
 * Record that `mac` is on `wan`, and take the WAN out of the pool if it is now
 * full.
 *
 * A WAN with room left stays in the free pool, which is the whole of what
 * `clients_per_wan` changes about the seating: with the default limit of one it
 * comes straight back out, exactly as it always did.
 */
export function claimWan(st, name, mac) {
	if (type(st.wanOwners[name]) != 'object')
		st.wanOwners[name] = {};

	if (st.wanOwners[name][mac] === true)
		return;

	st.wanOwners[name][mac] = true;
	st.wanCount[name] = wanLoad(st, name) + 1;

	if (!wanRoom(st, name))
		poolTakeNamed(st, name);
};

/** And the mirror: `mac` is off `wan`, which may now have room again. */
export function releaseWan(st, name, mac) {
	if (type(st.wanOwners[name]) != 'object' || st.wanOwners[name][mac] !== true)
		return;

	delete st.wanOwners[name][mac];
	st.wanCount[name] = wanLoad(st, name) - 1;

	if (st.wanCount[name] < 1) {
		delete st.wanCount[name];
		delete st.wanOwners[name];
	}
};

/** The named WAN if it is in the pool, without taking it out of it. */
export function poolPickNamed(st, name) {
	return poolHas(st, name) ? name : null;
};

/**
 * Any free WAN, preferring not to hand back the one being moved away from.
 *
 * With the default limit of one client per WAN every entry in the pool is empty
 * and the front is as good an answer as any - the module draws randomly so that
 * two instances started at once do not fill the same WANs first, but here there
 * is one pool and one decider, and taking the front is cheaper and far easier
 * to explain when somebody asks why a particular client got a particular line.
 *
 * Above one it is the least-loaded entry instead, which is what makes a pool
 * fill evenly rather than stacking everybody on the first WAN until it is full.
 * That scan is linear in the size of the pool - tens of WANs, not thousands of
 * clients - and only runs on the path that seats somebody.
 */
export function poolTakeAny(st, avoid) {
	if (!length(st.freeWans))
		return null;

	if (limitOf(st) == 1) {
		let index = 0;
		if (avoid && st.freeWans[0] == avoid && length(st.freeWans) > 1)
			index = 1;

		return st.freeWans[index];
	}

	let best = -1;
	let bestLoad = 0;

	for (let i = 0; i < length(st.freeWans); i++) {
		let name = st.freeWans[i];

		if (avoid && name == avoid && length(st.freeWans) > 1)
			continue;

		let load = wanLoad(st, name);

		if (best < 0 || load < bestLoad) {
			best = i;
			bestLoad = load;
		}
	}

	if (best < 0)
		best = 0;

	return st.freeWans[best];
};

// ---------------------------------------------------------------------------
// ip rule priorities. A stack of returned ones, then never-used ones counting
// up from the instance's base. Reusing a returned priority keeps the range
// dense, so a router that has churned through ten thousand clients has not
// walked its range to the ceiling.

/** The next ip rule priority to hand a fresh binding: a previously-`prefPut()`
 * one off the free stack if there is one (last in, first out, so the range
 * stays dense), otherwise the next never-used number counting up from
 * `st.prefNext`. Null once `st.prefNext` has reached `st.instance.catchAllPref`
 * - this instance's whole priority range, `rulePrefBase` to `catchAllPref`, is
 * spoken for. */
export function prefTake(st) {
	if (length(st.prefFree))
		return pop(st.prefFree);

	if (st.prefNext >= st.instance.catchAllPref)
		return null;

	let pref = st.prefNext;
	st.prefNext = st.prefNext + 1;
	return pref;
};

/** Returns `pref` to the free stack `prefTake()` above draws from first, so a
 * priority freed by an unbind or a failed rule write is reused before the
 * range grows. Silently does nothing for a `pref` outside
 * `[st.instance.rulePrefBase, st.instance.catchAllPref)` or not an int - a
 * defence against a caller's own bug, since the three writers this exists for
 * (`bind`, `unbind`, `readdress`, in the ctl file next door) only ever hand
 * back a number `prefTake()` or `prefClaim()` below gave them. */
export function prefPut(st, pref) {
	if (type(pref) == 'int' && pref >= st.instance.rulePrefBase && pref < st.instance.catchAllPref)
		push(st.prefFree, pref);
};

/** Take a specific priority, because the router already has a rule at it. */
export function prefClaim(st, pref) {
	if (type(pref) != 'int' || pref < st.instance.rulePrefBase || pref >= st.instance.catchAllPref)
		return false;

	// Anything at or below a claimed priority is no longer a fresh one.
	if (pref >= st.prefNext)
		st.prefNext = pref + 1;

	for (let i = 0; i < length(st.prefFree); i++) {
		if (st.prefFree[i] == pref) {
			st.prefFree[i] = st.prefFree[length(st.prefFree) - 1];
			pop(st.prefFree);
			break;
		}
	}

	return true;
};

/** Rebuild occupied priorities from a complete kernel reading. Holes below
 * the highest surviving rule must be reusable after adoption or restart.
 * Include rules whose removal failed; their numbers are still occupied. */
export function prefRebuild(st, occupied) {
	let used = {};
	st.prefFree = [];
	st.prefNext = st.instance.rulePrefBase;
	for (let pref in occupied) {
		if (type(pref) != 'int' || pref < st.instance.rulePrefBase || pref >= st.instance.catchAllPref)
			continue;
		used[sprintf('%d', pref)] = true;
		if (pref >= st.prefNext)
			st.prefNext = pref + 1;
	}
	// Reverse insertion makes the LIFO allocator use the lowest hole first.
	for (let pref = st.prefNext - 1; pref >= st.instance.rulePrefBase; pref--) {
		if (!used[sprintf('%d', pref)])
			push(st.prefFree, pref);
	}
};
