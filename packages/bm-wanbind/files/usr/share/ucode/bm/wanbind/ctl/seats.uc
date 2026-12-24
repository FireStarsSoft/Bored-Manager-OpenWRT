// The instances this daemon is running, and who is seated where.
//
// An instance's assignments are this process's own memory - who holds which
// WAN right now is a thing only the running daemon knows - so the one object
// that holds them is the one thing every verb about an instance shares: the
// pass walks it, `instance_set` rebuilds one entry of it, `flush` clears what
// it describes, `reload` replaces it, and `info` counts it.
//
// T62 CREATED THIS FILE WITH THE REGISTRY, for the reason `ctl/settings.uc`
// gives about its own read half: `instance_set` rebuilds an entry here and is
// T62's. T63 brought the six verbs this file is named for, out of
// `service.uc` with their bodies unchanged: `assignments` and `waiting`, which
// read the seats, and `pin`, `reassign`, `unassign` and `release`, which move a
// client inside one instance's pool. None of the four writes arms a guard -
// §5.2 lists them as never arming: each moves one client for as long as this
// process remembers it, and a snapshot of /etc/config taken for it would be a
// snapshot of a file none of them writes.
//
// ACCESSORS RATHER THAN THE OBJECT, which is not ceremony. Three writers used
// to assign `state.instances` and `state.order` in `service.uc` - `load`,
// `reloadConfig` and `instanceSet` - and the pass controller was handed a
// SUPPLIER for them at T60 precisely because `reloadConfig` replaces both
// between two passes. A caller holding the object would be holding the one
// from before the last reload.

import { notice } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

import { normalize as pageOf, guard as pageGuard, window as pageWindow, asked as pagingAsked } from 'bm.model.paging';

import * as cfg from 'bm.wanbind.ctl.config';
import * as engine from 'bm.wanbind.ctl.engine';
import * as wans from 'bm.wanbind.ctl.wans';
import { state as wanState } from 'bm.wanbind.model.wans';

// `normalizeMac`, and nothing else - the spelling /tmp/dhcp.leases uses, which
// is what every seat is keyed by.
import * as leases from 'bm.wanbind.model.leases';

import * as events from 'bm.wanbind.ctl.events';

// How many rows `waiting` answers with, and the most it will.
const WAITING_LIMIT = 500;
const WAITING_LIMIT_MAX = 2000;

/**
 * The paging block of `packages/contract/bm.wanbind.json`'s `assignments`
 * method, carried here because a controller cannot read the contract at run
 * time; held to that contract by
 * `tests/unit/openwrt-paging-contract.test.ts`. Every name here is a key the
 * row builders below really write.
 *
 * `assignments` had no window at all until 3.0.0: `legacy: 'unbounded'`
 * answered every seat, so a request naming none of the four paging keys took
 * the road it always had. The cut-over (T84) gave it the window the contract
 * states - and had to do it HERE as well as in the contract, because this spec
 * is hand-written and `normalize` reads `legacy` before `default`/`max`.
 */
export const PAGE_ASSIGNMENTS = {
	rows: 'assignments',
	// The window the contract states for this verb
	// (`packages/contract/bm.wanbind.json`, `paging.default`/`paging.max`). It is
	// written out here because a controller builds its own spec object rather
	// than reading the contract file at run time - which is exactly how the
	// 3.0.0 cut-over nearly missed this verb: `legacy` left the contract and
	// stayed here, and `normalize` reads `legacy` before it reads these two.
	default: 500,
	max: 500,
	filterFields: [ 'instance', 'mac', 'ip', 'host', 'wan' ],
	sortKeys: [ 'instance', 'mac', 'ip', 'host', 'wan', 'assignedAt' ]
};

/**
 * The same contract paging block, for `waiting` - see `PAGE_ASSIGNMENTS`
 * above for what binds this to the contract and why. Unlike `assignments`,
 * `waiting` already had a window before paging existed - `WAITING_LIMIT` has
 * capped an unasked-for page since before T64 - so the cut-over took its
 * `legacy` key away and changed nothing a caller can see: the same 500 rows,
 * from `default` now instead of from `legacy`.
 */
export const PAGE_WAITING = {
	rows: 'waiting',
	default: WAITING_LIMIT,
	max: WAITING_LIMIT_MAX,
	filterFields: [ 'instance', 'mac', 'ip', 'host', 'why' ],
	sortKeys: [ 'instance', 'mac', 'ip', 'host', 'position', 'since' ]
};

let state = {
	// `{enabled, interval}` as `cfg.main()` answers it - the instance half's
	// switch and the pass timer's period.
	main: { enabled: true, interval: 30 },

	// id -> the engine state `bm.wanbind.engine.create` built for it.
	instances: {},

	// The ids above, in the order the file lists them. The pass reports in this
	// order, and `instance_set` finds its own row in that report by position.
	order: []
};

/** Every instance state, in config order. */
export function each() {
	let out = [];

	for (let id in state.order)
		push(out, state.instances[id]);

	return out;
};

/**
 * The instance a call means.
 *
 * One instance is the normal case, so a call that names none means "the one"
 * rather than being an error. Two and it has to be said.
 */
export function instanceFor(id) {
	if (!length(id))
		return (length(state.order) == 1) ? state.instances[state.order[0]] : null;

	return state.instances[id];
};

/** The state for exactly this id, or null - no "the one" reading. */
export function get(id) {
	return state.instances[id];
};

/** Every state, keyed by id. The live map, for a caller that is about to
 * replace it and needs the old one by name - `reload` flushes by it. */
export function all() {
	return state.instances;
};

/** The ids in config order, as a copy. */
export function ids() {
	return [ ...state.order ];
};

/** Register (or replace) one instance's engine state under `id` - the one
 * call site, `ctl/instance_set.uc`'s "throw away and rebuild", always calls
 * `drop(id)` first: there is no update in place, only a fresh
 * `engine.create()` result taking the old one's spot. */
export function put(id, st) {
	state.instances[id] = st;
};

/** Remove one instance's engine state from the registry - on its own when an
 * instance is deleted, or paired with `put` above when `ctl/instance_set.uc`
 * rebuilds one instead of updating it in place. */
export function drop(id) {
	delete state.instances[id];
};

/** Both halves at once, which is what a load and a reload do. */
export function replace(instances, order) {
	state.instances = (type(instances) == 'object') ? instances : {};
	state.order = (type(order) == 'array') ? order : [];
};

/**
 * The order re-read from the file, for the ids this process holds.
 *
 * `instance_set` and `instance_delete` add and remove one entry; a new instance
 * has to take its place in the file's order rather than go to the end, because
 * the pass reports in this order and a surface reads its row by position.
 */
export function reorder(snap) {
	state.order = [];

	for (let one in cfg.configured(snap)) {
		if (state.instances[one.id])
			push(state.order, one.id);
	}
};

/** `{enabled, interval}`. */
export function main() {
	return state.main;
};

/** Replace `{enabled, interval}` wholesale - `main()`'s only writer, called
 * after every read of `config wanbind 'main'` so the registry never answers
 * with the settings a previous file held. */
export function setMain(value) {
	state.main = (type(value) == 'object') ? value : { enabled: true, interval: 30 };
};

function text(value) {
	return type(value) == 'string' ? value : '';
}

/**
 * A whole number out of whatever a caller sent, and 0 for anything else - the
 * reader `waiting`'s paging was written against (`ctl/bind.uc` says why these
 * are not `bm.lib.uci_values`).
 */
function count(value) {
	if (type(value) == 'int')
		return value;

	if (type(value) == 'double')
		return int(value);

	if (type(value) == 'string' && match(trim(value), /^[0-9]+$/))
		return int(value);

	return 0;
}

/**
 * Every seat, in WAN order, with no window on it at all.
 *
 * THIS IS THE IN-PROCESS READER AND `assignments()` BELOW IS THE BUS ONE, and
 * the split is T84's. Until the cut-over a caller that named no paging key got
 * every row, so the daemon's own callers could read the verb directly; from
 * 3.0.0 the verb answers a page like any other, and a page is the wrong answer
 * for a caller that has to reason about the whole router. `ctl/monitor`
 * classifies a rule against every seat and `ctl/flush` takes rules away from
 * every seat - neither can be handed the first five hundred and told that is
 * all there is.
 */
export function allAssignments(id) {
	let out = [];
	let byName = {};
	for (let one in wans.list()) byName[one.name] = one;

	for (let st in each()) {
		if (length(id) && st.instance.id != id)
			continue;

		// One row per seat, not one per WAN: above one client per WAN a line
		// carries several people and a table that showed one of them would be
		// hiding the rest from every surface at once.
		for (let wan in st.wanOwners) {
			let iface = byName[wan];
			let condition = iface ? wanState(iface, st.instance.wanWarnUptime || 0) : (wans.complete() ? 'missing' : 'unknown');
			for (let mac in engine.wanHolders(st, wan)) {
				let device = st.devices[mac];
				if (!device)
					continue;

				push(out, {
					instance: st.instance.id,
					lan: st.instance.lan,
					mac: mac,
					ip: device.ip,
					host: device.host,
					wan: wan,
					wanStatus: condition == 'available' ? 'bound' : condition,
					wanIp: iface && iface.ipv4 ? iface.ipv4.addr : '',
					pref: device.pref,
					table: device.table,
					assignedAt: type(st.assignedAt[mac]) == 'int' ? st.assignedAt[mac] : 0
				});
			}
		}
	}

	sort(out, (a, b) => (a.wan < b.wan) ? -1 : ((a.wan > b.wan) ? 1 : 0));

	return out;
};

/**
 * The rows a table shows: who is on which WAN, one page of them.
 *
 * THE LEGACY ROAD ENDED AT 3.0.0 (T84, D2). Until then a request that named no
 * paging key got every row in WAN order, which is what every caller written
 * before T64 had always received; from 3.0.0 an absent `limit` is the default
 * page like any other window, and the contract carries no `legacy` value for
 * this verb to read. Both callers that walk this list - the module and the
 * router's own page - have paged since T72, and the daemon's own callers use
 * `allAssignments` above rather than this.
 */
export function assignments(id, opts) {
	let out = allAssignments(id);
	if (type(opts) == 'object' && opts.scope == 'attention')
		out = filter(out, (row) => row.wanStatus != 'bound');
	let page = pageOf(opts, PAGE_ASSIGNMENTS);
	let w = pageWindow(out, page, PAGE_ASSIGNMENTS.filterFields);
	let reply = {
		assignments: w.rows,
		total: w.total,
		filteredCount: w.filtered,
		offset: w.offset,
		limit: w.limit,
		capped: w.capped,
		sort: w.sort
	};

	let refused = pageGuard(reply, { windowed: page.windowed, rows: PAGE_ASSIGNMENTS.rows });

	return (refused !== null) ? refused : reply;
};

/** And who is not, with their place in the queue. */
export function waiting(id, opts) {
	let options = (type(opts) == 'object') ? opts : {};
	let limit = count(options.limit);
	let offset = count(options.offset);

	if (limit < 1)
		limit = WAITING_LIMIT;

	if (limit > WAITING_LIMIT_MAX)
		limit = WAITING_LIMIT_MAX;

	// Off by default, and this is the change that makes the answer bounded. A
	// reserved device is one an instance is deliberately leaving alone because
	// a binding already decides its address - so on a router with five hundred
	// bindings under four instances, every instance listed every binding, and
	// asking "who is waiting for a WAN" produced two thousand rows of devices
	// that are not waiting for anything.
	let includeReserved = (options.include_reserved === true);
	let out = [];
	let counts = { queued: 0, held: 0, reserved: 0 };

	for (let st in each()) {
		if (length(id) && st.instance.id != id)
			continue;

		for (let mac in st.waiting) {
			let device = st.devices[mac];

			counts.queued++;

			push(out, {
				instance: st.instance.id,
				mac: mac,
				ip: device ? device.ip : '',
				host: device ? device.host : '',
				order: st.waiting[mac].order,
				since: st.waiting[mac].enqueuedAt,
				held: false,
				// A code beside the sentence, because a surface has to branch on
				// this and matching English is how a translation breaks a table.
				// `exhausted` is the one that is not about the queue at all: no
				// WAN coming free will help, the priority range has to be widened.
				why: match(st.lastReason, /ip rule priority/) ? 'exhausted' : 'queued',
				reason: st.lastReason
			});
		}

		for (let mac in st.held) {
			let device = st.devices[mac];

			counts.held++;

			push(out, {
				instance: st.instance.id,
				mac: mac,
				ip: device ? device.ip : '',
				host: device ? device.host : '',
				order: 0,
				since: 0,
				held: true,
				why: 'held',
				reason: 'held out of the pool by hand'
			});
		}

		// Devices this instance is deliberately leaving alone. Listed rather
		// than left out, because a device that is on the LAN, has a lease, and
		// appears in none of this instance's tables is the hardest thing to
		// account for on the page - and the answer is not that something went
		// wrong, it is that somebody bound it by hand.
		// Read from the MAC-keyed set the pass resolves, not from what the
		// caller handed in: that one keys an address binding by its address, so
		// walking it here put a row on the page whose "device" column held an
		// IPv4 address and whose lease was never looked up.
		for (let mac in st.reservedMacs) {
			let device = st.devices[mac];

			counts.reserved++;

			if (!includeReserved)
				continue;

			push(out, {
				instance: st.instance.id,
				mac: mac,
				ip: device ? device.ip : text('' + st.reservedMacs[mac]),
				host: device ? device.host : '',
				order: 0,
				since: 0,
				held: false,
				why: 'reserved',
				reason: 'a one-to-one binding already decides this address, so this instance leaves it alone'
			});
		}
	}

	sort(out, (a, b) => a.order - b.order);
	// Rank before filtering/windowing. A page after the first must not start
	// the queue again at one; held/reserved rows have no place in the queue.
	let positions = {};
	for (let row in out) {
		row.position = 0;
		if (row.order > 0) {
			positions[row.instance] = (positions[row.instance] || 0) + 1;
			row.position = positions[row.instance];
		}
	}

	let total = length(out);
	let from = (offset < total) ? offset : total;
	let to = ((from + limit) < total) ? (from + limit) : total;
	let page = [];

	for (let i = from; i < to; i++)
		push(page, out[i]);

	let reply = {
		waiting: page,

		// The whole answer, and what it is made of. A page of five hundred out
		// of two thousand is a different thing from a router with five hundred
		// devices waiting, and a surface that could not tell them apart would
		// say the second.
		total: total,
		counts: counts,
		limit: limit,
		offset: offset,
		capped: (to < total)
	};

	// `waiting` windows either way and always has, so what this decides is the
	// ENVELOPE alone: a request naming none of the four paging keys gets
	// exactly the object above, which this file has answered since before T64
	// - `limit`/`offset` read the same way, capped the same way. The four
	// verbs that used to answer every row here lost that road at 3.0.0; this
	// one never had it.
	if (!pagingAsked(options))
		return reply;

	// T64: `filter` and `sort`. Windowed over the WHOLE queue in queue order,
	// not over `page` above - a filtered or sorted page has to be cut from the
	// full list, or "12 of 40" would be measured against a slice instead of
	// the queue it was cut from.
	let plan = pageOf(options, PAGE_WAITING);
	let w = pageWindow(out, plan, PAGE_WAITING.filterFields);
	let windowed = {
		waiting: w.rows,
		counts: counts,
		total: w.total,
		filteredCount: w.filtered,
		offset: w.offset,
		limit: w.limit,
		capped: w.capped,
		sort: w.sort
	};

	let refused = pageGuard(windowed, { windowed: plan.windowed, rows: PAGE_WAITING.rows });

	return (refused !== null) ? refused : windowed;
};

/**
 * Why a button that WRITES a rule must not, right now - or null when it may.
 *
 * `pass()` and `reconcileNow` gate the instance half on the main switch, and
 * `lease()` was given the same gate; `pin` and `reassign` had neither that nor an
 * `st.ready` test, so with the pools switched off - when `flush` has just taken
 * every client rule AND the fail-closed catch-all off the router - they still
 * wrote a client rule. Nothing would ever maintain or remove it: the pass skips
 * the instance half while the switch is off, so it outlives every later pass, and
 * it sits over no catch-all at all.
 *
 * `unassign` is deliberately not gated. It only ever removes.
 */
function poolsStopped(st) {
	if (!main().enabled) {
		return 'the pools are switched off on this router, so nothing would maintain a rule written now. Switch them back on first';
	}

	// Whatever the pass, or the flush, actually said.
	//
	// This used to be one invented sentence for two quite different states. After
	// a flush it was true: the rules are off and the next pass puts them back.
	// After an early return it was false twice over - the rules ARE on the router
	// and the client IS seated, and the next pass takes the same exit until
	// somebody fixes what it named. An operator was told to wait for a pass that
	// was never going to help.
	if (!st.ready) {
		return sprintf('instance %s cannot move a client right now: %s. Nothing was changed',
			st.instance.id, st.notReady);
	}

	return null;
}

/** Put this client on that WAN, and keep it there while it is remembered. */
export function pin(args) {
	let st = instanceFor(text(args.instance));
	if (!st)
		return { ok: false, reason: 'name which instance - this router has more than one' };

	let stopped = poolsStopped(st);
	if (stopped)
		return { ok: false, reason: stopped };

	let mac = leases.normalizeMac(args.mac);
	if (!length(mac) || !st.devices[mac])
		return { ok: false, reason: 'no client on this LAN has that MAC address' };

	let wan = text(args.wan);
	if (!length(wan))
		return { ok: false, reason: 'name the WAN to move it to' };

	let table = st.tables[wan];
	if (type(table) != 'int')
		return { ok: false, reason: wan + ' is not a WAN this instance can hand out' };

	// Usable, and not merely numbered. `st.tables` carries every pool WAN that has
	// a routing table, including the ones `wans.usable()` refuses - down,
	// dialling, or up for less than `wan_warn_uptime` - so the test above is not a
	// promise that this line can seat anybody.
	//
	// Asked here, before anything is evicted, because `engine.unbind` hands a line
	// back to the free pool unconditionally: evicting the occupant of a line the
	// daemon will not hand out made that line pickable, and the pin was GRANTED.
	// The same pin onto the same dialling line was refused when the line was
	// empty. So whether a client could be put somewhere it cannot work depended on
	// whether somebody else happened to be sitting there - and the client that was
	// sitting there was taken off a working line to make it happen.
	//
	// `wans.state` calls a redialling session `dialing` rather than `error`, so
	// `remap` never reconsiders it: the pinned client stayed on a table with no
	// default route across every later pass.
	if (st.usableWans[wan] !== true) {
		return {
			ok: false,
			reason: sprintf('%s is not one of the lines this instance can hand out right now, so %s has not been moved',
				wan, mac)
		};
	}

	// Who was taken off the line to make room, so that a pin which then fails can
	// put them back.
	let evicted = null;

	// A pin is a deliberate instruction about one client, so it outranks
	// somebody else's claim on the line - but only when there is no room for
	// both. Above one client per WAN the ordinary case is that the pinned
	// device simply joins the others and nobody is moved at all.
	//
	// The newest holder is the one evicted, and only one of them: they have had
	// the line for the shortest time, and taking the whole WAN off everybody to
	// seat one person would be a far larger act than the button describes. They
	// go into the queue rather than being left with nothing and no record.
	if (!engine.wanRoom(st, wan) && !engine.onWan(st, wan, mac)) {
		let newest = null;
		let newestAt = 0;

		for (let holder in engine.wanHolders(st, wan)) {
			let at = (type(st.assignedAt[holder]) == 'int') ? st.assignedAt[holder] : 0;

			if (newest === null || at >= newestAt) {
				newest = holder;
				newestAt = at;
			}
		}

		if (newest) {
			engine.unbind(st, newest);
			engine.enqueue(st, newest, time());
			evicted = newest;
		}
	}

	engine.unbind(st, mac);

	// Dirtied, because `engine.persist` returns on `!st.dirty` before it looks at
	// `force` - `force` only bypasses the sixty-second interval. A pin that did
	// not otherwise move the client, which is exactly the case after `unassign`
	// on the line it was already on, wrote nothing: the hold came back at the
	// next restart and the client this call had just seated was held out of the
	// pool again. `release()` next door does the same delete and sets this first.
	if (st.held[mac]) {
		delete st.held[mac];
		st.dirty = true;
	}

	st.devices[mac].prefer = wan;
	engine.enqueue(st, mac, time());

	let bound = engine.bind(st, mac, st.tables, { now: time(), prefer: wan });
	delete st.devices[mac].prefer;

	if (!bound) {
		// The room was made and then not used. Left as it was, a pin that
		// answered "no" had already taken a working client off its line and put
		// it in the queue - so the button reported that it had done nothing and
		// moved somebody who had not been asked about.
		if (evicted)
			engine.bind(st, evicted, st.tables, { now: time(), prefer: wan });

		// The hold was released above and this path returns without the persist
		// the success path does, so a pin that failed left the release only in
		// memory.
		engine.persist(st, time(), true);

		return { ok: false, reason: st.lastReason };
	}

	// The client that was taken off this line to make room. It is enqueued, so the
	// next pass seats it - but the line the pinned client has just vacated is free
	// and healthy right now, and until then that client is blackholed by the
	// fail-closed catch-all. Up to `interval` seconds of no connectivity for
	// somebody who was working, to seat somebody else.
	if (evicted)
		engine.bind(st, evicted, st.tables, { now: time() });

	engine.persist(st, time(), true);

	// The line it is actually on, not the one that was asked for. `prefer` is a
	// preference: `poolPickNamed` answers null for a WAN that is not free right
	// now and `engine.bind` falls straight through to `poolTakeAny`. Answering
	// with the requested name reported a pin that had not happened and logged it
	// as done, while the only durable record - `st.sticky[mac]` - held the line
	// the engine had actually chosen, so no later pass ever moved the client to
	// where the button said it already was.
	//
	// A backstop now rather than a live path, and deliberately kept as one. The
	// `usableWans` gate above refuses every line the pass would not hand out, and
	// a line it WOULD hand out is either in the pool or full - and full is the
	// case the eviction above deals with, which puts it back. So reaching this
	// means the gate and the pool disagree about one line, which nothing should be
	// able to arrange. It stays because the alternative to a backstop that never
	// fires is a lie that ships when somebody changes one of the two. It has no
	// probe behind it, and 8.4 says so.
	if (bound != wan) {
		notice(sprintf('instance %s: %s could not be pinned to %s and is on %s instead',
			st.instance.id, mac, wan, bound));

		return {
			ok: false,
			mac: mac,
			wan: bound,
			reason: sprintf('%s is not one of the lines this instance has free right now, so %s is on %s instead',
				wan, mac, bound)
		};
	}

	// Said, and carried in the answer. A pin moves up to two clients and the reply
	// described one of them, so the job ring and the device table could not say
	// who else had been affected - and the evicted client's own row showed
	// `why: 'queued'` with whatever unrelated sentence `st.lastReason` held.
	if (evicted) {
		notice(sprintf('instance %s: %s was moved off %s to make room for %s',
			st.instance.id, evicted, wan, mac));
	}

	notice(sprintf('instance %s: %s pinned to %s', st.instance.id, mac, bound));
	return { ok: true, mac: mac, wan: bound, evicted: evicted };
};

/**
 * Move this client to a different WAN, whichever one is free.
 *
 * Not "unassign then release": that would free its WAN, put it back in the
 * queue, and the sticky map would hand it straight back the line it just came
 * off. This is remap for one client, on demand - forget the sticky choice, and
 * ask for anything but the WAN it has.
 */
export function reassign(args) {
	let st = instanceFor(text(args.instance));
	if (!st)
		return { ok: false, reason: 'name which instance - this router has more than one' };

	let stopped = poolsStopped(st);
	if (stopped)
		return { ok: false, reason: stopped };

	let mac = leases.normalizeMac(args.mac);
	if (!length(mac) || !st.devices[mac])
		return { ok: false, reason: 'no client on this LAN has that MAC address' };

	let device = st.devices[mac];
	let previous = device.wan;

	if (!previous)
		return { ok: false, reason: 'that client has no WAN to be moved off' };

	// Kept, so that a reassign which turns out to move nothing can put the clock
	// back where it found it.
	let stamped = st.assignedAt[mac];

	engine.unbind(st, mac);
	delete st.sticky[mac];
	st.dirty = true;

	// The WAN it just left is free now, so without this it is the obvious
	// candidate and the client would land back where it started.
	device.avoid = previous;
	delete st.held[mac];
	engine.enqueue(st, mac, time());

	let wan = engine.bind(st, mac, st.tables, { now: time(), avoid: previous });

	if (!wan) {
		// It is in the queue and will be seated by the next pass or the next
		// lease event. Reported as a success with no WAN rather than as a
		// failure: the client was moved off the one it had, which is what was
		// asked for, and saying otherwise would invite somebody to press it
		// again and move nothing.
		//
		// And `avoid` is KEPT, which is the whole of the instruction that is
		// left. `remap` sets the same field and relies on a later pass honouring
		// it, and `drain` and `reconcile.lease` both clear it only after a bind
		// that succeeded - cleared here, unconditionally and before this test,
		// the one press that had nowhere to go was answered "moved" and then the
		// next pass put the client straight back on the line it was moved off.
		engine.persist(st, time(), true);
		return { ok: true, mac: mac, from: previous, wan: null, reason: st.lastReason };
	}

	delete device.avoid;

	// Where it started is not a move. `engine.unbind` hands the client's own line
	// straight back to the free pool, and `poolTakeAny`'s avoidance is conditional
	// on there being an alternative - with one entry left it returns the avoided
	// line - so on a pool with no spare line this answered `ok` with `from` and
	// `wan` naming the same WAN, and `bmwan` printed "moved from f0101 to f0101".
	// The same shape `pin` was just repaired for.
	//
	// Not a no-op either: the rule was torn down and rewritten, and `st.sticky` is
	// deleted above so `engine.bind` reads the client as moved and re-stamps
	// `st.assignedAt` - restarting the "assigned since" clock on every surface for
	// a client that never went anywhere.
	if (wan == previous) {
		st.assignedAt[mac] = stamped;

		engine.persist(st, time(), true);

		return {
			ok: false,
			mac: mac,
			from: previous,
			wan: previous,
			reason: sprintf('there is no other line free in this pool right now, so %s is still on %s',
				mac, previous)
		};
	}

	engine.persist(st, time(), true);
	notice(sprintf('instance %s: %s moved from %s to %s', st.instance.id, mac, previous, wan));
	return { ok: true, mac: mac, from: previous, wan: wan };
};

/** Take this client off its WAN and keep it off until somebody says otherwise. */
export function unassign(args) {
	let st = instanceFor(text(args.instance));
	if (!st)
		return { ok: false, reason: 'name which instance - this router has more than one' };

	let mac = leases.normalizeMac(args.mac);
	if (!length(mac))
		return { ok: false, reason: 'that is not a MAC address' };

	engine.unbind(st, mac);
	engine.dequeue(st, mac);
	st.held[mac] = true;

	events.record(st.instance.id, 'held', { mac: mac, ip: st.devices[mac] ? text(st.devices[mac].ip) : '', wan: '', from: '' });

	// Written out now rather than at the next periodic flush: a hold that only
	// exists in memory is a hold that a restart quietly undoes, and a restart
	// happens every time /etc/config/bm_wanbind is edited.
	st.dirty = true;
	engine.persist(st, time(), true);

	notice(sprintf('instance %s: %s held out of the pool', st.instance.id, mac));
	return { ok: true, mac: mac };
};

/** And let it back in. */
export function release(args) {
	let st = instanceFor(text(args.instance));
	if (!st)
		return { ok: false, reason: 'name which instance - this router has more than one' };

	let mac = leases.normalizeMac(args.mac);
	if (!length(mac))
		return { ok: false, reason: 'that is not a MAC address' };

	if (!st.held[mac])
		return { ok: false, reason: 'that client is not being held' };

	delete st.held[mac];

	// The queue is for clients the daemon knows about. A hold can outlive the
	// device record that came with it - a flush empties the device table and
	// keeps the holds, because a hold is the one decision no rule on the router
	// records - and queueing a MAC with no record put a row in `waiting()` with
	// no address and no host, on a page that offers Pin and Reassign against it.
	//
	// Lifting the hold still works, and is still the whole of what was asked. The
	// client is seated by the next lease event or the next pass, which is where
	// its address comes from in the first place.
	let queued = false;

	if (st.devices[mac]) {
		engine.enqueue(st, mac, time());
		queued = true;
	}

	st.dirty = true;
	engine.persist(st, time(), true);

	notice(sprintf('instance %s: %s put back in the pool', st.instance.id, mac));
	return { ok: true, mac: mac, queued: queued };
};
