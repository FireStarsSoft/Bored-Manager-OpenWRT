// What happened to an instance's clients, and when: seated, moved, released,
// held.
//
// T63, and new. The app keeps this history today by comparing two
// `assignments` replies (`openwrt/main/wanbind/events.ts:1-16`), and a diff of
// two snapshots is the weakest witness there is to a transition: it cannot say
// when a device moved or which line it came off, it misses every change that
// happened and un-happened between two polls, and the first comparison against
// an empty cache reports every client on the router as newly seated. The daemon
// is the one party that sees each transition as it happens, so this is where
// they are written down.
//
// ONE RING PER INSTANCE, TWO HUNDRED LONG. Per instance, because a router that
// reseats five hundred clients on one LAN after a reboot must not evict the
// history of every other LAN in the process. Two hundred, because the question
// this answers is "what just happened here" rather than "what happened last
// week" - and a ubus reply carrying two hundred rows of five short fields is
// nowhere near a message ceiling on any router.
//
// WRITTEN WHERE A SEAT CHANGES, WHOEVER ASKED. `bm.wanbind.engine.bind` and
// `.unbind` are the two places a client gains or loses a line - the pass, a
// lease, a pin and a remap all go through them - so `bound`, `moved` and
// `released` are recorded there, and `ctl/seats.unassign` records `held`. A
// flush records nothing: it takes every seat off at once and says so in its own
// reply and its own log line, and two hundred `released` rows saying the same
// thing would evict the history somebody opened this to read.
//
// NOT PERSISTED. The seats themselves are this process's memory, and a history
// of seats that outlived them would describe a process that no longer exists.

import { normalize as pageOf } from 'bm.model.paging';

/** How many transitions one instance's ring keeps. */
export const RING = 200;

/** The four words a transition is recorded under. */
export const KINDS = [ 'bound', 'moved', 'released', 'held' ];

/** How many rows one `list` answers with when the caller named no number. */
const LIMIT_DEFAULT = 50;

/**
 * The paging block of `packages/contract/bm.wanbind.json`'s `events`, carried
 * here because a controller cannot read the contract at run time; the two
 * copies are held to each other by `tests/unit/openwrt-paging-contract.test.ts`.
 *
 * NO `filterFields`, NO `sortKeys` - `list` answers exactly the key set it
 * answered before T64, newest first, and does not gain a `filter` or a `sort`.
 * What T64 gives it is `bm.model.paging.normalize` in place of the two
 * hand-rolled readers below, so "absent is 50", "0 is 50" and "over 200 is
 * 200" are the one rule this file shares with every other paged verb, rather
 * than a second copy of it that could drift.
 */
export const PAGE = {
	rows: 'events',
	default: LIMIT_DEFAULT,
	max: RING,
	filterFields: [],
	sortKeys: []
};

let state = {
	rings: {},
	recorded: 0,
	dropped: 0
};

function text(value) {
	return (type(value) == 'string') ? value : '';
}

/**
 * Write one transition down.
 *
 * `fields` is `{mac, ip, wan, from}`; `from` is the line a `moved` client came
 * off, and empty for the other three. An instance with no name or a word that
 * is not one of the four records nothing and answers false - a ring holding a
 * row nobody can name is a row no surface can draw.
 */
export function record(instance, kind, fields) {
	let id = text(instance);

	if (!length(id) || !(kind in KINDS))
		return false;

	let given = (type(fields) == 'object') ? fields : {};
	let ring = state.rings[id];

	if (type(ring) != 'array') {
		ring = [];
		state.rings[id] = ring;
	}

	push(ring, {
		at: time(),
		kind: kind,
		mac: text(given.mac),
		ip: text(given.ip),
		wan: text(given.wan),
		from: text(given.from)
	});

	state.recorded++;

	if (length(ring) > RING) {
		shift(ring);
		state.dropped++;
	}

	return true;
};

/**
 * One instance's history, newest first, a page at a time.
 *
 * An instance with no ring answers an empty page rather than a refusal: a
 * freshly started daemon has seated nobody yet, and "nothing has happened" is
 * the true answer about it. `total` is the ring's length, so a page of fifty out
 * of two hundred is not read as a quiet instance.
 *
 * `offset` and `limit` are read through `bm.model.paging.normalize` since T64
 * rather than by a second hand-rolled reader - absent is 50, `limit:0` is 50,
 * above 200 is 200, exactly as before - but the KEY SET this answers does not
 * change: `events` has no `filter` and no `sort` (`PAGE.filterFields` and
 * `.sortKeys` are both empty), so there is no legacy-versus-windowed split to
 * make here the way there is on `bindings`, `assignments` and `waiting`. Every
 * caller, T64 or 2.5.0, reads the same six keys.
 */
export function list(instance, opts) {
	let id = text(instance);
	let plan = pageOf(opts, PAGE);
	let offset = plan.offset;
	let limit = plan.limit;

	let ring = (type(state.rings[id]) == 'array') ? state.rings[id] : [];
	let total = length(ring);
	let rows = [];

	for (let i = total - 1 - offset; i >= 0 && length(rows) < limit; i--)
		push(rows, { ...ring[i] });

	return {
		ok: true,
		instance: id,
		events: rows,
		total: total,
		offset: offset,
		limit: limit,
		capped: (offset + length(rows)) < total
	};
};

/** An instance that is gone takes its history with it. */
export function forget(instance) {
	delete state.rings[text(instance)];
};

/** What this file has recorded, for `stats` and for a probe. */
export function stats() {
	return { instances: length(keys(state.rings)), recorded: state.recorded, dropped: state.dropped };
};

/** Back to nothing, between blocks of a probe. */
export function reset() {
	state = { rings: {}, recorded: 0, dropped: 0 };
};
