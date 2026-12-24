// The four questions this daemon answers about itself, and the one verb that
// re-reads the disk without a restart.
//
// `info` (what the pools are and how they are doing), `stats` (what this
// process has done), `sessions` (a page of rows) and `reconcile` (one counter
// pass, run now) - plus `reload`, which T51's init script calls instead of
// restarting the daemon when `/etc/config/bm_pppoe` changes. None of them
// writes a pool record, and none of them arms a guard: §5.2's arming list is
// closed and these are not on it.
//
// NOTHING HERE HOLDS A SESSION TABLE. Every table is `bm.pppoe.ctl.live`'s,
// read through the accessors T48 left at the bottom of that file, and every
// row is built by `bm.pppoe.model.sessions`. What this file owns is the
// ENVELOPE - which rows, in what window, with what said about how much of the
// router has actually been read.
//
// A PAGE COSTS THE PAGE, WHICH IS THE POINT T46 BUILT AND NOTHING CALLED.
// `pppoe/service.uc` built every matching row of every pool and then sliced
// five hundred out of the middle: row 4900 of a five-thousand-member pool cost
// 5000 row builds, every five seconds, inside one ubus call. The model has
// taken an `offset` since T46 and counts a scope's size off the status index in
// O(1) (`model/sessions.uc matching()`), so this file asks each pool only for
// the slice of the window that falls inside it, and asks for the total without
// building a row at all. Two pools of five hundred still answer a thousand;
// they just do not build a thousand rows to hand back five hundred.
//
// AND `total` IS NOW COUNTED RATHER THAN MEASURED, so the two have to agree.
// `matching(st, scope)` reads the per-status counters and `rows(st, scope, …)`
// walks the per-status sets; if those two ever disagree a page comes back short
// while `truncated` says there is more. `packages/ci/probes/pppoe/ctl_sessions.uc`
// asserts the agreement directly - every offset of every scope, walked to the
// end, against the `total` the same call reported.
//
// THE ORDER A FILTERED PAGE COMES BACK IN (O99, D219). `all` - and every scope
// this file does not recognise - is read straight off `st.order`, which is
// member order, and always was. `up`, `down` and `attention` are read off the
// status sets, which are objects: ucode keeps insertion order, a status change
// is a delete-then-add, so the member that changed most recently sits at the
// end of its new set. The page is therefore sorted by member index before it
// is returned - O99's own recommendation, and what it buys and does not buy is
// written at `windowOf` below.

import { procSelfStatus } from 'bm.api.fs';
import { intOr, text } from 'bm.lib.uci_values';
import { matchText as match } from 'bm.lib.pattern';
import * as ceilings from 'bm.model.ceilings';
import { normalize as pageOf, guard as pageGuard, window as pageWindow } from 'bm.model.paging';

import { toSpec } from 'bm.pppoe.model.record';
import * as records from 'bm.pppoe.ctl.records';
import * as live from 'bm.pppoe.ctl.live';
import * as pools from 'bm.pppoe.ctl.pools';
import * as settings from 'bm.pppoe.ctl.settings';
import * as model from 'bm.pppoe.model.sessions';

/** The package release, and the ubus contract version, which move apart: see
 * `pppoe/service.uc`, which re-exports both for `pppoed.uc`'s banner. They live
 * here because `info` is the only thing that answers them. */
export const RELEASE = '3.0.0';

/**
 * 4 since 2.4.0: `sessions` pages and says how many rows there are, `action`
 * takes a pool by name, `info` and `sessions` say whether netifd is answering,
 * and `pool_check` says what the router can do. Every reader treats an absent
 * key as the behaviour it had before, so an older module against this daemon
 * sees what it saw. 5 is unchanged by T48 and by T49: `read`/`complete`/
 * `auditing` and `settings_set`'s `guard` are REPLY keys, and a reply key a
 * reader does not know is a reply key it ignores - only a new ARGUMENT moves
 * this number, which is T50's `limit`/`filter`/`sort`/`guard`.
 */
export const API_VERSION = 6;

/** When this process started answering. */
const STARTED = time();

// The most rows one `sessions` call returns and the most members one pool
// holds - the same number, so a whole pool always fits in one reply, and now
// the same CONSTANT. `model/ceilings.uc:12` names `pppoe/service.uc:61` as one
// of the three places `500` was written out; T36 collapsed the other two and
// left this one, because the file it was in was about to be taken apart.
const ROW_LIMIT = ceilings.MEMBER_MAX;

// The three scopes that are read off the status sets rather than off the
// member order, which is the whole of what O99 is about.
const FILTERED = [ 'up', 'down', 'attention' ];

/**
 * The paging block of `packages/contract/bm.pppoe.json`'s `sessions`, carried
 * here because a controller cannot read the contract at run time.
 *
 * THE TWO COPIES ARE CHECKED AGAINST EACH OTHER. A `sortKeys` list that drifted
 * from the contract's would sort nothing and echo `sort:''` back, and a
 * `filterFields` naming a key no row carries would answer ZERO rows for every
 * filter - both in silence, because `paging.normalize` ignores an unlisted sort
 * key by design and `paging.matches` reads `row[field]` off whatever is there.
 * `tests/unit/openwrt-paging-contract.test.ts` reads this literal and the
 * contract's and refuses a disagreement; T42's `agent/ctl/metrics.uc:712` is
 * the note that says the same pair was already found wrong once by hand.
 *
 * Every name below is a key `bm/pppoe/model/sessions.uc pushRow` really writes.
 */
export const PAGE = {
	rows: 'sessions',
	default: ROW_LIMIT,
	max: ROW_LIMIT,
	filterFields: [ 'section', 'pool', 'device', 'status', 'ip', 'errorCode' ],
	sortKeys: [ 'section', 'pool', 'vlan', 'status', 'uptime', 'ip' ]
};

// How many calls this process has answered. The only piece of state in this
// file, and it belongs to the published object rather than to the router -
// `pppoe/service.uc`'s method wrapper bumps it, and `pppoe/view/ubus.uc` will.
let state = { served: 0 };

function rssKb() {
	let status = procSelfStatus();

	if (type(status) != 'string')
		return -1;

	let found = match(status, /VmRSS:[ \t]+([0-9]+)/);

	return found ? int(found[1]) : -1;
};

/** One more call answered, counted where `stats` can read it. */
export function served() {
	state.served = state.served + 1;

	return state.served;
};

// ---------------------------------------------------------------------------
// The rows.

/**
 * One pool's contribution to the window, in member order.
 *
 * WHAT SORTING THE PAGE BUYS, AND WHAT IT DOES NOT. Every row a reader is
 * looking at is in member order, which is what a table of sessions is for; that
 * is the whole of O99's recommendation and it costs one sort of at most five
 * hundred rows. What it does not buy is a member-ordered PARTITION: page two of
 * a filtered scope is the next slice of the status-set walk, sorted, not "the
 * next five hundred members that match". A surface that needs the partition
 * itself ordered has to walk `st.order` and test membership, which is O(pool)
 * per page - the cost O99 declined to pay for an order nobody has asked for.
 * Said here rather than left for a reader to discover from a page boundary.
 */
function windowOf(st, scope, skip, want, rates, now) {
	let page = model.rows(st, scope, skip, want, rates, now);

	if (!(scope in FILTERED))
		return page;

	return sort(page, (a, b) => st.index[a.section] - st.index[b.section]);
};

/**
 * Every matching row of every pool, built.
 *
 * The expensive road, and the only one that can answer a `filter` or a `sort`:
 * both need the rows to exist before they can be applied to them. Nothing calls
 * this unless a caller sent one of the two.
 */
function everyRow(id, scope, rates, now) {
	let all = [];

	for (let st in live.tables()) {
		if (length(id) && st.pool.id != id)
			continue;

		for (let row in windowOf(st, scope, 0, ROW_LIMIT, rates, now))
			push(all, row);
	}

	return all;
};

/**
 * A page of session rows.
 *
 * `{ id, scope, offset }` is 2.5.0's request and still answers 2.5.0's reply;
 * `limit`, `filter` and `sort` arrive at T50 and are what `paging.normalize`
 * reads. A request carrying NO `limit` key took the legacy road until 3.0.0 -
 * `PAGE.legacy` was the member ceiling and `windowed` was false, so it got the
 * cap it always got and was never refused for size. The cut-over took the key
 * away; `default`/`max` are the same `ROW_LIMIT`, so the rows a caller sees do
 * not move, and what changes is that the reply is now weighed like any other
 * window.
 *
 * THE CHEAP ROAD AND THE EXPENSIVE ONE ARE DIFFERENT ROADS, ON PURPOSE (D251).
 * Asking each pool for its slice of the window costs the page; filtering or
 * sorting cannot be done to rows that have not been built, so those two build
 * every matching row and cost the pool. Which road ran is visible in
 * `st.cost.rowVisits`, and `packages/ci/probes/pppoe/ctl_sessions.uc` asserts
 * both - the day the cheap call starts taking the expensive road, a counter
 * moves and a named assertion goes red.
 */
export function rows(args) {
	let id = text(args.id);
	let scope = text(args.scope);
	let now = time();
	let rates = live.rates();
	let page = pageOf(args, PAGE);
	let offset = (page.offset > 0) ? page.offset : 0;
	let want = (page.limit > 0) ? page.limit : ROW_LIMIT;
	let read = live.readState();

	// ---------------------------------------------------------- the expensive road
	if (length(page.filter) || length(page.sortKey)) {
		let windowed = pageWindow(everyRow(id, scope, rates.devices, now), page, PAGE.filterFields);
		let reply = {
			sessions: windowed.rows,
			limit: want,
			offset: offset,
			total: windowed.total,
			filtered: windowed.filtered,
			sort: page.sort,
			capped: windowed.capped,
			truncated: windowed.truncated,
			blind: read.blind,
			read: read.read,
			complete: read.complete,
			auditing: read.auditing,
			...(length(read.reason) ? { reason: read.reason } : {})
		};

		// 512 KB, and only on a WINDOWED reply - the legacy road below is passed
		// through whatever it weighs, which is what keeps a 2.5.0 caller working.
		let refused = pageGuard(reply, { windowed: page.windowed, rows: PAGE.rows });

		return (refused !== null) ? refused : reply;
	}

	// ------------------------------------------------------------- the cheap road
	//
	// T49's, unchanged: each pool is asked how many rows it has (O(1), off the
	// status index) and only for the slice of the window that falls inside it.
	let out = [];
	let total = 0;

	for (let st in live.tables()) {
		if (length(id) && st.pool.id != id)
			continue;

		// Where this pool starts in the whole answer, and how many rows it has
		// - counted off the index, never by building one.
		let start = total;
		let have = model.matching(st, scope);

		total = total + have;

		// The walk continues even once the page is full: `total` is what tells
		// a reader there is more, and stopping here would answer a full page
		// and call it the whole router. This is a per-pool O(1) step.
		if (length(out) >= want)
			continue;

		let skip = (offset > start) ? (offset - start) : 0;

		if (skip >= have)
			continue;

		for (let row in windowOf(st, scope, skip, want - length(out), rates.devices, now))
			push(out, row);
	}

	let reply = {
		sessions: out,
		limit: want,
		offset: offset,
		total: total,

		// Nothing was filtered out, so the two numbers are the same one - said
		// rather than omitted, because a surface drawing "12 of 3,000" cannot
		// tell an absent key from a zero.
		filtered: total,
		sort: page.sort,
		capped: ((offset + length(out)) < total),
		truncated: ((offset + length(out)) < total),

		// Whether the rows are what netifd last said or what the daemon last
		// saw. A page drawing them as live while the dump has been silent for
		// two minutes is describing a router it cannot see.
		blind: read.blind,

		// And whether they are the whole of what this router has, or the part
		// of it that has been read [F16] - the same two keys `info` carries,
		// because a page that pages through sessions needs the answer more than
		// one that draws a summary does.
		read: read.read,
		complete: read.complete,
		auditing: read.auditing,
		...(length(read.reason) ? { reason: read.reason } : {})
	};

	let refused = pageGuard(reply, { windowed: page.windowed, rows: PAGE.rows });

	return (refused !== null) ? refused : reply;
};

// ---------------------------------------------------------------------------
// The summaries.

/**
 * `bm.pppoe info`: what every pool is and how it is doing, one row per pool
 * off `live.tables()` plus the legacy pools `ctl/legacy.uc` can still remove.
 * `members: false` drops each row's member list - eighty bytes a session, so
 * twenty pools of five hundred is most of a ubus reply's megabyte on their
 * own - everything else in a row is a count, not a list, so it costs nothing
 * to always send.
 */
export function info(members) {
	// The member lists are eighty bytes a session, so twenty pools of five
	// hundred is most of the megabyte a ubus reply has. A caller that only wants
	// the counts asks for none: `members: false`. Absent means yes, because that
	// is what every caller written before this key did.
	let withMembers = (members !== false);
	let out = [];
	let rates = live.rates();

	for (let st in live.tables()) {
		let one = toSpec(st.pool);
		let counts = model.tally(st);

		one.members = counts.members;
		one.up = counts.up;
		one.dialing = counts.dialing;
		one.down = counts.down;
		one.error = counts.error;
		one.stopped = counts.stopped;
		one.unwritten = counts.unwritten;
		one.createdAt = st.pool.created;

		if (!withMembers)
			delete one.memberList;

		one.rate = rates.pools[st.pool.id]
			? rates.pools[st.pool.id]
			: { rxBps: 0, txBps: 0 };

		push(out, one);
	}

	let old = [];
	for (let one in records.legacyPools()) {
		push(old, {
			id: one.id,
			prefix: one.prefix,
			carrier: one.carrier,
			seqFrom: one.seqFrom,
			seqTo: one.seqTo,
			count: one.count,
			tableBase: one.tableBase
		});
	}

	let read = live.readState();

	return {
		name: 'bm-pppoe-pool',
		release: RELEASE,
		apiVersion: API_VERSION,

		// What this router can carry, as far as this daemon can tell. On `info`
		// as well as on `pool_check` because a page draws the warning before
		// anybody presses Check.
		router: pools.routerFacts(),
		blind: read.blind,

		// Whether the counts above are a whole reading of the router or the
		// part of it the audit has reached [F16]. A page that draws "412 up" off
		// a table one sweep into a five-thousand-session router is describing
		// something nobody has looked at; `auditing` is how far it has got.
		read: read.read,
		complete: read.complete,
		auditing: read.auditing,
		...(length(read.reason) ? { reason: read.reason } : {}),

		settings: settings.get(),
		started: STARTED,
		uptime: time() - STARTED,
		pools: out,
		legacy: old
	};
};

/**
 * `bm.pppoe stats`: what this PROCESS has done, as against `info()`'s "what
 * the router has" - memory, uptime, requests served, and `live.stats()`'s own
 * counters for the audit/dump pass: ticks, redials, events handled, how long
 * the last pass took, and how the tables are being read (`source`, `folds`,
 * `sweeps`, `refused` and `blind`, each explained where it is returned below).
 */
export function stats() {
	let held = live.stats();

	return {
		rssKb: rssKb(),
		uptime: time() - STARTED,
		served: state.served,
		ticks: held.ticks,
		eventsHandled: held.eventsHandled,
		redials: held.redials,
		sessions: held.sessions,

		// How many members are down and waiting to be redialled. It used to be
		// the number of sessions this daemon knows about, which on a healthy
		// router with five hundred sessions read as five hundred waiting.
		queueDepth: held.queueDepth,

		// Where the last pass spent its time, and how much of the router it had
		// to look at. A pass that takes longer than the counter interval is a
		// router whose passes overlap.
		pass: held.pass,
		passTotals: held.passTotals,
		lastPassMs: held.lastPassMs,
		indexSize: held.indexSize,
		indexBuilds: held.indexBuilds,

		// How the tables are being read, and what has happened to the reading:
		// `source` is `dump`, `audit` or `none`, `folds` counts interface
		// readings folded in, `sweeps` whole passes of the audit, `refused`
		// dumps declined for being over the ceiling and `blind` dumps netifd
		// did not answer at all. A router above `DUMP_MAX` shows `refused`
		// climbing and `dumps` standing still, which is the shape §2.2's H3 row
		// asks anybody measuring this to look for.
		live: {
			source: held.source,
			complete: held.complete,
			detached: held.detached,
			subscribed: held.subscribed,
			kernel: held.kernel,
			folds: held.folds,
			fills: held.fills,
			sweeps: held.sweeps,
			refused: held.refused,
			blind: held.blind,
			dark: held.dark,
			missing: held.missing,
			queued: held.queued,
			priorityReads: held.priorityReads,
			kernelEvents: held.kernelEvents,
			dumpAudits: held.dumpAudits,
			rejoin: held.rejoin
		}
	};
};

// ---------------------------------------------------------------------------
// The two verbs that are not questions, and still write no pool record.

/** `reconcile`: one counter pass, run now instead of at the next tick. */
export function pass() {
	live.pass();

	return { ok: true, pools: length(live.tables()) };
};

/**
 * `reload`: re-read `/etc/config/bm_pppoe` and apply it, without a restart.
 *
 * NOT PUBLISHED YET. T50 declares it in the contract at `apiVersion 6` and
 * binds it, and T51's `reload_service()` calls it instead of restarting the
 * daemon - which is what lets `procd_set_param file` go, and with it a restart
 * that drops every session table on this router because somebody edited a
 * setting. Written here at T49 because this is the file that owns the verb;
 * publishing it before the contract declares it would be a method no reader can
 * discover.
 *
 * Records first, settings second: `applySettings` may start the loops, and
 * `start()` runs a pass over the tables `load()` has just rebuilt.
 */
export function reload() {
	live.load();

	let main = live.applySettings();

	return { ok: true, pools: length(live.tables()), enabled: main.enabled === true };
};
