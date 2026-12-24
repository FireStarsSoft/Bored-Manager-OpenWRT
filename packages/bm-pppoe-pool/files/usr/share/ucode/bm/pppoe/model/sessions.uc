// What every member is doing, and which of them have been down too long.
//
// The row list is driven by the record, not by what netifd mentions. A pool
// of forty VLANs is forty rows whatever the router is doing: a member whose
// section is missing from /etc/config/network is a row saying `unwritten`,
// not a row that vanished - which is the difference between a table somebody
// can act on and a table that hides exactly the members that need acting on.
//
// The status machine, in order, first answer wins:
//
//   unwritten   the record names it, /etc/config/network does not
//   stopped     `option auto '0'` - somebody pressed Disable, and it stays
//               pressed across reboots and reconciles
//   up          netifd says up with an IPv4 address
//   error       netifd reports an error code (NO_PADO, PEER_AUTH_FAILED...)
//   dialing     netifd says pending
//   down        everything else
//
// Live state arrives two ways, same as bm-wanbind's lease table: netifd
// events the moment they happen, and the dump on the counter pass as the
// correction. The watchdog queue is longest-down-first and validates entries
// as they are reached, so a provider dropping a thousand sessions and
// bringing them back costs nothing at all.
//
// WHAT MOVED HERE AT T46, AND WHAT DID NOT. This is `pppoe/sessions.uc` split
// by behaviour, the same seam T45 cut through `pppoe/config.uc`: everything
// below takes plain values and returns plain values, and reads no clock of
// its own - `now` always arrives as an argument, exactly as `model/record.uc`
// takes it. The logging - `err()` on a new ghost, `debug()` once a pass,
// `notice()` on a redial - stays behind in `pppoe/sessions.uc`, which becomes
// a thin shim over this file and retires at T51 when `pppoe/ctl` lands.
//
// WHY THE INDEXES EXIST. Before this file, a page was a walk of every member
// asking `statusOf` and testing the answer, and `tally` was the same walk
// again for the summary line. At forty members that costs nothing; at five
// thousand it is a full member walk AND a full `statusOf` call per member, on
// every single pass and every single page a UI asks for - the two things
// this daemon does the most of, both paying for the whole pool every time.
// `vlans`, `order` and `index` make `owns()` a lookup; `status`/`byStatus`/
// `counts` make `tally()` O(1) and a filtered `rows()` O(page), moved only
// when a section's status actually changes rather than recomputed from
// nothing on every read.
//
// A FILTERED PAGE IS WALKED OFF THE STATUS SETS, not off the record, and
// that has a visible consequence worth naming rather than leaving for a
// reader to find and mistake for a bug: `up`, `down` and `attention` read in
// member order right up until the first session changes status, and from
// then on that section sits at the END of its new set - because ucode
// objects preserve insertion order and a status change is a delete-and-
// re-add, never a move-in-place. `all` never does this; it is read straight
// off `order`, which stays member order for the life of the table.
//
// `COMPLETE: FALSE` YIELDS NO REDIAL CANDIDATE, ON PURPOSE [F16]. `dueForRedial`
// answers out of `waiting`, and `waiting` is only ever as trustworthy as the
// reads that have fed it - a table that has not yet been read whole (no dump
// has landed yet, no audit sweep has finished) cannot tell "genuinely nothing
// is down" from "nothing has been looked at yet". Redialling on the second
// reading is redialling sessions that were never actually observed down,
// which on a pool netifd has not answered for yet is every session there is.
// The controller that sets `complete` (T48's `pppoe/ctl`) owns saying when a
// table has been read whole; this file only ever asks the flag, and refuses
// to answer `dueForRedial` at all until it is true.

import { macFor, memberDeviceFor, netdevFor, sectionFor, tableFor, vlanOfSection } from 'bm.model.pool_naming';

/**
 * The status machine. One spelling, quoted by rows and by the summary.
 *
 * Reads `written`/`sessions` live, never the `status` cache below - it is
 * what fills that cache, and a version that read its own answer back would
 * never see a transition happen.
 */
export function statusOf(st, section) {
	let written = st.written[section];
	if (!written)
		return 'unwritten';

	if (!written.auto)
		return 'stopped';

	let session = st.sessions[section];
	if (!session)
		return 'down';

	if (session.up && session.ipv4)
		return 'up';

	if (length(session.errorCode || ''))
		return 'error';

	if (session.pending)
		return 'dialing';

	return 'down';
};

/**
 * Rebuild `vlans`, `order` and `index` from the record's member list - the
 * shape every other index in this file is built on top of. `vlans` is keyed
 * by the integer VLAN so `owns()` can test membership with a plain lookup
 * rather than a walk.
 */
function indexMembers(st) {
	st.vlans = {};
	st.order = [];
	st.index = {};

	for (let member in st.pool.members) {
		let section = sectionFor(st.pool.prefix, member.vlan);

		st.vlans[member.vlan] = true;
		st.index[section] = length(st.order);
		push(st.order, section);
	}
};

/**
 * Move one section to the status its live state now says, if that is
 * different from what it was. The set it leaves loses one from its count,
 * the set it enters gains one - and because ucode objects keep insertion
 * order, a section that changes status is deleted and re-added, landing at
 * the END of its new set rather than wherever it would sort by member order.
 * See the header for why that is named here rather than left for a reader to
 * find and mistake for a bug.
 *
 * A section that is not a member of this pool is never indexed.
 */
function reindexSection(st, section) {
	if (!exists(st.index, section))
		return;

	let status = statusOf(st, section);
	let previous = st.status[section];

	if (previous == status)
		return;

	if (previous) {
		delete st.byStatus[previous][section];
		st.counts[previous] = st.counts[previous] - 1;
	}

	st.byStatus[status][section] = true;
	st.counts[status] = st.counts[status] + 1;
	st.status[section] = status;
};

/**
 * Rebuild the whole status index, walking `order` in member order so a page
 * that has never seen a transition reads in that same order. Used by
 * `create`, `adopt` and `observeWritten` - the three moments a table's
 * status can change for more than one section at once.
 */
function reindexAll(st) {
	st.status = {};
	st.byStatus = { up: {}, dialing: {}, down: {}, error: {}, stopped: {}, unwritten: {} };
	st.counts = { up: 0, dialing: 0, down: 0, error: 0, stopped: 0, unwritten: 0 };

	for (let section in st.order)
		reindexSection(st, section);

	st.cost.reindexes = st.cost.reindexes + 1;
};

/**
 * Everything known about one pool's members, fresh: every member seeded into
 * the indexes and given the status `statusOf` answers with no written state
 * and no session yet - `unwritten`, every time.
 */
export function create(one) {
	let st = {
		pool: one,

		// section name -> live state as netifd last told it
		sessions: {},
		// section name -> { auto } for sections present in /etc/config/network
		written: {},
		ghosts: [],
		carrierMac: '',
		events: 0,
		redials: 0,
		lastPassAt: 0,
		lastPassMs: 0,

		// indexes, rebuilt only when the record changes
		vlans: {},        // vlan -> true, so owns() is a lookup and not a walk
		order: [],        // member section names, in member-list order
		index: {},        // section name -> its position in `order`

		// the status index, moved on every transition
		status: {},       // section -> the status machine's answer, cached
		byStatus: { up: {}, dialing: {}, down: {}, error: {}, stopped: {}, unwritten: {} },
		counts: { up: 0, dialing: 0, down: 0, error: 0, stopped: 0, unwritten: 0 },

		// who is waiting for the watchdog: section -> downSince
		waiting: {},
		waitingCount: 0,

		// how completely this table has been read [F16]
		complete: false,
		auditing: null,   // {done, total} while a sweep runs, else null
		blind: null,      // what the controller last saw of netifd's silence

		// what a page actually cost, so a probe can assert it with a counter
		cost: { rowVisits: 0, reindexes: 0 }
	};

	indexMembers(st);
	reindexAll(st);

	return st;
};

/**
 * Take a fresh record onto an existing table - `load()`'s own move, kept
 * live state and all. `sessions`, `waiting`, `events`, `redials` and
 * `complete` survive; `vlans`/`order`/`index` are rebuilt from `one.members`
 * and every section's status is worked out again from there.
 *
 * A section that is no longer a member drops out of `status`/`byStatus`/
 * `counts` for free - it is simply absent from the rebuilt `order` - and is
 * taken off the watchdog queue explicitly, since `waiting` is live state
 * that nothing above rebuilds. It is left in `st.sessions` untouched, exactly
 * as today's `load()` leaves it: the last thing known about a session that
 * stopped being a member is not this file's to discard.
 */
export function adopt(st, one) {
	st.pool = one;

	indexMembers(st);
	reindexAll(st);

	// Collected first and deleted after: deleting from `waiting` while
	// walking it is asking the iterator to keep its place in a list being
	// edited under it - the same hazard `model/record.uc`'s `staleMembers`
	// comment names for a uci foreach, and it is exactly as real here.
	let stale = [];
	for (let section in st.waiting) {
		if (!exists(st.index, section))
			push(stale, section);
	}

	for (let section in stale) {
		delete st.waiting[section];
		st.waitingCount = st.waitingCount - 1;
	}
};

/** Whether this interface name is one of this pool's members - a lookup,
 * not the walk of every member this answered with before the indexes. */
export function owns(st, name) {
	let vlan = vlanOfSection(st.pool.prefix, name);
	if (vlan === null)
		return false;

	return st.vlans[vlan] === true;
};

function markDown(st, section, now) {
	let session = st.sessions[section];

	// Already down and already queued: nothing to do. Re-queueing on every
	// event would let a flapping session fill the queue on its own.
	if (session.downSince)
		return;

	session.downSince = now;
	st.waiting[section] = now;
	st.waitingCount = st.waitingCount + 1;
};

/** Drop a section from the watchdog queue - it came back up, so nothing is
 * waiting on it any more. */
function clearWaiting(st, section) {
	if (exists(st.waiting, section)) {
		delete st.waiting[section];
		st.waitingCount = st.waitingCount - 1;
	}
};

/** Fold one dumped interface's state into the table. */
export function observe(st, entry, now) {
	if (!owns(st, entry.name))
		return false;

	let session = st.sessions[entry.name];
	if (!session) {
		session = { section: entry.name, up: false, pending: false, since: 0, downSince: 0, redials: 0 };
		st.sessions[entry.name] = session;
	}

	session.pending = entry.pending === true;
	session.errorCode = entry.errorCode;
	session.ipv4 = entry.ipv4;
	session.table = entry.table;
	session.autostart = entry.autostart !== false;

	if (entry.up === true) {
		if (!session.up)
			session.since = now - (type(entry.uptime) == 'int' ? entry.uptime : 0);
		session.up = true;
		session.downSince = 0;
		clearWaiting(st, entry.name);
		reindexSection(st, entry.name);
		return true;
	}

	session.up = false;

	// A session that is dialling is not down, and one somebody disabled is
	// not either - the watchdog redialling a stopped session would be undoing
	// the one per-member state a person can set.
	if (!session.pending && session.autostart)
		markDown(st, entry.name, now);

	reindexSection(st, entry.name);

	return true;
};

/**
 * One netifd event. Only the fact and the name are taken from it; everything
 * else is left to the next dump - `ifup` carries no address yet in some
 * protocols and `ifdown` carries nothing at all.
 */
export function event(st, action, name, now) {
	if (!owns(st, name))
		return false;

	st.events = st.events + 1;

	let session = st.sessions[name];
	if (!session) {
		session = { section: name, up: false, pending: false, since: 0, downSince: 0, redials: 0 };
		st.sessions[name] = session;
	}

	if (action == 'ifup') {
		session.up = true;
		session.pending = false;
		session.since = now;
		session.downSince = 0;
		clearWaiting(st, name);
		reindexSection(st, name);
		return true;
	}

	if (action == 'ifdown') {
		session.up = false;
		session.pending = false;
		if (session.autostart !== false)
			markDown(st, name, now);
		reindexSection(st, name);
		return true;
	}

	// `ifupdate` and anything else: the dump will say. Nothing that decides a
	// status changed, so this is a no-op once it reaches reindexSection.
	reindexSection(st, name);

	return true;
};

/**
 * Take the freshly read `{ written, ghosts }` from sections.stateOf().
 *
 * Answers the ghost names that are NEW - present in `state.ghosts`, absent
 * from `st.ghosts`. A model reads no clock and writes no log line, so it
 * cannot decide "log this once per appearance" on its own; it can only say
 * which names are new since last time, and the caller in `pppoe/sessions.uc`
 * is the one that still logs them, with today's sentence unchanged.
 */
export function observeWritten(st, state) {
	let added = [];

	for (let name in state.ghosts) {
		if (!(name in st.ghosts))
			push(added, name);
	}

	st.written = state.written;
	st.ghosts = state.ghosts;

	reindexAll(st);

	return added;
};

/**
 * The members to redial now, at most `limit` of them, longest down first,
 * ties broken by member position so a batch is reproducible rather than
 * whatever order two equal timestamps happened to land in.
 *
 * Read off `waiting` rather than off every session: the set is already
 * exactly the sections with a `downSince`, kept in step by `markDown`,
 * `clearWaiting` and `redialled`, so the candidates this walks are bounded by
 * how many members are actually down, never by how many the pool has.
 */
export function dueForRedial(st, after, limit, now) {
	if (after <= 0)
		return [];

	// A table that has not been read whole answers no candidate at all - see
	// the header's [F16] section. `complete` is the controller's to set;
	// this only ever asks it.
	if (!st.complete)
		return [];

	let due = [];

	for (let section in st.waiting) {
		let session = st.sessions[section];

		if (!session || !session.downSince || session.autostart === false)
			continue;

		// A section no longer written is not netifd's to redial.
		if (!exists(st.written, section))
			continue;

		if (now - session.downSince < after)
			continue;

		push(due, { section: section, since: session.downSince, at: st.index[section] });
	}

	// Longest down first, ties broken by member position so the batch this
	// pass produces does not depend on hash or insertion order.
	sort(due, (a, b) => (a.since != b.since) ? (a.since - b.since) : (a.at - b.at));

	let out = [];

	for (let one in due) {
		if (length(out) >= limit)
			break;

		push(out, one.section);
	}

	return out;
};

/** How many members are down and waiting to be redialled - `waitingCount` is
 * kept exactly in step with `waiting` by every function that touches either,
 * so this answers without a walk. */
export function queueDepth(st) {
	return st.waitingCount;
};

/**
 * Put a redialled session back at the end of the queue, so one that does not
 * come back is tried again one `redial_after` later rather than every pass.
 */
export function redialled(st, section, now) {
	let session = st.sessions[section];
	if (!session)
		return;

	st.redials = st.redials + 1;
	session.redials = (session.redials ? session.redials : 0) + 1;
	// Back of the queue, which with no queue array is simply "down as of now":
	// one that does not come back is tried again one `redial_after` later
	// rather than on every pass.
	session.downSince = now;

	if (!exists(st.waiting, section))
		st.waitingCount = st.waitingCount + 1;

	st.waiting[section] = now;

	reindexSection(st, section);
};

/** Status counts for one pool, every member counted exactly once - O(1),
 * read off the index rather than walked. */
export function tally(st) {
	return {
		members: length(st.pool.members),
		up: st.counts.up,
		dialing: st.counts.dialing,
		down: st.counts.down,
		error: st.counts.error,
		stopped: st.counts.stopped,
		unwritten: st.counts.unwritten
	};
};

/**
 * How many rows a scope has, without building any of them - O(1), off the
 * same counts `tally` reads. `all` -> every member; `up` -> `counts.up`;
 * `down` -> everything that is not up; `attention` -> error and unwritten,
 * the same two words `rows()` special-cases. An unknown scope is `all`,
 * matching today's row filter, which only ever recognised those three words
 * itself.
 */
export function matching(st, scope) {
	if (scope == 'up')
		return st.counts.up;

	if (scope == 'down')
		return length(st.order) - st.counts.up;

	if (scope == 'attention')
		return st.counts.error + st.counts.unwritten;

	return length(st.order);
};

/** One row, or nothing when `section` has no member index - the one place a
 * stale status set would show, since every entry in `order` always has one
 * by construction. */
function pushRow(out, st, section, rates, now) {
	if (!exists(st.index, section))
		return;

	let one = st.pool;
	let member = one.members[st.index[section]];
	let session = st.sessions[section];
	let written = st.written[section];
	let rate = rates && exists(rates, section) ? rates[section] : null;

	push(out, {
		pool: one.id,
		section: section,
		vlan: member.vlan,
		device: memberDeviceFor(one, member.vlan),
		username: one.mode == 'single' ? member.username : one.username,
		mac: (one.macMode == 'auto' && member.vlan >= 1 && length(st.carrierMac))
			? macFor(st.carrierMac, one.id, member.vlan)
			: '',
		status: st.status[section],
		autostart: written ? written.auto : true,
		uptime: (session && session.up) ? (now - session.since) : 0,
		ip: (session && session.ipv4) ? session.ipv4.addr : '',
		table: tableFor(one.tableBase, member.vlan),
		errorCode: session ? (session.errorCode || '') : '',
		rxBps: rate ? rate.rxBps : 0,
		txBps: rate ? rate.txBps : 0,
		redials: (session && session.redials) ? session.redials : 0
	});
};

/**
 * The page a caller asked for, sections resolved via `pushRow`.
 *
 * `all` - and anything this function does not recognise, including an empty
 * scope - is read directly off `st.order`: `offset` there is a plain array
 * index, so the walk costs exactly the page and never the pool. `up`,
 * `down` and `attention` are read off the status sets instead, which are
 * objects rather than arrays, so `offset` there costs one visit per entry
 * skipped - still bounded by how many rows are in that status, never by the
 * size of the pool.
 */
export function rows(st, scope, offset, limit, rates, now) {
	let out = [];

	if (limit <= 0)
		return out;

	let from = (offset > 0) ? offset : 0;

	if (scope != 'up' && scope != 'attention' && scope != 'down') {
		let order = st.order;

		for (let i = from; i < length(order) && length(out) < limit; i++) {
			st.cost.rowVisits = st.cost.rowVisits + 1;
			pushRow(out, st, order[i], rates, now);
		}

		return out;
	}

	let sets;

	if (scope == 'up') {
		sets = [ st.byStatus.up ];
	}
	else if (scope == 'attention') {
		// Today's filter is `status in ['error', 'unwritten']` walked over the
		// member list, which is neither this order nor its reverse - error
		// first is this file's own choice, said here so it is never read as a
		// match for the old one.
		sets = [ st.byStatus.error, st.byStatus.unwritten ];
	}
	else {
		sets = [ st.byStatus.dialing, st.byStatus.down, st.byStatus.error, st.byStatus.stopped, st.byStatus.unwritten ];
	}

	let skipped = 0;

	for (let set in sets) {
		for (let section in set) {
			// The full-page test comes BEFORE the counter, so that a visit
			// means the same thing on this road as on the array road above:
			// a full page costs `offset + limit` visits and not one more.
			// Counting the entry that merely discovers the page is full would
			// make the two roads disagree by one, and a cost assertion that
			// has to know which road it is on is not much of an assertion.
			if (length(out) >= limit)
				return out;

			st.cost.rowVisits = st.cost.rowVisits + 1;

			if (skipped < from) {
				skipped++;
				continue;
			}

			pushRow(out, st, section, rates, now);
		}
	}

	return out;
};

/** Today's `trace()` sentence, as a string - logging no longer happens here,
 * so the caller decides whether and how loudly to say it. */
export function traceLine(st) {
	let counts = tally(st);
	return sprintf('pool %s: %d up, %d dialing, %d down, %d error, %d stopped, %d unwritten',
		st.pool.id, counts.up, counts.dialing, counts.down, counts.error, counts.stopped, counts.unwritten);
};

/** Today's `announce()` sentence, as a string, or null when `names` is
 * empty - the caller decides whether to log it. */
export function announceLine(st, names) {
	if (!length(names))
		return null;

	return sprintf('pool %s: redialling %d session(s) that have been down too long, starting with %s',
		st.pool.id, length(names), names[0]);
};

/** The kernel device a member's counters appear under. */
export function counterDevice(one, vlan) {
	return netdevFor(one.prefix, vlan);
};

/**
 * Whether this table has been read whole - one `dump` that answered for
 * every member, or one audit sweep that finished with nothing dark left in
 * it. Owned by the controller (T48's `pppoe/ctl`); this file only carries
 * the flag and refuses to answer `dueForRedial` while it is false [F16].
 * `setComplete(st, false)` is how the controller says a table has gone dark
 * again, and has to work exactly as well as setting it true.
 */
export function setComplete(st, yes) {
	st.complete = (yes === true);
};

/** `{done, total}` while a sweep is under way, or null once the table is
 * complete or nothing is sweeping - the controller's own progress, carried
 * here on the same terms `iface_store.uc`'s `snapshot()` carries its. */
export function setAuditing(st, progress) {
	st.auditing = progress ? progress : null;
};

/** What the controller last saw of netifd's silence, or null while it is
 * answering. Carried, not interpreted - the shape a caller finds here is
 * whatever T48's controller puts there. */
export function setBlind(st, blind) {
	st.blind = blind ? blind : null;
};

/**
 * The read, as a caller has to see it. `read` is the §6a envelope's word for
 * `complete` and is spelled out here too rather than left to the caller, so
 * that every door answers with the same word - the same sentence
 * `iface_store.uc`'s `snapshot()` says about its own store.
 */
export function readState(st) {
	return { read: st.complete, complete: st.complete, auditing: st.auditing, blind: st.blind };
};
