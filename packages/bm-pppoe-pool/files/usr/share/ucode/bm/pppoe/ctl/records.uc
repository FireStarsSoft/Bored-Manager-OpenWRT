// The pool record in `/etc/config/bm_pppoe`: reading it, writing it, removing
// it. The cursor half of what `bm.pppoe.model.record` decides.
//
// A RECORD IS THE ONLY THING THAT KNOWS THE NAMES. Every other write this
// daemon makes - network sections, firewall zones, the memberships - is
// derived from a record, so the record is written BEFORE them and removed
// AFTER them. A create interrupted anywhere leaves a record that covers
// everything written, which is what makes `pool_delete` able to clean up; the
// reverse order leaves sections nothing knows the name of. `ctl/pools.uc` is
// where that order is spelled out, and this file is what it calls.
//
// ONE SNAPSHOT, NOT FOUR CURSORS. `bm/pppoe/config.uc:349,450` opened a cursor for the
// pools and another for the members, on every call, and the gate calls
// `pools()` three times for one `pool_set` (the record, the other pools, the
// taken ids). `api/uci.snapshot` reads the whole package in one C pass and
// caches it on `(mtime, size)`, which every write through `api/uci_edit`
// invalidates - so the repeated reads are free and none of them can be stale.
//
// WHAT IS A RULE AND WHAT IS A CURSOR. `fromSection`, `membersByPool`,
// `recordRefusal`, `writePlan` and `staleMembers` are `bm.pppoe.model.record`'s
// and are asked as plain data; what is here is opening, writing and
// committing. The split is T45's, and this file is the other half of it.

import {
	commit as uciCommit,
	ensureSection,
	getAll,
	open as openCursor,
	snapshot,
	writeOptions
} from 'bm.api.uci';
import { isRefusal, reasonOf } from 'bm.lib.errors';
import { debug, err } from 'bm.lib.log';
import { number, text } from 'bm.lib.uci_values';
import { sectionFor } from 'bm.model.pool_naming';
import { abandon, putBack, rewrite, staged, until } from 'bm.pppoe.ctl.support';
import * as record from 'bm.pppoe.model.record';
import * as settingsModel from 'bm.pppoe.model.settings';

const PACKAGE = 'bm_pppoe';

/** The one section that is not a pool: the four numbers the daemon runs on. */
const SECTION_MAIN = 'main';

/**
 * One snapshot section as the flat object `model/record` reads: its options
 * with the section name under uci's own `.name` key.
 *
 * A COPY, because `api/uci.snapshot`'s header says a snapshot is READ-ONLY to
 * its caller - a hit hands back the very object the cache is holding, so
 * writing `.name` into `row.options` would put this file's bookkeeping into
 * every later reader's copy of the package.
 */
function shaped(row) {
	let out = {};

	for (let key in row.options)
		out[key] = row.options[key];

	out['.name'] = row.name;

	return out;
}

/** The package, or null when it would not load. Null is NOT "no pools": §4's
 * second convention, and the callers below turn it into an empty list only
 * after saying so. */
function held() {
	let snap = snapshot(PACKAGE);

	if (snap.read === true)
		return snap;

	debug('cannot read ' + PACKAGE + ': ' + text(snap.reason));

	return null;
}

/** Every `config member` row, in file order, as `membersByPool` reads them. */
function memberRows(snap) {
	let rows = [];

	for (let row in snap.sections) {
		if (row.type != 'member')
			continue;

		push(rows, {
			pool: row.options.pool,
			vlan: row.options.vlan,
			username: row.options.username,
			password: row.options.password
		});
	}

	return rows;
}

/**
 * Every member section this pool has stored, by name.
 *
 * A PACKAGE THAT WOULD NOT LOAD ANSWERS AN EMPTY LIST HERE, and it is not the
 * same decision `pools()` makes with the same fact. There is nothing to remove
 * from a file that cannot be read, and the write that follows opens its own
 * cursor and refuses on its own terms if the package is genuinely broken - so
 * aborting here would replace one honest refusal with a second, earlier one
 * that says less. It is also the ordinary case in a harness: `/etc/config/
 * bm_pppoe` is a shipped conffile on a router and always loads, and a fixture
 * that has never written a pool has no such package at all.
 */
function staleMembersOf(id) {
	let snap = snapshot(PACKAGE);

	if (snap.read !== true) {
		debug('cannot read ' + PACKAGE + ', so pool ' + id + ' has no stored members to replace: ' + text(snap.reason));

		return [];
	}

	let rows = [];

	for (let row in snap.sections) {
		if (row.type == 'member')
			push(rows, { name: row.name, pool: text(row.options.pool) });
	}

	return record.staleMembers(rows, id);
}

/**
 * The `main` section, folded into the record the daemon runs on.
 *
 * Here rather than in `ctl/settings.uc` for one reason and it is not
 * tidiness: `ctl/settings.uc` imports `ctl/live.uc` (it re-arms the pass timer
 * after a write) and `ctl/live.uc` needs this read at start-up, so putting the
 * read there would close a cycle - and ucode does not fail on a cycle, it
 * hands one side a module with only what it had exported so far and the
 * missing name raises at run time, whenever the call happens to be reached
 * (`model/record_values.uc`'s header, and the two that shipped in 2.5.0).
 * This file already owns every read of `bm_pppoe`, so the read belongs here
 * and nothing is closed.
 *
 * `pppoe/config.uc:210 main()` until T51. Same four numbers, same defaults,
 * same clamping - except that the clamping is `model/settings` now and the
 * cursor is `api/uci`'s rather than a raw one, which is what makes the read
 * cacheable and what makes a `main` section of the wrong TYPE a refusal
 * instead of something read straight through.
 */
export function settings() {
	let raw = getAll(PACKAGE, SECTION_MAIN);

	if (isRefusal(raw)) {
		debug('cannot read ' + PACKAGE + ' ' + SECTION_MAIN + ': ' + reasonOf(raw));

		return settingsModel.fromUci(null);
	}

	return settingsModel.fromUci(raw);
};

/** Every v2 pool this router has a record of, in file order. */
export function pools() {
	let snap = held();

	if (snap === null)
		return [];

	let members = record.membersByPool(memberRows(snap));
	let out = [];

	for (let row in snap.sections) {
		if (row.type != 'pool')
			continue;

		// A pool written by the old model records a sequence range instead
		// of members. Those are legacy: listed by legacyPools(), deletable,
		// nothing else.
		if (length(text(row.options.seq_from)))
			continue;

		let one = record.fromSection(shaped(row), members[row.name]);
		let reason = record.recordRefusal(one);

		if (reason) {
			err('pool ' + one.id + ': ' + reason);
			continue;
		}

		push(out, one);
	}

	return out;
};

/** The pools written by the old model: a prefix and a sequence range. Only
 * pool_delete still understands them, through `ctl/legacy.uc`. */
export function legacyPools() {
	let snap = held();

	if (snap === null)
		return [];

	let out = [];

	for (let row in snap.sections) {
		if (row.type != 'pool' || !length(text(row.options.seq_from)))
			continue;

		let one = {
			id: row.name,
			prefix: text(row.options.prefix),
			carrier: text(row.options.carrier),
			seqFrom: number(row.options.seq_from, 0),
			seqTo: number(row.options.seq_to, 0),
			tableBase: number(row.options.table_base, 0),
			vlan: number(row.options.vlan, 0),
			created: number(row.options.created, 0)
		};

		one.count = one.seqTo >= one.seqFrom ? one.seqTo - one.seqFrom + 1 : 0;
		push(out, one);
	}

	return out;
};

/** One v2 pool by id, off `pools()` above, or null. What every verb in
 * `ctl/pools.uc` calls before it acts on a name rather than a list. */
export function pool(id) {
	for (let one in pools()) {
		if (one.id == id)
			return one;
	}

	return null;
};

/** One legacy pool by id, off `legacyPools()` above, or null - the same
 * lookup for the model `pool_delete` is still willing to remove. */
export function legacyPool(id) {
	for (let one in legacyPools()) {
		if (one.id == id)
			return one;
	}

	return null;
};

/** Whether any pool section - either model - has this name. */
export function anyPool(id) {
	if (pool(id))
		return true;

	return legacyPool(id) != null;
};

/** Every pool id this router has a record of, both models. What `anyPool` asks
 * one name at a time, asked once for the gate. */
export function takenIds() {
	let out = {};

	for (let one in pools())
		out[one.id] = true;

	for (let one in legacyPools())
		out[one.id] = true;

	return out;
};

/**
 * The option names one call owns on a section it is rewriting whole.
 *
 * `api/uci.writeOptions` never touches an option outside `managed`, which is
 * the rule that stops one tool wiping another's keys. Here the whole section
 * IS this daemon's, and the shape it should have depends on the pool - a pool
 * that stops being `mode multi` must lose `option username`, a label that is
 * cleared must go. So `managed` is the union of what the plan writes and what
 * the section already holds: every planned key is written, and every stored
 * key the plan does not name is removed. That is `bm/pppoe/config.uc:1530-1579`'s
 * delete-then-set, expressed as a diff.
 *
 * THE ONE VISIBLE DIFFERENCE is where the section ends up. Deleting and
 * re-setting moved it to the END of the file; a diff leaves it where it is.
 * Nothing promises file order for pools - `info` sorts by nothing and every
 * surface looks a pool up by id - and a rewrite that stopped churning the file
 * is the better half of the change.
 */
function ownedKeys(planned, stored) {
	let out = [];
	let seen = {};

	for (let key in planned) {
		seen[key] = true;
		push(out, key);
	}

	for (let key in (type(stored) == 'object' ? stored : {})) {
		// uci's own bookkeeping (`.name`, `.type`, `.index`, `.anonymous`) is
		// not an option, and `writeOptions` refuses one by name.
		if (substr(key, 0, 1) == '.' || exists(seen, key))
			continue;

		push(out, key);
	}

	return out;
}

/**
 * An option uci can be asked to hold, or null for one it cannot.
 *
 * `set(config, section, option, '')` DELETES the option (`ucode-src/lib/uci.c:964-965`), so
 * `api/uci.writeOptions` refuses an empty string outright rather than let a
 * caller write a removal by accident. `writePlan` guards most of its optional
 * fields with `length(...)` already; the handful it writes unconditionally -
 * `ipv6`, `zone`, `mode` - can still be empty on a record built from a spec
 * the gate has not seen. Dropping them here is what the old delete-then-set
 * did anyway: `uci.set(..., '')` on a section that had just been recreated
 * removed an option that was not there, which is nothing.
 */
function writable(options) {
	let out = {};

	for (let key in options) {
		let value = options[key];

		if (type(value) == 'string' && !length(value))
			continue;

		out[key] = value;
	}

	return out;
}

/** The pool section: create it if it is not there, then diff it. True, or
 * false with the reason already in `logread`. */
function putPool(plan) {
	let name = plan.section.name;
	let made = ensureSection(PACKAGE, name, plan.section.type);

	if (isRefusal(made)) {
		err('cannot write ' + PACKAGE + '.' + name + ': ' + reasonOf(made));

		return false;
	}

	let wanted = writable(plan.section.options);
	let written = writeOptions(PACKAGE, name, wanted, ownedKeys(wanted, getAll(PACKAGE, name)));

	if (isRefusal(written)) {
		err('cannot write ' + PACKAGE + '.' + name + ': ' + reasonOf(written));

		return false;
	}

	return true;
}

/**
 * Every member section of one pool, on ONE cursor.
 *
 * WHY THIS HALF IS NOT `writeOptions` PER SECTION, which is what the rest of
 * this file is. `writeOptions` opens and LOADS the package twice per call -
 * once to read the section it is diffing, once inside `withCursor` to write it
 * - and a pool holds up to 500 members. Five hundred members would be a
 * thousand parses of a file that has five hundred sections in it: quadratic,
 * on the inside of a ubus call, for a set of sections this daemon owns whole
 * and rewrites whole. §4.5's own contract for `open()` is "one cursor per
 * WRITE operation" (`packages/docs/architecture.md` §4.5), and recording a pool
 * is one write operation however many members it has.
 *
 * So the pool SECTION goes through `writeOptions` - one section, where the
 * diff earns its two loads by keeping the section's place in the file and
 * never touching a key this daemon does not own - and the members go here.
 *
 * `false` never means "half written": the cursor's deltas are only saved on
 * the road that ran the whole plan, so an abandoned write leaves
 * `/etc/config/bm_pppoe` exactly as it was.
 */
function putMembers(plan, stale) {
	let cur = openCursor();

	if (cur === null)
		return false;

	try {
		// Every stored member of this pool goes, and the new list comes back.
		// Deleting first is what makes a member that changed VLAN one delete
		// and one set rather than a rename nothing can express.
		for (let name in stale)
			cur.delete(PACKAGE, name);

		for (let member in plan.members) {
			let options = writable(member.options);

			cur.set(PACKAGE, member.name, member.type);

			for (let option in options)
				cur.set(PACKAGE, member.name, option, options[option]);
		}

		// The delta records, not the file: `api/uci.commit` below is what turns
		// them into one write of `/etc/config/bm_pppoe`, so the pool section
		// `writeOptions` already saved and every member here land together or
		// not at all.
		if (cur.save(PACKAGE) !== true) {
			err('cannot record pool ' + plan.section.name + ': the delta records could not be written to /tmp/.uci');

			return false;
		}
	}
	catch (e) {
		err('cannot record pool ' + plan.section.name + ': ' + e);

		return false;
	}

	return true;
}

/**
 * Record a pool: the pool section and one member section per VLAN.
 *
 * Written before the network sections and the firewall are, and removed after
 * they are - the header's invariant. What to write is
 * `bm.pppoe.model.record.writePlan`, in the order it hands back; what is here
 * is the cursor doing it.
 *
 * The commit is TESTED, never assumed: a commit that silently failed would
 * leave interfaces written with no record naming them, which is the exact
 * state this file exists to prevent.
 *
 * `{ ok, before }`, where `before` is what `restore` takes: every section the
 * pool had until now. Sections and not a record, because what stood under this
 * name may be one `pools()` does not list. Or `{ ok: false, reason }`, with
 * nothing of this attempt left staged - half of it would be a pool without
 * members, and a password, in the next commit of anybody.
 */
export function remember(one) {
	// Read BEFORE anything is written, which is the set the old single-cursor
	// walk saw: a member section's `pool` option is not touched by either write
	// below, but the pool section's own write invalidates the snapshot cache.
	let stale = staleMembersOf(one.id);
	let before = filter(snapshot(PACKAGE).sections ?? [],
		(row) => row.name == one.id || (row.type == 'member' && text(row.options.pool) == one.id));
	let plan = record.writePlan(one);
	let was = staged(PACKAGE);

	if (putPool(plan) && putMembers(plan, stale) && !isRefusal(uciCommit(PACKAGE)))
		return { ok: true, before: before };

	return abandon(PACKAGE, was, 'the pool record could not be written');
};

/**
 * What becomes of the record of `one` when `network.reconcile` refused its
 * interfaces, as the end of that reason: nothing when the pool's sections are
 * back to what `remember` found `before`, which is none for a new pool.
 *
 * Interfaces that are still staged land with the next commit of anybody, and
 * then this record is the only thing that names them. So it stays, and the pool
 * can be deleted, or changed again, with it.
 *
 * Only this pool's. What others had staged in `bm_pppoe` went into the file
 * with the commit in `remember`, as it does with every pool write, and stays.
 */
export function restore(one, previous, before, refused) {
	let way = previous ? 'make the change again' : 'delete the pool';

	if (refused.staged)
		return '; the pool record is kept, because it names what is staged' + until(way);

	let lack = putBack(PACKAGE, [ ...staleMembersOf(one.id), one.id ], before, 'the pool record', way);
	let left = map(refused.removed, (vlan) => sectionFor(previous.prefix, vlan));

	// The change made again is compared with the record that stayed, and that one
	// does not name the members that were to go.
	return lack + (length(lack) && length(left) ? sprintf('; that leaves %s and any device section of their own in /etc/config/network, to be deleted by hand', join(', ', left)) : '');
};

/**
 * Forget a pool: its member sections and then the pool section itself.
 *
 * One cursor, for `putMembers`' reason - a pool of five hundred members is
 * five hundred deletes - and the commit is the api's so the cache and the
 * other daemon hear about it. `{ ok }`, or a refusal with the reason: a record
 * that stays without its interfaces holds back the reloads of every pool. With
 * `changed` its removal is still staged: this daemon no longer sees the pool,
 * and the next commit of `bm_pppoe` ends it.
 */
export function forget(id) {
	let done = rewrite(PACKAGE, [ ...staleMembersOf(id), id ], [], 'the pool record could not be removed');

	return done.ok ? done : { ...done, reason: done.reason + (done.changed
		? '; the pool is gone with the next pool write, or with `uci commit bm_pppoe`'
		: ', so the pool stays') };
};
