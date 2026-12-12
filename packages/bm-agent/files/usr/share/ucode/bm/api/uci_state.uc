// What this process remembers about /etc/config, and every way it can learn
// that what it remembers is wrong. §4.5's cache paragraph, on its own.
//
// THE INVALIDATION MATRIX is in `bm/api/uci.uc`'s header, which is the file a
// caller reads; what is here is the arithmetic it is made of, and what tells
// this process to run it is `bm/api/uci_events.uc` next door.
//
// ONE SERIAL, NOT ONE PER PACKAGE. Every write in `api/uci_edit.uc` and
// `api/uci_commit.uc` bumps it and an entry taken at a lower one is never
// served again, so a write to `bm_wanbind` also drops the `network` entry.
// Deliberate, and the cheap direction: a write is rare and costs a flash
// cycle, a snapshot is common and costs a `get_all`, and a serial per package
// buys nothing except a way to be wrong when a write to one package moves
// another - which `uci import` and `bmctl config restore` both do.
//
// THE TWO-SECOND FLOOR is the one rule here about a filesystem rather than
// about this process. `stat` reports `st_mtime` in whole seconds
// (`ucode-src/lib/fs.c:1710`, said again at the reader in `bm/api/fs.uc:303-320`)
// and jffs2 - what /etc lives on once the overlay is up - has one second of
// resolution, so a rewrite in the same second as the read that lands on the
// same number of bytes is INVISIBLE to `(mtime, size)` forever. An entry is
// therefore neither served nor stored while the file's mtime is within two
// seconds of `now()`. Outside that window a change necessarily moves `mtime`.
//
// IN EITHER DIRECTION - which is the half a wall clock makes load-bearing.
// `now()` is `time()` (`bm/lib/clock.uc:43-50`), and a router with no RTC
// boots with it behind every mtime the image was built with, so `now - mtime`
// is NEGATIVE for the whole of early boot - the window in which the daemons
// take their first and largest passes. Read as an age, that refused to cache
// anything at all. Read as a DISTANCE, it says what it should: a file stamped
// by a clock epoch this process has never been in was not written in the last
// second by this one, so it is settled. Only `|now - mtime| < 2` is the
// unmeasurable case, and that is what is refused.
//
// THE SIGNALS ARE NEXT DOOR. `attach({bus})`, the `config.change` subscriber,
// the `bm.uci.commit` listener and `onChange` are `bm/api/uci_events.uc`: this
// file grew past the api layer's 300-line ceiling once the two-directional
// floor and the attach predicate were written out, and the cut §4.5 already
// draws - what is REMEMBERED against what TELLS US to forget - is the one that
// leaves both halves readable. Recorded as a split in the T14 report.
// `packages/docs/layers.md#anchor:api-answers`: nothing here touches the router, so the write rule does not apply; `clear`/`resetStats`/`bump` answer nothing on purpose (each says why on itself), the rest answer a value.

import { now } from 'bm.lib.clock';

/** Seconds. §4.5: "default 30 s, <= one pass interval" - an entry no signal
 * ever invalidated is still re-read within one pass, which is the bound on a
 * foreign writer that commits without a notify and without the bus event. */
export const TTL = 30;

/** Seconds; the jffs2 rule is in the header. */
export const MTIME_FLOOR = 2;

// package -> { mtime, size, serial, at, snapshot }
let entries = {};

let serial = 0;
let hits = 0;
let misses = 0;

/** Every write bumps this; a snapshot carries the value it was taken at. */
export function bump() {
	serial++;
	return serial;
};

/** The write serial this process is at: the value `bump` last returned, and 0
 * in a process that has not written, because it is initialised beside the
 * table rather than derived from it. THE SAME NUMBER WHETHER THE CACHE HOLDS
 * A THOUSAND ENTRIES OR NONE - it counts writes, not entries, so `clear` and
 * `invalidate` empty the table and leave it exactly where it stood: this
 * process forgetting is not the router rolling back.
 *
 * IT CONSULTS NOTHING. No `stat`, no cursor, no /etc/config, and neither
 * counter moves - asking what the serial is is not asking the cache for a
 * package, so there is nothing here for a hit or a miss to be counted of.
 *
 * Exported although `bump` hands the new value back, because neither caller
 * has that return value in hand. `api/uci.snapshot` never wrote: it stamps the
 * serial into the record it hands out (`bm/api/uci.uc:194`, asserted at
 * `packages/ci/probes/api/uci.uc:244`), and that field is for the CALLER - the
 * copy `serve` tests is the one `remember` writes from the variable itself, so
 * the two are separate readings of one counter and not the same slot.
 * `api/uci_commit.revert` DID write, and threw the answer away: its `bump()`
 * eighteen lines earlier keeps nothing (`bm/api/uci_commit.uc:267`), so it has
 * to ask again to report `{ok:true, serial: current()}`
 * (`bm/api/uci_commit.uc:285`). The two paths that do keep what `bump` returned
 * never call this (`bm/api/uci_commit.uc:227`, and `bm/api/uci_edit.uc:120`,
 * the only `bump` in that file).
 *
 * COMPARABLE ONLY WITH ITSELF. The number leaves this process on the
 * `bm.uci.commit` payload (`bm/api/uci_commit.uc:236`), and the listener that
 * receives it reads `data.package` and nothing else
 * (`bm/api/uci_events.uc:138`), so two daemons' serials are never compared.
 * Nor does `current` cross §4.5's door: `bm/api/uci.uc:43` imports it for that
 * file's own use and `bm.api.uci` exports no `current`, so above this folder
 * the serial arrives as a field - of a snapshot, of a write's `{ok, serial}`,
 * of `stats()` - and never as a call. */
export function current() {
	return serial;
};

/** Drop one package's entry. True when there was one to drop - which is what
 * lets a probe count invalidations rather than infer them. */
export function invalidate(pkg) {
	if (type(pkg) != 'string' || !exists(entries, pkg))
		return false;

	delete entries[pkg];
	return true;
};

/**
 * Drop the lot.
 *
 * EVERY CALLER IS A PROBE. This used to say "used by `revert`, and by a probe
 * between blocks"; the first half was false and a T30 critic measured it - no
 * shipping file imports `clear`, and `api/uci` neither imports it nor
 * re-exports it (the sentence on `resetStats` below says so and is right).
 * `revert` drops one package through `invalidate`; dropping the whole table is
 * a probe getting a block's first snapshot to miss
 * (`packages/ci/probes/api/uci.uc:63`, used at `:281-285`).
 *
 * IT ANSWERS NOTHING, and that is deliberate rather than an omission - the same
 * choice `resetStats` below makes and states. There is no count of what was
 * dropped to hand back that a caller could mistake for a count of what is still
 * held; `stats()` answers that. Its neighbour `invalidate` DOES answer a
 * boolean, because "there was one to drop" is a fact a probe counts
 * invalidations with, and dropping everything has no such fact. This is not the
 * api-answers rule bending: nothing here touches the router, so there is no
 * write for that rule to be about. */
export function clear() {
	entries = {};
};

/** Hits and misses since the last reset, plus what is held. `fresh:true`
 * consults nothing and counts in NEITHER: a bypass is not a miss. */
export function stats() {
	return { hits: hits, misses: misses, entries: length(keys(entries)), serial: serial };
};

/** Zero the two counters, and NOTHING else. Of this file's three verbs for
 * forgetting, it is the one that drops no state at all: the entries
 * stand and so does the serial, so the arithmetic restarts against the cache
 * the caller already has. That is the point rather than an omission - a probe
 * resets, takes one snapshot and asserts a HIT
 * (`packages/ci/probes/api/uci.uc:299-301`), which is only possible because
 * the reset dropped nothing. Dropping is `invalidate` and `clear`.
 *
 * It answers nothing, so there is no return value to mistake for a count of
 * what is still held; the numbers come back through `stats()`.
 *
 * EVERY CALL SITE IS A TEST. No caller outside `packages/ci/probes` resets
 * these numbers - it is the verb that makes each block's hit/miss arithmetic
 * start at zero, reached either through §4.5's door, where
 * `bm.api.uci.resetStats` is this function imported as `resetCacheStats`
 * (`bm/api/uci.uc:44`) and wrapped in a body that calls it and nothing else -
 * as `packages/ci/probes/api/uci.uc:263` does - or on this module directly, as
 * `packages/ci/probes/api/ubus_uci.uc:92` does. That no doc page names it is
 * deliberate and written down as such in `packages/docs/architecture.md`. */
export function resetStats() {
	hits = 0;
	misses = 0;
};

/** Whether the file is far enough from `now()` to be worth remembering - the
 * two-second floor, asked of the `stat` that was actually read, as a DISTANCE
 * rather than an age. The negative side is not an edge case on a router: see
 * the header, and `bm/lib/clock.uc:7-10` on ntpd stepping the clock at boot. */
export function settled(info) {
	if (type(info) != 'object' || type(info.mtime) != 'int')
		return false;

	let apart = now() - info.mtime;

	return (((apart < 0) ? -apart : apart) >= MTIME_FLOOR) ? true : false;
};

/** The remembered snapshot, or null; the counter moves either way, because
 * `serve` is exactly the set of calls that asked. All five conditions, in the
 * order they are cheapest to test - any one failing is a miss, and a miss is
 * not an error: the caller reads the file. */
export function serve(pkg, info) {
	let entry = (type(pkg) == 'string' && exists(entries, pkg)) ? entries[pkg] : null;
	let when = now();

	if (entry === null || type(info) != 'object' ||
	    entry.serial != serial ||
	    entry.mtime != info.mtime || entry.size != info.size ||
	    (when - entry.at) >= TTL ||
	    !settled(info)) {
		misses++;
		return null;
	}

	hits++;

	return entry.snapshot;
};

/** Remember one, unless the file is still inside the two-second window. False
 * says "not remembered", never "the read failed" - the caller already has the
 * answer and hands it back either way.
 *
 * A NULL `info` IS ONE OF THE WAYS OF SAYING NO. `api/uci.snapshot` reads a
 * package that has no `/etc/config` file at all through `cursor()`'s override
 * directory, and hands the read here with nothing to key on; that is the
 * ordinary path rather than an error, so it is refused on its own line above
 * the freshness test rather than leaning on `settled` to reject it. */
export function remember(pkg, snapshot, info) {
	if (type(pkg) != 'string' || type(snapshot) != 'object' || type(info) != 'object')
		return false;

	if (!settled(info))
		return false;

	entries[pkg] = {
		mtime: info.mtime,
		size: info.size,
		serial: serial,
		at: now(),
		snapshot: snapshot
	};

	return true;
};

