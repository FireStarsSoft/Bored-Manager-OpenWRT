// /etc/config, read thousands of sections at a time and only when it changed.
// §4.5, and THE DOOR: `bm.api.uci` is the whole of §4.5 under §4.5's own
// names, so nothing above this folder imports one of the seven halves. Which
// file holds what, and why there are seven, is in `packages/docs/architecture.md`.
//
// THE INVALIDATION MATRIX. Four triggers and one refusal window; every row is
// asserted in `packages/ci/probes/api/uci.uc`, and the third column - what a
// trigger deliberately does NOT do - is the half that gets lost later.
//
// | trigger | drops | deliberately does NOT |
// |---|---|---|
// | `(mtime, size)` of `/etc/config/<pkg>` disagree with the entry | that entry, at the next `snapshot` | drop any other package; re-read by itself - the miss is what re-reads |
// | our own write: `serial` moved (every call in `api/uci_edit.uc` and `api/uci_commit.uc` bumps it) | EVERY entry, because there is one serial | say which package we wrote; that is the cheap direction, and the reason is in `api/uci_state.uc`'s header |
// | age >= `TTL` (30 s) | that entry | anything else - `TTL` exists only to bound a foreign writer that signals neither bus trigger |
// | procd's `config.change` notify on the `service` object, `data.config == pkg` | that package's entry | rebuild anything [F17]; act on any other notify - `event.trigger` goes out for EVERY `service event` (`procd-src/service/service.c:783`) and is ignored; act on one carrying no `data.config` |
// | the bus event `bm.uci.commit`, `data.package == pkg` | that package's entry | filter on `pid` - our own commit already invalidated, and a second drop costs one re-read (`api/uci_commit.uc`, `pidOfSelf`). A DAEMON THEREFORE HEARS ITS OWN COMMIT, handlers and all, which is safe only because a handler may not rebuild |
// | **refusal window**: `|now - mtime| < 2 s` | nothing: the snapshot is simply not REMEMBERED, and an entry is not SERVED | fail, or answer stale - the caller gets a correct fresh read every time; it is only the remembering that is refused (the jffs2 reasoning, and why the test is a distance rather than an age, are in `api/uci_state.uc`) |
// | **not a trigger**: a foreign `uci set` SAVED and not committed | nothing - `/etc/config/<pkg>` is byte-for-byte identical, so `(mtime, size)` is right and useless and `TTL` is the whole bound | agree with itself meanwhile: deltas are overlaid on every fresh cursor's reads (`ucode-src/lib/uci.c:1626-1628`), so `snapshot()` serves the pre-delta package as a HIT while `get`/`readBack`/`sectionsOfType` read the delta. Closing it costs a `changes(pkg)` per snapshot - a cursor and a C call on the path the cache exists to make free - so it is stated, and `api/uci_restore.uc` takes its `previous` from a `{fresh:true}` snapshot for this reason |
// | **not a trigger**: an override file under `/var/run/uci` | nothing - `cursor()` reads TWO config directories (`uci.c:164-168`; procd's `reload_config:4` enumerates it first) and only the first is watched | be closed by watching one path; `api/uci_cursor.OVERRIDE_DIR` carries why the directory is left enabled rather than emptied, and `snapshot()` reads an override-only package uncached rather than refusing it |
//
// `fresh:true` bypasses the cache and is counted in NEITHER `hits` nor
// `misses`: a bypass is not a miss. Read-back paths use it.
//
// THE BUS REACHES THIS FILE ONLY THROUGH `attach({bus})`. There is no import
// of `bm.api.ubus` anywhere under this name and there never will be (§4.5, the
// T05 gate): `api/ubus` is T16, no task depends on a higher id, and neither
// `bmctl` nor rpcd's `ctl/status` runs a loop to hold a subscription with.
// With nothing attached, `onChange` registers nothing, `commit()` emits
// nothing, and everything else works exactly as it does inside a daemon - a
// CLI commit is then bounded by `TTL`, and `bmctl config restore` calls the
// daemons' `reload` verbs anyway.
// `packages/docs/layers.md#anchor:api-answers`: this door is a thin facade - each export answers exactly what the sibling file it forwards to answers, documented there rather than copied here.

import { stat } from 'bm.api.fs';
import { uciBoolean } from 'bm.lib.uci_values';
import { err } from 'bm.lib.log';
import {
	attach as attachCursor, byIndex, nameOk, open as openCursor, pathOf,
	readOption, readPackage, readSection, sectionOf,
	sectionsOf as walkNames, sectionsOfType as walkType, usable
} from 'bm.api.uci_cursor';
import {
	current, invalidate as forget, remember,
	resetStats as resetCacheStats, serve, stats as cacheStats
} from 'bm.api.uci_state';
import {
	attachBus, busUsable, onChange as watch
} from 'bm.api.uci_events';
import {
	del as writeDel, ensureSection as writeEnsure, listSet as writeListSet,
	rename as writeRename, reorder as writeReorder, writeOptions as writeDiff
} from 'bm.api.uci_edit';
import {
	changes as writeChanges, commit as writeCommit, revert as writeRevert
} from 'bm.api.uci_commit';
import { restoreInPlace as writeRestore } from 'bm.api.uci_restore';

/** §4's second convention: a refusal is a shape, never `null`. */
function unread(why) {
	return { read: false, reason: why };
}

/**
 * The uci module and the bus, in one call, and NEITHER IS SWAPPED UNTIL BOTH
 * HAVE AGREED - `api/fs.attach`'s lesson applied to a second pair
 * (`api/fs.uc:131-139`, which validates both halves and only then assigns).
 * BOTH ARE ASKED BEFORE EITHER IS INSTALLED: `uci_cursor.usable` and
 * `uci_events.busUsable` are the same shape tests the two `attach`es apply,
 * split out so this can put the question without swapping anything. A `&&`
 * between two attaches is not enough - it fixes the short-circuit and not the
 * atomicity, and a caller handing in a good uci with a bad bus would be told
 * `false` with the uci already replaced, which is a process reading a router
 * it was told it had not accepted.
 *
 * Both keys are optional: a daemon attaches `{bus}` alone after
 * `ubus.connect()` and never touches `uci`; a probe attaches `{uci}` first and
 * `{bus}` later. An absent key changes nothing rather than clearing what is
 * there, and `{bus: null}` is the one explicit clear.
 */
export function attach(deps) {
	if (type(deps) != 'object') {
		err('uci.attach refused: attach({uci, bus}) takes an object');

		return false;
	}

	let wantsUci = exists(deps, 'uci');
	let wantsBus = exists(deps, 'bus');

	if (!wantsUci && !wantsBus)
		return true;

	if ((wantsUci && !usable(deps.uci)) || (wantsBus && !busUsable(deps.bus))) {
		err('uci.attach refused: a uci is an object with cursor(), a bus is an object with subscribe(object, cb), listen(pattern, cb) and event(type, data) - and NEITHER was swapped');

		return false;
	}

	let ok = true;

	if (wantsUci && !attachCursor(deps))
		ok = false;

	if (wantsBus && !attachBus(deps.bus))
		ok = false;

	return ok;
};

/** A cursor, for the one caller that genuinely needs one - `api/uci_text`'s
 * export and import. Every read and write below opens its own and drops it; a
 * cursor kept across calls is F06, and the reason is written out in
 * `api/uci_cursor.uc`'s header. */
export function open(opts) {
	return openCursor(opts);
};

/**
 * The whole package, in one C pass, in file order. §4.5's `snapshot` row.
 *
 * `{read:false, reason}` for a package that would not load, which is NOT the
 * same answer as a package with no sections (`{read:true, sections:[]}`) -
 * §4's second convention: null means "not read", never "empty".
 *
 * A MISSING `/etc/config/<pkg>` IS NOT THE SAME QUESTION. `cursor()` also
 * reads `/var/run/uci` (`api/uci_cursor.OVERRIDE_DIR`), so a package can have
 * no watched file and still load perfectly well - and every other read in this
 * file would answer it. The whole package is therefore read anyway, with
 * `mtime`/`size` null and nothing remembered: one api answering "there is
 * nothing to read" while its own `get` returns values is the worse defect.
 *
 * FILE ORDER IS SEMANTIC IN THIS TREE. `readDirect` awards a contested
 * priority to the section it reaches first, so a snapshot that lost the order
 * would silently move a rule from one address to another. `.index` is
 * `package_to_uval`'s own counter (`ucode-src/lib/uci.c:567-578`), and the
 * sort is on that rather than on whatever order `for (let k in object)`
 * happens to walk.
 *
 * A SNAPSHOT IS READ-ONLY TO ITS CALLER. A hit hands back the very object the
 * cache is holding, not a copy: deep-copying thousands of sections on every
 * hit is the cost this whole file exists to avoid. A caller that means to
 * change a section calls `writeOptions`, and one that means to keep a record
 * across a write (`restoreInPlace`'s `previous`) takes it from a snapshot the
 * write then invalidates, so nothing it holds is aliased by a later read.
 */
export function snapshot(pkg, opts) {
	if (!nameOk(pkg))
		return unread('a package name is ^[a-z_]+$, not ' + sprintf('%J', pkg));

	let info = stat(pathOf(pkg));

	// `watched` IS ONE WORD FOR TWO SITUATIONS, ON PURPOSE, and the T30 critic
	// who called that an api-answers fold was right about the fact and wrong
	// about the consequence. A package with no `/etc/config` file (it lives in
	// the override dir alone) and a package whose `stat` would not answer lead
	// to the SAME correct action here: there is no mtime to key a cache entry
	// on, so consult nothing and read the package. What was actually wrong was
	// the sentence below, which told every caller on both roads that the file
	// "is not there" - so the two are told apart for the REPORT even though
	// they are not told apart for the decision.
	let watched = (info !== null && type(info.mtime) == 'int');
	let why = (info === null) ? ' and ' + pathOf(pkg) + ' would not stat, so there is no mtime to cache on'
		: ' and there is no ' + pathOf(pkg) + ' either';

	// An unwatched package consults nothing and is counted in neither column,
	// for `fresh:true`'s reason: there is no entry it could have asked for.
	if (watched && !(type(opts) == 'object' && opts.fresh === true)) {
		let held = serve(pkg, info);

		if (held !== null)
			return held;
	}

	let all = readPackage(pkg);

	if (all === null)
		return unread(pkg + ' would not load through a fresh cursor' + (watched ? '' : why));

	let sections = [];
	let byName = {};
	let seen = 0;

	for (let name in all) {
		let one = sectionOf(name, all[name], seen++);

		push(sections, one);
		byName[name] = one;
	}

	let snap = {
		read: true,
		mtime: watched ? info.mtime : null,
		size: watched ? info.size : null,
		serial: current(),
		sections: sort(sections, byIndex),
		byName: byName
	};

	// `remember` refuses an unwatched or unsettled read itself, so ONE place
	// decides what may be kept.
	remember(pkg, snap, info);

	return snap;
};

/** One option: a string, an array for a uci list, or null. Absent is null and
 * never `''` (§4's second convention). */
export function get(pkg, sec, opt) {
	return readOption(pkg, sec, opt);
};

/** One whole section as uci hands it over, bookkeeping keys included - a
 * caller reading `.type` has to be able to. Null for a section that is not
 * there. */
export function getAll(pkg, sec) {
	return readSection(pkg, sec);
};

/** The names of one type's sections, in file order. */
export function sectionsOf(pkg, kind) {
	return walkNames(pkg, kind);
};

/** One type's sections and nothing else converted [K3] - the read `ctl/status`
 * uses so `bm.status config` never converts thousands of `direct` sections.
 * The arithmetic is in `api/uci_cursor.uc`. */
export function sectionsOfType(pkg, kind) {
	return walkType(pkg, kind);
};

/** What is on disk now, through a cursor nothing else has touched - §4's third
 * convention names this as the only legitimate way to read a write back. */
export function readBack(pkg, sec) {
	return readSection(pkg, sec);
};

/** §4.5's trap line, one layer up: the single reading of a uci flag
 * (`bm.lib.uci_values.uciBoolean` - `1/on/true/yes/enabled`). Exported here so
 * a caller that read an option through this file reads its truth through the
 * same helper instead of writing a ninth private copy [B3]. */
export function boolean(value) {
	return uciBoolean(value);
};

/** Invalidate when somebody else writes /etc/config. Registers a `service`
 * subscriber filtered on `config.change` and a listener for `bm.uci.commit`,
 * both through the attached bus - and NOTHING at all when no bus is attached,
 * which is what `{ok:false, reason}` says. It only invalidates. */
export function onChange(cb) {
	return watch(cb);
};

/** Drop one package's entry by hand. The four triggers above do this
 * themselves; this is for a caller that knows something none of them can see. */
export function invalidate(pkg) {
	return forget(pkg);
};

/** `{hits, misses, entries, serial}`. */
export function stats() {
	return cacheStats();
};

/**
 * Of the four numbers `stats()` above hands back (`api/uci_state.uc:138`), this
 * puts back the two that count questions and leaves the two that describe what
 * is held: `uci_state.resetStats` assigns `hits` and `misses` and nothing else
 * (`api/uci_state.uc:161-162`), so every remembered package stays remembered
 * and `serial` stands where the last write left it - it moves in `bump()` alone
 * (`api/uci_state.uc:61-64`; initialised at `:56` and assigned nowhere else).
 *
 * SO A RESET DOES NOT MAKE THE NEXT SNAPSHOT A MISS. No counter is among the
 * conditions `serve` weighs before handing an entry back
 * (`api/uci_state.uc:186-190`), so the call straight after a reset can be a
 * hit, and that is what the probe asserts
 * (`packages/ci/probes/api/uci.uc:299-301`). Counting from an empty cache is a
 * second call, and it is not on this door: `invalidate(pkg)` above drops one
 * package, and the whole table goes only through `uci_state.clear`, which this
 * file neither imports (`api/uci.uc:42-45`) nor re-exports - a probe that needs
 * a block's first snapshot to miss reaches that module itself
 * (`packages/ci/probes/api/uci.uc:63`, used at `:281-285`).
 *
 * AND ZEROING `serial` WOULD NOT BE A RESET AT ALL. An entry carries the serial
 * it was remembered at (`api/uci_state.uc:219`) and `serve` demands EQUALITY
 * with the current one (`api/uci_state.uc:188`), so putting that counter back
 * to zero would leave every entry mismatched: the cache would empty itself in
 * silence, out of a call that promised to touch only the tallies.
 *
 * It answers nothing - what is being thrown away is read from `stats()` rather
 * than returned here. Nineteen call sites, every one of them in
 * `packages/ci/probes/api/uci.uc:266` through `:964`; nothing in the
 * running tree resets these, and the one reset that does not come through this
 * door goes to the module next door (`packages/ci/probes/api/ubus_uci.uc:92`).
 */
export function resetStats() {
	resetCacheStats();
};

// ------------------------------------------- §4.5's writes, under its names
//
// `api/uci_edit.uc` changes a section, `api/uci_commit.uc` decides whether the
// change becomes a file. The reasoning for each is beside the code there
// rather than copied here, where two copies would drift.

export function ensureSection(pkg, name, kind) {
	return writeEnsure(pkg, name, kind);
};

export function writeOptions(pkg, sec, wanted, managed) {
	return writeDiff(pkg, sec, wanted, managed);
};

export function listSet(pkg, sec, opt, values) {
	return writeListSet(pkg, sec, opt, values);
};

export function del(pkg, sec, opt) {
	return writeDel(pkg, sec, opt);
};

export function reorder(pkg, sec, index) {
	return writeReorder(pkg, sec, index);
};

export function rename(pkg, sec, name) {
	return writeRename(pkg, sec, name);
};

export function restoreInPlace(pkg, sec, previous) {
	return writeRestore(pkg, sec, previous);
};

export function commit(pkg) {
	return writeCommit(pkg);
};

export function revert(pkg) {
	return writeRevert(pkg);
};

export function changes(pkg) {
	return writeChanges(pkg);
};
