// The calls that CHANGE a section. §4.5's `ensureSection`, `writeOptions`,
// `listSet`, `del`, `reorder` and `rename`.
//
// EVERY ONE OF THEM IS ONE CURSOR, USED ONCE, THEN `save()`. §4.5 says "one
// cursor per write operation", and `save()` is what makes that work at all:
// "uci deltas are overlayed over the actual configuration file values so
// they're reflected by `get()`, `foreach()` etc. even if the underlying
// configuration files are not actually changed (yet)"
// (`ucode-src/lib/uci.c:1626-1628`). The alternative is spelled out ten lines
// on - "in case that neither sharing changes with other processes nor any
// revert functionality is required, changes may be committed directly using
// `commit()` instead, bypassing any delta record creation" (`:1636-1638`) -
// and §4.5 asks for both of the things that rules out: `revert(pkg)` is in its
// own table, and the point of the `bm.uci.commit` event is that the other
// daemon is watching. So a write here lands in `/tmp/.uci`, several accumulate
// there, and one `commit(pkg)` (`bm/api/uci_commit.uc`) turns them into a file.
//
// THE CONSEQUENCE THE `serial` EXISTS FOR. A saved-but-uncommitted write is
// reflected to the next fresh cursor while `/etc/config/<pkg>` has not been
// touched - so `(mtime, size)` report no change, and they are right. Nothing
// observable tells that apart from a correct cache except knowing that WE
// wrote, which is the serial `withCursor` bumps below.
//
// AND `save()` RESOLVES ITS PACKAGE THE WAY `commit()` DOES: the cursor's
// ALREADY-LOADED list, `err_return(UCI_ERR_NOTFOUND)` otherwise
// (`uci.c:1662-1666` -> `:1581-1589`). A `set` loads the package on the way
// through, so a write that CHANGED something saves - but a diff write that
// found everything already correct touched nothing, and its `save` answers
// null on a router and is reported as "the delta records could not be
// written". So `loadInto` is the first thing `withCursor` does, which is the
// shape rpcd uses per write call (`rpcd-src/uci.c:710`, `:793`, `:801`).
//
// ONE FACT NOT VENDORED HERE: that a later `load()` re-applies delta records
// another PROCESS left is libuci's, and libuci is not in this tree. What is
// quoted above is ucode's own documentation of its own `save()` - as far as a
// citation reaches from inside this repository. Marked rather than dressed up.
//
// THE PORT, WITH ITS REAL PATH. `writeOptions` is `writeSection` at
// `packages/bm-pppoe-pool/files/usr/share/ucode/bm/pppoe/ctl/network.uc:172-199`
// (moved there from the since-removed `pppoe/sections.uc` this file was ported
// from); §4.5 cites it as a bare `sections.uc:192-215` (the function minus its last
// three lines) and cites its sibling `putBack` as a bare `service.uc` when it
// is bm-WANBIND's, not bm-pppoe-pool's. Both reported.
// `packages/docs/layers.md#anchor:api-answers`: every export here is a write and never answers null - `refuse()`'s `{ok:false, reason}` covers every declined call, `{ok:true,...}` every one that landed.

import { err } from 'bm.lib.log';
import { nameOk, open, readSection } from 'bm.api.uci_cursor';
import { bookkeeping, renderValue, same } from 'bm.api.uci_render';
import { bump, invalidate } from 'bm.api.uci_state';

/** §4's second convention: a refusal this file decided on, never `null`. */
export function refuse(why) {
	return { ok: false, reason: why };
};

/** Put the package into this cursor, so `save`/`commit`/`revert` on it can
 * find it - the header's subject, and `api/uci_commit.uc`'s. On a cursor its
 * caller has just opened there is no stale copy for `load()` to discard
 * (`uci.c:397-401`), so this is purely the load `uc_uci_pkg_command` will not
 * do for itself. False is a package that would not load at all. */
export function loadInto(cur, pkg) {
	let done = null;

	try {
		done = cur.load(pkg);
	}
	catch (e) {
		done = null;
	}

	return (done === true);
};

/**
 * Open, load, apply, `save`, invalidate, bump. `apply(cur)` answers false to
 * abandon the write, and abandoning it is real: nothing is saved, the cursor is
 * dropped, and its in-memory changes go with it. The cursor is never handed to
 * a caller - F06 closed at the only door that could reopen it.
 */
export function withCursor(pkg, what, apply) {
	if (!nameOk(pkg))
		return refuse('a package name is ^[a-z_]+$, not ' + sprintf('%J', pkg));

	let cur = open();

	if (cur === null)
		return refuse(what + ': /etc/config could not be opened');

	if (!loadInto(cur, pkg))
		return refuse(what + ': ' + pkg + ' would not load, so nothing was written');

	let done = false;

	try {
		done = apply(cur);
	}
	catch (e) {
		err('uci.' + what + ' on ' + pkg + ' raised: ' + e);

		done = false;
	}

	if (done !== true)
		return refuse(what + ': the write was abandoned, and nothing was saved');

	let saved = null;

	try {
		saved = cur.save(pkg);
	}
	catch (e) {
		saved = null;
	}

	if (saved !== true)
		return refuse(what + ': the delta records could not be written to /tmp/.uci');

	invalidate(pkg);

	return { ok: true, serial: bump() };
};

/**
 * The section exists, and this says whether it had to be made.
 *
 * libuci APPENDS a section it is asked to create (`uc_uci_add`, `uci.c:880-`;
 * `set` with three arguments, `:1014-`), so a caller that needs a position kept
 * must never delete and re-create - it uses `writeOptions` on the section that
 * is there, or `api/uci_restore.restoreInPlace`. Said here because this is the
 * function that looks like the convenient way to do the wrong thing.
 *
 * A SECTION OF THAT NAME AND A DIFFERENT TYPE IS A REFUSAL, not an `ok:true`
 * with someone else's type on it. It used to answer
 * `{ok:true, created:false, type: existing['.type']}` for any section it
 * found, so a caller that asked to ensure a `zone` and met a `forwarding`
 * called `bmz_3` was told yes, and then wrote zone options onto a forwarding.
 * libuci cannot change a section's type in place (`uci_set` with three
 * arguments creates, it does not retype), so there is nothing this function
 * could do to honour the request - and the caller has to know that the name it
 * chose is taken. `found` carries the type that is actually there. Reported by
 * a T30 critic and refuted-then-confirmed in the second round. */
export function ensureSection(pkg, name, kind) {
	if (type(name) != 'string' || !length(name) || type(kind) != 'string' || !length(kind))
		return refuse('ensureSection needs a section name and a type');

	let existing = readSection(pkg, name);

	if (existing !== null) {
		let found = existing['.type'];

		if (found !== kind)
			return refuse('ensureSection: ' + pkg + '.' + name + ' is already a ' + sprintf('%J', found) +
				', not a ' + sprintf('%J', kind) + '; libuci cannot retype a section in place, so this name is taken');

		return { ok: true, created: false, type: found };
	}

	let answer = withCursor(pkg, 'ensureSection', (cur) => (cur.set(pkg, name, kind) === true));

	return answer.ok ? { ok: true, created: true, type: kind } : answer;
};

/** One option, or - with `opt` null or omitted - the whole section. Two
 * arguments to `delete` removes the section, three the option
 * (`uci.c:1121-1125`). */
export function del(pkg, sec, opt) {
	if (type(sec) != 'string' || !length(sec))
		return refuse('del needs a section');

	if (opt !== null && (type(opt) != 'string' || bookkeeping(opt)))
		return refuse('del needs an option name, or null for the whole section');

	return withCursor(pkg, 'del', (cur) => ((opt === null)
		? (cur.delete(pkg, sec) === true)
		: (cur.delete(pkg, sec, opt) === true)));
};

/** Whether `managed` names this key - §4.5's "the set of option names this
 * caller owns", spelled as an array because that is the shape every caller
 * already has. */
function manages(managed, key) {
	for (let one in managed) {
		if (one == key)
			return true;
	}

	return false;
}

/**
 * The diff write: `pppoe/ctl/network.uc:172-199`'s `writeSection` semantics, with
 * §4.5's two refusals.
 *
 * `managed` is the set of option names this caller owns. A key outside it is
 * NOT TOUCHED in either direction, and the reason is at
 * `wanbind/ctl/bind.uc:236-241`: written field by field, a refused edit
 * silently dropped an option somebody else's tooling had put there and added
 * two to a hand-written section that had neither.
 *
 * SO A `wanted` KEY OUTSIDE `managed` IS REFUSED, not quietly skipped. The
 * ported original drives BOTH halves off `managed` and pulls the value out of
 * `wanted` (`sections.uc:201`, `for (let option in managed)`), which makes an
 * unowned key a no-op - and a no-op is the wrong answer here, because §4's
 * third convention is that a write the caller was told landed has landed.
 * `wanted` is therefore a subset of `managed`, and "never touches unmanaged
 * keys" is a property of the call rather than of a loop. (The loop itself
 * moved with the port: `for (let option in managed)` is `network.uc:180` now.)
 *
 * `''` IS REFUSED, which is the row §4.5 exists to carry: `set(config,
 * section, option, '')` DELETES the option - "a value of `\"\"` (empty string)
 * can be used to delete an existing option" (`uci.c:964-965`), demonstrated at
 * `:1010-1011`. A controller writing `''` in the belief it is writing an empty
 * value has written a removal, and the read-back agrees with it. §4.5 cites
 * `:995-1009`, which is the `@returns` line and half the `@example`; reported.
 *
 * A section that is not there is refused rather than created: this call is
 * given no section TYPE and could only guess one. `ensureSection` creates.
 */
export function writeOptions(pkg, sec, wanted, managed) {
	if (type(sec) != 'string' || !length(sec) || type(wanted) != 'object' ||
	    type(managed) != 'array')
		return refuse('writeOptions needs a section, a wanted object and a managed list');

	let render = {};

	for (let key in wanted) {
		if (bookkeeping(key))
			return refuse("writeOptions refused '" + key + "': a key starting '.' is uci's own bookkeeping, not an option");

		if (!manages(managed, key))
			return refuse("writeOptions refused '" + key + "': it is not in managed[], and this call never touches an option its caller does not own");

		let value = renderValue(wanted[key]);

		if (value === null)
			return refuse("writeOptions refused '" + key + "': " + type(wanted[key]) + ' is not a value uci can hold');

		if (type(value) == 'string' && !length(value))
			return refuse("writeOptions refused '" + key + "': set(..., '') DELETES the option (uci.c:964-965) - remove it with del(), or write a value");

		render[key] = value;
	}

	let stored = readSection(pkg, sec);

	if (stored === null)
		return refuse('writeOptions: ' + pkg + '.' + sec + ' is not there - ensureSection creates it');

	let changed = [];
	let removed = [];

	let answer = withCursor(pkg, 'writeOptions', (cur) => {
		for (let key in render) {
			if (same(exists(stored, key) ? stored[key] : null, render[key]))
				continue;

			if (cur.set(pkg, sec, key, render[key]) !== true)
				return false;

			push(changed, key);
		}

		for (let key in managed) {
			if (bookkeeping(key) || exists(render, key) || !exists(stored, key))
				continue;

			if (cur.delete(pkg, sec, key) !== true)
				return false;

			push(removed, key);
		}

		return true;
	});

	return answer.ok
		? { ok: true, changed: changed, removed: removed, serial: answer.serial }
		: answer;
};

/** A uci list, whole. An empty list is a DELETE of the option rather than an
 * option holding nothing, because uci cannot write the second
 * (`option_to_uval`, `uci.c:517-540`, builds an array only out of a list that
 * has elements) - spelled out here so a caller reads the decision instead of
 * discovering it. */
export function listSet(pkg, sec, opt, values) {
	if (type(opt) != 'string' || bookkeeping(opt) || type(values) != 'array')
		return refuse('listSet needs an option name and an array');

	if (!length(values))
		return del(pkg, sec, opt);

	let rendered = renderValue(values);

	if (rendered === null)
		return refuse("listSet refused '" + opt + "': every item must be a non-empty string, an int or a bool");

	return withCursor(pkg, 'listSet', (cur) => (cur.set(pkg, sec, opt, rendered) === true));
};

/** Move a section to a position - the one call in §4.5 whose whole subject is
 * file order (`uc_uci_reorder`, `uci.c:1509-`; `uci_reorder_section` at
 * `ucode-src/lib/uci.c:1540`). */
export function reorder(pkg, sec, index) {
	if (type(sec) != 'string' || !length(sec) || type(index) != 'int' || index < 0)
		return refuse('reorder needs a section and a position from 0');

	return withCursor(pkg, 'reorder', (cur) => (cur.reorder(pkg, sec, index) === true));
};

/** Rename the SECTION (`uci.c:1341-1342`). `rename` with FOUR arguments
 * renames an option instead (`:1337-1339`); that arity is deliberately not
 * offered, because nothing
 * in this tree renames an option and an api taking both would be one missing
 * argument away from renaming the wrong thing. */
export function rename(pkg, sec, name) {
	if (type(sec) != 'string' || !length(sec) || type(name) != 'string' || !length(name))
		return refuse('rename needs a section and a new name');

	return withCursor(pkg, 'rename', (cur) => (cur.rename(pkg, sec, name) === true));
};
