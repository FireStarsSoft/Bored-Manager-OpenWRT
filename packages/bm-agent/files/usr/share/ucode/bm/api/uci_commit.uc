// The calls that decide whether a change becomes a FILE: `commit`, `revert`,
// `changes` - and `restoreInPlace`, which is the one caller that must always
// finish with a commit of its own.
//
// `bm/api/uci_edit.uc` writes delta records into `/tmp/.uci` and never touches
// `/etc/config`; this file is where a flash cycle is spent. The seam is
// exactly that: what may be written, against whether it lands.
//
// `commit` AND `revert` LOAD THE PACKAGE INTO THEIR OWN CURSOR FIRST (`changes`
// is the exception, and says why on itself). That is not belt and braces - it
// is the difference between committing and doing nothing.
// `commit`, `revert` and `save` all route through `uc_uci_pkg_command`
// (`ucode-src/lib/uci.c:1662-1666`, `:1699-1703`, `:1737-1741`), which resolves
// the named package with `uci_lookup_package` over the cursor's ALREADY-LOADED
// list and `err_return(UCI_ERR_NOTFOUND)`s when it is not there
// (`:1581-1589`): there is no `uci_load` anywhere in that function. A FRESH
// CURSOR HAS LOADED NOTHING, so `cursor().commit(pkg)` answers null on a
// router and /etc/config is left exactly as it was - with the delta records
// still pending, for whoever commits next to apply at a moment nobody chose.
// The doc-comments say it in words at `:1682` and `:1718` ("Returns null on
// error, e.g. if the requested configuration was not loaded"), and the two
// functions in the same file that DO work from a fresh cursor say it in code:
// `uc_uci_foreach` (`:1961-1969`) and `changes_to_uval` (`:1790-1800`) each
// call `uci_load` themselves precisely because lookup does not.
//
// THE SHAPE IS RPCD'S. `rpc_uci_apply_config` is `uci_load(cursor, config,
// &p)` then `uci_commit(cursor, &p, false)` then `uci_unload`
// (`rpcd-src/uci.c:1447-1452`, the same three at `:1346-1349`), against a
// write path that loaded, `uci_save`d and unloaded in an earlier ubus call
// (`:710`, `:793`, `:801`). That is this file and `api/uci_edit.uc`, in C, in
// the daemon LuCI's Save and Apply goes through.
//
// ONE FACT STILL NOT VENDORED: that `uci_load` re-applies the saved delta
// records another cursor left in `/tmp/.uci` is libuci's, and libuci is not in
// this tree (`api/uci_edit.uc` marks the same gap). rpcd above depends on it
// exactly as this file does, which is as far as a citation reaches from
// inside this repository. Marked rather than dressed up.

// WHAT THE THREE FUNCTIONS HERE ANSWER, per
// `packages/docs/layers.md#anchor:api-answers`, because this is the file whose failures a controller acts on:
//
//   a value    `{ok:true, serial, …}` - the flash cycle was spent, or the delta
//              records were thrown away - and `changes` answers its list.
//   a refusal  `{ok:false, reason}` from `bm/lib/errors.uc:65`. THIS FILE
//              DECLINED TO ASK, and there is exactly one road to it in each
//              function: a package name that is not `^[a-z_]+$`. Retrying will
//              be refused forever; the call is what has to change.
//   `null`     uci did not answer. No cursor, a package that would not load
//              into the committing cursor, a `commit()` that did not land on a
//              read-only overlay or a full flash. RETRY, FALL BACK, OR TELL AN
//              OPERATOR - the router is in a state nobody chose, which is the
//              opposite response to the one above. Every one of them is logged,
//              because each is an error rather than an absence.
//
// A CALLER MUST TEST `=== null` BEFORE IT READS `.ok`. `null.ok` is not false
// in ucode, it RAISES - "left-hand side expression is null"
// (`ucode-src/vm.c:1204-1207`) - and that exception is the whole reason these
// two may not be one value: the branch that used to guess now stops.

import { err } from 'bm.lib.log';
import { refusal } from 'bm.lib.errors';
import { matchText as match } from 'bm.lib.pattern';
import { procSelfStatus } from 'bm.api.fs';
import { nameOk, open, readSection } from 'bm.api.uci_cursor';
import { bookkeeping } from 'bm.api.uci_render';
import { del, loadInto, withCursor } from 'bm.api.uci_edit';
import { bump, current, invalidate } from 'bm.api.uci_state';
import { attached } from 'bm.api.uci_events';

/**
 * A refusal this file decided on: the one argument it will not take.
 *
 * `api/uci_edit.refuse` is the same shape and is deliberately no longer
 * imported, for one reason: a refusal here is built by `bm/lib/errors.refusal`
 * and LOGGED as well as returned, and a call nobody may usefully retry is
 * exactly the failure that must still reach an operator when its caller drops
 * the value.
 */
function refuse(why) {
	err('uci refused: ' + why);

	return refusal(why);
}

/**
 * A WRITE THAT DID NOT LAND. Logged, and answered as a shape.
 *
 * `unread` below is for a READ that got no answer, and returns `null` because
 * a read has nothing else to say. A write does:
 * `packages/docs/layers.md#anchor:api-answers` - "a write is not a read and
 * never answers null" - because the caller's next question is always "did it
 * happen", and `null` is the one value that cannot answer it. This helper
 * exists because that distinction was lost once, in this file: `commit` began
 * answering `unread(...)` for a flash that would not take the write, and
 * `packages/bm-agent/files/usr/share/ucode/bm/api/dnsmasq.uc:633` read `.ok`
 * off it and raised.
 */
function didNotLand(why) {
	err('uci: ' + why);

	return refusal(why);
}

/**
 * uci did not answer: said in `logread`, answered as `null`.
 *
 * The sentence is the whole point of the helper. A `null` carries no reason, so
 * the reason reaches an operator here or nowhere - and these are the sentences
 * somebody reads at three in the morning to learn that the flash is full.
 */
function unread(why) {
	err('uci: ' + why);

	return null;
}

/**
 * This process's pid, or null - read once and kept, because it cannot change.
 *
 * ucode has no `getpid`; the name appears nowhere in `ucode-src/lib.c`, so the
 * only road to it is `/proc/self/status` through `api/fs.procSelfStatus`. It
 * rides on the `bm.uci.commit` event as INFORMATION ONLY - a line in `logread`
 * saying which daemon committed. NOTHING FILTERS ON IT: a receiver that
 * ignored its own commit would have to be right about which process it is, and
 * a process that invalidates an entry it had already invalidated pays one
 * re-read. That is why null is allowed to be the answer at all - the fake
 * `/proc` seeds nothing (`api/fs.uc:191-195`), so it is null in every probe.
 */
let pid = null;
let pidRead = false;

function pidOfSelf() {
	if (pidRead)
		return pid;

	pidRead = true;

	for (let line in (type(procSelfStatus()) == 'string') ? split(procSelfStatus(), '\n') : []) {
		// Anchored, first match wins: `PPid:` and `TracerPid:` both contain
		// `Pid:` as a substring, so an unanchored search over the whole file is
		// one reordering of /proc away from reporting the parent's.
		let found = match(line, /^Pid:[^0-9]*([0-9]+)/);

		if (found) {
			let n = int(found[1]);

			pid = (type(n) == 'int') ? n : null;
			break;
		}
	}

	return pid;
};

/**
 * Turn the delta records into a file. §4.5's `commit` row.
 *
 * `{ok:true, serial, emitted}`, a refusal for a package name this will not
 * build a call out of, or `null` for every road on which uci did not answer:
 * no cursor, a package that would not load, a commit that did not land. THOSE
 * THREE USED TO BE REFUSALS TOO, and they are not: a caller cannot fix a full
 * flash by fixing its call, and telling it to is how a controller ends up
 * reporting a configuration error for a router that simply has no room left.
 * The sentence each of them used to carry is now in `logread` instead of in a
 * value nobody could act on correctly.
 *
 * A read-only overlay is what `commit()` answering null looks like from here
 * ("returns `null` on error", `ucode-src/lib/uci.c:1682`): /etc/config is left
 * exactly as it was, and the whole question on the far side of one is what the
 * NEXT pass reads - which is why the entry is invalidated whichever way it
 * went.
 *
 * On success the serial moves, the entry goes, and - ONLY when a bus is
 * attached - `bm.uci.commit` is emitted so the other daemon's cache
 * invalidates too. With no bus (`bmctl`, rpcd's `ctl/status`) nothing is
 * emitted and `emitted:false` says so; a CLI commit is then bounded by `TTL`.
 *
 * NO PROCD TRIGGER. Reload is the caller's job (§4.5): a commit that reloaded
 * netifd would reload it once per section of a batch, and the only place that
 * knows when a reload is worth paying for is the controller.
 */
export function commit(pkg) {
	if (!nameOk(pkg))
		return refuse('commit: a package name is ^[a-z_]+$, not ' + sprintf('%J', pkg));

	let cur = open();

	if (cur === null)
		return didNotLand('commit(' + pkg + '): /etc/config could not be opened, so nothing was written');

	invalidate(pkg);

	if (!loadInto(cur, pkg))
		return didNotLand('commit(' + pkg + '): ' + pkg + ' would not load into the committing cursor, so nothing was written and the delta records are still pending in /tmp/.uci');

	let done = null;

	try {
		done = cur.commit(pkg);
	}
	catch (e) {
		done = null;
	}

	if (done !== true) {
		// A REFUSED COMMIT MUST NOT LAND LATER. The delta records are in
		// /tmp/.uci and `commit()` "merges ... existing delta records in the
		// cursors configured delta directory" (`uci.c:1671-1674`), so the next
		// commit of this package BY ANYBODY - a CLI `uci commit`, LuCI's
		// Apply, the other daemon - would write what the caller has just been
		// told did not happen, interleaved with somebody else's change. On the
		// same cursor, which has the package loaded, that is one `revert`.
		let cleared = false;

		try {
			cleared = (cur.revert(pkg) === true);
		}
		catch (e) {
			cleared = false;
		}

		return didNotLand('commit(' + pkg + ') did not land - a read-only overlay or a full flash leaves /etc/config exactly as it was' +
			(cleared
				? '; the pending delta records were reverted, so nothing lands later'
				: '; AND THE DELTA RECORDS COULD NOT BE REVERTED - the next commit of ' + pkg + ' by anybody will apply them'));
	}

	let serial = bump();
	let bus = attached();

	if (bus === null)
		return { ok: true, serial: serial, emitted: false };

	let sent = false;

	try {
		sent = (bus.event('bm.uci.commit', { package: pkg, serial: serial, pid: pidOfSelf() }) === true);
	}
	catch (e) {
		err('uci.commit: the bm.uci.commit event raised: ' + e);

		sent = false;
	}

	return { ok: true, serial: serial, emitted: sent };
};

/** Throw this package's delta records away. `revert` with no argument reverts
 * everything loaded (`uci.c:1712-1714`) and this never omits it - but the
 * entry goes and the serial moves either way, because a caller reverting is a
 * caller whose idea of the router has just been proved wrong.
 *
 * `{ok:true, serial}`, a refusal for a name that is not `^[a-z_]+$`, or `null`
 * on `commit`'s three roads: no cursor, a package that would not load, a
 * `revert()` that did not complete. A revert that did not happen is the one
 * failure a caller must not shrug at - the delta records are still pending and
 * the next commit BY ANYBODY applies them - so it is logged on every road. */
export function revert(pkg) {
	if (!nameOk(pkg))
		return refuse('revert: a package name is ^[a-z_]+$, not ' + sprintf('%J', pkg));

	let cur = open();

	if (cur === null)
		return didNotLand('revert(' + pkg + '): /etc/config could not be opened, so the delta records are still pending in /tmp/.uci');

	invalidate(pkg);
	bump();

	// The header's rule, for the same reason: `revert` is the third caller of
	// `uc_uci_pkg_command` and resolves the package the same way, so a fresh
	// cursor reverts nothing and says null.
	if (!loadInto(cur, pkg))
		return didNotLand('revert(' + pkg + '): ' + pkg + ' would not load into the reverting cursor, so the delta records are still pending in /tmp/.uci');

	let done = null;

	try {
		done = cur.revert(pkg);
	}
	catch (e) {
		done = null;
	}

	return (done === true)
		? { ok: true, serial: current() }
		: unread('revert(' + pkg + ') did not complete, so the delta records are still pending in /tmp/.uci and the next commit of ' + pkg + ' by anybody will apply them');
};

/** What is pending for this package - "originating both from the cursors
 * associated delta directory and yet unsaved cursor changes"
 * (`uci.c:1835-1837`). `[]` is nothing pending; null is a package that would
 * not load, which is §4's second convention again.
 *
 * AND A NAME THAT IS NOT `^[a-z_]+$` IS A REFUSAL, WHICH IT USED TO ANSWER AS
 * NULL. The two readings are opposite instructions: `api/uci_text.importPackage`
 * treats this null as "the package a restore is about to create" and goes ahead
 * (`api/uci_text.uc:541-544`), so a misspelt name answering null would have
 * been read as an empty pending list and the restore would have run against a
 * package nobody checked. It is now the one thing this function declines.
 *
 * THE ONE CALL HERE THAT NEEDS NO `loadInto`: `changes_to_uval` looks the
 * package up and calls `uci_load` itself when the lookup found nothing
 * (`uci.c:1790-1800`), which is exactly what `uc_uci_pkg_command` does not do.
 * Left as it is so the difference between the two is visible rather than
 * papered over by a load on every path.
 *
 * TWO OF THE THREE NULLS ARE NOT LOGGED. A cursor that would not open has
 * already said so at `api/uci_cursor.open`, and a package that would not load
 * is the absence `importPackage` reads it as - a `bm_pppoe` that no pool has
 * created yet is not a failure, and a line per snapshot saying so would bury
 * the ones that are. The third, a `changes()` that RAISED, is an error and is
 * logged where it is caught. */
export function changes(pkg) {
	if (!nameOk(pkg))
		return refuse('changes: a package name is ^[a-z_]+$, not ' + sprintf('%J', pkg));

	let cur = open();

	if (cur === null)
		return null;

	let all = null;

	try {
		all = cur.changes(pkg);
	}
	catch (e) {
		// The one null out of this function that IS logged. `changes_to_uval`
		// loads the package itself and answers a plain null when it will not
		// load (`uci.c:1790-1800`), so a raise on this line is not that absence
		// - and `api/uci_text.importPackage` reads the absence as "the package a
		// restore is about to create" and writes, which is precisely the road
		// that must not be taken on an error nobody was told about.
		return unread('changes(' + pkg + ') raised: ' + e);
	}

	if (type(all) != 'object')
		return null;

	return (type(all[pkg]) == 'array') ? all[pkg] : [];
};

