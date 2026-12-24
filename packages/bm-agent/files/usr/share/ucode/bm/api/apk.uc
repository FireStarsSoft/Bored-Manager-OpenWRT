// apk, the one package manager this tree drives. §4.19.
//
// `apk upgrade` IS UNPRODUCIBLE BY CONSTRUCTION, and that is the first thing
// to say because it is the reason several other things here look the way they
// do. An `apk upgrade` on a router mid-session replaces the kernel, the shell
// and the very ucode this process is executing while somebody is watching over
// SSH or over the app - it is how a remote router is bricked, and it is not a
// repair anything above this layer may ask for by accident. So it is not
// refused at run time; it cannot be SPELLED:
//
//   1. NO FUNCTION HERE TAKES A VERB. `'add'`, `'del'` and `'update'` appear
//      as literals, once each, and `'list'` is spelled by
//      `bm.api.shell_argv.apkListInstalled` rather than here at all. No
//      parameter anywhere reaches argv[1].
//   2. NO FUNCTION HERE TAKES AN OPTION EITHER. The two options this tree may
//      pass - `--allow-untrusted`, `--force-reinstall` - are constants below,
//      and what a caller hands in is a BOOLEAN per option. A boolean cannot
//      carry `--upgrade`.
//   3. AND THE ITEMS CANNOT BE OPTIONS. `ITEM` (`bm/api/apk_items.uc`) begins
//      `^[A-Za-z0-9]`, so no item may start with `-`: neither `-u` nor
//      `--upgrade` nor `--force-refresh` can enter an argv. EVERY
//      caller-supplied word goes through it - `add`'s and `del`'s lists, and
//      `installed`'s single name - BEFORE any argv is built (§4.19).
//
// The third point is not belt-and-braces. `--upgrade` is an OPTION OF `apk
// add`, not only a verb of its own - `OPT(OPT_ADD_upgrade, APK_OPT_SH("u")
// "upgrade")`, in the context of the hunk OpenWrt's own patch adds to
// `src/app_add.c` (`openwrt-src/package/system/apk/patches/0100-add-add-force-reinstall-option.patch:18`)
// - so a file that guarded the verb and let an item through as `-u` would have
// satisfied §4.19's sentence and not its intent. `bm.api.shell_argv`'s
// `APK_VERB` is the outer door on the verb; this file is the inner one, and
// the only one covering the option.
//
// `installed` IS NAMED IN POINT 3 BECAUSE IT WAS THE DOOR LEFT OPEN. It handed
// its argument straight to `apkListInstalled`, whose `WORD` carries `-` in its
// first character class, so `apk.installed('--upgrade')` really did build
// `[ 'apk', 'list', '--installed', '--upgrade' ]` - argv[1] still the
// read-only `list`, so not a brick, but point 3 was false as written. Found by
// a T26 refuter, measured, closed by running the name through `validated()`.
//
// SO §4.19'S "UNPRODUCIBLE" IS A PROPERTY OF `bm.api.apk`, NOT OF THE TREE:
// `bm.api.shell_argv.apk([ 'add', '-u' ])` builds `apk add -u` today, because
// `words()` shape-checks only args[0] against `APK_VERB`. Measured, and pinned
// by an assertion in `packages/ci/probes/api-apk.uc` so a change on either
// side is deliberate. Nothing outside `bm/api/apk*` imports that builder
// today, but the exposure is real for M3: its update controller already cannot
// reach `add()` with the absolute paths it passes (see `validated` below), and
// the builder is the easiest escape. Reported with T26 - `api/shell_argv.uc`
// is T12's file, not this one's.
//
// NO LOOP IS ASSUMED (§4.19, §1.4). `add()` blocks its caller for up to five
// minutes and may sleep three seconds in the middle - correct inside
// `loop.task`'s forked child, whose whole body is one of these calls [F07],
// and correct in `bmctl`; never correct on a daemon's own uloop thread. And
// `timeoutMs` is NOT a fence inside a daemon anyway [D44, open item O23]:
// `system()`'s timeout is defeated by any other child of the process exiting
// inside the window (`ucode-src/lib.c:4020-4037`, measured in
// `api/shell.uc:35-49`).
//
// THREE NEIGHBOURS, one deviation, recorded in all their headers: the lock
// retry and the unknown-option reading are `bm/api/apk_run.uc`, the `df`
// reader behind `freeKb` is `bm/api/apk_space.uc`, the `ITEM` rule point 3
// rests on is `bm/api/apk_items.uc`, and every caller still writes
// `apk.add(...)`, `apk.attach(...)` and `apk.freeKb(...)` as §4.19 says.

import { attach as attachRun, attempt, envelope, rejectedTheOption } from 'bm.api.apk_run';
import { refuse, validated, validatedFiles } from 'bm.api.apk_items';
import { isRefusal } from 'bm.lib.errors';
import { apkListInstalled, apkArchitecture } from 'bm.api.shell_argv';
import { capture } from 'bm.api.shell';
import { freeKb as spaceFreeKb } from 'bm.api.apk_space';
import { debug } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

// The only two options this tree may hand apk, as constants rather than as
// anything a caller can spell. `--force-reinstall` is OpenWrt's own patch to
// apk-tools and landed in 25.12.3, which is why a router that has never heard
// of it is a case here rather than a bug.
const ALLOW_UNTRUSTED = '--allow-untrusted';
const FORCE_REINSTALL = '--force-reinstall';

// `update.uc:211-214` - five minutes for an install; two for an index refresh
// over whatever uplink the router has.
//
// THE ROUTER'S CEILING IS THE ONLY ONE. Module 3.6.0 ran `apk add` itself over
// SSH with a three-minute ceiling of its own, so the same slow install aborted
// at three minutes through the app and ran to five through `bmctl`; §4.19 picked
// the router's and writes this default as `timeoutMs=300000` in so many words.
// From module 3.7.0 the app's setup install is this router's own
// `install_package`, and the app waits these ceilings out rather than keeping
// one of its own (`INSTALL_TIMEOUT_MS` in `openwrt/main/setup/install.ts`).
const ADD_MS = 300000;
const UPDATE_MS = 120000;

// §4.1's ceiling for a short read; `apk list --installed <name>` is one.
const SHORT_MS = 5000;

const DIGIT = /^[0-9]$/;

/** The waiter `bm/api/apk_run.uc` uses for the lock retry, injected in one
 * call so a caller never has to know the file is split. */
export function attach(deps) {
	return attachRun(deps);
};

/** `apk add [--allow-untrusted] [--force-reinstall] <name>...`. Both flags are
 * BOOLEANS here; the two strings are this file's own constants. */
function addArgs(untrusted, forced, names) {
	let out = [ 'add' ];

	if (untrusted)
		push(out, ALLOW_UNTRUSTED);

	if (forced)
		push(out, FORCE_REINSTALL);

	for (let one in names)
		push(out, one);

	return out;
}

/** `apk del <name>...`. */
function delArgs(names) {
	let out = [ 'del' ];

	for (let one in names)
		push(out, one);

	return out;
}

/**
 * `{code, out, lockedRetry, optionRejected}`, or null when nothing was asked.
 *
 * `out` IS BOTH STREAMS INTERLEAVED AND ITS LAST LINE IS NOT THE CAUSE - the
 * envelope's own doc in `bm/api/apk_run.uc` says why, and every function here
 * answers through it.
 *
 * `forceReinstall` is tried FIRST and falls back to a plain add when apk
 * reports it as an unknown option - the order module 3.6.0's own setup install
 * ran it in, for its reason: "forced first, because that is what 'install it
 * again' has to mean for a package apk already lists", and a router older than
 * 25.12.3 has no such option, so the plain command is then the whole of what
 * that router can do. `optionRejected:true` is what a caller renders its
 * warning from; without it a repair reports success for having changed nothing.
 *
 * WHEN THE PLAIN RETRY ITSELF COULD NOT BE ASKED, the forced attempt's `code`
 * and `out` are answered with `optionRejected:true` beside them. That code is
 * non-zero by construction - it is how this branch was reached - so the caller
 * still sees a failure, and the flag still records what was learned.
 */
export function add(items, options) {
	let names = validated('add', items);

	// `isRefusal`, NOT `=== null`. `validated` answers a refusal SHAPE now, and a
	// shape is TRUTHY: the old test let a refusal through as if it were a list of
	// names, and `addArgs` then built an argv out of an object. `api/apk_items.uc`
	// says so in its own header; this is the call site that had to change with it.
	if (isRefusal(names))
		return names;

	let opts = (type(options) == 'object') ? options : {};
	let untrusted = (opts.allowUntrusted === true);
	let ms = (type(opts.timeoutMs) == 'int' && opts.timeoutMs > 0) ? opts.timeoutMs : ADD_MS;

	if (opts.forceReinstall !== true)
		return envelope(attempt(addArgs(untrusted, false, names), ms), false);

	let forced = attempt(addArgs(untrusted, true, names), ms);

	if (forced === null)
		return null;

	if (!rejectedTheOption(forced))
		return envelope(forced, false);

	debug('apk.add: this router has no ' + FORCE_REINSTALL + ' (it arrived in OpenWrt 25.12.3); adding plainly instead');

	let plain = attempt(addArgs(untrusted, false, names), ms);

	if (plain === null)
		return envelope(forced, true);

	// Through `envelope` like every other road out, so that "there is one
	// constructor" is a property of this file rather than of three careful
	// returns - `lockedRetry` is the OR of both attempts, because a caller
	// asking "did anything wait on the database" means either of them.
	return envelope({
		code: plain.code,
		out: plain.out,
		lockedRetry: (forced.lockedRetry || plain.lockedRetry)
	}, true);
};

/**
 * `apk add --allow-untrusted <path>...` for archives already on this router.
 * Same envelope as `add`, same lock retry, same timeout.
 * `options.remove` names packages to exclude in the same solver transaction;
 * only plain package names are accepted, never flags, paths or constraints.
 *
 * THE SECOND DOOR, AND WHY IT IS A DOOR AND NOT AN OPTION ON THE FIRST (D142,
 * T38). `apk add` takes two kinds of operand and they need two validators:
 * `add` above takes package NAMES out of the index and refuses anything with
 * a leading `/`, which is the only thing keeping an option out of that argv
 * (`bm/api/apk_items.uc:79-86`). This one takes PATHS - `.apk` files this
 * router downloaded and hashed, or ones out of its own rollback store - and
 * refuses anything that is not one. Widening the first validator to accept
 * both was the alternative and was refused, because one validator answering
 * for two operand kinds is one validator answering for neither.
 *
 * `--allow-untrusted` IS NOT OPTIONAL HERE AND IS NOT A PARAMETER. An archive
 * on disk carries no index signature for apk to check - that is what makes it
 * a file rather than a name - so an `addFiles` without the flag would refuse
 * every call it was ever going to get. The trust is established BEFORE this
 * function: the update controller compares a sha256 against a hash out of a
 * usign-verified manifest, and the rollback path reinstalls archives that
 * went through that same check on the way in
 * (`bm/agent/ctl/stash.uc:23-31`). Saying so here rather than letting a
 * caller pass `allowUntrusted:false` is the honest shape: the flag is not a
 * choice this layer offers, it is what this door IS.
 *
 * NO `--force-reinstall` EITHER. Adding a specific archive file already means
 * "install this exact thing"; apk has no index entry to prefer over it, and
 * the option's fallback dance (`add` above) exists for a router older than
 * 25.12.3 that would reject the flag. Nothing needs it here, so nothing sends
 * it, and there is no `optionRejected` road: the envelope's flag is always
 * false, as it is for `update`.
 */
export function addFiles(paths, options) {
	let files = validatedFiles('addFiles', paths);

	if (isRefusal(files))
		return files;

	let opts = (type(options) == 'object') ? options : {};
	let ms = (type(opts.timeoutMs) == 'int' && opts.timeoutMs > 0) ? opts.timeoutMs : ADD_MS;
	// A package absent from the rollback set can require the newer agent.
	// Exclude it in this SAME transaction; a separate `apk del` could remove
	// working dependants before a failed install has even been resolved.
	let remove = opts.remove ?? [];
	if (type(remove) != 'array')
		return refuse('addFiles', 'remove must be an array of package names');
	for (let name in remove) {
		if (type(name) != 'string' || length(name) > 121 || !match(name, /^[A-Za-z0-9][A-Za-z0-9._+-]*$/))
			return refuse('addFiles', 'invalid package removal name: ' + sprintf('%J', name));
		push(files, '!' + name);
	}

	return envelope(attempt(addArgs(true, false, files), ms), false);
};

/** `apk update` - the index refresh, same envelope, same lock retry.
 * `optionRejected` is always false: there is no option here to reject. */
export function update(options) {
	let opts = (type(options) == 'object') ? options : {};
	let ms = (type(opts.timeoutMs) == 'int' && opts.timeoutMs > 0) ? opts.timeoutMs : UPDATE_MS;

	return envelope(attempt([ 'update' ], ms), false);
};

/** `apk del <name>...`, same envelope. No `--allow-untrusted`: a removal
 * verifies nothing, so there is no signature check to waive. */
export function del(items, options) {
	let names = validated('del', items);

	if (isRefusal(names))
		return names;

	let opts = (type(options) == 'object') ? options : {};
	let ms = (type(opts.timeoutMs) == 'int' && opts.timeoutMs > 0) ? opts.timeoutMs : ADD_MS;

	return envelope(attempt(delArgs(names), ms), false);
};

/**
 * Does a line of this output name `name` at some version?
 *
 * BY STRING COMPARISON, NOT BY A REGEX BUILT FROM `name`. The builder's `WORD`
 * lets a package name carry `.`, `+` and `-`, every one of which means
 * something else inside a POSIX ERE - `apkListInstalled` would happily build
 * `apk list --installed lua+.`, and a pattern compiled from that name would
 * match packages it does not name. `<name>-` followed by a digit is apk's own
 * `name-version` join, and `substr` decides it.
 */
function listsPackage(out, name) {
	let head = name + '-';

	for (let line in split(type(out) == 'string' ? out : '', '\n')) {
		let row = trim(line);

		if (substr(row, 0, length(head)) != head)
			continue;

		if (match(substr(row, length(head), 1), DIGIT))
			return true;
	}

	return false;
}

/**
 * Is this package installed? true, false, or null.
 *
 * VERIFY ON ROUTER (§4.19). apk 3.0.5's database is a binary ADB
 * (`openwrt-src/package/system/apk/Makefile:11` pins the version; apk's source
 * is not vendored here), so what `apk list --installed <name>` prints, and
 * what it exits with when nothing matches, are read from no file in this
 * repository. `listsPackage` above assumes the `name-version …` line apk 3
 * prints and nothing more.
 *
 * A NON-ZERO STATUS IS `null`, NOT `false`. "apk could not answer" and "apk
 * answered no" are the two readings a caller must never blur: an installer
 * that takes the first for the second reinstalls a package that is already
 * there, or decides a dependency is missing and pulls the whole feed. A
 * NEGATIVE status - a child this timeout killed - is the same reading and
 * lands in the same branch, never in `listsPackage`.
 *
 * THE NAME GOES THROUGH `validated` FIRST, for the reason the header's third
 * point gives: `apkListInstalled`'s `WORD` accepts a leading `-`, so without
 * this an option reaches an apk argv through the one door in this file that
 * used not to check.
 */
export function installed(name) {
	let checked = validated('installed', [ name ]);

	// The refusal travels, rather than being flattened to null here. A caller
	// that asked whether `/usr/lib/foo.apk` is installed made a mistake it can
	// fix; a caller that got `null` would read "not installed" and go on.
	if (isRefusal(checked))
		return checked;

	let argv = apkListInstalled(name);

	if (argv === null)
		return null;

	let got = capture(argv, SHORT_MS, null);

	// `null`, NOT A REFUSAL, AND THE DIFFERENCE IS THE WHOLE OF THIS BRANCH.
	// Everything above it is this layer declining - a name that is not a package
	// name, an argv it would not build - and those answer a shape a caller can
	// act on by fixing the call. THIS one is `apk` itself not answering: killed
	// at the timeout, or exiting non-zero because its database is mid-write.
	// Retrying that is the right move, where retrying a refusal is not, so the
	// two may not share a value (`packages/docs/layers.md#anchor:api-answers`).
	// It is logged because it IS an error - an apk that cannot answer for the
	// package this agent ships is a router in a state somebody should see.
	if (type(got) != 'object' || got.code !== 0) {
		debug('apk.installed: apk list --installed ' + sprintf('%J', name) + ' did not answer');

		return null;
	}

	return listsPackage(got.out, name);
};

/** §4.19's `freeKb({fresh})`, from `bm/api/apk_space.uc` - the `df -k /overlay`
 * then `/` reading with its 60 s cache. Why it is next door, and why the
 * column is found by its header rather than counted back from the end, are
 * written there beside the code. */
export function freeKb(options) {
	return spaceFreeKb(options);
};

/** Exact apk architecture, or null on a failed, empty or malformed read. */
export function architecture() {
	let got = capture(apkArchitecture(), SHORT_MS, null);
	if (type(got) != 'object' || got.code !== 0 || type(got.out) != 'string')
		return null;
	let value = trim(got.out);
	return match(value, /^[A-Za-z0-9][A-Za-z0-9_.+-]*$/) ? value : null;
};
