// Every file this tree reads or writes, behind one door. §4.2.
//
// The `fs` C module is the whole surface below (`ucode-src/lib/fs.c:3018-3047`
// is its export table); what this door adds is the three readings a caller
// above it kept getting wrong on its own:
//
//   1. `access()` ANSWERS true OR null, NEVER false (`fs.c:2647-2688`: the one
//      `return` is `ucv_boolean_new(true)`, every other road out is
//      `err_return(errno)`). `if (!access(p))` happens to read correctly;
//      `access(p) === false` never fires, and a null kept in a variable and
//      tested later reads as an absence for the wrong reason. `exists()`
//      normalises it once, here.
//   2. A WRITE IS NOT DONE UNTIL IT HAS BEEN READ BACK (§4's third
//      convention): `writeAtomic` re-`stat`s what it renamed.
//   3. THREE ANSWERS, AND NEVER A FOURTH
//      (`packages/docs/layers.md#anchor:api-answers`). A VALUE - the call was
//      made and the disk answered. A REFUSAL - `{ok:false, reason}` built by
//      `bm.lib.errors.refusal` and recognised by `isRefusal`, meaning THIS
//      DOOR DECLINED to make the call, which today is only ever an argument
//      it will not take. Or `null`, which means THE SYSTEM DID NOT ANSWER and
//      means nothing else: never "empty", never "no", never "refused". A
//      refusal is never `null` - the two call for opposite responses, "fix
//      the call" against "retry or fall back", and a door answering `null` to
//      both leaves its callers guessing.
//      EVERY REFUSAL IS ALSO A LINE IN `logread` (`refuse()` below), because
//      a caller that drops the value must still leave an operator a sentence.
//      A `null` is logged only where it is an ERROR rather than an ABSENCE -
//      `readJson`'s unparseable file is one, a `stat` of a path that is not
//      there is not, and a log line for the second would hide the first.
//      THREE FUNCTIONS ANSWER A PLAIN BOOLEAN INSTEAD, and §4's own rule is
//      what allows it: `attach`, `exists` and `isDir` have a successful
//      answer that is already a boolean, so `false` is their honest "no" - a
//      path that is not a string does not exist and is not a directory.
//      Every other function here refuses an argument it will not take.
//
// §4.2 IS TWENTY FUNCTIONS NOW, NOT EIGHTEEN. Both additions are deviations
// from §4.2's list, written down here because the list is what a reader checks
// this file against:
//
//   `rename`       T37's (O73, D132). Nothing in the design asks for it, and
//                  `bm/agent/ctl/stash.uc` rotating two directories is the
//                  caller that could not be written without it.
//   `listDirRead`  T40's (O58, D166). A SECOND DOOR ON `listDir`, not a
//                  change to it: `listDir` answers `null` for a directory
//                  that is not there and for one that would not open, and
//                  `api/dnsmasq.hookPresent` is the caller where that fold
//                  turned "I could not read the hotplug directory" into "no
//                  hook is armed". Same shape as `api/bm_tree.featuresRead`
//                  beside `features()` - the plain name stays for every
//                  caller that only wants the list.
//
// §4.2 IS THREE FILES, AND THIS IS THE DOOR. Written as one file at the
// comment density `packages/docs/layers.md` requires - "split by behaviour,
// don't cut comments" - §4.2's eighteen functions came
// to 485 lines against an api ceiling of 300
// (`packages/docs/layers.md#table:layers`). The two seams are behavioural:
//
//   `bm/api/fs_write.uc`  everything that CHANGES the filesystem and must
//                         therefore read itself back - `mkdirp`, `unlink`,
//                         `chmod`, `writeAtomic`, `writeJson`, `copy`,
//                         `rename`.
//   `bm/api/fs_temp.uc`   the three whose subject is a PATH THIS PACKAGE IS
//                         ENTITLED TO rather than a byte it wants to move -
//                         `mkdtemp`, `rmdirTree`, `takePayload`, with CWE-377,
//                         `..` and the symlink-for-a-credential-file attack
//                         written out beside them.
//
// Both are re-exported at the bottom of this file under §4.2's own names, so
// `bm.api.fs` is the whole of §4.2 and nothing above ever imports either half.
// **Recorded as a deviation from §4.2's one-file list.**
//
// Two of §4's conventions are properties of all three files rather than of any
// function in them. Nothing throws across the boundary - the C calls do not
// raise, each ending in `err_return(errno)` (`readfile`/`writefile`
// `fs.c:2716-`, `:2829-`; `mkdir` `ucode-src/lib/fs.c:1801-1813`; `chmod` `ucode-src/lib/fs.c:2031-2044`; `stat`
// `ucode-src/lib/fs.c:1649-1731`) - so the one try/catch is spent where a CALLER's bytes reach a
// parser: `json()` in `readJson`. And nothing does I/O at import time, so
// these modules load in rpcd's VM and under `check-ucode.sh` without touching
// a disk. `os` rather than `fs` at every call site is the third: `attach({fs})`
// swaps the module for `packages/ci/fakes/fs.uc`, so a probe asserts on what
// the store holds afterwards rather than on a return value.

import * as fs from 'fs';
import { attach as attachTemp, mkdtemp as makeTempDir, rmdirTree as removeTree, takePayload as takeSpec } from 'bm.api.fs_temp';
import { attach as attachWrite, chmod as setMode, copy as copyFile, mkdirp as makeDirs, rename as moveTo, unlink as removeFile, writeAtomic as writeFile, writeJson as writeObject } from 'bm.api.fs_write';
import { isRefusal, refusal } from 'bm.lib.errors';
import { err } from 'bm.lib.log';

let os = fs;

/**
 * One refusal, said once, and answered in the one shape a caller can tell
 * `null` apart from: `{ok:false, reason}`, which `bm.lib.errors.isRefusal`
 * recognises.
 *
 * IT USED TO RETURN `null`, and that is the bug this function's shape now
 * prevents rather than the shape it always had. `readText('/etc')` - a caller
 * that passed a number, a section object, an id it forgot to render - answered
 * exactly what an unreadable file answers, so `readJson` retried it, `state`
 * wrote a fresh value over it, and the only trace was a line in `logread`
 * nobody reads until something else has already gone wrong. `reason` is a
 * slug, not a sentence (`bm/lib/errors.uc:56-63`); the sentence is the `err()`
 * line here.
 */
function refuse(what, reason, why, extra) {
	err('fs.' + what + ' refused: ' + why);

	return refusal(reason, extra);
}

/**
 * The one seam a probe injects the fake through, for all three files.
 *
 * A shape without a callable `readfile` changes nothing and answers false:
 * clearing `os` would put a probe that mis-attached back onto the real
 * filesystem without saying so, which is worse than a refused attach.
 *
 * FALSE RATHER THAN A REFUSAL, and the header's point 3 is why: the question
 * "is the fake attached" has a boolean answer already, so `false` is the
 * honest "no" and not a third shape smuggled into a two-valued function. It
 * is also the only answer every caller in the tree can read. Every probe
 * spells it `check(..., fs.attach({fs: store}), true)`, and an attach that
 * FORWARDS to another one tests the answer for falsiness - this function at
 * `bm/api/fs.uc:152` (`if (!wrote || !temped)`), and `api/shell.attach` at `bm/api/shell.uc:167`
 * (`!attachCapture(deps)` inside its own guard). A truthy `{ok:false}` would
 * read as a successful attach at every one of them, which is the inversion
 * this whole rule exists to prevent, arrived at by following it too literally.
 * The line still goes to `logread`, which is the half of "nothing fails
 * silently" that does apply here.
 *
 * BOTH HALVES ARE ASKED BEFORE ANY OF THE THREE IS SWAPPED. This used to read
 * `os = deps.fs; return attachWrite(deps) && attachTemp(deps);`, which had two
 * ways of ending up half-attached: `&&` short-circuits, so a refusal from
 * `attachWrite` skipped `attachTemp` entirely, and `os` here had already
 * moved either way. Unreachable today - all three carry the identical check,
 * so what one accepts the others accept - but it is one edit away from being
 * reachable, and it is the same shape `api/shell.attach` was actually caught
 * in. Both halves are called, neither is skipped, and this file's own `os`
 * moves last and only if both said yes.
 */
export function attach(deps) {
	if (type(deps) != 'object' || type(deps.fs) != 'object' ||
	    type(deps.fs.readfile) != 'function') {
		err('fs.attach refused: an fs is an object with a readfile(path, limit) function');

		return false;
	}

	let wrote = attachWrite(deps);
	let temped = attachTemp(deps);

	if (!wrote || !temped)
		return false;

	os = deps.fs;

	return true;
};

/**
 * The bytes; a refusal for a path that is not a string; `null` for a file the
 * disk did not hand over.
 *
 * `limit` is passed on only when it is an int, because `readfile` refuses any
 * other type outright (`fs.c:2729-2733`, `err_return(EINVAL)` for a
 * non-integer `size`) while an absent second argument leaves the ceiling at
 * the `ssize_t limit = -1` it is initialised to (`:2722`), which is what "all
 * of it" is spelled as.
 *
 * THE `null` IS NOT LOGGED, and that is the header's rule rather than an
 * omission. `readfile` answers NULL through `err_return(errno)` for every
 * ending it has (`fs.c:2716-`), so ENOENT - an optional file that is simply
 * not there, which is most of what this function is asked about - is the same
 * answer as EACCES on a file that is there. A line for each would put an
 * `err` in `logread` every time `api/sysfs` reads a switch port with no
 * `speed` file, and the real failures would be underneath them. A caller that
 * needs the two apart asks `exists()` first, which is what
 * `api/sysfs.moduleLoaded` does with its parent directory.
 */
export function readText(path, limit) {
	if (type(path) != 'string')
		return refuse('readText', 'bad-argument', 'a path is a string, not ' +
			sprintf('%J', path), { path: sprintf('%J', path) });

	let text = (type(limit) == 'int' && limit > 0)
		? os.readfile(path, limit)
		: os.readfile(path);

	return (type(text) == 'string') ? text : null;
};

/**
 * The same, parsed. Absent and unparseable are one answer - null, plus a line
 * in `logread` - because the caller's only correct response to either is to
 * write a fresh one (`bm/state.uc:54-58`'s reasoning, kept).
 *
 * A REFUSAL IS HANDED BACK UNCHANGED rather than folded into that null. It
 * says the PATH was not a path, which no fresh write fixes and which retrying
 * cannot change; the null above says this router has no usable value at a
 * path that was fine. `isRefusal` is the test rather than `type(text) !=
 * 'string'`, so the refusal travels with the reason `readText` gave it
 * instead of arriving here as a second, vaguer one.
 */
export function readJson(path) {
	let text = readText(path, null);

	if (isRefusal(text))
		return text;

	if (text === null)
		return null;

	try {
		return json(text);
	}
	catch (e) {
		err('fs.readJson: ' + path + ' will not parse; treating it as absent');

		return null;
	}
};

/**
 * `access()` normalised to true or false, never null (the header's point 1)
 * and never a refusal either.
 *
 * A PATH THAT IS NOT A STRING ANSWERS FALSE, SILENTLY, and that is the one
 * shape §4 allows a boolean function: the question is "is there something at
 * this path", and there is nothing at a path that is not one - a true "no"
 * rather than a declined call. The alternative was measured against the
 * callers rather than against the rule: `api/usign.uc:86`, `:89` and `:92`
 * spell `if (!exists(...))`, `api/fetch.uc:217` spells `if (exists(tool))`,
 * and the two that keep the value instead of branching on it at once -
 * `api/fetch.uc:204` answering `caBundlePresent`, `api/sysfs.uc:205` putting
 * it in a `device` field - hand a boolean to a reader that tests it later. A
 * truthy `{ok:false}` answers YES, THE FILE IS THERE at every one of them:
 * the exact inversion `packages/docs/layers.md#anchor:api-answers` warns
 * about, arrived at by following it too literally.
 */
export function exists(path) {
	if (type(path) != 'string')
		return false;

	return (os.access(path) === true);
};

/**
 * The whole `stat` object; a refusal for a path that is not a string; null for
 * a path `stat(2)` would not answer about.
 *
 * The refusal and the null are different findings and `isDir` below is what
 * makes that worth the shape: a caller handed a section object where a path
 * belonged used to read "there is nothing there", which is indistinguishable
 * from a correct answer about a correct path. The null keeps covering both of
 * `stat(2)`'s own endings - a path that is not there and a parent this process
 * may not search are one `err_return(errno)` (`fs.c:1662-1663`) and cannot be
 * told apart from here - and is not logged, because the first of those two is
 * an ordinary absence.
 */
export function stat(path) {
	if (type(path) != 'string')
		return refuse('stat', 'bad-argument', 'a path is a string, not ' +
			sprintf('%J', path), { path: sprintf('%J', path) });

	let info = os.stat(path);

	return (type(info) == 'object') ? info : null;
};

/**
 * True only for a path `stat(2)` resolved to a directory.
 *
 * THREE FINDINGS ARRIVE AS ONE FALSE: `path` was not a string, so the `stat`
 * above refused and never asked; `stat(2)` failed, and WHICH failure is not
 * recoverable here - `if (rv == -1) err_return(errno)` is the single road out
 * for every errno (`fs.c:1662-1663`) and `err_return` returns NULL
 * (`fs.c:81-84`), so a path that is not there and a parent this process may
 * not search are the same null; or the path is there and is not a directory,
 * `"directory"` being the `S_ISDIR` branch alone of a ladder that also spells
 * file, char, block, fifo, link, socket and unknown (`fs.c:1713-1728`, the
 * branch at `:1715-1716`).
 *
 * THE FIRST OF THE THREE IS THE ONE THAT NOW SAYS SO. `stat` refuses a path
 * that is not a string and writes the line, and this function turns that
 * refusal into its own `false` on purpose: a predicate's answer is a boolean
 * or it is not a predicate, and a truthy `{ok:false}` reaching `if
 * (isDir(p))` would read as YES. So `logread` carries the finding and the
 * return value stays two-valued. The other two roads are still silent, which
 * is the header's rule: an absent path is not a failure.
 *
 * SYMLINKS ARE FOLLOWED. The `stat` above reaches `uc_fs_stat`, which is
 * `uc_fs_stat_common` with `use_lstat` false (`fs.c:1752-1754`), and that
 * argument is what picks `stat(2)` over `lstat(2)` (`fs.c:1660`). So the
 * subject is always the TARGET: a link to a directory answers true, a dangling
 * link fails its `stat` and answers false, and the one branch that yields
 * `"link"` is `S_ISLNK` (`fs.c:1723-1724`), which only the `lstat` half of
 * `:1660` can reach - the reading `packages/ci/fakes/fs.uc:325-328` writes out
 * for the same pair. A caller for whom the link ITSELF is the subject spells
 * `lstat` out, the way `api/fs_temp.takePayload` does (`fs_temp.uc:331`).
 *
 * A caller that needs "could not tell" apart from "no" asks the parent first.
 * `api/sysfs.moduleLoaded` answers `null` - through its own `unread()`, which
 * logs and returns null (`api/sysfs.uc:113-117`) - when `isDir('/sys/module')`
 * is false, and only then answers `isDir('/sys/module/' + name)`
 * (`api/sysfs.uc:259`). That is how a three-valued answer gets built out of
 * this two-valued one, and note it is the null of §4.2 rather than a refusal:
 * a `/sys/module` that is not a directory is the system not answering, not this
 * layer declining.
 */
export function isDir(path) {
	let info = stat(path);

	if (isRefusal(info))
		return false;

	return (info !== null && info.type == 'directory');
};

/**
 * When it last changed - `st_mtime` in seconds (`fs.c:1710`) - or a refusal
 * for a path that is not a string, or null for a path with no answer. The
 * resolution is the filesystem's, one second on jffs2, which is why §4.5's
 * snapshot cache refuses to trust a fresh one.
 *
 * The refusal is `stat`'s own, forwarded rather than rebuilt, so the reason a
 * caller reads is the reason the line in `logread` gave. This is NOT `isDir`'s
 * choice above: `isDir` is a predicate and owes its callers a boolean, while
 * an mtime is a value and a caller comparing one against a cached stamp has to
 * be able to tell "no stamp" from "you asked wrongly".
 */
export function mtime(path) {
	let info = stat(path);

	if (isRefusal(info))
		return info;

	return (info !== null && type(info.mtime) == 'int') ? info.mtime : null;
};

/**
 * One level of names, sorted; a refusal for a path that is not a string; null
 * for a directory that would not open.
 *
 * `pattern` goes to `lsdir` itself: a string (fnmatch) or a regex, and
 * `err_return(EINVAL)` for anything else (`fs.c:2399-2407`).
 *
 * `null` IS NOT `[]` AND NO CALLER MAY MAKE IT ONE. `uc_fs_lsdir` builds the
 * array before it reads anything (`fs.c:2414`) and returns it after the sort
 * (`:2438`), so an empty directory is `[]` and only a path `opendir` refused
 * answers null (`:2411-2412`). The two are different findings - "this router
 * has nothing of that kind" against "this router would not tell me" - and
 * `state.list` and `api/bm_tree`'s three listers each answered the first for
 * both until they were fixed against
 * `packages/docs/layers.md#anchor:api-answers`. The null is not logged here:
 * whether an unopenable directory is an error or an ordinary absence depends
 * on which directory it is, and only the caller knows that.
 *
 * AND A CALLER THAT NEEDS TO KNOW WHICH ONE HAPPENED CALLS `listDirRead`
 * BELOW (O58). This function is unchanged by that and answers exactly what it
 * answered before: `null` for both, and no read of the errno channel.
 */
export function listDir(path, pattern) {
	if (type(path) != 'string')
		return refuse('listDir', 'bad-argument', 'a path is a string, not ' +
			sprintf('%J', path), { path: sprintf('%J', path) });

	let names = (pattern === null) ? os.lsdir(path) : os.lsdir(path, pattern);

	return (type(names) == 'array') ? names : null;
};

/** What `strerror(ENOENT)` spells, and the ONE string `listDirRead` compares
 * against. Every other spelling is `unreadable`, so this door needs no table
 * of errno strings and no locale but C - which is what a router runs, and
 * `packages/docs/runbook.md#anchor:hardware-checklist` row 14 is the line that confirms it
 * on musl rather than on this machine's glibc. If that row ever comes back
 * disagreeing, ONE constant changes and every caller keeps working: the
 * failure mode of a wrong string here is `missing` reading as `unreadable`,
 * which is the safe direction - "I could not tell" instead of a fact. */
const NOT_THERE = 'No such file or directory';

/**
 * The same listing with the two findings `listDir` FOLDS TOLD APART:
 * `{entries, why}`, where `why` is
 *
 *   `null`         the directory listed - `entries` is the array, `[]` and
 *                  all;
 *   `missing`      there is no such directory - `entries` is null, and this
 *                  is a FACT about the router, not a failure to read it;
 *   `unreadable`   the kernel refused, or this fs module cannot say which
 *                  happened - `entries` is null and nothing may be concluded.
 *
 * A path that is not a string is still a refusal, the same one `listDir`
 * makes: the argument is wrong, which is neither of the three.
 *
 * THIS IS O58, AND THE FOLD IT ENDS COST A REAL READING. `listDir` answers
 * `null` for both cases above (its docstring says so), so every caller is
 * blind in the same way; `api/dnsmasq.hookPresent` is where it hurt most,
 * because a `/etc/hotplug.d/dhcp` that would not open read there as "no hook
 * is armed" on the very field readiness uses to decide whether leases will
 * ever be seen. Two attempts to separate the two at THAT caller both made the
 * answer worse and reddened assertions that were right (D102), which is the
 * argument for the separation living here instead: one change, in the file
 * that knows, for every caller with the same problem.
 *
 * THE CHANNEL IS `fs.error()` AND IT MUST BE READ IMMEDIATELY.
 * `uc_fs_error` (`ucode-src/lib/fs.c:136-146`) returns `strerror` of the last
 * errno any `fs` call stored and **sets the registry back to 0 as it reads**,
 * so the read below has to be the next thing that happens after the `lsdir`
 * that failed - no second `stat`, no `exists()` - and that is also why this
 * costs no extra syscall and has no TOCTOU window, which an `exists()`-first
 * spelling would have.
 *
 * `listDir` IS NOT WRITTEN OVER THIS AND IS BYTE-FOR-BYTE WHAT IT WAS.
 * Two reasons, both deliberate: every one of its callers keeps a behaviour
 * that is provably unchanged by this task, and it never touches the shared
 * errno registry - `fs.error()` is process-global state that clears on read,
 * and a `listDir` that consumed it would take the answer away from whoever
 * reads next. Nothing in this tree reads `error()` anywhere else today; the
 * point is that this door does not make that a thing to check.
 *
 * A STALE ERRNO CANNOT BE MISREAD AS THIS CALL'S. The registry is only ever
 * written by a failing call (`err_return`, `fs.c:81-84`), and the read below
 * happens only where `lsdir` itself just failed - so whatever was in there
 * has already been overwritten by this call's own errno. The `null` from
 * `os.error()` is the third road, and it is not a router: it is an `fs`
 * shape attached with no error channel at all, which answers `unreadable`
 * because that is the honest reading of a door that cannot say.
 */
export function listDirRead(path, pattern) {
	if (type(path) != 'string')
		return refuse('listDirRead', 'bad-argument', 'a path is a string, not ' +
			sprintf('%J', path), { path: sprintf('%J', path) });

	let names = (pattern === null) ? os.lsdir(path) : os.lsdir(path, pattern);

	if (type(names) == 'array')
		return { entries: names, why: null };

	// NOW, before anything else touches the module - see the docstring.
	let said = (type(os.error) == 'function') ? os.error() : null;

	return { entries: null, why: (said == NOT_THERE) ? 'missing' : 'unreadable' };
};

/** The resolved path; a refusal for a path that is not a string; null for one
 * `realpath(3)` would not resolve, which is an absence rather than an error
 * and so is not logged. Never used to decide whether a write may happen: a
 * resolve reads the world, and the world can change between the answer and the
 * act. */
export function realpath(path) {
	if (type(path) != 'string')
		return refuse('realpath', 'bad-argument', 'a path is a string, not ' +
			sprintf('%J', path), { path: sprintf('%J', path) });

	let found = os.realpath(path);

	return (type(found) == 'string') ? found : null;
};

/** `/proc/self/status` as written, or null. Read through `os` like everything
 * else, so a probe gets null - the fake seeds no `/proc` - and `rssKb` stays
 * something only the rig asserts on [F35]. */
export function procSelfStatus() {
	return readText('/proc/self/status', null);
};

// The other two thirds of §4.2, under §4.2's own names. The header says which
// file each came from and why; the reasoning for each one is written there,
// beside the code, rather than copied here where the two copies would drift.

export function mkdirp(path, mode) {
	return makeDirs(path, mode);
};

export function unlink(path) {
	return removeFile(path);
};

/**
 * `chmod` from `bm/api/fs_write.uc` under §4.2's own name, imported at `bm/api/fs.uc:85`
 * as `setMode` because this file exports the name itself.
 *
 * THE REASONING IS NOT HERE, and neither are line numbers into that file. The
 * header on `fs_write.chmod` gives the whole of it: why the answer is a plain
 * boolean rather than this file header's `true`-or-null (`uc_fs_chmod` has one
 * `return ucv_boolean_new(true)`, `fs.c:2044`, against `err_return(errno)`
 * when `chmod(2)` fails, `fs.c:2041-2042`, and `err_return(EINVAL)` for
 * arguments of the wrong type, `fs.c:2037-2039`, with `err_return` itself
 * returning NULL, `fs.c:81-84`), and why the guard in front of that call is
 * not redundant with the `=== true` after it. Pointing by NAME is the same
 * rule the note above these re-exports states for the prose: two copies drift,
 * and a line number is a copy of where something sits.
 *
 * THIS NAME IS THE ONE ANYTHING IS PROVEN AGAINST.
 * `packages/ci/probes/api-fs.uc:127-128` chmods through `fs.chmod` and then
 * asserts the store holds the new bits, and `packages/ci/fixtures/api-coverage.json#Reached, but only through a facade`
 * records `fs_write.chmod` as reached only through `bm.api.fs`. Those two lines
 * are the only place either spelling is CALLED: the two other probes that name
 * `bm.api.fs_write` - `api-surface.uc` and `name-resolution.uc`, both under
 * `packages/ci/probes/` - put the module object in a table to assert the name
 * resolves, and call nothing on it.
 *
 * NO SHIPPED CALLER GOES THROUGH IT. The two places in the packages that set a
 * mode both go around: `writeAtomic`, which chmods its own temporary and, after
 * the rename, compares the bits masked to 0o777 rather than believing the
 * answer; and `bm/state.uc:154`, which imports `chmod` straight from `fs`
 * (`state.uc:65`) and keeps no answer at all - the omission `state.uc:132-141`
 * names in its list of four. So a caller wanting the bits VERIFIED has a
 * precedent already written, and it is `writeAtomic`'s `mode` argument.
 */
export function chmod(path, mode) {
	return setMode(path, mode);
};

export function writeAtomic(path, text, mode) {
	return writeFile(path, text, mode);
};

export function writeJson(path, value, mode) {
	return writeObject(path, value, mode);
};

export function copy(src, dst, mode) {
	return copyFile(src, dst, mode);
};

/** `rename` from `bm/api/fs_write.uc` under Section 4.2's own name, imported
 * at `bm/api/fs.uc:85` as `moveTo` because this file exports the name itself - and because
 * a bare `rename` read next to `api/uci.rename` (`api/uci.uc:325`) would
 * suggest the two are a pair, when that one renames a uci SECTION and this one
 * moves a path. The reasoning is not repeated here: why a directory rotation
 * needed a door of its own, why it must never become a copy, and what the
 * two-ended read-back is for are all in that file's header, pointed at by name
 * rather than by line for the reason the `chmod` re-export above gives. */
export function rename(from, to) {
	return moveTo(from, to);
};

export function mkdtemp(prefix) {
	return makeTempDir(prefix);
};

export function rmdirTree(path, maxDepth) {
	return removeTree(path, maxDepth);
};

export function takePayload(path) {
	return takeSpec(path);
};
