// The three filesystem calls whose subject is a PATH THIS PACKAGE IS ENTITLED
// TO, rather than a byte it wants to move. §4.2's guarded half.
//
// A FILE OF ITS OWN, and the arithmetic is the same one `shell_argv.uc` next
// door carries. §4.2 budgets `api/fs.uc` at "≤220"; written as one file, at
// the comment density `packages/docs/layers.md` requires ("split by
// behaviour, don't cut comments"), the eighteen
// functions of §4.2 came to 485 lines - 185 over the api ceiling of
// `packages/docs/layers.md#table:layers` and 265 over §4.2's own budget. The
// seam is behavioural: everything in `fs.uc` is one C call plus a
// normalisation, and everything here is a REFUSAL - a rule about which paths
// this package may create, destroy or believe, with a named attack behind
// each one. `api/fs.uc` re-exports all three under the names §4.2 gives them,
// so `fs.mkdtemp`, `fs.rmdirTree` and `fs.takePayload` are what every caller
// above still writes. **Recorded as a deviation from §4.2's one-file list.**
//
// `attach({fs})` is here as well as in `api/fs.uc`, and `api/fs.attach`
// forwards to it, so one call from a probe swaps the module for both halves.
// Its own import is deliberate rather than reaching back into `api/fs.uc`:
// that would be a cycle, and ucode resolves an import when it COMPILES the
// file that names it.
//
// WHAT EACH OF THE THREE ANSWERS, because until this was written out the file
// contradicted itself inside its own 275 lines - `mkdtemp` said "refused" with
// `null`, `rmdirTree` said it with `false`, `takePayload` said it with
// `{ok:false, reason}`, and a controller calling all three had to remember
// which. `packages/docs/layers.md#anchor:api-answers` fixes one vocabulary and
// this file now speaks it:
//
//   A REFUSAL - `{ok:false, reason}`, `bm.lib.errors.refusal`, `isRefusal` -
//   is THIS LAYER DECLINING, and every road out of this file that a comment
//   already called a refusal is one: a prefix that is not lower-case letters,
//   a root outside the two trees this package owns, a root that is a symlink,
//   every one of `takePayload`'s eight. Retrying any of them refuses again
//   forever, which is the whole reason it may not be `null`.
//   `null` IS THE SYSTEM NOT ANSWERING, and in this file that is exactly one
//   road: mkdtemp(3) itself failing. A caller retries that or reports a router
//   with no writable `/tmp`; it is a real error, so it is logged.
//   `false` IS A TRUE "NO" from the two functions whose answer is a boolean
//   already - `attach`, and `rmdirTree` for a tree that is not there or a
//   child that would not go. Neither means "refused".
//
// EVERY REFUSAL IS ALSO A LINE IN `logread`, through `refuse()` below, so an
// operator sees it even where a caller drops the value - and the wording of
// each line is unchanged from before this file returned refusals, because
// `packages/ci/probes/api-fs.uc` reads four of them by name, named rather than
// lined: its own `mkdtemp refused`/`mkdtemp answered` and `rmdirTree refused`
// `log.find()` calls, and asserts that a tree that was never there logs nothing about it.

import * as fs from 'fs';
import { ok, refusal } from 'bm.lib.errors';
import { err } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

const SECRET_MODE = 0o600;

// How deep `rmdirTree` walks before it stops rather than guesses. §4.2's
// number, and it fits what this tree nests: `/etc/bm/snapshots/<id>/<file>`
// is three.
const TREE_DEPTH = 4;

// The name `mkdtemp` must have handed back. `[/]` rather than `\/` because a
// ucode regex is POSIX ERE (`regcomp`, `REG_EXTENDED`). `{6,}` rather than
// `{6}` is deliberately loose and is NOT a claim about longer templates - it
// used to read as one. This file's template is exactly `.XXXXXX` (below) and
// `uc_fs_mkdtemp` hands it to mkdtemp(3) unchanged once it ends in six `X`s
// (`ucode-src/lib/fs.c:2578-2596`), so the suffix this ever sees is six characters; the
// looser bound costs nothing and the part of the pattern doing the work is
// the two components in front of it.
const TEMP = /^[/]tmp[/]bm-[a-z]+\.[A-Za-z0-9]{6,}$/;
const PREFIX = /^[a-z]+$/;

// The credential door of `pppoe/service.uc:838`: a plain file directly in
// `/tmp`, with no path separator anywhere in its name.
const PAYLOAD = /^[/]tmp[/][A-Za-z0-9._-]{1,64}$/;

// Where a recursive removal may start: the two trees this package creates and
// is therefore entitled to destroy, and nothing else.
const REMOVABLE = /^([/]etc[/]bm([/]|$)|[/]tmp[/]bm-)/;

let os = fs;

/** One refusal, said once, and answered in the shape the header fixes:
 * `{ok:false, reason}`, never `null`. `why` is the sentence an operator reads;
 * `reason` is the slug a caller branches on (`bm/lib/errors.uc:56-63`). */
function refuse(what, reason, why, extra) {
	err('fs.' + what + ' refused: ' + why);

	return refusal(reason, extra);
}

/** The seam a probe injects the fake through; `api/fs.attach` forwards here.
 * A shape without a callable `readfile` changes nothing and answers false -
 * clearing `os` would put a probe that mis-attached back onto the real
 * filesystem without saying so. False and not a refusal for the reason
 * `api/fs.attach`'s header gives in full: the successful answer is a boolean
 * already, and every caller in the tree compares it against `true`. */
export function attach(deps) {
	if (type(deps) != 'object' || type(deps.fs) != 'object' ||
	    type(deps.fs.readfile) != 'function') {
		err('fs.attach refused: an fs is an object with a readfile(path, limit) function');

		return false;
	}

	os = deps.fs;

	return true;
};

/**
 * A directory nobody else could have prepared - or a refusal, or null, and
 * which of the two says what a caller should do next.
 *
 * A REFUSAL IS A CALL TO FIX: a prefix that is not lower-case letters, or a
 * name mkdtemp(3) handed back that is not under `/tmp/bm-*`. Neither gets
 * better by being asked again. A `null` is mkdtemp(3) itself failing - no
 * space, a `/tmp` that is not writable, a fake with a fault armed - which is a
 * router in a state worth retrying against or reporting, and it is the only
 * `null` this function has. `api/shell_capture.uc:240-245` is the one shipped
 * caller and it is ALREADY WRITTEN FOR THIS: it keeps the answer and tests
 * `type(dir) != 'string'` rather than `dir === null`, with its own comment
 * saying why - a refusal is an object, and an object concatenated into the
 * redirect path below it would build a target out of `[object]`. So neither
 * refusal here reaches a caller that would read it as a path; a caller that
 * tested against `null` would, which is the shape this note exists to keep
 * anybody from writing.
 *
 * `/tmp` is mode 01777 on every OpenWrt router - procd mounts it that way at
 * boot (`procd-src/initd/early.c:75`, `mount("tmpfs", "/tmp", "tmpfs", ...,
 * "mode=01777")`) - so any process on the box can create a name there first,
 * as a directory it also owns or as a symlink pointing somewhere else
 * entirely. A `stat`-then-`mkdir` adopts whichever it finds. That is CWE-377,
 * and `bm/update.uc:38-62` already carries the rule for one caller: create the
 * directory with mkdtemp, which fails rather than reuses, and then check the
 * name it handed back. This is that rule for every caller.
 *
 * `fs.mkdtemp` (`ucode-src/lib/fs.c:2564-2607`) is mkdtemp(3) itself, which creates at 0700
 * before any umask can widen it. `fs.mkstemp` is NOT offered anywhere in this
 * api: it unlinks the file it just made (`ucode-src/lib/fs.c:2516`) and hands back a handle
 * to a nameless inode, so a caller that wanted a path gets a file that
 * vanishes when the handle closes. Anything needing a path uses this plus a
 * fixed file name inside it [F04].
 *
 * A name that fails `TEMP` is refused and LEFT ON DISK. Removing it would
 * mean handing a path this function has just called untrustworthy to `rmdir`;
 * an empty 0700 directory in `/tmp` costs a router nothing, and the line in
 * `logread` naming it is worth more than a tidy failure.
 */
export function mkdtemp(prefix) {
	if (type(prefix) != 'string' || !match(prefix, PREFIX))
		return refuse('mkdtemp', 'bad-prefix', 'a prefix is lower-case letters, not ' +
			sprintf('%J', prefix), { prefix: sprintf('%J', prefix) });

	let made = os.mkdtemp('/tmp/bm-' + prefix + '.XXXXXX');

	// NOT `refuse()`, and the word in the line changed with it: nothing here
	// declined anything - mkdtemp(3) was asked and did not answer. That is the
	// one road out of this function a caller should retry, so it is the one
	// that is `null`. It IS an error rather than an absence, so it is logged.
	if (type(made) != 'string') {
		err('fs.mkdtemp: the temporary directory could not be created');

		return null;
	}

	if (!match(made, TEMP))
		return refuse('mkdtemp', 'temp-path-not-ours', 'mkdtemp answered ' + sprintf('%J', made) +
			', which is not a path this may use', { made: sprintf('%J', made) });

	return made;
};

/**
 * One level of a tree, removed, so `rmdirTree` reads as its refusal plus one
 * call.
 *
 * `lstat`, NEVER `stat`, AND THIS IS THE WHOLE OF THE FENCE. `stat` follows a
 * symlink (`ucode-src/lib/fs.c:1754`, `uc_fs_stat_common(vm, nargs, false)` -> `stat()`),
 * so a child named `link` pointing at `/etc/ssh` answers `type ==
 * "directory"` and this walked THROUGH it and unlinked what it found on the
 * other side: proven on a real filesystem against the pinned ucode -
 * `ln -s /tmp/victimdir /tmp/bm-x/link`, then `rmdirTree('/tmp/bm-x')`
 * destroyed `/tmp/victimdir/keepme` two directories outside the tree and
 * still answered false. `lstat` is the same call with `use_lstat`
 * (`ucode-src/lib/fs.c:1779`) and answers `"link"` for the link itself (`ucode-src/lib/fs.c:1724`), so a
 * symlink here is one `unlink` of the NAME - which is what removing a
 * directory that contains a symlink means - and never a recursion. Anything
 * that is not a directory takes the same road: a fifo, a socket or a device
 * node left in a capture directory is a name to unlink, not a tree to walk.
 *
 * `depth` is what stops a loop of directories from turning a removal into a
 * recursion; a child that will not go takes the whole call down rather than
 * leaving half a tree and answering true.
 */
function removeInside(path, depth) {
	let names = os.lsdir(path);

	for (let name in (type(names) == 'array') ? names : []) {
		let child = path + '/' + name;
		let info = os.lstat(child);

		if (type(info) == 'object' && info.type == 'directory') {
			if (depth < 1)
				return false;

			if (!removeInside(child, depth - 1))
				return false;
		}
		else if (os.unlink(child) !== true) {
			return false;
		}
	}

	return (os.rmdir(path) === true);
}

/**
 * A tree of ours, removed - `true`; a refusal for a root this package may not
 * touch; `false` for a tree that was not there or one that would not go.
 *
 * THE THREE ANSWERS ARE NOT THREE FLAVOURS OF FAILURE. A refusal names a root
 * this function will not walk, and a caller that retries it is asking the same
 * forbidden thing twice; `false` is the boolean answer to "is the tree gone" -
 * for a path that was never there, and for a child that would not unlink,
 * which is a router with a problem rather than a call with one. The `false`
 * for "not there" is deliberate and is asserted as silent by
 * `packages/ci/probes/api-fs.uc`: `bmctl config delete` on a snapshot somebody
 * already removed is a normal thing to happen.
 *
 * The refusal is the function. An id reaches this from a bus call - `bmctl
 * config restore` and `config_delete` both hand one straight through, which is
 * what `bm/snapshot.uc:117-129` exists to say - and without a fence `../state`
 * arrives here as a root to walk. So the path is matched against the two
 * trees this package owns before a single `lsdir`, and `..` anywhere in it is
 * refused outright rather than reasoned about.
 *
 * AND THE NAME PASSING THE FENCE IS NOT ENOUGH. `/tmp` is mode 01777
 * (`procd-src/initd/early.c:75`), so any process on the box can create
 * `/tmp/bm-anything` first, as a SYMLINK to a tree it wants removed - and
 * `REMOVABLE` matches the name, not the inode. So the root is `lstat`ed too
 * (`ucode-src/lib/fs.c:1779`; `"link"` at `ucode-src/lib/fs.c:1724`) and a root that is a link is refused by
 * name rather than followed. This is the same reading `takePayload` below is
 * built on, applied to the other door; `mkdtemp` cannot hand back a link -
 * mkdtemp(3) `mkdir(2)`s and retries on EEXIST - so `capture`'s own use was
 * never reachable, and the caller this closes is the one that passes a path
 * it did not just create.
 */
export function rmdirTree(path, maxDepth) {
	if (type(path) != 'string' || !match(path, REMOVABLE) || index(path, '..') >= 0)
		return refuse('rmdirTree', 'not-removable', sprintf('%J', path) +
			' is not under /etc/bm or /tmp/bm-*', { path: sprintf('%J', path) });

	let root = os.lstat(path);

	// A path that is not there at all answers false and says nothing, which is
	// what it has always done: `bmctl config delete` on a snapshot somebody
	// already removed is a normal thing to happen and not a line anybody needs
	// in `logread`. A path that IS there and is not a directory is the other
	// finding, and that one is said out loud with what it actually is - and is
	// a refusal, because a root this package may not walk is the same finding
	// as a root outside the two trees, arrived at by inode rather than by name.
	if (type(root) != 'object')
		return false;

	if (root.type != 'directory')
		return refuse('rmdirTree', 'not-a-directory', sprintf('%J', path) + ' is a ' + root.type +
			', not a directory - a symlink here is refused by name, never followed',
			{ path: path, kind: root.type });

	let gone = removeInside(path, (type(maxDepth) == 'int' && maxDepth > 0) ? maxDepth : TREE_DEPTH);

	// The one road out of this function that used to be silent. A child that
	// would not unlink, or a tree deeper than `depth`, leaves PART of a tree
	// behind - the caller reads false and can act, but an operator reading
	// `logread` afterwards had nothing at all to go on. Not a refusal: the
	// path was ours and the call was made.
	if (!gone)
		err('fs.rmdirTree: ' + path + ' is still there - a child would not go, or the tree is deeper than the depth it was given');

	return gone;
};

/**
 * Read a spec out of a 0600 root-owned file in `/tmp`, and delete the file.
 *
 * The credential-off-the-argv door (`pppoe/service.uc:838`): a caller writes
 * the file with umask 077 and passes only its path, so a password never
 * becomes an argument anything can read out of `/proc/<pid>/cmdline` or a
 * `logread` line. Three checks the shipping copy does not make are added here,
 * each closing a way a world-writable `/tmp` turns this into an
 * arbitrary-file read as root:
 *
 *   `lstat`, not `stat`, so a SYMLINK is seen as one (`ucode-src/lib/fs.c:1779` passes
 *   `use_lstat`; the `type` it answers is `"link"`, `ucode-src/lib/fs.c:1724`) rather than
 *   followed to `/etc/shadow`.
 *   `uid == 0`, so a file another user left there is not read as ours.
 *   `mode == 0600`, so a payload anybody could already have read on its way
 *   here is refused instead of consumed.
 *
 * Between the `lstat` and the `readfile` the name could in principle be
 * swapped - and not by anybody who matters: `/tmp` is mounted `mode=01777`
 * (above), and the sticky bit is exactly the rule that a non-owner may not
 * rename or unlink another user's file there, so replacing a root-owned name
 * in `/tmp` needs root already.
 *
 * The unlink happens only after the checks pass, and then on both roads out of
 * the parse: a file that got this far is ours, and leaving a readable copy of
 * somebody's accounts behind because the JSON was malformed is the failure
 * this door exists to prevent.
 *
 * ALL EIGHT ARE REFUSALS AND ALL EIGHT ARE NOW LOGGED. The shape was already
 * right - this function is where the other two learned it - and what was
 * missing is the other half of the rule: a credential flow that answers
 * `{ok:false, reason:'payload-mode-too-open'}` to a caller that only tested
 * `.ok` left an operator nothing at all in `logread`, on the one door where
 * "it silently did not work" is the report that arrives.
 *
 * TWO OF THE EIGHT ARE WORTH THE ARGUMENT. `payload-missing` is a file that is
 * not there, which elsewhere in §4.2 is an absence and answers `null` - here
 * it is a refusal, because a caller that named a payload path is not asking
 * whether one happens to exist. And `payload-unreadable` looks like "the
 * system did not answer", which is `null`'s meaning everywhere else; it is a
 * refusal because THE FILE HAS ALREADY BEEN UNLINKED by the line above it, so
 * there is nothing left to retry and telling a caller to retry would be a lie.
 */
export function takePayload(path) {
	if (type(path) != 'string' || !match(path, PAYLOAD))
		return refuse('takePayload', 'bad-payload-path', sprintf('%J', path) +
			' is not a plain file directly in /tmp', { path: sprintf('%J', path) });

	let info = os.lstat(path);

	if (type(info) != 'object')
		return refuse('takePayload', 'payload-missing', path + ' is not there',
			{ path: path });

	if (info.type != 'file')
		return refuse('takePayload', 'payload-not-a-regular-file', path + ' is a ' + info.type +
			', not a regular file - a symlink here is refused by name, never followed',
			{ path: path, kind: info.type });

	if (info.uid !== 0)
		return refuse('takePayload', 'payload-not-root-owned', path + ' is owned by uid ' +
			info.uid + ', not by root', { path: path, uid: info.uid });

	if ((info.mode & 0o777) != SECRET_MODE)
		return refuse('takePayload', 'payload-mode-too-open', path + ' is mode ' +
			sprintf('%o', info.mode & 0o777) + ', not 600 - anybody could have read it already',
			{ path: path, mode: sprintf('%o', info.mode & 0o777) });

	let raw = os.readfile(path);

	os.unlink(path);

	if (type(raw) != 'string')
		return refuse('takePayload', 'payload-unreadable', path +
			' passed every check and would not read; it is unlinked, so there is nothing to retry',
			{ path: path });

	let value;

	try {
		value = json(raw);
	}
	catch (e) {
		return refuse('takePayload', 'payload-not-json', path + ' will not parse',
			{ path: path });
	}

	if (type(value) != 'object')
		return refuse('takePayload', 'payload-not-an-object', path + ' parsed to a ' +
			type(value) + ', not an object', { path: path });

	return ok({ payload: value });
};
