// The `.apk` archive store that makes `bmctl rollback` possible: what goes
// into `/etc/bm/packages/current`, and what `current` becomes when it does.
//
// Two callers, one store. Identical archive names and SHA-256s preserve the
// existing rollback set; a changed set rotates it. `update.uc`'s private `stash(files)`
// (`bm/update.uc:298-321`, ported here) runs after its own `apk add` has
// succeeded; `bmctl stash DIR` (§5.2's row, R18 [F30]) is the same rotation
// entered from a CLI argument, so that an install the app drove over SSH -
// which does its own `mktemp -d`, its own download and its own `apk add`
// (`openwrt/main/agent/install.ts:421-431`) - leaves the router with a
// rollback point too. Without that verb an app-installed router's `previous`
// never moves, and a later `bmctl rollback` reinstalls whatever it last held,
// which by then is a release two updates old.
//
// THE STORE IS A RECORD, NOT THE INSTALLATION, and that is what bounds every
// failure below. By the time either entry point is called, apk has already
// put the packages on the router: `bm/update.uc:394-403` calls `stash` only
// after `system(argv)` answered 0, and the module calls `bmctl stash` after
// its own install step. So nothing here can make the router run different
// code. What is at risk is only the ANSWER to "what would `bmctl rollback`
// put back", which is why every road out of this file is about keeping that
// answer true rather than about keeping the call successful.
//
// WHAT READS WHAT THIS FILE WRITES. Exactly one thing, and it is worth being
// precise: `rollback()` (`bm/update.uc:478-521`) lists `previous`
// (`:480`), keeps the names matching `SAFE_FILE` (`:493-494`) and hands them
// straight to `apk add --allow-untrusted` (`:489`, `:510`) WITHOUT
// re-verifying a hash - the archives were verified on the way in
// (`bm/api/bm_tree.uc:194-197`). Nothing in the shipped tree reads `current`
// at all; it is the record that becomes the next `previous`. Both facts drive
// the ordering argument inside `keep()`.
//
// WHAT THIS FILE IS NOT. It does not fetch, does not verify a signature or a
// hash, does not run `apk`, and does not decide whether an update should
// happen - those are T38's, on the other side of this function. It does not
// write `/etc/bm/packages/staged` either: that directory is the update job's
// persisted state (`bm/api/bm_tree.uc:432-439`, §5.2's "verified but not yet
// read back"), and a controller that used it as scratch would destroy the
// record of an in-flight update to save itself a directory.
//
// Layer: ctl (ceiling 700 code lines, `packages/docs/layers.md#table:layers`). It
// reaches OpenWrt only through `bm.api.*`; there is no `fs`, no `system()`
// and no `cp` in it, which is the whole of what changed structurally from the
// legacy function.
//
// EVERY `bm/<name>.uc:NN` BELOW NAMES A LINE OF THE 2.5.0 BODY, NOT OF WHAT IS
// AT THAT PATH NOW. `bm/update.uc` and the other flat files this one was
// ported from became SHIMS in the same task - a few dozen lines of re-export - so those
// line numbers resolve to nothing, or worse, to a line of the shim that says
// something else entirely. They are kept because a reader comparing the port
// against the release it came from needs to know WHERE in that file each
// decision sat, and `git show` is where the file itself is.
//
// No gate can see this: `check-docs.mjs` reads `packages/docs/` and nothing
// else, so a `file:line` in a `.uc` header is checked by nobody. It is said
// here once rather than left to be discovered - and it is the reason a
// citation into a file that is still LIVE was audited line by line at T37,
// while these were not.

import { SAFE_FILE, parse as parseManifest, files as selectFiles } from 'bm.agent.model.manifest';
import { architecture as apkArchitecture } from 'bm.api.apk';
import { sha256File } from 'bm.api.fetch';
import { stashDirs } from 'bm.api.bm_tree';
import { copy, exists, isDir, listDir, mkdirp, readJson, realpath, rename, rmdirTree } from 'bm.api.fs';
import { isOk, isRefusal, ok, refusal, reasonOf } from 'bm.lib.errors';
import { debug, err, notice } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

/**
 * The only directory shape `fromDir` will read a rollback set out of.
 *
 * The app's own three copies of this pattern are
 * `openwrt/main/agent/stage.ts:102`, `:114` and `install.ts:427`; this is the
 * router's, and it exists because the app's copies check what the app made
 * while this one checks what arrived as `argv[2]`. Written in the api layer's spelling -
 * `[/]` for a slash so the literal cannot end early, `\.` for the dot, and no
 * `\d`/`\w`, this being POSIX ERE - which is the same shape
 * `bm/api/fs_temp.uc:69` uses for the sibling `/tmp/bm-<prefix>.XXXXXX` names.
 */
const STAGING = /^[/]tmp[/]bm-stage\.[A-Za-z0-9]{6,}$/;

/**
 * What COUNTS as part of a rollback set in a directory listing, as against
 * what is merely allowed to be in there.
 *
 * A staged directory legitimately holds more than archives. The bundle
 * install path unpacks the tar and leaves `bm-packages.json` behind for the
 * module to read (`openwrt/main/agent/stage.ts:183-184`: `bundle.b64` and
 * `bundle.tar` are both `rm -f`'d, the manifest is not), so a rule of "every
 * name in this directory must be `SAFE_FILE` or the whole call is refused"
 * would make `bmctl stash DIR` fail on every bundle install - which is one of
 * the two app paths R18 exists to serve. It would fail closed, but it would
 * fail always, and a rollback point nobody can ever write is the same outcome
 * as not having the verb.
 *
 * So the selection is by suffix and the REFUSAL is by `SAFE_FILE`: a name
 * that claims to be a package is held to the whole pattern in `keep()` below
 * and refuses the entire set if it fails, and a name that claims to be
 * nothing of the kind is not part of a rollback set and is reported rather
 * than copied. `lsdir` never yields `.` or `..` (`ucode-src/lib/fs.c:
 * 2416-2418`) and a directory entry cannot contain a slash, so what is left
 * for `SAFE_FILE` to catch here is a leading dot or dash, a space, or a
 * non-ASCII byte in something ending `.apk` - each of which is a staging
 * directory nobody should install out of.
 */
const ARCHIVE = /\.apk$/;

/**
 * 0700, the mode `bm/update.uc:105`'s `ensureDir` made these directories with,
 * kept rather than chosen.
 *
 * It is also what makes the archives' own 0644 (`api/fs_write.uc`'s default,
 * used below) harmless: `writeAtomic`'s header states the rule that a caller
 * writing outside `/etc/bm` has to make the directory the fence, and here the
 * directory IS under `/etc/bm` and is the fence.
 */
const STORE_MODE = 0o700;

/** One refusal, said once and logged once - `api/fs_write.uc:73-77`'s shape,
 * because the slug travels to a `bmctl` printer and a ubus reply while the
 * sentence has to reach `logread`. */
function refuse(what, reason, why, extra) {
	err('stash.' + what + ': ' + why);

	return refusal(reason, extra);
}

/** A repair install of identical archives must not discard the older release.
 * Compare the complete name set, then every digest before touching either
 * directory. An unreadable comparison is a refusal, never proof of equality
 * or permission to rotate. Different bytes under the same name are an update. */
function unchangedSet(wanted, dirs) {
	let names = listDir(dirs.current, null);
	if (type(names) != 'array')
		return refuse('keep', 'current-unreadable', dirs.current + ' cannot be listed; the store was left alone',
			{ rotated: false, previous: isDir(dirs.previous) });

	let archives = {};
	let count = 0;
	for (let name in names) {
		if (match(name, ARCHIVE)) {
			archives[name] = true;
			count++;
		}
	}
	if (count != length(wanted))
		return false;
	for (let entry in wanted) {
		if (archives[entry.name] !== true)
			return false;
	}

	let same = true;
	for (let entry in wanted) {
		let incoming = sha256File(entry.path);
		let current = sha256File(dirs.current + '/' + entry.name);
		if (type(incoming) != 'string' || type(current) != 'string')
			return refuse('keep', 'checksum-unreadable', entry.name + ' could not be compared; the store was left alone',
				{ file: entry.name, rotated: false, previous: isDir(dirs.previous) });
		if (incoming != current)
			same = false;
	}
	return same;
}

/**
 * Keep a set of `.apk` archives, preserving the older rollback point for an
 * identical reinstall and rotating for a changed set. `{ok:true, packages,
 * unchanged?, ...}`, or a refusal that says how far it got.
 *
 * `files` is `[ {name, path}, ... ]` - exactly the shape
 * `bm/update.uc:372` already builds into `downloaded` and hands over at
 * `:403`, unchanged so that T38 can call this where the legacy body was.
 * `name` is the archive's file name and is what it will be called in the
 * store; `path` is where it is now. The PROVENANCE of `path` is the caller's
 * to vouch for - `update.uc` built it from its own `mktemp -d` directory,
 * checked against a pattern at `:78` before anything was joined onto it - and
 * `fromDir()` below is the entry point that vouches for a path a person
 * typed. `name` is not trusted from anyone: it is held to `SAFE_FILE`
 * (`bm/agent/model/manifest.uc:77`) here, because it is about to be joined
 * onto the store's path.
 *
 * ONE BAD NAME REFUSES THE WHOLE SET, and so does one copy that did not
 * happen. Half a rollback set is worse than none: `rollback()` reinstalls
 * whatever it finds without re-verifying it (`bm/update.uc:489-497`), so a
 * `current` holding four of five archives becomes, at the next update, a
 * `previous` that `apk add`s four of five packages and leaves the router on a
 * mixture of two releases. Every road out of this function therefore either
 * leaves a COMPLETE set in the store or leaves nothing new in it at all.
 *
 * A REFUSAL HERE DOES NOT MEAN THE UPDATE FAILED, and a caller that renders
 * it as one is wrong. The packages are installed; see the file header. The
 * refusal keys say precisely what state the store is in - `rotated` whether
 * `current` became `previous`, `previous` whether a rollback point exists
 * now - so the sentence a view builds can be the true one: "the release is
 * installed and running; what could not be written is the record that
 * `bmctl rollback` reads."
 */
export function keep(files) {
	// The type goes in the payload rather than into the sentence, because
	// `type(null)` is null and not the string "null" (`ucode-src/lib.c:
	// 1342-1343`) - concatenated it would leave a sentence with a hole where
	// the finding should be, on the one road that is reached by handing this
	// nothing at all.
	if (type(files) != 'array') {
		return refuse('keep', 'bad-argument', 'a rollback set is an array of {name, path} entries',
			{ got: sprintf('%J', type(files)) });
	}

	// An empty set is refused before anything is touched, and this is not
	// tidiness: the rotation below would move `current` away and put nothing
	// in its place, which trades a rollback point for an empty directory.
	// `bm/update.uc:375-376` cannot reach it (refuses an empty
	// `downloaded` first), and `fromDir` refuses its own empty case with a
	// better sentence - this is the guard for the third caller nobody has
	// written yet.
	if (!length(files)) {
		return refuse('keep', 'empty-set',
			'an empty set would rotate the rollback point away and leave nothing in its place', null);
	}

	let wanted = [];

	for (let entry in files) {
		if (type(entry) != 'object' || type(entry.name) != 'string' || type(entry.path) != 'string') {
			return refuse('keep', 'bad-argument',
				'every entry is {name, path} with two strings; entry ' + length(wanted) + ' is not',
				{ at: length(wanted) });
		}

		if (!match(entry.name, SAFE_FILE)) {
			return refuse('keep', 'unsafe-name', sprintf('%J', entry.name) +
				' is not a plain .apk name, so none of this set is kept - a set missing one archive' +
				' reinstalls as a mixture of two releases',
				{ file: sprintf('%J', entry.name) });
		}

		// A NAME TWICE REFUSES THE WHOLE SET, and it is the whole-set rule
		// applied to the one shape that slips past `SAFE_FILE`: two entries
		// naming the same archive are ONE file in the store, so the copy loop
		// writes it twice, `packages[]` reports it twice and the notice says
		// "2 archive(s) kept" over one. `bm/update.uc:372` builds this list
		// from a manifest, and a manifest that lists one `file` twice is a
		// release nobody should half-record. `fromDir` cannot produce it - a
		// directory listing has no duplicates - so this guards the update
		// road alone. Found at T37 by the probe agent.
		for (let seen in wanted) {
			if (seen.name == entry.name) {
				return refuse('keep', 'duplicate-name',
					sprintf('%J is named twice in one set, and two entries for one archive would be recorded as two kept when the store holds one', entry.name),
					{ file: entry.name });
			}
		}

		push(wanted, entry);
	}

	let dirs = stashDirs();
	let rotated = false;
	if (isDir(dirs.current)) {
		let unchanged = unchangedSet(wanted, dirs);
		if (isRefusal(unchanged))
			return unchanged;
		if (unchanged === true) {
			let names = [];
			for (let entry in wanted)
				push(names, entry.name);
			notice('stash.keep: archives are unchanged; keeping the existing rollback set');
			return ok({ packages: names, missed: [], rotated: false, unchanged: true,
				previous: isDir(dirs.previous), store: dirs.current });
		}
	}

	// THE ORDER, AND WHICH DIRECTORY HOLDS A COMPLETE INSTALLABLE SET AT
	// EVERY INSTANT. The set that matters is the one the router ran until apk
	// replaced it a moment ago, because that is what `rollback()` reinstalls:
	//
	//   before      current = that set        previous = the set before it
	//   rmdirTree   current = that set        previous = gone
	//   rename      current = gone            previous = that set
	//   mkdirp      current = empty           previous = that set
	//   copy…copy   current = filling         previous = that set
	//   after       current = the new set     previous = that set
	//
	// So the set is never absent from the store; only its NAME changes, and
	// the window is the two syscalls between the `rmdirTree` and the
	// `rename`, during which `previous` does not exist and the set is still
	// under `current`. THAT WINDOW IS THE SMALLEST ONE AVAILABLE and not a
	// choice: `rename(2)` will not move a directory onto a non-empty one
	// (ENOTEMPTY), so `previous` has to go before `current` can take its
	// name, and there is no third name to stage through that is not `staged`,
	// which belongs to the update job. Nothing is copied or read inside it -
	// two `rename`-class calls back to back - and a `bmctl rollback` that
	// lands exactly in it finds no `previous` and REFUSES with the sentence
	// at `bm/update.uc:482-487`. Refusing is the correct behaviour there: it
	// installs nothing, on a router that is running packages apk has just
	// reported as installed.
	//
	// Copying into `current` first and rotating afterwards would close that
	// window and open a worse one - see the copy loop below for why the
	// rotation has to be the half that happens first.
	//
	// `rmdirTree` is `api/fs.rmdirTree`, whose fence allows `/etc/bm...`
	// (`api/fs_temp.uc:78`) and which removes the directory itself, not only
	// its entries - so `rename` lands on a name that is not there rather than
	// on an empty directory, which is what `packages/ci/fakes/fs.uc:339-344`
	// records as the shape every caller of `api/fs.rename` has.
	if (isDir(dirs.current)) {
		let cleared = rmdirTree(dirs.previous);

		// A refusal names a root this package may not walk, or one that is
		// there and is not a directory - something has put a file or a
		// symlink at `previous`, which is a router to look at rather than a
		// call to retry. `false` is the ordinary "it was not there" for a
		// router that has never updated, and only matters if the path is
		// still there afterwards, which means a child would not go.
		if (isRefusal(cleared)) {
			return refuse('keep', 'previous-not-clearable', dirs.previous +
				' could not be cleared (' + reasonOf(cleared) + '), so nothing was rotated and the store is untouched',
				{ path: dirs.previous, detail: reasonOf(cleared), rotated: false });
		}

		if (cleared !== true && exists(dirs.previous)) {
			return refuse('keep', 'previous-not-clearable', dirs.previous +
				' is still there after a removal that did not finish, so the rotation was not attempted',
				{ path: dirs.previous, rotated: false });
		}

		let moved = rename(dirs.current, dirs.previous);

		// STOP HERE, AND DO NOT COPY. `current` still holds the complete set
		// the router ran until a moment ago; overwriting it with the new
		// archives is the one action that destroys it for good, and it is
		// exactly what the legacy body does - `bm/update.uc:306-307` throws
		// the `rename`'s answer away and carries straight on into the copy
		// loop. Leaving it where it is keeps the set recoverable by hand,
		// which is the whole difference between a bad day and a router with
		// no way back.
		if (isRefusal(moved)) {
			// `previous` IS REPORTED, AND THE SENTENCE NO LONGER PRETENDS
			// NOTHING MOVED. It said "nothing was written over it", which is
			// true of `current` and hides what matters: `previous` was
			// removed a few lines up, so a router that had a rollback point
			// a moment ago may now have none, and `bmctl rollback` will
			// refuse. `current` still holds the set this router ran and is
			// the way back - through a re-run of the stash, not through
			// `rollback` - which is the sentence an operator needs. Every
			// other post-mutation refusal here already carries `previous`;
			// this was the one that did not. Found at T37 by the probe agent.
			return refuse('keep', 'rotate-failed', dirs.current + ' would not move to ' +
				dirs.previous + ' (' + reasonOf(moved) + '); the set it holds is the one this router ran' +
				' and nothing was written over it, but ' + dirs.previous + ' was cleared first, so' +
				' a rollback has nothing to go back to until this is re-run',
				{ from: dirs.current, to: dirs.previous, detail: reasonOf(moved), rotated: false,
				  previous: isDir(dirs.previous) });
		}

		rotated = true;
	}

	// NOT ROTATING WHEN THERE IS NO `current` IS DELIBERATE, and it is the
	// one behaviour that differs from `bm/update.uc:305`, which empties
	// `previous` unconditionally. A router whose first install came from the
	// app before R18 shipped has a `previous` and no `current`; there is
	// nothing to put in `previous`'s place, so emptying it would trade a
	// rollback point - stale, but a real set this router once ran - for
	// nothing at all, which is the same trade the empty-set refusal above
	// declines to make. It self-corrects: this call writes `current`, and the
	// next one rotates properly.

	if (mkdirp(dirs.current, STORE_MODE) !== true) {
		// Reached for a router whose overlay is full or read-only. The
		// `bad-argument` road of `mkdirp` cannot be reached from here -
		// `stashDirs()` builds an absolute path - so this really is the disk.
		return refuse('keep', 'store-unwritable', dirs.current +
			' could not be created, so the new set was not recorded' +
			(rotated ? ' - the rotation did happen, so `bmctl rollback` still has the set this router ran' : ''),
			{ path: dirs.current, rotated: rotated, previous: isDir(dirs.previous) });
	}

	let kept = [];
	let missed = [];

	// COPIED, NOT RENAMED, and `api/fs.copy` rather than `cp`. The reason for
	// the first is `bm/update.uc:312-315`'s, arrived at on a real router:
	// `/tmp` is tmpfs and `/etc` is the overlay, so a rename across them
	// fails with EXDEV - `api/fs.rename` would answer `rename-failed` and the
	// store would be silently empty on exactly the router that needs it. The
	// reason for the second is that `system(['cp', ...])` is api-only and its
	// exit status was the whole of what the legacy line knew (`:316`);
	// `copy()` was written to retire that call by name (`api/fs_write.uc:
	// 412-420`) and answers a refusal that says WHICH failure it was.
	//
	// THE PAYLOAD IS BINARY AND THAT IS SAFE HERE, which is worth writing
	// down because every other caller `copy()` was designed for carries text.
	// `readfile` builds a length-counted string and drops the sentinel NUL
	// from the count (`ucode-src/lib/fs.c:2773-2777`), and `writefile` writes
	// `ucv_string_length(data)` bytes with one `fwrite`
	// (`ucode-src/lib/fs.c:2870-2873`) - so a gzip archive with NULs through
	// the middle of it round-trips byte for byte.
	//
	// `COPY_MAX` IS 1 MiB (`api/fs_write.uc:56`) AND THESE ARCHIVES ARE NOT
	// NEAR IT: the five built today are 11-37 KB (`dist-packages/`), about
	// 28x of headroom on the largest. The bound is still a real road out -
	// `too-large`, refused rather than truncated - and it lands in `missed`
	// below like any other failure rather than being assumed away.
	//
	// The mode is left to `writeAtomic`'s 0644 default rather than chosen: it
	// is what `cp` under procd's umask produced, so the store on an upgraded
	// router looks the same as it did, and the 0700 directory is the fence.
	for (let file in wanted) {
		let done = copy(file.path, dirs.current + '/' + file.name, null);

		if (isOk(done)) {
			push(kept, file.name);

			continue;
		}

		// One line per file, as `bm/update.uc:317` writes - and unlike that
		// one, it is not the only thing that happens. See below.
		err('stash.keep: ' + file.name + ' was not copied into ' + dirs.current +
			' (' + reasonOf(done) + '), so `bmctl rollback` could not reinstall it');

		push(missed, { name: file.name, reason: reasonOf(done) });
	}

	// THE LEGACY DEFECT THIS FIXES. `bm/update.uc:315-318` logs a line for
	// each file `cp` would not copy and then `:320` returns `true` anyway, so
	// a caller - and `:403` does not even look - cannot tell a complete
	// rollback set from a store with a hole in it. It is the failure nobody
	// finds until the rollback, which is the worst moment to find it.
	//
	// So an incomplete set is a REFUSAL, and the half-written directory is
	// removed rather than left. Both halves matter. The refusal because
	// `isOk()` must not answer yes about a store that cannot be rolled back
	// to; the removal because the archives that DID copy would otherwise
	// become the next update's `previous` and be reinstalled as a partial
	// set, which is the failure the whole-set rule at the top of this
	// function exists to prevent - arrived at by a different road.
	//
	// What is left afterwards is the good state: `previous` holds the
	// complete set this router ran, `current` holds nothing, and the next
	// `keep()` will not rotate (there is no `current`), so that complete set
	// stays the rollback point until one is written successfully.
	if (length(missed)) {
		let swept = rmdirTree(dirs.current);
		let partial = (swept !== true && exists(dirs.current));

		if (partial) {
			err('stash.keep: ' + dirs.current + ' still holds a partial set that would not delete;' +
				' remove it by hand before the next update rotates it into ' + dirs.previous);
		}

		return refuse('keep', 'incomplete', length(missed) + ' of ' + length(wanted) +
			' archive(s) did not reach ' + dirs.current + ', so no rollback set was recorded for this release',
			{
				packages: [],
				missed: missed,
				rotated: rotated,
				previous: isDir(dirs.previous),
				partial: partial,
				store: dirs.current
			});
	}

	// `previous` is read back rather than inferred from `rotated`: a router
	// that reached here without rotating may still have a rollback point from
	// an earlier update, and this key answers "can `bmctl rollback` do
	// anything" rather than "did this call move something".
	let previous = isDir(dirs.previous);

	notice('stash.keep: ' + length(kept) + ' archive(s) kept for rollback in ' + dirs.current +
		' (' + join(', ', kept) + ')' +
		(rotated ? '; the set this router ran is now ' + dirs.previous : '') +
		(previous ? '' : '; there is still no previous set to roll back to'));

	return ok({
		packages: kept,
		missed: [],
		rotated: rotated,
		previous: previous,
		store: dirs.current
	});
};

/**
 * The same rotation, entered from a directory a person or the app named:
 * `{ok:true, packages, previous, ...}` or a refusal.
 *
 * This is `bmctl stash DIR`'s body (§5.2, R18 [F30]). The module calls it
 * after every successful app-path `apk add` from 3.6.0; `bm/agent/view/
 * cli.uc` already dispatches `bmctl stash DIR` here, and the argument
 * shapes below are written for both callers, not around either alone.
 *
 * IT FAILS CLOSED ON THE DIRECTORY BEFORE IT LISTS ANYTHING, because unlike
 * `keep()` this one's argument came off a command line. Three checks, in
 * order, and each is a different finding: the name is not the `mktemp -d`
 * shape the app makes (`STAGING` above); the path does not resolve to itself;
 * it is not a directory.
 *
 * THE SECOND CHECK IS THE `/tmp` ONE AND IT IS NOT REDUNDANT. `/tmp` is mode
 * 01777 (`procd-src/initd/early.c:75`), so any process on the router can
 * create `/tmp/bm-stage.AAAAAA` first - as a SYMLINK to a directory of its
 * choosing - and `STAGING` matches the NAME, not the inode. That is the
 * reading `api/fs_temp.uc:237-246` writes out for `rmdirTree`'s root, applied
 * to the other door; here the consequence would be root copying archives an
 * unprivileged process chose into the store, where a later `bmctl rollback`
 * `apk add --allow-untrusted`s them. `realpath(3)` resolves every component,
 * so a link is caught by answering something other than the path handed in -
 * and `/tmp` is a real tmpfs mount on OpenWrt rather than a link (it is
 * `/var` that points at it, `openwrt-src/package/base-files/Makefile:
 * 223-224`), so a legitimate staging directory always resolves to itself.
 *
 * WHAT IT DOES NOT CLOSE, said plainly: the resolve and the reads that follow
 * it are two different moments, so a link swapped in between them is not
 * caught - `api/fs.realpath`'s own header refuses to let a resolve decide
 * whether a write may happen, for this reason. Closing it needs a door this
 * layer does not have (an `lstat` at §4.2, or directory-relative reads ucode
 * has no binding for). The static case - pre-create the name and wait - is
 * the reachable one and is the one this closes. Note also that the fake's
 * `realpath` is the identity function (`packages/ci/fakes/fs.uc:461`), so a
 * probe cannot exercise the refusal until the fake resolves its own links.
 */
export function fromDir(dir) {
	if (type(dir) != 'string' || !match(dir, STAGING)) {
		return refuse('fromDir', 'not-a-staging-dir', sprintf('%J', dir) +
			' is not a /tmp/bm-stage.XXXXXX directory, so nothing was listed or copied',
			{ dir: sprintf('%J', dir) });
	}

	let real = realpath(dir);

	if (type(real) != 'string') {
		return refuse('fromDir', 'dir-unreadable', dir + ' would not resolve - it is not there, or a' +
			' component of it cannot be searched', { dir: dir });
	}

	if (real != dir) {
		return refuse('fromDir', 'resolves-elsewhere', dir + ' resolves to ' + real +
			' - a name under a world-writable /tmp that is a link to somewhere else is refused, never followed',
			{ dir: dir, resolved: real });
	}

	if (!isDir(dir))
		return refuse('fromDir', 'not-a-directory', dir + ' is not a directory', { dir: dir });

	let names = listDir(dir, null);

	// `null` is "the directory would not open", which `api/fs.listDir` keeps
	// distinct from the empty array on purpose. A refusal cannot arrive here
	// (`dir` is a string by the first check), so this is the disk.
	if (type(names) != 'array')
		return refuse('fromDir', 'dir-unreadable', dir + ' would not list', { dir: dir });

	let wanted = [];
	let skipped = [];
	let selected = null;
	let manifest = readJson(dir + '/bm-packages.json');
	// Old staging directories may have no manifest or only schema 1. Schema 2
	// is authoritative about which binaries may become a rollback set.
	if (type(manifest) == 'object' && manifest.manifestSchema != null && manifest.manifestSchema !== 1) {
		let parsed = parseManifest(sprintf('%J', manifest));
		if (parsed.ok !== true)
			return refuse('fromDir', 'invalid-manifest', reasonOf(parsed), { dir: dir });
		selected = {};
		for (let entry in selectFiles(manifest, apkArchitecture(), { native: exists('/usr/lib/ucode/bmfast.so') }))
			selected[entry.file] = true;
	}

	// Selection by suffix, refusal by `SAFE_FILE` inside `keep()` - the split
	// `ARCHIVE`'s header argues for. The pattern is not passed to `lsdir` as
	// its filter because a filtered listing cannot tell "there is nothing
	// else in here" from "there is something else in here and it was dropped
	// silently", and the second is a staging directory worth naming.
	for (let name in names) {
		if (match(name, ARCHIVE) && (selected === null || selected[name]))
			push(wanted, { name: name, path: dir + '/' + name });
		else
			push(skipped, name);
	}

	if (length(skipped)) {
		debug('stash.fromDir: ' + dir + ' also holds ' + join(', ', skipped) +
			'; not part of a rollback set');
	}

	// Said here rather than left to `keep()`'s own empty-set guard, because
	// only this side knows whether the directory was empty or held things
	// that were not archives - and a person who ran the verb against the
	// wrong directory needs to be told which.
	if (!length(wanted)) {
		return refuse('fromDir', 'empty-set', dir + ' holds no .apk file' +
			(length(skipped) ? ' (only ' + join(', ', skipped) + ')' : '') +
			', so there is nothing to keep and the store was left alone',
			{ dir: dir, skipped: skipped });
	}

	// Spread rather than mutation: `keep()`'s answer belongs to `keep()`, and
	// `ok`/`refusal` both build a fresh object, so adding this side's two
	// keys to a copy keeps the two contracts separable. Neither key collides
	// with one `keep()` sets. Bound to a local first rather than spread out
	// of the call - the same shape every other spread in this tree has, and
	// one fewer thing for a reader to hold in their head at the one line that
	// decides what this whole function answers.
	let answer = keep(wanted);

	return { ...answer, dir: dir, skipped: skipped };
};
