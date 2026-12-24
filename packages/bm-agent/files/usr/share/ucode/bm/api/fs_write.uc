// The half of §4.2 that CHANGES the filesystem, and therefore reads itself
// back.
//
// A file of its own for the arithmetic `api/fs.uc`'s header carries: §4.2 as
// one file came to 485 lines against the 300-line api ceiling of
// `packages/docs/layers.md#table:layers`, whose own rule is "split by
// behaviour, don't cut comments". The behaviour here is §4's third
// convention - "every write reads back through the same file's reader and
// returns `{ok, readBack}`; a disagreement is `ok:false` with the
// disagreement in `reason`" - which is a different job from answering what is
// on the disk. `api/fs.uc` re-exports every name below, so `fs.writeAtomic`,
// `fs.mkdirp` and the rest are what callers above still write.
//
// `stat` and a local `isDir` are spelled here rather than imported from
// `api/fs.uc`, because `api/fs.uc` imports THIS file: ucode resolves an
// import when it compiles the file that names it, and a cycle between two
// modules is not a thing to find out about on a router. The cost is three
// lines; the alternative is a load order nothing in the language guarantees.
//
// `attach({fs})` is here too, and `api/fs.attach` forwards to it and to
// `fs_temp`'s, so one call from a probe swaps the module for all three.
//
// WHICH OF THE THREE ANSWERS EACH FUNCTION GIVES
// (`packages/docs/layers.md#anchor:api-answers`), because this file has both
// shapes in it and the difference is not arbitrary:
//
//   `writeAtomic`, `writeJson` and `copy` answer `{ok:true, readBack}` or
//   `{ok:false, reason}` - §4's third convention, an envelope either way, and
//   the reason is what a view renders.
//   `mkdirp`, `unlink` and `chmod` answer a BOOLEAN, because the question each
//   asks the disk has a yes-or-no answer that this file then VERIFIES: mkdirp
//   re-`stat`s every component it made, so a `false` from it is an observation
//   ("that directory is not there") and not a shrug. `false` is a value.
//   All six REFUSE an argument they will not take, with `{ok:false, reason}`
//   and never with `null` or `false`. A bad argument is a call to fix, and
//   `mkdirp('etc/bm')` answering the same `false` as a full filesystem is how
//   a relative path stays in a caller for a release.
//
// Every refusal `refuse()` builds is logged. `writeAtomic`'s six are not, and
// that is a gap left deliberately for now rather than an oversight: it is the
// one function in §4.2 whose refusals every caller already renders (`state.
// write` logs `read-back-disagrees` itself), and doubling them would put two
// lines in `logread` for one failure.

import * as fs from 'fs';
import { ok, refusal } from 'bm.lib.errors';
import { err } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

const FILE_MODE = 0o644;
const DIR_MODE = 0o700;
const SECRET_MODE = 0o600;

// `copy()` reads the whole file before writing it, so it carries a ceiling
// rather than pretending to stream: far above every config, key and manifest
// it retires `cp` for, far below what a 128 MB router would notice.
const COPY_MAX = 1048576;

const ABSOLUTE = /^[/]/;

let os = fs;

/**
 * One refusal, said once, and answered as `{ok:false, reason}` - which is not
 * the shape a function typed `bool` can carry, and that is the point.
 *
 * IT USED TO ANSWER `false`, so `mkdirp('etc/bm', ...)` - a relative path, a
 * caller bug, refused before a syscall was made - and `mkdirp('/etc/bm')` on a
 * read-only overlay answered the same value. One of those is fixed by editing
 * the call and the other by looking at the router. The boolean roads out are
 * still `false` (see the file header); only the "I will not take this
 * argument" roads changed.
 */
function refuse(what, reason, why, extra) {
	err('fs.' + what + ' refused: ' + why);

	return refusal(reason, extra);
}

/** Local, for the reason the header gives: importing `api/fs.isDir` would
 * make a cycle out of two modules that already import each other's halves. */
function isDir(path) {
	let info = os.stat(path);

	return (type(info) == 'object' && info.type == 'directory');
}

/** The seam a probe injects the fake through; `api/fs.attach` forwards here.
 * A shape without a callable `readfile` changes nothing and answers false -
 * clearing `os` would put a probe that mis-attached back onto the real
 * filesystem without saying so. False rather than a refusal for the reason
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
 * Every missing component, created at `mode` (0700 by default). True, a
 * refusal for a path this will not take, or false for a component that is not
 * there afterwards.
 *
 * `mkdir` answers null for a path already there (EEXIST, `ucode-src/lib/fs.c:1801-1813`), so
 * each component is re-`stat`ed rather than having its failure believed:
 * racing another writer is expected, anything else is not - the shim's own
 * `ensureDir` in `bm/state.uc` says it in those words, pointed at by name
 * rather than by a line number for the reason `api/fs.uc`'s `chmod` re-export
 * gives: a line number is a copy of where something sits, and copies drift.
 *
 * THE `false` IS AN OBSERVATION, WHICH IS WHY IT IS NOT `null`. This function
 * does not report what `mkdir` said; it asks the disk afterwards and answers
 * what the disk showed. "That component is not a directory" is a fact the
 * system supplied, so it is a value - where `null` in §4.2 means the system
 * supplied nothing at all. It is logged, because a directory that would not be
 * made is a real failure and the sentence is all an operator gets.
 */
export function mkdirp(path, mode) {
	if (type(path) != 'string' || !match(path, ABSOLUTE))
		return refuse('mkdirp', 'bad-argument', 'an absolute path, not ' + sprintf('%J', path),
			{ path: sprintf('%J', path) });

	let made = (type(mode) == 'int') ? mode : DIR_MODE;
	let walked = '';

	for (let part in split(path, '/')) {
		if (!length(part))
			continue;

		walked = walked + '/' + part;

		if (isDir(walked))
			continue;

		os.mkdir(walked, made);

		// NOT `refuse()`: nothing declined anything here. The call was made and
		// the re-`stat` afterwards says the directory is not there, which is the
		// boolean "no" this function is typed to answer. The word in the line
		// changed with it, so `logread` no longer calls a full filesystem a
		// refusal.
		if (!isDir(walked)) {
			err('fs.mkdirp: cannot create ' + walked);

			return false;
		}
	}

	return true;
};

/**
 * `true` when the file is gone because this call removed it; `false` when it
 * was not there or would not go; a refusal for a path that is not a string.
 * Never a raise.
 *
 * THE FIRST SENTENCE USED TO READ "Gone, or it was not there - false either
 * way", WHICH INVERTED THE FUNCTION IT DOCUMENTS. `uc_fs_unlink` answers
 * `true` on a successful `unlink(2)` and `err_return(errno)` - so `null` -
 * on every failure (`fs.c`), and the line below is `=== true`: a removal that
 * WORKED is the `true` case, and `false` covers ENOENT and EACCES together.
 * A reader who believed the old sentence would conclude the answer carries no
 * information and stop testing it, which is exactly what four call sites in
 * `bm/guard.uc` did (`bm/guard.uc:121`, `bm/guard.uc:135`, `bm/guard.uc:145`, `bm/guard.uc:210`) - each one discarding the
 * answer under a comment claiming the ORDER of the removal is what keeps a
 * router safe, when the order only helps if the removal happened. Found at
 * T37 by an agent reading the two side by side.
 *
 * WHAT `false` STILL CANNOT SEPARATE: a path that was not there from one this
 * process may not unlink. Both are `err_return(errno)`, and the errno slot is
 * consumed by whoever reads it next, so there is nothing left here to ask. A
 * caller that needs the two apart asks `exists()` first. That much of the old
 * sentence was true and is kept.
 *
 * A path that is not a string is the third answer: a refusal, because there
 * is no name for this to have removed and a caller that reads `false` would
 * take it as "it was not there" and carry on.
 *
 * WHY THERE IS NO `stat` AFTERWARDS, SAID RATHER THAN LEFT TO BE NOTICED (O59,
 * answered at T44). §4's convention 3 as D152 words it asks for a read-back
 * wherever the OS has readable state, and its second clause asks the header to
 * name the reason where the call does not take one - this is that clause.
 * `unlink(2)` returning 0 IS the read-back: the kernel is reporting that it
 * removed the directory entry, which is the whole of what this call did, and a
 * `stat` after it can only add a race - a path something else re-created in
 * between would read as a failed removal, and a path a second process removed
 * first would read as a success this call did not earn. `chmod` below reads
 * back because the state it sets OUTLIVES the call and can disagree with it;
 * a removal leaves no state to disagree with.
 *
 * THE READ-BACK WINDOW A CALLER HAS, since it is a different question: "is it
 * gone NOW" is `fs.exists(path)`, and "was it there before this ran" is a read
 * taken FIRST, which is the one this tree actually needs.
 * `bm/agent/ctl/guard.uc`'s `forget()` does exactly that - it reads `active()`
 * before calling `api/state.remove` (itself one line onto this function), so
 * that "there was nothing armed", its ordinary road, does not log the same
 * `false` as a record that would not be removed. That read is the separator
 * this function cannot provide from the inside, and it belongs where the two
 * outcomes mean different things to somebody: in the caller.
 */
export function unlink(path) {
	if (type(path) != 'string')
		return refuse('unlink', 'bad-argument', 'a path is a string, not ' + sprintf('%J', path),
			{ path: sprintf('%J', path) });

	return (os.unlink(path) === true);
};

/**
 * The mode of a path that is already where it belongs. True, false, or a
 * refusal for arguments this will not take.
 *
 * One `chmod(2)` and one `stat(2)`: `uc_fs_chmod` type-checks its two
 * arguments, calls `chmod(2)` once, and either answers `true` or leaves through
 * `err_return` (`ucode-src/lib/fs.c:2031-2044`). THERE IS NOTHING HERE TO RAISE - `err_return`
 * stores the errno in the VM registry and returns NULL (`ucode-src/lib/fs.c:81-84`), which
 * arrives as `null` - so `!== true` collects every failing ending into one
 * `false`: a path that is not there, a mode this process may not set
 * (`packages/ci/fakes/fs_faults.uc:69-71` names both), arguments the C would not take.
 * `fs.error()` is what would read that stashed errno back - it answers
 * `strerror` and clears the slot (`ucode-src/lib/fs.c:136-146`) - and nothing under `bm/`
 * calls it, so WHICH failure it was is not recoverable here.
 *
 * AND THEN IT READS THE BITS BACK, which is the half that was missing until
 * T44 closed O59. §4's convention 3 as D152 words it asks for a read-back
 * wherever the OS has readable state to give, and a mode is the cheapest such
 * state in this file: one `stat(2)` on a path the call has just touched. So
 * `true` now means the bits on disk ARE the bits asked for - masked to the
 * permission nine on both sides, the same comparison and the same mask
 * `writeAtomic` makes on its own target below - and `false` covers the third
 * ending as well as the first two: a filesystem that accepted the call and
 * ignored it (the shape `packages/ci/fakes/fs_faults.uc:78-83` arms its `mode` fault to reach).
 * A `stat` that will not answer is also `false`, because an unanswered
 * question is not a yes.
 *
 * THE ARGUMENT GUARD IS NOT REDUNDANT WITH `=== true`, though it looks it: a
 * bad path would come back null and answer false without it. It duplicates the
 * REAL module's check (`fs.c:2037-2039`, `err_return(EINVAL)` for a non-string
 * path or a non-integer mode) and NOT the fake's - with no fault armed,
 * `fakes/fs.uc:374-384` answers true for a path its store holds and merely
 * declines to RECORD a mode that is not an int (`:380-381`). Drop this line and
 * `chmod(p, '600')` is false against the real module and true against the fake,
 * which is the one disagreement no probe here could catch - every one of them
 * runs on the fake (`probes/api-fs.uc:32`).
 *
 * AND IT NO LONGER ANSWERS THAT WITH THE SAME `false` as a failed syscall.
 * `chmod(p, '600')` is a mode written as a string - the caller has a bug, and
 * a refusal says which; a `chmod` the kernel refused is the boolean "no, the
 * bits are not set", which is the only thing knowable afterwards (the
 * paragraph above). Both still leave a sentence: the refusal writes one, and
 * the `false` is the one road here that stays silent, because `chmod(2)`
 * failing on a path that is simply not there is how this is asked about most
 * of the time.
 *
 * NOT THE CALL `writeAtomic` MAKES. That one reaches `os.chmod` directly so it
 * can take its temporary away in the same breath, and it needs the two
 * outcomes told apart - a chmod that did not take is `chmod-failed` with the
 * temporary removed, and a target whose bits are wrong after the rename is
 * `mode-disagrees` - where this one has a boolean to answer with and folds
 * them together. The reading is now the same on both roads; only the shape of
 * the answer differs.
 *
 * `api/fs.uc`'s `chmod` re-exports it under §4.2's own name and is this
 * function's only caller in shipped code; nothing above §4.2 calls that door
 * either, so `packages/ci/probes/api-fs.uc:127-128` - one chmod, then the store
 * asserted for the new bits - is the whole of what is proven about it.
 */
export function chmod(path, mode) {
	if (type(path) != 'string' || type(mode) != 'int')
		return refuse('chmod', 'bad-argument', 'a path is a string and a mode is an int, not ' +
			sprintf('%J', path) + ' and ' + sprintf('%J', mode),
			{ path: sprintf('%J', path), mode: sprintf('%J', mode) });

	if (os.chmod(path, mode) !== true)
		return false;

	// THE READ-BACK (O59, closed at T44), and it is `writeAtomic`'s own, three
	// lines below where that function does it to its target. §4's convention 3
	// as D152 words it: read back where the OS has readable state, and a mode
	// is the cheapest readable state there is - one `stat(2)` on a path the
	// call has just touched. A `stat` that will not answer is `false` for the
	// same reason a `chmod` that will not: what is knowable afterwards is
	// whether the bits are the bits, and an unanswered question is not a yes.
	let back = os.stat(path);

	if (type(back) != 'object')
		return false;

	return ((back.mode & 0o777) == (mode & 0o777));
};

/**
 * A temporary file that replaces its target, or a refusal saying why.
 *
 * `bm/state.uc:72-100`'s pattern, generalised: write beside the target, set
 * the mode, rename. The rename is what makes it atomic - within one directory
 * a reader sees the previous file or the new one and never half of either -
 * and what it guards against is a power cut, not a bug.
 *
 * The read-back is a fresh `stat`, not the count `writefile` answered with: a
 * short write, a full filesystem and a rename that landed somewhere unexpected
 * all look identical from inside the call that made them.
 *
 * Two properties inherited from `state.uc`, worth knowing before writing a
 * secret through this. The temporary is the target's name plus `.tmp`, so two
 * writers of ONE path collide - the shape this tree already has (§4.3's "one
 * writer per state name"). And between `writefile` and `chmod` the file exists
 * at whatever the umask allows for as long as one C call takes: under
 * `/etc/bm` (0700, root) nothing else can open it then, and a caller writing
 * elsewhere has to make the directory the fence.
 *
 * THE MODE IS READ BACK TOO, and §4.2's "read-back compares size" is a floor
 * here rather than the whole rule. `chmod` answers `true` or null
 * (`ucode-src/lib/fs.c:2031-2044`: one `chmod(2)` and `err_return(errno)`), and with its
 * answer discarded a `writeJson` that asked for 0600 could land at whatever
 * procd's 0022 umask left - 0644 - and still say `ok:true` with a readBack
 * object beside it. That is the one thing the `mode` argument exists for, so
 * a chmod that did not take is `chmod-failed` with the temporary removed
 * (nothing has been renamed yet, so the target still holds the previous
 * bytes), and a target whose bits are not the ones asked for after the rename
 * is `mode-disagrees`.
 *
 * THE COMPARISON IS THE PERMISSION BITS ALONE, both sides masked. `stat`'s
 * `mode` is `st.st_mode & ~S_IFMT` (`ucode-src/lib/fs.c:1702`), which drops the file type
 * and KEEPS setuid, setgid and sticky - so an unmasked compare would be a
 * check on those three as well. Nothing in this tree asks for one (0644,
 * 0700, 0600 are the whole set), and a caller that did would be asking this
 * to enforce something no other line here is written for. Masking says which
 * question is being answered instead of half-answering a second one; a write
 * that needs a setuid bit verified needs a `mode` contract of its own first.
 */
export function writeAtomic(path, text, mode) {
	if (type(path) != 'string' || !match(path, ABSOLUTE) || type(text) != 'string')
		return refusal('bad-argument', { path: sprintf('%J', path) });

	let temp = path + '.tmp';
	let want = (type(mode) == 'int') ? mode : FILE_MODE;
	let wrote = os.writefile(temp, text);

	if (type(wrote) != 'int' || wrote != length(text)) {
		os.unlink(temp);

		return refusal('write-failed', { path: path, wanted: length(text) });
	}

	if (os.chmod(temp, want) !== true) {
		os.unlink(temp);

		return refusal('chmod-failed', { path: path, mode: sprintf('%o', want) });
	}

	if (os.rename(temp, path) !== true) {
		os.unlink(temp);

		return refusal('rename-failed', { path: path });
	}

	let back = os.stat(path);

	if (type(back) != 'object' || back.size != length(text))
		return refusal('read-back-disagrees', { path: path, wanted: length(text),
			readBack: (type(back) == 'object') ? back.size : null });

	// The rename HAS happened by the time this can fire, so it is a report that
	// the file is in place with the wrong bits - not a rollback. A caller that
	// cares has to `chmod` or unlink it itself; putting the previous bytes back
	// from here would mean writing a file this function has just said it cannot
	// vouch for.
	if ((back.mode & 0o777) != (want & 0o777))
		return refusal('mode-disagrees', { path: path, wanted: sprintf('%o', want & 0o777),
			readBack: sprintf('%o', back.mode & 0o777) });

	return ok({ readBack: { size: back.size, mode: back.mode & 0o777, mtime: back.mtime } });
};

/**
 * Move a path to another path on the SAME filesystem. `{ok:true, from, to}`, a
 * refusal this door decided, or a refusal naming what the disk did.
 *
 * WHY THIS EXISTS AND `writeAtomic` IS NOT IT. `writeAtomic` renames too, at
 * `bm/api/fs_write.uc:359`, but its subject is always a temporary it wrote itself, in the
 * directory it is writing into, and the name it moves onto is one it built.
 * The caller this is written for is `bm/agent/ctl/stash.uc`, which rotates
 * `/etc/bm/packages/current` onto `/etc/bm/packages/previous` - two
 * DIRECTORIES neither of which this layer created - so nothing about the
 * temporary-file shape transfers, and until this function existed the whole
 * rotation had no api door at all. Recorded as O73 and decided as D132.
 *
 * IT IS NOT A COPY AND IT MUST NOT BECOME ONE. `rename(2)` inside one
 * filesystem either happened or did not, with no third state: the rollback set
 * this rotates is on the overlay, in the middle of an update, and a
 * copy-then-remove has a window in which neither `current` nor `previous`
 * holds a complete set of archives - the exact state `api/bm_tree.uc:186-202`
 * says that store exists to survive. A caller wanting bytes moved ACROSS
 * filesystems asks `copy()` and then `unlink()`, and owns the window it has
 * just opened.
 *
 * ACROSS FILESYSTEMS IT FAILS, and it fails as a fact rather than as an
 * argument this door declined. `rename(2)` answers EXDEV, `uc_fs_rename` turns
 * every errno into `err_return(errno)` and so into `null` (`ucode-src/lib/fs.c:81-84`), and
 * this reports `rename-failed`. EXDEV cannot be told apart from ENOSPC or
 * EROFS from here, which is why the refusal says what did not happen rather
 * than guessing why - `bm/update.uc:312-315`'s own `cp` comment is the same
 * reading, arrived at on a real router.
 *
 * THE READ-BACK IS BOTH ENDS, which is §4's third convention applied to a call
 * whose success has two halves. A `to` that is there alone would pass for a
 * filesystem that copied instead of moving, and a `from` that is gone alone
 * would pass for one that only unlinked; a mover that did half of one is
 * `read-back-disagrees`, with `arrived`/`sourceGone` saying which half.
 *
 * AND IT IS `lstat`, NOT `stat`, WHICH IS THE ONE SUBTLE LINE HERE.
 * `rename(2)`'s subject is the DIRECTORY ENTRY, not whatever it resolves to,
 * and `stat` follows a symlink (`uc_fs_stat` is `uc_fs_stat_common` with
 * `use_lstat` false, `ucode-src/lib/fs.c:1752-1754`). So a dangling link - a link this
 * process is entitled to move, pointing at a file that is not there - renames
 * perfectly and then reads back as ARRIVED NOWHERE, and this function would
 * report `read-back-disagrees` for a call the kernel completed. `lstat` asks
 * about the entry, which is the thing that moved. The same reading
 * `api/fs_temp.takePayload` is built on (`bm/api/fs_temp.uc:331`), for the same
 * reason. `isDir` is not used for either end: the subject may be a file, a
 * directory or a link, and the question is only whether something is there.
 *
 * A PATH ONTO ITSELF IS REFUSED. `rename(2)` says that succeeds and changes
 * nothing, so the read-back below would find `from` still there and report
 * `read-back-disagrees` - a failure sentence for a call that did exactly what
 * POSIX promises. A caller that asked for it has a bug and `same-path` names
 * it; a caller that reached it by rendering the same path twice gets the one
 * message that says so.
 */
export function rename(from, to) {
	if (type(from) != 'string' || !match(from, ABSOLUTE) ||
	    type(to) != 'string' || !match(to, ABSOLUTE)) {
		return refuse('rename', 'bad-argument', 'two absolute paths, not ' +
			sprintf('%J', from) + ' and ' + sprintf('%J', to),
			{ from: sprintf('%J', from), to: sprintf('%J', to) });
	}

	if (from == to) {
		return refuse('rename', 'same-path',
			'a move of ' + from + ' onto itself changes nothing and cannot be read back',
			{ from: from, to: to });
	}

	if (os.rename(from, to) !== true) {
		err('fs.rename: the disk would not move ' + from + ' to ' + to);

		return refusal('rename-failed', { from: from, to: to });
	}

	let landed = os.lstat(to);
	let left = os.lstat(from);

	if (type(landed) != 'object' || type(left) == 'object') {
		err('fs.rename: ' + from + ' to ' + to + ' reported success and the disk disagrees');

		return refusal('read-back-disagrees', {
			from: from,
			to: to,
			arrived: (type(landed) == 'object'),
			sourceGone: (type(left) != 'object')
		});
	}

	return ok({ from: from, to: to, type: landed.type });
};

/** The same, rendered. `%J\n` at 0600 by default: everything this tree writes
 * as JSON is state it decided, not something a person edits - the split
 * `api/state.uc:6-10` draws between `/etc/config/bm_*` and `/etc/bm/`. */
export function writeJson(path, value, mode) {
	return writeAtomic(path, sprintf('%J\n', value), (type(mode) == 'int') ? mode : SECRET_MODE);
};

/**
 * `cp` retired: read the whole file, write it back atomically at `mode`.
 *
 * Bounded rather than streaming, and the bound is checked by reading one byte
 * past it - a file that comes back longer than `COPY_MAX` was truncated by the
 * read, and copying a truncation is worse than refusing.
 *
 * THE THREE REASONS BELOW ARE NOW LOGGED as well as returned, which is the
 * half of §4's rule this function was missing. NOTHING SHIPPED CALLS IT YET -
 * the only caller today is `packages/ci/probes/api-fs.uc` - and the caller it
 * is written for is the one `cp` it retires: `bm/update.uc:356` copies each
 * `.apk` into `/etc/bm/packages/current` with `system([ 'cp', ... ])` and
 * answers a bare `err` line per file (`:357`), on the path that has to survive
 * its own update. A rollback set that quietly did not get copied is the failure
 * nobody finds until the rollback, so the log line is written before the caller
 * arrives rather than after.
 *
 * `source-unreadable` IS A REFUSAL AND NOT `null`, which is a judgement worth
 * recording because a source that would not read is the shape §4.2 calls "the
 * system did not answer" everywhere else. Two things decide it here: this
 * function's successful answer is an envelope, so a `null` would be a fourth
 * shape for one caller to test rather than a third; and the answer travels to
 * a view that renders `reason`, where "could not read the source" and "the
 * source is bigger than a megabyte" belong in the same sentence. The refusal
 * that came back from `writeAtomic` is passed through untouched for the same
 * reason.
 */
export function copy(src, dst, mode) {
	if (type(src) != 'string')
		return refuse('copy', 'bad-argument', 'a source path is a string, not ' +
			sprintf('%J', src), { src: sprintf('%J', src) });

	let text = os.readfile(src, COPY_MAX + 1);

	if (type(text) != 'string')
		return refuse('copy', 'source-unreadable', src + ' would not read', { src: src });

	if (length(text) > COPY_MAX)
		return refuse('copy', 'too-large', src + ' is over the ' + COPY_MAX +
			' byte ceiling this copies within', { src: src, max: COPY_MAX });

	return writeAtomic(dst, text, mode);
};
