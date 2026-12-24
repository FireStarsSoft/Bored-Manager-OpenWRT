// A working fs, in memory, for the probes only.
//
// Same reasoning as the uci beside it: the stub in ../stubs returns null for
// everything, which is right for a syntax check and useless for a probe that
// wants the daemon to read a carrier MAC out of /sys/class/net or consume a
// payload file. This one stores what it is told and hands it back, and is on
// the search path only for the probe run.
//
// The export list matches stubs/fs.uc name for name, because this file wins
// the search for *every* module a probe loads - a name missing here would
// break an import that the stub satisfies. `mkdtemp` is the one exception:
// `api/fs_temp.uc` reaches it through `import * as fs`, so the name resolves
// at CALL time and the module load, where `stubs/` wins, never asks for it.
//
// THE `fs.proc` HALF LIVES IN `./fs_proc.uc` since T13, re-exported at the
// bottom of this file so a probe still imports `'fs'` and calls
// `popenAsked()`; that file's header says why it moved.
//
// MODE, OWNER AND SYMLINK ARE WHAT `api/fs_temp.takePayload` REFUSES ON, and a
// fake that could not carry them would agree with any bug in it. `chmod`,
// `mkdir`'s argument and `writefile`'s 0644 default each record a mode;
// `seedOwner` sets an owner (0 otherwise, everything on a router being root);
// `symlink()` records a link `lstat()` answers and `stat()` follows.
//
// Transcribed from `ucode-src/lib/fs.c:2716-2779` (`readfile`) and `writefile`
// (`:2829-2884`) both `fopen()` and answer `null` (`err_return(errno)`) rather than
// raising anything when that fails, which is why the functions below do the
// same rather than refuse; `mkdir` (`:1801-1813`), `rmdir` (`:1835-1846`) and
// `chmod` (`:2031-2044`) are all one `mkdir(2)`/`rmdir(2)`/`chmod(2)` plus
// `err_return(errno)` on failure, `stat` (`:1751-1754`, `uc_fs_stat_common`)
// answers `null` for a path that is not there at all. `access(path, mode)`
// (`:2647-2686`) takes a *string* mode - `r`/`w`/`x`/`f` characters - not the
// octal integer `chmod`'s does; an unrecognised character is `err_return(EINVAL)`.

// THE FAULT SEAMS LIVE IN `./fs_faults.uc` since T13's fix round - a probe
// imports that file directly, because `export { x }` cannot re-export an
// imported name (`ucode-src/compiler.c:3239-3242`, proven). Six calls below consult it.
//
// THE SECOND HALF OF THAT SENTENCE USED TO BE "because this one is near the
// 450 lines `layers.md` gives a fake", AND IT IS NO LONGER TRUE. It was
// written when the ceiling counted PHYSICAL lines and this file was 449 of
// them; `packages/docs/layers.md#anchor:counting-lines` now counts code lines
// and the gate measures this file at 225 of 450. The `fs_faults.uc` header
// carries the same stale arithmetic and the same instruction - "the next
// change to `fs.uc` has to split it, and the seam with the fewest ties to the
// store is the inert tail" - which T37 was about to follow before running the
// gate. It would also not have worked: the inert tail is nine one-line
// functions, and re-exporting nine names costs nine lines back. Corrected
// rather than deleted, because the next reader will believe the paragraph
// before they believe the counter.

import * as proc from 'fs_proc';
import * as fault from 'fs_faults';

let files = {};

// Directories this fake has been asked to create, kept apart from `files` so
// a path can be a directory or a file but never answer as both - the same
// distinction `stat()`'s `type` field exists to carry. Seeded empty rather
// than with a root entry: nothing here enforces that a directory's parent
// exists before a child can be created in it, so there is no root to seed.
let dirs = {};

// When each file was last written, on a clock that only moves when something
// writes. A daemon that re-reads a configuration file only when its mtime has
// changed cannot be told apart from one that re-reads it every pass unless the
// mtime is a fact a probe can control.
let mtimes = {};
let tick = 1000000;

// What the code under test asked for, rather than what it got back.
let readCounts = {};
let writeCount = 0;

// The permission bits and the owner of each path, and the target of each
// symlink; `stat()` joins all three onto its answer, and a probe reads them
// back through `stat()` because that is where the code under test reads them.
let modes = {};
let uids = {};
let links = {};

// `mkdtemp` replaces six `X`s, counting up rather than at random: a probe
// asserting on the shell command `api/shell.capture` built needs the path in
// it to be one it can predict, and the SHAPE of the name is what
// `api/fs_temp.mkdtemp` checks, not the entropy behind it.
let tempSeq = 0;

// The errno `fs.error()` would report, as `strerror` spells it - null when
// nothing has failed. ONLY `lsdir()` BELOW SETS IT, which is a narrowing and
// is deliberate: `api/fs.listDirRead` is the one caller in the tree that reads
// the channel, it reads it in the same breath as the `lsdir` that failed, and
// a fake that set it from `readfile` too would model a window no code looks
// through. A probe that needs a second setter should add it with the caller
// that needs it, not ahead of one.
let lastError = null;

/** The mode a path answers with; 0644 for one nothing has set. */
function modeOf(path) {
	return exists(modes, path) ? modes[path] : 0o644;
}

/** Probe setup: who owns this path. 0 - root - unless a probe says otherwise. */
export function seedOwner(path, uid) {
	uids[path] = uid;
};

function touch(path) {
	tick = tick + 1;
	mtimes[path] = tick;
}

/** Probe setup: put a file where the daemon will look for it. */
export function seed(path, content) {
	files[path] = content;
	touch(path);
};

export function wipe() {
	files = {};
	dirs = {};
	mtimes = {};
	readCounts = {};
	writeCount = 0;
	modes = {};
	uids = {};
	links = {};
	tempSeq = 0;
	lastError = null;
	fault.clear();
	proc.wipe();
};

function isDir(path) {
	return exists(dirs, path);
}

function isFile(path) {
	return exists(files, path);
}

/** Whether `path` is at or under `under`; true for a null `under`, which is
 * the `opendir` fault armed at every directory at once. */
function startsUnder(path, under) {
	return (under === null) || (substr(path, 0, length(under)) == under);
}

/** Whether anything - file, directory or symlink - lives under `path`. */
function hasChildren(path) {
	let prefix = (substr(path, -1) == '/') ? path : path + '/';

	for (let store in [ files, dirs, links ])
		for (let name in store)
			if (name != path && substr(name, 0, length(prefix)) == prefix)
				return true;

	return false;
}

/**
 * The names living DIRECTLY under `prefix` in one store, added to `out`.
 *
 * Three stores, one walk. A directory made with `mkdir()` and never given a
 * file is state `bm.snapshot`'s and `bm.state`'s own `ensureDir()`
 * (`state.uc:27-40`, `snapshot.uc:63-70`) need `lsdir()` to answer for, since
 * `removeTree()` recurses on exactly that; a symlink is one
 * `api/fs_temp.rmdirTree` has to be able to meet and unlink.
 */
function under(store, path, prefix, out) {
	for (let name in store) {
		if (name == path || length(name) <= length(prefix) || substr(name, 0, length(prefix)) != prefix)
			continue;

		let tail = substr(name, length(prefix));
		let slash = index(tail, '/');
		let entry = slash >= 0 ? substr(tail, 0, slash) : tail;

		if (!(entry in out))
			push(out, entry);
	}
}

/** `limit` is honoured: `uc_fs_readfile` stops after that many bytes
 * (`fs.c:2744-2762`), and a fake returning the whole file would agree with a
 * `capture` that had dropped its `maxBytes`. A non-int limit is
 * `err_return(EINVAL)` there (`:2729-2733`) and null here. */
export function readfile(path, limit) {
	readCounts[path] = (exists(readCounts, path) ? readCounts[path] : 0) + 1;

	if (!exists(files, path))
		return null;

	if (limit === null)
		return files[path];

	return (type(limit) == 'int') ? substr(files[path], 0, limit) : null;
};

/**
 * How many times one path was read since the counters were last reset.
 *
 * The same reasoning as the uci counters next door: a report that reads
 * /proc/meminfo is correct, and a daemon pass that reads it five hundred times
 * a minute is correct too, and nothing but a counter tells the two apart.
 */
export function reads(path) {
	return exists(readCounts, path) ? readCounts[path] : 0;
};

/** How many writes have happened at all - a read-only path must make none. */
export function writes() {
	return writeCount;
};

export function resetCounters() {
	readCounts = {};
	writeCount = 0;
};

export function writefile(path, data, limit) {
	writeCount++;
	files[path] = data;

	// 0666 & ~umask, procd's 022 making that 0644; recorded so a
	// `writeAtomic` that forgot to `chmod` is visible to a probe.
	if (!exists(modes, path))
		modes[path] = 0o644;

	touch(path);
	return (fault.on('short') !== null) ? fault.on('short') : length(data);
};

export function unlink(path) {
	if (exists(links, path)) {
		delete links[path];
		return true;
	}

	if (!exists(files, path))
		return false;

	delete files[path];
	delete modes[path];
	delete uids[path];
	return true;
};

/**
 * One level of names under a directory, or null - lsdir's own shape.
 *
 * `pattern` IS STILL IGNORED and that is still written down at every caller
 * that has to work around it (`api/dnsmasq.uc:192-196`, `api/proc.uc:66-68`,
 * D165): names are filtered in the code under test, so a probe sees the
 * filter rather than the fake's fnmatch.
 *
 * WHAT IS NEW AT T40 IS WHICH null. `uc_fs_lsdir` (`fs.c:2411-2412`) is one
 * `opendir()` plus `err_return(errno)`, so the real module always leaves an
 * errno behind when it answers null - ENOENT for a directory that is not
 * there, EACCES/ENOTDIR/ENFILE for one it would not open. This fake answered
 * null for both and left `error()` saying nothing, so `api/fs.listDirRead`'s
 * `missing` branch was the only one a probe could reach. Now the ordinary
 * null is ENOENT and `fault.arm('opendir', {why: 'Permission denied'})` is
 * the other one - scoped to one subtree with `under`, because the router
 * shape that matters is ONE directory root cannot read beside others that
 * read fine.
 */
export function lsdir(path, pattern) {
	let refused = fault.on('opendir');

	if (refused !== null && startsUnder(path, refused.under)) {
		lastError = refused.why;

		return null;
	}

	let prefix = (substr(path, -1) == '/') ? path : path + '/';
	let out = [];

	under(files, path, prefix, out);
	under(dirs, path, prefix, out);
	under(links, path, prefix, out);

	if (length(out))
		return fault.order(sort(out));

	if (isDir(path))
		return [];

	lastError = 'No such file or directory';

	return null;
};

/**
 * `uc_fs_mkdir` (`fs.c:1801-1813`): `err_return(errno)` when `mkdir(2)` fails
 * - `EEXIST` for a path this store already holds, file or directory either
 * one. A directory created here lands in `dirs`, not `files`, so `stat()` and
 * `lsdir()` below can tell a probe it is there: `bm.state`'s and
 * `bm.snapshot`'s own `ensureDir()` (`state.uc:27-40`, `snapshot.uc:63-70`)
 * both re-`stat()` after `mkdir()` and read `type == 'directory'` back, which
 * answering `true` and touching nothing could never satisfy.
 */
export function mkdir(path, mode) {
	if (type(path) != 'string')
		return null;

	if (isDir(path) || isFile(path))
		return null;

	dirs[path] = true;
	modes[path] = (type(mode) == 'int') ? mode : 0o755;
	touch(path);
	return true;
};

/**
 * `uc_fs_rmdir` (`fs.c:1835-1846`): `ENOENT` for a path that is not a
 * directory here, `ENOTEMPTY` for one that still has something under it -
 * `rmdir(2)`'s own refusal, not invented for this fake - checked before
 * anything is removed, the same "the whole call refuses or none of it
 * happens" shape every other fake in this tree keeps.
 */
export function rmdir(path) {
	if (!isDir(path))
		return null;

	if (hasChildren(path))
		return null;

	delete dirs[path];
	delete mtimes[path];
	delete modes[path];
	delete uids[path];
	return true;
};
/** One path's four records moved to another name, with nothing decided: the
 * two callers below have already worked out that this path is moving. */
function moveRecords(from, to) {
	if (exists(files, from))
		files[to] = files[from];

	if (exists(dirs, from))
		dirs[to] = dirs[from];

	if (exists(links, from))
		links[to] = links[from];

	mtimes[to] = exists(mtimes, from) ? mtimes[from] : tick;
	modes[to] = modeOf(from);
	uids[to] = exists(uids, from) ? uids[from] : 0;

	delete files[from];
	delete dirs[from];
	delete links[from];
	delete mtimes[from];
	delete modes[from];
	delete uids[from];
}

/**
 * A real move, because a stub that always failed made a whole surface invisible.
 *
 * `bm.state.write` writes a temporary file and renames it into place, so with
 * this answering null every state write in the suite failed - and nothing in the
 * 73 files asserted about /etc/bm/state at all. A hold released without dirtying
 * the state, which is a blocker, could not be witnessed by any probe that could
 * have been written.
 *
 * A DIRECTORY MOVES WITH EVERYTHING UNDER IT, which is the half this used to
 * be missing and the reason `api/fs.rename` (T37, D132) could not be probed
 * without it. `rename(2)` on a directory relinks one inode and every path
 * below it comes along, because a path below it is not a thing the kernel
 * holds separately - this store DOES hold them separately, as flat keys, so
 * the walk below is what makes the two agree. Without it, moving
 * `/etc/bm/packages/current` left every `.apk` under it answering `stat` at a
 * name whose parent directory no longer existed: a shape no filesystem can
 * produce, which the code under test would then have been written against.
 *
 * THE PREFIX TEST IS `from + '/'` AND NOT `from`, for the reason `hasChildren`
 * above spells: `/etc/bm/packages/current-old` begins with
 * `/etc/bm/packages/current` and is a different directory. `from` itself is
 * moved as its own entry rather than caught by the prefix.
 *
 * THE KEYS ARE COLLECTED BEFORE ANY OF THEM MOVES. `moveRecords` writes new
 * keys into the very objects being walked, and a `for (let k in store)` that
 * meets a key added during its own walk would move it twice - the second time
 * from a name that is already gone, which `moveRecords` would then record as
 * an empty file at 0644. Three lists first, one pass after.
 *
 * NOTHING IS OVERWRITTEN AND NOTHING CHECKS THAT. `rename(2)` replaces an
 * empty destination directory and answers ENOTEMPTY for a full one; this store
 * just writes over whatever `to` held. `api/fs.rename`'s callers rotate onto a
 * path they have removed first, so no probe reaches the difference - written
 * down rather than modelled, because a fake that models a rule nothing tests
 * is a second place for that rule to be wrong.
 */
export function rename(from, to) {
	// `arm('rename', true)` is the rename `writeAtomic` answers `rename-failed` to.
	if (fault.on('rename') !== null)
		return null;

	if (exists(files, from) || exists(links, from)) {
		moveRecords(from, to);

		return true;
	}

	if (!exists(dirs, from))
		return null;

	let prefix = from + '/';
	let moving = [ from ];

	for (let store in [ files, dirs, links ]) {
		for (let name in store) {
			if (substr(name, 0, length(prefix)) == prefix)
				push(moving, name);
		}
	}

	for (let name in moving)
		moveRecords(name, to + substr(name, length(from)));

	return true;
};
/**
 * When it changed, how big it is, who owns it and what its bits are.
 *
 * `mode` carries the permission bits alone, as the real one does:
 * `uc_fs_stat_common` writes `st.st_mode & ~S_IFMT` (`fs.c:1702`) and puts
 * the kind in `type` beside it.
 *
 * FOLLOWS A SYMLINK, as `stat(2)` does - a path this store holds a link for
 * answers about what it points AT, and `lstat()` answers about the link. That
 * difference is the whole of what `takePayload`'s symlink refusal is written
 * against.
 */
export function stat(path) {
	let at = exists(links, path) ? links[path] : path;
	let when = exists(mtimes, at) ? mtimes[at] : 0;
	let owner = exists(uids, at) ? uids[at] : 0;

	if (isDir(at))
		return { type: 'directory', size: 0, mode: modeOf(at), uid: owner, mtime: when, ctime: when };

	if (!exists(files, at))
		return null;

	return { type: 'file', size: length(files[at]) + fault.skew(), mode: modeOf(at) | fault.bits(), uid: owner, mtime: when, ctime: when };
};

/** `uc_fs_lstat` (`fs.c:1779`) is `uc_fs_stat_common` with `use_lstat`, so it
 * answers about the LINK: `type` is `"link"` (`:1724`). Anything that is not a
 * link answers exactly as `stat()` does, which is what makes `lstat` the right
 * call in `takePayload` rather than a more cautious spelling of `stat`. */
export function lstat(path) {
	if (!exists(links, path))
		return stat(path);

	let when = exists(mtimes, path) ? mtimes[path] : 0;

	return { type: 'link', size: length(links[path]), mode: 0o777,
		uid: exists(uids, path) ? uids[path] : 0, mtime: when, ctime: when };
};

/**
 * `uc_fs_access` (`fs.c:2647-2688`): `path` a string, `mode` - if given - a
 * string of `r`/`w`/`x`/`f` characters, any other character
 * `err_return(EINVAL)` before the path is even looked at. This fake has no
 * permission bits to check `r`/`w`/`x` against, so a mode that parses and a
 * path that exists is what it can honestly answer `true` to; parsing it at
 * all, rather than ignoring the argument outright, is what stops a caller
 * that misspelled `'rw'` as `'rwx '` from getting the same answer here it
 * would get refused for on the router.
 */
export function access(path, mode) {
	if (type(path) != 'string')
		return null;

	if (mode != null) {
		if (type(mode) != 'string')
			return null;

		for (let i = 0; i < length(mode); i++) {
			let c = substr(mode, i, 1);
			if (c != 'r' && c != 'w' && c != 'x' && c != 'f')
				return null;
		}
	}

	// NULL, not false. `uc_fs_access` has one `return`, `ucv_boolean_new(true)`,
	// and `err_return(errno)` otherwise (`fs.c:2684-2687`) - `false` is an
	// answer the real module cannot give.
	if (isDir(path) || isFile(path) || exists(links, path))
		return true;

	return null;
};

/** `uc_fs_chmod` (`fs.c:2031-2044`): `err_return(errno)` - `ENOENT` - for a path chmod(2) cannot find. */
export function chmod(path, mode) {
	if (fault.on('chmod') !== null || (!isDir(path) && !isFile(path)))
		return null;

	// Recorded, not just accepted: a fake that answered `true` and forgot
	// would let `api/fs.writeAtomic` drop the call with every probe green.
	if (type(mode) == 'int')
		modes[path] = mode;

	return true;
};
export function realpath(path) { return path; };
export function readlink(path) { return exists(links, path) ? links[path] : null; };

/** A link this store remembers. `symlink(2)` refuses a name that already
 * exists (EEXIST), and so does this. */
export function symlink(target, path) {
	if (isDir(path) || isFile(path) || exists(links, path))
		return null;

	links[path] = target;
	touch(path);
	return true;
};
export function basename(path) { return null; };
export function dirname(path) { return null; };
export function glob(...patterns) { return null; };
export function open(path, mode, perm) { return null; };
export function fdopen(fd, mode) { return null; };
export function opendir(path) { return null; };
/** Still null, deliberately: `uc_fs_mkstemp` unlinks the file it made
 * (`fs.c:2516`) and answers a handle with no path; `api/fs` offers no such name either [F04]. */
export function mkstemp(template) { return null; };

/**
 * `uc_fs_mkdtemp` (`fs.c:2564-2607`): the six trailing `X`s are replaced and
 * the DIRECTORY IS CREATED at 0700 - mkdtemp(3) makes it itself, the property
 * `api/fs_temp.mkdtemp` is built on. A template not ending in `XXXXXX` gets
 * `.XXXXXX` appended (`:2578-2589`); one with no `/` goes under `/tmp/`.
 */
export function mkdtemp(template) {
	if (type(template) != 'string')
		return null;

	let base = (index(template, '/') >= 0) ? template : '/tmp/' + template;

	if (substr(base, -6) != 'XXXXXX')
		base = base + '.XXXXXX';

	tempSeq = tempSeq + 1;

	let path = substr(base, 0, length(base) - 6) + sprintf('a%05d', tempSeq);

	dirs[path] = true;
	modes[path] = 0o700;
	touch(path);

	return (fault.on('mkdtemp') !== null) ? fault.on('mkdtemp') : path;
};
export function pipe() { return null; };
/**
 * `uc_fs_error` (`fs.c:136-146`) as this store can model it: the last errno
 * as `strerror` spells it, and **cleared as it is read** - the registry is set
 * back to 0 there, and `api/fs.listDirRead`'s "read it immediately" rule is
 * written against exactly that. Answering the string twice would let a caller
 * that reads late look correct here and be wrong on a router.
 */
export function error() {
	let said = lastError;

	lastError = null;

	return said;
};

// The `fs.proc` half, from `./fs_proc.uc` - re-exported rather than imported
// by probes directly, so `import * as fsFake from 'fs'` reaches every name it
// did before the split, and the export list still matches `stubs/fs.uc`.

export function setPopen(body) { return proc.setPopen(body); };
export function popenAsked() { return proc.popenAsked(); };
export function popenModes() { return proc.popenModes(); };
export function popenWritten() { return proc.popenWritten(); };
export function popenWriteFence() { return proc.popenWriteFence(); };
export function popenClosed() { return proc.popenClosed(); };
export function setPopenWritable(flag) { return proc.setPopenWritable(flag); };
export function setPopenWrite(answer) { return proc.setPopenWrite(answer); };
export function setPopenClose(answer) { return proc.setPopenClose(answer); };
export function popen(command, mode) { return proc.popen(command, mode); };
