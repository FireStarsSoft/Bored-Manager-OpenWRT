// The arming seams for `packages/ci/fakes/fs.uc`: how a probe makes a write
// FAIL.
//
// WHY THIS FILE EXISTS AT ALL. §4's third convention - "every write reads back
// through the same file's reader and returns `{ok, readBack}`; a disagreement
// is `ok:false` with the disagreement in `reason`" - is the reason `api/fs`
// exists, and until this file none of it was tested: no probe in the suite
// ever made a write fail, so `writeAtomic`'s whole read-back half and
// `state.write`'s refusal branch could both be deleted with every probe green.
// Five refusal reasons - `write-failed`, `chmod-failed`, `rename-failed`,
// `read-back-disagrees`, `mode-disagrees` - were named by no probe and no
// teeth case (two of them did not exist: `chmod`'s answer was discarded and
// the mode was never read back at all). A fake that can only succeed agrees
// with any bug in the code that handles it not succeeding.
//
// A FILE OF ITS OWN, and the reason WAS arithmetic: `packages/ci/fakes/fs.uc`
// sat at 449 of the 450 lines `packages/docs/layers.md#table:layers` gives a
// fake, so the state, the setters and these paragraphs did not fit beside it.
// The same seam `fs_proc.uc` was cut along. What stays over there is six
// one-line consultations - `rename`, `chmod`, `writefile`, `stat`, `mkdtemp`
// and `lsdir` each ask this file whether a probe has armed anything - and
// nothing else about the store moves.
//
// THE ARITHMETIC IS STALE AND THE INSTRUCTION THAT FOLLOWED IT WAS WRONG.
// This paragraph used to end "THAT ONE LINE OF HEADROOM IS A FINDING, not a
// budget: the next change to `fs.uc` has to split it, and the seam with the
// fewest ties to the store is the inert tail (`basename`, `dirname`, `glob`,
// `open`, `fdopen`, `opendir`, `mkstemp`, `pipe`, `error`), which touches no
// state at all." Two things happened to it. The ceiling now counts CODE lines
// (`packages/docs/layers.md#anchor:counting-lines`), and `fs.uc` measures 250
// of 450 against 525 physical - there was never one line of headroom under
// the rule in force. And the named seam saves nothing: nine one-line functions
// move out and nine one-line re-exports come back, because `export { x }`
// cannot re-export an imported name (above). T37 read the instruction, was
// about to follow it for a change to `rename`, and ran the gate first. Kept
// and corrected rather than deleted: a reader trusts a paragraph over a
// counter they have not run.
//
// PROBES IMPORT THIS DIRECTLY (`import * as faults from 'fs_faults';`) rather
// than through `fs`, unlike `fs_proc`'s `popen*` names: those had to keep
// `import * as fsFake from 'fs'` reaching every name it did before that
// split, and these are new names no stub has to match. `packages/ci/fakes`
// is first on `check-ucode.sh`'s `-L` list, so the bare name resolves here.
//
// ARM, ACT, DISARM. Every seam below is process-global and stays armed until
// it is cleared, and `fs.wipe()` clears all of them - so the shape a probe
// wants is one `arm()`, one call, one assertion, and then `arm(call, null)`
// or a `wipe()`. A fault left armed makes the NEXT assertion in the file fail
// for a reason nobody wrote down.
//
// Nothing here is transcribed from a C module, because none of it models one:
// a real `rename(2)` fails from EXDEV, ENOSPC, EROFS or a full jffs2, and
// what the code under test can see of any of those is the `null`
// `uc_fs_rename` answers with (`ucode-src/lib/fs.c` returns
// `err_return(errno)` on failure for every call this file makes fail). So the
// seam is "answer what a failure answers", once, rather than a model of why.

let armed = {};

/**
 * Arm a fault, or clear one with `null`.
 *
 * `call` is the fake's own function name, or a spelling of what is being
 * broken about it, and the `packages/ci/fakes/fs.uc` reads are:
 *
 *   `rename`   -> `rename()` answers null, the way a cross-device or
 *                 out-of-space rename does. `writeAtomic` must unlink its
 *                 temporary and refuse `rename-failed`.
 *   `chmod`    -> `chmod()` answers null (ENOENT, EPERM). `writeAtomic` must
 *                 refuse `chmod-failed` BEFORE the rename, so the target
 *                 still holds whatever it held.
 *   `short`    -> `writefile()` answers this many bytes instead of the length
 *                 it stored. A short write, a full filesystem: `writeAtomic`
 *                 must refuse `write-failed` and take the temporary away.
 *   `size`     -> `stat()` adds this to every file's `size`. The read-back
 *                 disagreeing with what was written is the one thing a
 *                 `writefile` return value cannot tell a caller.
 *   `mode`     -> `stat()` ORs these bits into every file's `mode`, so a
 *                 chmod that SUCCEEDED and still did not leave the bits the
 *                 caller asked for is reachable. That is the shape procd's
 *                 0022 umask produces on a filesystem that quietly ignores
 *                 the call, and it is the only way `mode-disagrees` can be
 *                 reached: an outright chmod failure is `chmod` above.
 *   `mkdtemp`  -> `mkdtemp()` answers this path without creating anything,
 *                 which is how a hostile answer reaches `api/fs.mkdtemp`'s
 *                 `TEMP` check - the CWE-377 guard its whole docstring is
 *                 about, and which nothing could reach while the fake only
 *                 ever answered a well-formed name.
 *   `lsdir`    -> `lsdir()` answers its names in REVERSE. Every "sorted"
 *                 assertion in the suite was indifferent to order, because
 *                 the fake sorted and so does the real `lsdir`
 *                 (`fs.c:2436`); with this armed, an api that dropped its own
 *                 `sort()` is visible.
 *   `opendir`  -> `lsdir()` answers null AND leaves `why` in `fs.error()`,
 *                 which is the `opendir()` that failed for a reason other
 *                 than absence - "Permission denied", "Not a directory",
 *                 "Too many open files". Armed as `{why, under}`: `why` is
 *                 the STRING `strerror` would produce, because that is what
 *                 `uc_fs_error` hands back and what `api/fs.listDirRead`
 *                 compares - the one string it knows is ENOENT's and every
 *                 other one is `unreadable` - and `under` is a path prefix,
 *                 or null for every directory at once. THE PREFIX IS THE
 *                 POINT: a router with an unreadable `/etc/hotplug.d` and a
 *                 perfectly readable `/var/etc` is the shape
 *                 `api/dnsmasq.hookArmed` answers differently from a
 *                 filesystem that has gone away entirely, and a knob that
 *                 could only break everything at once could not reach it.
 *                 The ordinary absence needs no knob - a path the store has
 *                 never heard of is ENOENT already.
 *
 * EIGHT, NOT SEVEN, since T40 (O58).
 */
export function arm(call, how) {
	if (how === null)
		delete armed[call];
	else
		armed[call] = how;

	return how;
};

/** What is armed for `call`, or null. `null` is "nothing armed" and is why
 * every consultation tests `!== null` rather than truthiness: `arm('short', 0)`
 * - the write that took no bytes at all - is a fault, not an absence. */
export function on(call) {
	return exists(armed, call) ? armed[call] : null;
};

/** Everything disarmed. `fs.wipe()` calls this, so a probe that wipes between
 * sections cannot carry a fault into the next one. */
export function clear() {
	armed = {};

	return true;
};

/** The size skew `stat()` adds, 0 when nothing is armed - so the call site
 * stays one expression rather than a branch. */
export function skew() {
	let by = on('size');

	return (type(by) == 'int') ? by : 0;
};

/** The permission bits `stat()` ORs in, 0 when nothing is armed - same
 * shape as `skew()`, and for the same reason: the call site stays one
 * expression. */
export function bits() {
	let extra = on('mode');

	return (type(extra) == 'int') ? extra : 0;
};

/** `names` as `lsdir` should answer them, reversed when `lsdir` is armed.
 * A copy is built rather than the array being reversed in place: the caller
 * hands us its own `sort()` result and a fake that mutated it would be
 * changing the store's answer for everybody after it. */
export function order(names) {
	if (on('lsdir') === null || type(names) != 'array')
		return names;

	let out = [];

	for (let i = length(names) - 1; i >= 0; i--)
		push(out, names[i]);

	return out;
};
