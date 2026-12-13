// The `fs.proc` half of the fs fake: a shell handle that answers with what a
// probe says a router printed, and records what was asked of it.
//
// SPLIT OUT OF `fs.uc`, NOT NEW. Every line below was in `fs.uc` until T13
// added modes, owners, symlinks and a working `mkdtemp` to the store next
// door and the file would not have fitted under the 450-line `fakes` ceiling
// of `packages/docs/layers.md#table:layers` with both jobs in it. The seam is
// the one `fakes/rtnl.uc` was cut along for the same reason and says so in
// its own header: an in-memory FILESYSTEM is a different thing from a fake
// PROCESS, and `ucode-src/lib/fs.c` agrees - the handle these functions build
// is a `fs.proc` resource (`ucv_resource_create(vm, "fs.proc", fp)`,
// `fs.c:552`), not a `fs.file`.
//
// It resolves as the module `fs_proc` because it sits beside `fs.uc` on the
// same `-L fakes/*.uc` search path every probe already builds
// (`scripts/check-ucode.sh`). NOTHING IMPORTS IT DIRECTLY: `fs.uc` re-exports
// every name below under the spelling `stubs/fs.uc` uses, so a probe still
// writes `import * as fsFake from 'fs'` and calls `fsFake.popenAsked()` as it
// did before the split.

// The shell, and what was asked of it. See `setPopen`.
let popenBody = null;
let popenCommands = [];

// The WRITE-MODE half of the same handle, which had nothing behind it until
// `api/shell.uciImportWrite` became its caller. A read-mode probe never
// touches any of these; a write-mode one needs all four, because the mode, the
// bytes, the close status and the fact that a close happened at all are each
// something the real `fs.proc` carries and a probe could otherwise only assume
// (`ucode-src/lib/fs.c:465-469` write, `:350-357` close).
let popenModeLog = [];
let popenWrites = [];
let popenFences = [];
let popenCloseCount = 0;
let popenWritable = true;
let popenWriteArmed = false;
let popenWriteAnswer = null;
let popenCloseAnswer = true;

/**
 * A shell that answers with what a probe says a router printed.
 *
 * Null until `setPopen` is called, which is what every probe written before
 * this saw - so a caller that treats a null shell as "not checked" is still
 * exercised by default.
 *
 * It exists because of the bug it would have caught. `bm.facts` asked
 * `access('/usr/sbin/fw4')` for a binary OpenWrt installs at `/sbin/fw4`, and
 * the probe seeded the same wrong path the code guessed - so the test agreed
 * with the bug through six review rounds. Moving that question onto the shell
 * fixed it, and left the shell string itself checked by nothing: the sentinel
 * the command echoes and the sentinel the parser looks for could be spelled
 * differently and every probe would still pass. This is what lets a probe hand
 * in a transcript copied off a router and assert what the parser makes of it.
 */
/** Probe setup: what the next `popen` reads. Null puts it back to answering nothing. */
export function setPopen(body) {
	popenBody = (type(body) == 'string') ? body : null;
};

/** What was asked of the shell, so a probe can assert the command as well. */
export function popenAsked() {
	return popenCommands;
};

/** The mode each of those was opened in, same order - `'r'` unless the caller
 * said otherwise, which is what libc's `popen` defaults to and what
 * `fs.c:546-547` passes on when the argument is not a string. A write-mode
 * `popen` that regressed to read mode is invisible without this. */
export function popenModes() {
	return popenModeLog;
};

/** Every body handed to `handle.write()`, oldest first. */
export function popenWritten() {
	return popenWrites;
};

/**
 * SIGPIPE's disposition AT THE MOMENT of each of those writes.
 *
 * An odd thing for a filesystem fake to know, and here for one reason: a real
 * `write()` onto a pipe whose reader has gone terminates the process outright
 * (SIGPIPE's default action; ucode installs no disposition for it), so
 * `api/shell.uciImportWrite` sets it to `'ignore'` for the length of the write
 * and puts it back. Nothing else can hold that fence - a fake cannot raise a
 * signal, and a probe looking at the disposition afterwards sees only the
 * restore. Recording what was in force while the bytes went out is what makes
 * "fenced" an assertion rather than a comment.
 */
export function popenWriteFence() {
	return popenFences;
};

/** How many times a handle was closed, so a refusal path that leaks a FILE*
 * inside a daemon is visible to a probe rather than only to a router. */
export function popenClosed() {
	return popenCloseCount;
};

/** Probe setup: hand back a handle with NO `write` (the defensive branch in
 * `api/shell.uciImportWrite`). A real write-mode `fs.proc` always has one. */
export function setPopenWritable(flag) {
	popenWritable = (flag !== false);
};

/** Probe setup: what `handle.write()` answers. Unarmed it is the real shape -
 * the number of bytes written (`fs.c:449-451`) - and `wipe()` puts it back
 * there; a short int or a null armed here is the child that closed its end of
 * the pipe early, which is the only write error this door can meet. Armed
 * rather than sentinel-valued because `null` IS one of the answers under
 * test. */
export function setPopenWrite(answer) {
	popenWriteArmed = true;
	popenWriteAnswer = answer;
};

/** Probe setup: what `handle.close()` answers. `true` - the default, and what
 * this fake has always answered - is deliberately NOT an int, so a caller that
 * hands `close()`'s value straight back is caught by its own type check. */
export function setPopenClose(answer) {
	popenCloseAnswer = answer;
};

export function popen(command, mode) {
	push(popenCommands, command);
	push(popenModeLog, mode);

	if (popenBody == null)
		return null;

	let body = popenBody;
	let handle = {
		read: function(how) { return body; },
		close: function() { popenCloseCount = popenCloseCount + 1; return popenCloseAnswer; }
	};

	if (popenWritable) {
		handle.write = function(text) {
			push(popenWrites, text);
			push(popenFences, signal('PIPE'));

			return popenWriteArmed ? popenWriteAnswer : length(text);
		};
	}

	return handle;
};

/** Everything above, back to its unarmed state. `fs.wipe()` calls this, so a
 * probe still resets both halves of the fake with the one call it always
 * used - the split is invisible from a probe, which is the whole point of the
 * re-exports in `fs.uc`. */
export function wipe() {
	popenBody = null;
	popenCommands = [];
	popenModeLog = [];
	popenWrites = [];
	popenFences = [];
	popenCloseCount = 0;
	popenWritable = true;
	popenWriteArmed = false;
	popenWriteAnswer = null;
	popenCloseAnswer = true;
};
