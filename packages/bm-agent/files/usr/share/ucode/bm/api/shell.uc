// The one place in this tree a shell is spawned.
//
// Everything above asks `bm.api.shell_argv` for a builder by name and hands
// the result straight back to `run()`; nothing above spells a command of its
// own, because `run()` refuses an argv no builder there made (§4.1 [F18]). The
// static half of that rule is `scripts/check-layering.mjs` refusing the names
// `system` and `popen` in every classified file whose layer is not `api`
// (`packages/docs/layers.md`, "Refusals that are not edges"); this file is the
// dynamic half, and the allowlist next door is what it checks against. Why the
// allowlist is next door rather than below is written at the top of
// `shell_argv.uc`; the short version is the api ceiling and
// `packages/docs/layers.md`'s "split by behaviour, don't cut comments".
//
// WHAT `system(argv, ms)` DOES, read rather than remembered
// (`ucode-src/lib.c:3936-4076`):
//   - an ARRAY command is `execvp`'d directly (`:3964-3979` builds the vector,
//     `:4010` execs it): no `/bin/sh`, no word splitting, no globbing. A STRING
//     would go through `/bin/sh -c` (`:3956-3961`); nothing here passes one.
//   - A TIMEOUT KILL ANSWERS -9: the kill is `SIGKILL` (`:4030`) and a
//     signalled child answers the negated signal number (`:4055-4056`,
//     `WIFSIGNALED` -> `-WTERMSIG`) - never 0, never null. A normal exit
//     answers its own code (`:4053-4054`), a stopped child a negated stop
//     signal (`:4057-4058`).
//   - `execvp` failing inside the child is `exit(-1)` (`:4010-4011`), read back
//     by the parent as status 255: "no such binary" is 255, not null and not a
//     refusal. `available()` below is the one caller that has to know it.
//   - two shapes RAISE instead of answering - an empty array (`:3967-3972`) and
//     a timeout that is not a non-negative int (`:3948-3953`) - so both are
//     refused before the call, and the call sits in a try/catch regardless
//     (§4's first convention: nothing here throws across the boundary).
//   - 0 means NO timeout at all (`:3908`), so `run` refuses it rather than
//     passing it on, in the one spelling of an unbounded call that would
//     otherwise look deliberate.
//
// TRAP 1 (§4 convention 7): THE TIMEOUT IS DEFEATED BY ANY OTHER CHILD OF THIS
// PROCESS EXITING INSIDE THE WINDOW, and nothing here can hold it. `system()`
// blocks SIGCHLD and waits for one with `sigtimedwait` (`:3992-4000`,
// `:4020-4034`); the `kill(cld, SIGKILL)` at `:4030` sits inside the
// `errno == EAGAIN` arm alone, the `break` at `:4033` is unconditional, and
// `sigtimedwait` is satisfied by a SIGCHLD from ANY child. A sibling that
// exits first therefore consumes the wait, nothing is killed, and the
// `waitpid` at `:4037` blocks until the real child ends by itself. Proven
// against this tree's own ucode build, `ucode -R -S` with the fs plugin on:
//
//     control      : status -9 after  501 ms   system(['/bin/sleep','5'], 500)
//     with sibling : status  0 after 5000 ms   the same call, with one
//                                              popen'd `sleep 0.2` outstanding
//
// So `timeoutMs` bounds a call made from a process with no other children -
// `bmctl`, a hotplug script - and bounds nothing at all inside a daemon that
// holds a `uloop.process` or an open `popen` handle. A bound that survives
// siblings has to come from `api/loop` (`loop.process` plus a uloop timer,
// §1.4), not from this argument, and §4.1's "blocks uloop for at most
// `timeoutMs`" - written of T13's `capture`, which is this same `system()` -
// is not true in that process shape [reported to the user with T12].
//
// `capture()` LIVES NEXT DOOR, as of T13. §4.1 asks for it in this file; with
// the paragraphs U3's correction needs it did not fit in the 18 lines left
// against the 300-line api ceiling (`packages/docs/layers.md#table:layers`),
// so it is in `bm/api/shell_capture.uc` - whose header carries that
// arithmetic and the U3 reasoning - and the export at the bottom of this file
// delegates to it. `shell.capture(...)` is still what every caller writes.
//
// THREE WAYS OUT, and only three. `run()` is `system(argv, ms)` for a
// registered argv; `uciImportWrite()` is the one `popen`, for the one command
// that reads its input on stdin; `shell_capture.capture()` is that same
// `system()` around a registered argv, in the file that owns the reading of
// its output. Nothing else in `bm/api/` reaches a process, and nothing outside
// it may: `check-layering.mjs` refuses the names `system` and `popen` in every
// classified file of any other layer.
//
// WHAT EVERY EXPORT HERE ANSWERS, which is `packages/docs/layers.md`'s "What
// an api call answers, always" and not a shape of this file's own:
//
//   a VALUE   - the child's status from `run()`, `close()`'s status from
//               `uciImportWrite()`, true/false from `available()`.
//   a REFUSAL - `{ok:false, reason, detail}` from `bm.lib.errors.refusal`,
//               logged through `err()` as well as returned: THIS LAYER
//               DECLINED TO SPAWN. An argv no builder in `bm.api.shell_argv`
//               made, an argv edited since it was made, a timeout of 0, a
//               package body that is not a string. Retrying one of these is
//               refused again forever; the call is what has to change.
//   `null`    - the shell did not answer. `popen` would not start, the write
//               into the pipe failed, an injected runner raised or handed
//               back something that is not a status. Every one of those is a
//               genuine failure rather than an absence, so every one of them
//               is logged as well - but as a failure, never as a refusal.
//
// Two of those used to be the same value, and a controller could only guess
// which it was holding: "the shell did not answer" is a reason to retry or to
// tell an operator, and "this layer refused you" is a reason to fix the call.
// A caller that writes `if (!code)` or `code ?? default` reads a refusal as a
// success, because a refusal is an OBJECT and objects are truthy - `isRefusal`
// from `bm.lib.errors` is how the two are told apart.
//
// `attach()` is the one export outside that scheme, and legitimately: its
// successful answer is ALREADY a boolean, so false means "this shape is not a
// runner" and there is nowhere for a refusal to go. Its refusal is logged and
// the envelope dropped on purpose - the same allowance the page makes for
// `attach()` by name.
// `packages/docs/layers.md#anchor:api-answers`.

import { builderName, commandV, uciImport } from 'bm.api.shell_argv';
import { attach as attachCapture, capture as captureRead } from 'bm.api.shell_capture';
import { quote as quoteWord } from 'bm.lib.shell_quote';
import { isRefusal, refusal } from 'bm.lib.errors';
import { err } from 'bm.lib.log';
import * as fs from 'fs';

const TIMEOUT_MS = 30000;

// The short reads of §4.1 - `command -v` is one - carry their own ceiling.
const SHORT_MS = 5000;

let runner = null;

/**
 * One refusal, said twice: the sentence an operator finds in `logread`, and
 * the `{ok:false, reason}` the caller gets back.
 *
 * `reason` is a SLUG and the sentence rides along as `detail`
 * (`bm/lib/errors.uc:59-63`). The log wording is unchanged from when this
 * answered null, because `packages/ci/probes` reads several of these sentences
 * by hand and because an operator's sentence should not move when a return
 * type does.
 */
function refuse(what, slug, why) {
	err('shell.' + what + ' refused: ' + why);

	return refusal(slug, { detail: why });
}

/**
 * The other half of the split: the shell did not answer, and that is an ERROR
 * rather than an absence - a `popen` that would not start, a write into a pipe
 * that failed, a runner that raised - so it is logged and answered null.
 *
 * The sentence deliberately does NOT say "refused". A reader of `logread` has
 * to be able to tell a call this layer declined to make from one it made and
 * got nothing back from, and the word is the only thing carrying that
 * difference in a log line.
 */
function unanswered(what, why) {
	err('shell.' + what + ': ' + why);

	return null;
}

/**
 * The runner a probe injects: `{run(argv, ms), capture(argv, ms)}`
 * (`packages/ci/fakes/shell.uc`). With none attached, `run()` calls the real
 * `system()`. A shape missing EITHER callable changes nothing and answers false
 * - clearing the runner instead would put a probe that mis-attached back onto
 * the real shell without saying so. The same object is forwarded to
 * `bm/api/shell_capture.uc`, so one call covers both doors, and `attachCapture`
 * is the LAST clause of the guard below so `runner` moves only after it has
 * said yes. The split-brain the other ordering produced is written out over
 * `attach` in that file.
 *
 * THE REFUSAL ENVELOPE IS DROPPED HERE ON PURPOSE, and this is the one place
 * in the file that may drop one: `attach`'s successful answer is already a
 * boolean, so false is its "no" and there is nowhere for `{ok:false}` to go
 * without changing what a success looks like. `refuse()` is still what says
 * it, so the sentence reaches `logread` exactly as before.
 */
export function attach(deps) {
	if (type(deps) != 'object' || type(deps.run) != 'function' || !attachCapture(deps)) {
		refuse('attach', 'bad-runner',
			'a runner is an object with run(argv, ms) and capture(argv, ms) functions');

		return false;
	}

	runner = deps;

	return true;
};

/** POSIX single-quoting, one spelling for the whole tree
 * (`bm.lib.shell_quote`, which `api/uci_text` and T13's `capture` read too). */
export function quote(word) {
	return quoteWord(word);
};

/**
 * `system(argv, timeoutMs)` in array form, for a builder's argv and nothing
 * else. Three answers and no fourth:
 *
 *   an INT     the child's status - negative when a signal ended it, -9 when
 *              this timeout did, 255 when `execvp` could not start argv[0].
 *   a REFUSAL  this layer would not spawn it: an argv no builder made, an
 *              argv edited since, a timeout that is not one. Logged too.
 *   null       the call was made and did not come back with a status - the
 *              runner raised, or answered something that is not an int.
 *              Logged, because both of those are failures rather than
 *              absences.
 *
 * A caller may not test the answer with `!code`, or fall back to a default
 * when it is nullish: a refusal is an object, and every object is truthy.
 * `isRefusal` is the test.
 */
export function run(argv, timeoutMs) {
	let ms = (timeoutMs === null) ? TIMEOUT_MS : timeoutMs;
	let name = builderName(argv);

	// One sentence for two findings, because the register cannot tell them
	// apart once it has forgotten an entry: identity is all it holds, and a
	// shifted-out argv is indistinguishable from one nobody built. Both fail
	// closed; saying only the first would send an operator hunting a builder
	// that did run, `MEMORY` calls ago (`shell_argv.uc`'s "FROZEN" note).
	if (name === null)
		return refuse('run', 'no-builder', 'an argv no builder in bm.api.shell_argv made, or one it made too long ago for the register ring to still hold - ' + sprintf('%J', argv));

	if (name === '')
		return refuse('run', 'argv-changed', 'an argv that changed after its builder returned it - ' + sprintf('%J', argv));

	if (type(ms) != 'int' || ms < 1)
		return refuse('run', 'bad-timeout', sprintf('%J', ms) + ' is not a timeout - a timeout is a positive int of milliseconds, 0 disables it, and every call carries one');

	// One try/catch over both roads out. An injected runner is somebody else's
	// function and may raise exactly as `system()` may (`lib.c:3946-3951`,
	// `:3966-3971`, and the `fork`/`waitpid` failures that reach `fail:` at `:4063-4074`), and §4's
	// first convention holds for both: nothing here throws across the boundary.
	// Neither road is a refusal: the argv was accepted and the spawn attempted,
	// so what comes back is "the shell did not answer", which is a reason to
	// retry rather than to fix the call.
	try {
		let status = (runner !== null) ? runner.run(argv, ms) : system(argv, ms);

		if (type(status) == 'int')
			return status;

		// `system()` cannot get here (`lib.c:4053-4058` answers an int on
		// every road); an injected runner can, and a runner answering `true`
		// handed on untouched would be compared against 0 by a caller.
		return unanswered('run', 'the shell answered ' + sprintf('%J', status) + ', which is not a status');
	}
	catch (e) {
		return unanswered('run', 'the call did not complete: ' + e);
	}
};

/**
 * Is this binary on the router's PATH? True or false from the status, a
 * REFUSAL when the name is not one this tree will ask about, and null when
 * nothing answered - a killed or unstartable child is "not asked", never "not
 * installed". One operand per call, for the reason written over
 * `shell_argv.commandV`.
 *
 * THE REFUSAL IS PASSED THROUGH RATHER THAN FLATTENED. `commandV` refuses a
 * name outside `BINARY` and `run()` refuses an argv or a timeout it will not
 * take; both are "fix the call", and turning either into this function's null
 * would tell a caller the router had gone quiet about a question that was
 * never asked. `available('nft; rm -rf /')` is a bug in the caller, and it now
 * says so in the value as well as in `logread`.
 *
 * WHICH IS WHY 255 IS NULL HERE and nowhere else. The argv is always
 * `/bin/sh -c 'command -v …'`, so the status is the shell's own: 0 when the
 * builtin found the name and 127 when it did not (checked against BusyBox
 * v1.37.0 ash and dash - `command -v nosuchxyz` exits 127). 255 cannot come
 * from `command -v` at all; it is `execvp` failing on `/bin/sh` itself
 * (`lib.c:4010-4011`, verified: `system(['/no/such/binary'])` answers 255),
 * which is a shell that would not start - "not asked". A binary that really
 * exits 255 is unreadable through this door, and no builder here spawns one.
 */
export function available(binary) {
	let asked = commandV(binary);

	// Both readings, in one line: a refusal travels on as itself, and a null -
	// which no builder answers today - would still mean "not asked".
	if (asked === null || isRefusal(asked))
		return asked;

	let code = run(asked, SHORT_MS);

	if (isRefusal(code))
		return code;

	// A killed shell, a shell that would not start, or a runner that answered
	// no status at all: nothing was learned about the binary. `run()` has
	// already logged the last of those; the first two are logged here, because
	// a `command -v` that never ran is an error and an operator hunting a tool
	// the router says is missing needs to see it.
	if (type(code) != 'int')
		return null;

	if (code < 0 || code == 255)
		return unanswered('available', 'command -v ' + binary + ' answered ' +
			code + ((code == 255) ? ', which is /bin/sh itself failing to start' : ', so it was killed before it answered'));

	return (code == 0);
};

/**
 * The write and the close, with the handle closed on every path out.
 *
 * `write()` answers the number of bytes written, or null when the write
 * failed (`ucode-src/lib/fs.c:254-264`, `uc_fs_write_common`: `fwrite` then
 * `if (wsize < len && ferror(*fp)) err_return(errno)`). Both halves are read
 * here: a child that closed its end of the pipe early takes some of the body
 * and then errors, and with SIGPIPE ignored - which is what the caller
 * arranges - that arrives as a null or a short count rather than as a corpse.
 * Discarding it would let a half-imported package answer with the child's own
 * exit code, which for `uci import` is the one status that reads as success.
 *
 * NONE OF THE THREE ROADS OUT OF HERE IS A REFUSAL, and that is the reading
 * that changed. The package name and the body were both accepted before this
 * function was reached; what fails here is the pipe - a handle with no
 * `write`, a child that took part of the body and went away, a `close()` that
 * answered no status (`ucode-src/lib/fs.c:359-363`). Every one of them is the shell failing
 * to answer, so every one is null AND a line in `logread`: an operator has to
 * see a half-written package even if the caller only checks for 0.
 */
function writeThrough(handle, text) {
	if (type(handle.write) != 'function') {
		handle.close();

		return unanswered('uciImportWrite', 'the shell handle cannot be written to');
	}

	let wrote = handle.write(text);
	let status = handle.close();

	if (type(wrote) != 'int' || wrote < length(text))
		return unanswered('uciImportWrite', sprintf('the child took %J of %d bytes before its end of the pipe went away', wrote, length(text)));

	if (type(status) == 'int')
		return status;

	return unanswered('uciImportWrite', 'the body went out and close() answered ' + sprintf('%J', status) + ', which is not a status');
}

/**
 * The one `popen` in this tree, and the only one there will ever be.
 *
 * `uci import` reads the package body on stdin, so it needs a write handle
 * rather than an argv `system()` can wait on - and `popen` has NO TIMEOUT to
 * give it: `(command, mode)` and nothing else (`ucode-src/lib/fs.c:536-553`),
 * with `read()`/`close()` offering nowhere to put one (`:428-431`, `:350-357`)
 * - the blocking there is libc's `fread`/`pclose`, not something ucode adds or
 * those lines state. Survivable here for the one reason that keeps this the only
 * write-mode use: `uci import`'s child ends when its stdin closes.
 *
 * TRAP 2 (§4 convention 7): THAT CHILD CAN END BEFORE STDIN CLOSES - a syntax
 * error in the body, a `uci` that is not there - and then the very next
 * `write()` raises SIGPIPE, whose default action terminates the process.
 * ucode installs no disposition for it: the only `sigaction` calls in the
 * pinned build are the user-facing `signal()` builtin (`lib.c:5809-5889`),
 * `uc_vm_signal_handlers_reset` (`ucode-src/vm.c:204-219`) and Apple's `sigtimedwait`
 * shim (`ucode-src/platform.c:161-184`), and none touches SIGPIPE. No try/catch catches
 * a signal. Proven against this tree's own ucode build: `popen('exit 127','w')`,
 * wait a second, write 1.3 MiB -> exit 141, killed by signal 13 (PIPE), with
 * the process's buffered stdout lost - a daemon dying mid-restore and saying
 * nothing at all in `logread`.
 *
 * So the write is fenced: SIGPIPE is set to `'ignore'` for the length of it and
 * put back afterwards (`signal()`, `lib.c:5846-5888` - querying returns the
 * function, `'ignore'` or `'default'` that was installed, and setting it back
 * takes any of the three). Under that fence the same run answers
 * `write() = null`, `close() = 127`, and lives. It is a process-wide setting
 * for the duration of one synchronous write, restored on every path including
 * the raising one, and it is not installed at import time (§4 convention 4)
 * [deviation recorded with T12].
 *
 * `popen` takes a STRING (`fs.c:543-544` refuses anything else), so the argv is
 * flattened through `quote()` - the same flattening §4.1 gives `capture` at
 * T13, and the reason `bm.lib.shell_quote` exists. Answers `close()`'s status -
 * an exit code or a negated signal (`fs.c:340-348`) - or a REFUSAL for a
 * package name `uci` could not name and for a body that is not a string, or
 * null for a shell that would not start and a write that did not land. The
 * middle of those three is the one that used to be null as well: an import
 * refused before anything was spawned and an import whose pipe broke halfway
 * are opposite events, and a caller that reads them as one cannot know whether
 * the package on the router is intact.
 *
 * `api/uci_text.importPackage` (§4.6, T15) is the caller; §4.6 describes the
 * `popen` as living there, and it lives here instead so that "`fs.popen`
 * appears only in `uciImport`'s write path" stays a property of the tree
 * rather than of one file's good intentions.
 */
export function uciImportWrite(pkg, text) {
	let argv = uciImport(pkg);

	// The builder's refusal is the caller's to read, unchanged: a package name
	// `uci` could not name is a call to fix, not a router to retry against.
	if (argv === null || isRefusal(argv))
		return argv;

	if (type(text) != 'string')
		return refuse('uciImportWrite', 'bad-argument', 'the package body is ' +
			sprintf('%J', type(text)) + ', and uci import reads a string on stdin');

	let handle = fs.popen(join(' ', map(argv, quoteWord)), 'w');

	// Not a refusal: this layer agreed to make the call and `popen` gave it
	// nothing to write into.
	if (!handle)
		return unanswered('uciImportWrite', 'the shell would not start for uci import ' + pkg);

	// The query cannot answer null for a name that resolved: `signal(sig)` with
	// one argument is `sigaction(sig, NULL, &sa)` (`lib.c:5846-5856`), which
	// has no failure mode left once the name has been matched against
	// `uc_system_signal_names` - so there is no unreadable-disposition branch
	// here to leave the fence up. The SET can fail, and `fenced` is that.
	let sigpipe = signal('PIPE');
	let fenced = (signal('PIPE', 'ignore') !== null);
	let answer;

	try {
		answer = writeThrough(handle, text);
	}
	catch (e) {
		answer = unanswered('uciImportWrite', 'writing uci import ' + pkg + ' failed: ' + e);
	}

	if (fenced)
		signal('PIPE', sigpipe);

	return answer;
};

/** §4.1's `capture(argv, timeoutMs, maxBytes)`, from
 * `bm/api/shell_capture.uc`: `{code, out}` when the command ran and its output
 * was read, a REFUSAL for an argv or a timeout that file will not take, null
 * when nothing answered. Why it cannot be `fs.popen` [U3], what a negative
 * `code` means and why the temporary directory goes on every path are written
 * out there, beside the code, rather than copied where the two would drift. */
export function capture(argv, timeoutMs, maxBytes) {
	return captureRead(argv, timeoutMs, maxBytes);
};
