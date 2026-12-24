// One apk command, retried once when the database was locked - and the reading
// of apk's output that decides whether an option was rejected. §4.19's two
// retry semantics, reached through `bm/api/apk.uc` and implemented here.
//
// A FILE OF ITS OWN. §4.19 asks for `api/apk.uc` at "≤150" and the whole of it
// came to 390 lines, 90 over the api ceiling of
// `packages/docs/layers.md#table:layers`, which is what governs [D43].
// `packages/docs/layers.md` chooses the seam - "split by behaviour, don't cut
// comments" - and the behaviour that comes away cleanly is this one: HOW a
// command is run and re-run is a different question from WHICH commands may be
// built, and `api/apk.uc` is entirely about the second. The third piece,
// `df`, is in `bm/api/apk_space.uc` for the same reason. **Recorded as a
// deviation from §4.19's one-file list.**
//
// NEITHER PATTERN BELOW IS READ OUT OF apk. apk-tools' C source is not
// vendored in this repository - `openwrt-src/package/system/apk/` carries a
// Makefile, a feeds file (`files/customfeeds.list`) and five patches, and no
// apk-tools source at all - so both are transcribed from
// this project's own TypeScript, which learned them against real routers: the
// `LOCKED` and `NO_SUCH_OPTION` of module 3.6.0's setup install, which ran apk
// itself over SSH until 3.7.0 handed that install to this router. They are the
// one thing here carried rather than cited,
// and both fail in the safe direction: a lock message this does not recognise
// is one retry not taken, and an unknown-option message it does not recognise
// is a `--force-reinstall` failure reported as itself rather than silently
// downgraded to a plain add.
//
// BOTH TESTS ARE ON apk's OUTPUT, NEVER ON A VERSION STRING. Module 3.6.0's
// setup install said why for the option: "a snapshot build calls itself `SNAPSHOT` and this
// module never gates on version text - but by running it and reading what apk
// says". `--force-reinstall` landed in OpenWrt 25.12.3
// (`openwrt-src/package/system/apk/patches/0100-add-add-force-reinstall-option.patch`),
// and a router is asked, not classified.
//
// NO LOOP IS ASSUMED (§4.19, §1.4). `pause()` blocks the whole process, and
// `attempt()` blocks it for up to the timeout twice over - correct inside
// `loop.task`'s forked child, whose whole body is one of these calls [F07],
// and correct in `bmctl`; never correct on a daemon's own uloop thread.

// ------------------------------- THE THREE ANSWERS THIS FILE GIVES [api-answers]
//
// `packages/docs/layers.md#anchor:api-answers`, and this file had all three
// roads and TWO values for them:
//
//   a value    `attempt()`'s `{code, out, lockedRetry}` and `envelope()`'s
//              four-key version of it - apk ran and said something, whatever
//              the status. A negative or 255 `code` is still a value here: it
//              is `api/shell`'s reading of the child, and the caller above
//              decides what it means.
//   a refusal  `{ok:false, reason}`, logged. Two producers: this file's own
//              `bad-argv`, when `bm.api.shell_argv.apk` would not render these
//              arguments, so NOTHING WAS RUN and running it again renders
//              nothing again; and a refusal from `api/shell.capture` -
//              `bad-timeout` is the caller's own `timeoutMs` - carried
//              straight up rather than re-worded, which is the idiom
//              `api/board.uc:489-495` writes out. `envelope()` carries a
//              refusal through untouched rather than wrapping it, so every
//              road out of `bm.api.apk` keeps the one shape.
//   `null`     `api/shell.capture` did not complete - the fence, the recorder,
//              a runner that answered something that is not an object. apk may
//              have run; nothing was learned. Logged, because a capture that
//              does not complete is an error and not an absence.
//
// THOSE FIRST TWO USED TO BE THE SAME `null`, and the docblock below said so
// in one breath: "null when nothing was asked at all: a builder refusal, or a
// `capture` that did not complete". They are opposite instructions - fix the
// call, or try again - and this file handed both to a caller as one value.
//
// AND NEITHER TEST BELOW MAY BE `=== null` ANY MORE, which is the repair the
// self-check turned up: `bm.api.shell_argv` refuses with `{ok:false, reason}`
// of its own (`shell_argv.uc:99-112`) and `api/shell.capture` does
// too (`shell.uc:127-131` through `shell_capture.uc:232-238`). A refusal is an
// OBJECT, so `argv === null` never fired and the refusal went on to `capture()`
// as if it were an argv, and `type(got) != 'object'` never fired either - a
// refused capture came back out of here as `{code:null, out:null}`, which reads
// as "apk ran and printed nothing", the one thing a refusal is not. Both guards
// are on the shape that is actually wanted now: an array, and not-a-refusal.
//
// `rejectedTheOption()` answers a BOOLEAN and keeps answering one, which
// api-answers allows for a predicate. It answers `false` for a refusal and for
// a `null`, because neither is apk rejecting an option.

import { isRefusal, reasonOf, refusal } from 'bm.lib.errors';
import { capture } from 'bm.api.shell';
import { apk as apkArgv } from 'bm.api.shell_argv';
import { debug, err } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

// Module 3.6.0's setup install - LuCI's Software page takes the apk database lock and holds
// it for as long as the page is open.
const LOCKED = /unable to lock database|resource temporarily unavailable/i;

// The same install - apk on a release older than the `--force-reinstall` patch.
const NO_SUCH_OPTION = /unrecogni[sz]ed option|invalid option|unknown option|unknown argument/i;

// Module 3.6.0's own retry: apk's lock is not queued, so a single second attempt is the
// retry - three seconds is long enough for a user to close the page and short
// enough that nobody watching gives up first.
const LOCK_RETRY_MS = 3000;

let wait = null;

/**
 * The `wait(ms)` a probe injects, so a check does not spend three real seconds
 * proving that it waited three seconds.
 *
 * A shape without a callable `wait` changes nothing and answers false - the
 * rule `api/fs.attach` and `api/shell.attach` both state, for the reason they
 * state it: clearing the injected one would put a mis-attached probe back onto
 * the real `sleep` without saying so. `api/apk.attach` forwards here, so one
 * call from a caller covers the whole of `bm.api.apk`.
 */
export function attach(deps) {
	if (type(deps) != 'object' || type(deps.wait) != 'function') {
		err('apk.attach refused: a waiter is an object with a wait(ms) function');

		return false;
	}

	wait = deps.wait;

	return true;
};

/**
 * Three seconds, blocking.
 *
 * `sleep(ms)` is a `select()` with no fds (`ucode-src/lib.c:4172-4190`), so it
 * blocks this process and everything running in it - which is why §1.4 puts
 * this whole file inside `loop.task`'s forked child and why the header says no
 * loop may be assumed. It answers false for a duration that is not a positive
 * number (`:4181-4182`); the constant here is one.
 */
function pause(ms) {
	if (wait !== null)
		return wait(ms);

	return sleep(ms);
}

/**
 * One apk command, retried exactly once when the database was locked -
 * module 3.6.0's `runPackageCommand`, whose reasoning was that the lock
 * belongs to a LuCI page a user can close in the few seconds this waits, and
 * that apk does not queue behind it, so without the retry an install fails on
 * a condition that has usually already cleared.
 *
 * `{code, out, lockedRetry}` when apk answered; a REFUSAL when
 * `bm.api.shell_argv.apk` would not build these arguments, or when
 * `api/shell.capture` refused the call it was handed; `null` when that capture
 * did not complete. The refusals used to be the `null`: all three answered
 * `null`, and a caller could not tell "this argv can never be built, fix the
 * call" from "ask again in a moment".
 *
 * `maxBytes` is left at `api/shell.capture`'s own 1 MiB default deliberately.
 * A lower ceiling clips the FRONT of the output - `fs.readfile(path, limit)`
 * reads the first `limit` bytes (`ucode-src/lib/fs.c:2722-2733`) - and apk's
 * reason is in its last line while its `Downloading …` progress is in the
 * first thousand (what module 3.6.0's setup install found on real routers).
 *
 * THE RETRY REBUILDS THE ARGV rather than passing the first one again.
 * `bm.api.shell_argv` registers what a builder returns by identity, in a ring
 * of 32, and `run`/`capture` refuse an argv the ring no longer holds; three
 * seconds of other work elsewhere in the process is exactly long enough to
 * push it out. Rebuilding costs one array and cannot go stale.
 *
 * WHEN THE RETRY ITSELF CANNOT BE ASKED the first answer is returned with
 * `lockedRetry:true`, not null: the retry was attempted, and the caller's
 * `code` and `out` should be the last thing apk actually said rather than
 * nothing at all.
 */
export function attempt(args, timeoutMs) {
	let argv = apkArgv(args);

	// NOT `=== null`: the builder refuses with an object (header). `bad-argv`
	// keeps this file's own slug so `bm.api.apk`'s callers read one word for
	// "nothing was run", and carries the builder's reason beside it so the
	// operator is told WHICH word was refused without opening two files.
	if (type(argv) != 'array') {
		err('apk.attempt refused: bm.api.shell_argv.apk would not build ' + sprintf('%J', args) +
			' (' + reasonOf(argv) + '), so nothing was run - args is a non-empty array whose first word is add, del, update or list and whose every word matches that builder WORD shape');

		return refusal('bad-argv', { args: args, builder: reasonOf(argv) });
	}

	let got = capture(argv, timeoutMs, null);

	// A REFUSED CAPTURE IS CARRIED UP, NOT FLATTENED. `bad-timeout` is this
	// caller's own `timeoutMs` and the fix is at the call; re-wording it here
	// would lose the reason, and reading it as an answer would report
	// `{code:null, out:null}` for a command that never ran.
	if (isRefusal(got))
		return got;

	if (type(got) != 'object') {
		err('apk.attempt: the capture of ' + sprintf('%J', args) + ' did not complete, so nothing was learned about it');

		return null;
	}

	if (got.code === 0 || !match(got.out, LOCKED))
		return { code: got.code, out: got.out, lockedRetry: false };

	debug('apk: the package database was locked; one retry in ' + LOCK_RETRY_MS + ' ms');

	pause(LOCK_RETRY_MS);

	let again = apkArgv(args);
	let retried = (type(again) != 'array') ? null : capture(again, timeoutMs, null);

	// A REFUSAL COUNTS AS "the retry could not be asked" HERE, and is not
	// carried up the way the first capture's is: the first attempt DID answer,
	// and that answer is what the caller wants (docblock above). Returning the
	// second call's refusal instead would throw away the only thing apk said.
	if (isRefusal(retried) || type(retried) != 'object')
		return { code: got.code, out: got.out, lockedRetry: true };

	return { code: retried.code, out: retried.out, lockedRetry: true };
};

/**
 * `attempt()`'s answer as §4.19's four-key envelope - `{code, out,
 * lockedRetry, optionRejected}` - or null for the answer that was never given.
 *
 * A REFUSAL GOES THROUGH UNTOUCHED, and that line is the whole reason this
 * function had to change with `attempt` above. Every road out of `bm.api.apk`
 * runs through here (`apk.uc:164`, `:172`, `:179`, `:185`, `:198`, `:212`),
 * and a refusal wrapped as an envelope would answer `{code: null, out: null,
 * lockedRetry: null, optionRejected: false}` - a command that ran and printed
 * nothing, which is the one thing a refusal is not. `null` still answers
 * `null`: nothing to wrap, and the caller that produced it has already logged.
 *
 * The shape lives here rather than next door because it is this file's:
 * `attempt` produces three of the four keys, and a caller that built the
 * object itself would be free to drop one of them on one road out. There is
 * one constructor, and every road through `api/apk` goes down it.
 *
 * `out` IS BOTH STREAMS, INTERLEAVED, AND ITS LAST LINE IS NOT THE CAUSE.
 * `api/shell_capture.uc:194` runs the argv as `exec <argv> >'<file>' 2>&1`, so
 * what arrives here is stderr and stdout merged in whatever order they were
 * written. That is right for the two pattern tests above - module 3.6.0's
 * `allOutput` was the same concatenation, and both `LOCKED` and `NO_SUCH_OPTION`
 * are matched against it - and it is WRONG for anything that takes the last
 * line as the reason a command failed: module 3.6.0's setup install recorded that apk
 * streams its `Downloading …` progress to stdout, so the last line of the two
 * together reported a download still in flight as the cause of the failure,
 * which is why `failureReason` (`:136-139`) reads stderr first and stdout only
 * when stderr is empty. A caller above this layer cannot make that distinction
 * from `out` and must not pretend to.
 *
 * A NEGATIVE `code` IS CARRIED THROUGH UNCHANGED - `system()` answers
 * `-WTERMSIG` for a child the timeout killed (`ucode-src/lib.c:4055-4056`) -
 * because flattening it into an ordinary non-zero status would tell a caller
 * that apk ran and refused when apk was killed before it decided anything.
 */
export function envelope(result, optionRejected) {
	if (isRefusal(result))
		return result;

	if (type(result) != 'object')
		return null;

	return {
		code: result.code,
		out: result.out,
		lockedRetry: result.lockedRetry,
		optionRejected: optionRejected
	};
};

/**
 * Did apk refuse an option it has never heard of? Module 3.6.0's
 * `rejectedTheOption`, including its first half: a NON-ZERO STATUS is required,
 * so an add that succeeded while printing the words `unknown option` about
 * something else is not read as a rejection.
 *
 * A PREDICATE, so `false` is its "no" and api-answers allows that. It is also
 * `false` for the two answers that are not apk's - a refusal from `attempt`
 * and a `null` - because neither is apk having rejected anything, and a
 * refusal reaching the `match(result.out, …)` below would be matching against
 * a key it does not have.
 */
export function rejectedTheOption(result) {
	if (isRefusal(result) || type(result) != 'object' || result.code === 0)
		return false;

	return match(result.out, NO_SUCH_OPTION) ? true : false;
};
