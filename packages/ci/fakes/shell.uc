// The runner `api/shell.attach` injects, and the `/bin/sh` behind it.
//
// THE SEAM THIS FILE SERVES IS `bm/api/shell_capture.uc`, and until now it was
// not the seam this file modelled. §4.1 types `api/shell.capture` as
// `(argv, ms, maxBytes) -> {code, out}|null`, and that is the shape of the
// FUNCTION a caller above reaches for. It is not the shape of the RUNNER that
// function injects, and after T12/T13 split `api/shell.uc` (D43) the two
// stopped being the same thing at all:
//
//   `capture()` renders the builder's argv into one `/bin/sh -c` string that
//   redirects into a `mkdtemp` directory - `'exec ' + <quoted argv> + ' >' +
//   quote(dir + '/out') + ' 2>&1'` (`shell_capture.uc:147-153`) - hands THAT
//   array to `runner.capture(sh, ms)` (`:198`), reads the output back out of
//   the file with `api/fs.readText` (`:204`), and REFUSES anything but an int
//   from the runner: `if (type(code) != 'int') return null` (`:208-209`)
//   before it builds the `{code, out}` pair at `:211`.
//
// So a runner answering `{code, out}` fails that int test, `capture()` answers
// null, and the `out` the runner carried is discarded unread - the file it
// should have written was never written. This file used to answer exactly
// that. The consequence was the quiet kind: a probe wiring this fake to
// `api/shell.capture` got a silent null while this header told it the wiring
// was right, so `packages/ci/probes/api-shell-capture.uc`, `api-logread.uc`,
// `api-apk.uc`, `api-uci-text.uc` and `api-board.uc` each hand-rolled a
// private `/bin/sh` closure instead - five transcriptions of one redirect, in
// five files, none of them here. That is the shape this file now models, and
// `api-logread.uc` is the one converted onto it; the other four say at their
// own heads what is left of their reason, which for three of them is nothing
// but the scope of the task that would move them.
//
// `capture()` BELOW IS THEREFORE THE SHIPPED SEAM, not a convenience kept for
// old probes: `shell_capture.uc:198` is a live call and there is no second
// door. It answers an INT, and `setCapture(code, out)` arms the two halves the
// runner has to play separately - the status it returns, and the body the
// shell writes into the redirect target for `readText` to find.
//
// WHAT A REAL `system(argv, ms)` ANSWERS, read rather than remembered
// (`ucode-src/lib.c:4053-4054`): a normal exit is its own code, a
// signalled child the negated signal - `-9` for the timeout's own
// `kill(cld, SIGKILL)` (`:4030`, decoded at `:4055-4056`) - a stopped child a
// negated stop signal (`:4057-4058`), and a binary that is not there is 255,
// `execvp`'s `exit(-1)` in the child read back by the parent (`:4010-4011`).
// Never a bool, never an object, never null on any of those roads.
// `api/shell.run` applies the same int test to its own runner
// (`bm/api/shell.uc:230-231`), which is why `setRunRaw` exists below.
//
// NO ALWAYS-SUCCEEDING DEFAULT, unchanged from before: an unarmed `run` or
// `capture` answers `null`, which is `api/shell`'s REFUSAL floor - so a probe
// that forgot to arm a result exercises the caller's null-handling path
// instead of skipping it by accident.
//
// 255 IS THE RUN DOOR'S NUMBER AND NOT THE CAPTURE DOOR'S. This paragraph
// used to end "a probe that means 'the binary was not there' arms 255", flat,
// in a header whose whole subject is the capture seam - and on that door the
// number is wrong. 255 is `execvp` failing on argv[0] ITSELF, and on the
// capture door argv[0] is always `/bin/sh` (`shell_capture.uc:147-153` builds
// it), so `execvp` there always succeeds: 255 can only mean "the wrapper
// shell would not start", which is what `packages/ci/probes/api-logread.uc:286-288` labels it. A
// MISSING BINARY ON THE CAPTURE DOOR IS THE SHELL'S OWN 127, with the shell's
// complaint inside the redirected file - `shell_capture.uc:133-134` says the
// same of its own `exec `. Measured on the pinned build, both roads:
//
//   system([ '/no/such/binary' ], 5000)                          -> 255
//   system([ '/bin/sh', '-c',
//            "exec '/no/such/binary' >'<dir>/out' 2>&1" ], 5000)  -> 127,
//            and <dir>/out holds `: 1: exec: /no/such/binary: not found`
//
// So `setRun(255)` is "no such binary" and `setCapture(127, '<the message>')`
// is the same event one door over.
//
// OBEYING THE REDIRECT, AND ONLY THE ONE THE SHIPPED CODE BUILDS. `obey()`
// below matches the tail `redirect()` writes and nothing looser: ` >'<path>'
// 2>&1` at the very end of the command string. The target cannot contain a
// `'` - `api/fs_temp.mkdtemp` refuses any name but `/tmp/bm-<letters>.<six or
// more alphanumerics>` (`api/fs_temp.uc:42,112`) - so `[^']*` is the whole
// path.
//
// This is deliberately not a shell. `shell_argv.commandV` ends its command
// `>/dev/null 2>&1` (`shell_argv.uc:125`), which a real `/bin/sh` obeys and
// this does not: the target is unquoted, so the pattern above does not reach
// it. Nothing reads that output - `api/shell.available` reads only the status
// (`bm/api/shell.uc:266-292`) - and a fake loose enough to catch it would put a file
// named `/dev/null` into the store on every `available()` call. Measured both
// ways against the pinned build: the pattern above answers null for
// `command -v 'nft' >/dev/null 2>&1` and the wrapper's own path for
// `exec '/sbin/logread' '-l' '300' >'/tmp/bm-cap.a00001/out' 2>&1`; a `'?`
// around the quotes answers `/dev/null` for the first. That looser pattern is
// what `packages/ci/teeth/fake-shell.json` plants - two cases, both replacing
// the `REDIRECT` line - to red the two assertions in
// `packages/ci/probes/fakes_selftest.uc` that hold this rule. (This paragraph
// used to name `fakes_selftest.uc` as the file the plant lives in. It is the
// file that goes RED; the plant is in the teeth case.)
//
// AND ONLY WHERE A SHELL IS ACTUALLY READING IT. This header used to say
// "both doors obey, because the fake models one `/bin/sh`". That was false
// about the router, and it was the wrong half of the split-brain to close.
// `system()` execvp's an ARRAY command DIRECTLY - `ucode-src/lib.c:4010-4011`
// is the child, `execvp(arglist[0], ...)` then `exit(-1)` - so there is no
// shell in the picture AT ALL unless argv[0] is one. `run()` is handed the
// builder's own argv (`bm/api/shell.uc:202`), where a `>` is a plain word that
// reaches the program as a word; `capture()` is handed a `/bin/sh -c` wrapper
// (`shell_capture.uc:147-153`, `:198`), and THAT is the only reason its
// redirect is read at all. So there is ONE rule here, not two doors: `obey()`
// requires argv[0] `/bin/sh` and argv[1] `-c` before it looks at argv[2].
// Measured on the pinned build:
//
//   system([ '/bin/echo', 'x',
//            "y >'/tmp/bm-run.g-word' 2>&1" ], 5000)
//                     -> status 0, and /tmp/bm-run.g-word ABSENT
//   system([ '/usr/bin/find', '-c',
//            "'/bin/ls' >'/tmp/bm-cap.gCCCCCC/out' 2>&1" ], 5000)
//                     -> status 1, and the target ABSENT
//   system([ '/bin/sh', '-c',
//            "exec '/bin/echo' 'hello' >'<dir>/out' 2>&1" ], 5000)
//                     -> status 0, and <dir>/out holds `hello`
//
// The ungated `obey()` wrote the file for the first two of those - a file no
// router ever writes, for any argv whose third word happened to end in the
// pattern. Nothing reached it through the fifteen registered builders, which
// is why every probe stayed green while the header said something untrue.
//
// No registered builder makes a `/bin/sh -c` argv with a QUOTED redirect for
// `run()` today either - `commandV`'s target is unquoted - so the writing half
// of the run door is reachable only by calling this recorder directly, which
// `fakes_selftest.uc`'s "no shell, no redirect" section does, in both
// directions. It is kept rather than deleted because the rule is about
// `/bin/sh`, not about which door asked; a builder that one day renders a
// quoted redirect must not find a recorder that silently ignores it.
//
// WHERE IT WRITES. Into the sibling `packages/ci/fakes/fs.uc`, through
// `seed()` (`packages/ci/fakes/fs.uc:113-116`) - not `writefile()`, so a shell obeying a redirect
// does not inflate the `writes()` counter a probe uses to watch the code under
// test. That sibling, and no other store: a probe must hand the SAME module to
// `api/fs.attach({fs: ...})` - which every probe in this tree already does,
// `import * as store from 'fs'` - or `api/fs.readText` will look somewhere
// this never wrote and every captured `out` will come back empty. There is no
// setter for a different store, deliberately: an exported seam no probe calls
// is a seam nothing proves, and the day one is needed is the day it can be
// added with the assertion that holds it.
//
// AND WHERE IT WRITES NOTHING, which is a road the router has and an
// always-writing fake could not reach. `setCapture(code)` - a status with NO
// BODY - arms a shell that answered and left no file behind. Two real events
// wear that shape: a wrapper `/bin/sh` that never started (255, `execvp`
// again), and one that started and could not create the redirect target,
// which exits without making the file and complains to the PARENT's stderr
// where `capture` cannot see it. It is also the only road on which a probe can
// READ what `shell_capture.uc:211`'s `(type(out) == 'string') ? out : ''`
// produces - the arm that runs when `api/fs.readText` answers null. That arm
// is not unreached today (`api-logread.uc`'s hung-logread section goes through
// it, because a real child writes to a real `/tmp` while `api/fs` reads the
// fake store), but down there the status is -9 and the body only ever reaches
// a refusal message. Every runner in the tree wrote its file unconditionally,
// so no assertion had ever seen the value.
//
// THE STATUS AND THE BODY ARE ARMED SEPARATELY BECAUSE THEY ARE SEPARATE on
// the real thing: 127 comes WITH a body (the shell's own complaint, measured
// above), 255 comes with none. Nothing here ties one to the other, and
// deliberately so - a fake that refused the combinations could not model a
// shell that wrote half a line and was then killed (`-9` with a body). What
// that costs is that a probe arming 255 WITH a body is arming a contradiction
// the fake will happily serve; `fakes_selftest.uc` holds the no-body road so
// the arming is at least proved to exist.
//
// `wroteTo` is null for BOTH reasons no body landed - no redirect this models,
// and no body armed - because "obeyed" is a claim about a file appearing, and
// no file appeared either way. Which of the two it was is read off the store,
// not off that field.
//
// WHAT THIS FAKE CANNOT PROVE, said here because it is the only warning the
// next reader gets. Nothing forks: there is no clock, no `waitpid` and no
// kill, so the fake can agree that `-9` means killed but can never produce
// one. That `system()`'s timeout actually reaches the builder's command - the
// `exec ` in `redirect()` - and that it is defeated by a sibling child exiting
// inside the window are properties of the real `system()` alone;
// `packages/ci/probes/api-logread.uc`'s last section spawns a real child for
// the first of those, and the second belongs to the rig.
// `api/fs.readText`'s `maxBytes` clip is invisible from here too: the runner
// is handed two arguments (`shell_capture.uc:198`) and the ceiling is applied
// after it returns (`:204`), so a probe measures it by seeding a body over it.

// Where a redirect lands: the sibling fs fake, which is the store every probe
// in this tree also attaches to `api/fs`.
import * as store from 'fs';

let runLog = [];
let captureLog = [];

let runResult = null;
let runOut = null;
let captureResult = null;
let captureOut = null;

// The tail `api/shell_capture.redirect` builds, anchored at the end of the
// string so the `>` inside `2>&1` cannot be mistaken for the redirect and an
// argv word carrying one of its own cannot be either.
const REDIRECT = / >'([^']*)' 2>&1$/;

/**
 * The redirect, honoured: the body goes to the target, and the path it went to
 * is answered so a probe can assert the fake obeyed rather than infer it. Null
 * when nothing landed - the argv was not a shell's, the command carries no
 * redirect of the one shape this models (`commandV`'s unquoted `>/dev/null`),
 * or the probe armed a status with no body at all. The header says why each of
 * the three is a road a real router has.
 */
function obey(command, out) {
	if (type(command) != 'array' || length(command) < 3 || type(command[2]) != 'string')
		return null;

	// NO SHELL, NO REDIRECT. `system()` execvp's an array command directly
	// (`ucode-src/lib.c:4010-4011`), so the `>` in argv[2] is a word the
	// program receives as a word unless argv[0] IS the shell reading it. This
	// is the whole of the difference between the two doors, and it is one
	// test rather than two because the doors do not differ anywhere else:
	// `capture()` reaches here with `/bin/sh -c` (`shell_capture.uc:147-153`)
	// and `run()` with whatever the builder made.
	if (command[0] != '/bin/sh' || command[1] != '-c')
		return null;

	let found = match(command[2], REDIRECT);

	if (!found)
		return null;

	// A status armed with no body is a shell that wrote no file - the header's
	// "AND WHERE IT WRITES NOTHING". Recorded as having obeyed nothing,
	// because no file appeared.
	if (type(out) != 'string')
		return null;

	store.seed(found[1], out);

	return found[1];
}

/** Probe setup: the status the next `run(...)` answers, and the body it writes
 * if it was handed a redirect a shell would read. `null` for the status puts it
 * back to unarmed; NO BODY means the shell wrote no file, which for this door
 * is every argv a builder here makes - see `obey()`. */
export function setRun(code, out) {
	runResult = (type(code) == 'int') ? code : null;
	runOut = (type(out) == 'string') ? out : null;
};

/**
 * The same, WITHOUT the int coercion above - the one thing this recorder must
 * be able to do that a well-behaved runner never would.
 *
 * `api/shell.run` types its answer `int|null` and gets there by testing what
 * the runner handed back (`bm/api/shell.uc:230`). Through `setRun` that test can
 * never fail: the fake has already turned a bool, a string or an object into
 * null before `run()` sees it, so deleting the test leaves every probe green
 * while a runner answering `true` hands `true` on to a caller that will
 * compare it against 0. This is the arming that reds it.
 */
export function setRunRaw(value) {
	runResult = value;
};

/**
 * Probe setup: the INT status the next `capture(...)` answers, and the body the
 * shell writes into the redirect target for `api/fs.readText` to read back.
 * `null` for the status puts it back to unarmed.
 *
 * Two halves and not one object, because that is how the seam splits them:
 * `shell_capture.uc:198` reads the status from the runner and `:204` reads the
 * output from the file. A fake handing both back through the return value is
 * the bug this file was repaired for.
 *
 * `setCapture(code)` - NO SECOND ARGUMENT - is the third state, and it is not
 * the same as `setCapture(code, '')`: an empty file and no file at all are
 * different events on a router, and only the second reaches
 * `shell_capture.uc:211`'s `: ''` arm. The header's "AND WHERE IT WRITES
 * NOTHING" says which shells produce it.
 */
export function setCapture(code, out) {
	captureResult = (type(code) == 'int') ? code : null;
	captureOut = (type(out) == 'string') ? out : null;
};

/** Every argv `run()` was asked to execute, oldest first - a copy the caller
 * may keep. Each entry carries the timeout it was handed and `wroteTo`, the
 * redirect target it obeyed, or null. */
export function runsAsked() {
	let out = [];
	for (let one in runLog)
		push(out, one);
	return out;
};

/** Every argv `capture()` was asked to execute, oldest first. The argv is the
 * `/bin/sh -c` wrapper `api/shell_capture` built, not the builder's own. */
export function capturesAsked() {
	let out = [];
	for (let one in captureLog)
		push(out, one);
	return out;
};

/** BOTH logs, emptied. Both, and not just `runLog`: a probe that reset before
 * a section and then read `capturesAsked()[0]` would otherwise be reading a
 * capture from an earlier section, and every index below it would be off by
 * however many the earlier section made. */
export function resetLog() {
	runLog = [];
	captureLog = [];
};

/**
 * `runner.run(argv, ms)`. `argv` is logged as given - an `api/shell` builder
 * that passed a bare string instead of an array would be exercising `system`'s
 * shell-parsing form, which §4.1 refuses by construction ("nothing
 * shell-parsed"), and a probe asserting the logged entry is an array is what
 * catches a builder that regressed to string concatenation.
 */
export function run(argv, timeoutMs) {
	push(runLog, { argv: argv, timeoutMs: (type(timeoutMs) == 'int') ? timeoutMs : null,
		wroteTo: obey(argv, runOut) });

	return runResult;
};

/** `runner.capture(sh, ms)` - `api/shell_capture.uc:198`, the shipped seam. */
export function capture(command, timeoutMs) {
	push(captureLog, { argv: command, timeoutMs: (type(timeoutMs) == 'int') ? timeoutMs : null,
		wroteTo: obey(command, captureOut) });

	return captureResult;
};
