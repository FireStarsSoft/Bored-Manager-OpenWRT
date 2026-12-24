// The bounded read: run a builder's argv and answer what it printed. §4.1's
// `capture`, reached as `api/shell.capture` and implemented here.
//
// WHY NOT `fs.popen`, WHICH IS WHAT A READ WANTS [U3]. `popen` cannot honour a
// timeout: its signature is `(command, mode)` and nothing else
// (`ucode-src/lib/fs.c:536-553`), and neither `read()` nor `close()` offers
// anywhere to put one (`:428-431`, `:350-357` - the blocking there is libc's
// `fread`/`pclose`, not something ucode adds). A read with no bound is a
// daemon that stops answering its bus because `nft list tables inet` met a
// lock, and there is no `timeout(1)` on a stock OpenWrt image to borrow one
// from (§2.1). `system(argv, ms)` HAS a bound and no way to hand back output,
// so the output goes through a file:
//
//     system(['/bin/sh', '-c', <quoted argv> + ' >' + <dir>/out + ' 2>&1'], ms)
//
// into a `mkdtemp` directory, followed by `fs.readText(dir + '/out', maxBytes)`
// and `fs.rmdirTree(dir)`. §4.1 corrects the shipping code to exactly this.
//
// A FILE OF ITS OWN. §4.1 budgets `api/shell.uc` at "≤200"; T12 already found
// its two halves came to 419 lines and split the builder allowlist into
// `shell_argv.uc` (that file's header carries the arithmetic), leaving 282
// against the 300-line api ceiling of `packages/docs/layers.md#table:layers`.
// `capture` plus the paragraphs above does not fit in the 18 lines left, and
// `packages/docs/layers.md` chooses for us: "split by behaviour, don't cut
// comments". `api/shell.uc` keeps `capture` as an exported name that delegates
// here, so every caller above still writes `shell.capture(...)` exactly as
// §4.1 says. **Recorded as a deviation from §4.1's one-file list.**
//
// WHAT IS SPAWNED HERE, and why it is still "one place". `api/shell.uc`'s
// header says two ways out and now names three: `run()`'s `system(argv, ms)`,
// `uciImportWrite()`'s one `popen`, and this file's `system` - the same call
// `run()` makes, on an argv built from a registered one, in the file that owns
// the reading of its output. The property §4.1 asks for is not "one `system(`
// token in the tree" but "nothing above `api/` reaches a process", and
// `scripts/check-layering.mjs` enforces exactly that: `system`/`popen` are
// refused in every classified file whose layer is not `api`
// (`packages/docs/layers.md#anchor:refusals`).
//
// ONLY BUILDER RESULTS REACH THIS, same as `run()`. The argv is looked up in
// `bm.api.shell_argv`'s register by identity before a directory is made; the
// `/bin/sh -c` wrapper this file builds around it is not itself a builder
// result, which is why it goes to `system()` here rather than back through
// `run()` - `run()` would refuse it, correctly.
//
// WHAT `capture` ANSWERS, in `packages/docs/layers.md`'s three shapes:
//
//   `{code, out}` - the command ran and its output was read back.
//   a REFUSAL     - `{ok:false, reason, detail}`: an argv no builder made, an
//                   argv edited since, a timeout that is not one. Nothing was
//                   spawned and no directory was made. Logged as well.
//   null          - the shell did not answer: no temporary directory to
//                   capture into, a runner that raised or answered no status,
//                   or an `out` file that would not read back. Logged as well,
//                   because each of those is a failure rather than an absence.
//
// AND `out` IS NEVER MANUFACTURED. `{code, out: ''}` used to be the answer
// when `api/fs.readText` came back null - "the output could not be read" told
// to the caller as "the command printed nothing", which is the mistake
// `packages/docs/layers.md` forbids by name. An empty file is not that: it
// reads back as `''` (`ucode-src/lib/fs.c:2741-2776` finishes a stringbuf even
// when `fread` got nothing), so a command that really printed nothing still
// answers `{code, out:''}` and only an UNREADABLE `out` is null now. The two
// shells that produce it are in `packages/ci/fakes/shell.uc`'s "AND WHERE IT
// WRITES NOTHING": a wrapper that never started, and one that could not create
// the redirect target.
// `packages/docs/layers.md#anchor:api-answers`: `capture` follows the three shapes above; `attach` answers a plain bool, the one shape the anchor allows for it.

import { builderName } from 'bm.api.shell_argv';
import { mkdtemp, readText, rmdirTree } from 'bm.api.fs';
import { quote } from 'bm.lib.shell_quote';
import { refusal } from 'bm.lib.errors';
import { err } from 'bm.lib.log';

// §4.1: `capture` is for the short reads only - `uci export`, `df`, `nft list
// tables inet`, `logread -l N`, `apk list --installed`, `command -v`, `bmctl
// version --json` - each with a ceiling of five seconds. Everything long
// (apk, fetch, usign) goes through `api/loop.task` instead (§1.4).
//
// A DEFAULT, NOT A FENCE, and the difference matters: this is the timeout a
// caller that passed `null` gets, and `capture` below accepts ANY argv the
// register in `bm.api.shell_argv` holds - not only the seven named above. The
// seven are all single commands, which is what `redirect()` needs to be able
// to bound them; the one registered builder that is not is `deferredRestart`,
// and `redirect()`'s own paragraph says what happens to it and why §4.1 sends
// it elsewhere.
const SHORT_MS = 5000;

// §4.1's `maxBytes=1 MiB`. `logread -l 1000` and `uci export` of a large
// wanbind package are the two that come anywhere near it.
const MAX_BYTES = 1048576;

let runner = null;

/** One refusal, said twice: the sentence in `logread`, and the
 * `{ok:false, reason}` the caller gets back. The slug is the machine-readable
 * half and the sentence rides as `detail` (`bm/lib/errors.uc:59-63`); the
 * wording is unchanged from when this answered null. */
function refuse(slug, why) {
	err('shell.capture refused: ' + why);

	return refusal(slug, { detail: why });
}

/** The other half: the shell was asked and did not answer. Logged, because
 * every road that reaches this one is a failure rather than an absence - and
 * NOT worded as a refusal, since the word is the only thing telling a reader
 * of `logread` which of the two happened. */
function unanswered(why) {
	err('shell.capture: ' + why);

	return null;
}

/**
 * The runner `api/shell.attach` forwards here, so one `attach()` from a probe
 * covers `run` and `capture` both. A shape without a callable `capture`
 * changes nothing and answers false, for the reason `api/shell.attach` gives:
 * clearing it would put a mis-attached probe back on the real shell silently.
 *
 * AND "CHANGES NOTHING" IS A CLAIM ABOUT BOTH DOORS, which is where it was
 * false. `api/shell.attach` used to assign its own `runner` and only then
 * hand the shape here; this function refused it without touching anything,
 * answered false, and `api/shell.attach` returned that false - with `run()`
 * already pointing at the new object and `capture()` still at the old one.
 * Proven against the pinned ucode: attach a recorder, `attach({run})` answers
 * false, and `run()` then reaches the half-shape while `capture()` reaches
 * the recorder. Two files each said "a refused attach changes nothing" and
 * between them it was not true of either. `api/shell.attach` now calls this
 * as the last clause of its own guard, so the only two outcomes left are both
 * runners swapped or neither.
 *
 * THE REFUSAL ENVELOPE IS DROPPED HERE ON PURPOSE. `attach`'s successful
 * answer is already a boolean, which is the one shape
 * `packages/docs/layers.md` allows `false` for, and `api/shell.attach` reads
 * this as a boolean in the middle of its own guard. `refuse()` still says it
 * in `logread`.
 */
export function attach(deps) {
	if (type(deps) != 'object' || type(deps.capture) != 'function') {
		refuse('bad-runner', 'a runner is an object with a capture(argv, ms) function');

		return false;
	}

	runner = deps;

	return true;
};

/**
 * The argv, run with its output redirected into `dir`.
 *
 * `dir` has already been through `api/fs.mkdtemp`, which refuses any name that
 * is not `/tmp/bm-<letters>.<six or more alphanumerics>` - so the redirect
 * target holds no shell metacharacter by construction. It is quoted anyway:
 * one function that renders a path into a shell string, and one rule for it,
 * is cheaper to keep true than an argument about which of the two guarantees
 * is doing the work.
 *
 * `exec ` IS WHAT MAKES THE TIMEOUT REACH THE COMMAND, and without it this
 * whole file bounded nothing. `system()`'s timeout is one
 * `kill(cld, SIGKILL)` on the DIRECT child (`ucode-src/lib.c:4030`), and the
 * direct child here is the wrapper `/bin/sh`, not the builder's command -
 * which the wrapper forks. Proven against the pinned ucode with the exact
 * string this function used to build: `system(['/bin/sh','-c',
 * "'/bin/sleep' '901' >'…/out' 2>&1"], 400)` answered -9 in 400 ms and left
 * `/bin/sleep 901` running, reparented, holding an fd on a file `rmdirTree`
 * had already unlinked - tmpfs a router does not get back until it reboots.
 * dash did NOT fold the single command into the wrapper on its own, so this
 * cannot be left to a shell's optimiser. With `exec ` in front, the same call
 * left nothing running: the redirections are applied to the wrapper and the
 * builder's command then REPLACES it, so the process SIGKILL reaches is the
 * one the caller asked to bound. `exec` also keeps the two things the file
 * answers with - a `command not found` still lands in the redirected `out`
 * (the redirect happens first) and still comes back as the shell's own 127.
 *
 * WHAT IT STILL CANNOT BOUND, said here rather than left to be discovered: an
 * argv that is ITSELF `/bin/sh -c '<something>; <something>'` - which of the
 * registered builders means `deferredRestart` alone. `exec` makes that inner
 * shell the direct child, SIGKILL reaches it, and the `sleep` it had already
 * forked is orphaned and lives (proven the same way). §4.1 does not route
 * that argv here - `api/procd.deferRestart` hands it to `uloop.process` - and
 * §4.1's list of what `capture` is for is the seven short reads under
 * `SHORT_MS` above, every one of them a single command. Reported to the user
 * with T13 as the open half: this file accepts any registered builder, and
 * holding it to that list is a design decision, not a repair.
 */
function redirect(argv, dir) {
	let words = [];

	for (let one in argv)
		push(words, quote('' + one));

	return [ '/bin/sh', '-c', 'exec ' + join(' ', words) + ' >' + quote(dir + '/out') + ' 2>&1' ];
}

/**
 * `{code, out}` for a builder's argv, a refusal, or null - the three answers
 * the header lists, and no fourth.
 *
 * `code` is `system()`'s status, so a child this timeout killed answers a
 * NEGATIVE number - `SIGKILL` at `ucode-src/lib.c:4030`, read back as
 * `-WTERMSIG` at `:4055-4056` - and `out` is whatever it had already written
 * before the kill. That pair is the whole point of the file: a bounded read
 * that still reports what it managed to see.
 *
 * A REFUSAL is this file declining to spawn at all: an argv no builder made,
 * an argv edited since, a timeout that is not one. Nothing is spawned and no
 * directory is made, and retrying the same call is refused again forever.
 *
 * `null` is "the shell did not answer", which is a different thing to do about
 * it: no temporary directory to capture into, a runner that raised or answered
 * something that is not a status, or an `out` file that would not read back.
 * The three used to share one value with the refusals above, and a caller
 * holding null could not tell "fix the argv" from "the router is in a state
 * nobody expected".
 *
 * THE DIRECTORY IS REMOVED ON EVERY PATH. `/tmp` is a tmpfs, so a leaked
 * capture directory is RAM a router does not get back until it reboots, and
 * the paths that leak are exactly the ones nobody exercises by hand: the
 * timeout, and the runner raising. Hence one `rmdirTree` after the try/catch
 * rather than one per road out.
 *
 * The read happens BEFORE the removal and its result is kept, because
 * `rmdirTree` unlinks the file the bytes came from.
 */
export function capture(argv, timeoutMs, maxBytes) {
	let ms = (timeoutMs === null) ? SHORT_MS : timeoutMs;
	let name = builderName(argv);

	if (name === null)
		return refuse('no-builder', 'an argv no builder in bm.api.shell_argv made, or one it made too long ago for the register ring to still hold - ' + sprintf('%J', argv));

	if (name === '')
		return refuse('argv-changed', 'an argv that changed after its builder returned it - ' + sprintf('%J', argv));

	if (type(ms) != 'int' || ms < 1)
		return refuse('bad-timeout', sprintf('%J', ms) + ' is not a timeout - a timeout is a positive int of milliseconds, 0 disables it, and every call carries one');

	let dir = mkdtemp('cap');

	// NOT a refusal: the argv and the timeout were both accepted, and what
	// failed is `/tmp`. Tested by type rather than against null because
	// `api/fs.mkdtemp` may itself answer a refusal, and an object concatenated
	// into a path below would build a redirect target out of `[object]`.
	if (type(dir) != 'string')
		return unanswered('no temporary directory to capture into');

	let sh = redirect(argv, dir);
	let code = null;
	let raised = false;

	try {
		code = (runner !== null) ? runner.capture(sh, ms) : system(sh, ms);
	}
	catch (e) {
		raised = true;

		err('shell.capture: the call did not complete: ' + e);
	}

	let out = readText(dir + '/out', (type(maxBytes) == 'int' && maxBytes > 0) ? maxBytes : MAX_BYTES);

	rmdirTree(dir, null);

	if (type(code) != 'int') {
		// The raise has already been said; anything else here is a runner
		// answering something that is not a status, which `system()` never
		// does (`lib.c:4053-4058`) and which nothing else would report.
		if (raised)
			return null;

		return unanswered('the shell answered ' + sprintf('%J', code) + ', which is not a status');
	}

	// THE OUTPUT IS NOT MANUFACTURED. An empty file reads back as `''`, so a
	// command that printed nothing still lands in the pair above; a null from
	// `readText` means the file is not there or will not read, and answering
	// `out: ''` for it told the caller the command printed nothing. There is
	// no half-answer to give - `{code}` without `out` is not this function's
	// shape - so the whole call is "the shell did not answer", said out loud.
	if (type(out) != 'string')
		return unanswered(name + ' answered ' + code +
			' and the output file it redirected into could not be read back');

	return { code: code, out: out };
};
