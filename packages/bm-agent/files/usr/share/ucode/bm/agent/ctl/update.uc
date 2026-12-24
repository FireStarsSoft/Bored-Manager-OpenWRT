// Taking a signed release, and going back to the one before it. §5.2's
// `update_check`/`update_apply`/`update_rollback`/`update_status`, ported from
// `bm/update.uc` (2.5.0, 521 lines): `check()`, `apply(options)`, `last()`,
// `rollback(options)`, plus `status()` and `resume(options)`, which did not
// exist before this task.
//
// Never on a timer, never at boot, never in the background - `update.uc:1-6`'s
// rule, carried unchanged: every function here runs because a person pressed
// something. What changed is everything downstream of that press.
//
// EVERY `bm/update.uc:NN` BELOW NAMES A LINE OF THE 2.5.0 BODY, NOT OF WHAT IS
// AT THAT PATH NOW. `bm/update.uc` became a SHIM in this same task - a few
// dozen lines of re-export - so those line numbers resolve to nothing, or
// worse, to a line of the shim that says something else entirely. They are
// kept because a reader comparing this port against the release it came from
// needs to know WHERE in that file each decision sat, and `git show` is where
// the file itself is.
//
// ---------------------------------------------------------- WHAT [N3] IS FOR
//
// `apk add` on THIS release can restart THIS daemon while apk is still
// running (§7 of the plan: the 2.5.0 -> 2.6.0 hop is not restart-free, because
// procd compares tracked-file lists and 2.5.0's daemon tracked one file where
// 2.6.0's init script tracks none - `instance_config_changed` answers true and
// procd restarts the instance ONCE, from inside `apk add`, before that same
// `apk add` returns). The process that called `apply()` is not the process
// that returns from it: the ubus reply this call was building is simply
// gone, and the only way anyone learns what happened is a durable record a
// DIFFERENT process can read and finish.
//
// So the record - `update.json{state:'installing', from, to, packages, job}`
// - is written, and the archives it names are copied into
// `/etc/bm/packages/staged`, BEFORE `apk add` runs, never after. `update.uc`
// stashed only once `apk add` had already succeeded (`:394-403`); moving that
// earlier is the one structural change every other decision in this file
// follows from. `resume()` is what a new process calls to pick the record
// back up: it waits for the apk it did not start to finish, then runs the
// same post-install steps `apply()` would have run itself. Both go through
// `finishInstall()` below, which is written to be safe to run twice - the
// property the design calls "each post step idempotent and completable by
// the next daemon".
//
// A FAILED APK STEP DELETES `staged` AND TOUCHES NEITHER `current` NOR
// `previous`. `previous` is what `rollback()` reinstalls without
// re-verifying anything (`update.uc:489-497`, unchanged reasoning); if this
// file rotated `current` into `previous` before `apk add` had even run, a
// later rollback would reinstall a release that never actually ran on this
// router. `bm.agent.ctl.stash.keep()` - the one function that performs that
// rotation - is therefore called only from `finishInstall()`, strictly after
// the version read-back, never from the apk-failure path.
//
// ---------------------------------------------------------------------------
// D175: THE STEP WALK IS A CONTINUATION, AND `live` IS WHAT `status()` READS
// WHILE ONE IS GOING
//
// "một danh sách bước, hai trình chạy bước" - one step list, two step
// bodies - was T38's shape: `check()`, `apply()`, `rollback()` and `resume()`
// all took `options.runner`, a SYNCHRONOUS `run(step) -> {ok, out, code}`
// called from inside plain, blocking control flow. That cannot survive T43's
// real runner: a step handed to `bm.api.loop.task` answers on a LATER turn of
// the daemon's own event loop, through `onOutput`, never as the return value
// of the call that started it. So every place this file used to call
// `fetch()`, `verify()` or `apk add` and keep going now hands a `{kind, ...}`
// descriptor to `runStep()` below and keeps going FROM A CALLBACK - the walk
// is a chain of continuations, not a sequence of statements, even though it
// reads left to right the same way one would.
//
// The seam is `options.exec(fn, done)`: run `fn()` - exactly one external
// call, the same one the old synchronous body would have made - somewhere,
// and call `done(result)` once, now or later. Absent or null, the default is
// INLINE: `done(fn())`, before the exported function returns - so every
// caller who never heard of `options.exec`, which today is everyone, sees
// nothing change. `options.runner` - the seam every probe in this tree
// already uses - still WINS when given, called inline, exactly as before;
// `runExternal()` below (the default step body, "the whole of what may run
// inside a forked child", see further down) is what reaches `options.exec`
// when neither is supplied. `bm/agent/ctl/install.uc` opens the identical
// seam, with the identical fencing, for the identical reason - read its
// header for the shape once and both files read the same way.
//
// `live` IS THE OTHER HALF, AND IT IS `apply()`/`rollback()`/`resume()`'S TO
// MANAGE, NOT `check()`'S. A module-level `{state, step}` - `null` when
// nothing in this process is installing - updated to the current
// `bm.agent.model.update_job.STEP_*` name as the walk passes each stage and
// cleared on every single exit, success or failure, so `status()` (O85) can
// answer "which step is this job on RIGHT NOW" for a caller holding no job
// table of its own (`bmctl`, mid-call). `check()` touches it only through
// `noteLive()`'s own guard - it updates `live.step` when one is already set
// (because `apply()` is running check's own fetch-and-verify as part of ITS
// walk) and does NOTHING when `live` is null (a standalone `update_check`
// call is not a job and never becomes one by being watched). `apply()` and
// `rollback()` also REFUSE a second call while `live !== null` - the one
// guard `jobPending()` cannot give, because the durable record is not written
// until `STEP_STAGE`, and a concurrent second call arriving during `fetch` or
// `download` would race straight past a check that only looks at disk.
//
// ------------------------------------------------------- THE INJECTED RUNNER
//
// The default step body - `syncRunner` below - runs the call in THIS process,
// which is correct for `bmctl`: a CLI holds no uloop for a five-minute
// `apk add` to starve. A daemon supplies a REAL `options.exec`, built around
// `bm.api.loop.task`, so the blocking call runs in a forked child and this
// process's own event loop keeps answering other bus calls while it waits -
// that executor is T43's to write, not this file's; what this file guarantees
// is the seam it plugs into and that every existing caller is unaffected by
// its absence.
//
// `step`, HERE, IS NOT `bm.agent.model.update_job.STEPS`. That list names the
// job's own progress stages for `status()` to report; this file's `step` is a
// private, one-external-call descriptor - `{kind:'download',...}`,
// `{kind:'verify',...}`, `{kind:'addFiles',...}`, `{kind:'bmctl',...}` - and
// the two words colliding is unfortunate but is the contract's own spelling
// ("the runner interface is `run(step) -> {ok, out, code}`"), not an
// invention made here.
//
// `runExternal()` BELOW IS THE WHOLE OF WHAT MAY RUN INSIDE A FORKED CHILD.
// It calls exactly one of `bm.api.fetch.download`, `bm.api.usign.verify`,
// `bm.api.apk.addFiles` or `bm.api.shell.capture` and returns what it learned
// - no bus call, no state write, no decision about whether or what to log.
// Every `err()`/`notice()` line in this file that reacts to a runner's answer
// is written in the PARENT's own control flow, after the runner returns, so a
// probe stubbing `bm.api.ubus` can assert that nothing reaches it from inside
// whatever the runner does with `runExternal`.
//
// -------------------------------------------------------- WHAT DID NOT COME
//
// `bmctl migrate` runs through the runner too, over
// `bm.api.shell_argv.bmctl(['migrate'])` - still a genuinely new process
// (`bm.api.shell.capture` forks and execs, same as the `system()` this
// replaces), which is the property `update.uc:405-409`'s comment is about:
// apk has just replaced every file this process compiled its modules from, so
// the migration has to be run by something that starts afresh.
//
// `bm.agent.ctl.migrate` (T38's sibling controller, `bm/agent/ctl/migrate.uc`)
// is NOT imported here and NOT how migration happens from this file: this
// file shells out to the INSTALLED `bmctl migrate`, exactly as 2.5.0 did,
// because the whole reason it is a subprocess is that this process is still
// running the OLD code.
//
// Schema 2 selection reads `apk --print-arch` through bm.api.apk. An unknown
// architecture takes only portable entries; it never downloads every binary.
// Optional native is updated only when already installed, unless the release
// has admitted that architecture for default installation.
//
// Functions below are ordered so nothing calls forward to a name the dialect
// has not defined yet - this build's own rule, "no hoisting worth relying
// on" - rather than in the order a reader would naturally ask for them; the
// six exports are grouped in the order the contract lists them, each after
// the private helpers its own walk depends on.
//
// CEILING OVERRUN, ONE GROUP: check, apply, rollback, resume and the step seam they all share are one continuation-based state machine over one durable record, and O86's own recommendation - reuse update.json, no new file, one state machine for two directions - is exactly the reason apply's and rollback's guards, live-tracking and finishing halves have to stay next to each other where a reader can see both walk the identical seam, so splitting this file along any line would split the very thing that recommendation exists to keep singular.

import { RELEASE, compare } from 'bm.version';
import { isRefusal, reasonOf, isOk } from 'bm.lib.errors';
import { err, notice } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

import { arm as guardArm, status as guardStatus } from 'bm.agent.ctl.guard';
import { keep as stashKeep } from 'bm.agent.ctl.stash';

import {
	blockers as manifestBlockers,
	files as selectFiles,
	highestSchema,
	parse as parseManifestText,
	rollbackRemovals,
	SAFE_FILE
} from 'bm.agent.model.manifest';

import {
	failed as jobFailed,
	finished as jobFinished,
	jobId,
	pending as jobPending,
	readRecord,
	starting as jobStarting,
	statusOf as jobStatusOf,
	STATE_INSTALLING,
	STEP_APK,
	STEP_BLOCKERS,
	STEP_DOWNLOAD,
	STEP_FETCH,
	STEP_GUARD,
	STEP_MIGRATE,
	STEP_PROMOTE,
	STEP_SHA256,
	STEP_STAGE,
	STEP_VERIFY,
	STEP_VERSION
} from 'bm.agent.model.update_job';

import { KEYS_DIR, keys as trustedKeys, stashDirs } from 'bm.api.bm_tree';
import { copy, exists, listDir, mkdirp, mkdtemp, readText, rmdirTree, unlink } from 'bm.api.fs';
import { caBundlePresent, download as fetchDownload, sha256File } from 'bm.api.fetch';
import { verify as usignVerify } from 'bm.api.usign';
import { addFiles as apkAddFiles, architecture as apkArchitecture } from 'bm.api.apk';
import { processRunning } from 'bm.api.proc';
import { capture as shellCapture } from 'bm.api.shell';
import { bmctl as bmctlArgv } from 'bm.api.shell_argv';
import { get as uciGet } from 'bm.api.uci';
import { read as stateRead, write as stateWrite } from 'bm.api.state';

/** The `bm.api.state` name the durable job record is kept under. */
export const RECORD = 'update';

// `update.uc:90`. Generous on purpose: this is one file over whatever uplink
// a router has, and a download that gives up at thirty seconds on a slow
// ADSL line is a failure invented by the timeout.
const FETCH_TIMEOUT_MS = 120000;

// `update.uc:91`. Five minutes for `apk add`, and the same ceiling this file
// gives `bmctl migrate`: both replace or read back what apk just installed,
// and neither has a smaller router-tested number to use instead.
const INSTALL_TIMEOUT_MS = 300000;

// `bmctl version --json` is a local read with no network in it; ten seconds
// is a ceiling on a wedged binary, not a budget.
const VERSION_TIMEOUT_MS = 10000;

// `resume()`'s wait for an apk this process did not start: re-checked every
// two seconds, bounded at ten minutes (§5.2, `runtime/daemon.uc`'s own
// paragraph).
const RESUME_POLL_MS = 2000;
const RESUME_BOUND_MS = 600000;

// `bm/agent/ctl/stash.uc`'s own `STORE_MODE`, kept at the same number for the
// same reason: it is the mode `update.uc:105`'s `ensureDir` made these
// directories with.
const STORE_MODE = 0o700;

// `bm/api/usign.uc:46`'s own constant, read here only to give a caller the
// specific sentence `usign.verify()`'s uniform `null` can no longer carry -
// see `verifyManifest()`.
const USIGN_BIN = '/usr/bin/usign';

/** Where the WORK dir for this process's fetches lives, resolved once and
 * remembered - `update.uc:61-80`'s reasoning, ported: a check followed by an
 * apply has to stage into the same directory, and `fs.mkdtemp` fails rather
 * than reuses, so there is no window in which the path exists and is not
 * ours. */
let WORK = null;

function workDir() {
	if (WORK)
		return WORK;

	let made = mkdtemp('update');

	WORK = (type(made) == 'string') ? made : null;

	return WORK;
}

/** `update.uc:415-424`'s cleanup - the archives are in tmpfs and have already
 * been staged; this just stops holding the RAM. `rmdirTree` matches
 * `/tmp/bm-update.*` against its own fence, so this is the one caller that
 * may remove it. */
function forgetWorkDir() {
	if (WORK) {
		rmdirTree(WORK);
		WORK = null;
	}
}

/** `cursor().get('bm_agent','main','update_url')` -> `bm.api.uci.get`,
 * `update.uc:119-127`'s try/catch no longer needed: `bm.api.uci` does not
 * raise across this boundary. */
function configuredUrl() {
	let url = uciGet('bm_agent', 'main', 'update_url');

	return (type(url) == 'string') ? trim(url) : '';
}

/** `https://host/a/b/bm-packages.json` -> `https://host/a/b/`. `update.uc:
 * 129-137`, unchanged: pure string arithmetic, nothing to port. */
function baseOf(url) {
	let cut = 0;

	for (let i = 0; i < length(url); i++) {
		if (substr(url, i, 1) == '/')
			cut = i;
	}

	return substr(url, 0, cut + 1);
}

/** The one job `apply()`/`rollback()`/`resume()` are walking through in THIS
 * process, or `null` - the file header's `live`. Never read or written by
 * `check()` directly; see `noteLive()`. */
let live = null;

/** `live.step = step`, but only when a walk actually owns `live` right now.
 * A standalone `check()` - called with no `apply()` wrapping it, the ordinary
 * `update_check` road - never sets `live` in the first place, so this is a
 * no-op for it; called from INSIDE `apply()`'s own continuation it updates
 * the same object `apply()` set at the top of its walk, which is how
 * `check()`'s own fetch-and-verify stages (`STEP_FETCH`, `STEP_VERIFY`)
 * become visible to `status()` without `check()` needing to know whose walk
 * it is running as a part of. */
function noteLive(step) {
	if (live)
		live.step = step;
}

/**
 * The `finish(answer)` / return-value pattern every walk below ends with:
 * settle exactly once, call `options.done` if one was given, and hand back
 * `{land, landEarly, result}` - `result()` is the answer when the walk
 * finished inline and `null` when a step is still pending elsewhere.
 *
 * TWO SETTLERS, NOT ONE, AND THE DIFFERENCE IS WHETHER THIS CALL EVER OWNED
 * `live`. `land(answer)` clears the module-level `live` (header) when
 * `clearsLive` says this KIND of function owns it - `apply()`/`rollback()`/
 * `resume()` pass true, `check()` passes false. `landEarly(answer)` NEVER
 * touches `live`, and it is the one every "a walk of this kind is already
 * running" guard must use: those guards fire BEFORE this call's own
 * `live = {...}` assignment, so the walk they are refusing is never the one
 * `live` currently describes. A `land()` there would clear the OTHER,
 * genuinely in-progress call's `live` as this refused call settles - found
 * exactly that way, by a probe holding a deferred job open with `options.exec`
 * and calling `apply()` a second time mid-job: the second call's own refusal
 * silently ended the first call's live status, and `update_status` started
 * answering `step: null` for a job that was still running.
 */
function finisher(label, doneCb, clearsLive) {
	let settled = false;
	let answer = null;

	function settle(value, clear) {
		if (clear)
			live = null;

		if (settled) {
			err(label + ': the walk finished twice; the second answer was dropped');

			return;
		}

		settled = true;
		answer = value;

		if (doneCb) {
			try {
				doneCb(value);
			}
			catch (e) {
				err(label + ': options.done raised and was contained here: ' + e);
			}
		}
	}

	return {
		land: function(value) {
			settle(value, clearsLive);
		},
		landEarly: function(value) {
			settle(value, false);
		},
		result: function() {
			return settled ? answer : null;
		}
	};
}

/**
 * The one function that may run inside a forked child (header). Exactly one
 * external call per `step.kind`, normalised to `{ok, out, code}` so a caller
 * never has to know which of the four actually ran.
 */
function runExternal(step) {
	if (type(step) != 'object')
		return { ok: false, out: null, code: null };

	if (step.kind == 'download') {
		let raw = fetchDownload(step.url, step.dest, step.timeoutMs);

		if (isRefusal(raw) || raw === null)
			return { ok: false, out: raw, code: null };

		return { ok: raw.ok === true, out: raw, code: null };
	}

	if (step.kind == 'verify') {
		let raw = usignVerify(step.file, step.sig, step.key);

		return { ok: raw === true, out: raw, code: null };
	}

	if (step.kind == 'addFiles') {
		let raw = apkAddFiles(step.paths, { timeoutMs: step.timeoutMs, remove: step.remove });

		if (isRefusal(raw) || type(raw) != 'object')
			return { ok: false, out: raw, code: null };

		return { ok: raw.code === 0, out: raw, code: raw.code };
	}

	if (step.kind == 'bmctl') {
		let argv = bmctlArgv(step.args);

		if (type(argv) != 'array')
			return { ok: false, out: argv, code: null };

		let raw = shellCapture(argv, step.timeoutMs, null);

		if (isRefusal(raw) || type(raw) != 'object')
			return { ok: false, out: raw, code: null };

		return { ok: raw.code === 0, out: raw.out, code: raw.code };
	}

	return { ok: false, out: null, code: null };
}

/** The default step body: `runExternal` called in THIS process. The only one
 * a CLI may use - `bmctl` holds no uloop for a blocking call to starve. */
function syncRunner(step) {
	return runExternal(step);
}

/**
 * `fn(step)`, fenced: catches a raise and refuses an answer that is not an
 * object shaped like `{ok, out, code}`. Both roads `runStep()` below can take
 * - an injected `options.runner` called inline, or `syncRunner` called
 * through `options.exec` - go through this one wrapper, because a stranger's
 * function is a stranger's function whichever seam handed it to this file,
 * and every caller below reads `.ok` off what comes back, where reaching
 * into a null raises in this dialect.
 */
function fencedCall(fn, step) {
	let env;

	try {
		env = fn(step);
	}
	catch (e) {
		err('update: the step runner raised and was contained here: ' + e);

		return { ok: false, out: 'the step runner raised: ' + e, code: null };
	}

	if (type(env) != 'object')
		return { ok: false, out: 'the step runner answered ' + type(env) + ', not a {ok, out, code}', code: null };

	return { ok: env.ok === true, out: env.out, code: env.code };
}

/**
 * One step, dispatched by what `options` carries - `cb(envelope)` fires
 * exactly once, now or later (D175, the file header).
 *
 * `options.runner` WINS WHEN GIVEN, called inline: the seam every probe in
 * this tree already uses, and every existing test's answer is unchanged by
 * anything below. With no runner, the step body is `syncRunner`, handed to
 * `options.exec` as a zero-argument thunk when one is configured, or called
 * inline (`cb(fn())`) when it is not - the default that keeps every caller
 * who never heard of `options.exec` on the road it was always on.
 *
 * AN EXECUTOR THAT RAISES, OR REFUSES TO START (answers a falsy value and
 * never calls `done`), IS FENCED THE SAME WAY A RUNNER THAT RAISES ALWAYS
 * WAS. `done` called a second time is ignored and logged - a caller across
 * the seam is not one this file can stop from misbehaving, only one it can
 * stop from corrupting the walk on the way through.
 */
function runStep(step, options, cb, complete) {
	let opts = (type(options) == 'object') ? options : {};
	let runner = (type(opts.runner) == 'function') ? opts.runner : syncRunner;

	let fn = function() {
		let result = fencedCall(runner, step);
		// A rollback may replace the parent with a release that has no
		// resume support. Its durable completion must travel with the APK
		// worker, before it tries to send anything back to that parent.
		return (type(complete) == 'function') ? fencedCall(complete, result) : result;
	};

	if (type(opts.runner) == 'function' || type(opts.exec) != 'function') {
		cb(fn());

		return;
	}

	let settled = false;

	function settle(env) {
		if (settled) {
			err('update: the injected executor answered a step twice; the second answer was dropped');

			return;
		}

		settled = true;
		cb(env);
	}

	let started;

	try {
		started = opts.exec(fn, function(result) {
			settle((type(result) == 'object')
				? { ok: result.ok === true, out: result.out, code: result.code }
				: { ok: false, out: 'the executor answered ' + type(result) + ', not a {ok, out, code}', code: null });
		});
	}
	catch (e) {
		err('update: the injected executor raised and was contained here: ' + e);
		settle({ ok: false, out: 'the executor raised: ' + e, code: null });

		return;
	}

	if (!settled && !started)
		settle({ ok: false, out: 'the executor declined to run the step', code: null });
}

/** Whether this router can even verify an HTTPS certificate - `update.uc:
 * 163-165`'s test, kept as the same "named separately" hint. */
function fetchHint() {
	return caBundlePresent() ? null : 'ca-bundle is not installed, so this router cannot verify an HTTPS certificate';
}

/**
 * A sentence for a failed download - recovering `update.uc:160`'s wording for
 * the common case, because `bm.api.fetch.download`'s `fetch-failed` refusal
 * carries `tool`/`code` and no ready-made sentence (its other three slugs
 * already carry one in `.detail`, and that is used unchanged where it
 * exists).
 */
function fetchSentence(raw, url) {
	if (isRefusal(raw)) {
		if (type(raw.detail) == 'string')
			return raw.detail;

		if (raw.reason == 'fetch-failed')
			return sprintf('%s exited %s fetching %s', raw.tool, sprintf('%J', raw.code), url);

		return length(reasonOf(raw)) ? reasonOf(raw) : sprintf('nothing was learned fetching %s', url);
	}

	return sprintf('nothing was learned fetching %s', url);
}

/** One file off the network, through `runStep()`. `cb({ok, reason, hint})`. */
function fetchStep(options, url, dest, ms, cb) {
	runStep({ kind: 'download', url: url, dest: dest, timeoutMs: ms }, options, function(env) {
		if (env.ok) {
			cb({ ok: true, reason: null, hint: null });

			return;
		}

		cb({ ok: false, reason: fetchSentence(env.out, url), hint: fetchHint() });
	});
}

/**
 * The key-rollover loop `bm.api.usign.verify` no longer runs itself
 * (`api/usign.uc:18-23`'s header: "policy is not the api layer's, so the loop
 * moves to the caller"). `cb({ok, key, reason})`.
 */
function verifyManifest(options, file, sig, cb) {
	if (!exists(USIGN_BIN)) {
		cb({
			ok: false,
			reason: 'usign is not installed on this router, so a signed release cannot be checked - install it, or install the packages from the app instead'
		});

		return;
	}

	let installed = trustedKeys();

	if (installed === null) {
		cb({
			ok: false,
			reason: 'this router could not read its own list of trusted keys, so nothing fetched over the network can be trusted here'
		});

		return;
	}

	if (!length(installed)) {
		cb({
			ok: false,
			reason: 'no release key is installed in ' + KEYS_DIR + ', so nothing fetched over the network can be trusted here - install the packages from the app instead'
		});

		return;
	}

	let i = 0;

	function tryNext() {
		if (i >= length(installed)) {
			cb({
				ok: false,
				reason: 'the release manifest is not signed by a key this router trusts - it was not published by this project, or it was altered on the way here'
			});

			return;
		}

		let key = installed[i];

		i++;

		runStep({ kind: 'verify', file: file, sig: sig, key: key }, options, function(env) {
			if (env.ok) {
				cb({ ok: true, key: key });

				return;
			}

			tryNext();
		});
	}

	tryNext();
}

/**
 * Fetch and verify the manifest. Changes nothing on the router.
 * `update.uc:205-266`, ported onto the new doors and the injected step seam.
 *
 * Returns `{ok, current, latest, newer, comparable, minAgentVersion,
 * configSchema, packages, notes, key, url, caBundle, manifestPath, reason}` -
 * every key `update.uc:243-265` answered, and every refusal a SENTENCE, not a
 * slug: `bmctl` and LuCI read `.reason` straight into what a person sees.
 * `options.done(answer)` fires exactly once with this same object; the return
 * value is that answer when the walk finished inline (no `options.exec`, or
 * `options.runner` given - every caller before T42), `null` when it did not.
 */
export function check(options) {
	let opts = (type(options) == 'object') ? options : {};
	let fin = finisher('update.check', (type(opts.done) == 'function') ? opts.done : null, false);
	let finish = fin.land;

	let url = configuredUrl();

	if (!length(url)) {
		finish({ ok: false, current: RELEASE, reason: 'no update_url is set in /etc/config/bm_agent' });

		return fin.result();
	}

	let work = workDir();

	if (type(work) != 'string') {
		finish({ ok: false, current: RELEASE, reason: 'cannot make a working directory under /tmp' });

		return fin.result();
	}

	let manifestPath = work + '/bm-packages.json';
	let sigPath = manifestPath + '.sig';

	noteLive(STEP_FETCH);

	fetchStep(opts, url, manifestPath, FETCH_TIMEOUT_MS, function(got) {
		if (!got.ok) {
			finish({ ok: false, current: RELEASE, reason: got.reason, hint: got.hint });

			return;
		}

		// The signature is fetched from beside the manifest, so a mirror serving
		// one serves both or neither - `update.uc:221-222`, unchanged.
		fetchStep(opts, url + '.sig', sigPath, FETCH_TIMEOUT_MS, function(sig) {
			if (!sig.ok) {
				finish({
					ok: false,
					current: RELEASE,
					reason: 'the manifest has no signature beside it, so nothing here can be trusted: ' + sig.reason
				});

				return;
			}

			noteLive(STEP_VERIFY);

			verifyManifest(opts, manifestPath, sigPath, function(verified) {
				if (!verified.ok) {
					finish({ ok: false, current: RELEASE, reason: verified.reason });

					return;
				}

				// The read is this file's; the shape rule is the model's
				// (`bm.agent.model.manifest.parse`), which is the split the whole
				// refactor is about - `bm/agent/model/manifest.uc:15-19`. `readText`
				// answers `null` for a file that did not land, and `parse()`'s own
				// first refusal ("the manifest could not be read") is written for
				// exactly that argument.
				let parsed = parseManifestText(readText(manifestPath, null));

				if (!parsed.ok) {
					finish({ ok: false, current: RELEASE, reason: parsed.reason });

					return;
				}

				let manifest = parsed.manifest;
				let ordering = compare(manifest.release, RELEASE);

				finish({
					ok: true,
					current: RELEASE,
					latest: manifest.release,
					// Null when either side would not parse - a caller has to be able
					// to tell "older" from "no idea", and refuse on the second.
					newer: ordering === null ? null : (ordering === 1),
					comparable: ordering !== null,
					minAgentVersion: type(manifest.minAgentVersion) == 'string' ? manifest.minAgentVersion : null,
					configSchema: highestSchema(manifest.packages),
					packages: manifest.packages,
					notes: type(manifest.notes) == 'string' ? manifest.notes : '',
					key: verified.key,
					url: url,
					caBundle: caBundlePresent(),
					manifestPath: manifestPath
				});
			});
		});
	});

	return fin.result();
};

/**
 * What the last update did, for a surface to show. Null if none has run.
 * `update.uc:464-467`, ported onto `bm.api.state` and
 * `bm.agent.model.update_job.readRecord`, which is the shape validation this
 * file no longer does by hand.
 */
export function last() {
	return readRecord(stateRead(RECORD));
};

/**
 * §5.2's `update_status`: the persisted record, plus `{state, step}` from a
 * job running right now, when one is.
 *
 * `given` WINS WHEN IT IS AN OBJECT - a caller passing its own job-table
 * belief through, `runtime/daemon.uc` (T43)'s eventual shape and every
 * existing probe's `updateStatus({state:..., step:...})` call alike. With
 * anything else `status()` reads THIS PROCESS'S OWN `live` (D175, the file
 * header) instead, which is the fact `bmctl` - holding no job table of its
 * own - actually wants: whichever of `apply()`/`rollback()`/`resume()` is
 * mid-walk in this same process, or `null` when none is.
 *
 * THIS USED TO PASS `processRunning('apk')` AS `live`, and that was a defect
 * caught at the T38 verify rather than by a probe. `statusOf` wants
 * `{state, step}`; `processRunning` answers `true`, `false`, a REFUSAL or
 * `null`. Two of those four are not objects, so `statusOf` ignored them; the
 * refusal IS an object, so it went in as a live job whose `state` and `step`
 * were then read off a `{ok:false, reason}`. Nothing crashed and nothing was
 * ever right: `step` was `null` on every road, which is exactly what the
 * docstring promised it was not.
 *
 * `apkRunning` KEEPS THE FACT, in the key it belongs in and with the three
 * answers `bm.api.proc.processRunning` actually has. `null` covers both "the
 * walk did not finish" and "this layer refused the name" - a caller does
 * nothing different for the two, and `resume()` is the code that treats
 * either as a reason to keep waiting.
 */
export function status(given) {
	let liveArg = (type(given) == 'object') ? given : live;
	let out = jobStatusOf(readRecord(stateRead(RECORD)), liveArg);
	let running = processRunning('apk');

	out.apkRunning = (running === true) ? true : ((running === false) ? false : null);

	return out;
};

/**
 * A version string parsed out of `bmctl version --json`'s captured stdout, or
 * null - `update.uc:276-291 installedRelease()`, ported off `popen` and onto
 * the runner. The `try` is load-bearing: `json()` raises on text that is not
 * JSON, and a captured line of noise must read as "could not be read" rather
 * than take this process down.
 */
function parseVersionJson(env) {
	if (!env.ok || type(env.out) != 'string')
		return null;

	try {
		let value = json(env.out);

		return (type(value) == 'object' && type(value.release) == 'string') ? value.release : null;
	}
	catch (e) {
		return null;
	}
}

/**
 * Every post-apk step, run once by `apply()` on the road that never
 * restarts and once by `resume()` on the road that just did. Both callers
 * hand this the durable record; this reads nothing else off disk that a
 * SECOND call to itself would find already moved on. `cb(result)` fires
 * exactly once, when both bmctl calls and the promotion have run - inline
 * unless `options.exec` defers one of the two `runStep()` calls inside it.
 *
 * `finishInstall` MUST BE SAFE TO CALL TWICE. `bm.agent.ctl.stash.keep()`
 * rotates `current` into `previous` unconditionally, so calling it again
 * after it already succeeded would demote the release just installed into
 * `previous` and try to copy an already-emptied `staged` back over
 * `current`. The guard against that is `staged` itself: this only calls
 * `keep()` when `staged` still holds files, and a `staged` this function
 * already emptied on an earlier pass is read as "already promoted" rather
 * than re-driven.
 */
function finishInstall(entry, options, cb) {
	let dirs = stashDirs();

	noteLive(STEP_MIGRATE);

	// A new process on purpose - `update.uc:405-409`'s reasoning, unchanged:
	// apk has just replaced every file under `bm/`, so the migration has to
	// be run by something that starts after the install rather than by the
	// code this process compiled from the files apk just removed.
	runStep({ kind: 'bmctl', args: [ 'migrate' ], timeoutMs: INSTALL_TIMEOUT_MS }, options, function(migrateEnv) {
		let migrated = migrateEnv.ok;

		if (!migrated)
			err('the packages installed but the migration did not finish - run `bmctl schema` to see why');

		noteLive(STEP_VERSION);

		// Read off the router rather than assumed - `update.uc:434-437`'s
		// reasoning: an `apk add` that returned zero having installed something
		// useless is rare, and reporting a version nobody checked is exactly how
		// it would go unnoticed.
		runStep({ kind: 'bmctl', args: [ 'version', '--json' ], timeoutMs: VERSION_TIMEOUT_MS }, options, function(verEnv) {
			let running = parseVersionJson(verEnv);

			if (running !== null && running != entry.to)
				err(sprintf('apk reported success but this router still answers %s, not %s', running, entry.to));

			noteLive(STEP_PROMOTE);

			let stagedNames = listDir(dirs.staged, null);
			let pending = [];

			if (type(stagedNames) == 'array') {
				for (let name in stagedNames) {
					if (match(name, SAFE_FILE))
						push(pending, { name: name, path: dirs.staged + '/' + name });
				}
			}

			// PROMOTION HAPPENS ONLY ONCE, per the header. An empty `pending` here
			// means an earlier pass already rotated `current` and cleared `staged`;
			// there is nothing left to promote and nothing new to read from O84.
			let promoted = length(pending) ? stashKeep(pending) : null;

			// O84: `bm/update.uc:403` called `stash(downloaded)` and threw its
			// answer away. This does not. A refusal here does NOT mean the packages
			// failed to install - `bm/agent/ctl/stash.uc`'s header is the whole
			// argument - it means the record `bmctl rollback` reads may be stale,
			// and that fact is put on the wire (`stash` below) rather than only
			// logged and dropped, so a caller can say the true sentence instead of a
			// confident wrong one.
			if (promoted !== null) {
				if (isOk(promoted))
					rmdirTree(dirs.staged);
				else
					err('update.apply: the packages installed, but the rollback record could not be written: ' + reasonOf(promoted));
			}

			let doneRecord = jobFinished(entry, {
				migrated: migrated,
				running: running,
				verified: running === null ? null : (running == entry.to)
			});

			// THE CLOSING WRITE IS READ (T38 verify, found by the probe agent). It
			// was in statement position, and the failure it hides is the worst-shaped
			// one in this file: the packages are installed, migrated and promoted,
			// and the record on disk still says `installing`. `pending()` is true for
			// that record for ever, so `runtime/daemon.uc` (T43) waits up to ten
			// minutes for an `apk` that will never appear - at EVERY boot, not once.
			//
			// `ok` STAYS TRUE, because the update did happen; what did not happen is
			// the note saying so. `recorded` is the key that says which, so a caller
			// renders "installed, but the record of it did not save" instead of
			// either lie. It self-heals: `finishInstall()` is idempotent and the next
			// `resume()` re-runs it, skipping the promotion it can see is done and
			// trying this write again.
			let recorded = (stateWrite(RECORD, doneRecord) === true);

			if (!recorded) {
				err('update: ' + entry.from + ' -> ' + entry.to +
					' is installed and promoted, but /etc/bm/state/update.json still says installing;' +
					' the next start will wait for apk and finish it again, and will keep doing so until that write lands');
			}

			notice(sprintf('updated %s -> %s', entry.from, entry.to));

			cb({
				ok: true,
				from: entry.from,
				to: entry.to,
				verified: running === null ? null : (running == entry.to),
				running: running,
				packages: entry.packages,
				migrated: migrated,
				stash: promoted,
				recorded: recorded
			});
		});
	});
}

/**
 * The post-apk half of a rollback (O86): read the version back and close the
 * durable record `rollback()` wrote before its own `addFiles` step. Same
 * seam, same idempotence, same "the closing write is read" discipline as
 * `finishInstall()` above - and deliberately does LESS than it: NO migration
 * (`bmctl migrate`) - going back to an older build cannot move the data
 * forward, and there is no `down` step by design (`update.uc:514-517`'s
 * reasoning, carried into O86 unchanged) - and NO promotion of `staged`,
 * because `rollback()` never copies anything there: it reinstalls `previous`
 * in place, and the rotation `finishInstall()`'s own `stashKeep()` performs
 * is `apply()`'s to run, never this walk's to repeat.
 *
 * SAFE TO CALL TWICE, for the reason `finishInstall()` is: the record it
 * writes is idempotent, and a SECOND `resume()` finding an already-`done`
 * record never reaches this function at all - `pending()` is false for it
 * before `resume()` ever calls in.
 *
 * `verified` HAS NO TARGET VERSION STRING TO COMPARE AGAINST, unlike
 * `finishInstall()`'s. `entry.to` is the literal label `'previous'`
 * (`rollback()`'s own header says why: there is no manifest to read a real
 * version string from before `apk add` runs), so the one comparison this
 * function CAN make is against `entry.from` - the release the router was
 * leaving - answering whether the version read-back actually moved away from
 * it. That is a weaker claim than `finishInstall()`'s ("this router now
 * answers exactly the release the manifest promised"), and it is the whole
 * claim a rollback can support without inventing a target it never verified
 * against a signed manifest.
 */
function finishRollback(entry, options, cb) {
	noteLive(STEP_VERSION);

	// Same call `finishInstall()` makes for the same reason (`update.uc:
	// 434-437`): read off the router rather than assumed.
	runStep({ kind: 'bmctl', args: [ 'version', '--json' ], timeoutMs: VERSION_TIMEOUT_MS }, options, function(verEnv) {
		let running = parseVersionJson(verEnv);

		// `entry.from` is the release the rollback is LEAVING - `running ==
		// entry.from` after a supposedly successful apk step is the same "apk
		// reported success but nothing actually changed" finding
		// `finishInstall()` logs for its own direction (`update.uc:434-437`).
		if (running !== null && running == entry.from)
			err(sprintf('apk reported success rolling back to the previous package set, but this router still answers %s', running));

		let doneRecord = jobFinished(entry, {
			migrated: false,
			running: running,
			verified: running === null ? null : (running != entry.from)
		});

		// THE CLOSING WRITE IS READ, for the identical reason `finishInstall()`'s
		// is (above): a record still saying `installing` after the rollback has
		// already happened sends every later boot into the ten-minute wait for
		// an `apk` that will not appear, to finish a rollback that finished
		// already.
		let recorded = (stateWrite(RECORD, doneRecord) === true);

		if (!recorded) {
			err('update.rollback: the previous package set is installed, but /etc/bm/state/update.json still says installing;' +
				' the next start will wait for apk and finish it again, and will keep doing so until that write lands');
		}

		notice(sprintf('rolled back to the previous package set (%s)', join(', ', entry.packages)));

		// THE WIRE ANSWER STAYS AT `apply()`'s PRE-O86 SHAPE PLUS `job` - not
		// `finishInstall()`'s full shape. `running`/`verified` just went into
		// the DISK record and the diagnostic above; §5.2's contract asked for
		// exactly one new key on this reply (the recommendation's own words:
		// "contractRev+1"), and `job` is it. Adding `from`/`to`/`verified`/
		// `running` here too would be answering a bigger question than O86
		// asked, on a contract this task does not own the edit for.
		cb({
			ok: true,
			job: entry.job,
			packages: entry.packages,
			migrated: false,
			recorded: recorded
		});
	});
}

/**
 * Finish a pending record - the callable `runtime/daemon.uc` (T43, not this
 * task) calls once at start.
 *
 * `resume()` never re-runs `apk add`: by the time anything calls this, the
 * apk transaction that restarted this process either already succeeded (the
 * only way this daemon is running fresh code at all) or is still the SAME
 * apk process running underneath the restart, never a new one this file
 * would need to start. So this only waits for that process to be gone and
 * then runs the same post-install steps `apply()`/`rollback()` would have run
 * themselves.
 *
 * O86: WHICH POST-INSTALL STEPS DEPENDS ON `entry.direction`. A record left
 * by `apply()` finishes through `finishInstall()` (migrate, version,
 * promote); one left by `rollback()` finishes through `finishRollback()`
 * (version only) - both read off the SAME record `readRecord()` just handed
 * back, because `direction` is the one field O86 added to tell the two
 * apart, and it was written at the same [N3] boundary the record itself was.
 *
 * THE WAIT ITSELF STAYS BLOCKING, ON PURPOSE (§4.2). `resume()` runs once,
 * before the loop starts (O87, T43's bootstrap) or from a CLI with no loop
 * to keep answering anyone while it waits - there is no second caller to
 * keep in step, so there is nothing for a continuation to buy here. Only the
 * finishing HALF, `finishInstall()`/`finishRollback()`, can defer, because
 * that is the half that reaches `options.exec`.
 *
 * THE WAIT TREATS "I DO NOT KNOW" AS "KEEP WAITING". `processRunning('apk')`
 * answers `true`, `false`, a REFUSAL or `null`, and a refusal is TRUTHY - so
 * only a literal `false` breaks this loop. Racing ahead on anything else
 * risks promoting `staged` (or reinstalling over a still-writing `previous`)
 * while apk might still be writing under `/etc/bm/packages`, which is the
 * one thing every other safeguard in this file is arranged to prevent.
 */
export function resume(options) {
	let opts = (type(options) == 'object') ? options : {};
	let fin = finisher('update.resume', (type(opts.done) == 'function') ? opts.done : null, true);
	let finish = fin.land;

	// THE DEFAULT BLOCKS, AND A DAEMON MUST NOT USE IT. `sleep(ms)` is a
	// `select()` with no fds (`ucode-src/lib.c:4172-4190`) - the same
	// primitive `api/apk_run.uc:136` wraps behind an injectable waiter for
	// the same reason - so ten minutes of it inside a running uloop is a
	// daemon that answers no bus call for ten minutes. It is the right
	// default for the two callers that have no loop: `bmctl`, and
	// `runtime/daemon.uc`'s bootstrap, which runs BEFORE `uloop.run()`. T43
	// owns that bootstrap and passes `opts.sleep` if it ever moves this call
	// after the loop starts; the seam is here so that move is one argument
	// rather than a rewrite. Injected, not attached, because a resume is a
	// one-shot at start and there is no second caller to keep in step.
	let sleeper = (type(opts.sleep) == 'function') ? opts.sleep : sleep;

	let entry = readRecord(stateRead(RECORD));

	// `landEarly`, NOT `finish` - this call never owned `live` (below), so
	// settling "nothing to resume" must not clear an apply()/rollback() that
	// is genuinely mid-walk in this same process (`finisher()`'s own header).
	if (!jobPending(entry)) {
		fin.landEarly({ ok: true, resumed: false });

		return fin.result();
	}

	live = { state: STATE_INSTALLING, step: STEP_APK };

	let waited = 0;

	while (true) {
		let running = processRunning('apk');

		if (running === false)
			break;

		if (waited >= RESUME_BOUND_MS) {
			err('update.resume: apk still could not be confirmed stopped after ' +
				RESUME_BOUND_MS + 'ms of waiting for ' + entry.job +
				' - finishing anyway rather than waiting forever, though a stray apk could still be writing to /etc/bm/packages');

			break;
		}

		sleeper(RESUME_POLL_MS);
		waited += RESUME_POLL_MS;
	}

	// O86: the record itself says which walk finishes it - `entry.direction`
	// is `readRecord()`'s own normalisation (`'update'` for every record that
	// does not say `'rollback'` in so many words, the 2.5.0 five-key shape
	// included), so a router that has never rolled back always takes the
	// first road, unchanged from before this task.
	let finishPending = (entry.direction == 'rollback') ? finishRollback : finishInstall;

	finishPending(entry, opts, function(result) {
		result.resumed = true;
		// `apply()`'s own `arm()` object is gone with the process that built it;
		// this is the current guard state instead, which is what a caller
		// actually wants to know after a restart it did not cause.
		result.guard = guardStatus();

		finish(result);
	});

	return fin.result();
};

/**
 * Take the update.
 *
 * `options.guard` defaults to true; `options.dryRun` stops after the checks;
 * `options.runner`/`options.exec` are the injected step seam (header).
 * `update.uc:329-461`, restructured around [N3]: staging and the durable
 * record now happen BEFORE `apk add`, never after - and, since T42, restructured
 * again around D175: the whole walk is a chain of continuations, so a step
 * `options.exec` defers does not block this call from returning.
 *
 * `options.done(answer)` fires exactly once with the FINISHED answer, on
 * every road including every refusal - the walk never gets far enough to
 * defer before most of them. The return value is that same answer when the
 * walk finished inline (no `options.exec`, or `options.runner` given - every
 * caller before T42), `null` when a step is still pending elsewhere.
 *
 * The finished answer is `{ok, from, to, verified, running, packages,
 * migrated, guard}` on success - every key `update.uc:446-460` answered - or
 * `{ok:false, reason, ...}` with a human sentence in `reason`, as `update.uc`'s
 * own refusals were.
 */
export function apply(options) {
	let opts = (type(options) == 'object') ? options : {};
	let fin = finisher('update.apply', (type(opts.done) == 'function') ? opts.done : null, true);
	let finish = fin.land;

	// A SNAPSHOT ID ON `guard` IS REFUSED, NOT IGNORED. From apiVersion 4 the
	// key is a string, and `bm/agent/view/ubus.uc updateGuard` answers a bool
	// for the four spellings this verb has always taken and hands the id
	// through for anything else. This verb arms a guard of its OWN, named
	// after the release it is installing, and has no road that runs inside
	// somebody else's; answering `ok` while quietly arming a different guard
	// would leave the caller believing it was covered by the one it named.
	if (type(opts.guard) == 'string') {
		finish({ ok: false, reason: 'guard: ' + opts.guard + ' names a snapshot to run inside, and an update cannot - ' +
			'it arms one of its own for the release it installs. Send guard:"arm", guard:"off", or no guard key at all.' });

		return null;
	}

	// D175's OWN GUARD, AND `jobPending()` BELOW CANNOT GIVE IT: the durable
	// record does not exist until `STEP_STAGE`, so a second `apply()` arriving
	// while the first is still fetching or downloading would read `existing`
	// as null and race straight past the check after this one.
	//
	// `landEarly`, NOT `finish` - THIS CALL NEVER OWNED `live`, so settling it
	// must not clear the OTHER, still-running call's `live` out from under it
	// (`finisher()`'s own header names this exact defect).
	if (live !== null) {
		fin.landEarly({ ok: false, reason: 'an update is already running in this process - call update_status, or wait for it to finish' });

		return fin.result();
	}

	// A second `apply()` while one is already installing would write over
	// `staged` mid-flight and lose whatever the first call had already
	// verified - the concurrency `update.uc` never had to consider because
	// nothing before this task made the job durable enough to overlap with
	// itself. `resume()`, not a second `apply()`, is how a caller finishes
	// one that is already running.
	let existing = readRecord(stateRead(RECORD));

	if (jobPending(existing)) {
		fin.landEarly({
			ok: false,
			reason: sprintf('an update is already installing (%s -> %s) - call update_status, or wait for it to finish, before starting another',
				existing.from, existing.to)
		});

		return fin.result();
	}

	live = { state: STATE_INSTALLING, step: STEP_BLOCKERS };

	check({ runner: opts.runner, exec: opts.exec, done: function(found) {
		if (!found.ok) {
			finish({ ok: false, reason: found.reason, hint: found.hint });

			return;
		}

		let blocked = (opts.force === true) ? null : manifestBlockers(found);

		if (blocked) {
			finish({ ok: false, reason: blocked, current: found.current, latest: found.latest });

			return;
		}

		let compiled = filter(found.packages, (entry) => entry.arch && entry.arch != 'all' && entry.arch != 'noarch');
		let arch = length(compiled) ? apkArchitecture() : null;
		let selected = selectFiles(found, arch, { native: exists('/usr/lib/ucode/bmfast.so') });
		if (!length(selected)) {
			finish({ ok: false, reason: 'the manifest lists no packages for this router architecture' });

			return;
		}

		if (opts.dryRun === true) {
			finish({
				ok: true,
				dryRun: true,
				current: found.current,
				latest: found.latest,
				packages: map(selected, (one) => one.file)
			});

			return;
		}

		let work = workDir();

		if (type(work) != 'string') {
			finish({ ok: false, reason: 'cannot make a working directory under /tmp' });

			return;
		}

		let base = baseOf(found.url);
		let downloaded = [];
		let i = 0;

		// Declared before `downloadNext()`, which calls it, per this build's own
		// no-hoisting rule (file header).
		function afterDownload() {
			let guard = null;

			if (opts.guard !== false) {
				noteLive(STEP_GUARD);

				let armed = guardArm({ timeout: opts.timeout, reason: 'update-' + found.latest });

				if (!armed.ok) {
					finish({ ok: false, reason: 'could not arm the guard, so the update was not started: ' + armed.reason });

					return;
				}

				guard = armed;
			}

			let dirs = stashDirs();

			// Cleared and remade rather than trusted: `jobPending(existing)` above
			// already ruled out a run in progress, so anything left in `staged` is
			// debris from an interrupted attempt this call is about to replace.
			rmdirTree(dirs.staged);

			if (mkdirp(dirs.staged, STORE_MODE) !== true) {
				finish({ ok: false, reason: dirs.staged + ' could not be created, so the update was not staged', guard: guard });

				return;
			}

			// AND CHECKED EMPTY AFTERWARDS, which `rmdirTree` alone does not promise
			// (T38 verify, found by the probe agent). Its answer was discarded here,
			// so a tree it could not remove left the debris in place - and the
			// promotion at the end of the job copies EVERY `SAFE_FILE` name it finds
			// in `staged`, so an archive from a dead attempt would be installed into
			// the rollback store beside the real one and reinstalled by the next
			// `bmctl rollback`. A partial rollback set is the failure
			// `bm/agent/ctl/stash.uc`'s whole-set rule exists to prevent, reached
			// from a different road.
			//
			// Swept name by name rather than refused outright: debris in `staged` is
			// the ORDINARY state after an attempt that died, and a router that
			// refused every update until somebody logged in to delete a file would be
			// worse than one that cleans up after itself. The refusal is for the
			// directory that will not empty even one entry at a time, which is a
			// filesystem problem and not a leftover.
			let left = listDir(dirs.staged, null);

			if (type(left) == 'array' && length(left)) {
				for (let name in left)
					unlink(dirs.staged + '/' + name);

				left = listDir(dirs.staged, null);
			}

			if (type(left) != 'array' || length(left)) {
				finish({
					ok: false,
					reason: dirs.staged + ' still holds ' + (type(left) == 'array' ? length(left) : 'files') +
						' file(s) from an earlier attempt that could not be removed, so this update was not staged over them',
					guard: guard
				});

				return;
			}

			noteLive(STEP_STAGE);

			let staged = [];
			let stagingFailed = null;

			for (let file in downloaded) {
				let copied = copy(file.path, dirs.staged + '/' + file.name, null);

				if (!isOk(copied)) {
					stagingFailed = { name: file.name, reason: reasonOf(copied) };
					break;
				}

				push(staged, file.name);
			}

			if (stagingFailed) {
				rmdirTree(dirs.staged);
				finish({
					ok: false,
					reason: stagingFailed.name + ' could not be staged (' + stagingFailed.reason + '), so nothing was installed',
					guard: guard
				});

				return;
			}

			// [N3]: staged AND the durable record, both BEFORE `apk add`. `at` is
			// computed once and threaded into both the job id and the record itself
			// so the two never drift apart by the few milliseconds between them.
			let at = time();
			let job = jobId(at, found.latest);
			let record = jobStarting({ at: at, from: found.current, to: found.latest, packages: staged, job: job });

			if (stateWrite(RECORD, record) !== true) {
				rmdirTree(dirs.staged);
				finish({
					ok: false,
					reason: 'the verified packages could not be recorded, so the update was not started - nothing was installed',
					guard: guard
				});

				return;
			}

			noteLive(STEP_APK);

			runStep({
				kind: 'addFiles',
				paths: map(staged, (name) => dirs.staged + '/' + name),
				timeoutMs: INSTALL_TIMEOUT_MS
			}, opts, function(installed) {
				if (!installed.ok) {
					// A failed apk step deletes `staged` and leaves `current`/
					// `previous` exactly as they were (header) - nothing here
					// rotates anything.
					rmdirTree(dirs.staged);

					let failedRecord = jobFailed(record, 'apk-add-failed', {
						detail: isRefusal(installed.out) ? reasonOf(installed.out) : sprintf('%J', installed.out)
					});

					// Read for the same reason the closing write is (below): a record
					// left saying `installing` after a FAILED apk is a record that
					// sends every later boot into the ten-minute wait, for an install
					// that is not going to be finished because it never happened.
					// `current` and `previous` are genuinely untouched on this road;
					// the record is the only thing lying about it.
					if (stateWrite(RECORD, failedRecord) !== true) {
						err('update: apk add failed AND /etc/bm/state/update.json still says installing;' +
							' the packages on this router are unchanged, but the next start will wait for an apk that is not running');
					}

					finish({
						ok: false,
						reason: sprintf('apk add exited %s; nothing was migrated and the guard is still armed', sprintf('%J', installed.code)),
						guard: guard
					});

					return;
				}

				forgetWorkDir();

				finishInstall(record, opts, function(result) {
					result.guard = guard;
					finish(result);
				});
			});
		}

		function downloadNext() {
			if (i >= length(selected)) {
				afterDownload();

				return;
			}

			let entry = selected[i];

			i++;

			let dest = work + '/' + entry.file;

			noteLive(STEP_DOWNLOAD);

			fetchStep(opts, base + entry.file, dest, FETCH_TIMEOUT_MS, function(got) {
				if (!got.ok) {
					finish({ ok: false, reason: got.reason, hint: got.hint });

					return;
				}

				noteLive(STEP_SHA256);

				// Against the hash in the SIGNED manifest, never one computed from
				// the same download - that is the whole difference between "it
				// arrived intact" and "it is what was published". `sha256File` may
				// answer a refusal or null for a bad read; neither is a string, and
				// neither may ever compare equal to `entry.sha256` by accident.
				let digest = sha256File(dest);

				if (type(digest) != 'string' || digest != entry.sha256) {
					unlink(dest);
					finish({
						ok: false,
						reason: sprintf('%s does not match the hash in the signed manifest - it was altered on the way here', entry.file)
					});

					return;
				}

				push(downloaded, { name: entry.file, path: dest });
				downloadNext();
			});
		}

		downloadNext();
	}});

	return fin.result();
};

/**
 * Put the previous package set back. `update.uc:478-521`, ported: no fetch,
 * no verify - the archives under `previous/` were checked on the way in and
 * `rollback()` trusts them exactly as 2.5.0 did.
 *
 * O86: ROLLBACK NOW GETS THE SAME DURABLE RECORD `apply()` HAS. Before this
 * task `rollback()` ran one `apk add` through the same step seam `apply()` is
 * built to survive and wrote nothing down for a new process to find - the
 * contract this file was ported against pinned its answer at `{ok, packages,
 * guard, migrated}` with no `job`/state fields at all, and T38 left it that
 * way rather than invent an interface nothing had asked for yet. O86 is that
 * ask, closed here: this writes the SAME `update.json{state:'installing'}`
 * record `apply()` writes, distinguished by `direction: 'rollback'`
 * (`bm.agent.model.update_job.starting()`) - one state machine for two
 * directions, never a second file - AFTER the guard and BEFORE `apk add`
 * runs, for the identical reason `apply()`'s `STEP_STAGE` write sits where it
 * does. A write that fails refuses the whole call with NOTHING installed,
 * `apply()`'s own rule for the identical failure. An `apk add` that fails
 * records `failed()`; one that succeeds runs `finishRollback()` (below
 * `finishInstall()`, which it deliberately does less than - that function's
 * own header says why) and records `finished()`. `resume()` dispatches to
 * the same `finishRollback()` when the record it reads back off disk names
 * `direction: 'rollback'`.
 *
 * `to` NAMES NO REAL RELEASE. Unlike `apply()`, this fetches and verifies
 * nothing, so there is no manifest to read a target version string from
 * before `apk add` runs - the record's `to` carries the literal label
 * `'previous'` instead, which is what `update_status` and a resumed
 * `finishRollback()` both read it as. The answer now also carries `job` -
 * §5.2's contract gains the key at the same revision this task lands; see
 * this file's report for the exact reply shape, before and after.
 *
 * `options.done(answer)` fires exactly once, on every road; the return value
 * is that answer when the walk finished inline, `null` when it did not
 * (D175, the file header - same contract as `apply()`, and the same new
 * refusal while `live !== null`).
 */
export function rollback(options) {
	let opts = (type(options) == 'object') ? options : {};
	let fin = finisher('update.rollback', (type(opts.done) == 'function') ? opts.done : null, true);
	let finish = fin.land;

	// Same refusal as `apply()`'s, for the same reason: a rollback arms a
	// guard of its own and cannot run inside a snapshot somebody else named.
	if (type(opts.guard) == 'string') {
		finish({ ok: false, reason: 'guard: ' + opts.guard + ' names a snapshot to run inside, and a rollback cannot - ' +
			'it arms one of its own. Send guard:"arm", guard:"off", or no guard key at all.' });

		return null;
	}

	// `landEarly`, NOT `finish` - see `apply()`'s own copy of this guard and
	// `finisher()`'s header: this call never owned `live`, so settling it must
	// not clear the OTHER, still-running call's `live` out from under it.
	if (live !== null) {
		fin.landEarly({ ok: false, reason: 'an update is already running in this process - call update_status, or wait for it to finish' });

		return fin.result();
	}

	let existing = readRecord(stateRead(RECORD));

	if (jobPending(existing)) {
		fin.landEarly({
			ok: false,
			reason: sprintf('an update is already installing (%s -> %s) - wait for it to finish before rolling back',
				existing.from, existing.to)
		});

		return fin.result();
	}

	let dirs = stashDirs();
	let names = listDir(dirs.previous, null);

	// STILL BEFORE `live` IS SET - both refusals below are `landEarly` for the
	// same reason the two guards above are.
	if (type(names) != 'array' || !length(names)) {
		fin.landEarly({ ok: false, reason: 'there is no previous package set on this router to go back to - install the version you want from the app instead' });

		return fin.result();
	}

	let paths = [];
	let used = [];

	for (let name in names) {
		if (!match(name, SAFE_FILE))
			continue;

		push(paths, dirs.previous + '/' + name);
		push(used, name);
	}

	if (!length(paths)) {
		fin.landEarly({ ok: false, reason: 'the previous package set holds no .apk files' });

		return fin.result();
	}

	live = { state: STATE_INSTALLING, step: STEP_GUARD };

	let guard = null;

	if (opts.guard !== false) {
		let armed = guardArm({ timeout: opts.timeout, reason: 'rollback' });

		if (!armed.ok) {
			finish({ ok: false, reason: 'could not arm the guard, so the rollback was not started: ' + armed.reason });

			return fin.result();
		}

		guard = armed;
	}

	// O86: the durable record, written AFTER the guard and BEFORE `apk add` -
	// [N3]'s own ordering, applied to the second direction. `to: 'previous'`
	// is the literal label this file's own header explains (no manifest, no
	// real version string to put there); `from: RELEASE` is what this router
	// answers right now, the release the rollback is leaving.
	let at = time();
	let record = jobStarting({ at: at, from: RELEASE, to: 'previous', packages: used, direction: 'rollback' });

	if (stateWrite(RECORD, record) !== true) {
		// `apply()`'s own rule for the identical failure (its `STEP_STAGE`
		// write, above): a record that cannot be written refuses the whole
		// call, with NOTHING installed - never a rollback that ran anyway with
		// no way for a restart to find it.
		finish({ ok: false, reason: 'the rollback could not be recorded, so it was not started - nothing was installed', guard: guard });

		return fin.result();
	}

	noteLive(STEP_APK);

	function completeRollback(installed) {
		if (!installed.ok) {
			let failedRecord = jobFailed(record, 'apk-add-failed', {
				detail: isRefusal(installed.out) ? reasonOf(installed.out) : sprintf('%J', installed.out)
			});

			// Read for the same reason `apply()`'s apk-failure write is (above):
			// `current`/`previous` are untouched on this road - `rollback()`
			// reinstalls `previous` in place rather than staging a copy of it
			// elsewhere first - and the record is the only thing that would
			// otherwise keep lying about it.
			if (stateWrite(RECORD, failedRecord) !== true) {
				err('update.rollback: apk add failed AND /etc/bm/state/update.json still says installing;' +
					' the packages on this router are unchanged, but the next start will wait for an apk that is not running');
			}

			return { ok: false, code: installed.code, out: {
				ok: false,
				reason: sprintf('apk add exited %s during rollback', sprintf('%J', installed.code)),
				guard: guard,
				job: record.job
			} };
		}

		// No migration - `update.uc:514-517`'s reasoning, unchanged: going back
		// to an older build cannot move the data forward, and there is no `down`
		// step by design. The version read-back and the closing write both
		// happen in `finishRollback()`, which `resume()` also calls after a
		// restart mid-`apk add` - one function either process reaches.
		let answer = null;
		finishRollback(record, { ...opts, exec: null }, function(result) {
			result.guard = guard;
			answer = result;
		});
		return { ok: type(answer) == 'object' && answer.ok === true, out: answer, code: installed.code };
	}

	let remove = rollbackRemovals(listDir(dirs.current, null), used);
	runStep({ kind: 'addFiles', paths: paths, remove: remove, timeoutMs: INSTALL_TIMEOUT_MS }, opts, function(result) {
		// The executor can refuse before the worker starts. Record that
		// failure here; a worker that did run has already closed its record.
		let answer = result.out;
		if (type(answer) != 'object' || answer.job != record.job)
			answer = completeRollback({ ok: false, out: result.out, code: result.code }).out;
		finish(answer);
	}, completeRollback);

	return fin.result();
};
