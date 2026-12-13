// Installing a package this router is missing - one name at a time as a job,
// or a whole group the way `install_packages` has always done it.
//
// Ported from `bm/requirements.uc:185-242` (`install()`), onto `api/apk` and
// the step list `bm/agent/model/install_plan.uc` has held since T36. What did
// not come with it is every shell word: the old one built
// `timeout 300 /usr/bin/apk add ppp ppp-mod-pppoe kmod-pppoe 2>&1;
// echo "bm-apk-exit=$?"` as a string, searched the output for its own sentinel
// and read the exit status back out of the text it had just printed. `api/apk`
// runs an argv, answers `{code, out, lockedRetry, optionRejected}`, and says
// which of "apk refused an option", "apk was locked and this retried" and
// "nothing ran at all" happened - three answers that were one before.
//
// ---------------------------------------------------------------------------
// TWO VERBS, AND THEY ARE DIFFERENT SHAPES ON PURPOSE
//
// `group()` is `install_packages` as it stands: one call, one reply, at
// completion, carrying the keys LuCI 2.5.0 and module 3.5.0 already read
// (`packages/contract/baseline/2.5.0-replies.json`). It is frozen until the
// verb itself retires at 3.0.0, and `bmctl install-group` keeps running it
// in-process after that [P20].
//
// `one()` is the new shape: a JOB. It records what it is about to do before it
// does it, runs the steps, and leaves an entry behind in a ring twenty deep
// that `status()` reads. The reply a caller gets is that entry.
//
// **WHY A JOB AT ALL.** `apk add` of a kmod over a slow uplink is minutes, and
// `bm/requirements.uc:218-220` spent them inside the ubus handler - the agent
// answered nothing else for the whole install, including the `requirements`
// call the app makes to find out whether the install worked. The step list is
// what makes the work interruptible between steps, and the ring is what lets
// a surface ask "what happened" after a reply it could not wait for.
//
// ---------------------------------------------------------------------------
// D175: THE STEP WALK IS A CONTINUATION, NOT A LOOP - AND HERE IS WHY
//
// T38 and T40 left the reply-before-completion half of a job to `options.
// runner`, a SYNCHRONOUS `run(step) -> {ok, out, code}` called from inside a
// plain `for` loop. That shape cannot survive T43's real runner: a step handed
// to `bm.api.loop.task` answers on a LATER turn of the daemon's own event
// loop, through `onOutput`, never as the return value of the call that started
// it. So the walk below is written as continuations - `runSteps(steps,
// options, entry, next)` calls itself again from inside a callback rather than
// looping - and the seam is `options.exec(fn, done)`: run `fn()` (exactly one
// external call, the same one `syncRunner` below would have made) somewhere,
// and call `done(result)` once, now or later.
//
// **NOTHING ABOUT TODAY'S CALLERS CHANGES.** `options.exec` absent or null is
// the default, and the default is INLINE: `done(fn())`, before this function
// returns. `options.runner` - the existing synchronous test seam every probe
// in this tree already uses - still WINS when it is given, called inline, same
// as always. So every caller that never heard of `options.exec` - every
// existing probe, `bmctl`, the legacy `bm/agent.uc` shim - gets back exactly
// what it always got, in the same call, because the whole chain unwinds before
// `one()`/`group()` returns. The only caller who can see the walk PAUSE is one
// that hands in a REAL executor - T43's `runtime/`, or a probe's own deferred
// double - and that caller gets `null`/`{state:'running'}` back instead, and
// `options.done(answer)` once the walk finishes, whichever turn that lands on.
//
// **WHAT IS STILL NOT TRUE, AND WHICH TASK MAKES IT TRUE.** This file now
// SURVIVES a step that answers late; it does not yet CAUSE one. Nobody calls
// `one()`/`group()` with a real `options.exec` until T43 builds one out of
// `bm.api.loop.task` and T42's router (`bm/agent/ctl/router.uc`) wires it in
// behind a deferred ubus reply. Until then every call in this process is
// still, in practice, inline - the seam is proved by a probe's own double, not
// by traffic.
//
// ---------------------------------------------------------------------------
// THE SPACE GATE IS A READ THIS FILE DOES, NOT A STEP THE RUNNER RUNS
//
// `install_plan` emits two `space` steps - `gate:true` before the install and
// `gate:false` after it - and neither goes to the runner or the executor.
// There is nothing to hand either seam: it is `api/apk.freeKb({fresh:true})`,
// a `df` reading with its own 60 s cache that this asks to bypass, called
// straight from the walk. The first one REFUSES; the second one MEASURES, and
// what it measures is in the reply. Because it never reaches `options.exec`,
// it also never PAUSES the walk - a caller watching `status()` mid-job sees
// the space step come and go inside the same turn the walk started on, even
// with a deferred executor behind everything after it.
//
// That first one is why the gate exists at all: an `apk add` that runs out of
// room part way leaves a package tree in a state the router has to be told
// about, and `readiness`'s own `space` row, this gate and the running job all
// read `bm.agent.model.readiness.SPACE_BAD_KB` so that a page cannot say
// "enough room" while this refuses.

import { add as apkAdd, freeKb, update as apkUpdate } from 'bm.api.apk';
import { isRefusal, reasonOf } from 'bm.lib.errors';
import { debug, err, notice } from 'bm.lib.log';
import { intOr, text } from 'bm.lib.uci_values';
import { SPACE_BAD_KB } from 'bm.agent.model.readiness';
import {
	allPackages,
	groupKeys,
	groupPlan,
	plan as onePlan
} from 'bm.agent.model.install_plan';

/** How many finished jobs `status()` remembers. §5.2's "ring of 20". */
const RING_MAX = 20;

/** The tail of apk's output a reply carries. `bm/requirements.uc:228` kept:
 * the head is progress noise and the tail is the sentence somebody can act
 * on. */
const TAIL_BYTES = 600;

/**
 * THE GROUP THE 3.0.0 TABLE NO LONGER HAS, AND WHY IT IS STILL HERE.
 *
 * `bm/agent/model/install_plan.GROUPS` has three groups: `ipfull` left at T36
 * under R21, because every rule and route has been written over netlink since
 * 2.4.0 and no code on this router opens the `ip` binary. That is right for
 * the readiness verdict, which stopped OFFERING the group.
 *
 * It is NOT right for `install_packages`, which is a verb a module at 3.5.0
 * can call today with `{group:'ipfull'}` and has been able to since 2.3.0. A
 * router that asked for that group must keep getting what it always got until
 * the VERB moves, which is 3.0.0 (§9's packages 3.0.0 row: "`requirements`
 * and `install_packages` removed"). `bm/requirements.uc:29-35` says exactly
 * this in its own comment - "Two tables for one milestone, on purpose" - and
 * this is the second table, moved here with the code that reads it.
 *
 * Nothing else may read it. `one()` installs by PACKAGE NAME off
 * `install_plan.allPackages()`, and `ip-full` is not one: the new door never
 * offers it, the old door keeps answering for it, and the day the old door
 * goes this constant goes with it.
 */
const LEGACY_ONLY = {
	ipfull: [ 'ip-full' ]
};

/** The ring, newest last, and the one job that may be running. */
let ring = [];
let running = null;

/** A monotonically increasing job id, scoped to this process. `time()` alone
 * collides for two installs inside one second, which a group install of three
 * names followed by a retry does. */
let counter = 0;

function nextId() {
	counter++;

	return sprintf('install-%d-%d', time(), counter);
}

/** apk's own last words, cut to the tail. */
function tailOf(out) {
	let body = text(out);

	return trim((length(body) > TAIL_BYTES) ? substr(body, length(body) - TAIL_BYTES) : body);
}

/**
 * One `api/apk` answer as `{ok, out, code, lockedRetry}`.
 *
 * THREE ANSWERS, NOT TWO, which is what `api/apk_run.uc:40-61` spells out and
 * what `bm/requirements.uc` could not tell apart. A refusal means the argv
 * would not render and running it again renders nothing again. A null means
 * the capture did not complete - apk MAY have run and nothing was learned,
 * which is not the same as apk failing. Both are `ok:false` here because the
 * step did not succeed, and both say which they were, because "try again" is
 * right for one of them and wrong for the other.
 */
function envelopeOf(got, what) {
	if (isRefusal(got))
		return { ok: false, out: what + ' was refused: ' + reasonOf(got), code: null };

	if (type(got) != 'object')
		return { ok: false, out: what + ' did not complete, so whether it ran is not known', code: null };

	return {
		ok: (intOr(got.code, 1) == 0),
		out: text(got.out),
		code: got.code,
		lockedRetry: (got.lockedRetry === true)
	};
}

/**
 * The default step body: `api/apk` called in THIS process.
 *
 * Two step kinds reach it, and no others - `space` never does (see the
 * header). A kind it does not know is a defect in the caller, not a shell
 * word to pass through, so it refuses by name.
 */
function syncRunner(step) {
	let kind = text(step.step);

	if (kind == 'update') {
		let got = apkUpdate(null);

		return envelopeOf(got, 'apk update');
	}

	if (kind == 'add') {
		let got = apkAdd(step.names, { forceReinstall: (step.force === true) });

		return envelopeOf(got, 'apk add');
	}

	return { ok: false, out: 'no runner for a "' + kind + '" step', code: null };
}

/**
 * `fn(step)`, fenced: catches a raise and refuses an answer that is not an
 * object shaped like `{ok, out, code}`. The one wrapper both roads below go
 * through - an injected `options.runner` called inline, or `syncRunner`
 * called through `options.exec` - because a stranger's function is a
 * stranger's function whichever seam handed it to this file, and reaching
 * into a null `.ok` a moment later raises in this dialect.
 */
function fencedCall(fn, step) {
	let env;

	try {
		env = fn(step);
	}
	catch (e) {
		err('install: the step runner raised and was contained here: ' + e);

		return { ok: false, out: 'the step runner raised: ' + e, code: null };
	}

	if (type(env) != 'object')
		return { ok: false, out: 'the step runner answered ' + type(env) + ', not a {ok, out, code}', code: null };

	return { ok: env.ok === true, out: env.out, code: env.code, lockedRetry: env.lockedRetry === true };
}

/**
 * One step of the plan, dispatched by what `options` carries - `cb(envelope)`
 * fires exactly once, now or later (D175, the file header).
 *
 * `options.runner` WINS WHEN GIVEN, called inline: the existing synchronous
 * test seam, and every probe in this tree that predates T42 still uses it.
 * With no runner, the step body is `syncRunner` itself, handed to
 * `options.exec` as a zero-argument thunk when one is configured, or called
 * inline (`cb(fn())`) when it is not - which is the default that keeps every
 * caller who never heard of `options.exec` on the road it was always on.
 *
 * AN EXECUTOR THAT RAISES, OR REFUSES TO START, IS FENCED THE SAME WAY A
 * RUNNER THAT RAISES ALWAYS WAS. "Refuses to start" is answering a falsy
 * value and never calling `done` - a caller that means "yes, but later" says
 * so by returning something truthy, the way `bm.api.loop.task` does. `done`
 * called a second time is ignored and logged: a caller across the seam is
 * not one this file can stop from misbehaving, only one it can stop from
 * corrupting the ring on the way through.
 */
function runStep(step, options, cb) {
	let opts = (type(options) == 'object') ? options : {};

	if (type(opts.runner) == 'function') {
		cb(fencedCall(opts.runner, step));

		return;
	}

	let fn = function() {
		return fencedCall(syncRunner, step);
	};

	if (type(opts.exec) != 'function') {
		cb(fn());

		return;
	}

	let settled = false;

	function settle(env) {
		if (settled) {
			err('install: the injected executor answered a step twice; the second answer was dropped');

			return;
		}

		settled = true;
		cb(env);
	}

	let started;

	try {
		started = opts.exec(fn, function(result) {
			settle((type(result) == 'object')
				? { ok: result.ok === true, out: result.out, code: result.code, lockedRetry: result.lockedRetry === true }
				: { ok: false, out: 'the executor answered ' + type(result) + ', not a {ok, out, code}', code: null });
		});
	}
	catch (e) {
		err('install: the injected executor raised and was contained here: ' + e);
		settle({ ok: false, out: 'the executor raised: ' + e, code: null });

		return;
	}

	if (!settled && !started)
		settle({ ok: false, out: 'the executor declined to run the step', code: null });
}

/** The overlay's free space, read fresh. Null when it would not answer. */
function spaceNow() {
	let kb = freeKb({ fresh: true });

	return (type(kb) == 'int') ? kb : null;
}

/** A new ring entry, recorded BEFORE the first step runs. `started:true` is
 * the flag §4.1 asks every entry to carry, so a caller reading `one()`'s
 * immediate reply on a deferred road can tell "the job exists and is
 * running" from a refusal that never got this far - a `group()` reply never
 * spreads this object, so the 2.5.0 shape it answers is untouched by it. */
function record(kind, subject, packages) {
	let entry = {
		job: nextId(),
		at: time(),
		kind: kind,
		subject: subject,
		packages: packages,
		state: 'running',
		step: '',
		steps: [],
		reason: '',
		freeKb: null,
		lockedRetry: false,
		started: true
	};

	push(ring, entry);

	while (length(ring) > RING_MAX)
		shift(ring);

	return entry;
}

/** One step's outcome onto the entry, so `status()` can be read mid-job. */
function note(entry, step, ok, detail) {
	entry.step = step;

	push(entry.steps, { step: step, ok: ok, detail: text(detail) });
}

/**
 * Run a plan's steps, continuation style. `next({ok, reason})` fires exactly
 * once, when the walk is over - inline, before this function returns, unless
 * `options.exec` defers a step to a later turn (D175, the file header).
 *
 * THE ORDER IS THE PLAN'S AND NOT THIS FILE'S. `install_plan` decides whether
 * an `update` step is there at all (`update:false` drops it, which is how a
 * group install refreshes the index once rather than once per name); this
 * walks what it was given. A step kind this does not know stops the job
 * rather than being skipped, because a plan carrying a step nobody runs is a
 * plan whose reply would say it did something it did not.
 */
function runSteps(steps, options, entry, next) {
	let i = 0;

	function walk() {
		if (i >= length(steps)) {
			next({ ok: true, reason: '' });

			return;
		}

		let step = steps[i];

		i++;

		let kind = text(step.step);

		if (kind == 'space') {
			let kb = spaceNow();

			entry.freeKb = kb;

			if (step.gate !== true) {
				note(entry, 'space', true, (kb == null) ? 'not read' : sprintf('%d KB free', kb));
				walk();

				return;
			}

			// AN UNREADABLE OVERLAY DOES NOT REFUSE THE INSTALL. The gate
			// exists to stop an add that would run out of room; a `df` that
			// would not answer is not evidence of that, and refusing on it
			// would make a router whose overlay reporting is broken
			// un-installable from here for good. It is a `notice` and the
			// job goes on, which is the same choice `readiness`'s own space
			// row makes when it answers `unknown` rather than `bad`.
			if (kb == null) {
				notice('install: the overlay did not report its free space, so the space gate was not applied');
				note(entry, 'space', true, 'not read');
				walk();

				return;
			}

			if (kb < SPACE_BAD_KB) {
				let why = sprintf('only %d KB free on the overlay, below the %d KB an install needs; free some space first',
					kb, SPACE_BAD_KB);

				note(entry, 'space', false, why);
				next({ ok: false, reason: why });

				return;
			}

			note(entry, 'space', true, sprintf('%d KB free', kb));
			walk();

			return;
		}

		runStep(step, options, function(got) {
			if (got.lockedRetry === true)
				entry.lockedRetry = true;

			// `apk update`'s FAILURE IS TOLERATED, and `bm/requirements.uc:188-189`
			// says why in as many words: one unreachable feed must not cancel an
			// install of packages the router already has cached. The reply still
			// carries `updateOk` so a caller can tell an install that refreshed the
			// index from one that did not.
			if (kind == 'update') {
				note(entry, 'update', got.ok, got.ok ? 'index refreshed' : tailOf(got.out));

				if (!got.ok)
					debug('install: apk update did not succeed, continuing: ' + tailOf(got.out));

				walk();

				return;
			}

			note(entry, kind, got.ok, tailOf(got.out));

			if (!got.ok) {
				next({ ok: false, reason: tailOf(got.out) });

				return;
			}

			walk();
		});
	}

	walk();
}

/** Every group `install_packages` answers for, sorted - the model's three
 * and the one this file keeps. The sentence a refusal prints lists these, and
 * `packages/ci/probes/agent/ctl_requirements.uc:140` asserts all four by name. */
function legacyKeys() {
	let out = [ ...groupKeys() ];

	for (let key in keys(LEGACY_ONLY))
		push(out, key);

	return sort(out);
}

/**
 * A group's plan, from the model where the model has it and from
 * `LEGACY_ONLY` where it does not. Null for a key neither table carries.
 *
 * THE STEP LIST IS WRITTEN TWICE HERE AND ONLY HERE, and the second copy is
 * four literal lines rather than a call because `install_plan` has no group
 * to hang them on - `ipfull` is not in its table by decision, and adding it
 * back so this could call `groupPlan` would undo R21 in the file R21 was
 * carried out in. The shape is `install_plan.groupPlan`'s
 * (`bm/agent/model/install_plan.uc:198-222`) and a teeth case plants a
 * difference between them.
 */
function legacyPlan(req) {
	let made = groupPlan(req);

	if (!isRefusal(made))
		return made;

	let key = text(req.group);

	if (!exists(LEGACY_ONLY, key))
		return null;

	let names = [ ...LEGACY_ONLY[key] ];
	let steps = [ { step: 'space', gate: true } ];

	if (req.update !== false)
		push(steps, { step: 'update' });

	push(steps, { step: 'add', name: join(' ', names), force: (req.force === true), names: names });
	push(steps, { step: 'space', gate: false });

	return { ok: true, group: key, packages: names, steps: steps };
}

/** Whether a job may start, and the sentence for when it may not. */
function free() {
	if (running == null)
		return null;

	return 'an install of ' + text(running.subject) + ' is already running; ask again when it has finished';
}

/**
 * Install ONE package by name, as a job.
 *
 * `request.dry_run === true` answers the plan without touching the ring, the
 * busy latch or a runner: `{ok:true, dryRun:true, name, group, steps}`, or
 * today's "unknown package" refusal for a name outside the table. §4.1's
 * dry-run road - a caller asking what an install WOULD do must not compete
 * with one already running, and must not become one just by asking.
 *
 * Otherwise, `{ok, job, name, group, state, step, steps, packages, freeKb,
 * lockedRetry, reason, started}` - the ring entry, which is also what
 * `status()` hands back. INLINE (no `options.exec`, or `options.runner`
 * given) this is the FINISHED entry, exactly as before T42. With a real
 * executor that defers a step, this is the entry AS IT STANDS the moment the
 * walk yields - `state:'running'`, `started:true` - and `options.done(answer)`
 * fires once, later, with the finished one. The busy latch (`running`) is
 * held for the whole walk either way, so a second `one()`/`group()` while a
 * deferred job is still going is refused with today's sentence.
 */
export function one(request, options) {
	let opts = (type(options) == 'object') ? options : {};
	let req = (type(request) == 'object') ? request : {};

	if (req.dry_run === true) {
		let planned = onePlan(req);

		if (isRefusal(planned)) {
			return { ok: false, reason: 'unknown package "' + text(req.name) + '" - one of: ' +
				join(', ', sort(allPackages())) };
		}

		return { ok: true, dryRun: true, name: planned.name, group: planned.group, steps: planned.steps };
	}

	let busy = free();

	if (busy != null)
		return { ok: false, reason: busy };

	let made = onePlan(req);

	if (isRefusal(made)) {
		return { ok: false, reason: 'unknown package "' + text(req.name) + '" - one of: ' +
			join(', ', sort(allPackages())) };
	}

	let entry = record('one', made.name, [ made.name ]);

	entry.name = made.name;
	entry.group = made.group;

	running = entry;

	let doneCb = (type(opts.done) == 'function') ? opts.done : null;
	let settled = false;
	let finalAnswer = null;

	function finish(walked) {
		running = null;
		entry.state = walked.ok ? 'done' : 'failed';
		entry.reason = walked.reason;

		let answer = { ok: walked.ok, ...entry };

		if (settled) {
			err('install.one: the step walk finished twice for job ' + entry.job + '; the second answer was dropped');

			return;
		}

		settled = true;
		finalAnswer = answer;

		if (doneCb) {
			try {
				doneCb(answer);
			}
			catch (e) {
				err('install.one: options.done raised and was contained here: ' + e);
			}
		}
	}

	runSteps(made.steps, opts, entry, finish);

	return settled ? finalAnswer : { ok: true, ...entry };
};

/**
 * Install a whole GROUP, answering exactly what `install_packages` has always
 * answered.
 *
 * `{ok, group, packages, dryRun}` for a dry run; `{ok, group, packages,
 * updateOk, detail}` for a real one; `{ok:false, group, packages, reason}` or
 * `{ok:false, reason}` when it fails. Those are `bm/requirements.uc:195-241`'s
 * keys, unchanged, and `check-contract.mjs` diffs them against the 2.5.0
 * baseline. `options.done(answer)` fires exactly once with this same object,
 * on EVERY road including the dry run and both refusals - unlike `one()`,
 * which only calls it for a road that actually ran steps, because a caller
 * that hands this the DEFERRED executor wants to know it is done being
 * refused too, not only done installing.
 *
 * IT RUNS THROUGH THE SAME STEPS AND THE SAME RING, so a group install shows
 * up in `status()` beside the per-package ones and a surface watching one door
 * sees both. What it does NOT do is answer the ring entry: the reply is the
 * old shape, because a caller written against 2.5.0 is reading it.
 */
export function group(request, options) {
	let opts = (type(options) == 'object') ? options : {};
	let req = (type(request) == 'object') ? request : {};
	let doneCb = (type(opts.done) == 'function') ? opts.done : null;

	function land(answer) {
		if (doneCb) {
			try {
				doneCb(answer);
			}
			catch (e) {
				err('install.group: options.done raised and was contained here: ' + e);
			}
		}

		return answer;
	}

	let made = legacyPlan(req);

	if (made === null) {
		return land({ ok: false, reason: 'unknown group "' + text(req.group) + '" - one of: ' +
			join(', ', legacyKeys()) });
	}

	if (req.dry_run === true)
		return land({ ok: true, group: made.group, packages: made.packages, dryRun: true });

	let busy = free();

	if (busy != null)
		return land({ ok: false, group: made.group, packages: made.packages, reason: busy });

	let entry = record('group', made.group, made.packages);

	entry.group = made.group;
	running = entry;

	let settled = false;
	let finalAnswer = null;

	function finish(walked) {
		running = null;
		entry.state = walked.ok ? 'done' : 'failed';
		entry.reason = walked.reason;

		let answer;

		if (!walked.ok) {
			answer = { ok: false, group: made.group, packages: made.packages, reason: walked.reason };
		}
		else {
			// `updateOk` IS READ OFF THE STEP THAT RAN, not off a second call.
			// `bm/requirements.uc:239` set it from whether `sh(... apk update ...)`
			// answered a string at all, which was true for a failed update as long as
			// apk printed something - so the key said "the index was refreshed" on a
			// router with no feed reachable.
			let updated = true;
			let detail = '';

			for (let one in entry.steps) {
				if (one.step == 'update')
					updated = (one.ok === true);

				if (one.step == 'add')
					detail = one.detail;
			}

			answer = { ok: true, group: made.group, packages: made.packages, updateOk: updated, detail: detail };
		}

		if (settled) {
			err('install.group: the step walk finished twice for job ' + entry.job + '; the second answer was dropped');

			return;
		}

		settled = true;
		finalAnswer = land(answer);
	}

	runSteps(made.steps, opts, entry, finish);

	return settled ? finalAnswer : null;
};

/**
 * The ring: every job this process has run, newest last, bounded at twenty.
 *
 * `job` absent, `null` or `''` answers exactly `{ok:true, jobs, running,
 * max}` as before - the whole ring. A job id answers the same shape with
 * `jobs` holding a COPY of that one entry, or `{ok:false, reason, jobs:[],
 * running, max}` naming the ring's own depth when this process never held
 * that id - §4.1's `install_status` road, `bm.agent.ctl.install.status`'s
 * decoded argument.
 *
 * COPIES, and the entries inside them are copies too - a caller holding a
 * reference to one could write to a record the next `status()` would hand to
 * somebody else, the same reasoning `bm/agent/model/capacity_constants.
 * values()` gives for building its table fresh every call.
 */
export function status(job) {
	let want = text(job);
	let runningId = (running == null) ? '' : text(running.job);

	if (!length(want)) {
		let out = [];

		for (let one in ring)
			push(out, { ...one, steps: [ ...one.steps ] });

		return {
			ok: true,
			jobs: out,
			running: runningId,
			max: RING_MAX
		};
	}

	for (let one in ring) {
		if (one.job == want) {
			return {
				ok: true,
				jobs: [ { ...one, steps: [ ...one.steps ] } ],
				running: runningId,
				max: RING_MAX
			};
		}
	}

	return {
		ok: false,
		reason: 'no install job called ' + want + ' - this process remembers the last ' + RING_MAX,
		jobs: [],
		running: runningId,
		max: RING_MAX
	};
};

/** The ring emptied, for a probe and for nothing else: a process that could
 * be asked to forget what it installed is one whose `status()` nobody can
 * rely on. Never reachable from a verb. */
export function forget() {
	ring = [];
	running = null;
	counter = 0;
};
