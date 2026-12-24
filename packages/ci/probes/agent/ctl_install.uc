// `bm/agent/ctl/install.uc` - the two install doors, driven through an
// injected runner so every step's outcome is arranged rather than hoped for.
//
// THE STEP LIST IS THE MODEL'S and `packages/ci/probes/agent/install_plan.uc`
// pins it. What this file proves is what the CONTROLLER does with it: the
// space gate that refuses before the first `apk add`, the `apk update` whose
// failure is tolerated and the `apk add` whose failure is not, one job at a
// time, a ring bounded at twenty, and the 2.5.0 reply `install_packages` has
// always answered - including for the group the new table dropped.
//
// THE RUNNER IS INJECTED IN EVERY CASE BELOW, and the default one is
// deliberately never exercised here: it calls `api/apk`, which this probe
// would have to arm through `api/shell` to say anything about, and what `api/
// apk` does with a shell is `packages/ci/probes/api-apk.uc`'s subject. What
// is proved here is the seam - that the controller asks the runner for each
// step in the plan's order, reads `{ok, out, code}` back, and decides.
//
// WHAT IS NOT PROVEN HERE:
//
//   - THAT `apk` INSTALLS ANYTHING. No apk runs in CI, and the runner answers
//     what each case arms.
//   - A REAL `bm.api.loop.task` EXECUTOR. That is T43's `runtime/` to write.
//     What IS proven, near the end of this file (D175), is the SEAM it will
//     plug into: `options.exec(fn, done)` deferring a step to a later turn,
//     `one()`/`group()` answering before the walk is over, and `options.done`
//     firing once the walk actually finishes - driven by a DEFERRED double
//     this file builds and drains by hand, standing in for the real thing.

import * as install from 'bm.agent.ctl.install';
import * as apiShell from 'bm.api.shell';
import * as apiUbus from 'bm.api.ubus';
import * as fsApi from 'bm.api.fs';
import * as log from 'bm.lib.log';

import * as disk from 'fs';
import * as fakeShell from 'shell';
import * as fakeBus from 'ubus';

import { check, says, report } from 'probe';

log.capture();

// ------------------------------------------------------------------- guards

function keyOf(answer, key) {
	return (type(answer) == 'object' && exists(answer, key)) ? answer[key] : null;
}

/** The steps a job recorded, as `step:ok` words - one string an assertion can
 * name in full, so an extra step or a missing one reds here rather than in a
 * count nobody can read. */
function trail(answer) {
	let out = [];

	for (let one in (type(keyOf(answer, 'steps')) == 'array') ? answer.steps : [])
		push(out, one.step + ':' + (one.ok ? 'ok' : 'no'));

	return join(' ', out);
}

/** Every step the runner was asked to run, in order. */
let asked = [];

/** A runner that answers `code` for every step and records what it was
 * asked. `arm(0)` is a router where everything works. */
function arm(code, out) {
	asked = [];

	return function(step) {
		push(asked, step.step + (exists(step, 'name') ? (' ' + step.name) : ''));

		return { ok: (code == 0), out: (type(out) == 'string') ? out : '', code: code };
	};
}

/** The same, failing only on the step kind named. */
function armFailing(kind, out) {
	asked = [];

	return function(step) {
		push(asked, step.step);

		let bad = (step.step == kind);

		return { ok: !bad, out: bad ? out : '', code: bad ? 1 : 0 };
	};
}

/** The overlay reporting `kb` free, through the one door the gate reads. */
function overlay(kb) {
	disk.seed('/tmp/bm-df', 'x');
	fakeShell.setCapture(0, sprintf('Filesystem 1K-blocks Used Available Use%% Mounted on\n/dev/root 100000 1 %d 1%% /overlay\n', kb));
}

// ------------------------------------------------------------------ the wiring

check('the reads attach', fsApi.attach({ fs: disk }), true);
check('the shell recorder attaches', apiShell.attach(fakeShell), true);

// --------------------------------------------------------------- one(), happy

install.forget();
disk.wipe();
overlay(50000);

let done = install.one({ name: 'dnsmasq' }, { runner: arm(0) });

check('one() installs a package the table knows', keyOf(done, 'ok'), true);
check('and the job is done', keyOf(done, 'state'), 'done');
check('the plan\'s four steps ran in the plan\'s order', trail(done),
	'space:ok update:ok add:ok space:ok');
check('and only the two that are commands reached the runner', join(' | ', asked),
	'update | add dnsmasq');
check('the reply names the package', keyOf(done, 'name'), 'dnsmasq');
check('and the group it belongs to', keyOf(done, 'group'), 'dnsmasq');
check('and what the overlay measured afterwards', keyOf(done, 'freeKb'), 50000);

// A name no group carries never reaches a runner.
let junk = install.one({ name: 'curl' }, { runner: arm(0) });

check('a package outside the table refuses', keyOf(junk, 'ok'), false);
says('and the refusal lists what there is', keyOf(junk, 'reason'), /one of: dnsmasq, kmod-macvlan/);
check('and nothing was run', length(asked), 0);

// ------------------------------------------------------ the space gate [T40]
//
// The gate is the first step and it REFUSES; the second `space` is a
// measurement. Free space knocked down between two installs stops the second
// one before its `apk add` and names it.

install.forget();
overlay(50000);

let first = install.one({ name: 'dnsmasq' }, { runner: arm(0) });

check('with room, the install runs', keyOf(first, 'ok'), true);

overlay(100);

let second = install.one({ name: 'ppp' }, { runner: arm(0) });

check('with the overlay full, the next install refuses', keyOf(second, 'ok'), false);
check('and it stopped AT the gate, before anything ran', trail(second), 'space:no');
check('so the runner was never asked for the add', length(asked), 0);
says('and the reason names the two numbers', keyOf(second, 'reason'),
	/only 100 KB free on the overlay, below the 512 KB/);
check('the job is recorded as failed', keyOf(second, 'state'), 'failed');

// AN UNREADABLE OVERLAY IS NOT A FULL ONE. A `df` that will not answer is no
// evidence that an install would run out of room, and refusing on it would
// make a router whose space reporting is broken un-installable for good.
fakeShell.setCapture(null);

let blind = install.one({ name: 'dnsmasq' }, { runner: arm(0) });

check('an overlay that did not report does not refuse the install', keyOf(blind, 'ok'), true);
check('and the reply says the space was not read', keyOf(blind, 'freeKb'), null);
says('with a line in the log rather than a silent pass', log.find(/did not report its free space/),
	/space gate was not applied/);

// ------------------------------------------------------- update and add
//
// One unreachable feed must not cancel an install of packages the router
// already has cached; a failed `apk add` is the install failing.

install.forget();
overlay(50000);

let fedUp = install.one({ name: 'dnsmasq' }, { runner: armFailing('update', 'temporary error') });

check('a failed apk update does not cancel the install', keyOf(fedUp, 'ok'), true);
check('and the trail says which step did not succeed', trail(fedUp),
	'space:ok update:no add:ok space:ok');

let broke = install.one({ name: 'dnsmasq' }, { runner: armFailing('add', 'ERROR: unable to select packages') });

check('a failed apk add IS the install failing', keyOf(broke, 'ok'), false);
says('and apk\'s own last words are the reason', keyOf(broke, 'reason'), /unable to select packages/);
check('the final space step did not run after it', trail(broke), 'space:ok update:ok add:no');

// apk holding its own lock and this retrying is reported rather than hidden.
let locked = install.one({ name: 'dnsmasq' }, {
	runner: function(step) {
		return { ok: true, out: '', code: 0, lockedRetry: (step.step == 'add') };
	}
});

check('an add that waited on apk\'s lock says so', keyOf(locked, 'lockedRetry'), true);

// ----------------------------------------------------- the runner is fenced
//
// A stranger's function, treated like one: a raise is a step that did not
// happen, never a step that succeeded, and the job must not be left
// `running` - because `one()` refuses while one is.

let raised = install.one({ name: 'dnsmasq' }, {
	runner: function(step) {
		if (step.step == 'add')
			die('the runner exploded');

		return { ok: true, out: '', code: 0 };
	}
});

check('a runner that raised fails the job rather than taking it down', keyOf(raised, 'ok'), false);
says('and the reason carries what it raised', keyOf(raised, 'reason'), /the step runner raised/);
check('and the latch is free afterwards', keyOf(install.status(), 'running'), '');

let mute = install.one({ name: 'dnsmasq' }, { runner: function(step) { return 'fine'; } });

check('a runner that answered a string fails the job too', keyOf(mute, 'ok'), false);
says('and says what shape it wanted', keyOf(mute, 'reason'), /not a \{ok, out, code\}/);

// --------------------------------------------------------------- the ring

install.forget();
overlay(50000);

for (let i = 0; i < 25; i++)
	install.one({ name: 'dnsmasq' }, { runner: arm(0) });

let ring = install.status();

check('the ring is bounded at twenty', length(keyOf(ring, 'jobs')), 20);
check('and says so', keyOf(ring, 'max'), 20);
check('nothing is running once they are all done', keyOf(ring, 'running'), '');

// A COPY, and the entries are copies too - a caller that wrote to one would
// be writing to the record the next reader gets.
let held = install.status();

held.jobs[0].state = 'tampered';

check('the ring hands out copies, not its own records',
	install.status().jobs[0].state, 'done');

// One job at a time, seen from inside a running one: the runner asks for a
// second install while the first is between steps.
install.forget();

let refused = null;

install.one({ name: 'dnsmasq' }, {
	runner: function(step) {
		if (refused == null)
			refused = install.one({ name: 'ppp' }, { runner: arm(0) });

		return { ok: true, out: '', code: 0 };
	}
});

check('a second install while one is running refuses', keyOf(refused, 'ok'), false);
says('and names what is in the way', keyOf(refused, 'reason'), /an install of dnsmasq is already running/);

// -------------------------------------------------- group(), the 2.5.0 door

install.forget();
overlay(50000);

let dry = install.group({ group: 'pppoe', dry_run: true }, { runner: arm(0) });

check('a dry run answers ok', keyOf(dry, 'ok'), true);
check('and changes nothing', keyOf(dry, 'dryRun'), true);
check('naming all three packages', join(' ', keyOf(dry, 'packages')), 'ppp ppp-mod-pppoe kmod-pppoe');
check('and it never reached a runner', length(asked), 0);

let group = install.group({ group: 'pppoe' }, { runner: arm(0, 'Installing ppp (2.5.0-1)') });

check('a real group install runs', keyOf(group, 'ok'), true);
check('answering the 2.5.0 keys', join(' ', sort(keys(group))),
	'detail group ok packages updateOk');
check('one add carries every name, not one add per name', join(' | ', asked),
	'update | add ppp ppp-mod-pppoe kmod-pppoe');
check('and updateOk is read off the step that ran', keyOf(group, 'updateOk'), true);

let noFeed = install.group({ group: 'pppoe' }, { runner: armFailing('update', 'no feed') });

check('a group install with an unreachable feed still installs', keyOf(noFeed, 'ok'), true);
check('and says the index was NOT refreshed', keyOf(noFeed, 'updateOk'), false);

// THE GROUP THE NEW TABLE DROPPED. `ipfull` left the readiness table at T36
// under R21; `install_packages {group:'ipfull'}` is a call a 3.5.0 module can
// still make and must keep answering until the verb retires at 3.0.0.
let ipfull = install.group({ group: 'ipfull' }, { runner: arm(0) });

check('ipfull still installs through the old door', keyOf(ipfull, 'ok'), true);
check('and it is one package', join(' ', keyOf(ipfull, 'packages')), 'ip-full');
check('through the same four steps the model builds', join(' | ', asked), 'update | add ip-full');

let unknown = install.group({ group: 'curl' }, { runner: arm(0) });

check('a group nobody has refuses', keyOf(unknown, 'ok'), false);
says('and the sentence lists all four, not the model\'s three',
	keyOf(unknown, 'reason'), /dnsmasq, ipfull, macvlan, pppoe/);

// A group install shows up in the ring beside the per-package ones, so a
// surface watching one door sees both.
let both = install.status();
let kinds = [];

for (let one in keyOf(both, 'jobs'))
	push(kinds, one.kind);

check('group installs are in the same ring as the per-package ones',
	join(' ', kinds), 'group group group');

// ============================================================= D175: options.exec
//
// A DEFERRED double: `exec(fn, done)` records the pair and answers `true`
// (accepted, will finish later) without running anything. `drainOne()` runs
// the OLDEST recorded pair - so a test can inspect `status()` between two
// steps of the SAME job - and `drain()` runs every one there is, including
// ones a step's own callback just queued behind it. No `options.runner` is
// given anywhere below, so every step below reaches the REAL `syncRunner` -
// `api/apk`, through the shell fake already wired above - the same road
// `runtime/daemon.uc` (T43) will send a real executor down.
function deferredExec() {
	let pending = [];

	function exec(fn, done) {
		push(pending, { fn: fn, done: done });

		return true;
	}

	function drainOne() {
		if (!length(pending))
			return false;

		let one = shift(pending);

		one.done(one.fn());

		return true;
	}

	function drain() {
		while (drainOne());
	}

	return { exec: exec, drain: drain, drainOne: drainOne, pending: pending };
}

check('a fake bus attaches to api/ubus, so the executor thunk can be proven to never reach it',
	apiUbus.attach({ ubus: fakeBus }), true);
check('and connects', apiUbus.connect(2), true);

install.forget();
overlay(50000);

let dex = deferredExec();
let doneAnswers = [];

let started = install.one({ name: 'dnsmasq' }, { exec: dex.exec, done: function(a) { push(doneAnswers, a); } });

check('one() with a deferred executor answers running before any apk step ran',
	keyOf(started, 'state'), 'running');
check('and started:true, so a caller can tell a real job apart from a refusal',
	keyOf(started, 'started'), true);
check('the space gate ran inline - it never reaches the executor', trail(started), 'space:ok');
check('and exactly the next step is waiting on the executor', length(dex.pending), 1);

check('status() shows the same job running mid-job', keyOf(install.status(), 'running'), started.job);

let secondWhileRunning = install.one({ name: 'ppp' }, { exec: dex.exec, done: function() {} });

check('a second one() while the first is still deferred is refused, not queued',
	keyOf(secondWhileRunning, 'ok'), false);
says('naming what is in the way', keyOf(secondWhileRunning, 'reason'), /an install of dnsmasq is already running/);
check('and nothing extra was queued for it', length(dex.pending), 1);

let busCallsBefore = fakeBus.callCount();

dex.drain();

check('the thunk handed to the executor never made a bus call', fakeBus.callCount(), busCallsBefore);
check('after draining, options.done fired exactly once', length(doneAnswers), 1);
check('with the job finished', keyOf(doneAnswers[0], 'state'), 'done');
check('naming the same job the deferred reply named', keyOf(doneAnswers[0], 'job'), started.job);
check('and the busy latch freed for the next caller', keyOf(install.status(), 'running'), '');

// group(): a deferred executor returns null, and `done` still gets exactly
// the 2.5.0 keys once the walk actually finishes - unlike `one()`, `done`
// would fire for a refusal too, but this call runs steps.
install.forget();
overlay(50000);

let dex2 = deferredExec();
let groupAnswers = [];

let groupStarted = install.group({ group: 'pppoe' },
	{ exec: dex2.exec, done: function(a) { push(groupAnswers, a); } });

check('group() with a deferred executor returns null rather than a half-finished reply',
	groupStarted, null);

dex2.drain();

check('done fired once for the group job', length(groupAnswers), 1);
check('answering exactly the 2.5.0 keys, untouched by the executor',
	join(' ', sort(keys(groupAnswers[0]))), 'detail group ok packages updateOk');

// status(job): one job found by id, an unknown one refused.
let byId = install.status(install.status().jobs[0].job);

check('status(job) finds the one job by id', length(keyOf(byId, 'jobs')), 1);
check('and the reply is still ok', keyOf(byId, 'ok'), true);

let missingJob = install.status('no-such-job');

check('status(job) for an id this process never held refuses', keyOf(missingJob, 'ok'), false);
says('naming the ring\'s own depth', keyOf(missingJob, 'reason'), /this process remembers the last 20/);
check('with an empty jobs array, not a guess', length(keyOf(missingJob, 'jobs')), 0);

// dry_run: no ring entry, no busy check, no step run - nothing is even
// queued for an executor to run, and `options.done` is never reached.
install.forget();

let dex3 = deferredExec();
let dryDoneFired = false;

let dry2 = install.one({ name: 'dnsmasq', dry_run: true },
	{ exec: dex3.exec, done: function() { dryDoneFired = true; } });

check('dry_run answers the plan, not a job', keyOf(dry2, 'dryRun'), true);
check('naming the steps it would run', join(' ', map(dry2.steps, (s) => s.step)), 'space update add space');
check('and nothing was queued for an executor to run', length(dex3.pending), 0);
check('options.done was never reached', dryDoneFired, false);
check('the ring stayed empty', length(keyOf(install.status(), 'jobs')), 0);

report();
