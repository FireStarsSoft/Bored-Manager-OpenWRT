// `bm/agent/runtime/daemon.uc`, `jobs.uc` and `rejoin.uc` against a router
// made of fakes - T43's WP-B1, the runtime row of the design's §8.
//
// OWN DOUBLE, NOT THE SHARED FAKE (uloop): its task() can report finished() without ever calling its output callback, which the shared fake never does.
// `packages/ci/fakes/uloop.uc`'s own
// `task()` always answers inline before it returns, which proves `jobs.exec`
// starts a task and says nothing at all about the watchdog `jobs.uc`'s header
// exists for - there is no way, through that fake, to hand back a task handle
// whose `finished()` turns true without its output callback ever firing. The
// double below wraps every other export of the shared fake unchanged and
// replaces only `task()`, so a call through it behaves exactly like the
// shared fake except when this probe has armed "stuck" mode (`finished()`
// answers true, output callback never fires) or "raising" mode (`finished()`
// throws for a set number of ticks before it too settles to true) - the
// second exists because a raise is neither of the other two answers and
// `jobs.uc`'s own header names it a third case with its own rule. It counts
// every task started so `install_package`'s own road through the router can
// be told apart from the inline one without needing a real `apk`.
//
// `main()` IS CALLED THREE TIMES, AND THE FAILURE ROADS RUN LAST ON PURPOSE.
// `bm.api.ubus.onLost` only ever APPENDS a callback (`packages/bm-agent/
// files/usr/share/ucode/bm/api/ubus.uc`'s own `lostCbs`, pushed to and never
// cleared) and `daemon.uc`'s `OBJECT` is a fixed name - so a first `main()`
// call that succeeds leaves this process with a live rejoin registration
// that a SECOND call would add another one of, on top of it, forever. The
// happy-path boot that everything else in this file depends on therefore
// runs first, once, and the all-refused boot that answers 1 runs after every
// assertion that could be confused by a second stale `onLost` handler has
// already been made; only the netifd-absent boot (the third call, below) runs
// after it.
//
// `fakeBus.lose()`/`restore()` DO NOT TOUCH THE OBJECT REGISTRY (the shared
// fake's own header: "module-level flags", nothing more) - a real ubusd
// dropping a client takes every object that client held with it, which this
// probe models explicitly with `dropObject('bm.agent')` alongside `lose()`
// rather than leaving it implied. Without it "served again" would read true
// the instant `restore()` ran, whether or not this daemon's own re-serve
// ever fired at all - see `bm.api.ubus.uc`'s own "WHAT THE FAKE CANNOT
// PROVE" list, which names exactly this gap.

import * as daemon from 'bm.agent.runtime.daemon';
import * as jobs from 'bm.agent.runtime.jobs';
import * as store from 'bm.agent.ctl.iface_store';
import * as agentView from 'bm.agent.view.ubus';
import * as apiFs from 'bm.api.fs';
import * as apiUci from 'bm.api.uci';
import * as apiUbus from 'bm.api.ubus';
import * as apiLoop from 'bm.api.loop';
import * as apiShell from 'bm.api.shell';
import * as apiState from 'bm.api.state';
import * as log from 'bm.lib.log';

import * as fsStore from 'fs';
import * as uciStore from 'uci';
import * as fakeBus from 'ubus';
import * as sharedLoop from 'uloop';
import * as fakeNetifd from 'netifd';
import * as shellFake from 'shell';

import { check, says, report } from 'probe';
import { RECORD as UPDATE_RECORD } from 'bm.agent.ctl.update';

log.capture();

// ---------------------------------------------------------------- the double

/** See the header. `task()` is intercepted; every other export the shared
 * fake carries is handed through by reference, unchanged. */
function makeLoopDouble() {
	let taskCalls = 0;
	let stuck = false;

	// -1 means off. A count >= 0 is how many more times the handle's own
	// finished() should raise before it settles down and answers true - so a
	// single double can prove both "a raise never settles" (poll it while the
	// count is still above zero) and "polling continues after a raise" (let
	// it run out and watch the watchdog settle normally, with no timer left
	// dangling for the rest of this file's own pending() arithmetic).
	let raiseTicksLeft = -1;

	function task(fn, onOutput) {
		taskCalls++;

		if (raiseTicksLeft >= 0) {
			let ticksLeft = raiseTicksLeft;

			return {
				sawBusCall: false,
				parentFds: [],
				sent: [],
				result: null,
				pid: function() { return -1; },
				kill: function() { return true; },
				finished: function() {
					if (ticksLeft > 0) {
						ticksLeft--;
						die('double: finished() raised on purpose');
					}

					return true;
				}
			};
		}

		if (stuck) {
			return {
				sawBusCall: false,
				parentFds: [],
				sent: [],
				result: null,
				pid: function() { return -1; },
				kill: function() { return true; },
				finished: function() { return true; }
			};
		}

		return sharedLoop.task(fn, onOutput);
	}

	return {
		timer: sharedLoop.timer,
		interval: sharedLoop.interval,
		init: sharedLoop.init,
		run: sharedLoop.run,
		end: sharedLoop.end,
		done: sharedLoop.done,
		guard: sharedLoop.guard,
		signal: sharedLoop.signal,
		handle: sharedLoop.handle,
		process: sharedLoop.process,
		task: task,
		taskCalls: function() { return taskCalls; },
		setStuck: function(v) { stuck = (v === true); },
		setRaising: function(n) { raiseTicksLeft = n; }
	};
}

let loopDouble = makeLoopDouble();

/** A call wrapped so a raise inside the code under test reddens one
 * assertion instead of taking this whole probe down silently - `probe.uc`'s
 * own header: ucode exits 0 on an uncaught exception, so a died probe and a
 * passed one look the same to the runner unless every risky call is fenced
 * like this one. */
function safely(fn) {
	try {
		return { ok: true, value: fn() };
	}
	catch (e) {
		return { ok: false, value: null, error: '' + e };
	}
}

/** `x[name]` when `x` is an object, `null` otherwise - the guard §0.5 of the
 * T43 spec names by name: a refused or missing answer must never be read
 * into a raise, on a mutation's road as much as on the happy one. */
function field(x, name) {
	return (type(x) == 'object') ? x[name] : null;
}

// ------------------------------------------------------------------- wiring

check('the fake filesystem is behind every path this daemon touches', apiFs.attach({ fs: fsStore }), true);
check('an in-memory uci behind api/uci', apiUci.attach({ uci: uciStore }), true);
check('a recording shell behind api/shell, for install and a resumed update\'s post steps',
	apiShell.attach(shellFake), true);
check('the loop double behind api/loop', apiLoop.attach({ uloop: loopDouble }), true);
check('the fake bus attaches to api/ubus', apiUbus.attach({ ubus: fakeBus }), true);
check('and connects', apiUbus.connect(2), true);

let seed = uciStore.cursor();
let served = fakeBus.connect();

// One `config interface` section and a matching netifd entry - enough for
// the store's first dump to have a row to hold rather than an empty router.
seed.set('network', 'lan', 'interface');
seed.commit('network');
fakeNetifd.seed({
	interface: 'lan', proto: 'static', device: 'br-lan', l3_device: 'br-lan',
	up: true, pending: false, available: true, autostart: true, uptime: 4000,
	'ipv4-address': [ { address: '10.9.0.1', mask: 24 } ]
});
fakeNetifd.publish(served);

/** A bus call through `bm.api.ubus`, the road a real caller takes - never
 * the raw fake connection, which would answer through `doCall` without ever
 * reaching this daemon's own exception fence. `null` for a refused call, so
 * a caller can test `.read`/`.interfaces` etc without a second type check. */
function callAgent(method, args) {
	let answer = apiUbus.call('bm.agent', method, (type(args) == 'object') ? args : {});

	return (type(answer) == 'object' && answer.ok === true && type(answer.data) == 'object')
		? answer.data
		: null;
}

// ---------------------------------------------- the happy-path boot, once

// A rival holds the name before this daemon ever starts, freed from inside
// the injected sleep on the FIRST call - so `serveWithRetries` succeeds on
// its second try, exactly bullet 2 of the T43 spec's §1.5.
check('a rival holds bm.agent before the real daemon starts',
	fakeBus.addObject('bm.agent', {}), true);

// A pending update, planted directly on the fake store the way a restart
// underneath `apk add` would leave one - `packages/ci/probes/agent/
// ctl_update.uc`'s own `plantInstalling()` helper, the same shape.
const PENDING_JOB = 'update-1700000000-2.6.0';

check('a pending update record is planted before this boot',
	apiState.write(UPDATE_RECORD, {
		state: 'installing', at: 1700000000, from: '2.5.0', to: '2.6.0',
		packages: [], job: PENDING_JOB
	}), true);
// A PERMANENT second process, seeded alongside the apk marker and never
// removed: `bm.api.proc.processRunning`'s `/proc` read is a directory
// listing, and the fake filesystem's directories are implicit - once the
// sleeper below unlinks `/proc/9999/comm`, `/proc` would have no children
// left at all and `listDir` would answer null ("would not list") rather
// than an empty array, which `processRunning` reads as "I could not tell"
// and `update.resume()`'s wait treats that the same as "still running"
// (its own header: only a literal `false` breaks the loop). A real `/proc`
// is never empty - `procd` is always pid 1 - so this is not a workaround,
// it is the fixture actually being a filesystem.
fsStore.seed('/proc/1/comm', 'procd');
fsStore.seed('/proc/9999/comm', 'apk');
shellFake.setCapture(0, sprintf('%J', { release: '2.6.0' }));

let freedRival = false;
let apkWaits = 0;
let totalSleeps = 0;

/** One function for both of `main()`'s blocking waits (§1.2 steps 8 and 11):
 * the serve retry frees the rival on its very first call, and every call
 * after that counts down the apk marker `update.resume()` is waiting out. */
function sleeper(ms) {
	totalSleeps++;

	if (!freedRival) {
		fakeBus.dropObject('bm.agent');
		freedRival = true;

		return;
	}

	apkWaits++;

	if (apkWaits >= 2)
		fsStore.unlink('/proc/9999/comm');
}

check('served on the second try', daemon.main({ sleep: sleeper }), 0);
check('exactly one sleep paid for the serve retry before the rest waited on apk',
	freedRival, true);
check('the apk wait actually waited more than once before the process went away',
	apkWaits >= 2, true);
check('one sleep for the retry plus two for the apk wait, three altogether',
	totalSleeps, 3);
check('resume() saw the pending job through to done',
	field(apiState.read(UPDATE_RECORD), 'state'), 'done');

// ---------------------------------------------------------- publish and fill

check('a call to bm.agent info answers through the served table',
	type(callAgent('info', {})), 'object');
check('the 1 s audit timer is armed', sharedLoop.pending(), 1);
check('info().interfaces.complete is true once the start-up fill has landed',
	field(field(callAgent('info', {}), 'interfaces'), 'complete'), true);
check('and interfaces() itself agrees', field(callAgent('interfaces', {}), 'read'), true);

// --------------------------------------------------- netifd loses the object

// BOTH the aggregate AND the per-name object, because a real netifd restart
// takes every `network.interface*` registration with it (`netifd-src/main.c`
// re-execs the whole process). Dropping only the aggregate leaves
// `network.interface.lan` answering `status` throughout, and the store's own
// 1 s audit sweep (a SEPARATE timer from this one, walking names through
// `status`, not `dump`) would complete right past the missing subscribe and
// mark the store `read:true` again on its own - the store correctly doing
// its job, and this fixture correctly failing to model the restart it claims
// to.
fakeBus.dropObject('network.interface');
fakeBus.dropObject('network.interface.lan');

check('interfaces answers read:false the instant netifd is gone',
	field(callAgent('interfaces', {}), 'read'), false);

sharedLoop.advance(5000);

check('advancing 5 s with the object still gone changes nothing',
	field(callAgent('interfaces', {}), 'read'), false);

// netifd re-registers every object with a fresh internal id, the way
// `packages/ci/fakes/netifd.uc`'s own header describes a restart - calling
// `publish()` again re-creates `network.interface` AND `network.interface.
// lan` (it walks `order` and calls `publishOne` for each name), both with
// REAL handlers behind them, which a bare `addObject('network.interface',
// {})` would not: an empty methods table answers every call METHOD_NOT_FOUND,
// which would prove the resubscribe and disprove the fill in the same
// breath.
fakeNetifd.publish(served);
sharedLoop.advance(5000);

check('re-subscribed once the object is back', store.rejoin().how, 'resubscribe');
check('and complete again after the fill', field(callAgent('interfaces', {}), 'read'), true);
check('the rejoin timer cancelled itself once both duties were done',
	sharedLoop.pending(), 1);

// ------------------------------------------------------- ubusd loses the client

fakeBus.lose();
// A real ubusd dropping this client takes the registration with it too -
// see this file's header for why that is spelled out rather than left to
// `lose()` alone.
fakeBus.dropObject('bm.agent');

let lostAnswer = apiUbus.call('bm.agent', 'info', {});

check('a call while the bus is lost is refused', field(lostAnswer, 'ok'), false);
check('onLost fired: the store reads false with no bus left to ask',
	store.snapshot().read, false);

fakeBus.restore();

// THE JOINT-CONDITION CASE. netifd is back and answering, but a rival takes
// bm.agent's name back the instant the bus itself is reachable again - the
// exact shape `rejoin.uc`'s header now closes: a daemon that is subscribed
// and filling its store while answering no bus call at all, forever, is a
// router quietly doing nothing while every log line says it recovered.
check('a rival re-holds bm.agent the instant the bus comes back',
	fakeBus.addObject('bm.agent', {}), true);

let pendingWhileHeld = sharedLoop.pending();

sharedLoop.advance(5000);

check('netifd resubscribed even though bm.agent is still held elsewhere',
	store.snapshot().read, true);
check('but the rejoin timer stays armed - served and subscribed must BOTH be true to cancel it',
	sharedLoop.pending(), pendingWhileHeld);
check('and a call still fails - nothing is being served yet', callAgent('info', {}) != null, false);

// The rival lets go; the NEXT tick finds netifd already subscribed (no
// second `store.begin()` needed) and only has bm.agent left to win back.
fakeBus.dropObject('bm.agent');
sharedLoop.advance(5000);

check('served again once the connection is back', callAgent('info', {}) != null, true);
check('and complete again', field(callAgent('interfaces', {}), 'read'), true);
check('the second rejoin timer cancelled itself too', sharedLoop.pending(), 1);

// -------------------------------------------------------- install_package

// A hand-built deferrable request - the shape `bm.api.ubus.serve`'s fence
// hands a handler on the router, which the SHARED fake bus cannot produce at
// all (its own `doCall` hands a bare `{args, info}`, per `bm.api.ubus.uc`'s
// own header) - called straight through the generated table so this proves
// the router's `configuredExec` reaches `jobs.exec` end to end, exactly the
// road `install_package` takes on a real daemon.
let table = agentView.table();
let fixture = {
	args: { name: 'kmod-macvlan', force: false, dry_run: false, update: false },
	info: {},
	raw: { defer: function() { return true; } }
};

let tasksBefore = loopDouble.taskCalls();
let installAttempt = safely(function() {
	return table.install_package.call(fixture);
});

check('install_package did not raise reaching the deferred road', installAttempt.ok, true);
check('its one apk step ran through jobs.exec, not inline',
	loopDouble.taskCalls() > tasksBefore, true);

// ------------------------------------------------------- jobs.exec, in isolation

let normalCount = 0;
let normalValue = null;
let pendingBefore = sharedLoop.pending();

check('exec() reports the task started', jobs.exec(function() {
	return { ok: true, out: 'fine', code: 0 };
}, function(result) {
	normalCount++;
	normalValue = result;
}), true);

check('a normal task settles inline, once', normalCount, 1);
check('with the real answer', field(normalValue, 'ok'), true);
check('and no watchdog was armed for it at all - there is nothing left to watch',
	sharedLoop.pending(), pendingBefore);

loopDouble.setStuck(true);

let stuckCount = 0;
let stuckValue = null;

check('exec() still reports started, even for a child that will never answer',
	jobs.exec(function() {
		return { ok: true, out: 'never seen', code: 0 };
	}, function(result) {
		stuckCount++;
		stuckValue = result;
	}), true);

check('done has not fired yet - the stuck double never calls its output callback',
	stuckCount, 0);

sharedLoop.advance(1000);

check('the watchdog settles the step once the child is seen finished', stuckCount, 1);
check('with the dead-child sentence', field(stuckValue, 'ok'), false);
says('naming what happened', field(stuckValue, 'out'), /killed, or out of memory/);

sharedLoop.advance(1000);

check('and the watchdog does not fire twice', stuckCount, 1);
check('it cancelled itself rather than ticking forever', sharedLoop.pending(), pendingBefore);

loopDouble.setStuck(false);

// ------------------------------------------- jobs.exec, a raising handle

// D144's shape, reused (see jobs.uc's own header for the citation): a handle
// whose finished() raises is not evidence of anything and must never settle
// the step, but it also must not fill logread with one line per WATCH_MS
// tick for the life of the daemon - so the message is a latch, written once
// per exec() call. The double is told to raise on the first two ticks and
// settle true on the third, so this one exec() call proves both halves at
// once: the raise never settles while it keeps raising, AND polling
// continues underneath it rather than giving up.
loopDouble.setRaising(2);

let raiseCount = 0;
let raiseValue = null;

check('exec() still reports started for a handle that will raise',
	jobs.exec(function() {
		return { ok: true, out: 'never seen either', code: 0 };
	}, function(result) {
		raiseCount++;
		raiseValue = result;
	}), true);

sharedLoop.advance(1000);
sharedLoop.advance(1000);

check('two raising ticks settle nothing - a raise is not "the child is gone"',
	raiseCount, 0);
check('exactly one log line survives two raising ticks - the latch, not the tick',
	log.count(/jobs\.exec: reading the task handle's finished\(\) raised/), 1);

sharedLoop.advance(1000);

check('polling continued underneath the raises: the third tick, no longer raising, settles',
	raiseCount, 1);
check('with the dead-child sentence, same as any other settle', field(raiseValue, 'ok'), false);
check('still only the one latched line - the settling tick did not raise again',
	log.count(/jobs\.exec: reading the task handle's finished\(\) raised/), 1);
check('and the watchdog cancelled itself once it finally settled',
	sharedLoop.pending(), pendingBefore);

loopDouble.setRaising(-1);

// -------------------------------------------------- the all-refused boot, last

// The real `bm.agent` this process is serving is dropped and a stubborn
// rival takes its place, freed by nobody - see this file's header for why
// this runs after every other assertion rather than before it.
fakeBus.dropObject('bm.agent');
check('a stubborn rival holds the name for the failure road',
	fakeBus.addObject('bm.agent', {}), true);

let neverFreed = 0;

function sleeperNeverFrees(ms) {
	neverFreed++;
}

check('all five tries refused -> main answers 1', daemon.main({ sleep: sleeperNeverFrees }), 1);
check('and it slept between every try but the last', neverFreed, 4);

// ------------------------------------- boot with netifd absent, truly last

// A third and final boot: `bm.agent` is free again and netifd's own object
// is gone before `main()` ever runs - a router where bm-agent starts before
// netifd has published `network.interface` at all (O94's own gap: §7 step 9
// answering `subscribed:false` used to log "the rejoin timer keeps trying"
// while nothing had armed one). Placed after the all-refused boot for the
// same reason that one runs after everything else: a THIRD `main()` call
// means a THIRD `onLost` registration piling onto `bm.api.ubus`'s own
// never-cleared list, and nothing follows this block to be confused by it.
// The store's own bookkeeping is reset first so `rejoin().how` starts from
// `null` rather than carrying `'resubscribe'` over from the scenario above -
// `reset()` does not touch the underlying subscription (`iface_store.uc`'s
// own header), only what this file reads back from it.
//
// DROPPING `network.interface` HERE ALSO RE-ARMS BOOT 1'S OWN REJOIN TIMER,
// and that is this probe's own doing, not a defect: the interface store is
// ONE module shared by every boot in this one process, and its currently
// live subscription - still boot 1's, renewed across the two scenarios
// above - fires boot 1's `rejoin.onRemove` the instant this object goes
// away, exactly as it would for a real loss. So `pendingBeforeThirdBoot`
// below is 2 (boot 1's audit timer, alive since its own boot, and boot 1's
// rejoin timer, just re-armed by this line), not 1 - and the final assertion
// has to account for BOTH boot 1's and boot 3's rejoin timers cancelling in
// the same advance, not one.
fakeBus.dropObject('bm.agent');
fakeBus.dropObject('network.interface');
store.reset();

function sleeperUnused(ms) {}

let pendingBeforeThirdBoot = sharedLoop.pending();

check('a third boot succeeds even though netifd is not there to subscribe to',
	daemon.main({ sleep: sleeperUnused }), 0);

// Captured before ANY other call this boot's own `main()` return makes -
// `callAgent('info', {})` right below is itself a bus call, and this
// assertion is about exactly one thing: how many timers `main()` armed.
let pendingAfterThirdBoot = sharedLoop.pending();

check('bm.agent is served from the start on this boot - only netifd was missing',
	callAgent('info', {}) != null, true);
check('a rejoin timer IS armed once main() returns - the "keeps trying" log is no longer a lie',
	pendingAfterThirdBoot, pendingBeforeThirdBoot + 2);
check('and the store was not told netifd was lost - a first subscribe is not a recovery',
	store.rejoin().how, null);

fakeNetifd.publish(served);
sharedLoop.advance(5000);

check('netifd subscribed once the object came back', field(callAgent('interfaces', {}), 'read'), true);
check('still never credited as a recovery - resubscribed() only means anything after a real loss',
	store.rejoin().how, null);

// BOTH REJOIN TIMERS CANCEL IN THIS ONE ADVANCE - boot 1's (re-armed above)
// and boot 3's own (armed by `retrySubscribe()` at boot) are both due at
// 5 s and both find netifd back and `bm.agent` already served, so both tick
// once and cancel. What survives is exactly the two audit timers: boot 1's,
// running since its own boot, and boot 3's, armed at this boot's own step
// 10. `pendingAfterThirdBoot` (4: two audits, two rejoins) is not the right
// base to subtract one from - two rejoin timers are cancelling, not one.
check('every rejoin timer cancelled - only the two audit timers are left',
	sharedLoop.pending(), 2);

report();
