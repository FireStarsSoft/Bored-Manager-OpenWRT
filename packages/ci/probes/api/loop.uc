// §4.20, against `packages/ci/fakes/uloop.uc` - a virtual clock this file winds
// by hand, with `task()`, `process()`, `signal()` and `guard()` bodies behind it.
//
// WHAT THIS PROBE IS NOT EVIDENCE FOR. `bm/api/loop.uc`'s header lists it; the
// three that shape this file are:
//
//   1. THERE IS NO LOOP. "The loop survives a raising callback" is asserted here
//      as "the exception never left the wrapper, and the NEXT timer still fired
//      on the same `advance()`". That this is what keeps a real daemon alive
//      rests on `ucode-src/lib/uloop.c:120-145` (`uc_uloop_vm_call`'s
//      `goto error;` -> `uloop_end()`), read and quoted in that header, not on
//      anything below.
//
//   2. NOTHING FORKS. `task()` runs its body inline here and `process()` records
//      what it would have exec'd. So the child's fd inheritance is asserted
//      through the fd set the fake hands the body - the property, not the fork -
//      and the deferred restart is asserted as an argv, not as a restart.
//
//   3. `guard()` INSTALLS NOTHING. On the router it writes a VM registry key C
//      reads when a callback raises (`:2195-2208`, `:127-129`). Here it is a
//      variable and `fireGuard()` is this file calling it on purpose.

import * as loop from 'bm.api.loop';
import * as log from 'bm.lib.log';

import * as fakeLoop from 'uloop';
import * as fakeBus from 'ubus';

import { check, says, report } from 'probe';

log.capture();

// ------------------------------------------------------------------- attach
//
// §4 convention 4, and the one way of getting it wrong that matters: a bad
// shape must change nothing rather than leave this file on a half-attached
// module.

check('the module attaches', loop.attach({ uloop: fakeLoop }), true);
check('a module with no timer() is refused', loop.attach({ uloop: { nope: 1 } }), false);
check('and so is a bare call', loop.attach(null), false);
says('the refusal names the shape a uloop has', log.find(/loop.attach refused/),
	/timer\(ms, cb\) function/);

// --------------------------------------------------------- the whole-loop calls
//
// The two that answer null ON SUCCESS are the point. `uc_uloop_end` and
// `uc_uloop_done` are `ok_return(NULL)` (`uloop.c:358-364`, `:382-388`), so a
// wrapper that read null as a failure would call every clean shutdown broken.

check('init() answers true', loop.init(), true);
check('run() answers the loop status as an int, not a handle', loop.run(0), 0);
check('the timeout it was handed reached the module', fakeLoop.lastRunTimeout(), 0);

loop.run();

check('AND run() WITH NO TIMEOUT ASKS FOR -1, NOT 0 - a daemon runs until the loop ends',
	fakeLoop.lastRunTimeout(), -1);
check('done() answers true although uloop.done() answers null on success', loop.done(), true);

// `init()`'s false road is a real one - `uloop_init()` answers null with errno
// set when the loop cannot be created (`uloop.c:223-231`) - and a daemon that
// read that as success would arm timers on a loop that is not there.
check('a module whose init() fails is refused rather than believed',
	loop.attach({ uloop: { timer: fakeLoop.timer, init: function() { return null; } } }) && loop.init(),
	false);
check('and one whose init() raises answers the same',
	loop.attach({ uloop: { timer: fakeLoop.timer, init: function() { die('no epoll here'); } } }) && loop.init(),
	false);
says('with the reason in the log', log.find(/loop.init raised/), /no epoll here/);

check('the full module goes back on for the timers below', loop.attach({ uloop: fakeLoop }), true);

// ------------------------------------------------------------------- timers
//
// The fence, and the assertion the whole file exists for: a callback that
// raises costs its own pass and nothing else.

fakeLoop.resetTimers();

let order = [];

loop.timer(1000, function() {
	push(order, 'first');
	die('the timer callback fell over');
});

loop.timer(2000, function() {
	push(order, 'second');
});

check('two timers are armed', fakeLoop.pending(), 2);
check('both fire on one advance, the raising one included', fakeLoop.advance(3000), 2);
check('AND THE SECOND ONE STILL RAN AFTER THE FIRST RAISED',
	sprintf('%J', order), sprintf('%J', [ 'first', 'second' ]));
says('the raise was logged where an operator finds it', log.find(/timer\(1000\) callback raised/),
	/the timer callback fell over/);

check('a timer with no callback is refused rather than armed silently', loop.timer(1000, null), null);
check('and so is one with no delay', loop.timer('soon', function() {}), null);
// `uc_uloop_timer` arms only `if (t >= 0)` (`uloop.c:596-597`), so a negative
// delay hands back a live handle that is never armed and never fires - silence
// with no error, which is the one thing a daemon's liveness timer cannot be.
check('AND SO IS A NEGATIVE ONE, which uc_uloop_timer would leave unarmed forever',
	loop.timer(-1, function() {}), null);
check('nothing was armed by any of those refusals', fakeLoop.pending(), 0);

// The clock cannot be wound from inside a callback. `advance()` finishes by
// pushing the clock up to its own target, so a nested call used to be UNDONE by
// its caller and every timer armed inside it then sat in the future of a
// rewound clock.
fakeLoop.resetTimers();

let nested = 'never ran';
let later = 0;

loop.timer(1000, function() {
	loop.timer(2000, function() { later++; });
	nested = fakeLoop.advance(5000);
});

check('the outer advance fired it', fakeLoop.advance(1000), 1);
check('AND THE NESTED advance() WAS REFUSED - it fired nothing', nested, 0);
check('so the timer that callback armed is still waiting', later, 0);
check('and the clock is where the outer call left it, never behind it', fakeLoop.now(), 1000);

// `spend()` is the other half: a callback that costs virtual time, which is
// what lets `api/procd`'s coalescer assert that its window opens when the pass
// FINISHED rather than when it started.
fakeLoop.resetTimers();

let spentAt = 0;

loop.timer(1000, function() { fakeLoop.spend(4000); spentAt = fakeLoop.now(); });

check('the timer fired', fakeLoop.advance(1000), 1);
check('the callback spent four seconds inside itself', spentAt, 5000);
check('and the advance did not put the clock back afterwards', fakeLoop.now(), 5000);
check('spend() outside a callback is refused', fakeLoop.spend(1000), false);

// ---------------------------------------------------------------- rearming
//
// ONCE PER VIRTUAL SECOND, NEVER TWICE PER TICK - §4.20's own words, and the
// number is what makes it an assertion rather than a hope: a re-arm measured
// from the wrong instant fires twice on the first tick and drifts afterwards.

fakeLoop.resetTimers();

let ticks = 0;

loop.rearming(1000, function() { ticks++; });

check('one advance of one second is one pass', fakeLoop.advance(1000), 1);
check('and the callback ran once', ticks, 1);
check('five seconds is five passes and not six', fakeLoop.advance(5000), 5);
check('the callback agrees', ticks, 6);
check('and it is still armed for the next one', fakeLoop.pending(), 1);

// THE RE-ARM SURVIVES A RAISE, which is the reason `rearming` is a function
// rather than a comment. ucode has no `finally`: written inside the same `try`
// as the callback, the re-arm is skipped when the callback raises and the
// daemon's whole liveness is silently gone - no exception, no restart, just a
// router nothing reconciles again.
let badTicks = 0;

fakeLoop.resetTimers();

loop.rearming(1000, function() {
	badTicks++;
	die('the rearming callback fell over');
});

check('the first pass raises', fakeLoop.advance(1000), 1);
check('AND IT IS STILL ARMED AFTERWARDS', fakeLoop.pending(), 1);
check('so the next three seconds are three more passes', fakeLoop.advance(3000), 3);
check('the callback ran every time', badTicks, 4);
says('every one of them was logged', log.find(/rearming\(1000\) callback raised/),
	/the rearming callback fell over/);

// CANCEL FROM INSIDE THE CALLBACK IS HONOURED. Cancelling the C handle there
// would be undone by the re-arm one line later, which is why what comes back is
// this file's own handle and not uloop's.
fakeLoop.resetTimers();

let stopAt = 0;
let selfStop = null;

selfStop = loop.rearming(1000, function() {
	stopAt++;

	if (stopAt == 2)
		selfStop.cancel();
});

check('two seconds, two passes', fakeLoop.advance(2000), 2);
check('the second one cancelled from inside itself', stopAt, 2);
check('and nothing is armed any more', fakeLoop.pending(), 0);
check('so an hour of clock adds no passes at all', fakeLoop.advance(3600000), 0);

// The handle is this file's own, so its three methods have to answer what
// uloop's do - and `remaining()`'s -1 for "not armed" is the one a caller reads
// as a number: 0 would mean "due now".
fakeLoop.resetTimers();

let fresh = loop.rearming(1500, function() {});

check('the handle answers remaining() the way uloop\'s does', fresh.remaining(), 1500);
check('cancel() from outside stops it', fresh.cancel(), true);
check('and an unarmed timer answers -1, never 0', fresh.remaining(), -1);
check('so nothing is left armed', fakeLoop.pending(), 0);

// A cancelled handle re-armed BY HAND repeats again, rather than firing once
// more and stopping. TWO things have to be right for that: the flag `cancel`
// cleared is what `set` puts back, AND the C timer itself is rebuilt, because
// `uc_uloop_timer_cancel` FREES the callback (`uloop.c:418` -> `:113`) while
// leaving `set()` reporting success and really re-arming the timeout. Re-arming
// the same C handle is a timer that fires on time into nothing, forever, with
// no exception and no log line - which is why the fake's `cancel()` drops its
// callback too.
check('set() on a cancelled rearming answers true', fresh.set(1000), true);
check('a cancelled rearming can be armed again', fakeLoop.pending(), 1);
check('AND remaining() READS THE NEW C TIMER RATHER THAN THE DEAD ONE', fresh.remaining(), 1000);

// Two, not one: it fires at the 1000 ms `set` asked for and then AGAIN at
// 2500 - `set(next)` changes the next delay alone and the repeat period stays
// the `ms` the rearming was made with. One would mean cancel was still in
// force; three would mean `set` had changed the period as well.
check('AND IT REPEATS AGAIN RATHER THAN FIRING ONCE MORE AND STOPPING',
	fakeLoop.advance(3000), 2);
check('and it is still armed after them', fakeLoop.pending(), 1);
check('a rearming with no callback is refused', loop.rearming(1000, null), null);
check('and one with a negative period', loop.rearming(-1, function() {}), null);

// THE C BEHAVIOUR ALL OF THAT RESTS ON, asserted at the fake rather than
// assumed: `uc_uloop_timer_cancel` (`uloop.c:522-533`) frees the callback
// (`:418` -> `:113`) while `set()` afterwards still reports success (`:467`)
// and `uloop_timeout_set` really re-arms the timeout - so a cancelled C timer
// re-armed by hand fires on time into nothing, with no exception and no log
// line. That is why `rearming().set()` builds a new timer instead.
fakeLoop.resetTimers();

let deadTicks = 0;
let deadTimer = fakeLoop.timer(1000, function() { deadTicks++; });

check('a uloop timer fires', fakeLoop.advance(1000), 1);
check('and its callback ran', deadTicks, 1);
check('cancel() answers true', deadTimer.cancel(), true);
check('and so does set() on the cancelled one', deadTimer.set(1000), true);
check('the timeout really is re-armed by it', fakeLoop.pending(), 1);
check('and it fires on time', fakeLoop.advance(1000), 1);
check('BUT ITS CALLBACK IS GONE - uc_uloop_cb_free took it with the cancel', deadTicks, 1);

// ------------------------------------------------- the build-dependent pair
//
// `uloop.interval` and `uloop.signal` exist only under `HAVE_ULOOP_INTERVAL` /
// `HAVE_ULOOP_SIGNAL` (`uloop.c:1791`, `:2034`, table entries `:2270-2275`), and
// libubox is not vendored here, so a router's module may not carry either name.
// The fake always does - which is why the branch is reached by attaching a
// module that does not, rather than by hoping.

check('a minimal uloop with only timer() is usable', loop.attach({ uloop: { timer: fakeLoop.timer } }), true);
check('interval() answers null on a build without it', loop.interval(1000, function() {}), null);
says('and says which build option is missing', log.find(/loop.interval/), /HAVE_ULOOP_INTERVAL/);
check('signal() answers null on a build without it', loop.signal('SIGTERM', function() {}), null);
says('and names its own', log.find(/loop.signal/), /HAVE_ULOOP_SIGNAL/);

check('the full module goes back on', loop.attach({ uloop: fakeLoop }), true);

fakeLoop.resetTimers();

let intervalTicks = 0;

check('interval() is a handle when the build has one',
	(loop.interval(1000, function() { intervalTicks++; }) != null), true);
check('and it repeats', fakeLoop.advance(3000), 3);
check('three times', intervalTicks, 3);

// AN INTERVAL IS RE-ARMED BY LIBUBOX ITSELF, not by its callback returning:
// `uc_uloop_interval_cb` (`uloop.c:1952-1958`) only invokes the ucode callback,
// so a callback that raises does NOT stop a real interval. The fake is asked
// directly here, because `api/loop.interval` fences the callback and a fenced
// one never raises out - the order is only visible from inside the callback,
// where the timer is already armed for its next pass or is not.
fakeLoop.resetTimers();

let seenRemaining = 'never ran';
let bare = null;

bare = fakeLoop.interval(1000, function() {
	if (seenRemaining === 'never ran')
		seenRemaining = bare.remaining();
});

check('the interval fires', fakeLoop.advance(1000), 1);
check('AND IT WAS ALREADY RE-ARMED WHEN ITS CALLBACK RAN - libubox re-arms, the callback does not',
	seenRemaining, 1000);

// The fence at interval arity, which nothing else here reaches: a raising
// interval callback costs its own pass and neither the interval nor the loop.
fakeLoop.resetTimers();

let angryTicks = 0;

check('an interval with a raising callback is still a handle',
	(loop.interval(1000, function() { angryTicks++; die('the interval callback fell over'); }) != null), true);
check('and it keeps repeating', fakeLoop.advance(3000), 3);
check('every pass ran', angryTicks, 3);
says('and each raise was contained and logged', log.find(/interval\(1000\) callback raised/),
	/the interval callback fell over/);

fakeLoop.resetSignals();

let signalled = 0;

check('signal() is a handle when the build has one',
	(loop.signal('SIGHUP', function() { signalled++; }) != null), true);
check('the handler is armed under the name it was given',
	sprintf('%J', fakeLoop.signalsArmed()), sprintf('%J', [ 'SIGHUP' ]));
check('and it runs when the signal arrives', fakeLoop.raiseSignal('SIGHUP'), true);
check('once', signalled, 1);
check('a signal with no callback is refused, not armed with nothing behind it',
	loop.signal('SIGTERM', null), null);
check('and nothing was armed by that refusal',
	sprintf('%J', fakeLoop.signalsArmed()), sprintf('%J', [ 'SIGHUP' ]));

// ---------------------------------------------------------------------- task
//
// `fn` IS ONE EXTERNAL CALL AND NOTHING ELSE, because the child inherits every
// open fd including the ubus socket and only `_exit`s after `fn` returns
// (`uloop.c:1707-1738`). The fake cannot fork, so it asserts the two properties
// that rule rests on instead: what the child was handed, and whether it touched
// the bus.

check('a uloop handle registered for no events at all is refused (uloop.c:841-842)',
	fakeLoop.handle(15, function() {}, 0), null);

fakeLoop.handle(11, function() {}, fakeLoop.ULOOP_READ);
fakeLoop.handle(13, function() {}, fakeLoop.ULOOP_READ);

let handed = null;
let delivered = null;

let clean = loop.task(function(pipe) {
	handed = pipe.parentFds;

	return { code: 0, out: 'ok' };
}, function(result) {
	delivered = result;
});

check('the task ran', (clean != null), true);
check('A BODY THAT NEVER TOUCHES THE BUS IS CLEAN', clean.sawBusCall, false);
check('the child was handed the parent\'s fd set, not an assumption',
	sprintf('%J', handed), sprintf('%J', [ 11, 13 ]));
check('the body\'s return value reached onOutput',
	(type(delivered) == 'object') ? delivered.out : null, 'ok');

// The detector itself, armed. A published object is what the fake bus counts a
// call against, so this is a body doing exactly the thing the rule forbids.
let served = fakeBus.connect();

served.publish('bm.probe.loop', {
	echo: { args: { id: '' }, call: (req) => ({ id: req.args.id }) }
});

let dirty = loop.task(function(pipe) {
	served.call('bm.probe.loop', 'echo', { id: 'leaked' });

	return null;
});

check('A BODY THAT CALLS THE BUS IS CAUGHT, NOT TRUSTED', dirty.sawBusCall, true);

// A body that raises sends NOTHING back UNWRAPPED: on the router the exception
// reaches `uc_uloop_vm_call` in the child (`uloop.c:1730`), which answers false on both
// its arms, the send at `:1732` is skipped, and the parent sees a child that
// exited 0 and said nothing. This file's wrapper answers `null` instead, and the
// child SENDS that - `ucv_to_stringbuf` writes four bytes for a null
// (`ucode-src/types.c:1826-1827`), past the parent's `len == 0` and `len <= sizeof(len)`
// cases (`uloop.c:1222-1223`, `uloop.c:1227-1228`) - so `onOutput` is called with null.
// Asserting "onOutput was never called" here asserted the fake, not the router.
let quiet = 'untouched';

let broken = loop.task(function(pipe) {
	die('the task body fell over');
}, function(result) {
	quiet = result;
});

check('a body that raises still answers a task handle', (broken != null), true);
check('AND ONOUTPUT WAS HANDED null - the wrapper turns the child\'s silence into an answer', quiet, null);
says('the failure is in the log rather than nowhere', log.find(/task body raised/),
	/the task body fell over/);

check('a task with no body is refused', loop.task(null, function() {}), null);

// ------------------------------------------------------------------ process
//
// The argv, the environment, and the exit code - the three things
// `api/procd.deferRestart` rests on, asserted here at the door it goes through.

fakeLoop.resetProcesses();

let exited = null;

let child = loop.process('/bin/sh', [ '-c', 'sleep 3; /etc/init.d/bm-agent restart' ],
	{ PATH: '/usr/sbin:/sbin:/usr/bin:/bin' }, function(code) { exited = code; });

check('the process started', (child != null), true);
check('one process was started', length(fakeLoop.processesRun()), 1);
check('with the executable as its own argv[0]', fakeLoop.processesRun()[0].executable, '/bin/sh');
check('and the rest of the argv after it',
	sprintf('%J', fakeLoop.processesRun()[0].args),
	sprintf('%J', [ '-c', 'sleep 3; /etc/init.d/bm-agent restart' ]));
check('the environment is exactly what was passed, PATH included',
	fakeLoop.processesRun()[0].env.PATH, '/usr/sbin:/sbin:/usr/bin:/bin');

check('the exit callback has not run yet', exited, null);
check('and it runs when the child ends', fakeLoop.exitProcess(0, 3), true);
check('with the code uloop would have shifted out of the wait status', exited, 3);

// The exit callback is fenced like every other: a raising one costs its own
// frame and not the loop.
loop.process('/bin/true', [], null, function(code) { die('the exit callback fell over'); });
check('a second process started', length(fakeLoop.processesRun()), 2);
check('and its callback raised', fakeLoop.exitProcess(1, 0), true);
says('which was contained and logged', log.find(/process\(\/bin\/true\) exit callback raised/),
	/the exit callback fell over/);

check('a process with no executable is refused', loop.process(null, [], null, function() {}), null);
check('and one whose args are not an array', loop.process('/bin/true', '-c', null, function() {}), null);
check('a caller with nothing to say at exit still gets a real callback',
	(loop.process('/bin/true', [], null, null) != null), true);
check('so three were started in all', length(fakeLoop.processesRun()), 3);

// -------------------------------------------------------------------- guard
//
// The floor under everything this file did not wrap itself. On the router this
// is the difference between a raise in somebody else's callback and a restarted
// daemon; here it is a variable, and what is asserted is that it was installed,
// that it is called, and that a guard which raises does not escape.

fakeLoop.resetSignals();

let guarded = null;

check('the guard installs', loop.guard(function(e) { guarded = '' + e; }), true);
check('the module is holding one', (fakeLoop.guardHandler() != null), true);
check('and it runs when an exception reaches it', fakeLoop.fireGuard('boom'), true);
check('with the exception it was handed', guarded, 'boom');
says('the guard says so in the log as well', log.find(/an exception reached the guard/), /boom/);

check('a guard that is not a function is refused', loop.guard('please'), false);

// The containment is asserted with something only a live loop could do
// afterwards - a timer armed before the raising guard still fires - rather than
// by this file merely reaching its last line. It is the one assertion here
// whose failure mode is a probe that dies rather than a probe that says WRONG,
// so it is deliberately not the last thing in the file.
fakeLoop.resetTimers();

let afterGuard = 0;

loop.timer(1000, function() { afterGuard++; });

check('THE GUARD ITSELF NEVER RAISES - it is the last frame before uloop_end',
	loop.guard(function(e) { die('the guard fell over'); }) && fakeLoop.fireGuard('again'), true);
check('AND THE TIMER ARMED BEFORE IT STILL FIRES', fakeLoop.advance(1000), 1);
check('exactly once', afterGuard, 1);

// ------------------------------- a module whose handle raises, and the fence
//
// O57's sibling, and the reason `rearming`'s THREE HANDLE METHODS are wrapped:
// they used to be the one place in this file where a raise from an injected
// uloop crossed the api boundary. The re-arm inside the callback always had a
// try of its own; `set`, `cancel` and `remaining` on the handle a CALLER holds
// did not. Found by a T30 critic and proved here with a module built for it -
// no fault hook in the fake is needed, because section 4's fourth convention
// hands this file whatever object a probe likes.

let hostile = {
	init: () => true,
	run: () => 0,
	done: () => null,
	timer: function(ms, cb) {
		return {
			set: function(next) { die('the module raised inside set()'); },
			cancel: function() { die('the module raised inside cancel()'); },
			remaining: function() { die('the module raised inside remaining()'); }
		};
	}
};

check('a module can be handed over whole', loop.attach({ uloop: hostile }), true);

let angry = loop.rearming(1000, function() {});

check('and rearming still answers a handle', type(angry), 'object');

// The call is made inside a try HERE so the probe can tell "it answered null"
// from "it raised at me". Without that, an unfenced handle takes this file down
// on the first line and the assertion below never prints at all - which reads
// to `scripts/teeth.mjs` as a failure somewhere else, and a case that cannot
// name the assertion it breaks proves nothing.
function answered(fn) {
	try {
		return fn();
	}
	catch (e) {
		return 'RAISED: ' + e;
	}
}

check('SET DOES NOT RAISE ACROSS THE BOUNDARY - it answers null',
	answered(() => angry.set(500)), null);
says('and says which call it contained', log.find(/loop.rearming.set raised/),
	/the module raised inside set/);
check('CANCEL DOES NOT EITHER', answered(() => angry.cancel()), null);
says('with its own label', log.find(/loop.rearming.cancel raised/),
	/the module raised inside cancel/);
check('NOR REMAINING', answered(() => angry.remaining()), null);
says('with its own label too', log.find(/loop.rearming.remaining raised/),
	/the module raised inside remaining/);

loop.attach({ uloop: fakeLoop });

report();
