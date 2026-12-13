// §4.13, wired the way a daemon wires it: `bm.api.ubus` as the bus,
// `bm.api.shell`'s injected runner as the shell, `bm.api.loop` on the virtual
// clock. Nothing here is a stub built in this file - the point of the file is
// that the four api modules fit together, so `procd.attach({bus: api})` takes
// the module itself and `procd.running()` reaches `fakes/procd.uc`'s instance
// table through a real `bm.api.ubus.call`.
//
// WHAT THIS PROBE IS NOT EVIDENCE FOR (the D47 rule, and `api/procd.uc`'s
// header lists the same four):
//
//   1. NOTHING IS SPAWNED. `api/shell`'s recorder logs the argv and answers an
//      armed status, so "`/etc/init.d/firewall reload` reloads the firewall" is
//      not asserted anywhere below - what is asserted is the exact argv, and
//      that `('firewall','stop')` never became one. That `stop` would be
//      `fw4 flush` is `firewall4-src/root/etc/init.d/firewall:20-22` into
//      `firewall4-src/root/sbin/fw4:58-69`, read in the header, not run here.
//
//   2. `running()` READS A TABLE THIS PROCESS WROTE. That only services
//      registered through `service set` appear in procd's real one
//      (`service_handle_list`, `procd-src/service/service.c:514-544`) is the
//      whole reason an absent name answers `null`, and it is unprovable without
//      a procd.
//
//   3. NOTHING FORKS. `deferRestart` is asserted as the argv and the environment
//      `uloop.process` was handed, never as a restart.

import * as procd from 'bm.api.procd';
import * as ubus from 'bm.api.ubus';
import * as shell from 'bm.api.shell';
import * as loop from 'bm.api.loop';
import * as log from 'bm.lib.log';

import * as fakeBus from 'ubus';
import * as fakeShell from 'shell';
import * as fakeLoop from 'uloop';
import * as fakeProcd from 'procd';

import { check, says, report } from 'probe';

log.capture();

// ------------------------------------------------------------- the wiring
//
// The three modules `api/procd` builds on, each attached to its own fake. Only
// the bus is injected into `api/procd` itself: `api/shell` and `api/loop` are
// imported (api may import api) and are attached at their own doors, which is
// what a daemon does too.

check('the bus module attaches to its own fake', ubus.attach({ ubus: fakeBus }), true);
check('and connects', ubus.connect(2), true);
check('the shell recorder attaches', shell.attach(fakeShell), true);
check('the loop attaches to the virtual clock', loop.attach({ uloop: fakeLoop }), true);

check('bm.api.ubus IS a bus by api/procd.busUsable', procd.busUsable(ubus), true);
check('and api/procd takes it', procd.attach({ bus: ubus }), true);
check('an object with no call() is refused', procd.attach({ bus: { subscribe: 1 } }), false);
check('and so is a bare call', procd.attach(null), false);
says('the refusal names the shape a bus has', log.find(/procd.attach refused/),
	/call\(object, method, args\) and subscribe\(object, cb\)/);

// ------------------------------------------------- the per-service verb table
//
// §4's eighth convention [K7]. The refusal is a POLICY refusal, so it is
// `{ok:false, reason}` and never null (§4's second convention), and the thing
// that matters most about it is not the answer - it is that no argv was built
// and nothing was handed to a shell.

fakeShell.resetLog();
fakeShell.setRun(0);

let stopped = procd.service('firewall', 'stop');

check('service(firewall, stop) IS REFUSED', stopped.ok, false);
check('in §4.13\'s own words', stopped.reason, 'verb not allowed for service');
check('and a refusal by policy is never null', stopped.code, null);
check('NOTHING WAS SPAWNED, which is the half that matters', length(fakeShell.runsAsked()), 0);

let reloaded = procd.service('firewall', 'reload');

check('service(firewall, reload) runs', reloaded.ok, true);
check('with the init script\'s own exit code', reloaded.code, 0);
check('one command was spawned', length(fakeShell.runsAsked()), 1);
check('AND IT IS /etc/init.d/firewall reload',
	sprintf('%J', fakeShell.runsAsked()[0].argv),
	sprintf('%J', [ '/etc/init.d/firewall', 'reload' ]));
check('with a timeout, because every call through api/shell carries one',
	fakeShell.runsAsked()[0].timeoutMs, 30000);

// The rest of the table, each row a different service so that one service's
// list can never stand in for another's.
check('dnsmasq may reload', procd.service('dnsmasq', 'reload').ok, true);
check('and dnsmasq may restart, which firewall may not', procd.service('dnsmasq', 'restart').ok, true);
check('network may reload', procd.service('network', 'reload').ok, true);
check('but network may not stop', procd.service('network', 'stop').reason, 'verb not allowed for service');
check('rpcd may reload', procd.service('rpcd', 'reload').ok, true);
check('but rpcd may not restart', procd.service('rpcd', 'restart').reason, 'verb not allowed for service');
check('bm-agent may be stopped', procd.service('bm-agent', 'stop').ok, true);
check('and enabled', procd.service('bm-agent', 'enable').ok, true);
check('bm-wanbind too', procd.service('bm-wanbind', 'disable').ok, true);

// THE TABLE IS MATCHED BY EQUALITY, and these two rows are the whole of what
// stands between [K7] and the one comparison mistake that would breach it:
// `start` is a SUBSTRING of `restart`, which dnsmasq carries, and `reload` is a
// PREFIX of `reloaded`. Every other refusal below fails a prefix and a
// substring test as well as an equality test, so without these two a prefix or
// substring comparison passes the whole probe.
check('DNSMASQ MAY NOT BE STARTED - start is a substring of the restart it does carry',
	procd.service('dnsmasq', 'start').reason, 'verb not allowed for service');
check('AND FIREWALL MAY NOT BE reloaded - reload is a prefix of it',
	procd.service('firewall', 'reloaded').reason, 'verb not allowed for service');

// A service NOT in the table has no allowed verbs at all - which is the answer
// for every service on the router this tree has no business driving.
check('a service the table does not name is refused whatever the verb',
	procd.service('mwan3', 'reload').reason, 'verb not allowed for service');
check('an init verb that exists but is not on any row is refused',
	procd.service('bm-agent', 'running').reason, 'verb not allowed for service');
check('and so is a verb that is not a verb', procd.service('bm-agent', 'destroy').reason,
	'verb not allowed for service');
check('a name that is not a string is refused rather than rendered',
	procd.service(null, 'reload').reason, 'verb not allowed for service');

// The two failure shapes a caller has to tell apart: the init script ran and
// said no, and the init script could not be run at all.
fakeShell.resetLog();
fakeShell.setRun(3);

let angry = procd.service('bm-agent', 'restart');

check('a non-zero exit is not ok', angry.ok, false);
check('but the code is reported rather than swallowed', angry.code, 3);
says('and the reason names the command and the status', angry.reason, /bm-agent restart exited 3/);

fakeShell.setRun(null);

let unrun = procd.service('bm-agent', 'restart');

check('a shell that answered nothing is not ok either', unrun.ok, false);
check('AND ITS CODE IS null, which is the difference from the row above', unrun.code, null);
says('the reason says the command could not be run', unrun.reason, /could not be run/);

fakeShell.setRun(0);

// ------------------------------------------------------------- serviceAsync
// Real ucode executes this API with task delivery doubles, not a live init.d.
fakeLoop.resetTimers();
fakeShell.resetLog();
let asyncHandles = [];
loop.attach({ uloop: {
	timer: fakeLoop.timer,
	task: function(fn, cb) {
		let handle = fakeLoop.task(fn, cb);
		push(asyncHandles, handle);
		return handle;
	}
} });
let asyncAnswers = [];
let asyncStart = procd.serviceAsync('firewall', 'reload', value => push(asyncAnswers, value));
check('ASYNC SERVICE start is an envelope, not the verb result', asyncStart.ok, true);
check('async service succeeds with the original result envelope', sprintf('%J', asyncAnswers[0]),
	sprintf('%J', { ok: true, code: 0, reason: null }));
check('async service runs exactly one external init.d call', length(fakeShell.runsAsked()), 1);
check('async service retains the 30 second direct-child timeout', fakeShell.runsAsked()[0].timeoutMs, 30000);
check('async task never calls the inherited bus', asyncHandles[0].sawBusCall, false);
check('inline answer cancels its finished watchdog', fakeLoop.advance(1000), 0);

for (let code in [ -9, 7, null ]) {
	fakeShell.setRun(code);
	let values = [];
	procd.serviceAsync('firewall', 'reload', value => push(values, value));
	check('async failed or unread service status is retained: ' + sprintf('%J', code), values[0].code, code);
	check('async failed or unread service is never successful: ' + sprintf('%J', code), values[0].ok, false);
	check('async service calls back once: ' + sprintf('%J', code), length(values), 1);
}
fakeShell.setRun(0);
let callsBefore = length(fakeShell.runsAsked()), refusedAnswers = [];
check('async firewall stop is refused before task spawn',
	procd.serviceAsync('firewall', 'stop', value => push(refusedAnswers, value)).ok, false);
check('async refusal retains the service allowlist reason', refusedAnswers[0].reason, 'verb not allowed for service');
check('async refusal made no shell call', length(fakeShell.runsAsked()), callsBefore);

let pending = fakeProcd.serviceTaskDouble(), pendingAnswers = [];
loop.attach({ uloop: { timer: fakeLoop.timer, task: pending.task } });
check('pending async service starts without calling the shell on the parent',
	procd.serviceAsync('firewall', 'reload', value => push(pendingAnswers, value)).ok, true);
check('a running task is not fabricated into success', fakeLoop.advance(1000), 1);
check('a running task has not called back', length(pendingAnswers), 0);
check('the parent has made no external call while pending', length(fakeShell.runsAsked()), callsBefore);
pending.finish();
fakeLoop.advance(1000);
check('finished-without-output reports failure once', length(pendingAnswers), 1);
check('finished-without-output is not success', pendingAnswers[0].ok, false);
says('finished-without-output has an explicit reason', pendingAnswers[0].reason, /ended without answering/);
pending.answer({ ok: true, code: 0, reason: null });
check('a late answer cannot overwrite the latched failure', length(pendingAnswers), 1);
check('finished-without-output cancels the polling timer', fakeLoop.advance(1000), 0);

let late = fakeProcd.serviceTaskDouble(), lateAnswers = [];
loop.attach({ uloop: { timer: fakeLoop.timer, task: late.task } });
procd.serviceAsync('firewall', 'reload', value => push(lateAnswers, value));
late.raiseFinished(true);
fakeLoop.advance(2000);
check('an unread child exit is not a fabricated completion', length(lateAnswers), 0);
late.raiseFinished(false);
late.run();
late.finish();
check('a real delayed answer wins and is delivered once', length(lateAnswers), 1);
check('the delayed body did exactly one service call', length(fakeShell.runsAsked()), callsBefore + 1);
check('the delayed answer cancels polling', fakeLoop.advance(1000), 0);

for (let malformed in [ null, {}, { ok: true }, { ok: true, code: -9, reason: null },
	{ ok: false, code: 0, reason: 'bad' }, { ok: false, code: '7', reason: 'bad' } ]) {
	let controlled = fakeProcd.serviceTaskDouble(), values = [];
	loop.attach({ uloop: { timer: fakeLoop.timer, task: controlled.task } });
	procd.serviceAsync('firewall', 'reload', value => push(values, value));
	controlled.answer(malformed);
	controlled.answer({ ok: true, code: 0, reason: null });
	check('malformed child result is never success: ' + sprintf('%J', malformed), values[0].ok, false);
	check('malformed child result settles once: ' + sprintf('%J', malformed), length(values), 1);
}
let unavailable = fakeProcd.serviceTaskDouble(), unavailableAnswers = [];
loop.attach({ uloop: { timer: () => null, task: unavailable.task } });
check('exit-watchdog refusal is a start failure',
	procd.serviceAsync('firewall', 'reload', value => push(unavailableAnswers, value)).ok, false);
check('exit-watchdog refusal starts no unobservable child', unavailable.starts(), 0);
check('exit-watchdog refusal calls back once', length(unavailableAnswers), 1);
loop.attach({ uloop: { timer: fakeLoop.timer, task: () => null } });
let unstartedAnswers = [];
check('task refusal is a start failure',
	procd.serviceAsync('firewall', 'reload', value => push(unstartedAnswers, value)).ok, false);
check('task refusal calls back once', length(unstartedAnswers), 1);
check('task refusal cancels its reserved watchdog', fakeLoop.advance(1000), 0);
loop.attach({ uloop: fakeLoop });
let raisedCallbacks = 0;
check('a raising refusal callback cannot cross the API boundary',
	procd.serviceAsync('firewall', 'stop', function(value) { raisedCallbacks++; die('callback failed'); }).ok, false);
check('a raising callback was still called only once', raisedCallbacks, 1);

// --------------------------------------------------------------- running()
//
// `null` is "not read" AND "procd has never heard of it", and both are
// deliberately not `false` [N6].

fakeProcd.reset();
fakeShell.resetLog();

let served = fakeBus.connect();
let serviceObject = fakeProcd.publish(served);

check('procd\'s service object is on the bus', (serviceObject !== null), true);

fakeProcd.seedService('bm-agent', { instance1: { running: true, pid: 4242 } });
fakeProcd.seedService('bm-pppoe', { instance1: { running: false } });
fakeProcd.seedService('bm-guard', {});

check('a service with a running instance answers true', procd.running('bm-agent'), true);
check('a service whose instances are all stopped answers false', procd.running('bm-pppoe'), false);
check('a service procd knows with no instances at all answers false', procd.running('bm-guard'), false);
check('RUNNING(mwan3) ANSWERS null - procd has never been told about it',
	procd.running('mwan3'), null);
check('the list was asked for one name, not for every service on the router',
	sprintf('%J', fakeProcd.listsAsked()[0]), sprintf('%J', 'bm-agent'));
check('a name that could not be an init script is refused before the bus is asked',
	procd.running('Not A Service'), null);
says('and it says which name it refused', log.find(/procd.running refused/), /Not A Service/);
check('NOT ONE OF THOSE FORKED - running() never spawns anything',
	length(fakeShell.runsAsked()), 0);

// A bus that is not answering is "not read", which is the same null for a
// different reason - and the reason is in the log rather than in the value.
fakeBus.lose();

check('a silent bus answers null', procd.running('bm-agent'), null);

fakeBus.restore();

check('and the answer comes back when the bus does', procd.running('bm-agent'), true);

// With no bus attached at all - `bmctl` and rpcd's ctl/status, which run no
// loop and attach nothing - the answer is null and nothing raises.
check('the bus can be taken away', procd.attach({ bus: null }), true);
check('with no bus attached, running() is null', procd.running('bm-agent'), null);

// The bus is somebody else's object, and §4's first convention is about this
// file's boundary rather than about the one module it expects to be handed.
let angryBus = {
	call: function(object, method, args) { die('the bus went away mid-call'); },
	subscribe: function(object, cb) { return null; }
};

check('a bus that raises is still a bus by the shape check', procd.attach({ bus: angryBus }), true);
check('AND A RAISE IN IT ANSWERS null RATHER THAN CROSSING THE BOUNDARY',
	procd.running('bm-agent'), null);
says('with the reason in the log', log.find(/procd.running\(bm-agent\): the bus call raised/),
	/the bus went away mid-call/);

// procd writes `running` with `blobmsg_add_u8` (`procd-src/service/instance.c:1676`) and ucode
// converts it through `blob_to_ucv`'s ONE boolean arm (`ucode-src/lib/ubus.c:328-329`), which
// has no INT8 case: `=== true` is the only comparison that is not a guess about
// libubox. `1 == true` IS true on this build (D40), so a loose comparison would
// be fooled by exactly the reply a wrong alias would produce.
let rogueRunning = 1;

let rogueBus = {
	call: function(object, method, args) {
		return { ok: true, data: { 'bm-agent': { instances: { i1: { running: rogueRunning } } } } };
	},
	subscribe: function(object, cb) { return null; }
};

check('a bus answering a shape procd cannot send is still a bus', procd.attach({ bus: rogueBus }), true);
check('AN INT 1 IS NOT A RUNNING INSTANCE - only procd\'s own boolean is',
	procd.running('bm-agent'), false);

rogueRunning = 'true';

check('and neither is the STRING true, which is what jsonfilter would have handed a shell script',
	procd.running('bm-agent'), false);

rogueRunning = true;

check('the real boolean is', procd.running('bm-agent'), true);

check('and the bus goes back on', procd.attach({ bus: ubus }), true);

// -------------------------------------------------------------- coalescer
//
// `pppoe/service.uc:253-278`'s shape, on `api/loop`'s timers: the first request
// runs at once, everything that arrives while the window is open is folded into
// one run at the end of it, and the window opens when the previous run FINISHED.

fakeLoop.resetTimers();

let runs = 0;
let fold = procd.coalescer(function() { runs++; }, 3000);

check('the first request runs at once', fold.soon(), true);
check('and fn ran', runs, 1);
check('nothing is owed yet', fold.pending(), false);

check('the second is folded', fold.soon(), false);
check('the third', fold.soon(), false);
check('the fourth', fold.soon(), false);
check('the fifth', fold.soon(), false);
check('four requests are owed', fold.pending(), true);
check('and fn has still run once', runs, 1);

check('the window closes on the clock', fakeLoop.advance(3000), 1);
check('A BURST OF FIVE COST TWO RUNS, NOT FIVE', runs, 2);
check('and nothing is owed after it', fold.pending(), false);

check('the quiet window closes too', fakeLoop.advance(3000), 1);
check('without running fn again', runs, 2);
check('and leaves nothing armed', fakeLoop.pending(), 0);
check('so the next request is a leading edge again', fold.soon(), true);
check('which ran', runs, 3);

check('a request inside the new window is folded', fold.soon(), false);
check('flush() runs the pending burst now', fold.flush(), true);
check('AND THE WINDOW IT INTERRUPTED WAS CANCELLED - one is armed afterwards, not two',
	fakeLoop.pending(), 1);
check('so fn ran without the clock moving', runs, 4);
check('and flush() with nothing owed answers false', fold.flush(), false);
check('which ran nothing', runs, 4);

// The leading edge is NOT inside a uloop callback, so `api/loop`'s fence is not
// what contains an exception there - this file's own try/catch is, and §4's
// first convention holds for both roads.
let broken = procd.coalescer(function() { die('the coalesced call fell over'); }, 1000);

check('a fn that raises on the leading edge still answers', broken.soon(), true);
says('and the raise is logged', log.find(/coalescer: the coalesced call raised/),
	/the coalesced call fell over/);
check('the window was still opened, so the next request folds', broken.soon(), false);
check('and the timer is armed', fakeLoop.advance(1000), 1);

check('a coalescer with no function is refused', procd.coalescer(null, 1000), null);

// A DELAY THAT IS NOT A DELAY FALLS BACK TO §4.13's THREE SECONDS rather than
// disabling the window: `coalescer(fn, 0)` arms a window that closes on any
// advance and a negative one makes `loop.timer` answer null, after which
// `armed` stays null and every request is a leading edge - a coalescer that
// coalesces nothing, silently.
fakeLoop.resetTimers();

let zeroRuns = 0;
let zero = procd.coalescer(function() { zeroRuns++; }, 0);

check('the leading edge runs', zero.soon(), true);
check('and the one after it is folded, so a 0 ms window is not an open door', zero.soon(), false);
check('two seconds is not enough to close the default window', fakeLoop.advance(2000), 0);
check('and fn has run once for the whole of it', zeroRuns, 1);
check('the third second closes it', fakeLoop.advance(1000), 1);
check('which ran the folded burst', zeroRuns, 2);

// THE BURST A RUN OF fn ASKS FOR IS FOLDED, NOT RECURSED INTO. The window is
// armed AFTER `fn` returns (that is the rule below), so for the whole of a run
// there is no armed timer - and a `soon()` from inside `fn` used to take the
// leading edge and call the run again from inside itself, one run and one
// orphaned timer per level, with `pending()` answering false all the way down.
// `api/firewall.reload()` runs behind this coalescer and a firewall reload has
// procd re-broadcast `config.change` on the `service` object below, so a reload
// that provokes a reload is this design's own wiring.
fakeLoop.resetTimers();

let deepRuns = 0;
let deepPending = false;
let deep = null;

deep = procd.coalescer(function() {
	deepRuns++;

	if (deepRuns < 5)
		deep.soon();

	deepPending = deep.pending();
}, 3000);

check('ONE REQUEST WHOSE fn ASKS FOR ANOTHER COSTS EXACTLY ONE RUN', deep.soon() && deepRuns, 1);
check('AND ARMS EXACTLY ONE WINDOW, not one per level', fakeLoop.pending(), 1);
check('pending() is honest while fn is still running', deepPending, true);
check('and the request fn made is owed rather than lost', deep.pending(), true);
check('the window closes on the clock and runs it', fakeLoop.advance(3000), 1);
check('twice in all, which is one run per window and not a recursion', deepRuns, 2);

// flush() FROM INSIDE fn IS FALSE, for the same reason: the burst is already
// owed to the window that is about to open, and running it now would be the
// recursion above by another door.
fakeLoop.resetTimers();

let innerFlush = 'never asked';
let flushRuns = 0;
let selfFlush = null;

selfFlush = procd.coalescer(function() {
	flushRuns++;

	if (flushRuns == 1) {
		selfFlush.soon();
		innerFlush = selfFlush.flush();
	}
}, 1000);

check('the leading edge ran', selfFlush.soon(), true);
check('AND flush() FROM INSIDE fn ANSWERED FALSE RATHER THAN RUNNING IT AGAIN', innerFlush, false);
check('so fn ran once', flushRuns, 1);
check('and the owed request runs when the window closes', fakeLoop.advance(1000), 1);
check('twice in all', flushRuns, 2);

// THE WINDOW OPENS WHEN THE PASS FINISHED, not when it started - §4.13's own
// rule, and the reason `bm/pppoe/service.uc:243-246` gives is that a reload of
// a large config can outlast the window. A pass that costs four virtual seconds
// is what tells the two apart; armed before `fn`, this window would already be
// overdue by the time the pass ended.
fakeLoop.resetTimers();

let slowRuns = 0;
let slow = procd.coalescer(function() { slowRuns++; fakeLoop.spend(4000); }, 3000);

// A pass costs virtual time only inside the loop, so the leading edge is taken
// from a timer rather than by hand.
loop.timer(0, function() { slow.soon(); });

check('the pass ran on the loop', fakeLoop.advance(0), 1);
check('and fn ran once', slowRuns, 1);
check('THE CLOCK IS WHERE THE FOUR-SECOND PASS LEFT IT', fakeLoop.now(), 4000);
check('a request during the window is folded', slow.soon(), false);
check('AND THE WINDOW IS NOT OVERDUE - it opened when the pass FINISHED, not when it started',
	fakeLoop.advance(2999), 0);
check('so fn has still run once', slowRuns, 1);
check('three seconds after the pass ended closes it', fakeLoop.advance(1), 1);
check('and runs the burst', slowRuns, 2);

// ------------------------------------------------------------ deferRestart
//
// What `packages/bm-agent/Makefile:186-191` runs in postinst, as a uloop child:
// the caller is the service being restarted and has to answer first.

fakeLoop.resetProcesses();

let deferred = procd.deferRestart('bm-agent', 3);

check('the deferred restart started', deferred.ok, true);
check('one child was started', length(fakeLoop.processesRun()), 1);
check('THE EXECUTABLE IS /bin/sh AND IS NOT REPEATED IN THE ARGUMENTS',
	fakeLoop.processesRun()[0].executable, '/bin/sh');
check('AND THE ARGV IS EXACTLY sh -c sleep 3; /etc/init.d/bm-agent restart',
	sprintf('%J', fakeLoop.processesRun()[0].args),
	sprintf('%J', [ '-c', 'sleep 3; /etc/init.d/bm-agent restart' ]));
check('the child is given a PATH, because uloop.process gives it no environment at all',
	(type(fakeLoop.processesRun()[0].env) == 'object') ? fakeLoop.processesRun()[0].env.PATH : null,
	'/usr/sbin:/sbin:/usr/bin:/bin');
check('and the delay it was asked for is reported back', deferred.delaySec, 3);

check('THE VERB TABLE APPLIES HERE TOO - firewall may not be restarted this way',
	procd.deferRestart('firewall', 3).reason, 'verb not allowed for service');
check('a service the table does not name is refused',
	procd.deferRestart('mwan3', 3).reason, 'verb not allowed for service');

// THE BUILDER'S ANSWER IS A REFUSAL NOW AND NOT A null. `api/shell_argv`'s
// `deferredRestart` refuses a delay outside 1..600 with `{ok:false,
// reason:'bad-argument', detail}` (`api/shell_argv.uc:376-378`), and the rows
// below are what says this file carried that refusal up rather than
// mistaking it for something else: a write always answers a shape with `ok`
// (`packages/docs/layers.md#anchor:api-answers`), and the reason has to name
// the road it was refused on, because the reason is the only thing an operator
// reading `logread` gets. `argv was refused` is the argv road; `uloop.process
// would not start` is the road where the argv was fine and the child was not
// started, and a caller cannot tell those two apart if the first answers with
// the second's sentence.
let zeroDelay = procd.deferRestart('bm-agent', 0);
let hugeDelay = procd.deferRestart('bm-agent', 9000);

check('a delay outside 1..600 is refused by the builder', zeroDelay.ok, false);
check('and so is one past the ceiling, whatever the reason it gives', hugeDelay.ok, false);
says('and says so - the ARGV was refused, which is not the same event as a child that would not start',
	hugeDelay.reason, /argv was refused/);
check('none of those four started anything', length(fakeLoop.processesRun()), 1);

// The child could not be started AT ALL - `uc_uloop_process` `err_return`s and
// answers null (`ucode-src/lib/uloop.c:1012-1017`) - which is not the same event as a refusal
// by the table, and a caller that read it as one would report a restart it
// never asked for.
check('a uloop that will not start a process is attached',
	loop.attach({ uloop: { timer: fakeLoop.timer, process: function(exe, args, env, cb) { return null; } } }),
	true);

let unstarted = procd.deferRestart('bm-agent', 3);

check('THE DEFERRED RESTART REPORTS IT RATHER THAN CLAIMING SUCCESS', unstarted.ok, false);
says('and names what it could not start', unstarted.reason, /would not start/);

check('the loop goes back on', loop.attach({ uloop: fakeLoop }), true);

// -------------------------------------------------------- onServiceEvent
//
// procd's own `service` object is the channel: `instance.stop` carries
// `{service, instance}` and `config.change` carries `{config}` - two shapes on
// one channel, which is why the handler is given the type as well.

procd.forgetHandlers();

let seen = [];

let armed = procd.onServiceEvent(function(kind, data) {
	push(seen, kind + ':' + (data.instance ? data.instance : data.config));
});

check('the subscription was made', armed.ok, true);
check('and it says so', armed.subscribed, true);

serviceObject.notify('instance.stop', { service: 'bm-agent', instance: 'instance1' });
serviceObject.notify('config.change', { config: 'bm_wanbind' });

check('INSTANCE.STOP WAS DELIVERED, with the instance from its own data shape',
	sprintf('%J', seen[0]), sprintf('%J', 'instance.stop:instance1'));
check('AND CONFIG.CHANGE, with the package from its',
	sprintf('%J', seen[1]), sprintf('%J', 'config.change:bm_wanbind'));

serviceObject.notify('instance.respawn', { service: 'bm-pppoe', instance: 'instance1' });
serviceObject.notify('instance.fail', { service: 'bm-pppoe', instance: 'instance1' });

check('respawn and fail are on the list too', length(seen), 4);

// Every `service event` also produces an `event.trigger` notify
// (`procd-src/service/service.c:783`), and a handler that acted on it would act
// on everything twice.
serviceObject.notify('event.trigger', { type: 'config.change', data: { package: 'bm_agent' } });

check('EVENT.TRIGGER IS NOT ONE OF THE FOUR AND WAS IGNORED', length(seen), 4);

// One subscription for the whole process however many handlers: a second
// subscriber on `service` would deliver every notify twice.
let second = procd.onServiceEvent(function(kind, data) { push(seen, 'second:' + kind); });

check('a second handler joins the same subscription', second.ok, true);

serviceObject.notify('instance.stop', { service: 'bm-guard', instance: 'instance1' });

check('and both handlers ran ONCE for one notify', length(seen), 6);

// A handler that raises costs its own notification and not the others'.
procd.forgetHandlers();

let after = 0;

procd.onServiceEvent(function(kind, data) { die('the event handler fell over'); });
procd.onServiceEvent(function(kind, data) { after++; });

serviceObject.notify('instance.fail', { service: 'bm-agent', instance: 'instance1' });

check('THE HANDLER AFTER THE RAISING ONE STILL RAN', after, 1);
says('and the raise was logged with the event that caused it',
	log.find(/onServiceEvent handler raised on instance.fail/), /the event handler fell over/);

// ATTACHING A DIFFERENT BUS REMOVES THE OLD SUBSCRIPTION, it does not merely
// forget it. `api/ubus.subscribe`'s handle carries a real `remove`
// (`api/ubus.uc:973`); dropped by assignment alone the old subscriber stays
// registered on a bus that is still alive and keeps firing into `onNotify` for
// the life of the process - open item O34's shape. `handlers` is deliberately
// not cleared by `attach`, which is what makes the leak visible here.
procd.forgetHandlers();

let leaks = 0;

procd.onServiceEvent(function(kind, data) { leaks++; });
serviceObject.notify('instance.stop', { service: 'bm-agent', instance: 'instance1' });

check('the handler saw the notify', leaks, 1);
check('another bus is attached', procd.attach({ bus: angryBus }), true);

serviceObject.notify('instance.stop', { service: 'bm-agent', instance: 'instance1' });

check('AND THE OLD SUBSCRIPTION IS OFF THE BUS, not just out of this file', leaks, 1);
check('the real bus goes back on', procd.attach({ bus: ubus }), true);

// A LOST BUS IS NOT A PERMANENT DEAFNESS. `api/ubus` bumps its epoch inside
// `noteLost` and then reports the loss through `onLost`, so every handle made
// before it is stale by design. A daemon attaches the `api/ubus` MODULE once,
// so `attach`'s bus comparison never fires again across a reconnect: without
// the `onLost` hook this file kept answering `subscribed:true` for a
// registration pointing into a freed `struct ubus_context`.
//
// WHAT THIS DOES NOT PROVE: `fakes/ubus.uc`'s `lose()` is a module flag, so a
// subscriber taken before it still works afterwards and no assertion here is
// evidence that events resume on the router. What is asserted is that this file
// stops claiming a subscription it no longer has.
procd.forgetHandlers();
procd.onServiceEvent(function(kind, data) { });

fakeBus.lose();
ubus.call('service', 'list', {});

check('the bus reported the loss', ubus.stats().lost > 0, true);
says('the loss is announced rather than swallowed', log.find(/procd: the bus was lost/),
	/could not be re-made/);
check('AND onServiceEvent NO LONGER CLAIMS TO BE SUBSCRIBED',
	procd.onServiceEvent(function() {}).subscribed, false);

fakeBus.restore();

check('when the bus comes back a fresh subscription is made',
	procd.onServiceEvent(function() {}).subscribed, true);

procd.forgetHandlers();

check('a handler that is not a function is refused', procd.onServiceEvent(null).ok, false);
check('with no bus attached, nothing is registered and it says so',
	procd.attach({ bus: null }) && procd.onServiceEvent(function() {}).subscribed, false);

report();
