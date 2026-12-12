// A clock the probe winds by hand, in place of uloop's.
//
// Deliberately not in ../stubs, for the same reason as the uci and fs beside
// it: the stub answers `null` to `timer()`, which is right for a syntax check
// and is why `schedule()` in bm-wanbind - the one thing in that daemon that
// runs by itself - had never been executed by anything. A probe cannot wait
// thirty seconds for a reconcile timer, and a probe that called `pass()`
// directly would prove the pass works and say nothing at all about whether it
// is ever armed, re-armed, or armed twice.
//
// So time is a number here and nothing advances it but `advance(ms)`. A timer
// is due when the clock reaches it; a callback that re-arms its own timer -
// which is exactly what `schedule()` does - is armed against the clock as it
// stood when the callback ran, so a probe can advance an hour and count the
// passes rather than guess at them.
//
// The export list matches ../stubs/uloop.uc name for name, because this file
// wins the search for every module a probe loads and a name missing here would
// break an import the stub satisfies.
//
// T07 gave `task()` a real body and `handle()` a registry behind it - see
// their own headers below for why `ubus.uc`'s call counter is imported here.

import { callCount as busCallCount } from 'ubus';

let clock = 0;
let live = [];

// A callback that re-arms itself with no delay would keep `advance` inside its
// own loop for as long as the probe was willing to wait. A real uloop has the
// same property and a real router has the same bug; here it is a number, so it
// stops and says so rather than hanging a check.
const FIRE_CAP = 10000;

// Whether `advance()` is currently winding the clock. Nothing else may wind it
// while it is: `advance` finishes by pushing the clock up to its own target, so
// a nested call used to be UNDONE by its caller and the clock ran BACKWARDS -
// after which every timer armed inside the nested call sat in the future of a
// rewound clock and `remaining()` answered a number no real uloop could give.
// A callback that wants to say "this pass took four seconds" uses `spend()`
// below, which is the only other writer of `clock` in this file.
let winding = false;

/** The virtual clock, in milliseconds since the probe started. */
export function now() {
	return clock;
};

/** How many timers are armed and waiting. */
export function pending() {
	let n = 0;

	for (let one in live) {
		if (one.armed)
			n++;
	}

	return n;
};

/** Forget every timer and put the clock back to zero. */
export function resetTimers() {
	clock = 0;
	live = [];
};

/**
 * Move the clock, firing what falls due, and answer how many fired.
 *
 * The count is the assertion worth writing: "one pass ran" and "five hundred
 * passes ran" are the difference between a daemon that folds a storm of
 * requests into one reconcile and one that does the whole thing per request,
 * and both leave the router in the same state afterwards.
 *
 * IT REFUSES RE-ENTRY rather than rewinding the clock, and the refusal is loud
 * for the same reason `FIRE_CAP` is: a probe that wound the clock from inside a
 * callback used to get its work silently undone by the outer call's last line.
 *
 * A CANCELLED TIMER STILL FIRES, and it fires into nothing - see `timer()`.
 * That is the C, not a shortcut here: the timeout is re-armed and the callback
 * is gone.
 */
export function advance(ms) {
	if (winding) {
		printf('  WRONG uloop.advance: called from inside a callback - use spend(ms) for time passing inside one\n');

		return 0;
	}

	let target = clock + ((type(ms) == 'int' && ms > 0) ? ms : 0);
	let fired = 0;
	let raised = null;

	winding = true;

	while (true) {
		let next = null;

		for (let one in live) {
			if (!one.armed || one.at > target)
				continue;

			if (next == null || one.at < next.at)
				next = one;
		}

		if (next == null)
			break;

		if (fired >= FIRE_CAP) {
			printf('  WRONG uloop.advance: %d timers fired without the clock reaching %d - a callback is re-arming itself with no delay\n', fired, target);
			break;
		}

		// The clock stands at the timer's own due time while its callback runs,
		// so a callback that re-arms for "thirty seconds from now" is armed
		// thirty seconds from when it was due rather than from wherever this
		// call was asked to finish. Getting that wrong makes every re-arming
		// timer drift towards the end of the window and hides a pass that is
		// running late. It is a MAXIMUM and not an assignment because `spend()`
		// may already have carried the clock past this timer's due time.
		if (next.at > clock)
			clock = next.at;

		next.armed = false;
		fired++;

		// `uc_uloop_timer_cb` runs whatever the timeout's state, and
		// `uc_uloop_cb_invoke` then returns at `ucode-src/lib/uloop.c:151-154` when the
		// callback was freed - the fire is real and the call is not.
		if (type(next.cb) != 'function')
			continue;

		try {
			next.cb();
		}
		catch (e) {
			raised = e;
			break;
		}
	}

	winding = false;

	if (clock < target)
		clock = target;

	if (raised != null)
		die('' + raised);

	return fired;
};

/**
 * Time passing INSIDE a callback, which is the one thing `advance()` cannot
 * express: a callback costs zero virtual milliseconds here, so "the window
 * opens when the pass FINISHED rather than when it started" - `api/procd`'s
 * coalescer rule, and `bm/pppoe/service.uc:243-246`'s - had no way to be told
 * from its opposite. A callback that calls `spend(4000)` is a pass that took
 * four seconds, and a timer armed after it is armed four seconds later.
 *
 * Only from inside a firing callback, and only forwards.
 */
export function spend(ms) {
	if (!winding || type(ms) != 'int' || ms <= 0)
		return false;

	clock += ms;

	return true;
};

function arm(state, timeout) {
	state.at = clock + ((type(timeout) == 'int' && timeout > 0) ? timeout : 0);
	state.armed = true;
	return true;
}

/**
 * One timer, with the three methods ucode's own hands back.
 *
 * `remaining()` answers -1 when the timer is not armed, which is what the C
 * module does and what "this timer is not waiting for anything" has to look
 * like: a probe that read 0 for both would call an unarmed timer due.
 *
 * `cb` must be callable - `uc_uloop_timer` refuses otherwise
 * (`ucode-src/lib/uloop.c:590-591`, `if (!ucv_is_callable(callback)) err_return(EINVAL);`),
 * answering `null` rather than silently arming a timer that fires into
 * nothing, which is what substituting a do-nothing default here would have
 * hidden.
 *
 * `cancel()` IS FINAL, AND `set()` AFTERWARDS IS A DEAD TIMER - the single most
 * expensive thing this fake used to get wrong. `uc_uloop_timer_cancel`
 * (`uloop.c:522-533`) is `uc_uloop_timeout_clear` (`:413-421`), whose second
 * statement is `uc_uloop_cb_free(&timer->cb);` (`:418`); that sets
 * `cb->obj = NULL` (`:113`) and drops the persistent reference. `set()` still
 * works afterwards - it needs only `uc_fn_thisval("uloop.timer")` (`:452`) and
 * answers `ucv_boolean_new(rv == 0)` (`:467`) - and the timeout is really
 * re-armed, so `uc_uloop_timer_cb` (`:536-541`) fires on time and
 * `uc_uloop_cb_invoke` reads `ucv_resource_value_get(cb->obj, 0)` (`:151`) off
 * a NULL `obj` and returns at `:152-154`. No exception, no log line, and a
 * handle that reports every success it was asked for. Dropping `cb` here is
 * what makes that failure visible to a probe: the timer still FIRES (see
 * `advance`), and nothing runs.
 */
export function timer(timeout, cb) {
	if (type(cb) != 'function')
		return null;

	let state = {
		at: 0,
		armed: false,
		cb: cb
	};

	push(live, state);

	if (type(timeout) == 'int' && timeout >= 0)
		arm(state, timeout);

	return {
		set: function(ms) { return arm(state, ms); },
		cancel: function() { state.armed = false; state.cb = null; return true; },
		remaining: function() { return state.armed ? (state.at - clock) : -1; }
	};
};

/**
 * The repeating one, re-armed from inside its own firing.
 *
 * A real `uloop.interval` is its own C entry point, not `timer()` re-arming
 * itself (`uc_uloop_interval`, `ucode-src/lib/uloop.c:1991-2013`) - but it validates `cb`
 * the identical way (`if (!ucv_is_callable(callback)) err_return(EINVAL);`,
 * `:2005-2006`), so that check belongs here rather than in `timer()`: the
 * closure this wraps `cb` in is always callable, so `timer()`'s own check
 * never sees a bad `cb` unless this one turns it away first.
 *
 * THE RE-ARM IS BEFORE THE CALLBACK, NOT AFTER, and that is the C rather than
 * a convenience: a `struct uloop_interval` is re-armed by libubox itself and
 * `uc_uloop_interval_cb` (`uloop.c:1952-1958`) only invokes the ucode callback,
 * so a callback that raises does NOT stop a real interval. Re-arming after
 * `cb()` here would have told a probe the opposite - and it is exactly the
 * failure `api/loop.rearming` exists to prevent, which is a thing a fake must
 * not hand out for free.
 */
export function interval(period, cb) {
	if (type(cb) != 'function')
		return null;

	let every = (type(period) == 'int' && period > 0) ? period : 0;
	let handle = null;

	handle = timer(every, function() {
		handle.set(every);
		cb();
	});

	return handle;
};

// The four whole-loop calls, each answering what the C answers rather than the
// `null` a stub would - T17, because `api/loop` types `init()` as a boolean and
// `done()` as "it ran", and against `null` for all four those two exports were
// indistinguishable from each other and from a failure.
//
//   `uc_uloop_init`  -> `ok_return(ucv_boolean_new(true))` (`ucode-src/lib/uloop.c:223-231`),
//                       or null with errno set when `uloop_init()` fails.
//   `uc_uloop_run`   -> `ok_return(ucv_int64_new(rv))` (`:266-281`), rv being
//                       `uloop_run_timeout(t)`: a signal number, or 0. Nothing
//                       runs here, so 0 - "the loop ended without a signal" - is
//                       the only honest answer, and a probe advances the clock
//                       by hand instead.
//   `uc_uloop_end`   -> `ok_return(NULL)` (`:358-364`), so NULL IS SUCCESS.
//   `uc_uloop_done`  -> `ok_return(NULL)` (`:382-388`), the same.
//
// The last two are the trap: a wrapper that reads their null as a failure would
// report every clean shutdown as a broken one.
//
// `run()` RECORDS THE TIMEOUT IT WAS HANDED and a probe reads it back through
// `lastRunTimeout()`. Discarding it made `api/loop.run`'s -1 default - "run
// until the loop ends", which is the whole of what a daemon's last line asks
// for - unassertable: a default of 0 is a daemon that returns from `run()` at
// once and exits at start-up, and against a bare `return 0` here the two are
// the same probe run.
let lastRun = null;

export function init() { return true; };
export function run(timeout) { lastRun = timeout; return 0; };
export function end() { return null; };
export function done() { return null; };

/** The `timeout` argument of the last `run()`, or null if it was never called. */
export function lastRunTimeout() {
	return lastRun;
};

// -------------------------------------------------------------- fd registry
//
// What this process currently has open, in `handle()`'s own sense - not a
// real descriptor table, just the set of numbers a probe has told this fake
// about. It exists for one reason: `task()` below needs something to hand its
// child that stands for "the fds the parent had at fork time", and a set this
// file tracks is the only way to make that a fact a probe can check rather
// than a property it has to take on faith.
let fds = {};

/**
 * `uc_uloop_handle` (`ucode-src/lib/uloop.c:822-845`): THREE refusals, not two, all before a
 * handle is ever allocated. A non-integer `fd` (`get_fd`, `:741-780` - this
 * fake skips the `.fileno()`-callable branch nothing here needs) is
 * `err_return(errno)` at `:833-834`; a NO-FLAGS registration is
 * `if (f == 0 || f > (uint64_t)UINT_MAX) err_return(EINVAL);` (`:841-842`),
 * which this fake used to accept while its own header claimed to model the
 * refusals; and a non-callable `cb` is `err_return(EINVAL)` (`:844-845`).
 * A handle registered for no events would never be called on the router, which
 * is the same class of silence as a cancelled timer that reports success.
 */
export function handle(fd, cb, flags) {
	if (type(fd) != 'int' || fd < 0)
		return null;

	if (type(flags) != 'int' || flags < 1)
		return null;

	if (type(cb) != 'function')
		return null;

	fds[fd] = { cb: cb, flags: flags };

	return {
		delete: function() { delete fds[fd]; return true; }
	};
};

/** Every fd currently registered through `handle()`, sorted ascending. */
export function openFds() {
	let out = [];
	for (let key in fds)
		push(out, int(key));
	return sort(out);
};

// ------------------------------------------------------ processes and signals
//
// T17 gave these two bodies, for the same reason T07 gave `task()` one: a stub
// answering `null` proves that a caller COMPILES and says nothing at all about
// what it asked the router to run. `api/procd.deferRestart` is the whole of the
// upgrade's deferred restart and its only observable is the argv it hands to
// `uloop.process`; against a `null` that argv was unasserted.

let spawned = [];

/**
 * `uc_uloop_process(executable, args, env, cb)` - `ucode-src/lib/uloop.c:999-1061`.
 *
 * The refusals are the C's own, all four in one condition
 * (`:1012-1017`, `err_return(EINVAL)`): a non-string executable, an `args` that
 * is present and not an array, an `env` that is present and not an object, and
 * a callback that is not callable. `null` for `args`/`env` is legal there -
 * `(arguments && …)` only checks a value that was given - and is legal here.
 *
 * Nothing forks. What is recorded is what the router would have `execvpe`'d
 * (`:1049-1050`): argv[0] is the EXECUTABLE itself (`argp[0] = ucv_to_string(vm,
 * executable)`, `:1031`) with `args` appended after it (`:1033-1034`), and the
 * environment is exactly `env` and nothing inherited (`envp` is sized and filled
 * from that object alone, `:1026`, `:1038-1047`). Both are recorded verbatim so
 * a probe can assert the argv a caller built rather than the argv it meant.
 *
 * The exit callback is NOT invoked here: a real one fires when the child ends,
 * which is a thing that happens later or not at all. `exitProcess()` below is
 * how a probe says "and then it ended", so that "the callback ran" and "the
 * process was started" stay two different assertions.
 */
export function process(executable, args, env, cb) {
	if (type(executable) != 'string')
		return null;

	if (args != null && type(args) != 'array')
		return null;

	if (env != null && type(env) != 'object')
		return null;

	if (type(cb) != 'function')
		return null;

	let entry = {
		executable: executable,
		args: (args != null) ? args : [],
		env: env,
		cb: cb,
		ended: false
	};

	push(spawned, entry);

	return {
		pid: function() { return 1000 + length(spawned); },
		delete: function() { entry.ended = true; return true; }
	};
};

/** Every process started, oldest first: `{executable, args, env}` per entry. */
export function processesRun() {
	let out = [];

	for (let one in spawned)
		push(out, { executable: one.executable, args: one.args, env: one.env });

	return out;
};

/**
 * "And then the child exited with this code" - the callback, on demand.
 *
 * `uc_uloop_process_cb` (`uloop.c:956-963`) passes ONE argument and it is
 * `exitcode >> 8` (`:959`), the wait status shifted rather than the status
 * itself: a child that exited 3 reports 3, and a child KILLED by a signal
 * reports 0, because the signal number lives in the low byte that shift throws
 * away. `code` here is that shifted value - what the callback would really see -
 * so a probe cannot arm a negative status this door can never deliver.
 *
 * Answers false when there is no such process or it already ended.
 */
export function exitProcess(index, code) {
	if (type(index) != 'int' || index < 0 || index >= length(spawned))
		return false;

	let entry = spawned[index];

	if (entry.ended)
		return false;

	entry.ended = true;
	entry.cb((type(code) == 'int') ? code : 0);

	return true;
};

export function resetProcesses() {
	spawned = [];
};

/**
 * `uloop.task(fn, output_cb, input_cb)` - `ucode-src/lib/uloop.c:1675-1770`.
 * On the router this forks: the child calls `uloop_done()` (`:1708`) and
 * inherits every fd the parent had open except three - `patch_devnull` is
 * applied to descriptors 0/1/2 (`:1710-1712`) and the child closes its own copy
 * of the far end of each pipe it was just handed, `close(inpipe[1]);
 * close(outpipe[0]);` (`:1716-1717`) - the ubus socket, notably, is among
 * what is *not* closed there. It then runs `fn` to completion and `_exit(0)`s.
 *
 * WHAT `patch_devnull` LEAVES BEHIND IS NOT `/dev/null` ON 0/1/2, whatever the
 * name says, and this sentence used to claim it "rewrites" them. Read: it opens
 * `/dev/null` and then calls `dup2(fd, devnull)` - the arguments in THAT order -
 * so the /dev/null description is closed and replaced by a copy of `fd`, and
 * `close(fd)` takes the original away (`:1427-1437`); `vm->output` is then
 * re-opened on descriptor 1 regardless (`:1714`). Only "the three are disturbed"
 * is safe to rely on. It is one more reason `fn` is one external call and
 * nothing else: a `print` from inside it goes somewhere no reader of the call
 * site would predict.
 * Nothing in this fake forks - there is one process, one virtual clock, one
 * fake bus - so what it can prove is not "the fork happened" but the two
 * properties a probe actually needs, both read off the state this function
 * hands back rather than asserted inside it (the convention every other fake in this
 * directory already follows - `./rtnl.uc`'s `ruleDumps()`, `./uci.uc`'s
 * `commits()` - state for a probe's own `check()` to read, not a fake failing
 * itself):
 *
 *   `sawBusCall` - whether `fn` made any call the fake bus counted, by
 *   snapshotting `ubus.callCount()` before and after `fn` runs. A forked
 *   child sharing the parent's live ubus socket would be racing the parent
 *   for every byte on it, which is why the design doc's own header for this
 *   file restricts `fn` to "one apk/fetch/usign call and nothing else"
 *   (§4.20, [F07]) - nothing that talks to ubus at all.
 *
 *   `parentFds` - the fd set `openFds()` held at the moment `task()` was
 *   called, handed to `fn` on `pipe.parentFds` as well as returned here, so a
 *   probe can assert the child actually received the parent's set - the
 *   inheritance property asserted, not assumed [N11] - rather than merely
 *   that this function ran.
 *
 * `fn` is called inline and synchronously: there is no second process for its
 * return value to cross into by pipe, so `output_cb` is called directly with
 * whatever `fn` returned (matching `pipe.send()` in the real API only in
 * effect, not in mechanism), and `input_cb`, if given, backs `pipe.receive()`.
 *
 * A `null` RESULT IS DELIVERED, NOT SWALLOWED. This used to read
 * `if (type(output_cb) == 'function' && result != null)`, and that second half
 * was a shortcut with no C behind it: the child sends `res` WHATEVER it is
 * (`uc_uloop_pipe_send_common(vm, res, tpipe->output)`, `uloop.c:1732`),
 * `ucv_to_stringbuf` writes the four bytes `null` for a null value
 * (`ucode-src/types.c:1826-1827`), so the framed length is `sizeof(len) + 4` -
 * past the parent's `len == 0` "input requested" case (`:1222-1223`) and past
 * its `len <= sizeof(len)` refusal (`:1227-1228`) - and the parent takes
 * `if (task->output_cb)` at `:1598` and calls it with the deserialised null.
 * So a body that answers nothing calls `onOutput(null)` on the router, and the
 * probe that asserted `onOutput` was never called was asserting this fake.
 *
 * `output_cb`/`input_cb` are optional but, given, must be callable -
 * `uc_uloop_task`'s own check (`uloop.c:1688-1691`) refuses `fn` and either
 * callback the same way, one `err_return(EINVAL)` covering all three, before
 * anything is forked. A caller that passed a non-callable `output_cb` used to
 * have it quietly ignored here; that is not what the router does with it.
 */
export function task(fn, output_cb, input_cb) {
	if (type(fn) != 'function')
		return null;

	if (output_cb != null && type(output_cb) != 'function')
		return null;

	if (input_cb != null && type(input_cb) != 'function')
		return null;

	let parentFds = openFds();
	let before = busCallCount();

	let sent = [];
	let pipe = {
		parentFds: parentFds,
		send: function(data) { push(sent, data); return true; },
		receive: function() { return (type(input_cb) == 'function') ? input_cb() : null; }
	};

	let result = fn(pipe);
	let after = busCallCount();

	if (type(output_cb) == 'function')
		output_cb(result);

	return {
		sawBusCall: (after != before),
		parentFds: parentFds,
		sent: sent,
		result: result,
		pid: function() { return -1; },
		kill: function(signum) { return true; },
		finished: function() { return true; }
	};
};

let armedSignals = {};
let exHandler = null;

/**
 * `uc_uloop_signal(signal, cb)` - `uloop.c:2174-2191`, and it is BUILD-DEPENDENT:
 * the whole function and its table entry sit inside an #ifdef HAVE_ULOOP_SIGNAL guard
 * (`:2034`, `:2192`, `:2273-2275`), so a router's module may not export this
 * name at all. This fake always does, which is the one thing it cannot model -
 * `api/loop.signal` tests for the function before calling it, and only a build
 * without it can prove that branch.
 *
 * `parse_signo` (`:2118-2146`) takes a name with or without the `SIG` prefix,
 * case-insensitively, or a number in `1..UC_SYSTEM_SIGNAL_COUNT`; anything else
 * is `-1` and, with a non-callable callback, `err_return(EINVAL)` (`:2181-2182`).
 * The name is recorded as given rather than normalised: a caller that spelled it
 * two ways would look like two handlers here, which is what it would be there.
 */
export function signal(name, cb) {
	if (type(cb) != 'function')
		return null;

	if (type(name) != 'string' && type(name) != 'int')
		return null;

	let key = '' + name;

	armedSignals[key] = cb;

	return {
		signo: function() { return (type(name) == 'int') ? name : 0; },
		delete: function() { delete armedSignals[key]; return true; }
	};
};

/** Every signal name a handler is armed for, sorted. */
export function signalsArmed() {
	return sort(keys(armedSignals));
};

/** Deliver one, the way `uc_uloop_signal_cb` would. False when nothing is armed
 * for that name. */
export function raiseSignal(name) {
	let key = '' + name;

	if (!exists(armedSignals, key))
		return false;

	armedSignals[key]();

	return true;
};

/**
 * `uc_uloop_guard(fn)` - `uloop.c:2194-2208`. Sets the VM registry key
 * `uloop.ex_handler` and answers `true`; a non-callable, non-null argument
 * answers `null` (`:2202-2203`); `null` CLEARS it and still answers true,
 * because the C only refuses an argument it was given AND that is not callable.
 *
 * ONE THING THIS CANNOT MODEL, and it is the thing that matters: on the router
 * the handler is read by C (`uc_uloop_vm_call`, `:127-129`) at the moment a
 * callback raises, and installing it is what stops `uloop_end()` at `:142-144`.
 * There is no loop here and no C to read it, so a probe can assert that the
 * handler was installed and that it runs when `fireGuard()` hands it an
 * exception - never that a real uloop survived one.
 *
 * `guard()` with NO arguments returns the installed handler on the router
 * (`:2199-2200`, `if (!nargs)`); ucode cannot tell a missing argument from an
 * explicit `null`, so that branch is unreachable through a ucode fake and
 * `guardHandler()` below is the reader instead.
 */
export function guard(fn) {
	if (fn != null && type(fn) != 'function')
		return null;

	exHandler = fn;

	return true;
};

/** The installed exception handler, or null. */
export function guardHandler() {
	return exHandler;
};

/** Hand the installed handler an exception, the way `uc_uloop_vm_call` would.
 * False when none is installed - which on the router is the `goto error` that
 * ends the loop. */
export function fireGuard(e) {
	if (type(exHandler) != 'function')
		return false;

	exHandler(e);

	return true;
};

export function resetSignals() {
	armedSignals = {};
	exHandler = null;
};

export const ULOOP_READ = 1;
export const ULOOP_WRITE = 2;
export const ULOOP_EDGE_TRIGGER = 4;
export const ULOOP_BLOCKING = 8;
