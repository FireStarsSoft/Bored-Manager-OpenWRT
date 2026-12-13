// The event loop, and the fence around every callback that rides it. §4.20.
//
// WHY EVERY CALLBACK IS WRAPPED HERE. `uc_uloop_vm_call`
// (`ucode-src/lib/uloop.c:120-145`) is the one door every uloop-driven callback
// in the C module returns through, and its failure arm is this:
//
//     exh = uc_vm_registry_get(vm, "uloop.ex_handler");
//     if (!ucv_is_callable(exh))
//             goto error;
//     …
//     error:
//             uloop_end();
//             return false;
//
// (`:127-129`, `:142-144`). So an exception escaping a timer callback with no
// `uloop.guard` installed ENDS THE LOOP: `uloop.run()` returns, the daemon's
// entry point runs off its last line, and procd restarts the process. One bad
// pass costs the daemon. That is why every callback registered through this
// file is wrapped in try/catch + `err` HERE - the caller cannot forget - and
// why `guard()` installs the registry handler underneath that as a second
// floor. Both halves, because the wrapper covers what this file registers and
// the guard covers everything else that ever reaches `uc_uloop_vm_call`.
//
// THE WRAP COVERS ULOOP-DRIVEN CALLBACKS ONLY [F02, U2]. `rtnl.listener`
// callbacks are wrapped in `api/rtnl.listen` (§4.9, T19) and the ubus `defer`
// reply callback in `api/ubus.callAsync` (`ucode-src/lib/ubus.c:638-658` never calls
// `uc_ubus_vm_handle_exception`, so that throw is ERASED rather than fatal -
// the reason that one is wrapped where it is registered). Neither is reachable
// from here.
//
// TWO EXPORTS ARE BUILD-DEPENDENT, and this file says so rather than assuming.
// `uc_uloop_interval` sits inside #ifdef HAVE_ULOOP_INTERVAL (`ucode-src/lib/uloop.c:1791`,
// `:2015`) and is added to the module's function table only under that same
// guard (`:2270-2272`); `uc_uloop_signal` sits inside #ifdef HAVE_ULOOP_SIGNAL
// (`:2034`, `:2192`) with its table entry at `:2273-2275`. libubox is NOT
// vendored in this tree, so whether the OpenWrt 25.12 build defines either is a
// property of that build and not something any file here can settle - verify on
// the router. `interval()` and `signal()` below therefore test for the function
// before calling it and answer `null` with a sentence, instead of raising
// "not a function" out of a daemon's start-up. `rearming()` is built on
// `timer()`, which is never conditional, and is the portable spelling of a
// repeating timer for exactly that reason as well as for the re-arm rule.
//
// WHAT THE FAKE CANNOT PROVE, and so what no probe of this file is evidence for
// (the D47 rule):
//   - THERE IS NO LOOP. `packages/ci/fakes/uloop.uc` is a virtual clock a probe
//     winds by hand. "The loop survives a throwing callback" is proved only as
//     "the exception never left the wrapper and the next timer still fired";
//     that this is what keeps a real daemon alive rests on the C quoted above.
//   - NOTHING FORKS. `task()` and `process()` fork on the router and do not
//     here, so the child's own behaviour - the fd inheritance, the exec, the
//     environment - is asserted through the properties the fake hands back
//     (`sawBusCall`, `parentFds`, the recorded argv), never observed.
//   - `guard()` INSTALLS NOTHING. The fake keeps the handler in a variable; on
//     the router it is a VM registry key (`:2195-2208`) read by C this tree
//     cannot call.
//   - THE `signal()` REGISTRATION IS A `sigaction` IN LIBUBOX, which is not
//     vendored: `uc_uloop_signal` fills in `signo`/`cb` and calls
//     `uloop_signal_add` (`:2184-2190`) and nothing here goes further.
//
// ONE THING THE FAKE USED TO GET WRONG, kept here because the repair is the
// only reason the tests below mean anything: `uc_uloop_timer_cancel` FREES the
// callback (`:418` -> `:113`) while `set()` afterwards still reports success
// and really re-arms the timeout, so a cancelled-then-re-armed C timer fires
// into nothing forever. `packages/ci/fakes/uloop.uc`'s `cancel()` now drops the
// callback the same way, and `rearming().set()` builds a NEW C timer rather
// than re-arming the dead one - see `rearming()`.
//
// THE TIMEOUT ARGUMENT OF `api/shell.run` IS NOT A BOUND IN THIS PROCESS
// [D44, open item O23]. `system(argv, ms)`'s timeout is defeated by ANY other
// child of the process exiting inside the window (`ucode-src/lib.c:4020-4037`,
// written out at `bm/api/shell.uc:35-49`) - and a daemon holding a
// `loop.process` or a `loop.task` child is exactly that process shape. A bound
// that survives siblings is `process()` below plus a `timer()`, and nothing
// else; no caller may read a `shell.run` timeout as one from inside a loop.
// `packages/docs/layers.md#anchor:api-answers`: `run()`/`timer()`/`interval()`/`signal()`/`rearming()`/`task()`/`process()` answer a value or null (no refusal - a bad argument is a programmer error, logged and null); `init()`/`done()`/`guard()`/`attach()` answer a plain bool.

import { err, notice } from 'bm.lib.log';
import * as uloopMod from 'uloop';

// The C module by default, an injected stand-in after `attach`. Not read at
// import time (§4 convention 4): nothing here connects, opens or arms anything
// until a function is called.
let mod = uloopMod;

/** Whether this could be the uloop module. `timer` is the whole of what this
 * file cannot do without: `interval` and `signal` are build-dependent (header)
 * and asking for them here would refuse a real router's module. */
export function usable(candidate) {
	return (type(candidate) == 'object' && type(candidate.timer) == 'function');
};

/** §4 convention 4. Handles made on the old module are NOT dropped - a timer is
 * the C module's own resource and this file never held a registry of them -
 * so a probe that swaps modules mid-run keeps whatever it armed on the first. */
export function attach(deps) {
	if (type(deps) != 'object' || !usable(deps.uloop)) {
		err('loop.attach refused: a uloop is an object with a timer(ms, cb) function');

		return false;
	}

	mod = deps.uloop;

	return true;
};

/** One try/catch for every call INTO the module. `uc_uloop_timer` and its
 * neighbours `err_return` rather than raise, but an injected module is somebody
 * else's function and §4's first convention holds for both roads. */
function attempt(what, fn) {
	try {
		return fn();
	}
	catch (e) {
		err('loop.' + what + ' raised: ' + e);

		return null;
	}
}

/** A callback the C module invokes, wrapped where §4's sixth convention says it
 * must be. Two parameters covers every uloop arity: a timer's none, a process's
 * exit code, a signal's number. The return value is DROPPED, which is right for
 * all three and wrong for a task body - see `task()` for its own wrapper. */
function fenced(label, cb) {
	return function(a, b) {
		try {
			cb(a, b);
		}
		catch (e) {
			err('loop: the ' + label + ' callback raised and was contained here: ' + e);
		}
	};
}

/** `uloop_init()`. True, or false with the reason in `logread`. */
export function init() {
	return (attempt('init', () => mod.init()) === true);
};

/** `uloop_run_timeout(ms)`: a signal number or 0, `null` on error
 * (`uloop.c:266-281`). A negative or absent timeout runs until the loop ends,
 * which is what a daemon passes. */
export function run(timeoutMs) {
	let ms = (type(timeoutMs) == 'int') ? timeoutMs : -1;

	return attempt('run', () => mod.run(ms));
};

/** `uloop_done()`: cancels every timeout, unregisters every handle, frees the
 * loop. IT ANSWERS null ON SUCCESS - `ok_return(NULL)` at `uloop.c:387` - so
 * this reports true and never reads that null as a failure, which is the one
 * mistake a `null`-means-refused convention invites here. */
export function done() {
	attempt('done', () => mod.done());

	return true;
};

/** One shot. `ms` is milliseconds and 0 is legal: `uc_uloop_timer` arms
 * anything >= 0 and only a negative timeout leaves the timer unarmed. */
export function timer(ms, cb) {
	if (type(cb) != 'function' || type(ms) != 'int' || ms < 0)
		return null;

	return attempt('timer', () => mod.timer(ms, fenced('timer(' + ms + ')', cb)));
};

/** The C module's own repeating timer, when this build has one (header).
 * `rearming()` below is the portable alternative and the one this tree uses. */
export function interval(ms, cb) {
	if (type(mod.interval) != 'function') {
		notice('loop.interval: this ucode has no uloop.interval (HAVE_ULOOP_INTERVAL); use rearming(ms, cb)');

		return null;
	}

	if (type(cb) != 'function' || type(ms) != 'int' || ms <= 0)
		return null;

	return attempt('interval', () => mod.interval(ms, fenced('interval(' + ms + ')', cb)));
};

/**
 * A timer that re-arms itself from inside its own callback - the shape
 * `bm/wanbind/ctl/pass.uc:673-682` and `bm/pppoe/service.uc:766-782` both write
 * by hand today, written once here instead [§4.20].
 *
 * WHY NOT `interval`: the next arming is measured from the moment the callback
 * FINISHED, not from when it was due, so a pass that took longer than its
 * period is followed by a full period of quiet rather than by another pass
 * immediately (`service.uc:790-796`'s own reason). A router that cannot keep up
 * slows down instead of falling over. `interval` cannot express that, and on
 * this build it may not exist at all.
 *
 * THE RE-ARM IS OUTSIDE THE try/catch, and that is the whole reason this is one
 * function rather than a comment somewhere. ucode has no `finally`: a re-arm
 * written after `cb()` inside the same `try` is SKIPPED when `cb` raises, and
 * the timer that was the daemon's whole liveness is then silently gone - no
 * exception, no restart, just a router nothing reconciles again. The probe
 * plants exactly that.
 *
 * `cancel()` from INSIDE the callback is honoured: the returned handle is this
 * file's own, and its `cancel` clears the flag the re-arm reads. Calling the C
 * handle's `cancel()` from inside the callback instead would be undone by the
 * re-arm one line later, which is why the C handle is not what comes back.
 *
 * A CANCELLED C TIMER IS DEAD AND CANNOT BE RE-ARMED, so `set()` after a
 * `cancel()` BUILDS A NEW ONE. This is not a refinement; without it the handle
 * this function hands back is a lie on the router while every probe of it is
 * green. `uc_uloop_timer_cancel` (`uloop.c:522-533`) is `uc_uloop_timeout_clear`
 * (`:413-421`), whose second statement is `uc_uloop_cb_free(&timer->cb);`
 * (`:418`), and that sets `cb->obj = NULL` (`:113`). `uc_uloop_timer_set`
 * (`:450-468`) then still succeeds - it needs only `uc_fn_thisval("uloop.timer")`
 * (`:452`) and answers `ucv_boolean_new(rv == 0)` (`:467`) - and
 * `uloop_timeout_set` really re-arms the timeout, so `uc_uloop_timer_cb`
 * (`:536-541`) fires on time and `uc_uloop_cb_invoke` reads
 * `ucv_resource_value_get(cb->obj, 0)` (`:151`) off a NULL `obj` and gives up at
 * `:152-154`. No exception, no log line, and a daemon whose liveness timer
 * reported that it had been re-armed. Making a fresh `mod.timer` is the only
 * spelling the C leaves open.
 */
export function rearming(ms, cb) {
	if (type(cb) != 'function' || type(ms) != 'int' || ms < 0)
		return null;

	let handle = null;
	let live = true;

	// Named, because `set()` below re-arms a cancelled rearming by building a
	// second C timer around this same body.
	let tick = function() {
		try {
			cb();
		}
		catch (e) {
			err('loop: the rearming(' + ms + ') callback raised and was contained here: ' + e);
		}

		if (!live)
			return;

		// The re-arm has a try of its own rather than sharing the callback's.
		// Sharing it is the bug this function exists to prevent; having none at
		// all would put the ONE line that keeps a daemon alive outside the
		// fence, where a module handing back a handle with no `set` would end
		// the loop from inside the wrapper meant to stop exactly that.
		try {
			handle.set(ms);
		}
		catch (e) {
			err('loop: the rearming(' + ms + ') timer could not be re-armed and will not fire again: ' + e);
		}
	};

	handle = attempt('rearming', () => mod.timer(ms, tick));

	if (handle == null)
		return null;

	// `set` puts the flag back AND, when `cancel` took the C timer's callback
	// with it, replaces the C timer - so a caller that cancelled and then
	// re-armed by hand gets a timer that keeps repeating rather than one that
	// reports success and never fires again.
	return {
		set: function(next) {
			// `attempt`, like every other call into the module in this file.
			// These three used to be the exceptions - the one place a raise
			// from an injected uloop crossed the api boundary, which is
			// section 4's first convention and the whole subject of this
			// file's fence. Found by a T30 critic. The re-arm inside `tick`
			// above always had its own try; it was only the handle a CALLER
			// holds that did not.
			if (live)
				return attempt('rearming.set', () => handle.set(next));

			let rebuilt = attempt('rearming', () => mod.timer((type(next) == 'int') ? next : ms, tick));

			if (rebuilt == null) {
				err('loop: the cancelled rearming(' + ms + ') could not be armed again and will not fire');

				return false;
			}

			handle = rebuilt;
			live = true;

			return true;
		},

		cancel: function() {
			live = false;

			return attempt('rearming.cancel', () => handle.cancel());
		},

		remaining: () => attempt('rearming.remaining', () => handle.remaining())
	};
};

/**
 * A Unix signal, when this build has `uloop.signal` (header).
 *
 * INSTALLING ONE REPLACES THE DEFAULT ACTION for that signal, so a handler for
 * TERM that does not stop the loop leaves a daemon procd cannot stop politely -
 * it waits `term_timeout` and then SIGKILLs. That the registration is a
 * `sigaction` is libubox's `uloop_signal_add`, which is NOT VENDORED here
 * (`uc_uloop_signal` only fills in `signo`/`cb` and calls it, `uloop.c:2184-2190`):
 * verify on the router before relying on either half.
 */
export function signal(name, cb) {
	if (type(mod.signal) != 'function') {
		notice('loop.signal: this ucode has no uloop.signal (HAVE_ULOOP_SIGNAL)');

		return null;
	}

	if (type(cb) != 'function')
		return null;

	return attempt('signal', () => mod.signal(name, fenced('signal(' + name + ')', cb)));
};

/**
 * `uloop.task(fn, onOutput)` - fork, run `fn`, `_exit(0)` (`uloop.c:1674-1770`).
 *
 * `fn` IS ONE EXTERNAL CALL - one `apk`, one `fetch`, one `usign` - AND NOTHING
 * ELSE. That is a rule, not a style note, and this is why: the child branch is
 * `uloop.c:1707-1738`, and besides descriptors 0/1/2 and uloop's own epoll fd
 * (`uloop_done()` at `:1708`, then `patch_devnull` three times at `:1710-1712`)
 * it closes only its own two ends of the two pipes (`close(inpipe[1]);
 * close(outpipe[0]);`, `:1716-1717`).
 * EVERY OTHER FD THE PARENT HAD IS STILL OPEN IN THE CHILD, the ubus socket
 * included, until the `_exit(0)` at `:1738` - which is only reached after `fn`
 * returns. A child that calls the bus is a second reader on one socket, racing
 * its parent for every byte of every reply, and the corruption lands in the
 * PARENT. Nothing here can prevent that; the fake asserts it instead
 * (`packages/ci/fakes/uloop.uc`'s `sawBusCall`), and the probe fails a body
 * that calls the bus.
 *
 * STATE WRITES BELONG IN THE PARENT for the same reason: two processes writing
 * `/etc/bm/state` is two writers of one file (§5.5). The child's answer travels
 * back as `fn`'s RETURN VALUE, sent down the pipe at `:1730-1733` and delivered
 * to `onOutput` in the parent (`:1598-1607`) - which is where anything is
 * allowed to be written down.
 *
 * THE CHILD'S 0/1/2 ARE NOT `/dev/null`, whatever the name `patch_devnull`
 * suggests. It opens `/dev/null` and then calls `dup2(fd, devnull)` - the
 * arguments in that order (`uloop.c:1429-1434`) - so the /dev/null description
 * is closed and replaced by a copy of `fd`, and `close(fd)` then takes the
 * original away. Nothing about the child's standard descriptors afterwards is
 * what a reader of the call site would expect, and `vm->output` is re-opened on
 * descriptor 1 regardless (`:1714`). So a `print` or a log line from inside
 * `fn` is not a thing to rely on: one external call, and its status back
 * through the pipe.
 *
 * The body's wrapper RETURNS `fn`'s value where `fenced()` would drop it -
 * dropping it would silently disconnect `onOutput`.
 *
 * AND THE WRAPPER CHANGES WHAT THE PARENT SEES WHEN THE BODY RAISES, which is
 * the point of having one. Unwrapped, the exception reaches
 * `uc_uloop_vm_call` at `:1730`; that answers false on BOTH its arms - `goto
 * error` at `:129` into `uloop_end(); return false;` at `:143-144` when no
 * handler is installed, and a plain `return false` at `:140` after one ran - so
 * `if (uc_uloop_vm_call(vm, false, 1))` never takes the send at `:1732` and the
 * parent sees a child that exited 0 and said nothing.
 * (The child DOES inherit a handler when the daemon called `guard()` before
 * `task()`: `uc_uloop_guard` writes the VM registry key `uloop.ex_handler`
 * (`:2205`) and the child branch clears no registry. It changes nothing here,
 * because both arms answer false.) Wrapped, the body answers `null` instead,
 * the child sends it - `uc_uloop_pipe_send_common(vm, res, tpipe->output)`
 * (`:1732`) serialises a null as the four bytes `null`
 * (`ucode-src/types.c:1826-1827`), which clears the parent's `len == 0`
 * "input requested" case (`:1222-1223`) and its `len <= sizeof(len)` refusal
 * (`:1227-1228`) - and the parent calls `onOutput(null)` at `:1598-1607`.
 * SO A CALLER'S `onOutput` MUST TREAT null AS "the child answered nothing",
 * and a body that legitimately returns nothing is indistinguishable from one
 * that fell over. The log line is where the difference lives.
 */
export function task(fn, onOutput) {
	if (type(fn) != 'function')
		return null;

	let body = function(pipe) {
		try {
			return fn(pipe);
		}
		catch (e) {
			err('loop: the task body raised in the child and sent nothing back: ' + e);

			return null;
		}
	};

	let out = (type(onOutput) == 'function') ? fenced('task output', onOutput) : null;

	return attempt('task', () => mod.task(body, out));
};

/**
 * `uloop.process(exe, args, env, cb)` - fork and `execvpe` (`uloop.c:999-1061`),
 * with `cb(exitCode)` when it ends. The bound that survives a sibling, per the
 * header, and the only spelling of a long external this tree runs from a loop
 * besides `task`.
 *
 * `args` IS argv[1..]: the child builds `argp[0]` out of `executable` itself
 * (`:1031`) and appends `arguments` after it (`:1033-1034`), so a caller with a
 * whole argv passes `argv[0]` and `slice(argv, 1)`, never the array twice.
 *
 * `env` IS THE CHILD'S WHOLE ENVIRONMENT, not an addition to this process's:
 * `envp` is sized from the object and filled from it alone (`:1026`, `:1038-1047`)
 * and the exec is `execvpe` (`:1049-1050`), so an absent or empty `env` runs the
 * child with NO environment at all - no `PATH` for a shell to find `sleep` on.
 * A caller that needs one passes it; this file does not invent one, because a
 * `PATH` guessed here would be wrong on exactly the router where it mattered.
 *
 * `cb` NEVER SEES A SIGNAL DEATH. `uc_uloop_process_cb` passes one argument and
 * it is `exitcode >> 8` (`:959`) - the wait status shifted, so a child killed by
 * SIGKILL reports 0, exactly what a clean exit reports. A caller that needs to
 * know a child was killed cannot learn it here; it has to look at what the child
 * was supposed to leave behind.
 *
 * Whether the exec closes the ubus socket - `FD_CLOEXEC` set by libubox's
 * `usock` - is NOT VENDORED: the child above closes no descriptor of its own
 * before `execvpe`, so the answer lives entirely in libubox. Verify on router.
 */
export function process(executable, args, env, cb) {
	if (type(executable) != 'string' || type(args) != 'array')
		return null;

	// `uc_uloop_process` refuses a non-callable callback outright
	// (`uloop.c:1013-1017`, `!ucv_is_callable(callback)` -> `err_return(EINVAL)`), so a
	// caller with nothing to say at exit still gets a real function.
	let done = (type(cb) == 'function')
		? fenced('process(' + executable + ') exit', cb)
		: function(code) { };

	return attempt('process', () => mod.process(executable, args, (type(env) == 'object') ? env : null, done));
};

/**
 * The floor under everything this file did not wrap itself: `uloop.guard(fn)`
 * writes the registry key `uloop.ex_handler` (`uloop.c:2195-2208`), which is
 * what `uc_uloop_vm_call` reads before it gives up and calls `uloop_end()`.
 *
 * The handler is wrapped in its own try/catch because a guard that RAISES takes
 * the same `goto error` (`:135-136`) and ends the loop anyway - the one catch in
 * this file that is deliberately silent, because it is the last frame before
 * `uloop_end()`.
 */
export function guard(fn) {
	if (type(fn) != 'function')
		return false;

	let safe = function(e) {
		try {
			err('loop: an exception reached the guard: ' + e);
			fn(e);
		}
		catch (inner) {
			// Deliberately silent: there is nothing left to report it with.
		}

		return true;
	};

	return (attempt('guard', () => mod.guard(safe)) === true);
};
