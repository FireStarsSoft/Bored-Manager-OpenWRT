// The executor: the one door every controller's long external step reaches
// once `bm.agent.ctl.router.configure({exec})` (T42) has been given it. §1.3.
//
// `exec(fn, done)` IS THE WHOLE OF IT: start `fn()` - one external call, the
// same one `update.uc`'s `runExternal` or `install.uc`'s `syncRunner` would
// have made in this same process - in a forked child through
// `bm.api.loop.task`, and call `done(result)` once, now or later. Answers
// `true` when the task started and `false` when `loop.task` refused outright
// (the real module or a fake answering `null`); the caller's own fence
// (T42 §4, `runStep`) turns a `false` into one `ok:false` step without this
// file inventing an envelope of its own. This file never touches the bus -
// the child runs exactly one external call, so the fake loop's `sawBusCall`
// is false for every task this drives.
//
// A CHILD THAT DIES WITHOUT ANSWERING MUST STILL SETTLE THE STEP. Read
// against `ucode-src/lib/uloop.c:1569-1625`: on exit,
// `uc_uloop_task_process_cb` (`:1619-1625`) sets `task->finished` and runs
// `uc_uloop_task_output_cb` (`:1569-1616`) once - but that function calls
// `output_cb` only for a message it could RECEIVE. A child a signal or the
// OOM killer took before `fn` returned sends nothing down the pipe, the
// receive fails, the loop breaks at `/* error */`, and `output_cb` - this
// file's own `settle` - is never called. Left there, the walk that started
// the job (`install.uc`'s `running` latch, `update.uc`'s `live`) never
// clears, and every later `install_package`/`update_apply` is refused for
// ever while `update_status` reports a step that will never move again.
//
// THE WATCHDOG. The moment a task starts, a `loop.rearming(1000)` is armed
// that reads the task handle's own `finished()` (`uc_uloop_task_finished`,
// `uloop.c:1552-1566`) on every tick. The first tick that finds the child
// finished, with no answer landed yet, settles
// `{ ok: false, out: 'the job child ended without answering - killed, or
// out of memory', code: null }` and cancels itself - `rearming`'s own
// `cancel()` is honoured from inside its own callback (`bm/api/loop.uc`'s
// header). A REAL ANSWER ALWAYS WINS: output delivered in the same turn the
// child exits runs inside `uc_uloop_task_process_cb`, synchronously, before
// this watchdog's timer can ever fire - so `settle` is a latch (`answered`)
// and whichever of the two calls it first is the one kept, the other a
// no-op. The probe proves this with an OWN double of `uloop` whose `task()`
// hands back a handle that answers `finished()` true without the output
// callback ever firing - the shared fake's own `task()` always answers
// inline, so it cannot exercise this road at all.
//
// A HANDLE WHOSE `finished()` RAISES IS A THIRD CASE, AND NEITHER OF THE
// ABOVE: it is not a real answer landing early, and it is not evidence the
// child is gone - it is this handle's own code breaking. Settling on it would
// trade a stuck step for a FABRICATED failure, which is worse than the stuck
// step D185 built this watchdog to fix, so a raise never settles anything;
// the next tick polls again as if this one had simply found the child still
// running. What the raise DOES produce is one `err` line - not one per tick,
// which would fill `logread` for the life of the daemon, but one per `exec()`
// call, the same shape D144 gave `bm.agent.ctl.features`'s `list()` for a
// descriptor it could not read (that file's own header).
//
// No watchdog is armed at all when the answer already landed inline (every
// fake, and a real router's child that happened to finish before `task()`
// even returned) - there is nothing left for it to watch.

import { rearming, task as loopTask } from 'bm.api.loop';
import { err } from 'bm.lib.log';

/** How often the watchdog polls a started task's own `finished()` - not how
 * long a child may run. A five-minute `apk add` is still watched every
 * second, and every tick that finds the child still working does nothing. */
const WATCH_MS = 1000;

/**
 * `exec(fn, done)`. See the header for the full contract; `done` is coerced
 * to a no-op when it is not a function, the same defence `bm.api.loop.process`
 * gives a caller with nothing to say at exit.
 */
export function exec(fn, done) {
	let cb = (type(done) == 'function') ? done : function() {};
	let answered = false;
	let watch = null;

	// Latched so a handle whose finished() keeps raising writes ONE line for
	// the life of THIS exec() call, not one per WATCH_MS tick - see the
	// header's WATCHDOG paragraph for why a raise never settles the step.
	let raisedLogged = false;

	let settle = function(result) {
		if (answered)
			return;

		answered = true;

		if (watch !== null) {
			watch.cancel();
			watch = null;
		}

		cb(result);
	};

	let handle = loopTask(fn, settle);

	if (handle === null)
		return false;

	// `answered` may already be true here: every fake in this tree runs
	// `fn` and calls `settle` inline before `loopTask` even returns, and a
	// watchdog armed after the fact would have nothing left to watch.
	if (!answered) {
		let armed = rearming(WATCH_MS, function() {
			if (answered)
				return;

			let finished = false;

			try {
				finished = (handle.finished() === true);
			}
			catch (e) {
				// A raise is not evidence the child died - only finished()
				// answering true is - so it never settles the step here:
				// settling on a raise would trade a stuck step for a
				// FABRICATED failure, which is worse. Keep polling; only the
				// message is latched, once per exec() call.
				if (!raisedLogged) {
					raisedLogged = true;
					err('jobs.exec: reading the task handle\'s finished() raised: ' + e);
				}
			}

			if (finished) {
				settle({
					ok: false,
					out: 'the job child ended without answering - killed, or out of memory',
					code: null
				});
			}
		});

		if (armed === null)
			err('jobs.exec: could not arm the child-death watchdog; a killed child will not settle its step');
		else
			watch = armed;
	}

	return true;
};
