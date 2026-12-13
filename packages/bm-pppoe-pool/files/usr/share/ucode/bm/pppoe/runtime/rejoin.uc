// The one timer that answers both ways `bm.pppoe` can go dark: netifd
// dropping its own object, and ubusd dropping this client entirely. O105
// (T66): before this file existed the two duties were two separate
// one-second timers in two separate files - `ctl/live.uc`'s own
// `rejoinSoon()` (netifd resubscribe) and `runtime/daemon.uc`'s own
// `rejoinOn()` (object re-serve) - each announcing itself as O105's own
// unfinished business. This merges them into the shared clock built to the
// shape `bm.agent.runtime.rejoin` proved at T43: one timer, two duties,
// cancelled only once both are done.
//
// TWO EVENTS, ONE TIMER. `onRemove(id)` fires when netifd's own aggregate
// object is gone but this process's connection to ubusd is fine - only the
// session tables need to re-subscribe. `onLost(where)` fires when
// `bm.api.ubus` has already reconnected the client on the next call - the
// connection is fine again, but every registration made on the old one
// (`bm.pppoe` itself included) is gone with it, so this must re-serve before
// it can re-subscribe. Both share `arm()`/`tick()` rather than each keeping
// its own timer, because a router hit by both at once - the ubus client
// dropped WHILE netifd was mid-restart - must not end up running two
// independent sweeps that each think they are the only one putting the
// daemon back together.
//
// `served` IS THIS FILE'S OWN BOOKKEEPING, on purpose: `bm.api.ubus` has no
// query for "is this name mine right now", only `serve()`'s own true/false
// answer, so the only place that can remember it is the caller. It starts
// `false`: `start()` is called before `runtime/daemon.uc`'s own first
// `serve()` succeeds (`onLost` has to be wired before the loop can lose
// anything), and `markServed()` is what the daemon calls once that first
// publish actually lands. `subscribed` is the same idea on the store's side,
// kept here rather than re-asked of `ctl/live` on every tick once it is
// already true.
//
// THE CANCEL CONDITION IS BOTH, NOT EITHER. `tick()` only cancels the timer
// once `served` AND `subscribed` are both true - not "the store's cancel,
// not the serve's", which is the reading `bm.agent.runtime.rejoin`'s own
// header records a review catching: a daemon subscribed, filling its
// tables and running its audit sweep, but answering no bus call at all
// because something else still holds the name, would cancel this timer and
// never be retried again for the rest of the process's life. Every log line
// it wrote would say it recovered while it quietly answered nothing - this
// project's own definition of a lie. So both flags are tracked
// independently and a tick keeps attempting whichever one is still missing,
// for as long as the timer is armed.
//
// LOGGING IS ONCE PER DUTY, NOT ONCE PER TICK. A re-serve attempt that fails
// logs a single `err` the first time and stays quiet on every retry after
// that, so a name held for an hour by a process that will not let go writes
// one line and not thirty-six hundred; the eventual success still gets its
// own `notice`, and a fresh loss re-arms the "first failure" log rather than
// staying silent because an earlier cycle already used it once.
//
// NO SEPARATE RESUBSCRIBE CREDIT IS NEEDED HERE, unlike `bm.agent.runtime.
// rejoin`'s `storeResubscribed()`. `bm.pppoe.ctl.live.begin()` already
// self-credits its own `state.rejoin.how` from `'waiting'` to `'resubscribe'`
// the moment it subscribes successfully (`ctl/live.uc`'s own `begin()`), so
// there is nothing this file needs to tell the store that the store does not
// already know for itself. Importing only `begin`/`lost` keeps that
// distinction visible rather than adding a credit call that would double up
// on one `begin()` already makes.
//
// `retrySubscribe()` IS THE THIRD DOOR, for the road neither event covers:
// `runtime/daemon.uc`'s own `live.start()` answering `subscribed:false` at
// boot - netifd simply was not on the bus yet when this daemon started. Sets
// `subscribed = false` and arms the timer exactly like the other two, but
// calls NEITHER `live.lost()` NOR anything about `served`, on purpose: the
// boot-time `fill()` inside that same `live.start()` call may well have
// landed even though the SUBSCRIBE half did not, and the audit keeps
// sweeping regardless - telling the store it was "lost" would be a lie in
// the other direction, and `served` is already `true` at this point in the
// boot, so this road never touches it. Because `live.lost()` never ran,
// `state.rejoin.how` never becomes `'waiting'`, so the self-credit inside the
// retry's own `begin()` call stays a no-op once it lands too: a first
// subscribe is not credited as a recovery from one.

import { rearming } from 'bm.api.loop';
import { err, notice } from 'bm.lib.log';
import { begin as storeBegin, lost as storeLost } from 'bm.pppoe.ctl.live';

/** How often the shared timer re-tries both duties. `ctl/live.uc`'s own
 * netifd-retry number before T66, and `runtime/daemon.uc`'s own re-serve
 * number too - the two were already the same cadence in two files. */
const REJOIN_MS = 1000;

/**
 * `start({serve})` wires both re-attach paths and answers
 * `{onRemove, onLost, markServed, retrySubscribe}` - the four doors
 * `runtime/daemon.uc` needs: `onRemove` goes to `ctl/live.begin()` at start
 * and stays this file's own `onRemove` for every rejoin after; `onLost` goes
 * to `bm.api.ubus.onLost`; `markServed` is called once, right after the
 * daemon's own first `serve()` succeeds; `retrySubscribe` is called when that
 * same boot-time `live.start()` answers `subscribed:false` - see the
 * header's own paragraph for why it exists and what it does not do.
 *
 * `serve()` IS INJECTED, NOT IMPORTED: this file has no business knowing
 * `bm.pppoe`'s name or its method table, only that something can put it back
 * on the bus. It answers a handle or `null`, exactly like `bm.api.ubus.serve`
 * - `runtime/daemon.uc` hands over a closure over both.
 */
export function start(deps) {
	let serve = (type(deps) == 'object' && type(deps.serve) == 'function') ? deps.serve : null;
	let timer = null;
	let served = false;
	let subscribed = false;
	let serveFailLogged = false;

	// DECLARED BARE, BEFORE ANY OF THE FOUR IS DEFINED - not a style choice.
	// `tick`, `arm`, `onRemove` and `onLost` reference each other in a cycle
	// (`tick` reads `onRemove`, `onRemove` calls `arm`, `arm` reads `tick`),
	// and ucode resolves a name used inside a function body against what has
	// been DECLARED SO FAR in the enclosing scope AT THAT NAME'S OWN TEXTUAL
	// POSITION, not against what the rest of the file goes on to declare -
	// there is no hoisting to rescue a `function onRemove() {}` statement
	// sitting below `tick()`'s own text, however long after `start()` returns
	// `tick` is actually first called. `bm.agent.runtime.rejoin`'s own header
	// names the bug this guards: a bare read of an undeclared name raises
	// "access to undeclared variable onRemove" on every single tick, which
	// `bm.api.loop.rearming`'s own try/catch swallows and logs - so the timer
	// re-arms itself forever and never subscribes to anything, while `arm()`
	// keeps answering as if it had worked. A bare `let` here makes all four
	// names already-known LOCALS by the time any of the four bodies below are
	// compiled, so the order the four are ASSIGNED in no longer matters -
	// only that this line comes first.
	let tick = null;
	let arm = null;
	let onRemove = null;
	let onLost = null;

	tick = function() {
		if (!served) {
			let handle = (serve !== null) ? serve() : null;

			if (handle !== null) {
				served = true;
				serveFailLogged = false;
				notice('runtime: bm.pppoe re-served after the connection to ubusd came back');
			}
			else if (!serveFailLogged) {
				err('runtime: bm.pppoe could not be re-served - the name is still held; the rejoin timer keeps trying');
				serveFailLogged = true;
			}
		}

		if (!subscribed) {
			let began = storeBegin(onRemove);

			if (began.subscribed === true) {
				subscribed = true;
				notice('netifd is back; the session tables have been filled again');
			}
		}

		if (served && subscribed && timer !== null) {
			timer.cancel();
			timer = null;
		}
	};

	arm = function() {
		if (timer === null)
			timer = rearming(REJOIN_MS, tick);
	};

	onRemove = function(id) {
		storeLost();
		subscribed = false;
		arm();
	};

	onLost = function(where) {
		storeLost();
		served = false;
		subscribed = false;
		serveFailLogged = false;
		arm();
	};

	function markServed() {
		served = true;
		serveFailLogged = false;
	}

	function retrySubscribe() {
		subscribed = false;
		arm();
	}

	return {
		onRemove: onRemove,
		onLost: onLost,
		markServed: markServed,
		retrySubscribe: retrySubscribe
	};
};
