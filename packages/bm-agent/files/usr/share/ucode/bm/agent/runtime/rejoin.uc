// The one timer that answers both ways `bm.agent` can go dark: netifd
// dropping its own object, and ubusd dropping this client entirely. §1.4.
//
// TWO EVENTS, ONE TIMER. `onRemove(id)` fires when netifd's aggregate object
// is gone but this process's own connection is fine - only the interface
// store needs to re-subscribe. `onLost(where)` fires when `bm.api.ubus` has
// already bumped its epoch and reconnected the client on the next call - the
// connection is fine again, but every registration made on the old one
// (`bm.agent` itself included) is gone with it, so this must re-serve before
// it can re-subscribe. Both share `arm()`/`tick()` rather than each keeping
// their own timer, because a router hit by both at once (the ubus client
// dropped WHILE netifd was mid-restart) must not end up running two
// independent five-second sweeps that each think they are the only one
// putting the router back together.
//
// `served` IS THIS FILE'S OWN BOOKKEEPING, on purpose - §1.4's "keep the
// served handle's state yourself": `bm.api.ubus` has no query for "is this
// name mine right now", only `serve()`'s own true/false answer, so the only
// place that can remember it is the caller. It starts `false`: `start()` is
// called BEFORE `daemon.uc`'s own first `serve()` succeeds (`onLost` has to
// be wired before the loop can lose anything), and `markServed()` is what the
// daemon calls once that first publish actually lands. `subscribed` is the
// same idea on the store's side, kept here rather than re-asked of
// `iface_store` on every tick once it is already true.
//
// THE CANCEL CONDITION IS BOTH, NOT EITHER. `tick()` only cancels the timer
// once `served` AND `subscribed` are both true. This was written as "the
// store's cancel, not the serve's" at first, and a review caught what that
// reading actually produces on the `onLost` road: netifd comes back,
// `store.begin()` answers `subscribed:true`, the timer cancels itself - and
// `bm.agent` is never retried again for the rest of the process's life if the
// name was still held by something else at that exact moment. A daemon in
// that state is subscribed, filling its store, running its audit sweep, and
// answering NO bus call at all, forever - while every log line it wrote said
// "re-subscribed" and nothing ever said it gave up. That is this project's
// own definition of a lie: a router quietly doing nothing while every log
// line says it is fine. So both flags are tracked independently and a tick
// keeps attempting whichever one is still missing, on every future pass, for
// as long as the timer is armed - there is no road left on which one duty
// finishing silences the other.
//
// LOGGING IS ONCE PER DUTY, NOT ONCE PER TICK. A re-serve attempt that fails
// logs a single `err` the first time it fails and stays quiet on every retry
// after that, so a name held for an hour by a process that will not let go
// writes one line and not seven hundred; the eventual success still gets its
// own `notice`, and a fresh loss (another `onLost`) re-arms the "first
// failure" log rather than staying silent because an earlier cycle already
// used it once.
//
// (T42 §5.3) `store.resubscribed()` is called exactly once, on the tick the
// subscription is FIRST seen to come back - not on every tick afterward,
// which is also what makes it safe next to `fold()`'s own "already
// `new_obj_cb`" no-op (T42 §5.3): the credit is decided once, whichever of
// the two mechanisms actually got there first.
//
// `retrySubscribe()` IS THE THIRD DOOR, FOR THE ROAD NEITHER EVENT COVERS:
// §7 step 9's OWN `store.begin()` answering `subscribed:false` at boot -
// netifd simply was not on the bus yet when this daemon started. Found by a
// review: `daemon.uc` already logged "the rejoin timer keeps trying" on that
// road, and nothing had actually armed one - `onRemove`/`onLost` are the
// only two callers of `arm()`, and neither fires from a subscribe that never
// succeeded in the first place. So the log was true about nothing.
// `retrySubscribe()` sets `subscribed = false` and arms the timer exactly
// like the other two, but calls NEITHER `store.lost()` NOR anything about
// `served`, on purpose: the boot-time `fill()` inside that same `store.
// begin()` call may well have landed even though the SUBSCRIBE half did not
// (`iface_store.begin()`'s own two-step contract), and the audit keeps
// sweeping regardless - telling the store it was "lost" would be a lie in
// the other direction, and `served` is already `true` at this point in the
// boot (§7's step 8 ran first), so this road never touches it. Because
// `store.lost()` never ran, `rejoinState.how` never becomes `'waiting'`, so
// `store.resubscribed()` - called generically by `tick()` once the retry
// succeeds - stays the no-op its own guard makes it (T42 §5.3): a first
// subscribe is not credited as a recovery from one, and `rejoin().how` is
// still `null` once it lands, which is the honest answer.

import { rearming } from 'bm.api.loop';
import { err, notice } from 'bm.lib.log';
import { begin as storeBegin, lost as storeLost, resubscribed as storeResubscribed } from 'bm.agent.ctl.iface_store';

/** How often the shared timer re-tries both duties. §1.4's own number. */
const REJOIN_MS = 5000;

/**
 * `start({serve})` wires both re-attach paths and answers
 * `{onRemove, onLost, markServed, retrySubscribe}` - the four doors
 * `daemon.uc` needs: `onRemove` goes to `iface_store.begin()` at start and
 * stays this file's own `onRemove` for every rejoin after; `onLost` goes to
 * `bm.api.ubus.onLost`; `markServed` is called once, right after the
 * daemon's own first `serve()` succeeds; `retrySubscribe` is called when
 * that same boot-time `store.begin()` answers `subscribed:false` - see the
 * header's own paragraph for why it exists and what it does not do.
 *
 * `serve()` IS INJECTED, NOT IMPORTED: this file has no business knowing
 * `bm.agent`'s name or its method table, only that something can put it back
 * on the bus. It answers a handle or `null`, exactly like `bm.api.ubus.serve`
 * - `daemon.uc` hands over a closure over both.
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
	// `tick` is actually first called. Found on a gate run: `tick()`'s read of
	// `onRemove` (below, un-fixed) raised "access to undeclared variable
	// onRemove" on every single tick, which `bm.api.loop.rearming`'s own
	// try/catch swallowed and logged - so the timer re-armed itself forever
	// and never subscribed to anything, while `arm()` kept answering as if it
	// had worked. A bare `let` here makes all four names already-known LOCALS
	// by the time any of the four bodies below are compiled, so the order the
	// four are ASSIGNED in no longer matters - only that this line comes
	// first.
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
				notice('runtime: bm.agent re-served after the connection to ubusd came back');
			}
			else if (!serveFailLogged) {
				err('runtime: bm.agent could not be re-served - the name is still held; the rejoin timer keeps trying');
				serveFailLogged = true;
			}
		}

		if (!subscribed) {
			let began = storeBegin(onRemove);

			if (began.subscribed === true) {
				subscribed = true;
				storeResubscribed();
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
