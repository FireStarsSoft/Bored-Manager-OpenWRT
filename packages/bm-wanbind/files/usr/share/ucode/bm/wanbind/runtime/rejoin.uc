// The one timer that answers both ways `bm.wanbind` can go dark: netifd
// dropping its own object, and ubusd dropping this client entirely.
//
// TWO EVENTS, ONE TIMER - THE SAME SHAPE `bm.agent.runtime.rejoin` CARRIES
// (T43) AND `bm.pppoe.runtime.rejoin` NOW CARRIES TOO, MOVED OUT OF
// `bm.wanbind.ctl.wans` AT T66 ALONGSIDE BOTH (O105). `onRemove(id)` fires
// when netifd's aggregate object is gone but this process's own connection is
// fine - only the WAN facts store needs to re-subscribe. `onLost(where)`
// fires when `bm.api.ubus` has already bumped its epoch and reconnected the
// client on the next call - the connection is fine again, but every
// registration made on the old one (`bm.wanbind` itself included) is gone
// with it, so this must re-serve before it can re-subscribe. Both share
// `arm()`/`tick()` rather than each keeping their own timer, because a router
// hit by both at once (the ubus client dropped WHILE netifd was mid-restart)
// must not end up running two independent sweeps that each think they are
// the only one putting the router back together.
//
// `served` IS THIS FILE'S OWN BOOKKEEPING, on purpose: `bm.api.ubus` has no
// query for "is this name mine right now", only `serve()`'s own true/false
// answer, so the only place that can remember it is the caller. It starts
// `false`: `start()` is called BEFORE `runtime/daemon.uc`'s own first
// `serve()` succeeds (`onLost` has to be wired before the loop can lose
// anything), and `markServed()` is what the daemon calls once that first
// publish actually lands. `subscribed` is the same idea on the store's side,
// kept here rather than re-asked of `bm.wanbind.ctl.wans` on every tick once
// it is already true.
//
// THE CANCEL CONDITION IS BOTH, NOT EITHER. `tick()` only cancels the timer
// once `served` AND `subscribed` are both true - the same review finding
// `bm.agent.runtime.rejoin`'s own header records at length: cancel on the
// store's half alone, and a daemon whose name is still held by something
// else the instant netifd comes back is subscribed, filling its store,
// running its audit, and answering no bus call at all, forever, while every
// log line says it recovered. So both flags are tracked independently and a
// tick keeps attempting whichever one is still missing, for as long as the
// timer is armed.
//
// LOGGING IS ONCE PER DUTY, NOT ONCE PER TICK. A re-serve attempt that fails
// logs a single `err` the first time it fails and stays quiet on every retry
// after that; the eventual success still gets its own `notice`, and a fresh
// loss (another `onLost`) re-arms the "first failure" log rather than
// staying silent because an earlier cycle already used it once.
//
// NO `resubscribed()` CREDIT HERE, UNLIKE THE AGENT'S. `bm.wanbind.ctl.wans`
// keeps no `rejoin.how/lost/at` bookkeeping of its own - unlike
// `bm.pppoe.ctl.live`, which self-credits inside `begin()`, or
// `bm.agent.ctl.iface_store`, which exposes a `resubscribed()` door for
// exactly this tick to call - so there is nothing here to credit into.
// `subscribed` staying true is the only record this file keeps of a
// recovery, and no probe or teeth case asks for more.
//
// `retrySubscribe()` IS THE THIRD DOOR, FOR THE ROAD NEITHER EVENT COVERS:
// `runtime/daemon.uc`'s own `wansCtl.begin()` answering `subscribed:false` at
// boot - netifd simply was not on the bus yet when this daemon started.
// `retrySubscribe()` sets `subscribed = false` and arms the timer exactly
// like the other two, but calls NEITHER `storeLost()` NOR anything about
// `served`, on purpose: the boot-time `fill()` inside that same
// `wansCtl.begin()` call may well have landed even though the subscribe half
// did not, and the audit keeps sweeping regardless - telling the store it
// was "lost" would be a lie in the other direction, and `served` is already
// `true` at this point in the boot, so this road never touches it.

import { rearming } from 'bm.api.loop';
import { err, notice } from 'bm.lib.log';
import { begin as storeBegin, lost as storeLost } from 'bm.wanbind.ctl.wans';

/** How often the shared timer re-tries both duties - the same cadence
 * `bm.wanbind.ctl.wans`'s own netifd retry ran at before this file took over
 * arming it. */
const REJOIN_MS = 1000;

/**
 * `start({serve})` wires both re-attach paths and answers
 * `{onRemove, onLost, markServed, retrySubscribe}` - the four doors
 * `runtime/daemon.uc` needs: `onRemove` goes to `wansCtl.begin()` at start and
 * stays this file's own `onRemove` for every rejoin after; `onLost` goes to
 * `bm.api.ubus.onLost`; `markServed` is called once, right after the
 * daemon's own first `serve()` succeeds; `retrySubscribe` is called when that
 * same boot-time `wansCtl.begin()` answers `subscribed:false` - see the
 * header's own paragraph for why it exists and what it does not do.
 *
 * `serve()` IS INJECTED, NOT IMPORTED: this file has no business knowing
 * `bm.wanbind`'s name or its method table, only that something can put it
 * back on the bus. It answers a handle or `null`, exactly like
 * `bm.api.ubus.serve` - `runtime/daemon.uc` hands over a closure over both.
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
	// records what the other order cost there on a gate run: `tick()`'s read
	// of `onRemove` raised "access to undeclared variable onRemove" on every
	// single tick, which `bm.api.loop.rearming`'s own try/catch swallowed and
	// logged - so the timer re-armed itself forever and never subscribed to
	// anything, while `arm()` kept answering as if it had worked. A bare
	// `let` here makes all four names already-known LOCALS by the time any of
	// the four bodies below are compiled, so the order the four are ASSIGNED
	// in no longer matters - only that this line comes first.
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
				notice('runtime: bm.wanbind re-served after the connection to ubusd came back');
			}
			else if (!serveFailLogged) {
				err('runtime: bm.wanbind could not be re-served - the name is still held; the rejoin timer keeps trying');
				serveFailLogged = true;
			}
		}

		if (!subscribed) {
			let began = storeBegin(onRemove);

			if (began.subscribed === true)
				subscribed = true;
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

	// No `storeLost()` here, unlike `onLost` below and unlike the agent's copy:
	// `ctl/wans.begin()` wraps the callback it is handed and runs its own
	// `lost()` before calling it, so a second call would log the loss twice and
	// reset the audit twice for one object going away.
	onRemove = function(id) {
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
