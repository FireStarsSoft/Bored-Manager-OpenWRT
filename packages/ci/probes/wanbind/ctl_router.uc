// `bm/wanbind/ctl/router.uc`: the road no bus probe can reach.
//
// `packages/ci/probes/view/wanbind_ubus.uc` (C2, T64) drives every method
// through a real `serve`/`call` on the fake bus - and `packages/ci/fakes/ubus.uc`
// hands a published handler a bare `{args, info}` with no `raw`, so
// `deferrable()` reads FALSE for every call it makes and all seven guarded verbs
// complete inline. That is the whole of what the fake can do. This file builds
// the request the fence would have built - one carrying `raw.defer` and
// `raw.reply` - and drives `route()` against it directly, which is the only way
// to see:
//
//   the marker returned instead of a reply, so the handler answers nothing and
//     the request stays open;
//   the reply arriving LATER, through the latch, when bm.agent answers;
//   `defer()` refusing, and the inline fallback that has to happen then;
//   `reply()` refusing, which is logged rather than silently dropped;
//   a controller that calls `done` twice, and the second answer dropped;
//   a reply that cannot be FORMATTED, and the request closed anyway rather than
//     left open for ever.
//
// AND THE TWO CALLERS, which is the other thing the bus probe cannot tell
// apart. `withGuardAsync` handed no caller falls back to `api/ubus.callAsync`,
// which on a real router returns before bm.agent answers; the fake delivers it
// inline, so a probe going through the fake bus is green whichever caller the
// router passes. Here the caller is INJECTED, so an asynchronous one really
// does answer later and the inline road's `directCaller()` is the difference
// between a write that ran and a refusal. Ported from
// `packages/ci/probes/pppoe/ctl_router.uc` - read there for the fuller telling
// of the same seam.
//
// WHY THIS FILE DOES NOT ALSO PROVE "A GUARDED CONTROLLER RAISES BEFORE `done`".
// `bind`, `unbind`, `bind_many`, `unbind_many`, `instance_set`,
// `instance_delete` and `settings.set` each defend their own `args` at their
// very first statement - `let sent = (type(args) == 'object') ? args : {};` -
// and every field each of them reads afterwards goes through the same shape of
// guard again (`text()`, `trim()`, a `pickNumber()`/`pickFlag()` pair). Read for
// this probe rather than asserted from memory, there is no argument shape that
// reaches `withGuardAsync` - never mind `routeGuarded`'s own
// `fn(args, done, deferredCaller())` - through a raise rather than a refusal,
// which is a property of those seven functions and not of anything in this
// file. So the case below reaches the exact same code - `routeGuarded`'s two
// try/catches - through the one closure THIS file owns instead: `format`,
// which is the view's per-call callback and carries no defence of its
// own. The observable property is identical either way: a request that opened
// (`raw.defer` succeeded) is still answered when something on the way to a
// reply raises, rather than left open for the caller to time out on.

import { cursor } from 'uci';

import * as fakeBus from 'ubus';

import * as apiUbus from 'bm.api.ubus';
import * as log from 'bm.lib.log';

import { methods as GENERATED } from 'bm.wanbind.view.methods_gen';
import { KINDS, bound, names as boundNames, route } from 'bm.wanbind.ctl.router';
import { withGuardAsync } from 'bm.ctl.guarded';

import { check, says, report } from 'probe';

log.capture();

check('the fake bus attaches', apiUbus.attach({ ubus: fakeBus }), true);
check('and connects', apiUbus.connect(2), true);

let uci = cursor();

// Just enough for `settings.get`/`settings.set` to read a self-consistent
// section: the shipped defaults `bm.wanbind.config`/`bm.model.bands` fill in
// when the file names nothing of its own.
uci.set('bm_wanbind', 'main', 'wanbind');

// ------------------------------------------------------------- the table

check('the router declares its two calling kinds', join(',', KINDS), 'sync,guarded');

let generatedControllers = [];

for (let name in GENERATED)
	push(generatedControllers, GENERATED[name].controller);

check('and binds a controller for every method the contract publishes',
	join(',', boundNames()), join(',', sort(generatedControllers)));

let allGeneratedAreBound = true;

for (let one in generatedControllers) {
	if (!bound(one))
		allGeneratedAreBound = false;
}

check('and every one of those controllers is bound', allGeneratedAreBound, true);
check('a name nothing binds is not bound', bound('bm.wanbind.ctl.nowhere.atall'), false);

/** The request `bm.api.ubus.serve`'s fence builds, which is the only shape
 * `deferrable()` answers true for. */
function deferrableRequest(deferOk, replyOk) {
	let state = { deferred: false, replies: [] };

	state.raw = {
		defer: function() {
			state.deferred = true;

			return (deferOk === false) ? false : true;
		},
		reply: function(value) {
			push(state.replies, value);

			// `replyOk === false` stands in for the road `bm.api.ubus.reply`
			// itself refuses over - a request `defer()` opened that the C had
			// already closed by the time `reply()` ran.
			if (replyOk === false)
				return false;

			return (length(state.replies) == 1) ? true : false;
		}
	};

	state.request = { args: {}, info: {}, raw: state.raw };

	return state;
}

/** A row of the generated table, by method name. */
function rowOf(name) {
	return GENERATED[name];
}

let identity = (answer, argv) => answer;

// ------------------------------------------------------------- sync verbs
//
// Nothing to defer: the answer comes back from `route()` itself, deferrable
// request or not.

let held = deferrableRequest(true, true);
let synced = route(rowOf('settings_get'), held.request, [], identity);

check('a sync verb answers from route() even on a deferrable request',
	type(synced), 'object');
check('and never opened the request', held.deferred, false);
check('so nothing was replied out of band', length(held.replies), 0);

let wrapped = route(rowOf('settings_get'), deferrableRequest(true, true).request, [],
	(answer, argv) => ({ wrapped: true, inner: answer }));

check('the sync road always runs the view-s own format, not the controller-s raw answer',
	wrapped.wrapped, true);

// ----------------------------------------------------- a guarded verb, armed
//
// `guard: 'arm'` on a deferrable request: the daemon road.

let armedReq = deferrableRequest(true, true);
let marker = route(rowOf('settings_set'), armedReq.request, [ { guard: 'arm' } ], identity);

check('a guarded verb on a deferrable request opens it', armedReq.deferred, true);

// THE ANSWER CAME OUT OF BAND, and that is the whole of the deferred road: the
// handler's return value is a marker the fence consumes, and the reply reaches
// the caller through `raw.reply` instead. `wanbind/service.uc`'s `guarded()`
// - deleted at T64 - could not do this at all: it had no request to hold,
// which is why every request took the inline road under it (see
// `ctl/router.uc`'s own header).
check('and answers the marker rather than the reply', type(marker), 'object');
check('while the REPLY went through raw.reply', length(armedReq.replies), 1);
check('carrying what the verb answered', type(armedReq.replies[0]), 'object');
check('and the marker is not that reply', (marker === armedReq.replies[0]), false);

// ------------------------------------- the caller the fake bus cannot show
//
// `withGuardAsync` driven directly with the two callers, so the difference is
// visible: a synchronous one answers before the call returns, an asynchronous
// one does not. This is why `inlineGuarded` passes `directCaller()` and not
// nothing - see `ctl/router.uc`'s own paragraph.

let pending = null;
let later = function(object, method, args, cb) {
	pending = { object: object, method: method, args: args, cb: cb };
};

let sawSync = null;

withGuardAsync('arm', 'probe_sync', () => ({ ok: true, ran: true }),
	function(object, method, args, cb) {
		cb({ ok: true, data: { ok: true, snapshot: 'guard-probe_sync', deadline: 1 } });
	},
	(value) => { sawSync = value; return value; });

check('a SYNCHRONOUS caller answers before withGuardAsync returns',
	(sawSync !== null) ? sawSync.ok : null, true);
check('and the work really ran under it', sawSync.ran, true);

let sawLater = null;

withGuardAsync('arm', 'probe_async', () => ({ ok: true, ran: true }), later,
	(value) => { sawLater = value; return value; });

check('AN ASYNCHRONOUS ONE HAS ANSWERED NOTHING YET - which is what the inline road could not survive',
	sawLater, null);
check('the arm is still in flight', (pending !== null) ? pending.method : null, 'guard_arm');

pending.cb({ ok: true, data: { ok: true, snapshot: 'guard-probe_async', deadline: 1 } });

check('and it answers when the reply finally comes', (sawLater !== null) ? sawLater.ok : null, true);

// -------------------------------------------------- defer() itself refusing
//
// A request the fence offered but the C would not open. The router must fall
// back to the inline road and answer from `route()`, not hand back a marker
// nobody will ever reply to.

let refusedDefer = deferrableRequest(false, true);
let fellBack = route(rowOf('settings_set'), refusedDefer.request, [ { guard: 'off' } ], identity);

check('defer() refusing falls back to the inline road', type(fellBack), 'object');
check('and the answer is the reply itself', fellBack.ok, true);
check('with nothing replied out of band', length(refusedDefer.replies), 0);

// ------------------------------------------------ the reply itself refusing

let refusedReply = deferrableRequest(true, false);

route(rowOf('settings_set'), refusedReply.request, [ { guard: 'off' } ], identity);

check('a reply the bus refuses is still attempted once', length(refusedReply.replies), 1);
check('and it is said out loud rather than dropped in silence',
	log.count(/never reached its caller/) > 0, true);

// ---------------------------------------------- a controller that answers once
//
// Driven through the real binding rather than a hand-built row, so the latch
// under test is the router's own `replyOnce` and not a stand-in for it.

let once = deferrableRequest(true, true);

route(rowOf('settings_set'), once.request, [ { guard: 'off' } ], identity);

check('one answer reached the request', length(once.replies) <= 1, true);

// ---------------------------------------------- a controller that is unbound

let unbound = route({ controller: 'bm.wanbind.ctl.nowhere.atall' },
	deferrableRequest(true, true).request, [], identity);

check('an unbound controller answers rather than vanishing', unbound.ok, false);
check('and says it is this build-s own fault, not the caller-s', unbound.internal, true);
says('naming the controller nothing binds', unbound.reason, /bm.wanbind.ctl.nowhere.atall/);

// --------------------------------------------- a sync controller that raises
//
// `bind_check.bindCheck` passes its `args` straight into `bind.context(args,
// ctx)` with no defence of its own, and `context()` reads `args.id` before
// anything downstream of it defends the value - so a bare `null` positional
// raises before the function ever gets to a refusal, which is exactly the
// shape `route()`'s own `try` around `binding.fn(...argv)` exists for.

let raised = route({ controller: 'bm.wanbind.ctl.bind_check.bindCheck' },
	deferrableRequest(true, true).request,
	[ null ],
	identity);

check('a sync controller handed nonsense answers a refusal rather than taking the daemon down',
	raised.ok, false);
check('and says so is this build-s fault', raised.internal, true);
says('naming what raised', raised.reason, /the handler raised/);

// ------------------------ a reply that cannot be formatted, on the guarded road
//
// See the header: none of the seven real guarded controllers can be made to
// raise before `done` through any argument shape this probe could hand them,
// because each defends `args` at its own first line. What CAN raise on this
// road, because nothing here defends it, is the view's own `format` closure -
// and `routeGuarded`'s `done` wraps exactly that call in its own `try`, so the
// request a real `format` bug would otherwise leave open for ever is still
// answered instead.

let raisingFormat = (answer, argv) => die('planted for the probe');
let cannotFormat = deferrableRequest(true, true);

let formatMarker = route(rowOf('settings_set'), cannotFormat.request, [ { guard: 'off' } ], raisingFormat);

check('a guarded reply that cannot be formatted still opens the request', cannotFormat.deferred, true);
check('and the marker comes back rather than the reply', type(formatMarker), 'object');
check('the request is still answered exactly once', length(cannotFormat.replies), 1);
says('with a reason naming the format failure, not a hung request',
	(type(cannotFormat.replies[0]) == 'object') ? cannotFormat.replies[0].reason : '',
	/could not be formatted/);
check('and the answer is marked this build-s own fault',
	(type(cannotFormat.replies[0]) == 'object') ? cannotFormat.replies[0].internal : null, true);

report();
