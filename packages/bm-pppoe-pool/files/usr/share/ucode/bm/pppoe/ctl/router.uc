// The binding from a dotted controller name to a function, and the seam that
// turns a deferrable ubus request into a controller call and a controller's
// answer back into a ubus reply.
//
// WHY THIS FILE EXISTS AND `bm/pppoe/view/ubus.uc` DOES NOT DO ITS JOB. The
// same reason `bm/agent/ctl/router.uc` exists (D173): `view -> api` is a
// refused edge (`packages/docs/layers.md#table:edges`), and a reply that
// arrives after a handler has returned needs `bm.api.ubus.defer` and `.reply`.
// `ctl -> view` is refused the other way, so this file cannot import the
// generated table either. What is left is the shape below - the view decodes a
// bus call's arguments into a controller's argument list and hands this file
// the decoded `argv`, the request, and a `format(answer, argv)` closure of its
// own; this file owns the one thing both `defer` and `reply` require, the bus
// request.
//
// TWO KINDS, NOT THE AGENT'S FOUR, AND ONE OF THEM IS NEW. `bm.agent`'s router
// declares `sync`, `done`, `done2` and `job2`, and none of the last three fits
// this object: every guarded verb here is `(args, done, caller)` POSITIONAL -
// `pools.create/add/set/remove` and `settings.set`, each forwarding to
// `bm.ctl.guarded.withGuardAsync(args.guard, '<verb>', fn, caller, done)` - with
// no `exec` anywhere in the picture, because nothing this daemon does runs as a
// background job. So:
//
//   sync      a plain function of the decoded arguments. No bus call, nothing
//             to defer: `fn(...argv)`, formatted, done. Nine of the fourteen.
//   guarded   `fn(argv[0], done, caller)`. The five on §5.2's closed arming
//             list, and the only ones that can go asynchronous at all.
//
// THE CALLER PAIR IS THIS FEATURE'S OWN. `bm.agent.ctl.capacity` exports a
// `directCaller`/`deferredCaller` pair of exactly this shape, and importing it
// is a refused cross-feature `ctl -> ctl` edge - both sides carry a feature
// (`packages/docs/layers.md#anchor:feature-scoping`). They are twelve lines and
// they are rebuilt here rather than promoted to a featureless home, because
// promoting them is a change to bm-agent's layout that T50 has no business
// making; if a third feature needs them, that is the task that moves them.
//
// WHAT REPLACES `pppoe/service.uc`'s `forwarded()` SHIM. That shim ran a
// guarded verb, captured its reply through a `done` that assigned to a local,
// and answered a sentence when the local was still null - because it had no way
// to hold a ubus request open. This file has: on the `arm` and `join` roads the
// request is deferred and the reply goes out when `bm.agent` answers, and the
// sentence the shim used to print is no longer a thing a caller can meet. On a
// request that CANNOT be deferred - a probe's hand-built `{args}`, a CLI - the
// inline road runs with a synchronous caller, so `done` fires before `route`
// returns exactly as it did under the shim.

import { call as busCall, callAsync as busCallAsync, defer as busDefer, reply as busReply } from 'bm.api.ubus';
import { err } from 'bm.lib.log';

import * as actions from 'bm.pppoe.ctl.actions';
import * as carriers from 'bm.pppoe.ctl.carriers';
import * as pools from 'bm.pppoe.ctl.pools';
import * as reads from 'bm.pppoe.ctl.sessions';
import * as settings from 'bm.pppoe.ctl.settings';

/** How long a guard arm may take before the bus gives up on it. `bm.agent` is
 * on the same router and answers `guard_arm` out of its own memory; two
 * seconds is the same window `agent/ctl/info.uc:656` gives its own live read. */
const CALL_TIMEOUT_S = 2;

/** The two calling conventions this object has, exported so a probe can walk
 * them without a second, hand-copied list. */
export const KINDS = [ 'sync', 'guarded' ];

/**
 * Dotted controller name -> `{fn, kind}`, for all fourteen methods
 * `packages/contract/bm.pppoe.json` publishes. Keyed by the CONTROLLER rather
 * than by the method name, because that is the field `row.controller` carries
 * and the only one this file ever looks anything up by - two methods naming one
 * controller would collide here exactly as they would on the wire.
 */
const BINDINGS = {
	'bm.pppoe.ctl.sessions.info': { fn: reads.info, kind: 'sync' },
	'bm.pppoe.ctl.sessions.stats': { fn: reads.stats, kind: 'sync' },
	'bm.pppoe.ctl.sessions.rows': { fn: reads.rows, kind: 'sync' },
	'bm.pppoe.ctl.sessions.pass': { fn: reads.pass, kind: 'sync' },
	'bm.pppoe.ctl.sessions.reload': { fn: reads.reload, kind: 'sync' },
	'bm.pppoe.ctl.carriers.list': { fn: carriers.list, kind: 'sync' },
	'bm.pppoe.ctl.actions.run': { fn: actions.run, kind: 'sync' },
	'bm.pppoe.ctl.settings.get': { fn: settings.get, kind: 'sync' },

	// `pool_check` runs the same gate every mutation runs and writes nothing,
	// so it is NOT on §5.2's arming list and is a plain call like any read.
	'bm.pppoe.ctl.pools.check': { fn: pools.check, kind: 'sync' },

	'bm.pppoe.ctl.pools.create': { fn: pools.create, kind: 'guarded' },
	'bm.pppoe.ctl.pools.add': { fn: pools.add, kind: 'guarded' },
	'bm.pppoe.ctl.pools.set': { fn: pools.set, kind: 'guarded' },
	'bm.pppoe.ctl.pools.remove': { fn: pools.remove, kind: 'guarded' },
	'bm.pppoe.ctl.settings.set': { fn: settings.set, kind: 'guarded' }
};

// ---------------------------------------------------------------- the callers
//
// Two adapters, one signature - `(object, method, args, cb)`, which is what
// `bm/ctl/guarded.uc:331` calls an injected caller with. Built here, chosen by
// the door.

/** The synchronous one: `api/ubus.call`, with `cb` run inline. For a CLI and
 * for any probe that wants the whole answer back from one call. */
function directCaller() {
	return function(object, method, args, cb) {
		let answer = busCall(object, method, args, { timeoutSec: CALL_TIMEOUT_S });

		try {
			if (type(cb) == 'function')
				cb(answer);
		}
		catch (e) {
			err('router: the reply callback for ' + object + ' ' + method + ' raised: ' + e);
		}
	};
}

/** The deferred one: `api/ubus.callAsync`, for the daemon, where the loop this
 * call is on must not block while `bm.agent` decides. */
function deferredCaller() {
	return function(object, method, args, cb) {
		busCallAsync(object, method, args, cb, { timeoutSec: CALL_TIMEOUT_S });
	};
}

/**
 * Whether `request` came from a live bus call through `bm.api.ubus.serve`'s
 * fence.
 *
 * `request.raw` is set, is not null, and `request.raw.defer` is a function ONLY
 * for the `{args, info, raw}` shape that fence builds. Two other shapes reach
 * this file and both must read false: a probe calling `table[name].call({args})`
 * hands a bare `{args}` with no `raw` key at all, and a raw `bus.publish()`
 * hands a handler the ubus.request RESOURCE itself, which `type()` answers
 * `'resource'` for and which has no `.raw` property to read. Both fall through
 * to the same non-deferred road a CLI gets.
 */
function deferrable(request) {
	if (type(request) != 'object')
		return false;

	let raw = request.raw;

	return (raw != null && type(raw.defer) == 'function');
}

/**
 * The reply-once latch behind every deferred guarded verb.
 *
 * `bm.api.ubus.reply` already refuses a second reply on the same request, but
 * silently from this door's point of view - `done` is the controller's own
 * callback and nothing here reads what it returns. Guarding `sent` turns a
 * controller that fired `done` twice into a logged line instead of a second
 * answer that vanishes; reading `busReply`'s own answer turns the two roads it
 * refuses on - a request `defer()` never opened, and one the C already closed -
 * into logged lines too, rather than a caller waiting for ever with nothing in
 * `logread` to explain why.
 */
function replyOnce(request, controller) {
	let sent = false;

	return function(payload) {
		if (sent) {
			err('router: ' + controller + ' called done() a second time; the second reply is dropped');

			return;
		}

		sent = true;

		let answer = busReply(request, payload);

		if (type(answer) != 'object' || answer.ok !== true) {
			let reason = (type(answer) == 'object' && type(answer.reason) == 'string')
				? answer.reason : 'unknown';

			err('router: the reply from ' + controller + ' never reached its caller: ' + reason);
		}
	};
}

/** The inline half of the two roads below, named so both callers of it read the
 * same. `held` staying null means the controller never answered at all, which
 * is the one thing this file cannot fix and must not answer `null` to. */
function inlineGuarded(controller, fn, args, argv, format) {
	let held = null;

	fn(args, (answer) => {
		held = answer;

		return answer;
	}, directCaller());

	if (held === null) {
		err('router: ' + controller + ' answered nothing on the inline road');

		return {
			ok: false,
			internal: true,
			reason: controller + ' did not answer, and this request could not be held open while it decided'
		};
	}

	return format(held, argv);
}

/**
 * A `guarded` verb, deferred or not.
 *
 * NOT DEFERRABLE, OR `busDefer` ITSELF REFUSED: one road either way - a
 * synchronous caller and a `done` that captures - because a request nobody can
 * hold open has to be answered before this call returns.
 *
 * `directCaller()` ON THAT ROAD IS LOAD-BEARING AND NO BUS PROBE CAN SHOW IT.
 * Hand `withGuardAsync` no caller and it falls back to `api/ubus.callAsync`,
 * which on a real router RETURNS BEFORE `bm.agent` answers - so `held` below is
 * still null when this function reads it and every armed write answers the
 * refusal instead of running. `packages/ci/fakes/ubus.uc` delivers an async
 * reply inline, so a probe driving this through the fake bus is green either
 * way; `packages/ci/probes/pppoe/ctl_router.uc` is where the two callers are
 * told apart, with one injected that really does answer later. That is the road
 * `pppoe/service.uc`'s `forwarded()` shim was, and the reason its "this build
 * cannot hold the request open" sentence is gone rather than moved: on the
 * `off` policy `withGuardAsync` calls `done` before it returns, and on `arm`
 * with a synchronous caller `bm.agent` answers inside `busCall`, so `held` is
 * set either way. It is still read defensively, because a caller injected by
 * somebody else is the one thing this file cannot promise about.
 *
 * DEFERRABLE: the request is deferred, the caller is the asynchronous one, and
 * the reply goes out through the latch when `bm.agent` answers. `fn` RAISING
 * before it ever calls `done` is caught here and answered through the SAME
 * latch, so a controller that dies half way through still closes the request.
 */
function routeGuarded(controller, fn, request, argv, format) {
	let args = argv[0];

	if (!deferrable(request))
		return inlineGuarded(controller, fn, args, argv, format);

	let marker = busDefer(request);

	if (marker === null)
		return inlineGuarded(controller, fn, args, argv, format);

	let send = replyOnce(request, controller);

	let done = function(answer) {
		let out;

		try {
			out = format(answer, argv);
		}
		catch (e) {
			out = { ok: false, internal: true, reason: 'the reply could not be formatted: ' + e };
		}

		send(out);

		return answer;
	};

	try {
		fn(args, done, deferredCaller());
	}
	catch (e) {
		err('router: ' + controller + ' raised: ' + e);

		send({ ok: false, internal: true, reason: 'the handler raised: ' + e });
	}

	return marker;
}

/**
 * One published method's call, from the view.
 *
 * `row` is the generated table's entry - `controller` is the only field read.
 * `argv` is what the view decoded, `format` is the view's own closure.
 */
export function route(row, request, argv, format) {
	let controller = (type(row) == 'object' && type(row.controller) == 'string') ? row.controller : '';
	let binding = exists(BINDINGS, controller) ? BINDINGS[controller] : null;

	if (binding === null) {
		err('router: ' + controller + ' is published but nothing binds it in this build');

		return {
			ok: false,
			internal: true,
			reason: 'bm.pppoe ' + controller + ' is published but nothing binds it in this build'
		};
	}

	if (binding.kind == 'guarded')
		return routeGuarded(controller, binding.fn, request, argv, format);

	let answer;

	try {
		answer = binding.fn(...argv);
	}
	catch (e) {
		err('router: ' + controller + ' raised: ' + e);

		return { ok: false, internal: true, reason: 'the handler raised: ' + e };
	}

	return format(answer, argv);
};

/** Whether this build binds that dotted controller name - for a probe holding
 * the router to the contract without a second, hand-copied list. */
export function bound(controller) {
	return exists(BINDINGS, controller);
};

/** Every controller name this file binds, sorted. */
export function names() {
	return sort(keys(BINDINGS));
};
