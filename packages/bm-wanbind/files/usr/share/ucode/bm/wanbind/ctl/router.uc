// The binding from a dotted controller name to a function, and the seam that
// turns a deferrable ubus request into a controller call and a controller's
// answer back into a ubus reply.
//
// WHY THIS FILE EXISTS AND `bm/wanbind/view/ubus.uc` CANNOT DO ITS JOB. `view ->
// api` is a refused edge (`packages/docs/layers.md#table:edges`), and a reply
// that arrives after a handler has already returned needs `bm.api.ubus.defer`
// and `.reply` - both api calls. `ctl -> view` is refused the other way round,
// so this file cannot import the generated table either. What is left is the
// shape below - the view decodes a bus call's arguments into a controller's
// argument list and hands this file the decoded `argv`, the request, and a
// `format(answer, argv)` closure of its own; this file owns the one thing both
// `defer` and `reply` require, the bus request. `bm/pppoe/ctl/router.uc` is the
// same seam for that daemon, ported here rather than shared from one place,
// because a router promoted to a featureless home is a `ctl -> ctl`
// cross-feature edge every layer of this design refuses
// (`packages/docs/layers.md#anchor:feature-scoping`).
//
// TWO KINDS, THE SAME TWO `bm.pppoe.ctl.router` HAS - not the four
// `bm.agent.ctl.router` declares, because nothing this daemon does runs as a
// background job. Every guarded verb here is `(args, done, caller)` POSITIONAL
// - `bind`, `unbind`, `bind_many`, `unbind_many`, `instance_set`,
// `instance_delete` and `settings_set`, the seven writes on the closed arming
// list (O109), each forwarding to `bm.ctl.guarded.withGuardAsync(sent.guard,
// '<verb>', fn, caller, done)`. So:
//
//   sync      a plain function of the decoded arguments. No bus call, nothing
//             to defer: `fn(...argv)`, formatted, done. Twenty-two of the
//             twenty-nine.
//   guarded   `fn(argv[0], done, caller)`. The seven above, and the only ones
//             that can go asynchronous at all.
//
// THE CALLER PAIR IS THIS FEATURE'S OWN, for the same reason
// `bm.pppoe.ctl.router`'s copy is: `bm.agent.ctl.capacity` exports a
// `directCaller`/`deferredCaller` pair of exactly this shape, and importing it
// here would be a refused cross-feature `ctl -> ctl` edge - both sides carry a
// feature. Twelve lines, rebuilt here rather than promoted to a featureless
// home, for the same reason pppoe's are: promoting them is a change to
// bm-agent's layout this task has no business making.
//
// WHAT MOVED HERE FROM `wanbind/service.uc`. `guarded()`, `directCaller()` and
// `deferrable()` were that file's own copy of this seam since T63 - renamed
// `routeGuarded`/`inlineGuarded`, `directCaller`/`deferredCaller` and
// `deferrable` below, they live here now. `service.uc` called through the
// view's uncounted door instead of holding a request itself, before T64;
// `receipt()` did not move here either way: it composes a reply out of a
// SECOND controller call (`bind.bindings`), which is a view's job, not a
// router's, and it lives in `wanbind/view/ubus_write.uc` now.
//
// SINCE T66 A GUARDED WRITE ON THE DAEMON TAKES THE DEFERRED ROAD. The daemon
// publishes through `bm.api.ubus.serve`, whose fence builds the `{args, info,
// raw}` shape with a working `raw.defer` - so a guard is asked over the
// asynchronous caller and the reply waits for `bm.agent` to answer. THE INLINE
// ROAD IS NOT GONE: `view/ubus.call()` (no request at all), a table entry called
// with a bare `{args}`, and a `defer()` that refuses all still fall through to it,
// which is why both callers stay below rather than one replacing the other.

import { call as busCall, callAsync as busCallAsync, defer as busDefer, reply as busReply } from 'bm.api.ubus';
import { err } from 'bm.lib.log';

import * as bindCtl from 'bm.wanbind.ctl.bind';
import * as bindCheckCtl from 'bm.wanbind.ctl.bind_check';
import * as bindManyCtl from 'bm.wanbind.ctl.bind_many';
import * as eventsCtl from 'bm.wanbind.ctl.events';
import * as findingsCtl from 'bm.wanbind.ctl.instance_findings';
import * as flushCtl from 'bm.wanbind.ctl.flush';
import * as infoCtl from 'bm.wanbind.ctl.info';
import * as instanceSetCtl from 'bm.wanbind.ctl.instance_set';
import * as leaseEvents from 'bm.wanbind.ctl.lease_events';
import * as monitorCtl from 'bm.wanbind.ctl.monitor';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as seats from 'bm.wanbind.ctl.seats';
import * as settingsCtl from 'bm.wanbind.ctl.settings';
import * as verifyCtl from 'bm.wanbind.ctl.verify';
import * as optionsCtl from 'bm.wanbind.ctl.options';

/** How long a guard arm may take before the bus gives up on it. `bm.agent` is
 * on the same router and answers `guard_arm` out of its own memory; two
 * seconds is the window `wanbind/service.uc`'s own `CALL_TIMEOUT_S` gave the
 * same call before T64, and the window `bm/pppoe/ctl/router.uc` gives it too. */
const CALL_TIMEOUT_S = 2;

/** The two calling conventions this object has, exported so a probe can walk
 * them without a second, hand-copied list. */
export const KINDS = [ 'sync', 'guarded' ];

/**
 * Dotted controller name -> `{fn, kind}`, for all twenty-nine methods
 * `packages/contract/bm.wanbind.json` publishes. Keyed by the CONTROLLER
 * rather than by the method name, because that is the field `row.controller`
 * carries and the only one this file ever looks anything up by - two methods
 * naming one controller would collide here exactly as they would on the wire.
 */
const BINDINGS = {
	'bm.wanbind.ctl.options.choices': { fn: optionsCtl.choices, kind: 'sync' },
	'bm.wanbind.ctl.info.info': { fn: infoCtl.info, kind: 'sync' },
	'bm.wanbind.ctl.info.stats': { fn: infoCtl.stats, kind: 'sync' },
	'bm.wanbind.ctl.lease_events.lease': { fn: leaseEvents.lease, kind: 'sync' },
	'bm.wanbind.ctl.seats.assignments': { fn: seats.assignments, kind: 'sync' },
	'bm.wanbind.ctl.seats.waiting': { fn: seats.waiting, kind: 'sync' },
	'bm.wanbind.ctl.seats.pin': { fn: seats.pin, kind: 'sync' },
	'bm.wanbind.ctl.seats.reassign': { fn: seats.reassign, kind: 'sync' },
	'bm.wanbind.ctl.seats.unassign': { fn: seats.unassign, kind: 'sync' },
	'bm.wanbind.ctl.seats.release': { fn: seats.release, kind: 'sync' },
	'bm.wanbind.ctl.events.list': { fn: eventsCtl.list, kind: 'sync' },
	'bm.wanbind.ctl.bind.bindings': { fn: bindCtl.bindings, kind: 'sync' },

	// The one-to-one bindings and the seven that arm a guard (O109): the two
	// writes among them, `bind` and `unbind`.
	'bm.wanbind.ctl.bind.bind': { fn: bindCtl.bind, kind: 'guarded' },
	'bm.wanbind.ctl.bind.unbind': { fn: bindCtl.unbind, kind: 'guarded' },

	// `bind_check` runs the same gate the write runs and writes nothing, so it
	// is NOT on the arming list and is a plain call like any read.
	'bm.wanbind.ctl.bind_check.bindCheck': { fn: bindCheckCtl.bindCheck, kind: 'sync' },

	'bm.wanbind.ctl.info.interfaces': { fn: infoCtl.interfaces, kind: 'sync' },
	'bm.wanbind.ctl.info.wanList': { fn: infoCtl.wanList, kind: 'sync' },
	'bm.wanbind.ctl.settings.get': { fn: settingsCtl.get, kind: 'sync' },
	'bm.wanbind.ctl.settings.set': { fn: settingsCtl.set, kind: 'guarded' },

	'bm.wanbind.ctl.instance_findings.instanceCheck': { fn: findingsCtl.instanceCheck, kind: 'sync' },
	'bm.wanbind.ctl.instance_set.instanceSet': { fn: instanceSetCtl.instanceSet, kind: 'guarded' },
	'bm.wanbind.ctl.instance_set.instanceDelete': { fn: instanceSetCtl.instanceDelete, kind: 'guarded' },

	// The batch forms of bind/unbind - what the module hands over when it stops
	// writing its own bindings.
	'bm.wanbind.ctl.bind_many.bindMany': { fn: bindManyCtl.bindMany, kind: 'guarded' },
	'bm.wanbind.ctl.bind_many.unbindMany': { fn: bindManyCtl.unbindMany, kind: 'guarded' },

	'bm.wanbind.ctl.reload.reloadConfig': { fn: reloadCtl.reloadConfig, kind: 'sync' },
	'bm.wanbind.ctl.pass.reconcileNow': { fn: passCtl.reconcileNow, kind: 'sync' },
	'bm.wanbind.ctl.flush.flush': { fn: flushCtl.flush, kind: 'sync' },
	'bm.wanbind.ctl.monitor.rulesReport': { fn: monitorCtl.rulesReport, kind: 'sync' },
	'bm.wanbind.ctl.monitor.ruleExplain': { fn: monitorCtl.ruleExplain, kind: 'sync' },
	'bm.wanbind.ctl.verify.verify': { fn: verifyCtl.verify, kind: 'sync' }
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
 * for the `{args, info, raw}` shape that fence builds. Two other shapes still
 * reach this file: a probe calling `table[name].call({args})` hands a bare
 * `{args}` with no `raw` key at all, and - dead code since T66's `wanbindd.uc`
 * stopped raw `bus.publish()` - the ubus.request RESOURCE itself, which `type()`
 * answers `'resource'` for and has no `.raw` property to read. Both fall through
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
 * way; `packages/ci/probes/wanbind/ctl_router.uc` is where the two callers are
 * told apart, with one injected that really does answer later. That is the road
 * `wanbind/service.uc`'s `guarded()` was before T64, and the reason its "this
 * build cannot hold the request open" sentence is gone rather than moved: on
 * the `off` policy `withGuardAsync` calls `done` before it returns, and on
 * `arm` with a synchronous caller `bm.agent` answers inside `busCall`, so
 * `held` is set either way. It is still read defensively, because a caller
 * injected by somebody else is the one thing this file cannot promise about.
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
			reason: 'bm.wanbind ' + controller + ' is published but nothing binds it in this build'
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
