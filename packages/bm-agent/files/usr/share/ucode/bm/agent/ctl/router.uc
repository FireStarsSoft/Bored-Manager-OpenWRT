// The binding from a dotted controller name to a function, the ONLY place
// `bm.agent`'s counter is bumped from the ctl side of the view/ctl line, and
// the seam that turns a deferrable ubus request into a controller call and a
// controller's answer back into a ubus reply.
//
// WHY THIS FILE EXISTS AND `bm/agent/view/ubus.uc` DOES NOT DO ITS JOB (D173).
// `view -> api` is a refused edge (`packages/docs/layers.md#table:edges`), so
// the view cannot call `bm.api.ubus.defer`/`.reply` itself - a reply that
// arrives after a handler has returned needs both. `ctl -> view` is refused
// the other way, so the router cannot import the view's generated table
// either. What is left is the shape below: the view decodes a bus call's
// arguments into a controller's argument list and hands this file the
// decoded `argv`, the request, and a `format(answer, argv)` closure of its
// own; this file owns the one thing both `defer` and `reply` require - the
// bus request - and the one thing the counter requires - being `ctl`.
//
// THE 29 BINDINGS ARE EVERY CONTROLLER THE CONTRACT PUBLISHES, in the shape `packages/contract/*.json` publishes them
// (`bm/agent/view/methods_gen.uc`, generated). `bound()` and `names()` exist
// so a probe can assert the router carries exactly the set the contract
// says it should, without either file hand-copying the other's list.
//
// THREE KINDS, BECAUSE THREE CALLING CONVENTIONS EXIST ON THIS ROUTER TODAY.
// There were four until 3.0.0: `done2` was `install.group(request, options)`,
// whose own first argument stayed out of the options object, and it left with
// the `install_packages` verb that was its only row (T84, D3). The function is
// still exported and `bmctl install-group` still calls it - what went is the
// ubus road to it, and with it a calling convention no row used and no probe
// could reach.
//
//   sync   a plain function of the decoded arguments. No daemon call, no
//          question of deferring - `binding.fn(...argv)`, formatted, done.
//   done   a controller taking ONE options object that carries `caller`,
//          `exec` and `done` alongside whatever the method itself decoded -
//          `capacity.report`, `readiness.report`, `metrics.dashboard` and
//          the rest of [F41]'s injected-caller family, plus the executor
//          seam §4 adds for `update.uc`.
//   job2   `install.one(request, options)`, which never defers: a job outer
//          answers at once and keeps running in the background under the
//          daemon's own executor, so there is nothing here to hold a bus
//          reply open for.
//
// THE DEFERRABLE TEST READS ONE SHAPE AND NOTHING ELSE. `request.raw` is set,
// and is not null, and `request.raw.defer` is a function, ONLY for a request
// `bm.api.ubus.serve`'s fence built through `inbound()` - the shape T43's
// runtime will publish through. Two other shapes reach this file today and
// both must read as NOT deferrable: a probe calling `table[name].call({args})`
// directly hands a bare `{args}` with no `raw` key at all, and `agentd.uc`'s
// pre-T43 raw `bus.publish()` hands a handler the bare ubus.request RESOURCE
// itself - `type()` answers `'resource'`, and a resource has no `.raw`
// property to read. Both fall through to the same non-deferred road a CLI
// gets, which is the only road either shape could ever have used.
//
// THE LATCH EXISTS BECAUSE `bm.api.ubus.reply` REFUSES A SECOND REPLY BUT
// SAYS SO QUIETLY - it answers `{ok:false, reason:...}` to whoever called it
// a second time, which on this road is nobody: `done` is the controller's own
// callback and nothing here reads what it returns. Left unguarded, a
// controller with a bug that called `done` twice would have its second
// answer vanish with no trace at all. The guard here turns that into a
// logged line instead, and stops a raise reaching this file's own catch from
// trying to answer a request that was already answered.
//
// `configure({exec})` IS THE DAEMON'S ONE DOOR INTO THIS FILE, called once at
// start-up (T43). Nothing here defaults it to anything but inline execution -
// `null` is a valid, deliberate answer, meaning "run every step in the same
// call that asked for it", which is exactly right for `bmctl` and for every
// probe that never calls `configure` at all.

import { serve, info as ctlInfo, stats as ctlStats, contract as ctlContract, reload as ctlReload } from 'bm.agent.ctl.info';
import { list as snapshotList, meta as snapshotMeta, bundle as snapshotBundle, take as snapshotTake, remove as snapshotRemove } from 'bm.agent.ctl.snapshot';
import { diff as restoreDiff } from 'bm.agent.ctl.restore';
import { arm as guardArm, confirm as guardConfirm, cancel as guardCancel, status as guardStatus, restoreGuarded } from 'bm.agent.ctl.guard';
import { check as updateCheck, apply as updateApply, rollback as updateRollback, status as updateStatus } from 'bm.agent.ctl.update';
import { report as readinessReport } from 'bm.agent.ctl.readiness';
import { one as installOne, status as installStatus } from 'bm.agent.ctl.install';
import { report as capacityReport, directCaller, deferredCaller } from 'bm.agent.ctl.capacity';
import { current as tuneCurrent, apply as tuneApply } from 'bm.agent.ctl.tune';
import { dashboard as metricsDashboard, devices as metricsDevices, interfaces as metricsInterfaces } from 'bm.agent.ctl.metrics';
import { run as selftestRun } from 'bm.agent.ctl.selftest';
import { defer as busDefer, reply as busReply } from 'bm.api.ubus';
import { err } from 'bm.lib.log';

/** The four calling conventions §2 of the T42 spec names, exported so a probe
 * can walk them without a second, hand-copied list. */
export const KINDS = [ 'sync', 'done', 'job2' ];

/**
 * Dotted controller name -> `{fn, kind}`, for every method `bm/agent.uc`'s
 * 22 and T40-T42's 9 additions publish. Keyed by the CONTROLLER, not the
 * method name, because that is the field `row.controller` carries and the
 * only one this file ever looks anything up by - two methods naming the same
 * controller would collide here exactly as they would on the wire.
 */
const BINDINGS = {
	'bm.agent.ctl.info.info': { fn: ctlInfo, kind: 'sync' },
	'bm.agent.ctl.info.stats': { fn: ctlStats, kind: 'sync' },
	'bm.agent.ctl.info.contract': { fn: ctlContract, kind: 'sync' },
	'bm.agent.ctl.info.reload': { fn: ctlReload, kind: 'sync' },
	'bm.agent.ctl.snapshot.list': { fn: snapshotList, kind: 'sync' },
	'bm.agent.ctl.snapshot.meta': { fn: snapshotMeta, kind: 'sync' },
	'bm.agent.ctl.snapshot.bundle': { fn: snapshotBundle, kind: 'sync' },
	'bm.agent.ctl.snapshot.take': { fn: snapshotTake, kind: 'sync' },
	'bm.agent.ctl.snapshot.remove': { fn: snapshotRemove, kind: 'sync' },
	'bm.agent.ctl.restore.diff': { fn: restoreDiff, kind: 'sync' },
	'bm.agent.ctl.guard.arm': { fn: guardArm, kind: 'sync' },
	'bm.agent.ctl.guard.confirm': { fn: guardConfirm, kind: 'sync' },
	'bm.agent.ctl.guard.cancel': { fn: guardCancel, kind: 'sync' },
	'bm.agent.ctl.guard.status': { fn: guardStatus, kind: 'sync' },
	// `config_restore`'s door from apiVersion 4, and the row that replaced
	// `bm.agent.ctl.restore.restore` rather than sitting beside it: a name in
	// this table is reachable from the bus, and leaving the unguarded entry
	// published would have made the guard optional by spelling. The arming
	// has to sit OUTSIDE the function `guard.cancel` and `guard.expire` call
	// to put a snapshot back - otherwise a cancel under the 3.0.0 `auto`
	// default would arm a second guard while undoing the first - so the
	// wrapper lives in the file that already owns both.
	'bm.agent.ctl.guard.restoreGuarded': { fn: restoreGuarded, kind: 'sync' },
	'bm.agent.ctl.update.check': { fn: updateCheck, kind: 'done' },
	'bm.agent.ctl.update.apply': { fn: updateApply, kind: 'done' },
	'bm.agent.ctl.update.rollback': { fn: updateRollback, kind: 'done' },
	'bm.agent.ctl.update.status': { fn: updateStatus, kind: 'sync' },
	'bm.agent.ctl.readiness.report': { fn: readinessReport, kind: 'done' },
	// `readiness.requirements` and `install.group` stood here until 3.0.0.
	// A name in this table is a name the bus can reach, so they went with the
	// two verbs that named them (T84, D3) rather than being left as rows
	// nothing dispatches to. Both functions are still exported and still run:
	// `bmctl requirements` and `bmctl install-group` import them directly
	// (`bm/agent/view/cli.uc:48-49`), which is the road the console has always
	// taken and needs no ubus entry at all.
	'bm.agent.ctl.install.one': { fn: installOne, kind: 'job2' },
	'bm.agent.ctl.install.status': { fn: installStatus, kind: 'sync' },
	'bm.agent.ctl.capacity.report': { fn: capacityReport, kind: 'done' },
	'bm.agent.ctl.tune.current': { fn: tuneCurrent, kind: 'sync' },
	'bm.agent.ctl.tune.apply': { fn: tuneApply, kind: 'sync' },
	'bm.agent.ctl.metrics.dashboard': { fn: metricsDashboard, kind: 'done' },
	'bm.agent.ctl.metrics.devices': { fn: metricsDevices, kind: 'done' },
	'bm.agent.ctl.metrics.interfaces': { fn: metricsInterfaces, kind: 'sync' },
	'bm.agent.ctl.selftest.run': { fn: selftestRun, kind: 'sync' }
};

/** The executor `configure()` stored, or `null` for inline. Module-level
 * because `route()` has no other way to reach what the daemon configured
 * once at start-up - the same reason `served` sits in `agent/ctl/info.uc`
 * as a plain module variable rather than being threaded through every call. */
let configuredExec = null;

/**
 * Whether `request` came from a live bus call through `bm.api.ubus.serve`'s
 * fence - see the header for the two shapes that must read false here.
 */
function deferrable(request) {
	if (type(request) != 'object')
		return false;

	let raw = request.raw;

	return (raw != null && type(raw.defer) == 'function');
}

/** `done`-kind: the controller's single options argument. */
function invokeDone(fn, base, caller, exec, done) {
	return fn({ ...base, caller: caller, exec: exec, done: done });
}

/**
 * The reply-once latch behind every deferred `done`. `bm.api.ubus.reply`
 * already refuses a second reply on the same request, but silently from this
 * door's point of view - `done` is the controller's own callback, and
 * nothing upstream of it would otherwise learn a reply was refused. Guarding
 * `sent` here turns a controller bug that fired `done` twice into a logged
 * line instead of a second answer that simply vanishes; reading `busReply`'s
 * own answer is what turns THIS being the only reply attempt into a logged
 * line too, on the two roads `bm.api.ubus.reply` itself refuses one - a
 * request `defer()` never actually opened, and one already closed by the C
 * before this got to it - both of which otherwise leave a caller waiting on
 * a bus reply that never arrives with nothing in `logread` to explain why.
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

/**
 * `done`: run the controller, deferred or not, and answer with
 * either the formatted reply (not deferred) or the marker `bm.api.ubus`'s
 * fence consumes (deferred).
 *
 * NOT DEFERRABLE, OR `busDefer` ITSELF REFUSED: the same road either way -
 * `caller = directCaller()`, `exec = null`, `done = function(){}` - because a
 * request nobody can hold open must finish before this call returns, and the
 * only way that happens is a synchronous caller and inline steps.
 *
 * DEFERRABLE: `caller = deferredCaller()` [F41], `exec` is whatever
 * `configure()` last stored, and `done` is the latch above. `fn` itself
 * RAISING before it ever calls `done` is caught here and answered through the
 * SAME latch - `{ok:false, internal:true, reason:'the handler raised: '+e}` -
 * so a controller that dies half way through still closes the request rather
 * than leaving it open for ever.
 */
function routeDeferrable(controller, fn, request, argv, format) {
	let invoke = invokeDone;
	let base = argv[0];

	let inline = function() {
		let answer = invoke(fn, base, directCaller(), null, function() {});

		return format(answer, argv);
	};

	if (!deferrable(request))
		return inline();

	let marker = busDefer(request);

	if (marker === null)
		return inline();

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
	};

	try {
		invoke(fn, base, deferredCaller(), configuredExec, done);
	}
	catch (e) {
		err('router: ' + controller + ' raised: ' + e);

		send({ ok: false, internal: true, reason: 'the handler raised: ' + e });
	}

	return marker;
}

/**
 * `job2`: `install.one`, which never defers. The executor is the one
 * `configure()` stored when the call arrived deferrable - so the daemon's
 * real installer keeps running after the reply goes out - and `null`
 * otherwise, which is what makes `bmctl install` and a probe both finish the
 * whole job before `route()` returns.
 */
function routeJob2(fn, request, argv, format) {
	let exec = deferrable(request) ? configuredExec : null;

	return format(fn(argv[0], { exec: exec }), argv);
}

/** True when `controller` names a bound function - for the view's own
 * "no decoder in this build" guard and for a probe walking the contract. */
export function bound(controller) {
	return exists(BINDINGS, controller);
};

/** Every bound dotted name, sorted - the set a probe compares against the
 * generated table's own controller list. */
export function names() {
	return sort(keys(BINDINGS));
};

/**
 * The daemon's one door into this file (T43): `{exec}`, an
 * `exec(fn, done)` that runs `fn()` - one external call - somewhere and calls
 * `done(result)` once, now or later. `null`/absent leaves the default in
 * place, which is inline execution - every existing probe's assumption and
 * `bmctl`'s only road, since neither has a loop to defer into.
 *
 * Refuses only a non-function `exec`; anything else - no argument, an object
 * with no `exec` key - is read as "go back to inline" rather than as a
 * mistake, because clearing the executor is exactly what a probe's `reset()`
 * between sections needs to do.
 */
export function configure(opts) {
	let options = (type(opts) == 'object') ? opts : {};
	let exec = options.exec;

	if (exec != null && type(exec) != 'function')
		return false;

	configuredExec = (type(exec) == 'function') ? exec : null;

	return true;
};

/**
 * Route one decoded call. `row` is a `bm/agent/view/methods_gen.uc` entry
 * (`{controller, ...}`); `request` is whatever the bus (or a probe) handed
 * the view; `argv` is `VERBS[name].decode(args)`; `format(answer, argv)` is
 * the view's own reply shape.
 *
 * `serve()` RUNS FIRST, BEFORE ANYTHING BELOW CAN REFUSE OR RAISE - it is
 * `stats().served`, and the promise `bm/agent/ctl/info.uc`'s header makes is
 * that the count is of requests this router was ASKED to serve, not of the
 * ones that happened to succeed.
 */
export function route(row, request, argv, format) {
	serve();

	let controller = (type(row) == 'object') ? row.controller : null;
	let binding = (controller != null && exists(BINDINGS, controller)) ? BINDINGS[controller] : null;

	if (binding === null) {
		let reason = 'no controller is bound to ' + controller;

		err('router: ' + reason);

		return { ok: false, internal: true, reason: reason };
	}

	if (binding.kind == 'sync')
		return format(binding.fn(...argv), argv);

	if (binding.kind == 'job2')
		return routeJob2(binding.fn, request, argv, format);

	return routeDeferrable(controller, binding.fn, request, argv, format);
};
