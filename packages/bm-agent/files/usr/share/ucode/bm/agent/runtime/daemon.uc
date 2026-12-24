// The service's own entry point. §7's bootstrap order, exactly, and nothing
// else - every fact about WHY a step sits where it does belongs to the file
// that owns the step, not this one; this file is the order itself.
//
// `main(options)` RETURNS THE EXIT CODE AND NEVER CALLS `exit()` - that is
// `usr/share/bm/agentd.uc`'s one job, so a probe can drive a whole boot and
// read the number back rather than watching a process die. `options` exists
// for the probe only: `{ sleep(ms) }`, the blocking wait the serve retry and
// `update.resume()` both use before `loop.run()` ever starts - defaulting to
// the builtin `sleep`, which is what every real boot gets.
//
// TWO GUARD DOORS, ONE FLOOR EACH (§4.7, §4.20's [F02]/[U2] paragraphs):
// `bm.api.ubus.guard` catches an exception `uc_ubus_vm_handle_exception`
// would otherwise take out `uloop_end()` for, `bm.api.loop.guard` does the
// same for `uc_uloop_vm_call`'s own fatal arm. Both do the same thing here -
// log it and let the loop keep running - because a caller three layers up
// finding out the daemon died is a worse outcome than a caller whose request
// this boot could not identify.
//
// SERVE, THEN O94, THEN O87 - AND NOT ANY OTHER ORDER. `iface_store.begin()`
// has to run after `router.configure()` so a deferred `install_package`
// arriving the instant the object is published already has an executor to
// run through; `update.resume()` runs LAST of the three, still before
// `loop.run()`, because it may block for up to ten minutes and nothing in
// this boot needs the loop before it does (`update.uc`'s own header, O87's
// "Đơn giản nhất thắng" - simplest wins).
//
// `bm.agent.runtime.rejoin` OWNS WHAT HAPPENS AFTER: this file wires its two
// callbacks at the two places §7 names them and calls `markServed()` once,
// right after the first successful publish - see that file's header for the
// timer both callbacks share.

import * as apiUbus from 'bm.api.ubus';
import * as apiLoop from 'bm.api.loop';
import { attach as attachUci } from 'bm.api.uci';
import { attach as attachNetifd } from 'bm.api.netifd';
import { attach as attachProcd } from 'bm.api.procd';
import { compatibility } from 'bm.ctl.meta';
import { configure as routerConfigure } from 'bm.agent.ctl.router';
import { table as agentTable } from 'bm.agent.view.ubus';
import { begin as storeBegin, tick as storeTick } from 'bm.agent.ctl.iface_store';
import { resume as updateResume } from 'bm.agent.ctl.update';
import { err, notice } from 'bm.lib.log';
import { RELEASE } from 'bm.version';

import { exec as jobsExec } from 'bm.agent.runtime.jobs';
import { start as startRejoin } from 'bm.agent.runtime.rejoin';

/** The one name this daemon ever publishes. */
const OBJECT = 'bm.agent';

// §7 step 8: five tries, a second apart - almost always the previous
// process's own registration still on the bus, and the right answer either
// way is to retry rather than exit.
const SERVE_RETRIES = 5;
const SERVE_WAIT_MS = 1000;

// The audit timer O94 arms once the store has taken its first fill.
const AUDIT_MS = 1000;

/** Logged, never thrown - the floor under a callback neither guard door
 * wrapped itself (`bm.api.ubus.guard`'s and `bm.api.loop.guard`'s own
 * headers name the fatal arm each one stands in front of). */
function onException(where) {
	return function(e) {
		err('daemon: an uncaught exception reached the ' + where + ' guard: ' + e);
	};
}

/**
 * Up to `SERVE_RETRIES` tries, `sleeper(SERVE_WAIT_MS)` between them.
 * `agentd.uc`'s own pre-T43 reasoning, carried over unchanged: a `null` handle
 * is almost always the previous process's own registration still on the bus.
 */
function serveWithRetries(table, sleeper) {
	let tries = 0;

	while (tries < SERVE_RETRIES) {
		if (apiUbus.serve(OBJECT, table) !== null)
			return true;

		tries++;

		if (tries < SERVE_RETRIES)
			sleeper(SERVE_WAIT_MS);
	}

	return false;
}

/** §7's bootstrap, in order. Returns the exit code. */
export function main(options) {
	let opts = (type(options) == 'object') ? options : {};
	let sleeper = (type(opts.sleep) == 'function') ? opts.sleep : sleep;

	// 1. A correct refusal, not a crash - `compat.reason` is already a full
	// sentence (`bm.ctl.meta.compatibility`'s own header) and 0 is
	// deliberate: procd does not look at this daemon's exit status at all.
	let compat = compatibility();

	if (!compat.ok) {
		err(compat.reason);

		return 0;
	}

	// 2.
	apiLoop.init();

	// 3.
	if (!apiUbus.connect()) {
		err('cannot reach ubus - is ubusd running?');
		apiLoop.done();

		return 1;
	}

	// 4. Doors that hold no bus until told.
	attachUci({ bus: apiUbus });
	attachNetifd({ bus: apiUbus });
	attachProcd({ bus: apiUbus });

	// 5.
	apiUbus.guard(onException('ubus'));
	apiLoop.guard(onException('loop'));

	let table = agentTable();
	let rejoin = startRejoin({ serve: function() {
		return apiUbus.serve(OBJECT, table);
	} });

	// 6.
	apiUbus.onLost(rejoin.onLost);

	// 7. From here a deferred request's long externals run in loop.task
	// children.
	routerConfigure({ exec: jobsExec });

	// 8.
	if (!serveWithRetries(table, sleeper)) {
		err('cannot publish ' + OBJECT + ' after ' + SERVE_RETRIES + ' tries; procd\'s respawn takes over');
		apiLoop.done();

		return 1;
	}

	rejoin.markServed();
	notice('published ' + OBJECT + ', release ' + RELEASE);

	// 9. O94: subscribe, then fill.
	let began = storeBegin(rejoin.onRemove);

	if (!began.subscribed) {
		rejoin.retrySubscribe();
		err('daemon: could not subscribe to netifd at start; the rejoin timer keeps trying');
	}

	// 10. O94: the 1 s audit timer.
	apiLoop.rearming(AUDIT_MS, function() {
		storeTick();
	});

	// 11. O87: before loop.run(), where a blocking wait is correct - there
	// is no loop yet for a continuation to buy anything against.
	let resumed = updateResume({ sleep: sleeper });

	if (type(resumed) == 'object' && resumed.resumed === true) {
		notice('daemon: update.resume finished a pending job at start (' +
			resumed.from + ' -> ' + resumed.to + '), ok=' + resumed.ok);
	}

	// 12.
	apiLoop.run();
	apiLoop.done();

	return 0;
};
