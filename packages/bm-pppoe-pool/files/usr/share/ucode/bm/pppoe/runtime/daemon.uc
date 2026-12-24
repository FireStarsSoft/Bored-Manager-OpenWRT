// The service's own entry point. `pppoed.uc`'s boot order, exactly, plus the
// insertions T51 and T66 added - and nothing else moved, because every fact
// about WHY a step sits where it does belongs to the file that owns the
// step, not this one; this file is the order itself.
//
// `main(options)` RETURNS THE EXIT CODE AND NEVER CALLS `exit()` - that is
// `usr/share/bm/pppoed.uc`'s one job now, the same split
// `bm.agent.runtime.daemon` already made (that file's own header is the
// precedent this one copies: `main(options)`, the `options.sleep` seam, the
// numbered steps, the `onException` guard doors).
//
// `options` IS ACCEPTED FOR THE SAME REASON, LEFT UNREAD FOR A DIFFERENT ONE.
// The agent's seam exists because ITS boot blocks - a serve retry sleeps
// between tries, `update.resume()` may block for up to ten minutes - and a
// probe needs a fake clock under both. This boot has neither: `pppoed.uc`
// never retried a failed serve (a name still held is almost always the
// previous process's own registration, and procd's five-second respawn was
// always the answer here) and this package resumes no pending job. So
// nothing below calls `options.sleep`, but the parameter stays in the
// signature - a probe that wants to drive this boot the way it drives the
// agent's can call `main({...})` without the two signatures disagreeing, and
// the day a retry or a resume lands here it has somewhere to plug in rather
// than a second convention invented from nothing.
//
// TWO GUARD DOORS, ADDED HERE AT T51, THAT `pppoed.uc` NEVER HAD.
// `bm.api.ubus.guard` and `bm.api.loop.guard` are the exact fence
// `bm.agent.runtime.daemon`'s header describes at length: a callback that
// crosses the ubus boundary and raises is fatal to uloop by default
// (`uc_ubus_vm_handle_exception`'s own `error: uloop_end();` arm in
// `ucode-src/lib/ubus.c`), and T47 put this package on the same `bm.api.*`
// connection the agent rides - the C-module calls that file's own header
// says it took OUT of `pppoed.uc` are exactly the calls this fence now
// stands in front of. A raise here logs and lets the loop keep running,
// because a caller three layers up finding this daemon gone is worse than
// one whose single request could not be answered.
//
// THE ORDER BELOW IS `pppoed.uc`'s OWN ORDER, WITH THREE INSERTIONS. Config
// first. ubus and uloop next, because publishing an object registers it
// against the loop that will serve it, and because the netifd listener
// `live.uc` opens needs the same connection. The guard doors and the
// `onLost` wire sit right after the doors are attached and before
// `live.load()`, because both are about surviving a loss and a loss can
// happen from the moment the connection exists, not from the moment the
// first fill lands. `live.load()` still runs before `serve()`, unchanged:
// `table()` (`bm.pppoe.view.ubus`) reads the pool records `load()` just
// populated, and publishing an object ahead of having anything to answer
// with is a caller reaching a served name that says nothing yet.
// `live.start()` is still last, unchanged, and is still where the netifd
// subscription is made BEFORE the first fill [N4] - `live.begin()` calls
// `netifdSubscribe(...)` FIRST and `fill({atStart:true})` SECOND
// (`ctl/live.uc`'s own header names the race a fill-first order cannot win),
// and `live.start()` calls `begin()` before anything else it does. So the
// ordering T51's own task asked for was already shipped by `ctl/live.uc`
// itself; nothing here invents a second subscription to look busy.
//
// O105 (T66): ONE SHARED TIMER, NOT TWO. Before this task, a bus loss on
// this package armed TWO independent one-second timers in two different
// files: `ctl/live.uc`'s own netifd-resubscribe retry, and this file's own
// `rejoinOn()` object-re-serve retry, both literally named `REJOIN_MS = 1000`
// a few hundred lines apart. `ctl/live.uc`'s own header had said since T47
// that its timer was meant to move to a runtime it did not yet have; T51
// built this file without moving it (there was nowhere yet for it to go that
// did not cross a feature boundary), and T52 found the re-serve half missing
// entirely and added `rejoinOn()` here rather than duplicate
// `bm.agent.runtime.rejoin`'s shape into a file that carries feature
// `pppoe` importing one that carries feature `agent` -
// `packages/docs/layers.md#anchor:feature-scoping` refuses that edge
// outright. O105 named both of those as the same unfinished move and T66 is
// where it lands: `bm.pppoe.runtime.rejoin`, built to the identical shape as
// a same-feature copy (paid once, the same way `bm.agent.runtime.rejoin`
// and, from this same task, `bm.wanbind.runtime.rejoin` are each their own
// feature's copy), merges the two duties into the ONE timer wired below at
// steps 6 and 9: `onLost` re-serves before it re-subscribes, `onRemove`
// re-subscribes alone when the connection itself is fine, and neither
// cancels the shared timer until BOTH duties are done - see that file's own
// header for why "either" was rejected on review. `ctl/live.uc` keeps every
// line of bookkeeping `lost()` always wrote (`detached`, `rejoin.how/lost/
// at`, the auditor reset, `sweepSeen`); only the retry clock itself moved.
//
// EVERY LOG SENTENCE BELOW IS BYTE-IDENTICAL TO `pppoed.uc`'s OWN, on
// purpose - they are router-visible, already in `logread` on every router
// running this package, and a rewrite that changed one word for style would
// be a diff no operator asked for and every existing runbook grep would
// miss. The two new sentences O105 adds (`runtime/rejoin.uc`'s own re-serve
// and re-subscribe lines) are spelled the same way `bm.agent.runtime.
// rejoin`'s are, substituting `bm.pppoe` for `bm.agent` - the same
// precedent, not a coincidence.
//
// NO SHIM LEFT. `pppoed.uc` imported two transitional shims, `bm/log.uc` and
// `bm/meta.uc`, and both shims' own headers named this file as a remaining
// importer. The log half moved at the housekeeping pass ahead of this task:
// this file takes `bm.lib.log` directly, the same name `bm.agent.runtime.
// daemon` uses, binding straight through to the same functions with no
// behaviour change. The compatibility half retires here: `bm.meta`'s
// implementation moved to `bm/ctl/meta.uc` at T66 (O105's own task, alongside
// this file), a SHARED ctl file that carries no feature of its own
// (`packages/docs/layers.md#anchor:shared-ctl`) - so importing it from here
// crosses no feature edge at all, and the cross-feature refusal that kept
// the shim alive through T51 no longer applies. `bm/meta.uc` and the other
// four legacy shims retire with this task.

import { err, notice, prefix } from 'bm.lib.log';
import { compatibility } from 'bm.ctl.meta';

import * as apiLoop from 'bm.api.loop';
import * as apiUbus from 'bm.api.ubus';
import { attach as attachNetifd } from 'bm.api.netifd';
import { attach as attachProcd } from 'bm.api.procd';
import { attach as attachUci } from 'bm.api.uci';

import * as live from 'bm.pppoe.ctl.live';
import { RELEASE } from 'bm.pppoe.ctl.sessions';
import { table as ubusTable } from 'bm.pppoe.view.ubus';
import { start as startRejoin } from 'bm.pppoe.runtime.rejoin';

/** Logged, never thrown - the floor under a callback neither guard door
 * wrapped itself (`bm.api.ubus.guard`'s and `bm.api.loop.guard`'s own
 * headers name the fatal arm each one stands in front of). Copied from
 * `bm.agent.runtime.daemon`, unchanged. */
function onException(where) {
	return function(e) {
		err('daemon: an uncaught exception reached the ' + where + ' guard: ' + e);
	};
}

/** The one name this daemon ever publishes. */
const OBJECT = 'bm.pppoe';

/** `pppoed.uc`'s boot, in order, plus T51's guard doors and T66's shared
 * rejoin clock (steps 5's table/rejoin setup, 6 and 9). Returns the exit
 * code. */
export function main(options) {
	// Before anything else is said: `bm.lib.log`'s own header is why - three
	// daemons share one module, and a line still tagged `bm-agent` would send
	// `logread -e bm-pppoe` away with nothing.
	prefix('bm-pppoe');

	// 1. A correct refusal, not a crash - `compat.reason` is already a full
	// sentence and 0 is deliberate: procd does not look at this daemon's
	// exit status at all (`pppoed.uc`'s own reasoning, carried over
	// unchanged).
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

	// 4. Doors that hold no bus until told (§4's fourth convention).
	attachUci({ bus: apiUbus });
	attachNetifd({ bus: apiUbus });
	attachProcd({ bus: apiUbus });

	// 5. T51: the exception fence `pppoed.uc` never had - see the header.
	apiUbus.guard(onException('ubus'));
	apiLoop.guard(onException('loop'));

	// The table built once rather than re-read on every serve/re-serve -
	// `bm.agent.runtime.daemon`'s own precedent for the same reason: the
	// verb table does not change while this process is up.
	let table = ubusTable();
	let rejoin = startRejoin({ serve: function() {
		return apiUbus.serve(OBJECT, table);
	} });

	// 6. O105 (T66): the one re-fill wire `live.uc` cannot make for itself -
	// see the header's O105 paragraph. `rejoin.onLost` re-serves this
	// object, then re-subscribes `live` to netifd, sharing the one timer
	// both duties need.
	apiUbus.onLost(rejoin.onLost);

	// 7.
	// Build the configured pool index before publishing the object. start()
	// performs a pass and subscribes, but does not load the pool records again;
	// pass() checks /etc/config/network for changes, not the pool record file.
	// stats.indexBuilds exposes rebuilds independently of counter/audit ticks.
	live.load();

	// 8.
	if (!apiUbus.serve(OBJECT, table)) {
		// Almost always a second copy already holding the name. procd will
		// restart this one in five seconds, which is the right answer if the
		// other copy is on its way out and the wrong-but-harmless one if it
		// is not.
		err('cannot publish bm.pppoe; procd\'s respawn takes over');
		apiLoop.done();

		return 1;
	}

	rejoin.markServed();
	notice('published bm.pppoe, release ' + RELEASE);

	// 9. Subscribes, THEN fills - see the header's ordering paragraph;
	// `ctl/live.uc` is where that ordering actually lives, unchanged by this
	// file. `rejoin.onRemove` replaces the bare `null` T51 passed here:
	// netifd dropping its own object now arms the shared clock instead of
	// falling through to `ctl/live.uc`'s own default `lostHandler`, which no
	// longer arms anything on its own (O105 moved that duty out of `lost()`
	// itself). A boot that could not subscribe at all - netifd not on the
	// bus yet - still filled what it could and gets the same retry through
	// the third door instead: O94's own gap, closed the way
	// `bm.agent.runtime.daemon`'s own step 9 closes it.
	let began = live.start(rejoin.onRemove);

	if (!began.subscribed) {
		rejoin.retrySubscribe();
		err('daemon: could not subscribe to netifd at start; the rejoin timer keeps trying');
	}

	// 10.
	apiLoop.run();
	apiLoop.done();

	return 0;
};
