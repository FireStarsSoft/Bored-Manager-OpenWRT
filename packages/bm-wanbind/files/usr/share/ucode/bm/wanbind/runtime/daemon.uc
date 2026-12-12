// The service's own entry point. `wanbindd.uc`'s boot order, in the shape
// `bm.agent.runtime.daemon` and `bm.pppoe.runtime.daemon` already settled on
// - every fact about WHY a step sits where it does belongs to the file that
// owns the step, not this one; this file is the order itself.
//
// `main(options)` RETURNS THE EXIT CODE AND NEVER CALLS `exit()` - that is
// `usr/share/bm/wanbindd.uc`'s one job now, so a probe can drive a whole boot
// and read the number back rather than watching a process die. `options` is
// accepted and left unread, for the reason `bm.pppoe.runtime.daemon`'s own
// header gives for itself: this boot never retried anything before T66 and
// still does not - a name still held at start is almost always the previous
// process's own registration, and procd's five-second respawn was always the
// answer - so nothing below calls `options.sleep`. The parameter stays in
// the signature so a probe driving this boot can call `main({...})` without
// its shape disagreeing with the other two daemons', and so the day a retry
// does land here it has somewhere to plug in.
//
// TWO GUARD DOORS, THE SAME FENCE THE OTHER TWO DAEMONS STAND BEHIND.
// `bm.api.ubus.guard` catches an exception `uc_ubus_vm_handle_exception`
// would otherwise take `uloop_end()` down for, `bm.api.loop.guard` does the
// same for a timer callback via `uc_uloop_vm_call`. Both log and let the
// loop keep running here, because a caller three layers up finding this
// daemon gone is worse than one whose single request could not be answered.
//
// THE ORDER BELOW IS `wanbindd.uc`'s OWN ORDER, WITH THREE INSERTIONS: the
// guard doors (5), the rejoin wiring (6 and 9), and the pass-trigger fold
// (10). Configuration is still read before anything is published - a router
// with nothing configured says so and stops rather than answering questions
// about nothing - but it now runs AFTER the ubus connection is made rather
// than before it, because `wansCtl.attachApi()` and the rejoin wiring both
// need that connection first and there is no reason left to make two kinds
// of "first" out of one boot.
//
// THE IFACE HOTPLUG HOOK IS GONE, AND STEP 10 IS ITS REPLACEMENT. Every
// notify netifd sends already reaches `ctl/wans.fold()` through the
// subscription `wansCtl.begin()` makes below - that ingestion was never
// filtered by what any section named, and still is not [P6]. What the hook
// did that `fold()` alone does not is decide which of those notifies is
// worth pulling the reconcile pass forward for, and `ctl/wans.onFold()` is
// the seam that exists for a caller to be told after a fold rather than to
// poll for one - so this file wires it to `ctl/triggers.shouldPass`, which
// answers that exact question off the same name set and the same
// before/after shapes the hook used to compute from `uci show` and a `sed`
// pipeline. Nothing here filters the STORE; only the pass timer's early
// wakeup is filtered, same as it always was.
//
// `bm.api.rtnl.listen` IS NOT WIRED HERE. The netlink listener is real and
// importable, and nothing about this boot refuses it - but nothing this
// package's design states what a wanbind listener would be FOR: the
// thirty-second pass timer already reconciles every binding and every
// instance on its own, and `ctl/tables`'s status read-back already closes
// the one gap netifd's own notifies cannot (a `network reload` after an
// `ip4table` write emits none). Adding a listener with no stated trigger
// would be a second clock ticking beside the one this file already arms, for
// a rule nobody has written down - left out on purpose, not by oversight.

import { err, notice, prefix } from 'bm.lib.log';
import { compatibility } from 'bm.ctl.meta';

import * as apiLoop from 'bm.api.loop';
import * as apiUbus from 'bm.api.ubus';
import { attach as attachNetifd } from 'bm.api.netifd';
import { attach as attachProcd } from 'bm.api.procd';
import { attach as attachUci } from 'bm.api.uci';
import * as rtnl from 'bm.api.rtnl';

import * as cfg from 'bm.wanbind.ctl.config';
import * as seats from 'bm.wanbind.ctl.seats';
import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as triggers from 'bm.wanbind.ctl.triggers';
import { RELEASE } from 'bm.wanbind.ctl.info';
import { table as wanbindTable } from 'bm.wanbind.view.ubus';

import { start as startRejoin } from 'bm.wanbind.runtime.rejoin';

/** Logged, never thrown - the floor under a callback neither guard door
 * wrapped itself (`bm.api.ubus.guard`'s and `bm.api.loop.guard`'s own
 * headers name the fatal arm each one stands in front of). Copied from
 * `bm.pppoe.runtime.daemon`, unchanged. */
function onException(where) {
	return function(e) {
		err('daemon: an uncaught exception reached the ' + where + ' guard: ' + e);
	};
}

/** The one name this daemon ever publishes. */
const OBJECT = 'bm.wanbind';

/** `wanbindd.uc`'s boot, in order, plus the guard doors and the rejoin wiring
 * T66 adds. Returns the exit code. */
export function main(options) {
	// Before anything else is said: `bm.lib.log`'s own header is why - three
	// daemons share one module, and a line still tagged `bm-agent` would send
	// `logread -e bm-wanbind` away with nothing.
	prefix('bm-wanbind');

	// 1. A correct refusal, not a crash - `compat.reason` is already a full
	// sentence and 0 is deliberate: procd does not look at this daemon's exit
	// status at all, and its retry limit here is unlimited (`wanbindd.uc`'s
	// own reasoning, carried over unchanged).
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

	// 4. Doors that hold no bus until told, and this package's own facts
	// store told the same way.
	attachUci({ bus: apiUbus });
	attachNetifd({ bus: apiUbus });
	attachProcd({ bus: apiUbus });
	wansCtl.attachApi();

	// 5. The exception fence `wanbindd.uc` never had - see the header.
	apiUbus.guard(onException('ubus'));
	apiLoop.guard(onException('loop'));

	let table = wanbindTable();
	let rejoin = startRejoin({ serve: function() {
		return apiUbus.serve(OBJECT, table);
	} });

	// 6.
	apiUbus.onLost(rejoin.onLost);

	// 7. A router with nothing configured says so and stops rather than
	// publishing an object that answers questions about nothing.
	reloadCtl.load();

	// 8.
	if (!apiUbus.serve(OBJECT, table)) {
		// Almost always a second copy already holding the name. procd will
		// restart this one in five seconds, which is the right answer if the
		// other copy is on its way out and the wrong-but-harmless one if it
		// is not. `wanbindd.uc` never retried a failed serve either, so this
		// is the same answer in the same shape.
		err('cannot publish bm.wanbind; procd\'s respawn takes over');
		apiLoop.done();

		return 1;
	}

	rejoin.markServed();
	notice('published bm.wanbind, release ' + RELEASE);

	// 9. `wanbind/service.uc`'s own `start()`, its body unchanged except that
	// the store's `onRemove` now goes to the rejoin timer rather than to
	// nowhere, the way it did on every boot before T66.
	let snap = cfg.snapshot();

	if (!rtnl.usable())
		err('netlink is not answering; no ip rule can be written on this router');

	// Said at start rather than only in a comment, because the option is one
	// word in a file and what it does is now two different things to the two
	// halves. A pass still runs and the timer is still armed: the bindings are
	// the router's own and are kept in force, and only the pools are off.
	if (!seats.main().enabled) {
		notice(sprintf('instances are switched off in /etc/config/bm_wanbind, so no client on any LAN will be handed a WAN. The %d one-to-one binding(s) in the file are not an instance and are still reconciled every %ds; `option enabled 1` on the main section brings the pools back',
			length(cfg.directConfigured(snap)), seats.main().interval));
	}

	// Subscribe, then fill - `ctl/wans.begin` in that order, which is [N4]'s
	// bootstrap rule. From here on the facts store is kept up to date by the
	// notifies and the one-second audit, so a pass costs netifd nothing at all;
	// before T60 every pass dumped it, and so did every ubus call.
	let started = wansCtl.begin(rejoin.onRemove);

	if (!started.subscribed) {
		rejoin.retrySubscribe();
		notice('this daemon is not subscribed to netifd, so the WAN facts are kept up to date by the one-second audit alone');
	}

	notice(sprintf('netifd read by %s: %d interface(s), %s',
		started.source, started.interfaces,
		started.read ? 'read whole' : 'still being audited'));

	passCtl.pass();
	passCtl.schedule();

	// 10. The iface hotplug hook's replacement - see the header's own
	// paragraph. Every notify already reached the store above; this is only
	// the pass timer's early wakeup.
	wansCtl.onFold(function(name, before, after) {
		if (triggers.shouldPass(name, before, after))
			passCtl.soon('netifd');
	});

	// 11.
	apiLoop.run();
	apiLoop.done();

	return 0;
};
