// What `bmwan` can still do with the daemon stopped.
//
// WHY THIS EXISTS. `prerm` runs `bmwan flush` after procd has already stopped
// bm-wanbind (D336, the one-flush-two-doors decision), and `bmwan instance
// delete NAME` with the daemon down is the same case a second way (D333, the
// in-process delete): a person removing an instance by hand still needs its
// rules, its firewall forwardings and its saved state taken off, and the
// only place that knowledge lives is the controllers the daemon itself
// calls. So this file does not reimplement any of it - it calls
// `bm.wanbind.ctl.flush.flush` and `bm.wanbind.ctl.instance_set.instanceDelete`
// exactly as `bm/wanbind/ctl/router.uc` does for a bus request, in a process
// that has no bus request to answer.
//
// THE CONNECTION IS HANDED IN, NEVER OPENED HERE. This file is `ctl`, and
// `packages/docs/layers.md#table:edges` refuses a `ctl` importing a C module
// (`ubus` included) outright - only a `legacy` file may hold one directly, and
// `/usr/share/bm/bmwan.uc` is that file. So the shim imports the real `ubus`
// module and hands this file its bare `connect` function through `attach()`;
// this file never sees the module itself, only what calling it produces.
//
// `wire()` RUNS AT MOST ONCE PER PROCESS, AND ONLY WHEN SOMETHING ASKS FOR IT.
// A named flush and an offline delete both need `bm.wanbind.ctl.wans`'s own
// picture of the LAN subnet - two instances can share a LAN with different
// address ranges, and only the subnet tells one's client rules from the
// other's (`ctl/flush.uc`'s own header). That picture comes from netifd, which
// this process reaches through the same connection the shim was handed, so
// `wire()` opens it once and hands it to `bm.wanbind.ctl.wans.attach` the way
// the daemon's own `attach(bus)` does. `check` and `bmwan help` never call it:
// a plain snapshot read touches no bus, and `snapshot()` below stays that way
// on purpose.
//
// A CONNECT THAT RAISES OR ANSWERS NOTHING LEAVES THIS PROCESS EXACTLY WHERE
// IT WAS: no netifd picture, which is `ctl/flush.uc`'s own "removes nothing
// rather than removing both" road for a named flush, and a `wans.attach`
// nobody called for a plain one. Nothing here fails a caller for a bus that
// was never going to be there in the first place - the whole point of this
// file is that the write still has to land.

import { call as busCall } from 'bm.api.ubus';
import { err } from 'bm.lib.log';
import { text } from 'bm.lib.uci_values';
import { snapshot as uciSnapshot } from 'bm.api.uci';

import { attachSystem } from 'bm.wanbind.ctl.prepare';
import { attach as wansAttach } from 'bm.wanbind.ctl.wans';
import * as flushCtl from 'bm.wanbind.ctl.flush';
import * as setCtl from 'bm.wanbind.ctl.instance_set';

/** The shim's bare `ubus.connect`, or `null` before `attach()` runs. Never the
 * module itself - see the header. */
let connectFn = null;

/** `wire()` runs at most once; this is the latch. */
let wired = false;

/**
 * Hand in the two things a legacy file has that this one may not reach
 * itself: a function that opens a ubus connection, and the firewall-reload
 * runner every one-to-one binding needs prepared. Always answers `true`; there
 * is nothing here for a caller to check.
 */
export function attach(deps) {
	let given = (type(deps) == 'object') ? deps : {};

	connectFn = (type(given.connect) == 'function') ? given.connect : null;

	if (type(given.runner) == 'function')
		attachSystem(given.runner);

	return true;
};

/** Open the connection this process was handed, once, and give
 * `bm.wanbind.ctl.wans` the picture of netifd it needs to read a LAN's real
 * subnet. A `connect` that raises or answers nothing is fenced here rather
 * than left to whichever caller happened to trigger the first flush. */
function wire() {
	if (wired)
		return;

	wired = true;

	if (type(connectFn) != 'function')
		return;

	let conn = null;

	try {
		conn = connectFn();
	}
	catch (e) {
		err('bm.wanbind offline: connect() raised: ' + e);
		conn = null;
	}

	if (conn)
		wansAttach(conn);
}

/**
 * The configuration alone, for `bmwan check`. No bus, no netlink, no `wire()`
 * - `check` has to work with the daemon gone and nothing else running either,
 * which is the one thing this function is not allowed to cost.
 */
export function snapshot() {
	return uciSnapshot('bm_wanbind');
};

/**
 * `bmwan flush` / `bmwan flush --instance NAME`, in-process, whether or not the
 * daemon is running - 2.5.0 never went over the bus for this and nothing here
 * changes that. `{state: null}` is `ctl/flush.uc`'s no-state mode: this process
 * has none of the daemon's bookkeeping (which engine state remembers, which
 * instances are stranded), so the flush recomputes every claim from the file
 * and from netifd instead.
 */
export function flush(args) {
	wire();

	let sent = (type(args) == 'object') ? args : {};

	return flushCtl.flush({ instance: text(sent.instance) }, { state: null });
};

/** The synchronous caller `instanceDelete` hands `withGuardAsync`: `bm.agent`
 * answered inline, never held open, because this process has no ubus request
 * to defer in the first place. `cb` is fenced - it is a callback this file did
 * not write, running inside a guard decision that must still finish either
 * way. */
function directCaller() {
	return function(object, verb, sent, cb) {
		let answer = busCall(object, verb, sent, { timeoutSec: 2 });

		try {
			if (type(cb) == 'function')
				cb(answer);
		}
		catch (e) {
			err('bm.wanbind offline: the reply callback for ' + object + ' ' + verb + ' raised: ' + e);
		}
	};
}

/**
 * `instance delete NAME` with the daemon stopped: the same
 * `bm.wanbind.ctl.instance_set.instanceDelete` a bus request reaches, run with
 * no request to hold open. `directCaller()` answers inline, so `done` always
 * runs before this function returns on every road that road actually takes -
 * the `internal:true` reply below is only for the one it does not.
 */
export function instanceDelete(args) {
	wire();

	let held = null;

	setCtl.instanceDelete(args, (answer) => {
		held = answer;

		return answer;
	}, directCaller());

	return (held !== null)
		? held
		: { ok: false, internal: true, reason: 'the delete did not answer' };
};
