// The running daemon, asked from outside it.
//
// WHY THIS EXISTS AT ALL, AND WHY IT IS NOT WHAT `bmctl` DOES. `bm/agent/view/
// cli.uc` calls its controllers in-process and reaches ubus for two names only,
// because most of what `bmctl` prints can be read off the disk by whoever is
// asking. Nothing this package answers can. Every session table lives in the
// daemon's own process memory (`bm/pppoe/ctl/live.uc`'s `state.pools`), filled
// by a netifd subscription that only that process holds - so a CLI calling
// `ctl/sessions.rows()` in its own short-lived process would read an empty
// router and print "no members" on a machine carrying five hundred sessions.
// `bmpppoe.uc`'s own header has said so since 2.5.0: "a CLI that cannot reach
// the daemon has nothing useful to do on its own".
//
// SO THE CLI GOES OVER THE BUS, AND THIS IS THE DOOR IT GOES THROUGH.
// `view -> api` is a refused edge (`packages/docs/layers.md#table:edges`), so
// `bm/pppoe/view/cli.uc` cannot hold `bm.api.ubus` itself; this file is `ctl`
// and may. It is the same shape `bm/agent/ctl/info.uc:649-661` already uses for
// the two names `bmctl` reads off the live agent, narrowed to one object.
//
// IT IS NOT THE ROUTER. `bm/pppoe/ctl/router.uc` carries calls INBOUND - a bus
// request arriving at this daemon's published object. This file carries them
// OUTBOUND - a short-lived process asking the daemon a question. They share a
// layer and nothing else.

import { call as busCall, has as busHas } from 'bm.api.ubus';
import { text } from 'bm.lib.uci_values';

/** The published object, written once. */
const OBJECT = 'bm.pppoe';

/** Two seconds, which is `bmctl`'s own window onto a daemon on the same
 * router: long enough for a loaded `info` over a unix socket, short enough
 * that a wedged daemon does not hold a console. */
const TIMEOUT_S = 2;

/**
 * Whether the daemon is on the bus to be asked.
 *
 * `true` ONLY for a true answer, AND NO PROBE IN THIS TREE CAN SHOW WHY.
 * `packages/ci/fakes/ubus.uc`'s `list()` always answers an array for a named
 * object, so `api/ubus.has` through that fake is true or false and never null -
 * which makes `=== true` and `!== false` the same test under every probe here.
 * They are not the same test on a router. `bm.api.ubus.has` answers `null` when the bus
 * itself would not say - no connection, a list that could not be read - and
 * `null` is not "no": a CLI that printed "is bm-pppoe running?" for a ubusd
 * that merely timed out would send somebody to restart a service that is fine.
 * The caller gets the three-way answer and decides; `running()` is the narrow
 * question most callers actually have.
 */
export function present() {
	return busHas(OBJECT);
};

/** The narrow reading of the above: the object is there, said so, and this is
 * the only answer a caller may treat as yes. */
export function running() {
	return (present() === true);
};

/**
 * One method of the running daemon, or `null`.
 *
 * `null` is every road on which there is no answer to show a person - no
 * daemon, a timeout, a bus error, or a reply that is not an object - because a
 * CLI's next line is the same sentence for all four and inventing a different
 * one per road would be inventing router states. `bm.api.ubus.call` answers
 * `{ok, data}` where `ok` is the BUS's verdict: a controller's own refusal
 * arrives with `ok:true` and the refusal inside `data`, which is exactly what a
 * caller wants to print.
 */
export function ask(method, args) {
	let name = text(method);

	if (!length(name))
		return null;

	let answer = busCall(OBJECT, name, (type(args) == 'object') ? args : {}, { timeoutSec: TIMEOUT_S });

	return (type(answer) == 'object' && answer.ok === true && type(answer.data) == 'object')
		? answer.data
		: null;
};
