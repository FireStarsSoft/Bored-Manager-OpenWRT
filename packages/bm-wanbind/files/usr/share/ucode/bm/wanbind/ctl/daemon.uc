// The running daemon, asked from outside it.
//
// WHY THIS EXISTS AT ALL. `bm/wanbind/view/cli.uc` is a `view` and
// `packages/docs/layers.md#table:edges` refuses `view -> api` outright, so it
// cannot hold `bm.api.ubus` itself - and most of what `bmwan` prints belongs
// to the running process anyway: who holds which WAN right now, and how many
// are waiting, is `bm.wanbind.ctl.seats`'s own in-memory state, filled by the
// engine this daemon runs, and a CLI reading its own short-lived copy of
// `ctl/seats.uc` would print an empty router. `bm/pppoe/ctl/daemon.uc` is the
// same door for that package's own daemon, narrowed here to `bm.wanbind`.
//
// IT IS NOT THE ROUTER. `bm/wanbind/ctl/router.uc` carries calls INBOUND - a
// bus request arriving at this daemon's published object. This file carries
// them OUTBOUND - a short-lived `bmwan` process asking the daemon a question,
// or asking `bm.agent` about a guard it armed. They share a layer and nothing
// else.
//
// THE SECOND OBJECT THIS FILE READS, `bm.agent`, IS NOT A LAYERING SLIP.
// `agentAnswers()` and `confirm()` below are what `bm.wanbind.view.cli`'s
// `settle()` calls after a guarded write to find out whether the router still
// answers and, if so, to keep the change - the same two questions
// `bmctl config confirm` answers for itself, asked here because a
// `bmwan bind --guard` has nobody else in its own process to ask. Both stay on
// this file rather than growing a second door, for the reason `ask()` below is
// one function and not three: one place that turns "the bus said nothing"
// into `null` rather than three copies of that judgement.

import { call as busCall, has as busHas } from 'bm.api.ubus';
import { text } from 'bm.lib.uci_values';

/** The published object, written once. */
const OBJECT = 'bm.wanbind';

/**
 * Thirty seconds, not the two `bm.pppoe`'s own console door budgets.
 *
 * `instance_set`, `reconcile {wait:true}` and any of the seven guarded writes
 * on §5.2's arming list can all run past a two-second window while
 * `bm.agent guard_arm` decides, or while a pass this call waited on finishes -
 * and 2.5.0's own `ubus.connect()` never set a timeout of its own, which left
 * every call riding whatever `libubus`'s own default is. Thirty seconds keeps
 * that behaviour rather than inventing a new default that would time out a
 * write 2.5.0 always let finish.
 */
const TIMEOUT_S = 30;

// `bm.agent`, for the two questions `settle()` has that are not `bm.wanbind`'s
// to answer: whether the router answers again after a write, and whether the
// countdown that write may have armed should be confirmed. Both ride their own
// short window rather than `TIMEOUT_S` above - `settle()`'s whole point is to
// notice quickly when nothing answers, and thirty seconds of silence on a
// console a person is watching reads as the CLI having hung.
const AGENT = 'bm.agent';
const AGENT_TIMEOUT_S = 2;
const CONFIRM_TIMEOUT_S = 10;

/**
 * Whether the daemon is on the bus to be asked.
 *
 * Three-way, on purpose: `bm.api.ubus.has` answers `null` when the bus itself
 * would not say - no connection, a list that could not be read - and `null` is
 * not "no". `running()` below is the narrow reading most callers actually
 * want.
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
 * `null` is every road on which there is nothing to show a person - no daemon,
 * a timeout, a bus error, or a reply that is not an object - because a CLI's
 * next line is the same sentence for all four. `bm.api.ubus.call` answers
 * `{ok, data}` where `ok` is the BUS's verdict; a controller's own refusal
 * arrives with `ok:true` and the refusal inside `data`, which is exactly what
 * a caller wants handed back to print.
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

/**
 * Whether `bm.agent info` answers at all.
 *
 * `settle()`'s follow-up read after a guarded write, on the road where there
 * is no `bm.wanbind` to ask `info` of - `bmwan instance delete` with the
 * daemon stopped still armed a guard through `bm.agent`, and the question
 * "does the router still answer" has to be asked of the agent instead.
 */
export function agentAnswers() {
	let answer = busCall(AGENT, 'info', {}, { timeoutSec: AGENT_TIMEOUT_S });

	return (type(answer) == 'object' && answer.ok === true && type(answer.data) == 'object');
};

/**
 * `bm.agent guard_confirm`, or `null`.
 *
 * What `settle()` calls once the follow-up read above has answered, to keep
 * the change a guard is holding armed against. Ten seconds rather than the
 * agent door's usual two: confirming can itself wait on the same countdown
 * machinery `guard_arm` does, and a CLI that gave up here would leave the
 * guard believing nobody ever confirmed, which is the one outcome commit-
 * confirm exists to avoid on a router somebody is sitting in front of.
 */
export function confirm() {
	let answer = busCall(AGENT, 'guard_confirm', {}, { timeoutSec: CONFIRM_TIMEOUT_S });

	return (type(answer) == 'object' && answer.ok === true && type(answer.data) == 'object')
		? answer.data
		: null;
};
