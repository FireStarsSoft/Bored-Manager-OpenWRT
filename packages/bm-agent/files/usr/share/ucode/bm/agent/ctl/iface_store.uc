// The agent's own netifd interface store: bounded, event-sourced, and honest
// about how much of it has been read. §5.2's `interfaces` row [P5].
//
// THE AGENT HAS A THIRD STORE AND THAT IS THE DESIGN, not an oversight. The
// pool daemon has one and the binder has one, and this one exists because
// `bm.agent dashboard/interfaces` answers with every interface INCLUDING the
// ones neither daemon owns - and because the dashboard has to keep working
// with both daemons stopped (the 3.4.0 "still works without" row). The cost is
// a third copy of the same facts in RAM, which is why this one is BOUNDED and
// why R15 puts the three-store RSS at 5000 sessions on the rig's list.
//
// WHAT BOUNDED MEANS, FIELD BY FIELD. `api/netifd.normalise` hands back
// fifteen keys; this store keeps eleven of them and drops the ones that grow
// with the router or with its configuration, or that say the same thing twice:
//
//   dropped   `errors[]`     an array, one entry per netifd error, each with
//                            its own `data[]`. The store's `errorCode` is the
//                            LAST entry's code - `normalise`'s `errorLast`,
//                            since O101 (T77): the newest error is why the
//                            interface is failing now, the first is why it
//                            failed the time before, and `bm/pppoe/ctl/live.uc`
//                            has shown the last one since T48, so two pages of
//                            one router no longer name two reasons. One string
//                            is what every reader uses - the app's
//                            `IfaceState.errorCode` is a single string
//                            (`openwrt/main/types.ts:27`) and
//                            `dashboard.stateOf` tests exactly that field.
//   dropped   `errorCode`    `normalise`'s FIRST entry, read by nothing here
//                            once the row carries the last one under the name.
//   dropped   `available`    netifd's "could be brought up", which nothing
//                            here reads: `stateOf` decides from `up`, `ipv4`,
//                            `errorCode`, `pending` and `autostart`.
//   dropped   `zone`         the firewall zone, which is `api/firewall`'s
//                            answer and not netifd's to be trusted for.
//
// And no route, DNS or prefix list ever enters: `normalise` does not carry
// them, so the bound is inherited rather than enforced here - said out loud
// because a future `normalise` that grew one would silently grow this store.
//
// ELEVEN, NOT THE NINE §5.2 LISTS, and the two extra are not decoration.
// §5.2 says `{name, proto, device, up, pending, errorCode, table, l3Device,
// ipv4}`. The model this store feeds reads two more:
// `bm/agent/model/dashboard.uc`'s `stateOf` branches on `autostart`, and its
// `overviewIface` reads `uptimeSec` twice - for `upSince` and for
// `uptimeLabel`. Ship the nine and every session on the router reads
// `stopped` with no start time, because a key that is not there is not false,
// it is absent, and `one.autostart === true` is then false for an interface
// that is dialling. **Recorded as a deviation from §5.2's field list.**
//
// AND `uptime` BECOMES `uptimeSec` HERE. `api/netifd.normalise` names the key
// the way netifd names it (`uptime`); `bm/agent/model/dashboard.uc` names it
// the way the TypeScript original did (`uptimeSec`,
// `openwrt/main/types.ts:26`), because it was ported from that file and its
// callers are the same renderers. Neither is wrong and neither can move
// without breaking the other's other callers, so the rename happens once, in
// the controller that joins them - which is what a controller is for. A probe
// pins it and a teeth case removes it, because a silently-absent `uptimeSec`
// is invisible: every row would simply say the interface had been up for no
// time at all.
//
// ---------------------------------------------------------------------------
// COMPLETENESS, AND WHY IT IS A FIELD RATHER THAN A FEELING [F16]
//
// The store is `complete:false` from the moment it is created until one whole
// read has landed - one `dump` that answered, or one audit sweep that finished
// with nothing dark in it. §5.2's rule is that `interfaces` says `read:false`
// while `complete:false`, and §2.2's is that a controller treats incomplete
// exactly like null. Both are one test of one boolean here.
//
// THE TWO ROADS INTO A FILL, and `api/netifd` decides which:
//
//   `dump()`   one call, every interface. At start the API preflights UCI's
//              interface count against the ceiling before sending a request;
//              a known large router starts directly with the audit.
//   `audit()`  `status()` per name, `budget` names a tick, wrapping round for
//              ever. It is the fill above `DUMP_MAX` AND the continuous
//              correction channel below it [N4, P15]: a notify lost while
//              netifd was restarting is corrected within one sweep either way.
//
// A DUMP THAT IS REFUSED IS NOT A DUMP THAT FAILED, and the two are kept apart
// because they mean opposite things about this router. `{ok:false,
// reason:'too-large'}` is api/netifd declining by policy - the router is
// bigger than `dump_max` and the audit is the right read from now on, so
// `source` becomes `audit` and nothing is logged as an error. `null` is netifd
// not answering, which is a router that may be fine a second later, so the
// store stays on whatever source it had and the next attempt tries again.
//
// A FILL NEVER EMPTIES THE STORE ON A FAILED READ. The last good list survives
// a refused dump, an unanswered dump and a dark audit tick alike - the same
// rule `openwrt/main/service/fast.ts:222-238` writes as "a failed heavy
// section must not erase the last good model", and the reason the app kept a
// `cachedIfaces` at all.
//
// ---------------------------------------------------------------------------
// THE RACE THIS CANNOT WIN, WRITTEN DOWN RATHER THAN DENIED
//
// The subscription is made BEFORE the fill (§7's bootstrap order), so no
// notify is missed. That ordering has a cost: a notify netifd generated BEFORE
// the dump was taken can be dispatched AFTER the dump reply has landed, and
// the older fact then overwrites the newer one. It cannot be fixed by
// ordering - neither end stamps a sequence number - and it is self-correcting:
// the notify that follows the next real change puts it right, and the audit
// sweep puts it right regardless within one pass. It is named here because a
// reader who finds a stale row once has to be able to tell this from a bug.

import { audit as buildAudit, dump as netifdDump, subscribe as netifdSubscribe } from 'bm.api.netifd';
import { sectionsOfType } from 'bm.api.uci';
import { isRefusal, reasonOf } from 'bm.lib.errors';
import { debug, err } from 'bm.lib.log';
import { flag, number, objectOr, text } from 'bm.lib.uci_values';

/**
 * Names the auditor walks per tick.
 *
 * Fifty, which is §4.8's own default and what makes a 5000-interface router
 * take about a hundred seconds to its first complete sweep rather than the
 * tens of minutes a per-pass budget would. The timer that calls `tick()` is
 * the runtime's 1 s `loop.rearming`, so this is names per second.
 */
export const AUDIT_BUDGET = 50;

let byName = {};
let order = [];
let complete = false;
let source = 'none';
let auditor = null;
let auditScope = '';

/**
 * WHETHER netifd ITSELF IS KNOWN TO BE GONE, as opposed to merely "not yet
 * swept" - a fact `complete` cannot carry on its own [F16]. Found by T43's
 * runtime probe and confirmed on an instrumented run: `network restart`
 * drops the aggregate object AND every per-name one; `lost()` correctly kept
 * the rows and dropped `complete`, but the 1 s audit kept ticking regardless,
 * read NOT_FOUND for every name (netifd ANSWERING "gone", exactly the road
 * D169 says drops a row), dropped all of them, finished a sweep on an EMPTY
 * list, and put `complete` back to `true` five seconds later - "an empty
 * router, fully read", the precise lie this store exists to refuse. D169 is
 * right while netifd is up and wrong while netifd is not there at all, and
 * this flag is the difference between those two: `tick()` reads it before it
 * asks the auditor for anything and answers `null` while it is set,
 * unchanged, exactly as it already does with no auditor at all.
 *
 * Set by `lost()` or a failed subscription, including the first at boot.
 * Only a successful subscription re-enables the auditor. Initial absence
 * does not increment the loss/recovery counters: there was no prior join.
 */
let detached = false;

// What has happened to this store, for `info`, `selftest` and a probe. `folds`
// counts notifies applied, `fills` whole reads that landed, `refused` dumps
// declined by policy and `blind` dumps netifd did not answer.
let counts = { folds: 0, fills: 0, refused: 0, blind: 0, sweeps: 0, dropped: 0 };

/**
 * WHICH RE-ATTACH PATH FIRED, for `selftest` and a probe [U15]. Two things can
 * put this store back on the air after `lost()` - the runtime's own timer
 * calling `resubscribe()`, or netifd's `new_obj_cb` simply firing because the
 * bus noticed the object come back, with nobody having asked it to - and an
 * operator staring at a router that recovered on its own has no way to tell
 * which one happened unless something here remembers it.
 *
 * `how` is `null` (never lost), `'waiting'` (lost, nothing has answered yet),
 * `'new_obj_cb'` (a notify arrived while waiting - netifd's own callback did
 * the reconnect) or `'resubscribe'` (the runtime's `resubscribed()` fired
 * while waiting - ITS timer did it). `lost` counts how many times this store
 * has gone dark across its life, and `at` is when the CURRENT `waiting` began,
 * `0` otherwise. `reset()` puts all three back to their initial value.
 */
let rejoinState = { how: null, lost: 0, at: 0 };

/**
 * One interface, cut down to what this store holds.
 *
 * The header's field table is the argument; what is here is the arithmetic.
 * `uptime` becomes `uptimeSec`, `errorLast` becomes `errorCode` (O101), and
 * nothing else is renamed.
 */
function bounded(one) {
	let iface = objectOr(one);
	let name = text(iface.name);

	if (!length(name))
		return null;

	return {
		name: name,
		proto: iface.proto,
		device: iface.device,
		l3Device: iface.l3Device,
		up: flag(iface.up, false),
		pending: flag(iface.pending, false),
		autostart: flag(iface.autostart, false),
		uptimeSec: number(iface.uptime, 0),
		ipv4: iface.ipv4,
		errorCode: iface.errorLast,
		table: number(iface.table, 0)
	};
}

/** Put one row in, keeping `order` a set. */
function keep(row) {
	if (row === null)
		return false;

	if (!exists(byName, row.name))
		push(order, row.name);

	byName[row.name] = row;

	return true;
}

/** Take one row out, by name. */
function drop(name) {
	if (!exists(byName, name))
		return false;

	delete byName[name];

	let next = [];

	for (let one in order) {
		if (one != name)
			push(next, one);
	}

	order = next;

	return true;
}

/**
 * Every `config interface` section in `/etc/config/network`.
 *
 * THE AGENT'S AUDIT NEEDS A SEED AND IT IS NOT THE DUMP. §5.2 says this store
 * fills "like the daemons", and the daemons get away without this: the pool
 * daemon audits ITS MEMBERS and the binder audits the WANs its sections name,
 * so both hold a list before they ever reach netifd. The agent's store wants
 * every interface on the router and has no such list - so on the one road
 * where the dump never answers (above `DUMP_MAX`, or netifd silent at start)
 * an auditor seeded from the store's own names would be seeded from nothing,
 * `api/netifd.audit` would count the empty list as a FINISHED SWEEP (its own
 * rule, and the right one at that layer), and this store would answer
 * `complete:true` with no interfaces on a router with five thousand. That is
 * precisely the lie [F16] exists to prevent, arrived at by following §5.2's
 * sentence literally.
 *
 * uci is the right seed because netifd's interfaces ARE these sections: it
 * instantiates one per `config interface` (`netifd-src/config.c`), pool
 * sessions included - bm-pppoe writes them into the same file. A section
 * netifd has not instantiated answers NOT_FOUND and is dropped on the first
 * sweep, which costs one `status` call and tells the truth; a section netifd
 * has that uci does not is picked up from its notify.
 *
 * A uci read that fails answers `[]` here rather than a refusal, because the
 * union below is with the store's own names: a failed read narrows the sweep
 * to what is already known, which is what the store would have had anyway.
 */
function configuredNames() {
	let out = [];
	let found = sectionsOfType('network', 'interface');

	if (type(found) != 'array')
		return out;

	for (let one in found) {
		let name = text(one.name);

		if (length(name))
			push(out, name);
	}

	return out;
}

/** The names the auditor walks: what this store holds, plus what uci names
 * that it does not. A copy, never the live `order`. */
function auditNames() {
	let out = [];
	let seen = {};

	for (let one in order) {
		seen[one] = true;
		push(out, one);
	}

	for (let one in configuredNames()) {
		if (seen[one] !== true) {
			seen[one] = true;
			push(out, one);
		}
	}

	return out;
}

/**
 * Install the auditor, or re-point the one that exists at the current names.
 *
 * `names()` rather than a fresh `audit()` where one already exists: it keeps
 * the cursor on the name it was reading, which is what stops a router whose
 * interfaces churn from restarting its sweep every time one arrives. §4.8's
 * own docstring is the argument.
 */
function armAudit() {
	let next = sort(auditNames());
	let scope = join('\n', next);
	if (auditor === null)
		auditor = buildAudit(next, AUDIT_BUDGET);
	else if (scope != auditScope)
		auditor.names(next);
	auditScope = scope;

	return auditor;
}

/**
 * Re-point the audit at the current names and answer how far it has got -
 * what `bm.agent.ctl.info.reload` calls.
 *
 * `{done, total}` OR `null`, THE SAME SHAPE `snapshot()`'S `auditing` USES,
 * for the same reason: `armAudit()` always leaves an auditor behind (it
 * builds one when none exists), so the `null` road is a fence against a
 * future change to that function rather than one this call can reach today.
 */
export function rearm() {
	let live = armAudit();
	let progress = (live !== null) ? live.report() : null;

	return (progress === null) ? null : { done: number(progress.done, 0), total: number(progress.total, 0) };
};

/** Every row, in the order the names arrived, as a fresh array each time - the
 * caller pages and sorts it, and handing back the live one would let a reader
 * reorder the store. */
export function rows() {
	let out = [];

	for (let name in order)
		push(out, byName[name]);

	return out;
};

/** How many interfaces this store holds. */
export function count() {
	return length(order);
};

/**
 * The read, as a caller has to see it: rows plus what is known about how
 * completely they were read.
 *
 * `read` is the §6a envelope key and is `complete` under another name; it is
 * spelled out rather than left to the caller so that every door answers with
 * the same word. `auditing` is `{done, total}` while a sweep is in progress
 * and null once the store is complete - a surface shows "auditing 350 of 5000"
 * and nothing at all afterwards.
 */
export function snapshot() {
	let progress = (auditor !== null) ? auditor.report() : null;

	return {
		ifaces: rows(),
		read: complete,
		complete: complete,
		source: source,
		// Whether netifd ITSELF is known to be gone right now - `lost()`'s own
		// fact (see `detached`'s docstring), carried here so a surface that
		// wants "is the answerer even there" does not have to guess it from
		// `read` staying false longer than one sweep should ever take.
		//
		// NOT YET ON THE WIRE. `bm.agent.ctl.info.interfacesRead()` still
		// copies only `complete`/`auditing` out of this reply into
		// `info().interfaces`, so this key sits unused until that file's
		// owner decides to forward it - and the day it does, it is a NEW
		// `interfaces` contract key, needing the same `contractRev` bump
		// every other new key gets, not something this file can declare on
		// its own.
		detached: detached,
		auditing: (complete || progress === null)
			? null
			: { done: number(progress.done, 0), total: number(progress.total, 0) }
	};
};

/** What this store has done. For `info`, `selftest` and a probe. `detached`
 * on the same terms as `snapshot()`'s own copy - see that function's comment
 * for why it is not yet forwarded onto any bus reply. */
export function stats() {
	return { ...counts, held: length(order), complete: complete, source: source, detached: detached };
};

/**
 * Everything forgotten: rows, completeness, auditor, counters.
 *
 * The subscription is NOT dropped, because it belongs to `api/netifd` and a
 * second `subscribe()` there disowns the first (O34). A probe that wants a
 * fresh subscription makes one; this is the state half.
 */
export function reset() {
	byName = {};
	order = [];
	complete = false;
	source = 'none';
	auditor = null;
	auditScope = '';
	detached = false;
	counts = { folds: 0, fills: 0, refused: 0, blind: 0, sweeps: 0, dropped: 0 };
	rejoinState = { how: null, lost: 0, at: 0 };

	return true;
};

/**
 * One notify, folded in.
 *
 * `api/netifd.subscribe` hands `{event:'update'|'down', iface}` and has
 * already normalised the entry, so this is the bound plus a write. BOTH
 * EVENTS ARE A WRITE AND NEITHER IS A DELETE: `interface.down` carries the
 * full status dump (`netifd-src/ubus.c:1233-1242`), so the row that arrives
 * with it is the interface as it now is - down, with whatever error took it
 * down. An interface that is GONE is discovered by the audit, where `status()`
 * answers NOT_FOUND; treating a `down` as a removal would drop every session
 * the moment it dropped its line and make the dashboard's "error" count
 * unreachable.
 *
 * A FOLD DOES NOT MAKE THE STORE COMPLETE. One interface is one interface; the
 * flag is about having read the whole router, and a store that turned complete
 * on its first notify would answer `read:true` with one row on a router with
 * five thousand.
 */
export function fold(event) {
	let one = objectOr(event);
	let row = bounded(one.iface);

	// [U15] A notify reaching this store WHILE IT IS WAITING is netifd's own
	// `new_obj_cb` firing - the aggregate object came back and told us,
	// unprompted, before anybody called `resubscribed()`. It is checked on
	// every notify and not only a valid one: the fact this records is "the bus
	// spoke to us again", which is true of a nameless or malformed notify too.
	if (rejoinState.how == 'waiting')
		rejoinState.how = 'new_obj_cb';

	if (row === null) {
		counts.dropped++;

		return false;
	}

	keep(row);
	counts.folds++;

	// The next sweep refreshes its scope from both this store and UCI. That
	// also learns names whose notify was lost, without rewinding a busy sweep.

	return true;
};

/**
 * One audit tick: `AUDIT_BUDGET` names read, folded in, and the sweep counter
 * consulted.
 *
 * `missing` is netifd ANSWERING "there is no such interface" and is the only
 * road on which a row leaves this store. `dark` is netifd not answering, and
 * nothing is removed for it - a bus that was down for one tick is not a router
 * whose interfaces went away, and §4.8 keeps the two apart precisely so that
 * this decision can be made here.
 *
 * `detached` IS CHECKED BEFORE ANY OF THAT, AND NOTHING BELOW IT RUNS WHILE
 * IT IS SET. Netifd entirely gone answers NOT_FOUND for every name just as
 * readily as one section genuinely removed does, and `missing`'s own rule -
 * "netifd answering gone is a row that goes" - cannot tell those apart. So
 * this store stops asking while it knows the answerer itself is the thing
 * that is missing: no name is dropped, no sweep is counted, `complete` and
 * `source` do not move - the runtime's rejoin timer is what gets to decide
 * when asking again means something, by calling `begin()` until it
 * subscribes. Answering `null` rather than a hollowed-out tick shape matches
 * the "no auditor" road right above what this replaced, and `daemon.uc`'s own
 * caller (`apiLoop.rearming(AUDIT_MS, function() { storeTick(); });`) reads
 * neither answer - this is for a probe, not the runtime.
 */
export function tick() {
	if (detached || auditor === null)
		return null;

	let progress = auditor.report();
	if (progress.done >= progress.total) {
		let previous = auditScope;
		armAudit();
		if (auditScope != previous) {
			auditor.reset();
			complete = false;
		}
	}
	let answer = auditor.tick();
	if (answer.available === false) {
		complete = false;
		return { ...answer, read: 0 };
	}

	for (let one in answer.ifaces)
		keep(bounded(one));

	for (let name in answer.missing)
		drop(name);

	if (!complete && number(answer.sweep, 0) >= 1) {
		complete = true;
		source = 'audit';
		counts.sweeps++;
	}

	return { done: answer.done, total: answer.total, sweep: answer.sweep,
		read: length(answer.ifaces), missing: length(answer.missing),
		dark: length(answer.dark) };
};

/**
 * The start-up fill, and the one place the dump/audit choice is made.
 *
 * `known` is this store's count, including on rejoin. The API also reads the
 * configured interface count before sending the request, so cold boot does
 * not ask for a dump already known to exceed the ceiling. A refused dump
 * starts the audit without disconnecting netifd from ubusd.
 *
 * THREE ANSWERS AND THEY ARE ALL HANDLED SEPARATELY:
 *
 *   `{ok:true}`              the list replaces the store and it is complete.
 *   `{ok:false,'too-large'}` policy, not failure: the audit is the read from
 *                            now on, and the auditor is armed over whatever
 *                            names are known (none, at start - and an empty
 *                            list is a finished sweep, so a router that
 *                            answered nothing does not hang on
 *                            `complete:false` for ever; the first notify puts
 *                            a name in it).
 *   `null`                   netifd said nothing. Nothing changes and the
 *                            auditor is armed anyway, so the correction
 *                            channel exists even though this attempt told us
 *                            nothing.
 */
export function fill(opts) {
	let options = objectOr(opts);
	let atStart = (options.atStart === true);

	let answer = netifdDump({ atStart: atStart, known: length(order) });

	if (type(answer) == 'object' && answer.ok === true) {
		byName = {};
		order = [];

		for (let one in answer.ifaces)
			keep(bounded(one));

		counts.dropped += number(answer.dropped, 0);
		counts.fills++;
		complete = true;
		source = 'dump';
		armAudit();

		return { ok: true, source: 'dump', held: length(order) };
	}

	if (isRefusal(answer)) {
		counts.refused++;
		source = 'audit';
		armAudit();
		debug('iface store: the dump was refused (' + reasonOf(answer) +
			'), so this router is read by audit from here on');

		return { ok: false, source: 'audit', reason: reasonOf(answer) };
	}

	counts.blind++;
	armAudit();
	err('iface store: netifd did not answer network.interface dump; the store keeps what it had and the audit corrects it');

	return { ok: false, source: source, reason: 'no-answer' };
};

/**
 * Subscribe, then fill - in that order, which is §7's bootstrap rule and not a
 * preference: a fill that ran first would miss every change made while it was
 * running, and there is no second chance at those.
 *
 * `onLost` is the caller's - the runtime's - and is passed straight to
 * `api/netifd.subscribe` as its `onRemove`. This file does not re-subscribe
 * itself: who owns the reconnect is the runtime's question (§7), and a store
 * that re-subscribed on its own would race the runtime doing the same.
 *
 * `detached` CLEARS ON A SUCCESSFUL SUBSCRIBE, NEVER ON ANYTHING ELSE. Netifd
 * is confirmed back the moment the subscribe itself lands - that is what the
 * subscribe IS, an object the bus says exists - so this is the one true
 * signal `tick()`'s gate waits for. A failed subscription holds the audit
 * even at cold boot, without recording a loss of a connection never held.
 * `fill()` runs and may still complete the store on its own evidence either
 * way - a dump that actually answers is real regardless of what the
 * subscribe call next to it did.
 */
export function begin(onLost) {
	let handle = netifdSubscribe(fold, onLost);
	let subscribed = !(handle === null || isRefusal(handle));

	if (subscribed)
		detached = false;
	else {
		detached = true;
		complete = false;
		err('iface store: could not subscribe to netifd (' +
			(isRefusal(handle) ? reasonOf(handle) : 'the bus handed back no handle') +
			'); the audit waits until a subscription succeeds');
	}

	let filled = fill({ atStart: true });

	return { subscribed: subscribed, source: filled.source, held: length(order),
		read: complete };
};

/**
 * netifd went away - the object was dropped, or the connection was lost.
 *
 * The rows are KEPT and the flag is dropped, which is the whole point of
 * having a flag: what this store holds is the last thing netifd said, and it
 * is still the best answer available - but it is no longer evidence that the
 * router looks like this, so every reply says `read:false` until a fill lands.
 * `auditor.reset()` puts the sweep counter back to zero for the same reason
 * §4.8 gives: a completeness signal taken from a process that no longer exists
 * is not a completeness signal.
 *
 * `detached = true` IS WHAT ACTUALLY HOLDS THAT PROMISE NOW. `auditor.reset()`
 * alone was not enough - found the hard way (see `detached`'s own docstring):
 * nothing stopped `tick()` from ticking a live audit against an answerer that
 * is not there, reading NOT_FOUND for every name and sweeping an EMPTY router
 * to `complete` in five seconds flat. `detached` is the fact `lost()` is
 * FOR - "netifd itself is gone" - and `tick()` reads it before it reads
 * anything else.
 *
 * [U15] MARKS THE START OF A WAIT. `rejoinState.how` becomes `'waiting'` and
 * stays there until either `fold()` sees a notify arrive on its own
 * (`'new_obj_cb'`) or the runtime's `resubscribed()` reports its timer
 * succeeded (`'resubscribe'`) - see the field's own docstring, above `let
 * rejoinState`, for what the three answers mean.
 */
export function lost() {
	complete = false;
	source = 'none';
	detached = true;

	rejoinState.how = 'waiting';
	rejoinState.lost++;
	rejoinState.at = time();

	if (auditor !== null)
		auditor.reset();

	return { read: false, held: length(order) };
};

/**
 * The runtime's OWN reconnect succeeded - ITS timer called `api/netifd`'s
 * `resubscribe()` and got a handle back. Recorded only when this store was
 * still `'waiting'`: if a notify already turned it `'new_obj_cb'`, that is the
 * mechanism that actually put the router back on the air, and a resubscribe
 * that lands afterwards did not - overwriting the answer here would credit
 * the wrong one.
 */
export function resubscribed() {
	if (rejoinState.how == 'waiting')
		rejoinState.how = 'resubscribe';

	return true;
};

/** A copy of the rejoin state, for `bm.agent.ctl.selftest.run()`'s
 * `subscriber` key and for a probe - a copy so nothing outside this file can
 * write into the record by holding a reference to it. */
export function rejoin() {
	return { how: rejoinState.how, lost: rejoinState.lost, at: rejoinState.at };
};
