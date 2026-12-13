// What netifd says this router has, and how completely it has said it.
//
// T60. The facts store [F16] lives in `bm/wanbind/model/wans.uc` - it is five
// keys and six setters, and it can be asked a question with nothing attached -
// and this file is the half that fills it: one subscription, one dump attempt
// at start, and a continuous audit for ever after.
//
// WHY A STORE AND NOT A DUMP PER QUESTION. Until now every door in this
// package asked netifd itself: `wans.dump(bus)` appears fourteen times in
// `service.uc` alone, and each one is a reply that grows with the router. At
// five hundred PPPoE sessions that is a few hundred kilobytes per ubus call.
// Worse than the cost is the honesty: a dump that failed and a router with no
// interfaces are the same empty answer to a caller that reads `length()`, and
// a pass that read the first as the second would take every rule off the
// router. The store keeps the two apart, in one place, with one word -
// `complete` - and `model/wans.usable()` refuses every WAN while it is false.
//
// THREE READINGS FEED IT, and the division between them is [N4] and [P15]:
//
//   the subscriber   `api/netifd.subscribe` - EVERY `interface.update` and
//                    `interface.down` notify, folded in as it arrives and
//                    never filtered by which section named it [P6]. A pool
//                    WAN's `interface.down` therefore reaches `state()` inside
//                    one loop turn, which is what lets `remap` run after
//                    `wan_error_grace` with no dump at all. What IS filtered
//                    is the pass TRIGGER, and that is `ctl/pass.uc`'s.
//   the dump         tried once at start. Above `dump_max` the api refuses it
//                    - policy, not failure - and the audit becomes the
//                    reading. That refusal is F16's switch, and it is why the
//                    dump is attempted with `atStart` rather than skipped.
//   the audit        `api/netifd.audit` on a one-second tick: fifty
//                    `status()` calls per tick, wrapping round for ever. It is
//                    the initial fill above the ceiling AND the correction
//                    channel below it - a notify the bus dropped is put right
//                    within one sweep, whatever else happens.
//
// AND THE KERNEL, WHICH IS CORROBORATION AND NOT A SOURCE. `proc.links()` and
// `rtnl.addrs4()` are read at start and after every completed sweep, and what
// they answer is recorded beside the store rather than folded into it. A
// netdev is not an interface: netifd's `lan` may be `br-lan` over four ports,
// and there is no arithmetic that turns a device name into a section name. So
// what these two are for is the question netifd cannot be asked - "is there an
// address on this router that netifd names no interface for" - which is what
// an operator is looking at when a LAN has an address and this package says it
// has none.
//
// THE TIMER IS NOT OURS. `tick()` is exported and the daemon arms it, the way
// `api/netifd.audit`'s own header says ("the runtime arms `loop.rearming(1000,
// () => auditor.tick())`, so the budget is names per second"). `begin()` arms
// one as a convenience for the daemon that has no runtime yet, and a probe
// that never calls `begin()` never arms anything.
//
// WHAT THIS FILE DOES NOT DECIDE. Whether a WAN may take a client is
// `model/wans.usable()`; which WANs an instance owns is `model/wans.pool()`;
// what a surface should call one is `model/wans.state()`. All three are pure
// and all three are asked with the store in hand.

import { debug, err, notice } from 'bm.lib.log';

import { rearming } from 'bm.api.loop';
import {
	attach as netifdAttach,
	audit as buildAudit,
	dump as netifdDump,
	dumpMax,
	status as netifdStatus,
	subscribe as netifdSubscribe
} from 'bm.api.netifd';
import * as uciApi from 'bm.api.uci';
import * as ubusApi from 'bm.api.ubus';
import * as proc from 'bm.api.proc';
import * as rtnl from 'bm.api.rtnl';

import { isRefusal, reasonOf } from 'bm.lib.errors';
import { text } from 'bm.lib.uci_values';

import * as model from 'bm.wanbind.model.wans';

/** Names the audit reads per tick, against a one-second timer - so this is
 * names per second, and five thousand interfaces are swept in about a hundred.
 * `api/netifd`'s own default, named here because the sentence the task's
 * expected result makes ("no seat moves until the audit completes, about a
 * hundred seconds of virtual time") is arithmetic over this number. */
const AUDIT_BUDGET = 50;

/** The audit timer. One tick a second, for ever. */
const AUDIT_MS = 1000;

/** How often a netifd that is not answering is worth another line in syslog. A
 * router whose netifd has been gone for an hour is one fault, not thousands. */
const BLIND_LOG_EVERY = 60;

let state = {
	bus: null,
	store: model.store(),

	auditor: null,
	auditNames: '',
	auditTimer: null,
	subscription: null,

	// netifd itself known to be gone - the aggregate object was dropped or the
	// connection was lost. Different from `blind`, which is a call that did not
	// answer.
	detached: false,

	// The auditor's own sweep number as this file last saw it. A sweep is
	// counted by `api/netifd` and this file has to notice the EDGE, not the
	// value: `complete` turns true on the tick a sweep finishes and must not
	// be re-decided on every tick after it.
	sweepSeen: 0,

	// What the kernel says, recorded beside the store - see the header.
	kernel: { read: false, at: 0, devices: {}, unnamed: [] },

	blindSince: 0,
	blindLoggedAt: 0,

	lostHandler: null,

	// The subscription's own `onRemove`, installed by `begin` - see the block
	// comment above `armTimer` for why it lives here and not in a name.
	onRemove: null,

	// Who is told the moment the store turns complete - `ctl/lease_events`,
	// which holds the leases that arrived while it was not (T63, [P15]).
	onComplete: null,

	// Who is told after a live notify is folded in - the runtime's own pass
	// trigger, since T66. Never told from the audit tick; see `onFold`'s own
	// header for why.
	onFold: null,

	counts: { fills: 0, refused: 0, notifies: 0, statuses: 0, ticks: 0,
		sweeps: 0, kernelReads: 0, blind: 0 }
};

// ---------------------------------------------------------------------------
// The bus.

/**
 * THE BUS, AND THE ARITY MOVE T60 IS NAMED FOR.
 *
 * `bm.api.netifd` does not take a ubus CONNECTION. It takes `bm.api.ubus`
 * itself - `probes/agent/ctl_iface_store.uc:40` says so in its own assertion
 * label, "api/netifd takes api/ubus, not the C module" - because the two
 * things it needs are the `{ok, data, status}` envelope and a `subscribe` that
 * survives the connection being lost and remade. A raw connection has neither:
 * `conn.call` answers the reply or null with the status left in `conn.error()`,
 * and it has `subscriber(notify, remove, patterns)` rather than `subscribe`.
 *
 * `bmwan` and the probes connect for themselves and hand this file that raw
 * connection; the daemon has not done so since T66 (`attachApi()` below). So
 * for a raw connection the seam is taken at the ONE place `api/ubus` offers it: `attach({ubus})` asks
 * for an object with a `connect()` function and nothing else
 * (`api/ubus.uc:521-523`), and a module whose `connect()` answers the
 * connection this daemon already made is exactly that. No envelope is written
 * here and no second copy of `subscribe` exists: `api/ubus` does both, on the
 * connection bm-wanbind opened.
 *
 * WHAT A HAND-WRITTEN FIXTURE GETS, because six of them in `packages/ci` are
 * `{ call: function(object, method, args) { ... } }` and nothing else. They
 * keep working unchanged, and that is a property of `api/ubus` rather than an
 * accident: `failedOn` reads the status through `attempt(() => c.error(true))`
 * and a missing `error` is caught and read as 0, so a plain reply comes back
 * as `{ok:true, data}`; and `subscribe` reaches `c.subscriber(...)` the same
 * way, so a fixture with no subscriber declines the subscription instead of
 * raising. A fixture that wants to DELIVER notifies has to be a connection -
 * `packages/ci/fakes/scale.uc`'s `busFor` is, and `fakes/ubus.uc` is a whole
 * in-memory ubusd - and one that only answers calls stays what it was.
 *
 * One attach point, because a second is one somebody forgets to call: that is
 * exactly what happened to `attachSystem`, whose comment in `ctl/prepare.uc` is
 * about nothing else.
 */
export function attach(bus) {
	// The daemon's own `bm.api.ubus`, handed back in by a reader that threads
	// `bus()` down (`ctl/tables.readBackTable`, `refresh`, `ctl/lan.attachBus`):
	// it is already attached, and wrapping it below would tell `bm.api.ubus` to
	// fetch its connection from itself.
	if (bus !== null && bus === ubusApi && state.bus === ubusApi)
		return true;

	state.bus = bus;

	// The same attach `attachApi()` below makes, written out rather than called:
	// ucode does not hoist, and that function is declared further down.
	if (bus !== null && bus === ubusApi) {
		state.subscription = null;

		return netifdAttach({ bus: ubusApi });
	}

	if (bus === null) {
		state.subscription = null;

		return netifdAttach({ bus: null });
	}

	if (!ubusApi.attach({ ubus: { connect: () => bus } }))
		return false;

	ubusApi.connect();

	// The subscription, if there was one, was made on whatever `api/ubus` held
	// before this call - `attach` above dropped it - so this file must not go on
	// believing it has one.
	state.subscription = null;

	return netifdAttach({ bus: ubusApi });
};

/**
 * The daemon's own connect, handed to netifd directly - the second half of
 * `attach(bus)` above, without the first. T66's runtime connects through
 * `bm.api.ubus` itself (`apiUbus.connect()`, `runtime/daemon.uc`'s own step
 * 3), so there is no raw connection left for this file to wrap: `bm.api.
 * netifd` is told to ride the same module the runtime already holds, rather
 * than being handed a fresh adapter around it. `attach(bus)` stays exactly as
 * it is for `bmwan` and every probe that hands this file a raw connection of
 * its own - this is the daemon's road, not a replacement for that one.
 *
 * `bus()` ANSWERS `bm.api.ubus` ITSELF AFTER THIS. It is what
 * `ctl/tables.uc`'s table read-back and half a dozen read-only verbs ask before
 * calling `dumpNow()` or making the network reload, and a daemon whose `bus()`
 * answered null would take every one of those "no bus" branches while fully
 * connected. `bm.api.ubus` carries the `call(object, method, args)` those
 * callers make (`ctl/tables.applyTableWrites` reads nothing back from it), and
 * a reader that threads it back into `attach()` finds it already attached
 * there rather than wrapped around itself.
 */
export function attachApi() {
	state.bus = ubusApi;
	state.subscription = null;

	return netifdAttach({ bus: ubusApi });
};

// ---------------------------------------------------------------------------
// The store, as everything else reads it.

/** The store itself, for a caller that hands it to `model/wans.usable()`. */
export function facts() {
	return state.store;
};

/** The interfaces of the last read. A LIST, never null: a caller that needs to
 * know whether it is evidence asks `complete()` or `readState()`, which is the
 * whole distinction this store exists to make. */
export function list() {
	return state.store.list;
};

/** Whether the store has been read whole. */
export function complete() {
	return state.store.complete === true;
};

/** The §6a envelope's half of the store - `{read, complete, auditing, source,
 * blind}` - as `model/wans.readState` builds it. */
export function readState() {
	return model.readState(state.store);
};

/** Whether a live subscription is holding this store up to date.
 *
 * The one question a PASS has to ask before deciding whether to read netifd
 * itself: a daemon subscribes at start and the audit corrects whatever the
 * notifies miss, so its passes cost netifd nothing, while `bmwan` and every
 * probe that never subscribed have to fill here or they would be deciding off
 * a store nothing is feeding. */
export function subscribed() {
	return state.subscription !== null && !state.detached;
};

/** The bus this package attached, for the callers that still pass one down -
 * `ctl/prepare`'s reloads, and `ctl/tables`'s read-back. */
export function bus() {
	return state.bus;
};

/**
 * Who to tell the moment the store is read whole - the false -> true edge of
 * `complete`, whichever reading made it: a fill, or a finished sweep.
 *
 * One handler, replaced rather than added to. Wiring like the bus, so `reset()`
 * leaves it where it is.
 */
export function onComplete(fn) {
	state.onComplete = (type(fn) == 'function') ? fn : null;

	return true;
};

/**
 * Who to tell after a live notify is folded in - the interface's name, and
 * its store entry before and after the fold, `null` when it was absent
 * either side.
 *
 * ONLY FROM `fold()`, NEVER FROM THE AUDIT TICK. `fold()` is the subscriber's
 * own path, and every notify on it is a change netifd just told this process
 * about - the fast path a pass trigger wants. `tick()`'s sweep corrects
 * whatever a notify missed on its own one-second cadence regardless of who is
 * listening here, so a name the audit revisits needs no second bell; ringing
 * one for every one of fifty names a tick would turn the audit itself into
 * the storm the coalesced pass exists to survive.
 *
 * One handler, replaced rather than added to - the same convention
 * `onComplete` above uses, and for the same reason: `reset()` leaves it where
 * it is, and one caller means this file's two decisions about a fold can
 * never tell two listeners different things.
 */
export function onFold(fn) {
	state.onFold = (type(fn) == 'function') ? fn : null;

	return true;
};

/** One interface out of the store by name, or null. */
export function entry(name) {
	return model.entry(state.store, name);
};

// ---------------------------------------------------------------------------
// Bookkeeping the three readings share.

/** Say the store has been read whole, or that it has not. One place, so that
 * `lost()` and the sweep cannot disagree about the word every reply carries. */
function setComplete(yes) {
	let was = (state.store.complete === true);

	model.setComplete(state.store, yes === true);

	if (state.store.complete)
		model.setAuditing(state.store, null);

	// The EDGE, and only the edge. A handler told on every tick of a complete
	// store would apply the same held leases once a second for ever; told on the
	// false -> true step it runs once per fill, which is the one moment what it
	// holds became something it may act on. Fenced, because this runs inside
	// the audit's own timer and inside a pass, and a raise here would take
	// either of them with it.
	if (!was && state.store.complete && type(state.onComplete) == 'function') {
		try {
			state.onComplete();
		}
		catch (e) {
			err('the WAN facts were read whole and the handler waiting for that raised: ' + e);
		}
	}
};

/** `{done, total}` while a sweep runs, and null once the store is complete.
 * What a reply's `auditing` key is built from. */
function carryProgress() {
	let progress = (state.auditor !== null) ? state.auditor.report() : null;

	model.setAuditing(state.store, state.store.complete ? null : progress);
};

/** netifd did not answer. The rows are KEPT - a failed read never empties the
 * store - and the silence is recorded so every reply can say so. */
function noteBlind(where, now) {
	state.counts.blind++;

	if (!state.blindSince)
		state.blindSince = now;

	model.setBlind(state.store, { where: where, since: state.blindSince,
		failures: state.counts.blind });

	if (now - state.blindLoggedAt >= BLIND_LOG_EVERY) {
		state.blindLoggedAt = now;
		err(sprintf('netifd is not answering the %s (%d failure(s) since %ds ago); every WAN fact this package holds is the last thing netifd said and nothing is confirming it',
			where, state.counts.blind, state.blindSince));
	}
};

/** netifd answered. */
function noteAnswered(now) {
	if (state.blindSince) {
		notice(sprintf('netifd is answering again after %d silent read(s)', state.counts.blind));
		state.blindSince = 0;
		state.blindLoggedAt = 0;
		state.counts.blind = 0;
	}

	model.setBlind(state.store, null);
};

/**
 * Every name the audit should sweep.
 *
 * /etc/config/network's `interface` sections, plus every name the store
 * already holds. The file is the right source above the ceiling: there the
 * dump is refused, so a name this process has never seen can only arrive from
 * a notify, and an auditor built from the store alone would sweep a list that
 * can never learn one. The store is added because a section can be created by
 * something other than the file - a protocol handler's own sub-interface, for
 * instance - and a name netifd has named is one worth confirming.
 *
 * NOT FILTERED BY WHAT ANY SECTION NAMES, which is [P6]'s requirement written
 * as code: the facts are about the router and not about this package's
 * bindings, and a store that swept only the interfaces an instance's carrier
 * matched would be complete while knowing nothing about the LAN.
 */
export function names() {
	let out = [];
	let seen = {};

	let snap = uciApi.snapshot('network');

	if (snap.read === true) {
		for (let one in snap.sections) {
			if (one.type != 'interface')
				continue;

			let name = text(one.name);

			if (length(name) && seen[name] !== true) {
				seen[name] = true;
				push(out, name);
			}
		}
	}

	for (let one in state.store.list) {
		let name = (type(one) == 'object') ? text(one.name) : '';

		if (length(name) && seen[name] !== true) {
			seen[name] = true;
			push(out, name);
		}
	}

	return out;
};

/** Install the auditor, or re-point the one that exists at the current names.
 * `names()` rather than a fresh `audit()` where one already exists: it keeps
 * the cursor on the name it was on, so a router whose names churn is still
 * swept rather than restarted every time one arrives. */
function armAuditor() {
	let next = sort(names());
	let key = join('\n', next);
	if (state.auditor === null)
		state.auditor = buildAudit(next, AUDIT_BUDGET);
	else if (state.auditNames != key)
		state.auditor.names(next);
	state.auditNames = key;

	return state.auditor;
};

// ---------------------------------------------------------------------------
// The subscriber.

/**
 * One notify, folded in.
 *
 * `api/netifd.subscribe` has already normalised it, so what arrives is one
 * interface record and an event word. Both words are folded the same way: a
 * `down` notify carries the interface with `up:false` on it, which is the fact
 * - answering it by deleting the row would say the interface is GONE, and an
 * interface that is down is not one that has been removed.
 *
 * A FOLD IS NOT A READ OF THE ROUTER and never makes the store complete. The
 * store is about having read the WHOLE of it; one notify is one interface, and
 * a store that turned complete on a notify would answer "read" off a single
 * row on a router with five hundred.
 */
export function fold(event) {
	if (type(event) != 'object' || type(event.iface) != 'object')
		return false;

	state.counts.notifies++;

	let name = event.iface.name;
	let before = entry(name);
	let folded = model.fold(state.store, event.iface);

	if (folded && type(state.onFold) == 'function') {
		try {
			state.onFold(name, before, entry(name));
		}
		catch (e) {
			err('a WAN fact was folded in and the handler waiting for that raised: ' + e);
		}
	}

	return folded;
};

// ---------------------------------------------------------------------------
// The kernel, beside the store.

/**
 * What the kernel has, recorded rather than folded - the header says why.
 *
 * `unnamed` is the one question this answers that netifd cannot be asked: a
 * device carrying an IPv4 address that no interface in the store names as its
 * `device` or `l3Device`. On a healthy router it is empty; when it is not, it
 * is the sentence an operator needs when a LAN has an address and this package
 * says it has none.
 */
export function readKernel(now) {
	let links = proc.links(null);
	let addrs = rtnl.addrs4();

	state.counts.kernelReads++;

	if (links === null && addrs === null) {
		state.kernel = { read: false, at: now, devices: {}, unnamed: [] };

		return state.kernel;
	}

	let devices = {};

	// `/proc/net/dev` lists a device that EXISTS and says nothing about
	// whether it is up - it is four counters per line (`api/proc.uc:608-645`).
	// So `present` is the whole of what this half can state, and an operator
	// reading `unnamed` below is reading "the kernel has this and netifd names
	// no interface for it", not "this device is carrying traffic".
	if (links !== null) {
		for (let name in links.names())
			devices[name] = { present: true, addrs: [] };
	}

	if (addrs !== null) {
		for (let one in addrs.all()) {
			let dev = text(one.dev);
			let cidr = text(one.cidr);

			if (!length(dev) || !length(cidr))
				continue;

			if (type(devices[dev]) != 'object')
				devices[dev] = { present: false, addrs: [] };

			push(devices[dev].addrs, cidr);
		}
	}

	let named = {};

	for (let one in state.store.list) {
		if (type(one) != 'object')
			continue;

		for (let key in [ 'device', 'l3Device' ]) {
			let dev = text(one[key]);

			if (length(dev))
				named[dev] = true;
		}
	}

	let unnamed = [];

	for (let dev in sort(keys(devices))) {
		if (dev == 'lo' || named[dev] === true || !length(devices[dev].addrs))
			continue;

		push(unnamed, dev);
	}

	state.kernel = { read: true, at: now, devices: devices, unnamed: unnamed };

	return state.kernel;
};

/** What the kernel said, as of the last `readKernel`. */
export function kernel() {
	return state.kernel;
};

// ---------------------------------------------------------------------------
// The fill, and the sweep.

/**
 * One dump, folded into the store.
 *
 * THREE ANSWERS AND THEY MEAN DIFFERENT THINGS:
 *
 *   `{ok:true}`              netifd named every interface and the store is
 *                            complete.
 *   `{ok:false,'too-large'}` policy, not failure: this router is past
 *                            `dump_max` and the audit is the reading from now
 *                            on. Nothing is logged as an error and the blind
 *                            counter does not move - a refused call is not a
 *                            silent netifd.
 *   `null`                   netifd said nothing. The store keeps what it had
 *                            and this counts as blind.
 *
 * `known` is the store's own count, which is the best number this process has
 * and not the number the ceiling is really about - the dump carries the whole
 * router. The API also checks configured interfaces before the request,
 * including at boot, and checks the answer for runtime-only interfaces.
 */
export function fill(opts) {
	let options = (type(opts) == 'object') ? opts : {};
	let atStart = (options.atStart === true);
	let now = time();

	let answer = netifdDump({ atStart: atStart, known: length(state.store.list) });

	if (type(answer) == 'object' && answer.ok === true) {
		state.counts.fills++;

		model.setList(state.store, answer.ifaces, 'dump');
		noteAnswered(now);
		armAuditor();
		setComplete(true);
		readKernel(now);

		return { ok: true, source: 'dump', read: true, ifaces: length(answer.ifaces) };
	}

	if (isRefusal(answer)) {
		state.counts.refused++;

		model.setList(state.store, state.store.list, 'audit');
		armAuditor();
		carryProgress();

		notice(sprintf('this router has more interfaces than the dump ceiling (%d) allows, so its WAN facts are read by the one-second audit from here on (%s)',
			dumpMax(null), reasonOf(answer)));

		return { ok: false, source: 'audit', read: false, reason: reasonOf(answer) };
	}

	// THE ROWS STAY AND THE FLAG GOES, which is the whole point of having a
	// flag. What the store holds is the last thing netifd said and is still the
	// best answer available - but a read that did not happen is not evidence
	// that the router looks like this, so from here on every door says
	// `read:false` and the pass changes nothing. The audit or the next fill is
	// what puts it back; on a daemon that is the next tick, and in a one-shot
	// process it is the next call.
	noteBlind('dump', now);
	armAuditor();
	setComplete(false);
	carryProgress();

	return { ok: false, source: state.store.source, read: false, reason: 'no-answer' };
};

/** Names netifd answered NOT_FOUND for, taken out of the store. A name the
 * audit asked about and netifd says it does not have is an interface that has
 * gone - which is not the same as one that did not answer, and `api/netifd`
 * is what keeps the two apart. */
function dropNames(gone) {
	let drop = {};

	for (let name in gone)
		drop[name] = true;

	let kept = [];

	for (let one in state.store.list) {
		if (type(one) == 'object' && drop[text(one.name)] === true)
			continue;

		push(kept, one);
	}

	model.setList(state.store, kept, state.store.source);
};

/**
 * READ THE ROUTER NOW, BECAUSE THE CALLER HAD NOTHING TO HAND OVER.
 *
 * The pass takes one reading and gives it to every instance and to the binding
 * half; a door that is not the pass - `bmwan`, a ubus verb, a probe driving
 * `reconcile.run` with a bus and a clock - has no such reading, and the two
 * controllers that used to dump netifd for themselves must go on answering
 * those callers. So this is the unconditional read, and it is unconditional on
 * purpose: a caller with no store is a caller whose last answer may be minutes
 * old, and the one thing worse than a dump per call is a decision taken off a
 * router that has changed.
 *
 * `bus` is attached first when one is handed over, which is what makes
 * `direct.run({bus, now})` work in a process that never called
 * `service.attach` - the shape every probe in this package uses.
 */
export function refresh(bus, atStart) {
	if (bus)
		attach(bus);

	fill({ atStart: atStart === true });

	return state.store;
};

/**
 * One audit tick: fifty `status()` calls, and the store's `complete` decided
 * off the sweep counter.
 *
 * A SWEEP IN WHICH ANYTHING WENT DARK IS NOT A SWEEP, and `api/netifd.audit`
 * is what holds that line - the counter does not move until a whole pass came
 * back answered. So this file tests the counter's EDGE and nothing else: a
 * store that re-decided `complete` on every tick would flap on a router whose
 * bus is busy for one tick in ten.
 *
 * `missing` is netifd answering "there is no such object" - a value, and the
 * row is dropped. `dark` is netifd not answering at all, and the row is kept:
 * a name this tick could not read is not a name that has gone.
 */
export function tick() {
	if (state.detached || state.auditor === null)
		return null;

	let now = time();

	state.counts.ticks++;

	// Discover config additions even when their notifications were lost. Only
	// between sweeps: refreshing a changing list on every tick can starve its
	// tail. A changed scope needs a whole sweep before it is complete again.
	let progress = state.auditor.report();
	if (progress.done >= progress.total) {
		let previous = state.auditNames;
		armAuditor();
		if (state.auditNames != previous) {
			state.auditor.reset();
			state.sweepSeen = 0;
			setComplete(false);
		}
	}
	let answer = state.auditor.tick();
	if (answer.available === false) {
		state.sweepSeen = 0;
		setComplete(false);
		noteBlind('netifd availability', now);
		carryProgress();
		return answer;
	}

	for (let one in answer.ifaces)
		model.fold(state.store, one);

	state.counts.statuses = state.counts.statuses + length(answer.ifaces) +
		length(answer.missing) + length(answer.dark);

	if (length(answer.missing))
		dropNames(answer.missing);

	if (length(answer.dark) && !length(answer.ifaces))
		noteBlind('audit', now);
	else if (length(answer.ifaces))
		noteAnswered(now);

	let swept = answer.sweep;

	if (swept > state.sweepSeen) {
		state.sweepSeen = swept;
		state.counts.sweeps++;

		model.setList(state.store, state.store.list, 'audit');

		if (!state.store.complete) {
			setComplete(true);
			notice(sprintf('the WAN audit has read every interface once (%d of %d); every WAN fact this package answers with is evidence again',
				answer.done, answer.total));
		}

		readKernel(now);
	}

	carryProgress();

	return answer;
};

// ---------------------------------------------------------------------------
// Subscribe, lose, re-subscribe.
//
// THE ORDER OF THE FOUR FUNCTIONS BELOW IS THE CALL GRAPH, BACKWARDS, AND IT
// HAS TO BE. ucode resolves a name when it COMPILES the function that mentions
// it and does not hoist (`bm/wanbind/runtime/rejoin.uc`'s own declared-before-
// assigned block is the sharper example of what the other order costs), so a
// cycle - `begin` subscribing with a handler that calls `lost` - cannot be
// written as two functions that name each other. It is broken on the handler:
// `subscribeNow` reads the one it is to use out of `state`, `begin` is the
// only thing that puts one there, and `begin` is compiled last.
//
// THE RETRY ITSELF MOVED OUT AT T66 (O105). `lost()` used to arm its own
// timer here and call back into `subscribeNow` when it fired - closing this
// file's own cycle from the other side, the same shape `bm.pppoe.ctl.live`
// carried until the identical move. `bm/wanbind/runtime/rejoin.uc` owns the
// timer now: it imports `begin` and `lost` below by name, and this file has
// no more idea it is being retried than `begin`'s own callers ever did.

/** The one-second audit tick, armed once. A probe that drives `tick()` itself
 * never calls this, and a daemon reaches it through `begin()`. */
function armTimer() {
	if (state.auditTimer !== null)
		return;

	state.auditTimer = rearming(AUDIT_MS, () => tick());
};

/**
 * Subscribe, then fill - in that order, which is the bootstrap rule and not a
 * preference [N4]: a fill that ran first would miss every change made while it
 * was running, and there is no second chance at those.
 *
 * The race this cannot win, written down rather than denied: a notify netifd
 * generated BEFORE the dump was taken can be dispatched AFTER the dump reply
 * has landed, and the older fact then overwrites the newer one. Neither end
 * stamps a sequence number, so it cannot be ordered away; the next real change
 * corrects it, and the sweep corrects it regardless within one pass.
 */
function subscribeNow() {
	let handle = netifdSubscribe(fold, function(id) {
		if (type(state.onRemove) == 'function')
			state.onRemove(id);
	});

	let subscribed = !(handle === null || isRefusal(handle));

	if (subscribed) {
		state.subscription = handle;
		state.detached = false;
	}
	else {
		state.detached = true;
		setComplete(false);
		err('could not subscribe to netifd (' +
			(isRefusal(handle) ? reasonOf(handle) : 'the bus handed back no handle') +
			'); the audit waits until a subscription succeeds');
	}

	let filled = fill({ atStart: true });

	armTimer();

	return { subscribed: subscribed, source: filled.source,
		interfaces: length(state.store.list), read: complete() };
};

/**
 * netifd went away - the aggregate object was dropped, or the connection was
 * lost.
 *
 * The rows are KEPT and the flag is dropped, which is the whole point of
 * having a flag: what the store holds is the last thing netifd said, and it is
 * still the best answer available - but it is no longer evidence that the
 * router looks like this, so every reply says `read:false` until a fill lands.
 * The auditor's sweep counter goes back to zero for the same reason: a
 * completeness signal taken from a process that no longer exists is not one.
 */
export function lost() {
	state.detached = true;

	if (state.auditor !== null)
		state.auditor.reset();

	state.sweepSeen = 0;

	model.setList(state.store, state.store.list, null);
	setComplete(false);
	carryProgress();

	err('netifd went away; every WAN fact this package answers with says read:false until the store has been filled again');

	return { read: false, interfaces: length(state.store.list) };
};

/**
 * Start: one subscription, one dump attempt, one audit timer.
 *
 * `onLost` is the daemon's - it is told AFTER this file has dropped
 * `complete`, so a handler that asks a question gets the honest answer rather
 * than the one from before netifd went away.
 */
export function begin(onLost) {
	state.lostHandler = (type(onLost) == 'function') ? onLost : null;

	state.onRemove = function(id) {
		lost();

		if (type(state.lostHandler) == 'function')
			state.lostHandler(id);
	};

	return subscribeNow();
};

// ---------------------------------------------------------------------------
// The doors the rest of the package comes in by.

/**
 * Every interface netifd knows about, and whether that list is the whole
 * router - `{list, read, auditing}`, or null for "netifd could not be asked,
 * so change nothing". `read` is true for a store read whole and for a dump
 * that answered for every interface; it is false for the audit's part-read
 * list above the dump ceiling, and `auditing` is then how far the sweep has
 * got (`{done, total, sweep}`, or null before its first tick). The `wans` and
 * `layout` replies carry both (design §5.4, T79): a picker handed a part of
 * the router has to be able to say so rather than pass it off as the whole.
 *
 * A MAINTAINED STORE FIRST, AND "MAINTAINED" IS NOT "COMPLETE". A daemon that
 * has subscribed has a store the notifies and the one-second audit are keeping
 * current, and reading it is both better than a fresh dump and free - so every
 * ubus call that used to dump five hundred interfaces to answer one question
 * reads an array instead. A process that has NOT subscribed - `bmwan`, and
 * every probe that never calls `begin()` - has a store that was filled once
 * and is not being corrected by anything, and `complete` says only that it was
 * read whole ONCE. Answering off it would hand a caller the router as it was
 * at some earlier moment and call it the router; worse, it would go on doing
 * so after netifd had stopped answering, which is the one failure every caller
 * here is written to notice. So those callers get a live dump, which is
 * exactly what this door always did.
 *
 * A REFUSED DUMP IS NOT AN EMPTY ROUTER. Above the ceiling the api refuses -
 * policy, not failure - and the honest answer is whatever the audit has
 * collected; only a store that holds nothing at all answers null there,
 * because at that point this process has genuinely never read the router.
 */
export function readNow() {
	if (subscribed() && complete())
		return { list: state.store.list, read: true, auditing: null };

	let now = time();
	let answer = netifdDump({ atStart: true });

	if (type(answer) == 'object' && answer.ok === true) {
		state.counts.fills++;

		model.setList(state.store, answer.ifaces, 'dump');
		noteAnswered(now);

		return { list: state.store.list, read: true, auditing: null };
	}

	if (isRefusal(answer)) {
		state.counts.refused++;

		if (!length(state.store.list))
			return null;

		let whole = complete();

		return { list: state.store.list, read: whole, auditing: whole ? null : state.store.auditing };
	}

	// NULL, WHATEVER THE STORE HOLDS, and this is the one place the store is
	// deliberately NOT the better answer. Every caller of this door reads null
	// as "netifd could not be asked, so change nothing" - it is the only
	// channel this shape has for that - so answering the last list a dump
	// brought back would tell a reconciler the router looks like this when
	// nothing has confirmed that it still does. The refusal above is different
	// and is the reason the two roads are written apart: a dump the api refused
	// for being too large is netifd working perfectly, and the audited list is
	// then the honest answer.
	noteBlind('dump', now);

	return null;
};

/**
 * `readNow()`'s list alone, or null - the shape every reader that predates
 * T79 was written against, and still the right one for a reader that only
 * needs the interfaces: one copy of the reading, two ways to be handed it.
 */
export function dumpNow() {
	let got = readNow();

	return got ? got.list : null;
};

/**
 * One interface, asked about by name - and THE READ-BACK AFTER A RELOAD [N2].
 *
 * `{ok:false, iface:null}` covers both "netifd did not answer" and "netifd
 * does not know that name", and the caller must not read the second as a
 * verdict: a caller that treated a busy socket as "there is no such interface"
 * would refuse a binding onto a WAN that is sitting right there. `api/netifd`
 * does separate them - `status` 4 is netifd answering - and the separation is
 * carried on the `status` key for a caller that wants it.
 *
 * THE ANSWER IS FOLDED INTO THE STORE, which is the difference from the door
 * this replaces. `network reload` after an `ip4table` write emits no notify at
 * all (`netifd-src/interface.c:1364-1370`, `:1390-1397`), so this read is the
 * only way the new table ever reaches the facts - and leaving it out of the
 * store would mean the next question got the row from before the write.
 */
export function status(name) {
	let answer = netifdStatus(name);

	state.counts.statuses++;

	if (answer.ok === true && type(answer.iface) == 'object') {
		model.fold(state.store, answer.iface);

		return { ok: true, iface: answer.iface, status: 0 };
	}

	return { ok: false, iface: null, status: (type(answer.status) == 'int') ? answer.status : 0 };
};

// ---------------------------------------------------------------------------
// For a probe.

/** What this file has done. */
export function stats() {
	return { ...state.counts, complete: complete(),
		source: state.store.source, detached: state.detached,
		sweepSeen: state.sweepSeen, interfaces: length(state.store.list) };
};

/** Back to nothing: an empty store, no auditor, no timers. The bus stays
 * attached, because a probe that resets between blocks is not changing
 * routers. */
export function reset() {
	if (state.auditTimer !== null) {
		state.auditTimer.cancel();
		state.auditTimer = null;
	}

	// Instances retain this store, not its replaceable list or index. Reset
	// must invalidate their facts too, until a fill or audit completes again.
	model.setList(state.store, [], null);
	model.setComplete(state.store, false);
	model.setAuditing(state.store, null);
	model.setBlind(state.store, null);
	state.auditor = null;
	state.auditNames = '';
	state.subscription = null;
	state.detached = false;
	state.sweepSeen = 0;
	state.kernel = { read: false, at: 0, devices: {}, unnamed: [] };
	state.blindSince = 0;
	state.blindLoggedAt = 0;
	state.onRemove = null;
	state.lostHandler = null;
	state.counts = { fills: 0, refused: 0, notifies: 0, statuses: 0, ticks: 0,
		sweeps: 0, kernelReads: 0, blind: 0 };

	debug('the WAN facts store was reset');
};
