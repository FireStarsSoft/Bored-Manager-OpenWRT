// One pass over the whole router: one reading of everything, handed to every
// instance and to the binding half.
//
// T60, out of `bm/wanbind/service.uc:608-846`. What is here is the pass itself, the two
// timers that run it, and the five readings it takes - and the point of the
// task is that it takes each of them ONCE.
//
// WHAT A PASS READS, AND HOW MANY TIMES:
//
//   the config      one `cfg.snapshot({log:true})`. The only place that asks
//                   for refusals to be written to syslog: a bad section is a
//                   sentence somebody has to act on, and it belongs in the log
//                   once a pass rather than once per question anybody asks.
//   netifd          ZERO CALLS on a daemon, which is the whole of [F16]. The
//                   facts store is kept live by the subscriber and the audit
//                   (`ctl/wans.uc`), so a pass reads an array. A process with
//                   no subscription - `bmwan`, a probe - fills it here, which
//                   is exactly what this pass always did.
//   the ip rules    ONE netlink dump, as a `RuleSet`. `rules()` and
//                   `destRules()` are two more dumps of the same message, so
//                   both are derived from the one snapshot below and handed
//                   down on `ctx`.
//   the routes      ONE netlink dump, as a `RouteSet`. The classifier's
//                   route-device question and anything else that wants a table
//                   are answered off it.
//   the leases      ONE read of the lease file, through `ctl/lan.leaseMap()`.
//
// THE NUMBER THAT MATTERS IS THAT NONE OF THEM SCALES WITH INSTANCES. Before
// T60 each instance dumped netifd, dumped the rules and read the lease file
// for itself, and the binding half did all three again: on a router with eight
// instances that is nine rule dumps and nine lease reads for one pass, and -
// worse than the cost - nine readings of a router that is changing underneath
// them. Two instances could disagree about which WAN was up, and `adopt`'s
// tie-break between two records claiming one address could go two ways inside
// one pass.
//
// THE ORDER IS LOAD-BEARING AND IS NOT A PREFERENCE:
//
//   escapes first     a LAN-local escape has to be in the kernel before a rule
//                     that sends an address to a WAN's table is verified
//                     against it, or there is a window in which a bound
//                     machine cannot reach the network it is sitting on.
//   instances next    they hand out the WANs.
//   bindings last     a binding's priority is below every instance's client
//                     range, so the kernel reads it first whatever order they
//                     were written in - but a pass that put bindings first
//                     would be writing rules from a device list the instances
//                     are about to refresh.
//
// AND NOTHING RUNS ON A STORE THAT HAS NOT BEEN READ WHOLE. The refusal is in
// `ctl/reconcile.run` and `ctl/direct.run` rather than here, so that a caller
// reaching either of them outside a pass gets the same answer; what this file
// does is say so once, on the log, with the same discipline the old netifd
// failure had - one line a minute, not one every thirty seconds.

import { err, notice } from 'bm.lib.log';
import { millis as clockMillis } from 'bm.lib.clock';
import * as totals from 'bm.lib.pass_totals';
import { matchText as match } from 'bm.lib.pattern';

import { timer } from 'bm.api.loop';
import * as rtnl from 'bm.api.rtnl';

import { WAN_TABLE_BASE_DEFAULT } from 'bm.model.tables';

import * as cfg from 'bm.wanbind.ctl.config';
import * as pools from 'bm.wanbind.ctl.pools';
import * as ruleset from 'bm.wanbind.ctl.rules';
import * as reconcile from 'bm.wanbind.ctl.reconcile';
import * as direct from 'bm.wanbind.ctl.direct';
import * as lanCtl from 'bm.wanbind.ctl.lan';
import * as wansCtl from 'bm.wanbind.ctl.wans';

const WAN_TABLE_BASE = WAN_TABLE_BASE_DEFAULT;

/** How often a netifd that is not answering is worth another line in syslog. */
const NETIFD_LOG_EVERY = 60;

/**
 * How long a request that asked for a pass "soon" waits for company.
 *
 * A trailing edge that is never extended, which is the whole of the design: an
 * extending window under a storm of hotplug events - a pool of five hundred
 * sessions coming up after a reboot sends one per interface - would push the
 * pass back for as long as the storm lasted, and the bindings would go
 * unreconciled for exactly as long as the router was busiest. Fixed, the storm
 * costs one pass every two seconds and every request is answered inside three.
 */
const PASS_COALESCE_MS = 2000;

let deps = {
	// The instance states, in config order, and the main section. Suppliers
	// rather than values: a pass runs from a timer minutes after it was armed,
	// and `reloadConfig` rebuilds both between two of them.
	instances: null,
	main: null
};

let state = {
	ticks: 0,
	passTotals: totals.create(0),
	passOutcome: 'unread',
	filled: false,

	// Whether netifd is answering, and for how long it has not been.
	//
	// A reading that fails is the one failure this daemon cannot work around:
	// every decision it makes is about interfaces, and a pass that read "no
	// answer" as "this router has no interfaces" would take every rule off. So
	// the pass stops instead - and stopping quietly is its own fault, because
	// the rows go on reading the way they read at the last good pass while
	// nothing is maintaining them. This is what says so.
	//
	// `loggedAt` is not reported. It exists so that a router whose netifd has
	// been gone for an hour writes one line a minute rather than one line every
	// thirty seconds.
	netifd: { ok: true, failures: 0, lastFailureAt: 0, reason: '', loggedAt: 0 },

	// Held rather than dropped on the floor. A uloop timer whose only reference
	// has gone out of scope is a timer that may not be there when it is due.
	timer: null,

	// The pass that has been asked for and has not run yet.
	//
	// Five hundred bindings arriving one ubus call at a time is five hundred
	// full passes to reach a state one pass would have reached. So a request
	// can ask for a pass *soon* instead, and the ones that arrive while one is
	// already due are folded into it.
	soon: null,
	dueAt: 0,
	folded: 0,
	coalesced: 0,
	owed: {},
	lastPass: { kind: '', at: 0, folded: 0 },

	// Where the last pass spent its time.
	//
	// Not decoration: the interval is thirty seconds and a pass that takes
	// longer than it is a router whose passes overlap. Which *part* is slow is
	// the whole question - a slow read is netifd, a slow config read is the
	// file, slow rules are the kernel - and a single total says none of it.
	timings: {
		configMs: 0,
		dumpMs: 0,
		classifyMs: 0,
		localMs: 0,
		instancesMs: 0,
		directMs: 0,
		totalMs: 0
	}
};

/**
 * Milliseconds off the monotonic clock, for measuring one pass.
 *
 * Monotonic rather than the wall clock: an NTP step during a pass would
 * otherwise be reported as the pass having taken an hour, or minus one.
 */
function millis() {
	return clockMillis();
}

function arrayOr(value) {
	return type(value) == 'array' ? value : [];
}

/** Every instance state, in config order, as the daemon holds them. */
function each() {
	return (type(deps.instances) == 'function') ? arrayOr(deps.instances()) : [];
}

/** `{enabled, interval}`, as the daemon holds it. */
function main() {
	let said = (type(deps.main) == 'function') ? deps.main() : null;

	return (type(said) == 'object') ? said : { enabled: true, interval: 30 };
}

/** The daemon hands over the two things a pass cannot work out for itself. */
export function attach(given) {
	if (type(given) != 'object')
		return false;

	if (type(given.instances) == 'function')
		deps.instances = given.instances;

	if (type(given.main) == 'function')
		deps.main = given.main;

	return true;
};

/**
 * The band this router allocates WAN routing tables from.
 *
 * Read once a pass so that the one allocator answers the same way wherever it
 * is called from, and refused to a default rather than to zero: a base of 0
 * would put a binding's table on top of the kernel's own.
 */
export function tableBaseOf(snap) {
	let said = cfg.main(snap).raw.wan_table_base;

	if (said == null || !match('' + said, /^[0-9]+$/) || int(said) < 1)
		return WAN_TABLE_BASE;

	return int(said);
};

/**
 * The bindings to hold WANs and addresses back for, from the pass or the file.
 *
 * `direct.bindings()` is the last pass's rows, and on the daemon's very first
 * pass there has not been one: `start()` calls `pass()`, and inside it every
 * instance runs before `direct.run` does. Read only from the rows, both
 * reservations were empty exactly once - and once is enough for an instance to
 * seat a stranger on the line a binding had reserved and hold it until
 * something moved it.
 *
 * A section is not a row in one respect that matters here: a row carries the
 * address a MAC currently resolves to and a section carries only the MAC, so
 * on the fallback path a MAC binding reserves its WAN and not its address. The
 * address reservation for those is one pass late, which is the smaller half of
 * the same fault and needs the lease file to close - `reservedAddresses` keys
 * by MAC as well, so the instance recognises the device by the key it seats it
 * under either way.
 */
function reservedFrom(snap) {
	let rows = direct.bindings();

	return length(rows) ? rows : cfg.directConfigured(snap);
}

/**
 * The WANs a one-to-one binding has named, which an instance may not seat on.
 *
 * The other half of `reservedAddresses`, and it was missing. A binding says
 * "this machine leaves by this line and no other"; an instance hands its
 * clients whatever is free. With no exclusion the instance kept seating
 * strangers on the very session somebody had reserved - up to
 * `clients_per_wan` of them - and nothing on any surface said the line was
 * doubly claimed.
 *
 * A disabled or refused binding reserves nothing, for the same reason it
 * reserves no address: it writes no rule, so there is nothing there to share.
 */
export function reservedWans(snap) {
	let out = {};

	for (let row in reservedFrom(snap)) {
		if (type(row) != 'object' || row.enabled !== true || row.usable !== true)
			continue;

		let wan = (type(row.wan) == 'string') ? trim(row.wan) : '';

		if (length(wan))
			out[wan] = true;
	}

	return out;
};

/**
 * The addresses a hand-placed binding already decides, as mac -> ip.
 *
 * Every binding's rule sits below every instance's client range, so the kernel
 * reaches it first. An instance that seated the same device anyway would write
 * a second rule the kernel never gets to, and would hold one of its WANs open
 * for traffic that leaves by the binding's instead - a client reported bound
 * to a line it does not use, and one fewer WAN for everybody actually waiting.
 *
 * Keyed by MAC because that is what an instance knows a device by, and read
 * through `reservedFrom`: the pass's own rows where there has been a pass, and
 * the sections themselves before the first one. A binding naming a MAC is only
 * on an address once a pass has read the leases - so on the fallback path it
 * reserves its WAN and not yet its address - and a binding whose WAN is down
 * still decides its address, because being held is not being absent.
 */
export function reservedAddresses(snap) {
	let out = {};

	for (let row in reservedFrom(snap)) {
		if (type(row) != 'object' || row.enabled !== true || row.usable !== true)
			continue;

		let ip = (type(row.ip) == 'string') ? trim(row.ip) : '';
		if (!length(ip))
			continue;

		// The MAC when the binding follows one; otherwise the address itself is
		// the only key an instance could match on, and `reserved` is read by
		// address as well as by MAC for exactly that reason.
		let label = (type(row.label) == 'string') ? trim(row.label) : '';
		let mac = (row.targetKind == 'mac') ? lc(label) : '';

		out[length(mac) ? mac : ip] = ip;
	}

	return out;
};

/**
 * THE TWO RULE READINGS, OUT OF ONE DUMP.
 *
 * `api/rtnl.rules()` and `api/rtnl.destRules()` are two netlink round trips
 * for one message: both walk `allRules()`, which is what `rules4()` is a
 * snapshot of. So the snapshot is taken once and both shapes are cut from it
 * here, which is where the nine-dumps-per-pass number went.
 *
 * `sources` is `rules()`'s shape and `dests` is `destRules()`'s, and the one
 * place the derivation is not literally the same reading is worth naming:
 * `rules()` keeps a row whose `src` is a string and whose `table` is an int,
 * and `allRules()` has already flattened an ABSENT src to `''` and an absent
 * table to `0`, so those two tests become "has a source" and "has a table".
 * The case that separates them is a rule the kernel sent with a source and
 * `table` 0 - RT_TABLE_UNSPEC, which routes nothing - which `rules()` kept and
 * this drops. Dropping it is the safer end: `reconcile_adopt.adopt` keys
 * ownership by table number, and a rule at table 0 adopted onto a WAN is a row
 * that reads bound to a line the packets never take.
 */
function cutRules(set) {
	if (set === null)
		return { sources: null, dests: null };

	let sources = [];
	let dests = [];

	for (let one in set.all()) {
		if (length(one.cidr)) {
			if (one.table > 0)
				push(sources, { pref: one.pref, cidr: one.cidr, table: one.table });

			continue;
		}

		if (length(one.dst) && one.table > 0)
			push(dests, { pref: one.pref, dst: one.dst, table: one.table });
	}

	return { sources: sources, dests: dests };
}

/**
 * The LAN-local escape rules: one per LAN, consulted before every binding.
 *
 * A binding sends everything from an address to its WAN's routing table, and
 * that table knows only how to leave the building - so without these a bound
 * machine reaches the internet and not the printer on the next desk, and the
 * packet for the printer leaves by the WAN port addressed to a private network
 * that drops it.
 *
 * Off is a state as much as on is: `lan_local 0` means the band must be empty,
 * and a band that cannot be trusted to sit below the bindings is left alone
 * entirely rather than half written.
 */
export function localEscapes(snap, view, dests) {
	let local = cfg.localBand(snap);

	if (!local.usable)
		return 0;

	if (dests === null)
		return 0;

	let cidrs = local.enabled ? ruleset.localEscapeCidrs(view) : [];

	return ruleset.installLocalEscapes(local.base, local.top, cidrs, dests);
};

/** Whether the WAN facts have to be read here, or the subscriber is keeping
 * them. A daemon subscribes at start and the audit corrects what the notifies
 * miss, so its passes cost netifd nothing; `bmwan` and every probe that never
 * subscribed read here, which is what this pass always did. */
function refreshFacts() {
	if (wansCtl.subscribed() && wansCtl.complete())
		return;

	let first = !state.filled;

	state.filled = true;

	wansCtl.fill({ atStart: first });
}

/**
 * WHY THE FACTS ARE NOT EVIDENCE YET, IN THE WORDS THE TWO CASES DESERVE.
 *
 * They are not the same router and a caller must not be told they are:
 *
 *   netifd did not answer   the bus is busy, ubusd is gone, netifd is
 *                           restarting. Nothing here can be done about it and
 *                           nothing should be: every decision this daemon makes
 *                           is about interfaces, and reading "no answer" as
 *                           "this router has no interfaces" would take every
 *                           rule off it.
 *   the audit has not
 *   finished a sweep        netifd is answering perfectly and this router is
 *                           past the dump ceiling, so the reading is the
 *                           one-second sweep and it has got as far as it has
 *                           got. It is a state that ENDS, and the sentence says
 *                           when - at fifty names a second, five thousand
 *                           interfaces are about a hundred seconds.
 *
 * `blind` is what `ctl/wans` records of the first and `auditing` of the second,
 * and the first is checked first because a sweep that is running while netifd
 * is silent is not progress.
 */
function whyNotRead(facts) {
	if (type(facts.blind) == 'object')
		return 'netifd did not answer';

	let progress = (type(facts.auditing) == 'object') ? facts.auditing : {};

	if (type(progress.total) == 'int' && progress.total > 0)
		return sprintf('the WAN facts have not been read whole yet - the audit is at %d of %d interface(s)',
			(type(progress.done) == 'int') ? progress.done : 0, progress.total);

	return 'netifd did not answer';
}

/**
 * EVERYTHING ONE PASS READS, READ ONCE - and the reason this is a function
 * rather than twenty lines inside `pass()`.
 *
 * There were two builders of this object. `pass()` had one and
 * `service.reconcileNow` - the ubus `reconcile`, the module's button and
 * `bmwan reconcile` - had another, and they drifted twice in ways nothing
 * reported: the second arrived with `ctx.reserved` undefined, so every
 * hand-bound address read as free and the button seated a client the timer had
 * just left alone; and it did not write the LAN-local escapes, so turning
 * lan_local on and pressing the button left a bound machine unable to reach
 * the printer beside it until the timer came round. Both are the same fault -
 * a second copy of one reading - so there is one copy now and both doors call
 * it.
 *
 * `{ok:false, read:false, reason}` is the honest answer for a facts store that
 * has not been read whole: no `ctx` is built, because there is nothing to
 * decide from. The callers refuse on it individually as well - see
 * `ctl/reconcile.run` and `ctl/direct.run` - so a door that reaches either of
 * them without a pass gets the same sentence.
 */
export function context(snap) {
	refreshFacts();

	let facts = wansCtl.facts();

	if (facts.complete !== true)
		return { ok: false, read: false, facts: facts, ctx: null, dests: null,
			reason: whyNotRead(facts) };

	// One netlink dump of each kind. `cutRules` says why both rule shapes come
	// out of one snapshot.
	let ruleSet = rtnl.rules4();
	let routeSet = rtnl.routes4();
	let cut = cutRules(ruleSet);

	// Classified once as well: `classify` is what decides which interfaces are
	// this router's own LANs and which are ways out of it, and two passes over
	// one reading answer the same question twice.
	let captured = {};
	let view = lanCtl.classify(facts.list,
		lanCtl.statements(lanCtl.defaultRouteDevices(routeSet), captured));

	let ctx = {
		bus: wansCtl.bus(),
		now: time(),

		// The facts store and the list out of it. Both, because a reader that
		// wants to know whether the list is evidence has to be able to ask.
		facts: facts,
		network: captured.network,
		ifaces: facts.list,

		view: view,
		snap: snap,

		// Read before the instances run, from the rows the last binding pass
		// left, so that every instance on the router is told the same thing
		// about which addresses are already spoken for.
		reserved: reservedAddresses(snap),

		// The kernel, read once: the two rule shapes cut from one snapshot, the
		// snapshot itself for a caller that wants a band, and the routes.
		present: cut.sources,
		dests: cut.dests,
		rules: ruleSet,
		routes: routeSet,

		// The lease file, read once. `null` is no information and never an empty
		// LAN; every reader below is written against that.
		leases: lanCtl.leaseMap(),

		// The band this router allocates WAN tables from, and the windows the
		// PPPoE pools have reserved. Read once here so the one allocator -
		// `bm.wanbind.ctl.tables.allocateWanTable`, which every writer of
		// `option ip4table` goes through since T59 - answers the same way
		// wherever it is called from.
		tableBase: tableBaseOf(snap),
		tablePools: pools.read(),
		tableWindows: pools.windows(pools.read()),

		// The WANs a one-to-one binding has named. Every *surface* was taught to
		// leave these out of an instance's pool and the pass was not, so the page
		// said a WAN had left the pool while the pass kept seating clients on it
		// - the feature reported as working and doing nothing.
		reservedWans: reservedWans(snap)
	};

	return { ok: true, read: true, facts: facts, ctx: ctx, dests: cut.dests, reason: '' };
};

/**
 * One full pass over every instance, and over every one-to-one binding.
 *
 * The bindings are reconciled here rather than only when somebody asks, which
 * is what makes them the router's and not the module's: nothing has to be
 * attached for a binding written last month to still be pointing its address
 * at the right WAN after a reboot, a WAN failing, or a rule somebody removed
 * by hand.
 *
 * The return value is one report per instance and says nothing about the
 * bindings, because a binding belongs to no instance and there is no row here
 * for it to go in. `bindings()` is where its state is read.
 *
 * The instance half is skipped when it is switched off, and the direct half is
 * not. That is the whole of what `option enabled 0` does: no pool, no client
 * handed a WAN, and every binding in the file still reconciled on this timer.
 */
function runPass() {
	state.passOutcome = 'unread';
	let now = time();
	let out = [];
	let started = millis();
	let mark = started;

	let snap = cfg.snapshot({ log: true });

	state.timings.configMs = millis() - mark;
	mark = millis();

	let read = context(snap);

	state.timings.dumpMs = millis() - mark;
	mark = millis();

	if (!read.ok) {
		state.netifd.ok = false;
		state.netifd.failures = state.netifd.failures + 1;
		state.netifd.lastFailureAt = now;
		state.netifd.reason = sprintf('%s, so every binding and every instance was left exactly as it was (%d pass(es) since they last were)',
			read.reason, state.netifd.failures);

		// Said out loud, but not thirty times a minute. A netifd that has been
		// gone for an hour is one fault, not a hundred and twenty.
		if (now - state.netifd.loggedAt >= NETIFD_LOG_EVERY) {
			state.netifd.loggedAt = now;
			err(state.netifd.reason);
		}

		// Every instance says it for itself as well. `info` is where somebody
		// looks when a page has stopped changing, and a row that reads exactly as
		// it did at the last good pass with nothing anywhere saying why is the
		// failure this whole block exists to deny.
		for (let st in each())
			st.readReason = state.netifd.reason;

		state.ticks = state.ticks + 1;
		return out;
	}

	if (!state.netifd.ok) {
		notice(sprintf('netifd is answering again after %d refused pass(es)', state.netifd.failures));
		state.netifd.failures = 0;
		state.netifd.reason = '';
	}

	state.netifd.ok = true;
	state.netifd.loggedAt = 0;
	// Clear read failures even when instance assignment is switched off.
	for (let st in each())
		st.readReason = '';

	let ctx = read.ctx;
	state.passOutcome = (snap.read && ctx.rules != null && ctx.routes != null && ctx.leases != null)
		? 'ok' : 'unread';

	state.timings.classifyMs = millis() - mark;
	mark = millis();

	localEscapes(snap, ctx.view, read.dests);

	state.timings.localMs = millis() - mark;
	mark = millis();

	if (main().enabled) {
		for (let st in each())
			push(out, reconcile.run(st, ctx));
	}

	state.timings.instancesMs = millis() - mark;
	mark = millis();

	let core = direct.run(ctx);
	if (length(filter(out, one => one.read === false)))
		state.passOutcome = 'unread';
	if (state.passOutcome == 'ok' && (!core.ok || length(filter(out, one => one.ok !== true))))
		state.passOutcome = 'error';

	state.timings.directMs = millis() - mark;
	state.timings.totalMs = millis() - started;

	state.ticks = state.ticks + 1;
	return out;
};

/** Record unread and exceptional attempts as well as completed passes. */
export function pass() {
	let started = millis();
	let out;
	try {
		out = runPass();
	}
	catch (e) {
		totals.record(state.passTotals, started, millis(), 'error');
		die(e.message);
	}
	totals.record(state.passTotals, started, millis(), state.passOutcome);
	return out;
};

/**
 * The one place a pass is run from, so that every pass is accounted for.
 *
 * `kind` is what asked for it - the timer, a coalesced request, a hotplug
 * event - and it is on `stats` because a router whose passes are all
 * `coalesced` is a router something is talking to constantly, which is a very
 * different picture from one ticking over on its timer.
 */
export function run(kind) {
	let folded = state.folded;

	state.folded = 0;
	state.owed = {};

	let out = pass();

	state.lastPass = { kind: kind, at: time(), folded: folded };
	return out;
};

/**
 * Ask for a pass shortly, and fold this request into any already asked for.
 *
 * Answers when the pass is due, so a caller can tell somebody "in a moment"
 * rather than "done" - which is the honest answer and the one the surfaces
 * show.
 */
export function soon(reason) {
	let why = (type(reason) == 'string' && length(reason)) ? reason : 'request';

	state.folded = state.folded + 1;
	state.owed[why] = (exists(state.owed, why) ? state.owed[why] : 0) + 1;

	if (state.soon) {
		state.coalesced = state.coalesced + 1;
		return state.dueAt;
	}

	state.dueAt = time() + (PASS_COALESCE_MS / 1000);

	// Wrapped for the same reason the reconcile timer is: an exception escaping
	// a uloop callback takes the loop down and leaves a router with rules
	// nobody is maintaining.
	state.soon = timer(PASS_COALESCE_MS, () => {
		state.soon = null;

		try {
			run('coalesced');
		}
		catch (e) {
			err('reconcile pass failed: ' + e);
		}
	});

	return state.dueAt;
};

/**
 * The reconcile timer: one object, re-armed from inside its own callback.
 *
 * Re-armed after the pass rather than run on a fixed interval, so a pass that
 * took longer than the interval - four thousand clients and a slow netifd - is
 * followed by a full interval of quiet rather than by another pass
 * immediately. A router that cannot keep up slows down instead of falling
 * over.
 *
 * The pass is wrapped because this callback is the whole of the daemon's
 * liveness: an exception escaping it would take uloop down and leave a router
 * with rules nobody is maintaining, which is worse than any single bad pass.
 */
export function schedule() {
	let every = main().interval * 1000;

	if (!state.timer) {
		state.timer = timer(every, () => {
			try {
				run('timer');
			}
			catch (e) {
				err('reconcile pass failed: ' + e);
			}

			state.timer.set(main().interval * 1000);
		});

		return;
	}

	state.timer.set(every);
};

/** Whether netifd is answering, as every surface reads it. */
export function netifdState() {
	return {
		ok: state.netifd.ok,
		failures: state.netifd.failures,
		lastFailureAt: state.netifd.lastFailureAt,
		reason: state.netifd.reason
	};
};

/** How many passes have run, when the last one was, and where it spent its
 * time. What `stats` and `info` put on a surface. */
export function report() {
	return {
		ticks: state.ticks,
		passTotals: totals.snapshot(state.passTotals),
		folded: state.folded,
		coalesced: state.coalesced,
		owed: { ...state.owed },
		dueAt: state.soon ? state.dueAt : 0,
		lastPass: { ...state.lastPass },
		timings: { ...state.timings }
	};
};

/** Whether a pass is already due, and when. */
export function pending() {
	return state.soon ? state.dueAt : 0;
};

/** Between blocks of a probe: the counters and the timers, not the deps. */
export function reset() {
	if (state.timer) {
		state.timer.cancel();
		state.timer = null;
	}

	if (state.soon) {
		state.soon.cancel();
		state.soon = null;
	}

	state.ticks = 0;
	state.passTotals = totals.create(state.passTotals.generation + 1);
	state.filled = false;
	state.netifd = { ok: true, failures: 0, lastFailureAt: 0, reason: '', loggedAt: 0 };
	state.dueAt = 0;
	state.folded = 0;
	state.coalesced = 0;
	state.owed = {};
	state.lastPass = { kind: '', at: 0, folded: 0 };
};

// ---------------------------------------------------------------------------
// The pass somebody asked for.
//
// T63, out of `service.uc`: the ubus `reconcile`, the module's Refresh and
// `bmwan reconcile`. It builds its reading with `context()` above for the reason
// that function's own header gives - there were two builders and they drifted
// twice - and so it lives beside it.

function text(value) {
	return type(value) == 'string' ? value : '';
}

/**
 * Run a full pass now. What "Refresh" presses.
 *
 * Naming an instance narrows this to that instance and leaves the bindings
 * alone, because a binding belongs to no instance and reconciling one is not
 * part of what somebody asked about the other. Naming none does everything,
 * which is what the timer does too.
 */
function runReconcile(args) {
	state.passOutcome = 'unread';
	let id = text(args.instance);
	let now = time();
	let out = [];

	// A request that names no instance and does not insist on an answer is a
	// nudge rather than a question, and nudges arrive in storms: the interface
	// hotplug hook sends one per session coming up, so a pool of five hundred
	// dialling after a reboot asks five hundred times for the same pass.
	//
	// `wait: true` is what a person pressing a button sends, and it still runs
	// the pass here and answers with what it did.
	if (!length(id) && args.wait !== true) {
		let due = soon('reconcile');

		return {
			ok: true,
			pending: true,
			due: due,
			folded: report().folded,
			passes: [],
			core: null
		};
	}

	// THE SAME CONTEXT THE TIMER BUILDS, AND SINCE T60 THE SAME CODE BUILDS IT.
	//
	// There were two builders and they drifted twice, both times invisibly. On
	// the thirty-second timer an instance left a hand-bound address alone, and
	// on `Run a pass now` - the button, the module's own action, and
	// `bmwan reconcile` - it seated it, because `ctx.reserved` arrived
	// undefined here and every address on the router read as free: one pass
	// undid what the last one decided, on a router where nothing was
	// misconfigured and no message was printed. And this was the one pass path
	// that did not write the LAN-local escapes, so turning `lan_local` on and
	// pressing the button left a bound machine unable to reach the printer
	// beside it until the timer came round - up to an hour. Each was repaired
	// by copying a line across; `context()` above is the repair that cannot
	// drift again.
	let snap = cfg.snapshot();
	let read = context(snap);

	if (!read.ok)
		return { ok: false, read: false, reason: read.reason };

	let ctx = read.ctx;
	state.passOutcome = (snap.read && ctx.rules != null && ctx.routes != null && ctx.leases != null)
		? 'ok' : 'unread';

	// The escapes, before the instances and before the bindings, exactly as the
	// timer's pass does it and for the same reason.
	if (!length(id))
		localEscapes(snap, ctx.view, read.dests);

	// And the instances only while they are switched on. `pass()` gates this
	// loop and says in its own doc block that `option enabled 0` means no client
	// on any LAN is handed a WAN; this path did not, so `bmwan reconcile` and the
	// overview's button fenced every scoped LAN and seated clients on a router
	// whose whole configuration said the pools were off - and the next timer
	// pass, which skips instances, took none of it back.
	if (main().enabled) {
		for (let st in each()) {
			if (length(id) && st.instance.id != id)
				continue;

			push(out, reconcile.run(st, ctx));
		}
	}

	if (length(id) && !length(out)) {
		// `out` is empty for three different routers and this used to answer for
		// one of them. `each()` walks the instances `load()` kept, and `load()`
		// drops a section with `option enabled 0`; `cfg.instances` drops one the
		// reader refused; and a name nobody ever wrote is in neither. So with the
		// main switch on, asking to reconcile a switched-off instance was told
		// there is no instance by that name - about a section on the page it was
		// asked from - and with the main switch off, a typo was told the instance
		// half is switched off, which asserts an instance that does not exist.
		let known = null;

		for (let one in cfg.configured(snap)) {
			if (one.id == id) {
				known = one;
				break;
			}
		}

		let reason = 'no instance by that name';

		if (known && known.reason != null) {
			reason = sprintf('instance %s is in /etc/config/bm_wanbind but this router will not use it, so there was nothing to reconcile: %s',
				id, known.reason);
		}
		else if (known && !known.enabled) {
			// Both halves when both are off. Told only that this instance is
			// switched off, an operator switches it on and nothing happens,
			// because the main switch is off too - and the remedy the sentence
			// gave was the one thing that could not work.
			reason = sprintf('instance %s is switched off, so there was nothing to reconcile for it. Switch it on to have it seated again%s; the bindings are maintained either way',
				id,
				main().enabled
					? ''
					: ', and the instance half of this router as well - `option enabled 0` on the main section switches every instance off');
		}
		else if (known && !main().enabled) {
			reason = 'the instance half is switched off on this router, so there was nothing to reconcile for that instance. The bindings are maintained either way';
		}
		else if (known) {
			// In the file, in force, and not in this daemon's list: the section
			// was written since the last load. Saying "no instance by that name"
			// about a section somebody can see in the file is the same lie in a
			// fourth shape, and the remedy is not the one the other three want.
			reason = sprintf('instance %s is in /etc/config/bm_wanbind but this daemon has not loaded it yet. `/etc/init.d/bm-wanbind reload` picks up a section written by hand',
				id);
		}

		return { ok: false, reason: reason };
	}

	// `core` rather than `direct`, for the reason `stats` gives: one engine
	// writes every rule on this router now, and the key names the engine rather
	// than one of the two kinds of binding it writes for.
	let core = length(id) ? null : direct.run(ctx);
	let unread = filter(out, one => one.read === false);
	if (length(unread))
		return { ok: false, read: false, reason: unread[0].reason, passes: out, core: core };
	return { ok: true, passes: out, core: core };
};

/** Count synchronous UI/CLI passes; scheduling a nudge is not a pass. */
export function reconcileNow(args) {
	if (!length(text(args.instance)) && args.wait !== true)
		return runReconcile(args);
	let began = millis();
	let out;
	try { out = runReconcile(args); }
	catch (e) {
		totals.record(state.passTotals, began, millis(), 'error');
		die(e.message);
	}
	if (length(filter(out.passes ?? [], one => one.read === false)))
		state.passOutcome = 'unread';
	if (state.passOutcome == 'ok' && (!out.ok || out.core?.ok === false ||
	    length(filter(out.passes ?? [], one => one.ok !== true))))
		state.passOutcome = 'error';
	totals.record(state.passTotals, began, millis(), state.passOutcome);
	return out;
};
