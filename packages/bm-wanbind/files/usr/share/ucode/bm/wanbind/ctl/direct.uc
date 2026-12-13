// One address, one port, and the pass that keeps that true with nothing
// attached.
//
// An instance hands every client on a LAN whichever WAN happens to be free. A
// one-to-one binding is the other thing people buy a multi-WAN router for: this
// address leaves by that port, always, because a person said so. The module
// used to do the whole of it over SSH - classify the interfaces, write the
// firewall forwarding, write the `ip rule` - and a binding therefore lasted
// exactly as long as somebody kept the app open. It is the router's now. The
// sections live in /etc/config/bm_wanbind, this file reconciles them on boot,
// on the daemon's timer and on a lease event, and the module only adds, removes
// and reads them.
//
// What a binding is, on the wire, is three things:
//
//   option ip4table   on the WAN's network section, so that WAN's routes land
//                     in a table of its own rather than in main
//   a forwarding      from the zone of the LAN the address is on to the WAN's
//                     zone, so fw4 lets the traffic through
//   an ip rule        `from <address>/32 lookup <that table>`, at the priority
//                     the binding is stamped with
//
// The third is what every pass writes. The first two are written once, by
// `prepare()`, and re-checked on every pass so that a forwarding somebody
// deleted by hand comes back.
//
// Three things here are counter-intuitive, and each of them was a bug once:
//
//   * A rule whose table holds no matching route does not fail. The kernel's
//     fib-rule walk carries on to the next rule and out of the main table -
//     which is the router's default connection, the very thing a binding is an
//     exception to. So `hold` is a re-point at a table holding `unreachable
//     default`, `fallback` is a re-point at main, and neither of them is
//     "remove the rule". Removing it on a LAN some instance owns hands the
//     address straight to that instance's fail-closed catch-all, which takes
//     offline the device the option was chosen to keep online.
//   * `ip rule add` stacks rather than replaces. Every add here is preceded by
//     a delete of what is at that priority, and whole priority groups are
//     compared rather than single rules, because two rules at one number is a
//     state the kernel allows and nothing here wants.
//   * A MAC target keeps its rule at the last address it was seen at for a
//     release grace after the lease disappears, so a laptop that sleeps for
//     thirty seconds does not lose and regain its WAN.
//
// The classifier next door decides which LAN an address is on and whether the
// interface a binding names as its WAN is really one of the router's own LANs.
// That is what it is for: the fault that produced it was a LAN being called an
// uplink, and the mirror of that fault - an address bound to a WAN that is
// actually the LAN it already sits on - would send the traffic back into the
// network it came from while every surface read `bound`.
//
// Nothing here is written to disk. Everything a pass needs is either in
// /etc/config/bm_wanbind or on the router in the rules themselves, and the one
// thing that is neither - the last address a MAC target answered to - is RAM on
// purpose: it is a fact about the network at this instant rather than about the
// binding, so a daemon that restarted should go and look again instead of
// writing a rule for an address a device left hours ago.
//
// T60 MOVED THIS FILE INTO THE CONTROLLER LAYER AND CHANGED FOUR READS. The
// reasoning above is untouched; what a pass is handed is not:
//
//   the interfaces   `ctx.facts`, the WAN facts store [F16], instead of a
//                    dump of this file's own. AND `run()` REFUSES BEFORE IT
//                    TOUCHES ANYTHING while that store has not been read
//                    whole - which is the case this file could not previously
//                    see at all. A half-read store answers "netifd names no
//                    such interface" for every WAN it has not reached yet, and
//                    `model/direct_plan` reads that as `stranded`: on the
//                    first pass after a restart of a router above the dump
//                    ceiling, every binding on it would have been taken off
//                    the port a person chose, one by one, with the rows
//                    reporting it and nothing saying why.
//   the rules        `ctx.present`, one dump for the whole pass.
//   the leases       `ctx.leases`, one read for the whole pass, through
//                    `ctl/lan.leaseMap()` - which reads `option leasefile`
//                    rather than assuming /tmp/dhcp.leases.
//   the routes       `ctx.routes`, a `RouteSet` snapshot, so the
//                    classification this file does when it is called without
//                    a view costs no second netlink dump.
//
// Each of the four is still read here when the caller hands none over, which
// is what `bmwan` and the ubus doors that call `run({})` do.

import { debug, err, notice } from 'bm.lib.log';

import * as rtnl from 'bm.api.rtnl';
import { validIp } from 'bm.lib.ipv4';

import * as cfg from 'bm.wanbind.ctl.config';
import * as planner from 'bm.wanbind.model.direct_plan';
import * as resolve from 'bm.wanbind.model.direct_resolve';
import * as lanCtl from 'bm.wanbind.ctl.lan';
import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as prep from 'bm.wanbind.ctl.prepare';
import * as sweepCtl from 'bm.wanbind.ctl.sweep';
import * as rules from 'bm.wanbind.ctl.rules';

/**
 * How long before a failed preparation is attempted again.
 *
 * `prepare()` writes /etc/config and asks netifd or fw4 to reload, so it must
 * never become something a pass does every thirty seconds. It cannot loop on
 * success - it writes only what is missing, and what it wrote is not missing
 * next time - but a commit that fails, or a router whose /etc is read-only,
 * would otherwise retry on every tick for ever. Five minutes is long enough
 * that a broken router is quiet, and short enough that a fixed one heals itself
 * without anybody restarting anything.
 */
const PREPARE_RETRY = 300;

function text(value) {
	return type(value) == 'string' ? trim(value) : '';
}

function intOr(value, fallback) {
	return type(value) == 'int' ? value : fallback;
}

function arrayOr(value) {
	return type(value) == 'array' ? value : [];
}

function objectOr(value) {
	return type(value) == 'object' ? value : {};
}

/** Milliseconds off the monotonic clock, for measuring one pass. */
function millis() {
	let now = clock(true);
	return type(now) == 'array' ? (now[0] * 1000 + now[1] / 1000000) : 0;
}
// ---------------------------------------------------------------------------
// The decision, which is next door now.

/**
 * The whole pass, decided in `bm.wanbind.model.direct_plan`.
 *
 * The input contract is unchanged - `run()` below builds it, and
 * `wanbind-direct.uc` has driven it through this name since 2.4.0:
 *   now           seconds, for the release grace and the state clock
 *   bindings      cfg.directConfigured() - refused ones included, on purpose
 *   ifaces        the facts store's list - netifd's normalised interfaces
 *   view          lan.classify(...), or null when the router could not be read
 *   leases        lan.leaseMap() - null means no information, not nobody
 *   rules         rtnl.rules() - every IPv4 rule on the router
 *   hold          { table, reason, shared } from rules.holdTable()
 *   forwardings   forwardings() - the firewall sections this file owns
 *   memory        the previous pass's `memory`, id -> entry
 *   policy        { base, top, warnUptime, releaseGrace }
 */
export function plan(input) {
	return planner.plan(input);
};

// ---------------------------------------------------------------------------
// The router half: reading it, writing it, and what is kept between passes.

/**
 * One set of bindings per router, held for the life of the process.
 *
 * Module scope rather than an object the caller passes in, unlike the instance
 * half next door. There is one `config direct` list on a router and one
 * reconciler for it, so a state object would only ever have one instance and
 * every call site would have to carry it. `ctl/pass.uc` and `ctl/bind.uc` call `run(ctx)`.
 */
let state = {
	memory: {},
	rows: [],
	hold: { table: null, reason: null, shared: false },
	preparedAt: {},
	system: null,
	ready: false,
	reason: '',
	passes: 0,
	written: 0,
	removed: 0,
	// Rules the socket accepted and the kernel was not holding a moment later.
	// Counted rather than only logged, because the number is the answer to
	// "why is this address on the wrong WAN when every row reads bound".
	unverified: 0,
	lastUnverified: [],
	events: 0,
	lastPassAt: 0,
	lastPassMs: 0,

	// The last pass's sections, by name, and the MAC-following ones indexed by
	// the MAC they follow.
	//
	// Built here so the DHCP hook does not have to read the configuration. That
	// hook runs on every lease add, renew and release on the router - which on a
	// box carrying a thousand sessions is a re-read of /etc/config/bm_wanbind
	// per DHCP packet, to answer a question whose answer changed the last time
	// somebody edited a binding.
	//
	// Only what the last pass saw. A binding created since is not in here, and
	// that is the same answer it had before: its client has no entry in
	// `memory` either, so the hook had nothing to move.
	sections: {},
	byMac: {},

	// A reload this daemon owes the router.
	//
	// `applyReloads` used to be called and its answer discarded, so a reload
	// fw4 refused was a sentence nobody saw: the sections were committed, the
	// rows read `ok`, and nothing was being forwarded. Held here, the rows say
	// `written` instead and the next pass tries the reload again.
	firewallOwed: false,
	networkOwed: false
};

/**
 * Take one binding out of the index a deleted section is still in.
 *
 * `unbind` removes the section and asks for a pass, and between those two the
 * DHCP hook could act on a binding that no longer exists - moving a rule for an
 * address whose owner has just been told it is unbound. The pass rebuilds the
 * index from the file, so this only has to cover the gap.
 */
export function forget(id) {
	let name = text(id);

	if (!length(name))
		return false;

	delete state.sections[name];
	delete state.memory[name];

	let kept = {};

	for (let mac in keys(state.byMac)) {
		let ids = [];

		for (let one in state.byMac[mac]) {
			if (one != name)
				push(ids, one);
		}

		if (length(ids))
			kept[mac] = ids;
	}

	state.byMac = kept;
	return true;
};

/** Start again from nothing. What `flush` leaves behind, and what a probe resets to. */
export function reset() {
	state.memory = {};
	state.rows = [];
	state.hold = { table: null, reason: null, shared: false };
	state.preparedAt = {};
	state.ready = false;
	state.reason = '';
	state.lastUnverified = [];
	state.sections = {};
	state.byMac = {};
	state.firewallOwed = false;
	state.networkOwed = false;
};

/**
 * The LANs held bindings sit on, so the hold table can keep them reachable.
 *
 * Computed from the sections and the classifier rather than from the plan,
 * because the table has to be armed *before* the plan is applied: a rule
 * pointed at a table that does not blackhole yet is a moment of the address
 * being on the default connection, which is the thing hold denies.
 */
function holdingLans(bindings, verdicts) {
	let out = [];
	let seen = {};

	for (let one in bindings) {
		if (!one.usable || !one.enabled || one.whenDown != 'hold' || !length(one.lan))
			continue;

		let verdict = verdicts[one.lan];
		if (!verdict)
			continue;

		let cidr = text(verdict.cidr);
		let device = text(verdict.device);
		if (!length(cidr) || !length(device) || seen[cidr] === true)
			continue;

		seen[cidr] = true;
		push(out, { cidr: cidr, device: device });
	}

	return out;
}

/**
 * Which of a set of rules the kernel is actually holding.
 *
 * NOT shimmed onto `bm.api.rtnl.verifyPresent` (`api/rtnl_rules.uc:562-589`),
 * which reads `allRules()` and keys on four fields through `keyOf()` at
 * `:523-533` - priority, source, DESTINATION, table - where this reads
 * `rules()` and keys on three (the file this replaces, `wanbind/netlink.uc`). The api file
 * says so in capitals at `:548` and calls it a correction to the port, and
 * it is one; it is also a different answer on two inputs. A kernel rule
 * carrying both a source and a destination at a binding's priority is
 * `present` here and `missing` there; a destination-only rule written by
 * `addDest` is `missing` here, because `rules()` drops it, and `present`
 * there. T27 forbids changing behaviour, so the body stays and only its call
 * to `rules()` moves - and that call is `bm.api.rtnl.rules()`, which returns
 * the same values the old body did. T65 moved this function here from
 * `wanbind/netlink.uc`, its only caller being `run()` below.
 *
 * Who pays if that judgement is wrong: `run()` below, where the answer
 * becomes `state.unverified` and one `err()` line per rule for the operator.
 *
 * The reasoning the body was written with, unchanged: the write said it
 * worked, and this asks whether it is there. On a router carrying a Bored
 * Manager module older than 3.4.0, every rule this daemon writes into the
 * one-to-one band is removed again a second or two later by that module's own
 * sweep, and from inside one pass that is indistinguishable from a socket that
 * never carried the message. One dump for the whole set rather than one per
 * rule; `read` false means the dump itself failed, which is not evidence about
 * any rule, so the caller counts nothing rather than reporting every write as
 * lost.
 */
function verifyPresent(list) {
	let wanted = arrayOr(list);

	if (!length(wanted))
		return { read: true, present: [], missing: [] };

	let held = rtnl.rules();

	if (held === null)
		return { read: false, present: [], missing: [] };

	let seen = {};
	for (let one in held)
		seen[sprintf('%d|%s|%d', one.pref, one.cidr, one.table)] = true;

	let present = [];
	let missing = [];

	for (let one in wanted) {
		if (seen[sprintf('%d|%s|%d', one.pref, one.cidr, one.table)] === true)
			push(present, one);
		else
			push(missing, one);
	}

	return { read: true, present: present, missing: missing };
}

/**
 * One full pass: from what the router says, to what it should say.
 *
 * Runs at start, on the daemon's timer and whenever something asks for one.
 * Nothing here is allowed to act on a missing answer - a netifd dump that
 * failed, a netlink socket that would not talk - because treating no answer as
 * an empty answer would take every binding on the router off its WAN because
 * one read failed.
 */
export function run(ctx) {
	let started = millis();
	let options = objectOr(ctx);
	let now = intOr(options.now, time());

	// THE FACTS STORE, AND NOTHING RUNS ON ONE THAT HAS NOT BEEN READ WHOLE
	// [F16]. `complete` is the difference between "there is no such interface"
	// and "nothing has looked yet", and a binding half that could not tell
	// them apart would park every binding on the router as stranded on the
	// first pass after a restart - taking each address off the port a person
	// chose for it, one at a time, while every row said so and nothing said
	// why. `ctl/pass` fills the store before it calls this; above the dump
	// ceiling that fill is refused and the audit is what completes it, about a
	// hundred seconds later at fifty names a second.
	let facts = (type(options.facts) == 'object' && type(options.facts.list) == 'array')
		? options.facts : wansCtl.refresh(options.bus, true);

	if (facts.complete !== true) {
		// `ctl/pass.whyNotRead`'s two sentences, and the same argument: netifd
		// not answering and an audit that has not finished a sweep are
		// different routers.
		let progress = objectOr(facts.auditing);

		state.ready = false;
		state.reason = (type(facts.blind) != 'object' &&
		                type(progress.total) == 'int' && progress.total > 0)
			? sprintf('the WAN facts have not been read whole yet - the audit is at %d of %d interface(s) - so nothing was changed',
				intOr(progress.done, 0), progress.total)
			: 'netifd did not answer, so nothing was changed';

		return { ok: false, read: false, reason: state.reason };
	}

	let ifaces = (type(options.ifaces) == 'array') ? options.ifaces : facts.list;

	let present = (type(options.present) == 'array') ? options.present : rtnl.rules();
	if (present === null) {
		state.ready = false;
		state.reason = 'the router\'s ip rules could not be read, so nothing was changed';
		return { ok: false, reason: state.reason };
	}

	// One reading of netifd, shared, and one reading of the kernel\'s routes
	// with it. `lan.read()` would take both a second time, and two readings a
	// few milliseconds apart are two different routers as far as anything
	// comparing them is concerned. The pass classifies once and hands the
	// verdicts down; a caller with nothing to hand over classifies here, off
	// the list it was given.
	let view = (type(options.view) == 'object' && type(options.view.byName) == 'object')
		? options.view
		: lanCtl.classify(ifaces, lanCtl.statements(lanCtl.defaultRouteDevices(options.routes)));
	let verdicts = objectOr(view.byName);
	let snap = (type(ctx) == 'object' && type(ctx.snap) == 'object') ? ctx.snap : cfg.snapshot();
	let bindings = cfg.directConfigured(snap);
	let band = cfg.directBand(snap);

	let hold = rules.holdTable(cfg.instances(snap), bindings, ifaces);

	// Asked before the table is armed, so that most routers - which have no
	// binding holding anything - never write a route or read one back.
	let wantsHold = false;
	for (let one in bindings) {
		if (one.usable && one.enabled && one.whenDown == 'hold')
			wantsHold = true;
	}

	if (wantsHold && hold.table !== null && !rules.installHold(hold.table, holdingLans(bindings, verdicts))) {
		err(sprintf('the table held addresses are parked in (%d) could not be given an unreachable default, so every held binding was left exactly as it was rather than re-pointed at a table that does not hold them',
			hold.table));

		hold = {
			table: null,
			shared: hold.shared,
			reason: sprintf('table %d could not be given an unreachable default', hold.table)
		};
	}

	state.hold = hold;

	let planned = plan({
		now: now,
		bindings: bindings,
		ifaces: ifaces,
		view: view,
		leases: (exists(options, 'leases')) ? options.leases : lanCtl.leaseMap(),
		rules: present,
		hold: hold,
		forwardings: prep.forwardings(),

		// Whether a forwarding this daemon wrote is in the file and not yet in
		// force. A row that read `ok` while fw4 had refused the reload would be
		// the page saying the traffic is being forwarded when it is not.
		firewallOwed: state.firewallOwed,
		memory: state.memory,
		policy: {
			base: band.base,
			top: band.top,
			warnUptime: planner.WAN_WARN_UPTIME,
			releaseGrace: planner.RELEASE_GRACE
		}
	});

	// The removes before the adds. A rule being replaced is absent for the
	// microseconds in between, which is the price of `ip rule add` stacking
	// rather than replacing; doing it the other way round would leave two rules
	// at one priority instead, and which of them the kernel honours is not
	// something to find out on somebody's router.
	let removed = 0;
	for (let one in planned.remove) {
		if (rtnl.remove(one.pref, one.cidr, one.table))
			removed++;
		else
			debug(sprintf('could not remove rule pref %d from %s table %d', one.pref, one.cidr, one.table));
	}

	let written = 0;
	let landed = [];
	for (let one in planned.add) {
		if (rtnl.add(one.pref, one.cidr, one.table)) {
			written++;
			push(landed, one);
		}
		else {
			err(sprintf('the rule at priority %d (%s -> table %d) could not be written, so that address is not going where its binding says',
				one.pref, one.cidr, one.table));
		}
	}

	// Ask the kernel whether it kept them, rather than believing the socket.
	//
	// A write that is accepted and then removed by something else looks, from
	// inside this pass, exactly like a write that landed - and that is not a
	// hypothetical: a Bored Manager module older than 3.4.0 sweeps this whole
	// priority band every two seconds and deletes every rule no record of its
	// own describes, which on a router the daemon is binding is all of them.
	// The pass used to report twelve rules written and the address to be on the
	// wrong WAN, with nothing anywhere saying the two were connected.
	let unverified = 0;
	let missing = [];

	if (written) {
		let readBack = verifyPresent(landed);

		// A dump that failed is not evidence about any of them. Counting it as
		// twelve lost rules would put a false alarm on every pass of a router
		// with a busy socket.
		if (readBack.read) {
			missing = readBack.missing;
			unverified = length(missing);

			for (let one in missing) {
				err(sprintf('the rule at priority %d (%s -> table %d) was accepted by the kernel and is not in the rule table a moment later - something else on this router is removing rules in this band. A Bored Manager module older than 3.4.0 does exactly that, every two seconds, while it is connected',
					one.pref, one.cidr, one.table));
			}
		}
	}

	state.unverified = state.unverified + unverified;
	state.lastUnverified = missing;

	for (let event in planned.events)
		notice('binding ' + event.text);

	state.memory = planned.memory;
	state.rows = planned.rows;
	state.ready = true;

	// The index the DHCP hook reads instead of the file.
	state.sections = {};
	state.byMac = {};

	for (let one in bindings) {
		state.sections[one.id] = one;

		if (!one.usable || one.targetKind != 'mac')
			continue;

		let mac = text(one.target ? one.target.mac : '');
		if (!length(mac))
			continue;

		if (!exists(state.byMac, mac))
			state.byMac[mac] = [];

		push(state.byMac[mac], one.id);
	}

	state.reason = '';
	state.passes = state.passes + 1;
	state.written = state.written + written;
	state.removed = state.removed + removed;
	state.events = state.events + length(planned.events);

	// The two UCI writes, last and rarely. Last because a forwarding is no use
	// without the rule and the rule is what somebody is waiting for; rarely
	// because each is written only when it is missing, so the pass that installs
	// one is followed by passes with nothing to do.
	let byId = {};
	for (let one in bindings)
		byId[one.id] = one;

	let wanted = [];

	for (let row in planned.rows) {
		if (!row.needsForwarding && !row.needsTable)
			continue;

		let last = intOr(state.preparedAt[row.id], 0);
		if (last && now - last < PREPARE_RETRY)
			continue;

		let one = byId[row.id];

		// With the LAN the pass worked out, not the empty one the section
		// carries. `prepareMany` derives the source zone from this name, so
		// handing it the section verbatim would write nothing for exactly the
		// bindings this release exists to give a firewall path.
		if (one)
			push(wanted, { ...one, lan: row.lan });
	}

	// One cursor and one commit for the whole batch. Prepared one at a time, a
	// router coming up with five hundred bindings opened five hundred cursors
	// and committed /etc/config/firewall five hundred times - five hundred
	// writes to flash to say one thing fw4 needed telling once.
	// Which routing tables are already spoken for. Built once for the batch:
	// prepared one at a time each binding read the router again, and two
	// prepared in one pass without it would be handed the same free number.
	let taken = {};

	for (let one in ifaces) {
		if (one.table)
			taken[sprintf('%d', one.table)] = true;
	}

	for (let one in bindings) {
		if (one.table > 0)
			taken[sprintf('%d', one.table)] = true;
	}

	// The band this router allocates from and the windows the pools have
	// reserved, so the allocator inside `prepare` answers the same way
	// `ctl/tables.allocateWanTable` does for `bind`.
	let made = prep.prepareMany(wanted, view, {
		bus: options.bus,
		taken: taken,
		tableBase: ctx.tableBase,
		tablePools: ctx.tablePools,
		tableWindows: ctx.tableWindows
	});
	let prepared = length(made.prepared);

	// Stamped for what actually failed, and only that. Stamped before the call,
	// every binding the *budget* deferred - which is every one past the
	// sixty-fourth on a router coming up cold - was throttled for the retry
	// interval as though its preparation had been refused, so a router with five
	// hundred bindings settled in five-minute steps rather than in a handful of
	// thirty-second passes, while `prepareMany`'s own sentence and this file's
	// header both say the rest are done on the next pass.
	for (let bad in made.failed) {
		state.preparedAt[bad.id] = now;
		err(sprintf('binding %s: %s', bad.id, bad.reason));
	}

	// A commit that failed is the failure `PREPARE_RETRY` was written for, and it
	// is not a per-binding one: `prepareMany` pushes every id onto `prepared`
	// before it commits, so a full overlay or a read-only /etc left `failed`
	// empty, said nothing at all, and cleared the throttle for the very ids that
	// had not been written - the row stuck on `needsTable` with no reason, and the
	// whole batch attempted again thirty seconds later.
	if (made.ok === false) {
		if (length(made.reason))
			err(made.reason);

		for (let id in made.prepared)
			state.preparedAt[id] = now;
	}
	else {
		for (let id in made.prepared)
			delete state.preparedAt[id];
	}

	if (made.deferred) {
		notice(sprintf('%d binding(s) still need a routing table or a firewall path; %d were prepared this pass and the rest are on the next one',
			made.deferred, prepared));
	}

	// One reload apiece, however many bindings were prepared - and the answer is
	// read rather than discarded. A reload fw4 refused used to be a sentence
	// nobody saw: the sections were committed, the rows read `ok`, and nothing
	// was being forwarded. Now it is owed, the rows say `written`, and the next
	// pass tries again.
	// The WANs this batch stamped travel with the flags, because the network
	// reload is not the end of that write: `network reload` after an
	// `ip4table` emits no notify at all, so `ctl/tables` reads each one back
	// with `status(name)` and folds the answer into `ifaces` - the very list
	// this pass has been deciding from [N2, T59].
	let reloads = prep.applyReloads({
		ok: true,
		network: made.network || state.networkOwed,
		firewall: made.firewall || state.firewallOwed,
		stamped: made.stamped,
		reason: ''
	}, options.bus, { facts: ifaces });

	state.networkOwed = false;
	state.firewallOwed = false;

	if (!reloads.ok) {
		state.firewallOwed = true;
		err(reloads.reason);
	}

	// Pairs of zones nothing needs any more. A binding removed from the config
	// has its rule withdrawn by the diff above - nothing desires it, so it is a
	// stray in the band - and the pair it was the last user of is a hole in the
	// firewall nobody asked for.
	//
	// The same sweep replaces the per-binding sections older releases wrote,
	// once a numbered one covers the same pair. Not before: until then the old
	// section is the only thing letting that traffic through.
	let keep = {};

	for (let row in planned.rows) {
		if (!row.usable || !row.enabled)
			continue;

		// Same-zone the third time. `forwardingState` and `prepareMany` both
		// learned this release that a LAN and a WAN in one zone need no
		// forwarding and get none; this set did not, so an upgraded router kept
		// the `bmz_N` 2.4.x had written with `src == dest` for ever - claimed by
		// a pair nothing writes any more, and `sweep()` only removes what no row
		// claims. On a zone with `option forward 'REJECT'` that section is an
		// intra-zone accept this daemon denies having written.
		if (length(row.lanZone) && length(row.wanZone) && row.lanZone != row.wanZone)
			keep[row.lanZone + '|' + row.wanZone] = true;
	}

	let swept = sweepCtl.sweep(keep);

	state.lastPassAt = now;
	state.lastPassMs = millis() - started;

	let counts = {};
	for (let row in planned.rows)
		counts[row.state] = intOr(counts[row.state], 0) + 1;

	return {
		ok: true,
		bindings: length(planned.rows),
		bound: intOr(counts.bound, 0),
		held: intOr(counts.held, 0),
		fallback: intOr(counts.fallback, 0),
		stranded: intOr(counts.stranded, 0),
		shadowed: intOr(counts.shadowed, 0),
		waiting: intOr(counts.waiting, 0),
		disabled: intOr(counts.disabled, 0),
		refused: intOr(counts.refused, 0),
		added: written,
		removed: removed,
		unverified: unverified,
		prepared: prepared,
		swept: swept,
		holdTable: (hold.table === null) ? 0 : hold.table,
		holdReason: hold.reason,
		passMs: state.lastPassMs
	};
};

/**
 * One lease, handled without reading the router.
 *
 * Everything this needs is in memory from the last pass, which is the point: a
 * device that renews onto a new address has its rule moved in a millisecond
 * rather than at the next tick, and it costs the same on a router with one
 * binding and one with two hundred. What it cannot do is discover that a WAN
 * came back or that somebody deleted a rule by hand; that is what the pass is
 * for, thirty seconds later.
 *
 * Only bindings that already know where they stand are acted on. A binding the
 * last pass never reached has no WAN table and no verdict to reuse, and
 * inventing either from a lease event is how a rule ends up pointing at a table
 * chosen by nothing. `stranded` and `shadowed` are deliberately not re-asked
 * here either: both are questions about the whole router, and getting either
 * wrong writes a rule for an address that belongs to somebody else.
 */
export function lease(event, ctx) {
	let options = objectOr(ctx);
	let now = intOr(options.now, time());

	if (type(event) != 'object' || !length(text(event.mac)))
		return { ok: false, reason: 'that is not a lease event this can act on' };

	if (!state.ready)
		return { ok: false, reason: 'no pass has completed yet, so the event was noted and nothing else' };

	let handled = [];

	// From the index the last pass left, rather than from the file.
	//
	// This runs from the DHCP hotplug hook, so it runs on every lease add,
	// renew and release on the router. Reading the configuration here was four
	// opens of /etc/config/bm_wanbind per DHCP packet - logging and parsing in
	// proportion to the traffic rather than to the number of bindings - to
	// answer a question that only changes when somebody edits one.
	//
	// A MAC nobody follows is the overwhelmingly common case and now costs one
	// failed lookup.
	let following = exists(state.byMac, event.mac) ? state.byMac[event.mac] : [];

	for (let id in following) {
		let one = state.sections[id];

		if (!one || !one.usable)
			continue;

		let entry = state.memory[one.id];
		if (!entry)
			continue;

		if (event.action == 'remove') {
			// Not released. The grace is what covers a device that will be back
			// in twenty seconds, and the pass is what ends it.
			push(handled, { id: one.id, action: 'noted' });
			continue;
		}

		if (!validIp(event.ip))
			continue;

		if (entry.ip == event.ip) {
			push(handled, { id: one.id, action: 'unchanged' });
			continue;
		}

		let settled = entry.state;
		if (settled != 'bound' && settled != 'held' && settled != 'fallback') {
			entry.ip = event.ip;
			entry.missingSince = 0;
			push(handled, { id: one.id, action: 'noted' });
			continue;
		}

		let rule = resolve.desiredRuleFor(one, settled, event.ip, entry.wanTable, state.hold.table);
		if (!rule) {
			entry.ip = event.ip;
			entry.missingSince = 0;
			push(handled, { id: one.id, action: 'noted' });
			continue;
		}

		// The new rule first, then the old one away, so at no moment does the
		// address have none. Both are at the same priority, which is the one
		// place in this file where two rules briefly share a number - and the
		// older of the two points at the same table, so whichever the kernel
		// honours in between sends the traffic to the same place.
		if (!rtnl.add(rule.pref, rule.ip + '/32', rule.table)) {
			err(sprintf('binding %s: %s moved to %s and the new rule could not be written',
				one.id, one.label, event.ip));
			continue;
		}

		if (length(entry.ip))
			rtnl.remove(entry.pref, entry.ip + '/32', entry.table);

		notice(sprintf('binding %s: %s moved from %s to %s, still on %s',
			one.id, one.label, length(entry.ip) ? entry.ip : 'nowhere', event.ip, one.wan));

		entry.ip = event.ip;
		entry.missingSince = 0;
		entry.table = rule.table;
		push(handled, { id: one.id, action: 'readdressed' });
	}

	state.events = state.events + length(handled);

	if (!length(handled))
		return { ok: true, action: 'ignored' };

	return { ok: true, handled: handled, at: now };
};

// ---------------------------------------------------------------------------
// What the surfaces read.

/** Every binding and what it is doing, as of the last pass. */
export function bindings() {
	return state.rows;
};

/** One binding's row, or null. */
export function binding(id) {
	for (let row in state.rows) {
		if (row.id == id)
			return row;
	}

	return null;
};

/** The pass itself: whether it is running, what it found, and what it cost. */
export function summary() {
	let counts = {};
	for (let row in state.rows)
		counts[row.state] = intOr(counts[row.state], 0) + 1;

	return {
		ready: state.ready,
		reason: state.reason,
		bindings: length(state.rows),
		bound: intOr(counts.bound, 0),
		held: intOr(counts.held, 0),
		fallback: intOr(counts.fallback, 0),
		stranded: intOr(counts.stranded, 0),
		shadowed: intOr(counts.shadowed, 0),
		waiting: intOr(counts.waiting, 0),
		disabled: intOr(counts.disabled, 0),
		refused: intOr(counts.refused, 0),
		holdTable: (state.hold.table === null) ? 0 : state.hold.table,
		holdReason: state.hold.reason,
		holdShared: (state.hold.shared === true),
		passes: state.passes,
		written: state.written,
		removed: state.removed,
		unverified: state.unverified,
		lastUnverified: state.lastUnverified,
		events: state.events,
		lastPassAt: state.lastPassAt,
		lastPassMs: state.lastPassMs
	};
};

/**
 * Take every one-to-one binding off the router.
 *
 * What `bmwan flush` reaches, and through it what `prerm` reaches. Both halves
 * of a binding go: the rules, and the firewall forwardings named after them.
 * `option ip4table` stays, for the reason `withdraw` gives.
 *
 * The band is read from the configuration rather than from the last pass, so
 * this works on a daemon that has never completed one - which is exactly the
 * state a router is in while a package is being removed from it.
 *
 * The hold table's `unreachable default` is only taken away when this file put
 * it in a table of its own. When it is an instance's catch-all table, that
 * route is the instance's and removing it would take every unassigned client on
 * that LAN out onto the router's own WAN - which is the one thing the instance
 * half exists to prevent.
 */
export function flush() {
	let present = rtnl.rules();
	if (present === null)
		return { ok: false, reason: 'the router\'s ip rules could not be read, so nothing was removed' };

	let snap = cfg.snapshot();
	let band = cfg.directBand(snap);
	let stamped = {};

	for (let one in cfg.directConfigured(snap)) {
		if (one.pref >= 1)
			stamped[sprintf('%d', one.pref)] = true;
	}

	let removed = rules.directFlush(present, band.base, band.top, stamped);
	let swept = sweepCtl.sweep({});

	if (state.hold.table !== null && state.hold.shared !== true)
		rules.removeHold(state.hold.table);

	reset();

	notice(sprintf('removed %d one-to-one binding rule(s) and %d firewall forwarding(s)', removed, swept));
	return { ok: true, removed: removed, swept: swept };
};
