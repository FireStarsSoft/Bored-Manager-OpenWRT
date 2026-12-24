// Everything a rule is no use without, for a batch of one-to-one bindings.
//
// A binding on the wire is three things, and only one of them is an ip rule:
//
//   option ip4table   on the WAN's network section, so that WAN's routes land
//                     in a table of its own rather than in main
//   a forwarding      from the zone of the LAN the addresses are on to the
//                     WAN's zone, so fw4 lets the traffic through
//   an ip rule        which is `ctl/rules.uc`'s, written on every pass
//
// The first two are this file's and `ctl/prepare_instance.uc`'s. They are UCI
// writes followed by a reload rather than netlink messages, they happen once
// rather than per pass, and both of them are shared by the two halves of this
// package - a one-to-one binding needs a forwarding from the LAN its address
// sits on, and an instance needs one from its LAN to every WAN in its pool. Two
// copies of that would be two chances to write a router two different ways from
// one configuration.
//
// Nothing here overwrites a value somebody else chose. `option ip4table` is
// written only when the WAN section has none - and only by `ctl/tables.uc`,
// which is the one allocator - because a different number there is an
// administrator's decision about their own router.
//
// Nothing here is ever taken back either, in one specific case worth stating:
// `option ip4table` stays when a binding is deleted. It is a statement about
// the WAN rather than about the binding - other bindings and every instance
// pool may be resting on it - and an interface losing its own routing table is
// a router-wide event that no single deletion should cause.
//
// The reloads are deferred by every caller that is preparing more than one
// thing, so a router coming up with five bindings and two instances reloads
// fw4 once rather than seven times.
//
// FW4'S VERDICT NOW COMES FROM FW4'S OWN PARSERS [D312, T59]
//
// Whether a `config forwarding` is rendered into the IPv4 ruleset used to be
// decided by a reader in this file that looked at two options - `enabled` and
// `family` - and never at the zones. It agreed with fw4 about the sections it
// looked at and was wrong about a third road: a forwarding naming a zone that
// does not exist, is disabled, or is invalid is DROPPED by fw4
// (`parse_zone_ref` answering nothing, `firewall4-src/root/usr/share/ucode/fw4.uc:1074-1083`), and read as cover it
// produced the exact failure this release exists to remove - the binding writes
// no `bmz_N` of its own, its row reads bound, `forwarding: ok`, verified, and
// fw4 lets no packet through.
//
// The four gates are transcribed exactly once in the tree, in
// `bm/api/firewall_forwardings.uc`, against `firewall4-src/root/usr/share/ucode/fw4.uc:2236-2291`. This file reads
// them there, hands the rows to `model/forwardings.covered`, and the model
// decides what is whose. It costs one more look at /etc/config/firewall than
// the weaker reader did - the zone records are what the verdict is made of -
// and the cost is a constant per pass rather than anything per binding.

import { debug } from 'bm.lib.log';
import { arrayOr, objectOr } from 'bm.lib.uci_values';
import { isRefusal } from 'bm.lib.errors';

import * as uciApi from 'bm.api.uci';
import * as firewall from 'bm.api.firewall';
import * as ff from 'bm.api.firewall_forwardings';
import { service as procdService } from 'bm.api.procd';

import * as fwd from 'bm.wanbind.model.forwardings';
import * as tableCtl from 'bm.wanbind.ctl.tables';

// /etc/config/bm_pppoe's table windows, read once per batch.
import * as pools from 'bm.wanbind.ctl.pools';

/**
 * How many UCI writes one preparation pass may make.
 *
 * A router coming up cold with five hundred bindings on WANs that have no
 * routing tables has five hundred `option ip4table` lines to write. Doing them
 * all in one pass is one commit either way, but it is also a single callback
 * holding the daemon while it builds a forty-kilobyte write - and if anything
 * about it fails, five hundred bindings are unprepared rather than sixty-four.
 * The rest are done by the next pass, and the pass after that; a cold start
 * settles in a handful of passes instead of one, and nothing is left in a state
 * a later pass cannot pick up.
 */
const PREPARE_BUDGET = 64;

// The runner, which is the one thing in these four controllers that is neither
// a ubus call nor a UCI write: `/etc/init.d/firewall reload`.
//
// An attached runner still wins when there is one: `bmwan`'s offline road and
// every probe in this package hand one in through `attachSystem` and assert
// the argv it collected, which is still how this file is driven without a
// command running on the machine checking it. The daemon injects none as of
// T66 - `bm.wanbind.runtime.daemon` never calls `attachSystem` - so with no
// runner attached `reloadFirewall`/`restartDnsmasq` fall back to
// `api/procd.service('firewall', 'reload')` / `service('dnsmasq', 'restart')`,
// the door §4.13 built for exactly this call.
//
// The variable is not called `system`. `check-layering.mjs` refuses that name
// outside `api/` as a call, an alias OR a value, because `let sh = system` and
// `{ run: system }` both reach the real shell - and a file that injects its own
// runner would otherwise need an allowlist row for a name it never calls.
let runner = null;

/**
 * Hand in the one thing here that is not a ubus call or a UCI write.
 *
 * Injected rather than called directly so that every probe can drive this file
 * without a single command running on the machine checking it - and so that the
 * daemon has one attach point rather than one per module. That is not a
 * hypothetical tidiness: the runner was written, documented and never handed
 * in once already, and every forwarding the daemon wrote was committed to
 * /etc/config/firewall and never put in force, while the row read the file back
 * and reported it `ok`. A bound address was selected into its WAN's table by
 * the rule and then dropped by fw4, with nothing on any surface saying so.
 */
export function attachSystem(run) {
	runner = run;
};

/** `/etc/init.d/firewall reload`, or false. Exported because `prepare_instance`
 * and `sweep` owe the same reload and there is one runner. Falls back to
 * `api/procd.service` when nothing was attached through `attachSystem`. */
export function reloadFirewall() {
	if (type(runner) == 'function') {
		let status = runner('/etc/init.d/firewall reload', 30000);
		return (status === 0);
	}

	return procdService('firewall', 'reload').ok === true;
};

/** `/etc/init.d/dnsmasq restart`, or false. Falls back to `api/procd.service`
 * when nothing was attached through `attachSystem`. */
export function restartDnsmasq() {
	if (type(runner) == 'function') {
		let status = runner('/etc/init.d/dnsmasq restart', 30000);
		return (status === 0);
	}

	return procdService('dnsmasq', 'restart').ok === true;
};

/** The cursor a batch writes through, or null. One for the whole batch: written
 * per binding, a router coming up with five hundred of them opened five hundred
 * of these. */
export function openConfig() {
	let cur = uciApi.open();

	if (cur === null || isRefusal(cur)) {
		debug('cannot open /etc/config');
		return null;
	}

	return cur;
};

/**
 * Every `config forwarding` on the router, in file order, with fw4's own
 * verdict on each.
 *
 * `{read, rows}`. `read:false` is /etc/config/firewall not loading or the zone
 * list not being readable, and it is NOT the same answer as a router with no
 * forwardings: read as "nothing is there", an unreadable file makes every pair
 * look uncovered, and the next thing this package does is write a second
 * section over one that already exists (§4's second convention).
 *
 * `zones` is handed in by a caller that has already read them - `sweep` asks
 * two questions off one read - and read here when it has not.
 */
export function sections(zones) {
	let list = (type(zones) == 'array') ? zones : firewall.zones();

	if (type(list) != 'array')
		return { read: false, rows: [] };

	let seen = ff.forwardings(list, fwd.classify);

	if (type(seen) != 'object' || type(seen.rows) != 'array')
		return { read: false, rows: [] };

	return { read: true, rows: seen.rows };
};

/**
 * The forwardings this package has written, read as cover, by pair of zones.
 *
 * Read on every pass rather than remembered, for the reason everything else
 * here is read every pass: somebody deleting the section from LuCI or by hand
 * has to be something the next pass notices and puts back, and a cache would
 * make it something nothing ever notices at all.
 *
 * `rows` is `sections().rows` for a caller that already has them. The `read`
 * flag travels with the answer so a caller can refuse rather than write; every
 * other key is `model/forwardings.covered`'s and is exactly what it always was,
 * so a caller that ignores `read` behaves as it did before T59.
 */
export function forwardings(rows) {
	let source = (type(rows) == 'array') ? { read: true, rows: rows } : sections();
	let out = fwd.covered(source.rows);

	out.read = source.read;

	return out;
};

/** Perform whichever reloads a deferred preparation is still owed.
 *
 * `ctx` carries what the network half needs to finish: `stamped`, the WANs this
 * batch gave a table to, and `facts`, the list their status read-back is folded
 * into. Absent, the reload still happens and nothing is read back - which is
 * every caller that wrote no table, and is what a settled router does. */
export function applyReloads(out, bus, ctx) {
	let opt = objectOr(ctx);

	if (out.network) {
		out.network = false;

		let applied = tableCtl.applyTableWrites(
			arrayOr(out.stamped ? out.stamped : opt.stamped),
			{ bus: bus, facts: opt.facts });

		if (!applied.ok) {
			out.ok = false;
			out.reason = applied.reason;
		}
	}

	if (out.firewall) {
		out.firewall = false;

		if (!reloadFirewall()) {
			out.ok = false;
			out.reason = 'the firewall forwarding was written and fw4 was not reloaded, so it is not in force yet';
		}
	}

	return out;
};

/** A `prepareMany`/`applyReloads`-shaped refusal: same keys, `ok:false`,
 * nothing changed. What `ctl/prepare_instance.uc` returns for the two ways
 * opening the config can fail before any write is attempted, so a caller
 * checking `.ok` never has to tell the two functions apart. */
export function refusePrepare(reason, changed) {
	return { ok: false, changed: changed, network: false, firewall: false, stamped: [], reason: reason };
};

/**
 * Everything a batch of bindings needs written, in one cursor and one commit.
 *
 * The single-binding version below is this with one item in it, and that is not
 * a tidiness argument: written per binding, a router coming up with five
 * hundred of them opened five hundred cursors, wrote five hundred identical
 * firewall forwardings and committed /etc/config/firewall five hundred times -
 * five hundred writes to flash to say one thing fw4 needed telling once.
 *
 * Answers `{ ok, network, firewall, prepared, failed, writes, deferred,
 * stamped }`. `network` and `firewall` are the reloads owed, exactly as the
 * single version hands them back, so one caller can apply both once for the
 * whole batch; `stamped` is the WANs that were given a table, which is what the
 * network reload has to read back afterwards.
 */
export function prepareMany(items, view, ctx) {
	let options = objectOr(ctx);
	let taken = objectOr(options.taken);
	let list = arrayOr(items);

	// One read of the pools for the whole batch, like the one walk of the
	// firewall below. A caller that has one hands it in; a caller that has not
	// gets one read here rather than one per WAN, which on a router coming up
	// with five hundred bindings is five hundred cursors to answer one question
	// about a file that has not changed.
	let known = (type(options.tablePools) == 'array') ? options.tablePools : pools.read();

	let out = {
		ok: true,
		network: false,
		firewall: false,
		prepared: [],
		failed: [],
		writes: 0,
		deferred: 0,
		stamped: [],
		reason: ''
	};

	if (!length(list))
		return out;

	// One walk of /etc/config/firewall for the whole batch, and the pairs it
	// found are updated as this loop writes so that two bindings wanting the
	// same pair write it once.
	//
	// Read BEFORE the write cursor is opened, which is the order T59 put it in:
	// a batch that is going to be refused should not have opened a cursor to
	// write through, and the refusal below is the one that has to be reported -
	// "could not open /etc/config" would be true and would name the wrong half.
	let present = forwardings(options.rows);

	// A file that would not load is not a file with nothing in it. Writing on
	// this road hands out slot 0 again and puts a second `bmz_0` over the first.
	if (present.read !== true) {
		out.ok = false;
		out.reason = '/etc/config/firewall could not be read, so nothing was prepared - what is already there is unknown and a forwarding written blind would land on top of one that exists';
		return out;
	}

	let uci = openConfig();

	if (!uci) {
		out.ok = false;
		out.reason = 'cannot open /etc/config';
		return out;
	}

	let verdicts = objectOr(objectOr(view).byName);
	let wroteNetwork = false;
	let wroteFirewall = false;

	for (let one in list) {
		let unusable = fwd.usableRefusal(one);

		if (unusable) {
			push(out.failed, unusable);
			continue;
		}

		// The budget is spent, and the rest wait for the next pass. Reported
		// rather than silently dropped: a caller that thought it had prepared
		// five hundred bindings and had prepared sixty-four would be wrong
		// about the router in a way nothing else would ever say.
		if (out.writes >= PREPARE_BUDGET) {
			out.deferred = out.deferred + 1;
			continue;
		}

		let notWan = fwd.lanRoleRefusal(one, verdicts);

		if (notWan) {
			push(out.failed, notWan);
			continue;
		}

		// The band and the pool windows this batch was given, not the ones
		// compiled in. `direct.run` reads them off the settings and threads them
		// into this call for exactly one reason, and dropping them here put the
		// pass back on the shipped default while `bind` allocated from the
		// configured one - two allocators, two answers, one router.
		let table = tableCtl.allocateWanTable(one.wan, {
			uci: uci,
			stamped: one.table,
			taken: taken,
			whose: 'this binding',
			verdicts: verdicts,
			commit: false,
			tableBase: options.tableBase,
			tablePools: known,
			tableWindows: options.tableWindows
		});

		if (!table.ok) {
			push(out.failed, { id: one.id, reason: table.reason });
			continue;
		}

		if (table.wrote) {
			out.writes = out.writes + 1;
			push(out.stamped, one.wan);
			wroteNetwork = true;
		}

		// Both refusals below cost the routing table that was written a few
		// lines up, and that is today's order: a table stamped on a WAN is
		// useful to the next pass even when this binding never gets its
		// forwarding.
		let zones = fwd.zonePair(one, verdicts);

		if (!zones.ok) {
			push(out.failed, { id: one.id, reason: zones.reason });
			continue;
		}

		// Both ends in one zone, which fw4 has no forwarding for: whether traffic
		// crosses inside a zone is that zone's own `option forward`. Prepared
		// rather than failed - there is nothing to write and nothing wrong.
		if (zones.same) {
			push(out.prepared, one.id);
			continue;
		}

		// Already there - written by an earlier pass, by an earlier item in
		// this very batch, by one of the old per-binding sections, or by
		// somebody else entirely. A forwarding is a pair of zones rather than a
		// binding, so a pair another package already forwards is a pair this
		// one leaves alone.
		if (fwd.coverFor(present, zones.src, zones.dest)) {
			push(out.prepared, one.id);
			continue;
		}

		// The cover is updated as this loop writes, so two bindings wanting the
		// same pair write it once. `claim` takes the slot and hands back the
		// name; the three `set`s below are the only part of this that is not a
		// decision.
		let section = fwd.claim(present, zones.src, zones.dest);

		uci.set('firewall', section, 'forwarding');
		uci.set('firewall', section, 'src', zones.src);
		uci.set('firewall', section, 'dest', zones.dest);

		out.writes = out.writes + 1;
		wroteFirewall = true;

		push(out.prepared, one.id);
	}

	// One commit each, at the end, however many bindings were prepared.
	if (wroteNetwork) {
		if (uci.commit('network'))
			out.network = true;
		else {
			out.ok = false;
			out.reason = 'the routing tables could not be written to /etc/config/network';
		}
	}

	if (wroteFirewall) {
		if (uci.commit('firewall'))
			out.firewall = true;
		else {
			out.ok = false;
			out.reason = 'the firewall forwarding could not be written to /etc/config/firewall';
		}
	}

	return out;
};

/**
 * Give one binding the two things on the router a rule is no use without.
 *
 * Called by the pass when it finds either missing, and by the ubus `bind` path
 * so that a binding created from the app or from LuCI works before the next
 * tick rather than after it. Both callers reach the same code, because a create
 * that prepared the router differently from a reconcile would be two routers
 * wearing one configuration.
 *
 * `ctx.defer` returns the reloads as flags for a caller that is preparing
 * several things at once. Without it they happen here.
 */
export function prepare(one, view, ctx) {
	let options = objectOr(ctx);
	let many = prepareMany([ one ], view, options);

	let out = {
		ok: many.ok && !length(many.failed),
		changed: [],
		network: many.network,
		firewall: many.firewall,
		stamped: many.stamped,
		reason: length(many.failed) ? many.failed[0].reason : many.reason
	};

	if (options.defer === true)
		return out;

	return applyReloads(out, options.bus, options);
};
