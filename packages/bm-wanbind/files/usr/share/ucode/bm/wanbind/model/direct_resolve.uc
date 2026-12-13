// The five questions one binding is asked on a pass, with nothing attached.
//
// `direct.uc` has held these since 2.4.0 and could not be asked them: every one
// of them sat behind a file that opens a UCI cursor at load and reads netlink,
// dnsmasq and netifd before it will answer anything. So the sentence a person
// reads in syslog when a binding is parked, the table a held rule points at, and
// the two minutes a sleeping laptop keeps its rule for were all reachable only
// through a fake router - and the probe that drove them was asserting on what
// came out of the far end rather than on the decision itself.
//
// Here they are arithmetic over plain objects. `resolveAddress` is handed a
// lease table and a clock reading; `readWan` is handed one normalised interface
// and a verdict; `transitionEvents` is handed the entry before and the entry
// after. Nothing in this file reads a router, and `bm.wanbind.direct` keeps
// every name its callers say by importing it.
//
// `directOwned` arrives here two tasks early. The design lists it with the
// group-diff planners `rules.uc` gives up at T58, and it is the one line of
// that group `plan()` cannot do without: the band-and-stamped filter is how a
// pass decides which of the router's rules are its own to remove. A private
// copy here would be the second implementation this refactor exists to delete,
// so `bm.wanbind.rules` re-exports this one instead (D302) and T58 finds it
// already lifted.

import * as bands from 'bm.model.bands';

import { validIp } from 'bm.lib.ipv4';

import { clauses } from 'bm.wanbind.model.layout_lan';
import * as wanState from 'bm.wanbind.model.wans';

/**
 * The kernel's main table, written as its number and never as the word `main`.
 *
 * `lookup main` resolves through /etc/iproute2/rt_tables, which is a file the
 * administrator owns and which a build carrying ip-tiny may not have at all.
 * 254 is the kernel's own constant and needs nothing on disk to mean what it
 * means - and over netlink, which is how every rule here is written and read
 * back, it is the only spelling there is.
 */
const MAIN_TABLE = bands.TABLE_MAIN;

function text(value) {
	return type(value) == 'string' ? trim(value) : '';
}

function intOr(value, fallback) {
	return type(value) == 'int' ? value : fallback;
}

function objectOr(value) {
	return type(value) == 'object' ? value : {};
}

/**
 * The address this binding is written for on this pass, and how long it has
 * been missing.
 *
 * An IP target is its own answer. A MAC target reads the leases, and when the
 * device is not on the network it keeps the last address it was seen at for the
 * release grace before the rule comes off.
 *
 * A lease file that could not be read is not an empty LAN, and this is where
 * that distinction has teeth: reading `null` as "the device is gone" would
 * start the grace running on every MAC binding on the router because dnsmasq
 * was restarting, and two minutes later take all of them off their WANs at
 * once. So a missing file freezes each binding exactly where it was - same
 * address, same clock - and the next pass with a readable file decides.
 */
export function resolveAddress(one, current, before, now, grace) {
	if (one.targetKind == 'ip')
		return { ip: one.target.ip, missingSince: 0 };

	if (current === null) {
		return {
			ip: before ? text(before.ip) : '',
			missingSince: before ? intOr(before.missingSince, 0) : 0
		};
	}

	let lease = current[one.target.mac];
	if (lease && validIp(lease.ip))
		return { ip: lease.ip, missingSince: 0 };

	let remembered = before ? text(before.ip) : '';
	if (!length(remembered))
		return { ip: '', missingSince: 0 };

	let missingSince = before ? intOr(before.missingSince, 0) : 0;
	if (missingSince == 0)
		missingSince = now;

	if (now - missingSince < grace)
		return { ip: remembered, missingSince: missingSince };

	return { ip: '', missingSince: 0 };
};

/**
 * Whether this binding's WAN can carry an address right now, and why not.
 *
 * Four ways of being unusable, asked in the order that puts the most surprising
 * one first. A WAN that is really one of the router's own LANs is the
 * interesting one: netifd reports it up, with an address and every appearance
 * of health, and a rule pointing into it would send the address back into the
 * network it is already on while every row read `bound`. The classifier is
 * asked because it is the only thing here that can tell the difference - and
 * only a *decisive* answer blocks. `unclear` means the router could not be read
 * either way, and refusing on that would break bindings on routers this file
 * has no argument with.
 *
 * The table comes from netifd rather than from the binding's stamped `table`,
 * which is the one place this half deliberately disagrees with what the section
 * says. `ip4table` in the dump is the table netifd is putting this interface's
 * routes into *now*; the number in UCI is what it will use after the next
 * reload, and a rule pointing at that one sends the address into an empty table
 * - which does not fail, it falls through to main, so the binding is silently
 * on the default connection while claiming to be bound. The stamped number is
 * still what `prepare()` writes and what the mismatch is reported against.
 */
export function readWan(one, iface, verdict, warnUptime) {
	if (!iface) {
		return {
			usable: false,
			table: 0,
			reason: sprintf('%s is not an interface netifd knows about, so there is nothing here for %s to leave by. This wants the name of a section in /etc/config/network',
				one.wan, one.label)
		};
	}

	if (verdict && verdict.role == 'lan') {
		return {
			usable: false,
			table: 0,
			reason: sprintf('%s is one of this router\'s own LANs, because %s. An address bound to it would be sent into the network it is already on rather than out of the router',
				one.wan, clauses(verdict.lanEvidence))
		};
	}

	let table = intOr(iface.table, 0);

	if (table < 1) {
		return {
			usable: false,
			table: 0,
			reason: sprintf('%s puts its routes in the router\'s main table rather than one of its own, so a rule pointing at table %d would find nothing there and %s would leave over the default connection anyway. Set option ip4table on %s in /etc/config/network',
				one.wan, one.table, one.label, one.wan)
		};
	}

	if (!wanState.usable(iface, warnUptime)) {
		return {
			usable: false,
			table: table,
			reason: sprintf('%s is %s', one.wan, wanState.state(iface, warnUptime))
		};
	}

	return { usable: true, table: table, reason: '' };
};

/**
 * The rule a state asks for, or null for the states that hold none.
 *
 * `fallback` writes a rule rather than nothing at all, and that is the whole of
 * the difference between it and a bug. "No rule falls through to main" is only
 * true on a router where nothing else matches the address, and a binding
 * instance's catch-all does - it sends it to the unreachable table, which the
 * instance never lifts it back out of, because a bound address has no lease
 * that instance would hand a WAN to. The option that promises the device stays
 * online was a total outage. A rule at the stamped priority pointing at main
 * reaches the default connection from underneath that catch-all, and is equally
 * correct on a router carrying no instance at all.
 *
 * `stranded` has no table of its own on purpose. The device is on a LAN this
 * binding has no forwarding from, so the honest answer is the one its owner
 * already chose for a WAN it cannot use: park it, or hand it to the default
 * connection. What it must never become is the absence of a rule.
 *
 * `shadowed` is the one down state that genuinely writes nothing, and it is the
 * opposite case: another binding already holds this address at a lower
 * priority, so a rule here would either be beaten by that one or - at a lower
 * number still - quietly steal the address from the binding created for it.
 *
 * A hold on a router with no table to park in returns null too, and the caller
 * freezes that priority rather than reading the null as "no rule wanted".
 * Deleting the rule that is there would be fallback wearing the name of hold,
 * which is the exact substitution this feature exists to deny.
 */
export function desiredRuleFor(one, state, ip, wanTable, holdTable) {
	if (!length(ip))
		return null;

	if (state == 'bound')
		return { id: one.id, pref: one.pref, ip: ip, table: wanTable, mode: 'wan' };

	if (state == 'held' || (state == 'stranded' && one.whenDown == 'hold')) {
		if (holdTable === null)
			return null;

		return { id: one.id, pref: one.pref, ip: ip, table: holdTable, mode: 'hold' };
	}

	if (state == 'fallback' || (state == 'stranded' && one.whenDown == 'fallback'))
		return { id: one.id, pref: one.pref, ip: ip, table: MAIN_TABLE, mode: 'fallback' };

	return null;
};

/**
 * What changed, in sentences somebody can read in syslog.
 *
 * Nothing is said the first time a binding is seen. A daemon that has just
 * started would otherwise announce every binding on the router as though it had
 * just done it - and a restart happens whenever /etc/config/bm_wanbind is
 * edited, so the transitions worth reading would be buried under the ones that
 * are only the daemon waking up.
 */
export function transitionEvents(one, before, entry, holdTable, now) {
	if (!before)
		return [];

	if (before.state == entry.state) {
		if (entry.state != 'bound' || !length(entry.ip) || before.ip == entry.ip)
			return [];

		return [ {
			t: now,
			kind: 'moved',
			text: sprintf('%s followed %s from %s to %s', one.name, one.label, before.ip, entry.ip)
		} ];
	}

	let parked = (holdTable === null)
		? 'has no table on this router to be parked in, so its rule was left exactly as it was'
		: sprintf('is parked on table %d and has no way out', holdTable);

	if (entry.state == 'bound') {
		return [ {
			t: now,
			kind: 'bound',
			text: sprintf('%s is bound: %s leaves through %s', one.name, entry.ip, one.wan)
		} ];
	}

	if (entry.state == 'held') {
		return [ {
			t: now,
			kind: 'held',
			text: sprintf('%s is held: %s, so %s %s', one.name, entry.reason, entry.ip, parked)
		} ];
	}

	if (entry.state == 'fallback') {
		return [ {
			t: now,
			kind: 'fallback',
			text: sprintf('%s fell back: %s, so %s is re-pointed at the main table and leaves through the router\'s default connection',
				one.name, entry.reason, entry.ip)
		} ];
	}

	if (entry.state == 'stranded') {
		return [ {
			t: now,
			kind: 'stranded',
			text: sprintf('%s has moved off %s: %s answers to %s now, and this binding has no firewall path from the LAN that address is on, so it %s until it comes back',
				one.name, one.lan, one.label, entry.ip,
				(one.whenDown == 'hold') ? parked : 'is on the router\'s default connection')
		} ];
	}

	if (entry.state == 'shadowed') {
		return [ {
			t: now,
			kind: 'shadowed',
			text: sprintf('%s is not in force: %s is already bound by %s, which holds it at a lower rule priority, so this binding writes no rule of its own',
				one.name, entry.ip, length(entry.shadowedBy) ? entry.shadowedBy : 'another one-to-one binding')
		} ];
	}

	if (entry.state == 'waiting') {
		return [ {
			t: now,
			kind: 'released',
			text: sprintf('%s has no lease for %s any more; its rule was removed', one.name, one.label)
		} ];
	}

	if (entry.state == 'refused') {
		return [ {
			t: now,
			kind: 'refused',
			text: sprintf('%s was refused and its rule removed: %s', one.name, entry.reason)
		} ];
	}

	return [ {
		t: now,
		kind: 'disabled',
		text: sprintf('%s was switched off; its rule was removed', one.name)
	} ];
};

/**
 * Where the firewall forwarding for this binding stands.
 *
 * A forwarding is a pair of zones and not a binding: it says "traffic from
 * here may go to there", which is true for every binding whose LAN and WAN sit
 * in that pair. So what is asked here is whether the pair is covered, not
 * whether a section named after this binding exists.
 *
 * `written` is the pair being in the file with fw4 not reloaded since. The
 * section is there and the traffic is not being forwarded yet, which is a state
 * a row has to be able to say out loud - it is what a router looks like between
 * a failed reload and the pass that retries it.
 */
export function forwardingState(lan, lanZone, wanZone, present, owed) {
	if (!length(lan))
		return 'no-lan';

	if (!length(lanZone) || !length(wanZone))
		return 'no-zone';

	// Both ends in one zone. fw4 has no forwarding from a zone to itself, and
	// whether traffic crosses inside one is that zone's own `option forward` -
	// so there is nothing to write and nothing missing. Reported as its own
	// word rather than as `ok`, because "the path is there" and "no path was
	// ever needed" are different answers to give somebody.
	if (lanZone == wanZone)
		return 'same-zone';

	let pairs = objectOr(objectOr(present).pairs);
	let key = lanZone + '|' + wanZone;

	if (!exists(pairs, key))
		return 'missing';

	return (owed === true) ? 'written' : 'ok';
};

/** One rule's identity as a sortable string: `<pref>|<cidr>|<table>`. Used by
 * `bm.wanbind.model.direct_plan` to compare an "actual" rule against a
 * "wanted" one by value - two calls with the same three arguments, in either
 * order, always answer the same string, which is what lets a caller `sort()`
 * and `join()` a list of keys to test two groups for an exact match. Never
 * refuses: any value is coerced into the `%s`/`%d` slots `sprintf` gives it. */
export function ruleKey(pref, cidr, table) {
	return sprintf('%d|%s|%d', pref, cidr, table);
};

/** `entries` (rule-shaped objects, each carrying a `pref`) bucketed by that
 * `pref`, stringified, into `{ "<pref>": [entries...] }`. Order within a
 * bucket is the order entries arrived in; a `pref` nothing carries is simply
 * absent from the result rather than present with an empty array. Used by
 * `bm.wanbind.model.direct_plan` to diff a whole priority group at once,
 * because `ip rule add` stacks rather than replaces, so a group that differs
 * at all has to be emptied and rewritten together. An empty or non-array
 * `entries` answers `{}`. */
export function groupByPref(entries) {
	let out = {};

	for (let one in entries) {
		let key = sprintf('%d', one.pref);
		if (!(key in out))
			out[key] = [];

		push(out[key], one);
	}

	return out;
};

/**
 * The rules on this router that belong to the one-to-one half.
 *
 * The band today's settings define, plus every priority a section is stamped
 * with. A rule outside both belongs to the instance half, to another tool or to
 * nobody, and a pass never deletes what it did not put there.
 *
 * `wanbind/rules.uc`'s body verbatim, and `bm.wanbind.ctl.rules:620` re-exports it so
 * there is one. Lifted at T56 rather than at T58 because `plan()` is pure and
 * `bm.wanbind.rules` is not a model (D302).
 */
export function directOwned(rules, base, top, stamped) {
	let out = [];
	let claimed = type(stamped) == 'object' ? stamped : {};

	for (let one in rules) {
		if ((one.pref >= base && one.pref <= top) || claimed[sprintf('%d', one.pref)] === true)
			push(out, one);
	}

	return out;
};
