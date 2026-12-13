// What a priority group should hold, and what has to move to get it there.
//
// Two bands on this router are written as a GROUP rather than as a rule: the
// fail-closed catch-all an instance fences its LAN with, and the LAN-local
// escapes that let a bound machine still reach the network it is on. Both are
// several rules at several priorities that only mean anything together, and
// both are compared as a set against what the kernel holds and rewritten only
// when the two differ.
//
// THAT COMPARISON IS THE WHOLE FILE, and the reason it is worth a file: a pass
// that wrote its rules again every thirty seconds would be a window, thirty
// times an hour, in which the LAN is not fenced at all - and a comparison that
// cared about ORDER would open that window on a settled router, because several
// blocks come back from a dump in whatever order the kernel walks them.
//
// So the group is compared as a sorted set of keys. All three fields are in the
// key. A rule at the right priority pointing at the wrong table is worse than no
// rule - it sends a whole LAN somewhere nobody chose - so it is replaced rather
// than accepted.
//
// ------------------------------------------------------------- away and back
//
// Neither plan edits a rule in place, and neither can: a rule's priority is its
// identity to the kernel, so a LAN that moved one place up the list is a
// different rule at both numbers. `remove` is therefore the whole band, not the
// difference, and `add` is the whole band too. The caller applies them in that
// order.
//
// -------------------------------------------------------- the sentences here
//
// Every line this decision would log is built here and handed back with the
// plan, for the reason `bm.wanbind.model.monitor_reasons` gives: the sentence
// is part of the decision, and a controller that writes its own prose is a
// second place the reasoning lives.
//
// ------------------------------------------------------------- one more thing
//
// `rangeCidrs` comes from `bm.lib.ipv4` rather than from `bm/wanbind/wans.uc`,
// which is where `catchAllCidrs` read it until today, and the two are not the
// same function: `wans.uc:219` matches an octet as `[0-9]+` where `lib/ipv4.uc:27`
// matches `[0-9]{1,3}`, so a range written `0001.0.0.1` has blocks there and
// none here (`packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/wans.uc:265-270`
// wrote that difference down at T27). A model may not import a flat feature
// file, so the swap is forced - and it is unreachable: an instance whose range
// `bm.lib.ipv4.rangeCidrs` cannot express is already refused by the reader
// before anything asks for its blocks
// (`packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/model/config_instances.uc:156-159`),
// which is the same function. There is no teeth case for it, because there is
// no reachable state to plant one in.
//
// Pure: no netlink, no cursor, no clock. T58.

import * as bands from 'bm.model.bands';

import { rangeCidrs } from 'bm.lib.ipv4';
import { arrayOr, objectOr, text } from 'bm.lib.uci_values';

const MAIN_TABLE = bands.TABLE_MAIN;

/**
 * The blocks one instance fences, which is its whole LAN or exactly its range.
 *
 * A whole-LAN instance is one block and always was. A scoped one is the minimal
 * set of blocks covering exactly its range, and "exactly" is the load-bearing
 * word: the planner only ever seats a lease inside the range, so a whole-LAN
 * catch-all under a scoped instance would fail-close every other device on that
 * LAN - blocked by an instance that is never going to give it a WAN, which is
 * a device taken off the network by the option chosen to leave it alone.
 *
 * An empty list means the range cannot be expressed, and the caller refuses the
 * instance rather than writing part of it.
 */
export function catchAllCidrs(instance, lanCidr) {
	let one = objectOr(instance);

	if (!length(text(one.rangeFrom)) || !length(text(one.rangeTo)))
		return length(text(lanCidr)) ? [ text(lanCidr) ] : [];

	return rangeCidrs(one.rangeFrom, one.rangeTo);
};

/** The rules at one priority, as a sorted key set, for comparing groups. */
export function groupKeys(rules, pref) {
	let keys = [];

	for (let one in arrayOr(rules)) {
		if (type(one) == 'object' && one.pref == pref)
			push(keys, sprintf('%s|%d', one.cidr, one.table));
	}

	return sort(keys);
};

/**
 * The catch-all group this instance should hold, against the one it does.
 *
 * `{ok, same, remove, add, reason, note}`. `same` is a settled router and the
 * caller writes nothing. `ok:false` is the one thing that cannot be planned at
 * all - an instance with no address blocks to fence - and it is reported rather
 * than skipped, because every surface reads a false here as the instance not
 * being safe to run, which it is not.
 *
 * `remove` carries the sentence for each rule being replaced, and each entry is
 * a SOURCE rule (`from <cidr> lookup <table>`), which is what the catch-all is.
 */
export function catchAllPlan(instance, cidrs, rules) {
	let one = objectOr(instance);
	let blocks = (type(cidrs) == 'array') ? cidrs : [ cidrs ];
	let out = { ok: true, same: false, remove: [], add: [], reason: '', note: '' };

	if (!length(blocks)) {
		out.ok = false;
		out.reason = sprintf('instance %s: there are no address blocks to fence, so no catch-all was installed',
			text(one.id));

		return out;
	}

	let wanted = [];

	for (let cidr in blocks)
		push(wanted, sprintf('%s|%d', cidr, one.catchAllTable));

	// `sort()` with one argument, which compares two numbers numerically and
	// everything else by `strcmp` (`ucode-src/lib.c:1413-1437`). Both sides are
	// built the same way and compared as text, so what is tested is set
	// equality and not the order the kernel walked its table in.
	if (join(chr(10), sort(wanted)) == join(chr(10), groupKeys(rules, one.catchAllPref))) {
		out.same = true;

		return out;
	}

	for (let held in arrayOr(rules)) {
		if (type(held) != 'object' || held.pref != one.catchAllPref)
			continue;

		push(out.remove, {
			pref: held.pref,
			cidr: held.cidr,
			table: held.table,
			note: sprintf('instance %s: replacing the rule at priority %d (was %s -> table %d)',
				text(one.id), held.pref, held.cidr, held.table)
		});
	}

	for (let cidr in blocks) {
		push(out.add, {
			pref: one.catchAllPref,
			cidr: cidr,
			table: one.catchAllTable,
			reason: sprintf('instance %s: cannot install the catch-all rule for %s', text(one.id), cidr)
		});
	}

	out.note = sprintf('instance %s: catch-all installed - %s falls through to table %d',
		text(one.id), join(', ', blocks), one.catchAllTable);

	return out;
};

/**
 * Every LAN on this router that a bound address must still be able to reach.
 *
 * Sorted and de-duplicated so that the priority a given LAN's rule sits at does
 * not move when netifd happens to answer in a different order, which would make
 * every pass rewrite every escape.
 */
export function localEscapeCidrs(view) {
	let verdicts = objectOr(objectOr(view).byName);
	let seen = {};
	let out = [];

	for (let name in keys(verdicts)) {
		let one = verdicts[name];

		if (type(one) != 'object' || one.role != 'lan')
			continue;

		let cidr = (type(one.cidr) == 'string') ? one.cidr : '';

		if (!length(cidr) || seen[cidr] === true)
			continue;

		seen[cidr] = true;
		push(out, cidr);
	}

	return sort(out);
};

/**
 * One rule per LAN, `to <that LAN> lookup main`, numbered from `base`.
 *
 * `{wanted, remove, same, overflow, blocks}`. An empty `cidrs` is not a no-op -
 * it is `lan_local 0`, or a router whose LANs have no addresses, and it means
 * the band must be EMPTY, which is a plan with an empty `wanted` and a `remove`
 * holding everything in the band.
 *
 * `overflow` is the LAN that did not fit, with the sentence saying so. There
 * are more LANs than priorities in the band, and everything from that one on
 * has no escape rule - which is a bound address that cannot reach its own
 * network, so it is said out loud rather than counted.
 *
 * `wanted` is in KEY ORDER and not in `cidrs` order, which is the order the
 * rules have been written in since the band existed: `sort()` sorts in place
 * (`ucode-src/lib.c:1413-1437`), so the comparison below used to reorder the
 * very list the write loop then walked. Preserved deliberately - the set is the
 * same either way, and a reordering that arrived as a side effect of a
 * refactor is a diff nobody can read.
 *
 * Every entry is a DESTINATION rule (`to <cidr> lookup main`), which is what an
 * escape is, and is why they carry `dst` where the catch-all's carry `cidr`.
 */
export function localEscapePlan(base, top, cidrs, present) {
	let blocks = (type(cidrs) == 'array') ? cidrs : [];
	let held = (type(present) == 'array') ? present : [];
	let out = { wanted: [], remove: [], same: false, overflow: null, blocks: blocks };

	let byKey = {};
	let order = [];
	let n = 0;

	for (let cidr in blocks) {
		if (base + n > top) {
			out.overflow = {
				cidr: cidr,
				base: base,
				top: top,
				count: top - base + 1,
				reason: sprintf('there are more LANs than the %d priorities from %d, so %s and anything after it has no escape rule and a bound address on it cannot reach its own network',
					top - base + 1, base, cidr)
			};

			break;
		}

		let mark = sprintf('%d|%s|%d', base + n, cidr, MAIN_TABLE);

		push(order, mark);
		byKey[mark] = { pref: base + n, dst: cidr, table: MAIN_TABLE };
		n++;
	}

	let have = [];

	for (let one in held) {
		if (type(one) != 'object' || one.pref < base || one.pref > top)
			continue;

		push(out.remove, { pref: one.pref, dst: one.dst, table: one.table });
		push(have, sprintf('%d|%s|%d', one.pref, one.dst, one.table));
	}

	sort(order);

	for (let mark in order)
		push(out.wanted, byKey[mark]);

	out.same = (join(chr(10), order) == join(chr(10), sort(have)));

	return out;
};
