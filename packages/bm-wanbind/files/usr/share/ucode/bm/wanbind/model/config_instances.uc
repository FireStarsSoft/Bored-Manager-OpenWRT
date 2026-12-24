// `config instance` sections: one whole LAN sharing a pool of WANs.
//
// An instance whose numbers do not make sense is dropped and logged. It is not
// corrected: the priority range and the catch-all table are what the rules
// already on the router were written against, so quietly choosing different
// ones would make the next pass fail to recognise its own work and write a
// second copy of every rule.
//
// EVERY REFUSAL IS A SENTENCE, and that is the whole shape of this file.
// "instance home: rule_pref_base 30000 is not below catch_all_pref 30000" is
// something somebody can act on; "invalid configuration" is not. The sentence
// reaches syslog, `bmwan status`, `bmwan check` and the app, and it is the same
// sentence in all four because there is one copy of it.
//
// AND A REFUSED INSTANCE IS STILL IN THE LIST. Every surface that shows
// somebody their configuration reads `readInstances` rather than the usable
// subset, because an instance that has simply disappeared from every list is
// the hardest kind of mistake to find: nothing is broken, nothing is red, and
// the row that should be there is not.
//
// WHAT CHANGED AT T53, AND WHAT DID NOT. Until T53 this was `readInstances(uci)`
// with `scopeBounds` and `refuse` in `bm/wanbind/config.uc`, walking a live
// cursor with `uci.foreach`. It now takes the SNAPSHOT `bm.api.uci.snapshot`
// produces and walks `snap.sections`, which `api/uci` has already sorted into
// file order (`api/uci_cursor.byIndex`) - the same order `foreach` handed over,
// which is what keeps "first in file order keeps what it claimed" true. No
// bound, no number and no sentence moved.
//
// Layer: model, feature wanbind (ceiling 500 code lines,
// `packages/docs/layers.md#table:layers`). Pure: no api import, no C module,
// no clock, no log.

import { flag, number, text } from 'bm.lib.uci_values';
import { ipToInt, rangeCidrs } from 'bm.lib.ipv4';

// T32: the band numbers are READ from `bm.model.bands` rather than spelled
// here. Same values, same behaviour - what changed is that there is one place
// they are written.
import * as bands from 'bm.model.bands';

// The room every instance needs between its client rules and its catch-all,
// which is also the largest number of clients it can seat. A range narrower
// than this is a configuration that would run out during an ordinary evening.
const MIN_PREF_SPAN = bands.MIN_PREF_SPAN;

// How many clients one WAN may be asked to carry. Not a kernel limit - the
// kernel does not care - but a number above this in a config file is a typo
// rather than an intention, and an instance that seated four thousand devices
// on one line because somebody meant 8 is worth refusing.
const MAX_CLIENTS_PER_WAN = 4096;

// Linux reserves 253, 254 and 255 (default, main, local). The catch-all table
// deliberately may be 253: OpenWrt leaves `default` empty and a router that has
// nothing in it is the natural home for `unreachable default`.
const MAX_TABLE = bands.MAX_TABLE;

// The whole IPv4 space, which is what a whole-LAN instance claims.
const SPACE_HIGH = 4294967295;


/**
 * The addresses one instance is willing to bind, as a range of numbers.
 *
 * A whole-LAN instance has no range of its own - it takes whatever its LAN
 * holds - and is reported as the whole address space here, which is exactly
 * what makes the overlap test below read the right way: a whole-LAN instance
 * overlaps every other instance on the same LAN, and that is the truth about
 * it.
 */
export function scopeBounds(one) {
	if (!length(one.rangeFrom) || !length(one.rangeTo))
		return { low: 0, high: SPACE_HIGH, whole: true };

	let low = ipToInt(one.rangeFrom);
	let high = ipToInt(one.rangeTo);

	if (low === null || high === null || low > high)
		return { low: 0, high: SPACE_HIGH, whole: true };

	return { low: low, high: high, whole: false };
};

/**
 * Why this section cannot be used, or null.
 *
 * Written as one function returning a sentence because that sentence is what
 * reaches syslog, `bmwan status` and the app. See the header.
 */
export function refuse(one) {
	if (!length(one.lan))
		return 'no lan is set, so there is no subnet to bind clients from';

	if (!length(one.carrier))
		return 'no carrier is set, so there are no WANs to hand out';

	// `bands.MAX_PREF` rather than a module-scope const, and the reason has
	// outlived the file it was written in. ucode does not hoist, so a `const`
	// declared BELOW a function is an undeclared variable inside it: when this
	// lived two hundred lines above `const MAX_PREF` in `wanbind/config.uc`,
	// spelling it that way refused every instance with "access to undeclared
	// variable MAX_PREF", swallowed by the caller's try. The import at the top
	// of a file is in scope everywhere in it; a constant declared later is not.
	// Nothing in THIS file is declared below here - but the habit is what keeps
	// the next reader out of the same hole, so it stays spelled this way.
	if (one.rulePrefBase < 1 || one.rulePrefBase > bands.MAX_PREF)
		return sprintf('rule_pref_base %d is not an ip rule priority', one.rulePrefBase);

	if (one.catchAllPref <= one.rulePrefBase) {
		return sprintf('rule_pref_base %d is not below catch_all_pref %d, so there is no range to write client rules in',
			one.rulePrefBase, one.catchAllPref);
	}

	if (one.catchAllPref - one.rulePrefBase < MIN_PREF_SPAN) {
		return sprintf('only %d ip rule priorities between rule_pref_base and catch_all_pref; at least %d are needed',
			one.catchAllPref - one.rulePrefBase, MIN_PREF_SPAN);
	}

	if (one.catchAllTable < 1 || one.catchAllTable > MAX_TABLE)
		return sprintf('catch_all_table %d is not a routing table number', one.catchAllTable);

	if (one.catchAllTable == bands.TABLE_MAIN || one.catchAllTable == bands.TABLE_LOCAL) {
		return sprintf('catch_all_table %d is the router\'s own main or local table; putting an unreachable default in it would take the router off the network',
			one.catchAllTable);
	}

	if (one.clientsPerWan < 0 || one.clientsPerWan > MAX_CLIENTS_PER_WAN) {
		return sprintf('clients_per_wan %d is not a number of clients; 1 gives each WAN to one device, a larger number is how many may share one, and 0 means no limit',
			one.clientsPerWan);
	}

	// One end without the other is the one range mistake that would otherwise
	// pass silently: the section reads as a whole-LAN instance, and the operator
	// who wrote a start address watches it bind the addresses they meant to
	// leave alone.
	if (length(one.rangeFrom) && !length(one.rangeTo))
		return 'range_from is set without range_to, so there is no range - set both, or neither for the whole LAN';

	if (length(one.rangeTo) && !length(one.rangeFrom))
		return 'range_to is set without range_from, so there is no range - set both, or neither for the whole LAN';

	if (length(one.rangeFrom)) {
		if (ipToInt(one.rangeFrom) === null)
			return sprintf('range_from %s is not an IPv4 address', one.rangeFrom);

		if (ipToInt(one.rangeTo) === null)
			return sprintf('range_to %s is not an IPv4 address', one.rangeTo);

		if (ipToInt(one.rangeFrom) > ipToInt(one.rangeTo)) {
			return sprintf('range_from %s is above range_to %s; a range runs upwards',
				one.rangeFrom, one.rangeTo);
		}

		// The blocks are what the catch-all is written as, so a range that
		// cannot be expressed as blocks is a range this daemon cannot fence.
		// Refusing beats writing a fence with a hole in it.
		if (!length(rangeCidrs(one.rangeFrom, one.rangeTo))) {
			return sprintf('range %s-%s cannot be written as a set of address blocks, so there is no catch-all that would cover exactly it',
				one.rangeFrom, one.rangeTo);
		}
	}

	return null;
};

/** One `config instance` section, read as this daemon means it. Every default
 * here is the one a section written before the option existed meant. */
function instanceOf(section) {
	let options = (type(section.options) == 'object') ? section.options : {};

	return {
		id: text(section.name),
		// What somebody called it, which is not its section name. The section
		// name is the identity every surface and every log line uses; this is
		// the label an editor prefills and a table shows, and a reader with no
		// way to tell them apart cannot offer to rename one without appearing
		// to rename the other. `options.name` and `section.name` are those two
		// things, and mixing them up is the one slip this shape invites.
		name: text(options.name),
		enabled: flag(options.enabled, true),
		lan: text(options.lan),
		carrier: text(options.carrier),
		sticky: flag(options.sticky, true),
		remap: flag(options.remap, true),
		// Absent means one client per WAN, which is what every instance written
		// before 2.4.0 meant and what most people want. 0 is "no limit", which
		// with a single-WAN pool is the other thing people ask a multi-WAN
		// router for: everybody out of that line.
		clientsPerWan: number(options.clients_per_wan, 1),
		// Absent - either of them - means the whole of the LAN. Both are kept
		// as written rather than normalised, because the refusal quotes them
		// back and an address somebody typed wrongly is easier to find in the
		// shape they typed it.
		rangeFrom: text(options.range_from),
		rangeTo: text(options.range_to),
		rulePrefBase: number(options.rule_pref_base, bands.RULE_PREF_BASE),
		catchAllPref: number(options.catch_all_pref, bands.CATCH_ALL_PREF_BASE),
		catchAllTable: number(options.catch_all_table, bands.TABLE_DEFAULT),
		wanWarnUptime: number(options.wan_warn_uptime, 5),
		wanErrorGrace: number(options.wan_error_grace, 20),
		releaseGrace: number(options.release_grace, 120)
	};
}

/**
 * Every instance in the file, refused ones included, in file order.
 *
 * `id` is the UCI section name, which is what every other surface names an
 * instance by - so a section written as `config instance 'home'` is `home`
 * everywhere, and an anonymous section gets the name UCI gave it.
 *
 * `reason` is null when the instance is usable and the refusal sentence when it
 * is not. See the header for why a refused one is still here.
 */
export function readInstances(snap) {
	let out = [];

	if (type(snap) != 'object' || type(snap.sections) != 'array')
		return out;

	for (let section in snap.sections) {
		if (section.type != 'instance')
			continue;

		let one = instanceOf(section);

		one.reason = refuse(one);
		one.usable = (one.reason == null);

		push(out, one);
	}

	// What no section can see on its own: the other sections.
	//
	// Two instances that would bind the same address on the same LAN is not a
	// division of labour, it is two planners handing that device two different
	// WANs on two timers and each reading the other's rule as a stray to be
	// removed. The device spends its life on whichever one wrote last.
	//
	// A range is what makes two instances on one LAN legal at all - two
	// disjoint ranges are two pools of clients and two pools of WANs, which is
	// a thing people genuinely want - so the test is on the scopes rather than
	// on the LAN. A whole-LAN instance covers everything, so it still collides
	// with every other instance there, which is the old rule said properly.
	//
	// First in file order keeps what it claimed. A disabled instance neither
	// claims nor is checked: it binds nobody, so it collides with nobody, and
	// refusing it would make deleting a section the only way to free a scope.
	let claimedPrefBase = {};
	let scopes = [];

	for (let one in out) {
		if (one.reason || !one.enabled)
			continue;

		let mine = scopeBounds(one);

		for (let other in scopes) {
			if (other.lan != one.lan)
				continue;

			if (mine.low > other.high || mine.high < other.low)
				continue;

			one.reason = sprintf('instance %s already binds %s on %s, and two instances cannot decide the same address - give this one an address range that does not overlap, or a different LAN',
				other.id, other.whole ? 'the whole of it' : sprintf('%s-%s', other.from, other.to), one.lan);
			one.usable = false;
			break;
		}

		if (one.reason)
			continue;

		// Two instances sharing a catch-all priority is the same fault one step
		// along: the pass that repairs the group would find the other one's
		// rules in it and rewrite them on every tick, for ever.
		let prefKey = sprintf('%d', one.catchAllPref);

		if (prefKey in claimedPrefBase) {
			one.reason = sprintf('catch_all_pref %d is already taken by instance %s, and two catch-alls at one priority would each keep rewriting the other',
				one.catchAllPref, claimedPrefBase[prefKey]);
			one.usable = false;
			continue;
		}

		claimedPrefBase[prefKey] = one.id;

		push(scopes, {
			id: one.id,
			lan: one.lan,
			low: mine.low,
			high: mine.high,
			whole: mine.whole,
			from: one.rangeFrom,
			to: one.rangeTo
		});
	}

	return out;
};
