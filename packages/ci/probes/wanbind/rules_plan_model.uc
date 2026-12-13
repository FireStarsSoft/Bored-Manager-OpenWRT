// What a priority group should hold, against what the kernel holds.
//
// WHAT THIS ASKS THAT `packages/ci/probes/wanbind-rules.uc` DOES NOT. That one
// drives the catch-all and the escapes over a real netlink socket and reads the
// rules back; it is the parity witness and it stays. But everything it can ask
// costs a write, so the one question that matters most here - DOES A SETTLED
// ROUTER GET REWRITTEN? - is the expensive one to ask, and the answer it
// produces when it is wrong is not an error: it is a window, thirty times an
// hour, in which a LAN is not fenced at all. This file asks
// `bm.wanbind.model.rules_plan` directly, which is pure: no netlink, no cursor,
// no clock, no fake.
//
// THE GROUP IS A SET AND NOT A LIST, and that is the assertion every other one
// here is built around. A scoped instance writes several blocks at one priority
// and the kernel is content to hold any number there; a dump returns them in
// whatever order the kernel walked its table in. A comparison that cared about
// ORDER would tear the group down and build it again every thirty seconds, and
// it would pass every fixture written in the order the planner produces. So the
// settled cases below hand the rules back SHUFFLED.
//
// AND ALL THREE FIELDS ARE IN THE COMPARISON. A rule at the right priority
// pointing at the wrong table is worse than no rule - it sends a whole LAN
// somewhere nobody chose - so it is replaced rather than accepted, and there is
// a case for it at both bands.

import * as plan from 'bm.wanbind.model.rules_plan';

import { check, report, says } from 'probe';

/** The router's main table, which is what an escape looks up. */
const MAIN = 254;

/** A source rule, the shape `api/rtnl.rules()` answers. */
function ruleOf(pref, cidr, table) {
	return { pref: pref, cidr: cidr, table: table };
}

/** A destination rule, the shape `api/rtnl.destRules()` answers. */
function destOf(pref, dst, table) {
	return { pref: pref, dst: dst, table: table };
}

/** An instance, as much of one as these two functions read. */
function instanceOf(id, pref, table, from, to) {
	return {
		id: id,
		catchAllPref: pref,
		catchAllTable: table,
		rangeFrom: from,
		rangeTo: to
	};
}

/** A plan's entries as one string, in the order the caller would write them. */
function wroteSource(list) {
	let out = [];

	for (let one in list)
		push(out, sprintf('%d|%s|%d', one.pref, one.cidr, one.table));

	return join(' ', out);
}

/** The same for the destination band. */
function wroteDest(list) {
	let out = [];

	for (let one in list)
		push(out, sprintf('%d|%s|%d', one.pref, one.dst, one.table));

	return join(' ', out);
}

// ------------------------------------------------------------ catchAllCidrs

let whole = instanceOf('home', 18000, 100, '', '');
let scoped = instanceOf('desks', 18000, 100, '192.168.1.100', '192.168.1.199');

check('a whole-LAN instance fences its LAN, which is one block',
	join(' ', plan.catchAllCidrs(whole, '10.0.0.0/24')), '10.0.0.0/24');
check('and with no subnet to fence there is nothing to write',
	length(plan.catchAllCidrs(whole, '')), 0);
check('a scoped instance fences EXACTLY its range and not the LAN it is on',
	join(' ', plan.catchAllCidrs(scoped, '192.168.1.0/24')),
	'192.168.1.100/30 192.168.1.104/29 192.168.1.112/28 192.168.1.128/26 192.168.1.192/29');
check('which it does whether or not it was told the LAN',
	join(' ', plan.catchAllCidrs(scoped, '')),
	'192.168.1.100/30 192.168.1.104/29 192.168.1.112/28 192.168.1.128/26 192.168.1.192/29');
check('half a range is no range, and the LAN is fenced instead',
	join(' ', plan.catchAllCidrs(instanceOf('half', 18000, 100, '192.168.1.100', ''), '10.0.0.0/24')),
	'10.0.0.0/24');
check('a range that runs backwards cannot be expressed, and the caller refuses the instance',
	length(plan.catchAllCidrs(instanceOf('back', 18000, 100, '10.0.0.9', '10.0.0.1'), '10.0.0.0/24')), 0);
check('and an address that is not one cannot either',
	length(plan.catchAllCidrs(instanceOf('bad', 18000, 100, 'lan0', '10.0.0.9'), '10.0.0.0/24')), 0);
check('an instance that is not one answers rather than raising',
	length(plan.catchAllCidrs(null, '')), 0);

// -------------------------------------------------------------- groupKeys

let held = [
	ruleOf(18000, '10.0.0.0/24', 100),
	ruleOf(17000, '10.9.0.7/32', 101),
	ruleOf(18000, '10.0.1.0/24', 100)
];

check('the keys at one priority come back sorted, whatever order they arrived in',
	join(' ', plan.groupKeys(held, 18000)), '10.0.0.0/24|100 10.0.1.0/24|100');
check('and a priority nothing sits at is an empty set',
	length(plan.groupKeys(held, 19000)), 0);
check('a rule that is not one is not a key',
	length(plan.groupKeys([ 'nonsense', ruleOf(18000, '10.0.0.0/24', 100) ], 18000)), 1);
check('and a dump that is not one is an empty set', length(plan.groupKeys(null, 18000)), 0);

// ------------------------------------------------------------ catchAllPlan

let none = plan.catchAllPlan(whole, [], []);

check('an instance with nothing to fence cannot be planned at all', none.ok, false);
check('and says why, because every surface reads this as unsafe to run', none.reason,
	'instance home: there are no address blocks to fence, so no catch-all was installed');

// THE SETTLED ROUTER. The blocks go in in planner order and come back out of
// the kernel shuffled; nothing may be written.
let blocks = [ '192.168.1.100/30', '192.168.1.104/29', '192.168.1.112/28' ];
let shuffled = [
	ruleOf(18000, '192.168.1.112/28', 100),
	ruleOf(17000, '192.168.1.7/32', 101),
	ruleOf(18000, '192.168.1.100/30', 100),
	ruleOf(19000, '192.168.1.0/24', 100),
	ruleOf(18000, '192.168.1.104/29', 100)
];

let settled = plan.catchAllPlan(scoped, blocks, shuffled);

check('a settled router is settled however the kernel walked its table', settled.same, true);
check('so nothing comes off it', length(settled.remove), 0);
check('and nothing goes on', length(settled.add), 0);
check('and it is not a failure', settled.ok, true);

let backwards = plan.catchAllPlan(scoped,
	[ '192.168.1.112/28', '192.168.1.100/30', '192.168.1.104/29' ], shuffled);

check('and a group handed over out of order is still the same group',
	backwards.same, true);

// One block missing from the group.
let short = plan.catchAllPlan(scoped, blocks, [
	ruleOf(18000, '192.168.1.112/28', 100),
	ruleOf(18000, '192.168.1.100/30', 100)
]);

check('a block the kernel does not have makes the whole group wrong', short.same, false);
check('and the whole group is written again, because a rule cannot be edited in place',
	wroteSource(short.add), '18000|192.168.1.100/30|100 18000|192.168.1.104/29|100 18000|192.168.1.112/28|100');
check('after the whole of what was there comes off', length(short.remove), 2);

// The right priority, the wrong table.
let astray = plan.catchAllPlan(whole, [ '10.0.0.0/24' ], [ ruleOf(18000, '10.0.0.0/24', 55) ]);

check('a rule at the right priority pointing at the wrong table is not the group',
	astray.same, false);
check('and it is replaced rather than accepted, because it sends a whole LAN somewhere nobody chose',
	wroteSource(astray.remove), '18000|10.0.0.0/24|55');
check('with the sentence a reader needs to know what moved', astray.remove[0].note,
	'instance home: replacing the rule at priority 18000 (was 10.0.0.0/24 -> table 55)');
check('and the group goes back the way it should be',
	wroteSource(astray.add), '18000|10.0.0.0/24|100');
check('which is said once, for the group', astray.note,
	'instance home: catch-all installed - 10.0.0.0/24 falls through to table 100');
check('and each block carries the sentence for a write that does not land',
	astray.add[0].reason, 'instance home: cannot install the catch-all rule for 10.0.0.0/24');

// One rule too many at the priority.
let extra = plan.catchAllPlan(whole, [ '10.0.0.0/24' ], [
	ruleOf(18000, '10.0.0.0/24', 100),
	ruleOf(18000, '10.9.0.0/24', 100)
]);

check('a block the instance never asked for makes the group wrong too', extra.same, false);
check('and comes off with the rest', length(extra.remove), 2);

// Priorities that are not this instance's are never touched.
let others = plan.catchAllPlan(whole, [ '10.0.0.0/24' ], [
	ruleOf(17999, '10.0.0.0/24', 100),
	ruleOf(18001, '10.0.0.0/24', 100)
]);

check('a rule one priority either side is somebody else`s and stays',
	length(others.remove), 0);
check('while the group this instance wanted is still missing', others.same, false);

check('a single block handed over without a list around it is still a block',
	wroteSource(plan.catchAllPlan(whole, '10.0.0.0/24', []).add), '18000|10.0.0.0/24|100');

// -------------------------------------------------------- localEscapeCidrs

// The LANs are NOT in sorted order here, and that is the fixture doing work: a
// view built in the answer's own order would go green with the sort removed,
// and the whole reason this list is sorted is that netifd does not answer in
// any particular one.
let view = {
	byName: {
		lan2: { role: 'lan', cidr: '10.9.0.0/24' },
		lan: { role: 'lan', cidr: '10.0.0.0/24' },
		br_guest: { role: 'lan', cidr: '10.9.0.0/24' },
		wan: { role: 'wan', cidr: '203.0.113.0/24' },
		dark: { role: 'lan', cidr: '' },
		odd: { role: 'lan', cidr: 24 },
		broken: 'lan'
	}
};

check('every LAN with a subnet, once each and in a fixed order',
	join(' ', plan.localEscapeCidrs(view)), '10.0.0.0/24 10.9.0.0/24');
check('and a WAN subnet is never one of them',
	index(join(' ', plan.localEscapeCidrs(view)), '203.0.113.0/24'), -1);
check('a view with no verdicts in it escapes nothing',
	length(plan.localEscapeCidrs({})), 0);
check('and neither does one that is not a view', length(plan.localEscapeCidrs(null)), 0);

// -------------------------------------------------------- localEscapePlan

let band = plan.localEscapePlan(20000, 20009, [ '10.0.0.0/24', '10.9.0.0/24' ], [
	destOf(20001, '10.9.0.0/24', MAIN),
	destOf(20000, '10.0.0.0/24', MAIN)
]);

check('a band the kernel already holds is settled, in any order', band.same, true);
check('and the count the caller reports is the band it wanted', length(band.wanted), 2);

let moved = plan.localEscapePlan(20000, 20009, [ '10.0.0.0/24', '10.9.0.0/24' ], [
	destOf(20000, '10.9.0.0/24', MAIN),
	destOf(20001, '10.0.0.0/24', MAIN)
]);

check('two LANs that swapped places are two different rules at both numbers',
	moved.same, false);
check('so the whole band comes off', wroteDest(moved.remove),
	'20000|10.9.0.0/24|254 20001|10.0.0.0/24|254');
check('and goes back the other way round', wroteDest(moved.wanted),
	'20000|10.0.0.0/24|254 20001|10.9.0.0/24|254');

let wrongTable = plan.localEscapePlan(20000, 20009, [ '10.0.0.0/24' ], [
	destOf(20000, '10.0.0.0/24', 100)
]);

check('an escape pointing anywhere but main is not an escape', wrongTable.same, false);

// `lan_local 0`, or a router whose LANs have no addresses: the band must be
// EMPTY, which is a plan and not a no-op.
let off = plan.localEscapePlan(20000, 20009, [], [ destOf(20000, '10.0.0.0/24', MAIN) ]);

check('an empty list is not nothing to do - it is a band that must be empty', off.same, false);
check('so what is there comes off', wroteDest(off.remove), '20000|10.0.0.0/24|254');
check('and nothing goes back', length(off.wanted), 0);

let alreadyOff = plan.localEscapePlan(20000, 20009, [], []);
check('and an empty band that is already empty is settled', alreadyOff.same, true);

// Rules outside the band belong to something else.
let neighbours = plan.localEscapePlan(20000, 20001, [ '10.0.0.0/24' ], [
	destOf(19999, '10.1.0.0/24', MAIN),
	destOf(20000, '10.0.0.0/24', MAIN),
	destOf(20002, '10.2.0.0/24', MAIN)
]);

check('a rule one number either side of the band is not the band`s to remove',
	length(neighbours.remove), 1);
check('and the band itself is settled', neighbours.same, true);

// More LANs than priorities. Said out loud: the ones past the end have no
// escape rule, and a bound address on them cannot reach its own network.
let over = plan.localEscapePlan(20000, 20001,
	[ '10.0.0.0/24', '10.1.0.0/24', '10.2.0.0/24' ], []);

check('the band holds what it can', wroteDest(over.wanted),
	'20000|10.0.0.0/24|254 20001|10.1.0.0/24|254');
check('and names the first LAN that did not fit', over.overflow.cidr, '10.2.0.0/24');
check('with the whole sentence', over.overflow.reason,
	'there are more LANs than the 2 priorities from 20000, so 10.2.0.0/24 and anything after it has no escape rule and a bound address on it cannot reach its own network');
check('a band that fits reports no overflow at all',
	plan.localEscapePlan(20000, 20009, [ '10.0.0.0/24' ], []).overflow, null);

// THE WRITE ORDER, preserved from 2.5.0 rather than inherited by accident:
// `sort()` sorts in place, so the comparison reordered the very list the write
// loop then walked. Four LANs across a digit boundary is where that shows.
let widths = plan.localEscapePlan(9998, 10005,
	[ '10.0.0.0/24', '10.1.0.0/24', '10.2.0.0/24', '10.3.0.0/24' ], []);

check('the rules are written in KEY order, which is not priority order when the priority changes width',
	wroteDest(widths.wanted),
	'10000|10.2.0.0/24|254 10001|10.3.0.0/24|254 9998|10.0.0.0/24|254 9999|10.1.0.0/24|254');
check('and every LAN still gets exactly one number', length(widths.wanted), 4);

check('a list of rules that is not one leaves the band empty rather than raising',
	length(plan.localEscapePlan(20000, 20009, [ '10.0.0.0/24' ], null).remove), 0);
check('and a list of LANs that is not one asks for an empty band',
	length(plan.localEscapePlan(20000, 20009, 'lan', []).wanted), 0);
check('a rule that is not one is not in the band',
	length(plan.localEscapePlan(20000, 20009, [], [ 'nonsense' ]).remove), 0);

// ------------------------------------------------------ the caller`s lists

let mine = [ '10.1.0.0/24', '10.0.0.0/24' ];
let before = sprintf('%J', mine);
plan.localEscapePlan(20000, 20009, mine, []);
check('planning a band does not reorder the list of LANs it was handed',
	sprintf('%J', mine), before);

let dump = [ ruleOf(18000, '10.0.0.0/24', 100) ];
let wasDump = sprintf('%J', dump);
plan.catchAllPlan(whole, [ '10.9.0.0/24' ], dump);
check('and planning a catch-all does not rewrite the dump', sprintf('%J', dump), wasDump);

report();
