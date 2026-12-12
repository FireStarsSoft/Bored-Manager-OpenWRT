// `bm.model.bands` against the numbers the two daemons and the app all have
// to agree about, and against the six refusals `settingsSet` spells today.
//
// The constants are golden vectors and they are not decoration: 1000 is
// `DIRECT_PREF_SPAN` in the module's `records.ts` and 19000 its
// `directPrefBase` default, so a number that moves here without moving there
// has the app allocating a priority the router refuses
// (`wanbind/config.uc:419-424`). Every one below is asserted as a value AND
// as an int, because `check` compares with `!=` and `0 != false` is false on
// the pinned build.
//
// The six nesting refusals are 2.5.0's `wanbind/service.uc:6093-6127`, in the same
// words. What is NOT the same is that this one checks all six and that one
// returns on the first; both halves are asserted below, because "the caller
// takes findings[0] to get 2.5.0's sentence" is only true if the first finding
// really is the first rule that broke.

import {
	LOCAL_PREF_BASE, LOCAL_PREF_SPAN, DIRECT_PREF_BASE, DIRECT_PREF_SPAN,
	RULE_PREF_BASE, CATCH_ALL_PREF_BASE, MIN_PREF_SPAN, MAX_PREF,
	TABLE_DEFAULT, TABLE_MAIN, TABLE_LOCAL, MAX_TABLE,
	defaults, top, tableRefusal, nesting
} from 'bm.model.bands';

import { check, says, report } from 'probe';

/**
 * The first finding, or an empty row.
 *
 * Not defensiveness - it is what lets a mutation be MEASURED. A planted
 * change that removes a check leaves `findings` empty, and `findings[0].detail`
 * on an empty list raises "left-hand side expression is null", which ends the
 * probe where it stands. teeth then reports "red, but not at" and proves
 * nothing, because the assertion that should have gone red was never reached.
 * With this, the sentence assertion goes red AND every assertion after it
 * still runs.
 */
function first(answer) {
	let row = answer.findings[0];

	return (type(row) == 'object') ? row : { level: '', label: '', detail: '' };
}

// --------------------------------------------------------------- constants

check('the LAN-local band starts at 18000', LOCAL_PREF_BASE, 18000);
check('and is 64 wide - one rule per LAN', LOCAL_PREF_SPAN, 64);
check('the binding band starts at 19000', DIRECT_PREF_BASE, 19000);
check('and is 1000 wide - records.ts DIRECT_PREF_SPAN', DIRECT_PREF_SPAN, 1000);
check('an instance numbers its clients from 20000', RULE_PREF_BASE, 20000);
check('and fences them at 30000', CATCH_ALL_PREF_BASE, 30000);
check('an instance needs 64 priorities of room', MIN_PREF_SPAN, 64);
check('the kernel stops at 0x7fffffff', MAX_PREF, 2147483647);
check('table 253 is default, and usable', TABLE_DEFAULT, 253);
check('254 is main', TABLE_MAIN, 254);
check('255 is local', TABLE_LOCAL, 255);
check('and 65535 is the last table there is', MAX_TABLE, 65535);
check('every one of them is an int, not a string', type(DIRECT_PREF_BASE), 'int');

// The order is the rule. Written as an assertion rather than left to the
// reader, because it is the whole reason the four numbers are what they are.
check('local is below direct', (LOCAL_PREF_BASE < DIRECT_PREF_BASE), true);
check('direct is below rule', (DIRECT_PREF_BASE < RULE_PREF_BASE), true);
check('rule is below catch-all', (RULE_PREF_BASE < CATCH_ALL_PREF_BASE), true);
check('and each band fits below the next: local',
	(LOCAL_PREF_BASE + LOCAL_PREF_SPAN <= DIRECT_PREF_BASE), true);
check('and direct', (DIRECT_PREF_BASE + DIRECT_PREF_SPAN <= RULE_PREF_BASE), true);
check('with the 64 an instance needs left over',
	(CATCH_ALL_PREF_BASE - RULE_PREF_BASE >= MIN_PREF_SPAN), true);

// --------------------------------------------------------- defaults(), top()

let one = defaults();
let two = defaults();

check('defaults() answers the local band', one.local.base, 18000);
check('and the direct band', one.direct.span, 1000);
check('and the rule base', one.rule.base, 20000);
check('and the catch-all', one.catchAll.pref, 30000);

// A fresh object each call: a caller that edits what it reads must not be
// editing what the next caller reads.
two.direct.base = 1;
check('two calls are two objects', one.direct.base, 19000);

check('a band of 1000 from 19000 tops out at 19999', top(19000, 1000), 19999);
check('a band of one is its own top', top(5, 1), 5);

// ---------------------------------------------------------- tableRefusal()

check('an ordinary table is fine', tableRefusal(9001), null);
check('253 is fine too - OpenWrt leaves default empty', tableRefusal(253), null);
says('254 is the main table', tableRefusal(254), /main table/);
says('255 is the local table', tableRefusal(255), /local table/);
says('nought is not a table number', tableRefusal(0), /not a routing table number/);
says('nor is 65536', tableRefusal(65536), /not a routing table number/);
check('65535 is the last one that is', tableRefusal(65535), null);
says('nor is a word', tableRefusal('lots'), /not a routing table number/);
check('a digit string is read as the number it is', tableRefusal('9001'), null);

// ------------------------------------------------------- nesting(): the good

let ok = nesting(null);

check('the shipped defaults nest', ok.ok, true);
check('and say nothing', length(ok.findings), 0);
check('the answer echoes what was judged', ok.bands.directPrefBase, 19000);
check('with the defaults filled in for what was absent', ok.bands.localSpan, 64);
check('an explicit layout that nests is fine too',
	nesting({ localPrefBase: 100, localSpan: 10, directPrefBase: 200,
		directSpan: 10, rulePrefBase: 300, catchAllPref: 400 }).ok, true);

// REFUSE, NEVER SHIFT. The answer carries the numbers it was GIVEN and no
// others - nothing here corrects a base, and a caller that read `bands` back
// expecting a fixed layout would be reading its own input.
let asked = nesting({ localPrefBase: 25000, directPrefBase: 19000 });

check('a refused layout is refused', asked.ok, false);
check('and the base it was given is the base it answers with',
	asked.bands.localPrefBase, 25000);
check('nothing was moved to make it fit', asked.bands.directPrefBase, 19000);

// ---------------------------------------------------- nesting(): the six

says('a direct base that cannot hold its own span',
	first(nesting({ directPrefBase: 2147483000 })).detail,
	/direct_pref_base 2147483000 cannot hold the 1000 ip rule priorities/);
check('and it is an error, not a warning',
	first(nesting({ directPrefBase: 2147483000 })).level, 'error');
check('labelled with the option somebody would edit',
	first(nesting({ directPrefBase: 2147483000 })).label, 'direct_pref_base');

says('a rule base that is not a priority at all',
	first(nesting({ rulePrefBase: 0 })).detail,
	/rule_pref_base 0 is not an ip rule priority/);

// The one that costs a router its bindings: a binding numbered inside the
// instance band is adopted, found leaseless and deleted, once a pass, for ever.
let reaches = nesting({ directPrefBase: 19500, rulePrefBase: 20000 });

check('a binding band that reaches the instance band is refused', reaches.ok, false);
says('and the sentence says what happens to the binding',
	first(reaches).detail, /adopted by an instance as one of its own client assignments/);
says('naming the number it reaches', first(reaches).detail, /reaches 20499/);

says('too little room between the clients and the fence',
	first(nesting({ rulePrefBase: 20000, catchAllPref: 20032 })).detail,
	/only 32 ip rule priorities between rule_pref_base 20000 and catch_all_pref_base 20032/);

says('a local base that cannot hold its own span',
	first(nesting({ localPrefBase: 2147483647 })).detail,
	/local_pref_base 2147483647 cannot hold the 64 ip rule priorities/);

says('a local band that reaches the binding band',
	first(nesting({ localPrefBase: 18990 })).detail,
	/not below direct_pref_base 19000/);
says('and says why the escapes have to come first',
	first(nesting({ localPrefBase: 18990 })).detail,
	/addressed to a network on the other side of this router/);

// ------------------------------------------- nesting(): all of them, in order
//
// The one behaviour difference from `settingsSet`, asserted both ways: every
// broken rule is reported, and the first one reported is still the first rule
// that broke - so a caller taking findings[0] gets 2.5.0's sentence.

let several = nesting({ localPrefBase: 30000, directPrefBase: 30000, rulePrefBase: 100, catchAllPref: 120 });

check('three broken rules answer three findings', length(several.findings), 3);
says('and the first is the first rule in the order settingsSet checks',
	first(several).label, /^direct_pref_base$/);
check('the whole answer is not ok', several.ok, false);

// A layout with one fault says it once. The count matters: a form that fixed
// the first refusal and was then refused by a second it was never shown is a
// form somebody fills in twice.
check('one fault, one finding',
	length(nesting({ rulePrefBase: 20000, catchAllPref: 20032 }).findings), 1);

// Junk is a layout of defaults rather than a crash: `normalize`'s rule, and
// the same reason - a controller may ask before it has anything to ask with.
check('a non-object is the defaults', nesting('boom').ok, true);
check('and so is a null', nesting(null).bands.rulePrefBase, 20000);
check('a string number is read', nesting({ rulePrefBase: '20000' }).bands.rulePrefBase, 20000);
check('a word is not, so the default stands',
	nesting({ rulePrefBase: 'lots' }).bands.rulePrefBase, 20000);

report();
