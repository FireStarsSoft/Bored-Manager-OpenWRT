// `bm.model.tables`, and the collision matrix rebuilt from the cases
// `pool-lifecycle.uc` already proves against the 2.5.0 daemon.
//
// WHY THE CASES ARE THAT FILE'S. `packages/ci/probes/pool-lifecycle.uc:590-700`
// drives `pppoe.poolCheck` on a fake router and asserts, case by case, what a
// pool is allowed to do about routing tables - a base that reaches the binder's
// band, a base whose window starts on the band's last table, a number a
// binding is stamped with, a number inside the window nobody uses, and the
// harmless claim that used to mask a real one. Those five are the behaviour
// `collisions()` has to keep, so they are re-asked here of the model directly
// with the same numbers. If a number moves in one file and not the other, one
// of the two is wrong and it is worth finding out which.
//
// WHAT IS DIFFERENT AND DELIBERATE, both asserted below:
//
//   * every duplicate is reported, where `bm/capfind.uc:425` returned after
//     the first - the same bug `pppoe/config.uc:1269-1275` had already found
//     and fixed on its own side only;
//   * a table claimed by three things says all three on one line, where the
//     older sentence said "claimed by both %s and %s" and read as nonsense
//     past two. The binder writes one number into two files, so three is not
//     hypothetical.

import {
	WAN_TABLE_BASE_DEFAULT, WAN_TABLE_SPAN, POOL_TABLE_SPAN,
	tableBaseOf, bandOf, windows, inWindow, freeTable, collisions
} from 'bm.model.tables';

import { check, says, report } from 'probe';

/** The first finding whose sentence matches, or an empty row. */
function findingOf(answer, pattern) {
	for (let one in answer.findings) {
		if (match(one.detail, pattern))
			return one;
	}

	return { level: '', label: '', detail: '' };
}

/** How many findings match. */
function countOf(answer, pattern) {
	let n = 0;

	for (let one in answer.findings) {
		if (match(one.detail, pattern))
			n++;
	}

	return n;
}

// --------------------------------------------------------------- constants

check('the WAN band starts at 9000', WAN_TABLE_BASE_DEFAULT, 9000);
check('and is a thousand wide', WAN_TABLE_SPAN, 1000);
check('a pool reserves 4095 - every VLAN a member could carry', POOL_TABLE_SPAN, 4095);
check('they are ints', type(POOL_TABLE_SPAN), 'int');

// The reason 9000 is 9000: it leaves 10000, 20000 and 30000 free for pools.
check('the band ends below 10000, the first pool default', bandOf(null).to, 9999);

// ------------------------------------------------------- tableBaseOf, bandOf
//
// `wan_table_base '0'` is the case the plan names. UCI stores strings, so the
// three readers this replaces all had to decide what a zero means, and all
// three decided the same thing: it is not a base, so the default stands.

check('an absent wan_table_base is the default', tableBaseOf(null), 9000);
check("the string '0' is not a base", tableBaseOf('0'), 9000);
check('nor is the number 0', tableBaseOf(0), 9000);
check('nor is a negative one', tableBaseOf('-5'), 9000);
check('nor is an empty string', tableBaseOf(''), 9000);
check('nor is a word', tableBaseOf('main'), 9000);
check('a written base is honoured', tableBaseOf('10000'), 10000);
check('as an int, not the string it arrived as', type(tableBaseOf('10000')), 'int');
check('and 1 is a base, low as it is', tableBaseOf('1'), 1);

check('the band a base opens starts there', bandOf('10000').from, 10000);
check('and runs a thousand', bandOf('10000').to, 10999);

// ------------------------------------------------------ windows(), inWindow()

let pools = [ { id: 'fpt', tableBase: 10000 }, { id: 'vnpt', tableBase: 20000 } ];
let list = windows(pools);

check('one window per pool', length(list), 2);
check('starting at its base', list[0].from, 10000);
check('and 4095 wide', list[0].to, 14094);
check('a pool with no base is not a window', length(windows([ { id: 'x' } ])), 0);
check('and neither is junk', length(windows('boom')), 0);

check('a number inside a window names its pool', inWindow(list, 10500).id, 'fpt');
check('the base itself is inside', inWindow(list, 10000).id, 'fpt');
check('and so is the last table of it', inWindow(list, 14094).id, 'fpt');
check('one past the end is not', inWindow(list, 14095), null);
check('nor is a number below every window', inWindow(list, 9000), null);
check('nought is not a table, so it is in no window', inWindow(list, 0), null);
check('and a null list holds nothing', inWindow(null, 10500), null);

// --------------------------------------------------------------- freeTable()
//
// Pool-window skipping is the case the plan names: a member written to
// /etc/config/network and not yet reloaded is invisible to netifd's dump, so
// its number would be handed out to a WAN if the window were not skipped.

check('the first free number is the base', freeTable({}, null, []), 9000);
check('a taken one is stepped over', freeTable({ '9000': true }, null, []), 9001);
check('and so is a run of them',
	freeTable({ '9000': true, '9001': true, '9002': true }, null, []), 9003);
check('a number a pool has reserved is skipped even though nothing holds it',
	freeTable({}, 10000, windows([ { id: 'fpt', tableBase: 10000 } ])), 0);
check('and the search resumes past the window when there is room',
	freeTable({}, 14000, windows([ { id: 'fpt', tableBase: 10000 } ])), 14095);
// The search runs base..base+999 and no further, so a window covering the
// whole of it leaves nothing - and the answer is 0 rather than a number
// somebody else has reserved. `wanbind/prepare.uc` returned the same 0 pre-T56.
check('a band entirely inside a window answers 0, not a number it would steal',
	freeTable({}, 10000, windows([ { id: 'big', tableBase: 10000 } ])), 0);
check('a base of nought is the default base', freeTable({}, 0, []), 9000);

// A value that is not `true` is not a claim. `taken` is built by the caller
// and an entry of `false` means "asked about, not held".
check('only true is taken', freeTable({ '9000': false }, null, []), 9000);

// --------------------------------------------------- collisions(): the band
//
// pool-lifecycle.uc:592-612, both cases, with the same numbers.

let onTop = collisions({ pools: [ { id: 'cls', tableBase: 8000 } ] });

check('a table base that reaches the binder\'s band is refused', onTop.ok, false);
says('and the sentence names both windows',
	findingOf(onTop, /overlaps/).detail, /8000-12094.*9000-9999/);

let onTheEdge = collisions({ pools: [ { id: 'edg', tableBase: 9999 } ] });

check('a window starting on the band\'s last table is refused', onTheEdge.ok, false);
says('and the sentence names the one table they share',
	findingOf(onTheEdge, /overlaps/).detail, /9999-14093.*9000-9999/);

// One table of clearance either way is clearance. An interval test open at one
// end read the edge case above as clear while the agent's mirror of it, closed
// at both ends, called the same router wrong.
check('a window ending one below the band is clear',
	collisions({ pools: [ { id: 'low', tableBase: 4904 } ] }).ok, true);
check('and one starting one above it is clear too',
	collisions({ pools: [ { id: 'high', tableBase: 10000 } ] }).ok, true);

// The band moves with `wan_table_base`, so the same pool is fine or not
// depending on a number in a different package's file.
check('a pool at 10000 collides once the band is moved there',
	collisions({ pools: [ { id: 'fpt', tableBase: 10000 } ], wanTableBase: '10000' }).ok, false);

// ---------------------------------------------- collisions(): pool vs pool

let twoPools = collisions({
	pools: [ { id: 'first', tableBase: 50000 }, { id: 'second', tableBase: 51000 } ]
});

check('two pools whose windows meet are refused', twoPools.ok, false);
says('and the sentence names both', findingOf(twoPools, /overlaps pool/).detail,
	/first.*50000-54094.*second.*51000-55094/);
check('the pair is said once, not twice', countOf(twoPools, /overlaps pool/), 1);
check('two pools clear of each other are fine',
	collisions({ pools: [ { id: 'a', tableBase: 50000 }, { id: 'b', tableBase: 60000 } ] }).ok, true);

// ------------------------------------------- collisions(): the claim matrix
//
// pool-lifecycle.uc:615-700. `tables` on a pool is the numbers its members use
// TODAY - `tableFor(base, vlan)` - which is what tells a live collision from a
// reserved one.

let claimed = collisions({
	pools: [ { id: 'cls', tableBase: 40000, tables: [ 40007 ] } ],
	bindings: [ { id: 'till', table: 40007 } ]
});

check('a table a binding is stamped with is refused', claimed.ok, false);
says('and the sentence names the binding',
	findingOf(claimed, /claimed by/).detail, /one-to-one binding till/);
says('and the pool that holds it too',
	findingOf(claimed, /claimed by/).detail, /pool cls/);
says('with the table number in front', findingOf(claimed, /claimed by/).detail, /^Routing table 40007/);

let reserved = collisions({
	pools: [ { id: 'cls', tableBase: 40000, tables: [ 40007 ] } ],
	bindings: [ { id: 'till', table: 40500 } ]
});

check('a number inside the window that no member uses is not a refusal', reserved.ok, true);
check('but it is still said out loud', findingOf(reserved, /window/).level, 'warning');
says('naming the pool whose window it is', findingOf(reserved, /window/).detail, /pool cls/);
says('and who is using it', findingOf(reserved, /window/).detail, /one-to-one binding till/);

// The assertion that keeps the three above from being satisfied by a check
// that refuses everything.
let clear = collisions({
	pools: [ { id: 'cls', tableBase: 40000, tables: [ 40007 ] } ]
});

check('a base clear of both is accepted', clear.ok, true);
check('and says nothing at all', length(clear.findings), 0);

// A harmless claim ahead of a real one. On the reported router the first claim
// was a number nobody used, and the loop that stopped there let two interfaces
// write routes into one table.
let masked = collisions({
	pools: [ { id: 'cls', tableBase: 40000, tables: [ 40007 ] } ],
	bindings: [ { id: 'idle', table: 40500 }, { id: 'live', table: 40007 } ],
	ip4tables: { WAN7: 40007 }
});

check('a collision behind a harmless claim is still refused', masked.ok, false);
check('and it is an error, not the warning that came first',
	findingOf(masked, /claimed by/).level, 'error');
says('every owner of that one number, on one line',
	findingOf(masked, /claimed by/).detail, /pool cls, one-to-one binding live and WAN7/);
check('so one table is one finding', countOf(masked, /claimed by/), 1);
check('and the idle one is still mentioned', countOf(masked, /window/), 1);

// ------------------------------------------------------ collisions(): byTable

check('the matrix has a row per claimed table', length(keys(masked.byTable)), 2);
check('and three claimants on the contested one', length(masked.byTable['40007']), 3);
check('the pool first, because its members are read first',
	masked.byTable['40007'][0].kind, 'pool');
check('then the binding', masked.byTable['40007'][1].kind, 'binding');
check('then the interface', masked.byTable['40007'][2].kind, 'interface');
check('named by its section', masked.byTable['40007'][2].id, 'WAN7');
check('a pool WINDOW is not a claim - it is 4095 numbers wide',
	exists(masked.byTable, '40001'), false);
check('the band it was judged against travels with the answer', masked.band.from, 9000);
check('and the windows too', masked.windows[0].to, 44094);

// Two claims on one number from the same pool cannot happen, but two
// interfaces on one number is the plainest case there is.
let twoIfaces = collisions({ ip4tables: { WANA: 7000, WANB: 7000 } });

check('two interfaces on one table is a refusal', twoIfaces.ok, false);
says('naming both, in name order', findingOf(twoIfaces, /claimed by/).detail, /WANA and WANB/);

// Three named, then a count - 2.5.0's rendering rule, kept, because a router
// where the whole band collides would otherwise answer a hundred findings
// saying one thing.
let many = {};

for (let i = 0; i < 5; i++) {
	many['A' + i] = 7000 + i;
	many['B' + i] = 7000 + i;
}

let flood = collisions({ ip4tables: many });

check('five collisions name three', countOf(flood, /is claimed by/), 3);
says('and count the rest', findingOf(flood, /more table/).detail, /and 2 more table\(s\)/);
check('the matrix still holds every one of them', length(keys(flood.byTable)), 5);

// Named in NUMBER order, not string order, because the three that get named
// are whichever come first. '10000' sorts before '9000' as text.
let mixed = collisions({ ip4tables: { A: 10000, B: 10000, C: 9500, D: 9500 } });

says('the lower number is named first', findingOf(mixed, /is claimed by/).detail, /^Routing table 9500/);

// ------------------------------------------ collisions(): what nothing may use

let onMain = collisions({ ip4tables: { WANA: 254 } });

check('a claim on the main table is refused', onMain.ok, false);
says('and says what 254 is', findingOf(onMain, /main table/).detail, /WANA claims/);
check('a claim on 253 is fine - OpenWrt leaves default empty',
	collisions({ ip4tables: { WANA: 253 } }).ok, true);
says('a claim on the local table is refused too',
	findingOf(collisions({ ip4tables: { WANA: 255 } }), /local table/).detail, /WANA claims/);

// A band that runs off the end of the table space. `settingsSet` refuses this
// at the other end of the same pair.
let offEnd = collisions({ wanTableBase: 65000 });

check('a band that cannot hold its thousand is refused', offEnd.ok, false);
says('naming the highest table there is',
	findingOf(offEnd, /wan_table_base/).detail, /the highest is 65535/);

// -------------------------------------------------------- collisions(): junk

check('nothing at all is not a collision', collisions(null).ok, true);
check('and answers an empty matrix', length(keys(collisions(null).byTable)), 0);
check('a binding with no table claims nothing',
	length(keys(collisions({ bindings: [ { id: 'x' } ] }).byTable)), 0);
check('an interface with a zero ip4table claims nothing',
	length(keys(collisions({ ip4tables: { WANA: 0 } }).byTable)), 0);
check('a non-object input is read as nothing', collisions('boom').ok, true);

report();
