// Twenty thousand rules, and a page that costs what a page costs.
//
// Six thousand routed interfaces is a real router: netifd writes three rules
// for every interface carrying `option ip4table`, so a box dialling six
// thousand sessions holds eighteen thousand rules before this daemon has
// written one. The monitor is the surface somebody opens when that router is
// misbehaving, which is the worst possible moment for the page to be the
// expensive thing.
//
// WHAT THIS FILE PINS, and each of them is a different kind of cost:
//
//   THE ORDER, WITH NO COMPARATOR. `monitor_report` sorts a precomputed key
//   rather than handing a closure to a C sort. The assertions below are that
//   the key answers the SAME question the comparator answered - priority, then
//   the source selector as a string, then the table - at the size where six
//   thousand rules share one priority and differ only in their table. The grep
//   that refuses a comparator is `scripts/check-layering.mjs`; this is the
//   behaviour behind it.
//   THE PROSE IS THE PAGE'S. A reason is a paragraph, and two thousand of them
//   is a megabyte - the ubus message limit rather than a page. So the sentences
//   are built for the rows being drawn and for no others, and a page bigger
//   than REASONS_LIMIT gets none at all and is told so. Asserted at offset
//   19,500 as well as at 0: the cost of a page does not depend on where in the
//   table it is.
//   THE PART THAT IS NOT FLAT, SAID OUT LOUD. `tables` carries one entry per
//   routing table any rule names, and at six thousand sessions that is six
//   thousand entries. Until 3.0.0 (T84, O120) that travelled whether the
//   caller asked for one row or none; from 3.0.0 it travels only when
//   `tables: true` is sent, and a caller that does not send it gets the main
//   table's row alone. `bands_only` still exists on top of that switch, for a
//   caller that wants neither the rows nor the panel. Both the cost with the
//   switch on and the cost with it off are asserted here as numbers rather
//   than left as a sentence in a comment.
//
// Nothing is attached: no rtnl, no netifd, no bus, no clock. The router below
// is two arrays.

import * as page from 'bm.wanbind.model.monitor_report';

import { check, report } from 'probe';

// ------------------------------------------------------------ the router

const SESSIONS = 6000;
const CLIENTS = 1999;

/** netifd's own numbers. IPRULE_PRIORITY_ADDR 10000 and
 * IPRULE_PRIORITY_ADDR_MASK 20000 are FIXED - six thousand interfaces carry six
 * thousand rules at 10000 and six thousand more at 20000 - while
 * IPRULE_PRIORITY_NW is 90000 + the interface index (`netifd-src/iprule.h:20-23`,
 * `netifd-src/interface-ip.c:170-185`). */
const NETIFD_ADDR = 10000;
const NETIFD_MASK = 20000;
const NETIFD_NW = 90000;

function wanAddress(i) {
	return sprintf('100.70.%d.%d', int(i / 250), (i % 250) + 1);
}

function clientAddress(i) {
	return sprintf('10.9.%d.%d', int(i / 250), (i % 250) + 1);
}

function ruleOf(o) {
	return {
		pref: o.pref,
		cidr: (type(o.cidr) == 'string') ? o.cidr : '',
		dst: (type(o.dst) == 'string') ? o.dst : '',
		table: o.table,
		action: 1,
		iif: '',
		oif: '',
		fwmark: 0
	};
}

let interfaces = [];
let rules = [];

// One stranger, read before everything this daemon writes and wide enough to
// cover every address it has placed. Written first so the sorted order has
// something that is not netifd's at the top of it.
push(rules, ruleOf({ pref: 4000, cidr: '10.9.0.0/16', table: 900 }));

for (let i = 0; i < SESSIONS; i++) {
	let table = 10000 + i;
	let addr = wanAddress(i);

	push(interfaces, {
		name: sprintf('p%04d', i),
		table: table,
		ipv4: { addr: addr, mask: 32 }
	});

	push(rules, ruleOf({ pref: NETIFD_ADDR, cidr: addr + '/32', table: table }));
	push(rules, ruleOf({ pref: NETIFD_NW + i, table: table }));
}

// THE SIX THOUSAND RULES AT PRIORITY 20000 ARE BUILT BACKWARDS, and that is the
// fixture doing its job rather than being untidy. Every one of them has the same
// priority and no source selector at all, so the table is the only field left to
// order them by - and if the array happened to arrive in table order, a key that
// had dropped the table entirely would still come out right and the assertion
// would be proving how the fixture was written. netlink does not promise table
// order either.
for (let i = SESSIONS - 1; i >= 0; i--)
	push(rules, ruleOf({ pref: NETIFD_MASK, dst: wanAddress(i) + '/32', table: 10000 + i }));

// This daemon's own: one instance's clients, every one of them over the first
// session's table.
for (let i = 0; i < CLIENTS; i++)
	push(rules, ruleOf({ pref: 40000 + i, cidr: clientAddress(i) + '/32', table: 10000 }));

check('the router holds twenty thousand rules', length(rules), 20000);
check('and six thousand routed interfaces', length(interfaces), SESSIONS);

let routes = [
	{ table: 254, dst: '', oif: 'eth1', gateway: '203.0.113.1', kind: 1, scope: 0 },
	{ table: 10000, dst: '', oif: 'pppoe-p0000', gateway: '100.123.0.1', kind: 1, scope: 0 }
];

let instances = [
	{ id: 'home', usable: true, rangeFrom: '', rangeTo: '',
	  rulePrefBase: 40000, catchAllPref: 50000, catchAllTable: 253 }
];

function ask(extra) {
	let asked = {
		rules: rules,
		routes: routes,
		band: { base: 19000, top: 19999 },
		local: { base: 18000, top: 18063 },
		instances: instances,
		bindings: [],
		assignments: [],
		interfaces: interfaces,
		collapse: false,
		reasons: false,
		limit: 0
	};

	for (let k in extra)
		asked[k] = extra[k];

	return page.report(asked);
}

// ------------------------------------------------------------ the counts

let flat = ask({ limit: 5000 });

check('every rule was read', flat.read, true);
check('and counted', flat.raw, 20000);
check('with every one of them on the page before it was sliced', flat.count, 20000);
// Stop an oversized reply before later calls can hide its failure behind OOM.
if (!check('a limit above the cap is answered at the cap, not at what was asked', length(flat.rules), 500))
	report();
check('and told that it was', flat.capped, true);

// netifd's three rules per interface are the router routing itself, so they
// collapse to one row each. Six thousand rows and this daemon's two thousand.
let collapsed = ask({ collapse: true, limit: 5000 });

check('collapsed, netifd is one row per interface', collapsed.count, SESSIONS + CLIENTS + 1);
check('while the number the kernel holds does not move', collapsed.raw, 20000);

// ------------------------------------------- the order, with no comparator

// Priority decides first, and the one rule below netifd's own numbers is at the
// top of the table.
let first = ask({ limit: 1 });

check('the lowest priority is read first', first.rules[0].pref, 4000);

// Then the source selector, as a string. Six thousand rules share priority
// 10000 and differ only in the address they carry.
let second = ask({ limit: 1, offset: 1 });

check('then the source selector, compared as a string', second.rules[0].cidr, '100.70.0.1/32');
check('at the priority netifd fixes for it', second.rules[0].pref, NETIFD_ADDR);

// And where the source is the same - six thousand destination rules, every one
// of them with no source at all - the table breaks the tie, which is the last
// field of the key and the last clause of the comparator it replaced.
let tied = ask({ limit: 1, offset: 1 + SESSIONS });

check('the destination rules come after the source rules', tied.rules[0].pref, NETIFD_MASK);
check('with no source selector between them', tied.rules[0].cidr, '');
check('so the table breaks the tie', tied.rules[0].table, 10000);
check('and the first of them is netifd doing its job', tied.rules[0].owner, 'netifd');

// -------------------------------------------------- the prose is the page's

let explained = ask({ limit: 500, reasons: true });

check('a page at the reason limit carries its sentences', length(explained.rules), 500);
check('every row has one', exists(explained.rules[499], 'reason'), true);
check('and none was omitted', explained.reasonsOmitted, false);

// The reason ceiling and the page ceiling are the same five hundred from R14,
// so a page wide enough to lose its sentences is a page nobody can ask for any
// more: `limit: 501` is clamped to 500 before `REASONS_LIMIT` is consulted.
// What used to be asserted here - one row past the limit and the whole page
// loses them - is unreachable, and this asserts the reachable half instead.
// `model/monitor_report.uc`'s own note on `REASONS_LIMIT` says why the guard
// is kept.
let wordy = ask({ limit: 501, reasons: true });

check('a limit past the cap still carries its sentences, because the cap is the reason ceiling too',
	exists(wordy.rules[0], 'reason'), true);
check('the page is answered at the cap', length(wordy.rules), 500);
check('and nothing was omitted, because nothing could be', wordy.reasonsOmitted, false);

// The cost of a page does not depend on where in the table it is: nineteen and
// a half thousand rules in, the same five hundred sentences are built and no
// others.
let late = ask({ limit: 500, offset: 19500, reasons: true });

// Index 19,500 of twenty thousand: one rule below netifd's numbers, six
// thousand at 10000, six thousand at 20000, this daemon's two thousand, and
// then the six thousand bare rules at 90000 + the interface index.
check('a page deep in the table starts at the row it was asked for',
	late.rules[0].pref, NETIFD_NW + 5500);
check('a page deep in the table is still a page', length(late.rules), 500);
check('with its sentences', exists(late.rules[0], 'reason'), true);
check('and nothing omitted', late.reasonsOmitted, false);
check('the count it is measured against is the whole table', late.count, 20000);

// --------------------------------------- the part that is not flat, by number

// `limit` slices the paged rows and nothing else. `tables` carries one entry
// per routing table any rule on the router names - six thousand sessions, the
// stranger's table, and the main table - and until 3.0.0 that travelled for a
// caller who asked for nothing more than one row.
//
// SO IT IS ASKED FOR FROM 3.0.0 AND NOT SENT BY DEFAULT (T84, O120,
// `bm/wanbind/model/monitor_report.uc:381-387`). It was going out on every
// page of every walk - ten pages of a five-thousand-session router carried the
// same few thousand rows ten times, about half a megabyte each, and past
// roughly nine thousand interfaces the reply crossed ubus's own message limit
// and the verb stopped working at all. `asked.tables === true`
// (`:389`, `wantTables`) is the switch: a caller that does not set it gets
// only the main table's own row (`bandsOnly ? [] : (wantTables ? numbers : [
// MAIN_TABLE ])`, `:739`) - which is the fixture below with no `tables: true`
// sent, `oneRow` - and a caller that does set it still pays the full
// six-thousand-plus cost this section was written to measure - `wanbind-
// rules.uc` and `wanbind/monitor_model.uc` both now ask for it too, because
// their own assertions read non-main table entries, and the switch is what
// makes that a choice instead of a given. Both numbers are asserted below,
// because the second one is the reason the switch exists at all.
let oneRow = ask({ limit: 1 });

check('one row was asked for', length(oneRow.rules), 1);
check('and no table entry travels beyond the main one unless tables is asked for',
	length(oneRow.tables), 1);

let oneRowWithTables = ask({ limit: 1, tables: true });

check('one row was asked for, with the panel too', length(oneRowWithTables.rules), 1);
check('and one table entry per routed table travels when tables:true is sent',
	length(oneRowWithTables.tables), SESSIONS + 2);

// Which is what `bands_only` is for: the readiness probe asks this every cycle
// over an SSH command line and reads the counts alone.
let counts = ask({ bands_only: true });

check('the counts are answered', counts.read, true);
check('the whole table is still counted', counts.raw, 20000);
check('but no row travels', length(counts.rules), 0);
check('and no table entry either', length(counts.tables), 0);
check('nor the main-table lookup', counts.main, null);

// ---------------------------------------------- the verdict over the table

// Counted over the whole table rather than over the page, because a reader
// looking for it in twenty thousand rows will not find it.
check('one rule outranks everything this daemon writes', flat.bands.outranking.count, 1);
check('measured against the lowest priority it numbers at', flat.bands.outranking.below, 19000);
check('and it is named', flat.bands.outranking.rules[0].text, 'from 10.9.0.0/16 lookup 900');
check('no stranger is inside one of this daemon\'s bands', flat.bands.foreign, 0);

report();
