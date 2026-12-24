// Whose rule is this, asked with no router underneath the question.
//
// WHAT THIS ASKS THAT `wanbind-rules.uc` DOES NOT. That probe is the parity
// witness: it drives `bm.wanbind.monitor` through the flat file, which opens a
// netlink socket for both dumps, and every sentence it asserted before T57 it
// still asserts. This one imports `bm.wanbind.model.monitor_classify`,
// `monitor_reasons` and `monitor_report` and hands them arrays written out
// below, so it can see what the end-to-end road cannot:
//
//   THAT THEY ARE PURE. No fake, no rtnl, no bus, no cursor, no clock is
//   attached in this file. A reader that reached for one would raise here.
//   THAT `netifdShape` READS netifd's SECOND RULE AS A DESTINATION SELECTOR,
//   which is the one reading a real router insisted on. The golden vectors are
//   all three spellings at once - `from 203.0.113.10/32`, `to 100.70.1.1/32`,
//   `to 203.0.113.10/24` - plus the two that must NOT match: the network
//   address `to 203.0.113.0/24`, which netifd never writes and which the first
//   attempt at this fix matched, and the same address under a mask that is not
//   the interface's.
//   THAT THE OWNER ORDER IS THE ORDER. Every step of `classify` is asked with a
//   rule two steps would both claim, so a branch moved up or down reds here
//   rather than in a table somebody reads once a year.
//   THAT EACH SENTENCE IS BUILT FROM THE EVIDENCE. `opening`, `tableClause`,
//   `effect` and `offDefault` are asked one at a time, which is what lets
//   "this rule names a table that cannot answer" be distinguished from "this
//   rule takes the address off the default connection" - the distinction the
//   whole monitor exists to keep.
//   THAT THE PAGE IS A FUNCTION OF WHAT IT WAS HANDED. Both dumps come in as
//   arguments now, so `read:false` is asserted here for a handle that is not an
//   array at all, which is what a caller with a dead socket passes down.
//
// NO COMPARATOR is asserted here as an ORDER rather than as a grep - the grep
// is `scripts/check-layering.mjs`'s. What is asserted below is that the order
// the key produces is the order the comparator produced: priority, then the
// source selector as a string with the empty one first, then the table.

import * as classifier from 'bm.wanbind.model.monitor_classify';
import * as prose from 'bm.wanbind.model.monitor_reasons';
import * as page from 'bm.wanbind.model.monitor_report';
import { contains, intToIp, network } from 'bm.lib.ipv4';

import { check, report, says } from 'probe';

// ------------------------------------------------------------- the fixtures

/** One rule as `bm.api.rtnl.allRules()` normalises it: every key present. */
function ruleOf(o) {
	return {
		pref: o.pref,
		cidr: (type(o.cidr) == 'string') ? o.cidr : '',
		dst: (type(o.dst) == 'string') ? o.dst : '',
		table: o.table,
		action: (type(o.action) == 'int') ? o.action : 1,
		iif: (type(o.iif) == 'string') ? o.iif : '',
		oif: (type(o.oif) == 'string') ? o.oif : '',
		fwmark: (type(o.fwmark) == 'int') ? o.fwmark : 0
	};
}

/** One route as `bm.api.rtnl.routes()` normalises it. `kind` 1 is unicast, 7
 * unreachable - the two this file needs. */
function routeOf(o) {
	return {
		table: o.table,
		dst: (type(o.dst) == 'string') ? o.dst : '',
		oif: (type(o.oif) == 'string') ? o.oif : '',
		gateway: (type(o.gateway) == 'string') ? o.gateway : '',
		kind: (type(o.kind) == 'int') ? o.kind : 1,
		scope: 0
	};
}

// Two uplinks, two PPPoE sessions and a LAN. netifd writes three rules for each
// interface carrying a routing table of its own and none for the LAN, which is
// the arithmetic every count below rests on.
let interfaces = [
	{ name: 'lan', table: null, ipv4: { addr: '10.9.0.1', mask: 24 } },
	{ name: 'WAN0', table: 10000, ipv4: { addr: '203.0.113.10', mask: 24 } },
	{ name: 'p01', table: 10001, ipv4: { addr: '100.70.1.1', mask: 32 } },
	{ name: 'p02', table: 10002, ipv4: { addr: '100.70.1.2', mask: 32 } }
];

let rules = [
	// The kernel's own three.
	ruleOf({ pref: 0, table: 255 }),
	ruleOf({ pref: 32766, table: 254 }),
	ruleOf({ pref: 32767, table: 253 }),

	// netifd for the wired uplink: source, destination, locally-generated.
	ruleOf({ pref: 10000, cidr: '203.0.113.10/32', table: 10000 }),
	ruleOf({ pref: 20000, dst: '203.0.113.10/24', table: 10000 }),
	ruleOf({ pref: 90000, table: 10000 }),

	// And for one PPPoE session, where the same second rule is a /32.
	ruleOf({ pref: 10001, cidr: '100.70.1.1/32', table: 10001 }),
	ruleOf({ pref: 20001, dst: '100.70.1.1/32', table: 10001 }),
	ruleOf({ pref: 90001, table: 10001 }),

	// THE NETWORK ADDRESS, over the interface's own table. Everything about it
	// looks like netifd's second rule except the one thing that decides: netifd
	// puts the interface's ADDRESS in that rule, never the network it sits in.
	ruleOf({ pref: 21000, dst: '203.0.113.0/24', table: 10000 }),
	// The address, under a mask that is not the interface's.
	ruleOf({ pref: 31500, dst: '203.0.113.10/16', table: 10000 }),
	// netifd's own shape, at a priority inside this daemon's LAN-local band. A
	// local escape is `to <LAN> lookup main` and this looks up an interface's
	// table, so the band alone must not claim it.
	ruleOf({ pref: 18010, dst: '203.0.113.10/24', table: 10000 }),

	// A one-to-one binding with a section, and one in the band with none.
	ruleOf({ pref: 19000, cidr: '10.9.0.50/32', table: 10001 }),
	ruleOf({ pref: 19005, cidr: '10.9.0.51/32', table: 10002 }),

	// An instance: one seated client, one client inside its scope that the
	// planner has not named, and the fail-closed catch-all beneath both.
	ruleOf({ pref: 20500, cidr: '10.9.0.80/32', table: 10002 }),
	ruleOf({ pref: 20600, cidr: '10.9.0.81/32', table: 10002 }),
	ruleOf({ pref: 30000, cidr: '10.9.0.0/24', table: 253 }),

	// This daemon's LAN-local escape.
	ruleOf({ pref: 18000, dst: '10.9.0.0/24', table: 254 }),

	// A stranger's rule over the table a held binding is parked in.
	ruleOf({ pref: 40000, cidr: '10.9.0.90/32', table: 250 }),

	// Strangers: two that outrank everything and could take a placed address,
	// two that outrank and select an address nobody here has placed, and one
	// consulted after every priority this daemon writes.
	ruleOf({ pref: 4000, cidr: '10.9.0.0/24', table: 10002 }),
	ruleOf({ pref: 4500, table: 900 }),
	ruleOf({ pref: 5000, cidr: '10.9.0.99/32', table: 10002 }),
	ruleOf({ pref: 5001, cidr: '10.9.0.98/32', table: 900 }),
	ruleOf({ pref: 31000, cidr: '10.9.0.0/24', table: 10002 }),

	// A rule that answers the packet itself rather than looking anything up.
	ruleOf({ pref: 4600, cidr: '10.9.0.95/32', table: 0, action: 7 })
];

let routes = [
	routeOf({ table: 254, oif: 'eth1', gateway: '203.0.113.1' }),
	routeOf({ table: 10000, oif: 'eth1', gateway: '203.0.113.1' }),
	routeOf({ table: 10001, oif: 'pppoe-p01', gateway: '100.123.0.1' }),
	routeOf({ table: 10002, oif: 'pppoe-p02' }),
	// The catch-all table: unreachable, which is a parked address rather than a
	// broken one.
	routeOf({ table: 253, kind: 7 }),
	// Table 900 has a route and no default, which is a third thing again.
	routeOf({ table: 900, dst: '10.0.0.0/8', oif: 'eth1' })
];

let instances = [
	{ id: 'home', usable: true, rangeFrom: '', rangeTo: '',
	  rulePrefBase: 20000, catchAllPref: 30000, catchAllTable: 253 }
];

let bindings = [
	{ id: 'desk', ip: '10.9.0.50', wan: 'p01', pref: 19000, table: 10001, state: 'bound' },
	{ id: 'parked', ip: '10.9.0.60', wan: 'p02', pref: 19100, table: 250, state: 'held' }
];

let assignments = [
	{ instance: 'home', mac: 'aa:bb:cc:00:00:01', ip: '10.9.0.80',
	  wan: 'p02', pref: 20500, table: 10002 }
];

let band = { base: 19000, top: 19999 };
let local = { base: 18000, top: 18063 };

// `tables: true` IS PART OF THIS FIXTURE'S DEFAULT ASK, NOT AN EXTRA. From
// 3.0.0 (T84, O120, `bm/wanbind/model/monitor_report.uc:381-389`) the panel
// travels only when a caller sets `tables: true` - a caller that does not is
// handed the main table's row alone (`monitor_scale.uc` measures that switch
// itself, at scale). This file's own "tables and their roles" section below
// reads several non-main entries off `out.tables` (`tableAt(out, 10001)`,
// `tableAt(out, 253)`, `tableAt(out, 250)`, `tableAt(out, 900)`, and the
// number-order pair at the end of that section), so every fixture built
// through `ask()` asks for the panel the way a page that means to show it
// would, and `empty` and `explain()`'s two internal passes further down -
// which do not go through this helper - are the ones left to prove what a
// caller who does NOT ask for it gets.
function ask(extra) {
	let asked = {
		rules: rules,
		routes: routes,
		band: band,
		local: local,
		instances: instances,
		bindings: bindings,
		assignments: assignments,
		interfaces: interfaces,
		collapse: false,
		reasons: false,
		limit: 0,
		tables: true
	};

	for (let k in extra)
		asked[k] = extra[k];

	return page.report(asked);
}

let out = ask({ reasons: true });

function rowAt(result, pref) {
	for (let one in result.rules) {
		if (one.pref == pref)
			return one;
	}

	return null;
}

function tableAt(result, table) {
	for (let one in result.tables) {
		if (one.table == table)
			return one;
	}

	return null;
}

// ------------------------------------------------- netifdShape, on its own

// The three spellings netifd writes, and the two that look like the second one
// and are not. `netifdShape` is asked directly rather than through a verdict,
// because the classifier reaches it only after seven other branches have
// declined and a fixture that took a different road would prove nothing here.

let wired = { name: 'WAN0', address: '203.0.113.10', mask: 24 };
let peer = { name: 'p01', address: '100.70.1.1', mask: 32 };

check('the source rule is netifd\'s',
	classifier.netifdShape(ruleOf({ pref: 10000, cidr: '203.0.113.10/32', table: 10000 }), wired), true);
check('a PPPoE peer\'s destination rule keeps the /32 spelling',
	classifier.netifdShape(ruleOf({ pref: 20001, dst: '100.70.1.1/32', table: 10001 }), peer), true);
check('a wired uplink\'s destination rule carries the interface mask',
	classifier.netifdShape(ruleOf({ pref: 20000, dst: '203.0.113.10/24', table: 10000 }), wired), true);
check('and the rule with no readable selector at all is netifd\'s too',
	classifier.netifdShape(ruleOf({ pref: 90000, table: 10000 }), wired), true);
// The same rule out of a library that returns the name, which is `lo` and only
// ever `lo`: `set_ip_lo_policy` writes no other.
check('the same rule with its `iif lo` returned is still netifd\'s',
	classifier.netifdShape(ruleOf({ pref: 90000, table: 10000, iif: 'lo' }), wired), true);
check('a rule on another interface over that table is not',
	classifier.netifdShape(ruleOf({ pref: 90000, table: 10000, iif: 'wg0' }), wired), false);
check('nor is one leaving by an interface',
	classifier.netifdShape(ruleOf({ pref: 90000, table: 10000, iif: 'lo', oif: 'wg0' }), wired), false);

// The two vectors the corrected reading exists for. `set_ip_source_policy`
// copies `addr->addr` unmasked and sets `dest_mask = addr->mask`, so the
// network address is not a thing netifd ever writes - and a fixture written
// from the same guess as the reader would have agreed with it.
check('the network address is a stranger\'s, not netifd\'s',
	classifier.netifdShape(ruleOf({ pref: 21000, dst: '203.0.113.0/24', table: 10000 }), wired), false);
check('and so is the right address under the wrong mask',
	classifier.netifdShape(ruleOf({ pref: 31500, dst: '203.0.113.10/16', table: 10000 }), wired), false);
check('an interface with no address of its own claims no destination rule',
	classifier.netifdShape(ruleOf({ pref: 20000, dst: '203.0.113.10/24', table: 10000 }),
		{ name: 'WAN0', address: '', mask: 24 }), false);

// ------------------------------------------------------------ the verdicts

function owners(result) {
	let counts = {};

	for (let one in result.rules)
		counts[one.owner] = (type(counts[one.owner]) == 'int' ? counts[one.owner] : 0) + 1;

	return counts;
}

check('the page was read', out.read, true);
check('every rule is on it', out.count, length(rules));
check('and none of them was dropped', out.raw, length(rules));

let byOwner = owners(out);

check('the kernel keeps its own three', byOwner.kernel, 3);
check('netifd is credited with its seven', byOwner.netifd, 7);
check('the two in the one-to-one band are hand-placed', byOwner.manual, 2);
check('the seated client and the one inside the scope are both clients', byOwner.client, 2);
check('the fence beneath them is the instance\'s', byOwner['catch-all'], 1);
check('the LAN-local escape is this daemon\'s own', byOwner.local, 1);
check('a rule over a parked table is a stranger with a clue', byOwner.hold, 1);
check('and eight rules belong to nobody here', byOwner.foreign, 8);

let byNamedOwner = owners(ask({
	rules: map(rules, (one) => (one.pref >= 90000) ? { ...one, iif: 'lo' } : one)
}));

check('a library that returns `iif lo` still credits netifd with its seven', byNamedOwner.netifd, 7);
check('and adds no stranger', byNamedOwner.foreign, 8);

check('the network address is read as foreign', rowAt(out, 21000).owner, 'foreign');
check('so is the address under the wrong mask', rowAt(out, 31500).owner, 'foreign');
check('netifd\'s shape inside the LAN-local band is still netifd\'s',
	rowAt(out, 18010).owner, 'netifd');
check('because a local escape looks up main and this does not',
	rowAt(out, 18000).table, 254);

// ---------------------------------------------------------- the owner order

// Each of these is a rule two branches would claim, and the assertion is which
// one gets it. A branch moved up or down the function reds here.

// The kernel's three are matched on the whole triple, so an instance numbered
// onto one of them does not take the credit.
let collides = ask({
	instances: [ { id: 'home', usable: true, rangeFrom: '', rangeTo: '',
	               rulePrefBase: 20000, catchAllPref: 32767, catchAllTable: 253 } ]
});

check('an instance numbered onto the kernel\'s own rule does not take it',
	rowAt(collides, 32767).owner, 'kernel');

// A stamped priority is a section naming one rule; a band is a range of
// numbers. The stamped one is asked first and carries the section's name.
check('a stamped priority names its section', rowAt(out, 19000).id, 'desk');
check('and a rule in the band with no section is still hand-placed',
	rowAt(out, 19005).owner, 'manual');
check('with nothing to name', rowAt(out, 19005).id, '');

// An assignment is the planner naming the address, the priority and the WAN
// together, so it is asked before the scope is inferred from anything.
check('a seated client carries its MAC', rowAt(out, 20500).id, 'aa:bb:cc:00:00:01');
check('and the instance that seated it', rowAt(out, 20500).instance, 'home');
check('an address inside the scope with no assignment is still the instance\'s',
	rowAt(out, 20600).owner, 'client');
check('but it has no MAC to name', rowAt(out, 20600).id, '');

// The catch-all's own priority beats the client band it sits at the top of.
check('the catch-all is not read as one of its own clients',
	rowAt(out, 30000).owner, 'catch-all');
check('and it names its instance', rowAt(out, 30000).instance, 'home');

// A refused instance wrote nothing this pass, so where two could both claim an
// address the one still maintaining rules is the truer answer.
let twoInstances = ask({
	instances: [
		{ id: 'stale', usable: false, rangeFrom: '', rangeTo: '',
		  rulePrefBase: 20000, catchAllPref: 30000, catchAllTable: 253 },
		{ id: 'live', usable: true, rangeFrom: '', rangeTo: '',
		  rulePrefBase: 20000, catchAllPref: 30000, catchAllTable: 253 }
	],
	assignments: []
});

check('a usable instance is asked before a refused one', rowAt(twoInstances, 20600).instance, 'live');

// A range the operator asked for and the blocks the router is fencing both
// have to agree, so an address outside the range is not this instance's client.
let ranged = ask({
	instances: [ { id: 'home', usable: true, rangeFrom: '10.9.0.100', rangeTo: '10.9.0.200',
	               rulePrefBase: 20000, catchAllPref: 30000, catchAllTable: 253 } ],
	assignments: []
});

check('an address outside the instance range is not its client',
	rowAt(ranged, 20600).owner, 'foreign');

// With neither a range nor a catch-all installed, the priority band is all
// there is - and that is a real router, on the first pass after a restart.
// Refusing to attribute anything there would report every client rule the
// daemon had just written as somebody else's.
let unfenced = ask({
	instances: [ { id: 'home', usable: true, rangeFrom: '', rangeTo: '',
	               rulePrefBase: 20000, catchAllPref: 30001, catchAllTable: 253 } ],
	assignments: []
});

check('an instance whose catch-all is not installed yet still owns its clients',
	rowAt(unfenced, 20600).owner, 'client');
check('and names itself on them', rowAt(unfenced, 20600).instance, 'home');

// ------------------------------------------------------ tables and their roles

check('the main table is always described', tableAt(out, 254) != null, true);
check('and named for what it is', tableAt(out, 254).role, 'main');
check('a WAN table is named for the binding that points at it', tableAt(out, 10001).role, 'wan');
check('the instance catch-all table says so', tableAt(out, 253).role, 'catch-all');
check('and the table a held binding is parked in', tableAt(out, 250).role, 'hold');
check('a table this daemon knows nothing about has no role', tableAt(out, 900).role, '');

check('the catch-all table is unreachable', tableAt(out, 253).unreachable, true);
check('which is not the same as having a default', tableAt(out, 253).hasDefault, false);
check('a table with a route and no default has neither', tableAt(out, 900).hasDefault, false);
check('and is not called unreachable either', tableAt(out, 900).unreachable, false);
check('a table with a default names the device it leaves by', tableAt(out, 10001).device, 'pppoe-p01');
check('and the gateway when the dump gave one', tableAt(out, 10001).gateway, '100.123.0.1');
check('the main table is described as the router\'s way out', out.main.device, 'eth1');

check('the table list is in number order', out.tables[0].table, 250);
check('all the way up', out.tables[length(out.tables) - 1].table, 10002);

// -------------------------------------------------------- the sentence pieces

// Each half of a reason on its own, which is what lets "this rule has
// precedence" be told apart from "this rule has an effect".

check('a rule read before the main table says so',
	prose.orderClause(19000, 32766), 'that is before the main table is consulted');
check('and one read after it says that instead',
	prose.orderClause(40000, 32766), 'that is only after the main table has already been consulted');

let facts = classifier.routeFacts(routes);

says('a lookup rule opens by naming its table',
	prose.opening(ruleOf({ pref: 19000, cidr: '10.9.0.50/32', table: 10001 }), 'A', 'B'),
	/policy rule at priority 19000 sending it to table 10001/);
says('an unreachable rule opens by saying it looks up nothing',
	prose.opening(ruleOf({ pref: 4600, cidr: '10.9.0.95/32', table: 0, action: 7 }), 'A', 'B'),
	/answered unreachable by a rule at priority 4600, which looks up no table at all/);
says('a blackhole rule says it is dropped',
	prose.opening(ruleOf({ pref: 4601, table: 0, action: 6 }), 'A', 'B'), /is dropped by a rule/);
says('a prohibit rule says it is refused',
	prose.opening(ruleOf({ pref: 4602, table: 0, action: 8 }), 'A', 'B'), /is refused by a rule/);
says('an action this monitor does not know says so rather than guessing',
	prose.opening(ruleOf({ pref: 4603, table: 0, action: 42 }), 'A', 'B'),
	/whose action 42 this monitor does not recognise/);

says('a table with a way out is described by it',
	prose.tableClause(facts, 10001, 'this address', 'eth1'), /leaves through pppoe-p01 via 100.123.0.1/);
says('a table whose dump named no gateway names the device alone',
	prose.tableClause(facts, 10002, 'this address', 'eth1'), /Table 10002 leaves through pppoe-p02\./);
says('an unreachable table is a dead end rather than a way out',
	prose.tableClause(facts, 253, 'this address', 'eth1'),
	/answers every lookup with unreachable, so it is a dead end/);
says('a table with no default says the packet carries on, and where to',
	prose.tableClause(facts, 900, 'this address', 'eth1'),
	/carries on down the rule list - which, unless something below claims it, ends at the main table and leaves through eth1/);
says('and with no main device known, it stops at the honest half',
	prose.tableClause(facts, 900, 'this address', ''),
	/carries on down the rule list as though this rule had not matched\./);

check('a rule that looks up nothing stops the traffic',
	prose.effect(ruleOf({ pref: 4600, table: 0, action: 7 }), facts), 'stops');
check('a rule to the main table is the main table',
	prose.effect(ruleOf({ pref: 100, table: 254 }), facts), 'main');
check('a rule to an unreachable table parks it',
	prose.effect(ruleOf({ pref: 100, table: 253 }), facts), 'parked');
check('a rule to a table with a default takes it elsewhere',
	prose.effect(ruleOf({ pref: 100, table: 10001 }), facts), 'elsewhere');
check('and a rule to a table that cannot answer lets it through',
	prose.effect(ruleOf({ pref: 100, table: 900 }), facts), 'through');

says('going elsewhere is off the default connection',
	prose.offDefault('elsewhere', 'this address', 'X'), /is not on the router's default connection/);
says('parked is not reaching anything at all',
	prose.offDefault('parked', 'this address', 'X'), /is not reaching anything at all/);
says('stopped gets no route out of this rule',
	prose.offDefault('stops', 'this address', 'X'), /gets no route out of this rule at all/);
says('the main table puts it where it would have gone anyway',
	prose.offDefault('main', 'this address', 'X'), /exactly where it would have gone with no rule at all/);
// The claim this monitor must never make: a rule naming a table that cannot
// answer changes nothing, and saying it took the address off the default
// connection would be the failure wearing the answer's clothes.
says('and a table that cannot answer takes nothing off anything',
	prose.offDefault('through', 'this address', 'X'),
	/does not take this address off the default connection at all/);

check('a single-host rule is spoken of as an address',
	prose.subjectOf(ruleOf({ pref: 1, cidr: '10.9.0.50/32', table: 1 })).thing, 'this address');
check('a whole subnet is not',
	prose.subjectOf(ruleOf({ pref: 1, cidr: '10.9.0.0/24', table: 1 })).thing, 'anything in 10.9.0.0/24');
check('a rule with a selector and no source is described by it',
	prose.subjectOf(ruleOf({ pref: 1, dst: '10.9.0.0/24', table: 1 })).subject,
	'Traffic matching to 10.9.0.0/24');
check('and one with nothing readable is every packet nothing else matched',
	prose.subjectOf(ruleOf({ pref: 1, table: 1 })).subject,
	'Every packet no earlier rule has matched');

// -------------------------------------------------------------- the reasons

says('a hand-placed binding says who it was bound to', rowAt(out, 19000).reason, /bound by hand to p01/);
says('and says where its table leads', rowAt(out, 19000).reason, /pppoe-p01/);
// Which turns on `mainRulePref`, and on its reading `dst` as well as `cidr`: a
// LAN-local escape is `to <LAN> lookup main`, and a reader that asked only
// about the source took the first escape for the main-table rule and told every
// binding above it that it was consulted after main.
says('and that it is decided before the main table', rowAt(out, 19000).reason,
	/that is before the main table is consulted/);
says('a binding nothing claims says the next pass removes it',
	rowAt(out, 19005).reason, /no binding section claims it/);
says('netifd rules are described as plumbing', rowAt(out, 20000).reason, /netifd wrote this/);
says('and named for the interface being routed', rowAt(out, 20000).reason, /WAN0 being routed/);
says('the kernel\'s own three say they steer nothing',
	rowAt(out, 0).reason, /steers no address anywhere on its own/);
says('and name the table the way ip rule does', rowAt(out, 0).reason, /the local table \(255\)/);
says('a seated client names the instance and the WAN',
	rowAt(out, 20500).reason, /instance home seated aa:bb:cc:00:00:01 on p02/);
says('the catch-all says what it is for',
	rowAt(out, 30000).reason, /the rule every client it has not given a WAN of its own falls through to/);
says('and a catch-all that dead-ends is doing its job',
	rowAt(out, 30000).reason, /would not be unbound - it would be sharing the router's own connection/);
says('the LAN-local escape explains why a bound machine still reaches its printer',
	rowAt(out, 18000).reason, /can still reach the network beside it/);
says('a rule over a parked table says somebody else wrote it',
	rowAt(out, 40000).reason, /No section here claims this rule/);
says('and that the table it names parks rather than routes',
	rowAt(out, 40000).reason, /has parked this address rather than routed it/);
says('a stranger read first says it wins',
	rowAt(out, 5000).reason, /whatever any binding below claims/);
says('one over a table that cannot answer does not claim to win',
	rowAt(out, 5001).reason, /as it stands it takes nothing away from them/);
says('and one read after everything says when it decides',
	rowAt(out, 31000).reason, /only after every priority this daemon writes/);

// A held binding parks the address rather than letting it out over a connection
// nobody chose, and the sentence says so in those words.
let heldRow = ask({
	reasons: true,
	bindings: [ { id: 'desk', ip: '10.9.0.50', wan: 'p01', pref: 19000, table: 250, state: 'held' } ]
});

says('a held binding is parked rather than bound', rowAt(heldRow, 19000).reason,
	/the one-to-one binding desk is held, which parks the address/);

// ------------------------------------------------- what outranks the daemon

// Four rules here are read before anything this daemon writes. Two of them
// could take traffic from an address it has placed; two select single addresses
// it has never heard of, and one of those two answers the packet itself.
check('the rules that could take a placed address are counted',
	out.bands.outranking.count, 2);
// The one-to-one band's base, not the LAN-local band's: `low` is the lowest
// priority a BINDING is numbered at, and the escapes below it are this daemon's
// own rules rather than something it is protecting.
check('measured against the lowest priority this daemon writes',
	out.bands.outranking.below, 19000);
check('the lowest is named first', out.bands.outranking.rules[0].pref, 4000);
check('written the way ip rule prints it',
	out.bands.outranking.rules[0].text, 'from 10.9.0.0/24 lookup 10002');
check('and a rule with no selector at all reads from all',
	out.bands.outranking.rules[1].text, 'from all lookup 900');
check('three samples at most, whatever the count',
	length(out.bands.outranking.rules) <= 3, true);

check('an unreachable rule is printed as one',
	classifier.printedRule(ruleOf({ pref: 4600, cidr: '10.9.0.95/32', table: 0, action: 7 })),
	'from 10.9.0.95/32 unreachable');
check('and a reserved table by its name', classifier.printedRule(ruleOf({ pref: 1, table: 254 })),
	'from all lookup main');

// A rule this daemon did not write, inside a band it numbers in. The one thing
// on the page always worth knowing about, counted over the whole table.
check('a stranger inside one of this daemon\'s bands is counted', out.bands.foreign, 1);

// ------------------------------------------------------- the page, and only it

let paged = ask({ limit: 5, reasons: true });

check('a page carries what was asked for', length(paged.rules), 5);
check('and says how many there really are', paged.count, length(rules));
check('and that it was capped', paged.capped, true);
// Sorted before capping, or the cap drops exactly the rules that win.
check('keeping the ones the kernel reads first', paged.rules[0].pref, 0);

let deep = ask({ limit: 3, offset: 1, reasons: true });

check('an offset page starts where it was asked to', deep.rules[0].pref, 4000);
check('and reports the offset back', deep.offset, 1);

// Reasons are for the page and nothing else: a caller asking for two thousand
// rows with sentences is asking for a megabyte, which is the ubus message limit
// rather than a page.
let noReasons = ask({ reasons: false });

check('a page without reasons carries none', exists(noReasons.rules[0], 'reason'), false);
check('and does not claim any were omitted', noReasons.reasonsOmitted, false);
check('a page with reasons carries one per row', exists(out.rules[0], 'reason'), true);

// netifd's rules per interface become one row, because they are the router
// routing itself and there is nothing to decide about them individually.
let collapsed = ask({ collapse: true });

check('netifd\'s rules collapse to one row per interface',
	owners(collapsed).netifd, 2);
// Four for WAN0, because the netifd-shaped rule inside the LAN-local band is
// WAN0's as well - the row counts what the classifier attributed, not what a
// priority looks like.
check('the collapsed row counts what it stands for', rowAt(collapsed, 10000).count, 4);
check('and names the priorities it swallowed', length(rowAt(collapsed, 10000).prefs), 4);
check('the row says so instead of a selector', rowAt(collapsed, 10000).selector, '4 rules for WAN0');
check('the rule count the kernel holds is unchanged by collapsing',
	collapsed.raw, length(rules));
check('while the paged count is not', collapsed.count < length(rules), true);

// What the readiness probe asks for, over an SSH command line, every cycle.
let counts = ask({ bands_only: true });

check('the counts are answered', counts.read, true);
check('with the verdict beside them', counts.bands.outranking.count, 2);
check('the rules the router holds are still counted', counts.raw, length(rules));
check('but no row travels', length(counts.rules), 0);
check('nor one table entry per routed interface', length(counts.tables), 0);
check('nor the main-table lookup', counts.main, null);

// --------------------------------------------- the order, with no comparator

// The key has to answer the same question the comparator answered: priority
// first, then the source selector as a string with the empty one first, then
// the table. The three rules below share a priority and differ in exactly one
// field each.
let ordered = page.report({
	rules: [
		ruleOf({ pref: 7000, cidr: '10.9.0.50/32', table: 30 }),
		ruleOf({ pref: 7000, table: 20 }),
		ruleOf({ pref: 7000, table: 10 }),
		ruleOf({ pref: 7000, cidr: '10.9.0.5/32', table: 40 }),
		ruleOf({ pref: 6000, cidr: '10.9.0.99/32', table: 50 })
	],
	routes: [],
	band: band, local: local, instances: [], bindings: [], assignments: [],
	interfaces: [], collapse: false, reasons: false, limit: 0
});

check('priority decides first', ordered.rules[0].pref, 6000);
check('a rule with no source comes before one with a source', ordered.rules[1].table, 10);
check('and the table breaks the tie between two of those', ordered.rules[2].table, 20);
// `10.9.0.5/32` before `10.9.0.50/32`: they diverge at the `/`, which is below
// a digit, exactly as the string comparison this replaced had it.
check('then the source selector, compared as a string', ordered.rules[3].cidr, '10.9.0.5/32');
check('shorter first where one is a prefix of the other', ordered.rules[4].cidr, '10.9.0.50/32');

// Eleven rules that share a priority, a source selector and a table, and
// differ only in a destination the key does not carry. The index is what
// decides between them, and it is zero-padded so the eleventh does not come
// out between the first and the second.
let tied = [];

for (let i = 1; i <= 11; i++)
	push(tied, ruleOf({ pref: 22000, dst: sprintf('10.0.0.%d/32', i), table: 10000 }));

let byIndex = page.report({
	rules: tied, routes: [], band: band, local: local,
	instances: [], bindings: [], assignments: [], interfaces: []
});

check('rules the key cannot tell apart keep the order they arrived in',
	byIndex.rules[1].dst, '10.0.0.2/32');
check('the eleventh among them is still the eleventh', byIndex.rules[10].dst, '10.0.0.11/32');

// A caller writing its own fixture can put anything in the array, and reaching
// into it for a `cidr` would be a page that cannot say what is wrong with
// itself - so anything that is not an object is dropped.
//
// AN ARRAY AND NOT A STRING, and that is the assertion rather than the fixture
// being lazy: a string kept past this guard raises inside the key builder, and
// a probe that raises says nothing at all about which guard was removed. An
// array reaches the end and is counted, so a plant can be watched doing it.
let junk = page.report({
	rules: [ ruleOf({ pref: 100, table: 10 }), [ 1, 2 ] ],
	routes: [], band: band, local: local,
	instances: [], bindings: [], assignments: [], interfaces: []
});

check('a non-object in the rule array is dropped rather than reached into',
	junk.count, 1);

// A pure function does not reorder its argument.
let handed = [
	ruleOf({ pref: 9000, table: 11 }),
	ruleOf({ pref: 1000, table: 12 })
];

page.report({ rules: handed, routes: [], band: band, local: local,
	instances: [], bindings: [], assignments: [], interfaces: [] });

check('the array the caller handed over is still in the caller\'s order',
	handed[0].pref, 9000);

// -------------------------------------------- no answer is not an empty router

// Both dumps come back null when the netlink socket cannot answer, and the
// difference between that and an empty router is the difference between "ask
// again in a moment" and "somebody has flushed every rule on this box".
let blindRules = ask({ rules: null });

check('a rule dump that did not answer is not a router with no rules', blindRules.read, false);
check('and is not reported as a success', blindRules.ok, false);
check('with nothing invented to fill it', length(blindRules.rules), 0);
check('and no verdict about what outranks it', exists(blindRules.bands, 'outranking'), false);

let blindRoutes = ask({ routes: null });

check('a route dump that did not answer is the same answer', blindRoutes.read, false);

// A model is handed whatever a caller has, and nothing is a thing a caller has.
let nothing = page.report(null);

check('asked nothing at all, it says it read nothing', nothing.read, false);
check('rather than raising', nothing.ok, false);

// An empty router IS an empty router, and that is a different answer again.
let empty = page.report({ rules: [], routes: [], band: band, local: local,
	instances: [], bindings: [], assignments: [], interfaces: [] });

check('a router with no rules was still read', empty.read, true);
check('and holds none', empty.count, 0);
check('with the main table described anyway', length(empty.tables), 1);

// ------------------------------------------------------------- explain()

function explain(pref, table) {
	return page.explain({
		pref: pref, table: table,
		rules: rules, routes: routes, band: band, local: local,
		instances: instances, bindings: bindings, assignments: assignments,
		interfaces: interfaces
	});
}

let one = explain(19000, 10001);

check('one rule is found', one.found, true);
check('and it is the one asked for', one.rule.pref, 19000);
says('carrying the sentence the page did not', one.rule.reason, /bound by hand to p01/);

let missing = explain(19001, 10001);

check('a rule nothing matches is not found', missing.found, false);
check('and that is not a refusal', missing.ok, true);
check('with no rule invented for it', missing.rule, null);

let unread = page.explain({ pref: 19000, table: 10001, rules: null, routes: routes });

check('and a dump that did not answer is not a rule that is not there', unread.read, false);
check('nor a find', unread.found, false);

// --------------------------------------------------- filter and sort [T64]

// `owner` is one of the seven columns `bm.model.paging.window` is asked to
// search, and `manual` matches nothing but the two hand-placed rows
// (`byOwner.manual` above) - `19000`, which also carries an id, and `19005`,
// which does not, so a match on the OWNER field is being asserted and not a
// match on `id` by accident.
let filtered = ask({ filter: 'manual' });

check('a filter narrows the rows to the ones that match', length(filtered.rules), 2);
check('and count stays the row total from before the filter', filtered.count, length(rules));
check('filteredCount is not on an unpaged reply, filtered or not',
	exists(filtered, 'filteredCount'), false);
check('nor is sort', exists(filtered, 'sort'), false);

// `filteredCount` and `sort` are added for a caller who asked to page, and for
// no other reason - the row selection above already narrowed with `paged`
// nowhere in the request, so this is a second call rather than a re-check of
// the first one.
let filteredPaged = ask({ filter: 'manual', paged: true });

check('filteredCount appears once the caller asked to page', filteredPaged.filteredCount, 2);
check('the rows themselves are the same two', length(filteredPaged.rules), 2);
check('and sort echoes back empty when none was asked', filteredPaged.sort, '');

// A caller that asked to page and named neither filter nor sortKey still gets
// `filteredCount` - equal to `count`, because nothing was narrowed away.
let pagedBare = ask({ paged: true });

check('filteredCount with nothing narrowed equals count', pagedBare.filteredCount, pagedBare.count);
check('and the row selection is untouched', length(pagedBare.rules), length(rules));

// `sortKey`/`descending` is the split form `bm.model.paging.normalize` hands
// this model - the `-pref` a caller types on `bmwan rules --sort -pref` or
// sends as `sort:'-pref'` becomes exactly this pair before it ever reaches
// `report()`. 90001 is the highest `pref` in the fixture (the PPPoE session's
// locally-generated rule), so a caller asking for it descending sees it first.
let sortedDesc = ask({ sortKey: 'pref', descending: true, paged: true });

check('sort -pref reverses the order', sortedDesc.rules[0].pref, 90001);
check('and says so back', sortedDesc.sort, '');

// `capped` is measured against the NARROWED list, not the whole table: two
// rows match `manual` and asking for one of them is a capped page of two,
// where asking for both is not - a page measuring `capped` against `count`
// (25 rows) would never say either of these truthfully.
let narrowCapped = ask({ filter: 'manual', limit: 1, paged: true });

check('capped is measured against the narrowed list', narrowCapped.capped, true);
check('with one row shown', length(narrowCapped.rules), 1);

let narrowWhole = ask({ filter: 'manual', limit: 2, paged: true });

check('and is not capped once the whole narrowed list fits', narrowWhole.capped, false);

// With neither `filter` nor `sortKey` a real string, the code path this block
// added never runs at all - so a request naming them as empty strings is
// byte-for-byte the same reply as one that never named them, `%J` and all.
let bare = ask({});
let explicitlyEmpty = ask({ filter: '', sortKey: '', descending: false, sort: '', paged: false });

check('an absent filter and sort is byte-identical to explicit empty ones',
	sprintf('%J', bare), sprintf('%J', explicitlyEmpty));

// ------------------------------------ who wrote how much, and where (T80)

// `owners` and `occupancy` ride the gate `filteredCount` rides: a caller naming
// none of the four paging keys - `bmwan rules`, the readiness probe - gets the
// reply it always got, which the byte-for-byte check above holds it to.
check('owners is not on an unpaged reply', exists(bare, 'owners'), false);
check('nor is occupancy', exists(bare, 'occupancy'), false);

function countOf(result, owner) {
	for (let one in result.owners) {
		if (one.owner == owner)
			return one.rules;
	}

	return null;
}

function instanceUse(result, id) {
	for (let one in result.occupancy.instances) {
		if (one.id == id)
			return one;
	}

	return null;
}

// One row on the page, and every rule in the counts.
let tally = ask({ paged: true, limit: 1 });

check('owners answers all eight, in the contract\'s order',
	join(',', map(tally.owners, (one) => one.owner)), 'manual,client,catch-all,hold,netifd,local,kernel,foreign');

let summed = 0;

for (let one in tally.owners)
	summed += one.rules;

check('every rule the kernel holds is counted exactly once, whatever the page carries', summed, tally.raw);
check('netifd is credited with its seven', countOf(tally, 'netifd'), 7);
check('the hand-placed pair are this daemon\'s', countOf(tally, 'manual'), 2);
check('the rule over a parked table is counted as a hold', countOf(tally, 'hold'), 1);
check('and the eight strangers as foreign', countOf(tally, 'foreign'), 8);

// Collapsing netifd's three into one row is a page's business, not the count's.
let tallyCollapsed = ask({ paged: true, collapse: true });

check('collapsing netifd\'s rules into rows does not change what is counted',
	countOf(tallyCollapsed, 'netifd'), 7);

// Nor is a filter: the counts are the router's, the rows are the reader's.
let tallyFiltered = ask({ paged: true, filter: 'manual' });

check('a filter narrows the rows', length(tallyFiltered.rules), 2);
check('and not the counts', countOf(tallyFiltered, 'foreign'), 8);

// The fixture's three bands: the hand-placed one, the LAN-local one, and the one
// instance's client range, which ends just under its catch-all.
check('every instance band is measured, in the order bands lists them',
	join(',', map(tally.occupancy.instances, (one) => one.id)), 'home');

let directUse = tally.occupancy.direct;

check('the hand-placed band is as wide as it was configured', directUse.span, 1000);
check('with its two bindings in it', directUse.ours, 2);
check('and nobody else', directUse.others, 0);

let localUse = tally.occupancy.local;

check('the LAN-local band is sixty-four wide', localUse.span, 64);
check('and holds its one escape', localUse.ours, 1);
check('beside netifd\'s rule that sits in it, which is somebody else\'s', localUse.others, 1);

let homeUse = instanceUse(tally, 'home');

check('an instance band runs from its base to just under its catch-all', homeUse.span, 10000);
check('its two clients are its own', homeUse.ours, 2);
// 20000 and 20001 are netifd's destination rules and 21000 is the stranger
// `bands.foreign` counts: three priorities somebody else holds.
check('and the three priorities somebody else holds are counted apart', homeUse.others, 3);

// A priority two rules share is taken once. netifd's shape at the seated
// client's own priority sorts before the client's rule (no source selector
// sorts first), so a count that let the first rule decide would call the
// client's priority somebody else's.
let crowded = [];

for (let one in rules)
	push(crowded, one);

push(crowded, ruleOf({ pref: 20500, dst: '203.0.113.10/24', table: 10000 }));

let sharedUse = instanceUse(ask({ paged: true, rules: crowded }), 'home');

check('a priority one of ours shares with somebody else\'s is ours', sharedUse.ours, 2);
check('and is not counted a second time as theirs', sharedUse.others, 3);

let appFull = ask({ app_view: true, paged: true, collapse: true, tables: true });
let appOne = ask({ app_view: true, paged: true, collapse: true, tables: true, limit: 1, filter: 'foreign' });
check('app rules exclude kernel rows before paging', length(filter(appFull.rules, (row) => row.owner == 'kernel')), 0);
check('app total counts non-kernel rows, not the current page', appOne.count, appFull.count);
check('app summary is independent of the filter/window', sprintf('%J', appOne.appSummary), sprintf('%J', appFull.appSummary));
check('first filtered foreign rule is the overlapping low rule', appOne.rules[0].pref, 4000);
check('its managed client can be outside this page', appOne.rules[0].outranksModule, true);
check('table facts are bounded to this page plus main', length(appOne.tables), 2);
let unrelated = ask({ app_view: true, paged: true, filter: '5000', limit: 1 });
check('an unrelated low source does not gain the outranking badge', unrelated.rules[0].outranksModule, false);

// The source index must agree with a plain prefix walk, including the unsigned
// IPv4 boundary. These inputs are deliberately unordered and contain duplicates.
let sourceHosts = ['255.255.255.255', '10.9.0.255', '0.0.0.0', '128.0.0.1',
	'10.9.0.0', '10.9.0.255', '127.255.255.255'];
let sourceCopy = sprintf('%J', sourceHosts);
let sourceHas = classifier.sourceMatcher(sourceHosts);
check('source index leaves caller order and duplicates untouched', sprintf('%J', sourceHosts), sourceCopy);
for (let vector in [
	['10.9.0.255/32', true], ['10.9.0.254/32', false], ['10.9.0.254/31', true],
	['10.8.255.255/32', false], ['10.9.1.0/24', false], ['10.9.0.99/24', true],
	['128.0.0.0/1', true], ['255.255.255.255/32', true], ['0.0.0.0/32', true],
	['10.9.0.0/0', true], ['10.9.0.0/33', false], ['999.9.0.0/8', false], ['bad', false]
]) check('indexed source prefix '+vector[0], sourceHas(ruleOf({cidr:vector[0]})), vector[1]);
check('an empty source index cannot match a source prefix', classifier.sourceMatcher([])(ruleOf({cidr:'0.0.0.0/0'})), false);
check('a bare rule still applies with no managed source', classifier.sourceMatcher([])(ruleOf({})), true);
check('an input-interface-only rule is still excluded', sourceHas(ruleOf({iif:'wg0'})), false);
check('an output-interface-only rule is still excluded', sourceHas(ruleOf({oif:'wg0'})), false);
check('source plus interface retains its conservative match', sourceHas(ruleOf({cidr:'10.9.0.0/24',iif:'wg0'})), true);
let agreed = true, compared = 0;
for (let bits in [0, 1, 8, 16, 24, 31, 32]) {
	for (let ip in ['0.0.0.1','10.9.0.99','10.9.1.0','127.255.255.255','128.0.0.0','255.255.255.255']) {
		let want = false, block = network(ip, bits);
		for (let host in sourceHosts) if (contains(block, host)) want = true;
		agreed = agreed && sourceHas(ruleOf({cidr:ip+'/'+bits})) === want;
		compared++;
	}
}
check('indexed lookup agrees with 42 independent prefix walks', agreed && compared==42, true);
let manySources = [];
for (let i=4999; i>=0; i--) push(manySources, intToIp(167772160+i*2));
let manyHas = classifier.sourceMatcher(manySources), exact = true;
for (let i=0; i<10000; i++) exact = exact && manyHas(ruleOf({cidr:intToIp(167772160+i)+'/32'})) === (i%2==0);
check('5000 indexed hosts preserve every occupied and empty adjacent address', exact, true);

report();
