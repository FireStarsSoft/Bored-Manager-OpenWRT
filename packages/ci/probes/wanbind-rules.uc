// Every rule on the router, and whose it is.
//
// The monitor exists because the fast sweep only ever filtered the rule table
// down to this package's own priority window - so a rule somebody else wrote
// could steer every packet on the router and appear on no surface at all. What
// it produces is a verdict and a sentence per rule, and both are worth testing
// for the same reason: a wrong verdict here does not break anything, it sends
// somebody to a console to delete a rule that was doing its job, or leaves them
// looking for a fault in the one place there is not one.
//
// The router below is the shape that made half of these cases obvious: 32 PPPoE
// sessions, each with a routing table of its own. netifd writes three rules per
// such interface without anybody asking, which is 96 rules, and a monitor that
// called them all strangers would bury the handful worth reading under a page
// of alarm about the router routing itself.

import { cursor } from 'uci';
import * as rtnl from 'rtnl';

import * as monitor from 'bm.wanbind.ctl.monitor';

import { check, report, says } from 'probe';

let uci = cursor();

// ------------------------------------------------------------------ the router

// Two uplinks and four PPPoE sessions, each with its own table, plus a LAN.
// Small enough to write out and large enough to have one of everything.
let interfaces = [
	{ name: 'lan', device: 'br-lan', l3Device: 'br-lan', table: null, ipv4: { addr: '10.9.0.1', mask: 24 } },
	{ name: 'WAN0', device: 'eth1', l3Device: 'eth1', table: 10000, ipv4: { addr: '203.0.113.10', mask: 24 } },
	{ name: 'p01', device: 'pppoe-p01', l3Device: 'pppoe-p01', table: 10001, ipv4: { addr: '100.70.1.1', mask: 32 } },
	{ name: 'p02', device: 'pppoe-p02', l3Device: 'pppoe-p02', table: 10002, ipv4: { addr: '100.70.1.2', mask: 32 } }
];

// The kernel's own three, netifd's three per routed interface, and then the
// rules this package and other people write.
let ruleset = [
	{ priority: 0, table: 255, action: 1 },
	{ priority: 32766, table: 254, action: 1 },
	{ priority: 32767, table: 253, action: 1 },

	// netifd, for WAN0: source, destination, and locally-generated. The third
	// carries no selector this dump can read - `ip rule show` prints `iif lo`
	// and netlink answers with nothing at all, which is why it is written here
	// exactly as the kernel hands it back.
	{ priority: 10000, src: '203.0.113.10/32', table: 10000, action: 1 },
	{ priority: 20000, dst: '203.0.113.10/24', table: 10000, action: 1 },
	{ priority: 90000, table: 10000, action: 1 },

	// And for one PPPoE session.
	{ priority: 10001, src: '100.70.1.1/32', table: 10001, action: 1 },
	{ priority: 20001, dst: '100.70.1.1/32', table: 10001, action: 1 },
	{ priority: 90001, table: 10001, action: 1 },

	// A one-to-one binding this daemon holds a section for.
	{ priority: 19000, src: '10.9.0.50/32', table: 10001, action: 1 },
	// One in the band that nothing claims - a binding somebody deleted, or one
	// an older Bored Manager module wrote without ever writing a section.
	{ priority: 19005, src: '10.9.0.51/32', table: 10002, action: 1 },

	// An instance: one seated client and the fail-closed catch-all beneath it.
	{ priority: 20500, src: '10.9.0.80/32', table: 10002, action: 1 },
	{ priority: 30000, src: '10.9.0.0/24', table: 253, action: 1 },

	// A LAN-local escape: this daemon's own, `to <LAN> lookup main`, numbered
	// from local_pref_base. It is read before every binding on purpose, so a
	// bound machine can still reach the printer beside it.
	{ priority: 18000, dst: '10.9.0.0/24', table: 254, action: 1 },

	// Somebody else's, low enough to decide, and wide enough to cover an
	// address this daemon has placed. This is the one the readiness card
	// exists to name.
	{ priority: 4000, src: '10.9.0.0/24', table: 10002, action: 1 },
	// The same, with no selector at all - it takes everything, so it takes
	// every bound address too. Over a table no interface owns, or it would
	// be netifd's by shape.
	{ priority: 4500, table: 900, action: 1 },
	// And one nobody needs to hear about: a stranger's rule, but consulted
	// after every priority this daemon writes.
	{ priority: 31000, src: '10.9.0.0/24', table: 10002, action: 1 },
	// WAN0's own address with a mask that is not WAN0's, over WAN0's table.
	// Everything about it says netifd except the one number that decides, so a
	// reader that checked the address and waved the mask through would call a
	// hand-written rule the router's own plumbing.
	{ priority: 31500, dst: '203.0.113.10/16', table: 10000, action: 1 },

	// Somebody else entirely, read before everything this daemon writes - and
	// pointing at a table that can actually answer, so it really does decide.
	{ priority: 5000, src: '10.9.0.99/32', table: 10002, action: 1 },
	// The same shape over a table with no default route. It has precedence and
	// no effect, which is a different sentence and a different thing to do
	// about it.
	{ priority: 5001, src: '10.9.0.98/32', table: 900, action: 1 }
];

rtnl.setRules(ruleset);
rtnl.setRulesReadable(true);

rtnl.setRoutes([
	// The router's own way out.
	{ family: 2, type: 1, oif: 'eth1', gateway: '203.0.113.1', table: 254 },
	{ family: 2, type: 1, oif: 'eth1', gateway: '203.0.113.1', table: 10000 },
	{ family: 2, type: 1, oif: 'pppoe-p01', gateway: '100.123.0.1', table: 10001 },
	{ family: 2, type: 1, oif: 'pppoe-p02', gateway: '100.123.0.2', table: 10002 },
	// The catch-all table: a blackholed default, which is a parked address.
	{ family: 2, type: 7, table: 253 },
	// Table 900 has no default at all, which is a different thing again.
	{ family: 2, type: 1, dst: '10.0.0.0/8', oif: 'eth1', table: 900 }
]);

// ---------------------------------------------------------------- the inputs

let instances = [
	{
		id: 'home', name: 'home', enabled: true, usable: true, reason: null,
		lan: 'lan', carrier: 'eth2', sticky: true, remap: true,
		rangeFrom: '', rangeTo: '', clientsPerWan: 1, slot: 0,
		rulePrefBase: 20000, catchAllPref: 30000, catchAllTable: 253,
		wanWarnUptime: 5, wanErrorGrace: 20, releaseGrace: 120
	}
];

let bindings = [
	{ id: 'desk', name: 'desk', enabled: true, usable: true, source: 'manual',
	  targetKind: 'ip', label: '10.9.0.50', ip: '10.9.0.50', wan: 'p01',
	  pref: 19000, table: 10001, state: 'bound', whenDown: 'hold' }
];

let assignments = [
	{ instance: 'home', mac: 'aa:bb:cc:00:00:01', ip: '10.9.0.80', host: 'desk2',
	  wan: 'p02', pref: 20500, table: 10002 }
];

function run(limit) {
	return monitor.report({
		limit: limit,

		// Every rule on its own line, with its sentence. The default is the
		// opposite of both - a page lists rules and explains the one somebody
		// clicks on - and the collapsing and the paging have their own block at
		// the foot of this file.
		collapse: false,
		reasons: true,

		// From 3.0.0 (T84, O120) the table panel travels only when asked for -
		// see the "counts alone" section below, where `bands_only` proves the
		// other side of the same switch. This file's own `tableAt()` calls read
		// non-main entries (10001, 253, 900), so it has to ask.
		tables: true,
		band: { base: 19000, span: 1000, top: 19999, usable: true, reason: null },
		local: { enabled: true, base: 18000, span: 64, top: 18063, usable: true, reason: null },
		instances: instances,
		bindings: bindings,
		assignments: assignments,
		interfaces: interfaces
	});
};

let out = run(0);

function owners(result) {
	let counts = {};
	for (let one in result.rules)
		counts[one.owner] = (type(counts[one.owner]) == 'int' ? counts[one.owner] : 0) + 1;
	return counts;
};

function rowAt(result, pref) {
	for (let one in result.rules) {
		if (one.pref == pref)
			return one;
	}
	return null;
};

function tableAt(result, table) {
	for (let one in result.tables) {
		if (one.table == table)
			return one;
	}
	return null;
};

// ------------------------------------------------------------- the verdicts

check('every rule is read', out.ok, true);
check('and the read succeeded', out.read, true);
check('all of them', out.count, length(ruleset));
check('nothing was capped', out.capped, false);

let byOwner = owners(out);

check('the kernel keeps its own three', byOwner.kernel, 3);
check('netifd is credited with its six', byOwner.netifd, 6);
check('the two in the one-to-one band are read as hand-placed', byOwner.manual, 2);
check('the seated client is the instance', byOwner.client, 1);
check('so is the fence beneath it', byOwner['catch-all'], 1);
check('and six rules belong to nobody here', byOwner.foreign, 6);
check('the address is right and the mask is not, so it is nobody familiar',
	rowAt(out, 31500).owner, 'foreign');
check('the LAN-local escape is this daemon\'s own', byOwner.local, 1);

check('the binding is named', rowAt(out, 19000).id, 'desk');
check('the client names its instance', rowAt(out, 20500).instance, 'home');
check('and the client is named too', rowAt(out, 20500).id, 'aa:bb:cc:00:00:01');
check('the catch-all names its instance', rowAt(out, 30000).instance, 'home');
check('and netifd rules name the interface', rowAt(out, 10001).id, 'p01');

// The rule that read as a stranger's on every router with a wired uplink.
//
// netifd puts the interface's own address in it and the interface's own mask on
// that address - `203.0.113.10/24`, not the `203.0.113.0/24` network it sits in
// - because `set_ip_source_policy` copies the address unmasked and the kernel
// stores what it was sent. A reader that knew only the `/32` spelling called it
// somebody else's work, and a reader that guessed at the network was as wrong
// in the other direction.
check('netifd\'s masked rule on a wired WAN is still netifd\'s', rowAt(out, 20000).owner, 'netifd');
check('and it names the interface it routes', rowAt(out, 20000).id, 'WAN0');
check('while a PPPoE peer keeps the /32 spelling', rowAt(out, 20001).owner, 'netifd');

// The third of netifd's three is the one worth pinning: `ip rule show` prints
// `iif lo` and the netlink dump carries no selector at all, so a reader that
// insisted on seeing the `iif` would call it a stranger's.
check('the rule with no readable selector is still netifd', rowAt(out, 90001).owner, 'netifd');
check('and it is not mistaken for a kernel rule', rowAt(out, 90001).owner != 'kernel', true);

// ------------------------------------------------------------- the selectors

check('a source rule reads as one', rowAt(out, 19000).selector, 'from 10.9.0.50/32');
check('a destination rule is not "everything"', rowAt(out, 20001).selector, 'to 100.70.1.1/32');
check('and a rule with nothing readable says so', rowAt(out, 90001).selector, 'everything');

// -------------------------------------------------------------- the sentences

says('a hand-placed binding is explained by name', rowAt(out, 19000).reason, /10.9.0.50/);
says('and says where its table leads', rowAt(out, 19000).reason, /pppoe-p01/);
says('and that it is decided before the main table', rowAt(out, 19000).reason, /before the main table/);

says('a binding nothing claims says the next pass removes it',
	rowAt(out, 19005).reason, /no binding section claims it/);

says('netifd rules are described as plumbing', rowAt(out, 10001).reason, /netifd wrote this/);
says('and named for the interface being routed', rowAt(out, 10001).reason, /p01/);

says('the kernel own three say they steer nothing', rowAt(out, 0).reason, /steers no address anywhere on its own/);

says('a foreign rule read first says it wins', rowAt(out, 5000).reason, /whatever any binding below claims/);
says('and admits nothing here claims it', rowAt(out, 5000).reason, /Nothing in this daemon/);
says('one over a table that cannot answer does not claim to win',
	rowAt(out, 5001).reason, /Nothing in this daemon/);
check('and is still nobody here', rowAt(out, 5001).owner, 'foreign');

// --------------------------------------------------------------- the tables

check('the main table is always described', tableAt(out, 254) != null, true);
check('and says where the router itself leaves by', tableAt(out, 254).device, 'eth1');
check('main is reported as such', out.main.device, 'eth1');
check('with its gateway', out.main.gateway, '203.0.113.1');

check('a WAN table leaves through its own device', tableAt(out, 10001).device, 'pppoe-p01');
check('and is marked as having a default', tableAt(out, 10001).hasDefault, true);
check('and not as unreachable', tableAt(out, 10001).unreachable, false);

// The three table states are three different facts, and a page that showed two
// of them the same way would say a parked address was working.
check('the catch-all table is unreachable', tableAt(out, 253).unreachable, true);
check('which is not the same as having a default', tableAt(out, 253).hasDefault, false);

check('a table with neither says so', tableAt(out, 900).hasDefault, false);
check('and is not called unreachable either', tableAt(out, 900).unreachable, false);

// ------------------------------------------------------------------ the caps

let few = run(3);

check('a capped read says how many there really are', few.count, length(ruleset));
check('and says it was capped', few.capped, true);
check('and returns only what was asked for', length(few.rules), 3);
// Sorted before capping, or the cap would drop exactly the rules that win.
check('keeping the ones the kernel reads first', few.rules[0].pref, 0);

// --------------------------------------------------- what outranks the daemon

// The count a readiness check reports, and the reason it is not arithmetic.
// Four rules here are read before anything this daemon writes; two of them
// could actually take traffic from an address it has placed, and two select
// single addresses it has never heard of. Saying "four rules outrank your
// bindings" would send somebody to delete rules that were deciding nothing.
check('two of the low rules could take a bound address',
	out.bands.outranking.count, 2);
check('measured against the lowest priority this daemon writes',
	out.bands.outranking.below, 19000);
check('the lowest is named first', out.bands.outranking.rules[0].pref, 4000);
check('written the way ip rule prints it',
	out.bands.outranking.rules[0].text, 'from 10.9.0.0/24 lookup 10002');
check('and a rule with no selector reads from all',
	out.bands.outranking.rules[1].text, 'from all lookup 900');
check('three samples at most, whatever the count',
	length(out.bands.outranking.rules) <= 3, true);

// The addresses this is measured against come off the rules themselves, not
// off the sections handed in: a rule inside the band this daemon numbers in is
// this daemon's whether or not a section still claims it, which is the whole
// reason the band exists. So emptying `bindings` proves nothing - the rules at
// 19000 and 19005 are still hand-placed and their addresses still count.
let unclaimed = monitor.report({
	limit: 0,
	collapse: false,
	reasons: false,
	band: { base: 19000, span: 1000, top: 19999, usable: true, reason: null },
	local: { enabled: true, base: 18000, span: 64, top: 18063, usable: true, reason: null },
	instances: instances,
	bindings: [],
	assignments: [],
	interfaces: interfaces
});

check('a rule in the band is still an address to protect', unclaimed.bands.outranking.count, 2);

// A router this daemon has not written to yet, which is the state a readiness
// check runs in. Nothing has been placed, so there is no address to measure
// against and preference alone decides for any rule not pinned to a wire.
// Answering "nothing outranks you" here would be true of the moment and
// useless as a warning.
//
// This is also where netifd is proved. Its own rules sit at 10000 and 10001 -
// below the band, selecting the interface's own address - and a classifier
// that lost their shape would report this router as having six strangers
// competing with bindings it does not have yet.
rtnl.setRules([
	{ priority: 0, table: 255, action: 1 },
	{ priority: 32766, table: 254, action: 1 },
	{ priority: 32767, table: 253, action: 1 },

	{ priority: 10000, src: '203.0.113.10/32', table: 10000, action: 1 },
	{ priority: 20000, dst: '203.0.113.10/24', table: 10000, action: 1 },
	{ priority: 90000, table: 10000, action: 1 },

	{ priority: 10001, src: '100.70.1.1/32', table: 10001, action: 1 },
	{ priority: 20001, dst: '100.70.1.1/32', table: 10001, action: 1 },
	{ priority: 90001, table: 10001, action: 1 },

	{ priority: 4000, src: '10.9.0.0/24', table: 10002, action: 1 },
	{ priority: 4500, table: 900, action: 1 },
	{ priority: 5000, src: '10.9.0.99/32', table: 10002, action: 1 },
	{ priority: 5001, src: '10.9.0.98/32', table: 900, action: 1 },
	{ priority: 31000, src: '10.9.0.0/24', table: 10002, action: 1 }
]);

let fresh = monitor.report({
	limit: 0,
	collapse: false,
	reasons: false,
	band: { base: 19000, span: 1000, top: 19999, usable: true, reason: null },
	local: { enabled: true, base: 18000, span: 64, top: 18063, usable: true, reason: null },
	instances: instances,
	bindings: [],
	assignments: [],
	interfaces: interfaces
});

check('with nothing placed, preference alone decides', fresh.bands.outranking.count, 4);
check('and the router routing itself is not among them', owners(fresh).netifd, 6);

rtnl.setRules(ruleset);

// ------------------------------------------------------- the counts alone

// What the readiness probe asks for, over an SSH command line, on every cycle.
//
// `limit` bounds the paged rows and nothing else. `tables` is its own switch
// since 3.0.0 (T84, O120, see `run()`'s own comment above) - a caller has to
// send `tables: true` to be sent one entry per routing table at all - but
// `bands_only` sits above that switch and answers neither the rows nor the
// panel, whatever else was asked for: the band counts are the only part this
// caller reads, however small a page or however loud a `tables: true` came
// with the request. Sent neither here, so both are 0/absent regardless.
let counts = monitor.report({
	bands_only: true,
	band: { base: 19000, span: 1000, top: 19999, usable: true, reason: null },
	local: { enabled: true, base: 18000, span: 64, top: 18063, usable: true, reason: null },
	instances: instances,
	bindings: bindings,
	assignments: assignments,
	interfaces: interfaces
});

check('the counts are answered', counts.read, true);
check('and the verdict with them', counts.bands.outranking.count, 2);
check('the rules the router holds are still counted', counts.raw, length(ruleset));
check('but no row travels', length(counts.rules), 0);
check('nor one table entry per routed interface', length(counts.tables), 0);
check('nor the main-table lookup', counts.main, null);

// ------------------------------------------------- no answer is not an empty router

rtnl.setRulesReadable(false);

let blind = run(0);

check('a dump that failed is not a router with no rules', blind.read, false);
check('and is not reported as a success', blind.ok, false);
check('with nothing invented to fill it', length(blind.rules), 0);
// The absence is the point: a caller that read a missing count as zero
// would call a router whose rule table would not answer a clean one.
check('and no verdict about what outranks it', exists(blind.bands, 'outranking'), false);

rtnl.setRulesReadable(true);

report();
