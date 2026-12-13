// The scale rows: dumps-per-pass, dumps-per-ceiling, page cost and a restart,
// each measured at 500, 2000 and 5000 PPPoE sessions on the fake netifd.
//
// T65, against Design §8's ctl row [F16, P15]: a pass over a filled store
// costs exactly two rule dumps whatever the instance count; the startup
// netifd read succeeds once below `dump_max` and is refused once above it,
// and neither road costs a second dump on any later pass; a page of fifty
// rows costs the same whether it starts at the top of the list or the
// bottom; and a restart above the ceiling answers with no evidence and seats
// nobody until the audit has swept the whole router, then comes back to
// exactly where it left off.
//
// THE FIXTURE IS `packages/ci/fakes/scale.uc`'s, the same one
// `wanbind-scale.uc` and `wanbind/ctl_pass.uc` build a router out of - five
// hundred boring PPPoE sessions rather than four interesting ones, because
// the question here is not whether the arithmetic is right, it is whether a
// reading that is taken once stays taken once as the router gets big.
//
// FOUR ROWS, TWO FIXTURES. The first row (dumps-per-pass) is its own small
// setup at five hundred sessions, because it needs the instance count to
// change (one, then eight) while N holds still - the opposite of what every
// other row needs. The other three rows share one instance pair - `home` on
// `lan`, `rst` on `guest` - and sixty hand-placed bindings, held fixed while
// only the netifd session count grows underneath them.
//
// A [N4] drop-and-refill and a pool WAN's zero-dump `interface.down` are
// `wanbind/ctl_wans.uc`'s own rows already, cited there rather than repeated
// here. The remap-after-restart coalescer promised for [P6] is T66's; this
// file's own restart row is the one that does not need it, and says so where
// it stops.
//
// EVERY LOOP HERE ACCUMULATES RATHER THAN ASSERTS INSIDE ITSELF, so that the
// five-thousand-session row costs one `check()` per claim and not one per
// session - the runtime budget this file is written against is sixty seconds
// on the WSL rig, and a `check()` inside a five-thousand-iteration loop would
// spend most of that printing.

import { cursor } from 'uci';
import { seed } from 'fs';

import * as rtnl from 'rtnl';
import * as scale from 'scale';
import * as uciLib from 'uci';

import { DEFAULT_LEASE_FILE } from 'bm.api.dnsmasq';

import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as prepareCtl from 'bm.wanbind.ctl.prepare';
import * as bindCtl from 'bm.wanbind.ctl.bind';
import * as bindCheckCtl from 'bm.wanbind.ctl.bind_check';
import * as seatsCtl from 'bm.wanbind.ctl.seats';

import { check, report, says } from 'probe';

const PACKAGE = 'bm_wanbind';

// The ceiling every "above/below" claim in this file is measured against.
// Five hundred sessions sit under it, two and five thousand sit over it - the
// same shape `agent/ctl_metrics.uc`'s own "ZERO DUMPS ABOVE DUMP_MAX" row
// pins it with, read from `bm_agent.main.dump_max` the way `api/netifd.uc`'s
// `dumpMax()` always has.
const CEILING = 1000;

// How many audit ticks a loop below will drive before giving up rather than
// spinning for ever if the store never turns complete - generous over the
// roughly hundred a five-thousand-session sweep at fifty names a tick needs.
const TICK_BUDGET = 250;

let uci = cursor();

// ---------------------------------------------------------------------------
// One lease line in dnsmasq's own format, and a run of them starting at an
// index that never collides with the sixty hand-placed bindings below -
// those are built from index 0 upward by `scale.manualSections`, so every
// lease here starts at 60. A binding and a lease sharing one address would
// have the instance leave that client alone as already reserved, which is
// the wrong number for a page that is supposed to hold at least fifty seats.
function leaseLine(index) {
	return sprintf('1893456000 %s %s client%03d *', scale.clientMac(index), scale.clientAddress(index), index);
}

function buildLeases(fromIndex, count) {
	let lines = [];

	for (let i = fromIndex; i < fromIndex + count; i++)
		push(lines, leaseLine(i));

	push(lines, '');

	return join('\n', lines);
}

// Drive the audit until the store turns complete, or until `budget` ticks
// have passed without it - the second arm is what keeps a defect that never
// completes the sweep from hanging this probe rather than failing it.
function driveAudit(budget) {
	let ticks = 0;

	while (!wansCtl.complete() && ticks < budget) {
		wansCtl.tick();
		ticks++;
	}

	return ticks;
}

// Which client is on which WAN, sorted by MAC - not the row `assignments()`
// answers. `assignedAt` is stamped fresh by `engine.bind` on every call that
// places a client, restored from a persisted sticky choice after a restart
// included, so a raw row-for-row comparison across one would read every
// client as having moved on the strength of a new timestamp alone. What
// "moved" has to mean here is a different WAN, or a different client on the
// one it had - so that is the whole of what this keeps.
function seatMap(reply) {
	let out = [];

	for (let row in reply.assignments)
		push(out, { mac: row.mac, wan: row.wan });

	sort(out, (a, b) => (a.mac < b.mac) ? -1 : ((a.mac > b.mac) ? 1 : 0));

	return out;
}

// ===========================================================================
// ROW 1 - a pass over a filled store costs exactly two rule dumps, whatever
// the instance count, at five hundred sessions.
//
// The two dumps are `wanbind/ctl_pass.uc`'s own: one is the pass's own
// `rtnl.rules4()`, cut into both rule shapes the reconciler and the
// LAN-local escapes want; the other is `ctl/direct`'s read-back, which asks
// the kernel whether it kept the rule this pass just wrote rather than
// believing the socket. A router with no binding on it never takes the
// second dump, which is why this block plants one before it measures
// anything.
//
// THIS IS ITS OWN FIXTURE AND ITS OWN INSTANCES, deleted again before the
// rest of this file builds the pair every other row shares - it is the one
// row that needs the instance count to move while the router does not, which
// is the opposite of what row 2 through row 4 need.

let row1Router = scale.router(4, 500);
let row1Bus = scale.busFor(row1Router, {});

scale.networkSections(uci, 500);

uci.set('network', 'lan', 'interface');
uci.set('network', 'lan', 'proto', 'static');
uci.set('network', 'lan', 'device', 'br-lan');
uci.set('network', 'lan', 'ipaddr', '10.9.0.1');

uci.set('firewall', 'lanzone', 'zone');
uci.set('firewall', 'lanzone', 'name', 'lan');
uci.set('firewall', 'lanzone', 'network', [ 'lan' ]);

uci.set('firewall', 'wanzone', 'zone');
uci.set('firewall', 'wanzone', 'name', 'wan');
uci.set('firewall', 'wanzone', 'masq', '1');

rtnl.setRoutes([ { family: 2, type: 1, oif: 'pppoe-p001', gateway: '100.70.0.1', table: 254 } ]);
rtnl.setRules([]);

uci.set(PACKAGE, 'main', 'wanbind');
uci.set(PACKAGE, 'main', 'interval', '30');
uci.set(PACKAGE, 'main', 'direct_pref_base', '19000');

// One instance, on its own band, with a client range narrow enough that
// eight of them side by side on `lan` never claim the same address.
function row1Instance(id, index) {
	uci.set(PACKAGE, id, 'instance');
	uci.set(PACKAGE, id, 'lan', 'lan');
	uci.set(PACKAGE, id, 'carrier', 'eth1');
	uci.set(PACKAGE, id, 'rule_pref_base', sprintf('%d', 30000 + index * 1000));
	uci.set(PACKAGE, id, 'catch_all_pref', sprintf('%d', 30900 + index * 1000));
	uci.set(PACKAGE, id, 'catch_all_table', sprintf('%d', 220 + index));
	uci.set(PACKAGE, id, 'range_from', sprintf('10.9.0.%d', 20 + index * 5));
	uci.set(PACKAGE, id, 'range_to', sprintf('10.9.0.%d', 23 + index * 5));
}

// Two one-to-one bindings, so the pass has a write to read back - the second
// of the two dumps a working pass makes.
uci.set(PACKAGE, 'row1deskone', 'direct');
uci.set(PACKAGE, 'row1deskone', 'ip', '10.9.0.230');
uci.set(PACKAGE, 'row1deskone', 'wan', 'p001');
uci.set(PACKAGE, 'row1deskone', 'lan', 'lan');
uci.set(PACKAGE, 'row1deskone', 'pref', '19000');
uci.set(PACKAGE, 'row1deskone', 'table', '10001');

uci.set(PACKAGE, 'row1desktwo', 'direct');
uci.set(PACKAGE, 'row1desktwo', 'ip', '10.9.0.231');
uci.set(PACKAGE, 'row1desktwo', 'wan', 'p002');
uci.set(PACKAGE, 'row1desktwo', 'lan', 'lan');
uci.set(PACKAGE, 'row1desktwo', 'pref', '19001');
uci.set(PACKAGE, 'row1desktwo', 'table', '10002');

wansCtl.attach(row1Bus);
prepareCtl.attachSystem((command, timeout) => 0);

row1Instance('row1i1', 1);
reloadCtl.load();

rtnl.resetRuleDumps();
scale.resetBusCounts();

let onePass = passCtl.pass();

check('one instance ran', length(onePass), 1);
check('one instance costs two rule dumps - the pass and the write read-back', rtnl.ruleDumps(), 2);

rtnl.resetRuleDumps();
passCtl.pass();

check('a settled one-instance pass reads the rules once and writes nothing back', rtnl.ruleDumps(), 1);

for (let i = 2; i <= 8; i++)
	row1Instance(sprintf('row1i%d', i), i);

reloadCtl.load();

// The kernel wiped, so this pass has the same catch-alls, connected routes
// and client rules to write as the first one did - a settled eight-instance
// pass compared against a writing one-instance pass would differ for a
// reason that has nothing to do with how many instances there are.
rtnl.setRules([]);
rtnl.resetRuleDumps();

let eightPass = passCtl.pass();

check('all eight instances ran', length(eightPass), 8);
check('eight instances, still two rule dumps', rtnl.ruleDumps(), 2);

rtnl.resetRuleDumps();
passCtl.pass();

check('a settled eight-instance pass also reads the rules exactly once', rtnl.ruleDumps(), 1);

for (let i = 1; i <= 8; i++)
	uci.delete(PACKAGE, sprintf('row1i%d', i));

uci.delete(PACKAGE, 'row1deskone');
uci.delete(PACKAGE, 'row1desktwo');

// ===========================================================================
// THE FIXTURE ROWS 2-4 SHARE: one instance per LAN this file classifies -
// `home` on `lan`, `rst` on `guest` - sixty hand-placed bindings and two
// hundred and eighty leases, none of which change as the netifd session
// count grows from five hundred to five thousand below. Only the router's
// own size moves; the file this daemon reads does not.

uci.set(PACKAGE, 'main', 'wanbind');
uci.set(PACKAGE, 'main', 'interval', '30');
uci.set(PACKAGE, 'main', 'direct_pref_base', '19000');

uci.set(PACKAGE, 'home', 'instance');
uci.set(PACKAGE, 'home', 'lan', 'lan');
uci.set(PACKAGE, 'home', 'carrier', 'eth1');
uci.set(PACKAGE, 'home', 'rule_pref_base', '20000');
uci.set(PACKAGE, 'home', 'catch_all_pref', '20900');
uci.set(PACKAGE, 'home', 'catch_all_table', '200');

uci.set(PACKAGE, 'rst', 'instance');
uci.set(PACKAGE, 'rst', 'lan', 'guest');
uci.set(PACKAGE, 'rst', 'carrier', 'eth1');
uci.set(PACKAGE, 'rst', 'rule_pref_base', '21000');
uci.set(PACKAGE, 'rst', 'catch_all_pref', '21900');
uci.set(PACKAGE, 'rst', 'catch_all_table', '201');

// `guest`, the second LAN this file uses - `scale.router()` already reports
// it to netifd whatever this package's own file says, but the classifier
// also weighs `/etc/config/network` and `/etc/config/dhcp`, and `home`'s own
// `lan` carries both.
uci.set('network', 'guest', 'interface');
uci.set('network', 'guest', 'proto', 'static');
uci.set('network', 'guest', 'device', 'br-guest');
uci.set('network', 'guest', 'ipaddr', '10.9.2.1');

uci.set('dhcp', 'guest', 'dhcp');
uci.set('dhcp', 'guest', 'interface', 'guest');
uci.set('dhcp', 'guest', 'limit', '200');

// Both LANs this file uses, in the one zone that already carries `lan`.
uci.set('firewall', 'lanzone', 'network', [ 'lan', 'guest' ]);

let placed = scale.manualSections(uci, 60, 19000, 60);

check('sixty hand-placed bindings exist for the paging row', length(placed), 60);

seed(DEFAULT_LEASE_FILE, buildLeases(60, 280));

reloadCtl.load();

uci.set('bm_agent', 'main', 'dump_max', sprintf('%d', CEILING));

let sessionCounts = [ 500, 2000, 5000 ];

for (let n in sessionCounts) {
	let router = scale.router(4, n);
	let bus = scale.busFor(router, {});

	scale.networkSections(uci, n);
	rtnl.setRoutes([ { family: 2, type: 1, oif: 'pppoe-p001', gateway: '100.70.0.1', table: 254 } ]);

	wansCtl.reset();
	passCtl.reset();
	scale.resetBusCounts();

	wansCtl.attach(bus);
	wansCtl.begin(null);

	// -----------------------------------------------------------------
	// ROW 2 - the startup netifd read, and nothing more per pass after it.

	if (n <= CEILING) {
		check(sprintf('N=%d: the startup fill succeeds below the ceiling', n), wansCtl.stats().fills, 1);
		check(sprintf('N=%d: nothing is refused', n), wansCtl.stats().refused, 0);
		check(sprintf('N=%d: the store is evidence right away', n), wansCtl.complete(), true);
	}
	else {
		check(sprintf('N=%d: the startup fill is refused above the ceiling', n), wansCtl.stats().refused, 1);
		check(sprintf('N=%d: a refusal is not counted as a fill', n), wansCtl.stats().fills, 0);
		check(sprintf('N=%d: the store is not evidence yet', n), wansCtl.complete(), false);

		wansCtl.tick();
		wansCtl.tick();

		if (!check(sprintf('N=%d: the audit has not finished after a couple of ticks', n), wansCtl.complete(), false))
			report();

		let swept = driveAudit(TICK_BUDGET);

		check(sprintf('N=%d: the audit completes within the ticks the design budgets', n), wansCtl.complete(), true);
		check(sprintf('N=%d: and it took more than a couple of ticks to get there', n), swept > 2, true);
	}

	// A large configured router is refused before RPC, including at startup.
	check(sprintf('N=%d: startup sends a dump only below the ceiling', n),
		scale.busCounts().dump, n <= CEILING ? 1 : 0);

	scale.resetBusCounts();

	passCtl.pass();
	check(sprintf('N=%d: a pass over a store the subscriber is keeping current asks netifd nothing', n),
		scale.busCounts().dump, 0);

	passCtl.pass();
	check(sprintf('N=%d: nor does a second one', n), scale.busCounts().dump, 0);

	// -----------------------------------------------------------------
	// ROW 3 - a page of fifty costs the same whether it starts at the top
	// of the list or the bottom, in reads of the file and in reads of
	// netifd both.

	scale.resetBusCounts();
	uciLib.resetCounters();

	let bindsAtStart = bindCtl.bindings('', 'manual', { limit: 50, offset: 0 });
	let bindOpensStart = uciLib.opened();
	let bindTotal = bindsAtStart.total;

	check(sprintf('N=%d: the fixture carries at least fifty manual bindings', n), bindTotal >= 50, true);

	let bindLastOffset = (bindTotal >= 50) ? (bindTotal - 50) : 0;

	uciLib.resetCounters();

	let bindsAtEnd = bindCtl.bindings('', 'manual', { limit: 50, offset: bindLastOffset });
	let bindOpensEnd = uciLib.opened();

	check(sprintf('N=%d: a bindings page at offset zero returns fifty rows', n), length(bindsAtStart.bindings), 50);
	check(sprintf('N=%d: a bindings page at the far offset returns fifty rows too', n), length(bindsAtEnd.bindings), 50);
	check(sprintf('N=%d: a bindings page still reads bm_wanbind once', n), bindOpensStart, 1);
	check(sprintf('N=%d: the far end of the page costs the same one read', n), bindOpensEnd, 1);

	uciLib.resetCounters();

	let assignAtStart = seatsCtl.assignments('home', { limit: 50, offset: 0 });
	let assignOpensStart = uciLib.opened();
	let assignTotal = assignAtStart.total;

	check(sprintf('N=%d: home has seated at least fifty clients', n), assignTotal >= 50, true);

	let assignLastOffset = (assignTotal >= 50) ? (assignTotal - 50) : 0;

	uciLib.resetCounters();

	let assignAtEnd = seatsCtl.assignments('home', { limit: 50, offset: assignLastOffset });
	let assignOpensEnd = uciLib.opened();

	check(sprintf('N=%d: an assignments page at offset zero returns fifty rows', n), length(assignAtStart.assignments), 50);
	check(sprintf('N=%d: an assignments page at the far offset returns fifty rows too', n), length(assignAtEnd.assignments), 50);
	check(sprintf('N=%d: an assignments page opens no uci cursor at all', n), assignOpensStart, 0);
	check(sprintf('N=%d: neither does the far end of it', n), assignOpensEnd, 0);
	check(sprintf('N=%d: none of the four page reads asked netifd anything', n), scale.busCounts().dump, 0);
}

// ===========================================================================
// ROW 4 - restart at five thousand, above the ceiling: no evidence and no
// seat moved until the audit has swept the whole router again.
//
// The router from the loop's last turn is still five thousand sessions, so
// this reuses that shape rather than building a fourth one - a restart is
// this process forgetting what it knew, not the router changing size.

let rstBefore = seatsCtl.assignments('rst');

check('rst is seated before the restart, or there is nothing for this row to measure',
	length(rstBefore.assignments) > 0, true);

let restartRouter = scale.router(4, 5000);

wansCtl.reset();
passCtl.reset();

wansCtl.attach(scale.busFor(restartRouter, {}));
wansCtl.begin(null);

check('the restart-s own startup fill is refused too, above the same ceiling', wansCtl.complete(), false);

// A fresh daemon state from the files the last one persisted - `reload`
// re-reads /etc/config/bm_wanbind and `engine.create` reads back each
// instance's sticky choices, exactly as a real restart would.
reloadCtl.load();

let midCheck = bindCheckCtl.bindCheck({ id: 'rstcheck', ip: '10.9.2.250', wan: 'p001' });

says('bind_check says the router has not been weighed while the store carries no evidence',
	sprintf('%J', midCheck.findings), /netifd did not answer/);

let midPass = passCtl.pass();

check('a pass over a store with no evidence yet reconciles nothing at all', length(midPass), 0);

driveAudit(TICK_BUDGET);

check('the audit completes after the restart too', wansCtl.complete(), true);

let afterPass = passCtl.pass();

check('once the store is evidence again, both instances are reconciled', length(afterPass), 2);

let rstAfter = seatsCtl.assignments('rst');

check('rst is seated exactly where it was before the restart - the sticky choices carried across it',
	sprintf('%J', seatMap(rstAfter)), sprintf('%J', seatMap(rstBefore)));

report();
