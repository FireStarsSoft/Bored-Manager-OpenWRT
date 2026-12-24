// `bm.agent.model.dashboard` against the payload the app and the LuCI front
// page both have to fold one router down into - now folded once, here, with
// literal inputs and literal answers either side of every boundary.
//
// WHICH VECTORS ARE GOLDEN BECAUSE SOMETHING ELSE IN THE TREE AGREES. 64 and
// 8192 are `openwrt/main/service/overview.ts:31-32`'s `MAX_PUSH_IFACES` and
// `MAX_OVERVIEW_CHARS`; the uptime ladder below is that file's `uptimeLabel`
// (:67-78) case for case; the nought on a router that reported no memory total
// is its `memPercent` (:91-95); the four interface shapes are its `stateOf`
// (:54-59); the milliseconds `startedAtFrom` counts back are its :87-89; and
// the two cuts, with `ifOmitted` counted again after the second one, are its
// :257-273. The `core` plus `instances[]` sum is the LuCI front page's
// arithmetic (`packages/luci-app-bm/htdocs/luci-static/resources/view/bm/overview.js:306-317`), found to be
// right: a router with six hand-placed bindings and no instance reads "0 bound"
// off the pools alone. The pool reply's key names are the ones `bm.pppoe info`
// really answers with (`pppoe/service.uc:1454-1470`, counted by
// `bm/pppoe/model/sessions.uc:476`), and every member name is `bm.model.pool_naming`'s rule,
// pinned again by `packages/ci/probes/model/pool_naming.uc`. A number that
// moves here and not there is two readers folding one router two ways, which is
// the whole of why this file was written.
//
// THE REFUTE RULE has assertions of its own and they are the point. A daemon
// that did not answer contributes null and never 0: `bindingTotals(null)` is
// null, `overview` carries that null into its client counts, and `seriesPoint`
// carries it out to the chart. The TS original does the opposite -
// `defaultBindingTotals` - module 3.6.0's own overview builder, deleted with
// the shell sweep at T83 - invented `wanFree: 0` during
// activation, which reads as "the pool is full" on exactly the ticks when
// nothing knows yet. Each of those is asserted against null rather than against
// 0, and that means something because `check` compares type as well as value:
// 0 is the answer that would otherwise walk straight through.
//
// THREE THINGS THE MODEL DOES THAT LOOK WRONG are asserted as what it does and
// not as what it ought to. A pool session the daemon counted as `down` or
// `unwritten` reaches the dashboard as `dialing`, because those two keys are
// answered and not read and so fall through the unclassified rule. A pool's own
// `rate.rxBps` is not read at all, so the throughput beside a 500-session count
// is only what netifd's interface counters said. And `MAX_PUSH_IFACES` cannot
// be reached: ucode's `%J` writes a space after every colon and comma where
// `JSON.stringify` writes none, so the smallest row this model can produce is
// 137 bytes and sixty-four of them are over the 8,192-byte budget before the
// payload around them - the second cut is always the operative one. All three
// are measured below and reported rather than corrected.

import {
	MAX_PUSH_IFACES, MAX_OVERVIEW_BYTES, SERIES_MAX,
	uptimeLabel, memPercent, startedAtFrom, stateOf, isPoolIface, rateOf,
	overviewIface, aggregatePools, bindingTotals, overview, seriesPoint,
	pppoeLogErrors
} from 'bm.agent.model.dashboard';

import { bytes } from 'bm.lib.size';
import { check, report } from 'probe';

/**
 * One key of an answer that may not be an object at all.
 *
 * Not defensiveness - it is what lets a mutation be MEASURED. A planted change
 * that returns early leaves `answer.bound` reading a key off null, which raises
 * "left-hand side expression is null" and ends the probe where it stands; teeth
 * then reports "red, but not at" and proves nothing, because the assertion that
 * should have gone red was never reached. Through here that assertion goes red
 * AND every assertion after it still runs.
 */
function at(value, key) {
	return (type(value) == 'object') ? value[key] : null;
}

/** The same for a nested block, as an object either way so `at` may follow. */
function sub(value, key) {
	let one = at(value, key);

	return (type(one) == 'object') ? one : {};
}

/** One row of a list, or an empty row when the list is shorter than that. */
function row(list, i) {
	let one = (type(list) == 'array') ? list[i] : null;

	return (type(one) == 'object') ? one : {};
}

/** `count` interfaces in name order, each name padded out to force bytes. */
function plainIfaces(count, pad) {
	let filler = '';
	let out = [];

	for (let i = 0; i < pad; i++)
		filler += 'x';

	for (let i = 0; i < count; i++)
		push(out, { name: sprintf('%02d', i) + filler });

	return out;
}

// One pool, prefix `f0`, so `f0101` is VLAN 101 of it and `lan` is nobody's.
const POOLS = [ { id: 'f0', prefix: 'f0', tableBase: 10000 } ];

const WAN = {
	name: 'wan', proto: 'pppoe', l3Device: 'pppoe-wan', device: 'eth0.2',
	up: true, ipv4: { addr: '203.0.113.9', mask: 32 },
	uptimeSec: 3661
};

const LAN = {
	name: 'lan', proto: 'static', device: 'br-lan',
	up: true, ipv4: { addr: '192.168.1.1', mask: 24 },
	uptimeSec: 90061
};

// One session of each state, so the four counters are told apart rather than
// summed: up, error, dialling, stopped.
const SESSIONS = [
	{ name: 'f0101', proto: 'pppoe', l3Device: 'pppoe-f0101', up: true,
		ipv4: { addr: '198.51.100.7', mask: 32 }, uptimeSec: 60 },
	{ name: 'f0102', proto: 'pppoe', errorCode: 'AUTH_FAILED' },
	{ name: 'f0103', proto: 'pppoe', pending: true },
	{ name: 'f0104', proto: 'pppoe' }
];

const RATES = {
	'pppoe-wan': { rx: 1200, tx: 340 },
	'br-lan': { rx: 90, tx: 80 },
	'pppoe-f0101': { rx: 100, tx: 10 },
	'f0103': { rx: 5, tx: 1 }
};

const SAMPLE = {
	t: 1700000000000,
	leases: 37,
	sys: { uptimeSec: 90061, memTotal: 262144, memFree: 65536, load1: 1.5, cpus: 4 },
	pools: POOLS,
	ifaces: [ WAN, LAN, ...SESSIONS ],
	rates: RATES
};

// `bm.pppoe info`: one pool of five hundred, of which the daemon has classified
// four hundred. `pppoe/service.uc:1454-1470`.
const POOL_REPLY = {
	pools: [ { id: 'f0', members: 500, up: 300, dialing: 50, error: 10, stopped: 40 } ]
};

// `bm.wanbind info`: six addresses somebody bound by hand, and two instances.
const BINDING = {
	core: { bound: 6, waiting: 2, stranded: 1, held: 3 },
	instances: [ { bound: 10, waiting: 4, free: 7 }, { bound: 5, waiting: 1, free: 2 } ]
};

// --------------------------------------------------------------- constants

check('a payload lists at most sixty-four interfaces', MAX_PUSH_IFACES, 64);
check('and weighs at most ten kilobytes', MAX_OVERVIEW_BYTES, 10240);
check('the ring holds five minutes of five-second ticks', SERIES_MAX, 60);

// -------------------------------------------------------------- uptimeLabel
//
// The ladder, either side of every boundary. The day and hour arithmetic is the
// one that was float division until it was caught: `90061 / 86400` is 1.042,
// and a label printed off that and a branch taken off it were reading two
// different numbers.

check('a router that just booted has been up 0s', uptimeLabel(0), '0s');
check('a second short of a minute is still seconds', uptimeLabel(59), '59s');
check('and a minute exactly is 1m', uptimeLabel(60), '1m');
check('a second short of an hour is 59m', uptimeLabel(3599), '59m');
check('an hour exactly says the nought minutes', uptimeLabel(3600), '1h 0m');
check('a second short of a day is 23h 59m', uptimeLabel(86399), '23h 59m');
check('a day exactly says the nought hours', uptimeLabel(86400), '1d 0h');
check('a day, an hour and a minute drops the minute', uptimeLabel(90061), '1d 1h');
check('an uptime nobody read is 0s', uptimeLabel(null), '0s');

// --------------------------------------------------------------- memPercent
//
// The one place a nought is the right answer for a missing fact, and only
// because the row above it - memTotal - is the fact a reader checks.

check('a router that reported no memory is nought percent', memPercent(0, 0), 0);
check('a router that answered nothing is nought too', memPercent(null, null), 0);
check('all of it free is nought percent used', memPercent(1000, 1000), 0);
check('more free than there is memory is not negative', memPercent(1000, 2000), 0);
check('256 MB with 64 MB free is three quarters used', memPercent(262144, 65536), 75);

// ------------------------------------------------------------ startedAtFrom

check('something up an hour started an hour before the tick',
	startedAtFrom(1700000000000, 3600), 1699996400000);
check('something that has never been up has no start',
	startedAtFrom(1700000000000, 0), 0);
check('a tick nobody stamped counts back from nought',
	startedAtFrom(null, 3600), -3600000);

// ------------------------------------------------------------------ stateOf

check('a carrier and an address is up',
	stateOf({ up: true, ipv4: { addr: '10.0.0.1', mask: 8 } }), 'up');
check('an error code is an error', stateOf({ errorCode: 'AUTH_FAILED' }), 'error');
check('a pending interface is dialling', stateOf({ pending: true }), 'dialing');
check('an autostart one is dialling too', stateOf({ autostart: true }), 'dialing');
check('up with no address is not up', stateOf({ up: true }), 'stopped');
check('an interface nobody described is stopped', stateOf(null), 'stopped');

// --------------------------------------------------------------- isPoolIface

check('a session named for its pool belongs to it',
	isPoolIface(POOLS, { name: 'f0101' }), true);
check('and so does one known only by its pppoe device',
	isPoolIface(POOLS, { l3Device: 'pppoe-f0101' }), true);
check('a LAN belongs to no pool', isPoolIface(POOLS, LAN), false);
check('nor does the pppoe WAN beside it', isPoolIface(POOLS, WAN), false);
check('with no pools configured nothing belongs',
	isPoolIface([], { name: 'f0101' }), false);

// -------------------------------------------------------------------- rateOf

check('the l3 device is asked for first', at(rateOf(RATES, WAN), 'rx'), 1200);
check('then the kernel device',
	at(rateOf({ 'eth0.2': { rx: 7, tx: 8 } }, WAN), 'rx'), 7);
check('then the logical name',
	at(rateOf({ 'wan': { rx: 3, tx: 4 } }, WAN), 'tx'), 4);
check('an interface in no rate table receives nought',
	at(rateOf(RATES, { name: 'nosuch' }), 'rx'), 0);
check('no rate table at all is still a pair', at(rateOf(null, null), 'tx'), 0);

// ------------------------------------------------------------- overviewIface

let wanRow = overviewIface(WAN, { rx: 1200, tx: 340 }, 1700000000000);
let lanRow = overviewIface(LAN, null, 1700000000000);
let idleRow = overviewIface({ name: 'lan', uptimeSec: 60 }, null, 1700000000000);

check('the l3 device is the device shown', at(wanRow, 'device'), 'pppoe-wan');
check('and the kernel one when there is no l3 device', at(lanRow, 'device'), 'br-lan');
// THE MASK IS A PREFIX LENGTH AND IT IS AN INT. `api/netifd.normalise`
// builds `{addr, mask, ptp}` with `mask: number(one.mask, 32)`, and every
// fixture in this file used to carry a dotted-quad STRING instead - a shape
// that door has never produced. `text()` answers '' for a non-string, so the
// model printed `203.0.113.9/` for every address on every router and this
// assertion passed anyway, because the fixture agreed with it. T41 found it by
// feeding the model a row that came off a real netifd.
check('an address is printed with its mask', at(wanRow, 'ipv4'), '203.0.113.9/32');
check('AND THE MASK IS REALLY THERE - an int mask is not a string and must not vanish',
	at(lanRow, 'ipv4'), '192.168.1.1/24');
check('an interface with no address prints none', at(idleRow, 'ipv4'), '');
check('a row that is up says when it came up', at(wanRow, 'upSince'), 1699996339000);
check('a row that is not up has no start', at(idleRow, 'upSince'), 0);

// ------------------------------------------------------------ aggregatePools
//
// The interface list on its own first: four sessions, one of each state.

let fromIfaces = aggregatePools(null, SESSIONS, RATES);

check('four sessions netifd knows about is a pool of four',
	at(fromIfaces, 'total'), 4);
check('one of them is up', at(fromIfaces, 'up'), 1);
check('and the bytes are summed over all four', at(fromIfaces, 'rx'), 105);
check('no sessions and no reply is a pool of nothing',
	at(aggregatePools(null, [], null), 'total'), 0);

// The daemon's own count wins, because it counts sessions netifd has never
// heard of.
let fromDaemon = aggregatePools(POOL_REPLY, SESSIONS, RATES);

check('the daemon counting five hundred beats netifd counting four',
	at(fromDaemon, 'total'), 500);
check('and its up count replaces the one off the interfaces',
	at(fromDaemon, 'up'), 300);
check('the hundred it has not classified are counted as dialling',
	at(fromDaemon, 'dialing'), 150);

// `down` and `unwritten` are two of the six states `bm/pppoe/model/sessions.uc:476` answers
// and this reply carries four. They fold into `stopped`, which is the whole
// point of asserting them: read by nobody they fell to the unclassified rule
// and were drawn as DIALLING, so a session the pool daemon had classified as
// dropped looked like one that was coming back.
let sixStates = aggregatePools({ pools: [ { members: 10, up: 4, down: 3, unwritten: 1, error: 2 } ] },
	[], null);

check('a session the daemon calls down is stopped, not dialling',
	at(sixStates, 'stopped'), 4);
check('and nothing is left over to call dialling', at(sixStates, 'dialing'), 0);
check('the four states still add up to the members', at(sixStates, 'total'), 10);

// The pool's own throughput. Read from the reply when it carries one, because
// netifd's per-device counters cover only the sessions netifd has heard of -
// so a reply saying five hundred sessions beside a throughput of nought is
// this page contradicting itself in one glance.
check('a pool rate the daemon reported is what is drawn',
	at(aggregatePools({ pools: [ { members: 2, up: 2, rate: { rxBps: 999, txBps: 888 } } ] },
		[], null), 'rx'), 999);
check('and its transmit side with it',
	at(aggregatePools({ pools: [ { members: 2, up: 2, rate: { rxBps: 999, txBps: 888 } } ] },
		[], null), 'tx'), 888);
check('a reply with no rate leaves the interface counters alone',
	at(aggregatePools({ pools: [ { members: 2, up: 2 } ] }, [], null), 'rx'), 0);

// ------------------------------------------------------------- bindingTotals
//
// THE REFUTE RULE. A daemon that did not answer is null and not a set of
// zeroes: the TS original's `defaultBindingTotals` invents `wanFree: 0` here,
// which reads as "the pool is full" on the ticks when nothing knows yet.

check('a WAN Binding that did not answer is null', bindingTotals(null), null);
check('and there is no free-WAN count to read off it',
	at(bindingTotals(null), 'wanFree'), null);
check('but a reply with nothing in it did answer, with a nought',
	at(bindingTotals({}), 'bound'), 0);

let totals = bindingTotals(BINDING);

check('the hand-placed and the pooled are bound together',
	at(totals, 'bound'), 21);
check('and their waiting clients are one queue', at(totals, 'waiting'), 7);
check('free WANs are the instances own', at(totals, 'wanFree'), 9);
check('a hand-placed binding whose WAN is gone is stranded',
	at(totals, 'wanErrBound'), 1);
check('directOk counts only the six somebody placed', at(totals, 'directOk'), 6);
check('and held is reported on its own', at(totals, 'directHeld'), 3);
check('six hand-placed bindings and no instance still count six',
	at(bindingTotals({ core: { bound: 6 } }), 'bound'), 6);

// ----------------------------------------------------------------- overview
//
// The golden router: two ordinary interfaces, four pool sessions, 37 leases.

let view = overview(SAMPLE, POOL_REPLY, BINDING);

check('the router has been up a day and an hour',
	at(sub(view, 'sys'), 'uptimeLabel'), '1d 1h');
check('all six interfaces are counted', at(sub(view, 'counts'), 'ifTotal'), 6);
check('two of them are listed', length(at(view, 'ifaces')), 2);
check('and the four sessions are counted as not listed',
	at(sub(view, 'counts'), 'ifOmitted'), 4);
check('the list is in name order', at(row(at(view, 'ifaces'), 0), 'name'), 'lan');
check('the sessions up are the daemon count, not the interface one',
	at(sub(view, 'counts'), 'wanUp'), 300);

// The refute rule, out at the edge of the payload.
let unanswered = overview(SAMPLE, POOL_REPLY, null);

check('a tick where WAN Binding said nothing has no bound count',
	at(sub(unanswered, 'counts'), 'bound'), null);
check('and no free-WAN count either',
	at(sub(unanswered, 'counts'), 'wanFree'), null);
check('while the sessions it did hear about still count',
	at(sub(unanswered, 'counts'), 'wanUp'), 300);

let nothing = overview(null, null, null);

check('a sample of nothing lists no interfaces', length(at(nothing, 'ifaces')), 0);
check('and a load average that is unread rather than nought',
	at(sub(nothing, 'sys'), 'load1'), null);

// --------------------------------------------------- overview: the two cuts
//
// SIXTY-FOUR HAS TO BE REACHABLE, and this is where that is measured. ucode's
// `%J` writes a space after every colon and comma where the TS original's
// `JSON.stringify` writes none, so the smallest row this model can produce -
// every string empty, every number nought, a two-letter name - is 137 bytes and
// not the 116 the same row costs over there. Sixty-four of those is 8,768 bytes
// before anything around them, which is why the budget is 10,240 here and 8,192
// there: at the TS number the first cut could never be the operative one, the
// row cap was dead code no input could reach, and a router with seventy short
// interfaces pushed 55 rows while the constant beside it said 64. Every number
// below is measured rather than assumed, and the two that make the arithmetic
// checkable - one row, and the payload around the rows - are asserted on their
// own so that a change in either is legible here rather than only in the count.

let capped = overview({ t: 0, pools: [], ifaces: plainIfaces(70, 0), rates: {} }, null, null);

check('an empty payload with unread devices is 473 bytes before any rows', bytes(nothing), 473);
check('a row with a two-letter name and nothing else is 137 bytes',
	bytes(row(at(capped, 'ifaces'), 0)), 137);
check('a router with seventy short interfaces lists sixty-four',
	length(at(capped, 'ifaces')), MAX_PUSH_IFACES);
check('and says the other six did not fit',
	at(sub(capped, 'counts'), 'ifOmitted'), 6);
check('the row cap is what decided, not the budget',
	(bytes(capped) < MAX_OVERVIEW_BYTES), true);
check('the rows are dropped off the end, not the front',
	at(row(at(capped, 'ifaces'), 63), 'name'), '63');

// The same seventy with 122-character names, which is the case the budget was
// written for: those rows are 257 bytes each, so thirty-seven of them is what
// fits, and `ifOmitted` is counted again afterwards rather than left at the
// answer the first cut gave.
let trimmed = overview({ t: 0, pools: [], ifaces: plainIfaces(70, 120), rates: {} }, null, null);

check('thirty-seven long rows is what the budget holds',
	length(at(trimmed, 'ifaces')), 37);
check('ifOmitted is counted again after the second cut',
	at(sub(trimmed, 'counts'), 'ifOmitted'), 33);
check('and the trimmed payload is under the budget',
	(bytes(trimmed) <= MAX_OVERVIEW_BYTES), true);

// One interface whose name is larger than the whole budget: the list empties
// rather than the payload going out oversize, and the count says so.
let oversize = overview({ t: 0, pools: [], ifaces: plainIfaces(1, 12000), rates: {} }, null, null);

check('a single row too big for the budget leaves no rows',
	length(at(oversize, 'ifaces')), 0);
check('and that one interface counts as omitted',
	at(sub(oversize, 'counts'), 'ifOmitted'), 1);

// --------------------------------------------------------------- seriesPoint

let point = seriesPoint(view);
let bare = seriesPoint(unanswered);

check('a point carries the tick it was cut from', at(point, 't'), 1700000000000);
check('and the clients bound', at(point, 'bound'), 21);
check('and the throughput the interfaces measured', at(point, 'rx'), 105);
check('and the load average, still a double', at(point, 'load1'), 1.5);
check('a tick with no WAN Binding draws no bound line', at(bare, 'bound'), null);
check('and no free-WAN line', at(bare, 'wanFree'), null);
check('a point of nothing has null clients, not nought',
	at(seriesPoint(null), 'bound'), null);
check('an unread lease count stays unknown in the series',
	at(seriesPoint({counts:{devices:null}}), 'devices'), null);
check('a measured empty lease set stays zero in the series',
	at(seriesPoint({counts:{devices:0}}), 'devices'), 0);

// ============================================ the log, read for a reason (T41)
//
// `pppoeLogErrors` is `openwrt/main/parse.ts:388-423` ported: lines in, a
// `{interface: code}` map out, no I/O. It is asserted HERE rather than only
// through `bm/agent/ctl/metrics.uc` because the controller applies a code only
// to an interface that is NOT up - so the two behaviours that matter most,
// clearing on recovery and carrying a name forward by pid, are invisible from
// there for exactly the sessions that recovered.

let LOG = [
	"Sat daemon.info pppd[2431]: Connecting Interface 'fpt1'",
	'Sat daemon.warn pppd[2431]: PAP authentication failed',
	'Sat daemon.info pppd[2500]: pppoe-fpt2 starting',
	// `PADO.*timeout` and not `timeout.*PADO`: the order is the TS
	// original's (`openwrt/main/parse.ts:392`) and 'Timeout waiting for
	// PADO packets' really does classify as TIMEOUT there too. Written
	// as pppd writes it rather than as it reads best.
	'Sat daemon.err pppd[2500]: PADO timeout',
	'Sat daemon.info pppd[2600]: interface=fpt3 up',
	'Sat daemon.warn pppd[2600]: LCP terminated by peer'
];

let codes = pppoeLogErrors(LOG);

check('THE PID MAP IS WHAT MAKES THIS WORK - pppd names the interface once and then only its pid',
	codes.fpt1, 'AUTH_FAILED');
check('the netdev spelling names an interface too', codes.fpt2, 'NO_PADO');
check('and so does the bare interface= one', codes.fpt3, 'PEER_TERMINATED');
check('a line about nothing this can name records nothing',
	length(keys(pppoeLogErrors([ 'Sat kernel: something else entirely' ]))), 0);

// A RECOVERY LINE CLEARS THE ENTRY rather than being recorded as another
// state. The question this map answers is "why is this one down NOW", and a
// session that came up after its failure is not down - so the map is a fold
// over time and the last word wins.
check('A RECOVERY LINE CLEARS WHAT CAME BEFORE IT',
	exists(pppoeLogErrors([ ...LOG, "Sat daemon.notice pppd[2431]: Interface 'fpt1' is now up" ]), 'fpt1'),
	false);
check('and it clears only the one it names',
	pppoeLogErrors([ ...LOG, "Sat daemon.notice pppd[2431]: Interface 'fpt1' is now up" ]).fpt2,
	'NO_PADO');
check('a failure AFTER a recovery is recorded again - the last word wins, not the first',
	pppoeLogErrors([ "Sat pppd[9]: Interface 'fpt9' is now up",
		'Sat pppd[9]: link down' ]).fpt9, 'LINK_LOST');

check('lines that are not an array are an empty map, not a raise',
	length(keys(pppoeLogErrors(null))), 0);

report();
