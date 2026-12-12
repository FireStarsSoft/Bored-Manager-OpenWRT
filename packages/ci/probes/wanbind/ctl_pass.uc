// One pass, one reading of everything - counted rather than asserted about.
//
// `bm/wanbind/ctl/pass.uc` is T60's ctx builder, and its whole claim is a
// claim about NUMBERS: the config, netifd, the ip rules, the routes and the
// lease file are each read ONCE for a pass, however many instances the router
// carries. Before T60 every instance read netifd, the rules and the lease file
// for itself and the binding half read all three again, so a router with eight
// instances paid nine of each - and worse than the cost, it decided from nine
// readings of a router that changes underneath them. Two instances could
// disagree about which WAN was up inside one pass, and `adopt`'s tie-break
// between two records claiming one address could go two ways.
//
// So the assertions here are counters, and the SHAPE of the claim is what
// carries the teeth: not "two rule dumps" but "the same two whatever the
// router is". A pass that read per instance answers 2 on a one-instance router
// and gives itself away only on the eight-instance one, which is why both are
// here.
//
// WHAT THE TWO RULE DUMPS ARE. One is the pass's own `rtnl.rules4()`, from
// which `ctl/pass.cutRules` cuts both the source-rule shape the reconciler
// wants and the destination-rule shape the LAN-local escapes want - they were
// `rules()` and `destRules()`, which are two netlink round trips for one
// message. The other is `ctl/direct`'s read-back: it asks the kernel whether it
// kept the rules it just wrote rather than believing the socket, which is the
// one thing standing between "twelve rules written" and an address on the wrong
// WAN. A settled pass that writes nothing makes only the first.

import { cursor } from 'uci';
import { seed } from 'fs';

import * as fs from 'fs';
import * as rtnl from 'rtnl';
import * as scale from 'scale';
import * as cfg from 'bm.wanbind.ctl.config';
import * as prepareCtl from 'bm.wanbind.ctl.prepare';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as infoCtl from 'bm.wanbind.ctl.info';
import * as seatsCtl from 'bm.wanbind.ctl.seats';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as reconcileCtl from 'bm.wanbind.ctl.reconcile';
import * as store from 'bm.wanbind.ctl.wans';
import * as wansModel from 'bm.wanbind.model.wans';

import { check, report, says } from 'probe';
import * as passClock from 'bm.lib.clock';

const PACKAGE = 'bm_wanbind';
const LEASE_FILE = '/tmp/dhcp.leases';

let uci = cursor();

// ----------------------------------------------------------------- the router

function lan(name, device, addr) {
	return {
		interface: name,
		proto: 'static',
		device: device,
		l3_device: device,
		up: true,
		uptime: 40000,
		'ipv4-address': [ { address: addr, mask: 24 } ]
	};
};

function wan(index) {
	return {
		interface: sprintf('w%02d', index),
		proto: 'dhcp',
		device: sprintf('eth1.%d', 10 + index),
		l3_device: sprintf('eth1.%d', 10 + index),
		up: true,
		uptime: 900,
		ip4table: sprintf('%d', 10000 + index),
		'ipv4-address': [ { address: sprintf('203.0.113.%d', index), mask: 24 } ]
	};
};

let router = [ lan('lan', 'br-lan', '10.9.0.1') ];

for (let i = 1; i <= 16; i++)
	push(router, wan(i));

let bus = scale.busFor(router, {});

uci.set('network', 'lan', 'interface');
uci.set('network', 'lan', 'proto', 'static');
uci.set('network', 'lan', 'device', 'br-lan');
uci.set('network', 'lan', 'ipaddr', '10.9.0.1');

for (let i = 1; i <= 16; i++) {
	let name = sprintf('w%02d', i);

	uci.set('network', name, 'interface');
	uci.set('network', name, 'proto', 'dhcp');
	uci.set('network', name, 'device', sprintf('eth1.%d', 10 + i));
	uci.set('network', name, 'ip4table', sprintf('%d', 10000 + i));
}

uci.set('dhcp', 'lan', 'dhcp');
uci.set('dhcp', 'lan', 'interface', 'lan');

// A ZONE fw4 REFUSES, FIRST IN FILE ORDER, claiming the same LAN. fw4 drops a
// disabled zone outright (`option 'enabled'` false, `fw4.uc`'s `parse_zone`),
// so it states nothing about any interface - but a reader that walked the
// sections itself would find it first and report the LAN as being in it, and
// the forwarding this package then writes would run from a zone the ruleset
// does not contain. Every packet dropped, every row reading bound.
uci.set('firewall', 'deadzone', 'zone');
uci.set('firewall', 'deadzone', 'name', 'ghost');
uci.set('firewall', 'deadzone', 'enabled', '0');
uci.set('firewall', 'deadzone', 'network', [ 'lan' ]);

uci.set('firewall', 'lanzone', 'zone');
uci.set('firewall', 'lanzone', 'name', 'lan');
uci.set('firewall', 'lanzone', 'network', [ 'lan' ]);

uci.set('firewall', 'wanzone', 'zone');
uci.set('firewall', 'wanzone', 'name', 'wan');
uci.set('firewall', 'wanzone', 'masq', '1');

// One default route so the classifier has something decisive to read.
rtnl.setRoutes([
	{ family: 2, type: 1, oif: 'eth1.11', gateway: '203.0.113.254', table: 254 }
]);
rtnl.setRules([]);

uci.set(PACKAGE, 'main', 'wanbind');
uci.set(PACKAGE, 'main', 'interval', '30');
uci.set(PACKAGE, 'main', 'direct_pref_base', '19000');

/** One instance, on its own priority band and its own catch-all table. */
function instance(id, index) {
	uci.set(PACKAGE, id, 'instance');
	uci.set(PACKAGE, id, 'lan', 'lan');
	uci.set(PACKAGE, id, 'carrier', 'eth1');
	uci.set(PACKAGE, id, 'rule_pref_base', sprintf('%d', 20000 + index * 1000));
	uci.set(PACKAGE, id, 'catch_all_pref', sprintf('%d', 20900 + index * 1000));
	uci.set(PACKAGE, id, 'catch_all_table', sprintf('%d', 200 + index));
	uci.set(PACKAGE, id, 'range_from', sprintf('10.9.0.%d', 10 + index * 10));
	uci.set(PACKAGE, id, 'range_to', sprintf('10.9.0.%d', 15 + index * 10));
};

seed(LEASE_FILE,
	'0 aa:bb:cc:dd:ee:11 10.9.0.11 one *\n' +
	'0 aa:bb:cc:dd:ee:21 10.9.0.21 two *\n' +
	'0 aa:bb:cc:dd:ee:31 10.9.0.31 three *\n' +
	'0 aa:bb:cc:dd:ee:41 10.9.0.41 four *\n' +
	'0 aa:bb:cc:dd:ee:51 10.9.0.51 five *\n' +
	'0 aa:bb:cc:dd:ee:61 10.9.0.61 six *\n' +
	'0 aa:bb:cc:dd:ee:71 10.9.0.71 seven *\n' +
	'0 aa:bb:cc:dd:ee:81 10.9.0.81 eight *\n');

// Two one-to-one bindings, because the binding half is the only writer in
// this package that READS ITS WRITES BACK - and that read-back is the second of
// the two rule dumps a working pass makes. Without a binding on the router the
// number is one, which would be a true count of a pass that does half of what a
// pass does.
uci.set(PACKAGE, 'deskone', 'direct');
uci.set(PACKAGE, 'deskone', 'ip', '10.9.0.200');
uci.set(PACKAGE, 'deskone', 'wan', 'w01');
uci.set(PACKAGE, 'deskone', 'lan', 'lan');
uci.set(PACKAGE, 'deskone', 'pref', '19000');
uci.set(PACKAGE, 'deskone', 'table', '10001');

uci.set(PACKAGE, 'desktwo', 'direct');
uci.set(PACKAGE, 'desktwo', 'ip', '10.9.0.201');
uci.set(PACKAGE, 'desktwo', 'wan', 'w02');
uci.set(PACKAGE, 'desktwo', 'lan', 'lan');
uci.set(PACKAGE, 'desktwo', 'pref', '19001');
uci.set(PACKAGE, 'desktwo', 'table', '10002');

store.attach(bus);
prepareCtl.attachSystem((command, timeout) => 0);

// =========================================================================
// ONE INSTANCE

instance('one', 1);
reloadCtl.load();

// The very first pass of a process writes the catch-all, the connected route
// and a client rule, so it read the kernel back. That is the pass this file is
// least interested in - it is counted here only so the settled numbers below
// are read against something rather than against nothing.
rtnl.resetRuleDumps();
scale.resetBusCounts();
fs.resetCounters();

let first = passCtl.pass();

check('the pass ran the one instance', length(first), 1);
check('and it ran rather than refusing', first[0].ok, true);
check('one instance, two rule dumps: the pass-s own and the write read-back',
	rtnl.ruleDumps(), 2);
check('and one netifd dump for the whole pass', scale.busCounts().dump, 1);
check('and one reading of the lease file', fs.reads(LEASE_FILE), 1);

// A settled pass writes nothing, so there is nothing to read back and the
// second dump does not happen. That is the honest floor, and it is worth
// pinning because a pass that dumped "just in case" would sit at two for ever
// and nobody would notice the read-back had stopped happening.
rtnl.resetRuleDumps();
scale.resetBusCounts();
fs.resetCounters();

passCtl.pass();

check('a settled pass reads the rules once and writes nothing back',
	rtnl.ruleDumps(), 1);
check('still one netifd dump', scale.busCounts().dump, 1);
check('still one lease read', fs.reads(LEASE_FILE), 1);

// =========================================================================
// EIGHT INSTANCES

for (let i = 2; i <= 8; i++)
	instance(sprintf('i%d', i), i);

reloadCtl.load();

// The kernel wiped, so this pass has the same work to do as the first one did:
// eight catch-alls, eight connected routes, the client rules and both
// bindings. Without it the comparison would be a settled eight-instance pass
// against a WRITING one-instance pass, and the two numbers would differ for a
// reason that has nothing to do with how many instances there are.
rtnl.setRules([]);

rtnl.resetRuleDumps();
scale.resetBusCounts();
fs.resetCounters();

let many = passCtl.pass();

check('the pass ran all eight instances', length(many), 8);

// THE NUMBER THAT MATTERS. Eight instances, and the same two dumps: before
// T60 this was eight plus the binding half's own, and every one of them a
// separate reading of a router that is changing.
check('eight instances, still two rule dumps', rtnl.ruleDumps(), 2);
check('and still one netifd dump', scale.busCounts().dump, 1);
check('and still one reading of the lease file', fs.reads(LEASE_FILE), 1);

rtnl.resetRuleDumps();
scale.resetBusCounts();
fs.resetCounters();

passCtl.pass();

check('and a settled eight-instance pass reads the rules once',
	rtnl.ruleDumps(), 1);
check('with one netifd dump', scale.busCounts().dump, 1);
check('and one lease read', fs.reads(LEASE_FILE), 1);

// =========================================================================
// ONE CONTEXT, TWO DOORS

// `service.reconcileNow` built its own ctx until T60 and drifted from the
// timer's twice, both times invisibly: once with `ctx.reserved` undefined, so
// every hand-bound address read as free and the button seated a client the
// timer had just left alone; and once by not writing the LAN-local escapes, so
// turning `lan_local` on and pressing the button left a bound machine unable to
// reach the printer beside it until the timer came round. Both are the same
// fault - a second copy of one reading - and this is the assertion that there
// is one copy.
rtnl.resetRuleDumps();
scale.resetBusCounts();
fs.resetCounters();

let asked = passCtl.reconcileNow({ wait: true });

check('the button runs the pass', asked.ok, true);
check('over every instance', length(asked.passes), 8);
check('and pays for exactly one reading of the rules', rtnl.ruleDumps(), 1);
check('one of netifd', scale.busCounts().dump, 1);
check('and one of the lease file', fs.reads(LEASE_FILE), 1);

// The same object, built by the same function, with the fields the drift was
// about actually in it.
let read = passCtl.context(cfg.snapshot());

check('the context is built', read.ok, true);
check('it carries the addresses a binding has reserved', type(read.ctx.reserved), 'object');
check('with the address itself in it, not merely an empty map',
	read.ctx.reserved['10.9.0.200'], '10.9.0.200');
check('and the WANs one has named', read.ctx.reservedWans['w01'], true);
check('and the rules, cut from the snapshot rather than dumped again',
	type(read.ctx.present), 'array');

// The LAN-local escape this pass wrote, read back out of the same cut. An
// empty array would satisfy `type(...) == 'array'` and prove nothing, which is
// the shape of assertion that runs and says nothing; the rule itself is what
// the escapes are reconciled against on the next pass.
let escape = null;

for (let one in read.ctx.dests) {
	if (one.dst == '10.9.0.0/24')
		escape = one;
}

check('and the destination rules the escapes are written against carry the LAN escape',
	escape != null, true);
check('which points at the router-s own table rather than at a WAN-s',
	escape.table, 254);

// And the zone the forwarding would run from is the one fw4 renders, not the
// disabled section that names the same LAN first.
check('the LAN is in the zone fw4 actually renders', read.ctx.view.byName.lan.zone, 'lan');
check('and the routes, as a handle rather than as a list',
	type(read.ctx.routes), 'object');
check('and the facts store, so a reader can ask whether it is evidence',
	read.ctx.facts.complete, true);

// =========================================================================
// A PASS OVER FACTS THAT ARE NOT EVIDENCE CHANGES NOTHING

// netifd going silent is the one failure this daemon cannot work around, and a
// pass that stopped quietly would leave every row reading as it did before with
// nothing anywhere saying why.
store.attach(scale.busFor(router, { dumpNull: true }));

rtnl.resetRuleDumps();

let refusedBefore = passCtl.report().passTotals.unread;
let refused = passCtl.pass();
check('binding unread publisher is an unread attempt', passCtl.report().passTotals.unread - refusedBefore, 1);

check('a pass over a store that is not evidence runs no instance',
	length(refused), 0);
check('and reads no rules at all - nothing is decided, so nothing is read',
	rtnl.ruleDumps(), 0);
says('the daemon says what stopped', infoCtl.info().netifd.reason,
	/netifd did not answer/);
says('and every instance says it too', infoCtl.info().instances[0].reason,
	/netifd did not answer/);

store.attach(bus);
passCtl.pass();

for (let row in infoCtl.info().instances)
	check('a complete pass clears the transient unread reason for ' + row.id,
		row.reason, '');

// Recovery still clears a read failure while instance assignment is disabled.
// Existing seats and the remembered reason for a failed seat remain distinct.
store.attach(scale.busFor(router, { dumpNull: true }));
passCtl.pass();
let previousMain = seatsCtl.main();
seatsCtl.setMain({ ...previousMain, enabled: false });
store.attach(bus);
passCtl.pass();
for (let row in infoCtl.info().instances)
	check('disabled assignment does not retain an old unread reason for ' + row.id,
		row.reason, '');
seatsCtl.setMain(previousMain);

// The named-instance reconcile door can observe incomplete facts without
// passing through the timer's refusal branch.
let recoveredInstance = seatsCtl.get('one');
let incomplete = reconcileCtl.run(recoveredInstance, {
	now: time(), facts: { complete: false, list: [], auditing: { done: 50, total: 5000 } }
});
check('a named instance refuses incomplete facts', incomplete.read, false);
says('the named instance publishes the current audit reason',
	infoCtl.summary(recoveredInstance).reason, /audit is at 50 of 5000/);
let recoveredContext = passCtl.context(cfg.snapshot());
check('the named instance has complete facts again', recoveredContext.ok, true);
check('the named instance reconciles after audit recovery',
	reconcileCtl.run(recoveredInstance, recoveredContext.ctx).ok, true);
check('the named instance clears the recovered audit reason',
	infoCtl.summary(recoveredInstance).reason, '');

// An existing seating failure remains useful after facts recover. Reading
// the router successfully does not establish that a queued client got a WAN.
recoveredInstance.lastReason = 'every WAN in the pool is full or unusable';
store.attach(scale.busFor(router, { dumpNull: true }));
passCtl.pass();
says('a current read failure takes precedence over the seating failure',
	infoCtl.summary(recoveredInstance).reason, /netifd did not answer/);
store.attach(bus);
passCtl.pass();
check('recovery preserves the independent seating failure',
	infoCtl.summary(recoveredInstance).reason, 'every WAN in the pool is full or unusable');
recoveredInstance.lastReason = '';

check('and it says so when netifd comes back', infoCtl.info().netifd.ok, true);

// =========================================================================
// A WAN GOING DOWN, WITH ZERO DUMPS [P6]

// The claim: an `interface.down` notify about a POOL WAN reaches
// `model/wans.state()` inside one loop turn, and `remap` then moves the client
// off it without asking the router anything at all. Zero dumps is the whole of
// it - a reconciler that had to go and look would be one that cannot answer a
// hotplug in the time a hotplug happens, and on a pool of five hundred
// sessions that is the difference between a line failing and an evening of
// nobody being able to work.
//
// `wan_error_grace 0` is what makes this assertable without a clock: the grace
// is what stops a five-second reconnect moving everybody, and the probe is
// about what happens AFTER it rather than about how long it is - `remap`'s own
// arithmetic (`now - since < grace`) is the same line either way.
//
// And the store is SUBSCRIBED here, which is the other half. A daemon
// subscribes at start and its passes cost netifd nothing; a process that never
// did reads netifd on every pass, which is what every block above this one is
// measuring.
uci.set(PACKAGE, 'one', 'wan_error_grace', '0');
uci.set(PACKAGE, 'one', 'clients_per_wan', '1');

for (let i = 2; i <= 8; i++)
	uci.delete(PACKAGE, sprintf('i%d', i));

reloadCtl.load();

store.reset();
store.attach(bus);

let live = store.begin(null);

check('the store is subscribed for this block', live.subscribed, true);

passCtl.pass();

let seated = seatsCtl.assignments('one');
let onFailing = length(seated.assignments) ? seated.assignments[0] : null;

check('a client is on a pool WAN to start with', onFailing != null, true);
check('and the row names the line it is on', length(onFailing.wan) > 0, true);

scale.resetBusCounts();

// The notify. Nothing else - no dump, no status, no pass yet.
// netifd omits ip4table while down (`bm.api.netifd`'s pinned source notes),
// although the configured table remains. Adoption must prove that configured
// identity from the pass's already-read network snapshot: deleting the old
// client rule as a stray would let initial fallback bypass bound error grace.
// `remapped` below proves that the client leaves through the actual remap path
// with an avoid marker, rather than through that uncounted re-seating path.
bus.notify({ type: 'interface.down',
	data: { interface: onFailing.wan, proto: 'dhcp',
		device: sprintf('eth1.%s', substr(onFailing.wan, 1)), up: false,
		errors: [ { subsystem: 'dhcp', code: 'NO_LEASE' } ] } });

check('the notify itself asked netifd nothing', scale.busCounts().dump, 0);
check('and the WAN reads as failed in the facts straight away',
	wansModel.state(store.entry(onFailing.wan), 5), 'error');
check('with the code netifd sent, not an invented one',
	wansModel.errorOf(store.entry(onFailing.wan)), 'NO_LEASE');

let after = passCtl.pass();

// THE LEVER, NOT ONLY THE OUTCOME. A client can leave a failed WAN two ways -
// `remap` moving it, or `adopt` refusing to re-adopt its rule and `drain`
// seating it again - and an assertion that only read where it ended up would be
// green with `remap` deleted. `remapped` is the reconciler's own count of
// clients this pass moved off a failing line.
check('the pass reports the move as a remap', after[0].remapped, 1);

let moved = seatsCtl.assignments('one');
let seatedNow = null;

for (let one in moved.assignments) {
	if (one.mac == onFailing.mac)
		seatedNow = one;
}

check('the client is still seated', seatedNow != null, true);
check('and has been moved off the line that failed',
	seatedNow.wan != onFailing.wan, true);
check('the whole of which cost no netifd dump at all', scale.busCounts().dump, 0);

// An ambiguous retained table is a read refusal at every public pass door.
// It must not be reported as a successful synchronous UI/CLI reconciliation.
bus.notify({type:'interface.down',data:{interface:seatedNow.wan,proto:'dhcp',
	device:sprintf('eth1.%s',substr(seatedNow.wan,1)),up:false,errors:[{code:'NO_LEASE'}]}});
uci.set('network','table_conflict','interface');
uci.set('network','table_conflict','ip4table',''+seatedNow.table);
let tableUnreadBefore=passCtl.report().passTotals.unread;
let ambiguousAll=passCtl.reconcileNow({wait:true});
check('synchronous reconciliation reports ambiguous ownership as unread',ambiguousAll.ok,false);
check('the synchronous unread reply has an explicit read flag',ambiguousAll.read,false);
says('the synchronous unread reply explains table ambiguity',ambiguousAll.reason,/ambiguous/);
check('the synchronous unread reply keeps instance reports',length(ambiguousAll.passes),1);
check('the synchronous unread reply keeps the core report',type(ambiguousAll.core),'object');
let ambiguousOne=passCtl.reconcileNow({instance:'one',wait:true});
check('named reconciliation reports ambiguous ownership as unread',ambiguousOne.read,false);
check('named unread reconciliation has no unrelated core pass',ambiguousOne.core,null);
let ambiguousTimer=passCtl.pass();
check('the timer reports ambiguous instance ownership as unread',ambiguousTimer[0].read,false);
check('all three refused attempts count as unread',passCtl.report().passTotals.unread-tableUnreadBefore,3);
uci.delete('network','table_conflict');
let recoveredWan=null;
for(let one in router) if(one.interface==seatedNow.wan) recoveredWan=one;
bus.notify({type:'interface.up',data:recoveredWan});
let healthyReply=passCtl.reconcileNow({instance:'one',wait:true});
check('healthy named reconciliation retains its successful shape',healthyReply.ok,true);
check('healthy named reconciliation does not add an unread flag',exists(healthyReply,'read'),false);
check('a healthy recovery clears table ambiguity',seatsCtl.get('one').readReason,'');

// All attempts survive polling gaps, including a thrown pass and bad clock.
let passBefore = passCtl.report().passTotals;
let telemetryTick = 100000;
let telemetryStep = 500;
passClock.attach({ millis: () => { telemetryTick += telemetryStep; return telemetryTick; } });
passCtl.pass();
telemetryStep = 1;
passCtl.pass();
let passAfter = passCtl.report().passTotals;
check('binding cumulative attempts include both passes between reads', passAfter.attempts - passBefore.attempts, 2);
check('binding slow intervening pass remains visible', passAfter.overBudget - passBefore.overBudget, 1);
check('binding stats door exposes cumulative attempts', infoCtl.stats().passTotals.attempts, passAfter.attempts);
passCtl.reconcileNow({});
check('binding scheduling a nudge does not invent a pass', passCtl.report().passTotals.attempts, passAfter.attempts);
passCtl.reconcileNow({ wait: true });
let manualPass = passCtl.report().passTotals;
check('binding synchronous UI pass is included', manualPass.attempts - passAfter.attempts, 1);
check('binding synchronous UI pass is timed', manualPass.samples - passAfter.samples, 1);
check('binding healthy synchronous pass is completed', manualPass.completed - passAfter.completed, 1);
let savedLeases = fs.readfile(LEASE_FILE);
fs.unlink(LEASE_FILE);
passCtl.pass();
check('binding missing lease counts unread despite healthy netifd', passCtl.report().passTotals.unread - manualPass.unread, 1);
passCtl.reconcileNow({ wait: true });
check('binding synchronous missing lease also counts unread', passCtl.report().passTotals.unread - manualPass.unread, 2);
seed(LEASE_FILE, savedLeases);
passCtl.reconcileNow({ instance: 'no-such-instance', wait: true });
check('binding returned refusal counts as failed attempt', passCtl.report().passTotals.errors - manualPass.errors, 1);
manualPass = passCtl.report().passTotals;
passAfter = manualPass;
let telemetryReads = 0;
passClock.attach({ millis: () => {
	telemetryReads++;
	if (telemetryReads == 2) die('injected pass exception');
	return 1000000 + telemetryReads;
} });
let telemetryThrew = false;
try { passCtl.pass(); }
catch (e) { telemetryThrew = true; }
let failedPass = passCtl.report().passTotals;
check('binding original pass exception still propagates', telemetryThrew, true);
check('binding exception is counted before propagating', failedPass.errors - passAfter.errors, 1);
check('binding exception contributes an attempt', failedPass.attempts - passAfter.attempts, 1);
passClock.attach({ millis: () => 0 });
passCtl.pass();
let unreadClock = passCtl.report().passTotals;
check('binding missing clock cannot masquerade as zero duration', unreadClock.clockErrors - failedPass.clockErrors, 1);
check('binding clock failure makes cumulative timing unread', unreadClock.read, false);
passClock.attach(null);
passCtl.reset();
check('binding reset starts a different generation', passCtl.report().passTotals.generation, unreadClock.generation + 1);
check('binding reset clears cumulative attempts', passCtl.report().passTotals.attempts, 0);

report();
