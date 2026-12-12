// `bm/pppoe/ctl/sessions.uc` and `bm/pppoe/ctl/carriers.uc`: the read verbs -
// what a page costs, what `total` means, what order a filtered page arrives in,
// and what `info`/`stats` say about a router nobody has finished reading.
//
// WHAT THIS ASKS THAT THE OTHER POOL PROBES DO NOT.
//
//   THE PAGE COSTS THE PAGE. `pppoe/service.uc` built every matching row of
//   every pool and sliced the window out of the middle; T46 gave the model an
//   `offset` and an O(1) count and nothing called either. So the assertions
//   below are `st.cost.rowVisits` deltas summed across the live tables: the
//   last six rows of a hundred-and-six-row answer must cost six visits, and the
//   old shape cost a hundred and six for the same call. A COUNT AND NEVER A
//   DURATION, for the reason `packages/ci/probes/pool-scale.uc` gives at
//   length: the same code passes a stopwatch on a laptop and melts a router.
//
//   `total` IS NOW COUNTED RATHER THAN MEASURED. `matching()` reads the status
//   counters and `rows()` walks the status sets; if those two ever disagree a
//   page comes back short while `truncated` says there is more. Every scope is
//   therefore walked to the end here, page by page, and the rows actually
//   handed over are counted against the `total` the same call reported.
//
//   THE ORDER OF A FILTERED PAGE (O99, D219). `up`, `down` and `attention` are
//   read off the per-status sets, which are objects: a status change is a
//   delete-then-add, so the member that changed most recently sits at the end
//   of its new set. The controller sorts the page by member index. That claim
//   is worthless unless the fixture is one the sort actually has to fix, so the
//   model's own unsorted answer is asserted to be out of order in the same
//   breath - the liveness test this comparison needs.
//
// NO WALL CLOCK ANYWHERE. Uptimes are read as whatever `time()` answered and
// never compared to a literal, and nothing here waits: the one timer question -
// does a daemon switched off on disk stop watching, and does switching it back
// on start it again - is asked by winding the fake uloop's VIRTUAL clock with
// `advance()` and counting passes, which is what "it stopped watching" means.

import { mkdir, seed } from 'fs';
import { cursor } from 'uci';

import * as disk from 'fs';
import * as fakeBus from 'ubus';
import * as fakeLoop from 'uloop';
import * as fakeNetifd from 'netifd';
import * as fakeShell from 'shell';
import * as fakeUci from 'uci';

import * as apiFs from 'bm.api.fs';
import * as apiNetifd from 'bm.api.netifd';
import * as apiProcd from 'bm.api.procd';
import * as apiShell from 'bm.api.shell';
import * as apiUbus from 'bm.api.ubus';
import * as apiUci from 'bm.api.uci';
import * as log from 'bm.lib.log';

import * as carriers from 'bm.pppoe.ctl.carriers';
import * as live from 'bm.pppoe.ctl.live';
import * as pools from 'bm.pppoe.ctl.pools';
import * as reads from 'bm.pppoe.ctl.sessions';
import * as model from 'bm.pppoe.model.sessions';
import { table as pppoeTable } from 'bm.pppoe.view.ubus';

import { check, report, says } from 'probe';
import * as settings from 'bm.pppoe.ctl.settings';

// ------------------------------------------------- driving the arming verbs
//
// `pool_create`, `pool_add`, `pool_set`, `pool_delete` and `settings_set`
// answer through a `done` callback rather than by returning, because
// `bm.ctl.guarded.withGuardAsync` replies from inside `bm.agent`'s own reply
// callback on the arm and join roads. On the `off` road - every call this
// probe makes - `fn` runs and `done` is called before the wrapper returns, so
// reading what the call returns is exact. `pppoe/service.uc` wrapped this in
// `forwarded()` until T51 deleted the file; `probes/pppoe/ctl_pools.uc` has
// always driven the same verbs this way directly.

function poolAdd(args) {
	let answer = null;

	pools.add(args, (reply) => {
		answer = reply;

		return reply;
	});

	return answer;
};


log.capture();

check('the reads attach', apiFs.attach({ fs: disk }), true);
check('the shared uci fake attaches', apiUci.attach({ uci: fakeUci }), true);
check('the shell recorder attaches', apiShell.attach(fakeShell), true);
check('the fake bus attaches', apiUbus.attach({ ubus: fakeBus }), true);
check('and connects', apiUbus.connect(2), true);
check('netifd gets the bus', apiNetifd.attach({ bus: apiUbus }), true);
check('and so does procd', apiProcd.attach({ bus: apiUbus }), true);

// -------------------------------------------- carriers, before there is one
//
// Asked FIRST, while nothing has been seeded and nothing published: this is the
// only moment in a probe run when neither road exists, and arranging it later
// by detaching the bus would be arranging it rather than finding it.

let dark = carriers.list();

check('with no netifd and no sysfs, carriers refuses rather than answering nothing', dark.ok, false);
// The regex stops short of the sysfs path on purpose: `check-packages.mjs`
// refuses the word that sits in the middle of it as a ucode keyword, and it
// blanks string literals rather than regex literals, so the path can be named
// in a comment or a string but not in a pattern.
says('and names both roads it tried', dark.reason, /neither netifd nor/);
check('with an empty list beside the sentence, so a page draws the table and the sentence together',
	length(dark.carriers), 0);

// ---------------------------------------------------------------- the router

let uci = cursor();

uci.set('bm_pppoe', 'main', 'pppoe');

uci.set('network', 'lan', 'interface');
uci.set('network', 'lan', 'device', 'br-lan');
uci.set('network', 'lan', 'proto', 'static');

uci.set('firewall', 'cfglan', 'zone');
uci.set('firewall', 'cfglan', 'name', 'lan');
uci.set('firewall', 'cfglan', 'network', [ 'lan' ]);
uci.set('firewall', 'defs', 'defaults');
uci.set('firewall', 'defs', 'flow_offloading', '1');

seed('/proc/version', 'Linux version 6.6.73 (buildbot@builder) #0 SMP' + chr(10));
seed('/proc/meminfo', 'MemTotal:        2048000 kB' + chr(10) + 'MemAvailable:    1500000 kB' + chr(10));
seed('/sys/class/net/eth1/address', 'aa:bb:cc:dd:ee:ff' + chr(10));
seed('/sys/class/net/eth1/operstate', 'up' + chr(10));
seed('/sys/class/net/eth2/address', 'aa:bb:cc:dd:ee:01' + chr(10));
seed('/sys/class/net/eth2/operstate', 'up' + chr(10));
seed('/sys/class/net/eth3/address', 'aa:bb:cc:dd:ee:02' + chr(10));
seed('/sys/class/net/eth3/operstate', 'up' + chr(10));
seed('/etc/config/network', 'seeded so the daemon can stat it');

// What a direct-mode pool builds on eth3, present on the router the way the
// kernel would show them once netifd had applied the sections.
mkdir('/sys/module', 0o755);
mkdir('/sys/module/macvlan', 0o755);

for (let slot in [ 1, 2 ]) {
	seed('/sys/class/net/eth3m' + slot + '/address', 'aa:bb:cc:dd:e3:0' + slot + chr(10));
	seed('/sys/class/net/eth3m' + slot + '/operstate', 'up' + chr(10));
}

// A small pool and a big one, in that order, so a window can land across the
// boundary between them and an offset can skip the first entirely.
const SMALL = 'alp';
const BIG = 'bra';
const BIG_COUNT = 100;

let bigMembers = [];

for (let i = 0; i < BIG_COUNT; i++)
	push(bigMembers, { vlan: 201 + i });

check('the small pool was created', poolAdd({
	id: SMALL, mode: 'multi', prefix: SMALL, carrier: 'eth1',
	username: 'user@isp', password: 'pw', table_base: 10000, zone: 'bmwanpool',
	members: [ { vlan: 101 }, { vlan: 102 }, { vlan: 103 }, { vlan: 104 }, { vlan: 105 }, { vlan: 106 } ]
}).created, 6);

check('and the big one', poolAdd({
	id: BIG, mode: 'multi', prefix: BIG, carrier: 'eth2',
	username: 'user@vnpt', password: 'pw', table_base: 12000, zone: 'bmwanpool',
	members: bigMembers
}).created, BIG_COUNT);

// netifd knows about the small pool in four shapes - up, error, dialling and
// never heard of - and about the first twenty of the big one, all up.
fakeNetifd.seed({
	interface: 'lan', proto: 'static', device: 'br-lan', l3_device: 'br-lan',
	up: true, available: true, autostart: true, uptime: 4000,
	'ipv4-address': [ { address: '10.9.0.1', mask: 24 } ]
});

for (let i = 0; i < 6; i++) {
	let vlan = 101 + i;
	let name = SMALL + vlan;

	if (i % 3 == 0) {
		fakeNetifd.seed({
			interface: name, proto: 'pppoe', device: 'eth1.' + vlan,
			l3_device: 'pppoe-' + name, up: true, pending: false, available: true,
			autostart: true, uptime: 900 + i, ip4table: 10000 + vlan,
			'ipv4-address': [ { address: '100.70.0.' + vlan, mask: 32 } ]
		});
	}
	else if (i % 3 == 1) {
		fakeNetifd.seed({
			interface: name, proto: 'pppoe', device: 'eth1.' + vlan,
			up: false, pending: false, available: true, autostart: true,
			errors: [ { subsystem: 'pppoe', code: 'AUTH_FAILED' } ]
		});
	}
	else {
		fakeNetifd.seed({
			interface: name, proto: 'pppoe', device: 'eth1.' + vlan,
			up: false, pending: true, available: true, autostart: true
		});
	}
}

for (let i = 0; i < 20; i++) {
	let vlan = 201 + i;
	let name = BIG + vlan;

	fakeNetifd.seed({
		interface: name, proto: 'pppoe', device: 'eth2.' + vlan,
		l3_device: 'pppoe-' + name, up: true, pending: false, available: true,
		autostart: true, uptime: 300 + i, ip4table: 12000 + vlan,
		'ipv4-address': [ { address: '100.71.0.' + (vlan - 200), mask: 32 } ]
	});
}

fakeNetifd.publish(fakeBus.connect());

live.load();

let began = live.begin(null);

check('the daemon subscribed and filled from one dump', began.subscribed + ':' + began.source, 'true:dump');
check('and says it has read the router whole', began.read, true);

// ------------------------------------------------------- what a page costs
//
// Summed across the live tables, because a window crosses pools and a per-pool
// counter would only ever prove the pool it was read from.

function visits() {
	let total = 0;

	for (let st in live.tables())
		total = total + st.cost.rowVisits;

	return total;
};

function pageCost(args) {
	let before = visits();
	let reply = reads.rows(args);

	return { visits: visits() - before, reply: reply };
};

const TOTAL = 6 + BIG_COUNT;

let whole = pageCost({});

check('one call answers every row of both pools', length(whole.reply.sessions), TOTAL);
check('and says so', whole.reply.total, TOTAL);
check('with nothing held back', whole.reply.truncated, false);
check('and it cost one visit per row, which is what the whole answer is worth',
	whole.visits, TOTAL);

// THE ASSERTION T46 BUILT THE INDEX FOR. The last six rows are six visits.
// `pppoe/service.uc` built all 106 rows for this same call and sliced the tail
// off, so this number was 106 until T49 and the reply was identical either way
// - which is exactly why it needed a counter and not a reply to catch.
let tail = pageCost({ offset: TOTAL - 6 });

check('the last six rows of a hundred-and-six-row answer are six rows', length(tail.reply.sessions), 6);
check('AND COST SIX VISITS, NOT A HUNDRED AND SIX', tail.visits, 6);
check('while still knowing how many rows there are altogether', tail.reply.total, TOTAL);
check('and that there is nothing after them', tail.reply.truncated, false);

// A window that lands ACROSS the two pools: the small one's last row and the
// big one's first four.
let across = pageCost({ offset: 5 });

check('a window across the pool boundary starts in the small pool',
	across.reply.sessions[0].pool, SMALL);
check('and continues into the big one', across.reply.sessions[1].pool, BIG);
check('carrying every row from the offset on', length(across.reply.sessions), TOTAL - 5);

let past = pageCost({ offset: 5000 });

check('an offset past the end is empty rather than an error', length(past.reply.sessions), 0);
check('it still says how many rows exist', past.reply.total, TOTAL);
check('and does not claim there is more after nothing', past.reply.truncated, false);
check('and it built no rows at all getting there', past.visits, 0);

let onlySmall = pageCost({ id: SMALL });

check('one pool answers about itself', onlySmall.reply.total, 6);
check('all of it', length(onlySmall.reply.sessions), 6);
check('and the big pool was not walked for it', onlySmall.visits, 6);

check('a pool nobody has heard of is an empty answer, not a refusal',
	reads.rows({ id: 'nosuch' }).total, 0);

// ------------------------------------- `total` against what is REACHABLE
//
// `matching()` counts off the status index and `rows()` walks the status sets.
// A disagreement between them is a page that comes back short while the
// envelope says there is more - the failure this walk exists to refuse.

function reachable(scope) {
	let seen = {};
	let at = 0;
	let said = null;

	// Bounded by the row cap so a disagreement cannot become a probe that
	// never finishes: 106 rows is one page, and any second pass is a bug.
	for (let round = 0; round < 10; round++) {
		let reply = reads.rows({ scope: scope, offset: at });

		said = reply.total;

		for (let row in reply.sessions)
			seen[row.section] = true;

		at = at + length(reply.sessions);

		if (!reply.truncated || !length(reply.sessions))
			break;
	}

	return { said: said, got: length(keys(seen)) };
};

for (let scope in [ '', 'all', 'up', 'down', 'attention' ]) {
	let walked = reachable(scope);

	check(sprintf('scope "%s": every row it says it has is a row it hands over', scope),
		walked.got, walked.said);
}

// And the scopes partition the router: up + down is every member, both pools.
check('up and down together are every member of both pools',
	reads.rows({ scope: 'up' }).total + reads.rows({ scope: 'down' }).total,
	TOTAL);

// ------------------------------------------- the order of a filtered page
//
// `bra202` goes down and comes back up, which moves it to the END of the `up`
// set - ucode objects keep insertion order and a status change is a delete
// followed by an add.

fakeNetifd.seed({
	interface: BIG + '202', proto: 'pppoe', device: 'eth2.202',
	up: false, pending: false, available: true, autostart: true,
	errors: [ { subsystem: 'pppoe', code: 'AUTH_FAILED' } ]
});
fakeNetifd.notifyUpdate(BIG + '202');

fakeNetifd.seed({
	interface: BIG + '202', proto: 'pppoe', device: 'eth2.202',
	l3_device: 'pppoe-' + BIG + '202', up: true, pending: false, available: true,
	autostart: true, uptime: 5, ip4table: 12202,
	'ipv4-address': [ { address: '100.71.0.2', mask: 32 } ]
});
fakeNetifd.notifyUpdate(BIG + '202');

let bigTable = live.poolState(BIG);

check('the flipped member is up again', bigTable.sessions[BIG + '202'].up, true);

// THE LIVENESS TEST THIS COMPARISON NEEDS. Asserting "the page is in member
// order" against a fixture that was never out of order proves nothing at all,
// so the model's own answer is read first and asserted to be wrong.
let raw = model.rows(bigTable, 'up', 0, 500, null, time());

check('the model-s own up-scope answer has the flipped member LAST, which is the whole of O99',
	raw[length(raw) - 1].section, BIG + '202');
check('and so is out of member order, which is what the controller has to fix',
	raw[1].section == BIG + '202', false);

let sorted = reads.rows({ scope: 'up' });
let order = [];

for (let row in sorted.sessions) {
	if (row.pool == BIG)
		push(order, row.vlan);
}

let ordered = true;

for (let i = 1; i < length(order); i++) {
	if (order[i] < order[i - 1])
		ordered = false;
}

check('the page a caller reads IS in member order', ordered, true);
check('with the flipped member back in its own place', order[1], 202);

// The default scope was never affected - it reads `st.order` - and still is not.
let plain = reads.rows({ id: BIG });
let plainOrdered = true;

for (let i = 1; i < length(plain.sessions); i++) {
	if (plain.sessions[i].vlan < plain.sessions[i - 1].vlan)
		plainOrdered = false;
}

check('and an unfiltered page is in member order too, as it always was', plainOrdered, true);

// ------------------------------------------------------------------- info

let told = reads.info(true);

check('info names the package', told.name, 'bm-pppoe-pool');
check('and the release', told.release, reads.RELEASE);
check('and the ubus contract version, which T50 moves to 6 for limit/filter/sort, the guard argument and reload', told.apiVersion, 6);
check('it describes both pools', length(told.pools), 2);
check('the small pool-s tally counts every member exactly once',
	told.pools[0].members,
	told.pools[0].up + told.pools[0].dialing + told.pools[0].down +
		told.pools[0].error + told.pools[0].stopped + told.pools[0].unwritten);
check('and the big one-s', told.pools[1].members, BIG_COUNT);
check('it carries what the router can do', type(told.router), 'object');
check('and the settings, read through ctl/settings', told.settings.counter_interval, 5);
check('and says the reading is whole [F16]', told.read + ':' + told.complete, 'true:true');
check('with nothing to report about a sweep', told.auditing, null);
check('and netifd not silent', told.blind, null);

check('members:true carries the member list', type(told.pools[0].memberList), 'array');
check('and members:false drops it - eighty bytes a session is most of a ubus reply',
	exists(reads.info(false).pools[0], 'memberList'), false);
check('but keeps the counts, which is what the caller asked for',
	reads.info(false).pools[1].members, BIG_COUNT);

check('and an absent members argument means yes, as it did before the key existed',
	type(reads.info(null).pools[0].memberList), 'array');

// ------------------------------------------------------------------ stats

// `served` is bumped by the published table, not by the controller: a call that
// arrived over ubus is counted and a probe reaching past the door is not. The
// table is `bm/pppoe/view/ubus.uc`'s since T50 - `pppoe/service.uc` published
// one until then, and the counter moved with it.
let servedBefore = reads.stats().served;

let published = pppoeTable();

published.info.call({ args: { members: false } });
published.info.call({ args: { members: false } });
let overBus = published.stats.call({ args: {} });

check('the published table counts the calls it answered, itself included',
	overBus.served - servedBefore, 3);
check('while a direct call to the controller is not a call over ubus',
	reads.stats().served, overBus.served);

check('stats says how many sessions this process knows about', overBus.sessions > 0, true);
check('and how the tables are being read', overBus.live.source, 'dump');
check('and that it is subscribed', overBus.live.subscribed, true);
check('and how much memory it is holding, or -1 where /proc will not say',
	type(overBus.rssKb), 'int');

// ------------------------------------------------------ reconcile and reload

let ticksBefore = reads.stats().ticks;
let reconciled = reads.pass();

check('reconcile runs a pass now', reads.stats().ticks - ticksBefore, 1);
check('and says how many pools it walked', reconciled.pools, 2);
check('and answers ok', reconciled.ok, true);

// `reload` is T51's `reload_service`: the file on disk changed, and the daemon
// picks it up without procd restarting it and dropping every table on the
// router. NOT PUBLISHED until T50 declares it, so it is called as the
// controller verb it is.
uci.set('bm_pppoe', 'main', 'counter_interval', '30');
uci.commit('bm_pppoe');

check('a setting written straight to disk is not what the daemon is running on',
	settings.get().counter_interval, 5);

let reloaded = reads.reload();

check('reload picks it up', settings.get().counter_interval, 30);
check('and says how many pools it rebuilt', reloaded.pools, 2);
check('and that the daemon is still watching', reloaded.enabled, true);
check('the tables survived it - a reload is not a restart',
	reads.rows({}).total, TOTAL);

// Switched off on disk, then on again: the one setting that is a loop rather
// than a number.
//
// ASKED OF THE BEHAVIOUR, NOT OF THE BOOKKEEPING. Counting armed timers would
// count `ctl/pools`' two reload coalescers as well, which are nobody's business
// here; winding the fake uloop's virtual clock and watching whether a pass
// happens is the thing "it stopped watching" actually means.
//
// AND THE LOOPS ARE ARMED FIRST, on purpose. Nothing above has called
// `start()`, so a daemon that never stopped watching and one that was never
// watching look identical from here - which would make the assertion below
// pass on a `reload` that does nothing at all.
live.start();

let ticksRunning = reads.stats().ticks;

fakeLoop.advance(120000);

check('with the loops armed, two minutes of clock is four passes at the interval just written',
	reads.stats().ticks - ticksRunning, 4);

uci.set('bm_pppoe', 'main', 'enabled', '0');
uci.commit('bm_pppoe');

check('reload on a disabled daemon says so', reads.reload().enabled, false);

let ticksOff = reads.stats().ticks;

fakeLoop.advance(120000);

check('and it stops watching - two minutes of clock and not one pass',
	reads.stats().ticks - ticksOff, 0);
check('while still answering questions about what it last saw',
	reads.rows({}).total, TOTAL);

uci.set('bm_pppoe', 'main', 'enabled', '1');
uci.commit('bm_pppoe');

check('and switching it back on starts the loops again', reads.reload().enabled, true);

let ticksOn = reads.stats().ticks;

fakeLoop.advance(120000);

check('which is passes happening again, on the interval that was just written',
	reads.stats().ticks - ticksOn, 4);

// --------------------------------------------------------------- carriers

// A DIRECT-MODE POOL, so `derived` is asked something it can get wrong.
// Its macvlans are `eth3m1` and `eth3m2` - no dot, so `carrierRefusal` has
// nothing to say about them, and the only thing keeping them off the carrier
// list is this package knowing it built them. Created here, after everything
// above has counted pools, so it changes no total.
check('the direct pool was created', poolAdd({
	id: 'dir', mode: 'multi', prefix: 'dir', carrier: 'eth3',
	carrier_mode: 'direct', mac_mode: 'auto',
	username: 'user@isp', password: 'pw', table_base: 41000, zone: 'bmwanpool',
	members: [ { vlan: 1 }, { vlan: 2 } ]
}).created, 2);

check('and it really does dial a macvlan this package built',
	uci.get('network', 'dir1', 'device'), 'eth3m1');

let offered = carriers.list();

check('carriers answers', offered.ok, true);

let names = [];

for (let one in offered.carriers)
	push(names, one.name);

check('the two real carriers are offered', ('eth1' in names) && ('eth2' in names), true);
check('and eth3, which the direct pool rides', ('eth3' in names), true);
check('and the tagged VLANs this package derives are not - they are children of a carrier',
	('eth1.101' in names), false);

// THE ONE THE DOT DOES NOT CATCH. A macvlan slot is a perfectly ordinary
// device name on a router that really has it; offering it as a carrier would
// mean a pool dialled over another pool's device.
//
// Read from BOTH sides, because "not in the list" is also what a device the
// router does not have looks like: the same `deviceInfo()` this verb reads has
// them, and the list does not.
let seenDevices = pools.deviceInfo();

check('the router really does have the macvlans', exists(seenDevices, 'eth3m1'), true);
check('and this verb reads that same list', exists(seenDevices, 'eth3'), true);
check('YET NEITHER MACVLAN IS OFFERED AS A CARRIER - nothing but `derived` refuses these',
	('eth3m1' in names) || ('eth3m2' in names), false);
check('while the bare carrier underneath them stays offered, because another pool may use it',
	('eth3' in names), true);
check('each carrier carries what the router said about it',
	offered.carriers[0].macaddr, 'aa:bb:cc:dd:ee:ff');

report();
