// The pool daemon with five hundred sessions on it.
//
// `pool-lifecycle.uc` next door asks whether the arithmetic is right, against a
// pool of three. That is the correct size for that question and the wrong size
// for this one: a pass that walks every pool's member list for every dumped
// interface, and one that looks the interface up, behave identically at three
// members and are a quarter of a million comparisons apart at five hundred.
//
// So this file measures. Every assertion here is a count or a cost rather than
// a verdict, and the numbers are the ones a router carrying a real pool would
// produce.

import { seed, wipe } from 'fs';
import { cursor } from 'uci';

import * as netifd from 'netifd';
import * as fakeBus from 'ubus';

import * as apiNetifd from 'bm.api.netifd';
import * as apiUbus from 'bm.api.ubus';
import * as live from 'bm.pppoe.ctl.live';
import * as sessionsModel from 'bm.pppoe.model.sessions';
import { fromSpec } from 'bm.pppoe.model.record';
import * as uciLib from 'uci';

import { check, report, says } from 'probe';
import * as actions from 'bm.pppoe.ctl.actions';
import * as pools from 'bm.pppoe.ctl.pools';
import * as reads from 'bm.pppoe.ctl.sessions';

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


let uci = cursor();

// The shipped conffile, as a router that has this package installed holds it.
// `/etc/config/bm_pppoe` carries `config pppoe 'main'` and nothing else until a
// pool is created (`packages/bm-pppoe-pool/files/etc/config/bm_pppoe`), and the
// fixture has to say so since T47: `api/uci`'s writes LOAD the package before
// they touch it (`api/uci_edit.uc:61`), so a store that has never heard of
// `bm_pppoe` is a router with no conffile, which is not a router this package
// is installed on.
uci.set('bm_pppoe', 'main', 'pppoe');

// And the two the firewall half needs, for the same reason: a stock
// `/etc/config/firewall` with the `lan` zone every OpenWrt ships, so
// `api/firewall.zones()` has a package to read and `lanZone()` answers from a
// real zone rather than from the controller's fallback; and a `/proc/version`
// at or above 4.10, because `mtu_fix` below that makes fw4 skip the WHOLE zone
// and `api/firewall.ensureZone` refuses to write it (`firewall4-src/root/usr/share/ucode/fw4.uc:2039-2042`). A
// pool asks for `mtu_fix` by default, so a fixture without a kernel version is
// a fixture where no pool zone can be written at all.
uci.set('firewall', 'cfglan', 'zone');
uci.set('firewall', 'cfglan', 'name', 'lan');
uci.set('firewall', 'cfglan', 'network', [ 'lan' ]);
seed('/proc/version', 'Linux version 6.6.73 (buildbot@builder) #0 SMP' + chr(10));


const PREFIX = 'fpt';
const MEMBERS = 500;
const FIRST_VLAN = 101;

// --------------------------------------------------------------- the router

uci.set('network', 'lan', 'interface');
uci.set('network', 'lan', 'proto', 'static');
uci.set('network', 'lan', 'device', 'br-lan');
uci.set('network', 'lan', 'ipaddr', '10.9.0.1');

// fw4's software flow offload, on. Above sixty-four sessions the create check
// refuses a pool without it - every session installs three routing rules and
// the kernel walks the whole list for every packet - so a fixture of five
// hundred that did not say either way would be testing the refusal.
uci.set('firewall', 'defs', 'defaults');
uci.set('firewall', 'defs', 'flow_offloading', '1');

seed('/proc/meminfo', 'MemTotal:        2048000 kB' + chr(10) + 'MemAvailable:    1500000 kB' + chr(10));

// The pool as the daemon itself would write it: five hundred members, created
// through the same call the app and the CLI use, so the fixture cannot describe
// a router the daemon would never produce.
seed('/sys/class/net/eth1/address', 'aa:bb:cc:dd:ee:ff' + chr(10));
seed('/sys/class/net/eth1/operstate', 'up' + chr(10));
seed('/sys/class/net/eth2/address', 'aa:bb:cc:dd:ee:f0' + chr(10));
seed('/sys/class/net/eth2/operstate', 'up' + chr(10));

let wanted = [];

for (let i = 0; i < MEMBERS; i++)
	push(wanted, { vlan: FIRST_VLAN + i });

let made = poolAdd({
	id: PREFIX, mode: 'multi', prefix: PREFIX, carrier: 'eth1',
	username: 'user@isp', password: 'pw', table_base: 10000,
	zone: 'bmwanpool', members: wanted
});

check('the pool was created', made.ok, true);
check('with five hundred members', made.created, MEMBERS);

seed('/etc/config/network', 'seeded so the daemon can stat it');

// netifd: every member up, and five hundred interfaces of somebody else's on
// the same router - which is what makes the index worth having rather than a
// tidier way of writing the same walk.
//
// AND IT IS A ROUTER ON THE BUS, NOT A RETURN VALUE. Since T48 the daemon reads
// netifd through `api/netifd` - one subscription made before the fill, one
// start-up dump, then the audit - so a probe handing `bm.pppoe.service` a bus of
// its own would be driving a door that no longer exists. Everything below goes
// through `api/ubus.call` for real.
let dump = netifd.dumpOf(PREFIX, FIRST_VLAN, MEMBERS, { foreign: 500 });

check('the fake bus attaches to api/ubus', apiUbus.attach({ ubus: fakeBus }), true);
check('and connects', apiUbus.connect(2), true);
check('api/netifd takes api/ubus rather than the C module', apiNetifd.attach({ bus: apiUbus }), true);

let served = fakeBus.connect();

check('the whole fixture is a published router', netifd.seedAll(dump), MEMBERS + 501);
netifd.publish(served);

live.load();

let began = live.begin(null);

check('the daemon subscribed BEFORE it filled', began.subscribed, true);
check('and the start-up dump is what filled it', began.source, 'dump');
check('so the tables are a whole reading of the router', began.read, true);

// ------------------------------------------------------------- the fixture

check('every member is in the index', reads.stats().indexSize, MEMBERS);
// Built when the configuration is read and not on every pass: twice so far,
// once for the create and once for the load above.
let builtSoFar = reads.stats().indexBuilds;
check('and the dump has the router-s own interfaces in it too', length(dump.interface), MEMBERS + 501);

// ------------------------------------------------------------- one pass

live.pass();

let after = reads.stats();

// The fill folded five hundred members out of a thousand and one interfaces:
// the router's own lan and five hundred foreign ones cost one failed lookup
// each and reach no table. `dumpEntries` counts what was folded since the
// previous pass, whichever road it came in on.
check('the fill folded every member and nothing else', after.pass.dumpEntries, MEMBERS);
check('and the dump it came from really did carry the whole router',
	length(dump.interface), MEMBERS + 501);
check('every member is known', after.sessions, MEMBERS);
check('and every one of them is up', reads.info({}).pools[0].up, MEMBERS);
check('nothing is waiting to be redialled', after.queueDepth, 0);
check('the pass timed itself', after.pass.totalMs >= 0, true);
check('and did not rebuild the index', after.indexBuilds, builtSoFar);

// A foreign interface is not somebody's session. Folded into a pool by a loop
// that matched on the wrong thing, it would be a member this daemon believes in
// and netifd has never heard of.
check('and no foreign interface became a member', after.sessions, MEMBERS);

// ------------------------------------------------------- the config cadence

// Assigned and never read - it was already so before T51 renamed the
// module this line calls, and a repoint is not the place to add the
// comparison it looks like it was meant to have.
let configReadsAtStart = reads.stats().pass.configReads;

for (let i = 0; i < 24; i++)
	live.pass();

check('the configuration is not re-read on every pass', uciLib.foreachCount('network', 'interface') < 30, true);
check('and the last pass did not read it', reads.stats().pass.configReads, 0);

// Until it changes, and then it is read again on the next pass.
seed('/etc/config/network', 'edited by somebody at a shell');
live.pass();

check('a file that changed is read again', reads.stats().pass.configReads, 1);
live.pass();
check('and only once', reads.stats().pass.configReads, 0);

// -------------------------------------------------------- the redial queue

// A hundred sessions go down and stay down. The queue used to be an array that
// only ever shed entries from its front, so a redial every interval for a week
// was twenty thousand entries describing five hundred sessions.
let downed = [];

for (let i = 0; i < 100; i++)
	push(downed, sprintf('%s%d', PREFIX, FIRST_VLAN + i));

// `setDown` edits the very entry objects the published router answers from, so
// one dump audit - the 60 s road a router under the ceiling keeps - is what
// brings the hundred down sessions in.
netifd.setDown(dump, downed);
live.dumpAudit();
live.pass();

check('the daemon knows how many are waiting', reads.stats().queueDepth, 100);

// Two hundred rounds of redialling, which is a week of a flapping pool.
let pool = live.poolState(PREFIX);
// From the router's own clock, because the sessions were marked down against
// it: a probe clock starting at zero would make every session look as though it
// went down in 1970 and nothing would ever be due.
let clock = time();

for (let round = 0; round < 200; round++) {
	clock = clock + 200;

	let due = sessionsModel.dueForRedial(pool, 120, 20, clock);

	for (let one in due)
		sessionsModel.redialled(pool, one, clock);
}

check('nothing grew that is not a session', exists(pool, 'downQueue'), false);
check('and the number waiting is still the number down', sessionsModel.queueDepth(pool), 100);

// Longest down first, which is what the queue was for.
let first = sessionsModel.dueForRedial(pool, 1, 5, clock + 10000);
check('the redial batch is the size asked for', length(first), 5);

// ------------------------------------- a table that has not been read [F16]

// The daemon has taken a dump that answered, so it has read every member of
// this pool at least once and says so. Until it had, the hundred sessions
// above were not "a hundred sessions that are down" - they were a hundred
// sessions nothing had looked at, which is the same shape in memory and the
// opposite fact about the router.
check('a pool the daemon has dumped says it has been read', sessionsModel.readState(pool).complete, true);

sessionsModel.setComplete(pool, false);

check('a table that has not been read whole offers nothing to redial',
	length(sessionsModel.dueForRedial(pool, 1, 5, clock + 10000)), 0);
check('while still holding everything it knows is down', sessionsModel.queueDepth(pool), 100);
check('and saying, in the word the envelope uses, that it cannot vouch for it',
	sessionsModel.readState(pool).read, false);

sessionsModel.setComplete(pool, true);
check('and the moment it has been read again, the same call answers',
	length(sessionsModel.dueForRedial(pool, 1, 5, clock + 10000)), 5);

// ------------------------------------------- what a page costs, 500 and 5000

// EVERY NUMBER HERE IS A COUNT AND NOT A DURATION. `st.cost.rowVisits` counts
// the sections a page actually looked at. Timing the call instead would
// measure this machine: the same code that walks five thousand members per
// page passes a stopwatch test on a fast laptop and melts a router, and a
// loaded CI box fails one having done nothing wrong.
// Asked of the model directly, because the shim keeps 2.5.0's four-argument
// shape and always pages from zero - the five-argument call below is the one
// `pppoe/ctl/sessions` makes at T49, and it is the one with the offset in it.
function pageCost(table, offset, limit) {
	let before = table.cost.rowVisits;
	let page = sessionsModel.rows(table, '', offset, limit, null, time());

	return { visits: table.cost.rowVisits - before, rows: length(page) };
};

// Five thousand members, built as a record rather than through poolAdd: this
// is the model's cost being measured, and writing five thousand uci sections
// to measure it would be measuring the fake cursor instead.
let hugeMembers = [];

for (let i = 0; i < 5000; i++)
	push(hugeMembers, { vlan: 1 + i });

let huge = sessionsModel.create(fromSpec('huge', {
	mode: 'multi', prefix: 'hug', carrier: 'eth1', table_base: 20000,
	username: 'u@isp', password: 'pw', members: hugeMembers
}, time()));

check('the big table really is ten times the pool above', length(huge.order), 5000);

let atFiveHundred = pageCost(pool, 0, 100);
let atFiveThousand = pageCost(huge, 0, 100);

check('a page of a hundred is a hundred rows at five hundred members', atFiveHundred.rows, 100);
check('and a hundred rows at five thousand', atFiveThousand.rows, 100);
check('and it cost a hundred visits at five hundred', atFiveHundred.visits, 100);
check('and the same hundred at five thousand - flat, not ten times',
	atFiveThousand.visits, atFiveHundred.visits);

// The last page, which is the half an offset buys: row 4900 of 5000 is an
// array index into the member order, not a walk that discards 4900 rows.
let lastPage = pageCost(huge, 4900, 100);

check('the last page of five thousand is a full page', lastPage.rows, 100);
check('and cost what the first page cost', lastPage.visits, atFiveThousand.visits);

// ------------------------------------------------------- rows, per pool

// A second pool, so the row cap has two of them to be shared badly between.
let second = [];

for (let i = 0; i < MEMBERS; i++)
	push(second, { vlan: 201 + i });

let made2 = poolAdd({
	id: 'vnp', mode: 'multi', prefix: 'vnp', carrier: 'eth2',
	username: 'user@vnpt', password: 'pw', table_base: 11000,
	zone: 'bmwanpool', members: second
});

check('the second pool was created', made2.created, MEMBERS);

// A pool created while the daemon is running has to join the sweep at once: the
// audit is what makes a table complete, and members it has never heard of are
// members nothing will ever read. Asked here, before any fill runs, because a
// fill re-points the auditor on its own and would hide a `load()` that does not.
check('a pool created while the daemon is running joins the sweep at once',
	live.tick().total, MEMBERS * 2);

let page = reads.rows({});

check('a page is the cap', length(page.sessions), 500);
check('and says how many rows there are altogether', page.total, 1000);
check('so a reader knows it is not the whole answer', page.truncated, true);

let rest = reads.rows({ offset: 500 });

check('the rest are reachable', length(rest.sessions), 500);
check('and that is all of them', rest.truncated, false);

// The failure this replaces: asked for the second pool by name, every one of
// its members came back rather than none of them.
let onlySecond = reads.rows({ id: 'vnp' });

check('one pool answers about itself', onlySecond.total, MEMBERS);
check('all of it', length(onlySecond.sessions), MEMBERS);
check('and says it is complete', onlySecond.truncated, false);

// A window that STARTS INSIDE the first pool and runs into the second: the
// only shape that can see whether each pool is asked for what is left of the
// page or for a whole one. Everything above lands on a pool boundary, where
// the two are the same number.
let straddle = reads.rows({ offset: 250 });

check('a window that starts inside the first pool still stops at the cap',
	length(straddle.sessions), 500);
check('and it is the two pools joined at the seam, not one of them twice',
	straddle.sessions[0].pool + ':' + straddle.sessions[499].pool, PREFIX + ':vnp');

let past = reads.rows({ offset: 5000 });
check('an offset past the end is empty rather than an error', length(past.sessions), 0);

// ------------------------------------------------------------ going blind

// netifd stops answering the dump. THIS IS NOT THE CEILING REFUSING IT - a
// refusal is policy and a silence is a fault, and the two are counted apart:
// `blind` climbs here and `refused` does not move.
netifd.silence('dump', true);

live.dumpAudit();
live.dumpAudit();

let unseen = reads.rows({ id: PREFIX });

check('the daemon says it cannot see', unseen.blind != null, true);
check('and for how long it has not', unseen.blind.failures, 2);
check('while the rows are still there, being the last it saw', length(unseen.sessions), MEMBERS);
check('and a silence is never counted as a refusal', reads.stats().live.refused, 0);

netifd.silence('dump', false);
live.dumpAudit();

check('and when netifd comes back it says so', reads.rows({}).blind, null);

// -------------------------------------------- above the ceiling [P15, F16]

// The second pool's members join the router, which puts it past `DUMP_MAX`
// (1160 by default, §2.2's H3 row): 1001 interfaces plus five hundred more.
let vnpDump = netifd.dumpOf('vnp', 201, MEMBERS, {});

check('the router is now bigger than one dump may carry',
	netifd.seedAll(vnpDump) + MEMBERS + 501 > 1160, true);

let dumpsBefore = apiNetifd.stats().dumps;
let refusedBefore = reads.stats().live.refused;

check('the dump audit is refused rather than taken', live.dumpAudit().reason, 'too-large');
check('and it is counted as a refusal, not as a silence',
	reads.stats().live.refused - refusedBefore, 1);
check('the tables keep what they had - a refused read never empties one',
	reads.rows({ id: PREFIX }).total, MEMBERS);
check('and netifd was still asked exactly once, which is what the ceiling costs',
	apiNetifd.stats().dumps - dumpsBefore, 1);

// The audit is the reading from here on, at fifty names a second.
let statusesBefore = apiNetifd.stats().statuses;
let swept = live.tick();

check('one tick reads the sweep budget and no more',
	apiNetifd.stats().statuses - statusesBefore, live.AUDIT_BUDGET);
check('and says how far through the router it has got', swept.total, MEMBERS * 2);
check('which is not all of it yet', swept.done < swept.total, true);

// ------------------------------------------------------ actions by pool id

let downAll = actions.run({ action: 'down', id: 'vnp' });

check('a whole pool can be named', downAll.ok, true);
check('and every one of its members acted on', length(downAll.sections), MEMBERS);
check('without touching the other pool', downAll.pool, 'vnp');

let mixed = actions.run({ action: 'down', id: 'vnp', sections: [ 'vnp201', 'fpt101' ] });

check('sections outside the named pool are refused', length(mixed.sections), 1);
check('and named rather than silently dropped', mixed.skipped[0], 'fpt101');

let nopool = actions.run({ action: 'down', id: 'nosuch' });
check('a pool that is not there is said so', nopool.ok, false);
says('by name', nopool.reason, /no pool called nosuch/);

// ------------------------------------------------- what the router can carry

function hasFinding(result, level, needle) {
	for (let one in (type(result.findings) == 'array') ? result.findings : []) {
		if (one.level == level && index(one.label, needle) >= 0)
			return true;
	}

	return false;
};

// Offload off, and a pool large enough for it to matter. This is the refusal
// that turns "my ISP is slow" into "turn this on".
uci.set('firewall', 'defs', 'flow_offloading', '0');

let refused = pools.check({
	id: 'big', mode: 'multi', prefix: 'big', carrier: 'eth1',
	username: 'u@isp', password: 'pw', table_base: 12000, zone: 'bmwanpool',
	members: wanted
});

check('a large pool without flow offload is refused', refused.ok, false);
check('and says which setting it is', hasFinding(refused, 'error', 'need fw4 flow offload'), true);
check('the check says what the router answered', refused.router.flowOffload, false);

// Sixty-four is the threshold, so sixty-four is not over it.
let small = [];
for (let i = 0; i < 64; i++)
	push(small, { vlan: 900 + i });

let allowed = pools.check({
	id: 'small', mode: 'multi', prefix: 'sml', carrier: 'eth1',
	username: 'u@isp', password: 'pw', table_base: 13000, zone: 'bmwanpool',
	members: small
});

check('a pool at the threshold is not refused for it', hasFinding(allowed, 'error', 'need fw4 flow offload'), false);

uci.set('firewall', 'defs', 'flow_offloading', '1');

let fine = pools.check({
	id: 'big', mode: 'multi', prefix: 'big', carrier: 'eth1',
	username: 'u@isp', password: 'pw', table_base: 12000, zone: 'bmwanpool',
	members: wanted
});

check('with it on, the same pool passes', hasFinding(fine, 'error', 'need fw4 flow offload'), false);
check('and it is said so rather than left unsaid', hasFinding(fine, 'pass', 'flow offload is on'), true);

// Memory. Five hundred more sessions on a router with sixty megabytes free is
// not a warning, it is a refusal.
seed('/proc/meminfo', 'MemTotal:         131072 kB' + chr(10) + 'MemAvailable:      60000 kB' + chr(10));

let tight = pools.check({
	id: 'big', mode: 'multi', prefix: 'big', carrier: 'eth1',
	username: 'u@isp', password: 'pw', table_base: 12000, zone: 'bmwanpool',
	members: wanted
});

check('a router without the memory is told', hasFinding(tight, 'error', 'does not have the memory'), true);

seed('/proc/meminfo', 'MemTotal:        2048000 kB' + chr(10) + 'MemAvailable:    1500000 kB' + chr(10));

// ------------------------- a restart at five thousand, above the ceiling [P15]
//
// The row the design asks for by name: five thousand sessions, a router too big
// for one dump, and a daemon that has just restarted. What it must do is say so
// - every reply `read:false` with `auditing n of m` - and redial NOTHING until
// the audit has been round the whole member list once, which at fifty names a
// second is about a hundred seconds.
//
// Ten pools of five hundred, because five hundred is `MEMBER_MAX` and a VLAN id
// stops at 4094: five thousand tagged members do not fit on one carrier however
// the pools are cut, so the fixture has six of them, which is also what a router
// carrying this many sessions really looks like.

for (let i = 3; i <= 6; i++) {
	seed(sprintf('/sys/class/net/eth%d/address', i), sprintf('aa:bb:cc:dd:ee:%02d', i) + chr(10));
	seed(sprintf('/sys/class/net/eth%d/operstate', i), 'up' + chr(10));
}

for (let slot = 0; slot < 8; slot++) {
	let members = [];
	let first = (slot % 2) ? 700 : 101;

	for (let i = 0; i < MEMBERS; i++)
		push(members, { vlan: first + i });

	let built = poolAdd({
		id: sprintf('big%d', slot),
		mode: 'multi',
		prefix: sprintf('b%d', slot),
		carrier: sprintf('eth%d', 3 + int(slot / 2)),
		username: 'user@isp',
		password: 'pw',
		table_base: 20000 + slot * 2000,
		zone: 'bmwanpool',
		members: members
	});

	check(sprintf('pool %d of eight was created', slot + 1), built.created, MEMBERS);
}

live.reset();
live.load();

check('five thousand members on one router', reads.stats().indexSize, 5000);

let restart = live.begin(null);

check('the daemon subscribes before anything else, restart or not', restart.subscribed, true);
check('and the start-up dump is refused at this size', restart.source, 'audit');
check('so nothing has been read yet', restart.read, false);
check('every reply says so', reads.info({}).read, false);
check('and says how much there is to read', reads.info({}).auditing.total, 5000);

// A session that has been down for hours, written into the table rather than
// waited for - a probe cannot move the clock the daemon reads, and `downSince`
// is the field the watchdog decides on.
let waiting = live.poolState(PREFIX);

waiting.sessions[sprintf('%s%d', PREFIX, FIRST_VLAN)] = {
	section: sprintf('%s%d', PREFIX, FIRST_VLAN), up: false, pending: false,
	since: 0, downSince: time() - 100000, redials: 0, autostart: true
};
waiting.waiting[sprintf('%s%d', PREFIX, FIRST_VLAN)] = time() - 100000;
waiting.waitingCount = 1;

let netifdBefore = netifd.routerCounts();

// Ninety-nine seconds of the audit, one tick each.
for (let i = 0; i < 99; i++) {
	live.tick();
	live.pass();
}

let nearly = reads.info({});

check('ninety-nine ticks in, the sweep is one tick short of the router',
	nearly.auditing.done, 4950);
check('so every reply still says it cannot vouch for the rows', nearly.read, false);
check('AND THE WATCHDOG HAS REDIALLED NOTHING IN ALL THAT TIME - a daemon that has read a fifth of a router must not redial the four fifths it has not looked at',
	(netifd.routerCounts().up - netifdBefore.up) + ':' + (netifd.routerCounts().down - netifdBefore.down), '0:0');

let finished = live.tick();

check('the hundredth tick finishes the sweep', finished.done, 5000);
check('which is the whole of the member list', finished.total, 5000);
check('and that is what makes the tables read - one whole pass, not one fold',
	reads.info({}).read, true);
check('so the reply stops saying it is auditing', reads.info({}).auditing, null);
check('a hundred ticks of the budget is what five thousand costs', live.AUDIT_BUDGET * 100, 5000);

// And now, with evidence, the watchdog acts.
live.pass();

check('the session that has been down for hours is redialled the moment the tables are read',
	(netifd.routerCounts().down - netifdBefore.down) >= 1, true);

report();
