// `bm/pppoe/ctl/live.uc`: where a session's truth comes from, and what the
// daemon says while it does not have all of it yet.
//
// THE FAKE IS A ROUTER, NOT A RETURN VALUE. `packages/ci/fakes/netifd.uc`
// publishes `network`, `network.interface`, `network.interface.<name>` and
// `network.device` on `packages/ci/fakes/ubus.uc`'s bus, so every read below
// goes through `api/ubus` and `api/netifd` for real, and every notify is a real
// `ubus.notify` on the aggregate object delivered to whatever
// `api/netifd.subscribe` registered. A probe that called `live.fold()` by hand
// would prove the fold and nothing about the subscription.
//
// WHAT THIS FILE IS FOR, in one line each:
//
//   - subscribe BEFORE the fill, and one dump at start rather than one a pass;
//   - the three fields that were not netifd's spelling: the LAST error rather
//     than the first, `table` null rather than 0, and `ipv4` without the `ptp`
//     key the api adds - each of them a wire-visible shape;
//   - a notify flipping a session inside one loop turn, with no dump and no
//     per-name read;
//   - the kernel as a TRIGGER: a netlink message about one of our devices
//     queues a priority read and costs nothing until the next tick;
//   - `complete` moving only on a WHOLE read - never on a notify, never on a
//     sweep something went dark in, never while netifd itself is gone;
//   - what a reply says while it is false: `read:false` and `auditing n of m`,
//     and a watchdog that redials nothing;
//   - the object dropped, and every reply saying so for as long as it stays
//     gone.
//
// NO CLOCK ASSERTION HERE ANY MORE. The retry that puts the object back with
// nobody having asked used to be this file's own `rejoinSoon()`, wound by the
// fake uloop's virtual clock; O105 (T66) moved it to `bm.pppoe.runtime.
// rejoin`, so proving it now means driving `bm.pppoe.runtime.daemon`, not
// `ctl/live` alone - `probes/runtime/pppoe_daemon.uc` is where that half of
// this list lives now. A session's "down for hours" is still written into the
// table by this probe rather than waited for, and the comment where that
// happens says why.

import { seed } from 'fs';
import { cursor } from 'uci';

import * as disk from 'fs';
import * as fakeBus from 'ubus';
import * as fakeNetifd from 'netifd';
import * as fakeShell from 'shell';
import * as fakeUci from 'uci';
import * as kernel from 'rtnl';

import * as apiFs from 'bm.api.fs';
import * as apiNetifd from 'bm.api.netifd';
import * as apiProcd from 'bm.api.procd';
import * as apiRtnl from 'bm.api.rtnl';
import * as apiShell from 'bm.api.shell';
import * as apiUbus from 'bm.api.ubus';
import * as apiUci from 'bm.api.uci';
import * as log from 'bm.lib.log';

import * as live from 'bm.pppoe.ctl.live';
import * as sessions from 'bm.pppoe.model.sessions';

import { check, report, says } from 'probe';
import * as passClock from 'bm.lib.clock';
import * as reads from 'bm.pppoe.ctl.sessions';
import * as settings from 'bm.pppoe.ctl.settings';
import * as pools from 'bm.pppoe.ctl.pools';
import * as network from 'bm.pppoe.ctl.network';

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

function settingsSet(args) {
	let answer = null;

	settings.set(args, (reply) => {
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
seed('/etc/config/network', 'seeded so the daemon can stat it');

const PREFIX = 'hld';

let made = poolAdd({
	id: PREFIX, mode: 'multi', prefix: PREFIX, carrier: 'eth1',
	username: 'user@isp', password: 'pw', table_base: 10000, zone: 'bmwanpool',
	members: [ { vlan: 101 }, { vlan: 102 }, { vlan: 103 } ]
});

check('the pool was created', made.ok, true);
check('with three members', made.created, 3);

// ------------------------------------------------------- netifd, as a router
//
// `hld101` is up with an address and a table. `hld102` is down and has failed
// TWICE, with different codes - which is the only way to tell a reader of the
// first error from a reader of the last. `hld103` netifd has never heard of:
// the section is written, nothing has dialled it.

fakeNetifd.seed({
	interface: 'lan', proto: 'static', device: 'br-lan', l3_device: 'br-lan',
	up: true, available: true, autostart: true, uptime: 4000,
	'ipv4-address': [ { address: '10.9.0.1', mask: 24 } ]
});

fakeNetifd.seed({
	interface: PREFIX + '101', proto: 'pppoe', device: 'eth1.101',
	l3_device: 'pppoe-' + PREFIX + '101', up: true, pending: false,
	available: true, autostart: true, uptime: 900, ip4table: 10101,
	'ipv4-address': [ { address: '100.70.0.101', mask: 32, ptpaddress: '100.70.0.1' } ]
});

fakeNetifd.seed({
	interface: PREFIX + '102', proto: 'pppoe', device: 'eth1.102',
	up: false, pending: false, available: true, autostart: true,
	errors: [
		{ subsystem: 'pppoe', code: 'FIRST_FAILURE' },
		{ subsystem: 'pppoe', code: 'AUTH_FAILED' }
	]
});

fakeNetifd.publish(fakeBus.connect());

// --------------------------------------------- subscribe, then fill [N4, F16]

let startupDeviceReads = [];
fakeBus.dropObject('network.device');
fakeBus.addObject('network.device', { status: { args: { name: '' }, call: (req) => {
	push(startupDeviceReads, req.args.name ?? '');
	return req.args.name == 'eth1' ? { present: true, up: true, macaddr: 'aa:bb:cc:dd:ee:ff' } : 2;
} } });
live.load();
check('startup reads each configured carrier once by name', join(',', startupDeviceReads), 'eth1');

let began = live.begin(null);

check('the daemon subscribed BEFORE it filled', began.subscribed, true);
check('the start-up dump is what filled it', began.source, 'dump');
check('so the tables say they have been read whole', began.read, true);
check('one dump, and not one per-name read with it',
	apiNetifd.stats().dumps + ':' + apiNetifd.stats().statuses, '1:0');
check('the kernel listener was registered too', reads.stats().live.kernel, true);

let table = live.poolState(PREFIX);

check('the member netifd says is up is up', table.sessions[PREFIX + '101'].up, true);
check('with the table netifd carries', table.sessions[PREFIX + '101'].table, 10101);
check('and the address', table.sessions[PREFIX + '101'].ipv4.addr, '100.70.0.101');

// `api/netifd.normalise` adds `ptp` to every address it reads - the PPPoE peer.
// A new key inside a `SessionRow` is a contract change, and T48 is not the task
// that makes one, so the fold takes `addr` and `mask` and leaves it.
check('and no third key inside the address, which the wire has never carried',
	exists(table.sessions[PREFIX + '101'].ipv4, 'ptp'), false);

check('the member that failed is down', table.sessions[PREFIX + '102'].up, false);
check('AND CARRIES THE LAST ERROR, NOT THE FIRST - netifd appends, so the last entry is why it failed THIS time, while api/netifd.errorCode hands back errors[0]',
	table.sessions[PREFIX + '102'].errorCode, 'AUTH_FAILED');
check('an interface with no ip4table reads as null rather than as table zero',
	table.sessions[PREFIX + '102'].table, null);

check('the member netifd has never heard of has no session row at all',
	exists(table.sessions, PREFIX + '103'), false);
check('but it is still a member of the pool', length(table.order), 3);

check('the fill folded three interfaces and ignored the router-s own lan',
	reads.stats().live.folds, 2);

// A failed configuration read is not evidence that an interface disappeared.
fakeUci.fault('cursor', true);
check('unread network rescan reports failure', live.rescanWritten(), false);
check('unread network retains the known up state', sessions.statusOf(table, PREFIX + '101'), 'up');
check('unread network makes session pages stale', reads.rows({ id: PREFIX, limit: 50 }).read, false);
check('unread network makes filtered pages stale', reads.rows({ id: PREFIX, limit: 50, filter: '101' }).read, false);
check('unread network makes info stale', reads.info(false).read, false);
check('unread network makes stats incomplete', reads.stats().live.complete, false);
says('unread network exposes its recovery reason', reads.rows({ id: PREFIX, limit: 50 }).reason, /\/etc\/config\/network/);
check('unread network stops watchdog decisions', length(sessions.dueForRedial(table, 1, 20, time() + 3600)), 0);
check('unread configuration blocks pool completeness', table.complete, false);
live.fill();
check('a good netifd fill does not hide the configuration failure', live.readState().read, false);
check('a good netifd fill keeps the pool watchdog gated', table.complete, false);
fakeUci.fault('cursor', false);
live.pass();
check('unchanged mtime still permits configuration recovery', live.readState().read, true);
check('configuration recovery restores the known up state', sessions.statusOf(table, PREFIX + '101'), 'up');
check('configuration recovery clears the read reason', reads.info(false).reason, null);
let absent = network.stateOf({ prefix: 'absent', members: [ { vlan: 101 } ] });
check('a successfully read missing section is still empty', length(keys(absent.written)), 0);

// --------------------------------------------------- a notify, in one turn

let dumpsBefore = apiNetifd.stats().dumps;
let statusesBefore = apiNetifd.stats().statuses;

fakeNetifd.seed({
	interface: PREFIX + '102', proto: 'pppoe', device: 'eth1.102',
	l3_device: 'pppoe-' + PREFIX + '102', up: true, pending: false,
	available: true, autostart: true, uptime: 3, ip4table: 10102,
	'ipv4-address': [ { address: '100.70.0.102', mask: 32 } ]
});

fakeNetifd.notifyUpdate(PREFIX + '102');

check('a notify flips the session inside one loop turn',
	live.poolState(PREFIX).sessions[PREFIX + '102'].up, true);
check('with everything the notify carried, because it carries the whole status',
	live.poolState(PREFIX).sessions[PREFIX + '102'].table, 10102);
check('and it cost no dump and no per-name read',
	(apiNetifd.stats().dumps - dumpsBefore) + ':' + (apiNetifd.stats().statuses - statusesBefore), '0:0');

// The `network.interface` broadcast EVENT is not consumed at all [F17] - one
// mechanism per event, and for netifd state that mechanism is the subscriber.
// The daemon never registers a listener for it, so nothing here can deliver
// one; what a probe CAN show is that the subscriber ingests a notify for an
// interface belonging to nobody without falling over or inventing a row.
fakeNetifd.seed({ interface: 'wan6', proto: 'dhcp', up: false, pending: true, available: true });
fakeNetifd.notifyUpdate('wan6');

check('a notify about somebody else-s interface reaches no table',
	length(live.poolState(PREFIX).sessions), 2);

// ------------------------------------------- the kernel is a trigger [P15]

let C = apiRtnl.numbers();

check('api/rtnl hands the netlink numbers over rather than making a controller guess them',
	C.RTNLGRP_LINK + ':' + C.RTM_NEWADDR, '1:20');

let queuedBefore = reads.stats().live.queued;

kernel.emit(C.RTM_NEWADDR, { dev: 'pppoe-' + PREFIX + '103' });

check('a netlink message about one of our devices queues a read',
	reads.stats().live.queued - queuedBefore, 1);
check('and costs nothing until the next tick - the edge is a trigger, never a read',
	apiNetifd.stats().statuses - statusesBefore, 0);

kernel.emit(C.RTM_NEWLINK, { dev: 'eth0' });
kernel.emit(C.RTM_NEWLINK, { dev: 'pppoe-nobody' });

check('a message about a device no pool owns queues nothing',
	reads.stats().live.queued, 1);
check('and the counter is of messages about a pppoe device, so eth0-s never entered it',
	reads.stats().live.kernelEvents, 2);

// netifd learns about hld103 just before the tick reads it.
fakeNetifd.seed({
	interface: PREFIX + '103', proto: 'pppoe', device: 'eth1.103',
	l3_device: 'pppoe-' + PREFIX + '103', up: true, pending: false,
	available: true, autostart: true, uptime: 1, ip4table: 10103,
	'ipv4-address': [ { address: '100.70.0.103', mask: 32 } ]
});

statusesBefore = apiNetifd.stats().statuses;

let swept = live.tick();

check('the tick read the queued name first and then swept the three members',
	apiNetifd.stats().statuses - statusesBefore, 4);
check('the queue is empty afterwards', reads.stats().live.queued, 0);
check('the member the kernel named is in the table now',
	live.poolState(PREFIX).sessions[PREFIX + '103'].up, true);
check('and one sweep of three names is a whole sweep', swept.done, 3);
check('over exactly the members this daemon owns', swept.total, 3);

// ------------------------------------------ above the ceiling [P15, F16, N4]
//
// `dump_max` down to two: this router is bigger than one dump may carry, which
// is the road §2.2's H3 row is about. Everything below is the restart a router
// with five thousand sessions has - the same code, at a size a probe can hold.

uci.set('bm_agent', 'main', 'dump_max', '2');

live.reset();
apiNetifd.resetStats();
live.load();

let restarted = live.begin(null);

check('the subscription still lands', restarted.subscribed, true);
check('but the dump is REFUSED, so the audit is the reading from here on',
	restarted.source, 'audit');
check('and the tables say they have not been read', restarted.read, false);
check('a refusal is not a silence: nothing is counted blind',
	reads.stats().live.refused + ':' + reads.stats().live.blind, '1:0');

let refusedInfo = reads.info({});

check('info says so in the envelope-s own word', refusedInfo.read, false);
check('and says how far the audit has got', refusedInfo.auditing.total, 3);
check('which is nowhere yet', refusedInfo.auditing.done, 0);
check('and sessions says the same, because that is the reply a page draws',
	reads.rows({}).read, false);

// The table carries its own copy of the same three fields (D222), which is what
// a per-pool reader reads and what T49's `sessions` verb will page on. The door
// above builds its answer from the controller's flag and the auditor; this is
// the other half, and the two have to agree or a reply and a row will disagree
// about the same router.
check('the table carries the same progress the door reports',
	sessions.readState(live.poolState(PREFIX)).auditing.total, 3);
check('while blind stays null - netifd is answering, it is the dump that is too big',
	refusedInfo.blind, null);

// A FOLD DOES NOT COMPLETE A TABLE. One session is one session.
fakeNetifd.notifyUpdate(PREFIX + '101');

check('a notify does not make a table complete', reads.info({}).read, false);
check('even though it did land', live.poolState(PREFIX).sessions[PREFIX + '101'].up, true);

// A second notify, so the table has the session this next block is about: the
// audit road fills nothing until a tick, and a row that is not there cannot be
// the row a watchdog does or does not redial.
fakeNetifd.notifyUpdate(PREFIX + '102');

// THE WATCHDOG REDIALS NOTHING WHILE THE TABLE IS NOT READ [F16].
//
// The session is written as having been down for hours rather than waited for:
// a probe cannot move the clock the daemon reads, and `downSince` is the field
// the watchdog decides on. Everything else about the table is what the router
// produced.
let incomplete = live.poolState(PREFIX);

incomplete.sessions[PREFIX + '102'].up = false;
incomplete.sessions[PREFIX + '102'].downSince = time() - 100000;
incomplete.waiting[PREFIX + '102'] = time() - 100000;
incomplete.waitingCount = 1;

let routerBefore = fakeNetifd.routerCounts();

live.pass();

check('the watchdog redialled nothing while the tables are not read whole',
	(fakeNetifd.routerCounts().up - routerBefore.up) + ':' + (fakeNetifd.routerCounts().down - routerBefore.down), '0:0');
check('though the session really is down and really is waiting',
	sessions.queueDepth(incomplete), 1);

// ZERO DUMPS ABOVE THE CEILING, and the 60 s dump audit is where that is
// decided: it does not ask at all rather than asking and being refused.
let dumpsAtCeiling = apiNetifd.stats().dumps;

check('the dump audit does not even ask above the ceiling', live.dumpAudit(), null);
check('so no dump is made above it', apiNetifd.stats().dumps, dumpsAtCeiling);

// One sweep, and the tables are complete on the audit's own evidence.
let sweptAgain = live.tick();

check('one tick of fifty names covers a router of three', sweptAgain.done, 3);
check('and a finished sweep is a whole read', reads.info({}).read, true);
check('so the reply stops saying it is auditing', reads.info({}).auditing, null);
check('and the table stops saying it too',
	sessions.readState(live.poolState(PREFIX)).auditing, null);
check('and the source says which road filled it', reads.stats().live.source, 'audit');

// And now the watchdog has evidence to act on.
routerBefore = fakeNetifd.routerCounts();
incomplete.sessions[PREFIX + '102'].up = false;
incomplete.sessions[PREFIX + '102'].downSince = time() - 100000;
incomplete.waiting[PREFIX + '102'] = time() - 100000;
incomplete.waitingCount = 1;

live.pass();

check('a table that HAS been read whole is redialled - down then up, in that order',
	(fakeNetifd.routerCounts().down - routerBefore.down) + ':' + (fakeNetifd.routerCounts().up - routerBefore.up), '1:1');

// -------------------------------------------------- a sweep that went dark

fakeNetifd.silence('status', true);

let darkBefore = reads.stats().live.dark;
let sweepsBefore = reads.stats().live.sweeps;

live.tick();

check('a tick netifd would not answer counts every name as dark',
	reads.stats().live.dark - darkBefore, 3);
check('and that is not a sweep, whatever the cursor did',
	reads.stats().live.sweeps, sweepsBefore);
check('a router whose audit went dark is one this daemon says it cannot see',
	reads.rows({}).blind != null, true);

fakeNetifd.silence('status', false);

live.tick();

check('and when it answers again the sweep counts', reads.stats().live.sweeps, sweepsBefore + 1);
check('and the silence is over', reads.rows({}).blind, null);

// ------------------------------------ netifd itself goes away [N4, U15]
//
// `network restart` drops the aggregate object AND every per-name one, so a
// `status()` for any name answers NOT_FOUND exactly as a section netifd never
// instantiated does. Dropping only the aggregate would leave every per-name
// object answering and prove nothing.

fakeBus.dropObject('network.interface');
fakeBus.dropObject('network.interface.' + PREFIX + '101');
fakeBus.dropObject('network.interface.' + PREFIX + '102');
fakeBus.dropObject('network.interface.' + PREFIX + '103');
fakeBus.dropObject('network.interface.lan');
fakeBus.dropObject('network.interface.wan6');

check('the store hears the object go and says it cannot vouch for the rows',
	reads.info({}).read, false);
check('netifd itself is named as the thing that is gone',
	reads.stats().live.detached, true);
check('and the rejoin is recorded as waiting for one of two things to answer',
	reads.stats().live.rejoin.how, 'waiting');

let sweepsWhileGone = reads.stats().live.sweeps;
let statusesWhileGone = apiNetifd.stats().statuses;

live.tick();
live.tick();

check('NOTHING IS ASKED WHILE THE ANSWERER IS KNOWN TO BE GONE - a sweep against no netifd reads NOT_FOUND for every name and would finish a sweep over an empty router',
	apiNetifd.stats().statuses, statusesWhileGone);
check('so no sweep is counted either', reads.stats().live.sweeps, sweepsWhileGone);
check('and every session the daemon knew is still there', length(live.poolState(PREFIX).sessions), 3);
check('while every reply keeps saying it cannot vouch for them', reads.rows({}).read, false);

// The object coming back and the retry that notices it moved to
// `bm.pppoe.runtime.rejoin` at T66 (O105) - `ctl/live` no longer owns a timer
// to advance here, only the bookkeeping above, which is `lost()`'s to keep
// regardless of who owns the clock. `probes/runtime/pppoe_daemon.uc` is where
// the rest of this scenario - the object republished, one rejoin tick, the
// tables read again - is proved now.

// ---------------------------------------------------------------- settings

check('the settings the loops read come from the record', settings.get().counter_interval, 5);

let changed = settingsSet({ counter_interval: 9 });

check('a settings write is applied now rather than at the next restart', changed.ok, true);
check('and the controller holds the new one', live.settings().counterInterval, 9);

// The aggregate and every per-name object are still absent above. A new
// daemon must wait for its FIRST subscription just as it waits after a loss.
live.reset();
live.load();
check('cold PPP cannot subscribe before netifd exists', live.begin(null).subscribed, false);
let coldStatuses = apiNetifd.stats().statuses;
for (let i = 0; i < 5; i++) live.tick();
check('COLD PPP DOES NOT AUDIT AN ABSENT NETIFD', apiNetifd.stats().statuses, coldStatuses);
check('COLD PPP REMAINS UNREAD UNTIL NETIFD RETURNS', reads.rows({}).read, false);
check('cold PPP keeps every configured member', length(live.poolState(PREFIX).pool.members), 3);
check('cold PPP does not invent a loss', reads.stats().live.rejoin.lost, 0);
fakeNetifd.publish(fakeBus.connect());
check('cold PPP subscribes when netifd first appears', live.begin(null).subscribed, true);
live.tick();
check('cold PPP completes the real audit after joining', reads.rows({}).read, true);
check('the live kernel-backed session becomes up again', live.poolState(PREFIX).sessions[PREFIX + '101'].up, true);
check('the first PPP join is not a recovery', reads.stats().live.rejoin.how, null);

fakeBus.dropObject('network');
fakeBus.dropObject('network.interface.' + PREFIX + '101');
live.tick();
check('PARTIAL NETIFD MAKES PPP UNREAD', reads.rows({}).read, false);
check('partial netifd registration keeps the last observed session up', live.poolState(PREFIX).sessions[PREFIX + '101'].up, true);
fakeNetifd.publish(fakeBus.connect());
live.tick();
check('PPP finishes a fresh sweep after partial registration recovers', reads.rows({}).read, true);

fakeUci.fault('cursor', true);
live.rescanWritten();
live.lost();
fakeUci.fault('cursor', false);
live.pass();
check('configuration recovery alone cannot complete a lost netifd', reads.info(false).read, false);
check('configuration recovery cannot enable a lost netifd watchdog', live.poolState(PREFIX).complete, false);
check('configuration recovery clears only its own reason while netifd is lost', reads.info(false).reason, null);
live.begin(null);
live.tick();
check('both sources recover before the pool becomes complete', live.poolState(PREFIX).complete, true);


uci.set('bm_pppoe','second','pool');
for (let key,value in { mode:'multi', prefix:'sec', carrier:'eth1', username:'local', password:'test-only', table_base:'20000', zone:'second' })
 uci.set('bm_pppoe','second',key,value);
uci.set('bm_pppoe','second_401','member');
uci.set('bm_pppoe','second_401','pool','second');
uci.set('bm_pppoe','second_401','vlan','401');
for (let name in ['sec401','sec402']) {
 uci.set('network',name,'interface');
 uci.set('network',name,'proto','pppoe');
}
uci.set('network','sec401','auto','0');
uci.set('network','sec403','interface');
uci.set('network','sec403','proto','static');
apiUci.invalidate('bm_pppoe');
fakeUci.resetCounters();
live.load();
check('batch fixture has a second pool', live.poolState('second') !== null, true);
check('batch load reads network once for two pools', fakeUci.foreachCount('network','interface'), 1);
check('batch keeps second pool disabled', live.poolState('second').written.sec401.auto, false);
check('batch classifies disabled member', live.poolState('second').counts.stopped, 1);
check('batch keeps only PPP ghost of second pool', join(',',live.poolState('second').ghosts), 'sec402');
check('batch does not copy second pool ghost into first', 'sec402' in live.poolState(PREFIX).ghosts, false);
fakeUci.resetCounters();
live.rescanWritten();
check('batch rescan reads network once for two pools', fakeUci.foreachCount('network','interface'), 1);
uci.set('network','sec401','auto','1');
uci.delete('network','sec402');
uci.set('network','sec403','proto','pppoe');
live.rescanWritten();
check('batch next rescan sees updated auto without mtime change', live.poolState('second').written.sec401.auto, true);
check('batch next rescan sees replaced ghost', join(',',live.poolState('second').ghosts), 'sec403');
uci.delete('network','sec401');
live.rescanWritten();
check('batch successfully missing section is unwritten', live.poolState('second').counts.unwritten, 1);
uci.set('network','sec401','interface');
uci.set('network','sec401','proto','pppoe');
uci.set('network','sec401','auto','0');
live.rescanWritten();
live.begin(null);
live.tick();
fakeUci.fault('cursor',true);
live.rescanWritten();
check('batch failure keeps every pool incomplete', live.poolState(PREFIX).complete || live.poolState('second').complete, false);
check('batch failure preserves disabled state', live.poolState('second').counts.stopped, 1);
check('batch failure preserves second pool ghost', join(',',live.poolState('second').ghosts), 'sec403');
fakeUci.fault('cursor',false);
fakeUci.resetCounters();
live.pass();
check('batch recovery pass reads network once for two pools', fakeUci.foreachCount('network','interface'), 1);
check('batch retry recovers without an mtime change', reads.info(false).read, true);
check('batch recovery retains first pool up state', live.poolState(PREFIX).sessions[PREFIX+'101'].up, true);
check('batch recovery retains disabled second pool', live.poolState('second').counts.stopped, 1);
live.reset();
// reset() clears the pool model, not the process mtime cache. Move the fake
// file clock to match the unread-stamp condition of a fresh process.
seed('/etc/config/network','startup fixture with a newly observed stamp');
live.load();
check('batch startup fixture begins disabled', live.poolState('second').written.sec401.auto, false);
uci.set('network','sec401','auto','1');
live.start(null);
check('batch start reads changes since load', live.poolState('second').written.sec401.auto, true);

// All attempts survive polling gaps, including a thrown pass and bad clock.
let passBefore = live.stats().passTotals;
let telemetryTick = 100000;
let telemetryStep = 500;
passClock.attach({ millis: () => { telemetryTick += telemetryStep; return telemetryTick; } });
live.pass();
telemetryStep = 1;
live.pass();
let passAfter = live.stats().passTotals;
check('PPP cumulative attempts include both passes between reads', passAfter.attempts - passBefore.attempts, 2);
check('PPP slow intervening pass remains visible', passAfter.overBudget - passBefore.overBudget, 1);
check('PPP stats door exposes cumulative attempts', reads.stats().passTotals.attempts, passAfter.attempts);
let telemetryReads = 0;
passClock.attach({ millis: () => {
	telemetryReads++;
	if (telemetryReads == 2) die('injected pass exception');
	return 1000000 + telemetryReads;
} });
let telemetryThrew = false;
try { live.pass(); }
catch (e) { telemetryThrew = true; }
let failedPass = live.stats().passTotals;
check('PPP original pass exception still propagates', telemetryThrew, true);
check('PPP exception is counted before propagating', failedPass.errors - passAfter.errors, 1);
check('PPP exception contributes an attempt', failedPass.attempts - passAfter.attempts, 1);
passClock.attach({ millis: () => 0 });
live.pass();
let unreadClock = live.stats().passTotals;
check('PPP missing clock cannot masquerade as zero duration', unreadClock.clockErrors - failedPass.clockErrors, 1);
check('PPP clock failure makes cumulative timing unread', unreadClock.read, false);
passClock.attach(null);
live.reset();
check('PPP reset starts a different generation', live.stats().passTotals.generation, unreadClock.generation + 1);
check('PPP reset clears cumulative attempts', live.stats().passTotals.attempts, 0);

report();
