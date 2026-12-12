// `bm/agent/ctl/metrics.uc`: the fast sweep, on a router made of fakes.
//
// EVERY READ GOES THROUGH ITS OWN DOOR, which is what makes the counting
// assertions below mean anything: `/proc/net/dev` is a file in
// `packages/ci/fakes/fs.uc` and the store records how many times it was
// opened, the interfaces are a real netifd on `packages/ci/fakes/ubus.uc`, the
// two daemons are two more objects on that bus, and the clock is
// `packages/ci/fakes/uloop.uc`'s virtual one - so "the sampler stops after
// sixty seconds" is asserted by advancing sixty seconds rather than by reading
// a constant back.
//
// THE FIVE THINGS THIS TASK PROMISED, and where each is:
//
//   sampler off after 60 s idle    "the sampler is gone" below
//   ring of 60                     "the ring holds sixty and no more"
//   one links() per sample         the `/proc/net/dev` read counter
//   zero dumps above DUMP_MAX      the last block, with dump_max at 2
//   parity with parse.ts           the `sysFrom` block and the log codes
//
// THE DAEMONS ARE ASKED THROUGH AN INJECTED CALLER and this probe passes a
// synchronous one, because a probe has no loop. That is the same shape
// `bmctl` uses, and it is why every `sample()` below has landed by the time
// the next line runs.

import * as metrics from 'bm.agent.ctl.metrics';
import * as store from 'bm.agent.ctl.iface_store';
import * as netifd from 'bm.api.netifd';
import * as apiUbus from 'bm.api.ubus';
import * as fsApi from 'bm.api.fs';
import * as shellApi from 'bm.api.shell';
import * as uciApi from 'bm.api.uci';
import * as loop from 'bm.api.loop';
import * as clock from 'bm.lib.clock';
import * as log from 'bm.lib.log';

import * as disk from 'fs';
import * as fakeBus from 'ubus';
import * as fakeUci from 'uci';
import * as fakeShell from 'shell';
import * as fakeLoop from 'uloop';
import * as fakeNetifd from 'netifd';

import { directCaller } from 'bm.agent.ctl.capacity';
import { check, says, report } from 'probe';

log.capture();

let seed = fakeUci.cursor();
seed.set('dhcp', 'test_dns', 'dnsmasq');

check('the reads attach', fsApi.attach({ fs: disk }), true);
check('the shell recorder attaches, because logread is a capture',
	shellApi.attach(fakeShell), true);
check('the uci fake attaches', uciApi.attach({ uci: fakeUci }), true);
check('the fake bus attaches to api/ubus', apiUbus.attach({ ubus: fakeBus }), true);
check('and connects', apiUbus.connect(2), true);
check('api/netifd takes api/ubus', netifd.attach({ bus: apiUbus }), true);
check('the loop attaches to the virtual clock', loop.attach({ uloop: fakeLoop }), true);

// The monotonic clock IS the loop's, so advancing a timer advances the sample
// timestamps with it - two clocks that could drift apart would make every
// rate in this file a number nobody could predict.
clock.attach({ millis: fakeLoop.now });

let served = fakeBus.connect();

// --------------------------------------------------------------- the router

/** `ubus call system info`, as procd answers it: `load` is an array of
 * fixed-point integers scaled by 65536, and `memory` carries both `free` and
 * `available`. `openwrt/main/parse.ts:101-115` is the reader this mirrors. */
function systemInfo(uptime, loadRaw, total, free, available) {
	return {
		uptime: uptime,
		localtime: 1757500000,
		load: [ loadRaw, loadRaw, loadRaw ],
		memory: { total: total, free: free, available: available, shared: 0, buffered: 0 }
	};
}

let sysReply = systemInfo(86400, 32768, 262144000, 40000000, 120000000);

fakeBus.addObject('system', {
	info: { call: () => sysReply, args: {} },
	board: { call: () => ({ model: 'QEMU', release: { version: '25.12.5' } }), args: {} }
});

// The two daemons. Both answer from a variable, so a block can take one away
// and assert what the dashboard does without it.
let poolReply = {
	pools: [ { id: 'fpt', members: 3, up: 2, dialing: 0, error: 1, stopped: 0, down: 0,
		unwritten: 0, rate: { rxBps: 4000000, txBps: 900000 } } ]
};
let binderReply = {
	core: { bound: 4, waiting: 1, held: 2, stranded: 1 },
	instances: [ { id: 'i1', bound: 6, waiting: 3, free: 5 } ]
};
let assignmentsReply = {
	assignments: [
		{ instance: 'i1', mac: 'aa:bb:cc:00:00:01', ip: '10.9.0.21',
			host: 'desk', wan: 'fpt1', pref: 4000, table: 10001, assignedAt: 10 },
		{ instance: 'i1', mac: 'aa:bb:cc:00:00:02', ip: '10.9.0.22',
			host: 'printer', wan: 'fpt3', pref: 4001, table: 10003, assignedAt: 11 } ]
};
// `...:02` HAS BOTH a pool seat and a hand-placed binding, which is the only
// shape in which the precedence between them can be measured at all: the
// instance seated it on `fpt3` and a person bound it to `fpt2`, and what a
// person typed is what a table has to show.
let bindingsReply = {
	bindings: [
		{ id: 'b1', name: 'printer', targetKind: 'mac', label: 'aa:bb:cc:00:00:02',
			wan: 'fpt2', lan: 'lan', state: 'bound' },
		// AN ADDRESS BINDING, not a MAC one. Half of what a person can bind
		// is spelled this way, and a join that only looked at MACs would show
		// this client as bound to nothing at all.
		{ id: 'b2', name: 'phone', targetKind: 'ip', label: '10.9.0.23',
			wan: 'fpt1', lan: 'lan', state: 'held' } ]
};

let poolUp = true;
let binderUp = true;

fakeBus.addObject('bm.pppoe', {
	info: { call: () => (poolUp ? poolReply : null), args: {} }
});

fakeBus.addObject('bm.wanbind', {
	info: { call: () => (binderUp ? binderReply : null), args: {} },
	assignments: { call: () => (binderUp ? assignmentsReply : null), args: {} },
	bindings: { call: () => (binderUp ? bindingsReply : null), args: {} }
});

/** One pool of three sessions plus a lan, in uci and in netifd both. */
function router() {
	seed.set('bm_pppoe', 'fpt', 'pool');
	seed.set('bm_pppoe', 'fpt', 'prefix', 'fpt');
	seed.set('bm_pppoe', 'fpt', 'table_base', '10000');
	seed.commit('bm_pppoe');

	seed.set('network', 'lan', 'interface');
	fakeNetifd.seed({ interface: 'lan', proto: 'static', device: 'br-lan',
		l3_device: 'br-lan', up: true, autostart: true, uptime: 4000,
		'ipv4-address': [ { address: '10.9.0.1', mask: 24 } ] });

	for (let vlan = 1; vlan <= 3; vlan++) {
		// NOT `fpt%04d`. `bm.model.pool_naming.vlanOfSection` refuses a
		// leading zero on purpose - two spellings would name one VLAN and
		// the writer never produces one - so a zero-padded fixture is a
		// router whose sessions belong to no pool, which is not the router
		// this file means to describe.
		let name = sprintf('fpt%d', vlan);

		seed.set('network', name, 'interface');
		fakeNetifd.seed(fakeNetifd.dumpEntry(name, vlan, 10000 + vlan, vlan != 3));
	}

	seed.commit('network');
}

router();
fakeNetifd.publish(served);

// `/proc/net/dev` and the lease file: the two files this path reads.
function netdev(bytes) {
	let head = "Inter-|   Receive                    |  Transmit\n" +
		" face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n";
	let body = '';

	for (let vlan = 1; vlan <= 3; vlan++) {
		body += sprintf('pppoe-fpt%d: %d 10 0 0 0 0 0 0 %d 9 0 0 0 0 0 0\n',
			vlan, bytes, bytes / 2);
	}

	body += sprintf('br-lan: %d 5 0 0 0 0 0 0 %d 4 0 0 0 0 0 0\n', bytes, bytes);

	return head + body;
}

disk.seed('/proc/net/dev', netdev(1000000));
disk.seed('/tmp/dhcp.leases',
	"1757600000 aa:bb:cc:00:00:01 10.9.0.21 desk *\n" +
	"1757600000 aa:bb:cc:00:00:02 10.9.0.22 printer *\n" +
	"1757600000 aa:bb:cc:00:00:03 10.9.0.23 phone *\n");

check('the store fills from the dump', store.begin(null).read, true);
check('with four interfaces', store.count(), 4);

// ------------------------------------------------------- one sample, read

let caller = directCaller();

disk.resetCounters();
metrics.reset();

let first = metrics.sample({ caller: caller });

check('a synchronous caller means the sample is back before the next line',
	type(first), 'object');
check('ONE /proc/net/dev READ PER SAMPLE, and not one per interface',
	disk.reads('/proc/net/dev'), 1);
check('the sample is stamped off the monotonic clock', first.t, fakeLoop.now());

// parse.ts parity: the load is an integer scaled by 65536 and `available`
// beats `free` (`openwrt/main/parse.ts:106-113`).
check('load1 is the fixed-point integer divided by 65536', first.sys.load1, 0.5);
check('memFree is available, not free - free alone counts the page cache as used',
	first.sys.memFree, 120000000);
check('memUsed is the difference', first.sys.memUsed, 142144000);
check('and the uptime came through', first.sys.uptimeSec, 86400);

check('three leases are three devices', first.counts.devices, 3);
check('the pool sessions are folded away, never listed', length(first.ifaces), 1);
check('and the one listed is the lan', first.ifaces[0].name, 'lan');
check('ifTotal still counts every interface', first.counts.ifTotal, 4);

// The daemons answered, so their counts win.
check('poolAgg comes from bm.pppoe info when it answers', first.poolAgg.total, 3);
check('with the daemon own up count', first.counts.wanUp, 2);
check('and its own error count', first.counts.wanErr, 1);
check('the daemon throughput wins over the netifd counters', first.poolAgg.rx, 4000000);
check('bindings are summed across core and instances', first.counts.bound, 10);
check('and free seats come from the instances', first.counts.wanFree, 5);
check('the store was complete, so the payload says it was read', first.read, true);

// Missing load is not an idle CPU; preserve that distinction through the ring.
sysReply.load = [];
check('missing load remains unknown in the dashboard', metrics.sample({ caller: caller }).sys.load1, null);
sysReply.load = [ 0 ];
check('a measured zero is still zero', metrics.sample({ caller: caller }).sys.load1, 0.0);
sysReply.load = [ 32768 ];

// ----------------------------------------------------------- rates, really

// A second sample five seconds later, with the counters moved on. The first
// sample can have no rate - one reading is a counter - and this is the one
// that can.
check('the first sample reports no rate at all, because one reading is not a rate',
	first.ifaces[0].rxRate, 0);

disk.seed('/proc/net/dev', netdev(1500000));
fakeLoop.advance(5000);

let second = metrics.sample({ caller: caller });

check('five seconds and 500,000 bytes later the lan reads 100,000 bytes a second',
	second.ifaces[0].rxRate, 100000);

// A counter that went BACKWARDS is an interface that was recreated, or a
// 32-bit counter wrapping. Neither is negative traffic.
disk.seed('/proc/net/dev', netdev(10));
fakeLoop.advance(5000);

check('a counter that went backwards is floored at zero, never negative',
	metrics.sample({ caller: caller }).ifaces[0].rxRate, 0);

disk.seed('/proc/net/dev', netdev(2000000));

// ------------------------------------------------- the daemons, not answering

poolUp = false;
binderUp = false;
fakeLoop.advance(5000);

let alone = metrics.sample({ caller: caller });

check('WITH BOTH DAEMONS STOPPED THE DASHBOARD STILL ANSWERS', type(alone), 'object');
check('and poolAgg falls back to the store, which has three sessions',
	alone.poolAgg.total, 3);
check('counting the two that netifd says are up', alone.poolAgg.up, 2);
check('and the one that is not', alone.poolAgg.error, 1);
check('A BINDER THAT DID NOT ANSWER CONTRIBUTES null, NEVER ZERO - zero reads as a full pool',
	alone.counts.bound, null);
check('and so does every other binding count', alone.counts.wanFree, null);

poolUp = true;
binderUp = true;

// ----------------------------------------------------------- the log codes

// A session that is down with NO netifd error is the case the log exists for:
// netifd says `pending` and the reason is only ever in pppd's own lines.
fakeNetifd.seed({ interface: 'fpt3', proto: 'pppoe', device: 'eth1.3',
	up: false, pending: true, available: true, autostart: true });
fakeNetifd.notifyDown('fpt3');

fakeShell.setCapture(0,
	"Sat Sep 11 09:00:01 2026 daemon.info pppd[2431]: Connecting Interface 'fpt3'\n" +
	"Sat Sep 11 09:00:02 2026 daemon.warn pppd[2431]: PAP authentication failed\n" +
	"Sat Sep 11 09:00:03 2026 daemon.info pppd[2500]: pppoe-fpt2 is now up\n" +
	// A FAILURE LINE FOR A SESSION THAT IS UP. `fpt1` is carrying in netifd,
	// and this line is minutes old by the time anybody reads it. The log may
	// only ever fill in for an interface that is NOT up - otherwise a session
	// that recovered is drawn red off a stale line, which is the whole reason
	// netifd's own answer has to win.
	"Sat Sep 11 09:00:04 2026 daemon.warn pppd[2600]: Interface 'fpt1' timed out\n");

fakeLoop.advance(31000);
fakeShell.resetLog();

let logged = metrics.sample({ caller: caller });

check('the log filled in a code netifd had nothing to say about',
	metrics.state().logAt > 0 ? true : false, true);
check('and reading it cost one logread', length(fakeShell.capturesAsked()), 1);

// THE LOG IS ON ITS OWN CADENCE. Five more seconds is another sample and
// must NOT be another `logread`: it is a process and 300 lines of text, it
// was the slow sweep's section in the original, and a failure code does not
// change between two five-second ticks.
fakeLoop.advance(5000);
metrics.sample({ caller: caller });

check('FIVE SECONDS LATER THE LOG IS NOT READ AGAIN - it is on a thirty-second cadence',
	length(fakeShell.capturesAsked()), 1);

fakeLoop.advance(31000);
metrics.sample({ caller: caller });

check('and thirty-one seconds later it is', length(fakeShell.capturesAsked()), 2);

let table = metrics.interfaces({ args: {} });
let byName = {};

for (let row in table.interfaces)
	byName[row.name] = row;

check('THE PID MAP CARRIED THE NAME FORWARD - pppd names the interface once and then only its pid',
	byName['fpt3'].errorCode, 'AUTH_FAILED');
// A recovery line is not another state to record, it CLEARS the entry: the
// question is "why is this one down NOW", and a session that came back up is
// not down. `fpt2` is up in netifd as well, so neither road gives it a code.
check('a session the log says came up has no code recorded against it',
	byName['fpt2'].errorCode, '');
check('AND A SESSION THAT IS UP IS NEVER GIVEN A CODE OUT OF THE LOG, however recent the line',
	byName['fpt1'].errorCode, '');

// ------------------------------------------------------------ the sampler

metrics.reset();
disk.resetCounters();

check('nothing is sampling before anybody watches', metrics.state().sampling, false);

let watched = metrics.dashboard({ watch: true, caller: caller });

check('a watch arms the sampler', watched.sampling, true);
check('AND TAKES THE FIRST SAMPLE AT ONCE - an empty chart reads as a broken router',
	type(watched.overview), 'object');
check('the ring has its first point', length(watched.series), 1);
check('and the reply says when the watch runs out',
	watched.watchedUntil, fakeLoop.now() + metrics.IDLE_MS);

fakeLoop.advance(5000);

check('five seconds later the timer has sampled again', metrics.state().samples, 2);
check('and the ring has two points', length(metrics.dashboard(null).series), 2);

// A read with no `watch` answers from the ring and takes no sample of its own.
let passive = metrics.dashboard(null);

check('a read without watch takes no sample', metrics.state().samples, 2);
check('and says whether what it handed back is being refreshed', passive.sampling, true);

// THE IDLE WINDOW. Sixty seconds of ticks with no further watch, and the
// sampler cancels itself from inside its own callback.
fakeLoop.advance(metrics.IDLE_MS + 5000);

check('THE SAMPLER IS GONE once nobody has watched for sixty seconds',
	metrics.state().sampling, false);

let cold = metrics.dashboard(null);

check('and a read still answers, from the ring', type(cold.overview), 'object');
check('saying plainly that nothing is refreshing it', cold.sampling, false);
check('a cached reply carries its current monotonic observation time', cold.observedAt, fakeLoop.now());
check('the observation time does not pretend an idle cached sample is fresh', cold.observedAt > cold.sampledAt, true);
let oldWall = sysReply.localtime;
sysReply.localtime = 60;
clock.attach({ millis: fakeLoop.now, now: () => 60 });
check('an NTP wall clock step does not change the dashboard clock', metrics.dashboard(null).observedAt, cold.observedAt);
sysReply.localtime = oldWall;
clock.attach({ millis: fakeLoop.now });

// Watching again brings it back.
check('a fresh watch arms it again', metrics.dashboard({ watch: true, caller: caller }).sampling, true);

// --------------------------------------------------------- the ring is 60

let was = metrics.state().samples;

for (let i = 0; i < 70; i++) {
	// THE WATCH IS RENEWED EVERY TICK, because the sampler stops itself after
	// sixty idle seconds - which is the block just above. Without this the
	// ring would stop growing at twelve points and this assertion would be
	// measuring the idle window a second time rather than the ring.
	metrics.dashboard({ watch: true, caller: caller });
	fakeLoop.advance(5000);
}

check('seventy more ticks happened', (metrics.state().samples > was + 60) ? true : false, true);
check('THE RING HOLDS SIXTY AND NO MORE', length(metrics.dashboard(null).series), 60);

metrics.stop();

// ------------------------------------------------------------- the devices

let devices = metrics.devices({ caller: caller, args: {} });

check('every lease is a row', length(devices.devices), 3);
check('and the table says how many there were before paging', devices.total, 3);
check('an instance assignment names the WAN it seated the client on',
	devices.devices[0].wan, 'fpt1');
check('and calls it bound', devices.devices[0].state, 'bound');
check('A HAND-PLACED BINDING WINS OVER AN INSTANCE SEAT, and this client has both',
	devices.devices[1].wan, 'fpt2');
check('so the seat the instance gave it is not what the table shows',
	(devices.devices[1].wan == 'fpt3') ? 'the seat won' : 'the binding won', 'the binding won');
check('and brings its LAN with it', devices.devices[1].lan, 'lan');
check('AN IP BINDING JOINS BY ADDRESS - half of what a person can bind is spelled that way',
	devices.devices[2].wan, 'fpt1');
check('and brings its own state with it', devices.devices[2].state, 'held');
check('the binder answered, so the read is a read', devices.read, true);

// A client the binder says nothing at all about is still a row - it is a
// client on this router - and its cells are empty strings rather than absent
// keys, because a table renders a blank cell and a missing key renders
// `undefined`.
disk.seed('/tmp/dhcp.leases',
	"1757600000 aa:bb:cc:00:00:01 10.9.0.21 desk *\n" +
	"1757600000 aa:bb:cc:00:00:02 10.9.0.22 printer *\n" +
	"1757600000 aa:bb:cc:00:00:03 10.9.0.23 phone *\n" +
	"1757600000 aa:bb:cc:00:00:04 10.9.0.24 tablet *\n");

let widened = metrics.devices({ caller: caller, args: {} });

check('a client with neither a seat nor a binding is still a row', length(widened.devices), 4);
check('with empty cells rather than missing keys',
	widened.devices[3].wan + '|' + widened.devices[3].state, '|');

// And the fourth lease goes away again, so the blocks below count three.
disk.seed('/tmp/dhcp.leases',
	"1757600000 aa:bb:cc:00:00:01 10.9.0.21 desk *
" +
	"1757600000 aa:bb:cc:00:00:02 10.9.0.22 printer *
" +
	"1757600000 aa:bb:cc:00:00:03 10.9.0.23 phone *
");

let filtered = metrics.devices({ caller: caller, args: { filter: 'printer' } });

check('the filter cuts the rows', length(filtered.devices), 1);
check('and says how many survived it', filtered.filtered, 1);
check('while total still counts every one', filtered.total, 3);

binderUp = false;

let unread = metrics.devices({ caller: caller, args: {} });

check('a binder that did not answer still lists the leases', length(unread.devices), 3);
check('BUT SAYS THE JOIN WAS NOT READ', unread.read, false);

binderUp = true;

check('a devices call with no caller is refused rather than defaulted',
	metrics.devices({ args: {} }).reason, 'no-caller');
check('and so is a sample', metrics.sample(null).reason, 'no-caller');

let manySeats = [], manyBindings = [], joinCalls = [], failLater = false;
for (let i = 0; i < 1200; i++) push(manySeats, { mac: 'other-' + i, wan: 'unused' });
push(manySeats, { mac: 'aa:bb:cc:00:00:01', wan: 'after-1200', wanStatus: 'wan-error' });
for (let i = 0; i < 500; i++) push(manyBindings, { targetKind: 'ip', label: 'other-' + i, wan: 'unused' });
push(manyBindings, { targetKind: 'ip', label: '10.9.0.23', wan: 'after-500', state: 'held', lan: 'lan' });
let pagedCaller = function(object, method, args, answer, done) {
	let all = method == 'assignments' ? manySeats : manyBindings;
	let offset = args.offset ?? 0;
	push(joinCalls, method + ':' + offset);
	let data = { total: length(all), capped: offset + 500 < length(all), read: true };
	data[method] = slice(all, offset, offset + 500);
	answer(failLater && offset > 0 ? { ok: false } : { ok: true, data: data });
	done();
};
let joined = metrics.devices({ caller: pagedCaller, args: {} });
check('device join reads seats after row 1200', joined.devices[0].wan, 'after-1200');
check('device join preserves WAN error reported by binder', joined.devices[0].wanStatus, 'wan-error');
check('device join reads direct bindings after row 500', joined.devices[2].wan, 'after-500');
check('all business pages have completed', joined.read, true);
check('join takes three assignment pages and two binding pages', length(joinCalls), 5);
failLater = true;
check('a failed later page is unread, not a partial successful join',
	metrics.devices({ caller: pagedCaller, args: {} }).read, false);

// ---------------------------------------------------------- the interfaces

disk.resetCounters();

let all = metrics.interfaces({ args: {} });

check('every interface is a row, sessions included', length(all.interfaces), 4);
// THE TABLE READS NOTHING. It joins the rates the last sample measured; a
// fresh `links()` here would be a second reading milliseconds after the
// first - a rate of zero or of nonsense - and would put `/proc/net/dev` on
// every call made against a router nobody is sampling.
check('AND THE TABLE COSTS NO /proc/net/dev READ AT ALL',
	disk.reads('/proc/net/dev'), 0);
check('the store is complete, so the read is a read', all.read, true);
check('and there is nothing to say about auditing', all.auditing, null);
check('the rows carry the address as text a table can print',
	byName['fpt1'].ipv4, '100.70.0.1/32');
// THE CARRIER SURVIVES THE SESSION COMING UP. `device` is what a table shows,
// and it turns into the layer-3 device the moment pppd has one; `mainDevice`
// is the port the session dials on, which is what the module's binding page
// counts a pool by. Read off `device` alone, a session would leave its pool
// when it came up and rejoin it when it dropped.
check('an up session shows its layer-3 device', byName['fpt1'].device, 'pppoe-fpt1');
check('AND STILL NAMES THE PORT IT DIALS ON in mainDevice', byName['fpt1'].mainDevice, 'eth1.1');
check('a session that is down has only the one device, and both keys say it',
	sprintf('%s %s', byName['fpt3'].device, byName['fpt3'].mainDevice), 'eth1.3 eth1.3');

let page = metrics.interfaces({ args: { offset: 1, limit: 2 } });

check('a page is a page', length(page.interfaces), 2);
check('it says it was capped', page.capped, true);
check('and where it started', page.offset, 1);

// `read:false` while the store is auditing [F16].
store.lost();

let auditing = metrics.interfaces({ args: {} });

check('WHILE THE STORE IS INCOMPLETE THE TABLE SAYS read:false', auditing.read, false);
check('and still lists what it has rather than nothing', length(auditing.interfaces), 4);

check('the store fills again', store.fill(null).ok, true);

// ------------------------------------------- zero dumps above DUMP_MAX [P15]

netifd.resetStats();
store.reset();
seed.set('bm_agent', 'main', 'agent');
seed.set('bm_agent', 'main', 'dump_max', '2');
seed.commit('bm_agent');

check('the start-up dump is refused before asking a known large router',
	store.fill({ atStart: true }).reason, 'too-large');

store.tick();

check('and the audit read the router instead', store.count(), 4);

for (let i = 0; i < 5; i++)
	metrics.sample({ caller: caller });

check('ZERO DUMPS ABOVE DUMP_MAX - boot and five samples all use the audit',
	netifd.stats().dumps, 0);
check('the samples read the store, which the audit keeps current',
	length(metrics.interfaces({ args: {} }).interfaces), 4);

seed.set('bm_agent', 'main', 'dump_max', '1160');
seed.commit('bm_agent');

disk.seed('/tmp/dhcp.leases', '');
check('an observed empty lease set is zero devices', metrics.sample({caller:caller}).counts.devices, 0);
disk.unlink('/tmp/dhcp.leases');
let noLeases = metrics.sample({caller:caller});
check('an unread lease file is unknown devices', noLeases.counts.devices, null);
check('unread leases do not hide the interface sample', noLeases.read, true);
disk.seed('/tmp/dhcp.leases', '0 02:42:00:00:00:01 10.9.0.21 recovered *\n');
check('device count recovers after the file returns', metrics.sample({caller:caller}).counts.devices, 1);

clock.attach(null);

report();
