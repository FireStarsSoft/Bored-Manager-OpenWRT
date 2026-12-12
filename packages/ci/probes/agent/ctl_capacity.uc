// `bm/agent/ctl/capacity.uc` - THE SEAM T39 ADDED, and only that.
//
// The report's CONTENT - thirty routers, every tier boundary, every finding
// row, the arithmetic worked out from `CONSTANTS` at assert time - is
// `packages/ci/probes/agent-capacity.uc`'s 778 lines, and they run against
// this controller already: `bm/capacity.uc` is a shim over it since T39, so a
// teeth case planted here reds that probe. Repeating any of it here would be
// two files asserting one thing and disagreeing about it later, so this file
// asserts what that one cannot reach:
//
//   1. THE INJECTED CALLER, both of them. `directCaller()` over
//      `api/ubus.call` for a CLI with no loop to block, `deferredCaller()`
//      over `api/ubus.callAsync` for the daemon [F41]. The old code held its
//      own `connect()` and its own blocking `bus.call`.
//   2. NO CALLER IS A REFUSAL, not a default. A controller that reached for
//      a blocking call when nobody handed it one is how a daemon ends up
//      stopping its own loop for four two-second timeouts.
//   3. THE BUSY LATCH CLEARS ON EVERY ROAD OUT, including the one where a
//      reply callback RAISES [U2]. `api/ubus.callAsync` runs `settle` whether
//      or not `cb` did; if the latch were cleared inside `cb` instead, the
//      first malformed reply from either daemon would make every later
//      `capacity` answer "a report is already being worked out" for the life
//      of the process.
//   4. ONE CALL FIRST, PER DAEMON. A daemon that is not there costs one
//      timeout, not four.
//
// WHAT THE FAKE CANNOT SHOW, said rather than left to be assumed. The fake's
// `defer` answers SYNCHRONOUSLY (`packages/ci/fakes/ubus.uc:737-747`, which
// says so and why), so what is proved of the deferred road here is that every
// answer arrives through `cb`/`settle` and that the latch and the counter are
// driven from them - NOT that the agent's uloop keeps serving while the calls
// are out. Nothing in CI runs a uloop with a second client on it; that half
// is the rig's.
//
// AND THE DAEMON DOOR IS NOT WIRED TO THE DEFERRED CALLER YET, deliberately.
// `bm/agent.uc`'s `method(args, fn)` replies with what `fn` RETURNED, and a
// deferred caller answers later - so it passes `directCaller()` and says so
// where it does. The reply-later half is `ubus.defer`/`ubus.reply`, which is
// `agent/view`'s and lands at T42. The seam is here and under test; the door
// that uses it is one task away.

import * as capacity from 'bm.agent.ctl.capacity';
import { CONSTANTS } from 'bm.agent.model.capacity_constants';
import * as apiUbus from 'bm.api.ubus';
import * as fsApi from 'bm.api.fs';
import * as uciApi from 'bm.api.uci';
import * as sysctl from 'bm.api.sysctl';
import * as log from 'bm.lib.log';

import * as disk from 'fs';
import * as fsFaults from 'fs_faults';
import * as fakeUci from 'uci';
import * as fakeBus from 'ubus';

import { check, says, report } from 'probe';

log.capture();

// ------------------------------------------------------------------- guards

function keyOf(answer, key) {
	return (type(answer) == 'object' && exists(answer, key)) ? answer[key] : null;
}

/** One field of `load.answered`, or a mark that is neither true nor false. */
function answered(found, which) {
	let load = keyOf(found, 'load');
	let said = (type(load) == 'object') ? load.answered : null;

	return (type(said) == 'object' && exists(said, which)) ? said[which] : 'unread';
}

/** One field of `load.live`, or a size no reading can be. */
function liveOf(found, which) {
	let load = keyOf(found, 'load');
	let live = (type(load) == 'object') ? load.live : null;

	return (type(live) == 'object' && exists(live, which)) ? live[which] : -1;
}

/** One field of `load.configured`. */
function configuredOf(found, which) {
	let load = keyOf(found, 'load');
	let one = (type(load) == 'object') ? load.configured : null;

	return (type(one) == 'object' && exists(one, which)) ? one[which] : -1;
}

// -------------------------------------------------------------- the router
//
// The smallest router that answers every question `compute()` asks, so that
// what reds below is the seam and not the fixture. Everything about the
// REPORT this produces is `agent-capacity.uc`'s subject, not this file's.

let seed = fakeUci.cursor();

function clear(config, kind) {
	let names = [];

	seed.foreach(config, kind, (section) => { push(names, section['.name']); });

	for (let name in names)
		seed.delete(config, name);
}

function router() {
	disk.wipe();

	disk.seed('/proc/cpuinfo', 'processor\t: 0\nmodel name\t: Test CPU\n');
	disk.seed('/proc/meminfo', 'MemTotal: 2097152 kB\nMemFree: 1600000 kB\nMemAvailable: 1600000 kB\n');
	disk.seed('/proc/loadavg', '0.10 0.20 0.30 1/100 999\n');
	disk.seed('/proc/sys/kernel/osrelease', '6.6.73\n');
	disk.seed('/proc/modules', 'nft_flow_offload 16384 1 - Live 0x0000000000000000\n');
	disk.seed('/etc/openwrt_release',
		"DISTRIB_RELEASE='25.12.5'\nDISTRIB_TARGET='x86/64'\nDISTRIB_ARCH='x86_64'\n");
	disk.seed('/tmp/sysinfo/model', 'QEMU Standard PC\n');
	disk.seed('/sbin/fw4', '');
	disk.seed('/tmp/dhcp.leases', '');
	disk.seed('/proc/sys/net/netfilter/nf_conntrack_max', '262144\n');
	disk.seed('/proc/sys/net/netfilter/nf_conntrack_count', '1000\n');
	disk.seed('/proc/sys/net/ipv4/neigh/default/gc_thresh1', '2048\n');
	disk.seed('/proc/sys/net/ipv4/neigh/default/gc_thresh2', '4096\n');
	disk.seed('/proc/sys/net/ipv4/neigh/default/gc_thresh3', '8192\n');

	clear('bm_pppoe', 'member');
	clear('bm_pppoe', 'pool');
	clear('bm_wanbind', 'direct');
	clear('bm_wanbind', 'instance');
	clear('bm_wanbind', 'main');
	clear('firewall', 'zone');
	clear('firewall', 'defaults');

	seed.set('firewall', 'bmdefaults', 'defaults');
	seed.set('firewall', 'bmdefaults', 'flow_offloading', '1');
	seed.commit('firewall');
}

// -------------------------------------------------------------- the daemons

let asked = [];

/**
 * A caller that records every ATTEMPT and then delegates.
 *
 * Counted here and not inside the fake's method bodies, and the difference
 * is the whole of one assertion below: a method body is never reached for an
 * object nobody published, so a count taken there reads 0 both for a
 * controller that stops after one call and for one that makes four into the
 * void. Every attempt passes through the injected caller, published or not.
 *
 * It is also the second thing this wrapper proves by existing: the controller
 * reaches the two daemons through the caller it was handed and through
 * nothing else. A call made any other way would be missing from this list.
 */
function counting(inner) {
	return function(object, method, args, cb, settle) {
		push(asked, object + ' ' + method);

		inner(object, method, args, cb, settle);
	};
}

function answering(object, method, answer, args) {
	return {
		call: function(req) {
			return answer;
		},
		args: (type(args) == 'object') ? args : {}
	};
}

/** Both daemons, answering the six calls `gather()` can make. */
function daemons() {
	fakeBus.addObject('bm.wanbind', {
		info: answering('bm.wanbind', 'info', {
			release: '2.4.0',
			core: { bound: 398 },
			netifd: { ok: true, failures: 0 },
			local: { enabled: false, usable: true, reason: '' }
		}),
		stats: answering('bm.wanbind', 'stats', { timings: { totalMs: 21000 } }),
		rules: answering('bm.wanbind', 'rules',
			{ read: true, raw: 1806, count: 900, bands: { foreign: 2 } },
			{ limit: 0, reasons: false }),
		verify: answering('bm.wanbind', 'verify',
			{ read: true, missing: [ 'a', 'b', 'c' ], extra: [] },
			{ instance: '' })
	});

	fakeBus.addObject('bm.pppoe', {
		info: answering('bm.pppoe', 'info',
			{ release: '2.4.0', pools: [ { id: 'fpt', up: 12, members: 20 } ] },
			{ members: false }),
		stats: answering('bm.pppoe', 'stats', { queueDepth: 4 })
	});
}

/** How many of the calls made so far went to one object. */
function callsTo(object) {
	let count = 0;

	for (let one in asked) {
		if (index(one, object + ' ') == 0)
			count++;
	}

	return count;
}

// ------------------------------------------------------------------ the wiring

check('the reads attach', fsApi.attach({ fs: disk }), true);
check('the sysctl write attaches to the same store', sysctl.attach({ fs: disk }), true);
check('the shared uci fake attaches', uciApi.attach({ uci: fakeUci }), true);
check('the fake bus attaches to api/ubus', apiUbus.attach({ ubus: fakeBus }), true);

// ------------------------------------------------------------- no caller [F41]
//
// A REFUSAL AND NOT A DEFAULT. This is the one assertion in the file about
// something the controller does NOT do, and it is here because the thing it
// does not do is invisible: a default blocking caller would make every test
// below pass and would stop the agent's loop on the router.

router();

let orphan = capacity.compute({});

check('a compute with no caller refuses', keyOf(orphan, 'ok'), false);
says('and names who is supposed to supply one', keyOf(orphan, 'reason'),
	/directCaller for a CLI, deferredCaller for the daemon/);
check('and it asked no daemon anything', length(asked), 0);

let handed = null;

capacity.compute({ done: (answer) => { handed = answer; } });

check('the refusal reaches `done` as well as the return', keyOf(handed, 'ok'), false);

// ----------------------------------------------------- the synchronous caller
//
// `bmctl capacity`: no loop to block, so the whole report is back before
// `compute()` returns.

router();
daemons();
asked = [];

let cli = capacity.compute({ caller: counting(capacity.directCaller()) });

check('the report comes back from the call itself', keyOf(cli, 'ok'), true);
check('bm-wanbind answered', answered(cli, 'wanbind'), true);
check('and bm-pppoe answered', answered(cli, 'pppoe'), true);
check('the live sessions are the pool daemon\'s', liveOf(cli, 'sessionsUp'), 12);
check('the bound count is bm-wanbind\'s', liveOf(cli, 'bound'), 398);
check('and the rule count is what the kernel holds', liveOf(cli, 'ipRules'), 1806);
check('all six calls were made', length(asked), 6);

// `done` and the return value are the same answer on this road, which is what
// lets a CLI ignore `done` entirely and a daemon ignore the return.
let alsoDone = null;

capacity.compute({ caller: counting(capacity.directCaller()), done: (answer) => { alsoDone = answer; } });

check('`done` gets the same verdict the return did', keyOf(alsoDone, 'ok'), true);

// ------------------------------------------------------- the deferred caller
//
// The daemon's: `api/ubus.callAsync`, every answer through `cb` and every
// road out through `settle`.

router();
daemons();
asked = [];

let late = null;

let returned = capacity.compute({
	caller: counting(capacity.deferredCaller()),
	done: (answer) => { late = answer; }
});

check('the deferred road answers through `done`', keyOf(late, 'ok'), true);
check('with the daemons\' own numbers', liveOf(late, 'bound'), 398);
check('and it asked the same six questions', length(asked), 6);

// The fake defers synchronously, so this ALSO came back from the return -
// which is a property of the fake and not of the road, and is asserted here
// so that nothing downstream mistakes it for one. On the router `callAsync`
// returns before the reply and this is null; the header says so.
check('the fake\'s defer is synchronous, so the return landed too',
	keyOf(returned, 'ok'), true);

// ------------------------------------------------- one call first, per daemon

router();
fakeBus.dropObject('bm.wanbind');
fakeBus.dropObject('bm.pppoe');
fakeBus.addObject('bm.pppoe', {
	info: answering('bm.pppoe', 'info', { release: '2.4.0', pools: [] }, { members: false }),
	stats: answering('bm.pppoe', 'stats', { queueDepth: 0 })
});
asked = [];

let silent = capacity.compute({ caller: counting(capacity.directCaller()) });

check('a daemon that is not there is asked once and then left alone',
	callsTo('bm.wanbind'), 1);
check('and the report is about the router it is CONFIGURED to be',
	answered(silent, 'wanbind'), false);
check('an absent binder has no observed bound count', liveOf(silent, 'bound'), null);
check('while the one that is there is asked its follow-ups', callsTo('bm.pppoe'), 2);

// ------------------------------------------------ the busy latch, and [U2]
//
// A daemon answering `{pools:[null]}` is a malformed reply, not an impossible
// one, and the controller's own reply callback raises on it - `pool.up` where
// `pool` is null is "left-hand side expression is null". THE REPORT MUST
// STILL ARRIVE AND THE LATCH MUST STILL CLEAR: `api/ubus.callAsync` runs
// `settle` whether or not `cb` did, and the gather counts down there.

router();
fakeBus.dropObject('bm.wanbind');
fakeBus.dropObject('bm.pppoe');
fakeBus.addObject('bm.pppoe', {
	info: answering('bm.pppoe', 'info', { release: '2.4.0', pools: [ null ] }, { members: false })
});
asked = [];

let survived = null;

capacity.report({
	caller: counting(capacity.deferredCaller()),
	refresh: true,
	done: (answer) => { survived = answer; }
});

// THAT IT RAISED IS ASSERTED, not assumed. Without this line the two below
// it would pass just as well on a reply that never raised at all, which is a
// case that runs and proves nothing about the road it was written for.
says('the reply callback did raise', log.find(/reply callback raised/),
	/left-hand side expression is null/);
check('a reply callback that raised still produces a report', keyOf(survived, 'ok'), true);
check('and the busy latch is clear afterwards', capacity.cacheState().busy, false);

// The assertion the latch exists for: the NEXT call is served rather than
// refused. Without `settle`, this is where every capacity call for the life
// of the process starts answering "already being worked out".
daemons();

let next = capacity.report({ caller: counting(capacity.directCaller()), refresh: true });

check('and the next report is served, not refused', keyOf(next, 'ok'), true);
check('by the daemons, freshly', keyOf(next, 'fresh'), true);

// A raise BEFORE the first ubus call - the synchronous half of the same
// defect - clears it too: `report()` fences `compute()` and puts the latch
// back before answering.
disk.wipe();

let broken = capacity.report({ caller: counting(capacity.directCaller()), refresh: true });

check('a router that answers nothing is still an answer', type(broken), 'object');
check('and the latch is clear after it', capacity.cacheState().busy, false);

// THE LATCH IS SET WHILE THE CALLS ARE OUT, which is the half the two
// assertions above cannot see: they both read `false`, and `false` is also
// what a latch that was never set reads. The caller below asks the controller
// what it thinks of itself at the one moment the answer is supposed to be
// yes.

router();
daemons();

let busyDuring = null;
let inner = capacity.directCaller();

capacity.report({
	refresh: true,
	caller: function(object, method, args, cb, settle) {
		if (busyDuring == null)
			busyDuring = capacity.cacheState().busy;

		inner(object, method, args, cb, settle);
	}
});

check('the latch is SET while the daemons are still out', busyDuring, true);
check('and clear once they have answered', capacity.cacheState().busy, false);

// -------------------------------------------------------------------- cache

router();
daemons();

let first = capacity.report({ caller: counting(capacity.directCaller()), refresh: true });
let second = capacity.report({ caller: counting(capacity.directCaller()) });

check('the first answer is fresh', keyOf(first, 'fresh'), true);
check('the second is the same one', keyOf(second, 'fresh'), false);
check('taken at the same moment', keyOf(second, 'cachedAt'), keyOf(first, 'cachedAt'));

asked = [];
capacity.report({ caller: counting(capacity.directCaller()) });

check('and a cached answer asks the daemons nothing at all', length(asked), 0);

let again = capacity.report({ caller: counting(capacity.directCaller()), refresh: true });

check('asking again on purpose works it out again', keyOf(again, 'fresh'), true);

// --------------------------------------------- what is read off /etc/config
//
// The four walks that moved onto `api/uci.sectionsOfType`. Only the counts
// are asserted here - what the report DOES with them is `agent-capacity.uc`'s.

router();
daemons();

seed.set('bm_pppoe', 'fpt', 'pool');
seed.set('bm_pppoe', 'fpt', 'prefix', 'fpt');
seed.set('bm_pppoe', 'fpt', 'zone', 'bmwanpool');
seed.set('bm_pppoe', 'fpt', 'table_base', '10000');

for (let i = 0; i < 4; i++) {
	let name = sprintf('fpt%04d', i);

	seed.set('bm_pppoe', name, 'member');
	seed.set('bm_pppoe', name, 'pool', 'fpt');
}

seed.set('firewall', 'bmwanpool', 'zone');
seed.set('firewall', 'bmwanpool', 'name', 'bmwanpool');
seed.set('firewall', 'bmwanpool', 'network', 'a b c');

seed.set('network', 'wan', 'interface');
seed.set('network', 'wan', 'ip4table', '9001');

// Three enabled bindings; two of them have no priority written yet, and one
// switched-off section still holds its own. `prefsClaimed` and `bindings` are
// therefore counted from DIFFERENT tests, which is the pairing the band
// dimension's clamp exists for (O70).
seed.set('bm_wanbind', 'bmdir_a', 'direct');
seed.set('bm_wanbind', 'bmdir_a', 'pref', '19000');
seed.set('bm_wanbind', 'bmdir_b', 'direct');
seed.set('bm_wanbind', 'bmdir_c', 'direct');
seed.set('bm_wanbind', 'bmdir_off', 'direct');
seed.set('bm_wanbind', 'bmdir_off', 'pref', '19001');
seed.set('bm_wanbind', 'bmdir_off', 'enabled', '0');
seed.set('bm_wanbind', 'main', 'wanbind');
seed.set('bm_wanbind', 'main', 'wan_table_base', '9000');
seed.commit('bm_pppoe');
seed.commit('bm_wanbind');
seed.commit('firewall');
seed.commit('network');

let read = capacity.compute({ caller: counting(capacity.directCaller()) });

check('the members are counted off the member sections', configuredOf(read, 'members'), 4);
check('an enabled binding with no priority is still a binding',
	configuredOf(read, 'bindings'), 3);
check('and a switched-off section still HOLDS its priority',
	configuredOf(read, 'prefsClaimed'), 2);
check('the pool\'s zone is looked up and its networks counted',
	length(configuredOf(read, 'zones')), 1);
check('and "a b c" is three networks, split on whitespace like fw4 reads option network',
	configuredOf(read, 'zones')[0].networks, 3);
check('and a `option ip4table` is a claim on a routing table',
	length(configuredOf(read, 'tables').claimed), 1);

// A hand-edited `wan_table_base` of 0 is not a band starting at 0: both
// daemons fall back to the shipped default, and a report that did not would
// judge every pool against a band no writer on this router uses.
seed.set('bm_wanbind', 'main', 'wan_table_base', '0');
seed.commit('bm_wanbind');

let zeroed = capacity.compute({ caller: counting(capacity.directCaller()) });

check('a wan_table_base of 0 falls back to the shipped default',
	configuredOf(zeroed, 'tables').band.from, 9000);

// Exercise the aggregate claim independently of the shipped all-false data.
let calibrationFlags = map(CONSTANTS, one => one.calibrated);
for (let one in CONSTANTS)
	one.calibrated = one.source == 'measured';
check('measured rows alone cannot certify unmeasured heuristics or derived costs',
	capacity.compute({ caller: capacity.directCaller() }).ceiling.basis.calibrated, false);
for (let one in CONSTANTS)
	one.calibrated = one.source != 'chosen' && one.source != 'ceiling';
check('chosen margins and code ceilings do not require fabricated measurements',
	capacity.compute({ caller: capacity.directCaller() }).ceiling.basis.calibrated, true);
for (let index = 0; index < length(CONSTANTS); index++)
	CONSTANTS[index].calibrated = calibrationFlags[index];

// A narrow caller drives the advertised optional info branch. Other methods
// use the same shared fake as the older-daemon tests above.
let supportAsks = 0;
let optional = function(object, method, args, cb, settle) {
	if (object != 'bm.wanbind' || method != 'info') {
		capacity.directCaller()(object, method, args, cb, settle);
		return;
	}
	let info = { release: '3.0.0', supportAvailable: true };
	if (args.support === true) {
		supportAsks++;
		info.support = { state: 'exceeded', wan: { configured: 501 }, lan: { configured: 1001 } };
	}
	cb({ ok: true, data: info });
	settle();
};
let supported = capacity.compute({ caller: optional });
check('capacity explicitly requests support only after the capability was advertised', supportAsks, 1);
check('capacity preserves the daemon router-wide WAN count', supported.support.wan.configured, 501);
check('capacity preserves the daemon router-wide IP count', supported.support.lan.configured, 1001);
seed.set('dhcp', 'test_dns', 'dnsmasq');
disk.unlink('/tmp/dhcp.leases');
check('capacity live leases remain unknown on an unread file',
	capacity.compute({caller:capacity.directCaller()}).load.live.leases, null);
disk.seed('/tmp/dhcp.leases', '');
check('capacity live leases preserve an observed zero',
	capacity.compute({caller:capacity.directCaller()}).load.live.leases, 0);
fakeBus.dropObject('bm.pppoe');
fsFaults.arm('opendir', {why:'Permission denied'});
check('capacity live sessions are unknown when neither daemon nor sysfs can answer',
	capacity.compute({caller:capacity.directCaller()}).load.live.sessionsUp, null);
fsFaults.arm('opendir', null);
report();
