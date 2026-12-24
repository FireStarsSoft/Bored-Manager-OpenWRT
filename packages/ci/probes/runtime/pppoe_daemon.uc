// `bm/pppoe/runtime/daemon.uc` against a router made of fakes - T51's runtime
// row, and the first coverage this package's entry point has ever had.
//
// Until T51 the whole of this boot lived in `usr/share/bm/pppoed.uc`, a script
// that calls `exit()`, and a script that exits cannot be probed: the runner
// cannot tell a daemon that refused correctly from one that died. `main()`
// RETURNS the exit code and never calls `exit()` - that is the shim's one job
// now - so every road below is an assertion on a number rather than on a
// process that is no longer there.
//
// `main()` IS CALLED FOUR TIMES AND THE ORDER IS DELIBERATE, for the same
// reason `probes/runtime/agent_daemon.uc` gives at length: `bm.api.ubus.onLost`
// only ever APPENDS a callback (`api/ubus.uc`'s `lostCbs`, pushed to and never
// cleared) and the published name here is the fixed `bm.pppoe`, so a boot that
// reaches step 6 leaves this process holding a live lost-handler that every
// later such boot adds another of. Only two of the four calls below reach it:
// the happy boot (first) and the netifd-absent boot (last) both serve and
// therefore both register one; the two refusal roads in between return before
// step 6 - one failing to connect at step 3, one refused at step 1 - and add
// none. So the happy boot runs FIRST and once, the lost-connection assertions
// run against that single registration, the two refusal roads run where a
// second live handler cannot be mistaken for a fresh one, and the
// netifd-absent boot - which adds the second registration - runs truly last,
// where nothing follows it to be confused by it.
//
// A POOL EXISTS BEFORE THE BOOT, and that is not decoration. `read` is the
// completeness flag every `sessions` reply carries, and on a router with no
// pools at all it is false to begin with - so asserting that losing the bus
// makes it false would be asserting something that was already true, which is
// the shape this tree keeps catching. The pool is what makes the flag move.
//
// `fakeBus.lose()` DOES NOT TOUCH THE OBJECT REGISTRY - the shared fake's own
// header says it sets module-level flags and nothing more - where a real ubusd
// dropping a client takes every object that client held with it. So the lost
// road below calls `dropObject('bm.pppoe')` alongside `lose()` rather than
// leaving it implied, which is the same gap `api/ubus.uc`'s own "WHAT THE FAKE
// CANNOT PROVE" list names.
//
// EVERY LOG ASSERTION IS A REGEXP. `bm.lib.log.count`'s own header records that
// `match(subject, 'a string')` answers null on the pinned build, so a string
// pattern counts zero on a line that plainly contains it - an assertion that
// can only ever fail, which is exactly how the first draft of this file read.

import { seed } from 'fs';
import { cursor } from 'uci';

import * as disk from 'fs';
import * as fakeBus from 'ubus';
import * as fakeUci from 'uci';
import * as fakeNetifd from 'netifd';
import * as fakeShell from 'shell';
import * as sharedLoop from 'uloop';

import * as apiFs from 'bm.api.fs';
import * as apiNetifd from 'bm.api.netifd';
import * as apiProcd from 'bm.api.procd';
import * as apiShell from 'bm.api.shell';
import * as apiState from 'bm.api.state';
import * as apiUbus from 'bm.api.ubus';
import * as apiUci from 'bm.api.uci';
import * as log from 'bm.lib.log';

import * as daemon from 'bm.pppoe.runtime.daemon';
import * as pools from 'bm.pppoe.ctl.pools';
import * as reads from 'bm.pppoe.ctl.sessions';

import { check, report, says } from 'probe';

log.capture();

// --------------------------------------------------------------- the fixture

check('the reads attach', apiFs.attach({ fs: disk }), true);
check('the shared uci fake attaches', apiUci.attach({ uci: fakeUci }), true);
check('the shell recorder attaches', apiShell.attach(fakeShell), true);
check('the fake bus attaches', apiUbus.attach({ ubus: fakeBus }), true);
check('and connects', apiUbus.connect(2), true);
check('netifd gets the bus', apiNetifd.attach({ bus: apiUbus }), true);
check('and so does procd', apiProcd.attach({ bus: apiUbus }), true);

// The raw connection netifd's own objects are published on - kept so this
// file can drop and republish them later, the same fixture shape
// `probes/runtime/agent_daemon.uc` uses for the same reason.
let served = fakeBus.connect();

let uci = cursor();

uci.set('bm_pppoe', 'main', 'pppoe');
uci.set('bm_agent', 'main', 'bm_agent');
uci.set('bm_agent', 'main', 'guard', 'auto');
uci.set('network', 'lan', 'interface');
uci.set('network', 'lan', 'device', 'br-lan');
uci.set('network', 'lan', 'proto', 'static');
uci.set('firewall', 'cfglan', 'zone');
uci.set('firewall', 'cfglan', 'name', 'lan');
uci.set('firewall', 'cfglan', 'network', [ 'lan' ]);
uci.commit('network');

seed('/proc/version', 'Linux version 6.6.73 (buildbot@builder) #0 SMP' + chr(10));
seed('/proc/meminfo', 'MemTotal:        2048000 kB' + chr(10) + 'MemAvailable:    1500000 kB' + chr(10));
seed('/sys/class/net/eth1/address', 'aa:bb:cc:dd:ee:ff' + chr(10));
seed('/sys/class/net/eth1/operstate', 'up' + chr(10));
seed('/etc/config/network', 'seeded so the daemon can stat it');

const PREFIX = 'rtm';

/** `pool_add` answers through a `done` callback rather than by returning - see
 * `probes/pppoe/ctl_pools.uc`, which drives the same verbs the same way. */
function poolAdd(args) {
	let answer = null;

	pools.add(args, (reply) => {
		answer = reply;

		return reply;
	});

	return answer;
};

check('a pool exists before the daemon boots', poolAdd({
	id: PREFIX, mode: 'multi', prefix: PREFIX, carrier: 'eth1',
	username: 'user@isp', password: 'pw', table_base: 10000, zone: 'bmwanpool',
	members: [ { vlan: 101 }, { vlan: 102 } ]
}).created, 2);

// Netifd has to have heard of the members, or the audit never completes and
// `read` is false from the start - which would make every assertion below about
// losing the bus a test of a flag that never moved.
for (let vlan in [ 101, 102 ]) {
	fakeNetifd.seed({
		interface: PREFIX + vlan, proto: 'pppoe', device: 'eth1.' + vlan,
		l3_device: 'pppoe-' + PREFIX + vlan, up: true, pending: false
	});
}

// Published for real, not just seeded: the O105 block below drops and
// re-adds `network.interface` itself, which needs a real registered object
// to drop.
fakeNetifd.publish(served);

/** One call through whatever table is actually published, or null. The point is
 * that it goes through the BUS: a call that reached the controller directly
 * would prove nothing about `serve()` having happened. */
function callPppoe(method, args) {
	let answer = apiUbus.call('bm.pppoe', method, (type(args) == 'object') ? args : {});

	return (type(answer) == 'object' && answer.ok === true && type(answer.data) == 'object')
		? answer.data
		: null;
};

// ------------------------------------------------------- the happy boot, once

check('a boot with a router under it answers 0', daemon.main(null), 0);

// The banner carries the release because that is the one line `logread` has to
// identify which build is running. `pppoed.uc` printed it before T51 moved the
// boot, so the sentence is asserted rather than just the fact of a notice.
check('the banner names the release',
	log.count(/published bm\.pppoe, release /), 1);

// T67: the banner carries bm-pppoe's own tag, not bm.lib.log's default -
// `prefix('bm-pppoe')` is the first statement of `main()`, ahead of even the
// compatibility refusal, so `logread -e bm-pppoe` finds this line.
says('and the banner line carries bm-pppoe\'s own tag',
	log.find(/published bm\.pppoe, release /), /^bm-pppoe: notice /);

check('the published table is the view\'s, so a real verb answers through it',
	type(callPppoe('info', {})), 'object');
check('and a name the contract never declared does not answer',
	callPppoe('not_a_verb', {}), null);
check('the boot loaded the record, so the pool is in the reply',
	length(callPppoe('info', {}).pools), 1);

// ------------------------------------------------ the bus going away under it
//
// T51 wires `apiUbus.onLost` to `ctl/live.lost`, which is the whole of "re-fill
// on onLost" in the task's own description. Before T51 nothing was wired to it:
// `ctl/live` could hear netifd drop its own object, but never the ubus
// connection underneath both of them dying.

// THE COUNTER, NOT `read`. `read` is the completeness flag and it needs a
// finished audit, which needs the loop wound - so it is false before this and
// false after it, and watching it would be watching nothing. `rejoin.lost` is
// what `ctl/live.lost()` itself increments, and it starts from a known zero.
check('nothing has been lost yet', reads.stats().live.rejoin.lost, 0);

// AND THE LOSS HAS TO BE PROVOKED. `fakeBus.lose()` sets a module flag and
// nothing else; the callbacks `api/ubus.onLost` holds are fired from
// `noteLost`, which is reached when a CALL comes back CONNECTION_FAILED. So the
// call below is not a spare assertion, it is the thing that makes the loss
// happen at all.
fakeBus.dropObject('bm.pppoe');
fakeBus.lose();

check('a call on a bus that has gone answers nothing', callPppoe('info', {}), null);
check('and the loss reached ctl/live through the wiring T51 added',
	reads.stats().live.rejoin.lost, 1);
check('which says so in the words 2.5.0 used',
	log.count(/netifd went away; every session reply says read:false/) >= 1, true);

// --------------------------------------------------------- the refusal roads

// 1. ubus will not connect. `lose()` is still in force and `connect()` answers
// null while it is; `procd` does not read this daemon's exit status, but a
// probe can, and 1 is what this road has always answered.
//
// ONE CONNECTION PER TIMEOUT, which is why this road is reachable at all and is
// worth knowing before editing the fixture. `api/ubus.connFor` caches by
// timeout (`conns['' + use]`), the fixture above connects with `connect(2)`,
// and `runtime/daemon.uc` calls `connect()` with no argument - a different key,
// so the daemon's own connect really is attempted rather than served out of the
// cache. A fixture changed to `connect()` with no argument would hand this boot
// the cached handle instead, the boot would walk on and fail at `serve`, and
// the assertion below would go red rather than quietly passing on a road it no
// longer travels.
check('a ubus that will not connect answers 1', daemon.main(null), 1);
check('and says which daemon could not be reached',
	log.count(/cannot reach ubus/) >= 1, true);

fakeBus.restore();

// ------------------------------------------- and the object comes back alone
//
// THE HALF T51 LEFT UNDONE AND T52 FOUND, and the reason this block sits after
// `restore()` rather than beside the loss assertions above: refusal road 1
// needs `connect()` to fail, and a successful re-serve repopulates
// `api/ubus`'s connection cache under the default timeout key - which is the
// key road 1's `main()` connects on. Re-serving first would hand that boot a
// live connection and the road would stop being travelled at all.
//
// `bm.pppoe` was registered on the client that died, so it went with it - the
// same fact `bm/agent/runtime/rejoin.uc` was written for, and the thing wiring
// `onLost` to `live.lost()` alone does NOT fix: the store re-fills its tables
// and the daemon answers nobody. Two `main()` calls have now lost the bus
// between them, so the rejoin timer is armed and one tick is all it needs.
//
// `sharedLoop.advance` and not a second `main()`: the point is that the
// RUNNING daemon repairs itself, not that starting a new one would.
check('with the connection back, bm.pppoe is still off the bus until something re-serves it',
	callPppoe('info', {}), null);

// THE CLAIM ITSELF, NOW THAT THERE IS ONLY ONE TIMER. Before T66 this was a
// precondition rather than the claim: `ctl/live`'s own netifd retry timer
// armed on the same loss regardless of whether the daemon's own re-serve
// timer did, so being above zero proved nothing about which one moved.
// `bm.pppoe.runtime.rejoin` (O105) merged both duties into the one timer
// this daemon wires, so a tick being spent here is now direct evidence of
// it and not merely of `ctl/live`'s now-deleted `rejoinTimer`.
check('a rejoin tick is spent', sharedLoop.advance(1000) > 0, true);

// READ ONCE, INTO A LOCAL, AND EVERY LATER LINE GUARDED. A plant that takes
// the re-serve away makes this null, and `null.pools` would raise and kill the
// probe before the assertion that names the claim - which teeth.mjs rightly
// refuses as a failure for the wrong reason.
let backAgain = callPppoe('info', {});

check('and the running daemon put bm.pppoe back on the bus by itself',
	type(backAgain), 'object');
check('with the pool still in the reply, because the store never lost the record',
	(type(backAgain) == 'object') ? length(backAgain.pools) : null, 1);
check('and it says so on the log, once',
	log.count(/bm\.pppoe re-served after the connection to ubusd came back/), 1);

// --------------------------------------- netifd loses its own object [O105]
//
// The scenario `ctl/live.uc`'s own `rejoinSoon()` used to prove against
// itself before T66 moved the clock to `bm.pppoe.runtime.rejoin`:
// `network.interface` and every per-name object are gone, the connection to
// ubusd is otherwise fine, and nobody but this daemon's own runtime is going
// to notice. Both the aggregate AND the per-name objects are dropped,
// because a real netifd restart takes every `network.interface*`
// registration with it - dropping only the aggregate would leave
// `network.interface.<name>` answering `status` throughout and the audit
// sweep, a SEPARATE timer from this one, would complete right past the
// missing subscribe and mark the tables read again on its own, proving
// nothing about the clock this block exists to test. Placed after the bus
// has already been restored once above, so this loss starts from a clean,
// connected daemon rather than compounding the earlier one.
//
// FLUSHED FIRST, AND THAT IS NOT DECORATION. The pool `poolAdd()` planted
// before the boot armed `ctl/pools.uc`'s own `reloadNetwork`/`reloadFirewall`
// coalescers (`RELOAD_COALESCE_MS`, 3 s) - a mechanism this file has nothing
// to do with, but their reopen windows sit inside `sharedLoop.pending()` all
// the same until they lapse. Only 1 s of virtual time has passed so far (the
// tick above), so both windows are still armed here; capturing a baseline
// without letting them expire first would count two timers that belong to a
// different feature entirely, and the two advances the recovery below spends
// happen to cross their 3 s mark, so a baseline taken now and a count taken
// after recovery would disagree by exactly those two even though the rejoin
// timer itself behaved. One more advance, long enough for both windows to
// lapse and nothing else due yet to confuse it with, settles `pending()`
// back to the three steady timers `live.start()` itself arms - the baseline
// the comparison below is actually about.
sharedLoop.advance(2000);

// CAPTURED BEFORE THE DROP, ON PURPOSE. `fakeBus.dropObject` calls a
// subscriber's `removeCb` synchronously (its own header says so), and this
// daemon's netifd subscription is exactly such a subscriber - so by the time
// a snapshot taken AFTER the three drops below runs, `runtime/rejoin.onRemove`
// has already fired and armed the shared timer, and the "before" baseline
// would silently include the very timer this block exists to watch get
// cancelled.
let pendingBeforeLoss = sharedLoop.pending();

fakeBus.dropObject('network.interface');
fakeBus.dropObject('network.interface.' + PREFIX + '101');
fakeBus.dropObject('network.interface.' + PREFIX + '102');

check('sessions answer read:false the instant netifd is gone', reads.info({}).read, false);

sharedLoop.advance(1000);

check('advancing a second with the object still gone changes nothing', reads.info({}).read, false);

// This router is bigger than one dump may carry, the same road §2.2's H3 row
// is about - so the re-fill below is the audit, not a second dump, and the
// label below says so. Reset once the scenario is over: nothing after this
// block should inherit an artificially small ceiling.
uci.set('bm_agent', 'main', 'dump_max', '1');

fakeNetifd.publish(served);

check('one second of the loop is what it takes', sharedLoop.advance(1000) >= 1, true);

check('the daemon subscribed again on its own', reads.stats().live.subscribed, true);
check('and is no longer detached', reads.stats().live.detached, false);
check('the re-fill is the audit again, because this router is still too big to dump',
	reads.stats().live.source, 'audit');
check('the rejoin timer cancelled itself once both duties were done',
	sharedLoop.pending(), pendingBeforeLoss);

// The re-fill is the same road as at start: the dump is refused, the audit
// sweeps, and only the finished sweep says the tables are read.
check('so the tables are NOT read until a sweep finishes', reads.info({}).read, false);

sharedLoop.advance(1000);

check('and then they are', reads.info({}).read, true);

// `sessions` IS ONE LEVEL UP FROM `.live`. `ctl/sessions.stats()` nests
// netifd's own reading state under `live` (`source`, `detached`,
// `subscribed`, `rejoin`, and so on - everything `ctl/live.stats()` answers
// about ITSELF) but the session count it prints is `held.sessions` copied
// onto the envelope's own top level, alongside `queueDepth` and `redials` -
// `bm/pppoe/ctl/sessions.uc:382`'s own comment names the shape. `.live.sessions` is
// not a field either object has; it read back `null` on every router, which
// this assertion never caught because nothing before it exercised `stats()`
// after a real fill.
check('with every session still in them', reads.stats().sessions, 2);

uci.set('bm_agent', 'main', 'dump_max', '10000');

// THE JOINT-CONDITION CASE. netifd is back and answering (nothing dropped
// its object this time), but a rival takes bm.pppoe's name back the instant
// the bus itself is reachable again - the exact shape `bm.pppoe.runtime.
// rejoin`'s own header closes: a daemon subscribed, filling its tables and
// running its audit sweep, but answering no bus call at all because
// something else still holds the name, would be a router quietly doing
// nothing while every log line says it recovered.
fakeBus.dropObject('bm.pppoe');
fakeBus.lose();

check('a second loss answers nothing while it is in force', callPppoe('info', {}), null);

check('a rival takes bm.pppoe the instant both are down', fakeBus.addObject('bm.pppoe', {}), true);

fakeBus.restore();

let pendingWhileHeld = sharedLoop.pending();

sharedLoop.advance(1000);

check('netifd resubscribed even though bm.pppoe is still held elsewhere',
	reads.stats().live.subscribed, true);
check('but the rejoin timer stays armed - served and subscribed must BOTH be true to cancel it',
	sharedLoop.pending(), pendingWhileHeld);
check('and a call still fails - nothing is being served yet', callPppoe('info', {}) != null, false);

fakeBus.dropObject('bm.pppoe');
sharedLoop.advance(1000);

check('served again once the rival lets go', callPppoe('info', {}) != null, true);

// 2. the compatibility gate. THE EXIT CODE IS 0 AND THAT IS THE WHOLE POINT:
// procd's third respawn field is 0, meaning unlimited, so a daemon answering 1
// here would be restarted every five seconds for ever and the one line saying
// why would scroll past. A correct refusal is not a crash.
apiState.write('meta', { schema: 99999, release: '9.9.9' });

let refused = daemon.main(null);

check('data written by a newer build refuses the boot', refused, 0);
check('and it is 0, not 1 - procd respawns for ever and this is not a crash',
	refused !== 1, true);
check('the refusal says which schema this router is at',
	log.count(/data is at schema [0-9]+ and this build only understands/) >= 1, true);

// Undo the stamp the compatibility-gate road just wrote, so the third boot
// below is not refused by data this file itself planted. `remove()` rather
// than a fresh `write()` of some assumed-valid schema: a missing record is
// what a router that has never been stamped looks like, which is exactly
// what `bm.ctl.meta.compatibility()` treats as compatible - the same state
// the very first boot in this file started from.
apiState.remove('meta');

// ------------------------------------- boot with netifd absent, truly last
//
// A third and final boot: `bm.pppoe` is free again and netifd's own object
// is gone before `main()` ever runs - a router where bm-pppoe-pool starts
// before netifd has published `network.interface` at all (O94's own gap:
// step 9 answering `subscribed:false` used to log "the rejoin timer keeps
// trying" while nothing had armed one). Placed after every other assertion
// for the same reason `probes/runtime/agent_daemon.uc`'s own header gives: a
// THIRD `main()` call means a THIRD `onLost` registration piling onto
// `bm.api.ubus`'s own never-cleared list, and nothing follows this block to
// be confused by it.
fakeBus.dropObject('bm.pppoe');
fakeBus.dropObject('network.interface');
fakeBus.dropObject('network.interface.' + PREFIX + '101');
fakeBus.dropObject('network.interface.' + PREFIX + '102');

let pendingBeforeThirdBoot = sharedLoop.pending();

check('a third boot succeeds even though netifd is not there to subscribe to',
	daemon.main(null), 0);

let pendingAfterThirdBoot = sharedLoop.pending();

check('bm.pppoe is served from the start on this boot - only netifd was missing',
	callPppoe('info', {}) != null, true);
check('a rejoin timer IS armed once main() returns - the daemon-s own retry log is no longer a lie',
	pendingAfterThirdBoot, pendingBeforeThirdBoot + 1);

fakeNetifd.publish(served);
sharedLoop.advance(1000);

check('netifd subscribed once the object came back', reads.stats().live.subscribed, true);

report();
