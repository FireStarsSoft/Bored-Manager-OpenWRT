// `bm/wanbind/runtime/daemon.uc` against a router made of fakes - T66's
// runtime row, and the first coverage this package's entry point has ever
// had. Modelled on `probes/runtime/pppoe_daemon.uc` and
// `probes/runtime/agent_daemon.uc`, which is why the shape below matches
// theirs wherever nothing about this package's own boot differs.
//
// Until T66 the whole of this boot lived in `usr/share/bm/wanbindd.uc`, a
// script that calls `exit()`, and a script that exits cannot be probed:
// the runner cannot tell a daemon that refused correctly from one that
// died. `main()` RETURNS the exit code and never calls `exit()` - that is
// the shim's one job now - so every road below is an assertion on a number
// rather than on a process that is no longer there.
//
// `main()` IS CALLED FOUR TIMES AND THE ORDER IS DELIBERATE, for the same
// reason the other two daemon probes give at length: `bm.api.ubus.onLost`
// only ever APPENDS a callback (`api/ubus.uc`'s own `lostCbs`, pushed to and
// never cleared), and the published name here is the fixed `bm.wanbind` -
// so a boot that reaches the rejoin wiring leaves this process holding a
// live handler that a LATER boot reaching it too adds another of, on top of
// it, forever. Only two of the four calls below ever reach that wiring: the
// happy boot (first) and the boot whose subscribe fails (last). The two in
// between - ubus refusing to connect, and a schema this build will not run
// against - both return before the wiring is ever touched, so they may sit
// anywhere between the two that do without a stale handler being mistaken
// for a fresh one.
//
// THE ONE THING THAT MOVES BETWEEN BOOTS IS THE NAME, NOT THE TIMERS. Every
// `apiLoop.rearming(...)` call the daemon or its rejoin module makes lives
// on the one shared fake `uloop` this whole file drives with
// `sharedLoop.advance(...)`, and it keeps ticking across every later
// `main()` call in this process - the same fact `agent_daemon.uc`'s own
// header states and relies on for its three boots. A `network.interface`
// dropped for the fourth boot's own purpose therefore also re-arms
// whichever rejoin timer the FIRST boot's daemon left cancelled, which is
// why the fourth boot's recovery checks below ask what the daemon can
// answer rather than how many timers are pending.
//
// A DIRECT BINDING, NOT AN INSTANCE'S POOL, IS WHAT "SEATED A CLIENT" MEANS
// HERE. Seating a device through an instance needs a lease and a carrier
// match, both of which this package's business logic already has exhaustive
// coverage for (`probes/wanbind-service.uc`, the `wanbind/*_model.uc`
// files). What THIS probe exists to prove is the runtime boot around that
// logic, so the fixture uses the simplest thing a pass genuinely writes: a
// one-to-one binding, pre-stamped with the priority and table a PREVIOUS
// daemon would have given it, and the ip rule that daemon would have left
// in the kernel - so the first pass this boot runs has real, pre-existing
// state to leave alone rather than a blank router to fill in.

import { seed } from 'fs';
import { cursor } from 'uci';

import * as disk from 'fs';
import * as fakeBus from 'ubus';
import * as fakeUci from 'uci';
import * as fakeNetifd from 'netifd';
import * as fakeShell from 'shell';
import * as rtnl from 'rtnl';
import * as sharedLoop from 'uloop';

import * as apiFs from 'bm.api.fs';
import * as apiShell from 'bm.api.shell';
import * as apiState from 'bm.api.state';
import * as apiUbus from 'bm.api.ubus';
import * as apiUci from 'bm.api.uci';
import * as log from 'bm.lib.log';

import * as daemon from 'bm.wanbind.runtime.daemon';
import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as passCtl from 'bm.wanbind.ctl.pass';

import { check, report, says } from 'probe';

log.capture();

// --------------------------------------------------------------- the fixture

check('the reads attach', apiFs.attach({ fs: disk }), true);
check('the shared uci fake attaches', apiUci.attach({ uci: fakeUci }), true);
// The firewall/dnsmasq reload `ctl/prepare.uc` falls back to since T66 goes
// through `bm.api.procd.service`, which goes through `bm.api.shell.run` -
// and an UNATTACHED shell runs the REAL `system()` (`api/shell.uc:228`).
// Attached first, so this boot never touches a real shell no matter which
// road the pass takes.
check('the shell recorder attaches, so the firewall fallback never reaches a real shell',
	apiShell.attach(fakeShell), true);
fakeShell.setRun(0, null);
check('the fake bus attaches', apiUbus.attach({ ubus: fakeBus }), true);
check('and connects', apiUbus.connect(2), true);

let uci = cursor();

uci.set('network', 'lan', 'interface');
uci.set('network', 'lan', 'proto', 'static');
uci.set('network', 'lan', 'device', 'eth0');
uci.set('network', 'lan', 'ipaddr', '10.9.0.1');

uci.set('network', 'wan0', 'interface');
uci.set('network', 'wan0', 'proto', 'dhcp');
uci.set('network', 'wan0', 'device', 'eth1');
uci.set('network', 'wan0', 'ip4table', '10000');

uci.commit('network');

uci.set('firewall', 'lanzone', 'zone');
uci.set('firewall', 'lanzone', 'name', 'lan');
uci.set('firewall', 'lanzone', 'network', [ 'lan' ]);

uci.set('firewall', 'wanzone', 'zone');
uci.set('firewall', 'wanzone', 'name', 'wan');
uci.set('firewall', 'wanzone', 'network', [ 'wan0' ]);
uci.set('firewall', 'wanzone', 'masq', '1');

uci.set('bm_wanbind', 'main', 'wanbind');
uci.set('bm_wanbind', 'main', 'interval', '30');
uci.set('bm_wanbind', 'main', 'direct_pref_base', '19000');

// The binding a PREVIOUS daemon already reconciled: its own priority and
// table are already on the section, the way `readDirect` finds one on every
// boot after the first - not left for `bind`'s allocator to hand out again.
uci.set('bm_wanbind', 'desk', 'direct');
uci.set('bm_wanbind', 'desk', 'ip', '10.9.0.40');
uci.set('bm_wanbind', 'desk', 'wan', 'wan0');
uci.set('bm_wanbind', 'desk', 'lan', 'lan');
uci.set('bm_wanbind', 'desk', 'pref', '19000');
uci.set('bm_wanbind', 'desk', 'table', '10000');
uci.set('bm_wanbind', 'desk', 'enabled', '1');

seed('/proc/version', 'Linux version 6.6.73 (buildbot@builder) #0 SMP' + chr(10));
seed('/proc/meminfo', 'MemTotal:        2048000 kB' + chr(10) + 'MemAvailable:    1500000 kB' + chr(10));

// The kernel: one rule at the priority and table the section already
// carries, as an internal `procd` restart would find one a previous
// incarnation of this daemon had already written and never took off.
rtnl.setRules([
	{ family: 2, priority: 19000, src: '10.9.0.40/32', table: 10000, action: 1 }
]);

let served = fakeBus.connect();

fakeNetifd.seed({
	interface: 'lan', proto: 'static', device: 'eth0', l3_device: 'eth0',
	up: true, pending: false, uptime: 40000,
	'ipv4-address': [ { address: '10.9.0.1', mask: 24 } ]
});
fakeNetifd.seed({
	interface: 'wan0', proto: 'dhcp', device: 'eth1', l3_device: 'eth1',
	up: true, pending: false, uptime: 900, ip4table: '10000',
	'ipv4-address': [ { address: '203.0.113.10', mask: 24 } ]
});
fakeNetifd.publish(served);

/** One call through whatever table is actually published, or null - the
 * road that proves `serve()` happened, not a call that reached the
 * controller directly. */
function callWanbind(method, args) {
	let answer = apiUbus.call('bm.wanbind', method, (type(args) == 'object') ? args : {});

	return (type(answer) == 'object' && answer.ok === true && type(answer.data) == 'object')
		? answer.data
		: null;
};

/** Every kernel rule at one priority, the witness for "removed none of
 * them" and "not written twice". */
function rulesAt(pref) {
	let out = [];

	for (let one in rtnl.kernelRules()) {
		if (one.priority == pref)
			push(out, one);
	}

	return out;
};

// ------------------------------------------------------- the happy boot, once

check('a boot with a router under it answers 0', daemon.main(null), 0);

// The banner carries the release for the same reason the other two daemons'
// probes assert it: it is the one line `logread` has to identify which
// build is running.
check('the banner names the release', log.count(/published bm\.wanbind, release /), 1);

// T67: the banner carries bm-wanbind's own tag, not bm.lib.log's default -
// `prefix('bm-wanbind')` is the first statement of `main()`, ahead of even
// the compatibility refusal, so `logread -e bm-wanbind` finds this line.
says('and the banner line carries bm-wanbind\'s own tag',
	log.find(/published bm\.wanbind, release /), /^bm-wanbind: notice /);

check('bm.wanbind answers info over the bus', type(callWanbind('info', {})), 'object');

// `wansCtl.attachApi()` (`runtime/daemon.uc` step 4) is what sets
// `ctl/wans`'s own `state.bus` - a SEPARATE thing from the netifd dump the
// store above is already filled from, which rides `bm.api.netifd`'s own
// `attach()` (the same step's other three calls) and needs nothing from
// this file. `wansCtl.bus()` is the only door `attachApi()` opens, and
// `ctl/info.interfaces` (the `layout` method) is gated on it alone:
// `wansCtl.bus() ? lanCtl.read({}) : null` - so a daemon that skipped
// `attachApi()` answers the exact same "netifd did not answer" refusal a
// router with no bus at all would give, even though the store above is full
// and every fact came from a live subscription.
let layoutAnswer = callWanbind('layout', {});

check('and bm.wanbind answers layout with the router\'s own interfaces, not the no-bus refusal attachApi() alone prevents',
	type(layoutAnswer) == 'object' && layoutAnswer.ok === true && length(layoutAnswer.interfaces) > 0, true);

// AN INTERNAL PROCD RESTART LEAVES THE RULES FOR THE FIRST PASS TO
// RE-ADOPT. The section above already carried the priority and table a
// previous daemon gave it, and the kernel already carried the one rule that
// daemon wrote - so this boot's first pass, run synchronously inside
// `main()` before `apiLoop.run()` ever starts, is the "restart" itself: the
// same router, the same file, a fresh process.
let deskRules = rulesAt(19000);

check('the pass removed none of the rules a previous daemon left', length(deskRules), 1);
check('and left it on the same table', length(deskRules) ? deskRules[0].table : null, 10000);
check('the binding is still stamped with the priority a previous pass gave it',
	uci.get('bm_wanbind', 'desk', 'pref'), '19000');
check('and seated on the same WAN\'s table', uci.get('bm_wanbind', 'desk', 'table'), '10000');

// -------------------------------------------------------- netifd loses the object

fakeBus.dropObject('network.interface');

check('the WAN facts answer read:false the instant netifd is gone', wansCtl.readState().read, false);

// netifd re-registers, the way a restart does - `fakes/netifd.uc`'s own
// header is why only the aggregate needs dropping and republishing:
// `api/netifd.subscribe` registers on nothing else.
fakeNetifd.publish(served);
sharedLoop.advance(1000);

check('the rejoin tick re-subscribed once the object was back', wansCtl.readState().read, true);
check('and bm.wanbind never stopped answering - onRemove does not touch served',
	type(callWanbind('info', {})), 'object');
// `markServed()` is what makes `served` already true the moment this tick
// runs - an onRemove loss never touches it. Without that call the timer
// would find `!served` here and attempt a needless re-serve, logging one of
// these two lines about a name nothing had actually let go of.
check('no re-serve was attempted for a loss that never touched served',
	log.count(/bm\.wanbind (re-served|could not be re-served)/), 0);

// ---------------------------------------------------------- the P6 pass trigger
//
// The iface hotplug hook is gone; `ctl/wans.onFold` wired to
// `ctl/triggers.shouldPass` is its replacement, wired once at boot and
// still live on this running daemon.

let foldedBeforeNamed = passCtl.report().folded;

// The bound WAN, flipped up -> down - exactly the transition the hook fired
// on, and a name `ctl/triggers.rebuild` took straight off the binding's own
// `wan=` field.
fakeNetifd.seed({
	interface: 'wan0', proto: 'dhcp', device: 'eth1', l3_device: 'eth1',
	up: false, pending: false, uptime: 900, ip4table: '10000',
	'ipv4-address': []
});
fakeNetifd.notifyDown('wan0');

check('a notify for an interface a direct binding names arms the pass coalescer',
	passCtl.report().folded, foldedBeforeNamed + 1);

let foldedAfterNamed = passCtl.report().folded;

// An interface no section and no instance carrier names - ingested into the
// facts store same as any other [P6], and worth nothing to the pass timer.
fakeNetifd.seed({
	interface: 'guest9', proto: 'static', device: 'eth9', l3_device: 'eth9',
	up: true, pending: false, uptime: 10,
	'ipv4-address': [ { address: '203.0.113.90', mask: 24 } ]
});
fakeNetifd.notifyUpdate('guest9');

check('a notify for an interface nothing here names arms nothing',
	passCtl.report().folded, foldedAfterNamed);

// Put wan0 back the way the rest of this file expects it.
fakeNetifd.seed({
	interface: 'wan0', proto: 'dhcp', device: 'eth1', l3_device: 'eth1',
	up: true, pending: false, uptime: 900, ip4table: '10000',
	'ipv4-address': [ { address: '203.0.113.10', mask: 24 } ]
});
fakeNetifd.notifyUpdate('wan0');

// -------------------------------------------------------- ubusd loses the client
//
// The same wiring the other two daemons' probes exercise the same way:
// `apiUbus.onLost` re-serves and re-subscribes on its own, without a second
// `main()` call ever running.
//
// `bm.wanbind` IS DROPPED ALONGSIDE `lose()`, THE SAME MODELLING
// `agent_daemon.uc` AND `pppoe_daemon.uc` BOTH USE: `fakeBus.lose()`/
// `restore()` are module-level flags and touch nothing in the object
// registry (`fakes/ubus.uc`'s own header says so), but a real ubusd dropping
// this client takes every object it held with it. Left implied, the call
// below `restore()` would still answer, whether or not this daemon's own
// re-serve ever ran at all.
//
// AND THE LOSS HAS TO BE PROVOKED, THE SAME FACT `pppoe_daemon.uc`'s own
// header names: `lose()` only sets that flag, and `bm.api.ubus` notices -
// and drops its own cached connection - only when a CALL comes back
// CONNECTION_FAILED. Skip the call below and `apiUbus.connect()` inside the
// boot that follows reuses the connection this file cached at the very top
// rather than truly attempting one: the boot would walk straight past step 3
// and fail at `serve` instead, registering a second live rejoin handler on a
// call the header above already says must never reach that wiring.
fakeBus.dropObject('bm.wanbind');
fakeBus.lose();

check('a call on a bus that has gone answers nothing', callWanbind('info', {}), null);

check('a ubus that will not connect answers 1', daemon.main(null), 1);
check('and says which daemon could not be reached', log.count(/cannot reach ubus/) >= 1, true);

fakeBus.restore();

// THE HALF A WIRING TO `live.lost()` ALONE WOULD MISS, THE SAME GAP THE
// OTHER TWO DAEMONS' HEADERS NAME: `bm.wanbind` was registered on the
// client that just died, so it went with it - re-filling the facts store
// does not bring the published object back.
check('with the connection back, bm.wanbind is still off the bus until something re-serves it',
	callWanbind('info', {}), null);

// A PRECONDITION, NOT THE CLAIM - the audit timer is armed by the same
// loss too, so this is above zero either way; it says the clock moved
// before the assertion below reads the bus.
check('a rejoin tick is spent', sharedLoop.advance(1000) > 0, true);

let backAgain = callWanbind('info', {});

check('and the running daemon put bm.wanbind back on the bus by itself', type(backAgain), 'object');
check('and it says so on the log, once',
	log.count(/bm\.wanbind re-served after the connection to ubusd came back/), 1);
// `onLost` clears `subscribed` as well as `served` - if it did not, this
// tick would skip re-subscribing (thinking it still held one from before
// the loss) and the facts store would stay stuck at read:false for ever,
// answering no bus call's worth of a lie underneath a daemon that looks
// recovered.
check('and the WAN facts are read whole again too', wansCtl.readState().read, true);

// THE JOINT-CONDITION CASE, the same shape `bm.agent.runtime.rejoin`'s own
// header closes: a rival takes bm.wanbind's name back the instant the bus
// is reachable again, while netifd answers straight away - a daemon that
// cancelled the timer on the subscribed half alone would be filling its
// store, running its audit, and answering no bus call at all, for ever.
fakeBus.dropObject('bm.wanbind');
fakeBus.lose();

let duringLoss = apiUbus.call('bm.wanbind', 'info', {});

check('a call while the bus is lost is refused', type(duringLoss) == 'object' && duringLoss.ok === false, true);

fakeBus.restore();

check('a rival re-holds bm.wanbind the instant the bus comes back',
	fakeBus.addObject('bm.wanbind', {}), true);

sharedLoop.advance(1000);

check('netifd resubscribed even though bm.wanbind is still held elsewhere',
	wansCtl.subscribed(), true);
check('but a call still fails - nothing is being served yet', callWanbind('info', {}) != null, false);

// The rival lets go; the next tick finds netifd already subscribed and only
// has bm.wanbind left to win back.
fakeBus.dropObject('bm.wanbind');
sharedLoop.advance(1000);

check('served again once the rival let go', callWanbind('info', {}) != null, true);

// --------------------------------------------------------- the compatibility gate

apiState.write('meta', { schema: 99999, release: '9.9.9' });

let refused = daemon.main(null);

check('data written by a newer build refuses the boot', refused, 0);
check('and it is 0, not 1 - procd respawns for ever and this is not a crash', refused !== 1, true);
check('the refusal says which schema this router is at',
	log.count(/data is at schema [0-9]+ and this build only understands/) >= 1, true);

apiState.remove('meta');

// ------------------------------------------- a boot whose subscribe fails, last
//
// `bm.wanbind` is free again, and netifd's own object is gone before
// `main()` runs - a router where this daemon starts before netifd has
// published `network.interface` at all. Placed last for the reason the
// header explains: this is the second of the two boots that ever reaches
// the rejoin wiring, and nothing follows it to be confused by a second live
// handler.

fakeBus.dropObject('bm.wanbind');
fakeBus.dropObject('network.interface');

check('a boot succeeds even though netifd is not there to subscribe to', daemon.main(null), 0);
check('bm.wanbind is served from the start on this boot - only netifd was missing',
	callWanbind('info', {}) != null, true);
check('and the store was not subscribed yet', wansCtl.subscribed(), false);

fakeNetifd.publish(served);
sharedLoop.advance(1000);

check('netifd subscribed once the object came back - retrySubscribe\'s own timer',
	wansCtl.subscribed(), true);
check('and bm.wanbind is still answering', callWanbind('info', {}) != null, true);

report();
