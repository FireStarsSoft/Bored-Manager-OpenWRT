// The scale rig itself, before anything is measured with it.
//
// Every other assertion in this file's future - one cursor per operation, one
// netifd dump per pass, one firewall commit for five hundred bindings - is a
// number produced by the fixtures and counters in `fakes/scale.uc`,
// `fakes/uci.uc`, `fakes/uloop.uc` and `fakes/rtnl.uc`. A counter that does not
// count, or a fixture that quietly builds four hundred and ninety-nine of
// something, would make every one of those assertions agree with a daemon that
// was wrong.
//
// So this block measures the instruments. It is the only part of the scale work
// that asserts about the probe library rather than about the router.

import { seed } from 'fs';
import { cursor } from 'uci';

import * as rtnl from 'rtnl';
import * as scale from 'scale';
import * as uloop from 'uloop';
import * as uciLib from 'uci';

import * as cfg from 'bm.wanbind.ctl.config';
import * as direct from 'bm.wanbind.ctl.direct';
import * as prepare from 'bm.wanbind.ctl.prepare';
import * as apiRtnl from 'bm.api.rtnl';

import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as infoCtl from 'bm.wanbind.ctl.info';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as bindCtl from 'bm.wanbind.ctl.bind';
import * as bindCheckCtl from 'bm.wanbind.ctl.bind_check';
import * as monitorCtl from 'bm.wanbind.ctl.monitor';
import * as seatsCtl from 'bm.wanbind.ctl.seats';
import * as verifyCtl from 'bm.wanbind.ctl.verify';
import * as ubusView from 'bm.wanbind.view.ubus';

import { check, report, says } from 'probe';

let uci = cursor();

// ------------------------------------------------------ the router fixture

let router = scale.router(4, 500);

check('interfaces in the dump', length(router), 504);
check('the first is a LAN', router[0].interface, 'lan');
check('the fifth is the first session', router[4].interface, 'p001');
check('the last is the five hundredth', router[503].interface, 'p500');
check('sessions carry a routing table', router[503].ip4table, '10500');
check('and a device netifd would name', router[503].l3_device, 'pppoe-p500');
check('dialled over a VLAN of the carrier', router[503].device, 'eth1.600');
check('addresses do not repeat', scale.wanAddress(500), '100.70.1.244');

// A LAN has no routing table of its own, so netifd writes it no rules. Three
// per session and none per LAN is the arithmetic every rule-count assertion
// downstream rests on.
let netifd = scale.netifdRules(router);

check('rules netifd wrote', length(netifd), 1500);
check('the first is the session address', netifd[0].src, '100.70.0.1/32');
check('the second is traffic to it', netifd[1].dst, '100.70.0.1/32');
check('the third carries no selector at all', netifd[2].src ?? '', '');
check('and all three name one table', netifd[2].table, 10001);

// ------------------------------------------------------- the file fixtures

let ids = scale.manualSections(uci, 500, 19000, 500);

check('bindings written', length(ids), 500);
check('the first is numbered from the base', uci.get('bm_wanbind', 'bmdir000', 'pref'), '19000');
check('and follows an address', uci.get('bm_wanbind', 'bmdir000', 'ip'), '10.9.0.10');
check('every fourth follows a MAC', uci.get('bm_wanbind', 'bmdir003', 'mac'), '02:00:00:00:03:01');
check('which has no address', uci.get('bm_wanbind', 'bmdir003', 'ip'), null);
check('the last is the five hundredth number', uci.get('bm_wanbind', 'bmdir499', 'pref'), '19499');
check('sections are bindings', uci.get('bm_wanbind', 'bmdir499'), 'direct');
check('clients spread over the four LANs', uci.get('bm_wanbind', 'bmdir001', 'ip'), '10.9.1.10');

let leases = scale.leases(500);

check('lease rows', length(split(leases, '\n')), 501);
check('in the format dnsmasq writes', split(split(leases, '\n')[0], ' ')[2], '10.9.0.10');

// -------------------------------------------------------------- the clocks

uloop.resetTimers();

let fired = 0;
let one = uloop.timer(2000, () => { fired++; });

check('a timer waits', uloop.pending(), 1);
check('and says how long for', one.remaining(), 2000);
check('an hour before it is due, nothing', uloop.advance(1999), 0);
check('at its moment, once', uloop.advance(1), 1);
check('and it is no longer waiting', uloop.pending(), 0);
check('the callback ran', fired, 1);
check('a fired timer is not due again', uloop.advance(100000), 0);

// The reconcile timer re-arms itself from inside its own callback, so a clock
// that armed the next one against the end of the window rather than against the
// moment the timer was due would drift a whole interval per advance - and the
// probe that counts passes over an hour would count the wrong number and pass.
uloop.resetTimers();

let passes = 0;
let repeating = null;

repeating = uloop.timer(30000, () => {
	passes++;
	repeating.set(30000);
});

check('a re-arming timer over five minutes', uloop.advance(300000), 10);
check('ran ten times', passes, 10);
check('and is still waiting', uloop.pending(), 1);
check('the clock reached the end of the window', uloop.now(), 300000);

repeating.cancel();
check('a cancelled timer waits for nothing', repeating.remaining(), -1);
check('and never fires again', uloop.advance(300000), 0);

// ----------------------------------------------------------- the counters

uciLib.resetCounters();
check('no cursor has been opened since', uciLib.opened(), 0);

let fresh = cursor();
check('opening one is counted', uciLib.opened(), 1);

fresh.set('bm_scratch', 'a', 'thing');
fresh.commit('bm_scratch');
fresh.commit('bm_scratch');
check('commits are counted per package', uciLib.commits('bm_scratch'), 2);
check('and a package nobody wrote has none', uciLib.commits('bm_other'), 0);

fresh.foreach('bm_scratch', 'thing', (section) => { return true; });
check('walks are counted per type', uciLib.foreachCount('bm_scratch', 'thing'), 1);
check('a type nobody walked has none', uciLib.foreachCount('bm_scratch', 'other'), 0);

uciLib.resetCounters();
check('and the counters start again', uciLib.commits('bm_scratch'), 0);

// ------------------------------------------------------------ the kernel

rtnl.setRules([]);
rtnl.resetRuleDumps();

// Two escape rules, no source between them, different destinations. Keyed on
// source alone they are one rule: the second add finds the first, answers
// EEXIST, and a daemon that wrote four rules for four LANs holds one.
rtnl.request(rtnl.const.RTM_NEWRULE, rtnl.const.NLM_F_CREATE | rtnl.const.NLM_F_EXCL,
	{ family: 2, priority: 18000, dst: '10.9.0.0/24', table: 254, action: 1 });
rtnl.request(rtnl.const.RTM_NEWRULE, rtnl.const.NLM_F_CREATE | rtnl.const.NLM_F_EXCL,
	{ family: 2, priority: 18001, dst: '10.9.1.0/24', table: 254, action: 1 });

check('both destination rules are held', length(rtnl.kernelRules()), 2);
check('and the second was not refused', rtnl.error(), null);
check('the destination came back', rtnl.kernelRules()[1].dst, '10.9.1.0/24');

// A delete naming a destination has to miss a rule carrying a different one, or
// a flush sweeping a band by priority and a delete aimed at one escape rule
// would be the same call.
rtnl.request(rtnl.const.RTM_DELRULE, 0,
	{ family: 2, priority: 18000, dst: '10.9.9.0/24', table: 254, action: 1 });
check('a delete with the wrong destination removes nothing', length(rtnl.kernelRules()), 2);

rtnl.request(rtnl.const.RTM_DELRULE, 0,
	{ family: 2, priority: 18000, dst: '10.9.0.0/24', table: 254, action: 1 });
check('the right one removes exactly it', length(rtnl.kernelRules()), 1);
check('and leaves the other', rtnl.kernelRules()[0].dst, '10.9.1.0/24');

check('dumps are counted', rtnl.ruleDumps(), 0);
rtnl.request(rtnl.const.RTM_GETRULE, rtnl.const.NLM_F_DUMP, { family: 2 });
rtnl.request(rtnl.const.RTM_GETRULE, rtnl.const.NLM_F_DUMP, { family: 2 });
check('once each', rtnl.ruleDumps(), 2);

// ---------------------------------------------------------------- the bus

scale.resetBusCounts();

let bus = scale.busFor(router, {});

check('a dump answers every interface', length(bus.call('network.interface', 'dump', {}).interface), 504);
check('a status answers one', bus.call('network.interface.p017', 'status', {}).interface, 'p017');
check('an interface that is not there answers nothing', bus.call('network.interface.p999', 'status', {}), null);
check('dumps counted', scale.busCounts().dump, 1);
check('statuses counted', scale.busCounts().status, 2);
check('reloads counted', scale.busCounts().reload, 0);

let blind = scale.busFor(router, { dumpNull: true });
check('a netifd that will not answer says so', blind.call('network.interface', 'dump', {}), null);
check('and being asked still counts', scale.busCounts().dump, 2);

// ===========================================================================
// One read of the file per question asked of it.
//
// Every reader in `bm.wanbind.ctl.config` used to open its own cursor, and they
// call each other: the bindings need the band, the band needs the instances,
// and the instances are a second walk of the same file. At four instances that
// is invisible. At five hundred bindings it is the answer arriving late to a
// page that asks every five seconds.

// THE GUARD POLICY, PINNED. This file counts passes, netifd dumps and rule
// writes at five hundred sessions; the countdown around a write is another
// file's question, and under the 3.0.0 default (`auto`) every write here
// would take the arming road and add a bus round trip to each count.
uci.set('bm_agent', 'main', 'agent');
uci.set('bm_agent', 'main', 'guard', 'off');

uci.set('bm_wanbind', 'main', 'wanbind');
uci.set('bm_wanbind', 'main', 'interval', '30');
uci.set('bm_wanbind', 'main', 'direct_pref_base', '19000');

for (let i = 0; i < 4; i++) {
	let lan = scale.lanOf(i);
	let id = 'bmi' + lan.name;

	uci.set('network', lan.name, 'interface');
	uci.set('network', lan.name, 'proto', 'static');
	uci.set('network', lan.name, 'device', lan.device);
	uci.set('network', lan.name, 'ipaddr', lan.address);

	uci.set('dhcp', lan.name, 'dhcp');
	uci.set('dhcp', lan.name, 'interface', lan.name);
	uci.set('dhcp', lan.name, 'limit', '200');

	uci.set('bm_wanbind', id, 'instance');
	uci.set('bm_wanbind', id, 'lan', lan.name);
	uci.set('bm_wanbind', id, 'carrier', 'eth1');
	uci.set('bm_wanbind', id, 'rule_pref_base', sprintf('%d', 20000 + i * 2000));
	uci.set('bm_wanbind', id, 'catch_all_pref', sprintf('%d', 21000 + i * 2000));
	uci.set('bm_wanbind', id, 'catch_all_table', sprintf('%d', 253 - i));
}

// The sessions as the pool daemon leaves them in /etc/config/network: a section
// each, carrying its own routing table. The preparation half reads that file
// rather than netifd, because what netifd is using now and what it will use
// after the next reload are different questions.
scale.networkSections(uci, 500);

// Two LAN zones and one WAN zone, so the bindings span two pairs. A forwarding
// is a pair of zones, so five hundred bindings across two of them is two
// sections - which is the whole of what this release changed about them.
uci.set('firewall', 'zone_lan', 'zone');
uci.set('firewall', 'zone_lan', 'name', 'lan');
uci.set('firewall', 'zone_lan', 'network', [ 'lan', 'LAN_WIRED' ]);

uci.set('firewall', 'zone_guest', 'zone');
uci.set('firewall', 'zone_guest', 'name', 'guest');
uci.set('firewall', 'zone_guest', 'network', [ 'guest', 'iot' ]);

let wanNetworks = [];
for (let i = 1; i <= 500; i++)
	push(wanNetworks, scale.wanName(i));

uci.set('firewall', 'zone_wan', 'zone');
uci.set('firewall', 'zone_wan', 'name', 'wan');
uci.set('firewall', 'zone_wan', 'network', wanNetworks);
uci.set('firewall', 'zone_wan', 'masq', '1');

rtnl.setRules(scale.kernelRules());
rtnl.setRoutes([ { family: 2, type: 1, oif: 'pppoe-p001', gateway: '100.70.0.1', table: 254 } ]);

wansCtl.attach(scale.busFor(router, {}));
let ran = [];
prepare.attachSystem((command, timeout) => { push(ran, command); return 0; });
reloadCtl.load();

// What the readers cost when nothing is shared between them, which is what
// every verb used to do: three questions about one file, three walks of it.
uciLib.resetCounters();
cfg.main();
cfg.directBand();
cfg.directConfigured();
check('three unshared readers open three cursors', uciLib.opened(), 3);

// And what one snapshot costs, which is the same three answers.
uciLib.resetCounters();
let shared = cfg.snapshot();
cfg.main(shared);
cfg.directBand(shared);
cfg.directConfigured(shared);
check('one snapshot answers all three', uciLib.opened(), 1);
check('and it read the file', length(cfg.directConfigured(shared)), 500);

// `info` is the call every surface makes first. It used to cost five: the main
// section, the band, the instances, the seven create-time defaults out of a
// cursor of their own, and the bindings.
uciLib.resetCounters();
let facts = infoCtl.info();
check('info() reads the file once', uciLib.opened(), 1);
check('and still answers about every instance in it', length(facts.configured), 4);
check('with the settings block filled in', facts.settings.rule_pref_base, 20000);
check('and the band it was asked about', facts.settings.band.base, 19000);

// `bindings` cost seven, because the row builder asked the config four separate
// questions and two of them asked it two more.
uciLib.resetCounters();
let rows = bindCtl.bindings('', '');
check('bindings() reads the file once', uciLib.opened(), 1);
check('and answers about all five hundred', length(rows.bindings), 500);

// A CREATE CHECK READS SIX CURSORS, AND THE NUMBER IS NOT THE CLAIM.
//
// It read two before T60, and the comment here said why: once for
// /etc/config/bm_wanbind, once for /etc/config/network. The five that arrived
// with T60 are every one of them a file this check was always deciding from
// and used to read through one hand-rolled cursor with three `foreach`es in
// it - so the READS did not change, the doors did:
//
//   bm_wanbind   the snapshot every reader of this package shares.
//   network      `option gateway` and `option ip6assign`, the two statements
//                that say which side of the router an interface is on.
//   dhcp         which interfaces are handing out leases - and, since T60, the
//                `option leasefile` that says where the lease file IS, which
//                this package used to assume.
//   firewall     TWICE: once for fw4's own rendering of every zone
//                (`api/firewall.zones`, D318's door) and once for the `masq`
//                flag beside it, which `zoneRecord` does not carry. On a
//                router these are one C pass - `api/uci.snapshot` caches on
//                the file's mtime - and in this fixture they are two, because
//                `/etc/config/firewall` is deliberately not on the fake
//                filesystem (`probes/api/firewall.uc` writes that down), so
//                nothing can be cached and the probe counts the worst case.
//   the ceiling  `bm_agent.main.dump_max`, which `api/netifd` reads per dump
//                so that one caller's ceiling cannot become another's default
//                (D86, O56), and the lease file's own path, which
//                `api/dnsmasq.leaseFile` reads once and then caches behind a
//                uci-change invalidation. Between them they are the sixth.
//
// THE FIRST CALL IN A PROCESS READS ONE MORE THAN EVERY CALL AFTER IT, because
// of that cache - so the count is taken on a SETTLED reader rather than on the
// first question anybody asks. A first-call number would be a number that
// changes the moment any other verb runs before it, which is a probe asserting
// the order its own file is written in.
//
// WHAT IS WORTH ASSERTING IS THAT NONE OF THEM SCALES. This router carries
// five hundred bindings and four instances; a check that read the file per
// binding, or per zone, or per instance would be a check that gets slower as
// the router gets bigger, and that is the fault this block was written for. So
// the count is named per package - a read that moved would say WHICH file - and
// a second check asking a different question opens exactly the same seven.
// The first call, which warms the lease-path cache and is deliberately not
// asserted on - see the paragraph above.
bindCheckCtl.bindCheck({ id: 'warm', ip: '10.9.0.199', wan: 'p001' });

uciLib.resetCounters();
let verdict = bindCheckCtl.bindCheck({ id: 'newone', ip: '10.9.0.200', wan: 'p001' });
// The seventh cursor preflights the configured interface count before dump.
check('a create check reads seven cursors including dump preflight', uciLib.opened(), 7);
check('one of them is bm_wanbind', uciLib.packageReadsOf('bm_wanbind'), 1);
check('one is /etc/config/network', uciLib.packageReadsOf('network'), 1);
check('one is /etc/config/dhcp', uciLib.packageReadsOf('dhcp'), 1);
check('two are /etc/config/firewall - fw4\'s verdict and the masq flag beside it',
	uciLib.packageReadsOf('firewall'), 2);

// The teeth: the same seven whatever the question is. A reader that asked the
// file per binding, per zone or per instance would answer a different number
// here, on a router with five hundred bindings and four instances.
uciLib.resetCounters();
bindCheckCtl.bindCheck({ id: 'newtwo', ip: '10.9.0.201', wan: 'p002' });
check('a different check opens the same seven', uciLib.opened(), 7);
check('and still reads bm_wanbind once', uciLib.packageReadsOf('bm_wanbind'), 1);
check('and /etc/config/firewall twice, not once per zone',
	uciLib.packageReadsOf('firewall'), 2);

// A CHECK ABOUT A MAC READS ONE MORE, and the extra one is /etc/config/dhcp.
// A binding that follows a device has to be placed by the address its LEASE
// holds, so the check reads the lease file - and since T60 it asks
// `bm.api.dnsmasq` where that file is rather than assuming /tmp/dhcp.leases,
// which is the case `reconcile.uc`'s own comment called "permanent wherever
// `option leasefile` has been moved". The path is cached behind a uci-change
// invalidation on a router; this fixture has no bus to arm that on, so the
// probe counts it every time - the worst case, which is the one worth pinning.
uciLib.resetCounters();
bindCheckCtl.bindCheck({ id: 'newmac', mac: 'aa:bb:cc:dd:ee:07', wan: 'p002' });
check('a check about a MAC opens one more, for the lease file-s own path',
	uciLib.opened(), 8);
check('which is /etc/config/dhcp read twice, not bm_wanbind read twice',
	uciLib.packageReadsOf('dhcp'), 2);
check('and bm_wanbind still once', uciLib.packageReadsOf('bm_wanbind'), 1);

// ===========================================================================
// One reading of netifd per pass, and a pass that says so when there is none.
//
// Every instance and the binding half all need the interface list. Asking once
// per half was five dumps on a router with four instances - five replies that
// grow with every session dialled, and five different routers as far as
// anything comparing them is concerned.

scale.resetBusCounts();
uciLib.resetCounters();

let firstPass = passCtl.pass();

check('one dump for the whole pass', scale.busCounts().dump, 1);

// Counted as reads of this package's own file rather than as cursors, because a
// pass legitimately opens others: /etc/config/network, /etc/config/firewall and
// /etc/config/dhcp are read by the layout, and none of them is what the
// snapshot holds. What the snapshot holds is this, and it is read once.
//
// ONE `get_all`, WHERE THIS USED TO COUNT TWO `foreach`es, and the claim is the
// same claim. Until T53 the readers walked the file themselves - once for
// `instance`, once for `direct` - and this asserted one walk of each. They read
// `bm.api.uci.snapshot` now (T53), which is a single whole-package `get_all`
// that both readers then walk in memory, so `foreachCount` answers 0 for both
// types: keeping the old two lines would have left this probe asserting nothing
// while still printing ok, which is the failure `packages/docs/` calls a case
// with no teeth. `packageReadsOf` is the same question asked of the mechanism
// that now answers it, and it is still scoped to this one file.
check('the pass reads bm_wanbind once', uciLib.packageReadsOf('bm_wanbind'), 1);
check('and walks it for nothing else - the snapshot is what both readers read',
	uciLib.foreachCount('bm_wanbind', 'instance') + uciLib.foreachCount('bm_wanbind', 'direct'), 0);
check('every instance ran', length(firstPass), 4);
check('netifd is answering', infoCtl.info().netifd.ok, true);

// A netifd that will not answer is the one failure this daemon cannot work
// around: every decision it makes is about interfaces, and reading "no answer"
// as "this router has no interfaces" would take every rule off. So the pass
// stops - and a pass that stopped quietly would leave every row reading exactly
// as it did before with nothing anywhere saying why.
wansCtl.attach(scale.busFor(router, { dumpNull: true }));
scale.resetBusCounts();

passCtl.pass();
passCtl.pass();

let noAnswer = infoCtl.info();

check('the failures are counted', noAnswer.netifd.failures, 2);
check('and it is not pretending otherwise', noAnswer.netifd.ok, false);
check('it tried once per pass', scale.busCounts().dump, 2);
says('the daemon says what stopped', noAnswer.netifd.reason, /netifd did not answer/);
says('and every instance says it too', noAnswer.instances[0].reason, /netifd did not answer/);
check('nothing was reconciled', length(passCtl.pass()), 0);

// And when it comes back, it says that as well rather than leaving a router
// reading "not answering" for ever because nobody restarted anything.
wansCtl.attach(scale.busFor(router, {}));
passCtl.pass();

let back = infoCtl.info();

check('netifd is answering again', back.netifd.ok, true);
check('and the count starts over', back.netifd.failures, 0);
check('the pass runs every instance again', length(passCtl.pass()), 4);

// ===========================================================================
// The DHCP hook does not read the configuration.
//
// It runs on every lease add, renew and release on the router. Reading
// /etc/config/bm_wanbind here was four opens per DHCP packet - parsing in
// proportion to the traffic rather than to the number of bindings - to answer a
// question that only changes when somebody edits a binding.

// The three hundred and thirty-second binding follows a MAC, and the pass above
// has just indexed it.
let followed = scale.clientMac(331);

uciLib.resetCounters();
let noted = direct.lease({ action: 'add', mac: followed, ip: '10.9.3.99' }, { now: 1000 });

check('a lease for a followed MAC reads no configuration', uciLib.opened(), 0);
check('and exactly the one binding that follows it was acted on', length(noted.handled ?? []), 1);

uciLib.resetCounters();
let ignored = direct.lease({ action: 'add', mac: '02:00:ff:ff:ff:ff', ip: '10.9.0.240' }, { now: 1000 });

check('a lease for a MAC nobody follows reads none either', uciLib.opened(), 0);
check('and nothing was done about it', length(ignored.handled ?? []), 0);

// A section that has just been unbound is out of the index before the pass that
// would have rebuilt it, so a lease arriving in between finds nothing to move.
direct.forget('bmdir331');

uciLib.resetCounters();
let gone = direct.lease({ action: 'add', mac: followed, ip: '10.9.3.98' }, { now: 1000 });

check('a forgotten binding is not followed', length(gone.handled ?? []), 0);
check('and it still cost no read', uciLib.opened(), 0);

// ===========================================================================
// Five hundred requests for a pass are one pass.
//
// The interface hotplug hook asks for a reconcile every time a session comes
// up, so a pool of five hundred dialling after a reboot asks five hundred
// times. Answered one at a time that is five hundred rule dumps and five
// hundred sweeps of the same band to reach the state one pass reaches.

uloop.resetTimers();
scale.resetBusCounts();

let deferred = null;

for (let i = 0; i < 500; i++)
	deferred = passCtl.reconcileNow({});

check('none of them ran a pass', scale.busCounts().dump, 0);
check('one is due instead', uloop.pending(), 1);
check('and the caller was told so', deferred.pending, true);
check('rather than being told it was done', length(deferred.passes), 0);
check('five hundred requests are waiting on it', infoCtl.stats().pass.waiting, 500);
check('four hundred and ninety-nine of them found one already asked for', infoCtl.stats().pass.coalesced, 499);
says('and the reason they gave is kept', sprintf('%J', infoCtl.stats().pass.owed), /reconcile/);

// A write that arrives while a pass is due joins it. Running one here and
// another two seconds later is two sweeps of every binding on the router for
// one edit.
// The WAN already carries its own routing table, so this write asks netifd for
// nothing: what a bind costs when it has to find one is the next block's
// question.
let beforeBind = scale.busCounts().dump;
let joined = ubusView.call('bind', { id: 'bmdirnew', ip: '10.9.0.201', wan: 'p002', lan: 'lan' });

check('the write went in', joined.ok, true);
check('and says its rule is coming rather than claiming it is there', joined.pending, true);

// One dump, and it is the check that refuses a binding onto one of the router's
// own LANs - not a pass. A pass costs that dump *and* a sweep of every binding
// on the router, which is what joining the one already due avoids.
check('no pass ran for it', scale.busCounts().dump - beforeBind, 1);
check('the one already due is still the one due', uloop.pending(), 1);

// The trailing edge is fixed. A window that was pushed back by each new request
// would leave the bindings unreconciled for exactly as long as the router was
// busiest.
check('nothing runs before it is due', uloop.advance(1999), 0);
check('and then exactly one pass does', uloop.advance(1), 1);
check('which read netifd once', scale.busCounts().dump - beforeBind, 2);
check('the pass says what asked for it', infoCtl.stats().pass.kind, 'coalesced');
check('and how many it answered', infoCtl.stats().pass.folded, 501);
check('nothing is owed afterwards', infoCtl.stats().pass.pending, false);
check('nor waiting', uloop.pending(), 0);

// `wait` is what a person pressing a button sends, and it still runs the pass
// and answers with what it did.
scale.resetBusCounts();
let asked = passCtl.reconcileNow({ wait: true });

check('an insisting caller gets a pass', length(asked.passes), 4);
check('not a promise of one', asked.pending ?? false, false);
check('which cost one dump', scale.busCounts().dump, 1);

// ===========================================================================
// One firewall commit for five hundred bindings.
//
// A forwarding is a pair of zones: "traffic from here may go to there". Five
// hundred bindings whose LANs are in two zones and whose WANs are all in one
// need two of them. Written per binding they were five hundred identical
// sections, five hundred commits of /etc/config/firewall - five hundred writes
// to flash on a router - and a ruleset carrying five hundred copies of one rule.

let paths = prepare.forwardings();

check('five hundred bindings across two pairs of zones', length(paths.rows), 2);
check('one for the wired LANs', exists(paths.pairs, 'lan|wan'), true);
check('and one for the guest LANs', exists(paths.pairs, 'guest|wan'), true);

// What it costs from cold: the sections are removed and a pass puts them back.
uci.delete('firewall', paths.pairs['lan|wan'].section);
uci.delete('firewall', paths.pairs['guest|wan'].section);

direct.reset();
uciLib.resetCounters();
ran = [];

passCtl.pass();

check('the pass wrote them again', length(prepare.forwardings().rows), 2);
check('committing the firewall once', uciLib.commits('firewall'), 1);
check('and reloading it once', length(ran), 1);
says('with fw4', ran[0] ?? '', /firewall reload/);

// The write budget. A router coming up cold with five hundred bindings on WANs
// that have no routing table has five hundred `option ip4table` lines to write;
// doing them all in one callback is one commit either way and one failure away
// from five hundred unprepared bindings. Sixty-four a pass settles a cold start
// in a handful of passes and leaves nothing a later pass cannot pick up.
let spare = { byName: {} };
let waiting = [];

spare.byName['lana'] = { role: 'lan', zone: 'lan', cidr: '10.9.0.0/24', device: 'br-lan', lanEvidence: [] };

for (let i = 0; i < 100; i++) {
	let wan = sprintf('spare%03d', i);

	uci.set('network', wan, 'interface');
	uci.set('network', wan, 'proto', 'dhcp');

	spare.byName[wan] = { role: 'wan', zone: 'wan', cidr: '', device: wan, lanEvidence: [] };

	push(waiting, {
		id: sprintf('bmspare_%03d', i),
		usable: true,
		enabled: true,
		wan: wan,
		lan: 'lana',
		table: 0,
		label: sprintf('10.8.0.%d', i)
	});
}

uciLib.resetCounters();
let batch = prepare.prepareMany(waiting, spare, { taken: {} });

check('the batch stops at its budget', batch.writes, 64);
check('and says how many are left for the next pass', batch.deferred, 36);
check('one commit for all of them', uciLib.commits('network'), 1);
// Four, and none of them per binding: one read of /etc/config/bm_pppoe to learn
// which of these WANs are a pool's, the config cursor the batch writes through,
// and TWO of /etc/config/firewall - the zone records and the forwardings, which
// together are fw4's verdict on whether a pair is already covered. A commit is
// not one of them - the counter counts cursors opened, and the assertion above
// counts the commits. A hundred bindings must not be a hundred of any of them:
// reading the pools per WAN instead of per batch makes this 66, which is how
// that regression was caught the day it was written.
//
// IT WAS THREE UNTIL T59, and the fourth is what fw4's verdict costs. The
// reader this file used to drive looked at two options on the section and never
// at the zones, so it called a forwarding rendered that fw4 drops for naming a
// zone that is not on the router - and read as cover, that is a binding writing
// no forwarding of its own while nothing forwards its traffic. The zone records
// are what the real verdict is made of; `api/uci`'s snapshot cache would serve
// the second read on a router, and `/etc/config/firewall` is deliberately not
// on the fake filesystem here (`probes/api/firewall.uc` writes that down), so
// what this counts is the uncached worst case.
//
// The claim that has teeth is the one below it: the same four, whatever the
// batch size.
check('and a fixed number of cursors, whatever the batch size', uciLib.opened(), 4);
// A deferral is not a failure. `run()` arms its five-minute retry throttle from
// `made.failed` alone, so what this reports here decides whether the rest of a
// cold start waits one pass or five minutes - and stamped before the call, as it
// was, every binding past the budget waited the five while this file's own
// sentence and `prepareMany`'s both said otherwise.
check('a deferral leaves nothing in the failed list', length(batch.failed), 0);

check('netifd is owed a reload', batch.network, true);
check('the pair was already there, so the firewall is not', batch.firewall, false);
check('sixty-four WANs were given a table', uci.get('network', 'spare063', 'ip4table') != null, true);
check('and the sixty-fifth was not', uci.get('network', 'spare064', 'ip4table'), null);

// The rest on the next pass, and no number handed out twice.
let taken = {};
for (let i = 0; i < 100; i++) {
	let already = uci.get('network', sprintf('spare%03d', i), 'ip4table');
	if (already != null)
		taken[already] = true;
}

uciLib.resetCounters();
let second = prepare.prepareMany(waiting, spare, { taken: taken });

check('the second pass finishes them', second.writes, 36);
// The same four, for a batch that writes thirty-six tables instead of
// sixty-four and claims no pair at all. That is the claim the number above is
// worth having: not "four", but "four whatever the work is". A read moved
// inside the per-binding loop reds here first and hardest.
check('the same four, whatever the batch does', uciLib.opened(), 4);
check('with nothing left over', second.deferred, 0);
// `taken` is handed to both batches and each one adds the numbers it gave out,
// so a hundred entries is a hundred WANs with a hundred different tables. Two
// prepared in one batch without a shared set would have been handed the same
// free number, which is the one state that sends one binding's traffic out of
// another's port.
check('and every table is a different number', length(keys(taken)), 100);

// ===========================================================================
// Two hundred bindings in one call.
//
// The module hands over the bindings it used to write itself. Five hundred
// separate `bind` calls would be five hundred commits to flash and five hundred
// full passes over the same band, on a router that is answering everything else
// in between.

uloop.resetTimers();
uciLib.resetCounters();
scale.resetBusCounts();

let batchSpecs = [];

// On the two LANs the fixture's own five hundred do not reach: those sit from
// .10 to .134 on each, and a batch that collided with them would be measuring
// the collision check rather than the batch.
for (let i = 0; i < 200; i++) {
	let lan = (i < 100) ? 'guest' : 'iot';
	let subnet = (i < 100) ? '10.9.2' : '10.9.3';

	push(batchSpecs, {
		id: sprintf('bmhand%03d', i),
		ip: sprintf('%s.%d', subnet, 150 + (i % 100)),
		wan: scale.wanName((i % 500) + 1),
		lan: lan,
		when_down: 'hold'
	});
}

let handed = ubusView.call('bind_many', { bindings: batchSpecs });

check('every one of them was written', handed.written, 200);
check('none refused', handed.refused, 0);
check('in one commit', uciLib.commits('bm_wanbind'), 1);
check('with one look at netifd', scale.busCounts().dump, 1);
check('and a pass owed rather than run', handed.pending, true);
check('one pass, not two hundred', uloop.pending(), 1);
check('a result per entry', length(handed.results), 200);
check('each carrying the number it was given', handed.results[0].pref > 0, true);

// Every priority handed out is a different one. Allocated from the file alone,
// every entry in the batch would have been given the lowest free number - two
// hundred rules at one priority, which is not an order the kernel breaks in any
// way worth relying on.
let seenPrefs = {};
for (let row in handed.results) {
	if (row.ok)
		seenPrefs[sprintf('%d', row.pref)] = true;
}

check('and no two the same', length(keys(seenPrefs)), 200);

// The batch checks itself as well as the file: two entries naming one section,
// or following one address, are caught here rather than by the read-back saying
// only that one of them is broken.
let clashes = ubusView.call('bind_many', { bindings: [
	{ id: 'bmclasha', ip: '10.9.1.200', wan: 'p003', lan: 'LAN_WIRED' },
	{ id: 'bmclasha', ip: '10.9.1.201', wan: 'p003', lan: 'LAN_WIRED' },
	{ id: 'bmclashb', ip: '10.9.1.200', wan: 'p004', lan: 'LAN_WIRED' }
] });

check('the good one is written', clashes.written, 1);
check('and the other two refused', clashes.refused, 2);
says('one for its name', clashes.results[1].reason, /both called bmclasha/);
says('the other for its address', clashes.results[2].reason, /already follows 10\.9\.1\.200/);

// One device in two spellings, which was two keys here and one to the reader.
// Keyed on raw text, both entries were written, both committed to flash, the
// read-back then refused one of them and `restore` committed a second time to
// take it away - two writes to flash for a collision the batch had in front of
// it. Asserted on the batch guard's own sentence rather than on `ok`, because
// the read-back refuses it too and the two are told apart by nothing else.
let spelled = ubusView.call('bind_many', { bindings: [
	{ id: 'bmspella', mac: 'aa:bb:cc:dd:ee:80', wan: 'p003', lan: 'LAN_WIRED' },
	{ id: 'bmspellb', mac: 'AA-BB-CC-DD-EE-80', wan: 'p004', lan: 'LAN_WIRED' }
] });

check('one device written two ways is one entry written', spelled.written, 1);
says('and the batch says which mechanism caught the other',
	spelled.results[1].reason, /another entry in this batch/);

ubusView.call('unbind_many', { ids: [ 'bmspella', 'bmspellb' ] });

// A batch entry that takes a priority a section already in the file holds.
//
// `readDirect` awards it to the section it reaches FIRST and refuses the one
// after it - so the entry has to sit earlier in the file than its victim, or the
// entry is the one refused and the ordinary read-back catches it without any of
// this running at all. Written the other way round, the probe for this passed on
// a code path that has nothing to do with it.
check('two bindings stand on free priorities',
	ubusView.call('bind', { id: 'bmearly', ip: '10.9.1.210', wan: 'p003', lan: 'LAN_WIRED', pref: 19900 }).ok, true);
check('the second after the first in the file',
	ubusView.call('bind', { id: 'bmlate', ip: '10.9.1.211', wan: 'p004', lan: 'LAN_WIRED', pref: 19901 }).ok, true);

let broke = ubusView.call('bind_many', { bindings: [
	{ id: 'bmearly', ip: '10.9.1.210', wan: 'p003', lan: 'LAN_WIRED', pref: 19901 }
] });

check('an entry that would take a standing binding off the router is refused',
	broke.results[0].ok, false);
says('naming the binding it would have taken', broke.results[0].reason, /binding bmlate/);
check('nothing is counted as written', broke.written, 0);
check('the entry is put back on its own number',
	uci.get('bm_wanbind', 'bmearly', 'pref'), '19900');
// The reader's verdict, not the raw option: nothing in `bind_many` ever writes
// `bmlate`, so an assertion on its `pref` holds however broken the call left it.
check('and the binding it would have taken still reads',
	cfg.directBinding('bmlate').usable, true);

ubusView.call('unbind_many', { ids: [ 'bmearly', 'bmlate' ] });

// And the entry the batch blames is the one the READER blames, which is not
// always the first one that matches.
//
// `readDirect` refuses a section for the first collision it finds, and it tests
// the priority before the address. So with the address-taker earlier in the file
// than the priority-taker, a blame worked out by scanning for anything that
// matches names the address-taker - while the victim's own refusal names the
// other one. The batch then put back an entry that had taken nothing and
// reported the entry that had taken the priority as written.
check('three bindings, in file order',
	ubusView.call('bind', { id: 'bmtooktarget', ip: '10.9.1.220', wan: 'p003', lan: 'LAN_WIRED', pref: 19910 }).ok, true);
check('the priority taker second',
	ubusView.call('bind', { id: 'bmtookpref', ip: '10.9.1.221', wan: 'p003', lan: 'LAN_WIRED', pref: 19911 }).ok, true);
check('and the one they will contest last',
	ubusView.call('bind', { id: 'bmboth', ip: '10.9.1.222', wan: 'p004', lan: 'LAN_WIRED', pref: 19912 }).ok, true);

let twoWays = ubusView.call('bind_many', { bindings: [
	// Takes `bmboth`'s address, and sits earlier in the file than the entry that
	// takes its priority - so the reader's first refusal does not name this one.
	{ id: 'bmtooktarget', ip: '10.9.1.222', wan: 'p003', lan: 'LAN_WIRED', pref: 19910 },
	// Takes `bmboth`'s priority, which is what the reader refuses it for first.
	{ id: 'bmtookpref', ip: '10.9.1.221', wan: 'p003', lan: 'LAN_WIRED', pref: 19912 }
] });

check('the entry the reader blames first is put back', twoWays.results[1].ok, false);
says('and its reason names the binding it took', twoWays.results[1].reason, /binding bmboth/);

// And the other one with it, on the second round. `readDirect` records only the
// first collision it finds and tests the priority before the address, so putting
// back the priority-taker leaves the victim refused for its address - by an entry
// this call had already answered `ok` for. Asked once, the batch reported that
// entry as written while the binding it had taken off the router went
// unmentioned and lost its rule at the next pass.
check('and so is the one the next round blames', twoWays.results[0].ok, false);
says('naming the same binding', twoWays.results[0].reason, /binding bmboth/);
check('nothing is counted as written', twoWays.written, 0);

// Which is the whole point: the binding neither entry was allowed to take is
// still on the router, and still readable.
check('the standing binding keeps its address',
	uci.get('bm_wanbind', 'bmboth', 'ip'), '10.9.1.222');
check('and its priority', uci.get('bm_wanbind', 'bmboth', 'pref'), '19912');

ubusView.call('unbind_many', { ids: [ 'bmtooktarget', 'bmtookpref', 'bmboth' ] });

// And a batch whose own restores break an entry it had already accepted.
//
// Every decision comes from the one snapshot taken after the commit, and putting
// a section back changes the file again - so an entry judged clean against that
// snapshot can be refused by the router a moment later, by a number a restore
// handed back. Reported from the snapshot alone, the reply described a file that
// no longer existed: one binding was counted as written while the router was
// refusing it, and the module then forgot the record for it.
ubusView.call('bind', { id: 'bmstand', ip: '10.9.1.220', wan: 'p003', lan: 'LAN_WIRED', pref: 19910 });
ubusView.call('bind', { id: 'bmmover', ip: '10.9.1.221', wan: 'p003', lan: 'LAN_WIRED', pref: 19911 });
ubusView.call('bind', { id: 'bmnext', ip: '10.9.1.222', wan: 'p004', lan: 'LAN_WIRED', pref: 19912 });

let cascade = ubusView.call('bind_many', { bindings: [
	// Refused: `bmstand` is earlier in the file and already holds 19910.
	{ id: 'bmmover', ip: '10.9.1.221', wan: 'p003', lan: 'LAN_WIRED', pref: 19910 },
	// Clean against the snapshot - 19911 was just vacated - and broken by the
	// restore that puts `bmmover` back onto it.
	{ id: 'bmnext', ip: '10.9.1.222', wan: 'p004', lan: 'LAN_WIRED', pref: 19911 }
] });

check('the entry the reader refused is reported refused', cascade.results[0].ok, false);
check('and so is the one the restores broke', cascade.results[1].ok, false);
// T56: refused BEFORE the write rather than repaired after it. Both entries ask
// one plan now (`bm.wanbind.model.bind_plan`), and that plan runs the priority
// collision check `bind_check` had always run and `bind` had not - so neither
// section reaches the file, there are no restores to cascade, and the sentence
// names the binding that holds the number instead of describing a repair. The
// cascade in `bindMany` stays: it is what answers a displacement this plan
// cannot predict, because each entry is planned against the file as it was read
// rather than against the writes its siblings have made.
says('which says what happened to it',
	cascade.results[1].reason, /pref 19911 is already binding bmmover/);
check('so nothing is counted as written that the router will not read', cascade.written, 0);

// And the file says the same. `collateral` names bystanders only - it skips every
// id in the batch - so an entry the batch's own restores broke was the one
// refusal path here that reported a refusal and left the write on disk: the
// section wrote no rule at the next pass, and would have started writing one at a
// priority the caller was told did not stand the moment `bmmover` was removed.
check('and the entry the restores broke is back on its own priority',
	uci.get('bm_wanbind', 'bmnext', 'pref'), '19912');

ubusView.call('unbind_many', { ids: [ 'bmstand', 'bmmover', 'bmnext' ] });

// And a chain one link longer than that: an entry broken by the restore of an
// entry that was itself broken by a restore.
//
// `putBack` edits in place - a restored section keeps its position in the file -
// and `readDirect` settles a contested priority by file order, so a section put
// back is earlier than every section the batch appended and can refuse one of
// them. Judged once at the end, the LAST wave of restores went unjudged: the
// third entry was refused on disk and still answered `ok: true`. That is not a
// wrong count. `handover-bindings.ts` takes `row.ok` as the router's own
// read-back, counts the write and hands the record to `forgetMany` - so the
// module forgot a binding that was writing no rule on a router nobody was
// looking at.
ubusView.call('bind', { id: 'bmchainz', ip: '10.9.1.230', wan: 'p003', lan: 'LAN_WIRED', pref: 19920 });
ubusView.call('bind', { id: 'bmchainu', ip: '10.9.1.231', wan: 'p003', lan: 'LAN_WIRED', pref: 19921 });
ubusView.call('bind', { id: 'bmchains', ip: '10.9.1.232', wan: 'p004', lan: 'LAN_WIRED', pref: 19922 });

let chain = ubusView.call('bind_many', { bindings: [
	// Refused at the read-back: `bmchainz` is earlier in the file and holds 19920.
	{ id: 'bmchainu', ip: '10.9.1.231', wan: 'p003', lan: 'LAN_WIRED', pref: 19920 },
	// Clean against the snapshot - 19921 was just vacated - and broken by the
	// restore that puts `bmchainu` back onto it.
	{ id: 'bmchains', ip: '10.9.1.232', wan: 'p004', lan: 'LAN_WIRED', pref: 19921 },
	// Clean too - 19922 was just vacated - and broken by the restore that puts
	// `bmchains` back onto it, which is the wave nothing used to judge.
	{ id: 'bmchaine', ip: '10.9.1.233', wan: 'p004', lan: 'LAN_WIRED', pref: 19922 }
] });

check('the entry the reader refused is reported refused', chain.results[0].ok, false);
check('and the one the first wave of restores broke', chain.results[1].ok, false);
check('and the one the LAST wave broke', chain.results[2].ok, false);
says('which says what happened to it',
	chain.results[2].reason, /pref 19922 is already binding bmchains/);
check('nothing is counted as written', chain.written, 0);

// The file, not the reply. A create that is put back is a delete, so the section
// the third entry wrote is gone rather than sitting there at a priority the
// caller was told did not stand.
check('the section the last entry wrote is gone', uci.get('bm_wanbind', 'bmchaine'), null);
check('the entry before it is back on its own priority',
	uci.get('bm_wanbind', 'bmchains', 'pref'), '19922');
check('and so is the one before that',
	uci.get('bm_wanbind', 'bmchainu', 'pref'), '19921');
check('while the standing binding none of them could take keeps its number',
	uci.get('bm_wanbind', 'bmchainz', 'pref'), '19920');

ubusView.call('unbind_many', { ids: [ 'bmchainz', 'bmchainu', 'bmchains' ] });

// And the other direction, which is the one the chain above does NOT reach: the
// entry that refuses a restored section is a sibling of the same batch sitting
// EARLIER in the file.
//
// `putBack` restores in place, so the restored section keeps its old position -
// later in the file than any sibling that is itself an edit of an earlier
// section. `readDirect` awards the number to the earlier one. The victim is a
// batch id, so `collateral` was told to ignore it; it is in `undone`, so the
// specs walk skips it. Invisible to both, a binding that was working before the
// call was left refused on disk, lost its rule at the next pass, and the caller
// was handed one sentence naming the section that had displaced it in the FIRST
// round - which by then held nothing of its. Both single paths refuse this write.
ubusView.call('bind', { id: 'bmswapr', ip: '10.9.1.240', wan: 'p003', lan: 'LAN_WIRED', pref: 19930 });
ubusView.call('bind', { id: 'bmswapq', ip: '10.9.1.241', wan: 'p003', lan: 'LAN_WIRED', pref: 19931 });
ubusView.call('bind', { id: 'bmswapp', ip: '10.9.1.242', wan: 'p004', lan: 'LAN_WIRED', pref: 19932 });

check('the binding this batch will strand reads before the call',
	cfg.directBinding('bmswapp') != null, true);

let swap = ubusView.call('bind_many', { bindings: [
	// Clean: `bmswapp` vacates 19932 in the same commit. Earlier in the file
	// than `bmswapp`, which is the whole point.
	{ id: 'bmswapq', ip: '10.9.1.241', wan: 'p003', lan: 'LAN_WIRED', pref: 19932 },
	// Refused: `bmswapr` is earlier and holds 19930. Put back onto 19932, where
	// `bmswapq` now sits.
	{ id: 'bmswapp', ip: '10.9.1.242', wan: 'p004', lan: 'LAN_WIRED', pref: 19930 }
] });

check('the entry the reader refused is reported refused', swap.results[1].ok, false);
check('and so is the sibling whose write refused it once it was put back',
	swap.results[0].ok, false);
check('nothing is counted as written', swap.written, 0);

// The file, which is the only thing the router acts on.
check('the binding that was working before the call is back on its own priority',
	uci.get('bm_wanbind', 'bmswapp', 'pref'), '19932');
check('and the sibling is back on its own', uci.get('bm_wanbind', 'bmswapq', 'pref'), '19931');
check('so the binding that was on the router before the call still reads',
	cfg.directBinding('bmswapp') != null, true);
check('and so does the one that displaced it', cfg.directBinding('bmswapq') != null, true);

ubusView.call('unbind_many', { ids: [ 'bmswapr', 'bmswapq', 'bmswapp' ] });

// ------------------------------- a write that brings a refused section to life
//
// The case neither block above reaches, because it touches neither the victim nor
// the claimant. `readDirect` registers a priority and an address only for a
// section that survives both tests, so a section that was ALREADY refused before
// the call is holding nothing at all - and a third binding can be reading
// precisely because of that. Free the number the refused section had lost, which
// an ordinary edit of the section that beat it does, and it comes alive, takes
// its claim, and puts the third binding out.
//
// The blame then names a section the write never touched, and the guard read that
// as absolution: "stopped reading ... and not because of it" - the exact opposite
// of the truth - about the one thing the call had just done. Nothing was put back
// and the call answered ok.

// In file order. `bmrevb` is written by hand because `bind` would refuse it,
// which is the whole point of it: it is a section the reader throws out.
ubusView.call('bind', { id: 'bmrevc', ip: '10.9.1.250', wan: 'p003', lan: 'LAN_WIRED', pref: 19940 });

uci.set('bm_wanbind', 'bmrevb', 'direct');
uci.set('bm_wanbind', 'bmrevb', 'ip', '10.9.1.251');
uci.set('bm_wanbind', 'bmrevb', 'wan', 'p003');
uci.set('bm_wanbind', 'bmrevb', 'lan', 'LAN_WIRED');
uci.set('bm_wanbind', 'bmrevb', 'pref', '19940');
uci.set('bm_wanbind', 'bmrevb', 'table', uci.get('bm_wanbind', 'bmrevc', 'table'));

ubusView.call('bind', { id: 'bmrevv', ip: '10.9.1.251', wan: 'p004', lan: 'LAN_WIRED', pref: 19941 });

check('the section that lost the priority is refused', cfg.directBinding('bmrevb'), null);
check('so it holds no address either, and the third binding reads',
	cfg.directBinding('bmrevv') != null, true);

// And the check says so before the write is attempted. `bind` refuses this and
// puts it back, so unasked here the check offered a Save for a write the router
// would not take - the two halves disagreeing about the one thing they exist to
// agree about.
let foretold = bindCheckCtl.bindCheck({ id: 'bmrevc', ip: '10.9.1.250', wan: 'p003', lan: 'LAN_WIRED', pref: 19942 });

let told = '';
for (let one in foretold.findings) {
	if (one.level == 'error')
		told = told + ' ' + one.detail;
}

// T56 closed the gap the binding resurrection regression named. Until then this was a WARNING and
// the write was a REFUSAL - deliberately, because answering it properly meant a
// second copy of the reader's collision pass, which is two readers of one file.
// There is still no second copy: the plan splices the section this write would
// leave into the list the reader already read and hands it back to that same
// reader's `settle`. So the check refuses, in the write's own sentence.
check('the check refuses the write rather than warning about it', foretold.ok, false);
says('naming the section it would bring back into force', told, /bmrevb/);
says('and the binding that would come off the router', told, /bmrevv/);

// A legal edit of the section that beat it. Nothing here names `bmrevb` or
// `bmrevv`, and it takes `bmrevv` off the router.
let revived = ubusView.call('bind', { id: 'bmrevc', ip: '10.9.1.250', wan: 'p003', lan: 'LAN_WIRED', pref: 19942 });

check('a write that would bring a refused section back into force is refused',
	revived.ok, false);
says('naming the section it would revive', revived.reason, /bmrevb/);
says('and the binding that would come off the router', revived.reason, /bmrevv/);
check('the write is put back', uci.get('bm_wanbind', 'bmrevc', 'pref'), '19940');
check('and the binding that was reading before the call still reads',
	cfg.directBinding('bmrevv') != null, true);

ubusView.call('unbind_many', { ids: [ 'bmrevc', 'bmrevv' ] });
uci.delete('bm_wanbind', 'bmrevb');

// And the same fact reached through a batch, where the section is revived by the
// batch's own RESTORE rather than by its write. `bmtwob`'s write is refused and
// put back - and put back it reads for the first time, because a sibling of the
// same call vacated the number it had lost. The claimant is then an id this call
// has already restored, so it is no longer one of the sections the call is
// holding, and the branch above is the one that fires.
ubusView.call('bind', { id: 'bmtwor', ip: '10.9.1.254', wan: 'p003', lan: 'LAN_WIRED', pref: 19960 });
ubusView.call('bind', { id: 'bmtwoc', ip: '10.9.1.252', wan: 'p003', lan: 'LAN_WIRED', pref: 19950 });

uci.set('bm_wanbind', 'bmtwob', 'direct');
uci.set('bm_wanbind', 'bmtwob', 'ip', '10.9.1.253');
uci.set('bm_wanbind', 'bmtwob', 'wan', 'p004');
uci.set('bm_wanbind', 'bmtwob', 'lan', 'LAN_WIRED');
uci.set('bm_wanbind', 'bmtwob', 'pref', '19950');
uci.set('bm_wanbind', 'bmtwob', 'table', uci.get('bm_wanbind', 'bmtwor', 'table'));

ubusView.call('bind', { id: 'bmtwov', ip: '10.9.1.253', wan: 'p004', lan: 'LAN_WIRED', pref: 19951 });

check('the hand-written section is refused before the call', cfg.directBinding('bmtwob'), null);
check('and the binding holding its address reads', cfg.directBinding('bmtwov') != null, true);

let two = ubusView.call('bind_many', { bindings: [
	// Accepted, and it vacates 19950 - which is the number `bmtwob` lost.
	{ id: 'bmtwoc', ip: '10.9.1.252', wan: 'p003', lan: 'LAN_WIRED', pref: 19952 },
	// Refused: `bmtwor` is earlier and holds 19960. Put back onto 19950, where
	// it now reads for the first time and takes 10.9.1.253 off `bmtwov`.
	{ id: 'bmtwob', ip: '10.9.1.253', wan: 'p004', lan: 'LAN_WIRED', pref: 19960 }
] });

check('the entry the reader refused is reported refused', two.results[1].ok, false);
check('and the sibling whose write would have revived it is put back too',
	two.results[0].ok, false);
check('nothing is counted as written', two.written, 0);
check('the file is back where it started', uci.get('bm_wanbind', 'bmtwoc', 'pref'), '19950');
check('and the binding that was reading before the call still reads',
	cfg.directBinding('bmtwov') != null, true);

ubusView.call('unbind_many', { ids: [ 'bmtwor', 'bmtwoc', 'bmtwov' ] });
uci.delete('bm_wanbind', 'bmtwob');

// Over the limit is refused before anything is opened, rather than half done.
uciLib.resetCounters();

let toomany = [];
for (let i = 0; i < 201; i++)
	push(toomany, { id: sprintf('bmover_%03d', i), ip: sprintf('10.9.2.%d', 5 + i), wan: 'p005', lan: 'guest' });

let over = ubusView.call('bind_many', { bindings: toomany });

check('a batch over the limit is refused', over.ok, false);
says('and says how to send it', over.reason, /Send it in batches/);
check('having opened nothing', uciLib.opened(), 0);

// And the same in reverse.
uciLib.resetCounters();

let names = [];
for (let i = 0; i < 200; i++)
	push(names, sprintf('bmhand%03d', i));

let dropped = ubusView.call('unbind_many', { ids: names });

check('every one removed', dropped.removed, 200);
check('in one commit', uciLib.commits('bm_wanbind'), 1);
check('with a pass owed', dropped.pending, true);
check('and the sections are gone', uci.get('bm_wanbind', 'bmhand000'), null);

// ===========================================================================
// A bound address still reaches the network it is on.
//
// A binding sends everything from an address to its WAN's routing table, and
// that table knows only how to leave the building. Without an escape a bound
// machine reaches the internet and not the printer on the next desk - and the
// packet for the printer leaves by the WAN port addressed to a private network
// that drops it.

wansCtl.attach(scale.busFor(router, {}));
passCtl.pass();

function escapes() {
	let out = [];

	for (let one in apiRtnl.destRules()) {
		if (one.pref >= 18000 && one.pref <= 18063)
			push(out, one);
	}

	return out;
}

let escaped = escapes();

check('one rule per LAN this router serves', length(escaped), 4);
check('numbered from the base', escaped[0].pref, 18000);
check('and sorted, so a LAN keeps its number between passes', escaped[0].dst, '10.9.0.0/24');
check('the last is the fourth LAN', escaped[3].dst, '10.9.3.0/24');
check('every one of them goes to the main table', escaped[3].table, 254);
check('below every binding', escaped[3].pref < 19000, true);

// Written once. A pass that rewrote them every thirty seconds would be a window,
// thirty times an hour, in which a bound address has no way back to its LAN.
rtnl.resetRuleDumps();
passCtl.pass();
check('a second pass writes nothing', length(escapes()), 4);
check('and the rules are the same ones', escapes()[0].pref, 18000);

// Removed by hand, put back by the next pass - the same contract every other
// rule this daemon writes has.
apiRtnl.removeDest(18001, '10.9.1.0/24', 254);
check('one taken off by hand', length(escapes()), 3);

passCtl.pass();
check('is put back', length(escapes()), 4);
check('at the number it had', escapes()[1].pref, 18001);
check('for the network it had', escapes()[1].dst, '10.9.1.0/24');

// The monitor knows whose they are. Reported as a stranger's, four rules with
// no source and a destination would read as somebody steering traffic by hand.
let seen = monitorCtl.rulesReport({ limit: 3000 });
let localRows = 0;

for (let row in seen.rules) {
	if (row.owner == 'local')
		localRows++;
}

check('the monitor knows whose they are', localRows, 4);

// And does not count them against itself. Four rules with a destination and no
// source, numbered below every binding, are exactly the shape a preference-only
// reader accuses - and this daemon wrote all four of them.
check('and does not report its own escapes as outranking it', seen.bands.outranking.count, 0);

// Switched off is a state, not an absence: the band has to end up empty.
let off = ubusView.call('settings_set', { lan_local: false });
check('the setting is accepted', off.ok, true);

passCtl.pass();
check('and the rules come off', length(escapes()), 0);

let on = ubusView.call('settings_set', { lan_local: true });
check('switched back on', on.ok, true);

passCtl.pass();
check('they come back', length(escapes()), 4);

// A base that reaches into the binding band is the same as having no escapes at
// all, and silently, so it is refused rather than corrected.
let bad = ubusView.call('settings_set', { local_pref_base: 19000 });
check('a base inside the binding band is refused', bad.ok, false);
says('and says why', bad.reason, /not below direct_pref_base/);

passCtl.pass();
check('so the rules are still where they were', length(escapes()), 4);

// ===========================================================================
// The monitor at five hundred sessions.
//
// netifd writes three rules per interface with a routing table of its own, so a
// router dialling five hundred carries fifteen hundred rules that are the
// router doing its job - and every row used to carry a paragraph explaining
// itself, written whether or not anybody was going to read it. At this size the
// sentences are most of the reply and the plumbing buries everything else.

rtnl.setRules([]);

for (let one in scale.kernelRules())
	rtnl.request(rtnl.const.RTM_NEWRULE, rtnl.const.NLM_F_CREATE, one);

for (let one in scale.netifdRules(router))
	rtnl.request(rtnl.const.RTM_NEWRULE, rtnl.const.NLM_F_CREATE, one);

passCtl.pass();

let seenAll = monitorCtl.rulesReport({ limit: 3000 });

check('every rule the kernel holds is counted', seenAll.raw > 1500, true);
check('and the rows are fewer, because the plumbing is collapsed', seenAll.count < seenAll.raw, true);
// R14 caps every `rules` page at 500 from 3.0.0, so asking for three thousand
// is asking for six pages. `raw` and `count` still describe the whole table -
// they are counted before any window - which is why the two checks above read
// the same numbers they always did.
check('the page is capped, because 3000 is six of them', seenAll.capped, true);
check('no row carries a sentence unless asked', exists(seenAll.rules[0], 'reason'), false);

let collapsedRows = 0;

for (let row in seenAll.rules) {
	if (row.owner == 'netifd' && row.count == 3)
		collapsedRows++;
}

// Every row on the page that is netifd's stands for its three rules. The
// count is the page's, not the router's: the page holds 500 rows and all but
// one of them is a collapsed netifd trio.
check('all but one row on the page is a collapsed netifd trio', collapsedRows, 499);
says('and it says how many rules it stands for', seenAll.rules[3].selector ?? '', /3 rules for p/);

// The whole reply, at the size that matters, has to fit in a ubus message.
// Fifteen hundred rules the router wrote for itself, five hundred of them
// below the band this daemon numbers in. Zero on both of the two grounds this
// count rests on, which is worth having separately: they are netifd's by shape,
// and each of them selects one PPPoE peer's own address, so none could carry a
// bound client's traffic even if its owner had been mistaken. The shape half is
// where it can be seen failing - `wanbind-rules.uc`, on a router with nothing
// placed yet, where there is no address to measure against and the count rises
// from four to six the moment netifd's rules are misread.
check('the router routing itself outranks nothing', seenAll.bands.outranking.count, 0);

check('the reply fits inside the message limit', length(sprintf('%J', seenAll)) < 524288, true);

// Paging. The rows are sorted and collapsed before anything is dropped, so a
// page is a window on one table rather than a different table each time.
let firstPage = monitorCtl.rulesReport({ limit: 100, offset: 0 });
let secondPage = monitorCtl.rulesReport({ limit: 100, offset: 100 });

check('a page is the size asked for', length(firstPage.rules), 100);
check('the next one starts where it left off', secondPage.offset, 100);
check('and is a different window', firstPage.rules[0].pref != secondPage.rules[0].pref, true);
check('both agree how many rows there are', firstPage.count, secondPage.count);
check('and say there are more', firstPage.capped, true);

// Sentences are for the page being drawn, and only when asked for.
let explained = monitorCtl.rulesReport({ limit: 20, reasons: true, collapse: false });

check('a small page with reasons has them', exists(explained.rules[0], 'reason'), true);
check('and does not say they were left out', explained.reasonsOmitted, false);

// A page too big for its sentences is a page nobody can ask for from 3.0.0:
// `REASONS_LIMIT` and `MAX_LIMIT` are the same 500 (R14), so `limit: 2000` is
// clamped to 500 first and the sentences always fit. The guard is still in
// `model/monitor_report.uc` and its own note says why it is kept.
let toobig = monitorCtl.rulesReport({ limit: 2000, reasons: true, collapse: false });

check('a page asked for past the cap still carries its sentences', exists(toobig.rules[0], 'reason'), true);
check('and says nothing was left out, because nothing could be', toobig.reasonsOmitted, false);

// One rule explained, which is what the page fetches for the row somebody
// clicked on.
let picked = monitorCtl.ruleExplain({ pref: 19000, cidr: '10.9.0.10/32', table: 10001 });

check('the rule is found', picked.found, true);
check('and it is the one asked for', picked.rule.pref, 19000);
says('with the sentence the list no longer carries', picked.rule.reason ?? '', /./);

let missing = monitorCtl.ruleExplain({ pref: 4242, cidr: '10.9.0.99/32', table: 99 });
check('a rule that is not there is said to be missing', missing.found, false);
check('rather than being an error', missing.ok, true);

// ===========================================================================
// Who is waiting for a WAN, and who is only being left alone.
//
// A reserved device is one an instance is deliberately not seating, because a
// binding already decides its address. Every instance used to hold every
// binding on the router and list all of them here, so asking "who is waiting"
// on a router with five hundred bindings under four instances answered with two
// thousand rows of devices that are not waiting for anything.

seed('/tmp/dhcp.leases', scale.leases(500));
passCtl.pass();

let queue = seatsCtl.waiting('', {});

check('the answer is about people who are waiting', queue.counts.reserved > 0, true);
check('and does not list the ones who are not', length(queue.waiting), queue.counts.queued + queue.counts.held);
check('the total is what it listed', queue.total, length(queue.waiting));

let everyone = seatsCtl.waiting('', { include_reserved: true, limit: 50 });

check('asked for, they are there', everyone.total > queue.total, true);
check('a page is the size asked for', length(everyone.waiting), 50);
check('and says there are more', everyone.capped, true);
check('the counts are of the whole answer, not the page', everyone.counts.reserved, queue.counts.reserved);

// Each instance holds only the devices on its own LAN, which is what keeps the
// set bounded: five hundred bindings spread over four instances is a hundred
// and twenty-five each, not five hundred each.
let mine = seatsCtl.waiting('bmilan', { include_reserved: true, limit: 2000 });

check('one instance answers about its own LAN only', mine.counts.reserved <= 130, true);
check('rather than about every binding on the router', mine.counts.reserved > 0, true);

// ===========================================================================
// A reload is a re-read, not a restart.
//
// Stopping this service takes every rule off the router and starting writes
// them all back, so `/sbin/reload_config` - or a Save & Apply in LuCI - used to
// mean five hundred rules removed, a firewall reload, and five hundred written
// again, for a configuration change that may have been one line.

let beforeReload = infoCtl.info();
let keptState = beforeReload.instances[0].id;

uloop.resetTimers();
let reloaded = reloadCtl.reloadConfig();

check('every instance is still there', reloaded.instances, 4);
check('and none was rebuilt, because none changed', reloaded.rebuilt, 0);
check('all four kept what they had', reloaded.kept, 4);
check('a pass is asked for rather than run', reloaded.pending, true);
check('and the instance is the same one', infoCtl.info().instances[0].id, keptState);

// One section edited, one instance rebuilt, the other three untouched.
uci.set('bm_wanbind', 'bmiguest', 'clients_per_wan', '3');

let after = reloadCtl.reloadConfig();

check('the edited instance is rebuilt', after.rebuilt, 1);
check('and the other three are not', after.kept, 3);

// ===========================================================================
// The escapes are verified like everything else this daemon writes.

passCtl.pass();

let checked = verifyCtl.verify({ instance: '' });

check('the check ran', checked.read, true);
check('and found every rule it wanted', length(checked.missing), 0);

// One taken off by hand is one missing, named by the network it was for.
apiRtnl.removeDest(18002, '10.9.2.0/24', 254);

let short = verifyCtl.verify({ instance: '' });

check('a missing escape is reported', length(short.missing), 1);
check('as a rule with a destination and no source', short.missing[0].dst, '10.9.2.0/24');
check('written by this daemon rather than by an instance', short.missing[0].source, 'local');
check('and the check says so overall', short.ok, false);

passCtl.pass();
check('the next pass puts it back', length(verifyCtl.verify({ instance: '' }).missing), 0);

// =========================================================================
// A cold start with more bindings than one pass may prepare.
//
// `prepareMany` stops at its budget and reports the rest as `deferred`, with an
// EMPTY `failed` list - a deferral is not a refusal. `run()` arms its
// five-minute retry throttle, and it used to stamp every binding it was about to
// hand over rather than only the ones that came back failed, so every binding
// past the sixty-fourth waited five minutes instead of thirty seconds. On a
// router coming up with five hundred of them that is the difference between
// settling in a handful of passes and settling in half an hour.
//
// The half of that fix inside `prepareMany` has teeth above. This is the other
// half - the stamping loop in `run()` - which nothing reached, because reaching
// it needs more bindings than the budget in one real pass.
let owed = [];

for (let i = 1; i <= 70; i++)
	push(owed, scale.wanName(i));

// netifd stops naming a table for them, and so does the file. That is what makes
// a binding "needs a table" rather than already prepared.
for (let one in router) {
	for (let name in owed) {
		if (one.interface == name)
			delete one.ip4table;
	}
}

for (let name in owed)
	uci.delete('network', name, 'ip4table');

let firstCold = direct.run({ bus: scale.busFor(router), now: 90000 });

check('a cold pass over more bindings than the budget still works', firstCold.ok, true);

let preparedFirst = 0;

for (let name in owed) {
	if (uci.get('network', name, 'ip4table') != null)
		preparedFirst++;
}

check('it prepares as many as the budget allows', preparedFirst, 64);
check('and leaves the rest for the next one', 70 - preparedFirst, 6);

// Thirty seconds later, which is one ordinary tick and well inside the
// five-minute retry. A binding the budget deferred must not be throttled: it was
// never refused.
direct.run({ bus: scale.busFor(router), now: 90030 });

let preparedSecond = 0;

for (let name in owed) {
	if (uci.get('network', name, 'ip4table') != null)
		preparedSecond++;
}

check('and the very next pass finishes them rather than waiting five minutes',
	preparedSecond, 70);

report();
