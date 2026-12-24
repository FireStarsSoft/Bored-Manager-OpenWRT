// One address, one port - and every way that can go wrong on a real router.
//
// The reconcile pass for one-to-one bindings is the file this drives, and it is
// worth driving hard because almost nothing it decides is visible afterwards. A
// rule pointing at an empty table does not fail; it falls through to the main
// one, so a binding that is silently on the router's default connection and a
// binding that is working look identical from every direction except this one.
// So the assertions here are about the exact priority, address and table, and
// about which of the two down-states the rule ended up in - not about "a rule
// was written".
//
// The router is the same one the layout probe next door is written against,
// because it is the one that produced the fault the classifier exists for: two
// LANs in space outside RFC 1918 (public on the real router), `option gateway` on the wired one, four DHCP
// uplinks. A binding is then hung off it in every shape the pass has an answer
// for, and the four passes at the foot of the file are the self-healing claims
// made in earnest: a rule deleted by hand comes back, a WAN that changed table
// is re-pointed, a section that was removed has its rule withdrawn, and a
// settled router writes nothing at all.

import { seed } from 'fs';
import { cursor } from 'uci';
import * as rtnl from 'rtnl';
import * as uciLib from 'uci';
import * as logcap from 'logcap';

import * as cfg from 'bm.wanbind.ctl.config';
import * as direct from 'bm.wanbind.ctl.direct';
import * as lanCtl from 'bm.wanbind.ctl.lan';
import * as prepare from 'bm.wanbind.ctl.prepare';
import * as inst from 'bm.wanbind.ctl.prepare_instance';
import * as sweeper from 'bm.wanbind.ctl.sweep';
import * as ruleset from 'bm.wanbind.ctl.rules';
import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as setCtl from 'bm.wanbind.ctl.instance_set';

import { check, report, says } from 'probe';

let uci = cursor();

// ------------------------------------------------------------- the interfaces
//
// netifd's answer, which is where every question about what an interface is
// doing right now has to come from. The tables are netifd's live `ip4table`,
// deliberately not the numbers the sections below are stamped with - that
// difference is what the fourth pass is about.

function lanEntry(name, device, addr, table) {
	let entry = {
		interface: name,
		proto: 'static',
		device: device,
		l3_device: device,
		up: true,
		uptime: 4000,
		'ipv4-address': [ { address: addr, mask: 24 } ]
	};

	// `lan` is given a routing table of its own, which is unusual but perfectly
	// legal, and it is what makes the classifier load-bearing rather than
	// decorative here: without it a LAN named as a WAN would be refused for
	// having no table anyway, and the probe would pass with the classifier
	// switched off. With it, netifd reports `lan` up, addressed, healthy and
	// with a table - indistinguishable from a WAN by every reading except the
	// one that asks what the router is doing with the interface.
	if (table)
		entry.ip4table = sprintf('%d', table);

	return entry;
};

function wanEntry(name, device, addr, table, up) {
	let entry = {
		interface: name,
		proto: 'dhcp',
		device: device,
		l3_device: device,
		up: up,
		uptime: up ? 900 : 0,
		'ipv4-address': up ? [ { address: addr, mask: 24 } ] : []
	};

	if (table)
		entry.ip4table = sprintf('%d', table);

	if (!up)
		entry.errors = [ { code: 'NO_DEVICE' } ];

	return entry;
};

function busFor(list) {
	return {
		call: function(object, method, args) {
			if (object != 'network.interface' || method != 'dump')
				return null;

			return { interface: list };
		}
	};
};

function router(wan0Table, wan2Up) {
	return [
		lanEntry('lan', 'eth1', '192.0.2.1', 10004),
		lanEntry('LAN_WIRED', 'eth0', '198.51.100.1', 0),
		wanEntry('WAN0', 'eth2', '203.0.113.10', wan0Table, true),
		wanEntry('WAN1', 'eth3', '203.0.113.20', 10001, true),
		wanEntry('WAN2', 'eth4', '203.0.113.30', 10002, wan2Up),
		// Up, healthy, and with no routing table of its own - so a rule aimed
		// at it would find an empty table and fall through to main.
		wanEntry('WAN3', 'eth5', '203.0.113.40', 0, true)
	];
};

// ------------------------------------------------------------ /etc/config/*
//
// The reported router, addresses replaced, so both halves of this package are checked
// against one box rather than two imaginary ones.

uci.set('network', 'lan', 'interface');
uci.set('network', 'lan', 'proto', 'static');
uci.set('network', 'lan', 'device', 'eth1');
uci.set('network', 'lan', 'ipaddr', '192.0.2.1');
uci.set('network', 'lan', 'ip6assign', '60');

uci.set('network', 'LAN_WIRED', 'interface');
uci.set('network', 'LAN_WIRED', 'proto', 'static');
uci.set('network', 'LAN_WIRED', 'device', 'eth0');
uci.set('network', 'LAN_WIRED', 'ipaddr', '198.51.100.1');
uci.set('network', 'LAN_WIRED', 'gateway', '198.18.0.1');

for (let i = 0; i < 4; i++) {
	let name = sprintf('WAN%d', i);
	uci.set('network', name, 'interface');
	uci.set('network', name, 'proto', 'dhcp');
	uci.set('network', name, 'device', sprintf('eth%d', i + 2));
}

uci.set('network', 'WAN0', 'ip4table', '10000');
uci.set('network', 'WAN1', 'ip4table', '10001');
uci.set('network', 'WAN2', 'ip4table', '10002');

uci.set('dhcp', 'lan', 'dhcp');
uci.set('dhcp', 'lan', 'interface', 'lan');
uci.set('dhcp', 'lan', 'limit', '200');

uci.set('dhcp', 'LAN_WIRED', 'dhcp');
uci.set('dhcp', 'LAN_WIRED', 'interface', 'LAN_WIRED');
uci.set('dhcp', 'LAN_WIRED', 'limit', '250');

uci.set('firewall', 'lanzone', 'zone');
uci.set('firewall', 'lanzone', 'name', 'lan');
uci.set('firewall', 'lanzone', 'network', [ 'lan', 'LAN_WIRED' ]);

uci.set('firewall', 'wanzone', 'zone');
uci.set('firewall', 'wanzone', 'name', 'wan');
uci.set('firewall', 'wanzone', 'network', [ 'WAN0', 'WAN1', 'WAN2', 'WAN3' ]);
uci.set('firewall', 'wanzone', 'masq', '1');

// Two more zones, and they are here because of T59 rather than as scenery.
//
// Whether a `config forwarding` is cover is fw4's verdict, and since T59 it is
// read out of `bm.api.firewall_forwardings`, which asks fw4's four gates - one
// of which is the ZONES: `parse_zone_ref` answering nothing for a name that is
// absent, disabled or invalid drops the whole forwarding (`firewall4-src/root/usr/share/ucode/fw4.uc:1067-1084`,
// `:2236-2290`). The reader this file used to drive looked at `enabled` and
// `family` and never at the zones, so a forwarding naming a zone that is not
// on the router read as cover and this package wrote nothing for that pair -
// bound, `forwarding: ok`, verified, and fw4 letting no packet through.
//
// So the sections below that are MEANT to be cover now need their zones to
// exist. The ones meant not to be are asserted further down, on purpose, with
// no zone written for them.
uci.set('firewall', 'poolzone', 'zone');
uci.set('firewall', 'poolzone', 'name', 'bmwanpool');
uci.set('firewall', 'poolzone', 'network', [ 'WANPOOL' ]);

uci.set('firewall', 'guestzone', 'zone');
uci.set('firewall', 'guestzone', 'name', 'guest');
uci.set('firewall', 'guestzone', 'network', [ 'guest' ]);

// One instance, so that the hold table is an instance's catch-all rather than
// one this file had to choose - which is the arrangement most routers carrying
// both features will be in.
uci.set('bm_wanbind', 'main', 'wanbind');
uci.set('bm_wanbind', 'main', 'interval', '30');
uci.set('bm_wanbind', 'main', 'direct_pref_base', '19000');

uci.set('bm_wanbind', 'home', 'instance');
uci.set('bm_wanbind', 'home', 'lan', 'lan');
uci.set('bm_wanbind', 'home', 'carrier', 'eth9');
uci.set('bm_wanbind', 'home', 'rule_pref_base', '20000');
uci.set('bm_wanbind', 'home', 'catch_all_pref', '30000');
uci.set('bm_wanbind', 'home', 'catch_all_table', '253');

function binding(id, options) {
	uci.set('bm_wanbind', id, 'direct');

	for (let key in options)
		uci.set('bm_wanbind', id, key, options[key]);
};

// A plain address on a healthy WAN. The one everything else is a departure from.
binding('desk', { ip: '192.0.2.40', wan: 'WAN0', lan: 'lan', pref: '19000', table: '10000', when_down: 'hold' });

// A device rather than an address, found through the lease file.
binding('lap', { mac: 'AA-BB-CC-DD-EE-01', wan: 'WAN1', lan: 'lan', pref: '19001', table: '10001', when_down: 'fallback' });

// Its WAN is down, and it asked to be held.
binding('shop', { ip: '192.0.2.50', wan: 'WAN2', lan: 'lan', pref: '19002', table: '10002', when_down: 'hold' });

// Its WAN is down, and it asked for the default connection instead.
binding('till', { ip: '192.0.2.51', wan: 'WAN2', lan: 'lan', pref: '19003', table: '10002', when_down: 'fallback' });

// The mirror of the fault the classifier was written for: an address bound to
// an interface that is one of the router's own LANs.
binding('nas', { ip: '192.0.2.60', wan: 'lan', lan: 'lan', pref: '19004', table: '10005', when_down: 'hold' });

// A device that has wandered onto the other LAN, which this binding has no
// firewall path from.
binding('roam', { mac: 'aa:bb:cc:dd:ee:02', wan: 'WAN0', lan: 'lan', pref: '19005', table: '10000', when_down: 'hold' });

// A device nothing on this router has a lease for.
binding('gone', { mac: 'aa:bb:cc:dd:ee:03', wan: 'WAN1', lan: 'lan', pref: '19006', table: '10001' });

// Switched off by hand.
binding('off', { ip: '192.0.2.70', wan: 'WAN0', lan: 'lan', pref: '19007', table: '10000', enabled: '0' });

// A MAC whose lease landed on an address `desk` already holds. The create gate
// cannot catch this - the device was offline when it was written - so the pass
// has to settle it the way the kernel would, and say which binding won.
binding('twin', { mac: 'aa:bb:cc:dd:ee:04', wan: 'WAN1', lan: 'lan', pref: '19008', table: '10001' });

// Numbered where the instance would adopt and delete it, so the configuration
// reader refuses it and the pass has to withdraw its rule rather than maintain
// one for a section nothing accepts.
binding('bad', { ip: '192.0.2.80', wan: 'WAN0', lan: 'lan', pref: '20000', table: '10000' });

seed('/tmp/dhcp.leases',
	'0 aa:bb:cc:dd:ee:01 192.0.2.41 laptop *\n' +
	'0 aa:bb:cc:dd:ee:02 198.51.100.77 roamer *\n' +
	'0 aa:bb:cc:dd:ee:04 192.0.2.40 spare *\n');

// --------------------------------------------------------------- the fixtures

wansCtl.attach(busFor(router(10000, false)));
let ifaces = wansCtl.dumpNow();
let view = lanCtl.classify(ifaces, lanCtl.statements([ 'eth2' ]));
let configured = cfg.directConfigured();
let band = cfg.directBand();

check('the band is the one both halves agree on', sprintf('%d-%d', band.base, band.top), '19000-19999');
check('the band is safe to number in', band.usable, true);
check('ten sections were read', length(configured), 10);
check('WAN0 is not read as a LAN', view.byName.WAN0.role, 'uplink');
check('the wired LAN is still a LAN', view.byName.LAN_WIRED.role, 'lan');

// ------------------------------------------------- which LAN an address is on

// The question a binding's firewall path is written from, and the one that used
// to be asked of whoever filled in the form. Every binding the app created left
// it empty, so every one of them got its rule and no forwarding: bound,
// verified, green, and dropped by fw4 with nothing on any surface saying so.

let onWired = lanCtl.lanFor(view, '198.51.100.10');
check('an address is placed on the LAN whose subnet holds it', onWired.kind, 'lan');
check('and the LAN is named', onWired.verdict.name, 'LAN_WIRED');
check('with the zone the forwarding comes from', onWired.verdict.zone, 'lan');

check('the other LAN places its own addresses', lanCtl.lanFor(view, '192.0.2.40').verdict.name, 'lan');

// A WAN's own subnet is not a LAN an address sits behind. Answering with the
// interface name here would write a forwarding from the zone the traffic is
// trying to leave by.
let onWan = lanCtl.lanFor(view, '203.0.113.99');
check('an address inside a WAN subnet is not placed', onWan.kind, 'uplink');
check('and the interface is named so the sentence can say why', onWan.uplinks[0].name, 'WAN0');
check('with nothing chosen', onWan.verdict, null);

let unplaced = lanCtl.lanFor(view, '10.9.9.9');
check('an address on no network of this router is unplaced', unplaced.kind, 'none');
check('and the LANs that were looked in are listed', length(unplaced.lans), 2);

// Longest prefix, the way the kernel would choose: a /25 carved out of a /24 is
// the more specific statement about where that address lives.
// Named so that the *wider* one comes first alphabetically. The verdicts are
// walked in name order for a reason - a LAN's escape rule has to keep its
// priority between passes - so a fixture whose narrower network happened to
// sort first would pass with no comparison of prefixes at all.
let carved = {
	byName: {
		aaa_wide: { name: 'aaa_wide', role: 'lan', cidr: '10.8.0.0/24', zone: 'lan', device: 'eth7', lanEvidence: [], uplinkEvidence: [] },
		zzz_narrow: { name: 'zzz_narrow', role: 'lan', cidr: '10.8.0.0/25', zone: 'guest', device: 'eth8', lanEvidence: [], uplinkEvidence: [] }
	}
};

check('the narrower network wins', lanCtl.lanFor(carved, '10.8.0.20').verdict.name, 'zzz_narrow');
check('and an address outside it falls to the wider one', lanCtl.lanFor(carved, '10.8.0.200').verdict.name, 'aaa_wide');

// Two networks of the same width both holding it. One of them is wrong and
// nothing here can say which, so nothing is chosen: a forwarding written from
// the wrong LAN's zone is a device with no path at all.
let twins = {
	byName: {
		left: { name: 'left', role: 'lan', cidr: '10.8.0.0/25', zone: 'lan', device: 'eth7', lanEvidence: [], uplinkEvidence: [] },
		right: { name: 'right', role: 'lan', cidr: '10.8.0.0/25', zone: 'guest', device: 'eth8', lanEvidence: [], uplinkEvidence: [] }
	}
};

let both = lanCtl.lanFor(twins, '10.8.0.20');
check('two LANs of one width are not chosen between', both.kind, 'ambiguous');
check('and both are named', length(both.matches), 2);
check('with nothing picked', both.verdict, null);

// An interface the classifier could not place still answers, because a LAN the
// router says nothing useful about is still where the device is.
let murky = {
	byName: {
		maybe: { name: 'maybe', role: 'unclear', cidr: '10.8.1.0/24', zone: 'lan', device: 'eth9', lanEvidence: [], uplinkEvidence: [] }
	}
};

check('an unclear interface is used, and says so', lanCtl.lanFor(murky, '10.8.1.5').kind, 'unclear');

// A LAN beats an unclear interface carrying the same address, whatever the
// prefix lengths: one of them the router is sure about.
let bothKinds = {
	byName: {
		sure: { name: 'sure', role: 'lan', cidr: '10.8.2.0/24', zone: 'lan', device: 'eth7', lanEvidence: [], uplinkEvidence: [] },
		unsure: { name: 'unsure', role: 'unclear', cidr: '10.8.2.0/25', zone: 'guest', device: 'eth8', lanEvidence: [], uplinkEvidence: [] }
	}
};

check('a LAN wins over an interface nobody could place', lanCtl.lanFor(bothKinds, '10.8.2.5').verdict.name, 'sure');


let hold = ruleset.holdTable(cfg.instances(), configured, ifaces);
check('a held address is parked in the instance\'s catch-all', hold.table, 253);
check('and that table is the instance\'s, not ours to flush', hold.shared, true);

function policy() {
	return { base: band.base, top: band.top, warnUptime: 5, releaseGrace: 120 };
};

function asRules(desired) {
	let out = [];
	for (let one in desired)
		push(out, { pref: one.pref, cidr: one.ip + '/32', table: one.table });

	return out;
};

function ruleAt(list, pref) {
	for (let one in list) {
		if (one.pref == pref)
			return sprintf('%s -> %d', one.cidr, one.table);
	}

	return '';
};

function row(result, id) {
	for (let one in result.rows) {
		if (one.id == id)
			return one;
	}

	return { state: 'missing', reason: '', ip: '', table: 0 };
};

function said(result, pattern) {
	for (let one in result.events) {
		if (match(one.text, pattern))
			return one.text;
	}

	return '';
};

// ------------------------------------------------------- the first pass, cold
//
// Nothing on the router yet, so every rule a binding wants is an add and there
// is nothing to remove.

let first = direct.plan({
	now: 1000,
	bindings: configured,
	ifaces: ifaces,
	view: view,
	leases: lanCtl.leaseMap(),
	rules: [],
	hold: hold,
	forwardings: {},
	memory: {},
	policy: policy()
});

check('six bindings want a rule', length(first.add), 6);
check('and nothing is taken off a router that had none', length(first.remove), 0);
check('lowest priority first, because that is the order the kernel reads', first.rows[0].id, 'desk');

check('desk is bound', row(first, 'desk').state, 'bound');
check('desk leaves by WAN0\'s own table', ruleAt(first.add, 19000), '192.0.2.40/32 -> 10000');

check('lap was found through its lease', row(first, 'lap').ip, '192.0.2.41');
check('lap is bound', row(first, 'lap').state, 'bound');
check('lap leaves by WAN1\'s table', ruleAt(first.add, 19001), '192.0.2.41/32 -> 10001');

// The two halves of when_down, side by side. This pair is the whole reason the
// option exists, and reading one as the other is the fault it denies.
check('shop is held', row(first, 'shop').state, 'held');
check('a held address is parked on the unreachable table', ruleAt(first.add, 19002), '192.0.2.50/32 -> 253');
check('till fell back', row(first, 'till').state, 'fallback');
check('a fallback is a rule pointing at main, not the absence of one',
	ruleAt(first.add, 19003), '192.0.2.51/32 -> 254');
says('and both were told why', row(first, 'till').reason, /WAN2 is error/);

// The classifier earning its place: netifd says `lan` is up, addressed and
// healthy, and only the classifier knows it is the wrong side of the router.
check('a WAN that is really a LAN does not carry a binding', row(first, 'nas').state, 'held');
check('and the address is parked rather than sent into the network it is already on',
	ruleAt(first.add, 19004), '192.0.2.60/32 -> 253');
says('and the refusal quotes the router\'s own words',
	row(first, 'nas').reason, /lan is one of this router's own LANs, because/);
says('naming the statement that settled it',
	row(first, 'nas').reason, /handing out DHCP leases/);

check('roam has wandered off its LAN', row(first, 'roam').state, 'stranded');
check('and is parked rather than left steering into a zone with no path',
	ruleAt(first.add, 19005), '198.51.100.77/32 -> 253');
says('the row says where it went', row(first, 'roam').reason, /which is outside lan \(192\.0\.2\.0/);

check('gone has no lease to write a rule for', row(first, 'gone').state, 'waiting');
check('and no rule is written for it', ruleAt(first.add, 19006), '');
check('off is switched off', row(first, 'off').state, 'disabled');
check('and writes nothing', ruleAt(first.add, 19007), '');

check('twin lost the address to the binding that claimed it first', row(first, 'twin').state, 'shadowed');
check('and is told which one', row(first, 'twin').shadowedBy, 'desk');
check('and writes no rule of its own', ruleAt(first.add, 19008), '');

check('a section the config refused is refused here too', row(first, 'bad').state, 'refused');
says('with the sentence the configuration reader wrote',
	row(first, 'bad').reason, /rule_pref_base 20000/);

check('nothing is said the first time a binding is seen', length(first.events), 0);

// ---------------------------------------------------- the second pass, settled
//
// The claim that makes this safe to run every thirty seconds for years.

let installed = asRules(first.desired);

let second = direct.plan({
	now: 1030,
	bindings: configured,
	ifaces: ifaces,
	view: view,
	leases: lanCtl.leaseMap(),
	rules: installed,
	hold: hold,
	forwardings: {},
	memory: first.memory,
	policy: policy()
});

check('a settled router is written to not at all', length(second.add) + length(second.remove), 0);
check('and nothing is announced', length(second.events), 0);
check('a binding\'s clock does not restart every pass', row(second, 'desk').since, 1000);

// ------------------------------------------- a rule somebody removed by hand
//
// The self-healing claim, tested by taking exactly one rule off and asking for
// it back.

let mangled = [];
for (let one in installed) {
	if (one.pref != 19000)
		push(mangled, one);
}

let healed = direct.plan({
	now: 1060,
	bindings: configured,
	ifaces: ifaces,
	view: view,
	leases: lanCtl.leaseMap(),
	rules: mangled,
	hold: hold,
	forwardings: {},
	memory: second.memory,
	policy: policy()
});

check('the rule comes back', ruleAt(healed.add, 19000), '192.0.2.40/32 -> 10000');
check('and nothing else is touched', length(healed.add) + length(healed.remove), 1);

// ------------------------------------------------ a WAN that changed table
//
// netifd is putting WAN0's routes in 10009 now - somebody edited ip4table, or
// the interface came back under a different one. The stamped number is stale,
// and a rule pointing at it would send desk into an empty table, which does not
// fail: it falls through to main. So the live number wins.

wansCtl.attach(busFor(router(10009, false)));
let moved = wansCtl.dumpNow();
let movedView = lanCtl.classify(moved, lanCtl.statements([ 'eth2' ]));

let repointed = direct.plan({
	now: 1090,
	bindings: configured,
	ifaces: moved,
	view: movedView,
	leases: lanCtl.leaseMap(),
	rules: installed,
	hold: hold,
	forwardings: {},
	memory: second.memory,
	policy: policy()
});

check('the old rule is taken off first', ruleAt(repointed.remove, 19000), '192.0.2.40/32 -> 10000');
check('and re-pointed at the table netifd is really using',
	ruleAt(repointed.add, 19000), '192.0.2.40/32 -> 10009');
check('the row shows both numbers so the mismatch is visible', row(repointed, 'desk').stampedTable, 10000);
check('the live one being the one in force', row(repointed, 'desk').wanTable, 10009);
// Nothing else moves, and the two that could have are the interesting part:
// roam and nas are parked on the hold table, which has nothing to do with what
// WAN0 is up to, so a pass that re-pointed by WAN rather than by state would
// have rewritten them too.
check('and nothing else moves', length(repointed.add) + length(repointed.remove), 2);

// -------------------------------------------- a section with no LAN of its own

// Every binding the app created before this release was written without
// `option lan`, because its form had no such field. The rule went in, the
// firewall path did not, and the row read `bound` with a red chip nobody had a
// reason to look for. So the pass works the LAN out from the address the rule
// is actually written for.

binding('wired', { ip: '198.51.100.10', wan: 'WAN0', pref: '19010', table: '10000', when_down: 'hold' });
binding('far', { ip: '10.9.9.9', wan: 'WAN1', pref: '19011', table: '10001', when_down: 'hold' });
binding('blind', { mac: 'aa:bb:cc:dd:ee:05', wan: 'WAN1', pref: '19012', table: '10001', when_down: 'hold' });

let noLan = direct.plan({
	now: 1200,
	bindings: cfg.directConfigured(),
	ifaces: ifaces,
	view: view,
	leases: lanCtl.leaseMap(),
	rules: installed,
	hold: hold,
	forwardings: prepare.forwardings(),
	memory: second.memory,
	policy: policy()
});

check('the LAN is worked out from the address', row(noLan, 'wired').lan, 'LAN_WIRED');
check('and the row says nobody typed it', row(noLan, 'wired').lanInferred, true);
check('so there is a source zone to forward from', row(noLan, 'wired').lanZone, 'lan');
check('and a forwarding to write', row(noLan, 'wired').needsForwarding, true);
check('the rule is unaffected either way', row(noLan, 'wired').state, 'bound');

// An address on none of this router's networks. The rule still goes in - it is
// what somebody asked for - and the firewall half says why it cannot follow.
check('an address on no LAN of this router gets no LAN', row(noLan, 'far').lan, '');
check('and the row says so rather than inventing one', row(noLan, 'far').forwarding, 'no-lan');
check('while its rule stands', row(noLan, 'far').state, 'bound');

// A device nothing has a lease for has no address to place, so its LAN is
// unknowable until it appears - which is the same contract its rule has.
check('a device with no lease is waiting, not misplaced', row(noLan, 'blind').state, 'waiting');
check('with no LAN guessed for it', row(noLan, 'blind').lan, '');

// It appears. Nothing was edited: the pass reads the lease and the LAN follows.
seed('/tmp/dhcp.leases',
	'0 aa:bb:cc:dd:ee:01 192.0.2.41 laptop *\n' +
	'0 aa:bb:cc:dd:ee:02 198.51.100.77 roamer *\n' +
	'0 aa:bb:cc:dd:ee:04 192.0.2.40 spare *\n' +
	'0 aa:bb:cc:dd:ee:05 198.51.100.90 arrived *\n');

let arrived = direct.plan({
	now: 1260,
	bindings: cfg.directConfigured(),
	ifaces: ifaces,
	view: view,
	leases: lanCtl.leaseMap(),
	rules: installed,
	hold: hold,
	forwardings: prepare.forwardings(),
	memory: noLan.memory,
	policy: policy()
});

check('a lease arriving places the device', row(arrived, 'blind').lan, 'LAN_WIRED');
check('and its firewall path becomes writable', row(arrived, 'blind').needsForwarding, true);

// `stranded` means the device moved off the LAN this binding forwards from,
// and it is only ever said about a LAN somebody named. A worked-out one holds
// the address by construction - that is how it was chosen - so the guard in
// `plan` cannot be reached from here and is not asserted as though it could
// be; what is asserted is that naming a LAN still earns the verdict.
check('a named LAN the device left is still stranded', row(arrived, 'roam').state, 'stranded');

uci.delete('bm_wanbind', 'wired');
uci.delete('bm_wanbind', 'far');
uci.delete('bm_wanbind', 'blind');

seed('/tmp/dhcp.leases',
	'0 aa:bb:cc:dd:ee:01 192.0.2.41 laptop *\n' +
	'0 aa:bb:cc:dd:ee:02 198.51.100.77 roamer *\n' +
	'0 aa:bb:cc:dd:ee:04 192.0.2.40 spare *\n');

// ------------------------------------ a pair somebody else already forwards

// A forwarding is a pair of zones, not a binding. LuCI writes `lan -> wan` on
// a stock router and bm-pppoe-pool writes one from the LAN zone to each pool's
// zone - and this package could see neither, because it recognised only
// sections named the way it names them. So it wrote a second section for a pair
// already covered: harmless in fw4, and two owners of one fact.

uci.set('firewall', 'someoneelse', 'forwarding');
uci.set('firewall', 'someoneelse', 'src', 'lan');
uci.set('firewall', 'someoneelse', 'dest', 'bmwanpool');

let withForeign = prepare.forwardings();
let theirs = withForeign.pairs['lan|bmwanpool'];

check('a pair another package forwards is read as present', theirs != null, true);
check('and marked as not ours', theirs.ours, false);
check('while it stays out of the rows this package sweeps',
	length(withForeign.foreign), 1);

// The sweep is asked to keep nothing at all, with one section of each kind in
// the file. Ours goes; theirs is not ours to take - whoever wrote it may remove
// it at any moment, and until then it is what is letting that traffic through.
uci.set('firewall', 'bmz_9', 'forwarding');
uci.set('firewall', 'bmz_9', 'src', 'lan');
uci.set('firewall', 'bmz_9', 'dest', 'guest');

let sweptAll = sweeper.sweep({});

check('the sweep leaves somebody else\'s forwarding alone',
	uci.get('firewall', 'someoneelse'), 'forwarding');
check('and takes its own from the same file', uci.get('firewall', 'bmz_9'), null);
check('counting only what it removed', sweptAll, 1);

uci.delete('firewall', 'someoneelse');

// And only while fw4 would render it, which is the other half of the same
// question. fw4 drops a `config forwarding` carrying `option enabled '0'` before
// it looks at the zones - "is disabled, ignoring section" - and renders one into
// the family its `option family` resolves to and no other. Counted as cover
// anyway, this package wrote no `bmz_N` of its own, the row read bound,
// `forwarding: ok` and verified, and fw4 let nothing through: the exact failure
// this release exists to remove, reached through a door it opened itself.

uci.set('firewall', 'switchedoff', 'forwarding');
uci.set('firewall', 'switchedoff', 'src', 'lan');
uci.set('firewall', 'switchedoff', 'dest', 'wan');
uci.set('firewall', 'switchedoff', 'enabled', '0');

check('a forwarding fw4 skips is not a pair anything covers',
	exists(prepare.forwardings().pairs, 'lan|wan'), false);

uci.set('firewall', 'switchedoff', 'enabled', '1');

check('while the same section switched on is',
	exists(prepare.forwardings().pairs, 'lan|wan'), true);

uci.set('firewall', 'switchedoff', 'family', 'ipv6');

check('and one fw4 renders into IPv6 only covers nothing this daemon writes',
	exists(prepare.forwardings().pairs, 'lan|wan'), false);

uci.set('firewall', 'switchedoff', 'family', 'ipv4');

check('while the same section on IPv4 does cover it',
	exists(prepare.forwardings().pairs, 'lan|wan'), true);

uci.delete('firewall', 'switchedoff');

// And one of OUR OWN sections that fw4 will not render. It stays a row - the slot
// is claimed and the section is sweepable - but it is not cover: nothing here
// rewrites a section that already exists, so counted as cover it covered its pair
// for ever, the row read bound and verified, and fw4 dropped every packet. What
// somebody debugging does is `uci set firewall.bmz_5.enabled='0'`, not a delete.
uci.set('firewall', 'bmz_5', 'forwarding');
uci.set('firewall', 'bmz_5', 'src', 'lan');
uci.set('firewall', 'bmz_5', 'dest', 'wan');
uci.set('firewall', 'bmz_5', 'enabled', '0');

check('one of our own sections fw4 skips is still a row',
	length(prepare.forwardings().rows), 1);
check('and still holds its slot against the next one',
	prepare.forwardings().next, 6);
check('but it is not cover for its pair',
	exists(prepare.forwardings().pairs, 'lan|wan'), false);

uci.set('firewall', 'bmz_5', 'enabled', '1');

check('switched back on, it is cover again',
	exists(prepare.forwardings().pairs, 'lan|wan'), true);

// And a section of ours that fw4 skips must not authorise sweeping the legacy
// section that is the only thing actually rendering for that pair. An unrendered
// row of ours survives its own sweep - the pair is wanted and nothing rendered
// covers it - and counted as cover it took the real forwarding away with it.
let sshWritten = 'bmd2_1';

uci.set('firewall', 'bmz_5', 'enabled', '0');
uci.set('firewall', sshWritten, 'forwarding');
uci.set('firewall', sshWritten, 'src', 'lan');
uci.set('firewall', sshWritten, 'dest', 'wan');

check('an unrendered section of ours does not authorise the sweep',
	sweeper.sweep({ 'lan|wan': true }), 0);
check('so the old section is still letting the traffic through',
	uci.get('firewall', sshWritten, 'dest'), 'wan');

uci.set('firewall', 'bmz_5', 'enabled', '1');

check('switched back on, it does', sweeper.sweep({ 'lan|wan': true }), 1);
check('and the old section is gone', uci.get('firewall', sshWritten), null);

uci.delete('firewall', 'bmz_5');

// An instance's own forwarding, switched off the same way. `prepareInstance`
// skipped a held section whose zones already matched without asking whether fw4
// would render it, and nothing else ever rewrites one - so the reply counted it,
// `bmwan` printed that the LAN was let out over the pool, and every client the
// instance seated was dropped.
uci.set('firewall', 'bmw_home_0', 'forwarding');
uci.set('firewall', 'bmw_home_0', 'src', 'lan');
uci.set('firewall', 'bmw_home_0', 'dest', 'wan');
uci.set('firewall', 'bmw_home_0', 'enabled', '0');

let reasserted = inst.prepareInstance(
	{ id: 'home', lan: 'lan' },
	[ { name: 'WAN0', zone: 'wan' } ],
	view,
	{ defer: true });

check('an instance forwarding fw4 skips is rewritten rather than trusted',
	uci.get('firewall', 'bmw_home_0', 'enabled'), null);
check('and the pair it carries is unchanged',
	uci.get('firewall', 'bmw_home_0', 'dest'), 'wan');
check('the preparation says it did something', reasserted.ok, true);

inst.withdrawInstance('home', { defer: true });

// The sections a Bored Manager module older than 3.4.0 wrote over SSH. Read as
// somebody else's cover, they made this daemon write no forwarding of its own
// for the pair - so the row a sweep waits for never appeared, `sweepLegacy`
// could not have removed one if it had ever been called, and the promise in
// three docstrings and the changelog could not be kept.
let oldSection = 'bmd3_1';

uci.set('firewall', oldSection, 'forwarding');
uci.set('firewall', oldSection, 'src', 'lan');
uci.set('firewall', oldSection, 'dest', 'wan');

check('what an older module wrote is not read as a pair somebody else covers',
	exists(prepare.forwardings().pairs, 'lan|wan'), false);
check('but it is remembered, so a sweep can reach it',
	length(prepare.forwardings().legacy), 1);

// Nothing of ours covers that pair yet, so it stays: removing it first would be
// a hole in the router's connectivity opened by an upgrade.
check('and it is kept while nothing of ours carries the same pair',
	sweeper.sweep({}), 0);
check('the old section is still in force', uci.get('firewall', oldSection, 'dest'), 'wan');

uci.set('firewall', 'bmz_8', 'forwarding');
uci.set('firewall', 'bmz_8', 'src', 'lan');
uci.set('firewall', 'bmz_8', 'dest', 'wan');

check('and swept once one of ours does', sweeper.sweep({ 'lan|wan': true }), 1);
check('leaving the numbered section behind it', uci.get('firewall', 'bmz_8', 'dest'), 'wan');
check('and the old one gone', uci.get('firewall', oldSection), null);

sweeper.sweep({});

// And the case that actually happens on a router. A stock OpenWrt ships a
// `lan -> wan` forwarding of its own, and the module older than 3.4.0 wrote its
// `bm[fd]<slot>_<n>` across the same pair without asking whether anything
// covered it - so the legacy sections a real router carries are exactly the ones
// whose pair somebody else already forwards, and this half writes no `bmz_N` for
// a covered pair. Counting only our own rows as cover, the sweep waited for a
// section that is never written and removed nothing, ever - the same "read as
// cover, so nothing of ours appears, so nothing is swept" chain this release
// moved off the legacy branch and onto the foreign one.
uci.set('firewall', 'stockforward', 'forwarding');
uci.set('firewall', 'stockforward', 'src', 'lan');
uci.set('firewall', 'stockforward', 'dest', 'wan');

uci.set('firewall', oldSection, 'forwarding');
uci.set('firewall', oldSection, 'src', 'lan');
uci.set('firewall', oldSection, 'dest', 'wan');

check('with nothing of ours across that pair, not even the old section is a row',
	length(prepare.forwardings().rows), 0);
check('and the pair reads as covered by somebody else',
	prepare.forwardings().pairs['lan|wan'].ours, false);

check('the old section is swept against that cover too', sweeper.sweep({}), 1);
check('and it really is gone', uci.get('firewall', oldSection), null);
check('while the section covering the pair is untouched',
	uci.get('firewall', 'stockforward', 'dest'), 'wan');

uci.delete('firewall', 'stockforward');

// ------------------------------------------- both ends of a binding in one zone

// fw4 has no forwarding from a zone to itself, and whether traffic crosses
// inside one is that zone's own `option forward`. A pass that wrote `bmz_N`
// with src == dest would be asking fw4 for a rule it does not render, and a row
// that read `missing` for ever would be telling somebody to wait for a
// forwarding nothing was ever going to write.

uci.set('firewall', 'lanzone', 'network', [ 'lan', 'LAN_WIRED', 'WAN1' ]);

let sameZoneView = lanCtl.classify(ifaces, lanCtl.statements([ 'eth2' ]));
check('the WAN is read as being in the LAN zone', sameZoneView.byName.WAN1.zone, 'lan');

binding('inzone', { ip: '192.0.2.95', wan: 'WAN1', lan: 'lan', pref: '19013', table: '10001', when_down: 'hold' });

let sameZone = direct.plan({
	now: 1320,
	bindings: cfg.directConfigured(),
	ifaces: ifaces,
	view: sameZoneView,
	leases: lanCtl.leaseMap(),
	rules: installed,
	hold: hold,
	forwardings: prepare.forwardings(),
	memory: second.memory,
	policy: policy()
});

check('a binding inside one zone says so', row(sameZone, 'inzone').forwarding, 'same-zone');
check('and asks for no forwarding', row(sameZone, 'inzone').needsForwarding, false);

let inZonePrepared = prepare.prepareMany(
	[ { ...cfg.directBinding('inzone'), lan: 'lan' } ], sameZoneView, { defer: true });

check('preparing it writes nothing', inZonePrepared.firewall, false);
check('and reports it done rather than failed', length(inZonePrepared.prepared), 1);
// On the count, not on a slot number. `bmz_1` was the assertion here and the
// next free slot at this point is 0, so a same-zone forwarding written in error
// would have landed in `bmz_0` and this line would still have read green.
check('with no section written for a zone to itself', length(prepare.forwardings().rows), 0);

// An instance's own forwarding is not a stranger's. Counted as one, a binding
// across the same pair wrote no path of its own - and deleting the instance,
// which takes that section away without consulting the bindings, left the
// binding with a rule and no forwarding until the next pass.
uci.set('firewall', 'bmw_home_0', 'forwarding');
uci.set('firewall', 'bmw_home_0', 'src', 'lan');
uci.set('firewall', 'bmw_home_0', 'dest', 'wan');

let withInstance = prepare.forwardings();

check('an instance section is not read as a pair somebody else covers',
	exists(withInstance.pairs, 'lan|wan'), false);

uci.delete('firewall', 'bmw_home_0');

uci.delete('bm_wanbind', 'inzone');
uci.set('firewall', 'lanzone', 'network', [ 'lan', 'LAN_WIRED' ]);


// ------------------------------------------------ a WAN with no table at all
//
// WAN3 is up, addressed and healthy, and netifd is putting its routes in main.
// A rule aimed at the stamped table would find nothing there, so the binding
// would report itself bound while the address left over the default connection.

binding('shed', { ip: '192.0.2.90', wan: 'WAN3', lan: 'lan', pref: '19009', table: '10003', when_down: 'hold' });

let withShed = cfg.directConfigured();
let tabled = direct.plan({
	now: 1120,
	bindings: withShed,
	ifaces: ifaces,
	view: view,
	leases: lanCtl.leaseMap(),
	rules: installed,
	hold: hold,
	forwardings: {},
	memory: second.memory,
	policy: policy()
});

check('a WAN with no table of its own cannot carry a binding', row(tabled, 'shed').state, 'held');
says('and the row names the option that would fix it',
	row(tabled, 'shed').reason, /Set option ip4table on WAN3/);
check('the pass offers to write it', row(tabled, 'shed').needsTable, true);

uci.delete('bm_wanbind', 'shed');

// --------------------------------------------- a section that was removed
//
// desk is gone from the file. Its rule is now a rule in the band that no
// section wants, which is the definition of a stray.

uci.delete('bm_wanbind', 'desk');
let withoutDesk = cfg.directConfigured();

let withdrawn = direct.plan({
	now: 1150,
	bindings: withoutDesk,
	ifaces: ifaces,
	view: view,
	leases: lanCtl.leaseMap(),
	rules: installed,
	hold: hold,
	forwardings: {},
	memory: second.memory,
	policy: policy()
});

check('the rule of a section that has gone is withdrawn',
	ruleAt(withdrawn.remove, 19000), '192.0.2.40/32 -> 10000');
check('and the address it was holding is released to the binding behind it',
	row(withdrawn, 'twin').state, 'bound');

// desk back, for everything that follows.
binding('desk', { ip: '192.0.2.40', wan: 'WAN0', lan: 'lan', pref: '19000', table: '10000', when_down: 'hold' });
configured = cfg.directConfigured();
check('and the file is back to ten sections', length(configured), 10);

// ------------------------------------------------- a router with nowhere to hold
//
// The one case where doing nothing is the right answer. If there is no table to
// park a held address in, taking its rule away would let it out over the
// default connection - which is fallback wearing the name of hold.

let nowhere = direct.plan({
	now: 1180,
	bindings: configured,
	ifaces: ifaces,
	view: view,
	leases: lanCtl.leaseMap(),
	rules: installed,
	hold: { table: null, shared: false, reason: 'nowhere to park' },
	forwardings: {},
	memory: second.memory,
	policy: policy()
});

check('a held binding\'s priority is frozen out of the diff', nowhere.frozen['19002'], true);
check('so its rule is neither removed', ruleAt(nowhere.remove, 19002), '');
check('nor rewritten', ruleAt(nowhere.add, 19002), '');
check('the stranded-and-holding one is frozen too', nowhere.frozen['19005'], true);
check('while fallback, which needs no table, is unaffected', ruleAt(nowhere.remove, 19003), '');
check('and the bound ones are unaffected', ruleAt(nowhere.remove, 19000), '');

// ------------------------------------------- a lease file that would not read
//
// dnsmasq restarting is not every device on the LAN disappearing. Reading it as
// one would start the release grace on every MAC binding at once and, two
// minutes later, take all of them off their WANs together.

let blind = direct.plan({
	now: 1210,
	bindings: configured,
	ifaces: ifaces,
	view: view,
	leases: null,
	rules: installed,
	hold: hold,
	forwardings: {},
	memory: second.memory,
	policy: policy()
});

check('a device binding keeps the address it had', row(blind, 'lap').ip, '192.0.2.41');
check('and stays bound', row(blind, 'lap').state, 'bound');
check('and its rule is not rewritten', ruleAt(blind.add, 19001), '');
check('a binding that never had an address still has none', row(blind, 'gone').state, 'waiting');

// -------------------------------------------------- a device that went to sleep
//
// The lease is gone. The rule stays for the release grace, and then it does not.

seed('/tmp/dhcp.leases',
	'0 aa:bb:cc:dd:ee:02 198.51.100.77 roamer *\n' +
	'0 aa:bb:cc:dd:ee:04 192.0.2.40 spare *\n');

let sleeping = direct.plan({
	now: 1240,
	bindings: configured,
	ifaces: ifaces,
	view: view,
	leases: lanCtl.leaseMap(),
	rules: installed,
	hold: hold,
	forwardings: {},
	memory: second.memory,
	policy: policy()
});

check('a lease that has just gone changes nothing', row(sleeping, 'lap').state, 'bound');
check('the rule is still at the address it was last seen at', row(sleeping, 'lap').ip, '192.0.2.41');
check('and the clock on its absence started now', sleeping.memory.lap.missingSince, 1240);

let expired = direct.plan({
	now: 1240 + 121,
	bindings: configured,
	ifaces: ifaces,
	view: view,
	leases: lanCtl.leaseMap(),
	rules: installed,
	hold: hold,
	forwardings: {},
	memory: sleeping.memory,
	policy: policy()
});

check('past the grace the device is let go', row(expired, 'lap').state, 'waiting');
check('and its rule is taken off', ruleAt(expired.remove, 19001), '192.0.2.41/32 -> 10001');
says('and it is said out loud', said(expired, /has no lease for/), /lap has no lease for aa:bb:cc:dd:ee:01/);

seed('/tmp/dhcp.leases',
	'0 aa:bb:cc:dd:ee:01 192.0.2.41 laptop *\n' +
	'0 aa:bb:cc:dd:ee:02 198.51.100.77 roamer *\n' +
	'0 aa:bb:cc:dd:ee:04 192.0.2.40 spare *\n');

// ----------------------------------------------------------- a WAN coming back
//
// WAN2 is up again, so the two bindings on it change state - and each says so
// in the words its own option chose.

wansCtl.attach(busFor(router(10000, true)));
let back = wansCtl.dumpNow();
let backView = lanCtl.classify(back, lanCtl.statements([ 'eth2' ]));

let recovered = direct.plan({
	now: 1400,
	bindings: configured,
	ifaces: back,
	view: backView,
	leases: lanCtl.leaseMap(),
	rules: installed,
	hold: hold,
	forwardings: {},
	memory: second.memory,
	policy: policy()
});

check('the held one is bound', row(recovered, 'shop').state, 'bound');
check('and its rule moves off the unreachable table onto the WAN\'s',
	ruleAt(recovered.add, 19002), '192.0.2.50/32 -> 10002');
check('the fallback one is bound too', row(recovered, 'till').state, 'bound');
check('and moves off main', ruleAt(recovered.remove, 19003), '192.0.2.51/32 -> 254');
says('and the change reaches syslog', said(recovered, /shop is bound/), /192\.0\.2\.50 leaves through WAN2/);

// ---------------------------------------------------- the table a hold lives in
//
// Choosing it is the one number this file invents, so every way of getting it
// wrong is worth an assertion.

check('a table netifd is using is never blackholed',
	ruleset.holdTable([ { catchAllTable: 253 } ], [], [ { table: 253 } ]).table, 252);
check('nor is one a binding is stamped with',
	ruleset.holdTable([], [ { usable: true, enabled: true, table: 253 } ], []).table, 252);
check('the router\'s own main table is never a candidate',
	ruleset.holdTable([ { catchAllTable: 254 } ], [], []).table, 253);
check('with no instance at all there is still somewhere to park',
	ruleset.holdTable([], [], []).table, 253);
check('and it is ours to take away again', ruleset.holdTable([], [], []).shared, false);

let crowded = [];
for (let table = 244; table <= 253; table++)
	push(crowded, { table: table });

let stuck = ruleset.holdTable([], [], crowded);
check('a router with nowhere left says so', stuck.table, null);
says('in a sentence that says what happens instead',
	stuck.reason, /keeps whatever rule it already had rather than being let out/);

// ----------------------------------------------------- which rules are ours
//
// Two claims: the band, and every priority a section is stamped with. The
// second is what makes moving direct_pref_base survivable.

let mixed = [
	{ pref: 18999, cidr: '10.0.0.1/32', table: 5 },
	{ pref: 19000, cidr: '192.0.2.40/32', table: 10000 },
	{ pref: 19999, cidr: '10.0.0.2/32', table: 6 },
	{ pref: 20000, cidr: '10.0.0.3/32', table: 7 },
	{ pref: 21000, cidr: '10.0.0.4/32', table: 8 }
];

check('the band is claimed', length(ruleset.directOwned(mixed, 19000, 19999, {})), 2);
check('a stamped priority outside it is claimed too',
	length(ruleset.directOwned(mixed, 19000, 19999, { '21000': true })), 3);
check('and nothing else is', ruleAt(ruleset.directOwned(mixed, 19000, 19999, {}), 20000), '');

// ------------------------------------------------------ the two writes that
// are not ip rules.

// A forwarding is a pair of zones, not a binding. It says "traffic from here
// may go to there", which is true for every binding whose LAN and WAN sit in
// that pair - so five hundred of them need one section, not five hundred
// identical ones and five hundred commits of /etc/config/firewall.
let ready = prepare.prepare(cfg.directBinding('desk'), view, { defer: true });
check('preparing an already-tabled WAN writes only the forwarding', ready.ok, true);
check('so netifd is not disturbed', ready.network, false);
check('and fw4 is owed a reload', ready.firewall, true);

let pairs = prepare.forwardings().pairs;
check('the pair is in the file', exists(pairs, 'lan|wan'), true);
check('the forwarding runs from the LAN\'s zone', uci.get('firewall', pairs['lan|wan'].section, 'src'), 'lan');
check('to the WAN\'s', uci.get('firewall', pairs['lan|wan'].section, 'dest'), 'wan');
check('under a numbered name rather than a binding\'s', pairs['lan|wan'].section, 'bmz_0');
check('and it is not one of the old per-binding sections', pairs['lan|wan'].legacy, false);

check('a second preparation writes nothing', prepare.prepare(cfg.directBinding('desk'), view, { defer: true }).firewall, false);

// The point of the pair: another binding on the same two zones is already
// forwarded, whoever wrote the section.
binding('desk2', { ip: '192.0.2.44', wan: 'WAN0', lan: 'lan', pref: '19008', table: '10000' });
check('a second binding across the same pair writes nothing either',
	prepare.prepare(cfg.directBinding('desk2'), view, { defer: true }).firewall, false);
check('and there is still one section for it', length(prepare.forwardings().rows), 1);
uci.delete('bm_wanbind', 'desk2');

// The WAN with no ip4table: this is where the number the section is stamped
// with is finally used for something.
binding('shed', { ip: '192.0.2.90', wan: 'WAN3', lan: 'lan', pref: '19009', table: '10003', when_down: 'hold' });
let shed = prepare.prepare(cfg.directBinding('shed'), view, { defer: true });
check('a WAN with no table of its own is given the stamped one', uci.get('network', 'WAN3', 'ip4table'), '10003');
check('and netifd is owed a reload', shed.network, true);

// And the number nobody may overwrite.
binding('clash', { ip: '192.0.2.91', wan: 'WAN1', lan: 'lan', pref: '19010', table: '10099' });
let clash = prepare.prepare(cfg.directBinding('clash'), view, { defer: true });
check('a WAN already using another table is not quietly moved', clash.ok, false);
says('and the refusal says whose decision that is',
	clash.reason, /already puts its routes in table 10001 and this binding is stamped with 10099/);
check('so nothing was written', uci.get('network', 'WAN1', 'ip4table'), '10001');

// Binding an address to one of the router's own LANs writes nothing at all.
binding('inward', { ip: '192.0.2.92', wan: 'lan', lan: 'lan', pref: '19011', table: '10098' });
let inward = prepare.prepare(cfg.directBinding('inward'), view, { defer: true });
check('nothing is prepared for a binding that leaves by its own LAN', inward.ok, false);
check('and its network section is untouched', uci.get('network', 'lan', 'ip4table'), null);

uci.delete('bm_wanbind', 'shed');
uci.delete('bm_wanbind', 'clash');

// -------------------------------------------- the band a batch is told to use
//
// `direct.run` reads the band and the pools' windows off the settings and hands
// them to `prepareMany` for one reason. Dropped there, a batch numbered a WAN
// from the compiled-in default while `bind` numbered one from the configured
// base - two allocators, two answers, one router, which is the fault this
// release exists to remove. Every part of that plumbing existed and none of it
// was asserted.
//
// The item is built by hand because the reader refuses a section with no table
// - so no *pass* reaches this branch today, and what is checked here is the
// export's own contract: given a WAN with no table, take one out of the band you
// were handed. `prepareInstance` reaches the same branch from a live router,
// where a pool WAN with no `option ip4table` is the ordinary case.

// WAN3 carries the number `shed` stamped on it by now, and this branch is only
// reached by a WAN that has none - so it is put back exactly as it was.
uci.delete('network', 'WAN3', 'ip4table');

let bandedItem = { ...cfg.directBinding('desk'), id: 'banded', wan: 'WAN3', table: 0, lan: 'lan' };

let banded = prepare.prepareMany([ bandedItem ], view, {
	defer: true,
	taken: {},
	tableBase: 12000,
	tableWindows: [ { id: 'edge', from: 12000, to: 12099 } ]
});

check('the batch prepares the binding', length(banded.prepared), 1);

let bandedTable = int(uci.get('network', 'WAN3', 'ip4table'));

check('the WAN is numbered from the band the batch was given', bandedTable >= 12000, true);
check('and clear of the window a pool has reserved inside it', bandedTable > 12099, true);

uci.set('network', 'WAN3', 'ip4table', '10003');
uci.delete('bm_wanbind', 'inward');

// What a sweep is for: a pair nothing needs any more, and the per-binding
// sections older releases wrote.
//
// The old ones are still forwardings and still in force, so one is only removed
// once a numbered section covers the same pair. Removing it first would be a
// hole in the router's connectivity opened by an upgrade.
uci.set('firewall', 'bmd_ghost', 'forwarding');
uci.set('firewall', 'bmd_ghost', 'src', 'lan');
uci.set('firewall', 'bmd_ghost', 'dest', 'wan');
uci.set('firewall', 'bmd_old', 'forwarding');
uci.set('firewall', 'bmd_old', 'src', 'guest');
uci.set('firewall', 'bmd_old', 'dest', 'wan');

check('the old section covers its pair', prepare.forwardings().pairs['guest|wan'].legacy, true);

// Every binding above leaves by a WAN in the `wan` zone from a LAN in the `lan`
// zone, so all of them - including the one with no routing table of its own -
// are covered by the one numbered section. That is the whole point of keying a
// forwarding on the pair.
check('one section covers every binding written so far', length(prepare.forwardings().rows), 3);

// `lan -> wan` is wanted and covered by a numbered section, so the old
// per-binding one for it goes; `guest -> wan` is wanted and covered only by an
// old section, so that one stays until a numbered one takes it over.
check('the sweep takes the superseded section and nothing else',
	sweeper.sweep({ 'lan|wan': true, 'guest|wan': true }), 1);
check('the superseded per-binding section is gone', uci.get('firewall', 'bmd_ghost'), null);
check('while the pair only an old section covers is kept', uci.get('firewall', 'bmd_old', 'dest'), 'wan');
check('and the numbered one stays', uci.get('firewall', 'bmz_0', 'dest'), 'wan');

// And a pair nothing wants at all goes, old section or new.
check('a pair nothing needs is swept', sweeper.sweep({ 'lan|wan': true }), 1);
check('the old section for it is gone', uci.get('firewall', 'bmd_old'), null);


// --------------------------------------------------- and then a real pass
//
// Everything above is `plan()`, which is pure. This is `run()`, which is the
// same plan carried out against a kernel that stores what it is given - so the
// question here is not what was decided but what the router holds afterwards,
// which is the only question that matters to somebody whose traffic is going
// the wrong way.

rtnl.setRules([]);
rtnl.setRulesReadable(true);

let live = direct.run({ bus: busFor(router(10000, false)), now: 1500 });
check('a pass over a readable router works', live.ok, true);
check('and writes the rules it planned', live.added > 0, true);

let landed = rtnl.kernelRules();
check('which the kernel is holding afterwards', length(landed) == live.added, true);

// The one thing a real kernel will not be asked to do, and the whole reason
// the read-back exists: accept every write, report nothing wrong, and hold
// none of it. On a router that is an older module sweeping this band every two
// seconds, and from inside one pass it is indistinguishable from a socket that
// never carried the message.
rtnl.setRules([]);
rtnl.setDropAdds(true);
let unheld = direct.run({ bus: busFor(router(10000, false)), now: 1600 });
check('a pass whose writes are accepted and dropped still reports ok', unheld.ok, true);
check('but says how many of them the kernel is not holding', unheld.unverified, unheld.added);
check('and the router really is not holding them', length(rtnl.kernelRules()), 0);
rtnl.setDropAdds(false);

// ------------------------------------------------- no answer means change nothing
//
// A busy or missing netlink socket. A pass that treated that as "this router
// has no rules" would write every binding again on every tick - and, worse,
// would first read every rule already there as a stray and remove it.

rtnl.setRules(landed);
rtnl.setRulesReadable(false);

let refused = direct.run({ bus: busFor(router(10000, false)), now: 1700 });
check('a pass that could not read the rules changes nothing', refused.ok, false);
says('and says which read failed', refused.reason, /ip rules could not be read/);

rtnl.setRulesReadable(true);
check('so the rules already on the router are untouched', length(rtnl.kernelRules()), length(landed));

rtnl.setRulesReadable(false);
check('and a pass with no netifd changes nothing either', direct.run({ bus: null, now: 1700 }).ok, false);
rtnl.setRulesReadable(true);
check('nothing was removed by either', length(rtnl.kernelRules()), length(landed));

// ------------------------------- a zone pair 2.4.x wrote that has no meaning
//
// The same-zone verdict reached two of the three places that decide about a pair
// of zones - `forwardingState` and `prepareMany` - and not the third: the set a
// pass keeps. So a router upgraded from 2.4.x still carrying a `bmz_N` whose
// `src` equals its `dest` had that pair held in `keep` for ever, and `sweep()`
// removes only what nothing claims. On a zone with `option forward 'REJECT'`
// that section is an intra-zone accept this daemon denies having written.

uci.set('firewall', 'lanzone', 'network', [ 'lan', 'LAN_WIRED', 'WAN1' ]);
uci.set('firewall', 'bmz_7', 'forwarding');
uci.set('firewall', 'bmz_7', 'src', 'lan');
uci.set('firewall', 'bmz_7', 'dest', 'lan');

binding('withinzone', { ip: '192.0.2.96', wan: 'WAN1', lan: 'lan', pref: '19014', table: '10001', when_down: 'hold' });

direct.run({ bus: busFor(router(10000, false)), now: 1800 });

check('a pass sweeps the zone-to-itself section an upgrade left behind',
	uci.get('firewall', 'bmz_7'), null);

uci.delete('bm_wanbind', 'withinzone');
uci.set('firewall', 'lanzone', 'network', [ 'lan', 'LAN_WIRED' ]);

// --------------------------------------- a write to flash that does not land
//
// `PREPARE_RETRY` was written for exactly this and never saw it. `prepareMany`
// pushes every id onto `prepared` before it commits, so a full overlay or a
// read-only /etc comes back with `ok: false`, a reason, and an EMPTY `failed`
// list - and `run()` read only `failed`. Nothing was said, and the throttle was
// cleared for the very bindings that had not been written, so the whole batch was
// tried again on the next tick: a router rewriting /etc/config/network every
// thirty seconds, for ever, with nothing in the log saying why.

binding('shed', { ip: '192.0.2.90', wan: 'WAN3', lan: 'lan', pref: '19009', table: '10003', when_down: 'hold' });
uci.delete('network', 'WAN3', 'ip4table');

uciLib.failCommit('network');
uciLib.resetCounters();

logcap.start();

direct.run({ bus: busFor(router(10000, false)), now: 2000 });

let firstTry = uciLib.commits('network');

check('a pass tries to give the WAN a table of its own', firstTry > 0, true);
check('and the write did not land', uci.get('network', 'WAN3', 'ip4table'), null);

// And it SAYS so. `prepareMany` pushes every id onto `prepared` before it
// commits, so a failed commit came back with an empty `failed` list and the
// per-binding `err` above said nothing at all - the row stuck on `needsTable`
// with no reason anywhere. The batch's own sentence is the only thing that
// names what went wrong, and until now nothing in the suite could read it.
says('and the refused commit is said at error level',
	logcap.find(/bm-agent: error /), /could not be written to \/etc\/config\/network/);

logcap.stop();

direct.run({ bus: busFor(router(10000, false)), now: 2030 });

check('the pass after it does not try again', uciLib.commits('network'), firstTry);

// While one past the retry interval does, which is what keeps the line above
// from being satisfied by a throttle that never lifts.
direct.run({ bus: busFor(router(10000, false)), now: 2400 });

check('and one past the retry interval does', uciLib.commits('network') > firstTry, true);

uciLib.failCommit('network', false);
uci.set('network', 'WAN3', 'ip4table', '10003');
uci.delete('bm_wanbind', 'shed');

// ------------------------------------------- raising a lease ceiling, upwards
//
// T63 moved this onto `bm.api.dnsmasq.raiseLimits`, behind
// `ctl/instance_set.raiseDhcpCeilings` (O108), and every line below is the parity
// witness for that swap: the flat `prepare.raiseDhcpLimits` these assertions were
// written against is gone.
//
// `raiseDhcpLimits` is opt-in and its whole name is a promise. It read an absent
// `limit` or `dhcpleasemax` as no ceiling at all and wrote whatever it was asked
// for - but `dnsmasq.init` reads `config_get limit "$cfg" limit 150`, so a
// section with no option has been handing out 150 addresses all along. Asked for
// forty, on the router that has neither option, it wrote forty into both and
// restarted dnsmasq: a LAN that had been serving 150 clients started refusing
// leases above forty, and the global ceiling took every other LAN down with it.

let restarts = [];

prepare.attachSystem((command, timeout) => {
	push(restarts, command);
	return 0;
});

uci.set('dhcp', 'plain', 'dhcp');
uci.set('dhcp', 'plain', 'interface', 'plain');
uci.set('dhcp', 'dnsmasqcfg', 'dnsmasq');
uci.set('network', 'plain', 'interface');

let lowered = setCtl.raiseDhcpCeilings('plain', 40);

check('a ceiling below what dnsmasq already gives is not written', lowered.wrote, false);
check('and the call still reports success', lowered.ok, true);
check('the section keeps its absent limit', uci.get('dhcp', 'plain', 'limit'), null);
check('and the router-wide ceiling is untouched',
	uci.get('dhcp', 'dnsmasqcfg', 'dhcpleasemax'), null);

// A real raise writes both and restarts, which is what keeps the lines above
// from being satisfied by a function that does nothing at all.
//
// The count is asserted as a delta. `restarts` is shared and the no-op call above
// has already pushed one entry into it, so `length(restarts) > 0` was true before
// this call ran - and the write path's own restart, which is what leaves dnsmasq
// enforcing the old ceilings when it is missing, had no assertion at all.
let beforeRaise = length(restarts);
let raised = setCtl.raiseDhcpCeilings('plain', 400);

check('a ceiling above it is written', raised.wrote, true);
check('into the LAN\'s own section', uci.get('dhcp', 'plain', 'limit'), '400');
check('and into the router-wide one', uci.get('dhcp', 'dnsmasqcfg', 'dhcpleasemax'), '400');
check('with dnsmasq restarted for it', length(restarts), beforeRaise + 1);

// And asked a second time, with the file already right, it restarts rather than
// answering done from the file alone. A first press that wrote the numbers and
// could not restart leaves the file right and the running process wrong; the
// early return then cleared the capacity row and stopped offering the fix while
// the ceiling in force was still the old one. The request is explicit either way
// - nothing on a pass reaches this - so acting on it is what was asked for.
let again = length(restarts);
let asked = setCtl.raiseDhcpCeilings('plain', 400);

check('a second ask writes nothing', asked.wrote, false);
check('and still restarts dnsmasq', length(restarts), again + 1);
check('reporting success', asked.ok, true);

uci.delete('dhcp', 'plain');
uci.delete('dhcp', 'dnsmasqcfg');
uci.delete('network', 'plain');

report();
