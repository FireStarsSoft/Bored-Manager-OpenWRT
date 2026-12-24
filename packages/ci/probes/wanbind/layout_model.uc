// The classifier and the LAN finder, asked with no router under them.
//
// WHAT THIS ASKS THAT `packages/ci/probes/wanbind-layout.uc` DOES NOT. That one
// drives `bm.wanbind.layout` end to end against the router that proved the old
// answer wrong - two LANs, one carrying `option gateway` because a second box
// sits on it, four DHCP uplinks, every LAN address in space outside RFC 1918 (public on the real router) - and it is the
// parity witness: every sentence it asserted before T54 it still asserts,
// through the same entry points. It needs a uci cursor and a fake ubus to do
// it. This one asks `bm.wanbind.model.layout` and `model.layout_lan` DIRECTLY:
//
//   THEY ARE PURE. No cursor, no netlink, no bus, no fake is attached in this
//   file. `weigh()` is the function every sentence on every surface comes out
//   of, and until T54 the only way to reach it was through a list, through
//   `classify`, through `read`, through a bus.
//   ONE INTERFACE AT A TIME. The end-to-end road can only ask about a router;
//   this can ask what ONE statement is worth, which is the arithmetic the
//   gateway regression was hiding in.
//   THE EVIDENCE AS TEXT. The sentences reach LuCI, `bmwan` and the app. They
//   are asserted here as strings, because a classifier that is right and mute
//   is a support call.
//
// AND ONE THING THAT CHANGED AT T54, PINNED RATHER THAN LEFT TO BE NOTICED:
// `weigh` reads its CIDR through `bm.lib.ipv4.network` now, where it read
// `wanbind/wans.uc`'s copy before. The lib trims and the old copy did not, so a
// netifd address arriving with whitespace used to produce no CIDR at all - a
// LAN that carried no subnet, so `lanFor` found nothing on it and a binding
// behind it got its rule and no forwarding. It produces the subnet now. The
// four-digit-octet difference between the two copies is unreachable from here
// (netifd does not write `0010.0.0.1`) and is asserted where it lives, in
// `packages/ci/probes/lib-ipv4.uc:113-125`.

import * as layout from 'bm.wanbind.model.layout';
import * as lan from 'bm.wanbind.model.layout_lan';

import { check, report, says } from 'probe';

/** A normalised interface, the shape `model/wans.normalise` makes. */
function ifaceOf(name, proto, device, addr, mask) {
	return {
		name: name,
		proto: proto,
		device: device,
		l3Device: device,
		up: true,
		pending: false,
		ipv4: addr ? { addr: addr, mask: mask } : null,
		uptime: 600,
		errorCode: '',
		table: null
	};
}

/** The evidence as one string, so a probe can ask whether it was said. */
function told(list) {
	return type(list) == 'array' ? join(' | ', list) : '';
}

/** A classified view out of `[name, role, cidr]` rows - what `lanFor` reads. */
function viewOf(rows) {
	let byName = {};
	let list = [];

	for (let row in rows) {
		let one = { name: row[0], role: row[1], cidr: row[2], device: row[0], zone: '', zoneMasquerades: false,
			lanEvidence: [], uplinkEvidence: [] };
		byName[one.name] = one;
		push(list, one);
	}

	return { byName: byName, list: list, stated: true };
}

// =========================================================================
// deviceMatches: what a firewall zone's `list device` entry claims
// =========================================================================

check('a plain entry claims exactly its own netdev', layout.deviceMatches('eth1', 'eth1'), true);
check('and nothing else', layout.deviceMatches('eth1', 'eth1.101'), false);
check('a trailing star claims the netdevs under it', layout.deviceMatches('pppoe-*', 'pppoe-wan1'), true);
check('A TRAILING PLUS DOES TOO - it is fw4-s own spelling and what bm-pppoe-pool writes',
	layout.deviceMatches('pppoe-fpt+', 'pppoe-fpt3'), true);
// THE `!` GUARD IS BELT AND BRACES, and this says so rather than pretending
// otherwise. On every netdev name the kernel can produce the comparison below
// would answer false anyway - `!eth1` is not `eth1`, and `!pppoe-` is not a
// prefix of `pppoe-wan1`. The one input that tells the guard from its absence
// is an entry matching itself, and that is the line the teeth case plants at.
check('a zone that excludes a netdev does not claim it', layout.deviceMatches('!eth1', 'eth1'), false);
check('nor does an excluded pattern', layout.deviceMatches('!pppoe-*', 'pppoe-wan1'), false);
check('and an exclusion is read as an exclusion, not as a name that starts with a bang',
	layout.deviceMatches('!eth1', '!eth1'), false);
check('an empty entry claims nothing', layout.deviceMatches('', 'eth1'), false);
check('and a bare star claims nothing rather than everything', layout.deviceMatches('*', 'eth1'), false);

// =========================================================================
// devicesOf: the netdevs an interface answers to
// =========================================================================

check('both the netdev and the l3 device are offered to a zone',
	join(',', layout.devicesOf({ device: 'eth1', l3Device: 'br-lan' })), 'eth1,br-lan');
check('in that order, because a zone is likelier to name the port',
	layout.devicesOf({ device: 'eth1', l3Device: 'br-lan' })[0], 'eth1');
check('one name when they are the same, not two',
	length(layout.devicesOf({ device: 'eth1', l3Device: 'eth1' })), 1);
check('and an interface with no device answers to nothing',
	length(layout.devicesOf({ device: '', l3Device: null })), 0);

// =========================================================================
// zoneFor: which firewall zone an interface sits in
// =========================================================================

let zones = layout.stated({
	zones: [
		{ name: 'lan', networks: [ 'lan' ], devices: [] },
		{ name: 'wan', networks: [ 'wan' ], devices: [ 'eth2', 'pppoe-*' ] }
	]
});

check('a zone that names the interface by `list network` owns it',
	layout.zoneFor(zones, 'lan', [ 'br-lan' ]), 'lan');
check('A ZONE THAT NAMES ONLY THE NETDEV OWNS IT TOO - without this a LAN on a VLAN is in no zone',
	layout.zoneFor(zones, 'guest', [ 'eth2' ]), 'wan');
check('and by a pattern', layout.zoneFor(zones, 'session', [ 'pppoe-wan7' ]), 'wan');
check('an interface nothing claims is in no zone', layout.zoneFor(zones, 'guest', [ 'eth9' ]), '');

// `list network` answers FIRST, because it is a statement about this interface
// rather than about the wire underneath it.
let both = layout.stated({
	zones: [
		{ name: 'by-device', networks: [], devices: [ 'eth3' ] },
		{ name: 'by-network', networks: [ 'guest' ], devices: [] }
	]
});
check('the network reading wins over the device reading, whatever the file order',
	layout.zoneFor(both, 'guest', [ 'eth3' ]), 'by-network');

check('a zone name a sentence can quote is quoted', layout.zonePhrase('wan'), 'zone wan');
check('and one it cannot is described instead', layout.zonePhrase('wan zone;drop'),
	'a firewall zone with an unsupported name');

// =========================================================================
// stated: one reading of the router, whatever arrived
// =========================================================================

let empty = layout.stated(null);
check('a reading built from nothing has no zones', length(empty.zones), 0);
check('and nobody masquerading', empty.anyMasquerade, false);
check('and says the router was not read', empty.read, false);
check('a reading that says it was read says so', layout.stated({ read: true }).read, true);
check('masquerading anywhere is `true` and nothing else',
	layout.stated({ anyMasquerade: 'yes' }).anyMasquerade, false);
check('route devices that are not a list are no route devices',
	length(layout.stated({ routeDevices: 'eth2' }).routeDevices), 0);

// =========================================================================
// weigh: one interface against one reading of the router
// =========================================================================

// THE THREE DECISIVE STATEMENTS.
let dialing = layout.weigh(ifaceOf('wan', 'pppoe', 'pppoe-wan', '100.64.3.9', 22),
	layout.stated({ read: true }));
check('an interface that dials is an uplink, on that alone', dialing.role, 'uplink');
says('and says why in the words the app says them in', told(dialing.uplinkEvidence),
	/runs pppoe, so this router is a client of the network on the other side of it/);

let leaves = layout.weigh(ifaceOf('wan2', 'static', 'eth2', '203.0.113.2', 24),
	layout.stated({ read: true, routeDevices: [ 'eth2' ] }));
check('an interface the default route leaves by is an uplink, on that alone', leaves.role, 'uplink');
says('and that is the one statement here that is not an inference',
	told(leaves.uplinkEvidence), /the router's default route leaves by it/);

let serving = layout.weigh(ifaceOf('lan', 'static', 'br-lan', '192.0.2.1', 24),
	layout.stated({ read: true, dhcp: { lan: 'serving' } }));
check('an interface handing out DHCP leases is a LAN, on that alone', serving.role, 'lan');
says('and says so', told(serving.lanEvidence), /has it handing out DHCP leases/);

// TWO DECISIVE STATEMENTS POINTING OPPOSITE WAYS IS A REAL ROUTER, and the
// answer is said out loud rather than settled by arithmetic.
let downstream = layout.weigh(ifaceOf('lan', 'dhcp', 'eth3', '10.0.0.2', 24),
	layout.stated({ read: true, dhcp: { lan: 'serving' } }));
check('an interface that both takes leases and hands them out is unclear, not guessed',
	downstream.role, 'unclear');

// THE REGRESSION THIS FILE EXISTS FOR. `option gateway` is a tie-breaker and
// may not overturn a decisive statement - the user's own LAN_WIRED.
let wired = layout.weigh(ifaceOf('LAN_WIRED', 'static', 'br-lan', '192.0.2.1', 24),
	layout.stated({
		read: true,
		dhcp: { LAN_WIRED: 'serving' },
		gateway: { LAN_WIRED: true },
		routeDevices: [ 'eth2' ]
	}));
check('A LAN WITH `option gateway` ON IT IS STILL A LAN - the sentence the user was refused with',
	wired.role, 'lan');
says('the gateway is still recorded as evidence, on the other side',
	told(wired.uplinkEvidence), /gives it a default gateway/);
check('and the subnet is read off the address', wired.cidr, '192.0.2.0/24');

// THE TIE-BREAKERS, one at a time, each against an interface no decisive
// statement touches - so the role is the tie-breaker's own answer.
let quiet = layout.stated({ read: true, anyMasquerade: true,
	zones: [ { name: 'lan', networks: [ 'guest' ], devices: [] } ],
	masquerading: { lan: false } });
check('a zone that does not masquerade while another does is a LAN reading',
	layout.weigh(ifaceOf('guest', 'static', 'br-guest', '10.1.0.1', 24), quiet).role, 'lan');
check('on a router where NOTHING masquerades it says nothing at all',
	layout.weigh(ifaceOf('guest', 'static', 'br-guest', '10.1.0.1', 24),
		layout.stated({ read: true,
			zones: [ { name: 'lan', networks: [ 'guest' ], devices: [] } ],
			masquerading: { lan: false } })).role,
	'unclear');

let masq = layout.stated({ read: true, anyMasquerade: true,
	zones: [ { name: 'wan', networks: [ 'guest' ], devices: [] } ],
	masquerading: { wan: true } });
let masqVerdict = layout.weigh(ifaceOf('guest', 'static', 'eth7', '10.1.0.1', 24), masq);
check('a zone that masquerades is an uplink reading', masqVerdict.role, 'uplink');
check('and the zone is reported with it', masqVerdict.zone, 'wan');
check('as is the fact that it masquerades', masqVerdict.zoneMasquerades, true);

check('`option ip6assign` delegates a prefix downstream, which only a LAN does',
	layout.weigh(ifaceOf('guest', 'static', 'br-guest', '10.1.0.1', 24),
		layout.stated({ read: true, ip6assign: { guest: true } })).role, 'lan');
check('a dnsmasq section that merely names it is a weaker LAN reading',
	layout.weigh(ifaceOf('guest', 'static', 'br-guest', '10.1.0.1', 24),
		layout.stated({ read: true, dhcp: { guest: 'named' } })).role, 'lan');
check('the one naming it with `option ignore` is an uplink reading, as a WAN-s is',
	layout.weigh(ifaceOf('guest', 'static', 'br-guest', '10.1.0.1', 24),
		layout.stated({ read: true, dhcp: { guest: 'ignored' } })).role, 'uplink');
check('an interface nothing on the router says anything about is unclear',
	layout.weigh(ifaceOf('guest', 'static', 'br-guest', '10.1.0.1', 24),
		layout.stated({ read: true })).role, 'unclear');

// THE ARITHMETIC OF THE TIE-BREAKERS, which is the whole point of the small
// numbers: several weak facts agreeing outweigh one, and the count is exact.
// `option gateway` is worth two, and a quiet zone plus an ip6assign is worth
// two as well - so those three facts TIE, and a tie is said out loud.
let twoEach = layout.weigh(ifaceOf('guest', 'static', 'br-guest', '10.1.0.1', 24),
	layout.stated({ read: true, anyMasquerade: true,
		zones: [ { name: 'lan', networks: [ 'guest' ], devices: [] } ],
		masquerading: { lan: false },
		ip6assign: { guest: true },
		gateway: { guest: true } }));
check('a quiet zone plus an ip6assign exactly TIES one `option gateway`, and a tie is unclear',
	twoEach.role, 'unclear');
check('with both sides of it said', length(twoEach.lanEvidence), 2);
check('and the gateway named on the other', length(twoEach.uplinkEvidence), 1);

check('one more LAN tie-breaker and the gateway is outweighed',
	layout.weigh(ifaceOf('guest', 'static', 'br-guest', '10.1.0.1', 24),
		layout.stated({ read: true, anyMasquerade: true,
			zones: [ { name: 'lan', networks: [ 'guest' ], devices: [] } ],
			masquerading: { lan: false },
			ip6assign: { guest: true },
			dhcp: { guest: 'named' },
			gateway: { guest: true } })).role,
	'lan');

// THE CIDR. The l3 device is what a route is written against; the address is
// what a LAN is found by.
let bridged = layout.weigh({ name: 'lan', proto: 'static', device: 'eth0', l3Device: 'br-lan',
	ipv4: { addr: '10.0.0.1', mask: 24 } }, layout.stated({ read: true }));
check('the l3 device is the one a route can be written against', bridged.device, 'br-lan');
check('an interface with no address carries no subnet',
	layout.weigh(ifaceOf('lan', 'static', 'br-lan', null, 0), layout.stated({ read: true })).cidr, '');
check('the subnet is the network address, not the router-s own', bridged.cidr, '10.0.0.0/24');
check('A NETIFD ADDRESS WITH WHITESPACE NOW CARRIES ITS SUBNET, where the pre-T54 copy gave none',
	layout.weigh({ name: 'lan', proto: 'static', device: 'br-lan', l3Device: 'br-lan',
		ipv4: { addr: ' 10.0.0.1 ', mask: 24 } }, layout.stated({ read: true })).cidr,
	'10.0.0.0/24');

// =========================================================================
// classify: every interface in one sample
// =========================================================================

let view = layout.classify([
	ifaceOf('loopback', 'static', 'lo', '127.0.0.1', 8),
	ifaceOf('lan', 'static', 'br-lan', '192.0.2.1', 24),
	ifaceOf('wan', 'pppoe', 'pppoe-wan', '100.64.3.9', 22),
	'eth9',
	ifaceOf('', 'static', 'eth8', '10.4.0.1', 24)
], layout.stated({ read: true, dhcp: { lan: 'serving' } }));

check('loopback is never classified - it is not a side of the router', view.byName.loopback ?? null, null);
check('an entry that is not an object is skipped', 'eth9' in keys(view.byName), false);
check('and one with no name', '' in keys(view.byName), false);
check('what is left is classified', length(view.list), 2);
check('the LAN', view.byName.lan.role, 'lan');
check('the uplink', view.byName.wan.role, 'uplink');
check('and the list is in the order netifd gave them', view.list[0].name, 'lan');
check('whether the router itself was read is carried through', view.stated, true);
check('and a reading nobody could take says so', layout.classify([], layout.stated({})).stated, false);
check('a sample that is not a list classifies nothing',
	length(layout.classify(null, layout.stated({ read: true })).list), 0);

// ROUTE DEVICES ARRIVE INSIDE THE READING, which is the whole of why the
// netlink answer can be written down in a fixture.
let withheld = layout.classify([ ifaceOf('wan2', 'static', 'eth2', '203.0.113.2', 24) ],
	layout.stated({ read: true, routeDevices: [ 'eth2' ] }));
check('a static uplink is found when the kernel answered', withheld.byName.wan2.role, 'uplink');
check('AND IS UNCLEAR WHEN IT DID NOT - two of the three decisive statements are left',
	layout.classify([ ifaceOf('wan2', 'static', 'eth2', '203.0.113.2', 24) ],
		layout.stated({ read: true })).byName.wan2.role, 'unclear');

// =========================================================================
// clauses: evidence read as one sentence
// =========================================================================

check('nothing said is an empty sentence', lan.clauses([]), '');
check('one clause is itself', lan.clauses([ 'it dials' ]), 'it dials');
check('two are joined by `and`', lan.clauses([ 'a', 'b' ]), 'a and b');
check('and three by commas and one `and`', lan.clauses([ 'a', 'b', 'c' ]), 'a, b and c');
check('something that is not a list says nothing', lan.clauses('a'), '');

// =========================================================================
// lanFor: which of this router's own LANs an address is behind
// =========================================================================

let simple = viewOf([
	[ 'lan', 'lan', '192.0.2.0/24' ],
	[ 'wan', 'uplink', '100.64.0.0/22' ]
]);

let found = lan.lanFor(simple, '192.0.2.10');
check('an address on a LAN is found', found.kind, 'lan');
check('and the LAN is named', found.verdict.name, 'lan');
check('an address on nothing this router has is `none`', lan.lanFor(simple, '198.51.100.7').kind, 'none');
check('an address on an uplink is not behind the router', lan.lanFor(simple, '100.64.3.9').kind, 'uplink');
check('and the uplink it is on is named', lan.lanFor(simple, '100.64.3.9').uplinks[0].name, 'wan');
check('no address at all is `none` rather than a guess', lan.lanFor(simple, '').kind, 'none');
check('and so is a view with nothing in it', lan.lanFor(null, '10.0.0.1').kind, 'none');

// LONGEST PREFIX WINS, the way the kernel would choose.
let carved = viewOf([
	[ 'lan', 'lan', '192.0.2.0/24' ],
	[ 'lan_small', 'lan', '192.0.2.0/25' ]
]);
check('a /25 carved out of a /24 is the more specific statement',
	lan.lanFor(carved, '192.0.2.10').verdict.name, 'lan_small');
check('and both are reported, longest first', lan.lanFor(carved, '192.0.2.10').matches[1].name, 'lan');

// TWO LANS OF THE SAME WIDTH IS NOT GUESSED AT.
let clash = viewOf([
	[ 'lan_a', 'lan', '192.0.2.0/24' ],
	[ 'lan_b', 'lan', '192.0.2.0/24' ]
]);
check('two LANs the same width both holding it is ambiguous, not a coin toss',
	lan.lanFor(clash, '192.0.2.10').kind, 'ambiguous');
check('and no verdict is handed back', lan.lanFor(clash, '192.0.2.10').verdict, null);

// AN INTERFACE THE CLASSIFIER COULD NOT PLACE IS USABLE AND WORTH SAYING.
let vague = viewOf([ [ 'mystery', 'unclear', '192.0.2.0/24' ] ]);
check('only an unclear interface carries it, so the answer is unclear',
	lan.lanFor(vague, '192.0.2.10').kind, 'unclear');
check('and it is still the verdict, because the binding can be written',
	lan.lanFor(vague, '192.0.2.10').verdict.name, 'mystery');

// A LAN IS PREFERRED OVER AN UNCLEAR INTERFACE CARRYING THE SAME SUBNET.
let mixed = viewOf([
	[ 'a_mystery', 'unclear', '192.0.2.0/25' ],
	[ 'z_lan', 'lan', '192.0.2.0/24' ]
]);
check('a LAN wins over an unclear interface even on a shorter prefix',
	lan.lanFor(mixed, '192.0.2.10').verdict.name, 'z_lan');

// THE LANS THAT WERE LOOKED IN, including one with no address at all - the
// sentence about an address that fits nowhere names them.
let addressless = viewOf([
	[ 'lan', 'lan', '192.0.2.0/24' ],
	[ 'lan_dark', 'lan', '' ]
]);
let nowhere = lan.lanFor(addressless, '198.51.100.7');
check('an address that fits nowhere still names the LANs that were looked in',
	length(nowhere.lans), 2);
check('including the one that has no subnet to look in',
	join(',', [ nowhere.lans[0].name, nowhere.lans[1].name ]), 'lan,lan_dark');

// PURITY, and no dependence on the order keys happen to be in.
check('lanFor is a function of its arguments alone',
	sprintf('%J', lan.lanFor(carved, '192.0.2.10')), sprintf('%J', lan.lanFor(carved, '192.0.2.10')));
check('and weigh is too', sprintf('%J', layout.weigh(ifaceOf('lan', 'static', 'br-lan', '10.0.0.1', 24),
		layout.stated({ read: true, dhcp: { lan: 'serving' } }))),
	sprintf('%J', layout.weigh(ifaceOf('lan', 'static', 'br-lan', '10.0.0.1', 24),
		layout.stated({ read: true, dhcp: { lan: 'serving' } }))));

report();
