// What this router makes of one of its own interfaces, and every sentence
// behind the answer - weighed, not fetched.
//
// The daemon needs this because the bindings are the router's now. An instance
// is reconciled at boot and on every netifd event with nothing attached over
// SSH, so "is this interface a LAN, or the way out" has to be answerable here,
// by the package, rather than handed down by whoever happens to have the app
// open. A binding that stops working when the module is uninstalled was the
// thing the move onto the router was for.
//
// The rule is the module's, ported rather than copied: openwrt/main/direct/
// layout.ts weighs the same statements, in the same order, and words the
// evidence the same way. Both halves reach the same operator - one through the
// app, one through LuCI and `bmwan` - and two different answers about one
// interface would be worse than either answer on its own.
//
// Three statements decide, and no tie-breaker may overturn one of them:
//
//   * a `config dhcp` section actually serving an interface settles it as a
//     LAN. A router does not run a DHCP server on the interface its own address
//     came from; the stock `config dhcp 'wan'` exists precisely to switch
//     itself off with `option ignore`.
//   * carrying the main table's default route settles it as an uplink. An
//     uplink is the interface everything else leaves by - that is what the word
//     means - and this is the only statement here that is not an inference: the
//     kernel is asked over netlink and answers outright.
//   * `proto pppoe` or `proto dhcp` settles it as an uplink. A router that
//     dials, or takes a lease, on an interface is a *client* of what is beyond
//     it, and a router is not a client of its own LAN.
//
// Two decisive statements pointing opposite ways is a real router - an
// interface that both takes a lease and hands them out is a downstream router
// wired as a LAN - and the answer to it is `unclear`, said out loud rather than
// settled by arithmetic.
//
// Everything else is a tie-breaker, and `option gateway` is the reason this
// file exists. It used to weigh as heavily as anything else, and on a real
// router - LANs on 192.0.2.x and 198.51.100.x (documentation addresses for the real ones), a second box on the wired LAN, so `option gateway`
// sitting on an interface that hands out 250 leases - that one line had the LAN
// called an uplink and every address on it refused with a sentence about a
// router the operator does not have. Any interface may carry a gateway. It is
// not a statement about which side of the router the interface is on.
//
// And nothing here reads the address itself. That site runs its LANs on public space (192.0.2.x and 198.51.100.x here
// stand in for it); squatted ranges, real allocations and CGNAT
// are all ordinary, and a LAN holding one is still a LAN. Do not add a reading
// of the address.
//
// WHAT THIS FILE IS NOT
//
//   The three readers that go and ask - `defaultRouteDevices()` over netlink,
//   `statements()` over /etc/config, and `read(bus)`, which is one call to each
//   plus one to netifd - stayed in `wanbind/layout.uc`. They are I/O, and T60
//   (`wanbind/ctl/lan`) is where they land. What is left here is the decision
//   itself, which is why the whole of it can now be replayed against a router
//   written down in a probe, with no cursor, no netlink and no bus anywhere in
//   the process. That was already the point of `classify` taking `stated`
//   rather than fetching it; this file is that argument carried the rest of the
//   way.
//
//   `routeDevices` is not a third parameter. It arrives inside `stated`, where
//   `statements()` puts it and where every 2.5.0 caller already passes it - the
//   design's `classify(ifaces, statements, routeDevices)` names the three
//   inputs of the decision rather than an arity, and changing the arity would
//   have been a behaviour change with no probe asking for it.

import { arrayOr, objectOr, text } from 'bm.lib.uci_values';

// T54: `bm.lib.ipv4.network`, not `wanbind/wans.uc`'s. The two differ on two
// documented inputs - a four-digit octet, which the lib refuses and the old
// copy read, and leading or trailing whitespace, which the lib trims and the
// old copy did not (`packages/ci/probes/lib-ipv4.uc:113-125`). What reaches it
// here is one netifd address, so the reachable difference is the second one:
// `{ address: ' 10.0.0.7 ', mask: 24 }` gave `cidr: ''` before and gives
// `10.0.0.0/24` now. That is the lib's answer being right about a value nobody
// meant to have spaces in, and it is asserted rather than left to be noticed.
import { network } from 'bm.lib.ipv4';
import { matchText as match } from 'bm.lib.pattern';

// The two protocols that settle an interface on their own.
const CLIENT_PROTOS = [ 'pppoe', 'dhcp' ];

/**
 * How much each statement counts for.
 *
 * Small numbers on purpose. None of them decides an interface, which is the
 * whole correction being made here: a router is described by several weak facts
 * agreeing with each other, and the one strong-looking fact this used to rest
 * on turned out not to be a fact at all.
 */
const WEIGHT = {
	// A dnsmasq section that names it without switching itself off.
	namedByDhcp: 1,
	// The only dnsmasq section naming it sets `option ignore`, as a WAN's does.
	dhcpSwitchedOff: 1,
	// `option ip6assign`, which delegates a prefix downstream - only a LAN does.
	delegatesPrefix: 1,
	// A firewall zone that does not masquerade on a router where another does.
	quietZone: 1,
	// `option gateway`, which any interface may carry.
	gateway: 2,
	// A firewall zone that masquerades, which is what a WAN zone is for.
	masquerades: 2
};

/** Past every weight added together, for the statements that admit no argument. */
const DECISIVE = 100;

/**
 * Zone names reach sentences a person reads, and they come off the router.
 * Anything outside this is described rather than quoted.
 */
const ZONE_NAME = /^[A-Za-z0-9_-]{1,32}$/;

/**
 * Whether a zone's `list device` entry claims this netdev.
 *
 * A trailing `*` and a trailing `+` are both honoured, and a leading `!` is the
 * opposite of a claim: that is the shape routers actually carry, and a
 * half-understood pattern matching too much would put an interface into a zone
 * it is not in.
 *
 * `+` is fw4's own spelling - it rewrites a trailing `+` to `*` when it renders
 * the ruleset - and it is what bm-pppoe-pool writes, one `pppoe-<prefix>+` per
 * pool instead of one `list network` entry per session. Without it here, every
 * WAN in a pool read as being in no firewall zone, and a binding onto one was
 * refused for a reason that was not true.
 */
export function deviceMatches(entry, device) {
	if (!length(entry) || substr(entry, 0, 1) == '!')
		return false;

	let last = substr(entry, length(entry) - 1, 1);

	if (last == '*' || last == '+') {
		let prefix = substr(entry, 0, length(entry) - 1);
		return length(prefix) > 0 && substr(device, 0, length(prefix)) == prefix;
	}

	return entry == device;
};

/** The netdevs an interface answers to, in the order a zone is likely to name them. */
export function devicesOf(iface) {
	let out = [];

	for (let one in [ text(iface.device), text(iface.l3Device) ]) {
		if (length(one) && !(one in out))
			push(out, one);
	}

	return out;
};

/**
 * The firewall zone an interface sits in, by the name that zone answers to.
 *
 * A zone states its membership either way and fw4 honours both: `list network`
 * names logical interfaces, `list device` names the netdevs themselves. LuCI
 * writes the first, so the first answers first - it is a statement about *this*
 * interface rather than about the wire underneath it - and the device pass is
 * what stops a LAN on a VLAN or a plain port reading as being in no zone at
 * all, which would cost this file both of its zone readings at once.
 */
export function zoneFor(said, name, devices) {
	for (let zone in said.zones) {
		if (name in zone.networks)
			return zone.name;
	}

	for (let zone in said.zones) {
		for (let entry in zone.devices) {
			for (let device in devices) {
				if (deviceMatches(entry, device))
					return zone.name;
			}
		}
	}

	return '';
};

/** A zone named the way a sentence can quote it, or described instead. */
export function zonePhrase(zone) {
	return match(zone, ZONE_NAME) ? ('zone ' + zone) : 'a firewall zone with an unsupported name';
};

/**
 * One reading of the router, with every field the shape `weigh` expects.
 *
 * Taken out of `classify` so that `weigh` can be asked a question directly -
 * it is the function every sentence on every surface comes out of, and until
 * now the only way to reach it was through a list.
 */
export function stated(raw) {
	let one = objectOr(raw);

	return {
		zones: arrayOr(one.zones),
		masquerading: objectOr(one.masquerading),
		anyMasquerade: one.anyMasquerade === true,
		dhcp: objectOr(one.dhcp),
		gateway: objectOr(one.gateway),
		ip6assign: objectOr(one.ip6assign),
		routeDevices: arrayOr(one.routeDevices),
		read: one.read === true
	};
};

/** Compile zone membership for one classification, with no cross-call cache. */
function zoneResolver(zones) {
	let networks = {};
	let rules = [];
	let devicesSeen = {};

	for (let zone in zones) {
		// Keep zoneFor's comparison semantics for non-normalised callers.
		if (type(zone) != 'object' || type(zone.name) != 'string'
			|| type(zone.networks) != 'array' || type(zone.devices) != 'array')
			return zoneFor;
		for (let name in zone.networks) {
			if (type(name) != 'string') return zoneFor;
			if (!(name in networks)) networks[name] = zone.name;
		}
		for (let entry in zone.devices) {
			if (type(entry) != 'string') return zoneFor;
			if (!length(entry) || substr(entry, 0, 1) == '!') continue;
			let last = substr(entry, length(entry) - 1, 1);
			let prefix = last == '*' || last == '+';
			let value = prefix ? substr(entry, 0, length(entry) - 1) : entry;
			if (length(value)) push(rules, { value: value, width: length(value), prefix: prefix, zone: zone.name });
		}
	}

	return function(said, name, devices) {
		if (name in networks) return networks[name];
		let first = length(rules);
		for (let device in devices) {
			if (!(device in devicesSeen)) {
				let found = length(rules);
				for (let i = 0; i < length(rules); i++) {
					let rule = rules[i];
					if (rule.prefix ? substr(device, 0, rule.width) == rule.value : device == rule.value) {
						found = i;
						break;
					}
				}
				devicesSeen[device] = found;
			}
			if (devicesSeen[device] < first) first = devicesSeen[device];
		}
		return first < length(rules) ? rules[first].zone : '';
	};
}

/** One interface weighed against one reading of the router. */
function weighWith(iface, said, resolveZone) {
	let lanEvidence = [];
	let uplinkEvidence = [];
	let lanScore = 0;
	let uplinkScore = 0;

	let devices = devicesOf(iface);
	let zone = resolveZone(said, iface.name, devices);
	let zoneMasquerades = length(zone) > 0 && said.masquerading[zone] === true;

	if (iface.proto in CLIENT_PROTOS) {
		uplinkScore += DECISIVE;
		push(uplinkEvidence,
			'it runs ' + iface.proto + ', so this router is a client of the network on the other side of it');
	}

	let leaves = false;
	for (let device in devices) {
		if (device in said.routeDevices)
			leaves = true;
	}

	if (leaves) {
		uplinkScore += DECISIVE;
		push(uplinkEvidence, 'the router\'s default route leaves by it');
	}

	if (said.gateway[iface.name] === true) {
		uplinkScore += WEIGHT.gateway;
		push(uplinkEvidence, '/etc/config/network gives it a default gateway');
	}

	if (zoneMasquerades) {
		uplinkScore += WEIGHT.masquerades;
		push(uplinkEvidence, 'it is in ' + zonePhrase(zone) + ', which masquerades');
	}

	let dhcp = said.dhcp[iface.name];

	if (dhcp == 'serving') {
		lanScore += DECISIVE;
		push(lanEvidence, '/etc/config/dhcp has it handing out DHCP leases');
	}
	else if (dhcp == 'named') {
		lanScore += WEIGHT.namedByDhcp;
		push(lanEvidence, 'a section in /etc/config/dhcp names it and does not switch itself off');
	}
	else if (dhcp == 'ignored') {
		uplinkScore += WEIGHT.dhcpSwitchedOff;
		push(uplinkEvidence, 'the only section in /etc/config/dhcp naming it sets option ignore');
	}

	if (said.ip6assign[iface.name] === true) {
		lanScore += WEIGHT.delegatesPrefix;
		push(lanEvidence, 'it delegates an IPv6 prefix downstream (option ip6assign)');
	}

	if (length(zone) > 0 && !zoneMasquerades && said.anyMasquerade) {
		lanScore += WEIGHT.quietZone;
		push(lanEvidence,
			'it is in ' + zonePhrase(zone) + ', which does not masquerade while another zone on this router does');
	}

	// Comparing the sums alone would let one decisive fact plus a tie-breaker
	// quietly outvote the other decisive fact, which is the arithmetic this
	// whole file is a correction to.
	let role = 'unclear';

	if (uplinkScore >= DECISIVE && lanScore >= DECISIVE)
		role = 'unclear';
	else if (uplinkScore > lanScore)
		role = 'uplink';
	else if (lanScore > uplinkScore)
		role = 'lan';

	return {
		name: iface.name,
		role: role,
		cidr: iface.ipv4 ? (network(iface.ipv4.addr, iface.ipv4.mask) || '') : '',
		device: text(iface.l3Device) || text(iface.device),
		zone: zone,
		zoneMasquerades: zoneMasquerades,
		lanEvidence: lanEvidence,
		uplinkEvidence: uplinkEvidence
	};
};

/** One interface uses the original direct zone reader. */
export function weigh(iface, said) {
	return weighWith(iface, said, zoneFor);
};

/**
 * Weigh every interface in one sample against one reading of the router.
 *
 * Pure, and the statements are passed in rather than fetched, so the whole of
 * this decision can be replayed against a router written down in a probe - the
 * only way the class of mistake being fixed here stays fixed.
 */
export function classify(ifaces, said) {
	let raw = stated(said);
	let resolveZone = zoneResolver(raw.zones);
	let out = { byName: {}, list: [], stated: raw.read };

	for (let one in arrayOr(ifaces)) {
		if (type(one) != 'object')
			continue;

		let name = text(one.name);
		if (!length(name) || name == 'loopback')
			continue;

		let verdict = weighWith(one, raw, resolveZone);
		out.byName[name] = verdict;
		push(out.list, verdict);
	}

	return out;
};
