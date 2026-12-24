// What this router says about direction, and which LAN an address sits behind.
//
// T60, and the three readings `wanbind/layout.uc` kept after T54 moved the
// decision itself into `model/layout.uc` and `model/layout_lan.uc`. All three
// go and ask something, which is why they could not travel with the model:
//
//   `defaultRouteDevices()`  the kernel, over netlink. The one statement in
//                            the whole classification that is not an
//                            inference.
//   `statements()`           /etc/config/network, /etc/config/dhcp and
//                            /etc/config/firewall, read whole - the two zone
//                            readings are questions about the ROUTER rather
//                            than about any one interface.
//   `read()`                 one netifd reading weighed against the other two.
//
// And the four the design puts here with them, because `pass()` needs them and
// because they are the impure half of one decision rather than four [P9]:
// `routerView`, `leaseFor`, `lanNames` and `lanChoice`, out of
// `bm/wanbind/service.uc:3276-3523`.
//
// THREE THINGS CHANGED. Everything else is the old body.
//
//   THE ROUTE READ IS `rtnl.routes4().defaultDevices(254)`. The old body
//   opened its own `rtnl.request(RTM_GETROUTE)` and walked the dump; the
//   handle is §4.9's, is a snapshot, and is the one a pass takes ONCE and
//   hands down - so four instances and the binding half share one route dump
//   instead of asking for four. It also carries a fact the old body had and
//   `api/rtnl_routes` did not: a MULTIPATH default names no `oif` of its own,
//   so a load-balanced router read as a router with no default route at all.
//   That is trap 4 in `api/rtnl_routes.uc:60-67` now, and `defaultDevices`
//   reads the nexthops.
//
//   THE ZONES ARE fw4's, not this file's. The old `statements()` split
//   `option network` on whitespace itself and took the section name when
//   `option name` was missing. fw4 does neither: `network` and `device` are
//   PARSE_LIST options whose whole value is refused when one entry will not
//   parse, a zone with no `name` is "option 'name' is mandatory but not set",
//   and a zone that does not render is not a zone any packet ever meets. This
//   is D318 one level up - the same reading, in the same package, out of the
//   same door (`bm.api.firewall.zones`), so a LAN's zone cannot be one thing
//   to `ctl/prepare` and another to the classifier. `masq` is the one field
//   `zoneRecord` does not carry, so it is read off the same snapshot beside
//   it.
//
//   THE LEASE FILE IS `bm.api.dnsmasq.leases()`. `wanbind/leases.fromFile`
//   reads the constant `/tmp/dhcp.leases`; the api reads
//   `option leasefile` out of /etc/config/dhcp first, which is the case
//   `reconcile.uc`'s own comment calls "permanent wherever `option leasefile`
//   has been moved". `bm/wanbind/leases.uc:110-111` names T60 as where its callers
//   reshape, and this is one of them: the api answers a LeaseSet with
//   `get/byIp/page/count` where the old reader answered a flat map, so the
//   flattening is `leaseMap()` below and every caller in this package still
//   gets the map it indexes.
//
// Job R1 (T65) repointed the two flat-file imports below off the last flat
// files that still had them: `bm.wanbind.model.wans_net` for `contains`, and
// `bm.wanbind.model.leases` for `normalizeMac`. `contains`'s twin in
// `bm.lib.ipv4` reads a trimmed string where this one reads the raw one, so
// `contains(' 10.0.0.0/24 ', '10.0.0.7')` is false here and true there
// (`probes/lib-ipv4.uc:120-121`). It decides whether an address is on a LAN,
// which is a rule on the router; swapping it is a change to that answer and is
// made at T66 with the evidence in front of it. `normalizeMac` is deliberately
// narrower than `bm.lib.mac.normalizeMac` - it refuses a dash-spelled MAC -
// and moved to its new home unchanged.

import { debug } from 'bm.lib.log';

import * as rtnl from 'bm.api.rtnl';
import * as uciApi from 'bm.api.uci';
import * as firewallApi from 'bm.api.firewall';
import * as dnsmasq from 'bm.api.dnsmasq';

import { text, uciName } from 'bm.lib.uci_values';
import { replaceText as replace } from 'bm.lib.pattern';

// T32: 254 is `bm.model.bands.TABLE_MAIN`, not a literal here. The kernel's
// three reserved tables had six spellings across this package; the model has
// the one, and `check-packages.mjs`'s no-hoisting gate is why the import is
// read at the top rather than a `const` further down being reached from a
// function above it.
import * as bands from 'bm.model.bands';

import * as model from 'bm.wanbind.model.layout';
import * as lanModel from 'bm.wanbind.model.layout_lan';
import * as wansCtl from 'bm.wanbind.ctl.wans';

// Both explained in the header above.
import * as wans from 'bm.wanbind.model.wans_net';
import * as leases from 'bm.wanbind.model.leases';

const MAIN_TABLE = bands.TABLE_MAIN;

/** Options a `config dhcp` section is serving addresses with. */
const SERVING_OPTIONS = [ 'limit', 'ra', 'dhcpv6' ];

/** The strongest statement a network's dhcp sections make wins. */
const DHCP_RANK = { serving: 2, named: 1, ignored: 0 };

/** Whether UCI says anything here at all - presence, not truth. */
function present(value) {
	if (type(value) == 'int')
		return true;

	return length(text(value)) > 0;
}

/** UCI has no booleans, and every one of these means the same thing. */
function truth(value) {
	let one = lc(text(value));

	if (!length(one))
		return false;

	return !(one in [ '0', 'no', 'off', 'false', 'disabled' ]);
}

function arrayOr(value) {
	return type(value) == 'array' ? value : [];
}

function objectOr(value) {
	return type(value) == 'object' ? value : {};
}

/** The bus, forwarded to the facts store. `bmwan.uc` connects to ubus itself
 * and calls `layout.read(bus)` with no daemon in the process to have attached
 * one, so the one attach point this package has is reachable from here too. */
export function attachBus(bus) {
	return wansCtl.attach(bus);
};

/**
 * The netdevs the router's main table currently sends everything else out of.
 *
 * Asked of the kernel, which is the point: every other reading in this file is
 * a guess at this fact from the shape of /etc/config, and each of those
 * guesses has by now been wrong on somebody's router. Not asked of netifd -
 * unlike every other question this package puts to it - because netifd knows
 * the routes netifd installed, and the kernel's main table is the sum of those
 * and everything else, which is what traffic actually follows.
 *
 * An empty list on failure rather than null, and deliberately so. This is a
 * tie-breaker's worth of silence, not an instruction to change nothing: the
 * two other decisive statements still settle every interface a stock router
 * has, and a classifier that refused to answer because netlink was busy would
 * take the create gate down with it.
 *
 * `set` is a `RouteSet` a caller already has - the pass takes one for the whole
 * pass and hands it down. Without one this takes its own, which is what every
 * door that asks a single question does.
 */
export function defaultRouteDevices(set) {
	let routes = (type(set) == 'object' && type(set.defaultDevices) == 'function')
		? set : rtnl.routes4();

	if (routes === null) {
		debug('cannot read the router\'s routes, so nothing is said about which way out it takes');

		return [];
	}

	return routes.defaultDevices(MAIN_TABLE);
};

/**
 * A zone's `network` list as `model/layout.zoneFor` reads it: plain names, and
 * only the ones that are a MEMBERSHIP.
 *
 * `api/firewall.zones()` answers `{value, invert}` per entry, because fw4 does
 * - `parse_invert` splits the `!` off (`firewall4-src/root/usr/share/ucode/fw4.uc:1302-1310`) and an inverted
 * entry lands in the zone's rule as a NEGATIVE match, "everything but this".
 * A negative match is not a membership, and reading one as a membership would
 * put every interface on the router into a zone that named the one it did not
 * want. The model compares plain strings, so the flattening is here rather
 * than there; the old reader split `option network` on whitespace itself and
 * would have compared an interface name against the literal `!lan`, so it
 * never matched either - by accident rather than on purpose.
 */
function memberNames(entries) {
	let out = [];

	for (let one in arrayOr(entries)) {
		if (type(one) != 'object' || one.invert === true)
			continue;

		let name = text(one.value);

		if (length(name) && !(name in out))
			push(out, name);
	}

	return out;
}

/**
 * And a zone's `device` list, in the spelling `model/layout.deviceMatches`
 * takes: a name, or a prefix with its `+` back on.
 *
 * `api/firewall_fw4.fw4Device` has already parsed each entry into
 * `{kind, value, invert}` - `exact`, `prefix` with the `+` stripped, or `none`
 * for a bare `+`, which names no device at all - so this puts the wildcard
 * back rather than re-parsing. Inverted entries are dropped for `memberNames`'
 * reason; a `none` is dropped because fw4 matches nothing with it.
 */
function memberDevices(entries) {
	let out = [];

	for (let one in arrayOr(entries)) {
		if (type(one) != 'object' || one.invert === true)
			continue;

		let value = text(one.value);

		if (!length(value))
			continue;

		let spelled = (one.kind == 'prefix') ? (value + '+')
			: ((one.kind == 'exact') ? value : '');

		if (length(spelled) && !(spelled in out))
			push(out, spelled);
	}

	return out;
}

/**
 * The zones as fw4 renders them, and which of them masquerade.
 *
 * `null` for a `/etc/config/firewall` that would not load, which is not the
 * same as a router with no zones and must not read as one: an interface in no
 * zone is an interface a forwarding cannot be written from, and answering that
 * about a file nobody could open would refuse every binding on the router.
 */
function zoneStatements(captured) {
	let rendered = firewallApi.zones();

	if (rendered === null)
		return null;

	let snap = uciApi.snapshot('firewall');
	if (type(captured) == 'object') captured.firewall = snap;
	let masqOf = {};

	if (snap.read === true) {
		for (let one in snap.sections) {
			if (one.type == 'zone')
				masqOf[one.name] = truth(objectOr(one.options).masq);
		}
	}

	let zones = [];
	let masquerading = {};
	let anyMasquerade = false;

	for (let one in rendered) {
		// A zone fw4 drops is not a zone any packet ever meets, so it states
		// nothing about any interface. The old reader counted it, which meant
		// an interface whose only zone was disabled read as zoned - and a
		// forwarding was then written from a zone that does not exist.
		if (one.renders !== true)
			continue;

		push(zones, {
			name: one.name,
			networks: memberNames(one.networks),
			devices: memberDevices(one.devices)
		});

		// Sections in file order, so the zone an interface is placed in is the
		// first one that claims it - but masquerading is answered by name, and
		// two sections can only share a name by mistake. The safe reading of
		// that mistake is that a name any copy of which masquerades
		// masquerades.
		let masq = (masqOf[one.section] === true);

		masquerading[one.name] = (masquerading[one.name] === true) || masq;

		if (masq)
			anyMasquerade = true;
	}

	return { zones: zones, masquerading: masquerading, anyMasquerade: anyMasquerade };
}

/**
 * Everything /etc/config and the kernel state about direction, read once.
 *
 * Read whole rather than per interface, because the two zone readings are
 * questions about the router - "does anything on this router masquerade" is
 * what makes a quiet zone mean anything at all - and asking them again for
 * every interface would answer them differently as the file changed underneath
 * a pass.
 *
 * `routeDevices` may be passed in by a caller that has already asked the
 * kernel, and is asked for here when it is not. The probe passes it: netlink
 * is the one fact in here that cannot be written down in a fixture, and the
 * router that started all of this is worth being able to replay.
 *
 * `read` IS "SOMEBODY ASKED THE ROUTER AND IT ANSWERED", and it is now the
 * three packages rather than one cursor. The old body set it the moment
 * `cursor()` handed something back, which is a fact about libuci and not about
 * this router; three snapshots have no such moment, so the flag is true when
 * any of the three read and `reads` says which. The difference a surface has
 * to word differently is unchanged - "the router says nothing about this
 * interface" against "nobody asked the router" - because only a router that
 * answered none of the three is the second one.
 */
export function statements(routeDevices, captured) {
	let said = {
		zones: [],
		masquerading: {},
		anyMasquerade: false,
		dhcp: {},
		gateway: {},
		ip6assign: {},
		routeDevices: type(routeDevices) == 'array' ? routeDevices : defaultRouteDevices(null),
		reads: { network: false, dhcp: false, firewall: false },
		read: false
	};

	let network = uciApi.snapshot('network');
	if (type(captured) == 'object') captured.network = network;

	if (network.read === true) {
		said.reads.network = true;

		for (let one in network.sections) {
			if (one.type != 'interface')
				continue;

			let name = text(one.name);

			if (!length(name))
				continue;

			let options = objectOr(one.options);

			if (present(options.gateway))
				said.gateway[name] = true;

			if (present(options.ip6assign))
				said.ip6assign[name] = true;
		}
	}
	else {
		debug('cannot read /etc/config/network: ' + text(network.reason));
	}

	let dhcp = uciApi.snapshot('dhcp');
	if (type(captured) == 'object') captured.dhcp = dhcp;

	if (dhcp.read === true) {
		said.reads.dhcp = true;

		for (let one in dhcp.sections) {
			if (one.type != 'dhcp')
				continue;

			let options = objectOr(one.options);

			// `option interface` is what a section is really about; the
			// section name is the fallback, because a hand-written
			// `config dhcp 'guest'` sometimes leaves the option out and means
			// itself.
			let name = text(options.interface);

			if (!length(name))
				name = text(one.name);

			if (!length(name))
				continue;

			let serving = false;

			for (let option in SERVING_OPTIONS) {
				let value = text(options[option]);

				if (type(options[option]) == 'int')
					value = sprintf('%d', options[option]);

				if (length(value) && value != '0' && value != 'disabled')
					serving = true;
			}

			let statement = truth(options.ignore) ? 'ignored' : (serving ? 'serving' : 'named');

			// A second section for one network can only ever add service, so
			// the strongest statement wins: one that ignores the network
			// cannot take back what another one hands out.
			let before = said.dhcp[name];

			if (before != null && DHCP_RANK[before] >= DHCP_RANK[statement])
				continue;

			said.dhcp[name] = statement;
		}
	}
	else {
		debug('cannot read /etc/config/dhcp: ' + text(dhcp.reason));
	}

	let zoned = zoneStatements(captured);

	if (zoned !== null) {
		said.reads.firewall = true;
		said.zones = zoned.zones;
		said.masquerading = zoned.masquerading;
		said.anyMasquerade = zoned.anyMasquerade;
	}
	else {
		debug('cannot read /etc/config/firewall, so nothing is said about any zone');
	}

	said.read = said.reads.network || said.reads.dhcp || said.reads.firewall;

	return said;
};

/** "a", "a and b", "a, b and c" - evidence read as one sentence.
 * `bm.wanbind.model.layout_lan.clauses`. */
export function clauses(parts) {
	return lanModel.clauses(parts);
};

/**
 * Weigh every interface in one sample against one reading of the router.
 * `bm.wanbind.model.layout.classify`, unchanged in arity and in answer:
 * `said` still carries `routeDevices` the way `statements()` above puts it
 * there.
 */
export function classify(ifaces, said) {
	return model.classify(ifaces, said);
};

/**
 * Which of this router's own LANs an address sits on, and how sure that is.
 * `bm.wanbind.model.layout_lan.lanFor`.
 */
export function lanFor(view, ip) {
	return lanModel.lanFor(view, ip);
};

/**
 * The whole answer: what netifd has, weighed against what the router says.
 *
 * Null when netifd could not be asked, which is the rule the rest of this
 * package already follows - no answer means change nothing. An empty answer
 * would say this router has no interfaces, and every caller here would act on
 * that: the create gate would refuse every address on the router, and the
 * reconciler would read every binding as pointing at an interface that is
 * gone.
 *
 * `opts.routes` is a `RouteSet` a caller already holds; `opts.ifaces` is a
 * list it already has. Both exist so that a pass reads each fact once.
 */
export function read(opts) {
	let options = objectOr(opts);
	let ifaces = (type(options.ifaces) == 'array') ? options.ifaces : wansCtl.dumpNow();

	if (ifaces === null)
		return null;

	return classify(ifaces, statements(defaultRouteDevices(options.routes)));
};

/**
 * The classified router, read once and shared with whatever else this call
 * does.
 *
 * `bind_many` hands in the view it classified for the whole batch; a single
 * `bind` has none and reads netifd here. Null when netifd could not be asked,
 * which every reader below treats as "nothing was weighed" rather than as an
 * answer.
 */
export function routerView(ctx) {
	if (exists(ctx, 'view'))
		return ctx.view;

	if (type(ctx.live) != 'array')
		ctx.live = wansCtl.dumpNow();
	if (type(ctx.supportConfigs) != 'object') ctx.supportConfigs = {};

	ctx.view = (ctx.live === null)
		? null
		: classify(ctx.live, statements(defaultRouteDevices(ctx.routes), ctx.supportConfigs));

	return ctx.view;
};

/**
 * Every lease on the router, keyed by MAC - the shape this package indexes.
 *
 * `bm.api.dnsmasq.leases()` answers a LeaseSet, whose rows are ordered by MAC
 * and reachable through `page()`; every reader in bm-wanbind wants
 * `current[mac]`, and several of them `delete` an entry they have decided is
 * not theirs. So the set is flattened here, once, and the map handed on.
 *
 * NULL IS NOT AN EMPTY LEASE FILE and every caller is written against that: a
 * file that would not read is no information, and read as "nobody is here"
 * every owned rule becomes a stray, the fail-closed catch-all stays up, and
 * the whole LAN goes dark behind it.
 */
export function leaseMap() {
	let set = dnsmasq.leases();

	if (set === null)
		return null;

	let out = {};

	for (let one in set.page(0, set.count()))
		out[one.mac] = one;

	return out;
};

/** The lease a MAC holds right now, normalised, or nothing. */
export function leaseFor(mac, current) {
	let normalized = leases.normalizeMac(replace(text(mac), /-/g, ':'));

	if (!length(normalized))
		return { normalized: '', found: null };

	let held = (type(current) == 'object') ? current : leaseMap();

	return {
		normalized: normalized,
		found: (type(held) == 'object') ? held[normalized] : null
	};
};

/** `name (cidr)` for each verdict, for a sentence that names what was looked
 * in. */
export function lanNames(list) {
	let out = [];

	// A LAN netifd reports no IPv4 address on is in this list on purpose - a
	// person reading it needs to see the one that has none - and printing it
	// as `guest ()` made the sentence look broken rather than informative.
	for (let one in arrayOr(list)) {
		let cidr = text(one.cidr);

		push(out, sprintf('%s (%s)', text(one.name),
			length(cidr) ? cidr : 'no IPv4 subnet'));
	}

	return out;
};

/**
 * The LAN a binding forwards from: the one named, checked, or the one the
 * address sits on, worked out.
 *
 * One decision, so `bind`, `bind_many`, `bind_check` and `bmwan bind` cannot
 * disagree about it - which they did, in the worst way available: the module's
 * form had no LAN field at all, so every binding it made was written with
 * none, and a binding with no LAN gets its rule and no firewall path. Bound,
 * verified, green, and dropped by fw4.
 *
 * A named LAN is checked hard only when it is a *change*. LuCI's edit dialog
 * and the module's row both resend the section's own `lan` on every save, so
 * refusing a rename because a LAN was renumbered last week would be a gate on
 * the submitted value rather than on the transition - the arrangement 3.4.0
 * retired for the Enabled checkbox and for the same reason.
 *
 * `level` empty means say nothing: nothing changed and nothing is wrong.
 */
export function lanChoice(args) {
	let named = trim(text(args.named));
	let previous = args.previous;
	let label = text(args.label);
	let address = text(args.address);
	let view = args.view;

	let lan = length(named) ? named : (previous ? text(previous.lan) : '');
	let strict = length(named) && (!previous || named != text(previous.lan));

	let out = { lan: lan, inferred: false, level: '', detail: '' };

	// A name no UCI section can have, which is an error whatever `strict` says
	// and before the router is consulted at all. Every other refusal here is
	// about what this router looks like today, so it is softened on an edit
	// that only resends the section's own value - a LAN renamed last week must
	// not lock somebody out of the row. This one is not that: `refuseDirect`
	// refuses it on the read-back for ever, so left as a warning it was the
	// check saying yes to a write that commits to flash and rolls itself back.
	// A section carrying `option lan 'br-lan'` - which is what a person writes
	// who has read `/etc/config/network` rather than its section names - is
	// exactly the row an operator opens, because the reader has already
	// refused it.
	if (length(lan) && !uciName(lan)) {
		out.level = 'error';
		out.detail = sprintf('lan %s is not a UCI interface name. This wants the section in /etc/config/network the address sits behind - lan, lan_guest - and not the bridge device, which is what br-lan is',
			lan);
		return out;
	}

	// How every sentence below names the thing being placed. An address is its
	// own subject; a device is named by the address its lease holds, because
	// that is what the rule is written for and what the LAN is chosen by - and
	// a sentence saying a MAC is "on 198.51.100.0/24" would be describing
	// something a MAC cannot be on.
	let subject = (length(address) && address != label)
		? sprintf('%s answers to %s, which', label, address)
		: label;

	// Nothing was weighed. `bindCheck` already says so once, about the whole
	// router, and saying it again per field would be three sentences for one
	// fact.
	if (view == null)
		return out;

	let verdicts = objectOr(view.byName);

	if (length(lan)) {
		let verdict = verdicts[lan];

		if (!verdict) {
			out.level = strict ? 'error' : 'warning';
			out.detail = sprintf('netifd knows no interface called %s. This wants the section in /etc/config/network the address sits behind - lan, lan_guest - and not the bridge device, which is what br-lan is', lan);
			return out;
		}

		if (verdict.role == 'uplink') {
			out.level = strict ? 'error' : 'warning';
			out.detail = sprintf('%s is one of this router\'s ways out, because %s. A forwarding written from its zone lets nothing through for %s; name the LAN the address sits behind instead. On a binding that has one already, an empty field keeps what the section holds - only a new binding is worked out from the address',
				lan, clauses(verdict.uplinkEvidence), label);
			return out;
		}

		let cidr = text(verdict.cidr);

		// A LAN netifd reports no IPv4 address on - disabled, IPv6-only, or a
		// bridge that is down. The containment test used to be skipped for it
		// and the answer fell through to `pass`, so a binding could be told the
		// address sits behind an interface nothing could place it behind - and
		// the pass, which reads the same empty subnet as never-stranded, wrote
		// a forwarding from that zone and fw4 dropped every packet while the
		// row read bound. Both pickers offer these interfaces on purpose,
		// labelled `no IPv4 subnet`, so this is a name a person can choose from
		// a list.
		if (!length(cidr)) {
			out.level = strict ? 'error' : 'warning';
			out.detail = sprintf('netifd names no IPv4 address on %s, so this router cannot say %s is behind it. A forwarding written from its zone would be written on nothing anybody checked. Bring %s up with an address, or name the LAN whose subnet holds it',
				lan, subject, lan);
			return out;
		}

		if (length(address) && length(cidr) && !wans.contains(cidr, address)) {
			let placed = lanFor(view, address);
			let tail = (placed.verdict != null)
				? sprintf('Name %s (%s), which holds it - or, on a binding being created, leave the LAN empty and the router works it out from the address',
					text(placed.verdict.name), text(placed.verdict.cidr))
				: 'None of this router\'s own LAN subnets holds it';

			out.level = strict ? 'error' : 'warning';
			out.detail = sprintf('%s is not inside %s (%s), so the next pass parks this binding as moved off its LAN. %s',
				subject, lan, cidr, tail);
			return out;
		}

		if (verdict.role == 'unclear') {
			out.level = 'warning';
			out.detail = sprintf('this router cannot tell which side of it %s is. It reads as a LAN because %s, and as a way out because %s. If it is really a way out, the forwarding is written from the wrong zone and %s has no path at all',
				lan, clauses(verdict.lanEvidence), clauses(verdict.uplinkEvidence), label);
			return out;
		}

		if (!length(text(verdict.zone))) {
			out.level = 'warning';
			out.detail = sprintf('%s is in no firewall zone, so there is no source zone to write a forwarding from and %s is dropped by fw4 while the row reads bound. Put %s in a zone in /etc/config/firewall',
				lan, label, lan);
			return out;
		}

		if (strict) {
			out.level = 'pass';
			out.detail = sprintf('%s is the LAN this binding forwards from (%s, zone %s)',
				lan, cidr, text(verdict.zone));
		}

		return out;
	}

	// Nothing named, and no address to place: a MAC nothing has a lease for.
	// Deferred rather than failed - the pass works it out the moment the device
	// appears, which is the same contract the rule itself has.
	if (!length(address)) {
		out.level = 'info';
		out.detail = sprintf('no lease on this router answers to %s at the moment, so which LAN it sits on cannot be worked out yet. It is worked out from the lease when the device appears, and the forwarding is written then', label);
		return out;
	}

	let placed = lanFor(view, address);
	let looked = lanNames(placed.lans);
	let where = length(looked)
		? join(', ', looked)
		: 'and this router has no LAN with an IPv4 subnet';

	if (placed.kind == 'ambiguous') {
		out.level = 'warning';
		out.detail = sprintf('%s is inside %s, and this router will not choose between them: a forwarding is written from one LAN\'s firewall zone, and a guess there is a device with no path at all. Name the LAN it sits behind; no forwarding is written until then',
			subject, join(' and ', lanNames(placed.matches)));
		return out;
	}

	if (placed.kind == 'uplink') {
		out.level = 'warning';
		out.detail = sprintf('%s is inside %s\'s subnet %s, which this router reads as a way out because %s, not as a LAN an address sits behind. No forwarding is written, and naming that interface as the LAN is refused for the same reason - if it really is a LAN, the fix is on the router: give it a firewall zone and a route that says so, and this reads it as one',
			subject, text(placed.uplinks[0].name), text(placed.uplinks[0].cidr),
			clauses(placed.uplinks[0].uplinkEvidence));
		return out;
	}

	if (placed.kind == 'none') {
		out.level = 'warning';
		out.detail = sprintf('%s is inside none of this router\'s LAN subnets - %s - so no forwarding is written and fw4 decides on its own whether the traffic may pass. Naming a LAN here is refused too, because none of them holds the address: what makes this bindable with a forwarding is a route on the router that puts the address behind a LAN',
			subject, where);
		return out;
	}

	out.lan = text(placed.verdict.name);
	out.inferred = true;

	if (!length(text(placed.verdict.zone))) {
		out.level = 'warning';
		out.detail = sprintf('%s is on %s (%s), which is in no firewall zone - so there is no source zone to write a forwarding from and the traffic is dropped by fw4 while the row reads bound. Put %s in a zone in /etc/config/firewall',
			subject, out.lan, text(placed.verdict.cidr), out.lan);
		return out;
	}

	if (placed.kind == 'unclear') {
		out.level = 'warning';
		out.detail = sprintf('%s is on %s (%s), and this router cannot tell which side of it that is: it reads as a LAN because %s, and as a way out because %s. The forwarding is written from zone %s. No interface this router reads as a LAN holds the address, so naming one is refused for the same reason it could not be chosen - what settles this is on the router: %s already has a zone, and what it lacks is a configuration that says which side of the router it is on - a default route out of it makes it an uplink, a DHCP pool on it makes it a LAN',
			subject, out.lan, text(placed.verdict.cidr),
			clauses(placed.verdict.lanEvidence),
			clauses(placed.verdict.uplinkEvidence),
			text(placed.verdict.zone), out.lan);
		return out;
	}

	out.level = 'pass';
	out.detail = sprintf('%s is on %s (%s, zone %s), and that is the zone the forwarding is written from',
		subject, out.lan, text(placed.verdict.cidr), text(placed.verdict.zone));

	return out;
};
