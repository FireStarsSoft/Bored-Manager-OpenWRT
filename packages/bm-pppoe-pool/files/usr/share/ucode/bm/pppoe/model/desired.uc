// Everything one pool should have in /etc/config/network, as plain data.
//
// Given a pool record there is exactly one set of sections the router should
// have: one `config device` per tagged VLAN (or per macvlan slot, when the pool
// runs direct with derived MACs) and one `config interface` per member, every
// option derived by `bm.model.pool_naming`'s rules. This file computes that
// set. It does not compare it with anything and it does not write it - that is
// `pppoe/sections.uc`, which reconciles the difference and which becomes
// `pppoe/ctl/sections.uc` at T50.
//
// The split is what makes the derivation testable without a router: a probe can
// ask "what should this pool look like" and read the answer, where before the
// only way to see it was to run a reconcile against a uci fake and read back
// what it wrote. `packages/ci/probes/pppoe/desired.uc` does exactly that.
//
// Nothing here logs a credential and nothing here reads one back: the username
// and password of a member travel through `interfaceOptions` into the section
// the reconciler writes, and no other copy is made.

import { text } from 'bm.lib.uci_values';

import {
	deviceFor,
	deviceSection,
	hostUniqFor,
	macFor,
	memberDeviceFor,
	sectionFor,
	tableFor
} from 'bm.model.pool_naming';

/**
 * The `config interface` options one member should have. Only what the pool
 * sets is written: an option pppd has a good default for is an option this
 * package does not repeat, so `uci show` reads as short as the pool is simple.
 */
export function interfaceOptions(one, member) {
	let out = {
		proto: 'pppoe',
		device: memberDeviceFor(one, member.vlan),
		username: one.mode == 'single' ? member.username : one.username,
		password: one.mode == 'single' ? member.password : one.password,
		ipv6: one.ipv6,
		peerdns: one.peerdns ? '1' : '0',
		defaultroute: one.defaultroute ? '1' : '0',
		ip4table: sprintf('%d', tableFor(one.tableBase, member.vlan)),
		metric: sprintf('%d', tableFor(one.tableBase, member.vlan))
	};

	if (!one.peerdns && length(one.dns))
		out.dns = one.dns;

	if (one.mtu)
		out.mtu = sprintf('%d', one.mtu);
	if (length(one.keepalive))
		out.keepalive = one.keepalive;
	if (length(one.service))
		out.service = one.service;
	if (length(one.ac))
		out.ac = one.ac;
	if (length(one.acMac))
		out.ac_mac = one.acMac;

	// Direct mode always writes a Host-Uniq, derived per slot: the sessions
	// may share one MAC on one wire, and the tag is what lets each pppd pick
	// its own PADO out of the broadcast replies. A user-set value becomes the
	// base; VLAN mode passes the value through untouched, as before.
	if (one.carrierMode == 'direct')
		out.host_uniq = hostUniqFor(one.hostUniq, one.id, member.vlan);
	else if (length(one.hostUniq))
		out.host_uniq = one.hostUniq;
	if (one.demand)
		out.demand = sprintf('%d', one.demand);
	if (one.padiAttempts)
		out.padi_attempts = sprintf('%d', one.padiAttempts);
	if (one.padiTimeout)
		out.padi_timeout = sprintf('%d', one.padiTimeout);
	if (length(one.pppdOptions))
		out.pppd_options = one.pppdOptions;

	return out;
};

/**
 * Everything one pool should have in /etc/config/network.
 *
 * `carrierMac` feeds the MAC rule and may be empty when the carrier could not
 * be asked - the device section is then written without `macaddr` rather than
 * with a hash of nothing, and the next reconcile with the MAC known adds it.
 */
export function desired(one, carrierMac) {
	let out = { devices: {}, interfaces: {} };

	for (let member in one.members) {
		if (one.carrierMode == 'direct') {
			// One macvlan per slot when the pool derives MACs; the bare
			// carrier otherwise, which needs no device section at all. No
			// `mode` option: the kernel default (vepa) is fine for a device
			// that only ever talks upstream, and fewer options is fewer
			// spellings to reconcile.
			if (one.macMode == 'auto') {
				let device = {
					type: 'macvlan',
					ifname: one.carrier,
					name: memberDeviceFor(one, member.vlan)
				};

				if (length(text(carrierMac)))
					device.macaddr = macFor(carrierMac, one.id, member.vlan);

				out.devices[deviceSection(one.id, member.vlan)] = device;
			}
		}
		else if (member.vlan >= 1) {
			let device = {
				type: '8021q',
				ifname: one.carrier,
				vid: sprintf('%d', member.vlan),
				name: deviceFor(one.carrier, member.vlan)
			};

			if (one.macMode == 'auto' && length(text(carrierMac)))
				device.macaddr = macFor(carrierMac, one.id, member.vlan);

			out.devices[deviceSection(one.id, member.vlan)] = device;
		}

		out.interfaces[sectionFor(one.prefix, member.vlan)] = interfaceOptions(one, member);
	}

	return out;
};
