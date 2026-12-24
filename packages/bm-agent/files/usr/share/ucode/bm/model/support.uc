// Router-wide support accounting. These are warning thresholds, never write
// admission limits or a hardware capacity estimate. Inputs are snapshots;
// forecasting replaces sections without mutating the caller's cached UCI.
import { arrayOr, objectOr, text, wordsOf, flag, number } from 'bm.lib.uci_values';
import { validIp, ipToInt, intToIp, network, contains, inRange } from 'bm.lib.ipv4';
import { matchText as match } from 'bm.lib.pattern';

/** Router-wide logical WAN qualification target; warnings only. */
export const WAN_LIMIT = 500;
/** Router-wide distinct LAN client IPv4 qualification target; warnings only. */
export const LAN_IP_LIMIT = 1000;

function sections(snap) {
	return arrayOr(objectOr(snap).sections);
}

function add(set, value) {
	let name = text(value);
	if (length(name)) set[name] = true;
}

function addIp(set, value) {
	if (validIp(value)) set[intToIp(ipToInt(value))] = true;
}

function prefix(mask) {
	if (match(text(mask), /^[0-9]+$/)) return number(mask, -1);
	let value = ipToInt(mask);
	if (value === null) return -1;
	let bits = 0, zero = false;
	for (let shift = 31; shift >= 0; shift--) {
		let on = (value & (1 << shift)) != 0;
		if (on && zero) return -1;
		if (on) bits++; else zero = true;
	}
	return bits;
}

function lanNetworks(config, live) {
	let out = {};
	for (let one in sections(config)) {
		if (one.type != 'interface') continue;
		let opts = objectOr(one.options), cidrs = [];
		for (let address in wordsOf(opts.ipaddr)) {
			let pair = split(address, '/');
			let cidr = network(pair[0], length(pair) == 2 ? prefix(pair[1]) : prefix(opts.netmask));
			if (cidr !== null) push(cidrs, cidr);
		}
		out[one.name] = cidrs;
	}
	for (let one in arrayOr(live)) {
		let ipv4 = objectOr(one.ipv4);
		let cidr = network(ipv4.addr, ipv4.mask);
		if (cidr !== null) {
			if (!exists(out, one.name)) out[one.name] = [];
			push(out[one.name], cidr);
		}
	}
	return out;
}

function metric(configured, active, configuredRead, activeRead, limit) {
	return { limit: limit,
		configured: configuredRead ? length(configured) : null,
		active: activeRead ? length(active) : null,
		knownConfigured: length(configured), knownActive: length(active),
		configuredRead: configuredRead, activeRead: activeRead };
}

function deviceWan(patterns, devices) {
	for (let pattern in arrayOr(patterns)) {
		for (let device in devices) {
			if (!length(text(device))) continue;
			if (pattern.kind == 'exact' && device == pattern.value) return true;
			if (pattern.kind == 'prefix' && substr(device, 0, length(pattern.value)) == pattern.value) return true;
		}
	}
	return false;
}

/** Counts distinct logical WAN names and client IPv4 addresses. Configured
 * clients are explicit addresses/reservations plus current leases in managed
 * scopes, not the number of addresses available in a subnet or range.
 * Active means a current lease or a verified binding, not proof of traffic. */
export function report(input) {
	let data = objectOr(input), configs = objectOr(data.configs);
	let wans = {}, activeWans = {}, clients = {}, activeClients = {};
	let selected = {}, networks = lanNetworks(configs.network, data.ifaces);
	let scopes = [], scopeRead = true, directIps = {}, directMacs = {};
	for (let one in sections(configs.bm_wanbind)) {
		let opts = objectOr(one.options);
		if (one.type == 'direct') {
			add(selected, opts.wan);
			addIp(directIps, opts.ip);
			add(directMacs, lc(text(opts.mac)));
		}
		if (one.type != 'instance') continue;
		let cidrs = arrayOr(networks[text(opts.lan)]);
		let from = text(opts.range_from), to = text(opts.range_to);
		if (!length(cidrs)) scopeRead = false;
		if ((length(from) || length(to)) && (!validIp(from) || !validIp(to))) scopeRead = false;
		push(scopes, { cidrs: cidrs, from: from, to: to });
	}
	let managed = function(ip) {
		if (!validIp(ip)) return false;
		if (exists(directIps, intToIp(ipToInt(ip)))) return true;
		for (let one in scopes) {
			if (length(one.from) && !inRange(one.from, one.to, ip)) continue;
			for (let cidr in one.cidrs) if (contains(cidr, ip)) return true;
		}
		return false;
	};
	for (let one in sections(configs.firewall)) {
		let opts = objectOr(one.options);
		if (one.type == 'zone' && flag(opts.masq, false))
			for (let name in wordsOf(opts.network)) add(selected, name);
	}
	let ifaceByName = {};
	for (let one in arrayOr(data.ifaces)) ifaceByName[one.name] = one;
	for (let one in sections(configs.network)) {
		let opts = objectOr(one.options);
		if (one.type == 'route' && text(opts.target) in [ '0.0.0.0/0', '0.0.0.0', 'default' ]
		    && length(text(opts.gateway))) add(selected, opts.interface);
	}
	for (let one in sections(configs.network)) {
		if (one.type != 'interface') continue;
		let opts = objectOr(one.options), proto = text(opts.proto);
		// A carrier/bridge/VLAN with proto none is an underlay, even if a
		// masquerading zone also names it. It still appears in resource data.
		if (proto in [ '', 'none', 'loopback' ]) continue;
		let live = objectOr(ifaceByName[one.name]);
		if (proto in [ 'pppoe', 'dhcp' ] || length(text(opts.bm_pool))
		    || length(text(opts.gateway)) || selected[one.name] === true
		    || deviceWan(data.wanDevices, [opts.device, opts.ifname, live.device, live.l3Device])) add(wans, one.name);
	}
	for (let one in arrayOr(data.ifaces)) {
		if (one.proto in [ 'none', 'loopback' ]) continue;
		let wan = wans[one.name] === true || one.proto in [ 'pppoe', 'dhcp' ]
			|| selected[one.name] === true || deviceWan(data.wanDevices, [one.device, one.l3Device]);
		if (wan && one.up === true && validIp(objectOr(one.ipv4).addr)) add(activeWans, one.name);
	}
	for (let ip in directIps) addIp(clients, ip);
	for (let one in sections(configs.dhcp)) {
		let opts = objectOr(one.options);
		if (one.type != 'host') continue;
		let target = false;
		for (let mac in wordsOf(opts.mac)) if (directMacs[lc(mac)] === true) target = true;
		for (let ip in wordsOf(opts.ip)) if (target || managed(ip)) addIp(clients, ip);
	}
	for (let lease in arrayOr(data.leases)) {
		if (lease.expires != 0 && lease.expires <= data.now) continue;
		if (!managed(lease.ip) && directMacs[lc(text(lease.mac))] !== true) continue;
		addIp(clients, lease.ip);
		addIp(activeClients, lease.ip);
	}
	for (let ip in arrayOr(data.boundIps)) {
		addIp(clients, ip);
		addIp(activeClients, ip);
	}
	let configRead = objectOr(configs.network).read === true
		&& objectOr(configs.bm_wanbind).read === true && objectOr(configs.firewall).read === true;
	let clientRead = configRead && objectOr(configs.dhcp).read === true
		&& scopeRead && type(data.leases) == 'array' && data.leasesRead !== false;
	let wan = metric(wans, activeWans, configRead, configRead && data.read === true, WAN_LIMIT);
	let lan = metric(clients, activeClients, clientRead,
		clientRead && data.read === true && data.bindingsRead === true, LAN_IP_LIMIT);
	let exceeded = wan.knownConfigured > WAN_LIMIT || wan.knownActive > WAN_LIMIT
		|| lan.knownConfigured > LAN_IP_LIMIT || lan.knownActive > LAN_IP_LIMIT;
	let read = wan.configuredRead && wan.activeRead && lan.configuredRead && lan.activeRead;
	let state = exceeded ? 'exceeded' : (read ? 'within' : 'unknown');
	return { profile: 'router-500-wan-1000-lan-ip', scope: 'router', policy: 'warning',
		state: state, read: read, wan: wan, lan: lan, auditing: data.auditing ?? null,
		reason: exceeded ? 'The router exceeds the support target of 500 WAN interfaces or 1000 LAN client IPs. This warning does not block changes.'
			: (read ? 'Counts are within the support target; hardware capacity and runtime qualification are separate.'
			: 'Some configuration or runtime data has not been read. Counts are not yet complete.') };
};

/** Replaces complete sections, preserving untouched input objects. */
export function project(input, changes) {
	let out = { ...input, configs: { ...objectOr(input.configs) } };
	for (let pkg in objectOr(changes)) {
		let before = objectOr(out.configs[pkg]), replacements = objectOr(changes[pkg]);
		let rows = [];
		for (let one in sections(before)) if (!exists(replacements, one.name)) push(rows, one);
		for (let name in replacements) {
			let one = replacements[name];
			if (type(one) == 'object') push(rows, { ...one, name: name });
		}
		out.configs[pkg] = { ...before, sections: rows };
	}
	return out;
};

/** The same configured forecast drives every write check. No error level. */
export function findings(input, changes) {
	let support = report(project(input, changes));
	let known = support.wan.configuredRead && support.lan.configuredRead;
	if (support.state != 'exceeded' && known) return [];
	return [ { level: 'warning', label: 'support', detail: support.reason } ];
};
