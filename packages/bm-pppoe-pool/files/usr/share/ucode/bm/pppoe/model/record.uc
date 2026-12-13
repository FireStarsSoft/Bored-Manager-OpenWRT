// The pool record: what it is, how it is read, how it is written, and the one
// gate every surface puts a change through.
//
// The file is the record and the record is the truth. The sections that dial
// live in /etc/config/network and the zone lives in /etc/config/firewall, but
// both are derived: given this record, the reconcilers can rebuild every one of
// them, and given only the router, "delete this pool" would have no answer
// beyond "delete every PPPoE interface", which is not the same thing.
//
// A pool is a mode, a carrier mode, a carrier, one account or one account per
// member, and a list of member numbers - VLAN ids when the carrier mode is
// `vlan`, plain slot numbers when it is `direct`. Everything else about a
// member - its section name, the device it dials over, its routing table, its
// MAC, its Host-Uniq - is computed from those by `bm.model.pool_naming`, never
// stored per member and never guessed anywhere else.
//
// WHAT MOVED HERE AT T45, AND WHAT DID NOT. This is `pppoe/config.uc` split by
// behaviour, and the seam is I/O: everything below takes plain values and
// returns plain values. Reading /etc/config/bm_pppoe and writing it back stay
// in `pppoe/config.uc` until T47 moves them into `pppoe/ctl/pools.uc`, and what
// this file has instead is the half of each that is a rule:
//
//   `fromSection`   the section object a cursor handed back -> a record
//   `writePlan`     a record -> the sections and options to set, in order
//   `staleMembers`  the member sections of one pool, out of every member row
//   `check`         the gate, over snapshots the caller read for it
//
// `check` is why the split is worth anything. `pool_check`, `pool_create`,
// `pool_set` and every UI in front of them call it, so a spec that passes the
// preview is the spec that applies - and now it can be asked the question
// without a router underneath, which is what `probes/pppoe/record_check.uc`
// does with fixtures no cursor could produce.

import { flag, number, text } from 'bm.lib.uci_values';
import { hasError } from 'bm.model.findings';
import { memberSection } from 'bm.model.pool_naming';

import { bit, listOf, validPrefix, validZone } from 'bm.pppoe.model.record_values';

import * as carrierChecks from 'bm.pppoe.model.record_check_carrier';
import * as networkChecks from 'bm.pppoe.model.record_check_network';
import * as tableChecks from 'bm.pppoe.model.record_check_tables';

// ---------------------------------------------------------------------------
// Reading a record.

/** One pool section plus its members, as the record every caller passes. */
export function fromSection(section, members) {
	let one = {
		id: text(section['.name']),
		mode: text(section.mode),
		label: text(section.label),
		prefix: text(section.prefix),
		carrier: text(section.carrier),
		carrierMode: text(section.carrier_mode) == 'direct' ? 'direct' : 'vlan',
		macMode: text(section.mac_mode) == 'inherit' ? 'inherit' : 'auto',
		username: text(section.username),
		password: text(section.password),
		tableBase: number(section.table_base, 0),
		service: text(section.service),
		ac: text(section.ac),
		acMac: text(section.ac_mac),
		mtu: number(section.mtu, 0),
		keepalive: text(section.keepalive),
		ipv6: text(section.ipv6),
		peerdns: flag(section.peerdns, false),
		dns: listOf(section.dns),
		defaultroute: flag(section.defaultroute, true),
		hostUniq: text(section.host_uniq),
		demand: number(section.demand, 0),
		padiAttempts: number(section.padi_attempts, 0),
		padiTimeout: number(section.padi_timeout, 0),
		pppdOptions: text(section.pppd_options),
		zone: text(section.zone),
		masq: flag(section.masq, true),
		mtuFix: flag(section.mtu_fix, true),
		lanForward: flag(section.lan_forward, true),
		created: number(section.created, 0),
		members: members ? members : []
	};

	if (!(one.ipv6 in [ 'auto', '0', '1' ]))
		one.ipv6 = '0';

	return one;
};

/**
 * Every member section, grouped by the pool option it names.
 *
 * `rows` is what a cursor's foreach over `config member` handed back, in file
 * order, and nothing here reads one: a section whose `pool` is empty or whose
 * `vlan` is outside 0-4094 is a member of nothing and is dropped, and what is
 * left is sorted by VLAN so that a pool's members read in the order they dial
 * rather than the order somebody typed them.
 */
export function membersByPool(rows) {
	let out = {};

	if (type(rows) != 'array')
		return out;

	for (let section in rows) {
		let poolId = text(section.pool);
		if (!length(poolId))
			continue;

		let vlan = number(section.vlan, -1);
		if (vlan < 0 || vlan > 4094)
			continue;

		if (!exists(out, poolId))
			out[poolId] = [];

		push(out[poolId], {
			vlan: vlan,
			username: text(section.username),
			password: text(section.password)
		});
	}

	for (let poolId in out)
		out[poolId] = sort(out[poolId], (a, b) => a.vlan - b.vlan);

	return out;
};

/** Why a stored record cannot be used, or null. Light on purpose: the write
 * gate is check(); this only refuses what the reconcilers cannot even name. */
export function recordRefusal(one) {
	if (!(one.mode in [ 'multi', 'single' ]))
		return 'mode is neither multi nor single';

	if (!validPrefix(one.prefix))
		return 'prefix must be 1 to 4 characters, starting with a letter';

	if (!length(one.carrier))
		return 'no carrier is set, so there is nothing to dial over';

	if (one.tableBase < 1 || one.tableBase + 4094 > 65535)
		return sprintf('table base %d cannot seat every VLAN inside the routing table range', one.tableBase);

	if (!validZone(one.zone))
		return 'the firewall zone name is not 1 to 11 letters, digits or underscores';

	if (!length(one.members))
		return 'the pool has no member sections';

	return null;
};

// ---------------------------------------------------------------------------
// The spec: the JSON shape pool_check / pool_create / pool_set share.

/**
 * A member row from a spec: `{ vlan }` in multi mode, `{ vlan, user, pass }`
 * in single. Junk vlans come back as -1 so check() can name the row.
 */
function memberFromSpec(row) {
	if (type(row) != 'object')
		return { vlan: -1, username: '', password: '' };

	return {
		vlan: number(row.vlan, -1),
		username: text(row.user),
		password: text(row.pass)
	};
};

/**
 * A spec, however it arrived, as a record. No validation here beyond types:
 * check() is the gate, and it wants the whole picture rather than the first
 * refusal.
 *
 * `now` is the clock reading the caller took, not one taken here: a model reads
 * no clock (`packages/docs/layers.md#table:layers`), and `created` is the one
 * field of a record that would otherwise need one.
 */
export function fromSpec(id, spec, now) {
	let members = [];
	if (type(spec.members) == 'array') {
		for (let row in spec.members)
			push(members, memberFromSpec(row));
	}

	let one = {
		id: text(id),
		mode: text(spec.mode),
		label: text(spec.label),
		prefix: text(spec.prefix),
		carrier: text(spec.carrier),
		carrierMode: text(spec.carrier_mode) == 'direct' ? 'direct' : 'vlan',
		macMode: text(spec.mac_mode) == 'inherit' ? 'inherit' : 'auto',
		username: text(spec.username),
		password: text(spec.password),
		tableBase: number(spec.table_base, 10000),
		service: text(spec.service),
		ac: text(spec.ac),
		acMac: text(spec.ac_mac),
		mtu: number(spec.mtu, 0),
		keepalive: text(spec.keepalive),
		ipv6: text(spec.ipv6),
		peerdns: flag(spec.peerdns, false),
		dns: listOf(spec.dns),
		defaultroute: flag(spec.defaultroute, true),
		hostUniq: text(spec.host_uniq),
		demand: number(spec.demand, 0),
		padiAttempts: number(spec.padi_attempts, 0),
		padiTimeout: number(spec.padi_timeout, 0),
		pppdOptions: text(spec.pppd_options),
		zone: length(text(spec.zone)) ? text(spec.zone) : 'bmwanpool',
		masq: flag(spec.masq, true),
		mtuFix: flag(spec.mtu_fix, true),
		lanForward: flag(spec.lan_forward, true),
		created: number(now, 0),
		members: sort(members, (a, b) => a.vlan - b.vlan)
	};

	if (!(one.ipv6 in [ 'auto', '0', '1' ]))
		one.ipv6 = '0';

	return one;
};

/**
 * A record as the flat spec every reader gets. Passwords are never in it:
 * `info` quotes this to two UIs and a CLI, and none of them ever needs a
 * password back - they need to know one is set.
 */
export function toSpec(one) {
	let members = [];
	for (let member in one.members)
		push(members, { vlan: member.vlan, username: member.username });

	return {
		id: one.id,
		mode: one.mode,
		label: one.label,
		prefix: one.prefix,
		carrier: one.carrier,
		carrier_mode: one.carrierMode,
		mac_mode: one.macMode,
		username: one.username,
		hasPassword: length(one.password) > 0,
		table_base: one.tableBase,
		service: one.service,
		ac: one.ac,
		ac_mac: one.acMac,
		mtu: one.mtu,
		keepalive: one.keepalive,
		ipv6: one.ipv6,
		peerdns: one.peerdns,
		dns: one.dns,
		defaultroute: one.defaultroute,
		host_uniq: one.hostUniq,
		demand: one.demand,
		padi_attempts: one.padiAttempts,
		padi_timeout: one.padiTimeout,
		pppd_options: one.pppdOptions,
		zone: one.zone,
		masq: one.masq,
		mtu_fix: one.mtuFix,
		lan_forward: one.lanForward,
		created: one.created,
		memberList: members
	};
};

/**
 * A partial spec folded over an existing record - what pool_set applies.
 *
 * A key that is absent keeps the stored value. `members`, when present,
 * replaces the whole list; a member that keeps its VLAN without sending a
 * password keeps the stored one, so editing a label never means retyping five
 * hundred passwords. A pool password that is absent is likewise kept.
 */
export function mergeSpec(previous, spec) {
	let merged = {
		id: previous.id,
		mode: exists(spec, 'mode') && length(text(spec.mode)) ? text(spec.mode) : previous.mode,
		label: exists(spec, 'label') ? text(spec.label) : previous.label,
		prefix: exists(spec, 'prefix') && length(text(spec.prefix)) ? text(spec.prefix) : previous.prefix,
		carrier: exists(spec, 'carrier') && length(text(spec.carrier)) ? text(spec.carrier) : previous.carrier,
		carrierMode: exists(spec, 'carrier_mode') && length(text(spec.carrier_mode))
			? (text(spec.carrier_mode) == 'direct' ? 'direct' : 'vlan')
			: previous.carrierMode,
		macMode: exists(spec, 'mac_mode') && length(text(spec.mac_mode))
			? (text(spec.mac_mode) == 'inherit' ? 'inherit' : 'auto')
			: previous.macMode,
		username: exists(spec, 'username') ? text(spec.username) : previous.username,
		password: exists(spec, 'password') && length(text(spec.password)) ? text(spec.password) : previous.password,
		tableBase: exists(spec, 'table_base') ? number(spec.table_base, previous.tableBase) : previous.tableBase,
		service: exists(spec, 'service') ? text(spec.service) : previous.service,
		ac: exists(spec, 'ac') ? text(spec.ac) : previous.ac,
		acMac: exists(spec, 'ac_mac') ? text(spec.ac_mac) : previous.acMac,
		mtu: exists(spec, 'mtu') ? number(spec.mtu, 0) : previous.mtu,
		keepalive: exists(spec, 'keepalive') ? text(spec.keepalive) : previous.keepalive,
		ipv6: exists(spec, 'ipv6') ? text(spec.ipv6) : previous.ipv6,
		peerdns: exists(spec, 'peerdns') ? flag(spec.peerdns, false) : previous.peerdns,
		dns: exists(spec, 'dns') ? listOf(spec.dns) : previous.dns,
		defaultroute: exists(spec, 'defaultroute') ? flag(spec.defaultroute, true) : previous.defaultroute,
		hostUniq: exists(spec, 'host_uniq') ? text(spec.host_uniq) : previous.hostUniq,
		demand: exists(spec, 'demand') ? number(spec.demand, 0) : previous.demand,
		padiAttempts: exists(spec, 'padi_attempts') ? number(spec.padi_attempts, 0) : previous.padiAttempts,
		padiTimeout: exists(spec, 'padi_timeout') ? number(spec.padi_timeout, 0) : previous.padiTimeout,
		pppdOptions: exists(spec, 'pppd_options') ? text(spec.pppd_options) : previous.pppdOptions,
		zone: exists(spec, 'zone') && length(text(spec.zone)) ? text(spec.zone) : previous.zone,
		masq: exists(spec, 'masq') ? flag(spec.masq, true) : previous.masq,
		mtuFix: exists(spec, 'mtu_fix') ? flag(spec.mtu_fix, true) : previous.mtuFix,
		lanForward: exists(spec, 'lan_forward') ? flag(spec.lan_forward, true) : previous.lanForward,
		created: previous.created,
		members: previous.members
	};

	if (!(merged.ipv6 in [ 'auto', '0', '1' ]))
		merged.ipv6 = '0';

	if (type(spec.members) == 'array') {
		let stored = {};
		for (let member in previous.members)
			stored[sprintf('%d', member.vlan)] = member;

		let members = [];
		for (let row in spec.members) {
			let member = memberFromSpec(row);
			let before = stored[sprintf('%d', member.vlan)];

			if (before && !length(member.password))
				member.password = before.password;
			if (before && !length(member.username))
				member.username = before.username;

			push(members, member);
		}

		merged.members = sort(members, (a, b) => a.vlan - b.vlan);
	}

	return merged;
};

// ---------------------------------------------------------------------------
// The one validation gate.

/**
 * Why this change may not be made, as a findings list, or nothing to say.
 *
 * Returns `{ ok, findings }`; ok means no finding is an error. Every sentence
 * is the one `pppoe/config.uc:905-1507` worded before T45 - the split is by
 * WHICH FACT a check reads, and a fact that moved from a cursor call into
 * `facts` did not change what the answer says.
 *
 * `spec` is the record as it would be after the change; `previous` is the
 * stored record for a pool_set, or null for a create or a bare check.
 *
 * `facts` is what the caller read for it, all of it plain data:
 *   creating   true for pool_create - the id must be free
 *   taken      `{ poolId: true }`, every pool this router has a record of,
 *              both models - only read when `creating`
 *   devices    `{ name: { up, macaddr } }` from netifd, or null when it could
 *              not be asked - existence checks soften to warnings then
 *   sections   every section name in /etc/config/network, `{ name: true }`,
 *              or null when unknown
 *   liveUp     `{ sectionName: true }` for members currently up, for the
 *              "this change redials" warnings
 *   others     every other pool record (callers pass pools() minus this id)
 *   macvlanReady  whether the macvlan kernel module is loaded, or null when
 *              nobody could ask - only direct + mac_mode auto cares
 *   router     `{ flowOffload, memAvailableKb, memTotalKb, members }`
 *   wanTableBase  `option wan_table_base` of bm_wanbind as it reads on disk
 *   bindings   `[{ id, wan, table }]` - bm_wanbind's `direct` sections
 *   ip4tables  `[{ name, table }]` - `option ip4table` in /etc/config/network,
 *              in file order
 *
 * THE ORDER OF THE FINDINGS IS THE ORDER OF THE FACTS, and that is a change
 * from 2.5.0, which interleaved them (carrier between prefix and members, MAC
 * posture between credentials and tables). No sentence, level or detail moved;
 * the report is grouped instead of interleaved, and the standing note every
 * report carries is still last. D205.
 */
export function check(spec, previous, facts) {
	let known = (type(facts) == 'object') ? facts : {};
	let findings = [];

	networkChecks.check(spec, previous, known, findings);
	tableChecks.check(spec, previous, known, findings);
	carrierChecks.check(spec, previous, known, findings);

	return { ok: !hasError(findings), findings: findings };
};

// ---------------------------------------------------------------------------
// Writing the record.

/**
 * The sections and options one record becomes, in the order to write them.
 *
 * A plan rather than a write: nothing here touches a cursor. The pool section
 * is rewritten whole by its caller - deleted and set again - so an option that
 * is no longer set does not survive from the previous shape of the pool, and
 * `options` therefore has to carry exactly what should be there and in the
 * order it should read. ucode objects keep the order keys were added in, which
 * is what makes an ordered plan a thing a caller can simply walk.
 */
export function writePlan(one) {
	let options = {
		mode: one.mode
	};

	if (length(one.label))
		options.label = one.label;

	options.prefix = one.prefix;
	options.carrier = one.carrier;
	options.carrier_mode = one.carrierMode;
	options.mac_mode = one.macMode;

	if (one.mode == 'multi') {
		options.username = one.username;
		options.password = one.password;
	}

	options.table_base = sprintf('%d', one.tableBase);

	if (length(one.service))
		options.service = one.service;
	if (length(one.ac))
		options.ac = one.ac;
	if (length(one.acMac))
		options.ac_mac = one.acMac;
	if (one.mtu)
		options.mtu = sprintf('%d', one.mtu);
	if (length(one.keepalive))
		options.keepalive = one.keepalive;

	options.ipv6 = one.ipv6;
	options.peerdns = bit(one.peerdns);
	if (length(one.dns))
		options.dns = one.dns;
	options.defaultroute = bit(one.defaultroute);

	if (length(one.hostUniq))
		options.host_uniq = one.hostUniq;
	if (one.demand)
		options.demand = sprintf('%d', one.demand);
	if (one.padiAttempts)
		options.padi_attempts = sprintf('%d', one.padiAttempts);
	if (one.padiTimeout)
		options.padi_timeout = sprintf('%d', one.padiTimeout);
	if (length(one.pppdOptions))
		options.pppd_options = one.pppdOptions;

	options.zone = one.zone;
	options.masq = bit(one.masq);
	options.mtu_fix = bit(one.mtuFix);
	options.lan_forward = bit(one.lanForward);
	options.created = sprintf('%d', one.created);

	let members = [];

	for (let member in one.members) {
		let row = {
			pool: one.id,
			vlan: sprintf('%d', member.vlan)
		};

		if (one.mode == 'single') {
			row.username = member.username;
			row.password = member.password;
		}

		push(members, {
			name: memberSection(one.id, member.vlan),
			type: 'member',
			options: row
		});
	}

	return {
		section: { name: one.id, type: 'pool', options: options },
		members: members
	};
};

/**
 * The member section names belonging to one pool, out of every member row.
 *
 * Used twice and for the same reason both times: a member section is found by
 * its `pool` option, never by its name, because a pool renamed by hand in
 * /etc/config/bm_pppoe would otherwise leave its members behind. `rows` is
 * `[{ name, pool }]` - collected by the caller before it deletes anything,
 * because deleting inside a foreach over the same type is asking the iterator
 * to keep its place in a list being edited under it.
 *
 * AN EMPTY `id` MATCHES NOTHING, which `pppoe/config.uc:1595` did not say: its
 * test was `text(section.pool) == id`, so `forget('')` would have named every
 * member section whose `pool` option was missing or blank and deleted the lot.
 * No caller can reach it today - `remember` passes `one.id` and `poolDelete`
 * resolves the record first - but "delete everything that belongs to nobody" is
 * not a thing this function should be able to answer at all, and the guard is
 * one line. T45.
 */
export function staleMembers(rows, id) {
	let out = [];

	if (type(rows) != 'array' || type(id) != 'string' || !length(id))
		return out;

	for (let row in rows) {
		if (text(row.pool) == id)
			push(out, text(row.name));
	}

	return out;
};
