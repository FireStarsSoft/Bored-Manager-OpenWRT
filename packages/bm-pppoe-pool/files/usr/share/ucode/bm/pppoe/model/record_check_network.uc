// The half of the pool gate that reads the record, the other pools and
// /etc/config/network.
//
// Identity, what this router can carry, the prefix and the interface names it
// derives, the member list, the member numbers other pools already own, the
// credentials, the fields pppd is handed, the zone name, and what an edit of a
// stored pool is about to redial. Everything here is answered out of the record
// itself, out of `facts.others` - the other pool records - and out of
// `facts.sections`, the section names /etc/config/network already has.
//
// The carrier, the MACs and the routing tables are the other two files: each of
// the three reads a different set of facts, which is the whole reason the gate
// is three files rather than one six-hundred-line function (`[F26]`).
//
// Existing findings retain their wording: the app's field mapping uses it.
// `probes/pppoe/record_check.uc` also covers warnings added after the split,
// including reload effects on a carrier shared by tagged and bare sessions.

import { text } from 'bm.lib.uci_values';
import { matchText as match } from 'bm.lib.pattern';
import { finding } from 'bm.model.findings';
import { FLOW_OFFLOAD_THRESHOLD, MEMBER_MAX } from 'bm.model.ceilings';
import { memberDeviceFor, netdevFor, sectionFor } from 'bm.model.pool_naming';

import {
	fw4Zone,
	IFNAMSIZ,
	safeValue,
	startsWith,
	validDns,
	validMac,
	validPoolId,
	validPrefix,
	validZone
} from 'bm.pppoe.model.record_values';

// What one session costs in memory, as a warning and as a refusal. Provisional
// until the rig measures it; the release notes say so.
const MEMBER_KB_WARN = 300;
const MEMBER_KB_ERROR = 150;

/** One row onto the shared list. The three check modules all append to one. */
function add(findings, level, label, detail) {
	push(findings, finding(level, label, detail ? detail : ''));
};

/**
 * Identity: the id, the mode, and the two things a pool may never change.
 *
 * `creating` is the only place the rest of the router's records are consulted
 * here, and `facts.taken` is the answer to that one question rather than the
 * records themselves - a name is free or it is not.
 */
function identity(one, previous, facts, findings) {
	let creating = facts.creating ? true : false;
	let taken = (type(facts.taken) == 'object') ? facts.taken : {};

	if (!validPoolId(one.id))
		add(findings, 'error', 'Pool id must be 1 to 31 lowercase letters, digits or underscores, starting with a letter');
	else if (creating && exists(taken, one.id))
		add(findings, 'error', 'This router already has a pool called ' + one.id);

	if (!(one.mode in [ 'multi', 'single' ]))
		add(findings, 'error', 'Mode must be multi (one shared account) or single (one account per VLAN)');
	else if (previous && one.mode != previous.mode) {
		add(findings, 'error', 'The mode of a pool cannot change',
			'A pool is created as ' + previous.mode + ' and stays that way. Delete it and create a new one to switch.');
	}

	if (previous && one.carrierMode != previous.carrierMode) {
		add(findings, 'error', 'The carrier mode of a pool cannot change',
			'The member numbers mean VLAN ids in one mode and slots in the other, and every derived name follows. Delete the pool and create a new one to switch.');
	}

	if (length(one.label) && !safeValue(one.label))
		add(findings, 'error', 'The label contains control characters or is longer than 128 characters');
};

/**
 * What this router can carry.
 *
 * Asked here rather than left for somebody to discover: a pool of five
 * hundred sessions on a router with flow offload off is a router that will
 * look like a slow ISP, and the setting that fixes it is one call away.
 */
function capacity(one, previous, facts, findings) {
	let router = (type(facts.router) == 'object') ? facts.router : {};
	let wanted = length(one.members);

	if (wanted > FLOW_OFFLOAD_THRESHOLD) {
		if (router.flowOffload === false) {
			add(findings, 'error', 'This many sessions need fw4 flow offload, and it is off',
				sprintf('Every session installs three routing rules, and without a flowtable the kernel walks the whole list for every packet - at %d sessions that walk is what caps the router. Turn flow offload on with the Enable flow offload button, or `bmctl tune flow_offload=1` at a console, then check again. This daemon never changes the firewall on its own.', wanted));
		}
		else if (router.flowOffload === true) {
			add(findings, 'pass', 'fw4 flow offload is on');
		}
		else {
			add(findings, 'warning', 'Could not read whether fw4 flow offload is on',
				'It is the difference between a router that carries this many sessions and one that looks like a slow ISP. `bmctl tune` prints it.');
		}
	}

	if (type(router.memAvailableKb) == 'int' && router.memAvailableKb > 0 && wanted > 0) {
		let already = (type(router.members) == 'int') ? router.members : 0;
		let total = wanted + already - (previous ? length(previous.members) : 0);

		if (total * MEMBER_KB_ERROR > router.memAvailableKb) {
			add(findings, 'error', sprintf('This router does not have the memory for %d sessions', total),
				sprintf('About %d MB is free and each session needs of the order of %d KB once it is dialled, its routes are in place and its connections are tracked.', router.memAvailableKb / 1024, MEMBER_KB_ERROR));
		}
		else if (total * MEMBER_KB_WARN > router.memAvailableKb) {
			add(findings, 'warning', sprintf('This router may not have the memory for %d sessions', total),
				sprintf('About %d MB is free. Sessions vary, but %d KB each is the number to plan with.', router.memAvailableKb / 1024, MEMBER_KB_WARN));
		}
	}
};

/** The prefix, and the other pools' prefixes it must not be or begin. */
function prefix(one, others, findings) {
	if (!validPrefix(one.prefix)) {
		add(findings, 'error', 'Prefix must be 1 to 4 lowercase letters or digits, starting with a letter',
			'The prefix names every interface: prefix fpt and VLAN 101 dial as fpt101 on device pppoe-fpt101.');
		return;
	}

	// The overlap is remembered and reported after the loop, not from inside
	// it. Reported from inside, it ended in a `break` that left the loop
	// before the pool holding the *identical* prefix - checked further down
	// the same loop - was ever looked at. Two pools deriving one set of
	// interface names, waved through by the loop written to catch it.
	let overlap = null;

	for (let other in others) {
		// One prefix starting the other is nearly as bad as sharing one, and
		// it was accepted. `fpt` and `fpt2` both derive legal names for
		// `fpt2101`: VLAN 2101 of the first or VLAN 101 of the second. The
		// firewall makes it worse - a zone matches `pppoe-fpt+`, fw4 turns
		// the `+` into a wildcard, and that pattern claims every session of
		// the longer prefix too. So a member of one pool ends up in the
		// other's zone, masquerading through it and counted as its.
		if (other.id != one.id && other.prefix != one.prefix &&
			(startsWith(other.prefix, one.prefix) || startsWith(one.prefix, other.prefix))) {
			// The first overlap found is the one reported. A second pool whose
			// prefix also overlaps is the same fix said twice.
			if (overlap == null)
				overlap = other;

			continue;
		}

		if (other.id != one.id && other.prefix == one.prefix) {
			add(findings, 'error', 'Pool ' + other.id + ' already uses the prefix ' + one.prefix,
				'Two pools sharing a prefix would derive the same interface names.');
		}
	}

	if (overlap != null) {
		let shorter = (length(one.prefix) < length(overlap.prefix)) ? one : overlap;
		let longer = (shorter.id == one.id) ? overlap : one;

		if (text(one.zone) != text(overlap.zone)) {
			add(findings, 'error',
				sprintf('Prefix %s starts the prefix %s that pool %s uses', shorter.prefix, longer.prefix, longer.id),
				sprintf('pppoe-%s+ in zone %s matches every session of pool %s in zone %s as well, and a section like %s101 could belong to either. Choose a prefix neither pool\'s name starts with.',
					shorter.prefix, text(shorter.zone), longer.id, text(longer.zone), longer.prefix));
		}
		else {
			add(findings, 'info',
				sprintf('Prefix %s starts the prefix %s that pool %s uses', shorter.prefix, longer.prefix, longer.id),
				'Both pools are in one zone, so the device wildcards overlap harmlessly - but a section name could belong to either pool, and moving one of them to another zone later would make that matter.');
		}
	}
};

/** The member list: how many, which numbers, and each number once. */
function members(one, findings) {
	let direct = one.carrierMode == 'direct';

	if (!length(one.members)) {
		add(findings, 'error', direct ? 'List at least one slot' : 'List at least one VLAN',
			'A pool without members is a pool with nothing to dial.');
	}
	else if (length(one.members) > MEMBER_MAX) {
		add(findings, 'error', sprintf('At most %d members in one pool and %d were listed', MEMBER_MAX, length(one.members)));
	}

	let seen = {};
	let untagged = 0;
	for (let member in one.members) {
		if (direct && (member.vlan < 1 || member.vlan > 4094)) {
			add(findings, 'error', 'A slot has to be 1 to 4094',
				'Direct mode numbers its sessions: the slot names the interface, its device and its routing table.');
			continue;
		}

		if (member.vlan < 0 || member.vlan > 4094) {
			add(findings, 'error', 'A VLAN has to be 0 to 4094',
				'VLAN 0 means untagged: the pool dials straight over the carrier.');
			continue;
		}

		let key = sprintf('%d', member.vlan);
		if (exists(seen, key))
			add(findings, 'error', (direct ? 'Slot ' : 'VLAN ') + key + ' is listed twice');
		seen[key] = true;

		if (member.vlan == 0)
			untagged++;
	}

	if (!direct && untagged > 1)
		add(findings, 'error', 'Only one untagged member (VLAN 0) fits in a pool: there is only one bare carrier');

	return untagged;
};

/**
 * Cross-pool: (carrier, member number) is unique per carrier mode.
 *
 * A vlan pool and a direct pool on one carrier never collide - one owns
 * tagged devices, the other slots - so only same-mode pools are compared.
 */
function crossPool(one, others, findings) {
	let direct = one.carrierMode == 'direct';

	for (let other in others) {
		if (other.id == one.id || other.carrier != one.carrier || other.carrierMode != one.carrierMode)
			continue;

		let theirs = {};
		for (let member in other.members)
			theirs[sprintf('%d', member.vlan)] = true;

		for (let member in one.members) {
			if (exists(theirs, sprintf('%d', member.vlan))) {
				add(findings, 'error',
					sprintf('%s %d on %s already belongs to pool %s', direct ? 'Slot' : 'VLAN', member.vlan, one.carrier, other.id),
					direct
						? 'Two direct pools on one carrier must not share a slot number - the slot names the per-member device and Host-Uniq.'
						: 'One VLAN on one carrier can only be dialled by one pool - its member owns the tagged device and its MAC.');
			}
		}
	}
};

// netifd can take IPv6/MTU device settings from an interface on an implicit
// carrier. Changing that carrier recreates its VLAN children as well. Distinct
// member names therefore do not mean that a reload isolates the other pools.
// Check both sides of an edit: removing the last bare member can also change
// which interface supplies the parent settings. No carrier ownership is taken.
function sharedCarrier(one, previous, others, findings) {
	let reported = {};
	for (let candidate in [ one, previous ]) {
		if (!candidate || reported[candidate.carrier])
			continue;
		let bare = false;
		let child = false;
		for (let member in candidate.members) {
			if (memberDeviceFor(candidate, member.vlan) == candidate.carrier)
				bare = true;
			else
				child = true;
		}
		if (!bare)
			continue;
		let shared = filter(others, (other) => other.id != one.id &&
			other.carrier == candidate.carrier && length(other.members));
		if (!child && !length(shared))
			continue;
		reported[candidate.carrier] = true;
		add(findings, 'warning', 'Reloading shared carrier ' + candidate.carrier + ' may interrupt other sessions',
			'Bare PPPoE sessions can apply IPv6 or MTU settings to the shared carrier during network reload, interrupting its other sessions and VLANs. Schedule this change during maintenance.');
	}
};

/** Credentials, per mode. */
function credentials(one, untagged, findings) {
	if (one.mode == 'multi') {
		if (!length(one.username) || !safeValue(one.username))
			add(findings, 'error', 'Mode multi needs the shared account username');

		if (!length(one.password) || !safeValue(one.password))
			add(findings, 'error', 'Mode multi needs the shared account password');

		if (length(one.members)) {
			add(findings, 'warning',
				sprintf('%d session(s) will share one account', length(one.members)),
				'Confirm the ISP allows concurrent sessions on this account, and try 2-3 members before creating the full list.');
		}

		if (untagged && length(one.members) > 1 && one.macMode == 'auto') {
			add(findings, 'warning', 'The untagged member (VLAN 0) inherits the carrier MAC',
				'A pool that gives every session its own MAC carries the one untagged member on the carrier\'s own.');
		}
	}
	else if (one.mode == 'single') {
		let accounts = {};
		for (let member in one.members) {
			if (member.vlan < 0)
				continue;

			if (!length(member.username) || !safeValue(member.username)) {
				add(findings, 'error', sprintf('VLAN %d has no username', member.vlan),
					'Mode single carries one account per member: every row needs user and pass.');
				continue;
			}

			if (!length(member.password) || !safeValue(member.password)) {
				add(findings, 'error', sprintf('VLAN %d has no password', member.vlan),
					'A member kept from the existing pool may omit it; a new member may not.');
				continue;
			}

			if (exists(accounts, member.username)) {
				add(findings, 'warning',
					sprintf('VLANs %d and %d dial with the same username %s', accounts[member.username], member.vlan, member.username),
					'Two sessions on one account is what mode multi is for - most ISPs will drop one of them.');
			}
			else {
				accounts[member.username] = member.vlan;
			}
		}

		if (length(one.username) || length(one.password)) {
			add(findings, 'info', 'The pool-level account is ignored in mode single',
				'Each member carries its own; the shared fields are only used by mode multi.');
		}
	}
};

/** The names the prefix derives, and the sections the router already has. */
function derivedNames(one, previous, facts, findings) {
	if (!validPrefix(one.prefix))
		return;

	let sections = facts.sections;

	for (let member in one.members) {
		if (member.vlan < 0)
			continue;

		let netdev = netdevFor(one.prefix, member.vlan);
		if (length(netdev) > IFNAMSIZ) {
			add(findings, 'error', netdev + ' is longer than Linux allows for an interface name');
		}

		let device = memberDeviceFor(one, member.vlan);
		if (length(device) > IFNAMSIZ) {
			add(findings, 'error', device + ' is longer than Linux allows for an interface name',
				'The carrier name plus the member digits has to fit in 15 characters.');
		}
	}

	if (sections) {
		let owned = {};
		if (previous) {
			for (let member in previous.members)
				owned[sectionFor(previous.prefix, member.vlan)] = true;
		}

		for (let member in one.members) {
			if (member.vlan < 0)
				continue;

			let name = sectionFor(one.prefix, member.vlan);
			if (exists(sections, name) && !exists(owned, name)) {
				add(findings, 'error',
					'Interface section ' + name + ' already exists on this router and is not part of this pool',
					'The pool would overwrite somebody else\'s interface. Choose another prefix.');
			}
		}
	}
};

/** The General / Advanced fields, and the firewall zone name. */
function fields(one, findings) {
	let direct = one.carrierMode == 'direct';

	if (length(one.acMac) && !validMac(one.acMac))
		add(findings, 'error', 'The access concentrator MAC is not a MAC address');

	if (one.mtu) {
		if (one.mtu < 576 || one.mtu > 9200)
			add(findings, 'error', 'MTU has to be 576 to 9200, or empty for the pppd default');
		else if (one.mtu > 1492)
			add(findings, 'info', 'PPPoE frames carry 8 bytes of header: an MTU above 1492 needs an ISP that supports RFC 4638');
	}

	if (length(one.keepalive) && !match(one.keepalive, /^[0-9]+( [0-9]+)?$/)) {
		add(findings, 'error', 'Keepalive is "<failures> <interval>", both numbers',
			'pppd presumes the peer dead after that many missed LCP echoes sent that many seconds apart.');
	}

	if (length(one.hostUniq) && !match(one.hostUniq, /^([0-9a-fA-F]{2})+$/))
		add(findings, 'error', 'Host-Uniq has to be raw hex bytes, such as dead12beef34');
	else if (direct && length(one.hostUniq)) {
		add(findings, 'info', 'Host-Uniq is extended per slot in direct mode',
			'Every session appends a two-byte slot suffix to the value, so concurrent replies on one wire can be told apart.');
	}

	for (let server in one.dns) {
		if (!validDns(server))
			add(findings, 'error', server + ' is not an IPv4 or IPv6 address');
	}

	if (length(one.dns) && one.peerdns) {
		add(findings, 'info', 'The DNS list only applies while peerdns is off',
			'With peerdns on, the ISP\'s resolvers win and the list is ignored.');
	}

	if (one.demand < 0 || one.demand > 86400)
		add(findings, 'error', 'Demand is idle seconds before hangup: 0 to 86400');

	if (one.padiAttempts < 0 || one.padiAttempts > 100)
		add(findings, 'error', 'PADI attempts has to be 0 (default) to 100');

	if (one.padiTimeout < 0 || one.padiTimeout > 300)
		add(findings, 'error', 'PADI timeout has to be 0 (default) to 300 seconds');

	if (length(one.pppdOptions)) {
		if (!safeValue(one.pppdOptions)) {
			add(findings, 'error', 'Extra pppd options contain control characters');
		}
		else {
			add(findings, 'warning', 'Extra pppd options are passed to pppd verbatim',
				'A wrong word here fails every session in the pool. ' + one.pppdOptions);
		}
	}

	for (let value in [ one.service, one.ac ]) {
		if (length(value) && !safeValue(value))
			add(findings, 'error', 'Service and access concentrator names must be printable text');
	}

	if (!validZone(one.zone)) {
		add(findings, 'error', 'The firewall zone name has to be 1 to 11 letters, digits or underscores',
			'Kept inside fw3\'s old limit so the name survives every OpenWrt this could meet.');
	}
	else if (!fw4Zone(one.zone)) {
		add(findings, 'error', 'The firewall zone name cannot start with a digit',
			'fw4 refuses such a name, so the zone is never written and the clients of the pool have no way out through it.');
	}
};

/** High-risk edits, judged against the stored record. */
function edits(one, previous, facts, findings) {
	if (!previous)
		return;

	let liveUp = (type(facts.liveUp) == 'object') ? facts.liveUp : {};

	if (one.carrier != previous.carrier) {
		add(findings, 'warning', 'Changing the carrier redials every session in the pool',
			sprintf('All %d member(s) move from %s to %s and drop while they do.', length(one.members), previous.carrier, one.carrier));
	}

	if (one.tableBase != previous.tableBase) {
		add(findings, 'warning', 'Changing the table base moves every routing table',
			'Binding rules that point at the old tables become stray; bm-wanbind clears them on its next pass, and clients re-bind.');
	}

	if (one.zone != previous.zone) {
		add(findings, 'warning', 'Changing the zone moves every member\'s firewall membership',
			sprintf('Members leave %s and join %s; the old zone is removed when nothing else uses it.', previous.zone, one.zone));
	}

	if (one.macMode != previous.macMode) {
		add(findings, 'warning', 'Changing the MAC mode redials every session',
			'The BRAS sees changed MACs; sessions drop and dial again presenting them.');
	}

	if (one.mode == 'multi' && length(one.password) && one.password != previous.password) {
		add(findings, 'warning', 'Changing the password redials every session in the pool');
	}

	if (one.pppdOptions != previous.pppdOptions && length(one.pppdOptions)) {
		add(findings, 'warning', 'Changed pppd options apply on the next dial of every session');
	}

	let kept = {};
	for (let member in one.members)
		kept[sprintf('%d', member.vlan)] = true;

	let dropped = [];
	for (let member in previous.members) {
		if (!exists(kept, sprintf('%d', member.vlan)) &&
		    exists(liveUp, sectionFor(previous.prefix, member.vlan)))
			push(dropped, member.vlan);
	}

	if (length(dropped)) {
		add(findings, 'warning',
			sprintf('%d of the removed VLAN(s) are up right now', length(dropped)),
			'Their sessions are taken down and their interfaces removed with them.');
	}

	if (one.prefix != previous.prefix) {
		add(findings, 'error', 'The prefix of a pool cannot change',
			'Every interface is named by it. Delete the pool and create a new one.');
	}
};

/**
 * The record, the other pools and /etc/config/network, in 2.5.0's order.
 *
 * Appends to `findings` rather than returning a list of its own: the three
 * check modules build one report between them, and a caller that merged three
 * lists would have to decide what to do about their order. `record.check`
 * decides that by calling them in the order it calls them.
 */
export function check(one, previous, facts, findings) {
	let others = (type(facts.others) == 'array') ? facts.others : [];

	identity(one, previous, facts, findings);
	capacity(one, previous, facts, findings);
	prefix(one, others, findings);

	let untagged = members(one, findings);

	crossPool(one, others, findings);
	sharedCarrier(one, previous, others, findings);
	credentials(one, untagged, findings);
	derivedNames(one, previous, facts, findings);
	fields(one, findings);
	edits(one, previous, facts, findings);
};
