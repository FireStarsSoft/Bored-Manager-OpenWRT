// The half of the pool gate that reads the carrier and the MACs.
//
// Which device may carry a pool at all, whether this router has it and whether
// it is up, how many macvlans one carrier can be asked to fan out to, what each
// MAC posture costs, and whether two pools would derive one MAC. Every fact
// here comes from netifd - `facts.devices`, `{ name: { up, macaddr } }` - or
// from the kernel module list, and a fact that could not be read is `null`
// rather than `false`, which is why the existence checks soften to a warning
// instead of refusing (§4 convention 2).
//
// The standing note every report carries is last here because this module is
// last in `record.check`'s composition: a report ends by saying what carrier
// mode the pool runs and what that means, whatever else it said.
//
// EVERY SENTENCE IS 2.5.0'S, and `carrierRefusal` is shared with the app: the
// dropdown applies the same refusals, so a carrier the form would never offer
// is a carrier the daemon refuses by the same sentence.

import { finding } from 'bm.model.findings';
import { macFor } from 'bm.model.pool_naming';

import { IFNAMSIZ, validMac } from 'bm.pppoe.model.record_values';
import { matchText as match } from 'bm.lib.pattern';

/**
 * How many members a pool of macvlans may have before the fan-out is the
 * problem rather than the dialling.
 */
export const MACVLAN_FAN_OUT_MAX = 64;

/** One row onto the shared list. */
function add(findings, level, label, detail) {
	push(findings, finding(level, label, detail ? detail : ''));
};

/**
 * Why this device may not carry a pool, or null. The same refusals the app's
 * dropdown applies, so a carrier the form would never offer is a carrier the
 * daemon refuses by the same sentence.
 */
export function carrierRefusal(name) {
	if (type(name) != 'string' || !length(name) || length(name) > IFNAMSIZ)
		return 'a carrier is a device name of at most 15 characters, such as eth1';

	if (!match(name, /^[A-Za-z0-9_][A-Za-z0-9_-]*$/)) {
		if (index(name, '.') >= 0)
			return name + ' is already a tagged VLAN device - name the base device and put the VLAN in the member list';

		return name + ' is not a name a network device can have';
	}

	let lower = lc(name);

	if (lower == 'lo')
		return 'the loopback reaches no ISP';

	if (substr(lower, 0, 3) == 'br-')
		return name + ' is a bridge, not an uplink';

	for (let prefix in [ 'pppoe-', 'ppp', 'ifb', 'tun', 'tap', 'wg', 'veth', 'docker', 'incus' ]) {
		if (substr(lower, 0, length(prefix)) == prefix)
			return name + ' cannot reach an ISP: loopback, tunnel, mirror and container devices are never carriers';
	}

	return null;
};

/** Every MAC a record's members would be assigned, when that is knowable. */
export function macsOf(one, carrierMac) {
	let out = {};

	if (one.macMode != 'auto' || !validMac(carrierMac))
		return out;

	for (let member in one.members) {
		if (member.vlan >= 1)
			out[macFor(carrierMac, one.id, member.vlan)] = member.vlan;
	}

	return out;
};

/** The carrier itself: a name a device can have, and a device this router has. */
function carrier(one, facts, findings) {
	let devices = facts.devices;
	let problem = carrierRefusal(one.carrier);

	if (problem) {
		add(findings, 'error', 'Choose a valid carrier: ' + problem);
	}
	else if (devices) {
		if (!exists(devices, one.carrier)) {
			add(findings, 'error', 'This router has no device called ' + one.carrier,
				'The carrier is the physical uplink the pool dials over.');
		}
		else if (!devices[one.carrier].up) {
			add(findings, 'warning', 'Carrier ' + one.carrier + ' is down right now',
				'The pool can be created, but nothing will dial until the device comes up.');
		}
	}
	else {
		add(findings, 'warning', 'The carrier could not be verified against the router\'s device list');
	}
};

/** How wide one carrier may be fanned out into macvlans. */
function fanOut(one, findings) {
	if (one.carrierMode != 'direct' || one.macMode != 'auto')
		return;

	if (length(one.members) <= MACVLAN_FAN_OUT_MAX)
		return;

	add(findings, 'error', sprintf('Direct mode with one macvlan per slot does not scale past %d members', MACVLAN_FAN_OUT_MAX),
		'Every frame arriving on the carrier is matched against every macvlan on it. Use VLAN carrier mode - 802.1Q is one lookup per frame - or mac_mode inherit, which shares one device.');
};

/**
 * MAC posture. Every combination is allowed - ISPs differ on what they accept,
 * so the gate explains consequences instead of refusing.
 */
function posture(one, facts, findings) {
	let direct = one.carrierMode == 'direct';
	let macvlanReady = exists(facts, 'macvlanReady') ? facts.macvlanReady : null;

	if (one.macMode == 'inherit') {
		if (direct) {
			add(findings, 'warning', 'Every session shares the carrier MAC on one wire',
				'Sessions are told apart by their PPPoE session ids and a per-slot Host-Uniq the daemon derives. If the ISP caps sessions per MAC, switch mac_mode to auto and each slot dials from its own macvlan.');
		}
		else if (one.mode == 'multi' && length(one.members) > 1) {
			add(findings, 'warning', 'Every VLAN presents the carrier MAC',
				'Most BRAS treat each VLAN as its own circuit, so a shared MAC usually works. If the ISP separates sessions by MAC, switch mac_mode to auto.');
		}
	}
	else if (direct) {
		add(findings, 'info', 'One macvlan and one derived MAC per slot',
			'The MACs are locally administered (02:...) and stable across redials. An ISP that filters unknown MACs wants mac_mode inherit instead.');

		if (macvlanReady === false) {
			add(findings, 'warning', 'The macvlan kernel module does not seem to be loaded',
				'mac_mode auto in direct carrier mode rides one macvlan per slot. Install kmod-macvlan (the Requirements page offers it) or the devices will not come up.');
		}
	}
};

/** Two pools deriving one MAC on one segment. */
function uniqueness(one, facts, findings) {
	let devices = facts.devices;
	let others = (type(facts.others) == 'array') ? facts.others : [];

	if (!devices || !exists(devices, one.carrier) || !validMac(devices[one.carrier].macaddr))
		return;

	let mine = macsOf(one, devices[one.carrier].macaddr);

	for (let other in others) {
		if (other.id == one.id)
			continue;

		let otherMac = exists(devices, other.carrier) ? devices[other.carrier].macaddr : '';
		let theirs = macsOf(other, otherMac);

		for (let mac in mine) {
			if (exists(theirs, mac)) {
				add(findings, 'error',
					sprintf('Generated MAC %s collides with pool %s', mac, other.id),
					'Two interfaces with one MAC on one segment take each other down.');
				break;
			}
		}
	}
};

/** The standing note every report carries. */
function standingNote(one, findings) {
	if (one.carrierMode == 'direct') {
		add(findings, 'info', 'Direct carrier mode',
			'Every member dials the carrier itself, untagged - the flow for an ISP handoff that answers PPPoE without 802.1Q. mac_mode auto gives each slot its own macvlan and MAC; inherit shares the carrier MAC and lets Host-Uniq tell the sessions apart.');
	}
	else {
		add(findings, 'info', 'Tagged and untagged',
			'VLAN 0 dials untagged on the bare carrier. VLANs 1-4094 add an 802.1Q tag: the upstream must answer on that exact VLAN, and a wrong tag looks like a PADO timeout.');
	}
};

/** The carrier, the macvlans and the MACs, and then the standing note. */
export function check(one, previous, facts, findings) {
	carrier(one, facts, findings);
	fanOut(one, findings);
	posture(one, facts, findings);
	uniqueness(one, facts, findings);
	standingNote(one, findings);
};
