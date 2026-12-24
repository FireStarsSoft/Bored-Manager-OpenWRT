// Deleting pools the old model wrote. Nothing else about them works any more.
//
// The old model numbered sessions: pool `ppp` sequence 7 was section
// `ppp00007`, five digits always, with one shared `config device 'bmv<vid>'`
// per VLAN refcounted between pools. This build neither creates nor manages
// that shape - a v2 record is a member list, not a range - but routers that
// ran the old model still hold such pools, and the one thing owed to them is
// a delete that removes exactly what the old create added.
//
// So this file is the old removal logic, moved whole and kept apart, so that
// dropping the legacy path one release is deleting one file. `info` lists
// these pools under `legacy`; every method except pool_delete refuses them
// with the same sentence: delete and recreate.
//
// T47 MOVED IT AND CHANGED TWO THINGS. The firewall half - `dropMemberships`,
// which was `pppoe/firewall.uc:411-450` - came with it rather than staying
// behind: its own docstring already called it "the legacy delete's half of
// this file", it has exactly one caller, and keeping it next door would have
// made `ctl/pools.uc` and this file import each other. And the network write
// is one cursor through `api/uci.open` rather than a raw `cursor()`; §4.5's
// contract for that door is "one cursor per WRITE operation", and removing a
// legacy pool - up to a few hundred sections and the VLAN device under them -
// is one.

import { commit as fwCommit, setZoneList } from 'bm.api.firewall';
import { commit as uciCommit, open as openCursor, snapshot } from 'bm.api.uci';
import { isRefusal, reasonOf } from 'bm.lib.errors';
import { debug, err, notice } from 'bm.lib.log';
import { text } from 'bm.lib.uci_values';

const NETWORK = 'network';
const FIREWALL = 'firewall';

// The old five-digit spelling. `vlanOfSection` in `bm.model.pool_naming`
// deliberately does not match it - a leading zero is refused there - which is
// what keeps the v2 reconcilers' hands off these sections.
function sectionName(prefix, seq) {
	return sprintf('%s%05d', prefix, seq);
};

/** `eth1` and VLAN 101 -> `eth1.101`, or just `eth1`. The old device rule. */
function deviceFor(carrier, vlan) {
	return (type(vlan) == 'int' && vlan >= 1 && vlan <= 4094)
		? sprintf('%s.%d', carrier, vlan)
		: carrier;
};

/** Every section name a legacy pool owns, in sequence order. */
export function sectionsOf(one) {
	let out = [];

	for (let seq = one.seqFrom; seq <= one.seqTo; seq++)
		push(out, sectionName(one.prefix, seq));

	return out;
};

/**
 * Is any interface still dialling over this pool's shared VLAN device?
 *
 * Asked on the cursor that has just deleted this pool's own sections, so they
 * are not counted as sharers of the device they are being removed from.
 * Another pool on the same VLAN was the normal case on a router with two
 * providers on one cable.
 *
 * UNKNOWN MEANS LEAVE IT. A VLAN device left behind costs nothing; one removed
 * from under a live pool costs every session on it - so a walk that raises
 * answers "shared".
 */
function stillShared(cur, one) {
	let device = deviceFor(one.carrier, one.vlan);
	let shared = false;

	try {
		cur.foreach(NETWORK, 'interface', (section) => {
			if (section.device == device)
				shared = true;
		});
	}
	catch (e) {
		debug('legacy pool ' + one.id + ': cannot tell whether ' + device + ' is shared: ' + e);

		return true;
	}

	return shared;
}

/**
 * Remove every network section a legacy pool owns, and its shared VLAN
 * device when no other interface still dials over it.
 *
 * By derived name rather than by scanning for PPPoE interfaces, so a router
 * that had sessions before this package arrived keeps them. A name that is
 * not there is not an error: a pool half written by a create that failed is
 * exactly the case this has to clean up.
 */
function removeSections(one) {
	let cur = openCursor();

	if (cur === null)
		return { ok: false, removed: 0, reason: 'cannot open uci' };

	let removed = 0;

	try {
		for (let seq = one.seqFrom; seq <= one.seqTo; seq++) {
			let section = sectionName(one.prefix, seq);

			if (cur.get(NETWORK, section) === null)
				continue;

			// null is how ucode's uci reports a failure - it does not raise -
			// so counting the delete before testing it would report sections
			// gone that are still on the router.
			if (cur.delete(NETWORK, section) === null)
				continue;

			removed++;
		}

		if (one.vlan && !stillShared(cur, one))
			cur.delete(NETWORK, sprintf('bmv%d', one.vlan));

		if (cur.save(NETWORK) !== true) {
			err(sprintf('legacy pool %s: the network delta records could not be written', one.id));

			return {
				ok: false,
				removed: removed,
				reason: 'the network configuration could not be committed, so the pool record is being kept'
			};
		}
	}
	catch (e) {
		debug('legacy pool ' + one.id + ': the removal raised: ' + e);

		return {
			ok: false,
			removed: removed,
			reason: 'the network configuration could not be committed, so the pool record is being kept'
		};
	}

	if (isRefusal(uciCommit(NETWORK))) {
		// Reported rather than swallowed, because of what the caller does
		// next: the record is forgotten on success, and the record is the
		// only thing that names these sections.
		err(sprintf('legacy pool %s: the network configuration would not commit', one.id));

		return {
			ok: false,
			removed: removed,
			reason: 'the network configuration could not be committed, so the pool record is being kept'
		};
	}

	notice(sprintf('legacy pool %s: removed %d interface(s)', one.id, removed));

	return { ok: true, removed: removed };
};

/**
 * Remove named entries from every zone's network list - the old five-digit
 * names, which `vlanOfSection` deliberately does not match, so the v2
 * reconciler can never see them as its own.
 *
 * AGAINST THE RAW `list network`, not fw4's reading of it. `api/firewall.zones`
 * hands back `networks` with `parse_invert` already applied, so an operator's
 * `!ppp00007` would be written back as `ppp00007` - an inversion silently
 * turned into a membership. The strings this rebuilds from are the ones
 * `/etc/config/firewall` holds, read through `api/uci.snapshot`; the WRITE is
 * `api/firewall.setZoneList`, which is the layer's own door and refuses an
 * option that is not `network` or `device`.
 */
export function dropMemberships(names) {
	let snap = snapshot(FIREWALL);

	if (snap.read !== true)
		return { ok: false, changed: false, reason: 'cannot open uci: ' + text(snap.reason) };

	let gone = {};

	for (let name in names)
		gone[name] = true;

	let edits = 0;

	for (let row in snap.sections) {
		if (row.type != 'zone')
			continue;

		let current = row.options.network;
		let list = (type(current) == 'array') ? current : ((type(current) == 'string' && length(current)) ? [ current ] : []);
		let kept = [];

		for (let entry in list) {
			if (!exists(gone, text(entry)))
				push(kept, entry);
		}

		if (length(kept) == length(list))
			continue;

		let written = setZoneList(row.name, 'network', kept);

		if (isRefusal(written)) {
			err('legacy: the zone ' + row.name + ' would not be rewritten: ' + reasonOf(written));

			return { ok: false, changed: (edits > 0), reason: 'the firewall configuration could not be committed' };
		}

		edits++;
	}

	if (edits && isRefusal(fwCommit())) {
		err('the firewall configuration would not commit');

		return { ok: false, changed: false, reason: 'the firewall configuration could not be committed' };
	}

	return { ok: true, changed: (edits > 0) };
};

/**
 * The whole legacy delete: network sections, then whatever zone memberships
 * the module of that era wrote for them. The record itself is the caller's
 * to forget, after this returns ok. A v2 delete does its firewall half first.
 */
export function remove(one) {
	let gone = removeSections(one);

	if (!gone.ok)
		return gone;

	// The old module kept zone membership as an explicit network list too;
	// its entries are these exact names. A zone emptied by this stays - the
	// old model shared zones in ways only the module understood, and a
	// leftover empty zone is rubbish, not a hazard.
	let membership = dropMemberships(sectionsOf(one));

	if (!membership.ok)
		debug('legacy pool ' + one.id + ': ' + membership.reason);

	gone.firewallChanged = membership.ok ? membership.changed : false;

	return gone;
};
