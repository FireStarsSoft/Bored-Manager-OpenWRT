// What bm-wanbind has claimed, and the four refusals that come of it.
//
// A pool and a binder can want the same cable. `bm-wanbind` hands LAN clients
// to WANs - either a whole POOL of them through an `instance`, or one client
// to one session through a `direct` binding - and both of those name things
// this daemon is about to move or delete. Every refusal in this file is the
// same shape: what is leaving, who still names it, and `force` for the
// operator who means it anyway.
//
// READ OFF `/etc/config/bm_wanbind`, NEVER ASKED OVER UBUS, and that is the
// whole reason this is a file and not four lines in `pools.uc`. bm-wanbind is
// an optional package and may be stopped; a gate that asked its daemon would
// lapse exactly when somebody was deleting something. `api/uci.sectionsOfType`
// reads through a fresh cursor rather than the snapshot cache
// (`packages/bm-agent/files/usr/share/ucode/bm/api/uci.uc:18`), so what is
// answered here is what is on disk at the moment of the call.
//
// DISABLED SECTIONS ARE NOT ABSENT, and the two halves disagree about that on
// purpose. `bindingsOn` NAMES a disabled binding, marked `(off)`: it still
// points at a session that is about to stop existing, and the operator who
// switched it off is the one best placed to say whether that matters.
// `instanceUsing` IGNORES a disabled instance: an instance that is off is
// handing out nothing right now, so nothing is taken away from anybody by the
// edit. `binderPresent` ignores the flag entirely - a disabled instance is
// still somebody's configuration, and the thing it gates (tearing a shared
// firewall zone down) costs every bound client if it is wrong.
//
// NOTHING HERE WRITES. Four reads and five sentences; the verbs that act on
// them are `bm.pppoe.ctl.pools`'s.

import { exists as fileExists } from 'bm.api.fs';
import { sectionsOfType } from 'bm.api.uci';
import { debug } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';
import { text } from 'bm.lib.uci_values';

const WANBIND = 'bm_wanbind';
const WANBIND_FILE = '/etc/config/bm_wanbind';

/** The spellings of "switched off" a uci flag is written in around here. Not
 * `lib.uci_values.uciBoolean`: that answers what TRUE looks like, and these
 * two readers both ask the opposite question of a value whose absence means
 * ON. Kept as the list `bm/pppoe/service.uc:455` and `:481` each carried. */
const OFF = [ '0', 'no', 'off', 'false', 'disabled' ];

/**
 * Sections of one type in `bm_wanbind`, as `{name, index, options}` rows in
 * file order, or an empty list when the package is not there.
 *
 * `sectionsOfType` and not `snapshot`: a router doing per-client binding holds
 * thousands of `direct` sections, and converting the whole package to read two
 * options off some of them is the cost [K3] exists to refuse.
 *
 * A router with no bm-wanbind installed answers `[]` from the api itself and is
 * the ordinary case, not a failure. A REFUSAL or a `null` - the package would
 * not open - is a different fact and is logged, then treated as nothing found:
 * the two gates below are about what somebody has configured, and a file
 * nobody can read configures nothing this daemon can name. `binderPresent` is
 * the one that must not fold them, and it does its own read for that reason.
 */
function sectionsOf(kind) {
	let rows = sectionsOfType(WANBIND, kind);

	if (type(rows) == 'array')
		return rows;

	debug('cannot read ' + WANBIND + ' ' + kind + ' sections; this gate is answering from nothing');

	return [];
}

/**
 * `eth1.835` and `eth1m3` -> `eth1`: the device under whatever rides on it.
 *
 * Both shapes, because a pool in direct carrier mode gives every member its own
 * macvlan. The binder learned that shape and this did not, so an instance
 * configured with `eth1m3` matched the pool's sessions from its own side while
 * this gate said no instance was on `eth1` at all - and let the pool be deleted
 * out from under it, which is the one thing this function exists to prevent.
 *
 * NOT `bm.model.pool_naming.carrierMatches`, which asks a different question.
 * That one is DIRECTIONAL - "is this device one of that carrier's" - and both
 * values compared below are configuration somebody typed: an instance may be
 * written `eth1m3` and a pool `eth1.835`, and neither is the other's carrier.
 * Reducing both to the port is the only comparison that answers "the same
 * cable" in every pairing.
 */
export function baseOf(device) {
	let dot = index(device, '.');

	if (dot >= 0)
		return substr(device, 0, dot);

	let slot = match(device, /^(.+)m[0-9]+$/);

	return slot ? slot[1] : device;
};

/**
 * The enabled bm-wanbind instance whose carrier overlaps this one, or null.
 * The delete gate: a pool the binder is handing clients to does not go away
 * on one click. `force` exists, and the app keeps its own gate besides.
 */
export function instanceUsing(carrier) {
	for (let row in sectionsOf('instance')) {
		if (text(row.options.enabled) in OFF)
			continue;

		let theirs = text(row.options.carrier);

		if (length(theirs) && baseOf(theirs) == baseOf(carrier))
			return row.name;
	}

	return null;
};

/**
 * The one-to-one bindings that leave by these interfaces.
 *
 * The other half of the delete gate, and it was missing. `instanceUsing` asks
 * about instances - a whole LAN sharing a pool of WANs - and a pool can equally
 * be carrying a binding that names one session by hand. Deleting the pool under
 * one of those took the session away and left the binding holding an address
 * with no way out, and nothing anywhere said so.
 *
 * Disabled bindings are named too, marked as such - see the header.
 */
export function bindingsOn(sections) {
	let wanted = {};

	for (let name in (type(sections) == 'array') ? sections : [])
		wanted[name] = true;

	let found = [];

	for (let row in sectionsOf('direct')) {
		let wan = text(row.options.wan);

		if (!length(wan) || wanted[wan] !== true)
			continue;

		let off = text(row.options.enabled) in OFF;

		push(found, off ? (row.name + ' (off)') : row.name);
	}

	return found;
};

/**
 * Whether bm-wanbind is configured on this router at all.
 *
 * The gate for tearing a zone down. An empty pool zone is still the zone the
 * binder's WANs masquerade through; deleting it while an instance exists
 * would take every bound client off the internet to tidy up a list. Enabled
 * or not is deliberately ignored - a disabled instance is somebody's
 * configuration, not their absence.
 *
 * AND AN UNREADABLE `bm_wanbind` ANSWERS TRUE, which is the opposite of what
 * `sectionsOf` hands back and is deliberate: the cost of keeping an empty zone
 * is nothing, and the cost of deleting a needed one is every client. The two
 * cases are told apart here rather than folded, because `sectionsOf`'s empty
 * list is the right answer for the other two gates and the wrong one for this.
 */
export function binderPresent() {
	let rows = sectionsOfType(WANBIND, 'instance');

	if (type(rows) == 'array')
		return (length(rows) > 0);

	// NOT AN ARRAY IS TWO DIFFERENT ROUTERS, and `api/uci` cannot tell them
	// apart: it answers `null` both for a package with no file and for one that
	// would not parse. So the file is asked about directly, and only here -
	// `/etc/config` is `api/uci_cursor`'s own CONFIG_DIR and the path is spelled
	// out rather than derived because this is the one question in the tree that
	// turns on the difference.
	//
	// It is asked SECOND, never first: a probe's uci store holds packages no
	// file backs, and a fixture that has written `config instance` has a binder
	// whatever `/etc/config` says.
	if (!fileExists(WANBIND_FILE)) {
		debug('there is no ' + WANBIND_FILE + ', so there is no binder to keep a zone for');

		return false;
	}

	debug('cannot read ' + WANBIND + ' and its file is there; the firewall zone is being kept rather than removed');

	return true;
};

/** What `force` means on the wire. `true` from a bus that types it and `'1'`
 * from a CLI that does not, and nothing else - a spelling this does not know
 * is not force. */
export function forced(args) {
	if (type(args) != 'object')
		return false;

	return (args.force === true || args.force == '1');
};

/** The sentence an instance on this carrier is refused with. */
export function instanceRefusal(binder, carrier) {
	return sprintf('bm-wanbind instance %s hands clients to WANs on %s; disable it first or pass force',
		binder, carrier);
};

/** The sentence an edit that drops members is refused with: the sessions are
 * going and the bindings on them are not. */
export function editRefusal(bound) {
	return sprintf('one-to-one binding(s) %s leave by sessions this edit removes; delete or re-point them on the WAN Binding side first, or pass force',
		join(', ', bound));
};

/** The same, for a whole pool going away. */
export function deleteRefusal(bound, id) {
	return sprintf('one-to-one binding(s) %s leave by sessions of pool %s; delete or re-point them on the WAN Binding side first, or pass force',
		join(', ', bound), id);
};

/** What `logread` says when an edit went through on `force` anyway. */
export function editForcedNotice(id, bound) {
	return sprintf('pool %s edited with force; binding(s) %s still name sessions it no longer dials',
		id, join(', ', bound));
};

/** And when a delete did. Longer, because what happens to those clients next
 * is not one thing: it is whatever each binding was told to do when its WAN
 * goes down. */
export function deleteForcedNotice(id, bound) {
	return sprintf('pool %s removed with force; binding(s) %s still name its sessions and are now held or on the default connection, depending on what each was told to do when its WAN goes down',
		id, join(', ', bound));
};
