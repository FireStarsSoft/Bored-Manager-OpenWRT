// The five verbs that change a pool, and the order they land in: record first,
// network sections next, firewall after, reloads last and coalesced. A delete
// undoes them the other way round: firewall, network sections, record, reloads.
//
// THE ORDER IS THE INVARIANT THE PACKAGE STANDS ON. The record is written
// before the interfaces and removed after them, so a flow interrupted anywhere
// leaves a record that covers everything written and `pool_delete` can always
// clean up. The reverse order leaves sections nothing knows the name of.
//
// WHAT THIS FILE DECIDES AND WHAT IT ONLY ASKS. Whether a spec may be written
// at all is `bm.pppoe.model.record.check`'s, which takes the router's shape as
// plain data; gathering that shape - netifd, /sys, /proc, the other pools, the
// tables already claimed - is this file's, and it is the whole of the first
// half below. Whether an edit may take a session away from bm-wanbind is
// `ctl/gates.uc`'s. Which uci sections a record implies is
// `bm.pppoe.model.desired`'s, written by `pppoe/sections.uc` until T51.
//
// THE FIREWALL RECONCILER LIVES HERE, and that is §11's instruction rather
// than this file's preference (`packages/docs/architecture.md` §11 T47, and §4.11
// which says in as many words that `reconcile` is not `api/firewall` material).
// A zone is derived from the pool records by the same code that writes the
// interfaces, so there is no way to create a pool without its firewall - which
// is exactly what the old model got wrong, writing the zone over SSH and
// leaving every other road to a pool dialling fine and carrying not one client
// packet. Ownership is by NAME: a pool names its zone, this makes that zone
// exist and keeps the pool's own entries on it, and anything it cannot
// recognise as some pool's is carried over untouched.
//
// THE GUARD IS THE ONE NEW BEHAVIOUR (§5.2, [P3]). `pool_create`, `pool_add`,
// `pool_set` and `pool_delete` are four of §5.2's closed arming list, so each
// runs inside `bm.ctl.guarded.withGuardAsync` - which reads the policy, asks
// `bm.agent` to arm a countdown, runs the work, and hangs the guard record off
// the reply. `pool_check` writes nothing and is NOT on the list. Nothing here
// touches `guard.json`, a snapshot or a timer: that is all `bm-agent`'s, and
// the wrapper is the only thing that talks to it.
//
// `withGuardAsync` AND NOT `withGuard`, on a daemon that has not deferred its
// requests yet. The two differ only on the arm and join roads, where the async
// one waits for `bm.agent`'s reply before it runs the work; on the `off` road -
// which is every call on a router at today's default policy - it runs `fn` and
// calls `done` before it returns, exactly as the synchronous door does. T50
// gives `pppoe/view/ubus.uc` the `defer`/`reply` pair this shape was written
// for; until then `pppoe/service.uc` hands in a `done` that captures the reply
// and says so if the road ever went asynchronous under it.

import {
	commit as fwCommit,
	ensureZone,
	lanZone,
	removeZone,
	setZoneList,
	zones as fwZones
} from 'bm.api.firewall';
import {
	ensureForwarding,
	flowOffload,
	removeForwarding
} from 'bm.api.firewall_forwardings';
import { listDir, readText, stat, takePayload, writeAtomic } from 'bm.api.fs';
import {
	devices as netifdDevices,
	down as netifdDown
} from 'bm.api.netifd';
import { meminfo } from 'bm.api.proc';
import { moduleLoaded, netDevices } from 'bm.api.sysfs';
import {
	get as uciOption,
	invalidate,
	sectionsOf,
	snapshot,
	writeOptions
} from 'bm.api.uci';
import { refusedBeforeGuard, withGuardAsync, wouldArm } from 'bm.ctl.guarded';
import { isRefusal, reasonOf } from 'bm.lib.errors';
import { debug, err, notice } from 'bm.lib.log';
import { text } from 'bm.lib.uci_values';
import { memberDeviceFor, sectionFor, vlanOfSection } from 'bm.model.pool_naming';
import { carrierRefusal } from 'bm.pppoe.model.record_check_carrier';
import * as gates from 'bm.pppoe.ctl.gates';
import * as legacy from 'bm.pppoe.ctl.legacy';
import * as records from 'bm.pppoe.ctl.records';
import * as record from 'bm.pppoe.model.record';
import { fw4Zone, validMac } from 'bm.pppoe.model.record_values';
import * as network from 'bm.pppoe.ctl.network';
import * as supportCtl from 'bm.pppoe.ctl.support';
import { create as reloadQueue } from 'bm.pppoe.ctl.reload';
import { read as reloadConfiguration } from 'bm.pppoe.ctl.reload_config';

const FIREWALL = 'firewall';
const NETWORK = 'network';
const SYS_NET = '/sys/class/net';

const LEGACY_REFUSAL = 'this is a pool from the old model - delete it and create it again as a pool of VLANs';

const reloads = reloadQueue(reloadConfiguration);

/** A network reload is owed. Public because `pppoe/service.uc actionCall`
 * still writes `option auto` and needs one; T49 moves that caller. */
export function reloadSoon(removed) {
	return reloads.request(true, false, removed);
};

/** A firewall reload is owed. */
export function firewallSoon() {
	return reloads.request(false, true, null);
};

// ---------------------------------------------------------------------------
// The live half, injected.
//
// Two facts about the running session tables are needed here and owned by
// `pppoe/service.uc` until T48 gives them to `ctl/live.uc`: which of a pool's
// members are UP right now (the gate's "this change redials" warnings), and
// the rebuild that has to follow a write. Handed in rather than imported,
// because a controller importing the flat service would be the cycle T47 is
// taking apart.

let live = {
	liveUpOf: (id) => ({}),
	rebuild: () => null
};

/** Wire the two live hooks. `pppoe/service.uc` calls this at import time; T48
 * re-points it at `ctl/live.uc` and T51 removes the seam. */
export function attachLive(deps) {
	if (type(deps) != 'object')
		return false;

	if (type(deps.liveUpOf) == 'function')
		live.liveUpOf = deps.liveUpOf;

	if (type(deps.rebuild) == 'function')
		live.rebuild = deps.rebuild;

	return true;
};

// ---------------------------------------------------------------------------
// Asking the router what exists.

/**
 * `{ name: { up, macaddr } }` from netifd, or sysfs when it does not answer.
 * An explicit set reads those devices only. With no set, a large inventory
 * is narrowed to eligible, non-derived carriers before reading attributes.
 * Null means unread, and the validation gate softens to warnings then.
 *
 * The two readings are NOT the same shape at the source - netifd answers
 * `present/up/carrier/macaddr/type` and sysfs answers `operstate` and an
 * `address` - so both are narrowed here to the two keys the gate reads.
 */
export function deviceInfo(wanted) {
	if (wanted == null) {
		let names = listDir(SYS_NET);
		// Large routers cannot send every device in one ubus message. Filter
		// carrier candidates before asking for attributes; derived macvlans are
		// excluded by ownership, just as they are in the carriers view.
		if (type(names) == 'array' && length(names) > 512) {
			let derived = {};
			for (let one in records.pools()) {
				for (let member in one.members) {
					let child = memberDeviceFor(one, member.vlan);
					if (child != one.carrier) derived[child] = true;
				}
			}
			wanted = filter(names, (name) => !carrierRefusal(name) && !derived[name]);
		}
	}
	let reply = netifdDevices(wanted);

	if (type(reply) == 'object' && !isRefusal(reply)) {
		let out = {};
		let found = false;

		for (let name in reply) {
			let entry = reply[name];

			out[name] = { up: entry.up === true, macaddr: text(entry.macaddr) };
			found = true;
		}

		if (found || wanted != null)
			return out;
	}

	// The fallback `api/netifd.devices`' own docstring names: /sys/class/net,
	// one row per device. A REFUSAL - a /sys holding more devices than that
	// door will walk - is `null` here like any other unread, and the gate
	// softens its existence checks to warnings on a null. That is the honest
	// answer: a router with three hundred interfaces is one this fallback
	// cannot describe, and guessing would refuse pools over a device it simply
	// did not look at.
	let rows = netDevices(wanted);

	if (type(rows) != 'array')
		return null;

	let out = {};

	for (let row in rows) {
		out[row.name] = {
			up: (text(row.operstate) == 'up'),
			macaddr: text(row.address)
		};
	}

	return out;
};

/** The carrier's MAC, lowercased, or '' when it cannot be known right now. */
export function carrierMacOf(name, devices) {
	let info = devices ? devices : deviceInfo([name]);

	if (info && exists(info, name) && validMac(info[name].macaddr))
		return lc(info[name].macaddr);

	let raw = readText(SYS_NET + '/' + name + '/address', 256);

	if (type(raw) == 'string' && validMac(trim(raw)))
		return lc(trim(raw));

	return '';
};

/**
 * Whether the macvlan kernel module is loaded. Only direct + mac_mode auto
 * cares, and the gate treats a missing module as a warning, never a refusal -
 * a false "missing" on an unusual kernel must not block a pool.
 *
 * `api/sysfs.moduleLoaded` separates "this kernel has no macvlan" from "/sys
 * could not be read", which `type(lsdir(...)) == 'array'` never could; the
 * gate wants the second as `null` rather than as a false.
 */
export function macvlanReady() {
	let loaded = moduleLoaded('macvlan');

	return (type(loaded) == 'bool') ? loaded : null;
};

/** Every interface section name in /etc/config/network, or null. */
export function networkSectionNames() {
	let names = sectionsOf(NETWORK, 'interface');

	if (type(names) != 'array')
		return null;

	let out = {};

	for (let name in names)
		out[name] = true;

	return out;
};

/**
 * What this router can carry, as far as this daemon can tell.
 *
 * `flowOffload` comes from `api/firewall_forwardings` rather than from a
 * reading of the firewall config made here, because a second reader of one
 * option is a second answer waiting to disagree with the first - and that api
 * is the one `bmctl tune` and the app both act on. (Until T47 this arrived
 * through `bm.tune`, which is itself one line over the same api.)
 */
export function routerFacts() {
	let mem = meminfo();
	let members = 0;

	for (let one in records.pools())
		members += length(one.members);

	return {
		flowOffload: flowOffload(),
		memAvailableKb: (type(mem) == 'object') ? mem.availableKb : null,
		memTotalKb: (type(mem) == 'object') ? mem.totalKb : null,
		members: members
	};
};

// ---------------------------------------------------------------------------
// The spec, however it arrived.

/**
 * Read a spec out of a 0600 file, and delete the file.
 *
 * The file is how credentials get onto the router without ever being an
 * argument to anything: the caller writes it with umask 077 and passes only
 * its path. `api/fs.takePayload` is the door, and it makes three checks the
 * shipping copy did not - `lstat` rather than `stat` so a symlink is seen as
 * one, uid 0, and mode 0600 - each closing a way a world-writable /tmp turns
 * this into an arbitrary-file read as root.
 *
 * THE SENTENCES ARE THIS FILE'S, and the slugs are the api's. `api/fs` answers
 * `{ok:false, reason:'payload-mode-too-open'}`; what LuCI and the CLI render is
 * the reply's `reason`, so the four sentences 2.5.0 shipped are kept verbatim
 * and the three NEW refusals get sentences of the same shape. A slug in a
 * dialog is not a sentence anybody can act on.
 */
const PAYLOAD_SAID = {
	'bad-payload-path': 'the payload has to be a plain file directly in /tmp',
	'payload-missing': 'the payload could not be read - it may already have been consumed',
	'payload-unreadable': 'the payload could not be read - it may already have been consumed',
	'payload-not-json': 'the payload is not valid JSON',
	'payload-not-an-object': 'the payload is not a spec object',
	'payload-not-a-regular-file': 'the payload has to be a regular file, not a symlink - write it again in /tmp',
	'payload-not-root-owned': 'the payload has to be owned by root - write it as root, with umask 077',
	'payload-mode-too-open': 'the payload has to be mode 0600 - anybody could have read it already, so write it again with umask 077'
};

function payloadRefusal(answer) {
	let slug = reasonOf(answer);

	return {
		ok: false,
		reason: exists(PAYLOAD_SAID, slug) ? PAYLOAD_SAID[slug] : ('the payload was refused: ' + slug)
	};
}

/** The spec of a call: the named file when `source` is set, the args inline
 * otherwise. One shape for pool_check, pool_create and pool_set. */
function specOfCall(args) {
	let source = text(args.source);

	if (!length(source))
		return { ok: true, spec: args };

	let taken = takePayload(source);

	if (isRefusal(taken))
		return payloadRefusal(taken);

	return { ok: true, spec: taken.payload };
}

// ---------------------------------------------------------------------------
// The validation gate, with the router's current shape gathered in.

/** What `option wan_table_base` says on this router, unread. Handed to the
 * model as it reads on disk rather than as a number, so the one reader of it
 * is `bm.model.tables.bandOf`. */
function wanTableBase() {
	return uciOption('bm_wanbind', 'main', 'wan_table_base');
}

/** Sections of one type, or an empty list when the package would not load -
 * which the gate softens on its own, the way it always has. */
function claimRows(pkg, kind) {
	let snap = snapshot(pkg);

	if (snap.read !== true) {
		debug('cannot read the routing tables already claimed in ' + pkg + ': ' + text(snap.reason));

		return [];
	}

	let out = [];

	for (let row in snap.sections) {
		if (row.type == kind)
			push(out, row);
	}

	return out;
}

/**
 * Every routing table claim on this router, as the two lists that carry them.
 *
 * Read in file order: the claims arrive in a fixed order, and that order is
 * what makes the gate's answer the same twice. What is skipped - a binding
 * onto one of these pools' own sessions - is the model's decision, not this
 * reader's, because it needs the pool prefixes to make it.
 */
function tableClaims() {
	let out = { bindings: [], ip4tables: [] };

	for (let row in claimRows('bm_wanbind', 'direct')) {
		push(out.bindings, {
			id: row.name,
			wan: text(row.options.wan),
			table: text(row.options.table)
		});
	}

	for (let row in claimRows(NETWORK, 'interface')) {
		push(out.ip4tables, {
			name: row.name,
			table: text(row.options.ip4table)
		});
	}

	return out;
}

/**
 * The whole gate: `{ok, findings}`, ok meaning no finding is an error.
 *
 * Every fact the model needs, gathered here and handed over as plain data -
 * which is what lets `packages/ci/probes/pppoe/record_check.uc` ask the same
 * questions with no router underneath at all.
 */
export function gate(one, creating, previous) {
	let others = [];

	for (let other in records.pools()) {
		if (other.id != one.id)
			push(others, other);
	}

	let claims = tableClaims();

	return supportCtl.checked(record.check(one, previous, {
		creating: creating,
		// Only when creating, because that is the only question it answers and
		// building it is two passes over the whole file.
		taken: creating ? records.takenIds() : {},
		devices: deviceInfo(),
		sections: networkSectionNames(),
		liveUp: live.liveUpOf(one.id),
		others: others,
		macvlanReady: macvlanReady(),
		router: routerFacts(),
		wanTableBase: wanTableBase(),
		bindings: claims.bindings,
		ip4tables: claims.ip4tables
	}), one, previous);
};

// ---------------------------------------------------------------------------
// The firewall reconciler.

/** A uci list option as an array, however it reads back: absent, one string,
 * or a list. The entries are kept EXACTLY as the file holds them - `!eth9` and
 * `pppoe-ab+` included - because ownership is by the file's own spelling. */
function listOf(value) {
	if (type(value) == 'array') {
		let out = [];

		for (let one in value) {
			let entry = text(one);

			if (length(entry))
				push(out, entry);
		}

		return out;
	}

	let entry = text(value);

	return length(entry) ? [ entry ] : [];
}

function sameList(current, wanted) {
	if (length(current) != length(wanted))
		return false;

	for (let i = 0; i < length(current); i++) {
		if (current[i] != wanted[i])
			return false;
	}

	return true;
}

/** Whether this `list device` entry is the wildcard one of our pools writes. */
function ourPattern(pools, entry) {
	for (let one in pools) {
		if (entry == ('pppoe-' + one.prefix + '+'))
			return true;
	}

	return false;
}

/**
 * Whether this network-list entry is spelled by any of these pools' naming
 * rule. By pattern, deliberately not by the current member list: the entry a
 * pool_set just removed a member for is exactly the one that has to read as
 * ours so it can be dropped. The pool's prefix namespace is reserved - the
 * create gate refuses a derived name that would collide - so an entry that
 * parses as `<prefix><vlan>` belongs to this package to add and remove.
 */
function oursBy(pools, entry) {
	for (let one in pools) {
		if (vlanOfSection(one.prefix, entry) !== null)
			return true;
	}

	return false;
}

/** Every zone section of `/etc/config/firewall`, keyed by the name fw4 knows
 * it by, carrying the raw option lists this file rebuilds from. */
function zonesByName(snap) {
	let out = {};

	for (let row in snap.sections) {
		if (row.type != 'zone')
			continue;

		let name = text(row.options.name);

		if (!length(name))
			name = row.name;

		if (length(name))
			out[name] = row;
	}

	return out;
}

/** Every forwarding section this package owns: `bmfwd`, `bmfwd_<zone>`. */
function ownForwardings(snap) {
	let out = {};

	for (let row in snap.sections) {
		if (row.type != 'forwarding')
			continue;

		let name = row.name;

		if (name == 'bmfwd' || (length(name) > 6 && substr(name, 0, 6) == 'bmfwd_'))
			out[name] = { src: text(row.options.src), dest: text(row.options.dest) };
	}

	return out;
}

/**
 * The zone LAN clients sit in: the one holding the `lan` network.
 *
 * `api/firewall.lanZone` answers `null` for "no zone holds lan" and a REFUSAL
 * for "/etc/config/firewall would not load", and its own docstring refuses to
 * make the choice between them - so the choice is written out here. Both roads
 * fall back to the stock name, because a forwarding whose `src` names a zone
 * fw4 has never heard of is silently dropped and every session then dials
 * without carrying a packet; but only one of them is a router with no lan zone.
 */
function lanZoneName() {
	let list = fwZones();
	let found = (type(list) == 'array') ? lanZone(list) : null;

	if (type(found) == 'string')
		return found;

	if (type(list) != 'array')
		debug('the firewall config would not load, so the LAN zone is assumed to be "lan"');

	return 'lan';
}

/** The zone shape a pool asks for, as uci strings. `input`/`output`/`forward`
 * are written on CREATION only: a zone that already exists is somebody's, and
 * a pool joining it does not get to re-decide what it rejects. */
function zoneShape(want, creating) {
	let shape = {};

	if (creating) {
		shape.input = 'REJECT';
		shape.output = 'ACCEPT';
		shape.forward = 'REJECT';
	}

	shape.masq = want.masq ? '1' : '0';
	shape.mtu_fix = want.mtuFix ? '1' : '0';

	return shape;
}

/**
 * Write one zone's shape.
 *
 * `api/firewall.ensureZone` is the door, and it can only address a zone whose
 * SECTION NAME and `option name` are the same string - which is every zone this
 * package creates, and the one the old module wrote. A zone LuCI wrote is
 * `config zone 'cfg0492bc'` with `option name 'wan'`; handing `ensureZone`
 * either half of that would rename the operator's zone or duplicate it, so an
 * adopted section of that shape is written through `api/uci.writeOptions`
 * instead - the same two options, the same managed list, addressed by section.
 * Recorded as an api gap rather than worked around silently.
 */
function writeZoneShape(section, name, shape) {
	if (section == name)
		return ensureZone(name, shape);

	let wanted = { name: name };
	let managed = [ 'name' ];

	for (let key in shape) {
		wanted[key] = shape[key];
		push(managed, key);
	}

	return writeOptions(FIREWALL, section, wanted, managed);
}

/**
 * Whether the firewall still holds an entry of this pool, asked when a delete
 * was refused its firewall half. The record is what recognises such an entry,
 * so the pool stays while there is one, and does not when there is none: a
 * pool whose zone was never written has nothing to wait for. A file that is
 * there and would not load may hold one; a router without the file holds none.
 */
function holdsEntryOf(one) {
	let snap = snapshot(FIREWALL);
	let mine = (entry) => oursBy([ one ], entry) || ourPattern([ one ], entry);

	if (snap.read !== true)
		return (stat('/etc/config/' + FIREWALL) !== null);

	return length(filter(snap.sections, (row) => row.type == 'zone' &&
		length(filter([ ...listOf(row.options.network), ...listOf(row.options.device) ], mine)))) > 0;
}

/**
 * A reconcile that was refused, or whose commit was: the delta file goes back
 * to what it was before the first write.
 *
 * Every write `reconcile` makes is a saved delta record in `/tmp/.uci`. One
 * left there is written by the next commit of `firewall` by anybody - this
 * daemon, bm-wanbind's forwardings, a CLI `uci commit` - after this one has
 * said it was not. `staged` is the file as it stood before the first write, one
 * per package, so a `uci set firewall...` somebody has not committed is kept.
 *
 * NOT `api/uci.revert`: libuci answers OK for a delta file with a line it
 * cannot parse and empties nothing, and a restore behind a revert that did
 * work can still fail, with somebody else's edits already gone. One rename
 * does both or neither. After a commit that did not land it only puts back:
 * `api/uci.commit` has thrown the package's records away by then. A file that
 * stands as it did is left alone: a pass refused at its first write may find no
 * /tmp/.uci to write into, and has nothing to take back.
 *
 * What another process does while the reconcile is running is not seen: an edit
 * staged then goes with ours, an edit committed then is staged again, and a
 * commit made then has already written ours to /etc/config/firewall.
 */
function abandon(staged, why) {
	let undone = (readText('/tmp/.uci/' + FIREWALL) ?? '') == staged || !isRefusal(writeAtomic('/tmp/.uci/' + FIREWALL, staged, 0o600));

	invalidate(FIREWALL);

	return { ok: false, changed: !undone, reason: why + (undone
		? '; the edits of this attempt were taken back'
		: '; /tmp/.uci/firewall COULD NOT BE PUT BACK AS IT WAS - `uci changes firewall` shows what is staged now') };
}

/**
 * Make the firewall match the records.
 *
 * `pools` is every pool that should exist afterwards; `retiring` is the one
 * being deleted right now, or null. The retiring pool's memberships are
 * removed like any other stale entry - its prefix still recognises them - and
 * its zone is torn down when nothing else keeps it.
 *
 * Returns `{ ok, changed, reason? }`; `changed` is what tells the caller a
 * firewall reload is worth asking for.
 */
export function reconcile(pools, retiring) {
	let snap = snapshot(FIREWALL);

	if (snap.read !== true)
		return { ok: false, changed: false, reason: 'cannot open uci: ' + text(snap.reason) };

	let everyPool = retiring ? [ ...pools, retiring ] : pools;

	// What each zone should carry: masquerade and MTU fixing are the union of
	// what its pools ask - a shared zone masquerades if any pool needs it.
	let wanted = {};
	let order = [];

	for (let one in pools) {
		if (!exists(wanted, one.zone)) {
			wanted[one.zone] = { masq: false, mtuFix: false, lanForward: false, devices: [] };

			if (fw4Zone(one.zone))
				push(order, one.zone);
		}

		// The gate refuses such a name, but a record an earlier release wrote
		// can carry one. Asking `ensureZone` for it would refuse the whole pass,
		// and every other pool's firewall with it. So nothing is written for it,
		// and entries of ours already under that name go: fw4 never read them.
		if (!fw4Zone(one.zone))
			err('pool ' + one.id + ': the firewall zone ' + one.zone + ' was not written, because fw4 refuses a zone name that starts with a digit - move the pool to a zone with another name');

		let zone = wanted[one.zone];

		zone.masq = zone.masq || one.masq;
		zone.mtuFix = zone.mtuFix || one.mtuFix;
		zone.lanForward = zone.lanForward || one.lanForward;

		// One device pattern for the whole pool, rather than one network entry
		// per member.
		//
		// fw4's interface hotplug runs `fw4 -q network <name>` on every `ifup`,
		// and when that name is in a zone's `list network` it reloads the whole
		// firewall. A pool of five hundred sessions coming up after a reboot is
		// therefore up to five hundred full firewall reloads, each one parsing
		// a netifd dump of a few hundred kilobytes and rendering the ruleset
		// again. Nothing in this package caused it and nothing said so.
		//
		// `pppoe-<prefix>+` is fw4's own wildcard - it turns a trailing `+`
		// into `*` when it renders - so the zone matches every session's device
		// by name, including ones that dial after the ruleset was built. The
		// hotplug then finds the interface in no zone's network list and does
		// nothing.
		let pattern = 'pppoe-' + one.prefix + '+';

		if (!(pattern in zone.devices))
			push(zone.devices, pattern);
	}

	let held = zonesByName(snap);
	let lan = lanZoneName();
	let staged = readText('/tmp/.uci/' + FIREWALL) ?? '';
	let changed = false;
	let refused = null;

	// Zones the pools name: shaped, and their lists rebuilt as the foreign
	// entries in their current order plus our patterns in ours.
	for (let name in order) {
		let want = wanted[name];
		let current = held[name];
		let section = current ? current.name : name;
		let currentNetworks = current ? listOf(current.options.network) : [];
		let currentDevices = current ? listOf(current.options.device) : [];

		let shaped = writeZoneShape(section, name, zoneShape(want, !current));

		if (isRefusal(shaped)) {
			err('the firewall zone ' + name + ' was not written: ' + reasonOf(shaped));
			refused = 'the firewall zone ' + name + ' could not be written';
			continue;
		}

		if (!current || shaped.created === true || length(shaped.changed))
			changed = true;

		// Whatever else is in the zone keeps its place; what this package put
		// there is replaced by the pattern below. A router upgraded from the
		// per-member list therefore loses five hundred entries and gains one,
		// in one pass, and that pass is the last firewall reload the pool ever
		// causes on its own.
		let networks = [];

		for (let entry in currentNetworks) {
			if (!oursBy(everyPool, entry))
				push(networks, entry);
		}

		if (!sameList(currentNetworks, networks)) {
			if (isRefusal(setZoneList(section, 'network', networks)))
				refused = 'the firewall zone ' + name + ' could not be written';
			else
				changed = true;
		}

		let devices = [];

		for (let entry in currentDevices) {
			if (!ourPattern(everyPool, entry))
				push(devices, entry);
		}

		for (let entry in want.devices)
			push(devices, entry);

		if (!sameList(currentDevices, devices)) {
			if (isRefusal(setZoneList(section, 'device', devices)))
				refused = 'the firewall zone ' + name + ' could not be written';
			else
				changed = true;
		}
	}

	// Zones the pools no longer name, but which still hold entries shaped
	// like ours: the zone a pool_set just moved away from, the zone of the
	// pool being deleted. Our entries go; the zone goes with them when it is
	// empty, unclaimed, and the binder does not exist.
	for (let name in held) {
		if (name in order)
			continue;

		let current = held[name];
		let section = current.name;
		let networks = [];
		let devices = [];
		let dropped = false;

		for (let entry in listOf(current.options.network)) {
			if (oursBy(everyPool, entry))
				dropped = true;
			else
				push(networks, entry);
		}

		for (let entry in listOf(current.options.device)) {
			if (ourPattern(everyPool, entry))
				dropped = true;
			else
				push(devices, entry);
		}

		if (!dropped)
			continue;

		changed = true;

		if (isRefusal(setZoneList(section, 'device', devices)) ||
		    isRefusal(setZoneList(section, 'network', networks))) {
			refused = 'the firewall zone ' + name + ' could not be emptied';
			continue;
		}

		if (length(networks) || length(devices))
			continue;

		// Empty means empty in both lists. `devices` here is what is left after
		// this daemon's own patterns were taken out, so anything in it is a
		// device the operator put there by hand - and deleting the zone would
		// take it with them, along with whatever else they had set on the zone.
		// A zone with no networks and no devices of anybody's is the one this
		// daemon made and can remove.
		//
		// `removeZone(section, [])` is the api's own second gate on the same
		// fact: it re-reads the zone and refuses to delete one that still holds
		// a member this caller does not claim to own. The lists have just been
		// emptied, so an owned list of NOTHING is the honest argument.
		if (gates.binderPresent())
			continue;

		let gone = removeZone(section, []);

		if (isRefusal(gone))
			debug('the empty firewall zone ' + name + ' was kept: ' + reasonOf(gone));
		else if (gone.removed === true)
			notice('removed the empty firewall zone ' + name);
	}

	// One forwarding per zone that wants the LAN let in. The first keeps the
	// spelling the module used - `bmfwd` - which is what adopts a router the
	// old model configured; a second zone gets its own name beside it.
	let forwardings = ownForwardings(snap);
	let neededNames = {};
	let first = true;

	for (let name in order) {
		if (!wanted[name].lanForward)
			continue;

		let section = first ? 'bmfwd' : 'bmfwd_' + name;

		first = false;
		neededNames[section] = true;

		let current = forwardings[section];
		let made = ensureForwarding(section, lan, name);

		if (isRefusal(made)) {
			err('the LAN forwarding ' + section + ' was not written: ' + reasonOf(made));
			refused = 'the LAN forwarding ' + section + ' could not be written';
			continue;
		}

		if (!current || made.created === true || length(made.changed))
			changed = true;
	}

	for (let name in forwardings) {
		if (exists(neededNames, name))
			continue;

		if (isRefusal(removeForwarding(name)))
			refused = 'the LAN forwarding ' + name + ' could not be removed';
		else
			changed = true;
	}

	if (refused === null && changed && isRefusal(fwCommit()))
		refused = 'the firewall configuration could not be committed';

	return (refused === null) ? { ok: true, changed: changed } : abandon(staged, refused);
};

// ---------------------------------------------------------------------------
// The mutations. Record first, network second, firewall third, reloads last;
// `deletePool` says why it is the other way round.

/** Every interface section a pool's members are dialled as. */
function memberSections(one) {
	return map(filter(one.members, (member) => member.vlan >= 0), (member) => sectionFor(one.prefix, member.vlan));
}

/**
 * What every mutation that landed ends with: the reloads, and the tables the
 * daemon answers from. `fw` is what its firewall pass answered. One that would
 * not reconcile is LOGGED and never fatal to a write: the pool is written, and
 * a reload is owed either way.
 */
function settle(id, fw, removed) {
	if (!fw.ok)
		err('pool ' + id + ': ' + fw.reason);

	reloadSoon(removed);

	if (fw.ok && fw.changed)
		firewallSoon();

	live.rebuild();
}

/** A delete that stopped, in the log as in the answer. The pool keeps its
 * record and every interface section, so none is counted as removed. */
function notDeleted(id, why) {
	err('pool ' + id + ': ' + why);

	return { ok: false, id: id, removed: 0, reason: why };
}

/** The gate every mutation runs, and nothing is written. */
function checkOnly(args) {
	let id = text(args.id);

	if (records.legacyPool(id))
		return { ok: false, reason: LEGACY_REFUSAL };

	let given = specOfCall(args);

	if (!given.ok)
		return given;

	let previous = records.pool(id);
	let one = previous ? record.mergeSpec(previous, given.spec) : record.fromSpec(id, given.spec, time());
	let verdict = gate(one, previous ? false : true, previous);

	// What the router answered, beside what the answer means. A surface that
	// has to offer "turn flow offload on" needs to know it is off, and a
	// findings list is prose rather than a fact it can branch on.
	return { ok: verdict.ok, findings: verdict.findings, router: routerFacts() };
}

function createPool(id, spec) {
	if (records.legacyPool(id))
		return { ok: false, reason: LEGACY_REFUSAL };

	let one = record.fromSpec(id, spec, time());
	let verdict = gate(one, true, null);

	if (!verdict.ok)
		return { ok: false, reason: 'the spec did not pass validation', findings: verdict.findings };

	// The record is written before the interfaces, so a create interrupted
	// anywhere leaves a pool that pool_delete can remove cleanly. The reverse
	// order would leave sections nothing knows the name of.
	if (!records.remember(one))
		return { ok: false, reason: 'the pool record could not be written, so nothing was created' };

	let written = network.reconcile(one, null, carrierMacOf(one.carrier, null));

	if (!written.ok) {
		// The record stays behind on purpose: it is the only thing that knows
		// the names of whatever did get written.
		return { ok: false, reason: written.reason, id: id, created: length(written.added) };
	}

	settle(id, reconcile(records.pools(), null), null);

	return { ok: true, id: id, created: length(written.added) };
}

function setPool(args) {
	let id = text(args.id);
	let force = gates.forced(args);

	if (records.legacyPool(id))
		return { ok: false, reason: LEGACY_REFUSAL };

	let previous = records.pool(id);

	if (!previous)
		return { ok: false, reason: 'no pool called ' + id };

	let given = specOfCall(args);

	if (!given.ok)
		return given;

	let one = record.mergeSpec(previous, given.spec);
	let verdict = gate(one, false, previous);

	if (!verdict.ok)
		return { ok: false, reason: 'the spec did not pass validation', findings: verdict.findings };

	// The carrier moving out from under a binding instance.
	//
	// `remove` asks `instanceUsing` before a pool goes away; this is the same
	// hazard reached by a different verb. Point the pool at another port and
	// every session follows it, so the instance's pool empties while its pass
	// keeps writing the fail-closed catch-all - the whole LAN off, from an edit
	// that answered `ok`.
	//
	// On the CHANGE, never on the value. The overlap gate further down was once
	// written the other way and made a pool a binder used uneditable for ever;
	// an edit that leaves the carrier where it is takes nothing away from
	// anybody and is none of this gate's business.
	if (one.carrier != previous.carrier) {
		let binder = gates.instanceUsing(previous.carrier);

		if (binder && !force)
			return { ok: false, reason: gates.instanceRefusal(binder, previous.carrier) };
	}

	// Members leaving the pool, and the bindings that name them.
	//
	// `remove` has had a gate since 3.0.0 and this had none at all: an edit
	// that dropped a slot took the session with it and left any binding on that
	// session holding an address with no way out, silently. The same gate, on
	// the same evidence, with the same `force`.
	//
	// Built here rather than after the write, because a gate that ran after the
	// record was rewritten would be reporting on a pool that had already changed.
	let kept = {};

	for (let member in one.members)
		kept[sprintf('%d', member.vlan)] = true;

	let leaving = [];

	for (let member in previous.members) {
		if (!exists(kept, sprintf('%d', member.vlan)))
			push(leaving, sectionFor(previous.prefix, member.vlan));
	}

	let orphaned = length(leaving) ? gates.bindingsOn(leaving) : [];

	if (length(orphaned) && !force)
		return { ok: false, reason: gates.editRefusal(orphaned) };

	if (length(orphaned))
		notice(gates.editForcedNotice(id, orphaned));

	if (!records.remember(one))
		return { ok: false, reason: 'the pool record could not be rewritten, so nothing changed' };

	// Members leaving the pool are taken down while their sections still
	// exist - netifd will not tear down a session whose config has already
	// been deleted out from under it. The same list the gate above was built
	// from, so the two cannot disagree about which members are going.
	for (let name in leaving)
		netifdDown(name);

	let written = network.reconcile(one, previous, carrierMacOf(one.carrier, null));

	if (!written.ok)
		return { ok: false, reason: written.reason, id: id };

	settle(id, reconcile(records.pools(), null), map(written.removed, (vlan) => sectionFor(previous.prefix, vlan)));

	return {
		ok: true,
		id: id,
		changed: { added: written.added, removed: written.removed, rewritten: written.rewritten }
	};
}

function deleteLegacy(id, old, force) {
	let binder = gates.instanceUsing(old.carrier);

	if (binder && !force)
		return { ok: false, reason: gates.instanceRefusal(binder, old.carrier) };

	// The same gate the modern branch has. It was written for one branch and
	// this is the other one, so a router still holding a pool from 1.x - the
	// only routers this branch exists for - could have that pool taken out
	// from under a one-to-one binding with no refusal at all.
	let owned = legacy.sectionsOf(old);
	let bound = gates.bindingsOn(owned);

	if (length(bound) && !force)
		return { ok: false, reason: gates.deleteRefusal(bound, id) };

	if (length(bound))
		notice(gates.deleteForcedNotice(id, bound));

	for (let name in owned)
		netifdDown(name);

	let gone = legacy.remove(old);

	if (!gone.ok)
		return gone;

	records.forget(id);
	reloadSoon(owned);

	if (gone.firewallChanged)
		firewallSoon();

	live.rebuild();

	return { ok: true, id: id, removed: gone.removed, legacy: true };
}

function deletePool(args) {
	let id = text(args.id);
	let force = gates.forced(args);
	let old = records.legacyPool(id);

	if (old)
		return deleteLegacy(id, old, force);

	let one = records.pool(id);

	if (!one)
		return { ok: false, reason: 'no pool called ' + id };

	let binder = gates.instanceUsing(one.carrier);

	if (binder && !force)
		return { ok: false, reason: gates.instanceRefusal(binder, one.carrier) };

	// And the bindings that name one of these sessions by hand, which the
	// instance gate above cannot see. Deleting the pool under one of them takes
	// the session away and leaves the binding holding an address with no way
	// out - held or on the wrong line, depending on what it was told to do when
	// its WAN goes down, and silent either way.
	let bound = gates.bindingsOn(memberSections(one));

	if (length(bound) && !force)
		return { ok: false, reason: gates.deleteRefusal(bound, id) };

	if (length(bound))
		notice(gates.deleteForcedNotice(id, bound));

	// What cannot be read cannot be removed. Asked before the firewall lets go of
	// the pool: a zone that is made anew has lost what somebody had set on it.
	if (network.readState().interfaces === null)
		return notDeleted(id, 'the pool was not deleted, and nothing in /etc/config was changed: cannot read /etc/config/network');

	// The firewall goes first, because it can be refused for a reason that is
	// another pool's: one pass writes the zones of all of them. Refused here, it
	// has cost nothing and the pool goes on working. Refused with the interfaces
	// already gone, it would leave a record without them, and while there is one
	// `ctl/reload_config.uc` lets no reload go out, for any pool.
	//
	// A pool the firewall holds nothing of has nothing to wait for: two pools in
	// a zone that cannot be written would otherwise keep each other for ever. A
	// pass whose own edits are still staged has not answered that.
	let fw = reconcile(filter(records.pools(), (other) => other.id != id), one);

	if (!fw.ok && (fw.changed || holdsEntryOf(one)))
		return notDeleted(id, 'the pool was not deleted, and nothing in /etc/config was changed: ' + fw.reason);

	for (let name in memberSections(one))
		netifdDown(name);

	let gone = network.removeAll(one);

	if (!gone.ok) {
		// The pool stays, so what the pass above took out goes back in. A zone
		// it removed as empty is made anew, without an option somebody had added.
		let lost = fw.changed ? reconcile(records.pools(), null).reason : null;

		if (fw.changed && !lost)
			firewallSoon();

		return notDeleted(id, gone.reason + '; its sessions were taken down' + (lost ? ' and its firewall entries could not be put back: ' + lost : ''));
	}

	records.forget(id);
	settle(id, fw, memberSections(one));

	return { ok: true, id: id, removed: gone.removed };
}

// ---------------------------------------------------------------------------
// O102: the refusals that cost nothing, decided before a guard is armed.
//
// `bm.ctl.guarded.withGuardAsync` arms BEFORE it runs the work, which is right
// for a write - the snapshot has to exist before the risk - and wrong for a
// call that was never going to write. Until T52 every one of this object's
// five arming verbs paid a snapshot and a live countdown on `bm.agent` for a
// refusal it was always going to make, and because the agent will not arm a
// second guard while one is live, the corrected command sent a second later
// was refused too. `refusedBeforeGuard`'s own header carries the reasoning and
// the reply shape; these three readers are this file's half.
//
// EVERY CHECK BELOW STAYS IN THE VERB BODY AS WELL. These are an optimisation
// of the refusal road, never the authority: `createPool`, `setPool` and
// `deletePool` are what decide, they are reached by roads that do not come
// through here, and the router can change between the two.
//
// AND BOTH READERS ASK `wouldArm` FIRST, WHICH IS THE SENTENCE THAT KEEPS THIS
// FROM BEING A NET LOSS. The first draft of this block did not, and the paragraph
// it replaced said the cost was "one extra pass of a pure gate ... a walk over
// the member list". That was wrong, and reading `gate()` afterwards is what
// found it: `gate()` is not arithmetic. It dumps netifd (`deviceInfo`, uncached
// - one dump per call), reads `/sys/class/net` on the fallback road, walks the
// whole of `/etc/config/network` (`networkSectionNames`), reads every pool
// record twice over (`records.pools`, `records.takenIds`), and asks
// `tableClaims`, `macvlanReady` and `routerFacts`. Putting that in front of the
// wrapper made every ACCEPTED pool write do all of it TWICE - on `pool_add` and
// `pool_set`, the two verbs §7 already counts as the expensive ones at 5000
// sessions, and on the `off` road, which is the shipped default on every router
// today and what every probe and every `bmctl --no-guard` sends.
//
// There is nothing to buy on that road: the whole prize is a snapshot and a
// countdown that were never going to be spent. So where nothing would arm,
// these two answer `null` immediately and the guarded road decides exactly as
// it did before T52 - the same reads, in the same order, once.
//
// `bm/pppoe/ctl/settings.uc` DOES NOT ASK, and the asymmetry is deliberate
// rather than an oversight: its pre-flight is three integer comparisons against
// constants, it reads no router at all, and since D285 it is the ONLY copy of
// that check - `setSettings` no longer carries a second one, because the second
// one had no reachable caller and made an existing teeth case vacuous.
//
// WHAT IS DELIBERATELY NOT DECIDED HERE, said rather than left as a gap:
//
//   `pool_create`'s spec.   It lives in a 0600 file, and the one call that
//                           validates it is the call that CONSUMES it
//                           (`specOfCall` -> `takePayload`, which reads and
//                           unlinks). Running that out here would destroy the
//                           caller's file on the road where the GUARD refuses
//                           - today that road leaves the file untouched and
//                           the operator can simply send it again. So
//                           `pool_create` gets only the two refusals that
//                           cost nothing, and its spec refusals still arm.
//                           Every road LuCI and the app take is `pool_add`,
//                           `pool_set`, `pool_delete` or `settings_set`, and
//                           all four are covered in full.
//   a `pool_set` carrying   Same reason, same road: `source` means the spec is
//   `source`.               in a file, so the gate waits until inside.
//   a legacy id on          Not a refusal at all - `deletePool` sends it to
//   `pool_delete`.          `deleteLegacy`, which is a real write. Pre-refusing
//                           it here would break the one verb legacy pools have.

/**
 * What `pool_create`, `pool_add` and `pool_set` can refuse before a guard is
 * armed. Same checks their bodies make, in the same order, so the sentence a
 * caller gets cannot drift between the two roads.
 *
 * FENCED, AND THE FALLBACK IS "DECIDE NOTHING" - which is not belt and braces,
 * it is the thing that keeps this behaviour-preserving. Inside the wrapper a
 * raise is `withGuardAsync`'s to catch: `under()` turns it into `the guarded
 * call raised: ...`, a refusal the caller can read. Out here there is nothing
 * above this but the caller's own handler, so an early check that raised would
 * turn a verb that used to ANSWER into a verb that throws - a strictly worse
 * reply, on exactly the router whose state is odd enough to raise. Answering
 * null means "nothing cheap to say about this one", and the road inside the
 * guard then decides it, fenced, exactly as it did before T52.
 *
 * FOUND BY THE TEETH MATRIX, NOT BY READING: the `pppoe-ctl-records` case that
 * makes a 1.x record read as a member-less pool raises inside `gate()`, and the
 * first draft of this function let that out - which showed up as an unrelated
 * case reddening in the wrong place rather than as anything here.
 */
function writeRefusal(verb, args) {
	// Nothing to save where nothing would arm; see the section header. This is
	// the line that keeps the `off` road identical to what it ran before T52.
	if (!wouldArm(args.guard))
		return null;

	let id = text(args.id);

	try {
		if (records.legacyPool(id))
			return { reason: LEGACY_REFUSAL };

		if (verb == 'pool_create') {
			return length(text(args.source))
				? null
				: { reason: 'pool_create takes { id, source }; inline specs go to pool_add' };
		}

		let previous = (verb == 'pool_set') ? records.pool(id) : null;

		if (verb == 'pool_set' && !previous)
			return { reason: 'no pool called ' + id };

		// A spec in a file is the road that consumes it; see the section header.
		if (length(text(args.source)))
			return null;

		let one = previous ? record.mergeSpec(previous, args) : record.fromSpec(id, args, time());
		let verdict = gate(one, previous ? false : true, previous);

		return verdict.ok
			? null
			: { reason: 'the spec did not pass validation', findings: verdict.findings };
	}
	catch (e) {
		debug('pool ' + id + ': the early check raised and the guarded road will decide it: ' + e);

		return null;
	}
}

/** What `pool_delete` can refuse without touching anything: the pool is not
 * there, or somebody's binding still names it. Both are reads. */
function deleteRefusalEarly(args) {
	// As above. `gates.instanceUsing` and `gates.bindingsOn` read every wanbind
	// instance and every binding in the file, so this one is not free either.
	if (!wouldArm(args.guard))
		return null;

	let id = text(args.id);

	// Fenced for the reason `specRefusal` gives at length: out here a raise
	// would escape a verb that used to answer.
	try {
		if (records.legacyPool(id))
			return null;

		let one = records.pool(id);

		if (!one)
			return { reason: 'no pool called ' + id };

		if (gates.forced(args))
			return null;

		let binder = gates.instanceUsing(one.carrier);

		if (binder)
			return { reason: gates.instanceRefusal(binder, one.carrier) };

		let bound = gates.bindingsOn(memberSections(one));

		return length(bound) ? { reason: gates.deleteRefusal(bound, id) } : null;
	}
	catch (e) {
		debug('pool ' + id + ': the early delete check raised and the guarded road will decide it: ' + e);

		return null;
	}
}

/** A `freeRefusal` answer, as the reply a caller gets - `findings` carried
 * only where the gate produced some, so a refusal with none does not grow a
 * key the verb body would not have put there. */
function answerEarly(no, done) {
	return refusedBeforeGuard(no.reason,
		exists(no, 'findings') ? { findings: no.findings } : null, done);
}

// ---------------------------------------------------------------------------
// The published verbs. Four of them arm; `check` writes nothing and does not.

/** `pool_check`: the same gate every mutation runs, and nothing is written. */
export function check(args) {
	return checkOnly(args);
};

/** Create from a 0600 file - the path for callers that reach ubus by running
 * `ubus call`, where an inline password would sit in a command line. */
export function create(args, done, caller) {
	// O102, as far as this verb can go - see the section header for why the
	// spec inside the payload file is not among these.
	let no = writeRefusal('pool_create', args);

	if (no)
		return answerEarly(no, done);

	return withGuardAsync(args.guard, 'pool_create', () => {
		let id = text(args.id);
		let source = text(args.source);

		if (!length(source))
			return { ok: false, reason: 'pool_create takes { id, source }; inline specs go to pool_add' };

		let taken = takePayload(source);

		if (isRefusal(taken))
			return payloadRefusal(taken);

		return createPool(id, taken.payload);
	}, caller, done);
};

/** Create from inline args - the path for LuCI, which reaches this daemon
 * over the ubus socket where nothing is ever a command line. */
export function add(args, done, caller) {
	let no = writeRefusal('pool_add', args);

	if (no)
		return answerEarly(no, done);

	return withGuardAsync(args.guard, 'pool_add', () => createPool(text(args.id), args), caller, done);
};

/** `pool_set`: change fields on an existing pool, validated the same way
 * `create` is but against the record it already has - which is what lets it
 * catch a carrier moved out from under a live binding, or a member dropped
 * out from under one, that a create-time gate never has to. */
export function set(args, done, caller) {
	let no = writeRefusal('pool_set', args);

	if (no)
		return answerEarly(no, done);

	return withGuardAsync(args.guard, 'pool_set', () => setPool(args), caller, done);
};

/** `pool_delete`: refuse early (O102's `deleteRefusalEarly` above) when the
 * pool is not there or something still names it, then delete for real inside
 * the guard - `force` is the only way past either refusal. */
export function remove(args, done, caller) {
	let no = deleteRefusalEarly(args);

	if (no)
		return answerEarly(no, done);

	return withGuardAsync(args.guard, 'pool_delete', () => deletePool(args), caller, done);
};
