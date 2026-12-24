// The network reconciler: /etc/config/network, made to match the record.
//
// Given a pool record there is exactly one set of sections the router should
// have - one `config device` per tagged VLAN (or per macvlan slot, when the
// pool runs direct with derived MACs) and one `config interface` per member,
// every option derived by `bm.model.pool_naming`'s rules. This file computes
// the difference against what is there and writes only that, so a create, an
// edit and a repair are all the same operation and running it twice writes
// nothing the second time.
//
// Two deliberate asymmetries, both carried over unchanged from `pppoe/sections.uc`:
//
//   `option auto` is state, not configuration. It is how Disable is spelled
//   (netifd keeps a disabled interface visible in its dump, where `disabled`
//   would hide it), it belongs to the user's last press of the button, and a
//   reconcile must not undo it. It is the one option carried over untouched -
//   which is why it is in neither `MANAGED` nor `DEVICE_MANAGED` below, and
//   why `setAutostart` is the only thing here that writes it.
//
//   Removal is record-driven. Only sections derived from the PREVIOUS record
//   are taken off; a section that merely looks like ours but is in no record
//   is a ghost - reported by `stateOf`, never touched. Deleting by pattern
//   would make a typo in somebody's own config this package's fault.
//
// Nothing here logs a credential. The only thing that ever leaves this file
// about an account is which section refused it.
//
// WHY THIS FILE EXISTS AT ALL, AND WHY THE PORT IS NOT A MOVE (T51). Until
// T51 this was `pppoe/sections.uc`, one of the flat files, and it held its own
// `cursor()` from the `uci` C module. A flat file is classified `legacy` by
// `scripts/check-layering.mjs` and a legacy file may import a C module; a
// `ctl` file may not (`check-layering.mjs:2541-2543` - C modules are api/'s
// alone), so carrying the body across as it stood would have been refused by
// the gate on arrival. Every cursor call below therefore goes through
// `bm.api.uci` instead, and three things come with that door which the raw
// cursor did not have: a package that will not load is a refusal with a reason
// rather than an exception, a commit that lands invalidates the read cache and
// tells the other daemon to do the same, and the reads are the cached ones
// every other controller in this package already shares.
//
// AND WHY IT IS ITS OWN FILE rather than more of `ctl/pools.uc`, which is its
// main caller: `ctl/pools.uc` is 616 of the 700-line ctl ceiling and
// `ctl/live.uc` is 606, so neither has room for this, and the seam is a real
// one anyway - `ctl/pools.uc` owns the RECORD and the order things are written
// in, this file owns what `/etc/config/network` has to look like once that
// record is settled. Keeping record edits and network materialisation separate
// lets their callers use either operation without duplicating the other.
//
// ONE WRITE CURSOR PER RECONCILE, NOT `api/uci.writeOptions` PER SECTION.
// `writeOptions` implements exactly the diff-write this file's `writeSection`
// does - §4.5's own row cites `sections.uc:192-215` as its semantics - but it
// opens and loads the package twice per call, and a pool at `MEMBER_MAX` is
// two sections per member. §4.5's `open()` row ("one cursor per WRITE
// operation") is the door for a write that spans sections, which is what this
// is, and it is the same choice `ctl/records.uc` made for the record itself.

import {
	commit as uciCommit,
	open as openCursor,
	sectionsOfType as uciSectionsOfType
} from 'bm.api.uci';
import { err, notice } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';
import { text } from 'bm.lib.uci_values';
import { deviceSection, sectionFor, vlanOfSection } from 'bm.model.pool_naming';
import { abandon, staged, until } from 'bm.pppoe.ctl.support';
import { desired as desiredOf } from 'bm.pppoe.model.desired';
import { safeValue } from 'bm.pppoe.model.record_values';

const NETWORK = 'network';

// Every interface option this reconciler owns. Anything else in one of our
// sections - `auto` above all - is left exactly as found.
const MANAGED = [
	'proto', 'device', 'username', 'password', 'ipv6', 'peerdns', 'dns',
	'defaultroute', 'ip4table', 'metric', 'mtu', 'keepalive', 'service',
	'ac', 'ac_mac', 'host_uniq', 'demand', 'padi_attempts', 'padi_timeout',
	'pppd_options'
];

const DEVICE_MANAGED = [ 'type', 'ifname', 'vid', 'name', 'macaddr' ];

/** Option equality, where a UCI list may come back as one string. */
function same(current, wanted) {
	if (type(wanted) == 'array') {
		let have = type(current) == 'array' ? current : (current == null ? [] : [ current ]);

		if (length(have) != length(wanted))
			return false;

		for (let i = 0; i < length(wanted); i++) {
			if (text(have[i]) != text(wanted[i]))
				return false;
		}

		return true;
	}

	return text(current) == text(wanted);
};

/**
 * Current sections of one UCI type, as `{ name: options }`.
 *
 * `api/uci.sectionsOfType` answers an ARRAY of `{ name, index, options }`
 * (`api/uci_cursor.uc:441-453`) where the raw `cursor.foreach` this replaced
 * handed back one flat section per callback with its options at the top level
 * and its name under `.name`. The shape this file wants is neither, so the
 * conversion is here, once, rather than at each of the three call sites.
 *
 * A package that would not load answers something that is not an array, and
 * that is NOT the same as a package with no sections of this type - §4's
 * second convention. `null` is the first; `{}` is the second.
 */
function sectionsMap(kind) {
	let rows = uciSectionsOfType(NETWORK, kind);

	if (type(rows) != 'array')
		return null;

	let out = {};

	for (let row in rows)
		out[text(row.name)] = (type(row.options) == 'object') ? row.options : {};

	return out;
};

/**
 * The same map, read through the cursor about to be written.
 *
 * `pppoe/sections.uc` read this way, and the write roads keep reading this way
 * for two reasons that are both about the cursor rather than about the data.
 * `foreach` LOADS the package (`ucode-src/lib/uci.c:1961-1970`), so the cursor
 * that is about to be saved has the package in it however few writes the
 * reconcile turns out to make. And a section read here is the flat object uci
 * hands a `foreach` callback - options at the top level, name under `.name` -
 * which is the shape `writeSection` below compares against, so nothing is
 * reshaped between the read and the comparison.
 *
 * `stateOf` uses the read-only api/uci door. A caller handling several pools
 * can pass one readState() reading for that batch; no write cursor is opened.
 */
function sectionsVia(cur, kind) {
	let out = {};

	try {
		cur.foreach(NETWORK, kind, (section) => {
			out[text(section['.name'])] = section;
		});
	}
	catch (e) {
		return null;
	}

	return out;
};

/**
 * Write one section to exactly the wanted options, returning whether any write
 * happened. Unmanaged options survive; managed ones not wanted go.
 *
 * `cur` is the raw cursor `api/uci.open()` hands back on success
 * (`api/uci_cursor.uc:187-209` returns the cursor itself, or null), so the
 * calls below are the same calls `pppoe/sections.uc:192-215` made and the
 * write semantics are unchanged - including that a wanted value of `''` is
 * `set(..., '')`, which uci reads as a DELETE of that option. That was true
 * before this port and is left true by it; `api/uci.writeOptions` refuses `''`
 * for exactly that reason, and adopting its refusal here would change what a
 * record with an empty derived option does to a live router, which is a
 * behaviour change and not a port.
 */
function writeSection(cur, name, kind, wanted, current, managed) {
	let changed = false;

	if (!current) {
		cur.set(NETWORK, name, kind);
		changed = true;
	}

	for (let option in managed) {
		let want = exists(wanted, option) ? wanted[option] : null;

		if (want === null) {
			if (current && exists(current, option) && current[option] != null) {
				cur.delete(NETWORK, name, option);
				changed = true;
			}

			continue;
		}

		if (!current || !same(current[option], want)) {
			cur.set(NETWORK, name, option, want);
			changed = true;
		}
	}

	return changed;
};

/**
 * A cursor that may be written AND then saved.
 *
 * D47, and the one thing this port had to add rather than carry across.
 * `set` and `delete` load the package implicitly (`ucode-src/lib/uci.c:970-971`,
 * `:1127-1128`); `save`, `commit` and `revert` do NOT - all three resolve the
 * name over the already-loaded list and refuse with `UCI_ERR_NOTFOUND` when it
 * is not there (`:1585-1586`). `pppoe/sections.uc` never met that because it
 * read through the very cursor it wrote through, and `foreach` loads; this file
 * reads through `api/uci`'s cached cursor instead, so a reconcile that finds
 * everything already correct would reach `save()` having loaded nothing and
 * refuse a write it never needed to make.
 *
 * The load is BEFORE any write and not after, because `load()` discards a
 * stale configuration and re-reads the file (`uci.c`'s own wording), so loading
 * after a `set` would throw the `set` away.
 */
function writeCursor() {
	let cur = openCursor();

	if (cur === null)
		return null;

	// ATTEMPTED, NEVER REQUIRED. A package with no file yet is not an error:
	// `set` creates it, and a router that has never had a `config device` in
	// /etc/config/network is a perfectly ordinary router. What the load buys is
	// the OTHER case - a reconcile that finds everything already correct and
	// writes nothing, which would otherwise reach `save()` with nothing loaded.
	try {
		cur.load(NETWORK);
	}
	catch (e) {
		// Same reasoning: a package that would not load is still writable, and
		// `save()` below is what reports a write that did not land.
	}

	return cur;
};

/**
 * Save the delta records and commit them, saying so in the log if either half
 * did not happen. `{ ok }` when /etc/config/network now holds the writes, and
 * otherwise `abandon`'s refusal: nothing of them is in the file, and what was
 * staged `before` the first of them is staged again.
 *
 * TWO STEPS, NOT ONE, and both are tested. `pppoe/sections.uc` called
 * `uci.commit(NETWORK)` on its own cursor and read `null` as the failure; a
 * cursor from `api/uci.open()` has to `save()` its deltas to /tmp/.uci first
 * and then let `api/uci.commit` turn them into the file - which is also what
 * invalidates the read cache and tells the other daemon to drop its own, the
 * thing the raw cursor could not do. `bm/pppoe/ctl/records.uc:407` tests `save()` the
 * same way and for the same reason: a commit that silently failed would leave
 * interfaces written with no record naming them.
 *
 * `poolId` is only for the log line and may be null - `setAutostart` writes
 * sections belonging to members of a pool it was handed by name, not a record.
 */
function landed(cur, poolId, before) {
	let where = (poolId === null) ? 'the network configuration' : sprintf('pool %s: the network configuration', poolId);
	let refuse = () => abandon(NETWORK, before, 'the network configuration could not be committed');

	try {
		if (cur.save(NETWORK) !== true) {
			err(where + ' could not be written to /tmp/.uci');

			return refuse();
		}
	}
	catch (e) {
		err(where + ' could not be written to /tmp/.uci: ' + e);

		return refuse();
	}

	let done = uciCommit(NETWORK);

	if (done === null || done.ok !== true) {
		err(where + ' would not commit');

		return refuse();
	}

	return { ok: true };
};

/**
 * Everything one pool should have in /etc/config/network.
 *
 * `carrierMac` feeds the MAC rule and may be empty when the carrier could not
 * be asked - the device section is then written without `macaddr` rather than
 * with a hash of nothing, and the next reconcile with the MAC known adds it.
 *
 * `bm.pppoe.model.desired` since T45; re-exported here because this file is
 * where a caller reconciling the network already is, and asking one module
 * what should exist and another to make it so is the seam this package had
 * before T45.
 */
export function desired(one, carrierMac) {
	return desiredOf(one, carrierMac);
};

/**
 * Make the router match the record.
 *
 * `previous` is the record being replaced - null on a create - and is what
 * removal is driven by: a section is deleted only when the previous record
 * derives it and the new one does not. The caller takes the removed members
 * down *before* calling this; netifd is not told about any of it until the
 * caller reloads.
 *
 * Returns { ok, added, removed, rewritten, reason? } where added and removed
 * are VLAN lists and rewritten counts kept members whose sections changed.
 * With `ok: false` none of it is in /etc/config/network, and `staged` says that
 * it is still in /tmp/.uci, where the next commit of anybody lands it.
 */
export function reconcile(one, previous, carrierMac) {
	let want = desiredOf(one, carrierMac);

	// The last gate before a credential becomes a line in a config file. It
	// names the section, never the value - the value is a password.
	for (let name in want.interfaces) {
		let options = want.interfaces[name];

		if (!safeValue(options.username) || !safeValue(options.password)) {
			return {
				ok: false, added: [], removed: [], rewritten: 0,
				reason: name + ' has a username or password with a control character in it'
			};
		}
	}

	let before = staged(NETWORK);
	let cur = writeCursor();

	if (cur === null) {
		return {
			ok: false, added: [], removed: [], rewritten: 0,
			reason: 'cannot open uci'
		};
	}

	let interfaces = sectionsVia(cur, 'interface');
	let devices = sectionsVia(cur, 'device');

	if (interfaces === null || devices === null) {
		return {
			ok: false, added: [], removed: [], rewritten: 0,
			reason: 'cannot read /etc/config/network'
		};
	}

	let added = [];
	let removed = [];
	let rewritten = 0;

	// Removals first, record-driven. Sections the previous record derives and
	// the new record does not, whether interface or tagged device.
	if (previous) {
		for (let member in previous.members) {
			let name = sectionFor(previous.prefix, member.vlan);

			if (exists(want.interfaces, name))
				continue;

			if (exists(interfaces, name)) {
				cur.delete(NETWORK, name);
				push(removed, member.vlan);
			}

			let device = deviceSection(previous.id, member.vlan);

			if (exists(devices, device))
				cur.delete(NETWORK, device);
		}
	}

	// Devices before the interfaces that name them: netifd resolves `device`
	// by name, and a name nothing defines is an interface that never dials.
	// Not counted: a member is counted by its interface, below.
	for (let name in want.devices)
		writeSection(cur, name, 'device', want.devices[name], devices[name], DEVICE_MANAGED);

	for (let name in want.interfaces) {
		let existed = exists(interfaces, name);
		let changed = writeSection(cur, name, 'interface', want.interfaces[name], interfaces[name], MANAGED);

		if (!existed)
			push(added, vlanOfSection(one.prefix, name));
		else if (changed)
			rewritten++;
	}

	let done = landed(cur, one.id, before);

	if (!done.ok)
		return { ok: false, added: added, removed: removed, rewritten: rewritten, staged: done.changed, reason: done.reason };

	if (length(added) || length(removed) || rewritten) {
		notice(sprintf('pool %s: %d interface(s) added, %d removed, %d rewritten',
			one.id, length(added), length(removed), rewritten));
	}

	return { ok: true, added: added, removed: removed, rewritten: rewritten };
};

/**
 * Take every section a pool's record derives off the router.
 *
 * By derived name rather than by scanning for PPPoE interfaces, so a router
 * that had sessions before this package arrived keeps them. A name that is not
 * there is not an error: a pool half written by a create that was interrupted
 * is exactly the case this has to clean up.
 *
 * `sections` is what it took, for the caller whose next step is refused.
 */
export function removeAll(one) {
	let before = staged(NETWORK);
	let cur = writeCursor();

	if (cur === null)
		return { ok: false, removed: 0, reason: 'cannot open uci' };

	let interfaces = sectionsVia(cur, 'interface');
	let devices = sectionsVia(cur, 'device');

	if (interfaces === null || devices === null)
		return { ok: false, removed: 0, reason: 'cannot read /etc/config/network' };

	let removed = 0;
	let sections = [];

	for (let member in one.members) {
		let name = sectionFor(one.prefix, member.vlan);

		if (exists(interfaces, name)) {
			push(sections, { name: name, type: 'interface', options: interfaces[name] });

			if (cur.delete(NETWORK, name) !== null)
				removed++;
		}
	}

	// Device sections by name prefix rather than by the current member list: an
	// earlier shape of the pool may have left one for a VLAN the record no
	// longer carries, and this is the last chance to take it with us.
	for (let name in devices) {
		let stem = 'bmd_' + one.id + '_';

		if (length(name) <= length(stem) || substr(name, 0, length(stem)) != stem)
			continue;

		if (match(substr(name, length(stem)), /^[0-9]{1,4}$/)) {
			push(sections, { name: name, type: 'device', options: devices[name] });
			cur.delete(NETWORK, name);
		}
	}

	let done = landed(cur, one.id, before);

	if (!done.ok) {
		// Reported rather than swallowed, because of what the caller does next:
		// poolDelete forgets the record on success, and the record is the only
		// thing naming these sections. Losing it while they are still in
		// /etc/config/network leaves credentials nothing can list.
		return {
			ok: false, removed: removed,
			reason: done.reason + ', so the pool record is being kept' + (done.changed ? until('delete the pool again') : '')
		};
	}

	notice(sprintf('pool %s: removed %d interface(s)', one.id, removed));

	return { ok: true, removed: removed, sections: sections };
};

/** One interface reading for a synchronous batch of pools. The wrapper keeps
 * a failed read distinct from an omitted argument; callers do not retain it
 * between load, pass or rescan operations. */
export function readState() {
	return { interfaces: sectionsMap('interface') };
};

/**
 * What of a pool is actually written right now, and what merely looks like it.
 *
 * `written` maps each member's section name to `{ auto }` when the section is
 * in /etc/config/network - the input to the status machine, where a missing
 * section is a member shown as `unwritten` rather than a row that vanishes.
 * `ghosts` are sections that match the pool's naming rule but are in no
 * record: never touched, reported so somebody finds the rubbish.
 * Null means the configuration could not be read; it cannot prove that any
 * section is missing.
 */
export function stateOf(one, reading) {
	let out = { written: {}, ghosts: [] };
	let interfaces = type(reading) == 'object' ? reading.interfaces : sectionsMap('interface');

	if (interfaces === null)
		return null;

	let mine = {};

	for (let member in one.members)
		mine[sectionFor(one.prefix, member.vlan)] = true;

	for (let name in interfaces) {
		let options = interfaces[name];

		if (exists(mine, name)) {
			out.written[name] = { auto: text(options.auto) != '0' };
			continue;
		}

		if (vlanOfSection(one.prefix, name) !== null && text(options.proto) == 'pppoe')
			push(out.ghosts, name);
	}

	return out;
};

/** Set or clear `option auto '0'` - how Disable and Enable are spelled. */
export function setAutostart(names, enabled) {
	let before = staged(NETWORK);
	let cur = writeCursor();

	if (cur === null)
		return { ok: false, reason: 'cannot open uci' };

	for (let name in names) {
		if (enabled)
			cur.delete(NETWORK, name, 'auto');
		else
			cur.set(NETWORK, name, 'auto', '0');
	}

	let done = landed(cur, null, before);

	return done.ok ? { ok: true } : { ok: false, reason: done.reason };
};
