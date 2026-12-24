// Reading the router back: who already holds what, who has gone, and who has
// to be moved.
//
// T60, and the half of `bm/wanbind/reconcile.uc:56-698` that is about re-deriving the
// answer from the router rather than about handing WANs out [F26]. Four
// functions, and what they have in common is that every one of them is a
// question put to state this process did not write: the ip rules the kernel
// holds, the lease file dnsmasq wrote, the clock.
//
// That is what makes a restart free, and it is the design this package was
// built on: the rules ARE the record. The lease file says whose address each
// one is, the WAN table numbers say which line, and a daemon that came up
// thirty seconds ago reaches the same answer as one that has been running for
// a month. Nothing here consults `st` for ownership - it writes ownership INTO
// `st` from what it read.
//
// NOTHING HERE MAY ACT ON A MISSING ANSWER. A lease file that would not read
// is `null` and means "no information", never "nobody is here": read as the
// second, every owned rule becomes a stray, they are all deleted, the
// fail-closed catch-all installed earlier in the same pass stays up, and the
// whole LAN goes dark behind it. `adopt` below says where that is handled and
// why the keying changes when it happens.
//
// THE TWO COMPARATORS ARE KEPT. `sort(owned, (a, b) => a.pref - b.pref)` and
// the `since` sort in `remap` are the bodies as they shipped; T57's
// no-comparator gate covers the files that order rules for a PERSON to read
// (`check-layering.mjs`'s `KEY_SORTED_RE`), and neither of these is rendered
// anywhere. Moving them onto a zero-padded key would be a change to a sort
// this task is not about.

import { debug, notice } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

import * as rtnl from 'bm.api.rtnl';

import * as engine from 'bm.wanbind.ctl.engine';
import * as rules from 'bm.wanbind.ctl.rules';
import * as model from 'bm.wanbind.model.wans';

// The only address reader here. `hostAddress` reads the address out of a
// `<ip>/32` rule and its twin in `bm.lib.ipv4` matches a TRIMMED string where
// this matches the raw one (`probes/lib-ipv4.uc:124-125`). It decides which
// rules on the router are an instance's; swapping it is a change to that
// answer, made at T66 with the evidence in front of it.
import * as wans from 'bm.wanbind.model.wans_net';

// Configured tables identify retained rules while netifd omits ip4table on a
// down interface. They do not make that interface usable or allocate a seat.
function configuredTable(value) {
	if (type(value) == 'string') {
		if (!match(value, /^[0-9]{1,10}$/))
			return null;
		value = int(value);
	}
	return (type(value) == 'int' && value > 0 && value <= 4294967295) ? value : null;
}

function claimTable(owners, table, name) {
	if (table === null || type(name) != 'string' || !length(name))
		return;
	let key = sprintf('%d', table);
	if (owners[key] === null)
		owners[key] = { name: name, conflict: false };
	else if (owners[key].name != name)
		owners[key].conflict = true;
}

/**
 * Identify existing scoped client rules, without changing state or the router.
 *
 * The effective table wins. Only a down pool member with no effective
 * table can use its configured identity, from the network snapshot already
 * read for the pass. A missing answer or competing owner defers an uncertain
 * rule before adoption can classify it as a stray. No existing rule means no
 * adoption: the initial saved-choice allocation policy is unchanged.
 */
export function tableIdentity(st, present, pool, proof) {
	let given = type(proof) == 'object' ? proof : {};
	let lanCidr = type(given.lanCidr) == 'string' ? given.lanCidr : st.lanCidr;
	let owned = rules.ownedClientRules(present, st.instance, lanCidr);
	let effective = type(given.effectiveWans) == 'array' ? given.effectiveWans : pool;
	let owners = {};
	let byTable = {};
	let ambiguous = {};
	let untabled = [];

	for (let wan in effective)
		claimTable(owners, configuredTable(model.tableOf(wan)), wan.name);
	// A caller's wider list can add exclusions, never hide a pool collision.
	for (let wan in pool)
		claimTable(owners, configuredTable(model.tableOf(wan)), wan.name);

	for (let wan in pool) {
		let table = configuredTable(model.tableOf(wan));
		if (table !== null) {
			let key = sprintf('%d', table);
			if (owners[key]?.conflict === true)
				ambiguous[key] = true;
			else
				byTable[key] = wan.name;
		}
		else if (wan.up === false)
			push(untabled, wan);
	}

	let network = given.network;
	let read = type(network) == 'object' && network.read === true && type(network.sections) == 'array';
	if (length(untabled) && length(owned) && read) {
		let configured = {};
		let named = {};
		let duplicate = {};
		let configuredKeys = {};
		let configuredOwners = {};
		for (let section in network.sections) {
			if (type(section) != 'object' || section.type != 'interface' ||
			    type(section.name) != 'string' || !length(section.name))
				continue;
			let name = section.name;
			let options = type(section.options) == 'object' ? section.options : {};
			let table = configuredTable(options.ip4table);
			if (named[name] === true)
				duplicate[name] = true;
			named[name] = true;
			configured[name] = table;
			if (configuredKeys[name] === null)
				configuredKeys[name] = [];
			if (table !== null)
				push(configuredKeys[name], sprintf('%d', table));
			claimTable(configuredOwners, table, name);
		}
		for (let wan in untabled) {
			if (duplicate[wan.name] === true) {
				for (let key in configuredKeys[wan.name])
					ambiguous[key] = true;
				continue;
			}
			let table = configured[wan.name];
			if (table === null)
				continue;
			let key = sprintf('%d', table);
			let other = owners[key];
			if (duplicate[wan.name] === true || configuredOwners[key]?.conflict === true ||
			    (other !== null && (other.conflict === true || other.name != wan.name)))
				ambiguous[key] = true;
			else
				byTable[key] = wan.name;
		}
	}

	for (let one in owned) {
		let key = sprintf('%d', one.table);
		if (ambiguous[key] === true)
			return { read: false, deferred: true,
				reason: 'WAN table ownership is ambiguous, so this instance was left unchanged' };
		if (length(untabled) && !read && byTable[key] === null)
			return { read: false, deferred: true,
				reason: 'the network configuration could not be read to identify retained rules on a down WAN, so this instance was left unchanged' };
	}
	return { read: true, byTable: byTable };
};

/**
 * Forget clients whose lease has been gone longer than the grace.
 *
 * A lease that has gone is not acted on the moment it goes. The client keeps
 * its record and its WAN until the release grace runs out, because most of the
 * time a lease disappearing is a laptop closing its lid rather than somebody
 * leaving - and handing their line to the next person in the queue every time
 * would make the queue the only thing anybody ever experienced.
 */
export function expire(st, current, now) {
	if (current === null)
		return 0;

	let gone = [];

	for (let mac in st.devices) {
		if (current[mac])
			continue;
		if (now - st.devices[mac].lastSeenAt < st.instance.releaseGrace)
			continue;

		push(gone, mac);
	}

	for (let mac in gone) {
		debug('instance ' + st.instance.id + ': releasing ' + mac + ', its lease has been gone for a while');
		engine.forget(st, mac);
	}

	return length(gone);
};

/**
 * Rebuild who holds what from the rules on the router.
 *
 * Every client rule is examined once and either adopted - it names an address
 * this instance knows and a table one of its WANs owns - or removed. Two rules
 * claiming the same WAN, or the same client, cannot both be right; the lower
 * priority wins because that is the one the kernel would have matched, so the
 * survivor is the rule that was actually in effect.
 */
export function adopt(st, present, pool, current, now, proof) {
	let identity = tableIdentity(st, present, pool, proof);
	if (identity.read !== true)
		return { read: false, deferred: true, reason: identity.reason, adopted: 0, removed: 0 };
	let byTable = identity.byTable;

	// One address, one owner - and the owner is whoever the lease file says
	// holds it now.
	//
	// `st.devices` legitimately holds two records for one address: `expire`
	// keeps a departed client's record, address and all, for `release_grace`,
	// and dnsmasq can hand that address to somebody else inside that window.
	// Keyed on `device.ip` alone, the map was many-to-one with no tie-break,
	// and object keys are insertion-ordered - so when the departed record
	// happened to be the later one it won, and the rule belonging to the
	// client that is actually on the LAN was adopted onto a ghost. `fillQueue`
	// then re-queued the live client and `drain` bound it again, leaving TWO
	// client rules for one /32 pointing at two different tables: the kernel
	// takes the lower priority, so the packets left by a WAN nobody had chosen
	// while every page named the other one, and a two-line pool had both lines
	// eaten by one client.
	//
	// A held client is skipped for the same reason `drain` and `lease` skip
	// it: a hold means no rule, so a rule at its address is not its to keep.
	// Adopted anyway, one recycled address silently undid an operator's
	// `unassign`. The lease file is a TIE-BREAK, not a filter, and the
	// difference is a LAN.
	//
	// And `null` is NOT an empty lease file. The reader answers null for a
	// file it could not read and the caller must treat that as no information:
	// read as "nobody is here", every owned rule became a stray and was
	// deleted, the fail-closed catch-all installed earlier in this same pass
	// stayed up, and the whole LAN went dark behind it with nothing but a
	// `debug` line to say so. With no information, the old keying is the right
	// one.
	let named = (type(current) == 'object') ? current : null;
	let byIp = {};

	for (let mac in st.devices) {
		let device = st.devices[mac];

		// A held client has no rule - that is what holding it means - so a rule
		// at its address is not its to keep, whatever the lease file says.
		if (length(device.ip) && !st.held[mac]) {
			if (named === null || named[mac] != null)
				byIp[device.ip] = mac;
			else if (byIp[device.ip] == null)
				byIp[device.ip] = mac;
		}

		// Ownership is re-derived, so nothing is carried over from last pass.
		delete device.wan;
		delete device.pref;
		delete device.table;
	}

	st.wanOwners = {};
	st.wanCount = {};

	// Scoped to this instance's LAN, not merely to its priority range: the
	// ranges of two instances on one router overlap. See ownedClientRules.
	let owned = rules.ownedClientRules(present, st.instance, st.lanCidr);
	sort(owned, (a, b) => a.pref - b.pref);

	let strays = [];
	let occupied = [];
	let adopted = 0;

	for (let one in owned) {
		let ip = wans.hostAddress(one.cidr);
		let wan = ip ? byTable[sprintf('%d', one.table)] : null;
		let mac = ip ? byIp[ip] : null;

		// A rule beyond the seating limit is a stray, not an adoption. That is
		// the case an operator creates by lowering `clients_per_wan` on an
		// instance that is already full: the rules above the new limit are the
		// daemon's own, and leaving them would mean a limit that only applies
		// to clients who arrive later.
		if (!wan || !mac || !engine.wanRoom(st, wan) || st.devices[mac].wan) {
			push(strays, one);
			continue;
		}

		// A device a hand-placed binding follows keeps no rule of this
		// instance's. Adopting one would leave two rules for one address, the
		// lower-numbered binding deciding it, and this instance holding a WAN
		// open for traffic that never arrives - with every surface reporting
		// the client as bound to a line it does not use.
		if (st.reservedMacs[mac] !== null) {
			push(strays, one);
			continue;
		}

		let device = st.devices[mac];
		device.wan = wan;
		device.pref = one.pref;
		device.table = one.table;
		engine.claimWan(st, wan, mac);
		push(occupied, one.pref);
		engine.dequeue(st, mac);

		// A rule the router already had is what the sticky map should say, so
		// a daemon that restarted does not move everybody on its first pass.
		if (st.sticky[mac] != wan) {
			st.sticky[mac] = wan;
			st.dirty = true;
		}
		if (type(st.assignedAt[mac]) != 'int') {
			st.assignedAt[mac] = now;
			st.dirty = true;
		}

		adopted++;
	}

	let removed = 0;
	for (let one in strays) {
		debug(sprintf('instance %s: removing rule pref %d from %s table %d - it belongs to nobody here',
			st.instance.id, one.pref, one.cidr, one.table));
		if (rtnl.remove(one.pref, one.cidr, one.table))
			removed++;
		else
			push(occupied, one.pref);
	}
	engine.prefRebuild(st, occupied);

	return { adopted: adopted, removed: removed };
};

/**
 * How long each WAN has been failing, and who should be moved off it.
 *
 * The timer is what stops remap turning a five-second reconnect into every
 * client changing line. A WAN that has been in error for less than the grace
 * is simply a WAN nobody can be given; past the grace it is one whose client
 * is better off somewhere else.
 *
 * `model.state` is what decides "error", and since T60 it reads the api's
 * record as well as this package's own - `errorCode: null` against `''`. That
 * matters exactly here: `length(null)` is falsy in ucode, so on the api's
 * shape a WAN netifd had recorded an error on would have stopped reading
 * 'error', this map would have stayed empty, and nobody would ever have been
 * moved off a line that is down.
 */
export function errorTimers(st, pool, now) {
	let next = {};

	for (let wan in pool) {
		if (model.state(wan, st.instance.wanWarnUptime) != 'error')
			continue;

		let since = st.wanErrorSince[wan.name];
		next[wan.name] = (type(since) == 'int') ? since : now;
	}

	st.wanErrorSince = next;
};

/**
 * Move every client off a WAN that has been failing longer than the grace.
 *
 * ZERO DUMPS, which is the requirement [P6] states and the reason this is
 * reached from a notify as well as from a pass: `st.wanErrorSince` was filled
 * by `errorTimers` off facts the subscriber folded in, and everything below is
 * arithmetic over `st`. A pool WAN's `interface.down` therefore flips
 * `model/wans.state()` inside one loop turn and this runs `wan_error_grace`
 * later without asking the router anything at all.
 */
export function remap(st, pool, now) {
	if (!st.instance.remap)
		return 0;

	let candidates = [];

	for (let name in st.wanErrorSince) {
		if (now - st.wanErrorSince[name] < st.instance.wanErrorGrace)
			continue;

		// Every client on it, not the first: above one client per WAN a
		// failing line is several people off the internet, and moving one of
		// them would leave the rest on a WAN this pass has already decided is
		// broken.
		for (let mac in engine.wanHolders(st, name))
			push(candidates, { mac: mac, wan: name, since: st.wanErrorSince[name] });
	}

	// Longest-broken first, so a router with several failed WANs moves the
	// client who has been suffering longest before the one who just started.
	sort(candidates, (a, b) => a.since - b.since);

	let moved = 0;

	for (let one in candidates) {
		engine.unbind(st, one.mac);

		// Straight back into the queue with a note about where not to go. It
		// keeps its place at the back rather than jumping: a client whose WAN
		// failed is not more entitled to the next free line than one that has
		// been waiting since this morning.
		engine.enqueue(st, one.mac, now);
		st.devices[one.mac].avoid = one.wan;
		moved++;
	}

	return moved;
};
