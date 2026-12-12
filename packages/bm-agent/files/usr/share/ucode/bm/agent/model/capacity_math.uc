// What this router can carry, worked out from what it has and what it is asked
// to do. No reads: every argument arrives already measured.
//
// Three rules the arithmetic keeps, and they are the reason it is worth having
// in one piece rather than inline in the controller:
//
//  1. A ceiling is `min` over the things that can cap a router, and the answer
//     names which one did. "About nine hundred sessions, limited by memory" is
//     something somebody can act on; a bare number is not.
//  2. A fact this router would not answer makes its dimension `null` and drops
//     out of the `min`. It never becomes a zero, because a zero is a ceiling
//     and "I could not read your memory" is not a reason to tell somebody their
//     router holds nothing.
//  3. Every dimension is a TOTAL - "how many fit" - never a remainder. The band
//     dimension was the remainder once and the comparison flipped at 501, which
//     is the middle of a size the tier table calls ordinary.
//
// Ported from `bm/capacity.uc:504-804`. What did not come with it is every
// read: `poolsConfigured`, `wanbindConfigured`, `zonesConfigured` and the two
// `ask*` calls are the controller's (T39), and they are what builds `load`,
// `hardware` and `software`.

import * as tuneMath from 'bm.agent.model.tune_math';
import { values as constantValues } from 'bm.agent.model.capacity_constants';

/** The table, once, at load. Never written - `values()` hands back a fresh one. */
const K = constantValues();

/** The four sizes at which what a router needs changes. */
export const TIERS_SESSIONS = [
	{ id: 's0', upTo: 64, label: 'up to 64 sessions', needs: [
		'any OpenWrt 25.12 router with firewall4',
		'128 MB of memory',
		'one core'
	] },
	{ id: 's1', upTo: 500, label: '65 to 500 sessions', needs: [
		'fw4 flow offload on',
		'256 MB of memory or more',
		'two cores',
		'conntrack and the neighbour table sized for the load',
		'one pool holds at most 500 members',
		'pool firewall zones matched by device pattern, not by listing every session'
	] },
	{ id: 's2', upTo: 1000, label: '501 to 1000 sessions', needs: [
		'512 MB of memory or more',
		'four cores',
		'a second pool',
		'replies that fit: member lists off, rule pages on'
	] },
	{ id: 's3', beyond: 1000, label: 'over 1000 sessions', needs: [
		'more interfaces than the router\'s own interface list fits in one ubus message',
		'per-interface reads instead of that list, which is not what this release does',
		'1 GB of memory and a CPU of desktop grade',
		'several pools on several carriers'
	] }
];

/** The four sizes at which what a router needs changes, for one-to-one
 * bindings rather than sessions - `tierOf()` and `tiersFor()` below read both
 * tables the same way. `b3`'s "not possible as one-to-one bindings" names the
 * one-to-one priority band `bm.model.bands.DIRECT_PREF_SPAN` sizes, not a
 * limit this file enforces itself. */
export const TIERS_BINDINGS = [
	{ id: 'b0', upTo: 64, label: 'up to 64 bindings', needs: [
		'LAN-local rules on, so a bound address still reaches its own network',
		'a DHCP lease ceiling above the client count'
	] },
	{ id: 'b1', upTo: 500, label: '65 to 500 bindings', needs: [
		'fw4 flow offload on',
		'the DHCP lease ceiling raised',
		'the neighbour table sized for the clients'
	] },
	{ id: 'b2', upTo: 1000, label: '501 to 1000 bindings', needs: [
		'band headroom: 1000 one-to-one priorities is the ceiling',
		'conntrack sized for the clients',
		'512 MB of memory or more'
	] },
	{ id: 'b3', beyond: 1000, label: 'over 1000 bindings', needs: [
		'not possible as one-to-one bindings: the priority band is 1000 wide',
		'an instance seats the rest from leases instead'
	] }
];

/** Rounded down to ten, so an estimate does not read as a measurement. */
export function floor10(value) {
	let n = (type(value) == 'int') ? value : int(value);

	if (n < 0)
		return 0;

	return n - (n % 10);
};

/** What the configured load would need, whether or not this router has it. */
export function neededFor(load, hardware, software) {
	let sessions = load.configured.members;
	let bindings = load.configured.bindings;
	let clients = load.clients;

	let advice = tuneMath.recommended({ clients: clients, sessions: sessions }, hardware.memTotalKb);
	let conntrackKb = tuneMath.conntrackKb(advice.conntrack_max);

	// What this router is using now, with the live load taken back out - so the
	// figure below is "what it would need", not "what it is using plus what it
	// would need again".
	let idleKb = null;

	if (type(hardware.memTotalKb) == 'int' && type(hardware.memAvailableKb) == 'int') {
		idleKb = hardware.memTotalKb - hardware.memAvailableKb
			- (load.live.sessionsUp * K.KB_PER_SESSION)
			- (load.live.bound * K.KB_PER_BINDING)
			- (load.live.leases * K.KB_PER_CLIENT);

		if (idleKb < 0)
			idleKb = 0;
	}

	let reserveKb = null;

	if (type(hardware.memTotalKb) == 'int') {
		reserveKb = (hardware.memTotalKb * K.RESERVE_PERCENT) / 100;

		if (reserveKb < K.RESERVE_MIN_KB)
			reserveKb = K.RESERVE_MIN_KB;
	}

	let memKb = null;

	if (idleKb != null && reserveKb != null) {
		memKb = idleKb + reserveKb + conntrackKb
			+ (sessions * K.KB_PER_SESSION)
			+ (bindings * K.KB_PER_BINDING)
			+ (clients * K.KB_PER_CLIENT);
	}

	let pools = length(load.configured.pools);
	let wantPools = (sessions > 0) ? ((sessions + K.MEMBER_MAX - 1) / K.MEMBER_MAX) : 0;

	return {
		memKb: (memKb == null) ? null : int(memKb),
		idleKb: (idleKb == null) ? null : int(idleKb),
		reserveKb: (reserveKb == null) ? null : int(reserveKb),
		conntrackFullKb: int(conntrackKb),
		cpus: (sessions > K.FLOW_OFFLOAD_THRESHOLD) ? ((sessions > 500) ? 4 : 2) : 1,
		flashKb: K.FLASH_BASE_KB + (sessions * K.FLASH_KB_PER_SESSION),
		flowOffload: (sessions > K.FLOW_OFFLOAD_THRESHOLD || bindings > K.FLOW_OFFLOAD_THRESHOLD),
		conntrackMax: advice.conntrack_max,
		gcThresh1: advice.gc_thresh1,
		gcThresh2: advice.gc_thresh2,
		gcThresh3: advice.gc_thresh3,
		conntrackMemCapped: advice.mem_capped,
		// The larger of the two, not their sum. `clients` is the live lease count
		// and `rangedClients` is the addresses an instance's range claims - and
		// on the router that raised this, they are the same addresses. Adding
		// them charged the router twice for every client the range exists to
		// seat, which on stock DHCP settings made an ordinary range-scoped
		// instance read `unstable` against a ceiling it was already inside; and
		// the fix offered raises the ceiling to about the range size, so it
		// could never clear the row it was offered for.
		//
		// What this does not model is two LANs: a range on one and the leases on
		// another are different addresses, and the larger of the two under-states
		// what the router as a whole hands out. Getting that right means a
		// per-LAN model, and the ceiling it would be compared against is itself a
		// mix of a router-wide `dhcpleasemax` and the lowest per-LAN `limit`. The
		// direction of the error is the milder one - this row advises, it does not
		// gate - and over-stating it was the failure that had to go.
		leaseMax: ((load.configured.rangedClients > clients)
			? load.configured.rangedClients
			: clients) + K.LEASE_HEADROOM,
		prefs: bindings,
		pools: (wantPools > pools) ? int(wantPools) : pools
	};
};

/** Every ceiling this router has, one per dimension; null where unknown. */
export function dimensions(load, hardware, software, needed) {
	let out = {
		memory: null, cpu: null, pool: null, conntrack: null, neigh: null,
		lease: null, band: null, dump: null
	};

	let sessions = load.configured.members;
	let bindings = load.configured.bindings;
	let clients = load.clients;

	if (needed.memKb != null && type(hardware.memTotalKb) == 'int') {
		let spare = hardware.memTotalKb - needed.idleKb - needed.reserveKb - needed.conntrackFullKb;
		let forSessions = spare - (bindings * K.KB_PER_BINDING) - (clients * K.KB_PER_CLIENT);
		let forBindings = spare - (sessions * K.KB_PER_SESSION) - (clients * K.KB_PER_CLIENT);

		out.memory = {
			sessions: floor10((forSessions > 0 ? forSessions : 0) / K.KB_PER_SESSION),
			bindings: floor10((forBindings > 0 ? forBindings : 0) / K.KB_PER_BINDING)
		};
	}

	// No numeric CPU ceiling while offload is on, and that is deliberate: the
	// cost is per packet and per new flow, and this router does not know what
	// traffic it will carry. With offload off there is a number, and it is the
	// threshold the pool daemon already refuses past.
	if (software.flowOffload !== true || software.flowOffloadKernel === false) {
		out.cpu = { sessions: K.FLOW_OFFLOAD_THRESHOLD, bindings: K.FLOW_OFFLOAD_THRESHOLD };
	}

	let pools = length(load.configured.pools);
	out.pool = { sessions: K.MEMBER_MAX * ((pools > 0) ? pools : 1), bindings: null };

	// A total, like every other dimension here - "how many bindings fit", not
	// "how many are left". It was the remainder, and every dimension is compared
	// against the configured total by `stabilityOf`, so the ceiling fell by one
	// for every binding added and the comparison flipped at 501: exactly the
	// range the b2 tier calls ordinary. A router with six hundred bindings read
	// `unstable`, with a sentence about a ceiling of four hundred, printed under
	// a tier line saying 501 to 1000 is a size this release plans for.
	//
	// What the band actually costs is the priorities held by sections that are
	// not enabled bindings - switched off or refused - because those are one
	// `enabled 1` away from wanting their number back. Enabled ones are the
	// thing being counted, so they are not subtracted from their own ceiling.
	let heldByOthers = load.configured.prefsClaimed - load.configured.bindings;

	if (heldByOthers < 0)
		heldByOthers = 0;

	out.band = { sessions: null, bindings: K.DIRECT_PREF_SPAN - heldByOthers };

	if (type(software.conntrackMax) == 'int' && software.conntrackMax > 0) {
		let seats = software.conntrackMax / K.FLOWS_PER_SEAT;

		out.conntrack = {
			sessions: int((seats > clients) ? (seats - clients) : 0),
			bindings: int((seats > sessions) ? (seats - sessions) : 0)
		};
	}

	if (type(software.gcThresh3) == 'int' && software.gcThresh3 > 0) {
		let room = (software.gcThresh3 * 3) / 4;
		out.neigh = { sessions: null, bindings: int((room > 0) ? room : 0) };
	}

	if (type(software.leaseMax) == 'int' && software.leaseMax > 0)
		out.lease = { sessions: null, bindings: software.leaseMax };

	// The router's own interface list, which every daemon and the firewall read
	// on every pass. Past the size where it stops fitting in a ubus message they
	// do not see it late, they stop seeing it.
	let room = K.UBUS_MSG_MAX - K.DUMP_OVERHEAD_BYTES;
	out.dump = int(room / K.DUMP_BYTES_PER_IFACE);

	return out;
};

/** The lowest of them, and which dimension it was. */
export function ceilingOf(dims) {
	let order = [ 'memory', 'cpu', 'pool', 'conntrack', 'dump' ];
	let out = { sessions: null, bindings: null, limitedBy: { sessions: '', bindings: '' } };

	for (let name in order) {
		let one = dims[name];
		let value = null;

		if (name == 'dump')
			value = one;
		else if (type(one) == 'object' && type(one.sessions) == 'int')
			value = one.sessions;

		if (value == null)
			continue;

		if (out.sessions == null || value < out.sessions) {
			out.sessions = value;
			out.limitedBy.sessions = name;
		}
	}

	for (let name in [ 'band', 'memory', 'cpu', 'conntrack', 'neigh', 'lease' ]) {
		let one = dims[name];

		if (type(one) != 'object' || type(one.bindings) != 'int')
			continue;

		if (out.bindings == null || one.bindings < out.bindings) {
			out.bindings = one.bindings;
			out.limitedBy.bindings = name;
		}
	}

	return out;
};

/** The tier `n` falls in; the last row when nothing bounds it. */
export function tierOf(table, n) {
	for (let one in table) {
		if (type(one.upTo) == 'int' && n <= one.upTo)
			return one;
	}

	return table[length(table) - 1];
};

/** Where this router sits on both tier tables, and what the next step needs. */
export function tiersFor(load, hardware, software, needed) {
	let sessions = tierOf(TIERS_SESSIONS, load.configured.members);
	let bindings = tierOf(TIERS_BINDINGS, load.configured.bindings);

	let nextOf = function(table, current) {
		let seen = false;

		for (let one in table) {
			if (seen)
				return one;

			if (one.id == current.id)
				seen = true;
		}

		return null;
	};

	let sessionsNext = nextOf(TIERS_SESSIONS, sessions);
	let bindingsNext = nextOf(TIERS_BINDINGS, bindings);

	return {
		sessions: {
			current: sessions.id,
			label: sessions.label,
			needs: sessions.needs,
			next: sessionsNext == null ? null : {
				at: (type(sessions.upTo) == 'int') ? (sessions.upTo + 1) : 0,
				label: sessionsNext.label,
				changes: sessionsNext.needs
			}
		},
		bindings: {
			current: bindings.id,
			label: bindings.label,
			needs: bindings.needs,
			next: bindingsNext == null ? null : {
				at: (type(bindings.upTo) == 'int') ? (bindings.upTo + 1) : 0,
				label: bindingsNext.label,
				changes: bindingsNext.needs
			}
		}
	};
};

/** One word for the whole report, and the row or sum that decided it. */
export function stabilityOf(rows, load, ceiling, hardware) {
	if (type(hardware.memTotalKb) != 'int') {
		return {
			level: 'unknown',
			reason: 'This router did not answer the basic questions about its own hardware, so nothing here is grounded.'
		};
	}

	for (let one in rows) {
		if (one.level == 'error')
			return { level: 'unstable', reason: one.label };
	}

	let sessions = load.configured.members;
	let bindings = load.configured.bindings;

	if (type(ceiling.sessions) == 'int' && sessions > ceiling.sessions) {
		return {
			level: 'unstable',
			reason: sprintf('%d sessions are configured against an estimated ceiling of about %d', sessions, ceiling.sessions)
		};
	}

	if (type(ceiling.bindings) == 'int' && bindings > ceiling.bindings) {
		return {
			level: 'unstable',
			reason: sprintf('%d bindings are configured against an estimated ceiling of about %d', bindings, ceiling.bindings)
		};
	}

	for (let one in rows) {
		if (one.level == 'warning')
			return { level: 'at-risk', reason: one.label };
	}

	if (type(ceiling.sessions) == 'int' && sessions * 5 > ceiling.sessions * 4) {
		return {
			level: 'at-risk',
			reason: sprintf('%d sessions against an estimated ceiling of about %d', sessions, ceiling.sessions)
		};
	}

	return {
		level: 'stable',
		reason: sprintf('%d session(s) and %d binding(s) fit with headroom on this hardware and these settings',
			sessions, bindings)
	};
};
