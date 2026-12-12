// What this router's kernel tables should be sized at for a given load.
//
// One function, and the capacity report and the `tune` verb both read it rather
// than carrying the arithmetic a second time - two copies of a formula are two
// answers waiting to disagree in front of somebody deciding whether to raise a
// limit.
//
// Pure, and no reads. `bm/tune.uc:197-230` sat `scale()` and `memory()` beside
// this arithmetic - a lease-file read and a `/proc/meminfo` read - and both
// belong to `api` now: `api/dnsmasq.leases()` and `api/proc.meminfo().totalKb`.
// What is left here is the part a test can reach with a number.
//
// THE MEMORY CEILING is the part worth stating out loud: a conntrack table is
// only free while it is empty, and a full one at CONNTRACK_BYTES an entry is
// real memory. So the recommendation is capped at what an eighth of this
// router's RAM would hold, and `mem_capped` says when that cap is what decided
// it - a 4 GB recommendation on a 128 MB router is not advice, it is an
// out-of-memory reboot with a number attached.
//
// THE TWO SYSCTL CEILINGS below (`CONNTRACK_HARD_MAX`, `NEIGH_HARD_MAX`) are
// this file's copy of `api/sysctl.uc:137-161`'s allowlist maxima, and they are
// a copy because `model -> api` is forbidden (§1.2, [B3]): a recommendation the
// setter would refuse is not a recommendation, so the arithmetic has to know
// where the setter stops. The copy is not left on trust - `probes/agent/
// tune_math.uc` imports both this file and `api/sysctl.tunables()` and asserts
// they still agree, which is where a cross-layer agreement gets measured rather
// than promised.

import { CONNTRACK_BYTES } from 'bm.agent.model.capacity_constants';

/** The largest `nf_conntrack_max` the sysctl allowlist accepts. */
export const CONNTRACK_HARD_MAX = 4194304;

/** The smallest one worth recommending: below this the table thrashes. */
export const CONNTRACK_FLOOR = 262144;

/** The floor the memory cap itself is not allowed to fall below. */
export const CONNTRACK_MEM_FLOOR = 16384;

/** The largest `gc_thresh3` the sysctl allowlist accepts. */
export const NEIGH_HARD_MAX = 1048576;

/** The smallest neighbour table worth recommending. */
export const NEIGH_FLOOR = 8192;

/** The next power of two at or above `value`, floored at 128. */
export function pow2(value) {
	let n = 128;

	while (n < value && n < CONNTRACK_HARD_MAX)
		n = n * 2;

	return n;
};

/** The largest power of two at or below `value`, floored at 128. */
export function pow2Floor(value) {
	let n = 128;

	while (n * 2 <= value)
		n = n * 2;

	return n;
};

/**
 * The sizes to recommend for `{clients, sessions}` on a router with
 * `memTotalKb` of RAM.
 *
 * `memTotalKb` null - the router did not answer - leaves the cap at the hard
 * ceiling rather than at zero, which is the refute rule this whole layer runs
 * on: an unread fact drops out of the arithmetic, it never enters it as a
 * number that happens to be small.
 */
export function recommended(load, memTotalKb) {
	let clients = (type(load) == 'object' && type(load.clients) == 'int' && load.clients > 0) ? load.clients : 0;
	let sessions = (type(load) == 'object' && type(load.sessions) == 'int' && load.sessions > 0) ? load.sessions : 0;
	let flows = clients + sessions;

	let want = pow2((flows > 500) ? flows : 500) * 512;

	if (want < CONNTRACK_FLOOR)
		want = CONNTRACK_FLOOR;

	if (want > CONNTRACK_HARD_MAX)
		want = CONNTRACK_HARD_MAX;

	let cap = CONNTRACK_HARD_MAX;
	let capped = false;

	if (type(memTotalKb) == 'int' && memTotalKb > 0) {
		cap = pow2Floor((memTotalKb * 1024) / 8 / CONNTRACK_BYTES);

		if (cap < CONNTRACK_MEM_FLOOR)
			cap = CONNTRACK_MEM_FLOOR;
	}

	if (want > cap) {
		want = cap;
		capped = true;
	}

	// The neighbour table is about clients and not about sessions: a PPP
	// interface is NOARP, so a dialled session adds no neighbour entry.
	let gc3 = pow2(clients * 4);

	if (gc3 < NEIGH_FLOOR)
		gc3 = NEIGH_FLOOR;

	// Bounded by what the sysctl itself accepts, which is the allowlist named
	// in the header: a recommendation `apply` would refuse is not one.
	if (gc3 > NEIGH_HARD_MAX)
		gc3 = NEIGH_HARD_MAX;

	return {
		conntrack_max: want,
		gc_thresh1: gc3 / 4,
		gc_thresh2: gc3 / 2,
		gc_thresh3: gc3,
		flows: flows,
		mem_cap: cap,
		mem_capped: capped
	};
};

/**
 * How much memory a conntrack table of `entries` would hold, in kilobytes.
 *
 * The reverse of the cap above, and the number the capacity report charges a
 * router for its own recommendation - `bm/capacity.uc:512` worked it out inline
 * and this is the same arithmetic with a name on it.
 *
 * TRUNCATES, and says so because this is the layer whose rule is that a zero is
 * never a stand-in for a fact. ucode's `/` on two integers is integer division
 * (`ucode-src/vm.c:1755-1770`), so a table of one to three entries is charged
 * 0 KB. Harmless where it is actually asked - `mem_cap` never falls below
 * 16384 entries, which is 5120 KB - and worth knowing before somebody calls it
 * with a small number and reads the answer as "free".
 */
export function conntrackKb(entries) {
	let n = (type(entries) == 'int' && entries > 0) ? entries : 0;

	return (n * CONNTRACK_BYTES) / 1024;
};
