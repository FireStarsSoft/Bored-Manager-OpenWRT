// `bm.agent.model.capacity_math` against golden vectors: a literal router in, a
// literal number out, one assertion per fact somebody could get wrong.
//
// The numbers are written out here rather than worked back out of `CONSTANTS`,
// and that is the one place this file parts company with
// `probes/agent-capacity.uc`, which asserts `int(seats - 500)` and
// `K.DIRECT_PREF_SPAN` so that calibrating a constant on a rig does not turn it
// red. An expectation computed from the same constant the code reads cannot see
// that constant move, and cannot see arithmetic replaced by different arithmetic
// that happens to agree with it - which is the whole of what a file like this is
// for. So a rig that finally measures KB_PER_SESSION turns this probe red on
// purpose, and the number below has to be re-derived by hand, in the open.
//
// Several vectors are golden because something else in the tree already agrees
// with them, and it is worth being exact about which half each one covers. 12
// sessions out of a 65,536-entry conntrack table with 500 clients on it is
// `agent-capacity.uc`'s `int(seats - 500)`, and the 12 bindings beside it below
// are this file's own - that probe never asserted the binding side. 1,160
// interfaces is its `dumpCeiling`; 166 leases for a range of 150 is its
// `150 + K.LEASE_HEADROOM`; 960 priorities under 40 switched-off sections is its
// `parked` case exactly; and 501 as the step to the third session tier is its
// `mid.tiers.sessions.next.at`. The full 1,000-wide band is its `crowded` case
// re-run at 601 rather than at 950, because 601 is where the remainder the band
// used to be actually flipped the comparison. Those ran against the flat
// `bm.capacity` on a real router before this module existed, which is what makes
// them evidence rather than the same arithmetic typed in twice.
//
// Two vectors carry sessions, bindings and clients AT ONCE, and they are here
// because every other memory vector in this file carries one dimension and
// nothing else. `dimensions()` charges the session ceiling for the bindings and
// the clients, and the binding ceiling for the sessions and the clients; on a
// router holding none of the other kind all four of those terms are nought, so
// each could be DELETED with this probe still green. Measured before they were
// written, not assumed: five planted deletions, fifteen green runs, `0/5 case(s)
// proved teeth` (O70).
//
// Two rules of the layer are asserted rather than trusted. A fact this router
// did not answer is null and never nought, so a blind router's `memKb` is
// asserted as a null and a starved router's memory ceiling as a real 0 - the
// two look identical in a table and mean opposite things. And every dimension is
// a TOTAL, not a remainder: the band ceiling was the remainder once, and because
// `stabilityOf` compares the configured total against it, a router with six
// hundred bindings read `unstable` under a tier line calling that size ordinary.
// 601 bindings against a 1,000-wide band is asserted on both halves below.

import {
	TIERS_BINDINGS, TIERS_SESSIONS, ceilingOf, dimensions, floor10,
	neededFor, stabilityOf, tierOf, tiersFor
} from 'bm.agent.model.capacity_math';

import { check, says, report } from 'probe';

// ------------------------------------------------------------------- guards
//
// Nothing below indexes into an answer it has just been handed. That is not
// defensiveness, it is what lets a mutation be MEASURED: a planted change that
// empties a dimension makes `answer.memory.sessions` raise "left-hand side
// expression is null", which ends the probe where it stands, and teeth then
// reports "red, but not at" and proves nothing. Through these, the assertion
// that should go red goes red and every assertion after it still runs.

/** One dimension, or a pair of sentinels no real ceiling can be. */
function pair(one) {
	return (type(one) == 'object') ? one : { sessions: -1, bindings: -1 };
}

/** What a load would need, or an object with nothing in it. */
function wanted(load, hardware, software) {
	let out = neededFor(load, hardware, software);

	return (type(out) == 'object') ? out : {};
}

/** Every ceiling, worked out against what that same load would need. */
function dimsOf(load, hardware, software) {
	let out = dimensions(load, hardware, software, wanted(load, hardware, software));

	return (type(out) == 'object') ? out : {};
}

/** One side of a ceiling, or a size no real ceiling can be. */
function reach(answer, which) {
	return (type(answer) == 'object') ? answer[which] : -1;
}

/** Which dimension a ceiling blamed, or a mark that is not a dimension name. */
function blamed(answer, which) {
	let by = (type(answer) == 'object') ? answer.limitedBy : null;

	return (type(by) == 'object' && type(by[which]) == 'string') ? by[which] : '?';
}

/** A tier row's id, or the empty string when there is no row. */
function idOf(row) {
	return (type(row) == 'object' && type(row.id) == 'string') ? row.id : '';
}

/** One side of a `tiersFor` answer. */
function sideOf(answer, which) {
	let one = (type(answer) == 'object') ? answer[which] : null;

	return (type(one) == 'object') ? one : { current: '', label: '', needs: [], next: null };
}

/** The step up from a tier, or a step that starts at a size nothing is. */
function stepOf(side) {
	let one = side.next;

	return (type(one) == 'object') ? one : { at: -1, label: '', changes: [] };
}

function verdict(answer) {
	return (type(answer) == 'object' && type(answer.level) == 'string') ? answer.level : '';
}

function because(answer) {
	return (type(answer) == 'object' && type(answer.reason) == 'string') ? answer.reason : '';
}

// --------------------------------------------------------------- the routers
//
// A quiet router: nothing dialled, nothing bound, no leases handed out, and
// every priority in the binding band held by a live binding.

function carrying(members, bindings, pools, clients) {
	return {
		clients: clients,
		configured: { members: members, bindings: bindings, pools: pools,
			rangedClients: 0, prefsClaimed: bindings },
		live: { sessionsUp: 0, bound: 0, leases: 0 }
	};
}

const RAM2G = { memTotalKb: 2097152, memAvailableKb: 1600000 };
const RAM128M = { memTotalKb: 131072, memAvailableKb: 100000 };
const NOMEM = { memTotalKb: null, memAvailableKb: null };

// Offload on, a 262,144-entry conntrack table, the 8,192 neighbour floor and
// dnsmasq's shipped 150-lease ceiling: the settings `baseline()` seeds.
const SW = { flowOffload: true, flowOffloadKernel: true, conntrackMax: 262144,
	gcThresh3: 8192, leaseMax: 150 };

// The same router with offload switched off and nothing else read at all.
const SW_OFF = { flowOffload: false, flowOffloadKernel: true, conntrackMax: null,
	gcThresh3: null, leaseMax: null };

// Offload asked for on a kernel that has no flowtable, and three sysctls that
// answered a zero rather than a size.
const SW_NOKERNEL = { flowOffload: true, flowOffloadKernel: false, conntrackMax: 0,
	gcThresh3: 0, leaseMax: 0 };

// ----------------------------------------------------------------- floor10()
//
// An estimate rounded down to ten, so that it does not read as a measurement.
// It has no null of its own - an unread value rounds to nought here, which is
// why nothing upstream is allowed to hand it one, and why every caller in the
// module feeds it a figure it worked out itself.

check('a negative headroom is no headroom', floor10(-1), 0);
check('nothing rounds to nothing', floor10(0), 0);
check('nine sessions of room round to none', floor10(9), 0);
check('ten round to ten', floor10(10), 10);
check('nineteen round to ten as well', floor10(19), 10);
check('3760.96 sessions of room are 3,760', floor10(3760.96), 3760);
check('a rounded figure is a whole number', type(floor10(3760.96)), 'int');
check('a digit string is the number it spells', floor10('45'), 40);
check('a value nobody measured rounds to nought', floor10(null), 0);

// -------------------------------------------- neededFor(): memory was answered
//
// A 2 GB router carrying 300 sessions across two pools, 120 bindings and 100
// clients, with 200 sessions and 100 bindings live and 100 leases handed out.
// The live load is taken back out of the idle figure, so what comes back is
// "what it would need", not "what it is using plus what it would need again".

let busy = {
	clients: 100,
	configured: { members: 300, bindings: 120, pools: [ 'fpt', 'vnp' ],
		rangedClients: 0, prefsClaimed: 120 },
	live: { sessionsUp: 200, bound: 100, leases: 100 }
};

let busyWant = wanted(busy, RAM2G, SW);

check('this router idles at 431,752 KB', busyWant.idleKb, 431752);
check('and keeps 314,572 KB back for itself', busyWant.reserveKb, 314572);
check('a full conntrack table would cost 81,920 KB', busyWant.conntrackFullKb, 81920);
check('300 sessions and 120 bindings want 925,804 KB', busyWant.memKb, 925804);
check('and a kilobyte is a whole number of them', type(busyWant.memKb), 'int');
check('300 sessions want two cores', busyWant.cpus, 2);
check('and flow offload switched on', busyWant.flowOffload, true);
check('the neighbour table wants its 8,192 floor', busyWant.gcThresh3, 8192);
check('with gc_thresh1 a quarter of that', busyWant.gcThresh1, 2048);
check('2 GB is not what capped that recommendation', busyWant.conntrackMemCapped, false);
check('100 clients want room for 116 leases', busyWant.leaseMax, 116);
check('120 bindings want 120 priorities', busyWant.prefs, 120);
check('two pools already carry the 300 sessions', busyWant.pools, 2);
check('flash is 4,096 KB plus one a session', busyWant.flashKb, 4396);

// ---------------------------------------- neededFor(): memory was NOT answered
//
// The same load on a router that would not say how much memory it has. Three
// figures go null together and stay null - a zero would be a ceiling, and "I
// could not read your memory" is not a reason to tell somebody their router
// holds nothing.

let blindWant = wanted(busy, NOMEM, SW);

check('no memory reading, no memory requirement', blindWant.memKb, null);
check('and no idle figure to go with it', blindWant.idleKb, null);
check('nor a reserve', blindWant.reserveKb, null);
check('the conntrack figure still stands on its own', blindWant.conntrackFullKb, 81920);
check('and so does the table size recommended', blindWant.conntrackMax, 262144);

// Half an answer is still not an answer: a total with no MemAvailable beside it
// can be reserved against, but nothing says what the router idles at, so the
// requirement itself is unknown rather than short.
let halfWant = wanted(busy, { memTotalKb: 2097152, memAvailableKb: null }, SW);

check('a total with no available reading still reserves', halfWant.reserveKb, 314572);
check('but nothing says what this router idles at', halfWant.idleKb, null);
check('so the requirement is unanswered, not nought', halfWant.memKb, null);

// -------------------------------------------------- neededFor(): the boundaries

check('64 sessions need one core', wanted(carrying(64, 0, [], 0), RAM2G, SW).cpus, 1);
check('65 need two', wanted(carrying(65, 0, [], 0), RAM2G, SW).cpus, 2);
check('500 still need two', wanted(carrying(500, 0, [], 0), RAM2G, SW).cpus, 2);
check('501 need four', wanted(carrying(501, 0, [], 0), RAM2G, SW).cpus, 4);

check('64 sessions and 64 bindings need no offload',
	wanted(carrying(64, 64, [], 0), RAM2G, SW).flowOffload, false);
check('one session past the line needs it',
	wanted(carrying(65, 0, [], 0), RAM2G, SW).flowOffload, true);
check('and one binding past it, on its own',
	wanted(carrying(0, 65, [], 0), RAM2G, SW).flowOffload, true);

check('500 sessions fit in one pool', wanted(carrying(500, 0, [], 0), RAM2G, SW).pools, 1);
check('501 need a second', wanted(carrying(501, 0, [], 0), RAM2G, SW).pools, 2);
check('a thousand need two, not three', wanted(carrying(1000, 0, [], 0), RAM2G, SW).pools, 2);
check('and 1,001 need three', wanted(carrying(1001, 0, [], 0), RAM2G, SW).pools, 3);

// A range-scoped instance raises the DHCP requirement to cover its range and
// does NOT also charge the router for the 40 clients already inside it. Summing
// the two made an ordinary router read `unstable` against a ceiling it was
// already inside, with a fix that could never clear the row it was offered for.
let ranged = {
	clients: 40,
	configured: { members: 0, bindings: 0, pools: [], rangedClients: 150, prefsClaimed: 0 },
	live: { sessionsUp: 0, bound: 0, leases: 0 }
};

check('a range of 150 is what DHCP has to cover',
	wanted(ranged, RAM2G, SW).leaseMax, 166);

// The live load taken back out can exceed what the router has free, and the
// idle figure is a floor rather than a negative number carried into the sum.
let overdrawn = {
	clients: 0,
	configured: { members: 0, bindings: 0, pools: [], rangedClients: 0, prefsClaimed: 0 },
	live: { sessionsUp: 100, bound: 0, leases: 0 }
};

check('the idle figure never goes below nought',
	wanted(overdrawn, { memTotalKb: 262144, memAvailableKb: 260000 }, SW).idleKb, 0);

check('a 128 MB router reserves the 64 MB floor',
	wanted(carrying(0, 0, [], 0), RAM128M, SW).reserveKb, 65536);
check('and caps its own conntrack advice',
	wanted(carrying(0, 0, [], 0), RAM128M, SW).conntrackMemCapped, true);

// ---------------------------------------------------------------- dimensions()

let roomy = dimsOf(carrying(0, 0, [], 0), RAM2G, SW);

check('an empty 2 GB router fits 3,760 more sessions', pair(roomy.memory).sessions, 3760);
check('and 150,430 more bindings', pair(roomy.memory).bindings, 150430);
check('no memory reading, no memory ceiling', dimsOf(carrying(0, 0, [], 0), NOMEM, SW).memory, null);

// The ordinary router of the two: 300 sessions across a pool, 120 bindings and
// 100 clients on a 2 GB box. It gives the BINDING ceiling both of its cross
// terms - 300 sessions are 96,000 KB and 100 clients 600 KB, and the ceiling
// moves by thousands when either is dropped.
//
// It does not give the session ceiling its two, and that is worth being exact
// about rather than leaving as an assumption: 120 bindings and 100 clients cost
// 1,560 KB together, which is under five sessions of room, and `floor10` rounds
// a change that small away. A vector for a term has to be big enough to cross a
// decade, which is what the second router below is sized for.
let ordinary = dimsOf(carrying(300, 120, [ 'fpt' ], 100), RAM2G, SW);

check('an ordinary loaded router fits 3,750 more sessions', pair(ordinary.memory).sessions, 3750);
check('and 138,360 more bindings', pair(ordinary.memory).bindings, 138360);

// 500 of each. The bindings and the clients cost 7,000 KB, which is twenty-one
// sessions and no rounding hides it, so this is the vector the session ceiling's
// two cross terms answer to.
let loaded = dimsOf(carrying(500, 500, [ 'fpt' ], 500), RAM2G, SW);

check('500 sessions, bindings and clients leave room for 3,480 more sessions',
	pair(loaded.memory).sessions, 3480);
check('and 119,820 more bindings', pair(loaded.memory).bindings, 119820);

// No numeric CPU ceiling while offload is on, and that is deliberate: the cost
// is per packet and per new flow, and this router does not know what traffic it
// will carry. With offload off there is a number, and it is the threshold the
// pool daemon already refuses past.
check('with offload on there is no CPU number', roomy.cpu, null);

let bare = dimsOf(carrying(0, 0, [], 0), RAM2G, SW_OFF);

check('with it off the ceiling is 64 sessions', pair(bare.cpu).sessions, 64);
check('and 64 bindings', pair(bare.cpu).bindings, 64);
check('a kernel with no flowtable brings it back',
	pair(dimsOf(carrying(0, 0, [], 0), RAM2G, SW_NOKERNEL).cpu).sessions, 64);

check('a router with no pool is sized for one', pair(roomy.pool).sessions, 500);
check('three pools carry 1,500 sessions',
	pair(dimsOf(carrying(0, 0, [ 'a', 'b', 'c' ], 0), RAM2G, SW).pool).sessions, 1500);
check('a pool ceiling says nothing about bindings', pair(roomy.pool).bindings, null);

// The band is a TOTAL - how many bindings fit, not how many are left. As a
// remainder it fell by one for every binding added and the comparison in
// `stabilityOf` flipped at 501, in the middle of the range the b2 tier calls
// ordinary. What the band actually costs is the priorities held by sections that
// are NOT enabled bindings, because those are one `enabled 1` away from wanting
// their number back.
check('601 bindings against a 1,000-wide band still fit',
	pair(dimsOf(carrying(0, 601, [], 0), RAM2G, SW).band).bindings, 1000);
check('the band says nothing about sessions', pair(roomy.band).sessions, null);

let parked = {
	clients: 0,
	configured: { members: 0, bindings: 100, pools: [], rangedClients: 0, prefsClaimed: 140 },
	live: { sessionsUp: 0, bound: 0, leases: 0 }
};

check('40 switched-off sections cost 40 priorities',
	pair(dimsOf(parked, RAM2G, SW).band).bindings, 960);

// The other direction, and the only thing that makes the clamp under
// `heldByOthers` load-bearing. The two counts are taken from different tests:
// a priority is claimed by any `direct` section carrying `option pref` 1 or
// more, switched off ones included, while a binding is an ENABLED section - so
// a binding whose priority has not been written yet is counted on one side and
// not the other. Thirty of those make the difference -30, and unclamped the
// band comes back 1,030 wide: a report offering somebody more room in the band
// than the band has, on a router whose rule pass has simply not run yet.
let pending = {
	clients: 0,
	configured: { members: 0, bindings: 100, pools: [], rangedClients: 0, prefsClaimed: 70 },
	live: { sessionsUp: 0, bound: 0, leases: 0 }
};

check('30 bindings with no priority yet do not widen the band',
	pair(dimsOf(pending, RAM2G, SW).band).bindings, 1000);

let tight = dimsOf(carrying(500, 500, [ 'fpt' ], 500), RAM2G,
	{ flowOffload: true, flowOffloadKernel: true, conntrackMax: 65536,
		gcThresh3: 8192, leaseMax: 150 });

check('512 seats less 500 clients leaves 12 sessions', pair(tight.conntrack).sessions, 12);
check('and less 500 sessions, 12 bindings', pair(tight.conntrack).bindings, 12);
check('an unread conntrack table is not a ceiling', bare.conntrack, null);
check('nor is a table of nought entries',
	dimsOf(carrying(0, 0, [], 0), RAM2G, SW_NOKERNEL).conntrack, null);

check('8,192 neighbours seat 6,144 clients', pair(roomy.neigh).bindings, 6144);
check('the neighbour table says nothing about sessions', pair(roomy.neigh).sessions, null);
check('an unread neighbour table is not a ceiling either', bare.neigh, null);

check('dnsmasq stopping at 150 caps the bindings at 150', pair(roomy.lease).bindings, 150);
check('an unread lease ceiling is not a ceiling of nought', bare.lease, null);

// The router's own interface list, which every daemon and the firewall read on
// every pass. Past the size where it stops fitting in a ubus message they do not
// see it late, they stop seeing it.
check('the interface dump stops at 1,160 interfaces', roomy.dump, 1160);
check('and it is a bare count, not a pair', type(roomy.dump), 'int');

// A router with nothing left really does fit nothing more, and THAT nought is a
// measurement - the opposite of the nulls above, and the reason they are nulls.
let starved = dimsOf(carrying(200, 0, [], 0), { memTotalKb: 131072, memAvailableKb: 5000 }, SW);

check('a router with nothing left fits nothing more', pair(starved.memory).sessions, 0);
check('and that nought is a measured nought', pair(starved.memory).bindings, 0);

// ------------------------------------------------------------------ ceilingOf()
//
// The lowest of them, and which one it was. "About five hundred sessions,
// limited by the pool" is something somebody can act on; a bare number is not.

const GOLD = {
	memory: { sessions: 900, bindings: 5000 },
	cpu: null,
	pool: { sessions: 500, bindings: null },
	conntrack: { sessions: 1200, bindings: 1200 },
	neigh: { sessions: null, bindings: 6144 },
	lease: { sessions: null, bindings: 150 },
	band: { sessions: null, bindings: 1000 },
	dump: 1160
};

check('the lowest session ceiling is the pool', reach(ceilingOf(GOLD), 'sessions'), 500);
check('and the answer names the pool', blamed(ceilingOf(GOLD), 'sessions'), 'pool');
check('the lowest binding ceiling is the lease table', reach(ceilingOf(GOLD), 'bindings'), 150);
check('and the answer names that too', blamed(ceilingOf(GOLD), 'bindings'), 'lease');

const NOTHING = { memory: null, cpu: null, pool: null, conntrack: null,
	neigh: null, lease: null, band: null, dump: null };

check('a router that answered nothing has no ceiling', reach(ceilingOf(NOTHING), 'sessions'), null);
check('and nothing is blamed for it', blamed(ceilingOf(NOTHING), 'sessions'), '');

const DUMP_ONLY = { memory: null, cpu: null, pool: null, conntrack: null,
	neigh: null, lease: null, band: null, dump: 1160 };

check('the interface dump alone caps the sessions', reach(ceilingOf(DUMP_ONLY), 'sessions'), 1160);
check('and it caps no bindings at all', reach(ceilingOf(DUMP_ONLY), 'bindings'), null);

// Two dimensions on the same number: the comparison is strict, so the first one
// in the order keeps the blame rather than the last one to tie with it.
const TIED = { memory: { sessions: 500, bindings: null }, cpu: null,
	pool: { sessions: 500, bindings: null }, conntrack: null, neigh: null,
	lease: null, band: null, dump: null };

check('when two dimensions tie the first one keeps it', blamed(ceilingOf(TIED), 'sessions'), 'memory');

// A ceiling of nought is a ceiling. It is the one number in this file that must
// NOT drop out of the `min` the way a null does.
const FULL = { memory: { sessions: 0, bindings: 0 }, cpu: null,
	pool: { sessions: 500, bindings: null }, conntrack: null, neigh: null,
	lease: null, band: { sessions: null, bindings: 1000 }, dump: 1160 };

check('a ceiling of nought is a ceiling', reach(ceilingOf(FULL), 'sessions'), 0);
check('and memory is what is blamed for it', blamed(ceilingOf(FULL), 'sessions'), 'memory');

// ---------------------------------------------------------------------- tierOf()

check('64 sessions is the first tier', idOf(tierOf(TIERS_SESSIONS, 64)), 's0');
check('65 sessions is the second', idOf(tierOf(TIERS_SESSIONS, 65)), 's1');
check('500 sessions is still the second', idOf(tierOf(TIERS_SESSIONS, 500)), 's1');
check('501 sessions is the third', idOf(tierOf(TIERS_SESSIONS, 501)), 's2');
check('1,000 sessions is still the third', idOf(tierOf(TIERS_SESSIONS, 1000)), 's2');
check('and 1,001 sessions is past the last line', idOf(tierOf(TIERS_SESSIONS, 1001)), 's3');

check('64 bindings is the first tier of the other table', idOf(tierOf(TIERS_BINDINGS, 64)), 'b0');
check('65 bindings is the second', idOf(tierOf(TIERS_BINDINGS, 65)), 'b1');
check('500 bindings is still the second', idOf(tierOf(TIERS_BINDINGS, 500)), 'b1');
check('501 bindings is the third', idOf(tierOf(TIERS_BINDINGS, 501)), 'b2');
check('1,000 bindings is still the third', idOf(tierOf(TIERS_BINDINGS, 1000)), 'b2');
check('and 1,001 bindings is past the last line', idOf(tierOf(TIERS_BINDINGS, 1001)), 'b3');

// --------------------------------------------------------------------- tiersFor()

let mid = tiersFor(carrying(300, 20, [ 'fpt' ], 0), RAM2G, SW, busyWant);

check('300 sessions sit in the second tier', sideOf(mid, 'sessions').current, 's1');
check('the next session tier starts at 501', stepOf(sideOf(mid, 'sessions')).at, 501);
check('20 bindings sit in the first', sideOf(mid, 'bindings').current, 'b0');
check('and the next binding tier at 65', stepOf(sideOf(mid, 'bindings')).at, 65);
check('the step names what changes there',
	stepOf(sideOf(mid, 'sessions')).label, '501 to 1000 sessions');

// The two `next` nulls below are anchored by the two `current` assertions above
// them, and that is on purpose: `sideOf`'s fallback carries a null `next` of its
// own, so an answer that stopped being an object would satisfy them both while
// proving nothing. A tier id cannot come out of that fallback.
let top = tiersFor(carrying(2000, 2000, [], 0), RAM2G, SW, busyWant);

check('2,000 sessions is the top tier', sideOf(top, 'sessions').current, 's3');
check('the top session tier has nothing after it', sideOf(top, 'sessions').next, null);
check('and 2,000 bindings is the top of its table', sideOf(top, 'bindings').current, 'b3');
check('neither does the top binding tier', sideOf(top, 'bindings').next, null);
check('a thousand sessions step up at 1,001',
	stepOf(sideOf(tiersFor(carrying(1000, 0, [], 0), RAM2G, SW, busyWant), 'sessions')).at, 1001);

// ------------------------------------------------------------------ stabilityOf()
//
// One word for the whole report, and the row or the sum that decided it. The
// order matters as much as the words: an error outranks a broken ceiling, and a
// broken ceiling outranks a warning, so that the sentence printed is about the
// worst thing wrong rather than the first thing looked at.

check('a router that would not say its memory size is unknown',
	verdict(stabilityOf([], carrying(0, 0, [], 0), { sessions: null, bindings: null },
		{ memTotalKb: null })), 'unknown');
says('and says the basic questions went unanswered',
	because(stabilityOf([], carrying(0, 0, [], 0), { sessions: null, bindings: null },
		{ memTotalKb: null })), /did not answer the basic questions/);

let downed = [ { level: 'error', label: 'bm-wanbind is installed and not answering' } ];

check('one error row makes the whole router unstable',
	verdict(stabilityOf(downed, carrying(0, 0, [], 0), { sessions: 500, bindings: 500 }, RAM2G)),
	'unstable');
check('and the reason is that row, word for word',
	because(stabilityOf(downed, carrying(0, 0, [], 0), { sessions: 500, bindings: 500 }, RAM2G)),
	'bm-wanbind is installed and not answering');

check('600 sessions against a ceiling of 500 is unstable',
	verdict(stabilityOf([], carrying(600, 0, [], 0), { sessions: 500, bindings: 1000 }, RAM2G)),
	'unstable');
check('and the sentence names both numbers',
	because(stabilityOf([], carrying(600, 0, [], 0), { sessions: 500, bindings: 1000 }, RAM2G)),
	'600 sessions are configured against an estimated ceiling of about 500');
check('1,200 bindings against a ceiling of 1,000 too',
	because(stabilityOf([], carrying(0, 1200, [], 0), { sessions: 5000, bindings: 1000 }, RAM2G)),
	'1200 bindings are configured against an estimated ceiling of about 1000');

let noisy = [ { level: 'warning', label: 'the neighbour table is smaller than the client count' } ];

check('a warning row is at-risk, not unstable',
	verdict(stabilityOf(noisy, carrying(10, 0, [], 0), { sessions: 5000, bindings: 5000 }, RAM2G)),
	'at-risk');
check('401 of a 500 ceiling is four fifths gone',
	verdict(stabilityOf([], carrying(401, 0, [], 0), { sessions: 500, bindings: 1000 }, RAM2G)),
	'at-risk');
check('and 400 of it is not',
	verdict(stabilityOf([], carrying(400, 0, [], 0), { sessions: 500, bindings: 1000 }, RAM2G)),
	'stable');
check('a router with headroom says what fits',
	because(stabilityOf([], carrying(100, 50, [], 0), { sessions: 500, bindings: 1000 }, RAM2G)),
	'100 session(s) and 50 binding(s) fit with headroom on this hardware and these settings');

// A ceiling nobody could work out drops out of the comparison rather than
// condemning the router - the same refute rule as `memKb`, one layer up.
check('a ceiling nobody worked out condemns nothing',
	verdict(stabilityOf([], carrying(5000, 5000, [], 0), { sessions: null, bindings: null }, RAM2G)),
	'stable');

check('an error outranks a ceiling that also broke',
	because(stabilityOf(downed, carrying(600, 0, [], 0), { sessions: 500, bindings: 1000 }, RAM2G)),
	'bm-wanbind is installed and not answering');
check('and a broken ceiling outranks a warning',
	verdict(stabilityOf(noisy, carrying(600, 0, [], 0), { sessions: 500, bindings: 1000 }, RAM2G)),
	'unstable');

// 601 bindings, the other half of the regression the band dimension carries:
// the ceiling above says 1,000, and the verdict here says the router is fine.
check('601 bindings under a 1,000 band is not unstable',
	verdict(stabilityOf([], carrying(0, 601, [], 0), { sessions: 5000, bindings: 1000 }, RAM2G)),
	'stable');

report();
