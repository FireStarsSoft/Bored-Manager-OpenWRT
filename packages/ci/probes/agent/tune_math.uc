// `bm.agent.model.tune_math` against literal loads, and against the sysctl
// door's own allowlist.
//
// Golden vectors, most of them: a load and a memory reading go in, a number
// comes out, and the number is written down here rather than recomputed. Some
// of these vectors were golden because something else in this tree agreed
// with them independently - `bm/tune.uc:232-270`, the flat file this model
// was lifted out of, and `packages/ci/probes/agent/tune_shim.uc`, the probe
// that drove it, carried a few of the same numbers line for line. Both
// retired at T66; the checks that matched stayed, now proved against nothing
// but this file's own arithmetic.
//
// THIS FILE PUBLISHES THE FIXTURE NOW. `packages/ci/probes/agent/
// tune_shim.uc` used to print `bm-fixture tune-recommended %J` over the eight
// `{clients, sessions, memTotalKb}` cases below, which `scripts/
// check-ucode.sh` lifts into `packages/ci/fixtures/tune-recommended.json` for
// the module's own TypeScript side to diff its copy of the formula against.
// T66 retired that probe along with `bm.tune`, the shim it drove the numbers
// through, so the table and the `printf` moved here, computed through the
// same `recommended()` this file already imports for everything above it.
// Two more of `tune_shim.uc`'s checks moved with them - the pair that crosses
// the memory cap at eight and sixteen gigabytes of RAM, a scenario nothing
// else in this file happened to exercise. Only one probe may print
// `bm-fixture tune-recommended`, or `scripts/check-ucode.sh` cannot tell
// which run's answer is current; this file is now the only one that does.
//
// THE ONE ASSERTION ONLY THIS FILE CAN MAKE is the block at the top.
// `model -> api` is forbidden (§1.2, [B3], `packages/docs/layers.md#table:edges`),
// so `packages/ci/probes/agent/tune_math.uc:82,84,86` holds its OWN copy of where the setter stops -
// 4194304, 16384 and 1048576 - because a recommendation `api/sysctl.set()`
// would refuse is not a recommendation. A PROBE may import api (the same
// table, `probes -> api`), so this file imports both sides and asserts the
// copy against `api/sysctl.tunables()` itself. Until now that agreement was a
// sentence in a header promising it.
//
// WHAT IS NOT PROVED HERE: that 320 bytes is what a conntrack entry costs on
// this router, or that an eighth of the RAM is the right share to lend it.
// `agent/model/capacity_constants.uc:36,60-61` is where CONNTRACK_BYTES is written down and
// says how it would be measured; the eighth is a margin somebody chose. This
// file pins the arithmetic over both numbers, and neither number itself.

import {
	CONNTRACK_HARD_MAX, CONNTRACK_FLOOR, CONNTRACK_MEM_FLOOR,
	NEIGH_HARD_MAX, NEIGH_FLOOR,
	pow2, pow2Floor, recommended, conntrackKb
} from 'bm.agent.model.tune_math';

import { tunables } from 'bm.api.sysctl';

import { check, report } from 'probe';

/**
 * One bound off the sysctl allowlist, or null for a key it does not carry.
 *
 * A search rather than an index. `tunables()[3].max` reads the fourth row of a
 * list a mutation may have emptied, which raises where it stands and ends the
 * probe - teeth then reports "red, but not at" and the assertion that should
 * have gone red was never reached. This returns null instead, so the
 * cross-layer assertion reds AT its own label and everything below it still
 * runs.
 */
function bound(key, field) {
	for (let one in tunables()) {
		if (type(one) == 'object' && one.key == key)
			return one[field];
	}

	return null;
}

/** A recommendation, guaranteed to be an object. Same reasoning as `bound`:
 * a mutation that returns null here must red at the field somebody reads and
 * not one line above it. */
function rec(load, memTotalKb) {
	let out = recommended(load, memTotalKb);

	return (type(out) == 'object') ? out : {};
}

// ----------------------------------------- the copy that stops being a promise

check('the setter stops at 4194304', bound('nf_conntrack_max', 'max'), CONNTRACK_HARD_MAX);
check('and the model carries that same ceiling', CONNTRACK_HARD_MAX, 4194304);
check('the setter refuses below 16384', bound('nf_conntrack_max', 'min'), CONNTRACK_MEM_FLOOR);
check('and that is where the memory cap stops', CONNTRACK_MEM_FLOOR, 16384);
check('the neighbour table stops at 1048576', bound('gc_thresh3', 'max'), NEIGH_HARD_MAX);
check('and the model carries that ceiling too', NEIGH_HARD_MAX, 1048576);
check('the door is still four keys wide', length(tunables()), 4);
check('every bound is an int, not a string', type(bound('gc_thresh3', 'max')), 'int');

// The two floors this file recommends TO have to be values the setter accepts,
// or the advice is a form somebody fills in and is refused by.
check('262144 is not below what the setter takes',
	(CONNTRACK_FLOOR >= bound('nf_conntrack_max', 'min')), true);
check('8192 neighbours is a number the setter takes',
	(NEIGH_FLOOR >= bound('gc_thresh3', 'min')), true);

// ------------------------------------------------------------- the constants

check('the smallest table worth advising is 262144', CONNTRACK_FLOOR, 262144);
check('the smallest neighbour table is 8192', NEIGH_FLOOR, 8192);

// -------------------------------------------------------------------- pow2()

check('one client is still 128 entries', pow2(1), 128);
check('128 is already a power of two', pow2(128), 128);
check('one past it doubles', pow2(129), 256);
check('five hundred flows want 512', pow2(500), 512);
check('and five hundred and thirteen want 1024', pow2(513), 1024);
check('the ceiling is a power of two and stays there', pow2(4194304), 4194304);
check('one past the ceiling does not double', pow2(4194305), 4194304);
check('a router with nothing on it floors at 128', pow2(0), 128);
check('and a fact nobody read floors there too', pow2(null), 128);
check('the answer is an int', type(pow2(500)), 'int');

// ---------------------------------------------------------------- pow2Floor()
//
// Note what pow2Floor does NOT have: pow2 stops at CONNTRACK_HARD_MAX and this
// one does not, because it is only ever asked what a router's memory would
// hold and the answer is bounded afterwards, by `want > cap`.

check('room for 127 entries still floors at 128', pow2Floor(127), 128);
check('128 is its own floor', pow2Floor(128), 128);
check('255 rounds down to 128', pow2Floor(255), 128);
check('256 is its own floor', pow2Floor(256), 256);
check('nothing at all floors at 128', pow2Floor(0), 128);
check('and an unread number floors at 128', pow2Floor(null), 128);
check('this one has no ceiling of its own', pow2Floor(8388608), 8388608);

// -------------------------------------- recommended(): no memory answer at all
//
// The refute rule of this whole layer, in one number: `mem_cap` is the hard
// ceiling rather than nought, so an unread /proc/meminfo drops out of the
// arithmetic instead of entering it as a router with no memory.

let unread = rec({ clients: 100, sessions: 0 }, null);

check('an unread memory is not a router with none', unread.mem_cap, 4194304);
check('so nothing was capped by memory', unread.mem_capped, false);
check('a hundred clients get the smallest table advised', unread.conntrack_max, 262144);
check('a memory of nought reads as no answer', rec({ clients: 100 }, 0).mem_cap, 4194304);
check('and caps nothing either', rec({ clients: 100 }, 0).mem_capped, false);
check('nor is a memory that arrived as text',
	rec({ clients: 100 }, '1048576').mem_cap, 4194304);

// ------------------------------------------ recommended(): the 128 MB router

let small = rec({ clients: 0, sessions: 0 }, 131072);

check('128 MB of RAM caps the table', small.mem_capped, true);
check('to what an eighth of it would hold', small.conntrack_max, 32768);
check('and the cap it measured is that number', small.mem_cap, 32768);
check('the cap is a power of two', (small.mem_cap == pow2(small.mem_cap)), true);
check('and it is an int, not a fraction', type(small.conntrack_max), 'int');
check('the capped table really does fit in an eighth',
	(conntrackKb(small.mem_cap) <= 16384), true);

// The floor under the memory cap: 32 MB would work out at 8192 entries, and
// that is smaller than anything `api/sysctl.set()` would accept.
let tiny = rec({ clients: 0 }, 32768);

check('32 MB does not advise a table of 8192', tiny.mem_cap, 16384);
check('the memory floor holds instead', tiny.conntrack_max, 16384);
check('and memory is what decided it', tiny.mem_capped, true);
check('the smallest advice is the smallest the setter takes',
	tiny.conntrack_max, bound('nf_conntrack_max', 'min'));

// Exactly enough memory is not capped: the boundary on the other side.
let exact = rec({ clients: 500, sessions: 0 }, 1048576);

check('a gigabyte holds exactly what 500 clients want', exact.conntrack_max, 262144);
check('so nothing capped it', exact.mem_capped, false);
check('though the cap it measured is the same number', exact.mem_cap, 262144);
check('half a gigabyte is not enough', rec({ clients: 500 }, 524288).conntrack_max, 131072);
check('and it says memory is why', rec({ clients: 500 }, 524288).mem_capped, true);

// ------------------------------------------- recommended(): floor and ceiling
//
// 262144 is the smallest conntrack_max this function ever answers, and the
// `want < CONNTRACK_FLOOR` line is not how: pow2 is never asked for less than
// 500 and rounds that up to 512, so `want` starts at 512 * 512 - which IS
// 262144 - and the floor branch below it cannot be reached. The floor is real,
// the branch is dead, and what is asserted here is the number a router sees.
//
// The step is at 512 flows and not at the 500 in the source, for the same
// reason: 501 flows round up to the same 512.

check('an idle router still gets 262144', rec({ clients: 0, sessions: 0 }, null).conntrack_max, 262144);
check('512 flows are still that same table', rec({ clients: 512 }, null).conntrack_max, 262144);
check('513 flows double it', rec({ clients: 513 }, null).conntrack_max, 524288);
check('8192 flows fill the largest table there is',
	rec({ clients: 8192 }, null).conntrack_max, 4194304);
check('one flow past that is still the ceiling',
	rec({ clients: 8193 }, null).conntrack_max, 4194304);
check('and it was the ceiling that stopped it, not memory',
	rec({ clients: 8193 }, null).mem_capped, false);

// -------------------------------------------- recommended(): the neighbours

let neigh = rec({ clients: 4000, sessions: 0 }, null);

check('four thousand clients want 16384 neighbours', neigh.gc_thresh3, 16384);
check('the kernel starts pruning at a quarter of that', neigh.gc_thresh1, 4096);
check('and gets aggressive at half', neigh.gc_thresh2, 8192);
check('a threshold is an int a drop-in can carry', type(neigh.gc_thresh1), 'int');
check('the three are ordered the way the kernel needs',
	(neigh.gc_thresh1 < neigh.gc_thresh2 && neigh.gc_thresh2 < neigh.gc_thresh3), true);

check('an idle router still keeps 8192 neighbours', rec({ clients: 0 }, null).gc_thresh3, 8192);
check('a thousand clients are lifted to that floor',
	rec({ clients: 1000 }, null).gc_thresh3, 8192);
check('2048 clients want exactly the floor', rec({ clients: 2048 }, null).gc_thresh3, 8192);
check('one client past it doubles the table', rec({ clients: 2049 }, null).gc_thresh3, 16384);
check('the floor holds gc_thresh1 at 2048', rec({ clients: 0 }, null).gc_thresh1, 2048);

check('262144 clients ask for the largest table the setter takes',
	rec({ clients: 262144 }, null).gc_thresh3, 1048576);
check('and one more client cannot ask for a bigger one',
	rec({ clients: 262145 }, null).gc_thresh3, 1048576);
check('the ceiling quarters to 262144', rec({ clients: 262145 }, null).gc_thresh1, 262144);
check('and halves to 524288', rec({ clients: 262145 }, null).gc_thresh2, 524288);

// A PPP interface is NOARP, so a dialled session adds no neighbour entry - but
// it is still a flow, and the conntrack half has to move where this one does
// not, or "sessions do not count" would also be true of a function that
// ignored its second argument entirely.
let dialled = rec({ clients: 4000, sessions: 100000 }, null);

check('a dialled session adds no neighbour entry', dialled.gc_thresh3, 16384);
check('though it is still a flow that was counted', dialled.flows, 104000);
check('and a hundred thousand of them fill conntrack', dialled.conntrack_max, 4194304);
check('while the same clients on their own do not', neigh.conntrack_max, 2097152);
check('a session-only router keeps the neighbour floor',
	rec({ clients: 0, sessions: 5000 }, null).gc_thresh3, 8192);

// ------------------------------------------------ recommended(): what it reads

check('a load nobody read still gets advice', rec(null, null).conntrack_max, 262144);
check('and it counted no flows', rec(null, null).flows, 0);
check('a client count that arrived as text is not read', rec({ clients: '4000' }, null).flows, 0);
check('a negative client count is not a count', rec({ clients: -5, sessions: 7 }, null).flows, 7);
check('and junk instead of a load object is no load', rec('boom', null).flows, 0);

// --------------------------------------------------------------- conntrackKb()

check('a table of nothing costs nothing', conntrackKb(0), 0);
check('a negative is not a table', conntrackKb(-5), 0);
check('a size nobody read costs nothing either', conntrackKb(null), 0);
check('nor does a digit string get read', conntrackKb('262144'), 0);
check('the smallest advised table is 81920 KB', conntrackKb(262144), 81920);
check('and the largest is 1310720 KB', conntrackKb(4194304), 1310720);
check('a kilobyte count is an int', type(conntrackKb(262144)), 'int');
check('one entry is 320 bytes, which rounds away', conntrackKb(1), 0);
check('four entries make the first whole kilobyte', conntrackKb(4), 1);

// ------------------------------------------------- the recommended() fixture
//
// The numbers below are also written to a fixture the module's own test
// reads, because the module carries the same arithmetic for the page that
// offers it. Two copies of a formula are two answers waiting to disagree in
// front of somebody deciding whether to raise a limit, so the two are diffed
// rather than trusted to have been kept in step.

const CASES = [
	{ clients: 0,    sessions: 0,    memTotalKb: 262144 },
	{ clients: 500,  sessions: 0,    memTotalKb: 524288 },
	{ clients: 500,  sessions: 0,    memTotalKb: 1048576 },
	{ clients: 500,  sessions: 500,  memTotalKb: 1048576 },
	{ clients: 500,  sessions: 500,  memTotalKb: 2097152 },
	{ clients: 4000, sessions: 1000, memTotalKb: 2097152 },
	{ clients: 4000, sessions: 1000, memTotalKb: 8388608 },
	{ clients: 4000, sessions: 1000, memTotalKb: 16777216 }
];

let table = [];

for (let one in CASES) {
	let out = recommended({ clients: one.clients, sessions: one.sessions }, one.memTotalKb);

	push(table, {
		clients: one.clients,
		sessions: one.sessions,
		memTotalKb: one.memTotalKb,
		conntrack_max: out.conntrack_max,
		gc_thresh1: out.gc_thresh1,
		gc_thresh2: out.gc_thresh2,
		gc_thresh3: out.gc_thresh3,
		mem_capped: out.mem_capped
	});
}

// Two of the eight rows spelled out here as well, so that a change to the
// formula has to be a change somebody meant rather than a fixture quietly
// rewritten - the boundary the table crosses between eight gigabytes of RAM,
// which is not enough for the largest table four thousand clients and a
// thousand sessions would otherwise fill, and sixteen, which is.
let big = recommended({ clients: 4000, sessions: 1000 }, 8388608);
check('eight gigabytes caps five thousand flows below the largest table', big.conntrack_max, 2097152);
check('and it was memory that capped it now', big.mem_capped, true);

let roomy = recommended({ clients: 4000, sessions: 1000 }, 16777216);
check('sixteen gigabytes lets the same flows keep the largest table', roomy.conntrack_max, 4194304);
check('and nothing capped it this time', roomy.mem_capped, false);

printf('bm-fixture tune-recommended %J' + chr(10), table);

report();
