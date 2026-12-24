// The two capacity findings files, driven with a `ctx` typed out by hand.
//
// `bm/capacity.uc:962-970` builds that object out of the router - hardware,
// software, load, needed, ceiling, daemons and the constants table - and hands
// it to `requirements()` and `issues()`, which is the whole interface these two
// files have with anything. So the fixture below is that object written
// literally, and every case is one field of it moved: no uci, no ubus, no
// /proc, and nothing here depends on what this machine happens to be.
//
// The numbers are golden because something else in the tree already agrees with
// them. `ctx.K` is `bm.agent.model.capacity_constants`'s table, and the five
// constants this pair actually reads are asserted against `valueOf()` before
// the fixture uses them - so 64 sessions, 500 members, a 1000-wide band and a
// 3000 ms pass budget are that file's numbers rather than this file's opinion
// of them. The dump ceiling 1160 is int((1048576 - 4096) / 900), which
// `packages/ci/probes/agent/capacity_legacy.uc:437` works out the same way, and the
// 10000-14094 pool window, the 10000-10999 band it sits on and the 6000 that
// clears a pool at the bottom of the table space are the vectors that probe
// drives through the real uci reader.
//
// Two rules of this layer get assertions rather than comments. A fact the
// router did not answer is null and stays null - a memory row about a router
// that would not say is `info`, never an error about a router that holds
// nothing - so every reader here is asked the null question as well as the
// numeric one. And a fix is offered only where its precondition is TRUE: a
// `fix.kind` outside `FIX_KINDS` is dropped by `finding()` itself, which is the
// point of that file, so the allowlist is asserted from both sides.

import { issues, requirements } from 'bm.agent.model.capacity_findings';
import {
	FIX_KINDS, bandFindings, finding, freeBand, mb, number, replyFindings,
	tableFindings, text
} from 'bm.agent.model.capacity_findings_tables';
import { valueOf } from 'bm.agent.model.capacity_constants';

import { check, says, report } from 'probe';

// --------------------------------------------------------------- the readers
//
// Nothing below indexes a row it was just handed. A mutation that empties the
// list would raise on `rows[0].detail` and end the probe where it stands, which
// teeth reads as "red, but not at" - so an absent row is an empty row here and
// every assertion after the one that should go red still runs.

function countOf(list, key) {
	let n = 0;

	for (let one in (type(list) == 'array') ? list : []) {
		if (type(one) == 'object' && one.key == key)
			n++;
	}

	return n;
}

function rowFor(list, key) {
	for (let one in (type(list) == 'array') ? list : []) {
		if (type(one) == 'object' && one.key == key)
			return one;
	}

	return { key: key, level: 'absent', label: '', detail: '', fix: null, values: {} };
}

function fixOf(list, key) {
	let fix = rowFor(list, key).fix;

	return (type(fix) == 'object') ? fix : { kind: '', args: {} };
}

function argsOf(list, key) {
	let args = fixOf(list, key).args;

	return (type(args) == 'object') ? args : {};
}

function keyAt(list, at) {
	let one = (type(list) == 'array' && at < length(list)) ? list[at] : null;

	return (type(one) == 'object' && type(one.key) == 'string') ? one.key : '';
}

// ------------------------------------------------------------- the constants

check('offload is wanted past 64 sessions', valueOf('FLOW_OFFLOAD_THRESHOLD'), 64);
check('one pool holds 500 members', valueOf('MEMBER_MAX'), 500);
check('the one-to-one band is 1000 priorities wide', valueOf('DIRECT_PREF_SPAN'), 1000);
check('a pass has 3000 ms to finish in', valueOf('PASS_BUDGET_MS'), 3000);
check('and 1160 interfaces is what a ubus dump carries',
	int((valueOf('UBUS_MSG_MAX') - valueOf('DUMP_OVERHEAD_BYTES')) / valueOf('DUMP_BYTES_PER_IFACE')),
	1160);

// ---------------------------------------------------------------- the router
//
// A router with nothing wrong with it: 500 MB fitted, both daemons answering,
// firewall4 loaded, one pool of 200, 40 bindings, and a WAN table band that
// clears the pool's window. Every case below is this router with one thing
// moved.

function router() {
	return {
		K: {
			FLOW_OFFLOAD_THRESHOLD: 64,
			MEMBER_MAX: 500,
			DIRECT_PREF_SPAN: 1000,
			PASS_BUDGET_MS: 3000
		},
		hardware: { memTotalKb: 512000, memAvailableKb: 409600, load1: 0.5, cpus: 2 },
		software: {
			packages: { wanbind: '2.4.0', pppoe: '2.4.0' },
			fw4: true,
			fw4Loaded: true,
			flowOffload: true,
			flowOffloadKernel: true,
			conntrackMax: 262144,
			gcThresh1: 1024,
			gcThresh2: 2048,
			gcThresh3: 8192,
			leaseMax: 1000
		},
		needed: {
			memKb: 100000,
			flowOffload: false,
			conntrackMax: 65536,
			gcThresh1: 2048,
			gcThresh2: 4096,
			gcThresh3: 8192,
			leaseMax: 500,
			pools: 1
		},
		load: {
			configured: {
				pools: [ { id: 'fpt', members: 200 } ],
				members: 200,
				instances: 1,
				bindings: 40,
				prefsClaimed: 40,
				zones: [],
				tables: {
					band: { from: 9000, to: 9999 },
					pools: [ { id: 'fpt', from: 10000, to: 14094 } ],
					claimed: []
				}
			},
			live: { conntrackCount: 1000 },
			answered: { wanbind: true, pppoe: true },
			instanceId: 'home'
		},
		ceiling: { dimensions: { dump: 1160 } },
		daemons: {
			release: '2.4.0',
			netifdOk: true,
			blind: null,
			lanLocal: true,
			localUsable: true,
			localReason: '',
			localWritable: true,
			missingRules: 0,
			foreignInBands: 0,
			queueDepth: 0,
			lastPassMs: 900
		}
	};
}

// --------------------------------------------------------------- the leaves

check('the fix list has five kinds in it', length(FIX_KINDS), 5);
check('a tune is one of them', ('tune_set' in FIX_KINDS), true);
check('so is a reconcile pass', ('wanbind_reconcile' in FIX_KINDS), true);
check('and a pool pass', ('pool_reconcile' in FIX_KINDS), true);
check('a verb nobody wrote is not', ('tune_get' in FIX_KINDS), false);

check('a sentence is itself', text('leave it alone'), 'leave it alone');
check('a sentence nobody wrote is empty, not null', text(null), '');
check('a count is itself', number(7), 7);
check('a count nobody answered is nought', number(null), 0);
check('a count that arrived as text is nought', number('7'), 0);
check('kilobytes read as whole megabytes', mb(512000), 500);
check('and memory nobody reported is nought MB', mb(null), 0);

// ------------------------------------------------------------------ finding()

let built = [];

finding(built, 'demo', 'info', 'A row', null, null, null);
finding(built, 'runnable', 'error', 'A row with a switch', '',
	{ kind: 'tune_set', args: { flow_offload: true } }, {});
finding(built, 'bare', 'info', 'A row with a bare fix', '', { kind: 'pool_reconcile' }, {});
finding(built, 'invented', 'error', 'A row offering a verb nobody wrote', '',
	{ kind: 'reboot_router', args: { now: true } }, {});
finding(built, 'stringy', 'error', 'A row whose fix is a word', '', 'tune_set', {});

check('five rows land on the list they were given', length(built), 5);
check('carrying the key a page groups by', rowFor(built, 'demo').key, 'demo');
check('a detail nobody wrote is an empty sentence', rowFor(built, 'demo').detail, '');
check('and values nobody counted is an empty object', length(rowFor(built, 'demo').values), 0);
check('a fix this router knows how to run survives', fixOf(built, 'runnable').kind, 'tune_set');
check('with the arguments the verb declares', argsOf(built, 'runnable').flow_offload, true);
check('a fix with no arguments is given an empty set', length(argsOf(built, 'bare')), 0);
check('a fix kind outside the list is dropped', fixOf(built, 'invented').kind, '');
check('and the row itself still lands', countOf(built, 'invented'), 1);
check('a fix that is not an object is dropped too', fixOf(built, 'stringy').kind, '');

// ------------------------------------------------------- a router that is fine

let ok = requirements(router());
let shaped = 0;
let pressable = 0;

for (let one in ok) {
	if (exists(one, 'key') && exists(one, 'level') && exists(one, 'label') &&
	    exists(one, 'detail') && exists(one, 'fix') && exists(one, 'values'))
		shaped++;

	if (one.fix != null)
		pressable++;
}

check('a router with nothing wrong still answers seven rows', length(ok), 7);
check('memory first, because everything else rests on it', keyAt(ok, 0), 'memory');
check('the neighbour table is one of them', keyAt(ok, 3), 'neigh-thresh');
check('and the firewall last', keyAt(ok, 6), 'fw4');
check('every row carries all six keys a page renders', shaped, 7);
check('and nothing is offered to press when nothing is wrong', pressable, 0);
check('a router with nothing wrong has no issues either', length(issues(router())), 0);

// ------------------------------------------------------------------- memory

let unsaid = router();
unsaid.needed.memKb = null;

check('a router that did not say its memory is info',
	rowFor(requirements(unsaid), 'memory').level, 'info');
says('and the row says so rather than a shortfall',
	rowFor(requirements(unsaid), 'memory').detail, /did not say how much memory/);
check('nor does it offer anything to press',
	fixOf(requirements(unsaid), 'memory').kind, '');

let nomem = router();
nomem.hardware.memTotalKb = 0;

check('a router fitted with nought memory is the same unknown',
	rowFor(requirements(nomem), 'memory').level, 'info');

let over = router();
over.needed.memKb = 600000;

check('needing more than is fitted is an error',
	rowFor(requirements(over), 'memory').level, 'error');
says('and the label names both figures in megabytes',
	rowFor(requirements(over), 'memory').label,
	/needs about 585 MB and the router has 500 MB/);

let exact = router();
exact.needed.memKb = 512000;

check('needing exactly what is fitted is a warning',
	rowFor(requirements(exact), 'memory').level, 'warning');

let fourFifths = router();
fourFifths.needed.memKb = 409600;

check('four fifths of the memory is not yet a warning',
	rowFor(requirements(fourFifths), 'memory').level, 'pass');
says('and the passing row still names both figures',
	rowFor(requirements(fourFifths), 'memory').label,
	/about 400 MB needed, 500 MB fitted/);

let overFourFifths = router();
overFourFifths.needed.memKb = 409601;

check('one kilobyte past four fifths is',
	rowFor(requirements(overFourFifths), 'memory').level, 'warning');

// ------------------------------------------------------------- flow offload

check('below the threshold offload is not wanted',
	rowFor(ok, 'flow-offload').level, 'pass');
says('and the row says which size that is about',
	rowFor(ok, 'flow-offload').detail, /Below 64 sessions/);

let wants = router();
wants.needed.flowOffload = true;

check('offload on where it is wanted passes',
	rowFor(requirements(wants), 'flow-offload').level, 'pass');

let offNow = router();
offNow.needed.flowOffload = true;
offNow.software.flowOffload = false;

check('offload off on a kernel that has it is an error',
	rowFor(requirements(offNow), 'flow-offload').level, 'error');
check('with the switch that turns it on',
	fixOf(requirements(offNow), 'flow-offload').kind, 'tune_set');
check('and that flag alone',
	argsOf(requirements(offNow), 'flow-offload').flow_offload, true);

let noFlowtable = router();
noFlowtable.needed.flowOffload = true;
noFlowtable.software.flowOffload = false;
noFlowtable.software.flowOffloadKernel = false;

check('a kernel with no flowtable is an error too',
	rowFor(requirements(noFlowtable), 'flow-offload').level, 'error');
check('and it offers nothing to press',
	fixOf(requirements(noFlowtable), 'flow-offload').kind, '');
says('it names the package to install instead',
	rowFor(requirements(noFlowtable), 'flow-offload').detail, /kmod-nft-offload/);

let unread = router();
unread.needed.flowOffload = true;
unread.software.flowOffload = null;
unread.software.flowOffloadKernel = null;

check('an offload setting nobody could read is a warning',
	rowFor(requirements(unread), 'flow-offload').level, 'warning');

let offUnknownKernel = router();
offUnknownKernel.needed.flowOffload = true;
offUnknownKernel.software.flowOffload = false;
offUnknownKernel.software.flowOffloadKernel = null;

// The unread fact is the KERNEL's. The row used to say the setting could not
// be read, which is the one thing the three branches above have already
// settled by the time this line is reached.
says('offload off, kernel unknown, names the kernel',
	rowFor(requirements(offUnknownKernel), 'flow-offload').label,
	/Could not read whether this kernel has a flowtable/);
says('and does not blame the setting it can read',
	rowFor(requirements(offUnknownKernel), 'flow-offload').detail,
	/The fw4 setting is readable/);

// ---------------------------------------------------------------- conntrack

let noTable = router();
noTable.software.conntrackMax = null;

check('a router that did not say its table size is info',
	rowFor(requirements(noTable), 'conntrack-max').level, 'info');

check('a table at the size wanted passes', rowFor(ok, 'conntrack-max').level, 'pass');

let small = router();
small.software.conntrackMax = 65536;
small.needed.conntrackMax = 131072;

check('a table smaller than wanted is a warning',
	rowFor(requirements(small), 'conntrack-max').level, 'warning');
check('with a fix that sets the size this router should have',
	argsOf(requirements(small), 'conntrack-max').conntrack_max, 131072);
check('and the neighbour thresholds travel with it',
	argsOf(requirements(small), 'conntrack-max').gc_thresh3, 8192);

let busy = router();
busy.software.conntrackMax = 65536;
busy.needed.conntrackMax = 131072;
busy.load.live.conntrackCount = 200000;

check('a table smaller than what is in use has no fix',
	fixOf(requirements(busy), 'conntrack-max').kind, '');
check('but the row is still there to read',
	rowFor(requirements(busy), 'conntrack-max').level, 'warning');

let level = router();
level.software.conntrackMax = 65536;
level.needed.conntrackMax = 131072;
level.load.live.conntrackCount = 131072;

check('a table the size of what is in use is offered',
	fixOf(requirements(level), 'conntrack-max').kind, 'tune_set');

let quiet = router();
quiet.software.conntrackMax = 100;
quiet.needed.conntrackMax = 100;
quiet.load.live.conntrackCount = 79;

check('a table exactly the size wanted passes',
	rowFor(requirements(quiet), 'conntrack-max').level, 'pass');
check('a table under four fifths full says nothing',
	countOf(requirements(quiet), 'conntrack-full'), 0);

let filling = router();
filling.software.conntrackMax = 100;
filling.needed.conntrackMax = 100;
filling.load.live.conntrackCount = 80;

check('exactly four fifths full is a warning',
	rowFor(requirements(filling), 'conntrack-full').level, 'warning');

let nearlyFull = router();
nearlyFull.software.conntrackMax = 100;
nearlyFull.needed.conntrackMax = 100;
nearlyFull.load.live.conntrackCount = 90;

check('nine tenths full is an error',
	rowFor(requirements(nearlyFull), 'conntrack-full').level, 'error');
says('and the label counts the entries either side',
	rowFor(requirements(nearlyFull), 'conntrack-full').label, /90% full - 90 of 100/);

let zeroTable = router();
zeroTable.software.conntrackMax = 0;

check('a table of nought is not divided by',
	countOf(requirements(zeroTable), 'conntrack-full'), 0);

// ---------------------------------------------------------------- neighbours

// A row either way, like every other requirement. It used to emit nothing
// when the table was big enough, which is the one thing `requirements()` is
// for: a page showing only what is broken cannot be read as "and the rest
// was checked".
check('a neighbour table big enough still says so', countOf(ok, 'neigh-thresh'), 1);
check('and says it as a pass', rowFor(ok, 'neigh-thresh').level, 'pass');

let neigh = router();
neigh.software.gcThresh3 = 4096;

check('one below it is a warning',
	rowFor(requirements(neigh), 'neigh-thresh').level, 'warning');
check('with the three thresholds as the fix',
	argsOf(requirements(neigh), 'neigh-thresh').gc_thresh3, 8192);
check('and NOT the conntrack table',
	exists(argsOf(requirements(neigh), 'neigh-thresh'), 'conntrack_max'), false);

let noNeigh = router();
noNeigh.software.gcThresh3 = null;

check('a router that did not say its threshold is not accused',
	countOf(requirements(noNeigh), 'neigh-thresh'), 0);

// -------------------------------------------------------------------- leases

check('a lease ceiling above the LAN passes', rowFor(ok, 'lease-max').level, 'pass');
check('and the label puts the wanted figure first',
	rowFor(ok, 'lease-max').label, 'DHCP leases: 500 wanted, 1000 allowed');

let level2 = router();
level2.software.leaseMax = 500;

check('a ceiling exactly on the LAN passes',
	rowFor(requirements(level2), 'lease-max').level, 'pass');

let short = router();
short.software.leaseMax = 150;
short.needed.leaseMax = 200;

check('a ceiling below the LAN is an error',
	rowFor(requirements(short), 'lease-max').level, 'error');
check('raised by naming the instance the LAN belongs to',
	fixOf(requirements(short), 'lease-max').kind, 'wanbind_instance_set');
check('which is that instance', argsOf(requirements(short), 'lease-max').id, 'home');
check('and the switch it carries',
	argsOf(requirements(short), 'lease-max').raise_dhcp_limits, true);

let nameless = router();
nameless.software.leaseMax = 150;
nameless.needed.leaseMax = 200;
nameless.load.instanceId = '';

check('with no instance there is nothing to press',
	fixOf(requirements(nameless), 'lease-max').kind, '');
says('and the row says what to type instead',
	rowFor(requirements(nameless), 'lease-max').detail, /uci set dhcp/);

let noLease = router();
noLease.software.leaseMax = null;

check('an unread lease ceiling is not accused',
	countOf(requirements(noLease), 'lease-max'), 0);

// --------------------------------------------------------------------- pools

check('a pool under the ceiling says nothing', countOf(ok, 'pool-cap'), 0);

let brimming = router();
brimming.load.configured.pools = [ { id: 'fpt', members: 500 } ];

check('a pool full at 500 is a note, not a fault',
	rowFor(requirements(brimming), 'pool-cap').level, 'info');

let spilled = router();
spilled.load.configured.pools = [ { id: 'fpt', members: 501 } ];

check('a pool over the ceiling is an error',
	rowFor(requirements(spilled), 'pool-cap').level, 'error');
says('and the row names the ceiling it passed',
	rowFor(requirements(spilled), 'pool-cap').label, /501 members and 500 is the ceiling/);

let needsPools = router();
needsPools.needed.pools = 2;

check('members that need a second pool is a warning',
	rowFor(requirements(needsPools), 'pools-needed').level, 'warning');

let fullAndShort = router();
fullAndShort.needed.pools = 2;
fullAndShort.load.configured.pools = [ { id: 'fpt', members: 500 } ];

// A pool full at the ceiling is the router that most needs to be told it
// wants a second one. It was the one router never told: `poolFindings`
// returned out of the whole function after the `pool-cap` row.
check('a full pool still says a second one is wanted',
	countOf(requirements(fullAndShort), 'pools-needed'), 1);
check('and still says the first one is full',
	rowFor(requirements(fullAndShort), 'pool-cap').level, 'info');

// ------------------------------------------------------------------ firewall

let unasked = router();
unasked.software.fw4 = null;

check('a firewall nobody could ask about is info',
	rowFor(requirements(unasked), 'fw4').level, 'info');
says('and the row does not accuse the router of anything',
	rowFor(requirements(unasked), 'fw4').label, /was not checked/);

let nofw = router();
nofw.software.fw4 = false;

check('no firewall at all is an error', rowFor(requirements(nofw), 'fw4').level, 'error');

let notLoaded = router();
notLoaded.software.fw4Loaded = false;

check('a firewall whose ruleset did not load is an error',
	rowFor(requirements(notLoaded), 'fw4').level, 'error');

let loadUnknown = router();
loadUnknown.software.fw4Loaded = null;

check('a ruleset nobody could ask about is info',
	rowFor(requirements(loadUnknown), 'fw4').level, 'info');

// ---------------------------------------------------------------- the band

let bandOut = [];
let uncounted = router();
uncounted.load.configured.prefsClaimed = null;

bandFindings(uncounted, bandOut);
check('a band nobody counted says nothing', length(bandOut), 0);

let nineTenths = router();
nineTenths.load.configured.prefsClaimed = 900;

bandFindings(nineTenths, bandOut);
check('nine tenths of the band taken is still quiet', length(bandOut), 0);

let crowded = router();
crowded.load.configured.prefsClaimed = 901;

bandFindings(crowded, bandOut);
check('one priority past that is a warning', rowFor(bandOut, 'band').level, 'warning');
check('and the row counts both sides of it', rowFor(bandOut, 'band').values.taken, 901);

let fullBand = [];
let taken = router();
taken.load.configured.prefsClaimed = 1000;

bandFindings(taken, fullBand);
check('a band with every priority taken is an error',
	rowFor(fullBand, 'band').level, 'error');
says('and it says what a new binding cannot do',
	rowFor(fullBand, 'band').detail, /no number to take/);

// ------------------------------------------------------------- the dump size

let dumpOut = [];
let noCeiling = router();
noCeiling.ceiling.dimensions.dump = null;

replyFindings(noCeiling, dumpOut);
check('a dump ceiling nobody worked out says nothing', length(dumpOut), 0);

let zeroCeiling = router();
zeroCeiling.ceiling.dimensions.dump = 0;

replyFindings(zeroCeiling, dumpOut);
check('a ceiling of nought is not a ceiling', length(dumpOut), 0);

let roomy = router();
roomy.load.configured.members = 928;

replyFindings(roomy, dumpOut);
check('four fifths of the dump ceiling is quiet', length(dumpOut), 0);

let filling2 = router();
filling2.load.configured.members = 929;

replyFindings(filling2, dumpOut);
check('one interface past four fifths is a warning',
	rowFor(dumpOut, 'dump-size').level, 'warning');

let atCeiling = [];
let past = router();
past.load.configured.members = 1160;

replyFindings(past, atCeiling);
check('at the ceiling the list stops fitting',
	rowFor(atCeiling, 'dump-size').level, 'error');
says('and the row says what stops working',
	rowFor(atCeiling, 'dump-size').detail, /stop seeing interfaces/);
check('with the two numbers it compared',
	rowFor(atCeiling, 'dump-size').values.ceiling, 1160);

// ----------------------------------------------------------------- freeBand

check('with no pool in the way the first band offered is 1000',
	freeBand({ pools: [] }).args.wan_table_base, 1000);
check('and it is offered as a settings write',
	freeBand({ pools: [] }).kind, 'wanbind_settings_set');
check('a pool sitting on the bottom pushes the answer past it',
	freeBand({ pools: [ { id: 'fpt', from: 1000, to: 5094 } ] }).args.wan_table_base, 6000);
check('a band that ends where a pool begins is still clear',
	freeBand({ pools: [ { id: 'fpt', from: 2000, to: 6094 } ] }).args.wan_table_base, 1000);
check('a pool list that is not a list is no pools at all',
	freeBand({ pools: null }).args.wan_table_base, 1000);
check('and a table space with no room left offers nothing',
	freeBand({ pools: [ { id: 'fpt', from: 1000, to: 30000 } ] }), null);

// ------------------------------------------------------------------- tables

let noTables = [];
let unreadTables = router();
unreadTables.load.configured.tables = null;

tableFindings(unreadTables, noTables);
check('tables nobody read is no row at all', length(noTables), 0);

check('windows that clear each other are said to', rowFor(ok, 'tables').level, 'pass');

let clash = [];
let onTop = router();
onTop.load.configured.tables.band = { from: 10000, to: 10999 };

tableFindings(onTop, clash);
check('two windows on top of each other is an error', rowFor(clash, 'tables').level, 'error');
says('and the label names the band and the pool it meets',
	rowFor(clash, 'tables').label, /band 10000-10999 overlaps fpt \(10000-14094\)/);
check('with a band that clears every pool as the fix',
	argsOf(clash, 'tables').wan_table_base, 1000);

let touching = [];
let edge = router();
edge.load.configured.tables.band = { from: 10000, to: 10999 };
edge.load.configured.tables.pools = [ { id: 'fpt', from: 10999, to: 15093 } ];

tableFindings(edge, touching);
check('a pool on the last table of the band overlaps',
	rowFor(touching, 'tables').level, 'error');

let clear = [];
let apart = router();
apart.load.configured.tables.band = { from: 10000, to: 10999 };
apart.load.configured.tables.pools = [ { id: 'fpt', from: 11000, to: 15094 } ];

tableFindings(apart, clear);
check('one table further out does not', rowFor(clear, 'tables').level, 'pass');

let both = [];
let two = router();
two.load.configured.tables.band = { from: 10000, to: 10999 };
two.load.configured.tables.pools = [
	{ id: 'fpt', from: 10000, to: 14094 },
	{ id: 'vnp', from: 10500, to: 14594 }
];

tableFindings(two, both);
says('two pools on the band are both named, in one sentence',
	rowFor(both, 'tables').label, /fpt \(10000-14094\), vnp \(10500-14594\)/);

let doubled = [];
let twice = router();
twice.load.configured.tables.claimed = [
	{ name: 'WAN9', table: 10001 },
	{ name: 'fpt0001', table: 10001 }
];

tableFindings(twice, doubled);
check('one table claimed by two interfaces is an error',
	rowFor(doubled, 'tables').level, 'error');
says('naming both writers of it',
	rowFor(doubled, 'tables').label, /Routing table 10001 is claimed by both WAN9 and fpt0001/);
check('and there is nothing to press for that one', fixOf(doubled, 'tables').kind, '');

let apiece = [];
let distinct = router();
distinct.load.configured.tables.claimed = [
	{ name: 'WAN9', table: 10001 },
	{ name: 'fpt0001', table: 10002 }
];

tableFindings(distinct, apiece);
check('a table apiece passes', rowFor(apiece, 'tables').level, 'pass');

let overlapWins = [];
let messy = router();
messy.load.configured.tables.band = { from: 10000, to: 10999 };
messy.load.configured.tables.claimed = [
	{ name: 'WAN9', table: 10001 },
	{ name: 'fpt0001', table: 10001 }
];

tableFindings(messy, overlapWins);
check('an overlap is reported instead of the double claim',
	length(overlapWins), 1);

// -------------------------------------------------------------- what is wrong

let tenth = router();
tenth.hardware.memTotalKb = 1024000;
tenth.hardware.memAvailableKb = 102400;

check('a tenth of memory free is a warning', rowFor(issues(tenth), 'mem-low').level, 'warning');

let starved = router();
starved.hardware.memTotalKb = 1024000;
starved.hardware.memAvailableKb = 102399;

check('one kilobyte below a tenth is an error',
	rowFor(issues(starved), 'mem-low').level, 'error');
says('and the label reads in megabytes',
	rowFor(issues(starved), 'mem-low').label, /99 MB of 1000 MB is free/);

let fifth = router();
fifth.hardware.memTotalKb = 1024000;
fifth.hardware.memAvailableKb = 204800;

check('a fifth free is nothing to report', countOf(issues(fifth), 'mem-low'), 0);

let steady = router();
steady.hardware.load1 = 3.0;

check('a load of one and a half cores is not yet a warning',
	countOf(issues(steady), 'cpu-load'), 0);

let busyCpu = router();
busyCpu.hardware.load1 = 3.1;

check('past that it is', rowFor(issues(busyCpu), 'cpu-load').level, 'warning');

let busyNoOffload = router();
busyNoOffload.hardware.load1 = 3.1;
busyNoOffload.needed.flowOffload = true;
busyNoOffload.software.flowOffload = false;

says('and where offload is off it says to turn that on first',
	rowFor(issues(busyNoOffload), 'cpu-load').detail, /Flow offload is off/);

let wholeLoad = router();
wholeLoad.hardware.load1 = 4;

check('a load that arrived as a whole number is not read',
	countOf(issues(wholeLoad), 'cpu-load'), 0);

let silent = router();
silent.load.answered.wanbind = false;

check('a daemon installed and silent is an error',
	rowFor(issues(silent), 'wanbind-down').level, 'error');

let absent = router();
absent.load.answered.wanbind = false;
absent.software.packages.wanbind = null;

check('a daemon never installed is not accused',
	countOf(issues(absent), 'wanbind-down'), 0);

let poolSilent = router();
poolSilent.load.answered.pppoe = false;

check('the pool daemon gets the same two answers',
	rowFor(issues(poolSilent), 'pppoe-down').level, 'error');

let dark = router();
dark.daemons.netifdOk = false;

check('netifd not answering the daemons is an error',
	rowFor(issues(dark), 'netifd-blind').level, 'error');

let unasked2 = router();
unasked2.daemons.netifdOk = null;

check('netifd nobody could ask about is not',
	countOf(issues(unasked2), 'netifd-blind'), 0);

let blind = router();
blind.daemons.blind = { since: 100, failures: 9 };

check('a pool daemon running on events alone is an error',
	rowFor(issues(blind), 'pppoe-blind').level, 'error');

let missing = router();
missing.daemons.missingRules = 3;

check('rules the kernel does not have is an error',
	rowFor(issues(missing), 'verify-missing').level, 'error');
check('with a pass to put them back', fixOf(issues(missing), 'verify-missing').kind,
	'wanbind_reconcile');

let missingBlind = router();
missingBlind.daemons.missingRules = 3;
missingBlind.daemons.netifdOk = null;

check('and no pass where netifd has not been heard from',
	fixOf(issues(missingBlind), 'verify-missing').kind, '');

let missingText = router();
missingText.daemons.missingRules = '3';

check('a rule count that arrived as text counts as none',
	countOf(issues(missingText), 'verify-missing'), 0);

let foreign = router();
foreign.daemons.foreignInBands = 2;

check('somebody else writing in these bands is a warning',
	rowFor(issues(foreign), 'foreign-rules').level, 'warning');

let queued = router();
queued.daemons.queueDepth = 4;

check('sessions waiting to be redialled is a warning',
	rowFor(issues(queued), 'queue').level, 'warning');

let onBudget = router();
onBudget.daemons.lastPassMs = 3000;

check('a pass exactly on its budget is not slow',
	countOf(issues(onBudget), 'pass-slow'), 0);

let slow = router();
slow.daemons.lastPassMs = 3001;

check('a millisecond past it is', rowFor(issues(slow), 'pass-slow').level, 'warning');

let unwritable = router();
unwritable.daemons.localUsable = false;
unwritable.daemons.localReason = 'no lan is configured';
unwritable.daemons.lanLocal = false;

check('escape rules that cannot be written is an error',
	rowFor(issues(unwritable), 'local-band').level, 'error');
check('and the row prints the daemon\'s own reason',
	rowFor(issues(unwritable), 'local-band').detail, 'no lan is configured');
check('that row replaces the switched-off note',
	countOf(issues(unwritable), 'local-off'), 0);

let localOff = router();
localOff.daemons.lanLocal = false;

check('reaching nothing but the internet is a note',
	rowFor(issues(localOff), 'local-off').level, 'info');
check('switched back on by one settings write',
	fixOf(issues(localOff), 'local-off').kind, 'wanbind_settings_set');
check('with that one key in it',
	argsOf(issues(localOff), 'local-off').lan_local, true);

let localReadOnly = router();
localReadOnly.daemons.lanLocal = false;
localReadOnly.daemons.localWritable = false;

check('a read-only daemon offers nothing to press',
	fixOf(issues(localReadOnly), 'local-off').kind, '');

let stale = router();
stale.daemons.release = '2.3.0';

check('files newer than the running service is a warning',
	rowFor(issues(stale), 'running-stale').level, 'warning');
check('the same release either side says nothing',
	countOf(issues(router()), 'running-stale'), 0);

let unnamed = router();
unnamed.daemons.release = '';

check('a running release nobody read says nothing either',
	countOf(issues(unnamed), 'running-stale'), 0);

let listed = router();
listed.load.configured.zones = [ { name: 'bmwanpool', networks: 64, devices: 0 } ];

check('a zone naming 64 interfaces one by one is quiet',
	countOf(issues(listed), 'zone-network-list'), 0);

let listedMore = router();
listedMore.load.configured.zones = [ { name: 'bmwanpool', networks: 65, devices: 0 } ];

check('sixty-five of them is a warning',
	rowFor(issues(listedMore), 'zone-network-list').level, 'warning');
check('with a pass that moves the zone to one device pattern',
	fixOf(issues(listedMore), 'zone-network-list').kind, 'pool_reconcile');

let patterned = router();
patterned.load.configured.zones = [ { name: 'bmwanpool', networks: 65, devices: 1 } ];

check('a zone that already names a device is left alone',
	countOf(issues(patterned), 'zone-network-list'), 0);

report();
