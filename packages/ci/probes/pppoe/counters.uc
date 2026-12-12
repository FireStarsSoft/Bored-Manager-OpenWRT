// `bm.pppoe.model.counters`: the arithmetic over one /proc/net/dev reading.
//
// The arithmetic alone, with no file under it - which is the half T46 moved,
// and the half that was previously only reachable by seeding a file and
// reading the total back out. `packages/ci/probes/fakes_selftest.uc:640-646` still drives the
// file road and is the vector this file is checked against: the last section
// below reads the same fixture both ways and asserts the two answers are the
// same object, key for key. That is what makes this a port rather than a
// rewrite.
//
// WHAT IS BEING GUARDED HERE IS A RENAME. `bm.api.proc.netdev()` spells its
// keys `rx`/`tx`; every consumer of this arithmetic spells them
// `rxBytes`/`txBytes`, and `api/proc.uc`'s own docstring says a careless `?? 0`
// across that boundary "would turn every rate into zero silently". Silently is
// the operative word: a rate of zero draws as a flat line, which is also what a
// quiet router draws, so nothing about the screen says the number is missing
// rather than small. `fold()` is the single place the rename happens and the
// assertions below name each of its four fields separately, because a probe
// that checked only `rxBytes` would pass with the other three crossed over.

import { seed, unlink } from 'fs';
import * as proc from 'proc';

import { memberOf } from 'bm.model.pool_naming';
import { fold, ownerOf, rate, total, zeros } from 'bm.pppoe.model.counters';
import { read as fileRead } from 'bm.pppoe.ctl.counters';

import { check, report } from 'probe';

const NETDEV = '/proc/net/dev';

// Two pools, and a VLAN each pool does NOT carry: 999 is spelled like one of
// `fpt`'s members and is not one, which is the whole of the ghost rule below.
const POOLS = [
	{ id: 'fpt1', prefix: 'fpt', members: [ { vlan: 0 }, { vlan: 101 } ] },
	{ id: 'vnp1', prefix: 'vnp', members: [ { vlan: 201 } ] }
];

// ------------------------------------------------------- the read that failed

// Before anything is seeded, so this is a file that is not there rather than a
// file that is empty - and `read()` answers null for it. Divergence 4 of the
// four: a caller must show "no reading" rather than a floor of zeroes.
check('a /proc/net/dev that cannot be read at all is null', fileRead(POOLS), null);

// --------------------------------------------------------------------- ownerOf

function ownerText(name) {
	return sprintf('%J', ownerOf(POOLS, name));
}

check('a member device names its pool and its section',
	ownerText('pppoe-fpt101'), '{ "id": "fpt1", "section": "fpt101" }');
check('and the untagged member is a member like any other',
	ownerText('pppoe-fpt0'), '{ "id": "fpt1", "section": "fpt0" }');
check('the second pool is reached too, not just the first',
	ownerText('pppoe-vnp201'), '{ "id": "vnp1", "section": "vnp201" }');

// The rule this function exists for. `fpt999` is spelled exactly like one of
// this pool's sections and is not one of its members - a VLAN somebody removed
// from the pool while pppd kept dialling it. Its traffic belongs to nobody.
check('a section spelled like a member but not in the member list belongs to nobody',
	ownerOf(POOLS, 'pppoe-fpt999'), null);

check('a device that is not a pppoe session at all belongs to nobody',
	ownerOf(POOLS, 'br-lan'), null);
check('nor does the bare prefix with nothing after it',
	ownerOf(POOLS, 'pppoe-'), null);
check('nor a VLAN interface of the carrier',
	ownerOf(POOLS, 'eth1.101'), null);

// AND IT IS NOT `bm.model.pool_naming.memberOf()`, which is the delegation a
// reader fixing something here will reach for. `memberOf` answers "whose window
// would this VLAN fall in" and never opens a member list, so it happily seats
// the ghost; `ownerOf` refuses it. Asserted rather than left to a comment,
// because the two are one line apart in any patch that merges them.
check('the naming model would have seated that ghost',
	memberOf(POOLS, 'fpt999') != null, true);
check('which is why the two are not the same function',
	ownerOf(POOLS, 'pppoe-fpt999') === null && memberOf(POOLS, 'fpt999') != null, true);

// ----------------------------------------------------------------------- zeros

let fresh = zeros(POOLS);

check('one accumulator entry per record, in record order',
	join(',', keys(fresh.pools)), 'fpt1,vnp1');
check('every counter at zero, and the keys in the order a reply carries them',
	sprintf('%J', fresh.pools.fpt1),
	'{ "rxBytes": 0, "txBytes": 0, "rxPackets": 0, "txPackets": 0, "interfaces": 0 }');
check('and no device has been seen yet', length(keys(fresh.devices)), 0);

// ------------------------------------------------------------------------ fold

let acc = zeros(POOLS);

fold(acc, { id: 'fpt1', section: 'fpt101' }, { rx: 5000, rxPackets: 50, tx: 3000, txPackets: 30 });

// Four fields, four assertions. Crossing rx with tx here is invisible to any
// check that reads only one of them, and a crossed pair draws as a graph that
// is simply the wrong way round rather than as a graph that is missing.
check('rx becomes rxBytes', acc.pools.fpt1.rxBytes, 5000);
check('tx becomes txBytes', acc.pools.fpt1.txBytes, 3000);
check('rxPackets keeps its name', acc.pools.fpt1.rxPackets, 50);
check('txPackets keeps its name', acc.pools.fpt1.txPackets, 30);
check('and the pool has been told it has one interface', acc.pools.fpt1.interfaces, 1);
check('the device keeps its own two numbers under its section name',
	sprintf('%J', acc.devices.fpt101), '{ "rxBytes": 5000, "txBytes": 3000 }');

fold(acc, { id: 'fpt1', section: 'fpt0' }, { rx: 1, rxPackets: 2, tx: 3, txPackets: 4 });

check('a second device of the same pool adds to it', acc.pools.fpt1.rxBytes, 5001);
check('and counts', acc.pools.fpt1.interfaces, 2);
check('while the other pool is untouched', acc.pools.vnp1.interfaces, 0);

// DIVERGENCE 2 OF THE FOUR, and the reason there is no `?? 0` in `fold()`.
// `int()` on a field that is not a number is NaN, and this arithmetic folds it
// in: the pool's total becomes NaN and a surface shows nothing rather than a
// wrong number. `bm.api.proc.netdev()` makes the other choice and drops the
// whole line. Both are defensible; what is not defensible is papering over it
// here, which would turn an unreadable file into a router with no traffic.
let tainted = zeros(POOLS);
fold(tainted, { id: 'vnp1', section: 'vnp201' }, { rx: int('not a number'), rxPackets: 0, tx: 7, txPackets: 0 });

check('a field that is not a number is folded in as NaN, not as zero',
	sprintf('%s', tainted.pools.vnp1.rxBytes), 'NaN');
check('and the fields beside it are still read', tainted.pools.vnp1.txBytes, 7);

// ----------------------------------------------------------------------- total

let reading = total(POOLS, {
	'br-lan': { rx: 999999, rxPackets: 1, tx: 999999, txPackets: 1 },
	'pppoe-fpt101': { rx: 5000, rxPackets: 50, tx: 3000, txPackets: 30 },
	'pppoe-fpt999': { rx: 400, rxPackets: 4, tx: 400, txPackets: 4 },
	'pppoe-vnp201': { rx: 20, rxPackets: 2, tx: 10, txPackets: 1 }
});

check('the router-s own interfaces are not anybody-s traffic', reading.pools.fpt1.rxBytes, 5000);
check('and neither is a ghost-s', reading.pools.fpt1.interfaces, 1);
check('each pool gets its own', reading.pools.vnp1.txBytes, 10);
check('and only the devices that belong to one are named',
	join(',', keys(reading.devices)), 'fpt101,vnp201');

// A map that named no device is not a read that failed. The failure belongs to
// whoever opened the file - `api/proc.netdev()`, or `read()` next door - and
// this function was handed an answer, so it has nothing to refuse with.
check('a reading with nothing in it totals to zeroes rather than to null',
	sprintf('%J', total(POOLS, {})), sprintf('%J', zeros(POOLS)));
check('and so does one that is not a map at all',
	sprintf('%J', total(POOLS, null)), sprintf('%J', zeros(POOLS)));

// ------------------------------------------------------------------------ rate

let before = total(POOLS, {
	'pppoe-fpt101': { rx: 1000, rxPackets: 10, tx: 500, txPackets: 5 },
	'pppoe-vnp201': { rx: 8000, rxPackets: 80, tx: 4000, txPackets: 40 }
});
let after = total(POOLS, {
	'pppoe-fpt101': { rx: 2000, rxPackets: 20, tx: 1000, txPackets: 10 },
	'pppoe-vnp201': { rx: 8000, rxPackets: 80, tx: 3000, txPackets: 30 }
});

let moved = rate(before, after, 10);

check('bytes per second is the difference over the seconds', moved.pools.fpt1.rxBps, 100);
check('per device as well as per pool', moved.devices.fpt101.txBps, 50);
check('a counter that did not move is a rate of zero', moved.pools.vnp1.rxBps, 0);

// A counter that went backwards is a wrap or an interface that disappeared,
// and neither is traffic flowing the other way. It reads as zero for one pass
// and corrects itself on the next.
check('and one that went backwards is zero rather than negative', moved.pools.vnp1.txBps, 0);

check('no previous reading is no rate', rate(null, after, 10).pools.fpt1.rxBps, 0);
check('and neither is no elapsed time', rate(before, after, 0).pools.fpt1.rxBps, 0);

let none = rate(before, null, 10);
check('no current reading is no pools at all', length(keys(none.pools)), 0);
check('and no devices either', length(keys(none.devices)), 0);

// A device that appears between two readings has no previous to subtract, so
// its first rate is zero rather than its whole lifetime-s traffic divided by
// one interval - which at a five-second pass is a spike of gigabits.
let appeared = rate(
	total(POOLS, { 'pppoe-fpt101': { rx: 0, rxPackets: 0, tx: 0, txPackets: 0 } }),
	total(POOLS, {
		'pppoe-fpt101': { rx: 0, rxPackets: 0, tx: 0, txPackets: 0 },
		'pppoe-vnp201': { rx: 900000, rxPackets: 900, tx: 900000, txPackets: 900 }
	}), 5);

check('a device seen for the first time has no rate yet', appeared.devices.vnp201.rxBps, 0);

// ------------------------------------------------- the file road and this one

// The vector. One fixture, read two ways: through `pppoe/counters.uc`, which
// opens /proc/net/dev and parses it, and through `total()`, which is handed the
// same numbers as a map. T46 moved the arithmetic out of the first into the
// second, and the claim that it moved unchanged is this assertion.
seed(NETDEV, proc.netdevText({
	'br-lan': { rxBytes: 999999, rxPackets: 1, txBytes: 999999, txPackets: 1 },
	'pppoe-fpt101': { rxBytes: 5000, rxPackets: 50, txBytes: 3000, txPackets: 30 },
	'pppoe-fpt999': { rxBytes: 400, rxPackets: 4, txBytes: 400, txPackets: 4 },
	'pppoe-vnp201': { rxBytes: 20, rxPackets: 2, txBytes: 10, txPackets: 1 }
}));

check('the file road and the map road answer the same object',
	sprintf('%J', fileRead(POOLS)), sprintf('%J', reading));

// DIVERGENCE 1 OF THE FOUR. A file that was read but named no device is a
// zeroed total here and a null from `bm.api.proc.netdev()`. It matters because
// netdev()'s null is also its answer for "could not read at all", so a caller
// on that door cannot tell the two apart - which is why this file keeps its
// own read until T51.
seed(NETDEV, 'Inter-|   Receive                                                |  Transmit\n');

let barren = fileRead(POOLS);

check('a file with no device line in it is a zeroed total, not a refusal',
	sprintf('%J', barren), sprintf('%J', zeros(POOLS)));
check('which is a different answer from the one a failed read gives',
	barren != null, true);

// DIVERGENCE 2, end to end. The line parses, the field does not, and the pool-s
// total carries the NaN rather than quietly losing the line.
seed(NETDEV, 'Inter-|   Receive |  Transmit\n' +
	' face |bytes\n' +
	'pppoe-fpt101: abc 50 0 0 0 0 0 0 3000 30 0 0 0 0 0 0\n');

let unreadable = fileRead(POOLS);

check('a device line with a field that is not a number still counts as a line',
	unreadable.pools.fpt1.interfaces, 1);
check('and its total says so rather than reading as no traffic',
	sprintf('%s', unreadable.pools.fpt1.rxBytes), 'NaN');
check('while the fields beside it on the same line are read normally',
	unreadable.pools.fpt1.txBytes, 3000);

unlink(NETDEV);

check('and the file going away is null again, not the last reading',
	fileRead(POOLS), null);

report();
