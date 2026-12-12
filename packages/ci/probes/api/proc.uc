// `bm.api.proc` and `bm.api.proc_links` driven against the fake store. §4.14.
//
// EVERY FIXTURE COMES FROM `packages/ci/fakes/proc.uc`, never from a string
// typed here, and that is the whole reason that file exists. There is no C
// binding for `/proc` to stand in for - each of these reads is a `readfile`
// the store already answers - so what a probe can get wrong is the LAYOUT:
// a fixture built to the wrong column order would make a parser reading the
// wrong field pass, which is `packages/ci/README.md`'s reason for the shell
// transcript in `fakes/fs.uc` repeated here for `/proc`.
//
// WHAT THIS FILE CANNOT PROVE, said once here and again in `api/proc.uc`'s
// own header: not one line of it has met a router's `/proc`. Every column
// position and label spelling below is transcribed from the parsers this api
// replaces and from `procd-src/system.c`. If a kernel prints something else,
// this file and the module agree with each other and both are wrong.

import * as proc from 'bm.api.proc';
import * as fs from 'bm.api.fs';
import * as store from 'fs';
import * as fixture from 'proc';
import * as log from 'bm.lib.log';

import { isRefusal, reasonOf } from 'bm.lib.errors';
import { check, says, report } from 'probe';

log.capture();

/**
 * One key off whatever an api call answered, or null.
 *
 * Every refusal below is read through this rather than through `answer.key`,
 * for `packages/ci/probes/api-logread.uc:69-74`'s reason: a road that regressed to null would
 * make `answer.key` raise one line ABOVE the assertion that names it, and a
 * probe that dies reds somewhere other than the thing it was written to
 * watch. Through this, the same regression reds at its own assertion.
 */
function keyOf(answer, key) {
	return (type(answer) == 'object' && exists(answer, key)) ? answer[key] : null;
}

check('the fake store is attached to api/fs, which is how api/proc reads', fs.attach({ fs: store }), true);

// ------------------------------------------------------------- cpuinfo
//
// THREE LAYOUTS, ONE ANSWER. The same CPU is described three different ways
// by three architectures - x86 prints `model name`, MIPS prints `cpu model`
// (and a `system type` beside it), ARM64 prints neither and gives a `CPU
// part` number that has to be looked up in `ARM_PARTS` - and `cpuinfo()` has
// to answer `{count: 4, model: 'Cortex-A72'}` for all three. The model string
// is deliberately the same in all three fixtures so that the ASSERTION is
// about the layout and not about which name each one carries.

store.wipe();
store.seed('/proc/cpuinfo', fixture.cpuinfoText('x86', 'Cortex-A72', 4));
let x86 = proc.cpuinfo();
check('the x86 layout: four processor lines are four CPUs', x86.count, 4);
check('and model name is the model', x86.model, 'Cortex-A72');

// THE TWO LABELS CARRY DIFFERENT STRINGS, which is what makes this an
// assertion about `cpu model` rather than about whichever of the two the
// parser happened to reach: a real MIPS router prints the BOARD in `system
// type` and the CPU in `cpu model`.
store.wipe();
store.seed('/proc/cpuinfo', fixture.cpuinfoText('mips', 'Cortex-A72', 4, 'Qualcomm Atheros QCA956X ver 1 rev 0'));
let mips = proc.cpuinfo();
check('the MIPS layout counts the same', mips.count, 4);
check('AND cpu model OUTRANKS system type, which carries the board and not the CPU', mips.model, 'Cortex-A72');

store.wipe();
store.seed('/proc/cpuinfo', fixture.cpuinfoText('arm64', '0xd08', 4));
let arm = proc.cpuinfo();
check('the ARM64 layout counts the same', arm.count, 4);
check('and 0xd08 is looked up rather than printed', arm.model, 'Cortex-A72');

// ARM32 prints `model name` per core AND one trailing `Hardware` block, so
// the assertion is which of the two wins - `MODEL_LABELS` puts `model name`
// first (`facts.uc:205`'s order, kept). The old fixture printed `Hardware`
// alone, which is a layout no ARM kernel produces.
store.wipe();
store.seed('/proc/cpuinfo', fixture.cpuinfoText('arm32', 'Cortex-A72', 4, 'Raspberry Pi 4 Model B'));
let arm32 = proc.cpuinfo();
check('the ARM32 layout counts its processor lines like every other', arm32.count, 4);
check('AND model name OUTRANKS the trailing Hardware block, which is the board', arm32.model, 'Cortex-A72');

// An unknown ARM part is named as one rather than dropped: a router this
// table has never heard of still has a CPU.
store.wipe();
store.seed('/proc/cpuinfo', fixture.cpuinfoText('arm64', '0xffe', 2));
check('an ARM part outside the table is still an answer', proc.cpuinfo().model, 'ARM part 0xffe');

// A cpuinfo with no `processor` line at all - which is what some minimal
// kernels print - is NOT a router with no CPUs.
store.wipe();
store.seed('/proc/cpuinfo', 'vendor_id\t: nobody\n');
let bare = proc.cpuinfo();
check('no processor line is null, never 0', bare.count, null);
check('and an unreadable model is null, never the empty string', bare.model, null);

store.wipe();
check('an absent /proc/cpuinfo is the whole answer being null', proc.cpuinfo(), null);

// A LABEL WITH NOTHING AFTER THE COLON HAS NOT ANSWERED THE QUESTION, and
// `bm/facts.uc:215` answered `''` for exactly this body - a CPU whose name is
// the empty string, which a page then prints as a blank. `cpu model` follows
// it here so the assertion is about the empty value being SKIPPED rather than
// about there being nothing else to find.
store.wipe();
store.seed('/proc/cpuinfo', join('\n', [
	'processor\t: 0',
	'model name\t:',
	'cpu model\t: MIPS 74Kc V5.0'
]) + '\n');
check('a label with an empty value is passed over, never answered as the empty string', proc.cpuinfo().model, 'MIPS 74Kc V5.0');

// ------------------------------------------------------------------ cpus
//
// THE JOIN, AS ONE FUNCTION. The header used to hand a caller `cpusOnline()
// ?? cpuinfo().count`, which raises on a router where neither file could be
// read - `??` guards its left side and not the property access on its right.
// That road is the whole reason this function exists, so it is driven here.

store.wipe();

let raised = false;
let blindCpus = null;

try {
	blindCpus = proc.cpus();
}
catch (e) {
	raised = true;
}

check('cpus() ANSWERS rather than raising on a router where neither file could be read', raised, false);
check('and what it answers is null, never a core it invented', blindCpus, null);

store.seed('/proc/cpuinfo', fixture.cpuinfoText('x86', 'Cortex-A72', 4));
check('with no /sys online file, the processor lines are the answer', proc.cpus(), 4);

store.seed('/sys/devices/system/cpu/online', fixture.cpuOnlineText('0-1'));
check('and the online range WINS over the listed count when both are there', proc.cpus(), 2);

// T43: moved from `packages/ci/probes/agent/facts_shim.uc` (formerly
// `agent-facts.uc`), the one `facts.cpus()` case that was not already this
// join's own coverage above - a comma list rather than a plain range, joined
// the same way `cpusOnline()` proves it parses one at `api/proc.uc:212`.
store.seed('/sys/devices/system/cpu/online', fixture.cpuOnlineText('0,2-3'));
check('and a comma list is added up the same way as a range', proc.cpus(), 3);

// --------------------------------------------------------------- memory
//
// THE ONE ASSERTION THIS FILE EXISTS FOR. procd publishes 0 for
// `memory.available` on a kernel too old to print `MemAvailable`
// (`procd-src/system.c:360-361, 372, 408`), and 0 there reads as a router
// with nothing left - the reading that stops a pool being created.

store.wipe();
store.seed('/proc/meminfo', fixture.meminfoText({
	totalKb: 524288, freeKb: 100000, availableKb: 300000,
	buffersKb: 20000, cachedKb: 150000, swapKb: 0
}));
let mem = proc.meminfo();
check('MemTotal is read', mem.totalKb, 524288);
check('MemAvailable is read directly', mem.availableKb, 300000);
check('and nothing was estimated', mem.estimated, false);

// No MemAvailable, but MemFree and the reclaimable pages are there: the same
// estimate the kernel would make, and marked as one.
store.wipe();
store.seed('/proc/meminfo', fixture.meminfoText({
	totalKb: 524288, freeKb: 100000, buffersKb: 20000,
	cachedKb: 150000, sreclaimableKb: 5000, swapKb: 0
}));
let old = proc.meminfo();
check('with no MemAvailable the free pages plus the reclaimable ones are the estimate', old.availableKb, 275000);
check('and estimated says so rather than letting it read as measured', old.estimated, true);

// Neither field: the number is UNKNOWN, and unknown is null.
store.wipe();
store.seed('/proc/meminfo', fixture.meminfoText({ totalKb: 524288, swapKb: 0 }));
let blind = proc.meminfo();
check('NO MemAvailable AND NO MemFree ANSWERS null, NEVER 0', blind.availableKb, null);
check('the total that WAS read is still answered', blind.totalKb, 524288);
check('and nothing claims to have estimated it', blind.estimated, false);

store.wipe();
check('an absent /proc/meminfo is null', proc.meminfo(), null);

// THE LABEL ANCHOR, against a body the fake cannot build: `meminfoText()`
// always prints `Cached` before `SwapCached` (`fakes/proc.uc` puts them in
// that order), and the kernel does today - but nothing says it must, and
// `Cached` is a substring of `SwapCached`. Written by hand here, in the order
// that catches a pattern whose line anchor was dropped: an unanchored read
// would take SwapCached's 9 and estimate 25 MB of headroom where there is 175.
store.wipe();
store.seed('/proc/meminfo', join('\n', [
	'MemTotal:   524288 kB',
	'SwapCached:      9 kB',
	'MemFree:    100000 kB',
	'Buffers:     20000 kB',
	'Cached:     150000 kB'
]) + '\n');
check('Cached is read anchored to a line start, not found inside SwapCached', proc.meminfo().availableKb, 270000);

// ------------------------------------------------------------ cpusOnline

store.wipe();
store.seed('/sys/devices/system/cpu/online', fixture.cpuOnlineText('0-3'));
check('a range is counted', proc.cpusOnline(), 4);

store.seed('/sys/devices/system/cpu/online', fixture.cpuOnlineText('0,2-3'));
check('and so is a list of them', proc.cpusOnline(), 3);

store.seed('/sys/devices/system/cpu/online', fixture.cpuOnlineText('nonsense'));
check('a file that does not parse is null, not a core', proc.cpusOnline(), null);

store.wipe();
check('and so is an absent one - some kernels have no sysfs entry', proc.cpusOnline(), null);

// -------------------------------------------------------------- loadavg

store.wipe();
store.seed('/proc/loadavg', fixture.loadavgText(0.15, 0.10, 0.05, 2, 300, 12345));
let load = proc.loadavg();
check('the one-minute average', sprintf('%.2f', load.load1), '0.15');
check('the fifteen-minute one', sprintf('%.2f', load.load15), '0.05');

store.wipe();
check('an absent /proc/loadavg is null - a load of zero is a real reading', proc.loadavg(), null);

// ------------------------------------------------- osrelease and modules

store.wipe();
store.seed('/proc/sys/kernel/osrelease', fixture.osreleaseText('6.6.63'));
check('the kernel version is the trimmed whole file', proc.osrelease(), '6.6.63');

// The ceiling STOPS the read and does not trim it: a body that filled it is
// the head of a bigger file, and the head of a version string is a different
// version. WHICH ANSWER IT IS, is itself asserted below and is not a detail:
// `capped()` calls this the THIRD answer and not the second, because nothing
// the caller passed produced it and there is no call to change - so a caller
// may retry it, where a refusal would refuse forever.
let padded = '6.6.63';

while (length(padded) < 4096)
	padded += 'xxxxxxxxxxxxxxxx';

store.seed('/proc/sys/kernel/osrelease', substr(padded, 0, 4096));
check('a body that filled the whole ceiling answers null rather than a trimmed version', proc.osrelease(), null);
check('AND IT IS THE null AND NOT A REFUSAL - no argument produced it, so there is nothing to fix at the call', isRefusal(proc.osrelease()), false);
says('and the line an operator finds says which file and which ceiling', log.find(/proc\.osrelease:/), /filled the whole 4096-byte ceiling/);

store.wipe();
store.seed('/proc/sys/kernel/osrelease', '   \n');
check('an osrelease file holding only whitespace is null, never the empty string', proc.osrelease(), null);

store.wipe();
store.seed('/proc/modules', fixture.modulesText([ 'nft_flow_offload', 'macvlan' ]));
let mods = proc.modulesLoaded();
check('a loaded module is in the map', mods.nft_flow_offload, true);
check('a module that is not loaded is simply absent', exists(mods, 'nf_flow_table'), false);

// ONLY THE NAME COLUMN IS VALIDATED, which the module's own docstring now
// says out loud. Asserted rather than left implicit: the pattern is a name
// then whitespace, so readable prose becomes a one-entry map, and tightening
// it would mean claiming a column layout no source vendored in this tree
// states.
store.wipe();
store.seed('/proc/modules', 'this is not a modules file\n');
let prose = proc.modulesLoaded();
check('any readable prose becomes a one-entry map, because only the name column is read', exists(prose, 'this'), true);
check('and nothing else in the line becomes a module', length(keys(prose)), 1);

store.wipe();
check('an absent /proc/modules is null, not an empty kernel', proc.modulesLoaded(), null);

// --------------------------------------------------------------- netdev
//
// ONE READ FOR FIVE THOUSAND LINES. That is the property this door exists
// for - `bm/pppoe/model/counters.uc:10-15` chose /proc/net/dev over an `awk` per
// device precisely because one open costs the same for a pool of five
// hundred as for a pool of five - and `store.reads()` is what makes it an
// assertion rather than a claim.

store.wipe();

let devices = {};
let expectRx = 0;
let expectTx = 0;
let expectPackets = 0;

for (let i = 0; i < 4998; i++) {
	devices['pppoe-fpt' + (100 + i)] = {
		rxBytes: 1000 + i, rxPackets: 10 + i, txBytes: 2000 + i, txPackets: 20 + i
	};
	expectRx += (1000 + i);
	expectTx += (2000 + i);
	expectPackets += (10 + i);
}

// Not a member of the pool, and its name starts with the same six letters as
// nothing: a device the sum must NOT pick up.
devices['eth0'] = { rxBytes: 999999, rxPackets: 7, txBytes: 888888, txPackets: 8 };
devices['lo'] = { rxBytes: 4242, rxPackets: 1, txBytes: 4242, txPackets: 1 };

store.seed('/proc/net/dev', fixture.netdevText(devices));
store.resetCounters();

let dump = proc.netdev();
check('every device in a 5,000-line fixture is parsed', length(keys(dump)), 5000);
check('AND IT WAS ONE READ', store.reads('/proc/net/dev'), 1);
check('receive bytes are field 0', dump['pppoe-fpt100'].rx, 1000);
check('receive packets are field 1', dump['pppoe-fpt100'].rxPackets, 10);
check('transmit bytes are field 8, not field 1', dump['pppoe-fpt100'].tx, 2000);
check('transmit packets are field 9', dump['pppoe-fpt100'].txPackets, 20);
// THE BANNER LINES. Asserted through the COUNT and through the first sorted
// name, because a key naming part of a banner is a key `netdev()` would never
// build: a banner that got through arrives as the whole trimmed line, so
// `exists(dump, '<the first 17 characters>')` is an assertion that cannot
// fail whatever the parser does.
check('the map holds the devices and neither banner line', length(keys(dump)), length(keys(devices)));

// A DEVICE LINE THAT IS NOT NUMBERS IS SKIPPED, NOT ZEROED. `-` is what a
// counter reads as on some kernels for a device that has none; zeroing it
// would put a device with no traffic into a pool sum instead of leaving it
// out. Hand-built, because the fixture builds every counter from an int.
store.wipe();
store.seed('/proc/net/dev', join('\n', [
	'Inter-|   Receive                                                |  Transmit',
	' face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed',
	'    lo:      100      10 0 0 0 0 0 0      200      20 0 0 0 0 0 0',
	'  eth1: - - 0 0 0 0 0 0 - - 0 0 0 0 0 0'
]) + '\n');

let mixed = proc.netdev();
check('a device line whose counters are not numbers is skipped, not zeroed', exists(mixed, 'eth1'), false);
check('and the good line beside it still parsed', mixed.lo.rx, 100);

// A /proc/net/dev THAT WAS READ AND PARSED NOTHING IS null AND IS SAID OUT
// LOUD. An empty map answers count() == 0 and sums of zero, which is the
// router whose traffic dropped to the floor the null exists to prevent -
// reached by the one road the null did not cover. THE THIRD ANSWER AND NOT
// THE SECOND, which is asserted below rather than assumed: there is no
// argument here for a caller to fix, so this is /proc answering in a shape
// this reader does not understand and is worth retrying.
store.wipe();
store.seed('/proc/net/dev', join('\n', [
	'Inter-|   Receive                                                |  Transmit',
	' face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed',
	'  eth0: 1 2 3'
]) + '\n');
check('A /proc/net/dev THAT PARSED NO DEVICE AT ALL IS null, NOT AN EMPTY MAP', proc.netdev(), null);
check('AND IT IS A null AND NEVER A REFUSAL - no argument the caller passed produced it', isRefusal(proc.netdev()), false);
check('and links() over it is null too, rather than a set answering zero', proc.links(), null);
says('the line says the layout is not the one this reads', log.find(/proc\.netdev:/), /no line in it parsed as a device/);

// Back to the 5,000-device fixture, plus one device whose name CONTAINS a
// pool prefix without STARTING with it - the shape mwan3 and SQM create.
devices['ifb4pppoe-fpt100'] = { rxBytes: 111, rxPackets: 1, txBytes: 222, txPackets: 2 };
store.wipe();
store.seed('/proc/net/dev', fixture.netdevText(devices));
store.resetCounters();

let set = proc.links();
check('the LinkSet counts every device the reseeded fixture holds', set.count(), 5001);
check('and it was still one read', store.reads('/proc/net/dev'), 1);
check('get() answers one device', set.get('eth0').rx, 999999);
check('and null for one that is not there', set.get('pppoe-nope'), null);

let sum = set.sumByPrefix([ 'pppoe-' ]);
check('sumByPrefix counts only the devices with that prefix', sum.count, 4998);
check('A NAME THAT CONTAINS THE PREFIX WITHOUT STARTING WITH IT IS OUT OF THE SUM', exists(set.get('ifb4pppoe-fpt100'), 'rx'), true);
check('and its bytes are not in the pool total', sum.rx, expectRx);
check('and sums their receive bytes', sum.rx, expectRx);
check('and their transmit bytes', sum.tx, expectTx);
check('and their receive packets', sum.rxPackets, expectPackets);

// THREE REFUSALS, AND EACH IS AN OBJECT AND NEVER A NULL. The distinction is
// the whole reason `isRefusal` is imported into this file: a refusal is
// TRUTHY, so a caller that guarded these roads with `if (!sum)` used to catch
// them and now does not (`api/proc_links.uc`'s own header). Each is asserted
// twice - that it IS a refusal, and that its reason names the ARGUMENT as the
// thing to change - because a call that will be refused forever and a /proc
// that did not answer ask for opposite things.
let emptyPrefix = set.sumByPrefix([ '' ]);
let emptyList = set.sumByPrefix([]);
let notAList = set.sumByPrefix('pppoe-');

check('AN EMPTY PREFIX IS REFUSED - it would silently sum the whole router', isRefusal(emptyPrefix), true);
says('and the reason names the argument as the thing to change', reasonOf(emptyPrefix), /^bad-argument$/);
says('and the detail names the prefix it would not take', keyOf(emptyPrefix, 'detail'), /is not one of those/);
check('and so is an empty prefix ARRAY, which would otherwise sum nothing and call it zero', isRefusal(emptyList), true);
says('with the same reason, because it is the same argument', reasonOf(emptyList), /^bad-argument$/);
check('and so is a prefix list that is not an array', isRefusal(notAList), true);
says('and that one carries it too', reasonOf(notAList), /^bad-argument$/);
check('AND NOT ONE OF THE THREE IS null, which is what a /proc that did not answer would be',
	(emptyPrefix === null || emptyList === null || notAList === null), false);
says('the refusal says what a prefix list is', log.find(/sumByPrefix refused/), /non-empty array of non-empty strings/);

let page = set.names(0, 3);
check('names() pages, sorted', page[0], 'eth0');
check('and the page is the size asked for', length(page), 3);
check('an offset past the end is an empty page, not a refusal', length(set.names(9000, 10)), 0);
check('a page size above the ceiling is capped rather than obeyed', length(set.names(0, 99999)), 1000);

store.wipe();
check('netdev() is null when the file cannot be read', proc.netdev(), null);
check('and links() is null rather than an empty set - an empty set draws a graph at the floor', proc.links(), null);

// ------------------------------------------------------- the bmfast seam
//
// Nothing ships `bmfast` before M10 and there is no fake twin of it in this
// tree yet (T20 brings one), so what is driven here is the SEAM: a handle
// shaped like `api/fast.load()`'s answer is used, and one that is not falls
// through to /proc/net/dev. The agreement between this interface and a real
// shared object is proved by nothing here and says so.

store.wipe();
store.seed('/proc/net/dev', fixture.netdevText({ 'eth0': { rxBytes: 5, txBytes: 6 } }));
store.resetCounters();

let nativeSet = {
	count: function() { return 42; },
	get: function(name) { return null; },
	sumByPrefix: function(prefixes) { return null; },
	names: function(offset, limit) { return []; }
};
let handle = { available: true, abi: 1, features: [ 'links' ], reason: '', mod: {
	links: function() { return nativeSet; }
} };

check('an available handle answers the LinkSet', proc.links(handle).count(), 42);
check('AND /proc/net/dev WAS NOT READ AT ALL', store.reads('/proc/net/dev'), 0);

check('a handle that is not available is ignored', proc.links({ available: false, mod: {} }).count(), 1);
check('and the ucode path read the file', store.reads('/proc/net/dev'), 1);

check('a handle whose set answers only three of the four functions is refused',
	proc.links({ available: true, mod: { links: function() { return { count: nativeSet.count }; } } }).count(), 1);
says('and the fall-back is said out loud', log.find(/answered no LinkSet/), /proc.links/);

check('a handle that raises is caught, not passed on',
	proc.links({ available: true, mod: { links: function() { die('no such symbol'); } } }).count(), 1);
says('and that is said out loud too', log.find(/native handle raised/), /no such symbol/);

// A SET THAT PASSES shaped() AND RAISES ON USE. Four names that are functions
// is all shaped() can see; a `.so` from another build exports four symbols and
// fails on the fourth call, which used to reach the caller deep inside a rate
// pass - the failure shaped()'s own comment says the seam exists to prevent.
log.capture();
store.resetCounters();

let lateRaise = {
	count: function() { return 42; },
	get: function(name) { return null; },
	sumByPrefix: function(prefixes) { die('bmfast: symbol lookup error'); },
	names: function(offset, limit) { return []; }
};
let lateSet = proc.links({ available: true, abi: 1, mod: { links: function() { return lateRaise; } } });

check('the native count is still answered natively', lateSet.count(), 42);
check('AND /proc/net/dev IS STILL NOT READ FOR IT', store.reads('/proc/net/dev'), 0);

let lateSum = lateSet.sumByPrefix([ 'eth' ]);
check('A NATIVE METHOD THAT RAISES IS ANSWERED OFF /proc INSTEAD, not passed to the caller', lateSum.count, 1);
check('and that is what made the read happen', store.reads('/proc/net/dev'), 1);
says('and the fall-back names the method that raised', log.find(/sumByPrefix\(\) raised/), /symbol lookup error/);

check('the methods that did not raise are still native', lateSet.count(), 42);
check('and the fall-back was built once, not once per raise', store.reads('/proc/net/dev'), 1);

// ------------------------------------------------------- uid and selfRss
//
// `api/fs.procSelfStatus()` reads through the injected store, which holds
// nothing it was not given - so the unseeded answer is null on every probe in
// this repository, and the seeded one proves the PARSER and never the number
// [F35].

store.wipe();
check('selfRss is null with nothing seeded, which is what CI always sees', proc.selfRss(), null);
check('and so is uid', proc.uid(), null);

store.seed('/proc/self/status', fixture.selfStatusText(0, 4096));
check('root is 0 - and 0 is not false, which is what every caller has to test for', proc.uid(), 0);
check('VmRSS is read past VmHWM, which sits directly above it', proc.selfRss(), 4096);

store.seed('/proc/self/status', fixture.selfStatusText(1000, null));
check('a non-root uid is read the same way', proc.uid(), 1000);
check('a status file with no VmRSS - a kernel thread - is null, not 0', proc.selfRss(), null);

// -------------------------------------------------------- processRunning
//
// Replaces `pidof mwan3track`, which is absent on some BusyBox builds [N6].
// THREE ANSWERS AND NOT TWO, and the roads below are what keeps them apart:
// `false` is a walk that FINISHED and found nothing, a REFUSAL is this layer
// declining to walk at all, and `null` is a /proc that would not list. The
// three refusals used to be null beside the fourth road, which left a caller
// one value for "fix the call" and "the router is in a state nobody
// expected" - and a refusal is an OBJECT, so `if (processRunning(name))` now
// reads a refused call as "yes, it is running" where it used to read as no.

store.wipe();
store.seed('/proc/1041/comm', fixture.commText('mwan3track'));
store.seed('/proc/1/comm', fixture.commText('procd'));
store.seed('/proc/meminfo', 'MemTotal:  1 kB\n');

// A comm file holding a name this one is a PREFIX of. The comparison is
// equality and the whole COMM_MAX paragraph is written against the prefix
// version of it, so the fixture has to contain the case it refuses.
store.seed('/proc/2010/comm', fixture.commText('mwan3trackd'));

// A non-numeric /proc entry that HAS a comm file - /proc/self is on every
// router - so the DIGITS guard is what the assertion turns on, rather than
// there being no file to open.
store.seed('/proc/self/comm', fixture.commText('bm-agentd'));

check('a seeded /proc/<pid>/comm answers true', proc.processRunning('mwan3track'), true);
check('a name nothing is running answers FALSE, which is not null', proc.processRunning('dnsmasq'), false);
check('mwan3trackd IS NOT mwan3track - the comm compare is equality, never a prefix', proc.processRunning('mwan3trackd'), true);
check('and the shorter name is not found in the longer one', proc.processRunning('mwan3trac'), false);
check('a non-numeric /proc entry is not opened as a pid', proc.processRunning('bm-agentd'), false);
check('nor is one that is a name rather than a number', proc.processRunning('meminfo'), false);

let tooLong = proc.processRunning('a-very-long-process-name');

check('a name longer than a comm file can hold is refused, not prefix-matched', isRefusal(tooLong), true);
says('and it is refused for its LENGTH, which is its own reason', reasonOf(tooLong), /^name-too-long$/);
check('carrying the ceiling that produced it, so a view can say the number', keyOf(tooLong, 'max'), 15);
check('AND IT IS NOT null - a caller can tell it from a /proc that would not list', tooLong === null, false);
says('and the refusal says why a prefix match would be a lie', log.find(/processRunning refused/), /longer than the 15 characters/);

let notAName = proc.processRunning('../../etc/passwd');
let notAString = proc.processRunning(null);

check('a name that is not a process name is refused', isRefusal(notAName), true);
says('as a bad argument, which is the call to change and not the router', reasonOf(notAName), /^bad-argument$/);
says('and the detail says what a process name is', keyOf(notAName, 'detail'), /is not a process name/);
check('and so is one that is not a string', isRefusal(notAString), true);
says('with the same reason', reasonOf(notAString), /^bad-argument$/);
says('and a detail naming the value it was handed', keyOf(notAString, 'detail'), /^null is not a process name/);

// MORE ENTRIES THAN PID_MAX IS A REFUSAL AND NEVER false. A walk that stopped
// early and said false would report a process gone on the busiest router in
// the fleet - and its twin next door, `sysfs.netDevices()`'s DEVICE_MAX, is
// driven at its own ceiling for the same reason and answers the same shape.
// It is the SECOND answer and not the third because it bounds WORK this layer
// declines to do: retrying earns the refusal again forever.
log.capture();
store.wipe();

for (let i = 0; i < 4200; i++)
	store.seed('/proc/' + (1000 + i) + '/comm', fixture.commText('sleep'));

let flooded = proc.processRunning('mwan3track');

check('A /proc HOLDING MORE ENTRIES THAN PID_MAX IS A REFUSAL, NEVER false', isRefusal(flooded), true);
says('and the reason says the walk itself was declined', reasonOf(flooded), /^too-large$/);
check('with the count it saw', keyOf(flooded, 'known'), 4200);
check('and the ceiling it was measured against', keyOf(flooded, 'max'), 4096);
check('AND IT IS NOT false, which would report a process gone on the busiest router in the fleet',
	flooded === false, false);
says('and the refusal names the count and the ceiling', log.find(/processRunning refused/), /4200 entries, past the 4096/);

log.capture();
store.wipe();
check('a /proc that will not list is null - never false', proc.processRunning('mwan3track'), null);
check('AND null AND NOT A REFUSAL, because this one is worth retrying', isRefusal(proc.processRunning('mwan3track')), false);
says('and it says which directory', log.find(/would not list/), /\/proc would not list/);

report();
