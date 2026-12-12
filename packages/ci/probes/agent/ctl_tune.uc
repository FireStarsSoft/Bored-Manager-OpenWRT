// `bm/agent/ctl/tune.uc` - the controller that decides a SET of kernel limits
// and writes it, driven against the shared fakes through the four doors it
// reaches the router with: `api/sysctl` (the `/proc/sys` reads and the one
// write), `api/fs` (the drop-in), `api/firewall_forwardings` (fw4's offload
// option) and `api/procd` (the reload).
//
// WHAT THIS FILE IS FOR, AND WHAT `probes/api/sysctl.uc` ALREADY COVERS. That
// probe proves one key at a time: the allowlist, the range, the read-back,
// the disagreement. Everything asserted here is about the SET - the refusal
// that fires before the FIRST write, the order the three neighbour thresholds
// go in, the drop-in rewritten from what was read, and the flow-offload
// rollback. None of those exist at the api door, and none of them can be seen
// from a one-key test.
//
// THE ORDER IS THE ASSERTION THIS FILE EXISTS FOR. `api/sysctl.set()` checks
// the ordering rule on every write against the other two thresholds AS THEY
// STAND, so a batch written low-to-high from the shipped 128/128/8192 refuses
// at its first key - 4096 is above the 128 `gc_thresh2` still holds - and
// nothing about the batch was wrong. `bm/tune.uc` never met this: it wrote
// straight to `/proc/sys` in table order and no reader sat in between. The
// controller writes raises from the top down and lowers from the bottom up,
// and the case below is the one that refuses under any other order.
//
// WHAT IS NOT PROVEN HERE, said rather than left to be assumed covered:
//
//   - THAT A REAL KERNEL CLAMPS OR REFUSES A WRITE. `packages/ci/fakes/fs.uc`
//     always stores exactly what it was given, so the disagreement road
//     through `api/sysctl.set` is staged in `probes/api/sysctl.uc` with a
//     writer of its own and is not re-staged here. What this file proves
//     about that road is that the controller REPORTS the door's sentence and
//     applies nothing else - not that this kernel produces it.
//   - THAT fw4 REFUSES A RULESET. `service('firewall','reload')` answering
//     non-zero is armed on the shell recorder, which is the same fact the
//     router delivers by a different route; that the ruleset is what fw4
//     objected to is not observable from here and is not claimed.
//   - `/etc/sysctl.d` BEING REPLAYED AT BOOT. That is OpenWrt's sysctl init
//     reading a file this writes, and no probe in this tree runs it.

import * as tune from 'bm.agent.ctl.tune';
import * as sysctl from 'bm.api.sysctl';
import * as fsApi from 'bm.api.fs';
import * as uciApi from 'bm.api.uci';
import * as shellApi from 'bm.api.shell';
import * as log from 'bm.lib.log';

import * as disk from 'fs';
import * as fakeUci from 'uci';
import * as fakeShell from 'shell';

import { check, says, report } from 'probe';

log.capture();

// ------------------------------------------------------------------- guards
//
// Nothing below indexes into an answer it has just been handed. A planted
// change that empties a reply would otherwise raise one line above the
// assertion that names it, which ends the probe where it stands and makes
// teeth report "red, but not at" - a case that proves nothing.

/** One key off an answer, or null. */
function keyOf(answer, key) {
	return (type(answer) == 'object' && exists(answer, key)) ? answer[key] : null;
}

/** One of `current()`'s values, or a sentinel no reading can be. */
function valueOf(answer, key) {
	let values = keyOf(answer, 'values');

	return (type(values) == 'object' && exists(values, key)) ? values[key] : 'unread';
}

/** What `apply()` says it wrote, or an object with nothing in it. */
function appliedOf(answer) {
	let one = keyOf(answer, 'applied');

	return (type(one) == 'object') ? one : {};
}

const MAX = '/proc/sys/net/netfilter/nf_conntrack_max';
const COUNT = '/proc/sys/net/netfilter/nf_conntrack_count';
const GC1 = '/proc/sys/net/ipv4/neigh/default/gc_thresh1';
const GC2 = '/proc/sys/net/ipv4/neigh/default/gc_thresh2';
const GC3 = '/proc/sys/net/ipv4/neigh/default/gc_thresh3';
const CONF = '/etc/sysctl.d/60-bm-scale.conf';

/** The four kernel files at the sizes a stock OpenWrt ships. */
function kernel(max, count, t1, t2, t3) {
	disk.seed(MAX, sprintf('%d\n', max));
	disk.seed(COUNT, sprintf('%d\n', count));
	disk.seed(GC1, sprintf('%d\n', t1));
	disk.seed(GC2, sprintf('%d\n', t2));
	disk.seed(GC3, sprintf('%d\n', t3));
}

let seed = fakeUci.cursor();
seed.set('dhcp', 'test_dns', 'dnsmasq');

/** fw4's defaults section, with `flow_offloading` as given - and the init
 * script the reload runs, because whether that script EXISTS is what tells a
 * non-zero status apart from a router that has no firewall init at all. */
function firewall(offload) {
	disk.seed('/etc/init.d/firewall', '#!/bin/sh /etc/rc.common\n');

	seed.set('firewall', 'bmdefaults', 'defaults');

	if (offload != null)
		seed.set('firewall', 'bmdefaults', 'flow_offloading', offload);

	seed.commit('firewall');
}

// ------------------------------------------------------------------ the wiring

check('the reads attach', fsApi.attach({ fs: disk }), true);
check('the one sysctl write attaches to the same store', sysctl.attach({ fs: disk }), true);
check('the shared uci fake attaches', uciApi.attach({ uci: fakeUci }), true);
check('the shell recorder attaches', shellApi.attach(fakeShell), true);

// --------------------------------------------------------------------- current
//
// Five reads, and THE RENAME. The door's keys are `nf_conntrack_max` and
// `gc_thresh1/2/3`; the reply's are `conntrack_max` and the same three, and
// LuCI's Scaling section reads the reply's.

disk.wipe();
kernel(262144, 4096, 1024, 2048, 8192);

let now = tune.current();

check('the reply says it read', keyOf(now, 'ok'), true);
check('conntrack_max is the door\'s nf_conntrack_max, renamed', valueOf(now, 'conntrack_max'), 262144);
check('the live count comes with it', valueOf(now, 'conntrack_count'), 4096);
check('gc_thresh1 keeps its name', valueOf(now, 'gc_thresh1'), 1024);
check('and gc_thresh2', valueOf(now, 'gc_thresh2'), 2048);
check('and gc_thresh3', valueOf(now, 'gc_thresh3'), 8192);
check('the reply names the drop-in it would pin to', keyOf(now, 'file'), CONF);
check('nothing is persisted before any drop-in exists',
	(type(keyOf(now, 'persisted')) == 'object') ? length(keys(keyOf(now, 'persisted'))) : -1, 0);

// A FILE THAT IS NOT THERE IS NULL, NEVER 0. A surface shows that as unknown;
// a zero is a router that can track no connections at all.
disk.wipe();

let blind = tune.current();

check('an unread conntrack table is null', valueOf(blind, 'conntrack_max'), null);
check('an unread neighbour threshold is null too', valueOf(blind, 'gc_thresh3'), null);
check('and the reply still says it answered', keyOf(blind, 'ok'), true);

// The drop-in, parsed back by dotted sysctl name.
disk.wipe();
kernel(262144, 0, 1024, 2048, 8192);
disk.seed(CONF, '# a comment\nnet.netfilter.nf_conntrack_max=262144\n' +
	'net.ipv4.neigh.default.gc_thresh3=8192\nnonsense\n');

let pinned = keyOf(tune.current(), 'persisted');

check('the drop-in is parsed by its dotted names',
	(type(pinned) == 'object') ? pinned['net.netfilter.nf_conntrack_max'] : null, 262144);
check('and a line that is not name=value is skipped, not guessed at',
	(type(pinned) == 'object') ? length(keys(pinned)) : -1, 2);

// ------------------------------------------------------------------- refusal
//
// NOTHING IS WRITTEN IF ANYTHING IS WRONG, which is the whole reason this
// check is here and not only at the api door. Each case below is asserted on
// its sentence AND on the store: a refusal that changed one of four values is
// a router somebody has to go and look at.

disk.wipe();
kernel(262144, 4096, 1024, 2048, 8192);
disk.resetCounters();

let typo = tune.apply({ gc_thresh3: 16384, conntrak_max: 262144 });

check('a key nobody spelled refuses the whole call', keyOf(typo, 'ok'), false);
says('and the refusal lists the keys there are', keyOf(typo, 'reason'), /unknown key "conntrak_max"/);
says('flow_offload among them', keyOf(typo, 'reason'), /flow_offload/);
check('the good key in the same call was not written', disk.readfile(GC3, null), '8192\n');
check('and nothing at all was written', disk.writes(), 0);

// conntrack_count is read-only context off the same door, never a tunable -
// spelling it right does not make it settable.
let sneaky = tune.apply({ conntrack_count: 1 });

check('the read-only counter refuses as unknown, never a tunable', keyOf(sneaky, 'ok'), false);

let low = tune.apply({ conntrack_max: 3 });

check('a value under the door\'s floor refuses', keyOf(low, 'ok'), false);
// THE EXACT SENTENCE, not a substring of it, and that is the assertion. The
// api door refuses this value too, and its own sentence carries these same
// words wrapped in "conntrack_max would not apply - conntrack_max: ..." - so
// a `says` here would go green with the pre-flight deleted and the first
// write attempted, which is the thing being ruled out.
check('and the sentence names the range, in the controller\'s own words',
	keyOf(low, 'reason'), 'conntrack_max has to be 16384 to 4194304');
check('with nothing written', disk.writes(), 0);

let word = tune.apply({ flow_offload: 'yes' });

check('flow_offload is a boolean, not a uci word', keyOf(word, 'ok'), false);
says('and says so', keyOf(word, 'reason'), /flow_offload has to be true or false/);

// The ordering rule, checked over the MERGED set - what the caller named,
// over what the kernel holds for the keys it did not.
let inverted = tune.apply({ gc_thresh1: 4096 });

check('one threshold raised above a sibling the caller did not name refuses',
	keyOf(inverted, 'ok'), false);
check('and names the pair, before any write was attempted',
	keyOf(inverted, 'reason'), 'gc_thresh1 cannot be above gc_thresh2');
check('and wrote nothing', disk.writes(), 0);

// A table smaller than what is already in it drops live connections the moment
// it is written.
kernel(262144, 200000, 1024, 2048, 8192);

let shrunk = tune.apply({ conntrack_max: 16384 });

check('a table below its own live count refuses', keyOf(shrunk, 'ok'), false);
check('and says what would be dropped, before any write was attempted',
	keyOf(shrunk, 'reason'),
	'conntrack_max 16384 is below the 200000 connections this router is tracking right now, and the ones that did not fit would be dropped');

// -------------------------------------------------------------- the order [T39]
//
// From the shipped 128/128/8192, all three raised at once. Low to high this
// refuses at the first write; the controller writes raises from the top down.

disk.wipe();
kernel(262144, 0, 128, 128, 8192);
disk.resetCounters();

let raised = tune.apply({ gc_thresh1: 4096, gc_thresh2: 8192, gc_thresh3: 16384 });

check('three thresholds raised together all land', keyOf(raised, 'ok'), true);
check('gc_thresh1 is 4096 in the kernel', disk.readfile(GC1, null), '4096\n');
check('gc_thresh2 is 8192', disk.readfile(GC2, null), '8192\n');
check('gc_thresh3 is 16384', disk.readfile(GC3, null), '16384\n');
check('and the reply says the same about gc_thresh1', appliedOf(raised).gc_thresh1, 4096);

// And the other direction, which needs the opposite order: from 4096/8192/
// 16384 down to 128/256/512, top-down would put gc_thresh3 at 512 under a
// gc_thresh2 of 8192.
disk.resetCounters();

let lowered = tune.apply({ gc_thresh1: 128, gc_thresh2: 256, gc_thresh3: 512 });

check('three thresholds lowered together all land', keyOf(lowered, 'ok'), true);
check('gc_thresh3 is 512 in the kernel', disk.readfile(GC3, null), '512\n');
check('and gc_thresh1 is 128', disk.readfile(GC1, null), '128\n');

// A raise and a lower in one call, which is the case neither single order
// covers: gc_thresh1 down, gc_thresh3 up.
disk.wipe();
kernel(262144, 0, 4096, 8192, 16384);

let mixed = tune.apply({ gc_thresh1: 256, gc_thresh3: 65536 });

check('a raise and a lower in one call both land', keyOf(mixed, 'ok'), true);
check('the one going down went down', disk.readfile(GC1, null), '256\n');
check('and the one going up went up', disk.readfile(GC3, null), '65536\n');

// ------------------------------------------------------------------ the drop-in

disk.wipe();
kernel(262144, 0, 1024, 2048, 8192);
disk.seed(CONF, '# Written by bm-agent (bmctl tune / ubus bm.agent tune_set).\n' +
	'net.ipv4.conf.all.somethingelse=1\n');

let saved = tune.apply({ conntrack_max: 524288 });

check('the value is applied', keyOf(saved, 'ok'), true);
check('and pinned', keyOf(saved, 'persisted'), true);

let body = disk.readfile(CONF, null);

says('the drop-in pins the DOTTED sysctl name, not the reply key', body,
	/net\.netfilter\.nf_conntrack_max=524288/);
says('a line this call did not touch is kept', body, /net\.ipv4\.conf\.all\.somethingelse=1/);
says('and the two comment lines are written again', body, /Sized for large PPPoE/);

// A DROP-IN TOO BIG TO READ WHOLE IS NOT REWRITTEN. The read has a ceiling;
// a body that filled it is the head of a bigger file, and rewriting from it
// would silently unpin every name past the ceiling at the next boot.
disk.wipe();
kernel(262144, 0, 1024, 2048, 8192);

let bulk = '# padding\n';

while (length(bulk) < 9000)
	bulk += '# ------------------------------------------------------------\n';

disk.seed(CONF, bulk + 'net.netfilter.nf_conntrack_max=131072\n');

let partial = tune.apply({ conntrack_max: 524288 });

check('the value still goes into the kernel', keyOf(partial, 'ok'), true);
check('but it is NOT pinned, because the file was not read whole',
	keyOf(partial, 'persisted'), false);
says('and the log says which way it failed', log.find(/was not read whole/),
	/left alone rather than rewritten/);
check('the drop-in on disk is untouched', disk.readfile(CONF, null),
	bulk + 'net.netfilter.nf_conntrack_max=131072\n');

// A second apply of one key must keep the others pinned, rather than
// rewrite the drop-in down to only the latest call.
disk.wipe();
kernel(262144, 0, 1024, 2048, 8192);

let raisedOnce = tune.apply({ conntrack_max: 262144, gc_thresh1: 2048, gc_thresh2: 4096, gc_thresh3: 16384 });

check('the first of two applies succeeds', keyOf(raisedOnce, 'ok'), true);

let raisedAgain = tune.apply({ conntrack_max: 524288 });

check('the second of two applies succeeds', keyOf(raisedAgain, 'ok'), true);

let twice = disk.readfile(CONF, null);

says('the second apply moved its own line', twice, /net\.netfilter\.nf_conntrack_max=524288/);
says('and kept the first apply\'s thresholds pinned', twice, /net\.ipv4\.neigh\.default\.gc_thresh3=16384/);

// ------------------------------------------------------------- flow offload
//
// Written through fw4's UCI, then reloaded - and put back if fw4 refuses the
// ruleset, because a committed option fw4 will not render is a firewall that
// fails to load at the NEXT boot, from a call that answered ok.

disk.wipe();
kernel(262144, 0, 1024, 2048, 8192);
firewall('0');
fakeShell.setRun(0);
fakeShell.resetLog();

let on = tune.apply({ flow_offload: true });

check('flow offload is written and applied', keyOf(on, 'ok'), true);
check('the reply says which way it went', keyOf(on, 'flowOffload'), true);
check('and that the firewall was reloaded', keyOf(on, 'reloaded'), true);
check('the option is 1 in /etc/config/firewall',
	fakeUci.cursor().get('firewall', 'bmdefaults', 'flow_offloading'), '1');
check('and exactly one reload was asked for', length(fakeShell.runsAsked()), 1);

// fw4 refused the ruleset: the option goes back, and the caller is told
// rather than handed an `ok` that only meant "written".
firewall('0');
fakeShell.setRun(1);
fakeShell.resetLog();

let refused = tune.apply({ flow_offload: true });

check('fw4 refusing the ruleset is not an ok', keyOf(refused, 'ok'), false);
says('and the reason names what usually provides the flowtable',
	keyOf(refused, 'reason'), /kmod-nft-offload/);
check('the option is back to 0 on disk',
	fakeUci.cursor().get('firewall', 'bmdefaults', 'flow_offloading'), '0');
check('which took a second reload', length(fakeShell.runsAsked()), 2);

// A RELOAD THAT COULD NOT BE RUN IS NOT A REFUSAL, and nothing is put back:
// reverting a good write because a shell was missing is the one road
// `api/firewall_forwardings` names and leaves to the controller.
firewall('0');
fakeShell.setRun(null);
fakeShell.resetLog();

let unreloaded = tune.apply({ flow_offload: true });

check('a reload that could not run still leaves the setting written',
	keyOf(unreloaded, 'ok'), true);
check('and says it is not in force', keyOf(unreloaded, 'reloaded'), false);
check('the option stands at 1',
	fakeUci.cursor().get('firewall', 'bmdefaults', 'flow_offloading'), '1');
check('and nothing was put back', length(fakeShell.runsAsked()), 1);

// NO /etc/init.d/firewall AT ALL is the third road, and it is not fw4
// refusing anything: `api/procd.service` answers `{ok:false}` for a script
// that exited non-zero and for one that was never there, so without asking
// first a router with no firewall init has a good setting put back and is
// told its kernel may have no flowtable.
disk.unlink('/etc/init.d/firewall');
seed.set('firewall', 'bmdefaults', 'flow_offloading', '0');
seed.commit('firewall');
fakeShell.setRun(1);
fakeShell.resetLog();

let noInit = tune.apply({ flow_offload: true });

check('a router with no firewall init still keeps the setting', keyOf(noInit, 'ok'), true);
says('and is told it is not in force yet', keyOf(noInit, 'reason'),
	/no \/etc\/init\.d\/firewall to reload/);
check('and that it is not in force', keyOf(noInit, 'reloaded'), false);
check('nothing was run at all', length(fakeShell.runsAsked()), 0);
check('and the option stands at 1',
	fakeUci.cursor().get('firewall', 'bmdefaults', 'flow_offloading'), '1');

disk.seed('/etc/init.d/firewall', '#!/bin/sh /etc/rc.common\n');

// AN ABSENT OPTION IS A STATE, and `previous` null is how it is spelled. fw4
// defaults `flow_offloading` to 0, so a revert that WROTE 0 renders the same
// ruleset - and leaves /etc/config/firewall carrying an option nobody wrote,
// in every sysupgrade backup the router makes from then on. This road is the
// one `api/firewall_forwardings.setFlowOffload` cannot take by itself: it can
// write a value and has no spelling for "unset".
seed.delete('firewall', 'bmdefaults', 'flow_offloading');
seed.commit('firewall');
fakeShell.setRun(1);
fakeShell.resetLog();

let never = tune.apply({ flow_offload: true });

check('reverting an option that was never there is a revert', keyOf(never, 'ok'), false);
check('and it is DELETED rather than written back as a 0',
	fakeUci.cursor().get('firewall', 'bmdefaults', 'flow_offloading'), null);

// The sysctls are written BEFORE the offload, so a rollback has one thing to
// undo - and a failed offload does not take the four values back with it.
disk.wipe();
kernel(262144, 0, 1024, 2048, 8192);
firewall('0');
fakeShell.setRun(1);

let both = tune.apply({ conntrack_max: 524288, flow_offload: true });

check('a failed offload is a failed call', keyOf(both, 'ok'), false);
check('and the sysctl it applied first is reported, not hidden',
	appliedOf(both).conntrack_max, 524288);
check('and is still in the kernel', disk.readfile(MAX, null), '524288\n');

// --------------------------------------------------------- load() and advice()

disk.wipe();
disk.seed('/tmp/dhcp.leases',
	'1893456000 aa:bb:cc:dd:ee:01 10.9.0.11 one *\n' +
	'1893456000 aa:bb:cc:dd:ee:02 10.9.0.12 two *\n' +
	'1893456000 aa:bb:cc:dd:ee:03 10.9.0.13 three *\n');

seed.set('bm_pppoe', 'm1', 'member');
seed.set('bm_pppoe', 'm1', 'pool', 'fpt');
seed.set('bm_pppoe', 'm2', 'member');
seed.set('bm_pppoe', 'm2', 'pool', 'fpt');
seed.commit('bm_pppoe');

let carrying = tune.load();

check('the clients are the leases dnsmasq has written', keyOf(carrying, 'clients'), 3);
check('and the sessions are the pool members in the configuration',
	keyOf(carrying, 'sessions'), 2);

// The recommendation for that load on a 2 GB router. The neighbour table is
// about CLIENTS and not sessions - a PPP interface is NOARP - so three
// clients do not lift it off its 8,192 floor.
disk.seed('/proc/meminfo', 'MemTotal: 2097152 kB\nMemFree: 1600000 kB\nMemAvailable: 1600000 kB\n');

let advised = tune.advice(carrying);

check('five flows do not lift the conntrack table off its floor',
	keyOf(advised, 'conntrack_max'), 262144);
check('nor the neighbour table off its own', keyOf(advised, 'gc_thresh3'), 8192);
check('and 2 GB is not what capped it', keyOf(advised, 'mem_capped'), false);

// A load nobody passed is read off the router, which is what makes
// `bmctl tune` with no arguments print a recommendation at all.
check('advice with no load reads the router itself',
	keyOf(tune.advice(null), 'conntrack_max'), 262144);
disk.unlink('/tmp/dhcp.leases');
check('unread clients remain unknown in the tuning load', tune.load().clients, null);
check('unknown client load keeps the existing recommendation floor', tune.advice(tune.load()).conntrack_max, 262144);
disk.seed('/tmp/dhcp.leases', '');
check('a readable empty client set is zero in the tuning load', tune.load().clients, 0);
fakeUci.fault('cursor', true);
check('unread configured sessions remain unknown in the tuning load', tune.load().sessions, null);
fakeUci.fault('cursor', false);

report();
