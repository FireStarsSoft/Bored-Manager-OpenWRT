// `bm/agent/ctl/readiness.uc` - the controller that reads a router and hands
// `bm/agent/model/readiness.uc` a `facts` object, driven against every fake
// the doors it uses will take.
//
// WHAT THIS FILE IS FOR. The VERDICT - eighteen rows, six cards, three states
// - is the model's, and `packages/ci/probes/agent/readiness.uc` already pins
// it against literal facts. This file proves the half that model cannot see:
// that each fact is READ from the door the design names, that a door which
// would not answer makes its fact null rather than false, and that the 2.5.0
// `requirements` projection still answers 2.5.0's shape.
//
// THE MODEL HAD NO CALLER UNTIL NOW. `verdict()` has been in the tree since
// T36 and nothing in a shipped path called it - so this controller is the
// first thing that can be wrong about how to feed it, and the `facts` shape
// is asserted here key by key rather than assumed from the model's reading of
// its own arguments.
//
// WHAT IS NOT PROVEN HERE, said rather than left to be assumed:
//
//   - THAT A REAL KERNEL WITHOUT MULTIPLE ROUTING TABLES REFUSES A DUMP.
//     `policyRouting` is `true` or `null` and can never be `false` through
//     this door - the controller's own header says why, and the assertion
//     below pins the absence rather than hiding it. T44 closed the other half
//     of this (O92): the model no longer carries a `bad` branch for a value
//     that cannot arrive, so what is left unproven is only the kernel claim
//     itself, and it stays unproven because nothing in CI or on a rig has
//     produced such a kernel.
//   - THAT `command -v` FINDS A REAL BINARY. The shell recorder answers a
//     status this file arms, so what is proved is that each tool is asked for
//     separately and that its answer lands in the right fact - not that this
//     machine has `nft`.
//   - THE DAEMON'S OWN `bands.foreign`. `bm.wanbind` is faked here; that the
//     daemon computes it correctly is `packages/ci/probes/wanbind-rules.uc`'s.

import * as readiness from 'bm.agent.ctl.readiness';
import * as apiRtnl from 'bm.api.rtnl';
import * as apiUbus from 'bm.api.ubus';
import * as fsApi from 'bm.api.fs';
import * as procdApi from 'bm.api.procd';
import * as shellApi from 'bm.api.shell';
import * as uciApi from 'bm.api.uci';
import * as log from 'bm.lib.log';

import * as disk from 'fs';
import * as faults from 'fs_faults';
import * as fakeBus from 'ubus';
import * as fakeShell from 'shell';
import * as fakeUci from 'uci';
import * as kernel from 'rtnl';
import * as links from 'rtnl_links';

import { check, says, report } from 'probe';

log.capture();

// ------------------------------------------------------------------- guards

function keyOf(answer, key) {
	return (type(answer) == 'object' && exists(answer, key)) ? answer[key] : null;
}

/** One row of the full verdict by its model key, or an object with nothing
 * in it - so an assertion about a row reds at itself rather than raising. */
function rowFor(answer, key) {
	for (let one in (type(keyOf(answer, 'rows')) == 'array') ? answer.rows : []) {
		if (one.key == key)
			return one;
	}

	return {};
}

function statusOf(answer, key) {
	let one = rowFor(answer, key);

	return (type(one.status) == 'string') ? one.status : 'absent';
}

/** One row of the 2.5.0 projection by its id. */
function legacyFor(answer, id) {
	for (let one in (type(keyOf(answer, 'rows')) == 'array') ? answer.rows : []) {
		if (one.id == id)
			return one;
	}

	return {};
}

// ------------------------------------------------------------- the fixtures

let seed = fakeUci.cursor();

function clear(config, kind) {
	let names = [];

	seed.foreach(config, kind, (section) => { push(names, section['.name']); });

	for (let name in names)
		seed.delete(config, name);
}

/** Every tool `command -v` is asked for, answering present. The recorder
 * arms ONE status for every run, so a router where everything is installed
 * and one where nothing is are the two shapes it can make; a tool knocked out
 * one at a time is done by arming a runner of this probe's own, below. */
function toolsAllPresent() {
	fakeShell.setRun(0);
}

function toolsNonePresent() {
	fakeShell.setRun(1);
}

function toolsUnasked() {
	fakeShell.setRun(null);
}

/** A router with everything: the files, the bus, netlink and the tools. */
function router() {
	disk.wipe();

	disk.seed('/etc/openwrt_release', "DISTRIB_RELEASE='25.12.5'\nDISTRIB_ARCH='x86_64'\n");
	disk.seed('/lib/apk/db/installed', 'x');
	disk.seed('/etc/ssl/certs/ca-certificates.crt', 'x');
	disk.seed('/usr/share/bm/keys/release.pub', 'x');
	disk.seed('/usr/lib/pppd/2.5.0/rp-pppoe.so', 'x');
	disk.seed('/lib/modules/6.6.73/pppoe.ko', 'x');
	disk.seed('/lib/modules/6.6.73/macvlan.ko', 'x');

	toolsAllPresent();

	clear('bm_wanbind', 'direct');
	clear('bm_wanbind', 'main');

	kernel.setRulesReadable(true);
	kernel.setRoutesReadable(true);
	kernel.setRules([]);
	kernel.setRoutes([]);
	links.setAddrs([]);

	fakeBus.addObject('system', {
		board: { call: () => ({ model: 'QEMU Standard PC', release: { distribution: 'OpenWrt', version: '25.12.5' } }), args: {} }
	});
}

// ------------------------------------------------------------------ the wiring

check('the reads attach', fsApi.attach({ fs: disk }), true);
check('the shell recorder attaches', shellApi.attach(fakeShell), true);
check('the shared uci fake attaches', uciApi.attach({ uci: fakeUci }), true);
check('the fake bus attaches to api/ubus', apiUbus.attach({ ubus: fakeBus }), true);
// `api/procd` takes `api/ubus`'s SHAPE and not the C module's, which is
// its own `attach` docblock's rule: a raw connection attached there would
// be a subscriber registered outside `ubus.guard`.
check('and api/ubus is what api/procd takes', procdApi.attach({ bus: apiUbus }), true);
check('the fake kernel attaches to all three netlink readers',
	apiRtnl.attach({ rtnl: kernel }), true);

// ---------------------------------------------- every section has a fact
//
// `probe/command.ts` emits ten sections plus a terminator, and T40's own
// requirement is that each one has a field here or a documented `superseded`
// row. This is that checklist, asserted rather than promised.

router();

let full = readiness.report(null);

check('the report answers', keyOf(full, 'ok'), true);

// REL + BOARD -> the OpenWRT row, named off the bus.
says('REL and BOARD reach the firmware row', rowFor(full, 'openwrt').detail, /QEMU Standard PC/);
check('and it passes on a 25.12 router', statusOf(full, 'openwrt'), 'ok');

// TOOLS -> one row per core tool.
check('TOOLS reaches the ubus row', statusOf(full, 'ubus'), 'ok');
check('and the uci row', statusOf(full, 'uci'), 'ok');
check('and the ip row', statusOf(full, 'ip'), 'ok');
check('and the netifd row', statusOf(full, 'netifd'), 'ok');

// PPP -> the pppoe stack and macvlan, read off the files.
check('PPP reaches the pppoe row', statusOf(full, 'pppoe'), 'ok');
check('and the macvlan row', statusOf(full, 'macvlan'), 'ok');

// PKG -> the package-manager row.
check('PKG reaches the package-manager row', statusOf(full, 'pkgmgr'), 'ok');

// IDU -> the root row. Nothing seeds /proc/self/status here, so the uid is
// unread - which is the row's `unknown`, not a refusal.
check('IDU reaches the root row', statusOf(full, 'root'), 'unknown');

// SPACE -> the free-space row.
check('SPACE reaches the space row', statusOf(full, 'space'), 'unknown');

// SERVICE -> netifd running, dnsmasq running, fw4 loaded.
check('SERVICE reaches the netifd-running row', statusOf(full, 'netifdrun'), 'unknown');
check('and the fw4 row', statusOf(full, 'fw4'), 'ok');

// CONFLICT -> the competing-rules row.
check('CONFLICT reaches the conflict row', statusOf(full, 'conflict'), 'ok');

// IPRULE -> superseded by policyRouting (R21).
check('IPRULE is superseded by the policy-routing row', statusOf(full, 'policyrouting'), 'ok');

// AGENT -> this IS the agent; there is no row and none is owed.
check('there is no agent row, because this reply is the agent', statusOf(full, 'agent'), 'absent');

// And the two the model owns that no section maps to.
check('the cards travel with the reply', length(keyOf(full, 'cards')), 6);
check('and hookArmed rides along rather than becoming a row',
	type(keyOf(full, 'hookArmed')), 'object');

// FACTS -> everything the verdict was read off, handed back whole (T71), so a
// caller can build its own capability object without asking this router a
// second time over a shell. Asserted against the same fixture the rows above
// read: the same object, not a second reading of it.
let facts = keyOf(full, 'facts');

check('the facts the verdict was read off travel with it', type(facts), 'object');
check('the tool list is the one the rows were judged on', ('ubus' in facts.tools), true);
check('and the services the running rows read - empty where pidof never answered',
	facts.services.netifd, '');
check('and the package databases the package-manager row read', facts.pkgDb.apk, true);
check('and the conflict reading the competing-rules row was judged on', facts.conflict.read, true);
check('and the release the firmware row printed', facts.release, '25.12.5');

// -------------------------------------------------- a tool at a time [T40]
//
// The recorder arms one status for every run, so knocking out ONE tool needs
// a runner of this probe's own: it answers "not found" for the named binary
// and "found" for every other. That is the only shape in this file that is
// not the shared fake, and it is here because the shared one cannot express
// "these ten yes, that one no".

function withoutTool(missing) {
	// AN OBJECT WITH BOTH DOORS, and the attach is ASSERTED. `api/shell.attach`
	// wants `{run, capture}` and answers false for anything else, leaving the
	// PREVIOUS recorder in place - so an unasserted attach here does not fail
	// loudly, it silently keeps answering "every tool is present" and every
	// knocked-out-tool case below passes for the wrong reason. It did exactly
	// that before this line was written.
	let armed = shellApi.attach({
		run: function(argv, ms) {
			for (let word in (type(argv) == 'array') ? argv : []) {
				if (index(word, missing) >= 0)
					return 1;
			}

			return 0;
		},
		capture: function(argv, ms) {
			return { code: 1, out: '' };
		}
	});

	check('the one-tool-missing runner is armed for ' + missing, armed, true);
}

withoutTool('nft');
router();
withoutTool('nft');

let noNft = readiness.report(null);

check('nft knocked out alone makes the fw4 row bad', statusOf(noNft, 'fw4'), 'bad');
check('and leaves the ubus row alone', statusOf(noNft, 'ubus'), 'ok');

withoutTool('dnsmasq');

let noDnsmasq = readiness.report(null);

check('dnsmasq knocked out alone warns', statusOf(noDnsmasq, 'dnsmasq'), 'warn');
check('and offers the group that fixes it', rowFor(noDnsmasq, 'dnsmasq').group, 'dnsmasq');
check('which is what puts this router in attention', keyOf(noDnsmasq, 'state'), 'attention');
check('and never blocked - a missing dnsmasq is not a router nothing can drive',
	keyOf(noDnsmasq, 'problem'), '');

withoutTool('logread');

check('logread knocked out alone warns and offers nothing',
	statusOf(readiness.report(null), 'logread'), 'warn');

withoutTool('ubus');

let noUbus = readiness.report(null);

check('a core tool knocked out is the one that BLOCKS', keyOf(noUbus, 'state'), 'blocked');
says('and the problem names it', keyOf(noUbus, 'problem'), /missing required command\(s\): ubus/);

// Back to the shared recorder for the rest of the file.
check('the shared recorder goes back on', shellApi.attach(fakeShell), true);

// ----------------------------------------------------- policyRouting [R21]

router();

check('both dumps answering is the capability', statusOf(readiness.report(null), 'policyrouting'), 'ok');

kernel.setRulesReadable(false);

check('a rule dump that will not answer is unknown, not a failure',
	statusOf(readiness.report(null), 'policyrouting'), 'unknown');

kernel.setRulesReadable(true);
kernel.setRoutesReadable(false);

check('and so is a route dump that will not answer',
	statusOf(readiness.report(null), 'policyrouting'), 'unknown');

// THE HOLE, PINNED. There is no router this controller can read that makes
// this fact `false`: it is true-or-null by construction, which is why T44
// deleted the model branch that rendered a `false` as "this firmware cannot do
// policy routing" (O92). What is asserted here is the road that IS reachable
// and is the one manual test 50 is about - an empty table 29999 on a fresh
// router is the capability, not a failure - and it is what stops the absence
// of the deleted branch being read as coverage of it.
kernel.setRoutesReadable(true);
kernel.setRoutes([]);

check('an EMPTY table 29999 is still the capability, which is manual test 50',
	statusOf(readiness.report(null), 'policyrouting'), 'ok');

// ------------------------------------------------------- conflict, and R21
//
// The number the model reads is "rules inside this daemon's own bands that
// this daemon did not write". Four routers below, and the second is the one
// the naive count gets wrong.

router();
disk.seed('/etc/config/bm_wanbind', "config wanbind 'main'\n");
seed.set('bm_wanbind', 'main', 'wanbind');
seed.commit('bm_wanbind');

check('bm_wanbind present and no rules at all is a clean conflict row',
	statusOf(readiness.report(null), 'conflict'), 'ok');

// A ONE-TO-ONE BINDING IS NOT A COMPETITOR. Counting every rule between the
// two bases is the bug `openwrt/main/probe/conflict.ts:41-46` names: creating
// a binding made the router report a conflict and offered to delete the rule
// just asked for.
seed.set('bm_wanbind', 'bmdir_a', 'direct');
seed.set('bm_wanbind', 'bmdir_a', 'pref', '19000');
seed.set('bm_wanbind', 'bmdir_b', 'direct');
seed.set('bm_wanbind', 'bmdir_b', 'pref', '19001');
seed.commit('bm_wanbind');

kernel.setRules([
	{ priority: 19000, src: '10.9.0.11/32', table: 9001 },
	{ priority: 19001, src: '10.9.0.12/32', table: 9002 }
]);

check('two bindings at the priorities their sections claim are not competitors',
	statusOf(readiness.report(null), 'conflict'), 'ok');

// A rule inside the band at a priority NO section claims is one.
kernel.setRules([
	{ priority: 19000, src: '10.9.0.11/32', table: 9001 },
	{ priority: 19500, src: '10.9.0.99/32', table: 77 }
]);

let crowded = readiness.report(null);

check('a rule inside the band that no section claims IS a competitor',
	statusOf(crowded, 'conflict'), 'warn');
says('and the row counts exactly one', rowFor(crowded, 'conflict').detail, /1 ip rule\(s\)/);

// netifd's own two rules for an interface with a table of its own, excluded
// by the ADDRESS rather than by the priority.
links.setAddrs([ links.addrEntry('eth0', '192.168.1.1/24') ]);
kernel.setRules([
	{ priority: 19000, src: '10.9.0.11/32', table: 9001 },
	{ priority: 18500, src: '192.168.1.1/32', table: 42 },
	{ priority: 18501, dst: '192.168.1.1/32', table: 42 }
]);

check('netifd\'s two rules for the router\'s own address are not competitors',
	statusOf(readiness.report(null), 'conflict'), 'ok');

// bm-wanbind not installed at all: no bands, so nothing can be foreign in
// them - and that is `read:true`, not an unknown. THE TEST IS THE CONFIG
// FILE: `sectionsOfType` answers `[]` both for a package with no sections and
// for one this router never had, so the walk cannot tell them apart.
clear('bm_wanbind', 'direct');
clear('bm_wanbind', 'main');
disk.unlink('/etc/config/bm_wanbind');
kernel.setRules([ { priority: 19500, src: '10.9.0.99/32', table: 77 } ]);

check('with bm-wanbind not installed there are no bands to compete in',
	statusOf(readiness.report(null), 'conflict'), 'ok');

// Installed, and netlink will not answer: that IS an unknown.
disk.seed('/etc/config/bm_wanbind', "config wanbind 'main'\n");
seed.set('bm_wanbind', 'main', 'wanbind');
seed.commit('bm_wanbind');
kernel.setRulesReadable(false);

check('installed and unreadable is unknown, never a clean row',
	statusOf(readiness.report(null), 'conflict'), 'unknown');

kernel.setRulesReadable(true);

// The daemon's own answer is preferred whenever there is one.
fakeBus.addObject('bm.wanbind', {
	rules: { call: () => ({ read: true, bands: { foreign: 4 } }), args: { bands_only: false } }
});

let asked = readiness.report({
	caller: function(object, method, args, cb, settle) {
		cb({ ok: true, data: { read: true, bands: { foreign: 4 } } });
		settle();
	}
});

says('the daemon\'s own count is what the row carries when it answers',
	rowFor(asked, 'conflict').detail, /4 ip rule\(s\)/);

// A caller whose reply callback never fires still settles, and the netlink
// road answers - the same `settle`-not-`cb` rule `agent/ctl/capacity.uc` is
// built on [U2].
let silent = readiness.report({
	caller: function(object, method, args, cb, settle) {
		cb({ ok: false, status: 4, reason: 'not found' });
		settle();
	}
});

check('a daemon that did not answer falls back to netlink rather than to nothing',
	keyOf(silent, 'ok'), true);

// ------------------------------------------------------------------- mwan3

router();
disk.seed('/etc/config/mwan3', 'config globals\n');

check('an mwan3 config alone does not warn - it has to be RUNNING too',
	statusOf(readiness.report(null), 'conflict'), 'ok');

// ------------------------------------------------------------- isOpenwrt

router();
fakeBus.dropObject('system');

let noBus = readiness.report(null);

check('with no bus the release FILE is what says this is OpenWRT',
	statusOf(noBus, 'openwrt'), 'ok');

disk.wipe();
toolsUnasked();

let blank = readiness.report(null);

check('with neither, the firmware row is unknown and never a refusal',
	statusOf(blank, 'openwrt'), 'unknown');

// AND THE BLOCKING SENTENCE IS NOT THE ONE ABOUT OPENWRT. A router that did
// not say what it is must not be told it is not OpenWRT - `isOpenwrt` is
// null, not false, and `problem` only fires on false. What DOES block this
// particular fixture is the apk database, which is absent because the disk
// was wiped, and that is a different sentence about a different fact.
says('what blocks it is the package database, not its identity',
	keyOf(blank, 'problem'), /No apk package database/);

// ---------------------------------- module + plugin directories, unreadable (O55)
//
// `moduleInstalled` and `pppoePlugin` open with the same rule `policyRouting`
// states for its own outer read: a directory that would not open has not
// said the thing inside it is absent. Until this item both folded a refused
// PER-VERSION directory into `[]` right where they read it, so the loop
// found nothing and the function fell through to `false` - a `bad` (or
// `warn`) readiness row telling somebody to install a kernel module or a
// plugin they may already have. `listDirRead` is the door that tells "not
// there" from "would not read" apart, and these four routers are that
// distinction read back off the rows the model actually draws.

router();

// The version directory `macvlan.ko` AND `pppoe.ko` both live under, made
// UNREADABLE rather than removed - `/lib/modules` itself still lists
// `6.6.73`, so only the per-version read fails.
faults.arm('opendir', { why: 'Permission denied', under: '/lib/modules/6.6.73' });

let modUnreadable = readiness.report(null);

check('an unreadable per-version module directory answers unknown, not installed',
	statusOf(modUnreadable, 'macvlan'), 'unknown');
check('and the pppoe row reads unknown rather than bad for the same reason',
	statusOf(modUnreadable, 'pppoe'), 'unknown');

faults.arm('opendir', null);

let modBack = readiness.report(null);

check('disarming it returns macvlan to the true road unchanged', statusOf(modBack, 'macvlan'), 'ok');
check('and the pppoe row too', statusOf(modBack, 'pppoe'), 'ok');

// A version directory that reads FINE and simply does not name the module is
// still a plain false, not the unknown above - nothing this loop touched
// refused to open. `macvlan.ko` is left in place so the directory keeps
// listing something and this is a genuine empty match, not a vanished
// directory.
router();
disk.unlink('/lib/modules/6.6.73/pppoe.ko');

check('a version directory that reads fine with no match is a false, not an unknown',
	statusOf(readiness.report(null), 'pppoe'), 'bad');

// The pppd-plugin directory, unreadable the same way.
router();
faults.arm('opendir', { why: 'Permission denied', under: '/usr/lib/pppd/2.5.0' });

check('an unreadable pppd plugin directory also answers unknown, not bad',
	statusOf(readiness.report(null), 'pppoe'), 'unknown');

faults.arm('opendir', null);

// And, again, a plugin directory that reads fine with nothing matching in it
// is a false rather than a null. A second file is left behind so the
// directory keeps listing something once `rp-pppoe.so` is gone.
router();
disk.seed('/usr/lib/pppd/2.5.0/other.so', 'x');
disk.unlink('/usr/lib/pppd/2.5.0/rp-pppoe.so');

check('and an rp-pppoe plugin directory that reads fine with no match is a false too',
	statusOf(readiness.report(null), 'pppoe'), 'bad');

// --------------------------------------------- the 2.5.0 projection [frozen]

router();

let old = readiness.requirements(null);

check('the old verb answers ok', keyOf(old, 'ok'), true);
check('with seven rows and no more', length(keyOf(old, 'rows')), 7);
check('the tool list was readable, so `asked` is true', keyOf(old, 'asked'), true);
check('the pppoe row passes', legacyFor(old, 'pppoe').ok, true);
check('and the iprule id now carries the kernel capability', legacyFor(old, 'iprule').ok, true);
check('offering no package, because none changes it', legacyFor(old, 'iprule').group, null);

// THE WARN MAPPING, which is the whole of the translation. A package that is
// missing is a failed requirement; a package that is there and idle is not,
// and `bm/requirements.uc:151-154` said so in its own detail line.
//
// macvlan is a MODULE FILE and not a tool, so it is knocked out by deleting
// the `.ko` rather than by the shell recorder - which is the same distinction
// the controller draws between `shell.available` and `fs.listDir`.
router();
disk.unlink('/lib/modules/6.6.73/macvlan.ko');

check('a MISSING macvlan is a failed requirement',
	legacyFor(readiness.requirements(null), 'macvlan').ok, false);

// dnsmasq INSTALLED and stopped. procd knows the service and has no live
// instance of it, which `api/procd.running` reads as `false` and the model
// words as "installed, but the service is not running".
router();
fakeBus.addObject('service', {
	list: { call: () => ({ dnsmasq: { instances: {} } }), args: { name: '', verbose: false } }
});

let stopped = readiness.requirements(null);

check('but dnsmasq INSTALLED and stopped still meets the requirement',
	legacyFor(stopped, 'dnsmasq').ok, true);
says('and the detail says which it is', legacyFor(stopped, 'dnsmasq').detail, /not running/);

// OpenWrt registers the netifd process as the network service. Keep the
// public fact named netifd, including stopped and unread distinctions.
for (let running in [ true, false ]) {
	router();
	fakeBus.addObject('service', {
		list: { call: (req) => (req.args.name == 'network')
			? { network: { instances: { instance1: { command: [ '/sbin/netifd' ], running: running } } } }
			: {}, args: { name: '', verbose: false } }
	});
	let answer = readiness.report(null);
	check('netifd reads the network service as ' + (running ? 'running' : 'stopped'),
		answer.facts.services.netifd, running ? 'running' : 'stopped');
	check('netifd verdict follows the network service ' + (running ? 'running' : 'stopped'),
		statusOf(answer, 'netifdrun'), running ? 'ok' : 'bad');
}
fakeBus.addObject('service', { list: { call: () => ({}), args: { name: '', verbose: false } } });
check('an unregistered network service remains unknown', statusOf(readiness.report(null), 'netifdrun'), 'unknown');

report();
