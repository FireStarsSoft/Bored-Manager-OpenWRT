// `bm/agent/ctl/restore.uc` driven against the fakes: the undo path, probed as
// the thing that runs on a router nobody is left watching.
//
// WHAT THIS FILE ASSERTS THAT A RETURN VALUE CANNOT SHOW. `restore()` answers
// one object, and almost everything that can go wrong with it is invisible in
// that object: a guard armed on the way past, a flush that went to the binary
// while the daemon was answering, a reload issued in the wrong order, a
// package read back AFTER the pruner had already deleted it. So the assertions
// below read the RECORDERS - every argv `api/shell.run` was handed, every
// method dispatched on the fake bus, every `popen` the import opened, and the
// store itself - and the return value is checked against them rather than
// instead of them.
//
// THE ONE ASSERTION THIS FILE EXISTS FOR is `no guard is armed anywhere in a
// restore`. §5.2's arming list is closed and `flush` is not on it, and a flush
// is reached from `guard_cancel` while a cancel is already running - so an arm
// from in here would re-arm the countdown that is being cancelled, on a router
// whose operator has already lost the connection. `restore.uc:61-64` argues it
// from the imports, which is the right argument and not a measurement; the
// blocks below measure it, on a bus that WOULD have recorded the call, through
// three decoy objects published for no other purpose.
//
// THE LAST SECTION MEASURES THE OPPOSITE CLAIM, AND THE TWO DO NOT COLLIDE.
// From 3.0.0 `config_restore` does arm a guard - in `bm/agent/ctl/guard.uc
// restoreGuarded`, one layer OUT, which is exactly why the sentence above
// stays true of `restore.uc` itself. Keeping both measurements in one file is
// deliberate: they are the same question asked of two roads, and a reader who
// finds only one of them will draw the wrong conclusion about the other.
//
// FOUR FAKES AND ONE HAND-BUILT PAIR, and why the pair is not shared:
//
//   `packages/ci/fakes/fs.uc` is the store, and `api/fs`, `api/fs_write`,
//   `api/fs_temp` and `api/shell.uciImportWrite`'s `popen` all reach it.
//   `packages/ci/fakes/ubus.uc` is the bus. `packages/ci/fakes/rtnl.uc` is
//   what `snapshot.take()` renders `rules.txt` from.
//
//   THE SHELL RUNNER IS THIS FILE'S OWN, for the reason `api/uci_text`'s probe
//   gives at `packages/ci/probes/api-uci-text.uc:16-40` and one more of its
//   own: `packages/ci/fakes/shell.uc` holds ONE armed status for every `run()`
//   and one body for every `capture()`, and this file needs `uci export
//   network` and `uci export dhcp` to answer different bodies in the same call,
//   and `/etc/init.d/network reload` to exit 3 while `/etc/init.d/firewall
//   reload` does not answer at all. Both are per-name arming the shared
//   recorder does not have. The uci is the same file's loading cursor - a fresh
//   cursor has loaded nothing and `uc_uci_pkg_command` will not load for itself
//   [D47] - carried over unchanged, plus a per-package commit failure.
//
//   `packages/ci/fakes/procd.uc` IS NOT USED, AND THAT IS NOT AN OVERSIGHT. It
//   models `service list` over ubus, which is `api/procd.running()`; the call
//   this file is about is `api/procd.service(name, verb)`, and that one takes
//   no injected procd at all - it builds an argv with `api/shell_argv.initd`
//   and hands it to `api/shell.run` (`api/procd.uc:280-307`), whose injection
//   point is the runner below. `api/procd.attach` wants a `bus` and nothing
//   else (`api/procd.uc:228-233`), so it is attached with an explicit null bus
//   and asserted. The reload ORDER is therefore read off the runner's argv log,
//   which is still a recorder rather than the source array.
//
// EVERY ATTACH IS ASSERTED. An `attach` that answered false leaves the module
// on the real system, where on this build every read is null and a probe goes
// green for the wrong reason (`packages/ci/probes/api-fs.uc:44-62`).
//
// WHAT IS OUT OF REACH HERE, said rather than left to be assumed: that `uci
// import` in one process leaves delta records a later `uci_load` re-applies -
// libuci is not vendered in this tree and no fake models `/tmp/.uci`, which
// `packages/ci/probes/api-uci-text.uc:56-62` records as `api/uci_text`'s own
// limit. What is proven below is the ORDER and the arithmetic around it.
//
// OWN DOUBLE, NOT THE SHARED FAKE (shell): the `uci export`/`uci import` harness this needs is `packages/ci/probes/api-uci-text.uc:83`'s, reused verbatim so the two files agree about what a capture answers; converting either to the shared runner is one change, not two
// OWN DOUBLE, NOT THE SHARED FAKE (uci): the same harness's cursor (`packages/ci/probes/api-uci-text.uc:85`), which predates F02 and hand-builds the loaded-set rule - a conversion nobody has made yet rather than behaviour the shared fake must not have
//
// OWN DOUBLE, NOT THE SHARED FAKE (fs): the deps object is kept rather than discarded so the attach's own boolean can be asserted - `registry.attach` throws that answer away - and it is the shared `packages/ci/fakes/fs.uc` inside it, not a double of anything
// OWN DOUBLE, NOT THE SHARED FAKE (ubus): the same, and for the same one line: the shared `packages/ci/fakes/ubus.uc` handed in through a named deps object so `api/ubus.attach(...)` can be checked for `true` instead of trusted
// OWN DOUBLE, NOT THE SHARED FAKE (rtnl): the same again - the shared `packages/ci/fakes/rtnl.uc`, held in a variable only so the attach is asserted rather than assumed

import * as restore from 'bm.agent.ctl.restore';
import * as guard from 'bm.agent.ctl.guard';
import * as snap from 'bm.agent.ctl.snapshot';
import * as apiFs from 'bm.api.fs';
import * as apiState from 'bm.api.state';
import * as apiShell from 'bm.api.shell';
import * as apiUbus from 'bm.api.ubus';
import * as apiUci from 'bm.api.uci';
import * as apiProcd from 'bm.api.procd';
import * as apiRtnl from 'bm.api.rtnl';
import * as argv from 'bm.api.shell_argv';
import * as registry from 'registry';
import * as store from 'fs';
import * as faults from 'fs_faults';
import * as ubusFake from 'ubus';
import * as log from 'bm.lib.log';

import { isRefusal, reasonOf } from 'bm.lib.errors';
import { check, says, report } from 'probe';

// `api/bm_tree.uc:181` spells this out in full and `agent/ctl/snapshot.uc:99`
// re-exports it; the literal is here so a probe that seeded the wrong tree
// would fail the assertion below rather than silently test nothing.
const SNAPS = '/etc/bm/snapshots';
const BMWAN = '/usr/sbin/bmwan';
const INITD = '/etc/init.d/';
const INITD_LEN = 12;

// Bodies in the shape `uci export` writes - a `package` line, then `config
// <type> '<name>'` at column 0 with its options indented
// (`packages/ci/probes/api-uci-text.uc:110-115`, which is the in-repo evidence
// for the format; libuci is not vendored). Each SNAP body differs from its LIVE
// twin in one option VALUE only, so `api/uci_text.counted` sees the same
// section count on both sides of the read-back and the happy path really is
// happy (`api/uci_text.uc:407-419`).
const NET_LIVE = "package network\n\nconfig interface 'lan'\n\toption proto 'static'\n\toption ipaddr '192.0.2.1'\n\n";
const NET_SNAP = "package network\n\nconfig interface 'lan'\n\toption proto 'static'\n\toption ipaddr '192.0.2.9'\n\n";
const FW_LIVE = "package firewall\n\nconfig defaults 'd'\n\toption input 'ACCEPT'\n\n";
const FW_SNAP = "package firewall\n\nconfig defaults 'd'\n\toption input 'REJECT'\n\n";
const DHCP_LIVE = "package dhcp\n\nconfig dnsmasq 'main'\n\toption domain 'lan'\n\n";
const DHCP_SNAP = "package dhcp\n\nconfig dnsmasq 'main'\n\toption domain 'home'\n\n";
const WB_LIVE = "package bm_wanbind\n\nconfig instance 'home'\n\toption enabled '1'\n\n";
const WB_SNAP = "package bm_wanbind\n\nconfig instance 'home'\n\toption enabled '0'\n\n";
const PPP_LIVE = "package bm_pppoe\n\nconfig pool 'p1'\n\toption size '10'\n\n";
const PPP_SNAP = "package bm_pppoe\n\nconfig pool 'p1'\n\toption size '20'\n\n";
const AGENT_LIVE = "package bm_agent\n\nconfig agent 'main'\n\toption level 'notice'\n\n";
const AGENT_SNAP = "package bm_agent\n\nconfig agent 'main'\n\toption level 'debug'\n\n";

// A live `dhcp` with a section the snapshot's copy does not have, which is how
// the post-commit refusal below is reached WITHOUT depending on the order the
// exports happen to be asked in: `importPackage` counts 1 going in and 2 coming
// back, and `api/uci_text.uc:625-626` turns that into `section-count` carrying
// `committed: true`.
const DHCP_LIVE_2 = "package dhcp\n\nconfig dnsmasq 'main'\n\toption domain 'lan'\n\nconfig host 'x'\n\toption ip '10.0.0.5'\n\n";

// What the router currently answers `uci export <pkg>` with. A package absent
// from this table makes the runner write NO file, which is what a package this
// router does not have looks like to `api/shell_capture` and comes back from
// `exportPackage` as null (`api/uci_text.uc:433-437`).
let live = {};
// Opt in for the expiry scenario: commit the bytes actually sent to import.
// Other scenarios deliberately arm a mismatched read-back to test refusals.
let applyImportedBodies = false;

// The status every `uci export` capture answers with.
let exportCode = 0;

// The status `/usr/sbin/bmwan flush` answers with.
let bmwanCode = 0;

// Per-service `/etc/init.d/<name> reload` statuses. A value that is not an INT
// is the runner answering something that is not a status, which is the only
// road to `api/procd.service`'s `code: null` that does not need a service name
// outside its own closed table (`api/procd.uc:299-303`). A string rather than
// a null, because `exists(obj, key)` over a key whose value is null is a
// property of the build and this fixture must not rest on one.
let initdCode = {};

// Every argv `api/shell.run` was handed, and every one `capture` was.
let runs = [];
let captures = [];

// Every method the fake bus DISPATCHED, as `<object>.<method>`.
let busCalls = [];

// The loading uci's memory, and the two ways a block bends it.
let commits = [];
let commitFail = {};
let pendingAnswer = {};

/** The router's current text for one package, or null for a package it has
 * not got. */
function liveBody(pkg) {
	return exists(live, pkg) ? live[pkg] : null;
}

/**
 * The one runner both doors of §4.1 reach.
 *
 * `capture` is `api/shell_capture`'s seam: it is handed `/bin/sh -c 'exec
 * <argv> >'<dir>/out' 2>&1'` (`api/shell_capture.uc:188-194`) and a shell's
 * whole contribution is to put the body at the redirect target, which is what
 * this does - so every assertion about what an export answered is an assertion
 * about a file that was really read back through `api/fs`.
 *
 * `run` answers per BINARY, which the shared recorder cannot: a restore runs
 * `/usr/sbin/bmwan flush` and then up to five `/etc/init.d/<name> reload`, and
 * the whole point of the `reloaded[]` rows is that those five can disagree.
 */
function runner() {
	return {
		run: function(a, ms) {
			push(runs, { argv: a, ms: ms });

			if (type(a) != 'array' || !length(a) || type(a[0]) != 'string')
				return 0;

			if (a[0] == BMWAN)
				return bmwanCode;

			if (substr(a[0], 0, INITD_LEN) == INITD) {
				let name = substr(a[0], INITD_LEN);

				return exists(initdCode, name) ? initdCode[name] : 0;
			}

			return 0;
		},

		capture: function(command, ms) {
			push(captures, { argv: command, ms: ms });

			if (type(command) != 'array' || length(command) < 3 || type(command[2]) != 'string')
				return exportCode;

			let target = match(command[2], /> ?'([^']+)'/);
			let want = match(command[2], /export[^A-Za-z0-9_]+([a-z_]+)/);

			if (target && want) {
				let body = liveBody(want[1]);

				if (type(body) == 'string')
					store.seed(target[1], body);
			}

			return exportCode;
		}
	};
}

/**
 * A uci whose cursors each hold their own loaded set - the D47 rule as a
 * fixture rather than as a comment - whose `changes()` answers what a block
 * armed for that package, and whose `commit()` can be made to fail for ONE
 * package. `packages/ci/probes/api-uci-text.uc:139-167`, plus `commitFail`.
 */
function uciModule() {
	return {
		cursor: function(a, b, c, d) {
			let here = {};

			return {
				get_all: function(pkg, sec) { return null; },
				load: function(pkg) { here[pkg] = true; return true; },
				save: function(pkg) { return true; },
				revert: function(pkg) { return true; },
				changes: function(pkg) { return pendingAnswer; },
				commit: function(pkg) {
					push(commits, pkg);

					if (!exists(here, pkg))
						return null;

					if (exists(commitFail, pkg)) return null;
					if (applyImportedBodies) {
						for (let body in store.popenWritten()) {
							let declared = match(body, /^package ([a-z_]+)/);
							if (declared && declared[1] == pkg) live[pkg] = body;
						}
					}
					return true;
				}
			};
		},
		error: function() { return null; }
	};
}

/** One ubus method that records the fact it was reached, for the object it was
 * reached on. The decoys below exist only so that a call this file says never
 * happens WOULD have been recorded if it had. */
function recorder(object, method, answer) {
	return {
		call: function(req) {
			push(busCalls, object + '.' + method);

			return answer;
		},
		args: {}
	};
}

/** `bm.wanbind` with the flush this file expects AND a `guard_arm` it must
 * never reach, plus the two other objects a guard could plausibly be armed
 * through. `addObject` replaces whatever was there, so this also puts
 * `bm.wanbind` back after a block dropped it. */
function publishBus() {
	ubusFake.addObject('bm.wanbind', {
		flush: recorder('bm.wanbind', 'flush', { removed: 3 }),
		guard_arm: recorder('bm.wanbind', 'guard_arm', { armed: true })
	});

	ubusFake.addObject('bm.guard', {
		arm: recorder('bm.guard', 'arm', { armed: true }),
		guard_arm: recorder('bm.guard', 'guard_arm', { armed: true })
	});

	ubusFake.addObject('bm.agent', {
		guard_arm: recorder('bm.agent', 'guard_arm', { armed: true }),
		config_restore: recorder('bm.agent', 'config_restore', { ok: true })
	});
}

/** Every component of a path as a directory, because the store keeps
 * directories apart from files and `snapshot.list()` skips anything `isDir`
 * does not answer for (`agent/ctl/snapshot.uc:293`). */
function mkdirs(path) {
	let walked = '';

	for (let part in split(path, '/')) {
		if (!length(part))
			continue;

		walked = walked + '/' + part;
		store.mkdir(walked, 0o700);
	}
}

/** One snapshot on disk, written the way `snapshot.take()` writes one:
 * `<id>/meta.json` and `<id>/uci/<pkg>.uci`. A package named in `packages` with
 * no entry in `bodies` is a snapshot MISSING its export, which is the case
 * `restore()` skips (`restore.uc:600-604`). */
function seedSnap(id, at, packages, bodies) {
	let path = SNAPS + '/' + id;

	mkdirs(path + '/uci');

	// The rendering is `api/fs.writeJson`'s own - `sprintf('%J\n', value)`
	// (`api/fs_write.uc:432-433`) - so what is planted here is byte for byte
	// what `snapshot.take()` would have written.
	store.seed(path + '/meta.json', sprintf("%J\n", {
		id: id,
		at: at,
		reason: 'probe',
		release: '2.5.0',
		schema: 3,
		packages: packages,
		baseline: (id == 'baseline')
	}));

	for (let name in packages) {
		if (exists(bodies, name))
			store.seed(path + '/uci/' + name + '.uci', bodies[name]);
	}
}

/** The snapshot directory as one comparable string. */
function snapIds() {
	let names = store.lsdir(SNAPS, null);

	return (type(names) == 'array') ? join(',', sort(names)) : 'unreadable';
}

/** How many snapshot directories there are. */
function snapCount() {
	let names = store.lsdir(SNAPS, null);

	return (type(names) == 'array') ? length(names) : -1;
}

/** Whether any snapshot id on disk names a before-restore copy. */
function hasBeforeRestore() {
	let names = store.lsdir(SNAPS, null);

	for (let one in (type(names) == 'array') ? names : []) {
		if (match(one, /before-restore/))
			return true;
	}

	return false;
}

/** The services `/etc/init.d/<name> reload` was actually run for, in the order
 * the runner saw them. */
function initdOrder() {
	let out = [];

	for (let one in runs) {
		if (type(one.argv) == 'array' && length(one.argv) && type(one.argv[0]) == 'string' &&
		    substr(one.argv[0], 0, INITD_LEN) == INITD)
			push(out, substr(one.argv[0], INITD_LEN));
	}

	return join(',', out);
}

/** How many times the fallback binary was run. */
function bmwanRuns() {
	let n = 0;

	for (let one in runs) {
		if (type(one.argv) == 'array' && length(one.argv) && one.argv[0] == BMWAN)
			n++;
	}

	return n;
}

/** The first `/usr/sbin/bmwan` argv the runner saw, or a shape that FAILS an
 * assertion rather than raising - a mutant that stops the fallback running must
 * red one assertion and leave the rest of the file running. */
function bmwanArgv() {
	for (let one in runs) {
		if (type(one.argv) == 'array' && length(one.argv) && one.argv[0] == BMWAN)
			return one.argv;
	}

	return [ 'no-bmwan-run' ];
}

/** The index of the first bmwan run within `runs`, or -1. */
function firstBmwanAt() {
	for (let i = 0; i < length(runs); i++) {
		let a = runs[i].argv;

		if (type(a) == 'array' && length(a) && a[0] == BMWAN)
			return i;
	}

	return -1;
}

/** The index of the first init.d run within `runs`, or -1. */
function firstInitdAt() {
	for (let i = 0; i < length(runs); i++) {
		let a = runs[i].argv;

		if (type(a) == 'array' && length(a) && type(a[0]) == 'string' &&
		    substr(a[0], 0, INITD_LEN) == INITD)
			return i;
	}

	return -1;
}

/** The timeout one recorded run was given, or -1 for a run that never
 * happened. NEVER an index into `runs` at the call site: `runs[-1]` is the LAST
 * entry in ucode, so a mutant that stopped the call would silently assert about
 * a different one, and an empty log would raise on `.ms` and take the rest of
 * this file with it. */
function msAt(i) {
	if (type(i) != 'int' || i < 0 || i >= length(runs))
		return -1;

	return runs[i].ms;
}

/** The packages `uci import` was opened for, in order - read off the store's
 * own `popen` log rather than off anything this file arranged. */
function importsAsked() {
	let out = [];

	for (let one in store.popenAsked()) {
		let found = match(one, /import[^A-Za-z0-9_]+([a-z_]+)/);

		push(out, found ? found[1] : ('unparsed:' + one));
	}

	return join(',', out);
}

/** Every bus method dispatched, as one comparable string. */
function busTrail() {
	return join(',', busCalls);
}

/** How many dispatched bus calls carry `guard` in their name, on ANY object. */
function guardCalls() {
	let n = 0;

	for (let one in busCalls) {
		if (match(one, /guard/))
			n++;
	}

	return n;
}

/** A `reloaded[]` row by service name, or a row that fails every assertion
 * about it rather than raising. */
function rowFor(rows, name) {
	for (let one in (type(rows) == 'array') ? rows : []) {
		if (type(one) == 'object' && one.service == name)
			return one;
	}

	return { service: 'no-such-row', ok: null, code: 'missing', reason: 'missing' };
}

/** An answer's array key as one comparable string, whatever it turned out to
 * be. */
function listOf(answer, key) {
	if (type(answer) != 'object' || type(answer[key]) != 'array')
		return 'not-an-array';

	return join(',', answer[key]);
}

/** The `service` names in a `reloaded[]` list, in the order the list holds
 * them - which is the order `reloadAll` pushed them, and a second reading of
 * RELOAD_ORDER independent of what the runner saw. */
function serviceOrder(rows) {
	let out = [];

	for (let one in (type(rows) == 'array') ? rows : [])
		push(out, (type(one) == 'object' && type(one.service) == 'string') ? one.service : 'no-service-key');

	return join(',', out);
}

/** An answer's `flush` record, or a shape every assertion about it fails.
 * Reaching into a null RAISES in ucode, and a probe that dies at the first
 * missing key reports one finding where it had twenty. */
function flushOf(answer) {
	if (type(answer) != 'object' || type(answer.flush) != 'object')
		return { via: 'no-flush-record', ok: null, status: -1, code: -1, reason: 'no-flush-record' };

	return answer.flush;
}

/** One row out of a diff's `packages[]`, on the same terms. */
function pkgRow(answer, i) {
	if (type(answer) != 'object' || type(answer.packages) != 'array' ||
	    i < 0 || i >= length(answer.packages) || type(answer.packages[i]) != 'object')
		return { package: 'no-such-row', restores: [], discards: [], stored: null, current: null };

	return answer.packages[i];
}

/** Every fake back to a known state - THE LOG INCLUDED. `log.find` answers the
 * FIRST matching line, so a block that did not clear the capture would assert
 * on the previous block's sentence and pass while saying nothing
 * (`packages/ci/probes/api-uci-text.uc:191-194`). */
function armFakes() {
	store.wipe();
	store.setPopen('');
	store.setPopenClose(0);

	live = {};
	applyImportedBodies = false;
	exportCode = 0;
	bmwanCode = 0;
	initdCode = {};
	runs = [];
	captures = [];
	busCalls = [];
	commits = [];
	commitFail = {};
	pendingAnswer = {};

	publishBus();
	apiUbus.resetStats();
	log.capture();
}

/** The six-package router this file restores onto, live and unchanged. */
function seedLiveAll() {
	live = {
		network: NET_LIVE,
		firewall: FW_LIVE,
		dhcp: DHCP_LIVE,
		bm_wanbind: WB_LIVE,
		bm_pppoe: PPP_LIVE,
		bm_agent: AGENT_LIVE
	};
}

/** The snapshot bodies that pair with `seedLiveAll`. */
function snapBodies() {
	return {
		network: NET_SNAP,
		firewall: FW_SNAP,
		dhcp: DHCP_SNAP,
		bm_wanbind: WB_SNAP,
		bm_pppoe: PPP_SNAP,
		bm_agent: AGENT_SNAP
	};
}

log.capture();

// ------------------------------------------------------------------ attach
//
// Six modules, six assertions, and the store one is asserted through a READ as
// well: `api/fs.attach` answering true and the module still pointing at the
// real filesystem is the failure `packages/ci/probes/api-fs.uc:50-62` was
// written for, and every byte this file checks arrives through that door.

// `registry.attach` BUILDS the `{name: fake}` object and calls `attach` with
// it, but DISCARDS what attach answered (`packages/ci/fakes/registry.uc:58-67`)
// - so the deps are kept here and handed in a second time, and it is THAT
// answer the assertion reads. An unasserted attach is the single most common
// way a probe in this tree proves nothing.
let fsDeps = registry.attach(apiFs, [ 'fs' ]);
let ubusDeps = registry.attach(apiUbus, [ 'ubus' ]);
let rtnlDeps = registry.attach(apiRtnl, [ 'rtnl' ]);

check('the fake store is attached to api/fs', apiFs.attach(fsDeps), true);

store.seed('/etc/bm/attach-witness', 'the restore probe reads the fake');
check('and the reads really reach it', apiFs.readText('/etc/bm/attach-witness', null),
	'the restore probe reads the fake');

check('the per-binary runner is attached to api/shell, which forwards it to capture',
	apiShell.attach(runner()), true);
check('a loading uci is attached to api/uci', apiUci.attach({ uci: uciModule() }), true);
check('the fake bus is attached to api/ubus', apiUbus.attach(ubusDeps), true);
check('the fake rtnl is attached, which is what a snapshot renders rules.txt from',
	apiRtnl.attach(rtnlDeps), true);

// api/procd's ONLY injection point is a bus (`api/procd.uc:228-233`), and
// `service(name, verb)` - the call a restore makes - does not use it: it builds
// an argv with `shell_argv.initd` and runs it through `api/shell`
// (`api/procd.uc:280-307`). So the null bus below is the honest attach, and the
// reload evidence in this file comes from the runner's log.
check('api/procd takes an explicit null bus, because service() reaches the router through api/shell',
	apiProcd.attach({ bus: null }), true);

check('the restore controller and the snapshot controller agree on the directory',
	snap.DIR, SNAPS);

// ------------------------------------------------- nothing here arms a guard
//
// The single most important block in the file. Three objects are published
// carrying a `guard_arm` between them, and one carrying `arm`; every dispatch
// on any of them is recorded. A restore that armed anything would appear in
// `busTrail()`, and a restore that armed through an object NOBODY published
// would still appear in `api/ubus.stats().calls`, which counts the attempt
// before the object is resolved (`api/ubus.uc:710`).

armFakes();
seedLiveAll();
seedSnap('baseline', 100, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000001-probe', 1700000001,
	[ 'network', 'firewall', 'dhcp', 'bm_wanbind', 'bm_pppoe' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');

let armed = restore.restore('1700000001-probe', null);

check('a restore with the daemon on the bus puts every package back', isRefusal(armed), false);
check('AND NOT ONE BUS METHOD OTHER THAN THE FLUSH WAS DISPATCHED IN THE WHOLE RESTORE',
	busTrail(), 'bm.wanbind.flush');
check('no method with guard in its name was reached on any published object', guardCalls(), 0);
check('and api/ubus counted exactly one call, so nothing was tried on an object nobody published',
	apiUbus.stats().calls, 1);
check('no init script called bm-guard was run either',
	match(initdOrder(), /bm-guard/) ? true : false, false);
check('and no snapshot was armed as a guard - the before-restore copy is not in the guard grouping',
	match(snapIds(), /[0-9]-guard/) ? true : false, false);

// The same claim on the road that reaches the FALLBACK BINARY, because that is
// the road `guard_cancel` takes on a router whose daemon has already gone and
// the one a reader is least sure about.
armFakes();
seedLiveAll();
seedSnap('baseline', 100, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000002-probe', 1700000002, [ 'network', 'firewall' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');
ubusFake.dropObject('bm.wanbind');

let armedFallback = restore.restore('1700000002-probe', null);

check('a restore that falls back to the binary still puts the packages back',
	isRefusal(armedFallback), false);
check('AND STILL DISPATCHES NO BUS METHOD AT ALL - the flush found nobody home',
	busTrail(), '');
check('the flush attempt was the only thing api/ubus was asked for',
	apiUbus.stats().calls, 1);
check('and the fallback road armed nothing either', guardCalls(), 0);

// ------------------------------------------ the bus first, the binary second

armFakes();
seedLiveAll();
seedSnap('baseline', 100, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000010-bus', 1700000010, [ 'network' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');

let viaBus = restore.restore('1700000010-bus', null);

check('with bm.wanbind on the bus the flush goes over the bus', flushOf(viaBus).via, 'ubus');
check('the bus flush is recorded as having worked', flushOf(viaBus).ok, true);
check('and the flush carries no exit code, because no binary was run', flushOf(viaBus).code, null);
check('THE BINARY IS NOT RUN WHEN THE DAEMON ANSWERS', bmwanRuns(), 0);
check('the bus method that was called is the flush and only the flush', busTrail(), 'bm.wanbind.flush');

armFakes();
seedLiveAll();
seedSnap('baseline', 100, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000011-bin', 1700000011, [ 'network' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');
ubusFake.dropObject('bm.wanbind');

let viaBin = restore.restore('1700000011-bin', null);

check('with the object gone from the bus the flush falls back to the binary', flushOf(viaBin).via, 'bmwan');
check('the fallback ran exactly once', bmwanRuns(), 1);
check('and it carries the status the bus gave, which is 4 - nobody answering to that name',
	flushOf(viaBin).status, 4);
check('the fallback binary exited 0, so the flush is recorded as done', flushOf(viaBin).code, 0);

// THE ARGV CAME FROM A BUILDER AND NOT FROM A STRING SOMEBODY BUILT, asserted
// on the register rather than on the spelling: `api/shell_argv.builderName`
// answers the builder's own name for an argv it made, `''` for one edited
// since, and null for one no builder made (`api/shell_argv.uc:60-63`, `:152-159`). A
// concatenated string would answer null here and `api/shell.run` would have
// refused it `no-builder` before it ever reached the runner.
check('the fallback argv was made by shell_argv.bmwan and is vouched for by name',
	argv.builderName(bmwanArgv()), 'bmwan');
check('and it is the two words that builder makes, nothing appended',
	sprintf('%J', bmwanArgv()), sprintf('%J', [ BMWAN, 'flush' ]));
check('the flush was given its own 30 s ceiling rather than the shell default',
	msAt(firstBmwanAt()), 30000);

// Neither door. The configuration must still go back: a flush that cannot
// happen is not a reason to leave a router on the configuration that broke it
// (`restore.uc:347-350`).
armFakes();
seedLiveAll();
seedSnap('baseline', 100, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000012-none', 1700000012, [ 'network', 'firewall' ], snapBodies());
ubusFake.dropObject('bm.wanbind');

let viaNone = restore.restore('1700000012-none', null);

check('with neither the daemon nor the binary the restore still completes', isRefusal(viaNone), false);
check('and it still put both packages back', listOf(viaNone, 'restored'), 'network,firewall');
check('the flush records that there was no binary to run', flushOf(viaNone).reason, 'no-bmwan');
check('with no door taken at all', flushOf(viaNone).via, null);
check('and no exit status invented for a binary that was never there', flushOf(viaNone).code, null);
check('the services were still reloaded, because the configuration did go back',
	initdOrder(), 'network,firewall');

// THE FLUSH RUNS BEFORE THE RELOADS, which is the order the daemon rebuilding
// from what was just restored depends on (`restore.uc:318-319`). Asserted from
// the runner's log rather than from reading `restore.uc:703-704`.
armFakes();
seedLiveAll();
seedSnap('baseline', 100, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000013-order', 1700000013, [ 'network' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');
ubusFake.dropObject('bm.wanbind');

restore.restore('1700000013-order', null);

check('the kernel rules come off BEFORE any daemon is reloaded',
	(firstBmwanAt() >= 0 && firstInitdAt() > firstBmwanAt()) ? true : false, true);

// ------------------------------------------------------- read before write
//
// THE ASSERTION THAT WAS WRITTEN FROM A REAL FAILURE (`restore.uc:26-37`). The
// store is filled to the ordinary retention grouping's brim - KEEP is 10
// (`agent/model/snapshot_meta.uc:79`) - with the snapshot being restored as
// the OLDEST of them. The before-restore copy makes eleven, `prunePlan` strikes
// oldest-first (`agent/model/snapshot_meta.uc:346`) and the pruner deletes
// the very directory the restore is reading from. Every package must still go
// back, because the texts were read into memory before `take()` was called.

armFakes();
seedLiveAll();
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1000000001-oldest', 1, [ 'network', 'firewall', 'dhcp' ], snapBodies());
seedSnap('1000000101-fill1', 101, [ 'network' ], {});
seedSnap('1000000102-fill2', 102, [ 'network' ], {});
seedSnap('1000000103-fill3', 103, [ 'network' ], {});
seedSnap('1000000104-fill4', 104, [ 'network' ], {});
seedSnap('1000000105-fill5', 105, [ 'network' ], {});
seedSnap('1000000106-fill6', 106, [ 'network' ], {});
seedSnap('1000000107-fill7', 107, [ 'network' ], {});
seedSnap('1000000108-fill8', 108, [ 'network' ], {});
seedSnap('1000000109-fill9', 109, [ 'network' ], {});
store.seed(BMWAN, '#!/bin/sh\n');

check('the store holds a baseline and ten ordinary snapshots before the restore', snapCount(), 11);
check('and the one about to be restored is readable', type(snap.exported('1000000001-oldest', 'network')), 'string');

let pruned = restore.restore('1000000001-oldest', null);

check('THE PRUNER DELETED THE SNAPSHOT BEING RESTORED, which is the failure this ordering exists for',
	store.readfile(SNAPS + '/1000000001-oldest/uci/network.uci', null), null);
check('its meta.json went with it', store.readfile(SNAPS + '/1000000001-oldest/meta.json', null), null);
check('AND EVERY PACKAGE WENT BACK ANYWAY, because the text was read before anything was written',
	listOf(pruned, 'restored'), 'network,firewall,dhcp');
check('the restore reports success rather than nothing-readable', isRefusal(pruned), false);
check('nothing was recorded as missing', listOf(pruned, 'missing'), '');
check('all three imports really happened', importsAsked(), 'network,firewall,dhcp');
check('and the before-restore copy is on disk in place of the one it displaced', hasBeforeRestore(), true);

// ------------------------------------------- a failure part way keeps what landed
//
// The third of four is refused BEFORE the commit - `pending-changes`, which
// `api/uci_text.uc:589-591` raises when somebody else has left uncommitted
// edits for that package in the shared /tmp/.uci. Nothing of it reached
// /etc/config, so it is in neither `restored[]` nor `unverified[]`.

armFakes();
seedLiveAll();
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000020-part', 1700000020,
	[ 'network', 'firewall', 'dhcp', 'bm_wanbind' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');
pendingAnswer = { dhcp: [ 'dhcp.main.domain=elsewhere' ] };

let part = restore.restore('1700000020-part', null);

check('a package somebody else has pending is refused and the restore says so', isRefusal(part), true);
check('the refusal carries the slug a view switches on, not a sentence', reasonOf(part), 'pending-changes');
check('and it names the package that stopped it', part.package, 'dhcp');
check('THE TWO THAT ALREADY WENT BACK ARE STILL NAMED AS RESTORED',
	listOf(part, 'restored'), 'network,firewall');
check('a pre-commit refusal puts the package in restored[] nowhere', match(listOf(part, 'restored'), /dhcp/) ? true : false, false);
check('and in unverified[] nowhere either - nothing of it was committed',
	listOf(part, 'unverified'), '');
check('the fourth package was never even imported, because the first refusal ends the loop',
	importsAsked(), 'network,firewall');
check('THE SERVICES FOR WHAT DID LAND WERE STILL RELOADED, which is the port\'s deliberate change',
	initdOrder(), 'network,firewall');
check('dnsmasq was NOT reloaded, because dhcp never reached /etc/config',
	match(initdOrder(), /dnsmasq/) ? true : false, false);
check('and the flush ran, because something was committed', flushOf(part).via, 'ubus');
says('the refusal is spelled out in logread beside the slug',
	log.find(/restoring dhcp was refused/), /nothing of it was committed/);

// ---------------------------------------------------------- committed: true
//
// `section-count` is raised AFTER the commit lands (`api/uci_text.uc:625-626`),
// so /etc/config/dhcp HAS been rewritten and only the check of it failed. Such
// a package is `restored` AND `unverified`, and its daemon is reloaded -
// reporting it un-restored would tell a caller the router was untouched when it
// is not (`restore.uc:49-59`).

armFakes();
seedLiveAll();
live.dhcp = DHCP_LIVE_2;
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000021-committed', 1700000021, [ 'network', 'dhcp' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');

let post = restore.restore('1700000021-committed', null);

check('a refusal raised past the commit is still a refusal', isRefusal(post), true);
check('and it is the section count that disagreed', reasonOf(post), 'section-count');
check('A PACKAGE COMMITTED BUT UNVERIFIED IS IN restored[]', listOf(post, 'restored'), 'network,dhcp');
check('AND IN unverified[], which is where the honesty lives', listOf(post, 'unverified'), 'dhcp');
check('its daemon was reloaded, because the file on disk is the new one',
	initdOrder(), 'network,dnsmasq');
says('logread says the file was rewritten and only the check failed',
	log.find(/restoring dhcp was refused/), /AFTER the commit landed/);

// ------------------------------------------------ diff() over unread exports
//
// Two packages neither of which can be read anywhere. The multiset subtraction
// is empty both ways, so `changes` is 0 - and 0 changes is what "this snapshot
// would do nothing" looks like on the screen somebody reads before pressing
// Restore. `unread` is the port's answer to that, and it is the only thing
// separating the two.

armFakes();
live = {};
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000030-blind', 1700000030, [ 'network', 'firewall' ], {});

let blind = restore.diff('1700000030-blind');

check('a diff over two unreadable packages is not a refusal', isRefusal(blind), false);
check('it counts no changes, which on its own reads as "this would do nothing"', blind.changes, 0);
check('AND unread NAMES BOTH PACKAGES, which is what stops the unknown reading as a pass',
	listOf(blind, 'unread'), 'network,firewall');
check('no package row is offered, because neither could be compared', length(blind.packages), 0);

// The per-package booleans, which are the refute rule at the level a view reads
// it: `stored` is the snapshot's own copy, `current` is the router's, and they
// are two facts because the two nulls do not mean the same thing
// (`restore.uc:216-223`).
let onePkg = restore.diffPackage('1700000030-blind', 'network');

check('an unreadable snapshot copy answers stored:false, never an empty diff alone', onePkg.stored, false);
check('and an unreadable live export answers current:false', onePkg.current, false);
check('with no lines claimed in either direction', length(onePkg.restores) + length(onePkg.discards), 0);

// The half that IS readable, so the two booleans are proven to move
// independently rather than being one fact spelled twice.
armFakes();
seedLiveAll();
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000031-half', 1700000031, [ 'network' ], snapBodies());

let halfPkg = restore.diffPackage('1700000031-half', 'network');

check('a readable pair answers stored:true', halfPkg.stored, true);
check('and current:true', halfPkg.current, true);
check('the one option that moved is one line restored', length(halfPkg.restores), 1);
check('and one line discarded', length(halfPkg.discards), 1);
check('the line put back is the snapshot\'s value',
	halfPkg.restores[0], "option ipaddr '192.0.2.9'");
check('and the line given up is the router\'s', halfPkg.discards[0], "option ipaddr '192.0.2.1'");

// DEFECT, pinned here rather than only in a report: a package whose stored copy
// cannot be read but whose LIVE export can is counted as discarding its entire
// configuration - and `restore()` will not touch it. `unread` names it, but
// `changes` is the number a person reads.
armFakes();
seedLiveAll();
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000032-skew', 1700000032, [ 'network' ], {});

let skew = restore.diff('1700000032-skew');
let skewRestore = restore.restore('1700000032-skew', { dryRun: false });

check('a package the restore will skip counts NOTHING towards the preview number',
	skew.changes, 0);
check('and gets no row claiming lines will be discarded', pkgRow(skew, 0).package, 'no-such-row');
check('but it IS named, because a snapshot with nothing readable for a package is worth showing',
	listOf(skew, 'unread'), 'network');
check('while the restore that follows changes nothing at all about it',
	reasonOf(skewRestore), 'nothing-readable');
check('and names it as missing rather than discarded', listOf(skewRestore, 'missing'), 'network');

// ------------------------------------------------------------ reload order

armFakes();
seedLiveAll();
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000040-all', 1700000040,
	[ 'bm_pppoe', 'dhcp', 'bm_agent', 'firewall', 'bm_wanbind', 'network' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');

let allPkgs = restore.restore('1700000040-all', null);

check('all six packages went back', listOf(allPkgs, 'restored'),
	'bm_pppoe,dhcp,bm_agent,firewall,bm_wanbind,network');
check('THE RELOADS RAN IN RELOAD_ORDER AND NOT IN THE ORDER THE PACKAGES WERE IMPORTED',
	initdOrder(), 'network,firewall,dnsmasq,bm-wanbind,bm-pppoe');
check('and the answer lists them in the same order', serviceOrder(allPkgs.reloaded),
	'network,firewall,dnsmasq,bm-wanbind,bm-pppoe');
check('bm_agent has no row and reloads nothing - the process being reloaded would be this one',
	length(allPkgs.reloaded), 5);
check('every reload was asked with the 30 s verb ceiling api/procd sets',
	msAt(firstInitdAt()), 30000);

// A package this restore did not put back reloads nothing.
armFakes();
seedLiveAll();
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000041-one', 1700000041, [ 'network' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');

let onlyNet = restore.restore('1700000041-one', null);

check('restoring one package reloads one daemon', initdOrder(), 'network');
check('and the answer carries exactly that one row', length(onlyNet.reloaded), 1);
check('fw4 was not reloaded for a firewall package nobody restored',
	match(initdOrder(), /firewall/) ? true : false, false);

// A snapshot holding only bm_agent restores and reloads nothing at all, which
// is `SERVICE_FOR`'s deliberate omission (`restore.uc:114-118`).
armFakes();
seedLiveAll();
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000042-agent', 1700000042, [ 'bm_agent' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');

let agentOnly = restore.restore('1700000042-agent', null);

check('bm_agent goes back like any other package', listOf(agentOnly, 'restored'), 'bm_agent');
check('AND NOT ONE INIT SCRIPT IS RUN FOR IT', initdOrder(), '');
check('the reloaded list is empty rather than absent', length(agentOnly.reloaded), 0);

// A PACKAGE THAT DID NOT CHANGE RELOADS NOTHING, which is Section 5.2's rule and
// what this probe found broken: `restore()` built its reload set out of
// `restored[]` and never out of `planned`, which it had computed twenty lines
// earlier and which said nothing changed - so a snapshot whose `network.uci`
// matched the router's export byte for byte still bounced netifd, possibly on
// the interface the restore was arriving over. `changedIn()` asks `planned`
// now. The package IS still imported and committed: writing a file that is
// already identical costs nothing, and skipping the write would mean trusting
// the preview about what is on disk.
armFakes();
seedLiveAll();
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000043-same', 1700000043, [ 'network' ], { network: NET_LIVE });
store.seed(BMWAN, '#!/bin/sh\n');

let sameText = restore.restore('1700000043-same', { dryRun: true });
let sameRun = restore.restore('1700000043-same', null);

check('the preview says this snapshot changes nothing', sameText.changes, 0);
check('and NOTHING IS RELOADED, on a router where not one line moved',
	initdOrder(), '');
check('so the answer carries no reload row to explain', length(sameRun.reloaded), 0);
check('while the package itself did go back', listOf(sameRun, 'restored'), 'network');
check('and the answer is still ok', sameRun.ok, true);

// --------------------------------------------- code: null is not exit code 0

armFakes();
seedLiveAll();
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000050-codes', 1700000050, [ 'network', 'firewall' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');

// `network` exits 3; `firewall` answers something that is not a status at all,
// which is `api/shell.run`'s null and `api/procd.service`'s `code: null` -
// "this call never produced an exit status", which is a different finding from
// "the router said no".
initdCode = { network: 3, firewall: 'not-a-status' };

let codes = restore.restore('1700000050-codes', null);

check('a reload that exited non-zero is recorded as failed', rowFor(codes.reloaded, 'network').ok, false);
check('WITH THE ROUTER\'S OWN EXIT STATUS, not a flag', rowFor(codes.reloaded, 'network').code, 3);
check('and a sentence naming the script', match(rowFor(codes.reloaded, 'network').reason, /init.d.network reload exited 3/) ? true : false, true);
check('a reload that never produced a status is also recorded as failed',
	rowFor(codes.reloaded, 'firewall').ok, false);
check('BUT ITS code IS null AND NEVER 0 - a call that did not run is not a call that succeeded',
	rowFor(codes.reloaded, 'firewall').code, null);
check('and its sentence says it could not be run rather than what it exited',
	match(rowFor(codes.reloaded, 'firewall').reason, /could not be run/) ? true : false, true);
check('a failed reload does not make the restore itself a refusal - the bytes are on disk',
	isRefusal(codes), false);
says('the non-zero reload reaches logread with its status',
	log.find(/init.d.network reload failed after the restore/), /exited 3/);
says('and the one that never ran says that instead, rather than borrowing a status',
	log.find(/init.d.firewall reload failed after the restore/), /could not be run/);

// ---------------------------------------------------------- snapshotFirst

armFakes();
seedLiveAll();
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000060-first', 1700000060, [ 'network' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');

let beforeCount = snapCount();

restore.restore('1700000060-first', null);

check('snapshotFirst defaults to true, so the store gains a copy of what was undone',
	snapCount(), beforeCount + 1);
check('and that copy is named for the restore it preceded', hasBeforeRestore(), true);

armFakes();
seedLiveAll();
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000061-nofirst', 1700000061, [ 'network' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');

let noFirstBefore = snapIds();
let noFirst = restore.restore('1700000061-nofirst', { snapshotFirst: false });

check('snapshotFirst:false takes none', snapIds(), noFirstBefore);
check('and no before-restore copy appears', hasBeforeRestore(), false);
check('while the restore itself still happens', listOf(noFirst, 'restored'), 'network');

// A before-restore snapshot that FAILS is logged and does not stop the restore
// (`restore.uc:617-625`). The failure is arranged at the store rather than at
// the export, so `importPackage`'s own read-back is untouched: `fs_faults`'
// short write makes every `writeAtomic` answer `write-failed`, which is the
// road `snapshot.take()` takes at `agent/ctl/snapshot.uc:490-494`.
armFakes();
seedLiveAll();
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000062-badfirst', 1700000062, [ 'network', 'firewall' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');
faults.arm('short', 1);

let badFirst = restore.restore('1700000062-badfirst', null);

check('a before-restore snapshot that will not write does NOT stop the restore',
	isRefusal(badFirst), false);
check('and every package still went back', listOf(badFirst, 'restored'), 'network,firewall');
check('the daemons were still reloaded', initdOrder(), 'network,firewall');
says('the failed snapshot is named in logread rather than swallowed',
	log.find(/could not snapshot before restoring/), /write-failed/);

faults.arm('short', null);

// ------------------------------------------------------ a dry run writes nothing

armFakes();
seedLiveAll();
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000070-dry', 1700000070,
	[ 'network', 'firewall', 'dhcp', 'bm_wanbind' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');

let dryIdsBefore = snapIds();
let dryNetBefore = store.readfile(SNAPS + '/1700000070-dry/uci/network.uci', null);

store.resetCounters();
apiUbus.resetStats();

let dry = restore.restore('1700000070-dry', { dryRun: true });

check('a dry run says it was one', dry.dryRun, true);
check('and reports what would change', dry.changes, 8);
check('NOT ONE BYTE WAS WRITTEN THROUGH api/fs', store.writes(), 0);
check('no uci import was opened', importsAsked(), '');
check('nothing was committed', length(commits), 0);
check('no init script was run', initdOrder(), '');
check('the flush was not attempted over the bus', apiUbus.stats().calls, 0);
check('nor through the binary', bmwanRuns(), 0);
check('no before-restore snapshot was taken', snapIds(), dryIdsBefore);
check('and the snapshot it previewed is byte-identical afterwards',
	store.readfile(SNAPS + '/1700000070-dry/uci/network.uci', null), dryNetBefore);
check('a dry run carries no reloaded list at all, because nothing was reloaded', dry.reloaded, null);
check('and no flush record, for the same reason', dry.flush, null);

// `dryRun` is read strictly: anything that is not the boolean true is a real
// restore, which is the safe direction only because the caller is `agent.uc`'s
// own `dry_run` argument.
armFakes();
seedLiveAll();
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000071-truthy', 1700000071, [ 'network' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');

let truthy = restore.restore('1700000071-truthy', { dryRun: 1 });

check('a dryRun of 1 is not a dry run - the option is read as the boolean it is',
	truthy.dryRun, null);
check('and that restore really imported', importsAsked(), 'network');

// -------------------------------- a package name meta.json should never hold

armFakes();
seedLiveAll();
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000080-handedited', 1700000080,
	[ 'network', 'wireless', 'firewall' ], snapBodies());

// The hand-edited file the name would have named, planted so that a controller
// that skipped the allowlist would find something to import.
store.seed(SNAPS + '/1700000080-handedited/uci/wireless.uci',
	"package wireless\n\nconfig wifi-iface 'default'\n\toption key 'hunter2'\n\n");
store.seed(BMWAN, '#!/bin/sh\n');

let handEdited = restore.restore('1700000080-handedited', null);

check('a name outside the six is refused and named as missing',
	listOf(handEdited, 'missing'), 'wireless');
check('THE NAME NEVER REACHED A COMMAND', match(importsAsked(), /wireless/) ? true : false, false);
check('and it never reached an export either',
	match(sprintf('%J', captures), /wireless/) ? true : false, false);
check('the other two packages still restored', listOf(handEdited, 'restored'), 'network,firewall');
check('the restore is not a refusal, because two of three went back', isRefusal(handEdited), false);
check('and their daemons were reloaded', initdOrder(), 'network,firewall');
says('logread names the package this agent does not manage',
	log.find(/names a UCI package this agent does not manage/), /wireless/);
check('the planted password was left exactly where it was, unread and unrestored',
	store.readfile(SNAPS + '/1700000080-handedited/uci/wireless.uci', null),
	"package wireless\n\nconfig wifi-iface 'default'\n\toption key 'hunter2'\n\n");

// -------------------------------------------------- refusals, as refusals

armFakes();
seedLiveAll();
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });

let noDiff = restore.diff('1700000090-nope');

check('a diff of a snapshot that is not there is a refusal', isRefusal(noDiff), true);
check('with the slug a caller branches on', reasonOf(noDiff), 'no-snapshot');

let noRestore = restore.restore('1700000090-nope', null);

check('and so is the restore of one', isRefusal(noRestore), true);
check('with the same slug', reasonOf(noRestore), 'no-snapshot');
check('and an empty restored list rather than an absent one', listOf(noRestore, 'restored'), '');

// A traversal id never reaches the disk: `pathOf` refuses it in the snapshot
// controller (`agent/model/snapshot_meta.uc:133-139`) and `meta()` answers
// null, so this file's own first guard fires.
let traversal = restore.restore('../state', null);

check('an id that walks out of the snapshot tree is refused as no-snapshot',
	reasonOf(traversal), 'no-snapshot');
check('and nothing was imported for it', importsAsked(), '');

// A snapshot whose every export is missing answers nothing-readable, and it is
// a refusal rather than an empty success.
armFakes();
seedLiveAll();
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000091-empty', 1700000091, [ 'network', 'firewall' ], {});
store.seed(BMWAN, '#!/bin/sh\n');

let nothingReadable = restore.restore('1700000091-empty', null);

check('a snapshot with no readable export at all is a refusal', isRefusal(nothingReadable), true);
check('named nothing-readable', reasonOf(nothingReadable), 'nothing-readable');
check('both packages are listed as missing', listOf(nothingReadable, 'missing'), 'network,firewall');
check('NO BEFORE-RESTORE SNAPSHOT WAS TAKEN, because the read phase refused first',
	hasBeforeRestore(), false);
check('nothing was flushed for a restore that put nothing back', bmwanRuns(), 0);
check('and no daemon was reloaded when nothing could be read back', initdOrder(), '');

// An export file that exists and holds nothing but whitespace is the same
// finding as one that is not there: `importPackage` would refuse it
// `empty-body` and take the whole restore down with it (`restore.uc:594-604`).
armFakes();
seedLiveAll();
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000092-blank', 1700000092, [ 'network', 'firewall' ], snapBodies());
store.seed(SNAPS + '/1700000092-blank/uci/firewall.uci', "\n\t\n  \n");
store.seed(BMWAN, '#!/bin/sh\n');

let blank = restore.restore('1700000092-blank', null);

check('an export file holding only whitespace is treated as missing, not imported as empty',
	listOf(blank, 'missing'), 'firewall');
check('so uci import was never asked to empty that package', importsAsked(), 'network');
check('and the package that could be read still went back', listOf(blank, 'restored'), 'network');
check('fw4 was not reloaded for a package that was skipped',
	match(initdOrder(), /firewall/) ? true : false, false);

// --------------------------------- the commit that did not land leaves nothing
//
// `commit-failed` is the one refusal from the commit onwards that leaves the
// router unchanged - `api/uci_commit.uc:205-215` reverts the delta records - so
// it carries no `committed` and the package is in neither list.

armFakes();
seedLiveAll();
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000093-nocommit', 1700000093, [ 'network', 'firewall' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');
commitFail = { network: true };

let noCommit = restore.restore('1700000093-nocommit', null);

check('a commit that did not land is a refusal', isRefusal(noCommit), true);
check('named commit-failed', reasonOf(noCommit), 'commit-failed');
check('the package is in neither restored[]', listOf(noCommit, 'restored'), '');
check('nor unverified[]', listOf(noCommit, 'unverified'), '');
check('NOTHING WAS FLUSHED, because nothing was committed to apply', bmwanRuns(), 0);
check('and no daemon was reloaded when the commit did not land', initdOrder(), '');
check('the loop stopped there rather than trying the next package', importsAsked(), 'network');

// DEFECT, pinned: `restore()` builds `detail` from `answer.detail`
// (`restore.uc:667`), and `restoreOne` answers `{done, verified, reason}` and
// nothing else (`restore.uc:495`, `:506`) - so that branch can never be taken
// and the sentence the comment above it promises to pick up never arrives.
// `api/uci_text`'s own refusals carry no `detail` string either: `denied()`
// puts the sentence in `err()` and passes only `extra` through
// (`api/uci_text.uc:232-236`).
check('DEFECT: the detail a caller receives is this file\'s own synthesis, never api/uci_text\'s sentence',
	noCommit.detail, 'uci import network was refused: commit-failed');
says('while the sentence that WAS built for it stays in logread only',
	log.find(/uci_text.importPackage refused/), /commit of it did not land/);

// -------------------------------------------------- the answer of a clean run

armFakes();
seedLiveAll();
seedSnap('baseline', 50, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000100-clean', 1700000100, [ 'network', 'dhcp' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');

let clean = restore.restore('1700000100-clean', null);

check('a clean restore answers ok', clean.ok, true);
check('naming the snapshot it put back', clean.id, '1700000100-clean');
check('with both packages restored', listOf(clean, 'restored'), 'network,dhcp');
check('nothing unverified', listOf(clean, 'unverified'), '');
check('nothing missing', listOf(clean, 'missing'), '');
check('and the change count the preview computed, carried into the answer', clean.changes, 4);
says('the one notice line names what went back',
	log.find(/restored snapshot 1700000100-clean/), /network, dhcp/);

// =============================================================== the other half: `restoreGuarded`
//
// THE ASSERTION THIS FILE EXISTS FOR IS ABOUT `restore.uc`, AND IT STILL
// HOLDS. What changed at the 3.0.0 cut-over is that `config_restore` finally
// arms the net §5.2 has promised since that list was written - and it arms it
// in `bm/agent/ctl/guard.uc restoreGuarded`, one layer OUT, precisely so the
// sentence at the top of this file stays true. `restore()` is reached from
// `guard_cancel`, where an arm would re-arm the very countdown being
// cancelled; an arm AROUND it, on the road only `config_restore` takes,
// cannot. The two halves are measured together here, on the same fakes: the
// guard appears, and the restore underneath does what the unguarded road did.
//
// Written at T85. `restoreGuarded` shipped at T84 with nothing driving it -
// the name occurred in its own definition, the dispatch table, the generated
// method list and prose, and in no probe or test anywhere in the tree.

armFakes();
seedLiveAll();
seedSnap('baseline', 100, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000200-guarded', 1700000200, [ 'network', 'dhcp' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');

let guarded = guard.restoreGuarded('1700000200-guarded', {});

// `(type(...) == 'object') ? ... : {}`, not a bare read. Take the arming away
// and the reply has no `guard` key at all; reaching `.armed` off THAT stops
// the probe where it stands, so the case reds - but somewhere else, and the
// runner calls that what it is: a failure for the wrong reason proves nothing.
// The same rule `ctl_update.uc` writes down for indexing an empty array.
let guardedGuard = (type(guarded.guard) == 'object') ? guarded.guard : {};

check('config_restore ARMS A GUARD OF ITS OWN, with no guard key sent at all',
	guardedGuard.armed, true);
check('naming the snapshot the countdown would put back',
	length(guardedGuard.snapshot) > 0, true);
check('and a deadline to put it back by', guardedGuard.deadline > 0, true);
check('the guard is live afterwards, read from status() rather than from the reply it just answered',
	guard.status().armed, true);
check('for a reason naming the restore it covers',
	guard.status().reason, 'restore-1700000200-guarded');
check('AND A GUARD-CLASS SNAPSHOT NOW EXISTS - the exact inverse of this file\'s unguarded assertion above',
	match(snapIds(), /[0-9]-guard/) ? true : false, true);

// A guard that changed what was restored would be a different defect wearing
// the same reply, so the work underneath is measured too, against the same
// recorders the unguarded road is measured against.
check('the restore underneath still put both packages back',
	listOf(guarded, 'restored'), 'network,dhcp');
check('and still dispatched nothing on the bus but the flush', busTrail(), 'bm.wanbind.flush');

// A DRY RUN ARMS NOTHING, by an explicit branch rather than by luck. It writes
// no package, so a countdown over it would take a snapshot of a router nothing
// was about to change - and would then stand in the way of the real restore
// that follows it, because `arm` refuses a second guard while one is live.
armFakes();
seedLiveAll();
seedSnap('baseline', 100, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000201-dry', 1700000201, [ 'network', 'dhcp' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');

let dryGuarded = guard.restoreGuarded('1700000201-dry', { dryRun: true });

check('a dry run arms nothing', guard.status().armed, false);
check('and leaves no guard-class snapshot behind',
	match(snapIds(), /[0-9]-guard/) ? true : false, false);
// It returns `restore()`'s own answer untouched, so there is no `guard` key at
// all - not a `guard` saying `armed:false`. A caller reading the key to decide
// whether it is covered must not find one on a road that covers nothing.
check('and answers without a guard key at all', exists(dryGuarded, 'guard'), false);
check('while still answering the preview itself', isRefusal(dryGuarded), false);

// AN EXPLICIT `off` STILL RUNS IT BARE. `auto` is the default from 3.0.0, and
// `off` is the only word that turns it off - the fold reversed at the
// cut-over, so this is the road a router whose operator asked for no net takes.
armFakes();
seedLiveAll();
seedSnap('baseline', 100, [ 'network' ], { network: NET_SNAP });
seedSnap('1700000202-off', 1700000202, [ 'network', 'dhcp' ], snapBodies());
store.seed(BMWAN, '#!/bin/sh\n');

let offGuarded = guard.restoreGuarded('1700000202-off', { guard: 'off' });

// Defensive for the same reason as the armed road above: a plant that takes
// `runGuarded` away leaves no `guard` key on THIS reply either.
let offGuard = (type(offGuarded.guard) == 'object') ? offGuarded.guard : {};

check('an explicit off runs the restore bare', offGuard.armed, false);
check('arming nothing', guard.status().armed, false);
check('and leaving no guard-class snapshot', match(snapIds(), /[0-9]-guard/) ? true : false, false);
check('while the restore itself still ran', listOf(offGuarded, 'restored'), 'network,dhcp');

// A restore that loses its operator must undo the restore itself. Observe the
// imported configuration, not just the returned list of package names.
armFakes();
seedLiveAll();
seedSnap('1700000300-expiry', 1700000300, [ 'network', 'dhcp' ], snapBodies());
applyImportedBodies = true;
let changed = guard.restoreGuarded('1700000300-expiry', {});
check('guarded restore changed the network configuration before expiry', live.network, NET_SNAP);
check('guarded restore changed DHCP before expiry', live.dhcp, DHCP_SNAP);
let expiryRecord = guard.active();
check('the guarded restore has a timer to expire', type(expiryRecord), 'object');
if (type(expiryRecord) == 'object') {
	expiryRecord.deadline = time() - 1;
	apiState.write('guard', expiryRecord);
}
let expiry = guard.expire();
check('expiry of config_restore completed successfully', expiry.code, 0);
check('expiry really put the previous network configuration back', live.network, NET_LIVE);
check('expiry really put the previous DHCP configuration back', live.dhcp, DHCP_LIVE);
check('expiry did not arm another guard', guard.status().armed, false);
check('a second expiry does no further work', guard.expire().code, 0);

report();
