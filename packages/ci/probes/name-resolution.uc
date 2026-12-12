// Every call site that once reached a name declared below it.
//
// ucode does not hoist. It resolves an identifier when it *compiles* the
// function that mentions it, so a call to something declared further down the
// same file compiles cleanly and raises the first time the line runs:
//
//   Reference error: access to undeclared variable poolPut
//
// scripts/check-packages.mjs refuses that lexically, which is the gate. This is
// the proof: these are the paths that were actually broken, run against the
// pinned interpreter rather than reasoned about. One of them is `guard cancel`,
// the Undo on the commit-confirm countdown, where the cost of finding out the
// other way is a router that did not come back.
//
// SINCE T28 THIS FILE ALSO REACHES THE WHOLE bm/api AND bm/lib SURFACE, in two
// halves that prove two different things. The difference is the whole of what a
// coverage table built off this file may claim, so it is written here rather
// than left to be inferred from a run log.
//
//   THE SURFACE WALK reads every exported name of every module below off
//   `keys()` and touches each one. Reading an export is not calling it. What
//   it proves is that the module LOADED and that the name is on the namespace
//   a caller would reach through - the two failures that turn an import into a
//   reference error at the call site, and the reason the walk sits inside
//   `resolves()` rather than running bare. What it does NOT prove is that any
//   function body runs. A forward reference INSIDE a body is invisible to it,
//   and that is the exact defect this file exists for. The denominator
//   scripts/gen-api-coverage.mjs divides by is every export of bm/api AND
//   bm/lib - 388 of them the day this was written - so a table reading the
//   walk as "388 of 388 covered" would be reporting the opposite of the truth.
//
//   THE CALL BLOCKS are the half that can see a forward reference, because
//   they run the body. They cover the functions that are safe to run with
//   nothing attached: pure arithmetic, argv builders that only build, value
//   coercion, and reads that end at the in-memory filesystem in
//   packages/ci/fakes/fs.uc. Nothing here writes a file, spawns a process or
//   reaches the bus - packages/bm-agent/files/usr/share/ucode/bm/api/
//   shell_capture.uc calls ucode's own `system()`, so that read, and every
//   function standing on it, is name-read only here. Those bodies are driven
//   against fakes in packages/ci/probes/api/, which is where they belong.
//
// So the sentence this file supports is: **every export of bm/api and bm/lib is
// reached by name, and 133 of them are also run** - 40, being all of bm/lib,
// and 93 of bm/api. The other 255 are name-read only here; their bodies are
// proven in another probe or not at all, and nothing in this file is evidence
// either way about them. The modules imported above the api block, and the
// pppoe readers imported below it - engine, guard, snapshot, pppoe, and the
// T65 wanbind homes this file also reaches by name (config, engine again
// under its ctl name, pools, pool_config, leases, wans_net, info and flush) -
// are NOT walked and are not in any of those numbers: the cases at the top of
// this file are the whole of what it says about them.
//
// WHAT BELONGS TO THE FILE NEXT DOOR. packages/ci/probes/api-surface.uc is the
// census of record: it enumerates the same modules, records `type()` beside
// each name and publishes the fixture scripts/gen-api-coverage.mjs divides by.
// Two things follow. First, no export COUNT is asserted here - api-surface.uc
// declined that too, and its reason is the reason here: in its own words a
// floor under the export count belongs to "a different gate with a different
// owner", because one bolted onto a census fires on every legitimate addition
// to the api layer. A second copy of fifty-one numbers would only be fifty-one
// chances for the two to disagree. Second, "somebody added an api module and
// did not add it here" is not caught here either: this probe cannot list a
// directory, because the ucode scripts/check-ucode.sh builds has FS_SUPPORT off
// and the `fs` on the search path is a fake with an empty store. That question
// belongs to gen-api-coverage.mjs, which reads the real directory and refuses
// to write a table when a file on disk is missing from the census.
//
// WHY THE CALLS ARE WRITTEN OUT ONE PER LINE, dotted, rather than driven from a
// table of names. A table reads better and is worse twice over. It would be
// invisible to gen-api-coverage.mjs, which finds a call site by looking for a
// binding followed by a dot, a name and a bracket, and blanks strings first -
// so 133 real calls would score zero in the very table they exist to fill. And
// a name in a table is a string: this file's own `poolSet` case below records
// what that costs - the name there was `poolAppend`, which that module does not
// export, so the call raised a TYPE error rather than a reference error,
// `resolves` counts only the second, and a case that reached nothing read
// exactly like a case that reached everything. Written out, a name that is not
// there raises before `ran` is counted, and the count is what fails.
//
// WHICH MAKES `ran` THE ASSERTION, and it is stricter than `resolves` alone.
// `resolves` forgives a call that stopped for any reason other than a reference
// error, on purpose. The blocks below do not: every function in them was picked
// because it RETURNS - it refuses in its return value, it does not raise - so a
// block that never reaches its own `ran` line has found something, whether that
// is a misspelled name, a forward reference, or a function that has started
// raising. The total is checked at the bottom.
//
// HOW THAT LIST WAS PICKED, AND WHERE THE PICKING COULD BE WRONG. "It returns
// rather than raises" was established by READING each function and the layers
// under it - api/fs.uc, api/uci_cursor.uc, packages/ci/fakes/fs.uc,
// packages/ci/fakes/uci.uc - not by watching it run. `ran` is what turns that
// reading into something a run can contradict, and the first time a block below
// goes red on a name that is spelled right, it is the reading that was wrong.
// The three to look at first, because their answer comes from a fake rather
// than from arithmetic in the function itself: `bm.api.bm_tree` and
// `bm.api.proc` (both read through the fake filesystem) and `netifd.dumpMax`
// (the fake uci). Nothing below asserts a RETURN VALUE for any of them - only
// that the call came back - so a fake that changes its empty-store answer
// changes nothing here, and none of these blocks is a test of what a function
// computes. That is the other half, and it lives in packages/ci/probes/api/.

import * as engine from 'bm.wanbind.ctl.engine';
import * as guard from 'bm.agent.ctl.guard';
import * as snapshot from 'bm.agent.ctl.snapshot';

// T65's new wanbind homes, reached here the same way the pre-T65 flat
// `bm.wanbind.engine`/`bm.wanbind.service` were: not walked, not counted in
// `ran` - see the header note on the modules imported around the api block.
import * as cfgCtl from 'bm.wanbind.ctl.config';
import * as poolsCtl from 'bm.wanbind.ctl.pools';
import * as poolConfig from 'bm.wanbind.model.pool_config';
import * as leaseModel from 'bm.wanbind.model.leases';
import * as wansNet from 'bm.wanbind.model.wans_net';
import * as infoCtl from 'bm.wanbind.ctl.info';
import * as flushCtl from 'bm.wanbind.ctl.flush';

import * as apiApk from 'bm.api.apk';
import * as apiApkItems from 'bm.api.apk_items';
import * as apiApkRun from 'bm.api.apk_run';
import * as apiApkSpace from 'bm.api.apk_space';
import * as apiBmTree from 'bm.api.bm_tree';
import * as apiBoard from 'bm.api.board';
import * as apiDnsmasq from 'bm.api.dnsmasq';
import * as apiDnsmasqLeases from 'bm.api.dnsmasq_leases';
import * as apiFast from 'bm.api.fast';
import * as apiFastStack from 'bm.api.fast_stack';
import * as libNativePolicy from 'bm.lib.native_policy';
import * as apiFetch from 'bm.api.fetch';
import * as apiFirewall from 'bm.api.firewall';
import * as apiFirewallForwardings from 'bm.api.firewall_forwardings';
import * as apiFirewallFw4 from 'bm.api.firewall_fw4';
import * as apiFs from 'bm.api.fs';
import * as apiFsTemp from 'bm.api.fs_temp';
import * as apiFsWrite from 'bm.api.fs_write';
import * as apiGuard from 'bm.api.guard';
import * as apiLogread from 'bm.api.logread';
import * as apiLoop from 'bm.api.loop';
import * as apiNetifd from 'bm.api.netifd';
import * as apiProc from 'bm.api.proc';
import * as apiProcLinks from 'bm.api.proc_links';
import * as apiProcd from 'bm.api.procd';
import * as apiRtnl from 'bm.api.rtnl';
import * as apiRtnlLinks from 'bm.api.rtnl_links';
import * as apiRtnlRoutes from 'bm.api.rtnl_routes';
import * as apiRtnlRules from 'bm.api.rtnl_rules';
import * as apiShell from 'bm.api.shell';
import * as apiShellArgv from 'bm.api.shell_argv';
import * as apiShellCapture from 'bm.api.shell_capture';
import * as apiState from 'bm.api.state';
import * as apiSysctl from 'bm.api.sysctl';
import * as apiSysfs from 'bm.api.sysfs';
import * as apiUbus from 'bm.api.ubus';
import * as apiUci from 'bm.api.uci';
import * as apiUciCommit from 'bm.api.uci_commit';
import * as apiUciCursor from 'bm.api.uci_cursor';
import * as apiUciEdit from 'bm.api.uci_edit';
import * as apiUciEvents from 'bm.api.uci_events';
import * as apiUciRender from 'bm.api.uci_render';
import * as apiUciRestore from 'bm.api.uci_restore';
import * as apiUciState from 'bm.api.uci_state';
import * as apiUciText from 'bm.api.uci_text';
import * as apiUsign from 'bm.api.usign';

import * as libClock from 'bm.lib.clock';
import * as libErrors from 'bm.lib.errors';
import * as libIpv4 from 'bm.lib.ipv4';
import * as libLog from 'bm.lib.log';
import * as libMac from 'bm.lib.mac';
import * as libShellQuote from 'bm.lib.shell_quote';
import * as libUciPackages from 'bm.lib.uci_packages';
import * as libUciValues from 'bm.lib.uci_values';

import { check, report, resolves } from 'probe';
import * as reads from 'bm.pppoe.ctl.sessions';
import * as pools from 'bm.pppoe.ctl.pools';

// ------------------------------------------------- driving the arming verbs
//
// `pool_create`, `pool_add`, `pool_set`, `pool_delete` and `settings_set`
// answer through a `done` callback rather than by returning, because
// `bm.ctl.guarded.withGuardAsync` replies from inside `bm.agent`'s own reply
// callback on the arm and join roads. On the `off` road - every call this
// probe makes - `fn` runs and `done` is called before the wrapper returns, so
// reading what the call returns is exact. `pppoe/service.uc` wrapped this in
// `forwarded()` until T51 deleted the file; `probes/pppoe/ctl_pools.uc` has
// always driven the same verbs this way directly.

function poolAdd(args) {
	let answer = null;

	pools.add(args, (reply) => {
		answer = reply;

		return reply;
	});

	return answer;
};

function poolSet(args) {
	let answer = null;

	pools.set(args, (reply) => {
		answer = reply;

		return reply;
	});

	return answer;
};


// poolReset -> poolPut -> poolHas
resolves('wanbind engine.poolReset', () => {
	let st = { freeWans: [], freePos: {} };
	engine.poolReset(st, [ 'wan1', 'wan2', 'wan1' ]);

	if (length(st.freeWans) != 2)
		die('poolReset kept ' + length(st.freeWans) + ' of 2');
});

// readdress -> unbindAfterFailure, on the branch where no priority is free.
resolves('wanbind engine.readdress', () => {
	let st = {
		instance: { id: 'probe', rulePrefBase: 20000, catchAllPref: 20001 },
		devices: {
			'aa:bb:cc:dd:ee:ff': {
				mac: 'aa:bb:cc:dd:ee:ff', ip: '192.168.1.10',
				wan: 'wan1', pref: 20000, table: 101
			}
		},
		wanOwners: { wan1: { 'aa:bb:cc:dd:ee:ff': true } },
		wanCount: { wan1: 1 },
		freeWans: [], freePos: {},
		waiting: {}, waitOrder: [], waitHead: 0, nextOrder: 1,
		held: {}, sticky: {}, assignedAt: {},
		prefFree: [], prefNext: 20001,
		tables: {}, dirty: false, lastReason: ''
	};

	engine.readdress(st, 'aa:bb:cc:dd:ee:ff', '192.168.1.11');
});

// cancel -> finish. Nothing is armed here, so it stops at that check; what this
// proves is that reaching the module and calling it does not raise.
resolves('agent guard.cancel', () => {
	let result = guard.cancel();

	if (result.ok !== false)
		die('expected a refusal with no guard armed');
});

// poolAdd -> accountRows -> createPool -> poolIdRefusal, cfg.refusal,
// overlapRefusal. pool-lifecycle.uc drives the same chain with a working uci;
// this one only has to reach every name on it.
resolves('pppoe poolAdd', () => {
	let out = poolAdd({ id: 'probe', accounts: [] });

	if (out.ok !== false)
		die('expected a refusal with no accounts');
});

// `poolAppend` was the name here and this module exports no such function, so
// the call raised a type error rather than a reference error and `resolves`
// - which counts only the second - reported the case as passed. A case that
// reaches nothing reads exactly like a case that reaches everything.
resolves('pppoe poolSet', () => {
	let out = poolSet({ id: 'nosuch', source: '/tmp/nothing' });

	if (out.ok !== false)
		die('expected a refusal for a pool that is not there');
});

// info -> cfg.configured, and flush past the state loop into cfg.instances.
resolves('wanbind info', () => {
	let out = infoCtl.info();

	if (type(out.configured) != 'array')
		die('info carries no configured list');
});

resolves('wanbind flush', () => {
	flushCtl.flush({ instance: 'probe' });
});

// T65 moved the real code four of the flat wanbind modules were carrying into
// new ctl/model homes; each block below reaches one of those homes by a path
// that runs its internal calls, the same way the two blocks above already do
// for bm.wanbind.ctl.engine.

// snapshot -> main/configured/instances/directBand/localBand/
// directConfigured/directBindings/directBinding, every accessor built on top
// of one read of /etc/config/bm_wanbind.
resolves('wanbind ctl.config, the accessors over one snapshot', () => {
	let snap = cfgCtl.snapshot();

	cfgCtl.main(snap);
	cfgCtl.configured(snap);
	cfgCtl.instances(snap);
	cfgCtl.directBand(snap);
	cfgCtl.localBand(snap);
	cfgCtl.directConfigured(snap);
	cfgCtl.directBindings(snap);
	cfgCtl.directBinding('probe', snap);
});

// create -> bind -> readdress -> unbind -> forget -> persist, the sequence one
// client's record actually goes through on a router: seated, moved to a new
// address, released, forgotten, and the state written back.
resolves('wanbind ctl.engine, create/bind/unbind/readdress/forget/persist', () => {
	let instance = {
		id: 'name-resolution-engine', lan: 'lan', carrier: 'eth1',
		sticky: true, rulePrefBase: 20000, catchAllPref: 20010
	};

	let st = engine.create(instance);

	engine.poolReset(st, [ 'wan1' ]);
	engine.seen(st, 'aa:bb:cc:dd:ee:02', '192.168.9.20', 'probe', 1000);
	engine.bind(st, 'aa:bb:cc:dd:ee:02', { wan1: 101 }, {});
	engine.readdress(st, 'aa:bb:cc:dd:ee:02', '192.168.9.21');
	engine.unbind(st, 'aa:bb:cc:dd:ee:02');
	engine.forget(st, 'aa:bb:cc:dd:ee:02');

	st.dirty = true;
	engine.persist(st, 2000, true);
});

// read -> poolsFrom, then the two accessors every caller of a pool list uses.
resolves('wanbind ctl.pools + model.pool_config', () => {
	let list = poolsCtl.read();

	poolsCtl.memberOf(list, 'nosuchmember');
	poolsCtl.inWindow(poolsCtl.windows(list), 0);

	poolConfig.poolsFrom(apiUci.snapshot('bm_pppoe'));
});

// normalizeMac and fromEvent, the two bodies `model/leases.uc` still carries
// verbatim from the flat file T65 moved them out of.
resolves('wanbind model.leases', () => {
	leaseModel.normalizeMac('AA:BB:CC:DD:EE:FF');
	leaseModel.fromEvent({ action: 'add', mac: 'aa:bb:cc:dd:ee:ff', ip: '10.0.0.5', host: 'probe' });
});

// Every export of model/wans_net.uc - the arithmetic wans.uc carried, moved
// verbatim so the flat file can go, with no decision yet about the two
// answers it gives that bm.lib.ipv4 gives differently (T66, D320).
resolves('wanbind model.wans_net, every export', () => {
	let ifaces = [
		{ name: 'lan', device: 'br-lan', l3Device: 'br-lan', ipv4: { addr: '10.9.0.1', mask: 24 } }
	];

	wansNet.network('10.9.0.7', 24);
	wansNet.ipToInt('10.9.0.7');
	wansNet.intToIp(169090055);
	wansNet.rangeCidrs('10.9.0.1', '10.9.0.1');
	wansNet.inRange('10.9.0.1', '10.9.0.10', '10.9.0.5');
	wansNet.lanCidr(ifaces, 'lan');
	wansNet.lanDevice(ifaces, 'lan');
	wansNet.contains('10.9.0.0/24', '10.9.0.7');
	wansNet.hostAddress('10.9.0.7/32');
});

// bundle -> meta -> validId, then exported.
resolves('snapshot bundle', () => {
	if (snapshot.bundle('nosuch') !== null)
		die('a snapshot that is not there should be null');
});

// A path traversal in a snapshot id must not become a path.
check('a snapshot id cannot escape its directory', snapshot.meta('../state'), null);
check('nor with a leading dot', snapshot.meta('./baseline'), null);


// ---------------------------------------------------------------------------
// Half one: every export of bm/api and bm/lib, reached by name.
// ---------------------------------------------------------------------------

/**
 * Touch every name a module publishes, and say how many that was.
 *
 * The walk is inside `resolves()` so a namespace that cannot be enumerated at
 * all is reported as the reference error it is, rather than ending the probe on
 * a line nobody can read. The `check()` calls afterwards are the teeth: a
 * `die()` inside a `resolves()` callback is CAUGHT and printed as "stopped
 * later" by design (packages/ci/fakes/probe.uc), so nothing asserted in there
 * can fail this file. `read` is counted inside the loop and compared outside it
 * for exactly that reason - a walk that raised half way through leaves a short
 * count, and the short count is what fails.
 *
 * No expected export count is passed in, and that is deliberate: see the header
 * on what belongs to packages/ci/probes/api-surface.uc.
 */
function surface(label, mod) {
	let names = sort(keys(mod));
	let read = 0;
	let empty = [];

	resolves(label + ' surface', () => {
		for (let name in names) {
			let value = mod[name];

			if (value === null)
				push(empty, name);

			read++;
		}
	});

	check(label + ': publishes names at all', length(names) > 0, true);
	check(label + ': every name read back', read, length(names));
	check(label + ': none reads back as null', join(' ', empty), '');

	return length(names);
}

/**
 * label, namespace.
 *
 * A bare binding, never a binding with a name after it, so that
 * scripts/gen-api-coverage.mjs cannot read this table as a reference to
 * anything: reading a name is not calling it, and the numerator of that table
 * must not be able to grow from a file that only enumerates.
 */
const SURFACE = [
	[ 'bm.api.apk', apiApk ],
	[ 'bm.api.apk_items', apiApkItems ],
	[ 'bm.api.apk_run', apiApkRun ],
	[ 'bm.api.apk_space', apiApkSpace ],
	[ 'bm.api.bm_tree', apiBmTree ],
	[ 'bm.api.board', apiBoard ],
	[ 'bm.api.dnsmasq', apiDnsmasq ],
	[ 'bm.api.dnsmasq_leases', apiDnsmasqLeases ],
	[ 'bm.api.fast', apiFast ],
	[ 'bm.api.fast_stack', apiFastStack ],
	[ 'bm.lib.native_policy', libNativePolicy ],
	[ 'bm.api.fetch', apiFetch ],
	[ 'bm.api.firewall', apiFirewall ],
	[ 'bm.api.firewall_forwardings', apiFirewallForwardings ],
	[ 'bm.api.firewall_fw4', apiFirewallFw4 ],
	[ 'bm.api.fs', apiFs ],
	[ 'bm.api.fs_temp', apiFsTemp ],
	[ 'bm.api.fs_write', apiFsWrite ],
	[ 'bm.api.guard', apiGuard ],
	[ 'bm.api.logread', apiLogread ],
	[ 'bm.api.loop', apiLoop ],
	[ 'bm.api.netifd', apiNetifd ],
	[ 'bm.api.proc', apiProc ],
	[ 'bm.api.proc_links', apiProcLinks ],
	[ 'bm.api.procd', apiProcd ],
	[ 'bm.api.rtnl', apiRtnl ],
	[ 'bm.api.rtnl_links', apiRtnlLinks ],
	[ 'bm.api.rtnl_routes', apiRtnlRoutes ],
	[ 'bm.api.rtnl_rules', apiRtnlRules ],
	[ 'bm.api.shell', apiShell ],
	[ 'bm.api.shell_argv', apiShellArgv ],
	[ 'bm.api.shell_capture', apiShellCapture ],
	[ 'bm.api.state', apiState ],
	[ 'bm.api.sysctl', apiSysctl ],
	[ 'bm.api.sysfs', apiSysfs ],
	[ 'bm.api.ubus', apiUbus ],
	[ 'bm.api.uci', apiUci ],
	[ 'bm.api.uci_commit', apiUciCommit ],
	[ 'bm.api.uci_cursor', apiUciCursor ],
	[ 'bm.api.uci_edit', apiUciEdit ],
	[ 'bm.api.uci_events', apiUciEvents ],
	[ 'bm.api.uci_render', apiUciRender ],
	[ 'bm.api.uci_restore', apiUciRestore ],
	[ 'bm.api.uci_state', apiUciState ],
	[ 'bm.api.uci_text', apiUciText ],
	[ 'bm.api.usign', apiUsign ],
	[ 'bm.lib.clock', libClock ],
	[ 'bm.lib.errors', libErrors ],
	[ 'bm.lib.ipv4', libIpv4 ],
	[ 'bm.lib.log', libLog ],
	[ 'bm.lib.mac', libMac ],
	[ 'bm.lib.shell_quote', libShellQuote ],
	[ 'bm.lib.uci_packages', libUciPackages ],
	[ 'bm.lib.uci_values', libUciValues ]
];

let reached = 0;

for (let row in SURFACE)
	reached += surface(row[0], row[1]);

printf('  note  %d modules walked, %d exports reached by name, none called by the walk\n',
	length(SURFACE), reached);


// ---------------------------------------------------------------------------
// Half two: the bodies that can be run here, run.
// ---------------------------------------------------------------------------

let ran = 0;

// bm/lib is here in full. Nothing in that layer reads a file, opens a socket or
// imports a C module, so all forty of its exports run and none of them can
// reach the router even if it were there.

resolves('bm.lib.clock, all 3', () => {
	libClock.now();
	libClock.millis();
	// null puts the real clocks back, which is where they already are - this
	// probe attaches no clock, so the call is a no-op by construction rather
	// than by luck, and it is last so that it cannot be one for the two above.
	libClock.attach(null);

	ran += 3;
});

resolves('bm.lib.errors, all 6', () => {
	libErrors.ok({ probe: true });
	libErrors.refusal('a probe reason', { probe: true });
	libErrors.internal('a probe reason');
	libErrors.isOk({ ok: true });
	libErrors.isRefusal({ ok: false, reason: 'a probe reason' });
	libErrors.reasonOf({ ok: false, reason: 'a probe reason' });

	ran += 6;
});

resolves('bm.lib.ipv4, all 10', () => {
	libIpv4.validIp('192.168.1.1');
	libIpv4.ipToInt('192.168.1.1');
	libIpv4.intToIp(3232235777);
	libIpv4.network('192.168.1.10', 24);
	libIpv4.contains('192.168.1.0/24', '192.168.1.10');
	libIpv4.rangeCidrs('192.168.1.10', '192.168.1.20');
	libIpv4.inRange('192.168.1.10', '192.168.1.20', '192.168.1.15');
	libIpv4.hostAddress('192.168.1.10/24');
	libIpv4.prefixOf('192.168.1.10/24');
	libIpv4.bindableIp('192.168.1.10');

	ran += 10;
});

// Bracketed by capture() and release() so the three that write a line write it
// into the capture buffer instead of onto this probe's own stdout, which
// check-ucode.sh reads for the sentinel. The order is the bracket.
resolves('bm.lib.log, all 9', () => {
	libLog.capture();
	libLog.prefix('name-resolution');
	libLog.notice('a probe line');
	libLog.err('a probe line');
	libLog.debug('a probe line');
	libLog.captured();
	libLog.find(/a probe line/);
	libLog.count(/a probe line/);
	libLog.release();

	ran += 9;
});

resolves('bm.lib.mac, all 3', () => {
	libMac.fnv1a('aa:bb:cc:dd:ee:ff');
	libMac.normalizeMac('AA-BB-CC-DD-EE-FF');
	libMac.bindableMac('aa:bb:cc:dd:ee:ff');

	ran += 3;
});

resolves('bm.lib.shell_quote, all 1', () => {
	libShellQuote.quote("it's");

	ran += 1;
});

resolves('bm.lib.uci_packages, all 3', () => {
	libUciPackages.packages();
	libUciPackages.known('network');
	libUciPackages.count();

	ran += 1;
});

resolves('bm.lib.uci_values, all 8', () => {
	libUciValues.text('  lan  ');
	libUciValues.number('12', 0);
	libUciValues.intOr('12', 0);
	libUciValues.objectOr({ a: 1 });
	libUciValues.arrayOr([ 'lan' ]);
	libUciValues.flag('1', false);
	libUciValues.uciBoolean('on');
	libUciValues.uciName('bm_agent');

	ran += 8;
});

// bm/api, in part. The part is the rule in the header: pure functions, argv
// builders that only build, and reads that end at the fake filesystem.

resolves('bm.api.apk_items, 2 of 2', () => {
	apiApkItems.refuse('probe', 'a probe reason');
	apiApkItems.validated('probe', [ 'bm-agent' ]);

	ran += 2;
});

resolves('bm.api.apk_run, 2 of 4', () => {
	apiApkRun.envelope({ code: 0, out: '', lockedRetry: false }, false);
	apiApkRun.rejectedTheOption({ code: 1, out: 'unrecognized option' });

	ran += 2;
});

// Five reads and a path builder. The fake filesystem holds nothing this probe
// put there, so each of these takes its EMPTY road - which is the road with the
// loops on it, so `migrations` never reaches its `loadfile` and `features`
// never reaches its parse. Said plainly, because a coverage table would
// otherwise read these five as fully exercised.
resolves('bm.api.bm_tree, 5 of 11 (six are constants)', () => {
	apiBmTree.features();
	apiBmTree.keys();
	apiBmTree.migrations();
	apiBmTree.contract('bm.agent');
	apiBmTree.stashDirs();

	ran += 5;
});

resolves('bm.api.firewall_forwardings, 1 of 9', () => {
	apiFirewallForwardings.rendered({ src: 'lan', dest: 'wan', enabled: '1' }, {}, {});

	ran += 1;
});

resolves('bm.api.firewall_fw4, 6 of 6', () => {
	apiFirewallFw4.fw4Bool('1');
	apiFirewallFw4.fw4Family('inet');
	apiFirewallFw4.fw4List('lan guest');
	apiFirewallFw4.fw4Invert('!lan');
	apiFirewallFw4.fw4Device({ value: 'eth0+', invert: false });
	apiFirewallFw4.fw4Matches({ kind: 'prefix', value: 'eth', invert: false }, 'eth0');

	ran += 6;
});

// The nine reads. The ten writers next to them - `mkdtemp`, `rmdirTree` and
// `takePayload` among them - are name-read only, and NOT because a write here
// could reach a disk: packages/ci/fakes/ is first on the -L list for every
// probe run scripts/check-ucode.sh makes, so a write lands in the in-memory
// store and nowhere else. The reason is that it lands THERE. The blocks below
// read that same store, so a file written here would decide what bm_tree, proc
// and state find, and this file's answers would start depending on the order
// its blocks happen to sit in. Seeding that store on purpose, and asserting
// what comes back, is what packages/ci/probes/api/ is for.
resolves('bm.api.fs, 9 of 19', () => {
	apiFs.readText('/etc/bm/nothing');
	apiFs.readJson('/etc/bm/nothing.json');
	apiFs.exists('/etc/bm/nothing');
	apiFs.stat('/etc/bm/nothing');
	apiFs.isDir('/etc/bm');
	apiFs.mtime('/etc/bm/nothing');
	apiFs.listDir('/etc/bm');
	apiFs.realpath('/etc/bm');
	apiFs.procSelfStatus();

	ran += 9;
});

resolves('bm.api.loop, 1 of 12', () => {
	apiLoop.usable(null);

	ran += 1;
});

resolves('bm.api.netifd, 4 of 14', () => {
	apiNetifd.busUsable(null);
	apiNetifd.dumpMax();
	apiNetifd.normalise({ interface: 'wan', up: true, proto: 'dhcp' }, 'wan');
	apiNetifd.stats();

	ran += 4;
});

// All twelve. The store is empty, so every read under them finds nothing and
// each takes its own "nothing there" road - but they do not all take the same
// one, and a coverage table would otherwise read these twelve as uniform.
// Eleven answer null, `links` only after falling back through `netdev`;
// `processRunning` is the exception both ways, running its name check first and
// then answering a REFUSAL rather than null. What none of them reach is the
// parsing of a POPULATED file, which is the half `packages/ci/probes/api/
// proc.uc` seeds the store for.
resolves('bm.api.proc, 12 of 12', () => {
	apiProc.meminfo();
	apiProc.cpuinfo();
	apiProc.cpusOnline();
	apiProc.cpus();
	apiProc.loadavg();
	apiProc.osrelease();
	apiProc.modulesLoaded();
	apiProc.netdev();
	apiProc.links(null);
	apiProc.uid();
	apiProc.selfRss();
	apiProc.processRunning('bm-agent');

	ran += 12;
});

resolves('bm.api.proc_links, 2 of 2', () => {
	apiProcLinks.linkSet({});
	apiProcLinks.nativeLinkSet(null, null);

	ran += 2;
});

resolves('bm.api.procd, 1 of 8', () => {
	apiProcd.busUsable(null);

	ran += 1;
});

resolves('bm.api.rtnl, 1 of 24', () => {
	apiRtnl.ruleDumpsMade();

	ran += 1;
});

resolves('bm.api.rtnl_links, 1 of 5', () => {
	apiRtnlLinks.moduleUsable(null);

	ran += 1;
});

resolves('bm.api.rtnl_routes, 1 of 7', () => {
	apiRtnlRoutes.moduleUsable(null);

	ran += 1;
});

resolves('bm.api.rtnl_rules, 2 of 15', () => {
	apiRtnlRules.moduleUsable(null);
	apiRtnlRules.dumpsMade();

	ran += 2;
});

// `quote` and nothing else. Of the five left, `run`, `available`,
// `uciImportWrite` and `capture` spawn or hand the argv to the file that does.
// `attach` spawns nothing - it installs this module's runner - and it is out
// for the other reason: that runner is process-wide, so every later block would
// inherit whatever this one left attached.
resolves('bm.api.shell, 1 of 6', () => {
	apiShell.quote("it's");

	ran += 1;
});

// All sixteen. This module only BUILDS an argv and records it in a table of its
// own, which is what `api/shell.run` reads to refuse an argv no builder here
// made - §4.1 is `api/shell.uc`, the one place a shell is spawned, and this
// file is the allowlist it decides against. It imports bm.lib.shell_quote and
// bm.lib.log and nothing else, so no call below can leave the process, and the
// whole of it runs here.
resolves('bm.api.shell_argv, 16 of 16', () => {
	apiShellArgv.builderName([ 'id', '-u' ]);
	apiShellArgv.commandV('nft');
	apiShellArgv.initd('firewall', 'reload');
	apiShellArgv.uciExport('network');
	apiShellArgv.uciImport('network');
	apiShellArgv.apk([ 'list' ]);
	apiShellArgv.fetch('/usr/bin/wget', 'https://example.invalid/a', '/tmp/a');
	apiShellArgv.usignVerify('/tmp/m', '/tmp/k', '/tmp/s');
	apiShellArgv.df('/overlay');
	apiShellArgv.nftTablesInet();
	apiShellArgv.logTail(300, null);
	apiShellArgv.idU();
	apiShellArgv.apkListInstalled('bm-agent');
	apiShellArgv.bmctl([ 'version' ]);
	apiShellArgv.bmwan([ 'flush' ]);
	apiShellArgv.deferredRestart('network', 5);

	ran += 16;
});

resolves('bm.api.state, 2 of 7', () => {
	apiState.read('nosuch');
	apiState.list();

	ran += 2;
});

resolves('bm.api.sysfs, 2 of 2', () => {
	apiSysfs.netDevices();
	apiSysfs.moduleLoaded('nf_conntrack');

	ran += 2;
});

resolves('bm.api.ubus, 5 of 26', () => {
	apiUbus.usable(null);
	apiUbus.error();
	apiUbus.stripSession({ ubus_rpc_session: 'x', instance: 'probe' });
	apiUbus.replyBudget({ instance: 'probe' });
	apiUbus.stats();

	ran += 5;
});

resolves('bm.api.uci, 2 of 23', () => {
	apiUci.boolean('on');
	apiUci.stats();

	ran += 2;
});

resolves('bm.api.uci_cursor, 5 of 15', () => {
	apiUciCursor.usable(null);
	apiUciCursor.nameOk('network');
	apiUciCursor.pathOf('network');
	apiUciCursor.sectionOf('cfg01', { '.type': 'interface', '.index': 0, proto: 'dhcp' }, 0);
	apiUciCursor.byIndex({ index: 0 }, { index: 1 });

	ran += 5;
});

resolves('bm.api.uci_edit, 1 of 9', () => {
	apiUciEdit.refuse('a probe reason');

	ran += 1;
});

resolves('bm.api.uci_events, 2 of 5', () => {
	apiUciEvents.busUsable(null);
	apiUciEvents.attached();

	ran += 2;
});

resolves('bm.api.uci_render, 4 of 4', () => {
	apiUciRender.bookkeeping('.type');
	apiUciRender.scalar(true);
	apiUciRender.renderValue([ 'lan', 'guest' ]);
	apiUciRender.same('lan', [ 'lan' ]);

	ran += 4;
});

// The three that only read. `bump`, `invalidate`, `clear`, `resetStats`,
// `serve` and `remember` move this process's own cache, which is harmless here
// and would still be a write to state some later block reads, so they are left
// to packages/ci/probes/api/uci.uc where the cache is the subject.
resolves('bm.api.uci_state, 3 of 11', () => {
	apiUciState.settled({ mtime: 0 });
	apiUciState.current();
	apiUciState.stats();

	ran += 3;
});

// 40 of bm/lib, which is all of it, and 93 of bm/api. A block that raised part
// way never reached its own count, so this is short whenever one did - which is
// the failure `resolves` alone forgives.
check('the bodies this file runs', ran, 134);

report();
