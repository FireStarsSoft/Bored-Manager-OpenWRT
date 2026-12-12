// `bm_status.uc`, executed the way rpcd executes it, in two parts - and why
// it takes two rather than one.
//
// PART A loads the file with `loadfile()`, rpcd's own parse flags
// (`rpcd-src/ucode.c:83-87`), never `import` (a return-style script is a
// syntax error to compile as a module - measured: "return must be inside
// function body") and never `require()` (refused by `check-layering.mjs`
// everywhere but `bm/api/fast.uc`). This is the file named in
// `packages/docs/layers.md#table:loadfile` for the reason its own row gives.
// It proves the SIGNATURE - the shape `packages/docs/layers.md#anchor:
// no-feature-files`'s rpcd row and `rpcd-src/ucode.c:564-641` both validate -
// and it drives `info`/`config` far enough to prove the wrapper routes a
// call the way rpcd's own `req.args` shape does (`:407-544`, `:447`), against
// whatever a freshly-loaded interpreter with NOTHING seeded answers. That
// "nothing seeded" case is not a lesser test: it is the exact page `bm.status`
// exists for - `packages/contract/bm.status.json`'s own note, "it still
// answers when all three daemons are stopped".
//
// PART B DRIVES `bm.agent.ctl.status` THROUGH A DIRECT `import`, THE SAME
// ROAD EVERY OTHER ctl PROBE IN THIS TREE TAKES FOR ITS OWN CONTROLLER
// (`packages/ci/probes/agent/ctl_readiness.uc` imports `bm.agent.ctl.
// readiness` directly, `ctl_info.uc` imports `bm.agent.ctl.info` the same
// way) - and this file's spec asked for every reply assertion to go through
// PART A's signature instead. MEASURED IN THIS SESSION, AND WHY THAT COULD
// NOT BE KEPT: a `.uc` module `import` is resolved AT COMPILE TIME, not at
// run time - `uc_compiler_compile_module` (`ucode-src/compiler.c:3577`)
// reads the file and hands it to `uc_compiler_compile_module_source`
// (`:3327`), which compiles it INTO THE SAME `uc_program_t` the importing
// file is itself part of; `uc_compiler_acquire_source` (`:3503`) only
// dedupes that within ONE such tree, by filename, so two imports of the same
// file WITHIN one compiled program share one instance, but that is the only
// sharing there is. `loadfile()` (`ucode-src/lib.c:5596`, through
// `uc_load_common` at `:5465`) calls `uc_compile()` fresh
// (`ucode-src/compiler.c:3898`, `uc_program_new()` at `:3828`) - A SEPARATE
// PROGRAM, with its own separate compile of every file it imports, however
// many times the SAME path was already imported by the script that called
// `loadfile()`. So `bm_status.uc`'s own `import { info, config } from
// "bm.agent.ctl.status"` - and everything THAT imports in turn, `bm.api.uci`,
// `bm.api.procd`, `bm.api.ubus` down to their own bare `import * as uci from
// "uci"` - compiles into a SECOND, disconnected tree with its own fresh copy
// of every module-scope `let` in it, UNREACHABLE from this file's own
// top-level imports of the identical paths. Proven directly: seed a section
// through this file's own `cursor()`, `loadfile()` a one-line script that
// imports the same 'uci' and reads it back - it answers `null`. This is not
// a defect to route around; it is what makes `bm_status.uc` inside rpcd
// genuinely independent of any daemon's own process, which is the entire
// point of the object - so a fixture handed to THIS file's own fakes can
// never reach PART A's loaded copy, and the reverse is equally true. PART B
// is what a probe is left with for anything that needs one: the same
// functions `bm_status.uc`'s `call:` closures forward to, one line away
// (`call: () => info()`, `call: (req) => config(req.args.package,
// req.args.type)`), so the REPLY VALUE asserted below is byte-for-byte what
// the wrapper would answer for the same fixture - only the module instance
// answering it differs, and nothing in a ubus reply can see that.
//
// THE FIXTURE (Part B only). One `bm_agent`, one `bm_wanbind` with three
// `instance` sections and five thousand `direct` ones (never read - the
// allowlist refuses the type before a single uci call, and the conversion
// count below is what proves it), one `bm_pppoe` with two credentialed
// pools, one pool with neither, and one credentialed `member`. A fake
// `service` object stands in for procd: `bm-agent` running, `bm-pppoe` known
// and stopped, `bm-wanbind` never registered at all - the three shapes
// `bm.api.procd.running` answers as `true`, `false` and `null`.

import * as log from 'bm.lib.log';
import { check, recordReply, report } from 'probe';

log.capture();

// ============================================================================
// PART A - the wrapper, through loadfile(), rpcd's own road.
// ============================================================================

// `sourcepath(0, true)` is this file's own directory
// (`packages/ci/probes/view`); three levels up is `packages/`, from which
// the rpcd file's real install path is spelled out in full, the same literal
// shape `packages/docs/layers.md#table:loadfile`'s row for this file
// promises rather than anything built from input.
const PATH = sourcepath(0, true) + '/../../../bm-ui/files/usr/share/rpcd/ucode/bm_status.uc';

let sig = loadfile(PATH, { raw_mode: true, strict_declarations: false, lstrip_blocks: true, trim_blocks: true })();

// --------------------------------------------------------- 1. the signature

check('cold: the signature is an object', type(sig), 'object');
check('cold: bm.status is an object', type(sig['bm.status']), 'object');

let obj = sig['bm.status'];
let methodNames = sort(keys(obj));

check('cold: method names are exactly config, info', join(',', methodNames), 'config,info');

for (let name in methodNames)
	check('cold: method ' + name + ' carries a callable call', type(obj[name].call), 'function');

check('cold: info carries no args', exists(obj.info, 'args'), false);
check('cold: config.args is an object', type(obj.config.args), 'object');
check('cold: config.args keys are exactly package, type', join(',', sort(keys(obj.config.args))), 'package,type');
check('cold: config.args.package is a string', type(obj.config.args.package), 'string');
check('cold: config.args.type is a string', type(obj.config.args.type), 'string');

/** Every call in Part A rides the signature's own `call`, with a request
 * shaped `{args:{...}}` the way rpcd hands one to a handler
 * (`rpcd-src/ucode.c:407-544`, `req.args` at `:447`) - assertion 2's whole
 * point, and the one this loaded copy can still prove on its own: nothing
 * below this line reads `bm.agent.ctl.status` directly. */
function wrapperInfo() {
	return obj.info.call({ args: {} });
}

function wrapperConfig(pkg, kind) {
	return obj.config.call({ args: { package: pkg, type: kind } });
}

// -------------------------------------------------- 11a. info, cold and bare
//
// NOTHING is seeded on this loaded copy's own fakes - see the header for why
// nothing COULD be. So this is the router `bm.status` exists to describe:
// unstamped, no features unpacked yet, procd never told about any of the
// three daemons.

let coldInfo = wrapperInfo();

check('cold: apiVersion is 1', coldInfo.apiVersion, 1);
check('cold: methods sorted equals the signature method names',
	join(',', sort(coldInfo.methods)), join(',', methodNames));
check('cold: a bare router has no features read', coldInfo.featuresRead, false);
check('cold: so features folds to empty rather than null', length(coldInfo.features), 0);
check('cold: and provides folds to empty too', length(coldInfo.provides), 0);
check('cold: a never-stamped router has no dataSchema', coldInfo.dataSchema, null);
check('cold: services still carries the three names in order',
	join(',', map(coldInfo.services, (s) => s.name)), 'bm-agent,bm-pppoe,bm-wanbind');
check('cold: and every one reads null - procd was never told about any of them',
	join(',', map(coldInfo.services, (s) => '' + s.running)), 'null,null,null');

recordReply('bm.status.info', coldInfo);

// --------------------------------------- 6a. the allowlist needs no fixture
//
// The refusal happens before a single uci call - the header's whole
// argument for why `direct`/`member` are refused above every other pair -
// so it is provable here, on a copy that could not answer a real section if
// it were asked to.

let coldDirect = wrapperConfig('bm_wanbind', 'direct');

check('cold: bm_wanbind/direct is refused type-not-allowed with nothing seeded',
	coldDirect.reason, 'type-not-allowed');
check('cold: the refusal echoes the package', coldDirect.package, 'bm_wanbind');
check('cold: and the type', coldDirect.type, 'direct');

let coldMember = wrapperConfig('bm_pppoe', 'member');

check('cold: bm_pppoe/member is refused the same way', coldMember.reason, 'type-not-allowed');

let coldNonString = wrapperConfig('bm_wanbind', 5);

check('cold: a non-string type is refused the same way', coldNonString.reason, 'type-not-allowed');
check('cold: the type is echoed empty because it was not a string', coldNonString.type, '');
check('cold: the package is still echoed, because it WAS a string', coldNonString.package, 'bm_wanbind');

// ---------------------------------------------------- 9a. read:false, cold
//
// `bm_agent` was never `set()` anywhere this loaded copy's own fake uci can
// see, which is what "uci will not answer" looks like from outside a fault
// injector this file cannot reach (see the header) - the same branch in
// `bm/agent/ctl/status.uc` that an armed `fault('cursor', true)` reaches in
// Part B below, read through its other door.

let coldAgent = wrapperConfig('bm_agent', 'agent');

check('cold: an unseeded package answers read:false', coldAgent.read, false);
check('cold: with an empty sections rather than an absent one', length(coldAgent.sections), 0);

// ============================================================================
// PART B - the controller, through a direct import: the fixture-dependent
// half nothing loaded above this line can see. See the header for why.
// ============================================================================

import { info, config } from 'bm.agent.ctl.status';
import * as apiUbus from 'bm.api.ubus';
import * as fakeBus from 'ubus';
import { cursor, conversions, packageReadsOf, resetCounters, staleCursors, fault } from 'uci';
import { seed, mkdir, rmdir, unlink } from 'fs';
import { reasonOf } from 'bm.lib.errors';

// ------------------------------------------------------------- the wiring
//
// The fake bus, attached to `bm.api.ubus` - `bm.agent.ctl.status`'s own lazy
// `ensureProcd()` reaches procd through this same module object (THIS
// file's copy of it, compiled once for every name Part B imports - the
// header's "one shared tree" half), so wiring it here is what a real rpcd
// process's first `bm.api.ubus.connect()` would be, done once, before the
// controller's first call.

check('the fake bus attaches to api/ubus', apiUbus.attach({ ubus: fakeBus }), true);
check('and connects', apiUbus.connect(2), true);

// `bm-wanbind` is deliberately never added to this table: an absent name is
// what makes `bm.api.procd.running` answer `null` rather than `false`
// (`bm/api/procd.uc:310-321`), which is the third of the three shapes
// `info().services` has to carry.
fakeBus.addObject('service', {
	list: {
		args: { name: '', verbose: false },
		call: function(req) {
			let known = {
				'bm-agent': { instances: { one: { running: true } } },
				'bm-pppoe': { instances: { one: { running: false } } }
			};
			let name = (type(req) == 'object' && type(req.args) == 'object') ? req.args.name : null;
			let out = {};

			if (exists(known, name))
				out[name] = known[name];

			return out;
		}
	}
});

/** Every call below reads the controller directly - see the header for why
 * this half of the file cannot go through Part A's loaded copy. The REPLY
 * this answers is identical to what the wrapper's own `call:` would, one
 * line away. */
function callInfo() {
	return info();
}

function callConfig(pkg, kind) {
	return config(pkg, kind);
}

// ------------------------------------------------------------- the fixture

let store = cursor();

store.set('bm_agent', 'main', 'agent');
store.set('bm_agent', 'main', 'enabled', '1');

store.set('bm_wanbind', 'main', 'wanbind');
store.set('bm_wanbind', 'main', 'enabled', '1');

for (let i = 0; i < 3; i++) {
	let name = sprintf('inst%d', i);

	store.set('bm_wanbind', name, 'instance');
	store.set('bm_wanbind', name, 'lan', 'lan');
	store.set('bm_wanbind', name, 'carrier', 'eth1');
}

for (let i = 0; i < 5000; i++) {
	let name = sprintf('dir%04d', i);

	store.set('bm_wanbind', name, 'direct');
	store.set('bm_wanbind', name, 'ip', sprintf('10.30.%d.%d', int(i / 250), (i % 250) + 2));
}

store.set('bm_pppoe', 'main', 'pppoe');
store.set('bm_pppoe', 'main', 'counter_interval', '5');

store.set('bm_pppoe', 'poolA', 'pool');
store.set('bm_pppoe', 'poolA', 'username', 'userA@isp');
store.set('bm_pppoe', 'poolA', 'password', 'secretA');

store.set('bm_pppoe', 'poolB', 'pool');
store.set('bm_pppoe', 'poolB', 'username', 'userB@isp');
store.set('bm_pppoe', 'poolB', 'password', 'secretB');

store.set('bm_pppoe', 'poolC', 'pool');
store.set('bm_pppoe', 'poolC', 'prefix', 'poolc');

store.set('bm_pppoe', 'mem1', 'member');
store.set('bm_pppoe', 'mem1', 'pool', 'poolA');
store.set('bm_pppoe', 'mem1', 'username', 'mem1@isp');
store.set('bm_pppoe', 'mem1', 'password', 'memsecret');

// A features directory with two descriptors, and a stamped schema - what
// `info()`'s `featuresRead: true` branch below reads.
const FEATURES = '/usr/share/bm/features';

mkdir(FEATURES, 0o755);
seed(FEATURES + '/bm-wanbind.json',
	'{"name":"bm-wanbind","version":"2.7.0","ubus":"bm.wanbind","provides":["binding","direct"]}');
seed(FEATURES + '/bm-pppoe-pool.json',
	'{"name":"bm-pppoe-pool","version":"2.7.0","ubus":"bm.pppoe","provides":["pppoe"]}');

seed('/etc/bm/state/meta.json',
	'{"schema":5,"release":"2.7.0","firstSeen":1700000000,"stampedAt":1700000000}');

// ----------------------------------------------------------------- 11b. info

let firstInfo = callInfo();

check('apiVersion is 1 through the controller too', firstInfo.apiVersion, 1);
check('services carries the three names in order',
	join(',', map(firstInfo.services, (s) => s.name)), 'bm-agent,bm-pppoe,bm-wanbind');
check('bm-agent reads running from the fake table', firstInfo.services[0].running, true);
check('bm-pppoe reads stopped from the fake table', firstInfo.services[1].running, false);
check('bm-wanbind was never registered, so running is null', firstInfo.services[2].running, null);
check('dataSchema is the seeded int', firstInfo.dataSchema, 5);
check('features is non-empty once the directory lists', (length(firstInfo.features) > 0), true);
check('provides is non-empty too', (length(firstInfo.provides) > 0), true);
check('featuresRead is true', firstInfo.featuresRead, true);

// Removed rather than emptied: an EMPTY directory still lists as `[]` and
// answers `featuresRead: true` (`bm.agent.ctl.features.list()`'s own
// behaviour, mirrored here) - it is the directory being GONE that makes
// `featuresRead()` answer null, so both files are unlinked before the
// directory itself is, which `rmdir` refuses on anything still holding one.
unlink(FEATURES + '/bm-wanbind.json');
unlink(FEATURES + '/bm-pppoe-pool.json');
rmdir(FEATURES);

let unreadInfo = callInfo();

check('featuresRead flips to false once the directory will not open', unreadInfo.featuresRead, false);
check('features folds to empty rather than null', length(unreadInfo.features), 0);
check('provides folds to empty too', length(unreadInfo.provides), 0);

// -------------------------------------------------------- sensitive fields

/** Walks an object or array recursively; true the moment a `password` or
 * `username` KEY appears anywhere in it. */
function hasSensitiveKey(value) {
	if (type(value) == 'object') {
		for (let key in value) {
			if (key == 'password' || key == 'username')
				return true;

			if (hasSensitiveKey(value[key]))
				return true;
		}

		return false;
	}

	if (type(value) == 'array') {
		for (let item in value) {
			if (hasSensitiveKey(item))
				return true;
		}

		return false;
	}

	return false;
}

check('info carries no password or username anywhere', hasSensitiveKey(firstInfo), false);

function sectionNamed(sections, name) {
	for (let section in sections) {
		if (section.name == name)
			return section;
	}

	return null;
}

// --------------------------------------------------------- 6b. the allowlist

let agentReply = callConfig('bm_agent', 'agent');

check('bm_agent/agent answers its one section', length(agentReply.sections), 1);
check('bm_agent/agent carries no password or username', hasSensitiveKey(agentReply), false);

recordReply('bm.status.config', agentReply);

let wanbindMainReply = callConfig('bm_wanbind', 'wanbind');

check('bm_wanbind/wanbind answers its one section', length(wanbindMainReply.sections), 1);
check('bm_wanbind/wanbind carries no password or username', hasSensitiveKey(wanbindMainReply), false);

let pppoeMainReply = callConfig('bm_pppoe', 'pppoe');

check('bm_pppoe/pppoe answers its one section', length(pppoeMainReply.sections), 1);
check('bm_pppoe/pppoe carries no password or username', hasSensitiveKey(pppoeMainReply), false);

let poolReply = callConfig('bm_pppoe', 'pool');

check('bm_pppoe/pool answers all three pools', length(poolReply.sections), 3);
check('and carries no password or username anywhere', hasSensitiveKey(poolReply), false);
check('poolA has a password', sectionNamed(poolReply.sections, 'poolA').hasPassword, true);
check('poolB has a password', sectionNamed(poolReply.sections, 'poolB').hasPassword, true);
check('poolC has none', sectionNamed(poolReply.sections, 'poolC').hasPassword, false);
check('username is stripped from poolA all the same',
	exists(sectionNamed(poolReply.sections, 'poolA').options, 'username'), false);
check('and from poolB', exists(sectionNamed(poolReply.sections, 'poolB').options, 'username'), false);
check('and from poolC, which never carried one', exists(sectionNamed(poolReply.sections, 'poolC').options, 'username'), false);

let directRefusal = callConfig('bm_wanbind', 'direct');

check('bm_wanbind/direct is refused type-not-allowed', reasonOf(directRefusal), 'type-not-allowed');
check('the refusal echoes the package', directRefusal.package, 'bm_wanbind');
check('and the type', directRefusal.type, 'direct');

let memberRefusal = callConfig('bm_pppoe', 'member');

check('bm_pppoe/member is refused the same way', reasonOf(memberRefusal), 'type-not-allowed');

let nonStringRefusal = callConfig('bm_wanbind', 5);

check('a non-string type is refused the same way', reasonOf(nonStringRefusal), 'type-not-allowed');
check('and the type is echoed empty because it was not a string', nonStringRefusal.type, '');
check('the package is still echoed, because it WAS a string', nonStringRefusal.package, 'bm_wanbind');

// ------------------------------------------------- 7. the 5000-direct proof

resetCounters();

let instanceReply = callConfig('bm_wanbind', 'instance');

check('only the instance sections were converted, not the 5000 direct ones', conversions(), 3);
check('bm_wanbind/instance carries no password or username', hasSensitiveKey(instanceReply), false);

resetCounters();
callConfig('bm_wanbind', 'direct');

check('the refused direct call converts nothing', conversions(), 0);
check('and reads no whole package either', packageReadsOf('bm_wanbind'), 0);

// -------------------------------------------------------- 8. a fresh cursor

staleCursors(true);

let beforeExternalWrite = callConfig('bm_wanbind', 'instance');
let lanBefore = sectionNamed(beforeExternalWrite.sections, 'inst0').options.lan;

check('inst0 starts on the seeded lan', lanBefore, 'lan');

let external = cursor();

external.set('bm_wanbind', 'inst0', 'lan', 'lan2');
external.commit('bm_wanbind');

let afterExternalWrite = callConfig('bm_wanbind', 'instance');
let lanAfter = sectionNamed(afterExternalWrite.sections, 'inst0').options.lan;

check('a fresh cursor per call sees a write made between two calls', lanAfter, 'lan2');

staleCursors(false);

// ------------------------------------------------------------ 9b. read:false

fault('cursor', true);

let unreadable = callConfig('bm_agent', 'agent');

check('read is false when uci will not answer', unreadable.read, false);
check('and sections is empty rather than absent', length(unreadable.sections), 0);

fault('cursor', false);

// ------------------------------------------------------- 10. over the budget

for (let i = 0; i < 3000; i++) {
	let name = sprintf('big%04d', i);
	let filler = '';

	for (let j = 0; j < 200; j++)
		filler += 'x';

	store.set('bm_wanbind', name, 'instance');
	store.set('bm_wanbind', name, 'lan', 'lan');
	store.set('bm_wanbind', name, 'note', filler);
}

let overBudget = callConfig('bm_wanbind', 'instance');

check('an over-budget reply is refused rather than sent whole', overBudget.ok, false);
check('with the reason paging names', reasonOf(overBudget), 'page-too-large');
check('a positive hint', (type(overBudget.limitHint) == 'int' && overBudget.limitHint > 0), true);
check('and no sections in a refusal', exists(overBudget, 'sections'), false);

// ============================================================= the fixture

printf('bm-fixture replies-status %J\n', recordReply(null));

report();
