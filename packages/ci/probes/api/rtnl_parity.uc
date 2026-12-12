// One router, two backends, byte for byte. §4.10's parity claim.
//
// The whole value of a native accelerator is that swapping it in changes
// NOTHING a caller can see. That is not a thing to find out on the day a
// shared object arrives - by then three api files and every controller above
// them are written against whichever backend the author happened to be
// running. So this probe drives ONE scenario through `bm.api.rtnl` twice: once
// with `bm.api.fast` finding no module (`available:false`, the ucode road that
// ships today) and once with it holding `packages/ci/fakes/bmfast.uc`, and
// diffs the two answers with `%J`. Any difference at all is a finding, not a
// rounding.
//
// THE SCENARIO is the router `probes/wanbind-direct.uc:101-112` is written
// against - two LANs in space outside RFC 1918 (public on the real router) and four uplinks, one of which
// has no routing table of its own - plus five hundred one-to-one binding rules
// built from `fakes/scale.uc`'s address and table generators, netifd's own
// three rules per routed interface, the kernel's three, one pair of rules that
// share a sort key and differ only in `fwmark`, and three strangers at
// priorities of three different digit widths. The last two groups are there
// because of what a scenario without them cannot tell: the sort key is not an
// identity (`bm/api/rtnl_rules.uc:555-567`), so a backend that kept one row
// per key would answer a shorter list; and the key is zero-padded so that a
// lexical sort answers numerically (`:528-541`), which a fixture whose every
// priority has the same digit count cannot notice the loss of. Both were found
// by planting exactly those mutations and watching the probe stay green.
//
// A PARITY ROW ONLY MEANS ANYTHING IF THE TWO ROADS WERE DIFFERENT ROADS, and
// that is not something a returned value can say. `api/rtnl.native(name)`
// answers null for a name the module does not carry and the facade then walks
// the ucode arm in SILENCE (`bm/api/rtnl.uc:119-126`, the arms at `:171-249`),
// so a twin missing one export turns that member's diff into ucode against
// ucode - identical by construction, green for ever. Measured, by renaming one
// export at a time in `fakes/bmfast.uc`: `addrs4`, `routes4`, `routeReplace`,
// `apply` and `routeRemove` all left this probe AND `probes/api/rtnl.uc` green,
// and only `rules4`, `verifyPresent` and `usable` were caught - by the rule
// dump count, not by a diff. So every read here is now costed against the
// accelerator's own read ledger and every write against its write ledger
// (`fakes/bmfast.uc`'s `readCounts`/`writeCounts`), and the ucode backend's
// dump counter is zeroed before the native pass and asserted to be still zero
// after it. A row that agrees is worth what the ledger beside it is worth.
//
// AND `same()` IS ITSELF ASSERTED, on two values that differ, because it is the
// mechanism behind more than thirty of the rows below: degrading it to compare
// lengths left the whole file green while five hundred rules could be
// reordered freely.
//
// WHAT PARITY HERE IS AND IS NOT EVIDENCE FOR (the D47 rule). Both backends
// read ONE fake kernel and ONE fake filesystem, so a difference in what the
// KERNEL or the FILE answers the two of them can never appear here - a real
// `bmfast.so` parsing netlink attributes in C could disagree with the ucode
// module about a field and this probe would be silent about it. Two more the
// scenario cannot reach, both recorded in `fakes/bmfast.uc`'s own header:
// `routeReplace`'s FAILURE road, because `fakes/rtnl.uc`'s `addRoute` takes
// every write and `setDropAdds` reaches rules only; and the DIAGNOSTICS either
// backend writes, because ABI 1 hands a shared object no logger and the twin
// is silent where the ucode backend says a sentence into `logread`. What this
// file does settle is the rest: that the seam `bm/api/rtnl.uc:119-126` switches
// on is complete AND taken, that the record shapes and the comparator-free
// order are the same on both roads, that the writes leave the kernel in the
// same state, and that the answers are the same STRING and not merely the same
// shape.
//
// ONE DIRECTION OF THE TEETH IS UNPROVEN BY CONSTRUCTION. Every case in
// `packages/ci/teeth/api-fast-parity.json` mutates `bm/version.uc`,
// `api/fast.uc`, `fakes/bmfast.uc` or this file - never the ucode backend,
// because those files belong to other tasks and `scripts/teeth.mjs` edits the
// file it mutates in a tree five tasks share. `same()` is symmetric, so a
// mutation on the ucode side reds the identical row; that is an argument and
// not a measurement, and it is written here rather than left to be assumed.
//
// AND ONE THING THIS PROBE IS ITSELF EVIDENCE FOR, which is worth saying
// because it looks like a hole: `fakes/bmfast.uc` sits on the search path
// `require` reads (`scripts/check-ucode.sh:177` and `:311`), and `require('bmfast')`
// still does not find it - `uc_require_ucode` compiles a file as a PROGRAM
// (`ucode-src/lib.c:2686-2720`) and `export` is only legal at the top of a
// module, so the fake raises a syntax error and `api/fast` reports it as no
// module. The first section below asserts exactly that, because it is what
// keeps every other probe in this tree on the ucode road.

import { BMFAST_ABI } from 'bm.version';

import * as rtnl from 'bm.api.rtnl';
import * as fast from 'bm.api.fast';
import * as fsApi from 'bm.api.fs';
import * as uci from 'bm.api.uci';
import * as proc from 'bm.api.proc';
import * as dnsmasq from 'bm.api.dnsmasq';
import * as log from 'bm.lib.log';

import * as store from 'fs';
import * as kernel from 'rtnl';
import * as kernelLinks from 'rtnl_links';
import * as scale from 'scale';
import * as procFixture from 'proc';
import * as fakeUci from 'uci';
import * as bmfast from 'bmfast';

import { check, report, says } from 'probe';
import { isRefusal, reasonOf } from 'bm.lib.errors';

log.capture();

const C = kernel.const;

// ============================================================ the handshake

check('the facade attaches the fake kernel', rtnl.attach({ rtnl: kernel }), true);

// `links()` and `leases()` are the two seam members whose constructors are
// `api/proc` and `api/dnsmasq` rather than `api/rtnl` [B12], and both of those
// read files: one `/proc/net/dev` and one lease file whose path `api/uci`
// resolves. So this probe wires the store and the cursor as well as the kernel.
check('api/fs attaches to the in-memory filesystem', fsApi.attach({ fs: store }), true);
check('and api/uci to the store api/dnsmasq resolves the lease path through',
	uci.attach({ uci: fakeUci }), true);
check('bm/version.uc exports the ABI constant api/fast imports', BMFAST_ABI, 1);

// The `require` road, unchanged by the fake's arrival - see the header.
check('require() still finds no bmfast, with fakes/bmfast.uc on its search path',
	fast.load().available, false);
says('and the reason names the module it did not find', fast.load().reason, /no bmfast module/);
says('because the native shared object is absent from the expected path',
	fast.load().reason, /bmfast.so is absent or unread/);
check('so the facade answers the ucode backend', rtnl.backend(), 'ucode');

// ------------------------------------------------------- the abi comparison

// The `type(deps) != 'object'` guard is not decorative and this is the
// argument for it: with the guard deleted, `attach('bmfast')` reaches
// `deps.bmfast` on a STRING, which the pinned build answers with "Reference
// error: left-hand side expression is not an array or object" - measured by
// planting exactly that deletion, where the probe did not red, it DIED. §4's
// first convention says an api file never raises across the boundary, and
// this line is where that is true of `fast`.
check('attach refuses anything that is not a dependency object', fast.attach('bmfast'), false);
says('and says nothing was swapped', log.find(/fast.attach refused/), /nothing was swapped/);

// AND A `bmfast` KEY HOLDING SOMETHING THAT IS NOT A MODULE, which used to be
// dropped in silence behind a `true`: the caller was told the swap had worked
// and then walked the `require` road, with a `reason` naming a module that was
// missing rather than the handover that was wrong. There is no road from a
// string to a `version()`, so this cannot reach `load()`'s own refusals and is
// not the fake screen `attach`'s header refuses to put up.
check('a bmfast that is not a module at all is refused, not dropped',
	fast.attach({ bmfast: 'bmfast.so' }), false);
says('naming what it was handed instead', log.find(/handed over as a/), /handed over as a string/);
check('and nothing was swapped, so the require road is still the one taken',
	fast.refresh().available, false);

bmfast.setAbi(2);
check('a module can be handed over directly', fast.attach({ bmfast: bmfast }), true);

let wrongAbi = fast.refresh();

check('AN ACCELERATOR OF THE WRONG ABI IS REFUSED, not used', wrongAbi.available, false);
check('and the refusal is a policy refusal, so it carries a reason and not a null',
	length(wrongAbi.reason) > 0, true);
says('naming both numbers', wrongAbi.reason, /claims abi 2, not 1/);
check('the abi reported is the one the module CLAIMED, not 0 - 0 means none was read',
	wrongAbi.abi, 2);
check('and the facade stays on the ucode road', rtnl.backend(), 'ucode');

let refusedReport = fast.report();

check('report() carries the claimed abi too', refusedReport.abi, 2);
check('AND NO MODULE HANDLE - a bus reply is JSON and a C resource is not',
	exists(refusedReport, 'mod'), false);

// A module that cannot say what it is at all, and one that dies being asked.
// Both are `{available:false, reason}` and neither is a null.
//
// THE HANDOVER AND THE REFUSAL ARE TWO ASSERTIONS, not one `&&`. Written as
// `attach(...) && refresh().available` the pair is satisfied by an `attach`
// that answers false - so a broken handover would pass an assertion whose
// whole subject is what happens AFTER a successful one.
check('a module with no handshake at all is handed over', fast.attach({ bmfast: { rules4: function() { return null; } } }), true);
check('and refused by load(), which is where that decision belongs',
	fast.refresh().available, false);
says('and the refusal says which two calls were missing',
	fast.refresh().reason, /answers no version\(\)\/features\(\)/);

fast.attach({ bmfast: {
	version: function() { die('this module is broken'); },
	features: function() { return []; }
} });

says('a module that dies while being asked what it is is refused, not propagated',
	fast.refresh().reason, /raised while being asked what it is/);

fast.attach({ bmfast: { version: function() { return 'one'; }, features: function() { return []; } } });

says('a version() that answers no object reads as abi 0, and 0 is not the abi either',
	fast.refresh().reason, /claims abi 0, not 1/);

// A `features()` that answers something a caller cannot iterate. `load()`'s
// `(type(list) == 'array') ? list : []` is the whole of the promise the report
// shape makes, and until this assertion existed the only module in the tree
// that reached it always answered an array.
fast.attach({ bmfast: {
	version: function() { return { abi: BMFAST_ABI }; },
	features: function() { return 'rules4,routes4'; }
} });

let listed = fast.refresh();

check('a module whose features() answers no array is still accepted', listed.available, true);
check('and the list a caller iterates is an array whatever it answered', type(listed.features), 'array');
check('an empty one, because a string is not a shorter feature list', length(listed.features), 0);

bmfast.setAbi(1);

// ATTACH INVALIDATES THE CACHE, and the assertion has to be made WITHOUT
// `refresh()` or it proves nothing: every other handover in this file is
// followed by a `refresh()`, which clears the cache itself, so deleting
// `attach`'s own `cached = null` left the whole probe green.
fast.attach({ bmfast: bmfast });

check('attach() alone puts the next load() on the new module - no refresh needed',
	fast.load().available, true);
check('AND load() ANSWERS A HANDLE A CALLER CAN CALL, not just a label',
	type(fast.load().mod), 'object');

fast.attach({});
fast.refresh();

// ============================================================= the scenario
//
// `probes/wanbind-direct.uc:101-112`'s router, verbatim in shape: `lan` carries
// a routing table of its own (unusual, legal, and what makes a classifier
// load-bearing), `LAN_WIRED` carries none, and `WAN3` is up and healthy with
// no table - so a rule aimed at it would find an empty table and fall through
// to main.

function lanEntry(name, device, addr, table) {
	return { name: name, device: device, addr: addr, table: table, mask: 24 };
}

const ROUTER = [
	lanEntry('lan', 'eth1', '192.0.2.1', 10004),
	lanEntry('LAN_WIRED', 'eth0', '198.51.100.1', 0),
	lanEntry('WAN0', 'eth2', '203.0.113.10', 10000),
	lanEntry('WAN1', 'eth3', '203.0.113.20', 10001),
	lanEntry('WAN2', 'eth4', '203.0.113.30', 10002),
	lanEntry('WAN3', 'eth5', '203.0.113.40', 0)
];

/** The netifd dump shape `fakes/scale.netifdRules()` reads: it wants an
 * `ip4table` string and an `ipv4-address` list, and skips an interface with
 * neither - which is what leaves `LAN_WIRED` and `WAN3` without rules. */
function netifdShape(one) {
	let entry = {
		interface: one.name,
		device: one.device,
		l3_device: one.device,
		up: true,
		'ipv4-address': [ { address: one.addr, mask: one.mask } ]
	};

	if (one.table)
		entry.ip4table = sprintf('%d', one.table);

	return entry;
}

function netifdDump() {
	let out = [];

	for (let one in ROUTER)
		push(out, netifdShape(one));

	return out;
}

/**
 * Five hundred one-to-one binding rules, spread over the four uplinks by
 * `fakes/scale.uc`'s own generators - `clientAddress` walks four LANs and
 * `wanTable` is the pool's first table plus the slot.
 *
 * Every fourth one is aimed at a table no interface in this router uses
 * (10003), which is not a mistake: a rule pointing at an empty table does not
 * fail, it falls through to main, and a backend that quietly dropped rules it
 * could not resolve would be indistinguishable from one that kept them by
 * every reading except a count.
 */
function bindingRules() {
	let out = [];

	for (let i = 0; i < 500; i++) {
		push(out, {
			priority: 19000 + i,
			src: scale.clientAddress(i) + '/32',
			table: scale.wanTable(i % 4),
			action: 1
		});
	}

	return out;
}

/** Two rules that share a sort key and differ only in `fwmark` - the shape a
 * `byKey[k] = one` map silently loses one of. */
function twinRules() {
	return [
		{ priority: 17000, src: '10.9.0.5/32', table: 10000, action: 1, fwmark: 1 },
		{ priority: 17000, src: '10.9.0.5/32', table: 10000, action: 1, fwmark: 2 }
	];
}

/**
 * Three rules at priorities of THREE DIFFERENT DIGIT WIDTHS, and they are here
 * for a reason that took a red-then-green run to find.
 *
 * Both backends order rules on a zero-padded string key with no comparator
 * (`bm/api/rtnl_rules.uc:528-541`), and the padding is the whole of what makes
 * a lexical sort answer numerically. Without these three, every priority in
 * this scenario is 0 or a five-digit number - 10000, 17000, 19xxx, 20000,
 * 32766, 90000 - and a lexical sort of five-digit strings IS the numeric
 * order. So the padding could be deleted from either backend and nothing here
 * noticed: the case that plants exactly that mutation went green three times
 * out of three before this function existed.
 *
 * 9, 900 and 9000 are what a router actually carries - a hand-written `ip rule
 * add ... pref 9`, another package's rules a few hundred up - and unpadded
 * they sort after every five-digit priority in the fixture, which is as far
 * from the right answer as this scenario can get.
 */
function strangerRules() {
	return [
		{ priority: 9, src: '192.0.2.9/32', table: 254, action: 1 },
		{ priority: 900, src: '192.0.2.90/32', table: 254, action: 1 },
		{ priority: 9000, src: '192.0.2.99/32', table: 10000, action: 1 }
	];
}

function scenarioRules() {
	let out = [];

	for (let one in scale.kernelRules())
		push(out, one);

	for (let one in scale.netifdRules(netifdDump()))
		push(out, one);

	for (let one in bindingRules())
		push(out, one);

	for (let one in twinRules())
		push(out, one);

	for (let one in strangerRules())
		push(out, one);

	return out;
}

/** One default route per routing table, plus the connected routes of the four
 * uplinks in main - enough for `tables()`, `table()` and `defaultDevices()` to
 * have something to disagree about. */
function scenarioRoutes() {
	let out = [
		{ table: 254, dst: '', oif: 'eth2', gateway: '203.0.113.1', type: 1, scope: 0 },
		{ table: 254, dst: '192.0.2.0/24', oif: 'eth1', gateway: '', type: 1, scope: 253 },
		{ table: 254, dst: '198.51.100.0/24', oif: 'eth0', gateway: '', type: 1, scope: 253 }
	];

	for (let one in ROUTER) {
		if (!one.table)
			continue;

		push(out, { table: one.table, dst: '0.0.0.0/0', oif: one.device,
			gateway: '203.0.113.1', type: 1, scope: 0 });
		push(out, { table: one.table, dst: sprintf('%s/24', one.addr), oif: one.device,
			gateway: '', type: 1, scope: 253 });
	}

	return out;
}

function seedScenario() {
	kernel.setRules(scenarioRules());
	kernel.setRoutes(scenarioRoutes());

	let links = [];
	let addrs = [];

	for (let one in ROUTER) {
		push(links, kernelLinks.linkEntry(one.device, { mtu: 1500 }));
		push(addrs, kernelLinks.addrEntry(one.device, sprintf('%s/%d', one.addr, one.mask)));
	}

	// One device that is present and down, with no address at all: the state a
	// WAN with an unplugged cable is in, and the one a family-filtered link
	// dump would hide.
	push(links, kernelLinks.linkEntry('eth6', { up: false }));

	// ONE ADDRESS WHOSE `flags` IS THE NOTIFY SHAPE, `[flags, mask]` - eight
	// bytes covering `ifa_flags` AND `ifa_change`, which is what `DT_FLAGS`
	// reads (`ucode-src/lib/rtnl.c:3220-3236`) - rather than the int a dump
	// carries. Both backends have a `flagsOf` with a branch for it and neither
	// branch was reached by anything: `fakes/rtnl_links.uc:99-109` hard-codes
	// `flags: 0`, so this row is hand-built rather than asked of the builder.
	push(addrs, { family: 2, flags: [ 128, 255 ], scope: 0, dev: 'eth1', address: '192.0.2.2/24' });

	kernelLinks.setLinks(links);
	kernelLinks.setAddrs(addrs);
}

seedScenario();

check('the scenario is on the kernel: 3 kernel + 12 netifd + 500 bindings + 2 twins + 3 strangers',
	length(kernel.kernelRules()), 520);
check('and six interfaces plus one that is down', length(kernelLinks.kernelLinks()), 7);

// ======================================================== reading both roads

// The keys `diff()` and `verifyPresent()` are asked about: two rules the
// router holds, one it does not, in `keyOf`'s own spelling
// (`bm/api/rtnl_rules.uc:465-471`, `pref|cidr|dst|table`).
const WANTED_KEYS = [
	sprintf('19000|%s/32||%d', scale.clientAddress(0), scale.wanTable(0)),
	sprintf('19001|%s/32||%d', scale.clientAddress(1), scale.wanTable(1)),
	'19999|10.9.9.9/32||10000'
];

const WANTED_RECORDS = [
	{ pref: 19000, cidr: scale.clientAddress(0) + '/32', dst: '', table: scale.wanTable(0) },
	{ pref: 19999, cidr: '10.9.9.9/32', dst: '', table: 10000 },
	{ pref: 90000, cidr: '', dst: '', table: 10004 }
];

/**
 * Every question §4.9's seam answers, asked off one snapshot of each handle.
 *
 * `rtnl.rules()`, `allRules()`, `destRules()`, `routes()`, `routeDestination()`
 * and the two dumps are deliberately NOT here: `bm/api/rtnl.uc:149-158` says
 * they are the ucode backend's own readers rather than seam members, and a
 * native backend that answered them would be answering a question the seam
 * never asked. This diffs the seam list and not that one.
 */
function readSeam() {
	let rules = rtnl.rules4();
	let routes = rtnl.routes4();
	let addrs = rtnl.addrs4();

	return {
		usable: rtnl.usable(),
		ruleCount: rules.count(),
		ruleAll: rules.all(),
		rulePage: rules.page(100, 25, null),
		ruleFiltered: rules.page(0, 10, '10.9.2.'),
		ruleBand: rules.band(19000, 19010),
		ruleFind: rules.find(17000),
		ruleBySrc: rules.bySrc(scale.clientAddress(7) + '/32'),
		ruleBareYes: rules.hasBare(90000, 10004),
		ruleBareNo: rules.hasBare(19000, 10000),
		ruleDiffBanded: rules.diff(WANTED_KEYS, 19000, 19999),
		ruleDiffWhole: rules.diff(WANTED_KEYS),
		routeTables: routes.tables(),
		routeAll: routes.all(),
		routeTable: routes.table(10000),
		routePage: routes.page(254, 1, 3),
		routeDefaults: routes.defaultDevices(10001),
		addrCount: addrs.count(),
		addrAll: addrs.all(),
		addrByDev: addrs.byDev('eth2'),
		addrByIfindexInt: addrs.byIfindex(3),
		addrByIfindexName: addrs.byIfindex('eth3'),
		addrByIp: addrs.byIp('203.0.113.20/24'),
		addrNotify: addrs.byIp('192.0.2.2/24'),
		verify: rtnl.verifyPresent(WANTED_RECORDS)
	};
}

/** Where two `%J` strings first differ, so a failure names the byte instead of
 * printing sixty kilobytes of rules at somebody. Only ever called on the
 * failure road. */
function firstDifference(left, right) {
	let shorter = (length(left) < length(right)) ? length(left) : length(right);

	for (let i = 0; i < shorter; i++) {
		if (substr(left, i, 1) != substr(right, i, 1))
			return i;
	}

	return shorter;
}

/**
 * The comparator itself, split out from the assertion so that it can be asked
 * a question whose answer is FALSE.
 *
 * `same()` below is the mechanism behind more than thirty of this file's
 * assertions and every one of them is called with values that agree, so a
 * degraded comparator is invisible from inside a green run: replacing
 * `left == right` with `length(left) == length(right)` left the whole probe
 * green while a reordering of five hundred rules stopped being detectable.
 * Nothing but a negative control can see that, and a negative control cannot
 * be written against a function that counts its own failures - hence two
 * functions.
 */
function sameText(left, right) {
	return left == right;
}

/**
 * The assertion this whole file is built around: two answers, one string each,
 * compared byte for byte.
 *
 * It asserts on the word `identical` rather than on the values themselves for
 * one practical reason - `check()` prints what it compared, and a passing
 * comparison of five hundred rules would put sixty kilobytes into the probe's
 * output twice per assertion, which is unreadable and (`probes/api/rtnl.uc`'s
 * own header) far past the buffer boundary that makes an assertion quotable by
 * `scripts/teeth.mjs`. The failure road prints the offset and sixty characters
 * either side, which is what a reader actually needs.
 */
function same(what, ucodeAnswer, nativeAnswer) {
	let left = sprintf('%J', ucodeAnswer);
	let right = sprintf('%J', nativeAnswer);

	if (sameText(left, right))
		return check(what, 'identical', 'identical');

	let at = firstDifference(left, right);

	return check(what, sprintf('differ at byte %d: ucode %s / bmfast %s',
		at, substr(left, at, 60), substr(right, at, 60)), 'identical');
}

// ------------------------------------------------ the comparator's own control
//
// Two rows, and they are the cheapest thing in this file that is load bearing:
// without them every parity assertion below is conditional on a comparator
// nothing has ever seen answer no.

check('THE DIFF CAN TELL TWO ANSWERS APART - same length, different bytes',
	sameText(sprintf('%J', [ 1, 2 ]), sprintf('%J', [ 2, 1 ])), false);
check('and two identical ones the same', sameText(sprintf('%J', [ 1, 2 ]), sprintf('%J', [ 1, 2 ])), true);
check('and the failure road names the byte rather than printing the rules',
	firstDifference('abc', 'abd'), 2);

fast.attach({});
fast.refresh();
rtnl.resetRuleDumps();

check('with nothing attached the facade is on the ucode road', rtnl.backend(), 'ucode');

let ucodeSeam = readSeam();
let ucodeDumps = rtnl.ruleDumpsMade();

bmfast.reset();
fast.attach({ bmfast: bmfast });

let armed = fast.refresh();

check('WITH THE ACCELERATOR ATTACHED THE SAME FACADE ANSWERS BMFAST', rtnl.backend(), 'bmfast');
check('and load() says so', armed.available, true);
check('with the abi it was accepted on', armed.abi, BMFAST_ABI);
check('and a handle a caller can actually call, not just an available flag',
	type(armed.mod), 'object');
check('and the feature list a caller can iterate', length(armed.features), 10);

// The ucode backend's own counter is zeroed HERE, before the native pass, so
// that the assertions after it can say the ucode road was not walked at all.
rtnl.resetRuleDumps();

let nativeSeam = readSeam();

// -------------------------------------------------------------- the diffs

same('usable()', ucodeSeam.usable, nativeSeam.usable);
same('rules4().count() over 520 rules', ucodeSeam.ruleCount, nativeSeam.ruleCount);
same('rules4().all() - every rule, in the comparator-free order', ucodeSeam.ruleAll, nativeSeam.ruleAll);
same('rules4().page(100, 25) - rows, offset and total', ucodeSeam.rulePage, nativeSeam.rulePage);
same('rules4().page filtered on a selector substring', ucodeSeam.ruleFiltered, nativeSeam.ruleFiltered);
same('rules4().band(19000, 19010)', ucodeSeam.ruleBand, nativeSeam.ruleBand);
same('rules4().find(17000) - BOTH rules at one priority, not one',
	ucodeSeam.ruleFind, nativeSeam.ruleFind);
same('rules4().bySrc()', ucodeSeam.ruleBySrc, nativeSeam.ruleBySrc);
same('rules4().hasBare() on netifd\'s selector-less rule', ucodeSeam.ruleBareYes, nativeSeam.ruleBareYes);
same('rules4().hasBare() where the rule has a selector', ucodeSeam.ruleBareNo, nativeSeam.ruleBareNo);
same('rules4().diff() banded - missing and extra', ucodeSeam.ruleDiffBanded, nativeSeam.ruleDiffBanded);
same('rules4().diff() unbanded, which names every rule on the router',
	ucodeSeam.ruleDiffWhole, nativeSeam.ruleDiffWhole);
same('routes4().tables()', ucodeSeam.routeTables, nativeSeam.routeTables);
same('routes4().all()', ucodeSeam.routeAll, nativeSeam.routeAll);
same('routes4().table(10000)', ucodeSeam.routeTable, nativeSeam.routeTable);
same('routes4().page(254, 1, 3)', ucodeSeam.routePage, nativeSeam.routePage);
same('routes4().defaultDevices() - read off oif, never dev', ucodeSeam.routeDefaults, nativeSeam.routeDefaults);
same('addrs4().count()', ucodeSeam.addrCount, nativeSeam.addrCount);
same('addrs4().all()', ucodeSeam.addrAll, nativeSeam.addrAll);
same('addrs4().byDev()', ucodeSeam.addrByDev, nativeSeam.addrByDev);

// NEITHER BACKEND SEES AN IFINDEX, so both have to REFUSE an int - and since
// `packages/docs/layers.md#anchor:api-answers` a refusal is `{ok:false,
// reason}` and not a null, on both roads or the seam is not one seam. The row
// below is the parity claim; the two under it hold the ucode road
// (`api/rtnl_links.uc:389-401`) to the contract on its own, so that a green
// parity row can never again mean "both answer null".
same('addrs4().byIfindex(int) - REFUSED on both roads, because neither backend sees an ifindex',
	ucodeSeam.addrByIfindexInt, nativeSeam.addrByIfindexInt);
check('and the refusal is a shape on the ucode road, never a null the socket could also answer',
	isRefusal(ucodeSeam.addrByIfindexInt), true);
says('naming the reason no retry will ever change', reasonOf(ucodeSeam.addrByIfindexInt), /^no-ifindex$/);
same('addrs4().byIfindex(name)', ucodeSeam.addrByIfindexName, nativeSeam.addrByIfindexName);
same('addrs4().byIp() - matched on the address half, mask and all',
	ucodeSeam.addrByIp, nativeSeam.addrByIp);
same('addrs4() over an address whose flags arrived in the NOTIFY shape, [flags, mask]',
	ucodeSeam.addrNotify, nativeSeam.addrNotify);
check('and the array was read as its first element on the ucode road',
	ucodeSeam.addrNotify[0].flags, 128);
check('which is where a backend reading the pair as an int would answer 0 instead',
	nativeSeam.addrNotify[0].flags, 128);
same('verifyPresent() - read, present and missing', ucodeSeam.verify, nativeSeam.verify);

// ------------------------------------------- and the road each one was on
//
// EVERY PARITY ROW ABOVE IS CONDITIONAL ON THIS BLOCK, which is the finding
// that made it exist. `api/rtnl.native(name)` answers null for a name the
// module does not carry and the facade then walks the ucode arm in SILENCE
// (`api/rtnl.uc:119-126`, the arms at `:171-249`) - so a twin missing one
// export makes that member's `same()` row compare ucode with ucode and agree
// by construction. Measured: renaming `addrs4`, `routes4`, `routeReplace`,
// `apply` or `routeRemove` in `fakes/bmfast.uc` left this probe AND
// `probes/api/rtnl.uc` green, and only `rules4`, `verifyPresent` and `usable`
// were caught, by the rule-dump count alone.
//
// The two ledgers close it: what the accelerator was asked for, and what the
// ucode backend was not.
check('the ucode road asked for three rule dumps', ucodeDumps, 3);

let ledger = bmfast.readCounts();

check('AND THE ACCELERATOR ASKED FOR EXACTLY THE SAME NUMBER', ledger.rule, 3);
check('AND THE UCODE BACKEND WAS NOT ASKED ONCE while the accelerator was on',
	rtnl.ruleDumpsMade(), 0);
check('routes4() went down the native road too - one route dump, not none', ledger.route, 1);
check('and addrs4() - one address dump', ledger.addr, 1);
same('THE WHOLE READ LEDGER AND NOT JUST THE RULE HALF - what one pass costs',
	{ rule: 3, route: 1, addr: 1, netdev: 0, lease: 0 }, ledger);

// A refused dump is a null on both roads, and it is the one answer a caller
// must not read as "this router has no rules".
//
// `verifyPresent` IS ASKED HERE AND NOT ONLY ABOVE, because its whole reason
// for carrying a `read` flag is this case: a caller that read `{read:false}`
// as "every rule is missing" would delete and rewrite a router's whole rule
// set off a socket that was merely silent. A twin answering `read:true` for a
// dump that failed survived the entire tree until this row existed.
kernel.setRulesReadable(false);

let nativeRefused = { rules: rtnl.rules4(), usable: rtnl.usable(), verify: rtnl.verifyPresent(WANTED_RECORDS) };

check('the accelerator answers null for a dump the kernel refused', nativeRefused.rules, null);
check('and false for usable()', nativeRefused.usable, false);
check('and read:false for verifyPresent, which is not the same as "all missing"',
	nativeRefused.verify.read, false);
check('so it counts nothing present', length(nativeRefused.verify.present), 0);
check('and nothing missing either', length(nativeRefused.verify.missing), 0);

fast.attach({});
fast.refresh();

let ucodeRefused = { rules: rtnl.rules4(), usable: rtnl.usable(), verify: rtnl.verifyPresent(WANTED_RECORDS) };

check('and so does the ucode backend', ucodeRefused.rules, null);
check('with the same false', ucodeRefused.usable, false);
same('AND THE SAME REFUSED VERIFY - read, present and missing', ucodeRefused.verify, nativeRefused.verify);

kernel.setRulesReadable(true);

// ========================================================= writing both roads
//
// A read that agrees and a write that does not is the worse of the two faults:
// the answers match on the pass that wrote nothing and the router diverges on
// the pass that did. So each batch runs from the SAME seeded kernel on each
// road, and both the returned errno list and the kernel's own witness are
// diffed.

const OPS = [
	[ 'add', 'src', 21000, '10.9.0.99/32', 10000 ],
	[ 'add', 'src', 21000, '10.9.0.99/32', 10000 ],
	[ 'add', 'dst', 21001, '10.9.1.0/24', 10001 ],
	[ 'del', 'src', 21000, '10.9.0.99/32', 10000 ],
	[ 'del', 'src', 29999, '10.9.0.98/32', 10000 ],
	[ 'sideways', 'src', 21002, '10.9.0.97/32', 10000 ]
];

const ROUTE = { table: 10001, dst: '198.51.100.0/24', oif: 'eth3', gateway: '203.0.113.1', kind: 1 };

function runWrites() {
	seedScenario();

	let codes = rtnl.apply(OPS);
	let replaced = rtnl.routeReplace(ROUTE);
	let removed = rtnl.routeRemove({ table: 10001, dst: '198.51.100.0/24', oif: 'eth3' });
	let missing = rtnl.routeRemove({ table: 10001, dst: '192.0.2.0/24', oif: 'eth3' });

	// The scope trap, and it needs a LINK-SCOPED route to bite at all: an
	// unspecified `rtm_scope` is 0, which is RT_SCOPE_UNIVERSE and a real
	// value the kernel compares against, so a delete that forgot to force
	// RT_SCOPE_NOWHERE matches a route the caller wrote and misses every
	// connected one - ENOENT for a route that is still there. Both backends
	// have to force it, and a scenario carrying only unscoped routes cannot
	// tell whether either of them does.
	let connected = rtnl.routeRemove({ table: 254, dst: '192.0.2.0/24', oif: 'eth1' });

	return {
		codes: codes,
		replaced: replaced,
		removed: removed,
		missing: missing,
		connected: connected,
		rules: kernel.kernelRules(),
		routes: kernel.kernelRoutes()
	};
}

fast.attach({});
fast.refresh();

let ucodeWrites = runWrites();

bmfast.reset();
fast.attach({ bmfast: bmfast });
fast.refresh();

let nativeWrites = runWrites();
let sent = bmfast.writeCounts();

check('apply() answered one code per op', length(ucodeWrites.codes), 6);
check('the second add of one rule is EEXIST', ucodeWrites.codes[1], 17);
check('a delete of a rule that is not there is ENOENT', ucodeWrites.codes[4], 2);
check('and an op neither backend can read is -1, without touching the socket',
	ucodeWrites.codes[5], -1);

same('apply() - the whole errno list, in the order the ops were given',
	ucodeWrites.codes, nativeWrites.codes);
same('AND THE KERNEL HOLDS THE SAME RULES AFTERWARDS', ucodeWrites.rules, nativeWrites.rules);
same('routeReplace()', ucodeWrites.replaced, nativeWrites.replaced);
same('routeRemove()', ucodeWrites.removed, nativeWrites.removed);
same('routeRemove() of a route that is not there', ucodeWrites.missing, nativeWrites.missing);
same('routeRemove() of a LINK-SCOPED route - the RT_SCOPE_NOWHERE trap',
	ucodeWrites.connected, nativeWrites.connected);
same('and the kernel holds the same routes afterwards', ucodeWrites.routes, nativeWrites.routes);

check('the replace landed and the remove took it away again', ucodeWrites.removed, true);
check('and removing what was never there is false, not a raise', ucodeWrites.missing, false);
check('a connected route comes out too, because the delete forces scope 255',
	ucodeWrites.connected, true);

// AND THE WRITES WENT DOWN THE NATIVE ROAD, which the four rows above cannot
// say: `apply`, `routeReplace` and `routeRemove` all fall back to ucode in
// silence when the module does not carry them, and a fallback answers the same
// bytes and leaves the same kernel behind. The write ledger is the only witness.
same('THE ACCELERATOR SENT EVERY WRITE ITSELF - five rule messages and four route ones',
	{ rule: 5, route: 4 }, sent);
check('five and not six: the op neither backend can read never touches the socket',
	sent.rule, 5);

// ================================================== the two handed-off handles
//
// §4.9 keeps `links()` and `leases()` in the `bmfast` handle spec and has
// `api/proc` and `api/dnsmasq` construct their ucode twins [B12]. Both of
// those files now exist, so these two get exactly the treatment the other
// eight get: one scenario, driven through the API DOOR on each road, diffed
// with `%J`.
//
// THE EARLIER SHAPE OF THIS SECTION IS WHY THAT IS WORTH SAYING OUT LOUD. It
// called `bmfast.links()` and `bmfast.leases()` DIRECTLY and diffed them
// against `rtnl.dumpLinks()` and `bm.wanbind.leases.fromFile()` - neither of
// which is the constructor the seam actually feeds. Every row passed while the
// seam was broken in both places: `api/proc.links()` refused the twin's
// LinkSet outright, because it answered `{all, count, byDev}` over RTM_GETLINK
// attributes where §4.14 wants `{count, get, sumByPrefix, names}` over
// `/proc/net/dev`'s counters - so `links` was a FEATURES entry nothing could
// use - and `api/dnsmasq.leases()` accepted a LeaseSet whose `page()` answered
// `{rows, offset, total}` where the ucode road answers the rows themselves, so
// a caller swapping roads got a page of 3 where it asked for 50, with no error
// anywhere. A parity row that does not go through the door is a parity row
// about nothing.

// ------------------------------------------------------------------- links

store.seed('/proc/net/dev', procFixture.netdevText({
	'lo': { rxBytes: 100, rxPackets: 1, txBytes: 100, txPackets: 1 },
	'eth0': { rxBytes: 5000, rxPackets: 50, txBytes: 6000, txPackets: 60 },
	'eth1': { rxBytes: 7000, rxPackets: 70, txBytes: 8000, txPackets: 80 },
	'pppoe-a1': { rxBytes: 11, rxPackets: 1, txBytes: 22, txPackets: 2 },
	'pppoe-a2': { rxBytes: 33, rxPackets: 3, txBytes: 44, txPackets: 4 }
}));

/**
 * Every question §4.14's LinkSet answers, off ONE `api/proc.links()` handle -
 * which is the door, and which decides for itself whether to use the
 * accelerator `api/fast.load()` is holding.
 *
 * The two pool devices are why `sumByPrefix` is here with a real prefix: a sum
 * over `pppoe-` is the call `bm/pppoe`'s counters exist for, and a backend
 * that summed the whole router instead would agree with the other on every one
 * of the remaining rows.
 */
function readLinks() {
	let set = proc.links(fast.load());

	if (set === null)
		return null;

	return {
		count: set.count(),
		one: set.get('eth0'),
		absent: set.get('br-lan'),
		pool: set.sumByPrefix([ 'pppoe-' ]),
		both: set.sumByPrefix([ 'eth', 'pppoe-' ]),
		refused: set.sumByPrefix([ '' ]),
		namesAll: set.names(0, 0),
		namesPage: set.names(1, 2),
		namesPast: set.names(99, 5)
	};
}

fast.attach({});
fast.refresh();

let ucodeLinks = readLinks();

bmfast.reset();
fast.attach({ bmfast: bmfast });
fast.refresh();

let nativeLinks = readLinks();

check('api/proc.links() ANSWERS A SET ON THE ACCELERATED ROAD, which it did not',
	(nativeLinks !== null), true);
check('and the accelerator built it - one read of its own, not a refusal at the seam',
	bmfast.readCounts().netdev, 1);
check('so the seam was never told to read /proc instead',
	log.count(/answered no LinkSet/), 0);

same('LinkSet.count() over five devices', ucodeLinks.count, nativeLinks.count);
same('LinkSet.get() - the four counters, field for field and in key order',
	ucodeLinks.one, nativeLinks.one);
same('LinkSet.get() of a device that is not there', ucodeLinks.absent, nativeLinks.absent);
same('LinkSet.sumByPrefix() over one pool prefix', ucodeLinks.pool, nativeLinks.pool);
same('LinkSet.sumByPrefix() over two, each device counted once', ucodeLinks.both, nativeLinks.both);

// AND THE REFUSAL IS A SHAPE ON BOTH ROADS, or it is not one seam. `''` starts
// every name, so one empty string turns "sum this pool" into "sum the whole
// router" - and since api-answers the ucode arm says so with `{ok:false,
// reason:'bad-argument', detail}` (`api/proc_links.uc:257-264`) rather than
// with a null a caller could not tell from `/proc/net/dev` being unreadable.
// The native arm has to answer the same bytes; `api/proc_links.uc`'s own
// header records that a shared object has no `bm.lib.errors` to build a
// refusal with and hands that question to the twin, which is what this row
// measures.
same('LinkSet.sumByPrefix() of an EMPTY prefix - refused on both roads, because it starts every name',
	ucodeLinks.refused, nativeLinks.refused);
same('LinkSet.names() - sorted, and the default page size', ucodeLinks.namesAll, nativeLinks.namesAll);
same('LinkSet.names(1, 2)', ucodeLinks.namesPage, nativeLinks.namesPage);
same('LinkSet.names() past the end is an empty page, not a refusal',
	ucodeLinks.namesPast, nativeLinks.namesPast);

check('five devices, so none of the rows above is comparing two empties', ucodeLinks.count, 5);
check('the empty prefix really was refused rather than summed', isRefusal(ucodeLinks.refused), true);
says('in the slug a caller switches on', reasonOf(ucodeLinks.refused), /^bad-argument$/);
says('and the detail names what a prefix list may not hold, which is the sentence an operator reads',
	ucodeLinks.refused.detail, /non-empty array of non-empty strings/);
check('and the pool was summed over its two members only', ucodeLinks.pool.count, 2);

store.unlink('/proc/net/dev');

check('A /proc/net/dev THAT CANNOT BE READ IS NULL ON THE ACCELERATED ROAD, never an empty set',
	proc.links(fast.load()), null);

fast.attach({});
fast.refresh();

check('and null on the ucode road, which is what a caller drawing a graph needs',
	proc.links(fast.load()), null);

// ------------------------------------------------------------------ leases

// A configured default-path daemon is readable; an absent UCI package is not
// evidence that this is the only lease source on the router.
fakeUci.cursor().set('dhcp', 'parity', 'dnsmasq');
const LEASE_FILE = dnsmasq.leaseFile();

check('the lease path api/dnsmasq resolves with a default dnsmasq section',
	LEASE_FILE, '/tmp/dhcp.leases');

// Two rows for one MAC, the later one newer: the rule that decides which
// address a client is on, and the one a naive parser gets backwards. The
// dash-spelled row is the widening `bm/lib/mac.uc:62-69` does and the fake's
// first draft did not, so a Windows client was a lease on one road and not on
// the other.
store.seed(LEASE_FILE, join('\n', [
	'1893456000 aa:bb:cc:dd:ee:01 10.9.0.31 desk *',
	'1893456100 aa:bb:cc:dd:ee:01 10.9.0.32 desk *',
	'1893456000 aa:bb:cc:dd:ee:02 10.9.0.40 phone *',
	'0 aa:bb:cc:dd:ee:03 10.9.0.41 printer *',
	'1893456000 AA-BB-CC-DD-EE-06 10.9.0.43 windows *',
	'1893456000 aa:bb:cc:dd:ee:04 999.1.1.1 broken *',
	'not-a-number aa:bb:cc:dd:ee:05 10.9.0.42 alsobroken *',
	''
]));

/** Every question §4.12's LeaseSet answers, off ONE `api/dnsmasq.leases()`
 * handle - again the door, which resolves the path and picks the road. */
function readLeases() {
	let set = dnsmasq.leases();

	if (set === null)
		return null;

	return {
		count: set.count(),
		newest: set.get('aa:bb:cc:dd:ee:01'),
		fixed: set.get('aa:bb:cc:dd:ee:03'),
		dashed: set.get('AA-BB-CC-DD-EE-06'),
		badOctet: set.get('aa:bb:cc:dd:ee:04'),
		badExpiry: set.get('aa:bb:cc:dd:ee:05'),
		found: set.byIp('10.9.0.40'),
		notAnAddress: set.byIp('desk'),
		firstPage: set.page(0, 2),
		secondPage: set.page(2, 2),
		clamped: set.page(-1, 2),
		noLimit: set.page(0, 0)
	};
}

fast.attach({});
fast.refresh();

let ucodeLeases = readLeases();

bmfast.reset();
fast.attach({ bmfast: bmfast });
fast.refresh();

let nativeLeases = readLeases();

check('api/dnsmasq.leases() answers a set on the accelerated road', (nativeLeases !== null), true);
check('and the accelerator read the lease file itself', bmfast.readCounts().lease, 1);

same('LeaseSet.count() - four usable rows out of seven lines', ucodeLeases.count, nativeLeases.count);
same('LeaseSet.get() - NEWEST LEASE PER MAC WINS, record and key order and all',
	ucodeLeases.newest, nativeLeases.newest);
same('a static lease - expiry 0 - is the most current thing there is, not the oldest',
	ucodeLeases.fixed, nativeLeases.fixed);
same('A DASH-SPELLED MAC IS THE SAME CLIENT ON BOTH ROADS', ucodeLeases.dashed, nativeLeases.dashed);
same('a row whose address has an octet over 255 is not a lease',
	ucodeLeases.badOctet, nativeLeases.badOctet);
same('and neither is one whose expiry is not a number',
	ucodeLeases.badExpiry, nativeLeases.badExpiry);
same('LeaseSet.byIp() finds the row the address is on', ucodeLeases.found, nativeLeases.found);
same('byIp() of something that is not an address is refused rather than looked up',
	ucodeLeases.notAnAddress, nativeLeases.notAnAddress);
same('LeaseSet.page(0, 2) - THE ROWS THEMSELVES, which is the type api/dnsmasq answers',
	ucodeLeases.firstPage, nativeLeases.firstPage);
same('LeaseSet.page(2, 2) - the second page, cut along the MAC and not file order',
	ucodeLeases.secondPage, nativeLeases.secondPage);
same('a NEGATIVE offset is clamped to the start, where slice() counts from the end',
	ucodeLeases.clamped, nativeLeases.clamped);
same('and a limit of zero is an empty page, not the whole set',
	ucodeLeases.noLimit, nativeLeases.noLimit);

check('four clients, so none of the rows above is comparing two empties', ucodeLeases.count, 4);
check('THE PAGE IS AN ARRAY OF ROWS, not an object carrying them', type(ucodeLeases.firstPage), 'array');
check('two of them', length(ucodeLeases.firstPage), 2);
check('and the dash-spelled client really is in the set', ucodeLeases.dashed.ip, '10.9.0.43');

// An empty-but-PRESENT lease file, which is the one road between "nobody is
// home" and "no information" - `readfile` answers the empty string for it, and
// that is a string. Nothing in this tree drove it before.
store.seed(LEASE_FILE, '');

let nativeEmpty = dnsmasq.leases();

check('AN EMPTY BUT PRESENT LEASE FILE IS AN EMPTY SET on the accelerated road',
	(nativeEmpty !== null), true);
check('holding nobody', nativeEmpty.count(), 0);

fast.attach({});
fast.refresh();

let ucodeEmpty = dnsmasq.leases();

check('and an empty set on the ucode road too, not a null', (ucodeEmpty !== null), true);
same('with the same empty page', ucodeEmpty.page(0, 10), nativeEmpty.page(0, 10));

// A lease file that cannot be read is a null and never an empty set: a
// dnsmasq that is restarting would otherwise unbind every client on the LAN
// because a file was briefly missing. Both roads have to answer it the same
// way, so the file is taken away and both are asked again.
store.unlink(LEASE_FILE);

check('AND A LEASE FILE THAT VANISHED IS NULL, NOT AN EMPTY SET, on the ucode road',
	dnsmasq.leases(), null);

fast.attach({ bmfast: bmfast });
fast.refresh();

check('and null on the accelerated one, which is the whole difference', dnsmasq.leases(), null);

// Nothing above may leave the process holding an accelerator: `api/fast`'s
// cache is per-process and a later probe in the same run does not exist, but a
// reader copying this file into one will.
fast.attach({});
fast.refresh();

check('the process is left on the ucode road', rtnl.backend(), 'ucode');

report();
