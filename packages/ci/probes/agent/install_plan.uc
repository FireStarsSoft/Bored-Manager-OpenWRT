// `bm.agent.model.install_plan` against the closed table `apk add` is built out
// of, and against the four steps one install runs through.
//
// The vectors below are golden because other files in this tree already spell
// them. `openwrt/main/packages.ts:36` carries pppoe, macvlan and dnsmasq with
// the same titles and the same package names in the same install order, and
// `bm/requirements.uc:28-33` carries the same three as a plain ucode object;
// the one name both of those have and this file does not is `ipfull`, which is
// R21 and which is asserted here as an ABSENCE rather than left to a reader
// counting rows - a probe that only checked what the table contains would still
// be green the day somebody helpfully put it back.
//
// `requirements.install()` (`requirements.uc:212`) runs
// `apk add ppp ppp-mod-pppoe kmod-pppoe` - one add, every name of the group on
// it - and `groupPlan`'s add step is asserted to be exactly that line, because
// `install_packages` answers LuCI 2.5.0 out of what that command produced, and a
// per-name loop would be a different reply to a caller that has been reading
// this one since 2.5.0.
//
// `readiness.missingGroups` (`agent/model/readiness.uc:365-380`) reads `capability` as a key
// into an answers object spelled pppoe/macvlan/dnsmasq, and skips a group whose
// `optional` is true. So the capability strings and the optional flag are
// load-bearing rather than documentation: a capability that moves here makes
// that lookup answer null, null there means "could not ask", and a router would
// quietly stop being offered the install it needs.
//
// The empty name, the null request and the non-object request each get their
// own assertion because `plan()` is the gate a command line is built behind. A
// name this file does not know has to come back as a refusal that names the
// whole table, never as a step somebody runs.

import {
	GROUPS, group, groupKeys, allPackages, installable, groupOf, plan, groupPlan
} from 'bm.agent.model.install_plan';

import { check, says, report } from 'probe';

// What a missing row reads as. Never indexed into inside an assertion: a
// mutation that empties GROUPS or drops a step must make ONE assertion go red
// and let every assertion after it still run, rather than raising on a null and
// ending the probe where it stands - which teeth reports as "red, but not at"
// and which proves nothing at all.
const NO_GROUP = { key: '', title: '', packages: [], purpose: '', capability: '', optional: null };
const NO_STEP = { step: '', gate: null, name: '', force: null, names: [] };

/** The nth row of the table, or an empty row. */
function groupAt(i) {
	let one = GROUPS[i];

	return (type(one) == 'object') ? one : NO_GROUP;
}

/** The row `group()` found, or an empty row. */
function rowOf(key) {
	let one = group(key);

	return (type(one) == 'object') ? one : NO_GROUP;
}

/** That group's packages, or none. */
function packagesOf(key) {
	let one = rowOf(key);

	return (type(one.packages) == 'array') ? one.packages : [];
}

/** The nth name of a list, or ''. */
function nameAt(list, i) {
	let one = (type(list) == 'array') ? list[i] : null;

	return (type(one) == 'string') ? one : '';
}

/** An answer's steps, or none. */
function stepsOf(answer) {
	let list = (type(answer) == 'object') ? answer.steps : null;

	return (type(list) == 'array') ? list : [];
}

/** The nth step of an answer, or an empty step. */
function stepAt(answer, i) {
	let one = stepsOf(answer)[i];

	return (type(one) == 'object') ? one : NO_STEP;
}

/** The verbs an answer runs through, in order, as one string. */
function order(answer) {
	let out = [];

	for (let one in stepsOf(answer))
		push(out, (type(one) == 'object' && type(one.step) == 'string') ? one.step : '?');

	return join('/', out);
}

/** How many times an answer runs that verb. */
function counted(answer, verb) {
	let n = 0;

	for (let one in stepsOf(answer)) {
		if (type(one) == 'object' && one.step == verb)
			n++;
	}

	return n;
}

// ------------------------------------------------------------------- the table
//
// Three rows, and the fourth one the app has is the whole of R21.

check('this agent installs three groups', length(GROUPS), 3);
check('and they read pppoe, macvlan, dnsmasq',
	join(', ', groupKeys()), 'pppoe, macvlan, dnsmasq');

check('ipfull is not a group here', group('ipfull'), null);
check('ip-full is not installable', installable('ip-full'), false);
check('and the table never names it', ('ip-full' in allPackages()), false);
check('fw4 is not offered either', installable('firewall4'), false);

check('the PPPoE row is titled as the app titles it', groupAt(0).title, 'PPPoE support');
check('so is the macvlan row', groupAt(1).title, 'macvlan (per-slot MACs)');
check('and so is the leases row', groupAt(2).title, 'DHCP leases');
check('PPPoE is what dials a session', groupAt(0).purpose, 'Dialing PPPoE sessions');
check('macvlan is what gives a slot its own MAC', groupAt(1).purpose,
	'Direct-mode pools that give each slot its own MAC');
check('dnsmasq is what finds a device', groupAt(2).purpose,
	'Discovering LAN devices from DHCP leases');

// readiness.missingGroups indexes an answers object with these three strings.
check('the PPPoE fact is spelled pppoe', groupAt(0).capability, 'pppoe');
check('the macvlan fact is spelled macvlan', groupAt(1).capability, 'macvlan');
check('the leases fact is spelled dnsmasq', groupAt(2).capability, 'dnsmasq');
check('a router that cannot dial is unfinished', groupAt(0).optional, false);
check('a VLAN-only router is not', groupAt(1).optional, true);
// The one that had no assertion, and it is load-bearing: `missingGroups`
// skips an optional group, so a dnsmasq row that quietly became optional
// would stop being offered to a router with no lease file and nothing in the
// tree would say a word.
check('a router with no leases is unfinished too', groupAt(2).optional, false);

// --------------------------------------------------- packages, in install order

check('PPPoE takes three packages', length(packagesOf('pppoe')), 3);
check('pppd goes on first', nameAt(packagesOf('pppoe'), 0), 'ppp');
check('then the pppoe plugin', nameAt(packagesOf('pppoe'), 1), 'ppp-mod-pppoe');
check('then the kernel module', nameAt(packagesOf('pppoe'), 2), 'kmod-pppoe');
check('macvlan is one kernel module', join(', ', packagesOf('macvlan')), 'kmod-macvlan');
check('and this is every installable name', join(', ', sort(allPackages())),
	'dnsmasq, kmod-macvlan, kmod-pppoe, ppp, ppp-mod-pppoe');

// --------------------------------------------------------------------- group()

check('a known key answers its row', rowOf('dnsmasq').title, 'DHCP leases');
check('a key typed with a space still finds it', rowOf('  pppoe ').key, 'pppoe');
check('a key nobody ships is null', group('curl'), null);
check('the empty key is null, not the first row', group(''), null);

// ---------------------------------------------------------------- installable()

check('ppp is installable', installable('ppp'), true);
check('and so is its kernel module', installable('kmod-pppoe'), true);
check('curl is not', installable('curl'), false);
check('a name with a shell in it is not', installable('dnsmasq; reboot'), false);
check('nor is half of a real name', installable('ppp-mod'), false);
check('the empty string installs nothing', installable(''), false);
check('a number is not a package name', installable(5), false);

// -------------------------------------------------------------------- groupOf()

check('ppp belongs to the PPPoE group', groupOf('ppp'), 'pppoe');
check('kmod-macvlan is the macvlan group', groupOf('kmod-macvlan'), 'macvlan');
check('a group key is not a package name', groupOf('pppoe'), null);
check('and the empty name has no group', groupOf(''), null);

// ------------------------------------------------------------ plan(): one name

let one = plan({ name: 'dnsmasq' });

check('an install of dnsmasq is planned', one.ok, true);
check('a plan answers four keys and no others',
	join(', ', sort(keys(one))), 'group, name, ok, steps');
check('an install is space, update, add, space', order(one), 'space/update/add/space');
check('the first reading is the gate', stepAt(one, 0).gate, true);
check('the last reading is a measurement', stepAt(one, 3).gate, false);
check('an add step answers four keys',
	join(', ', sort(keys(stepAt(one, 2)))), 'force, name, names, step');
check('the add carries the name', stepAt(one, 2).name, 'dnsmasq');
check('one name on one add', length(stepAt(one, 2).names), 1);
check('nothing is reinstalled unless somebody asks', stepAt(one, 2).force, false);
check('a name typed with a space is still that name',
	plan({ name: ' kmod-pppoe ' }).name, 'kmod-pppoe');
check('one package of a group plans only itself',
	length(stepAt(plan({ name: 'ppp' }), 2).names), 1);
check('and still names the group it closes', plan({ name: 'ppp' }).group, 'pppoe');

// -------------------------------------------------------- plan(): update:false

let quiet = plan({ name: 'dnsmasq', update: false });

check('update:false drops the index refresh', order(quiet), 'space/add/space');
check('three steps, not four', length(stepsOf(quiet)), 3);
check('and the gate is still first', stepAt(quiet, 0).gate, true);
check('only a real false drops it',
	order(plan({ name: 'dnsmasq', update: 'false' })), 'space/update/add/space');
check('a nought is not a false here',
	order(plan({ name: 'dnsmasq', update: 0 })), 'space/update/add/space');

// --------------------------------------------------------------- plan(): force

check('force:true reaches the add step',
	stepAt(plan({ name: 'dnsmasq', force: true }), 2).force, true);
check('force:false is the default said out loud',
	stepAt(plan({ name: 'dnsmasq', force: false }), 2).force, false);
check('the word true is not a force',
	stepAt(plan({ name: 'dnsmasq', force: 'true' }), 2).force, false);
check('and neither is a one',
	stepAt(plan({ name: 'dnsmasq', force: 1 }), 2).force, false);

// ------------------------------------------------------------ plan(): refusals

let no = plan({ name: 'nginx' });

check('a name outside the table is refused', no.ok, false);
// A SLUG AND THE DATA, which is `bm/lib/errors.uc:59-63`'s stated contract:
// the view builds what an operator reads out of the reason plus the other
// keys, so a caller can switch on `reasonOf()` and the wording is not frozen
// into the model. `allowed` is what the legacy sentence lists after "one of".
check('a refusal answers four keys', join(', ', sort(keys(no))), 'allowed, name, ok, reason');
check('and carries no steps to run', no.steps, null);
check('the reason is a slug a caller can switch on', no.reason, 'not-installable');
check('and it names what it would not install', no.name, 'nginx');
check('and lists every package it does', join(', ', no.allowed),
	'dnsmasq, kmod-macvlan, kmod-pppoe, ppp, ppp-mod-pppoe');
check('the list never offers ip-full', ('ip-full' in no.allowed), false);
check('ip-full is refused like any other stranger',
	plan({ name: 'ip-full' }).reason, 'not-installable');
check('and the empty name is refused by name', plan({}).name, '');
check('a null request is refused, not a crash', plan(null).ok, false);
check('a group key is not an installable name', plan({ name: 'pppoe' }).ok, false);

// --------------------------------------------------------- groupPlan(): a group

let ppp = groupPlan({ group: 'pppoe' });

check('the PPPoE group is planned', ppp.ok, true);
check('a group plan answers four keys',
	join(', ', sort(keys(ppp))), 'group, ok, packages, steps');
check('it echoes the group', ppp.group, 'pppoe');
check('a group install is space, update, add, space', order(ppp), 'space/update/add/space');
check('ONE add, not one per package', counted(ppp, 'add'), 1);
check('the add carries all three names', length(stepAt(ppp, 2).names), 3);
check('as the command line 2.5.0 ran', stepAt(ppp, 2).name, 'ppp ppp-mod-pppoe kmod-pppoe');
check('a group install never reinstalls', stepAt(ppp, 2).force, false);
check('the reply lists the packages as well',
	join(', ', ppp.packages), 'ppp, ppp-mod-pppoe, kmod-pppoe');
check('the last group reading is not a gate', stepAt(ppp, 3).gate, false);
// The group path's own pre-flight gate. `plan()`'s is asserted above; this
// one was not, so a group install could have stopped refusing on a full
// overlay with the probe still green.
check('a group install checks for room first too', stepAt(ppp, 0).gate, true);
check('a one-package group puts one name on the line',
	stepAt(groupPlan({ group: 'macvlan' }), 2).name, 'kmod-macvlan');

check('a group install carries a force it was given',
	stepAt(groupPlan({ group: 'macvlan', force: true }), 2).force, true);
check('and drops the index refresh when told to',
	length(groupPlan({ group: 'macvlan', update: false }).steps), 3);

// -------------------------------------------------------- groupPlan(): refusals

let noGroup = groupPlan({ group: 'curl' });

check('an unknown group is refused', noGroup.ok, false);
check('a group refusal answers four keys',
	join(', ', sort(keys(noGroup))), 'group, groups, ok, reason');
check('its reason is a slug too', noGroup.reason, 'unknown-group');
check('and it names the group it does not know', noGroup.group, 'curl');
check('and lists the three groups there are', join(', ', noGroup.groups), 'dnsmasq, macvlan, pppoe');
check('the list never offers ipfull', ('ipfull' in noGroup.groups), false);
check('ipfull is a group this agent has not got',
	groupPlan({ group: 'ipfull' }).reason, 'unknown-group');
check('an absent group key is refused', groupPlan({}).ok, false);
check('a null group request is refused', groupPlan(null).ok, false);
check('a package name is not a group key', groupPlan({ group: 'kmod-macvlan' }).ok, false);

// ------------------------------------------------------------- shared arrays
//
// `groupPlan` handed back `arrayOr(found.packages)` - the TABLE's own array -
// until T36's fix round. A caller that sorted the `packages` it was given would
// have re-ordered the install order for every later caller in the process, and
// `sort()` in ucode works in place, which is exactly how somebody does that
// without meaning to. Nothing in this tree did it, which is why identity is
// asserted here rather than left to a bug report: a copy that stops being a
// copy is invisible until the day it is not.

check('a group plan hands back a copy, not the table row',
	(groupPlan({ group: 'macvlan' }).packages == rowOf('macvlan').packages), false);
check('but a copy that says the same thing',
	join(', ', groupPlan({ group: 'macvlan' }).packages), 'kmod-macvlan');
check('and its add step shares the copy, not the table',
	(stepAt(groupPlan({ group: 'macvlan' }), 2).names == rowOf('macvlan').packages), false);
check('a single-name plan builds its own instead',
	(stepAt(plan({ name: 'kmod-macvlan' }), 2).names == rowOf('macvlan').packages), false);

report();
