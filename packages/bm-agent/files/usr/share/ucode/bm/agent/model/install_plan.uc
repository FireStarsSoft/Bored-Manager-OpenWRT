// What this agent may install, and the steps one install runs through.
//
// Two things live here because they are two halves of one sentence: the closed
// list of package names a caller may reach, and the fixed list of steps that
// reaches them. Neither is a parameter. `apk add` is built only out of names
// written in this file, so nothing arriving over ubus or off a command line can
// turn an install into a different command.
//
// The step list is written once and consumed twice [F14]. `bmctl install` runs
// it through `api/shell.run` and the daemon runs it through `api/loop.task`, so
// the two gates cannot come to disagree about what an install does - which they
// could while the CLI called `requirements.install()` and the daemon called it
// again with its own timeout. A step is data: `{ step, name, force, names }`.
// The runner decides what a step costs; this file decides what the steps are.
//
// GROUPS mirrors `openwrt/main/packages.ts:36` name for name, minus `ipfull`
// (R21, [P7]): every rule and route has been WRITTEN over netlink since 2.4.0,
// so a group whose one package changes nothing about whether the router works
// is not a gap to close. (Two readers of the binary are left and neither writes
// - see `readiness.uc`'s header, which spells out why the narrower claim is the
// one that carries the decision.) The
// app's table keeps it until module 3.7.0 (T83) removes it there too.
//
// Firewall4 is absent from the table for the reason it is absent from the app's:
// installing fw4 under a running fw3 takes the firewall down rather than fixing
// anything.
//
// UNTIL T40 THERE ARE TWO TABLES, and that is sequencing rather than an
// oversight. `bm/requirements.uc:28` still carries its own four-key GROUPS with
// `ipfull` in it, because that object is what `install_packages {group}` answers
// off today and a router that asked for the `ipfull` group must keep getting
// what it always got until the verb moves. T40 is where `install.uc` reads this
// table instead and the group stops being offered; T83 is where the app's own
// `packages.ts` drops it. Nothing imports the table below yet except
// `readiness.uc`, which is why its verdict already has no `iprule` row.

import { refusal } from 'bm.lib.errors';
import { arrayOr, text } from 'bm.lib.uci_values';

/**
 * The groups, the packages each installs in order, and the fact each closes.
 *
 * `capability` is the name of the readiness fact this group answers, so
 * `readiness.verdict` can ask "is this group still worth offering" rather than
 * carrying a second list of the same four questions. `optional` groups are
 * installable and never listed as missing - a VLAN-only router without
 * kmod-macvlan is not unfinished.
 */
export const GROUPS = [
	{
		key: 'pppoe',
		title: 'PPPoE support',
		// All three together. The facts are read off artefacts on disk rather
		// than off a package list, so nothing here can say which of the three is
		// the missing one, and apk treats an add of something present as a no-op.
		packages: [ 'ppp', 'ppp-mod-pppoe', 'kmod-pppoe' ],
		purpose: 'Dialing PPPoE sessions',
		capability: 'pppoe',
		optional: false
	},
	{
		key: 'macvlan',
		title: 'macvlan (per-slot MACs)',
		packages: [ 'kmod-macvlan' ],
		purpose: 'Direct-mode pools that give each slot its own MAC',
		capability: 'macvlan',
		optional: true
	},
	{
		key: 'dnsmasq',
		title: 'DHCP leases',
		packages: [ 'dnsmasq' ],
		purpose: 'Discovering LAN devices from DHCP leases',
		capability: 'dnsmasq',
		optional: false
	}
];

/** The group with that key, or null. */
export function group(key) {
	let want = text(key);

	for (let one in GROUPS) {
		if (one.key == want)
			return one;
	}

	return null;
};

/** Every group key, in table order - the sentence a refusal ends with. */
export function groupKeys() {
	let out = [];

	for (let one in GROUPS)
		push(out, one.key);

	return out;
};

/** Every installable package name, across every group. */
export function allPackages() {
	let out = [];

	for (let one in GROUPS) {
		for (let name in one.packages)
			push(out, name);
	}

	return out;
};

/** The gate every install command passes through. */
export function installable(name) {
	let want = text(name);

	if (!length(want))
		return false;

	for (let one in GROUPS) {
		if (want in one.packages)
			return true;
	}

	return false;
};

/** Which group a package name belongs to, or null. */
export function groupOf(name) {
	let want = text(name);

	for (let one in GROUPS) {
		if (want in one.packages)
			return one.key;
	}

	return null;
};

/**
 * The four steps one package install runs through.
 *
 *   space  - read the free kilobytes back off the overlay. Twice, and the
 *            first one is a gate: an `apk add` that runs out of room part way
 *            leaves a package tree the router has to be told about, so the
 *            reading before it is what refuses. The second is a measurement,
 *            which is what the reply reports.
 *   update - refresh the package index. Its failure is tolerated by the runner:
 *            one unreachable feed must not cancel an install of packages the
 *            router already has cached. `update:false` drops this step, which
 *            is the second package of a group install - one index refresh for
 *            the group, not one per name.
 *   add    - the install itself, `force` carrying --force-reinstall.
 *
 * Returns `{ok:true, name, steps}` or a refusal. The refusal is what a caller
 * gets for a name outside the table above, and it names the whole table rather
 * than only saying no.
 */
export function plan(request) {
	let req = (type(request) == 'object') ? request : {};
	let name = text(req.name);

	if (!installable(name)) {
		// A SLUG AND THE DATA, not a sentence. `bm/lib/errors.uc:59-63` says so in
		// as many words - the view builds what an operator reads out of the slug
		// and the other keys - and a model that answered English here would be
		// the one refusal in the tree a caller could not switch on. `allowed` is
		// what `bm/requirements.uc:189`'s sentence lists after "one of:", so the
		// legacy wording is still assemblable at the verb (T40).
		return refusal('not-installable', { name: name, allowed: sort(allPackages()) });
	}

	let steps = [ { step: 'space', gate: true } ];

	if (req.update !== false)
		push(steps, { step: 'update' });

	push(steps, { step: 'add', name: name, force: (req.force === true), names: [ name ] });
	push(steps, { step: 'space', gate: false });

	return { ok: true, name: name, group: groupOf(name), steps: steps };
};

/**
 * The steps a whole group install runs through.
 *
 * One `add` carrying every name, not one per name, because that is what
 * `requirements.install()` has always emitted and `install_packages` answers
 * with the keys LuCI 2.5.0 already reads. A per-name loop would be a nicer
 * progress bar and a different command line, and this verb is kept exactly as
 * it is until 3.0.0 retires it.
 *
 * `force` and `update` are honoured the same way `plan()` honours them. They
 * were read by neither, which meant a caller could ask for a force-reinstall of
 * a group and get an ordinary one with nothing said - a request dropped in
 * silence, which is the shape of answer this project refuses everywhere else.
 */
export function groupPlan(request) {
	let req = (type(request) == 'object') ? request : {};
	let key = text(req.group);
	let found = group(key);

	if (!found)
		return refusal('unknown-group', { group: key, groups: sort(groupKeys()) });

	// A COPY of the table's own list, not the list. `arrayOr` passes the
	// reference through, so a caller that sorted what it was handed would have
	// re-ordered GROUPS itself for every later caller in the process - and
	// `sort()` in ucode works in place, which is exactly how somebody does that
	// without meaning to.
	let names = [ ...arrayOr(found.packages) ];

	let steps = [ { step: 'space', gate: true } ];

	if (req.update !== false)
		push(steps, { step: 'update' });

	push(steps, { step: 'add', name: join(' ', names), force: (req.force === true), names: names });
	push(steps, { step: 'space', gate: false });

	return { ok: true, group: found.key, packages: names, steps: steps };
};
