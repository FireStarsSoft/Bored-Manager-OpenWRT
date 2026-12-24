// Whether this router can be managed, said once, from facts somebody else read.
//
// The pure half of `openwrt/main/probe/readiness.ts buildReadiness` (:130-330)
// and `openwrt/main/probe/checks.ts observedChecks` (:246-505), moved to the
// router so that the answer no longer depends on an SSH session existing. The
// module keeps its own copy until 3.7.0 (T83); what this file has to be is the
// same verdict, so a router and the app looking at it agree fact for fact.
//
// THREE STATES, NOT FIVE. `connecting` and `checking` are lifecycle states of
// the app's connection, not of the router (`openwrt/main/probe/types.ts:131`),
// and a router asked about itself is by definition connected and probed. What
// is left is `ready`, `attention` and `blocked`, which are the three a router
// can actually produce.
//
// NULL IS NOT NO. Every fact here is three-valued: true, false, or null for a
// question this agent could not ask - an api read that refused, a file it may
// not open, a daemon that did not answer. A null fact makes its row `unknown`
// and offers no install, because "I could not check" and "it is missing" are
// different sentences and only one of them is a reason to send somebody to a
// shell. This was the defect class the app's own probe shipped with: ten of its
// thirteen rows were a default dressed up as an observation about a machine
// that had not answered a single question.
//
// THE ip-full ROW IS GONE, and it is the one deliberate difference from the
// module's list (R21, [P7]). The app's `iprule` row tested BusyBox `ip` against
// iproute2 and offered `ip-full`; every rule and route has been WRITTEN over
// netlink since 2.4.0, so what is left worth knowing is whether this KERNEL
// does policy routing -
// `policyRouting`, which the controller reads as `rtnl.routes4().table(29999)`.
// A router whose `ip` is BusyBox and whose kernel has multiple tables is a
// router where WAN Binding works perfectly, and the old row called it a warning
// and offered a package that changes nothing. Manual tests 8, 18 and 50 carry
// `superseded` lines in `parity.md` saying so.
//
// NOT "nothing on the router opens `ip`", which is what an earlier draft of
// this paragraph said and is not true. Two readers are left and neither writes
// anything: `bm/requirements.uc:53-54`'s capability probe, which T40 retires
// with the verb, and `bm/snapshot.uc:276-277`, which shells `ip -4 rule show`
// and `ip -4 route show table all` into two text files a person reads after a
// restore. The claim that carries this row is narrower and is the one that
// matters: no rule and no route is WRITTEN through that binary, so installing
// a fuller one cannot change whether binding works.
//
// NOTHING IS READ HERE. `verdict()` is a function of its argument, which is
// what makes every branch - including the ones only a broken router reaches -
// reachable from a probe with a literal in it.

import { arrayOr, intOr, objectOr, text } from 'bm.lib.uci_values';
import { matchText as match } from 'bm.lib.pattern';
import { GROUPS } from 'bm.agent.model.install_plan';

/** Blocking requirements, in the order they are reported. */
export const CORE_TOOLS = [ 'ubus', 'uci', 'ip', 'netifd' ];

/** The first release that ships apk. Below it this build is untested, not broken. */
export const MIN_RELEASE_MAJOR = 25;
/** The minor half of the first release this build is tested on: 25.12. Read
 * only by `oldRelease()` below, and only once `found.major` already equals
 * `MIN_RELEASE_MAJOR` - a router on a different major is decided by that
 * comparison alone and never reaches this one. */
export const MIN_RELEASE_MINOR = 12;

/**
 * Free kilobytes below which an install is refused outright / warned about.
 *
 * The install gate, the running job and this row all read these two: the check
 * refuses below the first, the job re-reads the overlay between packages and
 * stops at the same one, and this row explains it. Three copies of 512 is how
 * somebody comes to read "enough room" on one page and be refused on another.
 */
export const SPACE_BAD_KB = 512;
/** Free kilobytes below which `spaceRow()`'s row reads `warn`, "enough for a
 * small package, but only just", instead of `ok`. Checked second, after
 * `SPACE_BAD_KB`: a `freeKb` under 512 is already `bad`/`warn` and returns
 * before this comparison runs, so this constant only decides the row for the
 * range from 512 up to (not including) 2048. */
export const SPACE_WARN_KB = 2048;

/** The one sentence for a router with no apk database. */
export const APK_REQUIRED =
	'No apk package database on this router. This build needs OpenWrt 25.12 or newer, which replaced opkg with apk.';

/**
 * The one sentence for a router that did not identify itself as OpenWrt.
 *
 * `verdict()` below reads it twice, for two different questions - but both
 * only when `f.isOpenwrt === false` specifically: as the `core`/`openwrt`
 * row's detail, and again as the blocking `problem` that stops the rest of
 * the verdict. A router that merely did not say (`null`) gets a different,
 * unknown-row sentence instead, and still gets every other row tried.
 */
export const NOT_OPENWRT =
	'This machine did not identify itself as OpenWRT, so nothing here can be trusted about it.';

/**
 * The one sentence for a router with no fw4/nftables, prefixed with "Not
 * found. " by the `firewall`/`fw4` row's `bad` branch in `verdict()` below -
 * the one branch that reaches it, since `fw4` present-but-`stopped` and
 * present-but-not-checked each carry their own detail instead.
 */
export const FW4_MISSING =
	'The PPPoE Dialer and WAN binding both need nftables masquerading, which routers still on fw3 do not have. It cannot be installed from here: moving a router to fw4 is a firmware upgrade, done at a router shell.';

/**
 * The six groups a surface draws rows under. Carried as data rather than built
 * by a view, so the agent's reply, LuCI's page and the app's card all group one
 * router the same way.
 */
export const CARDS = [
	{ key: 'core', title: 'Core', okNote: 'This is an OpenWRT router and every required tool answered.' },
	{ key: 'firewall', title: 'Firewall and routing', okNote: 'nftables masquerading and policy routing are both available.' },
	{ key: 'pppoe', title: 'PPPoE dialing', okNote: 'The router can dial PPPoE sessions.' },
	{ key: 'extras', title: 'Extras', okNote: 'Device discovery and router logs are available.' },
	{ key: 'install', title: 'Install readiness', okNote: 'Missing packages can be installed from here.' },
	{ key: 'update', title: 'Updates', okNote: 'A release fetched over the network can be verified here.' }
];

/** How bad a status is, worst first, for rolling a card up. */
const RANK = { bad: 0, warn: 1, unknown: 2, ok: 3 };

/**
 * `24.10.2` as a comparable pair, or null for anything that is not a release
 * number at all - a snapshot build calls itself `SNAPSHOT` or `r28417`.
 *
 * Which is exactly why no gate in this file keys off the version string: the
 * apk database on disk decides whether a router is supported, and this only
 * ever produces a warning. A parse that refused every snapshot router would
 * refuse a great many that work perfectly.
 */
export function releaseNumber(release) {
	let found = match(trim(text(release)), /^([0-9]{2})\.([0-9]{2})/);

	return found ? { major: int(found[1]), minor: int(found[2]) } : null;
};

/** Whether `release` is older than the first release this build is tested on. */
export function oldRelease(release) {
	let found = releaseNumber(release);

	if (found == null)
		return false;

	if (found.major != MIN_RELEASE_MAJOR)
		return found.major < MIN_RELEASE_MAJOR;

	return found.minor < MIN_RELEASE_MINOR;
};

/** One checklist row. `group` names an installable fix, or is empty. */
function row(card, key, title, status, detail, group) {
	return {
		card: card,
		key: key,
		title: title,
		status: status,
		detail: text(detail),
		group: text(group)
	};
}

/** Whether the tool list carries that name. Null tools means "not asked". */
function has(tools, name) {
	if (type(tools) != 'array')
		return null;

	return (name in tools);
}

/** A row for one tool that must simply be there. */
function toolRow(tools, key, title, missing) {
	let found = has(tools, key);

	if (found === null)
		return row('core', key, title, 'unknown', 'The tool list could not be read, so this was not checked.', '');

	return row('core', key, title, found ? 'ok' : 'bad', found ? 'Present' : missing, '');
}

/** The three-valued PPPoE stack, and which part of it is absent. */
function pppoeRow(facts) {
	let ppp = objectOr(facts.ppp);
	let pppd = has(facts.tools, 'pppd');
	let parts = [ pppd, ppp.plugin, ppp.kmod ];
	let unknown = false;
	let missing = [];
	let names = [ 'the pppd daemon', 'the rp-pppoe plugin', 'kernel PPPoE support' ];
	let at = 0;

	for (let one in parts) {
		if (one === null)
			unknown = true;
		else if (one !== true)
			push(missing, names[at]);

		at++;
	}

	if (unknown && !length(missing)) {
		return row('pppoe', 'pppoe', 'PPPoE support', 'unknown',
			'Part of the PPPoE stack could not be checked, so whether this router can dial is not known.', '');
	}

	if (length(missing)) {
		return row('pppoe', 'pppoe', 'PPPoE support', 'bad',
			'Missing ' + join(', ', missing) + '. Without them no pool session can dial.', 'pppoe');
	}

	return row('pppoe', 'pppoe', 'PPPoE support', 'ok',
		'pppd, the rp-pppoe plugin and kernel support are all present.', '');
}

/**
 * Whether this kernel steers a packet by numeric routing table.
 *
 * TWO BRANCHES, BECAUSE THE FACT HAS TWO VALUES (O92, closed at T44). This row
 * used to have a third - `bad`, "This kernel refused a numeric routing table,
 * so policy routing is not built into this firmware" - and no router could ever
 * read it. `policyRouting` is produced in exactly one place,
 * `bm/agent/ctl/readiness.uc`'s `policyRouting()`, and it answers
 * `type(routes.table(PROBE_TABLE)) == 'array'` only once both dumps have
 * already answered; `bm/api/rtnl_routes.uc`'s `table(n)` builds and returns an
 * array on every road it has, empty when nothing matches. So the test is a
 * constant `true` by then, and the fact is `true` or `null` - never `false`.
 * Deleting the branch changes no reachable output: a `null` answered `unknown`
 * before and answers `unknown` now, a `true` answered `ok` and answers `ok`.
 *
 * `!== true` rather than `=== null` is this file's own idiom for a tri-state
 * fact - `conflictRow`'s `conflict.read !== true` and the package database's
 * `pkgDb.apk !== true` read the same way - and it is what keeps the function
 * total: a value this model was never handed reads as "not known", which is
 * the one answer that is true about a fact nobody produced, rather than as a
 * verdict on a router's firmware.
 *
 * The sentence below is written for the road that exists. A future producer
 * that really could tell "the kernel said no" apart from "netlink did not
 * answer" would be a change to `policyRouting()`, and it would bring its own
 * row back here with the evidence that earns it.
 */
function policyRow(facts) {
	if (facts.policyRouting === true) {
		return row('firewall', 'policyrouting', 'Policy routing (numeric tables)', 'ok',
			'The kernel answered a numeric routing table, so WAN binding can steer by table.', '');
	}

	return row('firewall', 'policyrouting', 'Policy routing (numeric tables)', 'unknown',
		'Netlink could not be reached, so whether this kernel does policy routing was not checked. Every rule and route this router writes goes over netlink, so this is the one that matters rather than which `ip` binary is installed.',
		'');
}

/** Rules inside this daemon's own bands that something else wrote. */
function conflictRow(facts) {
	let conflict = objectOr(facts.conflict);
	let mwan3 = objectOr(facts.mwan3);

	if (conflict.read !== true) {
		return row('firewall', 'conflict', 'Competing policy rules', 'unknown',
			'The rule table could not be read, so whether anything else is steering by policy rule is not known.', '');
	}

	let foreign = intOr(conflict.foreign, 0);
	let mwanUp = (mwan3.config === true && mwan3.running === true);

	if (foreign > 0 || mwanUp) {
		let parts = [];

		if (foreign > 0)
			push(parts, sprintf('%d ip rule(s) inside this daemon\'s own priority bands were written by something else', foreign));

		if (mwanUp)
			push(parts, 'mwan3 is configured and running, and it writes policy rules of its own');

		return row('firewall', 'conflict', 'Competing policy rules', 'warn',
			join('. ', parts) + '. A rule in these bands decides before the ones this daemon writes; `bmwan rules` names them.',
			'');
	}

	return row('firewall', 'conflict', 'Competing policy rules', 'ok',
		'Nothing else is steering by policy rule in the bands this router uses.', '');
}

/** How much room is left on the overlay, and how hard that is. */
function spaceRow(freeKb, needed) {
	if (type(freeKb) != 'int' || freeKb < 0) {
		return row('install', 'space', 'Free space', 'unknown',
			'The overlay did not report its free space; installs may run out of room.', '');
	}

	let size = sprintf('%d MB free on the overlay', freeKb / 1024);

	if (freeKb < SPACE_BAD_KB) {
		return row('install', 'space', 'Free space', needed ? 'bad' : 'warn',
			size + '. Too little to install anything; free some space first.', '');
	}

	if (freeKb < SPACE_WARN_KB) {
		return row('install', 'space', 'Free space', 'warn',
			size + '. Enough for a small package, but only just.', '');
	}

	return row('install', 'space', 'Free space', 'ok', size, '');
}

/** The two rows about whether this router can take an update on its own. */
function updateRows(facts, out) {
	let signing = objectOr(facts.signing);

	if (signing.usign === null || signing.key === null) {
		push(out, row('update', 'signing', 'Release signing (usign + key)', 'unknown',
			'Whether a release manifest could be verified here was not checked.', ''));
	}
	else if (signing.usign === true && signing.key === true) {
		push(out, row('update', 'signing', 'Release signing (usign + key)', 'ok',
			'A release manifest fetched over the network can be verified here.', ''));
	}
	else if (signing.usign !== true) {
		push(out, row('update', 'signing', 'Release signing (usign + key)', 'warn',
			'usign is missing, so nothing fetched over the network can be verified.', ''));
	}
	else {
		push(out, row('update', 'signing', 'Release signing (usign + key)', 'warn',
			'No release key is installed, so this router refuses network updates. Updating the packages once from the app puts the key on.', ''));
	}

	if (facts.cabundle === null) {
		push(out, row('update', 'cabundle', 'HTTPS trust (ca-bundle)', 'unknown',
			'Whether this router has a certificate bundle was not checked.', ''));
	}
	else if (facts.cabundle === true) {
		push(out, row('update', 'cabundle', 'HTTPS trust (ca-bundle)', 'ok',
			'HTTPS certificates can be verified, so release downloads can run.', ''));
	}
	else {
		push(out, row('update', 'cabundle', 'HTTPS trust (ca-bundle)', 'warn',
			'No ca-certificates bundle: this router cannot verify an HTTPS certificate, so it cannot fetch updates itself.', ''));
	}
}

/**
 * Which installable groups are still worth offering.
 *
 * Only from answers, and only when installing could still change the answer.
 * A group whose capability is `null` is left out: a router that could not be
 * asked must not be told to install three packages it may already have. An
 * `optional` group is installable and never listed as missing - a VLAN-only
 * router without kmod-macvlan is not unfinished.
 */
export function missingGroups(facts) {
	let f = objectOr(facts);
	let ppp = objectOr(f.ppp);

	// THREE PARTS, THREE ANSWERS, and the order of the tests is the point: a
	// stack with one part definitively absent is `false` even when another part
	// could not be read, because installing the group still helps. Testing for
	// `null` first said `null` there, and then the pppoe ROW read "Missing the
	// pppd daemon" while the install list beside it offered nothing to install -
	// one answer telling somebody what is wrong and the other refusing to fix
	// it. Only a stack where NOTHING could be read is unknown.
	let pppd = has(f.tools, 'pppd');
	let stack = null;

	if (pppd === false || ppp.plugin === false || ppp.kmod === false)
		stack = false;
	else if (pppd === true && ppp.plugin === true && ppp.kmod === true)
		stack = true;

	let answers = {
		pppoe: stack,
		macvlan: ppp.macvlan,
		dnsmasq: has(f.tools, 'dnsmasq')
	};

	let out = [];

	for (let one in GROUPS) {
		if (one.optional === true)
			continue;

		let answer = answers[one.capability];

		if (answer === true || answer === null)
			continue;

		push(out, { key: one.key, title: one.title, packages: one.packages, purpose: one.purpose });
	}

	return out;
};

/** The worst status among `rows`, which is what a card shows. */
export function worst(rows) {
	let out = 'ok';

	for (let one in arrayOr(rows)) {
		if (intOr(RANK[one.status], 3) < intOr(RANK[out], 3))
			out = one.status;
	}

	return out;
};

/**
 * The whole verdict.
 *
 * `problem` is the one sentence that stops this router being managed at all,
 * or `''`. It is deliberately a small list: not OpenWRT, a base-system tool
 * that is absent, and no apk database. Everything else is a row.
 */
export function verdict(facts) {
	let f = objectOr(facts);
	let rows = [];
	let services = objectOr(f.services);
	let pkgDb = objectOr(f.pkgDb);

	let releaseLabel = join(' - ', filter([ text(f.release), text(f.board) ], (one) => length(one) > 0));

	if (!length(releaseLabel))
		releaseLabel = 'OpenWRT';

	if (f.isOpenwrt === null) {
		push(rows, row('core', 'openwrt', 'OpenWRT firmware', 'unknown',
			'This router did not say what it is running.', ''));
	}
	else if (f.isOpenwrt !== true) {
		push(rows, row('core', 'openwrt', 'OpenWRT firmware', 'bad', NOT_OPENWRT, ''));
	}
	else if (oldRelease(f.release)) {
		push(rows, row('core', 'openwrt', 'OpenWRT firmware', 'warn',
			releaseLabel + '. These packages are built for OpenWrt 25.12 and newer; nothing below that is tested.', ''));
	}
	else {
		push(rows, row('core', 'openwrt', 'OpenWRT firmware', 'ok', releaseLabel, ''));
	}

	push(rows, toolRow(f.tools, 'ubus', 'ubus system bus', 'Not found in PATH.'));
	push(rows, toolRow(f.tools, 'uci', 'uci configuration', 'Not found in PATH.'));
	push(rows, toolRow(f.tools, 'ip', 'iproute2 (ip)', 'Not found in PATH.'));
	push(rows, toolRow(f.tools, 'netifd', 'netifd', 'Not found in PATH.'));

	// Only ever about the process. With the binary missing the row above has
	// already said so, and `problem` has already stopped this router - saying it
	// twice in two vocabularies is what this file exists to avoid.
	if (has(f.tools, 'netifd') !== true) {
		push(rows, row('core', 'netifdrun', 'netifd running', 'unknown',
			'The netifd binary is missing or was not checked; the row above has the rest.', ''));
	}
	else if (services.netifd == 'stopped') {
		push(rows, row('core', 'netifdrun', 'netifd running', 'bad',
			'Installed, but not running. Every interface this router configures through UCI is brought up by netifd, so nothing applied here would take effect until it is started.', ''));
	}
	else if (services.netifd == 'running') {
		push(rows, row('core', 'netifdrun', 'netifd running', 'ok', 'Running', ''));
	}
	else {
		push(rows, row('core', 'netifdrun', 'netifd running', 'unknown',
			'Whether netifd is running could not be checked.', ''));
	}

	// Installed but not loaded is a warning, not a failure: `fw4 reload` or a
	// firewall restart fixes it, which is a very different next step from the
	// fw3 router the `bad` branch is about. No install is offered either way -
	// a router still on fw3 cannot be upgraded into fw4 from here without
	// taking its firewall down.
	let hasFw4 = (has(f.tools, 'fw4') === true && has(f.tools, 'nft') === true);
	let fw4Unknown = (has(f.tools, 'fw4') === null || has(f.tools, 'nft') === null);

	if (fw4Unknown && !hasFw4) {
		push(rows, row('firewall', 'fw4', 'Firewall4 (fw4 + nft)', 'unknown',
			'Whether firewall4 is installed was not checked.', ''));
	}
	else if (!hasFw4) {
		push(rows, row('firewall', 'fw4', 'Firewall4 (fw4 + nft)', 'bad', 'Not found. ' + FW4_MISSING, ''));
	}
	else if (services.fw4 == 'stopped') {
		push(rows, row('firewall', 'fw4', 'Firewall4 (fw4 + nft)', 'warn',
			'fw4 and nft are both installed, but no `inet fw4` table is loaded, so the firewall is not actually running. Masquerading for a managed pool will not happen until it is: `service firewall start` at a router shell.', ''));
	}
	else {
		push(rows, row('firewall', 'fw4', 'Firewall4 (fw4 + nft)', 'ok', 'Present, with its ruleset loaded', ''));
	}

	push(rows, policyRow(f));
	push(rows, conflictRow(f));
	push(rows, pppoeRow(f));

	let ppp = objectOr(f.ppp);

	if (ppp.macvlan === null) {
		push(rows, row('pppoe', 'macvlan', 'macvlan (per-slot MACs)', 'unknown',
			'Whether the macvlan module is present was not checked.', ''));
	}
	else if (ppp.macvlan === true) {
		push(rows, row('pppoe', 'macvlan', 'macvlan (per-slot MACs)', 'ok',
			'Present. A direct-mode pool can give each slot its own MAC on one carrier.', ''));
	}
	else {
		push(rows, row('pppoe', 'macvlan', 'macvlan (per-slot MACs)', 'warn',
			'Not installed. Direct carrier mode with mac_mode auto rides one macvlan per slot; without this module those devices will not come up.', 'macvlan'));
	}

	// Installed-but-stopped is deliberately not "dnsmasq is missing". The
	// package is there, so offering to install it again would be nonsense; what
	// is wrong is the service, and that is what the detail says.
	let hasDnsmasq = has(f.tools, 'dnsmasq');

	if (hasDnsmasq === null) {
		push(rows, row('extras', 'dnsmasq', 'dnsmasq (DHCP leases)', 'unknown',
			'Whether dnsmasq is installed was not checked.', ''));
	}
	else if (hasDnsmasq !== true) {
		push(rows, row('extras', 'dnsmasq', 'dnsmasq (DHCP leases)', 'warn',
			'Without it there are no DHCP leases to read, so the device table stays empty and WAN binding has nobody to assign.', 'dnsmasq'));
	}
	else if (services.dnsmasq == 'stopped') {
		push(rows, row('extras', 'dnsmasq', 'dnsmasq (DHCP leases)', 'warn',
			'Installed, but the service is not running. Nothing writes the lease file while it is down, so the device table empties out. Start it with `service dnsmasq start`.', ''));
	}
	else if (services.dnsmasq == 'running') {
		push(rows, row('extras', 'dnsmasq', 'dnsmasq (DHCP leases)', 'ok', 'Present and running', ''));
	}
	else {
		push(rows, row('extras', 'dnsmasq', 'dnsmasq (DHCP leases)', 'ok',
			'Present. Whether the service is running could not be checked.', ''));
	}

	let hasLogread = has(f.tools, 'logread');

	if (hasLogread === null) {
		push(rows, row('extras', 'logread', 'logread', 'unknown',
			'Whether logread is present was not checked.', ''));
	}
	else {
		push(rows, row('extras', 'logread', 'logread', hasLogread ? 'ok' : 'warn',
			hasLogread
				? 'Present'
				: 'Part of the base system. PPPoE dial errors are read from it; without it a failed session gives no reason.',
			''));
	}

	if (pkgDb.apk === true) {
		push(rows, row('install', 'pkgmgr', 'Package manager (apk)', 'ok', 'apk is available', ''));
	}
	else if (pkgDb.apk === null) {
		push(rows, row('install', 'pkgmgr', 'Package manager (apk)', 'unknown',
			'The package database could not be read, so whether apk is usable here is not known.', ''));
	}
	else if (pkgDb.opkg === true) {
		push(rows, row('install', 'pkgmgr', 'Package manager (apk)', 'bad',
			sprintf('These packages need OpenWrt 25.12 or newer. This router runs %s and still uses opkg.',
				length(text(f.release)) ? text(f.release) : 'an unknown release'), ''));
	}
	else {
		push(rows, row('install', 'pkgmgr', 'Package manager (apk)', 'bad', APK_REQUIRED, ''));
	}

	if (type(f.uid) != 'int') {
		push(rows, row('install', 'root', 'Root access', 'unknown', 'This process did not report a user id.', ''));
	}
	else if (f.uid == 0) {
		push(rows, row('install', 'root', 'Root access', 'ok', 'Running as root', ''));
	}
	else {
		push(rows, row('install', 'root', 'Root access', 'warn',
			sprintf('Running as uid %d. Installing packages needs root.', f.uid), ''));
	}

	let groups = missingGroups(f);

	push(rows, spaceRow(f.overlayFreeKb, length(groups) > 0));
	updateRows(f, rows);

	// The breaking gates, in the order they are tested. A router that fails one
	// of these is not half-supported: everything below would be describing a
	// machine nothing here can drive.
	let problem = '';

	if (f.isOpenwrt === false)
		problem = NOT_OPENWRT;

	if (!length(problem)) {
		let absent = [];

		for (let name in CORE_TOOLS) {
			if (has(f.tools, name) === false)
				push(absent, name);
		}

		if (length(absent)) {
			problem = 'This router is missing required command(s): ' + join(', ', absent) +
				'. These are part of the base system, so they cannot be installed from here.';
		}
	}

	if (!length(problem) && pkgDb.apk === false) {
		problem = (pkgDb.opkg === true)
			? sprintf('These packages need OpenWrt 25.12 or newer. This router runs %s and still uses opkg.',
				length(text(f.release)) ? text(f.release) : 'an unknown release')
			: APK_REQUIRED;
	}

	// AN UNKNOWN IS NOT A PASS. `ready` means every question was asked and every
	// answer was good; a row this agent could not read is neither. Without this
	// clause `verdict()` on a router that answered nothing at all came back
	// `ready` - eighteen unknown rows, no problem, and a state saying the
	// machine is fine - which is the same defect, in the same shape, that the
	// app's own probe shipped with and that this file's header is about. The
	// three states have no room for "no evidence", so the honest one of the
	// three is `attention`: something here has not been established.
	let bad = false;
	let unread = false;

	for (let one in rows) {
		if (one.status == 'bad')
			bad = true;
		else if (one.status == 'unknown')
			unread = true;
	}

	let state = 'ready';

	if (length(problem))
		state = 'blocked';
	else if (bad || unread || length(groups))
		state = 'attention';

	return { rows: rows, groups: groups, state: state, problem: problem };
};
