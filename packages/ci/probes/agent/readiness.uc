// `bm.agent.model.readiness` against the routers `tests/helpers/router.ts`
// already describes, read back as facts instead of as probe output.
//
// The healthy fixture is that file's router transcribed one field at a time:
// the same ten tools (`router.ts:16-27`), the same `25.12.0` and `Test Router`
// off its `===REL===` and `===BOARD===` blocks, uid 0 from `===IDU===`, and the
// 6144 free kilobytes its `df` line prints. The other two fixtures are that
// file's own options - `without: ['ip']`, `without: ['dnsmasq']`, `uid: '1000'`
// and a `===PKG===` with no apkdb - so a verdict that moves here and not there
// is a probe asserting about a router nobody has.
//
// The sentences and the thresholds are golden because the app says them too:
// SPACE_BAD_KB, SPACE_WARN_KB and the apk refusal are
// `openwrt/main/probe/text.ts`, and the row keys and the card list are what
// module 3.6.0's own `probe/checks.ts` carried before T83 deleted its
// checklist builder - minus the `agent` card, which is the app's business
// and not the router's. `agent/model/install_plan.uc:49-77` owns the three group names and the package
// list asserted below.
//
// WHAT IS BEING WATCHED is the null rule, because it is the reason this layer
// exists: a fact this router could not read is `null`, its row is `unknown`,
// and it offers nothing to install. Each of those is asserted against a `false`
// as much as against a `bad` - `check` compares types, so a null that has
// quietly become a false is a WRONG line rather than a pass, which is the exact
// defect the app's own probe shipped with.
//
// The one deliberate difference from the module's list is asserted too. There
// is no `iprule` row and no `ipfull` group anywhere in the answer (R21), and
// the `policyrouting` row that replaced it offers no install at all, because no
// package changes whether this kernel has more than one routing table.

import {
	CARDS, CORE_TOOLS, MIN_RELEASE_MAJOR, MIN_RELEASE_MINOR,
	SPACE_BAD_KB, SPACE_WARN_KB, APK_REQUIRED, NOT_OPENWRT, FW4_MISSING,
	releaseNumber, oldRelease, missingGroups, worst, verdict
} from 'bm.agent.model.readiness';

import { check, says, report } from 'probe';

// ------------------------------------------------------------------ fixtures

/**
 * `routerProbeOutput()` with no options at all, as facts.
 *
 * DIFFED FACT FOR FACT AT T44, and the result is written here so a drift shows
 * up as a contradiction rather than as nothing. Against
 * `tests/helpers/router.ts:127` (`routerProbeOutput`) and its `TOOLS` constant
 * at `:16-27`, every fact below that the app's shell probe also produced
 * agrees: the ten tool names in the same order, `release` 25.12.0, `board`
 * "Test Router", all three `ppp` halves, `pkgDb.apk`, `uid` 0,
 * `overlayFreeKb` 6144 (the `Available` column of its `===SPACE===` block),
 * `conflict` read with none foreign, and the three `services`.
 *
 * TWO DELIBERATE DIFFERENCES, both already decided:
 *   - the app's `===IPRULE===` block asked what the `ip` BINARY could do. R21
 *     retired that question; `policyRouting` here is read over netlink and
 *     manual tests 8, 18 and 50 carry the `superseded` sentences for it
 *     (`packages/docs/parity.md`, "The superseded sentences").
 *   - `mwan3`, `signing` and `cabundle` have no counterpart in that output at
 *     all. They are three of the fourteen separate answers D161 put in place
 *     of the single null the shell script used to collapse into, so the
 *     router now knows things the app's probe could never ask.
 */
function healthy() {
	return {
		isOpenwrt: true,
		release: '25.12.0',
		board: 'Test Router',
		tools: [ 'ubus', 'uci', 'ip', 'fw4', 'logread', 'nft', 'netifd', 'pppd', 'dnsmasq', 'apk' ],
		ppp: { plugin: true, kmod: true, macvlan: true },
		pkgDb: { apk: true, opkg: false },
		uid: 0,
		overlayFreeKb: 6144,
		policyRouting: true,
		conflict: { read: true, foreign: 0 },
		mwan3: { config: false, running: false },
		services: { netifd: 'running', dnsmasq: 'running', fw4: 'running' },
		signing: { usign: true, key: true },
		cabundle: true
	};
}

/**
 * Three blockers on one machine, which is how their order gets asserted: a
 * thing that did not say it is OpenWRT, with no `ip`, and with opkg.
 */
function blocked() {
	return {
		isOpenwrt: false,
		release: '24.10.2',
		board: 'Some NAS',
		tools: [ 'ubus', 'uci', 'netifd', 'logread' ],
		ppp: { plugin: false, kmod: false, macvlan: false },
		pkgDb: { apk: false, opkg: true },
		uid: 0,
		overlayFreeKb: 6144,
		policyRouting: true,
		conflict: { read: true, foreign: 0 },
		mwan3: { config: false, running: false },
		services: { netifd: 'running', dnsmasq: 'stopped', fw4: 'stopped' },
		signing: { usign: false, key: false },
		cabundle: false
	};
}

/**
 * A real router with things to say and nothing broken: no dnsmasq, no macvlan,
 * a firewall installed and not loaded, somebody else's policy rules, a login
 * that is not root, and 1.5 MB of overlay left.
 */
function attention() {
	return {
		isOpenwrt: true,
		release: '25.12.0',
		board: 'Test Router',
		tools: [ 'ubus', 'uci', 'ip', 'fw4', 'logread', 'nft', 'netifd', 'pppd', 'apk' ],
		ppp: { plugin: true, kmod: true, macvlan: false },
		pkgDb: { apk: true, opkg: false },
		uid: 1000,
		overlayFreeKb: 1500,
		policyRouting: true,
		conflict: { read: true, foreign: 2 },
		mwan3: { config: true, running: true },
		services: { netifd: 'running', fw4: 'stopped' },
		signing: { usign: true, key: false },
		cabundle: false
	};
}

// ------------------------------------------------------------------- helpers

/** The rows, or none, so nothing below indexes into a list a mutation emptied. */
function rowsOf(answer) {
	let rows = (type(answer) == 'object') ? answer.rows : null;

	return (type(rows) == 'array') ? rows : [];
}

/**
 * The row with that key, or an empty row.
 *
 * Not defensiveness - it is what lets a planted mutation be MEASURED.
 * `answer.rows[7].status` on a list that lost a row raises where it stands,
 * every assertion after it goes unread, and teeth reports "red, but not at".
 * With this, the one assertion about that row goes red and the rest still run.
 */
function rowFor(answer, key) {
	for (let one in rowsOf(answer)) {
		if (one.key == key)
			return one;
	}

	return { card: '', key: '', title: '', status: '', detail: '', group: '' };
}

/** Every row key, in the order the verdict pushed them. */
function keyLine(answer) {
	let out = [];

	for (let one in rowsOf(answer))
		push(out, one.key);

	return join(' ', out);
}

/** Whether any row offers that install group. */
function offersGroup(answer, name) {
	for (let one in rowsOf(answer)) {
		if (one.group == name)
			return true;
	}

	return false;
}

/** The group keys an answer offered, as one sentence. */
function groupLine(list) {
	let all = (type(list) == 'array') ? list : [];
	let out = [];

	for (let one in all)
		push(out, one.key);

	return join(', ', out);
}

/** The offered group with that key, or an empty one. */
function groupFor(list, key) {
	let all = (type(list) == 'array') ? list : [];

	for (let one in all) {
		if (one.key == key)
			return one;
	}

	return { key: '', title: '', packages: [], purpose: '' };
}

/** A release pair, or a pair of -1, so a null answer is read and not indexed. */
function rel(value) {
	let found = releaseNumber(value);

	return (type(found) == 'object') ? found : { major: -1, minor: -1 };
}

/** The healthy router with one top-level fact unanswered. */
function darkened(key) {
	let f = healthy();

	f[key] = null;

	return verdict(f);
}

// ---------------------------------------------------------------- the table

let cardKeys = [];

for (let one in CARDS)
	push(cardKeys, one.key);

check('four tools a router has to have', join(',', CORE_TOOLS), 'ubus,uci,ip,netifd');
check('apk arrives in release 25', MIN_RELEASE_MAJOR, 25);
check('and in its twelfth month', MIN_RELEASE_MINOR, 12);
check('under 512 KB an install is refused', SPACE_BAD_KB, 512);
check('under 2048 KB there is only just room', SPACE_WARN_KB, 2048);
check('a surface draws six cards, in one order', join(',', cardKeys),
	'core,firewall,pppoe,extras,install,update');

// ------------------------------------------------------------ releaseNumber

check('25.12.0 is a release number', rel('25.12.0').major, 25);
check('a leading zero is a number, not text', rel('26.01.0').minor, 1);
check('SNAPSHOT is no release number at all', releaseNumber('SNAPSHOT'), null);
check('nor is r28417', releaseNumber('r28417'), null);
check('nor is an empty string', releaseNumber(''), null);
check('nor is a release nobody reported', releaseNumber(null), null);

// ---------------------------------------------------------------- oldRelease

check('24.10 is older than this build is tested on', oldRelease('24.10.2'), true);
check('25.11 is one month short of it', oldRelease('25.11.9'), true);
check('25.12 is the first that is not old', oldRelease('25.12.0'), false);
check('26.01 is newer still', oldRelease('26.01.0'), false);
check('a snapshot is not old, it is unnumbered', oldRelease('SNAPSHOT'), false);

// --------------------------------------------------------------------- worst

check('nothing to judge is ok', worst([]), 'ok');
check('a list nobody read is ok too', worst(null), 'ok');
check('one bad row beats the other three',
	worst([ { status: 'ok' }, { status: 'unknown' }, { status: 'bad' }, { status: 'warn' } ]), 'bad');
check('a status nobody defined does not beat ok', worst([ { status: 'gibberish' } ]), 'ok');

// ----------------------------------------------------- a healthy 25.12 router

let good = verdict(healthy());

check('a healthy router is ready', good.state, 'ready');
check('with nothing stopping it', good.problem, '');
check('and eighteen rows, always', length(good.rows), 18);
check('every row key once, in one order', keyLine(good),
	'openwrt ubus uci ip netifd netifdrun fw4 policyrouting conflict pppoe macvlan dnsmasq logread pkgmgr root space signing cabundle');
check('nothing left to install', length(good.groups), 0);
check('the firmware row names release and board', rowFor(good, 'openwrt').detail, '25.12.0 - Test Router');
check('the kernel answered a numeric table', rowFor(good, 'policyrouting').status, 'ok');
says('six megabytes of overlay reads as six', rowFor(good, 'space').detail, /^6 MB free on the overlay$/);

// R21, three times: the row is gone, the package is gone, and the row that
// replaced it asks for nothing.
check('there is no iprule row any more', rowFor(good, 'iprule').key, '');
check('policy routing offers no install at all', rowFor(good, 'policyrouting').group, '');
check('and no row anywhere offers ip-full', offersGroup(good, 'ipfull'), false);

// ---------------------------------------------------------- a blocked machine

let stuck = verdict(blocked());

check('a machine that is not OpenWRT is blocked', stuck.state, 'blocked');
check('and the sentence is the one about trusting it', stuck.problem, NOT_OPENWRT);
check('the missing ip is a bad row of its own', rowFor(stuck, 'ip').detail, 'Not found in PATH.');

// The same machine once it says it is OpenWRT: the next gate in the order.
let noIp = blocked();

noIp.isOpenwrt = true;

says('a router with no ip is blocked by the tool',
	verdict(noIp).problem, /missing required command\(s\): ip\./);

// The order is CORE_TOOLS', not the order the tools happened to be read in.
let fewer = healthy();

fewer.tools = [ 'ubus', 'ip', 'nft', 'fw4', 'logread', 'pppd', 'dnsmasq', 'apk' ];

says('two absent tools are named in CORE_TOOLS order',
	verdict(fewer).problem, /command\(s\): uci, netifd\./);

// And with ip back, the third gate: a router that still uses opkg.
let opkg = healthy();

opkg.release = '24.10.2';
opkg.pkgDb = { apk: false, opkg: true };

let opkgAnswer = verdict(opkg);

check('an opkg router is blocked', opkgAnswer.state, 'blocked');
says('and the sentence names the release it runs',
	opkgAnswer.problem, /This router runs 24\.10\.2 and still uses opkg/);
check('its package row is bad', rowFor(opkgAnswer, 'pkgmgr').status, 'bad');
check('while being old is a row, not a blocker', rowFor(opkgAnswer, 'openwrt').status, 'warn');

let noPkg = healthy();

noPkg.pkgDb = { apk: false, opkg: false };

check('neither apk nor opkg says the apk sentence', verdict(noPkg).problem, APK_REQUIRED);

// -------------------------------------------------- a router needing attention

let att = verdict(attention());

check('a router with gaps needs attention', att.state, 'attention');
check('and attention is never a sentence', att.problem, '');
check('the one thing worth installing is dnsmasq', groupLine(att.groups), 'dnsmasq');
check('an absent dnsmasq warns rather than fails', rowFor(att, 'dnsmasq').status, 'warn');
check('macvlan warns as well', rowFor(att, 'macvlan').status, 'warn');
check('and its row does offer the group', rowFor(att, 'macvlan').group, 'macvlan');
check('but an optional group is never missing', groupFor(att.groups, 'macvlan').key, '');
check('a firewall installed and not loaded warns', rowFor(att, 'fw4').status, 'warn');
says('somebody elses rules are counted', rowFor(att, 'conflict').detail, /2 ip rule\(s\)/);
check('a login that is not root warns', rowFor(att, 'root').status, 'warn');
says('and the uid is in the sentence', rowFor(att, 'root').detail, /Running as uid 1000/);
says('1500 KB is one megabyte, floored', rowFor(att, 'space').detail, /^1 MB free on the overlay\./);

// Installed and stopped is never an offer to install the same package again.
let stopped = healthy();

stopped.services = { netifd: 'running', dnsmasq: 'stopped', fw4: 'running' };

let stoppedAnswer = verdict(stopped);

says('a stopped dnsmasq is told to be started',
	rowFor(stoppedAnswer, 'dnsmasq').detail, /service dnsmasq start/);
check('a stopped daemon is not a missing package', length(stoppedAnswer.groups), 0);

// The one place an unread fact is not `unknown`: dnsmasq is on disk, so the row
// is ok and says in words that the service was not asked about.
let unasked = healthy();

unasked.services = { netifd: 'running', fw4: 'running' };

check('dnsmasq present and unasked is still ok', rowFor(verdict(unasked), 'dnsmasq').status, 'ok');
says('though the detail says nobody asked',
	rowFor(verdict(unasked), 'dnsmasq').detail, /Whether the service is running could not be checked/);

// A router still on fw3: the one gap this agent will not offer to close.
let fw3 = healthy();

fw3.tools = [ 'ubus', 'uci', 'ip', 'netifd', 'logread', 'pppd', 'dnsmasq', 'apk' ];

let fw3Answer = verdict(fw3);

check('a router with no nft has no firewall4', rowFor(fw3Answer, 'fw4').status, 'bad');
says('and is sent to a firmware upgrade, not an install',
	rowFor(fw3Answer, 'fw4').detail, /^Not found\. /);
says('which is what FW4_MISSING says', FW4_MISSING, /firmware upgrade/);

// THE ONE FIXTURE WHOSE `attention` COMES FROM A `bad` ROW AND NOTHING ELSE, so
// that the `bad` half of `verdict()`'s state rule has an assertion of its own.
// Every other fact here is `healthy()`'s, so no row is `unknown` and nothing is
// offered to install: drop `bad` from that rule and this router reads `ready`
// with its firewall missing. Before T44 this was pinned on a `policyRouting` of
// false, which O92 established no router can produce.
check('a bad row and nothing else still asks for attention', fw3Answer.state, 'attention');
check('with nothing offered to install beside it', length(fw3Answer.groups), 0);
check('and no row left unread', worst(fw3Answer.rows) != 'unknown', true);

// A `policyRouting` OF false - a value no router can produce, pinned here so
// that its absence is asserted instead of assumed (O92, closed at T44). The
// controller answers `true` or `null` and nothing else: `policyRouting()` tests
// `type(routes.table(29999)) == 'array'` after both dumps have answered, and
// `api/rtnl_routes`'s `table(n)` returns an array on every road. The model used
// to render this value as `bad` - "policy routing is not built into this
// firmware" - a sentence no operator could ever be shown. It now reads as
// `unknown`, which is the true thing to say about a fact nobody produced, and
// the assertions below are what stop it quietly becoming a PASS instead.
let flat = healthy();

flat.policyRouting = false;

let flatAnswer = verdict(flat);

check('a policyRouting nobody can produce is not known, not a verdict',
	rowFor(flatAnswer, 'policyrouting').status, 'unknown');
check('and it is never read as the capability being present',
	rowFor(flatAnswer, 'policyrouting').status != 'ok', true);
check('an unknown row does not block the router', flatAnswer.problem, '');
check('it asks for attention instead', flatAnswer.state, 'attention');
check('and still offers no package', rowFor(flatAnswer, 'policyrouting').group, '');
says('and the row says the read is what is missing, not the firmware',
	rowFor(flatAnswer, 'policyrouting').detail, /Netlink could not be reached/);
check('which is the same row a null produces - one road, one sentence',
	rowFor(flatAnswer, 'policyrouting').detail,
	rowFor(darkened('policyRouting'), 'policyrouting').detail);

// --------------------------------------------------------------- the null rule

let dark = verdict(null);

check('a router that answered nothing is unknown throughout', worst(dark.rows), 'unknown');
check('it is offered nothing to install', length(dark.groups), 0);
check('and nothing is claimed to stop it', dark.problem, '');
// An unknown is not a pass. This used to read `ready` - eighteen unknown rows,
// no problem, and a state saying a machine nobody could ask a question of is
// fine - which is the app's own shipped defect in the same shape.
check('which is not ready, because nothing was read', dark.state, 'attention');

check('a tool list nobody read is unknown, not missing',
	rowFor(darkened('tools'), 'ubus').status, 'unknown');
check('and a tool nobody looked for blocks nothing', darkened('tools').problem, '');
check('netlink unreached is unknown, not bad',
	rowFor(darkened('policyRouting'), 'policyrouting').status, 'unknown');
check('an overlay that did not answer is unknown',
	rowFor(darkened('overlayFreeKb'), 'space').status, 'unknown');
says('and is never nought megabytes free',
	rowFor(darkened('overlayFreeKb'), 'space').detail, /did not report its free space/);
check('a process with no uid is unknown, not a warning',
	rowFor(darkened('uid'), 'root').status, 'unknown');

let quiet = healthy();

quiet.ppp = { plugin: true, kmod: true, macvlan: null };

check('an unchecked macvlan is unknown, not a warning',
	rowFor(verdict(quiet), 'macvlan').status, 'unknown');

let mute = healthy();

mute.signing = { usign: null, key: null };

check('an unchecked usign is unknown, not missing',
	rowFor(verdict(mute), 'signing').status, 'unknown');

let blind = healthy();

blind.pkgDb = { apk: null, opkg: null };

check('an unread package database is unknown', rowFor(verdict(blind), 'pkgmgr').status, 'unknown');
check('and a database nobody read does not block', verdict(blind).problem, '');

let half = healthy();

half.ppp = { plugin: null, kmod: true, macvlan: true };

check('half a PPPoE answer is unknown', rowFor(verdict(half), 'pppoe').status, 'unknown');
check('and no install is offered on a guess', rowFor(verdict(half), 'pppoe').group, '');

// -------------------------------------------------------------- missingGroups

check('a fact object with no facts offers nothing', length(missingGroups({})), 0);
check('a null fact object simply offers nothing', length(missingGroups(null)), 0);
check('and asking twice is still nothing', length(missingGroups(null)), 0);

let bare = healthy();

bare.tools = [ 'ubus', 'uci', 'ip', 'netifd', 'fw4', 'nft', 'logread', 'apk' ];

check('no pppd and no dnsmasq offers both, in table order',
	groupLine(missingGroups(bare)), 'pppoe, dnsmasq');
check('and the pppoe offer carries its three packages',
	join(' ', groupFor(missingGroups(bare), 'pppoe').packages), 'ppp ppp-mod-pppoe kmod-pppoe');

let noPlugin = healthy();

noPlugin.ppp = { plugin: false, kmod: true, macvlan: true };

check('a missing rp-pppoe plugin offers the group', groupLine(missingGroups(noPlugin)), 'pppoe');
says('and the row names the part that is absent',
	rowFor(verdict(noPlugin), 'pppoe').detail, /Missing the rp-pppoe plugin\./);

let partly = healthy();

partly.tools = [ 'ubus', 'uci', 'ip', 'netifd', 'fw4', 'nft', 'logread', 'dnsmasq', 'apk' ];
partly.ppp = { plugin: true, kmod: null, macvlan: true };

// One part definitively absent and another unread still offers the group: the
// row says pppd is missing, and an install list that offered nothing beside it
// would be one answer naming a fault and the other refusing to fix it.
check('pppd absent, the kernel unread, the group offered',
	groupLine(missingGroups(partly)), 'pppoe');
check('and that row says pppd is missing', rowFor(verdict(partly), 'pppoe').status, 'bad');

// ------------------------------------------------------------------ free space

let room = healthy();

room.overlayFreeKb = 2048;
check('2048 KB is enough room', rowFor(verdict(room), 'space').status, 'ok');

room.overlayFreeKb = 2047;
check('one kilobyte less is only just enough', rowFor(verdict(room), 'space').status, 'warn');

room.overlayFreeKb = 512;
check('512 KB is still only just enough', rowFor(verdict(room), 'space').status, 'warn');

room.overlayFreeKb = 511;
check('one less than that is too little to install into',
	rowFor(verdict(room), 'space').status, 'warn');

let cramped = attention();

cramped.overlayFreeKb = 511;
check('too little room with something to install is bad',
	rowFor(verdict(cramped), 'space').status, 'bad');

room.overlayFreeKb = -1;
check('a negative reading is unknown, not empty', rowFor(verdict(room), 'space').status, 'unknown');

report();
