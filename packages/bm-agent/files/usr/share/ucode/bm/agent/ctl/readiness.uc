// What this router has of what every feature needs, asked of the router
// itself rather than of a shell script.
//
// Ported from `bm/requirements.uc:49-183` - the 13-line `FACTS_SCRIPT` and the
// seven rows `report()` built out of its sentinel words. The ROWS are not here:
// `bm/agent/model/readiness.uc` has held them since T36, reproducing the app's
// own `probe/readiness.ts` verdict for the three states a router can be in.
// What this file does is READ the router and hand that model a `facts` object.
//
// ---------------------------------------------------------------------------
// THE SHELL SCRIPT IS GONE, AND THAT IS NOT THE SAME AS "NO SHELL"
//
// `FACTS_SCRIPT` was one `popen` of thirteen chained tests printing sentinel
// words, parsed back by matching those words. Three things were wrong with it
// and all three are why it went:
//
//  1. **A word that did not arrive was indistinguishable from a test that did
//     not run.** The whole script answered `null` or a set of words; a shell
//     that died half way through printed a prefix, and a prefix reads exactly
//     like a router missing everything after it.
//  2. **Nothing could be faked.** `popen` is not on any injection seam, so the
//     only probe that could exist for `report()` was one that ran a real shell
//     on the machine running the tests - which is why `probes/agent-
//     requirements.uc` is 53 lines and asserts the shape of a reply rather
//     than any fact in it.
//  3. **It duplicated readers that now exist.** `id -u`, `df -k`, `nft list
//     tables inet` and `command -v` each have an api door with its own
//     refusals, its own ceilings and its own probe.
//
// `shell.available()` still forks a `command -v` per tool, and the design says
// so in as many words (§11, T40: "`shell.available` per tool"). Eleven forks
// is more than one; what they buy is eleven separately-attributable answers -
// `null` for "not asked" per tool instead of one null for the lot - through a
// door a probe can attach a recorder to. That is the trade, written down.
//
// ---------------------------------------------------------------------------
// EVERY `probe/command.ts` SECTION, AND WHERE IT WENT
//
//   REL      `cat /etc/openwrt_release`          -> `api/board.release()`
//   BOARD    `ubus call system board`            -> `api/board.board()`
//   TOOLS    `command -v` x11                    -> `api/shell.available()`
//   PPP      three globs under /lib/modules      -> `api/fs.listDir/readText`
//   PKG      four database paths                 -> `api/fs.exists()`
//   IDU      `id -u`                             -> `api/proc.uid()`
//   SPACE    `df -k /overlay || df -k /`         -> `api/apk.freeKb()`
//   SERVICE  `pidof` x2, `nft list tables inet`  -> `api/procd.running()`,
//                                                   `api/firewall.loaded()`
//   CONFLICT (`probe/conflict.ts`)               -> `bm.wanbind rules`, else
//                                                   `api/rtnl_rules.band()`
//   AGENT    `ubus call bm.agent info`           -> THIS IS the agent
//   IPRULE   the FIB test for `ip-full`          -> SUPERSEDED (R21), below
//
// `AGENT` has no field here and needs none: the section exists so the app can
// find out whether an agent is installed, and a reply from this file is that
// answer. `DONE` is a terminator for a stream that no longer exists.
//
// **IPRULE IS SUPERSEDED, NOT DROPPED (R21, [P7]).** The app's FIB test exists
// to tell BusyBox `ip` from iproute2's `ip-full`, and offers `ip-full` when it
// fails. Since 2.4.0 every rule and route this project writes goes over
// netlink and no router-side code opens the `ip` binary at all, so a missing
// `ip-full` cannot stop a rule being written. What replaces it is a fact about
// the KERNEL rather than about a binary: `policyRouting`, true when
// `rtnl.routes4().table(29999)` could be read. `packages/docs/parity.md:101,
// 111, 138` carry the `superseded` rows for manual tests 8, 18 and 50, and
// `packages/docs/architecture.md` carries the sentence that replaces them.
// The router's own `GROUPS` lost `ipfull` at T36 already
// (`bm/agent/model/install_plan.uc:49`); the app's `packages.ts` keeps it
// until module 3.7.0, and `bm/requirements.uc` keeps its own four-group table
// until the `install_packages` verb itself retires at 3.0.0.
//
// ---------------------------------------------------------------------------
// THE DAEMON IS OPTIONAL, AND NOT ASKING IT IS A ROAD RATHER THAN AN ERROR
//
// `options.caller` is the same five-argument shape `agent/ctl/capacity.uc`
// documents - `caller(object, method, args, cb, settle)` - and it is OPTIONAL
// here where it is required there. The difference is that a capacity report
// with no daemon answers is still the report, while `bands.foreign` has a
// second source: this agent links `api/rtnl` anyway, so it can count the rules
// in bm-wanbind's own priority bands itself. NO CALLER AND A DAEMON THAT DID
// NOT ANSWER THEREFORE TAKE ONE ROAD, which is the road that reads netlink.
//
// **WHAT THE IN-PROCESS COUNT CANNOT DO, said rather than left to be found.**
// `bm.wanbind`'s own `bands.foreign` classifies every rule first - the
// kernel's three, a binding's stamped priority, an instance's catch-all, a
// seated client - and counts only what is left
// (`bm/wanbind/model/monitor_classify.uc:465-566`,
// `bm/wanbind/model/monitor_report.uc:526-554`). That classification needs the daemon's configuration and
// its seating state, and this file has neither. What it counts is every rule
// in the band. On the two routers the fallback is FOR - bm-wanbind absent, or
// stopped, both of which leave the band empty, because the init script flushes
// on stop - the two answers agree. On a router whose daemon CRASHED without
// flushing they do not: every rule it left behind is counted as somebody
// else's. That is an over-count in the safe direction (a warning row saying
// look at `bmwan rules`, on a router that has just crashed a daemon) and it is
// the reason the daemon's own answer is preferred whenever there is one.

import { loaded as fw4Loaded } from 'bm.api.firewall';
import { freeKb } from 'bm.api.apk';
import { hookArmed } from 'bm.api.dnsmasq';
import { exists as onDisk, listDir, listDirRead, readText } from 'bm.api.fs';
import { uid as processUid, processRunning } from 'bm.api.proc';
import { running as serviceRunning } from 'bm.api.procd';
import { routes4 } from 'bm.api.rtnl_routes';
import { rules4 } from 'bm.api.rtnl_rules';
import { available } from 'bm.api.shell';
import { board as boardInfo, release as releaseInfo } from 'bm.api.board';

import {
	CATCH_ALL_PREF_BASE,
	DIRECT_PREF_BASE,
	DIRECT_PREF_SPAN,
	LOCAL_PREF_BASE,
	LOCAL_PREF_SPAN,
	TABLE_MAIN
} from 'bm.model.bands';
import { addrs4 } from 'bm.api.rtnl_links';
import { get as uciGet, sectionsOfType } from 'bm.api.uci';
import { isRefusal, reasonOf } from 'bm.lib.errors';
import { debug } from 'bm.lib.log';
import { number, text } from 'bm.lib.uci_values';
import { CARDS, verdict } from 'bm.agent.model.readiness';

/** The eleven names `probe/command.ts:27-38` asks `command -v` for, in its
 * order. Kept identical so a row the app draws and a row this answers are
 * about the same question. */
const TOOLS = [
	'ubus', 'uci', 'ip', 'fw4', 'logread', 'nft', 'netifd', 'pppd', 'dnsmasq',
	'opkg', 'apk'
];

/** The routing table the policy-routing test reads. A number no router
 * configures, so the read succeeding is the CAPABILITY answering and not a
 * route existing - an empty table is a pass, which is the whole of manual
 * test 50. */
const PROBE_TABLE = 29999;

/** The four package databases `probe/command.ts:99` looks for. */
const APK_DB = [ '/lib/apk/db/installed', '/usr/lib/apk/db/installed' ];
const APK_WORLD = '/etc/apk/world';
const OPKG_DB = '/usr/lib/opkg/status';

const PPPD_PLUGINS = '/usr/lib/pppd';
const MODULES = '/lib/modules';
const BUILTIN = 'modules.builtin';
const KEYS = '/usr/share/bm/keys';
const CA_BUNDLE = '/etc/ssl/certs/ca-certificates.crt';

/** The file only OpenWrt ships, named here because `api/board.release()`
 * reports which of its two sources answered and this is the one that is
 * evidence of the distribution. */
const OPENWRT_RELEASE = '/etc/openwrt_release';
const MWAN3_CONFIG = '/etc/config/mwan3';

/** bm-wanbind's own configuration. Its PRESENCE is how this file tells a
 * router that has the package from one that never had it - see
 * `wanbindConfig()`. */
const WANBIND_CONFIG = '/etc/config/bm_wanbind';
const MWAN3_PROCESS = 'mwan3track';

/** `modules.builtin` is a list of paths, one per line. A ceiling like every
 * other read here; a kernel's list is a few tens of kilobytes. */
const BUILTIN_BYTES = 262144;

/**
 * NO PATTERN GOES TO `listDir`, AND EVERY MATCH BELOW IS MADE HERE.
 *
 * `api/fs.listDir(path, pattern)` hands the pattern to `lsdir` itself, where
 * it is an fnmatch or a regex - and this file's three globs are the kind that
 * are easier to read than to write in either. `pppoe.ko*` has to match
 * `pppoe.ko`, `pppoe.ko.gz` and `pppoe.ko.xz` and must NOT match
 * `macvlan.ko`; `*pppoe.so` has to match `rp-pppoe.so` and not `pppoe.so.bak`.
 * Spelled here they are two plain string tests a reader can check.
 *
 * `api/dnsmasq.hookArmed` filters its own names for a different reason and
 * says so in its header, so this is the tree's second instance rather than
 * its first.
 *
 * IT ALSO REMOVES A DEPENDENCE ON SOMETHING NO PROBE COULD CHECK.
 * `packages/ci/fakes/fs.uc:232-241` accepts a `pattern` argument and ignores
 * it - every name under the directory comes back whatever is asked for - so a
 * controller filtering through `lsdir` reads every module as installed the
 * moment one module is. That is how this was first written and how the probe
 * caught it; the fake is not fixed here because nothing else in the tree
 * passes a pattern, and making the one caller stop needing it is the smaller
 * change. Recorded so the next caller that wants one knows.
 */
function startsWith(name, prefix) {
	return (substr(text(name), 0, length(prefix)) == prefix);
}

function endsWith(name, suffix) {
	let one = text(name);

	return (length(one) >= length(suffix) && substr(one, length(one) - length(suffix)) == suffix);
}

/** A door's answer as a plain boolean, or null for "not asked".
 *
 * THE REFUSAL IS A NULL HERE AND THAT IS DELIBERATE. `api/shell.available`
 * answers a refusal object for an argv it would not build, and an object is
 * truthy - so a caller that did not test the shape would read "this tool is
 * present" off a refusal to look for it. The model's own vocabulary has three
 * values and `null` is the one that means "not asked", which is what a refusal
 * is from the model's point of view. The sentence still goes to `logread`. */
function asked(answer, what) {
	if (type(answer) == 'bool')
		return answer;

	if (isRefusal(answer))
		debug('readiness: ' + what + ' was refused: ' + reasonOf(answer));

	return null;
}

/** Every tool that answered present, as the array the model's `has()` reads -
 * or null when not one of them could be asked.
 *
 * NULL ONLY WHEN EVERY ANSWER WAS NULL, because the model reads this list with
 * "is the name in it": a tool that answered false is simply absent from the
 * array, and a list built from nine answers and two nulls would report those
 * two as missing rather than as unread. That is the one place this shape
 * cannot carry a per-tool null, and it is why the whole-list null exists. */
function toolsPresent() {
	let out = [];
	let answers = 0;

	for (let name in TOOLS) {
		let found = asked(available(name), 'command -v ' + name);

		if (found === null)
			continue;

		answers++;

		if (found)
			push(out, name);
	}

	return (answers > 0) ? out : null;
}

/** Whether a name appears anywhere under `/lib/modules/*`, as a `.ko` file or
 * as a line of that kernel's `modules.builtin`.
 *
 * `bm/requirements.uc:50-51`'s two globs and its `grep -qs`, without the
 * shell. Null when `/lib/modules` itself would not list - a router whose
 * module tree is unreadable has not said the module is absent.
 *
 * EACH PER-VERSION DIRECTORY GOES THROUGH `listDirRead`, NOT `listDir`, FOR
 * THE SAME REASON THE OUTER ONE ABOVE IS NULL ON A BAD READ. A version
 * directory that IS THERE but that the kernel would not open (permissions, a
 * transient EIO) has said nothing about whether `name.ko` lives inside it -
 * folding that refusal to `[]`, which is what this used to do, made the loop
 * find nothing and fall through to `false`, indistinguishable from a
 * directory that opened cleanly and was simply empty. `listDirRead`'s `why`
 * is what tells the two apart: `'unreadable'` records the refusal in
 * `unreadable` below without stopping the scan, and `'missing'` - a version
 * directory gone between the two listings - folds to `[]` exactly like an
 * ordinary empty read, because a directory not being there is honest absence
 * and not a failure. Each per-version directory is read ONCE, into `listed`,
 * rather than twice.
 *
 * A `true` FOUND IN ANY VERSION WINS OVER AN UNREADABLE ONE IN ANOTHER. The
 * loop does not stop at the first unreadable directory - a later version may
 * still name the module - so `unreadable` is only consulted after the whole
 * scan: `null` in place of `false` when nothing definite turned up anywhere
 * and at least one version's directory could not be read. Reaching `false`
 * now means every version directory (and every `modules.builtin`) was read
 * and none of them named this module - the honest "not installed" the first
 * paragraph above promises, and nothing weaker than that.
 */
function moduleInstalled(name) {
	let versions = listDir(MODULES);

	if (type(versions) != 'array')
		return null;

	let unreadable = false;

	for (let version in versions) {
		let dir = MODULES + '/' + version;
		let listed = listDirRead(dir, null);

		if (listed.why == 'unreadable')
			unreadable = true;

		for (let file in (listed.entries !== null) ? listed.entries : []) {
			if (startsWith(file, name + '.ko'))
				return true;
		}

		let builtin = readText(dir + '/' + BUILTIN, BUILTIN_BYTES);

		if (type(builtin) != 'string')
			continue;

		for (let line in split(builtin, '\n')) {
			if (index(trim(line), name) >= 0)
				return true;
		}
	}

	return unreadable ? null : false;
}

/** Whether the rp-pppoe plugin is installed: `/usr/lib/pppd/<version>/
 * *pppoe.so`, which is `bm/requirements.uc:49`'s first glob.
 *
 * NULL ON EITHER DOOR, FOR THE SAME REASON `moduleInstalled` ABOVE NOW USES
 * BOTH. The outer `listDir(PPPD_PLUGINS)` null already meant "the plugin
 * directory itself would not list"; each per-version directory now goes
 * through `listDirRead` rather than `listDir` so an unreadable one (`why ==
 * 'unreadable'`) is not folded into the same `[]` a directory that opened and
 * was simply empty produces - the fold this function used to make, and the
 * one that turned "could not read this version's plugin directory" into a
 * `bad` readiness row for a plugin that may be installed. `why == 'missing'`
 * still folds to `[]`: a version directory not being there is ordinary
 * absence, not a read failure. Each per-version directory is read ONCE, into
 * `listed`, rather than twice.
 *
 * A `true` FOUND IN ANY VERSION WINS OVER AN UNREADABLE ONE IN ANOTHER: the
 * loop keeps scanning past an unreadable directory instead of stopping
 * there, and only answers `null` in place of `false` when nothing true
 * turned up anywhere and at least one version's directory could not be read.
 * `false` now means every version directory opened cleanly and none of them
 * held a matching plugin.
 */
function pppoePlugin() {
	let versions = listDir(PPPD_PLUGINS);

	if (type(versions) != 'array')
		return null;

	let unreadable = false;

	for (let version in versions) {
		let listed = listDirRead(PPPD_PLUGINS + '/' + version, null);

		if (listed.why == 'unreadable')
			unreadable = true;

		for (let file in (listed.entries !== null) ? listed.entries : []) {
			if (endsWith(file, 'pppoe.so'))
				return true;
		}
	}

	return unreadable ? null : false;
}

/** `'running'`, `'stopped'`, or `''` for a question procd did not answer -
 * the three the model's `services` object is read for. */
function serviceState(name) {
	let up = serviceRunning(name);

	if (up === true)
		return 'running';

	if (up === false)
		return 'stopped';

	return '';
}

/**
 * Whether this kernel steers a packet by numeric routing table.
 *
 * THE READ SUCCEEDING IS THE ANSWER, not what came back in it. Table 29999
 * holds nothing on any router anybody has configured, so an empty array is a
 * kernel that parsed the table number and looked it up, and a null is netlink
 * refusing to be read. Asserting on the CONTENTS would fail every fresh
 * router, which is manual test 50 exactly.
 *
 * BOTH DUMPS, because the capability has two halves and one of them is the
 * rule machinery: a kernel built without `CONFIG_IP_MULTIPLE_TABLES` has no
 * FIB rules to dump, and `rules()` answering null is the nearest thing to a
 * refusal netlink gives. A route dump alone would call that router capable.
 *
 * **THIS FACT CANNOT BE `false`, AND THE MODEL NO LONGER PRETENDS IT CAN**
 * (O92, closed at T44). `packages/docs/architecture.md` defines it as "read
 * succeeded ... `read:false` only when rtnl is unusable", which is two-valued
 * by construction - `true`, or `null` - and the line below cannot produce a
 * third: `table(n)` builds and returns an array on every road it has
 * (`bm/api/rtnl_routes.uc`, the `table` member of the handle `routes4()`
 * answers with), so by the time both dumps have answered, the `type(...) ==
 * 'array'` test is a constant `true`. The model used to carry a THIRD branch
 * whose sentence was "This kernel refused a numeric routing table, so policy
 * routing is not built into this firmware", and no operator could ever have
 * been shown it. The shell test it replaced could produce that verdict: it ran
 * the `ip` binary and read iproute2's own error text, and the capability it
 * was testing was the BINARY's (`bm/requirements.uc:53-54`), which is exactly
 * the thing R21 retired. T44 deleted the branch rather than leaving a sentence
 * nobody can read; `bm/agent/model/readiness.uc`'s `policyRow` now answers
 * `ok` for `true` and `unknown` for everything else, which is this tree's own
 * idiom for a tri-state fact and changes no reachable output.
 *
 * WHAT THE `ok` ROW IS ACTUALLY RESTING ON, since the paragraph above makes
 * it worth saying plainly: the RULE dump. `rules4()` answering at all is the
 * evidence - a kernel built without `CONFIG_IP_MULTIPLE_TABLES` has no FIB
 * rules to dump - and the route-table lookup below adds the second half of
 * the same question in a shape that can only agree. That is why both are
 * asked and why neither alone is the test.
 */
function policyRouting() {
	let seen = rules4();

	if (seen === null)
		return null;

	let all = routes4();

	if (all === null || type(all.table) != 'function')
		return null;

	return (type(all.table(PROBE_TABLE)) == 'array');
}

/**
 * The band edges and the priorities the CONFIGURATION accounts for.
 *
 * Read off `/etc/config/bm_wanbind` and not assumed, and read through
 * `api/uci`, which works with the daemon stopped - which is the whole point,
 * because this is the road taken when it is. A router that moved its bases
 * would otherwise have its own rules counted as somebody else's.
 *
 * `claimed` is every `pref` a `direct` section carries, switched off ones
 * included, for the reason `agent/ctl/capacity.uc` counts them the same way:
 * a section holds its number whether or not it is enabled.
 */
function wanbindConfig() {
	let claimed = {};
	let sections = sectionsOfType('bm_wanbind', 'direct');

	for (let one in (type(sections) == 'array') ? sections : []) {
		let pref = number(one.options.pref, 0);

		if (pref >= 1)
			claimed[sprintf('%d', pref)] = true;
	}

	// INSTALLED IS THE CONFIG FILE, not an empty section walk.
	// `api/uci.sectionsOfType` answers `[]` for a package that loads and has
	// no sections of that type AND for one this router has never had, so a
	// router without bm-wanbind read as a router with bm-wanbind and no
	// bindings - which is the road that counts every rule in the band. The
	// file is the thing that is either there or not.
	return {
		installed: (onDisk(WANBIND_CONFIG) === true),
		claimed: claimed,
		local: number(uciGet('bm_wanbind', 'main', 'local_pref_base'), LOCAL_PREF_BASE),
		direct: number(uciGet('bm_wanbind', 'main', 'direct_pref_base'), DIRECT_PREF_BASE),
		catchAll: number(uciGet('bm_wanbind', 'main', 'catch_all_pref_base'), CATCH_ALL_PREF_BASE)
	};
}

/** Every IPv4 address this router holds, as a set, or null. */
function ownAddresses() {
	let all = addrs4();

	if (all === null || type(all.all) != 'function')
		return null;

	let out = {};

	for (let one in all.all()) {
		let ip = text(one.ip);

		if (length(ip))
			out[ip] = true;
	}

	return out;
}

/** The host half of a CIDR, or the string itself when it carries no mask. */
function hostOf(value) {
	let one = text(value);
	let cut = index(one, '/');

	return (cut < 0) ? one : substr(one, 0, cut);
}

/**
 * `bands.foreign` counted here, from netlink, for the router whose daemon is
 * not answering.
 *
 * THE NAIVE COUNT IS A KNOWN BUG AND IS NOT WHAT THIS DOES. Counting every
 * rule between the two bases is what `openwrt/main/probe/conflict.ts:41-46`
 * calls "the first instance of this bug": every one-to-one binding sits in
 * that range, so creating a binding made the router report a conflict and the
 * remedy offered was to delete the rule just asked for. The app's own
 * fallback carries four exclusions for it; the three that apply here are
 * below, and the fourth (the direct band as a whole) is replaced by something
 * better, because this process can read the configuration the app could not:
 *
 *   - a priority a `direct` SECTION claims is the daemon's, enabled or not.
 *     That is sharper than excluding the band, which also hides a stranger
 *     who numbered a rule inside it.
 *   - the LAN-local band, matched on the number AND the shape
 *     (`from all to <cidr> lookup main`), exactly as the app matches it.
 *   - a rule selecting on one of the router's own addresses, in either
 *     direction: netifd's two rules for an interface with a table of its own.
 *
 * **THE INSTANCE BANDS ARE NOT COUNTED AT ALL**, and that is the limit of
 * what a stopped daemon leaves readable. An instance seats clients at
 * priorities allocated at RUN time, held in the daemon's own state and in no
 * config file, so nothing here can tell one of those from a stranger's rule
 * at the same number. Counting them would put every seated client in the
 * warning; excluding the whole range hides a real competitor there. The range
 * is excluded and this paragraph is the record of it - `bmwan rules` is the
 * answer for that router, and the daemon's own count is used whenever it
 * answers.
 *
 * `read:false` where bm-wanbind is INSTALLED and netlink would not answer;
 * `{read:true, foreign:0}` where it is not installed at all, because a
 * package that is not there has no bands for anything to be foreign in.
 */
function foreignInBands() {
	let config = wanbindConfig();

	if (config.installed !== true)
		return { read: true, foreign: 0 };

	let all = rules4();

	if (all === null || type(all.band) != 'function')
		return { read: false, foreign: 0 };

	let inside = all.band(config.local, config.catchAll - 1);

	if (type(inside) != 'array')
		return { read: false, foreign: 0 };

	let mine = ownAddresses();
	let count = 0;

	for (let one in inside) {
		if (exists(config.claimed, sprintf('%d', one.pref)))
			continue;

		if (one.pref >= config.local && one.pref < config.local + LOCAL_PREF_SPAN &&
		    !length(text(one.cidr)) && length(text(one.dst)) && one.table == TABLE_MAIN)
			continue;

		// The instance bands: everything at or above the rule base, which is
		// where an instance's own client and catch-all rules are allocated.
		if (one.pref >= config.direct + DIRECT_PREF_SPAN)
			continue;

		if (mine !== null && length(text(one.cidr)) && mine[hostOf(one.cidr)] === true)
			continue;

		if (mine !== null && !length(text(one.cidr)) && length(text(one.dst)) &&
		    mine[hostOf(one.dst)] === true)
			continue;

		count++;
	}

	return { read: true, foreign: count };
}

/**
 * What bm-wanbind says about its own bands, or what netlink says instead.
 *
 * `done({read, foreign})` - always, on every road, because this is the one
 * fact in the file that can arrive late and the rest of the report waits on
 * it.
 */
function conflictFrom(caller, done) {
	if (type(caller) != 'function') {
		done(foreignInBands());

		return;
	}

	let answered = false;

	caller('bm.wanbind', 'rules', { bands_only: true }, (answer) => {
		let data = (type(answer) == 'object' && answer.ok === true) ? answer.data : null;
		let bands = (type(data) == 'object' && data.read === true && type(data.bands) == 'object')
			? data.bands
			: null;

		if (bands === null)
			return;

		answered = true;
		done({ read: true, foreign: number(bands.foreign, 0) });
	}, () => {
		// THE SETTLE, NOT THE CALLBACK, is what guarantees an answer - the same
		// rule `agent/ctl/capacity.uc` is built on [U2]. A refused defer, a lost
		// connection and a reply callback that raised all reach here, and any
		// of them leaves `answered` false, which is the netlink road.
		if (!answered)
			done(foreignInBands());
	});
}

/** Whether mwan3 is configured and whether it is running. Either may be null -
 * "not asked" - and the model only warns when BOTH are true. */
function mwan3() {
	let running = processRunning(MWAN3_PROCESS);

	return {
		config: onDisk(MWAN3_CONFIG),
		running: (type(running) == 'bool') ? running : null
	};
}

/** Whether a release key is installed: any `.pub` under the key directory. */
function releaseKey() {
	let found = listDir(KEYS, null);

	if (type(found) != 'array')
		return null;

	for (let file in found) {
		if (endsWith(file, '.pub'))
			return true;
	}

	return false;
}

/** Everything the model needs, read off this router. */
function factsOf(tools, conflict) {
	let release = releaseInfo();
	let board = boardInfo();
	let apkDb = (onDisk(APK_DB[0]) === true || onDisk(APK_DB[1]) === true || onDisk(APK_WORLD) === true);
	let opkgDb = onDisk(OPKG_DB);

	// A DISTRIBUTION THIS ROUTER NAMED, and null when it named nothing.
	//
	// ONLY THE BUS CARRIES THE NAME. `api/board.release()` answers
	// `{version, arch, target, source}` and NO `distribution` - procd is what
	// renames os-release's `NAME` to that key, so it is on `board()`'s reply
	// and nowhere else (`api/board.uc:258-261`). A first draft here read
	// `release.distribution`, which is a key that does not exist and reads as
	// an unnamed router on every road.
	//
	// So the second source is the FILE rather than a second name: nothing but
	// OpenWrt ships `/etc/openwrt_release`, and `release().source` says which
	// of the two files answered. A router with no bus and that file present
	// is OpenWrt; one with neither is null, never false, because "this
	// machine did not say" is not "this machine said no".
	let said = '';

	if (type(board) == 'object' && type(board.release) == 'object')
		said = text(board.release.distribution);

	let isOpenwrt = null;

	if (length(said))
		isOpenwrt = (lc(said) == 'openwrt');
	else if (type(release) == 'object' && text(release.source) == OPENWRT_RELEASE)
		isOpenwrt = true;

	return {
		isOpenwrt: isOpenwrt,
		release: (type(release) == 'object') ? text(release.version) : '',
		board: (type(board) == 'object') ? text(board.model) : '',
		tools: tools,
		services: {
			// procd registers /sbin/netifd through /etc/init.d/network.
			netifd: serviceState('network'),
			dnsmasq: serviceState('dnsmasq'),
			// fw4 IS NOT A PROCD SERVICE QUESTION. `service firewall` runs
			// fw4 and exits; what says the firewall is up is whether the
			// `inet fw4` table is loaded, which is what the app's own SERVICE
			// section reads too (`probe/command.ts:163`).
			fw4: (fw4Loaded(null) === true) ? 'running' : ((fw4Loaded(null) === false) ? 'stopped' : '')
		},
		ppp: {
			plugin: pppoePlugin(),
			kmod: moduleInstalled('pppoe'),
			macvlan: moduleInstalled('macvlan')
		},
		policyRouting: policyRouting(),
		conflict: conflict,
		mwan3: mwan3(),
		pkgDb: { apk: apkDb, opkg: opkgDb },
		uid: processUid(),
		overlayFreeKb: freeKb(null),
		signing: {
			usign: asked(available('usign'), 'command -v usign'),
			key: releaseKey()
		},
		cabundle: onDisk(CA_BUNDLE)
	};
}

/**
 * The whole verdict: `{ok, rows, groups, cards, state, problem, hookArmed, facts}`.
 *
 * `options.caller` is optional - see the header. `options.done(reply)` gets
 * the answer; it is also RETURNED when the caller finished inline, and null
 * when it did not, which is the same contract `agent/ctl/capacity.report()`
 * keeps and for the same reason.
 *
 * `hookArmed` rides along rather than becoming a row. It is `{armed, reason}`
 * from `api/dnsmasq`, and it answers a question no row asks: whether dnsmasq
 * is actually CALLING the lease hook, which is a different fact from dnsmasq
 * being installed and running [N8]. A router where the hook appeared after the
 * last reload has every dnsmasq row green and no leases reaching this agent.
 * It is not a row because the model's row set is the app's verdict reproduced
 * (`probe/readiness.ts`), and the app has no such row to reproduce; inventing
 * one here would make two surfaces disagree about a checklist.
 *
 * `facts` is what the verdict was read off, handed back whole (T71). A caller
 * that wants the module's own capability object - which tools answered, which
 * services are up, how much overlay is free - would otherwise have to ask this
 * router a second time over a shell, and the two answers would be of two
 * different moments. Nothing here reads `facts` back: it is the same object
 * `verdict` was given, so a row and the fact under it cannot disagree.
 */
export function report(options) {
	let opts = (type(options) == 'object') ? options : {};
	let done = (type(opts.done) == 'function') ? opts.done : function() {};
	let answer = null;

	// The tools first, because every road below reads them and the daemon call
	// must not decide how many forks this costs.
	let tools = toolsPresent();

	conflictFrom(opts.caller, (conflict) => {
		let facts = factsOf(tools, conflict);
		let said = verdict(facts);

		answer = {
			ok: true,
			rows: said.rows,
			groups: said.groups,
			cards: CARDS,
			state: said.state,
			problem: said.problem,
			hookArmed: hookArmed(),
			facts: facts
		};

		done(answer);
	});

	return answer;
};

/**
 * One 2.5.0 row from the model's own, by key.
 *
 * `warnOk` IS THE WHOLE OF THE TRANSLATION, and it is per row because 2.5.0's
 * `ok` and the model's `status` do not mean the same thing. 2.5.0 asked "is
 * the requirement met"; the model asks "how bad is this", and its middle value
 * `warn` covers two different findings - a package that is not installed, and
 * a package that is installed and not doing its job. Mapped bluntly, every
 * `warn` to `false`, a router whose dnsmasq is merely STOPPED would have its
 * `dnsmasq` row flip from pass to fail against `bm/requirements.uc:151-154`,
 * which read `seen.dnsmasq` and said so in the detail: "Installed but not
 * running". Same for fw4 with no ruleset loaded (`:156-164`). So:
 *
 *   `warnOk: true`   a warning is still a pass - fw4 is there, dnsmasq is
 *                    there. Anything a package would fix already carries a
 *                    `group`, and a group makes the row false whatever this
 *                    says.
 *   `warnOk: false`  a warning IS the failure - `signing` and `cabundle`,
 *                    which 2.5.0 read as met or not met with no middle
 *                    (`:166-180`) and where nothing on this router is
 *                    "installed but idle".
 */
function legacyRow(byKey, id, key, label, group, warnOk) {
	let one = byKey[key];

	if (type(one) != 'object')
		return { id: id, label: label, ok: null, detail: 'This router was not asked.', group: null };

	let offered = length(text(one.group)) ? text(one.group) : null;
	let met = null;

	if (one.status == 'ok')
		met = true;
	else if (one.status == 'bad')
		met = false;
	else if (one.status == 'warn')
		met = (warnOk === true && offered === null);

	return {
		id: id,
		label: label,
		ok: met,
		detail: text(one.detail),
		group: (offered !== null) ? offered : group
	};
}

/**
 * The projection itself.
 *
 * THE `iprule` ROW KEEPS ITS ID AND CHANGES WHAT IT MEANS, which is the one
 * place this is not a rename. Its 2.5.0 reading was "the `ip` binary accepted
 * a numeric table" and its fix was `install_packages {group:'ipfull'}`; it now
 * carries the `policyrouting` row - a kernel capability - and offers NO group,
 * because no package changes it (R21). A 3.5.0 module reading this sees a row
 * that passes on every router where it used to pass, and on the one router
 * where it now fails it is told the truth instead of being sold `ip-full`.
 *
 * `group` ON THE OTHER SIX IS THE MODEL'S WHEN THE MODEL OFFERS ONE, and the
 * argument here only when it does not. They agree today - the model's row
 * carries `pppoe`, `macvlan` and `dnsmasq` on exactly the roads 2.5.0 did -
 * and the argument is what keeps the old reply's promise if they ever stop
 * agreeing, rather than letting a row say "missing" and offer nothing.
 */
function rowsOf(full) {
	let byKey = {};

	for (let one in (type(full) == 'object' && type(full.rows) == 'array') ? full.rows : [])
		byKey[text(one.key)] = one;

	let rows = [
		legacyRow(byKey, 'pppoe', 'pppoe', 'PPPoE dialing stack', 'pppoe', false),
		legacyRow(byKey, 'macvlan', 'macvlan', 'macvlan (per-slot MACs on one carrier)', 'macvlan', true),
		legacyRow(byKey, 'iprule', 'policyrouting', 'Policy routing (numeric tables)', null, false),
		legacyRow(byKey, 'dnsmasq', 'dnsmasq', 'DHCP leases (dnsmasq)', 'dnsmasq', true),
		legacyRow(byKey, 'fw4', 'fw4', 'Firewall4 (fw4 + nft)', null, true),
		legacyRow(byKey, 'signing', 'signing', 'Release signing (usign + key)', null, false),
		legacyRow(byKey, 'cabundle', 'cabundle', 'HTTPS trust (ca-bundle)', null, false)
	];

	let core = byKey.ubus;

	return {
		ok: true,
		asked: (type(core) == 'object' && core.status != 'unknown'),
		rows: rows
	};
}

/**
 * The row-only subset the `requirements` verb answers, kept to its 2.5.0
 * shape: `{ok, asked, rows:[{id, label, ok, detail, group}]}`.
 *
 * SEVEN ROWS, NOT EIGHTEEN, and the same seven ids. LuCI 2.5.0 and module
 * 3.5.0 read this reply, `check-contract.mjs` diffs its keys against
 * `packages/contract/baseline/2.5.0-replies.json`, and the verb itself is
 * removed at 3.0.0 (§9's packages 3.0.0 row) - so this is a projection of the
 * new verdict onto the old shape and not a second reader of the router.
 *
 * `asked` IS NOT ALWAYS TRUE ANY MORE, and its meaning is sharper than it was.
 * `bm/requirements.uc:107-112` answered `asked:false` when the whole shell
 * would not run - one null for thirteen tests. Here it is false when the TOOL
 * LIST could not be read, which is the one unread fact that makes most of
 * these rows unanswerable; a single fact that came back null makes its own row
 * `null` and leaves the rest alone, which the flat script could never do.
 */
export function requirements(options) {
	let opts = (type(options) == 'object') ? options : {};
	let done = (type(opts.done) == 'function') ? opts.done : function() {};
	let answer = null;

	report({ ...opts, done: (full) => {
		answer = rowsOf(full);
		done(answer);
	} });

	return answer;
};
