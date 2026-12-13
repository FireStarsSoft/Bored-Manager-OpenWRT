// What this router has, what its configuration needs, and where it stops.
//
// Ported from `bm/capacity.uc:114-397` (the four uci walks and the two daemon
// asks), `:403-635` (`compute`) and `:637-693` (`report`, the cache and the
// busy latch). The arithmetic left for `bm/agent/model/capacity_math.uc` at
// T36 and the row builders for `capacity_findings*.uc`; what is here is the
// half that READS a router and the half that decides who to ask and when the
// answer is stale.
//
// THE REPORT IS READ-ONLY. Every fix it names is an existing verb, and
// nothing in this file writes anything.
//
// ---------------------------------------------------------------------------
// THE ONE THING THAT CHANGED SHAPE, AND WHY IT HAD TO [F41]
//
// `bm/capacity.uc:311-323` asked the two daemons with `bus.call`, which blocks
// until the reply arrives. In `bmctl` that is right and costs nothing: there
// is no loop to block. IN THE DAEMON IT IS A NESTED ULOOP - the agent stops
// serving anything else, including the very daemons it is waiting on, for up
// to four two-second timeouts.
//
// So the caller is INJECTED, and this file never picks one:
//
//     caller(object, method, args, cb, settle)
//
// `cb(answer)` takes `api/ubus.call`'s own `{ok, data}` / `{ok:false, status,
// reason}` shape, and `settle()` runs afterwards WHETHER OR NOT `cb` raised.
// `deferredCaller()` is `api/ubus.callAsync` with `settle` passed through;
// `directCaller()` is `api/ubus.call` with both invoked inline. Both are built
// here so the two doors cannot hand-roll two adapters that drift, and NEITHER
// IS CHOSEN HERE: `compute()` refuses a call with no caller rather than
// reaching for a default, because a default is how a daemon ends up making a
// blocking call nobody meant it to make.
//
// WHAT THAT MEANS FOR THE RETURN VALUE. `compute()` and `report()` both take
// `options.done`, and the reply goes to it. With a synchronous caller every
// answer has landed before `compute()` returns, so the reply is ALSO returned
// - which is what makes `bmctl capacity` a one-liner. With `callAsync` the
// return is `null` and `done` is called later, from the last reply callback.
// A caller that ignores the return and reads only `done` is correct on both
// roads; one that reads only the return is correct on the CLI road and gets a
// null on the daemon's.
//
// THE BUSY LATCH IS CLEARED BY `settle`, NOT BY `cb` [U2]. Every road out of
// `api/ubus.callAsync` runs `settle` - the refused defer, the failed connect,
// and the reply whose callback RAISED (`api/ubus.uc:736-761`). That is the
// whole reason the latch is decremented there: a latch cleared inside `cb`
// stays set for the life of the process the first time a reply callback
// throws, and every later `capacity` answers "a report is already being
// worked out" for as long as the daemon runs.
//
// ---------------------------------------------------------------------------
// WHERE THE ROUTER READERS NOW LIVE
//
// `hardware()`, `fw4()`, `shellFacts()`, `flowOffloadKernel()`,
// `hwOffloadCapable()`, `leaseCount()` and `pppoeDevices()` came from the
// `bm.facts` shim until T66, which ported every one of them into
// `bm.agent.ctl.hardware` - the same names, the same answers, over
// `bm.api.proc`/`bm.api.board`/`bm.api.fs`/`bm.api.shell` instead of a raw
// `fs`/`popen` import. `bm.facts` is deleted; this file only changed which
// module it asks. The lease CEILING was never part of that shim - it is
// already `api/dnsmasq.leaseLimits()` below, because that door exists.

import { leaseLimits } from 'bm.api.dnsmasq';
import * as supportCtl from 'bm.ctl.support';
import { report as nativeReport } from 'bm.api.fast';
import { call as busCall, callAsync as busCallAsync } from 'bm.api.ubus';
import { sectionsOfType, get as uciGet } from 'bm.api.uci';
import { POOL_TABLE_BASE_DEFAULT, POOL_TABLE_SPAN, WAN_TABLE_BASE_DEFAULT, WAN_TABLE_SPAN } from 'bm.model.tables';
import { ipToInt } from 'bm.lib.ipv4';
import { isRefusal, reasonOf } from 'bm.lib.errors';
import { debug } from 'bm.lib.log';
import { flag, number, text, wordsOf } from 'bm.lib.uci_values';
import { RELEASE } from 'bm.version';
import { current as tuneCurrent, hardwareOffload } from 'bm.agent.ctl.tune';
import { list as featureList } from 'bm.agent.ctl.features';
import { issues as findIssues, requirements as findRequirements } from 'bm.agent.model.capacity_findings';
import * as model from 'bm.agent.model.capacity_constants';
import * as math from 'bm.agent.model.capacity_math';
import {
	flowOffloadKernel,
	fw4 as fw4Facts,
	hardware as hardwareFacts,
	hwOffloadCapable,
	leaseCount,
	pppoeDevices,
	shellFacts
} from 'bm.agent.ctl.hardware';

/** The table, re-exported rather than re-declared: `bmctl capacity --json`
 * and the reply's `constants` block are the same list they were. */
export const CONSTANTS = model.CONSTANTS;

/** How long an answer is worth serving again before the router is read afresh. */
const CACHE_TTL_S = 10;

/** How long to wait for either daemon, in seconds. Short, because this is a
 * read somebody is waiting on and a wedged daemon must not hold a page for the
 * thirty seconds a default connection would (`bm/capacity.uc:62-69`). */
const CALL_TIMEOUT_S = 2;

/** One type's sections, or `[]` - and a refusal says so in `logread` once
 * rather than being counted as an empty router. A package that will not read
 * is not a package with nothing in it, and the difference reaches the reply
 * through the dimensions that go null rather than through a count of 0. */
function sectionsIn(pkg, kind) {
	let got = sectionsOfType(pkg, kind);

	if (type(got) == 'array')
		return got;

	debug('capacity: cannot read ' + pkg + ' ' + kind + ' sections' +
		(isRefusal(got) ? (': ' + reasonOf(got)) : ''));

	return [];
}

// ---------------------------------------------------------------- the callers
//
// Two adapters, one signature. Built here, chosen by the door.

/**
 * The synchronous one: `api/ubus.call`, with `cb` and `settle` run inline.
 *
 * For `bmctl`, where there is no loop to block, and for any probe that wants
 * the whole report back from one call. `settle` runs even when `cb` raises,
 * which is the same promise `callAsync` makes and is what keeps the busy
 * latch honest on both roads rather than only on one [U2].
 */
export function directCaller(opts) {
	let options = (type(opts) == 'object') ? opts : { timeoutSec: CALL_TIMEOUT_S };

	return function(object, method, args, cb, settle) {
		let answer = busCall(object, method, args, options);

		try {
			if (type(cb) == 'function')
				cb(answer);
		}
		catch (e) {
			debug('capacity: reply callback for ' + object + ' ' + method + ' raised: ' + e);
		}

		if (type(settle) == 'function')
			settle();
	};
};

/** The deferred one: `api/ubus.callAsync`, `settle` handed to the binding so
 * every road out of it - a refused defer, a lost connection, a reply callback
 * that raised - reaches the latch. For the daemon. */
export function deferredCaller(opts) {
	let options = (type(opts) == 'object') ? { ...opts } : {};

	return function(object, method, args, cb, settle) {
		busCallAsync(object, method, args, cb, { ...options, settle: settle });
	};
};

// ---------------------------------------------------------------------------
// What is configured, read off the files rather than asked of the daemons.
//
// This is what makes `bmctl capacity` work on a router where neither daemon is
// running - which is the router somebody is most likely to be running it on.

function poolsConfigured() {
	let out = { pools: [], members: 0, prefixes: {} };
	let byPool = {};

	for (let one in sectionsIn('bm_pppoe', 'member')) {
		let id = text(one.options.pool);

		if (!length(id))
			continue;

		byPool[id] = (exists(byPool, id) ? byPool[id] : 0) + 1;
	}

	for (let one in sectionsIn('bm_pppoe', 'pool')) {
		let id = text(one.name);
		let members = exists(byPool, id) ? byPool[id] : 0;

		// The old model wrote a sequence range rather than member sections.
		let from = number(one.options.seq_from, 0);
		let to = number(one.options.seq_to, 0);

		if (!members && from > 0 && to >= from)
			members = to - from + 1;

		push(out.pools, {
			id: id,
			prefix: text(one.options.prefix),
			zone: text(one.options.zone),
			members: members,
			// Whether this is one of the old sequence-range pools, because
			// what reserves a table window and what does not turns on it.
			legacy: (from > 0),
			// The window this pool reserves: its base plus every VLAN a member
			// could carry, whether or not those members exist yet.
			tableBase: number(one.options.table_base, POOL_TABLE_BASE_DEFAULT)
		});

		out.members += members;
		out.prefixes[text(one.options.prefix)] = id;
	}

	return out;
}

/**
 * How many addresses an instance's range covers, or 0 when it has none.
 *
 * `bm.lib.ipv4.ipToInt` rather than `bm/capacity.uc:174-203`'s own octet
 * parser, which was written where it was because that file could not import
 * from bm-wanbind and there was nowhere else to put one [B3].
 *
 * Bounded at the /16 an instance could plausibly seat: a range out of a
 * hand-edited file could otherwise put a number in the lease requirement that
 * makes every other figure on the page look absurd.
 */
function rangeSize(from, to) {
	let low = ipToInt(from);
	let high = ipToInt(to);

	if (low == null || high == null || high < low)
		return 0;

	let span = (high - low) + 1;

	return (span > 65536) ? 65536 : span;
}

function wanbindConfigured() {
	let out = {
		instances: 0,
		bindings: 0,
		prefsClaimed: 0,
		rangedClients: 0,
		lanLocal: true,
		// Initialised here and not only where it is read. Left to the last
		// line of a walk that can be skipped whole, an unreadable
		// /etc/config/bm_wanbind gave this field no value at all - and
		// `null + span - 1` is 999, so the report published a band of 0-999
		// and then passed judgement on whether the pools overlapped it.
		wanTableBase: WAN_TABLE_BASE_DEFAULT,
		firstInstance: ''
	};

	for (let one in sectionsIn('bm_wanbind', 'instance')) {
		if (!flag(one.options.enabled, true))
			continue;

		out.instances++;

		// The clients an instance seats out of a range, which is not the same
		// as the leases the router is handing out right now - a range is a
		// claim on addresses whether or not anything is using them, and the
		// DHCP ceiling has to cover it.
		out.rangedClients += rangeSize(one.options.range_from, one.options.range_to);

		if (!length(out.firstInstance))
			out.firstInstance = text(one.name);
	}

	for (let one in sectionsIn('bm_wanbind', 'direct')) {
		// Every section holds its number, disabled and refused ones included:
		// the band is what a NEW binding has to find a free priority in, and a
		// switched-off one is one `enabled 1` away from wanting its own back.
		// The two counts are therefore taken from different tests, which is
		// why `capacity_math.dimensions` clamps their difference at nought -
		// an enabled binding whose priority has not been written yet is
		// counted here and not there (O70).
		if (number(one.options.pref, 0) >= 1)
			out.prefsClaimed++;

		if (flag(one.options.enabled, true))
			out.bindings++;
	}

	out.lanLocal = flag(uciGet('bm_wanbind', 'main', 'lan_local'), true);

	// Validated the way both daemons validate it, not merely parsed. `0` is a
	// number and matches the digits test, so a hand-edited or restored
	// `option wan_table_base '0'` was published as a band of 0-999 while
	// `service.uc` and the pool's own `wanbindBand()` both fell back to the
	// shipped default - and the report then judged every pool against a band
	// no writer on this router uses, printing `pass` on the one router where
	// every bind is refused.
	let said = number(uciGet('bm_wanbind', 'main', 'wan_table_base'), WAN_TABLE_BASE_DEFAULT);

	out.wanTableBase = (said >= 1) ? said : WAN_TABLE_BASE_DEFAULT;

	return out;
}

function zonesConfigured(pools) {
	let out = [];
	let wanted = {};

	for (let pool in pools.pools) {
		if (length(pool.zone))
			wanted[pool.zone] = true;
	}

	if (!length(keys(wanted)))
		return out;

	for (let one in sectionsIn('firewall', 'zone')) {
		let name = text(one.options.name);

		if (!exists(wanted, name))
			continue;

		push(out, {
			name: name,
			networks: length(wordsOf(one.options.network)),
			devices: length(wordsOf(one.options.device))
		});
	}

	return out;
}

/**
 * Which routing tables are spoken for, and by whom.
 *
 * Two daemons share one table space on this router: a pool owns
 * `table_base + vlan` for every member it could ever dial, and bm-wanbind
 * allocates WAN tables out of a band of its own. Neither can see the other's
 * numbers from inside itself, which is why the report is where they meet.
 */
function tablesOf(pools, binder) {
	let out = {
		band: { from: binder.wanTableBase, to: binder.wanTableBase + WAN_TABLE_SPAN - 1 },
		pools: [],
		claimed: []
	};

	// A window only where something honours it. A pool written by the model
	// before 3.0.0 carries `seq_from` instead of member sections, and
	// bm-wanbind's reader of /etc/config/bm_pppoe skips exactly those: they
	// name no interface it could match a WAN against, so `allocateWanTable`,
	// `bandOnPool` and `settingsSet` never see the window at all. Reserved
	// here anyway, it produced a refusal - and a suggestion to move
	// `wan_table_base` - about a collision no writer on the router can have.
	for (let pool in pools.pools) {
		if (pool.legacy === true)
			continue;

		push(out.pools, { id: pool.id, from: pool.tableBase,
			to: pool.tableBase + POOL_TABLE_SPAN - 1 });
	}

	for (let one in sectionsIn('network', 'interface')) {
		let table = number(one.options.ip4table, 0);

		if (table > 0)
			push(out.claimed, { name: text(one.name), table: table });
	}

	return out;
}

// --------------------------------------------------------------- the daemons

function blankWanbind() {
	return {
		answered: false, bound: 0, waiting: 0, ipRules: null, missingRules: 0,
		foreignInBands: 0, netifdOk: null, lanLocal: null, localUsable: null,
		localReason: '', release: '', lastPassMs: 0
	};
}

function blankPppoe() {
	return { answered: false, up: 0, members: 0, blind: false, release: '', queueDepth: 0 };
}

/** The data out of one `{ok, data}`, or null - so a refusal, a timeout and a
 * reply that was not an object are one answer at every call site below. */
function dataOf(answer) {
	if (type(answer) != 'object' || answer.ok !== true || type(answer.data) != 'object')
		return null;

	return answer.data;
}

/**
 * Ask both daemons and hand everything to `done`.
 *
 * ONE CALL FIRST, PER DAEMON. A daemon that is not there costs one timeout
 * rather than four, which on a two-second timeout is the difference between a
 * page that is slow and one that looks hung (`bm/capacity.uc:317-319`).
 *
 * THE COUNTER IS RAISED BEFORE THE PARENT SETTLES, and that ordering is the
 * whole correctness of this function. `api/ubus.callAsync` runs `cb` and THEN
 * `settle` (`api/ubus.uc:740-753`), so the three follow-up calls fired inside
 * `info`'s `cb` have already been counted by the time `info`'s own `settle`
 * decrements - and `done` cannot fire early on a daemon that is answering.
 * A `cb` that RAISES skips its follow-ups and its `settle` still runs, so the
 * report is short of three answers and still arrives.
 */
function gather(caller, done) {
	let out = { wanbind: blankWanbind(), pppoe: blankPppoe() };
	let pending = 0;
	let finished = false;

	let settle = function() {
		pending--;

		if (pending > 0 || finished)
			return;

		finished = true;
		done(out);
	};

	let ask = function(object, method, args, take) {
		pending++;
		caller(object, method, args, (answer) => take(dataOf(answer)), settle);
	};

	// Two `info` calls up front, and `pending` starts at 1 so that the first
	// of them completing inline - which is what the synchronous caller does -
	// cannot run `done` before the second has been asked.
	pending = 1;

	ask('bm.wanbind', 'info', {}, (info) => {
		if (info == null)
			return;

		let one = out.wanbind;

		one.answered = true;
		one.release = text(info.release);
		one.support = (type(info.support) == 'object') ? info.support : null;
		if (info.supportAvailable === true) {
			ask('bm.wanbind', 'info', { support: true }, (details) => {
				if (details != null && type(details.support) == 'object') one.support = details.support;
			});
		}

		if (type(info.core) == 'object')
			one.bound = number(info.core.bound, 0);

		if (type(info.netifd) == 'object')
			one.netifdOk = (info.netifd.ok === true);

		if (type(info.local) == 'object') {
			one.lanLocal = (info.local.enabled === true);
			one.localUsable = (info.local.usable === true);
			one.localReason = text(info.local.reason);
		}

		ask('bm.wanbind', 'stats', {}, (stats) => {
			if (stats != null && type(stats.timings) == 'object')
				one.lastPassMs = number(stats.timings.totalMs, 0);
		});

		ask('bm.wanbind', 'rules', { limit: 1, reasons: false }, (rules) => {
			if (rules == null || rules.read !== true)
				return;

			one.ipRules = number(rules.raw, number(rules.count, 0));

			if (type(rules.bands) == 'object')
				one.foreignInBands = number(rules.bands.foreign, 0);
		});

		ask('bm.wanbind', 'verify', { instance: '' }, (verify) => {
			if (verify != null && verify.read === true && type(verify.missing) == 'array')
				one.missingRules = length(verify.missing);
		});
	});

	ask('bm.pppoe', 'info', { members: false }, (info) => {
		if (info == null)
			return;

		let one = out.pppoe;

		one.answered = true;
		one.release = text(info.release);
		one.blind = (info.blind != null);

		for (let pool in (type(info.pools) == 'array') ? info.pools : []) {
			one.up += number(pool.up, 0);
			one.members += number(pool.members, 0);
		}

		ask('bm.pppoe', 'stats', {}, (stats) => {
			if (stats != null)
				one.queueDepth = number(stats.queueDepth, 0);
		});
	});

	// The 1 this started on, given back now that both `info` calls are out.
	settle();
}

// ----------------------------------------------------------------- the report

/** Everything that does not depend on a daemon: the router itself. */
function readRouter() {
	// FRESH PER REPORT, not once at load. `values()` builds a new object every
	// call so that a row builder handed it as `ctx.K` cannot write to the
	// table - and a module-level `const K` handed on here would defeat that
	// exactly: every report for the life of the process would share one
	// object, which is the "a report that tuned its own constants" case
	// `capacity_constants.uc`'s own header exists to prevent.
	let numbers = model.values();
	let shell = shellFacts();
	let hardware = hardwareFacts(shell);
	let fw = fw4Facts(shell);
	let tune = tuneCurrent();
	let limits = leaseLimits(null);
	// `ui` since T77: the router's own pages (`bm-ui`, R23) are a package of
	// their own, and the Maintenance page shows which release of them runs.
	// `luci` stays - `luci-app-bm` is still the one menu entry that opens them.
	let packages = { agent: RELEASE, wanbind: null, pppoe: null, luci: null, ui: null };

	for (let one in featureList()) {
		if (one.name == 'bm-wanbind') packages.wanbind = text(one.version);
		if (one.name == 'bm-pppoe-pool') packages.pppoe = text(one.version);
		if (one.name == 'luci-app-bm') packages.luci = text(one.version);
		if (one.name == 'bm-ui') packages.ui = text(one.version);
	}

	let software = {
		release: hardware.openwrt,
		packages: packages,
		fw4: fw.present,
		fw4Loaded: fw.loaded,
		flowOffload: tune.values.flow_offload,
		flowOffloadKernel: flowOffloadKernel(hardware.kernel),
		hwOffload: { configured: hardwareOffload(), capable: hwOffloadCapable(hardware.target) },
		conntrackMax: tune.values.conntrack_max,
		conntrackCount: tune.values.conntrack_count,
		gcThresh1: tune.values.gc_thresh1,
		gcThresh2: tune.values.gc_thresh2,
		gcThresh3: tune.values.gc_thresh3,
		leaseMax: (limits.dhcpleasemax < limits.perLan) ? limits.dhcpleasemax : limits.perLan,
		leaseMaxDefault: (limits.dhcpleasemaxDefault && limits.perLanDefault),
		// The accelerated reader, present or not. A router running the C
		// module reads its leases and links through it, and a report that did
		// not say so could not explain why two routers of the same size are
		// not the same speed.
		native: nativeReport(null)
	};

	let pools = poolsConfigured();
	let binder = wanbindConfigured();

	return {
		K: numbers, hardware: hardware, software: software,
		pools: pools, binder: binder, leases: leaseCount()
	};
}

/** The router, plus what the daemons said, worked out. */
function build(router, said) {
	let hardware = router.hardware;
	let software = router.software;
	let pools = router.pools;
	let binder = router.binder;
	let wanbind = said.wanbind;
	let pppoe = said.pppoe;

	// Live where a daemon answered, and the configuration where none did - so
	// a router with both daemons stopped still gets a report about the router
	// it is configured to be.
	let load = {
		configured: {
			pools: pools.pools,
			members: pools.members,
			instances: binder.instances,
			bindings: binder.bindings,
			prefsClaimed: binder.prefsClaimed,
			rangedClients: binder.rangedClients,
			zones: zonesConfigured(pools),
			tables: tablesOf(pools, binder)
		},
		live: {
			sessionsUp: pppoe.answered ? pppoe.up : pppoeDevices(),
			bound: wanbind.answered ? wanbind.bound : null,
			leases: router.leases,
			ipRules: wanbind.ipRules,
			conntrackCount: software.conntrackCount
		},
		answered: { wanbind: wanbind.answered, pppoe: pppoe.answered },
		clients: 0,
		instanceId: binder.firstInstance
	};

	load.clients = router.leases ?? binder.bindings;

	if (load.clients < binder.bindings)
		load.clients = binder.bindings;

	if (load.clients < 1)
		load.clients = 1;

	let needed = math.neededFor(load, hardware, software);
	let dims = math.dimensions(load, hardware, software, needed);
	let ceiling = math.ceilingOf(dims);

	let daemons = {
		release: wanbind.release,
		netifdOk: wanbind.netifdOk,
		blind: pppoe.blind,
		lanLocal: wanbind.answered ? wanbind.lanLocal : binder.lanLocal,
		localUsable: wanbind.localUsable,
		localReason: wanbind.localReason,
		localWritable: (wanbind.answered && wanbind.localUsable === true),
		missingRules: wanbind.missingRules,
		foreignInBands: wanbind.foreignInBands,
		queueDepth: pppoe.queueDepth,
		lastPassMs: wanbind.lastPassMs
	};

	let ctx = {
		hardware: hardware, software: software, load: load, needed: needed,
		ceiling: { dimensions: dims }, daemons: daemons, K: router.K
	};

	let requirements = findRequirements(ctx);
	let issues = findIssues(ctx);
	let everything = [];

	for (let one in requirements)
		push(everything, one);

	for (let one in issues)
		push(everything, one);

	// Heuristics and derived costs also need evidence. Chosen margins and
	// code ceilings carry no measurement claim and do not hold up calibration.
	let calibrated = length(model.uncalibrated()) == 0;

	return {
		ok: true,
		at: time(),

		// Never absent, and never true in the sense a measurement is: the
		// ceiling below is where this router is expected to stop being
		// stable, not where it will.
		estimate: true,

		hardware: hardware,
		software: software,
		load: load,
		support: wanbind.support ?? supportCtl.report(null),
		needed: needed,
		requirements: requirements,
		issues: issues,
		tiers: math.tiersFor(load, hardware, software, needed),
		ceiling: {
			sessions: ceiling.sessions,
			bindings: ceiling.bindings,
			limitedBy: ceiling.limitedBy,
			dimensions: dims,
			basis: {
				kbPerSession: router.K.KB_PER_SESSION,
				kbPerBinding: router.K.KB_PER_BINDING,
				kbPerClient: router.K.KB_PER_CLIENT,
				reserveKb: needed.reserveKb,
				calibrated: calibrated,
				calibratedOn: calibrated ? '' : 'nothing yet - these are working numbers until a rig measures them',
				arch: hardware.arch,
				archMatch: true,
				definition: 'sessions is how many would fit with the bindings and clients unchanged; bindings is the same the other way round'
			}
		},
		stability: math.stabilityOf(everything, load, ceiling, hardware),
		constants: CONSTANTS
	};
}

/**
 * Read the router, ask the daemons, and work all of it out. No cache;
 * `report()` has that.
 *
 * `options.caller` is required and is not defaulted - see the header.
 * `options.done(reply)` receives the answer; the answer is also RETURNED when
 * the caller finished inline, and `null` when it did not.
 */
export function compute(options) {
	let opts = (type(options) == 'object') ? options : {};
	let done = (type(opts.done) == 'function') ? opts.done : function() {};

	if (type(opts.caller) != 'function') {
		let refused = { ok: false,
			reason: 'the capacity report needs a caller for the two daemons; the door supplies one (directCaller for a CLI, deferredCaller for the daemon)' };

		done(refused);

		return refused;
	}

	let router = readRouter();
	let answer = null;

	gather(opts.caller, (said) => {
		answer = build(router, said);
		done(answer);
	});

	return answer;
};

let cache = { at: 0, reply: null, busy: false };

/** Seconds off a clock that does not go backwards when somebody sets the
 * time. A cache keyed on wall time would serve a ten-second-old report for an
 * hour after an ntp step. */
function mono() {
	let now = clock(true);

	return type(now) == 'array' ? now[0] : 0;
}

/**
 * The same, with an answer kept for a few seconds.
 *
 * Two surfaces poll this - a page every thirty seconds, the app every minute
 * - and the read itself is a dozen files, four uci packages and up to six
 * ubus calls. Held briefly, a five-second poll costs no more than a
 * thirty-second one.
 *
 * `busy` covers the case the deferred caller makes ordinary: a second request
 * arriving while the first one's four ubus calls are still out. It is set
 * before the first call and cleared in the `done` the gather runs, which is
 * reached from `settle` on every road including a reply callback that raised
 * [U2].
 */
export function report(options) {
	let opts = (type(options) == 'object') ? options : {};
	let done = (type(opts.done) == 'function') ? opts.done : function() {};
	let now = mono();

	if (opts.refresh !== true && cache.reply != null && (now - cache.at) < CACHE_TTL_S) {
		let held = { ...cache.reply, cachedAt: cache.at, fresh: false };

		done(held);

		return held;
	}

	if (cache.busy) {
		let held = (cache.reply != null)
			? { ...cache.reply, cachedAt: cache.at, fresh: false, stale: true }
			: { ok: false, reason: 'a capacity report is already being worked out; ask again in a moment' };

		done(held);

		return held;
	}

	cache.busy = true;

	let landed = null;

	let settled = function(answer) {
		cache.busy = false;

		if (type(answer) == 'object' && answer.ok === true) {
			cache.reply = answer;
			cache.at = now;
		}

		landed = { ...answer, cachedAt: now, fresh: true };
		done(landed);
	};

	// THE LATCH IS CLEARED BY THE FENCE TOO. `compute()` reads a dozen files
	// before the first ubus call, and a raise in any of them would otherwise
	// leave `busy` set for the life of the process - the same defect [U2]
	// names one layer down, reached from the synchronous half instead of the
	// asynchronous one.
	try {
		compute({ ...opts, done: settled });
	}
	catch (e) {
		cache.busy = false;

		let refused = { ok: false, reason: 'the capacity report could not be worked out: ' + e };

		done(refused);

		return refused;
	}

	return landed;
};

/** What the cache is holding, for a probe and for nothing else: a controller
 * that could be asked "are you busy" would be asked it instead of being
 * fixed. Never part of a reply. */
export function cacheState() {
	return { at: cache.at, busy: cache.busy, held: (cache.reply != null) };
};
