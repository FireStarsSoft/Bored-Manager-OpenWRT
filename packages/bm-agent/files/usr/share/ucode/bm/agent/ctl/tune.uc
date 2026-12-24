// The four kernel tables that decide whether thousands of sessions fit, and
// the place where a SET of values for them is decided rather than merely
// written.
//
// Ported from `bm/tune.uc:215-224` (`current`), `:226-281` (`refusal`),
// `:283-298` (`persist`), `:300-371` (`setFlowOffload`) and `:373-436`
// (`apply`), onto `api/sysctl` and `api/firewall_forwardings`. What did NOT
// come with it is every read of a `/proc/sys` path and every `uci` cursor:
// those are the two api doors, and this file holds no path at all.
//
// WHAT IS LEFT HERE, AND WHY IT IS NOT IN THE API DOOR. `api/sysctl.set()`
// takes ONE key and refuses it on its own merits - the allowlist, the range,
// the ordering read off the kernel, the conntrack floor. Four decisions are
// about the SET, and a per-key door cannot make any of them:
//
//  1. **Nothing is applied if anything is wrong.** `refusal()` below checks
//     every named key before the first write, so a call naming a good
//     `gc_thresh3` and a typoed `conntrack_max` changes nothing at all.
//     Per-key, the good one lands and the caller is told about the bad one
//     while the router is half-tuned.
//  2. **A key nobody spelled must refuse rather than vanish** - a caller that
//     typoed `gc_tresh3` has to hear so, or the limit they meant to raise
//     stays put (`bm/tune.uc:232-237`, kept word for word).
//  3. **THE ORDER THE THREE THRESHOLDS ARE WRITTEN IN**, which is new here and
//     is the one thing the port could not carry over unchanged. See
//     `ordered()`.
//  4. **The flow-offload rollback**, which `api/firewall_forwardings
//     .setFlowOffload` deliberately handed back to a controller (its own
//     "THE RELOAD, AND THE DECISION TO PUT THE VALUE BACK, LEFT THIS FILE").
//
// THE REPLY KEYS ARE `conntrack_max` AND `gc_thresh1/2/3`; the api door's are
// `nf_conntrack_max` and `gc_thresh1/2/3`. `api/sysctl.uc:133-135` says a
// controller porting onto that door renames as it goes, and `IDS` below is
// that rename, in one table. The reply spelling is frozen: LuCI's Scaling
// section and the app's `limits.ts` both read `values.conntrack_max`, and
// `check-contract.mjs` diffs `tune_get`'s keys against
// `packages/contract/baseline/2.5.0-replies.json`.
//
// THIS FILE NEVER ARMS A GUARD OF ITS OWN, at any policy, and that is a
// decision rather than an omission [P1]: a sysctl is reversible by a second
// write, a module that does not know agent apiVersion 4 cannot send `guard` on
// `tune_set` at all, and the app's own `limits.ts` has a check-then-apply of
// its own. §5.2 lists `tune_set` under "Never arming" and it stays there: an
// absent key reads as `off` here even under the 3.0.0 `auto` policy, which is
// the opposite of every other write in the tree.
//
// What apiVersion 4 adds is the operator's own way to ask for one. `guard` is
// a key on this verb from 3.0.0, and a call that SENDS it runs inside the net
// it named - `apply` hands the word to `bm/agent/ctl/guard.uc runGuarded` and
// the decision stays in the one table that owns it. Nothing about the policy
// road changed; what changed is that "never" now means "never by itself"
// rather than "not sayable".
//
// THE DROP-IN IS RUNTIME-OWNED. No package ships `/etc/sysctl.d/60-bm-scale
// .conf`, apk never touches it, and uninstalling leaves it - by then it is the
// operator's configuration, exactly like `/etc/config/bm_agent`. The guard
// snapshot deliberately does not cover it: snapshots are the UCI this project
// writes, and a restore that quietly shrank conntrack back would undo a
// capacity fix nobody asked it to touch (`api/sysctl.uc:113-121`).

import { PERSIST_FILE, conntrack, get as sysctlGet, set as sysctlSet, tunables } from 'bm.api.sysctl';
import { commit as commitFirewall, flowOffload, flowOffloadHw, setFlowOffload } from 'bm.api.firewall_forwardings';
import { leases } from 'bm.api.dnsmasq';
import { meminfo } from 'bm.api.proc';
import { exists as onDisk, readText, writeAtomic } from 'bm.api.fs';
import { service } from 'bm.api.procd';
import { del as uciDel, sectionsOfType } from 'bm.api.uci';
import { isRefusal, reasonOf } from 'bm.lib.errors';
import { debug, err } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';
import { recommended } from 'bm.agent.model.tune_math';
// Only for the `guard` key a caller may now send (apiVersion 4). This verb
// still arms nothing of its own - see `apply`.
import { runGuarded } from 'bm.agent.ctl.guard';

/**
 * The rename, and the only place it happens.
 *
 * `flow_offload` is NOT in here on purpose: it is not a sysctl, it is fw4's
 * UCI, and it goes through `api/firewall_forwardings`. It is in `known()`
 * below, which is about what a caller may NAME, and nowhere else.
 */
const IDS = {
	conntrack_max: 'nf_conntrack_max',
	gc_thresh1: 'gc_thresh1',
	gc_thresh2: 'gc_thresh2',
	gc_thresh3: 'gc_thresh3'
};

/**
 * The three neighbour thresholds, low to high.
 *
 * Written out rather than derived from `IDS` by name, because the ORDER is
 * the fact - `ordered()` reads this list forwards and backwards and both
 * directions have to mean what they say.
 */
const THRESHOLDS = [ 'gc_thresh1', 'gc_thresh2', 'gc_thresh3' ];

/** The drop-in's two comment lines, and the reason it exists. */
const HEADER = [
	'# Written by bm-agent (bmctl tune / ubus bm.agent tune_set).',
	'# Sized for large PPPoE/WAN-binding deployments; replayed at boot.'
];

/** One `name=value` line of the drop-in. `bm/tune.uc:94`'s grammar, kept. */
const PINNED = /^([a-z0-9._]+)=([0-9]+)$/;

/** The init script `procd.service('firewall', 'reload')` ends up running.
 * Named here because this file has to ask whether it is THERE before it can
 * read a non-zero status as "fw4 refused" - see `setOffload`. */
const FIREWALL_INITD = '/etc/init.d/firewall';

/** A ceiling on the drop-in read. It holds at most a handful of lines; a file
 * bigger than this is not the file this writes, and reading megabytes of it
 * into a daemon to look for four names would be the same mistake every other
 * read in this tree has a ceiling for. */
const CONF_BYTES = 8192;

/** Every key a caller may name, `flow_offload` included. */
function known() {
	let out = { flow_offload: true };

	for (let id in keys(IDS))
		out[id] = true;

	return out;
}

/** The api door's range for one reply id, or null for a key it does not know.
 * Read from `tunables()` rather than copied, so a bound cannot be raised in
 * one file and refused in the other. */
function boundsOf(id) {
	if (!exists(IDS, id))
		return null;

	for (let one in tunables()) {
		if (one.key == IDS[id])
			return one;
	}

	return null;
}

/** One allowlisted value as an int, or null - a refusal cannot reach here,
 * because every key passed is one of this file's own literals
 * (`api/sysctl.uc:436-439` makes the same argument about `conntrack()`). */
function readValue(id) {
	let got = sysctlGet(IDS[id]);

	return (type(got) == 'int') ? got : null;
}

/**
 * The drop-in parsed back: `{pinned, whole}`, `pinned` keyed by dotted sysctl
 * name.
 *
 * `{}` FOR BOTH "no file" AND "a file with nothing in it", which is the one
 * place this reader does not distinguish two states, and it is right not to:
 * the answer means "nothing is pinned", and a router that never ran `tune`
 * and one whose drop-in holds only its two comment lines are the same router
 * as far as the next boot is concerned.
 *
 * `whole` IS THE OTHER HALF, AND IT IS NOT DEFENSIVENESS. The read has a
 * ceiling like every other read in this tree, and a body that filled it is
 * the HEAD of a bigger file - so a name pinned past the ceiling is not in
 * `pinned`. Parsing that is harmless; REWRITING from it is not, because
 * `persist()` writes the whole file from what it read, and a value it never
 * saw would be silently unpinned at the next boot. `persist()` refuses on a
 * `whole:false`, and `current()` reports what it could read - the reply owes
 * a `persisted` object and has no key to say "partly" in without changing a
 * shape LuCI and the app already read.
 *
 * A REFUSAL CANNOT COME BACK HERE: `readText` refuses a path that is not a
 * string (`api/fs.uc:170-172`) and the only path passed is this file's own
 * constant.
 */
function readPinned() {
	let out = { pinned: {}, whole: true };
	let body = readText(PERSIST_FILE, CONF_BYTES);

	if (type(body) != 'string')
		return out;

	if (length(body) >= CONF_BYTES) {
		out.whole = false;

		debug('tune: ' + PERSIST_FILE + ' filled the whole ' + CONF_BYTES +
			'-byte ceiling, so what was read is the head of a bigger file');
	}

	for (let line in split(body, '\n')) {
		let found = match(trim(line), PINNED);

		if (found)
			out.pinned[found[1]] = int(found[2]);
	}

	return out;
}

/** What the drop-in pins across reboots, for the reply. */
function persisted() {
	return readPinned().pinned;
}

/**
 * What the kernel holds right now, what the drop-in pins across reboots, how
 * full the conntrack table is, and fw4's flow-offload flag.
 *
 * Every value is an int or null, and null means the question could not be
 * asked - never 0. A surface shows that as unknown; a 0 would be a router
 * that can track no connections at all.
 */
export function current() {
	let table = conntrack();
	let values = {
		conntrack_max: table.max,
		gc_thresh1: readValue('gc_thresh1'),
		gc_thresh2: readValue('gc_thresh2'),
		gc_thresh3: readValue('gc_thresh3'),
		conntrack_count: table.count,
		flow_offload: flowOffload()
	};

	return { ok: true, values: values, persisted: persisted(), file: PERSIST_FILE };
};

/**
 * What this router is carrying: DHCP leases handed out, and PPPoE members in
 * the pool configuration.
 *
 * Read off the router rather than asked of the two daemons, because `bmctl
 * tune` runs on a router where neither may be started and the answer still
 * has to be the right size (`bm/tune.uc:162-165`, kept).
 *
 * Unread counts remain null in reports. `recommended()` still applies its
 * existing floors to the known load; that estimate is not a measured zero.
 */
export function load() {
	let held = leases();
	let members = sectionsOfType('bm_pppoe', 'member');

	if (isRefusal(members))
		debug('tune: cannot count pool members: ' + reasonOf(members));

	return {
		clients: (type(held) == 'object' && type(held.count) == 'function') ? held.count() : null,
		sessions: (type(members) == 'array') ? length(members) : null
	};
};

/**
 * What this router's tables should be sized at for the load it is carrying -
 * the arithmetic is `bm.agent.model.tune_math`, the two reads are `load()` and
 * `/proc/meminfo`, and this is where they meet.
 *
 * `carrying` is optional and is there for the caller that has already asked:
 * `bmctl tune` prints the load in the line above the recommendation, and
 * without this it read the lease file twice to print one paragraph. The old
 * spelling read it THREE times (`bmctl.uc`'s own advice call site called `scale()` once for
 * the advice and once for each of the two numbers in the sentence).
 */
export function advice(carrying) {
	let mem = meminfo();

	return recommended((type(carrying) == 'object') ? carrying : load(),
		(type(mem) == 'object') ? mem.totalKb : null);
};

/**
 * Every reason `wanted` must not be applied, checked before anything is.
 *
 * `bm/tune.uc:226-281` with the ranges read from `api/sysctl.tunables()`
 * instead of from a second copy of the table, and the conntrack floor read
 * through `api/sysctl.conntrack()` instead of a second `/proc/sys` path.
 */
function refusal(wanted) {
	if (type(wanted) != 'object')
		return 'tune takes an object of key=value, not ' + type(wanted);

	let allowed = known();

	for (let name in keys(wanted)) {
		if (!exists(allowed, name))
			return 'unknown key "' + name + '" - one of: ' + join(', ', sort(keys(allowed)));
	}

	if (exists(wanted, 'flow_offload') && type(wanted.flow_offload) != 'bool')
		return 'flow_offload has to be true or false';

	for (let id in sort(keys(IDS))) {
		if (!exists(wanted, id))
			continue;

		let bounds = boundsOf(id);
		let value = wanted[id];

		if (type(value) != 'int' || value < bounds.min || value > bounds.max)
			return sprintf('%s has to be %d to %d', id, bounds.min, bounds.max);
	}

	// The three thresholds only make sense ordered: the kernel starts pruning
	// at thresh1, gets aggressive at thresh2 and refuses new entries at
	// thresh3, so an inversion silently disables one of the stages. Checked
	// over the MERGED set - what the caller named, over what the kernel holds
	// for the keys it did not - because raising one of three is the ordinary
	// call and it has to be judged against the other two as they are.
	let merged = {};

	for (let id in THRESHOLDS)
		merged[id] = exists(wanted, id) ? wanted[id] : readValue(id);

	if (merged.gc_thresh1 != null && merged.gc_thresh2 != null &&
	    merged.gc_thresh1 > merged.gc_thresh2)
		return 'gc_thresh1 cannot be above gc_thresh2';

	if (merged.gc_thresh2 != null && merged.gc_thresh3 != null &&
	    merged.gc_thresh2 > merged.gc_thresh3)
		return 'gc_thresh2 cannot be above gc_thresh3';

	// A table smaller than what is already in it drops live connections the
	// moment it is written. `api/sysctl.set()` refuses this too, and it is
	// checked HERE as well so the refusal happens before the first of four
	// writes rather than in the middle of them.
	if (exists(wanted, 'conntrack_max')) {
		let inUse = conntrack().count;

		if (inUse != null && wanted.conntrack_max < inUse) {
			return sprintf('conntrack_max %d is below the %d connections this router is tracking right now, and the ones that did not fit would be dropped',
				wanted.conntrack_max, inUse);
		}
	}

	return null;
}

/**
 * THE ORDER THE THREE THRESHOLDS ARE WRITTEN IN, and the one decision this
 * port had to add rather than carry.
 *
 * `bm/tune.uc:391-405` wrote straight to `/proc/sys` in table order and
 * nothing looked at the file in between, so the intermediate states never
 * mattered. `api/sysctl.set()` checks the ordering rule on EVERY write,
 * reading the other two thresholds off the kernel as they stand at that
 * instant - which is correct for a door that takes one key, and which refuses
 * a perfectly good batch if the batch is written in the wrong order. On a
 * router at the 128/128/8192 defaults, `{gc_thresh1: 4096, gc_thresh2: 8192,
 * gc_thresh3: 16384}` written low-to-high refuses at the first write: 4096 is
 * above the 128 `gc_thresh2` still holds.
 *
 * The order that never asks the door to accept an inverted state is: **raise
 * from the top down, then lower from the bottom up.** Each write then lands
 * against siblings that are either already at their (ordered) target or still
 * at their (ordered) old value, and both bracket it. Conntrack has no such
 * relation and is written first, where a refusal costs nothing.
 *
 * IT ASSUMES THE ROUTER IS ORDERED TO BEGIN WITH, and says so rather than
 * pretending otherwise: a kernel already holding `gc_thresh1` above
 * `gc_thresh2` - hand-written, or another writer's - can refuse a write in
 * this order too. That is the api door telling the truth about the router,
 * and `apply()` reports it with the door's own sentence instead of trying a
 * second order behind the caller's back.
 */
function ordered(wanted) {
	let out = [];

	if (exists(wanted, 'conntrack_max'))
		push(out, 'conntrack_max');

	// Top down, for the ones going up.
	for (let index = length(THRESHOLDS) - 1; index >= 0; index--) {
		let id = THRESHOLDS[index];
		let now = exists(wanted, id) ? readValue(id) : null;

		if (exists(wanted, id) && (now == null || wanted[id] > now))
			push(out, id);
	}

	// Bottom up, for the ones going down - and for the ones that are already
	// there, which cost a write and cannot invert anything.
	for (let id in THRESHOLDS) {
		let now = exists(wanted, id) ? readValue(id) : null;

		if (exists(wanted, id) && !(now == null || wanted[id] > now))
			push(out, id);
	}

	return out;
}

/**
 * Rewrite the drop-in so `changes` survive a reboot, keeping every other line
 * it already pins.
 *
 * `changes` is keyed by DOTTED SYSCTL NAME, not by reply id: the file is read
 * by OpenWrt's sysctl init and nothing else, and what it holds has to be what
 * that init understands.
 */
function persist(changes) {
	let held = readPinned();

	if (held.whole !== true) {
		err('tune: ' + PERSIST_FILE + ' was not read whole, so it was left alone rather than ' +
			'rewritten from a partial reading - the values are in force now and are not pinned');

		return false;
	}

	let pinned = held.pinned;

	for (let name in changes)
		pinned[name] = changes[name];

	let lines = [ ...HEADER ];

	for (let name in sort(keys(pinned)))
		push(lines, name + '=' + pinned[name]);

	let wrote = writeAtomic(PERSIST_FILE, join('\n', lines) + '\n');

	if (type(wrote) == 'object' && wrote.ok === true)
		return true;

	err('tune: ' + PERSIST_FILE + ' would not be written: ' +
		(isRefusal(wrote) ? reasonOf(wrote) : sprintf('%J', wrote)));

	return false;
}

/**
 * fw4's software flow offload, written, reloaded, and put back if fw4 refuses
 * the ruleset it produces.
 *
 * THE ROLLBACK IS THE WHOLE POINT AND IT IS THIS LAYER'S. fw4 refuses a
 * ruleset it cannot render; the option is committed by then; and on a kernel
 * with no flowtable that leaves a firewall which fails to load at the NEXT
 * BOOT - a router with no firewall at all, from a call that answered `ok`
 * (`bm/tune.uc:342-346`). `api/firewall_forwardings.setFlowOffload` hands
 * back `previous` for exactly this, and `previous` is `null` when the option
 * was ABSENT, which is not the same as `!on`.
 *
 * ABSENT IS A STATE, AND `previous` NULL IS HOW IT IS SPELLED. Putting the
 * option back to `false` where it had never been written is not a revert: it
 * is a firewall config that grew an option because a reload failed, and that
 * option is then in every sysupgrade backup the router makes. fw4's own
 * default for `flow_offloading` IS `0` (`firewall4-src/root/usr/share/ucode/fw4.uc:1972`), so the rendered
 * ruleset is the same either way and only the FILE differs - which is exactly
 * why this is easy to get wrong and worth an assertion of its own.
 * `bm/tune.uc:347-350` deleted the option on that road; so does this, through
 * `api/uci.del` and this package's own commit, because
 * `api/firewall_forwardings.setFlowOffload` can only write a value and has no
 * spelling for "unset".
 *
 * A MISSING INIT SCRIPT IS NOT A REFUSAL, and this is the check that keeps
 * the two apart. `api/procd.service` answers `{ok:false, code:<int>}` for a
 * script that ran and exited non-zero AND for one that could not be found -
 * `api/shell.run` reports the shell's own status either way - so without
 * asking first, a router with no `/etc/init.d/firewall` reads as fw4
 * refusing the ruleset, and a perfectly good setting is put back with a
 * sentence about a kernel that has no flowtable. `bm/tune.uc:323-328` asked
 * with `access(..., 'x')` before it opened a pipe; this asks
 * `api/fs.exists` before it reaches `api/procd`, which is the same question
 * one layer up.
 *
 * THREE ROADS, NOT THE FOUR `api/firewall_forwardings` DESCRIBES. Its fourth
 * is a reload folded into `api/procd`'s coalescer window; nothing here goes
 * through a coalescer, because a `tune_set` is one person asking for one
 * change and the reload they are waiting on is not a batching decision. So:
 * fw4 took it; fw4 refused it and the value went back; or the reload could
 * not be RUN at all, which is nothing refusing anything and therefore nothing
 * to put back - the setting stands and is in force at the next boot.
 */
function unsetOffload(section) {
	let gone = uciDel('firewall', section, 'flow_offloading');

	if (type(gone) != 'object' || gone.ok !== true)
		return { ok: false, reason: 'flow_offloading could not be deleted' };

	return commitFirewall();
}

function setOffload(on) {
	let wrote = setFlowOffload(on);

	if (type(wrote) != 'object' || wrote.ok !== true) {
		return { ok: false, value: null, reloaded: false, reverted: false,
			reason: isRefusal(wrote) ? reasonOf(wrote) : 'flow offload could not be written' };
	}

	if (!onDisk(FIREWALL_INITD)) {
		return { ok: true, value: on, reloaded: false, reverted: false,
			reason: 'there is no ' + FIREWALL_INITD + ' to reload, so the setting is written and not in force until the next boot' };
	}

	let ran = service('firewall', 'reload');

	if (type(ran) == 'object' && ran.ok === true)
		return { ok: true, value: on, reloaded: true, reverted: false, reason: '' };

	// Nothing ran, so nothing refused: `code` null is "could not be run"
	// (`api/procd.uc:295-300`), and reverting a write on that road would put
	// back a good value because a shell was missing.
	if (type(ran) != 'object' || ran.code == null) {
		return { ok: true, value: on, reloaded: false, reverted: false,
			reason: 'the firewall could not be reloaded, so the setting is written and not in force until the next boot' };
	}

	// fw4 exited non-zero: it refused the ruleset. Put the option back the
	// way it was, and reload again so the router is running a ruleset that
	// renders.
	let back = (wrote.previous === null)
		? unsetOffload(wrote.section)
		: setFlowOffload(wrote.previous === '1');

	if (type(back) == 'object' && back.ok === true)
		service('firewall', 'reload');

	return {
		ok: false,
		value: (wrote.previous === '1'),
		reloaded: false,
		reverted: (type(back) == 'object' && back.ok === true),
		reason: 'fw4 would not load the ruleset with flow offload ' + (on ? 'on' : 'off') +
			', so the setting was put back. The kernel may have no flowtable support - kmod-nft-offload is what provides it'
	};
}

/** The write itself, with no guard question in it. */
function applyNow(wanted) {
	let reason = refusal(wanted);

	if (reason)
		return { ok: false, reason: reason };

	let applied = {};
	let pinning = {};
	let failed = [];
	let why = [];

	for (let id in ordered(wanted)) {
		let wrote = sysctlSet(IDS[id], wanted[id]);

		if (type(wrote) == 'object' && wrote.ok === true) {
			applied[id] = wrote.readBack;
			pinning[boundsOf(id).sysctl] = wrote.readBack;

			continue;
		}

		push(failed, id);
		push(why, id + ': ' + ((type(wrote) == 'object' && type(wrote.reason) == 'string')
			? wrote.reason
			: 'the write was refused and said nothing'));
	}

	// THE DOOR'S OWN SENTENCES, NOT A SENTENCE ABOUT THEM. `bm/tune.uc:407-415`
	// answered one guess - "the kernel refused the write, which usually means
	// nf_conntrack is not loaded" - for every road: a value out of range, an
	// inverted threshold, a table below its live count and a missing module
	// all read the same. `api/sysctl.set` says which, per key, and those are
	// what travel.
	if (length(failed)) {
		err('tune: ' + join('; ', why));

		return {
			ok: false,
			reason: join(', ', failed) + ' would not apply - ' + join('; ', why),
			applied: applied
		};
	}

	let pinnedOk = true;

	if (length(keys(pinning)))
		pinnedOk = persist(pinning);

	let offload = null;

	if (exists(wanted, 'flow_offload')) {
		offload = setOffload(wanted.flow_offload);

		if (!offload.ok)
			return { ok: false, reason: offload.reason, applied: applied, persisted: pinnedOk };
	}

	return {
		ok: true,
		applied: applied,
		persisted: pinnedOk,
		file: PERSIST_FILE,
		flowOffload: offload ? offload.value : null,
		reloaded: offload ? offload.reloaded : false,

		// A SENTENCE ON THE SUCCESS ROAD, which `bm/tune.uc:428-435` had no
		// key for. Two of the offload roads answer `ok` and mean "written,
		// not in force" - the reload was not run, or there is no
		// `/etc/init.d/firewall` to run - and the only thing that reached a
		// caller was `reloaded:false`, which says the state and not the
		// cause. `reason` is already a declared key of `tune_set`
		// (`packages/contract/baseline/2.5.0-replies.json`), so this fills
		// one in rather than adding one.
		reason: (offload && type(offload.reason) == 'string') ? offload.reason : ''
	};
};

/**
 * Apply an allowlisted subset and pin it across reboots.
 *
 * Nothing is written until `refusal()` has passed on the whole set; the four
 * sysctls go through `api/sysctl.set`, which reads each one back through its
 * own reader before saying it took; and `flow_offload` is written LAST,
 * because it is the only one that can leave the router in a state worth
 * rolling back and doing it last means the rollback has one thing to undo.
 *
 * `guardArg` IS THE ONE WAY A GUARD GETS AROUND THIS WRITE. The verb is on
 * §5.2's never-arming list [P1] and stays there: an absent key is `off` even
 * under the 3.0.0 `auto` policy, because a sysctl is undone by a second write
 * and a module built before apiVersion 4 cannot know the key exists. What an
 * operator asking for one gets is the same net every other guarded write gets
 * - the word travels to `runGuarded`, which owns the run/arm/join table.
 *
 * `''` rather than the caller's absent key is what reaches `runGuarded` as
 * `'off'`: the empty string is the policy road everywhere else, and this verb
 * is the exception that must not take it.
 */
export function apply(wanted, guardArg) {
	let asked = (type(guardArg) == 'string') ? trim(guardArg) : '';

	if (length(asked))
		return runGuarded(asked, 'tune-set', () => applyNow(wanted));

	return applyNow(wanted);
};

/** fw4's hardware-offload flag, reported and never offered as a fix: not
 * every target honours it, and on the ones that do it is a choice rather than
 * a remedy (`bm/tune.uc:128-130`). Re-exported through this controller so the
 * capacity report has one importer for both flags. */
export function hardwareOffload() {
	return flowOffloadHw();
};
