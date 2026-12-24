// The four kernel limits that decide whether thousands of sessions fit, read
// and written through one closed allowlist. §4.16.
//
// Two tables overflow first when a router scales to thousands of PPPoE
// sessions or bound clients, and both fail by dropping traffic with one line
// in dmesg that nothing surfaces: conntrack ("nf_conntrack: table full,
// dropping packet") and the neighbour cache ("neighbour: arp_cache: neighbour
// table overflow!"). `bm/tune.uc:1-20` is where that is written down; the
// four sysctls that size those tables are below, and this file is the only
// place in the tree that may name their paths.
//
// EVERYTHING HERE IS AN ALLOWLIST, and it is the file's whole security
// argument. A caller names a KEY spelled in this file; nothing a caller sends
// becomes a path, a shell word or a byte of the drop-in. `set('../../..', 1)`
// is refused before a path exists to be built, which is why the check is on
// the key rather than on the path it maps to.
//
// THE WRITE IS A PLAIN `writefile` AND NOT `api/fs.writeAtomic`, which is the
// one place this file reaches past `bm.api.fs` to the `fs` module itself.
// `writeAtomic` writes `path + '.tmp'` beside the target and `rename`s it
// into place (`api/fs_write.uc:153, 173`); procfs has no directory to create a
// temporary in and no `rename` to accept it, so that road cannot reach
// `/proc/sys` at all. `bm/tune.uc:463` writes these four paths with a bare
// `writefile` for exactly that reason, and this file keeps it. Everything
// this file READS still goes through `bm.api.fs.readText`, so the write and
// the read-back meet the same store in a probe and the same kernel on a
// router.
//
// THE READ-BACK IS THE CONTRACT (§4's third convention). A kernel with no
// `nf_conntrack` module loaded accepts the open and fails the write with an
// error nothing else in this tree would report; a value the kernel clamps
// comes back different from the one that was sent. `set()` therefore answers
// `{ok, readBack, reason}` where `readBack` is what `get()` says AFTERWARDS,
// through the same reader, and never the number the caller passed in.
//
// THE FILE THAT MAKES IT SURVIVE A REBOOT IS NOT WRITTEN HERE.
// `PERSIST_FILE` is exported as a constant and nothing below opens it: the
// drop-in is `agent/ctl/tune`'s to write (§4.16), because rewriting it means
// merging with lines this file did not put there
// (`bm/tune.uc:351-366 persist()`), which is a decision rather than a read.
// `tunables()` hands out the dotted sysctl names that file needs so it does
// not have to re-derive `net.netfilter.nf_conntrack_max` from a key.
//
// AND `persisted()` IS NOT HERE EITHER, WHICH THE DESIGN SAYS BOTH WAYS.
// §11's T24 ports line names `readSysctl/persisted/current/refusal/persist/
// apply`; §4.16's own function list for this file is `get`, `set`,
// `conntrack` and `PERSIST_FILE`, with no `persisted` and no `current`. The
// list is what is built. `bm/tune.uc:82-96 persisted()` READS the drop-in
// back, and reading is api work by this design's own division - but it reads
// a file whose only writer is `agent/ctl/tune`, whose merge (`tune.uc:351-
// 366`) is the reason the write is not here, and a reader split from its
// writer across a layer boundary is two files that have to agree about a
// format neither owns. It goes with the writer, which owns that format.
//
// WHAT THE FAKE CANNOT PROVE ABOUT THIS FILE (the D47 rule):
//   - `packages/ci/fakes/fs.uc`'s `writefile` always succeeds and records the
//     bytes (`:191-202`). A router's `/proc/sys` write is the one that fails
//     when the module is absent or the value is out of the kernel's own
//     range - so what a probe proves is that a DISAGREEMENT is reported, by
//     seeding the disagreement, and never that this kernel disagrees.
//   - the kernel CLAMPS some of these values rather than refusing them, and
//     nothing here or in any fake knows which; the read-back is the whole of
//     the defence, and it reports rather than retries.
//   - `nf_conntrack_count` is not a file a probe can make count anything. It
//     is seeded like any other, so `conntrack()` proves the join and not the
//     kernel.
//   - THE THREE `gc_thresh` PATHS ARE CORROBORATED BY NOTHING. The conntrack
//     pair is: LuCI reads `/proc/sys/net/netfilter/nf_conntrack_count` and
//     `…/nf_conntrack_max` by those exact spellings
//     (`luci-src/modules/luci-mod-status/htdocs/luci-static/resources/view/status/include/30_network.js:83-84`,
//     and again as an rpcd read ACL at
//     `luci-src/modules/luci-mod-status/root/usr/share/rpcd/acl.d/luci-mod-status-index.json:7-8`).
//     `/proc/sys/net/ipv4/neigh/default/
//     gc_thresh1`, `2` and `3` appear in no source vendored here at all -
//     they come from `bm/tune.uc:45-59` and nowhere else - and the probe's
//     own copies would catch a typo made HERE while missing one copied out of
//     `tune.uc` into both. A wrong path answers `null` on a router and green
//     in CI.

// WHAT EACH FUNCTION HERE ANSWERS (`packages/docs/layers.md#anchor:api-answers`),
// and the read side used to break it:
//   a VALUE     the int a `/proc/sys` file holds, the allowlist as data, or
//               `set()`'s `{ok:true, readBack, reason:''}`.
//   a REFUSAL   `{ok:false, reason, ...}` from `bm.lib.errors.refusal`
//               (`bm/lib/errors.uc:65`, `isRefusal` at `:102`). A key outside
//               the closed allowlist, a value outside its range, an inverted
//               `gc_thresh` pair, a conntrack ceiling below the connections
//               already tracked. `set()` has always answered this shape;
//               `get()` used to answer `null` for the same key, so a caller
//               reading `get()` could not tell a key this file will never
//               accept from a file that would not read - and one of those is
//               fixed by changing the call and the other by looking at the
//               router.
//   `null`      the file did not answer: absent, or a body that is not a plain
//               run of digits, or one that filled the read ceiling. Never 0,
//               which for `nf_conntrack_max` reads as a router that can track
//               no connections at all.
// `attach()` is the one exception the rule names: its successful answer is
// already a boolean, so a deps object it will not take answers `false` - and
// still says why through `bm.lib.log.err`.

import * as fsmod from 'fs';

import { readText } from 'bm.api.fs';
import { refusal } from 'bm.lib.errors';
import { err, notice } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

let os = fsmod;

/**
 * Where the drop-in lives, for the one controller allowed to write it.
 *
 * That file is runtime-owned the way `/etc/bm/` is: no package ships it, apk
 * never touches it, and uninstalling leaves it - by then it is the operator's
 * configuration, exactly like `/etc/config/bm_agent` (`bm/tune.uc:12-17`).
 * The guard snapshot deliberately does not cover it either: snapshots are the
 * UCI this project writes, and a restore that quietly shrank conntrack back
 * would undo a capacity fix nobody asked it to touch (`tune.uc:19-20`).
 */
export const PERSIST_FILE = '/etc/sysctl.d/60-bm-scale.conf';

/**
 * The closed allowlist: key -> where it lives, what it is called in a sysctl
 * drop-in, and the range a value has to be in.
 *
 * The bounds are `bm/tune.uc:30-63`'s, kept, and they are wide on purpose:
 * they refuse typos - a conntrack max of 3, a gc_thresh3 of 2^31 - and not
 * tuning choices. Every entry costs kernel memory, which is why the ceiling
 * is not "whatever fits in the field".
 *
 * The KEYS are §4.16's spelling (`nf_conntrack_max`, `gc_thresh1/2/3`) rather
 * than `tune.uc`'s ids (`conntrack_max`, …). A controller porting onto this
 * door renames as it goes, and this sentence is the notice that it must.
 */
const TUNABLES = {
	nf_conntrack_max: {
		path: '/proc/sys/net/netfilter/nf_conntrack_max',
		sysctl: 'net.netfilter.nf_conntrack_max',
		min: 16384,
		max: 4194304
	},
	gc_thresh1: {
		path: '/proc/sys/net/ipv4/neigh/default/gc_thresh1',
		sysctl: 'net.ipv4.neigh.default.gc_thresh1',
		min: 128,
		max: 1048576
	},
	gc_thresh2: {
		path: '/proc/sys/net/ipv4/neigh/default/gc_thresh2',
		sysctl: 'net.ipv4.neigh.default.gc_thresh2',
		min: 128,
		max: 1048576
	},
	gc_thresh3: {
		path: '/proc/sys/net/ipv4/neigh/default/gc_thresh3',
		sysctl: 'net.ipv4.neigh.default.gc_thresh3',
		min: 128,
		max: 1048576
	}
};

/**
 * How many connections the kernel is tracking right now.
 *
 * NOT IN THE ALLOWLIST ABOVE, and that is the point rather than an omission:
 * it is read-only, it is not addressable by key through `get()`, and it is
 * reachable only through `conntrack()`. `bm/tune.uc:65` keeps it as its own
 * constant for the same reason.
 */
const COUNT_PATH = '/proc/sys/net/netfilter/nf_conntrack_count';

// A `/proc/sys` integer is one line of digits. The ceiling is a refusal
// rather than a trim, like every other read in this layer: a truncated run of
// digits is still a run of digits, and would be a DIFFERENT number.
const VALUE_BYTES = 64;

const DIGITS = /^[0-9]+$/;

/**
 * One POLICY REFUSAL on the READ side, said twice: the sentence into
 * `logread`, and `{ok:false, reason, detail, ...}` back to the caller.
 *
 * IT USED TO ANSWER `null` and that was the defect this file was opened for -
 * `get('kernel.panic')` and `get('nf_conntrack_max')` on a router with no
 * conntrack module answered the same value, and the first is a call to change
 * while the second is a router to look at. `no()` below is the same idea on
 * the write side and has always been an object; the two are separate functions
 * only because a write refusal carries `readBack` and a read refusal has
 * nothing to read back.
 */
function refuse(what, slug, why, extra) {
	let out = (type(extra) == 'object') ? extra : {};

	out.detail = why;

	err('sysctl.' + what + ' refused: ' + why);

	return refusal(slug, out);
}

/** One thing `/proc/sys` DID NOT SAY: null, plus a line an operator can find.
 * Not a refusal - nothing the caller passed produced it, and there is no call
 * to change. */
function unread(what, why) {
	err('sysctl.' + what + ': ' + why);

	return null;
}

/** A refused or failed write, in the one shape `set()` answers with on every
 * road. `readBack` is present and null rather than absent, so a caller never
 * has to test whether the key is there before reading it.
 *
 * `reason` IS A SENTENCE HERE AND A SLUG IN `refuse()`, which is a wart worth
 * naming rather than hiding: these sentences are what `bmctl tune` and LuCI
 * render today and what `packages/ci/probes/api/sysctl.uc:117, 141` match on,
 * so narrowing them to slugs is a change to the view and not to this file.
 * Built through `bm.lib.errors.refusal` all the same, so the envelope is the
 * one `isRefusal()` knows. */
function no(why, readBack) {
	err('sysctl.set refused: ' + why);

	return refusal(why, { readBack: readBack });
}

/**
 * The seam a probe injects `packages/ci/fakes/fs.uc` through, for the WRITE
 * only - the reads in this file go through `bm.api.fs`, which a probe
 * attaches the same fake to with its own `attach({fs})`.
 *
 * A shape without a callable `writefile` changes nothing and answers false:
 * clearing `os` would put a probe that mis-attached back onto the real
 * `/proc/sys` of the machine the tests are running on, which is worse than a
 * refused attach - the reasoning `api/fs.uc:60-88` writes out in full for the
 * same check.
 */
export function attach(deps) {
	if (type(deps) != 'object' || type(deps.fs) != 'object' ||
	    type(deps.fs.writefile) != 'function') {
		// `false` and not the refusal object `refuse()` builds: `attach`'s
		// successful answer is already a boolean, which is the one shape
		// `packages/docs/layers.md#anchor:api-answers` lets a `false` stand for "no".
		// The sentence still goes to `logread`.
		err('sysctl.attach refused: an fs is an object with a writefile(path, data) function');

		return false;
	}

	os = deps.fs;

	return true;
};

/** One `/proc/sys` file as an int, or null - `bm/tune.uc:73-80 readSysctl()`,
 * kept, with the ceiling added. A body that is not a plain run of digits is
 * null and not `int()`'s guess at it. */
function readPath(path) {
	let body = readText(path, VALUE_BYTES);

	if (type(body) != 'string')
		return null;

	if (length(body) >= VALUE_BYTES)
		return unread('read', path + ' filled the whole ' + VALUE_BYTES + '-byte ceiling, so what came back is the head of a bigger file and not the value');

	let one = trim(body);

	return (length(one) && match(one, DIGITS)) ? int(one) : null;
}

/**
 * The allowlist as data, copied.
 *
 * A COPY, because ucode has no `freeze` and an exported object is an
 * allowlist any caller can grow - `api/uci_text.packages()` hands its own
 * list out the same way and for the same reason. `path` is deliberately NOT
 * in the copy: a caller holding a `/proc/sys` path is a second writer of
 * these four files, which is the thing this file exists to prevent. What is
 * handed out is what `agent/ctl/tune` needs to write the drop-in and to
 * bound a form - the key, its dotted sysctl name and its range.
 */
export function tunables() {
	let out = [];

	for (let key in sort(keys(TUNABLES))) {
		let one = TUNABLES[key];

		push(out, { key: key, sysctl: one.sysctl, min: one.min, max: one.max });
	}

	return out;
};

/**
 * One allowlisted value as an int, a REFUSAL for a key this file does not
 * know, or null for a file that would not answer.
 *
 * THE TWO USED TO BE ONE VALUE AND TWO LINES IN `logread`, which is the defect
 * this function was reopened for. `get('net.ipv4.ip_forward')` and
 * `get('nf_conntrack_max')` on a kernel with no conntrack module both answered
 * `null`, and the log line was the only place the difference survived - so a
 * controller that read the value and not the log had one answer for "this door
 * is closed at four keys, name one of them" and for "the file is not there".
 * The first will refuse forever; the second is worth reporting and worth
 * reading again later.
 *
 * **THE TRAP.** A refusal is an OBJECT and objects are truthy, so
 * `get(key) ?? fallback` now yields the refusal rather than the fallback, and
 * `if (!get(key))` no longer catches a bad key. `isRefusal()` is the test, and
 * `int`-ness is what a caller checks before doing arithmetic.
 *
 * `tunables()` is where a caller gets the four keys it may pass.
 */
export function get(key) {
	if (type(key) != 'string' || !exists(TUNABLES, key))
		return refuse('get', 'not-allowed', sprintf('%J', key) + ' is not one of: ' + join(', ', sort(keys(TUNABLES))),
			{ keys: sort(keys(TUNABLES)) });

	return readPath(TUNABLES[key].path);
};

/**
 * The ordering rule, or null when nothing objects.
 *
 * The three neighbour thresholds only make sense ordered: the kernel starts
 * pruning at `gc_thresh1`, gets aggressive at `gc_thresh2` and refuses new
 * entries at `gc_thresh3`, so an inversion silently disables one of the
 * stages (`bm/tune.uc:326-333`). `tune.uc` checks it across a whole `wanted`
 * set; this door takes one key at a time, so the other two are read back off
 * the kernel and the wanted value is merged over them - which is the same
 * check with the current state standing in for the keys the caller did not
 * name.
 *
 * A threshold that could not be READ is not an objection: null there means
 * "not read", and refusing a write because a sibling file was unreadable
 * would be inventing a disagreement.
 */
function ordering(key, value) {
	if (substr(key, 0, 9) != 'gc_thresh')
		return null;

	let t1 = (key == 'gc_thresh1') ? value : get('gc_thresh1');
	let t2 = (key == 'gc_thresh2') ? value : get('gc_thresh2');
	let t3 = (key == 'gc_thresh3') ? value : get('gc_thresh3');

	if (t1 !== null && t2 !== null && t1 > t2)
		return 'gc_thresh1 cannot be above gc_thresh2';

	if (t2 !== null && t3 !== null && t2 > t3)
		return 'gc_thresh2 cannot be above gc_thresh3';

	return null;
}

/**
 * Write one allowlisted value and read it back through this file's own
 * reader. `{ok, readBack, reason}` on every road.
 *
 * The refusals before the write are `bm/tune.uc:293-350 refusal()`'s, minus
 * the flow-offload half, which is UCI rather than sysctl and belongs to
 * `api/firewall_forwardings` (§4.16's own note). The one worth naming is the
 * conntrack floor: a table smaller than what is already in it drops live
 * connections the moment it is written, and nothing said so to `bmctl tune`
 * or to LuCI before `tune.uc:340-345`, both of which reach this decision
 * directly.
 */
export function set(key, value) {
	if (type(key) != 'string' || !exists(TUNABLES, key))
		return no(sprintf('%J', key) + ' is not one of: ' + join(', ', sort(keys(TUNABLES))), null);

	let entry = TUNABLES[key];

	if (type(value) != 'int' || value < entry.min || value > entry.max)
		return no(sprintf('%s has to be an integer from %d to %d', key, entry.min, entry.max), get(key));

	let inverted = ordering(key, value);

	if (inverted !== null)
		return no(inverted, get(key));

	if (key == 'nf_conntrack_max') {
		let inUse = readPath(COUNT_PATH);

		if (inUse !== null && value < inUse)
			return no(sprintf('nf_conntrack_max %d is below the %d connections this router is tracking right now, and the ones that did not fit would be dropped', value, inUse), get(key));
	}

	let text = sprintf('%d\n', value);
	let wrote = os.writefile(entry.path, text);
	let short = (type(wrote) != 'int' || wrote != length(text));
	let back = get(key);

	// THE READ-BACK DECIDES, AND THE WRITE'S OWN RETURN ONLY WORDS IT. This
	// used to be the other way round: a short count was refused before the
	// read-back was consulted at all, so a write the kernel TOOK and reported
	// short came back as `{ok:false, reason:'...the kernel refused it...',
	// readBack:<the new value>}` - an object refusing a write that its own
	// second field proves went through. Section 4's third convention is that
	// a write is judged by reading it back through this file's own reader,
	// and `bm/tune.uc:463-466`, which this ports, consulted nothing else.
	if (back === value) {
		if (short) {
			notice(sprintf('sysctl.set: %s reported %J of %d bytes written and reads back as %d anyway, so the value is the one that was asked for',
				entry.path, wrote, length(text), value));
		}

		return { ok: true, readBack: back, reason: '' };
	}

	// Short AND disagreeing is the road `bm/tune.uc:476-482` names: the file
	// opens, the write does not go through, and the usual cause is that the
	// module owning the table was never loaded.
	if (short) {
		return no(sprintf('%s would not take the write - it reported %J of %d bytes and still reads back as %J, which usually means the module that owns this table is not loaded',
			entry.path, wrote, length(text), back), back);
	}

	return no(sprintf('%s was written as %d and reads back as %J', key, value, back), back);
};

/**
 * `{max, count}` - the conntrack table's ceiling and how full it is, each an
 * int or null.
 *
 * An object with two nulls rather than a null answer, because the two reads
 * are independent: a kernel that has `nf_conntrack_max` and no
 * `nf_conntrack_count` is a real state, and a caller reading `.max` should
 * get it. Null per FIELD is still §4's second convention - what it must never
 * be here is 0, which reads as a table with nothing in it and, for `max`, as
 * a router that can track no connections at all.
 *
 * NEITHER FIELD CAN BE A REFUSAL, and that is worth stating now that `get()`
 * can answer one. The only key passed here is this file's own literal, which
 * is in the allowlist by construction, so `get()`'s refusal road is
 * unreachable from here and both fields are `int` or `null`. `ordering()` and
 * `set()` reach `get()` with allowlisted keys for the same reason.
 */
export function conntrack() {
	return { max: get('nf_conntrack_max'), count: readPath(COUNT_PATH) };
};
