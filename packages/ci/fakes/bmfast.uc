// The C accelerator, written in ucode, so the contract can be checked before
// any C exists. §4.10's `bmfast`, over §4.9's handle interfaces.
//
// WHAT THIS IS FOR, in one sentence: the whole value of a native accelerator
// is that swapping it in changes NOTHING a caller can see, and that is a claim
// somebody has to be able to test on the day the seam is written rather than
// on the day the shared object arrives. `packages/ci/probes/api/rtnl_parity.uc`
// runs one router through `bm.api.rtnl` twice - once with `bm.api.fast`
// finding nothing and once with it holding this file - and diffs the two
// answers with `%J`. Any difference at all is a finding.
//
// SO THIS FILE MAY NOT IMPORT `bm.api.rtnl*`, AND DOES NOT. A twin that
// delegated to the thing it is the twin of would make every parity assertion
// in that probe vacuous - it would be comparing a function with itself and
// reporting agreement. Every read below goes to `./rtnl.uc`, the fake kernel,
// through `request()` exactly as the real module's C would; every shape below
// is transcribed from the contract, not from the code that also implements it:
//
//   - the rule record and its identity key: §4.9 and
//     `bm/api/rtnl_rules.uc:337-362` (`allRules`), `:527-533` (`keyOf`),
//     `:602-604` (the comparator-free sort key);
//   - `RuleSet`: `all/count/page/diff/band/find/bySrc/hasBare`,
//     `bm/api/rtnl_rules.uc:631-831`;
//   - `RouteSet`: `all/tables/table/page/defaultDevices`,
//     `bm/api/rtnl_routes.uc:406-524`, over the route record at `:236-273`;
//   - `AddrSet`: `all/count/byDev/byIfindex/byIp`,
//     `bm/api/rtnl_links.uc:295-422`, over the address record at `:244-273`;
//   - the writes: `apply` (`rtnl_rules.uc:887-909` and the errno table at
//     `:846-851`), `routeReplace`/`routeRemove` (`rtnl_routes.uc:295-379`),
//     `verifyPresent` (`rtnl_rules.uc:562-589`), `usable` (`:393-395`).
//
// A TRANSCRIPTION IS NOT AN INDEPENDENT IMPLEMENTATION, and the difference
// matters for what the parity probe can claim. Reproducing a sort key from the
// contract is what a real `bmfast` author would also do - the observable ORDER
// is part of the seam, not an accident of the ucode backend - so agreement on
// order is a genuine result. What agreement here is NOT evidence for is that a
// C accelerator reading a real netlink socket sees the same rules at all: this
// file and the ucode backend read one fake kernel, so a difference in what the
// KERNEL answers the two of them can never appear. That is M10's to settle.
//
// THE OBJECT KEY ORDER IS PART OF THE CONTRACT HERE, which is a fact about the
// test and not about routers. `%J` prints an object's keys in insertion order
// (ucode objects are ordered), so a record built `{dst, pref, ...}` where the
// other backend builds `{pref, dst, ...}` is a byte difference in a probe that
// diffs strings, with nothing wrong on either side. Every record builder below
// therefore writes its fields in the order the cited api file writes them, and
// a future field added to one has to be added to the other in the same place.
//
// `links()` AND `leases()` ARE THE TWO HANDLES §4.9 HANDS TO SOMEBODY ELSE,
// and this file follows them rather than the other way round: a fake is never
// the specification. The design keeps both in the `bmfast` handle spec while
// making `api/proc.links()` and `api/dnsmasq.leases()` their constructors
// [B12], so what a `bmfast` has to answer is what those two constructors
// ACCEPT - `api/proc_links.uc:37-47` refuses a handle that is not
// `{count, get, sumByPrefix, names}` and `api/dnsmasq_leases.uc:223-229` refuses one
// that is not `{count, get, byIp, page}`. Both are transcribed below from
// their constructors' own readers: `api/proc.uc:463-502`'s `/proc/net/dev`
// parse and `api/proc_links.uc:119-193`'s set for `links()`,
// `api/dnsmasq.uc:611-651`'s parse and `:504-538`'s set for `leases()`.
//
// THE FIRST DRAFT OF THIS FILE GOT `links()` WRONG IN THE ONE WAY THAT COSTS
// NOTHING TO SHIP AND EVERYTHING TO USE, and the shape of the mistake is worth
// keeping: it answered `{all, count, byDev}` over the RTM_GETLINK record - the
// device attributes a link dump carries - while `api/proc.links()`, the only
// constructor §4.9 gives the handle, wants the four `/proc/net/dev` byte and
// packet counters. `links` was in the FEATURES list below the whole time, so
// an accelerated router advertised a capability that `api/proc` refused at the
// seam and answered with one `notice` before reading `/proc` anyway. Every
// gate in this repository was green while that was true, because no probe
// drove `api/proc.links(fast.load())` on both roads; `probes/api/rtnl_parity.uc`
// now does, which is what makes the FEATURES list a claim rather than a label.
//
// AN ACCELERATOR THAT READS `/proc/net/dev` IS A DESIGN QUESTION AND NOT THIS
// FILE'S TO SETTLE. A shared object loaded into this process already has a
// netlink socket open for `addrs4()`, and RTM_GETLINK carries no byte counters
// at all - so `links()` as §4.14 shapes it makes an accelerator read and parse
// the same text file the caller could have read itself, which is the one shape
// of accelerator that is slower than not having one. That is an argument
// against §4.14 and it is REPORTED, not baked in here: the twin answers the
// shape the design specifies, and M10 can move the design if the rig says so.
//
// WHY THIS FILE IS OVER THE FAKES CEILING, and what was tried first. It
// measures 614 code lines against 450. Three splits were attempted before the
// declaration below was written, and each one was worse than the length:
//
//   1. `links`+`leases` into a sibling. The two share `readfile` and nothing
//      else, so the sibling is two unrelated halves under one name; and both
//      are members of the ONE module object `api/fast.load()` hands back, so
//      this file would then have to import the sibling and re-export its two
//      handles onto itself - a cycle in every sense but the compiler's, added
//      to satisfy a line count.
//   2. `leases` alone, which shares nothing with the netlink half. It is the
//      only honest seam in the list and it is worth about 120 lines: still
//      over, and now with the ABI's method list in two places.
//   3. Kernel access plus the two hand-off handles into a sibling. It fits and
//      it describes nothing: `rules4` reads the kernel too, so the line would
//      be drawn where the line counter wanted it rather than where the subject
//      changes - the exact move `packages/docs/layers.md#anchor:overrun-declaration`
//      exists to stop.
//
// The group is one number: `bm/version.uc:65`'s `BMFAST_ABI` names exactly the
// contents of this file and nothing else, and `api/fast.load()` accepts or
// refuses the whole of it in one handshake. `api/rtnl.native(name)` then asks
// that ONE module object for each function by name, guarding every call,
// because "half a backend is a router this file cannot describe"
// (`bm/api/rtnl.uc:119-126`) - and a twin assembled by a probe out of two
// modules is that half backend, built in the one place whose job is to model a
// whole one.
//
// CEILING OVERRUN, ONE GROUP: one shared object's entire ABI version 1, which `BMFAST_ABI` names as a single number and `api/fast` accepts or refuses in a single handshake, so every seam that splits it also splits that number's meaning.
//
// WHAT THIS TWIN ASSERTS AND NO PROBE IN THIS TREE CAN PROVE (the D47 rule).
// Four things, and they are here rather than in a commit message because the
// header is the only warning the next reader gets:
//
//   1. THE SEAM CONTRACT COVERS ANSWERS AND NOT DIAGNOSTICS. The ucode backend
//      says a sentence into `logread` at three refusals this file answers in
//      silence - `rtnl_rules.uc:887-909`'s `apply` refusal for an op it cannot
//      read, `bm/api/rtnl_links.uc:389-402`'s `byIfindex(int)` notice, and the `err`
//      on a dump the kernel refused (`rtnl_rules.uc:286`, `:292`). A real `bmfast.so`
//      has no `bm.lib.log` to write into and ABI 1 hands it no logger, so an
//      operator on an accelerated router loses those three lines: a refused op
//      is still a `-1` in the answer, but `logread` will not say which one.
//      Reported as an ABI-1 gap rather than papered over here.
//   2. `routeReplace`'s FAILURE ROAD IS UNREACHABLE with the fake kernel as it
//      stands. `fakes/rtnl.uc:345-362`'s `addRoute` takes every write and never
//      calls `fail()`, and `setDropAdds` (`:223-225`) reaches `addRule` only -
//      so neither backend's `routeReplace` can be made to answer `false` here.
//      `routeRemove`'s failure road IS driven (`removeRoute` fails on a miss),
//      which is why the write section of the parity probe covers one and not
//      the other. Closing it means a route-write refusal in `fakes/rtnl.uc`,
//      which is not this task's file.
//   3. `flagsOf`'s `[flags, mask]` BRANCH is the notify shape and not the dump
//      shape, and the fake kernel's dumps carry an int. The parity probe seeds
//      one address whose `flags` is an array so both backends read the branch,
//      but the fixture builder (`fakes/rtnl_links.uc:99-109`) hard-codes `0`,
//      so that row is hand-built by the probe and is not what a kernel sent.
//   4. AND THE WHOLE OF IT IS ONE FAKE KERNEL AND ONE FAKE FILESYSTEM. This
//      file and the ucode backend read the same `./rtnl.uc` and the same
//      `./fs.uc`, so a disagreement about what the KERNEL or the FILE said can
//      never appear here. That is M10's.

import * as kernel from 'rtnl';
import { readfile } from 'fs';

// The fake kernel's own numbers (`./rtnl.uc`'s `CONSTANTS`, which are Linux's
// own). Read once at load: nothing swaps this file's kernel, because there is
// only one fake and a probe that wanted a second one would want a second fake
// accelerator too.

// THE REFUSAL SHAPE, BUILT BY HAND, because `fakes -> lib` is not an edge
// `packages/docs/layers.md#table:edges` allows - a fake may not import the tree
// it doubles for. So this is `bm/lib/errors.uc:65`'s `refusal(reason, extra)`
// transcribed, and it has to stay transcribed key for key: the parity probe
// diffs the two roads with `%J`, so a fake that spelled the shape differently
// would report a difference belonging to itself.
function refusal(reason, extra) {
	// `extra` FIRST, then `ok`, then `reason` - the order `bm/lib/errors.uc:65`
	// builds them in. Key order is not cosmetic here: the parity probe diffs the
	// two roads with `sprintf('%J')`, which serialises in insertion order, so a
	// twin that set `ok` first would differ from the road it doubles at byte 3
	// while holding exactly the same values.
	let out = {};

	for (let k in (type(extra) == 'object') ? extra : {})
		out[k] = extra[k];

	out.ok = false;
	out.reason = reason;

	return out;
}

const C = kernel.const ?? {};

// `bm/version.uc`'s `BMFAST_ABI`, repeated as a number rather than imported.
//
// A shared object is built separately from the agent that loads it, and the
// whole point of the handshake is that the two can disagree; a fake that
// imported the constant could not be made to disagree at all, so the one
// assertion this file exists to support - "a module answering the wrong abi is
// refused" - would be unreachable. `setAbi()` below is how a probe makes it
// disagree.
const REAL_ABI = 1;

// The file `links()` answers off, and the page sizes `api/proc_links.uc:106-107`
// caps `names()` with. Both spelled here rather than imported: an accelerator
// is built separately from the agent that loads it, and a twin sharing the
// agent's constants could not be made to disagree with them.
const PROC_NET_DEV = '/proc/net/dev';
const NAMES_PAGE = 100;
const NAMES_MAX = 1000;

// `bm/lib/mac.uc:15` and `bm/lib/ipv4.uc:27`, the two shapes a lease
// line's MAC and address have to have before the row counts at all -
// `api/dnsmasq.leases()` reads both through those two files.
const MAC = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/;
const IPV4 = /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$/;
const DIGITS = /^[0-9]+$/;

let abi = REAL_ABI;

// Every feature name `api/rtnl`'s backend switch asks `native()` for
// (`bm/api/rtnl.uc:119-126`), plus the two §4.9 hands to `api/proc` and
// `api/dnsmasq`. A `bmfast` answering a shorter list is a half backend, which
// is exactly what that per-function guard exists to survive.
//
// EVERY NAME HERE IS A CLAIM THAT SOMETHING CAN USE IT, which this list did not
// used to be: `links` sat in it while `api/proc.links()` - the handle's only
// constructor - refused what `links()` answered, so the entry described a
// capability no caller in the tree could reach. `probes/api/rtnl_parity.uc`
// now drives all ten through their own doors, which is what turns a list into
// a claim.
const FEATURES = [
	'rules4', 'routes4', 'addrs4', 'apply', 'routeReplace', 'routeRemove',
	'verifyPresent', 'usable', 'links', 'leases'
];

// EVERY TOUCH OF THE ROUTER THIS ACCELERATOR MAKES, COUNTED, and the two
// ledgers are the only thing that can tell a probe which road a call went
// down. `api/rtnl.native(name)` answers null for a name this module does not
// carry and the facade then walks the ucode arm SILENTLY (`api/rtnl.uc:119-126`
// and the arms at `:171-249`) - so a parity row comparing ucode with a twin
// that was never asked compares ucode with itself and agrees by construction.
// A `readCounts()` of zero after a native pass is what that looks like from
// outside, and `probes/api/rtnl_parity.uc` asserts the whole ledger for
// exactly that reason.
//
// The read ledger also carries the point of a HANDLE: one dump per set rather
// than one per question, which nothing but a counter can tell apart.
let reads = { rule: 0, route: 0, addr: 0, netdev: 0, lease: 0 };
let writes = { rule: 0, route: 0 };

/** Probe control: claim a different abi, so `api/fast.load()`'s refusal has
 * something to refuse. `setAbi(1)` puts it back. */
export function setAbi(n) {
	abi = (type(n) == 'int') ? n : REAL_ABI;
};

/** Probe control: back to a freshly loaded accelerator. */
export function reset() {
	abi = REAL_ABI;
	reads = { rule: 0, route: 0, addr: 0, netdev: 0, lease: 0 };
	writes = { rule: 0, route: 0 };
};

/** Probe control: every read this accelerator has made - three netlink dumps,
 * `/proc/net/dev` and the lease file. */
export function readCounts() {
	return { ...reads };
};

/** Probe control: every write this accelerator has sent to the kernel. */
export function writeCounts() {
	return { ...writes };
};

/** Half of the handshake `api/fast.load()` performs. An object with an integer
 * `abi`, which is all that file reads (`bm/api/fast.uc:292-308`). */
export function version() {
	return { abi: abi, build: 'ci/fakes/bmfast.uc' };
};

/** The other half. */
export function features() {
	return FEATURES;
};

// ------------------------------------------------------------------ reading

/** One dump, counted, or null when the kernel did not answer - the same null
 * every dump in `bm/api/rtnl*.uc` answers, and for the same reason: "this
 * router has no rules" is not a thing to conclude from a socket that was
 * silent. */
function dumpOf(cmd, family, what) {
	reads[what]++;

	let answer = kernel.request(cmd, C.NLM_F_DUMP, { family: family });

	return (type(answer) == 'array') ? answer : null;
}

/**
 * The comparator-free order every handle below presents its rows in, and the
 * queue that keeps a repeated key from losing a row.
 *
 * `sort(array)` with no second argument compares two strings with `strcmp`
 * (`ucode-src/lib.c:1413-1437`, `default_cmp`), so a zero-padded key sorts
 * numerically inside a lexical sort with no closure handed to a C sort. The
 * key is NOT an identity - `rtnl_rules.uc:555-567` records what a `byKey[k] =
 * one` map did to a repeated one - so each key holds a queue and the walk
 * takes one row per repetition of the key.
 */
function inKeyOrder(rows, keyOf) {
	let ordered = [];
	let byKey = {};

	for (let one in rows) {
		let k = keyOf(one);

		push(ordered, k);

		if (type(byKey[k]) != 'array')
			byKey[k] = [];

		push(byKey[k], one);
	}

	sort(ordered);

	let out = [];

	for (let k in ordered)
		push(out, shift(byKey[k]));

	return out;
}

/** `bm/api/rtnl_rules.uc:275-300`'s record, field for field and in its order. */
function ruleRecord(one) {
	return {
		pref: (type(one.priority) == 'int') ? one.priority : 0,
		cidr: (type(one.src) == 'string') ? one.src : '',
		dst: (type(one.dst) == 'string') ? one.dst : '',
		table: (type(one.table) == 'int') ? one.table : 0,
		action: (type(one.action) == 'int') ? one.action : 0,
		iif: (type(one.iif) == 'string') ? one.iif : '',
		oif: (type(one.oif) == 'string') ? one.oif : '',
		fwmark: (type(one.fwmark) == 'int') ? one.fwmark : 0
	};
}

/** `rtnl_rules.uc:539-541`. Ten digits covers every `pref` the kernel has. */
function ruleOrderKey(one) {
	return sprintf('%010d|%s|%s|%010d', one.pref, one.cidr, one.dst, one.table);
}

/** `rtnl_rules.uc:465-472`'s `keyOf`, type guards and all - `verifyPresent`
 * and `diff` are handed lists a caller built, not records this file made. */
function ruleIdentity(one) {
	return sprintf('%d|%s|%s|%d',
		(type(one.pref) == 'int') ? one.pref : 0,
		(type(one.cidr) == 'string') ? one.cidr : '',
		(type(one.dst) == 'string') ? one.dst : '',
		(type(one.table) == 'int') ? one.table : 0);
}

/** Every rule the kernel holds, normalised. Null when the dump failed. */
function allRules() {
	let dump = dumpOf(C.RTM_GETRULE, C.AF_INET, 'rule');

	if (dump === null)
		return null;

	let out = [];

	for (let one in dump) {
		if (type(one) != 'object')
			continue;

		push(out, ruleRecord(one));
	}

	return out;
}

/** §4.9's `RuleSet`, over ONE dump. Null when the dump failed. */
export function rules4() {
	let all = allRules();

	if (all === null)
		return null;

	let inOrder = inKeyOrder(all, ruleOrderKey);

	let where = function(pick) {
		let out = [];

		for (let one in inOrder) {
			if (pick(one))
				push(out, one);
		}

		return out;
	};

	return {
		all: function() {
			return inOrder;
		},

		count: function() {
			return length(inOrder);
		},

		page: function(offset, limit, filter) {
			let from = (type(offset) == 'int' && offset > 0) ? offset : 0;
			let want = (type(limit) == 'int' && limit > 0) ? limit : length(inOrder);
			let text = (type(filter) == 'string' && length(filter)) ? filter : null;
			let out = [];
			let seen = 0;

			for (let one in inOrder) {
				if (text != null && index(one.cidr, text) < 0 && index(one.dst, text) < 0)
					continue;

				seen++;

				if (seen <= from)
					continue;

				if (length(out) >= want)
					continue;

				push(out, one);
			}

			return { rows: out, offset: from, total: seen };
		},

		// `lo`/`hi` are the band `extra` is limited to and `missing` is never
		// banded - `rtnl_rules.uc:676-709`, including the reason an unbanded
		// `extra` fed to a delete loop takes the router's routing off.
		diff: function(wantedKeys, lo, hi) {
			let wanted = (type(wantedKeys) == 'array') ? wantedKeys : [];
			let banded = (type(lo) == 'int' || type(hi) == 'int');
			let low = (type(lo) == 'int') ? lo : 0;
			let high = (type(hi) == 'int') ? hi : 4294967295;
			let want = {};

			for (let k in wanted)
				want[k] = true;

			let held = {};

			for (let one in inOrder)
				held[ruleIdentity(one)] = true;

			let missing = [];
			let extra = [];

			for (let k in wanted) {
				if (held[k] !== true)
					push(missing, k);
			}

			for (let one in inOrder) {
				if (banded && (one.pref < low || one.pref > high))
					continue;

				let k = ruleIdentity(one);

				if (want[k] !== true)
					push(extra, k);
			}

			return { missing: missing, extra: extra };
		},

		band: function(lo, hi) {
			let low = (type(lo) == 'int') ? lo : 0;
			let high = (type(hi) == 'int') ? hi : 4294967295;

			return where((one) => one.pref >= low && one.pref <= high);
		},

		find: function(pref) {
			let want = (type(pref) == 'int') ? pref : -1;

			return where((one) => one.pref == want);
		},

		bySrc: function(cidr) {
			let want = (type(cidr) == 'string') ? cidr : '';

			return where((one) => one.cidr == want);
		},

		// "No selector" is the two SELECTORS and not "nothing readable":
		// netifd's own rule carries FRA_IFNAME, which comes back under `iif`.
		hasBare: function(pref, table) {
			let wantPref = (type(pref) == 'int') ? pref : -1;
			let wantTable = (type(table) == 'int') ? table : -1;

			return length(where((one) => one.pref == wantPref && one.table == wantTable &&
				!length(one.cidr) && !length(one.dst))) > 0;
		}
	};
};

/** `rtnl_routes.uc:120-125`. Either spelling of the default route is ''. */
function defaultless(value) {
	let dst = (type(value) == 'string') ? value : '';

	return (dst == '0.0.0.0/0' || dst == 'default' || dst == '0.0.0.0') ? '' : dst;
}

/** The devices a MULTIPATH route leaves by - `rtnl_routes.uc`'s `nexthopsOf`,
 * and trap 4 in that file's header. A balanced default carries no `oif` of its
 * own, so a backend that read `oif` alone would answer an empty device list on
 * exactly the routers that have two uplinks. */
function routeNexthops(one) {
	let out = [];

	if (type(one.multipath) != 'array')
		return out;

	for (let hop in one.multipath) {
		if (type(hop) != 'object')
			continue;

		for (let key in [ 'oif', 'dev', 'device' ]) {
			let name = (type(hop[key]) == 'string') ? hop[key] : '';

			if (length(name)) {
				if (!(name in out))
					push(out, name);

				break;
			}
		}
	}

	return out;
}

/** `rtnl_routes.uc:183-191`'s record. The outgoing device is `oif`, never
 * `dev` - the trap that made `defaultRouteDevices()` answer an empty list on
 * every router - and `nexthops` is trap 4, the same fact for a balanced one. */
function routeRecord(one) {
	return {
		table: (type(one.table) == 'int') ? one.table : 0,
		dst: defaultless(one.dst),
		oif: (type(one.oif) == 'string') ? one.oif : '',
		gateway: (type(one.gateway) == 'string') ? one.gateway : '',
		kind: (type(one.type) == 'int') ? one.type : 0,
		scope: (type(one.scope) == 'int') ? one.scope : 0,
		nexthops: routeNexthops(one)
	};
}

/** `rtnl_routes.uc:309-311`: table, then destination, then device. */
function routeOrderKey(one) {
	return sprintf('%010d|%s|%s', one.table, one.dst, one.oif);
}

function allRoutes() {
	let dump = dumpOf(C.RTM_GETROUTE, C.AF_INET, 'route');

	if (dump === null)
		return null;

	let out = [];

	for (let one in dump) {
		if (type(one) != 'object')
			continue;

		push(out, routeRecord(one));
	}

	return out;
}

/** §4.9's `RouteSet`, over ONE dump. */
export function routes4() {
	let all = allRoutes();

	if (all === null)
		return null;

	let inOrder = inKeyOrder(all, routeOrderKey);

	return {
		all: function() {
			return inOrder;
		},

		tables: function() {
			let seen = {};

			for (let one in inOrder)
				seen[sprintf('%010d', one.table)] = one.table;

			let out = [];

			for (let k in sort(keys(seen)))
				push(out, seen[k]);

			return out;
		},

		table: function(n) {
			let want = (type(n) == 'int') ? n : -1;
			let out = [];

			for (let one in inOrder) {
				if (one.table == want)
					push(out, one);
			}

			return out;
		},

		page: function(n, offset, limit) {
			let want = (type(n) == 'int') ? n : -1;
			let from = (type(offset) == 'int' && offset > 0) ? offset : 0;
			let rows = [];
			let seen = 0;

			for (let one in inOrder) {
				if (one.table != want)
					continue;

				seen++;

				if (seen <= from)
					continue;

				if (type(limit) == 'int' && limit > 0 && length(rows) >= limit)
					continue;

				push(rows, one);
			}

			return { rows: rows, offset: from, total: seen };
		},

		// A default is `dst` empty here, never '0.0.0.0/0' - `defaultless`
		// above already turned both spellings into one.
		defaultDevices: function(n) {
			let want = (type(n) == 'int') ? n : -1;
			let seen = {};

			for (let one in inOrder) {
				if (one.table != want || length(one.dst))
					continue;

				if (length(one.oif))
					seen[one.oif] = true;

				for (let via in one.nexthops)
					seen[via] = true;
			}

			return sort(keys(seen));
		}
	};
};

/** `rtnl_links.uc:105-110`. An address carries its mask in one string. */
function addressOf(cidr) {
	let text = (type(cidr) == 'string') ? cidr : '';
	let cut = index(text, '/');

	return (cut >= 0) ? substr(text, 0, cut) : text;
}

/** `rtnl_links.uc:94-102`: an integer on a dump, `[flags, mask]` on a notify,
 * because `DT_FLAGS` reads eight bytes covering `ifi_flags` AND `ifi_change`
 * (`ucode-src/lib/rtnl.c:3220-3236`). Zero for anything else, which is "no
 * flag is set" and is the safe reading - every caller asks whether a bit is
 * on. */
function flagsOf(value) {
	if (type(value) == 'int')
		return value;

	if (type(value) == 'array' && length(value) > 0 && type(value[0]) == 'int')
		return value[0];

	return 0;
}

/** `rtnl_links.uc:215-224`'s record. */
function addrRecord(one) {
	let cidr = (type(one.address) == 'string') ? one.address : '';

	return {
		dev: (type(one.dev) == 'string') ? one.dev : '',
		cidr: cidr,
		ip: addressOf(cidr),
		family: (type(one.family) == 'int') ? one.family : 0,
		scope: (type(one.scope) == 'int') ? one.scope : 0,
		flags: flagsOf(one.flags)
	};
}

/** `rtnl_links.uc:230-232`: device, then address. */
function addrOrderKey(one) {
	return one.dev + '|' + one.cidr;
}

/** §4.9's `AddrSet`, over ONE dump. AF_INET: this package is IPv4 throughout,
 * and an IPv6 address arriving here would carry a `cidr` no caller can read. */
export function addrs4() {
	let dump = dumpOf(C.RTM_GETADDR, C.AF_INET, 'addr');

	if (dump === null)
		return null;

	let all = [];

	for (let one in dump) {
		if (type(one) != 'object')
			continue;

		push(all, addrRecord(one));
	}

	let inOrder = inKeyOrder(all, addrOrderKey);

	let byDev = function(name) {
		let want = (type(name) == 'string') ? name : '';
		let out = [];

		for (let one in inOrder) {
			if (one.dev == want)
				push(out, one);
		}

		return out;
	};

	return {
		all: function() {
			return inOrder;
		},

		count: function() {
			return length(inOrder);
		},

		byDev: byDev,

		// An int is refused with null and not with an empty list: "no
		// addresses on that interface" and "this backend cannot answer that
		// question" are different facts. A native backend COULD answer an
		// ifindex - it is `ifa_index` on the wire - and still does not, because
		// a seam whose two sides answer different questions for one argument is
		// the seam this whole file exists to keep honest.
		byIfindex: function(i) {
			if (type(i) == 'string')
				return byDev(i);

			// The same refusal, key for key, as the road this twins:
			// `api/rtnl_links.uc:401` answers `refusal('no-ifindex', {asked: i})`
			// because neither backend is given an ifindex to match on. A twin
			// that answered `null` here would make the parity probe red on a
			// difference belonging to the FAKE, and would teach M10 that a real
			// `bmfast.so` may answer null where the ucode road refuses.
			return refusal('no-ifindex', { asked: i });
		},

		byIp: function(ip) {
			let want = addressOf(ip);
			let out = [];

			for (let one in inOrder) {
				if (one.ip == want)
					push(out, one);
			}

			return out;
		}
	};
};

/** `api/proc.uc:192-199`'s `digits`: a decimal counter or null, and null is
 * what makes a malformed line get SKIPPED rather than counted as zero. */
function digitsOf(value) {
	if (type(value) != 'string')
		return null;

	let one = trim(value);

	return (length(one) && match(one, DIGITS)) ? int(one) : null;
}

/**
 * `/proc/net/dev` in ONE read, as `{iface: {rx, tx, rxPackets, txPackets}}` or
 * null - `api/proc.uc:463-502` transcribed, layout and skip rules and all.
 *
 * The layout is `iface: rxBytes rxPackets errs drop fifo frame compressed
 * multicast txBytes txPackets ...`, so bytes are field 0 and 8 and packets are
 * 1 and 9; `join(':', ...)` rather than `parts[1]` because being wrong about a
 * colon here is silent; and the two banner lines carry no colon at all.
 */
function netdev() {
	reads.netdev++;

	let body = readfile(PROC_NET_DEV);

	if (type(body) != 'string')
		return null;

	let out = {};

	for (let line in split(body, '\n')) {
		let parts = split(trim(line), ':');

		if (length(parts) < 2)
			continue;

		let name = trim(parts[0]);

		if (!length(name))
			continue;

		let fields = split(trim(join(':', slice(parts, 1))), /[ \t]+/);

		if (length(fields) < 10)
			continue;

		let rx = digitsOf(fields[0]);
		let rxPackets = digitsOf(fields[1]);
		let tx = digitsOf(fields[8]);
		let txPackets = digitsOf(fields[9]);

		if (rx === null || rxPackets === null || tx === null || txPackets === null)
			continue;

		out[name] = { rx: rx, tx: tx, rxPackets: rxPackets, txPackets: txPackets };
	}

	// A FILE THAT READ AND PARSED AS NOTHING IS A REFUSAL, not an empty map:
	// `api/proc.netdev()` answers null there for the same reason it answers
	// null for a file it could not open - an empty map is a router with no
	// interfaces, which is not a state any router this runs on is in, so it can
	// only mean the layout is not the one being read.
	return length(keys(out)) ? out : null;
}

/**
 * `LinkSet {count(), get(name), sumByPrefix(prefixes), names(offset, limit)}`
 * - §4.14's four methods, which are the four `api/proc_links.uc:37-47` refuses
 * a handle for not having, over the counters `api/proc_links.uc:119-193` reads.
 *
 * NULL WHEN THE FILE COULD NOT BE READ, never an empty set: `api/proc.links()`
 * answers null for the same reason (`api/proc.uc:509-511`) - a set answering
 * `count() == 0` draws a router whose traffic dropped to the floor.
 *
 * AN EMPTY PREFIX IS REFUSED IN `sumByPrefix`, and the whole call rather than
 * the one prefix, exactly as `api/proc_links.uc:141-148` refuses it: `''`
 * starts every name, so one empty string in the list turns "sum this pool" into
 * "sum the whole router" with `lo` in it. The refusal here is a bare null with
 * no sentence, which is the diagnostic gap this file's header records: a shared
 * object has no `bm.lib.log` to write `proc.links.sumByPrefix refused` into.
 */
export function links() {
	let map = netdev();

	if (map === null)
		return null;

	let sorted = sort(keys(map));

	return {
		count: function() {
			return length(sorted);
		},

		get: function(name) {
			return (type(name) == 'string' && exists(map, name)) ? map[name] : null;
		},

		sumByPrefix: function(prefixes) {
			// A REFUSAL, NOT `null` - because the road this twins refuses the
			// same way. `api/proc_links.uc:259` and `:263` answer a refusal
			// shape for an empty prefix list and for a non-string inside one,
			// under `packages/docs/layers.md#anchor:api-answers`. A twin that
			// answered `null` where the original answers a shape makes the
			// parity probe red on a difference that is the FAKE's, not the
			// accelerator's - which is exactly the class of bug a twin exists
			// to keep out of M10.
			if (type(prefixes) != 'array' || !length(prefixes))
				return refusal('bad-argument', { detail: 'a prefix list is a non-empty array of non-empty strings' });

			for (let prefix in prefixes) {
				if (type(prefix) != 'string' || !length(prefix))
					return refusal('bad-argument', { detail: 'a prefix list is a non-empty array of non-empty strings, and ' + sprintf('%J', prefix) + ' is not one of those' });
			}

			let out = { rx: 0, tx: 0, rxPackets: 0, txPackets: 0, count: 0 };

			for (let name in sorted) {
				let hit = false;

				for (let prefix in prefixes) {
					if (substr(name, 0, length(prefix)) == prefix)
						hit = true;
				}

				if (!hit)
					continue;

				let one = map[name];

				out.rx += one.rx;
				out.tx += one.tx;
				out.rxPackets += one.rxPackets;
				out.txPackets += one.txPackets;
				out.count++;
			}

			return out;
		},

		names: function(offset, limit) {
			let from = (type(offset) == 'int' && offset > 0) ? offset : 0;
			let take = (type(limit) == 'int' && limit > 0) ? limit : NAMES_PAGE;

			if (take > NAMES_MAX)
				take = NAMES_MAX;

			if (from >= length(sorted))
				return [];

			return slice(sorted, from, from + take);
		}
	};
};

/** `bm/lib/mac.uc:62-69`'s `normalizeMac`, which `api/dnsmasq.leases()` reads
 * every lease line and every `get(mac)` argument through - lower case, colon
 * separated, and a DASH-spelled address widened to it, because that is the
 * spelling a Windows dialog hands out. `''` for anything that is not a MAC. */
function normalize(value) {
	if (type(value) != 'string')
		return '';

	let one = lc(trim(replace(value, /-/g, ':')));

	return match(one, MAC) ? one : '';
}

/** `bm/lib/ipv4.uc:40-51`'s `validIp`: four dotted octets AND each one under
 * 256, which is the second half a regex that only counted digits leaves out -
 * it calls `999.1.1.1` an address. */
function validAddress(value) {
	let octets = match((type(value) == 'string') ? value : '', IPV4);

	if (!octets)
		return false;

	for (let i = 1; i <= 4; i++) {
		if (int(octets[i]) > 255)
			return false;
	}

	return true;
}

/** `bm/lib/uci_values.uc:63-81`'s `number`, with 0 for the fallback:
 * `api/dnsmasq.uc:529-530` reads `page`'s two arguments through it, so an int
 * passes straight through - a NEGATIVE one included, which is what makes the
 * clamp below reachable at all. */
function numberOf(value) {
	if (type(value) == 'int')
		return value;

	if (type(value) == 'double')
		return int(value);

	if (type(value) != 'string')
		return 0;

	let one = trim(value);

	return match(one, DIGITS) ? int(one) : 0;
}

/**
 * `LeaseSet` - §4.12's `{count(), get(mac), byIp(ip), page(offset, limit)}`,
 * over `api/dnsmasq.uc:611-651`'s parse and `:504-538`'s set, which are what
 * `acceleratedSet` hands a caller in place of when this handle is present.
 *
 * IT IS THE SAME ANSWER OR IT IS NOT A SEAM, and this file got that wrong
 * once. Its first draft satisfied §4.12's four method NAMES while three of
 * them answered something else: `page(offset, limit)` answered
 * `{rows, offset, total}` where `api/dnsmasq` answers the rows themselves,
 * `get` lower-cased without widening a dash, and `byIp` looked up any string
 * rather than refusing one that is not an address. T22 found it, could not fix
 * it (this file is not that task's), and wrote it into `api/dnsmasq.uc:141-155`
 * instead. A caller written against one road and handed the other got
 * `length(page(0, 50))` of 3 rather than 50 with no error anywhere. The record
 * key order was the fourth: `%J` prints keys in insertion order, so
 * `{mac, ip, host, expires}` against `{mac, ip, expires, host}` is a byte
 * difference between two correct answers.
 *
 * NULL WHEN THE FILE CANNOT BE READ, never an empty set: a dnsmasq that is
 * restarting would otherwise blank every binding on the LAN for the second the
 * file is absent. An empty-but-PRESENT file is an empty set and not a null -
 * `readfile` answers `''`, which is a string.
 *
 * Newest lease per MAC wins, and expiry 0 - a static lease - is the most
 * current thing there is rather than the oldest. The tie clause is written the
 * way `api/dnsmasq.uc:589-600` records: strictly `<`, because the file-order
 * half of "ties broken by file order" is unreachable in the original.
 */
export function leases(path) {
	reads.lease++;

	let text = readfile((type(path) == 'string' && length(path)) ? path : '/tmp/dhcp.leases');

	if (type(text) != 'string')
		return null;

	let held = {};

	for (let line in split(text, '\n')) {
		let fields = split(trim(line), /[ \t]+/);

		if (length(fields) < 4)
			continue;

		if (!match(fields[0], DIGITS))
			continue;

		let mac = normalize(fields[1]);

		if (!length(mac))
			continue;

		if (!validAddress(fields[2]))
			continue;

		let expires = int(fields[0]);
		let rank = (expires == 0) ? 2147483647 : expires;
		let before = held[mac];

		if (before && rank < ((before.expires == 0) ? 2147483647 : before.expires))
			continue;

		held[mac] = {
			mac: mac,
			ip: fields[2],
			expires: expires,
			host: (fields[3] == '*') ? '' : substr(fields[3], 0, 253)
		};
	}

	// ROW ORDER IS THE MAC, ASCENDING, AND NOT FILE ORDER: dnsmasq rewrites the
	// whole file on every renewal, so a row's position in it is not a property
	// of the client and paging over it would show one client twice and miss
	// another. `api/dnsmasq.uc:602-609` says the same in its own words.
	let inOrder = [];
	let byMac = {};
	let byAddr = {};

	for (let mac in sort(keys(held)))
		push(inOrder, held[mac]);

	for (let one in inOrder) {
		byMac[one.mac] = one;
		byAddr[one.ip] = one;
	}

	return {
		// `all()` is NOT one of §4.12's four and is the one thing this handle
		// carries that the ucode set does not. It is deliberate:
		// `probes/api/dnsmasq.uc:380-385` uses its presence as the
		// discriminator that tells a caller which road it is on, which is a
		// question no method the two roads share can answer.
		all: function() {
			return inOrder;
		},

		count: function() {
			return length(inOrder);
		},

		get: function(mac) {
			let key = normalize(mac);

			return (length(key) && exists(byMac, key)) ? byMac[key] : null;
		},

		// A string that is not an address is refused rather than looked up.
		// `api/dnsmasq` reads the argument through `text()` first; nothing that
		// is not already a string stringifies into four dotted octets, so a
		// type test answers identically for every input.
		byIp: function(ip) {
			let key = (type(ip) == 'string') ? ip : '';

			return (validAddress(key) && exists(byAddr, key)) ? byAddr[key] : null;
		},

		// A NEGATIVE OFFSET IS CLAMPED TO THE START rather than handed to
		// `slice`, where it counts from the END (`ucode-src/lib.c:1690-1694`) -
		// a caller that arrived at -1 by subtracting two counts would otherwise
		// be handed the last page with no indication it asked for something
		// impossible. A limit of zero or less is an empty page, not the whole
		// set.
		page: function(offset, limit) {
			let from = numberOf(offset);
			let count = numberOf(limit);

			if (from < 0)
				from = 0;

			return (count > 0) ? slice(inOrder, from, from + count) : [];
		}
	};
};

// ------------------------------------------------------------------ writing

/** The four sentences `strerror()` produces for the errors this package meets,
 * mapped to the number `apply()` answers. `rtnl_rules.uc:783-788`. */
const ERRNOS = [
	[ 'File exists', 17 ],
	[ 'No such file or directory', 2 ],
	[ 'No such process', 3 ],
	[ 'Invalid argument', 22 ]
];

/**
 * One write, with the discipline `rtnl_rules.uc:387-411` sets: clear the
 * one-shot error slot BEFORE the request, read it ONCE after. `''` when the
 * kernel took the write, the complaint otherwise - and `=== false` is kept as
 * its own road because a refusal with no words cannot be seen in the text.
 *
 * `what` is `'rule'` or `'route'` and is counted, not used: the write ledger is
 * the only evidence a probe has that `apply`/`routeReplace`/`routeRemove` went
 * down the native road at all rather than falling back through
 * `api/rtnl.native()`'s silent null.
 */
function writeOnce(cmd, flags, message, what) {
	writes[what]++;

	kernel.error();

	let answer = kernel.request(cmd, flags, message);
	let text = kernel.error();

	if (type(text) == 'string' && length(text) > 0)
		return text;

	return (answer === false) ? 'netlink gave no reason' : '';
}

/** 0 for a write the kernel took, the errno when the message names one, -1
 * when netlink complained in words nothing here recognises. */
function errnoOf(text) {
	if (text == '')
		return 0;

	for (let pair in ERRNOS) {
		if (index(text, pair[0]) >= 0)
			return pair[1];
	}

	return -1;
}

/** `["add"|"del", "src"|"dst", pref, cidr, table]` and nothing else. */
function opReadable(op) {
	return type(op) == 'array' && length(op) >= 5 &&
		(op[0] == 'add' || op[0] == 'del') &&
		(op[1] == 'src' || op[1] == 'dst') &&
		type(op[2]) == 'int' && type(op[3]) == 'string' && type(op[4]) == 'int';
}

/** The source payload, `rtnl_rules.uc:341-349`. `src` carries its prefix
 * length in the string - which is how one field says both "this address" and
 * "this network" - and `FR_ACT_TO_TBL` is what `lookup <table>` means: without
 * it the kernel is being asked for a rule with no action, and takes none. */
function srcPayload(pref, cidr, table) {
	return {
		family: C.AF_INET,
		priority: pref,
		src: cidr,
		table: table,
		action: C.FR_ACT_TO_TBL
	};
}

/** The same payload keyed on where a packet is GOING, `rtnl_rules.uc:362-370`.
 * Its own builder rather than a flag on the one above, because a rule carrying
 * BOTH selectors is a third thing nothing here wants and one mistyped argument
 * would produce it silently. Two builders also keep the message keys in the
 * order the ucode backend writes them, which is what makes a witness taken
 * off the fake kernel comparable field for field. */
function dstPayload(pref, dst, table) {
	return {
		family: C.AF_INET,
		priority: pref,
		dst: dst,
		table: table,
		action: C.FR_ACT_TO_TBL
	};
}

/**
 * `apply(ops) -> errno[]` - one answer per op, in the order given.
 *
 * A rule add carries `NLM_F_CREATE|NLM_F_EXCL` and a delete carries no flags.
 * A MALFORMED OP IS NOT SENT: -1 without touching the socket, because an op
 * this file cannot read is not an op the kernel should be asked about.
 */
export function apply(ops) {
	let out = [];

	for (let op in (type(ops) == 'array') ? ops : []) {
		if (!opReadable(op)) {
			push(out, -1);

			continue;
		}

		let adding = (op[0] == 'add');

		push(out, errnoOf(writeOnce(
			adding ? C.RTM_NEWRULE : C.RTM_DELRULE,
			adding ? (C.NLM_F_CREATE | C.NLM_F_EXCL) : 0,
			(op[1] == 'src') ? srcPayload(op[2], op[3], op[4])
				: dstPayload(op[2], op[3], op[4]), 'rule')));
	}

	return out;
};

/** `NLM_F_CREATE | NLM_F_REPLACE` is what `ip route replace` is. `oif` and
 * `gateway` go out only when they carry something - an empty `oif` is not "no
 * interface", it is a device named by the empty string. */
export function routeReplace(spec) {
	let one = (type(spec) == 'object') ? spec : {};
	let message = {
		family: C.AF_INET,
		table: one.table,
		dst: (type(one.dst) == 'string') ? one.dst : '0.0.0.0/0',
		type: (type(one.kind) == 'int') ? one.kind : C.RTN_UNICAST
	};

	if (type(one.oif) == 'string' && length(one.oif))
		message.oif = one.oif;

	if (type(one.gateway) == 'string' && length(one.gateway))
		message.gateway = one.gateway;

	if (type(one.scope) == 'int')
		message.scope = one.scope;

	return writeOnce(C.RTM_NEWROUTE, C.NLM_F_CREATE | C.NLM_F_REPLACE, message, 'route') == '';
};

/** The delete trap, verbatim: `scope` is RT_SCOPE_NOWHERE and nothing else,
 * whatever the caller asked for. An unspecified scope is 0, which is
 * RT_SCOPE_UNIVERSE and a real value the kernel compares against - so a
 * link-scoped connected route never matches and the caller counts a success
 * for a route that is still there. */
export function routeRemove(spec) {
	let one = (type(spec) == 'object') ? spec : {};
	let message = {
		family: C.AF_INET,
		table: one.table,
		dst: (type(one.dst) == 'string' && length(one.dst)) ? one.dst : '0.0.0.0/0',
		scope: (type(C.RT_SCOPE_NOWHERE) == 'int') ? C.RT_SCOPE_NOWHERE : 255
	};

	if (type(one.oif) == 'string' && length(one.oif))
		message.oif = one.oif;

	return writeOnce(C.RTM_DELROUTE, 0, message, 'route') == '';
};

/**
 * Which of a set of rules the kernel is actually holding, off ONE dump.
 *
 * `read:false` means the dump itself failed, which is not evidence about any
 * rule - the caller counts nothing rather than reporting every write as lost.
 * It reads the FULL rule record and not the source-only one, because a rule
 * matching on destination is a different rule and a reader that dropped every
 * rule with no source was blind in both directions at once
 * (`rtnl_rules.uc:499-526`).
 */
export function verifyPresent(list) {
	let wanted = (type(list) == 'array') ? list : [];

	if (!length(wanted))
		return { read: true, present: [], missing: [] };

	let held = allRules();

	if (held === null)
		return { read: false, present: [], missing: [] };

	let seen = {};

	for (let one in held)
		seen[ruleIdentity(one)] = true;

	let present = [];
	let missing = [];

	for (let one in wanted) {
		if (seen[ruleIdentity(one)] === true)
			push(present, one);
		else
			push(missing, one);
	}

	return { read: true, present: present, missing: missing };
};

/** Whether netlink is usable at all - asked once at start-up so a router where
 * the socket cannot be opened says so in one line rather than failing on every
 * rule for ever. */
export function usable() {
	return allRules() !== null;
};
