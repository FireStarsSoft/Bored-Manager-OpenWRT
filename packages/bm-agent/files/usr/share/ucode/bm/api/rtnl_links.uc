// `RTM_GETLINK` and `RTM_GETADDR`, and the AddrSet handle. §4.9.
//
// NEW, not a port. `netlink.uc` never dumped a link or an address: the daemons
// read device state out of `/proc/net/dev`, `/sys/class/net` and netifd
// instead. These two dumps are what the seam needs so that "which devices does
// this router have, and which addresses sit on them" can be one netlink round
// trip on the native backend later. `/proc/net/dev` is NOT netlink and stays
// `api/proc.links()`'s (T24, §4.14); this file answers only what the kernel's
// routing sockets answer [B12].
//
// THREE THINGS ABOUT WHAT THESE DUMPS ANSWER, each read out of the pinned
// module rather than assumed, and each one a way to be wrong quietly:
//
//   1. `flags` IS AN INTEGER ON A DUMP AND MAY BE A TWO-ELEMENT ARRAY ON A
//      NOTIFY. `link_msg`'s `flags` is `DT_FLAGS` over `MEMBER(ifinfomsg,
//      ifi_flags)` (`ucode-src/lib/rtnl.c:763`), and the getter reads
//      `sizeof(flags)` = eight bytes at that offset - which covers `ifi_flags`
//      AND `ifi_change` - then answers `ucv_uint64_new(flags.flags)` when
//      `mask == 0` and `[flags, mask]` when it is not (`:3220-3236`). A dump
//      leaves `ifi_change` zero and a change notification does not, so a
//      reader that did `flags & IFF_UP` on a listener's message would be
//      masking an ARRAY. `flagsOf()` below takes the first element of either
//      shape, which is what the caller meant in both.
//
//   2. THERE IS NO IFINDEX IN EITHER ANSWER, and §4.9's `AddrSet.byIfindex(i)`
//      cannot be served by this backend because of it. Both `link_msg` and
//      `addr_msg` carry the index as `DT_NETDEV` (`rtnl.c:762`, `:1176`), and
//      the GET arm of `DT_NETDEV` is `if_indextoname(t.u32, buf)` ->
//      `ucv_string_new(buf)` (`:3109-3116`): the module hands back the device
//      NAME and never the number. So `byIfindex` below takes a name, refuses
//      an int with the reason named, and `byDev` is what a caller should
//      actually write. Reported as a finding against §4.9 rather than
//      silently answering nothing.
//
//   3. AN ADDRESS CARRIES ITS MASK IN ONE STRING. `addr_msg`'s `address` is
//      `DT_ANYADDR` with `DF_STORE_MASK` (`rtnl.c:1177`), so it arrives as
//      `10.0.0.1/24` - the same convention `api/rtnl_routes`' `dst` uses, and
//      the reason `byIp()` below compares against the address half rather than
//      against the whole string. A caller matching `'10.0.0.1'` against the
//      raw field would match nothing, on every router, silently.
//
// WHAT `packages/ci/fakes/rtnl_links.uc` CANNOT PROVE (the D47 rule): the fake
// builds its entries by hand (`linkEntry`, `addrEntry`) from the field lists
// above, so every assertion here is against a transcription of `rtnl.c`'s
// attribute tables and not against a kernel. In particular the fake always
// answers `flags` as an integer - trap 1's array arm is reasoned from the C
// and reached in a probe only by handing `flagsOf` the array shape directly.
// Nor does it FILTER on the address family either dump asks for: it stores
// what a probe seeded and hands it back whole, so "a link dump asks AF_UNSPEC
// and an address dump asks AF_INET" is proved only as far as the family this
// file put on the wire, which `packages/ci/fakes/rtnl.uc`'s `familyAsked()`
// records and `probes/api/rtnl_links.uc` asserts. That the kernel would then
// hide every device carrying no IPv4 from an AF_INET link dump is the reason
// the argument matters, and it is not a thing anything here can show.

// ------------------------------- THE THREE ANSWERS THIS FILE GIVES [api-answers]
//
// `packages/docs/layers.md#anchor:api-answers`:
//
//   a value    `dumpLinks()`/`dumpAddrs()`'s arrays, `addrs4()`'s AddrSet, and
//              the AddrSet's own `all/count/byDev/byIp`. An EMPTY array is a
//              value: this kernel holds no address on that device.
//   a refusal  `{ok:false, reason:'no-ifindex'}` from `AddrSet.byIfindex(i)`
//              handed an integer - trap 2 below. This backend cannot see an
//              ifindex at all, so the question can never be answered however
//              often it is asked, and the fix is to pass the device name.
//   `null`     the netlink socket did not answer: `mod.request` raised, or it
//              answered something that is not an array. `dumpLinks`,
//              `dumpAddrs` and `addrs4` all carry it up unchanged, and none of
//              them substitutes `[]` - "this router has no devices" is not a
//              thing a package may conclude from a socket that said nothing.
//
// `attach()` and `moduleUsable()` answer a BOOLEAN, which api-answers allows
// for a call whose successful answer is already one.
//
// WHAT CHANGED HERE. `byIfindex(int)` answered `null` and the docblock below
// called that a refusal in so many words - "an int is refused with `null` -
// not an empty array". Under api-answers it cannot be both: `null` is the
// socket saying nothing, and a caller looking at one could not tell a backend
// that will never answer this question from a kernel that did not answer this
// time. And the two `null` roads in `dump()` are logged through `err` rather
// than `debug`, for the reason `byIfindex`'s own comment already gave about
// `debug` being gated on BM_DEBUG: a null nobody can read on a router is a
// null with no explanation.

import * as rtnlMod from 'rtnl';

import { refusal } from 'bm.lib.errors';
import { err } from 'bm.lib.log';

let mod = rtnlMod;

// See `api/rtnl_rules.uc` for why this is a `let` where §4.9 writes `const`.
let C = mod.const ?? {};

// `ucode-src/include/linux/if.h:83-101`, vendored in this tree. Named here rather than read off
// `rtnl.const`, which carries the netlink command and group numbers and not
// the device flags.
const IFF_UP = 1;
const IFF_RUNNING = 64;
const IFF_LOWER_UP = 65536;

/** Whether this could be the rtnl module - the same test the other two files
 * apply, repeated so this one can be attached on its own in a probe. */
export function moduleUsable(candidate) {
	return (type(candidate) == 'object' &&
		type(candidate.request) == 'function' &&
		type(candidate.error) == 'function');
};

/** §4 convention 4 - a boolean, which api-answers allows for a call whose
 * successful answer is already one. The `false` is now said out loud as well
 * as returned: it used to be the one road in this file that changed nothing
 * and told nobody, and a probe or a daemon that mis-attached read every later
 * dump as a kernel that would not answer. */
export function attach(deps) {
	if (type(deps) != 'object' || !moduleUsable(deps.rtnl)) {
		err('rtnl_links.attach refused: an rtnl is an object with request(cmd, flags, args) and error() functions');

		return false;
	}

	mod = deps.rtnl;
	C = mod.const ?? {};

	return true;
};

/** Trap 1: an integer on a dump, `[flags, mask]` on a notify. Zero for
 * anything else, which is "no flag is set" and is the safe reading - every
 * caller asks whether a bit is ON. */
function flagsOf(value) {
	if (type(value) == 'int')
		return value;

	if (type(value) == 'array' && length(value) > 0 && type(value[0]) == 'int')
		return value[0];

	return 0;
}

/** The address half of an `a.b.c.d/n`. Trap 3. */
function addressOf(cidr) {
	let text = (type(cidr) == 'string') ? cidr : '';
	let cut = index(text, '/');

	return (cut >= 0) ? substr(text, 0, cut) : text;
}

/**
 * One dump, or null when the socket did not answer. Null - not an empty array
 * - for the same reason every other dump in these files answers null: "this
 * router has no devices" is not a thing this package should ever conclude from
 * a socket that did not reply.
 *
 * BOTH ROADS ARE `err` AND NOT `debug`. api-answers logs a `null` that means
 * an error, and a netlink socket that raised or answered a non-array is one -
 * there is no absence reading of it, because a kernel with nothing to say
 * answers an empty array. `debug` is gated on BM_DEBUG (`bm/lib/log.uc:199-201`)
 * and this file's own `byIfindex` comment is where that argument is written
 * out: an explanation nobody can read on a router is no explanation.
 */
function dump(cmd, family, what) {
	let answer;

	try {
		answer = mod.request(cmd, C.NLM_F_DUMP, { family: family });
	}
	catch (e) {
		err('rtnl_links: cannot read the router\'s ' + what + ': ' + e);

		return null;
	}

	if (type(answer) != 'array') {
		let text = mod.error();

		err('rtnl_links: cannot read the router\'s ' + what + ': ' +
			((type(text) == 'string' && length(text)) ? text : 'netlink gave no reason'));

		return null;
	}

	return answer;
}

/**
 * `RTM_GETLINK`, normalised: `{dev, ifname, type, mtu, mac, up, running,
 * carrier, operstate}`.
 *
 * `dev` and `ifname` are BOTH kept because they come from different places -
 * `dev` is `if_indextoname()` over `ifi_index` and `ifname` is the raw
 * `IFLA_IFNAME` string (`rtnl.c:762`, `:782`) - and a device renamed between
 * the two is a thing a reader is entitled to see rather than have chosen for
 * it. `up` is the administrative flag; `carrier` is the wire. A device can be
 * `up` with no carrier, which is exactly the state a WAN with an unplugged
 * cable is in, and reporting either one as "the device works" is the mistake
 * this shape exists to prevent.
 */
export function dumpLinks() {
	// AF_UNSPEC (0), not AF_INET: a link dump is about devices and a family
	// filter on it would answer only the devices carrying an address of that
	// family. `C.AF_UNSPEC` is not in every build's constant table, so the
	// number is written where the fallback can be read.
	let all = dump(C.RTM_GETLINK, (type(C.AF_UNSPEC) == 'int') ? C.AF_UNSPEC : 0, 'devices');

	if (all === null)
		return null;

	let out = [];

	for (let one in all) {
		if (type(one) != 'object')
			continue;

		let flags = flagsOf(one.flags);

		push(out, {
			dev: (type(one.dev) == 'string') ? one.dev : '',
			ifname: (type(one.ifname) == 'string') ? one.ifname : '',
			kind: (type(one.type) == 'int') ? one.type : 0,
			mtu: (type(one.mtu) == 'int') ? one.mtu : 0,
			mac: (type(one.address) == 'string') ? one.address : '',
			up: (flags & IFF_UP) != 0,
			running: (flags & IFF_RUNNING) != 0,
			// `IFLA_CARRIER` is `DT_BOOL` (`rtnl.c:769`) and a kernel that did
			// not send the attribute leaves it absent, not false - so the
			// IFF_LOWER_UP bit is the fallback, which is what `ip link` prints
			// from when the attribute is missing.
			carrier: (type(one.carrier) == 'bool') ? one.carrier : ((flags & IFF_LOWER_UP) != 0),
			operstate: (type(one.operstate) == 'int') ? one.operstate : 0
		});
	}

	return out;
};

/**
 * `RTM_GETADDR`, normalised: `{dev, cidr, ip, family, scope, flags}`.
 *
 * `cidr` is what the kernel sent, mask and all; `ip` is its address half, so
 * a caller matching an address it holds does not have to know trap 3.
 */
export function dumpAddrs() {
	// AF_INET. This package is IPv4 throughout - every request in
	// `netlink.uc` carries `family: C.AF_INET` - and `addrs4()` below says so
	// in its own name; an IPv6 address arriving here would carry a `cidr` no
	// caller in this tree can read.
	let all = dump(C.RTM_GETADDR, C.AF_INET, 'addresses');

	if (all === null)
		return null;

	let out = [];

	for (let one in all) {
		if (type(one) != 'object')
			continue;

		let cidr = (type(one.address) == 'string') ? one.address : '';

		push(out, {
			dev: (type(one.dev) == 'string') ? one.dev : '',
			cidr: cidr,
			ip: addressOf(cidr),
			family: (type(one.family) == 'int') ? one.family : 0,
			scope: (type(one.scope) == 'int') ? one.scope : 0,
			flags: flagsOf(one.flags)
		});
	}

	return out;
};

/** A sort key with NO COMPARATOR (§4.9): device, then address. `default_cmp`
 * (`ucode-src/lib.c:1413-1437`) compares two strings with `strcmp`. */
function sortKey(one) {
	return one.dev + '|' + one.cidr;
}

/**
 * `addrs4() -> AddrSet` - the seam handle §4.9 specifies, over ONE dump. Null
 * when the dump failed.
 *
 * THE KEY IS NOT AN IDENTITY - `api/rtnl_rules.rules4()`'s note, and the same
 * repair. Device and address are what the sort orders by, not what tells two
 * records apart: the dump also carries `scope`, `family` and `flags`, and a
 * `byKey[k] = one` map keyed on the sort key would drop a record silently
 * whenever two of them agreed on the first two. Whether a real kernel can send
 * that pair is not the question a snapshot constructor should be answering -
 * a snapshot that returns fewer rows than the dump carried is wrong for a
 * reason nothing downstream can see, so each key holds a QUEUE and the walk
 * `shift()`s one record per repetition.
 */
export function addrs4() {
	let all = dumpAddrs();

	if (all === null)
		return null;

	let ordered = [];
	let byKey = {};

	for (let one in all) {
		let k = sortKey(one);

		push(ordered, k);

		if (type(byKey[k]) != 'array')
			byKey[k] = [];

		push(byKey[k], one);
	}

	sort(ordered);

	let inOrder = [];

	for (let k in ordered)
		push(inOrder, shift(byKey[k]));

	// Named before the object literal rather than reached through `this`
	// inside it: `byIfindex` delegates to it, and a method that calls a
	// sibling through `this` depends on how the caller spelled the call -
	// `let f = set.byIfindex; f('lan')` would lose the receiver and raise
	// inside an api file, which §4's first convention forbids.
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

		/**
		 * Every address on one device, by NAME. This is the accessor to
		 * write; `byIfindex` below exists because §4.9 names it.
		 *
		 * A NON-STRING ARGUMENT STILL ANSWERS `[]` HERE, and that is left
		 * alone rather than made a refusal with `byIfindex`'s. It is arguably
		 * the same class - an argument this layer will not take, answered as
		 * an empty membership - but the everyday non-string here is
		 * `iface.device` on an interface that has none, where `[]` is also the
		 * true answer, and a refusal would be a truthy object landing in every
		 * `for (one in set.byDev(dev))` in the tree. Raised with the task
		 * rather than changed on a guess; `byIp` is the same question.
		 */
		byDev: byDev,

		/**
		 * §4.9's name, and trap 2 in one function: this backend HAS no
		 * ifindex. A string is taken as the device name and answered
		 * properly; an int is REFUSED - `{ok:false, reason:'no-ifindex'}`,
		 * api-answers' second answer.
		 *
		 * IT USED TO BE REFUSED WITH `null`, and this docblock used to say
		 * "refused with `null`" in those words - which is the shape the anchor
		 * was written to end. Three facts want three values here: "no
		 * addresses on that interface" is `[]`, "the socket did not answer" is
		 * the `null` `addrs4()` itself hands back, and "this backend cannot
		 * answer that question, and no retry will change it" is this refusal.
		 * With `null` doing two of the three, a caller that fell back to
		 * `byDev` on it was right by accident and one that retried was wrong
		 * forever.
		 *
		 * A REFUSAL IS TRUTHY AND IS NOT AN ARRAY: `length()` of one is not 0
		 * and a `for (one in …)` over one walks its keys, so a caller that
		 * tested for `null` has to test `isRefusal()` - or, better, call
		 * `byDev()`, which is what this file has always said to do.
		 *
		 * The rest of the old sentence, still true of the two answers it was
		 * about: "no addresses on that interface" and "this backend cannot
		 * answer that question" are different facts and §4's second
		 * convention says so.
		 */
		byIfindex: function(i) {
			if (type(i) == 'string')
				return byDev(i);

			// `err`, not `debug`. This is a caller asking a question this
			// backend cannot answer, not a router condition that repeats:
			// `bm.lib.log.debug` is gated on BM_DEBUG (`bm/lib/log.uc:199-201`)
			// and a refusal nobody can read on a router is a refusal that
			// reached nobody but the return value - which is what api-answers
			// means by a refusal being logged as well as returned.
			err('rtnl.addrs4().byIfindex: the ucode backend never sees an ifindex - DT_NETDEV answers if_indextoname() (rtnl.c:3109-3116) - so pass the device name, or use byDev()');

			return refusal('no-ifindex', { asked: i });
		},

		/**
		 * Every address record whose address half is this one. Compared
		 * against `ip` rather than against `cidr`, per trap 3 - and a caller
		 * that really means the whole `10.0.0.1/24` may pass that, because
		 * the mask is stripped off the argument the same way.
		 */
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
