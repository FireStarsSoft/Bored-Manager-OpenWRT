// The eight-way divergence from `bm.lib.ipv4` and the one exact shim, moved
// here unchanged so `bm.wanbind.wans` can become a shim itself.
//
// This is the SAME single copy `wanbind/wans.uc` carried: `network`,
// `ipToInt`, `rangeCidrs`, `inRange`, `lanCidr`, `lanDevice`, `contains` and
// `hostAddress` still answer two documented inputs differently from their
// `bm.lib.ipv4` twins - a four-digit octet, and leading or trailing
// whitespace (`packages/ci/probes/lib-ipv4.uc:113-125` writes both down) -
// and every function's own comment below still says so. Whether those eight
// get swapped for the corrected `bm.lib.ipv4` answers is T66's decision, with
// the evidence this move does nothing to disturb (D320). T65 moves; it does
// not decide.
//
// `intToIp` is the one true shim of the nine: `bm/lib/ipv4.uc:77-83` is the
// old body character for character, so it answers the same at every edge.
//
// Model layer: this file imports `bm.lib.*` only.

import * as libIpv4 from 'bm.lib.ipv4';
import { matchText as match } from 'bm.lib.pattern';

// Not `bm.lib.uci_values.text`, which trims: `ipToInt` below trims at the call
// and the arithmetic it feeds is the copy that deliberately does not. The model
// carries the same reader for the same reason - see its header.

function text(value) {
	return type(value) == 'string' ? value : '';
}

/** `10.0.0.7` + 24 -> `10.0.0.0/24`. Null for anything that will not parse. */
// T27: not a shim. `bm.lib.ipv4.network` (`lib/ipv4.uc:89-100`) reads addr and
// mask through `uci_values` (`lib/uci_values.uc:46-48`, `:63-81`), which trims;
// this reads both raw, so `network('  10.0.0.7 ', 24)` is null here and a CIDR
// there - `packages/ci/probes/lib-ipv4.uc:122-123` names this line for it, and
// `lanCidr` below feeds it netifd text that the `text()` above does not trim.
/** `network(addr, mask)`: `addr` narrowed to its network address under
 * `mask`, as `a.b.c.d/mask`. Null when `addr` does not match four dotted
 * decimal octets, or `mask` is outside 0-32 - see the paragraph above for why
 * this reads `addr` raw rather than through `bm.lib.uci_values.text()`. */
export function network(addr, mask) {
	let parts = match(addr, /^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)$/);
	if (!parts || mask < 0 || mask > 32)
		return null;

	let value = 0;
	for (let i = 1; i <= 4; i++) {
		let octet = int(parts[i]);
		if (octet < 0 || octet > 255)
			return null;
		value = value * 256 + octet;
	}

	// Built by subtraction rather than by shifting a mask, because ucode's
	// bitwise operators work on signed 64-bit values and `~0 << 8` is not a
	// number anybody wants to reason about at three in the morning.
	let size = 1;
	for (let i = 0; i < 32 - mask; i++)
		size = size * 2;

	let base = value - (value % size);

	return sprintf('%d.%d.%d.%d/%d',
		(base / 16777216) % 256, (base / 65536) % 256, (base / 256) % 256, base % 256, mask);
};

/**
 * An IPv4 address as a number, or null.
 *
 * Plain arithmetic rather than shifts, for the reason `network()` above gives:
 * ucode's bitwise operators are signed 64-bit, so every address from 128.0.0.0
 * up would compare as negative and a range starting there would decompose into
 * one block covering the internet.
 */
// T27: not a shim. `bm.lib.ipv4.ipToInt` (`lib/ipv4.uc:54-72`) bounds every
// octet to three digits (`lib/ipv4.uc:27`) where this accepts any length and
// only then tests `> 255`: `ipToInt('0001.2.3.4')` is 16909060 here and null
// there (`packages/ci/probes/lib-ipv4.uc:60`). `bm/wanbind/config.uc:220-234` validates
// `range_from`/`range_to` through this, so the difference is an operator's.
/** `ipToInt(addr)`: `addr` as a 32-bit number, or null if it is not four
 * dotted decimal octets each 0-255 - see the paragraph above for why an
 * octet's digit COUNT is unbounded here where `bm.lib.ipv4.ipToInt` bounds it
 * to three. */
export function ipToInt(addr) {
	let parts = match(trim(text(addr)), /^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)$/);
	if (!parts)
		return null;

	let value = 0;
	for (let i = 1; i <= 4; i++) {
		let octet = int(parts[i]);
		if (octet < 0 || octet > 255)
			return null;
		value = value * 256 + octet;
	}

	return value;
};

/** And back. */
// T27: the one shim in this file. `bm/lib/ipv4.uc:77-83` is the old body
// character for character - same guard, same sprintf, same operands - so every
// edge answers the same. It is bound here, above `rangeCidrs`, because that
// function calls it and ucode does not hoist.
export const intToIp = libIpv4.intToIp;

/** 2^n, by multiplication. See `ipToInt` for why not a shift. */
function powerOfTwo(n) {
	let size = 1;
	for (let i = 0; i < n; i++)
		size = size * 2;
	return size;
}

/**
 * The smallest set of CIDR blocks that covers exactly `from`-`to`.
 *
 * This is what an instance scoped to an address range writes its catch-all as,
 * and "exactly" is the whole of why it is not simply the LAN. A range instance
 * only ever hands a WAN to a lease inside its range, so a whole-LAN catch-all
 * under one would blackhole every other device on that LAN - a fail-closed rule
 * over addresses the operator scoped the instance to leave alone. Covering the
 * range and nothing else is what makes the two halves agree.
 *
 * An empty list means the range cannot be expressed, and the caller refuses the
 * instance rather than writing part of it. Sixty-two blocks is the worst any
 * IPv4 range needs, so a loop still going at sixty-four is an arithmetic bug
 * rather than an awkward range - and this feeds a rule set, where spinning is
 * the one outcome worse than refusing.
 */
// T27: not a shim. The body matches `bm.lib.ipv4.rangeCidrs`
// (`lib/ipv4.uc:124-161`) line for line, `powerOfTwo` included, but each calls
// its own `ipToInt` and so inherits the four-digit-octet split above:
// `rangeCidrs('0001.0.0.1', '10.0.0.5')` returns blocks here and `[]` there,
// and `[]` is how `bm/wanbind/model/rules_plan.uc:79` refuses an instance today (T58).
/** `rangeCidrs(from, to)`: the smallest list of CIDR blocks that covers
 * exactly `from` through `to`, both ends included - see the paragraph above
 * for why "exactly" matters. `[]` when `from` or `to` does not parse, when
 * `from` is after `to`, or on the sixty-fifth block (an arithmetic bug this
 * function refuses to spin on, not a range that can legitimately reach it). */
export function rangeCidrs(from, to) {
	let low = ipToInt(from);
	let high = ipToInt(to);

	if (low === null || high === null || low > high)
		return [];

	let blocks = [];
	let current = low;

	for (let guard = 0; guard < 64; guard++) {
		// Widen while the block still starts exactly here and still ends inside
		// the range.
		let prefix = 32;
		while (prefix > 0) {
			let wider = prefix - 1;
			let size = powerOfTwo(32 - wider);
			let base = current - (current % size);

			if (base != current || base + size - 1 > high)
				break;

			prefix = wider;
		}

		push(blocks, sprintf('%s/%d', intToIp(current), prefix));

		let next = current + powerOfTwo(32 - prefix);
		if (next > high)
			return blocks;

		current = next;
	}

	return [];
};

/** Whether `ip` falls between `from` and `to`, both ends included. */
// T27: not a shim. Same body as `bm.lib.ipv4.inRange` (`lib/ipv4.uc:164-173`),
// but on this file's `ipToInt`, so it inherits the same split:
// `inRange('0001.0.0.1', '10.0.0.5', '1.0.0.2')` is true here and false there.
/** `inRange(from, to, ip)`: whether `ip` falls between `from` and `to`, both
 * ends included. False, never null, when any of the three does not parse as
 * an address - see `ipToInt()` above for what "parse" means here. */
export function inRange(from, to, ip) {
	let low = ipToInt(from);
	let high = ipToInt(to);
	let value = ipToInt(ip);

	if (low === null || high === null || value === null)
		return false;

	return value >= low && value <= high;
};

/** The LAN's own subnet, as `10.0.0.0/24`, or null. */
// T27: stays. Nothing under `bm.api.*`/`bm.lib.*` takes a normalised interface
// list and answers one LAN's subnet, and it calls `network()` above, which
// stays too. Wanbind model - T54.
/** `lanCidr(list, name)`: the network address of the LAN interface named
 * `name` in `list` (a normalised interface list, `network()`'s shape above),
 * as `a.b.c.d/mask`. Null for a `list` that is not an array, a `name` no
 * entry carries, or an entry with no `ipv4` - never the interface's own host
 * address, which is the whole point; see the paragraph above. */
export function lanCidr(list, name) {
	if (type(list) != 'array')
		return null;

	for (let one in list) {
		if (one.name != name || !one.ipv4)
			continue;

		// The network address, not the router's own: the catch-all rule matches
		// every client on the LAN, and `from 10.0.0.1/24` would be read by the
		// kernel as the same thing but is a lie about what it means.
		return network(one.ipv4.addr, one.ipv4.mask);
	}

	return null;
};

/**
 * The interface the LAN's own subnet is reachable on, or null.
 *
 * `l3Device` and not `device`: the connected route this feeds has to name the
 * thing that carries IP, which on a bridged LAN is `br-lan` rather than any one
 * of its ports. Null when the interface has no address, because a route written
 * against a guessed device is worse than the blackhole it is there to soften.
 */
// T27: stays. `bm.api.netifd` carries `l3Device` on each entry
// (`api/netifd.uc:461-498`) but has no name that picks one LAN's device out of
// a list, so there is nothing to bind to. Wanbind model - T54.
/** `lanDevice(list, name)`: the `l3Device` (falling back to `device`) of the
 * LAN interface named `name` in `list`. Null for a `list` that is not an
 * array, a `name` no entry carries, an entry with no `ipv4`, or an entry with
 * neither field set - a route written against a guessed device being worse
 * than the blackhole this feeds; see the paragraph above. */
export function lanDevice(list, name) {
	if (type(list) != 'array')
		return null;

	for (let one in list) {
		if (one.name != name || !one.ipv4)
			continue;

		return one.l3Device || one.device || null;
	}

	return null;
};

/** Whether `ip` is inside `cidr`. Both are trusted to be well formed. */
// T27: not a shim. `bm.lib.ipv4.contains` (`lib/ipv4.uc:103-110`) reads cidr
// through `text()` (`lib/uci_values.uc:46-48`), which trims, on both the match
// and the comparison; this uses the raw string, so `contains(' 10.0.0.0/24 ',
// '10.0.0.7')` is false here and true there (`probes/lib-ipv4.uc:120-121`).
// This is what decides a lease is on the LAN, so a flipped answer is a rule.
/** `contains(cidr, ip)`: whether `ip` is inside `cidr`. False, not null, for
 * a `cidr` that does not match `a.b.c.d/prefix` - both arguments are trusted
 * to be well formed otherwise; see the paragraph above for the one case where
 * that trust changes the answer from `bm.lib.ipv4.contains`'s. */
export function contains(cidr, ip) {
	let parts = match(cidr, /^([0-9.]+)\/([0-9]+)$/);
	if (!parts)
		return false;

	return network(ip, int(parts[2])) == cidr;
};

/** Prepare one subnet for a batch of raw addresses. The canonical CIDR
 * comparison and raw (untrimmed) address parser match contains(), including
 * its long decimal octets. Nothing is cached between passes or clients. */
export function subnetReader(cidr) {
	let parts = match(cidr, /^([0-9.]+)\/([0-9]+)$/);
	if (!parts || network(parts[1], int(parts[2])) !== cidr)
		return (ip) => false;

	let low = ipToInt(parts[1]);
	let high = low + powerOfTwo(32 - int(parts[2]));
	return function(ip) {
		let octets = match(ip, /^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)$/);
		if (!octets)
			return false;
		let value = 0;
		for (let i = 1; i <= 4; i++) {
			let octet = int(octets[i]);
			if (octet < 0 || octet > 255)
				return false;
			value = value * 256 + octet;
		}
		return value >= low && value < high;
	};
};

/**
 * The address out of a single-host rule, or null.
 *
 * A client rule is written as `<ip>/32`; anything else at the same priority is
 * a rule about a subnet - another instance's catch-all, most likely - and is
 * deliberately not a client address.
 */
// T27: not a shim. `bm.lib.ipv4.hostAddress` (`lib/ipv4.uc:179-183`) matches
// against `text(cidr)`, which trims; this matches the raw string, so
// `hostAddress('  10.0.0.7/32')` is null here and an address there
// (`packages/ci/probes/lib-ipv4.uc:124-125`). It reads live nft/rtnl rules.
/** `hostAddress(cidr)`: the address out of a single-host `<ip>/32` rule, or
 * null for anything else - a rule at the same priority naming a subnet
 * (another instance's catch-all, most likely) is deliberately not read as a
 * client address; see the paragraph above. */
export function hostAddress(cidr) {
	let parts = match(cidr, /^([0-9.]+)\/32$/);
	return parts ? parts[1] : null;
};
