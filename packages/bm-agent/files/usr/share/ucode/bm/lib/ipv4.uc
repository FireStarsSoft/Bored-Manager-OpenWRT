// IPv4 arithmetic, done by multiplication and subtraction.
//
// Ported from `bm/wanbind/wans.uc:209-400` (`network/ipToInt/intToIp/rangeCidrs/inRange/
// contains/hostAddress`), `bm/wanbind/leases.uc:34-48` (`validIp`), `bm/wanbind/layout.uc:643-648`
// (`prefixOf`) and `bm/wanbind/config.uc:467-471` (`bindableIp`) - all under
// `bm-wanbind/.../bm/wanbind/`, and all staying where they are until T27.
//
// The one thing to know before changing a line, in `bm/wanbind/wans.uc:238-241`'s own
// words: ucode's bitwise operators are signed 64-bit, so a mask built by
// shifting makes every address from 128.0.0.0 up compare as negative, and the
// first block of a range starting there comes back as 0.0.0.0/0 - a fail-closed
// catch-all over the entire internet, written by an instance somebody scoped to
// ten addresses. Nothing here shifts: every value is a plain non-negative
// integer below 2^32, and `*`, `/`, `%`, `+` and `-` are exact integer
// operations on int64 on the pinned build (`7/2` is `3`, type `int` - checked).
// A value produced here is transient; kept, it is kept as its dotted text.

import { text, number } from 'bm.lib.uci_values';
import { matchText as match } from 'bm.lib.pattern';

// Bounded octets. `bm/wanbind/leases.uc:23` writes `{1,3}` and `bm/wanbind/wans.uc:244` writes `+`
// with a `<= 255` test after it: they agree on every address and disagree on
// `0001.2.3.4`, refused by the first and read as 1.2.3.4 by the second.
// **Resolved in favour of `leases.uc`**, so `validIp(x)` and `ipToInt(x) !==
// null` are one question - a caller will assume they are, and
// `bm/wanbind/config.uc:467` `bindableIp` leans on the strict one to refuse exactly what the write
// refuses. No caller passes a four-digit octet today.
const IPV4 = /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$/;

/** 2^n, by multiplication - see the header. `bm/wanbind/wans.uc:269-275`. */
function powerOfTwo(n) {
	let size = 1;

	for (let i = 0; i < n; i++)
		size = size * 2;

	return size;
}

/** Whether this is an IPv4 address. `bm/wanbind/leases.uc:34-48`. */
export function validIp(value) {
	let parts = match(text(value), IPV4);
	if (!parts)
		return false;

	for (let i = 1; i <= 4; i++) {
		if (int(parts[i]) > 255)
			return false;
	}

	return true;
};

/** An IPv4 address as a number, or null. `bm/wanbind/wans.uc:243-257`. */
export function ipToInt(addr) {
	let parts = match(text(addr), IPV4);

	if (!parts)
		return null;

	let value = 0;

	for (let i = 1; i <= 4; i++) {
		let octet = int(parts[i]);

		if (octet > 255)
			return null;

		value = value * 256 + octet;
	}

	return value;
};

/** And back - `''` for anything that is not one, which is what `rangeCidrs`
 * prints. `bm/wanbind/wans.uc:260-266`; the asymmetry with `ipToInt`'s null is deliberate,
 * this one being only ever used inside a string. */
export function intToIp(value) {
	if (type(value) != 'int' || value < 0 || value > 4294967295)
		return '';

	return sprintf('%d.%d.%d.%d',
		(value / 16777216) % 256, (value / 65536) % 256, (value / 256) % 256, value % 256);
};

/** `10.0.0.7` + 24 -> `10.0.0.0/24`, or null. `bm/wanbind/wans.uc:209-232`, with the mask
 * read through `uci_values.number` rather than compared while still whatever
 * type it arrived as: `bm/wanbind/wans.uc` tests `mask < 0 || mask > 32` on a value a
 * caller could hand it as text. Every caller passes an int, so nothing moves. */
export function network(addr, mask) {
	let value = ipToInt(addr);
	let bits = number(mask, -1);

	if (value === null || bits < 0 || bits > 32)
		return null;

	let size = powerOfTwo(32 - bits);
	let base = value - (value % size);

	return intToIp(base) + '/' + bits;
};

/** Whether `ip` is inside `cidr`. `bm/wanbind/wans.uc:382-388`. */
export function contains(cidr, ip) {
	let parts = match(text(cidr), /^([0-9.]+)\/([0-9]+)$/);

	if (!parts)
		return false;

	return network(ip, int(parts[2])) == text(cidr);
};

/**
 * The smallest set of CIDR blocks that covers exactly `from`-`to`.
 *
 * `bm/wanbind/wans.uc:292-322`, unchanged. What an instance scoped to an address range
 * writes its catch-all as, and "exactly" is why it is not simply the LAN: a
 * whole-LAN catch-all under a range instance would blackhole every other device
 * on that LAN. An empty list means the range cannot be expressed, and the
 * caller refuses the instance rather than writing part of it. **Sixty-two
 * blocks is the worst any IPv4 range needs** - 0.0.0.1 to 255.255.255.254 - so
 * a loop still going at sixty-four is an arithmetic bug rather than an awkward
 * range, and this feeds a rule set, where spinning beats refusing for nobody.
 */
export function rangeCidrs(from, to) {
	let low = ipToInt(from);
	let high = ipToInt(to);

	if (low === null || high === null || low > high)
		return [];

	let blocks = [];
	let current = low;

	for (let guard = 0; guard < 64; guard++) {
		// Widen while the block still starts exactly here and still ends
		// inside the range.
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

/** Whether `ip` is between `from` and `to`, ends included. `bm/wanbind/wans.uc:330`. */
export function inRange(from, to, ip) {
	let low = ipToInt(from);
	let high = ipToInt(to);
	let value = ipToInt(ip);

	if (low === null || high === null || value === null)
		return false;

	return value >= low && value <= high;
};

/** The address out of a single-host rule, or null. A client rule is written as
 * `<ip>/32`; anything else at that priority is a rule about a subnet - another
 * instance's catch-all - and is deliberately not a client address.
 * `bm/wanbind/wans.uc:397-400`. */
export function hostAddress(cidr) {
	let parts = match(text(cidr), /^([0-9.]+)\/32$/);

	return parts ? parts[1] : null;
};

/** The prefix length off `10.0.0.0/24`, or -1. `bm/wanbind/layout.uc:643-648`. */
export function prefixOf(cidr) {
	let parts = match(text(cidr), /\/([0-9]+)$/);

	return parts ? int(parts[1]) : -1;
};

/** One host's address: an address, and not the two that name nobody.
 * `bm/wanbind/config.uc:467-471` records why it is separate from `validIp` - `bind_check`
 * had only `validIp`, let 0.0.0.0 through, said yes, and the write then failed
 * its own read-back on this very test. */
export function bindableIp(value) {
	let ip = text(value);

	return validIp(ip) && ip != '0.0.0.0' && ip != '255.255.255.255';
};
