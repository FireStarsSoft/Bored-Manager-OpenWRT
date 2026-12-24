// A device's address, in the one spelling everything below reads.
//
// Ported from `wanbind/leases.uc:22-32` (`normalizeMac`),
// `wanbind/config.uc:483-487` (`bindableMac`) and `pppoe/config.uc:197-206`
// (`fnv1a`). T27 left all three where they were; T33 turned `pppoe/config.uc`'s
// `fnv1a` into a shim onto this one, and `wanbind/leases.uc`'s `normalizeMac`
// is still a second spelling on purpose - see its own header, and O27.
//
// **§5.0's `lib/mac.uc` row and T11 both cite `pppoe/config.uc:217-223` as the
// source of `fnv1a`, three times over. That range is `macFor`.** `fnv1a` is at
// `:197-206`, under its own doc comment at `:192-196`. The right lines are what
// is ported below; the design's citation is reported rather than followed.

import { matchText as match, replaceText as replace } from 'bm.lib.pattern';

// Lower case, colon separated, six pairs. Written out rather than derived,
// because this is the spelling `/tmp/dhcp.leases` carries and the one every
// comparison in this tree is made in.
const MAC = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/;

// FNV-1a's offset basis and prime, 32-bit.
const FNV_OFFSET = 2166136261;
const FNV_PRIME = 16777619;

/**
 * FNV-1a, 32-bit, spelled out because ucode has no crypto and needs none here:
 * this is a spreading function, not a secret. `pppoe/config.uc:197-206`.
 *
 * Masked to 32 bits per step so the arithmetic never leaves int64 - the widest
 * intermediate is 4294967295 * 16777619, about 7.2e16, against int64's 9.2e18.
 *
 * A non-string hashes as the empty string rather than raising. `config.uc` has
 * no guard because its one caller (`macFor`, `:218`) builds the argument out of
 * `lc(trim(...))` and a pool id; this one is reachable from anywhere, and a
 * hash has no error value to return.
 */
export function fnv1a(value) {
	let one = (type(value) == 'string') ? value : '';
	let hash = FNV_OFFSET;

	for (let i = 0; i < length(one); i++) {
		hash = hash ^ ord(one, i);
		hash = (hash * FNV_PRIME) & 0xffffffff;
	}

	return hash;
};

/**
 * The lower-case colon spelling, or '' for anything that is not a MAC.
 *
 * `leases.uc:26-32` reads colons only. **Widened here to read dashes too**,
 * which the design asks for and which `wanbind/config.uc:483` already does one
 * level up: `bindableMac` there is `normalizeMac(replace(text(value), /-/g,
 * ':'))`, and `service.uc:3270` repeats the same two-step. Its own comment
 * says why - `AA-BB-CC-DD-EE-01` is the spelling a Windows dialog hands out,
 * and refusing it told an operator no to a binding that `bind` then made.
 *
 * The widening is the one behavioural change in this file, and it is a
 * widening in one direction only: every string `leases.uc` normalises, this
 * normalises identically. What changes at T27 is that `leases.fromFile()` and
 * the lease hook would begin accepting a dash-spelled MAC from dnsmasq, which
 * dnsmasq does not write - so no lease changes hands, and the two call sites
 * that do the `replace` by hand today stop needing to.
 */
export function normalizeMac(value) {
	if (type(value) != 'string')
		return '';

	let one = lc(trim(replace(value, /-/g, ':')));

	return match(one, MAC) ? one : '';
};

/**
 * A device this router may bind: six hex pairs, and not the two that name
 * nobody. `config.uc:473-487`.
 *
 * The all-zero and all-ones addresses are refused for the reason `bindableIp`
 * refuses 0.0.0.0 - the check has to refuse exactly what the write refuses, or
 * a section is committed to flash and then fails its own read-back.
 *
 * One difference from `config.uc:485-487`, which is `length(mac) && mac != …`:
 * the falsy answer there is the **int** `0` and here it is the bool `false`.
 * Both live callers negate it (`config.uc:658`, `wanbind/model/bind_plan.uc:400`) so no answer
 * a caller receives moves, but a T27 shim handing this back where an int was
 * expected would. `length(mac) > 0` rather than `length(mac)` is what makes it
 * a bool, and `probes/lib-mac.uc` asserts the type on both halves.
 */
export function bindableMac(value) {
	let mac = normalizeMac(value);

	return length(mac) > 0 && mac != '00:00:00:00:00:00' && mac != 'ff:ff:ff:ff:ff:ff';
};
