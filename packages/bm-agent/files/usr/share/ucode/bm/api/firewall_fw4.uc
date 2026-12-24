// How fw4 READS a uci value, transcribed. §4.11's shared half.
//
// Six functions, and every one of them is a copy of a function in
// `firewall4-src/root/usr/share/ucode/fw4.uc` (HEAD `b6e5157527d3`, the
// openwrt pin at `openwrt-src/package/network/config/firewall4/Makefile:13`)
// rather than a reasonable reading of the same option. They live in their own
// file because BOTH halves of §4.11 need them - `api/firewall.uc` reads a
// zone's `enabled`, `family`, `network` and `device` with them and
// `api/firewall_forwardings.uc` reads a forwarding's `enabled` and `family`
// with them - and one copy per file is two copies that drift.
//
// THE POINT OF TRANSCRIBING RATHER THAN TIDYING. §4's fifth convention puts
// coercion in `bm.lib.uci_values`, and this is not coercion: it is the answer
// to "what will fw4 do with this line", which is a different question from
// "what did the user mean". The two disagree, and they disagree in the
// direction that costs a release:
//
//   * `bm.lib.uci_values.uciBoolean` lowercases, trims and accepts `enabled`
//     (`bm/lib/uci_values.uc:172-181`). fw4's `parse_bool` does none of the
//     three (`fw4.uc:1047-1054`), so `option enabled 'TRUE'` reads as ON to
//     the tidy one and is a section fw4 SKIPS AS INVALID.
//   * `bm/wanbind/prepare.uc` lowercased and trimmed a family before T59,
//     testing it. fw4's `parse_family` compares the raw string
//     (`fw4.uc:1056-1065`), so `option family 'ANY'` is again a skipped
//     section there and IPv4 cover here.
//
// AND "UNPARSABLE" IS NOT "OFF". Both parsers answer null for a value they do
// not recognise, and null travels: `parse_opt` turns it into NaN
// (`fw4.uc:1629-1632`), `parse_options` turns NaN into `false`
// (`:877-878`), and every caller of `parse_options` in fw4 answers that with
// "skipped due to invalid options" and returns - `parse_zone` at `:2024-2027`,
// `parse_forwarding` at `:2247-2250`. So an unreadable `enabled` does not
// disable a zone: it deletes it.
//
// Nothing here touches the router, so nothing here has a fake and nothing here
// needs one; the assertions live in `packages/ci/probes/api/firewall.uc` beside
// the callers. **There is no `probes/api/firewall_forwardings.uc`** - this
// header named one until a T30 critic looked for it. Both `api/firewall` and
// `api/firewall_forwardings` are driven from the one probe file, which is why
// `packages/ci/teeth/api-firewall.json` carries the cases for both.
// `packages/docs/layers.md#anchor:api-answers`: every export here answers a value or null - transcribed fw4 parsers, nothing to refuse - except `fw4Matches`, a predicate that answers `false` for both "no" and bad input, the one shape the anchor allows.

import { text } from 'bm.lib.uci_values';
import { matchText as match, splitText as split } from 'bm.lib.pattern';

/** `fw4.uc:2117`, transcribed - the wildcard shape a `list device` entry has
 * to have. */
const DEVICE_SHAPE = /^([^+]*)(\+)?$/;

/** `parse_invert` (`fw4.uc:1302-1311`): optional blanks, one `!`, then trim. */
const INVERTED = /^[ \t]*!(.*)$/;

/**
 * `parse_bool` (`fw4.uc:1047-1054`). True, false, or null for a value fw4
 * does not recognise - which drops the SECTION, per the header.
 *
 * A uci LIST is one of those values, and it is refused here rather than left
 * to the comparisons below: `parse_bool` is reached through `parse_opt`, which
 * answers NaN for an array before it calls any parser at all
 * (`fw4.uc:1619-1622`, `option '${opt}' must not be a list`). So
 * `list enabled '1'` on a zone is not an enabled zone: it is no zone.
 */
export function fw4Bool(value) {
	if (type(value) == 'array')
		return null;

	if (value == '1' || value == 'on' || value == 'true' || value == 'yes')
		return true;

	if (value == '0' || value == 'off' || value == 'false' || value == 'no')
		return false;

	return null;
};

/**
 * `parse_family` (`fw4.uc:1056-1065`). 0 for `any`/`all`/`*`, 4 for `inet` or
 * anything containing a `4`, 6 for anything containing a `6`, null for the
 * rest.
 *
 * The order of the three tests is fw4's and matters: `ipv46` contains both
 * digits and answers 4, because the `4` arm is asked first.
 *
 * AND A LIST IS NOT A FAMILY, for `fw4Bool`'s reason (`fw4.uc:1619-1622`).
 * The guard is load-bearing rather than tidy: ucode's `index()` on an ARRAY
 * answers the element's index (`ucode-src/lib.c:410-429`), so without it
 * `index([ '4' ], '4')` is 0, `list family '4'` reads as IPv4 cover, and a
 * zone and a forwarding fw4 both DELETE are reported as rendering.
 */
export function fw4Family(value) {
	if (type(value) == 'array')
		return null;

	if (value == 'any' || value == 'all' || value == '*')
		return 0;

	if (value == 'inet' || index(value, '4') > -1)
		return 4;

	if (index(value, '6') > -1)
		return 6;

	return null;
};

/**
 * `to_array` for a uci value (`fw4.uc:264-276`).
 *
 * A uci LIST stays a list; a plain string SPLITS on blanks, which is what
 * makes `option network 'lan guest'` two members and not one.
 * `bm/pppoe/firewall.uc` (no longer in the tree at that path) once had a `listOf` that returned the string whole, so a zone
 * written that way read there as one member named "lan guest" and matched no
 * interface at all. Empty entries are dropped rather than carried as `''`.
 */
export function fw4List(value) {
	if (type(value) == 'array') {
		let out = [];

		for (let one in value) {
			let entry = text(one);

			if (length(entry))
				push(out, entry);
		}

		return out;
	}

	let one = text(value);

	return length(one) ? split(one, /[ \t]+/) : [];
};

/**
 * `parse_invert` (`fw4.uc:1302-1311`): `{value, invert}`, or null for an entry
 * with nothing left after the `!` - which fw4 drops.
 *
 * Only ONE leading `!` is taken, and the remainder is trimmed but not
 * re-examined, so `!!lan` is a member literally named `!lan`. That is fw4's
 * arithmetic, not a simplification: its `replace` is anchored and runs once.
 */
export function fw4Invert(entry) {
	let one = text(entry);
	let flip = false;
	let m = match(one, INVERTED);

	if (m) {
		flip = true;
		one = trim(m[1]);
	}

	return length(one) ? { value: one, invert: flip } : null;
};

/**
 * One `list device` entry as a membership test, in fw4's own grouping
 * (`fw4.uc:2113-2149`).
 *
 * `kind` is `prefix` for `name+`, which fw4 rewrites to the nft pattern
 * `name*` (`:2136-2137`), `exact` for a plain name, and `none` for the two
 * spellings that match nothing: a bare `+` non-inverted, which fw4 skips
 * outright because "nftables does not support wildcard only matches"
 * (`:2124-2127`), and a bare `+` inverted, which it rewrites to the
 * deliberately unmatchable `/never/` (`:2129-2133`).
 *
 * Null is an entry the zone loop DROPS as an invalid wildcard pattern
 * (`:2119-2122`), and there are two of those.
 *
 * `*` IS ONE OF THEM, AND IT IS NOT "ANY DEVICE". `parse_device` sets `rv.any`
 * for it and leaves `rv.device` UNSET (`:1086-1096`); the zone loop matches on
 * `device.device` alone (`:2117`), so `match(null, ...)` answers null
 * (`ucode-src/lib.c:3104-3105`, `if (ucv_type(pattern) != UC_REGEXP ||
 * !subject) return NULL`) and the entry takes the skip road. `rv.any` has no
 * reader inside `parse_zone` at all: its readers are `parse_rule` (`:2373`)
 * and a forwarding's zone references (`:2264-2270`). A zone naming `*` beside
 * a real device therefore claims the real device and nothing else - which is
 * the whole reason this is not a one-line "any" arm.
 *
 * The other is a `+` anywhere but the end.
 */
export function fw4Device(entry) {
	if (type(entry) != 'object' || entry.value == '*')
		return null;

	let m = match(entry.value, DEVICE_SHAPE);

	if (!m)
		return null;

	if (m[0] == '+')
		return { kind: 'none', value: entry.value, invert: entry.invert };

	if (m[2] == '+')
		return { kind: 'prefix', value: m[1], invert: entry.invert };

	return { kind: 'exact', value: entry.value, invert: entry.invert };
};

/**
 * Does this pattern claim this device?
 *
 * An INVERTED entry never does. fw4 puts one in `plain_invert_devices` or
 * `wildcard_invert_devices` (`fw4.uc:2145-2148`), where it is a NEGATIVE match
 * inside the zone's own rule - "everything but this" - and a negative match is
 * not a membership. Reading it as one would put every interface on the router
 * into a zone that named one it did not want.
 */
export function fw4Matches(one, device) {
	if (type(one) != 'object' || one.invert !== false ||
	    type(device) != 'string' || !length(device))
		return false;

	if (one.kind == 'exact')
		return one.value == device;

	if (one.kind == 'prefix')
		return substr(device, 0, length(one.value)) == one.value;

	return false;
};
