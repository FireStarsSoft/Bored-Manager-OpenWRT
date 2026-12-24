// Whatever arrived, read as the thing the caller meant.
//
// UCI stores strings and nothing else; ubus type-checks against a template and
// hands a real bool or int through; LuCI sends the string a checkbox produced;
// a shell sends whatever somebody typed. The same option is therefore four
// types depending on who is asking, and every reader here grew its own answer
// to that - the eight private copies this replaces, all still in place until
// T27 turns them into shims: 2.5.0's `wanbind/service.uc`, `wanbind/direct.uc:120-137`,
// `wanbind/prepare.uc:70-80`, `wanbind/layout.uc:132-185`, `wanbind/wans.uc:20-30`,
// `pppoe/config.uc:72-95`, `wanbind/config.uc:444-457` (`uciName`) and
// `bm/facts.uc:605-613` (`uciBoolean`). Where two disagreed, the disagreement
// is named on the function. That list is also the correction to §5.0's row for
// this file, which folds in "the old `lib/text.uc`" - a file and a module that
// exist nowhere in this tree - and says "eight private copies" while citing
// five; reported here rather than followed.
//
// The one rule that is not obvious: `int('')` is NaN - a *double*, not an int,
// and not a failure `!` can test for (`NaN == NaN` is false; checked on the
// pinned build). So every path reaching `int()` tests `type()` on the way out
// as well as on the way in, which is what `number()` does and what neither
// copy of it did: `numberOr('99999999999999999999', 500)` answers NaN today in
// both `service.uc:896` and `pppoe/config.uc:83`.

import { matchText as match, splitText as split } from 'bm.lib.pattern';

// A UCI section or interface name, not a device name. `wan`, `wan2` and
// `lan_guest` are sections in /etc/config/network; `eth1.101`, `br-lan` and
// `pppoe-wan` are what the kernel calls the things underneath them.
// `wanbind/config.uc:444`.
const UCI_NAME = /^[A-Za-z0-9_]+$/;

// What UCI, fw4 and netifd all read as false. `uciBoolean` is the positive
// list instead; see there for why there are two.
const FALSEHOODS = [ '0', 'no', 'off', 'false', 'disabled' ];

/**
 * A string, trimmed, or ''. **Disagreement:** four copies trim
 * (`wanbind/direct.uc:120`, `wanbind/prepare.uc:70`, `wanbind/layout.uc:132`, `pppoe/config.uc:93`)
 * and two do not (`wanbind/service.uc:862`, `wanbind/wans.uc:20`). Trimming is kept, because
 * every value-consuming call site of the two that do not already trims at the
 * call - `service.uc:923 pickText` is `trim(text(args[key]))`, `wans.uc:244
 * ipToInt` is `match(trim(text(addr)))`. What changes at T27 is the four that
 * do not: `instanceFor(text(args.instance))` at `wanbind/service.uc:1466`, `:1639`,
 * `:1725` and `:1749`, where `instanceFor` (`:842`) indexes
 * `state.instances[id]` - an id typed with a trailing space misses today and
 * would hit. Recorded rather than assumed harmless.
 */
export function text(value) {
	return (type(value) == 'string') ? trim(value) : '';
};

/**
 * A whole number out of whatever arrived, and `fallback` for anything else.
 *
 * `service.uc:875 count()` is this with `fallback` 0; `service.uc:896 numberOr`
 * and `pppoe/config.uc:83 number()` are this exactly - except that both hand
 * back whatever `int()` produced without looking at it, so a double NaN or
 * infinity, and any digit string past int64, answer NaN rather than the
 * fallback. That is the guard below and the one behaviour change here. Only
 * digits: a leading `-` is refused, because no option this reads is negative.
 * A fourth copy, `wanbind/wans.uc:24-30`, has no `double` arm and no fallback at all -
 * `number(1.9)` is 0 there and 1 here; `wanbind/wans.uc:67` reads an interface mask
 * with it and hands the answer to `network()`, the one site that could see it.
 */
export function number(value, fallback) {
	if (type(value) == 'int')
		return value;

	if (type(value) == 'double') {
		let whole = int(value);
		return (type(whole) == 'int') ? whole : fallback;
	}

	if (type(value) != 'string')
		return fallback;

	let one = trim(value);
	if (!match(one, /^[0-9]+$/))
		return fallback;

	let parsed = int(one);
	return (type(parsed) == 'int') ? parsed : fallback;
};

/**
 * An integer that was already an integer, and `fallback` for everything else.
 *
 * `wanbind/direct.uc:124`, unchanged. The strict one on purpose: `number()` is for a
 * value that reached the process as text and has to be read as a number;
 * `intOr` is for one that a template already typed, where a string arriving is
 * evidence that something upstream is wrong rather than a value to rescue.
 * `intOr('')` and `intOr('x')` both answer the fallback, which is the whole
 * reason it tests `type()` and never calls `int()` - the NaN in the header.
 */
export function intOr(value, fallback) {
	return (type(value) == 'int') ? value : fallback;
};

/** An object, or an empty one, so a reader never tests before indexing.
 * `service.uc:853`, `direct.uc:132`, `prepare.uc:74`, `layout.uc:177`. */
export function objectOr(value) {
	return (type(value) == 'object') ? value : {};
};

/** An array, or an empty one, for the same reason. `service.uc:858`,
 * `direct.uc:128`, `prepare.uc:78`, `layout.uc:181`. */
export function arrayOr(value) {
	return (type(value) == 'array') ? value : [];
};

/**
 * A UCI list read back: absent, one string, or an array. Always an array.
 *
 * O98's third library move, and the one T45 deliberately left behind: `flag`,
 * `number` and `text` came here then, `listOf` did not, because its home was
 * another package's file and a new export here needs a probe and teeth of its
 * own rather than a line carried along with somebody else's task.
 *
 * This is `pppoe/model/record_values.uc:39-52`'s spelling, moved unchanged:
 *
 *   an array   every entry read through `text()`, and empties dropped, so
 *              `[' a ', '', 'b']` is `['a', 'b']`
 *   a string   `[trimmed]`, or `[]` when nothing is left after trimming - a
 *              string is ONE entry however much whitespace is inside it
 *
 * O98 asked whether this and the private copy `agent/ctl/capacity.uc` kept until T65 were one
 * function under two names. They are not, and T65 is where that had to be
 * decided rather than inherited: `capacity.uc` reads an `option`, not a
 * `list`, and fw4/netifd split THAT kind of value on whitespace - so
 * `option network 'lan wan'` is two networks to fw4 whatever this function
 * says. Folding capacity.uc's spelling in here would have changed what that
 * controller counts on any router whose `option network` names more than one
 * network - a behaviour change on a reply, not a de-duplication. Both
 * spellings live in this file now, under two names: see `wordsOf` below for
 * the other one, and take whichever answers the option actually in hand.
 */
export function listOf(value) {
	if (type(value) == 'array') {
		let out = [];

		for (let one in value) {
			let entry = text(one);

			if (length(entry))
				push(out, entry);
		}

		return out;
	}

	let entry = text(value);

	return length(entry) ? [ entry ] : [];
};

/**
 * A whitespace-split UCI `option` read back: absent, one string, or an array.
 * Always an array. The private `listOf` spelling `agent/ctl/capacity.uc` kept, moved unchanged for
 * T65's O98, and kept apart from `listOf` above rather than merged into it -
 * see that function's comment for why the two must disagree:
 *
 *   an array   comes back **as it arrived** - untrimmed, empties and all, so
 *              `[' a ', '']` stays `[' a ', '']`
 *   a string   trimmed at the ends, then **split on runs of spaces and tabs**
 *              into as many entries as it has words, so `'lan wan'` is
 *              `['lan', 'wan']` and `'  lan  '` is `['lan']`
 *
 * For an option fw4 or netifd itself reads as a whitespace-separated list -
 * `option network 'lan wan'`, `option device` - where `listOf` would read the
 * whole string as one entry that happens to contain a space.
 */
export function wordsOf(value) {
	if (type(value) == 'array')
		return value;

	let one = text(value);

	return length(one) ? split(one, /[ \t]+/) : [];
};

/**
 * A flag out of whatever arrived, with a real default behind it.
 *
 * Three copies, and all three disagree:
 *
 *   `service.uc:940 pickFlag`  trims; `''` is in the negative list, so an empty
 *                              string is **false**; case-sensitive
 *   `pppoe/config.uc:72 flag`  no trim; `''` answers the **fallback**;
 *                              case-sensitive
 *   `layout.uc:145 truth`      trims, lower-cases, and reads a non-string
 *                              through its own `text()` - so `''` is **false**
 *                              and so is `truth(1)`
 *
 * Kept: trimmed, lower-cased, `''` answers the fallback, and an int is `!= 0`
 * - `flag(1, false)` is true where `truth(1)` is false. Empty means absent,
 * which is how UCI is read everywhere else in OpenWrt. Lower-casing is
 * `layout.uc`'s, kept because a hand-edited `option enabled 'FALSE'` is read
 * as **true** by the other two - the exact failure `facts.uc:590-604` records.
 *
 * So `flag(value, false)` reproduces `pickFlag` only for a value already lower
 * cased: `FALSE`, `False`, `NO`, `Off` and `DISABLED` answer the opposite, and
 * that reaches all six `pickFlag` sites (`service.uc:4723`, `:4726`, `:4727`,
 * `:4745`, `:6041`, `:6051`). The `''` change reaches the five with a truthy
 * fallback - all but `:4745` - where an explicit `enabled: ''` switches an
 * instance off today and would leave it alone from T27 on. No probe on those
 * files asserts on either.
 */
export function flag(value, fallback) {
	if (type(value) == 'bool')
		return value;

	if (type(value) == 'int')
		return value != 0;

	if (type(value) != 'string')
		return fallback;

	let one = lc(trim(value));

	return length(one) ? !(one in FALSEHOODS) : fallback;
};

/**
 * The positive reading: is this option switched **on**.
 *
 * `facts.uc:605-613`, which records why it exists: fw4 and netifd take `1`,
 * `on`, `true` and `yes` to mean the same thing, LuCI writes only the first,
 * and `tune.uc` reading `option flow_offloading` as true only when spelled
 * `'1'` told a router already running flow offload that it was off, cut its
 * session ceiling to sixty-four and offered to switch on what was already on.
 *
 * **The design and its citation disagree.** §5.0 and T11 both say this accepts
 * `1/on/true/yes/enabled`; `facts.uc:605-613` accepts `1/true/yes/on` and not
 * `enabled`. The design's list is implemented here - `enabled` mirrors the
 * `disabled` in every negative list above, and no caller passes it today, so
 * it widens and breaks nothing - and the discrepancy is reported rather than
 * silently resolved.
 *
 * Two functions rather than one because they differ on everything that is
 * neither: `flag('banana', false)` is true (nothing said no) and
 * `uciBoolean('banana')` is false (nothing said yes). A write reads its
 * argument with `flag`; a capability check reads the router with this.
 */
export function uciBoolean(value) {
	if (type(value) == 'bool')
		return value;

	let one = lc(trim((type(value) == 'string') ? value : ''));

	return (one == '1' || one == 'true' || one == 'yes' || one == 'on' || one == 'enabled');
};

/**
 * Whether this names a UCI section the way a section may be named.
 *
 * `wanbind/config.uc:455`, plus the `type()` guard it does not have: `match()`
 * coerces its subject, so `uciName(5)` is true there. All four call sites read
 * through a `text()` first - `config.uc:664` and `:669` off `readTarget`'s
 * `wan: text(section.wan)` (`:753`), `service.uc:3340` and `:6597` off
 * `trim(text(args...))` (`:6503-6504`) - so the guard changes no answer a
 * caller receives and makes the function total.
 */
export function uciName(value) {
	return (type(value) == 'string' && match(value, UCI_NAME)) ? true : false;
};
