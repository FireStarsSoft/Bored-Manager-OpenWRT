// `match`, `replace` and `split` with one meaning on every ucode a 25.12
// router can carry.
//
// A pattern without a flag was compiled for the whole text: `^` and `$` are
// the two ends of it, and `.` and `[^x]` match a line break like any other
// byte. Upstream 8a8b4d1 ("types: fix regexp `/.../s` flag inversion") turned
// the test at `ucode-src/types.c:1412-1413` round, so the ucode the feed
// serves now (`2026.07.09~b885dd0f`; the images ship `2026.01.16~85922056`)
// compiles the same literal with REG_NEWLINE and reads it line by line.
// `match("abc\ndef", /^[a-z]+$/)` is null on one and `[ "abc" ]` on the other.
// Nearly every name, address and file check in this tree is written in that
// shape, and one that passes a text because ONE of its lines is good is not a
// check. The `s` flag is inverted with it, so no spelling is right on both and
// the correction has to be made at run time.
//
// A file that hands a pattern to one of the three imports it from here under
// the built-in's own name, above its first use, and its call sites stay as
// they are:
//
//   import { matchText as match } from 'bm.lib.pattern';
//
// `scripts/check-layering.mjs` refuses a shipped file that does not.
//
// The two engines agree on every text that has no line break in it, so such a
// text goes to the built-in untouched, and on the older engine every text
// does. What is not a pattern - the string `split` cuts at, most often - goes
// through untouched as well.

// Asked of the engine and not of its version: a backport moves the behaviour
// without moving the number.
const LINE_BY_LINE = (match("a\nb", /^a$/) != null);

// About two hundred calls in this tree use a pattern, and a few build theirs with
// `regexp()` out of a name. The bound is for those: a daemon runs for months.
const KEPT_MAX = 256;

let correcting = LINE_BY_LINE;
let kept = {};

/**
 * Switch the correction on or off, or hand in null to ask the engine again.
 *
 * For a probe. On the older engine the correction never runs, so nothing there
 * could tell a broken one from a working one; `probes/lib-pattern.uc` switches
 * it on and hands it a pattern spelled to be read line by line.
 */
export function force(on) {
	correcting = (type(on) == 'bool') ? on : LINE_BY_LINE;
};

/**
 * The same pattern with REG_NEWLINE the other way round.
 *
 * A compiled pattern has no field to read its source from, so it is taken out
 * of the printed form, `/source/flags`. Printing escapes the source the way
 * JSON does (`ucode-src/types.c:1912-1919`), which is why `json()` reads it
 * back. The flags hold no `/`, so the last one ends the source.
 */
function otherWay(re) {
	let printed = '' + re;

	if (kept[printed])
		return kept[printed];

	let end = rindex(printed, '/');
	let flags = substr(printed, end + 1);

	flags = (index(flags, 's') >= 0) ? replace(flags, 's', '') : flags + 's';

	if (length(kept) >= KEPT_MAX)
		kept = {};

	kept[printed] = regexp(json('"' + substr(printed, 1, end - 1) + '"'), flags);

	return kept[printed];
}

/**
 * The pattern to use on a text that may hold a line break.
 *
 * `match` and `replace` print a text that is not a string before they search
 * it, so the printed form is the one looked at here. Printing an array or an
 * object escapes the breaks inside it; a `tostring` of its own need not.
 */
function forText(text, re) {
	if (type(re) != 'regexp' || index('' + text, '\n') < 0)
		return re;

	return otherWay(re);
}

// The test for a line break is written out in each of the three rather than
// left to `forText`: most texts are one line, and a second ucode call for each
// of them is the larger half of what the correction costs.

/** `match(text, re)`, with the pattern read against the whole text. */
export function matchText(text, re) {
	let several = correcting && (type(text) != 'string' || index(text, '\n') >= 0);

	return match(text, several ? forText(text, re) : re);
};

/**
 * `replace(text, re, by, limit)`, likewise.
 *
 * `by` may be a function, and is handed on as it came. So is `limit`: the
 * built-in reads an absent one and a null as the same "no limit"
 * (`ucode-src/lib.c:3345`).
 */
export function replaceText(text, re, by, limit) {
	let several = correcting && (type(text) != 'string' || index(text, '\n') >= 0);

	return replace(text, several ? forText(text, re) : re, by, limit);
};

/** `split(text, sep, limit)`, likewise. */
export function splitText(text, sep, limit) {
	let several = correcting && (type(text) != 'string' || index(text, '\n') >= 0);

	return split(text, several ? forText(text, sep) : sep, limit);
};
