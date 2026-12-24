// How much room the installer has, from `df -k`. §4.19's `apk.freeKb({fresh})`,
// reached as `bm.api.apk.freeKb` and implemented here.
//
// A FILE OF ITS OWN. §4.19 asks for `api/apk.uc` at "≤150" and its three halves
// - the add/del/update path with its retry and its fallback, the `apk upgrade`
// argument, and this `df` reader - came to more than the 300-line api ceiling
// of `packages/docs/layers.md#table:layers` between them. `packages/docs/
// layers.md` chooses the seam: "split by behaviour, don't cut comments", the
// same cut `api/shell_argv.uc` and `api/shell_capture.uc` were made along at
// T12/T13 [D43]. Free space is not package management; it is the one question
// here that is answered by reading a mount rather than by driving apk.
// `api/apk.uc` re-exports `freeKb` so every caller still writes
// `apk.freeKb(...)` exactly as §4.19 says. **Recorded as a deviation.**
//
// NO LOOP IS ASSUMED (§4.19, §1.4): `shell.capture` blocks its caller for up to
// `SHORT_MS`, and nothing here calls `uloop` or registers a callback.
//
// THE COLUMN IS FOUND BY ITS HEADER, NOT BY COUNTING BACK FROM THE END, and
// that is a correction to the file this is ported from rather than a port of
// it. `bm/facts.uc:546-573`'s `flash()` takes the last non-empty row and
// reads `fields[n - 3]` as Available. That survives the wrapped-device-name row
// its own comment is about (`bm/facts.uc:538-540`) - the continuation row is short by
// exactly one column at BOTH ends, so counting from the right lands on the same
// value - and it does NOT survive a MOUNT POINT WITH A SPACE IN IT, because the
// mount point is the last column and a second word there pushes `n - 3` onto
// `Use%`. The module's own reader of the same `df` stopped counting from the
// right and wrote down why: "a router with `/mnt/usb disk` mounted shifted
// every row by one and the module read `85%` as its free space"
// (`openwrt/main/probe/command.ts:280-291`). One reader documented the bug the
// other still has; this file is where they stop being two. The algorithm below
// is `command.ts:292-306`'s, in ucode, and it is safe against both shapes
// because Available is left of the mount point and the wrap is detected
// separately.
//
// The wrap is detected the way `command.ts:301` detects it - the first field of
// the row being a bare number, which no `Filesystem` column ever is - and
// corrected by reading one column further left.
//
// THE `/` HALF OF §4.19'S FALLBACK NOW WORKS, AND DID NOT USED TO. The history
// is kept because the shape of the bug is worth more than the fix.
// `bm.api.shell_argv`'s `PATH` was `/^[/][A-Za-z0-9._+/-]{1,120}$/` - a slash
// followed by AT LEAST ONE more character - so `df('/')` answered a REFUSAL and
// the `/` entry of `MOUNTS` below asked for an argv no builder would make. On a
// router with no `/overlay` this function therefore answered null where
// module 3.6.0's setup preflight, `df -k /overlay 2>/dev/null || df -k /`, read the root: a
// documented fallback that could never fire. Measured with T26's refuter,
// written down here, and left for `api/shell_argv.uc` to fix because widening a
// shared allowlist is that file's decision, not this one's. T30's second
// refutation round is where it was made: `shell_argv.uc` now has a `MOUNT`
// shape of its own that admits the bare root, `PATH` is untouched, and this
// file needed no edit for it - which is what the note said would happen.
//
// The refusal test in `freeKb` stays on the SHAPE rather than on `=== null`,
// and `unbuildable` stays too: a mount no builder will render is still a
// different sentence from a mount that answered nothing, and the day some other
// entry joins `MOUNTS` that distinction is the one that explains the answer.
//
// ONE DELIBERATE DIVERGENCE FROM `command.ts:292-306`: a fractional Available.
// `command.ts:303` is `Math.floor(Number(field))` and its comment calls the
// flooring load-bearing ("511.6 KB reported as 512 is exactly the threshold the
// install gate treats as enough room to start", `:289-290`); `digits()` below
// refuses anything that is not all digits, so a fractional field makes this
// reader skip the row rather than floor it. `df -k` emits no fractions, so the
// two agree on every real input - but the divergence sits on the one line the
// source calls out, so it is written down rather than discovered later.

// ------------------------------- THE THREE ANSWERS THIS FILE GIVES [api-answers]
//
// `packages/docs/layers.md#anchor:api-answers`. `freeKb` has two of the three
// and no refusal at all, which is a fact about the function rather than an
// omission: it takes no caller-supplied word. `options` is read for one key
// and anything else there is ignored, so there is nothing here to decline.
//
//   a value    the Available column of the last data row, in KiB. A whole
//              number, and 0 is a legitimate one - a full `/overlay`.
//   `null`     no `df` answered with an Available column. Logged through
//              `err`, and it names both lists: the mounts that were ASKED and
//              the mounts no builder would render. Never 0 - "the filesystem
//              did not answer" and "there is no room left" are the two
//              readings an installer must never blur, and 0 is the one that
//              stops an upgrade that would have fitted.
//   a refusal  none. `bm.api.shell_argv.df` refusing to render `/` is a
//              refusal MADE INSIDE this call and not by its caller, so it is
//              part of why the answer is `null` rather than an answer of its
//              own; the sentence in `logread` is where it surfaces.
//
// The `null` is not cached either, which is the same rule read the other way:
// see `freeKb`'s own docblock.

import { capture } from 'bm.api.shell';
import { df } from 'bm.api.shell_argv';
import { millis } from 'bm.lib.clock';
import { debug, err } from 'bm.lib.log';
import { matchText as match, splitText as split } from 'bm.lib.pattern';

// `/overlay` is what an installed OpenWrt writes to; `/` is what a router
// running from a read-only squashfs with no overlay answers with, and what
// `facts.uc:436`'s `df -k /overlay 2>/dev/null || df -k /` fell back to.
const MOUNTS = [ '/overlay', '/' ];

// §4.1's ceiling for a short read. `df` on one mount point either answers at
// once or is a filesystem that has stopped answering, and five seconds is the
// line between them.
const SHORT_MS = 5000;

// Two lines of `df` output; the ceiling is here so a `/proc` that has gone mad
// cannot hand a router's memory to a regex.
const MAX_BYTES = 8192;

// §4.19: "cached 60 s; `fresh:true` re-reads". The installer asks between
// steps, and forking a `df` per package on a 32 MB router is the cost this
// avoids.
const CACHE_MS = 60000;

const HEADER = /(^|[ \t])Avail(able)?([ \t]|$)/;
const AVAIL = /^Avail(able)?$/;
const DIGITS = /^[0-9]+$/;

let cachedKb = null;
let cachedAt = 0;

/** A whole number, or null - `facts.uc:118-129`'s reasoning, kept: `int('')`
 * and `int('abc')` are both NaN and `int('85%')` is 85, so a field that is not
 * a number is refused before it is converted rather than after. */
function digits(value) {
	return (type(value) == 'string' && match(value, DIGITS)) ? int(value) : null;
}

/** One row split on runs of blank, with the empty piece a leading space
 * produces dropped - `command.ts:296`'s `.split(/\s+/).filter(Boolean)`. */
function fields(row) {
	let out = [];

	for (let one in split(row, /[ \t]+/)) {
		if (length(one))
			push(out, one);
	}

	return out;
}

/**
 * The Available column of the last data row, in KiB, or null.
 *
 * `null` for a body with no header row at all, which is what a `df` that
 * failed and printed only its error prints - and the reason the caller then
 * tries the next mount rather than treating 0 as "no space left".
 */
function freeKbFromDf(text) {
	let rows = split(type(text) == 'string' ? text : '', '\n');
	let headerAt = -1;

	for (let i = 0; i < length(rows); i++) {
		if (match(rows[i], HEADER)) {
			headerAt = i;
			break;
		}
	}

	if (headerAt < 0)
		return null;

	let header = fields(rows[headerAt]);
	let availableAt = -1;

	for (let i = 0; i < length(header); i++) {
		if (match(header[i], AVAIL)) {
			availableAt = i;
			break;
		}
	}

	if (availableAt < 0)
		return null;

	let free = null;

	for (let i = headerAt + 1; i < length(rows); i++) {
		let row = fields(rows[i]);

		if (!length(row))
			continue;

		// A row whose FIRST field is a bare number is BusyBox's continuation
		// row: the device name took the previous line to itself, so every
		// column here sits one to the left of where the header says it is.
		let at = match(row[0], DIGITS) ? availableAt - 1 : availableAt;
		let value = (at >= 0 && at < length(row)) ? digits(row[at]) : null;

		if (value !== null)
			free = value;
	}

	return free;
}

/** One built `df -k <mount>` argv through `api/shell.capture`, parsed, or null
 * for any road that did not end in a number - a call nobody made, a non-zero
 * status, or output with no Available column in it. The BUILDER refusal is its
 * caller's to see, because a mount that could not be rendered was never asked
 * and the refusal sentence must not claim it was. */
function readArgv(argv) {
	let got = capture(argv, SHORT_MS, MAX_BYTES);

	if (type(got) != 'object' || got.code !== 0)
		return null;

	return freeKbFromDf(got.out);
}

/**
 * Free KiB on the mount the installer writes to, or null.
 *
 * `{fresh:true}` re-reads; anything else is served from a reading less than
 * 60 s old. The clock is `bm.lib.clock.millis()` - MONOTONIC, not the wall
 * clock, for the reason that file's own header gives: ntpd steps a router's
 * time at every boot on hardware with no RTC, and a cache keyed on `now()`
 * would either serve an hour-old number or re-read on every call depending on
 * which way the step went.
 *
 * ONLY A NUMBER IS CACHED. A `df` that answered nothing is not remembered for
 * a minute: the reasons it fails - a filesystem that has stopped answering, a
 * `/overlay` mid-remount - are exactly the ones that clear on their own, and
 * an installer that asks again between steps is asking because the answer may
 * have changed. The cost of not caching a failure is one fork.
 *
 * A CLOCK THAT WILL NOT READ DISABLES THE CACHE rather than freezing it.
 * `millis()` answers 0 when `clock(true)` fails (`bm/lib/clock.uc:60-70`), and 0 - 0
 * is inside every window, so a cached value would be served for the life of
 * the process. The test below refuses to use, or to set, a cache stamped 0.
 */
export function freeKb(options) {
	let fresh = (type(options) == 'object' && options.fresh === true);
	let now = millis();

	if (!fresh && cachedKb !== null && cachedAt > 0 && now >= cachedAt && (now - cachedAt) < CACHE_MS) {
		debug('apk.freeKb: ' + cachedKb + ' KiB, from a reading ' + (now - cachedAt) + ' ms old');

		return cachedKb;
	}

	let asked = [];
	let unbuildable = [];

	for (let mount in MOUNTS) {
		let argv = df(mount);

		// SHAPE, NOT `=== null`. The builder answers a refusal object for a
		// mount it will not render, so a null test read that object as a good
		// argv, handed it to `capture()` and never pushed the mount onto
		// `unbuildable` - the very sentence this list exists to write.
		if (type(argv) != 'array') {
			push(unbuildable, mount);
			continue;
		}

		push(asked, mount);

		let kb = readArgv(argv);

		if (kb === null)
			continue;

		cachedKb = kb;
		cachedAt = (now > 0) ? now : 0;

		return kb;
	}

	err('apk.freeKb: no df answered with an Available column - asked ' +
		(length(asked) ? join(' then ', asked) : 'nothing') +
		(length(unbuildable)
			? '; ' + join(' and ', unbuildable) + ' was never asked, because bm.api.shell_argv.df will not render it'
			: ''));

	return null;
};
