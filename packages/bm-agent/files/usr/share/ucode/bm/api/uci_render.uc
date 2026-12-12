// What a value has to look like before uci can hold it, and whether what is
// stored already is it. §4's fifth convention - "coercion once at the
// boundary" - on the WRITE side.
//
// Nothing here opens a cursor, reads a file or asks the clock: it is four
// pure functions about uci's storage rules. That makes them candidates for
// `bm.lib.uci_values`, which §4/§5.0 name as the home of this coercion and
// which `bm/api/uci.uc` reads its flags back through. They are here instead
// because `bm.lib.uci_values` is T11's file and landed before this one, and
// moving the write side into it is a change to a file this task does not own.
// **Recorded for the design owner**: `scalar`/`renderValue`/`same` belong in
// `bm/lib/uci_values.uc`, and the tidy is one task away, not a redesign.
// `packages/docs/layers.md#anchor:api-answers`: all four exports answer a value or null - there is nothing here to refuse, only a value uci cannot hold.

import { uciBoolean } from 'bm.lib.uci_values';

/**
 * UCI's own bookkeeping, which `get_all` hangs on a section beside its real
 * options - `.anonymous`, `.type` and `.name` at `ucode-src/lib/uci.c:551-553`,
 * `.index` at `:556` - and which is NOT an option: setting one writes it into
 * the file as one, so `option .type 'direct'` appears in `/etc/config` and
 * every later reader sees a section with two types. `putBack` tests
 * `substr(key, 0, 1) == '.'` for exactly this reason
 * (`packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl/bind.uc:281` and `:290`).
 */
export function bookkeeping(key) {
	return (type(key) != 'string' || substr(key, 0, 1) == '.');
};

/**
 * One value, as uci will store it - or null for one it cannot.
 *
 * A string is itself and is NOT trimmed. An option this layer is asked to
 * write may be a PPPoE password, and a helpful trim there is a credential
 * that stops authenticating; `bm.lib.uci_values.text` trims and is the READ
 * side of the same boundary.
 *
 * A bool becomes `'1'`/`'0'` - what LuCI writes - and the round trip through
 * `uciBoolean` is CHECKED rather than assumed, because a flag written in a
 * spelling its own reader calls false is the failure `bm/lib/uci_values.uc`
 * records against `tune.uc`: a router already running flow offload was told
 * it was off.
 *
 * An int becomes its decimal. Anything else - a double, an object, a nested
 * array, null - is null, and the caller is refused rather than having a guess
 * written to flash.
 */
export function scalar(value) {
	if (type(value) == 'string')
		return value;

	if (type(value) == 'bool') {
		let written = value ? '1' : '0';

		return (uciBoolean(written) == value) ? written : null;
	}

	if (type(value) == 'int')
		return sprintf('%d', value);

	return null;
};

/** A scalar, or an array of them for a uci list. Null for anything else, and
 * for a list with an empty item in it: `''` is a DELETE to `set()`
 * (`uci.c:964-965`), so a list carrying one would write a shorter list than
 * the caller asked for and say nothing. */
export function renderValue(value) {
	if (type(value) != 'array')
		return scalar(value);

	let out = [];

	for (let one in value) {
		let rendered = scalar(one);

		if (rendered === null || !length(rendered))
			return null;

		push(out, rendered);
	}

	return out;
};

/**
 * Whether what is stored and what is wanted are already the same - the test
 * that decides whether a flash cycle is spent.
 *
 * `packages/bm-pppoe-pool/files/usr/share/ucode/bm/pppoe/ctl/network.uc:83-99`'s
 * `same()`, including the reading its own comment names: an option written
 * once as `option network 'lan'` reads back as a STRING, and comparing that
 * against a wanted `['lan']` by type alone would rewrite the file on the first
 * pass after every upgrade.
 *
 * ONE DIVERGENCE FROM THAT COPY, recorded rather than assumed harmless: it
 * compares both sides through its own trimming `text()`, so a stored `' lan'`
 * counts as equal there and is corrected here. That costs one extra write,
 * once, on a value somebody hand-edited badly - and the alternative is an api
 * that can never write a value whose only fault is whitespace.
 */
export function same(stored, wanted) {
	if (type(wanted) == 'array') {
		let have = (type(stored) == 'array')
			? stored
			: ((stored === null) ? [] : [ stored ]);

		if (length(have) != length(wanted))
			return false;

		for (let i = 0; i < length(wanted); i++) {
			if (have[i] != wanted[i])
				return false;
		}

		return true;
	}

	if (type(stored) == 'array')
		return false;

	return (type(stored) == type(wanted) && stored == wanted);
};
