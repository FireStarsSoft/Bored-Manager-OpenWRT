// What a caller may name to `bm.api.apk`, and the refusal when it names
// something else. §4.19's `ITEM`, reached through `bm/api/apk.uc` and
// implemented here.
//
// A FILE OF ITS OWN, and the third piece §4.19's one-file list is split into
// [D43]. `api/apk.uc` came back over the 300-line api ceiling of
// `packages/docs/layers.md#table:layers` in the T26 fix round - the round
// added the measured facts three refuter findings turned up, and
// `packages/docs/layers.md` says to split by behaviour rather than cut them.
// This is the behaviour that comes away cleanly and is the one worth naming:
// WHICH WORDS MAY ENTER AN apk ARGV is a different question from which
// commands are built (`api/apk.uc`), how one is run and re-run
// (`api/apk_run.uc`) and how much room there is for it (`api/apk_space.uc`).
// It is also the rule the header of `api/apk.uc` rests its whole "`apk
// upgrade` cannot be SPELLED" argument on, and a rule with one home has one
// writer. **Recorded as a deviation from §4.19's one-file list.**
//
// Nothing here touches OpenWrt: it is a regex, a length and a sentence. It
// lives under `bm/api/` rather than `bm/lib/` because it is one half of an api
// primitive's contract - `bm/lib/` is for helpers with no OpenWrt subject
// matter at all (§1.2), and "what apk will accept as a package name" is apk's.

// ------------------------------- THE THREE ANSWERS THIS FILE GIVES [api-answers]
//
// `packages/docs/layers.md#anchor:api-answers`. This file has TWO of the three
// and never the middle one, because nothing here asks the router anything:
//
//   a value    `validated()` answers the checked list, in order.
//   a refusal  `{ok:false, reason}` from `bm.lib.errors.refusal`, logged
//              through `err` as well as returned - `refuse()` below is the one
//              constructor. A list that is not a non-empty array, and a word
//              that is not a package name, are both this layer declining to
//              build an argv out of what it was handed: retrying refuses
//              again, and the fix is at the call.
//   `null`     NEVER, from anything here. There is no file to read and no bus
//              to be silent, so there is nothing this file could fail to
//              learn.
//
// AND `refuse()` USED TO ANSWER `null`, which is the whole of what changed.
// Every caller that reads it - `bm.api.apk`'s `add`, `del` and `installed` -
// tested `=== null` and now has to test `isRefusal()`; a refusal is an object,
// and an object where a list was expected is TRUTHY, so a `for (… in names)`
// past a stale test walks the refusal's own keys. The task's report carries
// the list. One of those call sites is not a refusal at all - `apk.installed`
// calls `refuse()` for an `apk list` that did not answer, which is
// api-answers' THIRD answer wearing this one's name - and it is named in the
// report rather than fixed here, because `bm/api/apk.uc` is not this task's
// file.

import { refusal } from 'bm.lib.errors';
import { err } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

// §4.19's item shape, and the length `bm.api.shell_argv`'s `WORD` will accept
// (1 leading character plus 120).
const ITEM = /^[A-Za-z0-9][A-Za-z0-9._+/-]*$/;
const ITEM_MAX = 121;

// THE SECOND DOOR'S SHAPE, and the whole of why there is a second door.
//
// `apk add` takes two kinds of operand: a package NAME out of the index, and
// a PATH to an archive on disk. `ITEM` above is the first kind and refuses
// the second on purpose - its `^[A-Za-z0-9]` is the only thing standing
// between a caller's string and an argv where `-u` would be an operand
// (`bm.api.shell_argv`'s `WORD` carries `-` in its first class and would
// render it happily). Every `apk add` this tree actually performs passes the
// second kind: an archive this router downloaded and hashed, or one out of
// its own rollback store.
//
// The choice this file's header posed - "widen `ITEM`, or add a second
// `addFiles()` door whose items are validated as paths" - is settled at T38
// as the second, by the design owner's rule that the api layer stays
// independent and single-feature (D142, `packages/docs/layers.md#
// anchor:api-independence`). Widening `ITEM` to accept a leading `/` would
// have made ONE validator answer for two kinds of operand, and the property
// that would have been lost is the one the header calls a construction rather
// than a promise: after the widening, `add()` accepts `/anything`, and
// nothing left in the file says a package name is not a path.
//
// WHAT THIS PATTERN REFUSES AND WHAT IT DOES NOT. It refuses an option (a
// leading `-` cannot follow the required `/`), a relative path, an empty
// segment, a name that is not an archive, and - with the `..` test in
// `validatedFiles` below, which a POSIX ERE cannot express as a negative
// lookahead - a traversal. It does NOT say where the file may live: an
// allowlist of roots would be a POLICY about which directories an update may
// install out of, and policy is the controller's. `bm/agent/ctl/stash.uc:
// 125-135` already states that division from the other side - "the
// PROVENANCE of `path` is the caller's to vouch for" - and the two callers
// vouch for theirs by construction, one from its own `mktemp -d` and one from
// `/etc/bm/packages/previous`.
const FILE_ITEM = /^[/][A-Za-z0-9][A-Za-z0-9._+/-]*\.apk$/;

// A path is longer than a package name and the same argv ceiling applies to
// both, so this is `ITEM_MAX` and not a second number: `WORD` accepts 121
// characters whatever the word means. `/etc/bm/packages/previous/` is 25 of
// them, which leaves 96 for an archive name - `SAFE_FILE`'s own bound is 64
// (`bm/agent/model/manifest.uc`), so the two agree with room left.
const FILE_MAX = ITEM_MAX;

/**
 * One refusal, said once, in the shape every function in `bm.api.apk`
 * answers with. `what` is the api function's own name, so the sentence in
 * `logread` reads `apk.add refused: …` whichever file produced it.
 *
 * `{ok:false, reason}` AND NOT `null` - api-answers' second answer, built by
 * `bm.lib.errors.refusal` so that `isRefusal()` recognises it without anybody
 * reading this file. The sentence is the `reason`: it names the word that was
 * refused and the shape a package name has, which is what an operator needs
 * and what a `null` could never carry.
 */
export function refuse(what, why) {
	err('apk.' + what + ' refused: ' + why);

	return refusal(why);
};

/**
 * Every item a package name, checked before an argv exists (§4.19). The
 * checked list, or a REFUSAL - never `null`, and never a shorter list.
 *
 * THE CHECK RUNS BEFORE ANY ARGV IS BUILT, which is what makes `api/apk.uc`'s
 * third point a construction rather than a promise: `bm.api.shell_argv`'s
 * `WORD` carries `-` in its first character class and would render `-u` or
 * `--upgrade` as an operand quite happily. `ITEM` beginning `^[A-Za-z0-9]` is
 * the only thing between a caller's string and that argv, and every
 * caller-supplied word in `bm.api.apk` - `add`'s and `del`'s lists, and
 * `installed`'s single name - comes through here.
 *
 * items ARE PACKAGE NAMES ONLY, AND TODAY'S INSTALLER PASSES FILE PATHS
 * [reported with T26, DECIDED AT T38]. §4.19 fixes `ITEM` as
 * `^[A-Za-z0-9][A-Za-z0-9._+/-]*$` and this enforces it, so `add()` refuses a
 * leading `/` - while every apk add this tree actually performs passes
 * absolute paths: the 2.5.0 `update.uc:429-431` pushed `<workdir>/<file>` and
 * `:530-537` pushed `/etc/bm/packages/previous/<file>` into
 * `[ 'apk', 'add', '--allow-untrusted', ... ]`. `WORD` accepts a leading `/`
 * and would build both; `ITEM` is the only thing refusing them, so the update
 * controller could not reach that door as written.
 *
 * The choice this paragraph posed - widen `ITEM`, or add a second
 * `addFiles()` door whose items are validated as paths - was taken as the
 * SECOND at T38 (D142), under the design owner's rule that the api layer
 * stays independent and single-feature. `validatedFiles` below is that
 * validator and `bm.api.apk.addFiles` is that door; `ITEM` did not move a
 * character, and the probe that pinned `add()` refusing a path still pins it.
 */
export function validated(what, items) {
	if (type(items) != 'array' || !length(items))
		return refuse(what, 'a package list is a non-empty array of package names, not ' + sprintf('%J', items));

	let out = [];

	for (let one in items) {
		if (type(one) != 'string' || length(one) > ITEM_MAX || !match(one, ITEM))
			return refuse(what, sprintf('%J is not a package name - a name is %J, which no option and no absolute path can be', one, ITEM));

		push(out, one);
	}

	return out;
};

/**
 * Every item an absolute path to an `.apk` on this router, checked before an
 * argv exists - the second door, for the operand kind `validated` above
 * refuses. Answers the list, or a refusal.
 *
 * THE `..` TEST IS SEPARATE AND HAS TO BE. `FILE_ITEM` allows `.` inside a
 * path because an archive name is full of them (`bm-agent_2.6.0-r1.apk`), so
 * the pattern alone accepts `/etc/bm/packages/previous/../../../x.apk`. POSIX
 * ERE has no negative lookahead - `\d`, `\s` and `(?!)` are all absent from
 * this dialect - so the segment rule is a second `match`, exactly the way
 * `bm/agent/model/snapshot_meta.uc:validId` writes the same rule for a
 * directory name.
 *
 * A REFUSAL NAMES THE WORD AND THE SHAPE, like its sibling, because an
 * operator reading `logread` needs to see which of a list of five was wrong.
 */
export function validatedFiles(what, items) {
	if (type(items) != 'array' || !length(items))
		return refuse(what, 'an archive list is a non-empty array of paths, not ' + sprintf('%J', items));

	let out = [];

	for (let one in items) {
		if (type(one) != 'string' || length(one) > FILE_MAX || !match(one, FILE_ITEM)) {
			return refuse(what, sprintf(
				'%J is not a path to an archive - a path is %J, which no option and no package name can be', one, FILE_ITEM));
		}

		if (match(one, /\.\./))
			return refuse(what, sprintf('%J walks out of the directory it names', one));

		push(out, one);
	}

	return out;
};
