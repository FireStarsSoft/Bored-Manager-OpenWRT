// What else Bored Manager has on this router, and what those packages can do.
//
// Two questions, both three-valued, and the second is built from the first.
// Ported from `bm/features.uc:50-66` (`list`) and `:72-86` (`provides`).
//
// THIS FILE DOES NOT READ THE DIRECTORY, which is the whole of what changed.
// The legacy file did its own `lsdir` + `readfile` + `json()` + skip-and-log
// (`bm/features.uc:14`, `:28-48`, `:50-63`); every line of that now lives once,
// behind the api door, at `bm/api/bm_tree.uc:217-281`. What is left here is the
// two judgements a controller owns: that an unread directory is not an empty
// one, and that a capability list built from an unread directory is not a list
// of nothing.
//
// The argument the legacy header made is unchanged and is not repeated here: a
// descriptor per package rather than a table the agent has to be taught, and a
// re-read on every call because `apk add` can land a feature five seconds
// before the module asks. Both now sit with the directory they are about -
// `bm/api/bm_tree.uc:68-93` for the first and `:10-17` for the second - and
// nothing in this file caches either.
//
// ONE KEY NEARLY LEFT THE WIRE AT THIS PORT, AND IT IS THE KIND THAT DOES.
// `bm/features.uc:47` returned each descriptor as the JSON parsed, so every
// key a package wrote in its own file reached `bm.agent info`.
// `bm_tree.features()` copies NAMED keys instead (`bm/api/bm_tree.uc:255-271`)
// and, until T37 read the two side by side, copied five of them:
// `{name, version, ubus, apiVersion, provides}`. All three shipped descriptors
// carry a sixth -
// `packages/bm-wanbind/files/usr/share/bm/features/bm-wanbind.json:10`,
// `packages/bm-pppoe-pool/files/usr/share/bm/features/bm-pppoe-pool.json:7`,
// `packages/luci-app-bm/root/usr/share/bm/features/luci-app-bm.json:7` - a
// `description`, one sentence naming what the package is for.
//
// NO CALLER READS IT, WHICH IS EXACTLY WHY IT WENT MISSING. The module
// rebuilds each entry from `name`, `version`, `apiVersion` and `provides` and
// drops the rest on the way in (`openwrt/main/probe/command.ts:342-357`,
// `openwrt/main/probe/types.ts:395`); `bm/capacity.uc:442-446` reads `name`
// and `version`; the contract pins only `features: "array"`
// (`packages/contract/bm.agent.json:42`). Nothing branched on it and no gate
// counted it, so it could disappear from a shipped reply and every check in
// this repo would stay green. What loses something is a PERSON reading
// `bmctl info --json`: three sentences explaining three package names.
//
// It is put back in `bm_tree.features()` (`bm/api/bm_tree.uc:269`) rather than
// re-read here, because the shape is that function's decision and a second
// reader of the same directory would disagree with it the first time either
// one changed. `packages/ci/probes/api-bm-tree.uc` asserts it now, so the
// third time is a red gate rather than a fourth reading.
//
// Two keys also APPEAR: `ubus` and `apiVersion` are now always present and are
// `null` where the descriptor omitted them - `{"name":...,"version":...}` is a
// real shape (`packages/ci/probes/api-bm-tree.uc:113`). The module coerces both
// (`openwrt/main/probe/command.ts:349-351`), so absent and null read the same
// there.
//
// EVERY `bm/<name>.uc:NN` BELOW NAMES A LINE OF THE 2.5.0 BODY, NOT OF WHAT IS
// AT THAT PATH NOW. `bm/features.uc` and the other flat files this one was
// ported from became SHIMS in the same task - a few dozen lines of re-export - so those
// line numbers resolve to nothing, or worse, to a line of the shim that says
// something else entirely. They are kept because a reader comparing the port
// against the release it came from needs to know WHERE in that file each
// decision sat, and `git show` is where the file itself is.
//
// No gate can see this: `check-docs.mjs` reads `packages/docs/` and nothing
// else, so a `file:line` in a `.uc` header is checked by nobody. It is said
// here once rather than left to be discovered - and it is the reason a
// citation into a file that is still LIVE was audited line by line at T37,
// while these were not.

import { featuresRead } from 'bm.api.bm_tree';
import { err } from 'bm.lib.log';

/**
 * The descriptors this process has already complained about, by file name.
 *
 * THE STATE THE API LAYER COULD NOT HOLD, AND THE WHOLE OF WHY IT IS HERE
 * (O76, closed at T38). `/usr/share/bm/features` is re-read on every call -
 * nothing caches it, deliberately, because `apk add` can land a feature five
 * seconds before the module asks - and `bm.agent info` carries the list, so
 * the app polling and a LuCI page loading each walk the directory again. One
 * stray `.json` left behind by a half-finished install therefore had
 * `bm/api/bm_tree.uc` writing an ERROR-LEVEL line about the same file for
 * ever, under whatever real fault an operator had opened `logread` to find;
 * the 2.5.0 reader wrote the same line at `debug` (`bm/features.uc:38`,
 * `:43`), which is invisible without `BM_DEBUG` and is why nobody had ever
 * seen one reported. Neither level is right. What is right is one line per
 * distinct file per process, and a process is a thing THIS layer has and the
 * api layer must not.
 *
 * AN OBJECT AND NOT AN ARRAY because the question asked of it is membership
 * by name and nothing ever walks it. It grows by one key per broken
 * descriptor and is never emptied: a daemon meeting a hundred distinct broken
 * files has a packaging emergency, not a memory leak, and `bmctl` is a
 * process that lives for a second.
 *
 * A RELOAD DOES NOT CLEAR IT, and that is deliberate rather than overlooked.
 * `bm.agent reload` re-reads config; it does not restart the process, and a
 * file that is still broken after a reload has not become news again. What
 * clears it is a restart, which is also what a person does after fixing the
 * install that left the file.
 */
let announced = {};

/**
 * Every installed feature's descriptor, sorted by the name it gives itself -
 * or `null` when `/usr/share/bm/features` would not open.
 *
 * `[]` WAS THE BUG AND IS THE ONLY REASON THIS FUNCTION EXISTS.
 * `bm/features.uc:51-53` answered `[]` for a directory `lsdir` would not read,
 * so a Makefile that dropped an `$(INSTALL_DIR)` line, a permission accident, a
 * half-unpacked upgrade - every one of them reported a router with no Bored
 * Manager packages at all, on a box that may have three, and `bm/agent.uc:93`
 * put that straight into `bm.agent info` for an operator and the module both.
 * `bm_tree.features()` answers `null` for it and writes one line to `logread`
 * (`bm/api/bm_tree.uc:220-224`); the argument is spelled out at
 * `bm/api/bm_tree.uc:295-302` and again for `keys()` at `:355-362`, and the
 * behaviour is pinned at `packages/ci/probes/api-bm-tree.uc:78-79`. An empty
 * directory is still `[]`, and still means what it says: a router with no
 * feature packages on it.
 *
 * Nothing is done to the answer on the way through, and each of the three
 * things NOT done here was checked:
 *
 *   Not sorted again. `bm/api/bm_tree.uc:278` already sorts by the descriptor's
 *   own `name` rather than by file name, which is a different order and is
 *   pinned as such (`packages/ci/probes/api-bm-tree.uc:124-125`). A second
 *   `sort()` here would be one more comparator to keep in step with that one.
 *
 *   Not copied. `sort()` mutates in place and hands back the same array
 *   (`ucode-src/lib.c:1555`, `:1566`), so an array borrowed from below is worth
 *   worrying about - but nothing here sorts, and `bm_tree.features()` builds a
 *   fresh array on every call and caches none of it (`bm/api/bm_tree.uc:226`,
 *   and the header's no-cache paragraph at `:10-17`). A copy would buy nothing
 *   and would say, falsely, that somebody below is holding this.
 *
 *   Not logged again for the UNREADABLE DIRECTORY. That one line is already
 *   written at `bm/api/bm_tree.uc:220`, where the `listDir` that failed is,
 *   and two lines in `logread` for one failure is what
 *   `bm/api/fs_write.uc:39-43` declines to do for the same reason. The
 *   SKIPPED-DESCRIPTOR lines are the opposite case and are written here - see
 *   `announced` above.
 */
export function list() {
	let read = featuresRead();

	if (read === null)
		return null;

	// ONE LINE PER BROKEN FILE PER PROCESS. `err` and not `debug`, because a
	// descriptor a package installed and this router cannot read is a
	// packaging fault somebody has to fix and the whole point of O76 was that
	// `debug` had hidden four releases' worth of them. The dedupe is what
	// makes the level affordable.
	for (let name in read.skipped) {
		if (announced[name] !== true) {
			announced[name] = true;

			err('features: ignoring ' + name + ' - it does not parse, or it does not name itself;' +
				' this is said once per file while this process runs');
		}
	}

	return read.entries;
};

/**
 * The capability fold, over a list a caller already has.
 *
 * SPLIT OUT SO ONE CALLER CAN WALK THE DIRECTORY ONCE. `bm.agent info` wants
 * both answers in one reply, and with `provides()` doing its own read that
 * reply cost TWO listings of `/usr/share/bm/features` and, on a router whose
 * directory will not open, TWO `err` lines per poll for one fault - measured
 * by `packages/ci/probes/agent/ctl_info.uc`, which counted four where it
 * expected two. Nothing caches (the header says why), so the only way to pay
 * once is for the caller to hold the list.
 *
 * PURE, and deliberately so: arrays in, array out, no api call. It could sit
 * in a model, and it is here because `provides()` below is its only other
 * caller and a model file for one fold nobody else reaches is a file.
 *
 * `null` IN, `null` OUT - the same rule `provides()` below states in full.
 */
export function capabilities(entries) {
	// `type(...) != 'array'`, NOT `=== null`, BECAUSE THIS IS EXPORTED NOW.
	// The null guard used to sit inline inside `provides()`, where the only
	// argument was `treeFeatures()`'s own array-or-null. Splitting the fold
	// out made it an entry point anything may call, and a refusal
	// (`{ok:false, reason}`) is an object: `for (let entry in <object>)` walks
	// its VALUES, and the inner loop then indexes `.provides` on a bool. Not
	// reachable from `info()` or from `provides()` below - both pass
	// array-or-null - so this is a fence rather than a fix, put up in the same
	// breath as the export by the probe agent that noticed the widening.
	if (type(entries) != 'array')
		return null;

	let out = [];

	for (let entry in entries) {
		if (type(entry) != 'object')
			continue;

		for (let name in entry.provides) {
			if (type(name) == 'string' && index(out, name) < 0)
				push(out, name);
		}
	}

	return sort(out);
};

/**
 * The flat set of capability names every installed feature claims, sorted - or
 * `null` when the directory would not open.
 *
 * `provides` rather than package names because the module branches on these
 * (module 3.6.0's own readiness rows did, and 3.7.0 reads this verb's
 * projection instead), so a capability can move between
 * packages later without the module having to learn the new arrangement
 * (`bm/features.uc:68-71`, kept).
 *
 * `null` IN, `null` OUT. A capability list that could not be read is not "this
 * router can do nothing" - the first sends somebody to look at the router, the
 * second sends the module down a fallback path and tells an operator the
 * features they installed are absent. The legacy could not tell them apart
 * because `list()` never answered `null` (`bm/features.uc:52-53`), so
 * `provides()` folded an unreadable directory into `[]` two frames from where
 * anyone could see it happen. Nothing here folds it back.
 *
 * WHAT THE LEGACY LOOP AT `bm/features.uc:79-81` ACTUALLY DID: it worked, and
 * it is repeated here almost verbatim because it reads like a bug that it is
 * not. A single-variable `for (let x in array)` binds the ITEM in ucode, not
 * the index - `uc_vm_array_iterator_next` pushes the index only for `I_NEXTKV`,
 * which is the two-variable form, and pushes the value in every case
 * (`ucode-src/vm.c:2410-2413`). So `name` is `'binding'`, `type(name) ==
 * 'string'` passes, and `index(out, name)` is a search for that VALUE returning
 * its first position or `-1` (`ucode-src/lib.c:421-429`), comparing two strings
 * by content (`:4856`). The dedupe was real. Read with JavaScript's semantics
 * `name` would be `0`, the type test would reject every entry, and `provides()`
 * would answer `[]` on every router - and the "fix" that reading suggests,
 * indexing `entry.provides[name]`, is what would break it. The same fact holds
 * up `bm/features.uc:56` and `bm/api/bm_tree.uc:228`.
 *
 * `index(out, name) < 0` is kept over `!(name in out)` - which says the same
 * thing, `in` being membership on an array - so that the only difference a
 * reviewer has to check inside this loop is the `null` guard above it.
 *
 * The legacy's `type(entry.provides) != 'array'` guard (`bm/features.uc:76-77`)
 * is gone: `bm/api/bm_tree.uc:270` already normalises a missing or malformed
 * `provides` to `[]`, so the guard cannot fire any more. The test on each
 * ELEMENT stays, because nothing normalises what is INSIDE the array and
 * `{"provides":[3]}` is a file a half-finished install can leave behind.
 *
 * `sort()` is in place, and here that is safe in one direction only. `out` is
 * this function's own array, built by the loop, so sorting it reorders nothing
 * anybody else holds; the default comparator is `strcmp` on strings
 * (`ucode-src/lib.c:1431`), which is what the bare `sort()` at
 * `bm/features.uc:85` did too. No descriptor's own `provides` is ever sorted:
 * those arrays belong to the entries `bm_tree` just built, `bm/agent.uc:93`
 * puts them on the wire in the same reply this call feeds, and reordering one
 * would silently change what a package said about itself between the two halves
 * of one answer.
 */
export function provides() {
	return capabilities(list());
};
