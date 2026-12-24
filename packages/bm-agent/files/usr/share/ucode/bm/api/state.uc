// What the agent decides about itself, on disk. §4.3.
//
// Two kinds of data live on this router and they are deliberately kept apart,
// which is `bm/state.uc:1-19`'s reasoning and is unchanged here:
//
//   /etc/config/bm_*   what a person edits. Declared as apk conffiles, so an
//                      update leaves their edits alone.
//   /etc/bm/           what the agent decides. Shipped by no package, so apk
//                      neither writes it nor removes it, and an update cannot
//                      roll it back to a fresh install's idea of it.
//
// Both are under `/etc`, which on OpenWrt is in the overlay and therefore
// survives a reboot. `/etc/bm` is 0700 because state grows: the snapshots that
// land beside it hold a router's whole network configuration, and a
// world-readable copy of that is worse than not having one. Each state file is
// 0600 for the same reason.
//
// SEMANTICS UNCHANGED FROM `bm/state.uc`, including the one that reads like a
// bug and is not: absent and unparseable are the SAME answer, null. The only
// correct response to either is to write a fresh value, so a caller branching
// on the difference would be choosing between two ways of doing one thing; the
// difference is logged instead (`state.uc:52-58`).
//
// WHAT IS NEW is the name check. `read('../../etc/passwd')` used to build a
// path and hand it to `readfile`; §4.3 fixed the shape at `^[a-z0-9-]{1,48}$`,
// T67 widened it to `^[A-Za-z0-9_-]{1,48}$` (O110, below), and this refuses
// anything else before a path exists to traverse.
//
// AND A REFUSED NAME IS NOT `null`, WHICH IS THE SECOND THING THAT IS NEW.
// `packages/docs/layers.md#anchor:api-answers`: a value, a refusal
// (`{ok:false, reason}`, `bm.lib.errors`), or `null` meaning THE SYSTEM DID
// NOT ANSWER. Those last two want opposite responses and this module used to
// hand out one value for both - `read('Home_1')` answered `null` before T67
// widened `NAME`, exactly what a router that has never written that name
// answers, so a caller wrote a fresh value under a name this module will never
// read back and did it again on every scan. A name outside `NAME` is
// `{ok:false, reason:'bad-state-name'}` now, and the note below about UCI
// section names is the reason that path was not hypothetical.
//
//   `read`    the value; a refusal for a name outside `NAME`; `null` for a
//             file that is absent or will not parse.
//   `write`   `true`; a refusal for the name; `false` for a write that did not
//             land, with the reason in `logread`.
//   `remove`  `true`/`false`; a refusal for the name.
//   `list`    the names; `null` for a directory that would not list. NEVER
//             `[]` for that - see `list` itself.
//   `ensure`  `true`/`false`.
//
// The atomic write itself is `api/fs.writeJson` - a temporary beside the
// target, `chmod`, `rename` - and its read-back is what turns "the write
// returned" into "the file is there and is the right size" (§4's third
// convention). One writer per state name: `guard.json` and `update.json` are
// written by bm-agent alone (§5.5).

import { isOk, isRefusal, reasonOf, refusal } from 'bm.lib.errors';
import { debug, err } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';
import { listDir, mkdirp, readJson, unlink, writeJson } from 'bm.api.fs';

/**
 * Everything this agent decides about itself, under one directory - the header
 * above is why that directory is `/etc/bm` and why it is 0700. Every consumer
 * outside this file extends it with a subdirectory rather than writing a file
 * into it: `bm/update.uc:33` builds
 * `STORE = ROOT + '/packages'` and `bm/snapshot.uc:23` builds
 * `DIR = ROOT + '/snapshots'`, both reaching this constant through the shim
 * that re-exports it unchanged (`bm/state.uc:71`).
 *
 * WHO CREATES IT. `ensure()` (`:146-148`) does, as a side effect of creating
 * `DIR`: it calls `mkdirp(DIR, MODE)`, and `mkdirp` walks the path from `/` and
 * creates each missing component at the mode it was handed
 * (`api/fs_write.uc:125-157`), so `/etc/bm` is made at 0700 by the same call and
 * there is no separate `mkdir` for it in this file. The shim's kept `ensure`
 * (`bm/state.uc:98-100`) reaches these two directories by two `stat`-then-
 * `mkdir(path, 0o700)` calls instead (`bm/state.uc:74-89`), and the routes are
 * not interchangeable: the note at `bm/state.uc:91-97` records that on a store
 * where `/` or `/etc` is absent, `mkdirp` creates them and answers true where
 * those two calls create exactly `/etc/bm` and `/etc/bm/state` and answer
 * false.
 *
 * `MODE` (`:134`) is passed to `mkdirp` explicitly even though 0700 is also
 * `mkdirp`'s own default (`api/fs_write.uc:50`). That keeps the number in this
 * file, where a tooth can flip it: `packages/ci/teeth/api-state-tree.json:18-25`
 * rewrites it to 0o755 and names `packages/ci/probes/api-state.uc:49` - the
 * 0700 check on `/etc/bm` - as what must red. THIS constant's own literal is
 * pinned separately, at `packages/ci/probes/api-state.uc:45`.
 *
 * NOT THE ONLY SPELLING. `api/bm_tree.uc:181` and `:204` write
 * `/etc/bm/snapshots` and `/etc/bm/packages` out as literals rather than
 * deriving them from here - with this line they are the only three `/etc/bm`
 * strings in package code - so changing this constant alone would not move
 * those two. Their headers do name the derivation they mirror
 * (`api/bm_tree.uc:166`, `:187`).
 */
export const ROOT = '/etc/bm';

/**
 * The one directory this module reads or writes in, and the only path any
 * function here builds on: `pathOf` is `DIR + '/' + name + '.json'` (`api/state.uc:174`)
 * and `list` is `listDir(DIR, null)` (`:275`). Nothing else in this file names
 * a path, which is what makes a single name check enough - see below.
 *
 * A subdirectory of `ROOT` rather than `ROOT` itself, because `ROOT` has
 * siblings: `bm/update.uc:33` keeps the .apk set in `/etc/bm/packages` and
 * `bm/snapshot.uc:23` keeps snapshots in `/etc/bm/snapshots`. Holding the state
 * files one level below is what lets `list` (`:262-278`) treat "every `*.json`
 * in this directory" as "every state name on this router" without having to
 * know what else a later feature parks under `ROOT`. This is the path `ensure()`
 * actually hands to `mkdirp`; `ROOT` is created on the way to it, which is why
 * the mode argument is described up there and not here. The files that land in
 * this directory are 0600 (`:135`) - a number the header above, not `ROOT`'s,
 * is the reasoning for.
 *
 * A NAME IS A BASENAME, NEVER A PATH. `pathOf` refuses any name outside
 * `NAME` (`^[A-Za-z0-9_-]{1,48}$`) before it builds the path, so no caller's
 * string can name a file outside this directory: none of those characters is
 * a path separator or a dot, and `..` cannot be spelled without one.
 *
 * AND THAT FILTER REACHES BACK INTO UCI (O47, D66, O110). An instance's state
 * file name is built out of a UCI section name - `bm/wanbind/model/engine.uc`'s
 * `stateName()` is `'wanbind-' + instance.id` - and a UCI section name is
 * `[A-Za-z0-9_]` (`bm/lib/uci_values.uc`'s `uciName`). Until T67 `NAME` was
 * `^[a-z0-9-]{1,48}$`, so `Home_1` - and every `bmi_...` id the app generates -
 * was a legal section whose state file this refused, which is why bm-wanbind
 * kept reading and writing through the unfiltered `bm/state.uc` shim. T67
 * widened `NAME` to UCI's own alphabet plus the hyphen the `wanbind-` prefix
 * carries, and the shim went: widening by a letter class adds no character
 * that can reach outside `DIR`. `8 + 32 = 40` still fits inside the 48 for
 * every name `bm/wanbind/model/bind_plan.uc`'s `INSTANCE_NAME` lets a caller
 * create. So this constant, together with `NAME`, is a constraint on another
 * package's input validation and not only on its own.
 *
 * The literal is pinned at `packages/ci/probes/api-state.uc:46`, and
 * `packages/ci/teeth/api-state-tree.json:34-41` moves it to `/etc/bm/states` to
 * check that the probe notices.
 */
export const DIR = ROOT + '/state';

const MODE = 0o700;
const FILE_MODE = 0o600;

const NAME = /^[A-Za-z0-9_-]{1,48}$/;

/** Both directories, at 0700. True or false. `mkdirp` walks every missing
 * component, so one call covers `ROOT` as well as `DIR`, and it re-`stat`s
 * each one rather than believing a failed `mkdir` (`api/fs_write.uc`) - racing
 * another writer is expected on a router where two daemons start together.
 * `mkdirp` also refuses a path that is not absolute, which `DIR` is by
 * construction, so that road is unreachable from here and the answer is a
 * plain boolean. */
export function ensure() {
	return mkdirp(DIR, MODE);
};

/**
 * The file a name refers to, or the refusal that name earns.
 *
 * The refusal is here, on the one line that builds a path out of a caller's
 * string, rather than at each of the four exported functions - and it is
 * `{ok:false, reason}` rather than the `null` it used to be, so that every
 * caller of `read` can tell "you asked with a name this module will not take"
 * from "there is no such state on this router". Both are things a controller
 * meets on a fresh install; only one of them is fixed by writing a value.
 *
 * The sentence in `logread` is unchanged, because `packages/ci/probes/
 * api-state.uc` reads it by name.
 */
function pathOf(what, name) {
	if (type(name) != 'string' || !match(name, NAME)) {
		err('state.' + what + ' refused: a state name is ' + sprintf('%J', NAME) + ', not ' + sprintf('%J', name));

		return refusal('bad-state-name', { name: sprintf('%J', name) });
	}

	return DIR + '/' + name + '.json';
}

/** The value; a refusal for a name this module will not take; null for "this
 * router has no usable one" - see the header. */
export function read(name) {
	let path = pathOf('read', name);

	return isRefusal(path) ? path : readJson(path);
};

/**
 * The value, written where a power cut cannot leave half of it. True; a
 * refusal for a name; false for a write that did not land.
 *
 * `writeJson` answers `{ok, readBack}` and this answers the bool §4.3 asks
 * for, because every caller branches on true/false - the legacy `bm.state.write`
 * did too - and a controller that wants the read-back can call `api/fs` itself. A
 * refusal is logged with its reason rather than swallowed: "the state did not
 * save" with nothing in `logread` is the shape of a bug report nobody can act
 * on.
 *
 * THE NAME'S REFUSAL IS HANDED BACK, THE WRITE'S IS NOT, and the difference is
 * the one §4 draws. A name outside `NAME` is this module declining, and the
 * caller has to change what it asked for; `writeJson`'s refusals are a write
 * that reached the disk and did not land, which is the boolean "no, it is not
 * saved" plus a line naming the reason. Turning the second into a returned
 * refusal would change what `bm/wanbind/ctl/engine.uc`'s `persist()` reads, and
 * §4.3 asks for a bool.
 *
 * `ensure()` IS TESTED AGAINST `true`, not for truthiness, and it now says so
 * when it fails. `/etc/bm/state` that cannot be made is every state write on
 * this router failing from here on; it used to answer `false` with `logread`
 * carrying only `mkdirp`'s own line about one component.
 */
export function write(name, value) {
	let path = pathOf('write', name);

	if (isRefusal(path))
		return path;

	if (ensure() !== true) {
		err('state.write: ' + DIR + ' is not there and could not be made; nothing was written');

		return false;
	}

	let answer = writeJson(path, value, FILE_MODE);

	if (!isOk(answer)) {
		err('state.write: cannot replace ' + path + ' - ' + reasonOf(answer));

		return false;
	}

	debug('wrote state/' + name + '.json');

	return true;
};

/** `true` when the record is gone because this call removed it, `false` when
 * it was not there or would not go, and a refusal for a name this module will
 * not take - the one answer that is NOT "there was nothing to remove".
 *
 * The first clause used to read "Gone, or it was not there - false either
 * way", copied from `api/fs_write.unlink`'s docstring, which said the same
 * thing and was wrong in the same direction: a removal that WORKED answers
 * `true`. `bm/agent/ctl/guard.uc` is the caller that needs it - a `guard.json`
 * still on disk after `remove()` is a countdown that will fire a second time -
 * and the four legacy sites it was ported from all discarded the answer.
 * Corrected at T37, in both files. */
export function remove(name) {
	let path = pathOf('remove', name);

	return isRefusal(path) ? path : unlink(path);
};

/**
 * Every state name on this router, sorted - or `null` for a directory that
 * would not list.
 *
 * IT USED TO ANSWER `[]` FOR THAT, and it is the exact mistake
 * `packages/docs/layers.md#anchor:api-answers` names in the words of the bug
 * that produced it: "an unreadable state directory then reads as 'this router
 * has no sticky choices', and the caller re-allocates". `listDir` answers `[]`
 * for a directory that is there and holds nothing and `null` only for one
 * `opendir` refused (`ucode-src/lib/fs.c:2411-2412` against `:2414`), so the two findings
 * arrive here already separated - and were then flattened back into one on
 * this line.
 *
 * THE PRICE IS THAT A FRESH INSTALL ALSO READS `null`, because `/etc/bm/state`
 * is not there until the first `write` makes it, and `lsdir` cannot tell a
 * caller which of the two it met. That is the honest answer rather than the
 * convenient one: "I could not read the state directory" is true on a fresh
 * router, and a caller that means "treat no answer as nothing yet" writes
 * `?? []` at ITS OWN call site, where the decision belongs and is visible.
 * The alternative - an `exists(DIR)` here, `[]` for absent and `null` for
 * unreadable - was not taken, because it puts a second syscall on the path and
 * still guesses when the directory disappears between the two calls.
 */
export function list() {
	let names = listDir(DIR, null);

	if (names === null)
		return null;

	let out = [];

	for (let name in names) {
		let found = match(name, /^(.+)\.json$/);

		if (found)
			push(out, found[1]);
	}

	return sort(out);
};
