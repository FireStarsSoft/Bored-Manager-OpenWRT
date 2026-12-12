// Taking a copy of the router's network configuration, and giving one back:
// the READS and the WRITES of a snapshot, and nothing else.
//
// What a snapshot IS - which uci packages it covers, which ids are legal, what
// a reason is called once it is a directory name, which snapshots stop being
// kept and the order a person reads them in - is
// `bm.agent.model.snapshot_meta`, moved there whole at T36. Nothing in this
// file may re-derive one of those: a rule that can only be reached by opening a
// directory can only be checked by opening a directory
// (`agent/model/snapshot_meta.uc:6-17`). This file opens the directories.
//
// Deliberately not `sysupgrade -b`. That is a backup of the whole of /etc, it
// takes seconds and megabytes, and restoring it is a different operation with
// different consequences - it would put back an SSH key, a hostname and a
// wireless password along with the one interface somebody meant to undo. What
// is here is the text of the packages this module writes to, which is small,
// diffable, and restorable in isolation. `bm/snapshot.uc:1-9`, unchanged.
//
// THE RULE AND ROUTE CAPTURES ARE NOT RESTORED. They are read back by a person
// working out what changed: a rule is derived from the configuration, so
// putting the configuration back and reloading is what actually restores them,
// and importing a rule table directly would leave the router in a state no
// configuration file describes. `bm/snapshot.uc:11-15`, unchanged, and it is
// the reason `bundle()` leaves both files out and the reason a failure to write
// either of them does not fail a snapshot.
//
// WHAT CHANGED FROM `bm/snapshot.uc`, all of it deliberate:
//
//   1. Every read and write goes through `bm.api.fs`. No `popen`, no `writefile`,
//      no `lsdir`, no hand-rolled `removeTree`. The three answers a door there
//      may give - a VALUE, a REFUSAL, or `null` for "the system did not answer"
//      - are `api/fs.uc:15-34`, and this file tests for them by shape rather
//      than by truthiness: `mkdirp` and `rmdirTree` answer true, false OR a
//      refusal, and `!refusalObject` is FALSE, so `if (!mkdirp(p))` reads a
//      refused call as a successful one. Every such test below is `!== true`.
//   2. `uci export <pkg>` is `bm.api.uci_text.exportPackage`, which has three
//      answers where the shelled `run()` had two. See `take()`.
//   3. `rules.txt` and `routes.txt` are rendered from `bm.api.rtnl` rather than
//      shelled out to `ip` (D133, O74). Their FORMAT changes with them, and
//      that is accepted: nothing reads them but a person.
//   4. A refusal's `reason` is a SLUG and the sentence travels beside it in
//      `detail` and in `logread` (`bm/lib/errors.uc:53-64`,
//      `api/board.uc:148`'s spelling). `bm/snapshot.uc` put English sentences
//      in `reason`, and `bmctl` printed them (`bm/cliconfig.uc:72-74`); every
//      one of those sentences is kept, in `detail`.
//   5. Snapshot files are written 0600 rather than at whatever procd's umask
//      allowed. A `bm_pppoe` export carries the ISP password in cleartext, the
//      0700 directory was already the only fence (`api/fs_write.uc:246-250`),
//      and `fs.writeJson`'s own default is 0600 (`api/fs_write.uc:398-403`), so
//      `meta.json` moved whatever this file did.
//
// WHAT IS STILL A SHELL. `exportPackage` reaches `uci export` through
// `api/shell`, and neither that call nor the import on the way back is bounded
// inside a daemon (`api/uci_text.uc:99-115`). Nothing here can close that; it
// is named so the next reader does not think this port did.
//
// EVERY `bm/<name>.uc:NN` BELOW NAMES A LINE OF THE 2.5.0 BODY, NOT OF WHAT IS
// AT THAT PATH NOW. `bm/snapshot.uc` and the other flat files this one was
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

import { CONFIG_SCHEMA, RELEASE } from 'bm.version';
import { SNAPSHOTS_DIR } from 'bm.api.bm_tree';
import { allRules, routes } from 'bm.api.rtnl';
import { debug, err, notice } from 'bm.lib.log';
import { exportPackage } from 'bm.api.uci_text';
import { isOk, isRefusal, ok, reasonOf, refusal } from 'bm.lib.errors';
import { routesText, rulesText } from 'bm.agent.model.rtnl_text';
import {
	exists, isDir, listDir, mkdirp, readJson, readText, rmdirTree, stat,
	writeAtomic, writeJson
} from 'bm.api.fs';
// `shape` rather than `meta`, because this file exports a `meta(id)` that reads
// a snapshot's meta.json off the disk - a different thing from the rules about
// what a snapshot is, which is what the model holds. `bm/snapshot.uc:22-25`.
import * as shape from 'bm.agent.model.snapshot_meta';

/**
 * Where the snapshots are.
 *
 * `api/bm_tree.uc:181` spells `/etc/bm/snapshots` out in full;
 * `bm/snapshot.uc:27` built the same string as `ROOT + '/snapshots'`, and
 * `bm/state.uc:71` forwards that `ROOT` to `api/state.uc:94`, which is
 * `/etc/bm`. THE TWO STRINGS ARE IDENTICAL - `/etc/bm` + `/snapshots` against
 * `/etc/bm/snapshots` - so no snapshot moves and no upgrade has anything to do.
 * §4.4 is where the layout is named rather than remembered
 * (`api/bm_tree.uc:169-170`), which is why the constant comes from there and
 * not from a concatenation here.
 */
export const DIR = SNAPSHOTS_DIR;

/**
 * The UCI packages a snapshot covers, and the allowlist every name that reaches
 * a shell is checked against. The list and the argument for it are
 * `agent/model/snapshot_meta.uc:50-60`; this name is what `bm.restore` and
 * `bmctl` import.
 *
 * IT IS A LIVE ARRAY AND NOT A GUARANTEE. ucode has no `freeze` and `const`
 * binds the name, not the contents, so `push(snapshot.PACKAGES, 'wireless')`
 * from any module in the process grows it - the reading `api/uci_text.uc:24-32`
 * arrived at, which is why THAT file keeps its six private and hands back a
 * copy. This export is re-exported unchanged because two callers already import
 * it by this name; the fence that actually holds is `api/uci_text.exportPackage`
 * refusing a name outside its own private six before a builder is asked for an
 * argv (`api/uci_text.uc:34-42`, `:454-457`).
 *
 * A COPY OF THE MODEL'S COPY, so the two exported arrays are independent of
 * each other and both are independent of the private list `known()` reads
 * (`bm/agent/model/snapshot_meta.uc`). Binding the model's array straight
 * through would have made `push(snapshot.PACKAGES, 'wireless')` and
 * `push(shape.PACKAGES, 'wireless')` the same statement. The walk inside
 * `take()` reads `shape.PACKAGES` rather than this name for the same reason a
 * caller's array is not the one a loop trusts.
 */
export const PACKAGES = [ ...shape.PACKAGES ];

/** The one snapshot that is never pruned and never deleted.
 * `agent/model/snapshot_meta.uc:70`. */
export const BASELINE = shape.BASELINE;

// 0700 on every directory and 0600 on every file: see change 5 in the header.
const DIR_MODE = 0o700;
const FILE_MODE = 0o600;

/**
 * How many levels of directory `sizeOf` walks before it stops adding.
 *
 * §4.2's number, for §4.2's reason: `fs.rmdirTree` bounds its own walk at 4
 * because `/etc/bm/snapshots/<id>/<file>` is three (`api/fs_temp.uc:56-59`).
 * The measurement below has to agree with the removal, or the pruner subtracts
 * a size the deletion did not free. A bound at all is needed because `fs.stat`
 * FOLLOWS symlinks (`api/fs.uc:281-289`), so a link to a parent directory is a
 * loop, and this walk - unlike `rmdirTree`'s - is not allowed to be the thing
 * that discovers it.
 */
const SIZE_DEPTH = 4;

/**
 * One refusal, said once: the slug a caller branches on, the sentence an
 * operator reads in `logread`, and the same sentence in `detail` for a view.
 * `api/fs.uc:95-99`'s shape, `api/board.uc:148`'s `detail`.
 */
function refuse(reason, why, extra) {
	let out = (type(extra) == 'object') ? { ...extra } : {};

	// After the spread, so a caller's key can never take the sentence's place.
	out.detail = why;

	err('snapshot: ' + why);

	return refusal(reason, out);
}

/**
 * A snapshot's directory, or `null` for an id that may not become one.
 *
 * THE CHECK IS ON THE LINE THAT BUILDS THE PATH, and this function exists so
 * that there is no other line that builds one. `bm/snapshot.uc:121-140` gives
 * the whole argument: an id arrives from `ubus call bm.agent config_delete` and
 * from `bmctl config restore`, both of which hand it straight through, so
 * without this `../state` reaches the tree remover as a root and `./baseline`
 * walks past the one refusal in `remove()` that the whole safety net rests on -
 * and the LuCI app grants config_delete to a web session, which is the shortest
 * route to it. The RULE moved to `agent/model/snapshot_meta.uc:133-140` at T36,
 * where it has a probe that needs no filesystem; moving the rule did not move
 * the place it has to be called, because an allowlist two files away is not a
 * guarantee.
 *
 * `api/fs.rmdirTree` fences its own root against `/etc/bm` and `/tmp/bm-*`
 * (`api/fs_temp.uc:230-235`), and that is a second fence rather than a reason
 * to drop this one: it would still walk `/etc/bm/state`, which `../state`
 * resolves to and which is not a snapshot.
 */
function pathOf(id) {
	return shape.validId(id) ? (DIR + '/' + id) : null;
}

/**
 * How many bytes a directory holds, following the same tree `rmdirTree` would
 * remove.
 *
 * `bm/snapshot.uc:101-119` unchanged in arithmetic; what changed is the door
 * (`fs.listDir`/`fs.stat`) and the bound. A `null` from `listDir` is a
 * directory that would not open, which `api/fs.uc:337-346` insists is not `[]`
 * - and here it becomes 0 anyway, because the answer feeds a BUDGET and a
 * budget that cannot be measured must not evict anything. Under-reporting the
 * size keeps snapshots; over-reporting deletes them.
 */
function sizeOf(path, depth) {
	let names = listDir(path, null);

	if (type(names) != 'array')
		return 0;

	let total = 0;

	for (let name in names) {
		let child = path + '/' + name;
		let info = stat(child);

		// `stat` refuses only a path that is not a string, which `child` cannot
		// be; the guard is here because a refusal IS an object and would
		// otherwise reach `info.type` as a fact about the disk.
		if (isRefusal(info) || type(info) != 'object')
			continue;

		if (info.type == 'directory') {
			if (depth > 0)
				total += sizeOf(child, depth - 1);

			continue;
		}

		total += (type(info.size) == 'int') ? info.size : 0;
	}

	return total;
}

/** Whether `name` is a UCI package this project will read or write.
 * `agent/model/snapshot_meta.uc:64-66`. */
export function known(name) {
	return shape.known(name);
};

/**
 * One snapshot's `meta.json`, or null.
 *
 * `fs.readJson` folds "absent" and "unparseable" into one null and writes the
 * `logread` line for the second (`api/fs.uc:182-211`), which is what
 * `bm/snapshot.uc:150-156`'s silent `try`/`catch` did without the line.
 */
export function meta(id) {
	let path = pathOf(id);

	if (path === null)
		return null;

	let value = readJson(path + '/meta.json');

	return (isRefusal(value) || type(value) != 'object') ? null : value;
};

/**
 * Every snapshot on this router, in the order a person reads them.
 *
 * THE ORDER IS THE MODEL'S. `agent/model/snapshot_meta.uc:368-394` sorts a COPY
 * and holds the two halves of the rule - newest first, because the one somebody
 * wants is almost always the last one taken, and the baseline last however old
 * it is. Nothing here re-derives either half.
 *
 * The per-row defaults are `bm/snapshot.uc:173-181` unchanged, and the `at: 0`
 * for a snapshot whose meta.json will not read is load-bearing rather than
 * tidy: `agent/model/snapshot_meta.uc:213-215` prunes it first on purpose,
 * which is the right answer for a directory nothing can say anything about.
 *
 * A NAME THE MODEL WOULD NOT TAKE AS AN ID IS SKIPPED, which `bm/snapshot.uc`
 * did not do. It costs nothing: `prunePlan` already spares such a row
 * (`agent/model/snapshot_meta.uc:450`) and `remove()` already refuses it, so it
 * was a row a person could see and nothing could act on. It is logged, so it is
 * still findable. `lsdir` never yields `.` or `..`
 * (`ucode-src/lib/fs.c:2417`), so this fires only on something somebody put
 * there by hand.
 *
 * A `null` FROM `listDir` BECOMES `[]`, which is the fold `api/fs.uc:337-346`
 * warns about, and it is here because the pinned signature at T37 is "-> array"
 * for three callers that index it immediately. The line in `logread` is what
 * separates it from an empty store until the answer can be widened; the view
 * that could render the difference arrives at T42 (`packages/docs/architecture.md`)
 * [open item].
 */
export function list() {
	let names = listDir(DIR, null);

	if (type(names) != 'array') {
		err('snapshot: ' + DIR + ' would not open, so this router is reporting no snapshots rather than none being there');

		return [];
	}

	let out = [];

	for (let name in names) {
		let path = pathOf(name);

		if (path === null) {
			debug('ignoring ' + DIR + '/' + name + ': not a name this writes');

			continue;
		}

		if (!isDir(path))
			continue;

		let entry = meta(name);

		push(out, {
			id: name,
			at: (entry && type(entry.at) == 'int') ? entry.at : 0,
			reason: (entry && type(entry.reason) == 'string') ? entry.reason : 'unknown',
			release: (entry && type(entry.release) == 'string') ? entry.release : '',
			schema: (entry && type(entry.schema) == 'int') ? entry.schema : 0,
			baseline: name == BASELINE,
			packages: (entry && type(entry.packages) == 'array') ? entry.packages : [],
			size: sizeOf(path, SIZE_DEPTH)
		});
	}

	return shape.sortForList(out);
};

/**
 * Delete what the model says to stop keeping. It decides; this removes.
 *
 * `bm/snapshot.uc:198-217` had the decision and the deletion in one loop.
 * `agent/model/snapshot_meta.uc:396-499` is the decision now, and it answers
 * `remove` (ids IN DELETION ORDER), `reasons` (a `WHY_*` slug each) and `bytes`.
 * Two retention classes rather than one, which is a change of behaviour and is
 * R20: a guard is armed automatically before every write (`bm/guard.uc:104`),
 * so ten guard snapshots used to push out every snapshot a person took by hand
 * - the safety net eating the thing it was strung under
 * (`agent/model/snapshot_meta.uc:19-30`).
 *
 * `total` IS THE WHOLE DIRECTORY, MEASURED ONCE, BEFORE ANYTHING GOES. That is
 * what `prunePlan` asks for (`:470-476`): it subtracts each victim's own size
 * as it strikes, so handing it a number already reduced by the over-KEEP
 * deletions would double-count them and stop evicting too early.
 * `bm/snapshot.uc:210` measured after the first loop for the same reason,
 * arrived at from the other side.
 *
 * The two log sentences are `bm/snapshot.uc:206` and `:213` word for word,
 * because they are what somebody debugging a router greps for. The third is new
 * and has to be: the guard class did not exist to have a sentence.
 */
function prune() {
	let plan = shape.prunePlan(list(), sizeOf(DIR, SIZE_DEPTH));

	for (let id in plan.remove) {
		let path = pathOf(id);

		// Unreachable: the model spares any row it could not get a valid id out
		// of (`agent/model/snapshot_meta.uc:450`). Kept because "the plan named
		// it" is not the same guarantee as "this line checked it", which is the
		// whole of `pathOf`'s argument.
		if (path === null)
			continue;

		let why = plan.reasons[id];

		if (why == shape.WHY_BUDGET)
			notice('pruning snapshot ' + id + ' to stay under the size budget');
		else if (why == shape.WHY_KEEP_GUARD)
			debug('pruning snapshot ' + id + ' (over ' + shape.KEEP_GUARD + ' guard snapshots)');
		else
			debug('pruning snapshot ' + id + ' (over ' + shape.KEEP + ')');

		// `rmdirTree` answers true, false, or a refusal, and the three are not
		// three flavours of failure (`api/fs_temp.uc:217-228`): a refusal is a
		// root it will not walk, `false` covers both a tree that was not there -
		// silent on purpose - and a child that would not go, which it logs
		// itself. `maxDepth` is left at §4.2's 4, which is one more than a
		// snapshot nests (`api/fs_temp.uc:56-59`).
		if (rmdirTree(path) !== true)
			err('snapshot: ' + path + ' is still there after pruning it');
	}

	// The one thing the old loop could not tell anybody: the budget is
	// unreachable, because what is left is a baseline or a single snapshot the
	// model will not take (`agent/model/snapshot_meta.uc:484-488`).
	if (plan.overBudget)
		notice('snapshots still hold ' + plan.bytes + ' bytes, over the ' +
			shape.BUDGET_BYTES + '-byte budget, and nothing left may be pruned');
}

/**
 * Take a snapshot. `{ok:true, id, packages}`, or a refusal.
 *
 * `id` is `<epoch>-<slug>`, except for the very first one ever taken on this
 * router, which is called `baseline` and is never pruned. That one is the
 * answer to "put this router back the way it was before any of this", which no
 * amount of recent history can give. `bm/snapshot.uc:219-226`.
 *
 * THE RECURSION HAPPENS ONCE AND CANNOT HAPPEN TWICE. The inner call is made
 * with `{baseline: true}`, and the guard in front of it reads `!asBaseline`, so
 * the inner call cannot reach it: the depth is exactly two, always
 * (`bm/snapshot.uc:236-240`). The inner call also removes its own directory on
 * every road out that fails, and the outer one has not made anything of its own
 * yet when it forwards that failure - so no half-made directory survives either
 * of them.
 *
 * `ensure()` IS GONE, NOT FORGOTTEN. `bm/snapshot.uc:228` called
 * `bm.state.ensure()` and then its own `ensureDir(DIR)`. The first makes
 * `/etc/bm/state` (`api/state.uc:149-151`), which this file never reads or
 * writes; and `/etc/bm` does not need making separately, because `fs.mkdirp`
 * walks and creates EVERY missing component of the path it is given
 * (`api/fs_write.uc:133-154`). One call covers what two did.
 */
export function take(reason, options) {
	if (mkdirp(DIR, DIR_MODE) !== true)
		return refuse('no-snapshot-dir', 'cannot create ' + DIR, { path: DIR });

	let asBaseline = (type(options) == 'object' && options.baseline === true);

	// The first snapshot on a router is the baseline, whatever it was taken for.
	// Waiting for somebody to ask for one explicitly means the moment it would
	// have been useful has already passed. `exists` rather than `isDir` keeps
	// `bm/snapshot.uc:236`'s exact test - `stat` was truthy for anything at that
	// path - and that is the safer of the two here: a stray FILE called
	// `baseline` would otherwise send every take down the recursion, fail the
	// `mkdirp` inside it, and leave a router unable to snapshot at all.
	if (!asBaseline && !exists(DIR + '/' + BASELINE)) {
		let first = take(reason, { baseline: true });

		if (!first.ok)
			return first;
	}

	// FREE, NOT JUST FORMATTED, and that is what the loop is for (O79). The
	// name used to be `sprintf('%d-%s', time(), shape.slug(reason))` and
	// nothing else, so two takes in the same second for the same reason
	// resolved to one directory - and `mkdirp` answers true for a directory
	// that already exists, so the second did not fail: it wrote its `meta.json`
	// and its `uci/` files over the first one's. `guard.arm()` reaches it
	// (`agent/ctl/guard.uc:243` names the snapshot after the verb), and what
	// it destroys is the OLDER of the two - the state further back, which is
	// the one a person restoring is reaching for.
	//
	// `exists` and not `isDir`, matching the baseline test above: a stray FILE
	// at the name is also a name this take must not use.
	//
	// The clock is read ONCE, before the loop. Reading it per attempt would
	// make attempt 2 usually succeed with the plain name of the NEXT second,
	// which hides the collision instead of naming it and puts two snapshots a
	// second apart under names that say they were taken at the same moment.
	let startedAt = time();
	let id = BASELINE;
	let path = null;

	if (!asBaseline) {
		id = null;

		for (let nth = 1; nth <= shape.ID_ATTEMPTS; nth++) {
			let candidate = shape.idFor(reason, startedAt, nth);

			if (candidate === null || exists(DIR + '/' + candidate))
				continue;

			id = candidate;
			break;
		}

		// Every name this second and this reason can produce is taken. Refused
		// rather than overwritten, and refused rather than stamped a second
		// later: a caller that got here is looping, and a take that silently
		// waits would hide that from it.
		if (id === null) {
			return refuse('id-exhausted', sprintf(
				'every snapshot name for %J in this second is already on disk - %d were tried',
				shape.slug(reason), shape.ID_ATTEMPTS), { at: startedAt, attempts: shape.ID_ATTEMPTS });
		}
	}

	path = pathOf(id);

	// Unreachable - `slug` answers `[a-z0-9-]` or `manual`, and `BASELINE` is a
	// literal - and checked because this is the line that builds the path.
	if (path === null)
		return refuse('bad-id', sprintf('%J is not a name a snapshot may have', id), { id: id });

	// BOTH ROADS REMOVE THE DIRECTORY. `bm/snapshot.uc:245-246` is the one
	// failure road in that file that does NOT: `ensureDir(path)` could succeed
	// and `ensureDir(path + '/uci')` fail, leaving an empty directory that
	// `list()` shows as a snapshot with `at: 0` and no packages, that a restore
	// answers "nothing could be read back" for, and that the pruner then treats
	// as one of the ten. Named as a defect of the legacy file, not carried.
	if (mkdirp(path, DIR_MODE) !== true || mkdirp(path + '/uci', DIR_MODE) !== true) {
		rmdirTree(path);

		return refuse('no-snapshot-dir', 'cannot create ' + path, { path: path });
	}

	// One file per UCI package rather than one combined export. Restoring then
	// needs no parsing at all - `uci import <name>` reads exactly one of these -
	// and a diff can be shown for the package somebody changed instead of for
	// everything at once. `bm/snapshot.uc:248-251`.
	//
	// THREE ANSWERS WHERE THE SHELLED `run()` HAD TWO, and the difference is the
	// point of the port. `bm/snapshot.uc:256-259` skipped a package whose export
	// came back empty, which read "bm_pppoe does not exist yet" and "uci failed"
	// as the same thing. `api/uci_text.uc:469-505` separates them:
	//
	//   a REFUSAL - `not-allowed` or `too-large` - is a DECISION that file made,
	//   and it takes the whole snapshot down. `too-large` means the export
	//   filled the read ceiling and may be cut short, and a cut-short export
	//   restored is a package with its tail deleted (`api/uci_text.uc:441-448`).
	//   Skipping it instead would write a snapshot silently missing a package:
	//   nothing would be deleted by that - `bm/restore.uc:170-188` imports only
	//   what the snapshot holds - but the guard armed on it would put every
	//   OTHER package back and leave that one changed, with nothing left to undo
	//   it, which is exactly the failure `bm/restore.uc:162-164` describes from
	//   the other side. A safety net with a hole in it must say so at the moment
	//   it is strung, not at the moment somebody falls. `api/uci_text.uc:206-216`
	//   asks the ported controller for precisely this reading;
	//
	//   `null` is "not read", and it is still SKIPPED, because the commonest
	//   spelling of it is a package this router does not have - `bm_pppoe` does
	//   not exist until the first pool is created (`api/uci_text.uc:434-437`). A
	//   timed-out export and a non-zero `uci` arrive as the same null and are
	//   therefore skipped too, which is the one confusion this port does NOT
	//   close; each of them has already written its own line to `logread`
	//   (`api/uci_text.uc:195-216`), and closing it needs a widened §4.6
	//   signature rather than a guess here [open item].
	let captured = [];

	// `shape.packages()` AND NOT AN ARRAY ANYBODY HOLDS. Both `PACKAGES`
	// exports are copies now, so neither can grow the private list `known()`
	// reads - but a `const` copy is still ONE array for the life of the
	// process, and one `push` into it would poison every walk after it. The
	// loop that decides what a snapshot COVERS therefore asks for a fresh
	// list, which is what `api/uci_text.packages()` settled on for the same
	// reason. Caught here by `packages/ci/probes/agent/ctl_snapshot.uc`, which
	// pushes into every exported spelling and then takes a snapshot.
	for (let name in shape.packages()) {
		let text = exportPackage(name);

		if (isRefusal(text)) {
			rmdirTree(path);

			return refuse('export-refused',
				'the ' + name + ' export was refused (' + reasonOf(text) +
				'), and a snapshot missing a package is a rollback that leaves that package changed',
				{ package: name, why: reasonOf(text) });
		}

		if (text === null)
			continue;

		let wrote = writeAtomic(path + '/uci/' + name + '.uci', text, FILE_MODE);

		if (!isOk(wrote)) {
			rmdirTree(path);

			return refuse('write-failed', 'cannot write the ' + name + ' export (' +
				reasonOf(wrote) + ')', { package: name, why: reasonOf(wrote) });
		}

		push(captured, name);
	}

	if (!length(captured)) {
		rmdirTree(path);

		return refuse('nothing-exported', 'uci exported nothing - is uci working on this router?', null);
	}

	// Read back by a person working out what changed, never restored. See the
	// header for why. `rulesText` and `routesText` answer a string for anything,
	// including the `null` that `allRules()` and `routes()` give for a netlink
	// dump that did not come back, so no test is owed here.
	//
	// A FAILED WRITE HERE DOES NOT FAIL THE SNAPSHOT, and that is
	// `bm/snapshot.uc:276-277`'s judgement kept rather than its code:
	// `writefile`'s answer was DISCARDED there, so a full overlay lost both
	// files silently. The snapshot is complete without them - `bundle()` leaves
	// them out and `bm/restore.uc` never opens them - so failing the take would
	// throw away a good rollback over two diagnostic files. What changes is that
	// it is now said out loud.
	let ruleFile = writeAtomic(path + '/rules.txt', rulesText(allRules()), FILE_MODE);

	if (!isOk(ruleFile))
		err('snapshot ' + id + ': rules.txt did not write (' + reasonOf(ruleFile) +
			'); the snapshot itself is complete, since that file is never restored');

	let routeFile = writeAtomic(path + '/routes.txt', routesText(routes()), FILE_MODE);

	if (!isOk(routeFile))
		err('snapshot ' + id + ': routes.txt did not write (' + reasonOf(routeFile) +
			'); the snapshot itself is complete, since that file is never restored');

	// `time()` AGAIN, DELIBERATELY, and not the `startedAt` the id was built
	// from. The id names the second the take began; this names the second it
	// finished, which on a five-thousand-session `bm_pppoe` is a few seconds
	// later. Keeping them apart is what orders two snapshots taken in the
	// same second: `sortForList` reads `at`, and `<epoch>-guard` and
	// `<epoch>-guard-2` would otherwise tie and sort in whatever order the
	// comparator happened to leave them.
	let entry = {
		id: id,
		at: time(),
		reason: type(reason) == 'string' ? reason : 'manual',
		release: RELEASE,
		schema: CONFIG_SCHEMA,
		packages: captured,
		baseline: asBaseline
	};

	// `%J\n` at 0600, which is `fs.writeJson`'s own rendering and default
	// (`api/fs_write.uc:398-403`) - byte for byte what `bm/snapshot.uc:289`
	// wrote, read back by the same call that wrote it.
	let stamped = writeJson(path + '/meta.json', entry, FILE_MODE);

	if (!isOk(stamped)) {
		rmdirTree(path);

		return refuse('meta-write-failed', 'cannot write ' + path + '/meta.json (' +
			reasonOf(stamped) + ')', { path: path, why: reasonOf(stamped) });
	}

	notice('snapshot ' + id + ' (' + entry.reason + '): ' + join(', ', captured));

	if (!asBaseline)
		prune();

	return ok({ id: id, packages: captured });
};

/**
 * Delete one snapshot. `{ok:true}`, or a refusal.
 *
 * THE ID IS CHECKED BEFORE THE BASELINE IS, not after: `./baseline` is not
 * equal to `baseline` and would otherwise have walked straight past the one
 * refusal the whole safety net rests on. `bm/snapshot.uc:303-306`, and `pathOf`
 * being the first line is what keeps the order from being re-orderable.
 */
export function remove(id) {
	let path = pathOf(id);

	// `%J` rather than the value: an id reaching here may be anything a bus call
	// carried, and `api/fs.uc:172-173` renders one the same way for the same
	// reason - a reply key holding a caller's object is not an id anybody can read.
	if (path === null)
		return refuse('no-such-snapshot', 'no snapshot called ' + sprintf('%J', id),
			{ id: sprintf('%J', id) });

	if (id == BASELINE)
		return refuse('baseline-protected',
			'the baseline is the way back to how this router was before any of this; it is never deleted',
			{ id: id });

	if (!exists(path))
		return refuse('no-such-snapshot', 'no snapshot called ' + id, { id: id });

	let gone = rmdirTree(path);

	// A refusal is a root `api/fs_temp.uc:248-268` will not walk - outside
	// `/etc/bm`, or a path that is there and is not a directory. Unreachable
	// past `pathOf` and `exists` for the first; reachable for the second, if
	// somebody left a plain file in the snapshots directory.
	if (isRefusal(gone))
		return refuse('not-removable', 'cannot remove ' + path + ' (' + reasonOf(gone) + ')',
			{ id: id, why: reasonOf(gone) });

	// `false` after `exists` said yes is a child that would not go, and
	// `rmdirTree` has already written the sentence naming it
	// (`api/fs_temp.uc:277-278`).
	if (gone !== true)
		return refuse('remove-failed', 'cannot remove ' + path, { id: id });

	return ok(null);
};

/** The stored text of one UCI package in a snapshot, or null. `readText`
 * refuses only a path that is not a string, which cannot happen past `pathOf`;
 * the guard is there so a refusal could never be handed back as file
 * contents. */
export function exported(id, name) {
	let path = pathOf(id);

	if (path === null || !known(name))
		return null;

	let text = readText(path + '/uci/' + name + '.uci', null);

	return isRefusal(text) ? null : text;
};

/**
 * What the router has right now, in the same form, for comparison.
 *
 * The allowlist test is kept even though `exportPackage` has one of its own
 * (`api/uci_text.uc:454-457`): this is the line the name is on, and two
 * allowlists agreeing is cheaper than one of them being two files away.
 *
 * A REFUSAL IS FOLDED INTO `null` HERE, which is the confusion §4 exists to
 * prevent, and it is done knowingly: the pinned signature is `string|null` and
 * the one caller - `diffPackage` in the restore controller - feeds it straight
 * to a line splitter. What that costs is worth naming: a `too-large` current
 * export makes the diff read as though the snapshot restores everything and
 * discards nothing. The line in `logread` is the only warning until a view can
 * render the difference, which is T42 (`packages/docs/architecture.md`) [open item].
 */
export function currentExport(name) {
	if (!known(name))
		return null;

	let text = exportPackage(name);

	if (isRefusal(text)) {
		err('snapshot: the current ' + name + ' export was refused (' + reasonOf(text) +
			'), so a diff against it will understate what would change');

		return null;
	}

	return text;
};

/**
 * A whole snapshot as one `uci import` stream, or null.
 *
 * The stored packages concatenated in the order they were captured, each one
 * beginning with its own `package` line - which is exactly what `uci import`
 * reads. So what comes out of here is not a description of a snapshot, it is
 * the snapshot: `uci import < file` on any router puts it back.
 *
 * Nothing is wrapped around it. No header, no comment, no metadata - anything
 * added would have to be something uci will read, and the one thing somebody
 * needs to know about the file is which snapshot it is, which is in the name it
 * is saved under.
 *
 * rules.txt and routes.txt are left out for the reason they are never restored:
 * they are a record of what the kernel was doing, read by a person working out
 * what changed, and putting them in a file whose whole purpose is to be fed
 * back into uci would make it not that file any more.
 *
 * `bm/snapshot.uc:337-354`, carried whole.
 */
export function bundle(id) {
	let entry = meta(id);

	if (!entry)
		return null;

	let names = (type(entry.packages) == 'array' && length(entry.packages))
		? entry.packages
		: PACKAGES;

	let out = '';

	for (let name in names) {
		let text = exported(id, name);

		if (type(text) != 'string' || !length(trim(text)))
			continue;

		out += text;

		// uci export ends each package with a newline, but a file that was
		// truncated would run the next `package` line onto the end of the last
		// option and uci would read one option nobody wrote.
		if (substr(out, -1) != '\n')
			out += '\n';
	}

	return length(out) ? out : null;
};
