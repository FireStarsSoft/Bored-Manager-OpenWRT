// What a migration descriptor must look like, and what a chain of them is.
//
// `bm/migrate.uc:1-22` states three rules and says the loader enforces them
// rather than documenting them. Only two of the three can be enforced by
// looking at a descriptor - it moves exactly one number, and it has an `apply`
// to run - and those two are what this file is. Idempotence is not checkable by
// anything, which is why it stays a sentence in that header and in each
// migration file; nothing goes backwards is enforced by there being no `down`
// for anyone to call.
//
// Ported from `bm/migrate.uc`: the filename pattern at `:37`, `describe()`'s
// two refusals at `:72-83`, `available()`'s ordering at `:101`, and `plan()`'s
// chain loop at `:129-145`. What changed is what came out. `describe()` began
// by `loadfile`ing the file and ended by logging its refusal through `err()`,
// and both of those are I/O: the controller (`agent/ctl/migrate.uc`, T38) loads
// the file, hands the value it got to `validate()`, and logs the `reason` it
// gets back. The sentences are `describe()`'s and `plan()`'s word for word,
// because they are what reaches syslog and `bmctl migrate`, and an operator who
// has seen one of them before must not have to read a new one for the same
// fault.
//
// WHAT DOES NOT BELONG HERE. `DIR`, `lsdir`, `loadfile`, `stamp()` and the
// `ctx` a step is applied to are all the controller's. A model that touched any
// of them would be deciding whether to run a migration as well as saying what
// one is. `compatibility()` is not here either: whether this build may run
// against the data on disk is `bm/meta.uc:65`'s question and it reads the stamp
// off the disk to answer it, so `chain()` takes the two numbers that answer
// produces and knows nothing about where they came from - including the fresh
// install case, where `bm/migrate.uc:119` passes the build's own schema as
// `from` precisely so that the chain below comes out empty.
//
// THE PATTERN IS SPELT TWICE IN THE TREE ALREADY, AND THIS IS MEANT TO BE THE
// LAST HOME OF IT, NOT A THIRD. `bm/api/bm_tree.uc:209` carries the same regex
// privately as `MIGRATION` with the same comment attached; it should import
// `FILENAME` from here once an api file may. That is not changed by T36 - this
// task creates one model and edits nothing - and it is named here so that the
// next reader adds an import rather than a fourth copy.
//
// O83: `reason` IS A SLUG, EVERYWHERE IN THIS FILE, NOT THE SENTENCE. All four
// refusals below - both of `validate()`'s and both of `chain()`'s - answered a
// full English sentence in `reason` until T38, which is not what
// `bm.lib.errors.refusal`'s contract (`bm/lib/errors.uc:59-63`) says `reason`
// is for, and `probes/agent/migration.uc:234-236` had pinned exactly those
// sentences as `reason` - my mistake at T36. The sentence moves to `detail`,
// byte identical, because it is still what an operator reads through syslog
// and `bmctl migrate`; the slug is what a caller may safely branch on, and
// `file`/`from`/`to`/`hop`/`steps` travel alongside it so a caller can act
// without re-parsing the sentence for a fact it already names.

import { refusal } from 'bm.lib.errors';
import { matchText as match } from 'bm.lib.pattern';
import { intOr } from 'bm.lib.uci_values';

/**
 * `001-name.uc`, and nothing else in the directory is a migration.
 *
 * `bm/migrate.uc:34-37` verbatim, with its reason: the number orders them for a
 * human reading the directory, while the chain is built from each file's own
 * `from`, so a mis-numbered filename is untidy rather than dangerous.
 */
export const FILENAME = /^[0-9]{3}-[a-z0-9-]+\.uc$/;

/**
 * Whether a directory entry is one of these at all.
 *
 * The name is deliberately NOT trimmed, where most string arguments in this
 * tree are (`bm.lib.uci_values.text`). What the caller does with a `true` is
 * join this name onto `MIGRATIONS_DIR` and open it, so accepting ` 001-x.uc `
 * would be answering yes about one path and handing back another.
 */
export function isMigrationFile(name) {
	return (type(name) == 'string' && match(name, FILENAME)) ? true : false;
};

/**
 * Whether a loaded descriptor is a migration, and the step itself if it is.
 *
 * `bm/migrate.uc:72-83` with the `loadfile` above it and the `err()` inside it
 * taken out. The order of the two checks matters and is kept: reading
 * `step.apply` off a non-object raises (`ucode-src/vm.c:1204-1207`), so the
 * `type(step) != 'object'` arm has to be the one that short-circuits.
 *
 * `file` is stamped onto the step and the step handed straight back, which is
 * what `describe()` did at `:82`. It is the one write in this file and it is a
 * decision rather than an oversight: the value was produced by the caller's own
 * `loadfile(...)()` a line earlier and nothing else holds a reference to it, and
 * `bm/migrate.uc:183` prints `step.file` in the line an operator watches - so a
 * step that has been through here is a step that knows its own name. A caller
 * that got a refusal is holding a value this file did not touch.
 *
 * A `name` that is not a string becomes `''` rather than a refusal of its own.
 * The only caller reached this by way of `isMigrationFile()`, so an empty one
 * is a bug in the controller and not a state a router can be in; a third
 * sentence for it would be a sentence nobody ever reads.
 *
 * BOTH REFUSALS ANSWER A SLUG IN `reason` AND THE SENTENCE IN `detail` (O83).
 * `file` rides along on both, because it is the one fact `stepOf()`'s caller
 * cannot otherwise recover from a refusal - the step that would have carried
 * it is exactly what did not come back. The `not-one-step` refusal also
 * carries `from`/`to` as they arrived, whatever their type, since a caller
 * trying to say what was wrong with a hop needs the values that failed it and
 * not only the sentence that already says so once.
 */
export function validate(step, name) {
	let file = (type(name) == 'string') ? name : '';

	if (type(step) != 'object' || type(step.apply) != 'function') {
		return refusal('no-descriptor', {
			detail: 'migration ' + file + ' returned no { from, to, apply } descriptor',
			file: file
		});
	}

	if (type(step.from) != 'int' || type(step.to) != 'int' || step.to != step.from + 1) {
		return refusal('not-one-step', {
			detail: 'migration ' + file + ' does not move exactly one schema step',
			file: file,
			from: step.from,
			to: step.to
		});
	}

	step.file = file;

	return { ok: true, step: step };
};

/**
 * The steps in the order they would run, lowest `from` first.
 *
 * `bm/migrate.uc:101` moved off the directory and onto a list - and onto a COPY
 * of that list. `sort()` sorts in place and answers the same array, so sorting
 * the argument would silently reorder a list the caller still holds, which is
 * fine for `available()` (it built the array and returns it in the same breath)
 * and is not fine for a model anybody may call twice.
 *
 * A row that is not an object is dropped rather than carried, for the reason
 * `bm.model.findings.merge:119-121` drops one: the comparator reads `.from`,
 * that raises on a null, and a comparator is the worst place in the tree to
 * take an exception - it happens part way through a sort, so what the caller
 * would see is not "one bad row" but no ordering at all.
 */
export function order(steps) {
	let out = [];

	if (type(steps) != 'array')
		return out;

	for (let one in steps) {
		if (type(one) == 'object')
			push(out, one);
	}

	return sort(out, (a, b) => a.from - b.from);
};

/**
 * Every step needed to carry a router from the schema it is at to the schema
 * this build wants, or the exact hop that is missing.
 *
 * `bm/migrate.uc:129-145` as a pure function. The chain is built end to end
 * before anything runs, which is the whole point of it: a router three releases
 * behind either has every step it needs or is told which one is absent before a
 * single file is touched. The refusal carries the steps that WERE found, the
 * way `plan()` does at `:140`, so a caller can say how far this router could get
 * rather than only that it cannot get all the way.
 *
 * `from >= to` answers `{ok:true, steps:[]}` because the loop simply does not
 * run - the same answer `bm/migrate.uc:121-122` returns early, and the same one
 * a fresh install gets, since the caller passes the build's own schema as
 * `from` for that case.
 *
 * NEITHER NUMBER MAY BE ABSENT. `bm/meta.uc:22-23` is explicit that a router
 * nobody has stamped reads `null` and that callers must treat that as nothing
 * to migrate and never as schema 0. A `null` that arrived here and was quietly
 * read as 0 would either demand a 0 -> 1 migration that no release provides, or
 * - passed as `to` - report an empty chain, which is a controller being told
 * there is nothing to run on a router that has not been read yet. That second
 * one is how data gets migrated by the next release instead of this one, so
 * both are refused here and the sentence says which numbers arrived.
 *
 * Two steps claiming the same `from` resolve to the last one in `order()`'s
 * list, which is what `plan()`'s index at `bm/migrate.uc:124-126` did. Nothing here decides
 * which of two files claiming the same hop is the right one - a directory
 * holding both is a packaging fault, and it is one `bmctl schema` shows.
 *
 * BOTH REFUSALS ANSWER A SLUG IN `reason` AND THE SENTENCE IN `detail` (O83),
 * and both keep the `steps` found so far exactly where they already were -
 * that key is not new and must not be lost in the move. `schema-not-stamped`
 * also carries the two numbers as they were read (`at`/`want`, after
 * `intOr`'s default), and `missing-hop` carries the hop itself as `from`/`to`,
 * so a caller can act on the fault without re-parsing the sentence for a
 * number it already names.
 */
export function chain(from, to, steps) {
	let at = intOr(from, 0);
	let want = intOr(to, 0);
	let found = [];

	if (at < 1 || want < 1) {
		return refusal('schema-not-stamped', {
			detail: sprintf(
				'a migration chain runs between two schema numbers and these are %d and %d - a router nobody has stamped has nothing to migrate rather than a schema of zero',
				at, want),
			from: at,
			to: want,
			steps: found
		});
	}

	let byFrom = {};

	for (let one in order(steps)) {
		if (type(one.from) == 'int')
			byFrom[sprintf('%d', one.from)] = one;
	}

	for (let hop = at; hop < want; hop++) {
		let one = byFrom[sprintf('%d', hop)];

		if (!one) {
			return refusal('missing-hop', {
				detail: sprintf(
					'no migration from schema %d to %d is installed - this router cannot be brought forward without the release that provides it',
					hop, hop + 1),
				from: hop,
				to: hop + 1,
				steps: found
			});
		}

		push(found, one);
	}

	return { ok: true, steps: found };
};
