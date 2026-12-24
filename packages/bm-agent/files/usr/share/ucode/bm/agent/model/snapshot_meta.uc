// What a snapshot IS, as against what taking one DOES: which uci packages one
// covers, which ids are legal, what a reason is called once it has become a
// directory name, which snapshots this router stops keeping, and the order a
// person reads a list of them in.
//
// Every one of those is a decision, and all of them were buried in
// `bm/snapshot.uc`, which is otherwise a file about a filesystem: `PACKAGES`
// and `known` (`bm/snapshot.uc:34`, `:37`), `BASELINE` (`:51`), `KEEP` and `BUDGET_BYTES`
// (`:44`, `:49`), `slug` (`:75`), `validId` (`:118-139`), the list comparator
// (`:186-192`) and `prune` (`:197-224`). They are here because a decision that
// can only be reached by opening a directory can only be checked by opening a
// directory, and the retention rule below is one nobody wants to test against a
// real router's flash. The reads and the writes stay where they are and move to
// `agent/ctl/snapshot.uc` at T37 - `take`, `list`, `remove`, `meta`, `bundle`,
// `exported`, `currentExport` and the three private filesystem walkers. Nothing
// in this file opens, lists, copies or deletes anything, and `prunePlan` says
// WHICH snapshots a caller should delete without deleting one.
//
// TWO RETENTION CLASSES, WHICH IS A CHANGE OF BEHAVIOUR (R20). `prune()`
// treated every snapshot but the baseline as one class of ten. A guard is armed
// automatically before every write (`bm/guard.uc:104` takes one on the way into
// `arm`), so on a busy afternoon ten guard snapshots push out every snapshot a
// person took by hand - the safety net eating the thing it was strung under.
// Guard snapshots therefore prune in their own class of KEEP_GUARD, and they do
// not count against KEEP for the ordinary class. The 2 MB budget stays shared,
// because it is a fact about the overlay rather than about a class, and guards
// are spent first when it bites. This is a deliberate departure from the
// documented promise "ten kept plus a baseline"; it is named in the 2.6.0 and
// 3.0.0 "After installing" lists and in the LuCI Maintenance retention sentence
// (design R20, [P19]).
//
// THE ID IS THE ONLY EVIDENCE `isGuard` HAS, and that is deliberate. A row's
// `reason` comes from `meta.json`, and `snapshot.uc:175` already defaults it to
// `'unknown'` for a snapshot whose meta is missing or truncated - so a retention
// rule that read `reason` would quietly move a directory from one class to the
// other on the day its meta.json was the file that got cut short. The directory
// name is written once by `take` and is still there whatever happened inside it.
// The cost is honest and small: a person who calls their own snapshot `guard`
// gets guard-class retention, because there is nothing left on disk that
// distinguishes them.
//
// `before-restore-*` (`bm/restore.uc:194`) IS NOT IN THE GUARD CLASS although it
// too is taken automatically. It is taken once per restore rather than once per
// write, it is the only evidence of the state a restore undid, and it is the
// snapshot somebody goes looking for after a restore surprised them. R20 is
// about a flood; one snapshot per restore is not one.

import { known as knownPackage, packages as sixPackages } from 'bm.lib.uci_packages';
import { intOr, objectOr } from 'bm.lib.uci_values';
import { matchText as match, replaceText as replace } from 'bm.lib.pattern';

// The UCI packages a snapshot covers: everything this project writes to, plus
// the three of the router's own that it changes. Anything else on the router is
// somebody else's and is left strictly alone - a restore that also put back a
// wireless password would be a surprise nobody asked for.
// Exported because it is also the allowlist. Every name that reaches a shell -
// `uci export <name>` in the controller, `uci import <name>` in bm.restore - is
// checked against this list first. The names in a snapshot's meta.json were
// written by this project, so they are already from here; checking anyway is
// what stops a hand-edited or truncated meta.json from turning a package name
// into a command. `bm/snapshot.uc:34`.
// PRIVATE, AND `PACKAGES` BELOW IS A COPY OF IT. This used to be the exported
// array itself, and `known()` tested against that array - so ONE
// `push(snapshot_meta.PACKAGES, 'wireless')`, from anywhere in the process,
// made `known('wireless')` true in every importer at once. The damage is not
// theoretical: `bm/agent/ctl/snapshot.uc` walks this list inside `take()` and
// hands each name to `api/uci_text.exportPackage`, whose OWN six-name
// allowlist would refuse the new one - and T37 made that refusal fail the
// whole take. So a single push stops the router taking any snapshot at all,
// including the guard snapshot armed before every write.
//
// `api/uci_text.uc:24-32` solved exactly this and its header is the argument:
// "the array is private and `packages()` hands back a copy; growing the copy
// changes nothing". The same reading, one layer up. Found at T37 by the probe
// agent reading the two files against each other.
//
// AND THE ARRAY IS NOT HERE EITHER ANY MORE, for the half of that finding the
// repair did not reach: making both copies private stopped a `push` from
// poisoning either one, and left TWO LISTS that an edit to one and not the
// other pulls apart by hand. `api -> model` and `model -> api` are both
// refused, so neither file could own the list; `bm/lib/uci_packages.uc` is
// the layer both may read, and it holds it from T38 (O78). The two functions
// below stay at these names because `bm/snapshot.uc`'s shim and
// `bm/agent/ctl/snapshot.uc` import them from here.

/** The six names, as a COPY built once at load. A caller may sort it, push to
 * it or empty it; `known()` below does not read it.
 *
 * A CONST IS STILL ONE ARRAY FOR THE LIFE OF THE PROCESS, which is why
 * `packages()` exists beside it. This name is here for `bm/snapshot.uc`'s
 * shim, which re-exports it under the name 2.5.0 callers import; anything
 * that WALKS the list - `bm/agent/ctl/snapshot.uc`'s `take()` above all -
 * asks for a fresh one. */
export const PACKAGES = [ ...sixPackages() ];

/** The six names, freshly copied per call - the shape `api/uci_text.packages`
 * settled on for the same reason (`api/uci_text.uc:268-274`). A loop that
 * decides which packages a snapshot COVERS must not be able to read an array
 * something else in the process has pushed into, and a `const` copy can be
 * pushed into exactly once to poison every walk after it. */
export function packages() {
	return sixPackages();
};

/** Whether `name` is a UCI package this project will read or write.
 * `bm/snapshot.uc:37`. */
export function known(name) {
	return knownPackage(name);
};

/** The one snapshot that is never pruned and never deleted, whatever else
 * happens. `bm/snapshot.uc:51`. */
export const BASELINE = 'baseline';

/**
 * How many ordinary snapshots the router keeps.
 *
 * Ten, plus a baseline that is never deleted. Ten is enough to walk back
 * through an afternoon's work and few enough that the directory stays small on
 * a router with 8 MB of flash. `bm/snapshot.uc:41-44`.
 */
export const KEEP = 10;

/**
 * How many guard snapshots the router keeps, in their own class.
 *
 * Three, and new at R20. A guard snapshot is the way back out of ONE write, and
 * the write it guards has either been confirmed or been put back long before a
 * fourth one is taken - so the fourth is not history, it is the same afternoon
 * arriving again. Three rather than one because a guard that expired while
 * nobody was watching leaves its snapshot behind as the record of it, and two
 * such records in a row is an ordinary thing to want to read.
 */
export const KEEP_GUARD = 3;

/**
 * How much flash the whole snapshot directory may hold.
 *
 * Over this, the oldest go. A snapshot of a large PPPoE pool is the big one -
 * five thousand interface sections is a few hundred kilobytes of text - and a
 * router that fills its overlay with its own safety net has made things worse.
 * `bm/snapshot.uc:46-49`.
 */
export const BUDGET_BYTES = 2 * 1024 * 1024;

// The three things a snapshot is removed FOR, as slugs rather than sentences: a
// controller logs one line per removal (`snapshot.uc:205` and `:212` are the two
// that exist today) and a view may colour a row, and neither should be reading
// English back out of the other's string. A plan carries one of these per id.
/** Removal reason: `prunePlan()` below strikes the oldest ordinary snapshot
 * with this slug each time there are more than `KEEP` of them. */
export const WHY_KEEP = 'over-keep';
/** Removal reason: `prunePlan()` below strikes the oldest guard snapshot with
 * this slug each time there are more than `KEEP_GUARD` of them - its own
 * count, kept apart from the ordinary one `WHY_KEEP` above prunes. */
export const WHY_KEEP_GUARD = 'over-keep-guard';
/** Removal reason: `prunePlan()` below strikes the oldest remaining snapshot
 * (a guard first, then an ordinary one, never the last one standing) with
 * this slug for as long as the directory's running total is over
 * `BUDGET_BYTES`, after the `KEEP`/`KEEP_GUARD` counts above have both
 * already been satisfied. */
export const WHY_BUDGET = 'over-budget';

/**
 * A snapshot id, checked before it is joined onto a path.
 *
 * Every id the controller writes is `<epoch>-<reason>` or the baseline, so
 * nothing legitimate is turned away. But an id arrives from `ubus call bm.agent
 * config_delete` and from `bmctl config restore`, and both hand it straight
 * through - so without this, `../state` reaches the tree remover as root and
 * `./baseline` walks past the one refusal in `remove` that the whole safety net
 * rests on. The LuCI app grants config_delete to a web session, which is the
 * shortest route to it.
 *
 * The rule lives in one file rather than at each caller, and that is the point
 * of moving it here rather than a consequence of it: an allowlist two files away
 * is not a guarantee, and the controller calls this ON the lines that build the
 * path, which is where `bm/snapshot.uc:132` had it. One spelling, three callers,
 * and a test that does not need a filesystem to run.
 *
 * The rule is `bm/snapshot.uc:133-138` unchanged. The one difference is the
 * answer: that one hands back `null` when the first match fails, and `null` is
 * this project's word for "the question was never asked" (§4 convention 2), not
 * for "no". Every caller used it in a boolean test, so nothing changes for them.
 */
export function validId(id) {
	if (type(id) != 'string' || !length(id) || length(id) > 64)
		return false;

	// No slash, no dot-segment, and it cannot start with a dot - which rules
	// out '.', '..' and any traversal without having to reason about them.
	return (match(id, /^[A-Za-z0-9][A-Za-z0-9._-]*$/) && !match(id, /\.\./)) ? true : false;
};

/**
 * A reason as the second half of a directory name. `bm/snapshot.uc:73-80`.
 *
 * `guard`, `before-pool-create`. Anything else becomes part of a directory
 * name, so it is reduced to something a shell will never have an opinion about.
 * The 32 is a cap on the name, not on the sentence: `meta.json` keeps the reason
 * a caller actually gave.
 */
export function slug(reason) {
	let text = lc(trim(type(reason) == 'string' ? reason : ''));
	text = replace(text, /[^a-z0-9]+/g, '-');
	text = replace(text, /^-+|-+$/g, '');
	return length(text) ? substr(text, 0, 32) : 'manual';
};

/**
 * How many names one second and one reason can produce before the controller
 * gives up. Nine, which is a number chosen to be obviously enough rather than
 * calculated: the case it covers is two writes inside the same second, and a
 * router producing nine of them in one second has a caller looping, not a
 * person clicking.
 */
export const ID_ATTEMPTS = 9;

/**
 * The directory name a snapshot gets: `<epoch>-<slug>`, and `<epoch>-<slug>-N`
 * for the Nth attempt at the same second and reason.
 *
 * WHY THERE IS AN ATTEMPT NUMBER AT ALL (O79, found at T37, fixed at T38).
 * The id was `sprintf('%d-%s', time(), slug(reason))` and nothing else, so two
 * snapshots taken in the same second for the same reason were the same
 * directory - and `mkdirp` answers true for a directory that is already
 * there, so the second take did not fail, it OVERWROTE the first in place.
 * Reachable from a caller nobody would call unusual: `guard.arm()` names its
 * snapshot after the verb being guarded, and two guarded writes a second
 * apart from a script share a name. What was lost is the earlier of the two
 * snapshots, which is the one further back - the one somebody restoring wants.
 *
 * THE FORMAT IS NOT CHANGED, WHICH IS THE POINT OF DOING IT THIS WAY. A
 * second-resolution epoch stays the first segment, so `sortForList` still
 * orders by `at` and reads the same; `isGuard` still matches, because its
 * optional tail is `[a-z0-9-]*` and a decimal digit is in that class; and
 * `validId` still accepts it. The alternative - a finer clock in the id -
 * would have changed every id on every router and every `guard-*` test with
 * them, to fix a collision that a suffix removes without moving anything.
 *
 * `attempt` 1 is the plain name, so the id a router writes is unchanged for
 * every take that does not collide - which is all of them, almost always.
 * Anything outside 1..`ID_ATTEMPTS` answers `null` rather than a name the
 * caller would then create: a controller that has run out of attempts has to
 * say so, not keep going.
 */
export function idFor(reason, at, attempt) {
	let nth = (type(attempt) == 'int') ? attempt : 1;

	if (nth < 1 || nth > ID_ATTEMPTS)
		return null;

	// `at` is the controller's clock, passed in rather than read here, because
	// a model that calls `time()` cannot be pinned by a probe with a literal.
	// `intOr` and not the `numberOf` further down: this one is not reading a
	// document somebody may have edited, it is reading the argument the
	// controller just built from `time()`, and a caller that hands it
	// anything else has a bug that a `0-manual` directory makes visible.
	let base = sprintf('%d-%s', intOr(at, 0), slug(reason));

	return (nth == 1) ? base : (base + '-' + nth);
};

/**
 * Whether this id names an automatically-armed guard snapshot.
 *
 * NOT a `guard-` prefix, which is what the design's shorthand "guard snapshots
 * `guard-*`" reads like and what a reimplementation would reach for first. The
 * id is `sprintf('%d-%s', time(), slug(reason))` (`bm/snapshot.uc:241`) and
 * `bm/guard.uc:104` passes `'guard-' + reason`, so the guard's mark is the
 * FIRST SLUG SEGMENT, after the epoch: `1757000000-guard-tune_set`. A prefix
 * test would match nothing at all and R20 would look implemented and do nothing.
 *
 * The bare `<epoch>-guard` form is matched too, and it is worth being exact
 * about which case produces it. `bm/guard.uc:103` defaults an ABSENT reason to
 * `'guard'`, so the default guard's directory is `<epoch>-guard-guard` rather
 * than the bare form - the optional tail is what matches that one. The bare
 * form comes from the other case: an EMPTY-STRING reason, which `agent.uc:193`
 * can still hand through, makes `'guard-'` and `slug` strips the trailing dash
 * off it. Both are the same automatic guard, and the tail has to be optional
 * for the second - a reimplementer who read the first clause as producing the
 * bare form could 'simplify' the tail away and stop matching every real one.
 */
export function isGuard(id) {
	if (!validId(id) || id == BASELINE)
		return false;

	// The slug is lowercased and reduced to [a-z0-9-] before it reaches the id,
	// so this needs no case folding and no other character class. The optional
	// tail may itself end in a dash - `slug` strips those BEFORE truncating to
	// 32, so truncation can put one back.
	return match(id, /^[0-9]+-guard(-[a-z0-9-]*)?$/) ? true : false;
};

// THE FOUR ROW READERS ARE TOTAL - anything at all may be passed, including a
// row that is not an object. Both exported functions take a list somebody else
// built, and a list with one null in it must be sorted and planned over rather
// than raise from inside a comparator, where the caller has no line to catch it
// on and no way to tell which row did it.

/** A row's id, and NOT trimmed on the way past. `bm.lib.uci_values.text` would
 * trim, and a trimmed id is an id that is not the directory the caller is about
 * to delete - a plan must never name something that is not on disk. */
function idOf(row) {
	let one = objectOr(row);

	return (type(one.id) == 'string') ? one.id : '';
}

/**
 * An int out of a number that may have taken the long way here.
 *
 * `intOr` is deliberately strict - `type(value) == 'int'` and nothing else
 * (`bm/lib/uci_values.uc:93-95`) - because the values it was written for come
 * off a uci cursor, where a string that looks like a number usually is not
 * one. These two do not come from uci. They come out of a `meta.json` this
 * project wrote, through `json()`, and a document that has been through a
 * hand edit, an older writer or a jq pipe can carry `"at": "1757500000"`.
 *
 * WHY THAT MATTERED ENOUGH TO NEED A FUNCTION (O72, found at T36, fixed at
 * T38). Under `intOr` alone both readers below answered 0 for such a row, at
 * the one layer whose rule is that 0 never stands in for a fact nobody read.
 * For `at` the row became the oldest snapshot on the router and was pruned
 * first. For `size` it was worse in a direction that does not settle: a row
 * measuring 0 adds nothing to the directory total and frees nothing when it
 * is deleted, so a directory whose sizes all arrived as strings can sit over
 * budget and never be brought back under it - `prune` would name every
 * ordinary row, delete them, and measure the same total again.
 *
 * Bounded at 18 digits because that is the widest decimal that cannot
 * overflow a signed 64-bit int, and neither an epoch nor a byte count on a
 * router goes near it. Anything else - a float, a negative, a `null`, a
 * `"1.0"`, an object - is still 0, and 0 still means what
 * `bm/snapshot.uc:174` writes it for: nothing could be read about this row.
 */
function numberOf(value) {
	if (type(value) == 'int')
		return value;

	if (type(value) == 'string' && match(value, /^[0-9]{1,18}$/))
		return int(value);

	return 0;
}

/** When it was taken. An unreadable meta.json already arrives as 0
 * (`bm/snapshot.uc:174`), which sorts as the oldest and prunes first - which is
 * the right answer for a snapshot nothing can say anything about. */
function whenOf(row) {
	return numberOf(objectOr(row).at);
}

/** How big it is on disk. */
function bytesOf(row) {
	return numberOf(objectOr(row).size);
}

/**
 * Whether this row is the baseline, asked two ways on purpose.
 *
 * `list()` sets `baseline: name == BASELINE`, but the exemption that the whole
 * safety net rests on must not depend on one key having survived the trip from
 * whoever built the row. Either answer is enough to make it exempt.
 */
function isBaseline(row) {
	return (objectOr(row).baseline === true || idOf(row) == BASELINE) ? true : false;
}

/**
 * A list of snapshots in the order a person reads them: newest first, because
 * the one they want is almost always the last one taken, and the baseline last
 * however old it is - it is not part of the recent history, it is the way back
 * to before any of this touched the router. `bm/snapshot.uc:184-190`.
 *
 * A COPY IS SORTED. `sort()` reorders in place and answers the same array, so
 * sorting the argument would reorder a list the caller still owns - the copy
 * loop is `bm/model/paging.uc:259-264`'s, for that file's reason. The ROWS
 * themselves travel through untouched, the same objects in a different order:
 * nothing here writes to one, and a view that got a substitute back for a row
 * it recognised would have to test which it was holding.
 */
export function sortForList(entries) {
	let rows = (type(entries) == 'array') ? entries : [];
	let ordered = [];

	for (let one in rows)
		push(ordered, one);

	return sort(ordered, (a, b) => {
		if (isBaseline(a) != isBaseline(b))
			return isBaseline(a) ? 1 : -1;

		return whenOf(b) - whenOf(a);
	});
};

/**
 * Which snapshots the router should stop keeping, and why each one.
 *
 * `entries` is `list()`'s rows - `{ id, at, size, baseline }`, in any order -
 * and `total` is the size of the whole directory, which the controller has
 * already measured. Absent, it is the sum of the rows' sizes, which is the same
 * number for a directory holding nothing but snapshots.
 *
 * Answers `{ remove, reasons, kept, keptOrdinary, keptGuard, bytes,
 * overBudget }`: `remove` is the ids IN DELETION ORDER, `reasons` maps each of
 * them to one of the three `WHY_*` slugs, and `bytes` is what the directory
 * would come to once they are gone. It decides and deletes nothing, and asking
 * twice about the same rows answers the same thing both times - which is what
 * lets a caller show a person the plan before running it.
 *
 * The three rules, in the order they are applied:
 *
 *   a) the baseline is exempt from all of it, always, and so is any row this
 *      file could not get an id out of - a plan that named a row it cannot
 *      identify would ask the controller to delete something by guessing;
 *   b) ordinary snapshots go oldest-first down to KEEP (`snapshot.uc:203-207`),
 *      then oldest-first again while the directory is over BUDGET_BYTES
 *      (`:210-215`), never taking the last one;
 *   c) guard snapshots go oldest-first down to KEEP_GUARD in a class of their
 *      own and are spent FIRST when the shared budget bites (R20; the header
 *      says why).
 *
 * The budget can be unreachable - a baseline larger than 2 MB on its own is
 * enough - and this stops rather than emptying the directory chasing it, exactly
 * as `snapshot.uc:210` did with its `length(entries) > 1`. `overBudget` says so
 * out loud, which is the one thing the old loop could not tell anybody.
 *
 * Two rows with the same id would be named twice in `remove` and once in
 * `reasons`. That is left alone rather than deduplicated: the rows are a
 * directory listing, where a name is unique because a filesystem says so, and a
 * caller that built the list some other way is better off seeing its own
 * duplicate than having this file decide which of the two it meant.
 */
export function prunePlan(entries, total) {
	let rows = (type(entries) == 'array') ? entries : [];
	let ordinary = [];
	let guards = [];
	let removing = [];
	let reasons = {};

	// Exempt: the baseline, and anything without an id worth deleting by.
	let spared = 0;
	let measured = 0;

	for (let one in rows) {
		let id = idOf(one);

		measured += bytesOf(one);

		if (!validId(id) || isBaseline(one)) {
			spared++;
			continue;
		}

		// This file's own row from here on, so the arithmetic below reads one
		// shape and the caller's objects are never handed back inside a plan.
		let mine = { id: id, at: whenOf(one), size: bytesOf(one) };

		if (isGuard(id))
			push(guards, mine);
		else
			push(ordinary, mine);
	}

	// Oldest first for deletion, which is the reverse of how they are listed.
	// Both arrays were built above, so this sorts nothing the caller owns.
	sort(ordinary, (a, b) => a.at - b.at);
	sort(guards, (a, b) => a.at - b.at);

	let left = intOr(total, measured);

	let strike = (row, why) => {
		push(removing, row.id);
		reasons[row.id] = why;
		left -= row.size;
	};

	while (length(ordinary) > KEEP)
		strike(shift(ordinary), WHY_KEEP);

	while (length(guards) > KEEP_GUARD)
		strike(shift(guards), WHY_KEEP_GUARD);

	// Guards first, then the ordinary ones, and never the last snapshot
	// standing. A router that has been over budget since its only guard was
	// armed still has the one snapshot somebody can go back to.
	while (left > BUDGET_BYTES && (length(guards) + length(ordinary)) > 1)
		strike(length(guards) ? shift(guards) : shift(ordinary), WHY_BUDGET);

	return {
		remove: removing,
		reasons: reasons,
		kept: spared + length(ordinary) + length(guards),
		keptOrdinary: length(ordinary),
		keptGuard: length(guards),
		bytes: left,
		overBudget: left > BUDGET_BYTES
	};
};
