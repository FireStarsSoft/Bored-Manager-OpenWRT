// `bm.agent.model.snapshot_meta` against the directory names this router
// actually writes, and against the retention rule R20 changed underneath them.
//
// THE GOLDEN VECTORS ARE OTHER FILES' VALUES, which is the only reason they
// are worth pinning. The six package names are `bm/snapshot.uc:34`'s list in
// its order - the same list every `uci export <name>` and `uci import <name>`
// is checked against, so a name that is here and not there is a name reaching a
// shell unvouched. The retention numbers are `:44` and `:49`, and the refusal
// to spend the last snapshot standing is `:210`'s `length(entries) > 1`. Every
// id below is `sprintf('%d-%s', time(), slug(reason))` (`:241`) - an epoch, a
// dash, and a slug - rather than a string invented here, and every guard id is
// one `bm/guard.uc:103-104` builds: it defaults an absent reason to `'guard'`
// and then takes `'guard-' + reason`, which is why `1757000000-guard-guard` is
// the ordinary automatic guard and `1757000000-guard` is one armed with an
// empty reason. `before-restore-<id>` is `bm/restore.uc:194`'s, and it is
// asserted as NOT a guard, which is R20's other half.
//
// THE UNDERSCORE IS THE WHOLE POINT OF THE isGuard CASES. `guard-tune_set` is
// a reason `bm/guard.uc` really passes and `1757000000-guard-tune_set` is a
// directory somebody would write down from it - but it is not a directory this
// router has ever created, because `slug` turns the underscore into a dash on
// the way in. Both spellings are asserted, in both directions: the one the
// router writes is a guard, the one it does not is not, and the one it does not
// is still a legal id - so a reader who assumed the underscore survived would
// be reading the retention class of a directory that does not exist. The same
// trap one layer up is the prefix: `isGuard` tests the first slug SEGMENT after
// the epoch, and `guard-tune-set` with no epoch in front of it is nobody's
// guard.
//
// Nothing here opens a directory and nothing needs to. `prunePlan` says which
// snapshots to stop keeping without deleting one, so every retention case below
// is a literal list of rows in and a literal list of ids out - which is exactly
// the rule nobody wanted to test against a real router's flash.

import {
	PACKAGES, BASELINE, KEEP, KEEP_GUARD, BUDGET_BYTES, ID_ATTEMPTS,
	WHY_KEEP, WHY_KEEP_GUARD, WHY_BUDGET,
	known, validId, slug, isGuard, idFor, sortForList, prunePlan
} from 'bm.agent.model.snapshot_meta';

import { check, says, report } from 'probe';

/**
 * A field of the nth row, or '' when the list is short.
 *
 * Not defensiveness - it is what lets a mutation be MEASURED, and it is
 * `packages/ci/probes/model/bands.uc:38-42`'s reason. `sorted[0].id` against a
 * list a planted change emptied raises "left-hand side expression is null",
 * which ends the probe where it stands; teeth then reports "red, but not at"
 * and proves nothing, because the assertion that should have gone red was
 * never reached. With this, the one assertion goes red and the rest still run.
 */
function fieldAt(list, index, key) {
	let row = (type(list) == 'array') ? list[index] : null;
	let one = (type(row) == 'object') ? row[key] : null;

	return (type(one) == 'string') ? one : '';
}

/** A plan's removals as one string, so a whole list is asserted rather than an
 * element of it - and an emptied `remove` reds the assertion instead of ending
 * the probe. */
function removals(plan) {
	let list = (type(plan) == 'object' && type(plan.remove) == 'array') ? plan.remove : [];

	return join(',', list);
}

/** Whether a plan names this id at all. */
function names(plan, id) {
	let list = (type(plan) == 'object' && type(plan.remove) == 'array') ? plan.remove : [];

	return (id in list) ? true : false;
}

/** Why a plan says this id goes, or '' where it says nothing. */
function whyFor(plan, id) {
	let map = (type(plan) == 'object' && type(plan.reasons) == 'object') ? plan.reasons : {};
	let one = map[id];

	return (type(one) == 'string') ? one : '';
}

/** How many ids a plan explained. */
function reasonCount(plan) {
	let map = (type(plan) == 'object' && type(plan.reasons) == 'object') ? plan.reasons : {};

	return length(keys(map));
}

/** `count` snapshots somebody took by hand, one second apart, oldest first. */
function ordinaryRows(count, size) {
	let out = [];

	for (let i = 1; i <= count; i++)
		push(out, { id: sprintf('%d-manual', 1757000000 + i), at: 1757000000 + i, size: size });

	return out;
}

/** The same, armed automatically on the way into a write. */
function guardRows(count, size) {
	let out = [];

	for (let i = 1; i <= count; i++)
		push(out, { id: sprintf('%d-guard', 1757000000 + i), at: 1757000000 + i, size: size });

	return out;
}

/** Two lists as one, because a real directory holds both classes at once. */
function bothOf(first, second) {
	let out = [];

	for (let one in first)
		push(out, one);

	for (let one in second)
		push(out, one);

	return out;
}

/** A legal id exactly `n` characters long, for the 64-character bound. */
function idOfLength(n) {
	let out = 'a';

	while (length(out) < n)
		out += 'x';

	return out;
}

// ------------------------------------------------------------ what is covered

check('the six packages a snapshot covers, in order',
	join(',', PACKAGES), 'network,firewall,dhcp,bm_agent,bm_pppoe,bm_wanbind');
check('network is a package a snapshot covers', known('network'), true);
check('and so is the last one on the list', known('bm_wanbind'), true);
check('wireless belongs to somebody else', known('wireless'), false);
check('the list is read exactly, never case-folded', known('Network'), false);
check('nothing is not a package name', known(''), false);
check('and neither is a null', known(null), false);

// ----------------------------------------------------------- what is kept

check('the baseline is called baseline', BASELINE, 'baseline');
check('ten snapshots somebody took are kept', KEEP, 10);
check('and three guards, kept apart from those', KEEP_GUARD, 3);
check('the whole directory may hold two megabytes', BUDGET_BYTES, 2097152);
check('over the ordinary count reads over-keep', WHY_KEEP, 'over-keep');
check('over the guard count reads over-keep-guard', WHY_KEEP_GUARD, 'over-keep-guard');
check('and over the flash budget reads over-budget', WHY_BUDGET, 'over-budget');

// ------------------------------------------------------------------- validId()
//
// This is what stands between `ubus call bm.agent config_delete` and the tree
// remover running as root, so the refusals matter more than the acceptances.

check('an id the router writes is legal', validId('1757000001-manual'), true);
check('and so is the baseline', validId('baseline'), true);
check('an empty id is not', validId(''), false);
check('a single dot is not an id', validId('.'), false);
check('nor is the parent directory', validId('..'), false);
check('nor is anything with a slash in it', validId('a/b'), false);
check('nor anything that starts with a dot', validId('.hidden'), false);
check('nor a dot segment buried in the middle', validId('a..b'), false);
check('but one dot on its own is fine', validId('a.b'), true);
check('the long vector really is 65 characters', length(idOfLength(65)), 65);
check('64 characters fit', validId(idOfLength(64)), true);
check('65 do not', validId(idOfLength(65)), false);
check('a null id is refused with a bool, not with a null', validId(null), false);

// --------------------------------------------------------------------- slug()

check('a reason becomes a directory name', slug('Before Pool Create!'), 'before-pool-create');
check('lower-cased, trimmed, and punctuation is a dash',
	slug('  Manual Save  '), 'manual-save');
check('an underscore is punctuation like any other', slug('guard-tune_set'), 'guard-tune-set');
check('a reason of nothing but punctuation is manual', slug('***'), 'manual');
check('so is an empty reason', slug(''), 'manual');
check('so is a null one', slug(null), 'manual');
check('and so is one that is not a string at all', slug(42), 'manual');
check('an empty guard reason slugs down to guard', slug('guard-'), 'guard');
check('a long reason is cut to 32 characters',
	slug('Before restore of the whole configuration'), 'before-restore-of-the-whole-conf');
check('and the cut can leave a trailing dash behind',
	slug('guard aaaa bbbb cccc dddd eeeee ffff'), 'guard-aaaa-bbbb-cccc-dddd-eeeee-');

// ------------------------------------------------------------------- isGuard()

check('the automatic guard is a guard', isGuard('1757000000-guard-guard'), true);
check('and so is one armed with no reason at all', isGuard('1757000000-guard'), true);
check('the id the router writes for tune_set is a guard',
	isGuard('1757000000-guard-tune-set'), true);
check('the underscore spelling is a legal id',
	validId('1757000000-guard-tune_set'), true);
check('but it is not an id this router ever writes',
	isGuard('1757000000-guard-tune_set'), false);
check('a cut slug ending in a dash is still a guard',
	isGuard('1757000000-guard-aaaa-bbbb-cccc-dddd-eeeee-'), true);
check('a guard- prefix with no epoch is nobody', isGuard('guard-tune-set'), false);
check('nor is a reason that merely starts with the word', isGuard('1757000000-guardian'), false);
check('the baseline is not a guard', isGuard('baseline'), false);
check('a snapshot somebody took is not', isGuard('1757000000-manual'), false);
check('and the one a restore takes first is not either',
	isGuard('1757000000-before-restore-x'), false);
check('a null id is not a guard, and asking is not a crash', isGuard(null), false);

// --------------------------------------------------------------- sortForList()

let listed = [
	{ id: 'baseline', at: 100, baseline: true },
	{ id: '1757000100-manual', at: 1757000100 },
	{ id: '1757000300-guard', at: 1757000300 },
	{ id: '1757000200-manual', at: 1757000200, note: 'kept' }
];

let order = sortForList(listed);

check('four snapshots read as four rows', length(order), 4);
check('the newest is first', fieldAt(order, 0, 'id'), '1757000300-guard');
check('then the one before it', fieldAt(order, 1, 'id'), '1757000200-manual');
check('and the baseline last, however old it is', fieldAt(order, 3, 'id'), 'baseline');
check('the rows travel through, not substitutes for them',
	fieldAt(order, 1, 'note'), 'kept');

// The caller still owns its array. `sort()` reorders in place and answers the
// same array, so this is the assertion that a copy was made.
check('the caller list is not reordered - sort works in place',
	fieldAt(listed, 0, 'id'), 'baseline');

let flagged = sortForList([
	{ id: '1757000900-manual', at: 1757000900, baseline: true },
	{ id: '1757000100-manual', at: 1757000100 }
]);

check('the baseline flag alone sorts a row last',
	fieldAt(flagged, 1, 'id'), '1757000900-manual');

let named = sortForList([
	{ id: 'baseline', at: 1757000900 },
	{ id: '1757000100-manual', at: 1757000100 }
]);

check('and the name alone does it too', fieldAt(named, 1, 'id'), 'baseline');

let ragged = sortForList([ null, { id: '1757000100-manual', at: 1757000100 } ]);

check('a row that is not an object does not stop the sort', length(ragged), 2);
check('and the real row is still first', fieldAt(ragged, 0, 'id'), '1757000100-manual');
check('a null list sorts to an empty list', length(sortForList(null)), 0);

// ------------------------------------------------- prunePlan: the ordinary ten

let ten = prunePlan(ordinaryRows(10, 1000), null);

check('ten hand-taken snapshots are all kept', removals(ten), '');

let eleven = prunePlan(ordinaryRows(11, 1000), null);

check('the eleventh costs the oldest one', removals(eleven), '1757000001-manual');

let twelve = prunePlan(ordinaryRows(12, 1000), null);

check('twelve costs the two oldest, oldest first',
	removals(twelve), '1757000001-manual,1757000002-manual');
check('and each goes for being over the count',
	whyFor(twelve, '1757000001-manual'), 'over-keep');
check('what is left is what the directory comes to', twelve.bytes, 10000);

// ------------------------------------------------------ prunePlan: the guards

let threeGuards = prunePlan(guardRows(3, 1000), null);

check('three guards are all kept', removals(threeGuards), '');

let fiveGuards = prunePlan(guardRows(5, 1000), null);

check('five guards cost the two oldest',
	removals(fiveGuards), '1757000001-guard,1757000002-guard');
check('and they go for being over the guard count',
	whyFor(fiveGuards, '1757000002-guard'), 'over-keep-guard');
check('three guards are left', fiveGuards.keptGuard, 3);

// ------------------------------------ prunePlan: R20, the two classes together
//
// The change of behaviour, asserted as a whole list: ten hand-taken snapshots
// and five guards used to be fifteen of one class, five of which went. Now the
// guards prune among themselves and not one hand-taken snapshot is named.

let mixed = prunePlan(bothOf(ordinaryRows(10, 1000), guardRows(5, 1000)), null);

check('a busy afternoon costs guards and nothing else',
	removals(mixed), '1757000001-guard,1757000002-guard');
check('all ten hand-taken ones are still there', mixed.keptOrdinary, 10);
check('so thirteen are kept, not ten', mixed.kept, 13);

let everything = bothOf(ordinaryRows(12, 1000), guardRows(5, 1000));

push(everything, { id: 'baseline', at: 1, size: 5000, baseline: true });

let full = prunePlan(everything, null);

check('over both counts, the ordinary ones are named first',
	removals(full),
	'1757000001-manual,1757000002-manual,1757000001-guard,1757000002-guard');
check('the baseline is never in the plan', names(full, 'baseline'), false);
check('and it counts among what is kept', full.kept, 14);

// ------------------------------------------ prunePlan: the shared flash budget
//
// A hand-taken snapshot older than either guard, and the guards still go first:
// the budget is a fact about the overlay rather than about a class, and a guard
// is the cheapest thing on it to lose.

let tight = [
	{ id: '1757000001-manual', at: 1757000001, size: 300000 },
	{ id: '1757000002-manual', at: 1757000002, size: 300000 },
	{ id: '1757000005-guard', at: 1757000005, size: 900000 },
	{ id: '1757000006-guard', at: 1757000006, size: 900000 }
];

let spent = prunePlan(tight, null);

check('over budget, the oldest guard goes', removals(spent), '1757000005-guard');
check('and it goes for the budget, not for a count',
	whyFor(spent, '1757000005-guard'), 'over-budget');
check('the older hand-taken snapshot stays',
	names(spent, '1757000001-manual'), false);
check('one strike was enough to get under it', spent.bytes, 1500000);

// Never the last one standing, however far over the budget the directory is.
let huge = prunePlan(guardRows(3, 3000000), null);

check('a directory of huge guards is cut down to one',
	removals(huge), '1757000001-guard,1757000002-guard');
check('and the last one standing is kept', huge.keptGuard, 1);
check('with the plan saying out loud that it did not fit', huge.overBudget, true);

// A baseline bigger than the budget is the case the budget cannot reach.
let heavy = prunePlan([
	{ id: 'baseline', at: 1, size: 2000000, baseline: true },
	{ id: '1757000001-manual', at: 1757000001, size: 200000 },
	{ id: '1757000002-manual', at: 1757000002, size: 200000 },
	{ id: '1757000003-manual', at: 1757000003, size: 200000 }
], null);

check('the budget spends the ordinary ones, oldest first',
	removals(heavy), '1757000001-manual,1757000002-manual');
check('and never the baseline, whatever it weighs', names(heavy, 'baseline'), false);
check('what is left is still over the budget', heavy.bytes, 2200000);

let alone = prunePlan([ { id: 'baseline', at: 1, size: 3000000, baseline: true } ], null);

check('a baseline on its own is never a removal', removals(alone), '');
check('though it is over the budget by itself', alone.overBudget, true);

// The boundary itself, both sides of it.
let atBudget = prunePlan([
	{ id: '1757000001-manual', at: 1757000001, size: 1048576 },
	{ id: '1757000002-manual', at: 1757000002, size: 1048576 }
], null);

check('a directory exactly at the budget keeps everything', removals(atBudget), '');
check('and is not over it', atBudget.overBudget, false);

let overByOne = prunePlan([
	{ id: '1757000001-manual', at: 1757000001, size: 1048577 },
	{ id: '1757000002-manual', at: 1757000002, size: 1048576 }
], null);

check('one byte over costs the oldest snapshot',
	removals(overByOne), '1757000001-manual');

// ------------------------------------------------- prunePlan: what total means

check('a stated total is what the plan measures against',
	prunePlan(ordinaryRows(3, 1000), 4000).bytes, 4000);
check('a total that arrived as text is no total at all',
	prunePlan(ordinaryRows(3, 1000), '4000').bytes, 3000);

let unreachable = prunePlan(ordinaryRows(12, 1000), 3000000);

check('an unreachable budget stops with one snapshot left',
	unreachable.keptOrdinary, 1);
check('having named eleven on the way down', length(unreachable.remove), 11);
check('and it still says it did not fit', unreachable.overBudget, true);

// ----------------------------------------- prunePlan: rows it cannot delete by
//
// A plan must never name a row it could not get an id out of - the controller
// would be deleting a directory by guessing at its name.

let unnameable = prunePlan([
	{ id: '../state', at: 5, size: 700 },
	{ id: '', at: 6, size: 300 },
	null,
	{ id: '1757000001-manual', at: 1757000001, size: 1000 }
], null);

check('a traversal is not a snapshot and is not planned for',
	removals(unnameable), '');
check('but its bytes are still counted', unnameable.bytes, 2000);
check('and every row it spared counts as kept', unnameable.kept, 4);

// Two rows with one id are named twice and explained once: the rows are a
// directory listing, and this file does not decide which of the two it meant.
let doubled = ordinaryRows(12, 1000);

push(doubled, { id: '1757000001-manual', at: 1757000001, size: 1000 });

let twice = prunePlan(doubled, null);

check('a duplicated id is named as often as it appears',
	removals(twice), '1757000001-manual,1757000001-manual,1757000002-manual');
check('and explained once', reasonCount(twice), 2);

// --------------------------------------------------- prunePlan: nothing at all

let nothing = prunePlan(null, null);

check('no rows is a plan with nothing to remove', removals(nothing), '');
check('nothing kept', nothing.kept, 0);
check('a directory of nothing is nought bytes', nothing.bytes, 0);
check('and something that is not a list is a plan too',
	removals(prunePlan('boom', 5)), '');

// ------------------------------------------------------------------- idFor()
//
// O79, closed at T38. The id was `sprintf('%d-%s', time(), slug(reason))` and
// nothing else, so two snapshots taken in the same second for the same reason
// resolved to ONE directory - and `mkdirp` answers true for a directory that
// is already there, so the second take did not fail, it wrote its `meta.json`
// and its `uci/` files over the first one's. `guard.arm()` reaches it: it
// names the snapshot after the verb being guarded, and two guarded writes a
// second apart from a script share a name. What is destroyed is the OLDER of
// the two - the state further back, which is the one a person restoring wants.

check('the first attempt is the plain name every router already writes',
	idFor('tune', 1757000000, 1), '1757000000-tune');
check('and the second is the same name with the attempt on the end - the FORMAT does not move, so sortForList still reads the epoch and isGuard still matches',
	idFor('tune', 1757000000, 2), '1757000000-tune-2');
check('the ninth is the last one', idFor('tune', 1757000000, ID_ATTEMPTS), '1757000000-tune-9');
check('there is no tenth - a controller that ran out has to say so, not keep going',
	idFor('tune', 1757000000, ID_ATTEMPTS + 1), null);
check('nor a zeroth', idFor('tune', 1757000000, 0), null);
check('nor a negative one', idFor('tune', 1757000000, -1), null);
check('an absent attempt is the first', idFor('tune', 1757000000, null), '1757000000-tune');
check('and so is one that is not an int', idFor('tune', 1757000000, '2'), '1757000000-tune');

check('the reason goes through slug, so the name is a directory name',
	idFor('Before Pool Create!', 1757000000, 1), '1757000000-before-pool-create');
check('a guard id is still a guard id at the second attempt, because isGuard tests the first slug segment and its tail admits a digit',
	isGuard(idFor('guard-tune-set', 1757000000, 2)), true);
check('and it is still a valid directory name', validId(idFor('guard-tune-set', 1757000000, 2)), true);

check('the clock is an argument, not a call - which is what lets this be pinned by a literal at all',
	idFor('tune', 1, 1), '1-tune');
check('a clock that is not an int is 0 rather than a hole in the name',
	idFor('tune', null, 1), '0-tune');

// ---------------------------------------------- a number that came as a string
//
// O72, closed at T38. `intOr` is strict by design - `type(value) == 'int'` and
// nothing else - because it was written for values off a uci cursor. `at` and
// `size` do not come from uci: they come out of a `meta.json` this project
// wrote, through `json()`, and a document that has been through a hand edit,
// an older writer or a jq pipe can carry `"at": "1757500000"`. Under `intOr`
// alone both readers answered 0, at the one layer whose rule is that 0 never
// stands in for a fact nobody read.
//
// For `at` the row became the oldest snapshot on the router and was pruned
// first. For `size` it was worse in a direction that does not settle: a row
// measuring 0 adds nothing to the total and frees nothing when it is deleted,
// so a directory whose sizes all arrived as strings could sit over budget and
// never be brought back under it.

let asStrings = sortForList([
	{ id: '1000-old', at: '1000', size: '10' },
	{ id: '3000-new', at: '3000', size: '30' },
	{ id: '2000-mid', at: 2000, size: 20 }
]);

check('a digit-string at sorts as the number it is, newest first',
	asStrings[0].id, '3000-new');
check('and the int in the middle keeps its place', asStrings[1].id, '2000-mid');
check('and the digit-string oldest is last of the three', asStrings[2].id, '1000-old');

let mixedBudget = prunePlan([
	{ id: '1000-a', at: '1000', size: '900000' },
	{ id: '2000-b', at: '2000', size: '900000' },
	{ id: '3000-c', at: '3000', size: '900000' }
], null);

check('a budget measured from digit-string sizes is measured, not zero - three rows of 900000 are over the 2 MB budget',
	length(mixedBudget.remove) > 0, true);
check('and deleting them frees the bytes they claimed, so the plan converges',
	mixedBudget.bytes < BUDGET_BYTES, true);

// AND 0 STILL MEANS WHAT `bm/snapshot.uc:174` WRITES IT FOR. The forgiveness
// is for digits that took the long way here, not for anything that is not a
// number: an unreadable meta.json still arrives as the oldest and prunes
// first, which is the right answer for a snapshot nothing can say about.
let notNumbers = sortForList([
	{ id: 'a-float', at: '1.0', size: '2.5' },
	{ id: 'b-word', at: 'soon', size: 'big' },
	{ id: 'c-real', at: 5, size: 5 }
]);

check('a decimal string is not a digit string and reads as unread', notNumbers[0].id, 'c-real');
check('and a word is unread too', (notNumbers[1].id == 'a-float' || notNumbers[1].id == 'b-word'), true);

report();
