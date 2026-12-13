// What a migration descriptor is, what a chain of them is, and the four
// sentences an operator reads when one of them is wrong.
//
// The vectors here are golden because the rest of the tree already agrees with
// them. `001-pppoe-pool-v2.uc` and `002-wanbind-scoped-instances.uc` are the two
// files that exist in `packages/bm-agent/files/usr/share/bm/migrations`, and the
// hops asserted for them - 1 -> 2 and 2 -> 3 - are the `from` and `to` those two
// files actually return; `bm.version.CONFIG_SCHEMA` is 3, so a router at schema 1
// needs exactly both of them and a router at 3 needs neither. A probe cannot
// `loadfile` those descriptors to read the numbers off them - it runs from
// whatever directory the caller happened to be in, and migrations are data on a
// path rather than modules on ucode's search path, which is the whole reason
// `describe()` used `loadfile` at all - so the numbers are typed in below and
// pinned against `bm.version` in one assertion. A release that adds schema 4
// without adding a third file turns this file red, and that is the point of it.
//
// The filename pattern is asserted from both sides because there are three
// copies of it in this tree: `FILENAME` here, `bm/migrate.uc:37`, and
// `bm/api/bm_tree.uc:209` where it is called `MIGRATION`. The model's own header
// names itself as the one that should outlive the other two. Until it does, a
// change to any one of them has to move all three, and "`001-Bad.uc` is not a
// migration" is what says so out loud rather than leaving it to whoever reads
// the regex next.
//
// THE NULL CASE IS THE ONE THAT MATTERS MOST, and it is `chain()`'s. `bm/meta.uc:22-23`
// is explicit that a router nobody has stamped reads `null`, and that no caller
// may read that as schema 0. Both directions are asserted and the second is the
// quiet one. A `null` `from` read as 0 would demand a 0 -> 1 migration that no
// release has ever shipped, which fails loudly; a `null` `to` read as 0 makes
// `from >= to` true and answers `{ok:true, steps:[]}` - a controller told there
// is nothing to run, on a router whose schema has not been read yet. That is how
// data gets migrated by the release after the one that should have done it. So
// `chain(3, null, ...)` is asserted to be REFUSED, and asserted again to have an
// empty `steps`, because `length(steps)` on its own cannot tell the two apart.
//
// Nothing here runs an `apply`. Whether a step should be applied, and what `ctx`
// it is applied to, is the controller's question (T38); this file only pins what
// a step is and what order a set of them goes in.
//
// O83: THE FOUR SENTENCES NOW LIVE IN `detail`, NOT `reason`. All four refusals
// answered the sentence itself as `reason` until T38 - a slug is what
// `bm.lib.errors.refusal`'s contract (`bm/lib/errors.uc:59-63`) says belongs
// there, and this file had pinned the sentences in `reason` instead, which made
// somebody else's mistake at T36 load-bearing. `reasonOf()` below now asserts
// the slug; `detailOf()`, added beside `stepOf()` and `rowAt()` for the same
// "never index into what was just answered" reason, asserts the sentence where
// it still matters that it did not move a single byte.

import { FILENAME, isMigrationFile, validate, order, chain } from 'bm.agent.model.migration';
import { isRefusal, reasonOf } from 'bm.lib.errors';
import { CONFIG_SCHEMA } from 'bm.version';

import { check, says, report } from 'probe';

/**
 * The step out of a verdict, or an empty one.
 *
 * Never index into what was just answered. A planted mutation that turns a pass
 * into a refusal leaves `step` absent, and `verdict.step.file` on a null raises
 * "left-hand side expression is null", which ends the probe where it stands -
 * teeth then reports "red, but not at" and the mutation is proved by nothing.
 * With this, the one assertion that should go red goes red, and every assertion
 * after it still runs.
 */
function stepOf(answer) {
	let one = (type(answer) == 'object') ? answer.step : null;

	return (type(one) == 'object') ? one : {};
}

/** The nth row of a list, or an empty one, for exactly the same reason. */
function rowAt(list, index) {
	let row = (type(list) == 'array') ? list[index] : null;

	return (type(row) == 'object') ? row : {};
}

/** The sentence out of a refusal, or '' - `reasonOf()` for `detail` (O83).
 * `bm.lib.errors` has no reader for this key because it is this file's own,
 * not the envelope's; a probe asserting on it still should not have to test
 * the type of what a mutation might have broken before it can compare. */
function detailOf(value) {
	return (type(value) == 'object' && type(value.detail) == 'string') ? value.detail : '';
}

/** An `apply` that is a function and is nothing else. */
function noop(ctx) {
	return true;
}

/** A descriptor shaped the way a migration file returns one. */
function hop(from, to) {
	return { from: from, to: to, describe: 'moves nothing', apply: noop };
}

/** One that has already been through `validate()`, so it knows its file. */
function named(from, to, file) {
	let one = hop(from, to);

	one.file = file;

	return one;
}

// ------------------------------------------------ FILENAME / isMigrationFile

check('the pattern is a regex, not a string', type(FILENAME), 'regexp');
check('the shipped pppoe migration is one', isMigrationFile('001-pppoe-pool-v2.uc'), true);
check('and the shipped wanbind one is too', isMigrationFile('002-wanbind-scoped-instances.uc'), true);
// The `type()` arm is not decoration either: `match()` against something that
// is not a regex raises, and a raise here would end the probe rather than fail
// the assertion above it.
check('the exported pattern matches it as well',
	(type(FILENAME) == 'regexp' && match('001-pppoe-pool-v2.uc', FILENAME)) ? true : false, true);
check('the answer is a bool, not a match array', type(isMigrationFile('001-x.uc')), 'bool');

check('one digit is not three', isMigrationFile('1-x.uc'), false);
check('nor are four', isMigrationFile('0001-x.uc'), false);
check('a capital letter is not in the alphabet', isMigrationFile('001-Bad.uc'), false);
check('a .txt beside them is not a migration', isMigrationFile('001-x.txt'), false);
check('an empty name is not a migration', isMigrationFile(''), false);
check('a null name is not a migration', isMigrationFile(null), false);

check('digits and hyphens are fine in the name', isMigrationFile('999-a1-b2-v3.uc'), true);
check('but a name of nothing at all is not', isMigrationFile('001-.uc'), false);
check('the name is anchored at the front', isMigrationFile('x001-x.uc'), false);
check('and at the back', isMigrationFile('001-x.uc.bak'), false);

// Deliberately not trimmed: a `true` here becomes a path the caller opens, so
// saying yes about one name and handing back another is the bug being prevented.
check('a leading space makes it a different file', isMigrationFile(' 001-x.uc'), false);

// ------------------------------------------------------------------ validate()

// PINNED AS THE REPAIR (O83). Both constants below used to hold the full
// sentence and were asserted straight against `reasonOf()` - `bm.lib.errors`'s
// own contract says `reason` is a slug, and pinning the sentence there instead
// is what made T36's mistake load-bearing. They now hold the slug each refusal
// answers in `reason`; the two `_SENTENCE` constants beside them hold the words
// themselves, asserted against `detailOf()` wherever it matters that not one
// of them moved.
const NO_DESCRIPTOR = 'no-descriptor';
const NOT_ONE_STEP = 'not-one-step';
const NO_DESCRIPTOR_SENTENCE = 'migration 001-pppoe-pool-v2.uc returned no { from, to, apply } descriptor';
const NOT_ONE_STEP_SENTENCE = 'migration 001-pppoe-pool-v2.uc does not move exactly one schema step';

let verdict = validate(hop(1, 2), '001-pppoe-pool-v2.uc');

check('a real descriptor validates', verdict.ok, true);
check('the step comes back knowing its own filename',
	stepOf(verdict).file, '001-pppoe-pool-v2.uc');
check('carrying the schema it moves from', stepOf(verdict).from, 1);
check('with the apply still a function', type(stepOf(verdict).apply), 'function');

// The one write in the model, asserted AS a write. The descriptor handed in is
// the step handed back, so a controller holding a reference sees the stamp -
// which is what `bm/migrate.uc:183` prints in the line an operator watches.
let mine = hop(2, 3);
let back = stepOf(validate(mine, '002-wanbind-scoped-instances.uc'));

back.seen = true;

check('the caller own descriptor is what gets stamped',
	mine.file, '002-wanbind-scoped-instances.uc');
check('and the step answered is that same object', mine.seen, true);

// A caller that got a refusal is holding a value this file did not touch.
let untouched = hop(1, 4);

validate(untouched, '001-pppoe-pool-v2.uc');

check('a refused descriptor is left alone', untouched.file, null);

let noObject = validate('boom', '001-pppoe-pool-v2.uc');

check('a string is no descriptor', isRefusal(noObject), true);
check('and the reason is the slug, not the sentence', reasonOf(noObject), NO_DESCRIPTOR);
check('the sentence is still describe() word for word, in detail now',
	detailOf(noObject), NO_DESCRIPTOR_SENTENCE);
says('naming the file an operator would open', detailOf(noObject), /^migration 001-pppoe-pool-v2\.uc /);
check('and the file name travels on the refusal in its own right too',
	noObject.file, '001-pppoe-pool-v2.uc');

// `type(step) != 'object'` has to short-circuit: reading `.apply` off a null
// raises, so the order of the two arms is load-bearing rather than tidy.
check('a null descriptor is refused, not raised on',
	reasonOf(validate(null, '001-pppoe-pool-v2.uc')), NO_DESCRIPTOR);
check('a descriptor with no apply is refused',
	reasonOf(validate({ from: 1, to: 2 }, '001-pppoe-pool-v2.uc')), NO_DESCRIPTOR);
check('an apply that is a string is not an apply',
	reasonOf(validate({ from: 1, to: 2, apply: 'yes' }, '001-pppoe-pool-v2.uc')), NO_DESCRIPTOR);

// Both faults at once says the first sentence, which pins the order of the two
// checks rather than leaving it to whichever one the reader noticed.
check('the shape is judged before the hop',
	reasonOf(validate({ from: 1, to: 3 }, '001-pppoe-pool-v2.uc')), NO_DESCRIPTOR);

let badFrom = validate({ from: '1', to: 2, apply: noop }, '001-pppoe-pool-v2.uc');

check('a from that is a string is not a schema number', reasonOf(badFrom), NOT_ONE_STEP);
check('the sentence, in detail, still names the file', detailOf(badFrom), NOT_ONE_STEP_SENTENCE);
check('and the value that failed travels with it, whatever its type', badFrom.from, '1');

check('nor a from with a decimal point',
	reasonOf(validate({ from: 1.0, to: 2, apply: noop }, '001-pppoe-pool-v2.uc')), NOT_ONE_STEP);
check('a missing from is not a zero',
	reasonOf(validate({ to: 2, apply: noop }, '001-pppoe-pool-v2.uc')), NOT_ONE_STEP);
check('two hops in one file are refused',
	reasonOf(validate(hop(1, 3), '001-pppoe-pool-v2.uc')), NOT_ONE_STEP);
check('so is a step that moves nowhere',
	reasonOf(validate(hop(2, 2), '001-pppoe-pool-v2.uc')), NOT_ONE_STEP);
check('and one that tries to go backwards',
	reasonOf(validate(hop(3, 2), '001-pppoe-pool-v2.uc')), NOT_ONE_STEP);

// A descriptor is judged on its own terms. The "no schema 0" rule below is
// `chain()`'s, about a router, and this one knows nothing about routers.
check('schema 0 to 1 is a hop like any other', validate(hop(0, 1), '001-x.uc').ok, true);

// A name that is not a string is `''` rather than a third refusal nobody reads.
check('a name that is not a string is an empty one', stepOf(validate(hop(1, 2), 7)).file, '');
check('and the sentence has a gap where the name goes',
	detailOf(validate(null, null)), 'migration  returned no { from, to, apply } descriptor');

// --------------------------------------------------------------------- order()

let three = [ named(3, 4, 'c'), named(1, 2, 'a'), named(2, 3, 'b') ];
let ordered = order(three);

check('three steps come back in schema order', length(ordered), 3);
check('lowest from first', rowAt(ordered, 0).file, 'a');
check('then the middle hop', rowAt(ordered, 1).file, 'b');
check('then the highest', rowAt(ordered, 2).file, 'c');

// sort() sorts in place and answers the same array, so a model that sorted its
// argument would reorder a list the caller still holds.
check('the caller list is NOT reordered', rowAt(three, 0).file, 'c');

// Growing the answer must not grow the argument. Guarded because `push()` on
// something that is not an array raises, and the assertion below is the one that
// has to go red - not the line before it.
if (type(ordered) == 'array')
	push(ordered, named(9, 10, 'z'));

check('the answer is a copy, not the caller list', length(three), 3);

// A comparator is the worst place in the tree to take an exception: what the
// caller sees is not one bad row but no ordering at all.
let messy = order([ named(2, 3, 'b'), null, named(1, 2, 'a'), 'nope', 7 ]);

check('a null row is dropped rather than sorted', length(messy), 2);
check('and the objects still come out in order', rowAt(messy, 0).file, 'a');
check('a row with no from is kept - it is an object',
	length(order([ named(1, 2, 'a'), { file: 'b' } ])), 2);

check('a null list is nothing to order', length(order(null)), 0);
check('and it is still an array, not a null', type(order(null)), 'array');
check('a string is not a list of steps', length(order('boom')), 0);

// --------------------------------------------------------------------- chain()

// PINNED AS THE REPAIR (O83). `reason` used to be the whole sentence, so a
// probe needed one constant per pair of numbers just to tell one hop's
// refusal from another's - four constants below for what has always been
// exactly two refusals. `reason` now answers the one slug each refusal is;
// the sentence moves to `detail`, still word for word, and the numbers that
// used to live only inside it are `from`/`to` on the refusal itself, which is
// what lets many different hops share one slug without losing which hop
// actually failed.
const MISSING_HOP = 'missing-hop';
const SCHEMA_NOT_STAMPED = 'schema-not-stamped';

const NO_ONE_TWO_SENTENCE = 'no migration from schema 1 to 2 is installed - this router cannot be brought forward without the release that provides it';
const NO_THREE_FOUR_SENTENCE = 'no migration from schema 3 to 4 is installed - this router cannot be brought forward without the release that provides it';
const UNSTAMPED_0_3 = 'a migration chain runs between two schema numbers and these are 0 and 3 - a router nobody has stamped has nothing to migrate rather than a schema of zero';
const UNSTAMPED_3_0 = 'a migration chain runs between two schema numbers and these are 3 and 0 - a router nobody has stamped has nothing to migrate rather than a schema of zero';
const UNSTAMPED_0_0 = 'a migration chain runs between two schema numbers and these are 0 and 0 - a router nobody has stamped has nothing to migrate rather than a schema of zero';

let ONE = named(1, 2, '001-pppoe-pool-v2.uc');
let TWO = named(2, 3, '002-wanbind-scoped-instances.uc');

// Handed in back to front on purpose: the chain is built from each step's own
// `from`, never from the order the caller listed them in.
let shipped = [ TWO, ONE ];

check('this build wants schema 3', CONFIG_SCHEMA, 3);

let full = chain(1, CONFIG_SCHEMA, shipped);

check('a schema-1 router needs both shipped steps', length(full.steps), 2);
check('and that is an ok', full.ok, true);
check('the pppoe step runs first', rowAt(full.steps, 0).file, '001-pppoe-pool-v2.uc');
check('the wanbind step second', rowAt(full.steps, 1).file, '002-wanbind-scoped-instances.uc');
check('a chain that runs carries no reason', reasonOf(full), '');

check('a schema-2 router skips the hop behind it',
	rowAt(chain(2, 3, shipped).steps, 0).file, '002-wanbind-scoped-instances.uc');
check('and a step past the target is not carried', length(chain(1, 2, shipped).steps), 1);
check('so the one hop carried is the first',
	rowAt(chain(1, 2, shipped).steps, 0).file, '001-pppoe-pool-v2.uc');

// from >= to is the fresh install, and the loop simply does not run.
check('a router already at the schema needs nothing', length(chain(3, 3, shipped).steps), 0);
check('and being told so is an ok', chain(3, 3, shipped).ok, true);
check('a router ahead of the build needs nothing either',
	length(chain(5, 3, shipped).steps), 0);

let gap = chain(1, 4, shipped);

check('a hop nobody shipped is refused', isRefusal(gap), true);
check('the reason is the slug, not the sentence', reasonOf(gap), MISSING_HOP);
check('naming exactly the hop that is missing, in detail', detailOf(gap), NO_THREE_FOUR_SENTENCE);
check('and the hop itself travels as from, not only inside the sentence', gap.from, 3);
check('the schema the chain could not reach, as to', gap.to, 4);
check('and the steps found so far travel with it', length(gap.steps), 2);
check('in the order they would have run', rowAt(gap.steps, 0).file, '001-pppoe-pool-v2.uc');
says('the sentence says what would fix it', detailOf(gap), /release that provides it$/);

let missingFirst = chain(1, 3, [ TWO ]);

check('a missing first hop is refused at that hop', reasonOf(missingFirst), MISSING_HOP);
check('the sentence still names it, in detail', detailOf(missingFirst), NO_ONE_TWO_SENTENCE);
check('and from/to name the hop directly', missingFirst.from, 1);
check('the schema it could not reach', missingFirst.to, 2);
check('with an empty steps list, not an absent key', type(missingFirst.steps), 'array');
check('and nothing in it, because nothing was found', length(missingFirst.steps), 0);
check('no steps at all refuses at the first hop too', reasonOf(chain(1, 3, [])), MISSING_HOP);
check('a null steps list refuses rather than raising', reasonOf(chain(1, 2, null)), MISSING_HOP);
check('a non-object row in the list is stepped over',
	length(chain(1, 2, [ null, ONE ]).steps), 1);
check('a from that is not an int indexes no hop',
	reasonOf(chain(1, 2, [ { from: '1', to: 2, apply: noop } ])), MISSING_HOP);

// Two files claiming one hop is a packaging fault, not this function's call.
let twice = chain(1, 2, [ named(1, 2, 'first'), named(1, 2, 'second') ]);

check('two files claiming one hop is still one hop', length(twice.steps), 1);
check('and it is the last of them in order()', rowAt(twice.steps, 0).file, 'second');

// -------------------------------------------------- chain(): a fact never read
//
// bm/meta.uc:22-23's rule, both ways round. A schema this router did not answer
// is null, and null is never zero.

let nullFrom = chain(null, 3, shipped);

check('an unstamped router is refused, not read as 0', isRefusal(nullFrom), true);
check('the reason is the slug schema-not-stamped', reasonOf(nullFrom), SCHEMA_NOT_STAMPED);
check('with the whole sentence the model spells, in detail',
	detailOf(nullFrom), UNSTAMPED_0_3);
check('and the two numbers as they were read travel as from/to', nullFrom.from, 0);
check('the second one too', nullFrom.to, 3);

// The quiet one. Read as 0 this is `from >= to`, which answers an empty chain -
// a controller told there is nothing to run on a router nobody has read.
let nullTo = chain(3, null, shipped);

check('a null target is refused, not an empty chain', nullTo.ok, false);
check('naming both numbers as they arrived, in detail', detailOf(nullTo), UNSTAMPED_3_0);
check('length(steps) alone could not tell those apart', length(nullTo.steps), 0);

check('both numbers absent says nought and nought, in detail',
	detailOf(chain(null, null, shipped)), UNSTAMPED_0_0);
check('a from of zero is not a schema', reasonOf(chain(0, 3, shipped)), SCHEMA_NOT_STAMPED);
check('a to of zero is not a schema either', reasonOf(chain(3, 0, shipped)), SCHEMA_NOT_STAMPED);
check('a negative schema is not a schema', isRefusal(chain(-1, 3, shipped)), true);
check('a digit string is not read as a schema number', isRefusal(chain('1', 3, shipped)), true);
check('but schema 1 is the lowest a chain may start at', chain(1, 2, shipped).ok, true);

report();
