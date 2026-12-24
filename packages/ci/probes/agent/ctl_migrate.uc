// `bm/agent/ctl/migrate.uc` - the controller that decides what a migration
// chain means for THIS router, driven against the shared fs fake through the
// two doors it reaches the disk with: `bm.api.bm_tree.migrations()` (the
// chain on disk) and `bm.ctl.meta` (the schema stamp, itself
// `bm.api.state` over `bm.api.fs`). One `registry.attach` arms both, exactly
// as `ctl_features_meta.uc` arms `features.uc` and `meta.uc` together - and
// the attach is asserted twice below for the same reason that file gives:
// `api/fs.attach` answers false for a shape it dislikes and leaves the module
// reading a filesystem that, in THIS probe run, is not compiled in at all
// (`-DFS_SUPPORT=OFF`), so an unasserted attach here would not fail loudly -
// it would make every listDir a silent nothing and half this file pass for
// the wrong reason.
//
// WHAT THIS FILE COULD NOT REACH, AND CAN NOW (O91).
// `bm.api.bm_tree.migrations()` loads each candidate with the builtin
// `loadfile(path, {raw_mode:true})`, which is not part of the `fs` C
// extension and was therefore NOT reached by `registry.attach`'s injection at
// all - it did real I/O against the REAL path `/usr/share/bm/migrations/
// <name>` on whatever machine `check-ucode.sh` runs on, which has never
// installed this package and has no such directory. That used to be the wall
// `packages/ci/probes/api-bm-tree.uc`'s own header named, and this file's
// too: no row this environment could produce ever survived `bm_tree.
// migrations()`'s own `loadfile`, so five properties of `available()`,
// `plan()` and `run()` had no assertion behind them at all. `bm.api.bm_tree.
// attach({loadfile})` (D188) closes it: a probe hands in a loader shaped like
// the builtin and every row `migrations()` hands back afterwards is exactly
// what that loader returned, which is what lets the seam below drive all
// five:
//
//   - `validate()` actually being called from `available()`'s loop on a real
//     row (missing `apply`, `apply` as a string, a two-schema jump, a step
//     going backwards, a non-object return) - `packages/ci/probes/agent/
//     migration.uc` proves `validate()` itself against every one of those
//     shapes; THE SEAM SECTION BELOW proves `available()`'s loop is wired to
//     it, on a row this environment can now produce and does.
//   - stamping after EACH step rather than once at the end, and a crash on
//     the second of three steps leaving the store at the first step's `to` -
//     proven below by arming a write fault from INSIDE the second step's own
//     `apply`, so the first step's stamp has already landed before the fault
//     exists.
//   - `dryRun` skipping a step's `apply` while still listing it in `applied` -
//     proven by a step whose `apply` records whether it ran at all.
//   - `file` on an `applied[]` row being the migration's basename, not the
//     absolute path `bm_tree.migrations()` built the row from.
//   - `ctx` - `{state, cursor, notice, debug}` - actually reaching a step,
//     and a step's own `ctx.notice(...)` reaching the log capture. Proven as
//     far as the four NAMES going through; `001-pppoe-pool-v2.uc` and
//     `002-wanbind-scoped-instances.uc` call only `ctx.notice` on the router,
//     so whether `ctx.state` or `ctx.cursor` behave correctly against a REAL
//     migration remains inherited, not proven - the seam supplies the
//     4-key object `run()` builds, not a real caller's use of two of those
//     keys.
//
// What was ALREADY reachable without a loaded step is still driven hard
// below: the `null` `bm.api.bm_tree.migrations()` answers for a directory
// that will not list, and the `[]` it answers for one that lists and has
// nothing usable in it - which for that section still includes "has a name
// that matches the pattern and fails to load" un-seeded, because that is
// indistinguishable from "has nothing" by the time it reaches `available()`.
// Both `available()` propagating the `null` and `plan()` refusing rather than
// reporting a clean empty chain are fully exercised, at more than one
// starting schema; so is `run()` NOT stamping on either the unreadable road or
// a chain with a hole in it; so is the fresh-router free stamp, real and dry;
// so is a router already at schema landing no stamp on top of what is there;
// and so is the exact sentence a caller reads surviving from `bm.agent.ctl.
// meta.compatibility()` through `plan()` into `run()`, unslugged, the way O83
// asks.
//
// A STAMP THAT FAILS TO LAND IS NOTICED, AND IS ASSERTED AS SUCH BELOW - NOT
// AS A DEFECT. `run()`'s free stamp on a fresh router reads what `stamp()`
// answers and refuses rather than reporting a success it cannot back up; the
// per-step stamp inside the loop does the same. `meta.stamp()` can and does
// refuse - `packages/ci/probes/agent/ctl_features_meta.uc` proves it refuses
// under a short write, a chmod that will not take and a rename that will not
// land - and the fresh-router road is driven below with exactly that fault:
// `run()` answers `{ok:false, reason, from, applied:[]}`, naming both the
// schema it could not record and the underlying reason, rather than the
// `{ok:true}` a router whose stamp actually landed gets. THE PER-STEP ROAD
// THAT READS THE SAME WAY INSIDE THE LOOP IS NOW INDEPENDENTLY PROVABLE TOO
// (O91), in its own seam section below: a two-step chain seeded through
// `bm.api.bm_tree.attach({loadfile})`, with the same short-write fault armed
// from inside the SECOND step so the first step's stamp is already on disk
// before the fault exists.
//
// ONE SEAM OF ITS OWN, NAMED RATHER THAN LEFT IMPLICIT. Every OTHER door this
// file drives is the shared `fs` fake wired in through `registry.attach`, the
// same one `ctl_features_meta.uc` and `api-bm-tree.uc` use. `bm.api.bm_tree`'s
// `attach({loadfile})` is a second, narrower seam that module alone exposes -
// not a private stand-in for something the shared fake already covers, but
// the one door `loadfile` itself left nothing else able to reach (O91,
// D188). The sections below that use it say so again, locally, where they
// attach it.

import * as migrate from 'bm.agent.ctl.migrate';
import * as meta from 'bm.ctl.meta';
import * as tree from 'bm.api.bm_tree';
import * as apiFs from 'bm.api.fs';
import * as registry from 'registry';
import * as store from 'fs';
import * as faults from 'fs_faults';
import * as log from 'bm.lib.log';

import { isRefusal } from 'bm.lib.errors';
import { CONFIG_SCHEMA, RELEASE } from 'bm.version';
import { check, says, report } from 'probe';

// Declared above every use: a module-scope `const` below a function is an
// undeclared variable inside it, there being no hoisting.
const MIGRATIONS = '/usr/share/bm/migrations';
const META = '/etc/bm/state/meta.json';

// ------------------------------------------------------------------- helpers

/** One field, or null - so an assertion about an answer that came back null
 * is READ rather than a raise that stops every assertion after it. */
function field(value, key) {
	return (type(value) == 'object') ? value[key] : null;
}

/** An answer's keys, sorted - the shape a caller branches on, pinned as a
 * sentence so a key that appears or disappears is one WRONG line. */
function keyLine(value) {
	return (type(value) == 'object') ? join(',', sort(keys(value))) : 'NOT AN OBJECT';
}

/**
 * The stamp as it is ON DISK, parsed - or an empty record.
 *
 * Read through the fake's own `readfile` rather than through `meta.current()`
 * or `migrate.plan()`, which are among the things being tested: a `run()`
 * that answered ok and wrote nothing is invisible to any assertion that reads
 * it back through the same module that claimed it.
 */
function onDisk() {
	let text = store.readfile(META, null);

	if (type(text) != 'string')
		return {};

	try {
		let parsed = json(text);

		return (type(parsed) == 'object') ? parsed : {};
	}
	catch (e) {
		return {};
	}
}

/** Wipe the store and seed a `meta.json` with exactly `schema` and `release`
 * - the two fields every scenario below needs and nothing more, so a stamp's
 * other fields (`firstSeen`, `stampedAt`, `note`) are absent unless a
 * scenario seeds them itself. */
function seedMeta(schema, release) {
	store.wipe();
	store.seed(META, sprintf('{"schema":%d,"release":%J}', schema, release));
}

log.capture();

// -------------------------------------------------------------- the attach
//
// See this file's header for why an unasserted attach here is worse than the
// same mistake in a probe whose backing filesystem merely goes empty: the
// real `fs` C extension is not even linked into the ucode this suite runs
// (`-DFS_SUPPORT=OFF`), so every path below would read as absent from a
// module nothing has attached, and `available()`/`plan()`/`run()` would
// still answer something - just not because of anything this file seeded.

check('the fake filesystem is attached to bm.api.fs, which is the one door both bm.api.bm_tree.migrations() and bm.api.state read the disk through',
	registry.attach(apiFs, [ 'fs' ]).fs !== null, true);

store.wipe();
store.seed(META, '{"schema":2,"release":"2.4.1"}');

check('AND THE CONTROLLER READS THROUGH IT ON THE STATE SIDE - a schema seeded in the store is the one plan() reports this router is at, which the real filesystem could not answer',
	field(migrate.plan(), 'from'), 2);

store.wipe();
store.mkdir(MIGRATIONS, 0o755);

check('and on the migrations side too - a directory seeded into the store answers an array, not the null the real absolute path answers on this machine',
	type(migrate.available()), 'array');

// ------------------------------------------------------------------------ DIR

check('DIR is bm.api.bm_tree\'s own MIGRATIONS_DIR under its legacy name, not a second copy of the string',
	migrate.DIR, tree.MIGRATIONS_DIR);
check('which is the literal path a Makefile line installs the shipped migrations into',
	migrate.DIR, '/usr/share/bm/migrations');

// This build's own schema is pinned once, in the open, because every number
// in every scenario below is written against it.
check('this build wants schema 3, which is what the behind/level/ahead scenarios below assume',
	CONFIG_SCHEMA, 3);

// =========================================================== available()

// ----------------------------------------------- the null and the empty
//
// `bm.api.bm_tree.migrations()`'s own header: "An empty chain is the normal
// state at schema 1 ... a directory that would not open means I do not know
// what has to run". `available()` is asserted to keep that distinction all
// the way through rather than fold it, which is the one behaviour change
// this task makes over `bm/migrate.uc:90-93`'s `if (type(names) != 'array')
// return [];`.

log.capture();
store.wipe();

check('available() is null when /usr/share/bm/migrations will not list, never the [] that reads as "this router needs nothing"',
	migrate.available(), null);
says('and the api door\'s own line says the chain is unknown, not empty',
	log.find(/bm_tree\.migrations/), /unknown, not empty/);
check('available()\'s own loop never ran to add a second line on top of it - there was no row to judge',
	log.count(/migrate\.available/), 0);

store.mkdir(MIGRATIONS, 0o755);

check('a migrations directory that IS there and holds nothing answers an array - a different finding from an unread one',
	type(migrate.available()), 'array');
check('and it is empty', length(migrate.available()), 0);

// -------------------------------------------- names the pattern rejects
//
// `bm_tree.migrations()` filters on its own `MIGRATION` regex before ever
// attempting a load; a name that pattern rejects is never attempted, and
// SILENCE beside the attempted one is how that is proven (`api-bm-tree.uc`'s
// own header names this as the only proof available to it, for the same
// reason).

log.capture();
store.wipe();
store.seed(MIGRATIONS + '/readme.txt', 'not a migration at all');
store.seed(MIGRATIONS + '/01-short.uc', 'return { from: 1, to: 2 };');
store.seed(MIGRATIONS + '/002-Caps.uc', 'return { from: 2, to: 3 };');

check('names the pattern rejects leave available() exactly as empty as an unpopulated directory',
	length(migrate.available()), 0);
check('and none of them was ever attempted - nothing about a rejected name reaches logread',
	log.count(/readme\.txt|01-short|002-Caps/), 0);

// ------------------------------------------------ a name the pattern takes
//
// `001-witness.uc` IS attempted - `bm_tree.migrations()`'s own listDir saw it
// through the fake - and fails to load, because this process has no such
// file on its real disk. That failure is the api door's alone; `available()`
// never sees the row at all, because `bm_tree.migrations()` already dropped
// it.

log.capture();
store.wipe();
store.seed(MIGRATIONS + '/001-witness.uc', 'return { from: 1, to: 2, apply: function(ctx) { return true; } };');

check('a name the pattern takes reaches an attempt - available() is still an array, proving the fake\'s listing was read',
	type(migrate.available()), 'array');
check('but this process cannot load a real file at that absolute path, so the row never survives to reach validate()',
	length(migrate.available()), 0);
says('the attempt is named in logread, by the api door that made it',
	log.find(/001-witness\.uc/), /will not load/);
check('and available()\'s own loop still added nothing - there was no row for validate() to judge, so nothing for it to skip either',
	log.count(/migrate\.available/), 0);

// ================================================================== plan()

// ------------------------------------------------------- a router ahead
//
// `compat.reason` is a sentence, not a slug, and `plan()` carries it
// verbatim with no `slug` key beside it - deliberately, per this file's own
// header: this is not one of `bm.agent.model.migration`'s refusals, so there
// is no `explain()` on this road.

log.capture();
seedMeta(CONFIG_SCHEMA + 1, '9.9.9');

let compatAhead = meta.compatibility();
let planAhead = migrate.plan();

check('a router ahead of this build refuses to plan anything', field(planAhead, 'ok'), false);
check('shaped like a refusal to isRefusal(), though it is compat\'s report wearing that shape and not one of migration\'s own',
	isRefusal(planAhead), true);
check('the sentence is compat\'s own, byte for byte - this road does not reword it into anything of plan()\'s own',
	field(planAhead, 'reason'), field(compatAhead, 'reason'));
check('naming the schema found, built from the seed rather than typed in twice',
	index(field(planAhead, 'reason'), sprintf('schema %d', CONFIG_SCHEMA + 1)) >= 0, true);
check('from names the schema found on disk, not this build\'s own',
	field(planAhead, 'from'), CONFIG_SCHEMA + 1);
check('to is always this build\'s own target schema', field(planAhead, 'to'), CONFIG_SCHEMA);
check('steps is an empty array, not an absent key', length(field(planAhead, 'steps')), 0);
check('THERE IS NO slug ON THIS ROAD - a caller that learned to branch on plan().slug from the two roads below finds no such key here at all, which is the header\'s own deliberate choice and is pinned so a change to it is one somebody makes on purpose',
	keyLine(planAhead), 'from,ok,reason,steps,to');
check('and the migrations directory - left unset here - was never asked: an ahead router is refused before available() would have any reason to run',
	log.count(/bm_tree\.migrations/), 0);
check('nor did this file log anything of its own about it - the sentence is compat\'s to log, not plan()\'s',
	log.count(/migrate\.plan:/), 0);

// ------------------------------------------------------------- a fresh router
//
// Nobody has stamped this router at all: `bm.ctl.meta.compatibility()`
// answers `fresh:true` at the build's own schema, and `plan()` turns that
// into "start from here, so the loop below finds nothing to do".

log.capture();
store.wipe();

let planFresh = migrate.plan();

check('a router nobody has stamped is fresh', field(planFresh, 'ok'), true);
check('and says so in a key of its own', field(planFresh, 'fresh'), true);
check('starting from this build\'s own schema, there being no other to start from',
	field(planFresh, 'from'), CONFIG_SCHEMA);
check('ending at the same place, so nothing is pending', field(planFresh, 'to'), CONFIG_SCHEMA);
check('with an empty steps list', length(field(planFresh, 'steps')), 0);
check('and the migrations directory - also left unset here - was never asked either: a fresh router needs nothing from it, so its readability is never even checked',
	log.count(/bm_tree\.migrations/), 0);

// ------------------------------------------------ a router already current
//
// Stamped, and stamped exactly at this build's schema: not fresh, nothing
// pending, and - the point of this section, proven in run() below - nothing
// left for a migrate to do to it either.

log.capture();
seedMeta(CONFIG_SCHEMA, RELEASE);

let planLevel = migrate.plan();

check('a router already at this build\'s schema may run', field(planLevel, 'ok'), true);
check('and is not fresh - something has been written here before', field(planLevel, 'fresh'), false);
check('from is the schema found, which happens to equal the target', field(planLevel, 'from'), CONFIG_SCHEMA);
check('to agrees with it', field(planLevel, 'to'), CONFIG_SCHEMA);
check('with nothing pending', length(field(planLevel, 'steps')), 0);
check('and the migrations directory was never asked here either - there is nothing behind to check it for',
	log.count(/bm_tree\.migrations/), 0);

// --------------------------------------- a router behind an unreadable chain
//
// THE PROPERTY THIS TASK IS BUILT AROUND. A router genuinely behind this
// build, whose migration directory will not list, must be refused - not
// answered as though schema 1 (or 2) needed nothing.

log.capture();
seedMeta(1, '2.3.0');

let planUnreadable1 = migrate.plan();

check('a router behind this build with an unreadable migration directory is refused, never answered as a clean empty plan',
	field(planUnreadable1, 'ok'), false);
check('the slug names exactly this road', field(planUnreadable1, 'slug'), 'migrations-unreadable');
says('and the reason is the sentence an operator reads, not the slug beside it',
	field(planUnreadable1, 'reason'), /is unknown, not empty/);
check('naming the schema it could not carry this router past',
	index(field(planUnreadable1, 'reason'), 'schema 1') >= 0, true);
check('from is the schema this router is stamped at', field(planUnreadable1, 'from'), 1);
check('to is still this build\'s own target, not the next hop', field(planUnreadable1, 'to'), CONFIG_SCHEMA);
check('steps is empty, not merely absent', length(field(planUnreadable1, 'steps')), 0);
// PLAN() ITSELF WRITES NO LINE, and that is the repair the T38 verify made
// off this probe's own count. It used to write `migrate.plan: <reason>` on
// this road and this road only, so an unreadable directory reached logread
// THREE times for one fault - the api door's line about the listing, this
// one, and `run()`'s own - while the other two refusal roads out of `plan()`
// reached it once each. `run()` is the one caller that logs now, on all
// three roads. A caller that asks `plan()` directly prints the sentence
// itself, and the api door has already said the directory would not list.
check('plan() writes no line of its own - one refusal, one line, and the line belongs to run()',
	log.count(/migrate\.plan:/), 0);
says('the api door line about the listing is still there, which is what makes that silence safe',
	log.find(/bm_tree\.migrations:/), /would not list/);

log.capture();
seedMeta(2, '2.4.0');

let planUnreadable2 = migrate.plan();

check('the same refusal one schema further along names that schema instead',
	field(planUnreadable2, 'from'), 2);
check('the slug is unchanged - it is the road, not the number, that the slug names',
	field(planUnreadable2, 'slug'), 'migrations-unreadable');
check('and the sentence follows the number', index(field(planUnreadable2, 'reason'), 'schema 2') >= 0, true);

// ------------------------------------------- a router behind a chain with a hole
//
// The directory DOES list here - it is there and empty, which `bm_tree.
// migrations()` answers as `[]`, never `null`. `chain()` then refuses at the
// very first hop it cannot find, which is a DIFFERENT slug from the one
// above: an unreadable directory and an empty one are not the same finding,
// and a caller must be able to tell which of the two it is looking at.

log.capture();
seedMeta(1, '2.3.0');
store.mkdir(MIGRATIONS, 0o755);

let planGap1 = migrate.plan();

check('a router behind this build with a migration directory that lists but has nothing usable is refused at the first missing hop',
	field(planGap1, 'ok'), false);
check('shaped like a refusal to isRefusal() too', isRefusal(planGap1), true);
check('the slug is the model\'s own missing-hop, not this file\'s migrations-unreadable - an empty chain and an unreadable one are not the same finding and must not share a slug',
	field(planGap1, 'slug'), 'missing-hop');
says('the sentence names the exact hop, in words an operator reads',
	field(planGap1, 'reason'), /no migration from schema 1 to 2 is installed/);
check('from is the hop chain() could not find, which at the first hop agrees with the router\'s own schema',
	field(planGap1, 'from'), 1);
check('THE GOTCHA: to is still this build\'s OVERALL target (3), not the missing hop\'s own target (2) - a caller reading "to" as "what this hop would have reached" reads the wrong number',
	field(planGap1, 'to'), CONFIG_SCHEMA);
check('steps carries what chain() found before the gap, which at the very first hop is nothing',
	length(field(planGap1, 'steps')), 0);
check('and this road logs nothing of plan()\'s own - the sentence is the model\'s to log through run(), not plan()\'s to log here',
	log.count(/migrate\.plan:/), 0);

log.capture();
seedMeta(2, '2.4.0');
store.mkdir(MIGRATIONS, 0o755);

let planGap2 = migrate.plan();

check('one schema further along, the missing hop moves with it',
	field(planGap2, 'from'), 2);
says('and the sentence names the next pair of numbers, not the first pair repeated',
	field(planGap2, 'reason'), /no migration from schema 2 to 3 is installed/);
check('to is still pinned at this build\'s own target, exactly as it was one schema back',
	field(planGap2, 'to'), CONFIG_SCHEMA);

// ===================================================================== run()

// ---------------------------------------------------- a router ahead: refuses
//
// `run()` calls `plan()`, which for this road logs nothing of its own (see
// above); `run()`'s own `err(plan_.reason)` is therefore the ONLY line this
// scenario writes, which is the contrast the unreadable-chain scenario below
// draws against.

log.capture();
seedMeta(CONFIG_SCHEMA + 1, '9.9.9');

let runAhead = migrate.run(false);

check('run() refuses to touch anything on a router ahead of this build', field(runAhead, 'ok'), false);
check('carrying compat\'s own sentence, naming the schema found - not a plan() calling this a second time to compare against, which would double the very log line being counted below',
	index(field(runAhead, 'reason'), sprintf('schema %d', CONFIG_SCHEMA + 1)) >= 0, true);
check('applied is empty', length(field(runAhead, 'applied')), 0);
check('and the reply carries exactly ok, reason and applied - no slug, no from, no steps for a caller to mistake for a plan it could still inspect',
	keyLine(runAhead), 'applied,ok,reason');
says('the sentence reaches logread through this file\'s own err(), unslugged',
	log.find(/only understands/), /install the newer packages again/);
check('and it was written exactly once here - this road is not also logged inside plan(), unlike the unreadable-chain road below',
	log.count(/only understands/), 1);

// --------------------------------------- a router behind an unreadable chain
//
// THE ASSERTION THIS WHOLE TASK EXISTS FOR. run() must refuse, and it must
// NOT stamp anything on the way past - a router whose chain is unknown must
// not be left looking migrated.

log.capture();
seedMeta(1, '2.3.0');

let beforeUnreadable = onDisk();
let runUnreadable = migrate.run(false);
let afterUnreadable = onDisk();

check('run() refuses rather than treating an unreadable chain as nothing left to do',
	field(runUnreadable, 'ok'), false);
says('carrying the sentence, not the slug beside it - calling plan() again here to compare would double the very log line the next few assertions count',
	field(runUnreadable, 'reason'), /is unknown, not empty/);
check('applied stayed empty', length(field(runUnreadable, 'applied')), 0);
check('THE RECORD ON DISK IS UNTOUCHED - the schema this router reads at afterward is the very one it read at before the call',
	afterUnreadable.schema, beforeUnreadable.schema);
check('and so is the release that stamped it - nothing about the old record moved',
	afterUnreadable.release, beforeUnreadable.release);
// ONE LINE, NOT TWO. This block used to pin the double: `plan()` wrote a
// prefixed line and `run()` wrote the same finding again, bare, so an
// operator counting lines in logread saw one fault as two. `plan()` is
// silent now and this is the only line.
check('plan() adds no prefixed line of its own on this road any more',
	log.count(/error migrate\.plan: the migration directory/), 0);
says('run() logs the finding, once, through its own err()',
	log.find(/error the migration directory would not list/), /is unknown, not empty/);
check('exactly once, not once per read', log.count(/error the migration directory would not list/), 1);

// -------------------------------------------- a router behind a chain with a hole

log.capture();
seedMeta(2, '2.4.0');
store.mkdir(MIGRATIONS, 0o755);

let beforeGap = onDisk();
let runGap = migrate.run(false);
let afterGap = onDisk();

check('a chain with a hole in it is refused by run() too, not just by plan()', field(runGap, 'ok'), false);
says('naming the missing hop in the sentence, not the slug',
	field(runGap, 'reason'), /no migration from schema 2 to 3 is installed/);
check('applied is empty', length(field(runGap, 'applied')), 0);
check('and nothing was stamped here either - the record this router reads afterward is the one it read before',
	afterGap.schema, beforeGap.schema);
check('this road is logged once, not twice - plan() itself writes no line for a missing hop, so only run()\'s own err() fires',
	log.count(/no migration from schema 2 to 3/), 1);

// -------------------------------------------------------- a fresh router, for real
//
// The one road that DOES write to disk without a single migration having
// run: a fresh router is stamped at the build's own schema so the NEXT
// migrate can tell "already handled" from "never seen this router before".

log.capture();
store.wipe();

check('nothing is on disk before the very first migrate', store.stat(META), null);

let runFreshReal = migrate.run(false);

check('a fresh router\'s first migrate answers ok', field(runFreshReal, 'ok'), true);
check('from is this build\'s own schema, there being no other to report', field(runFreshReal, 'from'), CONFIG_SCHEMA);
check('to is the same, so nothing was ever going to run', field(runFreshReal, 'to'), CONFIG_SCHEMA);
check('applied is empty - a fresh router runs no step, it is only stamped', length(field(runFreshReal, 'applied')), 0);
check('the success reply carries exactly ok, from, to and applied',
	keyLine(runFreshReal), 'applied,from,ok,to');

let stampedFresh = onDisk();

check('AND THE STAMP LANDED - schema on disk is now this build\'s own', stampedFresh.schema, CONFIG_SCHEMA);
check('with the note a person reads back through bmctl schema', stampedFresh.note, 'first install');
check('and the release that wrote it', stampedFresh.release, RELEASE);
check('firstSeen and stampedAt agree, because one time() answered both on this, the very first stamp',
	stampedFresh.firstSeen, stampedFresh.stampedAt);

// ---------------------------------------------------- a fresh router, dry run
//
// `dryRun` must run nothing - and for the empty-steps road, "nothing" means
// the free stamp does not happen either. The RETURNED shape is identical to
// the real run above; only the disk tells the two apart.

log.capture();
store.wipe();

let runFreshDry = migrate.run(true);

check('a dry run over a fresh router still answers ok', field(runFreshDry, 'ok'), true);
check('with the same from a real run would have reported', field(runFreshDry, 'from'), CONFIG_SCHEMA);
check('the same to as well', field(runFreshDry, 'to'), CONFIG_SCHEMA);
check('applied is still empty - there was nothing to run either way', length(field(runFreshDry, 'applied')), 0);
check('BUT NOTHING WAS WRITTEN - dryRun promises to run nothing, and the free stamp is part of what running does',
	store.stat(META), null);

// ------------------------------------------------ a router already current, for real
//
// Not fresh, and already at the target: run() must answer ok with nothing
// applied AND must leave the existing record exactly as it found it - only a
// FRESH router earns the free stamp, and this one already has a stamp of its
// own that a migrate must not overwrite for no reason.

log.capture();
store.wipe();
store.seed(META, sprintf('{"schema":%d,"release":"2.5.0","firstSeen":1600000000,"stampedAt":1600000100,"note":"a stamp from before this migrate ran"}', CONFIG_SCHEMA));

let beforeLevel = onDisk();
let runLevelReal = migrate.run(false);
let afterLevel = onDisk();

check('a router already at this build\'s schema answers ok with nothing applied', field(runLevelReal, 'ok'), true);
check('applied is empty', length(field(runLevelReal, 'applied')), 0);
check('and is NOT re-stamped - stampedAt is exactly what it was before the call',
	afterLevel.stampedAt, beforeLevel.stampedAt);
check('the note from before survives untouched', afterLevel.note, beforeLevel.note);
check('and so does the release that wrote the ORIGINAL stamp, not this build\'s own',
	afterLevel.release, beforeLevel.release);

// ------------------------------------------- a router already current, dry run
//
// Same shape, dry: there was no stamp to skip in the first place, since
// `plan_.fresh` is false either way - proven by leaving the record
// unchanged under BOTH dryRun values, not just one.

log.capture();
store.wipe();
store.seed(META, sprintf('{"schema":%d,"release":"2.5.0","firstSeen":1600000000,"stampedAt":1600000100,"note":"a stamp from before this migrate ran"}', CONFIG_SCHEMA));

let beforeLevelDry = onDisk();
let runLevelDry = migrate.run(true);
let afterLevelDry = onDisk();

check('a dry run over a router already at schema still answers ok', field(runLevelDry, 'ok'), true);
check('and changes nothing on disk - there was nothing this road would ever have written',
	afterLevelDry.stampedAt, beforeLevelDry.stampedAt);

// ================================ REPAIRED: a failed stamp is a failed migrate
//
// `run()`'s free stamp for a fresh router now READS what `stamp()` answers
// rather than calling it in statement position and moving on. `meta.stamp()`
// can refuse: `ctl_features_meta.uc` proves it refuses under a short write,
// an unchmoddable target and a rename that will not land, and in every one
// of those three cases the record on disk stays the OLD one. Driven here
// with the same short-write fault, this is the assertion that the refusal
// now reaches `run()`'s own answer instead of being read and thrown away.

log.capture();
store.wipe();
faults.arm('short', 0);

let runFreshFailedStamp = migrate.run(false);

faults.arm('short', null);

// PINNED AS THE REPAIR. `run()` used to call `meta.stamp()` in statement
// position and never read what came back - 2.5.0's shape, kept through the
// port - so a write that never reached disk answered `ok:true` here,
// indistinguishable from a landed stamp by every key of the reply, while
// the router went on reading as a fresh install on every boot after it.
// The answer is read now, on this road and on the per-step one below.
check('a fresh install whose stamp did not save is a FAILURE, not a success nobody can tell apart from one',
	field(runFreshFailedStamp, 'ok'), false);
says('and the sentence says what the router will do next time, not only that a write failed',
	field(runFreshFailedStamp, 'reason'), /read it as a fresh install again/);
check('applied is empty, because nothing ran - only the stamp was owed',
	length(field(runFreshFailedStamp, 'applied')), 0);
check('from is still reported, so a caller knows which schema the claim was about',
	field(runFreshFailedStamp, 'from'), CONFIG_SCHEMA);
check('AND NOTHING IS ON DISK - a router this reply calls migrated has no record of it at all, and the next boot reads it as fresh all over again, silently, forever, until the underlying write can land',
	store.stat(META), null);
says('the failure is not hidden from logread even though it is hidden from the caller - meta.stamp()\'s own line is still there for whoever goes looking',
	log.find(/was not saved/), /the stamp on disk is unchanged/);

// =========================================== THE SEAM: bm.api.bm_tree.attach({loadfile})
//
// O91, D188. Every section above drove `available()`, `plan()` and `run()`
// without ever needing a step to load. Everything below needs exactly that,
// and reaches it through the one seam `bm.api.bm_tree` admits - a loader
// attached in place of the builtin `loadfile` `migrations()` would otherwise
// call. `scripts` maps an absolute path to a zero-argument function that
// answers the descriptor `loadfile(path, opts)()` would have; `fakeLoad`
// is the loader itself, attached once and read fresh by `bm_tree.migrations()`
// on every call, so each section below only has to replace what `scripts`
// holds.

let scripts = {};

function fakeLoad(path, opts) {
	let make = scripts[path];

	return function() {
		return (type(make) == 'function') ? make() : null;
	};
}

log.capture();

check('bm.api.bm_tree.attach({loadfile}) accepts a loader shaped like the builtin - the seam this whole section depends on',
	tree.attach({ loadfile: fakeLoad }), true);

// --------------------------------------------------- property 1: validate()
//
// `available()`'s loop is supposed to hand every row `bm_tree.migrations()`
// finds to `bm.agent.model.migration.validate()` and keep only what passes.
// Two rows here: one that moves exactly one schema step and one that jumps
// two - `validate()`'s own `not-one-step` refusal
// (`bm/agent/model/migration.uc:113-120`). If `available()`'s loop were not
// actually wired to `validate()`, both would survive unfiltered.

log.capture();
store.wipe();
store.seed(MIGRATIONS + '/001-one-step.uc', 'seam-provided; the store never loads this');
store.seed(MIGRATIONS + '/002-two-step.uc', 'seam-provided; the store never loads this');

scripts = {};
scripts[MIGRATIONS + '/001-one-step.uc'] = function() {
	return { from: 1, to: 2, describe: 'moves one step', apply: function(ctx) { return true; } };
};
scripts[MIGRATIONS + '/002-two-step.uc'] = function() {
	return { from: 2, to: 4, describe: 'jumps a schema', apply: function(ctx) { return true; } };
};

let avail = migrate.available();

check('validate() is actually consulted for each row bm_tree.migrations() hands back - property 1 of O91, unreachable before this seam',
	length(avail), 1);
check('the row that moves exactly one schema step is the one that survived',
	field(avail[0], 'from'), 1);
says('and the row validate() refused for a two-schema jump is named in available()\'s own log line',
	log.find(/migrate\.available:/), /not-one-step/);

// ------------------------------------------------- property 4: the basename
//
// `applied[].file` is supposed to be the migration's basename - the value
// `validate()` stamped onto the step - never the absolute path
// `bm_tree.migrations()` built the row from.

log.capture();
seedMeta(2, '2.4.0');
store.seed(MIGRATIONS + '/002-basename.uc', 'seam-provided; the store never loads this');

scripts = {};
scripts[MIGRATIONS + '/002-basename.uc'] = function() {
	return { from: 2, to: 3, describe: 'names itself', apply: function(ctx) { return true; } };
};

let runBasename = migrate.run(false);

check('the seeded step ran and stamped', field(runBasename, 'ok'), true);
check('applied[].file is the basename validate() stamped onto the step - property 4 of O91, unreachable before this seam',
	field(runBasename, 'applied')[0].file, '002-basename.uc');
check('not the absolute path bm_tree.migrations() built the row from',
	field(runBasename, 'applied')[0].file == MIGRATIONS + '/002-basename.uc', false);

// ----------------------------------------------------- property 3: dryRun
//
// `dryRun` is supposed to list a step in `applied` without ever calling its
// `apply` - the seeded step records whether it ran at all, which is a
// property no un-loadable step could ever have shown either way.

log.capture();
seedMeta(2, '2.4.0');
store.seed(MIGRATIONS + '/002-dry.uc', 'seam-provided; the store never loads this');

let sawApply = false;

scripts = {};
scripts[MIGRATIONS + '/002-dry.uc'] = function() {
	return { from: 2, to: 3, describe: 'must not run', apply: function(ctx) {
		sawApply = true;

		return true;
	}};
};

let runDry = migrate.run(true);
let afterDry = onDisk();

check('a dry run over the seeded step still answers ok', field(runDry, 'ok'), true);
check('and still lists the step it would have run', length(field(runDry, 'applied')), 1);
check('naming it by file', field(runDry, 'applied')[0].file, '002-dry.uc');
check('BUT THE STEP\'S OWN apply() NEVER RAN - property 3 of O91, unreachable before this seam',
	sawApply, false);
check('and nothing was written for a step dryRun only listed',
	afterDry.schema, 2);

// --------------------------------------- property 2: stamped after EACH step
//
// A two-step chain, and the fault is armed from INSIDE the second step's own
// `apply` - so the first step's stamp has already reached disk before the
// fault exists, and only the second step's write fails. `run()` must refuse,
// and the record on disk must stop exactly where the second step's stamp did
// not land: past the first step, short of the second.

log.capture();
seedMeta(1, '2.3.0');
store.seed(MIGRATIONS + '/001-chain-a.uc', 'seam-provided; the store never loads this');
store.seed(MIGRATIONS + '/002-chain-b.uc', 'seam-provided; the store never loads this');

scripts = {};
scripts[MIGRATIONS + '/001-chain-a.uc'] = function() {
	return { from: 1, to: 2, describe: 'first', apply: function(ctx) { return true; } };
};
scripts[MIGRATIONS + '/002-chain-b.uc'] = function() {
	return { from: 2, to: 3, describe: 'second', apply: function(ctx) {
		// Armed from inside the step that is about to be stamped: the first
		// step's stamp has already landed, so only THIS write fails.
		faults.arm('short', 0);

		return true;
	}};
};

let beforeChain = onDisk();
let runChain = migrate.run(false);
let afterChain = onDisk();

faults.arm('short', null);

check('the chain refuses when the second step\'s stamp will not land',
	field(runChain, 'ok'), false);
says('naming the step whose stamp did not save', field(runChain, 'reason'), /002-chain-b\.uc/);
check('applied carries only the step whose stamp actually landed',
	length(field(runChain, 'applied')), 1);
check('and names it by its basename, not a path', field(runChain, 'applied')[0].file, '001-chain-a.uc');
check('the record before the run named the schema the router actually started at',
	beforeChain.schema, 1);
check('THE FIRST STEP\'S STAMP REACHED DISK ON ITS OWN - property 2 of O91: each step stamps as it finishes, not once at the end',
	afterChain.schema, 2);

// ---------------------------------------------------------- property 5: ctx
//
// `ctx` - `{state, cursor, notice, debug}` - is supposed to reach a step, and
// a step's own `ctx.notice(...)` is supposed to reach the log capture.

log.capture();
seedMeta(2, '2.4.0');
store.seed(MIGRATIONS + '/002-ctx.uc', 'seam-provided; the store never loads this');

let seenCtx = null;

scripts = {};
scripts[MIGRATIONS + '/002-ctx.uc'] = function() {
	return { from: 2, to: 3, describe: 'reads ctx', apply: function(ctx) {
		seenCtx = ctx;
		ctx.notice('the seam reached this step - property 5 of O91');

		return true;
	}};
};

let runCtx = migrate.run(false);

check('the seeded step ran and stamped', field(runCtx, 'ok'), true);
check('ctx.state is bm.api.state, the door a migration reads and writes router state through',
	(type(seenCtx) == 'object' && type(seenCtx.state) == 'object' && type(seenCtx.state.read) == 'function'), true);
check('ctx.cursor is a callable uci cursor factory', type(seenCtx.cursor), 'function');
check('ctx.debug is callable', type(seenCtx.debug), 'function');
check('ctx.notice is callable - CTX REACHED THE STEP, property 5 of O91, unreachable before this seam',
	type(seenCtx.notice), 'function');
says('and calling it through ctx reached the log capture',
	log.find(/the seam reached this step/), /property 5 of O91/);

report();
