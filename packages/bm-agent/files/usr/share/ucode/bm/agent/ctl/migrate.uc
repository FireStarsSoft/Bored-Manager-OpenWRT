// One step at a time, forwards only, and safe to run twice.
//
// The controller half of `bm/migrate.uc:1-194`, moved under
// `bm/agent/ctl/` at T38. Three rules, carried unchanged from the legacy
// header because nothing about the argument changed, only who enforces it:
//
//   Every step moves exactly one number. A single migration that jumps from 1
//   to 4 cannot be resumed after a power cut half way through it, and a
//   router that has been offline for three releases is the normal case, not
//   the exotic one.
//
//   Every step is idempotent. It runs again after a crash that happened
//   between the change and the stamp, so "add this option if it is missing"
//   is the shape every one of them has to take.
//
//   Nothing goes backwards. There is no `down`, deliberately. Undoing a
//   migration correctly needs the data the migration threw away; the honest
//   way back is the snapshot taken before the update ran.
//
// WHAT MOVED, AND WHY THIS FILE IS SHORTER THAN THE ONE IT REPLACES. Legacy
// `describe(name)` (the flat `bm/migrate.uc`, deleted at T43) did three things
// in one function: it `loadfile`d a path, it judged the shape of what came
// back, and it logged the judgement. A `ctl` file may not call `loadfile`
// (`packages/docs/layers.md#table:loadfile`, O20), so that is gone from here
// entirely - `bm.api.bm_tree.
// migrations()` (`bm/api/bm_tree.uc:438-489`) now does the loading, for every
// caller, once. What is left in `available()` below is the middle third only:
// hand each row to `bm.agent.model.migration.validate()`, keep what passes,
// log what does not. The api reports what is on disk; the model judges the
// shape; this file decides what to do about a chain of them. Three layers,
// three questions, and none of them the other's to answer.
//
// THE ROW GAINED TWO KEYS SO THIS FILE COULD LOSE A DOOR. Before T38,
// `bm.api.bm_tree.migrations()` answered `{path, from, to}` - an inventory,
// not enough to RUN a chain - so this file kept its own `loadfile(DIR + '/'
// + name, {raw_mode:true})` beside the api's, and every migration on this
// router was loaded twice, through two doors, on every `bmctl migrate`.
// `describe` and `apply` travel with the row now (`bm/api/bm_tree.uc:
// 371-379`), which is what makes ONE door enough.
//
// THE `null` FROM `migrations()` IS LOAD-BEARING, AND THIS IS THE DEFECT T38
// CLOSES. `bm.api.bm_tree.migrations()`'s own header (`bm/api/bm_tree.uc:
// 345-351`) states it plainly: "An empty chain is the normal state at schema
// 1 and means there is nothing to run; a directory that would not open means
// I do not know what has to run, and a caller that read the second as the
// first would stamp this router as migrated and then apply the next
// release's code to data nothing had converted." Legacy `available()`
// (`bm/migrate.uc:90-93`) folded exactly that distinction away:
//
//   let names = lsdir(DIR);
//   if (type(names) != 'array')
//       return [];
//
// - and it did so SILENTLY, with no `err()` on the road at all, so a router
// whose `/usr/share/bm/migrations` would not list (a full overlay, a
// half-finished apk transaction, a permissions fault) answered `plan()` an
// empty, OK chain - indistinguishable from a router genuinely at the current
// schema. `available()` below does not fold: it answers `null` when
// `bm.api.bm_tree.migrations()` does, and `plan()` turns that `null` into a
// REFUSAL rather than a clean empty plan, with its own line in `logread`.
// This is new behaviour, not a port - 2.5.0 has no equivalent road - and it
// is the one place in this file where the source does not win.
//
// WHAT `ctx` LOOKS LIKE NOW, AND WHAT A MIGRATION AUTHOR HAS TO KNOW. Legacy
// `run()` built `{ state: state, cursor: cursor, notice: notice, debug:
// debug }` (`bm/migrate.uc:165`) with `cursor` imported straight off the `uci`
// C module (`bm/migrate.uc:25`: `import { cursor } from 'uci';`) and `state`
// off the legacy flat `bm.state`. Neither door is open to a `ctl` file: it may
// not import a C module directly (`packages/docs/layers.md#table:layers`), and the
// legacy `bm.state` is superseded by `bm.api.state` the same way the legacy
// `bm.meta` was superseded by `bm.ctl.meta`. `ctx.state` is `bm.api.state`
// here, unchanged in the four names a migration would call
// (`read`/`write`/`remove`/`list`) and
// unchanged in what each answers except the one difference `bm/api/state.uc`'s
// own header names - a name outside `^[A-Za-z0-9_-]{1,48}$` is now a refusal
// instead of `null` - which no migration file has ever depended on.
//
// `ctx.cursor` IS THE SUBSTITUTION THAT NEEDED AN ANSWER, NOT AN ASSUMPTION.
// The legacy value was the raw factory itself: calling `ctx.cursor(...)`
// opened a fresh `uci` cursor exactly as calling `cursor(...)` from the `uci`
// module would, with up to four positional arguments (config dir, override
// dir, save dir, options - `bm/api/uci_cursor.uc:1-10`, `:187-209` cites the
// C doc-comments for the exact signature). `bm.api.uci.open` (`bm/api/uci.uc:
// 113-115`) is the api layer's own cursor factory, written for precisely this
// need - its own docstring calls it out as "a cursor, for the one caller that
// genuinely needs one" - and it is bound here as `ctx.cursor` UNCHANGED: a
// migration still calls `ctx.cursor()` and gets back an ordinary uci cursor
// resource with `get_all`/`foreach`/`set`/`commit` on it, exactly as before.
// THE GAP, REPORTED RATHER THAN HIDDEN: `bm.api.uci.open` takes one argument,
// an options object, and reads only `.strict` off it (`bm/api/uci_cursor.uc:
// 187-197`) - the three directory arguments the raw factory took positionally
// are pinned at their defaults (`/etc/config`, `/var/run/uci`, unset) and
// cannot be overridden through this door. Neither shipped migration exercises
// this at all - `001-pppoe-pool-v2.uc` and `002-wanbind-scoped-instances.uc`
// call only `ctx.notice` - so the substitution is inherited, not proven, and
// is written down here for the first migration author who reaches for
// `ctx.cursor` and finds the four-argument call gone.
//
// THE REFUSAL SHAPE FROM `bm.agent.model.migration` IS IN THE MIDDLE OF
// CHANGING UNDERNEATH THIS FILE. A sibling task (O83) is moving that model's
// refusals from an English sentence in `reason` to a slug in `reason` with
// the sentence in `detail` - the house pattern T37's `guard.finish()` and
// `snapshot.refuse()` already use. `bmctl schema` prints `reason` from this
// file's own replies verbatim (`bm/agent/view/cli_print.uc:86-104`) and that
// sentence must not change out from under it, so `explain()` below reads
// BOTH shapes: the sentence is `detail` when there is one, `reason` otherwise
// - which is the whole of `reason` before O83 lands, so this file works
// unchanged either side of that task landing in either order. The sentence
// goes back into this file's own `reason`; the slug travels beside it as
// `slug`, which is new and additive, never a replacement for the sentence a
// caller already depends on.
//
// EVERY `bm/<name>.uc:NN` ABOVE AND BELOW NAMES A LINE OF THE 2.5.0 BODY, NOT
// OF WHAT IS AT THAT PATH NOW. `bm/migrate.uc` becomes a SHIM in this same
// task - a few dozen lines of re-export - so those line numbers resolve to
// nothing, or worse, to a line of the shim that says something else entirely.
// They are kept because a reader comparing this port against the release it
// came from needs to know WHERE in that file each decision sat, and `git
// show` is where the file itself is.
//
// Layer: ctl (ceiling 700 code lines). It reaches OpenWrt only through
// `bm.api.*`, decides through `bm.agent.model.migration`, and calls sideways
// into `bm.ctl.meta` (no feature, so the shared-ctl exception at
// `layers.md#anchor:feature-scoping` covers the edge) for the schema stamp -
// there is no `loadfile`, no `system()` and no C-module import in it.

import { MIGRATIONS_DIR, migrations as readTree } from 'bm.api.bm_tree';
import { chain, validate } from 'bm.agent.model.migration';
import { compatibility, stamp } from 'bm.ctl.meta';
import { open as openCursor } from 'bm.api.uci';
import * as state from 'bm.api.state';
import { isOk, reasonOf } from 'bm.lib.errors';
import { debug, err, notice } from 'bm.lib.log';
import { CONFIG_SCHEMA } from 'bm.version';

/** Where the chain lives on disk - `bm.api.bm_tree.MIGRATIONS_DIR`
 * (`/usr/share/bm/migrations`) under its legacy name, since `bm/migrate.
 * uc:33` is what a caller outside this tree still resolves through the shim. */
export const DIR = MIGRATIONS_DIR;

/**
 * The basename a step's `path` ends in - `001-pppoe-pool-v2.uc` out of
 * `/usr/share/bm/migrations/001-pppoe-pool-v2.uc`.
 *
 * `bm.agent.model.migration.validate()` wants this as its `name` argument to
 * stamp onto the step as `.file` (`bm/agent/model/migration.uc:84-95`), and
 * `bm.api.bm_tree.migrations()` hands back the whole path rather than the
 * name because the path is what it had to build to `loadfile` the file
 * (`bm/api/bm_tree.uc:411`). Every path here was built by that function as
 * `MIGRATIONS_DIR + '/' + name`, so splitting on the last `/` is exact, not a
 * guess.
 */
function basenameOf(path) {
	let parts = split(path, '/');

	return parts[length(parts) - 1];
}

/**
 * The sentence a caller reads, and the slug beside it - from a refusal that
 * came out of `bm.agent.model.migration`. See the header's O83 paragraph for
 * why both shapes have to be read: before that task lands, `detail` is
 * absent and the sentence IS `reason`; after, `reason` is the slug and
 * `detail` carries the sentence this returns as `.reason`.
 */
function explain(refusal) {
	let slug = reasonOf(refusal);
	let sentence = (type(refusal) == 'object' && type(refusal.detail) == 'string' && length(refusal.detail))
		? refusal.detail
		: slug;

	return { reason: sentence, slug: slug };
}

/**
 * Every migration on this router that validates, lowest `from` first - or
 * `null` when `/usr/share/bm/migrations` would not list.
 *
 * `bm.api.bm_tree.migrations()` already orders the rows by `from`
 * (`bm/api/bm_tree.uc:446`) and already skips a file that will not load or
 * that answers no `{from, to}` at all; what is left for `validate()` to add
 * is the two checks a directory listing cannot make - that `apply` is a
 * function and that the hop is exactly one schema step
 * (`bm/agent/model/migration.uc:84-96`). A row `validate()` refuses is
 * skipped and logged, the way `describe()` skipped and logged one at
 * `bm/migrate.uc:82-84` - and because a chain is already in `from` order
 * before this loop runs, skipping never has to reorder anything, so there is
 * no second call to `bm.agent.model.migration.order()` here.
 *
 * THE `null` IS NOT FOLDED TO `[]`. See the header's paragraph naming this as
 * the one defect T38 closes rather than ports: `plan()` below is the one
 * caller, and it is the one that decides what a `null` here means for a
 * router, which is why the fold does not happen a second time on the way out
 * of this function either.
 */
export function available() {
	let rows = readTree();

	if (rows === null)
		return null;

	let out = [];

	for (let step in rows) {
		let name = basenameOf(step.path);
		let checked = validate(step, name);

		if (!checked.ok) {
			let said = explain(checked);

			err('migrate.available: ' + said.reason + ((said.slug != said.reason) ? ' [' + said.slug + ']' : ''));

			continue;
		}

		push(out, checked.step);
	}

	return out;
};

/**
 * What running would do, without doing any of it.
 *
 * A missing step is found here rather than half way through: the chain is
 * built end to end first, so a router three releases behind either has every
 * step it needs or is told which one is absent before a single file is
 * touched. `bm/migrate.uc:115-139`, ported.
 */
export function plan() {
	let compat = compatibility();

	// `compat.reason` IS A SENTENCE, NOT A SLUG, AND STAYS THAT WAY. This is
	// not one of `bm.agent.model.migration`'s refusals - `bm.ctl.meta.
	// compatibility()`'s own header (`bm/ctl/meta.uc:279-289`) states
	// its `reason` is a report about this router, printed verbatim by two
	// callers with no view between them, and explicitly not to be slugged. No
	// `explain()` here for that reason.
	if (!compat.ok)
		return { ok: false, reason: compat.reason, from: compat.schema, to: CONFIG_SCHEMA, steps: [] };

	// A router nobody has stamped is a fresh install: its data was written by
	// this build, so there is nothing to move it from.
	let from = compat.fresh ? CONFIG_SCHEMA : compat.schema;

	if (from >= CONFIG_SCHEMA)
		return { ok: true, fresh: compat.fresh, from: from, to: CONFIG_SCHEMA, steps: [] };

	let found = available();

	// THE REFUSAL LEGACY DID NOT HAVE. `found === null` means
	// `/usr/share/bm/migrations` would not list - this router's chain is
	// unknown, not empty - and answering `{ok:true, steps:[]}` for that would
	// be indistinguishable from a router genuinely at schema `from`, which is
	// the exact confusion `bm.api.bm_tree.migrations()`'s header warns about.
	// NOT LOGGED HERE, and that is a correction made at the T38 verify rather
	// than the shape this file was written with. It logged
	// `migrate.plan: <reason>` on this road and this road only, so an
	// unreadable directory reached `logread` THREE times for one fault -
	// `bm_tree.migrations()`'s own line about the listing, this one, and
	// `run()`'s `err(plan_.reason)` below - while the other two refusal roads
	// out of this function reached it once each, from `run()`. Two lines in
	// `logread` for one failure is what `bm/api/fs_write.uc:39-43` declines
	// to do, and three is worse; the probe counted them.
	//
	// `run()` is the one caller that logs, on all three roads, so the count
	// is one per failure whichever road it took. A caller that asks `plan()`
	// DIRECTLY - `bmctl schema` - prints the sentence itself and gets no
	// line from here, which is 2.5.0's behaviour and is not a silence: the
	// api door has already said `/usr/share/bm/migrations would not list` on
	// exactly this road.
	if (found === null) {
		let reason = 'the migration directory would not list, so what this router needs to run from schema ' +
			from + ' is unknown, not empty - it is refused rather than answered as a router already at schema ' +
			from;

		return { ok: false, reason: reason, slug: 'migrations-unreadable', from: from, to: CONFIG_SCHEMA, steps: [] };
	}

	// The chain itself is `bm.agent.model.migration.chain()`: given the schema
	// this router is at, the one this build wants and every step that
	// validated, it either answers the ordered list or names the exact hop
	// that is missing - and it carries the steps it DID find on the refusal,
	// which is what lets a caller say how far this router could get.
	let built = chain(from, CONFIG_SCHEMA, found);

	if (!built.ok) {
		let said = explain(built);

		return { ok: false, reason: said.reason, slug: said.slug, from: from, to: CONFIG_SCHEMA, steps: built.steps };
	}

	return { ok: true, fresh: false, from: from, to: CONFIG_SCHEMA, steps: built.steps };
};

/**
 * Run the chain, stamping after each step.
 *
 * Stamping between steps rather than once at the end is what makes a crash
 * recoverable: the next run starts from the last step that finished, and the
 * step that was interrupted runs again - which is exactly what idempotence
 * buys. `bm/migrate.uc:148-194`, ported.
 *
 * THE EARLY FAILURE BRANCH CARRIES NO `from`, AND THAT IS THE SOURCE, NOT AN
 * OMISSION MADE HERE. `bm/migrate.uc:151-154` returns `{ok:false, reason,
 * applied:[]}` with no `from` key even though `plan_.from` is always defined
 * on that road; only the loop's own failure branch below adds `from:
 * plan_.from` (`bm/migrate.uc:186`). The two branches disagree in 2.5.0 and
 * this port keeps the disagreement rather than "fixing" it, because neither
 * shipped caller depends on `from` being there - `bm/agent/view/cli_print.uc:136-141` prints
 * `result.reason` and `result.applied` on failure and never reads `result.
 * from`.
 */
export function run(dryRun) {
	let plan_ = plan();

	if (!plan_.ok) {
		err(plan_.reason);

		return { ok: false, reason: plan_.reason, applied: [] };
	}

	if (!length(plan_.steps)) {
		// Stamp a fresh router on the way past, so that the next update can
		// tell "never been here" from "already at the current schema".
		//
		// AND READ WHAT CAME BACK (T38 verify). 2.5.0 called `stamp()` in
		// statement position, and so did this port until the probe measured
		// it: a write that never reached disk answered `ok:true` here,
		// indistinguishable from a landed stamp by every key of the reply,
		// while the router kept reading as fresh on every boot after it -
		// silently, for ever, until the underlying write could land. The
		// sentence is `meta.stamp`'s own; it is already in `logread`
		// (`agent/ctl/meta.uc:236-239`), and now it is in the answer too.
		if (plan_.fresh && !dryRun) {
			let stamped = stamp(CONFIG_SCHEMA, 'first install');

			if (!isOk(stamped)) {
				let reason = 'this router was migrated to schema ' + CONFIG_SCHEMA +
					' but the stamp recording that did not save (' + reasonOf(stamped) +
					'), so the next start will read it as a fresh install again';

				err(reason);

				return { ok: false, reason: reason, from: plan_.from, applied: [] };
			}
		}

		return { ok: true, from: plan_.from, to: plan_.to, applied: [] };
	}

	// `ctx.cursor` and `ctx.state` are the two substitutions the header's
	// paragraphs argue for; `ctx.notice` and `ctx.debug` are unchanged names
	// bound to `bm.lib.log`'s functions of the same names.
	let ctx = { state: state, cursor: openCursor, notice: notice, debug: debug };
	let applied = [];

	for (let step in plan_.steps) {
		if (dryRun) {
			push(applied, { file: step.file, from: step.from, to: step.to, describe: step.describe });

			continue;
		}

		notice(sprintf('migrating schema %d -> %d (%s)', step.from, step.to, step.file));

		try {
			step.apply(ctx);
		}
		catch (e) {
			let reason = sprintf('migration %s failed: %s', step.file, e);

			err(reason);

			// Deliberately no attempt to undo. The step may have written
			// half of what it meant to, and guessing which half is how data
			// gets lost; the stamp still says the schema this router was at
			// when it began, so a fixed release runs the same step again
			// from the same place.
			return { ok: false, reason: reason, from: plan_.from, applied: applied };
		}

		// THE STAMP IS READ HERE TOO, and a refusal STOPS the chain. The
		// step itself ran and cannot be undone; what has not happened is the
		// record of it, so the schema on disk is now BEHIND the data. Running
		// the next step on top of that would put it further behind, and a
		// crash after it would resume from a number that no longer describes
		// anything. Stopping leaves the honest state: the steps that ran are
		// named in `applied`, they are all idempotent by rule, and a fixed
		// release re-runs from the last number that DID save.
		let recorded = stamp(step.to, step.file);

		if (!isOk(recorded)) {
			let reason = sprintf('migration %s ran but its schema stamp did not save (%s), so this router now reads at a schema behind its own data',
				step.file, reasonOf(recorded));

			err(reason);

			return { ok: false, reason: reason, from: plan_.from, applied: applied };
		}

		push(applied, { file: step.file, from: step.from, to: step.to, describe: step.describe });
	}

	return { ok: true, from: plan_.from, to: plan_.to, applied: applied };
};
