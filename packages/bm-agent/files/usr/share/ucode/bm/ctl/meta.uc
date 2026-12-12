// What schema this router's data is written at, and which release stamped it.
//
// WHY THIS LIVES IN `bm/ctl/`, WHICH IS THE WHOLE POINT OF ITS BEING HERE A
// SECOND TIME. `current`, `schema`, `stamp` and `compatibility` were ported
// out of the flat `bm/meta.uc` into a feature `ctl` file, `bm/agent/ctl/
// meta.uc`, at T37 - correct then, because only `bm-agent` called them in
// process and `bm-pppoe-pool`/`bm-wanbind` were still `legacy`, reaching them
// through the flat shim, which a `legacy` file may import without crossing
// any edge at all. T66 ports both of those packages off `legacy`, and each
// grows its own `runtime/daemon.uc` that has to call `compatibility()` before
// it will serve anything - `bm.pppoe.runtime.daemon` and the new
// `bm.wanbind.runtime.daemon`. Importing `bm.agent.ctl.meta` from either
// would be a `ctl -> ctl` edge across features, which
// `packages/docs/layers.md#anchor:feature-scoping` refuses outright -
// `bm/pppoe/runtime/daemon.uc`'s own header said so while the flat shim was
// still the only way round it, and named this task as the one that resolves
// it. So the four exports move a second time, to the layer built for exactly
// this shape: `bm/ctl/`, carrying no feature, reachable from every feature's
// `ctl`, `view` and `runtime` at once (`packages/docs/layers.md#anchor:feature-scoping`'s
// no-feature exception) - the same reasoning and the same shape as
// `bm/ctl/guarded.uc` (`packages/docs/layers.md#anchor:shared-ctl`: a file earns `bm/ctl/`
// only when more than one feature calls it and it needs `api`). This one
// needs `bm.api.state`, and after this move is called from three features:
// `bm.agent` (`agent/ctl/migrate.uc`, `agent/ctl/info.uc`, `agent/view/
// cli.uc`, `agent/runtime/daemon.uc`), `bm.pppoe`
// (`pppoe/runtime/daemon.uc`), and `bm.wanbind` (`wanbind/runtime/
// daemon.uc`).
//
// THE FLAT SHIM IS GONE, NOT JUST BYPASSED. `bm/meta.uc` re-exported these
// four names for callers that could not yet reach a feature `ctl` file
// without crossing an edge; now that every remaining caller reaches this
// file through a no-feature `ctl` import instead, nothing imports the shim,
// and T66 deletes it along with `bm/agent/ctl/meta.uc`, the directory this
// file lived in between T37 and T66.
//
// NEITHER MOVE CHANGED THE CODE BELOW. It is carried unchanged from
// `bm/agent/ctl/meta.uc`, which carried it unchanged from the flat
// `bm/meta.uc` before that - the reasoning does not depend on which
// directory the file sits in.
//
// WHERE THE STAMP LIVES, AND WHY IT IS NOT UCI. Carried from `bm/meta.uc:3-9`
// because nothing about the argument changed: it is a file under /etc/bm/, not
// a section in /etc/config/. UCI is for what a person edits, and this is the
// one number nobody should ever edit - it says what shape the data on disk is
// in, and setting it by hand does not change the data, it only makes the next
// migration skip the step that would have. It is also deliberately outside the
// snapshot set, because restoring an old schema number over data the new code
// already migrated is exactly the corruption snapshots exist to prevent.
// `api/bm_tree.uc:134` names the same reasoning from the other side.
//
// ABSENT MEANS FRESH, and it is the rule the rest of this file exists to
// protect (`bm/meta.uc:11-14`). It is what keeps a first install from running a
// chain of migrations against data that does not exist yet: the file is created
// by the first `bmctl migrate`, which postinst runs, and from then on its
// presence is what says this router has been here before. NULL IS NEVER SCHEMA
// 0 - `bm/agent/model/migration.uc:199-207` refuses a chain built from a zero
// rather than reporting an empty one, `:172-179` argues why, and
// `packages/ci/probes/agent/migration.uc:352-369` pins it.
//
// WHAT IS NOT HERE. Nothing in this file runs a migration or knows what one is:
// `bm/agent/ctl/migrate.uc` builds the chain out of `bm.agent.model.migration`
// and calls `stamp()` after each step. Nothing here opens a file either -
// `bm.api.state` is the only module that knows /etc/bm/state is a directory of
// JSON, and the layer table is what keeps it the only one.
//
// WHAT `api/state.write` ACTUALLY ANSWERS, read rather than assumed:
// `true`, `false`, or a refusal for a name it will not take
// (`bm/api/state.uc:208-231`). It is NOT `{ok, readBack}` - that is
// `api/fs.writeJson`'s shape, and `api/state.uc:220-226` folds it down to the
// bool `stamp()` below asks for. `stamp()` therefore builds its own success
// envelope rather than passing one through, and accepts an `isOk()` object as
// well as a bare `true`, so that a later task widening `api/state.write` back
// out to `{ok, readBack}` cannot turn a success into a `write-failed` here.
//
// AND A CALLER DOES NOT HAVE TO `ensure()` FIRST. `stamp()` below creates the
// directory itself before writing anything through `bm.api.state.write`, which
// is `if (ensure() !== true)` (`bm/api/state.uc:214`) followed by one
// `mkdirp(DIR, MODE)` call that walks down from `/`, so a store missing
// `/etc` gets it created along with the rest.
//
// EVERY `bm/<name>.uc:NN` ABOVE AND BELOW NAMES A LINE OF THE 2.5.0 BODY, NOT
// OF WHAT IS AT THAT PATH NOW, AND NEITHER `bm/meta.uc` NOR `bm/agent/ctl/
// meta.uc` IS A PATH ON DISK ANY MORE - the first a shim this task deletes,
// the second a directory this task moves out of. A reader comparing this
// file against either era needs `git show` for that path, not a line count
// here.
//
// No gate can see this: `check-docs.mjs` reads `packages/docs/` and nothing
// else, so a `file:line` in a `.uc` header is checked by nobody. It is said
// here once rather than left to be discovered.

import { isOk, isRefusal, ok, refusal } from 'bm.lib.errors';
import { debug, err } from 'bm.lib.log';
import { read, write } from 'bm.api.state';
import { CONFIG_SCHEMA, RELEASE } from 'bm.version';

/** The one state name this file touches. Four lowercase letters, so it passes
 * `api/state.uc`'s `NAME`, `^[A-Za-z0-9_-]{1,48}$`, by construction - which is what
 * makes the refusal arm of every call below unreachable from here. */
const NAME = 'meta';

/**
 * The stamp on this router, or null for a router nobody has stamped.
 *
 * A RECORD WHOSE `schema` IS NOT AN INT IS NOT A RECORD. Carried exactly from
 * `bm/meta.uc:24-30`, and the argument is `bm/meta.uc:22-23`: callers must
 * treat null as "nothing to migrate", never as schema 0. Half a record - one
 * somebody hand-edited, one an older release wrote a string into - would
 * otherwise reach `compatibility()` below as a number to compare, and
 * `found > CONFIG_SCHEMA` against a string is not a comparison anybody meant to
 * write.
 *
 * `read` HAS A THIRD ANSWER that `bm.state.read` did not have: a refusal for a
 * name outside the filter (`api/state.uc:166-174`, reached from `:175-179`).
 * `NAME` cannot earn it, so that branch is unreachable from this file; and if a
 * later edit made it reachable, the `schema` test on this line already folds
 * the `{ok:false, reason}` object to null, which is the honest answer - a stamp
 * that could not be read has not been shown to exist.
 *
 * AN INHERITED HAZARD, WRITTEN DOWN RATHER THAN FIXED IN PASSING.
 * `api/state.read` answers null for absent AND for unparseable, on purpose
 * (`api/state.uc:18-22`), so a `meta.json` a power cut truncated reads here as
 * a fresh install; `bm/migrate.uc:156-163` then stamps CONFIG_SCHEMA over it
 * without running a single step, and a router at schema 1 silently becomes a
 * router at schema 3. Separating the two would change what `current()` means
 * and what the service start path reads, so it is not done under a port.
 */
export function current() {
	let meta = read(NAME);

	if (type(meta) != 'object' || type(meta.schema) != 'int')
		return null;

	return meta;
};

/**
 * The number, or null - and null is not zero.
 *
 * `current()` has already guaranteed the field is an int, so the ternary cannot
 * hand back a string, and the only two answers are an int and null. That null
 * travels: `bm/agent.uc:13` imports this as `diskSchema`, and the reply's own
 * documentation at
 * `packages/bm-agent/files/usr/share/bm/contract/bm.agent.json:48` states that
 * `dataSchema` is null on a fresh or unstamped router while `schema`
 * (CONFIG_SCHEMA) never is.
 */
export function schema() {
	let meta = current();

	return meta ? meta.schema : null;
};

/**
 * Write the stamp. `{ok:true, schema, release}`, or a refusal.
 *
 * THE ANSWER SHAPE IS NEW; the record written is not. Legacy `stamp()` returned
 * `bm.state.write`'s bare bool (`bm/meta.uc:52`), and both of its shipped
 * callers throw it away: `bm/migrate.uc:160` and `:189` call it in statement
 * position and never look at what came back. So nothing on a router branches on
 * the old answer today, and the legacy shim's fold from this envelope back to a
 * bool exists for those two call sites alone. T38 retires the shim, and the
 * fold goes with it.
 *
 * A NON-INT `value` IS REFUSED, which is the one deliberate behaviour change.
 * Legacy stamped whatever it was handed, and `current()` above then refused to
 * read the record it had just written - the router silently became "never
 * stamped", and the next `bmctl migrate` re-ran a whole chain against data that
 * had already been migrated. Neither shipped caller can reach the new refusal:
 * `bm/migrate.uc:160` passes CONFIG_SCHEMA (`bm/version.uc:63`) and `bm/migrate.uc:189`
 * passes `step.to`, which `bm/agent/model/migration.uc:90` has already required
 * to be an int. So the check costs today's callers nothing and closes the door
 * on tomorrow's.
 */
export function stamp(value, note) {
	if (type(value) != 'int') {
		err('meta.stamp refused: a schema is an int, not ' + sprintf('%J', value));

		return refusal('bad-argument', { value: sprintf('%J', value) });
	}

	// THE RAW RECORD, NOT `current()`, AND THAT IS A REPAIR RATHER THAN A PORT.
	// `current()` answers null for a record whose `schema` is not an int
	// (its own test, above) - the shape its own docstring names, "one somebody hand-edited,
	// one an older release wrote a string into". So reading `firstSeen`
	// through it meant that for exactly those records `meta` was null,
	// NEITHER branch below fired, and the one date this file exists to
	// preserve was rewritten to `now` in silence: the failure the paragraph
	// below promises is announced was the one it could not see. `read()`
	// hands back whatever is on disk, so a record `current()` will not vouch
	// for still gets its date read, and a record with no usable date still
	// gets the line. Legacy had the same hole; found at T37 by the probe
	// agent reading the comment against the code.
	let stored = read(NAME);
	let meta = (type(stored) == 'object') ? stored : null;

	// ONE `time()` FOR BOTH FIELDS. `bm/meta.uc:44-45` calls it twice, so a
	// first stamp that straddles a second writes a `firstSeen` and a `stampedAt`
	// that disagree - a one-second lie in the record that exists to say when
	// this router was first seen.
	//
	// A ROUTER MAY HAVE NO CLOCK, and what lands here is what its clock said,
	// which before NTP has run is a date in 1970. It is recorded as read rather
	// than as null: both fields are a diagnostic a person reads beside the
	// schema, and a date that is obviously wrong tells that person more than an
	// absent one does.
	let now = time();
	let firstSeen = now;

	// KEPT ACROSS STAMPS, from `bm/meta.uc:44`: a router can then say when it was
	// first set up, which is the one date that explains why its data looks the
	// way it does.
	//
	// A `firstSeen` THAT IS NOT AN INT IS REPLACED BY NOW - legacy's behaviour,
	// kept, because there is no better date to put there and the alternative
	// (null) is a field readers would have to test before printing. What is new
	// is that it is said out loud. Silently rewriting the one date the record
	// exists to preserve is not something a reader should have to diff two files
	// to discover, and nothing else in the tree reads this field today, so the
	// only reader who can notice is a person with the file open.
	if (meta && type(meta.firstSeen) == 'int')
		firstSeen = meta.firstSeen;
	else if (meta)
		err('meta: the stamp on disk carries no usable firstSeen, so this router now reads as first seen today; the original date is gone');

	let out = {
		schema: value,
		release: RELEASE,
		firstSeen: firstSeen,
		stampedAt: now
	};

	if (type(note) == 'string')
		out.note = note;

	debug('stamping schema ' + value);

	let answer = write(NAME, out);

	// `true` today (`api/state.uc:230`); `isOk` is the same success said in the
	// envelope shape, accepted here so that widening `api/state.write` is not
	// silently a regression in this file. See the header.
	if (answer === true || isOk(answer))
		return ok({ schema: value, release: RELEASE });

	// A refusal is handed straight back rather than reworded: it is the api
	// layer declining, its slug is already right, and rewording it would lose
	// the keys the refusal carries (`api/state.uc:170`).
	if (isRefusal(answer))
		return answer;

	// `false`: the write reached the disk and did not land, with the reason
	// already in `logread` from `api/state.uc:215` or `:220`. The number is
	// carried as `wanted`, not as `schema`, because nothing was stamped and a
	// reader skimming keys must not come away thinking the stamp moved.
	err('meta: schema ' + value + ' was not saved; the stamp on disk is unchanged');

	return refusal('write-failed', { wanted: value });
};

/**
 * Whether this build may run against the data on disk.
 *
 * Refusing to run on a schema newer than the code understands is the whole
 * point. Downgrading a package is easy - `apk add` an older file, restore a
 * snapshot, roll back an update - and the data does not come back with it. Code
 * that ploughs on reads fields that moved and writes fields that no longer mean
 * what it thinks, which is a far worse outcome than a service that will not
 * start and says why. (`bm/meta.uc:55-64`, unchanged.)
 *
 * THE THREE ANSWERS AND THEIR KEYS ARE READ BY THE SERVICE START PATH AND MAY
 * NOT MOVE. `packages/bm-agent/files/usr/share/ucode/bm/agent/runtime/daemon.uc:99-105`
 * refuses to publish `bm.agent` at all on `!compat.ok`, before ubus;
 * `bm/migrate.uc:116-126` reads `ok`, `reason`, `schema` and `fresh`, and turns
 * `fresh` into "start from the build's own schema"; and
 * `packages/bm-agent/files/usr/share/ucode/bm/agent/view/cli_print.uc:86-107` reads all five,
 * `pending` included, for `bmctl schema`.
 *
 * `reason` IS A FULL ENGLISH SENTENCE HERE AND THAT IS DELIBERATE. DO NOT "FIX"
 * IT INTO A SLUG. `bm.lib.errors.refusal`'s reason is a slug because a view
 * builds the sentence from the slug plus the other keys
 * (`bm/lib/errors.uc:59-63`) - but this is not one of those. It is a REPORT
 * about this router rather than a refusal envelope, and its `reason` is already
 * the sentence, printed verbatim by two callers with no view between them and
 * the operator: `daemon.uc:102` puts it in `logread` and `cli_print.uc:99`
 * prints it to a terminal. Slugging it would mean writing this sentence twice
 * more, in two places that are not views. `bm/migrate.uc:119` then carries it onto a
 * `{ok:false, reason}` of its own, which is the one place it wears the shape of
 * a refusal and still is not one.
 */
export function compatibility() {
	let found = schema();

	// Not `!found`: schema 0 would be falsy, and the difference between "never
	// stamped" and "stamped at 0" is the whole of `bm/meta.uc:22-23`.
	if (found === null)
		return { ok: true, fresh: true, schema: CONFIG_SCHEMA };

	if (found > CONFIG_SCHEMA) {
		// Both `%d` operands are ints: `current()` guarantees the first and
		// `bm/version.uc:63` is a literal.
		return {
			ok: false,
			fresh: false,
			schema: found,
			reason: sprintf(
				'this router\'s data is at schema %d and this build only understands %d - install the newer packages again, or restore a snapshot taken before the upgrade',
				found, CONFIG_SCHEMA)
		};
	}

	// `pending` is 0 when the two agree, which is what `cli_print.uc:101` tests with
	// `> 0` rather than for truthiness.
	return { ok: true, fresh: false, schema: found, pending: CONFIG_SCHEMA - found };
};
