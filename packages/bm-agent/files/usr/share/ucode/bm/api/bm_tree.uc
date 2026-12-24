// Bored Manager's own layout on the router, read rather than remembered. §4.4.
//
// Six directories, and the reason they are constants in one file instead of
// string literals in six is that every one of them is also a line in
// `packages/bm-agent/Makefile`'s install block: a path spelled here and
// installed there are the two halves of one decision, and when they disagree
// the failure is a router that reads an empty list and reports "no features"
// rather than anything that looks like a bug.
//
// NOTHING HERE CACHES. `apk add` can replace a package - its feature
// descriptor, its migrations, its contract copy - underneath a daemon that has
// been running since before the update, and a list read once at start would
// then describe a router that no longer exists. Every function below walks the
// directory each time it is called. The cost is one `lsdir` plus a `readfile`
// per entry, against a handful of files, on a code path nothing runs in a
// loop; §4.5's snapshot cache exists because `uci` is a different size of
// question.
//
// `contract()` is the one that names its writer. `/usr/share/bm/contract/` is
// populated by exactly one thing - `scripts/gen-contract.mjs` writing
// `packages/bm-agent/files/usr/share/bm/contract/<object>.json` from
// `packages/contract/<object>.json`, and the Makefile's `$(INSTALL_DATA)`
// copying it onto the router [K5, B7]. Nothing generates it at build time and
// nothing edits it by hand; `npm run contract:check` regenerates from the
// contract into a temporary directory and diffs, so a hand edit is a red gate
// rather than a router that answers a shape no caller expects.
//
// AND `[]` IS NOT WHAT A DIRECTORY THAT WOULD NOT LIST ANSWERS. The three
// listers below each turned `listDir`'s `null` into an empty array, which is
// the first mistake `packages/docs/layers.md#anchor:api-answers` names - and
// the one this file's own opening paragraph already describes the cost of
// without noticing it was making it: "a router that reads an empty list and
// reports 'no features' rather than anything that looks like a bug". That is
// what a Makefile that dropped an `$(INSTALL_DIR)` line looks like from here,
// and it is now `null` plus a line in `logread` rather than a confident empty
// list. All four `$(INSTALL_DIR)` lines are unconditional (only the FILES
// inside keys and migrations sit behind `$(wildcard ...)`), so on an installed
// agent a directory that will not list is an error and is logged as one; an
// empty one is `[]` and says nothing, which is the ordinary answer for a
// router with no feature packages.
//
// So, in §4.4's three answers:
//
//   `features`, `keys`, `migrations`   the rows; `null` for a directory that
//                                      would not list. Never a refusal - they
//                                      take no argument to refuse.
//   `contract(object)`                 the parsed contract; a refusal for an
//                                      object name outside `OBJECT`; `null`
//                                      for a name with no file, or a file that
//                                      will not parse.
//   `stashDirs`                        three paths, always.

import { listDir, readJson } from 'bm.api.fs';
import { refusal } from 'bm.lib.errors';
import { err } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

// TWO PREFIXES BELOW, AND WHICH ONE A DIRECTORY IS UNDER IS THE WHOLE OF WHY
// IT IS THERE. `/usr/share/bm/` is apk's: the first four are `$(INSTALL_DIR)`
// lines in a package Makefile (`packages/bm-agent/Makefile:233-249`), so an
// update replaces what is in them and nothing the agent DECIDES may be written
// there. `/etc/bm/` is the agent's: it is `api/state.uc:94`'s `ROOT`, shipped
// by no package, which is why apk neither writes it nor rolls it back to a
// fresh install's idea of it (`api/state.uc:6-11`, and the same split said from
// the packaging side at `packages/bm-agent/Makefile:82-84`). Each block below
// says what its own directory holds and who writes it; this is the part they
// share, and it is not repeated six times.

/**
 * Where every OTHER Bored Manager package declares itself, one JSON file each.
 *
 * The agent ships the directory and nothing in it
 * (`packages/bm-agent/Makefile:235-238`); each feature package installs its own
 * descriptor into it (`packages/bm-wanbind/Makefile:151-152`,
 * `packages/bm-pppoe-pool/Makefile:143-144`). So a descriptor is an ordinary
 * packaged file rather than something a script maintains - neither prerm goes
 * near it, `packages/bm-wanbind/Makefile:185-195` runs `bmwan flush` and
 * `packages/bm-pppoe-pool/Makefile:170-180` runs nothing at all - and "what can
 * this router do" is a directory listing rather than a table the agent has to
 * be taught.
 *
 * `features()` below reads it, and answers `null` rather than `[]` when it
 * will not list - the distinction this constant's own opening paragraph is
 * about. On the running router the same path is
 * `bm/features.uc:18`'s `DIR`, and its list is what `bm.agent info` answers
 * with (`bm/agent.uc:91-94`, read on every call rather than cached) and where
 * `bm/capacity.uc:826-832` gets the other packages' version numbers from. The
 * module then branches on the `provides` names that come back rather than on
 * package names (`openwrt/main/agent/client.ts:41-49`).
 *
 * Package-owned, not `/etc/bm/`, because the descriptor has to arrive and leave
 * with the package it describes. Kept as agent state it would outlive the
 * removal, and the router would go on claiming a feature it no longer has.
 */
export const FEATURES_DIR = '/usr/share/bm/features';

/**
 * The public halves of the keys this router will accept a release manifest
 * from - any `.pub` here, tried in turn
 * (`packages/bm-agent/files/usr/share/bm/keys/README.md#Release keys`).
 *
 * Installed by the agent, but only if the checkout has one: the copy sits
 * behind a `$(wildcard ...)` guard (`packages/bm-agent/Makefile:247-249`), so a
 * checkout with no key ships none and the router refuses a fetched manifest
 * instead of trusting it - the correct answer rather than a missing feature.
 *
 * `keys()` below lists it; `bm/signature.uc:26`'s `KEYDIR` is the same path on
 * the running router, and `bm/requirements.uc:52` reports `key` from a bare
 * `ls` of the same glob. `api/usign.verify` deliberately does NOT read it: it
 * takes one key, because which keys a router trusts is policy, policy is not
 * this layer's, and so the rollover loop belongs to the caller
 * (`api/usign.uc:18-23`).
 *
 * Package-owned because a trust root is shipped, not decided. A rollover is a
 * release that lands the new `.pub` beside the old one and a later release that
 * removes the old (`bm/signature.uc:28-30`); under `/etc/bm/`, which apk does
 * not write, an update could not put a new key there at all.
 */
export const KEYS_DIR = '/usr/share/bm/keys';

/**
 * The numbered by-path migration scripts - `001-pppoe-pool-v2.uc` and
 * `002-wanbind-scoped-instances.uc` today (`packages/docs/layers.md#table:paths`).
 *
 * Guarded the way the keys are (`packages/bm-agent/Makefile:241-243`): the
 * directory is made unconditionally so the listing always succeeds, and the
 * `.uc` files are copied only if the checkout has any. The list grows the same
 * way: a later release adds a step by shipping one more file here.
 *
 * `migrations()` below reads it; `bm/migrate.uc:32`'s `DIR` is the same path on
 * the running router.
 *
 * The CHAIN is package-owned because it is code, and an update has to be able
 * to add to it. Which step this router has actually reached is the other half
 * of the same question and is deliberately not here: `bm/meta.uc:3-9` keeps the
 * schema stamp as a state file under `/etc/bm/` (`api/state.uc:135`), and
 * outside the snapshot set, because putting an old schema number back over data
 * the new code already migrated is the corruption snapshots exist to prevent.
 */
export const MIGRATIONS_DIR = '/usr/share/bm/migrations';

/**
 * One generated JSON per ubus object - `bm.agent`, `bm.pppoe` and `bm.wanbind`
 * today - which `contract()` below opens by name. The file header above names
 * the one thing that writes this directory and the gate that stops anything
 * else, so that is not repeated here.
 *
 * What is left to say is that this copy is UNCONDITIONAL where keys and
 * migrations are wildcard-guarded: `packages/bm-agent/Makefile:225-234` makes
 * the directory and copies `*.json` with no `$(wildcard ...)` around it,
 * because these files are generated into the tree and checked in rather than
 * produced by whoever happens to be building.
 *
 * Package-owned because it is generated into the tree and committed
 * (`scripts/gen-contract.mjs:707-713`, `packages/contract/README.md#The contract`), so it
 * moves only when a release moves it - which is what keeps the description a
 * caller looks up at the same version as the code that answers the call.
 */
export const CONTRACT_DIR = '/usr/share/bm/contract';

/**
 * The saved copies of the router's network configuration: one directory per
 * snapshot holding `meta.json` and `uci/<package>.uci` (`bm/snapshot.uc:145`,
 * `:323`), plus a `baseline` that pruning is exempt from, always
 * (`bm/snapshot.uc:193-198`).
 *
 * Written by `bm/snapshot.uc` alone, at `ROOT + '/snapshots'` (`:23`) - the
 * same string this constant spells out in full. Nothing in THIS file reads it:
 * the listing, the pruning and the restore are still `bm/snapshot.uc`'s and
 * unported. It is here because §4.4 is where this layout is named rather than
 * remembered, and `packages/ci/probes/api-bm-tree.uc:47` pins the value.
 *
 * Agent-owned, and it could not be otherwise. A snapshot is taken when a guard
 * is armed (`bm/guard.uc:13`, `:99`), and a guard is what `bm/update.uc:421`
 * arms before an update - so the copy has to survive the very `apk add` it
 * exists to undo, and anything under a package directory is replaced by that
 * install by definition. It is also why the module's purge is written the way
 * it is: `openwrt/main/agent/uninstall.ts:235-236` deletes everything under
 * `/etc/bm` except `snapshots`, and everything under `snapshots` except
 * `baseline`.
 */
export const SNAPSHOTS_DIR = '/etc/bm/snapshots';

/**
 * The `.apk` archives themselves, in the three subdirectories `stashDirs()`
 * names below.
 *
 * Written by `bm/update.uc:33`, at `ROOT + '/packages'` - again the same
 * string. `current` and `previous` are that file's own (`:34-35`), and the
 * archives are copied into them rather than renamed, because `/tmp` is tmpfs
 * and `/etc` is the overlay and a rename across the two fails with EXDEV
 * (`bm/update.uc:353-355`). `staged` is named below and has no writer anywhere
 * in this tree yet.
 *
 * `stashDirs()` below is the only reader here. On the running router `rollback`
 * reinstalls whatever `previous/` holds without re-verifying it, because those
 * archives were verified on the way in (`agent/ctl/update.uc:1420-1424`,
 * `packages/docs/runbook.md#Rolling back: a snapshot, a package set, or both`).
 *
 * Agent-owned for the reason a rollback set cannot live anywhere else:
 * everything apk owns is replaced by the update, and `/tmp` is gone at the next
 * boot. An overlay directory no package writes is the only place a set that has
 * to outlive its own update can sit.
 */
export const PACKAGES_DIR = '/etc/bm/packages';

// `001-pppoe-pool-v2.uc`. The number orders the directory for a person; the
// chain is built from each file's own `from`, so a mis-numbered name is untidy
// rather than dangerous (`bm/migrate.uc:34-36`).
const MIGRATION = /^[0-9]{3}-[a-z0-9-]+\.uc$/;

// A ubus object name, checked before it becomes a path. `bm.wanbind`, and
// nothing with a `/` or a `..` in it - the argument reaches this from a bus
// call in §6a's `contract` verb.
const OBJECT = /^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*){1,3}$/;

// The builtin by default, swappable through `attach()` below for exactly one
// reason: `migrations()`'s `loader(path, opts)()` is `loadfile(path, opts)()`
// until something replaces it (O91).
let loader = loadfile;

/**
 * The one seam this file admits, and the reason a whole shape of
 * `agent/ctl/migrate.uc`'s `run()` had no assertion at all until O91.
 *
 * `migrations()` below is the one function in this tree allowed to call the
 * bare builtin `loadfile` (`packages/docs/layers.md#table:loadfile`, O20),
 * and a builtin is not a C-module import - `registry.attach` and every
 * probe's `fs` fake are built to swap those, and are blind to this. So
 * `migrations()` opened the REAL absolute path on whatever machine ran the
 * probe, which has never installed this package, and no row a probe seeded
 * ever survived the load. Five properties of a migration's `run()` followed
 * from that wall with no assertion behind them: `validate()` wired into
 * `available()`'s loop, a stamp written after EACH step, `dryRun` skipping
 * `apply`, a basename (not a path) in `applied[].file`, and `ctx` reaching a
 * step - `packages/ci/probes/api-bm-tree.uc` and `packages/ci/probes/agent/
 * ctl_migrate.uc` both used to say so in their own headers.
 *
 * SHAPED THE WAY `api/fs.attach` AND `api/loop.attach` ARE, on purpose: an
 * object with the one function this file needs, checked before anything
 * moves, ignored (with a logged refusal, never a throw) if it is not that
 * shape, and answering a plain boolean because that question has a
 * two-valued answer already (§4's own rule for `attach`/`exists`/`isDir`).
 * `deps.loadfile` is read once, at the dot - a property access, not the bare
 * name the layering gate's `loadfile` rule lexes for - so nothing here ever
 * spells the builtin a second time, and D188 is exactly this: the bare name
 * `loadfile` stays inside THIS file, in the one `let loader = loadfile;`
 * above and the one call inside `migrations()` below, whichever object holds
 * the reference afterwards.
 *
 * THE DEFAULT IS THE BUILTIN, UNCONDITIONALLY. A router never calls this -
 * grep the tree, there is no shipped caller - so `loader` stays `loadfile`
 * for every process that does not run under a probe, and `migrations()`
 * behaves byte for byte as it did before this function existed.
 *
 * NOTHING BUT A PROBE MAY CALL THIS, and the day a production caller does is
 * the day this paragraph is wrong and D188 has been read too loosely: the
 * seam exists so a probe can seed a migration - a `validate()` that refuses,
 * a stamp that fails mid-chain, a dry run, a basename, a `ctx` that records
 * what reached it - and for nothing else. It does NOT install a real
 * migration fixture into the CI tree; one fixture would prove one migration
 * runs, and this proves the five properties instead.
 */
export function attach(deps) {
	if (type(deps) != 'object' || type(deps.loadfile) != 'function') {
		err('bm_tree.attach refused: a loadfile is a function(path, opts) that returns a zero-argument callable, the shape the builtin loadfile has');

		return false;
	}

	loader = deps.loadfile;

	return true;
};

/** The one walk of `FEATURES_DIR`, behind both exports below. */
function readFeatures() {
	let names = listDir(FEATURES_DIR, null);

	if (names === null) {
		err('bm_tree.features: ' + FEATURES_DIR + ' would not list; this router is not saying what it has');

		return null;
	}

	let out = [];
	let skipped = [];

	for (let name in names) {
		if (!match(name, /\.json$/))
			continue;

		let entry = readJson(FEATURES_DIR + '/' + name);

		if (type(entry) != 'object' || type(entry.name) != 'string') {
			// NOT LOGGED HERE, AND THAT IS THE REPAIR RATHER THAN A SILENCE.
			// The name goes into `skipped` and travels out through
			// `featuresRead()`; `bm/agent/ctl/features.uc` writes the `err`
			// line, once per name per process. `featuresRead()`'s docstring
			// above is the argument. What must NOT come back is the reading
			// this replaced - a `debug()` here, which is invisible unless
			// `BM_DEBUG` is set and is why a half-installed descriptor went
			// unreported for four releases.
			push(skipped, name);

			continue;
		}

		push(out, {
			name: entry.name,
			version: entry.version,
			ubus: entry.ubus,
			apiVersion: entry.apiVersion,
			// COPIED BECAUSE DROPPING IT WAS A REGRESSION, not because anything
			// branches on it. The legacy reader handed back the parsed object
			// whole (`bm/features.uc:47`), so `description` reached
			// `bm.agent info` and `bmctl info --json`; this function copies
			// named keys, and T37 found the port had quietly stopped carrying
			// the one key whose only reader is a PERSON. All three shipped
			// descriptors have it - `packages/bm-wanbind/files/usr/share/bm/
			// features/bm-wanbind.json`, and the pppoe and luci ones beside it.
			// No machine reads it: the module rebuilds its own entries from
			// name/version/apiVersion/provides
			// (`openwrt/main/probe/command.ts`), `bm/capacity.uc:442-446` reads
			// name and version, and `packages/contract/bm.agent.json` pins only
			// `features: "array"`. A key nothing branches on is exactly the key
			// that disappears without a gate noticing, which is why it is
			// named here rather than left to the next reader to miss.
			description: entry.description,
			provides: (type(entry.provides) == 'array') ? entry.provides : []
		});
	}

	// `skipped` is sorted too, and by the same argument as `out`: two routers
	// with the same broken files must produce the same sentence, and `lsdir`'s
	// order is the filesystem's.
	return {
		entries: sort(out, (a, b) => (a.name < b.name) ? -1 : ((a.name > b.name) ? 1 : 0)),
		skipped: sort(skipped)
	};
}

/**
 * What every installed feature says about itself, or `null` if the directory
 * would not list.
 *
 * One descriptor per package, dropped into `FEATURES_DIR` at install and taken
 * away at removal, which is how the agent knows what else is on the router
 * without asking a bus that may not be answering. A file that will not parse,
 * or that does not at least name itself, is skipped and logged rather than
 * allowed to end the listing: one malformed file left by a half-finished
 * install must not make a router look like it has nothing at all
 * (`bm/features.uc:20-48`, kept).
 *
 * ONE BAD FILE IS SKIPPED; A DIRECTORY THAT WILL NOT OPEN IS NOT. The two look
 * alike and are opposites: skipping a descriptor still answers what the other
 * packages said, and there is nothing else to do about a file that names
 * nothing. Answering `[]` for a directory that would not open reports a router
 * with no features at all, on a box that may have three - and `bm/agent.uc`
 * puts that list straight into `bm.agent info`, so it is what an operator and
 * the module both read.
 *
 * WHICH FILES WERE SKIPPED IS ANSWERED BY `featuresRead()` BELOW, not by a log
 * line from here - see its docstring and O76. This function is the door every
 * caller that only wants the list keeps using, and it is one call to the
 * private reader, not a second walk of the directory.
 */
export function features() {
	let read = readFeatures();

	return (read === null) ? null : read.entries;
};

/**
 * The same read, complete: `{entries, skipped}` - or `null` for the directory
 * that would not open.
 *
 * `skipped` IS THE FACT THIS LAYER USED TO SPEND ON A LOG LEVEL (O76, closed
 * at T38). A `.json` in the features directory that will not parse, or that
 * does not name itself, is skipped - and until now this file wrote an `err`
 * line about it, on every call. Nothing caches this list (the header at
 * `bm/api/bm_tree.uc:10-17` says why) and `bm.agent info` carries it, so every poll from the
 * app and every LuCI page load walked the directory again: one stray file
 * left by a half-finished install put an ERROR-LEVEL line in `logread` for
 * ever, underneath whatever real fault an operator had opened `logread` to
 * find. The legacy reader spelled the same line `debug` (`bm/features.uc:38`,
 * `:43`), which hides it completely unless `BM_DEBUG` is set
 * (`bm/lib/log.uc:199-201`) - and that is why nobody had ever seen a
 * half-installed descriptor reported.
 *
 * NEITHER LEVEL WAS RIGHT AND THE CHOICE WAS NEVER THIS FILE'S. What the
 * situation wants is one line per distinct file per process, which is STATE,
 * and a layer whose rule is that it holds none cannot hold it. So it holds
 * none: this reports which names were skipped and says nothing at all, and
 * `bm/agent/ctl/features.uc` - which does get to keep state, and does get to
 * have an opinion about what an operator should see - writes the `err` once
 * and remembers it did. That is
 * `packages/docs/layers.md#anchor:api-independence` applied to a log line:
 * "what an api file does instead is say what remains".
 *
 * `skipped` IS FILE NAMES, not descriptors, because a file that would not
 * parse has nothing else to give. `[]` is the ordinary answer and means every
 * `.json` in the directory was read.
 */
export function featuresRead() {
	return readFeatures();
};

/**
 * Every signing key on this router, as full paths, sorted - or `null` if the
 * directory would not list.
 *
 * Any `.pub` in the directory, so a key rollover ships the new one beside the
 * old and a router mid-upgrade accepts either (`bm/signature.uc:28-43`, kept).
 *
 * `[]` AND `null` MEAN DIFFERENT THINGS TO THE ONE CALLER THIS HAS. A checkout
 * with no key installs none and the router refuses a fetched manifest, which
 * is the correct answer and is what `[]` says. A `/usr/share/bm/keys` that
 * will not open says nothing about which keys this router trusts, and a caller
 * that read `[]` for it would refuse the manifest with the wrong sentence -
 * "this router has no signing key" instead of "this router could not be
 * asked", and only one of those is fixed by installing a key.
 */
export function keys() {
	let names = listDir(KEYS_DIR, null);

	if (names === null) {
		err('bm_tree.keys: ' + KEYS_DIR + ' would not list; which keys this router trusts is unknown, not empty');

		return null;
	}

	let out = [];

	for (let name in names) {
		if (match(name, /\.pub$/))
			push(out, KEYS_DIR + '/' + name);
	}

	return sort(out);
};

/**
 * The migration chain as it sits on disk: `[{path, from, to, describe,
 * apply}]`, ordered - or `null` if the directory would not list.
 *
 * THE `null` IS THE MOST DANGEROUS OF THE THREE TO GET WRONG. An empty chain
 * is the normal state at schema 1 and means "there is nothing to run"; a
 * directory that would not open means "I do not know what has to run", and a
 * caller that read the second as the first would stamp this router as
 * migrated and then apply the next release's code to data nothing had
 * converted. Deciding that is a controller's job either way - see the last
 * paragraph - and this is the fact it needs to decide on.
 *
 * `from` and `to` are the file's own, not the filename's, so this has to load
 * it - `loader(path, {raw_mode: true})` returning a program that answers its
 * descriptor, which is the shape the flat `bm/migrate.uc` (deleted at T43)
 * established. This is the one file `packages/docs/layers.md#table:loadfile`
 * allows to call `loadfile` (O20); `require` is refused everywhere, and
 * `loadfile` everywhere but here. `loader` IS `loadfile` UNLESS `attach()`
 * ABOVE HAS REPLACED IT - see that function's docstring for why a probe is
 * the only caller allowed to do so, and for the five properties of a
 * migration `run()` that had no assertion at all before it existed (O91).
 *
 * `raw_mode` is passed rather than inherited. Unspecified options default to
 * the running program's, and both entry points are started `ucode -R -S` so it
 * would be true anyway - but a migration is a script under every caller, and
 * inheriting the answer means a future entry point started as a template would
 * silently PRINT these files instead of running them (`migrate.uc:53-60`).
 *
 * A file that will not load, or that answers something without an int `from`
 * and `to`, is skipped and logged. Deciding what to DO with the chain - that
 * it is complete, that it reaches this release's schema, that a descriptor's
 * `apply` is a function - is a controller's job (through
 * `bm.agent.model.migration.validate`); this answers only what is there.
 *
 * `describe` AND `apply` TRAVEL WITH THE ROW, added at T38, and the row is
 * otherwise unchanged. Until then this answered `{path, from, to}` only,
 * which is an INVENTORY - enough for `bmctl schema` to list the chain and not
 * enough for anything to run it, so `bm/migrate.uc` kept its own
 * `loadfile(DIR + '/' + name, {raw_mode:true})` beside this one and the
 * router loaded every migration twice, through two doors, on every
 * `bmctl migrate`. A `ctl` file reaching a path directly is the thing this
 * layer exists to stop, and the missing key was the only reason it did.
 *
 * HANDING BACK A FUNCTION IS NOT THIS LAYER ACTING. `apply` is a value that
 * was on disk; this reads it and reports it, and the caller decides whether
 * to call it, in what order and what to do when it raises. That is the same
 * division as every other row here. What this file will not do is RUN one -
 * there is no `runMigration(step)` and there must not be, because "which
 * steps, in what order, stamping when" is four decisions with a policy
 * between them (`packages/docs/layers.md#anchor:api-independence`).
 *
 * THE FILE'S TOP LEVEL RUNS EITHER WAY, and that is worth saying plainly
 * because the new keys make it look like more is being executed than before:
 * `loadfile(path)()` below already invoked the program to obtain the
 * descriptor, both before this change and after. O61 records the consequence
 * - `bmctl selftest` walks this function through `bm.lib.selftest_list`, so
 * it executes every migration's top level on a real router - and that is
 * unchanged here rather than made worse.
 */
export function migrations() {
	let names = listDir(MIGRATIONS_DIR, null);

	if (names === null) {
		err('bm_tree.migrations: ' + MIGRATIONS_DIR + ' would not list; the chain on this router is unknown, not empty');

		return null;
	}

	let out = [];

	for (let name in names) {
		if (!match(name, MIGRATION))
			continue;

		let path = MIGRATIONS_DIR + '/' + name;
		let step;

		try {
			step = loader(path, { raw_mode: true })();
		}
		catch (e) {
			err('bm_tree.migrations: ' + name + ' will not load: ' + e);

			continue;
		}

		if (type(step) != 'object' || type(step.from) != 'int' || type(step.to) != 'int') {
			err('bm_tree.migrations: ' + name + ' returned no { from, to } descriptor');

			continue;
		}

		// `describe` is folded to a string here rather than left as whatever
		// the file returned: it reaches a `notice()` line and a CLI table, and
		// a null concatenated into a sentence leaves a hole where the
		// description should be (`ucode-src/lib.c:1342-1343`). `apply`
		// travels untouched, INCLUDING when it is not a function - judging
		// that is `migration.validate`'s, and a row silently dropped here for
		// a bad `apply` would be a chain with a hole in it that nothing could
		// name.
		push(out, {
			path: path,
			from: step.from,
			to: step.to,
			describe: (type(step.describe) == 'string') ? step.describe : '',
			apply: step.apply
		});
	}

	return sort(out, (a, b) => a.from - b.from);
};

/**
 * The generated contract for one ubus object - see the header for who writes
 * that directory and what stops anything else from doing so.
 *
 * THREE ANSWERS, AND THE ARGUMENT REACHES THIS FROM A BUS CALL. A refusal is
 * an object name outside `OBJECT`, which is a caller - or a client - asking
 * for something that is not a ubus object, and `bm/../../etc/passwd` is the
 * shape that check exists for; retrying it will be refused forever. `null` is
 * a well-formed name with no file, which is the ordinary answer for an object
 * this router does not carry, and it is not logged. Both used to be `null`, so
 * §6a's `contract` verb answered "no such object" to a traversal attempt and
 * left the refusal in `logread` alone.
 */
export function contract(object) {
	if (type(object) != 'string' || !match(object, OBJECT)) {
		err('bm_tree.contract refused: ' + sprintf('%J', object) + ' is not a ubus object name');

		return refusal('bad-object-name', { object: sprintf('%J', object) });
	}

	return readJson(CONTRACT_DIR + '/' + object + '.json');
};

/**
 * The three package directories an update moves archives between.
 *
 * `current` is the set that produced the install running now, `previous` is
 * what a rollback goes back to, and `staged` is the set an `update_apply` job
 * has verified but not yet read back (§5.2). Paths only: whether any of them
 * exists is a question for the caller, because "not there yet" is the normal
 * state of `previous` on a router that has never updated.
 */
export function stashDirs() {
	return {
		current: PACKAGES_DIR + '/current',
		previous: PACKAGES_DIR + '/previous',
		staged: PACKAGES_DIR + '/staged'
	};
};
