// `api/bm_tree` against the fake store: Bored Manager's own layout on the
// router, read rather than remembered.
//
// ONE THING THIS FILE CANNOT PROVE ON ITS OWN, said here rather than left for
// somebody to discover:
//
//   `contract()` is checked against a store seeded with the TOP-LEVEL FIELDS
//   of the tree's own generated copy, spelled out below. That the copy on disk
//   agrees with `packages/contract/bm.wanbind.json` is not this probe's job
//   and cannot be: the fake `fs` is what `api/fs` reads through, so a probe
//   has no way to open the real file. `scripts/check-contract.mjs` is what
//   holds those two together - it regenerates from `packages/contract/` into a
//   temporary directory and diffs, so a hand edit to the router copy is a red
//   gate. This proves the READER; that gate proves the COPY.
//
// `migrations()` USED TO BE A SECOND ONE, AND ISN'T ANY MORE (O91). It loads
// each file with `loadfile`, which is a builtin and reads the REAL filesystem
// - the fs injection never reached it, so until now the only provable road was
// a file that matches the name pattern, is attempted, and fails to load on
// whatever machine runs the probe; what the name pattern rejects was provable
// only by the SILENCE beside it. `bm_tree.attach({loadfile})` (D188) closes
// that wall: a probe hands in its own loader and `migrations()` reads back
// exactly the descriptor it returns, which the section below proves alongside
// the unreadable-directory and name-pattern findings that were always
// reachable. This probe seeds ONE migration to show the DOOR is reachable, not
// what a controller does with a chain of them - the five properties of
// `agent/ctl/migrate.uc`'s `run()` that this same seam unblocks (`validate()`
// wired into `available()`'s loop, a stamp after each step, `dryRun` skipping
// `apply`, a basename in `applied[].file`, and `ctx` reaching a step) are that
// file's own to prove and are proven in `packages/ci/probes/agent/
// ctl_migrate.uc`, not here.
//
// AND `[]` IS NOT WHAT A DIRECTORY THAT WOULD NOT LIST ANSWERS, which is the
// one thing this file used to assert three times over. `features()`, `keys()`
// and `migrations()` were each read here against `'[ ]'` on a store with no
// such directory - the exact mistake `packages/docs/layers.md#anchor:
// api-answers` names, and the one this probe's own opening line describes the
// cost of: "a router that reads an empty list and reports 'no features'". They
// answer `null` now, and `null` IS THE STRONGER ASSERTION: `[]` is still what a
// directory that is THERE and holds nothing answers - the empty-store reads
// below are `null` and the "matched no name" read further down is `[ ]`, and
// only a probe that keeps both can tell a missing `$(INSTALL_DIR)` line from a
// router with no feature packages. Each `null` is paired with the sentence
// `api/bm_tree.uc` writes into `logread` for it, because a list that vanished
// silently is the failure the anchor's second rule is about.
//
// `contract()` speaks all three answers and all three are read here: a refusal
// for an object name outside `OBJECT` - checked as `isRefusal` plus the slug,
// never as "it was not the contract" - and `null` for a well-formed name this
// router has no file for.

import * as tree from 'bm.api.bm_tree';
import * as fs from 'bm.api.fs';
import * as store from 'fs';
import * as faults from 'fs_faults';
import * as log from 'bm.lib.log';

import { isRefusal, reasonOf } from 'bm.lib.errors';
import { check, says, report } from 'probe';

log.capture();

check('the fake store is attached', fs.attach({ fs: store }), true);

store.wipe();

// ------------------------------------------------------------ the paths
//
// Each of these is also a line in `packages/bm-agent/Makefile`'s install
// block; a path spelled in one and not installed in the other is a router
// that reads an empty list and reports "no features".

check('FEATURES_DIR', tree.FEATURES_DIR, '/usr/share/bm/features');
check('KEYS_DIR', tree.KEYS_DIR, '/usr/share/bm/keys');
check('MIGRATIONS_DIR', tree.MIGRATIONS_DIR, '/usr/share/bm/migrations');
check('CONTRACT_DIR is §4.4s', tree.CONTRACT_DIR, '/usr/share/bm/contract');
check('SNAPSHOTS_DIR', tree.SNAPSHOTS_DIR, '/etc/bm/snapshots');
check('PACKAGES_DIR', tree.PACKAGES_DIR, '/etc/bm/packages');

let stash = tree.stashDirs();

check('stashDirs names current', stash.current, '/etc/bm/packages/current');
check('previous', stash.previous, '/etc/bm/packages/previous');
check('and staged - the set update_apply has verified but not read back', stash.staged, '/etc/bm/packages/staged');

// ---------------------------------------------------------------- features

check('features() is null when the directory will not list, never the [] that reads as "no features"',
	tree.features(), null);
says('and the router says so rather than reporting nothing installed',
	log.find(/bm_tree.features/), /not saying what it has/);
check('featuresRead() answers null for the same directory, not {entries:[]}',
	tree.featuresRead(), null);

store.seed('/usr/share/bm/features/bm-wanbind.json',
	'{"name":"bm-wanbind","version":"1.3.0","ubus":"bm.wanbind","apiVersion":3,"description":"WAN binding","provides":["binding"]}');
store.seed('/usr/share/bm/features/bm-pppoe.json',
	'{"name":"bm-pppoe","version":"1.1.0","ubus":"bm.pppoe","apiVersion":3,"provides":["pool"]}');
store.seed('/usr/share/bm/features/half-installed.json', '{ not json');
store.seed('/usr/share/bm/features/nameless.json', '{"version":"9"}');
store.seed('/usr/share/bm/features/README', 'not a descriptor');

let features = tree.features();

check('features() reads every descriptor that names itself', length(features), 2);
check('sorted by name', features[0].name, 'bm-pppoe');
check('with the ubus object', features[1].ubus, 'bm.wanbind');
check('and provides as an array', sprintf('%J', features[1].provides), '[ "binding" ]');
// THE KEY NOTHING BRANCHES ON, asserted because that is the kind that
// disappears. `description` reached `bm.agent info` through the legacy reader
// (`bm/features.uc:47` handed back the parsed object whole) and this function
// copies named keys, so it was silently dropped until T37 read the two side by
// side. Its only reader is a person with `bmctl info --json` open.
check('and the description a person reads', features[1].description, 'WAN binding');
says('a descriptor that will not parse says so through readJson',
	log.find(/half-installed/), /will not parse/);

// PINNED AS THE REPAIR. Until T38 these two lines read
// `says('and is then skipped by name', log.find(/ignoring half-installed/),
// /no name/)` and pinned an `err` line this function wrote on EVERY call -
// for ever, per poll, for one stray file (O76). The name is now reported in
// the return value and this layer says nothing, so there is nothing here to
// find; `bm/agent/ctl/features.uc` writes the line once per file per process
// and `packages/ci/probes/agent/ctl_features_meta.uc` is where that is
// asserted. The api layer's rule is that it says what remains
// (`packages/docs/layers.md#anchor:api-independence`), and a log level is not
// a way of saying it.
check('a skipped descriptor is NOT logged by this layer, whatever the level',
	(log.find(/ignoring half-installed/) === null), true);
check('nor is a nameless one', (log.find(/ignoring nameless/) === null), true);

let complete = tree.featuresRead();

check('featuresRead() answers the same entries', length(complete.entries), 2);
check('and names both files it skipped, sorted', sprintf('%J', complete.skipped),
	'[ "half-installed.json", "nameless.json" ]');
check('a name that is not a .json is not "skipped" - it was never a descriptor',
	(('README' in complete.skipped) || ('README.json' in complete.skipped)), false);

// The point of skipping rather than failing: one malformed file left behind by
// a half-finished install must not make a router look like it has nothing.
check('the other two survived it', length(tree.features()), 2);

// NO CACHING - `apk add` can replace a descriptor under a running daemon.
store.seed('/usr/share/bm/features/bm-agent.json', '{"name":"bm-agent","version":"2.5.0"}');
check('a descriptor added after the first read is seen', length(tree.features()), 3);

// `features()` sorts by the descriptor's OWN `name`, and `lsdir` sorts by FILE
// name - so the assertion above stayed green with the api's comparator deleted,
// because every descriptor here was named after itself. This one is not: the
// file sorts last and the feature sorts first, and only the api's own sort can
// put it there.
store.seed('/usr/share/bm/features/zz-last-by-filename.json',
	'{"name":"aa-first-by-name","version":"0.1.0"}');

check('features() orders by the name a descriptor gives itself, not by its file name',
	tree.features()[0].name, 'aa-first-by-name');
check('and the file that carries it sorts last', length(tree.features()), 4);

// -------------------------------------------------------------------- keys

check('keys() is null when the directory will not list', tree.keys(), null);
says('and the line says which keys this router trusts is unknown, not empty',
	log.find(/bm_tree.keys/), /unknown, not empty/);

store.seed('/usr/share/bm/keys/release.pub', 'untrusted comment');
store.seed('/usr/share/bm/keys/next.pub', 'untrusted comment');
store.seed('/usr/share/bm/keys/notes.txt', 'not a key');

check('keys() answers full paths, sorted, .pub only', sprintf('%J', tree.keys()),
	'[ "/usr/share/bm/keys/next.pub", "/usr/share/bm/keys/release.pub" ]');

// And "sorted" is asserted rather than inherited: the fake sorts, and so does
// the real `lsdir` (`ucode-src/lib/fs.c:2436`), so that line stayed green with `keys()`'s own
// `sort()` deleted. Armed to answer in reverse, it does not.
faults.arm('lsdir', true);
let keyed = sprintf('%J', tree.keys());
faults.arm('lsdir', null);

check('keys() sorts what lsdir handed it, whatever order that was in', keyed,
	'[ "/usr/share/bm/keys/next.pub", "/usr/share/bm/keys/release.pub" ]');

// ---------------------------------------------------------------- contract
//
// The fields below are the tree's own `packages/bm-agent/files/usr/share/bm/
// contract/bm.wanbind.json`, top level. See this file's header for what holds
// that copy to `packages/contract/bm.wanbind.json`.

const WANBIND = '{"about":"GENERATED by scripts/gen-contract.mjs from packages/contract/bm.wanbind.json. Edit that file, not this one.",' +
	'"object":"bm.wanbind","apiVersion":3,"contractRev":2,"feature":"bm-wanbind","methods":{"info":{"access":"read"}}}';

check('contract() is null before anything is installed', tree.contract('bm.wanbind'), null);

store.seed('/usr/share/bm/contract/bm.wanbind.json', WANBIND);

let contract = tree.contract('bm.wanbind');

check('contract() reads /usr/share/bm/contract/<object>.json', contract.object, 'bm.wanbind');
check('with the apiVersion the generator wrote', contract.apiVersion, 3);
check('and the contractRev', contract.contractRev, 2);
check('and the feature it belongs to', contract.feature, 'bm-wanbind');
check('and a method table', contract.methods.info.access, 'read');
says('the copy says who generated it and what to edit instead',
	contract.about, /GENERATED by scripts\/gen-contract.mjs/);
check('it parses to exactly what was on disk',
	sprintf('%J', contract), sprintf('%J', json(WANBIND)));

// The object name becomes a path, and it arrives from a bus call. Seeded at
// the path the traversal would REACH, so the refusal is proven by the file not
// coming back rather than by the file not being there.
store.seed('/usr/share/bm/contract/bm/../../etc/passwd.json', '{"leaked":true}');

let slashed = tree.contract('bm/../../etc/passwd');

check('an object name with a slash is refused', isRefusal(slashed), true);
says('and the reason is bad-object-name, not the null this router answers for an object it does not carry',
	reasonOf(slashed), /^bad-object-name$/);
check('with the name it would not take, quoted', slashed.object, '"bm/../../etc/passwd"');

// Seeded for the same reason, and it was not: `bm..wanbind` reads a file
// nothing had put there, so the assertion below passed with `OBJECT` loosened
// to `^[a-z][a-z0-9.]*$` - and the `says()` further down still found the SLASH
// refusal in the log, so that did not catch it either.
store.seed('/usr/share/bm/contract/bm..wanbind.json', '{"object":"bm..wanbind","leaked":true}');

let dotted = tree.contract('bm..wanbind');

check('and so is one with ..', isRefusal(dotted), true);
says('by the same name, before a path is built', reasonOf(dotted), /^bad-object-name$/);
check('AND THE FILE THAT NAME REACHES WAS NEVER READ',
	store.reads('/usr/share/bm/contract/bm..wanbind.json'), 0);

let empty = tree.contract('');

check('and an empty one', isRefusal(empty), true);
says('which no file on this router could have answered for', reasonOf(empty), /^bad-object-name$/);

let notAName = tree.contract(7);

check('and a non-string', isRefusal(notAName), true);
says('refused rather than concatenated into a path', reasonOf(notAName), /^bad-object-name$/);
says('the refusal says what an object name is', log.find(/contract refused/), /not a ubus object name/);

// THE OTHER TWO ANSWERS, side by side with the four refusals above so neither
// can drift into the other. `bm.agent` is a name this file will build a path
// out of and there is no file at the end of it - which is the ordinary answer
// for an object this router does not carry, is not logged, and is `null`. A
// caller that met `null` for `bm/../../etc/passwd` too would have no way to
// tell a traversal attempt from a package that is not installed.
let absent = tree.contract('bm.agent');

check('a well-formed name with no file is null, not a refusal', absent, null);
check('and null there really is not a refusal', isRefusal(absent), false);

// -------------------------------------------------------------- migrations

check('migrations() is null when the directory will not list', tree.migrations(), null);
says('and the chain is reported unknown rather than complete',
	log.find(/bm_tree.migrations/), /unknown, not empty/);

// Four names: one matches `^[0-9]{3}-[a-z0-9-]+\.uc$` and three do not. Only
// the matching one is ATTEMPTED, and the log line is how that is visible -
// see this file's header for why the load itself cannot succeed here.
store.seed('/usr/share/bm/migrations/001-pppoe-pool-v2.uc', 'return { from: 1, to: 2 };');
store.seed('/usr/share/bm/migrations/01-short.uc', 'return { from: 1, to: 2 };');
store.seed('/usr/share/bm/migrations/002-Caps.uc', 'return { from: 2, to: 3 };');
store.seed('/usr/share/bm/migrations/003-right.txt', 'return { from: 3, to: 4 };');

// AND THIS `[ ]` IS THE ONE THAT IS STILL `[ ]`. The directory is there now and
// listed; nothing in it described a step. That is a router with no migrations,
// which is an ordinary answer - and it is a different finding from the `null`
// at the head of this section, where the directory itself could not be read.
check('migrations() answers only what it could describe', sprintf('%J', tree.migrations()), '[ ]');
check('and it is an array, not the null a directory that would not list answers',
	type(tree.migrations()), 'array');
says('the one matching name was attempted', log.find(/001-pppoe-pool-v2/), /will not load/);
check('a two-digit prefix was never attempted', log.count(/01-short/), 0);
check('an upper-case name was never attempted', log.count(/002-Caps/), 0);
check('and neither was a .txt', log.count(/003-right/), 0);

// ------------------------------------------------------- attach({loadfile})
//
// O91, D188. This is the DOOR proof: a probe can swap `loadfile` for its own
// loader and `migrations()` reads back exactly what it returns, closing the
// wall this file's header used to name. What `agent/ctl/migrate.uc`'s `run()`
// does with a chain built this way - `validate()`, the per-step stamp,
// `dryRun`, the basename, `ctx` - is that file's own to prove and is proven in
// `packages/ci/probes/agent/ctl_migrate.uc`, not here.

check('attach() refuses a shape with no loadfile function, the same way fs.attach and loop.attach refuse their own',
	tree.attach({ loadfile: 'not a function' }), false);
says('and says so, naming the shape a loader must have', log.find(/bm_tree\.attach refused/), /returns a zero-argument callable/);

let seenPath = null;

function fakeLoader(path, opts) {
	seenPath = path;

	return function() {
		return { from: 5, to: 6, describe: 'seeded by the probe', apply: function(ctx) { return true; } };
	};
}

check('and accepts one shaped like the builtin', tree.attach({ loadfile: fakeLoader }), true);

store.wipe();
store.seed('/usr/share/bm/migrations/005-seeded.uc', 'ignored - the seam answers, not the store');

let seeded = tree.migrations();

check('migrations() now reads through the seam rather than the real filesystem',
	length(seeded), 1);
check('the row is exactly what the seam returned, from', seeded[0].from, 5);
check('to', seeded[0].to, 6);
says('and describe', seeded[0].describe, /seeded by the probe/);
check('apply travels too, untouched', type(seeded[0].apply), 'function');
check('and the seam was called with the same absolute path listDir found, not a name or a fragment of one',
	seenPath, '/usr/share/bm/migrations/005-seeded.uc');

report();
