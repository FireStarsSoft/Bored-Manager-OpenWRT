// `bm/agent/ctl/stash.uc` driven against the fake store: what
// `/etc/bm/packages/current` and `/etc/bm/packages/previous` hold after every
// road out of `keep()` and `fromDir()`, and especially after the ones that
// fail.
//
// ALMOST EVERY ASSERTION BELOW READS THE STORE, NOT THE RETURN VALUE, and the
// reason is what this controller is for. `bm/update.uc:480-497` lists
// `previous`, keeps the names matching `SAFE_FILE` and hands them straight to
// `apk add --allow-untrusted` without re-verifying a hash - so four archives
// of five in that directory is not a failed call, it is a router that comes
// back up running a mixture of two releases, found at the worst possible
// moment. A `keep()` that answered `{ok:true}` over a half-written directory,
// a rotation that copied instead of moving, a sweep that answered true with
// the partial set still there: each is invisible to a probe that reads only
// what came back. `held()` below renders the directory listing itself, and
// the question asked after every fault is the same one - WHICH DIRECTORY
// WOULD `bmctl rollback` FIND A WHOLE RELEASE IN.
//
// THE INVARIANT, WALKED ONE FAILURE AT A TIME. The order the controller
// performs is `rmdirTree` previous, `rename` current onto it, `mkdirp` a new
// current, copy in (`bm/agent/ctl/stash.uc:187-220`), and the property that
// order exists to keep is: AT EVERY INSTANT, SOME DIRECTORY HOLDS A COMPLETE,
// INSTALLABLE SET. So a fault is armed at each seam that one can reach - a
// symlink where `previous` belongs, a `rename` the disk will not make, a
// `mkdirp` onto a file, a source that will not read, a write that takes no
// bytes, a file over `copy`'s ceiling - and the complete set is looked for by
// name and by bytes afterwards.
//
// AND A REFUSAL IS ASSERTED AS A REFUSAL. `packages/docs/layers.md#anchor:
// api-answers` gives this tree one vocabulary, and "it was not the happy
// value" passes for a refusal, a null and a false alike. Every declining road
// below is read for `isRefusal` and for the SLUG a caller branches on, and the
// two that matter most are read for `isOk` being false as well: `incomplete`
// exists precisely so that `isOk()` cannot answer yes about a store nothing
// can be rolled back to.
//
// WHAT THIS PROBE CANNOT REACH, said here rather than left to be found.
// `fromDir`'s `resolves-elsewhere` and its first `dir-unreadable` both need
// `realpath` to answer something other than the path it was handed, and the
// fake's `realpath` is the identity function (`packages/ci/fakes/fs.uc:461`).
// So a staging path that is not there at all falls through to
// `not-a-directory` here where a router would answer `dir-unreadable`; that
// road is pinned below AS THE FAKE'S, with the difference named, rather than
// left looking like the controller's answer. The `/tmp` symlink refusal those
// two lines exist for is the rig's to prove, not this file's.

import * as apiFs from 'bm.api.fs';
import * as apiFetch from 'bm.api.fetch';
import * as apiShell from 'bm.api.shell';
import * as shellFake from 'shell';
import * as faults from 'fs_faults';
import * as log from 'bm.lib.log';
import * as registry from 'registry';
import * as store from 'fs';

import { SAFE_FILE } from 'bm.agent.model.manifest';
import { check, report, says } from 'probe';
import { fromDir, keep } from 'bm.agent.ctl.stash';
import { isOk, isRefusal, reasonOf } from 'bm.lib.errors';
import { stashDirs } from 'bm.api.bm_tree';
import { sha256Hex } from 'sha256_bytes';
import { matchText as match } from 'bm.lib.pattern';

// Read from `api/bm_tree` rather than typed, so a store that moves moves this
// probe with it - the same reason the controller asks for them.
const DIRS = stashDirs();
const CURRENT = DIRS.current;
const PREVIOUS = DIRS.previous;
let unreadableHash = null;

// The five archives this repository's own build actually produced, name for
// name out of `dist-packages/`. Typed-out names would prove that `SAFE_FILE`
// takes something; these prove it takes what `make package` writes, which is
// the only version of that claim worth anything - a pattern that refused a
// real archive name would make the rollback store unwritable on every router
// and no vector of invented names would ever say so.
const AGENT = 'bm-agent-1.4.1-r1.apk';
const POOL = 'bm-pppoe-pool-1.4.1-r1.apk';
const WANBIND = 'bm-wanbind-1.4.1-r1.apk';
const LUCI = 'luci-app-bm-1.4.1-r1.apk';
const I18N = 'luci-i18n-bm-vi-1.4.1.apk';

// In the order `lsdir` sorts them (`ucode-src/lib/fs.c:2436`, and the fake sorts too), so
// the rendered listing below is compared against the set as written.
const RELEASE_SET = [ AGENT, POOL, WANBIND, LUCI, I18N ];

// The `mktemp -d /tmp/bm-stage.XXXXXX` the app makes on the router
// (`openwrt/main/agent/stage.ts:112`), spelled with six characters that are
// in `[A-Za-z0-9]` so the name is one `STAGING` takes.
const STAGE = '/tmp/bm-stage.a1b2c3';

/**
 * What the store holds DIRECTLY under `dir`, rendered - and `null` for a
 * directory that is not there, which is a different finding from an empty one.
 *
 * This is the assertion this whole file is built out of. A rollback set is
 * complete or it is not, and only the listing says which; `packages` in the
 * answer is what the controller BELIEVES it wrote.
 */
function held(dir) {
	let names = store.lsdir(dir, null);

	return sprintf('%J', (type(names) == 'array') ? names : null);
}

/** A directory of archives whose bytes say which set they belong to, so a
 * rotation that copied the wrong way round is visible in the content and not
 * only in the names. */
function seedSet(dir, names, mark) {
	store.mkdir(dir, 0o700);

	for (let name in names)
		store.seed(dir + '/' + name, mark + ':' + name);
}

/** The `[ {name, path} ]` shape `bm/update.uc:372` builds and hands over at
 * `:403`, which is the argument `keep()` is written around. */
function setFrom(dir, names) {
	let out = [];

	for (let name in names)
		push(out, { name: name, path: dir + '/' + name });

	return out;
}

/**
 * One hostile name, put SECOND in a set whose first entry is a perfectly good
 * archive - so what is asserted is that the good one was not kept either.
 *
 * The expectation is built by asking `bm.agent.model.manifest.SAFE_FILE`
 * itself rather than by restating the pattern here: a probe carrying its own
 * copy of a rule agrees with the copy and not with the tree.
 */
function refusedName(label, name) {
	store.resetCounters();

	let answer = keep([ { name: AGENT, path: STAGE + '/' + AGENT },
		{ name: name, path: STAGE + '/' + AGENT } ]);

	check(label, reasonOf(answer), 'unsafe-name');
	check(label + ' - and it is the model that says the name is not one, not a second pattern in the controller',
		match(name, SAFE_FILE), null);
	check(label + ' - and the good archive beside it was not copied either', store.writes(), 0);
}

/** A directory name `fromDir` must refuse on sight. `writes()` is read
 * afterwards because "nothing was copied" is the half of the claim a slug
 * cannot make. */
function refusedDir(label, dir) {
	store.resetCounters();

	let answer = fromDir(dir);

	check(label, reasonOf(answer), 'not-a-staging-dir');
	check(label + ' - and it is a refusal, never the null a caller reads as "there is nothing there"',
		isRefusal(answer), true);
	check(label + ' - and nothing was copied out of it', store.writes(), 0);
}

log.capture();

// ------------------------------------------------------------- the seam
//
// An unasserted attach is how a probe in this tree proves nothing: a refused
// one answers false and leaves the module on the REAL filesystem, where every
// read is null and every assertion below would pass for the wrong reason. So
// the boolean is checked, and then a file only the fake has is read back
// through the same door the controller reaches the store by.

check('the fake store is behind every path this rotation touches',
	registry.attach(apiFs, [ 'fs' ]).fs !== null, true);
check('and api/fs took it - false here would leave every read below on the real router',
	apiFs.attach({ fs: store }), true);
check('stash digest helper matches the FIPS abc vector', sha256Hex('abc'),
	'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
check('stash digest reads the same fake bytes as its copies', apiFetch.attach({ digest: {
	sha256_file: function(path) {
		let bytes = store.readfile(path, null);
		return path == unreadableHash || type(bytes) != 'string' ? null : sha256Hex(bytes);
	}
} }), true);

store.seed('/etc/bm/attach-witness', 'the fake and not the router');
check('and the reads really arrive there', apiFs.readText('/etc/bm/attach-witness', null),
	'the fake and not the router');

check('the set this router is running is recorded under current', CURRENT, '/etc/bm/packages/current');
check('and the set bmctl rollback reinstalls sits beside it', PREVIOUS, '/etc/bm/packages/previous');
check('SAFE_FILE takes the archive names this repository actually builds',
	match(AGENT, SAFE_FILE) ? 'safe' : 'refused', 'safe');

// ------------------------------------- keep(): refused before anything moves
//
// Every refusal in this section has to happen with the store bit for bit what
// it was, because each one is a caller bug and none of them is a reason to
// trade away a rollback point. The last check reads both directories back
// after all of them.

store.wipe();
seedSet(CURRENT, [ AGENT ], 'ran');
seedSet(PREVIOUS, [ WANBIND ], 'older');
seedSet(STAGE, [ AGENT ], 'new');

store.resetCounters();

let noSet = keep(null);

check('a rollback set that is not an array at all is refused', isRefusal(noSet), true);
says('with the slug a bmctl printer and a ubus reply both branch on',
	reasonOf(noSet), /^bad-argument$/);
check('and the payload names the type rather than leaving a hole in the sentence',
	noSet.got, 'null');

let notEntries = keep([ { name: AGENT, path: STAGE + '/' + AGENT }, AGENT ]);

check('a set holding something that is not a {name, path} entry is refused',
	reasonOf(notEntries), 'bad-argument');
check('naming the entry by position, so a caller can find the one to fix', notEntries.at, 1);

let numberName = keep([ { name: 7, path: STAGE + '/' + AGENT } ]);

check('an entry whose name is not a string is a caller bug and not an unsafe name',
	reasonOf(numberName), 'bad-argument');
check('and it is the first entry that is named', numberName.at, 0);

let empty = keep([]);

check('an empty rollback set is refused rather than rotated', isRefusal(empty), true);
says('by its own slug, so a view can say which nothing it was', reasonOf(empty), /^empty-set$/);

// The one bad name refuses the WHOLE set. Six of them, each with a good
// archive in front of it in the same array: a set missing one archive
// reinstalls as a mixture of two releases (`stash.uc:126-132`), so "the good
// one was kept and the bad one dropped" is the answer that must never happen.
refusedName('a name that climbs out of the store with .. refuses the whole set', '../../etc/passwd.apk');
refusedName('a name with a space in it refuses the whole set', 'a b.apk');
refusedName('a name with a newline in the middle of it refuses the whole set',
	'bm-agent' + chr(10) + '.apk');
refusedName('a name ending in a newline refuses the whole set - $ is the end of the string, not the end of a line',
	AGENT + chr(10));
refusedName('a name that would read as an option to apk refuses the whole set', '-rf.apk');
refusedName('an empty name refuses the whole set', '');
refusedName('a name that is nothing but the suffix refuses the whole set', '.apk');

says('and logread carries the sentence rather than only the slug',
	log.find(/is not a plain .apk name/), /reinstalls as a mixture of two releases/);

check('AND AFTER EVERY REFUSAL ABOVE THE STORE IS EXACTLY WHAT IT WAS',
	held(CURRENT) + ' + ' + held(PREVIOUS),
	sprintf('%J', [ AGENT ]) + ' + ' + sprintf('%J', [ WANBIND ]));
check('with the bytes it had', store.readfile(CURRENT + '/' + AGENT, null), 'ran:' + AGENT);

// ------------------------------------------ keep(): the rotation, seam by seam
//
// `log.find` answers the FIRST matching line (`bm/lib/log.uc:232-240`), so the
// capture is restarted at each section that reads one rather than reaching
// past the lines the section before it wrote.

store.wipe();
log.capture();

seedSet(CURRENT, RELEASE_SET, 'ran');
seedSet(PREVIOUS, [ AGENT ], 'older');
seedSet(STAGE, [ AGENT, WANBIND ], 'new');

store.resetCounters();
faults.arm('rename', true);

let noRotate = keep(setFrom(STAGE, [ AGENT, WANBIND ]));

faults.arm('rename', null);

check('a rotation the disk will not make refuses instead of carrying on into the copy',
	reasonOf(noRotate), 'rotate-failed');
check('and says the rotation did not happen', noRotate.rotated, false);
check('naming both ends of the move it could not make',
	noRotate.from + ' -> ' + noRotate.to, CURRENT + ' -> ' + PREVIOUS);
check('and what the disk answered', noRotate.detail, 'rename-failed');
check('CURRENT STILL HOLDS EVERY ARCHIVE IT HELD - the set this router ran is recoverable by hand',
	held(CURRENT), sprintf('%J', RELEASE_SET));
check('with the bytes it ran, not the release being installed',
	store.readfile(CURRENT + '/' + AGENT, null), 'ran:' + AGENT);
check('and not one byte of the new set was written anywhere', store.writes(), 0);
says('the sentence an operator gets says which set survived',
	log.find(/would not move to/), /nothing was written over it/);

// A FINDING, LEFT AS AN ASSERTION ON THE STORE. `previous` is cleared BEFORE
// the rename is attempted (`stash.uc:222`, and `rename(2)` will not move a
// directory onto a non-empty one, so the order is forced) - which means a
// `rotate-failed` leaves the router with no rollback point at all, where a
// moment earlier it had one. The refusal reports `rotated:false` and carries
// no `previous` key, unlike `store-unwritable` (`:279`) and `incomplete`
// (`:362`), so a view rendering "nothing was rotated and the store is
// untouched" would be wrong about half of it. Asserted here on the DIRECTORY,
// which stays true whichever way the reporting is fixed.
check('a rotation that would not happen has already taken the previous set away',
	store.stat(PREVIOUS), null);

// A symlink where `previous` belongs, pointed at a directory INSIDE the fence
// `rmdirTree` allows (`api/fs_temp.uc:78` takes anything under /etc/bm), so
// the only thing standing between the release keys and a recursive removal is
// the `lstat` on the root (`api/fs_temp.uc:262-268`).
store.wipe();

seedSet(CURRENT, [ AGENT ], 'ran');
seedSet(STAGE, [ AGENT ], 'new');
store.mkdir('/etc/bm/keys', 0o700);
store.seed('/etc/bm/keys/bm-release.pub', 'untrusted comment: bm release key');
store.symlink('/etc/bm/keys', PREVIOUS);

store.resetCounters();

let planted = keep(setFrom(STAGE, [ AGENT ]));

check('a symlink where the previous set belongs is refused, never followed',
	reasonOf(planted), 'previous-not-clearable');
check('and the refusal says what was found there instead of a directory',
	planted.detail, 'not-a-directory');
check('the link is still there - a refusal removes nothing', store.lstat(PREVIOUS).type, 'link');
check('and what it pointed at is untouched',
	store.readfile('/etc/bm/keys/bm-release.pub', null), 'untrusted comment: bm release key');
check('the set this router ran was not rotated onto it', held(CURRENT), sprintf('%J', [ AGENT ]));
check('and nothing was copied on the way to finding out', store.writes(), 0);
check('with rotated:false said out loud rather than left to be inferred', planted.rotated, false);

// THE PORT'S ONE DELIBERATE DIFFERENCE FROM THE LEGACY BODY. `bm/update.uc:305`
// empties `previous` unconditionally; this does not rotate at all when there is
// no `current`, because a router whose first install came from the app has a
// `previous` and no `current`, and emptying it trades a real set this router
// once ran for nothing at all.
store.wipe();
log.capture();

seedSet(PREVIOUS, [ AGENT, WANBIND ], 'ran');
seedSet(STAGE, [ POOL ], 'new');

let firstKeep = keep(setFrom(STAGE, [ POOL ]));

check('a keep with no current set to rotate is a success', isOk(firstKeep), true);
check('and says it rotated nothing', firstKeep.rotated, false);
check('THE PREVIOUS SET IS LEFT ALONE, where the legacy body emptied it unconditionally',
	held(PREVIOUS), sprintf('%J', [ AGENT, WANBIND ]));
check('with the bytes that make it installable', store.readfile(PREVIOUS + '/' + AGENT, null),
	'ran:' + AGENT);
check('and the answer says a rollback point still exists', firstKeep.previous, true);
check('the new archive is under current', held(CURRENT), sprintf('%J', [ POOL ]));
check('the store is fenced at 0700, which is what makes the archives 0644 harmless',
	store.stat(CURRENT).mode, 0o700);
check('and the archive is at the 0644 cp under procd left', store.stat(CURRENT + '/' + POOL).mode, 0o644);

// A file where the directory belongs: the overlay road, refused rather than
// written round.
store.wipe();

store.seed(CURRENT, 'somebody put a file where the store belongs');
seedSet(PREVIOUS, [ AGENT ], 'ran');
seedSet(STAGE, [ POOL ], 'new');

store.resetCounters();

let blocked = keep(setFrom(STAGE, [ POOL ]));

check('a store that cannot be created refuses rather than reporting a set it did not write',
	reasonOf(blocked), 'store-unwritable');
check('and nothing was rotated on the way to finding out', blocked.rotated, false);
check('so the rollback point is still there', store.readfile(PREVIOUS + '/' + AGENT, null),
	'ran:' + AGENT);
check('and the answer says so, read back rather than inferred from the rotation',
	blocked.previous, true);
check('with nothing written anywhere', store.writes(), 0);

// ------------------------------------------------ keep(): the copy half
//
// The legacy defect this controller exists to fix: `bm/update.uc:315-318` logs
// a line per file `cp` would not copy and `:320` returns `true` anyway, so a
// caller cannot tell a complete rollback set from a store with a hole in it.
// Four archives, one of them with no source to read.

store.wipe();
log.capture();

seedSet(CURRENT, [ AGENT ], 'ran');
seedSet(STAGE, [ AGENT, POOL, WANBIND ], 'new');

let holed = keep(setFrom(STAGE, [ AGENT, POOL, WANBIND, LUCI ]));

check('a set with one archive missing is refused, not recorded', isRefusal(holed), true);
check('AND isOk() MUST NEVER ANSWER YES ABOUT A STORE THAT CANNOT BE ROLLED BACK TO',
	isOk(holed), false);
says('by the slug a view branches on', reasonOf(holed), /^incomplete$/);
check('exactly one archive is named as missed', length(holed.missed), 1);
check('and it is the one with no source', holed.missed[0].name, LUCI);
check('with the reason api/fs.copy gave, not a sentence of its own',
	holed.missed[0].reason, 'source-unreadable');
check('the answer claims no packages at all, not the three that did copy',
	sprintf('%J', holed.packages), '[ ]');
check('CURRENT HOLDS NOTHING - three of four would reinstall as a mixture of two releases',
	store.stat(CURRENT), null);
check('and the sweep says it left nothing behind for the next update to rotate',
	holed.partial, false);
check('the rotation did happen, so the set this router ran is the rollback point now',
	holed.rotated, true);
check('whole, under previous', held(PREVIOUS), sprintf('%J', [ AGENT ]));
check('with the bytes apk add would reinstall', store.readfile(PREVIOUS + '/' + AGENT, null),
	'ran:' + AGENT);
check('and the answer says a rollback point exists', holed.previous, true);
check('naming the store it could not fill', holed.store, CURRENT);
says('logread names the archive that did not make it',
	log.find(/was not copied into/), /luci-app-bm/);
says('and the refusal sentence says what was not recorded',
	log.find(/did not reach/), /no rollback set was recorded for this release/);

// Every copy failing, and then the claim `stash.uc:343-346` makes about what
// is left afterwards - run rather than believed. A write that takes no bytes
// is `arm('short', 0)`, which is a fault and not an absence
// (`packages/ci/fakes/fs_faults.uc:104-109`).
store.wipe();

seedSet(CURRENT, [ AGENT, WANBIND ], 'ran');
seedSet(STAGE, [ AGENT ], 'new');

faults.arm('short', 0);

let none = keep(setFrom(STAGE, [ AGENT ]));

faults.arm('short', null);

check('a store that takes no bytes at all refuses', reasonOf(none), 'incomplete');
check('with the reason writeAtomic gave', none.missed[0].reason, 'write-failed');
check('THE COMPLETE SET THIS ROUTER RAN IS UNDER PREVIOUS, whole',
	held(PREVIOUS), sprintf('%J', [ AGENT, WANBIND ]));
check('with its bytes', store.readfile(PREVIOUS + '/' + WANBIND, null), 'ran:' + WANBIND);
check('and current holds nothing rather than half a set', store.stat(CURRENT), null);

let retry = keep(setFrom(STAGE, [ AGENT ]));

check('the keep after an incomplete one succeeds', isOk(retry), true);
check('AND DOES NOT ROTATE, so the complete set stays the rollback point', retry.rotated, false);
check('previous is still the whole set this router ran',
	held(PREVIOUS), sprintf('%J', [ AGENT, WANBIND ]));
check('while current now holds the new archive', store.readfile(CURRENT + '/' + AGENT, null),
	'new:' + AGENT);

// `COPY_MAX` (`api/fs_write.uc:56`) is a real road out and not an assumption:
// the header says an archive over it lands in `missed` like any other failure,
// so it is asked for here. One byte past the ceiling, because a file of
// exactly `COPY_MAX + 1` read back as `COPY_MAX` would be copied short.
store.wipe();

seedSet(CURRENT, [ AGENT ], 'ran');
store.mkdir(STAGE, 0o700);
store.seed(STAGE + '/' + AGENT, 'new:' + AGENT);

let big = 'x';

while (length(big) < 1048577)
	big = big + big;

store.seed(STAGE + '/' + LUCI, substr(big, 0, 1048577));

let over = keep(setFrom(STAGE, [ AGENT, LUCI ]));

check('an archive over the copy ceiling is refused rather than truncated into the store',
	reasonOf(over), 'incomplete');
check('naming it', over.missed[0].name, LUCI);
check('and why', over.missed[0].reason, 'too-large');
check('and the archive beside it that DID copy was swept with it', store.stat(CURRENT), null);
check('leaving the set this router ran as the rollback point', held(PREVIOUS),
	sprintf('%J', [ AGENT ]));

// -------------------------------------------------- fromDir(): the door
//
// Unlike `keep()`, this one's argument came off a command line, so it fails
// closed on the directory BEFORE it lists anything. The two directories seeded
// here are the proof of the ordering: a listing of either would have produced
// a DIFFERENT refusal - `unsafe-name` for the planted one, a rotation of the
// store onto itself for the other - so `not-a-staging-dir` for both says the
// name gate ran first.

store.wipe();

seedSet('/tmp/bm-stage.abc', [ 'a b.apk' ], 'planted');
seedSet(CURRENT, RELEASE_SET, 'ran');

refusedDir('a staging name with too few random characters is refused', '/tmp/bm-stage.abc');
check('and the unsafe name inside it was never reached, which is how the order is known',
	held('/tmp/bm-stage.abc'), sprintf('%J', [ 'a b.apk' ]));

refusedDir('the rollback store itself is not a staging directory', CURRENT);
check('AND THE SET IT HOLDS WAS NEITHER LISTED NOR ROTATED ONTO ITSELF',
	held(CURRENT), sprintf('%J', RELEASE_SET));

refusedDir('a directory outside /tmp/bm-stage.* is refused', '/tmp/other');
refusedDir('a staging name that climbs out of itself with .. is refused',
	'/tmp/bm-stage.abcdef/../../etc');
refusedDir('a staging name with a trailing slash is refused', '/tmp/bm-stage.abcdef/');
refusedDir('an empty string where a directory belongs is refused', '');
refusedDir('a null where a directory belongs is refused rather than raising', null);
refusedDir('an int where a directory belongs is refused rather than joined onto', 7);

check('the refusal quotes what it was handed, so a null is not a hole in the sentence',
	fromDir(null).dir, 'null');

// A staging path that IS the shape and is not a directory. The second of these
// is the fake's road, not the router's: `realpath` here is the identity
// function, so a name that is not there arrives at the directory test instead
// of at `dir-unreadable`. Pinned as such rather than left looking like the
// controller's answer.
store.seed('/tmp/bm-stage.ffffff', 'a file, not a directory');

check('a staging name that is a file is refused', reasonOf(fromDir('/tmp/bm-stage.ffffff')),
	'not-a-directory');
check('and against this fake so is one that is not there at all - a router would say dir-unreadable',
	reasonOf(fromDir('/tmp/bm-stage.zzzzzz')), 'not-a-directory');

store.mkdir('/tmp/bm-stage.eeeeee', 0o700);

let emptyDir = fromDir('/tmp/bm-stage.eeeeee');

check('a staging directory with nothing in it is refused before the store is touched',
	reasonOf(emptyDir), 'empty-set');
check('and says which directory it looked in', emptyDir.dir, '/tmp/bm-stage.eeeeee');
check('with nothing to report as skipped', sprintf('%J', emptyDir.skipped), '[ ]');
check('the rollback store was left alone', held(CURRENT), sprintf('%J', RELEASE_SET));

// ------------------------------- fromDir(): the suffix split, and its edges
//
// Selection is by the `.apk` suffix and the REFUSAL is by `SAFE_FILE`
// (`stash.uc:64-88`), because a bundle install leaves `bm-packages.json`
// behind (`openwrt/main/agent/stage.ts:183-184`: `bundle.b64` and `bundle.tar`
// are both rm -f'd, the manifest is not) and a rule of "every name here must
// be SAFE_FILE" would make `bmctl stash DIR` fail on every bundle install.
// That split is a judgement call, so what it lets through and what it still
// refuses are both asked for here.

store.wipe();

seedSet(STAGE, [ AGENT, WANBIND ], 'new');
store.seed(STAGE + '/bm-packages.json', '{"packages":[]}');

let bundle = fromDir(STAGE);

check('a bundle install keeps its archives rather than failing on the manifest beside them',
	isOk(bundle), true);
check('and reports the manifest as skipped', sprintf('%J', bundle.skipped), '[ "bm-packages.json" ]');
check('the packages are the archives and nothing else',
	sprintf('%J', bundle.packages), sprintf('%J', [ AGENT, WANBIND ]));
check('THE MANIFEST IS NOT IN THE ROLLBACK STORE - apk add would choke on it',
	store.stat(CURRENT + '/bm-packages.json'), null);
check('which holds exactly the two archives', held(CURRENT), sprintf('%J', [ AGENT, WANBIND ]));
check('and the answer says which directory they came out of', bundle.dir, STAGE);

// Whether the split can be abused. `ARCHIVE` is anchored at the end and is
// case-sensitive, so a name that merely CONTAINS `.apk` and a name that spells
// it in capitals are both outside a rollback set - reported, never copied.
store.wipe();

seedSet('/tmp/bm-stage.d4e5f6', [ AGENT ], 'new');
store.seed('/tmp/bm-stage.d4e5f6/evil.apk.txt', 'not an archive');
store.seed('/tmp/bm-stage.d4e5f6/EVIL.APK', 'not an archive either');

let split = fromDir('/tmp/bm-stage.d4e5f6');

check('a name that only CONTAINS .apk, and one that shouts it, are reported rather than installed',
	sprintf('%J', split.skipped), '[ "EVIL.APK", "evil.apk.txt" ]');
check('and only the archive reached the store', held(CURRENT), sprintf('%J', [ AGENT ]));
check('with the bytes that were staged', store.readfile(CURRENT + '/' + AGENT, null), 'new:' + AGENT);

// And the other half of the split: a name that DOES claim to be an archive and
// is not safe refuses the whole set, even though the file beside it is merely
// skipped. `.apk` on its own is the sharpest version - it is selected by the
// suffix and refused by the pattern's first character class.
store.wipe();

seedSet('/tmp/bm-stage.g7h8i9', [ AGENT ], 'new');
store.seed('/tmp/bm-stage.g7h8i9/.apk', 'a hidden file claiming to be a package');
store.seed('/tmp/bm-stage.g7h8i9/bm-packages.json', '{}');

store.resetCounters();

let hidden = fromDir('/tmp/bm-stage.g7h8i9');

check('an unsafe .apk refuses the whole set even where a manifest beside it is only skipped',
	reasonOf(hidden), 'unsafe-name');
check('quoting the name, so a leading dot is visible in the sentence', hidden.file, '".apk"');
check('the manifest is still reported as skipped beside the refusal',
	sprintf('%J', hidden.skipped), '[ "bm-packages.json" ]');
check('and the directory it came from is still named', hidden.dir, '/tmp/bm-stage.g7h8i9');
check('NOTHING WAS COPIED', store.writes(), 0);
check('and the store was not even created', store.stat(CURRENT), null);

// ---------------------------------- the round trip bmctl rollback depends on
//
// Two stashes in a row, which is the whole property: after the second, the
// FIRST release's archives are what `bmctl rollback` would reinstall, with the
// bytes they had.

store.wipe();
log.capture();

seedSet('/tmp/bm-stage.ABCDEF', [ AGENT, WANBIND ], 'first');

// Upper case is a name `mktemp -d /tmp/bm-stage.XXXXXX` can answer with, so
// `STAGING` takes it - asserted by this call working rather than by reading
// the pattern.
let first = fromDir('/tmp/bm-stage.ABCDEF');

check('a set staged in an upper-case mktemp name is kept', isOk(first), true);
check('current holds both archives', held(CURRENT), sprintf('%J', [ AGENT, WANBIND ]));
check('with the bytes that were staged', store.readfile(CURRENT + '/' + AGENT, null),
	'first:' + AGENT);
check('and there is nothing to roll back to yet', first.previous, false);
says('which the notice says out loud rather than implying a rollback point exists',
	log.find(/kept for rollback/), /there is still no previous set to roll back to/);

store.mkdir('/etc/bm/packages/current-old', 0o700);
store.seed('/etc/bm/packages/current-old/kept-by-hand.apk', 'a hand repair');

log.capture();

seedSet('/tmp/bm-stage.f6e5d4', [ AGENT ], 'second');

let second = fromDir('/tmp/bm-stage.f6e5d4');

check('the second stash rotates', second.rotated, true);
check('THE FIRST SET IS WHAT bmctl rollback WOULD REINSTALL, whole',
	held(PREVIOUS), sprintf('%J', [ AGENT, WANBIND ]));
check('with the FIRST release bytes and not the second',
	store.readfile(PREVIOUS + '/' + AGENT, null), 'first:' + AGENT);
check('and the archive that is not in the new set came along with the directory it was in',
	store.readfile(PREVIOUS + '/' + WANBIND, null), 'first:' + WANBIND);
check('current holds the second release', store.readfile(CURRENT + '/' + AGENT, null),
	'second:' + AGENT);
check('and ONLY it - the first release did not linger under current',
	held(CURRENT), sprintf('%J', [ AGENT ]));
check('the answer says a rollback point exists now', second.previous, true);
says('and the notice names where the set this router ran went',
	log.find(/kept for rollback/), /the set this router ran is now .etc.bm.packages.previous/);
check('a sibling directory whose name merely BEGINS with current was not rotated with it',
	store.readfile('/etc/bm/packages/current-old/kept-by-hand.apk', null), 'a hand repair');

// AN ARCHIVE IS NOT TEXT. `readfile` builds a length-counted string and
// `writefile` writes `ucv_string_length(data)` bytes, so a gzip with NULs
// through the middle of it round-trips - which is the claim `stash.uc:294-301`
// makes for using `api/fs.copy` on a binary payload, and the one thing about
// this store that a text fixture could never test.
store.wipe();

let binary = 'PK' + chr(3) + chr(0) + chr(255) + chr(10) + 'gzipped payload';

store.mkdir('/tmp/bm-stage.b1n4ry', 0o700);
store.seed('/tmp/bm-stage.b1n4ry/' + AGENT, binary);

let kept = fromDir('/tmp/bm-stage.b1n4ry');

check('an archive with NULs and high bytes in it is kept', isOk(kept), true);

let back = store.readfile(CURRENT + '/' + AGENT, null);

check('the copy is the same length, so nothing ended at the NUL', length(back), length(binary));
check('the NUL is still in the middle of it', ord(back, 3), 0);
check('the high byte is still a high byte and not a replacement character', ord(back, 4), 255);
check('and it is byte for byte what was staged, which is what apk add will read',
	(back == binary) ? 'identical' : 'changed', 'identical');

// ------------------------------------ two entries naming one archive (T37)
//
// The whole-set rule applied to the one shape `SAFE_FILE` cannot see. Two
// entries for one name are ONE file in the store, so before this refusal the
// copy loop wrote it twice, `packages[]` reported it twice and the notice said
// "2 archive(s) kept" over one file. `bm/update.uc:372` builds this list from
// a signed manifest; a manifest listing one `file` twice is a release nobody
// should half-record. `fromDir` cannot produce it - a directory listing has no
// duplicates - so this guards the update road alone.

store.wipe();
store.mkdir('/etc/bm/packages/current', 0o700);
store.seed('/etc/bm/packages/current/kept.apk', 'the set this router ran');
store.seed('/tmp/bm-stage.aaaaaa/bm-agent-1.4.1-r1.apk', 'first');
store.seed('/tmp/bm-stage.bbbbbb/bm-agent-1.4.1-r1.apk', 'second');

let twice = keep([
	{ name: 'bm-agent-1.4.1-r1.apk', path: '/tmp/bm-stage.aaaaaa/bm-agent-1.4.1-r1.apk' },
	{ name: 'bm-agent-1.4.1-r1.apk', path: '/tmp/bm-stage.bbbbbb/bm-agent-1.4.1-r1.apk' }
]);

check('one name twice refuses the whole set', isRefusal(twice), true);
check('with a slug a caller can branch on', reasonOf(twice), 'duplicate-name');
check('naming the archive', twice.file, 'bm-agent-1.4.1-r1.apk');
check('AND THE ROLLBACK POINT IS UNTOUCHED - the refusal is before any rotation',
	store.readfile('/etc/bm/packages/current/kept.apk', null), 'the set this router ran');
check('nothing was rotated into previous either', store.stat('/etc/bm/packages/previous'), null);

// A set that merely SHARES A PREFIX is not a duplicate.
store.seed('/tmp/bm-stage.cccccc/bm-agent.apk', 'a');
store.seed('/tmp/bm-stage.cccccc/bm-agent-extra.apk', 'b');

check('two different names that share a prefix are both kept',
	length(keep([
		{ name: 'bm-agent.apk', path: '/tmp/bm-stage.cccccc/bm-agent.apk' },
		{ name: 'bm-agent-extra.apk', path: '/tmp/bm-stage.cccccc/bm-agent-extra.apk' }
	]).packages), 2);

// ---------------------------- what a failed rotation says about the rollback
//
// `rotate-failed` used to end "nothing was written over it", which is true of
// `current` and hides the half that matters: `previous` was removed a few
// lines earlier, so a router that had a rollback point a moment ago has none,
// and `bmctl rollback` refuses. Every other post-mutation refusal here already
// carried `previous`; this was the one that did not.

store.wipe();
store.mkdir('/etc/bm/packages/current', 0o700);
store.seed('/etc/bm/packages/current/ran.apk', 'the running set');
store.mkdir('/etc/bm/packages/previous', 0o700);
store.seed('/etc/bm/packages/previous/old.apk', 'the older set');
store.seed('/tmp/bm-stage.dddddd/new.apk', 'the new set');

faults.arm('rename', true);

let stuck = keep([ { name: 'new.apk', path: '/tmp/bm-stage.dddddd/new.apk' } ]);

faults.arm('rename', null);

check('a rotation the disk refuses is a refusal', reasonOf(stuck), 'rotate-failed');
check('THE SET THIS ROUTER RAN IS STILL WHOLE UNDER current',
	store.readfile('/etc/bm/packages/current/ran.apk', null), 'the running set');
check('and the new archive was never copied over it',
	store.stat('/etc/bm/packages/current/new.apk'), null);
check('AND THE ANSWER SAYS THERE IS NO ROLLBACK POINT, because previous was cleared before the rotation was tried',
	stuck.previous, false);
check('which the store agrees with', store.stat('/etc/bm/packages/previous'), null);

// A real manifest can carry two native binaries; rollback must keep only the
// variant for this router, plus portable packages. Assertions read the store.
check('architecture reader uses the shared shell fake', apiShell.attach(shellFake), true);
for (let architecture in [ 'x86_64', 'aarch64_generic', '' ]) {
	store.wipe();
	shellFake.setCapture(architecture == '' ? 1 : 0, architecture + '\n');
	store.mkdir('/tmp/bm-stage.abc123', 0o700);
	store.seed('/usr/lib/ucode/bmfast.so', 'installed native');
	let variants = [
		{ name: 'bm-agent', file: 'common.apk', arch: 'all', sha256: 'a' },
		{ name: 'bm-native', file: 'x86.apk', arch: 'x86_64', default: false, sha256: 'b' },
		{ name: 'bm-native', file: 'arm.apk', arch: 'aarch64_generic', default: false, sha256: 'c' }
	];
	store.seed('/tmp/bm-stage.abc123/bm-packages.json', sprintf('%J', { manifestSchema: 2, release: '3.0.0', packages: variants }));
	for (let entry in variants) store.seed('/tmp/bm-stage.abc123/' + entry.file, entry.file);
	let answer = fromDir('/tmp/bm-stage.abc123');
	check('multi-architecture stash succeeds: ' + architecture, answer.ok, true);
	check('portable APK survives: ' + architecture, store.readfile(CURRENT + '/common.apk'), 'common.apk');
	check('x86 only stays on x86: ' + architecture, store.readfile(CURRENT + '/x86.apk'), architecture == 'x86_64' ? 'x86.apk' : null);
	check('arm only stays on arm: ' + architecture, store.readfile(CURRENT + '/arm.apk'), architecture == 'aarch64_generic' ? 'arm.apk' : null);
}

// A repair install must preserve the last distinct set, using complete names
// and contents rather than the release string or the first matching archive.
store.wipe();
seedSet(CURRENT, [ AGENT, POOL ], 'same');
seedSet(PREVIOUS, [ WANBIND ], 'older');
seedSet(STAGE, [ POOL, AGENT ], 'same');
store.resetCounters();
let repeat = keep(setFrom(STAGE, [ POOL, AGENT ]));
check('identical reinstall does not rotate the store', repeat.rotated, false);
check('identical reinstall explicitly reports unchanged archives', repeat.unchanged, true);
check('identical reinstall preserves the older rollback bytes', store.readfile(PREVIOUS + '/' + WANBIND), 'older:' + WANBIND);
check('identical reinstall writes no files', store.writes(), 0);
check('identical reinstall reports both archives', length(repeat.packages), 2);

store.seed(STAGE + '/' + POOL, 'different bytes with the same package name');
let rebuilt = keep(setFrom(STAGE, [ AGENT, POOL ]));
check('same names with one changed hash still rotate', rebuilt.rotated, true);
check('a rebuilt archive replaces current bytes', store.readfile(CURRENT + '/' + POOL), 'different bytes with the same package name');
check('the distinct old bytes are retained for rollback', store.readfile(PREVIOUS + '/' + POOL), 'same:' + POOL);

store.wipe();
seedSet(CURRENT, [ AGENT, POOL ], 'same');
seedSet(PREVIOUS, [ WANBIND ], 'older');
seedSet(STAGE, [ AGENT, POOL ], 'same');
for (let path in [ CURRENT + '/' + POOL, STAGE + '/' + POOL ]) {
	unreadableHash = path;
	store.resetCounters();
	let unreadable = keep(setFrom(STAGE, [ AGENT, POOL ]));
	check('unreadable stash hash refuses before rotating: ' + path, reasonOf(unreadable), 'checksum-unreadable');
	check('unreadable stash hash leaves current whole: ' + path, held(CURRENT), sprintf('%J', [ AGENT, POOL ]));
	check('unreadable stash hash preserves previous: ' + path, store.readfile(PREVIOUS + '/' + WANBIND), 'older:' + WANBIND);
	check('unreadable stash hash writes nothing: ' + path, store.writes(), 0);
}
unreadableHash = null;
store.seed(STAGE + '/' + AGENT, 'new bytes in the first archive');
unreadableHash = CURRENT + '/' + POOL;
let laterUnreadable = keep(setFrom(STAGE, [ AGENT, POOL ]));
check('a changed first hash does not skip an unreadable later hash', reasonOf(laterUnreadable), 'checksum-unreadable');
check('an unreadable later hash preserves the old rollback bytes', store.readfile(PREVIOUS + '/' + WANBIND), 'older:' + WANBIND);
unreadableHash = null;
store.seed(STAGE + '/' + AGENT, 'same:' + AGENT);
faults.arm('opendir', { why: 'Permission denied' });
let unreadableNames = keep(setFrom(STAGE, [ AGENT, POOL ]));
faults.arm('opendir', null);
check('unreadable current listing refuses before rotating', reasonOf(unreadableNames), 'current-unreadable');
check('unreadable listing preserves previous bytes', store.readfile(PREVIOUS + '/' + WANBIND), 'older:' + WANBIND);

let fewer = keep(setFrom(STAGE, [ AGENT ]));
check('removing an archive changes the set even if remaining hashes match', fewer.rotated, true);
let more = keep(setFrom(STAGE, [ AGENT, POOL ]));
check('adding an archive changes the set even if old hashes match', more.rotated, true);
store.unlink(PREVIOUS + '/' + AGENT);
store.rmdir(PREVIOUS);
let noOlder = keep(setFrom(STAGE, [ AGENT, POOL ]));
check('identical reinstall without an older set reports no rollback point', noOlder.previous, false);
check('identical reinstall never invents a previous set', store.stat(PREVIOUS), null);
store.seed(STAGE + '/' + WANBIND, 'different package');
let renamed = keep(setFrom(STAGE, [ AGENT, WANBIND ]));
check('equal archive counts with different names are a changed set', renamed.rotated, true);
check('name replacement keeps the full old set for rollback', held(PREVIOUS), sprintf('%J', [ AGENT, POOL ]));

report();
