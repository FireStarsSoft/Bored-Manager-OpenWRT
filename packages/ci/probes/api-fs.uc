// `api/fs`, `api/fs_write` and `api/fs_temp` driven against the fake store.
//
// EVERY ASSERTION THAT MATTERS HERE IS ABOUT THE STORE, NOT THE RETURN VALUE.
// A `writeAtomic` that answered `{ok:true}` and left the temporary behind, a
// `chmod` it never made, a `takePayload` that read the file and did not unlink
// it, a `rmdirTree` that answered true with the directory still there: each of
// those is invisible to a probe that only reads what the function handed back,
// and each is a bug this api exists to prevent. So `packages/ci/fakes/fs.uc`
// records modes, owners, symlinks and mtimes, and this file reads them back
// through the same `stat()` the code under test uses.
//
// The three files are driven through `bm.api.fs` alone, because that is the
// door §4.2 promises and the one every caller above will import; the split
// into `fs_write.uc` and `fs_temp.uc` is a fact about line counts, not about
// the surface, and a probe that imported the halves separately would stop
// noticing if a re-export were dropped.
//
// OWN DOUBLE, NOT THE SHARED FAKE (fs): `mute`, three lines near the end of this file, is an fs shape with NO error() function at all, which the shared fake must never be.
// `api/fs.listDirRead` reads `fs.error()` to
// tell "not there" from "would not open" (O58), and the shape it has to
// survive is a double somebody attached that never grew the channel: it must
// answer `unreadable` rather than raise, and rather than guess `missing`. A
// knob on the shared fake could only make `error()` ANSWER differently, which
// reaches the same verdict down a different branch and leaves the "there is
// no such function" road untested - and a fake without an error channel is
// not a fake anyone should be able to arm by accident. It is attached for two
// assertions and the shared fake goes back on the line after.
//
// AND A REFUSAL IS ASSERTED AS A REFUSAL, NEVER AS "not the happy value".
// `packages/docs/layers.md#anchor:api-answers` gives these three files one
// vocabulary - a value, a refusal (`{ok:false, reason}`, `isRefusal`), or
// `null` for the system not answering - and this probe now reads it the same
// way a controller has to: every road out of `mkdirp`, `mkdtemp` and
// `rmdirTree` that DECLINES is checked for `isRefusal` AND for the `reason`
// slug a caller branches on. Checking only "it was not a path" would pass for
// a `null` and for a `false` alike, which is the confusion the anchor exists
// to end. The booleans below are left as booleans on purpose and each says
// why: `attach`, a tree that was not there, a child that would not go, an
// `unlink` of a path already gone - those are true "no"s, not refusals.

import * as fs from 'bm.api.fs';
import * as registry from 'registry';
import * as store from 'fs';
import * as faults from 'fs_faults';
import * as log from 'bm.lib.log';

import { isRefusal, reasonOf } from 'bm.lib.errors';
import { check, says, report } from 'probe';

log.capture();

// The injection seam of §4's fourth convention. `registry.attach` builds
// `{fs: <the fake>}` and hands it to `fs.attach`, which forwards it to both
// halves - so a single call arms all three files, and the assertions below
// about `fs_write` and `fs_temp` are running against the same store.
check('attach takes the fake', registry.attach(fs, [ 'fs' ]).fs !== null, true);
check('an fs with no readfile is refused', fs.attach({ fs: {} }), false);
check('and so is a null deps', fs.attach(null), false);
says('the refusal names the shape', log.find(/attach refused/), /readfile\(path, limit\) function/);

// AND THE RETURN VALUE IS THE SMALLER HALF OF IT. `false` is what a refused
// attach ANSWERS; what it must also do is leave the module alone, and that was
// asserted by a comment ("the two refusals above left `os` alone by design")
// rather than by a check. A refusal that logged, answered false and swapped
// `os` back to the real `fs` anyway - which `api/fs.uc:63-66` names as worse
// than a refused attach - was invisible to this file. It is not now: the read
// below goes through whatever `os` is, and only the fake has this file in it.
store.seed('/etc/bm/attach-witness', 'still the fake');
check('AND A REFUSED ATTACH CHANGED NOTHING - the reads still reach the fake',
	fs.readText('/etc/bm/attach-witness', null), 'still the fake');

// Re-armed, because the two refusals above left `os` alone by design.
check('the fake is still attached', fs.attach({ fs: store }), true);

store.wipe();

// -------------------------------------------------------------- reads
//
// `access()` answers true or NULL and never false (`ucode-src/lib/fs.c:2647-2688`), which
// the fake reproduces; `exists()` is the normalisation, and the two checks
// below are the pair that catches it being dropped.

store.seed('/etc/bm/state/guard.json', '{"armed":true}');

check('exists() is true for a path that is there', fs.exists('/etc/bm/state/guard.json'), true);
check('exists() is FALSE, not null, for one that is not', fs.exists('/etc/bm/state/nope.json'), false);
check('the fake answers null there, as the C module does', store.access('/etc/bm/state/nope.json'), null);

check('readText hands back the bytes', fs.readText('/etc/bm/state/guard.json', null), '{"armed":true}');
check('readText is null for a file that is not there', fs.readText('/etc/bm/nope', null), null);
check('readText honours a byte limit', fs.readText('/etc/bm/state/guard.json', 4), '{"ar');
check('readJson parses', fs.readJson('/etc/bm/state/guard.json').armed, true);

store.seed('/etc/bm/state/broken.json', '{not json');
check('readJson is null for a file that will not parse', fs.readJson('/etc/bm/state/broken.json'), null);
says('and says so', log.find(/will not parse/), /treating it as absent/);

check('mtime is an int', type(fs.mtime('/etc/bm/state/guard.json')), 'int');
check('mtime is null for a path that is not there', fs.mtime('/etc/bm/nope'), null);
check('isDir is false for a file', fs.isDir('/etc/bm/state/guard.json'), false);
check('listDir names one level', sprintf('%J', fs.listDir('/etc/bm/state', null)),
	'[ "broken.json", "guard.json" ]');
check('listDir is null for a directory that will not open', fs.listDir('/etc/bm/nowhere', null), null);

// An EMPTY directory is `[]`, not null, and the two are different findings:
// `uc_fs_lsdir` builds the array before it reads anything (`fs.c:2414`) and
// returns it after the sort (`:2438`), so only a path `opendir` refused
// answers null (`:2411-2412`, `err_return(errno)`). A fake that answered null
// for both would let a caller read "there is no such directory" out of "there
// is nothing in it" - which for `state.list()` is a fresh install.
store.mkdir('/etc/bm/empty', 0o700);
check('listDir is [] for a directory that is there and holds nothing',
	sprintf('%J', fs.listDir('/etc/bm/empty', null)), '[ ]');

// --------------------------------------------- listDirRead: which null (O58)
//
// `listDir` folds "not there" and "would not open" into one `null`, and
// `api/dnsmasq.hookPresent` is the caller where that fold turned an
// unreadable `/etc/hotplug.d/dhcp` into "no hook is armed". The second door
// tells them apart off `fs.error()`, and what is asserted here is BOTH
// halves of that: the answer, and the fact that reading it consumed the
// channel - because `uc_fs_error` clears the registry as it reads
// (`ucode-src/lib/fs.c:136-146`) and a door that read it late would get
// somebody else's errno or nothing at all.
check('listDirRead carries the names and says nothing went wrong',
	sprintf('%J', fs.listDirRead('/etc/bm/state', null)),
	'{ "entries": [ "broken.json", "guard.json" ], "why": null }');
check('an empty directory is entries [] and why null, not a failure',
	sprintf('%J', fs.listDirRead('/etc/bm/empty', null)), '{ "entries": [ ], "why": null }');

let gone = fs.listDirRead('/etc/bm/nowhere', null);
check('a directory that is not there is missing', gone.why, 'missing');
check('and missing carries no entries - it is a fact, not a list', gone.entries, null);
check('AND THE ERRNO WAS CONSUMED IN THE SAME BREATH', store.error(), null);

faults.arm('opendir', { why: 'Permission denied', under: '/etc/bm/state' });
let shut = fs.listDirRead('/etc/bm/state', null);
check('a directory the kernel refused is unreadable, on the same path that listed a moment ago',
	shut.why, 'unreadable');
check('and it names nothing rather than []', shut.entries, null);
check('that errno was consumed too', store.error(), null);

// THE FAULT IS SCOPED, and this is what makes the interesting router shape
// reachable: one directory root cannot read beside others that read fine. A
// knob that broke every `lsdir` at once could only ever produce a filesystem
// that had gone away, and `api/dnsmasq.hookArmed` answers THAT from its first
// branch - so the sentence it says about three unreadable hotplug directories
// would be unwritable and untested.
check('a sibling outside the armed subtree still lists',
	sprintf('%J', fs.listDirRead('/etc/bm/empty', null)), '{ "entries": [ ], "why": null }');
faults.arm('opendir', null);

// `listDir` IS UNCHANGED, and this is the assertion that says so: it answers
// the same `null` and it does NOT take the errno off the channel. The claim
// in its docstring is that no existing caller's behaviour moved, and a
// `listDir` quietly rewritten over `listDirRead` would fail exactly here.
check('listDir still folds the two', fs.listDir('/etc/bm/nowhere', null), null);
check('and it left the errno where it was, untouched',
	store.error(), 'No such file or directory');

check('a path that is not a string is a refusal, the same one listDir makes',
	reasonOf(fs.listDirRead(7, null)), 'bad-argument');
says('and the refusal names the door that made it', log.find(/listDirRead refused/), /a path is a string/);

// THE THIRD ROAD: an `fs` shape with no error channel at all. `attach` asks
// for a callable `readfile` and nothing else, so this is reachable by any
// caller that attaches a partial double - and the door must answer
// `unreadable` rather than raise on `os.error()` and rather than guess
// `missing`. "I could not tell" is the honest reading and the safe one.
let mute = {
	readfile: function(path, limit) { return null; },
	lsdir: function(path, pattern) { return null; }
};

check('an fs with a readfile attaches even with no error channel', fs.attach({ fs: mute }), true);
check('and a listing it will not make is unreadable, never missing',
	fs.listDirRead('/etc/bm/state', null).why, 'unreadable');
check('the fake goes back on', registry.attach(fs, [ 'fs' ]).fs !== null, true);

// §4.2 gives no `mkstemp`, because `uc_fs_mkstemp` unlinks the file it made
// (`fs.c:2516`) and answers a handle with no path [F04]. A future edit that
// adds one has to delete this line to get past it.
check('mkstemp is not on the api surface', fs.mkstemp, null);

// ------------------------------------------------------- writes and modes

store.wipe();
store.mkdir('/etc/bm', 0o700);

let wrote = fs.writeAtomic('/etc/bm/note.txt', 'hello', 0o600);
let back = (type(wrote.readBack) == 'object') ? wrote.readBack : {};

check('writeAtomic answers ok', wrote.ok, true);
check('and reads the size back through a fresh stat', back.size, 5);
check('and the mode it asked for, read back off the disk', back.mode, 0o600);
check('the bytes are in the store', store.readfile('/etc/bm/note.txt', null), 'hello');
check('the mode is the one asked for, set before the rename', store.stat('/etc/bm/note.txt').mode, 0o600);
check('and the temporary is gone', store.stat('/etc/bm/note.txt.tmp'), null);

check('a relative path is refused rather than written', fs.writeAtomic('note.txt', 'x', null).reason, 'bad-argument');
check('and nothing was written for it', store.stat('note.txt'), null);

check('writeJson renders and defaults to 0600', fs.writeJson('/etc/bm/j.json', { a: 1 }, null).ok, true);
check('the JSON is what a reader gets back', sprintf('%J', fs.readJson('/etc/bm/j.json')), '{ "a": 1 }');
check('at 0600', store.stat('/etc/bm/j.json').mode, 0o600);

check('copy retires cp', fs.copy('/etc/bm/note.txt', '/etc/bm/copy.txt', 0o644).ok, true);
check('and the destination holds the source bytes', store.readfile('/etc/bm/copy.txt', null), 'hello');
check('at the mode it was given', store.stat('/etc/bm/copy.txt').mode, 0o644);
check('a copy of a file that is not there refuses', fs.copy('/etc/bm/nope', '/etc/bm/x', null).reason, 'source-unreadable');

check('mkdirp walks every missing component', fs.mkdirp('/etc/bm/snapshots/2026/a', 0o700), true);
check('and each one is a directory at the mode asked for', store.stat('/etc/bm/snapshots/2026').mode, 0o700);

// A RELATIVE PATH IS A CALLER BUG AND A FULL FILESYSTEM IS A ROUTER PROBLEM,
// and until `api/fs_write.uc:66-70` they answered the same `false`. Only one of
// them is fixed by editing the call, so only one of them is a refusal - and
// the check is on the shape AND the slug, because `false` would still be
// "not true" and would pass a weaker assertion forever.
let relative = fs.mkdirp('etc/bm', null);

check('mkdirp refuses a relative path', isRefusal(relative), true);
says('and the refusal is bad-argument, not the false a directory that would not be made answers',
	reasonOf(relative), /^bad-argument$/);
check('and nothing was created for it', store.stat('etc/bm'), null);

check('chmod goes through to the store', fs.chmod('/etc/bm/copy.txt', 0o400), true);
check('and is visible there', store.stat('/etc/bm/copy.txt').mode, 0o400);

// THE READ-BACK (O59). `true` used to mean "chmod(2) reported success"; it now
// means "the bits on disk are the bits asked for", which is what every caller
// already read it as. The `mode` fault is the filesystem that takes the call
// and leaves the bits alone - `stat` ORs these in, so the syscall still answers
// true and the read-back does not agree with it.
faults.arm('mode', 0o044);

check('a chmod the store accepted and did not apply is FALSE, not true',
	fs.chmod('/etc/bm/copy.txt', 0o400), false);

faults.arm('mode', null);

check('with the fault gone the same call is true again',
	fs.chmod('/etc/bm/copy.txt', 0o400), true);
check('a chmod on a path that is not there is false, and asks nothing else',
	fs.chmod('/etc/bm/nowhere.txt', 0o400), false);

// THE MASK, WITH AN ARRANGEMENT THAT CAN TELL. The read-back compares the
// permission nine on both sides and nothing else, because `stat`'s `mode` is
// `st_mode & ~S_IFMT` (`fs.c:1702`) - it drops the file type and KEEPS setuid,
// setgid and sticky. A filesystem carrying one of those three over a file this
// call just chmod'd has still done what was asked; comparing the whole word
// would call that a chmod that did not take. Armed at 0o4000 rather than
// inside the nine, which is what makes this different from the fault above:
// there, the bits the store reports DISAGREE about permissions; here they do
// not, and only an unmasked compare would say otherwise.
faults.arm('mode', 0o4000);

check('a setuid bit the filesystem carries is not a permission disagreement',
	fs.chmod('/etc/bm/copy.txt', 0o400), true);

faults.arm('mode', null);

// The other two "I will not take this argument" roads of `api/fs_write.uc`,
// which nothing here reached: a mode written as a string and a path that is not
// one. Both used to answer the same `false` as a chmod(2) the kernel refused
// and an unlink of a path that was simply not there - and one of each pair is
// fixed by editing the call while the other is a fact about the router.
let stringMode = fs.chmod('/etc/bm/copy.txt', '600');

check('a mode written as a string is refused, not attempted', isRefusal(stringMode), true);
says('and the caller is told which argument to fix', reasonOf(stringMode), /^bad-argument$/);
check('AND THE BITS ON DISK ARE UNCHANGED - a refusal chmods nothing',
	store.stat('/etc/bm/copy.txt').mode, 0o400);

let unnamed = fs.unlink(7);

check('an unlink with no path to remove is refused', isRefusal(unnamed), true);
says('rather than the false that would read as "it was not there"',
	reasonOf(unnamed), /^bad-argument$/);

check('unlink answers false for a path that is not there', fs.unlink('/etc/bm/gone'), false);
check('and false there is not a refusal - the path was a path and it was gone',
	isRefusal(fs.unlink('/etc/bm/gone')), false);

// ---------------------------------------------- writes that cannot land
//
// §4's THIRD CONVENTION IS THE REASON `api/fs` EXISTS - "every write reads
// back through the same file's reader and returns `{ok, readBack}`; a
// disagreement is `ok:false` with the disagreement in `reason`" - and until
// this section no probe in the suite ever made a write FAIL. `writeAtomic`'s
// whole read-back half and `state.write`'s refusal branch could both be
// deleted with every probe still green, and five refusal reasons were named
// by nothing at all. `packages/ci/fakes/fs_faults.uc` is what arms each
// failure; its header says what each seam models.
//
// Every case asserts three things, not one: the reason BY NAME, that the
// temporary was taken away, and that the PREVIOUS file is still exactly what
// it was. A refusal that destroyed what it refused to replace is worse than
// the write.

store.wipe();
store.mkdir('/etc/bm', 0o700);
store.seed('/etc/bm/keep.txt', 'previous');
store.chmod('/etc/bm/keep.txt', 0o600);

faults.arm('short', 2);
let shortWrite = fs.writeAtomic('/etc/bm/keep.txt', 'replacement', 0o600);
faults.arm('short', null);

check('a write that took fewer bytes than it was given refuses', shortWrite.reason, 'write-failed');
check('and says how many bytes it wanted written', shortWrite.wanted, 11);
check('the temporary is taken away rather than left beside the target', store.stat('/etc/bm/keep.txt.tmp'), null);
check('and the previous file still holds the previous bytes', store.readfile('/etc/bm/keep.txt', null), 'previous');

faults.arm('chmod', true);
let noMode = fs.writeAtomic('/etc/bm/keep.txt', 'replacement', 0o600);
faults.arm('chmod', null);

check('a chmod that did not take refuses BEFORE the rename', noMode.reason, 'chmod-failed');
check('naming the mode it asked for', noMode.mode, '600');
check('with its temporary gone too', store.stat('/etc/bm/keep.txt.tmp'), null);
check('and the target untouched, because nothing was renamed onto it', store.readfile('/etc/bm/keep.txt', null), 'previous');

faults.arm('rename', true);
let noRename = fs.writeAtomic('/etc/bm/keep.txt', 'replacement', 0o600);
faults.arm('rename', null);

check('a rename that would not happen refuses', noRename.reason, 'rename-failed');
check('its temporary removed as well', store.stat('/etc/bm/keep.txt.tmp'), null);
check('and the previous bytes still readable', store.readfile('/etc/bm/keep.txt', null), 'previous');

// The two the RENAME cannot report, because it succeeded. A short write, a
// full filesystem and a rename that landed somewhere unexpected all look
// identical from inside the call that made them; the fresh `stat` is the only
// thing that can tell them apart, which is why §4.2 asks for one.
faults.arm('size', 3);
let wrongSize = fs.writeAtomic('/etc/bm/keep.txt', 'replacement', 0o600);
faults.arm('size', null);

check('a read-back that disagrees about the size refuses', wrongSize.reason, 'read-back-disagrees');
check('saying what was written', wrongSize.wanted, 11);
check('and what came back', wrongSize.readBack, 14);
check('and the rename HAD happened, so this is a report and not a rollback',
	store.readfile('/etc/bm/keep.txt', null), 'replacement');

// The mode is the one thing the `mode` argument exists for and the one thing
// `writefile`'s own answer cannot see. With `chmod`'s return discarded and
// only the size compared, a `writeJson` that asked for 0600 could land at
// procd's 0644 umask default and still answer `ok:true`.
faults.arm('mode', 0o022);
let wrongMode = fs.writeAtomic('/etc/bm/keep.txt', 'again', 0o600);
faults.arm('mode', null);

check('a mode that read back other than the one asked for refuses', wrongMode.reason, 'mode-disagrees');
check('naming what it asked for', wrongMode.wanted, '600');
check('and what the disk answered', wrongMode.readBack, '622');

// ------------------------------------------------------- copy's ceiling
//
// `copy()` reads the whole file before writing it, so the bound is checked by
// reading ONE BYTE PAST it: a file that comes back longer than `COPY_MAX` was
// truncated by the read, and copying a truncation is worse than refusing.
// Without the `+ 1` a file of exactly `COPY_MAX + 1` bytes reads back as
// exactly `COPY_MAX` and is copied, silently short.

store.wipe();
store.mkdir('/etc/bm', 0o700);

let big = 'x';

while (length(big) < 1048577)
	big = big + big;

store.seed('/etc/bm/at-the-line', substr(big, 0, 1048576));
store.seed('/etc/bm/over-the-line', substr(big, 0, 1048577));

check('a file of exactly COPY_MAX bytes copies', fs.copy('/etc/bm/at-the-line', '/etc/bm/fits', 0o600).ok, true);
check('and the destination holds all of it', length(store.readfile('/etc/bm/fits', null)), 1048576);

let huge = fs.copy('/etc/bm/over-the-line', '/etc/bm/too-big', 0o600);

check('one byte more is refused rather than truncated', huge.reason, 'too-large');
check('naming the ceiling it is over', huge.max, 1048576);
check('AND NOTHING IS WRITTEN AT THE DESTINATION', store.stat('/etc/bm/too-big'), null);

// ------------------------------------------------- the temp-path guards

store.wipe();

let dir = fs.mkdtemp('cap');

check('mkdtemp answers a path under /tmp/bm-', substr(dir, 0, 11), '/tmp/bm-cap');
check('and the directory exists at 0700', store.stat(dir).mode, 0o700);

// `null` HERE WOULD MEAN mkdtemp(3) ITSELF FAILED, which is the one road out of
// this function a caller should retry (`api/fs_temp.uc`'s header). A prefix
// this file will not take never gets better by being asked again, so it is a
// refusal - and the two are told apart by the shape, not by the log line
// underneath, because a caller does not read `logread`.
let badPrefix = fs.mkdtemp('Cap-1');

check('a prefix that is not lower-case letters is refused', isRefusal(badPrefix), true);
says('and the refusal names the prefix as the thing to fix', reasonOf(badPrefix), /^bad-prefix$/);
says('and says what a prefix is', log.find(/mkdtemp refused/), /lower-case letters/);

// THE CWE-377 GUARD, which is what the function's whole docstring is about and
// which nothing reached: the check above is on the PREFIX a caller passed, and
// the one that matters is on the NAME mkdtemp handed back. `/tmp` is mode
// 01777 (`procd-src/initd/early.c:75`), so the answer is not this process's to
// trust. Armed through the fake, because a real `mkdtemp` cannot be made to
// answer a hostile name - it mkdir(2)s and retries on EEXIST. Placed after the
// prefix assertion on purpose: `log.find` answers the FIRST matching line
// (`bm/lib/log.uc:138-145`), so the refusal below cannot displace it.
faults.arm('mkdtemp', '/tmp/../etc/bm');
let planted = fs.mkdtemp('cap');
faults.arm('mkdtemp', null);

check('a mkdtemp that answered a path outside /tmp/bm-* is refused', isRefusal(planted), true);
says('and the reason is the NAME guard, not the mkdtemp(3) failure beside it',
	reasonOf(planted), /^temp-path-not-ours$/);
says('and the refusal quotes the name it was handed',
	log.find(/mkdtemp answered/), /which is not a path this may use/);

check('rmdirTree removes a tree it owns', fs.rmdirTree(dir, null), true);
check('and the directory is gone from the store', store.stat(dir), null);

// The refusal that is the whole function: a path outside the two trees this
// package created. `/tmp/other` is what a `mkdtemp` result that failed
// validation would look like, and `../` is what a snapshot id from a bus call
// looks like when nobody checked it (`bm/snapshot.uc:117-129`).
//
// AND IT IS A REFUSAL RATHER THAN THE `false` FURTHER DOWN, which is the whole
// reason this reads the shape now: `rmdirTree` still answers `false` for a tree
// that was not there and for a child that would not go, and a caller told
// `false` for a root it may never touch would retry it forever. `isRefusal` is
// what tells those two apart, and both are asserted in this file.
store.mkdir('/tmp/other', 0o700);
store.seed('/tmp/other/file', 'x');

let outsideTrees = fs.rmdirTree('/tmp/other', null);

check('a temp path outside /tmp/bm-* is refused', isRefusal(outsideTrees), true);
says('and the reason is not-removable, not the false a missing tree answers',
	reasonOf(outsideTrees), /^not-removable$/);
check('and nothing under it was touched', store.readfile('/tmp/other/file', null), 'x');
says('the refusal names the two trees', log.find(/rmdirTree refused/), /not under \/etc\/bm or \/tmp\/bm-\*/);

store.mkdir('/etc/bm', 0o700);
store.mkdir('/etc/bm/snapshots', 0o700);

// Seeded where the traversal would LAND, so the refusal is proven by the tree
// surviving rather than by there being no tree - `/etc/bm/snapshots/../..` is
// `/`, and a snapshot id off a bus call is the string that spells it
// (`bm/snapshot.uc:117-129`).
store.mkdir('/etc/bm/snapshots/../../root', 0o700);
store.seed('/etc/bm/snapshots/../../root/authorized_keys', 'ssh-ed25519 AAAA');

let walkedOut = fs.rmdirTree('/etc/bm/snapshots/../../root', null);

check('and so is a path that walks out of /etc/bm with ..', isRefusal(walkedOut), true);
says('with the same slug, because it is the same finding arrived at by ..',
	reasonOf(walkedOut), /^not-removable$/);
check('and what it would have removed is untouched',
	store.readfile('/etc/bm/snapshots/../../root/authorized_keys', null), 'ssh-ed25519 AAAA');
check('/etc/bm/snapshots is still there', store.stat('/etc/bm/snapshots').type, 'directory');

// Depth: a tree deeper than `maxDepth` is refused rather than walked, which is
// what stops a loop of directories from becoming a recursion.
store.mkdir('/etc/bm/deep', 0o700);
store.mkdir('/etc/bm/deep/a', 0o700);
store.mkdir('/etc/bm/deep/a/b', 0o700);
store.seed('/etc/bm/deep/a/b/f', 'x');
let tooDeep = fs.rmdirTree('/etc/bm/deep', 1);

check('rmdirTree stops at maxDepth rather than recursing', tooDeep, false);
check('AND THAT false IS NOT A REFUSAL - the root was ours and the call was made',
	isRefusal(tooDeep), false);
check('and removes a tree inside the depth it was given', fs.rmdirTree('/etc/bm/deep', 4), true);
check('with nothing of it left', store.stat('/etc/bm/deep/a/b/f'), null);

// `REMOVABLE` starts with `^`, and until this case that anchor carried no test
// weight: both refusals above are refused by OTHER clauses of the same guard,
// so an anchorless pattern - one that matched `/etc/bm` anywhere in the string
// - passed every one of them. `/root/etc/bm` is what that costs, and the path
// reaching this function is a snapshot id off a bus call
// (`bm/snapshot.uc:117-129`).
store.mkdir('/root/etc/bm', 0o700);
store.seed('/root/etc/bm/authorized_keys', 'ssh-ed25519 AAAA');

let onlyContains = fs.rmdirTree('/root/etc/bm', null);

check('a path that only CONTAINS /etc/bm is refused, not one that starts with it',
	isRefusal(onlyContains), true);
says('and the anchor is what refused it, by the same name as the other two roots',
	reasonOf(onlyContains), /^not-removable$/);
check('and what it would have removed is still there',
	store.readfile('/root/etc/bm/authorized_keys', null), 'ssh-ed25519 AAAA');

// -------------------------------------------- rmdirTree and symlinks
//
// `stat` FOLLOWS A SYMLINK (`fs.c:1754`, `uc_fs_stat_common(vm, nargs,
// false)`), so a walk that asks `stat` whether a child is a directory walks
// THROUGH a link and unlinks what is on the other side. Proven on a real
// filesystem against this tree's own pinned ucode before it was fixed:
// `ln -s /tmp/victimdir /tmp/bm-x/link`, then `rmdirTree('/tmp/bm-x')`
// destroyed `/tmp/victimdir/keepme` - two directories outside the tree - and
// still answered false. `lstat` (`:1779`, `"link"` at `:1724`) is the fix, and
// both doors need it: the walk, and the root.

store.wipe();
store.mkdir('/tmp/bm-owned', 0o700);
store.mkdir('/tmp/theirs', 0o700);
store.seed('/tmp/theirs/keepme', 'secret');
store.symlink('/tmp/theirs', '/tmp/bm-owned/link');

check('a tree holding a symlink is removed', fs.rmdirTree('/tmp/bm-owned', null), true);
check('THE LINK ITSELF IS UNLINKED, never walked through', store.lstat('/tmp/bm-owned/link'), null);
check('and what it pointed at is untouched', store.readfile('/tmp/theirs/keepme', null), 'secret');
check('with the directory that held it gone', store.stat('/tmp/bm-owned'), null);

// The root is the same attack one level up, and the NAME passing `REMOVABLE`
// is what makes it possible: `/tmp` is world-writable, so any process can put
// a `/tmp/bm-<anything>` symlink there first and this would follow it.
store.symlink('/tmp/theirs', '/tmp/bm-planted');

let plantedRoot = fs.rmdirTree('/tmp/bm-planted', null);

check('a root that is a symlink is refused', isRefusal(plantedRoot), true);
says('and this one is refused by INODE, so it carries its own slug rather than not-removable',
	reasonOf(plantedRoot), /^not-a-directory$/);
check('the refusal says what it found there instead of a directory', plantedRoot.kind, 'link');
says('by name rather than followed', log.find(/not a directory/), /is a link, not a directory - a symlink here is refused by name/);
check('the link is still there - a refusal removes nothing', store.lstat('/tmp/bm-planted').type, 'link');
check('and neither is what it pointed at', store.readfile('/tmp/theirs/keepme', null), 'secret');

// And a path that is simply NOT THERE stays what it has always been - false,
// silently. `bmctl config delete` on a snapshot somebody already removed is a
// normal thing to happen, and an `err` line for it is noise in the one log an
// operator reads when something is actually wrong.
let neverThere = fs.rmdirTree('/tmp/bm-never-existed', null);

check('a tree that is not there answers false', neverThere, false);
check('and false rather than a refusal, because the name was one this package owns',
	isRefusal(neverThere), false);
check('and says nothing about it', log.count(/bm-never-existed/), 0);

// ------------------------------------------------------------ takePayload
//
// The credential door. Each refusal below is a way `/tmp` being mode 01777
// (`procd-src/initd/early.c:75`) turns this into an arbitrary read as root,
// and the happy path asserts the unlink - because a payload left readable in
// /tmp is exactly what the file exists to prevent.

store.wipe();
store.seed('/tmp/bm-spec.json', '{"user":"a","pass":"b"}');
store.chmod('/tmp/bm-spec.json', 0o600);

let taken = fs.takePayload('/tmp/bm-spec.json');

check('a 0600 root-owned payload is read', taken.ok, true);
check('and parsed', taken.payload.user, 'a');
check('AND THE FILE IS GONE', store.stat('/tmp/bm-spec.json'), null);

store.seed('/tmp/target', 'root:x:0:0');
store.symlink('/tmp/target', '/tmp/bm-link.json');
store.chmod('/tmp/target', 0o600);
check('a SYMLINK is refused', fs.takePayload('/tmp/bm-link.json').reason, 'payload-not-a-regular-file');
check('and the link is still there - a refusal unlinks nothing', store.lstat('/tmp/bm-link.json').type, 'link');

store.seed('/tmp/bm-open.json', '{}');
store.chmod('/tmp/bm-open.json', 0o644);
check('a mode other than 0600 is refused', fs.takePayload('/tmp/bm-open.json').reason, 'payload-mode-too-open');
check('and that file is still there too', store.readfile('/tmp/bm-open.json', null), '{}');

store.seed('/tmp/bm-theirs.json', '{}');
store.chmod('/tmp/bm-theirs.json', 0o600);
store.seedOwner('/tmp/bm-theirs.json', 1000);
check('an owner other than root is refused', fs.takePayload('/tmp/bm-theirs.json').reason, 'payload-not-root-owned');

check('a path that is not directly in /tmp is refused', fs.takePayload('/tmp/sub/dir.json').reason, 'bad-payload-path');
check('and so is one that is not there at all', fs.takePayload('/tmp/bm-absent.json').reason, 'payload-missing');

store.seed('/tmp/bm-bad.json', 'not json at all');
store.chmod('/tmp/bm-bad.json', 0o600);
let bad = fs.takePayload('/tmp/bm-bad.json');
check('a payload that will not parse refuses', bad.reason, 'payload-not-json');
check('and is STILL unlinked - it passed the ownership checks, so it was ours', store.stat('/tmp/bm-bad.json'), null);

// ------------------------------------------------------------------- rename
//
// T37's addition (O73, D132). Every assertion here is about the STORE, for
// this file's own reason: a `rename` that answered `{ok:true}` and left the
// source behind is a copy, and a copy of the rollback set is the one thing
// `api/fs.rename`'s header says it must never become.

store.wipe();
store.seed('/etc/bm/packages/current/bm-agent.apk', 'apk-bytes');
store.mkdir('/etc/bm/packages/current', 0o700);

let moved = fs.rename('/etc/bm/packages/current', '/etc/bm/packages/previous');

check('a directory moves', moved.ok, true);
check('and says what it moved', moved.type, 'directory');
check('THE DESTINATION IS THERE', store.stat('/etc/bm/packages/previous').type, 'directory');
check('AND THE SOURCE IS GONE - a move that leaves the source is a copy',
	store.stat('/etc/bm/packages/current'), null);
check('AND THE FILE UNDER IT CAME ALONG',
	store.readfile('/etc/bm/packages/previous/bm-agent.apk', null), 'apk-bytes');
check('at the old name, nothing', store.readfile('/etc/bm/packages/current/bm-agent.apk', null), null);

// The prefix trap: a sibling whose name STARTS with the moved directory's.
store.wipe();
store.mkdir('/etc/bm/packages/current', 0o700);
store.seed('/etc/bm/packages/current/a.apk', 'a');
store.mkdir('/etc/bm/packages/current-old', 0o700);
store.seed('/etc/bm/packages/current-old/b.apk', 'b');
fs.rename('/etc/bm/packages/current', '/etc/bm/packages/previous');
check('a sibling whose name merely BEGINS with the moved one stays put',
	store.readfile('/etc/bm/packages/current-old/b.apk', null), 'b');
check('and the directory it lives in is still a directory',
	store.stat('/etc/bm/packages/current-old').type, 'directory');

// A file, which is the shape `writeAtomic` has always used.
store.wipe();
store.seed('/etc/bm/state/guard.json.tmp', '{"deadline":1}');
let one = fs.rename('/etc/bm/state/guard.json.tmp', '/etc/bm/state/guard.json');
check('a file moves too', one.ok, true);
check('and says so', one.type, 'file');
check('the bytes are at the new name', store.readfile('/etc/bm/state/guard.json', null), '{"deadline":1}');
check('and gone from the old one', store.stat('/etc/bm/state/guard.json.tmp'), null);

// A LINK MOVES AS THE LINK, which is what `lstat` in the read-back buys. A
// dangling one is the shape that separates the two calls: `stat` follows it and
// answers null, so a `stat` read-back would report `read-back-disagrees` for a
// rename the kernel completed.
store.wipe();
store.symlink('/etc/bm/nowhere', '/etc/bm/link-a');
let linked = fs.rename('/etc/bm/link-a', '/etc/bm/link-b');
check('a DANGLING symlink moves and is not called a disagreement', linked.ok, true);
check('and it is reported as a link, not as what it points at', linked.type, 'link');
check('the link is at the new name', store.readlink('/etc/bm/link-b'), '/etc/bm/nowhere');
check('and gone from the old one', store.lstat('/etc/bm/link-a'), null);

// The three refusals.
check('a path that is not absolute is refused', reasonOf(fs.rename('current', '/etc/bm/x')), 'bad-argument');
check('and so is a destination that is not', reasonOf(fs.rename('/etc/bm/x', 'previous')), 'bad-argument');
check('and a null', reasonOf(fs.rename(null, '/etc/bm/x')), 'bad-argument');
says('the refusal names both paths', log.find(/rename refused/), /two absolute paths/);

check('a path onto ITSELF is refused rather than read back',
	reasonOf(fs.rename('/etc/bm/x', '/etc/bm/x')), 'same-path');

store.wipe();
check('a source that is not there at all is rename-failed, not a raise',
	reasonOf(fs.rename('/etc/bm/nothing', '/etc/bm/somewhere')), 'rename-failed');
check('and that IS a refusal, never null', isRefusal(fs.rename('/etc/bm/nothing', '/etc/bm/somewhere')), true);

store.seed('/etc/bm/packages/staged/x.apk', 'x');
store.mkdir('/etc/bm/packages/staged', 0o700);
faults.arm('rename', true);
let refused = fs.rename('/etc/bm/packages/staged', '/etc/bm/packages/current');
check('a disk that will not move it answers rename-failed', reasonOf(refused), 'rename-failed');
check('AND THE SOURCE IS STILL THERE - a failed move moved nothing',
	store.readfile('/etc/bm/packages/staged/x.apk', null), 'x');
check('and the destination was never made', store.stat('/etc/bm/packages/current'), null);
faults.arm('rename', null);

// procSelfStatus reads through the same injected fs, so a probe gets null and
// `rssKb` stays something only the rig asserts on [F35].
check('procSelfStatus is null against the fake', fs.procSelfStatus(), null);

report();
