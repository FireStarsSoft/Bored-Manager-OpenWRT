// `api/state` against the fake store: what /etc/bm/state actually holds after
// each call, not what the call said it did.
//
// THE FAKE'S `rename` MUST SUCCEED, and this file is where that is checked.
// `api/fs.writeAtomic` writes a temporary and renames it into place, so with a
// `rename` that always answered null every state write in the suite would fail
// - and for a while every one of them did, silently, with nothing in 73 probe
// files asserting anything about /etc/bm/state at all. A hold released without
// dirtying the state, which is a blocker, could not have been witnessed by any
// probe anybody could have written. The first assertion below is the one that
// would have caught it.
//
// §4.3's semantics are `bm/state.uc`'s, unchanged: absent and unparseable are
// the same answer (null), because the only correct response to either is to
// write a fresh value. The one thing that is new is the name check.
//
// AND A REFUSED NAME IS NOT `null`, WHICH IS WHAT THIS FILE NOW READS.
// `packages/docs/layers.md#anchor:api-answers` gives three answers and this
// module speaks all three, so the probe has to tell them apart the way a
// controller does:
//
//   `read('../../etc/passwd')`   a REFUSAL - `{ok:false, reason:'bad-state-
//                                name'}` - and asserting only "it is not the
//                                value" would pass for the `null` a name
//                                nothing wrote answers, which is the exact
//                                confusion that had a caller writing a fresh
//                                value under a name this module will never
//                                read back, on every scan.
//   `read('nothing')`            `null`, still, and the two are checked side
//                                by side below so neither can drift into the
//                                other.
//   `list()` with no directory   `null`, NOT `[]`. The `[]` this used to
//                                assert is the first mistake the anchor names
//                                by name, and a probe that kept asserting it
//                                would hold the bug in place.
//
// `write` and `remove` still answer booleans for the roads that are booleans -
// a write that did not land, a file that was not there to unlink - and that is
// asserted here as well, so a later edit cannot quietly turn one of those into
// a refusal either.

import * as state from 'bm.api.state';
import * as fs from 'bm.api.fs';
import * as store from 'fs';
import * as faults from 'fs_faults';
import * as log from 'bm.lib.log';

import { isRefusal, reasonOf } from 'bm.lib.errors';
import { check, says, report } from 'probe';

log.capture();

check('the fake store is attached', fs.attach({ fs: store }), true);

store.wipe();

// --------------------------------------------------- the rename, first
//
// Directly, before anything is asserted through the api: a fake whose rename
// answered null would make every check below pass for the wrong reason.

store.seed('/etc/bm/state/x.json.tmp', '{"a":1}');
check('the fake renames within a directory', store.rename('/etc/bm/state/x.json.tmp', '/etc/bm/state/x.json'), true);
check('and the destination holds the bytes', store.readfile('/etc/bm/state/x.json', null), '{"a":1}');
check('and the source is gone', store.stat('/etc/bm/state/x.json.tmp'), null);

store.wipe();

// ------------------------------------------------------------ the paths

check('ROOT is /etc/bm', state.ROOT, '/etc/bm');
check('DIR is /etc/bm/state', state.DIR, '/etc/bm/state');

check('ensure() makes both, at 0700', state.ensure(), true);
check('/etc/bm is 0700', store.stat('/etc/bm').mode, 0o700);
check('/etc/bm/state is 0700', store.stat('/etc/bm/state').mode, 0o700);
check('ensure() a second time is still true', state.ensure(), true);

// ------------------------------------------------------- write and read

check('write answers true', state.write('guard', { armed: true, id: 'a1' }), true);
check('the file is where §4.3 says', store.stat('/etc/bm/state/guard.json').type, 'file');
check('AT 0600, not the 0644 writefile would have left', store.stat('/etc/bm/state/guard.json').mode, 0o600);
check('the temporary is gone', store.stat('/etc/bm/state/guard.json.tmp'), null);
check('and read gets the value back', state.read('guard').id, 'a1');

// The mtime moves on a rewrite, which is how a caller that re-reads only on
// change can be told apart from one that re-reads every pass.
let before = store.stat('/etc/bm/state/guard.json').mtime;
check('a second write answers true', state.write('guard', { armed: false }), true);
check('and the mtime moved', store.stat('/etc/bm/state/guard.json').mtime > before, true);
check('with the new value readable', state.read('guard').armed, false);

// THE `null` HALF OF THE PAIR, and it is asserted immediately before the
// refusal half further down on purpose: `nothing` is a name this module would
// take, so the answer is "this router has no such state" and the only correct
// response is to write one. `../../etc/passwd` is not, and no amount of
// writing fixes it.
check('read of a name nothing wrote is null', state.read('nothing'), null);
check('and null there is not a refusal', isRefusal(state.read('nothing')), false);

store.seed('/etc/bm/state/junk.json', '{ not json');
check('read of a file that will not parse is null too', state.read('junk'), null);

// ------------------------------------------------------------ list, remove

check('write a second name', state.write('update', { stage: 'idle' }), true);
check('list names them sorted, without the .json', sprintf('%J', state.list()),
	'[ "guard", "junk", "update" ]');

check('remove answers true', state.remove('junk'), true);
check('and the file is gone from the store', store.stat('/etc/bm/state/junk.json'), null);
check('removing it again answers false', state.remove('junk'), false);
check('list no longer names it', sprintf('%J', state.list()), '[ "guard", "update" ]');

// --------------------------------------------------------- the name check
//
// §4.3 fixed a state name at `^[a-z0-9-]{1,48}$` and T67 (O110) widened it to
// `^[A-Za-z0-9_-]{1,48}$`, UCI's own section-name alphabet plus the hyphen.
// Without it `read('../..')` builds a path and hands it to readfile; with it the
// refusal happens on the one line that joins a caller's string onto a directory.

// Seeded at the path the traversal would REACH, so the refusal is proven by
// the file not coming back rather than by the file not existing - a probe
// whose attack could not have worked proves nothing about the guard.
store.seed('/etc/bm/state/../../etc/passwd.json', '{"leaked":true}');

let traversed = state.read('../../etc/passwd');

check('a name that walks out of the directory is refused', isRefusal(traversed), true);
says('and the reason is bad-state-name, which the null two lines up is not',
	reasonOf(traversed), /^bad-state-name$/);
check('the refusal quotes the name it would not take', traversed.name, '"../../etc/passwd"');
check('and the file it would have reached was never read',
	store.reads('/etc/bm/state/../../etc/passwd.json'), 0);
says('the refusal says what a state name is', log.find(/state.read refused/), /a state name is/);

// EVERY ONE OF THESE USED TO ANSWER THE SAME `false` AS A WRITE THAT DID NOT
// LAND - the armed-rename case further down this file is that write. One is
// fixed by editing the caller and the other by looking at the router, so the
// slug is asserted here and the boolean is asserted there, and neither can
// pass for the other.
let slashed = state.write('a/b', { x: 1 });

check('a name with a slash is refused by write', isRefusal(slashed), true);
says('by name, before a path is built out of it', reasonOf(slashed), /^bad-state-name$/);

let dotted = state.write('guard.json', { x: 1 });

check('a name with a dot in it is refused', isRefusal(dotted), true);
says('by name as well - a dot is how `..` is spelled', reasonOf(dotted), /^bad-state-name$/);

// O110: every name a UCI section can have, behind the `wanbind-` prefix an
// instance's state file carries. Until T67 the underscore and the capital were
// refused here, so `bm-wanbind` wrote these through an unfiltered shim - and the
// `bmi_` + six characters the app generates for an instance was one of them.
check('an instance the app named bmi_... has a state file',
	state.write('wanbind-bmi_ab12cd', { schema: 1 }), true);
check('and it reads back', sprintf('%J', state.read('wanbind-bmi_ab12cd')), '{ "schema": 1 }');
check('so does a section called Home_1 - an instance name takes uppercase again',
	state.write('wanbind-Home_1', { schema: 1 }), true);
check('and it is its own file, not wanbind-home_1\'s',
	(store.stat('/etc/bm/state/wanbind-Home_1.json') || {}).type, 'file');
check('and both come back off', state.remove('wanbind-bmi_ab12cd') === true && state.remove('wanbind-Home_1') === true, true);

let nameless = state.write('', { x: 1 });

check('an empty name is refused', isRefusal(nameless), true);
says('and not with the false that would read as "the write did not land"',
	reasonOf(nameless), /^bad-state-name$/);

let tooLong = state.write('aaaaaaaaaabbbbbbbbbbccccccccccddddddddddeeeeeeeee', { x: 1 });

check('a name of 49 characters is refused', isRefusal(tooLong), true);
says('at the 48 §4.3 fixes', reasonOf(tooLong), /^bad-state-name$/);
check('and 48 is accepted', state.write('aaaaaaaaaabbbbbbbbbbccccccccccdddddddddeeeeeeeee', { x: 1 }), true);
// Seeded where `../guard` would LAND, for the reason the read case above
// gives: `state.remove('../guard')` answered false with the guard check gone
// too, because `/etc/bm/state/../guard.json` was never there to unlink. The
// refusal has to be proven by a file surviving, not by a file's absence.
store.seed('/etc/bm/state/../guard.json', '{"outside":true}');

let removedOut = state.remove('../guard');

check('remove refuses a bad name without touching anything', isRefusal(removedOut), true);
says('and says which of the two "nothing was removed" answers this is',
	reasonOf(removedOut), /^bad-state-name$/);
check('WHICH THE false FOR A FILE THAT WAS NOT THERE IS NOT', isRefusal(state.remove('junk')), false);
check('AND THE FILE IT WOULD HAVE UNLINKED IS STILL THERE',
	store.readfile('/etc/bm/state/../guard.json', null), '{"outside":true}');
check('guard.json is still there', store.stat('/etc/bm/state/guard.json').type, 'file');

// ------------------------------------------------- a write that cannot land
//
// `list` ON A DIRECTORY THAT WILL NOT LIST IS `null`, AND THIS PROBE USED TO
// ASSERT `[]` FOR IT. That `[]` is the first mistake
// `packages/docs/layers.md#anchor:api-answers` names in the words of the bug
// that produced it - "an unreadable state directory then reads as 'this router
// has no sticky choices', and the caller re-allocates" - so the assertion here
// was holding the bug in place rather than catching it.
//
// THE null IS THE STRONGER CHECK, not a weaker one: `[]` is what a directory
// that IS there and holds nothing answers (`api/fs.listDir` keeps the two
// apart, `ucode-src/lib/fs.c:2411-2414`), and this store has no `/etc/bm/state` at all after
// the wipe. A fresh install reads `null` here too, and `api/state.uc:255-263`
// takes that on purpose: a caller that means "treat no answer as nothing yet"
// writes `?? []` at its own call site, where the decision is visible.

store.wipe();
check('list is null when the directory will not list, never the [] that reads as "this router has none"',
	state.list(), null);

// A FRESH INSTALL HAS NO /etc/bm AT ALL, and `write` is what makes it - not a
// caller that remembered to call `ensure()` first. On a router `writefile`
// into a directory that is not there is ENOENT and every state write on a new
// box fails; here the store is empty, so a `write` that skipped `ensure()`
// would leave `/etc/bm/state` un-made.
check('write on a router that has decided nothing answers true', state.write('guard', { armed: false }), true);
let made = store.stat('/etc/bm/state');

check('AND MADE /etc/bm/state ITSELF, at 0700',
	(type(made) == 'object') ? made.mode : null, 0o700);

// The one failure `state.write` has to report rather than swallow: "the state
// did not save" with nothing in `logread` is the shape of a bug report nobody
// can act on. Until this case nothing in the suite ever made a write fail, so
// the whole refusal branch could be deleted green.
faults.arm('rename', true);
let refused = state.write('guard', { armed: true });
faults.arm('rename', null);

check('a write whose rename will not happen answers FALSE, not true', refused, false);
check('AND false RATHER THAN A REFUSAL - the name was one this module takes, the flash is what said no',
	isRefusal(refused), false);
says('and says which file could not be replaced', log.find(/state.write: cannot replace/), /rename-failed/);
check('the temporary is not left in /etc/bm/state', store.stat('/etc/bm/state/guard.json.tmp'), null);
check('and the previous value is still what read answers', state.read('guard').armed, false);

// -------------------------------------------------------- sorted, really
//
// `state.list()` sorts, and so does the fake, and so does the real `lsdir`
// (`ucode-src/lib/fs.c:2436`) - so the assertion above that says "sorted" stayed green with
// the api's own `sort()` deleted. With `lsdir` armed to answer in reverse, the
// word in that label means something.

store.wipe();
check('three names written', state.write('update', { a: 1 }) && state.write('guard', { a: 1 }) &&
	state.write('bundle', { a: 1 }), true);

faults.arm('lsdir', true);
let listed = sprintf('%J', state.list());
faults.arm('lsdir', null);

check('list sorts what lsdir handed it, whatever order that was in', listed,
	'[ "bundle", "guard", "update" ]');

report();
