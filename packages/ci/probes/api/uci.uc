// §4.5, driven through `packages/ci/fakes/uci.uc` - the SHARED fake - with the
// two models this file needs turned on: the loaded-package list every write
// resolves against, and the stale cursor F06 is about. What the cache DID,
// counted, not what it said it did.
//
// ---------------------------------------------------------------------------
// THIS FILE USED TO CARRY A CURSOR OF ITS OWN, AND THAT WAS THE BUG
//
// Until F02 the block below this header was a 300-line `loadedUci` fixture: a
// cursor with its own loaded set, its own `load`/`unload`, its own whole-package
// `get_all`, its own `set(..., '')`-deletes-the-option rule and its own
// conversion counters, wrapped around the shared fake for storage. Every one of
// those was libuci behaviour the shared fake did not have - so this probe was
// green while `packages/ci/fakes/uci.uc` defined a cursor with NO `load` at
// all, against which `api/uci`'s every write path (`loadInto(cur, pkg)`) would
// have refused, silently, in any other probe that used it. That is the second
// time a shared fake rotted underneath a probe that had quietly replaced it
// (`fakes/shell.uc` was the first, F01), and it is why F02 both fixed the fake
// and added the gate rule that refuses an undeclared double
// (`packages/docs/layers.md#anchor:own-double`).
//
// So the fixture is gone. Everything here now drives the shared fake, and the
// six properties that fixture existed to add are properties of the fake:
// `get_all(pkg)` whole-package with `.index`, the per-cursor loaded list that
// makes `cursor().commit(pkg)` answer null (D47), `set(..., '')` as a delete,
// a package nothing created refusing to load, conversion and whole-package-read
// counters, and the stale cursor. Each is asserted HERE, at the top, before
// anything is asserted THROUGH it, for the reason `probes/api-state.uc` asserts
// its own fake's `rename` first: a fixture nobody checked agrees with any bug
// in the code it is testing.
//
// TWO KNOBS AND A HOOK, AND WHY THEY ARE KNOBS.
//   `staleCursors(true)` makes every cursor answer from the copy it loaded.
//   It is off by default in the fake because most probes in this tree keep ONE
//   cursor for a whole file to seed a fixture with and read it back after the
//   daemon under test has written through cursors of its own; the fake's header
//   carries that argument in full. This file is the one that asserts a cursor's
//   LIFETIME, so it turns it on - and with it on, a kept cursor here is stale
//   for the same reason a daemon's is on the router.
//   `onCommit` puts `/etc/config/<pkg>` into the fs fake when a commit lands,
//   because that file is what the cache watches and a commit is the only thing
//   on a router that moves its mtime.
//   `fault(call, on)` arms the four refusals no correct uci can reach - no
//   cursor, no load, no write, no save - which used to be a `brokenUci(how)`
//   built in this file.
//
// WHAT IS STILL THIS FILE'S OWN, and it is one object. `alien` near the end is
// a uci that works and answers something else, so that "the uci was NOT
// swapped" is a thing an assertion can see. The shared fake cannot play that
// part: it is what is already attached, so a check that the attach was refused
// would pass whether the swap happened or not. It is declared on its own line
// below, in the form `layers.md#anchor:own-double` defines.
//
// OWN DOUBLE, NOT THE SHARED FAKE (uci): a uci that answers a section no probe wrote is the only way to see that a refused attach left the working one in place, and the shared fake is the working one
//
// The `bus` object below is not a double of anything in `packages/ci/fakes`: it
// is the three-function bus seam `uci.attach({bus})` takes, built over
// `fakes/ubus.uc`'s own connection. `probes/api/ubus_uci.uc` is where the
// module a daemon really attaches - `bm.api.ubus` - is driven end to end.
// ---------------------------------------------------------------------------

import * as uci from 'bm.api.uci';
import * as state from 'bm.api.uci_state';
import * as events from 'bm.api.uci_events';
import * as render from 'bm.api.uci_render';
import * as uciValues from 'bm.lib.uci_values';
import * as fsApi from 'bm.api.fs';
import * as clock from 'bm.lib.clock';
import * as store from 'uci';
import * as disk from 'fs';
import * as ubus from 'ubus';
import * as log from 'bm.lib.log';

import { isRefusal, reasonOf } from 'bm.lib.errors';
import { check, says, report } from 'probe';

log.capture();

const PKG = 'bm_wanbind';
const OTHER = 'network';

// ------------------------------------------------ the fake, set up for §4.5
//
// The knobs the header explains, asserted rather than called quietly: a knob
// that stopped working would take every lifetime assertion in this file with
// it and say nothing.

check('the shared fake models a cursor that goes stale', store.staleCursors(true), true);
check('and a commit puts /etc/config where the cache watches for it',
	store.onCommit((pkg, text) => disk.seed('/etc/config/' + pkg, text)), true);

// --------------------------------------------------------- the probe clock

let when = 0;

clock.attach({ now: () => when });

/** Put the clock five seconds past the file's mtime, which is outside §4.5's
 * two-second refusal window. */
function settle(pkg) {
	let info = disk.stat('/etc/config/' + pkg);

	when = ((info === null) ? 0 : info.mtime) + 5;
}

// ------------------------------------------------------------- attach both

check('the fake filesystem is attached', fsApi.attach({ fs: disk }), true);
check('the shared fake is attached', uci.attach({ uci: store }), true);
check('attach({}) changes nothing and says so', uci.attach({}), true);
check('attach of a uci with no cursor() is refused', uci.attach({ uci: { nope: 1 } }), false);
check('attach of a bus missing listen() is refused',
	uci.attach({ bus: { subscribe: () => null, event: () => true } }), false);

disk.wipe();

// `pidOfSelf` reads this ONCE and keeps it (`api/uci_commit.uc:28-52`), so it
// has to be here before the first commit this api makes. `PPid:` is first on
// purpose: it contains `Pid:` as a substring, and an unanchored search would
// report the parent's.
disk.seed('/proc/self/status', 'Name:\tucode\nPPid:\t999\nPid:\t4242\nTracerPid:\t0\n');

// --------------------------------------------- the fixture, before anything
//
// A fixture nobody checked agrees with any bug in the code it is testing.

let seedCursor = store.cursor();

seedCursor.set(PKG, 'main', 'wanbind');
seedCursor.set(PKG, 'main', 'enabled', '1');
seedCursor.set(PKG, 'a', 'instance');
seedCursor.set(PKG, 'a', 'wan', 'wan1');
seedCursor.set(PKG, 'b', 'instance');
seedCursor.set(PKG, 'b', 'wan', 'wan2');
seedCursor.set(PKG, 'c', 'instance');
seedCursor.set(PKG, 'c', 'wan', 'wan3');
check('the fixture committed', seedCursor.commit(PKG), true);

store.resetCounters();

let whole = store.cursor().get_all(PKG);

check('get_all(pkg) answers the whole package', length(keys(whole)), 4);
check('and numbers the sections in file order', whole.main['.index'], 0);
check('with .index counting up', whole.c['.index'], 3);
check('one whole-package read was counted', store.packageReads(), 1);
check('and one conversion per section', store.conversions(), 4);

store.resetCounters();
store.cursor().get_all(PKG, 'a');
check('get_all(pkg, sec) converts exactly one', store.conversions(), 1);
check('and is not a whole-package read', store.packageReads(), 0);

// A kept cursor really does answer from what it loaded, which is the property
// `packages/ci/fakes/uci.uc` cannot show (see the header).
let kept = store.cursor();

check('the kept cursor reads wan2', kept.get(PKG, 'b', 'wan'), 'wan2');

let outside = store.cursor();

outside.set(PKG, 'b', 'wan', 'wan9');
check('another cursor committed a change', outside.commit(PKG), true);

check('THE KEPT CURSOR IS STALE - it answers from the package it loaded',
	kept.get(PKG, 'b', 'wan'), 'wan2');

// The loaded list, which is the whole of D47 and the reason `api/uci`'s every
// write path opens with `loadInto`. `commit`, `save` and `revert` all route
// through `uc_uci_pkg_command`, which resolves the package over the cursor's
// ALREADY-LOADED list and `err_return(UCI_ERR_NOTFOUND)`s otherwise
// (`ucode-src/lib/uci.c:1585-1586`); there is no `uci_load` in that function.

let virgin = store.cursor();

check('A CURSOR THAT HAS LOADED NOTHING COMMITS NOTHING (uci.c:1585-1586)',
	virgin.commit(PKG), null);
check('nor saves', virgin.save(PKG), null);
check('nor reverts', virgin.revert(PKG), null);
check('and load() is what puts the package in reach', virgin.load(PKG), true);
check('after which the same cursor commits', virgin.commit(PKG), true);

// And `unload()` takes it back out - "Returns `true` if the configuration was
// successfully unloaded. Returns `false` if the configuration was not loaded to
// begin with" (`uci.c:451-453`, the two `ok_return`s at `:481` and `:485`).
// FALSE and not null, which is a distinction only a type-aware check can see
// (D40): the fake used to answer every one of these the same way.

let visitor = store.cursor();

check('unload of a package this cursor never loaded is FALSE, not null',
	visitor.unload(PKG), false);
check('a read loads it implicitly', visitor.get(PKG, 'a', 'wan') !== null, true);
check('so unload now answers true', visitor.unload(PKG), true);
check('AND THE COMMIT REFUSES AGAIN - unload really took it out of the list',
	visitor.commit(PKG), null);
check('an unload of something that is not a package name is null (uci.c:474-475)',
	visitor.unload(null), null);

let emptier = store.cursor();

emptier.set(PKG, 'a', 'note', 'something');
check("the fixture stores an option", emptier.get(PKG, 'a', 'note'), 'something');
emptier.set(PKG, 'a', 'note', '');
check("and set(..., '') DELETES it (uci.c:964-965)", emptier.get(PKG, 'a', 'note'), null);
emptier.commit(PKG);

check('a package nothing ever created will not load',
	store.cursor().get_all('dhcp'), null);
check('and neither will its changes', store.cursor().changes('dhcp'), null);
check('a fresh cursor is not', store.cursor().get(PKG, 'b', 'wan'), 'wan9');
kept.load(PKG);
check('and load() on the kept one discards the stale copy (uci.c:397-401)',
	kept.get(PKG, 'b', 'wan'), 'wan9');

// Put it back, so the blocks below start from the fixture as written.
let fixup = store.cursor();
fixup.set(PKG, 'b', 'wan', 'wan2');
fixup.commit(PKG);

// --------------------------------------- every api read opens a fresh cursor

settle(PKG);
store.resetCounters();

check('a snapshot is one fresh cursor', uci.snapshot(PKG, { fresh: true }).read, true);
check('and it opened exactly one', store.opened(), 1);

store.resetCounters();
uci.get(PKG, 'a', 'wan');
uci.readBack(PKG, 'a');
check('a get and a read-back open one each - never a kept module cursor [F06]',
	store.opened(), 2);

// ------------------------------------------------------- snapshot and order

let snap = uci.snapshot(PKG, { fresh: true });

check('the package read', snap.read, true);
check('four sections', length(snap.sections), 4);
check('in file order', snap.sections[0].name + ',' + snap.sections[1].name + ',' +
	snap.sections[2].name + ',' + snap.sections[3].name, 'main,a,b,c');
check('with the type carried', snap.sections[1].type, 'instance');
check('and the options without uci bookkeeping', sprintf('%J', snap.sections[1].options),
	'{ "wan": "wan1" }');
check('byName reaches the same record', snap.byName.c.options.wan, 'wan3');
check('the serial rides along', snap.serial, state.current());
check('a package name outside ^[a-z_]+$ is not read', uci.snapshot('bm-wanbind', null).read, false);
says('and says why', uci.snapshot('bm-wanbind', null).reason, /\^\[a-z_\]\+\$/);
check('a package with no file on disk and no override is not read',
	uci.snapshot('dhcp', null).read, false);
says('and says it was the CURSOR that refused, not the missing file',
	uci.snapshot('dhcp', null).reason, /would not load through a fresh cursor/);

// The other half of the same question: a package with no `/etc/config` file
// that DOES load - `cursor()`'s second directory, `/var/run/uci`
// (`uci.c:164-168`). Every per-section read answers it, so the snapshot does
// too, uncached.
let overridden = 'firewall';
let overrideCursor = store.cursor();

overrideCursor.set(overridden, 'zone', 'rule');
overrideCursor.set(overridden, 'zone', 'target', 'ACCEPT');

state.clear();
uci.resetStats();

check('there is no watched file for it', disk.stat('/etc/config/' + overridden), null);
check('but a per-section read answers', uci.get(overridden, 'zone', 'target'), 'ACCEPT');

let over = uci.snapshot(overridden, null);

check('AND SO DOES THE SNAPSHOT - the two halves of one api agree', over.read, true);
check('with the section it holds', over.byName.zone.options.target, 'ACCEPT');
check('an unwatched read carries no mtime', over.mtime, null);
check('and is remembered by nothing', uci.stats().entries, 0);
uci.snapshot(overridden, null);
check('so it is counted in neither column - there was no entry to ask for',
	uci.stats().hits + uci.stats().misses, 0);

// -------------------------------------------------- hits and misses, counted

settle(PKG);
state.clear();
uci.resetStats();

uci.snapshot(PKG, null);
check('the first snapshot is a miss', uci.stats().misses, 1);
check('and nothing was hit', uci.stats().hits, 0);

uci.snapshot(PKG, null);
uci.snapshot(PKG, null);
check('the next two are hits', uci.stats().hits, 2);
check('with no further misses', uci.stats().misses, 1);

uci.snapshot(PKG, { fresh: true });
check('fresh:true is neither a hit', uci.stats().hits, 2);
check('nor a miss - a bypass never asked', uci.stats().misses, 1);

// ------------------------------------------- trigger 1: (mtime, size) moved

uci.resetStats();
uci.snapshot(PKG, null);
check('cached again', uci.stats().hits, 1);

disk.seed('/etc/config/' + PKG, 'config wanbind \'main\'\n\toption enabled \'1\'\n\toption extra \'x\'\n');
settle(PKG);

uci.snapshot(PKG, null);
check('a file whose (mtime, size) moved is a miss', uci.stats().misses, 1);

// -------------------------------------------- trigger 2: our own write serial

settle(PKG);
disk.seed('/etc/config/' + OTHER, "config interface 'lan'\n");
when = disk.stat('/etc/config/' + OTHER).mtime + 5;

let seedOther = store.cursor();
seedOther.set(OTHER, 'lan', 'interface');
seedOther.set(OTHER, 'lan', 'proto', 'static');
seedOther.commit(OTHER);
when = disk.stat('/etc/config/' + OTHER).mtime + 5;

state.clear();
uci.resetStats();
uci.snapshot(OTHER, null);
uci.snapshot(PKG, null);
uci.snapshot(OTHER, null);
uci.snapshot(PKG, null);
check('both packages are cached', uci.stats().hits, 2);
check('after one miss each', uci.stats().misses, 2);

let beforeSerial = state.current();

check('a write to one package lands', uci.writeOptions(PKG, 'a', { wan: 'wan1b' }, [ 'wan' ]).ok, true);
check('and moves the serial', state.current() > beforeSerial, true);

uci.resetStats();
uci.snapshot(OTHER, null);
check("OUR OWN WRITE drops the OTHER package's entry too - one serial",
	uci.stats().misses, 1);

// ------------------------------------------------------------ trigger 3: TTL

settle(PKG);
state.clear();
uci.resetStats();

uci.snapshot(PKG, null);
uci.snapshot(PKG, null);
check('cached, and hit', uci.stats().hits, 1);

when = when + state.TTL - 1;
uci.snapshot(PKG, null);
check('one second short of TTL is still a hit', uci.stats().hits, 2);

when = when + 1;
uci.snapshot(PKG, null);
check('at TTL it is a miss', uci.stats().misses, 2);

// --------------------------------------------- the two-second refusal window

settle(PKG);
state.clear();
uci.resetStats();

let mtime = disk.stat('/etc/config/' + PKG).mtime;

when = mtime + 1;
check('a snapshot inside the window still reads', uci.snapshot(PKG, null).read, true);
uci.snapshot(PKG, null);
check('but NOTHING inside the two-second window is cached', uci.stats().hits, 0);
check('every call is a miss', uci.stats().misses, 2);
check('and no entry was kept', uci.stats().entries, 0);

when = mtime + 2;
uci.snapshot(PKG, null);
uci.snapshot(PKG, null);
check('at two seconds it caches', uci.stats().hits, 1);

// ------------------------------------------------ with NO bus attached [§4.5]
//
// Before a bus is ever attached, which is `bmctl` and rpcd's `ctl/status`.

let told = [];
let quiet = uci.onChange((pkg, why) => push(told, pkg + ':' + why));

check('onChange registers no subscription with no bus', quiet.subscribed, false);
check('and no listener', quiet.listening, false);
check('so it is not ok', quiet.ok, false);
says('and says the bound that is left', quiet.reason, /TTL=30s/);

let quietCommit = uci.commit(PKG);

check('a commit with no bus still lands', quietCommit.ok, true);
check('AND EMITS NOTHING', quietCommit.emitted, false);
check('and the read-back still works', uci.readBack(PKG, 'a').wan, 'wan1b');
check('no handler was ever called', length(told), 0);

events.forgetHandlers();

// ------------------------------------------------------------ with a bus on

let conn = ubus.connect();
let serviceObject = conn.publish('service', {});

check('a service object is published', type(serviceObject), 'object');

let bus = {
	subscribe: function(objname, cb) {
		let sub = conn.subscriber(cb, null, null);

		return (sub !== null && sub.subscribe(objname) === true) ? sub : null;
	},

	listen: function(pattern, cb) {
		return conn.listener(pattern, cb);
	},

	event: function(kind, data) {
		return conn.event(kind, data);
	}
};

check('the bus attaches', uci.attach({ bus: bus }), true);

let heard = [];
let watching = uci.onChange((pkg, why) => push(heard, pkg + ':' + why));

check('now it subscribes', watching.subscribed, true);
check('and listens', watching.listening, true);
check('and is ok', watching.ok, true);

// One subscription and one listener for the whole process however many times
// this is called - a registration made twice would invalidate twice and call
// every handler twice for one notify.
let doubled = [];

check('attaching the SAME bus again is accepted', uci.attach({ bus: bus }), true);
uci.onChange((pkg, why) => push(doubled, why));
bus.event('bm.uci.commit', { package: PKG, serial: 1, pid: null });
check('AND MAKES NO SECOND REGISTRATION - a handler told twice for one event is a subscription made twice',
	length(doubled), 1);

// ------------------------------- trigger 4a: procd's config.change notify

settle(PKG);
state.clear();
uci.resetStats();
uci.snapshot(PKG, null);
uci.snapshot(PKG, null);
check('cached before the notify', uci.stats().hits, 1);

serviceObject.notify('event.trigger', { config: PKG });
uci.snapshot(PKG, null);
check('event.trigger - sent for EVERY service event - drops nothing',
	uci.stats().hits, 2);

serviceObject.notify('config.change', { nothing: 1 });
uci.snapshot(PKG, null);
check('a config.change carrying no data.config drops nothing', uci.stats().hits, 3);

serviceObject.notify('config.change', { config: PKG });
uci.snapshot(PKG, null);
check('config.change on this package IS an invalidation', uci.stats().misses, 2);
check('and the handler was told', heard[length(heard) - 1], PKG + ':config.change');

// -------------------------------- trigger 4b: the bm.uci.commit bus event

settle(PKG);
state.clear();
uci.resetStats();
uci.snapshot(PKG, null);
uci.snapshot(PKG, null);
check('cached before the event', uci.stats().hits, 1);

bus.event('bm.uci.commit', { package: 'firewall', serial: 1, pid: null });
uci.snapshot(PKG, null);
check('a commit event naming another package drops nothing', uci.stats().hits, 2);

bus.event('bm.uci.commit', { package: PKG, serial: 1, pid: null });
uci.snapshot(PKG, null);
check('a commit event naming this one IS an invalidation', uci.stats().misses, 2);
check('and the handler was told which', heard[length(heard) - 1], PKG + ':bm.uci.commit');

// And the emitting half: a commit with a bus attached puts that event out.

settle(PKG);
let loud = uci.commit(PKG);

check('a commit with a bus attached emits bm.uci.commit', loud.emitted, true);
check('and the listener heard its own', heard[length(heard) - 1], PKG + ':bm.uci.commit');

// ------------------------------------------------- writeOptions, and the ''

settle(PKG);

let before = uci.readBack(PKG, 'a').wan;
let refused = uci.writeOptions(PKG, 'a', { wan: '' }, [ 'wan' ]);

check("an empty-string value is REFUSED - set(..., '') deletes the option", refused.ok, false);
says('and the refusal names what would have happened', refused.reason, /DELETES the option/);
check('AND THE OPTION IS STILL THERE', uci.readBack(PKG, 'a').wan, before);

check('an empty item inside a list is refused too',
	uci.listSet(PKG, 'a', 'members', [ 'x', '' ]).ok, false);
check('and a value uci cannot hold is refused', uci.writeOptions(PKG, 'a', { wan: 1.5 }, [ 'wan' ]).ok, false);
check('a key starting . is refused', uci.writeOptions(PKG, 'a', { '.type': 'x' }, []).ok, false);
check('and a section that is not there is refused rather than created',
	uci.writeOptions(PKG, 'nosuch', { wan: 'x' }, [ 'wan' ]).ok, false);

let unowned = uci.writeOptions(PKG, 'a', { wan: 'wan1b', foreign: 'somebody else' }, [ 'wan' ]);

check('A `wanted` KEY OUTSIDE managed[] IS REFUSED, not quietly skipped', unowned.ok, false);
says('and the refusal names the key and the rule', unowned.reason, /not in managed\[\]/);
uci.commit(PKG);
check('AND NOTHING OF IT REACHED THE FILE', uci.readBack(PKG, 'a').foreign, null);
check('not even the key it did own', uci.readBack(PKG, 'a').wan, before);

let diff = uci.writeOptions(PKG, 'a', { wan: 'wan7', metric: 20, enabled: true }, [ 'wan', 'metric', 'enabled', 'gone' ]);

check('the diff write lands', diff.ok, true);
check('and reports what changed', sprintf('%J', sort(diff.changed)), '[ "enabled", "metric", "wan" ]');
uci.commit(PKG);
check('an int is written as its decimal', uci.readBack(PKG, 'a').metric, '20');
check('a bool as 1, which uciBoolean reads back as true', uci.boolean(uci.readBack(PKG, 'a').enabled), true);

let again = uci.writeOptions(PKG, 'a', { wan: 'wan7', metric: 20, enabled: true }, [ 'wan', 'metric', 'enabled' ]);

check('writing the same values again changes nothing', length(again.changed), 0);
check('AND STILL SUCCEEDS - a no-op write touches nothing, so its save() has no loaded package to resolve unless withCursor loaded one (uci.c:1662-1666)',
	again.ok, true);

let removes = uci.writeOptions(PKG, 'a', { wan: 'wan7' }, [ 'wan', 'metric' ]);

check('a managed key absent from wanted is deleted', sprintf('%J', removes.removed), '[ "metric" ]');
uci.commit(PKG);
check('and an UNMANAGED key it never named is untouched', uci.readBack(PKG, 'a').enabled, '1');

// -------------------------------------- sectionsOfType converts one type [K3]

settle(PKG);

let bulk = store.cursor();

for (let i = 0; i < 25; i++) {
	bulk.set(PKG, 'd' + i, 'direct');
	bulk.set(PKG, 'd' + i, 'addr', '10.0.0.' + i);
}

bulk.commit(PKG);
settle(PKG);

store.resetCounters();

let instances = uci.sectionsOfType(PKG, 'instance');

check('sectionsOfType answers this type only', length(instances), 3);
check('AND CONVERTED NOTHING ELSE - 25 direct sections cost nothing', store.conversions(), 3);
check('with no whole-package read at all', store.packageReads(), 0);
check('and no walk of the direct sections', store.foreachCount(PKG, 'direct'), 0);
check('one walk of the instances', store.foreachCount(PKG, 'instance'), 1);
check('the file position rides along', instances[0].index, 1);
check('and the options', instances[0].options.wan, 'wan7');

store.resetCounters();
uci.snapshot(PKG, { fresh: true });
check('a snapshot, by contrast, converts every section', store.conversions(), 29);
check('through one whole-package read', store.packageReads(), 1);

check('sectionsOf answers names in file order',
	sprintf('%J', uci.sectionsOf(PKG, 'instance')), '[ "a", "b", "c" ]');

// THE TWO ANSWERS A WALK GIVES THAT ARE NOT SECTIONS, AND THEY USED TO BE ONE
// `[]` (`api/uci_cursor.uc:397-420`). The names array is only ever pushed to
// from inside the callback, so a package that never loaded came back as "this
// router has no sections of that type" - the turn api-answers forbids, and the
// one `api/dnsmasq.uc:269-278` wrote down the cost of. An empty list still
// means exactly what it says: the package loaded and holds none of this type.
// Both are asserted, because either alone is satisfied by the bug.
check('a type this package holds none of is the EMPTY LIST - the walk happened',
	sprintf('%J', uci.sectionsOf(PKG, 'nosuchtype')), '[ ]');
check('AND A PACKAGE THAT WOULD NOT LOAD IS null, NEVER THAT EMPTY LIST',
	uci.sectionsOf('nosuchpackage', 'instance'), null);
check('sectionsOfType makes the same two answers', sprintf('%J', uci.sectionsOfType(PKG, 'nosuchtype')), '[ ]');
check('and null for the package that would not load',
	uci.sectionsOfType('nosuchpackage', 'instance'), null);

// AND AN ARGUMENT THE WALK WILL NOT TAKE IS THE THIRD ANSWER - a refusal,
// which is neither of the two above and never gets better by being asked again.
let badKind = uci.sectionsOf(PKG, 7);

check('a section type that is not a string is REFUSED, not walked', isRefusal(badKind), true);
says('and the refusal says what a section type is', reasonOf(badKind), /a section type is a string/);
check('and the same door on sectionsOfType', isRefusal(uci.sectionsOfType(PKG, null)), true);

// ------------------------------------- restoreInPlace keeps the file order

settle(PKG);

let held = uci.snapshot(PKG, { fresh: true }).byName.b;

check('b is where it was', held.index, 2);
check('holding what it held', held.options.wan, 'wan2');

// The refused write: it changes an option and adds one that was not there.
uci.writeOptions(PKG, 'b', { wan: 'wrong9', leaked: 'x' }, [ 'wan', 'leaked' ]);
uci.commit(PKG);
settle(PKG);

check('the bad write is on disk', uci.readBack(PKG, 'b').wan, 'wrong9');

let put = uci.restoreInPlace(PKG, 'b', held);

check('the restore lands', put.ok, true);
check('and reads back what was there before', put.readBack.wan, 'wan2');
check('with the option the failed write added GONE', put.readBack.leaked, null);

// THE READ-BACK IS COMPARED, NOT JUST TAKEN (O59). `readBack` has always been
// on this envelope and nothing ever looked at it; `disagreed` is the function's
// own verdict on its own read-back, so a restore that answered `ok:true` over a
// file that says something else can no longer pass silently.
check('and the file agrees with the snapshot, key for key', length(put.disagreed), 0);

settle(PKG);
let after = uci.snapshot(PKG, { fresh: true });

check('B IS STILL WHERE IT WAS - never delete-and-create', after.byName.b.index, 2);
check('and the section before it has not moved', after.byName.a.index, 1);
check('nor the one after', after.byName.c.index, 3);

// A section the failed write CREATED is deleted rather than emptied.
uci.ensureSection(PKG, 'ghost', 'instance');
uci.writeOptions(PKG, 'ghost', { wan: 'wanX' }, [ 'wan' ]);
uci.commit(PKG);
settle(PKG);

check('the accidental section is there', uci.readBack(PKG, 'ghost').wan, 'wanX');

let undone = uci.restoreInPlace(PKG, 'ghost', null);

check('undoing a refused CREATE lands', undone.ok, true);
check('AND THE SECTION IS GONE, not emptied', undone.readBack, null);
check('which is what the delete road reads back to prove', length(undone.disagreed), 0);

// ------------------------------------------------------- the rest of §4.5

settle(PKG);

check('ensureSection says when it created', uci.ensureSection(PKG, 'fresh', 'instance').created, true);
check('and when it did not', uci.ensureSection(PKG, 'fresh', 'instance').created, false);
uci.commit(PKG);
settle(PKG);

check('listSet writes a list', uci.listSet(PKG, 'fresh', 'wans', [ 'wan1', 'wan2' ]).ok, true);
uci.commit(PKG);
check('read back as an array', sprintf('%J', uci.get(PKG, 'fresh', 'wans')), '[ "wan1", "wan2" ]');
check('an empty list deletes the option instead', uci.listSet(PKG, 'fresh', 'wans', []).ok, true);
uci.commit(PKG);
check('and it is gone', uci.get(PKG, 'fresh', 'wans'), null);

check('an absent option is null, never the empty string', uci.get(PKG, 'fresh', 'nothing'), null);
check('an absent section is null', uci.getAll(PKG, 'nosuch'), null);
check('an absent option of an absent section is null', uci.get(PKG, 'nosuch', 'wan'), null);

check('del removes one option', uci.del(PKG, 'fresh', 'wan').ok, true);
check('del removes the whole section', uci.del(PKG, 'fresh', null).ok, true);
uci.commit(PKG);
check('and it is gone', uci.getAll(PKG, 'fresh'), null);

check('rename moves a section', uci.rename(PKG, 'c', 'c2').ok, true);
uci.commit(PKG);
settle(PKG);
check('under its new name', uci.getAll(PKG, 'c2').wan, 'wan3');
check('reorder moves it to the front', uci.reorder(PKG, 'c2', 0).ok, true);
uci.commit(PKG);
settle(PKG);
check('and the file order says so', uci.snapshot(PKG, { fresh: true }).sections[0].name, 'c2');

check('changes() answers a list for a package that loads', type(uci.changes(PKG)), 'array');

// A NAME THIS FILE WILL NOT BUILD A PATH OUT OF IS A REFUSAL, AND IT USED TO
// BE THE SAME null A PACKAGE THAT WOULD NOT LOAD ANSWERS
// (`api/uci_commit.uc:313-315`). The two are opposite instructions, and one
// caller reads the null as an invitation: `api/uci_text.importPackage` takes
// "no pending changes" from it and goes on to write (`api/uci_text.uc:541-544`),
// so a misspelt package name answering null would have restored over a package
// nobody checked. The shape AND the sentence are asserted, because a truthy
// anything would satisfy a weaker test of this.
let misnamed = uci.changes('bm-wanbind');

check('and a name it will not build a path out of is REFUSED, never null',
	isRefusal(misnamed), true);
says('and the refusal says what a package name is', reasonOf(misnamed), /^changes: a package name is/);
says('and quotes the one it was handed', reasonOf(misnamed), /not "bm-wanbind"/);
check('revert answers ok', uci.revert(PKG).ok, true);

// A REVERT ON A PACKAGE THAT WILL NOT LOAD IS A REFUSAL, NOT AN `ok`. The
// guard that says so had no assertion behind it until T30's second round: a
// teeth case named it, the case went green with the guard deleted, and that
// is what a case with no assertion under it looks like. Without the guard,
// `revert` reports success while the delta records stay pending in /tmp/.uci -
// the caller believes the router is back where it was and it is not.
let ghostRevert = uci.revert('bm_absent');

check('a revert of a package nothing ever created is refused', isRefusal(ghostRevert), true);
says('and the refusal says the delta records are still pending',
	reasonOf(ghostRevert), /still pending in \/tmp\/.uci/);

// ---------------------------------------------- a commit that will not land

settle(PKG);
state.clear();
uci.resetStats();
uci.snapshot(PKG, null);
uci.snapshot(PKG, null);
check('cached before the failure', uci.stats().hits, 1);

store.failCommit(PKG, true);
store.resetCounters();

let dead = uci.commit(PKG);

check('a commit on a read-only overlay is ok:false', dead.ok, false);
says('and says what a full flash leaves behind', dead.reason, /read-only overlay/);
check('AND THE PENDING DELTA RECORDS WERE REVERTED - a write the caller was told did not land must not land at the next commit by anybody (uci.c:1671-1674)',
	store.reverts(), 1);
says('which the refusal says too', dead.reason, /were reverted, so nothing lands later/);
uci.snapshot(PKG, null);
check('AND THE ENTRY WENT ANYWAY - the next pass must re-read', uci.stats().misses, 2);

store.failCommit(PKG, false);

// ------------------------------ the cache, on the two halves counters cannot see
//
// Every hit assertion above reads `stats()`, whose numbers `serve()` increments
// about itself. A `serve` that counted correctly and handed back the wrong
// object would be invisible, and so would half of `(mtime, size)` - the fs fake
// moves mtime on every write and exposes no setter, so a same-mtime
// different-size rewrite cannot be built through the filesystem at all. Both
// are driven straight through the exported cache instead.

settle(PKG);
state.clear();
uci.resetStats();
store.resetCounters();

let live = uci.snapshot(PKG, null);

check('the snapshot is remembered', uci.stats().entries, 1);
check('and it cost one whole-package read', store.packageReads(), 1);

let hit = uci.snapshot(PKG, null);

check('the second call is a hit', uci.stats().hits, 1);
check('AND HANDS BACK THE SNAPSHOT ITSELF, not something shaped like it',
	hit.byName.a.options.wan, live.byName.a.options.wan);
check('with the same section count', length(hit.sections), length(live.sections));
check('AND READ THE FILE NO SECOND TIME - the whole point of the entry',
	store.packageReads(), 1);

let key = { mtime: 5000, size: 400 };

state.clear();
when = key.mtime + 60;
check('an entry remembered under (mtime, size)', state.remember(PKG, { read: true, tag: 'held' }, key), true);
check('is served for the same pair', state.serve(PKG, key).tag, 'held');
check('THE SIZE HALF IS A KEY TOO - same mtime, different size is a MISS',
	state.serve(PKG, { mtime: key.mtime, size: key.size + 1 }), null);
check('and so is the mtime half - same size, moved mtime', state.serve(PKG, { mtime: key.mtime + 1, size: key.size }), null);

// The clock behind the file, which on a router with no RTC is every boot until
// ntpd steps it: `now - mtime` is NEGATIVE and the distance is what decides.
state.clear();
when = key.mtime - 3600;
check('a file an hour AHEAD of the clock is still settled', state.settled(key), true);
check('so it is remembered', state.remember(PKG, { read: true, tag: 'early boot' }, key), true);
check('AND SERVED - the cache is not off for the whole of early boot',
	state.serve(PKG, key).tag, 'early boot');

when = key.mtime - 1;
check('one second either side of now is the unmeasurable case', state.settled(key), false);
check('and is refused', state.remember(PKG, { read: true }, key), false);

state.clear();
when = key.mtime + 60;

// --------------------------------------------- invalidate(), by hand and counted

uci.resetStats();
check('invalidate answers false for a package it never held', uci.invalidate(OTHER), false);
uci.snapshot(PKG, null);
check('true for one it holds', uci.invalidate(PKG), true);
check('and the entry is gone', uci.stats().entries, 0);
check('an invalidate of a name that is not a string is refused', uci.invalidate(null), false);

// ------------------------------------------------------------------ open()
//
// The one door in this api that hands a caller a live cursor. Nothing else in
// the tree calls it yet (`api/uci_text` is T15), so it is asserted here rather
// than left to the first caller to discover.

settle(PKG);
store.resetCounters();

let door = uci.open();

check('open() answers a cursor', type(door.get_all), 'function');
check('that reads the package', door.get_all(PKG, 'a').wan, 'wan7');
check('and cost exactly one cursor', store.opened(), 1);
check('OPEN() WITH NO OPTS SENDS NO PARSER FLAGS - strict is on by default (uci.c:127), and an open() that always sent a flags object would turn it off tree-wide',
	store.lastFlags(), null);

uci.open({ strict: false });
check('open({strict:false}) passes it through', sprintf('%J', store.lastFlags()), '{ "strict": false }');
uci.open({ strict: 'yes' });
check('and a strict that is not a bool is ignored rather than guessed at', store.lastFlags(), null);

// The one door in this api a cursor can escape through, driven the way F06
// says it goes wrong: what a caller keeps is what it loaded (`uci.c:654-655`,
// `:701-702`, `:746-747`, `:970-971`, and `:397-401` on `load()` discarding).
let escaped = uci.open();

check('a cursor from open() reads what is there', escaped.get(OTHER, 'lan', 'proto'), 'static');

let elsewhere = store.cursor();

elsewhere.set(OTHER, 'lan', 'proto', 'dhcp');
elsewhere.commit(OTHER);

check('A CURSOR HANDED TO A CALLER GOES STALE - F06 is closed inside this api and open() is where it is the caller problem',
	escaped.get(OTHER, 'lan', 'proto'), 'static');
check('while the api itself reads the new value through a fresh one',
	uci.get(OTHER, 'lan', 'proto'), 'dhcp');
check('and load() on the escaped cursor catches it up (uci.c:397-401)',
	(escaped.load(OTHER) === true) ? escaped.get(OTHER, 'lan', 'proto') : 'load refused', 'dhcp');

elsewhere.set(OTHER, 'lan', 'proto', 'static');
elsewhere.commit(OTHER);

// ------------------------------- what a write does to the serial and the entries

settle(PKG);
state.clear();
uci.resetStats();
uci.snapshot(PKG, null);
uci.snapshot(OTHER, null);
check('two packages cached', uci.stats().entries, 2);

let atWrite = state.current();

uci.writeOptions(PKG, 'a', { wan: 'wan7' }, [ 'wan' ]);
check('a write moves the serial', state.current() > atWrite, true);
check('AND DROPS ITS OWN PACKAGE ENTRY - not only the serial', uci.stats().entries, 1);

settle(PKG);
state.clear();
uci.snapshot(PKG, null);
uci.snapshot(OTHER, null);

let atCommit = state.current();

uci.commit(PKG);
check('A COMMIT MOVES THE SERIAL TOO', state.current() > atCommit, true);
uci.resetStats();
uci.snapshot(OTHER, null);
check("so the other package's entry went with it - one serial", uci.stats().misses, 1);

settle(PKG);
state.clear();
uci.snapshot(PKG, null);
uci.snapshot(OTHER, null);

let atRevert = state.current();

uci.revert(PKG);
check('A REVERT MOVES IT AS WELL', state.current() > atRevert, true);
uci.resetStats();
uci.snapshot(PKG, null);
uci.snapshot(OTHER, null);
check('and both entries are gone', uci.stats().misses, 2);

// -------------------------------- fresh:true bypasses the cache but still fills it

settle(PKG);
state.clear();
uci.resetStats();

check('a fresh read answers', uci.snapshot(PKG, { fresh: true }).read, true);
check('and is counted in neither column', uci.stats().hits + uci.stats().misses, 0);
check('BUT IS STILL REMEMBERED - a bypass is not a refusal to cache', uci.stats().entries, 1);
uci.snapshot(PKG, null);
check('so the next ordinary read is a hit', uci.stats().hits, 1);

// ------------------------------------------------- what a handler sees, and when

settle(PKG);
state.clear();
uci.resetStats();
events.forgetHandlers();

let atFire = [];
let raised = 0;

uci.onChange((pkg, why) => {
	// The entry has to be gone BEFORE this runs: a handler that raises must not
	// leave the process serving a snapshot it has just been told is wrong.
	push(atFire, uci.stats().entries);
});
uci.onChange((pkg, why) => { raised++; die('this handler is broken'); });
uci.onChange((pkg, why) => push(atFire, 'and the one after the broken one still ran'));

uci.snapshot(PKG, null);
check('cached before the notify', uci.stats().entries, 1);

serviceObject.notify('config.change', { config: PKG });

check('THE ENTRY IS ALREADY GONE WHEN THE FIRST HANDLER RUNS', atFire[0], 0);
check('the broken handler ran', raised, 1);
check('and did not cost the next one its notification', atFire[1], 'and the one after the broken one still ran');

// ---------------------------------- a daemon hears its own commit, on purpose
//
// The matrix row that says `pid` is deliberately NOT filtered on. Nothing else
// in this file can fail if a handler stops being called for our own commit,
// because `heard` keeps what an earlier block left in it.

events.forgetHandlers();

let mine = [];
let payloads = [];

uci.onChange((pkg, why) => push(mine, pkg + ':' + why));
conn.listener('bm.uci.commit', (kind, data) => push(payloads, data));

settle(PKG);
let own = uci.commit(PKG);

check('the commit landed', own.ok, true);
check('and was emitted', own.emitted, true);
check('A DAEMON HEARS ITS OWN COMMIT - exactly once, handlers and all', length(mine), 1);
check('naming the package it wrote', mine[0], PKG + ':bm.uci.commit');
check('the event carries the serial the commit moved to', payloads[0].serial, own.serial);
check('AND THIS PROCESS PID, read anchored from /proc/self/status so PPid: cannot answer for it',
	payloads[0].pid, 4242);

// A commit event carrying our own serial and pid is acted on all the same.
events.forgetHandlers();
mine = [];
settle(PKG);
uci.onChange((pkg, why) => push(mine, pkg + ':' + why));
state.clear();
uci.resetStats();
uci.snapshot(PKG, null);
bus.event('bm.uci.commit', { package: PKG, serial: state.current(), pid: 4242 });
check('an event carrying our own serial and pid is NOT filtered out', length(mine), 1);
uci.snapshot(PKG, null);
check('and the entry went with it', uci.stats().misses, 2);

// The other direction of the same filter: a config.change for another package.
mine = [];
settle(PKG);
state.clear();
uci.resetStats();
uci.snapshot(PKG, null);
uci.snapshot(PKG, null);
serviceObject.notify('config.change', { config: 'firewall' });
uci.snapshot(PKG, null);
check('a config.change naming another package drops OUR package nothing', uci.stats().hits, 2);
check('while the handler is told about the package that did go', mine[0], 'firewall:config.change');
check('and about nothing else', length(mine), 1);

events.forgetHandlers();

// -------------------------------- restoreInPlace when the write REMOVED the section
//
// The path `restoreInPlace` exists for and the one the block above cannot
// reach: `putBack`'s own header is about a section coming back at the END of
// the file, and libuci appends a re-created one (`uci.c:880-`, `:1014-`).

const TEN = 'bm_pppoe';

let tenCursor = store.cursor();

for (let i = 0; i < 10; i++) {
	tenCursor.set(TEN, 's' + i, 'slot');
	tenCursor.set(TEN, 's' + i, 'addr', '10.1.0.' + i);
}

tenCursor.commit(TEN);
settle(TEN);

function orderOf(pkg) {
	let out = '';

	for (let one in uci.snapshot(pkg, { fresh: true }).sections)
		out += one.name + ' ';

	return out;
}

check('ten sections, in file order', orderOf(TEN), 's0 s1 s2 s3 s4 s5 s6 s7 s8 s9 ');

let gone = uci.snapshot(TEN, { fresh: true }).byName.s5;

check('s5 is sixth', gone.index, 5);

// The refused write: it REMOVED the section.
uci.del(TEN, 's5', null);
uci.commit(TEN);
settle(TEN);
check('the bad write took it out', orderOf(TEN), 's0 s1 s2 s3 s4 s6 s7 s8 s9 ');

let backAgain = uci.restoreInPlace(TEN, 's5', gone);

check('the restore lands', backAgain.ok, true);
check('and reads back what it held', backAgain.readBack.addr, '10.1.0.5');
settle(TEN);
check('S5 IS BACK WHERE IT WAS, not appended to the end - libuci APPENDS a re-created section (uci.c:880-)',
	orderOf(TEN), 's0 s1 s2 s3 s4 s5 s6 s7 s8 s9 ');
check('at the number it held', uci.snapshot(TEN, { fresh: true }).byName.s5.index, 5);

// And a `previous` with no usable index is refused rather than appended.
uci.del(TEN, 's5', null);
uci.commit(TEN);
settle(TEN);

let indexless = uci.restoreInPlace(TEN, 's5', { type: 'slot', options: { addr: '10.1.0.5' } });

check('A REMOVED SECTION WITH NO .index IS REFUSED - appending it would hand its priority to whichever section follows',
	indexless.ok, false);
says('and the refusal says where the record comes from', indexless.reason, /snapshot\(\)\.byName/);
settle(TEN);
check('and nothing was written', orderOf(TEN), 's0 s1 s2 s3 s4 s6 s7 s8 s9 ');

uci.restoreInPlace(TEN, 's5', gone);
settle(TEN);

// ------------------------------- restoreInPlace and an option stored as the empty string
//
// `/etc/config` can hold `option note ''`, and `get_all` answers it as `''` -
// but `set(..., '')` DELETES an option (`uci.c:964-965`), so uci has no way to
// put one back. The restore says which rather than reporting success over it.

let hollow = uci.restoreInPlace(TEN, 's5',
	{ type: 'slot', index: 5, options: { addr: '10.1.0.5', note: '', spare: '' } });

check('the restore still lands', hollow.ok, true);
check('and the options it could write are back', hollow.readBack.addr, '10.1.0.5');
check("AN OPTION STORED AS '' IS NAMED rather than silently dropped",
	sprintf('%J', sort(hollow.unrestored)), '[ "note", "spare" ]');
check('and it is absent rather than empty, which is what uci can represent',
	hollow.readBack.note, null);
says('with a line for whoever has to look at the file',
	log.find(/restoreInPlace.*could not be put back/), /note.*spare/);

// ------------------------------------------------------- the refusal branches
//
// Guards of §4.5 that no assertion above reaches, each driven with a uci that
// fails at exactly one place. THEY RUN AGAINST A SCRATCH PACKAGE: this
// fixture's cursor writes through to the shared store as it goes rather than
// holding changes in memory, so an abandoned write here really does move the
// store, and driving these over `bm_wanbind` would quietly rewrite the file
// every block above asserted against.

const SCRATCH = 'bm_agent';

let scratchCursor = store.cursor();

scratchCursor.set(SCRATCH, 'sc', 'thing');
scratchCursor.set(SCRATCH, 'sc', 'value', 'kept');
scratchCursor.commit(SCRATCH);
settle(SCRATCH);

// Each armed on the shared fake rather than on a cursor this file builds for
// itself: `fault('cursor')` is a /etc/config nothing opens at all,
// `fault('load')` a package that will not parse, `fault('write')` a set that
// refuses, `fault('save')` delta records that cannot be written.

store.fault('cursor', true);
says('with no cursor at all, every write says /etc/config could not be opened',
	uci.del(SCRATCH, 'sc', 'value').reason, /could not be opened/);
says('so does a commit', uci.commit(SCRATCH).reason, /could not be opened/);
says('and a revert', uci.revert(SCRATCH).reason, /could not be opened/);
check('changes() of a package it cannot open is null', uci.changes(SCRATCH), null);
check('AND THAT null IS NOT A REFUSAL - the name was fine and /etc/config was not',
	isRefusal(uci.changes(SCRATCH)), false);
check('and a snapshot is not read', uci.snapshot(SCRATCH, { fresh: true }).read, false);
store.fault('cursor', false);

store.fault('load', true);
says('a write on a package that will not load says so',
	uci.del(SCRATCH, 'sc', 'value').reason, /would not load/);
says('a commit refuses rather than reporting a flash it never wrote',
	uci.commit(SCRATCH).reason, /would not load into the committing cursor/);
says('and a revert says the delta records are still pending',
	uci.revert(SCRATCH).reason, /would not load into the reverting cursor/);
store.fault('load', false);

store.fault('write', true);
says('a cursor that refuses the write abandons it',
	uci.del(SCRATCH, 'sc', 'value').reason, /the write was abandoned/);
store.fault('write', false);

store.fault('save', true);
says('and a save that will not land is not reported as one',
	uci.del(SCRATCH, 'sc', 'value').reason, /delta records could not be written/);
store.fault('save', false);

check('the shared fake is answering again', uci.get(PKG, 'a', 'wan'), 'wan7');
check('and the block above never reached bm_wanbind', uci.readBack(PKG, 'a').metric, null);

check('reorder to a negative position is refused', uci.reorder(PKG, 'a', -1).ok, false);
check('and to a position that is not an int', uci.reorder(PKG, 'a', 'first').ok, false);
check('ensureSection with no name is refused', uci.ensureSection(PKG, '', 'instance').ok, false);
check('and with no type', uci.ensureSection(PKG, 'x', '').ok, false);
check('del with no section is refused', uci.del(PKG, '', null).ok, false);
check('and del of a bookkeeping key', uci.del(PKG, 'a', '.type').ok, false);
check('listSet without an array is refused', uci.listSet(PKG, 'a', 'wans', 'wan1').ok, false);
check('rename with no new name is refused', uci.rename(PKG, 'a', '').ok, false);
check('restoreInPlace with no section is refused', uci.restoreInPlace(PKG, '', null).ok, false);
check('and with a previous that is not a snapshot record',
	uci.restoreInPlace(PKG, 'a', { options: {} }).ok, false);

// --------------------------------------------------- attach, and what it swaps

check('attach of something that is not an object is refused', uci.attach(null), false);
check('onChange of something that is not a function is refused', uci.onChange('please').ok, false);
says('and says what it takes', uci.onChange(null).reason, /takes a function/);

// The one explicit clear, and the proof it is one.
check('attach({bus: null}) is accepted', uci.attach({ bus: null }), true);
settle(PKG);
check('AND REALLY TAKES THE BUS AWAY - a commit after it emits nothing',
	uci.commit(PKG).emitted, false);
check('the bus goes back on', uci.attach({ bus: bus }), true);
settle(PKG);
check('and the commit emits again', uci.commit(PKG).emitted, true);

// NEITHER HALF IS SWAPPED UNTIL BOTH HAVE AGREED.
let alien = {
	cursor: function() {
		return { get_all: () => ({ alien: { '.type': 'alien', '.index': 0 } }) };
	},

	error: function() { return null; }
};

let mixed = uci.attach({ uci: alien, bus: { subscribe: () => null, event: () => true } });

check('a good uci with a bad bus is refused', mixed, false);
check('AND THE UCI WAS NOT SWAPPED - a process must not read a router it was told it had not accepted',
	uci.get(PKG, 'a', 'wan'), 'wan7');
settle(PKG);
check('nor was the bus that was already there', uci.commit(PKG).emitted, true);

check('a bad uci with a good bus is refused too',
	uci.attach({ uci: { nope: 1 }, bus: bus }), false);
check('and that uci is still the one in place', uci.get(PKG, 'a', 'wan'), 'wan7');

events.forgetHandlers();

// ------------------------------------------- api/uci_render, on its own
//
// THE ONLY FILE UNDER `bm/api/` WITH NO TEETH AT ALL until 2026-09-10, and it
// is on the write path to flash: `uci_edit.writeOptions` and
// `uci_restore.restoreInPlace` both render through it. A T30 critic pointed at
// the gap; the first attempt to close it planted four mutations into
// `uci_render` and required assertions ALREADY IN THIS FILE to red, and all
// four went green - which measured something worse than the gap it was meant
// to close: nothing here reached those functions at all. So they are asserted
// directly, and the cases plant against these lines.

check('a string renders as itself', render.scalar('wan'), 'wan');
check('an int renders in decimal, not as JSON', render.scalar(29999), '29999');
check('a negative int keeps its sign', render.scalar(-1), '-1');
check('true renders as the 1 uci reads back as true', render.scalar(true), '1');
check('false renders as 0', render.scalar(false), '0');
check('AND A BOOL ONLY RENDERS IF uciBoolean READS IT BACK THE SAME WAY - the round trip is the test, not the spelling',
	uciValues.uciBoolean(render.scalar(true)), true);
check('and the other way round', uciValues.uciBoolean(render.scalar(false)), false);
check('anything that is not a string, an int or a bool renders as null', render.scalar({ a: 1 }), null);
check('a double included - uci has no float', render.scalar(1.5), null);

check('same() says a scalar equal to itself is unchanged', render.same('wan', 'wan'), true);
check('and a different one is changed', render.same('wan', 'lan'), false);
check('A STORED LIST NEVER COMPARES EQUAL TO A SCALAR', render.same([ 'a' ], 'a'), false);
check('a list of the same members in the same order is unchanged', render.same([ 'a', 'b' ], [ 'a', 'b' ]), true);
check('IN THE SAME ORDER - order is meaning in a uci list', render.same([ 'b', 'a' ], [ 'a', 'b' ]), false);
check('A SHORTER STORED LIST IS CHANGED, which is the length test doing its work',
	render.same([ 'a' ], [ 'a', 'b' ]), false);
check('and a longer one is too', render.same([ 'a', 'b', 'c' ], [ 'a', 'b' ]), false);
check('an absent option against a wanted list of one is changed', render.same(null, [ 'a' ]), false);
check('and against an empty wanted list it is not', render.same(null, []), true);
check('a single stored scalar counts as a one-member list', render.same('a', [ 'a' ]), true);

report();
