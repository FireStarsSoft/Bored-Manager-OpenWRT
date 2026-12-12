// `api/uci` wired to `api/ubus` for real, end to end. T16's diff, not T14's.
//
// WHY THIS FILE EXISTS. §4.5's bus contact is injected - `uci.attach({bus})` -
// so that T14 could land before `api/ubus` did, and `probes/api/uci.uc`
// therefore proves the invalidation against a three-function bus it builds
// itself out of `fakes/ubus.uc`'s connection. That stub is not this file:
// `bus.subscribe` there is `conn.subscriber(cb, null, null)` and nothing else,
// with no `patterns`, no callback fence and no lost-client latch. What has
// never been proved anywhere is that the object a DAEMON attaches - the
// `bm.api.ubus` module itself, whose `subscribe` takes four arguments, whose
// `listen` wraps its callback and whose `event` answers a boolean - satisfies
// `api/uci_events.busUsable` and carries procd's `config.change` and the
// `bm.uci.commit` event all the way into the snapshot cache. That is this
// file, and it is the half T14's `Dependencies` line records as owed
// (design §11, T16 `[recheck2]`).
//
// WHAT IS DRIVEN AND WHAT IS ASSERTED. The cache is `bm.api.uci_state`: the
// entries, the serial and the two-second mtime floor. It is driven here with
// `remember`/`serve` directly rather than through `uci.snapshot`, because this
// file's subject is the BUS: what needs proving is that the entry is GONE after
// a notify that arrived through `bm.api.ubus.subscribe`, and building the
// snapshot through `uci.snapshot` first would put the whole of §4.5's cache -
// the mtime floor, the TTL, the serial - between the notify and the assertion.
// (The reason written here before F02 was a different one: that the shared
// fake's `get_all` answered null for the whole-package form, so a snapshot
// through it was always `{read:false}`. It answers it now.)

import * as api from 'bm.api.ubus';
import * as uci from 'bm.api.uci';
import * as state from 'bm.api.uci_state';
import * as events from 'bm.api.uci_events';
import * as clock from 'bm.lib.clock';
import * as store from 'uci';
import * as fake from 'ubus';
import * as log from 'bm.lib.log';

import { check, says, report } from 'probe';

log.capture();

const PKG = 'bm_wanbind';

// This block used to be a cursor of this file's own - the shared fake's cursor
// with a `load: () => true` bolted on, because `fakes/uci.uc` defined no
// `load` at all and `api/uci_commit.commit` will not commit a package it could
// not load into the committing cursor (D47, `ucode-src/lib/uci.c:1585-1586`). F02 gave the
// shared fake the loaded-package list libuci has, so the wrapper is gone and
// this probe drives the fake itself. All that is left is the seed: a package
// nothing ever wrote does not load, here or on a router, so the commit
// assertions below need `bm_wanbind` to exist before they ask for one.
let seed = store.cursor();

seed.set(PKG, 'main', 'wanbind');
seed.commit(PKG);

// A settled file: `uci_state.settled` wants the mtime at least MTIME_FLOOR
// seconds away from `now()` in either direction (`api/uci_state.uc:100-108`).
let info = { mtime: clock.now() - 60, size: 128 };
let snap = { read: true, sections: [], byName: {} };

check('the bus module attaches to its own fake', api.attach({ ubus: fake }), true);
check('and connects', api.connect(2), true);

let bus = fake.connect();
let service = bus.publish('service', {});

check('a service object is on the bus', (service !== null), true);

// ---------------------------------------------- the production attach [§4.5]

check('bm.api.ubus IS a bus by api/uci_events.busUsable', events.busUsable(api), true);
check('and api/uci takes it', uci.attach({ uci: store, bus: api }), true);
check('which is the module itself, not a stub built in this file', (events.attached() === api), true);

let told = [];
let watching = uci.onChange((pkg, why) => push(told, pkg + ':' + why));

check('onChange subscribed THROUGH api/ubus.subscribe', watching.subscribed, true);
check('and listened THROUGH api/ubus.listen', watching.listening, true);
check('so it is ok', watching.ok, true);

// ------------------------------- trigger 1: procd's config.change notify
//
// `service_handle_event` matches `config.change` and answers with one
// `ubus_notify(ctx, &main_object, "config.change", {config: pkg}, -1)` on the
// object named `service` (`procd-src/service/service.c:748-760, 785-793`).
// Here that is `service.notify(...)` on the fake, delivered by
// `uc_ubus_subscriber_notify_cb`'s shape (`ucode-src/lib/ubus.c:2044-2069`) into
// `api/ubus.subscribe`'s fenced callback and on to `api/uci_events.onNotify`.

state.clear();
state.resetStats();

check('the snapshot is remembered', state.remember(PKG, snap, info), true);
check('and served from the cache', (state.serve(PKG, info) === snap), true);

service.notify('event.trigger', { config: PKG });

check('event.trigger - sent for EVERY service event - drops nothing',
	(state.serve(PKG, info) === snap), true);

service.notify('config.change', { config: 'firewall' });

check('a config.change naming another package drops nothing',
	(state.serve(PKG, info) === snap), true);

service.notify('config.change', { config: PKG });

check('CONFIG.CHANGE ON THIS PACKAGE INVALIDATES THE CACHE', state.serve(PKG, info), null);
check('and the handler was told which package', told[length(told) - 1], PKG + ':config.change');
check('having also been told about firewall - onChange reports EVERY package, it filters none',
	told[0], 'firewall:config.change');
check('and exactly once each', length(told), 2);

// --------------------------------- trigger 2: the bm.uci.commit bus event
//
// The other daemon's commit, heard through `api/ubus.listen`'s wrapped
// listener callback (`cb(type, data)`, `ucode-src/lib/ubus.c:1953-1970`).

state.clear();
state.remember(PKG, snap, info);

check('remembered again', (state.serve(PKG, info) === snap), true);

check('the event goes out through api/ubus.event',
	api.event('bm.uci.commit', { package: 'firewall', serial: 1, pid: null }), true);
check('and one naming another package drops nothing',
	(state.serve(PKG, info) === snap), true);

api.event('bm.uci.commit', { package: PKG, serial: 1, pid: null });

check('BM.UCI.COMMIT ON THIS PACKAGE INVALIDATES THE CACHE', state.serve(PKG, info), null);
check('and the handler was told', told[length(told) - 1], PKG + ':bm.uci.commit');

// ------------------------------------- the emitting half: uci.commit() [§4.5]
//
// `api/uci_commit.commit` reads `attached()` and calls `bus.event('bm.uci.commit',
// {package, serial, pid})`, testing the answer with `=== true`
// (`api/uci_commit.uc:150-160`). This asserts the whole way round: the commit
// emits, the fake bus carries it, and the listener THIS PROCESS registered
// hears its own event and invalidates.

let echoed = [];

check('a plain listener is registered on the same bus',
	(api.listen('bm.uci.commit', (kind, data) => push(echoed, data.package)) !== null), true);

state.clear();
state.remember(PKG, snap, info);

let landed = uci.commit(PKG);

check('the commit lands', landed.ok, true);
check('AND IT REACHED THE BUS AS bm.uci.commit', landed.emitted, true);
check('which a listener on that bus heard', echoed[length(echoed) - 1], PKG);
check('carrying the serial the commit bumped', landed.serial, state.current());
check('and the entry is gone', state.serve(PKG, info), null);

// ---------------------------------- ONE registration, however many handlers
//
// `onChange` is a list of handlers over a single subscription and a single
// listener (`api/uci_events.uc:30-34`). Attaching the SAME bus again must not
// make a second pair, because a notify delivered twice invalidates twice and
// calls every handler twice - which is indistinguishable, from a controller's
// side, from procd having sent two.

events.forgetHandlers();

check('attaching the same bus again is accepted', uci.attach({ bus: api }), true);

let counted = [];

uci.onChange((pkg, why) => push(counted, 'a:' + why));
uci.onChange((pkg, why) => push(counted, 'b:' + why));

api.event('bm.uci.commit', { package: PKG, serial: 2, pid: null });

check('TWO HANDLERS, TWO CALLS - not four, so there is still one listener',
	length(counted), 2);

service.notify('config.change', { config: PKG });

check('and one subscription: two more, not four', length(counted), 4);

// ------------------------------------------------- a bus that is not there
//
// `bmctl` and rpcd's `ctl/status` run no loop and attach nothing (§4.5), and
// the same api file has to answer that. Last in this file on purpose: see the
// note under it.

events.forgetHandlers();

check('the bus can be taken away', uci.attach({ bus: null }), true);

let quiet = uci.onChange((pkg, why) => push(counted, 'quiet'));

check('and then nothing is registered', quiet.subscribed, false);
check('nor listened for', quiet.listening, false);
says('and the only bound left is named', quiet.reason, /TTL=30s/);

state.clear();
state.remember(PKG, snap, info);

let cliCommit = uci.commit(PKG);

check('a commit with no bus still lands', cliCommit.ok, true);
check('and emits nothing', cliCommit.emitted, false);
check('while the entry goes either way', state.serve(PKG, info), null);

// WHY THIS FILE STOPS HERE, AND TWO FINDINGS [T16, reported, both in
// `api/uci_events.uc` - T14's file, not this task's].
//
// NEITHER IS MEASURED BY THIS FILE. Both were measured by this task in a
// scratch program driving the same modules, and the numbers below are that
// program's output, not an assertion anybody re-runs. They are written down
// rather than asserted for one reason: a probe that recorded "a handler is
// called twice" as the expected answer would make the defect permanent.
//
// 1. RE-ATTACHING LEAKS A REGISTRATION, AND WITHOUT BOUND. `attachBus` drops a
//    registration by forgetting its handle - `subscription = null; listener =
//    null;` (`api/uci_events.uc:73-76`) - and never calls `remove()` on it
//    (`ucode-src/lib/ubus.c:1938-1950` for a listener, `:2174-2189` for a subscriber;
//    `api/ubus.subscribe`'s handle offers `remove()` and `listen`'s handle
//    carries the C module's own). The registration stays live on the
//    process-wide connection `api/ubus` keeps. So `attach({bus:X})` ->
//    `attach({bus:null})` -> `attach({bus:X})` adds ONE MORE listener and one
//    more subscriber every cycle, and the next notify calls every handler once
//    per registration. Measured: after one detach/re-attach cycle a single
//    handler is called TWICE by one `bm.uci.commit`; after a second cycle,
//    three times. The comment at `api/uci_events.uc:67-72` says this must not
//    happen and covers only the path that does not cause it.
//
// 2. A procd RESTART KILLS THE config.change WIRING SILENTLY. `api/uci_events`
//    subscribes with two arguments - `bus.subscribe('service', onNotify)`
//    (`:161`) - so `onRemove` is null and nothing anywhere learns that the
//    `service` object went away. On a libubus WITHOUT `HAVE_UBUS_NEW_OBJ_CB`
//    (`ucode-src/lib/ubus.c:2223-2226`, build-detected, libubus not vendored) the
//    subscription does not re-attach by itself, and `api/ubus.subscribe`'s
//    `resubscribe()` is never called because no callback fired. Measured:
//    after `dropObject('service')` and a re-publish, a `config.change` naming
//    this package leaves the cache entry INTACT, no `onChange` handler runs,
//    and NOTHING is logged. The repair is an `onRemove` in `api/uci_events`
//    that marks the registration dead so the runtime's 5 s timer re-subscribes
//    (§7, [N4]) - `api/ubus.subscribe` already carries the id-only `onRemove`
//    arity and the `resubscribe()` that timer needs.

report();
