// `api/guard` against §5.2's table, row by row. T23's diff.
//
// EVERY ROW OF THE TABLE GETS A CASE - the design says so (§11, T23 "every row
// of §5.2's table has a probe") and the nine are labelled `row 1` … `row 9`
// below so a reader can count them against the table in
// `packages/bm-agent/files/usr/share/ucode/bm/api/guard.uc`'s own header.
//
// TWO CALLERS, DELIBERATELY. `api/guard` takes its bus contact injected
// (`api/ubus.call`'s shape, `(object, method, args)`), so most rows are driven
// through a recorder that scripts the answer and remembers what was asked -
// which is the only way to reach "the agent refused because one is already
// armed" and "the agent could not start its timer" from a probe. The rows that
// have to prove the PRODUCTION wiring - that the default caller really is
// `bm.api.ubus` and that what it sends satisfies `bm.agent`'s own 2.5.0
// argument template (`packages/bm-agent/files/usr/share/ucode/bm/agent.uc:190`)
// - are driven with no caller at all, against an object published on
// `packages/ci/fakes/ubus.uc`.
//
// WHAT THE FAKE CANNOT SHOW, and what is done instead. TWO things, and both
// are driven with an injected caller because `fakes/ubus.uc` cannot produce
// them.
//
// (1) Its `defer` invokes the reply callback synchronously, so the production
// deferred path cannot show that `fn` waits for the arm answer: through it,
// everything happens inside the one call. The ordering is therefore proved
// with an injected caller that HOLDS its callback until this file releases it,
// which is also the shape a daemon's loop produces on a router.
//
// (2) Its `defer` invokes the reply callback for an object that is not there
// (`packages/ci/fakes/ubus.uc:765,777` - `doCall`, then `cb(ret, reply)`
// whatever `ret` is) and the C does not: `uc_ubus_defer` resolves the name
// first and `err_return`s without pushing `replycb` when it cannot
// (`ucode-src/lib/ubus.c:1017-1021`, and `err_return` at `:26` sets the error
// slot, returns NULL and raises nothing), so `api/ubus.callAsync` answers in
// its RETURN VALUE alone with `cb` never invoked
// (`packages/bm-agent/files/usr/share/ucode/bm/api/ubus.uc:592-600`). A
// stopped `bm-agent` is that case. The `answers only by returning` caller
// below is that shape, and the row-9 case driven through the fake CANNOT see
// it - which is why both are here.

// `policy()` is api; the two wrappers are not. They moved to the legacy
// `bm/guard.uc` at D84 so that all three daemons kept reaching them while
// `agent/ctl` did not exist yet, and T38 (D141, closing O75) gave them their
// own home: `bm.ctl.guarded`, a support controller rather than a feature's -
// three features call them and they call `bm.api.ubus`, so no single feature
// layer could hold them. T43 deletes `bm/guard.uc`, so this probe follows the
// wrappers to where they actually live rather than through the shim.
import * as guard from 'bm.api.guard';
import * as wrap from 'bm.ctl.guarded';
import * as uci from 'bm.api.uci';
import * as bus from 'bm.api.ubus';
import * as uciFake from 'uci';
import * as busFake from 'ubus';
import * as log from 'bm.lib.log';

import { check, report } from 'probe';

log.capture();

const PKG = 'bm_agent';

// `packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/guard.uc:126`, verbatim - the one
// arm refusal that refuses the operation rather than running it unguarded.
const ALREADY = 'a guard is already armed - confirm or cancel it first';

check('api/uci takes the in-memory uci', uci.attach({ uci: uciFake }), true);
check('api/ubus takes the in-memory ubus', bus.attach({ ubus: busFake }), true);
check('and connects to it', bus.connect(2), true);

// `config agent 'main'`, exactly as the shipped conffile spells it
// (`packages/bm-agent/files/etc/config/bm_agent:6`).
let seed = uciFake.cursor();
seed.set(PKG, 'main', 'agent');
seed.set(PKG, 'main', 'enabled', '1');

// ------------------------------------------------------------------ policy()

// The default is CODE and not a line in the conffile [N3]: a shipped conffile
// is never edited by an upgrade, so a default written into one could never be
// changed again. The seeded section above carries `enabled` and no `guard`,
// which is the shipped file's own shape.
//
// IT IS `auto` FROM 3.0.0, and it was `off` before (T84). The fold reversed
// with it - see `bm/api/guard.uc policy()` - so the two assertions here are
// the mirror of the ones they replace, and neither the word nor the default
// can move now without one of them going red.
check('with no option guard at all the policy is auto', guard.policy(), 'auto');

seed.set(PKG, 'main', 'guard', 'auto');
check('option guard auto reads as auto', guard.policy(), 'auto');

seed.set(PKG, 'main', 'guard', ' AUTO ');
check('and is read past case and spacing', guard.policy(), 'auto');

seed.set(PKG, 'main', 'guard', 'armed-always');
check('anything else is auto - a typo must never disarm a router', guard.policy(), 'auto');

seed.set(PKG, 'main', 'guard', ' OFF ');
check('and only off turns it off, read past case and spacing', guard.policy(), 'off');

seed.set(PKG, 'main', 'guard', 'off');

// ------------------------------------------------------- the scripted caller

let asked = [];
let armReply = null;
let statusReply = null;

function recorder(object, method, args) {
	push(asked, { object: object, method: method, args: args });

	if (method == 'guard_arm')
		return armReply;

	if (method == 'guard_status')
		return statusReply;

	return { ok: false, status: 3, reason: 'no such method on that object' };
}

let ran = 0;

function work() {
	ran++;

	return { ok: true, bound: 3 };
}

function fresh() {
	asked = [];
	ran = 0;
}

// Nothing asked, as a shape rather than an index error: a mutation that stops
// this file calling the agent at all must red at the assertion that says so,
// not take the probe down two lines earlier with nothing printed.
function askedAt(n) {
	return (length(asked) > n) ? asked[n] : { object: null, method: null, args: {} };
}

// ------------------------------------------------------ row 1: off, nothing

fresh();

let r1 = wrap.withGuard('', 'bind', work, recorder);

check('row 1: policy off and no guard asked for - the operation ran', ran, 1);
check('row 1: and answered with its own reply', r1.bound, 3);
check('row 1: reporting an unarmed guard', r1.guard.armed, false);
check('row 1: with no reason, because nothing was meant to be armed', exists(r1.guard, 'reason'), false);
check('row 1: AND THE AGENT WAS NEVER ASKED', length(asked), 0);

// -------------------------------------------------------- row 2: arm, none

fresh();
armReply = { ok: true, data: { ok: true, snapshot: 'guard-bind', deadline: 1700 } };

let r2 = wrap.withGuard('arm', 'bind', work, recorder);

check('row 2: an explicit arm asks bm.agent', askedAt(0).object, 'bm.agent');
check('row 2: for guard_arm', askedAt(0).method, 'guard_arm');
check('row 2: naming the reason the snapshot is called after', askedAt(0).args.reason, 'bind');
check('row 2: and nothing else - a caller that named no window sends one key', length(keys(askedAt(0).args)), 1);
check('row 2: the operation ran', ran, 1);
check('row 2: under an armed guard', r2.guard.armed, true);
check('row 2: naming the snapshot it can go back to', r2.guard.snapshot, 'guard-bind');
check('row 2: and the deadline the surface has to confirm inside', r2.guard.deadline, 1700);
check('row 2: THIS FILE NEVER CONFIRMS - only arm was asked for', length(asked), 1);

// ---------------------------------------------------- row 3: arm, one active

fresh();
armReply = { ok: true, data: { ok: false, reason: ALREADY } };

let r3 = wrap.withGuard('arm', 'bind', work, recorder);

check('row 3: an arm on top of a live guard is refused', r3.ok, false);
check('row 3: in bm-agent own words, which is what LuCI already renders', r3.reason, ALREADY);
check('row 3: AND THE OPERATION DID NOT RUN', ran, 0);
check('row 3: the reply still carries a guard record', r3.guard.armed, false);

// ------------------------------------------------- row 4: snapshot id, joined

fresh();
statusReply = { ok: true, data: { armed: true, snapshot: 'guard-bind', deadline: 1800 } };

let r4 = wrap.withGuard('guard-bind', 'bind', work, recorder);

check('row 4: a snapshot id asks what is armed, not to arm', askedAt(0).method, 'guard_status');
check('row 4: and only that', length(asked), 1);
check('row 4: the operation ran', ran, 1);
check('row 4: under the guard that was already standing', r4.guard.armed, true);
check('row 4: SAID SO - the one join there is', r4.guard.joined, true);
check('row 4: on the snapshot the caller named', r4.guard.snapshot, 'guard-bind');
check('row 4: and the deadline the joined window closes at', r4.guard.deadline, 1800);

// --------------------------------------------- row 5: snapshot id, mismatch

fresh();
statusReply = { ok: true, data: { armed: true, snapshot: 'guard-pool_create', deadline: 1800 } };

let r5 = wrap.withGuard('guard-bind', 'bind', work, recorder);

check('row 5: a snapshot id that is not the live one is refused', r5.ok, false);
check('row 5: as a mismatch', r5.reason, 'guard-mismatch');
check('row 5: and the operation did not run', ran, 0);

fresh();
statusReply = { ok: true, data: { armed: false } };

let r5b = wrap.withGuard('guard-bind', 'bind', work, recorder);

check('row 5: a snapshot id with nothing armed at all is the same refusal', r5b.reason, 'guard-mismatch');
check('row 5: and that operation did not run either', ran, 0);

// ------------------------------------------------------------- row 6: off

fresh();
seed.set(PKG, 'main', 'guard', 'auto');

let r6 = wrap.withGuard('off', 'bind', work, recorder);

check('row 6: a deliberate off runs unguarded even under the auto policy', ran, 1);
check('row 6: reporting an unarmed guard', r6.guard.armed, false);
check('row 6: with no reason - this was asked for, not failed at', exists(r6.guard, 'reason'), false);
check('row 6: AND THE AGENT WAS NEVER ASKED', length(asked), 0);

// ------------------------------------------------------- row 7: auto, none

fresh();
armReply = { ok: true, data: { ok: true, snapshot: 'guard-settings_set', deadline: 1900 } };

let r7 = wrap.withGuard('', 'settings_set', work, recorder);

check('row 7: under auto a caller that said nothing arms', askedAt(0).method, 'guard_arm');
check('row 7: naming its own verb as the reason', askedAt(0).args.reason, 'settings_set');
check('row 7: the operation ran', ran, 1);
check('row 7: under an armed guard', r7.guard.armed, true);

// --------------------------------------------------- row 8: auto, one active

fresh();
armReply = { ok: true, data: { ok: false, reason: ALREADY } };

let r8 = wrap.withGuard('', 'settings_set', work, recorder);

check('row 8: under auto a live guard refuses the call', r8.ok, false);
check('row 8: NEVER SILENTLY JOINS IT', r8.reason, ALREADY);
check('row 8: and the operation did not run', ran, 0);
check('row 8: guard_status was never asked - a join is only ever explicit', length(asked), 1);

seed.set(PKG, 'main', 'guard', 'off');

// ------------------------------------------- row 9: the agent is unreachable

// The production caller, and nothing published: `bm.agent` resolves to no
// object, which is UBUS_STATUS_NOT_FOUND - 4 - the status a router gives for
// a stopped daemon.
fresh();

let r9 = wrap.withGuard('arm', 'bind', work, null);

check('row 9: a stopped agent leaves the bus answering status 4', bus.error().status, 4);
check('row 9: THE OPERATION STILL RAN - a router with no agent still takes writes', ran, 1);
check('row 9: with its own reply intact', r9.bound, 3);
check('row 9: and ok, because nothing about it failed', r9.ok, true);
check('row 9: the guard is reported unarmed', r9.guard.armed, false);
check('row 9: WITH A REASON, which is what a surface shows as a warning',
	(type(r9.guard.reason) == 'string' && match(r9.guard.reason, /no such object on the bus/)) ? true : false, true);

// The same row reached the other way: the agent answers, and says it could not
// arm. `arm()` has three of these - no snapshot, no guard record, no timer
// (`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/guard.uc:243,248-251`, opened
// and read) - and none is "already armed", so none refuses the operation.
fresh();
armReply = { ok: true, data: { ok: false, reason: 'cannot start /etc/init.d/bm-guard, so nothing would put the change back' } };

let r9b = wrap.withGuard('arm', 'bind', work, recorder);

check('row 9: an agent that answers but cannot arm still lets the write land', ran, 1);
check('row 9: unguarded', r9b.guard.armed, false);
check('row 9: saying what the agent said', r9b.guard.reason,
	'bm.agent could not arm a guard: cannot start /etc/init.d/bm-guard, so nothing would put the change back');

// ------------------------------------------- the production wiring, arming

// `agent.uc:190`'s own template, as it is written there and BEFORE `method()`
// adds `ubus_rpc_session` to it (`agent.uc:127`, for LuCI's dispatcher) - so
// this object is deliberately narrower than the one a router publishes, and a
// key it refuses a router would refuse too. A key the template does not
// declare refuses the WHOLE call with INVALID_ARGUMENT
// (`ucode-src/lib/ubus.c:1441-1501`), so this object answering at all is the
// assertion that `api/guard` sends nothing bm-agent would refuse.
let conn = busFake.connect();
let armSeen = null;
let liveStatus = { armed: false };

let agent = conn.publish('bm.agent', {
	guard_arm: {
		args: { timeout: 0, reason: '' },
		call: function(request) {
			armSeen = request.args;

			return { ok: true, snapshot: 'guard-' + request.args.reason, deadline: 2100 };
		}
	},

	guard_status: {
		args: {},
		call: function(request) {
			return liveStatus;
		}
	}
});

check('bm.agent is on the bus', (agent !== null), true);

fresh();

let p1 = wrap.withGuard('arm', 'reconcile', work, null);

check('the default caller IS bm.api.ubus - the arm reached the published object',
	(armSeen !== null) ? true : false, true);
check('carrying the reason and no key bm.agent would refuse', armSeen.reason, 'reconcile');
check('the operation ran under the guard the agent armed', p1.guard.armed, true);
check('on the snapshot the agent named', p1.guard.snapshot, 'guard-reconcile');

// ------------------------------------- the production wiring, joining a guard
//
// The other half of the wiring: `guard_status` also has a default caller, an
// argument shape and a published template, and until this ran only `guard_arm`
// had ever reached the object above.

fresh();
liveStatus = { armed: true, snapshot: 'guard-bind', deadline: 2500 };

let p2 = wrap.withGuard('guard-bind', 'bind', work, null);

check('guard_status reaches the published object too, on its default caller',
	p2.guard.joined, true);
check('and the join names the snapshot the agent is holding', p2.guard.snapshot, 'guard-bind');
check('and carries the deadline, so a surface can count the window down',
	p2.guard.deadline, 2500);
check('the operation ran under the guard it joined', ran, 1);

liveStatus = { armed: false };

// ------------------------------------------------- the arm window, if asked for
//
// `bm.agent`'s template declares `timeout` (`agent.uc:190`) and `arm()` takes
// `DEFAULT_TIMEOUT` = 120 when it is absent or 0
// (`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/guard.uc:220`, `:99`).
// Both shipping callers that arm scale the window for the chunked verbs on
// §5.2's arming list - `openwrt/main/agent/jobs.ts:70-72` and
// `openwrt/main/agent/install.ts:65`'s `GUARD_WINDOW_SEC = 300` - so it has to
// be reachable, and absent by default so nothing that says nothing changes.

fresh();
armSeen = null;

wrap.withGuard('arm', 'update', work, null, 300);

check('a caller that names an arm window sends it to bm.agent', armSeen.timeout, 300);
check('alongside the reason, and nothing else', length(keys(armSeen)), 2);

fresh();
armSeen = null;

wrap.withGuard('arm', 'update', work, null, 0);

check('a window of zero is left out - bm.agent own default is what it means',
	exists(armSeen, 'timeout'), false);

// -------------------------------------------------------- the empty reason

fresh();
armSeen = null;

wrap.withGuard('arm', '', work, null);

check('an empty reason is never sent - it would make a snapshot called guard-',
	armSeen.reason, 'guard');

// ------------------------------------------------- the reply is fn own reply

fresh();

let mine = { ok: false, reason: 'that binding is taken' };
let r10 = wrap.withGuard('off', 'bind', () => mine, recorder);

check('a verb that refuses on its own terms is still a refusal', r10.ok, false);
check('with its own sentence kept', r10.reason, 'that binding is taken');
check('and a guard record hung off it', r10.guard.armed, false);
check('THE CALLER OBJECT IS NOT EDITED - the reply is a copy', exists(mine, 'guard'), false);

// ------------------------------------------------- a call that comes apart

fresh();

let r11 = wrap.withGuard('off', 'bind', () => die('the controller fell over'), recorder);

check('a raising operation never crosses this boundary', r11.ok, false);
check('it is reported as a refusal', (match(r11.reason, /the guarded call raised/)) ? true : false, true);
check('with the guard record still present', r11.guard.armed, false);

fresh();

let r12 = wrap.withGuard('off', 'bind', () => 'not a reply', recorder);

check('an operation that answers something other than a reply is refused', r12.ok, false);
check('naming what it answered', (match(r12.reason, /answered string, not a reply/)) ? true : false, true);

// ------------------------------------------------ a caller that comes apart

fresh();

let r13 = wrap.withGuard('arm', 'bind', work, () => die('the bus went away'));

check('an injected caller that falls over does not take the write with it', ran, 1);
check('the operation runs unguarded', r13.guard.armed, false);
check('and is told why', (match(r13.guard.reason, /the injected caller raised/)) ? true : false, true);

// ---------------------------------------------- the deferred path, ordering

let held = null;
let heldMethod = null;
let heldArgs = null;

function holding(object, method, args, cb) {
	heldMethod = method;
	heldArgs = args;
	held = cb;

	return { ok: true };
}

fresh();

let replied = null;

wrap.withGuardAsync('arm', 'bind', work, holding, (value) => {
	replied = value;

	return true;
});

check('the deferred path asked bm.agent to arm', heldMethod, 'guard_arm');
check('naming the reason', heldArgs.reason, 'bind');
check('AND THE OPERATION HAS NOT RUN while the arm answer is outstanding', ran, 0);
check('AND NOTHING HAS BEEN REPLIED - both, or neither', replied, null);

held({ ok: true, data: { ok: true, snapshot: 'guard-bind', deadline: 2200 } });

check('the arm answer arrives and the operation runs', ran, 1);
check('and only then does the reply go out', (replied !== null) ? true : false, true);
check('carrying the armed guard', replied.guard.armed, true);
check('and the operation own reply', replied.bound, 3);

held({ ok: true, data: { ok: true, snapshot: 'guard-again', deadline: 2300 } });

check('a caller that answers twice is answered once - a deferred request replies once', ran, 1);
check('and the reply is the first one', replied.guard.snapshot, 'guard-bind');

// ------------------------------------------- the deferred path, the refusals

fresh();
held = null;
replied = null;

wrap.withGuardAsync('arm', 'bind', work, holding, (value) => {
	replied = value;

	return true;
});

held({ ok: true, data: { ok: false, reason: ALREADY } });

check('a live guard refuses the deferred path too', replied.ok, false);
check('in the same words', replied.reason, ALREADY);
check('and the operation did not run', ran, 0);

fresh();
held = null;
replied = null;

wrap.withGuardAsync('guard-bind', 'bind', work, holding, (value) => {
	replied = value;

	return true;
});

check('a snapshot id on the deferred path asks what is armed', heldMethod, 'guard_status');

held({ ok: true, data: { armed: true, snapshot: 'guard-bind', deadline: 2400 } });

check('the join lands', replied.guard.joined, true);
check('and the operation ran under it', ran, 1);

fresh();
replied = null;

wrap.withGuardAsync('off', 'bind', work, holding, (value) => {
	replied = value;

	return true;
});

check('a deliberate off replies without asking anybody', (replied !== null) ? true : false, true);
check('having run the operation', ran, 1);
check('with the guard reported unarmed', replied.guard.armed, false);

// ------------------------------------- the deferred path, production wiring

fresh();
armSeen = null;
replied = null;

wrap.withGuardAsync('arm', 'pool_create', work, null, (value) => {
	replied = value;

	return true;
});

check('the default deferred caller IS bm.api.ubus.callAsync', armSeen.reason, 'pool_create');
check('the operation ran', ran, 1);
check('and the reply carries the guard the agent armed', replied.guard.snapshot, 'guard-pool_create');

// A stopped agent, on the deferred path, AS THE FAKE MODELS IT: its `defer`
// invokes the callback with the status (`packages/ci/fakes/ubus.uc:777`). A
// router does not - see the header's (2) - so this case proves the fake's
// ordering only, and the `answers only by returning` section below is the one
// that proves the router's.
busFake.dropObject('bm.agent');

fresh();
replied = null;

wrap.withGuardAsync('arm', 'bind', work, null, (value) => {
	replied = value;

	return true;
});

check('row 9 on the deferred path: the write still lands', ran, 1);
check('row 9 on the deferred path: unguarded', replied.guard.armed, false);
check('and the reply still goes out', replied.ok, true);

// --------------------------------------------------------- and it is logged

// An unguarded run that was MEANT to be guarded says so, once, where an
// operator looking at a router that undid nothing will find it - the console
// half of `openwrt/main/agent/jobs.ts:126-128`, which puts the same fact on
// the job as a warning. A run that was never meant to be guarded says nothing:
// `bmctl … --no-guard` is not an incident.

fresh();
log.capture();

wrap.withGuard('off', 'bind', work, recorder);

check('a deliberate off is not an incident and writes no log line',
	log.count(/running unguarded/), 0);

log.capture();

wrap.withGuard('arm', 'bind', work, null);

check('A GUARD THAT COULD NOT BE ARMED IS ONE, and is written down',
	log.count(/running unguarded/), 1);


// ------------------------------------------ row 9, the column that was missing
//
// Row 9's "caller sends" column is `any`, and until this ran only `'arm'` had
// ever been sent through it. A caller that names a snapshot id is the shape
// module 3.7.0's arm-then-work-then-confirm job sends to every verb on §5.2's
// arming list, and on a router whose agent has died between the arm and the
// work it must still WRITE: refusing there is the brick `openwrt/main/agent/jobs.ts:121-128`
// exists to prevent, not a safety measure.

fresh();
statusReply = { ok: false, status: 4, reason: 'no such object on the bus' };

let j1 = wrap.withGuard('guard-bind', 'bind', work, recorder);

check('row 9, join: a stopped agent does not refuse a caller that named a snapshot', j1.ok, true);
check('row 9, join: THE WRITE STILL LANDS', ran, 1);
check('row 9, join: unguarded, because there is no guard to join', j1.guard.armed, false);
check('row 9, join: and told why', j1.guard.reason,
	'bm.agent did not answer guard_status: no such object on the bus');

fresh();
replied = null;

wrap.withGuardAsync('guard-bind', 'bind', work, holding, (value) => {
	replied = value;

	return true;
});

held({ ok: false, status: 4, reason: 'no such object on the bus' });

check('row 9, join, on the deferred door: the write lands there too', ran, 1);
check('row 9, join, on the deferred door: unguarded', replied.guard.armed, false);

// ------------------------------- a caller that answers only by returning [D47]
//
// The shape the C produces and the fake cannot: `ubus_lookup_id` fails,
// `uc_ubus_defer` `err_return`s (`ucode-src/lib/ubus.c:1017-1021`, `:26`) - no
// raise, no callback - and `api/ubus.callAsync` reports it in its return value
// alone (`packages/bm-agent/files/usr/share/ucode/bm/api/ubus.uc:592-600`). A
// `withGuardAsync` that waited on the callback would never reply, and the
// handler has ALREADY deferred its request: its caller would get
// UBUS_STATUS_TIMEOUT and the write would never happen. Every daemon verb on
// §5.2's arming list, on any router with `bm-agent` stopped.

function silent(object, method, args, cb) {
	push(asked, { object: object, method: method, args: args });

	return { ok: false, status: 4, reason: 'no such object on the bus' };
}

fresh();
replied = null;

wrap.withGuardAsync('arm', 'bind', work, silent, (value) => {
	replied = value;

	return true;
});

check('a bus that answers only by returning is still an answer - the write lands', ran, 1);
check('AND THE DEFERRED REQUEST IS REPLIED TO, which is the whole of O35',
	(replied !== null) ? true : false, true);
check('unguarded, with the status the bus gave', replied.guard.reason,
	'bm.agent did not answer guard_arm: no such object on the bus');
check('and the reply is ok, because nothing about the write failed', replied.ok, true);

fresh();
replied = null;

wrap.withGuardAsync('guard-bind', 'bind', work, silent, (value) => {
	replied = value;

	return true;
});

check('the join door has the same door - it asked guard_status', askedAt(0).method, 'guard_status');
check('and replied rather than leaving the request to time out',
	(replied !== null) ? true : false, true);
check('having run the write', ran, 1);

// A caller that answers BOTH ways is answered once: the latch, from the other
// side. `api/ubus.callAsync`'s own refusals do exactly this - they invoke the
// callback and then return `{ok:false}` as bookkeeping
// (`packages/bm-agent/files/usr/share/ucode/bm/api/ubus.uc:570-588`).
function both(object, method, args, cb) {
	cb({ ok: true, data: { ok: true, snapshot: 'guard-first', deadline: 3100 } });

	return { ok: false, status: 2, reason: 'invalid argument' };
}

fresh();
replied = null;

wrap.withGuardAsync('arm', 'bind', work, both, (value) => {
	replied = value;

	return true;
});

check('a caller that answers and then returns a failure is answered once', ran, 1);
check('on the answer it gave, not the bookkeeping it returned', replied.guard.snapshot, 'guard-first');

// --------------------------------------- guard as a boolean - bm.agent own verbs
//
// §5.2's arming list ends "`bm.agent` `config_restore`, `update_apply`/
// `update_rollback` (their existing `guard:bool` keeps its meaning)", and the
// bool is real: `agent.uc:205` publishes `update_apply` as
// `method({ dry_run: false, guard: true, timeout: 0 }, …)`, so ubus hands the
// handler a boolean and `:210` normalises it to one. Read as "not a string, so
// nothing was sent", `guard:true` runs UNGUARDED under the `off` default and
// `guard:false` ARMS under the `auto` default - both the caller's own opposite.

fresh();
armReply = { ok: true, data: { ok: true, snapshot: 'guard-update', deadline: 3200 } };

let b1 = wrap.withGuard(true, 'update', work, recorder);

check('guard true is the arm row, whatever the policy says', askedAt(0).method, 'guard_arm');
check('and the operation runs under the guard it armed', b1.guard.armed, true);

seed.set(PKG, 'main', 'guard', 'auto');

fresh();

let b2 = wrap.withGuard(false, 'update', work, recorder);

check('guard false is the off row, EVEN UNDER AUTO - a caller that said no is not overruled',
	length(asked), 0);
check('the operation still runs', ran, 1);
check('unguarded, and with nothing to warn about', exists(b2.guard, 'reason'), false);

seed.set(PKG, 'main', 'guard', 'off');

// ------------------------------------------------- the keywords, past the case
//
// `policy()` folds case on the uci value; `route()` folding only spacing read
// `guard:'OFF'` as a snapshot id and REFUSED the write as a mismatch. A
// snapshot id keeps its own case, because `arm()` builds it out of the
// caller's verb name (`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/guard.uc:243`).

fresh();

let k1 = wrap.withGuard('OFF', 'bind', work, recorder);

check('a shouted off is still off, not a snapshot called OFF', length(asked), 0);
check('so the write runs', ran, 1);
check('unguarded and deliberately', exists(k1.guard, 'reason'), false);

fresh();
armReply = { ok: true, data: { ok: true, snapshot: 'guard-bind', deadline: 3300 } };

let k2 = wrap.withGuard(' ARM ', 'bind', work, recorder);

check('a padded, shouted arm is still an arm', askedAt(0).method, 'guard_arm');
check('and arms', k2.guard.armed, true);

fresh();

wrap.withGuard('arm', '   ', work, recorder);

check('a reason that is only spaces is not a reason', askedAt(0).args.reason, 'guard');

// -------------------------------------------- a refusal is not an unguarded run
//
// The two shapes must not be the same. A surface reads `guard:{armed:false,
// reason}` as "your change went through without a net" - which for a call that
// NEVER RAN is a warning about something that did not happen. `ok:false` and
// the top-level `reason` are the whole of a refusal; rows 1 and 6 are the
// shape its guard record borrows.

fresh();
armReply = { ok: true, data: { ok: false, reason: ALREADY } };

let f1 = wrap.withGuard('arm', 'bind', work, recorder);

check('a refused arm says so at the top level', f1.reason, ALREADY);
check('and its guard record carries NO reason - it never ran, it did not run loose',
	exists(f1.guard, 'reason'), false);
check('the operation really did not run', ran, 0);

fresh();
statusReply = { ok: true, data: { armed: true, snapshot: 'guard-somebody_else', deadline: 3400 } };

let f2 = wrap.withGuard('guard-bind', 'bind', work, recorder);

check('a refused join says guard-mismatch at the top level', f2.reason, 'guard-mismatch');
check('and its guard record carries no reason either', exists(f2.guard, 'reason'), false);

// ------------------------------------------- what bm.agent might answer instead
//
// The bus said ok and the body is not a record. Both branches answered
// `guard:{armed:true}` under mutation with every assertion still green - a
// countdown on a surface for a guard that does not exist and will restore
// nothing.

fresh();
armReply = { ok: true, data: 'nonsense' };

let m1 = wrap.withGuard('arm', 'bind', work, recorder);

check('an arm answer that is not a record is not an armed guard', m1.guard.armed, false);
check('it is said out loud', m1.guard.reason, 'bm.agent answered guard_arm with no record');
check('and the write still lands', ran, 1);

fresh();
statusReply = { ok: true, data: 7 };

let m2 = wrap.withGuard('guard-bind', 'bind', work, recorder);

check('a status answer that is not a record is not a joined guard', m2.guard.armed, false);
check('it is said out loud too', m2.guard.reason, 'bm.agent answered guard_status with no record');
check('and that write lands as well', ran, 1);

// ------------------------------------------- the strict compares, on purpose [D40]
//
// ucode's `==` is the loose one, so `1` and `true` are equal to it. Every
// `!== true` in this file is holding a boolean the agent sent; a truthy int
// from a reworded `bm/guard.uc` must not read as a real verdict.

fresh();
armReply = { ok: 1, data: { ok: true, snapshot: 'guard-bind', deadline: 3500 } };

let t1 = wrap.withGuard('arm', 'bind', work, recorder);

check('a bus status of int 1 is not the boolean true', t1.guard.armed, false);
check('so it is reported as an agent that did not answer',
	(match(t1.guard.reason, /did not answer guard_arm/)) ? true : false, true);

fresh();
armReply = { ok: true, data: { ok: 1, snapshot: 'guard-bind', deadline: 3500 } };

let t2 = wrap.withGuard('arm', 'bind', work, recorder);

check('an agent verdict of int 1 is not the boolean true either', t2.guard.armed, false);

fresh();
statusReply = { ok: true, data: { armed: 1, snapshot: 'guard-bind', deadline: 3600 } };

let t3 = wrap.withGuard('guard-bind', 'bind', work, recorder);

check('an armed of int 1 does not become a guard to join', t3.reason, 'guard-mismatch');

fresh();
statusReply = { ok: true, data: { armed: true, snapshot: 0, deadline: 3600 } };

let t4 = wrap.withGuard('0', 'bind', work, recorder);

check('and the string 0 does not join a snapshot that is the int 0', t4.reason, 'guard-mismatch');
check('nor does that write run under a guard that is not the one named', ran, 0);


// ------------------------------- a done() that raises, and the fence for it
//
// Two of the three roads into the caller's `done` are this file's own code
// rather than a bus callback - the `catch` in `askedAsync` and its
// return-value road - and neither had a try until a T30 critic said so. On the
// deferred path a raising `done` took the daemon's uloop with it.

let raisingDone = function(value) { die('the done() callback fell over'); };

let boom = wrap.withGuardAsync('off', 'a reason', () => ({ ok: true }), null, raisingDone);

// `null`, not a reply: there is nothing this layer could answer on the
// caller's behalf that the caller did not write. What matters is that the
// probe reaches the next line at all.
check('A RAISING done() DOES NOT CROSS THE BOUNDARY on the off road', boom, null);

let boomAsync = wrap.withGuardAsync('arm', 'a reason',
	() => ({ ok: true }),
	function(obj, method, args, cb) { return { ok: false, reason: 'no such object' }; },
	raisingDone);

check('nor on the road where the CALL ITSELF refused and no callback ever fired',
	boomAsync, true);
check('and it says the request is now unanswered',
	match(log.find(/done\(\) callback raised/), /now unanswered/) ? true : false, true);

report();
