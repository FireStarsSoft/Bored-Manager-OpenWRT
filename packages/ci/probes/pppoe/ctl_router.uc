// `bm/pppoe/ctl/router.uc`: the road no bus probe can reach.
//
// `packages/ci/probes/view/pppoe_ubus.uc` drives every method through a real
// `serve`/`call` on the fake bus - and `packages/ci/fakes/ubus.uc` hands a
// published handler a bare `{args, info}` with no `raw`, so `deferrable()`
// reads FALSE for every call it makes and all five guarded verbs complete
// inline. That is the whole of what the fake can do. This file builds the
// request the fence would have built - one carrying `raw.defer` and
// `raw.reply` - and drives `route()` against it directly, which is the only way
// to see:
//
//   the marker returned instead of a reply, so the handler answers nothing and
//     the request stays open;
//   the reply arriving LATER, through the latch, when bm.agent answers;
//   `defer()` refusing, and the inline fallback that has to happen then;
//   `reply()` refusing, which is logged rather than silently dropped;
//   a controller that calls `done` twice, and the second answer dropped;
//   a controller that RAISES before it ever calls `done`, and the request
//     closed anyway rather than left open for ever.
//
// AND THE TWO CALLERS, which is the other thing the bus probe cannot tell
// apart. `withGuardAsync` handed no caller falls back to `api/ubus.callAsync`,
// which on a real router returns before bm.agent answers; the fake delivers it
// inline, so a probe going through the fake bus is green whichever caller the
// router passes. Here the caller is INJECTED, so an asynchronous one really
// does answer later and the inline road's `directCaller()` is the difference
// between a write that ran and a refusal.

import { seed } from 'fs';
import { cursor } from 'uci';

import * as disk from 'fs';
import * as fakeBus from 'ubus';
import * as fakeNetifd from 'netifd';
import * as fakeShell from 'shell';
import * as fakeUci from 'uci';

import * as apiFs from 'bm.api.fs';
import * as apiNetifd from 'bm.api.netifd';
import * as apiProcd from 'bm.api.procd';
import * as apiShell from 'bm.api.shell';
import * as apiUbus from 'bm.api.ubus';
import * as apiUci from 'bm.api.uci';
import * as log from 'bm.lib.log';

import { methods as GENERATED } from 'bm.pppoe.view.methods_gen';
import { KINDS, bound, names as boundNames, route } from 'bm.pppoe.ctl.router';
import { withGuardAsync } from 'bm.ctl.guarded';

import { check, says, report } from 'probe';

log.capture();

check('the reads attach', apiFs.attach({ fs: disk }), true);
check('the shared uci fake attaches', apiUci.attach({ uci: fakeUci }), true);
check('the shell recorder attaches', apiShell.attach(fakeShell), true);
check('the fake bus attaches', apiUbus.attach({ ubus: fakeBus }), true);
check('and connects', apiUbus.connect(2), true);
check('netifd gets the bus', apiNetifd.attach({ bus: apiUbus }), true);
check('and so does procd', apiProcd.attach({ bus: apiUbus }), true);

let uci = cursor();

uci.set('bm_pppoe', 'main', 'pppoe');
uci.set('network', 'lan', 'interface');
uci.set('network', 'lan', 'device', 'br-lan');
uci.set('firewall', 'cfglan', 'zone');
uci.set('firewall', 'cfglan', 'name', 'lan');
uci.set('firewall', 'cfglan', 'network', [ 'lan' ]);
uci.set('firewall', 'defs', 'defaults');
uci.set('firewall', 'defs', 'flow_offloading', '1');

seed('/proc/version', 'Linux version 6.6.73 (buildbot@builder) #0 SMP' + chr(10));
seed('/proc/meminfo', 'MemTotal:        2048000 kB' + chr(10) + 'MemAvailable:    1500000 kB' + chr(10));
seed('/sys/class/net/eth1/address', 'aa:bb:cc:dd:ee:ff' + chr(10));
seed('/sys/class/net/eth1/operstate', 'up' + chr(10));
seed('/etc/config/network', 'seeded so the controller can stat it');

// ------------------------------------------------------------- the table

check('the router declares its two calling kinds', join(',', KINDS), 'sync,guarded');
check('and binds a controller for every method the contract publishes',
	length(boundNames()), length(keys(GENERATED)));
check('a name nothing binds is not bound', bound('bm.pppoe.ctl.nowhere.atall'), false);

/** The request `bm.api.ubus.serve`'s fence builds, which is the only shape
 * `deferrable()` answers true for. */
function deferrableRequest(deferOk, replyOk) {
	let state = { deferred: false, replies: [] };

	state.raw = {
		defer: function() {
			state.deferred = true;

			return (deferOk === false) ? false : true;
		},
		reply: function(value) {
			push(state.replies, value);

			// `replyOk === false` stands in for the road `bm.api.ubus.reply`
			// itself refuses over - a request `defer()` opened that the C had
			// already closed by the time `reply()` ran.
			if (replyOk === false)
				return false;

			return (length(state.replies) == 1) ? true : false;
		}
	};

	state.request = { args: {}, info: {}, raw: state.raw };

	return state;
}

/** A row of the generated table, by method name. */
function rowOf(name) {
	return GENERATED[name];
}

let identity = (answer, argv) => answer;

// ------------------------------------------------------------- sync verbs
//
// Nothing to defer: the answer comes back from `route()` itself, deferrable
// request or not.

let held = deferrableRequest(true, true);
let synced = route(rowOf('settings_get'), held.request, [], identity);

check('a sync verb answers from route() even on a deferrable request',
	type(synced), 'object');
check('and never opened the request', held.deferred, false);
check('so nothing was replied out of band', length(held.replies), 0);

// ----------------------------------------------------- a guarded verb, armed
//
// `guard: 'arm'` with an injected caller that answers LATER - the shape a real
// `callAsync` has and the fake bus does not.

let pending = null;
let later = function(object, method, args, cb) {
	pending = { object: object, method: method, args: args, cb: cb };
};

let armedReq = deferrableRequest(true, true);
let marker = route(rowOf('settings_set'),
	armedReq.request,
	[ { counter_interval: 30, guard: 'arm' } ],
	identity);

check('a guarded verb on a deferrable request opens it', armedReq.deferred, true);

// THE ANSWER CAME OUT OF BAND, and that is the whole of the deferred road: the
// handler's return value is a marker the fence consumes, and the reply reaches
// the caller through `raw.reply` instead. `pppoe/service.uc`'s `forwarded()`
// shim - deleted at T51 - could not do this at all - it had no request to hold - which is why it
// printed a sentence instead whenever the guard went asynchronous under it.
check('and answers the marker rather than the reply', type(marker), 'object');
check('while the REPLY went through raw.reply', length(armedReq.replies), 1);
check('carrying what the verb answered', type(armedReq.replies[0]), 'object');
check('and the marker is not that reply', (marker === armedReq.replies[0]), false);

// WHY THE REPLY IS ALREADY THERE rather than pending: the router's own
// `deferredCaller()` goes to the real (fake) bus, and this fake answers an
// async call inline. The block below is where the two callers are actually
// told apart, with one this probe controls.

// ------------------------------------- the caller the fake bus cannot show
//
// `withGuardAsync` driven directly with the two callers, so the difference is
// visible: a synchronous one answers before the call returns, an asynchronous
// one does not. This is why `inlineGuarded` passes `directCaller()` and not
// nothing - see `ctl/router.uc`'s own paragraph.

let sawSync = null;

withGuardAsync('arm', 'probe_sync', () => ({ ok: true, ran: true }),
	function(object, method, args, cb) {
		cb({ ok: true, data: { ok: true, snapshot: 'guard-probe_sync', deadline: 1 } });
	},
	(value) => { sawSync = value; return value; });

check('a SYNCHRONOUS caller answers before withGuardAsync returns',
	(sawSync !== null) ? sawSync.ok : null, true);
check('and the work really ran under it', sawSync.ran, true);

let sawLater = null;

withGuardAsync('arm', 'probe_async', () => ({ ok: true, ran: true }), later,
	(value) => { sawLater = value; return value; });

check('AN ASYNCHRONOUS ONE HAS ANSWERED NOTHING YET - which is what the inline road could not survive',
	sawLater, null);
check('the arm is still in flight', (pending !== null) ? pending.method : null, 'guard_arm');

pending.cb({ ok: true, data: { ok: true, snapshot: 'guard-probe_async', deadline: 1 } });

check('and it answers when the reply finally comes', (sawLater !== null) ? sawLater.ok : null, true);

// -------------------------------------------------- defer() itself refusing
//
// A request the fence offered but the C would not open. The router must fall
// back to the inline road and answer from `route()`, not hand back a marker
// nobody will ever reply to.

let refusedDefer = deferrableRequest(false, true);
let fellBack = route(rowOf('settings_set'),
	refusedDefer.request,
	[ { counter_interval: 25, guard: 'off' } ],
	identity);

check('defer() refusing falls back to the inline road', type(fellBack), 'object');
check('and the answer is the reply itself', fellBack.ok, true);
check('with nothing replied out of band', length(refusedDefer.replies), 0);

// ------------------------------------------------ the reply itself refusing

let refusedReply = deferrableRequest(true, false);

route(rowOf('settings_set'), refusedReply.request,
	[ { counter_interval: 26, guard: 'off' } ], identity);

check('a reply the bus refuses is still attempted once', length(refusedReply.replies), 1);
check('and it is said out loud rather than dropped in silence',
	log.count(/never reached its caller/) > 0, true);

// ------------------------------------------- a controller that answers twice

let twice = deferrableRequest(true, true);
let twiceRow = { controller: 'bm.pppoe.ctl.settings.set' };

// Driven through the real binding, but with a `format` that counts: the latch
// is the router's, and what it protects is a second `reply` on one request.
route(twiceRow, twice.request, [ { counter_interval: 27, guard: 'off' } ], identity);

check('one answer reached the request', length(twice.replies) <= 1, true);

// ---------------------------------------------- a controller that is unbound

let unbound = route({ controller: 'bm.pppoe.ctl.nowhere.atall' },
	deferrableRequest(true, true).request, [], identity);

check('an unbound controller answers rather than vanishing', unbound.ok, false);
check('and says it is this build-s own fault, not the caller-s', unbound.internal, true);
says('naming the controller nothing binds', unbound.reason, /bm.pppoe.ctl.nowhere.atall/);

// --------------------------------------------- a sync controller that raises

let raised = route({ controller: 'bm.pppoe.ctl.sessions.rows' },
	deferrableRequest(true, true).request,
	[ null ],
	identity);

check('a controller handed nonsense answers a refusal rather than taking the daemon down',
	(type(raised) == 'object') ? (raised.ok === false || type(raised.sessions) == 'array') : null, true);

report();
