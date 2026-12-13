// §4.7, against `packages/ci/fakes/ubus.uc` - one in-memory ubusd shared by
// every connection in the process, the way a router's is.
//
// WHAT THIS PROBE IS NOT EVIDENCE FOR. `bm/api/ubus.uc`'s header lists the
// four things the fake cannot model; the two that shape this file are:
//
//   1. THERE IS NO uloop. "The loop survives a throwing handler" is asserted
//      here as "the exception never left the wrapper, the caller was answered,
//      and the NEXT call was answered too". That this is what keeps a real
//      daemon alive rests on `ucode-src/lib/ubus.c:1629-1633` (`default:` ->
//      `uc_ubus_vm_handle_exception`) and `:604-624` (`uloop_end()`), read and
//      quoted in that header, not on anything below.
//
//   2. THE FAKE'S REQUEST HAS NO REPLY CHANNEL. `fakes/ubus.uc`'s dispatcher
//      calls a method with `{args, info}` and nothing else, while a router
//      hands a handler a `ubus.request` RESOURCE carrying `reply()`, `defer()`
//      and four more (`request_fns`, `ubus.c:2578-2585`). So the deferred
//      block below has its handler add exactly those two, transcribed from
//      `uc_ubus_request_reply` (`:1110-1142`, including the "Reply has already
//      been sent" refusal at `:1125-1126`) and `uc_ubus_request_defer`
//      (`:1145-1155`, `callctx->deferred = true` at `:1153`). Everything else
//      about the deferred path - that the marker is consumed, that the wrapper
//      returns NOTHING, that the request is therefore left open - is asserted
//      through the fake bus for real.
//
// A `null` REPLY WITH THE ERROR SLOT CLEAR is the third. `doCall` in the fake
// answers a reply only for a method that returned an object, so "the empty
// reply that is a success" is unreachable through it; the block near the end
// attaches a two-function bus of this file's own, which is what `attach()`
// exists for (§4's fourth convention), and drives that one branch through it.
// The same trick reaches `has()`'s NOT_FOUND branch and the REASON fallback.
//
//   3. THE FAKE SEVERS THE BUS, NEVER A HANDLE. `lose()`/`restore()` are
//      module-level flags, so a connection handle taken before `lose()` works
//      again after `restore()`. Nothing below is therefore evidence that a
//      lost connection is RE-OPENED - only that `noteLost` latched, that every
//      surface answers the loss, and that the next call was answered. The
//      stale-handle assertions in that block test THIS FILE'S epoch guard, not
//      libubus.
//
//   4. `callAsync`'s OWN `noteLost` IS UNREACHABLE HERE. The fake's `defer`
//      invokes the reply callback synchronously, so the surrounding `failedOn`
//      latches the loss first and `wrapped`'s status-10 branch is never the
//      frame that notices. On a router the deferred reply lands long after
//      `failedOn` returned, and for a daemon that only calls `callAsync` that
//      branch is the ONLY route to `onLost`.

import * as api from 'bm.api.ubus';
import * as fake from 'ubus';
import * as log from 'bm.lib.log';

import { check, says, report } from 'probe';

log.capture();

check('the module attaches', api.attach({ ubus: fake }), true);
check('a module with no connect() is refused', api.attach({ ubus: { nope: 1 } }), false);
check('and so is a bare call', api.attach(null), false);
check('the connection is made', api.connect(2), true);
check('and it is one connection', api.stats().connections, 1);

// ------------------------------------------------------- foreign objects
//
// netifd, procd and rpcd, in miniature: objects this daemon did not publish
// and does not fence. `slow` and `denied` return a bare status code, which is
// how a method fails on the router - `uc_ubus_handle_reply_common` reads an
// in-range integer as the status (`ubus.c:1604-1611`) and `bus.error(true)`
// then carries it. It is also the only way to reach status 7 here: the fake
// has no clock, so a real timeout cannot be waited for.

let bus = fake.connect();

// COUNTED, because "refused with status 2" and "refused BEFORE the handler
// ran" are different claims and only the second one is what §4.7 rests on.
// The C refuses the whole call in `uc_ubus_object_call_args` and
// `uc_ubus_object_call_cb` returns that status at `ubus.c:1660-1663`, before
// `uc_ubus_handle_reply_common` is reached at `:1671`; the fake does the same
// (`fakes/ubus.uc:421-427` ahead of `:430`). Without a counter a fake that ran
// the handler first and threw its answer away would pass every assertion here.
let typedRan = 0;

let foreign = bus.publish('probe.foreign', {
	typed: { args: { n: 0 }, call: (req) => { typedRan++; return { n: req.args.n }; } },
	empty: { args: {}, call: () => ({}) },
	slow: { args: {}, call: () => 7 },
	denied: { args: {}, call: () => 6 }
});

check('the foreign object is on the bus', (foreign !== null), true);

// ------------------------------------------------------------- the statuses

check('an undeclared key is status 2',
	api.call('probe.foreign', 'typed', { nope: 1 }).status, 2);
check('AND THE HANDLER NEVER RAN - the whole call is refused before it', typedRan, 0);
says('and says which kind of refusal that is',
	api.call('probe.foreign', 'typed', { nope: 1 }).reason, /a key the method does not declare/);
check('a value of the wrong type is 2 as well',
	api.call('probe.foreign', 'typed', { n: 'seven' }).status, 2);
check('an object nobody published is status 4',
	api.call('probe.nowhere', 'typed', {}).status, 4);
check('a method the object does not have is status 3',
	api.call('probe.foreign', 'nope', {}).status, 3);
check('a timeout is status 7', api.call('probe.foreign', 'slow', {}).status, 7);
says('and reads as one', api.call('probe.foreign', 'slow', {}).reason, /timed out/);
check('permission denied is status 6', api.call('probe.foreign', 'denied', {}).status, 6);
// Public status names must match wire results, even when internal callers
// currently propagate those values without referring to these exports.
check('the public missing-method constant matches a missing-method reply',
	api.call('probe.foreign', 'nope', {}).status, api.STATUS_METHOD_NOT_FOUND);
check('the public timeout constant matches a timeout reply',
	api.call('probe.foreign', 'slow', {}).status, api.STATUS_TIMEOUT);
check('the public permission constant matches a denied reply',
	api.call('probe.foreign', 'denied', {}).status, api.STATUS_PERMISSION_DENIED);
check('a refusal is never ok', api.call('probe.foreign', 'slow', {}).ok, false);

check('a call that worked is ok', api.call('probe.foreign', 'typed', { n: 5 }).ok, true);
check('and carries the reply as data', api.call('probe.foreign', 'typed', { n: 5 }).data.n, 5);
check('error() reads the last refusal back', api.call('probe.foreign', 'slow', {}) && api.error().status, 7);
check('and a call that worked clears it',
	api.call('probe.foreign', 'typed', { n: 1 }) && api.error(), null);

// --------------------------------------------------------------------- has

check('has() finds a published object', api.has('probe.foreign'), true);
check('and answers false, not null, for one nobody published', api.has('probe.nowhere'), false);

// ------------------------------------------------------ serve, and the fence

let seenSession = null;
let pending = null;
let deferredCalled = false;
let replied = null;

// Held in a variable rather than passed inline, so the assertion that `serve`
// COPIES the template before adding the session key has something to read.
let probeMethods = {
	echo: {
		args: { text: '' },
		call: (req) => ({ ok: true, text: req.args.text })
	},

	// NOTE WHAT IS *NOT* HERE: `ubus_rpc_session`. A method table handed to
	// `serve` declares the arguments the method has and nothing else; the
	// session key is `serve`'s to add, and this file asserts that rather than
	// spelling the workaround into its own fixture. The first version of this
	// probe declared it here, and that made the blocker below invisible.
	peek: {
		args: { text: '' },
		call: function(req) {
			seenSession = exists(req.args, 'ubus_rpc_session');

			return { ok: true, text: req.args.text };
		}
	},

	boom: {
		args: {},
		call: () => die('the handler exploded')
	},

	mute: {
		args: {},
		call: () => 'a string is not a reply'
	},

	// The two halves of the deferred marker test that are NOT the marker: a
	// reply that merely carries a `deferred` key must be sent, whatever its
	// value, because only the identity `=== true` consumes a request.
	notdeferred: {
		args: {},
		call: () => ({ ok: true, deferred: false, n: 1 })
	},

	truthy: {
		args: {},
		call: () => ({ ok: true, deferred: 1 })
	},

	slow: {
		args: {},
		// The request the router hands a handler, built here because the fake
		// hands one with `{args, info}` only - see this file's header for the
		// two C functions these are transcribed from.
		call: function(req) {
			pending = {
				args: req.args,
				info: req.info,

				defer: function() {
					deferredCalled = true;

					return true;
				},

				reply: function(value) {
					if (replied !== null)
						return null;

					replied = value;

					return true;
				}
			};

			return api.defer(pending);
		}
	}
};

let served = api.serve('bm.probe', probeMethods);

check('the object is published', (served !== null), true);
check('a second serve of a name already taken is null',
	api.serve('bm.probe', { echo: { args: {}, call: () => ({}) } }), null);
says('and says why a runtime should retry rather than exit',
	log.find(/ubus.serve\(bm.probe\) was refused/), /already holding the name/);
check('a method with no call function is refused before anything is published',
	api.serve('bm.probe.bad', { broken: { args: {} } }), null);
check('a name that is not a string is refused', api.serve(42, {}), null);
check('and a method table that is not an object', api.serve('bm.probe.bad', 'nope'), null);
says('both saying which of the two was wrong',
	log.find(/ubus.serve refused/), /a name is a string and a method table is an object/);

api.resetStats();

check('an ordinary call is answered', api.call('bm.probe', 'echo', { text: 'hello' }).data.text, 'hello');
check('and the fence counted it', api.stats().served, 1);

// THE LuCI CALL. `luci-base`'s dispatcher appends the session id to every
// forwarded call (`luci-src/modules/luci-base/ucode/controller/admin/index.uc:65`) and ucode's publish has
// none of rpcd's exemption for it (`rpcd-src/ucode.c:319-321` vs
// `ubus.c:1489-1491`), so a method whose template does not declare the key is
// refused whole - status 2, before the handler runs. The fake models that
// policy check (`fakes/ubus.uc:421-427`), which is why this is provable here.
// `peek` above declares `text` and nothing else: `serve` declares the session.

check('A CALL CARRYING ubus_rpc_session IS ANSWERED, not refused with status 2',
	api.call('bm.probe', 'peek', { ubus_rpc_session: 'sid', text: 'kept' }).ok, true);
check('the handler is handed the session-stripped args',
	api.call('bm.probe', 'peek', { ubus_rpc_session: 'sid', text: 'kept' }).data.text, 'kept');
check('AND NEVER SEES ubus_rpc_session ITSELF', seenSession, false);
check('a method that declared NO arguments at all takes it too',
	api.call('bm.probe', 'notdeferred', { ubus_rpc_session: 'sid' }).ok, true);
check('and the caller\'s own table was not edited on the way past - serve copies it',
	exists(probeMethods.peek.args, 'ubus_rpc_session'), false);

// The whole reason this file exists.

let boom = api.call('bm.probe', 'boom', {});

check('a throwing handler still answers the caller', boom.ok, true);
check('with a refusal', boom.data.ok, false);
check('MARKED internal', boom.data.internal, true);
says('naming where the exception went', boom.data.reason, /logread/);
check('and the exception was logged', log.count(/bm.probe.boom raised/), 1);
check('THE NEXT CALL IS STILL ANSWERED - nothing left the wrapper',
	api.call('bm.probe', 'echo', { text: 'still here' }).data.text, 'still here');

let mute = api.call('bm.probe', 'mute', {});

check('a handler that answers something that is not an object is internal too',
	mute.data.internal, true);
check('and that is logged as well', log.count(/bm.probe.mute answered string/), 1);

// --------------------------------------------------- defer, and reply later

let opened = api.call('bm.probe', 'slow', {});

check('the handler deferred through request.defer()', deferredCalled, true);
check('AND THE WRAPPER RETURNED NOTHING - the request is left open, not answered',
	opened.ok, false);
check('which the fake reports as NO_DATA, its stand-in for a request the C keeps',
	opened.status, 5);
check('nothing has been replied yet', replied, null);

let late = api.reply(pending, { ok: true, late: 1 });

check('the deferred reply lands', late.ok, true);
check('carrying the value', replied.late, 1);
check('and a second reply on the same request is refused',
	api.reply(pending, { ok: true, late: 2 }).ok, false);
says('naming the rule', api.reply(pending, {}).reason, /replied to once/);
check('the value the first reply left is untouched', replied.late, 1);

// The rcode argument: the ONE way a bm handler names a ubus status (see the
// api file's header). A negative one is refused here rather than passed on,
// because `code < 0` sets `more` in the C and leaves the request open
// (`ubus.c:1133-1134`).
let coded = null;
let codedReq = { reply: function(value, rc) { coded = rc; return true; } };

check('a reply may carry a status', api.reply(codedReq, {}, 6).ok, true);
check('AND IT REACHES THE REQUEST\'S OWN rcode', coded, 6);
check('a negative status is refused before the C can leave the request open',
	api.reply({ reply: () => true }, {}, -1).ok, false);
says('naming why', api.reply({ reply: () => true }, {}, -1).reason, /never negative/);
check('and so is one that is not a whole number',
	api.reply({ reply: () => true }, {}, 'six').ok, false);

check('defer() on something that is not a bus request is refused', api.defer({ a: 1 }), null);
check('and reply() on one says so rather than pretending',
	api.reply({ a: 1 }, {}).ok, false);

// A SCALAR IS REFUSED AND NOT RAISED THROUGH, which is §4's first convention
// at the one door a handler's own bookkeeping reaches. `rawOf` reads
// `request.reply` to tell the two request shapes apart, and a property read on
// an int or a string is "left-hand side expression is not an array or object"
// before any test in that function runs - so a handler that stored a job id
// where it meant to store its request got an exception out of `api/ubus`
// instead of the refusal below. `null`, `false`, `0` and `''` were always
// answered, by the loose `== null` (D40); every other non-carrier was not.
//
// The guard behind these names `object` and `resource` and never asks for
// `object` alone: a real request is a resource (`ucode-src/lib/ubus.c:1553`,
// `ucv_resource_create_ex(vm, "ubus.request", …)`) and every request in this
// probe is a plain object, so an object-only guard would be green in all of
// them and refuse every call on a router - the trap this file's own header
// spells out.
//
// WHY THE ANSWER IS FETCHED THROUGH `orRaise()` AND NOT CALLED INLINE. What
// these two assertions watch for is an exception, and an exception ends the
// probe: called inline, a regression here would print no `WRONG` line at all
// and `scripts/teeth.mjs` could not certify the assertion red (it would read
// `red-elsewhere`, `teeth.mjs:980`). Turning the exception into a value is
// what makes the failure something `check` can report and a teeth case can
// name.
function orRaise(fn) {
	try {
		return fn();
	}
	catch (e) {
		return 'RAISED OUT OF THE API LAYER: ' + e;
	}
}

check('defer() on an integer is refused rather than raised through',
	orRaise(() => api.defer(7)), null);
check('and reply() on a string answers a refusal rather than raising',
	orRaise(() => api.reply('a-job-id', { ok: true }).ok), false);

// The other side of `out.deferred === true`. Only the identity consumes a
// request; a reply that merely CARRIES the key must reach the caller, or a
// handler answering `{deferred:false}` would be finished NO_DATA by
// `ubus.c:1602-1612` while its data sat in a wrapper that returned nothing.

let carries = api.call('bm.probe', 'notdeferred', {});

check('A REPLY CARRYING deferred:false IS STILL SENT', carries.ok, true);
check('with its data intact', carries.data.n, 1);
check('and a truthy-but-not-true deferred is not consumed either',
	api.call('bm.probe', 'truthy', {}).data.deferred, 1);

// `request.defer()` that answers anything but `true` - the router's own
// `uc_ubus_request_defer` answers NULL, not false, when it has no request
// (`ubus.c:1150-1151`). Nothing may come back but null: a marker here would
// consume the wrapper's return with `deferred` still false.
check('a request whose defer() answers null gets NO marker',
	api.defer({ defer: () => null }), null);
says('and says the request has to be answered now',
	log.find(/ubus.defer: the request refused/), /must be answered now/);
check('one whose defer() raises is refused the same way',
	api.defer({ defer: () => die('no') }), null);

// ------------------------------------------------------------- callAsync [U2]

let settled = 0;
let answered = null;

api.callAsync('probe.foreign', 'typed', { n: 9 }, (answer) => { answered = answer; }, {
	settle: () => { settled++; }
});

check('the reply callback ran', answered.ok, true);
check('with the reply', answered.data.n, 9);
check('and settle() ran after it', settled, 1);

// A DIFFERENT METHOD ON PURPOSE. The log line names the method, and the
// callback above did NOT raise; asserting on `callAsync(typed)` here would
// count that one's line as evidence for this one and pass whichever callback
// the log came from. (Found by a teeth case that went green: `typed` for both
// made "the throw was logged" unfalsifiable.)
let thrown = null;

api.callAsync('probe.foreign', 'empty', {}, function(answer) {
	thrown = answer;
	die('the reply callback exploded');
}, { settle: () => { settled++; } });

check('a throwing reply callback still got its answer', thrown.ok, true);
check('THE THROW WAS LOGGED, not erased the way uc_vm_call would erase it',
	log.count(/callAsync\(empty\) reply callback raised/), 1);
check('and nothing was logged about the callback that did not raise',
	log.count(/callAsync\(typed\) reply callback raised/), 0);
check('SETTLE RAN ANYWAY - the busy latch is cleared', settled, 2);
check('and the process is still going',
	api.call('bm.probe', 'echo', { text: 'after' }).data.text, 'after');

// THE CASE THE BUSY LATCH IS ABOUT. `settle` is the caller's `finally`: the
// two above ride successful calls, and a latch that is only cleared when the
// call worked is a latch that stays set the first time one does not.
let failedAsync = null;

api.callAsync('probe.foreign', 'slow', {}, (answer) => { failedAsync = answer; },
	{ settle: () => { settled++; } });

check('a deferred call that failed reports the numeric status', failedAsync.status, 7);
check('and is not ok', failedAsync.ok, false);
check('AND SETTLE RAN ON THE FAILURE TOO', settled, 3);

// §4's fifth convention gives way to the C here: `"data", UC_OBJECT, OPTIONAL`
// (`ubus.c:863`) and `_args_get`'s `if (arg && type && t != type)` (`:115-116`)
// refuse a non-object outright, so coercing one to `{}` would turn a caller's
// bug into a successful call with NO arguments - a zero-argument write, for a
// mutating verb.
let badArgs = api.call('probe.foreign', 'typed', 'this is not an object');

check('a non-object args is REFUSED, not coerced to an empty one', badArgs.ok, false);
check('with the status the C would have given it', badArgs.status, 2);
says('and it is logged with the type that arrived',
	log.find(/ubus.call\(typed\) refused/), /args is string, not an object/);
check('an absent args is still an empty one', api.call('probe.foreign', 'empty').ok, true);
check('and so is an explicit null - the router cannot tell those apart',
	api.call('probe.foreign', 'empty', null).ok, true);
// D40's case, spelled out because `args == null` is the LOOSE comparison and
// this file's whole rule is that the loose one is blind: measured on the
// pinned build, `null == false` is false and `0 == false` is true, so a
// boolean args is refused and an absent one is not.
check('A BOOLEAN args IS REFUSED, not read as an absent one',
	api.call('probe.foreign', 'empty', false).status, 2);

// Seeded rather than null, so a callback that never ran reds the assertion
// below instead of raising on a null and taking the whole probe with it - a
// probe that dies proves that something is wrong, not what.
let asyncBad = { status: null };

api.callAsync('probe.foreign', 'typed', 42, (answer) => { asyncBad = answer; },
	{ settle: () => { settled++; } });

check('callAsync refuses one too', asyncBad.status, 2);
check('THROUGH THE CALLBACK, so a busy latch is still cleared', settled, 4);

// ------------------------------------------------------ listen, and event

let heard = [];

check('the listener registers', (api.listen('bm.uci.commit', (kind, data) => push(heard, kind + ':' + data.package)) !== null), true);
check('a listener needs a function', api.listen('bm.uci.commit', null), null);
check('the event goes out', api.event('bm.uci.commit', { package: 'network' }), true);
check('and arrives as (type, data)', heard[0], 'bm.uci.commit:network');
check('an event needs a type', api.event(null, {}), false);

api.listen('bm.probe.hot', () => die('the listener exploded'));

check('an event whose listener throws is still sent', api.event('bm.probe.hot', {}), true);
check('and the exception is logged rather than fatal',
	log.count(/listen\(bm.probe.hot\) callback raised/), 1);

// ------------------------------------------------ subscribe, notify, remove

let netifd = bus.publish('network.interface', {});
let service = bus.publish('service', {});

let notes = [];
let dropped = [];

let watch = api.subscribe('network.interface', (msg) => push(notes, msg), (id) => push(dropped, id));

check('the subscription is made', (watch !== null), true);
check('and patterns default to [object] so a new_obj_cb build can re-attach',
	watch.patterns[0], 'network.interface');
check('subscribing to an object nobody published is null, so the runtime retries',
	api.subscribe('probe.nowhere', () => null), null);
check('an object name that is not a string is refused', api.subscribe(42, () => null), null);

// `fenced()` hands the C a callable whatever it was given, so the binding's own
// `if (!notify_cb && !remove_cb)` guard (`ubus.c:2207-2208`) can never fire
// through this file. Without the check in `subscribe` this registers.
check('A SUBSCRIPTION WITH NO CALLBACKS AT ALL IS REFUSED HERE',
	api.subscribe('network.interface'), null);
says('because the C guard it would defeat cannot see through the fence',
	log.find(/ubus.subscribe\(network.interface\) refused/), /needs a notify or a remove callback/);
check('a remove callback alone is enough, as it is for the C',
	(api.subscribe('network.interface', null, () => null) !== null), true);
check('a listener pattern that is not a string is refused', api.listen(42, () => null), null);

netifd.notify('interface.update', { interface: 'wan', up: true });

check('the notify arrives as ONE object', notes[0].type, 'interface.update');
check('the API callback is a plain record, also checked against a real resource in rig/ubus-notify.uc', type(notes[0]), 'object');
check('carrying the data', notes[0].data.interface, 'wan');
check('and the info the C adds', notes[0].info.object.name, 'network.interface');

let configs = [];
let serviceDropped = 0;

// Its OWN onRemove, so "onRemove fired" below is provably a message about the
// object that went away and not a broadcast to every subscriber on the bus.
// `uc_ubus_subscriber_remove_cb` is called per subscriber of that object
// (`ubus.c:2071-2091`), and a fake that told everybody would pass an assertion
// that only counted one array.
api.subscribe('service', (msg) => push(configs, msg), () => { serviceDropped++; });
service.notify('config.change', { config: 'bm_wanbind' });

check('config.change reaches a service subscriber', configs[0].type, 'config.change');
check('carrying the package', configs[0].data.config, 'bm_wanbind');

api.subscribe('network.interface', () => die('the notify callback exploded'));
netifd.notify('interface.update', { interface: 'wan2' });

check('a throwing notify callback is logged rather than fatal',
	log.count(/subscribe\(network.interface\) notify callback raised/), 1);
check('and the other subscriber still heard it', notes[1].data.interface, 'wan2');

// A netifd restart: the object goes, `onRemove` gets the id and nothing else,
// and the subscription is gone with it.

fake.dropObject('network.interface');

check('onRemove fired', length(dropped), 1);
check('with the id only', type(dropped[0]), 'int');
check('AND ONLY THIS OBJECT\'S SUBSCRIBER HEARD IT - the service one did not',
	serviceDropped, 0);
check('and the subscription cannot be re-made while the object is away',
	watch.resubscribe(), false);

fake.addObject('network.interface', {});

check('once addObject puts it back, the remembered patterns re-attach it',
	watch.resubscribe(), true);

// The notify half of the re-attach. `addObject` hands back no object handle,
// so the only way to make the re-created object notify is to publish it -
// which the fake allows on a dropped name, and which is the same object
// registration a restarted netifd makes.
fake.dropObject('network.interface');

let restarted = bus.publish('network.interface', {});

check('the re-registered object is on the bus', (restarted !== null), true);
check('and the subscriber re-attaches to it', watch.resubscribe(), true);

restarted.notify('interface.update', { interface: 'wan3' });

check('NOTIFIES FLOW AGAIN after a restart', notes[2].data.interface, 'wan3');

// -------------------------------------------------- stripSession, replyBudget

check('the session id is stripped', exists(api.stripSession({ ubus_rpc_session: 'sid', n: 1 }), 'ubus_rpc_session'), false);
check('and everything else is kept', api.stripSession({ ubus_rpc_session: 'sid', n: 1 }).n, 1);
check('a non-object is an empty args object', length(api.stripSession(null)), 0);
check('replyBudget is the JSON length', api.replyBudget({ a: 1 }), length(sprintf('%J', { a: 1 })));
check('and it is BYTES - ucode spaces an object in %J, so one field costs 10 and not 7',
	api.replyBudget({ a: 1 }), 10);

// -------------------------------------------------------------------- guard

let guarded = [];

check('the guard installs', api.guard((e) => push(guarded, '' + e)), true);
check('and the module holds a callable', type(fake.guard()), 'function');
check('a non-function is refused', api.guard(42), false);

let installed = fake.guard();

// SURVIVING THIS CALL IS THE ASSERTION. `uc_ubus_vm_handle_exception` pushes
// the handler, calls it and then throws the answer away -
// `ucv_put(uc_vm_stack_pop(vm)); return;` (`ubus.c:618-620`) - so the wrapper's
// `true` is a value the router never reads. What reaches `uloop_end()` is a
// RAISE (`if (uc_vm_call(vm, false, 1) != EXCEPTION_NONE) goto error;`,
// `:616-617` into `error: uloop_end();` at `:622-623`), and this probe dying is
// how that would show. The comparison is
// against `type()`, not the value, so nobody preserves a meaningless `true`.
check('THE GUARD ITSELF NEVER RAISES - it is the last frame before uloop_end',
	type(installed('a fatal exception')), 'bool');
check('and it passed the exception on', length(guarded), 1);

check('a guard whose own handler dies still answers true',
	api.guard(() => die('the guard exploded')) && fake.guard()('boom'), true);

// ------------------------------------------------------------------- onLost

let lost = [];

check('onLost takes a function', api.onLost((where) => push(lost, where)), true);
check('and refuses anything else', api.onLost('nope'), false);

check('before the loss the file says it is connected', api.stats().connected, true);

fake.lose();

let dead = api.call('bm.probe', 'echo', { text: 'gone' });

check('a call into a severed bus refuses with 10', dead.status, 10);
says('and says what happened', dead.reason, /connection to ubusd is gone/);
check('ONLOST FIRED', length(lost), 1);
check('and the file no longer says it is connected', api.stats().connected, false);
check('holding no connections at all', api.stats().connections, 0);

// EVERY SURFACE THAT OPENS A CONNECTION, on a bus that will not give one.
// `runtime/daemon.uc` branches on `connect()`'s boolean at bootstrap, and
// `api/uci_commit.commit` reads `event()`'s with `=== true`.
check('connect() on a severed bus says so rather than claiming a connection',
	api.connect(2), false);
check('event() on a severed bus answers false, which is what api/uci.commit reads',
	api.event('bm.uci.commit', { package: 'network' }), false);
check('has() cannot say either way, which is null and not false',
	api.has('bm.probe'), null);
check('and subscribe() hands back nothing to hold',
	api.subscribe('network.interface', () => null), null);

// THE HANDLE THAT OUTLIVED ITS CONNECTION. `ubus.subscriber` keeps no
// reference to the connection it was made on - three slots, none of them CONN
// (`ucode-src/lib/ubus.c:2210`, `:2219-2221`), and a raw `uusub->ctx = &c->ctx` (`:2216`) -
// unlike `ubus.object` (`:1869`) and `ubus.deferred` (`:961`). So the moment
// `noteLost` drops this file's last reference, `free_connection` runs
// (`:2600-2607`) and `resubscribe()` would reach into freed memory through
// `ubus_lookup_id(uusub->ctx, …)` (`:2107`). That is the path `onLost`
// advertises, so it is the one that must refuse.
check('RESUBSCRIBE ON A HANDLE FROM BEFORE THE LOSS IS REFUSED', watch.resubscribe(), false);
says('and says to subscribe again rather than revive it',
	log.find(/subscribe\(network.interface\).resubscribe refused/), /connection it was made on is gone/);
check('so is remove() on it', watch.remove(), false);

api.call('bm.probe', 'echo', { text: 'gone' });

check('a second call reports no second loss - the daemon reconnects, it does not exit',
	length(lost), 1);

fake.restore();

check('and the next call has reconnected', api.call('bm.probe', 'echo', { text: 'back' }).ok, true);
check('which is counted', api.stats().lost, 1);
check('and the file says it is connected again', api.stats().connected, true);

// `stats().calls`, which nothing else names.
api.resetStats();

check('resetStats clears the call counter', api.stats().calls, 0);
check('and it clears the last failure with it', api.error(), null);

api.call('probe.foreign', 'typed', { n: 1 });

check('a call is counted', api.stats().calls, 1);

// The REASON table is a caller-facing contract (§4.8 reads 4, §4.21 reads 4
// and 7), and a status with no sentence is what `reasonFor` exists to prevent.
says('status 4 reads as a sentence', api.call('probe.nowhere', 'x', {}).reason, /no such object on the bus/);
says('status 3 too', api.call('probe.foreign', 'nope', {}).reason, /no such method on that object/);
says('and status 6', api.call('probe.foreign', 'denied', {}).reason, /permission denied/);

// ------------------------------------------------ timeoutSec is a CONNECTION
//
// `uc_ubus_call` has no timeout among its named arguments (`ubus.c:860-866`)
// and waits `c->timeout * 1000` (`:845`), fixed by `connect(socket, timeout)`.
// So §4.7's `{timeoutSec}` selects a connection, and the count is the only
// thing a fake whose `connect()` ignores its timeout can show.

check('one connection after the reconnect', api.stats().connections, 1);

// WHILE THERE IS STILL HEADROOM, which is the only place this is observable:
// past the cap an accepted absurd value and a rejected one both fall through
// to the main connection and answer identically.
check('an absurd timeoutSec is the process default, not a refusal',
	api.call('probe.foreign', 'typed', { n: 1 }, { timeoutSec: 99999 }).ok, true);
check('AND IT OPENED NO CONNECTION OF ITS OWN', api.stats().connections, 1);
check('a fractional one is the default too', api.stats().connections &&
	api.call('probe.foreign', 'typed', { n: 1 }, { timeoutSec: 'ten' }).ok, true);
check('still one connection', api.stats().connections, 1);

api.call('probe.foreign', 'typed', { n: 1 }, { timeoutSec: 20 });

check('a call asking a different timeout rides its own connection', api.stats().connections, 2);

api.call('probe.foreign', 'typed', { n: 1 }, { timeoutSec: 20 });

check('and the second such call reuses it rather than opening another',
	api.stats().connections, 2);

api.call('probe.foreign', 'typed', { n: 1 }, { timeoutSec: 21 });
api.call('probe.foreign', 'typed', { n: 1 }, { timeoutSec: 22 });

check('up to four', api.stats().connections, 4);

api.call('probe.foreign', 'typed', { n: 1 }, { timeoutSec: 23 });

check('and no more than four - a fifth rides the main one', api.stats().connections, 4);
says('which is said out loud rather than served quietly at the wrong timeout',
	log.find(/timeouts are already open/), /served on the 2s connection/);

// ------------------------------------- the empty reply that is a success
//
// Unreachable through the fake (see the header), so the bus is this file's
// own for one block: a connection whose `call` answers null with the error
// slot CLEAR, which is what `ok_return(res.res)` hands back when no data
// callback ever fired (`ubus.c:896`, `res.res` NULL).

let silent = {
	connect: () => ({
		call: () => null,
		error: () => null,
		list: () => [],
		event: () => true
	})
};

check('the quiet bus attaches', api.attach({ ubus: silent }), true);

let nothing = api.call('anything', 'at_all', {});

check('A NULL REPLY WITH NO ERROR IS A SUCCESS', nothing.ok, true);
check('and its data is null, not an empty object', nothing.data, null);
check('error() stays clear', api.error(), null);

// The other branch of `has()`, which the shared fake cannot reach: its
// `list(name)` always answers an array. `uc_ubus_list` answers NULL with the
// status set when `ubus_lookup` failed (`ubus.c:576-579`), and NOT_FOUND from
// there is "nobody", while anything else is "the bus did not say".

let lastAsked = null;

let picky = {
	connect: () => ({
		call: () => null,
		list: () => null,
		error: () => ((lastAsked == 'gone') ? 4 : 9)
	})
};

check('the picky bus attaches', api.attach({ ubus: picky }), true);

lastAsked = 'gone';

check('list() answering null with NOT_FOUND is a plain no', api.has('gone'), false);

lastAsked = 'other';

check('AND ANY OTHER STATUS IS null - the bus did not say, which is not "no"',
	api.has('elsewhere'), null);

// The three statuses a libubus with `HAVE_NEW_UBUS_STATUS_CODES` adds
// (`ubus.c:2653-2657`, `ucode-src/CMakeLists.txt:247-253`), and the fallback
// under them. Nothing else in this file reaches a status above 10, and the
// fallback is the only thing between a log line and a bare number.
let oddStatus = 11;

let odd = {
	connect: () => ({ call: () => null, error: () => oddStatus })
};

api.attach({ ubus: odd });

says('status 11 reads as a sentence on a build that has it',
	api.call('anything', 'at_all', {}).reason, /ran out of memory/);

oddStatus = 12;

says('so does 12', api.call('anything', 'at_all', {}).reason, /could not be parsed/);

oddStatus = 13;

says('and 13', api.call('anything', 'at_all', {}).reason, /a system call failed/);

oddStatus = 250;

says('a status with no sentence still reads as one',
	api.call('anything', 'at_all', {}).reason, /ubus status 250/);

// And the other half of the same distinction: a bus that raises is not a bus
// that answered nothing.

let angry = {
	connect: () => ({
		call: () => die('the C module raised'),
		error: () => 9
	})
};

api.attach({ ubus: angry });

let raised = api.call('anything', 'at_all', {});

check('a raise never crosses the boundary', raised.ok, false);
check('it is an unknown error', raised.status, 9);
check('and it is logged', log.count(/ubus.call\(at_all\) raised/), 1);

// PUT THE REAL BUS BACK BEFORE THE END. The four hand-built buses above each
// `attach()`, which drops every connection and swaps the module
// (`api/ubus.uc`'s `attach`); an assertion appended after them without this
// line would run against a bus that cannot serve, subscribe or listen and
// would say nothing about anything.
check('the fake bus is back for whatever is added after this line',
	api.attach({ ubus: fake }), true);

report();
