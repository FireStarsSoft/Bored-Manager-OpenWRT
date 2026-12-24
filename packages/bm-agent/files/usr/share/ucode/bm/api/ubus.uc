// The bus, and the fence around every callback that crosses it. §4.7.
//
// WHY THIS FILE IS DIFFERENT FROM EVERY OTHER api FILE. Elsewhere in this
// layer an unhandled exception costs one answer. Here it costs the daemon: a
// ubus method handler runs through `uc_ubus_handle_reply_common`, whose
// `switch (uc_vm_call(vm, true, 1))` has three arms, and the third is
//
//     /* treat other exceptions as fatal and halt uloop */
//     default:
//             uc_ubus_request_finish_common(callctx, UBUS_STATUS_UNKNOWN_ERROR);
//             uc_ubus_vm_handle_exception(vm);
//
// (`ucode-src/lib/ubus.c:1629-1633`). `uc_ubus_vm_handle_exception`
// (`:604-624`) looks up the registry key `ubus.ex_handler`, and where there is
// no callable handler - or where the handler itself raises - it falls through
// to `error: uloop_end();` at `:622-623`. `uloop.run()` returns, the daemon's
// entry point runs off its last line and procd restarts the process. So every
// callback this file hands the C module is wrapped HERE, in ucode, and
// `guard()` installs `ubus.ex_handler` underneath that as a second floor.
//
// THREE CALLBACK FAMILIES ARE NOT COVERED BY `ubus.guard`, and each needs its
// own wrapper:
//   1. `rtnl.listener` callbacks - a different C module with no registry hook
//      at all (§4.9, T19) [F02].
//   2. THE `defer` REPLY CALLBACK. `uc_ubus_call_user_cb` (`:638-658`) invokes
//      the closure with a bare `uc_vm_call(vm, true, 2)` and reads only
//      `EXCEPTION_NONE`; it never calls `uc_ubus_vm_handle_exception`. And
//      `uc_vm_call` (`ucode-src/vm.c:3168-3169`) OPENS with
//      `uc_vm_clear_exception(vm)` (`:3174`), so the throw is not merely
//      unhandled, it is ERASED - no log
//      line, no guard, no uloop_end, nothing. A busy latch set before the call
//      would stay set for the life of the process. That is the whole reason
//      `callAsync` below wraps `cb` in try/catch AND runs `settle()` after it
//      either way [U2].
//   3. Anything a caller registers outside this file.
//
// A `ubus.request` IS A RESOURCE, NOT AN `object`. `uc_ubus_handle_reply_common`
// builds it with `ucv_resource_create_ex(vm, "ubus.request", …)` (`:1553`), and
// `type()` answers `"resource"` for one (`ucode-src/lib.c:1345-1346` into
// `ucode-src/types.c:67`). The same is true of the handles `publish`,
// `listener` and `subscriber` hand back. `packages/ci/fakes/ubus.uc` returns
// plain objects for all four. So NOTHING below is guarded with
// `type(x) == 'object'` on a bus-supplied value - every one of those guards
// would be green in every probe in this repository and refuse every request on
// the hardware. The guards here are `x == null` and `type(x.method) ==
// 'function'`, which a resource answers through its prototype
// (`ucode-src/types.c:1466-1469`) and an object answers directly.
//
// WITH ONE ADDITION, AND IT IS NOT THE GUARD THIS PARAGRAPH REFUSES. The
// second of those two is not a test a SCALAR survives: `type(7.reply)` is
// "left-hand side expression is not an array or object" before any comparison
// happens, so `defer(7)` and `reply('a-job-id', …)` left this layer as a
// raised exception rather than the refusal §4's first convention promises -
// the one convention this whole fence exists to keep. `rawOf` below therefore
// carries a POSITIVE list of the two types that can carry a property here,
// `object` and `resource`, named together. That is not the object-only guard
// above: it accepts the resource a router hands a handler AND the envelope
// this file builds, and turns away only the values that can carry neither.
// (Found by the wave-5 gate calling every export of every api file with five
// argument shapes: 1,325 calls, 14 raises, 4 of them here.)
//
// WHAT THE FAKE CANNOT PROVE, and so what no probe below is evidence for
// (the D47 rule):
//   - `uloop_end()`. There is no loop under a probe. "The loop survives" is
//     proved only as "the exception never left the wrapper and the next call
//     was answered"; that this is what keeps uloop alive rests on the C above.
//   - A REAL DEFERRED REPLY. `fakes/ubus.uc`'s dispatcher calls a method with
//     `{args, info}` and nothing else, so the request it hands a handler
//     carries neither `reply()` nor `defer()` (`request_fns`, `:2576-2583`).
//     The probe therefore proves the two halves separately: through the fake
//     bus, that the `{deferred:true}` marker makes this wrapper return
//     NOTHING; and against a request fixture transcribed from `:1109-1155`,
//     that `reply()` routes to the request's own `reply()` once and reports a
//     second attempt as refused.
//   - A TIMEOUT. The fake has no clock; status 7 is reached by a method that
//     answers the status code, which is the same value `error(true)` carries.
//   - THE PER-TIMEOUT CONNECTIONS. The fake's `connect()` ignores its timeout
//     argument, so `connFor` can be counted here but never measured.
//   - A DEAD CONNECTION HANDLE. `fakes/ubus.uc`'s `lose()`/`restore()` are
//     module-level flags, so a handle taken before `lose()` works again after
//     `restore()`; `_conn_get` on the router answers CONNECTION_FAILED for a
//     closed socket forever (`:545-546`). So no assertion below is evidence
//     that a lost connection is RE-OPENED - only that `noteLost` latched and
//     the next call was answered. `connect()` answering false on a severed bus
//     IS asserted, because that path is the fake's flag and not a handle.
//   - `callAsync`'s OWN loss. The fake's `defer` invokes the reply callback
//     synchronously, so `failedOn` latches the loss on the same frame and the
//     `wrapped(10, …)` branch is never the one that notices. On the router the
//     deferred reply lands long after `failedOn` returned, and that branch is
//     the only frame that sees status 10 - a daemon that only ever calls
//     `callAsync` reaches `onLost` through it and through nothing else.
//   - `has()`'s NOT_FOUND BRANCH. The fake's `list(name)` always answers an
//     array, empty when nothing matched, so `has('nobody')` is answered by the
//     length test. On the router `uc_ubus_list` answers NULL with the status
//     set when `ubus_lookup` failed (`:576-579`), which is the OTHER branch.
//     Which of the two a real ubusd produces for an unmatched exact name is
//     unproven here: libubus is not vendored.
//   - THE SUBSCRIBER/LISTENER LIFETIME. See the next block; nothing about it
//     is reachable through a fake that hands back plain objects.
//
// A SUBSCRIBER AND A LISTENER DO NOT KEEP THEIR CONNECTION ALIVE, and an
// object and a deferred call do. `ubus.subscriber`'s slots are
// SUB_RES_NOTIFY_CB, SUB_RES_REMOVE_CB, SUB_RES_PATTERNS (`:2210, :2219-2221`)
// with no CONN slot, and it pins the connection by RAW POINTER only
// (`uusub->ctx = &c->ctx`, `:2216`); the listener has one slot, the callback
// (`:1987, :2006`), and the same raw `uul->ctx = &c->ctx` (`:1993`). Compare
// `ubus.object` (`:1869 ucv_resource_value_set(res, OBJ_RES_CONN, …)`) and
// `ubus.deferred` (`:961`), which DO hold a reference. Neither
// `ubus.subscriber` nor `ubus.listener` has a free hook either (`ucode-src/lib/ubus.c:2671-2672`
// declare both with NULL). So dropping this file's last reference to a
// connection - which `noteLost` does - runs `free_connection` the moment the
// refcount reaches zero (`ucode-src/types.c:142-146` into `:312-327`,
// `ubus.c:2600-2607` `ubus_shutdown`) while every subscriber and listener made
// on it still points into the freed `struct ubus_context`. The path that would
// dereference it is exactly the one `onLost` advertises: `resubscribe()` on a
// handle made before the loss (`sub.subscribe` reaches `ubus_lookup_id(uusub->
// ctx, …)`, `:2107`). So every handle `subscribe` hands back carries the EPOCH
// it was made in, and `resubscribe()`/`remove()` refuse once `noteLost` has
// bumped it: after a loss the runtime calls `api.subscribe(...)` afresh, it
// does not revive the old handle. `listen()` hands back the C module's own
// resource and this file cannot fence it - a listener handle held across a
// loss must be dropped, not removed.
//
// THE TIMEOUT IS THE CONNECTION'S, NOT THE CALL'S - and §4.7's
// `call(…, {timeoutSec})` cannot be honoured any other way. `uc_ubus_call`'s
// named arguments are `object, method, data, return, fd, fd_cb` (`:860-866`) -
// there is no timeout among them - and the wait is
// `ubus_complete_request(&c->ctx, &defer.request, c->timeout * 1000)` at
// `:845`, where `c->timeout` was fixed by `connect(socket, timeout)`
// (`uc_ubus_conn_alloc`, `:441-458`). `defer` is the same: `:982`
// `uloop_timeout_set(&defer->timeout, c->timeout * 1000)`. So `timeoutSec`
// SELECTS A CONNECTION here, and `connFor` keeps one per distinct value, all
// to the same ubusd. Reported as a design/source disagreement rather than
// followed silently.
//
// STATUS IS THE NUMBER, AND A NULL REPLY IS NOT AN ERROR. `bus.error(true)`
// answers `last_error.code` (`:197-231`, the static at `:33-36`); `uc_ubus_call`
// sets it from `ubus_lookup_id` for an unresolvable name (`:874`, NOT_FOUND 4)
// and from the invoke otherwise (`:889-893`). A reply of `null` with the error
// slot clear is a method that answered nothing, which is a SUCCESS:
// `ok_return` clears the slot and hands back `res.res`, which is NULL when no
// data callback ever fired. Today's shipping `wanbind/wans.uc:155-161` says
// the opposite - "`{ok:false}` covers both 'netifd did not answer' and 'netifd
// does not know that name' … ubus does not hand this binding a code it can
// tell them apart by" - and that is wrong twice over: the code is there, and
// `{ok:false}` is not what an empty reply means. This file corrects it.
//
// A HANDLER THAT DEFERS MUST RETURN NOTHING. `uc_ubus_handle_reply_common`
// reads the handler's return value in this order (`ucode-src/lib/ubus.c:1576-1612`): a
// `ubus.deferred` RESOURCE installs a ten-second guard timer (`:1581-1586`) and
// answers TIMEOUT when it expires; a plain object is sent as the reply and the
// request is finished; anything else with neither `replied` nor `deferred` set
// finishes NO_DATA. So `defer()` below returns the plain marker `{deferred:
// true}` and the wrapper CONSUMES it - the wrapper returns nothing, the C sees
// `callctx->deferred` already true (`:1153`) and leaves the request open. A
// handler that returned a nested call's `ubus.deferred` object instead would
// cost ten seconds per call and answer a timeout it never had.
//
// EVERY SERVED METHOD DECLARES `ubus_rpc_session`, AND `serve` DOES IT, NOT ITS
// CALLER. `uc_ubus_object_call_args` walks the incoming blob against the
// method's policy and refuses the WHOLE call - before the handler runs - for
// any named argument the policy does not carry: `/* named argument not found
// in policy */ if (!found) goto inval;` (`:1489-1491`) into
// `inval: … return UBUS_STATUS_INVALID_ARGUMENT;` (`:1498-1501`), reached from
// `uc_ubus_object_call_cb` (`:1660-1663`) before `uc_vm_call`. rpcd's own
// ucode host has an EXPLICIT exemption that this module does NOT:
// `/* allow special ubus_rpc_session argument */ … continue;`
// (`rpcd-src/ucode.c:319-321`, the whole blob including the session then
// handed on at `:327`). LuCI appends the session id to every forwarded
// call (`luci-src/modules/luci-base/ucode/controller/admin/index.uc:65`
// `arg.ubus_rpc_session = sid;`), so a bm object published WITHOUT the key in
// its template answers UBUS_STATUS_INVALID_ARGUMENT to every page in the app
// while `ubus call` over SSH keeps working. That is a defect this project has
// already shipped once and fixed on hardware (`bm/agent.uc:120-127`), so it is
// held here rather than in each caller's table: `fence` adds
// `ubus_rpc_session: ''` to a COPY of the method's `args`, and `inbound`
// strips the value again before the handler sees it. §4.7's `serve` row says
// only "strips `ubus_rpc_session`" and needs the other half; the design says
// the whole of it at line 107, but puts the declaring on the generated
// template - which leaves every hand-written table (bmctl, the rpcd object,
// this file's own probe) carrying the bug. Consequence, and it is a rule:
// NO BM-SERVED METHOD MAY NAME AN ARGUMENT `ubus_rpc_session`, because the
// envelope removes it unconditionally - key, not value (a null one goes too) -
// and offers no opt-out. Nested keys of that name are untouched, which is the
// only right answer: rpcd adds it at top level only.
//
// A SERVED HANDLER CANNOT ANSWER A UBUS STATUS, AND THAT IS THE CONTRACT, NOT
// AN OVERSIGHT. `uc_ubus_handle_reply_common` reads an INTEGER return as the
// status code (`ucode-src/lib/ubus.c:1605-1610`, clamped to `__UBUS_STATUS_LAST`), but the fence
// below coerces every non-object return into `{ok:false, internal:true}` -
// which the C sends as a reply with UBUS_STATUS_OK. So a bm caller reading a
// BM-SERVED object tests `answer.data.ok`, NEVER `answer.ok`: `answer.ok` is
// "the bus carried it". The statuses §4.7 lists (2, 3, 4, 6, 7, 10) still
// arrive from a bm object, but they come from the BUS - a name that will not
// resolve, a key the template does not declare, a dead socket - never from one
// of this project's handlers. The one way a handler can name a status is the
// deferred path: `reply(request, value, rcode)` passes it to
// `uc_ubus_request_reply`'s own `rcode` argument (`:1120-1122, :1127-1135`).
// A NEGATIVE rcode is refused here rather than passed on: `code < 0` sets
// `more` (`ucode-src/lib/ubus.c:1133-1134`), which sends the reply and leaves the request OPEN -
// UBUS_STATUS_CONTINUE (`ucode-src/lib/ubus.c:2660-2661`), a streaming shape nothing in this
// project uses and a request nothing would ever finish.
// This is deliberate. A fence that let a handler answer a bare integer would
// make "the handler returned nothing usable" and "the handler meant status 6"
// the same event, and the whole reason this file exists is that the difference
// between those two is the difference between a logged bug and a restart.
//
// CEILING OVERRUN, ONE GROUP: one ubus connection, the exception fence every callback riding it must cross, and the four registrations that share that connection and its lost-client latch - cut into a door plus serve, watch and connection files, each piece would need this file's live connection handle and its latch exported to it, and an api file that hands its connection to three importers is exactly the seam the fence exists to close.
//
// The split that was measured against that sentence, and rejected: a leaf
// `api/ubus_conn.uc` (attach, connFor, noteLost, failedOn, the epoch), an
// `api/ubus_serve.uc` (template, fence, serve, defer, reply, guard) and an
// `api/ubus_watch.uc` (listen, subscribe) under a re-exporting door, the way
// §4.5 is eight files (D50). It is four files and FOUR new exports of mutable
// connection state - the connection table, the lost-client latch, the epoch
// and `failedOn` - to carry 100 lines over a ceiling. The epoch is the newest
// of the four and the clearest: it is the connection's identity, it is read by
// a handle `subscribe` makes and written by `noteLost` when a call fails, and
// a split would have those two facts in different files with the value
// exported between them.
// `packages/docs/layers.md#anchor:api-answers`: `call`/`has`/`error` answer a value or a refusal shape, never bare null for a policy decline; `callAsync`/`defer`/`reply`/`guard` are callback-shaped and documented individually above; `usable`/`attach`/`onLost`/`connect` answer a plain bool, the one shape the anchor allows for them.

import * as ubus from 'ubus';
import { err, notice } from 'bm.lib.log';
import { bytes } from 'bm.lib.size';
import { objectOr } from 'bm.lib.uci_values';

// The C module, or the fake. Swapped by `attach`, never re-read.
let mod = ubus;

// `enum ubus_msg_status` from `libubus.h`, WHICH IS NOT VENDORED HERE. These
// are the numbers `packages/ci/stubs/ubus.uc` and `packages/ci/fakes/ubus.uc`
// already carry, and a third spelling of one table would be a worse fault than
// any of them alone. Exported because callers name them: §4.8's `status(name)`
// reads 4 as "no such object", §4.21's agent-unreachable row reads 4 and 7.

/**
 * The call was shaped wrong, and it is decided BEFORE any handler runs - the
 * policy walk is `uc_ubus_object_call_cb`'s second step and the VM call is its
 * last (`ucode-src/lib/ubus.c:1660-1663`, then `:1671`).
 * `uc_ubus_object_call_args` walks the incoming blob against the published
 * method's policy and refuses the WHOLE call for a named argument the policy
 * does not carry (`:1489-1491`) or one it carries with a different type
 * (`:1481-1483`), both jumping to `inval: … return
 * UBUS_STATUS_INVALID_ARGUMENT;` (`:1498-1501`). The ucode boundary refuses its
 * own named arguments the same way, one type test per argument
 * (`_args_get`, `:115-116`).
 *
 * Third `ADD_CONST` in `uc_module_init`, after OK and INVALID_COMMAND
 * (`ucode-src/lib/ubus.c:2641-2643`), so 2.
 *
 * A caller of this layer meets it in two shapes that look identical and are
 * not. From the bus it is `call()`'s `{ok:false, status:2}` - the object was
 * reached and the C threw the call out before the handler. From this file it is
 * a refusal `argsOr` made without touching the bus at all, for an `args` that is
 * neither null nor an object. `bm.api.netifd`'s `status()` reads it as the
 * second kind: it is the code that function answers for a section name it
 * refused before it built a path, and its own header says so. (Sibling `bm/api`
 * files are cited here by function rather than by line: they are gaining
 * headers under the same open item as this one, and a line number written today
 * is the stale citation the next review catches.)
 */
export const STATUS_INVALID_ARGUMENT = 2;

/**
 * The object was reached and does not do that. Fourth `ADD_CONST`, one before
 * NOT_FOUND (`ucode-src/lib/ubus.c:2644-2645`), so 3 - and the pair is the
 * point: 4 is nobody at that name, 3 is somebody with no such verb.
 *
 * Three sites produce it, all of them "the table does not hold it", and the
 * first is the one a caller actually meets: the published object's `methods`
 * has no callable `call` under that name (`ucode-src/lib/ubus.c:1657-1658`,
 * before the policy walk). `uc_ubus_object_call_args` answers it too, from its
 * own scan of the registered `obj->methods` table (`:1452-1460`) - which means
 * the two tables disagreed, not that a caller mistyped a verb. The third is the
 * notify path finding a stored notify callback that is not callable
 * (`:2055-2056`).
 *
 * NOT REACHABLE FROM THIS FILE'S OWN SUBSCRIBERS, which is worth saying because
 * the third site looks like it would be: `fenced()` below returns a closure
 * whatever it was handed, so the slot the C reads always holds one. The
 * separate refusal for a subscriber with NEITHER callback is status 2, not 3
 * (`:2207-2208`), and `subscribe`'s own header carries why this file tests for
 * that itself.
 *
 * A caller of this layer sees it as `call()`'s `{ok:false, status:3}` and
 * nowhere else. No shipped bm file names it; the probe does - 'a method the
 * object does not have is status 3' (`packages/ci/probes/api/ubus.uc:102-103`).
 */
export const STATUS_METHOD_NOT_FOUND = 3;

/**
 * Nobody is answering to that name. Fifth `ADD_CONST`
 * (`ucode-src/lib/ubus.c:2645`), so 4.
 *
 * THE MODULE DOES NOT MINT THIS ONE, IT FORWARDS IT. `uc_ubus_call` resolves a
 * string object name with `ubus_lookup_id` and returns whatever status that
 * answered (`ucode-src/lib/ubus.c:874-878`); `uc_ubus_defer` does the same
 * BEFORE it has pushed any reply callback (`:1017-1021`), which is why a stopped
 * daemon reaches `callAsync`'s return value and not its callback; and
 * `uc_ubus_list` forwards `ubus_lookup`'s (`:571-579`). libubus is not vendored
 * here, so which status an unmatched EXACT name produces is the open question
 * `has` writes both branches for and tests one of.
 *
 * The most-read of the seven, and every reader treats it as a fact rather than
 * a failure: `has()` turns it into `false` where any other refusal is `null`;
 * `bm.api.netifd`'s `status()` returns it instead of counting the read blind,
 * and its `audit()` sorts an interface under `missing` on it and under `dark`
 * on everything else; `bm.api.guard`'s `armed()` header names it beside 7 and 10
 * as the bus saying the agent is stopped, which that file's header turns into
 * "run unguarded and say so in `guard.reason`" rather than a refusal.
 */
export const STATUS_NOT_FOUND = 4;

/**
 * The daemon on the other end refused this caller. Seventh `ADD_CONST`, one past
 * NO_DATA (`ucode-src/lib/ubus.c:2646-2647`), so 6.
 *
 * THE ONE OF THE SEVEN THE UCODE MODULE NEVER PRODUCES: the token
 * `UBUS_STATUS_PERMISSION_DENIED` appears nowhere in `ucode-src/lib/ubus.c` but
 * the `ADD_CONST` that exports the number (`:2647`). So a 6 that reaches this
 * file was decided at the far end of the bus - rpcd refusing a uci read whose
 * session holds no ACL for that package (`rpcd-src/uci.c:614-615`),
 * the write check on `uci add` (`rpcd-src/uci.c:698-699`), a login that did not
 * authenticate (`rpcd-src/session.c:1181-1182`). Whether ubusd itself can mint
 * one is not answerable here: libubus is not vendored in this tree.
 *
 * So it can never come from a BM-SERVED object either, for the reason the header
 * gives at length: `fence` coerces every non-object handler return into
 * `{ok:false, internal:true}`, and this project's handlers therefore cannot name
 * a ubus status at all. Exported so a caller comparing against 6 does not spell
 * the number itself and so `reasonFor` has a sentence for it; no shipped bm file
 * reads it yet.
 */
export const STATUS_PERMISSION_DENIED = 6;

/**
 * Nothing came back in time. Eighth `ADD_CONST` (`ucode-src/lib/ubus.c:2648`),
 * so 7.
 *
 * TWO PRODUCERS, BOTH ULOOP TIMERS, AND THE CLOCK IS THE CONNECTION'S rather
 * than the call's - which is the whole reason `connFor` keeps one connection per
 * distinct `timeoutSec`, and the header says why that cannot be otherwise. A
 * deferred call whose reply never arrived is aborted and its reply callback
 * invoked with this status and no data (`uc_ubus_call_timeout_cb`,
 * `ucode-src/lib/ubus.c:728-738`). A SERVED request that deferred and was then
 * collected is finished with it too: `free_request` runs
 * `uc_ubus_request_finish(callctx, UBUS_STATUS_TIMEOUT)`
 * (`ucode-src/lib/ubus.c:2629-2632`), which is a no-op only if the handler
 * already replied (`:1094-1095`). `bm.api.guard`'s O35 block carries what that
 * costs - a handler whose `done` closure does not capture `request` gives its
 * caller an immediate 7 and the write never happens.
 *
 * `uc_ubus_request_timeout` (`ucode-src/lib/ubus.c:1101-1106`) is the same
 * status on the third path: the ten-second guard timer the C installs when a
 * handler returns a `ubus.deferred` resource instead of deferring in place
 * (`:1581-1584`).
 *
 * NOT HONESTLY REACHABLE UNDER A PROBE, and the header lists it among the things
 * the fake cannot prove: `packages/ci/fakes/ubus.uc` has no clock, so the probe
 * gets 7 from a foreign handler that RETURNS the bare integer
 * (`packages/ci/probes/api/ubus.uc:85`, asserted as 'a timeout is status 7' at
 * `:104`) - the same value carried by a different event.
 */
export const STATUS_TIMEOUT = 7;

/**
 * The module's catch-all, and the number it sends as it dies. Tenth
 * `ADD_CONST`, one past NOT_SUPPORTED (`ucode-src/lib/ubus.c:2649-2650`), so 9.
 *
 * IT IS THE STATUS ON THE FATAL ARM. `uc_ubus_handle_reply_common` finishes the
 * request with this and then calls `uc_ubus_vm_handle_exception`
 * (`ucode-src/lib/ubus.c:1631-1632`) - the arm this file's header quotes
 * verbatim, and the reason every callback below is wrapped. So a 9 from a
 * foreign ucode object may be the last thing that daemon says; whether its uloop
 * then ends turns on its own `ubus.ex_handler`, which the header describes.
 *
 * Everywhere else it is the module's number for anything it has no better one
 * for - a resource it could not allocate (`ucode-src/lib/ubus.c:449`), a socket
 * `connect()` could not open (`:475-477`) - and the clamp on three values that
 * came from outside the enum: a reply `rcode` (`:1130-1131`), a handler's
 * integer return (`:1608-1609`), an `exit()` status (`:1623-1624`).
 *
 * THIS FILE MINTS IT TOO, and that is the one case where the number did not come
 * off the bus: `call`/`callAsync` answer it when the C module RAISED instead of
 * setting the error slot, and `callAsync`'s `wrapped` uses it for a status the C
 * handed back as something other than an int. The raise path is asserted at
 * `packages/ci/probes/api/ubus.uc:772-775`.
 */
export const STATUS_UNKNOWN_ERROR = 9;

/**
 * ubusd is not there any more. Eleventh and last `ADD_CONST` of the block every
 * build registers (`ucode-src/lib/ubus.c:2651`; the three that follow are inside
 * #ifdef HAVE_NEW_UBUS_STATUS_CODES, `:2653-2657`), so 10.
 *
 * ONE PRODUCER, AND IT FIRES ON THE NEXT CALL RATHER THAN AT THE DROP.
 * `_conn_get` tests the socket before it hands a connection out - `if
 * (c->ctx.sock.fd < 0) err_return(UBUS_STATUS_CONNECTION_FAILED, "Connection is
 * closed");` (`ucode-src/lib/ubus.c:545-546`) - so a client ubusd has dropped
 * learns of it one call late. OPENING a connection is not this status:
 * `uc_ubus_connect` answers UNKNOWN_ERROR for a socket it cannot reach
 * (`ucode-src/lib/ubus.c:475-477`), which is why `connFor` reports that loss
 * from the null handle and never from a code.
 *
 * THE ONLY ONE OF THE SEVEN THIS FILE ACTS ON. `failedOn` and `refuse` route it
 * into `noteLost`, which drops every connection, bumps the epoch every
 * `subscribe` handle carries, and fires `onLost` once rather than once per call
 * into a dead bus. On a router the frame that sees it is usually `callAsync`'s
 * `wrapped`, long after the call returned - see the header. Asserted through the
 * fake's severed bus at `packages/ci/probes/api/ubus.uc:585-589`.
 */
export const STATUS_CONNECTION_FAILED = 10;

// The reason strings, composed here rather than read back from
// `bus.error(false)`. TWO READS ARE NOT AVAILABLE: `fakes/ubus.uc`'s `error()`
// is one-shot by design (reading it clears the slot), and on the router the
// numeric read is the one §4.7 specifies. Keys are strings because an object
// key is one.
const REASON = {
	'0': 'the error slot was clear, so the bus refused without saying why',
	'1': 'invalid command',
	'2': 'invalid argument - a key the method does not declare, or a value of the wrong type',
	'3': 'no such method on that object',
	'4': 'no such object on the bus',
	'5': 'the method answered nothing',
	'6': 'permission denied',
	'7': 'timed out',
	'8': 'not supported',
	'9': 'unknown error',
	'10': 'the connection to ubusd is gone',

	// BUILD-DEPENDENT, and here because a status with no sentence is the one
	// thing `reasonFor` exists to prevent. `uc_module_init` registers three
	// more constants only where libubus has them:
	// `#ifdef HAVE_NEW_UBUS_STATUS_CODES ADD_CONST(STATUS_NO_MEMORY);
	// ADD_CONST(STATUS_PARSE_ERROR); ADD_CONST(STATUS_SYSTEM_ERROR); #endif`
	// (`ucode-src/lib/ubus.c:2653-2657`), and the define is a `try_compile` against the installed
	// header (`ucode-src/CMakeLists.txt:247-253`) - the same mechanism, ten
	// lines ABOVE the `HAVE_UBUS_NEW_OBJ_CB` one (`:257-263`) that `subscribe`
	// below is careful to call build-dependent. THE NUMBERS ARE READ OFF THE ORDER of
	// those `ADD_CONST` calls (they sit between CONNECTION_FAILED and the
	// virtual CONTINUE at `ucode-src/lib/ubus.c:2659-2661`), not off `libubus.h`, WHICH IS NOT
	// VENDORED IN THIS TREE. So a build whose enum disagrees gets the fallback
	// below rather than a wrong sentence, which is why the fallback stays.
	'11': 'the router ran out of memory',
	'12': 'the message could not be parsed',
	'13': 'a system call failed'
};

// §4.7's default, in seconds. `connect()` may raise it; every call rides a
// connection opened with one of these.
const DEFAULT_TIMEOUT_SEC = 2;

// How many distinct per-timeout connections this process will hold. Each is an
// fd and a ubusd client slot, and §2.2 H3 already counts both; a process that
// wanted a fifth distinct timeout is a process with a bug, so it is told and
// served on the main connection instead.
const MAX_CONNS = 4;

let conns = {};
let mainSec = DEFAULT_TIMEOUT_SEC;
let live = false;

// Bumped every time the connections are dropped - a loss, or a module swap.
// A handle `subscribe` made in an older epoch is bound to a connection this
// file no longer holds, and every ucode path into that connection's freed
// `struct ubus_context` runs through one of those handles. See the header.
let epoch = 0;

let lostCbs = [];
let counts = { calls: 0, served: 0, lost: 0 };
let lastStatus = 0;
let lastReason = null;
let lastRaise = null;

/**
 * EVERY C CALL IN THIS FILE GOES THROUGH HERE. §4's first convention is that
 * nothing raises across this boundary, and the C module raises for everything:
 * a closed socket, an argument of the wrong type, a name that will not
 * resolve. One helper rather than thirty try/catch blocks.
 *
 * A RAISE ANSWERS `RAISED`, NOT `null`, and this is not decoration - it is the
 * bug the first run of this file's probe found. These calls NEST: `call()`
 * attempts `bus.call`, and under `fakes/ubus.uc` (a loopback) that dispatches
 * straight into a served method, which attempts the handler. With a "did it
 * raise" flag at module scope, a handler exception caught and answered by the
 * fence three frames down was still standing when the outer frame looked at
 * it, and `call()` reported a perfectly good reply as a raise. An identity
 * sentinel cannot be seen by a frame that did not raise, because the frame
 * that did raise consumed it before returning. `lastRaise` is read ONLY where
 * the answer is `RAISED`, which is the same rule.
 */
const RAISED = { raised: true };

function attempt(fn) {
	try {
		return fn();
	}
	catch (e) {
		lastRaise = '' + e;

		return RAISED;
	}
}

/** For the callers that treat a raise and a null answer as the same thing. */
function orNull(answer) {
	return (answer === RAISED) ? null : answer;
}

/** The sentence for a status, never a bare number in a log line. */
function reasonFor(code) {
	let key = '' + code;

	return exists(REASON, key) ? REASON[key] : ('ubus status ' + key);
}

/** Whether this could be the ubus module: `connect()` is the whole of what
 * this file needs from it, and everything else hangs off the connection. */
export function usable(candidate) {
	return (type(candidate) == 'object' && type(candidate.connect) == 'function');
};

/** §4's fourth convention. Swapping the module DROPS every connection made on
 * the old one: a handle from another ubus is not a handle. */
export function attach(deps) {
	if (type(deps) != 'object' || !usable(deps.ubus)) {
		err('ubus.attach refused: a ubus is an object with a connect() function');

		return false;
	}

	mod = deps.ubus;
	conns = {};
	live = false;
	epoch++;

	return true;
};

/**
 * THE DAEMON NEVER EXITS ON A LOST CONNECTION [N12]. ubusd dropping this
 * client is `UBUS_STATUS_CONNECTION_FAILED` on the next call - `_conn_get`
 * answers it for a closed socket at `ubus.c:545-546` - and the runtime's answer is
 * the one it gives `onRemove`: reconnect, re-subscribe, re-fill. Latched, so a
 * daemon making fifty calls into a dead bus reports one loss and not fifty.
 *
 * THE EPOCH BUMP IS NOT BOOKKEEPING. Dropping `conns` is what frees the
 * connection resource, and a subscriber made on it does not hold a reference
 * to keep it alive (see the header). Every `subscribe` handle from before this
 * point is refused from here on, so no ucode path can reach the freed context.
 */
function noteLost(where) {
	if (!live)
		return;

	live = false;
	conns = {};
	epoch++;
	counts.lost++;

	notice('ubus: the connection is gone (at ' + where + '); reconnecting, re-subscribing and re-filling');

	for (let cb in lostCbs) {
		if (attempt(() => cb(where)) === RAISED)
			err('ubus.onLost handler raised: ' + lastRaise);
	}
}

/** Tell me when the client is dropped. §4.7's `onLost(cb)`. */
export function onLost(cb) {
	if (type(cb) != 'function')
		return false;

	push(lostCbs, cb);

	return true;
};

/**
 * `bus.error(true)`, read ONCE and only once (see REASON), with a dropped
 * client reported on the way past.
 *
 * `null` IS THE CLEARED SLOT AND MEANS 0, not "unreadable": `uc_ubus_error`
 * opens `if (last_error.code == 0) return NULL;` (`ubus.c:204-205`), and every
 * successful call has just run `ok_return`, whose `set_error(0, NULL)` is what
 * cleared it. Reading that null as a failure would make every answered call a
 * refusal - the first thing this file's own probe caught.
 */
function failedOn(c, where) {
	let code = attempt(() => c.error(true));

	if (type(code) != 'int')
		code = 0;

	lastStatus = code;
	lastReason = reasonFor(code);

	if (code == STATUS_CONNECTION_FAILED)
		noteLost(where);

	return code;
}

/** The connection whose `c->timeout` is `sec`, opened on demand. See the
 * header: this is the only place a timeout can live. */
function connFor(sec) {
	let use = sec;

	if (!exists(conns, '' + use) && length(conns) >= MAX_CONNS) {
		err('ubus: ' + MAX_CONNS + ' timeouts are already open, so ' + use + 's is served on the ' + mainSec + 's connection');
		use = mainSec;
	}

	let key = '' + use;

	if (exists(conns, key))
		return conns[key];

	let c = orNull(attempt(() => mod.connect(null, use)));

	if (c == null) {
		noteLost('connect');

		return null;
	}

	conns[key] = c;
	live = true;

	return c;
}

/** Which connection a call rides. An absent, non-integer or absurd
 * `timeoutSec` is the process default rather than a refusal. */
function secOf(opts) {
	let want = (type(opts) == 'object') ? opts.timeoutSec : null;

	return (type(want) == 'int' && want >= 1 && want <= 300) ? want : mainSec;
}

/** One process-wide connection, reconnecting lazily. */
export function connect(timeoutSec) {
	if (type(timeoutSec) == 'int' && timeoutSec >= 1 && timeoutSec <= 300)
		mainSec = timeoutSec;

	return (connFor(mainSec) !== null);
};

/** The refusal shape, and the record `error()` reads back. */
function refuse(code, where) {
	lastStatus = code;
	lastReason = reasonFor(code);

	if (code == STATUS_CONNECTION_FAILED)
		noteLost(where);

	return { ok: false, status: code, reason: lastReason };
}

/** The last failure this file saw, or null. Not `bus.error()`: that slot is
 * consumed by the call that read it. */
export function error() {
	return (lastStatus == 0) ? null : { status: lastStatus, reason: lastReason };
};

/** Nothing went wrong, and the record says so. */
function cleared(answer) {
	lastStatus = 0;
	lastReason = null;

	return answer;
}

/**
 * `args` IS COERCED WHERE IT IS ABSENT AND REFUSED WHERE IT IS WRONG, which is
 * the one place §4's fifth convention gives way to the C. `args_get_named`
 * declares `"data", UC_OBJECT, OPTIONAL` (`ubus.c:863`) and `_args_get`
 * refuses a value of another type outright - `if (arg && type && t != type)
 * err_return(UBUS_STATUS_INVALID_ARGUMENT, …)` (`:115-116`) - so `objectOr`
 * alone would turn a caller's bug into a SUCCESSFUL CALL WITH NO ARGUMENTS.
 * For a mutating verb (`bind`, `pool_set`) that is a write nobody asked for.
 * An absent or null `args` stays `{}`: the router cannot tell those apart
 * either (`arg` falsy in `_args_get`), so refusing them would refuse
 * `call(obj, method)`.
 */
function argsOr(args) {
	return (args == null) ? {} : ((type(args) == 'object') ? args : null);
}

/**
 * One call. `{ok:true, data}` - data may legitimately be `null` - or
 * `{ok:false, status, reason}` with the NUMBER from `bus.error(true)`.
 */
export function call(object, method, args, opts) {
	let given = argsOr(args);

	if (given === null) {
		err('ubus.call(' + method + ') refused: args is ' + type(args) + ', not an object');

		return refuse(STATUS_INVALID_ARGUMENT, 'call ' + method);
	}

	let c = connFor(secOf(opts));

	if (c === null)
		return refuse(STATUS_CONNECTION_FAILED, 'call ' + method);

	counts.calls++;

	let data = attempt(() => c.call(object, method, given));

	if (data === RAISED) {
		err('ubus.call(' + method + ') raised: ' + lastRaise);

		return refuse(STATUS_UNKNOWN_ERROR, 'call ' + method);
	}

	let code = failedOn(c, 'call ' + method);

	return (code == 0) ? cleared({ ok: true, data: data }) : { ok: false, status: code, reason: lastReason };
};

/**
 * The same call without blocking this loop for `timeoutSec`. `cb(answer)`
 * takes `call()`'s own shape; `opts.settle` runs afterwards WHETHER OR NOT
 * `cb` raised, which is the busy-latch case [U2].
 *
 * Where the binding REFUSES the defer up front it has already invoked the
 * reply callback itself with the status alone (`ubus.c:984-992` pushes
 * `replycb` and `rv` and calls it with one argument, so `replied` is null), so
 * the `{ok:false}` returned here is bookkeeping for the caller and not a
 * second answer.
 */
export function callAsync(object, method, args, cb, opts) {
	let given = argsOr(args);
	let settle = (type(opts) == 'object' && type(opts.settle) == 'function') ? opts.settle : null;

	let wrapped = function(ret, replied) {
		let code = (type(ret) == 'int') ? ret : STATUS_UNKNOWN_ERROR;

		if (type(cb) == 'function' && attempt(() => cb((code == 0)
				? { ok: true, data: replied }
				: { ok: false, status: code, reason: reasonFor(code) })) === RAISED)
			err('ubus.callAsync(' + method + ') reply callback raised: ' + lastRaise);

		if (code == STATUS_CONNECTION_FAILED)
			noteLost('callAsync ' + method);

		if (settle !== null && attempt(settle) === RAISED)
			err('ubus.callAsync(' + method + ') settle raised: ' + lastRaise);
	};

	// THROUGH `wrapped`, NEVER PAST IT. Every refusal below this line answers
	// the caller's `cb` and runs its `settle` first: a `callAsync` that refuses
	// silently leaves the busy latch [U2] set for the life of the process,
	// which is the same outcome as the erased exception this whole file is
	// built around.
	if (given === null) {
		err('ubus.callAsync(' + method + ') refused: args is ' + type(args) + ', not an object');
		wrapped(STATUS_INVALID_ARGUMENT, null);

		return refuse(STATUS_INVALID_ARGUMENT, 'callAsync ' + method);
	}

	let c = connFor(secOf(opts));

	if (c === null) {
		wrapped(STATUS_CONNECTION_FAILED, null);

		return refuse(STATUS_CONNECTION_FAILED, 'callAsync ' + method);
	}

	counts.calls++;

	if (attempt(() => c.defer(object, method, given, wrapped)) === RAISED) {
		err('ubus.callAsync(' + method + ') raised: ' + lastRaise);

		return refuse(STATUS_UNKNOWN_ERROR, 'callAsync ' + method);
	}

	let code = failedOn(c, 'callAsync ' + method);

	return (code == 0) ? cleared({ ok: true }) : { ok: false, status: code, reason: lastReason };
};

/**
 * Is anybody answering to this name? TWO BRANCHES, because `uc_ubus_list`
 * (`ubus.c:557-582`) has two: it answers the array it filled when
 * `ubus_lookup` succeeded (`:581`), and NULL with the status set when it did
 * not - `if (rv != UBUS_STATUS_OK) { ucv_put(res); err_return(rv, NULL); }`
 * (`:576-579`). An empty array is "nobody", NOT_FOUND is "nobody", and any
 * other status is `null`: "the bus did not say", which is not "no".
 *
 * Which of the two a real ubusd produces for an unmatched exact name is not
 * proved anywhere in this tree - libubus is not vendored and the fake always
 * answers an array - so both branches are written and only one is under test.
 */
export function has(object) {
	let c = connFor(mainSec);

	if (c === null)
		return null;

	let found = attempt(() => c.list(object));

	if (type(found) == 'array')
		return (length(found) > 0);

	return (failedOn(c, 'has ' + object) == STATUS_NOT_FOUND) ? false : null;
};

/** `ubus_rpc_session` is a template key like any other from
 * `uc_ubus_object_call_args`'s point of view (`ubus.c:1441-1501`); it is the
 * session id rpcd added and no handler's business. */
export function stripSession(args) {
	let out = {};

	if (type(args) != 'object')
		return out;

	for (let key in args) {
		if (key != 'ubus_rpc_session')
			out[key] = args[key];
	}

	return out;
};

/** What a reply would cost on the wire, near enough to compare against
 * `UBUS_MSG_MAX` (§2.2 H3). The measurement itself is `bm.lib.size.bytes`,
 * which `bm.model.paging.guard` reads as well: two budgets measured two ways
 * would let a reply pass one gate and fail the next, and `model -> api` is
 * forbidden so neither of the two could own it (O65). */
export function replyBudget(value) {
	return bytes(value);
};

/** The request as a handler sees it: the session stripped, the envelope
 * coerced, and the bus's own request kept as `raw` so `defer`/`reply` can
 * reach its methods. The per-field types are blobmsg's already - the C
 * validated them against the method's template at `ubus.c:1441-1501` - so the
 * coercion §4's fifth convention asks for is the envelope, not each value. */
function inbound(request) {
	if (request == null)
		return { args: {}, info: {}, raw: null };

	return { args: stripSession(request.args), info: objectOr(request.info), raw: request };
}

/**
 * The bus's own request, given either shape.
 *
 * THE TYPE TEST IS A POSITIVE LIST OF TWO AND NOT `!= 'object'`, for the reason
 * the header gives at length: the request a handler is handed is a RESOURCE
 * (`ucode-src/lib/ubus.c:1553`, `ucv_resource_create_ex(vm, "ubus.request", …)`
 * - `type()` answers `"resource"`, `ucode-src/types.c:67`), and an
 * object-only guard would be green in every probe here and refuse every
 * request on the hardware. Both spellings are named instead.
 *
 * It exists at all because the guard below is not one a SCALAR survives.
 * `type(request.reply)` on an int, a double or a string raises "left-hand side
 * expression is not an array or object" before any test runs, so
 * `defer(7)`/`reply('x', …)` came back as a raised exception rather than the
 * refusal §4's first convention promises - the one convention this file's
 * whole exception fence exists to keep. `null`, `false`, `0` and `''` were
 * already answered by the loose `== null` above (D40); every other non-carrier
 * reached the property read. Measured over every export of every api file with
 * five argument shapes each: 1,325 calls, and this was two of the fourteen
 * that raised.
 */
function rawOf(request) {
	let kind = type(request);

	if (request == null || (kind != 'object' && kind != 'resource'))
		return null;

	if (type(request.reply) == 'function' || type(request.defer) == 'function')
		return request;

	return (request.raw != null) ? request.raw : null;
}

/**
 * Defer this request and hand back the marker to return. Two steps, both
 * required, AND BOTH CHECKED: `request.defer()` sets `callctx->deferred`
 * (`ubus.c:1145-1155`, the assignment at `:1153`) so the C leaves the request
 * open, and the marker tells the wrapper to return NOTHING rather than a
 * reply. Only the second without the first is the worst of the three states -
 * `uc_ubus_request_defer` answers NULL, not false, and sets no error, when
 * `uc_fn_thisval("ubus.request")` fails (`:1150-1151`), so a marker handed
 * back on that answer would consume the wrapper's return, leave `deferred`
 * false, and let `:1602-1612` finish the request NO_DATA while the handler
 * went on believing it may still reply. `=== true` and nothing looser.
 *
 * ITS TWO REFUSALS ANSWER `null`, AND NOT THE `{ok:false, reason}` ITS
 * NEIGHBOUR `reply()` ANSWERS. A T30 critic called that an api-answers
 * violation, and on the letter it is; it is kept, with the reason here rather
 * than in a report nobody reads next to the code. What comes back from this
 * function is not a report about a call - it is the MARKER the handler
 * RETURNS, and the wrapper reads a handler's return value as the reply to send
 * (`:1602-1612`). A refusal object is truthy and would be sent to the caller
 * as the reply body, on a request that was never deferred, which is strictly
 * worse than the falsy answer a handler can test. Both roads are logged with
 * `err` before they return, so nothing is silent - which is the half of
 * api-answers that matters here.
 */
export function defer(request) {
	let raw = rawOf(request);

	if (raw === null || type(raw.defer) != 'function') {
		err('ubus.defer: this request carries no defer() - only a request the bus handed a handler can be deferred');

		return null;
	}

	if (attempt(() => raw.defer()) !== true) {
		err('ubus.defer: the request refused to be deferred, so it must be answered now');

		return null;
	}

	return { deferred: true };
};

/**
 * The answer, later. `request.reply(obj)` (`ubus.c:1109-1143`) refuses a
 * second reply itself (`:1124-1125` "Reply has already been sent"), so there
 * is no latch here to disagree with it.
 *
 * `rcode` IS THE ONE WAY A BM HANDLER NAMES A UBUS STATUS - see the header,
 * which is where the reason the fence has no other way lives. It reaches
 * `uc_ubus_request_reply`'s own `"rcode", UC_INTEGER` argument (`:1120-1122`),
 * which clamps anything out of range to UNKNOWN_ERROR (`:1130-1131`). A
 * NEGATIVE one is refused here rather than passed: `code < 0` sets `more`
 * (`:1133-1134`) and leaves the request open for a further reply, which
 * nothing in this project sends and nothing would ever finish.
 */
export function reply(request, value, rcode) {
	let raw = rawOf(request);

	if (raw === null || type(raw.reply) != 'function')
		return { ok: false, reason: 'this request carries no reply() - it was never deferred, or it is not a bus request' };

	if (rcode != null && (type(rcode) != 'int' || rcode < 0))
		return { ok: false, reason: 'a reply status is a whole number and never negative - a negative one leaves the request open' };

	let sent = (rcode == null)
		? attempt(() => raw.reply(objectOr(value)))
		: attempt(() => raw.reply(objectOr(value), rcode));

	if (sent !== true)
		return { ok: false, reason: 'the reply was refused - a request is replied to once' };

	return { ok: true };
};

/**
 * THE PUBLISHED TEMPLATE, WITH THE SESSION KEY IN IT. See the header: without
 * this line every LuCI page in the app gets UBUS_STATUS_INVALID_ARGUMENT and
 * no handler runs. A COPY, not the caller's own object: `serve` must not
 * silently edit a table its caller may publish twice or assert on, and the
 * generated tables of §4.7 are shared data.
 */
function template(args) {
	let out = {};

	for (let key in objectOr(args))
		out[key] = args[key];

	// LAST, so a caller that named it something other than a string cannot
	// change what ubus declares - the type in this table IS the policy
	// (`ubus.c:1742-1800`), and rpcd sends the id as a string.
	out.ubus_rpc_session = '';

	return out;
}

/** One method, fenced. Everything §4.7's `serve` row lists happens here. */
function fence(name, mname, def) {
	return {
		args: template(def.args),

		call: function(request) {
			counts.served++;

			let out = attempt(() => def.call(inbound(request)));

			if (out === RAISED) {
				err('ubus: ' + name + '.' + mname + ' raised: ' + lastRaise);

				return { ok: false, internal: true, reason: 'the handler raised; see logread' };
			}

			// The marker is CONSUMED, never returned - see the header.
			if (type(out) == 'object' && out.deferred === true)
				return;

			if (type(out) != 'object') {
				err('ubus: ' + name + '.' + mname + ' answered ' + type(out) + ', not an object');

				return { ok: false, internal: true, reason: 'the handler answered nothing usable' };
			}

			return out;
		}
	};
}

/**
 * Publish an object. `null` when the name is taken - which on a router is
 * almost always a second copy of this daemon still holding it, and the
 * runtime's answer is to retry rather than to exit (§7) [F07].
 */
export function serve(name, table) {
	if (type(name) != 'string' || type(table) != 'object') {
		err('ubus.serve refused: a name is a string and a method table is an object');

		return null;
	}

	// Named for what it holds, not `fenced`: there is a FUNCTION of that name
	// below, and a local shadowing it here would be a trap for the next editor.
	let methods = {};

	for (let mname in table) {
		let def = table[mname];

		if (type(def) != 'object' || type(def.call) != 'function') {
			err('ubus.serve(' + name + ') refused: method ' + mname + ' has no call function');

			return null;
		}

		methods[mname] = fence(name, mname, def);
	}

	let c = connFor(mainSec);

	if (c === null)
		return null;

	let handle = orNull(attempt(() => c.publish(name, methods)));

	if (handle == null) {
		notice('ubus.serve(' + name + ') was refused (' + reasonFor(failedOn(c, 'serve ' + name)) +
			') - almost always a second copy already holding the name; the runtime retries');

		return null;
	}

	return handle;
};

/**
 * The floor under everything this file does not wrap itself. `ubus.guard(fn)`
 * writes the registry key `ubus.ex_handler` (`ubus.c:2520-2534`), which is what
 * `uc_ubus_vm_handle_exception` reads before it gives up and ends uloop. The
 * handler is wrapped in its own try/catch because a guard that raises takes
 * the `goto error` at `:617-622` and ends uloop anyway.
 */
export function guard(fn) {
	if (type(fn) != 'function')
		return false;

	let safe = function(e) {
		try {
			err('ubus: an exception reached the guard: ' + e);
			fn(e);
		}
		catch (inner) {
			// Deliberately silent, and the only such catch in this tree: this
			// is the last frame before `uloop_end()`.
		}

		return true;
	};

	return (attempt(() => mod.guard(safe)) === true);
};

/** A callback the C module invokes, wrapped where §4's sixth convention says
 * it must be. Two parameters covers all three arities: the listener's
 * `(type, data)`, the notify's one message object, the remove's one id. */
function fenced(label, fn) {
	return function(a, b) {
		if (type(fn) != 'function')
			return;

		if (attempt(() => fn(a, b)) === RAISED)
			err('ubus: ' + label + ' raised: ' + lastRaise);
	};
}

/** A broadcast event. `cb(type, data)` is the arity `uc_ubus_listener_cb`
 * pushes (`ubus.c:1953-1970`). */
export function listen(pattern, cb) {
	if (type(pattern) != 'string' || type(cb) != 'function')
		return null;

	let c = connFor(mainSec);

	if (c === null)
		return null;

	let handle = orNull(attempt(() => c.listener(pattern, fenced('listen(' + pattern + ') callback', cb))));

	if (handle == null)
		err('ubus.listen(' + pattern + ') was refused: ' + reasonFor(failedOn(c, 'listen ' + pattern)));

	return handle;
};

/**
 * An object's notifies. `onNotify` receives ONE object `{type, data, info}`
 * projected from the `ubus.request` resource (`ubus.c:2044-2069` calls the
 * common resource dispatcher at `:1541-1560`) and RETURNS NOTHING: the notify callback runs through
 * `uc_ubus_handle_reply_common` like a method handler does, so a returned
 * object would be sent back to the notifier as a reply - and a raised
 * exception would be fatal, which is why it is wrapped. `onRemove(id)` fires
 * with the id and nothing else (`:2071-2091`).
 *
 * `patterns` IS ALWAYS PASSED, defaulting to `[object]`: a libubus built with
 * `HAVE_UBUS_NEW_OBJ_CB` sets `sub.new_obj_cb` only when it was
 * (`ubus.c:2223-2226`) and then re-attaches the subscription by itself when a
 * matching object reappears. libubus is NOT VENDORED in this tree, so whether
 * that path exists is a property of the build; `resubscribe()` below is the
 * fallback the runtime's own timer calls after `onRemove`, and `selftest`
 * reports which of the two fired (§4.7 [U15]). It is valid ONLY after
 * `onRemove` - the object went away. After `onLost` the CONNECTION went away
 * and this handle is refused; the runtime calls `subscribe` again.
 *
 * AT LEAST ONE CALLBACK, CHECKED HERE, because the C's own check cannot fire
 * through this file. `uc_ubus_subscriber` refuses `if (!notify_cb &&
 * !remove_cb)` (`ubus.c:2207-2208`), but `fenced()` hands it a closure
 * whatever it was given, so a subscriber with no callbacks at all would
 * register and then answer every notify with a wrapper that does nothing -
 * which is not even the C's behaviour for a missing notify callback, where
 * `uc_ubus_subscriber_notify_cb` answers METHOD_NOT_FOUND (`:2055-2056`).
 * `listen` checks its callback; this now does too.
 */
export function subscribe(object, onNotify, onRemove, patterns) {
	if (type(object) != 'string')
		return null;

	if (type(onNotify) != 'function' && type(onRemove) != 'function') {
		err('ubus.subscribe(' + object + ') refused: a subscription needs a notify or a remove callback');

		return null;
	}

	let c = connFor(mainSec);

	if (c === null)
		return null;

	let pats = (type(patterns) == 'array' && length(patterns) > 0) ? patterns : [ object ];

	// Real callbacks carry a resource with prototype fields, while the fake
	// carries an object. Consumers get the same plain record in both cases.
	let notified = function(message) {
		if (type(onNotify) != 'function' || (type(message) != 'object' && type(message) != 'resource'))
			return;
		onNotify({ type: message.type, data: message.data, info: message.info });
	};
	let sub = orNull(attempt(() => c.subscriber(fenced('subscribe(' + object + ') notify callback', notified),
		fenced('subscribe(' + object + ') remove callback', onRemove), pats)));

	if (sub == null) {
		err('ubus.subscribe(' + object + ') could not register: ' + reasonFor(failedOn(c, 'subscribe ' + object)));

		return null;
	}

	// The connection this handle is bound to. `stale()` is what stops
	// `resubscribe()` and `remove()` reaching a `struct ubus_context` this
	// file has already let go of - see the header, and `noteLost`.
	let made = epoch;
	let stale = function(what) {
		if (made === epoch)
			return false;

		err('ubus.subscribe(' + object + ').' + what + ' refused: the connection it was made on is gone; subscribe again');

		return true;
	};

	let rejoin = function() {
		if (stale('resubscribe'))
			return false;

		// Pattern-capable libubus already attaches matching existing objects.
		// Repeated explicit joins also add another registration. Replace this
		// handle's registration so each notification arrives once. NOT_FOUND
		// is expected on builds without automatic subscription, or after a
		// publisher was removed; other detach failures must not add a copy.
		let detached = attempt(() => sub.unsubscribe(object));
		if (detached !== true && (detached === RAISED || attempt(() => c.error(true)) !== STATUS_NOT_FOUND))
			return false;

		return attempt(() => sub.subscribe(object)) === true;
	};

	if (!rejoin()) {
		notice('ubus.subscribe(' + object + '): the object is not on the bus yet; the runtime retries');
		attempt(() => sub.remove());

		return null;
	}

	return {
		subscriber: sub,
		object: object,
		patterns: pats,
		resubscribe: rejoin,
		remove: () => (!stale('remove') && attempt(() => sub.remove()) === true)
	};
};

/** `bus.event` (`ubus.c:2012-2035`). What `api/uci.commit` calls, and it reads
 * `=== true`, so this answers a boolean and never a handle. */
export function event(kind, data) {
	if (type(kind) != 'string')
		return false;

	let c = connFor(mainSec);

	if (c === null)
		return false;

	if (attempt(() => c.event(kind, objectOr(data))) === true)
		return true;

	failedOn(c, 'event ' + kind);

	return false;
};

/** What this file has done, for `selftest` and for a probe. */
export function stats() {
	return {
		calls: counts.calls,
		served: counts.served,
		lost: counts.lost,
		connections: length(conns),
		connected: live
	};
};

/** Between blocks of a probe. The connections and the handlers stay. */
export function resetStats() {
	counts = { calls: 0, served: 0, lost: 0 };
	lastStatus = 0;
	lastReason = null;
};
