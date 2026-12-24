// `bm.wanbind`'s ubus door: `verbs()`, the uncounted `call()` and the
// published `table()`, over the decoders `view/ubus_read.uc` and
// `view/ubus_write.uc` hold and the generated argument templates
// (`bm/wanbind/view/methods_gen.uc`, which `scripts/gen-contract.mjs` writes
// from `packages/contract/bm.wanbind.json` and this file never edits).
//
// WHY A DECODE/FORMAT PAIR AND NOT A BARE FUNCTION, the way `bm/wanbind/service.uc`'s
// `method(args, fn)` was before T64. That file could call a controller
// directly because it never held a request open itself: `guarded()` ran the
// write and replied with whatever `done` was handed. Holding a request open
// needs `bm.api.ubus.defer`/`.reply`, and `view -> api` is a refused edge
// (`packages/docs/layers.md#table:edges`), so that machinery moved to
// `bm.wanbind.ctl.router` - a `ctl` file, which may import `api`. This
// file's job is the half on THIS side of that boundary: turn a bus call's raw
// `args` into the argument list a controller takes (`decode`) and whatever
// that controller eventually answers into the reply shape this object's
// callers already parse (`format`), and hand both to `router.route`, which
// owns the request.
//
// WHY THREE FILES AND NOT ONE, the way `bm/pppoe/view/ubus.uc` is. The design
// names `view/ubus_read.uc` and `view/ubus_write.uc` for the twelve reads and
// seventeen writes - a read/write split this feature draws because a
// write's decoder is also where a probe or a future gate goes looking for
// "does this method ever change something", and putting all twenty-nine in
// one file the size `bm/pppoe/view/ubus.uc` is for fourteen would have pushed
// past this layer's `ubus*.uc` ceiling besides. `ubus.uc` - this file - is the
// door every feature's runtime imports by the same basename regardless of how
// many files sit behind it: `wanbindd.uc` is a shim since T66 that imports
// `table()` off this file directly, not off the deleted `bm/wanbind/service.uc`.
//
// `ubus_rpc_session` IS STRIPPED HERE, IN BOTH `call()` AND `table()`'s
// HANDLER - and that is NOT the same answer `bm/pppoe/view/ubus.uc` gives its
// own header's version of this question. That file leaves the key alone and
// relies on `bm.api.ubus.serve`'s fence (`inbound()`) to take it back off
// before a handler ever sees it - correct there, because every pool-daemon
// caller reaches it through that fence. This file strips the key anyway: the
// uncounted door (`call()`) never goes through `serve` at all, so nothing else
// would strip `ubus_rpc_session` off an argument object a direct caller built to
// look like a bus request. `table()`'s own handler stripped it that way too
// before T66, when `wanbindd.uc` published with a raw `bus.publish()` and no
// fence stood between a bus caller and this file at all - the same fact
// `bm/wanbind/service.uc`'s own header once recorded about the inline road.
// `bm.wanbind.runtime.daemon` publishes through `serve` since T66, whose
// `inbound()` strips the key FIRST; this file's own `delete` runs second, on a
// key already gone, which costs nothing and keeps `call()`'s road covered.
//
// A METHOD IN THE GENERATED TABLE WITH NO ENTRY HERE IS NOT SILENTLY DROPPED.
// `table()` below still publishes it, against a handler that always answers
// `internal:true` naming itself - a contract regenerated ahead of this file
// having caught up is a loud reply on the wire, not a method that quietly
// stopped existing. The same is true one layer down: a method this file
// decodes but `ctl/router.uc` does not bind answers `internal:true` from
// there instead.

import { methods as GENERATED } from 'bm.wanbind.view.methods_gen';
import { READS } from 'bm.wanbind.view.ubus_read';
import { WRITES } from 'bm.wanbind.view.ubus_write';
import { route } from 'bm.wanbind.ctl.router';
import { served } from 'bm.wanbind.ctl.info';

/** `READS[name]`, then `WRITES[name]`, then neither - the one lookup both
 * `call()` and `table()`'s handler need, kept in one place so the two doors
 * cannot disagree about which set a name belongs to. */
function verbFor(name) {
	if (exists(READS, name))
		return READS[name];

	if (exists(WRITES, name))
		return WRITES[name];

	return null;
}

/** The answer a method with no decoder gets: loud rather than absent. Shared
 * by `call()` and `table()`'s handler, so a caller reaching either door for a
 * name this file has not caught up with sees the same sentence. */
function noDecoder(name) {
	return { ok: false, internal: true, reason: 'bm.wanbind ' + name + ' has no decoder in this build' };
}

/** Every method name this file carries a decoder for, sorted - what
 * `packages/ci/probes/view/wanbind_ubus.uc` checks against the generated
 * contract's own method set, and what `service.uc` never had: the legacy
 * module never needed this door before T64 and never gained a new export for
 * it before its own deletion at T66. */
export function verbs() {
	let names = {};

	for (let name in READS)
		names[name] = true;
	for (let name in WRITES)
		names[name] = true;

	return sort(keys(names));
};

/**
 * The uncounted door: a caller reaching this file directly, past `table()`'s
 * published handler - `bm/wanbind/service.uc`'s seven guarded wrappers reached
 * it this way before T66's deletion; today only a probe or future CLI wants a
 * controller's answer without a bus call in the middle.
 *
 * UNCOUNTED ON PURPOSE, the same rule `ctl/info.uc`'s `served()` states for
 * itself: a call that arrived over ubus is counted, and one that reached this
 * object by importing it directly is not. `table()`'s handler is the only
 * place `served()` is called.
 */
export function call(name, args) {
	let given = (type(args) == 'object') ? args : {};

	let a = {};
	for (let key in given)
		a[key] = given[key];
	delete a.ubus_rpc_session;

	let verb = verbFor(name);

	if (verb === null)
		return noDecoder(name);

	return route(GENERATED[name], null, verb.decode(a), verb.format);
};

/**
 * One published method's `call`, counted.
 *
 * `req` is whatever door reached it: the `{args, info, raw}` shape
 * `bm.api.ubus.serve`'s fence builds (T66's runtime), or the ubus request
 * RESOURCE a raw `bus.publish()` handed a handler (`wanbindd.uc`, before T66) - the
 * type test below reads `args` off either, and `router.route` itself decides
 * whether the request in front of it can be deferred.
 *
 * THE COUNTER IS BUMPED HERE, FIRST, whatever happens next: a call that
 * arrived over the bus is counted even when this build has no decoder for it
 * or `ctl/router.uc` does not bind its controller - it still answered a
 * refusal, which is an answer.
 */
function handlerFor(name, row, verb) {
	return function(req) {
		served();

		let raw = (type(req) == 'object' || type(req) == 'resource') ? req.args : null;
		let given = (type(raw) == 'object') ? raw : {};

		let a = {};
		for (let key in given)
			a[key] = given[key];
		delete a.ubus_rpc_session;

		if (verb === null)
			return noDecoder(name);

		return route(row, req, verb.decode(a), verb.format);
	};
}

/**
 * `{name: {args, call}}`, ready for `bm.api.ubus.serve('bm.wanbind', ...)` -
 * which is what `bm.wanbind.runtime.daemon` calls it for since T66. Before
 * that, `bm/wanbind/service.uc`'s `export const methods` was called with it
 * once, at module scope, for `wanbindd.uc`'s raw `bus.publish()` to hand out.
 *
 * `args` is carried straight off the generated table - it is a type template,
 * not a value, and this file has no reason to touch it - so the
 * `ubus_rpc_session` key the generator writes into every entry keeps arriving
 * exactly where LuCI's dispatcher expects to find it declared.
 */
export function table() {
	let out = {};

	for (let name in GENERATED) {
		let row = GENERATED[name];
		let verb = verbFor(name);

		out[name] = { args: row.args, call: handlerFor(name, row, verb) };
	}

	return out;
};
