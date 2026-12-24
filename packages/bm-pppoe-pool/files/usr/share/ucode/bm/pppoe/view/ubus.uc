// `bm.pppoe`'s ubus view: one decoder and one formatter per method, over the
// generated argument templates - `bm/pppoe/view/methods_gen.uc`, which
// `scripts/gen-contract.mjs` writes from `packages/contract/bm.pppoe.json` and
// this file never edits.
//
// WHY A DECODE/FORMAT PAIR AND NOT A BARE FUNCTION, the way
// `bm/pppoe/service.uc`'s `method(args, fn)` was. That file could call the
// controller directly because it never held a request open: it ran the verb and
// replied with whatever came back, and for the five guarded verbs it could only
// do that by running them on a road where `bm.agent` answers before the call
// returns - `forwarded()`, and the sentence it printed when that stopped being
// true. Holding a request open needs `bm.api.ubus.defer`/`.reply`, and
// `view -> api` is a refused edge (`packages/docs/layers.md#table:edges`). So
// this file turns a bus call's raw `args` into the argument list a controller
// takes (`decode`) and whatever that controller eventually answers into the
// reply shape this object's callers already parse (`format`), and hands both to
// `bm.pppoe.ctl.router.route`, which owns the request.
//
// THE THIRTEEN EXISTING PAIRS ARE `pppoe/service.uc`'s METHOD TABLE,
// ARGUMENT FOR ARGUMENT. Nothing here decides a new default or reads a field
// the 2.5.0 method did not; `packages/ci/probes/contract/baseline_2_5_0.uc`
// recorded what every one of them answers and
// `packages/ci/probes/view/pppoe_ubus.uc` replays the same fixtures through this
// file and diffs the two. `reload` is the fourteenth and is new at apiVersion 6.
//
// `ubus_rpc_session` IS NOT STRIPPED HERE, and that is not an omission. LuCI's
// dispatcher appends it to whatever a page sends and ucode's publish refuses any
// named argument the template does not declare, which is why the generated table
// declares it on all fourteen; taking it back off is `bm.api.ubus.serve`'s
// fence's job (`inbound()`), and doing it in two places would be two places to
// disagree about one key.
//
// A METHOD IN THE GENERATED TABLE WITH NO ENTRY HERE IS NOT SILENTLY DROPPED.
// `table()` below still publishes it, against a handler that always answers
// `internal:true` naming itself - a contract regenerated ahead of this file
// having caught up is a loud reply on the wire, not a method that quietly
// stopped existing. The same is true one layer down: a method this file decodes
// but `ctl/router.uc` does not bind answers `internal:true` from there.

import { methods as GENERATED } from 'bm.pppoe.view.methods_gen';
import { route } from 'bm.pppoe.ctl.router';
import { served } from 'bm.pppoe.ctl.sessions';

/** `pppoe/service.uc`'s own reading, kept: a caller may leave an argument out
 * entirely, or send it as the wrong ubus type, and neither must raise on a
 * `decode` that expected a string. */
function text(value) {
	return (type(value) == 'string') ? value : '';
}

/** The formatter for every method whose reply is exactly what its controller
 * answered - all fourteen of them today. Named rather than fourteen copies of
 * the same arrow, so the table below reads as a list of the few that would
 * differ if any did. */
function identity(answer, argv) {
	return answer;
}

/**
 * `offset`/`limit`/`filter`/`sort`, copied over ONLY where the caller actually
 * sent one.
 *
 * `bm.model.paging.normalize` reads absence and `null` as two different
 * questions - a page size the caller never mentioned takes the legacy road,
 * one sent as `null` would not - so a key this function filled in with a
 * default of its own would silently answer a question nobody asked, and for
 * `sessions` it would take every 2.5.0 caller off the unwindowed road it has
 * always had.
 */
function pagingArgs(a) {
	let out = {};

	for (let key in [ 'offset', 'limit', 'filter', 'sort' ]) {
		if (exists(a, key) && a[key] != null)
			out[key] = a[key];
	}

	return out;
}

/**
 * Method name -> `{decode(args) -> argv, format(answer, argv) -> reply}`.
 *
 * Private: `verbs()` below is the only door a probe needs onto the set of
 * names. The five guarded verbs hand their whole argument object through
 * UNCHANGED, `guard` included - that key is what `bm.ctl.guarded.route()`
 * reads to decide between `off`, `arm` and joining a snapshot, and a decode
 * that dropped it would run every write unguarded while answering the same
 * reply keys (`loose(null)` is `{armed:false}`, so even the `guard` record
 * would still be there).
 */
const VERBS = {
	info: { decode: (a) => [ a.members ], format: identity },
	stats: { decode: (a) => [], format: identity },

	sessions: {
		decode: (a) => [ { id: text(a.id), scope: text(a.scope), ...pagingArgs(a) } ],
		format: identity
	},

	carriers: { decode: (a) => [ pagingArgs(a) ], format: identity },

	// The same gate every mutation runs; nothing is written, so it is not on
	// §5.2's arming list and takes no `done`.
	pool_check: { decode: (a) => [ a ], format: identity },

	pool_create: { decode: (a) => [ a ], format: identity },
	pool_add: { decode: (a) => [ a ], format: identity },
	pool_set: { decode: (a) => [ a ], format: identity },
	pool_delete: { decode: (a) => [ a ], format: identity },

	action: { decode: (a) => [ a ], format: identity },

	settings_get: { decode: (a) => [], format: identity },
	settings_set: { decode: (a) => [ a ], format: identity },

	reconcile: { decode: (a) => [], format: identity },

	// New at apiVersion 6. T51's `reload_service()` is the caller.
	reload: { decode: (a) => [], format: identity }
};

/** The handler a method with no `VERBS` entry gets: loud rather than absent.
 * `packages/ci/probes/view/pppoe_ubus.uc` asserts no such method exists on the
 * shipped contract; this is what a caller sees the day a regeneration runs
 * ahead of this file catching up with it. */
function missingDecoder(name) {
	return function() {
		return { ok: false, internal: true, reason: 'bm.pppoe ' + name + ' has no decoder in this build' };
	};
}

/**
 * One published method's `call`.
 *
 * `req` is whatever door reached it: the `{args, info, raw}` shape
 * `bm.api.ubus.serve`'s fence builds, or a plain `{args}` a probe built by hand
 * - the type test below reads `args` off either, and `route` itself decides
 * whether the request in front of it can be deferred.
 *
 * THE COUNTER IS BUMPED HERE, which is what `ctl/sessions.uc`'s own comment
 * says it will be: a call that arrived over ubus is counted, and a probe or a
 * CLI reaching past the door into a controller is not. It is bumped BEFORE the
 * route, so a method whose controller is unbound still counts as a call this
 * process answered - it answered a refusal, which is an answer.
 */
function handlerFor(row, verb) {
	return function(req) {
		served();

		let given = (type(req) == 'object' || type(req) == 'resource') ? req.args : null;
		let a = (type(given) == 'object') ? given : {};

		return route(row, req, verb.decode(a), verb.format);
	};
}

/** Every method name this file carries a decoder for, sorted - what a probe
 * checks against the generated contract's own method set. */
export function verbs() {
	return sort(keys(VERBS));
};

/**
 * `{name: {args, call}}`, ready for `bm.api.ubus.serve('bm.pppoe', ...)`.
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
		let verb = exists(VERBS, name) ? VERBS[name] : null;

		out[name] = {
			args: row.args,
			call: (verb != null) ? handlerFor(row, verb) : missingDecoder(name)
		};
	}

	return out;
};
