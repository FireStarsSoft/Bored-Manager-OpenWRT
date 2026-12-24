// `bm.wanbind`'s seventeen decoders that can change something on the router -
// the five seat verbs, the one-to-one bindings, `settings_set`, the instance
// pair, the two batch forms, `reload`, `reconcile`, `flush` and the hotplug
// hook's own `lease`. One `decode(args) -> argv` per method, over the
// generated argument templates (`bm/wanbind/view/methods_gen.uc`), the same
// contract `view/ubus_read.uc` decodes the read side of.
//
// NONE OF THESE SEVENTEEN NEEDS `text()` OR `pagingArgs()`. Every one takes its
// whole args object unchanged - `[a]`, or `[]` for the two that take nothing -
// because the FIELD-level reading a decoder would otherwise do here is already
// the controller's job: `bindCtl.bind` reads `args.pref`/`args.table` off the
// object it is handed, `settingsCtl.set` reads each of its own keys with its
// own `pickFlag`/`pickNumber`, and neither of them is a page of rows a paging
// key could narrow. So this file imports neither helper from
// `bm.wanbind.view.ubus_read` - the day a write DOES need one, it is one
// import away, not a second copy.
//
// `flush` IS `[a]`, `a` BEING THE WHOLE ARGS OBJECT, NOT `[a, opts]`. The
// contract says so in so many words: "ONE argument, never an `opts`: a bus
// caller must never reach the no-state mode." `bm.wanbind.ctl.flush.flush` has a
// second, `state`, parameter that lets a CALLER WITHOUT A RUNNING DAEMON hand
// it a facts store read some other way - `bm.wanbind.ctl.offline.flush` is
// that caller - and a bus request always has a live daemon behind it,
// so this decoder must never reach for that second argument at all. Reaching
// for it here would not be a wrong value, it would be a request answered from
// state nobody read.
//
// `bind` IS THE ONE FORMATTER THAT IS NOT `identity`. `receipt` below is
// `bm/wanbind/service.uc`'s own `receipt(done)`, moved rather than rewritten -
// see its own doc comment for what changed and what did not.

import * as bindCtl from 'bm.wanbind.ctl.bind';

/** The formatter for every write here except `bind` - sixteen of the
 * seventeen answer exactly what their controller answered. */
function identity(answer, argv) {
	return answer;
}

/**
 * `bind`'s reply: the row a surface draws, beside what the write said it did.
 *
 * `ctl/bind.bind` answers what it WROTE - an id, whether a pass is already due,
 * and the guard record - and the row comes from `ctl/bind.bindings`, the read
 * verb. Composed here, at the door, so a write controller does not reach for a
 * surface's answer (T61, D328). The reply keys are 2.5.0's plus `guard`.
 *
 * Moved verbatim from `bm/wanbind/service.uc`'s `receipt(done)` (T63 and earlier): that
 * file called its one argument `done`, because it was the callback a guarded
 * write's reply arrived through; every format function `bm.wanbind.ctl.router.
 * route` calls is `(answer, argv)`, so the parameter is renamed to match what
 * it is now, without changing anything it reads or returns.
 */
function receipt(answer, argv) {
	if (type(answer) != 'object' || answer.ok !== true)
		return answer;

	let listed = bindCtl.bindings(answer.id);
	let row = length(listed.bindings) ? listed.bindings[0] : null;
	let out = answer.pending
		? { ok: true, pending: true, due: answer.due, binding: row }
		: { ok: true, binding: row };

	if (exists(answer, 'guard'))
		out.guard = answer.guard;

	return out;
}

/**
 * Method name -> `{decode(args) -> argv, format(answer, argv) -> reply}`, for
 * every method this file owns.
 *
 * Private: `view/ubus.uc`'s `verbs()` is the only door a probe needs onto the
 * set of names.
 */
export const WRITES = {
	// The hook's call. Named for what it carries rather than for what it makes
	// happen, because what it makes happen is the daemon's decision.
	lease: { decode: (a) => [ a ], format: identity },

	pin: { decode: (a) => [ a ], format: identity },
	reassign: { decode: (a) => [ a ], format: identity },
	unassign: { decode: (a) => [ a ], format: identity },
	release: { decode: (a) => [ a ], format: identity },

	bind: { decode: (a) => [ a ], format: receipt },
	unbind: { decode: (a) => [ a ], format: identity },
	bind_check: { decode: (a) => [ a ], format: identity },

	settings_set: { decode: (a) => [ a ], format: identity },

	instance_check: { decode: (a) => [ a ], format: identity },
	instance_set: { decode: (a) => [ a ], format: identity },
	instance_delete: { decode: (a) => [ a ], format: identity },

	bind_many: { decode: (a) => [ a ], format: identity },
	unbind_many: { decode: (a) => [ a ], format: identity },

	reload: { decode: (a) => [], format: identity },

	reconcile: { decode: (a) => [ a ], format: identity },
	flush: { decode: (a) => [ a ], format: identity }
};
