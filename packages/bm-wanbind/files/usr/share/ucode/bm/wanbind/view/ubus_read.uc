// `bm.wanbind`'s twelve read-only decoders - one `decode(args) -> argv` per
// method, over the generated argument templates (`bm/wanbind/view/methods_gen.uc`,
// which `scripts/gen-contract.mjs` writes from `packages/contract/bm.wanbind.json`
// and this file never edits).
//
// WHICH METHODS ARE HERE, AND WHY `events` IS ONE OF THEM DESPITE
// `access:'none'`. This file's membership is drawn by what a method DOES, not
// by its ACL bucket: info, stats, assignments, waiting,
// events, bindings, layout, wans, settings_get, rules, rule_explain, verify -
// twelve methods that never write anything, whatever a caller sends. `events`
// sits beside `lease` on the "none" bucket for the same reason `bm.agent
// devices`/`interfaces` did at T42 (no LuCI view calls it yet, so the ACL is
// the shortest one that works) - it is exactly as read-only as `bindings`, and
// belongs with the other reads rather than with `lease`, which mutates a queue.
//
// TWO HELPERS LIVE HERE, ABOVE `READS`, BECAUSE `view/ubus_write.uc` NEEDS
// NEITHER TODAY. Every one of the seventeen writes takes its whole args object
// unchanged (`[a]`) - `bind_many`'s `bindings` array and `settings_set`'s
// numbers are read by their controllers, not by a decoder - so `text()` and
// `pagingArgs()` have no caller on that side of the split. They are exported
// from here rather than duplicated, so the day a write DOES need one of them
// there is exactly one copy to import, matching the note in `view/ubus.uc`'s
// header about `bm.wanbind.view.ubus_write` importing them "if needed".
//
// EVERY DECODE BELOW READS `a` DEFENSIVELY, the same discipline
// `bm/pppoe/view/ubus.uc`'s `text()` documents: a caller may leave an argument
// out entirely or send it as the wrong ubus type, and none of that may raise.
// `a` itself never needs that guard here - `view/ubus.uc` hands every decoder a
// plain object, built fresh per call - so the guard lives at the FIELD, in
// `text()`, not at the argument.

/** `pppoe/service.uc`'s own reading, kept: a caller may leave an argument out
 * entirely, or send it as the wrong ubus type, and neither must raise on a
 * `decode` that expected a string. */
export function text(value) {
	return (type(value) == 'string') ? value : '';
};

/**
 * `offset`/`limit`/`filter`/`sort`, copied over ONLY where the caller actually
 * sent one.
 *
 * `bm.model.paging.asked` reads absence and `null` as two different
 * questions - a page size the caller never mentioned takes the legacy road,
 * one sent as `null` would not - so a key this function filled in with a
 * default of its own would silently answer a question nobody asked. Copied
 * verbatim from `bm/pppoe/view/ubus.uc`'s `pagingArgs`, this function's own
 * precedent.
 */
export function pagingArgs(a) {
	let out = {};

	for (let key in [ 'offset', 'limit', 'filter', 'sort' ]) {
		if (exists(a, key) && a[key] != null)
			out[key] = a[key];
	}

	return out;
};

/** The formatter for every read below - every one of the twelve answers
 * exactly what its controller answered. Named rather than left as twelve
 * copies of the same arrow, so `READS` reads as a list of decoders and the one
 * write that needs a REAL formatter (`bind`'s receipt, in `view/ubus_write.uc`)
 * stands out for being the exception. */
function identity(answer, argv) {
	return answer;
}

/**
 * Method name -> `{decode(args) -> argv, format(answer, argv) -> reply}`, for
 * every method this file owns.
 *
 * Private: `view/ubus.uc`'s `verbs()` is the only door a probe needs onto the
 * set of names, the same way `bm/pppoe/view/ubus.uc`'s `VERBS` is private to
 * that file.
 */
export const READS = {
	options: { decode: (a) => [ a ], format: identity },
	info: { decode: (a) => [ { support: a.support === true } ], format: identity },
	stats: { decode: (a) => [], format: identity },

	assignments: {
		decode: (a) => [ text(a.instance), a ],
		format: identity
	},

	// `waiting`'s second argument is `a` ITSELF, never `pagingArgs(a)`:
	// `ctl/seats.waiting(id, opts)` also reads `include_reserved` off the same
	// object, a key `pagingArgs` would drop on the floor. Narrowing this
	// one to the four paging keys would silently turn every `include_reserved`
	// a caller sends into the same request as one that never sent it.
	waiting: { decode: (a) => [ text(a.instance), a ], format: identity },

	// `access:'none'`, and read-only regardless - see the header.
	events: {
		decode: (a) => [ text(a.instance), pagingArgs(a) ],
		format: identity
	},

	bindings: {
		decode: (a) => [ text(a.id), text(a.source), pagingArgs(a) ],
		format: identity
	},

	layout: { decode: (a) => [ pagingArgs(a) ], format: identity },
	wans: { decode: (a) => [ pagingArgs(a) ], format: identity },

	settings_get: { decode: (a) => [], format: identity },

	// The three left over from `ctl/monitor.uc` and `ctl/verify.uc` take their
	// whole args object, exactly as `service.uc`'s legacy table handed them
	// straight to `monitorCtl.rulesReport(args)` / `.ruleExplain(args)` /
	// `verifyCtl.verify(args)`.
	rules: { decode: (a) => [ a ], format: identity },
	rule_explain: { decode: (a) => [ a ], format: identity },
	verify: { decode: (a) => [ a ], format: identity }
};
