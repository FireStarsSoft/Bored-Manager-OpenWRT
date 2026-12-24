// `bm.agent`'s ubus view: one decoder and one formatter per method, over the
// generated argument templates - `bm/agent/view/methods_gen.uc`, which
// `scripts/gen-contract.mjs` writes from `packages/contract/bm.agent.json`
// and this file never edits.
//
// WHY A DECODE/FORMAT PAIR AND NOT A BARE FUNCTION, the way `bm/agent.uc`'s
// `method(args, fn)` was. That file could call the controller directly
// because it never had to defer - it replied with whatever the wrapped
// function RETURNED, and `bm/agent.uc:186-196` is the paragraph that says why
// that stopped being true the moment a verb needed to ask another daemon
// without blocking this one's own loop. Deferring needs `bm.api.ubus.defer`/
// `.reply`, and `view -> api` is a refused edge
// (`packages/docs/layers.md#table:edges`) - so this file cannot do it itself.
// What it CAN do is turn a bus call's raw `args` into the exact positional
// list a controller takes (`decode`) and turn whatever that controller
// eventually answers into the exact reply shape `bm/agent.uc`'s callers
// already parse (`format`), and hand both to `bm.agent.ctl.router.route`,
// which owns the request, the defer/reply pair, and the counter.
//
// THE 22 EXISTING DECODERS AND FORMATTERS ARE `bm/agent.uc:91-218`
// TRANSCRIBED, ARGUMENT FOR ARGUMENT. Nothing here decides a new default or
// reads a field the 2.5.0 method did not; `packages/ci/probes/contract/
// baseline_2_5_0.uc` recorded what every one of them answers and
// `packages/ci/probes/view/agent_ubus.uc` replays the same fixtures through
// this file and diffs the two.
//
// A METHOD IN THE GENERATED TABLE WITH NO ENTRY HERE IS NOT SILENTLY DROPPED.
// `table()` below still publishes it, against a handler that always answers
// `internal:true` naming itself - a contract regenerated ahead of this file
// having caught up is a loud reply on the wire, not a method that quietly
// stopped existing.

import { methods as GENERATED } from 'bm.agent.view.methods_gen';
import { route } from 'bm.agent.ctl.router';
import { RELEASE } from 'bm.version';

/** `bm/agent.uc:81-83`, kept word for word: a caller may leave an argument
 * out entirely, or send it as the wrong ubus type, and neither must raise on
 * a `decode` that expected a string. */
function text(value) {
	return (type(value) == 'string') ? value : '';
}

/** The formatter for every method whose reply is exactly what its controller
 * answered - most of them. Named rather than eighteen copies of the same
 * arrow, so the table below reads as a list of the FEW that differ. */
function identity(answer, argv) {
	return answer;
}

/** `offset`/`limit`/`filter`/`sort`, copied over ONLY where the caller
 * actually sent one. `bm.model.paging.normalize` reads absence and `null`
 * as two different questions - a page size the caller never mentioned takes
 * the model's own default, one sent as `null` would not - so a key this
 * function fills in with a default of its own would silently answer a
 * question nobody asked. */
function pagingArgs(a) {
	let out = {};

	for (let key in [ 'offset', 'limit', 'filter', 'sort' ]) {
		if (exists(a, key) && a[key] != null)
			out[key] = a[key];
	}

	return out;
}

/** `bm/agent.uc:208-215`, unchanged: only a field the caller actually sent,
 * and only when it is the right type and (for the four kernel limits)
 * strictly positive - a bare `0` is below every floor `tune.apply` enforces,
 * so it can never mean "set this to zero" and is read as "not sent" instead. */
function tuneWanted(a) {
	let wanted = {};

	for (let key in [ 'conntrack_max', 'gc_thresh1', 'gc_thresh2', 'gc_thresh3' ]) {
		if (type(a[key]) == 'int' && a[key] > 0)
			wanted[key] = a[key];
	}

	if (type(a.flow_offload) == 'bool')
		wanted.flow_offload = a.flow_offload;

	return wanted;
}

/**
 * The `guard` key of `update_apply`/`update_rollback`, which was a bool until
 * apiVersion 4 and is §6a's string from it.
 *
 * FOUR SPELLINGS ANSWER A BOOL, because that is what `bm/agent/ctl/update.uc`
 * has always taken and its meaning has not changed: `'off'` and `false` run
 * bare, `'arm'` and `true` arm. An ABSENT key and `''` arm too - these two
 * verbs are the exception to the policy road, their guard has defaulted on
 * since apiVersion 3 (`bm/agent.uc:149-151`). Boolean values remain accepted
 * by this in-process adapter; the published API 4 ubus template requires a
 * string and rejects a boolean before this decoder runs. A bus client must
 * use the argument shape for the agent version it discovered.
 *
 * ANYTHING ELSE IS A SNAPSHOT ID, AND IT COMES THROUGH AS A STRING so the
 * controller can refuse it by name. These two arm a guard of their OWN, named
 * after the release they are installing, and cannot run inside somebody
 * else's; answering `ok` while ignoring the id the caller named would leave
 * that caller believing it was covered by a guard that is about to restore a
 * different change.
 */
function updateGuard(value) {
	if (type(value) == 'bool')
		return value;

	let said = (type(value) == 'string') ? lc(trim(value)) : '';

	if (said == '' || said == 'arm')
		return true;

	if (said == 'off')
		return false;

	return trim(value);
}

/**
 * Method name -> `{decode(args) -> argv, format(answer, argv) -> reply}`,
 * for the 22 methods `bm/agent.uc` answered and the 9 T40-T42 add. Private:
 * `verbs()` below is the only door a probe needs onto the set of names.
 */
const VERBS = {
	info: { decode: (a) => [], format: identity },
	stats: { decode: (a) => [], format: identity },

	// A ubus reply is an object, so a list travels under a name rather than
	// bare - `bm/agent.uc:95-97`, kept word for word.
	config_list: { decode: (a) => [], format: (answer) => ({ snapshots: answer }) },

	config_show: {
		decode: (a) => [ text(a.id) ],
		format: (answer, argv) => answer ? answer : { ok: false, reason: 'no snapshot called ' + argv[0] }
	},

	config_diff: { decode: (a) => [ text(a.id) ], format: identity },

	config_export: {
		decode: (a) => [ text(a.id) ],
		format: (answer, argv) => (type(answer) == 'string')
			? { ok: true, id: argv[0], text: answer }
			: { ok: false, reason: 'no snapshot called ' + argv[0] + ', or nothing in it could be read' }
	},

	// `guard` reaches the controller as the caller spelled it - the run/arm/join
	// table is `bm/ctl/guarded.uc`'s and is read once, in
	// `bm/agent/ctl/guard.uc restoreGuarded`. Decoding it to a bool here would
	// be that table's second copy, and the one that loses `join`.
	config_restore: {
		decode: (a) => [ text(a.id), { dryRun: a.dry_run === true, guard: text(a.guard) } ],
		format: identity
	},

	config_snapshot: {
		decode: (a) => [ length(text(a.reason)) ? text(a.reason) : 'manual' ],
		format: identity
	},

	config_delete: { decode: (a) => [ text(a.id) ], format: identity },

	guard_arm: {
		decode: (a) => [ {
			timeout: (type(a.timeout) == 'int' && a.timeout > 0) ? a.timeout : null,
			reason: text(a.reason)
		} ],
		format: identity
	},
	guard_confirm: { decode: (a) => [], format: identity },
	guard_cancel: { decode: (a) => [], format: identity },
	guard_status: { decode: (a) => [], format: identity },

	update_check: { decode: (a) => [ {} ], format: identity },

	update_apply: {
		decode: (a) => [ {
			dryRun: a.dry_run === true,
			guard: updateGuard(a.guard),
			timeout: (type(a.timeout) == 'int' && a.timeout > 0) ? a.timeout : null
		} ],
		format: identity
	},

	update_rollback: {
		decode: (a) => [ {
			guard: updateGuard(a.guard),
			timeout: (type(a.timeout) == 'int' && a.timeout > 0) ? a.timeout : null
		} ],
		format: identity
	},

	// O85. `bm.agent.ctl.update.status` answers `{state, step, from, to,
	// packages, at, job, migrated, reason, detail, apkRunning}`, and where
	// there is no record AT ALL - `state`, `job` and `from` all null - the
	// view keeps exactly the 2.5.0 placeholder (`bm/agent.uc:163-166`) rather
	// than a router with new keys and old values disagreeing with itself.
	update_status: {
		decode: (a) => [],
		format: (answer, argv) => (type(answer) == 'object' &&
			answer.state === null && answer.job === null && answer.from === null)
			? { ...answer, at: 0, from: RELEASE, to: RELEASE, packages: [] }
			: answer
	},

	// `requirements` and `install_packages` stood here until 3.0.0 and are gone
	// from the bus (T84, D3, `packages/contract/gen.json` "retired"). Both
	// answers are still reachable at a console, which is where the last
	// callers of either were: `bmctl requirements` prints
	// `bm/agent/ctl/readiness.uc report()`'s rows and `bmctl install-group`
	// runs `bm/agent/ctl/install.uc group()`, both in process. What they are
	// not is a ubus verb a page can call - `readiness` answers the first and
	// `install_package` the second, and two verbs answering one question is
	// how the two drifted apart in the first place.

	capacity: { decode: (a) => [ { refresh: a.refresh === true } ], format: identity },

	tune_get: { decode: (a) => [], format: identity },
	// `guard` is passed, not read: `tune.apply` stays on §5.2's never-arming
	// list [P1], so an absent key is `off` here even under the 3.0.0 `auto`
	// policy, and the key is the only way to ask for a net around a sysctl
	// write. A second reading of the run/arm/join table does not belong in a
	// decoder, so the word travels as the caller spelled it.
	tune_set: { decode: (a) => [ tuneWanted(a), text(a.guard) ], format: identity },

	contract: {
		decode: (a) => [ text(a.object) ],
		format: (answer, argv) => (answer === null)
			? { ok: false, reason: 'this router carries no contract for ' + argv[0], object: argv[0] }
			: answer
	},

	readiness: { decode: (a) => [ {} ], format: identity },

	install_package: {
		decode: (a) => [ {
			name: text(a.name),
			force: a.force === true,
			dry_run: a.dry_run === true,
			// Mirrors `guard`/`timeout` above: absent means "yes, refresh the
			// index first", and only an explicit `false` turns it off.
			update: (a.update === false) ? false : true
		} ],
		format: identity
	},
	install_status: { decode: (a) => [ text(a.job) ], format: identity },

	dashboard: { decode: (a) => [ { watch: a.watch === true } ], format: identity },
	devices: { decode: (a) => [ { args: pagingArgs(a) } ], format: identity },
	interfaces: { decode: (a) => [ { args: pagingArgs(a) } ], format: identity },

	selftest: { decode: (a) => [], format: identity },
	reload: { decode: (a) => [], format: identity }
};

/** The handler a method with no `VERBS` entry gets: loud rather than absent.
 * `packages/ci/probes/view/agent_ubus.uc` asserts no such method exists on
 * the shipped contract; this is what a caller sees the day a regeneration
 * runs ahead of this file catching up with it. */
function missingDecoder(name) {
	return function() {
		return { ok: false, internal: true, reason: 'bm.agent ' + name + ' has no decoder in this build' };
	};
}

/**
 * One published method's `call`. `req` is whatever door reached it: the
 * `{args, info, raw}` shape `bm.api.ubus.serve`'s fence builds (T43), the
 * bare ubus.request RESOURCE `agentd.uc`'s pre-T43 raw publish hands a
 * handler, or a plain `{args}` a probe built by hand - the type test below
 * reads `args` off any of the three, and `route` itself is what decides
 * whether the request in front of it can be deferred.
 */
function handlerFor(row, verb) {
	return function(req) {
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
 * `{name: {args, call}}`, ready for `bm.api.ubus.serve('bm.agent', ...)`
 * (T43) or for `bm/agent.uc`'s shim to re-export today. `args` is carried
 * straight off the generated table - it is a type template, not a value,
 * and this file has no reason to touch it - so the session key `emitMethodsUc`
 * already wrote into every entry keeps arriving exactly where LuCI's
 * dispatcher expects to find it declared.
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
