// The paging rule, and the legacy half of it that keeps 2.5.0 callers working.
//
// Three functions, in the order a list verb uses them: `normalize` turns the
// request into a page, `window` turns the rows into that page's reply, and
// `guard` refuses a reply that would not fit on the bus.
//
// WHAT THE SPEC IS. `normalize(args, spec)` takes the `paging` block of the
// method's own contract entry VERBATIM - `packages/contract/bm.wanbind.json`
// and `bm.pppoe.json` already carry one per list verb, and
// `tests/unit/openwrt-paging-contract.test.ts` pins all six against §6a's
// table so that the numbers below never become a second spelling of them.
// Nothing in this file names a method or a number of rows; every constant in
// the design's paging table lives in the contract, which is the file the
// generator, the gate and the daemon all already read.
//
//   { rows: 'bindings',                the reply key the rows go under
//     default: 500, max: 500,          the WINDOWED numbers
//     legacy: 'unbounded' | <int>,     what an ABSENT `limit` key gets
//     filterFields: [...],             substring-searched, case-insensitively
//     sortKeys: [...] }                the keys `sort` may name
//
// THE LEGACY ROAD, and why it is a road and not a flag [F11, P8]. Until 3.0.0
// a request with no `limit` key gets what today's daemon gives it, because
// LuCI 2.5.0 and module 3.5.0 send no `limit` and a router with 2,500 bindings
// that answers them today must still answer them at 2.6.0. §6a's table, which
// is the contract's `legacy` value for each verb:
//
//   assignments, bindings, wans, layout   unbounded  (wanbind/service.uc:1256-1288,
//                                                     :2822-2964 - no window
//                                                     in the code at all)
//   waiting                               500        (wanbind/service.uc:292-293,
//                                                     :1297-1300 - a window
//                                                     that applies whether or
//                                                     not `limit` was sent,
//                                                     which is why its legacy
//                                                     value is a number)
//   sessions                              500        (pppoe/service.uc:55,
//                                                     :1580 ROW_LIMIT - today
//                                                     this verb ignores the
//                                                     caller's `limit` even
//                                                     when it is sent)
//   rules                                 2000       (wanbind/service.uc:126-127,
//                                                     :7007-7013)
//
// ONE DELIBERATE DIVERGENCE, on `sessions`. Today `pppoe sessions` reads no
// `limit` at all: `pppoe/service.uc:1580` windows at `ROW_LIMIT` whatever
// arrived. From 2.6.0 a request that SENDS `limit:3` gets three rows. That is
// §6a's rule ("a request with `limit` gets a window") applied uniformly, and
// it is safe because no 2.5.0 caller sends one - `packages/luci-app-bm/htdocs/luci-static/resources/view/bm/pppoe.js:203` sends none and
// `packages/bm-pppoe-pool/files/usr/share/ucode/bm/pppoe/view/cli_print.uc:132` compares `length(result.sessions) >= result.limit` against
// whatever came back. The absent-`limit` road is byte-for-byte what it was.
//
// WHAT THIS FILE DOES NOT DECIDE. Whether `read` is true, whether the store is
// complete, what the rows are: all of that is the controller's. And one name
// collision it deliberately leaves alone: `bm.wanbind bindings` answers
// `filtered` as a BOOL today ("you asked for a subset",
// `wanbind/ctl/bind.uc:1240`) while §6a's 2.6.0 envelope types it as the COUNT
// after filtering. Both are called `filtered`, the apiVersion 3->4 bump covers
// the change, and choosing is the controller's job at T60 - this file emits
// §6a's int and says so rather than quietly picking for it.

import { bytes } from 'bm.lib.size';
import { text, number } from 'bm.lib.uci_values';
import { refusal } from 'bm.lib.errors';

// What a page is when the contract says nothing. Not a fallback anybody should
// reach: every list verb carries a `paging` block. It exists so a controller
// wired up before its contract entry lands answers a bounded page rather than
// a router's whole table.
const DEFAULT_PAGE = 500;

// §5.1 and §6a: the ceiling a WINDOWED reply is measured against. Half a
// megabyte, where `UBUS_MSG_MAX` is a whole one (`bm/capacity.uc:81`) - the
// margin is for everything ubusd puts around the payload and for the fact that
// the estimate below is an average over rows that are not all the same size.
const BUDGET = 524288;

// The word `legacy` takes when a verb's legacy answer is every row.
const UNBOUNDED = 'unbounded';

/** A whole number of rows, or the fallback. Negative is not a count. */
function rows(value, fallback) {
	let asked = number(value, -1);

	return (asked >= 0) ? asked : fallback;
}

/**
 * Whether the caller actually sent this key.
 *
 * `exists()` is the whole test on the bus: ubus decodes against the method's
 * argument template and a key the caller omitted is simply not in the object
 * (`ucode-src/lib/ubus.c:1742-1800` builds the policy; absent keys produce no
 * entry). A `null` VALUE is treated as absent too, because a CLI that builds
 * its argument object by assigning every option it knows - `bmwan.uc` does -
 * would otherwise send `limit:null` and lose the legacy road for every caller
 * that never typed a limit.
 */
function sent(args, key) {
	return (type(args) == 'object' && exists(args, key) && args[key] !== null);
}

/**
 * Whether this request asked for a page at all.
 *
 * True the moment any of the four paging keys - `offset`, `limit`, `filter`,
 * `sort` - was SENT, whatever it was sent as: `{filter:''}` counts, because the
 * caller took the trouble to name the key, and `{limit:null}` does not, for the
 * same reason `sent()` above does not - a CLI that assigns every option it
 * knows sends `limit:null` for one nobody typed, and that must not cost it the
 * legacy road either.
 *
 * THIS IS THE GATE §6a's "LEGACY ROAD" TURNS ON, T64. Every paged wanbind
 * controller reads it before doing anything a 2.5.0 caller would not
 * recognise: `asked(opts) === false` answers exactly what the daemon answered
 * before T64 - same rows, same order, same key set, no `total`, no `sort`, no
 * guard - and only a request naming at least one of the four keys sees the
 * §6a envelope at all. `normalize`'s own `windowed` flag is a narrower, later
 * question - whether THIS page should be weighed against the 512 KB ceiling -
 * and answers `false` for some requests that got here because `asked` was
 * true (a `filter` with no `limit`, on a verb whose `legacy` is a number); the
 * two are not the same switch and a caller after "was a page asked for at
 * all" wants this one.
 *
 * Never raises: a non-object - absent, `null`, a bare string a probe or an
 * old caller handed in - answers `false` exactly as `sent()` does for it.
 */
export function asked(args) {
	return sent(args, 'offset') || sent(args, 'limit') || sent(args, 'filter') || sent(args, 'sort');
};

/**
 * The request, read as a page.
 *
 * Answers `{offset, limit, windowed, filter, sort, sortKey, descending}`.
 * `limit` of 0 means "every row" and is only ever reached on the legacy
 * unbounded road - a windowed page always carries a positive number, because
 * `limit:0` from a caller means "the default page" (§6a).
 *
 * `windowed` is the fact `guard()` turns on: the 512 KB refusal applies to
 * windowed replies only, and a legacy reply is passed through [P8].
 */
export function normalize(args, spec) {
	let plan = (type(spec) == 'object') ? spec : {};
	let fallback = rows(plan.default, DEFAULT_PAGE);
	let ceiling = rows(plan.max, fallback);
	let legacy = plan.legacy;

	let page = {
		offset: rows((type(args) == 'object') ? args.offset : null, 0),
		limit: fallback,
		windowed: true,
		filter: '',
		sort: '',
		sortKey: '',
		descending: false
	};

	if (sent(args, 'limit')) {
		let asked = rows(args.limit, 0);

		// 0 is the documented spelling of "give me the default page", so it is
		// not the same as an absent key and must not fall to the legacy road.
		page.limit = (asked > 0) ? asked : fallback;

		if (ceiling > 0 && page.limit > ceiling)
			page.limit = ceiling;
	}
	else if (legacy === UNBOUNDED) {
		page.limit = 0;
		page.windowed = false;
	}
	else if (type(legacy) == 'int' || type(legacy) == 'double') {
		page.limit = rows(legacy, fallback);
		page.windowed = false;
	}
	else if (ceiling > 0 && page.limit > ceiling) {
		// No legacy value: this verb is already on the 3.0.0 rule, where an
		// absent `limit` is the default page like any other window.
		page.limit = ceiling;
	}

	let want = text((type(args) == 'object') ? args.filter : null);

	if (length(want))
		page.filter = lc(want);

	let asked = text((type(args) == 'object') ? args.sort : null);
	let desc = (substr(asked, 0, 1) == '-');
	let key = desc ? substr(asked, 1) : asked;
	let allowed = (type(plan.sortKeys) == 'array') ? plan.sortKeys : [];

	// A sort key the contract does not list is IGNORED, not refused. The key
	// names a column, a caller that asks for one this build does not have is
	// asking for an order it will simply not get, and refusing the whole read
	// over it would take a monitor's list away for a spelling mistake. What it
	// must not do is silently claim to have sorted: `sort` is echoed back as
	// `''`, so a caller can see that its key was not honoured.
	if (length(key) && (key in allowed)) {
		page.sortKey = key;
		page.descending = desc;
		page.sort = asked;
	}

	return page;
};

/** One value as the filter sees it: a lower-cased string, whatever it was. */
function searchable(value) {
	if (type(value) == 'string')
		return lc(value);

	if (value === null || type(value) == 'object' || type(value) == 'array')
		return '';

	return lc('' + value);
}

/** Whether any of `fields` on this row contains the needle. */
function matches(row, fields, needle) {
	if (type(row) != 'object')
		return false;

	for (let field in fields) {
		if (index(searchable(row[field]), needle) >= 0)
			return true;
	}

	return false;
}

/** `a` before `b`, numbers as numbers and everything else as text. */
function compare(a, b) {
	let numeric = (type(a) == 'int' || type(a) == 'double') &&
		(type(b) == 'int' || type(b) == 'double');

	if (numeric)
		return (a < b) ? -1 : ((a > b) ? 1 : 0);

	let left = searchable(a);
	let right = searchable(b);

	return (left < right) ? -1 : ((left > right) ? 1 : 0);
}

/**
 * The rows, as the reply that answers this page.
 *
 * Order of operations, and it is the order the numbers mean: `total` is
 * counted BEFORE the filter, `filtered` after it, and the window is cut after
 * both. A surface showing "12 of 3,000" needs both numbers and cannot
 * reconstruct either from the page it was handed - which is the whole reason
 * `waiting` already answers `total` beside its page (`service.uc:1400-1408`).
 *
 * `capped` says the window did not reach the end. `truncated` is the same
 * bool under the name `pppoe sessions` emits today
 * (`pppoe/service.uc:1591`) and the app types (`agent/pppoe.ts:211`); it is
 * carried for every verb rather than only that one so no caller has to know
 * which verb it is talking to, and it is removable at the 3.0.0 cut-over
 * [U12, B14].
 *
 * `rows` that is not an array answers an empty page with `total:0`. That is
 * NOT "the read failed" - a controller that could not read says so with
 * `read:false` in its own envelope (§6a), and this function has no way to tell
 * the two apart, so it does not try.
 */
export function window(list, page, filterFields) {
	let plan = (type(page) == 'object') ? page : normalize(null, null);
	let all = (type(list) == 'array') ? list : [];
	let total = length(all);
	let fields = (type(filterFields) == 'array') ? filterFields : [];
	let kept = all;

	if (length(plan.filter) && length(fields)) {
		kept = [];

		for (let row in all) {
			if (matches(row, fields, plan.filter))
				push(kept, row);
		}
	}

	let filtered = length(kept);

	if (length(plan.sortKey)) {
		// A copy, because `sort()` reorders in place and the caller's list is
		// very often the controller's own state - `direct.bindings()` hands
		// back the live array, and a read that reordered it would change what
		// the next pass compares against.
		let ordered = [];

		for (let row in kept)
			push(ordered, row);

		let key = plan.sortKey;
		let sign = plan.descending ? -1 : 1;

		kept = sort(ordered, (a, b) => sign * compare(
			(type(a) == 'object') ? a[key] : null,
			(type(b) == 'object') ? b[key] : null));
	}

	let from = (plan.offset < filtered) ? plan.offset : filtered;
	let to = filtered;

	if (plan.limit > 0)
		to = ((from + plan.limit) < filtered) ? (from + plan.limit) : filtered;

	let out = [];

	for (let i = from; i < to; i++)
		push(out, kept[i]);

	let capped = (to < filtered);

	return {
		rows: out,
		total: total,
		filtered: filtered,
		offset: plan.offset,
		limit: plan.limit,
		capped: capped,
		truncated: capped,
		sort: plan.sort
	};
};

/**
 * The refusal this reply has earned, or `null` for none.
 *
 * `null` is "nothing to say" here rather than "not read" - this is a model,
 * nothing was read, and the idiom is `pppoe/config.uc carrierRefusal`'s: a
 * function that answers the reason or nothing at all.
 *
 * §5.1 spells the second argument as the budget. It is widened to an options
 * object so the hint below has a way in, and a plain number still means what
 * it says:
 *
 *   guard(reply, 524288)                 the budget, §5.1's spelling
 *   guard(reply, { budget, rows })       `rows` names the reply key the rows
 *                                        are under, which is `spec.rows`
 *   guard(reply, { windowed: false })    the legacy road - answers null
 *
 * WHEN IT APPLIES [P8]. Windowed replies only. `windowed:false` - which is
 * what `normalize` puts on a page that took the legacy road - answers `null`
 * whatever the reply weighs, and the rule is enforced HERE rather than by
 * asking every controller to remember it.
 *
 * WHAT "TODAY'S ERROR SHAPE" IS, above `UBUS_MSG_MAX` minus ubusd's margin,
 * and why passing through IS it. There is no oversize handling anywhere in the
 * 2.5.0 daemons - `grep -rn 'too-large\|UBUS_MSG' packages/bm-wanbind
 * packages/bm-pppoe-pool` finds nothing, and `bm/capacity.uc:81` holds the
 * only spelling of the number, as a capacity CONSTANT rather than as a check.
 * A 1.1 MiB `bindings` answer today is therefore a transport failure and not a
 * reply at all: the caller sees a ubus status. So the legacy road answers
 * today's shape by NOT INTERCEPTING - a `{ok:false, reason:'page-too-large'}`
 * there would be a shape no 2.5.0 caller has ever parsed, invented by the one
 * road whose entire purpose is that nothing about it changed. A 3,000-row
 * 700 KB `bindings` answer that works today keeps working for the same reason,
 * and that pair is asserted in `packages/ci/probes/model/paging.uc`.
 *
 * THE HINT IS AN ESTIMATE AND SAYS SO. `limitHint` is how many rows of the
 * average size measured HERE would fit under the budget once the envelope
 * around them is paid for. Rows are not all one size - a binding with a
 * hundred-character reason sentence is several times a plain one - so a caller
 * that re-asks with the hint may still be refused, and the honest loop is to
 * re-ask and be prepared to halve again. A hint of 0 means no page fixes it:
 * the reply is over budget with no rows in it at all.
 */
export function guard(reply, options) {
	let opts = (type(options) == 'object') ? options : {};

	if (opts.windowed === false)
		return null;

	let budget = (type(options) == 'int' || type(options) == 'double')
		? number(options, BUDGET)
		: rows(opts.budget, BUDGET);

	if (budget < 1)
		budget = BUDGET;

	let cost = bytes(reply);

	if (cost <= budget)
		return null;

	let key = text(opts.rows);
	let held = (type(reply) == 'object' && type(reply[key]) == 'array')
		? reply[key]
		: null;
	let hint = 0;

	if (held !== null && length(held) > 0) {
		let slim = {};

		for (let name in reply)
			slim[name] = (name == key) ? [] : reply[name];

		let overhead = bytes(slim);
		let payload = cost - overhead;
		let room = budget - overhead;

		if (payload > 0 && room > 0)
			hint = int((room * length(held)) / payload);
	}

	return refusal('page-too-large', { limitHint: hint, bytes: cost, budget: budget });
};
