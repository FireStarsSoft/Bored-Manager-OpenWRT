// Everything steering traffic on this router, and why each address is not on
// the default connection.
//
// This is the file somebody reads when a device is not going out of the line
// they expected it to, and since T57 it is two netlink dumps and a log line.
// The monitor itself is three pure models, because deciding whose a rule is and
// saying so in a sentence are arithmetic over plain objects, and arithmetic
// that reads a router for itself can only be asked questions a router can
// answer:
//
//   bm.wanbind.model.monitor_classify   whose rule this is (kernel, manual,
//                                       catch-all, client, local, hold, netifd,
//                                       foreign, in that order), what a table
//                                       is to this router, and what outranks
//                                       everything this daemon writes
//   bm.wanbind.model.monitor_reasons    one rule as one sentence somebody can
//                                       act on - built only for the rows being
//                                       drawn
//   bm.wanbind.model.monitor_report     the page: order, collapse, slice,
//                                       explain
//
// Ownership is decided there rather than by whatever displays it. The module
// used to read `ip rule show` over SSH and infer whose a rule was from its
// priority alone, and a priority cannot tell an instance's client rule from a
// hand-written one at the same number, nor one instance's catch-all from
// another instance's stray - the bands overlap by construction, which is the
// fault `rules.ownedClientRules` next door exists to describe. The daemon holds
// the sections, the band, the seated assignments and the kernel's own two dumps
// in one place, so it is the only half that can say `owner` and be right.
//
// WHAT IS LEFT HERE IS THE READING AND THE LOG LINE. Both dumps come back null
// when the netlink socket cannot answer, and the difference between that and an
// empty router is the difference between "ask again in a moment" and "somebody
// has flushed every rule on this box". The model answers `read:false` for both;
// the sentence that goes to the log about it is a side effect, so it is on this
// side of the seam. T63 moved this file to `wanbind/ctl/monitor.uc`, with the two
// verbs that assemble its input - `rules` and `rule_explain` - out of
// `service.uc`. Neither arms a guard (§5.2): nothing here writes.
//
// Nothing here writes. Not a rule, not a route, not a line of UCI - this is
// asked while somebody is working out what is wrong, which is the worst moment
// to also be changing it.

import { debug } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

import * as rtnl from 'bm.api.rtnl';
import { normalize as pageOf, asked as pagingAsked } from 'bm.model.paging';

import * as cfg from 'bm.wanbind.ctl.config';
import * as model from 'bm.wanbind.model.monitor_report';

import * as seats from 'bm.wanbind.ctl.seats';
import * as direct from 'bm.wanbind.ctl.direct';
import * as wansCtl from 'bm.wanbind.ctl.wans';

/**
 * How much of the router's rule table `rules` reads.
 *
 * A monitor answer is one blob over ubus and a router with a five-thousand
 * session PPPoE pool has a rule per client, so the whole table is not always a
 * thing that fits. The default is what a caller who named no number gets, and
 * the maximum is what one who named a large one gets - reported as `capped`
 * rather than silently truncated, because a monitor that quietly stopped at two
 * thousand rules would be the one surface on this router that lies by omission.
 */
const RULES_LIMIT = 500;
const RULES_LIMIT_MAX = 500;

/**
 * The paging block of `packages/contract/bm.wanbind.json`'s `rules`, carried
 * here because a controller cannot read the contract at run time - the same
 * reason `bm.wanbind.ctl.info` holds `PAGE_INTERFACES` and `PAGE_WANLIST`.
 *
 * `legacy` was `RULES_LIMIT` rather than `'unbounded'` until 3.0.0: a request
 * naming no `limit` was capped at two thousand rows whether or not it asked to
 * page. R14 brings that cap to 500 at the cut-over and the key goes with it -
 * both callers that existed before it already paged at 500, so the number that
 * moved is the one a third-party caller got for asking for nothing. `filterFields` and `sortKeys` name the seven columns
 * `bm.wanbind.model.monitor_report`'s own `FIELDS` filters and sorts by; the
 * two lists are checked against each other by
 * `tests/unit/openwrt-paging-contract.test.ts`.
 */
export const PAGE = {
	rows: 'rules',
	default: RULES_LIMIT,
	max: RULES_LIMIT_MAX,
	filterFields: [ 'owner', 'id', 'instance', 'cidr', 'dst', 'table', 'pref' ],
	sortKeys: [ 'pref', 'table', 'owner', 'id' ]
};

function text(value) {
	return type(value) == 'string' ? value : '';
}

/** A whole number out of whatever a caller sent, and 0 for anything else. */
function count(value) {
	if (type(value) == 'int')
		return value;

	if (type(value) == 'double')
		return int(value);

	if (type(value) == 'string' && match(trim(value), /^[0-9]+$/))
		return int(value);

	return 0;
}

function objectOr(value) {
	return (type(value) == 'object') ? value : {};
}

/**
 * The caller's question with the router's two answers attached.
 *
 * A COPY, because the caller's object is the caller's. `report()` is handed a
 * literal at every call site in this tree and would not notice, but a probe
 * that asked twice off one object would have got the first call's dumps the
 * second time and never seen it.
 *
 * One reading per call, shared by both passes of `explain()`. That is a change:
 * `explain` ran the page twice and each run dumped netlink twice, so explaining
 * one rule cost four dumps and the two passes could disagree about a router
 * that had moved between them.
 */
function asked(input) {
	return { ...objectOr(input), rules: rtnl.allRules(), routes: rtnl.routes() };
}

/** Said once per unanswered call, where the model can only return the fact. */
function unread(out) {
	if (!out.read)
		debug('the rule monitor was asked while a netlink dump was not answering, so it is reporting nothing rather than an empty router');

	return out;
}

/** Every rule on the router, whose it is, and what its table does. */
export function report(input) {
	return unread(model.report(asked(input)));
};

/**
 * One rule, and why it is there.
 *
 * The page lists rules without their sentences now, so this is how the one
 * somebody clicked on gets explained. It costs the same two dumps a full report
 * does, which is why it is a call and not a field.
 */
export function explain(input) {
	return unread(model.explain(asked(input)));
};

/**
 * The router's whole ip rule table, and the routes behind it.
 *
 * `report()` above reads it and labels every row with who wrote it: this
 * daemon's bands and sections, the kernel's own three, and everything else as
 * foreign. Answering that here rather than leaving a surface to shell out for
 * `ip -4 rule show` is the point of the method - a table parsed out of a
 * command's output is a table that means whatever that command's formatting
 * meant on the day it was parsed.
 *
 * It reads and never writes. A rule it names as somebody else's stays exactly
 * where it is, including one that outranks everything this daemon does;
 * removing it is a decision for whoever put it there.
 */
export function ruleExplain(args) {
	let snap = cfg.snapshot();

	return explain({
		pref: count(args.pref),
		cidr: text(args.cidr),
		dst: text(args.dst),
		table: count(args.table),
		band: cfg.directBand(snap),
		local: cfg.localBand(snap),
		instances: cfg.configured(snap),
		bindings: direct.bindings(),
		assignments: seats.allAssignments(''),
		interfaces: (wansCtl.bus() ? wansCtl.dumpNow() : null) ?? []
	});
};

/**
 * `rules`: every rule on the router, classified, collapsed, and - since T64 -
 * filtered and sorted for a caller who asked to page.
 *
 * `page = pageOf(args, PAGE)` replaces the hand-rolled clamp this verb used to
 * do on `limit`/`offset` itself. `PAGE.legacy` was the same 2000-row cap the
 * clamp enforced; at 3.0.0 the key is gone and `PAGE.default` is 500 (R14), so
 * a caller naming no `limit` at all is capped there instead. `filter`, `sortKey`, `descending` and `sort` are new - read here
 * and handed to the model as plain fields on its input, because narrowing and
 * reordering the rows is arithmetic over `grouped`, which only the model
 * builds. `paged: pagingAsked(args)` is the one bit the model needs to decide
 * whether to add `filteredCount`/`sort` to its reply at all: a caller naming
 * none of the four paging keys still gets the smaller key set, and
 * `rulesReport` never calls `bm.model.paging.guard` - the contract gives
 * `rules` no byte ceiling of its own, unlike `bindings`/`assignments`/
 * `waiting`/`layout`/`wans`.
 */
export function rulesReport(args) {
	let snap = cfg.snapshot();
	let page = pageOf(args, PAGE);

	// Everything the monitor cannot read for itself: the sections, the band, and
	// this process's own memory of who is seated where. The two dumps it needs -
	// every rule and every route - it takes straight off netlink, so the answer
	// is the kernel's rather than a second-hand copy of it.
	//
	// `bindings` is the *pass's* rows and not the sections, because ownership is
	// what is being decided: a row carries the table its rule actually points at
	// right now, where a section carries the number it was stamped with, and a
	// held binding is exactly the case where those two differ.
	return report({
		limit: page.limit,
		offset: page.offset,
		filter: page.filter,
		sortKey: page.sortKey,
		descending: page.descending,
		sort: page.sort,
		paged: pagingAsked(args),
		app_view: args.app_view === true,

		// Both default the way a page wants them: the sentences are fetched for
		// the row somebody clicks on rather than for all of them, and netifd's
		// three rules per interface are one line rather than three.
		reasons: (args.reasons === true),
		collapse: (args.reasons === true) ? (args.collapse !== false) : (args.collapse !== false),
		bands_only: (args.bands_only === true),
		// O120: the routing-table panel travels only when it is asked for.
		tables: (args.tables === true),
		band: cfg.directBand(snap),
		local: cfg.localBand(snap),
		instances: cfg.configured(snap),
		bindings: direct.bindings(),
		assignments: seats.allAssignments(''),

		// What netifd is routing, so the three rules it writes per interface
		// with an `ip4table` are read as the router routing itself rather than
		// as ninety-six strangers on a box dialling thirty-two sessions.
		interfaces: (wansCtl.bus() ? wansCtl.dumpNow() : null) ?? []
	});
};
