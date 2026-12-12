// IPv4 routes over netlink, and the RouteSet handle. §4.9.
//
// A PORT, NOT A REWRITE:
// `packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/netlink.uc:426-572`
// behind this layer's names. **THAT NUMBER, AND EVERY OTHER `netlink.uc:NNN`
// IN THIS FILE, IS THE FILE AS IT WAS BEFORE T27** - it is 333 lines now and
// the bodies moved here. The paragraph at `:76` says why they are kept; this
// line says it at the first one, because meeting a dead citation seventy-five
// lines before its explanation is how a reader concludes the header lies. Two routes are what this package writes - the
// `unreachable default` a parked address is aimed at, and the connected route
// that keeps the router itself reachable from a LAN whose devices are all
// pointed at that table - and both used to be `popen('ip -4 route replace ...')`,
// which meant a dependency on an `ip` that takes a NUMERIC table. The BusyBox
// applet does not, so the package needed `ip-full` on the router for two lines,
// having written every rule over netlink already.
//
// THE FOUR TRAPS IN THIS FILE. Three were bought with hardware time and are
// kept exactly as they shipped; the fourth arrived at T60, when the reader
// that had the answer was moved onto this handle and would have lost it:
//
//   1. THE DEVICE IS `oif`, NEVER `dev`. That is the key ucode's rtnl module
//      answers a route with (`RTA_OIF, "oif", DT_NETDEV`, `ucode-src/lib/rtnl.c:536`);
//      `dev` collects nothing at all, and an empty list is indistinguishable
//      from a router with no routes, so the mistake is silent. It cost a
//      release once (`netlink.uc:418-425`).
//
//   2. `dst` ARRIVES CARRYING ITS PREFIX - `198.51.100.0/24` - and `dst_len` is
//      not answered at all, which is worth stating because the obvious reading
//      is the other way round. The mask IS `dst_len`: `RTA_DST` is
//      `DT_ANYADDR|DF_STORE_MASK` over `MEMBER(rtmsg, rtm_dst_len)`
//      (`rtnl.c:534`), so the prefix in the string is where the field went.
//      NOBODY MAY "FIX" A MESSAGE BY ADDING ONE: `uc_nl_parse_attrs` walks the
//      SPEC and skips any key it does not name (`rtnl.c:1503-1507`,
//      `ucv_object_get(obj, attrs[i].key, &exists); if (!exists) continue;`),
//      so a `dst_len` on an outgoing message is dropped without a word - inert,
//      not an error, and therefore not a thing a reader can see failing.
//      A default route comes back with `dst` null and
//      nothing else to say it is a default, so the empty string is what means
//      "everything with nowhere better to go" here, and `0.0.0.0/0` is
//      normalised to that same empty string because it is the spelling a
//      default is WRITTEN with. One test downstream rather than two.
//
//   3. A DELETE SENDS `scope` = RT_SCOPE_NOWHERE (255), which is what `ip
//      route del` sends and what the kernel reads as "any scope". Without it
//      `rtm_scope` is zero - RT_SCOPE_UNIVERSE, a real value - and
//      `fib_table_delete` compares it against the route's own scope, so a
//      link-scoped connected route is never matched and the delete answers
//      ENOENT while the route sits there. On a real router that was the
//      connected route beside a catch-all surviving every teardown, in a table
//      nothing would ever look at again (`netlink.uc:529-539`).
//
//   4. A MULTIPATH ROUTE CARRIES NO `oif`. A balanced default puts its
//      devices in RTA_MULTIPATH and leaves RTA_OIF off the message entirely,
//      so trap 1's key is empty on exactly the routers that have two uplinks.
//      `nexthopsOf` below collects them onto the row as `nexthops` and
//      `defaultDevices` reads both. `wanbind/layout.uc`'s own route reader did
//      this and this file did not, which is a difference nothing would have
//      reported - and that reader is gone: T60 moved it onto this handle, so
//      the lines it was at are not citable any more and the walk is `:196-220`
//      here.
//
// The write discipline - `null` is an ACK and `false` is a kernel error, clear
// the socket before every write and read it after - is `api/rtnl_rules.uc`'s
// header in full, including why `clearError`/`reason`/`complaint` are ten lines
// duplicated here rather than a fifth module or an import cycle, and including
// the fourth road: an argument error answers `null` AND leaves a complaint
// (`err_return(NLE_INVAL, NULL)`, `rtnl.c:3457-3464`, `err_return` at `:100`),
// so the socket is read ONCE here as well.
//
// NEITHER WRITE IN THIS FILE READS BACK, a declared deviation from §4's third
// convention, and it is worse here than for the rules because there is no
// `verifyRoute` in §4.9 and none invented below. The reader a caller must use
// after `routeReplace`/`routeRemove` is a FRESH `routes4()` and
// `table(n)`/`defaultDevices(n)` on it - the handle is a snapshot, so the one
// taken before the write cannot answer (asserted in
// `probes/api/rtnl_routes.uc:71-74`). `true` from either write means the socket
// carried the message and the kernel did not complain, and nothing more.
//
// WHAT `packages/ci/fakes/rtnl.uc` CANNOT PROVE (the D47 rule): the fake's
// `deleteMatches` (`fakes/rtnl.uc:290-302`) is a re-implementation of
// `fib_table_delete`'s matching, not the kernel's own, so trap 3 above is
// asserted against a model of the bug rather than against the bug. `routes` is
// null in the fake until a probe seeds it, which is how "this router was never
// asked" stays distinguishable from "this router has no routes" - the same
// distinction `routes()` answers with below, and the only one either can make.
//
// EVERY `netlink.uc:NNN` BELOW NAMES THE FILE AS IT STOOD BEFORE T27, and the
// file at that path today will not match. T27 turned
// `packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/netlink.uc` into a
// shim over this layer (D65), cutting it from 572 lines to 333, so the bodies
// these numbers point at are gone from it - they are here now. The citations
// are kept rather than deleted because they are the provenance of a verbatim
// port, and a port with no provenance is a rewrite nobody can review; but they
// are archaeology, not an address. No gate catches this: `check-docs.mjs` reads
// `packages/docs/`, never a `.uc` header.
// `packages/docs/layers.md#anchor:api-answers`: `routes()`/`routes4()` answer a value or null; `routeReplace`/`routeRemove` are writes that answer a plain bool rather than the `{ok,...}` shape - a declared deviation, see the write-discipline paragraph above.

import * as rtnlMod from 'rtnl';

import { debug } from 'bm.lib.log';

let mod = rtnlMod;

// See `api/rtnl_rules.uc` for why this is a `let` where §4.9 writes `const`.
let C = mod.const ?? {};

/**
 * "Any scope", for a delete. `rtnl` exports it, but this module reads every
 * constant off `rtnl.const` at load and a build whose module does not carry one
 * would leave the field null - which the kernel reads as scope universe, and
 * then no connected route ever matches. 255 is the kernel's own number and has
 * not moved.
 *
 * Read through a function rather than a module-level constant because `attach`
 * can replace the table underneath it (`netlink.uc:48-55` had no such worry -
 * nothing swapped its module).
 */
function scopeNowhere() {
	return (type(C.RT_SCOPE_NOWHERE) == 'int') ? C.RT_SCOPE_NOWHERE : 255;
}

/** Whether this could be the rtnl module - `api/rtnl_rules.moduleUsable`'s
 * test, repeated here so this file can be attached on its own in a probe. */
export function moduleUsable(candidate) {
	return (type(candidate) == 'object' &&
		type(candidate.request) == 'function' &&
		type(candidate.error) == 'function');
};

/** §4 convention 4. */
export function attach(deps) {
	if (type(deps) != 'object' || !moduleUsable(deps.rtnl))
		return false;

	mod = deps.rtnl;
	C = mod.const ?? {};

	return true;
};

function objectOr(value) {
	return (type(value) == 'object') ? value : {};
}

/** A destination, with either spelling of "the default route" as ''. Trap 2. */
function defaultless(value) {
	let dst = (type(value) == 'string') ? value : '';

	return (dst == '0.0.0.0/0' || dst == 'default' || dst == '0.0.0.0') ? '' : dst;
}

/** See `api/rtnl_rules.uc`'s header: one-shot, so an unread complaint is the
 * next write's reported reason. */
function clearError() {
	mod.error();
}

function reason() {
	let text = mod.error();

	return (type(text) == 'string' && length(text)) ? text : 'netlink gave no reason';
}

/** `api/rtnl_rules.complaint`, repeated: ONE read of the one-shot socket, the
 * `=== false` branch kept for the refusal that carries no words, and `null`
 * when the write went through. */
function complaint(answer) {
	let text = mod.error();

	if (type(text) == 'string' && length(text) > 0)
		return text;

	return (answer === false) ? 'netlink gave no reason' : null;
}

/**
 * THE DEVICES A MULTIPATH ROUTE LEAVES BY - trap 4, and the one this file did
 * not have until T60.
 *
 * A route with several nexthops carries NO `oif` of its own: the kernel puts
 * RTA_OIF on a single-path route and RTA_MULTIPATH on a balanced one
 * (`fib_semantics.c`'s `fib_dump_info`, the `nhs == 1` arm against the
 * `rtnl_put_nexthop` loop), and ucode's rtnl module decodes the second as an
 * array under `multipath`. So `oif` alone reads a load-balanced default as a
 * route out of no device at all - and `defaultDevices` below, which is the one
 * statement in `bm/wanbind/ctl/lan.uc`'s classification that is not an
 * inference, then answers the empty list on exactly the routers that have two
 * uplinks. The reader T60 moved onto this handle walked `multipath` and this
 * file did not, so the move would have lost the answer silently: every mwan3 or
 * load-balanced router would classify its WANs off two guesses instead of
 * three.
 *
 * A LIST BESIDE `oif`, NOT A SECOND ROW PER HOP. One netlink message is one
 * route however many nexthops it has, and splitting it here would change what
 * `all()`, `table()` and `page()` count - the rule table a person reads, and
 * `sortKey`'s uniqueness with it. The hops are carried, and the one question
 * that is about devices asks for them.
 *
 * Each hop is read the way the reader that moved here read it: `oif` first,
 * because that is the key the module answers with (trap 1), then `dev` and
 * `device`, which cost nothing and are what a hand-written fixture spells it.
 */
function nexthopsOf(one) {
	let out = [];

	if (type(one.multipath) != 'array')
		return out;

	for (let hop in one.multipath) {
		if (type(hop) != 'object')
			continue;

		for (let key in [ 'oif', 'dev', 'device' ]) {
			let name = (type(hop[key]) == 'string') ? hop[key] : '';

			if (length(name)) {
				if (!(name in out))
					push(out, name);

				break;
			}
		}
	}

	return out;
}

/**
 * Every IPv4 route on the router, from every table, or null when the dump
 * failed. `netlink.uc:426-469`.
 *
 * `debug` rather than `err` for the failure, verbatim: a router with no
 * netlink at all has already said so once through `rtnl_rules.usable()`, and a
 * route dump that cannot be read is not per-pass news.
 */
export function routes() {
	let dump;

	try {
		dump = mod.request(C.RTM_GETROUTE, C.NLM_F_DUMP, { family: C.AF_INET });
	}
	catch (e) {
		debug('cannot read the router\'s routes: ' + e);

		return null;
	}

	if (type(dump) != 'array') {
		debug('cannot read the router\'s routes: ' + reason());

		return null;
	}

	let out = [];

	for (let one in dump) {
		if (type(one) != 'object')
			continue;

		push(out, {
			table: (type(one.table) == 'int') ? one.table : 0,
			dst: defaultless(one.dst),
			// Trap 1. `dev` collects nothing.
			oif: (type(one.oif) == 'string') ? one.oif : '',
			gateway: (type(one.gateway) == 'string') ? one.gateway : '',
			kind: (type(one.type) == 'int') ? one.type : 0,
			scope: (type(one.scope) == 'int') ? one.scope : 0,
			nexthops: nexthopsOf(one)
		});
	}

	return out;
};

/** The destination of one route as a caller may send it back: the empty string
 * `routes()` normalises a default to, spelled the way a write takes it. */
export function routeDestination(one) {
	let dst = (type(one) == 'object' && type(one.dst) == 'string') ? one.dst : '';

	return length(dst) ? dst : '0.0.0.0/0';
};

/**
 * Write one route, replacing whatever is at that destination in that table.
 *
 * `NLM_F_CREATE | NLM_F_REPLACE` is what `ip route replace` is: write it if it
 * is missing, overwrite it if it is not, and never fail for either reason.
 * That matters because this runs on every pass that parks anything.
 *
 * `oif` and `gateway` are sent only when they carry something - an empty `oif`
 * is not "no interface", it is a device named by the empty string - and
 * `scope` only when the caller chose one, so a unicast route keeps the
 * kernel's own default rather than being pinned to universe by this file.
 */
export function routeReplace(spec) {
	let one = objectOr(spec);
	let message = {
		family: C.AF_INET,
		table: one.table,
		dst: (type(one.dst) == 'string') ? one.dst : '0.0.0.0/0',
		type: (type(one.kind) == 'int') ? one.kind : C.RTN_UNICAST
	};

	if (type(one.oif) == 'string' && length(one.oif))
		message.oif = one.oif;

	if (type(one.gateway) == 'string' && length(one.gateway))
		message.gateway = one.gateway;

	if (type(one.scope) == 'int')
		message.scope = one.scope;

	let answer;

	clearError();

	try {
		answer = mod.request(C.RTM_NEWROUTE, C.NLM_F_CREATE | C.NLM_F_REPLACE, message);
	}
	catch (e) {
		debug(sprintf('cannot write route %s table %d: %s', message.dst, message.table, e));

		return false;
	}

	let text = complaint(answer);

	if (text != null) {
		debug(sprintf('cannot write route %s table %d: %s', message.dst, message.table, text));

		return false;
	}

	return true;
};

/**
 * Take one route back out. Trap 3 lives here: `scope` is RT_SCOPE_NOWHERE and
 * nothing else, whatever the caller asked for.
 *
 * A route that was not there is not a failure to remove one, and this runs on
 * every teardown of a table that may never have been armed - which is why the
 * refusal is a `debug` line and a `false`, not an `err`.
 */
export function routeRemove(spec) {
	let one = objectOr(spec);
	let message = {
		family: C.AF_INET,
		table: one.table,
		dst: (type(one.dst) == 'string' && length(one.dst)) ? one.dst : '0.0.0.0/0',
		scope: scopeNowhere()
	};

	if (type(one.oif) == 'string' && length(one.oif))
		message.oif = one.oif;

	let answer;

	clearError();

	try {
		answer = mod.request(C.RTM_DELROUTE, 0, message);
	}
	catch (e) {
		debug(sprintf('cannot remove route %s table %d: %s', message.dst, message.table, e));

		return false;
	}

	let text = complaint(answer);

	if (text != null) {
		debug(sprintf('cannot remove route %s table %d: %s', message.dst, message.table, text));

		return false;
	}

	return true;
};

/**
 * A sort key with NO COMPARATOR - `api/rtnl_rules.sortKey`'s rule, applied to
 * a route: table first, then destination, then device. `default_cmp`
 * (`ucode-src/lib.c:1413-1437`) compares two strings with `strcmp`, so a
 * zero-padded table number orders numerically inside a lexical sort.
 */
function sortKey(one) {
	return sprintf('%010d|%s|%s', one.table, one.dst, one.oif);
}

/**
 * `routes4() -> RouteSet` - the seam handle §4.9 specifies, over ONE dump.
 *
 * Null when the dump failed. Every question is answered off the snapshot, so a
 * pass asking `tables()`, `table(n)` and `defaultDevices(n)` pays one netlink
 * round trip rather than three - which is the whole reason the seam is a
 * handle and not four exported functions.
 *
 * THE KEY IS NOT UNIQUE - `api/rtnl_rules.rules4()`'s note, and the same
 * repair. Table, destination and device do not identify a route: two nexthops
 * to one destination out of one device differ only in `gateway`, and a
 * `byKey[k] = one` map keyed on the sort key silently kept one of them and
 * repeated it for the other while `length()` stayed right. Each key holds a
 * QUEUE and the walk `shift()`s one record per repetition.
 */
export function routes4() {
	let all = routes();

	if (all === null)
		return null;

	let ordered = [];
	let byKey = {};

	for (let one in all) {
		let k = sortKey(one);

		push(ordered, k);

		if (type(byKey[k]) != 'array')
			byKey[k] = [];

		push(byKey[k], one);
	}

	sort(ordered);

	let inOrder = [];

	for (let k in ordered)
		push(inOrder, shift(byKey[k]));

	return {
		/** Every route, in the comparator-free order above - the only window
		 * on that order that crosses tables, and so the only thing that can
		 * tell a zero-padded key from an unpadded one. `RuleSet` and `AddrSet`
		 * both carry it; §4.9 names it on neither. */
		all: function() {
			return inOrder;
		},

		/** Every table that holds a route, ascending, without a comparator:
		 * the keys are zero-padded strings and `sort` compares them with
		 * `strcmp`. */
		tables: function() {
			let seen = {};

			for (let one in inOrder)
				seen[sprintf('%010d', one.table)] = one.table;

			let out = [];

			for (let k in sort(keys(seen)))
				push(out, seen[k]);

			return out;
		},

		/** Every route in one table. */
		table: function(n) {
			let want = (type(n) == 'int') ? n : -1;
			let out = [];

			for (let one in inOrder) {
				if (one.table == want)
					push(out, one);
			}

			return out;
		},

		/** One page of one table, in the order above. */
		page: function(n, offset, limit) {
			let want = (type(n) == 'int') ? n : -1;
			let from = (type(offset) == 'int' && offset > 0) ? offset : 0;
			let rows = [];
			let seen = 0;

			for (let one in inOrder) {
				if (one.table != want)
					continue;

				seen++;

				if (seen <= from)
					continue;

				if (type(limit) == 'int' && limit > 0 && length(rows) >= limit)
					continue;

				push(rows, one);
			}

			return { rows: rows, offset: from, total: seen };
		},

		/**
		 * The devices this table's DEFAULT routes leave by - the question
		 * `layout.defaultRouteDevices()` asks, and the one that read the
		 * device off `dev` once and answered an empty list on every router.
		 * A default is `dst` empty here, per trap 2, never `'0.0.0.0/0'`.
		 */
		defaultDevices: function(n) {
			let want = (type(n) == 'int') ? n : -1;
			let seen = {};

			for (let one in inOrder) {
				if (one.table != want || length(one.dst))
					continue;

				if (length(one.oif))
					seen[one.oif] = true;

				// And every nexthop of a balanced default, which carries no
				// `oif` of its own - `nexthopsOf` above says why, and why the
				// hops are a list on the row rather than rows of their own.
				for (let via in one.nexthops)
					seen[via] = true;
			}

			return sort(keys(seen));
		}
	};
};
