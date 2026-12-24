// The seven `bmwan` commands about the ROUTER rather than about one client:
// what its uplinks are, what its kernel rule table says, whether the two
// agree, what side of it each interface is on, the numbers the daemon works
// to, a pass on demand, and the one command with no daemon in it at all.
//
// PORTED FROM the 2.5.0 `bmwan.uc` (frozen at `t64-bmwan-2.5.0.uc`, 2177
// lines, read in full): `wans`, `rules`, `verify`, `layout`, `settings`,
// `reconcile` and `flush` keep 2.5.0's arguments, text and exit codes byte
// for byte on every call that carries none of the new flags. `printf(x)`
// became `ctx.io.out(sprintf(x))`, `print(x)` became `ctx.io.out(x)`,
// `fail(x)` became `ctx.fail(x)`, `exit(n)` became `return n`, `layout.uc`'s
// `clauses` became `bm.wanbind.model.layout_lan`'s, and the module-level
// `call`/`instance`/`opts` locals became the `ctx` object `view/cli.uc` hands
// every verb - so nothing here is a script any more, and nothing here keeps
// state between two calls in the same process.
//
// EVERY VERB TAKES `ctx` AND NOTHING ELSE, same as `cli_seats.uc` next door -
// see that file's header for why. `wans`, `layout` and `rules` gained
// `--offset`/`--limit`/`--filter`/`--sort` at T64; `verify`, `settings` and
// `reconcile` took none of them and are unchanged from 2.5.0 in every
// particular.
//
// `rules` IS THE ONE PAGED VERB THAT ALREADY HAD `--limit`/`--offset` IN
// 2.5.0, sent on every call whether typed or not (0 meaning "no limit" to
// the daemon's own `pageOf`), so its footer cannot key off "was anything
// typed" the way `list`/`waiting`/`wans`/`layout` do - that would print it on
// every call. It prints only when `--filter` or `--sort` was actually given,
// which is the one thing about this call 2.5.0 never had a way to ask for.
//
// `flush` NEVER GOES OVER THE BUS, IN EITHER OF THE OTHER SIX'S SENSE. 2.5.0
// read the configuration and the kernel's own rule table and took its rules
// off itself, because the moment this is needed is usually the moment the
// service is not answering - `prerm` runs it after procd has already stopped
// the daemon. `bm.wanbind.ctl.offline.flush` is that same in-process read,
// moved out from under the old top-level script; it is called the same way
// whether or not `bm-wanbind` happens to be running right now, which is what
// makes `apk del bm-wanbind` leave the same router behind as pressing Remove
// in the app.

import { arrayOr, asJson, printPage, unverified } from 'bm.wanbind.view.cli_print';
import { clauses } from 'bm.wanbind.model.layout_lan';
import * as offlineCtl from 'bm.wanbind.ctl.offline';
import { matchText as match } from 'bm.lib.pattern';

// Every setting `settings_get` answers with, in the order it is worth
// reading, and what each one is for - 2.5.0's own list, unchanged. A key
// that is not here is a typo, and sending one to the daemon comes back as
// ubus refusing an argument, which reads like the daemon being broken.
const SETTINGS = [
	[ 'enabled', 'whether instances hand out WANs at all' ],
	[ 'lan_local', 'whether a bound address may still reach its own LANs' ],
	[ 'interval', 'seconds between passes' ],
	[ 'direct_pref_base', 'the priority the one-to-one bindings start at' ],
	[ 'rule_pref_base', 'where a new instance\'s client rules start' ],
	[ 'catch_all_pref_base', 'where a new instance\'s catch-all sits' ],
	[ 'catch_all_table', 'the table a new instance\'s catch-all points into' ],
	[ 'wan_table_base', 'the first routing table number handed to a WAN' ],
	[ 'wan_warn_uptime', 'seconds a WAN must be up before a client goes on it' ],
	[ 'wan_error_grace', 'seconds it may be down before its clients are moved' ],
	[ 'release_grace', 'seconds a client keeps its WAN after its lease ends' ]
];

/** Whether a word is one of the settings above. */
function isSetting(name) {
	for (let one in SETTINGS) {
		if (one[0] == name)
			return true;
	}

	return false;
}

/**
 * `wans` - every uplink this router has, its table, its zone and who is on
 * it, plus the carriers those WANs are dialled or plugged over.
 */
export function wans(ctx) {
	let result = ctx.call('wans', ctx.paging());

	if (ctx.asJson) {
		asJson(ctx.io, result);
		return result.ok ? 0 : 1;
	}

	if (!result.ok) {
		ctx.io.out(sprintf('%s\n', result.reason));
		return 1;
	}

	ctx.io.out(sprintf('%-12s %-8s %-10s %6s %-12s %-12s %7s\n',
		'WAN', 'ROLE', 'STATE', 'TABLE', 'ZONE', 'INSTANCE', 'CLIENTS'));

	for (let one in arrayOr(result.wans)) {
		ctx.io.out(sprintf('%-12s %-8s %-10s %6s %-12s %-12s %7d\n',
			one.name,
			length(one.role) ? one.role : '-',
			length(one.state) ? one.state : (one.up ? 'up' : 'down'),
			one.table ? sprintf('%d', one.table) : '-',
			length(one.zone) ? one.zone : '-',
			length(one.instance) ? one.instance : '-',
			length(arrayOr(one.holders))));
	}

	if (length(arrayOr(result.carriers))) {
		ctx.io.out('\ncarriers - the devices these are carried on, which is what --carrier takes:\n');

		for (let one in result.carriers) {
			ctx.io.out(sprintf('  %-12s %-5s %s\n',
				one.device, one.up ? 'up' : 'down', join(' ', arrayOr(one.wans))));
		}
	}

	if (ctx.pagingTyped())
		printPage(ctx.io, result, 'wans');

	return 0;
};

/**
 * `rules` - every ip rule on this router, whose it is, and why - read over
 * netlink by the daemon rather than by parsing `ip rule show` here, and
 * printing the kernel's own baseline rows too.
 */
export function rules(ctx) {
	let limit = ctx.counted('limit', 'how many rules to read at most');
	let offset = ctx.counted('offset', 'how many rows to skip');

	let payload = {
		limit: (limit === null) ? 0 : limit,
		offset: (offset === null) ? 0 : offset,
		reasons: !ctx.has('no-reasons'),
		collapse: true,
		// This command PRINTS the routing-table panel below, so it asks for it
		// (O120). From 3.0.0 an absent `tables` answers an empty array, and
		// without this line `bmwan rules` would quietly stop printing the
		// section it has always ended with.
		tables: true
	};

	if (ctx.has('filter'))
		payload.filter = ctx.flag('filter');

	if (ctx.has('sort'))
		payload.sort = ctx.flag('sort');

	let result = ctx.call('rules', payload);

	if (ctx.asJson) {
		asJson(ctx.io, result);
		return result.ok ? 0 : 1;
	}

	// No answer is not an empty router, and `read` is the only thing that
	// tells them apart - a table of nothing here would say that no rule on
	// this router sends anything anywhere, which on a router whose rules
	// simply could not be dumped is the most misleading sentence it could
	// print.
	if (!result.ok || !result.read) {
		ctx.io.out('the router\'s ip rules could not be read, so this is not a report of what it is doing.\n');
		ctx.io.out('That is a netlink dump giving no answer, and not a router with no rules on it.\n');
		return 1;
	}

	ctx.io.out(sprintf('%6s %-24s %6s %-9s %s\n', 'PREF', 'MATCHES', 'TABLE', 'OWNER', 'ID'));

	for (let one in arrayOr(result.rules)) {
		let whose = length(one.id) ? one.id : '';

		if (length(one.instance) && one.instance != one.id)
			whose = length(whose) ? sprintf('%s (%s)', whose, one.instance) : one.instance;

		ctx.io.out(sprintf('%6d %-24s %6s %-9s %s\n',
			one.pref,
			length(one.selector) ? one.selector : 'everything',
			one.table ? sprintf('%d', one.table) : '-',
			length(one.owner) ? one.owner : '-',
			whose));

		if (length(one.reason))
			ctx.io.out(sprintf('  %s\n', one.reason));
	}

	if (result.reasonsOmitted) {
		ctx.io.out('\nThe reasons are left out above: a page this size carrying one paragraph per rule\n');
		ctx.io.out('is more than a ubus message holds. Ask for fewer with `bmwan rules --limit 500`.\n');
	}

	if (result.capped) {
		ctx.io.out(sprintf('\n%d row(s) on this router, out of %d rules - netifd writes three per interface\n',
			result.count, result.raw));
		ctx.io.out(sprintf('and they are counted as one. %d shown from %d; the rest with `bmwan rules --offset %d`\n',
			length(arrayOr(result.rules)), result.offset,
			result.offset + length(arrayOr(result.rules))));
	}

	// The main table's default route, which is what a rule pointing at an
	// empty table falls through to. Printed even when there is none, because
	// "no default route on main" is the whole answer to a binding that holds
	// and a router that is otherwise online.
	ctx.io.out('\n');
	if (type(result.main) != 'object' || !result.main)
		ctx.io.out('main table: no default route\n');
	else if (length(result.main.gateway) && length(result.main.device))
		ctx.io.out(sprintf('main table: default via %s dev %s\n', result.main.gateway, result.main.device));
	else if (length(result.main.device))
		ctx.io.out(sprintf('main table: default dev %s\n', result.main.device));
	else
		ctx.io.out('main table: a default route the route dump names no device for\n');

	if (length(arrayOr(result.tables))) {
		ctx.io.out(sprintf('\n%6s %-12s %-11s %s\n', 'TABLE', 'WAN', 'ROLE', 'DEFAULT'));

		for (let one in result.tables) {
			let route = 'no default route, so a rule into it does nothing';

			if (one.unreachable)
				route = 'unreachable - a parked address, not a way out';
			else if (one.hasDefault && length(one.gateway) && length(one.device))
				route = sprintf('via %s dev %s', one.gateway, one.device);
			else if (one.hasDefault && length(one.device))
				route = sprintf('dev %s', one.device);
			else if (one.hasDefault)
				route = 'a default route the route dump names no device for';

			ctx.io.out(sprintf('%6d %-12s %-11s %s\n',
				one.table,
				length(one.wan) ? one.wan : '-',
				length(one.role) ? one.role : '-',
				route));
		}
	}

	// `total`/`filteredCount` are the collapsed-row counts the model already
	// answers as `count`/`filteredCount`; renamed into the shape
	// `cli_print.printPage` reads so this footer means the same thing as
	// every other paged list's.
	if (ctx.has('filter') || ctx.has('sort')) {
		printPage(ctx.io, {
			rules: result.rules,
			total: result.count,
			filteredCount: result.filteredCount,
			offset: result.offset
		}, 'rules');
	}

	return 0;
};

/**
 * `verify` - the rules that should be on this router, against the ones that
 * are. Exits 1 on either kind of disagreement, so it can be what a script or
 * a cron line runs.
 */
export function verify(ctx) {
	let result = ctx.call('verify', { instance: ctx.instance });

	if (ctx.asJson) {
		asJson(ctx.io, result);
		return (result.ok && !length(arrayOr(result.missing)) && !length(arrayOr(result.extra))) ? 0 : 1;
	}

	// `read` is the failure here, and `ok` is not - `ok` on this answer means
	// "nothing missing and nothing extra", so a read that worked and found
	// rules gone from the kernel comes back `ok: false` with no `reason`.
	if (!result.read) {
		ctx.io.out(sprintf('%s\n', length(result.reason)
			? result.reason
			: 'the router\'s ip rules could not be read, so nothing was checked'));
		return 1;
	}

	let missing = arrayOr(result.missing);
	let extra = arrayOr(result.extra);

	if (!length(missing) && !length(extra)) {
		ctx.io.out(sprintf('%d rule(s) checked, and every one of them is on the router\n', result.checked));
		return 0;
	}

	if (length(missing)) {
		ctx.io.out('missing - this daemon wants these and the kernel does not have them:\n');

		for (let one in missing) {
			ctx.io.out(sprintf('  pref %-6d %-20s table %-6d %s\n',
				one.pref, length(one.cidr) ? one.cidr : 'all', one.table,
				length(one.source) ? sprintf('%s, %s', one.id, one.source) : one.id));
		}

		ctx.io.out('Either no pass has run since these were wanted - `bmwan reconcile` runs one - or\n');
		ctx.io.out('something else is removing them, which a Bored Manager module older than 3.4.0\n');
		ctx.io.out('does every two seconds while it is connected.\n');
	}

	if (length(extra)) {
		if (length(missing))
			ctx.io.out('\n');

		ctx.io.out('extra - these sit in this daemon\'s priorities and nothing wants them:\n');

		for (let one in extra) {
			ctx.io.out(sprintf('  pref %-6d %-20s table %-6d %s\n',
				one.pref, length(one.cidr) ? one.cidr : 'all', one.table,
				length(one.id) ? one.id : ''));
		}

		ctx.io.out('A section that moved or was deleted behind the daemon leaves these; `bmwan\n');
		ctx.io.out('reconcile` takes off the ones it still recognises.\n');
	}

	return 1;
};

/**
 * `layout` - what this router reads each interface as, and why, including
 * the losing side of the reasoning: an interface can be a LAN and still have
 * a default gateway on it, and somebody who thinks the verdict is wrong
 * needs to see the line that argues their way too.
 */
export function layout(ctx) {
	let result = ctx.call('layout', ctx.paging());

	if (ctx.asJson) {
		asJson(ctx.io, result);
		return result.ok ? 0 : 1;
	}

	if (!result.ok) {
		ctx.io.out(sprintf('%s\n', result.reason));
		return 1;
	}

	if (!result.stated)
		ctx.io.out('/etc/config could not be read, so this is netifd and the kernel alone.\n\n');

	ctx.io.out(sprintf('%-16s %-8s %-19s %-12s %s\n', 'INTERFACE', 'ROLE', 'NETWORK', 'DEVICE', 'ZONE'));

	for (let one in result.interfaces) {
		ctx.io.out(sprintf('%-16s %-8s %-19s %-12s %s\n',
			one.name, one.role,
			length(one.cidr) ? one.cidr : '-',
			length(one.device) ? one.device : '-',
			length(one.zone) ? one.zone : '-'));

		// Labelled by which side each argues for rather than by which side
		// won, because the ROLE column above has already said which side won
		// and the point of printing the other one is that it disagrees.
		if (length(one.lanEvidence))
			ctx.io.out(sprintf('  for LAN:    %s\n', clauses(one.lanEvidence)));
		if (length(one.uplinkEvidence))
			ctx.io.out(sprintf('  for uplink: %s\n', clauses(one.uplinkEvidence)));
		if (!length(one.lanEvidence) && !length(one.uplinkEvidence))
			ctx.io.out('  nothing in /etc/config or in the kernel says which side of this router it is on\n');
	}

	if (ctx.pagingTyped())
		printPage(ctx.io, result, 'interfaces');

	return 0;
};

/**
 * `settings [k=v...]` - the numbers the daemon works to, and the way to
 * change them. With no `k=v` this only reads, never arms a guard and never
 * calls `ctx.settle`; a change goes through `ctx.guard` like every other
 * write that can put a snapshot back.
 */
export function settings(ctx) {
	let change = {};
	let wanted = slice(ctx.args, 1);

	for (let one in wanted) {
		let pair = match(one, /^([a-z_]+)=(.*)$/);

		if (!pair) {
			ctx.fail('settings takes key=value, as in `bmwan settings interval=15`; ' +
				'`bmwan settings` on its own prints the keys');
		}

		if (!isSetting(pair[1]))
			ctx.fail('there is no setting called ' + pair[1] + '; `bmwan settings` prints the ones there are');

		if (pair[1] in [ 'enabled', 'lan_local' ]) {
			if (!(pair[2] in [ '0', '1', 'no', 'yes', 'off', 'on', 'false', 'true' ]))
				ctx.fail(pair[1] + ' takes yes or no, and "' + pair[2] + '" is neither');

			change[pair[1]] = (pair[2] in [ '1', 'yes', 'on', 'true' ]);
			continue;
		}

		if (!match(pair[2], /^[0-9]+$/))
			ctx.fail(pair[1] + ' takes a number, and "' + pair[2] + '" is not one');

		change[pair[1]] = int(pair[2]);
	}

	let result = length(wanted) ? ctx.call('settings_set', ctx.guard(change)) : ctx.call('settings_get', {});
	let values = length(wanted) ? result.settings : result;

	if (ctx.asJson) {
		asJson(ctx.io, result);

		if (!length(wanted))
			return 0;

		return result.ok ? ctx.settle(result, 'bus') : 1;
	}

	if (length(wanted) && !result.ok) {
		ctx.io.out(sprintf('%s\n', result.reason));
		return 1;
	}

	if (type(values) != 'object')
		ctx.fail('bm.wanbind answered without any settings in it');

	for (let one in SETTINGS) {
		let value = values[one[0]];
		let shown = '-';

		// By type, not by name - see 2.5.0's own note on `lan_local`, which
		// fell through both branches when it was special-cased on the key
		// instead and printed `-` in either state.
		if (type(value) == 'bool')
			shown = value ? 'yes' : 'no';
		else if (type(value) == 'int')
			shown = sprintf('%d', value);

		ctx.io.out(sprintf('%-20s %-8s %s\n', one[0], shown, one[1]));
	}

	let band = values.band;
	if (type(band) == 'object' && band) {
		ctx.io.out('\n');
		if (band.usable)
			ctx.io.out(sprintf('the one-to-one bindings are written at priorities %d-%d\n', band.base, band.top));
		else
			ctx.io.out(sprintf('no binding can be written: %s\n', band.reason));
	}

	ctx.io.out('\nThe seven below direct_pref_base are what a new instance is stamped with. An\n');
	ctx.io.out('instance already in the file keeps the numbers it was written with; change\n');
	ctx.io.out('those with `bmwan instance set NAME --pref-base N`.\n');

	if (length(wanted))
		return ctx.settle(result, 'bus');

	return 0;
};

/** `reconcile` - run a full pass now and report what it did; `wait: true`
 * because somebody typed this and is looking at the prompt. */
export function reconcile(ctx) {
	let result = ctx.call('reconcile', { instance: ctx.instance, wait: true });

	if (ctx.asJson) {
		asJson(ctx.io, result);
		return result.ok ? 0 : 1;
	}

	if (!result.ok) {
		ctx.io.out(sprintf('%s\n', result.reason));
		return 1;
	}

	for (let one in result.passes) {
		if (!one.ok) {
			ctx.io.out(sprintf('%s: %s\n', one.instance ? one.instance : '?', one.reason));
			continue;
		}

		ctx.io.out(sprintf('%s: %d bound, %d waiting, %d stray rule(s) removed, %dms\n',
			one.instance, one.bound, one.waiting, one.removedStrays, one.passMs));
	}

	// Null when an instance was named: the bindings are nobody's instance, so
	// a pass asked for about one of them leaves them alone rather than
	// reporting on work it did not do.
	let core = (type(result.core) == 'object') ? result.core : result.direct;
	if (core) {
		if (!core.ok)
			ctx.io.out(sprintf('bindings: %s\n', core.reason));
		else
			ctx.io.out(sprintf('bindings: %d of %d bound, %d held, %d on the main table, %d stranded, %d rule(s) written, %d removed, %dms\n',
				core.bound, core.bindings, core.held, core.fallback, core.stranded,
				core.added, core.removed, core.passMs));
	}

	let gone = unverified({ core: core });
	if (gone) {
		ctx.io.out(sprintf('%d rule(s) were accepted by the kernel and were not there a moment later; `bmwan verify`\n',
			gone));
	}

	return 0;
};

/**
 * `flush [--instance NAME]` - remove every rule this package wrote, or one
 * named instance's, with no service needed. Always the in-process read - see
 * this file's header - so `removed`/`bindings`/`forwardings` are read
 * defensively: a refusal road out of `bm.wanbind.ctl.flush` can carry only
 * `{ok, reason}`.
 */
export function flush(ctx) {
	let result = offlineCtl.flush({ instance: ctx.instance });

	if (ctx.asJson) {
		asJson(ctx.io, result);
		return result.ok ? 0 : 1;
	}

	if (result.ok !== true)
		ctx.fail(length(result.reason) ? result.reason : 'the flush did not finish');

	let removed = (type(result.removed) == 'int') ? result.removed : 0;
	let bindings = (type(result.bindings) == 'int') ? result.bindings : 0;
	let forwardings = (type(result.forwardings) == 'int') ? result.forwardings : 0;

	if (length(ctx.instance)) {
		ctx.io.out(sprintf('removed %d rule(s) from %s\n', removed, ctx.instance));
		return 0;
	}

	if (!removed && !bindings && !forwardings)
		ctx.io.out('nothing to flush\n');
	else
		ctx.io.out(sprintf('removed %d rule(s) this package wrote, and %d rule(s) and %d firewall forwarding(s) from bindings\n',
			removed, bindings, forwardings));

	return 0;
};
