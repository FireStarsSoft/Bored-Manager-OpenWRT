// The six `bmwan` commands about ONE client's seat: which WAN it holds, which
// clients are waiting for one, and the four ways of moving a client by hand -
// `pin`, `reassign`, `unassign`, `release` - plus `events`, which is new.
//
// PORTED FROM the 2.5.0 `bmwan.uc` (frozen at `t64-bmwan-2.5.0.uc`, 2177
// lines, read in full): `list`, `waiting`, `pin`, `reassign`, `unassign` and
// `release` keep 2.5.0's arguments, text and exit codes byte for byte on
// every call that carries none of the four paging flags. `printf(x)` became
// `ctx.io.out(sprintf(x))`, `print(x)` became `ctx.io.out(x)`, `fail(x)`
// became `ctx.fail(x)`, `exit(n)` became `return n`, and the module-level
// `call`/`instance`/`opts` locals became the `ctx` object `view/cli.uc` hands
// every verb - so nothing here is a script any more, and nothing here keeps
// state between two calls in the same process.
//
// EVERY VERB TAKES `ctx` AND NOTHING ELSE. `view/cli.uc` owns the argv
// parser, the flag tables and the guard/paging helpers; this file imports
// NOTHING from it; `ctx` is the whole of what a verb function is handed, and
// `ctx.io.out`/`ctx.io.err` are the only way any of them writes anything -
// which is what lets `packages/ci/probes/cli/bmwan.uc` drive a verb with a
// fake `io` and read stdout and stderr apart, the same split 2.5.0 kept
// between `printf` and `fail`'s `warn`.
//
// `events` IS NEW. Every other seat here is compared between two
// `assignments` polls by whatever is watching this router - the app's own
// history view reads it that way today - and a diff of two snapshots cannot
// say when a device moved, misses everything that happened between two
// polls, and reports every seat on the router as newly bound the first time
// anything asks. The daemon sees each transition as it happens and now
// writes it down (`bm.wanbind.ctl.events`), so this is the read-out: the last
// two hundred `bound`/`moved`/`released`/`held` transitions for one instance,
// newest first.
//
// PAGING IS THE ONE NEW SHAPE. `list`, `waiting` and `events` gained
// `--offset`/`--limit`/`--filter`/`--sort` at T64, and every one of them
// follows the same rule: a call that never mentions any of the four keeps
// answering exactly as 2.5.0 did, with 2.5.0's own reply keys and none of the
// new ones, and only a call that types one of them gets the paged envelope
// and the `showing A-B of N` footer `cli_print.printPage` prints. `pin`,
// `reassign`, `unassign` and `release` move one named client and take no
// paging flags at all - they are unchanged from 2.5.0 in every particular.

import { ago, asJson, printPage } from 'bm.wanbind.view.cli_print';

/** `list` - every client and the WAN it is on, for one instance or every one. */
export function list(ctx) {
	let result = ctx.call('assignments', { instance: ctx.instance, ...ctx.paging() });

	if (ctx.asJson) {
		asJson(ctx.io, result);
		return 0;
	}

	if (!length(result.assignments))
		ctx.io.out('nothing is bound yet\n');
	else {
		ctx.io.out(sprintf('%-18s %-16s %-16s %-10s %s\n', 'MAC', 'IP', 'WAN', 'SINCE', 'HOST'));

		for (let one in result.assignments) {
			ctx.io.out(sprintf('%-18s %-16s %-16s %-10s %s\n',
				one.mac, one.ip, one.wan, ago(one.assignedAt), one.host));
		}
	}

	if (ctx.pagingTyped())
		printPage(ctx.io, result, 'assignments');

	return 0;
};

/**
 * `waiting` - every client that has no WAN, and why.
 *
 * 2.5.0's own default is a 2000-row window with no offset, sent whether or
 * not it was asked for - which stays exactly as it was: `--limit` is what
 * overrides it now, not its absence.
 */
export function waiting(ctx) {
	let payload = { instance: ctx.instance, include_reserved: ctx.has('reserved'), ...ctx.paging() };

	if (!ctx.has('limit'))
		payload.limit = 2000;

	let result = ctx.call('waiting', payload);

	if (ctx.asJson) {
		asJson(ctx.io, result);
		return 0;
	}

	if (!length(result.waiting))
		ctx.io.out('nobody is waiting\n');
	else {
		ctx.io.out(sprintf('%-18s %-16s %-10s %s\n', 'MAC', 'IP', 'WAITING', 'WHY'));

		for (let one in result.waiting)
			ctx.io.out(sprintf('%-18s %-16s %-10s %s\n', one.mac, one.ip, ago(one.since), one.reason));
	}

	if (ctx.pagingTyped())
		printPage(ctx.io, result, 'waiting');

	return 0;
};

/** `pin MAC WAN` - put one client on one WAN, deliberately outranking whoever
 * else is on it if the pool is full. */
export function pin(ctx) {
	if (length(ctx.args) < 3)
		ctx.fail('pin which client to which WAN? try `bmwan pin 00:11:22:33:44:55 wan_101`');

	let result = ctx.call('pin', { instance: ctx.instance, mac: ctx.args[1], wan: ctx.args[2] });

	if (ctx.asJson)
		asJson(ctx.io, result);
	else
		ctx.io.out(sprintf('%s\n', result.ok ? sprintf('%s is on %s', result.mac, result.wan) : result.reason));

	return result.ok ? 0 : 1;
};

/**
 * `reassign MAC` - move one client to a different line, whichever one is
 * free.
 *
 * Not `unassign` then `release`: that frees the WAN, puts the client back in
 * the queue, and its sticky choice hands it straight back the line it just
 * came off. This is the one call that means "anything but that one" - and a
 * client that ends up with no WAN at all is still a success here, because it
 * was moved off the one it had, which is what was asked.
 */
export function reassign(ctx) {
	if (length(ctx.args) < 2)
		ctx.fail('reassign which client? try `bmwan reassign 00:11:22:33:44:55`');

	let result = ctx.call('reassign', { instance: ctx.instance, mac: ctx.args[1] });

	if (ctx.asJson)
		asJson(ctx.io, result);
	else if (!result.ok)
		ctx.io.out(sprintf('%s\n', result.reason));
	else if (result.wan)
		ctx.io.out(sprintf('%s moved from %s to %s\n', result.mac, result.from, result.wan));
	else
		ctx.io.out(sprintf('%s came off %s and is waiting: %s\n', result.mac, result.from, result.reason));

	return result.ok ? 0 : 1;
};

/** `unassign MAC` / `release MAC` - hold a client out of the pool, or let it
 * back in. One function because 2.5.0 dispatched both through one `call`
 * whose method name was the command word itself, and that word is `ctx.args[0]`. */
export function unassignOrRelease(ctx) {
	let command = ctx.args[0];

	if (length(ctx.args) < 2)
		ctx.fail(command + ' which client? try `bmwan ' + command + ' 00:11:22:33:44:55`');

	let result = ctx.call(command, { instance: ctx.instance, mac: ctx.args[1] });

	if (ctx.asJson)
		asJson(ctx.io, result);
	else if (result.ok)
		ctx.io.out(sprintf('%s\n', (command == 'unassign') ? (result.mac + ' is held out of the pool') : (result.mac + ' is back in the pool')));
	else
		ctx.io.out(sprintf('%s\n', result.reason));

	return result.ok ? 0 : 1;
};

/**
 * `events [INSTANCE]` - the last seat changes of one instance, newest first.
 *
 * The instance is a positional word here, unlike every other seat command,
 * because it reads more naturally as `bmwan events home` than as `bmwan
 * events -i home`; `-i`/`--instance` still works for a router with only one.
 * The footer prints whenever paging was typed OR the daemon capped the
 * answer on its own two-hundred-row ring, so a plain `bmwan events home` on a
 * busy instance still says there is more to see.
 */
export function events(ctx) {
	let instance = (length(ctx.args) > 1) ? ctx.args[1] : ctx.instance;

	if (!length(instance))
		ctx.fail('events for which instance? `bmwan instances` lists them');

	let result = ctx.call('events', { instance: instance, ...ctx.paging() });

	if (ctx.asJson) {
		asJson(ctx.io, result);
		return (result.ok === false) ? 1 : 0;
	}

	if (!length(result.events))
		ctx.io.out(sprintf('no seat on %s has changed hands since bm-wanbind started\n', instance));
	else {
		ctx.io.out(sprintf('%-10s %-9s %-18s %-16s %-12s %s\n', 'WHEN', 'KIND', 'MAC', 'IP', 'WAN', 'FROM'));

		for (let one in result.events) {
			ctx.io.out(sprintf('%-10s %-9s %-18s %-16s %-12s %s\n',
				ago(one.at), one.kind, one.mac,
				length(one.ip) ? one.ip : '-',
				length(one.wan) ? one.wan : '-',
				length(one.from) ? one.from : '-'));
		}
	}

	if (ctx.pagingTyped() || result.capped)
		printPage(ctx.io, result, 'events');

	return 0;
};
