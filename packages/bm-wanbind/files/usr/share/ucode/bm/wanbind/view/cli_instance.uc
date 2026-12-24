// The instance-shaped half of `bmwan`: `status`, `stats`, `instances`,
// `check` and `instance` (check/add/set/delete).
//
// PORTED FROM 2.5.0's `bmwan.uc` (a single 2177-line script). T64 splits it
// by verb shape into `cli_instance.uc` here, `cli_bind.uc` (one binding, one
// WAN), `cli_seats.uc` (a pool's live seats) and `cli_rules.uc` (routing and
// settings), with the parser and dispatch in `cli.uc` and the shared print
// helpers in `cli_print.uc` - both somebody else's file. Every format string
// below is 2.5.0's, byte for byte, including the column widths and the
// sentences that wrap.
//
// EVERY VERB IS `export function <name>(ctx)` RETURNING THE EXIT CODE.
// `ctx` is a plain object `cli.uc` builds once per run and hands to whichever
// file owns the command typed - see that file for what each member does.
// Nothing here imports FROM `cli.uc`: the whole point of `ctx` is that a verb
// file needs nothing but the object it is given.
//
// `check`, AND THE "ALREADY THERE" TEST INSIDE `instance add`/`set`, TOUCH NO
// BUS. Both read `/etc/config/bm_wanbind` straight through
// `bm.wanbind.ctl.offline.snapshot()` and the same pure readers
// `bm/wanbind/ctl/config.uc`'s own `snapshot()` composes them with - `readInstances`,
// then `bandFrom` over the rows with no `reason`, then `readDirect` handed that
// band - because an instance the daemon has refused has no live state to ask
// about, and a stopped daemon is the state somebody troubleshooting a broken
// instance is most likely to be in.
//
// GUARDED WRITES CARRY `ctx.guard(...)` AND END IN `ctx.settle(...)`.
// `instance add`/`set` and `instance delete` are on §5.2's closed arming
// list; `instance check` and `--check` never arm one, because they write
// nothing.

import * as offline from 'bm.wanbind.ctl.offline';
import { readInstances } from 'bm.wanbind.model.config_instances';
import { bandFrom, readDirect } from 'bm.wanbind.model.config_bindings';
import {
	asJson, arrayOr, figure, perWan, errors, printFindings, unverified
} from 'bm.wanbind.view.cli_print';
import { matchText as match } from 'bm.lib.pattern';

/*
 * The instance flags, as the spec `instance_check` and `instance_set` take.
 *
 * A key that is not here is one the daemon leaves alone, which is what makes
 * `instance set` an edit and what makes `instance add` inherit the router's own
 * numbering. So every field is sent only when it was typed, and `ctx.has` is
 * what decides that rather than the value being empty - `--name=` is somebody
 * clearing a name, and it has to arrive as an empty name rather than as
 * silence.
 *
 * The numbers go as numbers and the switches as booleans. ubus checks an
 * argument against the daemon's template and refuses the whole call when the
 * type disagrees, which from a shell looks exactly like the daemon being
 * broken.
 */
function instanceSpec(ctx, id) {
	let spec = { id: id };

	if (ctx.has('name'))
		spec.name = ctx.flag('name');

	if (ctx.has('lan'))
		spec.lan = ctx.flag('lan');

	if (ctx.has('carrier'))
		spec.carrier = ctx.flag('carrier');

	let enabled = ctx.opposites('on', 'off');
	if (enabled !== null)
		spec.enabled = enabled;

	let sticky = ctx.opposites('sticky', 'no-sticky');
	if (sticky !== null)
		spec.sticky = sticky;

	let remap = ctx.opposites('remap', 'no-remap');
	if (remap !== null)
		spec.remap = remap;

	if (ctx.has('raise-dhcp-limits'))
		spec.raise_dhcp_limits = true;

	let clients = ctx.counted('clients-per-wan', 'how many clients may share one WAN, where 0 is no limit');
	if (clients !== null)
		spec.clients_per_wan = clients;

	let prefBase = ctx.counted('pref-base', 'the priority its client rules start at');
	if (prefBase !== null)
		spec.rule_pref_base = prefBase;

	let catchAllPref = ctx.counted('catch-all-pref', 'the priority its catch-all sits at');
	if (catchAllPref !== null)
		spec.catch_all_pref = catchAllPref;

	let catchAllTable = ctx.counted('catch-all-table', 'the routing table its catch-all points into');
	if (catchAllTable !== null)
		spec.catch_all_table = catchAllTable;

	let warnUptime = ctx.counted('warn-uptime', 'seconds a WAN must be up before a client is put on it');
	if (warnUptime !== null)
		spec.wan_warn_uptime = warnUptime;

	let errorGrace = ctx.counted('error-grace', 'seconds a WAN may be down before its clients are moved');
	if (errorGrace !== null)
		spec.wan_error_grace = errorGrace;

	let releaseGrace = ctx.counted('release-grace', 'seconds a client keeps its WAN after its lease ends');
	if (releaseGrace !== null)
		spec.release_grace = releaseGrace;

	/*
	 * The range is one flag and two fields, because that is how somebody says
	 * it out loud. `--range none` is the way back to the whole LAN: both ends
	 * arrive empty, which is what the daemon reads as no range at all, and
	 * without it there would be no way to widen an instance again from a shell.
	 */
	if (ctx.has('range')) {
		let range = ctx.flag('range');

		if (range == 'none' || !length(range)) {
			spec.range_from = '';
			spec.range_to = '';
		}
		else {
			let ends = match(range, /^([0-9.]+)-([0-9.]+)$/);

			if (!ends) {
				ctx.fail('--range takes the two ends with a dash between them, as in ' +
					'--range 192.168.1.100-192.168.1.150, or the word none for the whole LAN');
			}

			spec.range_from = ends[1];
			spec.range_to = ends[2];
		}
	}

	return spec;
}

/** `status`. */
export function status(ctx) {
	let result = ctx.call('info', {});

	if (ctx.asJson) {
		asJson(ctx.io, result);
		return 0;
	}

	ctx.io.out(sprintf('bm-wanbind %s (module API %d), up %ds\n\n',
		result.release, result.apiVersion, result.uptime));

	// Printed before the table rather than as a footnote, because without it the
	// table reads as a report of what the router is doing and it is a report of
	// what the configuration asks for. The second sentence is the half that is
	// still true: a binding is nobody's instance and is reconciled either way.
	if (!result.enabled) {
		ctx.io.out('Instances are switched off in /etc/config/bm_wanbind - `option enabled 0` on the\n');
		ctx.io.out('main section - so no client below is being handed a WAN.\n');

		if (result.bindingsMaintained)
			ctx.io.out('The one-to-one bindings are still being kept in force; `bmwan bindings` lists them.\n');

		ctx.io.out('\n');
	}

	// The one number that explains a row saying bound while the address leaves
	// by the wrong WAN. Everything else on this screen is what the daemon meant
	// to do; this is the kernel disagreeing with it afterwards.
	let gone = unverified(result);
	if (gone) {
		ctx.io.out(sprintf('%d rule(s) this daemon wrote were gone from the kernel\'s rule table a moment later.\n', gone));
		ctx.io.out('The usual cause is a Bored Manager module older than 3.4.0, which sweeps this\n');
		ctx.io.out('band every two seconds while it is connected. `bmwan verify` says which ones\n');
		ctx.io.out('are missing now, and syslog carries a line for each of them.\n\n');
	}

	/*
	 * The configuration is the spine of this table, and the live rows fill it in.
	 *
	 * `instances` is what the daemon is running, and by design it has no entry
	 * for one that is switched off or that the daemon refused - those are in
	 * `configured` alone. Drawing the table from the live list told the router
	 * somebody ran `status` on to find out why nothing is binding that there was
	 * nothing configured to bind, which is the one answer that sends them
	 * looking somewhere other than at the section that is being refused. "No
	 * instances are configured" is now what an empty file says, and only that.
	 */
	let live = {};
	for (let one in arrayOr(result.instances))
		live[one.id] = one;

	let rows = arrayOr(result.configured);

	if (!length(rows)) {
		ctx.io.out('No instances are configured. Add one with `bmwan instance add NAME --lan lan`,\n');
		ctx.io.out('or create one from the app or from LuCI.\n');
		return 0;
	}

	ctx.io.out(sprintf('%-12s %-18s %-7s %6s %8s %6s\n', 'INSTANCE', 'LAN', 'READY', 'BOUND', 'WAITING', 'FREE'));
	for (let one in rows) {
		let st = live[one.id];
		let ready = 'NO';

		if (!one.enabled)
			ready = 'off';
		else if (st && st.ready)
			ready = 'yes';

		// A dash rather than a zero in the three live columns, for the reason
		// this whole table was rewritten: an instance the daemon is not running
		// has no counts, and printing 0 bound and 0 waiting would say it is
		// running and idle.
		ctx.io.out(sprintf('%-12s %-18s %-7s %6s %8s %6s\n',
			one.id,
			(st && length(st.lanCidr)) ? st.lanCidr : one.lan,
			ready,
			st ? sprintf('%d', st.bound) : '-',
			st ? sprintf('%d', st.waiting) : '-',
			st ? sprintf('%d', st.free) : '-'));

		// The refusal first: an instance the configuration rules out has no
		// state, so whatever the daemon last said about it is older news.
		let why = length(one.reason) ? one.reason : ((st && !st.ready) ? st.reason : '');
		if (length(why))
			ctx.io.out(sprintf('  %s\n', why));
	}

	return 0;
};

/**
 * Every instance in the file, and what the daemon is making of it.
 *
 * Both lists at once, and the configuration is the spine of the join: an
 * instance the daemon refused has no state and would be missing from a table
 * drawn from `instances` alone, which is exactly the row somebody ran this to
 * look at. What the daemon knows - the LAN's real subnet, and the three counts
 * - is filled in where there is a live row to fill it from.
 */
export function instances(ctx) {
	let result = ctx.call('info', {});

	if (ctx.asJson) {
		asJson(ctx.io, result);
		return 0;
	}

	let live = {};
	for (let one in arrayOr(result.instances))
		live[one.id] = one;

	let rows = arrayOr(result.configured);

	if (!length(rows)) {
		ctx.io.out('no instance in /etc/config/bm_wanbind\n');
		ctx.io.out('`bmwan instance add home --lan lan --carrier eth1` writes one.\n');
		return 0;
	}

	ctx.io.out(sprintf('%-12s %-18s %-21s %-9s %-6s %6s %8s %6s\n',
		'INSTANCE', 'LAN', 'SCOPE', 'PER WAN', 'READY', 'BOUND', 'WAITING', 'FREE'));

	for (let one in rows) {
		if (length(ctx.instance) && one.id != ctx.instance)
			continue;

		let st = live[one.id];
		let ready = 'NO';

		if (!one.enabled)
			ready = 'off';
		else if (st && st.ready)
			ready = 'yes';

		ctx.io.out(sprintf('%-12s %-18s %-21s %-9s %-6s %6s %8s %6s\n',
			one.id,
			(st && length(st.lanCidr)) ? st.lanCidr : one.lan,
			length(one.rangeFrom) ? sprintf('%s-%s', one.rangeFrom, one.rangeTo) : 'whole LAN',
			perWan(one.clientsPerWan),
			ready,
			st ? sprintf('%d', st.bound) : '-',
			st ? sprintf('%d', st.waiting) : '-',
			st ? sprintf('%d', st.free) : '-'));

		// The refusal first: an instance the configuration rules out has no
		// state, so whatever the daemon last said about it is older news.
		let why = length(one.reason) ? one.reason : (st ? st.reason : '');
		if (length(why))
			ctx.io.out(sprintf('  %s\n', why));
	}

	return 0;
};

/**
 * What this process is costing and how much work it has done.
 *
 * The named figures the usage line promises, and not the reply object: a raw
 * dump is not a shorter way of printing this, it is the whole answer in the one
 * shape a person at a console cannot read - and printing it either way meant
 * `--json`, the flag that asks for exactly that shape, changed nothing at all.
 *
 * The last line is not about this process. It is the kernel disagreeing with it
 * afterwards, and it is the number that explains an address on the wrong WAN
 * while every row on every screen reads bound.
 */
export function stats(ctx) {
	let result = ctx.call('stats', {});

	if (ctx.asJson) {
		asJson(ctx.io, result);
		return 0;
	}

	ctx.io.out(sprintf('%-18s %s kB\n', 'memory', figure(result.rssKb)));
	ctx.io.out(sprintf('%-18s %s seconds\n', 'up', figure(result.uptime)));
	ctx.io.out(sprintf('%-18s %s\n', 'events handled', figure(result.eventsHandled)));
	ctx.io.out(sprintf('%-18s %s\n', 'clients seated', figure(result.assigned)));
	ctx.io.out(sprintf('%-18s %s\n', 'clients released', figure(result.released)));
	ctx.io.out(sprintf('%-18s %s\n', 'waiting', figure(result.queueDepth)));
	ctx.io.out(sprintf('%-18s %s ms\n', 'last pass', figure(result.lastPassMs)));

	let gone = unverified(result);
	if (gone) {
		ctx.io.out(sprintf('\n%d rule(s) were accepted by the kernel and were not there a moment later; `bmwan verify`\n',
			gone));
	}

	return 0;
};

/**
 * Read the configuration and report on it, without the daemon.
 *
 * Deliberately not a ubus call. An instance the daemon refused is one it has no
 * state for, so asking the daemon about it can only ever come back empty - and
 * a stopped daemon is the state somebody is most likely to be in when they come
 * looking for why nothing is being bound.
 */
export function check(ctx) {
	let snap = offline.snapshot();
	let instanceRows = readInstances(snap);
	let usable = [];

	for (let one in instanceRows) {
		if (!one.reason)
			push(usable, one);
	}

	let band = bandFrom(snap, usable);
	let direct = readDirect(snap, { base: band.base, top: band.top, instances: usable });

	if (ctx.asJson) {
		asJson(ctx.io, { instances: instanceRows, direct: direct, band: band });
		return 0;
	}

	if (!length(instanceRows) && !length(direct)) {
		ctx.io.out('no instance and no binding in /etc/config/bm_wanbind\n');
		ctx.io.out('There is a commented template for each in that file, and the LuCI page writes them.\n');
		return 0;
	}

	let bad = 0;

	for (let one in instanceRows) {
		if (length(ctx.instance) && one.id != ctx.instance)
			continue;

		if (one.reason) {
			bad++;
			ctx.io.out(sprintf('%-16s REFUSED  %s\n', one.id, one.reason));
		}
		else if (!one.enabled) {
			ctx.io.out(sprintf('%-16s off      lan %s, carrier %s\n', one.id, one.lan, one.carrier));
		}
		else {
			ctx.io.out(sprintf('%-16s ok       lan %s, carrier %s, priorities %d-%d, table %d\n',
				one.id, one.lan, one.carrier, one.rulePrefBase, one.catchAllPref, one.catchAllTable));
		}
	}

	/*
	 * And the bindings, in the same three shapes.
	 *
	 * The band is reported before them because it is the one fault that has no
	 * binding to hang itself on: a `direct_pref_base` that reaches into an
	 * instance's client range refuses every future binding rather than any
	 * existing one, so without this line the symptom is a `bind` that keeps
	 * failing and a `check` that keeps saying everything is fine.
	 */
	if (band.reason) {
		bad++;
		ctx.io.out(sprintf('%-16s REFUSED  %s\n', 'direct band', band.reason));
	}

	for (let one in direct) {
		if (length(ctx.instance) && one.id != ctx.instance)
			continue;

		if (one.reason) {
			bad++;
			ctx.io.out(sprintf('%-16s REFUSED  %s\n', one.id, one.reason));
		}
		else if (!one.enabled) {
			ctx.io.out(sprintf('%-16s off      %s -> %s\n', one.id, one.label, one.wan));
		}
		else {
			ctx.io.out(sprintf('%-16s ok       %s -> %s, pref %d, table %d, %s when down\n',
				one.id, one.label, one.wan, one.pref, one.table, one.whenDown));
		}
	}

	return bad ? 1 : 0;
};

/**
 * The four instance commands.
 *
 * `check` is the whole of `add` and `set` minus the writing, and the other two
 * run it first and stop on an error finding rather than sending a spec the
 * daemon is only going to refuse - which would leave somebody reading a refusal
 * about a section that was never written and wondering what state it is in.
 *
 * `delete` is the one that has to work with no daemon at all. What it does
 * there is the first half of what the daemon does here, in the order that
 * matters: the rules come off before the section goes, because a rule is
 * recognised by where it sits and a section that has gone is a set of rules
 * nothing left on the router will admit to.
 */
export function instance(ctx) {
	let action = length(ctx.args) > 1 ? ctx.args[1] : '';
	let name = length(ctx.args) > 2 ? ctx.args[2] : '';

	if (!(action in [ 'check', 'add', 'set', 'delete' ]))
		ctx.fail('the instance commands are check, add, set and delete - `bmwan help` shows the flags');

	if (!length(name))
		ctx.fail(action + ' which instance? `bmwan instances` lists them');

	if (action == 'check' || action == 'add' || action == 'set') {
		let spec = instanceSpec(ctx, name);

		// `--check` means the same on `add` and `set` as the word does on its
		// own. Ignoring a flag whose whole meaning is "write nothing" is not a
		// thing this file may do quietly.
		let dry = (action == 'check') || ctx.has('check');

		// Which of the two words is right is a question about the file, and the
		// file is readable from here whether or not the daemon is. `set` on a
		// name that is not there would otherwise create a half-specified
		// instance, and `add` on one that is would quietly edit it.
		if (action != 'check') {
			let already = false;

			for (let row in readInstances(offline.snapshot())) {
				if (row.id == name)
					already = true;
			}

			if (action == 'add' && already)
				ctx.fail('there is already an instance called ' + name + '; `bmwan instance set ' + name + '` changes it');

			if (action == 'set' && !already) {
				ctx.fail('there is no instance called ' + name +
					'; `bmwan instance add ' + name + ' --lan lan --carrier eth1` writes one');
			}
		}

		// Never `ctx.guard(spec)`: this call only ever reads what the daemon
		// would do, and `--check`/`instance check` never arm anything.
		let checked = ctx.call('instance_check', spec);
		let bad = errors(checked.findings);

		if (dry || bad) {
			if (ctx.asJson) {
				asJson(ctx.io, checked);
				return bad ? 1 : 0;
			}

			printFindings(ctx.io, checked.findings);
		}

		if (bad) {
			ctx.io.out(action == 'check'
				? '\nthe daemon would refuse this as it is.\n'
				: '\nnothing was written.\n');
			return 1;
		}

		if (dry) {
			// What the router would stamp into the section. Printed because
			// these are the numbers nobody chose and everybody has to know: the
			// priorities a rule of this instance's will be recognised by later.
			let got = checked.allocated;
			if (type(got) == 'object' && type(got.rule_pref_base) == 'int') {
				ctx.io.out(sprintf('\nclient rules from priority %d, catch-all at %d into table %d\n',
					got.rule_pref_base, got.catch_all_pref, got.catch_all_table));
			}

			let scope = checked.scope;
			if (type(scope) == 'object' && scope) {
				ctx.io.out(sprintf('binds %s\n', length(arrayOr(scope.cidrs))
					? join(' ', scope.cidrs)
					: scope.lanCidr));
			}

			// A count rather than the list, because what matters is that there
			// is one: anything that moved means the rules that are there now
			// come off before the new ones go on.
			if (length(arrayOr(checked.pool)))
				ctx.io.out(sprintf('pool: %s\n', join(' ', checked.pool)));

			let moves = (type(checked.moves) == 'array')
				? length(checked.moves)
				: ((type(checked.moves) == 'int') ? checked.moves : 0);

			if (moves)
				ctx.io.out(sprintf('%d thing(s) moved, so its rules come off before the new ones go on\n', moves));

			if (checked.ok)
				ctx.io.out('\nnothing to refuse; the same flags without `check` write it.\n');
			else
				ctx.io.out(sprintf('\n%s\n', length(checked.reason) ? checked.reason : 'the daemon would not accept this as it is'));

			return checked.ok ? 0 : 1;
		}

		let result = ctx.call('instance_set', ctx.guard(spec));

		if (ctx.asJson) {
			asJson(ctx.io, result);
			return result.ok ? ctx.settle(result, 'bus') : 1;
		}

		if (!result.ok) {
			ctx.io.out(sprintf('%s\n', result.reason));
			printFindings(ctx.io, result.findings);
			return 1;
		}

		printFindings(ctx.io, result.findings);

		let row = result.instance;
		if (type(row) == 'object' && row) {
			ctx.io.out(sprintf('%s: lan %s, carrier %s, %s per WAN, %s\n',
				row.id, row.lan, row.carrier, perWan(row.clientsPerWan),
				length(row.rangeFrom) ? sprintf('%s-%s', row.rangeFrom, row.rangeTo) : 'the whole LAN'));
			ctx.io.out(sprintf('  client rules from priority %d, catch-all at %d into table %d\n',
				row.rulePrefBase, row.catchAllPref, row.catchAllTable));
		}

		if (type(result.flushed) == 'int' && result.flushed)
			ctx.io.out(sprintf('  %d rule(s) came off first\n', result.flushed));

		/*
		 * What the router had to be given before a rule of this instance's
		 * would mean anything.
		 *
		 * Four separate things, and none of them is the instance itself: a
		 * routing table for every WAN in its pool, a firewall forwarding from
		 * its LAN to each of them, the catch-all that makes an unseated client
		 * fail closed, and - only when it was asked for - room in dnsmasq for
		 * as many leases as the pool can seat. Any of them missing is a section
		 * that reads correct and a client that goes out of the wrong line, so
		 * they are named here rather than left in the log.
		 */
		let made = result.prepared;
		if (type(made) == 'object' && made) {
			for (let one in arrayOr(made.tables))
				ctx.io.out(sprintf('  %s puts its routes in table %d\n', one.wan, one.table));

			if (type(made.forwardings) == 'int' && made.forwardings)
				ctx.io.out(sprintf('  %d firewall forwarding(s) let its LAN out over the pool\n', made.forwardings));

			// The blocks it fences when the daemon lists them, and the bare fact
			// of one when it only says there is one. Either way this is the line
			// that says a client with no WAN is stopped rather than quietly
			// sharing whatever the router itself uses.
			if (type(made.catchAll) == 'array' && length(made.catchAll)) {
				ctx.io.out(sprintf('  its catch-all fences %s, so a client with no WAN has no way out rather than the router\'s own\n',
					join(' ', made.catchAll)));
			}
			else if (made.catchAll === true) {
				ctx.io.out('  its catch-all is in place, so a client with no WAN has no way out rather than the router\'s own\n');
			}

			// `prepare` answers with a finished sentence when the ceilings could
			// not be raised, and with nothing when they were already high
			// enough - so silence here is the good outcome and not a gap.
			let dhcp = made.dhcp;
			if (type(dhcp) == 'string' && length(dhcp)) {
				ctx.io.out(sprintf('  %s\n', dhcp));
			}
			else if (type(dhcp) == 'object' && dhcp) {
				if (length(dhcp.reason))
					ctx.io.out(sprintf('  %s\n', dhcp.reason));
				else if (dhcp.wrote)
					ctx.io.out('  the dnsmasq lease ceilings were raised to fit the LAN\n');
			}
		}

		let pass = result.pass;
		if (type(pass) == 'object' && pass && type(pass.bound) == 'int')
			ctx.io.out(sprintf('  %d bound, %d waiting\n', pass.bound, pass.waiting));

		if (type(result.unverified) == 'int' && result.unverified) {
			ctx.io.out(sprintf('  %d rule(s) were accepted by the kernel and were not there a moment later; `bmwan verify`\n',
				result.unverified));
		}

		return ctx.settle(result, 'bus');
	}

	// action == 'delete'. Over the bus when the daemon is there to take the
	// firewall forwardings and the saved state with it; in-process otherwise,
	// which is the `prerm`/`service_stopped` case this whole path exists for.
	let payload = ctx.guard({ id: name });
	let result;
	let road;

	if (ctx.running()) {
		result = ctx.ask('instance_delete', payload);

		if (result === null) {
			ctx.fail('bm.wanbind gave no answer to instance_delete. A daemon older than 2.4.0 does not ' +
				'have that call; stop the service and run this again to take the rules off from here.');
		}

		road = 'bus';
	}
	else {
		result = offline.instanceDelete(payload);
		road = 'offline';
	}

	if (ctx.asJson) {
		asJson(ctx.io, result);
		return result.ok ? ctx.settle(result, road) : 1;
	}

	if (!result.ok) {
		ctx.io.out(sprintf('%s\n', result.reason));
		return 1;
	}

	ctx.io.out(sprintf('instance %s removed, with %d rule(s) and %d firewall forwarding(s)\n',
		length(result.id) ? result.id : name,
		(type(result.removed) == 'int') ? result.removed : 0,
		(type(result.forwardings) == 'int') ? result.forwardings : 0));

	// Set when the section is gone and something was left on the router.
	if (length(result.reason))
		ctx.io.out(sprintf('%s\n', result.reason));

	return ctx.settle(result, road);
};
