// The one-to-one half of `bmwan`: `bindings`, `bind` and `unbind` - one
// address, nailed to one WAN, written into the configuration rather than held
// in the daemon's own memory the way a `pin`ned seat is.
//
// PORTED FROM 2.5.0's `bmwan.uc` (a single 2177-line script). T64 splits it
// by verb shape into `cli_instance.uc` (a pool and its instances),
// `cli_bind.uc` here, `cli_seats.uc` (a pool's live seats) and `cli_rules.uc`
// (routing and settings), with the parser and dispatch in `cli.uc` and the
// shared print helpers in `cli_print.uc` - both somebody else's file. Every
// format string below is 2.5.0's, byte for byte, including the column widths
// and the sentences that wrap.
//
// EVERY VERB IS `export function <name>(ctx)` RETURNING THE EXIT CODE.
// `ctx` is a plain object `cli.uc` builds once per run and hands to whichever
// file owns the command typed - see that file for what each member does.
// Nothing here imports FROM `cli.uc`.
//
// `bind` NOW READS A DASH-SPELLED MAC ITSELF. 2.5.0 turned dashes to colons by
// hand before calling `normalizeMac`; `bm.lib.mac.normalizeMac` reads dashes
// on its own since T27, so that step is simply gone.
//
// `bindings` IS PAGED NOW; `bind` AND `unbind` ARE NOT. `bind` and `unbind`
// are on §5.2's closed arming list and end in `ctx.guard(...)` /
// `ctx.settle(...)`; `bindings` is a plain read and, when `--offset`,
// `--limit`, `--filter` or `--sort` was typed, prints the paging footer
// `cli_print.printPage` adds under the table.

import { normalizeMac } from 'bm.lib.mac';
import { matchText as match, replaceText as replace } from 'bm.lib.pattern';
import { asJson, errors, printFindings, printPage } from 'bm.wanbind.view.cli_print';

/**
 * Every binding in the file, and what the router is doing about each one.
 *
 * The refused and the switched-off are here too, for the same reason `status`
 * prints an instance that is not ready: a row that vanished is the hardest kind
 * of mistake to find, and these are exactly the rows somebody came looking for.
 *
 * The derived ones - the rules an instance writes for the clients it is handing
 * WANs to - are in the same table, because they are the same kind of thing and
 * they sit in the same rule table. SOURCE is what tells them apart, and
 * `--source manual` or `--source NAME` is how to ask for one kind.
 */
export function bindings(ctx) {
	let result = ctx.call('bindings', { id: ctx.flag('id'), source: ctx.flag('source'), ...ctx.paging() });

	if (ctx.asJson) {
		asJson(ctx.io, result);
		return 0;
	}

	/*
	 * Whether this list is the router or a slice of it.
	 *
	 * `result.filtered` answers only the `--id`/`--source` half of that
	 * question - O64 froze its meaning at exactly that, on purpose, so a
	 * probe reading it back cannot see it drift under a request that also
	 * carries a text filter. So `--filter` is checked here on its own,
	 * unconditionally, and ORed onto whichever of the two `--id`/`--source`
	 * readings applies: the daemon's own `filtered` bool when it sent one,
	 * or - for a daemon too old to carry that field - the flags this process
	 * sent standing in for it.
	 */
	let narrowed = length(ctx.flag('filter')) > 0 || ((type(result.filtered) == 'bool')
		? result.filtered
		: (length(ctx.flag('id')) > 0 || length(ctx.flag('source')) > 0));

	/*
	 * What the router holds, which is not what the table below shows whenever
	 * the list was narrowed - the daemon counts before it filters, on purpose.
	 *
	 * Guarded once here for both the empty case and the footer, and both go
	 * unsaid when the figures are missing rather than being printed as zero. A
	 * figure this process invented reads as "no instance is seating anybody",
	 * which is a fault somebody would then go looking for.
	 */
	let counts = (type(result.counts) == 'object' && result.counts) ? result.counts : null;
	let counted = (counts && type(counts.manual) == 'int' && type(counts.derived) == 'int') ? true : false;
	let holds = counted
		? sprintf('%d placed by hand, %d seated by an instance', counts.manual, counts.derived)
		: '';

	/*
	 * Nothing to show, and two entirely different reasons for it that no reader
	 * can tell apart from an empty table.
	 *
	 * `--source home` matching nothing on a router with four bindings in the
	 * file used to print "no binding in /etc/config/bm_wanbind" and point at
	 * the commented template in it: a statement about the whole router, made
	 * about a view that had been narrowed until it could not hold a row. So the
	 * narrowed case names the filter that matched nothing and then says what
	 * the router does hold, which is what turns the next look towards the
	 * filter rather than towards a file that was never the problem.
	 */
	if (!length(result.bindings)) {
		if (!narrowed) {
			ctx.io.out('no binding in /etc/config/bm_wanbind, and no instance is seating a client\n');
			ctx.io.out('There is a commented template in that file, and `bmwan bind` writes them.\n');
		}
		else {
			let asked = [];

			if (length(ctx.flag('id')))
				push(asked, sprintf('--id %s', ctx.flag('id')));

			if (length(ctx.flag('source')))
				push(asked, sprintf('--source %s', ctx.flag('source')));

			if (length(ctx.flag('filter')))
				push(asked, sprintf('--filter %s', ctx.flag('filter')));

			// The flags as they were typed, because those are what has to change.
			// The list is empty only if a daemon narrowed by something this
			// process did not send, and saying "that filter" is the honest
			// sentence there.
			ctx.io.out(sprintf('no binding matched %s\n', length(asked) ? join(' ', asked) : 'that filter'));

			if (counted && (counts.manual + counts.derived) > 0)
				ctx.io.out(sprintf('This router holds %s; `bmwan bindings` with no filter lists them.\n', holds));
			else if (counted)
				ctx.io.out('This router holds no binding at all, and no instance is seating a client.\n');
		}

		if (ctx.pagingTyped())
			printPage(ctx.io, result, 'bindings');

		return 0;
	}

	ctx.io.out(sprintf('%-12s %-9s %-17s %-9s %-9s %6s %6s %s\n',
		'BINDING', 'SOURCE', 'ADDRESS', 'WAN', 'STATE', 'PREF', 'TABLE', 'NAME'));

	let doubted = false;
	let seated = false;

	for (let one in result.bindings) {
		let state = length(one.state) ? one.state : 'pending';

		/*
		 * Who put it there, which is the one thing this table cannot be read
		 * without now that it holds both kinds of row.
		 *
		 * A hand-placed row is a section in /etc/config/bm_wanbind and `unbind`
		 * removes it. An instance's name is a seat that instance is holding for
		 * a client, there is no section behind it, and `unbind` refuses it by
		 * name. So SOURCE is not decoration - it is which half of the manual
		 * applies to the row somebody is looking at.
		 */
		let placed = (one.source == 'manual' || !length(one.source));

		if (!placed)
			seated = true;

		// The rule was written, the kernel took it, and it was gone when the
		// daemon looked again. Marked on the row rather than reported at the
		// bottom, because the row is what says bound.
		if (one.verified === false) {
			state = state + '!';
			doubted = true;
		}

		ctx.io.out(sprintf('%-12s %-9s %-17s %-9s %-9s %6d %6d %s\n',
			one.id,
			placed ? 'by hand' : one.source,
			// The live address for a MAC binding, the address itself for the
			// other kind, and the raw text for one that is neither.
			length(one.ip) ? one.ip : one.label,
			one.wan,
			state,
			one.pref,
			// What its rule points at, or - before any pass has written one -
			// what the section says it should.
			one.table ? one.table : one.stampedTable,
			one.name));

		// Both kinds of sentence. A refusal says why there is no rule; a state
		// reason says why the rule there is does not point where somebody
		// expected. Neither is ever the whole row on its own.
		if (length(one.reason))
			ctx.io.out(sprintf('  %s\n', one.reason));
	}

	if (doubted)
		ctx.io.out('\n! the rule was accepted by the kernel and was not there a moment later - `bmwan verify`\n');

	// Said once, under the table, and only when a seat is actually in it. The
	// rows look identical to hand-placed ones and the reason line under each of
	// them says which instance seated it, but neither says the thing somebody
	// reading this table is about to act on: that there is nothing here to
	// remove, and that the client is moved by a different command.
	if (seated) {
		ctx.io.out('\nA row with an instance in SOURCE is a seat that instance is holding, not a section:\n');
		ctx.io.out('it lasts as long as the client\'s lease and `unbind` refuses it. `bmwan unassign MAC`\n');
		ctx.io.out('is what takes such a client off its WAN, and `bmwan release MAC` puts it back.\n');
	}

	if (counted) {
		/*
		 * These figures are the table when nothing was asked for, and are not
		 * the table when something was - the daemon counts before it narrows so
		 * that a filtered view still knows what the router holds. A footer that
		 * did not say which of the two it was would be read as a count of the
		 * rows either way, and on a narrowed list that is a wrong number.
		 */
		if (narrowed)
			ctx.io.out(sprintf('\nshowing %d of %d; this router holds %s\n',
				length(result.bindings), counts.manual + counts.derived, holds));
		else
			ctx.io.out(sprintf('\n%s\n', holds));
	}

	// Guarded like the counts above it. The band is the one fault with no row to
	// hang itself on - a `direct_pref_base` reaching into an instance's range
	// refuses every future binding rather than any existing one - so reaching
	// through a reply that did not carry it is how that sentence goes missing.
	if (type(result.band) == 'object' && result.band && length(result.band.reason))
		ctx.io.out(sprintf('\ndirect band: %s\n', result.band.reason));

	if (ctx.pagingTyped())
		printPage(ctx.io, result, 'bindings');

	return 0;
};

/**
 * Bind one address, or one device, to one WAN.
 *
 * Over ubus, unlike `unbind` below, because a binding that is only in the file
 * is not yet doing anything: the daemon writes the ip rule, and the call
 * returning after it has done so is what makes `bmwan bind` at a console mean
 * the same thing as pressing it in the app.
 */
export function bind(ctx) {
	if (length(ctx.args) < 3)
		ctx.fail('bind what to which WAN? try `bmwan bind 192.168.1.40 wan2`, or a MAC in place of the address');

	let address = ctx.args[1];
	let wan = ctx.args[2];
	let mac = normalizeMac(address);

	/*
	 * Made up from the address or the MAC when `--id` was not given, out of
	 * lowercase letters and digits only - the rule D73 tightened a binding's
	 * id to, kept since T67 (O110) gave bindings UCI's wider rule back, so
	 * an address becomes `b` plus its four octets as three zero-padded
	 * decimal digits, and a MAC becomes `bm` plus its twelve hex digits with
	 * no separators. The two never collide: the second character is always a
	 * digit for an address and always `m` for a MAC. Anything else keeps the
	 * old derivation, and the daemon's own SECTION_NAME refusal is what
	 * explains that one.
	 */
	let id = ctx.flag('id');
	if (!length(id)) {
		if (length(mac))
			id = 'bm' + replace(mac, /:/g, '');
		else {
			let octets = match(address, /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$/);

			id = octets
				? 'b' + sprintf('%03d%03d%03d%03d', int(octets[1]), int(octets[2]), int(octets[3]), int(octets[4]))
				: 'b' + replace(address, /[^0-9A-Za-z]/g, '_');
		}
	}

	let payload = {
		id: id,
		ip: length(mac) ? '' : address,
		mac: mac,
		wan: wan
	};

	// `enabled` goes the same way as the three words below: sent only when it was
	// asked for. Sending `true` on every call meant a `bind` that changed only
	// the WAN also switched a deliberately disabled binding back on, and started
	// steering an address whose owner had turned it off.
	let enabled = ctx.opposites('on', 'off');
	if (enabled !== null)
		payload.enabled = enabled;

	/*
	 * Everything else is sent only when it was typed.
	 *
	 * An omitted priority is one the daemon allocates out of the direct band and
	 * an omitted table is one it reads off netifd - decisions that have to be
	 * made in exactly one place, and this is not it. The three words are the
	 * same shape for a different reason: `bind` on a name that already exists is
	 * an edit, and a key the daemon receives is a key it writes. Sending an
	 * empty --name with every call is how `bmwan bind 192.168.1.40 wan2` used to
	 * clear the name, the LAN and the when-down of a binding somebody spent an
	 * afternoon getting right.
	 */
	let name = ctx.flag('name');
	if (length(name))
		payload.name = name;

	let lan = ctx.flag('lan');
	if (length(lan))
		payload.lan = lan;

	let whenDown = ctx.flag('when-down');
	if (length(whenDown))
		payload.when_down = whenDown;

	let pref = ctx.counted('pref', 'the ip rule priority the binding is written at');
	if (pref !== null)
		payload.pref = pref;

	let table = ctx.counted('table', 'the routing table the bound WAN puts its default route in');
	if (table !== null)
		payload.table = table;

	/*
	 * `--check` is the same call one step short of writing anything, and never
	 * arms a guard - the same call under `ctx.guard(...)` below is what writes.
	 *
	 * The findings are what the app and LuCI show before their Save button, and
	 * they are worth having here for the same reason: a binding whose WAN is one
	 * of this router's own LANs is refused, and being told that before the
	 * section exists is better than being told it by a row that never binds.
	 */
	if (ctx.has('check')) {
		let checked = ctx.call('bind_check', payload);

		if (ctx.asJson) {
			asJson(ctx.io, checked);
			return errors(checked.findings) ? 1 : 0;
		}

		let bad = printFindings(ctx.io, checked.findings);

		ctx.io.out(bad
			? '\nnothing was written, and `bmwan bind` would refuse this too.\n'
			: '\nnothing to refuse; the same command without --check writes it.\n');

		return bad ? 1 : 0;
	}

	let result = ctx.call('bind', ctx.guard(payload));

	if (ctx.asJson) {
		asJson(ctx.io, result);
		return result.ok ? ctx.settle(result, 'bus') : 1;
	}

	if (!result.ok) {
		ctx.io.out(sprintf('%s\n', result.reason));
		printFindings(ctx.io, result.findings);
		return 1;
	}

	/*
	 * The section was written. The row is the daemon's account of what it was
	 * written as, and `bind` answers `binding: null` when the pass that ran
	 * inside the call could not read one back.
	 *
	 * Reading through it unguarded printed the receipt below with "(null)" in
	 * four places - a sentence saying an address leaves by a WAN at a priority
	 * into a table, with the address, the WAN, the priority and the table all
	 * missing. Somebody reading that has been told nothing and shown a form.
	 */
	let one = result.binding;

	if (type(one) == 'object' && one) {
		ctx.io.out(sprintf('%s: %s leaves by %s, at ip rule priority %d into table %d\n',
			one.id, length(one.ip) ? one.ip : one.label, one.wan, one.pref,
			one.table ? one.table : one.stampedTable));
		ctx.io.out(sprintf('  %s\n', (one.whenDown == 'hold')
			? sprintf('while %s is down it has no way out at all', one.wan)
			: sprintf('while %s is down it leaves over whatever the router would have used', one.wan)));

		// The pass that ran inside the call may not have got as far as a rule -
		// a MAC with no lease yet, a WAN that is down. Said here rather than
		// left to be discovered, because the line above reads like a promise.
		if (length(one.state) && one.state != 'bound')
			ctx.io.out(sprintf('  it is %s right now: %s\n', one.state, one.reason));
	}
	else {
		ctx.io.out(sprintf('%s was written to /etc/config/bm_wanbind, and the daemon reported no row for it.\n', id));
		ctx.io.out('The section is there and the next pass reconciles it either way; `bmwan bindings`\n');
		ctx.io.out('says what the router is doing about it, and `bmwan check` reads the section back\n');
		ctx.io.out('without the daemon at all.\n');
	}

	printFindings(ctx.io, result.findings);

	return ctx.settle(result, 'bus');
};

/**
 * Remove a binding: the section, and then the pass that takes its rule off.
 *
 * Over ubus, unlike the offline half of `instance delete`: a binding's rule
 * lives in a band the daemon owns and reconciles as a whole, and deleting the
 * section is how the rule becomes unwanted - the pass is what notices, and
 * there is nothing useful this process could do about that rule on its own
 * except take every binding's rule off, which is `flush`, and which is a
 * different command.
 *
 * With the service stopped there is still an answer, and it is two commands:
 * `uci delete bm_wanbind.NAME; uci commit bm_wanbind`, then `bmwan flush`.
 */
export function unbind(ctx) {
	if (length(ctx.args) < 2)
		ctx.fail('unbind which binding? `bmwan bindings` lists them, and `bmwan check` lists them without the daemon');

	let result = ctx.call('unbind', ctx.guard({ id: ctx.args[1] }));

	if (ctx.asJson) {
		asJson(ctx.io, result);
		return result.ok ? ctx.settle(result, 'bus') : 1;
	}

	if (!result.ok) {
		ctx.io.out(sprintf('%s\n', result.reason));
		return 1;
	}

	ctx.io.out(sprintf('binding %s removed, with %d rule(s) and %d firewall forwarding(s)\n',
		result.id, result.removed, result.swept));

	// Set when the section is gone but something was left on the router.
	if (result.reason)
		ctx.io.out(sprintf('%s\n', result.reason));

	return ctx.settle(result, 'bus');
};
