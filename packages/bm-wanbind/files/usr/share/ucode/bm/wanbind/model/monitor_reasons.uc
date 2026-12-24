// One rule, said as one sentence somebody can act on.
//
// The prose half of the monitor, and the reason it is a file of its own: these
// are built for the page being drawn and for nothing else. Every row used to
// carry its paragraph whether or not anybody was going to read it, and at
// fifteen hundred rules the sentences were most of the reply - so the page
// lists rules now and asks for the sentence of the one somebody clicked on.
// `bm.wanbind.model.monitor_report` is what decides how few of these to build;
// this file only knows how to build one.
//
// WHAT EVERY SENTENCE IS MEASURED AGAINST is the kernel, never this daemon's
// intention. Which table the rule looks up, what that table's default route
// does, where the main table is consulted - all of it comes off the two dumps.
// "Bound by hand to wan2", said about a rule pointing at a table that cannot
// answer, is the failure wearing the answer's clothes: it sends somebody to
// look at the wrong end of their router, and it is the one thing a monitor must
// never do.
//
// The sentence is built in four pieces, each of which is exported and each of
// which is a golden vector in `packages/ci/probes/wanbind/monitor_model.uc`:
// `opening` (what the rule is and when the kernel reaches it), `tableClause`
// (what that table then does), `effect` (what becomes of the traffic) and
// `offDefault` (the conclusion, drawn only where the evidence supports it).
//
// Pure, like its two neighbours: no netlink, no bus, no clock.

import * as bands from 'bm.model.bands';

import { hostAddress } from 'bm.lib.ipv4';

import * as classifier from 'bm.wanbind.model.monitor_classify';

const MAIN_TABLE = bands.TABLE_MAIN;

function text(value) {
	return (type(value) == 'string') ? value : '';
}

/** Object keys are labels or strings in ucode, never integers. */
function key(value) {
	return sprintf('%d', value);
}

/**
 * How a sentence about this rule begins, and the noun the rest of it uses.
 *
 * One shape per kind of selector, so every reason below can be written once
 * rather than once per rule shape. `thing` is what the later clauses call the
 * traffic, and it is not always "this address": a sentence saying that about a
 * whole LAN is the small wrongness that makes a person stop believing the rest
 * of the page.
 */
export function subjectOf(one) {
	let host = length(one.cidr) ? hostAddress(one.cidr) : null;

	if (host)
		return { subject: host, thing: 'this address' };

	if (length(one.cidr))
		return { subject: 'Everything from ' + one.cidr, thing: 'anything in ' + one.cidr };

	let selector = classifier.selectorOf(one);

	if (selector != 'everything')
		return { subject: 'Traffic matching ' + selector, thing: 'this traffic' };

	return { subject: 'Every packet no earlier rule has matched', thing: 'this traffic' };
};

/** Where this rule sits against the main table, which is what decides. */
export function orderClause(pref, mainPref) {
	if (pref < mainPref)
		return 'that is before the main table is consulted';

	return 'that is only after the main table has already been consulted';
};

/** The first sentence: what the rule is, and when the kernel reaches it. */
export function opening(one, subject, order) {
	if (one.action == classifier.ACT_BLACKHOLE)
		return sprintf('%s is dropped by a rule at priority %d, which looks up no table at all, and %s.', subject, one.pref, order);

	if (one.action == classifier.ACT_UNREACHABLE)
		return sprintf('%s is answered unreachable by a rule at priority %d, which looks up no table at all, and %s.', subject, one.pref, order);

	if (one.action == classifier.ACT_PROHIBIT)
		return sprintf('%s is refused by a rule at priority %d, which looks up no table at all, and %s.', subject, one.pref, order);

	if (!classifier.looksUp(one))
		return sprintf('%s is matched by a rule at priority %d whose action %d this monitor does not recognise, and %s.', subject, one.pref, one.action, order);

	return sprintf('%s has a policy rule at priority %d sending it to table %d, and %s.', subject, one.pref, one.table, order);
};

/**
 * The second sentence: what that table then does.
 *
 * The last branch is the one worth reading. A table with no default route does
 * not stop anything - a fib lookup that finds nothing is not a failure, the
 * kernel simply goes on to the next rule - and that is the entire reason
 * rules.uc writes `unreachable default` into every table it parks an address
 * in. So this says what really happens, and names the main table's own way out
 * when the dump gave one, rather than the tidier and untrue "no way out at
 * all": an operator told that would go looking for a broken table, when what
 * they have is a rule that is not doing anything.
 */
export function tableClause(facts, table, thing, mainDevice) {
	let held = facts[key(table)];

	// What the table is, not what becomes of the traffic: the sentence after
	// this one draws that conclusion, and having both draw it read as the same
	// thing said twice in a row.
	if (held != null && held.unreachable)
		return sprintf('Table %d answers every lookup with unreachable, so it is a dead end rather than a way out.', table);

	if (held != null && held.hasDefault && length(held.device) && length(held.gateway))
		return sprintf('Table %d leaves through %s via %s.', table, held.device, held.gateway);

	if (held != null && held.hasDefault && length(held.device))
		return sprintf('Table %d leaves through %s.', table, held.device);

	if (held != null && held.hasDefault)
		return sprintf('Table %d has a default route, though the route dump names no device for it.', table);

	if (length(mainDevice)) {
		return sprintf('Table %d has no default route, so a lookup there finds nothing and %s carries on down the rule list - which, unless something below claims it, ends at the main table and leaves through %s.',
			table, thing, mainDevice);
	}

	return sprintf('Table %d has no default route, so a lookup there finds nothing and %s carries on down the rule list as though this rule had not matched.',
		table, thing);
};

/** What the rule does to the traffic in the end, once the table is known. */
export function effect(one, facts) {
	if (!classifier.looksUp(one))
		return 'stops';

	if (one.table == MAIN_TABLE)
		return 'main';

	let held = facts[key(one.table)];

	if (held != null && held.unreachable)
		return 'parked';

	if (held != null && held.hasDefault)
		return 'elsewhere';

	return 'through';
};

/**
 * The sentence that answers the question this whole file exists for.
 *
 * "Not on the default connection" is a claim about the kernel and not about the
 * configuration, so it is only made where the table clause has just shown a way
 * out or a deliberate dead end. A rule naming a table that cannot answer
 * changes nothing at all, and saying it was bound by hand anyway would be this
 * monitor writing a confident sentence about a router it has just finished
 * reading the evidence against.
 */
export function offDefault(went, thing, because) {
	if (went == 'elsewhere')
		return sprintf(' So %s is not on the router\'s default connection - %s.', thing, because);

	if (went == 'parked')
		return sprintf(' So %s is not reaching anything at all - %s.', thing, because);

	if (went == 'stops')
		return sprintf(' So %s gets no route out of this rule at all - %s.', thing, because);

	if (went == 'main')
		return sprintf(' Table %d is the router\'s own main table, so although %s, this rule puts %s exactly where it would have gone with no rule at all.', MAIN_TABLE, because, thing);

	return sprintf(' So this rule does not take %s off the default connection at all: %s, but the table it names cannot answer, and the packet carries on down the rule list as though the rule had not matched.',
		thing, because);
};

/** One rule, as one sentence somebody can act on. */
export function reasonFor(one, verdict, ctx, facts) {
	if (verdict.owner == 'local') {
		return sprintf('This daemon wrote it. Traffic from any bound or pooled address to %s, one of this router\'s own LANs, is sent to the main table before any binding is consulted, so a bound machine can still reach the network beside it rather than being sent out of its WAN addressed to a private network that would drop it.',
			verdict.id);
	}

	if (verdict.owner == 'netifd') {
		// Said as plumbing rather than as policy, because that is what it is
		// and because there are three of them per interface: a router dialling
		// thirty-two PPPoE sessions carries ninety-six, and a page that framed
		// each one as somebody's decision would bury the handful that are.
		return sprintf('netifd wrote this. Every interface given a routing table of its own gets three rules like it - its own address to its table, traffic addressed to it to its table, and traffic the router itself sends out of it - so this one is %s being routed, rather than a decision anybody made about an address.',
			length(verdict.wan) ? verdict.wan : 'an interface');
	}

	if (verdict.owner == 'kernel') {
		return sprintf('This is one of the three rules the kernel ships on every Linux router. All it does is have the %s table (%d) consulted at priority %d - it selects nothing, and it steers no address anywhere on its own.',
			text(classifier.TABLE_NAMES[key(one.table)]), one.table, one.pref);
	}

	let named = subjectOf(one);
	let head = opening(one, named.subject, orderClause(one.pref, ctx.mainPref));
	let where = classifier.looksUp(one) ? (' ' + tableClause(facts, one.table, named.thing, ctx.mainDevice)) : '';
	let went = effect(one, facts);

	if (verdict.owner == 'manual') {
		let row = length(verdict.id) ? ctx.bindingById[verdict.id] : null;

		if (row == null) {
			return head + where + sprintf(' Its priority is inside the band this daemon numbers one-to-one bindings in (%d to %d) and no binding section claims it, so nothing is maintaining it and the next pass takes it off.',
				ctx.band.base, ctx.band.top);
		}

		if (row.state == 'held') {
			return head + where + offDefault(went, named.thing,
				sprintf('the one-to-one binding %s is held, which parks the address rather than letting it out over a connection nobody chose', row.id));
		}

		if (row.state == 'bound' && length(text(row.wan)))
			return head + where + offDefault(went, named.thing, sprintf('it is bound by hand to %s', row.wan));

		if (length(text(row.wan))) {
			return head + where + offDefault(went, named.thing,
				sprintf('the one-to-one binding %s names %s and is %s', row.id, row.wan, row.state));
		}

		return head + where + offDefault(went, named.thing, sprintf('the one-to-one binding %s put it there', row.id));
	}

	if (verdict.owner == 'client') {
		let because = (length(verdict.id) && length(verdict.wan))
			? sprintf('instance %s seated %s on %s', verdict.instance, verdict.id, verdict.wan)
			: sprintf('instance %s counts this address as one of its own clients', verdict.instance);

		return head + where + offDefault(went, named.thing, because);
	}

	if (verdict.owner == 'catch-all') {
		let tail = offDefault(went, named.thing,
			sprintf('this is instance %s\'s catch-all, the rule every client it has not given a WAN of its own falls through to', verdict.instance));

		if (went == 'parked')
			return head + where + tail + ' Without it, a client with no WAN of its own would not be unbound - it would be sharing the router\'s own connection with everybody else in the same position, silently.';

		return head + where + tail + ' A catch-all that does not dead-end is the failure it was installed to prevent, so this one is worth looking at first.';
	}

	if (verdict.owner == 'hold') {
		let purpose = length(verdict.instance)
			? sprintf('the table instance %s dead-ends its unassigned clients in', verdict.instance)
			: 'the table this daemon parks held one-to-one bindings in';

		return head + where + sprintf(' No section here claims this rule, so something else on this router wrote it - but table %d is %s, so whatever wrote it has parked %s rather than routed it.',
			one.table, purpose, named.thing);
	}

	// Precedence and effect are two different claims, and a rule that outranks
	// the band while naming a table that cannot answer has the first without the
	// second. Saying it wins anyway would send somebody to delete the rule that
	// is not the one moving their traffic.
	if (one.pref < ctx.low && went == 'through')
		return head + where + ' Nothing in this daemon\'s configuration claims this rule. It sits below every priority this daemon writes, so it is reached before any binding - but the table it names cannot answer, so as it stands it takes nothing away from them.';

	if (one.pref < ctx.low)
		return head + where + ' Nothing in this daemon\'s configuration claims this rule. It sits below every priority this daemon writes, so an address it matches goes where this rule says whatever any binding below claims.';

	if (one.pref > ctx.high) {
		return head + where + sprintf(' Nothing in this daemon\'s configuration claims this rule. It is consulted only after every priority this daemon writes (%d to %d), so it decides where %s goes only when nothing here has claimed it first.',
			ctx.low, ctx.high, named.thing);
	}

	return head + where + sprintf(' Nothing in this daemon\'s configuration claims this rule, and its priority falls inside the range this daemon numbers in (%d to %d), so whether it or a binding wins depends on the exact numbers either side of it.',
		ctx.low, ctx.high);
};
