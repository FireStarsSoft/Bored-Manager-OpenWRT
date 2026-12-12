// `bm.agent.model.rtnl_text` against golden vectors: a literal netlink dump in,
// the literal bytes of a snapshot's `rules.txt` / `routes.txt` out.
//
// WHY WHOLE DOCUMENTS AND NOT SUBSTRINGS. D133 (O74) took these two files off
// `ip` and made their format this repository's own
// (`bm/agent/model/rtnl_text.uc:25-31` says so in as many words). A format that
// belongs to us is a format only we can pin, and the thing a person diffs after
// a restore is the BYTES - not "a line mentioning eth0 appears somewhere". So
// almost every assertion below compares one complete document against a string
// written out by hand from the two api records
// (`bm/api/rtnl_rules.uc:337-362`, `bm/api/rtnl_routes.uc:173-209`) and the
// four kernel enumerations the model names. Nothing here is computed from the
// model's own tables, which is the whole reason a vector is worth writing: an
// expectation derived from the code cannot see the code move.
//
// THE ONLY THING INTERPOLATED IS `RELEASE`. The banner carries it on purpose
// (`bm/agent/model/rtnl_text.uc:53-61`), so it is read from `bm.version` rather than typed as
// `2.5.0` - a release bump must not red a probe about rule rendering. Every
// other byte of every banner is literal, which is what pins the ABSENCE of a
// timestamp: a clock in line one would make two snapshots of an unchanged
// router differ, and a golden vector of the exact head is the assertion that
// none appeared. A grep of the model for `time(` finds nothing today; this is
// what keeps finding nothing tomorrow.
//
// THE FOUR TABLES ARE CHECKED AGAINST THE VENDORED HEADERS, NOT AGAINST THE
// MODEL. Each word the model prints for an integer was read out of
// `ucode-src/include/linux/fib_rules.h:75-86` (rule actions),
// `ucode-src/include/linux/rtnetlink.h:237-253` (`rtm_type`), `:303-310`
// (`enum rt_scope_t`) and `:330-337` (`enum rt_class_t`), and every one of them
// agrees. They are asserted one value at a time anyway, together with the
// values that are NOT in any table - 0, 4, 5, 9, 12, 42, -1 - because a wrong
// word is read as a fact where a bare number is read as a value, and the trap
// the model's own header names (`bm/agent/model/rtnl_text.uc:71-76`: the `ADD_CONST` run in
// `ucode-src/lib/rtnl.c` is not the value order) is exactly the kind of mistake
// that leaves a plausible word on a line.
//
// WHAT THIS PROBE FOUND AND PINS AS FOUND. Three assertions below record
// behaviour that is WRONG rather than behaviour that is right, in the shape
// `packages/ci/probes/api/rtnl.uc:152` uses for the same job - the vector runs
// green so the gate stays honest about everything else, and the label says out
// loud that it is a defect:
//
//   D1  a 0x0A inside `iif`/`oif`/`cidr`/`dst`/`gateway` forges whole extra
//       lines, and the count line goes on counting RECORDS while the document
//       holds more LINES than it claims.
//   D2  a 0x0A inside `cidr` or `dst` lands inside the sort key, `sorted()`
//       cuts at the FIRST 0x0A rather than at the one it inserted, and raw key
//       bytes - `Y||0000000254` - are printed into the document as a line.
//   D3  a dump of nothing but non-objects prints "NETLINK ANSWERED AND CARRIED
//       NO RULES AT ALL. That is an observation about this router" directly
//       above "1 entries in the dump were not objects", which is the one
//       confusion `bm/agent/model/rtnl_text.uc:86-90` exists to prevent.
//
// Nothing below attaches a fake and nothing needs to. The subject is `model`:
// no socket, no file, no clock, arrays in and strings out.

import { rulesText, routesText } from 'bm.agent.model.rtnl_text';
import { RELEASE } from 'bm.version';
import { check, report } from 'probe';

// -------------------------------------------------------------- the banners
//
// Two lines, byte for byte, with the release read rather than typed.

const RULE_HEAD =
	'# bm-agent ' + RELEASE + ' rules.txt - IPv4 policy rules, rendered from netlink by bm.agent.model.rtnl_text\n' +
	'# NOT `ip -4 rule show` output - this format belongs to this agent (D133/O74). Do not diff it against a real one.\n';

const ROUTE_HEAD =
	'# bm-agent ' + RELEASE + ' routes.txt - IPv4 routes, every table, rendered from netlink by bm.agent.model.rtnl_text\n' +
	'# NOT `ip -4 route show table all` output - this format belongs to this agent (D133/O74). Do not diff it against a real one.\n';

const RULE_COUNT_6 = '# 6 rules, ordered by priority, source, destination, table, line.\n';
const ROUTE_COUNT_6 = '# 6 routes, ordered by table, destination, prefix length, line.\n';

// ------------------------------------------------- the four unpopulated docs
//
// A dump that failed and a router with nothing on it are DIFFERENT DOCUMENTS,
// and this is the pair of them for each file. The refute rule of the layer
// pointed at a text file: an unknown must never read as a pass.

const RULES_UNREAD = RULE_HEAD +
	'# NETLINK DID NOT ANSWER: the rule dump failed. This file records nothing\n' +
	'# about this router, and must not be read as a router with no rules.\n';

const RULES_BARE = RULE_HEAD +
	'# NETLINK ANSWERED AND CARRIED NO RULES AT ALL. That is an observation about\n' +
	'# this router, not a failed read - a failed read says so in different words.\n';

const ROUTES_UNREAD = ROUTE_HEAD +
	'# NETLINK DID NOT ANSWER: the route dump failed. This file records nothing\n' +
	'# about this router, and must not be read as a router with no routes.\n';

const ROUTES_BARE = ROUTE_HEAD +
	'# NETLINK ANSWERED AND CARRIED NO ROUTES AT ALL. That is an observation about\n' +
	'# this router, not a failed read - a failed read says so in different words.\n';

// The THIRD unpopulated document: the dump arrived and nothing in it could
// be read. Distinct from BARE (a router that really carries none) and from
// UNREAD (netlink did not answer). The model reported this one as BARE
// until T37's probe put the two side by side.
const RULES_UNREADABLE = RULE_HEAD +
	'# NETLINK ANSWERED AND NOTHING IN WHAT IT SENT COULD BE READ. That is\n' +
	'# neither a failed read nor a router with no rules; the line below says\n' +
	'# how many entries arrived in a shape this file does not know.\n';

const ROUTES_UNREADABLE = ROUTE_HEAD +
	'# NETLINK ANSWERED AND NOTHING IN WHAT IT SENT COULD BE READ. That is\n' +
	'# neither a failed read nor a router with no routes; the line below says\n' +
	'# how many entries arrived in a shape this file does not know.\n';

const CALLER_FAULT = '# Nothing here describes this router. The fault is in the caller.\n';

// ----------------------------------------------------------- an ordinary router
//
// The rule shapes are `packages/ci/probes/api/rtnl.uc:154-157`'s, which is where
// they came from in the first place: a source rule this package writes, netifd's
// destination rule, netifd's `iif` rule with no selector at all, and the
// kernel's own three at 0, 32766 and 32767. The routes stand in for the router this tree
// keeps being tested against, with documentation addresses (`198.51.100.0/24` behind `br-lan`, a default through
// `198.51.100.1`) plus two in a table of their own, chosen so that 9.0.0.0/8 and
// 192.168.0.0/16 sit side by side - a lexicographic key files those two the
// wrong way round and a numeric one does not.
//
// Both arrays are deliberately NOT in the order the document comes out in.

const ROUTER_RULES = [
	{ pref: 32767, cidr: '', dst: '', table: 253, action: 1, iif: '', oif: '', fwmark: 0 },
	{ pref: 30000, cidr: '', dst: '203.0.113.0/24', table: 202, action: 1, iif: '', oif: '', fwmark: 0 },
	{ pref: 0, cidr: '', dst: '', table: 255, action: 1, iif: '', oif: '', fwmark: 0 },
	{ pref: 90003, cidr: '', dst: '', table: 254, action: 1, iif: 'lo', oif: '', fwmark: 0 },
	{ pref: 100, cidr: '10.0.0.7/32', dst: '', table: 201, action: 1, iif: '', oif: '', fwmark: 0 },
	{ pref: 32766, cidr: '', dst: '', table: 254, action: 1, iif: '', oif: '', fwmark: 0 }
];

const ROUTER_RULES_TEXT = RULE_HEAD + RULE_COUNT_6 + '\n' +
	'0:\tfrom all lookup local\n' +
	'100:\tfrom 10.0.0.7/32 lookup 201\n' +
	'30000:\tfrom all to 203.0.113.0/24 lookup 202\n' +
	'32766:\tfrom all lookup main\n' +
	'32767:\tfrom all lookup default\n' +
	'90003:\tfrom all iif lo lookup main\n';

const ROUTER_ROUTES = [
	{ table: 255, dst: '198.51.100.255', oif: 'br-lan', gateway: '', kind: 3, scope: 253 },
	{ table: 254, dst: '198.51.100.0/24', oif: 'br-lan', gateway: '', kind: 1, scope: 253 },
	{ table: 254, dst: '', oif: 'eth0', gateway: '198.51.100.1', kind: 1, scope: 0 },
	{ table: 255, dst: '198.51.100.1', oif: 'br-lan', gateway: '', kind: 2, scope: 254 },
	{ table: 201, dst: '192.168.0.0/16', oif: 'eth0', gateway: '', kind: 1, scope: 0 },
	{ table: 201, dst: '9.0.0.0/8', oif: 'eth0', gateway: '', kind: 1, scope: 0 }
];

const ROUTER_ROUTES_TEXT = ROUTE_HEAD + ROUTE_COUNT_6 + '\n' +
	'9.0.0.0/8 dev eth0 table 201\n' +
	'192.168.0.0/16 dev eth0 table 201\n' +
	'default via 198.51.100.1 dev eth0 table main\n' +
	'198.51.100.0/24 dev br-lan table main scope link\n' +
	'local 198.51.100.1 dev br-lan table local scope host\n' +
	'broadcast 198.51.100.255 dev br-lan table local scope link\n';

// -------------------------------------------------------------------- guards
//
// Nothing below indexes into an answer it has just been handed. That is not
// defensiveness, it is what lets a mutation be MEASURED - the reason
// `packages/ci/probes/agent/snapshot_meta.uc:43-52` gives. `bodyOf(doc)[0]`
// against a document a planted change emptied raises "left-hand side expression
// is null", which ends the run where it stands and makes teeth report "red, but
// not at". Through these the one assertion reds and every later one still runs.

/** Every physical line that is neither a banner comment nor a blank. */
function bodyOf(doc) {
	let out = [];

	for (let line in split((type(doc) == 'string') ? doc : '', '\n')) {
		if (length(line) && substr(line, 0, 1) != '#')
			push(out, line);
	}

	return out;
}

/** How many comment lines a document opens with. Three for a populated one -
 * two banner lines and the count - and four for every unpopulated shape. */
function headCount(doc) {
	let out = 0;

	for (let line in split((type(doc) == 'string') ? doc : '', '\n')) {
		if (length(line) && substr(line, 0, 1) == '#')
			out++;
	}

	return out;
}

/** The nth body line, or '' when the document is shorter than that. */
function bodyAt(doc, n) {
	let all = bodyOf(doc);
	let one = all[n];

	return (type(one) == 'string') ? one : '';
}

/** What the count line CLAIMS, or -1 where a document has none. Kept apart
 * from `bodyOf` on purpose: the two must agree, and an assertion comparing a
 * number against itself would never notice that they stopped. */
function stated(doc) {
	let parts = match((type(doc) == 'string') ? doc : '', /# ([0-9]+) (rules|routes),/);

	return parts ? int(parts[1]) : -1;
}

/** Whether a document holds a byte sequence exactly.
 *
 * `index()` HERE IS THE STRING ONE and not the array membership test of the
 * same name: `case UC_STRING` (`ucode-src/lib.c:431-466`) answers the byte
 * offset of the needle, or -1. */
function holds(doc, needle) {
	return (type(doc) == 'string' && index(doc, needle) >= 0) ? true : false;
}

/** Whether a document ends the way a text file must. */
function endsNewline(doc) {
	return (type(doc) == 'string' && length(doc) > 0 &&
		substr(doc, length(doc) - 1) == '\n') ? true : false;
}

/** One rule rendered on its own, as its single body line. */
function ruleAlone(one) {
	return bodyAt(rulesText([ one ]), 0);
}

/** One route, the same way. */
function routeAlone(one) {
	return bodyAt(routesText([ one ]), 0);
}

/** A copy of an array, back to front - the same dump a kernel handed over in
 * the other order. */
function backwards(list) {
	let out = [];

	for (let i = length(list) - 1; i >= 0; i--)
		push(out, list[i]);

	return out;
}

/** The `pref` of the nth record of an array the CALLER still owns. */
function prefAt(list, n) {
	let one = (type(list) == 'array') ? list[n] : null;

	return (type(one) == 'object' && type(one.pref) == 'int') ? one.pref : -1;
}

/** The `table` of the nth record, for the same job on the route side. */
function tableAt(list, n) {
	let one = (type(list) == 'array') ? list[n] : null;

	return (type(one) == 'object' && type(one.table) == 'int') ? one.table : -1;
}

/** A second, freshly built copy of the ordinary router's rules, so "the same
 * input" can mean an equal array rather than the same object - which is what
 * catches a renderer that cached its first answer. */
function sameRulesAgain() {
	return [
		{ pref: 32767, cidr: '', dst: '', table: 253, action: 1, iif: '', oif: '', fwmark: 0 },
		{ pref: 30000, cidr: '', dst: '203.0.113.0/24', table: 202, action: 1, iif: '', oif: '', fwmark: 0 },
		{ pref: 0, cidr: '', dst: '', table: 255, action: 1, iif: '', oif: '', fwmark: 0 },
		{ pref: 90003, cidr: '', dst: '', table: 254, action: 1, iif: 'lo', oif: '', fwmark: 0 },
		{ pref: 100, cidr: '10.0.0.7/32', dst: '', table: 201, action: 1, iif: '', oif: '', fwmark: 0 },
		{ pref: 32766, cidr: '', dst: '', table: 254, action: 1, iif: '', oif: '', fwmark: 0 }
	];
}

// ================================================================ THE TWO NULLS
//
// `api/rtnl.allRules()` answers null when the dump failed and `[]` when the
// router really carries nothing. Those are two different facts and this is the
// one layer where confusing them is dangerous, because the person reading the
// file is reading it AFTER a restore, working out what changed. Asserted as
// whole documents, asserted as different from each other, and asserted to be
// strings rather than nulls, empty strings or raises.

check('a rule dump that netlink refused says so in the file itself',
	rulesText(null), RULES_UNREAD);
check('a router that answered and carries no rules says something else entirely',
	rulesText([]), RULES_BARE);
check('the failed rule dump and the empty router are never the same bytes',
	rulesText(null) == rulesText([]), false);
check('a failed rule dump answers a string, not a null', type(rulesText(null)), 'string');
check('an empty rule dump answers a string, not a null', type(rulesText([])), 'string');
check('a failed rule dump is not the empty string', length(rulesText(null)) > 0, true);
check('an empty rule dump is not the empty string', length(rulesText([])) > 0, true);
check('a failed rule dump never claims the router has no rules',
	holds(rulesText(null), 'CARRIED NO RULES'), false);
check('an empty rule dump never claims netlink went quiet',
	holds(rulesText([]), 'DID NOT ANSWER'), false);

check('a route dump that netlink refused says so in the file itself',
	routesText(null), ROUTES_UNREAD);
check('a router that answered and carries no routes says something else entirely',
	routesText([]), ROUTES_BARE);
check('the failed route dump and the empty router are never the same bytes',
	routesText(null) == routesText([]), false);
check('a failed route dump answers a string, not a null', type(routesText(null)), 'string');
check('an empty route dump answers a string, not a null', type(routesText([])), 'string');
check('a failed route dump is not the empty string', length(routesText(null)) > 0, true);
check('an empty route dump is not the empty string', length(routesText([])) > 0, true);
check('a failed route dump never claims the router has no routes',
	holds(routesText(null), 'CARRIED NO ROUTES'), false);
check('an empty route dump never claims netlink went quiet',
	holds(routesText([]), 'DID NOT ANSWER'), false);

check('the failed rule file and the failed route file are not the same document',
	rulesText(null) == routesText(null), false);
check('and neither are the two empty ones - line one names which file this is',
	rulesText([]) == routesText([]), false);

// No count line to disagree with, no body, no dangling separator: a document
// with nothing to list must not end in a blank line pretending there is more.
check('a failed rule dump has no count line at all', stated(rulesText(null)), -1);
check('an empty rule dump has no count line at all', stated(rulesText([])), -1);
check('a failed rule dump lists nothing', length(bodyOf(rulesText(null))), 0);
check('an empty rule dump lists nothing', length(bodyOf(rulesText([]))), 0);
check('an unpopulated rule document is four comment lines', headCount(rulesText(null)), 4);
check('an unpopulated route document is four comment lines', headCount(routesText([])), 4);
check('a document with no body has no blank line dangling at its end',
	holds(rulesText([]), '\n\n'), false);
check('every rule document ends with a newline, failed dump included',
	endsNewline(rulesText(null)), true);
check('every route document ends with a newline, empty router included',
	endsNewline(routesText([])), true);

// =============================================================== A BAD ARGUMENT
//
// A third answer, and it must not be mistaken for either of the two above: a
// caller that handed this renderer something that is not a dump has a fault of
// its own, and the file says whose.

check('a rule renderer handed a string names the type it got',
	rulesText('boom'), RULE_HEAD +
	'# BAD ARGUMENT: this renderer was handed a string, not a rule dump.\n' + CALLER_FAULT);
check('a rule renderer handed a number says so too',
	rulesText(42), RULE_HEAD +
	'# BAD ARGUMENT: this renderer was handed a int, not a rule dump.\n' + CALLER_FAULT);
check('an object is not a dump either',
	rulesText({}), RULE_HEAD +
	'# BAD ARGUMENT: this renderer was handed a object, not a rule dump.\n' + CALLER_FAULT);
check('nor is a boolean, which is what a careless guard hands over',
	rulesText(true), RULE_HEAD +
	'# BAD ARGUMENT: this renderer was handed a bool, not a rule dump.\n' + CALLER_FAULT);
check('a route renderer handed a string names the type it got',
	routesText('boom'), ROUTE_HEAD +
	'# BAD ARGUMENT: this renderer was handed a string, not a route dump.\n' + CALLER_FAULT);
check('a bad argument is not a failed dump - the two documents differ',
	rulesText('boom') == rulesText(null), false);
check('and a bad argument lists no rules', length(bodyOf(rulesText('boom'))), 0);
check('a bad argument has no count line to be wrong', stated(rulesText('boom')), -1);

// ========================================================== AN ORDINARY ROUTER
//
// The whole of both files, byte for byte.

let rulesDoc = rulesText(ROUTER_RULES);
let routesDoc = routesText(ROUTER_ROUTES);

check('six rules render as the rules.txt a person reads after a restore',
	rulesDoc, ROUTER_RULES_TEXT);
check('six routes render as the routes.txt beside it', routesDoc, ROUTER_ROUTES_TEXT);

check('a populated rule document opens with exactly three comment lines',
	headCount(rulesDoc), 3);
check('a populated route document opens with exactly three comment lines',
	headCount(routesDoc), 3);
check('six rules are six body lines', length(bodyOf(rulesDoc)), 6);
check('and the rules count line says six', stated(rulesDoc), 6);
check('six routes are six body lines', length(bodyOf(routesDoc)), 6);
check('and the routes count line says six', stated(routesDoc), 6);
check('the rules document ends with a newline', endsNewline(rulesDoc), true);
check('the routes document ends with a newline', endsNewline(routesDoc), true);

// The ordering claims, each named as the claim it is.
check('the kernel local rule sorts to the top of rules.txt',
	bodyAt(rulesDoc, 0), '0:\tfrom all lookup local');
check('and the highest priority sorts to the bottom',
	bodyAt(rulesDoc, 5), '90003:\tfrom all iif lo lookup main');
check('9.0.0.0/8 files before 192.168.0.0/16 - the route key is numeric, not text',
	bodyAt(routesDoc, 0), '9.0.0.0/8 dev eth0 table 201');
check('the default route heads its own table, where ip prints it too',
	bodyAt(routesDoc, 2), 'default via 198.51.100.1 dev eth0 table main');
check('routes are grouped by table, so table 255 comes last',
	bodyAt(routesDoc, 5), 'broadcast 198.51.100.255 dev br-lan table local scope link');

// ---------------------------------------------------------------- determinism
//
// Two snapshots of a router that did not change must not differ. Both halves of
// that: the same dump rendered twice, and the same dump handed over in another
// order. The second is the whole reason the model sorts at all - netlink does
// not promise a dump order.

check('rendering the same rule dump twice is byte-identical',
	rulesText(ROUTER_RULES) == rulesText(ROUTER_RULES), true);
check('rendering the same route dump twice is byte-identical',
	routesText(ROUTER_ROUTES) == routesText(ROUTER_ROUTES), true);
check('a rule dump that arrived back to front renders the same bytes',
	rulesText(backwards(ROUTER_RULES)), ROUTER_RULES_TEXT);
check('a route dump that arrived back to front renders the same bytes',
	routesText(backwards(ROUTER_ROUTES)), ROUTER_ROUTES_TEXT);
check('an equal dump built fresh renders the same bytes - nothing is cached',
	rulesText(sameRulesAgain()), ROUTER_RULES_TEXT);

// `sort()` reorders in place and answers the same array, so this is the
// assertion that the model sorted a copy rather than the caller's dump.
check('the caller still owns its rule dump - the renderer sorted a copy',
	prefAt(ROUTER_RULES, 0), 32767);
check('and the caller still owns its route dump, in the order it handed it over',
	tableAt(ROUTER_ROUTES, 0), 255);

// ------------------------------------------------- two records that tie on key
//
// `bm/api/rtnl_rules.uc:618-629` records that its sort key is NOT an identity:
// the kernel takes several rules at one priority, and rules differing only in
// `fwmark` share the key exactly. There the fix was a queue per key. Here the
// rendered LINE is appended to the key before the sort, so a tie falls through
// to the line - which is only safe if nothing is dropped and nothing is
// doubled. Both directions of the input, both assertions.

let tied = [
	{ pref: 500, cidr: '10.0.0.0/8', dst: '', table: 100, action: 1, iif: '', oif: '', fwmark: 2 },
	{ pref: 500, cidr: '10.0.0.0/8', dst: '', table: 100, action: 1, iif: '', oif: '', fwmark: 1 }
];

let tiedDoc = rulesText(tied);

check('two rules that share a sort key both survive it',
	tiedDoc, RULE_HEAD +
	'# 2 rules, ordered by priority, source, destination, table, line.\n' + '\n' +
	'500:\tfrom 10.0.0.0/8 fwmark 0x1 lookup 100\n' +
	'500:\tfrom 10.0.0.0/8 fwmark 0x2 lookup 100\n');
check('neither of the two tied rules is dropped', length(bodyOf(tiedDoc)), 2);
check('and the count line agrees that there were two', stated(tiedDoc), 2);
check('the tie breaks on the rendered line, so the other input order agrees',
	rulesText(backwards(tied)), tiedDoc);

// Records that are equal in every field the api carries are indistinguishable
// even after the line is appended. Three must still come out as three: a
// silently shorter file is the failure this whole document exists to prevent.
let doubled = [
	{ pref: 500, cidr: '', dst: '', table: 254, action: 1, iif: '', oif: '', fwmark: 0 },
	{ pref: 500, cidr: '', dst: '', table: 254, action: 1, iif: '', oif: '', fwmark: 0 },
	{ pref: 500, cidr: '', dst: '', table: 254, action: 1, iif: '', oif: '', fwmark: 0 }
];

let doubledDoc = rulesText(doubled);

check('three rules a reader cannot tell apart still come out as three lines',
	doubledDoc, RULE_HEAD +
	'# 3 rules, ordered by priority, source, destination, table, line.\n' + '\n' +
	'500:\tfrom all lookup main\n' +
	'500:\tfrom all lookup main\n' +
	'500:\tfrom all lookup main\n');
check('none of the three identical rules is folded away', length(bodyOf(doubledDoc)), 3);
check('and the count line says three, not one', stated(doubledDoc), 3);

// ======================================================== NUMBERS OR WORDS: RULES
//
// `ucode-src/include/linux/fib_rules.h:75-86`, value by value. The words the
// model may print, and the numbers it must print instead of guessing.

check('a rule that looks up a table reads lookup',
	ruleAlone({ pref: 1, action: 1, table: 254 }), '1:\tfrom all lookup main');
check('FR_ACT_GOTO is goto', ruleAlone({ pref: 1, action: 2 }), '1:\tfrom all goto');
check('FR_ACT_NOP is nop', ruleAlone({ pref: 1, action: 3 }), '1:\tfrom all nop');
check('FR_ACT_BLACKHOLE is 6 and is blackhole',
	ruleAlone({ pref: 1, action: 6 }), '1:\tfrom all blackhole');
check('FR_ACT_UNREACHABLE is 7 and is unreachable',
	ruleAlone({ pref: 1, action: 7 }), '1:\tfrom all unreachable');
check('FR_ACT_PROHIBIT is 8 and is prohibit',
	ruleAlone({ pref: 1, action: 8 }), '1:\tfrom all prohibit');

// The trap the model's header names: counting the ADD_CONST run in
// `ucode-src/lib/rtnl.c` from zero makes blackhole 4. It is 6, and 4 is a
// reserved slot with no word at all.
check('FR_ACT_RES3 is 4 and has no word - the number is printed instead',
	ruleAlone({ pref: 1, action: 4 }), '1:\tfrom all action 4');
check('FR_ACT_RES4 is 5 and has no word either',
	ruleAlone({ pref: 1, action: 5 }), '1:\tfrom all action 5');
check('FR_ACT_UNSPEC is 0 and is never dressed up as the word unspec',
	ruleAlone({ pref: 1, action: 0 }), '1:\tfrom all action 0');
check('an action past the end of the enumeration is a number, not a guess',
	ruleAlone({ pref: 1, action: 9 }), '1:\tfrom all action 9');
check('and so is one no kernel would send',
	ruleAlone({ pref: 1, action: 99 }), '1:\tfrom all action 99');
check('a negative action prints as itself rather than folding to a word',
	ruleAlone({ pref: 1, action: -1 }), '1:\tfrom all action -1');

// A table on a rule that does not look one up is unusual and is shown.
check('a blackhole rule carrying a table shows the table too',
	ruleAlone({ pref: 1, action: 6, table: 254 }), '1:\tfrom all blackhole table main');
check('a blackhole rule carrying RT_TABLE_UNSPEC shows no table at all',
	ruleAlone({ pref: 1, action: 6, table: 0 }), '1:\tfrom all blackhole');

// `ucode-src/include/linux/rtnetlink.h:330-337`, the four reserved ids and not
// one more. A table somebody named in /etc/iproute2/rt_tables stays a number
// here, because reading that file is I/O and this is model.
check('RT_TABLE_COMPAT is 252 and is compat',
	ruleAlone({ pref: 1, action: 1, table: 252 }), '1:\tfrom all lookup compat');
check('RT_TABLE_DEFAULT is 253 and is default',
	ruleAlone({ pref: 1, action: 1, table: 253 }), '1:\tfrom all lookup default');
check('RT_TABLE_MAIN is 254 and is main',
	ruleAlone({ pref: 1, action: 1, table: 254 }), '1:\tfrom all lookup main');
check('RT_TABLE_LOCAL is 255 and is local',
	ruleAlone({ pref: 1, action: 1, table: 255 }), '1:\tfrom all lookup local');
check('251 is nobody reserved id and stays a number',
	ruleAlone({ pref: 1, action: 1, table: 251 }), '1:\tfrom all lookup 251');
check('a table this package writes keeps its number, name or no name',
	ruleAlone({ pref: 1, action: 1, table: 201 }), '1:\tfrom all lookup 201');
check('RT_TABLE_UNSPEC under a lookup is printed as the 0 it is',
	ruleAlone({ pref: 1, action: 1, table: 0 }), '1:\tfrom all lookup 0');
check('a table filling the whole u32 renders every digit of it',
	ruleAlone({ pref: 1, action: 1, table: 4294967295 }), '1:\tfrom all lookup 4294967295');

// ====================================================== NUMBERS OR WORDS: ROUTES
//
// `ucode-src/include/linux/rtnetlink.h:237-253` (rtm_type) and `:303-310`
// (rt_scope_t). RTN_UNICAST and RT_SCOPE_UNIVERSE are the two absences, and
// both are absences on purpose - which is how `ip route show` prints them.

check('a unicast route wears no type word, exactly as ip prints it',
	routeAlone({ table: 254, dst: '10.0.0.0/8', kind: 1 }), '10.0.0.0/8 table main');
check('RTN_UNSPEC is 0 and is printed as a number, never as unspec',
	routeAlone({ table: 254, dst: '10.0.0.0/8', kind: 0 }), 'type 0 10.0.0.0/8 table main');
check('RTN_LOCAL is 2 and is local',
	routeAlone({ table: 254, dst: '10.0.0.0/8', kind: 2 }), 'local 10.0.0.0/8 table main');
check('RTN_BROADCAST is 3 and is broadcast',
	routeAlone({ table: 254, dst: '10.0.0.0/8', kind: 3 }), 'broadcast 10.0.0.0/8 table main');
check('RTN_ANYCAST is 4 and is anycast',
	routeAlone({ table: 254, dst: '10.0.0.0/8', kind: 4 }), 'anycast 10.0.0.0/8 table main');
check('RTN_MULTICAST is 5 and is multicast',
	routeAlone({ table: 254, dst: '10.0.0.0/8', kind: 5 }), 'multicast 10.0.0.0/8 table main');
check('RTN_BLACKHOLE is 6 for a route as well as for a rule',
	routeAlone({ table: 254, dst: '10.0.0.0/8', kind: 6 }), 'blackhole 10.0.0.0/8 table main');
check('RTN_UNREACHABLE is 7 and is unreachable',
	routeAlone({ table: 254, dst: '10.0.0.0/8', kind: 7 }), 'unreachable 10.0.0.0/8 table main');
check('RTN_PROHIBIT is 8 and is prohibit',
	routeAlone({ table: 254, dst: '10.0.0.0/8', kind: 8 }), 'prohibit 10.0.0.0/8 table main');
check('RTN_THROW is 9 and renders as the word iproute2 prints for it',
	routeAlone({ table: 254, dst: '10.0.0.0/8', kind: 9 }), 'throw 10.0.0.0/8 table main');
check('RTN_NAT is 10 and is nat',
	routeAlone({ table: 254, dst: '10.0.0.0/8', kind: 10 }), 'nat 10.0.0.0/8 table main');
check('RTN_XRESOLVE is 11 and is the last word in the table',
	routeAlone({ table: 254, dst: '10.0.0.0/8', kind: 11 }), 'xresolve 10.0.0.0/8 table main');
check('a route type past the end of the enumeration is a number',
	routeAlone({ table: 254, dst: '10.0.0.0/8', kind: 12 }), 'type 12 10.0.0.0/8 table main');

check('RT_SCOPE_UNIVERSE is 0 and is left off the line, not printed as global',
	routeAlone({ table: 254, dst: '10.0.0.0/8', kind: 1, scope: 0 }), '10.0.0.0/8 table main');
check('RT_SCOPE_SITE is 200 and is site',
	routeAlone({ table: 254, dst: '10.0.0.0/8', kind: 1, scope: 200 }),
	'10.0.0.0/8 table main scope site');
check('RT_SCOPE_LINK is 253 and is link',
	routeAlone({ table: 254, dst: '10.0.0.0/8', kind: 1, scope: 253 }),
	'10.0.0.0/8 table main scope link');
check('RT_SCOPE_HOST is 254 and is host',
	routeAlone({ table: 254, dst: '10.0.0.0/8', kind: 1, scope: 254 }),
	'10.0.0.0/8 table main scope host');
check('RT_SCOPE_NOWHERE is 255 and is nowhere',
	routeAlone({ table: 254, dst: '10.0.0.0/8', kind: 1, scope: 255 }),
	'10.0.0.0/8 table main scope nowhere');
check('a scope between the named ones is a number, which is what the kernel allows',
	routeAlone({ table: 254, dst: '10.0.0.0/8', kind: 1, scope: 42 }),
	'10.0.0.0/8 table main scope 42');
check('and scope 1 is not rounded up to universe',
	routeAlone({ table: 254, dst: '10.0.0.0/8', kind: 1, scope: 1 }),
	'10.0.0.0/8 table main scope 1');

// ================================================= MISSING AND MALFORMED FIELDS
//
// `allRules()` folds every absent or wrongly typed field to '' or 0
// (`bm/api/rtnl_rules.uc:349-358`), so what arrives here is already flattened -
// but the model is `model` and takes whatever a caller hands it. None of these
// may raise, and none may print a field the kernel did not send: `oif ''` and a
// trailing `via ` are both lies about the router.

check('a rule with no fields at all still renders a line',
	ruleAlone({}), '0:\tfrom all action 0');
check('a route with no fields at all still renders a line',
	routeAlone({}), 'type 0 default table 0');

let bare = rulesText([ { pref: 1, cidr: '', dst: '', table: 0, action: 1, iif: '', oif: '', fwmark: 0 } ]);

check('every rule field empty at once is one clean line',
	bodyAt(bare, 0), '1:\tfrom all lookup 0');
check('an empty iif is left off the line, never printed as iif with nothing after it',
	holds(bare, 'iif'), false);
check('an empty oif is left off the line too', holds(bare, 'oif'), false);
// AGAINST THE BODY LINE, NOT THE DOCUMENT. The three others above can search
// the whole thing because `iif`, `oif` and `fwmark` appear nowhere in the
// banner; ` to ` does - the second banner line reads "this format belongs to
// this agent" - so a document-wide search here asserts the banner's prose and
// not the renderer. Caught by running it.
check('an empty destination selector prints no to clause',
	holds(bodyAt(bare, 0), ' to '), false);
check('an absent fwmark prints no fwmark clause', holds(bare, 'fwmark'), false);

let bareRoute = routesText([ { table: 254, dst: '', oif: '', gateway: '', kind: 1, scope: 0 } ]);

check('a route with no device and no gateway is still a route',
	bodyAt(bareRoute, 0), 'default table main');
check('an empty gateway prints no via clause', holds(bareRoute, 'via'), false);
check('an empty oif prints no dev clause', holds(bareRoute, 'dev'), false);

// An empty source selector is the ONE empty field that is printed, and it is
// printed as a word: an absent FRA_SRC means the rule selects every source, and
// that is a fact rather than an absence.
check('an empty source selector reads from all, because that is what it means',
	ruleAlone({ pref: 1, action: 1, table: 254 }), '1:\tfrom all lookup main');
check('a source of nothing but spaces is trimmed down to the same thing',
	ruleAlone({ pref: 1, cidr: '   ', action: 1, table: 254 }), '1:\tfrom all lookup main');
check('a source that is not a string at all never reaches the line',
	ruleAlone({ pref: 1, cidr: 42, action: 1, table: 254 }), '1:\tfrom all lookup main');
check('a table that arrived as text reads as RT_TABLE_UNSPEC, not as 254',
	ruleAlone({ pref: 1, action: 1, table: '254' }), '1:\tfrom all lookup 0');
check('a priority that arrived as text reads as 0 rather than being parsed',
	ruleAlone({ pref: '5', action: 1, table: 254 }), '0:\tfrom all lookup main');
check('a fwmark of 1 is printed in hex, as ip prints one',
	ruleAlone({ pref: 1, action: 1, table: 254, fwmark: 1 }),
	'1:\tfrom all fwmark 0x1 lookup main');
check('and a byte mask is lower-case hex with no width padding',
	ruleAlone({ pref: 1, action: 1, table: 254, fwmark: 255 }),
	'1:\tfrom all fwmark 0xff lookup main');
check('a rule with both selectors shows the source first and then the destination',
	ruleAlone({ pref: 1, cidr: '10.0.0.7/32', dst: '203.0.113.0/24', action: 1, table: 254 }),
	'1:\tfrom 10.0.0.7/32 to 203.0.113.0/24 lookup main');

// A record that is not an object at all. None of these may raise, none may be
// dropped in silence, and `type(null)` is a null rather than the string 'null'
// - which is why the model's `type(one) != 'object'` catches it.
// AND THE HEADLINE IS THE THIRD SENTENCE, NOT THE EMPTY-ROUTER ONE.
// `RULES_BARE` / `ROUTES_BARE` are the documents for a router that really
// carries none; a dump that arrived and held nothing readable gets its own
// wording. Asserted as WHOLE documents so the headline and the count line
// have to agree with each other.
check('a null in the middle of a rule dump is counted, not swallowed',
	rulesText([ null ]), RULES_UNREADABLE +
	'# 1 entries in the dump were not objects and could not be rendered.\n');
check('a null in the middle of a route dump is counted too',
	routesText([ null ]), ROUTES_UNREADABLE +
	'# 1 entries in the dump were not objects and could not be rendered.\n');

let ragbag = rulesText([ null, 'x', 42, [], { pref: 7, action: 1, table: 254 } ]);

check('four kinds of rubbish and one real rule render the rule and report the rubbish',
	ragbag, RULE_HEAD +
	'# 1 rules, ordered by priority, source, destination, table, line.\n' +
	'# 4 entries in the dump were not objects and could not be rendered.\n' + '\n' +
	'7:\tfrom all lookup main\n');
check('an array inside a dump is not an object and is counted with the rest',
	holds(ragbag, '# 4 entries'), true);
check('the surviving rule is the only body line', length(bodyOf(ragbag)), 1);
check('and the count line counts what was rendered, not what arrived', stated(ragbag), 1);

// DEFECT D3. The two sentences below sit one under the other in the same
// document: "netlink answered and carried no rules at all - that is an
// observation about this router, not a failed read" and "1 entries in the dump
// were not objects". Netlink DID carry something; what it carried could not be
// read. That is a third state, and the file states the wrong one of the two it
// knows - in the one document written to keep those two apart
// (`bm/agent/model/rtnl_text.uc:86-90`). Pinned as found.
check('a dump of nothing but rubbish does NOT claim the router carries no rules',
	holds(rulesText([ null ]), 'CARRIED NO RULES AT ALL'), false);
check('it says the third thing instead - netlink answered and none of it could be read',
	holds(rulesText([ null ]), 'NOTHING IN WHAT IT SENT COULD BE READ'), true);
check('and still says how many entries arrived in a shape it does not know',
	holds(rulesText([ null ]), '# 1 entries in the dump were not objects'), true);
check('a router that really has no rules still gets the other sentence',
	holds(rulesText([]), 'CARRIED NO RULES AT ALL'), true);
check('and never both at once', holds(rulesText([]), 'NOTHING IN WHAT IT SENT COULD BE READ'), false);
check('the routes file separates the same three',
	holds(routesText([ 'x', 'y' ]), 'CARRIED NO ROUTES AT ALL'), false);
check('naming the unreadable count there too',
	holds(routesText([ 'x', 'y' ]), '# 2 entries in the dump were not objects'), true);
check('while an empty route dump is still an empty route dump',
	holds(routesText([]), 'CARRIED NO ROUTES AT ALL'), true);

// ====================================================== A NEWLINE IN A FIELD
//
// `cidr`, `dst`, `iif`, `oif` and `gateway` reach the model as strings a
// kernel filled in - but `iif` and `oif` are INTERFACE NAMES, settable by
// whoever can configure the router, and the model is a pure function that
// takes whatever array a caller hands it. 0x0A is the byte the document is
// built out of, and it is also the byte `sorted()` cuts each entry at.
//
// This block found two faults and both are now REPAIRS, pinned as such:
// `field()` replaces every control byte with `?` before a value reaches a
// line or a key. The assertions below are written so that removing that one
// `replace` goes red in four different ways.

// D1. A newline inside a selector used to forge a whole extra line, and the
// forged line was indistinguishable from a real one - the payload here ends
// where the renderer is about to append `lookup main`, so both halves read as
// ordinary rules. The count line went on counting RECORDS while the document
// held LINES, so it said one over two.
let forgedIif = [ {
	pref: 100, cidr: '', dst: '', table: 254, action: 1,
	iif: 'eth0 lookup main' + chr(10) + '32000:' + chr(9) + 'from 10.0.0.0/8', oif: '', fwmark: 0
} ];

let forgedIifDoc = rulesText(forgedIif);

check('a newline in an interface name cannot forge a second rule line',
	length(bodyOf(forgedIifDoc)), 1);
check('the bytes are still there, visibly replaced rather than dropped',
	holds(forgedIifDoc, 'eth0 lookup main?32000:?from 10.0.0.0/8'), true);
check('so no line reading like a rule the router does not hold appears',
	holds(forgedIifDoc, chr(10) + '32000:'), false);
check('and the count line agrees with the body it sits over',
	stated(forgedIifDoc), length(bodyOf(forgedIifDoc)));

let forgedOif = [ {
	table: 254, dst: '', oif: 'eth0 table main' + chr(10) + 'default via 10.0.0.1 dev eth9',
	gateway: '', kind: 1, scope: 0
} ];

let forgedOifDoc = routesText(forgedOif);

check('a newline in a device name cannot forge a second route line',
	length(bodyOf(forgedOifDoc)), 1);
check('a default route through a gateway nobody configured does not appear as a line of its own',
	holds(forgedOifDoc, chr(10) + 'default via 10.0.0.1'), false);
check('and the routes count line agrees with its body too',
	stated(forgedOifDoc), length(bodyOf(forgedOifDoc)));

// D2. A newline inside a value that goes into the SORT KEY used to put the
// cut inside the key, so `sorted()` printed the tail of the renderer's own
// `%010d|<cidr>|<dst>|%010d` scratch string as a body line. `rindex` was not
// the repair - the newline can be on either side of the separator - and
// neither was a second separator byte, because any byte can arrive.
let forgedCidr = [ {
	pref: 100, cidr: 'X' + chr(10) + 'Y', dst: '', table: 254, action: 1,
	iif: '', oif: '', fwmark: 0
} ];

let forgedCidrDoc = rulesText(forgedCidr);

check('a newline in a source selector cannot print raw sort-key bytes as a line',
	length(bodyOf(forgedCidrDoc)), 1);
check('no fragment of the key column reaches the document',
	holds(forgedCidrDoc, '|0000000254'), false);
check('the priority column is whole', holds(bodyAt(forgedCidrDoc, 0), '100:'), true);
check('and the selector is on that same line, scrubbed',
	holds(bodyAt(forgedCidrDoc, 0), 'from X?Y lookup main'), true);
check('a dump holding one hostile record and one real one renders two lines, not four',
	length(bodyOf(rulesText([ ...forgedCidr, { pref: 1, action: 1, table: 254 } ]))), 2);

// A tab is a control byte too, and the rule format USES one - after the
// priority, written by the renderer itself. A tab arriving inside a field
// would otherwise line up under it and read as a second column.
check('a tab inside a field is replaced, so it cannot imitate the priority column',
	bodyAt(rulesText([ { pref: 7, cidr: 'a' + chr(9) + 'b', table: 254, action: 1 } ]), 0),
	'7:' + chr(9) + 'from a?b lookup main');

// ============================================== WHAT THE ROUTE KEY DOES WITH ODD
//
// `routeKey()` in `bm/agent/model/rtnl_text.uc` reads the destination as a
// number and a prefix length, and both halves have to survive a destination
// that is not one.

let raggedDst = [
	{ table: 254, dst: 'garbage', oif: '', gateway: '', kind: 1, scope: 0 },
	{ table: 254, dst: '', oif: 'eth0', gateway: '198.51.100.1', kind: 1, scope: 0 }
];

let raggedDoc = routesText(raggedDst);

check('an unparseable destination is printed exactly as netlink sent it',
	raggedDoc, ROUTE_HEAD +
	'# 2 routes, ordered by table, destination, prefix length, line.\n' + '\n' +
	'default via 198.51.100.1 dev eth0 table main\n' +
	'garbage table main\n');
check('an unparseable destination sorts as address 0 length 0, beside the default route',
	length(bodyOf(raggedDoc)), 2);
check('and the two of them come out the same way whichever order they arrived in',
	routesText(backwards(raggedDst)), raggedDoc);

let clamped = [
	{ table: 254, dst: '10.0.0.0/999', oif: '', gateway: '', kind: 1, scope: 0 },
	{ table: 254, dst: '10.0.0.0/8', oif: '', gateway: '', kind: 1, scope: 0 }
];

let clampedDoc = routesText(clamped);

check('a prefix length of 999 is clamped for the key and printed as it arrived',
	clampedDoc, ROUTE_HEAD +
	'# 2 routes, ordered by table, destination, prefix length, line.\n' + '\n' +
	'10.0.0.0/8 table main\n' +
	'10.0.0.0/999 table main\n');
check('the clamp keeps the third key column three digits wide, so the order holds',
	routesText(backwards(clamped)), clampedDoc);

let hosts = [
	{ table: 254, dst: '10.0.0.5/32', oif: '', gateway: '', kind: 1, scope: 0 },
	{ table: 254, dst: '10.0.0.5', oif: '', gateway: '', kind: 1, scope: 0 }
];

let hostsDoc = routesText(hosts);

check('a bare address is a host route and keys as a /32',
	hostsDoc, ROUTE_HEAD +
	'# 2 routes, ordered by table, destination, prefix length, line.\n' + '\n' +
	'10.0.0.5 table main\n' +
	'10.0.0.5/32 table main\n');
check('the bare address and the written /32 tie on the key and both survive',
	length(bodyOf(hostsDoc)), 2);
check('and they tie the same way in the other input order',
	routesText(backwards(hosts)), hostsDoc);

// A prefix length past int64. `int()` answers NaN for a digit run that overflows
// (`ucode-src/lib.c:1031-1046`, ERANGE), and NaN is neither `< 0` nor `> 32`, so
// it goes into the key unclamped. Asserted only on what must hold whatever
// sprintf makes of it: the route is rendered once, it is rendered whole, and it
// is rendered the same twice. See the report for why the ordering is a
// suspicion rather than a defect.
let absurd = [ { table: 254, dst: '10.0.0.0/99999999999999999999', oif: '', gateway: '', kind: 1, scope: 0 } ];

check('a prefix length past int64 does not stop the document', type(routesText(absurd)), 'string');
check('the route with the absurd prefix is rendered exactly once',
	length(bodyOf(routesText(absurd))), 1);
check('and it carries the destination netlink sent, unedited',
	bodyAt(routesText(absurd), 0), '10.0.0.0/99999999999999999999 table main');
check('an absurd prefix renders the same bytes twice',
	routesText(absurd) == routesText(absurd), true);
check('and the count line still agrees with the one line under it',
	stated(routesText(absurd)), 1);

// ================================================= THE COUNT LINE, ONE MORE TIME
//
// A count that says five over four lines is worse than no count, so every
// well-formed vector in this file is checked on both halves. These are the
// sizes in between the ones above.

// NOT named `one`: the helpers above each declare a local `one`, and a
// module-scope `let one` declared BELOW them is an undeclared variable inside
// them on this build. Shadowing would save it here, but the next helper written
// without its own declaration would read a global that does not exist yet.
let single = rulesText([ { pref: 1, action: 1, table: 254 } ]);

check('one rule is one body line', length(bodyOf(single)), 1);
check('and the count line says one - the plural is not conditional', stated(single), 1);
check('a single rule document reads as a document',
	single, RULE_HEAD +
	'# 1 rules, ordered by priority, source, destination, table, line.\n' + '\n' +
	'1:\tfrom all lookup main\n');
check('the ordinary router count line counts every rule it rendered',
	stated(rulesText(ROUTER_RULES)), length(bodyOf(rulesText(ROUTER_RULES))));
check('and the route file counts every route it rendered',
	stated(routesText(ROUTER_ROUTES)), length(bodyOf(routesText(ROUTER_ROUTES))));

report();
