// The two diagnostic files inside a snapshot, rendered from netlink structures
// instead of from the `ip` binary.
//
// THIS FILE CHANGES A FORMAT THAT HAS ALREADY SHIPPED. Read this section
// before reading a line of code, because the change is the point of the file
// and not a side effect of it.
//
//   WHAT SHIPPED. `bm/snapshot.uc:274-277` writes `rules.txt` and `routes.txt`
//   into every snapshot from `popen`:
//
//       writefile(path + '/rules.txt',  run('ip -4 rule show 2>/dev/null') || '');
//       writefile(path + '/routes.txt', run('ip -4 route show table all 2>/dev/null') || '');
//
//   so the bytes in those two files were whatever iproute2 - or the BusyBox
//   applet standing in for it - decided to print on that router that day.
//
//   WHAT THIS PRODUCES INSTEAD. The same two documents, built here out of the
//   arrays `api/rtnl.allRules()` (`bm/api/rtnl_rules.uc:337-362`) and
//   `api/rtnl.routes()` (`bm/api/rtnl_routes.uc:236-273`) already answer. Close
//   to `ip` in shape - `32766: from all lookup main`, `default via 1.2.3.4 dev
//   eth0 table main` - and deliberately NOT byte-identical to it. Each document
//   opens with a banner naming this agent and this release, so nobody mistakes
//   one for `ip` output and diffs it against a real one.
//
//   WHY. D133 (O74): there is no `ip` builder in `api/shell_argv`, `api/shell.
//   run` refuses every argv no builder made (`no-builder`), and no builder is
//   being added - porting the shell-out would put back one of the last two
//   places this agent opens that binary (D131). The api layer has STRUCTURES,
//   not text, so the text is made here. The trade is bought, not free: the
//   format stops depending on which iproute2 a router ships and becomes
//   something a golden-vector probe can pin.
//
//   WHO READS IT, AND WHAT DOES NOT. A PERSON, after a restore, working out
//   what changed - `bm/snapshot.uc:11-15` says so, and says the two captures
//   are never restored, because rules are derived from the configuration and
//   putting the configuration back is what actually restores them.
//   `bm/agent/model/readiness.uc:36-42` names the same two lines as one of the
//   last two readers of `ip` left on the router. NOTHING MACHINE-READABLE
//   CONSUMES EITHER FILE: a grep of the tree for `rules.txt` / `routes.txt`
//   across `.uc`, `.js`, `.ts`, `.md` and `.json` finds WRITERS and COMMENTS
//   only - `bm/snapshot.uc:276-277` and its `:350` note that both are left out
//   of a bundle, the T37 controller that calls the two functions below
//   (`bm/agent/ctl/snapshot.uc:503-513`, `:645`), and this header. Not one
//   reader opens either path. There is therefore no parser to break and no
//   test vector to migrate - only a person to keep honest.
//
// WHAT THIS FILE IS NOT. Not a reader: it takes arrays and answers strings, and
// it is `model`, so it opens no socket, no file and no clock. Not a restore
// path: nothing here round-trips, and neither document is parsed back. Not a
// replacement for `ip` - a rule attribute `api/rtnl` does not carry cannot
// appear here however much a reader wants it (the list is below).
//
// NO TIMESTAMP IN THE BANNER, AND THAT IS A DECISION. Naming the producer
// invites naming the moment too, and it must not: these files exist to be
// DIFFED, and a clock in line one makes two snapshots of a router that did not
// change come out different, which is the one thing a diffable file may not do.
// The snapshot already records when it was taken, once, in its `meta.json`
// (`bm/snapshot.uc:279-287`), which is the right place for a fact about the
// snapshot rather than about the rules. What does move between snapshots is
// `RELEASE` in the banner and the count line - both derived from content or
// from the build, neither from the clock.
//
// NUMBERS OR WORDS: A CLOSED TABLE, CITED, AND THE NUMBER FOR EVERYTHING ELSE.
// `action`, `kind` and `scope` arrive as INTEGERS. Every word this file prints
// for one comes from the kernel enumerations vendored under `ucode-src`, named
// at each table below; anything the table does not hold renders as the number
// with its field name (`action 5`, `type 12`, `scope 42`). A guessed word is
// worse than a number, because a number is read as a value and a word is read
// as a fact.
//
//   THE ENUMERATOR ORDER IN `ucode-src/lib/rtnl.c` IS NOT THE VALUE ORDER, and
//   this is the trap in the paragraph above. Its `ADD_CONST` run for the rule
//   actions (`rtnl.c:4718-4723`) starts at `FR_ACT_TO_TBL` and omits
//   `FR_ACT_UNSPEC`, `FR_ACT_RES3` and `FR_ACT_RES4`, so counting that list
//   from zero makes `blackhole` 4 when it is 6. Every number in this file is
//   taken from the C enumeration itself and not from that list.
//
// WHAT NEITHER DOCUMENT CAN SHOW, because `api/rtnl` does not carry it: a
// rule's `goto` target (FRA_GOTO), its fwmark MASK, its `not`/invert flag and
// its suppress_prefixlength; a route's protocol, preferred source, metric and
// nexthop list. A rule with `fwmark 0/0xff` therefore renders with no fwmark at
// all, because `allRules()` folds the absent mark and the zero mark to the same
// `0` (`bm/api/rtnl_rules.uc:357`) - the refute rule loses here, and it loses
// where a widened `api/rtnl` record would win, not where this renderer could.
//
// A NULL DUMP AND AN EMPTY DUMP ARE TWO DIFFERENT DOCUMENTS, spelled out in
// words in both files. "netlink did not answer" is not "this router has no
// rules", and the person reading the file after a restore is exactly the person
// who must not confuse them. That is this layer's refute rule pointed at a text
// file: an unknown never reads as a pass.
//
// EVERY `bm/<name>.uc:NN` BELOW NAMES A LINE OF THE 2.5.0 BODY, NOT OF WHAT IS
// AT THAT PATH NOW. `bm/snapshot.uc` and the other flat files this one was
// ported from became SHIMS in the same task - a few dozen lines of re-export - so those
// line numbers resolve to nothing, or worse, to a line of the shim that says
// something else entirely. They are kept because a reader comparing the port
// against the release it came from needs to know WHERE in that file each
// decision sat, and `git show` is where the file itself is.
//
// No gate can see this: `check-docs.mjs` reads `packages/docs/` and nothing
// else, so a `file:line` in a `.uc` header is checked by nobody. It is said
// here once rather than left to be discovered - and it is the reason a
// citation into a file that is still LIVE was audited line by line at T37,
// while these were not.

import { RELEASE } from 'bm.version';
import { intOr, text } from 'bm.lib.uci_values';
import { ipToInt, prefixOf } from 'bm.lib.ipv4';
import { replaceText as replace } from 'bm.lib.pattern';

// The byte between a sort key and the line it orders. Newline, 0x0A, and the
// choice is load-bearing rather than cosmetic - see `sorted()`.
const SEP = '\n';

// `ucode-src/include/linux/fib_rules.h:75-86`. Only the actions with a meaning
// a reader can use are named; `FR_ACT_UNSPEC` (0) and the two reserved slots
// (4, 5) fall through to `action <n>` on purpose, so a `0` that arrived because
// `allRules()` folded a non-int (`bm/api/rtnl_rules.uc:354`) is visible as a
// number rather than dressed up as the word "unspec".
const FR_ACT_TO_TBL = 1;
const RULE_ACTIONS = {
	'2': 'goto',
	'3': 'nop',
	'6': 'blackhole',
	'7': 'unreachable',
	'8': 'prohibit'
};

// `ucode-src/include/linux/rtnetlink.h:237-253` (`rtm_type`). `RTN_UNICAST` is
// 1 and is deliberately absent: a route with no type word in front of it is a
// unicast route, which is how `ip route show` prints one too. `RTN_UNSPEC` (0)
// is absent for the same reason `FR_ACT_UNSPEC` is.
const RTN_UNICAST = 1;
const ROUTE_KINDS = {
	'2': 'local',
	'3': 'broadcast',
	'4': 'anycast',
	'5': 'multicast',
	'6': 'blackhole',
	'7': 'unreachable',
	'8': 'prohibit',
	'9': 'throw',
	'10': 'nat',
	'11': 'xresolve'
};

// `ucode-src/include/linux/rtnetlink.h:303-310` (`enum rt_scope_t`).
// `RT_SCOPE_UNIVERSE` is 0 and is omitted from a line rather than printed as
// "global", again matching what `ip` shows.
const RT_SCOPE_UNIVERSE = 0;
const ROUTE_SCOPES = {
	'200': 'site',
	'253': 'link',
	'254': 'host',
	'255': 'nowhere'
};

// `ucode-src/include/linux/rtnetlink.h:330-337` (`enum rt_class_t`). THE FOUR
// RESERVED IDS AND NOT ONE MORE. `ip` also names the tables somebody wrote into
// `/etc/iproute2/rt_tables`; reading that file is I/O and this is `model`, so a
// table with a name on this router still renders here as its number - which is
// honest, and is the number `api/rtnl` writes with in any case.
const ROUTE_TABLES = {
	'252': 'compat',
	'253': 'default',
	'254': 'main',
	'255': 'local'
};

/** The word for a number, or null when this file has no honest word for it.
 * Object keys are strings, so the lookup builds one rather than trusting a
 * coercion. */
function named(table, value) {
	let found = table[sprintf('%d', value)];

	return (type(found) == 'string') ? found : null;
}

/** A routing table as `main` or as `29999`. */
function tableName(value) {
	let word = named(ROUTE_TABLES, value);

	return (word !== null) ? word : sprintf('%d', value);
}

/** The two lines every document opens with: who made it, and what it is not. */
function banner(kind, legacy) {
	return [
		'# bm-agent ' + RELEASE + ' ' + kind + ', rendered from netlink by bm.agent.model.rtnl_text',
		'# NOT `' + legacy + '` output - this format belongs to this agent (D133/O74). Do not diff it against a real one.'
	];
}

/** Head, a blank line, body, and the trailing newline that makes it a text
 * file. A document with no body is still a document: the head says why. */
function finish(head, lines) {
	let all = [ ...head ];

	if (length(lines)) {
		push(all, '');

		for (let one in lines)
			push(all, one);
	}

	return join('\n', all) + '\n';
}

/**
 * A string field of a netlink record, with every control byte replaced.
 *
 * THIS IS THE ONE LINE THAT KEEPS A DOCUMENT A DOCUMENT, and it was missing
 * until a probe went looking. Two things go wrong without it, both from the
 * same byte:
 *
 *   A FORGED LINE. Nothing here escapes anything, so an `iif` holding
 *   `eth0 lookup main<LF>32000:<TAB>from 10.0.0.0/8` renders TWO body lines,
 *   and the second is indistinguishable from a rule this router does not
 *   hold - under a count line that still says one. A person reading
 *   `rules.txt` after a restore is exactly who that fools.
 *
 *   A LEAKED SORT KEY. `sorted()` below splits each entry at the FIRST `SEP`,
 *   and `SEP` is a newline. A `cidr` carrying one puts the cut inside the
 *   key, so the tail of this file's own scratch string is printed as a body
 *   line. `rindex` is not the repair - a newline can be on either side of the
 *   separator - and neither is a second separator byte, because any byte can
 *   arrive. Removing them at the source is.
 *
 * REACHABLE? Not from a healthy kernel: `dev_valid_name` refuses whitespace
 * in an interface name, and `api/rtnl` builds `cidr`/`dst` from netlink
 * attributes. But this file's INPUT is an array a caller hands it, the
 * count-line disagreement is this renderer's own property rather than the
 * producer's, and a diagnostic file that can be made to describe a rule the
 * router does not hold is worth one `replace` whatever the odds.
 *
 * `?` RATHER THAN DROPPING THE BYTE, so a field that was tampered with looks
 * tampered with instead of looking ordinary. `[[:cntrl:]]` is POSIX ERE and
 * is what this build's regex engine takes (measured on the pinned build; the
 * backslash classes are not).
 */
function field(value) {
	return replace(text(value), /[[:cntrl:]]/g, '?');
}

/**
 * Sort `<key>SEP<line>` strings and hand back the lines.
 *
 * NO COMPARATOR, for the reason `bm/api/rtnl_rules.uc:591-601` gives: `sort()`
 * with one argument compares numerically when both sides are numbers and by
 * `strcmp` otherwise (`default_cmp`, `ucode-src/lib.c:1412-1437`), and a
 * zero-padded key therefore sorts numerically without this file handing a
 * closure to a C sort whose stability contract it cannot read.
 *
 * THAT PATH IS `ucode-src/lib.c` AND NOT `ucode-src/lib/lib.c`: the
 * interpreter's builtins are one level up from `ucode-src/lib/`, which holds
 * the binding modules (`rtnl.c`, `fs.c`, `uci.c`). This paragraph used to
 * claim `rtnl_rules.uc:596` had it wrong; measured at T37, that line already
 * reads `ucode-src/lib.c:1413-1437`, and a grep of `packages/` for the wrong
 * spelling returned exactly one hit - this comment. The error being corrected
 * existed only in the correction, which is its own small lesson about
 * citations no gate reads.
 *
 * WHY APPENDING THE LINE TO THE KEY IS SAFE HERE AND WAS REFUSED THERE.
 * `rules4()` would not append anything to its key (`rtnl_rules.uc:618-629`):
 * a suffix on a key that is a prefix of another key reorders the two, and that
 * file needs key order and record order to agree because it looks records up
 * BY the key. This file has no map at all - the sorted string IS the record -
 * and the suffix is introduced by 0x0A, which is below every byte a key here
 * can hold (digits, `|`, `.`, `/` and the kernel's interface and address text).
 * A key that is a prefix of another therefore still sorts first: at the point
 * they diverge the shorter one offers 0x0A and the longer one offers a
 * printable byte. Equal keys fall through to the rendered line, so two rules
 * that `sortKey` cannot tell apart - the very case that trap is about - come
 * out in a fixed order instead of dump order, and neither is dropped.
 *
 * A key carrying a control byte from a hostile dump could order oddly. It
 * cannot order NON-DETERMINISTICALLY, which is the property this file owes.
 *
 * `index()` HERE IS THE STRING ONE, not the array one every other call site in
 * this tree uses (`api/fast.uc:216`, `agent/ctl/features.uc:157`). ucode gives
 * the same name both jobs: `case UC_STRING` (`ucode-src/lib.c:431-467`) answers
 * the byte offset of the needle, or -1. Worth saying, because a reader who
 * knows only the array form reads the line below as a membership test.
 */
function sorted(keyed) {
	sort(keyed);

	let out = [];

	for (let one in keyed) {
		let cut = index(one, SEP);

		push(out, (cut >= 0) ? substr(one, cut + 1) : one);
	}

	return out;
}

/** `bm/api/rtnl_rules.uc:602-604`'s `sortKey`, character for character: ten
 * digits covers every `pref` the kernel has (a u32), then both selectors, then
 * the table. Reused rather than reinvented so a reader comparing this file with
 * `rules4()` sees one ordering and not two. */
function ruleKey(one) {
	return sprintf('%010d|%s|%s|%010d',
		intOr(one.pref, 0), field(one.cidr), field(one.dst), intOr(one.table, 0));
}

/**
 * One rule, in the spirit of `ip rule show`.
 *
 * A tab after the priority: the priority is a column, and a tab keeps the
 * selectors of a normal router lined up without this file guessing a width that
 * a five-digit `pref` would then break.
 *
 * `from all` for an EMPTY `cidr`, which is the one place an empty field is
 * printed rather than dropped. An absent FRA_SRC means the rule selects every
 * source, and "every source" is a fact worth a word - unlike an absent `oif`,
 * which means nothing at all and is left off the line entirely rather than
 * rendered as `oif ''`.
 */
function ruleLine(one) {
	let cidr = field(one.cidr);
	let dst = field(one.dst);
	let iif = field(one.iif);
	let oif = field(one.oif);
	let tbl = intOr(one.table, 0);
	let action = intOr(one.action, 0);
	let fwmark = intOr(one.fwmark, 0);

	let parts = [ 'from ' + (length(cidr) ? cidr : 'all') ];

	if (length(dst))
		push(parts, 'to ' + dst);

	if (length(iif))
		push(parts, 'iif ' + iif);

	if (length(oif))
		push(parts, 'oif ' + oif);

	if (fwmark != 0)
		push(parts, sprintf('fwmark 0x%x', fwmark));

	if (action == FR_ACT_TO_TBL)
		push(parts, 'lookup ' + tableName(tbl));
	else {
		let word = named(RULE_ACTIONS, action);

		push(parts, (word !== null) ? word : sprintf('action %d', action));

		// A table on a rule that does not look one up is unusual and therefore
		// worth showing; a zero is `RT_TABLE_UNSPEC`, which is the absence.
		if (tbl != 0)
			push(parts, 'table ' + tableName(tbl));
	}

	return sprintf('%d:\t', intOr(one.pref, 0)) + join(' ', parts);
}

/**
 * `rules.txt`. Always a string, never a raise: this runs while a snapshot is
 * being taken, and a snapshot is usually being taken because something has
 * already gone wrong.
 *
 * `rules` is `api/rtnl.allRules()` - an array of `{pref, cidr, dst, table,
 * action, iif, oif, fwmark}`, or null when the dump failed.
 */
export function rulesText(rules) {
	let head = banner('rules.txt - IPv4 policy rules', 'ip -4 rule show');

	if (rules === null) {
		push(head, '# NETLINK DID NOT ANSWER: the rule dump failed. This file records nothing');
		push(head, '# about this router, and must not be read as a router with no rules.');

		return finish(head, []);
	}

	if (type(rules) != 'array') {
		push(head, '# BAD ARGUMENT: this renderer was handed a ' + type(rules) + ', not a rule dump.');
		push(head, '# Nothing here describes this router. The fault is in the caller.');

		return finish(head, []);
	}

	let keyed = [];
	let skipped = 0;

	for (let one in rules) {
		// Reaching into a null raises, so the shape is tested before it is
		// indexed. An entry that is not an object is counted and reported, not
		// dropped: a silently shorter file is the failure this whole document
		// exists to make visible.
		if (type(one) != 'object') {
			skipped++;

			continue;
		}

		push(keyed, ruleKey(one) + SEP + ruleLine(one));
	}

	// BRACES ON THE `else`, and they are not decoration: two `push` calls under
	// a braceless `else` puts the second one in the enclosing block, where it
	// runs on every router and appends "carried no rules" underneath a count of
	// forty. Written that way once here before this comment existed.
	if (length(keyed)) {
		push(head, sprintf('# %d rules, ordered by priority, source, destination, table, line.', length(keyed)));
	}
	else if (skipped > 0) {
		// A THIRD STATE, AND IT USED TO BE PRINTED AS THE SECOND. The `else`
		// below was chosen on `length(keyed)` alone, so a dump that arrived and
		// held nothing this file could read - `[ null ]`, an array of strings -
		// was announced as a router that CARRIES NO RULES, immediately above the
		// line saying some entries could not be rendered. Two sentences
		// contradicting each other in one document, in the one file whose whole
		// job is keeping "did not answer" apart from "answered nothing".
		push(head, '# NETLINK ANSWERED AND NOTHING IN WHAT IT SENT COULD BE READ. That is');
		push(head, '# neither a failed read nor a router with no rules; the line below says');
		push(head, '# how many entries arrived in a shape this file does not know.');
	}
	else {
		push(head, '# NETLINK ANSWERED AND CARRIED NO RULES AT ALL. That is an observation about');
		push(head, '# this router, not a failed read - a failed read says so in different words.');
	}

	if (skipped > 0)
		push(head, sprintf('# %d entries in the dump were not objects and could not be rendered.', skipped));

	return finish(head, sorted(keyed));
};

/**
 * A route's destination as a sortable key: table, then network address, then
 * prefix length. Grouping by table is what makes the document readable at all -
 * `ip -4 route show table all` groups the same way - and a NUMERIC address
 * beats the lexicographic one `sortKey` uses for rules, which files 9.0.0.0/8
 * after 192.168.0.0/16.
 *
 * The default route is `dst` `''` (`bm/api/rtnl_routes.uc:145-150` normalises
 * every spelling of it to that), which reads as address 0 length 0 and sorts
 * first in its table - where `ip` prints it too.
 *
 * Every field is fixed width, because a key is only comparable while its
 * columns line up: ten digits for a u32 table, ten for the address (4294967295
 * is ten), three for a prefix length clamped to 32. A malformed `dst` with a
 * /999 on it would otherwise widen the third column and reorder the table.
 */
function routeKey(one) {
	let dst = field(one.dst);
	let halves = split(dst, '/');
	let addr = ipToInt(length(halves) ? halves[0] : '');
	let plen = prefixOf(dst);

	// No `/` at all: a bare address is a host route, an unparseable one is
	// nothing, and the two must not sort as the same prefix.
	if (plen < 0)
		plen = (addr === null) ? 0 : 32;

	// NaN IS NEITHER, AND THAT IS WHY THIS TEST IS `!(plen >= 0 && plen <= 32)`
	// RATHER THAN TWO CLAMPS. `prefixOf` ends in `int()`, and `int()` of a
	// digit run past int64 answers NaN on ERANGE - a double, and one that
	// fails EVERY comparison, so `plen < 0` and `plen > 32` are both false
	// and a NaN would reach `sprintf('%03d', ...)` with the two clamps
	// written the obvious way. Casting NaN to an integer is undefined in C;
	// on x86 it lands at INT64_MIN, which is twenty characters wide, which
	// widens the third key column and reorders the table - the exact
	// outcome the `/999` clamp above exists to prevent, reached by a longer
	// number. Raised by the probe agent as a suspicion it could not run;
	// measured here rather than argued about.
	if (!(plen >= 0 && plen <= 32))
		plen = 32;

	return sprintf('%010d|%010d|%03d',
		intOr(one.table, 0), (addr === null) ? 0 : addr, plen);
}

/** One route, in the spirit of `ip -4 route show table all`: the type word only
 * when it is not unicast, the destination, then `via`, `dev`, the table, and a
 * scope only when it is not universe. */
function routeLine(one) {
	let dst = field(one.dst);
	let oif = field(one.oif);
	let gateway = field(one.gateway);
	let tbl = intOr(one.table, 0);
	let kind = intOr(one.kind, 0);
	let scope = intOr(one.scope, 0);

	let parts = [];

	if (kind != RTN_UNICAST) {
		let word = named(ROUTE_KINDS, kind);

		push(parts, (word !== null) ? word : sprintf('type %d', kind));
	}

	push(parts, length(dst) ? dst : 'default');

	if (length(gateway))
		push(parts, 'via ' + gateway);

	// `dev`, from `oif`. Trap 1 of `bm/api/rtnl_routes.uc:20-24`: the KEY is
	// `oif` and a reader that asked netlink for `dev` collected nothing at all.
	// The word printed here is still `dev`, because that is what a person
	// reading the file knows it as.
	if (length(oif))
		push(parts, 'dev ' + oif);

	push(parts, 'table ' + tableName(tbl));

	if (scope != RT_SCOPE_UNIVERSE) {
		let word = named(ROUTE_SCOPES, scope);

		push(parts, 'scope ' + ((word !== null) ? word : sprintf('%d', scope)));
	}

	return join(' ', parts);
}

/**
 * `routes.txt`. The same contract as `rulesText`, over `api/rtnl.routes()` -
 * an array of `{table, dst, oif, gateway, kind, scope}`, or null when the dump
 * failed.
 */
export function routesText(routes) {
	let head = banner('routes.txt - IPv4 routes, every table', 'ip -4 route show table all');

	if (routes === null) {
		push(head, '# NETLINK DID NOT ANSWER: the route dump failed. This file records nothing');
		push(head, '# about this router, and must not be read as a router with no routes.');

		return finish(head, []);
	}

	if (type(routes) != 'array') {
		push(head, '# BAD ARGUMENT: this renderer was handed a ' + type(routes) + ', not a route dump.');
		push(head, '# Nothing here describes this router. The fault is in the caller.');

		return finish(head, []);
	}

	let keyed = [];
	let skipped = 0;

	for (let one in routes) {
		if (type(one) != 'object') {
			skipped++;

			continue;
		}

		push(keyed, routeKey(one) + SEP + routeLine(one));
	}

	// Braces, for the reason `rulesText` above spells out.
	if (length(keyed)) {
		push(head, sprintf('# %d routes, ordered by table, destination, prefix length, line.', length(keyed)));
	}
	else if (skipped > 0) {
		// A THIRD STATE, AND IT USED TO BE PRINTED AS THE SECOND. The `else`
		// below was chosen on `length(keyed)` alone, so a dump that arrived and
		// held nothing this file could read - `[ null ]`, an array of strings -
		// was announced as a router that CARRIES NO ROUTES, immediately above the
		// line saying some entries could not be rendered. Two sentences
		// contradicting each other in one document, in the one file whose whole
		// job is keeping "did not answer" apart from "answered nothing".
		push(head, '# NETLINK ANSWERED AND NOTHING IN WHAT IT SENT COULD BE READ. That is');
		push(head, '# neither a failed read nor a router with no routes; the line below says');
		push(head, '# how many entries arrived in a shape this file does not know.');
	}
	else {
		push(head, '# NETLINK ANSWERED AND CARRIED NO ROUTES AT ALL. That is an observation about');
		push(head, '# this router, not a failed read - a failed read says so in different words.');
	}

	if (skipped > 0)
		push(head, sprintf('# %d entries in the dump were not objects and could not be rendered.', skipped));

	return finish(head, sorted(keyed));
};
