// ip rules over netlink: the reads, the four writes, and the RuleSet handle. §4.9.
//
// EVERY `netlink.uc:NNN` IN THIS FILE IS THAT FILE AS IT WAS BEFORE T27, which
// cut it from 572 lines to 333 and moved the bodies here. The paragraph at
// `api/rtnl_rules.uc:119` says why they are kept rather than renumbered; this line says it at
// the top, because a reader who meets a dead citation first concludes the
// header lies.
//
// A PORT, NOT A REWRITE. Every function from `rules()` to `destRules()` is
// `packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/netlink.uc:83-425`
// moved behind this layer's names, and the traps in it were paid for in
// hardware time on a real router rather than reasoned out here. Where the
// shape had to change - the module reaches this file through `attach` now, and
// the RuleSet below is new - the ported body underneath is untouched. Nothing
// in this file is a better idea than what shipped.
//
// THE WRITE DISCIPLINE, which is the whole reason netlink lives behind an api
// at all. `rtnl.request` does not report a failed write in its return value:
// `uc_nl_request`'s tail (`ucode-src/lib/rtnl.c:3554-3564`) is
//
//     case STATE_REPLIED:    return st.res;              // an ACK carries no
//                                                        // payload -> null
//     case STATE_UNREPLIED:  return ucv_boolean_new(true);
//     case STATE_ERROR:      return ucv_boolean_new(false);
//
// so a write the kernel took answers **null**, exactly like a write it
// refused would if only the return value were read. The natural `if (!ok)`
// therefore reads every rule this package has ever written as a rule it could
// not write, which is what happened: an `err()` line per binding per pass
// saying the address was not going where its binding said, while the rule sat
// in the kernel where it belonged (`netlink.uc:136-155`). The socket's own
// error is the only thing that separates the two, so `complaint()` below keeps
// the `=== false` branch AND reads `rtnl.error()`, and every write clears the
// error first - `uc_nl_error` is one-shot (`set_error(0, NULL)` on the way
// out, `rtnl.c:3333`), so a complaint nobody read stays in the socket until
// somebody does, and the failure of a DUMP three lines earlier is otherwise
// what the next `add()` reports.
//
// THERE IS A FOURTH ROAD OUT OF `request`, AND THE PORT'S TWO-READ SHAPE LOST
// ITS SENTENCE. An ARGUMENT error - a `cmd` that is not an integer, a `flags`
// outside 0..0xffff, a `payload` that is not an object - is
// `err_return(NLE_INVAL, NULL)` (`rtnl.c:3457-3464`), and `err_return` is
// `set_error(code, ...); return NULL;` (`:100`): the call answers ucode `null`
// AND leaves a complaint in the socket, in the same breath, so no amount of
// clearing beforehand can pre-empt it. The shipped `failed()` then `reason()`
// pair read the one-shot socket TWICE on that road - `failed()` consumed the
// text and `reason()` said "netlink gave no reason" - which cost `apply()` the
// errno for every argument error. `complaint()` reads it ONCE and hands the
// sentence to its caller. (Header note, `:338-347` in the shipped file, said
// that arm was unreachable. It is not, and this is the correction.)
//
// STATE_UNREPLIED - the `true` arm above - is a write sent without an ACK
// requested. Nothing here sends one, and `packages/ci/fakes/rtnl.uc` never
// produces it, so `complaint()`'s handling of it (`true` is not `=== false`,
// and the error slot is empty, so the write is a success) is reasoned from the
// C and is not covered by any probe.
//
// NO WRITE IN THIS FILE READS BACK, WHICH IS A DECLARED DEVIATION FROM §4's
// THIRD CONVENTION ("every write reads back through the same file's reader and
// returns `{ok, readBack}`"). §4.9 fixes the answers as `true`/`false` and
// `errno[]`, and the reason is arithmetic: a read-back here is a `RTM_GETRULE`
// DUMP of the whole table, so a per-write one would be a netlink round trip
// per rule on a pass that writes dozens. The reader a caller must use instead
// is named, and it is one dump for a whole set: `verifyPresent(list)` for the
// four writes, and `rules4().diff(wantedKeys, lo, hi)` for a band. A write
// answering `true` says only that the socket carried the message - the fake
// proves exactly that much and no more (`probes/api/rtnl_writes.uc:88-90`).
//
// WHY THE HELPERS ARE DUPLICATED IN `api/rtnl_routes.uc`. `clearError`,
// `reason` and `complaint` are ten lines that exist once per file rather than
// in a fifth module the design's four-file split (§4.9) does not name. The
// alternative is importing them from the facade, and the facade imports this
// file: `bm.api.rtnl` -> `bm.api.rtnl_rules` -> `bm.api.rtnl` is a cycle, and
// the module a cycle half-initialises is not a thing to find out about on a
// router.
//
// WHAT `packages/ci/fakes/rtnl.uc` CANNOT PROVE, and so what no probe of this
// file is evidence for (the D47 rule):
//   - THERE IS NO SOCKET AND NO KERNEL. The fake re-implements what a rule
//     add, delete and dump do; it does not run `fib_rules`. So "the kernel
//     matches a delete against the whole selector" is asserted against the
//     fake's own `ruleKey` (`packages/ci/fakes/rtnl.uc:239-242`), not observed.
//   - THERE IS NO ERRNO. `uc_nl_error` builds a STRING from `strerror()`
//     (`rtnl.c:3358`) and the module exports no number at all, which is why
//     `apply()` below maps four known sentences back to their errno and
//     answers -1 for anything else. That mapping is C-locale English, and a
//     router running under another locale would answer -1 for every one of
//     them. Nothing in this tree can settle it; the native backend (T20) is
//     where a real errno comes from. The four sentences are `cb_error`'s
//     `strerror()` output (`rtnl.c:3358`); an argument error's sentence is a
//     different thing again - `nl_geterror(NLE_INVAL)` with no prefix
//     (`:3325-3327`) - and libnl-tiny is NOT vendored in this tree
//     (`openwrt-src/package/libs/libnl-tiny/` is a Makefile and nothing
//     else), so its wording is unread here and `apply()` answers -1 for it.
//   - THE `NLM_F_EXCL` SEMANTICS ARE THE FAKE'S. A second rule at one
//     priority with the same selector answers EEXIST here because
//     `packages/ci/fakes/rtnl.uc:244-266` says so - `ruleKey` finds a match and the
//     write answers `fail('RTNETLINK answers: File exists')`.
//
// WHY THIS FILE IS OVER THE api CEILING AND STAYS ONE FILE. `npm run layering`
// prints the count; the declaration below is the one
// `packages/docs/layers.md#anchor:overrun-declaration` asks for. The arithmetic
// that kept the overrun small was real: `apply()` goes through the same
// `writeOnce` the four exported writes do instead of repeating the write
// discipline, and the RuleSet's four filters share one walk. What is left is
// one subject, and the subject is `keyOf` - the ONE definition of what
// identifies a rule. Every reader in this file now reads through it over the
// SAME record shape: `verifyPresent` and `rules4().diff` both walk
// `allRules()`, which carries both selectors, so the two cannot disagree about
// a rule the kernel is holding. That was not true when this file first landed
// - `verifyPresent` read `rules()`, which drops the destination selector, so a
// LAN-local escape written by `addDest()` was reported missing for ever while
// `diff()` found it - and it is the whole of why the seam a splitter reaches
// for must not be cut: two files holding one identity function between them
// disagree, and one file holding it in two shapes already did.
//
// CEILING OVERRUN, ONE GROUP: one ip rule over netlink is one subject, and the subject is this file's single definition of what identifies a rule - `keyOf` plus the `allRules()` record shape both of its readers walk - so the reads, the four writes, the verification dump and the RuleSet snapshot cannot be split apart without handing that definition to a second file that could then disagree with this one about it, which is the exact fault a destination rule already suffered here once.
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
// `packages/docs/layers.md#anchor:api-answers`: the reads answer a value or null; `add`/`remove`/`addDest`/`removeDest` are writes that answer a plain bool - the declared deviation the header above explains - and `apply` maps a netlink complaint to an errno, -1 for one it cannot place.

import * as rtnlMod from 'rtnl';

import { debug, err } from 'bm.lib.log';
import { ruleSafety as nativeStack } from 'bm.api.fast';

// The C module by default, an injected stand-in after `attach`. Not read at
// import time beyond the constant table (§4 convention 4): nothing here opens
// a socket until a function is called - `rtnl` opens its own on first use.
let mod = rtnlMod;

// `const` is a keyword, so this cannot be destructured in an import - which is
// why the in-tree ucode that uses nl80211 spells it `nl80211.const.X` too. The
// table is built at `rtnl.c:4775`.
//
// A `let` where §4.9 writes `const C = rtnl.const ?? {}`, and the difference is
// load-bearing: `attach` may swap the module, and a `C` frozen at import time
// would then send the OLD module's numbers to the NEW module. Same idiom, one
// binding keyword different, re-read in `attach` below.
let C = mod.const ?? {};

/** Whether this could be the rtnl module. `request` is the whole of what this
 * file cannot do without; `error` is the other half of the write discipline
 * and a module without it would report every failed write as a success. */
export function moduleUsable(candidate) {
	return (type(candidate) == 'object' &&
		type(candidate.request) == 'function' &&
		type(candidate.error) == 'function');
};

/** §4 convention 4. The constant table is re-read with the module, because the
 * numbers belong to it and not to this file. */
export function attach(deps) {
	if (type(deps) != 'object' || !moduleUsable(deps.rtnl)) {
		err('rtnl.attach refused: an rtnl is an object with request(cmd, flags, payload) and error()');

		return false;
	}

	mod = deps.rtnl;
	C = mod.const ?? {};

	return true;
};

function arrayOr(value) {
	return (type(value) == 'array') ? value : [];
}

/**
 * Clear whatever complaint is sitting in the socket, and say nothing about it.
 * See the header: `rtnl.error()` is one-shot, so an unread error is the next
 * write's reported reason.
 */
function clearError() {
	mod.error();
}

/** The last netlink complaint, worded for a log line. Reads and clears. */
function reason() {
	let text = mod.error();

	return (type(text) == 'string' && length(text)) ? text : 'netlink gave no reason';
}

/**
 * The complaint the write that just went out left behind, or `null` when there
 * was none. ONE read of the one-shot socket, which is the whole point: the
 * shipped `failed()` then `reason()` pair read it twice and threw the sentence
 * away on the road where `request` answers `null` AND the socket holds a
 * complaint - `err_return(NLE_INVAL, NULL)` (`rtnl.c:3457-3464`, `:100`).
 *
 * The `=== false` branch of `netlink.uc:149-155` is kept and it is
 * load-bearing on exactly one road: STATE_ERROR with an empty error slot, a
 * refusal with no words, which the text alone cannot see.
 */
function complaint(answer) {
	let text = mod.error();

	if (type(text) == 'string' && length(text) > 0)
		return text;

	return (answer === false) ? 'netlink gave no reason' : null;
}

// How many rule dumps this process has asked for. A dump is the expensive read
// here: at a thousand rules it is a netlink round trip, and a pass that asks
// for one per instance rather than one per pass is correct, invisible and four
// times the cost. `api/rtnl.ruleDumpsMade()` is the facade's window on it.
let dumps = 0;

/** Every count this file keeps, and a way to start again at zero. */
export function dumpsMade() {
	return dumps;
};

/**
 * Put `dumps` back to zero. This is the only line in the file that lowers the
 * count and `dumpRules()`'s `dumps++` (`api/rtnl_rules.uc:280`) is the only one that raises it,
 * so between the two of them nothing else can move it. It touches nothing else
 * the file keeps between calls either: `mod` and `C` (`api/rtnl_rules.uc:137`, `:147`) are
 * `attach`'s to write (`:142-153`), and a reset leaves them where they were.
 *
 * WHAT IS COUNTED IS ROUND TRIPS, NOT ANSWERS. `dumpRules()` raises it before
 * the request rather than after the reply (`api/rtnl_rules.uc:280`, the request at `:283`), so
 * a dump the socket refused cost one just the same - which is what
 * `packages/ci/probes/api/rtnl_errors.uc:113-117` asserts: reset, a dump that
 * answers null, and the count is still 1.
 *
 * IT IS A COST METER AND NOT A BUDGET, and that is the thing most likely to be
 * assumed backwards here. Nothing in this file reads `dumps` beyond
 * `dumpsMade()`, and no ceiling refuses the Nth dump. The ceiling this package
 * does have is a different file's different question: `api/netifd.uc`'s
 * `DUMP_MAX` (`api/netifd.uc:314`, `dumpMax()` at `:391-405`) makes `dump()` refuse with
 * `{ok:false, reason:'too-large'}` when the caller's known count is over it
 * (`:624-625`). Zeroing THAT would change what the next call is allowed to do.
 * Zeroing this one changes only what the next reader is told.
 *
 * WHO CALLS IT. `api/rtnl.resetRuleDumps()` (`api/rtnl.uc:173-175`) is the one
 * caller of this function in the tree, and the calls to that are all in probes
 * (`probes/api/rtnl.uc:138`, `probes/api/rtnl_errors.uc:113`,
 * `probes/api/rtnl_parity.uc:548` and `:569`). The other two `resetRuleDumps()`
 * calls in the tree - `probes/wanbind-scale.uc:135` and `:993` - are a
 * DIFFERENT function of the same name on the fake kernel
 * (`packages/ci/fakes/rtnl.uc:180-182`; that probe's `rtnl` is the fake, which
 * `rtnl.setRules([])` at `wanbind-scale.uc:134` shows - `setRules` exists
 * nowhere else in the tree). Nothing under `packages/bm-agent/files/` beyond
 * the facade zeroes it, so on a router the number is the whole life of the
 * process.
 *
 * AND THE ZEROING IS WHAT LETS A ZERO MEAN SOMETHING. The parity probe resets
 * between the ucode pass and the native one (`rtnl_parity.uc:567-569`) so that
 * `ruleDumpsMade() == 0` afterwards says the ucode road was not walked at all
 * while the accelerator was attached (`:629-630`) - without the reset, the
 * three dumps the ucode pass already paid for (`:624`) would still be in the
 * count and that assertion could not be made. It is not a decorative one: a
 * `bmfast` twin missing an export makes the facade walk the ucode arm in
 * SILENCE, and `rules4`, `verifyPresent` and `usable` were caught by the
 * rule-dump count alone while five other renames left both probes green
 * (`rtnl_parity.uc:612-620`).
 */
export function resetDumps() {
	dumps = 0;
};

/** One `RTM_GETRULE` dump, counted, or null when the socket did not answer.
 * Null - not an empty array - because "this router has no rules" would make a
 * reconcile pass decide every assignment had been removed and write all of
 * them again. */
function dumpRules() {
	let compatibility = nativeStack();
	if (compatibility.rulesSafe === false) {
		err('cannot read the router\'s ip rules: ' + compatibility.ruleReason);
		return null;
	}
	let dump;

	dumps++;

	try {
		dump = mod.request(C.RTM_GETRULE, C.NLM_F_DUMP, { family: C.AF_INET });
	}
	catch (e) {
		err('cannot read the router\'s ip rules: ' + e);

		return null;
	}

	if (type(dump) != 'array') {
		err('cannot read the router\'s ip rules: ' + reason());

		return null;
	}

	return dump;
}

/**
 * Every IPv4 rule of the shape this package writes, as `{pref, cidr, table}`.
 * `netlink.uc:83-113` verbatim: no source or no table is not that shape, and
 * no priority means one of the kernel's own unnumbered entries.
 */
export function rules() {
	let dump = dumpRules();

	if (dump === null)
		return null;

	let out = [];

	for (let one in dump) {
		if (type(one) != 'object')
			continue;

		if (type(one.priority) != 'int' || type(one.src) != 'string' || type(one.table) != 'int')
			continue;

		push(out, { pref: one.priority, cidr: one.src, table: one.table });
	}

	return out;
};

/**
 * Every IPv4 rule on the router, including the ones this package never writes.
 * `netlink.uc:348-387` verbatim.
 *
 * THE DESTINATION SELECTOR AS WELL AS THE SOURCE, and that is the whole
 * difference from `rules()` above. netifd puts a `to <address>` rule on every
 * interface with a routing table of its own, and a reader that saw only
 * sources would report each of them as a rule selecting nothing at all. The
 * kernel's own unnumbered entries come back with `pref` 0 and an empty `cidr`,
 * which is what they are - see `hasBare()` on the handle below.
 */
export function allRules() {
	let dump = dumpRules();

	if (dump === null)
		return null;

	let out = [];

	for (let one in dump) {
		if (type(one) != 'object')
			continue;

		push(out, {
			pref: (type(one.priority) == 'int') ? one.priority : 0,
			cidr: (type(one.src) == 'string') ? one.src : '',
			dst: (type(one.dst) == 'string') ? one.dst : '',
			table: (type(one.table) == 'int') ? one.table : 0,
			action: (type(one.action) == 'int') ? one.action : 0,
			iif: (type(one.iif) == 'string') ? one.iif : '',
			oif: (type(one.oif) == 'string') ? one.oif : '',
			fwmark: (type(one.fwmark) == 'int') ? one.fwmark : 0
		});
	}

	return out;
};

/**
 * Every rule that matches on a destination and nothing else - a LAN-local
 * escape. `netlink.uc:400-416` verbatim.
 *
 * `rules()` drops them, and widening `rules()` instead would put netifd's own
 * `to <interface address> lookup <its table>` rules in front of a flush that
 * sweeps a band by priority, and that flush would take them off the router.
 */
export function destRules() {
	let all = allRules();

	if (all === null)
		return null;

	let out = [];

	for (let one in all) {
		if (length(one.cidr) || !length(one.dst) || one.table <= 0)
			continue;

		push(out, { pref: one.pref, dst: one.dst, table: one.table });
	}

	return out;
};

/** Whether netlink is usable at all. Asked once at start-up so a router where
 * the socket cannot be opened says so in one line rather than failing on every
 * rule for ever. */
export function usable() {
	return rules() !== null;
};

/**
 * The source payload. `src` carries its prefix length in the string - which is
 * how one field says both "this address" and "this network" - and
 * `FR_ACT_TO_TBL` is what `lookup <table>` means: without it the kernel is
 * being asked for a rule with no action, which it will not take.
 */
function payload(pref, cidr, table) {
	return {
		family: C.AF_INET,
		priority: pref,
		src: cidr,
		table: table,
		action: C.FR_ACT_TO_TBL
	};
}

/**
 * The same payload keyed on where a packet is GOING. Its own builder rather
 * than a flag on the one above, because a rule carrying both a source and a
 * destination is a third thing that nothing here wants and that a single
 * mistyped argument would silently produce (`netlink.uc:217-225`).
 *
 * `dst` carries the mask, and it is the caller's mask that is sent: a rule
 * written for `203.0.113.10/24` asks the kernel to match the whole /24, which
 * is what a LAN escape wants and what a reader expecting a host route would
 * get wrong. FRA_DST is a prefix selector, not an address.
 */
function destPayload(pref, dst, table) {
	return {
		family: C.AF_INET,
		priority: pref,
		dst: dst,
		table: table,
		action: C.FR_ACT_TO_TBL
	};
}

/**
 * One write, with the discipline around it. `label` is what a log line calls
 * it; the answer is the netlink complaint or the empty string, because
 * `apply()` needs the sentence and `write()` below drops it.
 *
 * ONE READ OF THE ONE-SHOT SOCKET, and that is the correction the shipped
 * `netlink.uc:173-176` order needed. There it was `failed()` then `reason()`,
 * two reads: on the road where `request` answers `false` the first returned
 * before reading and the log line named EEXIST, but on the road where it
 * answers `null` and the socket nevertheless holds a complaint - an ARGUMENT
 * error, `err_return(NLE_INVAL, NULL)` at `rtnl.c:3457-3464` with `err_return`
 * itself at `:100` - the first read consumed the text and the second said
 * "netlink gave no reason", so `apply()` answered -1 for a sentence it could
 * have translated. `complaint()` reads once and this returns what it read.
 */
function writeOnce(label, cmd, flags, message) {
	let compatibility = nativeStack();
	if (compatibility.rulesSafe === false) {
		err('cannot ' + label + ': ' + compatibility.ruleReason);
		return compatibility.ruleReason;
	}
	let answer;

	// Before the write, not after it. See the header.
	clearError();

	try {
		answer = mod.request(cmd, flags, message);
	}
	catch (e) {
		debug('cannot ' + label + ': ' + e);

		return 'the module raised: ' + e;
	}

	let text = complaint(answer);

	if (text != null) {
		debug('cannot ' + label + ': ' + text);

		return text;
	}

	return '';
}

/** The same write, as the plain true/false every caller of the four exports
 * below has ever wanted. `apply()` is the one caller that needs the sentence,
 * so the sentence is what `writeOnce` answers and this drops it. */
function write(label, cmd, flags, message) {
	return writeOnce(label, cmd, flags, message) == '';
}

/**
 * Add one rule. True when the router has it afterwards.
 *
 * `NLM_F_EXCL` rather than a replace: two rules at one priority is a state the
 * kernel allows and nothing here wants, and being told one already existed is
 * more useful than ending up with two.
 */
export function add(pref, cidr, table) {
	return write(sprintf('add rule pref %d from %s table %d', pref, cidr, table),
		C.RTM_NEWRULE, C.NLM_F_CREATE | C.NLM_F_EXCL, payload(pref, cidr, table));
};

/** Remove one rule - the same four fields the add used, because the kernel
 * matches a delete against what it is given: deleting by priority alone would
 * take away a rule somebody else happened to put at that number. */
export function remove(pref, cidr, table) {
	return write(sprintf('remove rule pref %d from %s table %d', pref, cidr, table),
		C.RTM_DELRULE, 0, payload(pref, cidr, table));
};

/**
 * Add a rule that matches on destination.
 *
 * What this exists for is one sentence: an address bound to a WAN must still
 * be able to reach the networks this router itself serves. A binding's rule
 * sends everything from that address to the WAN's table, and that table knows
 * only how to leave the building - so a bound machine could reach the internet
 * and not the machine on the next desk, and the traffic went out of the WAN
 * port addressed to a private network that would drop it.
 */
export function addDest(pref, dst, table) {
	return write(sprintf('add rule pref %d to %s table %d', pref, dst, table),
		C.RTM_NEWRULE, C.NLM_F_CREATE | C.NLM_F_EXCL, destPayload(pref, dst, table));
};

/** And take one away again. */
export function removeDest(pref, dst, table) {
	return write(sprintf('remove rule pref %d to %s table %d', pref, dst, table),
		C.RTM_DELRULE, 0, destPayload(pref, dst, table));
};

/** The key a rule is identified by everywhere in this file and in
 * `verifyPresent`'s caller: priority, source, destination, table. Both
 * selectors, because a rule matching on destination is a different rule from
 * one matching on source at the same priority. */
function keyOf(one) {
	return sprintf('%d|%s|%s|%d',
		(type(one.pref) == 'int') ? one.pref : 0,
		(type(one.cidr) == 'string') ? one.cidr : '',
		(type(one.dst) == 'string') ? one.dst : '',
		(type(one.table) == 'int') ? one.table : 0);
}

/**
 * Which of a set of rules the kernel is actually holding. `netlink.uc:310-336`.
 *
 * The write said it worked; this asks whether it is there. On a router
 * carrying a Bored Manager module older than 3.4.0, every rule written into
 * the one-to-one band is removed again a second or two later by that module's
 * own sweep, and from inside one pass that is indistinguishable from a socket
 * that never carried the message.
 *
 * ONE dump for the whole set rather than one per rule. `read:false` means the
 * dump itself failed, which is not evidence about any rule - the caller counts
 * nothing rather than reporting every write as lost.
 *
 * IT READS `allRules()`, NOT `rules()`, AND THAT IS A CORRECTION TO THE PORT.
 * `keyOf` carries the destination selector because a rule matching on
 * destination is a different rule; `rules()` drops every rule that carries no
 * SOURCE selector (`:316`, the `type(one.src) != 'string'` half of that
 * filter), so read through it this function was blind in both
 * directions at once. A rule written by `addDest()` - the LAN-local escape,
 * which has no source at all - was reported missing on every pass for ever,
 * and then EEXIST when the caller rewrote it; and a source rule was reported
 * present against a kernel rule that also carried a destination, which is a
 * different rule. `rules4().diff()` walks `allRules()` and answered both
 * correctly, so the two readers of one `keyOf` disagreed. They read the same
 * record shape now. The port's own key had three fields and no `dst`
 * (`netlink.uc:323`), which is why it never met this.
 */
export function verifyPresent(list) {
	let wanted = arrayOr(list);

	if (!length(wanted))
		return { read: true, present: [], missing: [] };

	let held = allRules();

	if (held === null)
		return { read: false, present: [], missing: [] };

	let seen = {};

	for (let one in held)
		seen[keyOf(one)] = true;

	let present = [];
	let missing = [];

	for (let one in wanted) {
		if (seen[keyOf(one)] === true)
			push(present, one);
		else
			push(missing, one);
	}

	return { read: true, present: present, missing: missing };
};

/**
 * A sort key with NO COMPARATOR, which is the rule §4.9 sets for every sort in
 * these four files.
 *
 * `sort(array)` with no second argument compares numerically when both sides
 * are numbers and by `strcmp` otherwise (`ucode-src/lib.c:1413-1437`,
 * `default_cmp`), so a zero-padded string orders by priority first and then by
 * selector, deterministically, without this file handing a closure to a C sort
 * whose stability contract it cannot read. Ten digits covers every `pref` the
 * kernel has (a u32).
 */
function sortKey(one) {
	return sprintf('%010d|%s|%s|%010d', one.pref, one.cidr, one.dst, one.table);
}

/**
 * `rules4() -> RuleSet` - the seam handle §4.9 specifies, over ONE dump.
 *
 * Every question below is answered off that one snapshot, which is the point:
 * a caller asking `count()`, `band()` and `diff()` in a pass pays for one
 * netlink round trip rather than three. It is a snapshot and not a view - a
 * rule written after this returns is not in it, and a caller that has written
 * something asks for a fresh handle, exactly as §4's third convention requires
 * of every read-back.
 *
 * Null when the dump failed, never an empty handle: see `rules()`.
 *
 * THE KEY IS NOT UNIQUE AND THE MAP MUST NOT PRETEND IT IS. `sortKey` reads
 * priority, both selectors and the table - and none of those is an identity:
 * the kernel takes two rules at one priority, and three rules at one priority
 * differing only in `fwmark` share a key exactly. A `byKey[k] = one` map keyed
 * on that silently kept the last of each group and repeated it for the rest,
 * so `all()` named a rule the router does not hold and hid one it does while
 * `count()` stayed right - which is the shape of a fault nothing downstream
 * can notice. Each key therefore holds a QUEUE, and the walk below `shift()`s
 * one record per repetition of the key. Equal keys come out in dump order, and
 * distinct keys are in exactly the order `sort` put them: nothing is added to
 * the key itself, because a suffix appended to a key that can be a prefix of
 * another key reorders the two.
 */
export function rules4() {
	let all = allRules();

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

	// One walk of the snapshot, four questions asked of it. Named before the
	// object literal rather than reached through `this`, for the reason
	// `api/rtnl_links.addrs4()` gives: a method that calls a sibling through
	// `this` depends on how the caller spelled the call.
	let where = function(pick) {
		let out = [];

		for (let one in inOrder) {
			if (pick(one))
				push(out, one);
		}

		return out;
	};

	return {
		/** Every rule, in the comparator-free order above. */
		all: function() {
			return inOrder;
		},

		count: function() {
			return length(inOrder);
		},

		/**
		 * One page. `filter` is an optional substring tested against the
		 * rule's two selectors and nothing else - a caller filtering on a
		 * table number asks `band()` or reads `all()`.
		 */
		page: function(offset, limit, filter) {
			let from = (type(offset) == 'int' && offset > 0) ? offset : 0;
			let want = (type(limit) == 'int' && limit > 0) ? limit : length(inOrder);
			let text = (type(filter) == 'string' && length(filter)) ? filter : null;
			let out = [];
			let seen = 0;

			for (let one in inOrder) {
				if (text != null && index(one.cidr, text) < 0 && index(one.dst, text) < 0)
					continue;

				seen++;

				if (seen <= from)
					continue;

				if (length(out) >= want)
					continue;

				push(out, one);
			}

			return { rows: out, offset: from, total: seen };
		},

		/**
		 * What is missing and what is extra, against a list of `keyOf` keys.
		 * The reconcile pass's one question, asked in one place: `missing` is
		 * what has to be written, `extra` is what nobody asked for.
		 *
		 * `lo`/`hi` ARE THE BAND `extra` IS LIMITED TO, AND OMITTING THEM IS
		 * DANGEROUS. Without them `extra` names every rule on the router that
		 * is not in `wantedKeys` - the kernel's own local/main/default
		 * entries at 0, 32766 and 32767 included, and every rule netifd put
		 * there - so a reconcile pass that fed an unbanded `extra` to a
		 * delete loop would take the router's routing off. §4.9 spells the
		 * call `diff(wantedKeys)` and says nothing about a band while the
		 * word "band" is what a reconcile pass means; the two extra arguments
		 * are additive, so the §4.9 spelling still compiles and still
		 * answers, and it answers router-wide. Reported as a finding against
		 * §4.9 rather than silently answering one of the two.
		 *
		 * `lo` and `hi` are read exactly as `band()` below reads them, because
		 * two spellings of a band in one file is how they drift: either one on
		 * its own is enough to band the answer, a missing `lo` is 0 and a
		 * missing `hi` is the top of a u32. So `diff(keys, 90000)` and
		 * `band(90000)` mean the same thing by the same rule.
		 *
		 * `missing` is never band-limited: a rule the caller wants and the
		 * router does not have is missing wherever its priority sits.
		 */
		diff: function(wantedKeys, lo, hi) {
			let banded = (type(lo) == 'int' || type(hi) == 'int');
			let low = (type(lo) == 'int') ? lo : 0;
			let high = (type(hi) == 'int') ? hi : 4294967295;
			let want = {};

			for (let k in arrayOr(wantedKeys))
				want[k] = true;

			let held = {};

			for (let one in inOrder)
				held[keyOf(one)] = true;

			let missing = [];
			let extra = [];

			for (let k in arrayOr(wantedKeys)) {
				if (held[k] !== true)
					push(missing, k);
			}

			for (let one in inOrder) {
				if (banded && (one.pref < low || one.pref > high))
					continue;

				let k = keyOf(one);

				if (want[k] !== true)
					push(extra, k);
			}

			return { missing: missing, extra: extra };
		},

		/** Every rule whose priority is in `[lo, hi]` - a band, the unit this
		 * package flushes and reconciles in. A missing or non-int `hi` is
		 * "from `lo` upwards", never the empty list a zero upper bound used to
		 * make of it: every sibling accessor falls back to a sentinel that
		 * cannot match, and a fallback that silently inverts the range is the
		 * one shape that answers nothing while looking answered. `pref` is a
		 * u32 on the wire (`FRA_PRIORITY` is `DT_U32`, `rtnl.c:1195`), so its
		 * ceiling is the top of one. */
		band: function(lo, hi) {
			let low = (type(lo) == 'int') ? lo : 0;
			let high = (type(hi) == 'int') ? hi : 4294967295;

			return where((one) => one.pref >= low && one.pref <= high);
		},

		/** Every rule at one priority. A list and not one rule, because two
		 * rules at one priority is a state the kernel allows. */
		find: function(pref) {
			let want = (type(pref) == 'int') ? pref : -1;

			return where((one) => one.pref == want);
		},

		/** Every rule selecting on this source CIDR. */
		bySrc: function(cidr) {
			let want = (type(cidr) == 'string') ? cidr : '';

			return where((one) => one.cidr == want);
		},

		/**
		 * THE SELECTOR-LESS RULE, which is the one shape a reader of `rules()`
		 * alone cannot see.
		 *
		 * netifd's `from all iif lo lookup <table>` and the kernel's own
		 * unnumbered entries carry no source and no destination, so both come
		 * back here with `cidr` and `dst` empty. "No selector" means those two
		 * and not "nothing readable": netifd's rule carries FRA_IFNAME
		 * (`netifd-src/system-linux.c:3653-3654`), which the module answers
		 * under `iif` (`rtnl.c:1200`) and `allRules()` keeps - so a caller who
		 * needs to tell the kernel's own bare rules from netifd's reads `iif`.
		 * §4.8/§4.9 say that rule has no readable selector over ucode rtnl;
		 * that is a design defect, reported rather than followed.
		 * A pass that flushed a band by
		 * priority and then reported "no rule at pref N" would be wrong about
		 * exactly those, and a pass that wrote one at a priority already
		 * carrying one would get EEXIST it could not explain. True when this
		 * priority already holds a bare rule for this table.
		 */
		hasBare: function(pref, table) {
			let wantPref = (type(pref) == 'int') ? pref : -1;
			let wantTable = (type(table) == 'int') ? table : -1;

			return length(where((one) => one.pref == wantPref && one.table == wantTable &&
				!length(one.cidr) && !length(one.dst))) > 0;
		}
	};
};

// The four sentences `strerror()` produces for the errors this package
// actually meets, mapped back to the number `apply()` is specified to answer.
// `uc_nl_error` builds the text and the module exports no errno at all
// (`rtnl.c:3358`, `:3311-3336`), so this is a translation and not a reading -
// see the header for what that costs under another locale.
//
// EINVAL is a kernel refusal like the other three and arrives the same way:
// `cb_error` runs `strerror(-err->error)` into "RTNETLINK answers: %s"
// (`rtnl.c:3358`), and a rule the kernel will not parse is what produces it.
// It is NOT the sentence an argument error leaves - that one is
// `nl_geterror(NLE_INVAL)` (`:3325-3327`), whose wording libnl-tiny owns and
// this tree does not vendor, so `apply()` still answers -1 for that road and
// the log line now at least carries the words.
const ERRNOS = [
	[ 'File exists', 17 ],
	[ 'No such file or directory', 2 ],
	[ 'No such process', 3 ],
	[ 'Invalid argument', 22 ]
];

/** `["add"|"del", "src"|"dst", pref, cidr, table]` and nothing else. An op
 * this file cannot read is not an op the kernel should be asked about. */
function opReadable(op) {
	return type(op) == 'array' && length(op) >= 5 &&
		(op[0] == 'add' || op[0] == 'del') &&
		(op[1] == 'src' || op[1] == 'dst') &&
		type(op[2]) == 'int' && type(op[3]) == 'string' && type(op[4]) == 'int';
}

/** 0 for a write the kernel took, the errno when the message names one this
 * file knows, -1 when netlink complained in words nothing here recognises. */
function errnoOf(ok, text) {
	if (ok)
		return 0;

	for (let pair in ERRNOS) {
		if (index(text, pair[0]) >= 0)
			return pair[1];
	}

	return -1;
}

/**
 * `apply(ops) -> errno[]` - the batch half of the seam, one answer per op in
 * the order they were given.
 *
 * An op is `["add"|"del", "src"|"dst", pref, cidr, table]`. A rule add carries
 * `NLM_F_CREATE|NLM_F_EXCL` and a delete carries no flags, which is what the
 * four exports above send one at a time; this is the same four writes with the
 * per-op answer a native backend can give cheaply. A MALFORMED OP IS NOT SENT:
 * it answers -1 without touching the socket, because an op this file cannot
 * read is not an op the kernel should be asked about.
 */
export function apply(ops) {
	let out = [];

	for (let op in arrayOr(ops)) {
		if (!opReadable(op)) {
			err('rtnl.apply refused an op it cannot read: ' + sprintf('%J', op));
			push(out, -1);

			continue;
		}

		let adding = (op[0] == 'add');
		let text = writeOnce(
			sprintf('%s rule pref %d %s %s table %d', op[0], op[2], op[1], op[3], op[4]),
			adding ? C.RTM_NEWRULE : C.RTM_DELRULE,
			adding ? (C.NLM_F_CREATE | C.NLM_F_EXCL) : 0,
			(op[1] == 'src') ? payload(op[2], op[3], op[4]) : destPayload(op[2], op[3], op[4]));

		push(out, errnoOf(text == '', text));
	}

	return out;
};
