// The version handshake, the two counters and this router's self-description:
// what `bm.agent info`, `bm.agent stats` and `bm.agent contract` decide.
//
// Ported from `bm/agent.uc:30-108` - the private `config()` and `rssKb()` and
// the exported `info()` and `stats()`. Everything below line 110 of that file
// is the ubus wrapper, and it is NOT here: `methods`, `method(args, fn)` and
// `text(value)` are a view (`packages/docs/layers.md#table:edges`, the
// `ctl -> view` pair absent at `#anchor:absent-pairs`), and T42 rewrites them against these
// functions. What that split buys is the thing `bm/agent.uc:3-7` already
// claimed and could not enforce from one file: there is one implementation of
// "what is this agent", not a ubus one and a `bmctl` one that drift until
// somebody notices they disagree about the router.
//
// WHAT THIS FILE IS NOT. It renders nothing, prints nothing and formats nothing
// for a particular caller - the borderline `packages/docs/layers.md#table:layers`
// draws for this layer. It also does not READ a feature descriptor, a schema
// stamp or a guard record: those are three other controllers, and `info()` is
// the one place their three answers are put in one reply.
//
// `reload()` re-reads `bm_agent`, refreshes the native handshake and re-arms
// the store's audit - `packages/docs/architecture.md`'s row for this verb,
// "re-reads `bm_agent`, `fast.refresh()`, re-arms the store's audit". It
// lands at T42, once both halves it touches exist: the store it re-arms
// (`bm/agent/ctl/iface_store.uc`, T41) and the verb itself, declared on
// `bm.agent` alongside `contract`, `readiness`, `dashboard` and the rest at
// the same task. `fast.refresh(null)`'s OWN answer is never returned - it
// carries the loaded module handle when the native path is available, and a
// bus reply is JSON, not a resource - so the reply's `native` key is a fresh
// `fast.report(null)` taken right after.
//
// THE 2.5.0 REPLY SHAPE IS AN INTERFACE AND STAYS FROZEN WITHIN IT.
// `packages/docs/contract/bm-agent.md#info` lists the twelve keys module
// 3.5.0 and LuCI 2.5.0 read today, names this very function as their
// controller (`#info`, `pending:bm.agent.ctl.info.info`), and
// `packages/ci/probes/contract/baseline_2_5_0.uc:81-84` pins three of them.
// None of those twelve is renamed, removed or given a new meaning here, ever -
// a 3.5.0 module that has never heard of T42 must read exactly what it read
// before. `interfaces` (T41) made it thirteen without breaking that promise,
// because a new key bumps `contractRev` and not `apiVersion` (§6a's policy 2);
// the eight T42 adds below are the same kind of addition, not an exception to
// it.
//
// THE EIGHT T42 ADDS, off `packages/docs/architecture.md`'s row for this
// file. Each is a fact some OTHER layer already keeps; this function's part is
// reading it once and putting it beside the thirteen above, never computing it
// itself:
//
//   `contractRev`   this router's published contractRev, and
//   `methods`       its method names sorted - both off the SAME generated
//                   table `bm.agent contract` answers,
//                   `bm.api.bm_tree.contract('bm.agent')`, read once per
//                   process and cached: that file is generated into the
//                   package at build time and cannot change under a daemon
//                   that is already running. Both are `null` on the one road
//                   that should not exist outside a broken build - the
//                   generated contract missing entirely.
//   `native`        `bm.api.fast.report(null)` - the same safe-to-wire shape
//                   `reload()` reports after a refresh, read here without one.
//   `limits`        `{pageMax, replyBudget, dumpMax}` - the two ceilings
//                   `bm/agent/ctl/metrics.uc` pages against (private consts
//                   there, so the numbers are literals here, named at the
//                   lines they come from) and the live dump ceiling off
//                   `bm.api.netifd.dumpMax(settings.dumpMax)` - the CALLER'S
//                   number, resolved off the section `config()` already
//                   fetched, so this key costs no cursor of its own. See
//                   `config()`'s docstring for why it did, briefly, and what
//                   closed it.
//   `backend`       `bm.api.rtnl.backend()` - whether this process is running
//                   the native accelerator or the ucode rtnl path.
//   `arch`          `bm.api.board.release().arch` - `DISTRIB_ARCH` out of
//                   `/etc/openwrt_release`, falling back to `OPENWRT_ARCH` out
//                   of `/etc/os-release` (`bm/api/board.uc:339-415`). The
//                   design text named `board.info()`, which is `system info`
//                   and carries no architecture at all; corrected here.
//   `guardPolicy`   `bm.api.guard.policy()` - the `auto`/`off` switch, and NOT
//                   the armed-guard record `guard` already carries above,
//                   which stays `bm.agent.ctl.guard`'s to answer. COSTS A
//                   SECOND uci CURSOR that could not be folded into
//                   `config()`'s - see the call site's own comment for why.
//   `featuresRead`  `true` when `features.list()` answered an array and
//                   `false` when it answered null - the "not read" fact the
//                   `unreadAsEmpty` fold below hides from the wire. It reuses
//                   the SAME read `features`/`provides` already made, so this
//                   key costs nothing extra.
//
// `interfaces` is not on this list: it arrived at T41 and is documented on its
// own, next.
//
// `interfaces` ARRIVED AT T41 and is the thirteenth key below. It is
// `{complete, auditing}` off `bm/agent/ctl/iface_store.uc` - whether the
// agent has read the whole interface list yet, and how far a sweep has got if
// it has not. It is on `info` rather than only on `interfaces` because a
// surface decides whether to TRUST a table before it asks for one, and
// because `info` is the call every surface already makes. Adding a reply key
// bumps `contractRev` and not `apiVersion` (§6a's policy 2), so a 3.5.0
// module that has never heard of it is unaffected: it reads the twelve keys
// it knows and ignores the thirteenth.
//
// `stats` KEEPS EXACTLY THREE KEYS: `{rssKb, uptime, served}`
// (`packages/docs/contract/bm-agent.md#stats`, controller named at `#stats`).
//
// EVERY `bm/<name>.uc:NN` BELOW NAMES A LINE OF THE 2.5.0 BODY, NOT OF WHAT IS
// AT THAT PATH NOW. `bm/agent.uc` and the other flat files this one was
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

import { API_VERSION, CONFIG_SCHEMA, RELEASE } from 'bm.version';
import { contract as treeContract } from 'bm.api.bm_tree';
import { snapshot as ifaceStore, rearm as ifaceRearm } from 'bm.agent.ctl.iface_store';
import { selfRss } from 'bm.api.proc';
import { getAll } from 'bm.api.uci';
import { isRefusal } from 'bm.lib.errors';
import { flag, number, text } from 'bm.lib.uci_values';
import { capabilities as featureCapabilities, list as featureList } from 'bm.agent.ctl.features';
import { schema as diskSchema } from 'bm.ctl.meta';
import { status as guardStatus } from 'bm.agent.ctl.guard';

// The eight T42 additions read one api door each, none of them owned by a
// controller this file already imports - see the header above for what each
// one is and is not.
import { report as fastReport, refresh as fastRefresh } from 'bm.api.fast';
import { dumpMax as netifdDumpMax } from 'bm.api.netifd';
import { backend as rtnlBackend } from 'bm.api.rtnl';
import { release as boardRelease } from 'bm.api.board';
import { policy as apiGuardPolicy } from 'bm.api.guard';
import { call as ubusCall } from 'bm.api.ubus';
import { err } from 'bm.lib.log';

/** The one UCI section this controller reads. `config agent 'main'`,
 * `packages/bm-agent/files/etc/config/bm_agent:6`. */
const PACKAGE = 'bm_agent';
const SECTION = 'main';

/** `bm/api/netifd.uc:314`'s own private `DUMP_MAX`, mirrored here because it
 * is not exported and `config()` needs the same code default `dumpMax(null)`
 * would fall back to - see `config()`'s docstring for why this file computes
 * that fallback itself instead of asking `dumpMax` to. */
const NETIFD_DUMP_MAX = 1160;

/**
 * Stamped WHEN THIS MODULE IS FIRST IMPORTED IN A PROCESS, which is not the
 * same instant at the two doors that reach it - `bm/agent.uc:22`, kept.
 *
 * In the daemon this module is imported by the start-up chain, so `STARTED` is
 * the daemon's start to within the time that chain takes and `uptime` means
 * what the key says: how long the service answering you has been up.
 *
 * IN `bmctl` IT MEANS ALMOST NOTHING. `bmctl` imports these functions directly
 * (`packages/bm-agent/files/usr/share/bm/bmctl.uc:13`) and runs for a few
 * milliseconds, so `bmctl info` prints an `uptime` of 0 next to the
 * `service: 'running'` it sets from a live bus connection (`bm/agent/view/cli.uc:201-205`).
 * That is a defect and it is NOT this file's to fix: the number is right at the
 * door the contract describes, and the CLI is T42's. `bmctl stats` already
 * knows the shape of the problem and refuses rather than lie about it
 * (`bm/agent/view/cli.uc:216-223` prints an error and returns 1 instead of
 * emitting a fake answer) - and then its own historical fallback in `bmctl.uc` (2.5.0) did
 * exactly that when the bus answers a non-object. Both are reported, neither is touched here.
 */
const STARTED = time();

/**
 * Requests this router SERVED, bumped from outside through `serve()` below.
 *
 * The counter must live here and it must be pushed into from outside, and the
 * direction is forced rather than chosen. `stats()` owes three keys including
 * this one, so the number cannot leave this file; the only thing that may bump
 * it is the ubus wrapper, which is a `view`; and `view -> ctl` is an allowed
 * import while `ctl -> view` is refused
 * (`packages/docs/layers.md#table:edges`, `#table:edges` against `#anchor:absent-pairs`). So the
 * value sits in the layer that answers for it and the view reaches in.
 *
 * A BUMP AND NOT A SETTER. `serve(n)` would put the arithmetic in the view and
 * let two views disagree about what they were counting; `serve()` keeps the one
 * increment in one place, so double-counting is a visible second call site
 * rather than a number nobody can account for. There is no reset: a counter
 * that can be put back is a counter two callers can disagree about, and a probe
 * asserts on the delta between two `stats()` calls instead.
 */
let served = 0;

// A FOLD, AND IT IS NOT FREE - the one place in this file where an honest
// `null` is turned into something that reads as a fact.
//
// `features.list()` and `features.provides()` answer `null` when
// `/usr/share/bm/features` would not open, which is the correct reading of
// `api/bm_tree.uc:295-302`: "Answering `[]` for a directory that would not open
// reports a router with no features at all, on a box that may have three".
// This function hides exactly that. After it, "this agent could not read what
// else is installed" and "nothing else is installed" are the same empty array,
// and the module branches on `provides` to decide whether to offer binding or
// PPPoE - so the fold can make a router with bm-wanbind on it look like a
// router without one.
//
// It is here anyway because `features` and `provides` are declared `array` in
// `packages/docs/contract/bm-agent.md#info` and
// `packages/ci/probes/contract/baseline_2_5_0.uc:84` asserts
// `length(info.features)`, which `length(null)` answers null for. A null
// escaping into the reply is a shape change to a shipped interface, and T37
// does not make one.
//
// T42 IS WHERE IT STOPS. That task rewrites the reply's door and moves the
// contract revision, which is where `info` can gain the key that says "not
// read" - the same way `dataSchema` below already says it.
function unreadAsEmpty(value) {
	return (type(value) == 'array') ? value : [];
}

/**
 * `{enabled, updateUrl, dumpMax}` off `/etc/config/bm_agent`. `bm/agent.uc:30-54`.
 *
 * ONE READ, NOT TWO, AND NO CURSOR OF OUR OWN. `bm/agent.uc:34-36` opened one
 * cursor and took both options off it. `api/uci.get` opens and drops a cursor
 * per option (`api/uci_cursor.uc:181-186`; the reason no cursor is ever held is
 * that file's own header at `:4-16`, "That is not tidiness, it is F06"), so two
 * `get`s here would be two cursor opens on a call the module polls, where the
 * legacy made one. `getAll` is the same one-cursor read the legacy did
 * (`api/uci.uc:215-217` -> `uci_cursor.readSection:223-251`), so parity is
 * kept rather than traded for a nicer-looking pair of lines. `api/uci.open` is
 * for `api/uci_text`'s export/import and is not wanted here.
 *
 * `dumpMax` IS HERE FOR THE SAME REASON, AND IT WAS NOT AT FIRST - a T42 gate
 * run found `info()` opening THREE cursors instead of one:
 * `bm.api.uci.get(pkg,sec,opt)` (what `limits.dumpMax` used to call through
 * `bm.api.netifd.dumpMax(null)`, and what `guardPolicy` still calls) is
 * `readOption` (`api/uci_cursor.uc:262-277`), and `readOption` is NOT the
 * lightweight single-field lookup its name suggests - it calls
 * `readSection(pkg,sec)` underneath (`:266`), which is `getAll` under another
 * name: its own `get_all(pkg,sec)` and its own conversion, discarding every
 * field but the one asked for. So each `.get()` a caller makes is a WHOLE
 * SECOND READ OF THIS SAME SECTION, not a cheaper one. `dumpMax(override)`
 * takes a caller-handed number ahead of its own uci read
 * (`bm/api/netifd.uc:376-399`) for exactly this reason, so the fix is to
 * resolve it HERE, off the section already in hand, with the identical rule
 * that function applies to its own argument (`number(x,0) >= 1`, else the
 * code default `NETIFD_DUMP_MAX` mirrors) - so `dumpMax(settings.dumpMax)`'s
 * own check always succeeds on the first branch and its internal `uci.get()`
 * is never reached. `guardPolicy` could not be folded in the same way and
 * still costs a second read - see `info()`'s own docstring for why.
 *
 * THE TRY/CATCH IS GONE AND IT IS NOT NEEDED. `bm/agent.uc:47-51` wrapped the
 * whole read so that "a router with no /etc/config/bm_agent at all still gets
 * an answer". Both roads it fenced are fenced one layer down now: `cursor()`
 * raising is caught in `api/uci_cursor.uc:191-199` and answered `null`, and a
 * `get_all` that raises is caught at `:238-248`. A package or section that is
 * simply not there never raised in the first place - `uci_cursor.uc:242-246`
 * cites `ucode-src/lib/uci.c:606-616` for it - and arrives as a plain `null`. A `try` here
 * would now catch only a bug inside `api/uci`, and swallowing one of those in
 * silence is the opposite of what this layer is for.
 *
 * A REFUSAL IS TRUTHY, so it is tested for by name. `getAll` refuses a package
 * or section name it will not build a call out of, and `{ok:false, …}` passes
 * `type(x) == 'object'` - the trap `api/uci_cursor.uc:60-64` states outright.
 * Both names here are literals so no refusal can actually arrive; the guard
 * costs one call and means an indexed object is always a section.
 */
function config() {
	let main = getAll(PACKAGE, SECTION);
	let section = (type(main) == 'object' && !isRefusal(main)) ? main : {};

	// THE `enabled` READING IS "TRUE UNLESS IT SAYS NO", AND THE DEFAULT IS ON.
	// `bm/agent.uc:41-42` is a NEGATIVE list - `!(enabled in ['0','no','off',
	// 'false'])` - so an absent option, an empty one and an unrecognised one
	// are all ENABLED. `bm.lib.uci_values.flag(value, true)` is that reading
	// with the default carried explicitly (`lib/uci_values.uc:136-149`).
	//
	// `api/uci.boolean` IS DELIBERATELY NOT USED HERE. It is `uciBoolean`
	// (`api/uci.uc:241-243` -> `lib/uci_values.uc:172-179`), the POSITIVE list:
	// true only for `1/true/yes/on/enabled`, and an absent option is FALSE.
	// Reading this option with it would invert the shipped default and report
	// the agent as disabled on every router whose `bm_agent` has no `enabled`
	// line - a hand-trimmed conffile, a section restored from an old snapshot -
	// after which the module stops driving the agent and falls back to SSH.
	// `lib/uci_values.uc:167-171` is the paragraph that says why there are two
	// of these and which question each answers; this is a value the caller may
	// have left out, not a capability of the router, so it is `flag`'s.
	//
	// `flag`'s NEGATIVE LIST HAS ONE MORE WORD THAN `bm/agent.uc:42` SPELLS.
	// `FALSEHOODS` is `['0','no','off','false','disabled']`
	// (`lib/uci_values.uc:32`), and `flag` trims and lower-cases before testing
	// (`:146-148`). So `option enabled 'disabled'`, `'FALSE'`, `'Off'` and
	// `' no '` move from true to false. Every one of those is a WIDENING in the
	// same direction - more spellings of "no" are believed - and never the
	// reverse; the shipped file says `'1'`
	// (`packages/bm-agent/files/etc/config/bm_agent:9`) and is unaffected. It is
	// also the exact failure `lib/uci_values.uc:122-127` records: a hand-edited
	// `'FALSE'` read as true by the copies that did not lower-case.
	//
	// UCI hands back strings and lists and nothing else
	// (`api/uci_cursor.uc:253-254`), so `flag`'s bool and int arms
	// (`lib/uci_values.uc:137-141`) are unreached from this call site, and its
	// `type() != 'string'` fallback (`:143-144`) is what an absent option and a
	// uci list both take.
	return {
		enabled: flag(section.enabled, true),

		// `bm/agent.uc:44-45` assigned the raw string. `text()` is the same
		// read plus a trim (`lib/uci_values.uc:46-48`), which is the tree's one
		// reading of a UCI string [B3]. The one difference: an
		// `option update_url ' https://… '` now answers the URL instead of the
		// URL with a space welded to the front, which `bm.update` would fetch
		// and fail on. A non-string - absent, or a uci list - answers `''`,
		// which is the same default `bm/agent.uc:31` sets.
		updateUrl: text(section.update_url),

		// T42's `limits.dumpMax`, resolved off THIS section rather than a
		// second read - see the docstring above for the whole reason. Whatever
		// this answers is always a usable override (an int >= 1), by
		// construction, never a value `bm.api.netifd.dumpMax` would reject.
		dumpMax: (number(section.dump_max, 0) >= 1) ? number(section.dump_max, 0) : NETIFD_DUMP_MAX
	};
}

/**
 * Resident set size in kilobytes, or -1 when /proc did not say.
 *
 * `-1` RATHER THAN 0, and that is the whole reason the function has a special
 * value at all - `bm/agent.uc:56-58`, kept word for word in intent: a caller
 * has to be able to tell "no memory used" from "nobody asked". It is `int` in
 * the contract and `packages/docs/contract/bm-agent.md#stats` documents the -1 by
 * name, so it is not free to become a null here.
 *
 * ONE PARSER NOW, AND IT IS THE API'S (O80, closed at T38). T37 ported
 * `bm/agent.uc:64`'s own `match(status, /VmRSS:[ \t]+([0-9]+)/)` into this
 * file and named the duplication in this comment rather than fixing it,
 * because the number `stats` reports must not move under a task that was
 * meant to move a file. It moves here instead, deliberately, and the whole of
 * what moves is the PARSE - `api/proc.selfRss()` (`api/proc.uc:721-730`)
 * anchors the field to the start of a line and demands the ` kB` the kernel
 * always writes. On a router the two answer the same number, which is why
 * this is safe to do at all; they disagree only on text `/proc` does not
 * produce, and there the api's answer is the right one:
 *
 *   a `VmRSS:` line with no ` kB`   was the number, is -1. Not a /proc line.
 *   an earlier line whose VALUE     was that value, is the real field. The
 *   contains `VmRSS:`               legacy pattern was unanchored, so the
 *                                   first text CONTAINING it won - and a
 *                                   field whose value mentioned it would have
 *                                   been reported as this daemon's memory use.
 *
 * THE -1 IS THIS FILE'S AND STAYS THIS FILE'S. `selfRss()` answers `null` for
 * "not read", which is the api layer's rule
 * (`packages/docs/layers.md#anchor:api-answers`); `stats.rssKb` is an int on
 * the wire that LuCI renders and the baseline pins, so the fold to -1 happens
 * HERE, at the controller, where a wire shape is allowed to be older than the
 * layer under it. That is the whole division: the api says what it read, the
 * controller says what the reply promised.
 *
 * The read reaches `/proc` through `api/proc`, which reaches it through
 * `api/fs.procSelfStatus()` (`api/fs.uc:376-378`) - a `ctl` file may not
 * import a C module at all, and the api road is also the one a probe can seed
 * (`packages/ci/probes/contract/baseline_2_5_0.uc:72`).
 */
function rssKb() {
	let kb = selfRss();

	return (type(kb) == 'int') ? kb : -1;
}

/**
 * Count one served request. The ubus wrapper calls this and nothing else does.
 *
 * `bm/agent.uc:24-27` is the reason it exists: the counter is bumped by the
 * wrapper only, because "a caller that reaches the functions below directly -
 * bmctl, another module in this package - is not a request the router served,
 * and counting it would make `stats` answer a different question depending on
 * who asked". `info()` and `stats()` below therefore do NOT call this, and
 * neither may any other controller.
 *
 * THE WIRING IS DONE, AND THIS PARAGRAPH USED TO SAY OTHERWISE. It read
 * "UNTIL T42 REWIRES IT, `stats().served` READS 0. The bump lives in
 * `bm/agent.uc:131` today, against a `let served` private to that file" -
 * written while `bm/agent.uc` was still the 2.5.0 file, and false by the time
 * the same task finished with it: that file's `method()` wrapper calls
 * `serve()` (`bm/agent.uc:71`), the private counter is gone, and `:131` is
 * `arm({` inside `guard_arm`. Corrected rather than deleted, because a reader
 * who believed it would go hunting a "busy router says it has served nothing"
 * bug that does not exist, and a T42 owner would delete a wiring step that is
 * already done.
 *
 * Answers the new total, so a caller may log or assert on it without a second
 * call into `stats()`.
 */
export function serve() {
	served++;

	return served;
};

/** The two fields §5.2's `info` row asks for, off the interface store and
 * nothing else. A separate function so the reply above stays a list of facts
 * rather than a list of facts with one shape built inside it. */
function interfacesRead() {
	let held = ifaceStore();

	return { complete: held.complete, auditing: held.auditing };
}

// -------------------------------------------------------- the eight T42 adds
//
// Grouped together and separately from `interfacesRead()` above: that one
// reads THIS process's own store, while everything below reads something that
// cannot change under a daemon that is already running - the generated
// contract file, the native handshake, the rtnl backend, the board's own
// report of itself, the guard policy switch - so each is its own tiny
// function rather than eight more lines inside `info()` that would be
// indistinguishable from one another a year from now.

/**
 * This router's own generated contract, cached for the life of the process.
 *
 * READ ONCE, NOT ONCE PER CALL. `bm.api.bm_tree.contract('bm.agent')` is a
 * file read every time it is asked, and the file it reads is generated into
 * the package at build time (`scripts/gen-contract.mjs`) - it cannot change
 * while this daemon is running, so a second read of it on every `info()` poll
 * would cost a file open for an answer that was already known. `null` is
 * cached too, on purpose: a build that ships with no contract for its own
 * object does not get a different answer by asking again.
 *
 * A REFUSAL READS AS `null` HERE, not as the slug it actually is. The only
 * road to one is a malformed object name (`api/bm_tree.uc:211-214`'s
 * pattern), and `'bm.agent'` is a literal that always matches it - so the
 * check below is a fence against a future edit that makes the name a
 * variable, not against anything this call can produce today.
 */
let contractRead = false;
let contractHeld = null;

function selfContract() {
	if (!contractRead) {
		let got = treeContract('bm.agent');

		contractHeld = (type(got) == 'object' && !isRefusal(got)) ? got : null;
		contractRead = true;
	}

	return contractHeld;
}

/** `contractRev` off that same contract, or null when it would not read.
 * Checked by type rather than trusted, because a hand-edited contract file
 * missing the field is a broken build and not a call that should raise into a
 * bus reply. */
function contractRevOf(described) {
	return (type(described) == 'object' && type(described.contractRev) == 'int')
		? described.contractRev
		: null;
}

/** That same contract's method names, sorted - `sort()` on a fresh array
 * `keys()` already hands back, so nothing here reorders a value a caller
 * might be holding elsewhere. */
function methodNames(described) {
	return (type(described) == 'object' && type(described.methods) == 'object')
		? sort(keys(described.methods))
		: null;
}

/**
 * §5.2's `arch` key, off `bm.api.board.release()` - `DISTRIB_ARCH` out of
 * `/etc/openwrt_release`, or `OPENWRT_ARCH` out of `/etc/os-release` when the
 * first file names neither a version nor an architecture
 * (`bm/api/board.uc:339-415`, `releaseFrom(...'ARCH'...)`). The design text
 * named `board.info()` for this key; that function is `ubus call system info`
 * and carries no architecture field at all, so this reads `release()` instead.
 *
 * `released.arch` IS CARRIED EXACTLY, null included - `release()` already
 * answers `arch:null` for a router whose files name a version or a target but
 * no architecture, and `release()` ITSELF answers null when neither file
 * could be read at all. Both roads are one line here because `released.arch`
 * on a `null` reaches nothing (`type(released) != 'object'`) and answers null
 * the same way.
 */
function archOf(released) {
	return (type(released) == 'object') ? released.arch : null;
}

/**
 * The version handshake, and the whole of what the module needs to decide
 * whether to drive this router through the agent or fall back to SSH.
 * `bm/agent.uc:68-100`. Every key here is a fact read once off another
 * controller and placed beside the rest; the file header above names each of
 * the eight T42 adds and why `info`, rather than a method of its own, is
 * where each one lands.
 */
export function info() {
	let settings = config();

	let installed = featureList();

	// Read once here and handed to both of the functions that need it, rather
	// than each calling `selfContract()` itself - the cache makes a second call
	// free, but a reader should not have to know that to see it costs nothing
	// extra.
	let selfDescribed = selfContract();

	return {
		name: 'bm-agent',
		release: RELEASE,
		// The number the module compares against its own. A mismatch is a
		// fallback, never a failure: an agent from the future and an app from
		// the past both have to leave the router working.
		apiVersion: API_VERSION,
		// Two schema numbers because they can disagree, and the disagreement is
		// the interesting part: `schema` is what this build understands and
		// `dataSchema` is what is actually on the disk. Equal is the normal
		// case; data ahead of the build is a downgrade the service refuses to
		// start on; data behind is a migration that has not run yet.
		schema: CONFIG_SCHEMA,
		// AND THIS NULL IS NOT FOLDED. `meta.schema()` answers null for a
		// router that has never been stamped, the reply carries it as null, and
		// `packages/ci/probes/contract/baseline_2_5_0.uc:83` asserts exactly
		// that. It is the proof that this reply CAN carry "not read" - so the
		// `features` fold above is a contract-table question and not a shape
		// limitation.
		dataSchema: diskSchema(),
		started: STARTED,
		uptime: time() - STARTED,
		enabled: settings.enabled,
		updateUrl: settings.updateUrl,
		// What else is installed, read off the disk on every call so that a
		// package unpacked five seconds ago is not reported as absent. Both go
		// through the fold: see `unreadAsEmpty` above for what that hides and
		// when it stops.
		// ONE DIRECTORY WALK FOR BOTH KEYS. `features.provides()` reads
		// `/usr/share/bm/features` itself, so asking for both here listed it
		// twice per reply and, on a router whose directory will not open,
		// wrote the api layer's `err` line twice for one fault - on a call the
		// app and LuCI both poll. `features.capabilities(list)` is the same
		// fold over a list this function already holds.
		// `packages/ci/probes/agent/ctl_info.uc` counts the lines.
		features: unreadAsEmpty(installed),
		provides: unreadAsEmpty(featureCapabilities(installed)),
		// One small file read, and it saves the module a second call on every
		// poll: whether to show a countdown banner is something every surface
		// needs to know and nothing else here answers.
		guard: guardStatus(),
		// HOW MUCH OF THE ROUTER THE AGENT HAS ACTUALLY READ [F16]. `complete`
		// is false until one whole dump or one clean audit sweep has landed,
		// and `auditing` is `{done, total}` while a sweep is in progress and
		// null once it is not. A surface reads this before it renders a table
		// off `interfaces` or a count off `dashboard`: both of those carry
		// `read:false` themselves, and this is the same fact where a caller
		// can see it without asking for a page of rows first.
		//
		// NO STATE IS READ OR STARTED HERE. `snapshot()` is a read of what the
		// store already holds; `info` does not fill it, subscribe to anything
		// or arm a timer, and on a router where the daemon never started the
		// two fields are `false` and `null` - which is the honest answer and
		// not an error.
		interfaces: interfacesRead(),

		// THE EIGHT T42 ADDS - each a fact some other layer already keeps; see
		// this file's header for what each one is and is not.
		contractRev: contractRevOf(selfDescribed),
		methods: methodNames(selfDescribed),
		native: fastReport(null),
		limits: {
			// 500 and 524288 are `bm/agent/ctl/metrics.uc:109`'s `PAGE.max` and
			// `:112`'s `REPLY_BUDGET` - both private consts there, so the
			// numbers are literals here rather than an import that does not
			// exist.
			pageMax: 500,
			replyBudget: 524288,
			// `settings.dumpMax`, NOT `netifdDumpMax(null)` - see `config()`'s
			// own docstring for why calling it with `null` here cost a second
			// uci cursor on every `info()`, and why handing over the section's
			// own value (already resolved the way `dumpMax` resolves its own
			// argument) costs nothing extra.
			dumpMax: netifdDumpMax(settings.dumpMax)
		},
		backend: rtnlBackend(),
		arch: archOf(boardRelease()),
		// guardPolicy COSTS A SECOND uci CURSOR, KNOWINGLY. `bm.api.guard.
		// policy()` has no pure interpreter this file could hand a raw value
		// to - `auto`/`off` is decided by a one-line expression PRIVATE to
		// that function (`bm/api/guard.uc:172-176`), not an export - and
		// `bm/api/guard.uc` is not this work package's file to add one to.
		// Duplicating that one line here would be a second copy of a policy
		// this tree keeps in exactly one place on purpose, which is worse
		// than the read it would save. So `info()` opens TWO cursors, not
		// one: `config()`'s `getAll` (this section, `dumpMax` folded into it)
		// and this call's own `uci.get('bm_agent','main','guard')` - both
		// against the same section, which is why the count is two and not
		// three, but it is not the one T37 originally promised.
		guardPolicy: apiGuardPolicy(),
		featuresRead: type(installed) == 'array'
	};
};

/** `bm/agent.uc:102-108`, unchanged in shape. `uptime` is the same number
 * `info` carries and means the same thing at each door - see `STARTED`. */
export function stats() {
	return {
		rssKb: rssKb(),
		uptime: time() - STARTED,
		served: served
	};
};

/**
 * Re-reads `bm_agent`, refreshes the native handshake and re-arms the store's
 * audit - `reload`, off §5.2's row for this file. See this file's header for
 * why it could not land before T42 and why `fast.refresh(null)`'s own answer
 * is never the one returned.
 *
 * `config()` IS CALLED AGAIN RATHER THAN TRUSTED FROM `info()`'S LAST READ,
 * because the whole point of this verb is "read the section again, in case an
 * operator just edited it" - a cached `settings` here would make `reload`
 * answer the same enabled/updateUrl pair it always did, which is the one
 * outcome a verb with this name must not have.
 */
export function reload() {
	let settings = config();

	fastRefresh(null);

	return {
		ok: true,
		enabled: settings.enabled,
		updateUrl: settings.updateUrl,
		native: fastReport(null),
		audit: ifaceRearm()
	};
};

/**
 * The running daemon's own answer to `info` or `stats`, off the real bus -
 * for `bmctl` (O82), which otherwise has no way to tell "the daemon answered
 * this" from "these functions answered it inside my own short-lived process"
 * (see `STARTED`'s own paragraph above for what that second reading is
 * worth).
 *
 * ONLY THOSE TWO NAMES. `bmctl` reads exactly `info` and `stats` off the live
 * daemon; anything else is a mistake at the call site and is refused rather
 * than forwarded, so a typo does not turn into a two-second wait on a bus
 * call nobody meant to make.
 *
 * `answer.data` ONLY WHEN THE CALL ACTUALLY ANSWERED AN OBJECT. `bm.api.ubus.
 * call` answers `{ok:false,...}` for no daemon, a timeout or a bus error, and
 * `null` here is what tells `bmctl info` to print `service: 'stopped'` rather
 * than a guess built from nothing running.
 */
export function live(method) {
	if (method != 'info' && method != 'stats') {
		err('info.live refused: ' + sprintf('%J', method) + ' is neither info nor stats - only those two names are read off the live daemon');

		return null;
	}

	let answer = ubusCall('bm.agent', method, {}, { timeoutSec: 2 });

	return (type(answer) == 'object' && answer.ok === true && type(answer.data) == 'object')
		? answer.data
		: null;
};

/**
 * The generated self-description of one ubus object, for the app and for
 * `bmctl contract` - `packages/docs/architecture.md`, "the JSON from
 * `/usr/share/bm/contract`".
 *
 * ONE LINE, AND THE THREE ANSWERS ARE HANDED THROUGH UNCHANGED. That is the
 * decision, not an omission:
 *
 *   an object   the contract this router carries for that name.
 *   a REFUSAL   `{ok:false, reason:'bad-object-name', object}` for a name
 *               outside `api/bm_tree.uc:211-214`'s pattern. The argument
 *               reaches this from a bus call, so `bm/../../etc/passwd` is the
 *               shape it exists for (`api/bm_tree.uc:422-427`), and it is
 *               already a `bm.lib.errors` refusal with a slug - the shape every
 *               other controller hands up. Respelling it here would make two
 *               spellings of one refusal and lose the `object` key a view needs
 *               to say anything useful.
 *   `null`      a well-formed name with no file: an object this router does not
 *               carry. `api/bm_tree.uc:429` says so and does not log it.
 *
 * `null` MUST NOT BECOME `{}`. An empty object is a contract that was read and
 * says nothing, which is a different sentence from "this router does not carry
 * that object" - and it is the sentence a caller would then render as a
 * feature with no methods.
 *
 * ONE NARROWING WAS CONSIDERED AND REFUSED: rejecting a parsed value that is
 * not an object. `api/fs.readJson` hands back whatever parsed
 * (`api/fs.uc:194-211`), so a file holding `[1,2]` would travel. It cannot
 * happen from anything this tree does - the directory is generated into the
 * package and checked in, and nothing else may write it
 * (`api/bm_tree.uc:141-158`) - and a guard here would have to invent a fourth
 * answer for a file this layer does not own. If a view needs the reply to be an
 * object it says so at the door, where a ubus reply's shape is decided.
 *
 * There is no "all contracts" road, deliberately: `contract(null)` is refused
 * `bad-object-name` like any other non-name, and `api/bm_tree` has no lister
 * for that directory. Enumerating it is a different verb and nobody has asked
 * for one.
 */
export function contract(object) {
	return treeContract(object);
};
