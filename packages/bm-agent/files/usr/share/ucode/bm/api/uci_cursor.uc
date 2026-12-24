// One fresh cursor, one C call, thrown away. §4.5's first row, and the half of
// §4.5 that touches `ucode-mod-uci` at all.
//
// EVERY FUNCTION HERE OPENS ITS OWN CURSOR AND DROPS IT, and no cursor is ever
// kept at module scope. That is not tidiness, it is F06. `cursor()` is
// documented as "a context for interacting with uci configuration files. It's
// purpose is to cache and hold changes made to loaded configuration states"
// (`ucode-src/lib/uci.c:137-139`), and every read on it says so again in one
// sentence: "the given configuration is implicitly loaded into the cursor if
// not already present" (`:654-655`, `:701-702`, `:746-747`, `:970-971`).
// IF NOT ALREADY PRESENT is the bug: a cursor that read `network` an hour ago
// still answers from the copy it took then, and the only thing that discards
// it is `load()`, whose own documentation names the failure - "a potentially
// loaded **stale** configuration is discarded and reloaded from the file
// system" (`:397-401`). A daemon holding one cursor therefore reads a router
// that has stopped changing.
//
// THE C IS IN THIS TREE, not only the doc-comments. `uc_uci_foreach` walks
// `(*c)->root` for a package the cursor already holds and calls `uci_load`
// ONLY when that walk found nothing (`:1961-1969`), and `changes_to_uval` does
// the same (`:1790-1800`). Reuse is the code path, not an inference.
//
// **The design cites `uci.c:509-514, 606-616` for that.** `:508-515` is the
// `lookup_ptr` helper, which only routes `@type[n]` syntax to
// `lookup_extended` and otherwise calls libuci's own `uci_lookup_ptr`; `:606-616`
// is `uc_uci_get_any` filling in a `struct uci_ptr`. Neither line says
// anything about reuse; `:1961-1969` and `:1790-1800` do, and are what this
// file cites instead. `foreach`'s own doc-comment at `:1909` is cited by
// neither: it says "The requested configuration is implicitly loaded into the
// cursor" and DROPS the "if not already present" half, which is the whole
// load-bearing clause. Reported, not silently followed.
//
// A CURSOR IS A `resource`, NOT AN `object`. `ucv_resource_create(vm,
// "uci.cursor", c)` (`uci.c:248`) and `type()` answers `ucv_typename`'s
// `"resource"` for it (`ucode-src/lib.c:1345-1346` falls through to
// `ucode-src/types.c:67`). So `type(cur) == 'object'` is FALSE on a router and
// TRUE against `packages/ci/fakes/uci.uc`, whose cursor is a plain object: a
// guard written that way is green in every probe in this repository and
// refuses every cursor on the hardware. The guard below is on the METHOD -
// `type(cur.get_all) == 'function'`, which a resource answers through its
// prototype (`types.c:1466-1468`) and an object answers directly.
//
// WHAT EVERY FUNCTION HERE ANSWERS, in the three shapes and no fourth,
// `packages/docs/layers.md#anchor:api-answers` fixes:
//
//   a value    the call was made and uci answered.
//   a refusal  `{ok:false, reason}` from `bm/lib/errors.uc:65`, recognised by
//              `isRefusal` (`:102`). THIS FILE DECLINED TO ASK: a package name
//              that is not `^[a-z_]+$`, a section name that is not a non-empty
//              string, a `walk` with no callback. Logged as well as returned,
//              and NEVER `null`.
//   `null`     uci did not answer: no cursor, a package that would not load,
//              a section that is not there. Logged when it is an ERROR (a
//              cursor that would not open, a `get_all` or a `foreach` that
//              RAISED - neither of which is how uci reports a thing that is not
//              there, `uci.c:606-616`) and NOT logged when it is an ABSENCE -
//              an option that is not set is not a failure, and a log line
//              saying so hides the real ones.
//
// THE TRAP THE THIRD SHAPE SETS FOR ITS CALLERS, said here because it is the
// one that bites: `null` is falsy and A REFUSAL IS TRUTHY. `if (!readSection(…))`
// and `readOption(…) ?? fallback` both take the wrong branch on a refusal, so a
// caller that means "absent" tests `=== null` and one that means "refused" asks
// `isRefusal`.

import * as uci from 'uci';
import { err } from 'bm.lib.log';
import { isRefusal, refusal } from 'bm.lib.errors';
import { matchText as match } from 'bm.lib.pattern';

let mod = uci;

// §4.5's trap line. Not a section name and not an option name: this is the
// basename of a file under /etc/config, and the six this tree ever names are
// `network`, `firewall`, `dhcp`, `bm_agent`, `bm_pppoe`, `bm_wanbind`.
const PACKAGE = /^[a-z_]+$/;

/** Where `cursor()` looks when it is given no directory: "@param {string}
 * [config_dir=/etc/config]" (`uci.c:151`). §4.5's cache watches the file at
 * this path. */
export const CONFIG_DIR = '/etc/config';

/**
 * AND THE SECOND DIRECTORY THE CACHE DOES NOT WATCH. `cursor()` with no
 * arguments reads TWO config directories: "[config2_dir=/var/run/uci] - The
 * directory to keep override config files in. Files are in the same format as
 * in config_dir, but can individually override ones from that directory"
 * (`uci.c:164-168`); procd's `reload_config` enumerates it FIRST
 * (`openwrt-src/package/system/procd/files/reload_config:4`). Left ENABLED
 * rather than emptied as `uci.c:168-169` allows, because disabling it would make
 * this api read a different router from netifd, procd and the `uci` cli. The
 * cost is the cache's: an override here moves what every cursor answers
 * without moving `/etc/config/<pkg>`, so `TTL` is the only bound - a row of
 * `api/uci.uc`'s matrix, and why `snapshot()` reads an override-only package
 * uncached instead of refusing it.
 */
export const OVERRIDE_DIR = '/var/run/uci';

/**
 * A refusal this file decided on: an argument it will not take.
 *
 * Logged AND returned, because a caller that ignores the value is the caller a
 * refusal most needs to reach - and built by `bm/lib/errors.refusal` rather
 * than spelled `{ok:false, …}` here, so there is one shape and `isRefusal`
 * knows it.
 */
function refuse(why) {
	err('uci_cursor refused: ' + why);

	return refusal(why);
}

/**
 * A `null` that means AN ERROR rather than an absence, said once in `logread`.
 *
 * The absences - a section that is not there, an option nobody set, a package
 * this router does not have - answer `null` directly and log nothing: they are
 * not failures, and a line for each would bury the ones that are.
 */
function unread(why) {
	err('uci_cursor: ' + why);

	return null;
}

/** Whether this could be the uci module: an object with a `cursor()`. Split
 * out of `attach` so `api/uci.attach` can ASK before it swaps anything - both
 * halves have to agree before either is installed, and a predicate is the only
 * way to say that without duplicating this shape in a second file. */
export function usable(candidate) {
	return (type(candidate) == 'object' && type(candidate.cursor) == 'function');
};

/** The uci module, or the fake. Refused unless it can actually make a cursor,
 * for `api/fs.attach`'s reason: a mis-attach that cleared `mod` would put a
 * probe back onto the real /etc/config without saying so. */
export function attach(deps) {
	if (type(deps) != 'object' || !usable(deps.uci)) {
		err('uci.attach refused: a uci is an object with a cursor() function');

		return false;
	}

	mod = deps.uci;

	return true;
};

/** Whether this names a package this file will build a path or a call out of. */
export function nameOk(pkg) {
	return (type(pkg) == 'string' && match(pkg, PACKAGE)) ? true : false;
};

/** The file the cache watches, or null for a name that may not have one.
 *
 * LEFT AS A NULL ON PURPOSE, and it is the one answer in this file that does
 * not follow the header. This builds a string; it asks uci nothing, so there is
 * no call for it to decline, and `nameOk` above is the predicate that already
 * answers "would this name have a path". Its one live caller asks that first
 * (`api/uci.uc:147`) before three `pathOf` calls (`:150`, `:162`, `:163`), and a refusal object here would be handed
 * straight to `api/fs.stat` in place of a path. Flagged rather than changed
 * [open item]. */
export function pathOf(pkg) {
	return nameOk(pkg) ? (CONFIG_DIR + '/' + pkg) : null;
};

/**
 * A cursor, or `null` - and `null` here is always an ERROR, never an absence,
 * so every road to it is logged.
 *
 * There is no refusal: `opts` is optional and an `opts` this cannot read is a
 * default rather than a fault, which is why a malformed `strict` changes
 * nothing instead of being declined.
 *
 * `opts.strict` maps to `UCI_FLAG_STRICT` through the `flag_spec` table at
 * `uci.c:225-226`; it is passed ONLY when the caller spelled it, because
 * strict parsing is "enabled by default" (`uci.c:127`) and an `open()` that
 * always sent `{strict:false}` would quietly turn it off for the whole tree.
 * The three directory arguments are left at their documented defaults
 * (`:151`, `:156`).
 *
 * THE LOG IS HERE AND NOT IN ITS CALLERS. Every read and every write in §4.5
 * opens its own cursor, so one line said once at the door beats the same line
 * written seven times - and the callers that add a sentence of their own
 * (`api/uci_commit.commit` names the package it did not write) add it on top
 * rather than instead.
 */
export function open(opts) {
	let cur = null;
	let raised = null;

	try {
		cur = (type(opts) == 'object' && type(opts.strict) == 'bool')
			? mod.cursor(null, null, null, { strict: opts.strict })
			: mod.cursor();
	}
	catch (e) {
		cur = null;
		raised = e;
	}

	if (cur == null)
		return unread('/etc/config could not be opened' +
			((raised !== null) ? ': ' + raised : ' - cursor() answered nothing'));

	if (type(cur.get_all) != 'function')
		return unread('cursor() answered something with no get_all(), so it is not a uci cursor');

	return cur;
};

/**
 * One section, whole, through a cursor nothing else has touched - §4's third
 * convention spells this "a read-back uses a fresh cursor, never a cached
 * one". `get_all(pkg, sec)` is `section_to_uval(vm, ptr.s, -1)` (`uci.c:623`),
 * so a section read this way carries `.name`/`.type`/`.anonymous` and NO
 * `.index`: only the whole-package form numbers them (`:578`).
 *
 * The section, a REFUSAL for a name this file will not build a call out of, or
 * `null` for a section uci did not answer for - which is "it is not there" and
 * is not logged. The two used to be one `null`, which left a caller unable to
 * tell a typo in its own argument from a section a router genuinely lacks.
 */
export function readSection(pkg, sec) {
	if (!nameOk(pkg))
		return refuse('readSection: a package name is ^[a-z_]+$, not ' + sprintf('%J', pkg));

	if (type(sec) != 'string' || !length(sec))
		return refuse('readSection: a section name is a non-empty string - lan, @dnsmasq[0], cfg01e63b - not ' + sprintf('%J', sec));

	// `open()` has already said so in `logread`; a second line here would say
	// nothing this one does not.
	let cur = open();
	if (cur === null)
		return null;

	let one = null;

	try {
		one = cur.get_all(pkg, sec);
	}
	catch (e) {
		// A SECTION THAT IS NOT THERE DOES NOT RAISE. `uc_uci_get_any` fills a
		// `struct uci_ptr` and `err_return`s a plain null for a lookup that
		// found nothing (`uci.c:606-616`), so a raise on this line is not the
		// absence the null below means - it is an error, and it was swallowed
		// without a word until now.
		return unread('readSection(' + pkg + '.' + sec + ') raised: ' + e);
	}

	return (type(one) == 'object') ? one : null;
};

/** One option. A string, an array for a uci list (`option_to_uval`,
 * `uci.c:517-540`), a REFUSAL for an argument this will not take, or null -
 * never `''`, which is what the file holds when somebody wrote an empty option
 * and is not what "absent" means here.
 *
 * `readSection`'s refusal is HANDED ON rather than folded into `null`: a bad
 * package name refused one line down is still a bad package name here, and
 * `exists()` on a refusal object would quietly answer false and call it
 * "absent". */
export function readOption(pkg, sec, opt) {
	if (type(opt) != 'string' || !length(opt))
		return refuse('readOption: an option name is a non-empty string - proto, ifname - not ' + sprintf('%J', opt));

	let one = readSection(pkg, sec);

	if (isRefusal(one))
		return one;

	if (one === null || !exists(one, opt))
		return null;

	let value = one[opt];

	return (type(value) == 'string' || type(value) == 'array') ? value : null;
};

/** The whole package in one C pass - `get_all(pkg)` is `package_to_uval`,
 * which numbers every section `i++` in file order and hangs it on `.index`
 * (`uci.c:567-581`, the add at `:556`). `{}` is a package with no sections;
 * a REFUSAL is a name this will not build a call out of; null is a package that
 * would not load.
 *
 * THAT LAST NULL IS NOT LOGGED, and the reason is that it is usually an
 * absence: `bm_pppoe` does not exist until the first pool is created, and
 * `api/uci.snapshot` turns this null into `{read:false, reason}` for its own
 * caller either way. A router whose `/etc/config/<pkg>` is there and unreadable
 * is the same null and gets no line - the one case in this file where the two
 * cannot be told apart from inside [open item]. */
export function readPackage(pkg) {
	if (!nameOk(pkg))
		return refuse('readPackage: a package name is ^[a-z_]+$, not ' + sprintf('%J', pkg));

	let cur = open();
	if (cur === null)
		return null;

	let all = null;

	try {
		all = cur.get_all(pkg);
	}
	catch (e) {
		// A package that is not on this router answers null out of the same
		// `err_return` `readSection` cites, so a raise here is an error rather
		// than the absence the null below is left silent for.
		return unread('readPackage(' + pkg + ') raised: ' + e);
	}

	return (type(all) == 'object') ? all : null;
};

/**
 * Every section of ONE type, converted and nothing else [K3].
 *
 * `uc_uci_foreach` skips a section of another type BEFORE it builds anything
 * (`uci.c:1976-1977`, the type test and its `continue`, three lines above the
 * only `section_to_uval` call at `:1980`), so this reads a package of ten thousand
 * `direct` sections without converting one of them - which is the whole
 * difference between `bm.status config` costing a page of C and costing a
 * second. The `.index` each converted section carries is `i - 1`, the counter
 * that walked EVERY section, so a filtered walk still reports true file
 * position.
 *
 * `true` IS "THE WALK HAPPENED", not "something matched": a package that loaded
 * and holds no section of this type is a walk that happened, and its caller's
 * answer is the empty list. A refusal is an argument this file will not build a
 * call out of; `null` is uci declining to answer at all.
 *
 * AND `foreach`'s OWN ANSWER IS READ NOW, WHICH IT WAS NOT. `uc_uci_foreach`
 * ends `err_return((*c)->err)` when the package will not load
 * (`ucode-src/lib/uci.c:1969-1970`, over the macro at `:61-64` whose whole body
 * is `return NULL`), and answers the boolean `ret` otherwise - false when it
 * loaded and nothing matched (`:1988`, `:1998`). Null and false are therefore
 * DIFFERENT FACTS out of the C, and dropping the return value is what made
 * "this package would not load" and "this package has none of these" the same
 * `[]` two functions below. `packages/ci/fakes/uci.uc:468-471` models the same
 * two answers.
 */
export function walk(pkg, kind, cb) {
	if (!nameOk(pkg))
		return refuse('walk: a package name is ^[a-z_]+$, not ' + sprintf('%J', pkg));

	if (type(kind) != 'string')
		return refuse('walk: a section type is a string - interface, instance, direct - not ' + sprintf('%J', kind));

	if (type(cb) != 'function')
		return refuse('walk(' + pkg + ', ' + kind + ') needs a callback to walk with');

	let cur = open();
	if (cur === null)
		return null;

	let done = null;

	try {
		done = cur.foreach(pkg, kind, cb);
	}
	catch (e) {
		return unread('walk(' + pkg + ', ' + kind + ') raised: ' + e);
	}

	// Not logged: a package that would not load is `bm_pppoe` before the first
	// pool as often as it is a file nobody can read, and `readPackage` above
	// answers that same absence the same silent way.
	return (done === null) ? null : true;
};

/** One section record out of what uci handed back: the four bookkeeping keys
 * lifted off `.`, everything else as `options`. `fallbackIndex` is used only
 * when `.index` is absent, which is what `get_all(pkg, sec)` answers with
 * (`section_to_uval(vm, ptr.s, -1)`, `uci.c:623`, and the `if (index >= 0)`
 * guard at `:555`). */
export function sectionOf(name, raw, fallbackIndex) {
	let options = {};

	for (let key in raw) {
		if (substr(key, 0, 1) != '.')
			options[key] = raw[key];
	}

	return {
		name: name,
		type: (type(raw['.type']) == 'string') ? raw['.type'] : '',
		index: (type(raw['.index']) == 'int') ? raw['.index'] : fallbackIndex,
		anonymous: (raw['.anonymous'] === true),
		options: options
	};
};

/** File order, ascending, with a contested number going to whichever section
 * was reached first - which is what returning 0 for a tie means. */
export function byIndex(a, b) {
	return (a.index < b.index) ? -1 : ((a.index > b.index) ? 1 : 0);
};

/**
 * The names of one type's sections, in file order - `[]` when the package
 * loaded and holds none of them, a REFUSAL for an argument `walk` will not
 * take, `null` when uci did not answer.
 *
 * `walk`'s ANSWER IS THE ANSWER, and throwing it away was the defect. The names
 * array is only ever pushed to from inside the callback, so a cursor that never
 * opened and a package that never loaded both left it empty and both read as
 * "this router has no section of that type" - the exact turn §4 forbids, and
 * `api/dnsmasq.uc:269-278` is the file that wrote down what it cost: a single
 * transient `/etc/config` failure, cached, pinned `/tmp/dhcp.leases` for the
 * life of the daemon.
 */
export function sectionsOf(pkg, kind) {
	let names = [];

	let walked = walk(pkg, kind, (section) => {
		if (type(section['.name']) == 'string')
			push(names, section['.name']);
	});

	return (walked === true) ? names : walked;
};

/**
 * One type's sections, converted and NOTHING ELSE [K3] - the read `ctl/status`
 * uses.
 *
 * `snapshot()` converts every section in the package, and `bm_wanbind` on a
 * router doing per-client binding holds thousands of `direct` and `member`
 * sections a status call has no use for. `walk` above is `foreach`, which
 * skips a section of another type before building anything, so this costs one
 * conversion per section of THIS type and none at all for the rest.
 *
 * `index` is carried beyond §4.5's `{name, options}` because the filtered walk
 * already has it for free and it is the true file position - `i - 1`, the
 * counter that walked every section (`uci.c:1974-1980`).
 *
 * `[]`, a REFUSAL or `null`, on `sectionsOf`'s reasoning exactly: `ctl/status`
 * rendering "no instances" for a router whose `/etc/config` would not open is a
 * status page that is confidently wrong, which is worse than one that says it
 * could not read.
 */
export function sectionsOfType(pkg, kind) {
	let out = [];
	let seen = 0;

	let walked = walk(pkg, kind, (section) => {
		let one = sectionOf((type(section['.name']) == 'string') ? section['.name'] : '',
			section, seen++);

		push(out, { name: one.name, index: one.index, options: one.options });
	});

	return (walked === true) ? out : walked;
};
