// Optional native backend, loaded only after the installed binary and its
// firmware/library stack match the compatibility catalogue. Missing native
// falls back to ucode. An absent/auto UCI option additionally requires an
// automatically qualified profile; explicit native=1 permits the measured
// candidate stack, never an incompatible stack. Native=0 always selects ucode.
//
// require() is deliberately isolated here: a missing optional .so must not
// make static daemon imports fail. The ABI handshake and a check of the actual
// loaded mapping follow the pre-load file hashes. attach() is an explicit
// dependency seam for unit and parity tests; it is not router qualification.
// `packages/docs/layers.md#anchor:api-answers`: load/refresh/report always return
// {available, reason}, never null; attach returns bool and never installs files.

import { BMFAST_ABI } from 'bm.version';
import { debug, err, notice } from 'bm.lib.log';
import * as uci from 'bm.api.uci';
import * as nativeStack from 'bm.api.fast_stack';

// The module name `require` is given. A `.so` under ucode's module path
// (`/usr/lib/ucode/bmfast.so` on the router); this file never spells a path,
// because `require` resolves one against `REQUIRE_SEARCH_PATH` and a path
// written here would be wrong on the first router that moved it.
const MODULE = 'bmfast';

// `load()` is asked once per pass by three api files; the answer is a property
// of the process, not of the moment, so it is worked out once and kept until
// `refresh()`. Null means "not asked yet", which is not the same as an answer
// of `available:false` and is why the cache is a null rather than a flag.
let cached = null;

// The module `attach()` was handed, or null for "ask `require`". §4's fourth
// convention, and here it is the ONLY door to the roads past `require` -
// there is no `bmfast.so` in this repository and there will not be one before
// M10, so without this the abi comparison, the handshake and the whole parity
// probe would be code nothing has ever run.
let injected = null;
let enforceInjectedStack = false;

/**
 * The shape every road out of `load()` answers with. `features` is always an
 * array so a caller can iterate it without asking what it is, and `reason` is
 * always a sentence - `available:false` with no reason is a report nobody can
 * act on.
 *
 * `abi` IS THE NUMBER THE MODULE CLAIMED, NOT ZERO, whenever there was one to
 * read. Zero means "no abi was read at all" - no module, or one that answers
 * no `version()` - and a refusal for the wrong abi carries the wrong number,
 * because `{available:false, abi:0}` on a router holding an abi-2 accelerator
 * tells whoever is reading `bm.agent info.native` the one thing they cannot
 * act on. The default keeps every existing caller's reading of 0 intact.
 */
function refused(why, claimedAbi) {
	return {
		available: false,
		abi: (type(claimedAbi) == 'int') ? claimedAbi : 0,
		features: [],
		reason: why
	};
}

/**
 * §4's fourth convention: a probe hands this file the module `require` cannot
 * find, and `refresh()` is what makes the next `load()` see it.
 *
 * `deps.bmfast` absent or null puts this file back on the `require` road,
 * which is what a probe that has finished with the native backend wants - and
 * is the spelling `probes/api/rtnl_parity.uc` uses to run one scenario down
 * both roads without reloading anything.
 *
 * IT VALIDATES ALMOST NOTHING, deliberately, and that is not laziness. What a
 * `bmfast` has to look like is exactly what `load()` below decides - no
 * `version()`, no `features()`, a raise, the wrong abi - and a second opinion
 * here would be a fake screen in front of the one under test: an `attach` that
 * refused a module with no `version()` would put `load()`'s own refusal for
 * that case out of reach of every probe.
 *
 * SO EXACTLY TWO THINGS ARE REFUSED HERE, and both are handovers `load()`
 * could never see. The first is "this is not a dependency object at all". The
 * second is a `bmfast` key holding something that is not a module - a string,
 * an int, a function - which cannot be a module and cannot be handed on: this
 * function used to DROP it and answer true, so a caller was told the swap had
 * worked and then got the `require` road, with a `reason` naming a module that
 * was missing rather than the handover that was wrong. Silence plus a `true`
 * is the one answer neither road can be debugged from, so it is a refusal with
 * a sentence now, and `injected` is left exactly as it was - "nothing was
 * swapped" has to be true of the file as well as of the log line.
 *
 * ABSENT AND NULL ARE NOT THAT, and must not become it: `attach({})` is how a
 * probe that has finished with the native backend gets back on the `require`
 * road, and `attach({bmfast: null})` says the same thing out loud.
 */
export function attach(deps) {
	if (type(deps) != 'object') {
		err('fast.attach refused: attach({bmfast}) takes an object - nothing was swapped');

		return false;
	}

	// `!==`, not `!=`: ucode's loose comparison reads `0`, `false` and `''` as
	// one another (`packages/ci/fakes/probe.uc`'s header, D40), so a `!= null`
	// here would drop an int `0` handed over as a module through the absent
	// road - silently, which is the fault this branch exists to end.
	if (deps.bmfast !== null && type(deps.bmfast) != 'object') {
		err('fast.attach refused: bmfast was handed over as a ' + type(deps.bmfast) +
			', which is not a module - nothing was swapped');

		return false;
	}

	injected = (type(deps.bmfast) == 'object') ? deps.bmfast : null;
	// A directly supplied dependency is a unit/parity seam, not a dlopen.
	// Tests of pre-load compatibility can opt into the same production checks.
	enforceInjectedStack = deps.enforceStack === true;
	cached = null;

	return true;
};

/**
 * `bm_agent.main.native`, the switch that turns this off on a router that has
 * the shared object and does not want it.
 *
 * ABSENT OR AUTO USES THE QUALIFIED PROFILE. An explicit true flag permits
 * a compatible candidate for A/B measurement; it cannot bypass hash/ABI checks.
 *
 * A CALLER MAY HAND THE FLAG OVER INSTEAD, and then uci is not read at all.
 * Reading the option is direct OpenWrt contact and belongs to this layer;
 * deciding whether the native path should be on is policy and belongs to a
 * controller (D86, O56). The uci read stays as the default because it is what
 * keeps this file answerable with no controller present - the property
 * `packages/ci/probes/api/selftest.uc` depends on.
 *
 * WHAT COUNTS AS A USABLE OVERRIDE, and why the list is written out rather
 * than handed to `uci.boolean`. That helper maps EVERYTHING it does not
 * recognise to false (`bm/lib/uci_values.uc:172-179`), so `'banana'` through
 * it would read as "native off" and quietly take a router off the native path.
 * That is the one outcome this argument must not have. So a bool is taken as
 * itself, a string is taken only if it is one of the ten spellings below, and
 * anything else is said on the log and dropped - after which the uci read
 * happens exactly as if nothing had been handed over.
 */
const NATIVE_ON = [ '1', 'true', 'yes', 'on', 'enabled' ];
const NATIVE_OFF = [ '0', 'false', 'no', 'off', 'disabled' ];

// Null when the native path is allowed, and the SENTENCE saying who switched
// it off when it is not. Two sources can say no and a reader of
// `bm.agent info.native` has to be able to tell them apart: a router that
// wrote `option native '0'` is a different problem from a controller that
// passed `false` on this call, and one line of `reason` is where the
// difference has to survive.
function nativeOff(override, selection) {
	if (override != null) {
		if (type(override) == 'bool') {
			selection.explicit = override;
			return override ? null : 'the native flag handed over is off, so the ucode path is used';
		}

		let word = lc(trim('' + override));

		if (word == 'auto') return null;
		if (index(NATIVE_ON, word) >= 0) {
			selection.explicit = true;
			return null;
		}

		if (index(NATIVE_OFF, word) >= 0)
			return 'the native flag handed over is off, so the ucode path is used';

		notice('fast: the native flag handed over (' + override + ') is not one of ' +
			join('/', NATIVE_ON) + ' or ' + join('/', NATIVE_OFF) +
			', so bm_agent.main.native is read instead');
	}

	let flag = uci.get('bm_agent', 'main', 'native');

	if (flag == null || lc(trim('' + flag)) == 'auto')
		return null;

	selection.explicit = uci.boolean(flag);
	return uci.boolean(flag) ? null : 'bm_agent.main.native is off, so the ucode path is used';
}

/** `require(MODULE)` behind the one `try` this tree allows, or whatever
 * `attach()` was handed. Null is "not on this router", with the raise's own
 * sentence handed back beside it so `reason` can carry it.
 *
 * The injected module short-circuits `require` rather than being a fallback
 * after it: a probe that has handed one over is asking for THAT module, and a
 * road that tried the real loader first would answer differently on a router
 * that happened to have a `bmfast.so` from the road it answers here. */
function open() {
	if (injected != null)
		return { mod: injected, why: '' };

	try {
		return { mod: require(MODULE), why: '' };
	}
	catch (e) {
		return { mod: null, why: '' + e };
	}
}

/**
 * The handshake itself: `{available, abi, features, reason}`, and it never
 * raises, per §4's first convention, on either road.
 *
 * A module that loads but cannot say what it is is refused rather than used:
 * `version()` and `features()` are the whole of the handshake, and a `.so`
 * from a different build answering neither would otherwise be called available
 * and then fail one call at a time, deep inside a rule pass.
 *
 * IT HOLDS NO CACHE. Everything about remembering an answer lives in `load()`
 * below, which is what makes an overridden call cost nothing afterwards - see
 * the reasoning there. Before O56 this body and the cache were one function
 * and the split is the whole of that change; no question it asks of the router
 * changed with it.
 */
function decide(override) {
	let selection = { explicit: false };
	let off = nativeOff(override, selection);

	if (off != null)
		return refused(off);

	let verified = null;
	if (injected == null || enforceInjectedStack) {
		verified = nativeStack.report();
		if (verified.identity?.nativeSha256 == null)
			return refused('no bmfast module: /usr/lib/ucode/bmfast.so is absent or unread');
		if (verified.compatible !== true)
			return refused(verified.reason);
		if (!selection.explicit && verified.autoQualified !== true)
			return refused('native automatic selection is not qualified for this stack; the ucode path is used');
		if (verified.identity.nativeSha256 !== verified.nativeSha256)
			return refused('bmfast binary checksum differs from the verified compatibility profile');
	}

	let got = open();

	if (got.mod == null) {
		debug('fast: no ' + MODULE + ' on this router, the ucode path is used: ' + got.why);
		return refused('no ' + MODULE + ' module: ' + got.why);
	}

	if (type(got.mod.version) != 'function' || type(got.mod.features) != 'function') {
		notice('fast: ' + MODULE + ' loaded but answers no version()/features(), so it is not used');
		return refused(MODULE + ' answers no version()/features()');
	}

	let claimed = null;
	let list = [];

	try {
		claimed = got.mod.version();
		list = got.mod.features();
	}
	catch (e) {
		return refused(MODULE + ' raised while being asked what it is: ' + e);
	}

	// The abi the module CLAIMS, read once and used twice - for the comparison
	// and for the answer, so the number reported and the number compared
	// cannot be two different readings of one call to `version()`.
	//
	// A `version()` that answered no object, or an object with no integer
	// `abi`, lands here as 0 - which is not `BMFAST_ABI` and so is refused by
	// the same line as an abi from the wrong build. That is deliberate: a
	// module that cannot say what it is is exactly as usable as one that says
	// the wrong thing.
	let abi = (type(claimed) == 'object' && type(claimed.abi) == 'int') ? claimed.abi : 0;

	if (abi != BMFAST_ABI) {
		notice(sprintf('fast: %s claims abi %d and this agent speaks abi %d, so the ucode path is used',
			MODULE, abi, BMFAST_ABI));
		return refused(sprintf('%s claims abi %d, not %d', MODULE, abi, BMFAST_ABI), abi);
	}
	if (verified != null && !nativeStack.nativeMapped(verified.nativeSha256))
		return refused('the loaded bmfast binary differs from its verified file; restart the affected services', abi);

	return {
		available: true,
		abi: abi,
		features: (type(list) == 'array') ? list : [],
		reason: '',
		mod: got.mod
	};
}

/**
 * The handshake above, once per process, kept until `refresh()`.
 *
 * `opts.native` is the controller's answer to "should the native path be on",
 * and it is the reason this wrapper exists as a separate function from
 * `decide` (O56/D86): a call carrying one is worked out FRESH and is NOT
 * written to the cache, so one caller asking "what would happen with native
 * forced off" cannot leave that answer behind for the three api files that ask
 * the plain question on the hot path (`api/rtnl.uc:131`,
 * `api/proc_links.uc`, `api/dnsmasq_leases.uc:196`). The cache is what this
 * router decided; an override is what one caller asked.
 *
 * So `load()` is byte-for-byte what it always was, and `load({native: x})` is
 * a question that costs a `require` and answers without side effects.
 */
export function load(opts) {
	let asked = (type(opts) == 'object') ? opts.native : null;

	if (asked != null)
		return decide(asked);

	if (cached != null)
		return cached;

	cached = decide(null);

	return cached;
};

/** Asked again from scratch, which is what `reload` means: the uci flag may
 * have changed and a package update may have put the `.so` there.
 *
 * With an override it drops the cache and answers the override WITHOUT filling
 * the cache back in - the same rule `load` states, for the same reason. The
 * next plain `load()` re-reads uci, which is what a caller that has just
 * dropped the cache is asking for. */
export function refresh(opts) {
	cached = null;
	nativeStack.refresh();

	return load(opts);
};

/**
 * `bm.agent info.native`. The same answer as `load()` WITHOUT the module
 * handle, because a bus reply is JSON and a resource is not - and a caller
 * reading a report has no business calling into the module through it.
 *
 * `abi` is the number the module CLAIMED even when it was refused for it, so
 * the two halves of "there is an accelerator here and this agent will not use
 * it" arrive together: `{available:false, abi:2, reason:'bmfast claims abi 2,
 * not 1'}`. Zero still means no abi was read at all.
 *
 * `opts` is passed straight through to `load`, so `bm.agent info.native` can
 * be answered for a native flag the caller supplies rather than the one on
 * disk - which is the shape a controller needs to answer "what would this
 * router do if native were off" without writing to uci to find out.
 */
export function report(opts) {
	let got = load(opts);
	let stack = nativeStack.report();

	return {
		available: got.available,
		abi: got.abi,
		features: got.features,
		reason: got.reason,
		backend: got.available ? 'bmfast' : 'ucode',
		compatible: stack.compatible,
		autoQualified: stack.autoQualified,
		profile: stack.profile,
		rulesSafe: stack.rulesSafe,
		ruleReason: stack.ruleReason,
		rtnlVersion: stack.identity?.rtnlVersion,
		rtnlSha256: stack.identity?.files?.['/usr/lib/ucode/rtnl.so']?.sha256
	};
};

/** Whether rule operations can trust the loaded rtnl decoder. This reads the
 * cached stack identity without loading or enabling the optional accelerator.
 */
export function ruleSafety() {
	let stack = nativeStack.report();
	return { rulesSafe: stack.rulesSafe, ruleReason: stack.ruleReason };
};
