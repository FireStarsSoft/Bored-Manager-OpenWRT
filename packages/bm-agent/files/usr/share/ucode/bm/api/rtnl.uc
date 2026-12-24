// The one netlink door: the facade, the backend switch, and `listen`. §4.9.
//
// `bm.api.rtnl` exports the whole of §4.9 under §4.9's own names, so nothing
// above this layer ever imports a half. The reads and the four rule writes are
// `api/rtnl_rules.uc`, the routes are `api/rtnl_routes.uc`, the link and
// address dumps are `api/rtnl_links.uc`, and each of those carries the traps
// its own code depends on. Two things live HERE because they belong to no one
// of the three: which backend is answering, and the callback seam.
//
// THE CALLBACK SEAM, and it is the reason this file is the only one in the
// tree that may call `rtnl.listener`. An exception escaping an rtnl listener
// callback ENDS THE LOOP, unconditionally, with no handler consulted -
// `cb_listener_event` (`ucode-src/lib/rtnl.c:3660-3709`):
//
//     if (uc_vm_call(vm, true, 1) != EXCEPTION_NONE) {
//             uloop_end();
//             set_error(NLE_FAILURE, "Runtime exception in callback");
//             errno = EINVAL;
//             return NL_STOP;
//     }
//
// (`:3694-3701`). Read that against `uc_uloop_vm_call`
// (`ucode-src/lib/uloop.c:127-129`) and `uc_ubus_vm_handle_exception`
// (`ucode-src/lib/ubus.c:604-624`): both of those look up a VM registry key
// first and end the loop only when there is no callable handler. THIS ONE
// LOOKS UP NOTHING. `uloop.guard` and `ubus.guard` are therefore not a floor
// under an rtnl callback - there is no floor - and the try/catch below is the
// whole of the protection. §4's sixth convention says a C-module callback is
// wrapped by the api file that registers it, and this is the file.
//
// THE FENCE HOLDS EXCEPTIONS AND IT DOES NOT HOLD `exit()`. A `catch` never
// sees EXCEPTION_EXIT, so a callback that calls `exit()` ends the process from
// inside the loop with no line in the log. Nothing under `files/usr/share/ucode`
// calls `exit()` today - only the entry points in `files/usr/share/bm/` do - so
// this is a warning to the next api file that reaches for it, not a hole in
// what is here.
//
// THE ARGUMENT ORDER IS `(cb, cmds, groups)`. `uc_nl_listener` reads
// `uc_fn_arg(0)` as the callback, `uc_fn_arg(1)` as `cmds` and `uc_fn_arg(2)`
// as `groups` (`rtnl.c:3807-3812`) - and ucode does not check arity, so a
// caller that passed `(cb, groups)` compiled clean and ran with `cmds` never
// set, which is every message of every command delivered to every listener,
// silently. `packages/ci/fakes/rtnl.uc` had exactly that signature once. This
// file's `listen(groups, cmds, cb)` takes them in the order a reader says them
// and hands them over in the order the C reads them, in one place.
//
// `groups` IS NOT `cmds`, and they are two different gates. A multicast group
// decides whether a message reaches the socket at all (the group block,
// `rtnl.c:3824-3835`; only an ARRAY is validated, and a `groups` that is not
// one joins RTNLGRP_LINK and nothing else - `} else { uc_nl_add_group(RTNLGRP_LINK); }`
// at `:3833-3835`, NOT the array branch's own `err_return` at `:3829`), and
// `cmds` then decides whether one particular listener on that socket is called
// once it has (`:3680-3681`). A listener
// asking for `RTM_NEWADDR` in `cmds` and forgetting RTNLGRP_IPV4_IFADDR in
// `groups` is registered, valid, and never called.
//
// THE BACKEND SWITCH. `backend()` answers `'ucode'` until `api/fast.load()`
// reports a `bmfast` on this router, which nothing ships before M10 - so every
// call below takes the ucode road today and the native arms are written and
// unexercised. `fast.load()` is asked per call rather than cached here,
// because `fast` caches it itself and `refresh()` there is the one place a
// reload changes the answer.
//
// WHAT NO PROBE OF THIS FILE IS EVIDENCE FOR (the D47 rule): `uloop_end()`.
// There is no loop under a probe and no netlink socket under the fake. "The
// loop keeps running when a callback raises" is proved only as "the exception
// never left the wrapper and the next event was still delivered"; that this is
// what keeps a real daemon alive rests on the C quoted above. The fake's
// `emit()` calls a listener's callback directly and with no `try` of its own
// (`packages/ci/fakes/rtnl_links.uc:280-286`), which is what makes that
// assertion mean anything at all: an unwrapped callback takes the probe down.
// `packages/docs/layers.md#anchor:api-answers`: `listen()` answers a value or null, never a refusal (a bad callback or module is a programmer error, not a policy decline); the three sibling files' exports keep their own answer shapes, documented there.

import * as rtnlMod from 'rtnl';

import { err } from 'bm.lib.log';

import * as fast from 'bm.api.fast';
import * as linksFile from 'bm.api.rtnl_links';
import * as routesFile from 'bm.api.rtnl_routes';
import * as rulesFile from 'bm.api.rtnl_rules';

let mod = rtnlMod;

/**
 * §4 convention 4: one call attaches all four files, because a probe holding
 * three of them on the fake and one on the C module is a router half nobody
 * would ever debug. `api/uci.attach`'s rule (`api/uci.uc:80-108`), applied to
 * four.
 *
 * WHAT GUARANTEES ALL-OR-NOTHING, precisely, because the honest answer is not
 * "the `&&`-chain". `&&` short-circuits, so a refusal by the second file would
 * leave the first already swapped; what makes that unreachable is that all
 * three files apply the IDENTICAL `moduleUsable` test and this function has
 * already run it above, so the chain either accepts three times or is never
 * entered. The chain runs BEFORE this file's own `mod` is assigned, so the
 * facade at least is never left half-swapped by anything - including a future
 * file that grows a test of its own and breaks the argument above.
 */
export function attach(deps) {
	if (type(deps) != 'object' || !rulesFile.moduleUsable(deps.rtnl)) {
		err('rtnl.attach refused: an rtnl is an object with request(cmd, flags, payload) and error() - and NOTHING was swapped');

		return false;
	}

	if (!(rulesFile.attach(deps) && routesFile.attach(deps) && linksFile.attach(deps)))
		return false;

	mod = deps.rtnl;

	return true;
};

/** The native handle when there is one, null otherwise. Every switch below
 * asks for the function it is about to call rather than for the module,
 * because a `bmfast` of a different vintage may answer some of the seam and
 * not all of it - and half a backend is a router this file cannot describe. */
function native(name) {
	let got = fast.load();

	if (got.available !== true || type(got.mod) != 'object' || type(got.mod[name]) != 'function')
		return null;

	return got.mod[name];
}

/** `'ucode'` or `'bmfast'` - §4.9's own question, for `bm.agent info` and for
 * a probe that wants to know which road it just measured. */
export function backend() {
	return (fast.load().available === true) ? 'bmfast' : 'ucode';
};

/** How many rule dumps this process has asked for. The counter lives with the
 * dump in `api/rtnl_rules.uc`; this is the name §4.9 gives it. */
export function ruleDumpsMade() {
	return rulesFile.dumpsMade();
};

/**
 * Zero the counter `ruleDumpsMade()` reads, by handing the call to
 * `resetDumps()` in `api/rtnl_rules.uc` - the file that owns `dumps` and
 * carries the reasoning for why a rule-dump count is resettable at all. What
 * belongs HERE rather than beside the counter is three things: who calls this,
 * why it does not ask `native()`, and that the name is not unique in the tree.
 *
 * IT IS A DOOR FOR PROBES AND NOT FOR THE DAEMON. Every caller of this
 * function is a probe - `probes/api/rtnl.uc:138`,
 * `probes/api/rtnl_errors.uc:113`, `probes/api/rtnl_parity.uc:548` and `:569`
 * - and nothing under `packages/bm-agent/files/` calls either this or
 * `ruleDumpsMade()` above it. On a router the count runs for the life of the
 * process and this function never runs at all.
 *
 * IT HAS NO `native()` ARM, and for this one that is load bearing rather than
 * an omission. `probes/api/rtnl_parity.uc` zeroes the counter at `:569`, AFTER
 * the accelerator is attached at `:556-558`, so that `ruleDumpsMade()`
 * answering 0 at `:629-630` says the ucode backend was not asked once while
 * the native road was walked; what the accelerator itself was asked for is a
 * separate ledger, `bmfast.readCounts()` at `:626-628`. `ruleDumpsMade()`
 * above reads the ucode counter unconditionally, so a reset that followed the
 * backend switch instead would leave that counter holding the three dumps the
 * ucode pass had already paid for (read at `:553`, asserted at `:624`), and
 * that row would be measuring the wrong backend.
 *
 * THE NAME IS NOT UNIQUE IN THE TREE, which matters to whoever greps it next.
 * `packages/ci/fakes/rtnl.uc:180-182` exports a `resetRuleDumps` of its own -
 * the fake KERNEL's count of the `RTM_GETRULE` requests it was handed
 * (`:403-408`), not this file's count of the dumps `api/rtnl_rules.uc` asked
 * for - and `probes/wanbind-scale.uc:135` and `:993` call THAT one. The module
 * that file imported as `rtnl` at `:17` is the fake, which its `setRules` at
 * `:134` shows: no facade exports that name.
 */
export function resetRuleDumps() {
	rulesFile.resetDumps();
};

// --------------------------------------------------- §4.9's reads and writes
//
// One line each. The reasoning for every one of them is beside the code in the
// file that owns it, where two copies would drift.
//
// WHICH OF THEM ASK `native()` AND WHY THE REST DO NOT. §4.9's handle
// interfaces - "identical in both backends" - are `rules4`, `routes4`,
// `addrs4`, `apply`, `routeReplace`, `routeRemove`, `verifyPresent`, `usable`,
// `listen`, `backend` and `ruleDumpsMade`, and every one of those that a
// `bmfast` could answer goes through `native()` below. `rules`, `allRules`,
// `destRules`, `routes`, `routeDestination`, `dumpLinks` and `dumpAddrs` are
// NOT in that list: they are this backend's own readers, the raw material the
// handles are built out of, and a native backend that answered them would be
// answering a question the seam never asked. They always take the ucode road,
// and T20's parity probe should diff the seam list and not this one.
//
// No REAL native arm has ever run: nothing ships a `bmfast.so` before M10, so
// on a router `fast.load()` answers `available:false` on every road
// (`api/fast.uc:38-43` says so in its own words). What HAS run is the ucode
// twin: T20 wrote `packages/ci/fakes/bmfast.uc` and
// `packages/ci/probes/api/rtnl_parity.uc` drives one scenario through both
// backends and diffs the answers byte for byte. This paragraph used to say
// there was "no `fakes/bmfast.uc` in this tree" and that "T20 is where that
// gets its first assertion" - both were true when it was written and neither
// survived T20 landing, which is what a header claiming the absence of a file
// costs. So, precisely: the SWITCH is exercised against a twin; the guard in
// `native()` is exercised against a handle that answers wrong on purpose; a
// real shared object has still never been loaded by anything here.

export function rules4() {
	let fn = native('rules4');

	return (fn != null) ? fn() : rulesFile.rules4();
};

export function routes4() {
	let fn = native('routes4');

	return (fn != null) ? fn() : routesFile.routes4();
};

export function addrs4() {
	let fn = native('addrs4');

	return (fn != null) ? fn() : linksFile.addrs4();
};

export function apply(ops) {
	let fn = native('apply');

	return (fn != null) ? fn(ops) : rulesFile.apply(ops);
};

export function rules() {
	return rulesFile.rules();
};

export function allRules() {
	return rulesFile.allRules();
};

export function destRules() {
	return rulesFile.destRules();
};

export function usable() {
	let fn = native('usable');

	return (fn != null) ? fn() : rulesFile.usable();
};

export function verifyPresent(list) {
	let fn = native('verifyPresent');

	return (fn != null) ? fn(list) : rulesFile.verifyPresent(list);
};

export function add(pref, cidr, table) {
	return rulesFile.add(pref, cidr, table);
};

export function remove(pref, cidr, table) {
	return rulesFile.remove(pref, cidr, table);
};

export function addDest(pref, dst, table) {
	return rulesFile.addDest(pref, dst, table);
};

export function removeDest(pref, dst, table) {
	return rulesFile.removeDest(pref, dst, table);
};

export function routes() {
	return routesFile.routes();
};

export function routeDestination(one) {
	return routesFile.routeDestination(one);
};

export function routeReplace(spec) {
	let fn = native('routeReplace');

	return (fn != null) ? fn(spec) : routesFile.routeReplace(spec);
};

export function routeRemove(spec) {
	let fn = native('routeRemove');

	return (fn != null) ? fn(spec) : routesFile.routeRemove(spec);
};

export function dumpLinks() {
	return linksFile.dumpLinks();
};

export function dumpAddrs() {
	return linksFile.dumpAddrs();
};

/**
 * The netlink numbers, as this build's own module carries them.
 *
 * `listen(groups, cmds, cb)` is named with them and every caller is a layer up
 * - §1.2 forbids a controller importing `rtnl` itself, so without this it would
 * have to write `1` for RTNLGRP_LINK and `20` for RTM_NEWADDR and hope. They
 * ARE stable uapi (`linux/rtnetlink.h`), which is why `packages/ci/fakes/rtnl.uc`
 * can transcribe them; that is an argument for their values, not for spelling
 * them in a controller.
 *
 * A COPY, not `mod.const` itself: the table is this module's, a caller that
 * held the live one could write into the names every other caller reads, and
 * the fake's is an ordinary ucode object with nothing to stop it. Read once at
 * subscribe time, so the copy is not on any hot path.
 *
 * `{}` when the module carries no `const` - a build old enough not to have one
 * answers an empty table rather than raising, and a caller reading
 * `C.RTNLGRP_LINK` off it gets `null`, which `listen` refuses in the groups
 * block as "not an array of numbers" rather than silently joining nothing.
 */
export function numbers() {
	return (type(mod.const) == 'object') ? { ...mod.const } : {};
};

// ------------------------------------------------------------------- listen
//
// The one `rtnl.listener` call site in the tree. See the header for what an
// unwrapped callback costs, for the argument order, and for why `groups` and
// `cmds` are two gates and not one.

/**
 * `listen(groups, cmds, cb) -> listener|null`.
 *
 * The wrapper is built BEFORE the module is called and the raw `cb` never
 * leaves this function, so there is no arrangement of arguments in which the
 * unwrapped one reaches `rtnl.listener`. The catch is an `err` line and
 * nothing else: the callback's own pass is lost and the next message is
 * delivered normally, which is the whole of what a fence around a C callback
 * can promise.
 *
 * Null - never a raise - for a callback that is not a function, for a module
 * that has no `listener`, and for a registration the module refused. `cmds`
 * and `groups` are handed over exactly as given, because their validation is
 * `uc_nl_fill_cmds` (`rtnl.c:3629-3658`) and `uc_nl_listener` (`:3824-3832`)
 * and a second opinion here would only be a second thing to keep in step.
 *
 * The wrapper holds no state of its own and never disarms: it catches, logs,
 * and is called again for the next message exactly as it was for the first.
 * A fence that contained one exception and then latched itself off would look
 * identical from inside a single emission, which is why the probe emits twice.
 */
export function listen(groups, cmds, cb) {
	if (type(cb) != 'function') {
		err('rtnl.listen refused: listen(groups, cmds, cb) needs a callback');

		return null;
	}

	if (type(mod.listener) != 'function') {
		err('rtnl.listen refused: this rtnl has no listener(cb, cmds, groups)');

		return null;
	}

	let wrapped = function(event) {
		try {
			cb(event);
		}
		catch (e) {
			err('rtnl: the listener callback raised and was contained here - an rtnl callback that raises ends uloop (rtnl.c:3694-3701): ' + e);
		}
	};

	let handle;

	try {
		handle = mod.listener(wrapped, cmds, groups);
	}
	catch (e) {
		err('rtnl.listen refused by the module: ' + e);

		return null;
	}

	if (handle == null)
		err('rtnl.listen: the module registered nothing - check cmds against __RTM_MAX and groups against __RTNLGRP_MAX');

	return handle;
};
