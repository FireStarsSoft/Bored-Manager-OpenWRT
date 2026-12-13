// The LinkSet §4.14 hands back, and the `bmfast` seam it may come from
// instead. The other half of `bm/api/proc.uc`.
//
// SPLIT OUT OF `proc.uc`, NOT NEW, and split along the seam this design uses
// everywhere else: a READ is one thing and a SET BUILT OVER ONE READ is
// another. `api/rtnl_rules.uc` holds `rules4()`'s RuleSet beside the rules it
// dumps and `api/rtnl_links.uc` holds `addrs4()`'s AddrSet
// (`packages/docs/architecture.md` §4.9, "Handle interfaces"); the difference
// here is only that `/proc/net/dev` is not netlink, so its set lives beside
// `api/proc` instead [B12]. Whole, `proc.uc` measured 301 code lines against
// the 300-line api ceiling (`packages/docs/layers.md#table:layers`) - one
// over, which is not a licence to declare an overrun when the file has a real
// seam in it.
//
// NOTHING ABOVE `api` IMPORTS THIS FILE. §4.14's names - `netdev()` and
// `links()` - are exported by `bm.api.proc`, which is the door; what is here
// is what `links()` builds its answer out of, and both functions below take
// data rather than reading anything themselves. That is also why this file
// touches no C module and no path: it is the one half of §4.14 with no
// contact with the router at all.
//
// WHAT THE SET's METHODS ANSWER (`packages/docs/layers.md#anchor:api-answers`):
//   a VALUE     the arithmetic over the captured map. `names()` answering `[]`
//               for an offset past the end is a VALUE - it is what the end of
//               a paged walk looks like - and `get()` answering null for a
//               device this router does not have is ABSENCE, not failure.
//   a REFUSAL   `{ok:false, reason, detail}` from `bm.lib.errors.refusal`
//               (`bm/lib/errors.uc:65`, `isRefusal` at `:102`). One road only:
//               `sumByPrefix()` handed a prefix list it will not sum. It used
//               to answer null there, which a caller could not tell from the
//               `null` `nativeLinkSet()` answers - and those two mean opposite
//               things.
//   `null`      only from `nativeLinkSet()`, and only for "there is no native
//               set here, read `/proc/net/dev` instead". That is a fact about
//               this router, not a failure, so it is not logged.
//
// A REFUSAL IS AN OBJECT AND OBJECTS ARE TRUTHY. `let sum = set.sumByPrefix(p)`
// followed by `sum.count` used to raise on a refused call and now silently
// reads null out of the refusal; `if (!sum)` used to catch it and now does
// not. `isRefusal(sum)` is the test.
//
// AND THE NATIVE ARM CANNOT REFUSE. `bmfast`'s own set is a shared object with
// no `bm.lib.log` to write into and no `bm.lib.errors` to build with, so a
// prefix list this file refuses is whatever that module decides - which is one
// more thing the twin at T20 has to pin, and is recorded here because the two
// arms are meant to be interchangeable.

import { refusal } from 'bm.lib.errors';
import { err, notice } from 'bm.lib.log';

/** One POLICY REFUSAL, said twice: the sentence into `logread`, and the
 * `{ok:false, reason, detail}` back to the caller. Its own copy rather than an
 * import, the way `api/fs_write.uc:41` and `api/fs_temp.uc:56` each carry
 * theirs: the prefix a reader greps for is the api function they called, not
 * the file it happens to be implemented in. */
function refuse(what, slug, why) {
	err('proc.' + what + ' refused: ' + why);

	return refusal(slug, { detail: why });
}

/** Whether an object answers the whole LinkSet interface. A native handle
 * that answered three of the four would be used until the fourth call, deep
 * inside a rate pass; it is refused here instead, at the seam.
 *
 * THIS CHECK IS ABOUT PRESENCE AND NOTHING ELSE. Four names that are
 * functions is all it can see; what they ANSWER - an int from `count()`, a
 * whole sum from `sumByPrefix()` - it cannot, and a method that is present
 * and raises is the case `fenced()` below exists for. */
function shaped(set) {
	if (type(set) != 'object')
		return false;

	for (let name in [ 'count', 'get', 'sumByPrefix', 'names' ]) {
		if (type(set[name]) != 'function')
			return false;
	}

	return true;
}

/**
 * One native method, behind the same fence its construction call is behind:
 * it raises, this catches, and the answer comes from `/proc/net/dev` instead.
 *
 * §4's FIRST CONVENTION IS THE WHOLE REASON, and `shaped()` alone does not
 * keep it. A `.so` from another build can export four symbols and fail on the
 * fourth call - a missing dependency resolved lazily, an abi it half speaks -
 * and that raise used to reach the caller, deep inside a rate pass, which is
 * the failure `shaped()`'s own comment says the seam exists to prevent.
 *
 * PER METHOD, NOT PER SET, and that is deliberate: a set whose `count()`
 * works and whose `sumByPrefix()` raises answers the first natively and the
 * second off `/proc`, rather than throwing away three working answers. The
 * two disagree only if the native module is also wrong about the numbers,
 * which is a bigger problem than this fence.
 *
 * `a` and `b` cover every arity in the interface - `names(offset, limit)` is
 * the widest - and ucode ignores arguments a function does not declare, so
 * `count()` may be called with two and still sees none.
 */
function guarded(set, name, fallback) {
	return function(a, b) {
		try {
			return set[name](a, b);
		}
		catch (e) {
			notice('proc.links: the native ' + name + '() raised, so /proc/net/dev answers it instead: ' + e);

			let spare = fallback();

			return (spare !== null) ? spare[name](a, b) : null;
		}
	};
}

/**
 * The native set with all four of its methods fenced, and the ucode set built
 * at most once behind them.
 *
 * BUILT LAZILY, because the whole point of the native path is that
 * `/proc/net/dev` is not read: a set that pre-built the fallback would do the
 * read the accelerator exists to avoid on every call that never needed it.
 * `done` rather than a null test, so a fallback that legitimately answers
 * null - `/proc/net/dev` unreadable too - is not rebuilt on every raise.
 */
function fenced(set, fallback) {
	let spare = null;
	let done = false;

	let once = function() {
		if (!done) {
			spare = (type(fallback) == 'function') ? fallback() : null;
			done = true;
		}

		return spare;
	};

	return {
		count: guarded(set, 'count', once),
		get: guarded(set, 'get', once),
		sumByPrefix: guarded(set, 'sumByPrefix', once),
		names: guarded(set, 'names', once)
	};
}

/**
 * The LinkSet `bmfast` would answer with, or null for "read `/proc` instead".
 *
 * `handle` is what `bm.api.fast.load()` answers - `{available, abi, features,
 * reason, mod}`, built at `api/fast.uc:255-261` (its refusal shape, which has
 * no `mod` at all, is `:111-116`) - and nothing ships that shared object
 * before M10 (`api/fast.uc`'s header), so on every router this code runs on
 * today this returns null and `proc.links()` reads `/proc/net/dev`. The seam
 * is written now because §4.9 keeps `links()` in the `bmfast` handle spec
 * while making `api/proc` its constructor [B12], and a seam introduced later
 * is a seam introduced three times.
 *
 * A raise from the native side is caught ON EVERY ROAD, not only on the
 * construction call: §4's first convention is that nothing crosses this
 * boundary, and a `.so` from another build is exactly the caller that would.
 * `fallback` is how the answer is reached when one does raise - a function
 * answering the ucode LinkSet, passed in rather than built here because this
 * file reads nothing itself.
 *
 * WHAT NO FAKE PROVES ABOUT THIS FUNCTION: there is no `bmfast` and no
 * shared object in this tree yet (T20 owns the twin and
 * `packages/ci/fakes/bmfast.uc`), so what a probe can drive through here is
 * an object shaped like the handle and nothing that has ever been a `.so`.
 * The refusals and the raises are proved; the agreement between this
 * interface and a real `bmfast` is not - and neither is the TYPE of what a
 * native method answers. A `count()` returning a string passes `shaped()`,
 * survives `fenced()` and poisons the arithmetic of whoever divides by it;
 * checking that is T20's, with the twin, because a check written against no
 * implementation is a check written against a guess.
 */
export function nativeLinkSet(handle, fallback) {
	if (type(handle) != 'object' || handle.available !== true || type(handle.mod) != 'object')
		return null;

	if (type(handle.mod.links) != 'function')
		return null;

	let set = null;

	try {
		set = handle.mod.links();
	}
	catch (e) {
		notice('proc.links: the native handle raised, so /proc/net/dev is read instead: ' + e);

		return null;
	}

	if (!shaped(set)) {
		notice('proc.links: the native handle answered no LinkSet, so /proc/net/dev is read instead');

		return null;
	}

	return fenced(set, fallback);
};

/** The four counters, summed. One shape for the empty sum and the full one,
 * so a caller never has to test which it got. */
function emptySum() {
	return { rx: 0, tx: 0, rxPackets: 0, txPackets: 0, count: 0 };
}

/** How many names one page holds when the caller names no limit, and the most
 * it may hold when it does. A set over a 5,000-device router exists to be
 * paged, not to be printed. */
const NAMES_PAGE = 100;
const NAMES_MAX = 1000;

/**
 * `LinkSet {count(), get(name), sumByPrefix(prefixes), names(offset, limit)}`
 * over one already-parsed `proc.netdev()` answer.
 *
 * The map is captured, not re-read: every call below is arithmetic over the
 * one `readfile` that built it, which is what lets a caller ask four
 * questions about a 5,000-device router for the price of one. It is a
 * SNAPSHOT for the same reason - two calls a minute apart on one handle
 * answer the same numbers, and a caller wanting a rate calls `links()` again.
 */
export function linkSet(map) {
	let sorted = sort(keys(map));

	return {
		count: function() {
			return length(sorted);
		},

		get: function(name) {
			return (type(name) == 'string' && exists(map, name)) ? map[name] : null;
		},

		/**
		 * The four counters summed over every device whose name starts with
		 * one of `prefixes`, plus how many devices that was.
		 *
		 * AN EMPTY PREFIX IS REFUSED, and that is not pedantry: `''` starts
		 * every name, so one empty string in the list silently turns a "sum
		 * this pool" call into "sum the whole router", `lo` included. The
		 * whole call is refused rather than the one prefix skipped, because a
		 * caller that passed junk has not decided what it wants summed.
		 *
		 * THE REFUSAL IS AN OBJECT AND NOT A NULL, which it used to be. A null
		 * here could not be told apart from `proc.links()` answering null
		 * because `/proc/net/dev` would not read - one value for "fix your
		 * call" and for "the router did not answer", which are opposite
		 * instructions (`packages/docs/layers.md#anchor:api-answers`). A caller reads
		 * it with `isRefusal()`, never with `if (!sum)`: the refusal is truthy
		 * and `sum.count` reads null out of it rather than raising.
		 */
		sumByPrefix: function(prefixes) {
			if (type(prefixes) != 'array' || !length(prefixes))
				return refuse('links.sumByPrefix', 'bad-argument', 'a prefix list is a non-empty array of non-empty strings');

			for (let prefix in prefixes) {
				if (type(prefix) != 'string' || !length(prefix))
					return refuse('links.sumByPrefix', 'bad-argument', 'a prefix list is a non-empty array of non-empty strings, and ' + sprintf('%J', prefix) + ' is not one of those');
			}

			let out = emptySum();

			for (let name in sorted) {
				let hit = false;

				for (let prefix in prefixes) {
					if (substr(name, 0, length(prefix)) == prefix)
						hit = true;
				}

				if (!hit)
					continue;

				let one = map[name];

				out.rx += one.rx;
				out.tx += one.tx;
				out.rxPackets += one.rxPackets;
				out.txPackets += one.txPackets;
				out.count++;
			}

			return out;
		},

		/** One page of device names, sorted. An offset past the end is an
		 * empty array and not a refusal - that is what the end of a paged
		 * walk looks like - and the limit is capped, so a caller passing a
		 * page size straight off a bus argument cannot ask for the whole
		 * router in one reply. */
		names: function(offset, limit) {
			let from = (type(offset) == 'int' && offset > 0) ? offset : 0;
			let take = (type(limit) == 'int' && limit > 0) ? limit : NAMES_PAGE;

			if (take > NAMES_MAX)
				take = NAMES_MAX;

			if (from >= length(sorted))
				return [];

			return slice(sorted, from, from + take);
		}
	};
};
