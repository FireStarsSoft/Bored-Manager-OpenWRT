// What a probe reports with.
//
// The last line is the whole point. ucode exits 0 on an uncaught exception, so
// a probe that died half way through and a probe that passed are
// indistinguishable by exit status - and a runner that trusted `$?` would call
// every one of these green. So a probe that got to the end says so, and the
// runner looks for that line. `bm-probe-ok` is also spelled in
// scripts/check-ucode.sh; there is nowhere else to put a string a shell and a
// ucode module both have to agree on.
//
// No C or daemon source is cited below, unlike every fake beside it: this
// file is not a fake of a router process at all, it is what a probe asserts
// *with* - `check`/`says`/`resolves`/`report` are this repository's own
// vocabulary, transcribed from nothing vendored.

let wrong = 0;

// The comparison is type-aware, and that is not fussiness. ucode's `!=` is the
// loose one: `0 != false`, `1 != true` and `'' != false` are all FALSE on the
// pinned build, so `check('the write was refused', code, false)` passed for a
// code of 0 - a successful write - and `check('it is armed', n, true)` passed
// for any 1. Every assertion in this repository that compares an answer
// against a boolean was therefore blind in the one direction it existed to
// watch. Found by a T11 refuter counting surviving mutants; the whole tree was
// re-run under the strict compare before it landed and not one existing
// assertion changed verdict (103 files, 0 WRONG), so nothing here was relying
// on the looseness.
export function check(what, got, want) {
	if (type(got) != type(want) || got != want) {
		printf('  WRONG %s: got %J, wanted %J\n', what, got, want);
		wrong++;
		return false;
	}

	printf('  ok    %s = %J\n', what, got);
	return true;
};

/** For a sentence: that it says the thing somebody will need to read. */
export function says(what, text, pattern) {
	return check(what, (type(text) == 'string' && match(text, pattern)) ? true : false, true);
};

/**
 * Reaching a name is the check, and finishing the call is not.
 *
 * ucode resolves an identifier when it compiles the function that mentions it,
 * so a callee declared below its caller is a global load that raises the first
 * time the line runs. That is the failure being looked for here. Anything else
 * means the name resolved and the call simply could not finish against a stub
 * router, which is expected and not a failure.
 */
export function resolves(what, fn) {
	try {
		fn();
		printf('  ok    %s: resolved\n', what);
		return true;
	}
	catch (e) {
		if (match('' + e, /undeclared variable/)) {
			printf('  WRONG %s: REFERENCE ERROR - %s\n', what, e);
			wrong++;
			return false;
		}

		printf('  ok    %s: resolved (stopped later: %s)\n', what, e);
		return true;
	}
};

export function report() {
	if (wrong) {
		printf('  %d WRONG\n', wrong);
		exit(1);
	}

	printf('bm-probe-ok\n');
	exit(0);
};

let replies = {};

/**
 * The union of one method's reply keys, across every call a probe makes to
 * it - not just the first. A probe reaches one branch per call, and a
 * baseline built off a single call would only ever record that branch's
 * keys; calling this after each one instead keeps every key any branch has
 * answered with, which is the whole of what a "the reply surface must never
 * shrink" gate has to compare against.
 *
 * Called with `method` as `null` it does the opposite: hands back what has
 * been recorded so far, methods and their keys both sorted, rather than
 * recording anything - which is what lets one baseline probe emit the whole
 * table at the end without this file growing a second export just to read
 * its own state back.
 *
 * A reply that is not an object is REFUSED, loudly, rather than recorded as
 * a method with no keys. This function produces the entire 2.5.0 contract
 * anchor, and a handler answering something unexpected used to leave an
 * entry that looked like a method which simply answers nothing - which is
 * exactly what a shrinking reply surface looks like too. Returns true when
 * it recorded, false when it refused, so a caller can assert on it.
 */
export function recordReply(method, obj) {
	if (method === null) {
		let out = {};
		for (let name in sort(keys(replies)))
			out[name] = sort(keys(replies[name]));
		return out;
	}

	if (!exists(replies, method))
		replies[method] = {};

	if (type(obj) != 'object') {
		printf('  WRONG recordReply(%s): the reply is %s, not an object - a method that answers a non-object records as a method with no keys, which is what a vanished reply surface also looks like\n',
			method, type(obj));
		wrong++;
		return false;
	}

	for (let key in keys(obj))
		replies[method][key] = true;

	return true;
};
