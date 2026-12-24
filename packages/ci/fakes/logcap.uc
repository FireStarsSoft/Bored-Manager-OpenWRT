// What the daemon said, for the probes that need to assert on it.
//
// `bm.log` writes every line with the `warn` builtin, which goes to stderr; the
// runner merges that into the output it shows only when a file fails. So a
// sentence the daemon logs - and several of them are the whole of what an
// operator gets when a write to flash fails - could not be asserted on at all,
// and one repair went in with no probe behind it for exactly that reason.
//
// ucode resolves a global identifier at call time, so replacing `global.warn`
// before the daemon runs catches every line. The real one is kept and still
// called, so a failing probe's output is unchanged and a person reading it sees
// the daemon's log exactly as before.
//
// `debug()` is gated on BM_DEBUG, which the runner does not set, so a probe that
// wants a debug line has to set it - and none should: a sentence that is only
// visible under an environment variable is not one an operator is promised.
//
// No C or daemon source is cited below, unlike every fake beside it: this
// file transcribes nothing vendored - `global.warn` is ucode's own builtin,
// not a stand-in for a router process, and this hijacks the *ucode* runtime's
// own global rather than modelling one of libubus/libuci/libnl/procd's C
// entry points the way `./ubus.uc`, `./uci.uc` and `./rtnl.uc` do theirs.

let lines = [];
let real = null;

/** Start collecting. Safe to call twice; the second call only clears. */
export function start() {
	lines = [];

	if (real === null) {
		real = global.warn;

		global.warn = function(text) {
			push(lines, '' + text);
			real(text);
		};
	}
};

/** Throw away what has been collected, without letting go of the hook. */
export function reset() {
	lines = [];
};

/** Every line, in the order it was written. A copy: the caller may keep it. */
export function captured() {
	let out = [];

	for (let one in lines)
		push(out, one);

	return out;
};

/** The first line matching, or null - which `says` reports as a failure. */
export function find(pattern) {
	for (let one in lines) {
		if (match(one, pattern))
			return one;
	}

	return null;
};

/** How many lines match. */
export function count(pattern) {
	let n = 0;

	for (let one in lines) {
		if (match(one, pattern))
			n++;
	}

	return n;
};

/** Put the real `warn` back. A probe that fails before this still restores it,
 * because the process ends either way - but a probe that goes on to assert
 * about un-captured output needs it. */
export function stop() {
	if (real !== null) {
		global.warn = real;
		real = null;
	}

	lines = [];
};
