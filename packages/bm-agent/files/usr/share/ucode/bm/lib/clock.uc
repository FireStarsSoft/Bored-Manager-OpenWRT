// What time it is, and how long something took - as two different questions.
//
// `now()` is the wall clock, in seconds since the epoch. It is what a
// deadline, a lease expiry and a snapshot's timestamp are written in, because
// those have to mean the same thing to a person reading them later.
//
// `millis()` is the monotonic clock, in milliseconds. It is what one pass of a
// reconciler is measured with, because the wall clock moves: ntpd stepping a
// router's time at boot - which on a router with no RTC is every boot - makes
// a pass that took 40 ms look like it took eleven hours, or minus eleven.
// `clock(true)` is CLOCK_MONOTONIC (`ucode-src/lib.c:5159`) and answers
// `[seconds, nanoseconds]` (`:5166-5169`), or null when `clock_gettime` fails
// (`:5163-5164`).
//
// Both are injectable, so a probe can freeze time. That matters more than it
// sounds: every timeout, grace period and re-arming timer in this tree is a
// comparison against one of these two, and a probe that cannot move them can
// only assert that something happened, never that it happened at the right
// moment. `bm/wanbind/model/direct_plan.uc:60` is a 120-second release grace and
// `bm/wanbind/ctl/direct.uc:109` a 300-second retry backoff - two numbers a probe
// has to be able to walk past without sleeping for five minutes.
//
// The port: `millis()` is `bm/wanbind/ctl/direct.uc:128-131`, unchanged apart from the
// injection and a `length()` test on the array `clock()` returns.

// `{now, millis}`, or null for the real clocks. Module-level state rather than
// a parameter on every call, because the whole point is that a caller deep
// inside a pass asks the time without knowing a probe replaced it.
let source = null;

/**
 * Hand in the two readings, or null to put the real clocks back.
 *
 * Either key may be absent: a probe that only needs to freeze the wall clock
 * passes `{now: ...}` and keeps a real monotonic clock underneath, which is
 * what a test of a deadline wants and a test of a duration does not.
 */
export function attach(injected) {
	source = (type(injected) == 'object') ? injected : null;
};

/** Seconds since the epoch, or 0 if the clock cannot be read at all. */
export function now() {
	if (source != null && type(source.now) == 'function')
		return source.now();

	let stamp = time();

	return (type(stamp) == 'int') ? stamp : 0;
};

/**
 * Milliseconds off the monotonic clock, or 0 if it cannot be read.
 *
 * 0 rather than null because every caller subtracts two of these, and a null
 * in that arithmetic is a duration of null rather than a duration of nothing.
 * Two readings that both failed answer a duration of 0, which is the honest
 * answer to "how long did this take" when nothing could be timed.
 */
export function millis() {
	if (source != null && type(source.millis) == 'function')
		return source.millis();

	let tick = clock(true);

	if (type(tick) != 'array' || length(tick) != 2)
		return 0;

	return tick[0] * 1000 + tick[1] / 1000000;
};
