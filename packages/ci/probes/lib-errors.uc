// The refusal shape, and the two clocks a probe can freeze.
//
// §4's second convention is the whole of what `bm.lib.errors` is for: `null`
// means "not read", never "empty", and **a policy refusal is never `null`**. A
// caller that cannot tell "the system did not answer" from "this tree declined
// to ask" renders a router as empty when it is only unreachable, or as broken
// when it is only being careful - so the assertions below are as much about
// what a refusal is NOT as about what it is.
//
// The clock is here rather than in a file of its own because the two answer the
// same kind of question for a probe: `errors` lets it assert on a refusal
// without a router, `clock` lets it assert on a deadline without waiting for
// one. `bm/wanbind/direct.uc:105` is a 120-second release grace and `direct.uc:118` a
// 300-second retry backoff, and a probe that could not move the clock could
// only ever assert that something happened, never that it happened on time.

import { ok, refusal, internal, isOk, isRefusal, reasonOf } from 'bm.lib.errors';
import { attach, now, millis } from 'bm.lib.clock';

import { check, report } from 'probe';

// -------------------------------------------------------------------- ok()

let good = ok({ bindings: 3, read: true });

check('a success says so', good.ok, true);
check('and carries what the caller answered with', good.bindings, 3);
check('all of it', good.read, true);
check('a success with nothing to add is still a success', ok(null).ok, true);
check('and null is not a shape to copy keys out of', length(keys(ok(null))), 1);

// A read-back of a section that happens to carry its own `ok` option must not
// be able to turn a success into a refusal on the way out.
check('the envelope wins over a key the payload brought with it',
	ok({ ok: false, readBack: 1 }).ok, true);

// --------------------------------------------------------------- refusal()

let no = refusal('too-large', { known: 4200, max: 4000 });

check('a refusal says no', no.ok, false);
check('and it is false, not null - the distinction the whole file is for',
	no.ok === null, false);
check('the reason is the slug the view renders from', no.reason, 'too-large');
check('and the numbers the sentence needs come with it', no.known, 4200);
check('all of them', no.max, 4000);
check('a refusal with nothing else is still well formed', refusal('nope', null).reason, 'nope');
check('the reason is trimmed', refusal('  nope  ', null).reason, 'nope');

// A refusal with no reason is a bug in the caller, and it has to stay visible.
// The alternative is a well-formed refusal that reads as though somebody
// decided something.
check('a refusal given no reason still refuses', refusal('', null).ok, false);
check('and says that nobody gave one', refusal('', null).reason, 'no-reason-given');
check('null is not a reason either', refusal(null, null).reason, 'no-reason-given');

check('a payload cannot overwrite the reason', refusal('real', { reason: 'fake' }).reason,
	'real');
check('nor the verdict', refusal('real', { ok: true }).ok, false);

// ---------------------------------------------------------------- internal()

let boom = internal('unhandled');

check('the fence answers a refusal', boom.ok, false);
check('with its reason', boom.reason, 'unhandled');
check('and the one marker that says a view should not read this as policy',
	boom.internal, true);
check('a policy refusal carries no such marker', no.internal, null);

// ------------------------------------------------------- the three readers

check('isOk sees a success', isOk(good), true);
check('and not a refusal', isOk(no), false);
check('isRefusal sees a refusal', isRefusal(no), true);
check('and not a success', isRefusal(good), false);

// The one that matters. `null` is "the system did not answer" and is neither.
check('null is not a success', isOk(null), false);
check('and null is not a refusal - it is the absence of an answer',
	isRefusal(null), false);
check('an object with no verdict is neither', isRefusal({ rows: [] }), false);
check('nor is a string', isOk('ok'), false);

// The `===` in both, which nothing else here can see. `probe.check` compares
// with `!=`, and `1 != true` and `0 != false` are both false on the pinned
// build, so loosening either comparison to `==` passes every vector above. A
// section read back with `option ok '1'` coerced to an int is a verdict nobody
// gave, and telling a real verdict from a coerced one is half of what the file
// is for - the other half, telling a refusal from an absent answer, is asserted
// two lines up.
check('a payload that carries ok as an int is not a verdict', isOk({ ok: 1 }), false);
check('and a nought is not a refusal', isRefusal({ ok: 0 }), false);
check('isOk answers a bool', type(isOk(good)), 'bool');
check('and so does isRefusal', type(isRefusal(null)), 'bool');

check('reasonOf reads a refusal', reasonOf(no), 'too-large');
check('and answers empty for a success', reasonOf(good), '');
check('and empty for null, so a view may render it without testing first',
	reasonOf(null), '');

// ------------------------------------------------------------- the clocks

let real = now();
let realTicks = millis();

check('the wall clock answers an int', type(real), 'int');
check('and a plausible one - past 2020', real > 1577836800, true);
check('the monotonic clock answers an int too', type(realTicks), 'int');
check('and a non-negative one', realTicks >= 0, true);

// The real clock, read against `clock(true)` in this file rather than against
// itself. Everything above is satisfied by a `millis()` that answers a constant
// 0 for ever, or that answers seconds - and the numbers it is compared with are
// `direct.uc:105`'s 120-second grace and `direct.uc:118`'s 300-second backoff,
// so the unit is the whole of what those comparisons mean. `clock(true)` is
// CLOCK_MONOTONIC and answers [seconds, nanoseconds] (`ucode-src/lib.c:5159,
// :5166-5169`); the drift below is one function call wide, so 50 ms is generous
// and one-sided - seconds instead of milliseconds reads as a large negative.
let tick = clock(true);
let drift = millis() - (tick[0] * 1000 + tick[1] / 1000000);

check('the monotonic clock is not a constant', millis() > 0, true);
check('and it is clock(true) in milliseconds - not seconds, not the tick alone',
	drift >= 0 && drift < 50, true);
check('and it moves forward, never back', millis() >= realTicks, true);

// Frozen. Both keys, then one, then none - because a probe of a deadline wants
// a frozen wall clock over a real monotonic one, and this is what says it can
// have exactly that.
attach({ now: () => 1000, millis: () => 5000 });

check('a frozen wall clock stays where it was put', now(), 1000);
check('and does not move between two reads', now(), 1000);
check('a frozen monotonic clock too', millis(), 5000);

let stamp = 100;
attach({ now: () => stamp });

check('a clock a probe steps by hand reads where it is', now(), 100);
stamp = 400;
check('and where it is stepped to', now(), 400);
check('while the monotonic clock underneath is still the real one',
	millis() >= realTicks, true);

attach(null);

check('and detaching puts the real wall clock back', now() >= real, true);
check('and the real monotonic clock', millis() >= realTicks, true);

attach('nope');
check('a non-object is not a clock source, so the real one stays',
	now() >= real, true);

report();
