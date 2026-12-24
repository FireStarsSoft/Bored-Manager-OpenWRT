// The two guard wrappers, in the layer that was built for them.
//
// `withGuard` and `withGuardAsync` are what a mutating verb on any of the
// three daemons runs inside: they read the guard policy, ask `bm.agent` to
// arm a countdown, run the caller's controller, and hang the guard record off
// its reply. §5.2's closed arming list is who calls them - `bm.wanbind`
// `bind, bind_many, unbind, unbind_many, instance_set, instance_delete,
// settings_set`; `bm.pppoe` `pool_create, pool_add, pool_set, pool_delete,
// settings_set`; `bm.agent` `config_restore`, `update_apply`,
// `update_rollback` - and the policy table they implement is §5.2's, one row
// at a time, in `route()` below.
//
// WHY THERE IS A `bm/ctl/` AT ALL, WHICH IS THE WHOLE POINT OF THIS FILE.
// These two need three things at once and no layer in the model as it stood
// gave all three:
//
//   every feature has to reach them   `bm-wanbind`, `bm-pppoe-pool` and
//                                     `bm-agent` all call them, so they
//                                     cannot live inside one feature:
//                                     `packages/docs/layers.md#anchor:feature-scoping`
//                                     refuses `ctl -> ctl` across features.
//   they call `api/ubus`              so `lib` and `model` are out; neither
//                                     may import api at all.
//   they hold a chain of coordination four steps across two subsystems with a
//                                     policy between them, which is the
//                                     definition of what `api` may not do
//                                     (`packages/docs/layers.md#anchor:api-independence`).
//                                     D80/D84 moved them OUT of `api/guard.uc`
//                                     for exactly that reason.
//
// T37 left them in `bm/guard.uc`, layer `legacy` - the one layer that carries
// no edge rule, which is not a home but the absence of one - and recorded it
// as O75 with a deadline of T47, when `bm-pppoe-pool` and `bm-wanbind` stop
// being `legacy` and their controllers can no longer import an agent one.
//
// THE DESIGN OWNER'S RULE, AND WHAT IT DECIDED (2026-09-10, D141). "The
// router's internal API must be independent, single-feature and optimised,
// because it talks to the router directly. Where coordination is needed it
// moves to another layer; where no layer meets the requirement, use a SUPPORT
// CONTROLLER beside the main controllers to marshal these tasks, or write a
// custom library the controller can use." That closes the question without
// weakening `api`: the first escape - a named `api-independence` exception
// for `api/guard.uc` - is refused by the rule's own first clause, and the
// second one is this file. `bm/ctl/` is `ctl`, so it may import `api` and
// hold policy; it carries NO FEATURE, so `anchor:feature-scoping` does not
// apply to it in either direction and all three features may import it.
// `table:paths` gained the shape in the same diff.
//
// A SUPPORT CONTROLLER IS NOT A DUMPING GROUND, and the bar is written into
// `layers.md#anchor:shared-ctl` rather than left here: a file belongs in
// `bm/ctl/` only when more than one FEATURE calls it and it needs `api`. One
// caller means it belongs to that caller's feature; no `api` means it is a
// `lib` or a `model`, and those two layers stay the first answer. Two files
// were weighed against that bar at T38 and only this one passed - the other,
// the six UCI package names `api/uci_text` and `agent/model/snapshot_meta`
// each held privately, needs no OpenWrt contact at all and became
// `bm/lib/uci_packages.uc` (O78).
//
// WHAT STAYED IN `api/guard.uc`: `policy()`, and nothing else. Reading one
// uci option is a read of one primitive through its own door, which is api
// work, and it is imported below.
//
// WHAT IS NOT HERE: the guard STATE MACHINE - `arm`, `confirm`, `cancel`,
// `expire`, `status`, the record under `/etc/bm/guard.json` and the snapshot
// it takes. That is one feature's (the agent owns `/etc/bm/**`) and it lives
// at `bm/agent/ctl/guard.uc` since T37 (D134). These wrappers never call it
// in process: they reach it over the BUS, as `bm.agent guard_arm` and
// `bm.agent guard_status`, because on two of the three daemons that state
// machine is in a different process. That is why this file imports no
// controller and why the split is not a cost.
//
// Layer: ctl, no feature (ceiling 700 code lines,
// `packages/docs/layers.md#table:layers`).
//
// EVERY `bm/<name>.uc:NN` BELOW NAMES A LINE OF THE 2.5.0 BODY, NOT OF WHAT
// IS AT THAT PATH NOW. `bm/guard.uc`, `bm/agent.uc` and the rest became SHIMS
// at T37; the numbers are kept because a reader comparing this against the
// release it came from needs to know where each decision sat, and `git show`
// is where that file is. Citations into files that are still LIVE were
// audited line by line. No gate can see either kind: `check-docs.mjs` reads
// `packages/docs/` and nothing else.

import { err, notice } from 'bm.lib.log';
import { refusal } from 'bm.lib.errors';
import { policy } from 'bm.api.guard';
import { call as busCall, callAsync as busCallAsync } from 'bm.api.ubus';

const OBJECT = 'bm.agent';
const ARM = 'guard_arm';
const STATUS = 'guard_status';

// `bm/agent/ctl/guard.uc:126`, verbatim - and the citation used to say
// `bm/guard.uc:88`, which had drifted five lines before the state machine
// left this file at all (O68). Both halves of the pair are now one file
// apart, so the drift is visible instead of silent. See the header.
const ALREADY = 'a guard is already armed - confirm or cancel it first';

// §5.2's word for it, kept a slug because that is what `bm.lib.errors.refusal`
// asks a reason to be and what a view renders from.
const MISMATCH = 'guard-mismatch';

// `arm()` builds the snapshot id as `'guard-' + reason`
// (`bm/agent/ctl/guard.uc:243`) and `agent.uc:193` passes a caller's empty
// string straight through, which would make a snapshot called `guard-`. So a
// reason is never empty by the time it leaves this file.
const DEFAULT_REASON = 'guard';


/** The reason the snapshot is named after; never empty. */
function reasonOf(reason) {
	let said = (type(reason) == 'string') ? trim(reason) : '';

	return length(said) ? said : DEFAULT_REASON;
}

/** What `guard_arm` is sent. `timeout` is included ONLY where the caller named
 * a positive int, because an absent key is `bm.agent`'s own 120 s default
 * (`agent.uc:190,192` declares it and turns 0 or absent into `null`;
 * `bm/agent/ctl/guard.uc:220` then takes `DEFAULT_TIMEOUT`, `:99`) and a
 * caller that says nothing should keep getting it. See the header. */
function armArgs(reason, timeout) {
	let out = { reason: reasonOf(reason) };

	if (type(timeout) == 'int' && timeout > 0)
		out.timeout = timeout;

	return out;
}

/** Which of the table's three behaviours this call takes: run, arm, or join
 * the snapshot the caller named. The policy is read only where the caller
 * said nothing, which is the only row it decides. */
function route(guardArg) {
	// The bool `bm.agent`'s own verbs send, mapped rather than coerced away.
	// The header's "`guard` IS A STRING ON THE DAEMONS AND A BOOLEAN ON
	// `bm.agent`" paragraph is why coercing it away inverted both rows.
	if (type(guardArg) == 'bool')
		return { mode: guardArg ? 'arm' : 'off' };

	let sent = (type(guardArg) == 'string') ? trim(guardArg) : '';

	// The two KEYWORDS are folded exactly as `policy()` folds the uci value;
	// `want` below keeps the caller's own spelling, because a snapshot id is
	// case-sensitive - `arm()` builds it as `'guard-' + reason`
	// (`bm/agent/ctl/guard.uc:243`) out of whatever the caller called its verb.
	// Folding
	// only one of the two, which is what this did, read `guard:'OFF'` as a
	// snapshot id and REFUSED the write as a mismatch: the one direction this
	// file does not fail in.
	let word = lc(sent);

	if (word == 'off')
		return { mode: 'off' };

	if (sent == '')
		return { mode: (policy() == 'auto') ? 'arm' : 'off' };

	if (word == 'arm')
		return { mode: 'arm' };

	return { mode: 'join', want: sent };
}

/**
 * `route`, for the one caller that has to arm without either wrapper.
 *
 * `bm.agent config_restore` is on §5.2's arming list with the other two
 * `bm.agent` verbs, and it cannot use `withGuard` or `withGuardAsync`: both
 * reach `guard_arm` over the BUS (the header's "in process: they reach it
 * over the BUS" paragraph), which for `bm.agent` would be a synchronous call
 * to its own object from inside its own uloop. So `bm/agent/ctl/guard.uc`
 * arms in process and asks this function which row it is on - one table, read
 * by both, rather than the same three rows spelled a second time somewhere a
 * later fix would not reach.
 *
 * Declared after `route` because this build resolves a name when the line
 * runs, not when the file is compiled, and nothing here is hoisted.
 */
export function routeGuard(guardArg) {
	return route(guardArg);
};

/** The `guard` key of an unguarded run. A `reason` is present only where one
 * was MEANT to be armed and could not be - `'off'` and the `off` policy are
 * deliberate, and say nothing, AND NEITHER DOES A REFUSAL: a call that never
 * ran must not come back in the same shape as one that ran without a net,
 * because a surface renders that shape as a warning about a change it has
 * already made. `ok:false` and the top-level `reason` are the whole of a
 * refusal, and rows 1 and 6 are the shape it borrows. */
function loose(why) {
	return (why == null) ? { armed: false } : { armed: false, reason: why };
}

/** Whatever the far end said about why, or a sentence saying it said nothing. */
function sentenceOf(answer) {
	return (type(answer) == 'object' && type(answer.reason) == 'string')
		? answer.reason
		: 'bm.agent said nothing about it';
}

/**
 * `guard_arm`'s answer, as one of the table's rows. Two levels fail
 * separately and mean different things: `answer.ok` is the BUS (status 4 - no
 * such object, the agent is stopped - or 7, or 10), `answer.data.ok` is the
 * agent's own verdict. Only one verdict refuses; see the header.
 */
function armed(answer) {
	if (type(answer) != 'object' || answer.ok !== true)
		return { guard: loose('bm.agent did not answer guard_arm: ' + sentenceOf(answer)) };

	let said = answer.data;

	if (type(said) != 'object')
		return { guard: loose('bm.agent answered guard_arm with no record') };

	if (said.ok !== true) {
		if (said.reason == ALREADY)
			return { refuse: ALREADY };

		return { guard: loose('bm.agent could not arm a guard: ' + sentenceOf(said)) };
	}

	return { guard: { armed: true, snapshot: said.snapshot, deadline: said.deadline } };
}

/**
 * `guard_status`'s answer against the snapshot id the caller named. The join
 * is the ONE place a caller runs under a guard it did not arm [F20], and it
 * holds only where the active guard IS that snapshot: nothing armed, or
 * something else armed, is `guard-mismatch`.
 *
 * AN UNREACHABLE AGENT IS THE TABLE'S LAST ROW HERE TOO - there is no guard to
 * join on a router whose agent is stopped, and the write still has to land.
 * §5.2's row 9 reads "any policy that would ARM" in its first column and a
 * join is not arming, so the design as written sends this cell to row 5's
 * `guard-mismatch` refusal instead; that would leave a router whose agent died
 * between the arm and the work unable to take ANY write from a caller holding
 * a snapshot id, which is the outcome `openwrt/main/agent/jobs.ts:121-128`
 * exists to avoid and the opposite of row 9's own point. Row 9's second column
 * is `any`, so this file reads the table by that column. Recorded for the
 * design owner rather than decided silently in a header: the cell wants
 * spelling out in §5.2.
 */
function joined(answer, want) {
	if (type(answer) != 'object' || answer.ok !== true)
		return { guard: loose('bm.agent did not answer guard_status: ' + sentenceOf(answer)) };

	let said = answer.data;

	if (type(said) != 'object')
		return { guard: loose('bm.agent answered guard_status with no record') };

	// `!==`, not `!=`: ucode's loose compare would let a caller's `'0'` join an
	// agent that answered the int `0` [D40]. `want` is always a string, so on a
	// real snapshot id this is the same compare it was.
	if (said.armed !== true || said.snapshot !== want)
		return { refuse: MISMATCH };

	return { guard: { armed: true, joined: true, snapshot: said.snapshot, deadline: said.deadline } };
}

/**
 * Run the operation and hang the guard record off its own reply. §4's first
 * convention: `fn` is the caller's controller and this file is between it and
 * a bus, so nothing it raises crosses the boundary.
 *
 * The reply is COPIED rather than edited - a controller may answer a shared
 * or cached object - and `ok` is whatever `fn` decided, never rewritten here:
 * a guarded verb that refuses on its own terms is still a refusal.
 */
function under(fn, guard) {
	let out;

	if (guard.armed !== true && type(guard.reason) == 'string')
		notice('guard: running unguarded - ' + guard.reason);

	try {
		out = (type(fn) == 'function') ? fn() : null;
	}
	catch (e) {
		out = refusal('the guarded call raised: ' + e, null);
	}

	if (type(out) != 'object')
		out = refusal('the guarded call answered ' + type(out) + ', not a reply', null);

	let reply = {};

	for (let key in out)
		reply[key] = out[key];

	reply.guard = guard;

	return reply;
}

/** A decided row, as the reply the caller gets. A refusal never runs `fn`. */
function answerFor(step, fn) {
	return (step.refuse != null)
		? refusal(step.refuse, { guard: loose(null) })
		: under(fn, step.guard);
}

/** The injected caller is `api/ubus.call`'s shape and may be a stranger's
 * function, so it is fenced like any other callback this layer holds. */
function asked(ask, method, args) {
	try {
		return ask(OBJECT, method, args);
	}
	catch (e) {
		return { ok: false, reason: 'the injected caller raised: ' + e };
	}
}

/**
 * The same, for `api/ubus.callAsync`'s shape. `land` is latched: a caller that
 * answers its callback AND then raises would otherwise reply twice, and the
 * second reply on a deferred ubus request is a refusal the handler never sees
 * (`ucode-src/lib/ubus.c:1124-1125`).
 */
function askedAsync(ask, method, args, land) {
	let landed = false;

	// A TRY AROUND `land`, WHICH IS NOT THE SAME FENCE AS `withGuardAsync`'s.
	// That one wraps the caller's `done`; this one wraps everything `land` does
	// BEFORE reaching it - `armed`, `joined` and `answerFor`, which read a bus
	// answer somebody else shaped. Both are needed and neither subsumes the
	// other. Inside the latch on purpose: `landed` is already true when `land`
	// is entered, so a road that raises cannot be retried by the road that
	// comes second.
	let once = (answer) => {
		if (landed)
			return null;

		landed = true;

		try {
			return land(answer);
		}
		catch (e) {
			err('guard: the done() callback raised and was contained here; the request it was answering is now unanswered: ' + e);

			return null;
		}
	};

	let sent;

	try {
		sent = ask(OBJECT, method, args, once);
	}
	catch (e) {
		once({ ok: false, reason: 'the injected caller raised: ' + e });

		return true;
	}

	// THE CALLBACK IS NOT THE ONLY DOOR, and this branch is the table's last row
	// on the deferred side. `api/ubus.callAsync` has failures it reports in its
	// RETURN VALUE with `cb` never invoked - a name the bus will not resolve is
	// one, and a stopped `bm-agent` is exactly that - so a `land` waiting on the
	// callback alone would never reply, and the handler's already-deferred
	// request would die at UBUS_STATUS_TIMEOUT with no write. The header's
	// paragraph (2) is the C. `landed` keeps it safe on the refusals that DO
	// answer first: those have already run, and `once` is a latch.
	if (!landed && type(sent) == 'object' && sent.ok !== true)
		once(sent);

	return true;
}

/**
 * The synchronous door: `bm-agent`'s own in-process controllers and `bmctl`,
 * neither of which is holding a loop a deferred reply could land on [F41].
 * `caller` defaults to `api/ubus.call` and takes its shape,
 * `(object, method, args)`. `timeout` is the arm window in seconds and is sent
 * only where it is a positive int; see the header.
 */
export function withGuard(guardArg, reason, fn, caller, timeout) {
	let step = route(guardArg);
	let ask = (type(caller) == 'function') ? caller : busCall;

	if (step.mode == 'off')
		return under(fn, loose(null));

	if (step.mode == 'arm')
		return answerFor(armed(asked(ask, ARM, armArgs(reason, timeout))), fn);

	return answerFor(joined(asked(ask, STATUS, {}), step.want), fn);
};

/**
 * Would this call arm a guard? The question an O102 pre-flight has to ask
 * before it spends anything deciding a refusal.
 *
 * WHY THIS EXISTS, WHICH IS A REGRESSION T52 PUT THERE ITSELF. A pre-flight
 * buys one thing: a refusal that would have cost `bm.agent` a snapshot and a
 * live countdown now costs neither. On the `off` and `join` roads there is no
 * arm to save - `off` is the shipped default on every router today and what
 * every probe and every `bmctl --no-guard` sends, and a `join` is running under
 * a snapshot somebody else already paid for - so on those two roads the
 * pre-flight is pure cost. That is fine where the checks are arithmetic over
 * the caller's own arguments, and NOT fine where they read the router:
 * `bm/pppoe/ctl/pools.uc`'s `gate()` dumps netifd, reads `/sys`, and walks the
 * whole of `/etc/config/network`, so a pre-flight in front of it made every
 * ACCEPTED pool write do all of that twice - on the exact verb §7 already
 * counts as expensive at 5000 sessions.
 *
 * So the callers that read the router ask this first and answer `null` - "I
 * have nothing cheap to say" - when nothing would arm, which puts the `off`
 * road back to byte-for-byte what it ran before T52. The callers that do not
 * read the router deliberately do NOT ask (`bm/pppoe/ctl/settings.uc`: three
 * integer comparisons, and since D285 the only copy of that check).
 *
 * The cost of asking is `route()` running twice on the arming road, which on
 * the one row that reads anything - a caller that said nothing, so `policy()`
 * reads one uci option - is one extra uci get to save a netifd dump. The two
 * `route()` calls cannot disagree: `policy()` is a read of a file that no verb
 * on this road writes.
 */
export function wouldArm(guardArg) {
	return route(guardArg).mode == 'arm';
};

/**
 * A verb's own refusal, answered WITHOUT arming anything (O102).
 *
 * `withGuardAsync` arms BEFORE it runs `fn`, which is correct for a write - the
 * snapshot has to exist before the risk - and wrong for a call that was never
 * going to write at all. A `settings_set {counter_interval: 0}` typed one digit
 * short cost `bm.agent` a snapshot and a live countdown before this object's
 * own range check refused it; worse, the agent refuses a SECOND arm while one
 * is live (`ALREADY`, above), so the corrected command sent a second later was
 * refused too, and the operator was locked out by their own typo until the
 * countdown expired.
 *
 * The fix is not in this file's wrappers - a wrapper cannot know which of a
 * caller's refusals are free - it is that a verb runs its PURE refusals before
 * it reaches one, and answers them through here. What this adds is the one
 * thing a caller must not have to reinvent: the reply shape. It is exactly the
 * shape `answerFor` already uses for a decided refusal - `loose(null)`, no
 * `reason` on the guard record - and `loose`'s own header says why that
 * matters: a call that never ran must not come back looking like one that ran
 * without a net, because a surface renders that as a warning about a change it
 * has already made.
 *
 * `done` is fenced the way `withGuardAsync` fences it, for the same reason and
 * with the same sentence in the log: on the deferred road the caller's `done`
 * is holding a live ubus request, and a raise that escaped here would take the
 * daemon's uloop with it.
 *
 * `extra` is merged first so it can carry a verb's own keys - `findings` from a
 * spec gate, the `id` a caller sent - and can never overwrite `ok`, `reason` or
 * `guard`.
 */
export function refusedBeforeGuard(reason, extra, done) {
	let out = refusal(reason, extra);

	out.guard = loose(null);

	let handOver = (type(done) == 'function') ? done : (value) => value;

	try {
		return handOver(out);
	}
	catch (e) {
		err('guard: the done() callback raised and was contained here; the request it was answering is now unanswered: ' + e);

		return null;
	}
};

/**
 * The daemon's door. The handler has already deferred its request (§4.7's
 * `{deferred:true}` marker) and MUST hold it alive in `done` - the header's
 * open-item O35 paragraph is that rule and its C.
 *
 * `done(reply)` runs when the arm answer has arrived AND `fn` has run, never
 * after only one of the two: `fn` runs inside the reply callback, so the
 * ordering is not a promise this file makes but the only shape it has.
 *
 * `done` IS ALWAYS CALLED, exactly once, INCLUDING WHERE THE BUS NEVER ANSWERS
 * AT ALL (`askedAsync`'s return-value door). A handler that has deferred its
 * request has no other way back, and `timeout` is `withGuard`'s.
 */
export function withGuardAsync(guardArg, reason, fn, caller, done, timeout) {
	let step = route(guardArg);

	// THE CALLER'S `done` IS INVOKED FROM THREE ROADS AND FENCED ON ONE LINE.
	// The `off` road below calls it straight, with no bus in the picture at
	// all; `askedAsync`'s catch calls it; and so does its return-value road.
	// None of the three had a try until a T30 critic said so, and a `done`
	// that raised - a controller formatting a reply is enough - escaped
	// through `withGuardAsync` and, on the deferred path, took the daemon's
	// uloop with it. Fencing the FUNCTION rather than the three call sites is
	// what makes that true for a fourth road nobody has written yet.
	//
	// A raise here leaves the request UNANSWERED, and the log line says so:
	// there is nothing this file can reply on the caller's behalf that would
	// not be a reply the caller did not write.
	let handOver = (type(done) == 'function') ? done : (value) => value;
	let reply = function(value) {
		try {
			return handOver(value);
		}
		catch (e) {
			err('guard: the done() callback raised and was contained here; the request it was answering is now unanswered: ' + e);

			return null;
		}
	};

	if (step.mode == 'off')
		return reply(under(fn, loose(null)));

	let ask = (type(caller) == 'function') ? caller : busCallAsync;

	let land = (answer) => reply(answerFor((step.mode == 'arm')
		? armed(answer)
		: joined(answer, step.want), fn));

	if (step.mode == 'arm')
		return askedAsync(ask, ARM, armArgs(reason, timeout), land);

	return askedAsync(ask, STATUS, {}, land);
};
