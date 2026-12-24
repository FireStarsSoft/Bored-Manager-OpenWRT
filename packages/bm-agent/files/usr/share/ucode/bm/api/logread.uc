// The one log read this tree makes. §4.18.
//
// It exists to close a gap two codebases have on the same fact. The app runs
// `logread -l 300 2>/dev/null | grep -E 'pppd|netifd' || true`
// (`openwrt/main/service/command.ts:127`, the `SLOW_COMMAND` list) and feeds
// what comes back to `parsePppoeLogErrors` (`openwrt/main/service/slow.ts:65`),
// which turns it into a per-interface error code
// (`openwrt/main/parse.ts:403-423`) that the model then attaches to any
// interface that is down (`openwrt/main/service/fast.ts:243-247`). Nothing on
// the ROUTER side has ever read a log at all, so a router with no app
// connected has no idea why its PPPoE session will not come up. This is the
// door that lets the daemons ask.
//
// SO THE OUTPUT SHAPE IS NOT THIS FILE'S TO CHOOSE. `parsePppoeLogErrors`
// reads the lines IN ORDER and carries state across them: it remembers which
// interface a `pppd[<pid>]` belongs to and reuses it on later lines from the
// same pid (`openwrt/main/parse.ts:407-413`), and a later `is now up` DELETES an error an
// earlier line recorded (`:415-417`). So `tail()` hands back the router's own
// lines, in the router's own order, deduplicated by nothing and reordered by
// nothing. A `string[]` that has been sorted or uniqued would be a different
// answer to the same question.
//
// WHICH IS ALSO WHY THE DEFAULT IS NO FILTER. The allowlist below is closed at
// two patterns, `pppd` and `netifd`, and the app's single `grep -E 'pppd|netifd'`
// cannot be spelled as one of them - `bm.api.shell_argv`'s `LOG_PATTERN` is
// `/^(pppd|netifd)$/`, an alternation of two whole words and not a regex a
// caller composes (`bm/api/shell_argv.uc:95`). Two calls would each be in order and
// the merge of them would not be, which for the parser above is a different
// answer. So the pppoe path passes `null`; the two named patterns are there
// for a caller that wants the router to do the work and does not need the
// interleaving.
//
// AND THEN THAT CALLER OWES A FILTER OF ITS OWN - this is the half that is
// easy to read past, so it is spelled out. The app's `grep -E 'pppd|netifd'`
// is not a size filter and not an interleaving filter: it is the only thing
// keeping every OTHER daemon's lines out of `parsePppoeLogErrors`, which names
// an interface off a bare `\binterface[ =:]([a-z][a-z0-9_]{0,14})\b`
// (`openwrt/main/parse.ts:410`) and turns `\berror\b|\bfailed\b` into
// `UNKNOWN` (`:398`). An odhcpd, kernel, dnsmasq or hostapd line that carries
// both words therefore INVENTS an error code for an interface that has no
// PPPoE session at all, and `fast.ts:243-247` stamps it onto that interface if
// it is down. Measured on one seven-line sample, the real parser under `tsx`:
// filtered it answers `{}`, unfiltered `{"lan":"UNKNOWN","br0":"UNKNOWN",
// "lan1":"UNKNOWN","wlan0":"UNKNOWN"}`. So a caller on the pppoe path passes
// `null` here and then keeps only the `pppd`/`netifd` lines before it parses.
// `tail(300, null)` is the whole log, which is what it says and not what that
// parser wants.
//
// THE ALLOWLIST IS CLOSED FOR A REASON THAT SURVIVES BEING WRONG ABOUT
// `logread`. Neither ubox's nor BusyBox's C source is vendored in this tree,
// so the `-l`/`-e` spelling `bm.api.shell_argv.logTail` builds is carried from
// §4.18 unverified - its own header says so - and `/sbin/logread` is only
// known to be the ALTERNATIVES name ubox installs under
// (`openwrt-src/package/system/ubox/Makefile:50,70`). A router that reads `-e`
// as something other than a pattern would then be handed whatever the caller
// passed. With two fixed words it cannot be handed a file name, a shell
// operator or a regex that backtracks, whatever `-e` turns out to mean.
//
// TWO DOORS ON THAT ONE RULE, and this is the inner one. `logTail` refuses a
// pattern outside the same set on the way to building an argv; this file
// refuses it before `logTail` is called at all, which is what §4.18's "refused
// before any argv is built" asks for and what makes the refusal name this
// file's contract rather than a builder the caller never spelled. `api/procd`
// and `shell_argv.initd` are the same pair of doors over the init verbs (§4.1).
// Both doors now answer the SAME SHAPE - `{ok:false, reason}` - so a caller
// that reaches the inner one and a caller that reaches the outer one read the
// refusal the same way.
//
// FIVE SECONDS, AND WHAT THAT BOUND IS AND IS NOT.
//   - It is §4.1's ceiling for a short read, and `capture` blocks its caller
//     for the whole of it: a daemon that calls this stops answering ubus,
//     stops its timers and stops its subscribers until the read returns.
//     Thirty seconds of that is a daemon a supervisor would call hung; five is
//     a stutter. That is the whole of why the number is five.
//   - IT IS NOT A BOUND INSIDE A DAEMON THAT HAS OTHER CHILDREN (D44, open
//     item O23). `system()` blocks SIGCHLD and waits for one with
//     `sigtimedwait` (`ucode-src/lib.c:3992-4000`, `:4020-4034`), then breaks
//     out of the wait and calls `waitpid(cld, ...)` with no timeout at all
//     (`:4037-4044`). The signal it consumed came from ANY child - a
//     `uloop.process`, an open `popen` handle - so one unrelated child exiting
//     inside the window means our child is never killed and the call blocks
//     for that child's whole life, with a normal exit status and nothing to
//     say it happened. `api/shell.uc:35-55` records it for every caller, with
//     the two timings it was measured against this tree's own ucode build
//     with: -9 after 501 ms alone, status 0 after 5000 ms with one sibling.
//     A real bound is `loop.process` plus a uloop timer, and it is not built.
//
// WHAT THE FAKE CANNOT PROVE (the D47 rule): `packages/ci/fakes/shell.uc` runs
// nothing and models no clock, so it cannot kill a child and cannot show a
// timeout expiring. The probe therefore does not ask it to - it hands
// `api/shell.attach` a runner that makes the REAL `system()` call with the
// timeout this file chose, against a child that never exits, and reads the
// kill back off the wall clock and the negative status. That the fake also
// does not model `logread`'s own exit statuses is the reason the status rule
// under `tail` is written as this file's rule rather than as a claim about
// ubox.

// WHAT `tail()` ANSWERS (`packages/docs/layers.md#anchor:api-answers`), because it
// used to answer one value for three different things:
//   a `string[]`  the router's own lines, in the router's own order. `[]` is a
//                 VALUE - "no line matched" - and never "not read".
//   a REFUSAL     `{ok:false, reason, detail, ...}` from
//                 `bm.lib.errors.refusal` (`bm/lib/errors.uc:65`, `isRefusal`
//                 at `:102`). Two roads, both the caller's to fix and both
//                 refused forever if retried: a `pattern` outside the closed
//                 allowlist below, and a `count` `bm.api.shell_argv.logTail`
//                 will not put in an argv.
//   `null`        the log was not read: `logread` did not run, answered a
//                 status this file will not read lines out of, or filled the
//                 reply ceiling. Worth retrying and worth reporting.
// The pattern refusal used to be `null` - the same value a killed child
// produces - so a caller could not tell "this door is closed at two words"
// from "the router did not answer", and those two ask for opposite things.
//
// A REFUSAL IS AN OBJECT AND OBJECTS ARE TRUTHY, so `length(tail(n, p))` reads
// the key count of a refusal rather than raising, and `for (let line in
// tail(n, p))` walks its keys. A caller tests `type(answer) == 'array'`, or
// `isRefusal()`, before it walks anything.

import { capture } from 'bm.api.shell';
import { logTail } from 'bm.api.shell_argv';
import { isRefusal, refusal } from 'bm.lib.errors';
import { debug, err } from 'bm.lib.log';
import { replaceText as replace } from 'bm.lib.pattern';

// §4.18's `tail(lines=300, pattern)`, and `command.ts:127`'s `-l 300`.
const DEFAULT_LINES = 300;

// §4.1's short-read ceiling. The header says what it does and does not bound.
const TIMEOUT_MS = 5000;

// The bound on one answer, because these lines can end up inside a ubus reply
// and a router whose log has gone mad must not be able to hand it a megabyte.
// It is A BOUND AND NOT A TRIM: `capture`'s `maxBytes` reaches
// `os.readfile(path, limit)`, which `fopen`s and reads the FIRST `limit` bytes
// (`ucode-src/lib/fs.c:2736`, `:2746-2757`) - so a body that hits this ceiling
// has lost its NEWEST lines and kept its oldest, and its last kept line is
// half a line. For a tail that is the wrong end and for
// `parsePppoeLogErrors` it is the worst one, because the `is now up` line that
// CLEARS an error is always the newest (`openwrt/main/parse.ts:415`). `tail`
// therefore answers NULL for a body that came back at the ceiling rather than
// hand back a complete-looking list of stale lines; see the status rule below.
// Null and not a refusal: the caller's `count` did not produce it - a router
// whose log lines are long enough will hit it at any count - so what happened
// is that the read did not deliver, which is the third answer. The sentence
// still tells the caller that fewer lines is the way out.
//
// The number is not arithmetic over the line count and must not be read as
// any: 1000 lines (`shell_argv.logTail`'s own ceiling) of 300 bytes is 300000,
// which is over this. It is the size of reply this layer is willing to carry,
// and a caller that hits it asks for fewer lines.
const MAX_BYTES = 262144;

// THE CLOSED SET, and the whole of it. `null` is the third accepted value and
// means no `-e` at all - see the header for why that, and not `pppd|netifd`,
// is what the pppoe error path passes.
const PATTERNS = [ 'pppd', 'netifd' ];

/**
 * One POLICY REFUSAL, said twice: the sentence into `logread`, and
 * `{ok:false, reason, detail, ...}` back to the caller.
 *
 * `slug` is what a view renders off (`bm/lib/errors.uc:59-63`); the log
 * wording is unchanged from when this answered null, because
 * `packages/ci/probes` reads some of these sentences by hand.
 */
function refuse(slug, why, extra) {
	let out = (type(extra) == 'object') ? extra : {};

	out.detail = why;

	err('logread.tail refused: ' + why);

	return refusal(slug, out);
}

/** One thing THE LOG DID NOT SAY: null, plus a line an operator can find. Not
 * a refusal - nothing the caller passed produced it, and retrying it is the
 * reasonable thing to do rather than the futile one. */
function unread(why) {
	err('logread.tail: ' + why);

	return null;
}

/** Is this one of the two words, or the absence of one? Membership in a list,
 * not a match against a pattern: a regex here would be a second spelling of
 * the allowlist and the two would drift. */
function allowed(pattern) {
	if (pattern === null)
		return true;

	for (let one in PATTERNS) {
		if (pattern === one)
			return true;
	}

	return false;
}

/** The body as lines, in order, with the trailing empty piece the final
 * newline produces dropped and a CR taken off each - a router logging over a
 * serial console is the one that produces those, and a `\r` on the end of an
 * interface name would make it a different interface to the caller's regex. */
function lines(body) {
	let out = [];
	let rows = split(body, '\n');

	for (let i = 0; i < length(rows); i++) {
		let row = rows[i];

		if (i == length(rows) - 1 && row === '')
			continue;

		push(out, replace(row, /\r$/, ''));
	}

	return out;
}

/**
 * The last `count` lines of the router's log, oldest first: a `string[]`, a
 * REFUSAL, or `null`. The file header says which is which and why they are
 * three values rather than two.
 *
 * `count` defaults to 300 and is bounded by `shell_argv.logTail` (1..1000),
 * whose refusal is the one a caller sees for a bad number - the SHAPE of a
 * line count belongs to the builder, the same way the shape of an init verb
 * does, and restating it here would be two rules to keep in step. THAT
 * REFUSAL IS PASSED STRAIGHT UP: it is a refusal of this call made one layer
 * down, and re-wording it here would only lose its reason. A builder answer
 * that is neither a refusal nor an array earns this file's own refusal, which
 * is what a `null` from the old builder contract lands on.
 *
 * `pattern` is `null`, `'pppd'` or `'netifd'` and nothing else, REFUSED here
 * before an argv exists - `{ok:false, reason:'not-allowed'}` and not the null
 * it used to be, which was the same value a killed `logread` produces.
 *
 * THE STATUS RULE, which is this file's and not a claim about ubox:
 *   - 0 answers the lines - unless the body came back at `MAX_BYTES`, which
 *     is a read that lost its newest lines and answers null for the reason the
 *     constant's own comment gives.
 *   - 0 ALSO CARRIES WHATEVER THE CHILD WROTE TO STDERR, and that is not an
 *     accident of this branch: `capture` redirects with `2>&1`
 *     (`api/shell_capture.uc`'s `redirect()`), where the app's own spelling is
 *     `2>/dev/null` (`openwrt/main/service/command.ts:127`). A `logread` that
 *     warns and then exits 0 therefore hands its warning back as a log line.
 *     Both readers of these lines match on daemon names inside the line
 *     (`openwrt/main/parse.ts:403-423`), so a warning that names none of them is inert -
 *     which is why the merge is left as it is rather than filtered here, where
 *     filtering would also drop a genuine log line that happened to look like
 *     one.
 *   - 1 answers an EMPTY list, and only when the child printed nothing at all.
 *     That is the shape "no line matched" takes, and it must not read as "not
 *     read" or a caller with no PPPoE errors would keep the last ones forever.
 *     The "printed nothing" half is what keeps it safe: `capture` merges
 *     stderr into stdout (`api/shell_capture.uc`'s `2>&1`), so a shell that
 *     could not find `/sbin/logread` also exits non-zero - but it says so in
 *     the same stream, and a status 1 carrying bytes therefore answers null.
 *   - everything else is null: 127 and 255 are a command that never ran
 *     (`api/shell.uc`'s reading of `ucode-src/lib.c:4010-4011`), and a
 *     NEGATIVE status is the child this call killed - the five-second case the
 *     header is about. Answering null for them is what keeps a `command not
 *     found` message out of a parser that would read it as a log line and hand
 *     an interface an error code from it.
 *
 * EVERY ONE OF THOSE STATUS ROADS IS THE THIRD ANSWER AND NOT THE SECOND, and
 * the word used to be "refused" for all of them. None is this layer declining
 * a call: the child ran and did not deliver, which is worth retrying and worth
 * telling an operator about. The two roads that ARE refusals are both above,
 * before anything is spawned.
 */
export function tail(count, pattern) {
	let want = (count === null) ? DEFAULT_LINES : count;

	if (!allowed(pattern))
		return refuse('not-allowed', sprintf('%J', pattern) + ' is not a log pattern - this door is closed at ' + join(' and ', PATTERNS) + ', or null for the whole tail',
			{ allowed: slice(PATTERNS, 0) });

	let argv = logTail(want, pattern);

	if (isRefusal(argv))
		return argv;

	if (type(argv) != 'array')
		return refuse('bad-argument', 'bm.api.shell_argv.logTail answered ' + type(argv) + ' rather than an argv for ' + sprintf('%J', want) + ' lines - a line count is an int from 1 to 1000, and null asks for ' + DEFAULT_LINES, { lines: want });

	let got = capture(argv, TIMEOUT_MS, MAX_BYTES);

	if (isRefusal(got))
		return got;

	if (type(got) != 'object')
		return unread('logread was not run');

	if (got.code === 0) {
		if (length(got.out) >= MAX_BYTES)
			return unread('logread filled the whole ' + MAX_BYTES + '-byte ceiling, so the read was cut at it - and os.readfile cuts from the START, which means the NEWEST lines are the ones missing and the last one kept is half a line. Ask for fewer lines');

		return lines(got.out);
	}

	if (got.code === 1 && got.out === '') {
		debug('logread.tail: nothing matched');

		return [];
	}

	return unread('logread answered status ' + got.code + ' with ' + length(got.out) + ' bytes');
};
