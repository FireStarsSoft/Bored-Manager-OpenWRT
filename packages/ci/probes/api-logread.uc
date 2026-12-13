// `bm.api.logread` driven for real: the closed pattern allowlist, the argv,
// the status rule, the lines that come back - and, at the end, a child that
// will not exit, killed by the timeout this module chose. §4.18.
//
// TWO RUNNERS, AND THE SECOND ONE IS THE POINT.
//
// The first is `packages/ci/fakes/shell.uc`, the shared recorder, which since
// F01 models the seam `api/shell_capture` actually injects rather than the
// pre-D43 one: it is handed the `/bin/sh -c` wrapper that file builds
// (`bm/api/shell_capture.uc:188-195`, `:254`), it obeys the redirect at the end of
// that string by writing the armed body into the fs fake, and it answers an
// INT - which is the only thing `shell_capture.uc:266-274` will accept. So
// every assertion below about what `tail()` returned is an assertion about a
// file `api/fs.readText` read out of the fake store (`:262`). This probe used
// to carry its own copy of that shell, one of three in the tree; the copy is
// gone and the assertions are unchanged.
//
// The second calls the REAL `system()` - the one this whole file is about -
// with the timeout `api/logread` handed down, against a `/bin/sh -c 'exec
// sleep 900'` that will not exit on its own. Nothing is simulated: the kill is
// a kill, the status comes back out of `waitpid`, and the elapsed time is read
// off `bm.lib.clock.millis()`. `packages/ci/fakes/shell.uc` runs nothing and
// models no clock - its own header says so - so a fake could only ever agree
// that -9 means killed; this is the assertion that a daemon calling
// `logread.tail` stops for five seconds and not for thirty, which is the whole
// reason §4.18 names five. It is attached over the shared recorder for that
// one section, which is why the counted assertions above it all come first.
//
// WHAT THAT SECOND RUNNER DOES NOT PROVE, said here so the next reader does
// not have to derive it: the child it kills is a `sleep`, not the argv
// `api/logread` built - the runner ignores its `command` argument on that
// path. What is asserted is that the MILLISECONDS this module hands down bound
// a child that will not exit, which is the property `tail` owns; that
// `/sbin/logread` itself can hang is `logread`'s business and not assertable
// in this tree.
//
// `exec ` in that command is load-bearing and is `api/shell_capture.uc`'s own
// finding, restated here because this file spawns the child directly rather
// than through it: `system()`'s timeout is one `kill(cld, SIGKILL)` on the
// DIRECT child (`ucode-src/lib.c:4030`), so without `exec` the SIGKILL reaches
// the `/bin/sh` wrapper and leaves the `sleep` running, reparented, for its
// full 900 seconds - inside a CI run, fifteen minutes of a process nobody
// planted deliberately.
//
// A probe may call `system()`: the ban is on the six REAL layers other than
// `api` (`scripts/check-layering.mjs:2103`), and `probes` is not one of them
// (`packages/docs/layers.md#table:layers`).
//
// OWN DOUBLE, NOT THE SHARED FAKE (shell): the last assertion needs a capture that never returns, and a shared recorder that could hang would hang every other probe using it
//
// That marker is the form `layers.md#anchor:own-double` defines, and it is
// here rather than a swap back to the recorder because there is nothing after
// it: the hung child IS the last thing this file does, and a put-back line
// written only to quiet a gate would be a line no assertion depends on.

import * as logread from 'bm.api.logread';
import * as fs from 'bm.api.fs';
import * as shell from 'bm.api.shell';
import * as recorder from 'shell';
import * as store from 'fs';
import * as clock from 'bm.lib.clock';
import * as log from 'bm.lib.log';

import { isRefusal, reasonOf } from 'bm.lib.errors';
import { check, says, report } from 'probe';

log.capture();

/** One key off whatever `tail()` answered, or null - so a road that regressed
 * from a refusal to a null reds AT the assertion that names it rather than
 * raising one line above it on `answer.key`, which is the same rule
 * `lastCommand()` below is written to. */
function keyOf(answer, key) {
	return (type(answer) == 'object' && exists(answer, key)) ? answer[key] : null;
}

// Four real syslog lines, in the order `logread` prints them: oldest first.
// The pid carry-over and the clearing line are what `parsePppoeLogErrors`
// reads them for (`openwrt/main/parse.ts:407-417`), and both only work if this
// module hands the lines back in this order.
const BODY = 'Mon Sep  8 10:00:01 2026 daemon.notice pppd[2412]: PPP session established\n' +
	'Mon Sep  8 10:00:02 2026 daemon.err pppd[2412]: Timeout waiting for PADO packets\n' +
	'Mon Sep  8 10:00:03 2026 daemon.notice netifd: Interface \'wan\' is now down\n' +
	'Mon Sep  8 10:00:04 2026 daemon.notice pppd[2412]: Interface \'wan\' is now up\n';

/** How many commands the shared recorder has been handed since `attach`. */
function asked() {
	return length(recorder.capturesAsked());
}

/**
 * The command string of the last capture it was handed, or `''` when it has
 * been handed none.
 *
 * It tolerates the empty log deliberately. `scripts/teeth.mjs` requires a
 * planted bug to red AT the assertion it names, and a probe that dies on
 * `all[length(all) - 1].argv` two lines earlier reds somewhere else and proves
 * nothing about the assertion it was written for.
 */
function lastCommand() {
	let all = recorder.capturesAsked();
	let one = length(all) ? all[length(all) - 1] : null;
	let argv = (type(one) == 'object') ? one.argv : null;

	return (type(argv) == 'array' && length(argv) > 2 && type(argv[2]) == 'string') ? argv[2] : '';
}

check('the fake store is attached to api/fs', fs.attach({ fs: store }), true);
check('and the SHARED runner to api/shell, which forwards it to capture',
	shell.attach(recorder), true);

store.wipe();
recorder.resetLog();

// -------------------------------------------------- the closed allowlist

log.capture();

// THE REFUSAL IS AN OBJECT AND NOT THE NULL IT USED TO BE, which is the whole
// of why this section is written twice over: `null` is also what a killed
// `logread` answers at the bottom of this file, so one value for both left a
// caller unable to tell "this door is closed at two words, and will be
// forever" from "the router did not answer, try again". Every road below
// therefore asserts the SHAPE and the REASON, not just that it was not a log.
let outsideSet = logread.tail(300, 'root');

check('a pattern outside the allowlist is refused', isRefusal(outsideSet), true);
says('and the reason is the closed door itself', reasonOf(outsideSet), /^not-allowed$/);
check('and the refusal hands back the set a caller may pass instead', length(keyOf(outsideSet, 'allowed')), 2);
check('AND IT IS NOT null, which is what a killed logread answers', outsideSet === null, false);
check('AND NOTHING WAS RUN FOR IT', asked(), 0);

// The refusal has to come from THIS file, not from the builder next door: §4.18
// asks for it "before any argv is built", and a `shell.logTail refused:` line
// here would mean the pattern had already reached the builder.
check('NO BUILDER WAS ASKED - the refusal happened before an argv existed',
	log.count(/shell\.logTail refused/), 0);
says('and it names the closed set', log.find(/logread\.tail refused/), /pppd and netifd/);

// The app spells its filter `grep -E 'pppd|netifd'`
// (`openwrt/main/service/command.ts:127`). That single string is not one of the
// two words and is refused, which is what makes the set closed rather than a
// regex a caller composes.
let appSpelling = logread.tail(300, 'pppd|netifd');
let emptyPattern = logread.tail(300, '');
let smuggled = logread.tail(300, 'pppd; rm -rf /');

check("the app's own two-pattern spelling is not a member of the set", isRefusal(appSpelling), true);
says('and it is a closed door rather than a log that was not read', reasonOf(appSpelling), /^not-allowed$/);
check("nor is an empty pattern", isRefusal(emptyPattern), true);
says('with the same reason', reasonOf(emptyPattern), /^not-allowed$/);
check("nor a shell operator smuggled in", isRefusal(smuggled), true);
says('and the detail quotes back the whole string it would not take', keyOf(smuggled, 'detail'), /rm -rf/);

// Not a string at all, and the one shape a truthiness test cannot tell from
// the empty string: `if (!pattern)` reads `false`, `0` and `''` as "no pattern
// was given" and lets all three through the door this file's rule is supposed
// to close.
let notAPattern = logread.tail(300, false);

check("nor a pattern that is not a string at all", isRefusal(notAPattern), true);
says('and false is quoted back as the value it was, never read as the empty string',
	keyOf(notAPattern, 'detail'), /^false is not a log pattern/);
check('AND NOT ONE OF THE FOUR IS null - each is a closed door a caller can see is closed',
	(appSpelling === null || emptyPattern === null || smuggled === null || notAPattern === null), false);
check('still nothing has been run', asked(), 0);

// The same count again, and it is not a duplicate: the one at the top of this
// section covered ONE pattern. The assertions in between now name the reason
// as well - `not-allowed`, which is this file's word, where `shell_argv`'s
// refusal of the same string one layer out is `bad-argument` - so a door that
// let four of the five through no longer looks quite like this section
// passing. This is still the cheapest assertion that none of them reached the
// builder at all, and it is kept for that.
check('AND NO BUILDER WAS ASKED FOR ANY OF THE OTHERS EITHER',
	log.count(/shell\.logTail refused/), 0);

// The line count belongs to the builder, and its refusal is the one a caller
// sees - PASSED STRAIGHT UP rather than re-worded here, which is what keeps
// the builder's own reason attached to it. The call must still spawn nothing.
let tooMany = logread.tail(5000, null);

check('a line count the builder refuses comes back as the builder refusal itself', isRefusal(tooMany), true);
says('carrying the reason the builder gave and not one this file invented', reasonOf(tooMany), /^bad-argument$/);
says('and a detail naming both the range and the number it was handed',
	keyOf(tooMany, 'detail'), /a line count is an int 1\.\.1000, and this one is 5000/);
check('and reached no shell either', asked(), 0);

// ------------------------------------------------------------- the argv

recorder.setCapture(0, BODY);

let all = logread.tail(null, null);

check('one call reached the shell', asked(), 1);
says('as logread -l 300, the default §4.18 names', recorder.capturesAsked()[0].argv[2],
	/^exec '\/sbin\/logread' '-l' '300' >/);
check('with the five-second short-read ceiling and not thirty',
	recorder.capturesAsked()[0].timeoutMs, 5000);

// The shared recorder says where it put the body, so "the file the module read
// is the file the shell wrote" is asserted rather than assumed - the private
// runner this probe used to carry could only be trusted to have done it.
says('into the capture directory api/shell_capture made for it',
	recorder.capturesAsked()[0].wroteTo, /^\/tmp\/bm-cap\.[A-Za-z0-9]{6,}\/out$/);

check('the whole tail comes back as lines', length(all), 4);
check('oldest first, the order logread printed them in', all[0],
	'Mon Sep  8 10:00:01 2026 daemon.notice pppd[2412]: PPP session established');
check('the error line kept whole, pid and all', all[1],
	'Mon Sep  8 10:00:02 2026 daemon.err pppd[2412]: Timeout waiting for PADO packets');
check('THE CLEARING LINE IS STILL LAST, which is what makes it clear the error', all[3],
	"Mon Sep  8 10:00:04 2026 daemon.notice pppd[2412]: Interface 'wan' is now up");

let one = logread.tail(300, 'pppd');

says('a named pattern becomes -e, one word', recorder.capturesAsked()[1].argv[2],
	/^exec '\/sbin\/logread' '-l' '300' '-e' 'pppd' >/);
check('and the lines still come back', length(one), 4);

logread.tail(50, 'netifd');

// Counted, not indexed. A shrunk allowlist makes this call a refusal, and the
// third record would then not exist - which ends the probe with a reference
// error rather than a red at this assertion, and a teeth case whose mutation
// crashes the probe proves nothing about the assertion it names.
check('the other member of the set builds too', asked(), 3);
says('as its own -e word, with the line count it was given',
	lastCommand(), /'-l' '50' '-e' 'netifd' >/);

// -------------------------------------------------------- the status rule

recorder.setCapture(0, '');

check('a log with nothing in it is an EMPTY LIST, which is "read"', length(logread.tail(300, null)), 0);

// A CAPTURE THAT WROTE NO FILE AT ALL, which is not the same event as one that
// wrote an empty file - and until the shared recorder grew a no-body arming,
// nothing in this tree could tell the two apart, because every runner wrote
// the target unconditionally. A `/bin/sh` that cannot create the redirect
// target exits WITHOUT making it and complains to the parent's stderr, where
// `api/shell.capture` cannot see it; a wrapper shell that never started makes
// nothing either.
//
// AND THE TWO NOW ANSWER DIFFERENT VALUES, which is what this assertion was
// rewritten for. `api/shell_capture.capture` used to coerce a missing output
// file into `''` - a `(type(out) == 'string') ? out : ''` arm - and `''`
// through `lines()` is `[]`, so "the output file could not be read back"
// reached a caller as "the log was empty". That is exactly the mistake
// `packages/docs/layers.md#anchor:api-answers` names - turning a null into an
// empty value so a loop reads cleanly - and the arm is gone: the whole call
// is now "the shell did not answer", and `tail()` hands its caller null.
//
// SO WHAT IS ASSERTED IS null AND NOT 0, and that is the STRONGER of the two:
// `[]` is a value this function legitimately answers on the road three lines
// below and on the empty-body road above it, so a `0` here would pass for a
// module that had lost the distinction entirely. Only null says the read did
// not happen.
recorder.setCapture(0);

let noFile = logread.tail(300, null);

check('A CAPTURE THAT WROTE NO FILE IS null - the output could not be read back, which is not an empty log',
	noFile, null);
check('AND IT IS NOT THE EMPTY LIST that "logread printed nothing" answers with',
	(type(noFile) == 'array'), false);
check('nor a refusal, because nothing the caller passed produced it', isRefusal(noFile), false);

recorder.setCapture(1, '');

check('status 1 with no output is "nothing matched", also an empty list',
	length(logread.tail(300, 'pppd')), 0);

recorder.setCapture(1, "/bin/sh: logread: not found\n");

// Short label, for the reason given at the byte-ceiling check below: a long one
// gets cut in half by a log line at the 4 KB flush boundary and the frozen case
// that names it can no longer find it.
check('STATUS 1 WITH BYTES IS null',
	logread.tail(300, 'pppd'), null);

recorder.setCapture(127, "/bin/sh: logread: not found\n");

check('a command that never ran is null', logread.tail(300, 'pppd'), null);

recorder.setCapture(255, '');

check('and so is a shell that would not start', logread.tail(300, 'pppd'), null);

// 2 is the status a shell answers when it could not create the redirect
// target - a full or read-only /tmp, which is the one case where the status-1
// paragraph's reasoning does not hold, because a redirect that failed leaves
// no stream for the shell to say so in. Neither ubox's nor BusyBox's source is
// vendored here, so 2 is not asserted as ash's number: it is asserted as one
// more member of "everything else", which is the rule this file states.
recorder.setCapture(2, '');

check('A STATUS THE RULE DOES NOT NAME IS NULL, empty output or not',
	logread.tail(300, 'pppd'), null);

recorder.setCapture(-9, "half a line before the kill\n");

check('a NEGATIVE status is a killed child and answers null, never a partial log',
	logread.tail(300, 'pppd'), null);

// ------------------------------------------------- what a line is made of

recorder.setCapture(0, "one\r\ntwo\r\n");

let crlf = logread.tail(300, null);

check('a CR from a serial console is taken off the end', crlf[0], 'one');
check('on every line, not just the first', crlf[1], 'two');
check('and the trailing newline does not become a fifth empty line', length(crlf), 2);

recorder.setCapture(0, "solo");

check('a body with no trailing newline is still one line', length(logread.tail(300, null)), 1);

recorder.setCapture(0, "a\n\nb\n");

check('AN EMPTY LINE IN THE MIDDLE IS KEPT, because dropping it would move the rest',
	length(logread.tail(300, null)), 3);

recorder.setCapture(0, "\na\nb\n");

check('AND SO IS ONE AT THE FRONT - the piece the FINAL newline makes is the only one that goes',
	length(logread.tail(300, null)), 3);

recorder.setCapture(0, "one\rtwo\r\n");

let inner = logread.tail(300, null);

check('a CR in the MIDDLE of a line is not a line ending and stays where it is',
	inner[0], "one\rtwo");

// ------------------------------------------ the whole tail is the whole tail
//
// The pppoe caller passes `null` and then filters, and this is the assertion
// that there is something to filter. `parsePppoeLogErrors` names an interface
// off a bare `\binterface[ =:]([a-z][a-z0-9_]{0,14})\b`
// (`openwrt/main/parse.ts:410`) and turns `\berror\b|\bfailed\b` into
// `UNKNOWN` (`:398`), so the odhcpd line below hands `lan` an error code no
// PPPoE session ever produced - measured, filtered and unfiltered, against the
// real parser under `tsx`: `{}` against
// `{"lan":"UNKNOWN","br0":"UNKNOWN","lan1":"UNKNOWN","wlan0":"UNKNOWN"}`.
recorder.setCapture(0,
	'Mon Sep  8 10:00:01 2026 daemon.notice pppd[2412]: PPP session established\n' +
	'Mon Sep  8 10:00:02 2026 daemon.err odhcpd[1301]: DHCPV6 SOLICIT error on interface lan\n');

let mixed = logread.tail(300, null);

check('AN UNFILTERED TAIL CARRIES EVERY DAEMON, which is why the pppoe caller owes a filter',
	length(mixed), 2);
check('the odhcpd line among them, word for word', mixed[1],
	'Mon Sep  8 10:00:02 2026 daemon.err odhcpd[1301]: DHCPV6 SOLICIT error on interface lan');

// ---------------------------------------------- the byte ceiling is a null
//
// `capture`'s `maxBytes` reaches `os.readfile(path, limit)`, which `fopen`s
// and keeps the FIRST `limit` bytes (`ucode-src/lib/fs.c:2736`, `:2746-2757`).
// A tail that hit the ceiling has therefore lost its NEWEST lines - including
// the `is now up` that clears an error (`openwrt/main/parse.ts:415`) - and its
// last kept line is half a line. `packages/ci/fakes/fs.uc:158-169` truncates
// the same way, from the same end, which is what lets this be measured here.
//
// MEASURED BY ITS EFFECT, because it cannot be measured any other way: no
// runner in this tree can see `capture`'s third argument. `api/shell_capture`
// hands the runner two (`shell_capture.uc:254`) and applies `maxBytes` itself
// on the way back (`:262`), so a record's `timeoutMs` carries the timeout and
// nothing carries the ceiling. Seeding a body over it is the only door, and
// `packages/ci/fakes/shell.uc`'s own header says the same thing from the other
// side.
const LINE = "Mon Sep  8 10:00:01 2026 daemon.err pppd[2412]: Timeout waiting for PADO\n";
const CEILING = 262144;

let over = LINE;

while (length(over) < CEILING)
	over += over;

let under = LINE;
let underLines = 1;

while (length(under) * 2 < CEILING) {
	under += under;
	underLines *= 2;
}

recorder.setCapture(0, over);

log.capture();

// The label is SHORT on purpose. ucode's stdout is block-buffered and
// `bm.lib.log` writes to stderr unconditionally (`bm/lib/log.uc:71` - `capture()`
// records as well as writes, it never suppresses), so a long label can be cut
// in half by a log line landing at the 4 KB flush boundary. When that happens
// `scripts/teeth.mjs:934` cannot find the assertion by name and the frozen case
// for this road is refused as naming nothing. `probes/api/rtnl.uc`'s header
// records the same hazard as the reason §4.9 is five probe files.
check('A FULL BYTE CEILING IS null',
	logread.tail(1000, null), null);
check('and it is the null and NOT a refusal - a log with long enough lines hits this at any count, so there is no count to fix',
	isRefusal(logread.tail(1000, null)), false);
says('and the line an operator finds says which end went missing',
	log.find(/logread\.tail:/), /NEWEST lines are the ones missing/);

recorder.setCapture(0, under);

check('A BODY JUST UNDER THE CEILING IS STILL A LOG - the rule is a cut read, not a big log',
	length(logread.tail(1000, null)), underLines);

// ------------------------------------------- a hung logread, killed for real
//
// The shared recorder steps aside here and a runner that really forks takes
// its place, for the reason the header gives: nothing in `fakes/shell.uc`
// forks, waits or keeps a clock, so the five seconds below have to be spent.
// The swap needs no assertion of its own: an `attach` that had quietly refused
// would leave every call landing back on the recorder, still armed with the
// under-ceiling body from the section above, and `tail` would answer a list -
// which is the first assertion below going red.

let hungCode = null;
let hungMs = null;

function hung() {
	return {
		run: function(command, ms) {
			return 0;
		},
		capture: function(command, ms) {
			hungMs = ms;
			hungCode = system([ '/bin/sh', '-c', 'exec sleep 900' ], ms);

			return hungCode;
		}
	};
}

shell.attach(hung());

let began = clock.millis();
let killed = logread.tail(300, 'pppd');
let took = clock.millis() - began;

check('A HUNG LOGREAD ANSWERS NULL', killed, null);
check('the child did not exit on its own - it was ended by a signal', (hungCode < 0), true);
check('SIGKILL, which is what system() sends when the timeout expires', hungCode, -9);
// The window is the label's: five seconds, with room for a loaded CI box on
// one side and none for a thirty-second ceiling on the other. Measured on this
// machine through this path: 5,222 ms wall for the whole probe, the kill at
// 5,000. A window that ran to twenty seconds would have passed a module that
// blocked its daemon for nineteen.
check('AND THE KILL CAME AT FIVE SECONDS, not thirty and not never',
	(took >= 4000 && took < 12000), true);
check('which is the timeout api/logread handed down', hungMs, 5000);

report();
