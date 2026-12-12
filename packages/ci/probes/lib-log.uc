// What the daemon said, read back without hijacking a builtin.
//
// `packages/ci/fakes/logcap.uc` exists because `bm.log` writes with `warn`,
// which goes to stderr, which the runner shows only when a file fails - so a
// sentence the daemon logs could not be asserted on at all, and one repair went
// in with no probe behind it for exactly that reason. `capture()` is that
// reading built into the module instead, and this file proves the two see the
// same lines: a captured line is still written with `warn`, so logcap's hook
// gets every one of them and a failing probe's stderr is unchanged.
//
// The prefix half matters as much. Three daemons share this module now, and a
// wanbind line announcing itself as `bm-agent` sends whoever ran
// `logread -e bm-wanbind` away with nothing.

import { prefix, notice, err, debug, capture, captured, find, count, release }
	from 'bm.lib.log';

import * as logcap from 'logcap';

import { check, report, says } from 'probe';

// ----------------------------------------------------- nothing is collected

notice('before-any-capture');
check('with no capture running, nothing is collected', length(captured()), 0);
check('and find answers null rather than raising', find(/before-any-capture/), null);

// -------------------------------------------------------------- the capture

capture();

notice('capture-one');
err('capture-two');

check('both levels an operator sees are captured', count(/bm-agent: /), 2);
says('the notice, with its prefix', find(/capture-one/), /^bm-agent: notice capture-one$/);
says('and the error', find(/capture-two/), /^bm-agent: error capture-two$/);
check('the lines come back in the order they were written',
	captured()[0], 'bm-agent: notice capture-one');

// The test the label claims, rather than a second length. `captured()` handing
// back the live buffer would pass a length assertion and would let a caller
// push a line into what the daemon is said to have written.
let held = captured();
push(held, 'a line nobody logged');
check('captured() is a copy the caller may keep', length(captured()), 2);
check('and pushing to the copy does not forge a line into the capture',
	count(/nobody logged/), 0);

// `find`/`count` hand `pattern` straight to `match()`, which wants a regexp:
// `match(subject, 'capture-one')` is null on the pinned build rather than a
// substring search. Recorded because the failure is silent and green - a
// "nothing was logged" assertion written with a string would always pass.
check('a string is not a pattern here - find wants a regexp', find('capture-one'), null);
check('and count says nothing matched', count('capture-one'), 0);

// Not a nicety: a sentence only visible under an environment variable the
// runner never sets is not a sentence anybody is promised, and capture() does
// not lift the gate - `logcap.uc:14-16`'s rule, kept.
debug('capture-three');
check('debug is gated by BM_DEBUG and capture does not lift it',
	count(/capture-three/), 0);

// ------------------------------------------------------------- the prefix

check('the prefix answers what is in force', prefix('bm-wanbind'), 'bm-wanbind');
notice('capture-four');
says('and every line after it carries the new one', find(/capture-four/),
	/^bm-wanbind: notice capture-four$/);
check('the lines written under the old prefix are untouched',
	count(/^bm-agent: /), 2);

check('a name that is not a syslog tag leaves the prefix alone',
	prefix('Not A Tag'), 'bm-wanbind');
check('and so does null', prefix(null), 'bm-wanbind');
check('a name with a dot is refused - it would read as a module path',
	prefix('bm.wanbind'), 'bm-wanbind');
check('a name too long for a tag is refused',
	prefix('bm-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'), 'bm-wanbind');
notice('capture-five');
check('so the refused names changed nothing', count(/^bm-wanbind: notice capture-five$/), 1);

check('and a good one is taken', prefix('bm-pppoe'), 'bm-pppoe');
prefix('bm-agent');

// --------------------------------------------------- capture() clears, and
//                                                      release() lets go

capture();
check('a second capture only clears', length(captured()), 0);

notice('capture-six');
check('while it is still collecting', count(/capture-six/), 1);

// `find` answers the FIRST match, which its docstring promises and nothing
// asserted: every other vector in this file matches exactly one line, so
// returning the last would have passed all of them.
notice('dup-one');
notice('dup-two');
check('find answers the first line that matches, not the last',
	find(/dup-/), 'bm-agent: notice dup-one');
check('with both of them there to choose between', count(/dup-/), 2);

release();
notice('capture-seven');
check('and release stops it', count(/capture-seven/), 0);
check('and lets go of what it held', length(captured()), 0);

// --------------------------------------------- logcap sees the same lines
//
// The interop assertion. `capture()` does not replace `warn`, so a line it
// collects is still written the way every line has always been written.

logcap.start();
capture();

notice('both-see-this');
err('both-see-this-error');

check('capture sees the line', count(/both-see-this/), 2);
check('and so does the fake that hijacks warn', logcap.count(/both-see-this/), 2);

// The error level on its own. `log.uc:23-29` calls it "the whole of what an
// operator gets when a write to flash fails", and the block only ever exercised
// a notice - so an `err` collected by `capture()` but never written to stderr
// passed both this file and harness-logcap.
check('an error line reaches the capture', count(/both-see-this-error/), 1);
check('and reaches stderr too - the level an operator is promised',
	logcap.count(/both-see-this-error/), 1);
check('logcap keeps the newline that ends it on stderr',
	logcap.find(/both-see-this/), 'bm-agent: notice both-see-this\n');
check('and capture does not - the newline belongs to the destination',
	captured()[0], 'bm-agent: notice both-see-this');

// ------------------------------------------------------------ the ceiling
//
// A capture nobody released would grow for as long as the process runs. The
// bound is 512 lines, and the point of the assertion is that it is not a silent
// truncation: the line saying so is written to the real stream.

capture();
logcap.reset();

for (let i = 0; i < 600; i++)
	notice('ceiling-' + i);

check('the capture stops at its ceiling', length(captured()), 512);
check('keeping the first line rather than the last',
	captured()[0], 'bm-agent: notice ceiling-0');
check('and says so on the stream, once', logcap.count(/log capture stopped at 512/), 1);

release();
logcap.stop();

report();
