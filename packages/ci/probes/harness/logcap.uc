// The log capture's own teeth.
//
// Every later assertion about a sentence the daemon logs rests on this module
// working, and it works by replacing a builtin - which is exactly the kind of
// thing that quietly stops working when the interpreter is upgraded. So it is
// checked here rather than assumed, in the suite, against the pinned build.
//
// T43 moved this file to `packages/ci/probes/harness/logcap.uc` and repointed
// it at `bm.lib.log` directly - `bm.log` stays as a kept shim until T66, but
// `notice`/`err`/`debug` are the very functions it re-exports
// (`bm/log.uc:59-61`), so nothing about what this file proves changed.

import { notice, err, debug } from 'bm.lib.log';
import * as logcap from 'logcap';

import { check, report, says } from 'probe';

logcap.start();

notice('harness-one');
err('harness-two');
debug('harness-three');

check('both levels an operator sees are captured', logcap.count(/bm-agent: /), 2);
says('the notice, with its prefix', logcap.find(/harness-one/), /bm-agent: notice harness-one/);
says('and the error', logcap.find(/harness-two/), /bm-agent: error harness-two/);

// Not a nicety: a sentence only visible under an environment variable the runner
// never sets is not a sentence anybody is promised, and a probe that asserted on
// one would be asserting on nothing.
check('debug is gated by BM_DEBUG and does not appear', logcap.count(/harness-three/), 0);

check('the lines come back in the order they were written',
	logcap.captured()[0] == logcap.find(/harness-one/), true);

logcap.reset();
check('reset empties the buffer', length(logcap.captured()), 0);

notice('harness-four');
check('while the hook is still on', logcap.count(/harness-four/), 1);

logcap.stop();

notice('harness-five');
check('and stop puts the real warn back', logcap.count(/harness-five/), 0);

// Started again after a stop, so a probe file may use it in more than one block.
logcap.start();
err('harness-six');
check('and it can be started again', logcap.count(/harness-six/), 1);
logcap.stop();

report();
