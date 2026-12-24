// `bm.api.usign`: the argv it builds, and the five ways it fails closed.
// §4.19, T26.
//
// NO REAL usign. The runner below is a ucode closure standing in for
// `system()`: it records the argv and answers a queued status. Nothing forks
// and nothing verifies a signature - what is proved here is the DECISION
// TABLE, which is the whole of what this file owns: `true` only for a status
// of exactly 0, `false` only for a status usign itself produced, and `null`
// for every other reading. That ed25519 works is usign's business.
//
// FAIL CLOSED IS THE ASSERTION. `signature.uc:16-20` states the rule in words -
// "No key installed, no usign on the router, an unreadable signature, a verify
// that did not return zero - all of them are 'not verified', and the caller
// refuses" - and every `null` below is one row of it. The one row that is NOT
// null is a status usign chose to exit with, which is the only evidence a
// caller may read as "this key did not sign this file".

// OWN DOUBLE, NOT THE SHARED FAKE (shell): one status answers both doors and both are logged into one list in call order, which is what every assertion below indexes; the shared runner keeps two logs and two knobs

import * as usign from 'bm.api.usign';
import * as fs from 'bm.api.fs';
import * as shell from 'bm.api.shell';
import * as log from 'bm.lib.log';
import * as store from 'fs';

import { check, says, report } from 'probe';

log.capture();

let seen = [];
let answer = 0;

function runner() {
	return {
		run: function(words, ms) {
			push(seen, { argv: words, ms: ms });

			return answer;
		},
		capture: function(words, ms) {
			push(seen, { argv: words, ms: ms });

			return answer;
		}
	};
}

const FILE = '/tmp/bm-work/bm-packages.json';
const SIG = '/tmp/bm-work/bm-packages.json.sig';
const KEY = '/usr/share/bm/keys/release.pub';

// `openwrt-src/package/system/usign/Makefile:36-40` installs exactly one path.
const USIGN = '/usr/bin/usign';

check('the fake store is attached to api/fs', fs.attach({ fs: store }), true);
check('and the runner to api/shell', shell.attach(runner()), true);

store.wipe();

// ------------------------------------------------- the four ways in, closed

seen = [];

check('NO BINARY IS null - a router with no usign cannot say "not verified"',
	usign.verify(FILE, SIG, KEY), null);
check('and nothing was spawned to find that out', length(seen), 0);
says('the refusal names the binary an operator has to install',
	log.find(/usign\.verify could not verify/), /there is no \/usr\/bin\/usign on this router/);

store.seed(USIGN, '');
store.seed(FILE, '{"latest":"2.6.0"}');
store.seed(SIG, 'untrusted comment: signed\n');

check('NO KEY IS null - which is a different problem with a different fix',
	usign.verify(FILE, SIG, KEY), null);
check('still nothing spawned', length(seen), 0);
says('and it names the key directory', log.find(/no key at/), /release\.pub/);

store.seed(KEY, 'untrusted comment: public key\nRWQ…\n');

check('A MISSING MANIFEST IS null', usign.verify('/tmp/bm-work/gone.json', SIG, KEY), null);
check('A MISSING SIGNATURE IS null', usign.verify(FILE, '/tmp/bm-work/gone.sig', KEY), null);
check('a path that is not a string is null', usign.verify(FILE, SIG, 17), null);
check('and one the builder will not render - relative - is null',
	usign.verify(FILE, SIG, 'keys/release.pub'), null);
check('NONE OF WHICH REACHED A SHELL', length(seen), 0);

// ------------------------------------------------------------- the argv

seen = [];
answer = 0;

check('a key that signed the file is true', usign.verify(FILE, SIG, KEY), true);
check('one call reached the shell', length(seen), 1);

let argv = seen[0].argv;

check('argv[0] is the one path OpenWrt installs usign at', argv[0], USIGN);
check('-V, verify', argv[1], '-V');
check('-q, because the output is not read - only the status is', argv[2], '-q');
check('-m', argv[3], '-m');
check('the message', argv[4], FILE);
check('-p', argv[5], '-p');
check('the public key', argv[6], KEY);
check('-x', argv[7], '-x');
check('the signature', argv[8], SIG);
check('and nothing else - signature.uc:89\'s argv exactly', length(argv), 9);
check('bounded, because a wedged usign is not an answer', seen[0].ms, 5000);

// ------------------------------------------------------- the status table

seen = [];
answer = 1;
check('A NON-ZERO STATUS usign CHOSE IS false - the signature is not this key\'s',
	usign.verify(FILE, SIG, KEY), false);

answer = 2;
check('and so is any other status it chose', usign.verify(FILE, SIG, KEY), false);

// `ucode-src/lib.c:4030` kills at the timeout with SIGKILL and `:4055-4056`
// reads a signalled child back as `-WTERMSIG`.
answer = -9;
check('A CHILD THIS TIMEOUT KILLED IS null, NEVER false', usign.verify(FILE, SIG, KEY), null);

// `ucode-src/lib.c:4010-4011`: `execvp` failing inside the child is
// `exit(-1)`, read back by the parent as 255 - a usign that is on disk but not
// executable, which `exists()` cannot tell apart from one that is.
answer = 255;
check('AND SO IS 255 - a binary that would not exec is "not asked"',
	usign.verify(FILE, SIG, KEY), null);

answer = null;
check('a call that did not complete at all is null', usign.verify(FILE, SIG, KEY), null);

check('every one of those did spawn something', length(seen), 5);

report();
