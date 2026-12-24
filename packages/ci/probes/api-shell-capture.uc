// `api/shell.capture` end to end: the argv it renders, the file it reads back,
// and the directory it must not leave behind. §4.1 [U3].
//
// THE RUNNER HERE IS NOT `packages/ci/fakes/shell.uc`, and the reason is NO
// LONGER that the shared recorder cannot do this. Since F01 it does what the
// closure below does - it takes the redirect target out of the command string
// it was handed and writes the armed body there (`fakes/shell.uc`, `obey()`) -
// so the read, the `maxBytes` clip and the partial output after a kill would
// all be assertable through it. This header used to say that recorder "answers
// whatever a probe armed and writes nothing", and a sentence like that
// outliving the repair is the same reader-misdirection F01 was commissioned to
// end, so it is corrected here rather than left for the next probe author to
// copy a fourth time.
//
// ONE THING IS LEFT, and it is a real one: this probe needs the runner to
// RAISE. `raising` below is what drives `capture`'s try/catch and the
// directory removal that has to survive it (`bm/api/shell_capture.uc:253-260` is the
// try/catch, `:264` the `rmdirTree` after it), and the shared recorder has no
// arming for a runner that dies - deliberately, by that file's own rule that a
// seam no probe calls
// is a seam nothing proves. When a second caller wants one, this closure is
// what it should replace. Everything asserted afterwards is still about what
// the store holds, not about what a stub agreed to say.
//
// `attach()` is `api/shell.uc`'s, and it forwards the same object to
// `api/shell_capture.uc` - so one call arms both doors, and a probe that
// attached only one of them is not a shape this api allows.
//
// AND THE TIMEOUT ITSELF IS NOT EXERCISED HERE, said plainly because the
// section below is headed "killed at the timeout" and could be read as though
// it were. The runner is a ucode closure that answers the pre-set `answer`
// immediately: there is no child, no clock and no `system()`. What those three
// assertions prove is that `capture` passes a negative status through
// unchanged, keeps the partial output, and still removes the directory - which
// is this file's half. That -9 IS what a killed child answers is
// `ucode-src/lib.c:4030` (`kill(cld, SIGKILL)`) and `:4055-4056`
// (`WIFSIGNALED` -> `-WTERMSIG`), verified against the pinned build
// separately; that the KILL REACHES THE BUILDER'S COMMAND rather than the
// `/bin/sh` wrapper around it is a property of the string `redirect()` builds,
// and the `exec ` assertion below is where that is held. An end-to-end case
// costs 0.4 s and a real filesystem for the `mkdtemp` directory, which a
// fake-only harness cannot give it; it belongs to the rig.

// AND `capture` HAS THREE ANSWERS, not two
// (`packages/docs/layers.md#anchor:api-answers`). `{code, out}` is the value;
// an argv no builder made, an argv edited since, and a timeout that is not one
// are REFUSALS - `{ok:false, reason, detail}`, objects and therefore TRUTHY, so
// `check(x, null)` no longer proves one happened and every refusal below is
// read for its slug as well; and `null` is kept for the road where the shell
// was asked and did not answer - no temporary directory, a runner that raised,
// an `out` file that would not read back. The two `null` assertions in this
// file (the raising runner, and `store.stat` on a directory that is gone) mean
// exactly that and are unchanged.

// OWN DOUBLE, NOT THE SHARED FAKE (shell): the runner under test here has to RAISE and to answer a status that is not an int on demand, which is exactly what the shared recorder must never do - this file is what proves the seam it plugs into

import * as shell from 'bm.api.shell';
import * as argv from 'bm.api.shell_argv';
import * as fs from 'bm.api.fs';
import * as store from 'fs';
import * as log from 'bm.lib.log';

import { isRefusal, reasonOf } from 'bm.lib.errors';

import { check, says, report } from 'probe';

/**
 * The `detail` sentence off a refusal, and `''` off anything else - so an
 * assertion about the sentence reports against its own label when the value
 * regressed to null, instead of raising on `null.detail` and taking the rest of
 * the file down with it.
 */
function detailOf(value) {
	return (type(value) == 'object' && type(value.detail) == 'string') ? value.detail : '';
}

log.capture();

// What the runner saw, and what it will answer with.
let seen = [];
let answer = 0;
let output = '';
let raising = false;

/**
 * A `/bin/sh -c` that only knows how to obey a redirect.
 *
 * `argv[2]` is the command `api/shell_capture` built, and the tail of it is
 * `>'<dir>/out' 2>&1`. Pulling the path back out of the string and writing
 * `output` there is exactly what the shell does, and it means every assertion
 * below about what `capture` returned is really an assertion about a file it
 * read from the store.
 */
function runner() {
	return {
		run: function(command, ms) {
			return 0;
		},
		capture: function(command, ms) {
			push(seen, { command: command, ms: ms });

			let found = match(command[2], /> ?'([^']+)'/);

			if (found)
				store.seed(found[1], output);

			if (raising)
				die('the runner raised');

			return answer;
		}
	};
}

check('the fake store is attached to api/fs', fs.attach({ fs: store }), true);
check('and the runner to api/shell, which forwards it to capture', shell.attach(runner()), true);

store.wipe();

// ------------------------------------------------------- the happy path

answer = 0;
output = 'table inet fw4\n';

let got = shell.capture(argv.nftTablesInet(), 2000, null);

// A PAIR, NOT NULL, AND ASSERTED BEFORE ANYTHING READS INTO IT. The frozen
// case that swaps the read and the removal makes `capture` answer null - the
// out file is gone before it is read - and every assertion below would then
// raise on a null rather than fail by name, which `scripts/teeth.mjs` reads
// as a failure somewhere else. A case that cannot name what it breaks proves
// nothing; this line is what gives it a name.
check('A CLEAN CAPTURE ANSWERS A PAIR, never null', type(got), 'object');
check('capture answers the child status', got.code, 0);
check('and what the child printed', got.out, 'table inet fw4\n');
check('one call reached the shell', length(seen), 1);
check('as an argv, not a string', type(seen[0].command), 'array');
check('through /bin/sh -c, which is what a redirect needs', seen[0].command[0], '/bin/sh');
check('-c', seen[0].command[1], '-c');
check('with the timeout it was given', seen[0].ms, 2000);
says('the builder argv is quoted into the command', seen[0].command[2], /^exec 'nft' 'list' 'tables' 'inet' >/);

// `exec ` IS WHAT MAKES `timeoutMs` MEAN ANYTHING. `system()`'s timeout is one
// `kill(cld, SIGKILL)` on the DIRECT child (`ucode-src/lib.c:4030`), and
// without `exec` that child is this `/bin/sh` wrapper - which forks the
// builder's command and leaves it running. Proven against the pinned ucode
// with the exact string this used to build: -9 in 400 ms, and `/bin/sleep 901`
// still running afterwards, holding an fd on the `out` file `rmdirTree` had
// already unlinked. dash did not fold the single command into the wrapper on
// its own, so this cannot be left to a shell's optimiser.
says('AND IT IS EXECED, so SIGKILL reaches the command and not the wrapper',
	seen[0].command[2], /^exec /);
says('stderr is folded into stdout', seen[0].command[2], / 2>&1$/);
says('and the redirect target is under a checked temporary directory',
	seen[0].command[2], />'\/tmp\/bm-cap\.[A-Za-z0-9]{6,}\/out'/);

// The directory is what `mkdtemp` made and `rmdirTree` has to take away.
let dir = match(seen[0].command[2], /> ?'([^']+)\/out'/)[1];

check('THE CAPTURE DIRECTORY IS GONE after a clean run', store.stat(dir), null);
check('and so is the file inside it', store.stat(dir + '/out'), null);

// `fs.popen` is the call §4.1 [U3] says capture must NOT make: it takes no
// timeout (`ucode-src/lib/fs.c:536-553`) and `read()`/`close()` block until the child exits
// (`:428-431`, `:350-372`). Nothing here may have touched it.
check('capture never went near fs.popen', length(store.popenAsked()), 0);

// ------------------------------------------------- killed at the timeout

seen = [];
answer = -9;
output = 'partial line before the kil';

let killed = shell.capture(argv.logTail(200, null), 500, null);

check('a child killed at timeoutMs answers a NEGATIVE code', killed.code, -9);
check('and the partial output it had already written', killed.out, 'partial line before the kil');
check('with the timeout passed through', seen[0].ms, 500);

let killedDir = match(seen[0].command[2], /> ?'([^']+)\/out'/)[1];

check('THE DIRECTORY IS GONE on the timeout path too', store.stat(killedDir), null);

// ------------------------------------------------- the runner raising
//
// §4's first convention: nothing throws across the boundary. And the
// directory still has to go - `/tmp` is a tmpfs, so a leak is RAM the router
// does not get back until it reboots.

seen = [];
raising = true;
output = 'written before the raise';

let raised = shell.capture(argv.df('/overlay'), 3000, null);

check('a runner that raised answers null, not an exception', raised, null);
says('and says the call did not complete', log.find(/capture: the call did not complete/), /the runner raised/);

let raisedDir = match(seen[0].command[2], /> ?'([^']+)\/out'/)[1];

check('THE DIRECTORY IS GONE on the raising path too', store.stat(raisedDir), null);

raising = false;

// ---------------------------------------------------------- maxBytes

seen = [];
answer = 0;
output = 'abcdefghijklmnopqrstuvwxyz';

let clipped = shell.capture(argv.uciExport('bm_wanbind'), 5000, 8);

check('maxBytes clips what comes back', clipped.out, 'abcdefgh');
check('and the code is still the child s', clipped.code, 0);

// --------------------------------------------------- refusals, and no dir
//
// Only builder results reach `capture`, the same rule `run()` carries - the
// T05 gate is the static half and this is the dynamic one.

seen = [];
store.wipe();

let handMade = shell.capture([ 'nft', 'list', 'tables', 'inet' ], 2000, null);

check('a hand-made argv is refused', isRefusal(handMade), true);
// THE SLUG IS THE HALF `logread` CANNOT HAND A CALLER. The sentence below is
// what an operator reads; `no-builder` is what a view branches on, and it is
// what tells this finding from the `argv-changed` one underneath it - which the
// old `null` for both could not.
says('and the refusal carries the no-builder slug rather than a bare null',
	reasonOf(handMade), /^no-builder$/);
says('and the refusal names the register', log.find(/capture refused/), /no builder in bm.api.shell_argv made/);
check('nothing reached the shell for it', length(seen), 0);
check('AND NO DIRECTORY WAS MADE', sprintf('%J', store.lsdir('/tmp', null)), 'null');

let edited = argv.nftTablesInet();
push(edited, ';rm -rf /');

let changed = shell.capture(edited, 2000, null);

check('an argv edited after its builder returned it is refused', isRefusal(changed), true);
says('and its slug tells it from one nobody built', reasonOf(changed), /^argv-changed$/);
says('and the sentence shows the argv as it now reads', detailOf(changed), /;rm -rf [/]/);
says('and is told apart from one nobody built', log.find(/changed after its builder returned it/), /changed after/);
check('still nothing reached the shell', length(seen), 0);

let msZero = shell.capture(argv.idU(), 0, null);

check('a timeout of 0 is refused, because 0 disables it', isRefusal(msZero), true);
says('and a timeout this file will not take has a slug of its own',
	reasonOf(msZero), /^bad-timeout$/);
says('and the sentence says 0 is the spelling that disables it',
	detailOf(msZero), /^0 is not a timeout/);
check('a null timeout falls back to the five-second ceiling of §4.1', shell.capture(argv.idU(), null, null).code, 0);
check('and that is the timeout the shell was handed', seen[0].ms, 5000);

let msWord = shell.capture(argv.idU(), 'soon', null);

check('a non-int timeout is refused', isRefusal(msWord), true);
says('and it quotes back the word it was handed instead of milliseconds',
	detailOf(msWord), /^"soon" is not a timeout/);
says('the refusal says why 0 is not one', log.find(/is not a timeout/), /0 disables it/);

report();
