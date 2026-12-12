// `api/uci_text` driven for real, against the recorder fakes and nothing else:
// no router, no `/bin/sh`, no `/etc/config`. §4.6.
//
// WHAT `exportPackage` ANSWERS, AND IT IS NO LONGER null FOR EVERYTHING THAT
// WENT WRONG. `packages/docs/layers.md#anchor:api-answers` splits the two this
// file used to assert as one: a name outside the six (`not-allowed`) and a
// body that filled the read ceiling (`too-large`) are REFUSALS - this file
// declining, retryable never - while a package that is not on this router, a
// shell that could not be asked, a non-zero `uci` and a body that is not an
// export stay `null`, the system not answering. Every refusal below is checked
// with `isRefusal` AND on its slug; every null is checked as `null` AND, where
// the two roads meet on the same function, asserted NOT to be a refusal.
//
// THREE FAKES, AND WHY EACH ONE IS THE SHAPE IT IS.
//
//   1. THE SHELL RUNNER IS NOT `packages/ci/fakes/shell.uc` - and since F01,
//      not because that recorder could not do this. It DOES write now: it
//      takes the redirect target out of the command string it was handed and
//      puts the armed body there, which is what `capture()` needs, `capture`
//      being `system()` into a file plus a read of that file
//      (`api/shell_capture.uc:198`, `:204`). This paragraph used to say the
//      shared recorder "answers whatever a probe armed and writes nothing",
//      and that sentence is corrected here rather than left standing as a
//      reason: a stale justification for a private closure is how the
//      original bug survived three days with every probe green.
//
//      AND NO TECHNICAL REASON IS LEFT, said plainly rather than dressed up.
//      The closure below sets one `code` and one `output` between calls, which
//      is precisely `setCapture(code, out)`; it never makes the runner raise,
//      which is the one arming the shared recorder really lacks
//      (`packages/ci/probes/api-shell-capture.uc` explains that at greater
//      length). It survives here only because rewriting the thirty-odd arming
//      sites of a 620-line probe is not a fix loop's change to make - three of
//      them set `code` and `output` on separate lines, and a conversion that
//      paired one of them wrong would be a defect planted by a repair. Open,
//      with T15 as the owner of this file.
//
//   2. THE `popen` IS THE `fs` FAKE'S. `api/shell.uciImportWrite` is the one
//      write-mode `popen` in this tree and it reaches `fs.popen` directly, so
//      it is armed and read through `packages/ci/fakes/fs.uc` -
//      `setPopen`/`setPopenClose` arm it, `popenAsked`/`popenModes`/
//      `popenWritten` read back what it saw.
//
//   3. THE `uci` IS THIS FILE'S OWN, and it models TWO things the shared
//      `packages/ci/fakes/uci.uc` does not. A cursor that has loaded nothing
//      commits nothing: `uc_uci_pkg_command` resolves a package over the
//      cursor's ALREADY-LOADED list and errors NOTFOUND without loading
//      (`ucode-src/lib/uci.c:1581-1589`) - the finding that made
//      `api/uci.commit` load first [D47] - so `commit()` below answers null
//      unless THIS cursor was loaded, and a fresh cursor per `cursor()` call
//      is what makes that a real test rather than a flag. And `changes()`
//      answers whatever a block armed, because `importPackage` now refuses a
//      package somebody else has left pending in `/tmp/.uci` and a fake that
//      always says "nothing pending" cannot tell that guard from `if (false)`.
//
// WHAT NONE OF THEM CAN PROVE, said here as well as in the file's own header
// because a reader who trusts a green probe deserves both: that `uci import`
// in one process leaves delta records a LATER process's `uci_load` re-applies.
// libuci is not vendored (`openwrt-src` carries no copy) and no fake here
// models `/tmp/.uci`. What is proven below is the ORDER - the body is written,
// then and only then is a commit attempted, then and only then is the package
// read back - and the refusal at every step of it. That the order does
// anything is a router's to say.
//
// THE `popen` WRITE BRANCHES ARE `api/shell`'s PROBE'S. A short write, a
// handle with no `write()`, whether the handle was closed anyway and whether
// SIGPIPE was ignored while the bytes went out are `api/shell.uc:201-216` and
// are asserted by `packages/ci/probes/api-shell.uc`. This file drives them
// THROUGH `importPackage` and asserts only what `importPackage` answers -
// which is the one thing a caller of `api/uci_text` can see.
//
// HOW THE ORDER OF THE ALLOWLIST TEST IS ASSERTED, because it is not obvious
// and it was previously asserted by nothing. `api/uci_text`'s header claims a
// name outside the six is refused BEFORE a builder is asked for an argv, and
// counting `capture` calls cannot see that: `shell_argv.keep()` would already
// have pushed the argv into its 32-entry ring and `builderName()` would then
// vouch for it by name (`api/shell_argv.uc:70`, `:133-140`). So the blocks below fill
// that ring to its brim with argvs of their own and then check that the
// OLDEST one is still registered afterwards - one more builder call, and it
// would not be. A control assertion makes that one more call, so the test
// cannot pass by the ring being loose.

// OWN DOUBLE, NOT THE SHARED FAKE (shell): capture is logged into one list with the body re-armed between calls, which is what the assertions below index; the shared runner keeps a log per door and converting this file is a rewrite of them
//
// OWN DOUBLE, NOT THE SHARED FAKE (uci): this cursor predates F02 and hand-builds the loaded-set rule the shared fake now models itself, so it is a conversion nobody has made yet rather than behaviour the shared one must not have

import * as uciText from 'bm.api.uci_text';
import * as argv from 'bm.api.shell_argv';
import * as shell from 'bm.api.shell';
import * as fs from 'bm.api.fs';
import * as uci from 'bm.api.uci';
import * as store from 'fs';
import * as log from 'bm.lib.log';

import { isRefusal, reasonOf } from 'bm.lib.errors';
import { check, says, report } from 'probe';

log.capture();

// What the shell runner saw, and what it will answer with.
let seen = [];
let code = 0;
let output = '';

// What the uci saw, and what it will answer with.
let commits = [];
let commitAnswer = true;
let pendingAnswer = {};

// Two sections and one, in the shape `uci export` writes - a `package` line,
// then `config <type> '<name>'` at column 0 with its options indented
// (`openwrt/README.md#Manual verification`, manual test 49, which is the in-repo
// evidence for the format; libuci is not vendored).
const TWO = "package bm_wanbind\n\nconfig instance 'home'\n\toption enabled '1'\n\nconfig direct 'a'\n\toption ip '10.0.0.1'\n\n";
const ONE = "package bm_wanbind\n\nconfig instance 'home'\n\toption enabled '1'\n\n";

/** A `/bin/sh -c` that only knows how to obey a redirect - `api/shell_capture`
 * builds `exec <argv> >'<dir>/out' 2>&1`, and writing `output` at that path is
 * exactly what a shell does with it. Every assertion about what an export
 * returned is then an assertion about a file that was really read. */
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

			return code;
		}
	};
}

/** A uci whose cursors each hold their own loaded set - the D47 rule as a
 * fixture rather than as a comment - and whose `changes()` answers what the
 * block armed. */
function uciModule() {
	return {
		cursor: function(a, b, c, d) {
			let here = {};

			return {
				get_all: function(pkg, sec) { return null; },
				load: function(pkg) { here[pkg] = true; return true; },
				save: function(pkg) { return true; },
				revert: function(pkg) { return true; },
				changes: function(pkg) { return pendingAnswer; },
				commit: function(pkg) {
					push(commits, pkg);

					return exists(here, pkg) ? commitAnswer : null;
				}
			};
		},
		error: function() { return null; }
	};
}

/** A body of exactly `n` bytes that still opens with its own `package` line -
 * which `exportPackage` now requires of anything it will hand back, so the
 * read-ceiling assertions have to test the ceiling and not that. */
function bytes(n) {
	let head = "package network\n";
	let out = 'x';

	while (length(out) < n)
		out += out;

	return head + substr(out, 0, n - length(head));
}

/** The first command the runner was handed, or a shape that FAILS an assertion
 * rather than crashing the probe. A mutation that stops the shell being called
 * at all must red at the assertion counting the calls and leave every later
 * one still running - a probe that dies at `seen[0]` reports one finding where
 * it had three. */
function firstCommand() {
	return length(seen) ? seen[0].command : [ null, null, null ];
}

/** The timeout that went with it, on the same terms. */
function firstMs() {
	return length(seen) ? seen[0].ms : null;
}

/** The fakes back to a known state before each block - THE LOG INCLUDED.
 * `log.find` answers the FIRST matching line and every refusal in this file
 * matches its own name, so a block that did not clear the capture would assert
 * on the previous block's sentence and pass while saying nothing. */
function armImport() {
	store.wipe();
	store.setPopen('');
	store.setPopenClose(0);
	commits = [];
	commitAnswer = true;
	pendingAnswer = {};
	seen = [];
	code = 0;
	log.capture();
}

/** `shell_argv`'s register filled to its 32-entry brim, with the argv at the
 * BOTTOM of it handed back. One more builder call shifts that one out
 * (`api/shell_argv.uc:133-140`), which is how a block below sees whether a
 * refused call built an argv before it refused. */
function fillRegister() {
	let oldest = argv.uciExport('network');

	for (let i = 1; i < 32; i++)
		argv.uciExport('network');

	return oldest;
}

check('the fake store is attached to api/fs', fs.attach({ fs: store }), true);
check('the runner to api/shell, which forwards it to capture', shell.attach(runner()), true);
check('and a loading uci to api/uci', uci.attach({ uci: uciModule() }), true);

// ------------------------------------------------------- the allowlist
//
// §4.6's six names and nothing else, ever. The point of asserting the REFUSAL
// side twice - once on each door - is that an allowlist checked in one of two
// entry points is not an allowlist.

check('network is one of the six', uciText.known('network'), true);
check('firewall is', uciText.known('firewall'), true);
check('dhcp is', uciText.known('dhcp'), true);
check('bm_agent is', uciText.known('bm_agent'), true);
check('bm_pppoe is', uciText.known('bm_pppoe'), true);
check('bm_wanbind is', uciText.known('bm_wanbind'), true);
check('wireless is NOT - a restore that put back a wireless password is not one anybody asked for',
	uciText.known('wireless'), false);
check('and neither is a package name that is not a string', uciText.known(null), false);
check('the list is exactly six long', length(uciText.packages()), 6);

// ARMED SO THAT ONLY THE ALLOWLIST CAN BE WHAT REFUSES. The shell is armed to
// answer a real export, and the import body names `wireless` itself - so a
// build of this file with the allowlist deleted would get a text back and
// would reach the `popen`, and both assertions below would red. Armed the
// other way (no output, a body naming another package) the same two would pass
// on a file with no allowlist at all, which is a test agreeing with the bug.
armImport();
output = TWO;

// A NAME OUTSIDE A CLOSED ALLOWLIST IS api-answers' SECOND ANSWER, NOT ITS
// THIRD (`api/uci_text.uc:453-457`). It used to be the same null a package
// that is simply not on this router answers - and those two are opposite
// instructions: `bm_pppoe` is worth asking about again after the first pool
// exists, and `wireless` will be refused for as long as the six are six. The
// shape AND the slug are both asserted, because a null would satisfy neither
// and a truthy anything would satisfy a weaker one.
let seventh = uciText.exportPackage('wireless');

check('exporting a package outside the six is REFUSED, and a refusal is never null',
	isRefusal(seventh), true);
says('by the slug a view switches on', reasonOf(seventh), /^not-allowed$/);
check('carrying the name that was refused, so the sentence can be built once',
	(type(seventh) == 'object') ? seventh.package : null, 'wireless');
check('AND NOTHING REACHED THE SHELL', length(seen), 0);
says('the refusal names the package', log.find(/exportPackage refused/), /"wireless"/);

let outside = uciText.importPackage('wireless', "package wireless\n\nconfig wifi-iface\n");

check('importing one is refused', outside.ok, false);
check('as a policy refusal, not a null', outside.reason, 'not-allowed');
check('AND NO ARGV WAS EVER BUILT FOR IT - the popen was not asked',
	length(store.popenAsked()), 0);
check('nor was a commit attempted', length(commits), 0);

// THE ORDER OF THE ALLOWLIST TEST, which counting shell calls cannot see. See
// the header: the register is filled, the refused call must not have pushed a
// 33rd entry into it, and the control assertion proves the ring is that tight.

armImport();
output = TWO;

let bottom = fillRegister();

check('the builder register is full, with a known argv at the bottom of it',
	argv.builderName(bottom), 'uciExport');

let stillSeventh = uciText.exportPackage('wireless');

check('a package outside the six is still refused with the register full',
	isRefusal(stillSeventh), true);
says('by the same slug it was refused with before', reasonOf(stillSeventh), /^not-allowed$/);
check('AND THE EXPORT BUILT NO ARGV BEFORE IT REFUSED - the bottom of a full register survived the call',
	argv.builderName(bottom), 'uciExport');

let alsoOutside = uciText.importPackage('wireless', "package wireless\n\nconfig wifi-iface\n");

check('an import outside the six is refused with the register full too', alsoOutside.ok, false);
check('AND THE IMPORT BUILT NO ARGV BEFORE IT REFUSED EITHER',
	argv.builderName(bottom), 'uciExport');

argv.uciExport('network');

check('and the register really is that tight - one more argv and the bottom is gone',
	argv.builderName(bottom), null);

// ---------------------------------------------------------- never -m
//
// The rule lives in `shell_argv.uciImport`, which has no spelling that adds
// it; what is asserted here is that the two argv THIS file can produce are
// those two and nothing else. Exact equality rather than a search for `-m`,
// because equality refuses every other extra argument too.

check('the import builder renders restore.uc:208, and never -m',
	sprintf('%J', argv.uciImport('bm_wanbind')),
	'[ "uci", "import", "bm_wanbind" ]');
check('the export builder renders snapshot.uc:253',
	sprintf('%J', argv.uciExport('bm_wanbind')),
	'[ "uci", "export", "bm_wanbind" ]');

// ------------------------------------------------------- exportPackage
//
// §4.1's short read, and §4's second convention on the way back: null is "not
// read" in every one of its spellings and `''` is never an answer.

armImport();
output = TWO;

check('an export comes back as the text uci printed', uciText.exportPackage('bm_wanbind'), TWO);
check('one call reached the shell', length(seen), 1);
check('as an argv, not a string', type(firstCommand()), 'array');
check('through /bin/sh -c, which is what a redirect needs', firstCommand()[0], '/bin/sh');
says('and the command is the export builder, quoted, execed and redirected - no -m anywhere in it',
	firstCommand()[2], /^exec 'uci' 'export' 'bm_wanbind' >'\/tmp\/bm-cap\.[A-Za-z0-9]+\/out' 2>&1$/);
check('with §4.1\'s five-second ceiling on a short read', firstMs(), 5000);

armImport();
output = '';

let absent = uciText.exportPackage('bm_pppoe');

check('A PACKAGE THAT IS NOT ON THIS ROUTER IS null, NEVER THE EMPTY STRING', absent, null);
check('AND IT IS api-answers\' THIRD ANSWER AND NOT ITS SECOND - the name was one of the six, so nothing was refused',
	isRefusal(absent), false);
check('AND IT IS NOT LOGGED AS A REFUSAL - a router without bm_pppoe would say so on every snapshot it took',
	length(log.captured()), 0);

armImport();
output = '\n\n\t\n';

check('and so is one that printed nothing but whitespace',
	uciText.exportPackage('bm_pppoe'), null);

armImport();
code = 1;
output = 'uci: Entry not found\n';

check('a uci that answered non-zero is not read either', uciText.exportPackage('network'), null);
says('and the refusal carries what it printed', log.find(/exportPackage refused/), /Entry not found/);

// AND THE DANGEROUS SHAPE OF THAT: a non-zero status behind a body that looks
// exactly like a good export. Nothing downstream can tell it from a complete
// one, so the STATUS has to be what refuses it - the arm above is refused by
// its first line as well, and an assertion two guards can satisfy is an
// assertion neither of them is held to.

armImport();
code = 1;
output = "package network\n\nconfig interface 'lan'\n";

check('AND SO IS ONE THAT ANSWERED NON-ZERO BEHIND A BODY THAT READS LIKE A GOOD EXPORT',
	uciText.exportPackage('network'), null);

armImport();
code = -9;
output = 'package network\n\nconfig interface\n';

check('a child this timeout killed is not a short package', uciText.exportPackage('network'), null);

// THE STDERR THE PORT STOPPED DISCARDING. `snapshot.uc:253` and `:333` spell
// `2>/dev/null`; `api/shell_capture.uc:153` builds `2>&1`. So a warning uci
// prints on a ZERO exit is merged into the body, written into the snapshot
// file, and fed back to `uci import` months later. Anything whose first
// non-blank line is not this package's own `package` line is not an export.

armImport();
output = "uci: Warning: /etc/config/network has an unnamed section\n" + TWO;

check('AN EXPORT WHOSE FIRST LINE IS NOT ITS OWN package LINE IS NOT A SNAPSHOT',
	uciText.exportPackage('bm_wanbind'), null);
says('and the refusal quotes the line that was there instead',
	log.find(/exportPackage refused/), /uci: Warning/);

armImport();
output = "package network\n\nconfig interface 'lan'\n";

check('nor is an export that answered a DIFFERENT package than the one asked for',
	uciText.exportPackage('bm_wanbind'), null);

// THE READ CEILING, both sides of it. `readfile(path, limit)` stops at `limit`
// and says nothing about it (`ucode-src/lib/fs.c:2746-2763`), so a clipped
// export is indistinguishable from a complete short one - and restoring one
// would delete every section past the cut.

armImport();
output = bytes(1048576 + 4096);

let filled = uciText.exportPackage('network');

check('AN EXPORT THAT FILLED THE READ CEILING IS REFUSED, not silently cut short',
	isRefusal(filled), true);
says('as a policy refusal - this file declining to hand over a body it cannot vouch for',
	reasonOf(filled), /^too-large$/);
check('carrying the ceiling that was filled',
	(type(filled) == 'object') ? filled.max : null, 1048576);
check('and the byte count that filled it',
	(type(filled) == 'object') ? filled.bytes : null, 1048576);
says('and the refusal says what it would have cost', log.find(/exportPackage refused/),
	/tail deleted/);

armImport();
output = bytes(1048575);

check('one byte under the ceiling is a whole export',
	length(uciText.exportPackage('network')), 1048575);

// ------------------------------------------------------- importPackage
//
// The order is the function: write the body, commit it, read it back, compare.
// Each refusal below also asserts that the STEP AFTER IT never ran, because a
// commit of a package whose import failed is the one mistake here that leaves
// a router half restored.

armImport();
output = TWO;

let done = uciText.importPackage('bm_wanbind', TWO);

check('a clean import answers ok', done.ok, true);
check('and says how many sections landed', done.sections, 2);
check('the package body went out through one popen', length(store.popenAsked()), 1);
check('as the import argv, quoted - and never -m',
	sprintf('%J', store.popenAsked()), "[ \"'uci' 'import' 'bm_wanbind'\" ]");
check('in WRITE mode, because uci import reads its package on stdin',
	sprintf('%J', store.popenModes()), '[ "w" ]');
check('and the body is what reached it', sprintf('%J', store.popenWritten()), sprintf('%J', [ TWO ]));
check('the package was committed exactly once', length(commits), 1);
check('and it was the one asked for', commits[0], 'bm_wanbind');
check('the read-back re-exported it', length(seen), 1);
says('through the export builder', firstCommand()[2], /^exec 'uci' 'export' 'bm_wanbind' >/);

// THE READ-BACK DISAGREEING IS THE POINT OF THE READ-BACK. Two sections went
// in and one came back: the import did not do what the caller asked, and
// answering ok:true here would put a snapshot's name on a router that is
// missing a section.

armImport();
output = ONE;

let short = uciText.importPackage('bm_wanbind', TWO);

check('A READ-BACK WHOSE SECTION COUNT DISAGREES IS ok:false', short.ok, false);
check('with the disagreement named', short.reason, 'section-count');
check('the count that went in', short.wanted, 2);
check('and the count that came back', short.sections, 1);
check('and the refusal says the router HAS been changed - the body was written and committed',
	short.committed, true);

// AND A READ-BACK THAT ANSWERED ANOTHER PACKAGE ENTIRELY. The count agrees,
// so a read-back that only counted would call this a success; `exportPackage`
// refuses a body that does not open with its own `package` line, so the
// read-back proves the identity as well as the arithmetic.

armImport();
output = "package network\n\nconfig instance 'home'\n\nconfig direct 'a'\n";

let alien = uciText.importPackage('bm_wanbind', TWO);

check('A READ-BACK THAT NAMED ANOTHER PACKAGE IS ok:false EVEN THOUGH THE SECTION COUNT AGREES',
	alien.ok, false);
check('named as the read-back having failed', alien.reason, 'read-back-failed');
check('AND IT SAYS THE ROUTER WAS CHANGED ANYWAY - the commit landed, only the check did not',
	alien.committed, true);

armImport();
output = '';

let blind = uciText.importPackage('bm_wanbind', TWO);

check('a read-back that could not be read at all is ok:false too', blind.ok, false);
check('and says that the read-back was the half that failed', blind.reason, 'read-back-failed');

// The import child that failed. Nothing may be committed after it: the delta
// records it left are whatever it managed before it died.

armImport();
store.setPopenClose(1);
output = TWO;

let failed = uciText.importPackage('bm_wanbind', TWO);

check('an import child that exited non-zero is ok:false', failed.ok, false);
check('with the exit status carried', failed.status, 1);
check('AND NOTHING WAS COMMITTED AFTER IT', length(commits), 0);
check('nor read back', length(seen), 0);

// AND THE CHILD A SIGNAL KILLED, which `close()` answers as a NEGATED SIGNAL
// (`api/shell.uc`: "an exit code, a negated signal, or null", `fs.c:340-348`).
// A test that only refused positive statuses would commit on top of it.

armImport();
store.setPopenClose(-9);
output = TWO;

let killed = uciText.importPackage('bm_wanbind', TWO);

check('AN IMPORT CHILD KILLED BY A SIGNAL IS ok:false - a negated signal is not a zero',
	killed.ok, false);
check('with the negated signal carried as the status', killed.status, -9);
check('AND NOTHING WAS COMMITTED AFTER A SIGNALLED CHILD', length(commits), 0);

armImport();
store.setPopen(null);

let noShell = uciText.importPackage('bm_wanbind', TWO);

check('an import the shell would not start for is ok:false', noShell.ok, false);
check('and says so as a refusal, not a status', noShell.reason, 'import-refused');
check('with nothing committed', length(commits), 0);

// The commit that did not land - a read-only overlay, a full flash. The
// read-back must not run: re-exporting would answer with the file as it was
// and a count that agrees would call a failed restore a success.

armImport();
commitAnswer = null;
output = TWO;

let stuck = uciText.importPackage('bm_wanbind', TWO);

check('a commit that did not land is ok:false', stuck.ok, false);
check('and says that the commit was the half that failed', stuck.reason, 'commit-failed');
check('the commit was attempted', length(commits), 1);
check('AND THE PACKAGE WAS NOT RE-EXPORTED - a read-back of an uncommitted package agrees with itself',
	length(seen), 0);

// ---------------------------------------- somebody else's pending changes
//
// `api/uci.commit` loads the package into its own cursor, and a load applies
// whatever delta records the shared `/tmp/.uci` holds - so an abandoned LuCI
// Apply against `network` would be committed as part of the restore OF
// `network`, and a section-count read-back would not notice, because a pending
// change to an existing option changes no count. `restore.uc:224` had this.

armImport();
output = TWO;
pendingAnswer = { bm_wanbind: [ 'bm_wanbind.home.enabled', 'bm_wanbind.home.wan' ] };

let dirty = uciText.importPackage('bm_wanbind', TWO);

check('A PACKAGE SOMEBODY ELSE HAS LEFT PENDING IS REFUSED, not swept into the restore',
	dirty.ok, false);
check('named as pending changes', dirty.reason, 'pending-changes');
check('with how many were pending', dirty.pending, 2);
check('and the body never reached the shell on top of them', length(store.popenAsked()), 0);

// AND A null FROM changes() IS NOT PENDING. `api/uci.changes` answers null for
// a package that would not load, which is exactly the package a restore is
// about to create - `bm_pppoe` does not exist until the first pool does.

armImport();
output = TWO;
pendingAnswer = null;

let fresh = uciText.importPackage('bm_wanbind', TWO);

check('BUT A PACKAGE THAT WOULD NOT LOAD AT ALL IS NOT PENDING - that is the package a restore creates',
	fresh.ok, true);

// ------------------------------------------ the bodies that are refused

armImport();
output = TWO;

let empty = uciText.importPackage('bm_wanbind', '   \n\t\n');

check('a body with nothing in it is refused', empty.ok, false);
check('as an empty body, by name', empty.reason, 'empty-body');
check('and never reached the shell', length(store.popenAsked()), 0);

armImport();
output = TWO;

let notText = uciText.importPackage('bm_wanbind', null);

check('and so is a body that is not text at all', notText.reason, 'empty-body');

// ARMED THE SAME WAY THE ALLOWLIST BLOCK IS: the read-back answers this very
// body, so a build with the check deleted would count one section in and one
// back, agree with itself, and answer ok:true - which is what the assertion
// below has to be able to see.
armImport();
output = "package network\n\nconfig interface 'lan'\n";

let wrong = uciText.importPackage('bm_wanbind', "package network\n\nconfig interface 'lan'\n");

check('A BODY NAMING A DIFFERENT PACKAGE IS REFUSED', wrong.ok, false);
check('as the wrong package, by name', wrong.reason, 'wrong-package');
check('which says what the body actually was', wrong.names, 'network');
check('and it never reached the shell', length(store.popenAsked()), 0);

// THE SPELLING `uci export` DOES NOT EMIT, which is the one the guard exists
// for: a hand-edited snapshot file. A `package` line in double quotes used to
// walk straight past this guard and reach `uci import bm_wanbind`.

armImport();
output = ONE;

let quoted = uciText.importPackage('bm_wanbind', "package \"network\"\n\nconfig interface 'lan'\n");

check('A DOUBLE-QUOTED package LINE IS REFUSED TOO', quoted.ok, false);
check('AND THE PACKAGE IT NAMED IS READ OUT OF IT, not merely reported as unreadable',
	quoted.names, 'network');
check('with nothing handed to uci import', length(store.popenAsked()), 0);

// AND A `package` LINE NO NAME CAN BE READ FROM AT ALL. The old shape skipped
// such a line silently; a body uci did not write has to fail closed.

armImport();
output = ONE;

let garbled = uciText.importPackage('bm_wanbind', "package $(uci show network)\n\nconfig instance 'home'\n");

check('A package LINE NO NAME CAN BE READ FROM IS REFUSED, not skipped', garbled.ok, false);
check('AND IT NEVER REACHED THE SHELL EITHER - the read-back was armed to agree, so only the guard can be what refused',
	length(store.popenAsked()), 0);

// TWO SNAPSHOT FILES CONCATENATED - the case `foreign()` names in its own
// docstring, and the one a first-line-only test cannot see, because the second
// package's line is in the MIDDLE of the body.

armImport();
output = TWO;

let joined = uciText.importPackage('bm_wanbind', TWO + "package network\n\nconfig interface 'lan'\n");

check('A CONCATENATED BODY WHOSE SECOND package LINE IS FOREIGN IS REFUSED', joined.ok, false);
check('named as the package it would have rewritten', joined.names, 'network');
check('AND NOTHING WAS HANDED TO uci import FOR IT', length(store.popenAsked()), 0);

armImport();
output = TWO;

let named = uciText.importPackage('bm_wanbind', TWO);

check('a body naming its own package is accepted', named.ok, true);

// ------------------------------------------------- the allowlist is a copy
//
// LAST, DELIBERATELY: this block mutates what `packages()` handed back, and on
// a build where that is the array itself every assertion after it would be
// reading a seven-name allowlist. ucode has no `freeze`
// (`api/shell_argv.uc:13-16`), so a copy is the only shape this can take.

armImport();
output = "package wireless\n\nconfig wifi-iface\n";

let list = uciText.packages();

push(list, 'wireless');

check('WHAT packages() HANDS BACK IS A COPY - growing it does not grow the allowlist',
	uciText.known('wireless'), false);
check('the next reader still gets six', length(uciText.packages()), 6);

let pushedSeventh = uciText.exportPackage('wireless');

check('and the seventh name still cannot reach the shell', isRefusal(pushedSeventh), true);
says('refused by the allowlist, which is not the null a shell that could not be asked answers',
	reasonOf(pushedSeventh), /^not-allowed$/);
check('nor did it', length(seen), 0);

report();
