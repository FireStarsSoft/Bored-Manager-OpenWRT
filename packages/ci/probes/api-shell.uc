// `api/shell` driven for real, against the recorder and the fake `fs` - and
// against no shell at all. Nothing in this file spawns anything: the recorder
// (`packages/ci/fakes/shell.uc`) logs the argv and the timeout it was handed
// and answers whatever is armed, so every assertion below is about the argv a
// builder rendered and the refusal `run()` made, never about what a router
// would have printed.
//
// Three of them are the ones §4.1's T12 entry names by hand: `bmctl(['version',
// '--json'])`, `bmwan(['flush'])` and `deferredRestart('bm-agent', 3)` must
// each render what today's code spawns at `update.uc:295`, `restore.uc:259`
// and `packages/bm-agent/Makefile:157`.
//
// THE THREE ANSWERS ARE WHAT THIS FILE ASSERTS AGAINST
// (`packages/docs/layers.md#anchor:api-answers`), and they are three values
// here rather than two. A builder that will not take an argument, and a `run()`
// that will not spawn an argv, answer a REFUSAL - `{ok:false, reason, detail}`
// - which is an OBJECT and therefore TRUTHY, so `check(x, null)` can no longer
// be what proves one happened: every refusal below is checked with `isRefusal`
// AND read for the `reason` slug a view would branch on and the `detail`
// sentence an operator reads. The slug is `bad-argument` for nearly every
// builder, which is exactly why the sentence is checked too - it is the only
// thing telling the service-name check from the verb check.
//
// `null` is kept for the other finding entirely: the shell was ASKED and did
// not answer - a `popen` that would not start, a write into a pipe whose child
// had gone, a runner that raised. Every `null` asserted below is a claim that
// THAT is what happened, never a stand-in for "this layer said no".

import * as shell from 'bm.api.shell';
import * as argv from 'bm.api.shell_argv';
import * as log from 'bm.lib.log';

import { isRefusal, reasonOf } from 'bm.lib.errors';

import * as recorder from 'shell';
import * as fsFake from 'fs';

import { check, says, report } from 'probe';

// Written as pieces rather than as one escaped literal, because a probe that
// gets its own escaping wrong asserts the same mistake twice.
const SQ = '\'';
const ESC = SQ + '\\' + SQ + SQ;

/**
 * The `detail` sentence off a refusal, and `''` off anything else.
 *
 * Read through a function rather than as `value.detail` for one reason: when a
 * regression puts `null` back where a refusal belongs, `null.detail` RAISES and
 * the probe dies mid-file - so the assertion that was watching that road never
 * prints at all, and the run reports a crash instead of a named red line. This
 * hands back `''`, `says()` reports the failure against its own label, and the
 * rest of the file still runs.
 */
function detailOf(value) {
	return (type(value) == 'object' && type(value.detail) == 'string') ? value.detail : '';
}

log.capture();

// ------------------------------------------------------------- attach
//
// The seam §4.1 gives this file, and the two ways of getting it wrong. A bad
// shape must not silently put the caller back on the real `system()`, so it
// changes nothing and says false.

check('the recorder attaches', shell.attach(recorder), true);
check('an object with no run() is refused', shell.attach({ capture: 1 }), false);
check('and so is a null runner', shell.attach(null), false);
says('the refusal names the shape a runner has', log.find(/attach refused/),
	/run\(argv, ms\) and capture\(argv, ms\) functions/);

// BOTH DOORS OR NEITHER, and "changes nothing" is a claim about the runner,
// not about the return value. `shell.attach` used to assign its own `runner`
// and only THEN hand the shape to `api/shell_capture.attach`, which refused it
// - so a half-shape answered false with `run()` already pointing at the new
// object and `capture()` still at the old one. Both file headers said that
// state was impossible. This is where the claim is now checked: a run through
// the recorder AFTER the refusal, which only the recorder can answer.
recorder.resetLog();
recorder.setRun(42);

check('a runner with run() and no capture() is refused',
	shell.attach({ run: function(one, ms) { return 7; } }), false);
check('AND THE PREVIOUS RUNNER IS STILL THE ONE run() REACHES',
	shell.run(argv.idU(), 5000), 42);
check('which is the recorder, because it saw the call', length(recorder.runsAsked()), 1);

recorder.setRun(null);
recorder.resetLog();

// ------------------------------------------------------------- quoting
//
// The four bytes §4.1 cares about, through `api/shell`'s own re-export of the
// one spelling (`bm.lib.shell_quote`), because `uciImportWrite` below and
// T13's `capture` both flatten an argv with exactly this.

check('a space stays inside one word', shell.quote('a b'), SQ + 'a b' + SQ);
check('a dollar sign is not a variable', shell.quote('$HOME'), SQ + '$HOME' + SQ);
check('a newline survives quoting', shell.quote('a\nb'), SQ + 'a\nb' + SQ);
check('a single quote closes, escapes and reopens', shell.quote('it' + SQ + 's'),
	SQ + 'it' + ESC + 's' + SQ);

// ------------------------------------------- the three argv the task names

check('bmctl version --json renders what update.uc:295 spawns',
	sprintf('%J', argv.bmctl([ 'version', '--json' ])),
	'[ "/usr/sbin/bmctl", "version", "--json" ]');

check('bmwan flush renders what restore.uc:259 spawns',
	sprintf('%J', argv.bmwan([ 'flush' ])),
	'[ "/usr/sbin/bmwan", "flush" ]');

check('deferredRestart renders the postinst line at Makefile:157',
	sprintf('%J', argv.deferredRestart('bm-agent', 3)),
	'[ "/bin/sh", "-c", "sleep 3; /etc/init.d/bm-agent restart" ]');

check('bmctl migrate renders what update.uc:451 spawns',
	sprintf('%J', argv.bmctl([ 'migrate' ])),
	'[ "/usr/sbin/bmctl", "migrate" ]');

// ------------------------------------------------------ the rest of the list

check('initd renders guard.uc:47 argv',
	sprintf('%J', argv.initd('bm-guard', 'start')),
	'[ "/etc/init.d/bm-guard", "start" ]');
check('uciExport renders snapshot.uc:253',
	sprintf('%J', argv.uciExport('bm_wanbind')),
	'[ "uci", "export", "bm_wanbind" ]');
check('uciImport renders restore.uc:208, and never -m',
	sprintf('%J', argv.uciImport('bm_wanbind')),
	'[ "uci", "import", "bm_wanbind" ]');
check('apk renders update.uc:429',
	sprintf('%J', argv.apk([ 'add', '--allow-untrusted', '/tmp/bm-u.AB1234/bm-agent.apk' ])),
	'[ "apk", "add", "--allow-untrusted", "/tmp/bm-u.AB1234/bm-agent.apk" ]');
check('fetch renders update.uc:147',
	sprintf('%J', argv.fetch('/bin/uclient-fetch', 'https://example.com/m.json', '/tmp/bm-u.AB1234/m.json')),
	'[ "/bin/uclient-fetch", "-q", "-O", "/tmp/bm-u.AB1234/m.json", "https://example.com/m.json" ]');
check('usignVerify renders signature.uc:89',
	sprintf('%J', argv.usignVerify('/tmp/bm-u.AB1234/m.json', '/usr/share/bm/keys/a.pub', '/tmp/bm-u.AB1234/m.sig')),
	'[ "/usr/bin/usign", "-V", "-q", "-m", "/tmp/bm-u.AB1234/m.json", "-p", "/usr/share/bm/keys/a.pub", "-x", "/tmp/bm-u.AB1234/m.sig" ]');
check('df renders facts.uc:436', sprintf('%J', argv.df('/overlay')),
	'[ "df", "-k", "/overlay" ]');
check('nftTablesInet renders facts.uc:439', sprintf('%J', argv.nftTablesInet()),
	'[ "nft", "list", "tables", "inet" ]');
check('logTail carries the line count as an int', sprintf('%J', argv.logTail(300, 'pppd')),
	'[ "/sbin/logread", "-l", 300, "-e", "pppd" ]');
check('logTail with no pattern asks for no -e', sprintf('%J', argv.logTail(300, null)),
	'[ "/sbin/logread", "-l", 300 ]');
check('idU renders the board fallback', sprintf('%J', argv.idU()), '[ "id", "-u" ]');
check('apkListInstalled renders the apk query',
	sprintf('%J', argv.apkListInstalled('bm-agent')),
	'[ "apk", "list", "--installed", "bm-agent" ]');

// ------------------------------------------------------- builders refusing
//
// A refused builder answers a REFUSAL - never null, and never an argv with a
// field left empty - which `run()` refuses in turn, so a bad argument can never
// be spawned. Each one is answered into a variable and then asked three
// questions: is it a refusal at all (`isRefusal`, because the object is truthy
// and `if (!argv)` would read it as a success), what slug does it carry, and
// does its sentence name the argument that has to change.

let initdVerb = argv.initd('firewall', 'flush');

check('an init verb outside the shape is refused', isRefusal(initdVerb), true);
says('and it is a bad argument rather than a router that went quiet',
	reasonOf(initdVerb), /^bad-argument$/);
says('and the sentence names the verb it would not take',
	detailOf(initdVerb), /an init verb is .*, not "flush"/);

// Two different bytes, and the shape refuses each on its own account. The
// `../..` case is caught by the leading dot, so on its own it says nothing
// about the separator - widen SERVICE to admit `/` and `initd` starts
// rendering sub-paths under /etc/init.d while that assertion stays green.
//
// WHICH HALF OF `initd` FIRED IS IN THE SENTENCE AND NOWHERE ELSE. Both halves
// answer the same `bad-argument` slug, so a `reason` check alone would pass for
// a build that refused the verb and let the service name through.
let dottedService = argv.initd('../../bin/sh', 'start');
let separatedService = argv.initd('a/b', 'start');

check('a service name that starts with a dot is refused', isRefusal(dottedService), true);
says('and it is the SERVICE NAME the refusal names, not the verb',
	detailOf(dottedService), /a service name is .*bin[/]sh/);
check('a service name carrying a path separator is refused', isRefusal(separatedService), true);
says('and that one names the separator it would not take',
	detailOf(separatedService), /a service name is .*, not "a[/]b"/);

let badExport = argv.uciExport('BM Wanbind');

check('a uci package name uci could not name is refused', isRefusal(badExport), true);
says('and it echoes the name uci could not have named',
	detailOf(badExport), /a package name is .*, not "BM Wanbind"/);

let apkVerb = argv.apk([ 'remove', 'bm-agent' ]);
let apkEmpty = argv.apk([]);

check('an apk verb outside the four is refused', isRefusal(apkVerb), true);
says('and it names the verb, with the four it takes beside it',
	detailOf(apkVerb), /a verb is .*add[|]del[|]update[|]list.*, not "remove"/);
check('an empty argument list is refused', isRefusal(apkEmpty), true);
says('and it says an empty list is what it got',
	detailOf(apkEmpty), /apk takes at least a verb.*and was given \[ \]/);

// The other half of `words()`'s guard. `apk([])` is caught by `!length(args)`
// alone; drop the `type(args) != 'array'` half and a string argument list
// reaches `args[0]` as a Reference error raised across the api boundary, which
// is exactly what §4's first convention forbids.
let apkString = (function() {
	try { return argv.apk('add'); }
	catch (e) { return 'raised across the api boundary: ' + e; }
})();
let bmctlNull = argv.bmctl(null);

check('an argument list that is not an array is refused', isRefusal(apkString), true);
says('and the string reached the refusal rather than args[0]',
	detailOf(apkString), /and was given "add"/);
check('and a null one is refused rather than raised', isRefusal(bmctlNull), true);
says('and that refusal names the binary it would have spawned',
	detailOf(bmctlNull), /[/]usr[/]sbin[/]bmctl takes at least a verb.*and was given null/);

// `fetch` is the one builder here with a slug of its own: a downloader outside
// the four is a POLICY refusal, not a malformed argument, and a view that
// renders the two the same way loses that distinction.
let curlTool = argv.fetch('/usr/bin/curl', 'https://example.com/m.json', '/tmp/m.json');
let spacedUrl = argv.fetch('/bin/wget', 'https://example.com/a b', '/tmp/m.json');

let urlBody = '';
for (let i = 0; i < 1024; i++) urlBody += 'a';
for (let scheme in [ 'http://', 'https://' ]) {
	check('fetch accepts exactly 1024 bytes after ' + scheme,
		type(argv.fetch('/bin/wget', scheme + urlBody, '/tmp/m.json')), 'array');
	check('fetch refuses 1025 bytes after ' + scheme,
		isRefusal(argv.fetch('/bin/wget', scheme + urlBody + 'a', '/tmp/m.json')), true);
}

check('a downloader that is not one of update.uc:133 four is refused',
	isRefusal(curlTool), true);
says('and it is not-allowed - a policy refusal, not a malformed argument',
	reasonOf(curlTool), /^not-allowed$/);
says('and it lists the four that are', detailOf(curlTool), /four downloaders/);
check('a url with whitespace in it is refused', isRefusal(spacedUrl), true);
says('and that one is a bad argument, naming the url',
	detailOf(spacedUrl), /a url is .*, not "https:[/][/]example\.com[/]a b"/);

let bmwanVerb = argv.bmwan([ 'bind' ]);
let semicolonArg = argv.bmctl([ 'stash', '/tmp/x; rm -rf /' ]);

check('a bmwan verb other than flush is refused', isRefusal(bmwanVerb), true);
says('and it says flush is the only verb there is',
	detailOf(bmwanVerb), /a verb is .*flush.*, not "bind"/);
check('a bmctl argument carrying a semicolon is refused', isRefusal(semicolonArg), true);
says('and the refusal quotes the whole argument back, semicolon and all',
	detailOf(semicolonArg), /an argument is .*, not "[/]tmp[/]x; rm -rf [/]"/);

let badPattern = argv.logTail(300, 'root');
let zeroLines = argv.logTail(0, null);
let zeroDelay = argv.deferredRestart('bm-agent', 0);

check('a log pattern outside the allowlist is refused', isRefusal(badPattern), true);
says('and it names the pattern against the two it allows',
	detailOf(badPattern), /a pattern is .*pppd[|]netifd.*, not "root"/);
check('a line count of nought is refused', isRefusal(zeroLines), true);
says('and it states the range and the number it got',
	detailOf(zeroLines), /a line count is an int 1\.\.1000, and this one is 0/);
check('a restart delay of nought is refused', isRefusal(zeroDelay), true);
says('and the delay refusal states its own range',
	detailOf(zeroDelay), /a delay is an int 1\.\.600 seconds, and this one is 0/);

// Both bounds, not just the lower one. The upper halves are this file's own
// invariants rather than §4.1's, which is precisely why nothing else holds
// them: without these two, `logread -l 1000000` and a restart deferred by a
// day are both spawnable and no check anywhere says otherwise.
let manyLines = argv.logTail(1001, null);
let longDelay = argv.deferredRestart('bm-agent', 601);

check('a line count past 1000 is refused', isRefusal(manyLines), true);
says('and the sentence carries the count that went over',
	detailOf(manyLines), /a line count is an int 1\.\.1000, and this one is 1001/);
check('a restart delay past 600 s is refused', isRefusal(longDelay), true);
says('and that one carries the delay that went over',
	detailOf(longDelay), /a delay is an int 1\.\.600 seconds, and this one is 601/);

// ------------------------------------------------------------- run()
//
// Every call carries an explicit timeout, and the recorder is what proves it:
// it logs `timeoutMs` as an int or as null, so a call that reached the shell
// without one is visible here rather than only on a router.

recorder.resetLog();
recorder.setRun(0);

let made = argv.idU();

check('a builder argv reaches the runner', shell.run(made, 5000), 0);
check('exactly one call was recorded', length(recorder.runsAsked()), 1);
check('with the argv the builder made',
	sprintf('%J', recorder.runsAsked()[0].argv), '[ "id", "-u" ]');
// By identity, not by rendering: `run()` must hand the runner the builder's
// own array. A copy made on the way through would render the same here and
// would break `builderName()`, which finds an argv by `===` and nothing else.
check('and the runner was handed that array itself, not a copy',
	recorder.runsAsked()[0].argv === made, true);
check('and an explicit timeout the runner could read',
	recorder.runsAsked()[0].timeoutMs, 5000);

// The armed status itself, not `!== null`. `!== null` was a real assertion
// while a refusal WAS null; now every refusal is an object and would sail
// through it, so the default-timeout road has to be proven by the status the
// recorder was armed with.
recorder.resetLog();
check('an omitted timeout becomes the documented 30 s default',
	shell.run(argv.idU()), 0);
check('which the runner sees as a number, never as null',
	recorder.runsAsked()[0].timeoutMs, 30000);

recorder.resetLog();

let msZero = shell.run(argv.idU(), 0);
let msString = shell.run(argv.idU(), '5000');
let msNegative = shell.run(argv.idU(), -1);

check('a timeout of 0 is refused, because 0 disables it', isRefusal(msZero), true);
says('and a timeout this layer will not take has a slug of its own, told apart from a bad argv',
	reasonOf(msZero), /^bad-timeout$/);
says('and the sentence says 0 is the spelling that disables it',
	detailOf(msZero), /^0 is not a timeout/);
check('a timeout that is not an int is refused', isRefusal(msString), true);
says('and it quotes the string back, so a caller sees it passed one',
	detailOf(msString), /^"5000" is not a timeout/);
check('a negative timeout is refused', isRefusal(msNegative), true);
says('and it quotes the negative back too', detailOf(msNegative), /^-1 is not a timeout/);
check('no timeout-less call reached the shell', length(recorder.runsAsked()), 0);
says('the timeout refusal says why 0 is not a timeout', log.find(/is not a timeout/),
	/0 disables it/);

// A NON-BUILDER ARGV IS REFUSED - the assertion the whole allowlist exists for.
recorder.resetLog();

let handMade = shell.run([ 'id', '-u' ], 5000);
let stringCommand = shell.run('id -u', 5000);

check('a hand-made argv is refused', isRefusal(handMade), true);
says('and the allowlist refusal carries its own slug', reasonOf(handMade), /^no-builder$/);
check('a string command is refused too', isRefusal(stringCommand), true);
says('and the string is quoted back rather than word-split into an argv',
	detailOf(stringCommand), /"id -u"/);
check('and neither reached the shell', length(recorder.runsAsked()), 0);
says('the refusal names the allowlist', log.find(/run refused: an argv no builder/),
	/bm.api.shell_argv/);
// And offers the other reading of the same finding, because the register holds
// identity only and cannot tell "never built" from "built and forgotten".
says('the refusal offers the ring as the other reading',
	log.find(/run refused: an argv no builder/),
	/too long ago for the register ring/);

// FROZEN: an argv edited after its builder returned it is refused as loudly.
recorder.resetLog();
let edited = argv.df('/overlay');
push(edited, ';rm -rf /');

let changed = shell.run(edited, 5000);

check('an argv edited after its builder returned it is refused', isRefusal(changed), true);
// A SLUG OF ITS OWN, which is the half `logread` alone cannot give a caller:
// "you edited it" and "nobody built it" are different things to do about, and
// a view branches on the slug rather than on the English.
says('and it carries the argv-changed slug, not the no-builder one',
	reasonOf(changed), /^argv-changed$/);
says('and the sentence shows the argv as it now reads',
	detailOf(changed), /;rm -rf [/]/);
check('and that one never reached the shell either', length(recorder.runsAsked()), 0);
says('the refusal says the argv changed', log.find(/changed after its builder/),
	/changed after its builder returned it/);

// The register is a ring, and a builder result nobody spawned falls out of it
// rather than staying spawnable for the life of a daemon. Fail closed: the
// forgotten argv is refused, never run.
recorder.resetLog();
let early = argv.idU();
for (let i = 0; i < 32; i++)
	argv.idU();

let forgotten = shell.run(early, 5000);

check('an argv left unspawned past the register ring is refused, not spawned',
	isRefusal(forgotten), true);
says('and the ring can only report it as one no builder made, which is all identity holds',
	reasonOf(forgotten), /^no-builder$/);
check('and it did not reach the shell either', length(recorder.runsAsked()), 0);

// A runner is somebody else's function, and §4's first convention holds for it
// too: an exception on the way out is caught here, not thrown at a daemon.
check('a runner that raises is caught rather than thrown at the caller',
	(function() {
		// Both callables, because a shape missing either is refused now and
		// would leave the recorder attached - the very thing the attach
		// section above proves.
		shell.attach({
			run: function(one, ms) { die('the runner exploded'); },
			capture: function(one, ms) { return null; }
		});

		let answered = shell.run(argv.idU(), 5000);

		shell.attach(recorder);

		return answered;
	})(), null);
// A RAISE IS NOT A REFUSAL EITHER: the argv was accepted and the spawn
// attempted, so this road is null and its sentence deliberately does not carry
// the word - which is the only thing telling the two apart in `logread`.
says('and the sentence is the did-not-answer one, not a refusal',
	log.find(/did not complete/), /shell\.run: the call did not complete/);
says('and it carries what raised', log.find(/did not complete/),
	/the runner exploded/);

// The status comes back as the runner answered it, including the one number
// §4.1 asks this file's header to state: a timeout kill is -9.
recorder.resetLog();
recorder.setRun(-9);
check('a timeout kill comes back as -9, not 0 and not null',
	shell.run(argv.nftTablesInet(), 5000), -9);
recorder.setRun(255);
check('an unstartable binary comes back as 255',
	shell.run(argv.nftTablesInet(), 5000), 255);
recorder.setRun(null);
// null is the DID-NOT-ANSWER floor, and it is no longer what a refusal answers
// - a call this layer declined to make is an object now, and the two are told
// apart with `isRefusal`. What reaches here is a runner that answered no status
// at all. A real `system()` never answers null for a binary that is not there
// either: `execvp`'s `exit(-1)` (`ucode-src/lib.c:4010-4011`) reads back as the 255
// above. The fake's own header carries the same distinction.
let unarmed = shell.run(argv.nftTablesInet(), 5000);

check('an unarmed runner answers null, which is the shell not answering',
	unarmed, null);
check('and that null is NOT a refusal - the two findings are different values now',
	isRefusal(unarmed), false);

// A runner is somebody else's function and may answer anything at all;
// `api/shell.run` is typed `int|null` and gets there by testing what came
// back. `setRun` cannot arm that test - it coerces first - so `setRunRaw` is
// what proves the test is still there.
recorder.setRunRaw(true);
check('a runner answering a bool is normalised to null, never handed on',
	shell.run(argv.nftTablesInet(), 5000), null);
recorder.setRunRaw('0');
check('and so is one answering a numeric string',
	shell.run(argv.nftTablesInet(), 5000), null);
recorder.setRun(null);

// ------------------------------------------------------------- available()

recorder.resetLog();
recorder.setRun(0);
check('available answers true on status 0', shell.available('nft'), true);
check('and asked command -v with exactly one operand',
	sprintf('%J', recorder.runsAsked()[0].argv),
	'[ "/bin/sh", "-c", "command -v ' + SQ + 'nft' + SQ + ' >/dev/null 2>&1" ]');
check('the command -v call carries its own short timeout',
	recorder.runsAsked()[0].timeoutMs, 5000);

recorder.setRun(1);
check('available answers false on a non-zero status', shell.available('nft'), false);
recorder.setRun(-9);
check('a killed command -v is "not asked", never "not installed"',
	shell.available('nft'), null);
// 255 is `/bin/sh` itself failing to exec, not `command -v` answering. The
// builtin exits 0 or 127 through the shell (BusyBox v1.37.0 ash and dash both
// checked), so reading 255 as "not installed" would report every tool on a
// router with no working `/bin/sh` as missing.
recorder.setRun(255);
check('a command -v whose shell never started is "not asked" too',
	shell.available('nft'), null);
recorder.setRun(127);
check('but 127 - the builtin saying no - is a real "not installed"',
	shell.available('nft'), false);
recorder.setRun(null);
check('and a call that came back with no status at all is null too',
	shell.available('nft'), null);

// AND THE OTHER ANSWER, which used to be this same null: `commandV` refuses a
// name outside `BINARY`, and `available` hands that refusal on rather than
// flattening it. A caller reading null here would be told the router had gone
// quiet about a question that was never asked.
recorder.resetLog();

let badBinary = shell.available('nft; rm -rf /');

check('a binary name carrying a shell operator is refused', isRefusal(badBinary), true);
says('and available passes the builder refusal through rather than flattening it',
	reasonOf(badBinary), /^bad-argument$/);
says('and the sentence names the name it would not ask about',
	detailOf(badBinary), /a binary name is .*, not "nft; rm -rf [/]"/);
check('and it never reached the shell', length(recorder.runsAsked()), 0);

// -------------------------------------------------- uciImportWrite(), the popen
//
// The one `popen` in the tree, driven through the fake `fs` - which records
// the mode it was opened in, the body handed to the handle and every close,
// because without those the whole success path is unasserted: read mode, a
// body that never leaves, a close status handed back untyped and a hard-coded
// `return 0` are four mutations that a probe reading only the command string
// cannot tell apart from the shipped code.

const BODY = 'config x\n';

// NOT A REFUSAL, and the value says so: the package name and the body were both
// accepted, and what failed is that `popen` gave this call nothing to write
// into. That is the shell not answering, which is null and a log line.
fsFake.wipe();
check('with no shell at all the import answers null - the shell did not answer',
	shell.uciImportWrite('bm_wanbind', BODY), null);
check('and the command asked for was the write-mode uci import, quoted',
	sprintf('%J', fsFake.popenAsked()),
	"[ \"'uci' 'import' 'bm_wanbind'\" ]");
says('and it says the shell never started', log.find(/would not start for uci import/),
	/bm_wanbind/);

// The success path. `uci import` reads the package body on stdin, so the mode
// has to be 'w' and the body has to reach the handle: in read mode the child
// gets an empty stdin and imports nothing, and `uci import` still exits 0.
fsFake.wipe();
fsFake.setPopen('');
fsFake.setPopenClose(0);
check('a body written through and a clean close answer the child\'s status',
	shell.uciImportWrite('bm_wanbind', BODY), 0);
check('the handle was opened in write mode, not read mode',
	sprintf('%J', fsFake.popenModes()), '[ "w" ]');
check('and the package body is what reached it',
	sprintf('%J', fsFake.popenWritten()), sprintf('%J', [ BODY ]));
check('the handle was closed exactly once', fsFake.popenClosed(), 1);

// `close()` is typed `int|null` (`ucode-src/lib/fs.c:340-348`); anything else is "the shell
// did not answer", never a status a caller may compare against 0.
fsFake.wipe();
fsFake.setPopen('');
check('a close answering something that is not a status comes back as null',
	shell.uciImportWrite('bm_wanbind', BODY), null);

// The child that ended before stdin closed - a bad body, a `uci` that is not
// there. With SIGPIPE fenced this arrives as a short count or a null from
// `write()` (`ucode-src/lib/fs.c:449-451`) instead of as a dead daemon, and a half-written
// package must not answer with the child's own exit code.
fsFake.wipe();
fsFake.setPopen('');
fsFake.setPopenClose(0);
fsFake.setPopenWrite(null);
check('a write that failed is refused, never the child status',
	shell.uciImportWrite('bm_wanbind', BODY), null);
says('and the sentence counts the bytes', log.find(/before its end of the pipe/),
	/of 9 bytes/);

fsFake.wipe();
fsFake.setPopen('');
fsFake.setPopenClose(0);
fsFake.setPopenWrite(3);
check('and so is a short write', shell.uciImportWrite('bm_wanbind', BODY), null);

// SIGPIPE is fenced for the length of the write and PUT BACK afterwards -
// both halves, because a fence that never lifts is a process that silently
// stops dying on a broken pipe everywhere else.
// The probe sets 'default' itself rather than trusting what it inherited: a
// parent that ignores SIGPIPE hands that on through exec, and from 'ignore' a
// fence that never went up and a fence that never came down would both look
// right. CI on ubuntu-latest (26.04 at the time) failed this check with "got
// ignore, wanted default", and the same probe run under `trap "" PIPE`
// reproduces that line exactly.
let inheritedPipe = signal('PIPE');
signal('PIPE', 'default');
fsFake.wipe();
fsFake.setPopen('');
fsFake.setPopenClose(0);
shell.uciImportWrite('bm_wanbind', BODY);
check('the write went out with SIGPIPE fenced',
	sprintf('%J', fsFake.popenWriteFence()), '[ "ignore" ]');
check('SIGPIPE is back to what it was before the write', signal('PIPE'), 'default');
signal('PIPE', 'ignore');
shell.uciImportWrite('bm_wanbind', BODY);
check('and back to what it was, not to "default"', signal('PIPE'), 'ignore');
signal('PIPE', inheritedPipe);

// The defensive branch: a handle with no `write` at all. A real write-mode
// `fs.proc` always has one, so this is about not crashing into a shape the
// api never asked for - and the handle is closed on the way out rather than
// leaked inside a daemon.
fsFake.wipe();
fsFake.setPopen('');
fsFake.setPopenWritable(false);
check('a handle that cannot be written to answers null, not a crash',
	shell.uciImportWrite('bm_wanbind', BODY), null);
// THE SENTENCE IS THE ONLY THING CARRYING THE DIFFERENCE IN `logread`, so it is
// asserted both ways round. `shell.uciImportWrite: …` is what an unanswered
// call says; `shell.uciImportWrite refused: …` is what a refusal says, and no
// road through this section may have said the second one.
says('and it says which half failed', log.find(/handle cannot be written/),
	/shell\.uciImportWrite: the shell handle cannot be written to/);
check('and it is NOT worded as a refusal, because a broken pipe is not one',
	log.find(/uciImportWrite refused/), null);
check('and that handle was closed rather than leaked', fsFake.popenClosed(), 1);

// The two roads that ARE refusals - both decided before anything was spawned.
fsFake.wipe();

let notAString = shell.uciImportWrite('bm_wanbind', 42);
let notAPackage = shell.uciImportWrite('BM Wanbind', BODY);

check('a package body that is not a string is refused', isRefusal(notAString), true);
says('and the body refusal is a bad argument', reasonOf(notAString), /^bad-argument$/);
says('and it names the type it was handed instead of a string',
	detailOf(notAString), /the package body is "int"/);
check('a package name uci could not name is refused', isRefusal(notAPackage), true);
says('and the builder refusal travels out through uciImportWrite unflattened',
	detailOf(notAPackage), /a package name is .*, not "BM Wanbind"/);
check('neither of those reached popen at all', length(fsFake.popenAsked()), 0);
says('and now the log DOES say refused, for the two calls that were',
	log.find(/uciImportWrite refused/), /the package body is "int"/);

log.release();

report();
