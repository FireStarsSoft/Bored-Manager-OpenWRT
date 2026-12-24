// `bm.api.apk` and its two neighbours, against a recorder: which argv each
// verb builds, the one lock retry, the `--force-reinstall` fallback, the
// `apk upgrade` rule, and `freeKb`'s cache. §4.19, T26.
//
// WHICH OF api-answers' THREE EACH DOOR GIVES, because two of them used to be
// the same `null` here. A word `bm/api/apk_items.uc`'s `ITEM` will not take,
// an empty package list, a verb `bm.api.shell_argv` will not render and a
// mount it will not render are all REFUSALS - this layer declining, and
// retrying them refuses again for ever - so every one of them is checked with
// `isRefusal` AND on the sentence that names the word refused. An `apk list`
// that could not answer, and a `df` that answered no Available column, stay
// `null`: the system did not answer, and the caller's business is to ask
// again. The pair of `installed` assertions in the middle of this file is
// asserting that rule against a line of `bm/api/apk.uc` that does not follow
// it yet; the comment there says so rather than the assertion bending to it.
//
// NO REAL apk, NO REAL NETWORK, NO REAL CLOCK. The runner below is a ucode
// closure standing in for `/bin/sh`: it records the command it was handed,
// writes the queued output into the redirect target the way a shell would, and
// answers the queued status. Nothing forks. The 3 s the lock retry waits is
// `api/apk.attach({wait})`'s injected waiter, so this probe records that it
// waited 3000 ms instead of spending three real seconds per run - which
// matters because `scripts/teeth.mjs` runs every case at least three times.
// The clock is `bm.lib.clock.attach({millis})`, so the 60 s cache window is
// walked rather than waited out.
//
// WHY A CLOSURE AND NOT `packages/ci/fakes/shell.uc` - and NOT because that
// recorder cannot serve this seam. Since F01 it can: its `capture()` answers
// an INT and writes the armed body into the redirect target the way a shell
// would, which is what `api/shell_capture` needs - that file hands its runner
// the wrapped `/bin/sh -c '<argv> >file 2>&1'` argv (`bm/api/shell_capture.uc:188-195`
// built, `:254` handed over), reads the output back out of the FILE (`:262`)
// and refuses anything but an int from the runner (`:266-274`).
//
// The reason left is this probe's own, and it is two things the shared
// recorder has no arming for. It QUEUES answers - a different `{code, out}`
// per attempt, so the one lock retry and the `--force-reinstall` fallback can
// be told apart from a single armed value - and it COUNTS the calls nobody
// queued, which is what the last assertion in this file refuses and what a
// T26 refuter's `while (still locked)` mutant needed to be caught.
//
// (This paragraph used to say the shared recorder answers `{code, out}` and
// cite `shell_capture.uc` line 222 for the int rule. The first was true before
// F01 and is false now; the second never resolved at all - that file was 211
// lines then, and the int test was at 207-208. The design's §4.1 `attach(runner)` row
// still types the injected runner `capture(argv, ms) -> {code,out}`, which the
// shipped code refuses; reported again with F01.)

// OWN DOUBLE, NOT THE SHARED FAKE (shell): this runner answers a QUEUE - a different status and body per call, consumed inside one api/apk call that shells out more than once - and the shared runner arms one answer at a time

import * as apk from 'bm.api.apk';
import * as fs from 'bm.api.fs';
import * as shell from 'bm.api.shell';
import * as argvBuilder from 'bm.api.shell_argv';
import * as clock from 'bm.lib.clock';
import * as log from 'bm.lib.log';
import * as store from 'fs';

import { isRefusal, reasonOf } from 'bm.lib.errors';
import { check, says, report } from 'probe';

log.capture();

// Every command the runner saw, the queue of what it answers with, every ms
// the injected waiter was asked to sleep, and what the injected clock says.
let seen = [];
let answers = [];
let waits = [];
let ticks = 1000;
let starved = 0;

/**
 * The next queued `{code, out}`, or a silent success when nothing is queued -
 * COUNTED, because the silence is what let a bug through.
 *
 * A T26 refuter turned `apk_run.attempt`'s single retry into `while (still
 * locked)` and this probe stayed green: once the queue emptied, every further
 * run got a free `{code:0}`, the mutant's loop ended, and no assertion here
 * could tell two runs from forty. So an unqueued call is now recorded and the
 * last assertion in this file refuses any. It is not a `check` on the spot: a
 * case that starves should red on the assertion it was written for, not on a
 * line the runner happens to be inside.
 */
function nextAnswer() {
	if (!length(answers)) {
		starved++;

		return { code: 0, out: '' };
	}

	return shift(answers);
}

/**
 * A `/bin/sh -c` that only knows how to obey a redirect - `api/shell_capture`
 * builds `exec <quoted argv> >'<dir>/out' 2>&1`, so pulling the target back
 * out of the string and writing there is exactly what a shell does, and every
 * `out` asserted below is really read out of the store by `api/fs.readText`.
 */
function runner() {
	return {
		run: function(command, ms) {
			push(seen, { command: command, ms: ms });

			return nextAnswer().code;
		},
		capture: function(command, ms) {
			push(seen, { command: command, ms: ms });

			let one = nextAnswer();
			let found = match(command[2], /> ?'([^']+)'/);

			if (found)
				store.seed(found[1], one.out);

			return one.code;
		}
	};
}

/**
 * The builder's own argv, recovered from the shell string wrapped around it:
 * everything between the `exec ` and the redirect, unquoted.
 *
 * It takes a RECORD and tolerates a missing one - `argvOf(seen[1])` on a run
 * that only spawned once answers `[]` rather than raising. That is not
 * politeness: `scripts/teeth.mjs` requires a planted bug to red AT the named
 * assertion, and a probe that dies on `seen[1].command` two lines earlier
 * reds somewhere else and proves nothing.
 */
function argvOf(one) {
	let command = (type(one) == 'object') ? one.command : null;
	let body = (type(command) == 'array' && length(command) > 2) ? command[2] : '';
	let cut = index(body, " >'");
	let head = (cut >= 0) ? substr(body, 0, cut) : body;
	let out = [];
	let found = match(head, /'([^']*)'/g);

	if (type(found) == 'array') {
		for (let one in found)
			push(out, one[1]);
	}

	return out;
}

function forget() {
	seen = [];
	answers = [];
	waits = [];
}

check('the fake store is attached to api/fs', fs.attach({ fs: store }), true);
check('and the runner to api/shell, which forwards it to capture', shell.attach(runner()), true);
check('and a waiter to api/apk, so the lock retry costs no real seconds',
	apk.attach({ wait: function(ms) { push(waits, ms); return true; } }), true);

clock.attach({ millis: function() { return ticks; } });
store.wipe();

// ------------------------------------------------------------ add, plainly

forget();
answers = [ { code: 0, out: 'OK: 42 MiB in 100 packages\n' } ];

let got = apk.add([ 'bm-agent' ], null);

check('add answers apk\'s own status', got.code, 0);
check('and what apk printed', got.out, 'OK: 42 MiB in 100 packages\n');
check('nothing was locked', got.lockedRetry, false);
check('and no option was rejected', got.optionRejected, false);
check('one command reached the shell', length(seen), 1);
check('at update.uc:86\'s five-minute default', seen[0].ms, 300000);

let argv = argvOf(seen[0]);

check('argv[0] is apk', argv[0], 'apk');
check('argv[1] is the add verb', argv[1], 'add');
check('the item is the whole of the rest', argv[2], 'bm-agent');
check('and there is nothing else in it', length(argv), 3);

// ----------------------------------------------- the two options, as flags

forget();
answers = [ { code: 0, out: '' } ];
apk.add([ 'bm-agent' ], { allowUntrusted: true });

check('allowUntrusted spells --allow-untrusted', argvOf(seen[0])[2], '--allow-untrusted');

forget();
answers = [ { code: 0, out: '' } ];
apk.add([ 'bm-agent' ], { allowUntrusted: true, forceReinstall: true, timeoutMs: 9000 });
argv = argvOf(seen[0]);

check('and forceReinstall spells --force-reinstall, after it', argv[3], '--force-reinstall');
check('with the caller\'s own timeout', seen[0].ms, 9000);

// -------------------------------------------------------- the lock retry

// `packages/bm-agent/files/usr/share/ucode/bm/api/apk_run.uc:199-205`: apk's lock is not queued and belongs to a LuCI page a
// user can close, so one second attempt after three seconds is the retry.
forget();
answers = [
	{ code: 1, out: 'ERROR: Unable to lock database: temporarily unavailable\n' },
	{ code: 0, out: 'OK: installed\n' }
];

got = apk.add([ 'bm-agent' ], null);

check('a locked database is tried again', length(seen), 2);
check('EXACTLY ONCE - apk does not queue, and neither does this', length(waits), 1);
check('after install.ts:28\'s three seconds', waits[0], 3000);
check('the answer is the retry\'s status', got.code, 0);
check('and the retry\'s output', got.out, 'OK: installed\n');
check('lockedRetry says a retry happened', got.lockedRetry, true);
check('the retry ran the same argv', argvOf(seen[1])[1], 'add');
check('rebuilt, so the builder ring cannot have forgotten it', argvOf(seen[1])[2], 'bm-agent');

// A LOCK THAT NEVER CLEARS COSTS EXACTLY TWO RUNS AND ONE WAIT. The case above
// only pins "exactly once" on the branch where the retry succeeds - so a
// `while (still locked)` loop passed it, and would have shipped as an unbounded
// retry inside `loop.task`'s child. Both answers below are the lock.
forget();
answers = [
	{ code: 1, out: 'ERROR: Unable to lock database: temporarily unavailable\n' },
	{ code: 1, out: 'ERROR: Unable to lock database: temporarily unavailable\n' }
];

got = apk.add([ 'bm-agent' ], null);

check('A LOCK THAT NEVER CLEARS STILL COSTS EXACTLY TWO apk RUNS', length(seen), 2);
check('and exactly one three-second wait', length(waits), 1);
check('the caller gets the second attempt\'s status, not a null', got.code, 1);
check('with lockedRetry set, because the wait did happen', got.lockedRetry, true);

// The other half of the same rule: a failure that is not the lock is not
// retried at all, or every failed install would cost two apk runs.
forget();
answers = [ { code: 1, out: 'ERROR: unable to select packages:\n  bm-agent (no such package)\n' } ];

got = apk.add([ 'bm-agent' ], null);

check('a failure that is not the lock is not retried', length(seen), 1);
check('nothing waited', length(waits), 0);
check('and lockedRetry stays false', got.lockedRetry, false);
check('the failing status is passed through', got.code, 1);

// ------------------------------------------- the --force-reinstall fallback

// Forced first, and on an apk with no such option the plain add is the whole of
// what this router can do - reported as such (the order module 3.6.0's setup
// install ran it in, and this router has kept since 3.7.0 took that install over).
forget();
answers = [
	{ code: 1, out: "apk: unrecognized option '--force-reinstall'\n" },
	{ code: 0, out: 'OK: reinstalled\n' }
];

got = apk.add([ 'bm-agent' ], { allowUntrusted: true, forceReinstall: true });

check('the forced add goes first', argvOf(seen[0])[3], '--force-reinstall');
check('and the fallback drops the option', length(argvOf(seen[1])), 4);
check('keeping everything else', argvOf(seen[1])[2], '--allow-untrusted');
check('exactly two commands ran', length(seen), 2);
check('optionRejected tells the caller this router has no such option', got.optionRejected, true);
check('and the answer is the plain add\'s', got.code, 0);
check('nothing was locked along the way', got.lockedRetry, false);

// BOTH THINGS AT ONCE: the forced add is locked, retried, and the retry still
// rejects the option, so the plain add follows. `apk.uc`'s envelope ORs
// `lockedRetry` across the two attempts precisely for this shape - a hardcoded
// `false` there satisfies every other case in this file, because no other case
// locks anything on the way to the fallback.
forget();
answers = [
	{ code: 1, out: 'ERROR: Unable to lock database: temporarily unavailable\n' },
	{ code: 1, out: "apk: unrecognized option '--force-reinstall'\n" },
	{ code: 0, out: 'OK: installed\n' }
];

got = apk.add([ 'bm-agent' ], { forceReinstall: true });

check('a locked forced add that is then rejected costs three apk runs', length(seen), 3);
check('one of which waited', length(waits), 1);
check('THE LOCK THAT HAPPENED IS STILL REPORTED after the fallback', got.lockedRetry, true);
check('beside the rejection it was learned during', got.optionRejected, true);
check('and the answer is still the plain add\'s', got.code, 0);

// A forced add that WORKED is not a rejection, and neither is one that failed
// for any other reason - `packages/bm-agent/files/usr/share/ucode/bm/api/apk_run.uc:281-285` requires both halves.
forget();
answers = [ { code: 0, out: 'OK\n' } ];
got = apk.add([ 'bm-agent' ], { forceReinstall: true });

check('a forced add that worked runs once', length(seen), 1);
check('and reports no rejection', got.optionRejected, false);

// `packages/bm-agent/files/usr/share/ucode/bm/api/apk_run.uc:281-285` requires BOTH halves - a non-zero status AND the words -
// so an add that worked while printing them about something else is not a
// rejection, and is not run a second time.
forget();
answers = [ { code: 0, out: 'warning: unknown option ignored in /etc/apk/repositories\nOK: installed\n' } ];
got = apk.add([ 'bm-agent' ], { forceReinstall: true });

check('AN ADD THAT SUCCEEDED IS NEVER A REJECTED OPTION, whatever it printed',
	got.optionRejected, false);
check('and it was not run twice', length(seen), 1);

forget();
answers = [ { code: 2, out: 'ERROR: bm-agent: package mismatch\n' } ];
got = apk.add([ 'bm-agent' ], { forceReinstall: true });

check('a forced add that failed for another reason is not retried plain', length(seen), 1);
check('and is not reported as a rejected option', got.optionRejected, false);
check('its status is the caller\'s answer', got.code, 2);

// ------------------------------------------------ update, del and installed

forget();
answers = [ { code: 0, out: 'fetch https://downloads.openwrt.org/...\n' } ];
got = apk.update(null);
argv = argvOf(seen[0]);

check('update is one word', length(argv), 2);
check('and that word is update', argv[1], 'update');
check('at install.ts:25\'s two minutes', seen[0].ms, 120000);
check('with no option to reject', got.optionRejected, false);

forget();
answers = [ { code: 0, out: '' } ];
apk.update({ timeoutMs: 9000 });

check('update takes a caller\'s timeout too, like add', length(seen) ? seen[0].ms : null, 9000);

// `ucode-src/lib.c:3990-3992`: `system()` skips its `sigtimedwait` and its
// `kill()` entirely for a timeout of 0 or less, so `> 0` is what makes the
// default a default rather than an unbounded wait. `api/shell_capture.uc:187`
// then refuses such a value outright, which is why dropping the guard here
// turns "ran at five minutes" into "nothing was asked at all".
forget();
answers = [ { code: 0, out: '' } ];
apk.add([ 'bm-agent' ], { timeoutMs: 0 });

// The two reads below tolerate an empty `seen` on purpose - the same reason
// `argvOf` does. Dropping the guard makes `capture` refuse the call outright
// (`shell_capture.uc:187`), so `add()` answers that refusal - carried up
// untouched by `apk_run.envelope` - and nothing was recorded; a probe that
// indexed `seen[0]` there would die one line before the assertion written for
// the bug, and `scripts/teeth.mjs` counts that as proving nothing.
check('a zero timeout is not a timeout - the add still runs', length(seen), 1);
check('at the five-minute default', length(seen) ? seen[0].ms : null, 300000);

forget();
answers = [ { code: 0, out: '' } ];
apk.add([ 'bm-agent' ], { timeoutMs: -1 });

check('and neither is a negative one', length(seen), 1);
check('also at the default', length(seen) ? seen[0].ms : null, 300000);

forget();
answers = [ { code: 0, out: '' } ];
apk.del([ 'bm-agent' ], null);
argv = argvOf(seen[0]);

check('del is the del verb', argv[1], 'del');
check('and its names, with no --allow-untrusted to waive', length(argv), 3);

forget();
answers = [ { code: 0, out: 'bm-agent-2.5.0-r1 aarch64 {bm-agent} (Apache-2.0) [installed]\n' } ];

check('installed reads apk\'s name-version line', apk.installed('bm-agent'), true);
check('through the list verb', argvOf(seen[0])[1], 'list');
check('with --installed', argvOf(seen[0])[2], '--installed');

forget();
answers = [ { code: 0, out: '' } ];
check('an empty list is "not installed"', apk.installed('bm-agent'), false);

forget();
answers = [ { code: 0, out: 'bm-agentx-1.0-r1 aarch64 {bm-agentx} [installed]\n' } ];
check('a package whose name merely starts the same is not this one', apk.installed('bm-agent'), false);

forget();
answers = [ { code: 0, out: 'bm-agent-dev-1.0-r1 aarch64 {bm-agent-dev} [installed]\n' } ];
check('nor is one whose name extends it past the version join', apk.installed('bm-agent'), false);

forget();
answers = [ { code: 0, out: '  bm-agent-2.5.0-r1 aarch64 {bm-agent} (Apache-2.0) [installed]\n' } ];
check('an indented row is still read - listsPackage trims before it compares',
	apk.installed('bm-agent'), true);

// AND THIS PAIR IS ASSERTING THE CONTRACT AGAINST THE CODE, deliberately.
// `packages/docs/layers.md#anchor:api-answers` is unambiguous about which of
// the three answers an `apk list` that did not answer is: the system did not
// answer, so it is `null`, and the caller's business is to ask again. Today
// `bm/api/apk.uc:275` calls `apk_items.refuse()` for it and hands back a
// REFUSAL with a whole sentence where a slug belongs - `bm/api/apk_items.uc`'s
// own header names that call site as the one place its constructor is used for
// something that is not a refusal, and leaves it because `bm/api/apk.uc` was
// not that task's file. Both assertions below are therefore RED until that
// line changes, and weakening them to `isRefusal` would be writing the defect
// into the contract. Reported, not softened.
forget();
answers = [ { code: 3, out: 'ERROR: could not open database\n' } ];
check('AND AN apk THAT COULD NOT ANSWER IS null, NEVER false', apk.installed('bm-agent'), null);

// `system()` answers `-WTERMSIG` for a child the timeout killed
// (`ucode-src/lib.c:4055-4056`). That is not a status apk chose, so it may not
// be read as an answer - and the output beside it may not be parsed either.
forget();
answers = [ { code: -9, out: 'bm-agent-2.5.0-r1 aarch64 {bm-agent} [installed]\n' } ];
check('A KILLED apk list IS null EVEN WITH A PERFECTLY GOOD LINE IN IT',
	apk.installed('bm-agent'), null);

forget();
answers = [ { code: -9, out: '' } ];
got = apk.add([ 'bm-agent' ], null);

check('and a killed apk add carries its negative status through unflattened', got.code, -9);
check('without reading it as a lock', length(seen), 1);

// -------------------------------------- `apk upgrade`, unproducible

// Every road out of this file, driven adversarially - an item literally named
// `upgrade`, every option set, every verb - and then one sweep over every argv
// any of it produced. `--upgrade` is an OPTION of `apk add` as well as a verb
// (`.../apk/patches/0100-add-add-force-reinstall-option.patch` shows
// `OPT(OPT_ADD_upgrade, APK_OPT_SH("u") "upgrade")` in the context of its
// hunk), so both positions are swept.
forget();
answers = [
	{ code: 0, out: '' }, { code: 0, out: '' },
	{ code: 0, out: '' }, { code: 0, out: '' }
];

apk.add([ 'upgrade' ], { allowUntrusted: true, forceReinstall: true });
apk.update(null);
apk.del([ 'upgrade' ], null);
apk.installed('upgrade');

let commands = length(seen);
let verbsOk = 0;
let optionsOk = 0;
let saidUpgrade = 0;

for (let one in seen) {
	let a = argvOf(one);

	if (a[0] == 'apk' && (a[1] == 'add' || a[1] == 'del' || a[1] == 'update' || a[1] == 'list'))
		verbsOk++;

	if (a[1] == 'upgrade')
		saidUpgrade++;

	let bad = 0;

	for (let i = 2; i < length(a); i++) {
		if (substr(a[i], 0, 1) != '-')
			continue;

		if (a[i] != '--allow-untrusted' && a[i] != '--force-reinstall' && a[i] != '--installed')
			bad++;
	}

	if (!bad)
		optionsOk++;
}

check('four commands were driven', commands, 4);
check('EVERY argv this file can build carries one of four verbs', verbsOk, 4);
check('AND NONE OF THEM IS upgrade', saidUpgrade, 0);
check('every option in every argv is one this file spells as a constant', optionsOk, 4);

// The construction that makes the sweep above a proof rather than a sample:
// an item cannot be an option, because ITEM begins ^[A-Za-z0-9].
//
// AND A REFUSED ITEM LIST IS A REFUSAL NOW, NOT A null
// (`api/apk_items.uc:101-118`, whose header names the three callers that read
// it). A word outside `ITEM` is a call to fix and will be refused every time it
// is retried, which is the opposite instruction to the `null` an apk that could
// not answer gives - so the shape is asserted as well as the sentence, and the
// sentence is what tells an operator which word was the one refused.
forget();

let optionItem = apk.add([ '--upgrade' ], null);

check('an item spelled as the upgrade option is refused', isRefusal(optionItem), true);
says('and the refusal names the word and the shape a package name has',
	reasonOf(optionItem), /"--upgrade" is not a package name/);

let shortForm = apk.add([ '-u' ], null);

check('so is its short form', isRefusal(shortForm), true);
says('named as the word it was', reasonOf(shortForm), /"-u" is not a package name/);

let refresh = apk.add([ '--force-refresh' ], null);

check('and --force-refresh, which nothing here spells', isRefusal(refresh), true);
says('named in the refusal', reasonOf(refresh), /"--force-refresh" is not a package name/);

let delOption = apk.del([ '-u' ], null);

check('del refuses them too', isRefusal(delOption), true);
says('and the log line says which door refused it', log.find(/apk\.del refused/), /is not a package name/);

// `installed` WAS THE DOOR THAT DID NOT CHECK. It handed its argument straight
// to `bm.api.shell_argv.apkListInstalled`, whose `WORD` carries `-` in its
// first character class, so `apk.installed('--upgrade')` built
// `[ 'apk', 'list', '--installed', '--upgrade' ]` and reached the runner - not
// a brick, because argv[1] is still the read-only `list`, but the header's
// third point was false as written. Found by a T26 refuter.
let installedOption = apk.installed('--upgrade');

check('INSTALLED REFUSES AN OPTION-SHAPED NAME, which it used to hand straight on',
	isRefusal(installedOption), true);
says('through the same door add and del go through', reasonOf(installedOption), /is not a package name/);
check('AND IT IS A REFUSAL AND NOT THE null AN apk THAT COULD NOT ANSWER GIVES - one of them is fixed at the call',
	installedOption === null, false);
check('its short form too', isRefusal(apk.installed('-u')), true);
check('and --root=, which would move the database apk reads',
	isRefusal(apk.installed('--root=/tmp/x')), true);

check('AND NOT ONE OF THEM REACHED A SHELL', length(seen), 0);

// A PIN ON ANOTHER TASK'S FILE, in the same spirit as the `df('/')` pair
// below: §4.19 says flatly that `apk upgrade` is unproducible, and that is a
// property of THIS api, not of the tree. `bm.api.shell_argv.apk`'s `words()`
// shape-checks args[0] against `APK_VERB` and every later word against `WORD`,
// which admits a leading `-` - so the builder will render `apk add -u`, and
// `-u` IS `--upgrade`
// (`openwrt-src/package/system/apk/patches/0100-add-add-force-reinstall-option.patch:18`). Nothing
// outside `bm/api/apk*` imports that builder today. Reported with T26; the
// assertions are here so that either half changing is deliberate.
let upgradeVerb = argvBuilder.apk([ 'upgrade' ]);

check('the verb door holds: shell_argv will not build apk upgrade',
	isRefusal(upgradeVerb), true);
says('and it is a refusal with a slug, not the null it used to answer',
	reasonOf(upgradeVerb), /^bad-argument$/);
says('whose sentence names the word it was handed rather than only the shape',
	(type(upgradeVerb) == 'object') ? upgradeVerb.detail : null, /^a verb is .* not "upgrade"$/);
check('AND THE OPTION DOOR IS THIS FILE\'S ALONE - shell_argv will build apk add -u',
	type(argvBuilder.apk([ 'add', '-u' ])), 'array');

let emptyList = apk.add([], null);

check('an empty list is refused', isRefusal(emptyList), true);
says('and says a package list is a non-empty array', reasonOf(emptyList), /a package list is a non-empty array/);

let notAList = apk.add('bm-agent', null);

check('so is a list that is not a list', isRefusal(notAList), true);
says('by the same sentence, which quotes what it was given instead',
	reasonOf(notAList), /not "bm-agent"/);

let notAString = apk.add([ 1 ], null);

check('and a non-string inside one', isRefusal(notAString), true);
says('named as the item it was', reasonOf(notAString), /1 is not a package name/);

// §4.19's ITEM as specified, pinned so that widening it is a deliberate act.
// It was NOT widened at T38 - `addFiles` below is the second door instead
// (D142) - and this pin is what says so: if a later reader "simplifies" the
// two validators into one, this assertion is what refuses.
let absolute = apk.add([ '/etc/bm/packages/previous/bm-agent.apk' ], { allowUntrusted: true });

check('AN ABSOLUTE PATH IS STILL REFUSED BY add(), which is the door for package NAMES',
	isRefusal(absolute), true);
says('and the refusal says no absolute path can be a package name',
	reasonOf(absolute), /which no option and no absolute path can be/);
check('still nothing reached a shell', length(seen), 0);

says('and the refusal names what a package name is',
	log.find(/apk\.add refused/), /is not a package name/);

// ------------------------------------------------------------ addFiles
//
// THE SECOND DOOR (D142, T38), for the operand kind `add` refuses. Every
// `apk add` this tree performs passes archive PATHS - the update controller's
// downloads and `rollback`'s `/etc/bm/packages/previous/*` - and until T38
// there was no door they could go through: `ITEM` refused a leading `/`, and
// widening it would have left one validator answering for two operand kinds
// and nothing in the file saying a package name is not a path.

forget();
answers = [ { code: 0, out: 'OK: 4 MiB in 42 packages' + chr(10) } ];

let addedFiles = apk.addFiles([ '/tmp/bm-update.aB3xY9/bm-agent_2.6.0-r1.apk' ], null);

check('addFiles installs an archive by path, and the envelope carries the exit CODE - there is no ok key here, which is the shape every apk door answers with',
	addedFiles.code, 0);
check('and it ran exactly one apk', length(seen), 1);

let filesArgv = argvOf(seen[0]);

check('the verb is add', filesArgv[1], 'add');
check('--allow-untrusted is always sent, because an archive on disk carries no index signature',
	filesArgv[2], '--allow-untrusted');
check('and there is no --force-reinstall, which would mean nothing for a named file',
	index(filesArgv, '--force-reinstall'), -1);
check('the path is the operand', filesArgv[3], '/tmp/bm-update.aB3xY9/bm-agent_2.6.0-r1.apk');
check('and nothing else is', length(filesArgv), 4);

forget();
answers = [ { code: 0, out: 'OK: 8 MiB in 43 packages' + chr(10) } ];

let manyFiles = apk.addFiles([ '/etc/bm/packages/previous/a.apk', '/etc/bm/packages/previous/b.apk' ], null);

check('a whole set goes in ONE command, so apk resolves them against each other',
	length(seen), 1);
check('with both operands', length(argvOf(seen[0])), 5);
check('and the answer is the envelope every other door here answers with - code, out, lockedRetry, optionRejected, and no ok',
	manyFiles.ok, null);
check('optionRejected is always false, because this door sends no option to reject',
	manyFiles.optionRejected, false);

// Rollback exclusions join the install transaction, never a prior removal.
forget();
answers = [ { code: 0, out: 'OK' } ];
let replacing = apk.addFiles([ '/etc/bm/packages/previous/bm-agent-2.4.1-r1.apk' ], { remove: [ 'bm-ui', 'bm-native' ] });
check('rollback replacements use one solver transaction', length(seen), 1);
check('the solver receives both exclusions beside the archive',
	join(' ', argvOf(seen[0])),
	'apk add --allow-untrusted /etc/bm/packages/previous/bm-agent-2.4.1-r1.apk !bm-ui !bm-native');
check('replacement success is reported', replacing.code, 0);
forget();
for (let remove in [ 'bm-ui', [ '--upgrade' ], [ '!bm-ui' ], [ '/etc/shadow' ], [ 'bm-ui;reboot' ], [ 7 ], [ 'bm-ui>=3' ] ])
	check('invalid replacement operands are refused before any process',
		isRefusal(apk.addFiles([ '/tmp/a.apk' ], { remove: remove })), true);
check('invalid replacement operands never ran', length(seen), 0);

// The refusals. Each one is a shape that must never become an argv.
forget();

check('an option-shaped word is refused - it cannot follow the required slash',
	isRefusal(apk.addFiles([ '--force-refresh' ], null)), true);
check('a relative path is refused', isRefusal(apk.addFiles([ 'previous/a.apk' ], null)), true);
check('a package name is refused - this door is not the other one',
	isRefusal(apk.addFiles([ 'bm-agent' ], null)), true);
check('a path that is not an archive is refused',
	isRefusal(apk.addFiles([ '/etc/shadow' ], null)), true);
check('and one that only looks like an archive is too',
	isRefusal(apk.addFiles([ '/tmp/x.apk.sh' ], null)), true);

let walksOut = apk.addFiles([ '/etc/bm/packages/previous/../../../tmp/evil.apk' ], null);

check('A TRAVERSAL IS REFUSED, and it is the one the pattern alone cannot catch - a dot is legal inside an archive name and POSIX ERE has no negative lookahead',
	isRefusal(walksOut), true);
says('by its own sentence, so the log says which rule refused it',
	reasonOf(walksOut), /walks out of the directory it names/);

check('an empty list is refused', isRefusal(apk.addFiles([], null)), true);
says('and says an archive list is a non-empty array of paths',
	reasonOf(apk.addFiles([], null)), /an archive list is a non-empty array of paths/);
check('a non-string inside one is refused', isRefusal(apk.addFiles([ 7 ], null)), true);

check('AND NOT ONE OF THEM REACHED A SHELL', length(seen), 0);
says('the log line names the door that refused, not the sibling',
	log.find(/apk\.addFiles refused: .*is not a path/), /is not a path to an archive/);

// ------------------------------------------------------------- freeKb

// `df -k /overlay` as BusyBox prints it.
const DF_OVERLAY = 'Filesystem           1K-blocks      Used Available Use% Mounted on\n' +
	'/dev/root                 8192      4096      4096  50% /overlay\n';

forget();
ticks = 1000;
answers = [ { code: 0, out: DF_OVERLAY } ];

check('freeKb reads the Available column', apk.freeKb(null), 4096);
check('one df ran', length(seen), 1);
// The mount, not the order: `/` is refused by the builder (pinned below), so
// reversing MOUNTS would leave `/overlay` in `seen[0]` anyway and this
// assertion could not tell. Labelled for what it actually proves.
check('and it was /overlay that was asked', argvOf(seen[0])[2], '/overlay');
check('with -k, so the number is KiB', argvOf(seen[0])[1], '-k');

forget();
ticks = 30000;

check('inside 60 s the same number comes back', apk.freeKb(null), 4096);
check('AND NO df RAN AT ALL', length(seen), 0);

forget();
answers = [ { code: 0, out: 'Filesystem           1K-blocks      Used Available Use% Mounted on\n' +
	'/dev/root                 8192      4096      8192  50% /overlay\n' } ];

check('fresh:true re-reads instead', apk.freeKb({ fresh: true }), 8192);
check('which costs one df', length(seen), 1);

forget();
ticks = 30000 + 60001;
answers = [ { code: 0, out: 'Filesystem           1K-blocks      Used Available Use% Mounted on\n' +
	'/dev/root                 8192      4096      1024  50% /overlay\n' } ];

check('and past 60 s it re-reads on its own', apk.freeKb(null), 1024);
check('one df again', length(seen), 1);

// The two shapes of `df` output that a column counted from the right gets
// wrong or right. `facts.uc:466-491` survives the first and not the second.
forget();
ticks = ticks + 60001;
answers = [ { code: 0, out: 'Filesystem           1K-blocks      Used Available Use% Mounted on\n' +
	'/dev/mapper/a-really-long-device-name\n' +
	'                          8192      4096      2048  50% /overlay\n' } ];

check('a wrapped device name shifts the row, and the row is read anyway',
	apk.freeKb({ fresh: true }), 2048);

forget();
answers = [ { code: 0, out: 'Filesystem           1K-blocks      Used Available Use% Mounted on\n' +
	'/dev/sda1                 8192      4096       512  50% /mnt/usb disk\n' } ];

check('A MOUNT POINT WITH A SPACE IN IT IS STILL READ AS SPACE, NOT AS Use%',
	apk.freeKb({ fresh: true }), 512);

// `openwrt/main/probe/command.ts:292-306` keeps the LAST usable data row, and every other fixture
// in this file has exactly one - so the rule itself was unasserted. `df` with
// two mounts under one `-k` call is what distinguishes first from last.
forget();
answers = [ { code: 0, out: 'Filesystem           1K-blocks      Used Available Use% Mounted on\n' +
	'/dev/root                 8192      4096       111  50% /overlay\n' +
	'/dev/loop0                8192      4096       222  50% /overlay\n' } ];

check('THE LAST DATA ROW WINS, not the first', apk.freeKb({ fresh: true }), 222);

// `facts.uc:436`'s `df -k /overlay 2>/dev/null || df -k /` is the fallback
// §4.19 asks for, AND BOTH HALVES NOW WORK. They did not used to: `shell_argv`
// had one `PATH` shape for every path argument - a slash followed by AT LEAST
// ONE more character, which is right for a download destination and for a file
// `usign` verifies and wrong for the one argument that may legitimately be the
// root - so `df('/')` was refused and `apk_space.uc`'s `MOUNTS` loop asked for
// a mount whose argv no builder would make. A router with no `/overlay` then
// read null where the TypeScript side reads the root. Reported with T26,
// written into both files rather than worked around, and fixed in T30's second
// refutation round by giving `df` its own `MOUNT` shape. The assertions below
// are the ones the old comment said would red on the day it was widened.
check('the /overlay mount builds an argv', type(argvBuilder.df('/overlay')), 'array');

let rootMount = argvBuilder.df('/');

check('AND SO DOES THE BARE ROOT - a mount point is the one path argument that may be "/"',
	type(rootMount), 'array');
check('rendered as the df argv a shell would run - three words', length(rootMount), 3);
check('with the root as its last word', rootMount[2], '/');
check('while a download destination still may NOT be the root - PATH is untouched',
	isRefusal(argvBuilder.fetch('/usr/bin/wget', 'https://example.invalid/x', '/')), true);
says('and it says so with the shape a destination has',
	reasonOf(argvBuilder.fetch('/usr/bin/wget', 'https://example.invalid/x', '/')), /^bad-argument$/);

forget();
answers = [
	{ code: 1, out: 'df: /overlay: No such file or directory
' },
	{ code: 0, out: 'Filesystem           1K-blocks      Used Available Use% Mounted on
' +
		'/dev/root                16384      4096      3072  25% /
' }
];

// THE WHOLE POINT OF THE FIX, in one assertion: a router with no `/overlay`
// now reads the root instead of answering null.
check('a router with no /overlay falls back to / and reads its Available column',
	apk.freeKb({ fresh: true }), 3072);
check('and both df calls were spawned, in that order', length(seen), 2);

// A FAILURE IS NOT REMEMBERED FOR A MINUTE. The cache is walked past its
// window first, so what the two calls below distinguish is not "stale" from
// "fresh" but "the failed read stamped the cache" from "it did not": a
// `freeKb` that re-dated its cache on the way out would answer the LAST GOOD
// number (512, from the spaced-mount row above) to the second call instead of
// running a df at all.
forget();
ticks = ticks + 60001;
// TWO failing answers, not one: since `df('/')` became buildable both mounts
// are asked, and "no df answered" now means both of them said nothing.
answers = [ { code: 1, out: 'df: /overlay: No such file or directory\n' },
	{ code: 1, out: 'df: /: No such file or directory\n' } ];

check('a df that answered nothing is null', apk.freeKb(null), null);
check('having run both dfs before giving up', length(seen), 2);

forget();
answers = [ { code: 0, out: DF_OVERLAY } ];

check('and the failure was not cached - the very next call asks again', apk.freeKb(null), 4096);
check('which cost one df', length(seen), 1);

// A CLOCK THAT WILL NOT READ DISABLES THE CACHE. `bm.lib.clock.millis()`
// answers 0 when `clock(true)` fails (`bm/lib/clock.uc:60-70`), and `0 - 0` is inside
// every window - so without `apk_space.uc`'s `cachedAt > 0` test the first
// reading of a process would be served for the life of that process, and that
// number is what gates whether an install may start. Last in this block
// because everything after it runs with the cache disabled.
forget();
ticks = 0;
answers = [
	{ code: 0, out: DF_OVERLAY },
	{ code: 0, out: 'Filesystem           1K-blocks      Used Available Use% Mounted on\n' +
		'/dev/root                 8192      4096      1024  50% /overlay\n' }
];

check('with a dead clock the first reading is still answered', apk.freeKb(null), 4096);
check('AND THE NEXT CALL RE-READS rather than serving it for the life of the process',
	apk.freeKb(null), 1024);
check('which cost two dfs, not one', length(seen), 2);

// ------------------------------------------------------------- attach

check('a waiter that is not an object is refused', apk.attach(null), false);
check('and one without a wait() function is too', apk.attach({ wait: 3000 }), false);

forget();
answers = [
	{ code: 1, out: 'ERROR: Unable to lock database\n' },
	{ code: 0, out: '' }
];
apk.add([ 'bm-agent' ], null);

check('AND A REFUSED ATTACH CHANGED NOTHING - the waiter injected above still runs',
	length(waits), 1);

// ------------------------------------------------- the runner's own honesty

forget();
answers = [ { code: 0, out: 'x86_64\n' } ];
check('apk architecture reads the exact package identifier', apk.architecture(), 'x86_64');
check('architecture argv is fixed', sprintf('%J', argvBuilder.apkArchitecture()), '[ "apk", "--print-arch" ]');
answers = [ { code: 1, out: 'x86_64\n' }, { code: 0, out: 'x86_64\nextra' }, { code: 0, out: '' } ];
check('a failed architecture read is unknown', apk.architecture(), null);
check('a multiline architecture read is unknown', apk.architecture(), null);
check('an empty architecture read is unknown', apk.architecture(), null);

// Every assertion above was measured against an answer this file queued. An
// unqueued call used to get a free `{code:0}` from `nextAnswer`, which is what
// let a `while (still locked)` retry loop run forty times and still print
// `bm-probe-ok`: the loop simply ate free successes until one was not a lock.
// Counted, and refused here rather than at the call site, so a case that
// starves reds on its own assertion first and on this one afterwards.
check('NO ANSWER IN THIS FILE WAS INVENTED BY THE RUNNER', starved, 0);

report();
