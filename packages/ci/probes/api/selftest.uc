// The api-layer selftest, driven: every read `bm.lib.selftest_list` names, made
// against the shared fakes, with one assertion that matters more than all the
// others - NOTHING WROTE. §11's T29.
//
// WHAT THIS IS FOR. T42 puts this list behind `bm.agent selftest` and a router
// runs it. A selftest that changes the router it was asked to describe is worse
// than no selftest, and "we only put reads in the list" is a promise nobody can
// check by reading a list of sixty-odd entries. So the promise is mechanical
// here: the whole list is driven with the recorder fakes attached, and then the
// recorders are asked whether anything moved. `packages/ci/fakes/fs.uc:182`
// counts writes, `packages/ci/fakes/uci.uc:622` counts commits and `:659`
// counts reverts, and `packages/ci/fakes/shell.uc:285` and `:294` hand back
// every argv the two shell doors were asked for. Those four are the verdict.
//
// WHAT IT IS NOT EVIDENCE FOR, and the list is short because the probe is:
//   - that any read ANSWERS anything useful. Under a fake with no seed, most
//     of these answer null or a refusal shape, and that is recorded rather than
//     failed. What a read answers on a router is `docs/runbook.md`'s paste-back
//     checklist, not this file;
//   - that the list is COMPLETE. Nothing here says the sixty-odd reads are the
//     right sixty-odd. `packages/ci/fixtures/api-coverage.json` is the table about
//     coverage, and it is a different artifact with different limits;
//   - that a read is a read ON A ROUTER. The fakes are what refuse to move; a
//     function that writes through a door this probe did not attach would go
//     unseen. The doors attached below are every door the api layer has, which
//     is the whole of the argument, and it is an argument rather than a proof.
//
// THE TWO REFUSALS BEFORE ANY CALL. ucode resolves a name when it compiles the
// function that mentions it, and neither this probe nor T42's controller
// MENTIONS the names in the list - they look them up in a table. So a typo in
// `selftest_list.uc` compiles clean in both readers and raises on a router,
// which is precisely the defect class that put two unresolvable calls into
// 2.5.0. This file refuses an entry whose module is not in `MODULES`, and one
// whose `fn` is not a function on that module, BEFORE it calls anything - so
// the list is checked against the layer even on a run where every read answers
// null.

import { READS } from 'bm.lib.selftest_list';

// How many `capture()` calls the read list makes, and what each argv has to
// look like. Both are asserted rather than assumed - see the block at the foot
// of this file. The count is measured, not chosen: change the list and this
// number changes with it, which is the point of asserting it at all.
const CAPTURES_EXPECTED = 6;

// A capture is a READ, and these are the six the list makes - measured by
// printing them, not guessed: `id -u`, `nft list tables inet`,
// `apk list --installed <pkg>`, `df -k /overlay`, `df -k /` and
// `/sbin/logread -l <n> -e <pattern>`. Anything else is a write that slipped
// into a read list, and the loop below names it before the count refuses.
//
// `df -k /` is on this list for the first time as of 2026-09-10: until `df`
// got its own `MOUNT` shape in `api/shell_argv`, the root fallback could not be
// rendered at all, so `api/apk.freeKb` never asked for it. Six, not five, is
// that fix showing up where it should.
const CAPTURE_SHAPE = /'(id'|nft'|apk'|df'|\/sbin\/logread')/;

import * as apiApk from 'bm.api.apk';
import * as apiBmTree from 'bm.api.bm_tree';
import * as apiBoard from 'bm.api.board';
import * as apiDnsmasq from 'bm.api.dnsmasq';
import * as apiFast from 'bm.api.fast';
import * as apiFirewall from 'bm.api.firewall';
import * as apiFs from 'bm.api.fs';
import * as apiGuard from 'bm.api.guard';
import * as apiLogread from 'bm.api.logread';
import * as apiNetifd from 'bm.api.netifd';
import * as apiProc from 'bm.api.proc';
import * as apiProcd from 'bm.api.procd';
import * as apiRtnl from 'bm.api.rtnl';
import * as apiState from 'bm.api.state';
import * as apiSysctl from 'bm.api.sysctl';
import * as apiSysfs from 'bm.api.sysfs';
import * as apiLoop from 'bm.api.loop';
import * as apiShell from 'bm.api.shell';
import * as apiUbus from 'bm.api.ubus';
import * as apiUci from 'bm.api.uci';

import * as disk from 'fs';
import * as fakeUci from 'uci';
import * as fakeShell from 'shell';
import * as fakeRtnl from 'rtnl';
import * as fakeBus from 'ubus';
import * as fakeLoop from 'uloop';

import { check, says, report } from 'probe';

// The `api name -> module` table. A STATIC table, and it has to be: §1.2 has no
// computed import, `scripts/check-packages.mjs` follows only literal specifiers,
// and T42's controller carries a table of exactly this shape for the same
// reason. Two tables, one list.
const MODULES = {
	'bm.api.apk': apiApk,
	'bm.api.bm_tree': apiBmTree,
	'bm.api.board': apiBoard,
	'bm.api.dnsmasq': apiDnsmasq,
	'bm.api.fast': apiFast,
	'bm.api.firewall': apiFirewall,
	'bm.api.fs': apiFs,
	'bm.api.guard': apiGuard,
	'bm.api.logread': apiLogread,
	'bm.api.netifd': apiNetifd,
	'bm.api.proc': apiProc,
	'bm.api.procd': apiProcd,
	'bm.api.rtnl': apiRtnl,
	'bm.api.state': apiState,
	'bm.api.sysctl': apiSysctl,
	'bm.api.sysfs': apiSysfs,
	'bm.api.uci': apiUci
};

// ------------------------------------------------------------------ the doors
//
// Every door the api layer takes its OS contact through, handed the shared
// fake. A door left unattached would let a read reach the real thing under
// `check-ucode.sh`, which is a probe that touches the machine it runs on.

check('the filesystem door takes the fake', apiFs.attach({ fs: disk }), true);
check('the uci door takes the fake', apiUci.attach({ uci: fakeUci }), true);
check('the rtnl door takes the fake', apiRtnl.attach({ rtnl: fakeRtnl }), true);
check('the sysctl door takes the writing filesystem', apiSysctl.attach({ fs: disk }), true);

// `api/proc`, `api/sysfs`, `api/board`, `api/dnsmasq`, `api/firewall`,
// `api/state`, `api/guard`, `api/bm_tree` and `api/logread` have NO `attach` of
// their own - they read through the doors already attached above
// (`packages/ci/probes/api/proc.uc:27` says it in its own words: the store is
// attached to `api/fs`, "which is how api/proc reads"). That is the layering
// working, and it is why nine of the seventeen modules in the table need no
// line here.

// `api/shell.attach` takes the RUNNER itself rather than a `{name: module}`
// object (§4.1's own shape at `bm/api/shell.uc:105-107`: run and capture on the
// object handed in), so it does not read like the five above.
check('the shell door takes the recorder', apiShell.attach(fakeShell), true);
// `api/apk.attach` takes a WAITER, not a runner - it shells out through
// `api/shell` like everything else and injects only the sleep between retries
// (`packages/ci/probes/api-apk.uc:143` wires it the same way).
check('apk takes its waiter', apiApk.attach({ wait: function(ms) { return true; } }), true);

// `netifd` and `procd` take a BUS, and the bus this tree hands them is
// `bm.api.ubus` itself over the ubus fake - `packages/ci/probes/api/netifd.uc:69`
// does exactly this, and `busUsable` is the test both of them apply.
check('the bus module attaches to its own fake', apiUbus.attach({ ubus: fakeBus }), true);
check('and connects', apiUbus.connect(2), true);
check('the loop attaches to the virtual clock', apiLoop.attach({ uloop: fakeLoop }), true);
check('the netifd door takes that bus', apiNetifd.attach({ bus: apiUbus }), true);
check('and procd takes the same one', apiProcd.attach({ bus: apiUbus }), true);

// --------------------------------------------------------------- the refusals

let unknownModule = [];
let notAFunction = [];

for (let entry in READS) {
	let name = entry[0];
	let fn = entry[1];

	if (!exists(MODULES, name)) {
		push(unknownModule, name + '.' + fn);
		continue;
	}

	if (type(MODULES[name][fn]) != 'function')
		push(notAFunction, name + '.' + fn);
}

check('EVERY api NAMED IN THE LIST IS ONE THIS PROBE CAN REACH', length(unknownModule), 0);
says('and the report names any that is not', join(',', unknownModule), /^$/);
check('EVERY FUNCTION NAMED IN THE LIST RESOLVES TO A FUNCTION', length(notAFunction), 0);
says('and the report names any that does not', join(',', notAFunction), /^$/);

// ---------------------------------------------------------------- R8 row 4
//
// `bm.api.procd.running('mwan3')` - added so a selftest run can speak to R8
// row 4's question (`packages/docs/runbook.md`'s hardware paste-back
// checklist): whether a service that may not be installed answers "not
// installed" differently from "installed, not running". Checked directly
// against `READS` rather than against a walked row, so a teeth case that
// deletes the line reds this on its own, before any of the walk's counts move.
let mwan3Asked = false;

for (let entry in READS) {
	if (entry[0] == 'bm.api.procd' && entry[1] == 'running' &&
	    length(entry[2]) == 1 && entry[2][0] == 'mwan3')
		mwan3Asked = true;
}

check('the selftest asks whether mwan3 is running', mwan3Asked, true);

// ------------------------------------------------------------------- the walk

disk.resetCounters();
fakeUci.resetCounters();
fakeShell.resetLog();

let before = sprintf('%J', [ fakeRtnl.kernelRules(), fakeRtnl.kernelRoutes() ]);

let rows = [];
let raised = [];

for (let entry in READS) {
	let name = entry[0];
	let fn = entry[1];
	let args = entry[2];

	if (!exists(MODULES, name) || type(MODULES[name][fn]) != 'function')
		continue;

	let answer = null;
	let ok = true;

	try {
		answer = call(MODULES[name][fn], MODULES[name], null, ...args);
	}
	catch (e) {
		ok = false;
		push(raised, name + '.' + fn + ': ' + e);
	}

	// `type(null)` is null, not the string "null" - a shape field that goes
	// missing for exactly the answers a fake gives most often would make the
	// controller's reply at T42 lose its most common row.
	push(rows, { api: name, function: fn, ok: ok, shape: type(answer) ?? 'null' });
}

check('every entry in the list was driven', length(rows), length(READS));
check('AND NONE OF THEM RAISED - a selftest that dies on a router describes nothing',
	length(raised), 0);
says('the report names any that did', join(' | ', raised), /^$/);

// ------------------------------------------------- the assertion that matters

check('NOTHING WAS WRITTEN TO THE FILESYSTEM', disk.writes(), 0);
// `commitsAll`, not `commits('bm_agent')`. The read list reaches `dhcp`,
// `firewall`, `network`, `bm_wanbind` and `bm_pppoe` as well, so asking about
// one package and reporting it as "nothing was committed" left every other
// package unchecked - found by a T30 critic, and the fake grew the accessor
// this assertion always needed.
check('NOTHING WAS COMMITTED TO uci, ON ANY PACKAGE', fakeUci.commitsAll(), 0);
check('and nothing was reverted either', fakeUci.reverts(), 0);
check('NO COMMAND WAS RUN', length(fakeShell.runsAsked()), 0);
check('THE KERNEL TABLES ARE BYTE FOR BYTE WHAT THEY WERE',
	sprintf('%J', [ fakeRtnl.kernelRules(), fakeRtnl.kernelRoutes() ]), before);

// `capture` IS allowed - a few reads go through a shell - so it is counted and
// NAMED rather than refused.
//
// THIS USED TO BE `length(...) >= 0`, WHICH IS TRUE OF EVERY ARRAY. A T30
// critic called it a tautology dressed as an assertion and was right: the
// helper always answers an array, so the check could not fail, and the sentence
// beside it promised a review of the list that nothing performed. What is
// asserted now is the COUNT and the CONTENT: how many captures the list makes,
// and that every one of them is a read.
check('the shell was asked for exactly the captures the read list needs',
	length(fakeShell.capturesAsked()), CAPTURES_EXPECTED);

let shellReads = 0;

for (let one in fakeShell.capturesAsked()) {
	if (match(sprintf('%J', one.argv), CAPTURE_SHAPE))
		shellReads++;
	else
		says('a capture the read list does not account for', sprintf('%J', one.argv), CAPTURE_SHAPE);
}

check('and every one of them is one of the six reads named above', shellReads, CAPTURES_EXPECTED);

// ------------------------------------------------------------------ the shape

let byApi = {};

for (let row in rows)
	byApi[row.api] = (byApi[row.api] ?? 0) + 1;

check('the list covers every api this probe wired', length(keys(byApi)), length(keys(MODULES)));
check('and every row carries the four fields the controller will emit',
	(length(keys(rows[0])) == 4), true);
says('with the shape recorded as a type name', rows[0].shape, /^[a-z]+$/);

// §11's T29 caps the output at 64 KB. Measured rather than assumed, because the
// controller at T42 answers this over ubus and a reply that will not fit is a
// verb nobody can call.
let payload = sprintf('%J', rows);

check('THE WHOLE REPORT FITS THE 64 KB THE VERB WILL HAVE', (length(payload) < 65536), true);

report();
