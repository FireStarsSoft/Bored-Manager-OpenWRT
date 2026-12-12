// `bm/agent/ctl/selftest.uc` against the same seventeen fakes
// `packages/ci/probes/api/selftest.uc` wires T29's read list to - modelled on
// that file rather than reinventing the doors, because the whole point of
// putting the list behind a controller is that a router and this probe walk
// the SAME `bm.lib.selftest_list.READS`, the SAME way, through the SAME
// `MODULES` shape. What is asserted here that the api-layer probe does not is
// the CONTROLLER's own envelope around that walk: the four-key row shape, the
// byte ceiling, the truncation road, and `subscriber`, which the api probe has
// no reason to know about at all.
//
// NO WRITER REACHES THIS FILE EITHER, and the assertion is the same
// mechanical one `packages/ci/probes/api/selftest.uc` makes: the whole list is
// driven with the recorder fakes attached, and then they are asked whether
// anything moved. A selftest that changes the router it was asked to describe
// is worse than no selftest.

import { run } from 'bm.agent.ctl.selftest';
import { READS } from 'bm.lib.selftest_list';
import { rejoin as storeRejoin } from 'bm.agent.ctl.iface_store';

// ONLY THE DOORS THIS PROBE CALLS `attach()` ON. `api/proc`, `api/sysfs`,
// `api/board`, `api/dnsmasq`, `api/firewall`, `api/state`, `api/guard`,
// `api/bm_tree`, `api/logread` and `api/fast` have no `attach` of their own -
// they read through the doors below, or fail soft with no attach at all - and
// `bm/agent/ctl/selftest.uc` already imports every one of the seventeen
// directly, so this file does not have to import a module twice just to leave
// it untouched.
import * as apiApk from 'bm.api.apk';
import * as apiFs from 'bm.api.fs';
import * as apiLoop from 'bm.api.loop';
import * as apiNetifd from 'bm.api.netifd';
import * as apiProcd from 'bm.api.procd';
import * as apiRtnl from 'bm.api.rtnl';
import * as apiShell from 'bm.api.shell';
import * as apiSysctl from 'bm.api.sysctl';
import * as apiUbus from 'bm.api.ubus';
import * as apiUci from 'bm.api.uci';

import * as disk from 'fs';
import * as fakeUci from 'uci';
import * as fakeShell from 'shell';
import * as fakeRtnl from 'rtnl';
import * as fakeBus from 'ubus';
import * as fakeLoop from 'uloop';

import { check, report } from 'probe';

// ------------------------------------------------------------------ the doors
//
// Byte for byte `packages/ci/probes/api/selftest.uc`'s own wiring block: every
// door the api layer takes its OS contact through, handed the shared fake. A
// door left unattached would let a read reach the real thing under
// `check-ucode.sh`.

check('the filesystem door takes the fake', apiFs.attach({ fs: disk }), true);
check('the uci door takes the fake', apiUci.attach({ uci: fakeUci }), true);
check('the rtnl door takes the fake', apiRtnl.attach({ rtnl: fakeRtnl }), true);
check('the sysctl door takes the writing filesystem', apiSysctl.attach({ fs: disk }), true);
check('the shell door takes the recorder', apiShell.attach(fakeShell), true);
check('apk takes its waiter', apiApk.attach({ wait: function(ms) { return true; } }), true);
check('the bus module attaches to its own fake', apiUbus.attach({ ubus: fakeBus }), true);
check('and connects', apiUbus.connect(2), true);
check('the loop attaches to the virtual clock', apiLoop.attach({ uloop: fakeLoop }), true);
check('the netifd door takes that bus', apiNetifd.attach({ bus: apiUbus }), true);
check('and procd takes the same one', apiProcd.attach({ bus: apiUbus }), true);

// ------------------------------------------------------------------- the walk

disk.resetCounters();
fakeUci.resetCounters();
fakeShell.resetLog();

let before = sprintf('%J', [ fakeRtnl.kernelRules(), fakeRtnl.kernelRoutes() ]);

let answer = run();

check('one row per READS entry', length(answer.reads), length(READS));
check('and count says the same, since nothing here is large enough to truncate', answer.count, length(READS));
check('NOTHING RAISED ON THE FAKES', answer.raised, 0);
check('and nothing is missing either - every name in the list resolves on this table',
	answer.missing, 0);
check('ok is true', answer.ok, true);
check('the reply is not truncated at the real 64 KB ceiling', answer.truncated, false);

// ------------------------------------------------------------- the row shape

check('every row carries exactly the four keys the controller promises',
	join(',', sort(keys(answer.reads[0]))), 'api,function,ok,shape');

let allFour = true;

for (let row in answer.reads) {
	if (length(keys(row)) != 4)
		allFour = false;
}

check('and every row does, not only the first', allFour, true);

// -------------------------------------------------------- nothing was written
//
// The assertion that matters more than all the others: this is a REPORT and
// not a repair. `disk.writes`, `commitsAll`, `reverts` and the shell's own
// asked-for list are the same four the api-layer probe reads its verdict off.

check('NOTHING WAS WRITTEN TO THE FILESYSTEM', disk.writes(), 0);
check('NOTHING WAS COMMITTED TO uci, ON ANY PACKAGE', fakeUci.commitsAll(), 0);
check('and nothing was reverted either', fakeUci.reverts(), 0);
check('NO COMMAND WAS RUN', length(fakeShell.runsAsked()), 0);
check('THE KERNEL TABLES ARE BYTE FOR BYTE WHAT THEY WERE',
	sprintf('%J', [ fakeRtnl.kernelRules(), fakeRtnl.kernelRoutes() ]), before);

// ------------------------------------------------------------------- bytes

check('THE WHOLE REPORT FITS THE 64 KB THIS VERB PROMISES', (answer.bytes < 65536), true);

// --------------------------------------------------------------- subscriber
//
// `bm.agent.ctl.iface_store.rejoin()`, called straight from this file, has to
// answer the exact thing the controller carried under `subscriber` - a fresh
// process where nothing has ever gone through `lost()`/`fold()`/
// `resubscribed()`, so both sides read `{how:null, lost:0, at:0}`.

check('subscriber is the store\'s own rejoin answer, not a copy this controller invented',
	sprintf('%J', answer.subscriber), sprintf('%J', storeRejoin()));
check('and on a fresh process that is "never lost"', answer.subscriber.how, null);

// -------------------------------------------------------------- truncation
//
// FORCED OVER BUDGET THROUGH `opts.budget`, a test seam `run()` carries for
// exactly this - see `bm/agent/ctl/selftest.uc`'s own header for why the real
// read list is nowhere near 64 KB on any router this tree can address today,
// so this is the only way to drive the drop-from-the-end road against real
// rows rather than an invented ones. The router never passes this argument:
// the contract's `selftest` decode is `[]`, so `run()` always sees `opts`
// absent in production and always uses the real 65536.

let squeezed = run({ budget: 300 });

check('a small enough budget actually drops rows off the end',
	(length(squeezed.reads) < length(answer.reads)), true);
check('and says so', squeezed.truncated, true);
check('count still reports how many entries were walked, even though reads is now shorter',
	squeezed.count, answer.count);
check('raised and missing do not change - the cut happens AFTER the walk, not during it',
	squeezed.raised + ':' + squeezed.missing, answer.raised + ':' + answer.missing);
check('subscriber is unaffected by the cut - it was never one of the rows',
	sprintf('%J', squeezed.subscriber), sprintf('%J', answer.subscriber));

report();
