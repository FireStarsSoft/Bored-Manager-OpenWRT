// `bm/agent/view/ubus.uc`, served for real - `bm.api.ubus.serve('bm.agent',
// table())` on the fake bus, then every method called through
// `bm.api.ubus.call`, the way `luci-app-bm` and `bmctl`'s old ubus road both
// reach this object. Section 7 of the T42 spec, WP-A5.
//
// WHY GOING THROUGH THE REAL BUS NEVER TOUCHES THE DEFERRED ROAD, and this is
// worth saying before the fixtures below look thin for it: `packages/ci/
// fakes/ubus.uc`'s `doCall` (~line 430) hands a published method's handler a
// bare `{args, info}` - NOT the ubus.request RESOURCE a real router hands one,
// which is where `.defer()`/`.reply()` live (`bm/api/ubus.uc`'s own header,
// point 2). So `bm.agent.ctl.router`'s `deferrable(request)` reads false for
// every call this file makes, whatever kind the method is, and every `done`/
// `done2` verb below completes on the inline road through `directCaller()`.
// Proving the deferred road itself - the marker, the reply-once latch, a
// controller that raises reaching it - is `packages/ci/probes/agent/
// ctl_router.uc`'s job, against a hand-built request that carries `raw.defer`/
// `raw.reply`. What THIS file proves is the one thing that road cannot: that
// the CONTRACT survives the trip - the same 2.5.0 keys, for the same fixture,
// through the new router instead of `bm/agent.uc`'s old `method(args, fn)`.
//
// THE FIXTURES BELOW ARE `packages/ci/probes/contract/baseline_2_5_0.uc`'s
// OWN, for the bm.agent methods that probe already recorded - same seeds,
// same arguments, in the same order - so the two probes assert on the SAME
// router rather than two that happen to share a name. That file's header is
// required reading for why several of them stop at a refusal:
// `bm.snapshot.take()` can never succeed against the fake fs, `bm.guard.arm()`
// dies at that same step, and `bm.update`'s network half never runs a real
// fetch. Nothing here repeats that reasoning a second time. `bm.api.fs`/
// `bm.api.uci` need no `attach()` here for the same reason that file needs
// none: both import their C module by name at their own top
// (`bm/api/fs.uc:83`, `bm/api/uci_cursor.uc`), which `packages/ci/fakes/` is
// already standing behind on ucode's search path. `bm.api.ubus` gets an
// explicit `attach`/`connect` anyway, because THIS file is the one that asks
// it to `serve()` and `call()` for real.

import { table as agentTable, verbs } from 'bm.agent.view.ubus';
import { methods as GENERATED } from 'bm.agent.view.methods_gen';
import { RELEASE } from 'bm.version';

import * as apiUbus from 'bm.api.ubus';
import * as log from 'bm.lib.log';

import { mkdir, seed, setPopen } from 'fs';
import { cursor } from 'uci';
import * as fakeBus from 'ubus';

import { write as writeAgentState } from 'bm.api.state';

import { check, says, recordReply, report } from 'probe';

log.capture();

check('the fake bus attaches to api/ubus', apiUbus.attach({ ubus: fakeBus }), true);
check('and connects', apiUbus.connect(2), true);

let served = apiUbus.serve('bm.agent', agentTable());

check('the generated table publishes onto the bus', (served !== null), true);

// -------------------------------------------------------------- the contract

let expectedVerbs = sort(keys(GENERATED));

check('verbs() carries every method the generated contract does, and no more',
	join(',', verbs()), join(',', expectedVerbs));

/**
 * Call one method the way `luci-app-bm` and a ubus client both do, over the
 * real bus - never the bare handler. Records the ANSWER (`full.data`), not
 * the ubus envelope, so `recordReply`'s output is directly comparable with
 * `contract/baseline_2_5_0.uc`'s own `replies-2.5.0.json`.
 */
function callAgent(name, args) {
	let full = apiUbus.call('bm.agent', name, args, { timeoutSec: 2 });

	check('bm.agent ' + name + ' is answered over the bus', full.ok, true);

	let reply = (type(full) == 'object' && full.ok === true && type(full.data) == 'object')
		? full.data
		: {};

	check('and ' + name + ' never answers internal:true on this fixture',
		reply.internal === true, false);

	recordReply('bm.agent.' + name, reply);

	return reply;
}

let uci = cursor();

seed('/proc/self/status', 'VmRSS:\t4096 kB\n');

seed('/usr/share/bm/features/bm-wanbind.json',
	'{"name":"bm-wanbind","version":"1.4.0","ubus":"bm.wanbind","provides":["binding"]}');
seed('/usr/share/bm/features/bm-pppoe-pool.json',
	'{"name":"bm-pppoe-pool","version":"1.3.0","ubus":"bm.pppoe","provides":["pppoe"]}');

// ---------------------------------------------------------------- info/stats

let info = callAgent('info', {});

check('info answers this build', info.name, 'bm-agent');
check('with a router that has never been stamped', info.dataSchema, null);
check('and what else is installed', length(info.features), 2);

callAgent('stats', {});

// -------------------------------------------------------------------- tune

seed('/proc/sys/net/netfilter/nf_conntrack_max', '65536\n');
seed('/proc/sys/net/netfilter/nf_conntrack_count', '1234\n');
seed('/proc/sys/net/ipv4/neigh/default/gc_thresh1', '128\n');
seed('/proc/sys/net/ipv4/neigh/default/gc_thresh2', '512\n');
seed('/proc/sys/net/ipv4/neigh/default/gc_thresh3', '1024\n');

uci.set('firewall', 'fwdefaults', 'defaults');
uci.commit('firewall');

let got = callAgent('tune_get', {});

check('tune_get reads the seeded kernel', got.values.conntrack_max, 65536);

let set = callAgent('tune_set', {
	conntrack_max: 262144, gc_thresh1: 2048, gc_thresh2: 4096, gc_thresh3: 16384,
	flow_offload: true
});

check('tune_set applies an in-bounds request', set.ok, true);

let tuneRefused = callAgent('tune_set', {
	conntrack_max: 1024, gc_thresh1: 2048, gc_thresh2: 4096, gc_thresh3: 16384,
	flow_offload: false
});

check('tune_set refuses a value below the floor', tuneRefused.ok, false);

// -------------------------------------------------------------- config_*

const SNAP_DIR = '/etc/bm/snapshots';
const SNAP_ID = 'probe-snap';

// A REAL directory, not a bare file at the snapshot's own path: the fake fs
// tracks directories in a map of their own (`packages/ci/fakes/fs.uc`'s
// `dirs`), populated only by `mkdir()` - `seed()` only ever writes `files`,
// so a bare `seed(path, '')` here would make `list()`'s own `isDir(path)`
// read this entry as a FILE and skip it, exactly the shape
// `packages/ci/probes/agent/ctl_snapshot.uc`'s `plant()` helper builds
// (`mkdir(DIR)`, `mkdir(path)`, `mkdir(path + '/uci')`, then the files).
mkdir(SNAP_DIR, 0o700);
mkdir(SNAP_DIR + '/' + SNAP_ID, 0o700);
mkdir(SNAP_DIR + '/' + SNAP_ID + '/uci', 0o700);
seed(SNAP_DIR + '/' + SNAP_ID + '/meta.json',
	'{"id":"probe-snap","at":1700000000,"reason":"probe","release":"2.5.0","schema":3,"packages":["network"],"baseline":false}');
seed(SNAP_DIR + '/' + SNAP_ID + '/uci/network.uci',
	"package network\n\nconfig interface 'lan'\n\toption proto 'static'\n\toption ipaddr '192.0.2.1'\n");

setPopen("package network\n\nconfig interface 'lan'\n\toption proto 'static'\n\toption ipaddr '192.0.2.99'\n");

let list = callAgent('config_list', {});

check('config_list answers the snapshot this fixture planted', length(list.snapshots), 1);

let shown = callAgent('config_show', { id: SNAP_ID });

check('config_show reads it', shown.id, SNAP_ID);

let missingShow = callAgent('config_show', { id: 'nope' });

says('config_show refuses one that is not there', missingShow.reason, /no snapshot called nope/);

callAgent('config_diff', { id: SNAP_ID });
callAgent('config_diff', { id: 'nope' });

let exported = callAgent('config_export', { id: SNAP_ID });

check('config_export answers the bundle text', exported.ok, true);

let missingExport = callAgent('config_export', { id: 'nope' });

check('and refuses one that is not there', missingExport.ok, false);

callAgent('config_restore', { id: SNAP_ID, dry_run: true });
callAgent('config_restore', { id: 'nope', dry_run: true });

setPopen();

callAgent('config_restore', { id: SNAP_ID, dry_run: false });
callAgent('config_delete', { id: 'nope' });
callAgent('config_delete', { id: SNAP_ID });
callAgent('config_snapshot', { reason: 'probe' });

// ------------------------------------------------------------------ guard_*

callAgent('guard_status', {});
callAgent('guard_arm', { timeout: 5, reason: 'probe' });
callAgent('guard_arm', { timeout: 120, reason: 'probe' });
callAgent('guard_confirm', {});
callAgent('guard_cancel', {});

writeAgentState('guard', { snapshot: SNAP_ID, reason: 'probe', armedAt: 1700000000, deadline: 1700000600 });

let armed = callAgent('guard_status', {});

check('guard_status reads an armed guard planted directly', armed.armed, true);

callAgent('guard_arm', { timeout: 120, reason: 'probe' });

writeAgentState('guard', { snapshot: SNAP_ID, reason: 'probe', armedAt: 1700000000, deadline: 1700000600 });
callAgent('guard_confirm', {});

writeAgentState('guard', { snapshot: SNAP_ID, reason: 'probe', armedAt: 1700000000, deadline: 1700000600 });
callAgent('guard_cancel', {});

// -------------------------------------------------------------------- update

callAgent('update_check', {});

uci.set('bm_agent', 'main', 'agent');
uci.set('bm_agent', 'main', 'update_url', 'https://updates.invalid/bm-packages.json');
setPopen('/tmp/bm-update.abcdef');

callAgent('update_check', {});

setPopen();

// `guard` IS A STRING FROM apiVersion 4, and the word is not a nicety here:
// ubus checks a call against the method's argument template before any
// handler runs, so a bool sent where the template says string has the WHOLE
// call refused (`ucode-src/lib/ubus.c` builds that policy). That is the
// compatibility edge R5 draws - module 3.7.0 is the floor for packages
// 3.0.0 - and it is why `bm/agent/view/ubus.uc updateGuard`'s bool road
// serves `bmctl`, which calls the controller in process, and not the bus.
callAgent('update_apply', { dry_run: false, guard: 'arm', timeout: 0 });
callAgent('update_rollback', { guard: 'arm', timeout: 0 });

let status = callAgent('update_status', {});

// O85: no update.json has ever been written on this router, so the four
// keys 2.5.0 always answered are still exactly `bm/agent.uc:163-166`'s
// placeholder - `at:0`, `from`/`to` the running RELEASE, `packages:[]` -
// riding alongside whatever `state`/`step`/`apkRunning` the new shape adds.
check('update_status with no record ever written keeps the 2.5.0 placeholder',
	sprintf('%d|%s|%s|%J', status.at, status.from, status.to, status.packages),
	sprintf('%d|%s|%s|%J', 0, RELEASE, RELEASE, []));
check('and still carries the new state/step/apkRunning keys',
	(exists(status, 'state') && exists(status, 'step') && exists(status, 'apkRunning')), true);

// `requirements` and `install_packages` were called here until 3.0.0 and are
// gone from the bus with them (T84, D3). Nothing replaced these calls: the
// answers they recorded into `packages/ci/fixtures/replies-agent.json` are
// answers no caller can ask for any more, and `readiness` below records the
// verb that answers the first question now. `install.group`, which was the
// second one's controller, is still reached from `bmctl install-group` and is
// proven in `packages/ci/probes/cli/bmctl.uc`.

// --------------------------------------------------------------------- capacity

callAgent('capacity', { refresh: false });

// ======================================================================
// the nine methods T40-T42 add - reload, contract, readiness, the install
// job pair, dashboard, devices, interfaces, selftest - each proven only
// far enough to show the router routed it to the right controller and the
// contract's keys came back; the controllers' own business logic is every
// OTHER probe's job (`ctl_info.uc`, `ctl_readiness.uc`, `ctl_install.uc`,
// `ctl_metrics.uc`, `ctl_selftest.uc`).
// ======================================================================

let reloaded = callAgent('reload', {});

check('reload answers ok', reloaded.ok, true);
check('with the four keys §5.2 promises',
	(exists(reloaded, 'enabled') && exists(reloaded, 'updateUrl') &&
		exists(reloaded, 'native') && exists(reloaded, 'audit')), true);

seed('/usr/share/bm/contract/bm.agent.json', '{"object":"bm.agent"}');

let found = callAgent('contract', { object: 'bm.agent' });

check('contract answers the object this router carries one for', type(found), 'object');

let notCarried = callAgent('contract', { object: 'bm.nonexistent' });

says('and refuses one it does not, naming which',
	notCarried.reason, /this router carries no contract for bm\.nonexistent/);
check('carrying the object back', notCarried.object, 'bm.nonexistent');

let readiness = callAgent('readiness', {});

check('readiness answers the full verdict', readiness.ok, true);

let installJob = callAgent('install_package', { name: 'no-such-package' });

says('install_package refuses an unknown name, and says it is unknown',
	installJob.reason, /unknown package/);

let installState = callAgent('install_status', { job: '' });

check('install_status with no job named answers the ring', installState.ok, true);

let dash = callAgent('dashboard', { watch: false });

check('dashboard with no watch answers from the (empty) ring rather than sampling',
	dash.sampling, false);

let devices = callAgent('devices', {});

check('devices answers a table shape', exists(devices, 'devices'), true);

let interfaces = callAgent('interfaces', {});

check('interfaces answers a table shape too', exists(interfaces, 'interfaces'), true);

let self = callAgent('selftest', {});

check('selftest answers ok without ever writing anything', self.ok, true);
check('under the reply budget', self.bytes < 65536, true);

// ============================================================= the fixture

printf('bm-fixture replies-agent %J\n', recordReply(null));

report();
