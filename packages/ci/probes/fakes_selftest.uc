// T07 part 2's own teeth: every fake added under `ci/fakes/` this task
// touched, exercised once here so `check-ucode.sh` runs them rather than
// only the code that will one day import them. Nothing under `packages/*/
// files` calls most of these yet - `api/shell`, `api/procd`, `api/dnsmasq`,
// `api/proc` are all still M1 tasks - so this probe is where "does the fake
// itself behave" gets answered until a real caller exists to answer it
// instead. Where a real caller already exists - `bm.api.dnsmasq`,
// `bm.facts`, `bm.pppoe.counters` - the fixture builders are round-tripped
// through it, which is a stronger claim than "this looks like the right
// shape": it is checked against the parser that will actually read it.
//
// `ucode's equality on arrays/objects compares memory addresses, not
// contents (`ucode-src/types.c:2256-2264`) - so every check below on a
// structured value either reads one scalar field out of it or compares
// `sprintf('%J', …)` of both sides, never the value itself.

import { access, chmod, lsdir, mkdir, readfile, rename, rmdir, seed, stat, unlink, writes } from 'fs';
import * as faults from 'fs_faults';
import * as netifd from 'netifd';
import * as ubus from 'ubus';
import * as rtnl from 'rtnl';
import * as rtnlLinks from 'rtnl_links';
import * as uloop from 'uloop';
import * as shell from 'shell';
import * as procd from 'procd';
import * as dnsmasq from 'dnsmasq';
import * as proc from 'proc';
import * as registry from 'registry';
import { cursor } from 'uci';

import * as apiDnsmasq from 'bm.api.dnsmasq';
import { fromEvent } from 'bm.wanbind.model.leases';
import { cpuModel, cpus, flowOffloadKernel, kernel, loadavg, memory } from 'bm.agent.ctl.hardware';
import { read as counterRead } from 'bm.pppoe.ctl.counters';

import { check, recordReply, report, says } from 'probe';

const C = rtnl.const;

/** A method table entry, the shape `bus.publish()` and every `bm.*` method table already use. */
function method(argsTemplate, fn) {
	return { call: fn, args: argsTemplate };
}

// =================================================================== ubus

let bus = ubus.connect();
check('connect() answers a handle', type(bus), 'object');

let echoed = null;

let obj = bus.publish('bm.test', {
	echo: method({ id: '' }, function(req) { echoed = req.args; return { id: req.args.id }; })
});
check('publish() answers an object handle', type(obj), 'object');

let dup = bus.publish('bm.test', { echo: method({}, function(req) { return {}; }) });
check('a second publish of one name is refused', dup, null);
check('and says why', (bus.error() != null), true);

let badHint = bus.publish('bm.badhint', { m: { call: function(req) { return {}; }, args: { k: null } } });
check('a method args typehint outside bool/int/double/string/array/object is refused', badHint, null);
check('with INVALID_ARGUMENT', bus.error(true), ubus.STATUS_INVALID_ARGUMENT);

check('a good call reaches the method', bus.call('bm.test', 'echo', { id: 'a1' }).id, 'a1');
check('and the method saw the args, session-strip is the caller\'s job here', echoed.id, 'a1');

let badKey = bus.call('bm.test', 'echo', { id: 'a1', bogus: 1 });
check('an undeclared key refuses the WHOLE call', badKey, null);
check('with INVALID_ARGUMENT', bus.error(true), ubus.STATUS_INVALID_ARGUMENT);

let badType = bus.call('bm.test', 'echo', { id: 7 });
check('a declared key with the wrong family is refused too', badType, null);
check('with INVALID_ARGUMENT', bus.error(true), ubus.STATUS_INVALID_ARGUMENT);

check('a non-string method refuses INVALID_ARGUMENT, not METHOD_NOT_FOUND', bus.call('bm.test', 123, {}), null);
check('...', bus.error(true), ubus.STATUS_INVALID_ARGUMENT);

check('data that is given and is not an object refuses INVALID_ARGUMENT too', bus.call('bm.test', 'echo', 'not-an-object'), null);
check('...', bus.error(true), ubus.STATUS_INVALID_ARGUMENT);

check('an unknown object answers NOT_FOUND', bus.call('bm.nope', 'echo', {}), null);
check('...', bus.error(true), ubus.STATUS_NOT_FOUND);

check('an unknown method answers METHOD_NOT_FOUND', bus.call('bm.test', 'nope', {}), null);
check('...', bus.error(true), ubus.STATUS_METHOD_NOT_FOUND);

// ---- defer(): the same policy-checked dispatch as call(), reached the other way

let deferredRet = null;
let deferredReply = null;
bus.defer('bm.test', 'echo', { id: 'd1' }, function(ret, reply) {
	deferredRet = ret;
	deferredReply = reply;
});
check('defer()\'s callback sees ret == STATUS_OK', deferredRet, ubus.STATUS_OK);
check('and the same reply call() would have answered', deferredReply.id, 'd1');

bus.defer('bm.test', 'echo', { id: 'd2', bogus: 1 }, function(ret, reply) {
	deferredRet = ret;
	deferredReply = reply;
});
check('defer() runs the same argument policy call() does', deferredRet, ubus.STATUS_INVALID_ARGUMENT);
check('...', deferredReply, null);

// ---- listener() / event()

let heard = [];
let lref = bus.listener('demo.*', function(type_, data) { push(heard, { type: type_, data: data }); });
bus.event('demo.one', { x: 1 });
bus.event('other.two', { x: 2 });
check('listener() only hears its own pattern', length(heard), 1);
check('with the type it fired', heard[0].type, 'demo.one');
check('and the data', heard[0].data.x, 1);

lref.remove();
bus.event('demo.one', { x: 3 });
check('a removed listener hears nothing more', length(heard), 1);

// ---- service object: subscriber() + object.notify('config.change', …)

let svc = bus.publish('service', {});
check('a bare service object publishes with no methods', type(svc), 'object');

let notified = null;
let removedId = null;
let sub = bus.subscriber(
	function(n) { notified = n; },
	function(id) { removedId = id; },
	[ 'service' ]);
check('subscribe() to a live object succeeds', sub.subscribe('service'), true);

svc.notify('config.change', { config: 'bm_wanbind' });
check('the subscriber sees the notify\'s type', notified.type, 'config.change');
check('and its data - procd\'s own shape, {config}', notified.data.config, 'bm_wanbind');

// ---- dropObject() / addObject() / lose(): a netifd restart and a lost bus

check('dropObject() answers true for a live object', ubus.dropObject('service'), true);
check('the drop fired the subscriber\'s onRemove with an id, and only an id', type(removedId), 'int');
check('a call to a dropped object answers NOT_FOUND', bus.call('service', 'list', {}), null);
check('...', bus.error(true), ubus.STATUS_NOT_FOUND);

check('addObject() brings the name back', ubus.addObject('service', {}), true);
check('a fresh object starts with no subscribers - subscribe again is required', bus.subscriber(function(){}, null, ['service']).subscribe('service'), true);

ubus.lose();
check('a lost bus refuses a new connect()', ubus.connect(), null);
check('and refuses a call on a handle taken out before the loss', bus.call('bm.test', 'echo', { id: 'x' }), null);
check('with CONNECTION_FAILED', bus.error(true), ubus.STATUS_CONNECTION_FAILED);
ubus.restore();
check('restore() lets the same handle work again', bus.call('bm.test', 'echo', { id: 'x' }).id, 'x');

// ---- list(): an array, never the object every bmctl-style bus() helper in
// this tree gated on before the refactor flattened bmctl.uc and bmpppoe.uc to
// wiring only (git 8378ad0's `bus()`); since T64 `bm/api/ubus.uc:808` is bmwan's own copy

let names = bus.list();
check('list() answers an array of names', type(names), 'array');
check('a published name is in it', ('bm.test' in names), true);

let sig = bus.list('bm.test');
check('list(name) answers an array of signatures too', type(sig), 'array');
check('one signature for one matching object', length(sig), 1);
check('the signature carries the method', ('echo' in sig[0]), true);
check('list(name) on nothing published answers an empty array, not null', sprintf('%J', bus.list('bm.nope')), '[ ]');

// ---- call() by numeric object id, the way netifd restart probes need it

let idHolder = { id: null };
bus.publish('bm.idtest', { echo: method({ id: '' }, function(req) { idHolder.id = req.info.object.id; return { id: req.args.id }; }) });
bus.call('bm.idtest', 'echo', { id: 'by-name' });
check('call() resolves a numeric object id the same way a name does', bus.call(idHolder.id, 'echo', { id: 'by-id' }).id, 'by-id');
check('and no error was left behind', bus.error(), null);

// ---- guard()

check('guard() with nothing installed answers null', ubus.guard(), null);
check('guard(fn) installs it and answers true, not fn', ubus.guard(function() { return null; }), true);
check('guard() now reads back what is installed', type(ubus.guard()), 'function');
check('guard(42) - truthy, not callable - is refused, nothing changed', ubus.guard(42), null);
check('...the old handler is still there', type(ubus.guard()), 'function');
check('guard(null) clears it', ubus.guard(null), true);
check('guard() now answers null again', ubus.guard(), null);

// =================================================================== rtnl / rtnl_links

rtnlLinks.setLinks([
	rtnlLinks.linkEntry('eth1.101', { mtu: 1500, address: '02:00:00:00:01:01' }),
	rtnlLinks.linkEntry('eth1.102', { up: false })
]);

let linkDump = rtnl.request(C.RTM_GETLINK, C.NLM_F_DUMP, {});
check('link dump answers every seeded link', length(linkDump), 2);
check('an up link carries IFF_UP', (linkDump[0].flags & 1), 1);
check('a down link does not', (linkDump[1].flags & 1), 0);
check('carrier follows up/down too', linkDump[1].carrier, false);

rtnlLinks.setAddrs([ rtnlLinks.addrEntry('eth1.101', '100.70.1.1/32') ]);
let addrDump = rtnl.request(C.RTM_GETADDR, C.NLM_F_DUMP, {});
check('address dump answers one entry', length(addrDump), 1);
check('address carries the mask in one string, addr/plen', addrDump[0].address, '100.70.1.1/32');

let linkEvents = [];
let rl = rtnl.listener(function(e) { push(linkEvents, e); }, [ C.RTM_NEWLINK ], [ C.RTNLGRP_LINK ]);

rtnl.emit(C.RTM_NEWLINK, { ifname: 'eth1.101' });
rtnl.emit(C.RTM_NEWROUTE, { dst: '0.0.0.0/0' });
check('a cmds-scoped listener ignores a command it did not name', length(linkEvents), 1);
check('the event carries the command it was told', linkEvents[0].cmd, C.RTM_NEWLINK);
check('and the message', linkEvents[0].msg.ifname, 'eth1.101');

rl.close();
rtnl.emit(C.RTM_NEWLINK, { ifname: 'eth1.102' });
check('close() stops delivery', length(linkEvents), 1);

let everyCmd = [];
rtnl.listener(function(e) { push(everyCmd, e.cmd); }, null, null);
rtnl.emit(C.RTM_NEWLINK, {});
rtnl.emit(C.RTM_NEWROUTE, {});
check('cmds:null hears every command, the uc_nl_fill_cmds(!cmds) branch', length(everyCmd), 2);

check('an invalid cmds type is refused, not widened to every command', rtnl.listener(function(e) {}, 'not-a-cmds-list', null), null);
check('an out-of-range single command is refused too', rtnl.listener(function(e) {}, 99999, null), null);
check('an out-of-range group is refused', rtnl.listener(function(e) {}, null, [ 99999 ]), null);

let oneCmd = [];
let byInt = rtnl.listener(function(e) { push(oneCmd, e.cmd); }, C.RTM_NEWLINK, null);
check('a bare int cmds is a legal single-command filter', type(byInt), 'object');
rtnl.emit(C.RTM_NEWLINK, {});
rtnl.emit(C.RTM_NEWROUTE, {});
check('...and only that command reached it', length(oneCmd), 1);
byInt.close();

let scEvents = [];
let scListener = rtnl.listener(function(e) { push(scEvents, e.cmd); }, [ C.RTM_NEWLINK ], null);
check('set_commands() answers null, not true (despite its own doc comment)', scListener.set_commands([ C.RTM_NEWROUTE ]), null);
rtnl.emit(C.RTM_NEWLINK, {});
rtnl.emit(C.RTM_NEWROUTE, {});
check('set_commands() actually narrows delivery', sprintf('%J', scEvents), sprintf('%J', [ C.RTM_NEWROUTE ]));

check('set_commands() with an invalid list matches nothing, not everything', scListener.set_commands('bogus'), null);
rtnl.emit(C.RTM_NEWLINK, {});
rtnl.emit(C.RTM_NEWROUTE, {});
check('...so delivery stayed at what it already had', sprintf('%J', scEvents), sprintf('%J', [ C.RTM_NEWROUTE ]));
scListener.close();

// =================================================================== uloop

check('timer() refuses a non-callable cb rather than arming a silent one', uloop.timer(1000, null), null);
check('handle() refuses a non-callable cb the same way', uloop.handle(3, null, uloop.ULOOP_READ), null);
check('handle() refuses a non-integer fd', uloop.handle('not-an-fd', function() {}, uloop.ULOOP_READ), null);

// =================================================================== uloop.task

// A real callback each - `handle()` now refuses the way `uc_uloop_handle`
// does for a non-callable one (see just above), so seeding the fd table for
// `task()`'s `parentFds` below needs a callback that actually is one.
uloop.handle(7, function() {}, uloop.ULOOP_READ);
uloop.handle(9, function() {}, uloop.ULOOP_READ);

let clean = uloop.task(function(pipe) {
	check('task() hands fn the parent\'s fd set, not an assumption', sprintf('%J', pipe.parentFds), sprintf('%J', [ 7, 9 ]));
	return { ok: true };
});
check('a task whose fn never touches the bus is clean', clean.sawBusCall, false);
check('and its own parentFds field agrees', sprintf('%J', clean.parentFds), sprintf('%J', [ 7, 9 ]));
check('fn\'s return value reaches output_cb / the task result', clean.result.ok, true);

let dirty = uloop.task(function(pipe) {
	bus.call('bm.test', 'echo', { id: 'leaked' });
	return null;
});
check('a task whose fn calls the fake bus is caught, not trusted', dirty.sawBusCall, true);

// =================================================================== shell

shell.resetLog();
shell.setRun(0);
check('run() answers the armed code', shell.run([ '/sbin/uci', 'commit', 'bm_wanbind' ], 5000), 0);
check('and the argv is recorded as an array, never a joined string', type(shell.runsAsked()[0].argv), 'array');
check('with the argv itself', shell.runsAsked()[0].argv[0], '/sbin/uci');

// The seam `api/shell_capture` actually injects, and the reason this section
// changed: the runner is handed the `/bin/sh -c` wrapper that file builds
// (`bm/api/shell_capture.uc:188-195`), answers an INT (`:254`, refused at `:266-274`
// unless it is one), and the OUTPUT reaches the caller through the file the
// redirect names (`:262`), never through the return value. The string below is
// that wrapper, spelled by hand.
shell.setCapture(0, 'Filesystem 1K-blocks Used\n');

const WRAPPED = [ '/bin/sh', '-c', 'exec \'df\' \'-k\' \'/overlay\' >\'/tmp/bm-cap.a00001/out\' 2>&1' ];

check('capture() answers an INT status, which is all shell_capture reads back',
	shell.capture(WRAPPED, 3000), 0);
check('AND THE BODY WENT INTO THE STORE at the path the redirect named',
	readfile('/tmp/bm-cap.a00001/out', null), 'Filesystem 1K-blocks Used\n');
check('which is the path the fake records having obeyed',
	shell.capturesAsked()[0].wroteTo, '/tmp/bm-cap.a00001/out');

// `shell_argv.commandV`'s own command (`bm/api/shell_argv.uc:185`), whose `>/dev/null`
// is unquoted and is therefore NOT one of the redirects this fake models - its
// header says why that is the rule and not an oversight. Armed with a body, so a
// pattern loose enough to catch the unquoted form shows up here as a file rather
// than as nothing at all.
shell.setRun(0, 'this must never be stored');
shell.run([ '/bin/sh', '-c', 'command -v \'nft\' >/dev/null 2>&1' ], 5000);

check('A REDIRECT THIS FAKE DOES NOT MODEL STORES NOTHING - the commandV target is unquoted',
	readfile('/dev/null', null), null);
check('and the fake records having obeyed no redirect', shell.runsAsked()[1].wroteTo, null);

shell.setRun(null);
check('an unarmed run() answers null, like /bin/sh failing to start', shell.run([ '/bin/true' ], 0), null);

shell.setCapture(null, '');
check('an unarmed capture() answers null too - api/shell.capture refusing, not a silent 0',
	shell.capture(WRAPPED, 3000), null);

// ------------------------------------------------ shell: no shell, no redirect
//
// EVERYTHING BELOW HOLDS THE GATE `obey()` PUTS IN FRONT OF THE PATTERN, and
// it exists because the header above the fake used to state the opposite:
// "both doors obey, because the fake models one `/bin/sh`". `system()`
// execvp's an ARRAY command DIRECTLY (`ucode-src/lib.c:4010-4011`, the child:
// `execvp(arglist[0], ...)` then `exit(-1)`), so unless argv[0] IS a shell
// nothing ever parses the `>` and no file is created anywhere. Measured on the
// pinned build:
//
//   system([ '/bin/echo', 'x', "y >'/tmp/bm-run.g-word' 2>&1" ], 5000)
//        -> status 0, /tmp/bm-run.g-word ABSENT
//   system([ '/usr/bin/find', '-c', "'/bin/ls' >'<dir>/out' 2>&1" ], 5000)
//        -> status 1, the target ABSENT
//
// The ungated fake wrote the file for both of those. Nothing reached it
// through the fifteen registered builders, which is exactly why every probe
// stayed green while the sentence was false.

/** The newest entry on each door, so a section can be added above without
 * renumbering every index below it. */
function lastRun() {
	let all = shell.runsAsked();

	return all[length(all) - 1];
}

function lastCapture() {
	let all = shell.capturesAsked();

	return all[length(all) - 1];
}

shell.resetLog();
shell.setRun(0, 'a shell would have written this, and no shell is here');
shell.run([ '/bin/echo', 'x', "y >'/tmp/bm-echo-word' 2>&1" ], 5000);

check('AN argv[0] THAT IS NOT A SHELL OBEYS NO REDIRECT - execvp parses no >',
	readfile('/tmp/bm-echo-word', null), null);
check('and the recorder says nothing was written for it', lastRun().wroteTo, null);

// The other half, and the one that makes this a rule about `/bin/sh` rather
// than a rule about which door asked: the SAME door writes when argv[0] is a
// shell reading argv[2] with `-c`, which is the shape
// `api/shell_capture.redirect` builds (`bm/api/shell_capture.uc:188-195`). No
// registered builder makes such an argv for `run()` today - `commandV`'s
// target is unquoted (`bm/api/shell_argv.uc:185`) - so this road is reachable only by
// calling the recorder directly, which is what this line does.
shell.run([ '/bin/sh', '-c', "exec '/bin/echo' 'x' >'/tmp/bm-cap.gRUN01/out' 2>&1" ], 5000);

check('A /bin/sh -c ARGV ON THE SAME DOOR DOES WRITE - one rule, not two doors',
	readfile('/tmp/bm-cap.gRUN01/out', null),
	'a shell would have written this, and no shell is here');
check('and it says where it put it', lastRun().wroteTo, '/tmp/bm-cap.gRUN01/out');

// AND NOTHING LANDS ANYWHERE ELSE. The `/dev/null` assertion further up proves
// that ONE path was not written; it cannot see a fake that invented a path of
// its own instead. The witness here is the fs fake's own clock: `seed()` calls
// `touch()`, which increments a store-wide counter and stamps it on the path
// (`fakes/fs.uc:86-89` is `touch`, `:91-94` is `seed` calling it), so seeding
// one file either side of the call and
// subtracting counts every write the store took in between, wherever it went.
// A listing of `/tmp` would not do: a fake that wrote its own path on EVERY
// unmodelled redirect has already written it once further up this section, and
// the second write would leave the listing identical.
seed('/tmp/bm-witness-g', 'x');

let tickBefore = stat('/tmp/bm-witness-g').mtime;

shell.setRun(0, 'this must never be stored either');
shell.run([ '/bin/sh', '-c', 'command -v \'nft\' >/dev/null 2>&1' ], 5000);

seed('/tmp/bm-witness-g', 'x');

check('AN UNMODELLED REDIRECT WRITES NOWHERE AT ALL - not /dev/null, not a path of its own',
	stat('/tmp/bm-witness-g').mtime - tickBefore, 1);

// THE END ANCHOR. `REDIRECT` ends `$`, and `match()` answers the leftmost
// match: without the anchor a redirect-shaped tail EARLIER in the command -
// here a quoted argv word that is one - would be taken for the real target.
shell.setCapture(0, 'the anchored target');
shell.capture([ '/bin/sh', '-c',
	'exec \'/bin/echo\' " >\'/tmp/bm-decoy\' 2>&1" >\'/tmp/bm-cap.gANCH1/out\' 2>&1' ], 5000);

check('THE REDIRECT IS THE ONE AT THE END, never a look-alike earlier in the command',
	readfile('/tmp/bm-cap.gANCH1/out', null), 'the anchored target');
check('and the decoy target was never written', readfile('/tmp/bm-decoy', null), null);

// SEED, NOT writefile. A shell obeying a redirect must not move the `writes()`
// counter a probe uses to watch the code under test, so the body goes in
// through `seed()` (`fakes/fs.uc:92`), which does not count.
let writesBefore = writes();

shell.setCapture(0, 'counted or not');
shell.capture([ '/bin/sh', '-c', 'exec \'/bin/echo\' >\'/tmp/bm-cap.gSEED1/out\' 2>&1' ], 5000);

check('THE REDIRECT DID NOT MOVE THE writes() COUNTER - it seeds, it does not write',
	writes(), writesBefore);
check('though the body did land', readfile('/tmp/bm-cap.gSEED1/out', null), 'counted or not');

// A redirect TRUNCATES. Every target the shipped code builds is a fresh
// `mkdtemp` path, so through `api/shell.capture` append and truncate are
// indistinguishable; the only way to tell them apart is to write one target
// twice, which no shipped caller ever does and this line does.
shell.setCapture(0, 'the second body alone');
shell.capture([ '/bin/sh', '-c', 'exec \'/bin/echo\' >\'/tmp/bm-cap.gSEED1/out\' 2>&1' ], 5000);

check('A SECOND REDIRECT TO THE SAME TARGET REPLACES IT - > truncates, never appends',
	readfile('/tmp/bm-cap.gSEED1/out', null), 'the second body alone');

// A STATUS ARMED WITH NO BODY: the shell answered and left no file behind.
// Two real events wear that shape - a wrapper `/bin/sh` that never started
// (255, `execvp` again) and one that started and could not create the target,
// which exits without making it and complains to the PARENT's stderr where
// `api/shell.capture` cannot see it. Measured on the pinned build, the
// neighbouring case for contrast: `system([ '/bin/sh', '-c', "exec
// '/no/such/binary' >'<dir>/out' 2>&1" ], 5000)` answers 127 WITH the message
// in the file, while `system([ '/no/such/binary' ], 5000)` answers 255 with no
// file at all.
shell.setCapture(255);

check('a status armed with NO BODY still answers its status',
	shell.capture([ '/bin/sh', '-c', 'exec \'/bin/false\' >\'/tmp/bm-cap.gNONE1/out\' 2>&1' ], 5000), 255);
check('AND IT WROTE NO FILE AT ALL, which is not the same event as an empty one',
	readfile('/tmp/bm-cap.gNONE1/out', null), null);
check('and it records having obeyed nothing, because nothing landed',
	lastCapture().wroteTo, null);

// `resetLog()` empties BOTH logs. One that cleared only `runLog` would leave
// every `capturesAsked()[0]` in every probe reading a capture from a section
// that had already finished.
check('there are captures on the log before the reset', (length(shell.capturesAsked()) > 0), true);

shell.resetLog();

check('resetLog() EMPTIES THE CAPTURE LOG TOO, not only the run log',
	length(shell.capturesAsked()), 0);
check('and the run log with it', length(shell.runsAsked()), 0);

// The timeout is recorded AS HANDED IN. `api-logread` is the only probe that
// reads a capture timeout off this recorder and 5000 is the only value it
// asserts, so a recorder answering a fixed 5000 would be invisible there. 7000
// is a value no caller in this tree uses.
shell.setCapture(0, 'timed');
shell.capture(WRAPPED, 7000);

check('the capture timeout is recorded as handed in, not as a constant',
	lastCapture().timeoutMs, 7000);

// =================================================================== fs

check('mkdir() creates a directory stat() and lsdir() can then see', mkdir('/tmp/bm-test', 0o700), true);
check('stat() reports it as a directory now', stat('/tmp/bm-test').type, 'directory');
check('a second mkdir() on the same path refuses - EEXIST, not another quiet true', mkdir('/tmp/bm-test', 0o700), null);

check('mkdir() can create a child directory too', mkdir('/tmp/bm-test/child', 0o700), true);
check('the child is visible under its parent', ('child' in lsdir('/tmp/bm-test')), true);
check('rmdir() on a non-empty directory refuses - ENOTEMPTY', rmdir('/tmp/bm-test'), null);

check('chmod() on a path that exists succeeds', chmod('/tmp/bm-test', 0o700), true);
check('chmod() on a path that does not refuses', chmod('/tmp/bm-nope', 0o700), null);

check('access() with an unrecognised mode character refuses', access('/tmp/bm-test', 'z'), null);
check('access() honours a real mode string and finds the directory', access('/tmp/bm-test', 'rx'), true);

// The one fault seam of `./fakes/fs_faults.uc` whose failure would be SILENT.
// Every other one - a rename that refuses, a short write, a skewed stat size
// or mode, a hostile mkdtemp answer - is caught by an api probe going red if
// it ever stopped working, because those probes assert on the refusal it
// produces. `lsdir` in reverse is the exception: three "sorted" assertions in
// `api-state` and `api-bm-tree` rest on it, and a reversal that quietly
// stopped reversing would put all three back to proving nothing while staying
// green, which is exactly the shape those assertions were added to close.
seed('/tmp/bm-test/child/a', 'x');
seed('/tmp/bm-test/child/b', 'x');
seed('/tmp/bm-test/child/c', 'x');

check('lsdir() sorts what it answers, like uc_fs_lsdir (fs.c:2436)',
	sprintf('%J', lsdir('/tmp/bm-test/child')), '[ "a", "b", "c" ]');

faults.arm('lsdir', true);
check('AND ARMED IT REALLY DOES ANSWER THE REVERSE',
	sprintf('%J', lsdir('/tmp/bm-test/child')), '[ "c", "b", "a" ]');
faults.arm('lsdir', null);

check('disarmed, it is sorted again', sprintf('%J', lsdir('/tmp/bm-test/child')), '[ "a", "b", "c" ]');

check('unlink() takes the three back out', unlink('/tmp/bm-test/child/a') &&
	unlink('/tmp/bm-test/child/b') && unlink('/tmp/bm-test/child/c'), true);
check('and the directory is empty rather than absent - lsdir answers [], not null',
	sprintf('%J', lsdir('/tmp/bm-test/child')), '[ ]');

check('rmdir() removes the now-empty child', rmdir('/tmp/bm-test/child'), true);
check('rmdir() removes the now-empty parent', rmdir('/tmp/bm-test'), true);
check('...and it is gone from stat()', stat('/tmp/bm-test'), null);
check('rmdir() on a path that never existed refuses - ENOENT', rmdir('/tmp/bm-nope'), null);

// rename() is the one whose own header records what an always-failing stub
// cost: with it answering null, every `bm.state.write` in the suite failed
// and nothing asserted about /etc/bm/state at all. Nothing asserted about
// rename() either, so making it succeed unconditionally went unnoticed by
// all 21 probes - the same shape of hole, from the other side.
seed('/tmp/bm-move-from', 'moved\n');
check('rename() moves a seeded file', rename('/tmp/bm-move-from', '/tmp/bm-move-to'), true);
check('...and the content arrives at the new path', readfile('/tmp/bm-move-to'), 'moved\n');
check('...and the old path is gone', readfile('/tmp/bm-move-from'), null);
check('rename of a path nobody seeded is refused', rename('/tmp/bm-never-existed', '/tmp/bm-anywhere'), null);
check('...and the refusal created nothing at the destination', readfile('/tmp/bm-anywhere'), null);

// =================================================================== netifd

let nfDump = netifd.dumpOf('wan', 101, 2);
let nfBus = netifd.bus(nfDump);
check('network.interface dump answers the seeded dump', type(nfBus.call('network.interface', 'dump')), 'object');
check('an unknown netifd object answers null', nfBus.call('network.nosuch', 'status'), null);
check('an unknown method on a known object answers null', nfBus.call('network.interface', 'nosuch'), null);

let nfNull = netifd.bus(nfDump, { dumpNull: true });
check('dumpNull makes the dump answer null', nfNull.call('network.interface', 'dump'), null);

// statusNull is armed by no other probe in the tree, which is what made it
// untested code inside a test double: a refusal nothing exercises is a
// refusal nobody would notice losing.
let nfStatusNull = netifd.bus(nfDump, { statusNull: true });
check('statusNull makes a per-interface status answer null',
	nfStatusNull.call('network.interface.wan101', 'status'), null);
check('...while the same call without it answers the interface',
	nfBus.call('network.interface.wan101', 'status').interface, 'wan101');

// =================================================================== probe.recordReply
//
// The function that produces the whole 2.5.0 contract anchor, asserted here
// rather than trusted: nothing else in the tree ever checked it.

check('recordReply records an object reply', recordReply('t.one', { a: 1, b: 2 }), true);
check('recordReply unions a second branch onto the first', recordReply('t.one', { b: 9, c: 3 }), true);
check('...so the union is what comes back', sprintf('%J', recordReply(null)['t.one']), '[ "a", "b", "c" ]');
check('recordReply sorts the method names too', sprintf('%J', keys(recordReply(null))[0]), '"t.one"');

// =================================================================== procd

procd.reset();
procd.seedService('bm-wanbind', { 'bm-wanbind': { running: true, pid: 4242 } });
procd.seedService('bm-pppoe', { 'bm-pppoe': { running: false } });

// The `service` name was published and dropped/re-added earlier in the ubus
// section; `dropObject` here frees it again so `procd.publish` can take it
// the same way a real `service` object would be free after nothing is
// holding it.
ubus.dropObject('service');
let procdHandle = procd.publish(bus);
check('procd.publish() wires a service object onto the bus', type(procdHandle), 'object');

let running = bus.call('service', 'list', { name: 'bm-wanbind' });
check('running(name) reads back through plain ubus.call', running['bm-wanbind'].instances['bm-wanbind'].running, true);
check('and the pid, while running', running['bm-wanbind'].instances['bm-wanbind'].pid, 4242);

let stopped = bus.call('service', 'list', { name: 'bm-pppoe' });
check('a stopped instance carries no pid', exists(stopped['bm-pppoe'].instances['bm-pppoe'], 'pid'), false);

let unknown = bus.call('service', 'list', { name: 'mwan3' });
check('a name nothing registered answers {} - unknown, never false', length(keys(unknown)), 0);

procd.seedService('bm-empty', {});
let noInstances = bus.call('service', 'list', { name: 'bm-empty' });
check('a service with zero instances omits the instances key entirely', exists(noInstances['bm-empty'], 'instances'), false);

let cfgNotified = null;
let cfgSub = bus.subscriber(function(n) { cfgNotified = n; }, null, [ 'service' ]);
check('subscribing to the service object procd.publish() put up succeeds', cfgSub.subscribe('service'), true);
procd.notifyConfigChange(procdHandle, 'bm_wanbind');
check('notifyConfigChange() delivers config.change the way service_handle_event does', cfgNotified.type, 'config.change');
check('...with procd\'s own shape, {config}', cfgNotified.data.config, 'bm_wanbind');

// =================================================================== dnsmasq

cursor().set('dhcp', 'test_dns', 'dnsmasq');
check('the fixture\'s default lease file agrees with the real parser\'s constant', dnsmasq.DEFAULT_LEASE_FILE, apiDnsmasq.DEFAULT_LEASE_FILE);

seed(apiDnsmasq.DEFAULT_LEASE_FILE, dnsmasq.leaseFileText([
	{ expires: 1000, mac: 'aa:bb:cc:dd:ee:01', ip: '10.9.0.50', host: 'laptop' },
	{ expires: 2000, mac: 'aa:bb:cc:dd:ee:01', ip: '10.9.0.51', host: 'laptop-renewed' },
	{ expires: 3000, mac: 'aa:bb:cc:dd:ee:02', ip: '10.9.0.60', host: '' }
]));

let leases = apiDnsmasq.leases();
check('the real parser reads the fixture file at all', type(leases), 'object');
check('newest row per MAC wins, by expiry', leases.get('aa:bb:cc:dd:ee:01').ip, '10.9.0.51');
check('a `*` hostname round-trips as empty', leases.get('aa:bb:cc:dd:ee:02').host, '');

let payload = dnsmasq.hookPayload('add', 'AA:BB:CC:DD:EE:03', '10.9.0.70', 'phone');
let event = fromEvent(payload);
check('a hook payload parses through fromEvent', event.mac, 'aa:bb:cc:dd:ee:03');
check('...', event.action, 'add');
check('...', event.ip, '10.9.0.70');

says('confText(true) arms the hook', dnsmasq.confText(true), regexp('dhcp-script=' + dnsmasq.DHCP_SCRIPT_PATH));
check('confText(false) does not', match(dnsmasq.confText(false), /dhcp-script=/) ? true : false, false);

// =================================================================== proc

seed('/proc/meminfo', proc.meminfoText({ totalKb: 524288, freeKb: 100000, availableKb: 300000, buffersKb: 20000, cachedKb: 150000, swapKb: 0 }));
let mem = memory();
check('facts.memory() reads the fixture\'s MemTotal', mem.totalKb, 524288);
check('and MemAvailable directly, not the estimate', mem.availableKb, 300000);
check('estimated stays false when MemAvailable was present', mem.estimated, false);

seed('/proc/loadavg', proc.loadavgText(0.15, 0.10, 0.05, 2, 300, 12345));
let load = loadavg();
check('facts.loadavg() parses the fixture\'s first field', sprintf('%.2f', load.load1), '0.15');
check('and the third', sprintf('%.2f', load.load15), '0.05');

seed('/proc/cpuinfo', proc.cpuinfoText('x86', 'Test CPU 9000', 4));
check('facts.cpuModel() reads the x86 layout\'s model name', cpuModel(), 'Test CPU 9000');
check('facts.cpus() falls back to counting processor lines with no /sys online file', cpus(), 4);

seed('/proc/sys/kernel/osrelease', proc.osreleaseText('5.15.167'));
check('facts.kernel() reads the trimmed whole file', kernel(), '5.15.167');

seed('/proc/modules', proc.modulesText([ 'nft_flow_offload', 'other_mod' ]));
check('facts.flowOffloadKernel() finds the module by its line anchor', flowOffloadKernel('5.15.167'), true);

seed('/proc/net/dev', proc.netdevText({
	'pppoe-fpt101': { rxBytes: 5000, rxPackets: 50, txBytes: 3000, txPackets: 30 }
}));

let pools = [ { id: 'p1', prefix: 'fpt', members: [ { vlan: 101 } ] } ];
let counted = counterRead(pools);
check('bm.pppoe.ctl.counters.read() sums the fixture into the right pool', counted.pools.p1.rxBytes, 5000);
check('...', counted.pools.p1.txPackets, 30);
check('and keeps the per-member reading too', counted.devices.fpt101.txBytes, 3000);

// =================================================================== registry

let seenDeps = null;
let target = { attach: function(deps) { seenDeps = deps; } };
let handed = registry.attach(target, [ 'fs', 'ubus', 'not-a-real-fake' ]);

check('attach() calls target.attach with the built object', seenDeps == handed, true);
check('a named fake resolves to something usable', type(handed.fs.seed), 'function');
check('an unknown name comes back null rather than stopping the call', handed['not-a-real-fake'], null);

report();
