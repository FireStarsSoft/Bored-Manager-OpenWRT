// Real product queue and async API wrappers, fake wire/process/clock only.
// Readback fixtures mirror main_dev/proto/available while PPP is DOWN. This
// proves sequencing and failure retention, not an applied router firewall.
import * as fakeBus from 'ubus';
import * as fakeLoop from 'uloop';
import * as fakeShell from 'shell';
import * as fakeUci from 'uci';
import * as uci from 'bm.api.uci';
import * as ubus from 'bm.api.ubus';
import * as loop from 'bm.api.loop';
import * as netifd from 'bm.api.netifd';
import * as procd from 'bm.api.procd';
import * as shell from 'bm.api.shell';
import * as clock from 'bm.lib.clock';
import * as log from 'bm.lib.log';
import { create } from 'bm.pppoe.ctl.reload';
import { check, says, report } from 'probe';

check('uci attaches', uci.attach({ uci: fakeUci }), true);
check('bus attaches', ubus.attach({ ubus: fakeBus }), true);
check('bus connects', ubus.connect(2), true);
check('netifd attaches', netifd.attach({ bus: ubus }), true);
check('procd attaches', procd.attach({ bus: ubus }), true);
check('shell attaches', shell.attach(fakeShell), true);
check('loop attaches', loop.attach({ uloop: fakeLoop }), true);
clock.attach({ millis: () => 1000 + fakeLoop.now() });
log.capture();
let calls = 0;
let answer = {};
let signature = 'one';
let wanted = { p101: { proto: 'pppoe', device: 'eth2.101' } };
let rows = [];
let readable = true;
let onReload = null;
let onDump = null;
fakeBus.addObject('network', { reload: { args: {}, call: function() {
	calls++;
	if (onReload != null) onReload();
	return answer;
} } });
fakeBus.addObject('network.interface', { dump: { args: {}, call: function() {
	if (onDump != null) onDump();
	return { interface: rows };
} } });
let proof = () => readable ? { read: true, signature: signature, wanted: { ...wanted }, count: length(keys(wanted)) }
	: { read: false, reason: 'fixture configuration unread' };
let down = (name, device, available) => ({ interface: name, proto: 'pppoe', device: device,
	up: false, pending: false, available: available, autostart: true });
let reset = function() {
	fakeLoop.resetTimers();
	loop.attach({ uloop: fakeLoop });
	fakeShell.resetLog();
	fakeShell.setRun(0);
	calls = 0; answer = {}; signature = 'one'; readable = true; onReload = null; onDump = null;
	wanted = { p101: { proto: 'pppoe', device: 'eth2.101' } };
	rows = [ down('p101', 'eth2.101', true) ];
};

reset();
answer = 7; // netifd timeout: its server invocation may still be applying.
rows[0].available = false;
let q = create(proof);
check('first request queues', q.request(true, true, null), true);
fakeLoop.advance(38000);
check('38 s transition requests network exactly once', calls, 1);
check('unsettled carrier never starts firewall', length(fakeShell.runsAsked()), 0);
rows[0].available = true;
fakeLoop.advance(10000);
check('down PPP without IP admits firewall after two readbacks', length(fakeShell.runsAsked()), 1);
check('timeout never reissues the same network generation', calls, 1);
check('settled generation has no pending obligation', q.status().pending, false);
check('firewall ceiling stays 30000', fakeShell.runsAsked()[0].timeoutMs, 30000);

reset();
fakeShell.setRun(-9);
q = create(proof); q.request(true, true, null); fakeLoop.advance(10000);
check('killed firewall keeps failed obligation', q.status().pending, true);
says('killed firewall keeps its actual reason', q.status().reason, /exited -9/);
fakeLoop.advance(125000);
check('negative exit never auto-retries descendants', length(fakeShell.runsAsked()), 1);
fakeShell.setRun(0);
q.request(true, false, null); // later edit has fw.changed=false
fakeLoop.advance(10000);
check('explicit edit retains the forgotten firewall obligation', length(fakeShell.runsAsked()), 2);
check('explicit recovery finishes pending generation', q.status().pending, false);

reset();
fakeShell.setRun(1);
q = create(proof); q.request(true, true, null); fakeLoop.advance(17000);
check('completed positive failure gets only one readback-gated retry', length(fakeShell.runsAsked()), 2);
check('positive retry exhaustion stays failed', q.status().pending, true);
fakeLoop.advance(130000);
check('retry exhaustion is bounded', length(fakeShell.runsAsked()), 2);

reset();
q = create(proof); q.request(true, true, null); fakeLoop.advance(3000);
signature = 'two'; wanted.p102 = { proto: 'pppoe', device: 'eth2.102' };
q.request(true, true, null);
onReload = () => { rows = [ down('p101', 'eth2.101', true), down('p102', 'eth2.102', true) ]; };
fakeLoop.advance(19000);
check('acknowledged old generation does not await unapplied new names', calls, 2);
check('coalesced newer edit applies firewall only once', length(fakeShell.runsAsked()), 1);
check('newer edit finishes', q.status().pending, false);

reset();
q = create(proof); q.request(true, true, [ 'removed' ]);
push(rows, down('removed', 'eth2.199', true));
fakeLoop.advance(10000);
check('removed owned interface still present blocks firewall', length(fakeShell.runsAsked()), 0);
pop(rows); fakeLoop.advance(10000);
check('removed identity absence can settle', q.status().pending, false);

reset();
rows = [ { ...down('p101', 'eth2.101', true), device: 'foreign' } ];
q = create(proof); q.request(true, true, null); fakeLoop.advance(127000);
check('wrong carrier remains pending at administrative deadline', q.status().pending, true);
check('wrong carrier never becomes firewall-ready', length(fakeShell.runsAsked()), 0);
check('readback deadline does not repeat network request', calls, 1);
// Even an explicit non-timeout refusal cannot erase an owed network change.
// No automatic reissue; explicit recovery first proves the old identities.
reset(); answer = 2;
rows[0].available = false;
q = create(proof); q.request(true, false, null); fakeLoop.advance(127000);
check('network failure is terminal before explicit recovery', q.status().stage, 'failed');
check('failed network call is not repeatedly issued', calls, 1);
answer = {}; rows[0].available = true;
q.request(false, true, null); fakeLoop.advance(19000);
check('firewall-only explicit recovery retains owed network work', calls, 2);
check('retained network operation precedes recovered firewall', length(fakeShell.runsAsked()), 1);
check('explicit network failure recovery settles', q.status().pending, false);

for (let reply in [ {}, 7 ]) {
	reset(); answer = reply;
	q = create(proof); q.request(true, true, [ 'removed' ]); fakeLoop.advance(3000);
	signature = 'two'; wanted.p102 = { proto: 'pppoe', device: 'eth2.102' };
	q.request(true, false, null);
	onReload = function() {
		push(rows, down('p102', 'eth2.102', true));
		push(rows, down('removed', 'eth2.199', true));
	};
	fakeLoop.advance(25000);
	check('queued generation inherits removed identities after reply ' + sprintf('%J', reply), calls, 2);
	check('inherited removal blocks firewall after reply ' + sprintf('%J', reply), length(fakeShell.runsAsked()), 0);
	rows = filter(rows, (row) => row.interface != 'removed'); fakeLoop.advance(10000);
	check('inherited removal settles only after absence proof ' + sprintf('%J', reply), q.status().pending, false);
}

reset();
let savedOutput = null;
let savedResult = null;
let ended = false;
let tasks = 0;
loop.attach({ uloop: { ...fakeLoop, task: function(body, output) {
	tasks++;
	let value = body({});
	if (tasks == 1) { savedOutput = output; savedResult = value; }
	else output(value);
	return { finished: () => tasks == 1 ? ended : true };
} } });
q = create(proof); q.request(true, true, null); fakeLoop.advance(10000);
signature = 'two'; wanted.p102 = { proto: 'pppoe', device: 'eth2.102' };
q.request(true, true, null); fakeLoop.advance(10000);
check('edit during live firewall does not overlap its network generation', calls, 1);
check('edit during live firewall starts no second child', tasks, 1);
onReload = () => { push(rows, down('p102', 'eth2.102', true)); };
ended = true; savedOutput(savedResult); fakeLoop.advance(19000);
check('queued generation starts after old child answers', calls, 2);
check('queued firewall starts after old child answers', tasks, 2);
check('queued generation settles', q.status().pending, false);

reset();
loop.attach({ uloop: { ...fakeLoop, task: function(body) {
	body({});
	return { finished: () => true };
} } });
q = create(proof); q.request(true, true, null); fakeLoop.advance(9000);
check('finished child without envelope remains pending', q.status().pending, true);
fakeLoop.advance(120000);
check('finished no-answer child is never false zero/retried', length(fakeShell.runsAsked()), 1);

reset();
loop.attach({ uloop: { ...fakeLoop, timer: () => null } });
q = create(proof); q.request(true, true, null);
check('timer refusal retains a failed queued obligation', q.status().pending, true);
check('timer refusal does not dereference a null active generation', q.status().stage, 'failed');
loop.attach({ uloop: fakeLoop }); q.request(true, false, null); fakeLoop.advance(10000);
check('explicit retry of timer failure retains firewall work', length(fakeShell.runsAsked()), 1);

reset();
loop.attach({ uloop: { ...fakeLoop, task: function(body, output) {
	let result = body({});
	q.request(true, true, null);
	loop.attach({ uloop: { ...fakeLoop, timer: () => null } });
	output(result);
	return { finished: () => true };
} } });
q = create(proof); q.request(true, true, null); fakeLoop.advance(10000);
check('timer refusal after successful old child keeps queued generation', q.status().pending, true);
check('post-success timer refusal reports failure without null dereference', q.status().stage, 'failed');
loop.attach({ uloop: fakeLoop }); q.request(false, false, null); fakeLoop.advance(10000);
check('post-success timer retry retains queued network operation', calls, 2);
check('post-success timer retry retains queued firewall operation', length(fakeShell.runsAsked()), 2);
check('post-success timer retry settles', q.status().pending, false);

reset();
wanted = {}; rows = [];
for (let i = 101; i <= 600; i++) {
	let name = 'p' + i, device = 'eth2.' + i;
	wanted[name] = { proto: 'pppoe', device: device };
	push(rows, down(name, device, true));
}
q = create(proof); q.request(true, true, null); fakeLoop.advance(10000);
check('500 offline PPP identities settle with complete coverage', q.status().pending, false);
check('500 identities need one firewall run', length(fakeShell.runsAsked()), 1);
clock.attach(null);
report();
