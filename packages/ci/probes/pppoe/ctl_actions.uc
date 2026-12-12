// `bm/pppoe/ctl/actions.uc` and `bm/pppoe/ctl/settings.uc`: the two verbs on
// this object that write and are not pools - one that must never arm a guard,
// and one that is the fifth and last verb that must.
//
// THE GUARD, READ FROM THE BUS RATHER THAN FROM A REPLY. `bm.agent` is
// PUBLISHED on the fake bus here, with a `guard_arm` that records what it was
// asked, and the guard policy in `/etc/config/bm_agent` is set to `auto` - so a
// verb that goes through `bm.ctl.guarded` and says nothing about a guard WILL
// arm. That is the setting under which "action never arms" becomes a claim
// worth making: not "it did not arm because nothing arms today", but "it did not
// arm on a router where the identical call to `settings_set` did". Both halves
// are asserted in the same run, off the same recorder.
//
// WHY `action` IS NOT ON THE LIST, said once here because the absence is the
// requirement (§11 T49, §5.2). `enable` and `disable` do write configuration -
// `option auto '0'` on a network section - but a countdown that rolled "disable"
// back would re-dial sessions somebody has just taken down, on a router they
// are standing in front of. The arming list is closed, and this is not on it.
//
// AND THE SECTION FILTER, which is the security argument of `ctl/actions.uc`:
// a ubus call naming `wan` must not become a way to take this router's own WAN
// down, or to write `option auto '0'` on it. `wan` is a real, up interface in
// the fixture below, and both roads to it are taken: the reply is read, and so
// are the two things a reply cannot fake - netifd's own down count, and
// `/etc/config/network` itself.
//
// NO CLOCK ASSERTION ANYWHERE. The one timer question - does a `settings_set`
// take effect now rather than at the next restart - is asked by winding the
// fake uloop's virtual clock and counting passes.

import { seed } from 'fs';
import { cursor } from 'uci';

import * as disk from 'fs';
import * as fakeBus from 'ubus';
import * as fakeLoop from 'uloop';
import * as fakeNetifd from 'netifd';
import * as fakeShell from 'shell';
import * as fakeUci from 'uci';

import * as apiFs from 'bm.api.fs';
import * as apiNetifd from 'bm.api.netifd';
import * as apiProcd from 'bm.api.procd';
import * as apiShell from 'bm.api.shell';
import * as apiUbus from 'bm.api.ubus';
import * as apiUci from 'bm.api.uci';
import * as log from 'bm.lib.log';

import * as actions from 'bm.pppoe.ctl.actions';
import * as live from 'bm.pppoe.ctl.live';
import * as settings from 'bm.pppoe.ctl.settings';

import { check, report, says } from 'probe';
import * as reads from 'bm.pppoe.ctl.sessions';
import * as pools from 'bm.pppoe.ctl.pools';

// ------------------------------------------------- driving the arming verbs
//
// `pool_create`, `pool_add`, `pool_set`, `pool_delete` and `settings_set`
// answer through a `done` callback rather than by returning, because
// `bm.ctl.guarded.withGuardAsync` replies from inside `bm.agent`'s own reply
// callback on the arm and join roads. On the `off` road - every call this
// probe makes - `fn` runs and `done` is called before the wrapper returns, so
// reading what the call returns is exact. `pppoe/service.uc` wrapped this in
// `forwarded()` until T51 deleted the file; `probes/pppoe/ctl_pools.uc` has
// always driven the same verbs this way directly.

function poolAdd(args) {
	let answer = null;

	pools.add(args, (reply) => {
		answer = reply;

		return reply;
	});

	return answer;
};


log.capture();

check('the reads attach', apiFs.attach({ fs: disk }), true);
check('the shared uci fake attaches', apiUci.attach({ uci: fakeUci }), true);
check('the shell recorder attaches', apiShell.attach(fakeShell), true);
check('the fake bus attaches', apiUbus.attach({ ubus: fakeBus }), true);
check('and connects', apiUbus.connect(2), true);
check('netifd gets the bus', apiNetifd.attach({ bus: apiUbus }), true);
check('and so does procd', apiProcd.attach({ bus: apiUbus }), true);

// ---------------------------------------------------------------- the router

let uci = cursor();

uci.set('bm_pppoe', 'main', 'pppoe');

// THE POLICY IS `auto`, which is what makes the absence below an assertion.
uci.set('bm_agent', 'main', 'bm_agent');
uci.set('bm_agent', 'main', 'guard', 'auto');

uci.set('network', 'lan', 'interface');
uci.set('network', 'lan', 'device', 'br-lan');
uci.set('network', 'lan', 'proto', 'static');

// The router's own WAN: a section this package did not write and must never
// touch, whatever a caller names.
uci.set('network', 'wan', 'interface');
uci.set('network', 'wan', 'device', 'eth0');
uci.set('network', 'wan', 'proto', 'dhcp');

uci.set('firewall', 'cfglan', 'zone');
uci.set('firewall', 'cfglan', 'name', 'lan');
uci.set('firewall', 'cfglan', 'network', [ 'lan' ]);
uci.set('firewall', 'defs', 'defaults');
uci.set('firewall', 'defs', 'flow_offloading', '1');

uci.commit('network');

seed('/proc/version', 'Linux version 6.6.73 (buildbot@builder) #0 SMP' + chr(10));
seed('/proc/meminfo', 'MemTotal:        2048000 kB' + chr(10) + 'MemAvailable:    1500000 kB' + chr(10));
seed('/sys/class/net/eth1/address', 'aa:bb:cc:dd:ee:ff' + chr(10));
seed('/sys/class/net/eth1/operstate', 'up' + chr(10));
seed('/etc/config/network', 'seeded so the daemon can stat it');

const PREFIX = 'act';

check('the pool was created', poolAdd({
	id: PREFIX, mode: 'multi', prefix: PREFIX, carrier: 'eth1',
	username: 'user@isp', password: 'pw', table_base: 10000, zone: 'bmwanpool',
	members: [ { vlan: 101 }, { vlan: 102 }, { vlan: 103 } ]
}).created, 3);

for (let vlan in [ 101, 102, 103 ]) {
	fakeNetifd.seed({
		interface: PREFIX + vlan, proto: 'pppoe', device: 'eth1.' + vlan,
		l3_device: 'pppoe-' + PREFIX + vlan, up: true, pending: false,
		available: true, autostart: true, uptime: 900, ip4table: 10000 + vlan,
		'ipv4-address': [ { address: '100.70.0.' + vlan, mask: 32 } ]
	});
}

fakeNetifd.seed({
	interface: 'wan', proto: 'dhcp', device: 'eth0', l3_device: 'eth0',
	up: true, pending: false, available: true, autostart: true, uptime: 40000,
	'ipv4-address': [ { address: '203.0.113.9', mask: 24 } ]
});

let served = fakeBus.connect();

fakeNetifd.publish(served);

// ------------------------------------------------------------- bm.agent
//
// The object `bm.ctl.guarded` reaches with its DEFAULT caller, so nothing is
// injected and what is counted is what really went out on the bus.

let armed = [];

check('bm.agent is on the bus', (served.publish('bm.agent', {
	guard_arm: {
		args: { timeout: 0, reason: '' },
		call: function(request) {
			push(armed, request.args.reason);

			return { ok: true, snapshot: 'guard-' + request.args.reason, deadline: 2100 };
		}
	},

	guard_status: {
		args: {},
		call: function(request) {
			return { armed: false };
		}
	}
}) !== null), true);

live.load();
live.begin(null);

check('all three members are up to start with', reads.info(false).pools[0].up, 3);

// ---------------------------------------------------------- a pool by name

let downed = actions.run({ action: 'down', id: PREFIX });

check('down on a pool by name answers ok', downed.ok, true);
check('and names the pool it acted on', downed.pool, PREFIX);
check('for every section the pool has written', length(downed.sections), 3);
check('with nothing skipped', length(downed.skipped), 0);
check('and netifd was asked to take each one down',
	fakeNetifd.routerCounts().down, 3);

check('AND NOT ONE guard_arm REACHED bm.agent, on a router whose policy is auto',
	length(armed), 0);
// The same fact from the other side: `bm/ctl/guarded.uc under()` hangs a
// `guard` record off every reply it wraps, so the absence of the key says this
// verb does not go through the wrapper at all.
check('AND THE REPLY CARRIES NO GUARD RECORD EITHER', exists(downed, 'guard'), false);

let redialled = actions.run({ action: 'redial', id: PREFIX });

check('redial is a down and an up on each', redialled.ok, true);
check('so netifd saw three more downs', fakeNetifd.routerCounts().down, 6);
check('and three ups', fakeNetifd.routerCounts().up, 3);
check('and still nothing armed', length(armed), 0);

// A list BESIDE an id is filtered by it, and what did not belong comes back
// rather than being acted on quietly.
let mixed = actions.run({ action: 'up', id: PREFIX, sections: [ PREFIX + '101', 'wan', 'nosuch' ] });

check('a list beside a pool id is filtered by it', length(mixed.sections), 1);
check('to the one section that belongs', mixed.sections[0], PREFIX + '101');
check('and says what it would not touch', length(mixed.skipped), 2);
check('naming them', join(',', sort(mixed.skipped)), 'nosuch,wan');

// ------------------------------------------------------- the refusals

check('a pool nobody has heard of is refused by name',
	actions.run({ action: 'down', id: 'nosuch' }).ok, false);
says('and says which name', actions.run({ action: 'down', id: 'nosuch' }).reason, /no pool called nosuch/);

let none = actions.run({ action: 'down', id: PREFIX, sections: [ 'wan', 'lan' ] });

check('a list with nothing of the pool in it is refused', none.ok, false);
says('and says so about that pool', none.reason, /none of those sections belong to pool act/);
check('with the names it would not touch', join(',', sort(none.skipped)), 'lan,wan');

// THE ONE THAT MATTERS. No pool id at all, and a section this package did not
// write: the road a caller would take to reach the router's own WAN.
let downsBefore = fakeNetifd.routerCounts().down;
let foreign = actions.run({ action: 'down', sections: [ 'wan' ] });

check('a foreign section named on its own is refused', foreign.ok, false);
says('in the words a surface renders', foreign.reason, /none of those sections belong to a pool on this router/);
check('AND NETIFD WAS NEVER ASKED TO TAKE IT DOWN',
	fakeNetifd.routerCounts().down - downsBefore, 0);
check('and this package never thought it owned it', live.ownerOf('wan'), null);

// The writing road to the same place: `disable` names a section and writes
// `option auto '0'` on it. The uci file is the witness here, because a write
// that happened would be in it whatever the reply said.
let foreignWrite = actions.run({ action: 'disable', sections: [ 'wan' ] });

check('a disable naming a foreign section is refused the same way', foreignWrite.ok, false);
check('AND NOTHING WAS WRITTEN ON THE ROUTER-S OWN WAN',
	uci.get('network', 'wan', 'auto'), null);

check('an action nobody defined is refused',
	actions.run({ action: 'restart', id: PREFIX }).ok, false);
says('and lists the five that exist',
	actions.run({ action: 'restart', id: PREFIX }).reason,
	/up, down, redial, enable or disable/);

check('no pool and no sections is refused', actions.run({ action: 'up' }).ok, false);
says('asking for one or the other', actions.run({ action: 'up' }).reason, /name at least one section, or a pool/);

let toomany = [];

for (let i = 0; i < 501; i++)
	push(toomany, 'x' + i);

// The `ok` half is worth little on its own - 501 names that belong to nobody
// are refused by the ownership filter too - so the SENTENCE is the assertion:
// which of the two refusals answered says whether the cap is there at all.
check('more sections than a pool can hold is refused',
	actions.run({ action: 'up', sections: toomany }).ok, false);
says('by the number that is also the member ceiling, and not by the ownership filter behind it',
	actions.run({ action: 'up', sections: toomany }).reason, /at most 500 sections in one call/);

// ------------------------------------------------------- enable and disable
//
// The two that write configuration, and the only two that do.

let disabled = actions.run({ action: 'disable', id: PREFIX, sections: [ PREFIX + '102' ] });

check('disable answers ok', disabled.ok, true);
check('and writes option auto on the section', uci.get('network', PREFIX + '102', 'auto'), '0');
check('and leaves its neighbours alone', uci.get('network', PREFIX + '101', 'auto'), null);
check('it took the session down now rather than at the reload',
	fakeNetifd.routerCounts().down - downsBefore, 1);

// `rescanWritten` is what makes the row say so without waiting for the next
// config pass - the reason the verb calls it at all.
let rows = reads.rows({ id: PREFIX });
let seenAuto = null;

for (let row in rows.sessions) {
	if (row.section == PREFIX + '102')
		seenAuto = row.autostart;
}

check('and the row a page draws says so at once, without waiting for a pass', seenAuto, false);
check('while a member nobody disabled still says it starts', rows.sessions[0].autostart, true);
check('and still nothing armed a guard', length(armed), 0);

let enabled = actions.run({ action: 'enable', id: PREFIX, sections: [ PREFIX + '102' ] });

check('enable answers ok', enabled.ok, true);
check('and takes the option away rather than writing a zero',
	uci.get('network', PREFIX + '102', 'auto'), null);
check('and dials now rather than waiting for netifd to notice',
	fakeNetifd.routerCounts().up > 3, true);
check('AND NEITHER OF THE TWO WRITING ACTIONS ARMED ANYTHING', length(armed), 0);

// -------------------------------------------------------------- settings

check('settings_get reads what the daemon is running on',
	settings.get().counter_interval, 5);
check('and the rest of the record',
	sprintf('%s|%d|%d', settings.get().enabled, settings.get().redial_after, settings.get().redial_batch),
	'true|120|20');

// The refusals are `bm.pppoe.model.settings.refusal`'s since T51, unchanged
// in wording - asserted here because this controller is the only caller of
// it. The bounds themselves are `BOUNDS` in that file, which is also what
// the read road clamps against: before T51 the same three ranges were
// written twice, once for each direction, and agreed only by hand.
let replied = null;
let capture = (value) => { replied = value; return value; };

settings.set({ counter_interval: 0 }, capture);
check('an interval below the floor is refused', replied.ok, false);
says('by range', replied.reason, /counter_interval has to be 1 to 300 seconds/);

settings.set({ redial_batch: 501 }, capture);
check('a batch above the ceiling is refused', replied.ok, false);
says('by range', replied.reason, /redial_batch has to be 1 to 500/);

// NEITHER REFUSAL ARMED, AND THIS IS THE NUMBER T49 LEFT FOR T52 TO MOVE (O102).
//
// T49's own note here read: "Asserted rather than tidied away, so the day it is
// fixed this number moves and somebody has to mean it." T52 is that day, and
// the number went from 2 to 0.
//
// What changed is the ORDER, not the wrapper. `withGuardAsync` still arms
// before it runs the work - that is correct for a write, the snapshot has to
// exist before the risk - but a range check is a pure function over the
// caller's own arguments and writes nothing, so `ctl/settings.set` runs it
// OUTSIDE the wrapper and answers through `bm.ctl.guarded.refusedBeforeGuard`.
// Until T52 each refusal above cost `bm.agent` a snapshot and a live countdown,
// and because the agent will not arm a second guard while one is live
// (`a guard is already armed`), the corrected command sent a second later was
// refused too: a typed digit locked the operator out until the countdown
// expired. All five of this object's arming verbs take the same road now; the
// four pool verbs are held to it in `packages/ci/probes/pppoe/ctl_pools.uc`.
check('NEITHER REFUSED WRITE ARMED - the pure check runs before the wrapper (O102, fixed at T52)',
	length(armed), 0);
check('so bm.agent was asked nothing at all', join(',', armed), '');

// AND THE REPLY IS THE SHAPE OF A CALL THAT NEVER RAN, which is a separate
// claim from "nothing armed" and the one a surface reads. `loose(null)` -
// `bm/ctl/guarded.uc`'s own word for it - carries `armed:false` and NO
// `reason`, because a `reason` on the guard record means "this was MEANT to be
// guarded and could not be", and a surface renders that as a warning about a
// change it has already made. Nothing was changed here.
check('and the refusal carries a guard record saying nothing was armed', replied.guard.armed, false);
check('with no reason on it - a call that never ran is not a call that ran unguarded',
	exists(replied.guard, 'reason'), false);

// The write itself: the guard arms, the work runs, the reply carries both.
let armsBefore = length(armed);

settings.set({ counter_interval: 20, redial_after: 300 }, capture);

check('a settings_set with no guard argument ARMS, because the policy is auto',
	length(armed) - armsBefore, 1);
check('under its own name', armed[length(armed) - 1], 'settings_set');
check('the write ran', replied.ok, true);
check('and the reply carries the guard record', replied.guard.armed, true);
check('naming the snapshot bm.agent made', replied.guard.snapshot, 'guard-settings_set');
check('with the new settings beside it', replied.settings.counter_interval, 20);
check('and it reached the disk', uci.get('bm_pppoe', 'main', 'counter_interval'), '20');
check('with only the keys that arrived written',
	uci.get('bm_pppoe', 'main', 'redial_batch'), null);

// `guard: 'off'` is what `bmctl --no-guard` and the app's deliberate sites send.
settings.set({ redial_batch: 40, guard: 'off' }, capture);

check("guard:'off' runs unguarded", replied.ok, true);
check('and asks bm.agent nothing', length(armed) - armsBefore, 1);
check('while saying the guard was not armed', replied.guard.armed, false);
check('and the write still landed', settings.get().redial_batch, 40);

// A PARTIAL EDIT AND NOT A RESET. `api/uci.writeOptions` deletes every managed
// option the caller did not name, so this controller names as managed exactly
// the keys it is writing; naming all four would have made the line above wipe
// the interval written before it and put the daemon back on the default.
check('and the keys this call did not name are untouched',
	settings.get().counter_interval, 20);
check('in the file as well as in the daemon',
	uci.get('bm_pppoe', 'main', 'counter_interval'), '20');

// APPLIED NOW, NOT AT THE NEXT RESTART. The interval written above is the one
// the pass timer is running on.
let ticksBefore = reads.stats().ticks;

fakeLoop.advance(100000);

check('the new interval is the one the loop is running on - five passes in a hundred seconds at twenty',
	reads.stats().ticks - ticksBefore, 5);

// ------------------------------------------------------- the redial budget
//
// `redial_batch` is the number the watchdog spends per pass, and it is read off
// the record `applySettings` refreshes - so it is the second half of "applied
// now, not at the next restart", and the half a caller actually feels on a
// router where five hundred sessions have just come back.
//
// THE SESSIONS ARE WRITTEN AS HAVING BEEN DOWN FOR HOURS rather than waited
// for: a probe cannot move the clock the daemon reads, and `downSince` is the
// field the watchdog decides on. Everything else about the table is what the
// router produced.
let table = live.poolState(PREFIX);

for (let vlan in [ 101, 102, 103 ]) {
	let section = PREFIX + vlan;

	table.sessions[section] = { up: false, downSince: time() - 100000, redials: 0 };
	table.waiting[section] = time() - 100000;
}

table.waitingCount = 3;

check('three members are waiting to be redialled', reads.stats().queueDepth, 3);

settings.set({ redial_after: 1, redial_batch: 1, guard: 'off' }, capture);

check('a budget of one was written', replied.settings.redial_batch, 1);

let redialsBefore = reads.stats().redials;

live.pass();

/** How many of the three have been redialled at least once. */
function dialledCount() {
	let n = 0;

	for (let vlan in [ 101, 102, 103 ]) {
		if (table.sessions[PREFIX + vlan].redials > 0)
			n++;
	}

	return n;
};

check('AND THE VERY NEXT PASS SPENDS EXACTLY THAT, not the twenty it was running on',
	reads.stats().redials - redialsBefore, 1);
check('so exactly one of the three was dialled', dialledCount(), 1);

// The QUEUE does not shrink, and that is the model's own rule rather than a
// miss: a redialled session goes to the BACK of the queue with `downSince` set
// to now, so one that does not come back is tried again a `redial_after` later
// instead of on every pass. Nothing has said it came up.
check('while all three are still in the queue, the dialled one at the back',
	reads.stats().queueDepth, 3);

settings.set({ redial_batch: 3, guard: 'off' }, capture);

redialsBefore = reads.stats().redials;

live.pass();

check('and a wider budget spends the rest in one pass',
	reads.stats().redials - redialsBefore, 2);
check('so now all three have been dialled', dialledCount(), 3);

// And the number that switches the watchdog off entirely, which is what a
// caller reaches for when a carrier is down and every redial is noise. The
// three are made overdue again by hand - the pass above put them at the back of
// the queue, which is the point of the rule two assertions up.
for (let vlan in [ 101, 102, 103 ])
	table.sessions[PREFIX + vlan].downSince = time() - 100000;

settings.set({ redial_after: 0, guard: 'off' }, capture);

redialsBefore = reads.stats().redials;

live.pass();

check('redial_after 0 is the watchdog switched off, and it is off from the next pass',
	reads.stats().redials - redialsBefore, 0);

settings.set({ redial_after: 1, guard: 'off' }, capture);

redialsBefore = reads.stats().redials;

live.pass();

check('and switching it back on spends the budget again, which is what makes the zero above a reading and not a coincidence',
	reads.stats().redials - redialsBefore, 3);

// And the whole run armed nothing more, because every call above said guard:off.
// The running total is ONE, not three: T52 took the two refused writes off the
// arming road (O102, the block above), so the only guard this probe has ever
// armed is the single `settings_set` that actually wrote something.
check('none of the budget writes armed anything - they all said guard:off',
	join(',', armed), 'settings_set');

// ------------------------------------------------------------------------

// And the one setting that is not a number: switching the daemon off stops the
// watching without stopping the answering.
settings.set({ enabled: false, guard: 'off' }, capture);

check('switching it off answers ok', replied.ok, true);

let ticksOff = reads.stats().ticks;

fakeLoop.advance(100000);

check('and it stops watching at once', reads.stats().ticks - ticksOff, 0);
check('while still answering what it last saw', reads.rows({ id: PREFIX }).total, 3);

check('and the whole run armed exactly ONE guard - the write that had work to do (O102)',
	join(',', armed), 'settings_set');

report();
