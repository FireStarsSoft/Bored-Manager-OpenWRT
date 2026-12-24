// Owned PPPoE action requests must report missing acknowledgements and
// partial effects. These are configured pool members, not dynamic proto-none
// interfaces that remove their own ubus objects.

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


// A configured, owned PPPoE member can be missing from the bus during netifd
// recovery. Ownership remains valid; transport acceptance must still matter.
check('owned member RPC object can be removed', fakeBus.dropObject('network.interface.act101'), true);
for (let verb in [ 'up', 'down', 'redial', 'enable', 'disable' ]) {
    let reply = actions.run({ action: verb, id: PREFIX, sections: [ 'act101' ] });
    if (verb == 'enable' || verb == 'disable') {
        says(verb + ' reports the persistent write despite the RPC failure', reply.reason, /configuration was saved/);
        says(verb + ' reports the reload request without claiming it succeeded', reply.reason, /reload was requested/);
        let rows = reads.rows({ id: PREFIX }).sessions;
        let row = filter(rows, (one) => one.section == 'act101')[0];
        check(verb + ' refreshes the stored autostart state immediately', row.autostart, verb == 'enable');
    }
    says(verb + ' explains uncertain partial effects before retry', reply.reason, /may already have taken effect/);
    check(verb + ' does not report success without a netifd acknowledgement', reply.ok, false);
    says(verb + ' names the unacknowledged owned member', reply.reason, /act101/);
}
check('disable still records the requested persistent policy', uci.get('network', 'act101', 'auto'), '0');

let rejectedDown = 0;
let attemptedUp = 0;
fakeBus.addObject('network.interface.act101', {
    down: { args: {}, call: function(req) { rejectedDown++; return 7; } },
    up: { args: {}, call: function(req) { attemptedUp++; return {}; } }
});
let stoppedRedial = actions.run({ action: 'redial', sections: [ 'act101' ] });
check('redial reports an unacknowledged down', stoppedRedial.ok, false);
check('redial tried its down exactly once', rejectedDown, 1);
check('redial does not issue up after an unacknowledged down', attemptedUp, 0);

let successfulDown = 0;
let refusedUp = 0;
fakeBus.addObject('network.interface.act101', {
    down: { args: {}, call: function(req) { successfulDown++; return {}; } },
    up: { args: {}, call: function(req) { refusedUp++; return 6; } }
});
let partialRedial = actions.run({ action: 'redial', sections: [ 'act101' ] });
check('redial reports an unacknowledged up after acknowledged down', partialRedial.ok, false);
check('the partial redial performed its down', successfulDown, 1);
check('the partial redial attempted its up', refusedUp, 1);
says('partial redial identifies its unacknowledged stage', partialRedial.reason, /up/);

let before = fakeNetifd.routerCounts().up;
let mixedReply = actions.run({ action: 'up', id: PREFIX, sections: [ 'act101', 'act102', 'wan' ] });
check('one rejected member makes the overall action incomplete', mixedReply.ok, false);
check('an independent owned member is still attempted', fakeNetifd.routerCounts().up, before + 1);
check('an unrelated WAN remains skipped', mixedReply.skipped[0], 'wan');
check('the action never arms a rollback guard', length(armed), 0);
report();
