// Creating, checking, editing and deleting v2 PPPoE pools, for real.
//
// The derivations are what this is for: which sections a pool writes, what
// every option says, which MAC a member is assigned, what joins the zone -
// and that an edit rewrites exactly the difference while a delete removes
// exactly what the create added. Every one of those is one spelling mistake
// away from overwriting somebody's interface, and none of it is visible to a
// compiler.
//
// The daemon runs against the probe lib's uci and fs: uci stores what it is
// told, fs serves a seeded /sys/class/net, and no ubus and no system() exist
// here - so netifd state is simply absent and every member reads as down,
// which is enough for everything but the dump-driven states.

import { chmod, seed, readfile } from 'fs';
import { cursor } from 'uci';


import { check, report, says } from 'probe';
import * as actions from 'bm.pppoe.ctl.actions';
import * as live from 'bm.pppoe.ctl.live';
import * as naming from 'bm.model.pool_naming';
import * as pools from 'bm.pppoe.ctl.pools';
import * as reads from 'bm.pppoe.ctl.sessions';
import * as records from 'bm.pppoe.ctl.records';
import * as settings from 'bm.pppoe.ctl.settings';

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

function poolCreate(args) {
	let answer = null;

	pools.create(args, (reply) => {
		answer = reply;

		return reply;
	});

	return answer;
};

function poolDelete(args) {
	let answer = null;

	pools.remove(args, (reply) => {
		answer = reply;

		return reply;
	});

	return answer;
};

function poolSet(args) {
	let answer = null;

	pools.set(args, (reply) => {
		answer = reply;

		return reply;
	});

	return answer;
};

function settingsSet(args) {
	let answer = null;

	settings.set(args, (reply) => {
		answer = reply;

		return reply;
	});

	return answer;
};


function hasFinding(result, level, needle) {
	if (type(result.findings) != 'array')
		return false;

	for (let one in result.findings) {
		if (one.level == level && index(one.label, needle) >= 0)
			return true;
	}

	return false;
};

function networks(uci, zone) {
	let value = uci.get('firewall', zone, 'network');
	if (type(value) == 'array')
		return join(',', value);
	return type(value) == 'string' ? value : '';
};

/**
 * What a zone matches by device, which is how a pool joins one now.
 *
 * fw4 runs `fw4 -q network <name>` on every ifup and reloads the whole firewall
 * when that name is in a zone's `list network`, so a pool of five hundred
 * sessions coming up was up to five hundred full reloads. One `pppoe-<prefix>+`
 * pattern - fw4's own wildcard - matches every session's device by name,
 * including ones that dial after the ruleset was built, and the hotplug finds
 * nothing to reload for.
 */
function devices(uci, zone) {
	let value = uci.get('firewall', zone, 'device');
	if (type(value) == 'array')
		return join(',', value);
	return type(value) == 'string' ? value : '';
};

// The carrier the pools dial over, as sysfs tells it.
seed('/sys/class/net/eth1/address', 'aa:bb:cc:dd:ee:ff\n');
seed('/sys/class/net/eth1/operstate', 'up\n');

let uci = cursor();

// The shipped conffile, as a router that has this package installed holds it.
// `/etc/config/bm_pppoe` carries `config pppoe 'main'` and nothing else until a
// pool is created (`packages/bm-pppoe-pool/files/etc/config/bm_pppoe`), and the
// fixture has to say so since T47: `api/uci`'s writes LOAD the package before
// they touch it (`api/uci_edit.uc:61`), so a store that has never heard of
// `bm_pppoe` is a router with no conffile, which is not a router this package
// is installed on.
uci.set('bm_pppoe', 'main', 'pppoe');

// And the network every router has, which a create asks for before it writes.
uci.set('network', 'lan', 'interface');

// And the two the firewall half needs, for the same reason: a stock
// `/etc/config/firewall` with the `lan` zone every OpenWrt ships, so
// `api/firewall.zones()` has a package to read and `lanZone()` answers from a
// real zone rather than from the controller's fallback; and a `/proc/version`
// at or above 4.10, because `mtu_fix` below that makes fw4 skip the WHOLE zone
// and `api/firewall.ensureZone` refuses to write it (`firewall4-src/root/usr/share/ucode/fw4.uc:2039-2042`). A
// pool asks for `mtu_fix` by default, so a fixture without a kernel version is
// a fixture where no pool zone can be written at all.
uci.set('firewall', 'cfglan', 'zone');
uci.set('firewall', 'cfglan', 'name', 'lan');
uci.set('firewall', 'cfglan', 'network', [ 'lan' ]);
seed('/proc/version', 'Linux version 6.6.73 (buildbot@builder) #0 SMP' + chr(10));


// ------------------------------------------------------------- derivations
// The MAC formula, pinned to fixed inputs. If this check moves, every pool in
// the field redials on the next reconcile - so it must never move by surprise.
check('mac formula vlan 101', naming.macFor('aa:bb:cc:dd:ee:ff', 'fpt1', 101), '02:a6:65:b8:00:65');
check('mac formula vlan 102', naming.macFor('aa:bb:cc:dd:ee:ff', 'fpt1', 102), '02:a6:65:b8:00:66');
check('mac formula is carrier-cased', naming.macFor('AA:BB:CC:DD:EE:FF', 'fpt1', 101), '02:a6:65:b8:00:65');
check('direct device name', naming.directDeviceFor('eth1', 7), 'eth1m7');
check('host uniq formula slot 1', naming.hostUniqFor('', 'dir1', 1), '646972313a31');
check('host uniq keeps a user base', naming.hostUniqFor('aabb', 'dir1', 1), 'aabb0001');

check('section name', naming.sectionFor('fpt', 101), 'fpt101');
check('vlan 0 section name', naming.sectionFor('fpt', 0), 'fpt0');
check('vlan parse', naming.vlanOfSection('fpt', 'fpt101'), 101);
check('vlan parse refuses a leading zero', naming.vlanOfSection('fpt', 'fpt0101'), null);
check('vlan parse refuses the old five-digit shape', naming.vlanOfSection('ppp', 'ppp00007'), null);

// ------------------------------------------------------------------ create
let made = poolAdd({
	id: 'fpt1', mode: 'multi', prefix: 'fpt', carrier: 'eth1',
	username: 'u@isp', password: 'pw1', table_base: 10000,
	keepalive: '5 1', zone: 'bmwanpool',
	members: [ { vlan: 101 }, { vlan: 102 }, { vlan: 0 } ]
});

check('create ok', made.ok, true);
check('create count', made.created, 3);

check('interface proto', uci.get('network', 'fpt101', 'proto'), 'pppoe');
check('interface device', uci.get('network', 'fpt101', 'device'), 'eth1.101');
check('interface username', uci.get('network', 'fpt101', 'username'), 'u@isp');
check('interface password', uci.get('network', 'fpt101', 'password'), 'pw1');
check('interface table', uci.get('network', 'fpt101', 'ip4table'), '10101');
check('interface metric', uci.get('network', 'fpt101', 'metric'), '10101');
check('interface ipv6 defaults off', uci.get('network', 'fpt101', 'ipv6'), '0');
check('interface peerdns off', uci.get('network', 'fpt101', 'peerdns'), '0');
check('interface keepalive written when set', uci.get('network', 'fpt101', 'keepalive'), '5 1');
check('interface mtu absent when unset', uci.get('network', 'fpt101', 'mtu'), null);

// Section names via the derive functions, which exercises them here too.
let dev101 = naming.deviceSection('fpt1', 101);
check('device section name', dev101, 'bmd_fpt1_101');
check('tagged device type', uci.get('network', dev101, 'type'), '8021q');
check('tagged device parent', uci.get('network', dev101, 'ifname'), 'eth1');
check('tagged device vid', uci.get('network', dev101, 'vid'), '101');
check('tagged device name', uci.get('network', dev101, 'name'), 'eth1.101');
check('tagged device golden mac', uci.get('network', dev101, 'macaddr'), '02:a6:65:b8:00:65');
check('second member golden mac', uci.get('network', naming.deviceSection('fpt1', 102), 'macaddr'), '02:a6:65:b8:00:66');

check('untagged dials the bare carrier', uci.get('network', 'fpt0', 'device'), 'eth1');
check('untagged has no device section', uci.get('network', naming.deviceSection('fpt1', 0)), null);
check('untagged table is the base', uci.get('network', 'fpt0', 'ip4table'), '10000');

check('zone exists', uci.get('firewall', 'bmwanpool', 'name'), 'bmwanpool');
check('zone rejects input', uci.get('firewall', 'bmwanpool', 'input'), 'REJECT');
check('zone masquerades', uci.get('firewall', 'bmwanpool', 'masq'), '1');
check('the zone matches the pool by device pattern', devices(uci, 'bmwanpool'), 'pppoe-fpt+');
check('and names no member one by one', networks(uci, 'bmwanpool'), '');
check('forwarding src', uci.get('firewall', 'bmfwd', 'src'), 'lan');
check('forwarding dest', uci.get('firewall', 'bmfwd', 'dest'), 'bmwanpool');

check('record mode', uci.get('bm_pppoe', 'fpt1', 'mode'), 'multi');
check('record member section', uci.get('bm_pppoe', naming.memberSection('fpt1', 101), 'vlan'), '101');
check('record member carries no account in multi', uci.get('bm_pppoe', naming.memberSection('fpt1', 101), 'username'), null);

// ------------------------------------------------------------- the refusals
let clash = pools.check({
	id: 'fpt2', mode: 'multi', prefix: 'fpt', carrier: 'eth1',
	username: 'x@isp', password: 'x', members: [ { vlan: 300 } ]
});
check('a shared prefix is refused', clash.ok, false);
check('and names the pool holding it', hasFinding(clash, 'error', 'already uses the prefix fpt'), true);

let taken = pools.check({
	id: 'vnpt', mode: 'multi', prefix: 'vnp', carrier: 'eth1',
	username: 'x@isp', password: 'x', members: [ { vlan: 101 } ]
});
check('a taken (carrier, vlan) is refused', taken.ok, false);
check('and says which pool owns it', hasFinding(taken, 'error', 'already belongs to pool fpt1'), true);

let sharedMac = pools.check({
	id: 'fpt9', mode: 'multi', prefix: 'fpn', carrier: 'eth1', mac_mode: 'inherit',
	username: 'x@isp', password: 'x', members: [ { vlan: 300 }, { vlan: 301 } ]
});
check('multi inherit is a warning, not a refusal', sharedMac.ok, true);
check('and warns about the shared MAC', hasFinding(sharedMac, 'warning', 'Every VLAN presents the carrier MAC'), true);

let twice = pools.check({
	id: 'fpt9', mode: 'multi', prefix: 'fpn', carrier: 'eth1',
	username: 'x@isp', password: 'x', members: [ { vlan: 300 }, { vlan: 300 } ]
});
check('a duplicate vlan is refused', hasFinding(twice, 'error', 'listed twice'), true);

let missing = pools.check({
	id: 'fpt9', mode: 'single', prefix: 'fpn', carrier: 'eth1',
	members: [ { vlan: 300, user: 'a@x' } ]
});
check('single without a password is refused', hasFinding(missing, 'error', 'no password'), true);

let offTable = pools.check({
	id: 'fpt9', mode: 'multi', prefix: 'fpn', carrier: 'eth1',
	username: 'x@isp', password: 'x', table_base: 65000, members: [ { vlan: 1000 } ]
});
check('a table past 65535 is refused', hasFinding(offTable, 'error', 'beyond 65535'), true);

uci.set('network', 'wan6', 'interface');
uci.set('network', 'wan6', 'proto', 'static');
let squatted = pools.check({
	id: 'wanp', mode: 'multi', prefix: 'wan', carrier: 'eth1',
	username: 'x@isp', password: 'x', members: [ { vlan: 6 } ]
});
check('a derived name that already exists is refused', hasFinding(squatted, 'error', 'wan6 already exists'), true);

let badKeepalive = pools.check({
	id: 'fpt9', mode: 'multi', prefix: 'fpn', carrier: 'eth1',
	username: 'x@isp', password: 'x', keepalive: 'abc', members: [ { vlan: 300 } ]
});
check('junk keepalive is refused', hasFinding(badKeepalive, 'error', 'Keepalive'), true);

let badUniq = pools.check({
	id: 'fpt9', mode: 'multi', prefix: 'fpn', carrier: 'eth1',
	username: 'x@isp', password: 'x', host_uniq: 'zz', members: [ { vlan: 300 } ]
});
check('junk host_uniq is refused', hasFinding(badUniq, 'error', 'Host-Uniq'), true);

let sane = pools.check({
	id: 'fpt1', keepalive: '10 3'
});
check('a partial check against a stored pool passes', sane.ok, true);
check('the standing tagged/untagged note is on every report', hasFinding(sane, 'info', 'Tagged and untagged'), true);
check('multi mode always warns about sharing', hasFinding(sane, 'warning', 'share one account'), true);

// ------------------------------------------------------------------- edits
let repriced = poolSet({ id: 'fpt1', password: 'pw2' });
check('password change ok', repriced.ok, true);
check('password change rewrites every member', repriced.changed.rewritten, 3);
check('and the sections say so', uci.get('network', 'fpt102', 'password'), 'pw2');

let reshaped = poolSet({ id: 'fpt1', members: [ { vlan: 101 }, { vlan: 103 } ] });
check('member edit ok', reshaped.ok, true);
check('member edit added 103', join(',', reshaped.changed.added), '103');
check('member edit removed 0 and 102', join(',', reshaped.changed.removed), '0,102');
check('the new member is written', uci.get('network', 'fpt103', 'username'), 'u@isp');
check('the new member mac is the golden one', uci.get('network', naming.deviceSection('fpt1', 103), 'macaddr'), '02:a6:65:b8:00:67');
check('the removed member is gone', uci.get('network', 'fpt102'), null);
check('its device is gone', uci.get('network', naming.deviceSection('fpt1', 102)), null);
check('the untagged member is gone too', uci.get('network', 'fpt0'), null);
check('the zone still matches the pool, whatever its members are', devices(uci, 'bmwanpool'), 'pppoe-fpt+');
check('the kept member kept its password', uci.get('network', 'fpt101', 'password'), 'pw2');

// AND REWROTE NOTHING IT DID NOT HAVE TO - which is manual test 46's actual
// promise ("the other five never dropped") and had no assertion anywhere in
// this tree until T52 went looking for one.
//
// `bm/pppoe/ctl/network.uc:83 same()` is the whole of it: `writeSection` marks
// a section changed only where `same()` says an option moved, and `reconcile`
// counts `rewritten` only for a section it marked. Break `same()` so it always
// answers false and every kept member's section is `set` again on every
// reconcile - on a router that is netifd rewriting, and bouncing, up to five
// hundred live sessions because somebody changed a pool's label. The uci state
// afterwards is IDENTICAL either way, which is why nothing else here notices:
// `packages/ci/probes/pool-lifecycle.uc:299`'s `rewritten == 3` is a password change where all three genuinely
// moved, and it stays 3 with `same()` broken. This is the one line that moves.
check('and rewrote none of the members it kept', reshaped.changed.rewritten, 0);

let modeFlip = poolSet({ id: 'fpt1', mode: 'single' });
check('a mode change is refused', modeFlip.ok, false);
check('and says why', hasFinding(modeFlip, 'error', 'mode of a pool cannot change'), true);

let macFlip = pools.check({ id: 'fpt1', mac_mode: 'inherit' });
check('switching multi to inherit is a warning, not a refusal', macFlip.ok, true);
check('and the standing MAC warning is on the report', hasFinding(macFlip, 'warning', 'Every VLAN presents the carrier MAC'), true);

// ------------------------------------------- the second pool, mode single
let second = poolAdd({
	id: 'vnpt', mode: 'single', prefix: 'vnp', carrier: 'eth1', mac_mode: 'inherit',
	table_base: 20000, zone: 'bmwanpool',
	members: [
		{ vlan: 201, user: 'a@vnpt', pass: 'p1' },
		{ vlan: 202, user: 'b@vnpt', pass: 'p2' }
	]
});

check('single create ok', second.ok, true);
check('single member account is its own', uci.get('network', 'vnp201', 'username'), 'a@vnpt');
check('single member table', uci.get('network', 'vnp202', 'ip4table'), '20202');
check('inherit writes no macaddr', uci.get('network', 'bmd_vnpt_201', 'macaddr'), null);
check('but still writes the tagged device', uci.get('network', 'bmd_vnpt_201', 'vid'), '201');
check('single member record carries its account', uci.get('bm_pppoe', 'vnpt_201', 'username'), 'a@vnpt');
check('a shared zone matches both pools', devices(uci, 'bmwanpool'), 'pppoe-fpt+,pppoe-vnp+');

let retyped = poolSet({
	id: 'vnpt',
	members: [ { vlan: 201 }, { vlan: 203, user: 'c@vnpt', pass: 'p3' } ]
});
check('single member edit ok', retyped.ok, true);
check('a kept member keeps its account without retyping', uci.get('network', 'vnp201', 'username'), 'a@vnpt');
check('the new member has its own', uci.get('network', 'vnp203', 'username'), 'c@vnpt');
check('the dropped member is gone', uci.get('network', 'vnp202'), null);

// ----------------------------------------------------- status and actions
// A section deleted by hand is a member shown, not a member lost.
uci.delete('network', 'fpt101');
live.pass();

let rows = reads.rows({ id: 'fpt1', scope: '' });
check('every member has a row', length(rows.sessions), 2);
check('the missing section reads unwritten', rows.sessions[0].status, 'unwritten');
check('the row still knows its table', rows.sessions[0].table, 10101);
check('the row still knows its mac', rows.sessions[0].mac, '02:a6:65:b8:00:65');
check('the written member reads down', rows.sessions[1].status, 'down');

let flagged = reads.rows({ id: '', scope: 'attention' });
check('attention scope is the unwritten row', length(flagged.sessions), 1);

// Any edit repairs an unwritten member, because the reconciler only ever
// writes the whole difference.
let repaired = poolSet({ id: 'fpt1' });
check('a no-op set repairs the missing section', join(',', repaired.changed.added), '101');
check('and the section is back', uci.get('network', 'fpt101', 'ip4table'), '10101');

let stopped = actions.run({ action: 'disable', sections: [ 'fpt103' ] });
check('disable without a bus cannot acknowledge the request', stopped.ok, false);
says('disable identifies the unacknowledged member', stopped.reason, /did not acknowledge: fpt103 \(down\)/);
says('disable discloses the configuration already saved', stopped.reason, /configuration was saved/);
check('disable is option auto 0', uci.get('network', 'fpt103', 'auto'), '0');

let after = reads.rows({ id: 'fpt1', scope: '' });
check('a disabled member reads stopped', after.sessions[1].status, 'stopped');

let resumed = actions.run({ action: 'enable', sections: [ 'fpt103' ] });
check('enable without a bus cannot acknowledge the request', resumed.ok, false);
says('enable identifies the unacknowledged member', resumed.reason, /did not acknowledge: fpt103 \(up\)/);
says('enable discloses the configuration already saved', resumed.reason, /configuration was saved/);
check('enable clears the mark', uci.get('network', 'fpt103', 'auto'), null);

let foreign = actions.run({ action: 'down', sections: [ 'wan6' ] });
check('a section outside every pool is refused', foreign.ok, false);

// ------------------------------------------------------------ the payload
// 0600, because that is what the door demands since T47: `api/fs.takePayload`
// lstats the path, refuses a symlink, refuses an owner other than root and
// refuses any mode but 0600 - three checks the flat `takePayload` never made,
// on the one road a password reaches this daemon as a file. The fake's default
// for a seeded file is 0644, which is exactly the case the third check exists
// to refuse, so a fixture that did not chmod would be a fixture asserting the
// old door.
seed('/tmp/spec-x', '{"mode":"multi","prefix":"tst","carrier":"eth1","username":"t@isp","password":"tp","table_base":30000,"members":[{"vlan":50}]}');
chmod('/tmp/spec-x', 0o600);
let fromFile = poolCreate({ id: 'tst1', source: '/tmp/spec-x' });
check('create from a file ok', fromFile.ok, true);
check('the payload was consumed', readfile('/tmp/spec-x'), null);
check('and the pool exists', uci.get('network', 'tst50', 'username'), 't@isp');

let outside = poolCreate({ id: 'tst2', source: '/etc/passwd' });
check('a payload outside /tmp is refused', outside.ok, false);
says('and says where payloads live', outside.reason, /directly in \/tmp/);

// ---------------------------------------------------------------- info
// Pools are found by id, not by index: a record rewrite moves the section to
// the end of the file, and file order is all info promises.
function poolTold(told, id) {
	for (let one in told.pools) {
		if (one.id == id)
			return one;
	}
	return null;
};

let told = reads.info();
let fptTold = poolTold(told, 'fpt1');
// Against the module's own constant rather than a literal. The literal was a
// second place the release number lived, and `npm run packages:check` - which
// holds packages/version.json as the one source of truth - does not read probe
// files, so a version bump left this the only red thing in the tree and said
// nothing about why.
check('info release', told.release, reads.RELEASE);

// The member lists are eighty bytes a session and twenty pools of five hundred
// is most of the megabyte a ubus reply has, so a caller that wants the counts
// alone says so. Absent means yes, because that is what every caller written
// before the key did.
check('info lists the members by default', type(fptTold.memberList), 'array');
check('and leaves them out when asked to', type(poolTold(reads.info(false), 'fpt1').memberList), null);
check('while still counting them', poolTold(reads.info(false), 'fpt1').members, fptTold.members);
check('info api version', told.apiVersion, 6);
check('info lists every pool', length(told.pools), 3);
check('info never carries a password', exists(fptTold, 'password'), false);
check('info says one is set', fptTold.hasPassword, true);
check('info counts members', fptTold.members, 2);
check('info carries the member list', fptTold.memberList[0].vlan, 101);

// ---------------------------------------------------------------- settings
let tuned = settingsSet({ counter_interval: 60 });
check('settings set ok', tuned.ok, true);
check('settings are written', uci.get('bm_pppoe', 'main', 'counter_interval'), '60');
check('settings are applied', settings.get().counter_interval, 60);

let refused = settingsSet({ redial_batch: 0 });
check('settings out of range are refused', refused.ok, false);

// ---------------------------------------------------------------- delete
let goneFirst = poolDelete({ id: 'fpt1' });
check('delete ok', goneFirst.ok, true);
check('delete removed both members', goneFirst.removed, 2);
check('its sections are gone', uci.get('network', 'fpt101'), null);
check('its devices are gone', uci.get('network', naming.deviceSection('fpt1', 103)), null);
check('its record is gone', uci.get('bm_pppoe', 'fpt1'), null);
check('its member records are gone', uci.get('bm_pppoe', naming.memberSection('fpt1', 101)), null);
check('a deleted pool takes its pattern and leaves the others', devices(uci, 'bmwanpool'), 'pppoe-vnp+,pppoe-tst+');
check('the forwarding survives for it', uci.get('firewall', 'bmfwd', 'dest'), 'bmwanpool');
check('the neighbour pool is untouched', uci.get('network', 'vnp201', 'username'), 'a@vnpt');

poolDelete({ id: 'tst1' });
let goneLast = poolDelete({ id: 'vnpt' });
check('the last delete ok', goneLast.ok, true);
check('the empty zone goes with it', uci.get('firewall', 'bmwanpool'), null);
check('and the forwarding goes too', uci.get('firewall', 'bmfwd'), null);
check('the foreign section outlives everything', uci.get('network', 'wan6', 'proto'), 'static');

// ----------------------------------------------------- direct carrier mode
// After the VLAN pools are gone, so they cannot collide on a prefix or a
// zone membership. inherit shares the carrier and derives Host-Uniq; auto
// writes one macvlan per slot.
let inheritDirectSpec = {
	id: 'dinh', mode: 'multi', prefix: 'din', carrier: 'eth1',
	carrier_mode: 'direct', mac_mode: 'inherit',
	username: 'u@isp', password: 'pw', table_base: 40000, zone: 'bmwanpool',
	members: [ { vlan: 1 }, { vlan: 2 } ]
};
let inheritDirectCheck = pools.check(inheritDirectSpec);
check('direct inherit check ok', inheritDirectCheck.ok, true);
check('direct inherit warns about the shared MAC', hasFinding(inheritDirectCheck, 'warning', 'Every session shares the carrier MAC'), true);

let inheritDirect = poolAdd(inheritDirectSpec);
check('direct inherit create ok', inheritDirect.ok, true);
check('direct inherit dials the bare carrier', uci.get('network', 'din1', 'device'), 'eth1');
check('direct inherit writes no device section', uci.get('network', naming.deviceSection('dinh', 1)), null);
check('direct inherit writes a derived Host-Uniq', uci.get('network', 'din1', 'host_uniq'), naming.hostUniqFor('', 'dinh', 1));
check('direct inherit second slot has its own Host-Uniq', uci.get('network', 'din2', 'host_uniq'), naming.hostUniqFor('', 'dinh', 2));

let slotZero = pools.check({
	id: 'dir9', mode: 'multi', prefix: 'dxz', carrier: 'eth1',
	carrier_mode: 'direct', mac_mode: 'inherit',
	username: 'x@isp', password: 'x', members: [ { vlan: 0 } ]
});
check('direct refuses slot 0', hasFinding(slotZero, 'error', 'A slot has to be 1 to 4094'), true);

poolDelete({ id: 'dinh' });

let autoDirectSpec = {
	id: 'daut', mode: 'multi', prefix: 'dau', carrier: 'eth1',
	carrier_mode: 'direct', mac_mode: 'auto',
	username: 'u@isp', password: 'pw', table_base: 41000, zone: 'bmwanpool',
	members: [ { vlan: 7 } ]
};
let autoDirectCheck = pools.check(autoDirectSpec);
check('direct auto check ok', autoDirectCheck.ok, true);
check('direct auto notes the macvlan', hasFinding(autoDirectCheck, 'info', 'One macvlan and one derived MAC per slot'), true);

let autoDirect = poolAdd(autoDirectSpec);
check('direct auto create ok', autoDirect.ok, true);
check('direct auto dials a macvlan', uci.get('network', 'dau7', 'device'), naming.directDeviceFor('eth1', 7));
check('direct auto device type', uci.get('network', naming.deviceSection('daut', 7), 'type'), 'macvlan');
check('direct auto device parent', uci.get('network', naming.deviceSection('daut', 7), 'ifname'), 'eth1');
check('direct auto device name', uci.get('network', naming.deviceSection('daut', 7), 'name'), 'eth1m7');
check('direct auto golden mac', uci.get('network', naming.deviceSection('daut', 7), 'macaddr'), naming.macFor('aa:bb:cc:dd:ee:ff', 'daut', 7));
check('direct auto also writes Host-Uniq', uci.get('network', 'dau7', 'host_uniq'), naming.hostUniqFor('', 'daut', 7));

poolDelete({ id: 'daut' });
check('direct cleanup removes the zone', uci.get('firewall', 'bmwanpool'), null);

// ------------------------------------ a pool carrying a one-to-one binding

// The gate that was only ever half there. `poolDelete` has refused since 3.0.0
// while a *binding instance* hands clients across the pool's carrier - and a
// pool can equally be carrying a binding that names one session by hand.
// Deleting the pool under one of those took the session away and left the
// binding holding an address with no way out, silently. `poolSet` had no gate
// at all: an edit that dropped a slot did the same thing without even the
// instance check.

uci.set('bm_pppoe', 'held', 'pool');
uci.set('bm_pppoe', 'held', 'prefix', 'hld');
uci.set('bm_pppoe', 'held', 'mode', 'multi');
uci.set('bm_pppoe', 'held', 'zone', 'bmwanpool');
uci.set('bm_pppoe', 'held', 'username', 'u');
uci.set('bm_pppoe', 'held', 'password', 'p');
uci.set('bm_pppoe', 'held', 'carrier', 'eth1');
uci.set('bm_pppoe', 'held', 'table_base', '10000');

for (let vlan in [ 101, 102, 103 ]) {
	let name = sprintf('m%d', vlan);
	uci.set('bm_pppoe', name, 'member');
	uci.set('bm_pppoe', name, 'pool', 'held');
	uci.set('bm_pppoe', name, 'vlan', sprintf('%d', vlan));
}

// One binding by hand onto the middle session, and one switched off onto the
// last - a section somebody turned off is still their configuration and still
// points at something about to stop existing.
uci.set('bm_wanbind', 'desk', 'direct');
uci.set('bm_wanbind', 'desk', 'ip', '192.0.2.40');
uci.set('bm_wanbind', 'desk', 'wan', 'hld102');

uci.set('bm_wanbind', 'spare', 'direct');
uci.set('bm_wanbind', 'spare', 'ip', '192.0.2.41');
uci.set('bm_wanbind', 'spare', 'wan', 'hld103');
uci.set('bm_wanbind', 'spare', 'enabled', '0');

let dropped = poolSet({ id: 'held', members: [ { vlan: 101 } ] });

check('an edit that drops a bound session is refused', dropped.ok, false);
says('and names the binding that would be left holding nothing',
	dropped.reason, /desk/);
says('the one that is switched off too, marked as such', dropped.reason, /spare \(off\)/);
check('and the pool still has all three members', length(records.pool('held').members), 3);

// With `force` it goes, and says what it left behind rather than being silent
// about it.
let forced = poolSet({ id: 'held', members: [ { vlan: 101 }, { vlan: 102 } ], force: true });

check('force lets the edit through', forced.ok, true);
check('and the member is gone', length(records.pool('held').members), 2);

// ------------------------------------ moving the carrier out from under one

// `poolDelete` refuses while an instance hands clients across this pool's
// carrier. `poolSet` could do the same damage by a different verb and asked
// nobody: change `carrier` and every session moves to a port the instance is
// not looking at, so its pool empties while the pass keeps writing the
// fail-closed catch-all - the whole LAN off, from an edit answered `ok`.

// A second port for it to move to. Only eth1 is seeded this far up the file,
// and an unknown carrier is refused by validation before this gate is ever
// reached - which would have made the refusal below say nothing about binders.
seed('/sys/class/net/eth2/address', 'aa:bb:cc:dd:ee:f2\n');
seed('/sys/class/net/eth2/operstate', 'up\n');

uci.set('bm_wanbind', 'floor', 'instance');
uci.set('bm_wanbind', 'floor', 'lan', 'lan');
uci.set('bm_wanbind', 'floor', 'carrier', 'eth1');

// First the trap, and it is not hypothetical: the overlap gate below was once
// written on the VALUE instead of the CHANGE and made a pool uneditable for
// ever. A password on a pool an instance uses is not a hazard and must not be
// refused.
let untouched = poolSet({ id: 'held', password: 'p2' });

check('an edit that leaves the carrier alone is still allowed', untouched.ok, true);
check('and it took effect', records.pool('held').password, 'p2');

let moved = poolSet({ id: 'held', carrier: 'eth2' });

check('moving the carrier under a running instance is refused', moved.ok, false);
says('in the same words the delete gate uses', moved.reason,
	/bm-wanbind instance floor hands clients to WANs on eth1/);
check('and the carrier did not move', records.pool('held').carrier, 'eth1');

let movedForce = poolSet({ id: 'held', carrier: 'eth2', force: true });

check('force moves it, as it does for a delete', movedForce.ok, true);
check('and the carrier really moved', records.pool('held').carrier, 'eth2');

// An instance that is switched off is not handing anybody anything.
uci.set('bm_wanbind', 'floor', 'carrier', 'eth2');
uci.set('bm_wanbind', 'floor', 'enabled', '0');

let offBinder = poolSet({ id: 'held', carrier: 'eth1' });

check('a switched-off instance does not hold the carrier still', offBinder.ok, true);

uci.delete('bm_wanbind', 'floor');

// The overlap gate, on the change rather than on the value. `held` sits at
// table_base 10000; move the binder's band on top of it and every later edit of
// this pool - a password, a label, one VLAN - was refused over a number nobody
// in this call had touched. A router upgraded from 2.4.x is exactly that
// router: the older Save wrote `option wan_table_base '10000'` whether anybody
// chose it or not, so the pool became uneditable for ever.
uci.set('bm_wanbind', 'main', 'wanbind');
uci.set('bm_wanbind', 'main', 'wan_table_base', '10000');

let relabelled = poolSet({ id: 'held', label: 'Upstairs' });

check('an edit that moves no number is not refused for an overlap already there',
	relabelled.ok, true);
check('and the edit really went in', uci.get('bm_pppoe', 'held', 'label'), 'Upstairs');

// Asked of the check, because `pool_set` carries findings only when it refuses.
// Still said, and still said in full - what is on disk is a real collision and a
// gate that let the edit through in silence would be the opposite mistake.
let stillSaid = pools.check({ id: 'held', label: 'Upstairs' });

check('the overlap is still reported, as a warning rather than a refusal',
	hasFinding(stillSaid, 'warning', 'overlaps'), true);
check('and it is not also reported as an error', hasFinding(stillSaid, 'error', 'overlaps'), false);

// And the call that actually moves the base onto the band still is refused,
// which is what keeps the line above from being satisfied by a gate that says
// nothing at all.
let onto = poolSet({ id: 'held', table_base: 9500 });

check('while a call that moves the base onto the band is refused', onto.ok, false);
check('and the number on disk is unchanged', uci.get('bm_pppoe', 'held', 'table_base'), '10000');

uci.delete('bm_wanbind', 'main', 'wan_table_base');

// The delete gate, on the binding that is still there.
let refusedDelete = poolDelete({ id: 'held' });

check('deleting a pool that carries a binding is refused', refusedDelete.ok, false);
says('naming the binding', refusedDelete.reason, /desk/);
says('and saying which side to fix it on', refusedDelete.reason, /WAN Binding/);
check('the pool is still there', records.pool('held') != null, true);

check('force deletes it', poolDelete({ id: 'held', force: true }).ok, true);
check('and the pool is gone', records.pool('held'), null);

uci.delete('bm_wanbind', 'desk');
uci.delete('bm_wanbind', 'spare');

// ------------------------------------- what the two daemons refuse each other

// One router, two writers, one table space. The pool owns its members' numbers
// and bm-wanbind owns the band it allocates WAN tables out of, and each has to
// refuse the other's - one side refusing while the other still allocated into
// it is the state this release removes.

function errorsOf(found, needle) {
	let out = [];

	for (let one in found.findings) {
		if (one.level == 'error' && index(one.label, needle) >= 0)
			push(out, one);
	}

	return out;
}

function findingOf(found, needle) {
	for (let one in found.findings) {
		if (index(one.label, needle) >= 0)
			return one;
	}

	return null;
}

// A base whose window reaches into the band bm-wanbind hands out from. The
// window is the base plus every VLAN a member could carry, whether or not those
// members exist yet: a pool that grows starts taking numbers nobody else may
// have.
let onTop = pools.check({
	id: 'clash', mode: 'multi', prefix: 'cls', carrier: 'eth1',
	username: 'u', password: 'p', table_base: 8000, members: [ { vlan: 1 } ]
});

check('a table base that reaches the binder\'s band is refused', onTop.ok, false);
says('and the sentence names both windows',
	findingOf(onTop, 'overlaps').label, /8000-12094.*9000-9999/);

// A base whose window starts on the last table of the band and nowhere else.
// One table of overlap is still two writers on that table, and an interval test
// open at one end reported it as clear - while the agent's mirror of the same
// check, closed at both ends, called the same router wrong.
let onTheEdge = pools.check({
	id: 'edge', mode: 'multi', prefix: 'edg', carrier: 'eth1',
	username: 'u', password: 'p', table_base: 9999, members: [ { vlan: 1 } ]
});

check('a window starting on the band\'s last table is refused', onTheEdge.ok, false);
says('and the sentence names the one table they share',
	findingOf(onTheEdge, 'overlaps').label, /9999-14093.*9000-9999/);


// A number a one-to-one binding is already stamped with.
uci.set('bm_wanbind', 'till', 'direct');
uci.set('bm_wanbind', 'till', 'ip', '192.0.2.50');
uci.set('bm_wanbind', 'till', 'wan', 'WAN0');
uci.set('bm_wanbind', 'till', 'table', '40007');

let claimed = pools.check({
	id: 'clash', mode: 'multi', prefix: 'cls', carrier: 'eth1',
	username: 'u', password: 'p', table_base: 40000, members: [ { vlan: 7 } ]
});

check('a table a binding is stamped with is refused', claimed.ok, false);

// The same collision on a VLAN this pool does not dial. The window is reserved
// for members that may never exist, and a router upgraded from a release whose
// binder allocated at 10000 has one of these on every pool it owns - so
// refusing here would leave this release unable to edit the configuration the
// last one wrote.
uci.set('bm_wanbind', 'till', 'direct');
uci.set('bm_wanbind', 'till', 'ip', '192.0.2.50');
uci.set('bm_wanbind', 'till', 'wan', 'WAN0');
uci.set('bm_wanbind', 'till', 'table', '40500');

let reserved = pools.check({
	id: 'clash', mode: 'multi', prefix: 'cls', carrier: 'eth1',
	username: 'u', password: 'p', table_base: 40000, members: [ { vlan: 7 } ]
});

check('a number inside the window that no member uses is not a refusal', reserved.ok, true);
check('but it is still said out loud', findingOf(reserved, 'already uses').level, 'warning');
says('naming the VLAN that would take it', findingOf(reserved, 'already uses').label, /VLAN 500/);

uci.delete('bm_wanbind', 'till');
says('and the sentence names the binding', findingOf(claimed, 'already uses').label, /till/);
says('and the VLAN that would take it', findingOf(claimed, 'already uses').label, /VLAN 7/);

uci.delete('bm_wanbind', 'till');

// And a base clear of everything passes, which is the assertion that keeps the
// three above from being satisfied by a check that refuses everything.
let clear = pools.check({
	id: 'clash', mode: 'multi', prefix: 'cls', carrier: 'eth1',
	username: 'u', password: 'p', table_base: 40000, members: [ { vlan: 7 } ]
});

check('a base clear of both is accepted', clear.ok, true);

// A harmless claim ahead of a real one. The claims arrive in a fixed order -
// every stamped binding first, then the interfaces in file order - and the loop
// used to report the first one it found and stop. On the reported router the
// first was a number nobody uses, so the collision behind it was never looked
// at: `check` answered ok, the edit committed, and two interfaces wrote routes
// into one table.
uci.set('bm_wanbind', 'idle', 'direct');
uci.set('bm_wanbind', 'idle', 'ip', '192.0.2.60');
uci.set('bm_wanbind', 'idle', 'wan', 'WAN0');
uci.set('bm_wanbind', 'idle', 'table', '40500');

uci.set('bm_wanbind', 'live', 'direct');
uci.set('bm_wanbind', 'live', 'ip', '192.0.2.61');
uci.set('bm_wanbind', 'live', 'wan', 'WAN1');
uci.set('bm_wanbind', 'live', 'table', '40007');

// And the interface that binding leaves by, carrying the same number - which is
// what the binder writes: `option table` on the section and `option ip4table` on
// the WAN, one number in two files. Counted as two claims, one collision was
// reported twice, three names for one number filled the budget, and a different
// collision went unnamed behind them.
uci.set('network', 'WAN7', 'interface');
uci.set('network', 'WAN7', 'proto', 'dhcp');
uci.set('network', 'WAN7', 'ip4table', '40007');

let masked = pools.check({
	id: 'clash', mode: 'multi', prefix: 'cls', carrier: 'eth1',
	username: 'u', password: 'p', table_base: 40000, members: [ { vlan: 7 } ]
});

check('a collision behind a harmless claim is still refused', masked.ok, false);
check('and it is the error, not the warning that came first',
	findingOf(masked, 'already uses').level, 'error');
says('naming the member that would take the number',
	findingOf(masked, 'already uses').label, /VLAN 7/);
says('and every owner of that one number, on one line',
	findingOf(masked, 'already uses').label, /binding live and WAN7/);
check('so one table is one finding', length(errorsOf(masked, 'already uses')), 1);

uci.delete('bm_wanbind', 'idle');
uci.delete('bm_wanbind', 'live');
uci.delete('network', 'WAN7');

// ------------------------------------------------- one prefix starting another

// `fpt` and `fpt2` both derive a legal name for `fpt2101`, and fw4 turns the
// zone's `pppoe-fpt+` into a wildcard that claims every session of the longer
// prefix too. In one zone that is harmless; across two it puts a member of one
// pool in the other's zone, masquerading through it.
uci.set('bm_pppoe', 'first', 'pool');
uci.set('bm_pppoe', 'first', 'mode', 'multi');
uci.set('bm_pppoe', 'first', 'prefix', 'ab');
uci.set('bm_pppoe', 'first', 'zone', 'bmwanpool');
uci.set('bm_pppoe', 'first', 'carrier', 'eth1');
uci.set('bm_pppoe', 'first', 'username', 'u');
uci.set('bm_pppoe', 'first', 'password', 'p');
uci.set('bm_pppoe', 'first', 'table_base', '50000');

uci.set('bm_pppoe', 'firstm', 'member');
uci.set('bm_pppoe', 'firstm', 'pool', 'first');
uci.set('bm_pppoe', 'firstm', 'vlan', '10');

let crossZone = pools.check({
	id: 'second', mode: 'multi', prefix: 'abc', carrier: 'eth1', zone: 'bmwanpool2',
	username: 'u', password: 'p', table_base: 51000, members: [ { vlan: 11 } ]
});

check('a prefix that starts another pool\'s, in another zone, is refused', crossZone.ok, false);
says('and the sentence names both prefixes',
	findingOf(crossZone, 'starts the prefix').label, /ab.*abc/);

// The same pair in one zone is worth saying and not worth refusing.
let sameZone = pools.check({
	id: 'second', mode: 'multi', prefix: 'abc', carrier: 'eth1', zone: 'bmwanpool',
	username: 'u', password: 'p', table_base: 51000, members: [ { vlan: 11 } ]
});

check('the same pair in one zone is allowed', sameZone.ok, true);
check('and still said out loud', findingOf(sameZone, 'starts the prefix').level, 'info');

// A pool whose prefix merely starts this one, ahead of the pool that holds the
// identical prefix. The overlap is only worth an `info` in one zone - and it
// used to end the loop, so the duplicate below it was never seen and two pools
// derived one set of interface names.
uci.set('bm_pppoe', 'dup', 'pool');
uci.set('bm_pppoe', 'dup', 'mode', 'multi');
uci.set('bm_pppoe', 'dup', 'prefix', 'abc');
uci.set('bm_pppoe', 'dup', 'zone', 'bmwanpool');
uci.set('bm_pppoe', 'dup', 'carrier', 'eth1');
uci.set('bm_pppoe', 'dup', 'username', 'u');
uci.set('bm_pppoe', 'dup', 'password', 'p');
uci.set('bm_pppoe', 'dup', 'table_base', '52000');

uci.set('bm_pppoe', 'dupm', 'member');
uci.set('bm_pppoe', 'dupm', 'pool', 'dup');
uci.set('bm_pppoe', 'dupm', 'vlan', '12');

let behind = pools.check({
	id: 'third', mode: 'multi', prefix: 'abc', carrier: 'eth1', zone: 'bmwanpool',
	username: 'u', password: 'p', table_base: 53000, members: [ { vlan: 11 } ]
});

// The delete gate and the binder's pool matcher have to agree about a macvlan.
// One learned the shape and the other did not, so an instance configured with
// `eth1m3` found the pool's sessions from its own side while this gate reported
// no instance on `eth1` at all - and let the pool go out from under it.
uci.set('bm_wanbind', 'mac9', 'instance');
uci.set('bm_wanbind', 'mac9', 'carrier', 'eth1m3');
uci.set('bm_wanbind', 'mac9', 'lan', 'lan');

let underneath = poolDelete({ id: 'first' });

check('a pool is not deleted under an instance riding one of its macvlans',
	underneath.ok, false);
says('and the refusal names the instance', underneath.reason, /mac9/);

uci.delete('bm_wanbind', 'mac9');

check('a prefix another pool already holds is refused', behind.ok, false);
says('and the sentence names the pool holding it',
	findingOf(behind, 'already uses the prefix').label, /dup/);
check('while the pool it merely starts is still mentioned',
	findingOf(behind, 'starts the prefix').level, 'info');

uci.delete('bm_pppoe', 'dup');
uci.delete('bm_pppoe', 'dupm');
uci.delete('bm_pppoe', 'first');
uci.delete('bm_pppoe', 'firstm');

report();
