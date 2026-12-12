// `bm.pppoe.model.desired`: what one pool should have in /etc/config/network.
//
// The derivation alone, with no reconciler under it. `pool-lifecycle.uc` proves
// the sections that actually land on a fake router; this proves what they are
// derived FROM, which is the half that has to be identical in three places -
// the reconciler that writes them, the remover that takes them away, and the
// status machine that decides whether what is there is what should be.
//
// WHAT IS NOT WRITTEN IS AS LOAD-BEARING AS WHAT IS. `option auto` is state,
// not configuration - it is how Disable is spelled, and a reconcile must not
// undo it - so it is absent here and the reconciler carries it over untouched.
// An option pppd has a good default for is likewise absent rather than
// repeated, which is what keeps `uci show network` as short as the pool is
// simple. Both are asserted below, because "an option nobody wrote" and "an
// option written empty" are the same length in a diff and not the same thing on
// a router.

import { desired, interfaceOptions } from 'bm.pppoe.model.desired';
import { fromSpec } from 'bm.pppoe.model.record';

import { check, says, report } from 'probe';

function rec(id, spec) {
	return fromSpec(id, spec, 1757000000);
}

/** The section names of one half of the answer, in order. */
function namesOf(part) {
	return join(',', sort(keys(part)));
}

// ------------------------------------------------------------------ vlan mode

let pool = rec('fpt1', {
	mode: 'multi', prefix: 'fpt', carrier: 'eth1', table_base: 10000,
	username: 'u@isp', password: 'pw',
	members: [ { vlan: 0 }, { vlan: 101 } ]
});

let want = desired(pool, 'aa:bb:cc:dd:ee:ff');

check('one interface section per member', namesOf(want.interfaces), 'fpt0,fpt101');
check('and a device section only for the tagged one', namesOf(want.devices), 'bmd_fpt1_101');

let tagged = want.interfaces.fpt101;

check('a member dials pppoe', tagged.proto, 'pppoe');
check('over the tagged device', tagged.device, 'eth1.101');
check('with the pool account in multi mode', tagged.username, 'u@isp');
check('and its password', tagged.password, 'pw');
check('its routing table is base + VLAN', tagged.ip4table, '10101');
check('and its metric is the same number', tagged.metric, '10101');

check('the untagged member dials the bare carrier', want.interfaces.fpt0.device, 'eth1');
check('and takes the base itself', want.interfaces.fpt0.ip4table, '10000');

let device = want.devices.bmd_fpt1_101;

check('the device section is an 802.1Q tag', device.type, '8021q');
check('on the carrier', device.ifname, 'eth1');
check('carrying the VLAN id', device.vid, '101');
check('named by the rule', device.name, 'eth1.101');
check('with the derived MAC, because mac_mode is auto', device.macaddr, '02:a6:65:b8:00:65');

// A carrier whose MAC could not be read is written WITHOUT `macaddr` rather
// than with a hash of nothing: the next reconcile with the MAC known adds it.
check('a carrier MAC nobody read writes no macaddr at all',
	exists(desired(pool, '').devices.bmd_fpt1_101, 'macaddr'), false);

// mac_mode inherit writes the device but never a MAC of its own.
let inherit = desired(rec('fpt1', {
	mode: 'multi', prefix: 'fpt', carrier: 'eth1', mac_mode: 'inherit',
	table_base: 10000, username: 'u@isp', password: 'pw', members: [ { vlan: 101 } ]
}), 'aa:bb:cc:dd:ee:ff');

check('mac_mode inherit still needs the tagged device',
	inherit.devices.bmd_fpt1_101.type, '8021q');
check('but derives no MAC for it',
	exists(inherit.devices.bmd_fpt1_101, 'macaddr'), false);

// --------------------------------------------------------------- direct mode

let direct = desired(rec('dir', {
	mode: 'multi', prefix: 'dir', carrier: 'eth1', carrier_mode: 'direct',
	table_base: 20000, username: 'u@isp', password: 'pw',
	members: [ { vlan: 1 }, { vlan: 2 } ]
}), 'aa:bb:cc:dd:ee:ff');

check('a direct pool with derived MACs rides one macvlan per slot',
	namesOf(direct.devices), 'bmd_dir_1,bmd_dir_2');
check('and the macvlan is a macvlan', direct.devices.bmd_dir_1.type, 'macvlan');
check('on the carrier', direct.devices.bmd_dir_1.ifname, 'eth1');
check('named per slot', direct.devices.bmd_dir_1.name, 'eth1m1');
check('the member dials over its own macvlan', direct.interfaces.dir1.device, 'eth1m1');

// Direct mode ALWAYS writes a Host-Uniq, derived per slot: the sessions may
// share one wire, and the tag is what lets each pppd pick its own PADO out of
// the broadcast replies.
check('every direct member gets a Host-Uniq of its own',
	direct.interfaces.dir1.host_uniq != direct.interfaces.dir2.host_uniq, true);
says('and it is raw hex', direct.interfaces.dir1.host_uniq, /^[0-9a-f]+$/);

let shared = desired(rec('dir', {
	mode: 'multi', prefix: 'dir', carrier: 'eth1', carrier_mode: 'direct',
	mac_mode: 'inherit', table_base: 20000, username: 'u@isp', password: 'pw',
	members: [ { vlan: 1 } ]
}), 'aa:bb:cc:dd:ee:ff');

check('sharing the carrier MAC needs NO device section at all',
	length(keys(shared.devices)), 0);
check('and the member dials the bare carrier', shared.interfaces.dir1.device, 'eth1');
check('still with a Host-Uniq, which is now the only thing telling them apart',
	length(shared.interfaces.dir1.host_uniq) > 0, true);

// ------------------------------------------------------- single-mode accounts

let single = desired(rec('vnp', {
	mode: 'single', prefix: 'vnp', carrier: 'eth1', table_base: 30000,
	username: 'pool@isp', password: 'poolpw',
	members: [ { vlan: 10, user: 'a@x', pass: 'p1' }, { vlan: 11, user: 'b@x', pass: 'p2' } ]
}), '');

check('a single pool writes the member\'s own account', single.interfaces.vnp10.username, 'a@x');
check('and its own password', single.interfaces.vnp10.password, 'p1');
check('the next member gets the next one', single.interfaces.vnp11.username, 'b@x');
check('THE POOL-LEVEL ACCOUNT IS NOT WRITTEN ANYWHERE',
	single.interfaces.vnp10.username != 'pool@isp', true);

// ---------------------------------------------------- what is deliberately absent

let bare = interfaceOptions(rec('fpt1', {
	mode: 'multi', prefix: 'fpt', carrier: 'eth1', table_base: 10000,
	username: 'u@isp', password: 'pw', members: [ { vlan: 101 } ]
}), { vlan: 101, username: '', password: '' });

check('`auto` is state, not configuration, and is never derived',
	exists(bare, 'auto'), false);
check('an unset MTU is absent, not empty', exists(bare, 'mtu'), false);
check('an unset keepalive too', exists(bare, 'keepalive'), false);
check('an unset service name too', exists(bare, 'service'), false);
check('an unset access concentrator too', exists(bare, 'ac'), false);
check('and unset pppd options too', exists(bare, 'pppd_options'), false);
check('a vlan pool with no host_uniq set writes none',
	exists(bare, 'host_uniq'), false);

// The DNS list only applies while peerdns is off - with peerdns on, the ISP's
// resolvers win - so writing both would be writing a list nothing reads.
let peer = interfaceOptions(rec('fpt1', {
	mode: 'multi', prefix: 'fpt', carrier: 'eth1', table_base: 10000,
	username: 'u', password: 'p', peerdns: '1', dns: [ '1.1.1.1' ],
	members: [ { vlan: 101 } ]
}), { vlan: 101, username: '', password: '' });

check('peerdns on writes no dns list', exists(peer, 'dns'), false);
check('and says peerdns is on', peer.peerdns, '1');

let own = interfaceOptions(rec('fpt1', {
	mode: 'multi', prefix: 'fpt', carrier: 'eth1', table_base: 10000,
	username: 'u', password: 'p', peerdns: '0', dns: [ '1.1.1.1', '8.8.8.8' ],
	members: [ { vlan: 101 } ]
}), { vlan: 101, username: '', password: '' });

check('peerdns off writes the list', join(',', own.dns), '1.1.1.1,8.8.8.8');

// A pool with nothing in it derives nothing, rather than one empty section.
check('a pool with no members derives no interfaces',
	length(keys(desired(rec('x', { mode: 'multi', prefix: 'x' }), '').interfaces)), 0);

report();
