// `bm.model.pool_naming` against the golden vectors both old modules already
// carry, plus the edge cases that made them disagree.
//
// WHERE THE NUMBERS COME FROM. Every MAC, Host-Uniq and section name below is
// the value `packages/ci/probes/pool-lifecycle.uc:68-79` already asserts of
// `bm.pppoe.config`, and every `memberOf`/`carrierMatches` case is
// `packages/ci/probes/wanbind-pools.uc:55-140`'s. Both of those files still
// run, now against shims onto this module - so the same vectors are asked
// twice, once of the model directly and once through the daemon that used to
// own them. A derivation that changes here reds three probes, which is the
// point: a MAC nobody stores is a MAC every reader has to recompute
// identically or it is looking at a different session.
//
// THE ONE CASE THE TWO SPELLINGS ANSWERED DIFFERENTLY is `f05500`.
// `wanbind/pools.uc`'s respelling had no VLAN bound, so a four-digit tail up
// to 9999 was a member to it and not to the pool daemon - and the table it
// derived, 15500, sat outside the window `windows()` reserves. `memberOf`
// said the interface belonged to a pool, `inWindow` said its number was free
// for the next WAN, and both were reading the same file. The bound is
// asserted below in both directions.

import {
	macFor, sectionFor, netdevFor, deviceSection, deviceFor, directDeviceFor,
	memberDeviceFor, hostUniqFor, memberSection, tableFor, vlanOfSection,
	memberOf, carrierMatches
} from 'bm.model.pool_naming';

import { fnv1a } from 'bm.lib.mac';
import { check, says, report } from 'probe';

// ----------------------------------------------------------------- macFor()
//
// pool-lifecycle.uc:68-70, the three vectors the shipped daemon is held to.

check('the golden MAC for VLAN 101',
	macFor('aa:bb:cc:dd:ee:ff', 'fpt1', 101), '02:a6:65:b8:00:65');
check('and for VLAN 102 - the last two octets are the VLAN',
	macFor('aa:bb:cc:dd:ee:ff', 'fpt1', 102), '02:a6:65:b8:00:66');
check('the carrier MAC is read case-insensitively',
	macFor('AA:BB:CC:DD:EE:FF', 'fpt1', 101), '02:a6:65:b8:00:65');
check('and with the whitespace around it ignored',
	macFor('  aa:bb:cc:dd:ee:ff ', 'fpt1', 101), '02:a6:65:b8:00:65');

// Locally administered and unicast: bit 1 of the first octet set, bit 0 clear.
// A MAC that failed either would be refused by some switches and accepted by
// others, which is the worst of the three outcomes.
says('every derived MAC starts 02:', macFor('aa:bb:cc:dd:ee:ff', 'x', 7), /^02:/);

// Two pools on one carrier differ; one pool re-created does not.
check('two pools on one carrier get different MACs',
	(macFor('aa:bb:cc:dd:ee:ff', 'fpt1', 101) == macFor('aa:bb:cc:dd:ee:ff', 'fpt2', 101)), false);
check('and the same pool always gets the same one',
	macFor('aa:bb:cc:dd:ee:ff', 'fpt1', 101), macFor('aa:bb:cc:dd:ee:ff', 'fpt1', 101));
check('two VLANs of one pool differ',
	(macFor('aa:bb:cc:dd:ee:ff', 'fpt1', 101) == macFor('aa:bb:cc:dd:ee:ff', 'fpt1', 102)), false);

// The hash is `bm.lib.mac.fnv1a` and not a second copy of it (§5.1). Asserted
// by rebuilding the middle three octets from the library function.
let hash = fnv1a('aa:bb:cc:dd:ee:ff|fpt1');

check('the middle three octets are lib.mac.fnv1a of carrier|pool',
	sprintf('02:%02x:%02x:%02x:00:65', (hash >> 16) & 0xff, (hash >> 8) & 0xff, hash & 0xff),
	'02:a6:65:b8:00:65');

// ------------------------------------------------------------ the name rules

check('a section is prefix + VLAN', sectionFor('fpt', 101), 'fpt101');
check('VLAN 0 is a section like any other', sectionFor('fpt', 0), 'fpt0');
check('the kernel device is pppoe- plus that', netdevFor('fpt', 101), 'pppoe-fpt101');
check('a tagged member has a config device section', deviceSection('fpt', 101), 'bmd_fpt_101');
check('the member record is pool_vlan', memberSection('fpt', 101), 'fpt_101');
check('a pool id ending in a digit keeps the underscore',
	deviceSection('fpt1', 101), 'bmd_fpt1_101');
check('and so does its member record', memberSection('fpt1', 101), 'fpt1_101');

check('a tagged member dials over carrier.vlan', deviceFor('eth4', 101), 'eth4.101');
check('VLAN 0 dials over the bare carrier', deviceFor('eth4', 0), 'eth4');
check('and so does anything above 4094 - there is no such tag',
	deviceFor('eth4', 4095), 'eth4');
check('4094 is the last tag there is', deviceFor('eth4', 4094), 'eth4.4094');
check('a macvlan slot is carrier + m + slot', directDeviceFor('eth4', 3), 'eth4m3');

// ---------------------------------------------------------- memberDeviceFor()
//
// The four combinations, because getting one wrong means a pppd dialling out
// of the wrong wire while every surface reads normally.

check('vlan mode dials the tagged device',
	memberDeviceFor({ carrierMode: 'vlan', carrier: 'eth4' }, 101), 'eth4.101');
check('vlan mode, VLAN 0, dials the carrier',
	memberDeviceFor({ carrierMode: 'vlan', carrier: 'eth4' }, 0), 'eth4');
check('direct mode with derived MACs rides a macvlan',
	memberDeviceFor({ carrierMode: 'direct', macMode: 'auto', carrier: 'eth4' }, 3), 'eth4m3');
check('direct mode sharing the carrier MAC rides the carrier',
	memberDeviceFor({ carrierMode: 'direct', macMode: 'inherit', carrier: 'eth4' }, 3), 'eth4');

// ------------------------------------------------------------- hostUniqFor()

check('a derived Host-Uniq is the hex of pool:slot',
	hostUniqFor('', 'dir1', 1), '646972313a31');
check('a base the user set is kept, with a two-byte slot suffix',
	hostUniqFor('aabb', 'dir1', 1), 'aabb0001');
check('the base is lower-cased', hostUniqFor('AABB', 'dir1', 1), 'aabb0001');
check('and trimmed', hostUniqFor(' aabb ', 'dir1', 1), 'aabb0001');
check('slot 16 is 0010, not 16', hostUniqFor('aabb', 'dir1', 16), 'aabb0010');
check('a non-string base derives like an empty one',
	hostUniqFor(null, 'dir1', 1), '646972313a31');
check('two slots of one pool differ',
	(hostUniqFor('', 'dir1', 1) == hostUniqFor('', 'dir1', 2)), false);

// ----------------------------------------------------------------- tableFor()

check('a member owns base + VLAN', tableFor(10000, 101), 10101);
check('VLAN 0 owns the base itself', tableFor(10000, 0), 10000);
check('and the last VLAN owns the last table of the window',
	tableFor(10000, 4094), 14094);

// ------------------------------------------------------------ vlanOfSection()
//
// pool-lifecycle.uc:77-79 plus the bound wanbind/pools.uc was missing.

check('a member name parses to its VLAN', vlanOfSection('fpt', 'fpt101'), 101);
check('VLAN 0 parses too', vlanOfSection('fpt', 'fpt0'), 0);
check('a leading zero is not a VLAN', vlanOfSection('fpt', 'fpt0101'), null);
check('nor is the old five-digit shape', vlanOfSection('ppp', 'ppp00007'), null);
check('nor is a bare prefix', vlanOfSection('fpt', 'fpt'), null);
check('nor is another pool\'s name', vlanOfSection('fpt', 'vnpt101'), null);
check('nor is a tail that is not digits', vlanOfSection('fpt', 'fptxyz'), null);
check('nor is five digits', vlanOfSection('fpt', 'fpt12345'), null);

// The bound the respelling was missing. Four digits reach 9999 and a VLAN
// stops at 4094, so `f05500` is nobody's member.
check('4094 is the last VLAN', vlanOfSection('f0', 'f04094'), 4094);
check('4095 is not one', vlanOfSection('f0', 'f04095'), null);
check('and neither is 5500 - the case the two spellings disagreed about',
	vlanOfSection('f0', 'f05500'), null);

// The difference between the two spellings that is KEPT: a null name answers
// null rather than raising.
check('a null section name is not a member, and asking is not a crash',
	vlanOfSection('fpt', null), null);
check('nor is a number', vlanOfSection('fpt', 101), null);

// ----------------------------------------------------------------- memberOf()
//
// wanbind-pools.uc:61-101, asked of the model directly.

let list = [
	{ id: 'f0', prefix: 'f0', tableBase: 10000 },
	{ id: 'g0', prefix: 'g0', tableBase: 20000 }
];

let member = memberOf(list, 'f0101');

check('a member names its pool', member.pool.id, 'f0');
check('and its VLAN', member.vlan, 101);
check('and the table that VLAN owns', member.table, 10101);
check('a member of the other pool is found too', memberOf(list, 'g0202').pool.id, 'g0');
check('an interface belonging to no pool is not a member', memberOf(list, 'lan'), null);
check('nor is a bare prefix with no VLAN after it', memberOf(list, 'f0'), null);
check('a member name with a leading zero belongs to no pool', memberOf(list, 'f00101'), null);
check('and five digits are not either', memberOf(list, 'f012345'), null);
check('nor a number no VLAN can be', memberOf(list, 'f04200'), null);
check('while the last one that can be is', memberOf(list, 'f04094').vlan, 4094);
check('and it owns the last table of the window', memberOf(list, 'f04094').table, 14094);

// Longest prefix wins. `f011` is VLAN 11 of `f0` and VLAN 1 of `f01`, and
// answering "whichever came first in the file" would put a WAN in the wrong
// pool's window.
let overlapping = [
	{ id: 'f0', prefix: 'f0', tableBase: 10000 },
	{ id: 'f01', prefix: 'f01', tableBase: 20000 }
];

check('the longer prefix wins', memberOf(overlapping, 'f011').pool.id, 'f01');
check('so the VLAN is the shorter tail', memberOf(overlapping, 'f011').vlan, 1);
check('and the table comes from that pool', memberOf(overlapping, 'f011').table, 20001);

// The order in the list does not decide it.
let reversed = [
	{ id: 'f01', prefix: 'f01', tableBase: 20000 },
	{ id: 'f0', prefix: 'f0', tableBase: 10000 }
];

check('whichever way round the list is', memberOf(reversed, 'f011').pool.id, 'f01');

check('no pools means no member', memberOf([], 'f0101'), null);
check('and neither does junk', memberOf('boom', 'f0101'), null);
check('a pool with no table base owns table 0 + VLAN, not 9000 + VLAN',
	memberOf([ { id: 'z', prefix: 'z' } ], 'z7').table, 7);

// ------------------------------------------------------------ carrierMatches()
//
// wanbind-pools.uc:133-140, asked of the model directly.

check('a macvlan slot matches its carrier', carrierMatches('eth4m3', 'eth4'), true);
check('however many slots there are', carrierMatches('eth4m32', 'eth4'), true);
check('a VLAN of it still matches', carrierMatches('eth4.101', 'eth4'), true);
check('and the carrier itself', carrierMatches('eth4', 'eth4'), true);
check('a device whose suffix is not digits does not',
	carrierMatches('eth4mesh', 'eth4'), false);
check('nor another port', carrierMatches('eth5m1', 'eth4'), false);
check('nor a slot with no number', carrierMatches('eth4m', 'eth4'), false);
check('nor a longer name that merely starts the same way',
	carrierMatches('eth40', 'eth4'), false);

report();
