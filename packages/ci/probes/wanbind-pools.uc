// What bm-wanbind makes of the pools on the same router.
//
// The two daemons share a box and disagreed about it in two ways that nothing
// reported: which routing tables belong to whom, and whether a session still
// has a one-to-one binding on it. This file is the half that reads the pool's
// configuration - the naming rules are the pool's, respelled here because ucode
// resolves imports at load and bm-wanbind may not depend on a package that is
// optional on every router.
//
// Respelled means they can drift, so every rule here is written the way the
// pool's own `config.uc` writes it and checked against the same edge cases its
// probe uses.
//
// T65 points these edge cases at the homes the reading and the naming rules
// actually live in now - `bm.wanbind.ctl.pools` for the file read,
// `bm.model.pool_naming`/`bm.model.tables` for the two rules this file used to
// reach through a `bm.wanbind.pools` shim - rather than at the flat modules
// themselves. T66 deleted `bm/wanbind/pools.uc` and `bm/wanbind/wans.uc` and
// kept this probe: what it reads did not go with them.

import { cursor } from 'uci';

import * as poolsCtl from 'bm.wanbind.ctl.pools';
import * as naming from 'bm.model.pool_naming';
import * as tables from 'bm.model.tables';
import * as wans from 'bm.wanbind.model.wans';

import { check, report } from 'probe';

let uci = cursor();

// Two pools with windows that do not overlap, and one with a prefix that is a
// prefix of another's - which the pool daemon refuses and a router can be in
// while somebody is fixing it.
uci.set('bm_pppoe', 'f0', 'pool');
uci.set('bm_pppoe', 'f0', 'prefix', 'f0');
uci.set('bm_pppoe', 'f0', 'zone', 'bmwanpool');
uci.set('bm_pppoe', 'f0', 'table_base', '10000');
uci.set('bm_pppoe', 'f0', 'carrier', 'eth4');
uci.set('bm_pppoe', 'f0', 'carrier_mode', 'direct');

uci.set('bm_pppoe', 'g0', 'pool');
uci.set('bm_pppoe', 'g0', 'prefix', 'g0');
uci.set('bm_pppoe', 'g0', 'zone', 'bmwanpool2');
uci.set('bm_pppoe', 'g0', 'table_base', '20000');
uci.set('bm_pppoe', 'g0', 'carrier', 'eth5');

// The model before 3.0.0. It names no interfaces, so there is nothing here to
// match a WAN against and guessing would put one in the wrong window.
uci.set('bm_pppoe', 'old', 'pool');
uci.set('bm_pppoe', 'old', 'prefix', 'leg');
uci.set('bm_pppoe', 'old', 'seq_from', '1');
uci.set('bm_pppoe', 'old', 'seq_to', '8');

let list = poolsCtl.read();

check('the pools with member sections are read', length(list), 2);
check('the first is named', list[0].id, 'f0');
check('with the table base it was given', list[0].tableBase, 10000);
check('and its carrier mode', list[0].carrierMode, 'direct');
check('a pool from the old model is left out', list[1].id, 'g0');

// A pool that never had the option. The pool daemon defaults it to 10000, and
// a reader that answered 0 here would put that pool's window at the bottom of
// the table space and find nothing overlapping it ever again.
uci.set('bm_pppoe', 'bare', 'pool');
uci.set('bm_pppoe', 'bare', 'prefix', 'bar');

check('a pool with no table base gets the one the pool daemon defaults to',
	naming.memberOf(poolsCtl.read(), 'bar7').table, 10007);

uci.delete('bm_pppoe', 'bare');

// -------------------------------------------------------------- membership

let member = naming.memberOf(list, 'f0101');

check('a member section is placed in its pool', member.pool.id, 'f0');
check('with the VLAN its name encodes', member.vlan, 101);
check('and the table that pool gives it', member.table, 10101);

check('a section of the other pool goes to the other pool',
	naming.memberOf(list, 'g0202').pool.id, 'g0');

check('a name that is not a member of anything is nobody\'s',
	naming.memberOf(list, 'lan'), null);
check('nor is a bare prefix', naming.memberOf(list, 'f0'), null);

// The pool's own rule: one to four digits, no leading zero. `f00101` is not a
// member name, and reading it as VLAN 101 would hand a WAN the wrong table.
check('a leading zero is not a VLAN', naming.memberOf(list, 'f00101'), null);
check('and five digits are not either', naming.memberOf(list, 'f012345'), null);

// Four digits reach 9999 and a VLAN stops at 4094. Above that the pool daemon
// does not read the name as a member at all, and the table this file would
// derive falls outside the window it reserves - so `memberOf` and `inWindow`
// answered differently about one interface.
check('nor a number no VLAN can be', naming.memberOf(list, 'f04200'), null);
check('while the last one that can be is', naming.memberOf(list, 'f04094').vlan, 4094);

// Longest prefix wins. With `f0` and `f01` both configured, `f011` is VLAN 11
// of the first or VLAN 1 of the second - and answering with whichever came
// first in the file would put the WAN in the wrong pool's window.
uci.set('bm_pppoe', 'f01', 'pool');
uci.set('bm_pppoe', 'f01', 'prefix', 'f01');
uci.set('bm_pppoe', 'f01', 'zone', 'bmwanpool');
uci.set('bm_pppoe', 'f01', 'table_base', '30000');

let overlapping = poolsCtl.read();
let contested = naming.memberOf(overlapping, 'f011');

check('the longer prefix takes the section', contested.pool.id, 'f01');
check('and the VLAN is read against that prefix', contested.vlan, 1);
check('so the table comes from that pool', contested.table, 30001);

uci.delete('bm_pppoe', 'f01');

// ----------------------------------------------------------------- windows

let bands = tables.windows(list);

check('every pool reserves a window', length(bands), 2);
check('starting at its table base', bands[0].from, 10000);
check('and wide enough for every VLAN a member could carry', bands[0].to, 14094);

check('a table inside one is named', tables.inWindow(bands, 10101).id, 'f0');
check('one inside the other is too', tables.inWindow(bands, 20202).id, 'g0');
check('and one below both belongs to nobody', tables.inWindow(bands, 9000), null);
check('nor does one between them', tables.inWindow(bands, 15000), null);
check('a table number of zero is not in a window', tables.inWindow(bands, 0), null);

// ---------------------------------------------------------------- carriers

// A direct-mode pool rides one macvlan per slot, so its devices are `eth4m1`
// and not `eth4.101`. An instance configured with `carrier eth4` matched none of
// them and handed out an empty pool - on a router where every WAN was there.
//
// Asserted on `wans.carrierMatches`, which is what `wans.pool` actually calls.
// A first version of this block tested a reader in `pools.uc` that answered the
// same question and that nothing in the product ever called - six assertions
// about a function whose behaviour could not affect a router.
check('a macvlan slot matches its carrier', wans.carrierMatches('eth4m3', 'eth4'), true);
check('however many slots there are', wans.carrierMatches('eth4m32', 'eth4'), true);
check('a VLAN of it still matches', wans.carrierMatches('eth4.101', 'eth4'), true);
check('and the carrier itself', wans.carrierMatches('eth4', 'eth4'), true);
check('a name that merely starts the same way does not',
	wans.carrierMatches('eth4mesh', 'eth4'), false);
check('nor another port', wans.carrierMatches('eth5m1', 'eth4'), false);
check('nor a slot with no number', wans.carrierMatches('eth4m', 'eth4'), false);

report();
