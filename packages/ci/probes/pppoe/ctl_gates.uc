// `bm/pppoe/ctl/gates.uc` and `bm/pppoe/ctl/legacy.uc`: what bm-wanbind has
// claimed, and removing a pool the old model wrote.
//
// WHY THESE TWO TOGETHER. Both read another package's configuration off disk
// and nothing else - the gates read `bm_wanbind`, the legacy delete reads the
// five-digit `network` sections and the zone memberships that name them - so
// one fixture describes both, and neither needs a bus, a dump or a clock.
//
// EVERY ASSERTION HERE IS ABOUT A DECISION OR THE STORE. A gate answers a name
// or a sentence; a delete leaves /etc/config in a state this probe reads back
// through a fresh cursor. What is deliberately NOT asserted is a log line: the
// sentences an operator reads are the CALLER's (`ctl/pools.uc` renders them
// into a reply) and `packages/ci/probes/pppoe/ctl_pools.uc` is where they are
// held to.
//
// THE ONE THING WORTH STATING ABOUT `binderPresent`. It is the only reader in
// this tree whose answer turns on the difference between "bm-wanbind is not
// installed" and "bm-wanbind's config will not parse", and `api/uci` answers
// `null` for both. So it asks the FILE second, and the four cases below are the
// whole truth table - two of them reachable only because a probe's uci store
// and its filesystem are separate things.

import { chmod, seed, wipe } from 'fs';
import { cursor } from 'uci';

import * as apiFs from 'bm.api.fs';
import * as apiUci from 'bm.api.uci';
import * as disk from 'fs';
import * as fakeUci from 'uci';
import * as log from 'bm.lib.log';

import * as gates from 'bm.pppoe.ctl.gates';
import * as legacy from 'bm.pppoe.ctl.legacy';

import { check, report, says } from 'probe';

check('the reads attach', apiFs.attach({ fs: disk }), true);
check('the shared uci fake attaches', apiUci.attach({ uci: fakeUci }), true);

let uci = cursor();

// ---------------------------------------------------------------- baseOf
//
// The device under whatever rides on it. Both shapes, and the reason the
// suffix is checked for DIGITS: `eth1mesh` is a port somebody named, not slot
// "esh" of `eth1`.
check('a bare port is itself', gates.baseOf('eth1'), 'eth1');
check('a tagged VLAN reduces to its port', gates.baseOf('eth1.835'), 'eth1');
check('a macvlan slot reduces to its port', gates.baseOf('eth1m3'), 'eth1');
check('a two-digit slot too', gates.baseOf('eth1m42'), 'eth1');
check('a name that merely starts with m keeps itself', gates.baseOf('eth1mesh'), 'eth1mesh');
check('and a bridge keeps its hyphen', gates.baseOf('br-lan'), 'br-lan');

// ------------------------------------------------------- no bm_wanbind at all
//
// The ordinary router: this package installed and the binder not. Every gate
// answers "nothing", and `binderPresent` answers FALSE rather than keeping a
// zone for a binder that does not exist - which is the road the file test
// below is the whole reason for.
check('no instance is using any carrier', gates.instanceUsing('eth1'), null);
check('no binding leaves by anything', length(gates.bindingsOn([ 'fpt101' ])), 0);
check('and there is no binder to keep a firewall zone for', gates.binderPresent(), false);

// --------------------------------------------- a file that will not load at all
//
// `/etc/config/bm_wanbind` is there and the uci store has never heard of the
// package, which is what an unparsable file looks like from inside
// `api/uci.sectionsOfType`: `null`, the same answer a missing package gives. The
// two are told apart by the file, and the verdict goes the safe way - the zone
// is KEPT, because deleting a zone the binder's WANs masquerade through takes
// every bound client off the internet.
seed('/etc/config/bm_wanbind', 'config instance\n\toption carrier\n');
check('an unreadable bm_wanbind whose file IS there keeps the zone', gates.binderPresent(), true);
check('and the other two gates still answer nothing rather than guessing',
	gates.instanceUsing('eth1'), null);

// ------------------------------------------------ a binder with no instances
//
// The package loads and holds none: `api/uci` answers `[]`, which is a real
// answer and not an absence, so the file test is never reached and the zone may
// go.
uci.set('bm_wanbind', 'main', 'wanbind');
uci.set('bm_wanbind', 'main', 'wan_table_base', '9000');
check('a bm_wanbind with no instance at all keeps no zone', gates.binderPresent(), false);

// ------------------------------------------------------------- the instances
//
// `pooled` is on eth1 and enabled; `offline` is on eth2 and switched off;
// `slotted` names a macvlan slot of eth3, which is the shape the binder learned
// and this gate did not until it let a pool be deleted out from under one.
uci.set('bm_wanbind', 'pooled', 'instance');
uci.set('bm_wanbind', 'pooled', 'carrier', 'eth1');

uci.set('bm_wanbind', 'offline', 'instance');
uci.set('bm_wanbind', 'offline', 'carrier', 'eth2');
uci.set('bm_wanbind', 'offline', 'enabled', '0');

uci.set('bm_wanbind', 'slotted', 'instance');
uci.set('bm_wanbind', 'slotted', 'carrier', 'eth3m7');

check('an instance exists, so an empty zone is kept', gates.binderPresent(), true);
check('an enabled instance on the port is found', gates.instanceUsing('eth1'), 'pooled');
check('and found through a tagged carrier too', gates.instanceUsing('eth1.835'), 'pooled');
check('and through a macvlan slot of it', gates.instanceUsing('eth1m2'), 'pooled');
check('a DISABLED instance hands out nothing, so it does not refuse', gates.instanceUsing('eth2'), null);
check('an instance configured as a SLOT is found from the bare port', gates.instanceUsing('eth3'), 'slotted');
check('a carrier nobody named is free', gates.instanceUsing('eth9'), null);

// -------------------------------------------------------------- the bindings
//
// One enabled, one switched off, one pointing somewhere else. A disabled
// binding is NAMED, marked `(off)`: it still points at a session that is about
// to stop existing, and the operator who switched it off is the one best placed
// to say whether that matters.
uci.set('bm_wanbind', 'desk', 'direct');
uci.set('bm_wanbind', 'desk', 'wan', 'fpt101');

uci.set('bm_wanbind', 'spare', 'direct');
uci.set('bm_wanbind', 'spare', 'wan', 'fpt102');
uci.set('bm_wanbind', 'spare', 'enabled', 'off');

uci.set('bm_wanbind', 'elsewhere', 'direct');
uci.set('bm_wanbind', 'elsewhere', 'wan', 'wan6');

uci.set('bm_wanbind', 'nowhere', 'direct');

check('a binding on one of these sections is named', join(',', gates.bindingsOn([ 'fpt101' ])), 'desk');
check('a disabled one is named and marked', join(',', gates.bindingsOn([ 'fpt102' ])), 'spare (off)');
check('both at once, in file order', join(',', gates.bindingsOn([ 'fpt101', 'fpt102' ])), 'desk,spare (off)');
check('a binding that leaves elsewhere is not named', length(gates.bindingsOn([ 'fpt101' ])), 1);
check('a binding with no wan at all is not named', length(gates.bindingsOn([ '' ])), 0);
check('and an argument that is not a list names nothing', length(gates.bindingsOn('fpt101')), 0);

// ------------------------------------------------------------------- force
check('force is true when the bus typed it', gates.forced({ force: true }), true);
check("and when a CLI sent '1'", gates.forced({ force: '1' }), true);
check('absent is not force', gates.forced({}), false);
check("'0' is not force", gates.forced({ force: '0' }), false);
check("and neither is the word", gates.forced({ force: 'yes' }), false);

// -------------------------------------------------------------- the sentences
//
// Byte for byte what 2.5.0 answered, because LuCI and the CLI render the
// reply's `reason` and nothing else. A reworded refusal is a refusal nobody has
// a runbook for.
says('the instance refusal names the instance and the port',
	gates.instanceRefusal('pooled', 'eth1'),
	/^bm-wanbind instance pooled hands clients to WANs on eth1; disable it first or pass force$/);
says('the edit refusal says the sessions are going',
	gates.editRefusal([ 'desk', 'spare (off)' ]),
	/^one-to-one binding\(s\) desk, spare \(off\) leave by sessions this edit removes; delete or re-point them on the WAN Binding side first, or pass force$/);
says('the delete refusal names the pool',
	gates.deleteRefusal([ 'desk' ], 'fpt1'),
	/^one-to-one binding\(s\) desk leave by sessions of pool fpt1; delete or re-point them on the WAN Binding side first, or pass force$/);
says('the forced-edit notice says what still names what',
	gates.editForcedNotice('fpt1', [ 'desk' ]),
	/^pool fpt1 edited with force; binding\(s\) desk still name sessions it no longer dials$/);
says('and the forced-delete notice says what happens to those clients next',
	gates.deleteForcedNotice('fpt1', [ 'desk' ]),
	/^pool fpt1 removed with force; binding\(s\) desk still name its sessions and are now held or on the default connection, depending on what each was told to do when its WAN goes down$/);

// ===========================================================================
// ctl/legacy.uc - the old model's pools
// ===========================================================================
//
// `ppp00007`, five digits always, with one shared `config device 'bmv835'` per
// VLAN refcounted between pools. This build neither creates nor manages that
// shape; what it owes those routers is a delete that removes exactly what the
// old create added, and nothing else.

wipe();
log.capture();

let old = { id: 'ppp', prefix: 'ppp', carrier: 'eth1', vlan: 835, seqFrom: 1, seqTo: 3 };

check('the names are derived, five digits, in sequence order',
	join(',', legacy.sectionsOf(old)), 'ppp00001,ppp00002,ppp00003');
check('a range of one is one name', join(',', legacy.sectionsOf(
	{ prefix: 'ppp', seqFrom: 7, seqTo: 7 })), 'ppp00007');
check('and a backwards range is no names at all', length(legacy.sectionsOf(
	{ prefix: 'ppp', seqFrom: 3, seqTo: 1 })), 0);

// The router: three of this pool's sections, one of somebody else's over the
// same VLAN device, and the shared device itself.
uci.set('network', 'ppp00001', 'interface');
uci.set('network', 'ppp00001', 'proto', 'pppoe');
uci.set('network', 'ppp00001', 'device', 'eth1.835');
uci.set('network', 'ppp00002', 'interface');
uci.set('network', 'ppp00002', 'device', 'eth1.835');
uci.set('network', 'ppp00003', 'interface');
uci.set('network', 'ppp00003', 'device', 'eth1.835');
uci.set('network', 'bmv835', 'device');
uci.set('network', 'bmv835', 'type', '8021q');
uci.set('network', 'bmv835', 'ifname', 'eth1');
uci.set('network', 'bmv835', 'vid', '835');

// Somebody else still dialling over the same VLAN device, which is the normal
// case on a router with two providers on one cable.
uci.set('network', 'theirs', 'interface');
uci.set('network', 'theirs', 'device', 'eth1.835');

// The zone memberships the module of that era wrote: our three by name, a
// foreign entry, and an INVERTED one - which is why this rebuilds from the raw
// `list network` and never from `api/firewall.zones()`' parsed reading.
uci.set('firewall', 'cfgwan', 'zone');
uci.set('firewall', 'cfgwan', 'name', 'wan');
uci.set('firewall', 'cfgwan', 'network', [ 'wan', 'ppp00001', '!ppp00002', 'ppp00003', 'wan6' ]);

let gone = legacy.remove(old);

check('the legacy delete ok', gone.ok, true);
check('and says how many interfaces it removed', gone.removed, 3);
check('the first section is gone', uci.get('network', 'ppp00001'), null);
check('the last section is gone', uci.get('network', 'ppp00003'), null);
check('the foreign interface over the same VLAN is untouched',
	uci.get('network', 'theirs', 'device'), 'eth1.835');
check('so the shared VLAN device STAYS - something is still dialling over it',
	uci.get('network', 'bmv835', 'vid'), '835');
// TWO of the three, and the third is the finding this assertion exists for.
// `dropMemberships` matches the entry the FILE holds against the names the pool
// owns, so `!ppp00002` - an inverted membership of one of our sections - does
// NOT compare equal to `ppp00002` and is carried over. That is 2.5.0's own
// behaviour, kept deliberately: an inversion is something an operator typed,
// and this delete's whole rule is that it removes exactly what the old create
// added. The create never wrote a `!`.
check('the zone lost the two entries that are spelled as ours',
	join(',', uci.get('firewall', 'cfgwan', 'network')), 'wan,!ppp00002,wan6');
check('and the firewall is reported as changed', gone.firewallChanged, true);
check('the record itself is the caller-s to forget', uci.get('bm_pppoe', 'ppp'), null);

// `!ppp00002` was dropped as OURS, because the name after the `!` is ours and
// the whole entry is a membership of ours with an inversion on it. What must
// never happen is the other thing: an inverted FOREIGN entry rewritten without
// its `!`, which is an exclusion silently turned into a membership.
uci.set('firewall', 'cfgother', 'zone');
uci.set('firewall', 'cfgother', 'name', 'other');
uci.set('firewall', 'cfgother', 'network', [ '!wan6', 'ppp00009' ]);

let second = legacy.remove({ id: 'q', prefix: 'ppp', carrier: 'eth1', vlan: 0, seqFrom: 9, seqTo: 9 });

check('a pool whose sections are already gone still answers ok', second.ok, true);
check('with nothing removed', second.removed, 0);
check('AND THE FOREIGN INVERSION KEEPS ITS BANG',
	join(',', uci.get('firewall', 'cfgother', 'network')), '!wan6');

// The shared device goes when nothing is left on it: the same pool, with the
// foreign interface taken away first.
uci.set('network', 'ppp00011', 'interface');
uci.set('network', 'ppp00011', 'device', 'eth1.836');
uci.set('network', 'bmv836', 'device');
uci.set('network', 'bmv836', 'vid', '836');

let third = legacy.remove({ id: 'r', prefix: 'ppp', carrier: 'eth1', vlan: 836, seqFrom: 11, seqTo: 11 });

check('the last pool on a VLAN removes its section', third.removed, 1);
check('and takes the shared VLAN device with it', uci.get('network', 'bmv836'), null);

says('the removal says which pool and how many interfaces',
	log.find(/legacy pool r: /), /^bm-agent: notice legacy pool r: removed 1 interface\(s\)$/);
check('and one line per pool, not one per section', log.count(/removed [0-9]+ interface/), 3);

log.release();

report();
