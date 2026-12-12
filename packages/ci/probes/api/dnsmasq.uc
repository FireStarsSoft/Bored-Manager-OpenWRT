// §4.12, wired the way a daemon wires it: `bm.api.uci` over `fakes/uci.uc`,
// `bm.api.fs` over `fakes/fs.uc`, `bm.api.procd` over `bm.api.ubus` and
// `bm.api.shell`'s recorder. NOTHING BELOW IS A STUB BUILT IN THIS FILE - every
// double is the shared one out of `packages/ci/fakes/`, which is what F02
// exists to make possible: this probe was first written against a private
// cursor wrapper that added `load` and `revert` by hand, in the shape
// `probes/api/ubus_uci.uc:48-58` had to use, and the wrapper's `load` shadowed
// the real one and made every commit answer null. A double a probe builds for
// itself is a double nobody maintains.
//
// WHAT THIS PROBE IS NOT EVIDENCE FOR (the D47 rule; `api/dnsmasq.uc`'s own
// header lists the same three and this file adds the fourth and fifth):
//
//   1. NOTHING IS SPAWNED AND DNSMASQ NEVER RESTARTS. `api/shell`'s recorder
//      logs the argv and answers an armed status, so what is asserted about
//      `raiseLimits` is the exact argv and the fact that there is exactly ONE
//      of them - never that dnsmasq came back with a bigger lease table.
//
//   2. THE NATIVE ROAD IS A UCODE TWIN. `fakes/bmfast.uc` is what
//      `fast.attach({bmfast})` hands over, so the backend switch and both
//      halves of `acceleratedSet`'s guard are driven - but a real `bmfast.so`
//      is M10's, and nothing here says `dlopen` finds one or that a C handle
//      behaves under ten thousand calls. The two roads also do not yet agree
//      about `page`, `get` and `byIp`; that is written up in `api/dnsmasq.uc`'s
//      header and reported, and is deliberately not asserted either way here.
//
//   3. `has_handler()` IS NEVER EVALUATED. That a file under
//      `/etc/hotplug.d/dhcp/` is what puts `dhcp-script=` into the generated
//      config is `openwrt-src/package/network/services/dnsmasq/files/dnsmasq.init:132-140` into `:1097-1101`, read in the header;
//      here the generated config is seeded by hand with `fakes/dnsmasq.uc`'s
//      `confText`, which is the text a real generation would have produced.
//
//   4. A REVERT PUTS NOTHING BACK HERE. `fakes/uci.uc` models libuci's LOADED
//      list, which is what makes `commit` and `revert` reachable at all - but
//      its store is shared and a write lands in it at once (its own deviation
//      1), so there is no `/tmp/.uci` for a revert to throw away. The abandon
//      road below therefore asserts that `raiseLimits` ASKED for a revert, that
//      exactly one landed, and what it reported when one could not - never that
//      a half-written pair of options went back to what it was. On a router
//      that is the whole point of the call (`api/uci_commit.uc:126-147`).
//
//   5. THE FAKE FILESYSTEM IGNORES `lsdir`'s PATTERN (`fakes/fs.uc:220-229`).
//      That is why `api/dnsmasq.generatedConfigs` filters the names in ucode,
//      and it is why the `.4242` assertion below means anything at all: a
//      pattern handed to the C call would have been green here and wrong on a
//      router mid-generation.

import * as dnsmasq from 'bm.api.dnsmasq';
import * as uci from 'bm.api.uci';
import * as fsApi from 'bm.api.fs';
import * as shell from 'bm.api.shell';
import * as bus from 'bm.api.ubus';
import * as procd from 'bm.api.procd';
import * as fast from 'bm.api.fast';
import * as log from 'bm.lib.log';

import * as fakeUci from 'uci';
import * as fakeFs from 'fs';
import * as faults from 'fs_faults';
import * as fakeShell from 'shell';
import * as fakeBus from 'ubus';
import * as fakeFast from 'bmfast';
import * as shapes from 'dnsmasq';

import { check, says, report } from 'probe';

log.capture();

// ---------------------------------------------------------------- the wiring

check('the bus module attaches to its own fake', bus.attach({ ubus: fakeBus }), true);
check('and connects', bus.connect(2), true);
check('the shell recorder attaches', shell.attach(fakeShell), true);
check('api/fs attaches to the in-memory filesystem', fsApi.attach({ fs: fakeFs }), true);
check('and api/procd takes the same bus', procd.attach({ bus: bus }), true);

// THE BUS IS ATTACHED TO api/uci LATER, ON PURPOSE. `api/dnsmasq.leaseFile`
// remembers the path only once something can tell it the path changed, and
// `armInvalidation` arms once and stays armed - so the road a `bmctl` or an
// rpcd `ctl/status` takes, where there is no bus and no loop and nothing is
// ever remembered, is only reachable BEFORE the bus lands. Asserted first for
// that reason and not for tidiness.
check('api/uci takes the store, and no bus yet', uci.attach({ uci: fakeUci }), true);

let service = fakeBus.connect().publish('service', {});

check('a service object is on the bus, which is what carries config.change',
	(service !== null), true);

let store = fakeUci.cursor();

// ------------------------------------------- the two ceilings on an empty dhcp
//
// ABSENT IS 150, AND 150 IS NOT ZERO. `dhcpleasemax` goes through
// `append_parm "$cfg" dhcpleasemax "--dhcp-lease-max"` with no default
// (`openwrt-src/package/network/services/dnsmasq/files/dnsmasq.init:1032`, `append_parm` at `:153-162`), so an absent option emits
// no switch and dnsmasq uses its own maximum; the per-LAN one is
// `config_get limit "$cfg" limit 150` (`:571`). Read as zero, or as "no
// ceiling", a pool sized for four hundred members is capped at a hundred and
// fifty by a daemon that never says so.

let empty = dnsmasq.leaseLimits();

check('ABSENT dhcpleasemax IS 150, dnsmasq\'s own default', empty.dhcpleasemax, 150);
check('and it is 150 as an int, never the string', type(empty.dhcpleasemax), 'int');
check('AN EMPTY dhcp PACKAGE READS 150 PER LAN TOO', empty.perLan, 150);
check('with both flagged as the default rather than a setting', empty.dhcpleasemaxDefault, true);
check('both halves', empty.perLanDefault, true);

// ---------------------------------------------------- the lease file [N9]
//
// THE PATH IS A UCI OPTION. `append_parm "$cfg" "leasefile" "--dhcp-leasefile"
// "/tmp/dhcp.leases"` (`dnsmasq.init:1067`) and `config_get leasefile $cfg
// leasefile "/tmp/dhcp.leases"` (`openwrt-src/package/network/services/dnsmasq/files/dnsmasq.init:1103`): the default is a fallback, not the
// path. `bm/wanbind/leases.uc:20` hard-codes it, which is a router whose
// reconcile pass reads an empty file for as long as it is up.

check('with no dnsmasq section at all the default is answered',
	dnsmasq.leaseFile(), '/tmp/dhcp.leases');

store.set('dhcp', 'cfg01dhcp', 'dnsmasq');
store.set('dhcp', 'cfg01dhcp', 'leasefile', '/srv/state/dhcp.leases');

check('WITH NO BUS NOTHING IS REMEMBERED, so the next call reads the option',
	dnsmasq.leaseFile(), '/srv/state/dhcp.leases');

store.set('dhcp', 'cfg01dhcp', 'leasefile', '/srv/other/dhcp.leases');

check('and the one after that reads it again', dnsmasq.leaseFile(), '/srv/other/dhcp.leases');

store.set('dhcp', 'cfg01dhcp', 'leasefile', '/srv/state/dhcp.leases');

check('the bus lands, which is what a daemon does after ubus.connect',
	uci.attach({ bus: bus }), true);

check('the path is still read correctly', dnsmasq.leaseFile(), '/srv/state/dhcp.leases');

store.set('dhcp', 'cfg01dhcp', 'leasefile', '/srv/moved/dhcp.leases');

check('THE ANSWER IS NOW CACHED - a fresh read is not made per call, because one can be dropped',
	dnsmasq.leaseFile(), '/srv/state/dhcp.leases');

service.notify('config.change', { config: 'firewall' });

check('and a config.change naming another package drops nothing',
	dnsmasq.leaseFile(), '/srv/state/dhcp.leases');

service.notify('config.change', { config: 'dhcp' });

check('A CUSTOM leasefile IS HONOURED, RE-READ ON onChange(dhcp)',
	dnsmasq.leaseFile(), '/srv/moved/dhcp.leases');

store.delete('dhcp', 'cfg01dhcp', 'leasefile');
service.notify('config.change', { config: 'dhcp' });

check('and removing the option puts the default back', dnsmasq.leaseFile(), '/tmp/dhcp.leases');

// -------------------------------------------------- the ceilings, once written

store.set('dhcp', 'cfg01dhcp', 'dhcpleasemax', '4000');
store.set('dhcp', 'lan', 'dhcp');
store.set('dhcp', 'lan', 'limit', '250');
store.set('dhcp', 'guest', 'dhcp');
store.set('dhcp', 'guest', 'limit', '20');
store.set('dhcp', 'guest', 'ignore', '1');
store.set('dhcp', 'iot', 'dhcp');
store.set('dhcp', 'iot', 'limit', '0');

let written = dnsmasq.leaseLimits();

check('a written dhcpleasemax is read', written.dhcpleasemax, 4000);
check('and is no longer flagged as the default', written.dhcpleasemaxDefault, false);
check('A GUEST NET WITH ignore 1 DOES NOT DECIDE THE ROUTER\'S CEILING', written.perLan, 250);
check('and neither does one whose limit is 0 - the same thing said differently',
	written.perLanDefault, false);

store.set('dhcp', 'iot2', 'dhcp');

check('A SECTION WITH NO limit CONTRIBUTES dnsmasq\'s 150, not nothing',
	dnsmasq.leaseLimits().perLan, 150);
check('and the answer is flagged as the default it came from',
	dnsmasq.leaseLimits().perLanDefault, true);

store.delete('dhcp', 'iot2');

check('with it gone the written 250 is the lowest again', dnsmasq.leaseLimits().perLan, 250);

check('asked about one section, the answer is THAT section', dnsmasq.leaseLimits('lan').perLan, 250);
check('and a section with no limit of its own is dnsmasq\'s 150',
	dnsmasq.leaseLimits('cfg01dhcp').perLan, 150);
check('flagged as the default, because nobody wrote it',
	dnsmasq.leaseLimits('cfg01dhcp').perLanDefault, true);

// ------------------------------------------------------------ raiseLimits
//
// RAISE ONLY, and exactly one restart. dnsmasq restarting drops every DHCP
// conversation in flight, so a call that changed nothing must not cause one -
// and a call that moved both options must not cause two.

fakeShell.resetLog();
fakeShell.setRun(0);

let raised = dnsmasq.raiseLimits('lan', 600);

check('raising a LAN past its limit lands', raised.ok, true);
check('and reports that it changed something', raised.changed, true);
check('the read-back is through this file\'s own reader', raised.readBack.perLan, 600);
check('the router-wide ceiling was already higher and was LEFT ALONE',
	raised.readBack.dhcpleasemax, 4000);
// NOT ONE COMMAND WAS RUN, where this used to assert exactly one restart.
// D80: an api file talks to its own primitive, and restarting a service is
// `api/procd`'s. What `raiseLimits` owes the caller now is the FACT that a
// restart is outstanding, which is a value a controller can act on and a value
// a caller cannot mistake for "the numbers are live".
check('NOTHING WAS SPAWNED - the restart left this layer', length(fakeShell.runsAsked()), 0);
check('AND IT SAYS THE RESTART IS STILL OWED', raised.restartRequired, true);
check('the old key is gone, so nothing reads as already-restarted', raised.restarted, null);

fakeShell.resetLog();

let lowered = dnsmasq.raiseLimits('lan', 100);

check('asking for LESS than is configured changes nothing', lowered.changed, false);
check('THE LIMIT IS NOT LOWERED', lowered.readBack.perLan, 600);
check('a call that changed nothing owes no restart either', lowered.restartRequired, false);
check('NOTHING WAS SPAWNED, which is the half that matters', length(fakeShell.runsAsked()), 0);
check('a call that changed nothing is still ok', lowered.ok, true);

fakeShell.resetLog();

let both = dnsmasq.raiseLimits('lan', 9000);

check('a request above both ceilings raises both', both.readBack.perLan, 9000);
check('the router-wide one too', both.readBack.dhcpleasemax, 9000);
check('STILL NOTHING SPAWNED FOR THE PAIR', length(fakeShell.runsAsked()), 0);
check('and one restart is owed for the pair, not two', both.restartRequired, true);

// A commit that does not land is a read-only overlay or a full flash, and it
// leaves /etc/config exactly as it was (`api/uci_commit.uc:86-95`). The one
// thing that must not happen on top of that is a restart: dnsmasq would come
// back on the OLD ceilings having dropped every DHCP exchange in flight, and
// the caller would have been told nothing.

check('a flash that has stopped taking writes can be armed',
	fakeUci.failCommit('dhcp', true), true);

fakeShell.resetLog();

let nocommit = dnsmasq.raiseLimits('lan', 40000);

check('a commit that does not land is refused', nocommit.ok, false);
says('naming the commit rather than the call', nocommit.reason, /did not commit/);
check('AND NOTHING IS RESTARTED ON TOP OF A WRITE THAT IS NOT THERE',
	length(fakeShell.runsAsked()), 0);

check('the flash comes back', fakeUci.failCommit('dhcp', false), true);

// The refusals. A policy refusal is a shape and never null (§4's second
// convention), and none of them may reach a shell.

fakeShell.resetLog();
fakeUci.resetCounters();

// The package as it stands before the refused call, so "nothing was staged"
// can be an assertion about BYTES rather than about a counter that would not
// have moved for an option set to the value it already had.
let beforeRefusal = fakeUci.render('dhcp');

let noSection = dnsmasq.raiseLimits('nosuchlan', 20000);

check('a dhcp section that is not there is refused', noSection.ok, false);
says('naming the section rather than the call', noSection.reason, /nosuchlan/);

// THERE IS NOTHING TO REVERT, AND THAT IS THE ASSERTION.
//
// This block used to demand the opposite - a half-write that got in first and
// exactly one revert undoing it - because it was written against a `raiseLimits`
// that staged `dhcpleasemax` and only then went looking for the LAN. The file
// under it now decides every refusal before the first write (`api/dnsmasq.uc:577-584`),
// which is the ordering `packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/prepare.uc:1258-1273` has: the `config dhcp` section
// check returns with `wrote: false` above anything that sets a value. So the
// stronger sentence is available and this is it - not "the undo worked" but
// "there was no delta record to undo", which is the only version of this that
// cannot leave one behind on a road nobody probed.
check('NO DELTA RECORD WAS EVER STAGED, so there is nothing for a revert to catch',
	fakeUci.reverts(), 0);
says('and the refusal does not claim an undo it never had to make',
	noSection.reason, /cannot be raised here/);
check('and /etc/config/dhcp reads back byte for byte as it did before the call',
	fakeUci.render('dhcp'), beforeRefusal);
check('and NOTHING was committed, so /etc/config never moved', fakeUci.commits('dhcp'), 0);
check('a refusal by policy is never null', noSection.readBack, null);
check('it reports nothing changed, WHICH IS ONLY TRUE BECAUSE NOTHING WAS STAGED',
	noSection.changed, false);
check('and nothing was spawned', length(fakeShell.runsAsked()), 0);

// A uci that will not load is the one road on which the revert itself cannot
// happen, and it is armed at the fake rather than built here for F02's reason.
// `api/uci_commit.revert` loads before reverting for the same D47 reason
// `commit` does (`api/uci_commit.uc:185-189`), so a package that will not load
// leaves the delta records exactly where they are.

fakeUci.fault('load', true);
fakeUci.resetCounters();

let stuck = dnsmasq.raiseLimits('lan', 30000);

check('a uci that will not load refuses the write', stuck.ok, false);
says('AND THE REPORT SHOUTS THAT DELTA RECORDS ARE STILL PENDING',
	stuck.reason, /COULD NOT BE REVERTED/);
check('so it does NOT claim nothing changed', stuck.changed, true);
check('no revert landed, which is what the sentence is about', fakeUci.reverts(), 0);

check('the fault comes off', fakeUci.fault('load', false), true);

check('a call with no lan is refused before any of that', dnsmasq.raiseLimits(null, 10).ok, false);
says('naming what the call takes', dnsmasq.raiseLimits('lan', 0).reason,
	/a dhcp interface or section name and a positive lease count/);

// -------------------------------------------------------- reload is not restart

fakeShell.resetLog();

// `dnsmasq.reload()` is GONE (D80): its body was `procd.service('dnsmasq',
// 'reload')` and nothing else, which is a controller calling api/procd rather
// than an api function. What used to be asserted here - that the verb is
// `reload` and never `restart` - now belongs to whoever calls procd, and
// `api/procd`'s own per-service verb table is what refuses `stop`.
check('the module no longer carries reload at all', type(dnsmasq.reload), null);

// And `raiseLimits` no longer restarts either. It says what remains instead.
fakeShell.resetLog();
fakeUci.failCommit('dhcp', false);

let raisedNow = dnsmasq.raiseLimits('lan', 12000);

check('the write still lands', raisedNow.ok, true);
check('AND IT SAYS A RESTART IS STILL OWED', raisedNow.restartRequired, true);
check('NOTHING WAS SPAWNED FOR IT - the restart is a controller call now',
	length(fakeShell.runsAsked()), 0);
check('the old key is gone, so a caller cannot read it as "already restarted"',
	raisedNow.restarted, null);

// And the no-change road says the same thing in the other direction: nothing
// was written, so nothing is owed. A caller can branch on one key for both.
let againNow = dnsmasq.raiseLimits('lan', 100);

check('a second call below the ceiling changes nothing', againNow.changed, false);
check('AND OWES NO RESTART, rather than being silent about it', againNow.restartRequired, false);

// ---------------------------------------------------------------- the leases
//
// `leases.uc:62-105` ported. Newest wins per MAC; `0` in the expiry column is
// "never" and outranks every real expiry (`:85-87`); a tie goes to the LATER
// line, which is what the original's unreachable second clause amounts to.

store.set('dhcp', 'cfg01dhcp', 'leasefile', '/tmp/dhcp.leases');
service.notify('config.change', { config: 'dhcp' });

check('an UNREADABLE lease file is null', dnsmasq.leases(), null);
check('AND NOT AN EMPTY SET - a restarting dnsmasq must freeze bindings, not blank them',
	type(dnsmasq.leases()), type(null));

fakeFs.seed('/tmp/dhcp.leases', shapes.leaseFileText([
	{ expires: 1000, mac: 'AA:BB:CC:DD:EE:01', ip: '192.168.1.10', host: 'laptop' },
	{ expires: 2000, mac: 'aa:bb:cc:dd:ee:01', ip: '192.168.1.11', host: 'laptop' },
	{ expires: 500, mac: 'aa:bb:cc:dd:ee:01', ip: '192.168.1.99', host: 'laptop' },
	{ expires: 0, mac: 'aa:bb:cc:dd:ee:02', ip: '192.168.1.20', host: '' },
	{ expires: 9999, mac: 'aa:bb:cc:dd:ee:02', ip: '192.168.1.21', host: 'printer' },
	{ expires: 7000, mac: 'not-a-mac', ip: '192.168.1.30', host: 'x' },
	{ expires: 7000, mac: 'aa:bb:cc:dd:ee:03', ip: '999.1.1.1', host: 'x' },
	{ expires: 7000, mac: 'aa:bb:cc:dd:ee:04', ip: '192.168.1.40', host: 'ok' },
	{ expires: 7000, mac: '00:11:22:33:44:55', ip: '192.168.1.50', host: 'phone' }
]) + 'later garbage\n' + '12x aa:bb:cc:dd:ee:05 192.168.1.60 five *\n');

let set = dnsmasq.leases();

check('the lease file parses', (set !== null), true);
check('FOUR MACs SURVIVE - one per address, junk rows dropped', set.count(), 4);
check('A RENEWAL WINS: the later expiry is the live address',
	set.get('aa:bb:cc:dd:ee:01').ip, '192.168.1.11');
check('and the older row leaves no address behind', set.byIp('192.168.1.99'), null);
check('A STATIC LEASE (expiry 0) OUTRANKS A LATER REAL EXPIRY',
	set.get('aa:bb:cc:dd:ee:02').ip, '192.168.1.20');
check('which is the row whose expiry is 0', set.get('aa:bb:cc:dd:ee:02').expires, 0);
check('dnsmasq\'s * for no hostname becomes an empty string',
	set.get('aa:bb:cc:dd:ee:02').host, '');
check('a MAC is normalised on the way in, so a dashed one finds it',
	set.get('AA-BB-CC-DD-EE-01').ip, '192.168.1.11');
check('a MAC nobody leased is null', set.get('aa:bb:cc:dd:ee:ff'), null);
check('a row whose expiry column is not digits is dropped', set.get('aa:bb:cc:dd:ee:05'), null);
check('and a row whose address is not an address', set.get('aa:bb:cc:dd:ee:03'), null);
check('byIp finds the client on that address', set.byIp('192.168.1.40').mac, 'aa:bb:cc:dd:ee:04');
check('and answers null for one nobody holds', set.byIp('192.168.1.77'), null);
check('an address that is not an address is null rather than a lookup',
	set.byIp('192.168.1'), null);

check('page(0, 2) is two rows', length(set.page(0, 2)), 2);

// THE PAGE ORDER IS THE MAC AND NOT THE FILE. `00:11:22:33:44:55` is the LAST
// row in the seeded file and the FIRST in the set, which is the whole of the
// difference: dnsmasq rewrites /tmp/dhcp.leases whole, so a page cut along file
// order can show one client twice and miss another between two reads a second
// apart. Every other MAC here happens to sort in the order it was written, so
// without this one row the two orders are indistinguishable and the assertion
// would be measuring nothing.
check('THE FIRST PAGE STARTS AT THE LOWEST MAC, not at the first line of the file',
	set.page(0, 1)[0].mac, '00:11:22:33:44:55');

check('page(2, 10) is the tail, short', length(set.page(2, 10)), 2);
check('page past the end is empty', length(set.page(99, 10)), 0);
check('a limit of 0 is empty rather than everything', length(set.page(0, 0)), 0);
check('A NEGATIVE OFFSET IS CLAMPED TO THE START - slice() counts from the END',
	sprintf('%J', set.page(-1, 2)), sprintf('%J', set.page(0, 2)));

// --------------------------------------------------- the accelerated road [B12]
//
// §4.12 says `leases()` "accepts an accelerated handle from `api/fast` when one
// is present". Nothing ships a `bmfast.so` before M10, so what is driven here is
// `fakes/bmfast.uc`'s ucode twin, handed over through `fast.attach({bmfast})` -
// the spelling `api/fast.uc:119-147` was given for exactly this.
//
// THE DISCRIMINATOR IS `all()`, a method the accelerator's LeaseSet carries
// (`fakes/bmfast.uc:795-797`) and §4.12's does not. It is used here rather than
// any of the four contract methods on purpose: the two roads' `page`, `get` and
// `byIp` do NOT agree today, which is written up in `api/dnsmasq.uc`'s header
// and reported, and an assertion pinning either side of that disagreement would
// make it permanent - the mistake `probes/api/ubus_uci.uc:216-223` names.
//
// The two crippled copies below are the only doubles this file builds, and both
// exist because `api/fast.attach` deliberately validates almost nothing
// (`api/fast.uc:128-135`): what a half-built accelerator looks like is what
// `acceleratedSet`'s guard is for, and there is no other way to reach it.

function variant(change) {
	let out = {};

	for (let name in fakeFast)
		out[name] = fakeFast[name];

	change(out);

	return out;
}

check('api/fast takes the ucode twin of the accelerator',
	fast.attach({ bmfast: fakeFast }), true);
check('and reports it available', fast.load().available, true);

let quick = dnsmasq.leases();

check('LEASES NOW COMES BACK FROM THE ACCELERATOR', type(quick.all), 'function');
check('and the reader below it answers no such method', type(set.all), null);
check('both roads count the same clients', quick.count(), set.count());
check('and agree about who holds which address',
	quick.get('aa:bb:cc:dd:ee:01').ip, set.get('aa:bb:cc:dd:ee:01').ip);

check('an accelerator with no leases() at all falls back',
	fast.attach({ bmfast: variant((one) => { one.leases = null; }) }), true);
check('to the ucode reader, silently and correctly', type(dnsmasq.leases().all), null);
check('with the same four clients', dnsmasq.leases().count(), 4);
check('AND WITHOUT CALLING INTO IT - the guard asks for the function first',
	log.count(/raised, so the ucode reader/), 0);

check('and so does HALF a LeaseSet - three of the four methods',
	fast.attach({ bmfast: variant((one) => {
		one.leases = (path) => ({ count: () => 0, get: (m) => null, byIp: (i) => null });
	}) }), true);
check('A HANDLE WITH NO page() IS NOT A LeaseSet, so the ucode road is taken',
	dnsmasq.leases().count(), 4);
says('and it says which method was missing', log.find(/no page/),
	/answered a handle with no page/);

check('an accelerator whose leases() raises falls back too',
	fast.attach({ bmfast: variant((one) => { one.leases = (path) => die('no lease table'); }) }), true);
check('to the same four clients', dnsmasq.leases().count(), 4);
says('carrying the accelerator\'s own words into logread',
	log.find(/raised, so the ucode reader/), /no lease table/);

// TWO SPELLINGS OF THE SAME CLEAR, and both are asserted because only one of
// them is readable from outside. `api/fast.uc:168` decides what lands with
// `type(deps.bmfast) == 'object'`, so an absent key and an explicit `null`
// come to exactly the same `injected = null` - but `attach({})` names no seam,
// and `scripts/check-layering.mjs`'s own-double rule cannot tell an empty
// object that clears everything (here) from one that changes nothing
// (`probes/api/uci.uc:107`, a different module, asserted). The named form is
// what puts the shared fake back where a reader - and that gate - can see it.
check('the accelerator comes off again', fast.attach({ bmfast: null }), true);
check('and the empty-object spelling clears it just the same',
	fast.attach({}), true);
check('and api/fast is back to the require road it cannot walk here',
	fast.load().available, false);
check('so leases() is the ucode reader once more', type(dnsmasq.leases().all), null);

// ------------------------------------------------------------- the hook payload

let long = 'abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
let event = dnsmasq.leaseEvent(shapes.hookPayload('add', 'AA:BB:CC:DD:EE:01', '192.168.1.11', long));

check('a hook payload normalises to four keys', event.action, 'add');
check('the MAC through bm.lib.mac', event.mac, 'aa:bb:cc:dd:ee:01');
check('the address through bm.lib.ipv4', event.ip, '192.168.1.11');
check('THE HOSTNAME IS CUT TO 63 - it is whatever the client said it was',
	length(event.host), 63);
check('and it is the first 63 rather than the last', substr(event.host, 0, 3), 'abc');

check('A BAD MAC IS REFUSED OUTRIGHT',
	dnsmasq.leaseEvent(shapes.hookPayload('add', 'nope', '192.168.1.11', 'x')), null);
check('so is an action dnsmasq does not send to a dhcp hook',
	dnsmasq.leaseEvent(shapes.hookPayload('arp-add', 'aa:bb:cc:dd:ee:01', '192.168.1.11', 'x')), null);
check('and so is a payload that is not an object', dnsmasq.leaseEvent('add'), null);
check('a bad address is dropped, and the event still lands',
	dnsmasq.leaseEvent(shapes.hookPayload('remove', 'aa:bb:cc:dd:ee:01', '999.9.9.9', '')).ip, '');
check('which is what remove looks like anyway - no address worth keeping',
	dnsmasq.leaseEvent(shapes.hookPayload('remove', 'aa:bb:cc:dd:ee:01', '', '')).action, 'remove');

// ------------------------------------------------------------ hookArmed [N8]
//
// THE READING IS NOT THE OBVIOUS ONE. `has_handler()` (`openwrt-src/package/network/services/dnsmasq/files/dnsmasq.init:132-140`)
// is evaluated only where the config is generated (`:1097-1101`), so the answer
// lives in `/var/etc/dnsmasq.conf.<section>` and not in whether the hook file
// is on disk now.

let blind = dnsmasq.hookArmed();

check('with no /var/etc at all nothing is armed', blind.armed, false);
check('and it says it could not read rather than pretending it looked',
	blind.read, false);
says('naming the directory', blind.reason, /var\/etc could not be listed/);

// A /var/etc that lists but holds no GENERATED config: dnsmasq has not run
// since boot, which is not the same answer as "it ran and did not ask for the
// script". The bare `BASECONFIGFILE` seeded here is never what dnsmasq writes -
// every instance config carries its section name (`openwrt-src/package/network/services/dnsmasq/files/dnsmasq.init:918`) - so it
// must not be counted as one either.

fakeFs.seed(shapes.CONF_BASE, '# left over from something else\n');

let bare = dnsmasq.hookArmed();

check('a bare dnsmasq.conf with no section suffix is not a generated config',
	bare.configs, 0);
check('and the directory WAS read this time', bare.read, true);
says('so the answer is that dnsmasq has not started', bare.reason,
	/has not started since boot/);

fakeFs.seed('/etc/hotplug.d/dhcp/30-bm-wanbind', '#!/bin/sh\n');
fakeFs.seed(shapes.confPath('cfg01dhcp'), shapes.confText(false));

let stale = dnsmasq.hookArmed();

check('THE HOOK FILE IS THERE AND THE GENERATED CONFIG DOES NOT ASK FOR IT',
	stale.armed, false);
check('the read happened, so this is an answer and not a blind spot', stale.read, true);
check('and the hook file was seen', stale.hook, true);
check('IN §4.12\'S OWN WORDS', stale.reason, 'dnsmasq not reloaded since the hook appeared');

fakeFs.seed(shapes.tmpConfPath('cfg01dhcp', 4242), shapes.confText(true));

check('A HALF-WRITTEN ${CONFIGFILE}.$$ IS NOT A GENERATED CONFIG (dnsmasq.init:919)',
	dnsmasq.hookArmed().armed, false);
check('and it is not counted as one either', dnsmasq.hookArmed().configs, 1);

fakeFs.seed(shapes.confPath('cfg01dhcp'), shapes.confText(true));

let live = dnsmasq.hookArmed();

check('A GENERATED CONFIG CARRYING dhcp-script= IS ARMED', live.armed, true);
check('with no reason to give', live.reason, null);

fakeFs.seed(shapes.confPath('cfg01dhcp'), shapes.confText(false));
fakeFs.unlink('/etc/hotplug.d/dhcp/30-bm-wanbind');

let unhooked = dnsmasq.hookArmed();

check('no hook file and no dhcp-script line is a different answer', unhooked.armed, false);
check('and it says the hook is missing rather than blaming a reload', unhooked.hook, false);
says('naming has_handler\'s three directories', unhooked.reason,
	/hotplug.d\/dhcp, tftp or neigh/);

// ----------------------------------- the hotplug directories, unreadable (O58)
//
// The reading this whole item was opened for. Until T40 `hookPresent()` was
// `length(listDir(dir, null))` over the three, and `api/fs.listDir` folds "not
// there" into "would not open" - so a `/etc/hotplug.d` root cannot read came
// back here as `hook: false`, and the sentence below it blamed three
// directories nothing had managed to open. `api/fs.listDirRead` tells the two
// apart off `fs.error()`, and these are the two answers that used to be one.
//
// `/var/etc` IS DELIBERATELY LEFT READABLE. That is the router shape that
// matters: the generated config is read, `armed` is a real answer, and the
// only thing unknown is whether a hook is sitting there waiting for a reload.
// A filesystem that has gone away entirely is a different answer and
// `hookArmed`'s first branch already gave it.
faults.arm('opendir', { why: 'Permission denied', under: '/etc/hotplug.d' });

let unsure = dnsmasq.hookArmed();

check('A HOTPLUG DIRECTORY THAT WOULD NOT OPEN IS NOT "no hook file"', unsure.hook, null);
check('armed is still a bool, because it is read out of the generated config',
	unsure.armed, false);
check('and the config WAS read, so this is an answer about one fact only', unsure.read, true);
says('the sentence says what it could not do instead of claiming three empty directories',
	unsure.reason, /hotplug directories would not list/);

// A HOOK THAT IS NAMED WINS OUTRIGHT, even with an unreadable sibling ahead of
// it in the list: `dhcp` is refused here and `neigh` holds the file, so the
// blind flag is already set when the fact turns up. Nothing an unreadable
// directory might hold could unestablish a hook another one named.
fakeFs.seed('/etc/hotplug.d/neigh/30-bm-wanbind', '#!/bin/sh\n');
faults.arm('opendir', { why: 'Permission denied', under: '/etc/hotplug.d/dhcp' });

check('a hook named in a later directory beats an earlier one that would not open',
	dnsmasq.hookArmed().hook, true);
says('and the sentence goes back to the reload', dnsmasq.hookArmed().reason,
	/not reloaded since the hook appeared/);

faults.arm('opendir', null);
fakeFs.unlink('/etc/hotplug.d/neigh/30-bm-wanbind');
check('with the fault disarmed and the file gone it is a plain false again',
	dnsmasq.hookArmed().hook, false);

report();
