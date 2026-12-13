// §4.11, both halves, wired the way a daemon wires them: `bm.api.uci` over a
// loading cursor, `bm.api.fs` over the in-memory filesystem, `bm.api.shell`'s
// recorder for `nft` and `/etc/init.d/firewall`, and `bm.api.loop` on the
// virtual clock. `api/firewall`, `api/firewall_forwardings` and
// `api/firewall_fw4` are proven in ONE process because they are one seam:
// `forwardings()` needs `zones()`, `setFlowOffload` reverts on the answer
// `firewall.reload()` gives it, and both halves share one coalescer. Splitting
// them would mean two copies of the cursor fixture below - and there is
// nowhere to put one copy, because `check-ucode.sh` RUNS every file under
// `probes/` and `fakes/uci.uc` belongs to another task this wave.
//
// WHAT THIS PROBE IS NOT EVIDENCE FOR (the D47 rule; the api headers list the
// same):
//
//   1. NOTHING IS SPAWNED, RELOADED OR RENDERED. Every reload is asserted as
//      the exact argv and the exact timeout; that `/etc/init.d/firewall
//      reload` runs `fw4 reload` is `firewall4-src/root/etc/init.d/
//      firewall:24-26`, read and not run. No nft ruleset exists anywhere in
//      this repository, so `rendered()` is asserted against `fw4.uc`'s own
//      parsers and never against an outcome.
//   2. THE UCI HERE IS THE SHARED FAKE, and its loaded-package semantics are
//      F02's work, not this file's evidence. `bm.api.uci`'s write path opens
//      with `loadInto(cur, pkg)` (`api/uci_edit.uc:89`) because a fresh cursor
//      has loaded nothing and `uc_uci_pkg_command` refuses NOTFOUND without
//      loading (`ucode-src/lib/uci.c:1585-1586`) - which is D47, and which
//      `packages/ci/probes/api/uci.uc` owns. What is asserted here is that
//      this file's writes read back, not that a commit reaches a file.
//   3. `/etc/config/firewall` IS DELIBERATELY NOT ON THE FAKE FILESYSTEM, so
//      `api/uci`'s snapshot cache watches nothing and every read here is a
//      fresh one (`api/uci.uc`'s `snapshot`: an unwatched package is served
//      from nothing and remembered as nothing). The cache is T14's to prove;
//      what is proven here is the answer, not the bookkeeping.

import * as firewall from 'bm.api.firewall';
import * as fwd from 'bm.api.firewall_forwardings';
import * as fw4 from 'bm.api.firewall_fw4';
import * as uciApi from 'bm.api.uci';
import * as fsApi from 'bm.api.fs';
import * as shell from 'bm.api.shell';
import * as loop from 'bm.api.loop';
import * as clock from 'bm.lib.clock';
import * as log from 'bm.lib.log';

import * as fakeUci from 'uci';
import * as disk from 'fs';
import * as fakeShell from 'shell';
import * as fakeLoop from 'uloop';

import { check, says, report } from 'probe';
import { isRefusal, reasonOf } from 'bm.lib.errors';

log.capture();

// ------------------------------------------------------- the seeding cursor
//
// One cursor of the probe's own to write the fixture with, beside the fresh
// ones `bm.api.uci` opens per call. It is the SHARED fake's cursor and not a
// double of it: since F02 that fake models `load()`/`unload()`, the
// one-argument `get_all()` that `snapshot()` needs, and the per-cursor loaded
// list this file's writes depend on.

let seed = fakeUci.cursor();

// ------------------------------------------------------------------ the wiring

let when = 1000000;

clock.attach({ now: () => when });

check('the shared uci fake attaches', uciApi.attach({ uci: fakeUci }), true);
check('the fake filesystem attaches', fsApi.attach({ fs: disk }), true);
check('the shell recorder attaches', shell.attach(fakeShell), true);
check('the loop attaches to the virtual clock', loop.attach({ uloop: fakeLoop }), true);

// ------------------------------------------- fw4's own parsers, transcribed
//
// `firewall4-src/root/usr/share/ucode/fw4.uc:1047-1065`. The two assertions
// that matter are the two where a tidier reading disagrees: fw4 does not
// lowercase and does not trim, so the values a reasonable helper accepts are
// values fw4 refuses - and a refused value drops the whole section.

check('parse_bool: 1 is on', fw4.fw4Bool('1'), true);
check('parse_bool: yes is on', fw4.fw4Bool('yes'), true);
check('parse_bool: 0 is off', fw4.fw4Bool('0'), false);
check('parse_bool: no is off', fw4.fw4Bool('no'), false);
check('parse_bool: TRUE IS NEITHER - fw4 does not lowercase', fw4.fw4Bool('TRUE'), null);
check('parse_bool: a space is not trimmed either', fw4.fw4Bool(' 1'), null);
check('parse_bool: enabled is NOT a fw4 spelling, though bm.lib.uci_values takes it',
	fw4.fw4Bool('enabled'), null);
check('parse_bool: absent is unparsable, and the default is applied by the caller',
	fw4.fw4Bool(null), null);

check('parse_family: any is 0', fw4.fw4Family('any'), 0);
check('parse_family: all is 0', fw4.fw4Family('all'), 0);
check('parse_family: * is 0', fw4.fw4Family('*'), 0);
check('parse_family: inet is 4', fw4.fw4Family('inet'), 4);
check('parse_family: ipv4 is 4', fw4.fw4Family('ipv4'), 4);
check('parse_family: ipv6 is 6', fw4.fw4Family('ipv6'), 6);
check('parse_family: ipv46 is 4, because the 4 arm is asked first', fw4.fw4Family('ipv46'), 4);
check('parse_family: ANY is UNPARSABLE - the section goes', fw4.fw4Family('ANY'), null);
check('parse_family: junk is unparsable', fw4.fw4Family('junk'), null);

// `to_array` (`fw4.uc:264-276`), which is the difference between two members
// and one member with a space in its name.
check('a plain option SPLITS on blanks, so "lan guest" is two members',
	sprintf('%J', fw4.fw4List('lan guest')), sprintf('%J', [ 'lan', 'guest' ]));
check('a uci list stays a list',
	sprintf('%J', fw4.fw4List([ 'lan', 'guest' ])), sprintf('%J', [ 'lan', 'guest' ]));
check('and nothing is nothing, never one empty member', length(fw4.fw4List(null)), 0);

// The wildcard grouping (`fw4.uc:2113-2149`).
check('a trailing + becomes a prefix match', fw4.fw4Device(fw4.fw4Invert('pppoe-ab+')).kind, 'prefix');
check('and the + is off the pattern', fw4.fw4Device(fw4.fw4Invert('pppoe-ab+')).value, 'pppoe-ab');
check('a plain name is exact', fw4.fw4Device(fw4.fw4Invert('eth0')).kind, 'exact');
check('a bare + matches NOTHING, because nftables has no wildcard-only match',
	fw4.fw4Device(fw4.fw4Invert('+')).kind, 'none');
check('a + in the middle is an invalid pattern fw4 skips', fw4.fw4Device(fw4.fw4Invert('a+b')), null);
check('! sets invert', fw4.fw4Invert('!eth0').invert, true);
check('and takes exactly one, so !!lan is a member named !lan', fw4.fw4Invert('!!lan').value, '!lan');

// ------------------------------------------------------- /etc/config/firewall
//
// The fixture: a stock-shaped `lan` and `wan`, a guest zone joined by the
// whitespace spelling, a pool zone joined only by a device wildcard, an
// IPv6-only zone, a disabled zone, and a zone with no `option name` at all.

check('with nothing written, the package would not load and zones() is NULL - not []',
	firewall.zones(), null);

// `set(config, section, type)` with three arguments is what creates a section
// of a type (`ucode-src/lib/uci.c:1014-`), and the shared fake models exactly
// that - so the type goes on last and by the three-argument spelling.
function seedSection(section, kind, options) {
	seed.set('firewall', section, kind);

	for (let key in options)
		seed.set('firewall', section, key, options[key]);
}

seedSection('defs', 'defaults', { input: 'REJECT', output: 'ACCEPT', forward: 'REJECT' });
seedSection('lan', 'zone', { name: 'lan', input: 'ACCEPT', network: [ 'lan' ] });
seedSection('wan', 'zone', { name: 'wan', input: 'REJECT', network: [ 'wan', 'wan6' ] });
seedSection('guest', 'zone', { name: 'guest', network: 'guest1 guest2' });
seedSection('pool', 'zone', { name: 'pool', device: [ 'pppoe-ab+', '+', 'a+b', '!eth9' ] });
seedSection('six', 'zone', { name: 'six', family: 'ipv6', network: [ 'wan6only' ] });
seedSection('off', 'zone', { name: 'off', enabled: '0', network: [ 'offnet' ] });
seedSection('nameless', 'zone', { network: [ 'orphan' ] });
seedSection('hinted', 'zone', { name: 'hinted' });

let zones = firewall.zones();

check('zones() reads every zone section', length(zones), 8);
check('in file order, lan first', zones[0].name, 'lan');
check('a zone with no option name RENDERS NOTHING - fw4 requires it', zones[6].renders, false);
says('and says why in fw4\'s own words', zones[6].reason, /mandatory but not set/);
check('option enabled 0 is a zone fw4 skips', zones[5].renders, false);
says('with fw4\'s own sentence', zones[5].reason, /is disabled, ignoring section/);
check('the guest zone read TWO members out of one whitespace option',
	length(zones[2].networks), 2);
check('the second of which is guest2', zones[2].networks[1].value, 'guest2');
check('the pool zone kept every device entry, the unusable ones included',
	length(zones[3].devices), 4);
check('and the + in the middle read as an invalid pattern', zones[3].devices[2], null);

// ----------------------------------------------------------- zoneOf, all three
//
// `iface` is `api/netifd.normalise`'s record. Membership by name, by device
// wildcard, and by the netifd hint alone.

check('membership by network name', firewall.zoneOf({ name: 'lan', device: 'br-lan' }, zones), 'lan');
check('membership by the whitespace spelling', firewall.zoneOf({ name: 'guest2' }, zones), 'guest');
check('membership by a DEVICE WILDCARD: pppoe-ab+ claims pppoe-ab7',
	firewall.zoneOf({ name: 'nomention', l3Device: 'pppoe-ab7' }, zones), 'pool');
check('the same wildcard does not claim a device outside the prefix',
	firewall.zoneOf({ name: 'nomention', l3Device: 'pppoe-zz1' }, zones), null);
// DOCUMENTS, NOT GUARDS. A bare `+` never reaches `zoneOf` as a wildcard: the
// parse layer drops it, and that layer has teeth of its own. This assertion
// records the end-to-end answer, and the mutation measurement says so - no
// mutant of `zoneOf` kills it, because there is nothing here for one to break.
// Counted as a coverage hole once (O43); it is a description of settled
// behaviour, and the next mutant count should read it as one.
check('a BARE + claims nothing, so an unrelated device is in no zone',
	firewall.zoneOf({ name: 'nomention', l3Device: 'wlan0' }, zones), null);
check('an INVERTED device entry is a negative match, never a membership',
	firewall.zoneOf({ name: 'nomention', l3Device: 'eth9' }, zones), null);
check('MEMBERSHIP THROUGH THE NETIFD HINT ALONE - nothing in /etc/config names it',
	firewall.zoneOf({ name: 'ppp0', l3Device: 'pppoe-x', zone: 'hinted' }, zones), 'hinted');
check('a hint naming a zone fw4 would not build wins nothing',
	firewall.zoneOf({ name: 'ppp1', zone: 'off' }, zones), null);
check('and an interface in no zone answers null, never a guess',
	firewall.zoneOf({ name: 'nothing', l3Device: 'eth7' }, zones), null);

// THE ROAD THE null ABOVE USED TO SHARE, and it had no assertion at all until
// the two values were separated. "This interface belongs to nobody" is the
// null above; "you handed me something I cannot read" is this refusal, and a
// caller cannot fix the second by retrying it.
let unreadable = firewall.zoneOf(null, zones);

check('an argument zoneOf cannot read is REFUSED, never answered "in no zone"',
	isRefusal(unreadable), true);
says('and the refusal says what a membership question is made of',
	reasonOf(unreadable), /a membership question is an interface record/);

check('lanZone finds the zone holding the lan network', firewall.lanZone(zones), 'lan');
check('and with no such zone it answers NULL rather than guessing "lan"',
	firewall.lanZone([]), null);

// AND THE TWO ROADS ABOVE AND BELOW ARE NOW DIFFERENT VALUES, which is the
// whole point of them being asserted next to each other. "No zone holds the
// lan network" is the `null` above - a real answer about this router. "You
// handed me something that is not the array zones() answered" is the refusal
// below, and `zones()` answering null for a firewall config that would not
// load is exactly how a controller gets here. A caller writing
// `lanZone(zones()) ?? 'lan'` would hand the refusal on as if it were a zone
// name, because a refusal is an object and objects are truthy
// (`packages/docs/layers.md#anchor:api-answers`).
let unread = firewall.lanZone(null);

check('a caller that could not read the zones at all is REFUSED, not answered null',
	isRefusal(unread), true);
says('and the refusal names the argument as the thing to fix',
	reasonOf(unread), /looked up in the array zones/);

// --------------------------------------------------------------- mtu_fix
//
// `fw4.uc:2039-2042` drops the WHOLE zone, so this fails closed: an unreadable
// /proc/version reads as kernel 0.

check('with no /proc/version, a zone asking for mtu_fix does not render',
	firewall.ensureZone('mtuz', { mtu_fix: '1' }).ok, false);
says('and the refusal names the whole-zone consequence',
	log.find(/ensureZone refused "mtuz"/), /WHOLE zone/);

disk.seed('/proc/version', 'Linux version 4.9.198 (buildbot@builder) #0 SMP\n');
check('kernel 4.9 is below fw4\'s floor, so mtu_fix is still refused',
	firewall.ensureZone('mtuz', { mtu_fix: '1' }).ok, false);

disk.seed('/proc/version', 'Linux version 4.10.0 (buildbot@builder) #0 SMP\n');
check('kernel 4.10 is the floor itself and mtu_fix is written',
	firewall.ensureZone('mtuz', { mtu_fix: '1' }).ok, true);

disk.seed('/proc/version', 'Linux version 6.6.73 (buildbot@builder) #0 SMP\n');
check('and a modern kernel of course', firewall.ensureZone('mtuz2', { mtu_fix: '1' }).ok, true);

// ------------------------------------------------- ensureZone's four refusals

for (let bad in [ 'extra', 'extra_src', 'extra_dest', 'custom_chains' ]) {
	let shape = {};
	shape[bad] = 'anything';

	check('ensureZone refuses ' + bad + ', which fw4 warns about and IGNORES',
		firewall.ensureZone('z' + bad, shape).ok, false);
}

check('a zone name fw4 could not read as an identifier is refused',
	firewall.ensureZone('9bad', { input: 'ACCEPT' }).ok, false);

let made = firewall.ensureZone('newz', { name: 'newz', input: 'ACCEPT', masq: '1' });

check('a good zone is written', made.ok, true);
check('and reported as created', made.created, true);
check('and read back through a fresh cursor', made.readBack.masq, '1');
check('with option name carrying fw4\'s zone name', made.readBack.name, 'newz');

let again = firewall.ensureZone('newz', { name: 'newz', input: 'ACCEPT', masq: '1' });

check('writing the same shape again creates nothing', again.created, false);
check('and changes nothing', length(again.changed), 0);

// ---------------------------------------------------------------- setZoneList

check('setZoneList refuses an option that is not network or device',
	firewall.setZoneList('newz', 'input', [ 'ACCEPT' ]).ok, false);

let listed = firewall.setZoneList('newz', 'device', [ 'pppoe-cd+', 'eth3' ]);

check('a device list is written', listed.ok, true);
check('and reads back ENTRY BY ENTRY, not by count',
	sprintf('%J', listed.readBack), sprintf('%J', [ 'pppoe-cd+', 'eth3' ]));
check('an empty list deletes the option, which is the rule api/uci.listSet documents',
	firewall.setZoneList('newz', 'device', []).ok, true);
check('after which the zone has no device entries left',
	uciApi.get('firewall', 'newz', 'device'), null);

// ------------------------------------------------------------------ removeZone

seedSection('mixed', 'zone', { name: 'mixed', network: [ 'ourpool', 'somebody' ] });

let kept = firewall.removeZone('mixed', [ 'ourpool' ]);

check('a zone holding somebody else\'s member is NOT removed', kept.ok, false);
says('and the refusal names the member', kept.reason, /somebody/);
check('with no argument nothing is owned, so it is refused again',
	firewall.removeZone('mixed', null).ok, false);

let dropped = firewall.removeZone('mixed', [ 'ourpool', 'somebody' ]);

check('a zone whose every member the caller owns is removed', dropped.removed, true);
check('and it is gone from the config', dropped.readBack, null);
check('removing a zone that is not there is not a failure',
	firewall.removeZone('nosuchzone', []).removed, false);

// --------------------------------------------------------------------- state()

check('with no /var/run/fw4.state, state() is NULL', firewall.state(), null);

disk.seed('/var/run/fw4.state',
	'{"zones":[{"name":"lan","match_devices":["br-lan"],"match_rules":[{"family":4}]}],' +
	'"networks":{"lan":{"device":"br-lan","zone":"lan"}},"ipsets":null,"includes":[]}');

let held = firewall.state();

check('a written state file reads back its zones', length(held.zones), 1);
check('with the devices fw4 matched on', held.zones[0].match_devices[0], 'br-lan');
check('and the networks fw4 read off ubus', held.networks.lan.zone, 'lan');

// EVERY reload, restart and stop deletes it first (`firewall4-src/root/sbin/fw4:31, 53, 67`),
// so a reader that catches the router mid-rebuild sees nothing at all.
disk.unlink('/var/run/fw4.state');

check('and after a reload has deleted it, state() is null again - never {}',
	firewall.state(), null);

// --------------------------------------------------------------------- loaded()

fakeShell.resetLog();
fakeShell.setCapture(0, 'table inet fw4\ntable inet filter\n');

check('loaded() sees fw4\'s table', firewall.loaded(null), true);
check('through exactly one capture', length(fakeShell.capturesAsked()), 1);
says('and the argv is nft list tables inet, wrapped by api/shell_capture',
	fakeShell.capturesAsked()[0].argv[2], /'nft' 'list' 'tables' 'inet'/);

fakeShell.setCapture(0, 'table inet filter\n');

check('the answer is CACHED for ten seconds, so this is still true', firewall.loaded(null), true);
check('and nothing was spawned for it', length(fakeShell.capturesAsked()), 1);
check('{fresh:true} bypasses the cache', firewall.loaded({ fresh: true }), false);
check('which did spawn', length(fakeShell.capturesAsked()), 2);

when = when + 11;
fakeShell.setCapture(null, null);

check('past the ten seconds, an nft that will not answer is NULL, never false',
	firewall.loaded(null), null);

// -------------------------------------- reload, and where it went (D80)
//
// `firewall.reload()` and this file's coalescer are GONE. An api file talks to
// its own primitive; restarting or reloading a service is `api/procd`'s, and
// how many edits share one rebuild is a batching policy, which is a controller's
// (`packages/docs/layers.md#anchor:api-independence`). What is asserted here is
// that the door is shut and that nothing in this layer reaches for it.

check('the module carries no reload at all', type(firewall.reload), null);
check('nor does the forwardings half', type(fwd.reload), null);

fakeShell.resetLog();
fakeShell.setRun(0);
fakeLoop.resetTimers();

check('a zone write spawns NOTHING - no reload rides along with it',
	length(fakeShell.runsAsked()), 0);
// ------------------------------------------------------------- rendered(), the
// matrix
//
// The zone records are the ones read above. `null` for a zone name is "fw4 has
// no such zone", which is what a disabled, invalid or absent zone resolves to.

let lanZ = zones[0];
let wanZ = zones[1];
let sixZ = zones[4];

check('a plain lan -> wan forwarding renders',
	fwd.rendered({ src: 'lan', dest: 'wan' }, lanZ, wanZ), true);
check('enabled ABSENT means 1', fwd.rendered({ src: 'lan', dest: 'wan' }, lanZ, wanZ), true);
check('enabled 1 renders',
	fwd.rendered({ enabled: '1', src: 'lan', dest: 'wan' }, lanZ, wanZ), true);
check('enabled 0 does not',
	fwd.rendered({ enabled: '0', src: 'lan', dest: 'wan' }, lanZ, wanZ), false);
check('an UNPARSABLE enabled does not either - fw4 drops the section',
	fwd.rendered({ enabled: 'maybe', src: 'lan', dest: 'wan' }, lanZ, wanZ), false);
check('and neither does TRUE, which only a lowercasing reader would take',
	fwd.rendered({ enabled: 'TRUE', src: 'lan', dest: 'wan' }, lanZ, wanZ), false);

check('family any renders as IPv4 cover',
	fwd.rendered({ family: 'any', src: 'lan', dest: 'wan' }, lanZ, wanZ), true);
check('family inet too',
	fwd.rendered({ family: 'inet', src: 'lan', dest: 'wan' }, lanZ, wanZ), true);
check('family ipv4 too',
	fwd.rendered({ family: 'ipv4', src: 'lan', dest: 'wan' }, lanZ, wanZ), true);
check('family ipv6 is NOT IPv4 cover',
	fwd.rendered({ family: 'ipv6', src: 'lan', dest: 'wan' }, lanZ, wanZ), false);
check('an unparsable family drops the section',
	fwd.rendered({ family: 'junk', src: 'lan', dest: 'wan' }, lanZ, wanZ), false);

check('src or dest missing is a section fw4 refuses outright',
	fwd.rendered({ src: 'lan' }, lanZ, null), false);
check('a src naming a zone fw4 did not build covers nothing',
	fwd.rendered({ src: 'off', dest: 'wan' }, null, wanZ), false);
check('src * needs no zone at all',
	fwd.rendered({ src: '*', dest: 'wan' }, null, wanZ), true);

// The two branches §4.11 calls out as new.
check('A FORWARDING WITH NO FAMILY BETWEEN AN IPv6-ONLY ZONE IS NOT IPv4 COVER',
	fwd.rendered({ src: 'lan', dest: 'six' }, lanZ, sixZ), false);
check('and family any does not protect it - parse_family answers 0 and infer_family raises 0',
	fwd.rendered({ family: 'any', src: 'lan', dest: 'six' }, lanZ, sixZ), false);
check('the source side infers the same way',
	fwd.rendered({ src: 'six', dest: 'wan' }, sixZ, wanZ), false);
check('CONFLICTING FAMILIES DROP THE SECTION',
	fwd.rendered({ family: 'ipv4', src: 'lan', dest: 'six' }, lanZ, sixZ), false);
check('a forwarding declaring ipv6 into an ipv6 zone is no CONFLICT, and still no IPv4 cover',
	fwd.rendered({ family: 'ipv6', src: 'lan', dest: 'six' }, lanZ, sixZ), false);
check('and an IPv4 forwarding between zones with no family of their own renders',
	fwd.rendered({ family: '4', src: 'lan', dest: 'wan' }, lanZ, wanZ), true);

// ------------------------------------------------------------- forwardings()

seedSection('bmfwd', 'forwarding', { src: 'lan', dest: 'wan' });
seedSection('bmz_0', 'forwarding', { src: 'lan', dest: 'pool' });
seedSection('old_lan_pool', 'forwarding', { src: 'lan', dest: 'pool' });
seedSection('luci_one', 'forwarding', { src: 'guest', dest: 'wan' });
seedSection('dead', 'forwarding', { src: 'lan', dest: 'six' });
seedSection('offsec', 'forwarding', { enabled: '0', src: 'lan', dest: 'guest' });

function classify(name) {
	if (name == 'bmz_0' || name == 'bmfwd')
		return 'ours';

	if (name == 'old_lan_pool')
		return 'legacy';

	return null;
}

let read = fwd.forwardings(firewall.zones(), classify);

check('every forwarding section is a row, rendered or not', length(read.rows), 6);
check('the disabled one is a row too, because its slot stays claimed',
	read.rows[5].section, 'offsec');
check('and it renders nothing', read.rows[5].render, false);
check('lan -> six renders nothing, because six is IPv6 only', read.rows[4].render, false);
check('so it claims no pair', exists(read.pairs, 'lan|six'), false);
check('OURS wins the lan|pool pair over the legacy section covering it',
	read.pairs['lan|pool'].section, 'bmz_0');
check('a foreign section is still cover', read.pairs['guest|wan'].section, 'luci_one');
check('and is reported as foreign', length(read.foreign), 3);
check('with the legacy list kept apart', read.legacy[0].section, 'old_lan_pool');
check('a classifier that raises reads as foreign rather than as ours',
	fwd.forwardings(firewall.zones(), (name) => (name == 'bmfwd') ? die('no') : null).rows[0].owner,
	'foreign');

let addedFwd = fwd.ensureForwarding('bmz_1', 'lan', 'guest');

check('a forwarding is written', addedFwd.ok, true);
check('and read back through a fresh cursor', addedFwd.readBack.dest, 'guest');
check('ensureForwarding refuses a pair with no dest', fwd.ensureForwarding('bmz_2', 'lan', '').ok, false);
check('and a written forwarding can be removed', fwd.removeForwarding('bmz_1').removed, true);
check('after which it is not there', uciApi.readBack('firewall', 'bmz_1'), null);

// ---------------------------------------------------------------- flow offload

check('with no flow_offloading option, offload is OFF - fw4\'s own default of 0',
	fwd.flowOffload(), false);
check('and the hardware flag likewise', fwd.flowOffloadHw(), false);

seed.set('firewall', 'defs', 'flow_offloading', '1');

check('a 1 reads as on', fwd.flowOffload(), true);

seed.set('firewall', 'defs', 'flow_offloading', 'perhaps');

check('an UNPARSABLE value is NULL, because fw4 stops rendering entirely there',
	fwd.flowOffload(), null);

seed.delete('firewall', 'defs', 'flow_offloading');

// ------------------------------ setFlowOffload: it writes, and says what remains
//
// The reload and the put-back-on-refusal left this file with `reload()` (D80).
// What used to be four outcomes decided here - ran, folded, refused, reverted -
// is now one answer plus the facts a controller needs to decide them itself.

fakeShell.resetLog();
fakeShell.setRun(0);

let on = fwd.setFlowOffload(true);

check('turning offload on succeeds', on.ok, true);
check('the value is on disk', fwd.flowOffload(), true);
check('AND NOTHING WAS SPAWNED - the reload belongs to the caller now',
	length(fakeShell.runsAsked()), 0);
check('it says the ruleset has not been rebuilt with it', on.reloadRequired, true);
check('and hands back what the option held before, for the put-back',
	on.previous, null);
check('with the section to write it back to', (type(on.section) == 'string'), true);
check('the old outcome keys are gone, so nothing reads as already-reloaded',
	on.reloaded, null);
check('nor as already-reverted', on.reverted, null);

let off = fwd.setFlowOffload(false);

check('turning it off succeeds too', off.ok, true);
check('and NOW previous is the value it just replaced, not null',
	off.previous, '1');
check('still nothing spawned', length(fakeShell.runsAsked()), 0);
check('the value stands', fwd.flowOffload(), false);
// ----------------------------------------------- THE RECORDER NEVER SAW fw4
//
// The whole of §4.11's safety property, asserted over every argv this probe
// produced rather than over the one call that would have broken it: `fw4
// flush` deletes every nft table of every family on the router
// (`firewall4-src/root/sbin/fw4:58-69`), and `/etc/init.d/firewall stop` is
// exactly that (`firewall4-src/root/etc/init.d/firewall:20-22`). Neither the word `fw4` as a
// binary nor the verbs `stop`, `flush` and `restart` may appear in anything
// this layer hands a shell.

fakeShell.resetLog();
fakeShell.setRun(0);
fakeShell.setCapture(0, 'table inet fw4\n');
fakeLoop.advance(4000);

// Every road out of this layer that CAN reach a shell, driven once. `reload()`
// is no longer one of them (D80), which is why the list below is shorter than
// it was and why the assertion it feeds is stronger: after this layer stopped
// reloading, the only argv it can produce at all is `nft list tables inet`.
firewall.loaded({ fresh: true });

let spawned = '';

for (let one in fakeShell.runsAsked())
	spawned += sprintf('%J', one.argv) + '\n';

for (let one in fakeShell.capturesAsked())
	spawned += sprintf('%J', one.argv) + '\n';

check('no argv this layer produced contains "flush"', match(spawned, /flush/) ? true : false, false);
check('none contains the fw4 binary', match(spawned, /"fw4"|\/fw4/) ? true : false, false);
check('none carries the stop verb', match(spawned, /"stop"/) ? true : false, false);
check('none carries the restart verb', match(spawned, /"restart"/) ? true : false, false);
// This used to assert that the one init verb this layer produced was `reload`.
// It produces NONE now (D80), which is the stronger sentence and the one the
// rule is about: not "the verb was the safe one" but "this layer does not run
// init verbs". Whether `stop` is refused is `api/procd`'s per-service table and
// is proven in its own probe.
check('THIS LAYER PRODUCES NO INIT VERB AT ALL, safe or otherwise',
	match(spawned, /init\.d/) ? true : false, false);

// Both public commit doors must reach UCI for the firewall package and return
// a failed flash write honestly. The commit observer sees successful writes
// only, independently of the wrapper's reply.
let committed = [];
fakeUci.onCommit((pkg, text) => push(committed, { package: pkg, text: text }));
let commitCursor = fakeUci.cursor();
commitCursor.set('firewall', 'commit_probe', 'zone');
commitCursor.set('firewall', 'commit_probe', 'name', 'commit_probe_zone');
commitCursor.save('firewall');
let beforeCommit = fakeUci.commits('firewall');
check('FIREWALL COMMIT REPORTS THE REAL UCI WRITE', firewall.commit().ok, true);
check('firewall commit writes exactly once to its own package', fakeUci.commits('firewall'), beforeCommit + 1);
check('the write observer names the firewall package', committed[0]?.package, 'firewall');
says('the write observer contains the saved configuration', committed[0]?.text, /commit_probe_zone/);
beforeCommit = fakeUci.commits('firewall');
check('FORWARDINGS COMMIT REPORTS THE REAL UCI WRITE', fwd.commit().ok, true);
check('forwardings commit also writes exactly once to firewall', fakeUci.commits('firewall'), beforeCommit + 1);
let writesBeforeFailure = length(committed);
fakeUci.failCommit('firewall', true);
check('FIREWALL COMMIT PROPAGATES A FAILED FLASH WRITE', firewall.commit().ok, false);
check('FORWARDINGS COMMIT PROPAGATES A FAILED FLASH WRITE', fwd.commit().ok, false);
check('neither refused commit appears as a successful write', length(committed), writesBeforeFailure);
fakeUci.failCommit('firewall', false);
fakeUci.onCommit(null);

report();
