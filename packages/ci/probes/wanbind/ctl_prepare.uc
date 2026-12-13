// fw4's verdict, arriving from fw4's own parsers - and what the daemon does
// when it cannot be asked at all.
//
// Until T59 `wanbind/prepare.uc` decided for itself whether a `config
// forwarding` would be rendered into the IPv4 ruleset, and it looked at two
// options: `enabled` and `family`. fw4 has four gates and the other two are the
// ZONES - a forwarding naming a zone that is absent, disabled or invalid is
// dropped whole (`parse_zone_ref`, `firewall4-src/root/usr/share/ucode/fw4.uc:1067-1083`, reached from
// `parse_forwarding`, `:2236-2291`).
//
// The difference is not academic and it is not safe in the tidy direction. Read
// as cover, a dropped forwarding means this package writes NO section of its
// own for that pair: the binding's row reads bound, `forwarding: ok`, verified,
// and fw4 lets no packet through. That is the failure this whole release exists
// to remove, reached by a door nobody had looked at.
//
// So `ctl/prepare.sections()` reads `bm.api.firewall_forwardings`, where the
// four gates are transcribed exactly once, and hands the rows to
// `model/forwardings.covered`. This file drives that seam with a real
// /etc/config/firewall - and starts without one, which is the other half: a
// read that did not happen must not present as "nothing is there".

import * as fakeUci from 'uci';
import * as disk from 'fs';

import * as uciApi from 'bm.api.uci';
import * as fsApi from 'bm.api.fs';

import * as prep from 'bm.wanbind.ctl.prepare';
import * as inst from 'bm.wanbind.ctl.prepare_instance';
import * as sweeper from 'bm.wanbind.ctl.sweep';
import * as log from 'bm.lib.log';

import { check, report, says } from 'probe';

log.capture();

let seed = fakeUci.cursor();

check('the shared uci fake attaches', uciApi.attach({ uci: fakeUci }), true);
check('and the fake filesystem, for the one /proc read a zone record makes',
	fsApi.attach({ fs: disk }), true);

// ==========================================================================
// A read that did not happen is not a router with nothing on it.
//
// FIRST, because this is the one state that cannot be reached once the file
// exists: /etc/config opens perfectly well and /etc/config/firewall is not
// there at all. That is a router carrying fw3, or one where the package was
// removed, and it is where the guard earns its place - an empty cover means
// every pair looks uncovered, `claim` hands out slot 0, and the write lands on
// a section this daemon cannot see.

seed.set('network', 'lan', 'interface');
seed.set('network', 'wan', 'interface');
seed.commit('network');

let view = { byName: {
	lan: { role: 'lan', zone: 'lan', cidr: '10.9.0.0/24', device: 'br-lan', lanEvidence: [] },
	wan: { role: 'wan', zone: 'wan', cidr: '', device: 'eth1', lanEvidence: [] }
} };

let waiting = [ { id: 'desk1', usable: true, enabled: true, wan: 'wan', lan: 'lan',
	table: 0, label: '10.9.0.5' } ];

let blind = prep.sections();

check('a firewall that cannot be read reads as not read', blind.read, false);
check('and its rows are empty, which on its own would look like a clean router',
	length(blind.rows), 0);
check('the cover carries the same word, so a caller need not ask twice',
	prep.forwardings().read, false);

let refused = prep.prepareMany(waiting, view, { taken: {} });

check('so the batch refuses rather than writing', refused.ok, false);
says('and says what it could not read', refused.reason,
	/could not be read, so nothing was prepared/);
check('nothing was prepared', length(refused.prepared), 0);
check('and no forwarding was written blind', seed.get('firewall', 'bmz_0'), null);

check('the sweep refuses on the same road', sweeper.sweep({ 'lan|wan': true }), 0);
// A sweep that could not look and a sweep that found nothing to do both answer
// 0, and that is what makes the guard unprovable by its return value alone.
// What tells them apart is the sentence, so the sentence is what is asserted.
check('and says it could not look, rather than reporting a clean sweep',
	log.count(/could not be read, so no forwarding was swept/), 1);

// WHAT THE TEETH CASE ABOVE PLANTS, AND WHY IT PLANTS BOTH HALVES AT ONCE:
// `sections()` has two guards - `firewall.zones()` answering null, and
// `api/firewall_forwardings.forwardings()` answering null - and they are IN
// SERIES on one package. Both ask `bm.api.uci.snapshot('firewall')`, so no state
// reachable from here trips one without tripping the other: remove the first
// and the second still refuses, remove the second and the first got there
// first. Each on its own therefore goes GREEN and proves nothing (D305). Both
// are kept - they are separate api doors and either could start answering null
// on its own - and the case plants the pair, which is the claim that is
// actually true of this function: it does not read an unreadable file as an
// empty one.

// ==========================================================================
// The router, once it has a firewall.
//
// Two zones and no more, which is the whole point: `guest` and `ghost` are
// named by forwardings below and are NOT on this router.

seed.set('firewall', 'zone_lan', 'zone');
seed.set('firewall', 'zone_lan', 'name', 'lan');
seed.set('firewall', 'zone_lan', 'network', [ 'lan' ]);

seed.set('firewall', 'zone_wan', 'zone');
seed.set('firewall', 'zone_wan', 'name', 'wan');
seed.set('firewall', 'zone_wan', 'network', [ 'wan' ]);

// Stock OpenWrt's own, which really does cover `lan -> wan`.
seed.set('firewall', 'cfg01', 'forwarding');
seed.set('firewall', 'cfg01', 'src', 'lan');
seed.set('firewall', 'cfg01', 'dest', 'wan');

// Ours, numbered, pointing at a zone this router does not have. fw4 drops it.
seed.set('firewall', 'bmz_0', 'forwarding');
seed.set('firewall', 'bmz_0', 'src', 'lan');
seed.set('firewall', 'bmz_0', 'dest', 'guest');

// Ours, numbered, and real.
seed.set('firewall', 'bmz_1', 'forwarding');
seed.set('firewall', 'bmz_1', 'src', 'lan');
seed.set('firewall', 'bmz_1', 'dest', 'wan');

// Somebody else's, pointing at a zone that is not there either.
seed.set('firewall', 'stray', 'forwarding');
seed.set('firewall', 'stray', 'src', 'lan');
seed.set('firewall', 'stray', 'dest', 'ghost');

// An instance's, which is never a row and never a slot.
seed.set('firewall', 'bmw_home_0', 'forwarding');
seed.set('firewall', 'bmw_home_0', 'src', 'lan');
seed.set('firewall', 'bmw_home_0', 'dest', 'wan');

// And a second of the same instance's, naming the zone that is not there. An
// instance rewrites a section fw4 will not render; one it would is left alone.
seed.set('firewall', 'bmw_home_1', 'forwarding');
seed.set('firewall', 'bmw_home_1', 'src', 'lan');
seed.set('firewall', 'bmw_home_1', 'dest', 'guest');

seed.commit('firewall');

// ==========================================================================
// What the api hands over, and what the model makes of it.

let read = prep.sections();

check('the firewall was read', read.read, true);
check('every forwarding in it, in file order', length(read.rows), 6);
check('the first is the stock one', read.rows[0].section, 'cfg01');
check('which fw4 renders', read.rows[0].render, true);

check('the section naming a zone this router does not have is NOT rendered',
	read.rows[1].section + ':' + (read.rows[1].render ? 'yes' : 'no'), 'bmz_0:no');
check('and neither is the stranger naming one',
	read.rows[3].section + ':' + (read.rows[3].render ? 'yes' : 'no'), 'stray:no');

let cover = prep.forwardings(read.rows);

check('the cover says it was read', cover.read, true);
check('two rows are ours', length(cover.rows), 2);
check('and the instance sections are not among them, so their slots are never reused',
	cover.next, 2);

check('the pair this router really forwards is covered', cover.pairs['lan|wan'] != null, true);
check('by our own numbered section rather than by the stock one',
	cover.pairs['lan|wan'].section, 'bmz_1');

// THE ASSERTION THIS FILE EXISTS FOR. `bmz_0` is present, is ours, and holds
// its slot - and it covers nothing, because fw4 would drop it.
check('a pair whose forwarding names a missing zone is NOT covered',
	cover.pairs['lan|guest'] ?? null, null);
check('though the section is still a row, so its number is not handed out again',
	cover.rows[0].section, 'bmz_0');
check('and it is still ours, not a stranger', cover.rows[0].slot, 0);

check('a stranger fw4 drops is not counted as cover either', length(cover.foreign), 1);
check('and the one that is counted is the one fw4 renders',
	cover.foreign[0].section, 'cfg01');

// The counter-vector: the verdict really is about the zones. Nothing about
// either section changes - only the router gains the zone it named.
seed.set('firewall', 'zone_guest', 'zone');
seed.set('firewall', 'zone_guest', 'name', 'guest');
seed.set('firewall', 'zone_guest', 'network', [ 'guest' ]);
seed.commit('firewall');

let after = prep.forwardings();

check('adding the zone makes the very same section cover its pair',
	after.pairs['lan|guest'] != null, true);
check('and it is the section that was there all along',
	after.pairs['lan|guest'].section, 'bmz_0');

seed.delete('firewall', 'zone_guest');
seed.commit('firewall');

// ==========================================================================
// The instance half, off the same read.

let mine = inst.instanceForwardings(read.rows);

check('the instance sections are collected by id', length(keys(mine)), 1);
check('under the id in the name', mine.home != null, true);
check('both of them, in file order', length(mine.home), 2);
check('with the pair it names', mine.home[0].src + ' -> ' + mine.home[0].dest, 'lan -> wan');
check('and fw4 verdict carried, because cover is what it is weighed for',
	mine.home[0].render, true);
// The same verdict, the other way. A held section fw4 will not render lets
// nothing through, and `prepareInstance` rewrites it for exactly that reason -
// so the flag has to travel, not be assumed true because the section is there.
check('an instance section naming a zone the router does not have is not rendered',
	mine.home[1].render, false);

// ==========================================================================
// And with the file back, the pair is covered and nothing is written.

check('the batch finds the pair already covered',
	length(prep.prepareMany(waiting, view, { taken: {} }).prepared), 1);
check('so it wrote no forwarding of its own', prep.forwardings().next, 2);

// ==========================================================================
// `sweepInstances`, which nothing in this tree calls.
//
// It is ported with the rest and asserted here for that reason: a verb with no
// caller and no test is one nobody would notice had stopped answering, and the
// ucode that resolves names at run time would never say so.

seed.set('firewall', 'bmw_gone_0', 'forwarding');
seed.set('firewall', 'bmw_gone_0', 'src', 'lan');
seed.set('firewall', 'bmw_gone_0', 'dest', 'wan');
seed.commit('firewall');

check('both instances are seen', length(keys(inst.instanceForwardings())), 2);

let swept = sweeper.sweepInstances({ home: true });

check('the instance that is still configured keeps its forwardings', swept, 1);
check('and it is the one nobody kept that went',
	seed.get('firewall', 'bmw_gone_0'), null);
check('while the kept one is untouched',
	seed.get('firewall', 'bmw_home_0'), 'forwarding');

check('keeping neither takes the whole numbered set', sweeper.sweepInstances({}), 2);
check('and there is nothing of ours left to take',
	length(keys(inst.instanceForwardings())), 0);

report();
