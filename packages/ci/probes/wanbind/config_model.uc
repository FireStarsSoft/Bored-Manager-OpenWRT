// The three readers of /etc/config/bm_wanbind, asked with no router under them.
//
// WHAT THIS ASKS THAT `packages/ci/probes/wanbind-config.uc` DOES NOT. That one
// drives `bm.wanbind.config` end to end over a uci fake and is the parity
// witness: every sentence it asserted before T53 it still asserts, through the
// same entry points, which is what says the split changed nothing. This one
// asks `bm.wanbind.model.config_*` DIRECTLY, handing each reader a snapshot
// built here by hand - a plain object of the shape `bm.api.uci.snapshot`
// answers - so it can see the things the end-to-end road cannot:
//
//   THAT THEY ARE PURE. No uci import, no cursor, no clock, no bus, no fake of
//   any kind is attached in this file. If a reader reached for a router it
//   would raise here rather than quietly read the harness's.
//   THAT AN UNREADABLE FILE IS A SHAPE, not an exception. `{read:false}` is
//   what `api/uci.snapshot` answers for a package that would not load, and all
//   three readers have to turn it into the shipped defaults and empty lists -
//   the behaviour the old cursor road got by raising inside a try.
//   THE TWO `name`s, which is the one slip the snapshot shape invites: a
//   section's own name (`section.name`) and its `option name`
//   (`section.options.name`) are different strings, and reading the wrong one
//   would give every instance the id somebody typed as a label.
//   EVERY REFUSAL SENTENCE, as a sentence. A refusal that merely says no is
//   not what this package promises; the words reach syslog, `bmwan check` and
//   the app, and they are asserted here as text.
//
// NO CLOCK, NO ORDERING BY ANYTHING BUT `index`. The snapshot's `sections` are
// in file order because `api/uci` sorted them there, and "first in file order
// keeps what it claimed" is asserted by putting the claimant second in one case
// and first in another.

import * as mainModel from 'bm.wanbind.model.config_main';
import * as instanceModel from 'bm.wanbind.model.config_instances';
import * as bindingModel from 'bm.wanbind.model.config_bindings';

import * as bands from 'bm.model.bands';

import { check, report, says } from 'probe';

/**
 * A snapshot of the shape `bm.api.uci.snapshot` answers, out of a list of
 * `[name, type, options]` rows.
 *
 * `index` is the position in this list, which is what `api/uci_cursor.byIndex`
 * sorts on and what "file order" means everywhere below.
 */
function snapOf(rows) {
	let sections = [];
	let byName = {};

	for (let i = 0; i < length(rows); i++) {
		let one = {
			name: rows[i][0],
			type: rows[i][1],
			index: i,
			anonymous: false,
			options: (type(rows[i][2]) == 'object') ? rows[i][2] : {}
		};

		push(sections, one);
		byName[one.name] = one;
	}

	return { read: true, mtime: 1, size: 1, serial: 1, sections: sections, byName: byName };
}

/** What `api/uci.snapshot` answers for a package that would not load. */
function unread() {
	return { read: false, reason: 'bm_wanbind would not load through a fresh cursor' };
}

// ===========================================================================
// config_main: the global section.

let plain = mainModel.readMain(snapOf([]));

check('a file with no main section is the shipped defaults', plain.enabled, true);
check('with the shipped interval', plain.interval, 30);
check('and nothing to report about it', plain.reason, null);

// THE SEVEN CREATE-TIME DEFAULTS ARE NULL WHEN ABSENT, NEVER ''. That is what
// `service.settingsRead` tells "take the shipped default" from "somebody wrote
// an empty string" by, and the difference is invisible in any reply.
check('all seven raw defaults are present as keys', length(keys(plain.raw)), 7);
check('and every one of them is null, not empty string', plain.raw.rule_pref_base, null);
check('including the table base', plain.raw.wan_table_base, null);

// AN UNREADABLE PACKAGE IS THE SAME ANSWER, and this is the branch the old
// cursor road reached by raising inside its own try.
let lost = mainModel.readMain(unread());

check('a package that would not load is the shipped defaults too', lost.interval, 30);
check('and says nothing is wrong with a section it never saw', lost.reason, null);
check('with the seven keys still there', length(keys(lost.raw)), 7);

// And so is a reader handed nothing at all - total on every argument, because
// this is what a caller threading an optional snapshot hands over.
check('null is not a crash', mainModel.readMain(null).interval, 30);

let set = mainModel.readMain(snapOf([
	[ 'main', 'wanbind', { enabled: '0', interval: '90', rule_pref_base: '21000' } ]
]));

check('an interval inside the range is taken as written', set.interval, 90);
check('a disabled daemon reads disabled', set.enabled, false);
check('and a create-time default is carried EXACTLY as the section spells it',
	set.raw.rule_pref_base, '21000');

// CORRECTED AND REPORTED, which is the one place in this file where a bad
// number is not a refusal - the reconcile interval owns nothing already written
// to the router, so a typo in it means "reconcile at 30 and say why" rather
// than "do not reconcile".
let tooFast = mainModel.readMain(snapOf([ [ 'main', 'wanbind', { interval: '2' } ] ]));

check('an interval below the floor is put back to 30', tooFast.interval, 30);
says('and says so in words', tooFast.reason, /^interval 2 is outside 5-3600; using 30$/);

let tooSlow = mainModel.readMain(snapOf([ [ 'main', 'wanbind', { interval: '99999' } ] ]));

check('an interval above the ceiling is put back too', tooSlow.interval, 30);
says('with the same sentence', tooSlow.reason, /^interval 99999 is outside 5-3600; using 30$/);

// THE ONE BEHAVIOUR THAT MOVED, PINNED SO IT IS A CLAIM AND NOT A SIDE EFFECT.
// `wanbind/config.uc`'s own `flag()` tested the raw string against
// `['0','no','off','false','disabled']`; `bm.lib.uci_values.flag` - T11's single
// copy, which the models use now - folds case and trims first. So `option
// enabled 'OFF'` read TRUE before T53 and reads false now, and so does one
// written with a stray space. That is a widening toward what the operator
// typed, recorded as such in `bm/lib/uci_values.uc`'s own header, and it is the
// direction a daemon should err in: somebody who wrote OFF asked for off.
check("OFF switches the daemon off, where the pre-T53 copy read it as on",
	mainModel.readMain(snapOf([ [ 'main', 'wanbind', { enabled: 'OFF' } ] ])).enabled, false);
check('and so does a value with a stray space around it',
	mainModel.readMain(snapOf([ [ 'main', 'wanbind', { enabled: ' 0 ' } ] ])).enabled, false);
check('while a word that says nothing about it is still on',
	mainModel.readMain(snapOf([ [ 'main', 'wanbind', { enabled: 'banana' } ] ])).enabled, true);

// The two bases that live on this section and are deliberately NOT read here.
check('direct_pref_base is not the global section-s business', exists(set, 'directPrefBase'), false);

// `optionsOf` is the shared lookup, and every way of not having a section is
// the same empty object.
check('a section that is not there is an empty options object',
	length(keys(mainModel.optionsOf(snapOf([]), 'main'))), 0);
check('and so is an unread package', length(keys(mainModel.optionsOf(unread(), 'main'))), 0);
check('and so is a null snapshot', length(keys(mainModel.optionsOf(null, 'main'))), 0);

// ===========================================================================
// config_instances: one whole LAN sharing a pool of WANs.

let instances = instanceModel.readInstances(snapOf([
	[ 'main', 'wanbind', {} ],
	// Good.
	[ 'home', 'instance', { name: 'Upstairs', lan: 'lan', carrier: 'eth1' } ],
	// Refused: only 32 priorities between the client range and the catch-all.
	[ 'narrow', 'instance', { lan: 'lan2', carrier: 'eth2', rule_pref_base: '20000', catch_all_pref: '20032' } ],
	// Refused: an unreachable default in the router's own main table.
	[ 'mainbl', 'instance', { lan: 'lan3', carrier: 'eth3', catch_all_table: '254' } ],
	// Refused: no carrier.
	[ 'nowan', 'instance', { lan: 'lan5' } ],
	// Usable, and switched off. Being off is a decision, not a configuration
	// that cannot be read, so it stays in the list.
	[ 'spare', 'instance', { lan: 'lan4', carrier: 'eth4', enabled: '0' } ]
]));

check('the main section is not read as an instance', length(instances), 5);

let byId = {};

for (let one in instances)
	byId[one.id] = one;

// THE TWO NAMES. `id` is the section name and `name` is `option name`; a reader
// that mixed them up would give every instance the label as its identity and
// every log line the wrong word.
check('id is the section name', byId.home.id, 'home');
check('and name is the label somebody typed', byId.home.name, 'Upstairs');
check('a section with no label has an empty one rather than its id',
	byId.narrow.name, '');

check('a good instance is usable', byId.home.usable, true);
check('and says nothing is wrong', byId.home.reason, null);
check('its defaults are the band table-s', byId.home.rulePrefBase, bands.RULE_PREF_BASE);
check('one client per WAN unless somebody said otherwise', byId.home.clientsPerWan, 1);
check('and the whole LAN unless somebody gave a range', byId.home.rangeFrom, '');

says('a narrow band is refused by the number of priorities in it',
	byId.narrow.reason, /^only 32 ip rule priorities between rule_pref_base and catch_all_pref; at least [0-9]+ are needed$/);
says('the router-s own main table is refused by what it would cost',
	byId.mainbl.reason, /catch_all_table 254 is the router's own main or local table; putting an unreachable default in it would take the router off the network/);
says('no carrier is refused by what it means', byId.nowan.reason, /^no carrier is set, so there are no WANs to hand out$/);

check('AND EVERY REFUSED SECTION IS STILL IN THE LIST', exists(byId, 'nowan'), true);
check('a switched-off instance is not a refused one', byId.spare.reason, null);
check('it is simply off', byId.spare.enabled, false);

// -------------------------------------------- what no section can see alone

// FIRST IN FILE ORDER KEEPS WHAT IT CLAIMED. `second` is refused, `first` is
// not, and swapping the two rows would swap the answers - which is the only
// rule here that does not survive somebody adding a section at the end.
let overlap = instanceModel.readInstances(snapOf([
	[ 'first', 'instance', { lan: 'lan', carrier: 'eth1' } ],
	[ 'second', 'instance', { lan: 'lan', carrier: 'eth2', catch_all_pref: '30100' } ]
]));

check('the first of two whole-LAN instances is kept', overlap[0].reason, null);
says('and the second is refused, naming the one that claimed it',
	overlap[1].reason, /^instance first already binds the whole of it on lan, and two instances cannot decide the same address/);

// Two disjoint ranges on one LAN are two pools of clients and two pools of
// WANs, which is a thing people genuinely want.
let disjoint = instanceModel.readInstances(snapOf([
	[ 'low', 'instance', { lan: 'lan', carrier: 'eth1', range_from: '192.168.1.10', range_to: '192.168.1.99' } ],
	[ 'high', 'instance', { lan: 'lan', carrier: 'eth2', range_from: '192.168.1.100', range_to: '192.168.1.199', catch_all_pref: '30100' } ]
]));

check('two disjoint ranges on one LAN are both usable',
	disjoint[0].usable + ',' + disjoint[1].usable, 'true,true');

let touching = instanceModel.readInstances(snapOf([
	[ 'low', 'instance', { lan: 'lan', carrier: 'eth1', range_from: '192.168.1.10', range_to: '192.168.1.100' } ],
	[ 'high', 'instance', { lan: 'lan', carrier: 'eth2', range_from: '192.168.1.100', range_to: '192.168.1.199', catch_all_pref: '30100' } ]
]));

says('ONE SHARED ADDRESS IS AN OVERLAP, and the sentence names the range',
	touching[1].reason, /^instance low already binds 192\.168\.1\.10-192\.168\.1\.100 on lan/);

// Same range, different LAN: not a collision at all.
let elsewhere = instanceModel.readInstances(snapOf([
	[ 'here', 'instance', { lan: 'lan', carrier: 'eth1' } ],
	[ 'there', 'instance', { lan: 'lan_guest', carrier: 'eth2', catch_all_pref: '30100' } ]
]));

check('the same scope on another LAN is not a collision', elsewhere[1].reason, null);

// Two catch-alls at one priority would each keep rewriting the other.
let sharedPref = instanceModel.readInstances(snapOf([
	[ 'one', 'instance', { lan: 'lan', carrier: 'eth1' } ],
	[ 'two', 'instance', { lan: 'lan_guest', carrier: 'eth2' } ]
]));

says('two instances at one catch_all_pref: the second is refused',
	sharedPref[1].reason, /^catch_all_pref [0-9]+ is already taken by instance one, and two catch-alls at one priority would each keep rewriting the other$/);

// A DISABLED INSTANCE NEITHER CLAIMS NOR IS CHECKED, or switching one off would
// not be a way to free its scope - deleting the section would be the only one.
let offClaims = instanceModel.readInstances(snapOf([
	[ 'sleeping', 'instance', { lan: 'lan', carrier: 'eth1', enabled: '0' } ],
	[ 'awake', 'instance', { lan: 'lan', carrier: 'eth2' } ]
]));

check('a switched-off instance claims nothing', offClaims[1].reason, null);

check('an unread package has no instances rather than raising',
	length(instanceModel.readInstances(unread())), 0);
check('and neither does nothing at all', length(instanceModel.readInstances(null)), 0);

// `scopeBounds` on its own: a range that will not parse is the whole space,
// which is what makes the overlap test above read the right way.
check('a half-written range is read as the whole LAN',
	instanceModel.scopeBounds({ rangeFrom: '192.168.1.10', rangeTo: '' }).whole, true);
check('and so is one that runs backwards',
	instanceModel.scopeBounds({ rangeFrom: '192.168.1.99', rangeTo: '192.168.1.10' }).whole, true);
check('a real range is not', instanceModel.scopeBounds({ rangeFrom: '192.168.1.10', rangeTo: '192.168.1.99' }).whole, false);

// ===========================================================================
// config_bindings: the band, the LAN-local band, and the sections.

let usable = instanceModel.readInstances(snapOf([
	[ 'home', 'instance', { lan: 'lan', carrier: 'eth1' } ]
]));

let band = bindingModel.bandFrom(snapOf([]), usable);

check('the shipped band is usable', band.usable, true);
check('at the band table-s base', band.base, bands.DIRECT_PREF_BASE);
check('and its top is base plus span minus one', band.top, bands.DIRECT_PREF_BASE + bands.DIRECT_PREF_SPAN - 1);
check('with nothing to report', band.fallbackReason, null);

// A BAND THAT CANNOT HOLD ITS OWN WIDTH FALLS BACK AND SAYS SO. This is the one
// number in this file that is corrected rather than refused, because there is
// no binding yet to refuse.
let squeezed = bindingModel.bandFrom(snapOf([
	[ 'main', 'wanbind', { direct_pref_base: '2147483647' } ]
]), usable);

check('a base with no room falls back to the shipped one', squeezed.base, bands.DIRECT_PREF_BASE);
says('and says why', squeezed.fallbackReason, /^direct_pref_base 2147483647 cannot hold [0-9]+ ip rule priorities; using [0-9]+$/);

// A BAND THAT REACHES INTO AN INSTANCE-S CLIENT RANGE IS REFUSED, NOT MOVED -
// the app's stamped numbers and the router's must not disagree about where a
// binding lives.
let reaching = bindingModel.bandFrom(snapOf([
	[ 'main', 'wanbind', { direct_pref_base: '29999' } ]
]), usable);

check('a base that reaches an instance is left exactly where it was written', reaching.base, 29999);
check('and refused', reaching.usable, false);
says('naming the instance it would collide with',
	reaching.reason, /^direct_pref_base 29999 opens a band of [0-9]+ that reaches [0-9]+, which is not below instance home's rule_pref_base [0-9]+\. A binding numbered up there is adopted by that instance/);

// ------------------------------------------------------ the LAN-local band

let local = bindingModel.localFrom(snapOf([]), band, usable);

check('the shipped LAN-local band is wanted', local.enabled, true);
check('and usable', local.usable, true);

check('lan_local 0 switches it off without refusing it',
	bindingModel.localFrom(snapOf([ [ 'main', 'wanbind', { lan_local: '0' } ] ]), band, usable).enabled, false);

says('a local base that reaches the binding band is refused',
	bindingModel.localFrom(snapOf([ [ 'main', 'wanbind', { local_pref_base: sprintf('%d', bands.DIRECT_PREF_BASE) } ] ]), band, usable).reason,
	/is not below direct_pref_base [0-9]+\. The LAN-local rules have to be read before every binding/);

says('and one with no room at all is refused by its width',
	bindingModel.localFrom(snapOf([ [ 'main', 'wanbind', { local_pref_base: '2147483647' } ] ]), band, usable).reason,
	/^local_pref_base 2147483647 cannot hold [0-9]+ ip rule priorities$/);

// ------------------------------------------------------------ the sections

let live = { base: band.base, top: band.top, instances: usable };

// NO `when_down` HERE, DELIBERATELY: the assertion below is about what a
// section that says nothing gets, and a `good` that spelled `hold` out loud
// made that assertion read its own input back. The teeth matrix is what
// found it - the plant that changes the default to `fallback` went GREEN.
let good = { ip: '192.168.1.50', wan: 'wan', pref: '19100', table: '201' };

let direct = bindingModel.readDirect(snapOf([
	// Two sections that are NOT bindings, so "reads only `config direct`" is a
	// claim with something to be wrong about: a reader that took every type
	// would answer eleven rows, nine of them bindings and two of them refused
	// for having neither an ip nor a mac.
	[ 'main', 'wanbind', {} ],
	[ 'home', 'instance', { lan: 'lan', carrier: 'eth1' } ],
	[ 'desk', 'direct', good ],
	[ 'both', 'direct', { ip: '192.168.1.51', mac: 'aa:bb:cc:dd:ee:01', wan: 'wan', pref: '19101', table: '201' } ],
	[ 'neither', 'direct', { wan: 'wan', pref: '19102', table: '201' } ],
	[ 'nodev', 'direct', { ip: '192.168.1.52', wan: 'eth1.101', pref: '19103', table: '201' } ],
	[ 'unspec', 'direct', { ip: '0.0.0.0', wan: 'wan', pref: '19104', table: '201' } ],
	[ 'third', 'direct', { ip: '192.168.1.53', wan: 'wan', pref: '19105', table: '201', when_down: 'drop' } ],
	[ 'mainbl', 'direct', { ip: '192.168.1.54', wan: 'wan', pref: '19106', table: '254' } ],
	[ 'high', 'direct', { ip: '192.168.1.55', wan: 'wan', pref: '30000', table: '201' } ],
	[ 'dashed', 'direct', { mac: 'AA-BB-CC-DD-EE-02', wan: 'wan', pref: '19107', table: '201' } ]
]), live);

let bid = {};

for (let one in direct)
	bid[one.id] = one;

check('every section is in the list, refused ones included', length(direct), 9);

check('a good binding is usable', bid.desk.usable, true);
check('with no label given, the section name is the label', bid.desk.name, 'desk');
check('and hold is what when_down defaults to', bid.desk.whenDown, 'hold');
check('its target is the address it follows', bid.desk.label, '192.168.1.50');
check('read as an address, not a device', bid.desk.targetKind, 'ip');

says('both ip and mac is refused by what a binding follows',
	bid.both.reason, /^both ip and mac are set, and a binding follows one thing/);
says('neither is refused the other way',
	bid.neither.reason, /^neither ip nor mac is set, so there is nothing for this binding to follow$/);
says('a DEVICE name where a uci interface belongs is refused, and told the difference',
	bid.nodev.reason, /^wan eth1\.101 is not a UCI interface name\. This wants the name of the section in \/etc\/config\/network/);
says('0\\.0\\.0\\.0 parses and is still not one host',
	bid.unspec.reason, /is not one host's address, so there is nothing here to bind$/);
says('a third answer to when_down is refused, because somebody asked for something',
	bid.third.reason, /^when_down drop is neither hold nor fallback/);
says('the router-s own main table is refused by what every row would say',
	bid.mainbl.reason, /^table 254 is the router's own main table/);
says('a pref at an instance-s rule_pref_base is refused, naming the instance',
	bid.high.reason, /^pref 30000 is not below instance home's rule_pref_base 20000\. The lowest matching ip rule decides/);

// A MAC OUT OF A WINDOWS DIALOG IS THE SAME DEVICE. `bm.lib.mac.normalizeMac`
// reads dashes as colons since T11, which is why the write accepts this and the
// check has to as well.
check('a dash-spelled MAC is accepted', bid.dashed.usable, true);
check('and normalised to the spelling the lease file carries', bid.dashed.label, 'aa:bb:cc:dd:ee:02');

// ------------------------------------ what no section can see alone, and blame

let clash = bindingModel.readDirect(snapOf([
	[ 'first', 'direct', { ip: '10.0.0.1', wan: 'wan', pref: '19100', table: '201' } ],
	[ 'samepref', 'direct', { ip: '10.0.0.2', wan: 'wan', pref: '19100', table: '201' } ],
	[ 'sametarget', 'direct', { ip: '10.0.0.1', wan: 'wan', pref: '19102', table: '201' } ]
]), live);

check('the first keeps what it claimed', clash[0].reason, null);
says('the second is refused on its priority', clash[1].reason, /^pref 19100 is already taken by binding first/);
check('AND NAMES THE SECTION THAT TOOK IT, rather than leaving it to be re-derived',
	clash[1].blame, 'first');
says('the third is refused on its address', clash[2].reason, /^binding first already follows 10\.0\.0\.1/);
check('and blames the same one', clash[2].blame, 'first');
check('a binding refused on its own fields blames nobody', bid.both.blame, '');

// A DISABLED BINDING NEITHER CLAIMS NOR IS CHECKED, or switching one off would
// not be a way to free its priority.
let offBinding = bindingModel.readDirect(snapOf([
	[ 'sleeping', 'direct', { ip: '10.0.0.1', wan: 'wan', pref: '19100', table: '201', enabled: '0' } ],
	[ 'awake', 'direct', { ip: '10.0.0.2', wan: 'wan', pref: '19100', table: '201' } ]
]), live);

check('a switched-off binding claims no priority', offBinding[1].reason, null);

check('an unread package has no bindings rather than raising',
	length(bindingModel.readDirect(unread(), live)), 0);

// `readTarget` on its own: one thing, or nothing.
check('an address target reads as one', bindingModel.readTarget('10.0.0.1', '').kind, 'ip');
check('a device target reads as one', bindingModel.readTarget('', 'AA:BB:CC:DD:EE:03').mac, 'aa:bb:cc:dd:ee:03');
check('both at once is nothing', bindingModel.readTarget('10.0.0.1', 'aa:bb:cc:dd:ee:03'), null);
check('and neither is nothing', bindingModel.readTarget('', ''), null);
check('a broken address is nothing rather than a sentence', bindingModel.readTarget('10.0.0.999', ''), null);

// ===========================================================================
// PURITY, ASSERTED RATHER THAN ASSUMED. The same snapshot handed over twice
// answers twice the same - no reader keeps anything between calls - and none of
// the three ever looked at a router, because there is none attached in this
// file to look at.

let twice = snapOf([ [ 'home', 'instance', { lan: 'lan', carrier: 'eth1' } ] ]);

check('readInstances is the same answer the second time',
	sprintf('%J', instanceModel.readInstances(twice)),
	sprintf('%J', instanceModel.readInstances(twice)));
check('and so is readMain', sprintf('%J', mainModel.readMain(twice)), sprintf('%J', mainModel.readMain(twice)));
check('and so is readDirect',
	sprintf('%J', bindingModel.readDirect(twice, live)),
	sprintf('%J', bindingModel.readDirect(twice, live)));

// AND A READER DOES NOT EDIT WHAT IT WAS GIVEN, which is what lets a caller
// thread one snapshot through every question a verb asks.
check('the snapshot it was handed is untouched', length(twice.sections), 1);
check('with its options exactly as they were', twice.sections[0].options.lan, 'lan');

report();
