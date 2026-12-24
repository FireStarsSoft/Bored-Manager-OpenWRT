// `bm/agent/ctl/features.uc` and `bm/ctl/meta.uc`, driven against the
// fake store through the two api doors they read: `api/bm_tree.features()`
// (`bm/api/bm_tree.uc:217-281`) and `api/state.read`/`write`
// (`bm/api/state.uc:178-182`, `:205-228`). Both go through `bm.api.fs`, so
// ONE attach arms both, and the attach is asserted twice below - once for the
// boolean and once for a POSITIVE read only the fake can satisfy.
//
// TWO CONTROLLERS IN ONE FILE, AND THE REASON IS ARITHMETIC. features.uc is
// 17 code lines and meta.uc 60; a probe each would be two headers, two attach
// blocks and two `report()`s for one file of assertions, and the two subjects
// share every line of that scaffolding. They share nothing else, and the
// sections below do not mix.
//
// WHAT IS BEING WATCHED IN BOTH IS THE SAME RULE, which is why they sit well
// together: `packages/docs/layers.md#anchor:api-answers` - a value, a refusal,
// or `null` meaning the system did not answer - and the refute rule that an
// unknown must never read as a pass. Each controller has exactly one place
// where an unread fact could be folded into a confident answer, and each is
// asserted here against BOTH of the wrong values it could fold to:
//
//   `features.list()`   `null` for a directory that would not open, `[]` for
//                       one that is there and holds nothing. `check` compares
//                       types (`packages/ci/fakes/probe.uc:28-37`), so a
//                       `null` that has become `[]` is a WRONG line and not a
//                       pass. The fake separates the two the way `lsdir` does
//                       (`packages/ci/fakes/fs.uc:240`).
//   `meta.current()`    `null` for a router nobody has stamped, and NEVER
//                       schema 0 - the rule the whole migration chain rests
//                       on (`bm/agent/model/migration.uc:162-166` refuses a
//                       chain built from a zero). Schema 0 IS a record, and
//                       both facts are asserted, because a `!found` test
//                       where `found === null` was meant makes them one answer.
//
// AND EVERY STAMP IS READ BACK OFF THE STORE, not out of the envelope. That is
// this file's own version of `packages/ci/probes/api-fs.uc`'s opening rule and
// it is the assertion that matters most here: `stamp()` answering
// `{ok:true, schema}` for a write that did not land makes `bm/migrate.uc:189`
// record a step it did not take, and the next release then applies code to
// data nothing converted. `packages/ci/fakes/fs_faults.uc:95-102` is what makes
// the write fail; `onDisk()` below is what reads the bytes that are actually
// there.
//
// WHAT THIS FILE CANNOT PROVE. `time()` is real, so a first stamp is asserted
// by `firstSeen == stampedAt` rather than against a known number - which is
// the whole property `bm/ctl/meta.uc:207-208` bought by calling `time()`
// once, and the only way to see it from outside. A second stamp is asserted
// against a seeded date instead.

import * as features from 'bm.agent.ctl.features';
import * as meta from 'bm.ctl.meta';
import * as apiFs from 'bm.api.fs';
import * as registry from 'registry';
import * as store from 'fs';
import * as faults from 'fs_faults';
import * as log from 'bm.lib.log';

import { CONFIG_SCHEMA, RELEASE } from 'bm.version';
import { isRefusal, reasonOf } from 'bm.lib.errors';
import { check, says, report } from 'probe';

// Declared above every use: a module-scope `const` below a function is an
// undeclared variable inside it, there being no hoisting.
const FEATURES = '/usr/share/bm/features';
const META = '/etc/bm/state/meta.json';

// A date long before this build, so "kept" and "rewritten to now" can never be
// the same number however fast the run is.
const SEEN = 1600000000;

// ------------------------------------------------------------------- helpers

/** One field, or null - so an assertion about an answer that came back null is
 * READ rather than a raise that stops every assertion after it. */
function field(value, key) {
	return (type(value) == 'object') ? value[key] : null;
}

/** The nth entry, or an empty one, for the same reason. */
function entryAt(list, i) {
	let all = (type(list) == 'array') ? list : [];

	return (i < length(all) && type(all[i]) == 'object') ? all[i] : {};
}

/** The nth item of a plain list, or null - same reason as `entryAt`. */
function itemAt(list, i) {
	let all = (type(list) == 'array') ? list : [];

	return (i < length(all)) ? all[i] : null;
}

/** Every descriptor name in the order `list()` answered them. */
function nameLine(list) {
	let out = [];

	for (let one in (type(list) == 'array') ? list : [])
		push(out, field(one, 'name'));

	return join(',', out);
}

/** The capability list as one sentence - and a sentence that is not an array
 * at all when the answer was null, so a fold to `[]` cannot read as "no
 * capabilities" here either. */
function capLine(list) {
	return (type(list) == 'array') ? join(',', list) : 'NOT AN ARRAY';
}

/** An answer's keys, sorted - the shape a caller branches on, pinned as a
 * sentence so a key that appears or disappears is one WRONG line. */
function keyLine(value) {
	return (type(value) == 'object') ? join(',', sort(keys(value))) : 'NOT AN OBJECT';
}

/**
 * The stamp as it is ON DISK, parsed - or an empty record.
 *
 * Read through the fake's own `readfile` rather than through `meta.current()`,
 * which is the point: `current()` is one of the things being tested, and a
 * `stamp()` that answered `{ok:true}` and wrote nothing is invisible to any
 * assertion that reads it back through the same module that claimed it.
 */
function onDisk() {
	let text = store.readfile(META, null);

	if (type(text) != 'string')
		return {};

	try {
		let parsed = json(text);

		return (type(parsed) == 'object') ? parsed : {};
	}
	catch (e) {
		return {};
	}
}

log.capture();

// -------------------------------------------------------------- the attach
//
// An unasserted attach is the single most common way a probe in this tree
// proves nothing: `api/fs.attach` answers false for a deps object it will not
// take (`bm/api/fs.uc:131-148`) and leaves the module reading the REAL
// filesystem, on which every path below is absent - so `list()` would answer
// null, `current()` would answer null, and half this file would pass for the
// wrong reason. The boolean is asserted, and then a read that only the fake
// can answer is asserted beside it.

// `registry.attach` alone, NOT `apiFs.attach(registry.attach(...))`. The two
// are the same call - `registry.attach` invokes `target.attach(deps)` itself
// (`packages/ci/fakes/registry.uc:60-62`) - but the nested spelling reads to
// `check-layering.mjs` as a probe installing a double of its own on an
// attach() seam (`packages/docs/layers.md#anchor:own-double`), which is the
// rule that stops a shared fake rotting unnoticed. The boolean is therefore
// not directly assertable here; the read below is what proves the attach took.
check('the fake filesystem is attached to bm.api.fs, which is the one door both of these controllers reach the disk through',
	registry.attach(apiFs, [ 'fs' ]).fs !== null, true);

store.wipe();
store.seed(META, '{"schema":2,"release":"2.4.1","firstSeen":1600000000,"stampedAt":1600000100}');

check('AND bm.api.state READS THROUGH IT - a stamp seeded in the store is the one meta.current() answers with, which the real filesystem could not do',
	field(meta.current(), 'release'), '2.4.1');

store.seed(FEATURES + '/attach-witness.json', '{"name":"bm-witness"}');

check('and so does bm.api.bm_tree - a descriptor seeded in the store is the one features.list() answers with',
	field(entryAt(features.list(), 0), 'name'), 'bm-witness');

// ============================================================ features.uc
//
// `list()` is `bm/agent/ctl/features.uc:92-94` and `provides()` is `:147-163`.
// Neither reads a directory; what is asserted here is the two judgements the
// controller keeps - that an unread directory is not an empty one, and that a
// capability list built from an unread directory is not a list of nothing -
// plus everything the api door underneath carries onto the wire through them.

// ------------------------------------------------- the null and the empty

store.wipe();

check('features.list() is null for a features directory that would not open, never the [] that reads as "this router has no Bored Manager packages at all"',
	features.list(), null);
says('and one line says so, written once by the api door rather than twice',
	log.find(/bm_tree.features/), /not saying what it has/);
check('and only once - a second line for one failure is what the api door declines to write',
	log.count(/not saying what it has/), 1);
check('features.provides() PROPAGATES that null rather than folding it into "this router can do nothing"',
	features.provides(), null);
check('which is the fold that only exists at the old door now, not in the controller',
	capLine(features.provides()), 'NOT AN ARRAY');

store.mkdir(FEATURES, 0o755);

check('a features directory that IS there and holds nothing answers an array - a different fact from an unread one, and the one that means a router with no feature packages on it',
	type(features.list()), 'array');
check('and features.list() over it is an empty array', length(features.list()), 0);
check('features.provides() over an empty directory is an array too, never the null that means unread',
	type(features.provides()), 'array');
check('with no capability in it', length(features.provides()), 0);

// -------------------------------------------------- what reaches the wire
//
// `bm/agent/ctl/info.uc:313-314` puts both of these answers into `bm.agent
// info`. The api door copies SIX named keys and normalises them
// (`bm/api/bm_tree.uc:255-271`); every one is asserted, `description` loudest,
// because a key nothing branches on is exactly the key that disappears
// without a gate noticing.

store.wipe();
store.seed(FEATURES + '/bm-wanbind.json',
	'{"name":"bm-wanbind","version":"1.3.0","ubus":"bm.wanbind","apiVersion":3,"description":"Bind LAN clients to a WAN","provides":["binding"],"licence":"GPL-2.0"}');

let full = entryAt(features.list(), 0);

check('a descriptor reaches bm.agent info under the name it gives itself', field(full, 'name'), 'bm-wanbind');
check('with the version a person and bm/capacity.uc:442-446 both read', field(full, 'version'), '1.3.0');
check('with the ubus object it publishes', field(full, 'ubus'), 'bm.wanbind');
check('with the api version the module refuses to drive it without', field(full, 'apiVersion'), 3);
check('with the capabilities it claims', sprintf('%J', field(full, 'provides')), '[ "binding" ]');
check('AND WITH THE description - the one key whose only reader is a person with bmctl info --json open, dropped by the port and put back at the api door today (bm/api/bm_tree.uc:269)',
	field(full, 'description'), 'Bind LAN clients to a WAN');
check('a seventh key a package invented is NOT carried, which is what makes the six a list somebody has to widen deliberately',
	field(full, 'licence'), null);

store.wipe();
store.seed(FEATURES + '/bare.json', '{"name":"aa-bare","version":"0.1.0"}');

let bare = entryAt(features.list(), 0);

check('a descriptor that names only itself still reaches the wire', field(bare, 'name'), 'aa-bare');
check('with ubus present and null rather than absent, which is the shape the module coerces',
	field(bare, 'ubus'), null);
check('and apiVersion is null there too', field(bare, 'apiVersion'), null);
check('and a provides the caller can walk without testing it first', sprintf('%J', field(bare, 'provides')), '[ ]');

// -------------------------------------------------------------- provides()

store.wipe();
store.seed(FEATURES + '/bm-wanbind.json', '{"name":"bm-wanbind","provides":["binding","routing"]}');
store.seed(FEATURES + '/bm-pppoe.json', '{"name":"bm-pppoe","provides":["binding","pool"]}');

check('two packages claiming the same capability put it on the wire ONCE - the dedupe is a search for the value, not for an index',
	capLine(features.provides()), 'binding,pool,routing');
check('while the descriptor list itself is ordered by the name each package gives itself',
	nameLine(features.list()), 'bm-pppoe,bm-wanbind');

// THE SORT IS ASSERTED AGAINST A DIRECTORY READ BACKWARDS, because otherwise
// it is not asserted at all: the fake sorts and so does the real `lsdir`, so
// every "sorted" line in the suite passes with the sort deleted.
// `packages/ci/fakes/fs_faults.uc:136-150` reverses what `lsdir` answers.

faults.arm('lsdir', true);

check('the flat capability set is sorted by this controller and not by the directory - it comes out the same with the directory read backwards',
	capLine(features.provides()), 'binding,pool,routing');
check('and so is the descriptor list, by the api door underneath',
	nameLine(features.list()), 'bm-pppoe,bm-wanbind');

faults.arm('lsdir', null);

store.wipe();
store.seed(FEATURES + '/bm-odd.json',
	'{"name":"bm-odd","provides":["binding",3,["nested"],null,true,"binding"]}');

check('a number, a nested array, a null and a bool inside a provides list are not capabilities - nothing normalises what is INSIDE the array, and a half-finished install can leave any of them',
	capLine(features.provides()), 'binding');

let junk = field(entryAt(features.list(), 0), 'provides');

check('and the descriptor still reaches the wire with its own list untouched, junk and all - the api door normalises the array and never its contents',
	length(junk), 6);
check('the capability first, where the package wrote it', itemAt(junk, 0), 'binding');
check('and the number still sitting in the middle of it', itemAt(junk, 1), 3);

// AND THE ONE THING THE FILTER DOES NOT CATCH, pinned as it behaves today:
// `bm/agent/ctl/features.uc:157` tests the TYPE of each element and never its
// value, so an empty string is a capability. The module branches on these
// names, and an empty one is a name no branch can be written for.

store.wipe();
store.seed(FEATURES + '/bm-empty-claim.json', '{"name":"bm-empty-claim","provides":[""]}');

check('an empty string passes the capability filter and reaches the wire as a capability of its own',
	length(features.provides()), 1);
check('and it is empty, which is not a name the module can branch on',
	itemAt(features.provides(), 0), '');

store.wipe();
store.seed(FEATURES + '/bm-text.json', '{"name":"bm-text","provides":"binding"}');

check('a descriptor that spells provides as a STRING claims no capability at all - the api door normalises it to [] and the controller has nothing left to reject',
	capLine(features.provides()), '');
check('and it is still counted as an installed package', length(features.list()), 1);

// ------------------------------------------------ one bad file among four

store.wipe();
store.seed(FEATURES + '/good-a.json', '{"name":"bm-a","provides":["alpha"]}');
store.seed(FEATURES + '/half-written.json', '{ not json');
store.seed(FEATURES + '/nameless.json', '{"version":"9"}');
store.seed(FEATURES + '/good-b.json', '{"name":"bm-b","provides":["beta"]}');
store.seed(FEATURES + '/README', 'not a descriptor at all');

check('one descriptor a half-finished install left behind does not end the listing - a router with three packages must not read as a router with none',
	nameLine(features.list()), 'bm-a,bm-b');
check('and both surviving capabilities are still offered', capLine(features.provides()), 'alpha,beta');
says('the file that will not parse says so', log.find(/half-written.json will not parse/), /treating it as absent/);
says('and the one that names nothing is skipped by name - by the CONTROLLER now, once per process (O76)',
	log.find(/ignoring nameless.json/), /does not name itself/);
check('a file that is not .json is passed over in silence, not reported',
	log.count(/README/), 0);

// ------------------------------------ O76: once per file, per process
//
// PINNED AS THE REPAIR. Until T38 the skipped-descriptor line was written by
// `bm/api/bm_tree.uc` on EVERY call, at `err`, for ever - and nothing caches
// this directory (deliberately: `apk add` can land a feature five seconds
// before the module asks), so one stray file put an ERROR-LEVEL line in
// `logread` on every poll from the app and every LuCI page load, underneath
// whatever real fault an operator had opened `logread` to find. The 2.5.0
// reader wrote the same line at `debug`, invisible without `BM_DEBUG`, which
// is why a half-installed descriptor had never once been reported.
//
// Neither level is right; ONE LINE PER DISTINCT FILE PER PROCESS is, and
// that is state the api layer must not hold and this one may. The api now
// answers `{entries, skipped}` and says nothing
// (`packages/ci/probes/api-bm-tree.uc` pins the silence); the controller
// writes the line and remembers it did.
//
// The counts below are AFTER the three `features.list()` calls the block
// above already made, which is the whole point: on the old behaviour each of
// them wrote its own pair of lines.
check('the half-written file was reported exactly once, across every call so far in this process',
	log.count(/ignoring half-written.json/), 1);
check('and so was the nameless one', log.count(/ignoring nameless.json/), 1);

features.list();
features.list();
features.provides();

check('three more reads add no further line for the same file - the poll that used to write one per call now writes none',
	log.count(/ignoring half-written.json/), 1);
check('nor for the other', log.count(/ignoring nameless.json/), 1);

// A DIFFERENT broken file is news and is said. The dedupe is by NAME, not a
// latch on "have I ever complained": a second half-finished install landing
// a second bad descriptor must not be hidden by the first one.
store.seed(FEATURES + '/third-bad.json', '{"nope":true}');
features.list();

says('a file that goes bad later is reported when it appears', log.find(/ignoring third-bad.json/), /once per file/);
check('and the earlier two are not repeated alongside it', log.count(/ignoring half-written.json/), 1);

// -------------------------------------------------- sorting and aliasing
//
// `sort()` IS IN PLACE IN UCODE and returns the same array, so an exported
// array somebody else sorts is a real bug shape - and so is a cached one
// handed out as fresh. `bm/api/bm_tree.uc:226` builds a new array per call and
// `:304` sorts THAT; `bm/agent/ctl/features.uc:162` sorts a list the function
// built itself. Both are asserted from outside, by mutating what came back.

store.wipe();
store.seed(FEATURES + '/bm-order.json', '{"name":"bm-order","provides":["zeta","alpha"]}');
store.seed(FEATURES + '/bm-other.json', '{"name":"bm-other","provides":["mid"]}');

let held = features.list();

push(held, { name: 'zz-forged', version: '0.0.0', ubus: null, apiVersion: null, description: null, provides: [] });

check('the array features.list() answered is the callers own - pushing a forged package into it does not grow the next answer',
	nameLine(features.list()), 'bm-order,bm-other');

let caps = features.provides();

push(caps, 'forged');

check('and so is the capability list - pushing into it does not grow the next answer either',
	capLine(features.provides()), 'alpha,mid,zeta');

let entries = features.list();

features.provides();

check('calling provides() does not reorder the entries a caller is holding from list()',
	nameLine(entries), 'bm-order,bm-other');
check('AND NO PACKAGE OWN provides LIST IS SORTED BY THE CAPABILITY WALK - what bm-order said about itself is what goes on the wire, in its own order, even though the flat set beside it is sorted',
	sprintf('%J', field(entryAt(entries, 0), 'provides')), '[ "zeta", "alpha" ]');
check('while the flat set that walked it is sorted', capLine(features.provides()), 'alpha,mid,zeta');

store.seed(FEATURES + '/bm-late.json', '{"name":"bm-late","provides":["late"]}');

check('a descriptor apk landed five seconds ago is in the next answer - nothing in this controller caches, which is the reason it re-reads',
	nameLine(features.list()), 'bm-late,bm-order,bm-other');

// ================================================================ meta.uc
//
// `current()` is `bm/ctl/meta.uc:128-135`, `schema()` `:148-152`,
// `stamp()` `:175-259` and `compatibility()` `:291-315`.

// ------------------------------------------------- current() and schema()
//
// ABSENT IS NULL AND NULL IS NEVER SCHEMA 0. Every shape below that is not a
// record is asserted to be null rather than to be falsy, because a `0` and a
// `null` are the two answers this file exists to keep apart.

store.wipe();

check('meta.current() is null on a router nobody has stamped - the file is created by the first bmctl migrate and its absence is what says this router has not been here before',
	meta.current(), null);
check('meta.schema() is null there too, which is the dataSchema a fresh router puts on the wire',
	meta.schema(), null);

store.seed(META, '{"schema":"3","release":"2.4.1"}');
check('a record whose schema is a STRING is not a record - "3" > 3 is not a comparison anybody meant to write',
	meta.current(), null);
check('and schema() answers null for it rather than handing the string on',
	meta.schema(), null);

store.seed(META, '{"schema":3.5,"release":"2.4.1"}');
check('a record whose schema is a float is not a record either', meta.current(), null);

store.seed(META, '{"release":"2.4.1","firstSeen":1600000000}');
check('nor is one with no schema field at all', meta.current(), null);

store.seed(META, '{"schema":1,"rele');
check('nor is a meta.json a power cut truncated', meta.current(), null);

store.seed(META, '{"schema":0,"release":"0.0.1"}');
check('but a stamp AT zero IS a record - "stamped at 0" and "never stamped" are different findings and this is the one place they could become one',
	field(meta.current(), 'schema'), 0);
check('and schema() hands the zero back rather than folding it to null through a truthiness test',
	meta.schema(), 0);

store.seed(META, sprintf('{"schema":%d,"release":"2.4.1","firstSeen":1600000000}', CONFIG_SCHEMA));
check('a whole record comes back whole, not just its number',
	field(meta.current(), 'firstSeen'), SEEN);

// ------------------------------------------------------- stamp() refusals

store.wipe();

let notAnInt = meta.stamp('3', null);

check('meta.stamp() refuses a schema written as a string rather than writing a record current() would then refuse to read back',
	isRefusal(notAnInt), true);
says('and the refusal reason is a SLUG a caller branches on', reasonOf(notAnInt), /^bad-argument$/);
check('with no space in it, which is what makes it a slug and not the sentence compatibility() answers with',
	index(reasonOf(notAnInt), ' '), -1);
check('the refusal carries the value it would not take, and nothing else',
	keyLine(notAnInt), 'ok,reason,value');
check('AND NOTHING WAS WRITTEN FOR IT', store.stat(META), null);

check('a float schema is refused by the same slug', reasonOf(meta.stamp(3.0, null)), 'bad-argument');
check('and a schema nobody supplied at all', reasonOf(meta.stamp(null, null)), 'bad-argument');
check('with the state file still absent after all three', store.stat(META), null);

// ---------------------------------------------------------- a first stamp

store.wipe();

let firstStamp = meta.stamp(CONFIG_SCHEMA, null);

check('meta.stamp() answers ok', field(firstStamp, 'ok'), true);
check('naming the schema it stamped', field(firstStamp, 'schema'), CONFIG_SCHEMA);
check('and the release that stamped it, read from bm/version.uc:40 rather than typed in',
	field(firstStamp, 'release'), RELEASE);
check('the success envelope carries exactly those three keys', keyLine(firstStamp), 'ok,release,schema');

let written = onDisk();

check('AND THE RECORD IS ON DISK - the envelope is the claim and the store is the evidence',
	written.schema, CONFIG_SCHEMA);
check('with the release that stamped it beside the number', written.release, RELEASE);
check('and the four fields a reader expects, no more', keyLine(written), 'firstSeen,release,schema,stampedAt');
check('firstSeen and stampedAt AGREE on a first stamp, because one time() answers both - two calls could straddle a second and write a one-second lie into the field that exists to say when this router was first seen',
	written.firstSeen, written.stampedAt);
check('and the date is a number a person can read beside the schema, not a null',
	type(written.stampedAt), 'int');
check('no note is invented when none was given', written.note, null);
check('the record is at the state directory 0600, not the 0644 a bare writefile would leave',
	field(store.stat(META), 'mode'), 0o600);

// ------------------------------------------------- a stamp over a stamp

store.wipe();
store.seed(META, sprintf('{"schema":1,"release":"2.3.0","firstSeen":%d,"stampedAt":%d}', SEEN, SEEN));

let second = meta.stamp(2, 'wanbind scoped instances');
let kept = onDisk();

check('a second stamp answers ok for the number it moved to', field(second, 'schema'), 2);
check('THE DATE THIS ROUTER WAS FIRST SEEN SURVIVES THE STAMP - it is the one date that explains why the data looks the way it does',
	kept.firstSeen, SEEN);
check('while stampedAt moves off it', (kept.stampedAt != SEEN), true);
check('the schema on disk is the one that was stamped', kept.schema, 2);
check('and the release on disk is the build that stamped it, not the build that wrote the old record',
	kept.release, RELEASE);
check('a note travels onto the record', kept.note, 'wanbind scoped instances');

store.wipe();
store.seed(META, sprintf('{"schema":1,"release":"2.3.0","firstSeen":%d}', SEEN));
meta.stamp(2, 7);
check('a stamp carrying a note that is not a string still lands', onDisk().schema, 2);
check('and the note is dropped rather than written as a number', onDisk().note, null);

// ------------------------------------- a firstSeen that is not a date
//
// Captured again here so the two counts below are about THESE stamps and not
// about anything earlier in the file. `log.capture()` empties the buffer.

log.capture();

store.wipe();
store.seed(META, sprintf('{"schema":1,"release":"2.3.0","firstSeen":"2020-01-01","stampedAt":%d}', SEEN));

meta.stamp(2, null);

check('a firstSeen that is not a date is replaced by today, because there is no better date to put there',
	type(onDisk().firstSeen), 'int');
says('AND THE REWRITE IS SAID OUT LOUD - silently rewriting the one date the record exists to preserve is not something a reader should have to diff two files to discover',
	log.find(/no usable firstSeen/), /the original date is gone/);

// THE DEFECT THIS PROBE FOUND, NOW PINNED AS THE REPAIR. `stamp()` used to
// read the previous record through `current()`, and `current()` answers null
// for a record whose SCHEMA is unreadable - the exact shape the clause above
// was written for, "one somebody hand-edited, one an older release wrote a
// string into". So for that record `meta` was null, `firstSeen` was rewritten
// to `now` with no line, and the "said out loud" promise could not fire on
// the one case it existed for. `stamp()` now reads `api/state.read` directly
// and keeps `current()` for the question `current()` answers.
//
// Both halves are asserted, because the repair has two: the date SURVIVES a
// record this file will not otherwise vouch for, and a record with a date
// that is not a date still gets its line.

log.capture();

store.wipe();
store.seed(META, sprintf('{"schema":"1","release":"2.3.0","firstSeen":%d,"stampedAt":%d}', SEEN, SEEN));

meta.stamp(2, null);

check('a record whose SCHEMA is unreadable KEEPS its firstSeen - the date is read off the disk, not through current(), which will not vouch for that record',
	onDisk().firstSeen, SEEN);
check('and nothing is announced, because nothing was rewritten',
	log.count(/no usable firstSeen/), 0);

log.capture();

store.wipe();
store.seed(META, '{"schema":"1","release":"2.3.0","firstSeen":"2020-01-01","stampedAt":1}');

meta.stamp(2, null);

check('a record that is unreadable in BOTH fields still gets a date', type(onDisk().firstSeen), 'int');
says('AND THE REWRITE IS STILL SAID OUT LOUD for it, which is the case the clause could not reach before',
	log.find(/no usable firstSeen/), /the original date is gone/);

// -------------------------------------------- a stamp that cannot land
//
// THE ASSERTIONS THAT MATTER MOST IN THIS FILE. A stamp that says it landed
// and did not makes `bm/migrate.uc:189` record a step it did not take, and the
// next release then applies its code to data nothing converted -
// `bm/migrate.uc:156-163` will stamp CONFIG_SCHEMA over it without running
// anything. Each case asserts three things: that the answer is a REFUSAL and
// not an ok, that the refusal names no schema, and that the record on disk is
// still the OLD one.

log.capture();

store.wipe();
store.seed(META, sprintf('{"schema":1,"release":"2.3.0","firstSeen":%d,"stampedAt":%d}', SEEN, SEEN));

faults.arm('short', 0);
let shortStamp = meta.stamp(2, null);
faults.arm('short', null);

check('a stamp whose bytes never reached the disk is a refusal, not an ok', isRefusal(shortStamp), true);
says('and meta.stamp() names that failure by a slug', reasonOf(shortStamp), /^write-failed$/);
check('carrying the number it WANTED rather than a schema key, so a reader skimming keys does not come away thinking the stamp moved',
	field(shortStamp, 'wanted'), 2);
check('and no schema key at all on that road', field(shortStamp, 'schema'), null);
check('nor a release, which would read as a stamp this build had made', field(shortStamp, 'release'), null);
check('the refusal carries exactly three keys', keyLine(shortStamp), 'ok,reason,wanted');
check('THE RECORD ON DISK IS STILL THE OLD ONE', onDisk().schema, 1);
check('with the old release still beside it', onDisk().release, '2.3.0');
check('and the temporary is not left lying next to it', store.stat(META + '.tmp'), null);
says('with the failure in logread for whoever goes looking', log.find(/was not saved/), /the stamp on disk is unchanged/);

faults.arm('chmod', true);
let unchmodded = meta.stamp(2, null);
faults.arm('chmod', null);

check('a stamp whose mode would not take is a refusal too - it is refused BEFORE the rename, so the old record was never replaced',
	isRefusal(unchmodded), true);
says('and from here it is the same finding: nothing was stamped', reasonOf(unchmodded), /^write-failed$/);
check('the old record survives that one as well', onDisk().schema, 1);

faults.arm('rename', true);
let stranded = meta.stamp(2, null);
faults.arm('rename', null);

check('a stamp the disk would not move into place is a refusal', isRefusal(stranded), true);
says('by the same slug, because a caller can do nothing different about the three',
	reasonOf(stranded), /^write-failed$/);
check('AND THE RECORD ON DISK IS UNTOUCHED - three ways for a write to fail and not one of them leaves a schema on disk that nothing migrated to',
	onDisk().schema, 1);
check('the temporary is gone after that one too', store.stat(META + '.tmp'), null);

// And with nothing armed, the same call lands - so the three refusals above
// are the faults talking and not a stamp that never worked in this section.
let recovered = meta.stamp(2, null);

check('with nothing armed the same stamp lands', field(recovered, 'ok'), true);
check('and the stamp is on disk at last', onDisk().schema, 2);
check('having kept the date through all four attempts', onDisk().firstSeen, SEEN);

// ------------------------------------------------------- compatibility()
//
// THE THREE ANSWERS AND THEIR KEYS ARE READ BY THE SERVICE START PATH AND MAY
// NOT MOVE: `packages/bm-agent/files/usr/share/ucode/bm/agent/runtime/daemon.uc:99-105`
// refuses to publish `bm.agent` at all on `!compat.ok`, `bm/migrate.uc:116-126` reads
// `ok`, `reason`, `schema` and `fresh`, and
// `packages/bm-agent/files/usr/share/ucode/bm/agent/view/cli_print.uc:86-107` reads all five,
// `pending` included. So the KEY SET of each answer is asserted, not just the
// fields this file happens to care about.

store.wipe();

let fresh = meta.compatibility();

check('a router nobody has stamped may run', field(fresh, 'ok'), true);
check('and says it is fresh in a key of its own, which is what bm/migrate.uc:123 turns into "start from the build own schema"',
	field(fresh, 'fresh'), true);
check('reporting the BUILD schema, there being no other', field(fresh, 'schema'), CONFIG_SCHEMA);
check('the fresh answer carries exactly three keys and pending is not one of them',
	keyLine(fresh), 'fresh,ok,schema');

store.seed(META, sprintf('{"schema":%d,"release":"2.5.0"}', CONFIG_SCHEMA));

let level = meta.compatibility();

check('data at EXACTLY this build schema is ok', field(level, 'ok'), true);
check('and is not fresh - something has been written on this router', field(level, 'fresh'), false);
check('with nothing pending, which bmctl.uc:199 tests with > 0 rather than for truthiness',
	field(level, 'pending'), 0);
check('the equal answer carries exactly four keys', keyLine(level), 'fresh,ok,pending,schema');

store.seed(META, '{"schema":1,"release":"2.3.0"}');

let behind = meta.compatibility();

check('data behind this build still runs', field(behind, 'ok'), true);
check('reporting the schema found on disk rather than the one this build wants',
	field(behind, 'schema'), 1);
check('and how many steps are owed', field(behind, 'pending'), CONFIG_SCHEMA - 1);
check('the behind answer has the same four keys as the equal one', keyLine(behind), 'fresh,ok,pending,schema');

store.seed(META, '{"schema":0,"release":"0.0.1"}');

let atZero = meta.compatibility();

check('a router stamped AT zero is not a fresh one - a !found test where found === null was meant would have made these one answer',
	field(atZero, 'fresh'), false);
check('and it is behind by the whole chain', field(atZero, 'pending'), CONFIG_SCHEMA);

store.seed(META, sprintf('{"schema":%d,"release":"9.9.9"}', CONFIG_SCHEMA + 1));

let ahead = meta.compatibility();

check('ONE SCHEMA ABOVE THIS BUILD REFUSES TO RUN - a downgrade is easy and the data does not come back with it',
	field(ahead, 'ok'), false);
check('and is never reported as fresh', field(ahead, 'fresh'), false);
check('reporting the number it FOUND rather than the one it understands', field(ahead, 'schema'), CONFIG_SCHEMA + 1);
check('the ahead answer carries exactly four keys, and pending is not one of them because nothing is pending on a router this build will not touch',
	keyLine(ahead), 'fresh,ok,reason,schema');
check('the sentence names the schema on disk, built from bm/version.uc:63 here rather than typed in',
	index(field(ahead, 'reason'), sprintf('schema %d', CONFIG_SCHEMA + 1)) >= 0, true);
check('AND THE NUMBER THIS BUILD UNDERSTANDS, so the operator agentd.uc:34 writes to and bmctl.uc:197 prints to sees both',
	index(field(ahead, 'reason'), sprintf('only understands %d', CONFIG_SCHEMA)) >= 0, true);
says('and it says what to do about it', field(ahead, 'reason'), /install the newer packages again, or restore a snapshot/);

// THE ONE PLACE THIS FILE SPEAKS TWO VOCABULARIES AT ONCE, pinned rather than
// argued with: the ahead REPORT is `{ok:false, reason}`, which is exactly the
// shape `bm.lib.errors.isRefusal` recognises, and its `reason` is an English
// sentence where `bm/lib/errors.uc:59-63` says a reason is a slug. It is
// deliberate - two callers print it verbatim with no view between them and the
// operator - and it is asserted here so that a caller which starts branching
// on `reasonOf()` is a change somebody has to make on purpose.
check('the ahead report is shaped like a refusal to isRefusal(), though it is a report about this router and not a refusal envelope',
	isRefusal(ahead), true);
check('and its reason is a sentence, not the slug the refusal vocabulary promises - a slug has no spaces and this has many',
	index(field(ahead, 'reason'), ' ') >= 0, true);

// AN INHERITED HAZARD, ASSERTED RATHER THAN LEFT TO BE DISCOVERED.
// `api/state.read` answers null for absent AND for unparseable on purpose
// (`bm/api/state.uc:18-22`), so a truncated stamp reads here as a fresh
// install, and `bm/migrate.uc:156-163` then stamps CONFIG_SCHEMA over it
// without running a single step. `bm/ctl/meta.uc:120-126` writes this down
// and declines to fix it under a port; this is the assertion that makes the
// next reader meet it.

log.capture();

store.wipe();
store.seed(META, '{"schema":1,"relea');

let truncated = meta.compatibility();

check('A STAMP A POWER CUT TRUNCATED READS AS A FRESH INSTALL, which is a router at schema 1 about to be recorded as one at this build schema without a step being run',
	field(truncated, 'fresh'), true);
check('and it claims the router may run', field(truncated, 'ok'), true);
says('the only trace is the api door saying the file will not parse',
	log.find(/state.meta.json will not parse/), /treating it as absent/);

report();
