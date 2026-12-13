// `bm.agent.model.manifest` against a manifest of the shape this repository
// actually publishes: literal text in, and the literal sentence an operator
// reads out.
//
// Nothing here downloads, verifies or installs anything, because the module
// does not either. `parse()` is handed text that has already been fetched
// beside its `.sig` and already been through `usign -V`, and every other
// export reads a value somebody else went and got. That is what makes this
// file golden vectors rather than a rig.
//
// WHICH VECTORS ARE GOLDEN BECAUSE SOMETHING ELSE IN THE TREE AGREES WITH
// THEM. The good manifest below is the object `scripts/pack-bundle.mjs:143-155`
// writes, key for key: a `manifestSchema`, a `release`, an `apiVersion`, a
// `minAgentVersion`, and a `packages` list whose entries carry `name`,
// `version`, `file`, `sha256`, `size` and `configSchema` - and no `arch` on any
// of them, because nothing published so far has one and the field is written
// here only so the refusal exists before the field does. The file names are
// judged by a pattern the tree spells three further times - `bm/update.uc:91`,
// `scripts/pin-packages.mjs:88` while pinning, `openwrt/main/agent/stage.ts:31`
// as `SAFE_ARCHIVE` while staging - so a name this module takes and one of
// those refuses is a release that cannot be built at all, and the names below
// are the ones all four have to agree about.
//
// THE SENTENCES ARE ASSERTED WORD FOR WORD, because they are the UI:
// `packages/bm-ui/src/pages/maintenance/Updates.tsx:39` renders
// `update_check`'s reason straight into the page, as LuCI's did until 2.7.0. Four of the five are
// `bm/update.uc:188-213`'s, carried over by the port without a word moving; the
// architecture one is new at T36 and has no second speller anywhere yet, which
// is the reason it is pinned here the hardest.
//
// THE TWO NUMBERS `blockers()` COMPARES AGAINST ARE READ, NOT TYPED. `RELEASE`
// and `CONFIG_SCHEMA` come from `bm.version`, so the agent-floor vector is this
// build's own major bumped by one and the schema vectors sit either side of
// this build's own schema. A version typed in here would pass today and assert
// nothing whatever the morning after a release, so the two vectors are
// themselves asserted - `isNewer` says which way round they are - before they
// are used to judge anything.
//
// AND A FACT NOBODY ANSWERED IS NULL, NEVER ZERO. `highestSchema()` of a
// release where no builder filled the field in is null, and `check()` compares
// types, so the assertion that wants null goes red for a 0. That matters more
// here than in most of this layer: a 0 invented by that function is below
// `CONFIG_SCHEMA`, so `blockers()` would refuse every release published before
// the field existed, and the router would sit on an old build insisting the new
// one would take its data backwards.

import { SAFE_FILE, highestSchema, parse, files, blockers, rollbackRemovals } from 'bm.agent.model.manifest';
import { isRefusal, reasonOf } from 'bm.lib.errors';
import { CONFIG_SCHEMA, RELEASE, isNewer } from 'bm.version';

import { check, says, report } from 'probe';

// The architecture a manifest will name first, the day the field is used
// at all.
const X86 = 'x86_64';

/**
 * Whether a name is one a manifest may carry, as a bool.
 *
 * `match()` answers an array or a null and `check()` compares types, so the
 * bool is made here rather than at every call - and made with a ternary rather
 * than out of a truthiness test, because what is asserted is "this name is
 * allowed", not "this name captured something".
 */
function named(name) {
	return match(name, SAFE_FILE) ? true : false;
}

/**
 * The nth selected entry, or an empty one.
 *
 * Not defensiveness - it is what lets a mutation be MEASURED. A planted change
 * that selects nothing leaves `files()` empty, and `picked[0].file` on an empty
 * list raises "left-hand side expression is null", which ends the probe where
 * it stands: teeth then reports "red, but not at" and proves nothing, because
 * the assertion that should have gone red was never reached. With this, the
 * assertion goes red AND every one after it still runs.
 */
function entryAt(list, at) {
	let row = (type(list) == 'array') ? list[at] : null;

	return (type(row) == 'object') ? row : { file: '', arch: '' };
}

/** A manifest around one literal entry, so each vector reads as itself. */
function oneEntry(entryText) {
	return '{"release":"2.6.0","packages":[' + entryText + ']}';
}

// A real one is 64 hex characters. Nothing in this module reads it as anything
// but text, which is asserted below rather than assumed.
const SHA = '0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0';

// `scripts/pack-bundle.mjs:143-155`, with two of the packages a release
// carries. Nothing has an `arch`, exactly as nothing published so far does.
const GOOD = '{"manifestSchema":1,"release":"2.6.0","apiVersion":3,' +
	'"minAgentVersion":"2.5.0","notes":"the September release","packages":[' +
	'{"name":"bm-agent","version":"2.6.0","file":"bm-agent_2.6.0_all.apk",' +
	'"sha256":"' + SHA + '","size":41231,"configSchema":3},' +
	'{"name":"bm-wanbind","version":"2.6.0","file":"bm-wanbind_2.6.0_all.apk",' +
	'"sha256":"' + SHA + '","size":9812,"configSchema":2}]}';

// ------------------------------------------------ parse(): what is not text
//
// The first refusal is the state a read which did not happen leaves the caller
// in - the controller reads the file and hands over whatever it got, and what
// it got when the file was not there is not a string.

says('a manifest that was never read is refused',
	reasonOf(parse(null)), /^the manifest could not be read$/);
check('and it is a refusal, not a null', isRefusal(parse(null)), true);
says('an object where the text should be', reasonOf(parse({})), /could not be read/);

// ------------------------------------------------- parse(): what is not JSON
//
// `json()` raises, so the fence around it is load-bearing: without it a mirror
// that truncated a file takes the daemon down instead of earning this sentence.

says('a manifest a mirror cut in half',
	reasonOf(parse('{"release":')), /^the manifest is not valid JSON$/);
says('a proxy login page instead of a manifest',
	reasonOf(parse('<html>sign in</html>')), /not valid JSON/);
says('an empty file is not JSON either', reasonOf(parse('')), /not valid JSON/);

// --------------------------------------------- parse(): JSON, but not this
//
// Valid JSON that is not a manifest earns the shape refusal, not the syntax
// one, because "the mirror served something else" and "the download broke" send
// somebody to two different places.

says('valid JSON that is only a version string',
	reasonOf(parse('"2.6.0"')), /^the manifest has no release or no package list$/);
says('a manifest with no release key', reasonOf(parse('{"packages":[]}')), /no release/);
says('a release that arrived as a number',
	reasonOf(parse('{"release":260,"packages":[]}')), /no release/);
says('a manifest with no package list',
	reasonOf(parse('{"release":"2.6.0"}')), /no package list/);
check('a release with no packages in it is still a manifest',
	parse('{"release":"2.6.0","packages":[]}').ok, true);

// ------------------------------------------------------ parse(): the entries

says('an entry that names no file',
	reasonOf(parse(oneEntry('{"sha256":"' + SHA + '"}'))),
	/^a package entry has no file or no sha256$/);
says('an entry that names no sha256',
	reasonOf(parse(oneEntry('{"file":"bm-agent.apk"}'))), /has no file or no sha256/);
says('an entry that is a bare string',
	reasonOf(parse(oneEntry('"bm-agent.apk"'))), /has no file or no sha256/);
check('a sha256 that is not a hash is not this gate to keep',
	parse(oneEntry('{"file":"bm-agent.apk","sha256":"nope"}')).ok, true);

// One bad entry refuses the whole release, which is 2.5.0's behaviour: the set
// goes on in one `apk add`, so a manifest with an entry nobody can read is not
// a release with one package missing.
check('one unreadable entry refuses the whole release',
	parse('{"release":"2.6.0","packages":[{"file":"bm-agent.apk","sha256":"' + SHA +
		'"},{"file":"bm-wanbind.apk"}]}').ok, false);

// ------------------------------------------------------- parse(): the names

says('a file with a directory in front of it',
	reasonOf(parse(oneEntry('{"file":"../pkg/bm-agent.apk","sha256":"' + SHA + '"}'))),
	/^a package entry names something that is not a plain .apk filename$/);
says('a file with no .apk on the end',
	reasonOf(parse(oneEntry('{"file":"bm-agent.ipk","sha256":"' + SHA + '"}'))),
	/not a plain .apk filename/);
says('a file that starts with a dot',
	reasonOf(parse(oneEntry('{"file":".bm-agent.apk","sha256":"' + SHA + '"}'))),
	/not a plain .apk filename/);

// ------------------------------------------------------- parse(): the arch
//
// `exists()` is the test rather than a truthiness one, so an entry that omits
// the field is untouched while one carrying a null or a number is refused.

says('an entry whose architecture is a number',
	reasonOf(parse(oneEntry('{"file":"bm-agent.apk","sha256":"' + SHA + '","arch":7}'))),
	/^a package entry names an architecture that is not text$/);
says('an entry whose architecture arrived as null',
	reasonOf(parse(oneEntry('{"file":"bm-agent.apk","sha256":"' + SHA + '","arch":null}'))),
	/architecture that is not text/);
check('an entry naming an architecture is fine',
	parse(oneEntry('{"file":"bm-agent.apk","sha256":"' + SHA + '","arch":"mips_24kc"}')).ok, true);
check('and an empty architecture is still text',
	parse(oneEntry('{"file":"bm-agent.apk","sha256":"' + SHA + '","arch":""}')).ok, true);

// The order of the three is the answer: a manifest 2.5.0 would have refused
// earns the sentence it earned then, and the new one is only ever read by a
// manifest that would otherwise have passed.
says('a bad name is answered before a bad architecture',
	reasonOf(parse(oneEntry('{"file":"pkg/bm.apk","sha256":"' + SHA + '","arch":7}'))),
	/not a plain .apk filename/);
says('and a missing sha256 before either of them',
	reasonOf(parse(oneEntry('{"file":"pkg/bm.apk","arch":7}'))), /has no file or no sha256/);

// -------------------------------------------- parse(): the manifest, entire
//
// Handed back as it arrived, keys and all: `check()` reads `notes`,
// `apiVersion` and `minAgentVersion` off it, and this module has no business
// deciding which of those a later release may add.

let good = parse(GOOD);
let mf = (type(good) == 'object' && type(good.manifest) == 'object') ? good.manifest : {};

check('a success carries no reason', good.reason, null);
check('the release it names', mf.release, '2.6.0');
check('both of its packages', length(mf.packages), 2);
check('the notes LuCI puts on the page', mf.notes, 'the September release');
check('the apiVersion the module bargains with', mf.apiVersion, 3);
check('the agent floor it declares', mf.minAgentVersion, '2.5.0');

// ------------------------------------------------------ SAFE_FILE, directly

check('the name a release actually ships', named('bm-agent_2.6.0_all.apk'), true);
check('a digit may start one', named('9lives.apk'), true);
check('a signature beside it is not a package', named('bm-agent.apk.sig'), false);
check('nor is the ipk of the release before', named('bm-agent.ipk'), false);
check('the suffix is lower case or it is nothing', named('BM-AGENT.APK'), false);
check('a dotfile is not a package name', named('.hidden.apk'), false);
check('a path is refused, which is the whole point', named('usr/bin/bm.apk'), false);
check('and so is the walk up out of the directory', named('../bm.apk'), false);
check('a suffix on its own is not a name', named('.apk'), false);
check('and nothing at all is not a name', named(''), false);

// ---------------------------------------------------------- highestSchema()
//
// The set is installed together, so the strictest requirement decides, not the
// first entry's - and the answer to "no entry said" is null, not nought.

check('the strictest of three requirements wins',
	highestSchema([ { configSchema: 1 }, { configSchema: 3 }, { configSchema: 2 } ]), 3);
check('a release nobody filled the field in for says nothing',
	highestSchema([ { file: 'bm-agent.apk' }, { file: 'bm-wanbind.apk' } ]), null);
check('an empty release says nothing either', highestSchema([]), null);
check('a schema of nought is a number the manifest said',
	highestSchema([ { configSchema: 0 } ]), 0);
check('nought beside a two is not the highest',
	highestSchema([ { configSchema: 0 }, { configSchema: 2 } ]), 2);
check('a schema written as text is not a schema',
	highestSchema([ { configSchema: '3' } ]), null);
check('an entry that is not an object is stepped over',
	highestSchema([ 'bm-agent.apk', null, { configSchema: 1 } ]), 1);
check('a null package list is nothing to read', highestSchema(null), null);
check('the release we publish requires schema three', highestSchema(mf.packages), 3);

// NEW COVERAGE FOR THE REPAIR (O71) - no assertion pinned the defect, so
// there is nothing here to flip; the source (this probe) had no vector for a
// double at all until now. `json()` hands a number written with a decimal
// point back as a `double` whether or not the value itself is whole, and
// `type() == 'int'` alone read `3.0` as though nobody had declared a schema -
// leaving the downgrade check below with nothing to refuse. It is read as 3.
check('a schema written as 3.0 is read as the int it names, not skipped',
	highestSchema([ { configSchema: 3.0 } ]), 3);
check('it still wins against a plain int lower than it',
	highestSchema([ { configSchema: 1 }, { configSchema: 3.0 } ]), 3);
// A double with an actual fraction is not a schema anybody ships, and is
// skipped exactly as a non-numeric value already is - never truncated into a
// number nobody wrote.
check('a schema with a real fraction is not truncated into one',
	highestSchema([ { configSchema: 3.5 } ]), null);

// ------------------------------------------------------------------ files()
//
// Three roads take an entry and there is deliberately no fourth: the entry
// names no architecture, this router does not know its own, or the two names
// are the same string.

const PLAIN = { packages: [
	{ file: 'bm-agent.apk' }, { file: 'bm-wanbind.apk' }, { file: 'bm-pppoe.apk' } ] };

const MIXED = { packages: [
	{ file: 'common.apk' },
	{ file: 'mips.apk', arch: 'mips_24kc' },
	{ file: 'arm.apk', arch: 'aarch64' },
	{ file: 'blank.apk', arch: '' } ] };

check('a release naming no architecture is all for us',
	length(files(PLAIN, 'mips_24kc')), 3);
check('and all of it for a router that cannot name its own',
	length(files(PLAIN, null)), 3);
check('our own architecture takes ours and the common ones',
	length(files(MIXED, 'mips_24kc')), 3);
check('another router takes its own and the common ones',
	length(files(MIXED, 'aarch64')), 3);
check('an unbuilt-for architecture takes the common ones',
	length(files(MIXED, X86)), 2);

// The rule the whole header is built around. A router that could not read its
// own architecture must not quietly select nothing, download nothing and report
// an update that did nothing as done.
check('a router that cannot name itself takes only common entries',
	length(files(MIXED, null)), 2);
check('and an empty architecture is not knowing either',
	length(files(MIXED, '')), 2);

check('the caller architecture is trimmed first',
	length(files(MIXED, '  mips_24kc  ')), 3);
check('and so is the entry own',
	length(files({ packages: [ { file: 'p.apk', arch: ' mips_24kc ' } ] }, 'mips_24kc')), 1);
check('the order is the manifest order', entryAt(files(MIXED, 'mips_24kc'), 1).file, 'mips.apk');
check('and the entries are the manifest own, not copies',
	(entryAt(files(MIXED, null), 0) === MIXED.packages[0]), true);

// The array is the caller's to sort; the manifest is not.
let picked = files(MIXED, null);

push(picked, { file: 'extra.apk' });
check('the answer is a fresh array the caller may edit', length(MIXED.packages), 4);

check('a null manifest selects nothing', length(files(null, 'mips_24kc')), 0);
check('and answers an array, not a null', type(files(null, null)), 'array');
check('a packages key that is not a list selects nothing',
	length(files({ packages: 'nope' }, null)), 0);
check('an entry that is not an object is skipped here too',
	length(files({ packages: [ 'x', null, { file: 'a.apk' } ] }, null)), 1);
check('the release we publish selects both packages', length(files(mf, 'mips_24kc')), 2);

// ---------------------------------------------------------------- blockers()

const MODERN = { manifestSchema: 2, release: '3.0.0', packages: [
	{ name: 'bm-agent', file: 'agent.apk', sha256: SHA, arch: 'all' },
	{ name: 'bm-native', file: 'native-x86.apk', sha256: SHA, arch: X86, default: false },
	{ name: 'bm-native', file: 'native-arm.apk', sha256: SHA, arch: 'aarch64_generic', default: false }
] };
check('schema 2 with explicit distinct variants parses', parse(sprintf('%J', MODERN)).ok, true);
check('fresh install does not admit an unvalidated native', length(files(MODERN, X86)), 1);
check('installed native updates only its own architecture',
	entryAt(files(MODERN, X86, { native: true }), 1).file, 'native-x86.apk');
check('native install cannot bypass an unknown architecture', length(files(MODERN, null, { native: true })), 1);
check('noarch is portable too', length(files({ packages: [ { arch: 'noarch' } ] }, null)), 1);
check('a binary-only unknown selection is empty', length(files({ packages: [ { arch: X86 } ] }, null)), 0);
let duplicate = { ...MODERN, packages: [ ...MODERN.packages, MODERN.packages[1] ] };
check('duplicate schema 2 variants are refused', parse(sprintf('%J', duplicate)).ok, false);
check('a string schema is not a supported numeric schema', parse(sprintf('%J', { ...MODERN, manifestSchema: '2' })).ok, false);
for (let invalid in [
	{ name: 'bm-agent', file: 'agent.apk', sha256: SHA },
	{ name: 'bm-native', file: 'native.apk', sha256: SHA, arch: 'all' },
	{ name: 'bm-native', file: 'native.apk', sha256: SHA, arch: X86, default: 'false' }
]) check('schema 2 refuses missing architecture, portable native and a nonboolean default: ' + sprintf('%J', invalid),
	parse(sprintf('%J', { ...MODERN, packages: [ invalid ] })).ok, false);

//
// The vectors either side of this build, worked out from what `bm.version`
// declares rather than typed - and asserted, so a probe that has stopped
// meaning anything says so instead of passing.

let parts = split(RELEASE, '.');

const AHEAD = sprintf('%d.0.0', int(parts[0]) + 1);
const BEHIND = '0.0.1';

check('the floor vector really is above this build', isNewer(AHEAD, RELEASE), true);
check('and the other one really is below it', isNewer(BEHIND, RELEASE), false);

// The tri-state, and the road that makes it worth being one.
check('a version that cannot be compared is refused',
	blockers({ newer: null, current: '2.5.0', latest: 'v2.6' }),
	'the published version cannot be compared with the installed one, so this router will not act on it');
says('a found that is null is cannot-tell, not a crash',
	blockers(null), /cannot be compared with the installed one/);

says('a release this router already has',
	blockers({ newer: false, current: '2.5.0', latest: '2.4.0' }),
	/^this router is already at 2.5.0 and the published release is 2.4.0$/);
says('the sentence names the version whose check this is',
	blockers({ newer: false, current: '9.9.9', latest: '2.4.0' }), /already at 9.9.9/);
says('a newer that arrived as a zero is not a yes',
	blockers({ newer: 0, current: '2.5.0', latest: '2.5.0' }), /already at/);

// PINNED AS THE REPAIR (O71). Pinned before as "a found with no versions
// leaves holes in the sentence", answering the two holes as the literal text
// `(null)` - what ucode's `%s` does with one, and a hole where a fact should
// be sitting in front of an operator. Nothing `check()` calls produces that -
// it fills `current` from RELEASE and `latest` from the manifest - but a
// second caller handing over a half-built `found` reaches this sentence too,
// and `knownVersion()` now names the gap in words instead of printing it.
check('a found with no versions names an unknown version rather than printing (null)',
	blockers({ newer: false }),
	'this router is already at a version this router could not read and the published release is a version this router could not read');

// Order is the answer: nobody is told to update the agent first about a release
// this router already has.
says('cannot-compare is answered before the agent floor',
	blockers({ newer: null, current: '2.5.0', latest: '2.6.0', minAgentVersion: AHEAD }),
	/cannot be compared/);
says('and already-at is answered before it too',
	blockers({ newer: false, current: '2.5.0', latest: '2.4.0', minAgentVersion: AHEAD }),
	/already at/);

let floor = blockers({ newer: true, current: '2.5.0', latest: '2.6.0', minAgentVersion: AHEAD });

says('a release needing an agent this router has not got', floor, /needs agent/);
check('the agent sentence, word for word', floor,
	sprintf('%s needs agent %s or newer to apply it and this router has %s - update to that first',
		'2.6.0', AHEAD, '2.5.0'));

check('a floor this build exactly meets is no blocker',
	blockers({ newer: true, current: RELEASE, latest: '2.6.0', minAgentVersion: RELEASE }), null);

// PINNED AS THE REPAIR (O71). Pinned before as "nor a floor nobody can parse"
// answering no blocker at all: `isNewer('nightly', RELEASE)` is false because
// `compare` cannot read `nightly`, and folding that into "not newer" let a
// manifest naming an agent floor nobody could parse through as though this
// router already met it - on the opposite principle from the one
// `newer === null` is refused on, three assertions above this one. `blockers()`
// now asks `compare()` directly and refuses an unreadable floor the same way.
let unreadableFloor = blockers({ newer: true, current: RELEASE, latest: '2.6.0', minAgentVersion: 'nightly' });

says('a floor nobody can parse is cannot-tell, not a pass', unreadableFloor, /cannot be compared/);
check('the unreadable-floor sentence, word for word', unreadableFloor,
	sprintf('%s declares an agent floor of %s, which cannot be compared with the agent this router has, so this router will not act on it',
		'2.6.0', 'nightly'));

check('nor an absent one',
	blockers({ newer: true, current: RELEASE, latest: '2.6.0' }), null);

// Data written at a schema the incoming build does not understand: refused now,
// while the router is still working, rather than by a service that will not
// start afterwards.
let back = blockers({ newer: true, current: RELEASE, latest: '2.6.0',
	configSchema: CONFIG_SCHEMA - 1 });

says('a release that would write the data backwards', back, /would take the data backwards$/);
check('the schema sentence, word for word', back,
	sprintf('%s writes data at schema %d and this router is already at %d - installing it would take the data backwards',
		'2.6.0', CONFIG_SCHEMA - 1, CONFIG_SCHEMA));

check('a release at this router own schema is fine',
	blockers({ newer: true, current: RELEASE, latest: '2.6.0', configSchema: CONFIG_SCHEMA }), null);
check('and one above it is not a downgrade',
	blockers({ newer: true, current: RELEASE, latest: '2.6.0', configSchema: CONFIG_SCHEMA + 1 }), null);
check('a schema that arrived as text is not read at all',
	blockers({ newer: true, current: RELEASE, latest: '2.6.0', configSchema: '1' }), null);
check('and a release declaring none is not refused for it',
	blockers({ newer: true, current: RELEASE, latest: '2.6.0', configSchema: null }), null);

says('the agent floor is answered before the schema',
	blockers({ newer: true, current: RELEASE, latest: '2.6.0', minAgentVersion: AHEAD,
		configSchema: CONFIG_SCHEMA - 1 }), /needs agent/);

check('a release this router may take earns no sentence',
	blockers({ newer: true, current: RELEASE, latest: '2.6.0', minAgentVersion: BEHIND,
		configSchema: CONFIG_SCHEMA }), null);

let newSet = [ 'bm-agent-3.0.0-r1.apk', 'bm-ui-3.0.0-r1.apk', 'bm-native-3.0.0-r1_x86_64.apk', 'unrelated-1.apk' ];
check('rollback removes introduced UI/native absent from an old full set',
	join(',', rollbackRemovals(newSet, [ 'bm-agent-2.4.1-r1.apk', 'luci-app-bm-2.4.1-r1.apk' ])), 'bm-ui,bm-native');
check('rollback keeps companions present in the previous set, including underscore archive names',
	join(',', rollbackRemovals(newSet, [ 'bm-agent_3.0.0-r1.apk', 'bm-ui_3.0.0-r1.apk' ])), 'bm-native');
check('rollback never removes an unrecorded package',
	join(',', rollbackRemovals([ 'bm-agent-3.0.0-r1.apk' ], [ 'bm-agent-2.4.1-r1.apk' ])), '');
check('rollback does not infer removals from an unread current set',
	length(rollbackRemovals(null, [ 'bm-agent-2.4.1-r1.apk' ])), 0);
check('a partial previous set without the agent does not authorize removals',
	length(rollbackRemovals(newSet, [ 'bm-wanbind-2.4.1-r1.apk' ])), 0);
check('an empty previous set does not authorize removals', length(rollbackRemovals(newSet, [])), 0);
check('lookalike and unsafe file names do not authorize removal of a companion',
	length(rollbackRemovals([ 'bm-agent-3.apk', 'bm-ui-extra-3.apk', '../bm-native-3.apk', 7 ], [ 'bm-agent-2.apk' ])), 0);

report();
