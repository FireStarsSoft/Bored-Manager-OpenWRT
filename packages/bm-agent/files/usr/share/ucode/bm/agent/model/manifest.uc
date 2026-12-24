// What a signed release manifest IS, and whether this router may take the
// release it names.
//
// Nothing here fetches anything, verifies a signature or writes a byte. The
// text that reaches `parse()` has already been downloaded beside its `.sig`
// and already been through `usign -V`; the download, the verification, the
// staging, the `apk add` and the rollback store are the controller's at T38.
// What is left is the half that only reads and refuses, which is the half a
// probe can hold still.
//
// Ported from `bm/update.uc`: `SAFE_FILE` (`bm/update.uc:88-91`), `highestSchema`
// (`:177-186`), `parseManifest` (`:188-213`) and `blockers` (`:312-337`).
// Three things changed and nothing else did.
//
// FIRST, `parse()` TAKES THE TEXT rather than a path. `parseManifest` opened
// the file itself (`readfile`, `:189`), which a model may not do. Its first
// refusal is kept for an argument that is not a string, because that is
// exactly the state a read which did not happen leaves the caller in - the
// controller reads, and hands over whatever it got.
//
// SECOND, `arch` IS NEW, and `files()` with it (§5.2: "signed manifest,
// `SAFE_FILE`, optional `arch`"). No manifest carries the field today -
// `scripts/pack-bundle.mjs:144` writes `manifestSchema: 1` and no entry has
// an `arch` key - and none will until a per-architecture package ships. It is
// written now so the refusal exists before the field does: the first router
// to meet a manifest that names architectures must already know that an entry
// for another one is not for it, and the release that introduces the field is
// the worst possible moment to start teaching old routers that.
//
// THIRD, EVERY ENTRY POINT IS GUARDED against the shape it is handed.
// `blockers` indexed `found` with no test at all, which was safe while
// `check()` was its only caller and is not a habit to carry into a file that
// two controllers and a probe will call with whatever they have.
//
// THE REFUSALS ARE SENTENCES, NOT SLUGS, and that is the one place this file
// departs from `bm.lib.errors`' documented idiom on purpose: the router's own
// pages render `update_check`'s `reason` straight into Maintenance
// (`packages/bm-ui/src/pages/maintenance/Updates.tsx:39`, as LuCI's did until 2.7.0), so
// these strings are the words an operator reads when an update will not go
// ahead. Changing one changes the UI of a shipped release, so every one of
// them is kept here word for word, and the envelope around them is still
// `errors.refusal` so there is one `{ok:false, reason}` in the tree and not
// two.
//
// `json()` RAISES on text that is not JSON, so the fence around it is
// load-bearing rather than decorative (`update.uc:194-199` has one,
// `api/fs.uc:196` has one). Without it a manifest a mirror truncated takes the
// daemon down instead of earning the sentence written for exactly that case.
// It is the only `try` in the file and it holds one expression, which is the
// most a fence should ever hold.
//
// `bm.version` is layer `lib` by the named exception at
// `packages/docs/layers.md#table:paths`, so the import below is `model -> lib` and
// nothing here reaches any further than that.
//
// O71 CLOSES THREE DIFFERENCES FROM 2.5.0's BEHAVIOUR THAT SURVIVED THE PORT
// UNCHANGED, EACH ARGUED AT THE FUNCTION IT LIVES IN RATHER THAN ONLY HERE.
// `blockers()` let an agent floor it could not parse through as though the
// floor had been met, on the opposite principle from the one it already
// applies to `newer`; `highestSchema()` skipped a `configSchema` a builder
// wrote as `3.0` rather than `3`, leaving the downgrade check nothing to
// refuse; and a `found` missing `current`/`latest` printed the literal text
// `(null)` into a sentence an operator reads. None of the three was a T36
// regression - all three came over from `update.uc` unchanged - and the probe
// that pinned each one as it stood now pins the repair.

import { refusal } from 'bm.lib.errors';
import { matchText as match } from 'bm.lib.pattern';
import { arrayOr, objectOr } from 'bm.lib.uci_values';
import { CONFIG_SCHEMA, RELEASE, compare } from 'bm.version';

/**
 * The only shape a manifest may name a package file with.
 *
 * A manifest naming a file with a slash in it would put a package outside the
 * working directory and turn a URL into a path traversal. Names come from a
 * signed file, so this should never fire - which is exactly why it is checked:
 * the signature says who wrote the manifest, not that what they wrote is
 * harmless, and the name is about to be joined with a directory and handed to
 * a downloader and then to apk.
 *
 * `update.uc:91` moved here rather than copied. The tree holds two further
 * spellings of the same pattern, both outside the router -
 * `scripts/pin-packages.mjs:88` checks it while pinning, `openwrt/main/agent/stage.ts:31`
 * as `SAFE_ARCHIVE` while staging - and they are the app's and CI's copies of
 * a rule the router must enforce for itself regardless of what either of them
 * did first.
 */
export const SAFE_FILE = /^[A-Za-z0-9][A-Za-z0-9._+-]*\.apk$/;

/** Packages introduced by the recorded current set, absent from its rollback
 * set. Only our optional companions may be removed; a partial set without an
 * agent archive never authorizes a removal. Both archive naming styles work. */
export function rollbackRemovals(current, previous) {
	function contains(archives, name) {
		let pattern = regexp('^' + name + '[-_][0-9][A-Za-z0-9._+-]*\\.apk$');
		return length(filter(arrayOr(archives), (file) => type(file) == 'string' && match(file, pattern))) > 0;
	}
	if (!contains(current, 'bm-agent') || !contains(previous, 'bm-agent'))
		return [];
	return filter([ 'bm-ui', 'bm-native' ], (name) => contains(current, name) && !contains(previous, name));
};

/**
 * The highest `configSchema` any package in the release declares, or null.
 *
 * `update.uc:177-186`. The set is installed together, so the strictest
 * requirement is the one that decides whether this router may take it
 * (`update.uc:270-272`), not the first entry's.
 *
 * Null when no entry declares one, and never 0: §4's second convention, and
 * here it is the difference between "the manifest did not say" and "the
 * manifest said schema zero". `blockers()` refuses anything below
 * `CONFIG_SCHEMA`, so a 0 invented here would refuse every release published
 * by a builder that had not filled the field in.
 *
 * A `configSchema` OF `3.0` IS READ AS 3, NOT SKIPPED (O71). `json()` hands
 * a number with a decimal point back as a `double` regardless of whether the
 * value itself is whole, so a builder that produced the field with a
 * division, or a serializer that always prints a decimal point, writes
 * exactly that - and reading `type() == 'int'` alone treated it as though
 * nobody had declared a schema at all. That left nothing for the downgrade
 * check below to refuse: a release that would take this router's data
 * backwards passed for want of a decimal point. A double is taken only when
 * it names a whole number - `int(schema) == schema` is false for anything
 * with an actual fraction, and `3.5` is not a schema anybody ships, so it is
 * skipped exactly as a non-numeric value already is. This widens what counts
 * as "declared"; it never invents a number nobody wrote.
 */
export function highestSchema(packages) {
	let found = null;

	for (let entry in arrayOr(packages)) {
		if (type(entry) != 'object')
			continue;

		let schema = entry.configSchema;

		if (type(schema) == 'double' && int(schema) == schema)
			schema = int(schema);

		if (type(schema) == 'int' && (found === null || schema > found))
			found = schema;
	}

	return found;
};

/**
 * A manifest out of text that has already been verified.
 *
 * `{ok:true, manifest}` or `{ok:false, reason}` - `update.uc:188-213` with the
 * read taken out of it. The manifest is handed back as it arrived, keys and
 * all: `check()` reads `notes`, `apiVersion` and `minAgentVersion` off it and
 * this file has no business deciding which of those a later release may add.
 *
 * ONE BAD ENTRY REFUSES THE WHOLE MANIFEST, which is 2.5.0's behaviour and
 * worth keeping: the packages of a release are installed in one `apk add`, so
 * a manifest with an entry nobody can read is not a release with one package
 * missing, it is a release this router cannot install.
 *
 * The `arch` check runs AFTER the other two, so a manifest that 2.5.0 would
 * have refused earns the same sentence it earned then, and the new one is only
 * ever seen by a manifest that would otherwise have passed.
 *
 * `exists()` is the test rather than a truthiness one, so an entry that omits
 * `arch` (every entry published so far) is untouched while one that carries
 * `null` or a number there is refused. An entry whose architecture arrived as
 * something other than text is an entry nothing can decide about, and deciding
 * anyway is how a router downloads a package built for a different CPU.
 */
export function parse(text) {
	if (type(text) != 'string')
		return refusal('the manifest could not be read');

	let value;

	try {
		value = json(text);
	}
	catch (e) {
		return refusal('the manifest is not valid JSON');
	}

	if (type(value) != 'object' || type(value.release) != 'string' || type(value.packages) != 'array')
		return refusal('the manifest has no release or no package list');
	let schema = value.manifestSchema ?? 1;
	if (schema !== 1 && schema !== 2)
		return refusal('the manifest schema is not supported');
	let seenFiles = {};
	let seenPackages = {};

	for (let entry in value.packages) {
		if (type(entry) != 'object' || type(entry.file) != 'string' || type(entry.sha256) != 'string')
			return refusal('a package entry has no file or no sha256');

		if (!match(entry.file, SAFE_FILE))
			return refusal('a package entry names something that is not a plain .apk filename');

		if (exists(entry, 'arch') && type(entry.arch) != 'string')
			return refusal('a package entry names an architecture that is not text');
		if (schema == 2) {
			if (type(entry.arch) != 'string' || !match(entry.arch, /^[A-Za-z0-9][A-Za-z0-9_.+-]*$/))
				return refusal('schema 2 requires an explicit architecture for every package');
			if (type(entry.name) != 'string' || !match(entry.name, /^[a-z0-9][a-z0-9+.-]*$/))
				return refusal('schema 2 requires a package name');
			let key = entry.name + '|' + entry.arch;
			if (seenPackages[key] || seenFiles[entry.file])
				return refusal('the manifest repeats a package architecture or filename');
			seenPackages[key] = true;
			seenFiles[entry.file] = true;
		}
		if (entry.name == 'bm-native' && (!entry.arch || entry.arch == 'all' || entry.arch == 'noarch'))
			return refusal('bm-native must name a compiled architecture');
		if (exists(entry, 'default') && type(entry.default) != 'bool')
			return refusal('a package default flag is not boolean');
	}

	return { ok: true, manifest: value };
};

/**
 * The package entries this router should download, in manifest order.
 *
 * Portable entries (legacy absent/blank arch, all or noarch) work everywhere.
 * A compiled entry requires an exact known architecture. Optional native is
 * included only for a router already using it; a fresh install takes only an
 * architecture admitted by the release's default flag. An empty selection is
 * refused by the controller, including dry runs.
 *
 * An entry whose `arch` is an empty string names no architecture either, and
 * is read as absent for the same reason. `parse()` would have refused a
 * non-string `arch` before anything got here, so this reads one as absent
 * rather than refusing twice - selection is not a second gate, and a caller
 * that skipped `parse()` has a bigger problem than this function can fix.
 *
 * A fresh array holding the manifest's own entry objects. The array is the
 * caller's to sort; the entries are not copies and nothing here writes to one.
 */
export function files(manifest, arch, options) {
	let want = (type(arch) == 'string') ? trim(arch) : '';
	let out = [];

	for (let entry in arrayOr(objectOr(manifest).packages)) {
		if (type(entry) != 'object')
			continue;

		let mine = (type(entry.arch) == 'string') ? trim(entry.arch) : '';

		if (entry.default === false && objectOr(options).native !== true)
			continue;
		if (!length(mine) || mine == 'all' || mine == 'noarch' || (length(want) && mine == want))
			push(out, entry);
	}

	return out;
};

/**
 * A version fit to sit in a sentence, or a phrase admitting there is none
 * (O71). `%s` on a `null` or a missing field prints the four characters
 * `(null)`, and that is a hole where a fact should be sitting in front of an
 * operator - not a state ucode forces on a caller, since the caller chose to
 * interpolate it. Anything that is not a non-empty string reads as unread.
 */
function knownVersion(value) {
	return (type(value) == 'string' && length(value)) ? value : 'a version this router could not read';
}

/**
 * Why this router must not take that release, or null.
 *
 * `update.uc:312-337`, four refusals in the order they were written, because
 * the order is the answer: a release that cannot be compared is refused before
 * anybody asks whether it is newer, and a release this router already has is
 * refused before its agent requirement is read - saying "update the agent
 * first" about a version already installed would send somebody looking for a
 * step that does not exist.
 *
 * `found` is what `check()` answers: `{current, latest, newer, minAgentVersion,
 * configSchema}`. `newer` is a tri-state and the first road is the one that
 * makes it worth being one - `null` is "cannot tell", which is refused, and is
 * not the same as false.
 *
 * `current` is read off `found` rather than from `RELEASE`, because the sentence
 * is about the version whose check this is; `RELEASE` and `CONFIG_SCHEMA` are
 * read from `bm.version` for the two comparisons, which are about the agent
 * doing the asking.
 *
 * THE AGENT-FLOOR ROAD IS NOW TWO SENTENCES, NOT ONE (O71). `minAgentVersion`
 * is a tri-state exactly the way `newer` is - it can name a floor this router
 * clears, a floor it does not, or a floor written in a shape `bm.version.parse`
 * cannot read - and only the middle one used to earn a sentence; the third
 * came out as though it were the first. `compare()` is asked directly so the
 * cannot-read case has somewhere to go, on the same principle the `newer`
 * branch above already stands on.
 *
 * A `current` OR `latest` THAT ARRIVED AS NOTHING NO LONGER PRINTS `(null)`
 * (O71). `knownVersion()` names the gap in words instead of handing `%s` a
 * value it can only render as four literal characters.
 */
export function blockers(found) {
	let one = objectOr(found);

	if (one.newer === null)
		return 'the published version cannot be compared with the installed one, so this router will not act on it';

	if (one.newer !== true) {
		return sprintf(
			'this router is already at %s and the published release is %s',
			knownVersion(one.current), knownVersion(one.latest));
	}

	// A release that needs a newer agent than this one to apply it. `compare`
	// is read directly rather than through `isNewer` (O71): `isNewer('nightly',
	// RELEASE)` is false because `compare` answers null for a floor it cannot
	// parse, and folding that into "not newer" let a manifest naming a floor
	// nobody can read through as though this router already met it - on the
	// exact opposite principle from the one `one.newer === null` is refused on,
	// three lines up. An unreadable floor is refused the same way: "cannot
	// tell" is never "fine".
	if (one.minAgentVersion) {
		let floor = compare(one.minAgentVersion, RELEASE);

		if (floor === null) {
			return sprintf(
				'%s declares an agent floor of %s, which cannot be compared with the agent this router has, so this router will not act on it',
				knownVersion(one.latest), one.minAgentVersion);
		}

		if (floor === 1) {
			return sprintf(
				'%s needs agent %s or newer to apply it and this router has %s - update to that first',
				knownVersion(one.latest), one.minAgentVersion, knownVersion(one.current));
		}
	}

	// Data written at a schema the incoming build does not understand. The
	// service would refuse to start afterwards, so it is refused now, while the
	// router is still working.
	if (type(one.configSchema) == 'int' && one.configSchema < CONFIG_SCHEMA) {
		return sprintf(
			'%s writes data at schema %d and this router is already at %d - installing it would take the data backwards',
			knownVersion(one.latest), one.configSchema, CONFIG_SCHEMA);
	}

	return null;
};
