// Pure compatibility checks. Library hashes identify the tested binaries;
// a matching CPU architecture alone never qualifies the native backend.
import { matchText as match } from 'bm.lib.pattern';

const RTNL = '/usr/lib/ucode/rtnl.so';
const HASH = /^[0-9a-f]{64}$/;

/** Parse the four release identifiers without executing the release file. */
export function releaseOf(text) {
	let out = { version: null, revision: null, target: null, architecture: null };
	if (type(text) != 'string') return out;
	let names = { DISTRIB_RELEASE: 'version', DISTRIB_REVISION: 'revision',
		DISTRIB_TARGET: 'target', DISTRIB_ARCH: 'architecture' };
	let seen = {};
	for (let line in split(text, '\n')) {
		let hit = match(trim(line), /^(DISTRIB_RELEASE|DISTRIB_REVISION|DISTRIB_TARGET|DISTRIB_ARCH)=['"]([^'"\r\n]+)['"]$/);
		if (hit == null) continue;
		let name = names[hit[1]];
		out[name] = seen[name] ? null : hit[2];
		seen[name] = true;
	}
	return out;
};

/** Whether every mapping for a path still identifies the current file.
 * null means the mapping was not observed; deleted/replaced files are false.
 * Both device and inode are checked, rather than treating a pathname as an
 * identity. This prevents an old process from blessing a newly installed .so.
 */
export function mappedCurrent(maps, path, stat) {
	if (type(maps) != 'string' || type(stat) != 'object' || type(stat.dev) != 'object') return null;
	let found = false;
	for (let line in split(maps, '\n')) {
		let fields = match(line, /^[0-9a-f]+-[0-9a-f]+[[:space:]]+[^[:space:]]+[[:space:]]+[0-9a-f]+[[:space:]]+([0-9a-f]+):([0-9a-f]+)[[:space:]]+([0-9]+)[[:space:]]+(.+)$/);
		if (fields == null || (fields[4] != path && fields[4] != path + ' (deleted)')) continue;
		found = true;
		if (fields[4] != path || int(fields[1], 16) !== stat.dev.major ||
			int(fields[2], 16) !== stat.dev.minor || int(fields[3]) !== stat.inode) return false;
	}
	return found ? true : null;
};

/** True only when all firmware identifiers are present and equal. */
export function firmwareMatches(actual, expected) {
	if (type(actual) != 'object' || type(expected) != 'object') return false;
	for (let key in [ 'version', 'revision', 'target', 'architecture' ])
		if (type(actual[key]) != 'string' || !length(actual[key]) || actual[key] !== expected[key]) return false;
	return true;
};

/** Inspect a process identity against an explicit compatibility catalogue.
 * Compatibility permits an explicit measurement opt-in; autoQualified is a
 * separate acceptance decision. This function never promotes a profile itself.
 */
export function assess(identity, catalogue, abi) {
	let out = { compatible: false, autoQualified: false, profile: null, reason: '',
		rulesSafe: null, ruleReason: 'the loaded rtnl library has not been qualified', nativeSha256: null };
	if (type(identity) != 'object' || type(identity.files) != 'object') {
		out.reason = 'native process identity could not be read';
		return out;
	}
	catalogue = (type(catalogue) == 'object') ? catalogue : {};
	let lib = (type(identity.files[RTNL]) == 'object') ? identity.files[RTNL] : {};
	let profiles = (type(catalogue) == 'object' && catalogue.schema === 1 && type(catalogue.profiles) == 'array') ? catalogue.profiles : [];
	let badHashes = (type(catalogue?.knownBadRtnlHashes) == 'array') ? catalogue.knownBadRtnlHashes : [];
	let badVersions = (type(catalogue?.knownBadRtnlVersions) == 'array') ? catalogue.knownBadRtnlVersions : [];
	// The library drops the `iif` and `oif` names of a rule. Reported and not a
	// stop, so `rulesSafe` stays null: a missing name never makes this package
	// write or remove a rule it would otherwise leave alone, while stopping
	// leaves its own rules in the kernel with nothing maintaining them.
	// The first such build is recognised even if the catalogue is missing.
	let badHash = lib?.sha256 == 'df79296c7e3c7adcade77c7cc3c9bec0e0cb919ff0b13f07d0746de1ce6a8a1b' || index(badHashes, lib?.sha256) >= 0;
	let safeHash = false;
	for (let profile in profiles)
		if (type(profile) == 'object' && type(profile.files) == 'object' &&
			type(profile.files[RTNL]) == 'string' && profile.files[RTNL] === lib?.sha256) safeHash = true;
	let badVersion = identity.rtnlVersion == '2026.01.16~85922056-r2' || index(badVersions, identity.rtnlVersion) >= 0;
	let namesLost = badHash || (badVersion && !safeHash);
	if (lib?.current === false) {
		out.rulesSafe = false;
		out.ruleReason = 'the loaded rtnl library differs from disk; restart the affected Bored Manager services';
	}
	else if (namesLost)
		out.ruleReason = 'this firmware rule library does not return the interface names (iif/oif) of rules; rule work continues, and lists may show such rules without the name';
	else if (lib?.current === true && safeHash) {
		out.rulesSafe = true;
		out.ruleReason = '';
	}
	if (out.rulesSafe === false) { out.reason = out.ruleReason; return out; }
	if (namesLost) {
		out.reason = 'native needs a rule library that returns the interface names (iif/oif) of rules, and this firmware library does not';
		return out;
	}
	let matched = null;
	for (let profile in profiles) {
		if (type(profile) != 'object') continue;
		if (!firmwareMatches(identity.firmware, profile?.firmware)) continue;
		if (matched != null) { out.reason = 'ambiguous native compatibility profiles'; return out; }
		matched = profile;
	}
	if (matched == null) { out.reason = 'no native compatibility profile for this firmware and architecture'; return out; }
	if (type(matched.id) != 'string' || !length(matched.id)) { out.reason = 'the native compatibility profile has no identifier'; return out; }
	out.profile = matched.id;
	if (matched.abi !== abi) { out.reason = 'the compatibility profile uses a different native ABI'; return out; }
	if (type(matched.files) != 'object' || !length(keys(matched.files)) || !match(matched.files[RTNL] ?? '', HASH)) {
		out.reason = 'the native compatibility profile has no valid library hashes'; return out;
	}
	if (identity.rtnlVersion !== matched.rtnlVersion) { out.reason = 'the installed rtnl version differs from the compatibility profile'; return out; }
	for (let path, expected in matched.files) {
		let file = (type(identity.files[path]) == 'object') ? identity.files[path] : {};
		if (type(expected) != 'string' || !match(expected, HASH) || file?.sha256 !== expected) {
			out.reason = 'library checksum differs or could not be read: ' + path; return out;
		}
		if (file.current !== true) { out.reason = 'loaded library identity could not be verified: ' + path; return out; }
	}
	if (type(matched.nativeSha256) != 'string' || !match(matched.nativeSha256, HASH)) {
		out.reason = 'the compatibility profile has no verified native binary checksum'; return out;
	}
	out.compatible = true;
	out.autoQualified = matched.autoQualified === true;
	out.nativeSha256 = matched.nativeSha256;
	return out;
};
