// Native process identity, cached until an explicit refresh. Hashing libraries
// and querying apk are startup/reload work, never repeated on every rule pass.
// The rtnl import makes its mapping observable before compatibility is checked.
// This module performs no package installation and never enables native itself.
// `packages/docs/layers.md#anchor:api-answers`: report answers a compatibility
// record, refresh returns that record, attach returns a bool; no writes occur.
import * as rtnlModule from 'rtnl';
import * as digest from 'digest';
import * as fs from 'bm.api.fs';
import { capture } from 'bm.api.shell';
import { apkListInstalled } from 'bm.api.shell_argv';
import { assess, releaseOf, firmwareMatches, mappedCurrent } from 'bm.lib.native_policy';
import { BMFAST_ABI } from 'bm.version';
import { err } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

const CATALOGUE = '/usr/share/bm/native-compat.json';
const RTNL = '/usr/lib/ucode/rtnl.so';
const NATIVE = '/usr/lib/ucode/bmfast.so';
const MAP_LIMIT = 262144;
let cached = null;
let injected = null;

function same(a, b) {
	return type(a) == 'object' && type(b) == 'object' && a.inode === b.inode &&
		a.dev?.major === b.dev?.major && a.dev?.minor === b.dev?.minor &&
		a.size === b.size && a.mtime === b.mtime && a.ctime === b.ctime;
}

function maps() {
	let text = fs.readText('/proc/self/maps', MAP_LIMIT);
	return (type(text) == 'string' && length(text) < MAP_LIMIT) ? text : null;
}

function file(path, mapping) {
	let before = fs.stat(path);
	if (type(before) != 'object' || before.type != 'file') return { sha256: null, current: null };
	let hash = null;
	try { hash = digest.sha256_file(path); }
	catch (e) { err('native file checksum could not be read: ' + path + ': ' + e); }
	if (type(hash) != 'string' || !match(hash, /^[0-9a-f]{64}$/)) hash = null;
	let after = fs.stat(path);
	if (!same(before, after)) return { sha256: null, current: false };
	return { sha256: (type(hash) == 'string') ? hash : null, current: mappedCurrent(mapping, path, after) };
}

function snapshot() {
	let release = fs.readText('/etc/openwrt_release', 8192);
	let firmware = releaseOf((type(release) == 'string' && length(release) < 8192) ? release : null);
	let catalogue = fs.readJson(CATALOGUE), mapping = maps();
	let files = {}, paths = { '/usr/lib/ucode/rtnl.so': true };
	let profiles = type(catalogue) == 'object' && type(catalogue.profiles) == 'array' ? catalogue.profiles : [];
	for (let profile in profiles) {
		if (type(profile) != 'object' || !firmwareMatches(firmware, profile.firmware) || type(profile.files) != 'object') continue;
		for (let path in keys(profile.files))
			if (match(path, /^\/(usr\/)?(lib|bin)\/[A-Za-z0-9_./+-]+$/) && index(split(path, '/'), '..') < 0) paths[path] = true;
	}
	for (let path in keys(paths)) files[path] = file(path, mapping);
	let version = null;
	// A missing/non-OpenWrt fixture does not fork apk just to return unknown.
	if (firmware.version != null) {
		let got = capture(apkListInstalled('ucode-mod-rtnl'), 5000, 8192);
		let hit = (got?.code === 0 && type(got.out) == 'string' && length(got.out) < 8192) ?
			match(got.out, /^ucode-mod-rtnl-([^[:space:]]+)[[:space:]]/) : null;
		if (hit != null) version = hit[1];
	}
	return { catalogue: catalogue, identity: { firmware: firmware, rtnlVersion: version,
		files: files, nativeSha256: file(NATIVE, mapping).sha256 } };
}

/** Replace only the snapshot provider for controlled tests; null restores real
 * file/package reads. The catalogue and decision logic are still evaluated.
 */
export function attach(deps) {
	if (type(deps) != 'object' || (deps.snapshot !== null && type(deps.snapshot) != 'function')) {
		err('fast_stack.attach refused: snapshot must be a function or null');
		return false;
	}
	injected = deps.snapshot;
	cached = null;
	return true;
};

/** Compatibility and the process identity that produced it. Unknown fields
 * remain null; compatible and automatically qualified are separate booleans.
 */
export function report() {
	if (cached != null) return cached;
	let got;
	try { got = (injected != null) ? injected() : snapshot(); }
	catch (e) { got = null; err('native stack identity could not be read: ' + e); }
	if (type(got) != 'object') got = {};
	let identity = type(got) == 'object' ? got.identity : null;
	cached = assess(identity, got?.catalogue, BMFAST_ABI);
	cached.identity = identity;
	return cached;
};

/** Clear the startup snapshot after an explicit reload, including mapped-file
 * checks. A replaced library still mapped by this process requires a restart.
 */
export function refresh() { cached = null; return report(); };

/** After require(), confirm the native file actually mapped at the expected
 * path. The pre-load hash is checked again to reject a changed binary.
 */
export function nativeMapped(expectedHash) {
	let got = file(NATIVE, maps());
	return got.current === true && got.sha256 === expectedHash;
};
