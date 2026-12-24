// `bm/agent/ctl/update.uc` driven against the fakes: whether the staged set and
// the durable record exist BEFORE apk runs, whether a failed apk step leaves
// `current`/`previous` exactly as they were, whether `previous` is rotated
// only after the version read-back, and whether `resume()` can pick a record
// back up the way `runtime/daemon.uc` (T43) will have to.
//
// ITS OTHER HALF IS `packages/ci/probes/agent/ctl_stash.uc`, AND THIS FILE'S
// OPENING RULE IS THE SAME ONE: every assertion that matters is about the
// STORE - what is on disk afterwards, not what the function said. A reply
// saying `ok:true` proves nothing about the ten properties this task exists
// to pin; `held()` below is copied from that file for the same reason it is
// there.
//
// THE SEAM THIS FILE DRIVES IS THE INJECTED RUNNER, NOT `bm.api.fetch` OR
// `bm.api.apk` DIRECTLY. `update.uc`'s own header names this: every place the
// file would once have called `fetch()`, `verify()` or `apk add` now builds a
// `{kind, ...}` step and hands it to `options.runner`, and `makeRunner()`
// below is that runner - a plain function argument, never an `attach()` seam,
// so none of the shared fakes in `packages/ci/fakes/` are replaced by it and
// `scripts/check-layering.mjs`'s own-double rule has nothing to say about it.
// What IS an `attach()` seam - `bm.api.fs`, `bm.api.uci`, and, for the three
// sections that arm a real guard, `bm.api.shell` and `bm.api.rtnl` - is
// always the shared fake itself, handed over by its own bound name
// (`store`, `uciFake`, `shellFake`, `rtnlFake`), exactly the shape the gate
// reads as "the shared fake, not a double". No `OWN DOUBLE` declaration
// appears anywhere below because nothing here needed one.
//
// WHAT THE INJECTED RUNNER BUYS, AND WHAT IT DOES NOT. `check()`, `apply()`
// and `resume()` route every `download`, `verify`, `addFiles` and `bmctl` step
// through it, so a probe can hand back a canned `{ok, out, code}` without a
// real `wget`, a real `usign` or a real `apk` anywhere in the process - which
// is most of this file. TWO calls are NOT routed through it and are called
// for real regardless of what runner is passed: `bm.api.fetch.sha256File`
// (`apply()`'s own download loop calls it directly) and the two `exists()`/
// `trustedKeys()` reads `verifyManifest()` makes before it ever calls the
// runner. So even a fully custom-runner test still needs `/usr/bin/usign` and
// a `.pub` file on the fake store before a manifest can verify, and still
// needs a real SHA-256 over real bytes before a package can hash-match - which
// is `digestDouble()` below, attached to the one seam (`bm.api.fetch`'s
// `digest`) that has no shared fake to be a double OF, because the pinned
// check-ucode build carries none (`packages/ci/probes/api-fetch.uc`'s own
// header explains why in full; this file borrows its FIPS 180-4 implementation
// rather than inventing a second one that could disagree with it).
//
// WHAT THIS PROBE CANNOT REACH, said here rather than left to be found.
// Almost every test below supplies its OWN `options.runner`, which BYPASSES
// `runExternal()` - the private function inside `update.uc` that is the ONLY
// thing allowed to run inside a forked child - entirely; its own
// one-call-per-kind shape is read from the source rather than driven end to
// end, because wiring `wget`/`usign`/`apk`/`shell` for real, in one process,
// to prove a property this file's own header already states as construction
// ("`runExternal()` BELOW IS THE WHOLE OF WHAT MAY RUN INSIDE A FORKED
// CHILD... exactly one of...") would be re-testing `bm.api.fetch`,
// `bm.api.usign`, `bm.api.apk` and `bm.api.shell`, each of which already has
// its own probe. The D175 section near the end of this file is the one
// EXCEPTION - it drives `apply()` with NO runner, only a deferred
// `options.exec`, specifically so the real `runExternal()` road gets
// exercised at least once, end to end, the way `runtime/daemon.uc` (T43)
// will actually reach it. What IS driven for real throughout the rest of the
// file is `bm.agent.ctl.guard`'s three-section slice - arming during a real
// `apply()`, refusing to arm, and never being armed at all on a hash mismatch
// - because that ordering is this file's own claim and nobody else's to prove.
// `runtime/daemon.uc` (T43) does not exist yet, so nothing here can prove a
// SECOND process actually resumes across a real restart; `resume()` is driven
// with a planted record and an injected `sleep`, which is as much of that
// claim as a probe can hold still.

import * as apiFs from 'bm.api.fs';
import * as apiFetch from 'bm.api.fetch';
import * as apiShell from 'bm.api.shell';
import * as apiUci from 'bm.api.uci';
import * as apiRtnl from 'bm.api.rtnl';
import * as apiState from 'bm.api.state';
import * as apiUbus from 'bm.api.ubus';
import * as faults from 'fs_faults';
import * as log from 'bm.lib.log';
import * as registry from 'registry';
import * as store from 'fs';
import * as shellFake from 'shell';
import * as uciFake from 'uci';
import * as rtnlFake from 'rtnl';
import * as fakeBus from 'ubus';

import { check, says, report } from 'probe';
import { isOk, isRefusal, reasonOf } from 'bm.lib.errors';
import { stashDirs } from 'bm.api.bm_tree';
import { status as guardStatus } from 'bm.agent.ctl.guard';
import { readRecord } from 'bm.agent.model.update_job';
import { RELEASE } from 'bm.version';

import {
	RECORD, apply, check as updateCheck, last, resume, rollback, status as updateStatus
} from 'bm.agent.ctl.update';

log.capture();

// --------------------------------------------------------------- fixtures

const DIRS = stashDirs();

const USIGN_BIN = '/usr/bin/usign';
const KEYS_DIR = '/usr/share/bm/keys';
const KEY_PATH = KEYS_DIR + '/bm-release.pub';

const MANIFEST_URL = 'http://updates.example.test/dist/bm-packages.json';
const TARGET_RELEASE = sprintf('%d.%d.0', +split(RELEASE, '.')[0], +split(RELEASE, '.')[1] + 1); // one minor past this build
const PKG_NAME = 'bm-agent-' + TARGET_RELEASE + '-r1.apk';

// `/proc` entries past `api/proc.uc`'s own `PID_MAX` (4096), so a walk refuses
// with `too-large` rather than answering true or false - the one road on which
// `processRunning('apk')` answers a REFUSAL rather than a plain bool or null.
const PID_MAX_PLUS = 4100;

const MASK = 0xffffffff;

// FIPS 180-4 Section 4.2.2, the same table `packages/ci/probes/api-fetch.uc`
// carries - copied rather than imported so this file does not reach across
// into another probe, and kept identical on purpose: two independent SHA-256
// implementations that quietly disagreed would be a worse trap than one.
const K = [
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
	0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
	0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
	0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
	0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
	0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
	0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
	0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
	0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

function rotr(x, n) {
	return ((x >> n) | (x << (32 - n))) & MASK;
}

/** FIPS 180-4 SHA-256 over a string, lowercase hex - the same digest a real
 * `apply()` compares against a manifest's own `sha256`, computed here rather
 * than faked, so a hash-match test is proving a real comparison and not a
 * constant that happens to equal itself. */
function sha256Hex(text) {
	let bytes = [];

	for (let i = 0; i < length(text); i++)
		push(bytes, ord(text, i));

	let bits = length(bytes) * 8;

	push(bytes, 0x80);

	while ((length(bytes) % 64) != 56)
		push(bytes, 0);

	for (let i = 7; i >= 0; i--)
		push(bytes, (bits >> (i * 8)) & 0xff);

	let h = [ 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
		0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 ];

	for (let at = 0; at < length(bytes); at = at + 64) {
		let w = [];

		for (let i = 0; i < 16; i++) {
			let p = at + i * 4;

			push(w, ((bytes[p] << 24) | (bytes[p + 1] << 16) | (bytes[p + 2] << 8) | bytes[p + 3]) & MASK);
		}

		for (let i = 16; i < 64; i++) {
			let x = w[i - 15];
			let y = w[i - 2];
			let s0 = (rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)) & MASK;
			let s1 = (rotr(y, 17) ^ rotr(y, 19) ^ (y >> 10)) & MASK;

			push(w, (w[i - 16] + s0 + w[i - 7] + s1) & MASK);
		}

		let a = h[0];
		let b = h[1];
		let c = h[2];
		let d = h[3];
		let e = h[4];
		let f = h[5];
		let g = h[6];
		let hh = h[7];

		for (let i = 0; i < 64; i++) {
			let s1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) & MASK;
			let ch = ((e & f) ^ ((~e) & g)) & MASK;
			let t1 = (hh + s1 + ch + K[i] + w[i]) & MASK;
			let s0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) & MASK;
			let maj = ((a & b) ^ (a & c) ^ (b & c)) & MASK;
			let t2 = (s0 + maj) & MASK;

			hh = g;
			g = f;
			f = e;
			e = (d + t1) & MASK;
			d = c;
			c = b;
			b = a;
			a = (t1 + t2) & MASK;
		}

		h[0] = (h[0] + a) & MASK;
		h[1] = (h[1] + b) & MASK;
		h[2] = (h[2] + c) & MASK;
		h[3] = (h[3] + d) & MASK;
		h[4] = (h[4] + e) & MASK;
		h[5] = (h[5] + f) & MASK;
		h[6] = (h[6] + g) & MASK;
		h[7] = (h[7] + hh) & MASK;
	}

	let out = '';

	for (let one in h)
		out = out + sprintf('%08x', one);

	return out;
}

/** The digest the pinned check-ucode build has none of (`api-fetch.uc`'s own
 * header). Attached to `bm.api.fetch`'s `digest` seam, which is not one of
 * `packages/ci/fakes/`'s modules and so carries no own-double obligation. */
function digestDouble() {
	return {
		sha256_file: function(path) {
			let text = store.readfile(path, null);

			return (type(text) == 'string') ? sha256Hex(text) : null;
		}
	};
}

/** `n` zeros - a placeholder sha256 for a manifest-shape test that never
 * reaches a real hash compare. Not `repeat()`: nothing in this dialect
 * guarantees that builtin exists, and a probe that raised on its own
 * fixture would report the wrong finding. */
function zeros(n) {
	let out = '';

	for (let i = 0; i < n; i++)
		out += '0';

	return out;
}

/** What the store holds DIRECTLY under `dir`, rendered - `packages/ci/probes/
 * agent/ctl_stash.uc`'s own `held()`, copied rather than imported (probes do
 * not import each other). This is the assertion this whole file leans on. */
function held(dir) {
	let names = store.lsdir(dir, null);

	return sprintf('%J', (type(names) == 'array') ? names : null);
}

/** A directory of archives whose bytes say which set they belong to, so a
 * rotation that moved the wrong way is visible in the content, not only in
 * the names - `ctl_stash.uc`'s `seedSet`, copied for the same reason. */
function seedSet(dir, names, mark) {
	store.mkdir(dir, 0o700);

	for (let name in names)
		store.seed(dir + '/' + name, mark + ':' + name);
}

/**
 * `readRecord(apiState.read(RECORD))`, coalesced to `{}` rather than `null`.
 *
 * A TEETH MUTATION THAT LEAVES A CALL WRONGLY REFUSED (D175's own guards)
 * writes no record at all where a passing test expects one - `null` here,
 * not the shape every assertion below reads a field off. Reaching into that
 * null is what raises rather than reddening the one assertion the mutation
 * was aimed at, taking the whole rest of the file down with it. This answers
 * exactly what `readRecord()` does whenever there IS a record - the shape a
 * green road always has - and an empty object on the one road a green test
 * never takes. */
function recordNow() {
	let got = readRecord(apiState.read(RECORD));

	return (type(got) == 'object') ? got : {};
}

/** An `apply()`/`rollback()` answer's `.packages`, or `[]` - the same
 * defence as `recordNow()`, for `[...answer.packages]` and
 * `index(answer.packages, ...)` below, neither of which may be handed a
 * `null` where an array is the only shape they can read. */
function packagesOf(answer) {
	return (type(answer) == 'object' && type(answer.packages) == 'array') ? answer.packages : [];
}

/** `apply()`'s `result.guard.snapshot`, or `null` when `result.guard` itself
 * is not the object a real guard arms - same defence, one level deeper: a
 * wrongly-refused `apply()` answers a `guard`-less refusal, and reaching
 * `.snapshot` off the missing key is the second raise this file's own D175
 * teeth cases found. */
function snapshotOf(result) {
	return (type(result) == 'object' && type(result.guard) == 'object') ? result.guard.snapshot : null;
}

/** Every state name and every armed fault back to nothing, and the two facts
 * every test below needs regardless: a `usign` binary and a trusted key on
 * disk. Reseeded after every `wipe()` rather than once, because `wipe()`
 * clears the store these two facts live in. */
function resetStore() {
	store.wipe();
	store.seed(USIGN_BIN, 'usign-binary, not read as a program here');
	store.seed(KEY_PATH, 'untrusted comment: bm release key');
}

/** `{release, packages:[{file, sha256}], ...extra}`, rendered - the manifest
 * text a `download` step for `bm-packages.json` hands back. */
function buildManifest(release, files, extra) {
	let packages = [];

	for (let f in files)
		push(packages, { file: f.name, sha256: f.sha256 });

	let obj = { release: release, packages: packages };

	if (type(extra) == 'object') {
		for (let k in keys(extra))
			obj[k] = extra[k];
	}

	return sprintf('%J', obj);
}

/** The three files a `check()`/`apply()` needs off the network for one package
 * at `TARGET_RELEASE`: the manifest, a signature nothing here reads the bytes
 * of (the injected runner answers `verify` on its own), and the archive - its
 * `sha256` computed for real over the bytes this same map hands the runner. */
function happyFiles(pkgName, pkgBytes, extra) {
	let out = {};

	out['bm-packages.json'] = buildManifest(TARGET_RELEASE,
		[ { name: pkgName, sha256: sha256Hex(pkgBytes) } ], extra);
	out['bm-packages.json.sig'] = 'a signature, never read by the injected verify step';
	out[pkgName] = pkgBytes;

	return out;
}

/**
 * The seam this whole file is built around: `run(step) -> {ok, out, code}`,
 * `update.uc`'s own spelling (header, `pickRunner`). `cfg` is read once per
 * call and never mutated by this function, so one `cfg` object may be shared
 * across a test that inspects it afterward.
 *
 * `cfg.files` maps a DESTINATION SUFFIX to the bytes a `download` step should
 * leave behind, the way a real downloader leaves a file at `-O dest` - the one
 * side effect `fetchDownload()`'s own runner would have produced, reproduced
 * here because this runner replaces that call entirely. `cfg.onStep(step,
 * seen)` is the witness hook properties 1 and 3 are built on: called with
 * every step this runner ever sees, in order, before this function decides
 * what to answer, so a probe can read the store's own state at the exact
 * instant the parent handed over a particular step.
 */
function makeRunner(cfg) {
	let c = (type(cfg) == 'object') ? cfg : {};
	let seen = [];

	function fn(step) {
		push(seen, step);

		if (type(c.onStep) == 'function')
			c.onStep(step, seen);

		if (type(step) != 'object')
			return { ok: false, out: null, code: null };

		if (step.kind == 'download') {
			let files = (type(c.files) == 'object') ? c.files : {};

			for (let name in keys(files)) {
				if (length(name) <= length(step.dest) && substr(step.dest, -length(name)) == name) {
					// `null` is a download that answers ok - a tool that exited
					// 0 - and left no bytes behind at all, which is what
					// property 10's test needs: a download step that SUCCEEDS
					// so `apply()` proceeds to `sha256File(dest)` on a path
					// with nothing at it.
					if (files[name] !== null)
						store.seed(step.dest, files[name]);

					return { ok: true, out: { ok: true, tool: '/usr/bin/wget' }, code: null };
				}
			}

			if (type(c.downloadMissing) == 'object')
				return { ok: false, out: c.downloadMissing, code: null };

			return { ok: false, out: null, code: null };
		}

		if (step.kind == 'verify') {
			let ok = (c.verifyOk !== false);

			return { ok: ok, out: ok, code: null };
		}

		if (step.kind == 'addFiles') {
			let ok = (c.addFilesOk !== false);
			let envelope = ok ? { code: 0, out: 'OK: installed', lockedRetry: false, optionRejected: false }
				: { code: 1, out: 'apk: could not install', lockedRetry: false, optionRejected: false };

			return { ok: ok, out: envelope, code: envelope.code };
		}

		if (step.kind == 'bmctl') {
			let verb = (type(step.args) == 'array' && length(step.args)) ? step.args[0] : null;

			if (verb == 'migrate') {
				let ok = (c.migrateOk !== false);

				return { ok: ok, out: ok ? '' : 'schema migration failed', code: ok ? 0 : 1 };
			}

			if (verb == 'version') {
				if (exists(c, 'versionOut'))
					return { ok: true, out: c.versionOut, code: 0 };

				let rel = (type(c.versionRelease) == 'string') ? c.versionRelease : TARGET_RELEASE;

				return { ok: true, out: sprintf('%J', { release: rel }), code: 0 };
			}
		}

		return { ok: false, out: null, code: null };
	}

	return { run: fn, seen: seen };
}

/** `apply()` with a fresh `makeRunner(cfg)`, `extraOpts` merged over
 * `{runner}` - `guard:false` is the common case, so most calls pass it
 * through `extraOpts` explicitly rather than this function defaulting it,
 * which would hide the one option this file cares most about naming. */
function runApply(cfg, extraOpts) {
	let r = makeRunner(cfg);
	let opts = { runner: r.run };

	if (type(extraOpts) == 'object') {
		for (let k in keys(extraOpts))
			opts[k] = extraOpts[k];
	}

	return { result: apply(opts), runner: r };
}

/** A record planted directly on the store, in the shape `apply()` itself
 * leaves at the `STEP_STAGE` boundary - a staged set and an `installing`
 * record - without driving a whole `apply()` to get there. This is how every
 * `resume()` test below reaches a "mid-flight" router without a real restart
 * to simulate one. */
function plantInstalling(job, from, to, names, mark) {
	store.mkdir(DIRS.staged, 0o700);

	for (let name in names)
		store.seed(DIRS.staged + '/' + name, mark + ':' + name);

	apiState.write(RECORD, { state: 'installing', at: 1700000000, from: from, to: to, packages: names, job: job });
}

// ------------------------------------------------------------------ wiring
//
// An unasserted attach is how a probe in this tree proves nothing (`ctl_stash
// .uc`'s own header): a refused one answers false and leaves the module on
// the real filesystem, where every read is null and every assertion below
// would pass for the wrong reason.

check('the fake store is behind every path this controller touches',
	registry.attach(apiFs, [ 'fs' ]).fs !== null, true);
check('and api/fs took it', apiFs.attach({ fs: store }), true);
check('a digest behind api/fetch, since the pinned build has none',
	apiFetch.attach({ digest: digestDouble() }), true);
check('an in-memory uci behind api/uci, so update_url can really be configured',
	apiUci.attach({ uci: uciFake }), true);
check('a recording shell behind api/shell, for the sections that arm a real guard',
	apiShell.attach(shellFake), true);
check('a netlink fake behind api/rtnl, so a real guard\'s snapshot can render evidence',
	apiRtnl.attach({ rtnl: rtnlFake }), true);

store.seed('/etc/bm/update-probe-witness', 'the fake and not the router');
check('and the reads really arrive there', apiFs.readText('/etc/bm/update-probe-witness', null),
	'the fake and not the router');

// One package's `uci export`, in the shape `api/uci_text.exportPackage`
// insists on - `ctl_guard.uc`'s own `NETWORK` fixture, needed only by the
// three sections below that arm a real guard through a real `apply()`.
const NETWORK = "package network\n\nconfig interface 'lan'\n\toption proto 'static'\n\toption ipaddr '192.0.2.1'\n\n";

let seedCursor = uciFake.cursor();
seedCursor.set('network', 'lan', 'interface');
seedCursor.set('network', 'lan', 'proto', 'static');

shellFake.setRun(0);
shellFake.setCapture(0, NETWORK);

// -------------------------------------------------------- check(): the door
//
// `configuredUrl()` first, before anything else this whole file needs is
// seeded - a router with nothing in `/etc/config/bm_agent` is the ordinary
// state before this section sets `update_url`.

resetStore();

let noUrl = updateCheck({});

check('a router with no update_url configured is refused before any network is touched',
	noUrl.ok, false);
check('with the current release carried through so a caller can still say something',
	noUrl.current, RELEASE);
says('and the sentence a person reads', noUrl.reason, /^no update_url is set in \/etc\/config\/bm_agent$/);

seedCursor.set('bm_agent', 'main', 'agent');
seedCursor.set('bm_agent', 'main', 'update_url', MANIFEST_URL);

// -------------------------------------------- check(): the working directory
//
// `workDir()` is memoised at module scope the moment it first succeeds
// (`update.uc`'s own header), so this is the one test in the whole file that
// has to run before anything else ever calls `check()`/`apply()` for real -
// every later call would simply reuse the cached directory and never touch
// `mkdtemp` again. IT ALSO HAS TO BE THE FIRST CALL THAT REACHES
// `configuredUrl()` WITH A URL ACTUALLY SET, for the same reason: any earlier
// successful `check()` would already have consumed the one `mkdtemp` call this
// test needs to catch.

faults.arm('mkdtemp', 12345);

let noWorkdir = updateCheck({ runner: makeRunner({ files: happyFiles(PKG_NAME, 'irrelevant') }).run });

check('a router whose /tmp will not answer mkdtemp is refused rather than raising',
	noWorkdir.ok, false);
check('naming the current release still', noWorkdir.current, RELEASE);
says('with a sentence about the router, not about the network', noWorkdir.reason,
	/^cannot make a working directory under \/tmp$/);

faults.arm('mkdtemp', null);

// --------------------------------------------------- check(): trust, in order
//
// usign missing, then no key, then a key present - the three refusals
// `verifyManifest()` answers before it ever calls the injected runner, each
// one a REAL call this file cannot route through `makeRunner()`.

store.unlink(USIGN_BIN);

let noUsign = updateCheck({ runner: makeRunner({ files: happyFiles(PKG_NAME, 'bytes-1') }).run });

check('with no usign on the router a signed release cannot be checked at all',
	noUsign.ok, false);
says('and the sentence says why, and what to do instead', noUsign.reason,
	/usign is not installed on this router.*install the packages from the app instead/);

store.seed(USIGN_BIN, 'usign-binary, not read as a program here');
store.unlink(KEY_PATH);
// THE DIRECTORY HAS TO EXIST AND BE EMPTY, which is a different fact from
// "there is no directory". `bm.api.bm_tree.keys()` answers `null` for a
// `/usr/share/bm/keys` that will not list and `[]` for one holding nothing,
// and `verifyManifest()` says a DIFFERENT sentence for each - "this router
// could not read its own list of trusted keys" against "no release key is
// installed in ...". Unlinking the only key left no directory at all here,
// so this block was reading the first sentence while asserting the second.
store.mkdir(KEYS_DIR, 0o755);

let noKey = updateCheck({ runner: makeRunner({ files: happyFiles(PKG_NAME, 'bytes-1') }).run });

check('with usign installed and no key, nothing fetched can be trusted either',
	noKey.ok, false);
says('naming the directory a key belongs in', noKey.reason,
	/no release key is installed in \/usr\/share\/bm\/keys/);

store.seed(KEY_PATH, 'untrusted comment: bm release key');

let noKeysDir = updateCheck({ runner: makeRunner({ files: happyFiles(PKG_NAME, 'bytes-1') }).run });

check('and once a key exists, that same call now reaches the injected verify step',
	noKeysDir.ok, true);

// -------------------------------------------------------- check(): the happy answer, in full - property 8
//
// EVERY KEY 2.5.0 ANSWERED, DIFFED RATHER THAN SPOT-CHECKED. `bm/update.uc:
// 243-265` (as the contract's own reading of the source states it) answered
// `{ok, current, latest, newer, comparable, minAgentVersion, configSchema,
// packages, notes, key, url, caBundle, manifestPath}` on success; a caller
// that lost one of them silently would still pass a probe that only checked
// the ones it remembered to name.

const CHECK_KEYS = sort([
	'ok', 'current', 'latest', 'newer', 'comparable', 'minAgentVersion',
	'configSchema', 'packages', 'notes', 'key', 'url', 'caBundle', 'manifestPath'
]);

let happy = updateCheck({ runner: makeRunner({ files: happyFiles(PKG_NAME, 'happy-package-bytes') }).run });

check('THE KEY SET ON A SUCCESSFUL check() IS EXACTLY 2.5.0\'S THIRTEEN, NO MORE AND NO FEWER',
	sprintf('%J', sort(keys(happy))), sprintf('%J', CHECK_KEYS));
check('it answers ok', happy.ok, true);
check('naming the release this router runs', happy.current, RELEASE);
check('and the one the manifest offers', happy.latest, TARGET_RELEASE);
check('as strictly newer', happy.newer, true);
check('and comparable at all', happy.comparable, true);
check('with no agent floor named', happy.minAgentVersion, null);
check('and no schema declared, so nothing here invents one', happy.configSchema, null);
check('the one package the manifest names', sprintf('%J', map(happy.packages, (p) => p.file)),
	sprintf('%J', [ PKG_NAME ]));
check('an empty notes field rather than null, since none was given', happy.notes, '');
check('the key that actually verified it', happy.key, KEY_PATH);
check('the configured url, read back rather than assumed', happy.url, MANIFEST_URL);
check('no CA bundle installed on this fake router', happy.caBundle, false);
says('and a manifest path under /tmp/bm-update.*, this file\'s own working directory',
	happy.manifestPath, /^\/tmp\/bm-update\.[A-Za-z0-9]+\/bm-packages\.json$/);

// ---------------------------------------------------- check(): manifest text
//
// Every road `bm.agent.model.manifest.parse()` refuses, reached through this
// controller rather than through that model's own probe, because it is
// `check()`'s job to hand the refusal on as a SENTENCE rather than the slug
// the model itself carries.

function manifestRunner(text) {
	return makeRunner({ files: { 'bm-packages.json': text, 'bm-packages.json.sig': 'sig' } }).run;
}

check('text that is not JSON at all is refused', updateCheck({ runner: manifestRunner('{not json') }).ok, false);
says('with the model\'s own sentence, unchanged', updateCheck({ runner: manifestRunner('{not json') }).reason,
	/^the manifest is not valid JSON$/);

says('a manifest missing release or packages is refused',
	updateCheck({ runner: manifestRunner('{}') }).reason,
	/^the manifest has no release or no package list$/);

says('a package entry with no sha256 is refused',
	updateCheck({ runner: manifestRunner(sprintf('%J', { release: TARGET_RELEASE, packages: [ { file: 'x.apk' } ] })) }).reason,
	/^a package entry has no file or no sha256$/);

says('a package entry naming something that is not a plain .apk filename is refused',
	updateCheck({ runner: manifestRunner(sprintf('%J', { release: TARGET_RELEASE,
		packages: [ { file: '../../etc/passwd', sha256: zeros(64) } ] })) }).reason,
	/^a package entry names something that is not a plain \.apk filename$/);

says('a package entry naming an architecture that is not text is refused',
	updateCheck({ runner: manifestRunner(sprintf('%J', { release: TARGET_RELEASE,
		packages: [ { file: 'x.apk', sha256: zeros(64), arch: 7 } ] })) }).reason,
	/^a package entry names an architecture that is not text$/);

// ------------------------------------------ check(): download null vs refusal
//
// THE TWO MEAN DIFFERENT THINGS, AND THE CONTRACT NAMES THEM BOTH. `null` is
// "retry this", a refusal is "fix the call" - `api/fetch.uc`'s own
// api-answers anchor - and `fetchSentence()` inside `update.uc` reads them
// differently: a refusal's own `.detail` travels unchanged; a `null` becomes
// a generic "nothing was learned" sentence naming the url.

let nullDownload = updateCheck({ runner: makeRunner({}).run });

check('a download step answering null is read as "nothing was learned", not as a broken call',
	nullDownload.ok, false);
check('naming the url that could not be reached',
	nullDownload.reason, 'nothing was learned fetching ' + MANIFEST_URL);

let refusalRunner = makeRunner({
	downloadMissing: { ok: false, reason: 'fetch-failed', detail: 'the mirror answered 503; this is the mirror\'s fault, not the caller\'s' }
});
let refusalDownload = updateCheck({ runner: refusalRunner.run });

check('while a download step answering a REFUSAL carries its own sentence through untouched',
	refusalDownload.reason, 'the mirror answered 503; this is the mirror\'s fault, not the caller\'s');
check('and it is not the generic "nothing was learned" sentence the null road gets',
	refusalDownload.reason == nullDownload.reason, false);

// A refusal on the SIGNATURE fetch is wrapped in its own sentence rather than
// swallowed - `update.uc`'s own "the manifest has no signature beside it"
// wording.
let sigFailRunner = makeRunner({
	files: { 'bm-packages.json': buildManifest(TARGET_RELEASE, [ { name: PKG_NAME, sha256: zeros(64) } ], null) },
	downloadMissing: { ok: false, reason: 'fetch-failed', detail: 'the sig mirror is down' }
});
let sigFail = updateCheck({ runner: sigFailRunner.run });

check('a signature that could not be fetched refuses the whole manifest', sigFail.ok, false);
says('with a sentence that says nothing here can be trusted', sigFail.reason,
	/^the manifest has no signature beside it, so nothing here can be trusted: the sig mirror is down$/);

// ------------------------------------------------------- check(): a wrong key
//
// The injected `verify` step answering false for every key this router
// trusts - the "altered on the way here" sentence, which an operator reads
// as an integrity failure rather than a missing-file one.

let wrongKey = updateCheck({ runner: makeRunner({ files: happyFiles(PKG_NAME, 'bytes-2', null), verifyOk: false }).run });

check('a manifest this router\'s key will not verify is refused', wrongKey.ok, false);
says('as an integrity failure, not a missing-file one', wrongKey.reason,
	/^the release manifest is not signed by a key this router trusts - it was not published by this project, or it was altered on the way here$/);

// ============================================================= apply(): the happy path, and properties 1 and 3
//
// [N3]'s WHOLE POINT, MEASURED RATHER THAN TRUSTED. The header of `update.uc`
// spells the order as "stage AND write the record, BOTH before apk runs" -
// this is the assertion that a probe reading only the final store could never
// make, because a controller that staged and recorded AFTER a successful
// `addFiles` would leave an IDENTICAL final store. So the witness lives
// inside the runner itself: `onStep` fires the instant the parent hands over
// the `addFiles` step, before this function decides what to answer, and reads
// the store from there - which is the one moment that matters, because it is
// the one moment [N3] exists to survive a restart across.

resetStore();

let witness1 = { stagedAtApk: null, recordAtApk: null, previousAtVersion: null, currentAtVersion: null };

let happyApply = runApply({
	files: happyFiles(PKG_NAME, 'happy-apply-bytes'),
	onStep: function(step) {
		if (step.kind == 'addFiles') {
			witness1.stagedAtApk = held(DIRS.staged);
			witness1.recordAtApk = apiState.read(RECORD);
		}

		if (step.kind == 'bmctl' && type(step.args) == 'array' && step.args[0] == 'version') {
			witness1.previousAtVersion = held(DIRS.previous);
			witness1.currentAtVersion = held(DIRS.current);
		}
	}
}, { guard: false });

check('apply() answers ok on the happy path', happyApply.result.ok, true);
check('naming the release it came from', happyApply.result.from, RELEASE);
check('and the one it went to', happyApply.result.to, TARGET_RELEASE);
check('with the package it installed', sprintf('%J', happyApply.result.packages), sprintf('%J', [ PKG_NAME ]));
check('migrated is true on the ordinary road', happyApply.result.migrated, true);
check('the version read-back matches what was installed', happyApply.result.running, TARGET_RELEASE);
check('so verified is true', happyApply.result.verified, true);
check('and stash reports a rollback point, since this is a fresh promotion', isOk(happyApply.result.stash), true);

// PROPERTY 1: THE STAGED SET AND THE INSTALLING RECORD BOTH EXIST BEFORE APK.
check('PROPERTY 1: the staged set existed on disk BEFORE the addFiles step ran',
	witness1.stagedAtApk, sprintf('%J', [ PKG_NAME ]));
check('PROPERTY 1: and the durable record was already ON DISK at that same instant',
	type(witness1.recordAtApk) == 'object', true);
check('naming the state a restart has to recognise', witness1.recordAtApk.state, 'installing');
check('naming the release it is moving to, so a restart knows what it interrupted',
	witness1.recordAtApk.to, TARGET_RELEASE);
check('and the exact package the archive step is about to install',
	sprintf('%J', witness1.recordAtApk.packages), sprintf('%J', [ PKG_NAME ]));

// PROPERTY 3: PREVIOUS IS NEVER ROTATED BEFORE THE VERSION READ-BACK.
check('PROPERTY 3: at the version-read-back step, current still holds exactly what it held before the call - on this fresh router, nothing at all',
	witness1.currentAtVersion, sprintf('%J', null));
check('PROPERTY 3: and previous has NOT been touched yet - there is nothing rotated in behind it',
	witness1.previousAtVersion, sprintf('%J', null));

check('after the whole call, the promotion has actually happened: current holds the new release',
	store.readfile(DIRS.current + '/' + PKG_NAME, null), 'happy-apply-bytes');
check('staged is gone', store.stat(DIRS.staged), null);
check('and the record on disk now reads done', recordNow().state, 'done');
check('with the running release recorded on it', recordNow().to, TARGET_RELEASE);

let happyStatus = updateStatus(null);

check('status() with no live job agrees with last()', happyStatus.state, 'done');
check('and step is null - no live job means nothing knows which step it is on',
	happyStatus.step, null);

// A LIVE JOB TABLE WINS OVER THE PERSISTED RECORD'S STATE, AND ONLY IT CARRIES
// A STEP - `statusOf()`'s own docstring, driven here rather than only read.
let liveStatus = updateStatus({ state: 'installing', step: 'sha256' });

check('a caller holding a live job sees ITS state, not the persisted one',
	liveStatus.state, 'installing');
check('and its step, which the persisted record never carries',
	liveStatus.step, 'sha256');
check('while the identity fields still come from the persisted record',
	liveStatus.to, TARGET_RELEASE);

// ---------------------------------------------- apply(): a debris-filled staged dir is cleared, not trusted
//
// `apply()`'s own comment: "Cleared and remade rather than trusted... anything
// left in staged is debris from an interrupted attempt this call is about to
// replace."

resetStore();
store.seed(DIRS.staged + '/leftover-from-a-dead-attempt.apk', 'debris');

let debris = runApply({ files: happyFiles(PKG_NAME, 'debris-test-bytes') }, { guard: false });

check('a staged directory full of an earlier attempt\'s debris is cleared rather than trusted',
	held(DIRS.current), sprintf('%J', [ PKG_NAME ]));
check('the debris file did not survive into current',
	store.stat(DIRS.current + '/leftover-from-a-dead-attempt.apk'), null);

// ================================================================ property 2: a failed apk step
//
// A FAILED APK STEP DELETES staged AND TOUCHES NEITHER current NOR previous.
// Seeded with KNOWN BYTES first, so "untouched" is checked byte for byte and
// not only by directory listing - a rotation that copied instead of moving
// would still show the right NAMES.

resetStore();
seedSet(DIRS.current, [ 'bm-agent-2.5.0-r1.apk' ], 'ran');
seedSet(DIRS.previous, [ 'bm-agent-2.4.0-r1.apk' ], 'older');

let apkFail = runApply({ files: happyFiles(PKG_NAME, 'apk-fail-bytes'), addFilesOk: false }, { guard: false });

check('a failed apk step answers ok:false', apkFail.result.ok, false);
says('with a sentence naming the exit status and that the guard is still armed',
	apkFail.result.reason, /^apk add exited 1; nothing was migrated and the guard is still armed$/);
check('PROPERTY 2: staged is deleted after the failure', store.stat(DIRS.staged), null);
check('PROPERTY 2: current is byte for byte what it was before the attempt',
	store.readfile(DIRS.current + '/bm-agent-2.5.0-r1.apk', null), 'ran:bm-agent-2.5.0-r1.apk');
check('and its listing has not gained or lost a single archive',
	held(DIRS.current), sprintf('%J', [ 'bm-agent-2.5.0-r1.apk' ]));
check('PROPERTY 2: previous is byte for byte what it was before the attempt - it names the set this router last ran',
	store.readfile(DIRS.previous + '/bm-agent-2.4.0-r1.apk', null), 'older:bm-agent-2.4.0-r1.apk');
check('and its listing is untouched too', held(DIRS.previous), sprintf('%J', [ 'bm-agent-2.4.0-r1.apk' ]));
check('the record on disk reads failed', recordNow().state, 'failed');
says('with a slug a caller can branch on, not a sentence', recordNow().reason,
	/^apk-add-failed$/);
says('and the detail carries the runner\'s own envelope, since it was not itself a refusal',
	recordNow().detail, /apk: could not install/);

// A ROLLBACK RIGHT AFTER A FAILED APPLY MUST REINSTALL THE SET THIS ROUTER
// RAN, NEVER THE ONE THAT JUST FAILED - the header's whole argument, checked
// the one way that actually proves it: by driving rollback() itself.
let afterFailedRollback = rollback({ runner: makeRunner({ addFilesOk: true }).run, guard: false });

check('a rollback right after a failed update reinstalls the PREVIOUS release',
	sprintf('%J', packagesOf(afterFailedRollback)), sprintf('%J', [ 'bm-agent-2.4.0-r1.apk' ]));
check('never the release whose apk step just failed', index(packagesOf(afterFailedRollback), PKG_NAME), -1);

// ============================================================= property 7: stash.keep()'s answer is READ
//
// O84. `bm/update.uc:403` called `stash(downloaded)` and threw the answer
// away; this file must not. Forced here by making `dirs.current` a PLAIN FILE
// - `mkdirp` cannot make a directory of a path that is already one, which is
// `stash.keep()`'s own `store-unwritable` road (`ctl_stash.uc`'s own fixture
// for the same finding).

resetStore();
store.seed(DIRS.current, 'a file sitting where the rollback store belongs');

let stashRefused = runApply({ files: happyFiles(PKG_NAME, 'o84-bytes') }, { guard: false });

check('the packages ARE installed even though the rollback record could not be - ok stays true',
	stashRefused.result.ok, true);
check('PROPERTY 7: the refusal from stash.keep() reaches the reply rather than being dropped',
	isRefusal(stashRefused.result.stash), true);
says('PROPERTY 7: naming the slug a caller can act on', reasonOf(stashRefused.result.stash),
	/^store-unwritable$/);
says('and the operator log line says the same thing',
	log.find(/update\.apply: the packages installed, but the rollback record could not be written/),
	/store-unwritable/);
check('the record still reads done, because the install itself succeeded',
	recordNow().state, 'done');

// ===================================================== defects: the two unchecked closing state.write()s
//
// `finishInstall()` calls `stateWrite(RECORD, doneRecord);` and never reads
// what it answers, unlike `apply()`'s own earlier `stateWrite(RECORD,
// record)` for the INSTALLING record, which IS checked three lines above the
// `addFiles` step. `apply()`'s own `stateWrite(RECORD, failedRecord);` on the
// apk-failure road has the identical gap. Both are driven here by making
// `/etc/bm/state` itself a plain FILE - `mkdirp` cannot walk through a file to
// make the directory beneath it - AFTER the record this call needs to READ
// has already landed at its own path, which the fake store's flat keys make
// possible: `/etc/bm/state` and `/etc/bm/state/update.json` are two
// independent entries in it, so blocking the first does not erase the second.

resetStore();
plantInstalling('update-defect-done', RELEASE, TARGET_RELEASE, [ PKG_NAME ], 'new');
// A process already gone, so `processRunning('apk')` answers false at once and
// this test measures the state-write defect rather than the ten-minute bound.
store.seed('/proc/1/comm', 'ash\n');
// The write is failed at the fs fake's own seam - `arm('rename', true)` is
// the rename `writeAtomic` answers `rename-failed` to, which is what
// `bm.api.state.write` turns into `false`. Seeding a FILE at
// `/etc/bm/state` does not do it: the fake's keys are flat, so the directory
// entry and the document under it are independent and the document still
// writes.
//
// AND THE PROMOTION IS ALREADY DONE BEFORE THE FAULT IS ARMED, because
// `arm('rename')` fails every `writeAtomic` in the process, `stash.keep()`
// copies through one, and a failed promotion would be a different finding
// from the one this block is about. So the scenario is the real one this
// repair is for: a job whose archives were already promoted by an earlier
// pass, whose record never got the news, and which a restart is now
// finishing. `staged` is left absent, which is exactly what an
// already-promoted job looks like.
store.mkdir(DIRS.current, 0o700);
store.seed(DIRS.current + '/' + PKG_NAME, 'promoted-by-an-earlier-pass');
store.unlink(DIRS.staged + '/' + PKG_NAME);

faults.arm('rename', true);

let stuckRunner = makeRunner({ migrateOk: true, versionRelease: TARGET_RELEASE });
let firstResume = resume({ runner: stuckRunner.run, sleep: function(ms) {} });

// PINNED AS THE REPAIR. `finishInstall()` used to call `stateWrite()` in
// statement position, so a write that failed left the record claiming
// `installing` for ever while the packages were installed, migrated and
// promoted - and `pending()` is true for that record, so
// `runtime/daemon.uc` (T43) would wait up to ten minutes for an apk that
// will never appear, at EVERY boot, not once. The answer is read now.
check('the record on disk really did not move - the fault is armed and the write really failed',
	recordNow().state, 'installing');
check('and the reply SAYS SO rather than reporting a clean done a later reader cannot square with the record',
	firstResume.recorded, false);
check('while ok stays true, because the update itself did happen - what did not is the note saying so',
	firstResume.ok, true);
says('and logread carries the sentence that names what the next start will do',
	log.find(/still says installing/), /keep doing so until that write lands/);
check('the promotion an earlier pass made is untouched, regardless of the record', held(DIRS.current),
	sprintf('%J', [ PKG_NAME ]));
check('and nothing was promoted a second time - staged was already empty, so stash.keep() was never called',
	firstResume.stash, null);

// A router stuck this way is not merely cosmetic: `runtime/daemon.uc` (T43)
// reads `pending(entry)` at every boot to decide whether to wait up to ten
// minutes for an apk process. A record wedged at "installing" forever means
// every future boot repeats that wait for nothing, which is what the SECOND
// call below measures rather than assumes.
let secondResume = resume({ runner: stuckRunner.run, sleep: function(ms) {} });

check('a second resume() over the same stuck record is still SAFE about the store - it does not call stash.keep() again',
	secondResume.stash, null);
check('current is not doubly rotated - still exactly the one release',
	held(DIRS.current), sprintf('%J', [ PKG_NAME ]));
check('and previous was never touched by either pass, because there was no earlier release to rotate away',
	store.stat(DIRS.previous), null);
check('the record on disk is still at installing after the second pass, because the write still cannot land',
	recordNow().state, 'installing');
check('and the second pass says so too, rather than the two replies disagreeing about the same record',
	secondResume.recorded, false);

// AND IT SELF-HEALS the moment the write can land, which is the half that
// makes `ok:true` honest rather than a shrug: `finishInstall()` is
// idempotent, the promotion it can see is already done is skipped, and only
// the record is written again.
faults.arm('rename', null);

let healedResume = resume({ runner: stuckRunner.run, sleep: function(ms) {} });

check('a third pass, with the fault gone, records what the first two could not', healedResume.recorded, true);
check('and the record on disk at last reads done', recordNow().state, 'done');
check('with current still holding exactly one release - nothing was promoted three times',
	held(DIRS.current), sprintf('%J', [ PKG_NAME ]));

// The same gap on the OTHER closing write - `apply()`'s own `failedRecord`.
// `/etc/bm/state` is blocked mid-flight, from inside the injected runner's own
// `addFiles` step, so the EARLIER installing-record write (which apply() DOES
// check) has already succeeded and only the closing write is affected.
resetStore();
seedSet(DIRS.current, [ 'bm-agent-2.5.0-r1.apk' ], 'ran');

let stuckFailed = runApply({
	files: happyFiles(PKG_NAME, 'defect-failed-bytes'),
	addFilesOk: false,
	onStep: function(step) {
		if (step.kind == 'addFiles')
			faults.arm('rename', true);
	}
}, { guard: false });

faults.arm('rename', null);

check('the update plainly failed', stuckFailed.result.ok, false);
// PINNED AS THE REPAIR, the other half of the same gap. A record left saying
// `installing` after a FAILED apk sends every later boot into the
// ten-minute wait for an install that never happened. The write is read now
// and the failure reaches logread; the reply was already `ok:false`, so
// there is no key to add to it.
check('the record could not be moved off installing - the fault was armed from inside the apk step',
	recordNow().state, 'installing');
says('and the daemon is told, in the one place it can be told',
	log.find(/apk add failed AND/), /waits for an apk that is not running|wait for an apk that is not running/);
check('even though staged was still cleaned up, because that part does not depend on the state write',
	store.stat(DIRS.staged), null);
check('and current is untouched, which is the one guarantee that does not depend on the record being readable',
	held(DIRS.current), sprintf('%J', [ 'bm-agent-2.5.0-r1.apk' ]));

// ================================================================= properties 4 and 5: resume()'s poll loop
//
// `opts.sleep` is the seam: called once per iteration that did NOT break the
// loop, so counting its calls counts exactly how many times `processRunning
// ('apk')` answered anything other than a literal `false` - and because the
// sleeper itself can rewrite `/proc` before the NEXT check, each of the four
// answers `bm.api.proc.processRunning` can give is driven in its own small
// test rather than guessed at from one long chain.

resetStore();

let pollsTrue = 0;
let runnerTrue = makeRunner({});

plantInstalling('update-poll-true', RELEASE, TARGET_RELEASE, [ PKG_NAME ], 'new');
store.seed('/proc/111/comm', 'apk\n');
// A SECOND, ORDINARY PROCESS, and it is not decoration. `processRunning`
// answers `null` for a `/proc` that will not list, and `resume()` treats a
// null as a reason to KEEP WAITING - correctly. With only the apk entry
// seeded, unlinking it below empties `/proc` entirely, `listDir` answers
// null, and the loop runs to its ten-minute bound instead of stopping at the
// first false. This keeps `/proc` readable so the answer is a real `false`.
store.seed('/proc/222/comm', 'ash\n');

let resumeTrue = resume({
	runner: runnerTrue.run,
	sleep: function(ms) {
		pollsTrue++;
		store.unlink('/proc/111/comm');
	}
});

check('PROPERTY 4: resume() WAITS while processRunning(\'apk\') answers true',
	pollsTrue, 1);
check('and finishes the install the instant it goes false', resumeTrue.ok, true);
check('reporting that it actually resumed something', resumeTrue.resumed, true);
check('with the current guard status attached, not apply()\'s own arm() object',
	type(resumeTrue.guard), 'object');
check('the promotion happened', held(DIRS.current), sprintf('%J', [ PKG_NAME ]));

resetStore();

let pollsNull = 0;
let runnerNull2 = makeRunner({});

plantInstalling('update-poll-null', RELEASE, TARGET_RELEASE, [ PKG_NAME ], 'new');
// Nothing seeded under /proc at all: `bm.api.fs.listDir('/proc')` answers
// null, which is `processRunning`'s own "the system did not answer" road.

let resumeNull = resume({
	runner: runnerNull2.run,
	sleep: function(ms) {
		pollsNull++;
		store.seed('/proc/222/comm', 'ash\n');
	}
});

check('PROPERTY 5: a null from processRunning (nothing to walk) is read as "keep waiting", not as "apk is gone"',
	pollsNull, 1);
check('and resume finishes once told plainly no', resumeNull.ok, true);

resetStore();

let pollsRefusal = 0;
let runnerRefusal = makeRunner({});

plantInstalling('update-poll-refusal', RELEASE, TARGET_RELEASE, [ PKG_NAME ], 'new');

for (let i = 0; i < PID_MAX_PLUS; i++)
	store.seed('/proc/dummy-' + i, 'x');

let resumeRefusal = resume({
	runner: runnerRefusal.run,
	sleep: function(ms) {
		pollsRefusal++;

		for (let i = 0; i < PID_MAX_PLUS; i++)
			store.unlink('/proc/dummy-' + i);

		store.seed('/proc/333/comm', 'ash\n');
	}
});

check('PROPERTY 5: A REFUSAL IS TRUTHY. processRunning(\'apk\') refusing (more /proc entries than api/proc.uc will walk) does not break the loop either',
	pollsRefusal, 1);
check('resume still finishes once the refusal clears and a plain false arrives', resumeRefusal.ok, true);

resetStore();

let pollsFalse = 0;
let runnerFalse = makeRunner({});

plantInstalling('update-poll-false', RELEASE, TARGET_RELEASE, [ PKG_NAME ], 'new');
store.seed('/proc/444/comm', 'ash\n');

let resumeFalse = resume({ runner: runnerFalse.run, sleep: function(ms) { pollsFalse++; } });

check('PROPERTY 5: and a LITERAL false is the only thing that breaks the loop at once - zero waits when apk is already gone',
	pollsFalse, 0);
check('resume finishes immediately', resumeFalse.ok, true);

resetStore();

let pollsBound = 0;
let runnerBound = makeRunner({});

plantInstalling('update-poll-bound', RELEASE, TARGET_RELEASE, [ PKG_NAME ], 'new');
// Nothing ever answers, on purpose: /proc stays empty for the whole test, so
// processRunning is null on every single poll.

let resumeBound = resume({ runner: runnerBound.run, sleep: function(ms) { pollsBound++; } });

check('a resume that never once hears apk has stopped gives up after exactly the ten-minute bound (600000ms / 2000ms)',
	pollsBound, 300);
says('and says so rather than pretending it knows apk has stopped',
	log.find(/update\.resume: apk still could not be confirmed stopped/), /finishing anyway/);
check('but it still finishes the install rather than hanging the daemon forever', resumeBound.ok, true);
check('and the promotion still happened', held(DIRS.current), sprintf('%J', [ PKG_NAME ]));

// ------------------------------------------------------ resume(): nothing pending, and ordinary idempotency
//
// The FIRST guard in `resume()` - `if (!jobPending(entry)) return {ok:true,
// resumed:false};` - runs before processRunning is ever asked, which is what
// makes a resume() called a second time over a record that DID finish
// normally safe without a second finishInstall() pass at all.

resetStore();

let nothingPending = resume({ runner: makeRunner({}).run, sleep: function(ms) {} });

check('resume() with no record on this router at all does nothing', nothingPending.ok, true);
says('and does not overclaim - resumed is false, not true', sprintf('%J', nothingPending.resumed), /^false$/);

resetStore();

apiState.write(RECORD, { state: 'done', at: 1700000000, from: RELEASE, to: TARGET_RELEASE, packages: [ PKG_NAME ], job: 'update-already-done' });

let overADone = resume({ runner: makeRunner({}).run, sleep: function(ms) { check('a done record never reaches the sleeper at all', true, false); } });

check('resume() over an already-DONE record answers ok:true, resumed:false, and never touches apk at all',
	overADone.ok, true);
check('resumed stays false - nothing here needed finishing', overADone.resumed, false);

// property 6, half of it: resume() called twice over a record that DID close
// normally (state.write succeeding both times, unlike the DEFECT section
// above) is idempotent for the ordinary reason - the second call never
// reaches finishInstall() at all, because jobPending() already reads false.
resetStore();
plantInstalling('update-idempotent', RELEASE, TARGET_RELEASE, [ PKG_NAME ], 'new');
store.seed('/proc/555/comm', 'ash\n');

let firstOfPair = resume({ runner: makeRunner({}).run, sleep: function(ms) {} });
let secondOfPair = resume({ runner: makeRunner({}).run, sleep: function(ms) {
	check('the ordinary second resume() never sleeps either, because it never even enters the wait loop', true, false);
} });

check('the first of a pair finishes the install', firstOfPair.ok, true);
check('and is reported as having resumed something', firstOfPair.resumed, true);
check('the second of the pair is still ok', secondOfPair.ok, true);
check('but reports resumed:false - there was nothing left for it to do',
	secondOfPair.resumed, false);
check('and current was rotated exactly once, not twice', held(DIRS.current), sprintf('%J', [ PKG_NAME ]));

// ======================================================================= status() and last()
//
// THE DANGEROUS ROAD `readRecord()`'s OWN HEADER WARNS ABOUT: a router that
// has been running since before 2.6.0 has a five-key `update.json` with no
// `state` at all, and the FIRST 2.6.0 daemon to meet it must read it as DONE,
// never as pending - or every boot waits up to ten minutes for an apk that
// will never appear.

resetStore();

check('a router that has never updated answers null from last()', last(), null);
check('and status() with nothing recorded and no live job', updateStatus(null).state, null);

apiState.write(RECORD, { at: 1690000000, from: '2.4.0', to: '2.5.0', packages: [ 'bm-agent-2.5.0-r1.apk' ], migrated: true });

let legacyShape = last();

check('a pre-2.6.0 five-key record with no state key is read as a COMPLETED update',
	legacyShape.state, 'done');
check('carrying its own from/to unchanged', legacyShape.from + ' -> ' + legacyShape.to, '2.4.0 -> 2.5.0');
check('and its migrated flag', legacyShape.migrated, true);

apiState.write(RECORD, {});

check('an EMPTY document with no state key is NOT evidence of a completed update - it answers null',
	last(), null);

apiState.write(RECORD, { from: '2.4.0' });

check('a document with only half the shape a legacy record needs is null too - to is missing',
	last(), null);

apiState.write(RECORD, { state: 'a-future-state-this-build-has-no-code-for', from: '2.4.0', to: '2.5.0' });

check('a state this build has never heard of is refused rather than guessed at', last(), null);

// apkRunning: the fact status() keeps, in the three answers processRunning
// actually has - never folded into `step`, which the docstring names as the
// defect this replaced.
resetStore();
store.seed('/proc/1/comm', 'apk\n');

check('status() reports apkRunning:true when a real apk process is on this router',
	updateStatus(null).apkRunning, true);

resetStore();
store.seed('/proc/1/comm', 'ash\n');

check('and apkRunning:false when /proc has entries and none of them is apk',
	updateStatus(null).apkRunning, false);

resetStore();

check('and apkRunning:null when /proc itself would not list, which is not the same as "no"',
	updateStatus(null).apkRunning, null);

for (let i = 0; i < PID_MAX_PLUS; i++)
	store.seed('/proc/many-' + i, 'x');

check('and null again when processRunning refuses rather than walking - a refusal is not folded into true',
	updateStatus(null).apkRunning, null);

resetStore();

// ============================================================================== rollback()
//
// No fetch, no verify, no hash - the archives under previous/ were checked on
// the way in and rollback() trusts them exactly as 2.5.0 did.

let noPrevious = rollback({ runner: makeRunner({}).run, guard: false });

check('rollback() with no previous set at all is refused', noPrevious.ok, false);
says('naming the fix - install from the app instead', noPrevious.reason,
	/there is no previous package set on this router to go back to/);

resetStore();
store.mkdir(DIRS.previous, 0o700);
store.seed(DIRS.previous + '/bm-packages.json', '{"packages":[]}');

let noApkInPrevious = rollback({ runner: makeRunner({}).run, guard: false });

check('a previous directory that holds no .apk files is refused, even though it exists',
	noApkInPrevious.ok, false);
says('with its own sentence, distinct from "there is no previous set at all"', noApkInPrevious.reason,
	/the previous package set holds no \.apk files/);

resetStore();
seedSet(DIRS.previous, [ 'bm-agent-2.4.0-r1.apk', 'bm-wanbind-2.4.0-r1.apk' ], 'previous');
store.seed(DIRS.previous + '/a b.apk', 'an unsafe name that must never reach apk');

let rollbackOk = rollback({ runner: makeRunner({ addFilesOk: true }).run, guard: false });

check('rollback() reinstalls only the archives that are safely named',
	sprintf('%J', sort([ ...packagesOf(rollbackOk) ])),
	sprintf('%J', [ 'bm-agent-2.4.0-r1.apk', 'bm-wanbind-2.4.0-r1.apk' ]));
check('AND THE UNSAFE NAME NEVER REACHED THE RUNNER AT ALL', index(packagesOf(rollbackOk), 'a b.apk'), -1);
check('rollback answers ok', rollbackOk.ok, true);
check('with no migration - going back cannot move data forward', rollbackOk.migrated, false);

resetStore();
seedSet(DIRS.current, [ 'bm-agent-3.0.0-r1.apk', 'bm-ui-3.0.0-r1.apk', 'bm-native-3.0.0-r1_x86_64.apk' ], 'current');
seedSet(DIRS.previous, [ 'bm-agent-2.4.1-r1.apk', 'luci-app-bm-2.4.1-r1.apk' ], 'previous');
let replacedRunner = makeRunner({ addFilesOk: true });
let replacedRollback = rollback({ runner: replacedRunner.run, guard: false });
let replacedSteps = filter(replacedRunner.seen, (step) => step.kind == 'addFiles');
check('rollback of a release that introduced companions uses one APK transaction', length(replacedSteps), 1);
check('rollback excludes only introduced UI/native companions absent from the old set',
	join(',', type(replacedSteps[0]) == 'object' ? replacedSteps[0].remove : []), 'bm-ui,bm-native');
check('rollback still completes after replacing the set', replacedRollback.ok, true);

resetStore();
seedSet(DIRS.previous, [ 'bm-agent-2.4.0-r1.apk' ], 'previous');

let rollbackFail = rollback({ runner: makeRunner({ addFilesOk: false }).run, guard: false });

check('a rollback whose apk step fails is refused', rollbackFail.ok, false);
says('naming that it happened during rollback specifically', rollbackFail.reason,
	/apk add exited 1 during rollback/);

resetStore();
seedSet(DIRS.previous, [ 'bm-agent-2.4.0-r1.apk' ], 'previous');
plantInstalling('update-blocks-rollback', RELEASE, TARGET_RELEASE, [ PKG_NAME ], 'new');

let rollbackBlocked = rollback({ runner: makeRunner({}).run, guard: false });

check('rollback() is refused while an update is already installing, the same way a second apply() is',
	rollbackBlocked.ok, false);
check('naming both ends of the update in progress', rollbackBlocked.reason,
	'an update is already installing (' + RELEASE + ' -> ' + TARGET_RELEASE +
		') - wait for it to finish before rolling back');

// ========================================================= O86: rollback() gets the same durable record apply() has
//
// SAME PROPERTY AS APPLY()'S PROPERTY 1, THE OTHER DIRECTION. `rollback()`
// now writes `update.json{state:'installing', direction:'rollback'}` AFTER
// the guard and BEFORE the `addFiles` step - the witness lives inside the
// runner itself, exactly the way `witness1` above catches `apply()`'s own
// `STEP_STAGE` write, because a controller that wrote the record AFTER a
// successful `addFiles` would leave an IDENTICAL final store.

resetStore();
seedSet(DIRS.previous, [ 'bm-agent-2.4.0-r1.apk' ], 'previous');

let rollbackWitness = { recordAtApk: null };
let rollbackWitnessRunner = makeRunner({
	addFilesOk: true,
	onStep: function(step) {
		if (step.kind == 'addFiles')
			rollbackWitness.recordAtApk = apiState.read(RECORD);
	}
});
let rollbackWitnessRun = rollback({ runner: rollbackWitnessRunner.run, guard: false });

check('O86: the durable record already exists on disk at the instant addFiles runs',
	type(rollbackWitness.recordAtApk) == 'object', true);
check('O86: naming installing, the same state apply() writes at its own STEP_STAGE boundary',
	(type(rollbackWitness.recordAtApk) == 'object') ? rollbackWitness.recordAtApk.state : null, 'installing');
check('O86: and direction:rollback, the one field that tells the two walks apart',
	(type(rollbackWitness.recordAtApk) == 'object') ? rollbackWitness.recordAtApk.direction : null, 'rollback');
check('O86: rollback answers job now, the key this task adds to the contract',
	type(rollbackWitnessRun.job) == 'string', true);
check('O86: and the record on disk closes to done once the walk finishes',
	recordNow().state, 'done');
check('O86: with direction carried through to the closed record too',
	recordNow().direction, 'rollback');

// O86: A FAILED ROLLBACK LEAVES current/previous BYTE FOR BYTE - the same
// guarantee PROPERTY 2 makes for a failed apply(). `rollback()` never touches
// either directory itself; this proves the new record write does not somehow
// disturb the archives it only describes.

resetStore();
seedSet(DIRS.current, [ 'bm-agent-2.5.0-r1.apk' ], 'ran');
seedSet(DIRS.previous, [ 'bm-agent-2.4.0-r1.apk' ], 'previous');

let rollbackApkFail = rollback({ runner: makeRunner({ addFilesOk: false }).run, guard: false });

check('O86: a rollback whose apk step fails still answers ok:false', rollbackApkFail.ok, false);
check('O86: current is byte for byte what it was before the attempt',
	store.readfile(DIRS.current + '/bm-agent-2.5.0-r1.apk', null), 'ran:bm-agent-2.5.0-r1.apk');
check('O86: and previous is untouched too - rollback reinstalls it in place, it never copies it anywhere first',
	store.readfile(DIRS.previous + '/bm-agent-2.4.0-r1.apk', null), 'previous:bm-agent-2.4.0-r1.apk');
check('O86: the record on disk reads failed, not stuck at installing forever',
	recordNow().state, 'failed');
says('O86: with the same slug apply() uses for the identical apk-level failure',
	recordNow().reason, /^apk-add-failed$/);
check('O86: and the failed record still names direction:rollback',
	recordNow().direction, 'rollback');
check('O86: the failure answer carries job too', type(rollbackApkFail.job) == 'string', true);

// O86: A DAEMON STARTED OVER A PENDING ROLLBACK RECORD FINISHES IT THROUGH
// `finishRollback()`, NOT `finishInstall()` - no migrate step, no promotion of
// `staged` (rollback never wrote one). Planted directly with
// `direction:'rollback'`, the way `plantInstalling()` plants an update.

resetStore();
seedSet(DIRS.previous, [ 'bm-agent-2.4.0-r1.apk' ], 'previous');
apiState.write(RECORD, {
	state: 'installing', at: 1700000000, from: RELEASE, to: 'previous',
	packages: [ 'bm-agent-2.4.0-r1.apk' ], job: 'update-rollback-resume', direction: 'rollback'
});
store.seed('/proc/1/comm', 'ash\n'); // apk already gone by the time this "daemon" starts

let rollbackResumeRunner = makeRunner({});
let rollbackResume = resume({ runner: rollbackResumeRunner.run, sleep: function(ms) {} });

check('O86: resume() over a pending rollback record answers ok:true', rollbackResume.ok, true);
check('O86: and reports having resumed something', rollbackResume.resumed, true);
check('O86: NO MIGRATE STEP RAN - finishRollback() never calls bmctl migrate',
	length(filter(rollbackResumeRunner.seen, (s) => s.kind == 'bmctl' && type(s.args) == 'array' && s.args[0] == 'migrate')), 0);
check('O86: migrated is false on the finished answer, since none ran', rollbackResume.migrated, false);
check('O86: the record on disk closes to done', recordNow().state, 'done');
check('O86: with direction:rollback preserved through resume', recordNow().direction, 'rollback');
check('O86: and recorded is true - the closing write really landed', rollbackResume.recorded, true);

// O86: THE SAME UNCHECKED-WRITE DEFECT CLASS, PROVEN FOR finishRollback()'s
// OWN CLOSING WRITE. Mirrors the apply()/finishInstall() defect section
// above, at a fraction of its size: one pass is enough, because
// finishRollback() is new code with no legacy history of its own to walk
// through pass by pass - the property is just that the write is READ here
// too, not assumed to have landed.

resetStore();
seedSet(DIRS.previous, [ 'bm-agent-2.4.0-r1.apk' ], 'previous');

let rollbackFaultRun = rollback({
	runner: makeRunner({
		addFilesOk: true,
		onStep: function(step) {
			if (step.kind == 'bmctl' && type(step.args) == 'array' && step.args[0] == 'version')
				faults.arm('rename', true);
		}
	}).run,
	guard: false
});

faults.arm('rename', null);

check('O86: the rollback itself still happened even though the closing write could not land - ok stays true',
	rollbackFaultRun.ok, true);
check('O86: and the reply says the write did not land, rather than a clean done nothing can square with the record',
	rollbackFaultRun.recorded, false);
check('O86: the record on disk is stuck at installing until the write can land',
	recordNow().state, 'installing');
says('O86: and logread carries the sentence naming what the next start will do',
	log.find(/previous package set is installed, but/), /keep doing so until that write lands/);

// ============================================================ apply(): the real guard, and property 9
//
// Everything above passed `guard:false` deliberately, to keep each property
// isolated from `bm.agent.ctl.guard`'s own machinery - which
// `packages/ci/probes/agent/ctl_guard.uc` already drives thoroughly. These
// three sections are the ones this file owns: that a real `apply()` arms a
// real guard, that a guard which cannot arm stops the update before anything
// is staged, and - property 9 - that a HASH MISMATCH stops the update before
// the guard is armed at all, which no `guard:false` test could ever show,
// since with the guard disabled there is nothing to observe staying unarmed.

resetStore();

let guardHappy = runApply({ files: happyFiles(PKG_NAME, 'guard-happy-bytes') }, {});

check('a real apply() with the guard enabled succeeds', guardHappy.result.ok, true);
check('and hands back the armed snapshot rather than null', type(guardHappy.result.guard), 'object');
check('naming the snapshot this router can go back to by hand',
	type(snapshotOf(guardHappy.result)), 'string');
check('and the guard really is armed on this router afterwards - status() agrees with the reply',
	guardStatus().armed, true);
check('for the reason apply() gives it, naming the release', guardStatus().reason,
	'update-' + TARGET_RELEASE);

// A guard whose init script will not start: `apply()` must refuse BEFORE
// anything is staged, and nothing must have reached apk.
resetStore();
shellFake.setRun(1);

let guardCannotArm = runApply({ files: happyFiles(PKG_NAME, 'guard-fail-bytes') }, {});

check('a guard that cannot arm stops the update before it starts', guardCannotArm.result.ok, false);
says('with the sentence naming which half failed', guardCannotArm.result.reason,
	/^could not arm the guard, so the update was not started:/);
check('NOTHING WAS STAGED - the archives that were downloaded and hashed never reached the store',
	store.stat(DIRS.staged), null);
check('and no durable record exists either', apiState.read(RECORD), null);
check('and the injected runner never saw an addFiles step - apk was never asked',
	length(filter(guardCannotArm.runner.seen, (s) => s.kind == 'addFiles')), 0);

shellFake.setRun(0);

// PROPERTY 9. A hash that does not match the signed manifest must stop the
// update before the guard is armed and before anything is staged - checked on
// the guard's own status(), which is the one place "never armed" is visible
// from outside this call.
resetStore();

let mismatchFiles = happyFiles(PKG_NAME, 'the bytes the manifest was built from');

mismatchFiles[PKG_NAME] = 'a different archive entirely, swapped in after the manifest was signed';

let hashMismatch = runApply({ files: mismatchFiles }, {});

check('a hash mismatch refuses the update', hashMismatch.result.ok, false);
says('naming the archive that did not match', hashMismatch.result.reason,
	regexp('^' + PKG_NAME + ' does not match the hash in the signed manifest'));
check('PROPERTY 9: THE GUARD WAS NEVER ARMED - a status check right after this call finds it unarmed',
	guardStatus().armed, false);
check('PROPERTY 9: AND NOTHING WAS STAGED EITHER', store.stat(DIRS.staged), null);
check('and no durable record exists - the whole call stopped before [N3] begins',
	apiState.read(RECORD), null);

resetStore();

// =============================================================== property 10: sha256File, driven
//
// `sha256File` may answer a refusal or `null`, and NEITHER may ever compare
// equal to a manifest hash - driven here by making the DOWNLOAD step itself
// answer ok:true (a tool that exited 0) while leaving no bytes at `dest` at
// all, so `apply()` proceeds past its own `got.ok` check and asks
// `sha256File` about a path that was never written - the real road to a
// `null` digest, rather than a synthetic one this file invented.

let missingArchiveFiles = { 'bm-packages.json': buildManifest(TARGET_RELEASE,
	[ { name: PKG_NAME, sha256: sha256Hex('bytes that will never be written to disk') } ], null),
	'bm-packages.json.sig': 'sig' };

// PKG_NAME maps to null: makeRunner()'s download branch reports the fetch as
// having succeeded, but writes nothing - the tool ran, and the file it was
// meant to leave behind simply is not there.
missingArchiveFiles[PKG_NAME] = null;

let missingArchive = runApply({ files: missingArchiveFiles }, { guard: false });

check('PROPERTY 10: a package whose bytes never arrived is refused the same way as a genuine mismatch, never by accident matching',
	missingArchive.result.ok, false);
says('with the ordinary hash-mismatch sentence, because null is never equal to a hash',
	missingArchive.result.reason, regexp('^' + PKG_NAME + ' does not match the hash in the signed manifest'));

// ============================================================= D175: options.exec
//
// A DEFERRED double: `exec(fn, done)` records the pair and answers `true`
// (accepted, will finish later) without running anything. `drainOne()` runs
// the OLDEST recorded pair - so a test can watch `status()` change between
// two steps of the SAME job - and `drain()` runs every one there is,
// including ones a step's own callback just queued behind it.
function deferredExec() {
	let pending = [];

	function exec(fn, done) {
		push(pending, { fn: fn, done: done });

		return true;
	}

	function drainOne() {
		if (!length(pending))
			return false;

		let one = shift(pending);

		one.done(one.fn());

		return true;
	}

	function drain() {
		while (drainOne());
	}

	return { exec: exec, drain: drain, drainOne: drainOne, pending: pending };
}

// An executor that raises is fenced the same way an injected runner always
// was: `ok:false`, never a raise reaching this probe. `update_url` is still
// the one `seedCursor` configured near the top of this file - `resetStore()`
// only wipes the fs fake, never the uci one.
resetStore();

let raisingExec = function(fn, done) {
	die('the executor exploded');
};
let raisedAnswer = null;

let raisedApply = apply({ exec: raisingExec, guard: false, done: function(a) { raisedAnswer = a; } });

check('an executor that raises becomes ok:false rather than taking this process down',
	raisedApply.ok, false);
check('and options.done fires with that same failed answer', raisedAnswer.ok, false);
check('the busy latch (live) is freed even though the executor misbehaved',
	updateStatus(null).step, null);

// `apply()` driven with NO `options.runner` at all - only a deferred
// `options.exec` - so the REAL `syncRunner`/`runExternal` road runs for once,
// end to end, the way `runtime/daemon.uc` (T43) will actually reach it. A
// mock runner cannot stand in here: `options.runner` WINS OVER `options.exec`
// (`runStep()`'s own contract), so giving both would just run everything
// inline and prove nothing about deferring.
//
// THE FIXTURE IS PRE-SEEDED AT `workDir()`'s OWN DIRECTORY rather than
// produced by a step, because the real `bm.api.fetch.download` shells out to
// `wget -q -O <dest> <url>` - a PLAIN argv, never wrapped in `/bin/sh -c` -
// and the shared shell fake only writes a captured body for the SHELL-WRAPPED
// form `bm.api.shell.capture` builds (`ci/fakes/shell.uc`'s own `obey()`).
// So a fake `run()` answering success never leaves bytes at `dest`, and the
// bytes a real download would have produced are put there ahead of time
// instead; `shellFake.setRun(0)` then stands in for wget and usign both
// exiting 0, and `shellFake.setCapture(0, ...)` stands in for `apk add` and
// `bmctl migrate`/`version --json`, which DO run through the shell-wrapped
// `capture()` and so DO get the body back.
const DEFERRED_PKG = 'bm-agent-' + TARGET_RELEASE + '-r2.apk';
const DEFERRED_BYTES = 'deferred-executor-fixture-bytes';

// The same fixture, driven through the ordinary synchronous mock road FIRST,
// so the deferred road below has something to be measured against - property
// §4.3 asks for by name: "after draining, done carries the same answer the
// synchronous road gives for the same fixture". Done before `deferredWork` is
// read, on purpose: a SUCCESSFUL `apply()` calls `forgetWorkDir()` on its way
// out (`update.uc`'s own header), so this run - if it lands here first -
// throws the CURRENT `workDir()` away and a later `check()` mints a fresh
// one, which is exactly the one the deferred fixture below needs to land in.
resetStore();

let syncCompare = runApply({ files: happyFiles(DEFERRED_PKG, DEFERRED_BYTES) }, { guard: false });

check('the comparison fixture succeeds on the ordinary synchronous road first',
	syncCompare.result.ok, true);

// `workDir()`'s CURRENT path, read fresh off a throwaway `check()` rather
// than trusted from any earlier capture in this file (`happy.manifestPath`
// included) - `syncCompare`, just above, is the last thing in this file
// allowed to move it.
resetStore();

let probeCheck = updateCheck({ runner: makeRunner({ files: happyFiles('bm-agent-workdir-probe.apk', 'x') }).run });
let deferredWork = match(probeCheck.manifestPath, /^(.+)\/bm-packages\.json$/)[1];

resetStore();

store.seed(deferredWork + '/bm-packages.json',
	buildManifest(TARGET_RELEASE, [ { name: DEFERRED_PKG, sha256: sha256Hex(DEFERRED_BYTES) } ], null));
store.seed(deferredWork + '/bm-packages.json.sig', 'a signature, never read by the injected verify step');
store.seed(deferredWork + '/' + DEFERRED_PKG, DEFERRED_BYTES);
store.seed('/usr/bin/wget', 'a downloader this router has');
shellFake.setRun(0);
shellFake.setCapture(0, sprintf('%J', { release: TARGET_RELEASE }));

check('a fake bus attaches to api/ubus, so the thunk handed to the executor can be proven to never reach it',
	apiUbus.attach({ ubus: fakeBus }), true);
check('and connects', apiUbus.connect(2), true);

let busCallsBefore = fakeBus.callCount();

let dex = deferredExec();
let deferredAnswers = [];

let deferredReturn = apply({ exec: dex.exec, guard: false, done: function(a) { push(deferredAnswers, a); } });

check('apply() with a deferred executor and no runner returns null rather than a half-finished reply',
	deferredReturn, null);
check('status().step names the manifest fetch before any network call has actually run',
	updateStatus(null).step, 'fetch');

dex.drainOne(); // the manifest itself
dex.drainOne(); // its signature

check('and moves to verify once both files are fetched', updateStatus(null).step, 'verify');

dex.drainOne(); // usign verify

check('and to download once the manifest verifies and the package fetch begins',
	updateStatus(null).step, 'download');

let secondApply = apply({ exec: dex.exec, guard: false, done: function() {} });

// `(type(...) == 'object') ? ... : null`, not `secondApply.ok` bare - a
// mutation that removes the `live !== null` guard lets this call through to
// `check()`, where it defers on the SAME `dex.exec` and answers `null`
// (D175's own "not settled yet" contract), never an object; reaching `.ok`
// off that null must redden this assertion, not take the probe down before
// it prints.
check('a second apply() while the first is still mid-job is refused, not queued',
	(type(secondApply) == 'object') ? secondApply.ok : null, false);
says('naming update_status as the way to check on it',
	(type(secondApply) == 'object') ? secondApply.reason : '',
	/call update_status, or wait for it to finish/);
check('and nothing extra was queued for the refused call', length(dex.pending), 1);

dex.drainOne(); // the package itself, then its hash check

check('and to apk once the download and hash check both pass', updateStatus(null).step, 'apk');

dex.drain(); // addFiles, migrate, version --json, promote

check('the thunk handed to the executor never made a single bus call, start to finish',
	fakeBus.callCount(), busCallsBefore);
check('after draining, options.done fired exactly once', length(deferredAnswers), 1);

// `(type(...) == 'object') ? ... : {}`, not `deferredAnswers[0]` bare - a
// mutation that stops `done` from ever firing leaves this array empty, and
// indexing an empty one is `null`; reaching `.ok` off THAT must not be what
// takes the rest of this section down instead of reddening the checks below.
let deferredAnswer = (type(deferredAnswers[0]) == 'object') ? deferredAnswers[0] : {};

check('agreeing with the synchronous road on whether it succeeded',
	deferredAnswer.ok, syncCompare.result.ok);
check('and on the release it moved from', deferredAnswer.from, syncCompare.result.from);
check('and on the release it moved to', deferredAnswer.to, syncCompare.result.to);
check('and on whether migration ran', deferredAnswer.migrated, syncCompare.result.migrated);
check('and on the version read back afterwards', deferredAnswer.running, syncCompare.result.running);
check('the busy latch (live) is freed once the deferred walk actually finishes',
	updateStatus(null).step, null);

// =============================================================== a snapshot id on `guard`
//
// A SNAPSHOT ID IS REFUSED, NOT IGNORED. From apiVersion 4 `guard` is a string
// on `bm.agent`, and `bm/agent/view/ubus.uc updateGuard` folds the four
// spellings these two verbs have always taken - `arm`, `off`, `''` and the
// absent key - into a bool before any handler sees them. Anything else is a
// SNAPSHOT ID, and neither verb has a road that runs inside somebody else's
// guard: each arms one of its own, named after the release it installs.
// Answering `ok` while quietly arming a different guard would leave the caller
// believing it was covered by the one it named.
//
// Written at T85, against a branch that shipped at T84 with nothing driving
// it: its reason text appeared in exactly one file in the whole tree, its own
// source. Nothing below needs a runner, an executor or a staged set, which is
// the point - the refusal has to land before any of them is touched.

resetStore();

let SNAPSHOT_ID = '1726700000-guard-bind';
let applyIdAnswers = [];
let applyId = apply({ guard: SNAPSHOT_ID, done: function(a) { push(applyIdAnswers, a); } });

check('apply(): a snapshot id on guard ends the call before it starts', applyId, null);
check('and options.done fired exactly once, with the refusal', length(applyIdAnswers), 1);

// Indexing an empty array is `null`, and reaching `.ok` off THAT would take
// the rest of this section down instead of reddening the checks below.
let applyIdAnswer = (type(applyIdAnswers[0]) == 'object') ? applyIdAnswers[0] : {};

check('the refusal is ok:false', applyIdAnswer.ok, false);
says('naming the snapshot the caller sent', applyIdAnswer.reason,
	regexp('^guard: ' + SNAPSHOT_ID + ' names a snapshot to run inside'));
check('and saying an update arms one of its own instead',
	index(applyIdAnswer.reason, 'it arms one of its own for the release it installs') >= 0, true);
check('and naming the three spellings it does take',
	index(applyIdAnswer.reason, 'Send guard:"arm", guard:"off", or no guard key at all.') >= 0, true);
check('THE GUARD WAS NEVER ARMED - a refusal that quietly armed one is the whole defect this branch exists to stop',
	guardStatus().armed, false);
check('AND NOTHING WAS STAGED', store.stat(DIRS.staged), null);
check('and no durable record exists - the call stopped before [N3] begins',
	apiState.read(RECORD), null);
check('the busy latch (live) is free, so a caller can send a correct guard straight after',
	updateStatus(null).step, null);

resetStore();

let rollbackIdAnswers = [];
let rollbackId = rollback({ guard: SNAPSHOT_ID, done: function(a) { push(rollbackIdAnswers, a); } });

check('rollback(): the same id is refused the same way', rollbackId, null);
check('and its options.done fired exactly once too', length(rollbackIdAnswers), 1);

let rollbackIdAnswer = (type(rollbackIdAnswers[0]) == 'object') ? rollbackIdAnswers[0] : {};

check('the rollback refusal is ok:false', rollbackIdAnswer.ok, false);
says('naming the same snapshot', rollbackIdAnswer.reason,
	regexp('^guard: ' + SNAPSHOT_ID + ' names a snapshot to run inside'));
// The two sentences are NOT the same string: a rollback installs no release,
// so it has nothing to name its own guard after. A test that only matched the
// shared opening would pass with the two verbs' reasons swapped.
check('but saying "a rollback cannot", not "an update cannot"',
	index(rollbackIdAnswer.reason, 'and a rollback cannot') >= 0, true);
check('and never claiming a release it installs',
	index(rollbackIdAnswer.reason, 'for the release it installs'), -1);
check('the guard was never armed on this road either', guardStatus().armed, false);
check('and the busy latch (live) is free after it as well', updateStatus(null).step, null);

// The old daemon installed during a rollback may not know how to resume a
// pending job. Run the worker but hold back its parent callback completely.
resetStore();
seedSet(DIRS.current, [ 'bm-agent-3.0.0-r1.apk', 'bm-ui-3.0.0-r1.apk' ], 'current');
seedSet(DIRS.previous, [ 'bm-agent-2.4.1-r1.apk' ], 'previous');
shellFake.setCapture(0, sprintf('%J', { release: '2.4.1' }));
let rollbackWorker = null;
let rollbackParent = null;
let workerAnswers = [];
rollback({ guard: false, exec: function(fn, done) {
	rollbackWorker = fn;
	rollbackParent = done;
	return true;
}, done: (answer) => push(workerAnswers, answer) });
check('rollback records installing before its worker runs', apiState.read(RECORD).state, 'installing');
let workerResult = rollbackWorker();
check('rollback worker closes the durable record before any parent callback', apiState.read(RECORD).state, 'done');
check('rollback worker reads the installed release before completing', apiState.read(RECORD).running, '2.4.1');
check('the parent has not replied yet', length(workerAnswers), 0);
rollbackParent(workerResult);
check('a surviving parent replies once from the completed worker result', length(workerAnswers), 1);
check('the completed worker result is successful', workerAnswers[0].ok, true);
check('the surviving parent releases its busy latch', updateStatus(null).step, null);

resetStore();
seedSet(DIRS.previous, [ 'bm-agent-2.4.1-r1.apk' ], 'previous');
let workerRefused = rollback({ guard: false, exec: () => false });
check('a refused rollback worker reports failure', workerRefused.ok, false);
check('a refused rollback worker does not leave an installing record', apiState.read(RECORD).state, 'failed');

report();
