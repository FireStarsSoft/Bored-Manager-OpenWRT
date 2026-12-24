// `bm.api.fetch`: which downloader it picks, the certificate refusal it makes
// before the fork, the part-file it takes away after one, and the digest.
// §4.19, T26.
//
// THE THREE ANSWERS ARE ASSERTED AS THREE, which is what
// `packages/docs/layers.md#anchor:api-answers` asks of a probe as much as of
// the file it drives. A REFUSAL is checked with `isRefusal` AND on its slug -
// `no-ca-bundle`, `bad-argv`, `fetch-failed`, `not-a-path` - because "not
// true" would pass a weaker assertion for ever. A `null` is checked as `null`
// AND asserted NOT to be a refusal, on the three `download()` roads and the
// digest's, because that is the direction this file's own history slipped in:
// `not-asked` used to be a refusal envelope carrying `tool` and `code`, and
// those two are now asserted where they went, in the `err` line.
//
// NO NETWORK. The runner below is a ucode closure standing in for `system()`:
// it records the argv and answers a queued status. Nothing forks and nothing
// resolves a name.
//
// THE DIGEST IS A REAL SHA-256, COMPUTED HERE. `sha256File` is one call to
// `digest.sha256_file`, and on this machine that name resolves to
// `packages/ci/stubs/digest.uc` - the pinned ucode is built with
// `-DDIGEST_SUPPORT=OFF` (`scripts/check-ucode.sh:142`), so there is no C
// module to reach, and the stub answers null by design. An injected digest
// that simply RETURNED the expected string would assert nothing about the
// hash: it would prove the api can carry a constant. So this file implements
// FIPS 180-4 SHA-256 in ucode, over the bytes the fake store actually holds at
// the path `api/fetch` passed down, and the vector asserted against is
// `ucode-src/lib/digest.c:121`'s own documented example -
// `sha256("This is a test")` = `c7be1ed9…4c07d14e` - beside the two from FIPS
// 180-4's appendix. The C module's own arithmetic remains a router row; what
// is proved here is that the path arrives unchanged, that the answer comes
// back unchanged, and that a wrong answer is refused.
//
// It is not `packages/ci/fakes/digest.uc` because the fakes directory is T28's
// to fill and shadows the stubs on the probe search path; injecting through
// `api/fetch.attach({digest})` - §4's fourth convention - keeps this task
// inside the files it owns and exercises the seam the convention asks for.

// OWN DOUBLE, NOT THE SHARED FAKE (shell): run and capture are logged into one list in call order here, which is what every assertion below indexes; the shared runner keeps a log per door and converting this file is a rewrite of them

import * as fetch from 'bm.api.fetch';
import * as fs from 'bm.api.fs';
import * as shell from 'bm.api.shell';
import * as log from 'bm.lib.log';
import * as store from 'fs';

import { isRefusal, reasonOf } from 'bm.lib.errors';
import { check, says, report } from 'probe';

log.capture();

const MASK = 0xffffffff;

// FIPS 180-4 §4.2.2: the first 32 bits of the fractional parts of the cube
// roots of the first 64 primes.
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

/** A 32-bit rotate right, masked back down after the left half overflows into
 * ucode's 64-bit integer. */
function rotr(x, n) {
	return ((x >> n) | (x << (32 - n))) & MASK;
}

/** FIPS 180-4 SHA-256 over a string, lowercase hex. */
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

// What the runner saw, what it will answer with, and what the injected digest
// is told to say instead of hashing.
let seen = [];
let answer = 0;
let forged = null;

function runner() {
	return {
		run: function(words, ms) {
			push(seen, { argv: words, ms: ms });

			return answer;
		},
		capture: function(words, ms) {
			push(seen, { argv: words, ms: ms });

			return answer;
		}
	};
}

/** `digest.sha256_file(path)`: the C module's contract, over the fake store -
 * one string argument, the hash of the file's bytes, and null for a path that
 * could not be read (`ucode-src/lib/digest.c:51-62`). */
function digestModule() {
	return {
		sha256_file: function(path) {
			if (forged !== null)
				return forged;

			let text = store.readfile(path);

			return (type(text) == 'string') ? sha256Hex(text) : null;
		}
	};
}

// BEFORE ANY attach, AND THAT IS THE POINT. Everything below measures an
// injected digest; nothing measured the one the tree actually compiles
// against. A `packages/ci/stubs/digest.uc` that answered a plausible 64-hex
// string would leave this whole file green while `sha256File(missing) ==
// manifest.sha256` became decidable by the manifest - which is the failure the
// stub's own header says must not be possible. One assertion is all it costs.
//
// AND IT IS api-answers' THIRD ANSWER, NOT ITS SECOND. The path handed over is
// a path; nothing about the call is wrong, and the stub simply has no digest to
// give. So the answer is `null` - "the system did not answer" - and asserting
// that it is not a refusal is what keeps the two apart on this road.
let noDigest = fetch.sha256File('/tmp/bm-work/anything.apk');

check('THE PINNED BUILD HAS NO DIGEST, so an un-attached sha256File answers null',
	noDigest, null);
check('AND THAT null IS NOT A REFUSAL - the call was fine, the module was not there',
	isRefusal(noDigest), false);

check('the fake store is attached to api/fs', fs.attach({ fs: store }), true);
check('the runner to api/shell', shell.attach(runner()), true);
check('and a digest to api/fetch, since the pinned build has none',
	fetch.attach({ digest: digestModule() }), true);

check('a digest that is not an object is refused', fetch.attach({ digest: 'sha256' }), false);
check('and one without sha256_file too', fetch.attach({ digest: {} }), false);

store.wipe();

// ------------------------------------------------------------ the digest

store.seed('/tmp/bm-work/one.apk', 'This is a test');

// `ucode-src/lib/digest.c:121-122`'s own worked example (`:121` is the
// `@example` tag, `:122` the line carrying the vector), for the very function
// this file is a wrapper around.
check('sha256File answers digest.c:121-122\'s documented vector',
	fetch.sha256File('/tmp/bm-work/one.apk'),
	'c7be1ed902fb8dd4d48997c6452f5d7e509fbcdbe2808b16bcf4edce4c07d14e');

store.seed('/tmp/bm-work/two.apk', 'abc');

check('and FIPS 180-4\'s one-block vector',
	fetch.sha256File('/tmp/bm-work/two.apk'),
	'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');

store.seed('/tmp/bm-work/empty.apk', '');

check('and the empty file, which is not "no answer"',
	fetch.sha256File('/tmp/bm-work/empty.apk'),
	'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');

check('a file that is not there is null', fetch.sha256File('/tmp/bm-work/gone.apk'), null);

// THE TWO ROADS THAT USED TO BE ONE null, and `api/fetch.uc:328-330` is where
// they parted: a file that would not hash is a question about the FILE and
// answers null, and a path that is not a path is a question about the CALL and
// answers a refusal. Checked on the slug as well as on the shape, because
// "not true" would pass a weaker assertion for ever.
let notAPath = fetch.sha256File(17);

check('and a path that is not a string is REFUSED, not answered with the file\'s null',
	isRefusal(notAPath), true);
says('by the slug that says which argument to fix', reasonOf(notAPath), /^not-a-path$/);
says('and the sentence names the type it was handed instead',
	log.find(/sha256File refused/), /a path is a string, not a int/);

// The shape check is what keeps `sha256File(x) == manifest.sha256` from being
// decidable by the manifest: an empty string, a truncated digest, an uppercase
// one and a stub's null are all read as "the digest module did not answer" -
// null, not a refusal, because the caller's path was never the problem.
forged = '';
check('an empty answer is not a digest and answers null', fetch.sha256File('/tmp/bm-work/one.apk'), null);

forged = 'c7be1ed902fb8dd4d48997c6452f5d7e509fbcdbe2808b16bcf4edce4c07d14';
check('a 63-character answer is null too', fetch.sha256File('/tmp/bm-work/one.apk'), null);

forged = 'C7BE1ED902FB8DD4D48997C6452F5D7E509FBCDBE2808B16BCF4EDCE4C07D14E';
check('and so is an uppercase one, which no caller compares against',
	fetch.sha256File('/tmp/bm-work/one.apk'), null);
check('AND NONE OF THE THREE IS A REFUSAL - the path was a path every time',
	isRefusal(fetch.sha256File('/tmp/bm-work/one.apk')), false);

forged = null;

// --------------------------------------------------------- the downloader

check('with no tool on the router there is no downloader', fetch.downloader(), null);

store.seed('/usr/bin/wget', '');
check('wget alone is found', fetch.downloader(), '/usr/bin/wget');

store.seed('/bin/uclient-fetch', '');
check('AND uclient-fetch WINS, in update.uc:133\'s order', fetch.downloader(), '/bin/uclient-fetch');

// ------------------------------------------------------- the ca-bundle gate

check('with no bundle installed this router cannot verify a certificate',
	fetch.caBundlePresent(), false);

seen = [];

let got = fetch.download('https://example.invalid/bm-agent.apk', '/tmp/bm-work/a.apk', 5000);

check('so an https download is refused', got.ok, false);
check('by name', got.reason, 'no-ca-bundle');
check('AND NOTHING WAS SPAWNED', length(seen), 0);

// http is not refused: there is no certificate to verify. The store is seeded
// because `-O` creates the file - `download` reads `dest` back before it calls
// a zero a success (O59), so an arrangement that answers a status without
// leaving a file is arranging a failure, not a download.
seen = [];
answer = 0;
store.seed('/tmp/bm-work/a.apk', 'partial');
got = fetch.download('http://example.invalid/bm-agent.apk', '/tmp/bm-work/a.apk', 5000);

check('an http download is not gated on the bundle', got.ok, true);
check('and it ran', length(seen), 1);

// `openwrt-src/package/system/ca-certificates/Makefile:66-69` - what ca-bundle
// installs, at the one path it installs it at.
store.seed('/etc/ssl/certs/ca-certificates.crt', '-----BEGIN CERTIFICATE-----\n');
check('with the bundle installed the router can verify one', fetch.caBundlePresent(), true);

// ------------------------------------------------------------ the download

seen = [];
answer = 0;
store.seed('/tmp/bm-work/a.apk', 'partial');

got = fetch.download('https://example.invalid/bm-agent.apk', '/tmp/bm-work/a.apk', 5000);

check('an https download now runs', got.ok, true);
check('and names the tool it used', got.tool, '/bin/uclient-fetch');
check('one call reached the shell', length(seen), 1);
check('with the caller\'s timeout', seen[0].ms, 5000);

let argv = seen[0].argv;

check('argv[0] is the tool', argv[0], '/bin/uclient-fetch');
check('-q', argv[1], '-q');
check('-O', argv[2], '-O');
check('the destination', argv[3], '/tmp/bm-work/a.apk');
check('the url last', argv[4], 'https://example.invalid/bm-agent.apk');
check('AND THERE IS NOTHING ELSE IN IT - no certificate to skip', length(argv), 5);
check('a successful download leaves its file alone', type(store.readfile('/tmp/bm-work/a.apk')), 'string');

// THE READ-BACK (O59). A status of 0 is the TOOL's word; `dest` is stat-able
// the instant it exits, so `download` reads it and answers what it found.
check('and the size it read back off dest rides on the envelope', got.bytes, length('partial'));

// A tool that answers 0 having written nothing. Nothing seeds the store for
// this path, so `stat` finds no file - which is the one thing `ok:true` cannot
// be allowed to mean.
seen = [];
answer = 0;

got = fetch.download('https://example.invalid/bm-agent.apk', '/tmp/bm-work/nothing.apk', 5000);

check('a status of 0 with no file at dest is NOT a success', got.ok, false);
check('and the slug says which of the two it was', got.reason, 'no-file');
says('the sentence names the path nothing arrived at', got.detail, /no file at \/tmp\/bm-work\/nothing\.apk/);
says('and it is logged with the tool that claimed the zero',
	log.find(/fetch\.download: .*left nothing at/), /\/bin\/uclient-fetch answered 0/);
check('one call still reached the shell - the refusal is about the answer, not the call',
	length(seen), 1);

// `update.uc:150`: a failed `-O` has already created the file.
seen = [];
answer = 1;
store.seed('/tmp/bm-work/b.apk', 'half an archive');

got = fetch.download('https://example.invalid/bm-agent.apk', '/tmp/bm-work/b.apk', 5000);

check('a non-zero status is a refusal', got.ok, false);
check('named by slug', got.reason, 'fetch-failed');
check('carrying the status', got.code, 1);
check('AND THE PART-FILE IS GONE', store.readfile('/tmp/bm-work/b.apk'), null);

// `api/shell.run` answers null when the call could not be made at all; that is
// "not asked", and it is not the same refusal as a tool that ran and failed.
//
// AND "not asked" IS NOW THE null ITSELF, not a `not-asked` slug in a refusal
// envelope (`api/fetch.uc:96-106`). The three roads below are the system not
// answering - retrying them is the right thing to do, which is the opposite of
// what a refusal asks for - so the assertion is on the VALUE, and the `tool`
// and the `code` they used to carry are asserted where they went: the `err`
// line an operator reads.
seen = [];
answer = null;
store.seed('/tmp/bm-work/c.apk', 'half an archive');

got = fetch.download('https://example.invalid/bm-agent.apk', '/tmp/bm-work/c.apk', 5000);

check('a call that did not complete is null - nothing was learned about that url', got, null);
check('AND IT IS NOT A REFUSAL - a refusal would tell a caller to stop retrying',
	isRefusal(got), false);
says('and the log line names the tool and says nothing was learned',
	log.find(/fetch\.download: .*did not run/), /\/bin\/uclient-fetch did not run, so nothing was learned about https:/);
check('and it takes the part-file too', store.readfile('/tmp/bm-work/c.apk'), null);

// NEITHER IS A KILLED CHILD, NOR A DOWNLOADER THAT WOULD NOT EXEC - the same
// two readings `bm/api/usign.uc:108-109` refuses to blur, for the same reason
// (`bm/api/usign.uc:65-71`). `api/fs.exists` is presence, not the `x` bit
// `update.uc:134` tested, so a present-but-unexecutable downloader IS selected
// here; 255 is where that shows up, and reading it as `fetch-failed` would
// have a caller retrying a url because a binary would not run.
seen = [];
answer = 255;
got = fetch.download('http://example.invalid/bm-agent.apk', '/tmp/bm-work/e.apk', 5000);

check('255 IS "NOT ASKED" AND ANSWERS null - execvp failed on the downloader itself',
	got, null);
check('never a refusal, because the url was never the problem', isRefusal(got), false);
says('and the status and the tool are in the line an operator reads',
	log.find(/fetch\.download: .*would not exec/), /\/bin\/uclient-fetch would not exec \(255\)/);

seen = [];
answer = -9;
got = fetch.download('http://example.invalid/bm-agent.apk', '/tmp/bm-work/f.apk', 5000);

check('AND SO IS A NEGATIVE STATUS - this timeout killed the child', got, null);
says('with the signal carried into the log as ucode reports it',
	log.find(/was killed before it answered/), /\(-9\), so nothing was learned about http:/);

// A status the TOOL chose is the only one that reads as "this url did not
// download", which is the distinction the two cases above exist to keep.
seen = [];
answer = 8;
got = fetch.download('http://example.invalid/bm-agent.apk', '/tmp/bm-work/g.apk', 5000);

check('a status the tool chose is still a REFUSAL, not one of the three nulls above',
	isRefusal(got), true);
says('named fetch-failed', reasonOf(got), /^fetch-failed$/);
check('with the tool\'s own status on the envelope',
	(type(got) == 'object') ? got.code : null, 8);

// `ucode-src/lib.c:3990-3992`: a timeout of 0 or less skips `system()`'s kill
// path entirely, so `> 0` is what makes the two-minute default a default.
seen = [];
answer = 0;
fetch.download('http://example.invalid/bm-agent.apk', '/tmp/bm-work/h.apk', 0);

// Guarded, for the reason `api-apk.uc` states at its own timeout block:
// without the `> 0` half, `run()` is refused, nothing is recorded, and an
// unguarded `seen[0]` would kill the probe one line before the assertion this
// case exists for.
check('a zero timeout is not a timeout - the download still runs', length(seen), 1);
check('at update.uc:85\'s two minutes', length(seen) ? seen[0].ms : null, 120000);

// The builder refuses what it cannot render; the api reports that rather than
// spawning something else.
seen = [];
answer = 0;

check('a url with a space in it is refused',
	fetch.download('https://example.invalid/a b.apk', '/tmp/bm-work/d.apk', 5000).reason, 'bad-argv');
check('a scheme nothing here downloads over is refused',
	fetch.download('ftp://example.invalid/a.apk', '/tmp/bm-work/d.apk', 5000).reason, 'bad-argv');
check('a relative destination is refused',
	fetch.download('https://example.invalid/a.apk', 'tmp/d.apk', 5000).reason, 'bad-argv');
check('and a url that is not a string', fetch.download(17, '/tmp/d.apk', 5000).reason, 'bad-argv');
check('NONE OF WHICH REACHED A SHELL', length(seen), 0);

says('and the refusals are in logread for whoever has to read them',
	log.find(/shell\.fetch refused/), /is not one of update.uc:133 four downloaders|a url is|a destination is/);

report();
