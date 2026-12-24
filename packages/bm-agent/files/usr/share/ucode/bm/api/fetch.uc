// One file off the network, and the hash of a file on disk. §4.19, ported from
// `bm/update.uc:132-175`'s `downloader()`/`fetch()`/`sha256()`.
//
// NO LOOP IS ASSUMED, and this is the file where that matters most. §4.19 runs
// the three long-running externals through the injected step runner of §1.4 -
// `loop.task` from a daemon, `shell.run` from `bmctl` - and `download()` below
// blocks its caller for up to `ms`, which on a router's uplink is two minutes.
// Correct inside `loop.task`'s forked child (whose whole body is this one
// call, §4.20 [F07]) and correct in a CLI; never correct on a daemon's own
// uloop thread. Nothing here calls `uloop`, registers a callback or expects
// one to be running.
//
// AND THE `ms` IT TAKES IS NOT A FENCE INSIDE A DAEMON [D44, open item O23].
// `api/shell.run` is `system(argv, ms)`, whose timeout is defeated by ANY
// other child of this process exiting inside the window
// (`ucode-src/lib.c:4020-4037`; `api/shell.uc:35-49` carries the proof). In a
// process holding a `uloop.process` or an open `popen` handle, this call can
// block for that sibling's whole life with no kill and no negative status.
// `loop.task`'s child holds neither, which is the other half of why §1.4 sends
// this call there rather than making the argument mean more than it can.
//
// CERTIFICATES ARE NEVER SKIPPED, AND THERE IS NO ARGUMENT HERE WITH WHICH TO
// SKIP THEM - `update.uc:145-147`'s rule, kept as construction:
// `bm.api.shell_argv.fetch` renders `<tool> -q -O <dest> <url>` and takes no
// option list, so `--no-check-certificate` cannot be spelled from this file or
// from anything above it. What this file adds is the refusal BEFORE the fork:
// an `https:` url on a router with no CA bundle is a download that would fail
// anyway, and failing it here is the difference between a sentence naming
// `ca-bundle` and a wget exit code (`update.uc:155-158`'s `hint`, whose test is
// `access(..., 'r')` on `:156`, promoted to a refusal of its own).
//
// TWO PRESENCE TESTS HERE WERE MODE TESTS THERE, and the difference is named
// rather than left to be found. `update.uc:134` selected a downloader with
// `access(tool, 'x')` - the executable bit - and `:156` tested the CA bundle
// with `access(path, 'r')`; `api/fs.exists` is `os.access(path)`, presence and
// nothing more (`api/fs.uc:135-140`), and it is the only test `api/fs` offers.
// So a downloader that is on disk and will not exec is now SELECTED, where
// `update.uc` would have skipped it. That is not silently absorbed: `execvp`
// failing in the child is `exit(-1)`, read back by the parent as 255
// (`ucode-src/lib.c:4010-4011`), and `download()` below maps 255 - like a
// negative status - to `not-asked` rather than to `fetch-failed`, which is
// `bm/api/usign.uc:108`'s rule and is here for `bm/api/usign.uc:73-80`'s reason: "this
// router cannot run the tool" and "the server said no" are different problems
// with different fixes, and a caller that cannot tell them apart retries a URL
// six times because a binary would not exec. A mode-aware `api/fs.executable`
// would let the selection itself be right; that is T13's file, and it is
// reported with T26 rather than added here.
//
// THE HASH IS THE C MODULE'S, NOT A `sha256sum` FORK. `update.uc:165-175`
// shelled out to `sha256sum` through `popen` with the path CONCATENATED into
// the command string and no timeout on either the read or the close - a path
// with a space in it was a different command, and BusyBox `sha256sum` is a
// build option a router need not carry. `digest.sha256_file(path)` is one call
// with one string argument (`ucode-src/lib/digest.c:269-273`, registered as
// `sha256_file` at `:356`), answering the lowercase hex digest or `null` when
// anything at all went wrong (`uc_digest_calc_file`, `:51-62`: a non-string
// argument, and a `SHA256File` that could not read the file, both return
// NULL). This is the first `digest` import in `bm-agent`, so this diff adds
// that module to its `DEPENDS` and `packages/ci/stubs/digest.uc` beside it
// (§11.0's C-module rule, `scripts/check-packages.mjs:1002-1016`; the Makefile's
// own comment says why the module name is not spelled out in prose there).
//
// THE SWAP IS NOT STRICTLY BETTER, in one place. `SHA256File` hashes what
// `stat` reports, so a `/proc` or `/sys` path - `st_size` 0, content on read -
// comes back as the EMPTY-file digest where `sha256sum` answered the real one.
// Measured against a build of the real module. Nothing reachable from
// `download()` is such a file (it hashes regular files a downloader just
// wrote), which is why this is a note and not a reason to keep the popen.
//
// AND `digest` IS COMPILED OUT OF THE CHECK'S OWN ucode: `check-ucode.sh:142`
// configures the pinned build with `-DDIGEST_SUPPORT=OFF` (as it does every
// other module), so on this machine the name resolves to the inert stub. That
// is what `attach()` is for here - a probe injects a digest that really
// hashes, and the C implementation's own arithmetic is a router row.

// ------------------------------- THE THREE ANSWERS THIS FILE GIVES [api-answers]
//
// `packages/docs/layers.md#anchor:api-answers`, and this file is where the
// anchor cost the most, because one of its refusals was never a refusal:
//
//   a value    `download()`'s `{ok:true, tool}`; `sha256File()`'s 64 lowercase
//              hex; `downloader()`'s path; `caBundlePresent()`'s boolean.
//   a refusal  `{ok:false, reason}` with a SLUG reason, logged as well as
//              returned. Four: `bad-argv` (a url or a destination this layer
//              will not render), `no-downloader` (no uclient-fetch and no wget
//              on this router), `no-ca-bundle` (an `https:` url and no CA
//              bundle, refused BEFORE the fork), and `fetch-failed` (a status
//              the TOOL chose - see below). All of these refuse again for as
//              long as the call is made the same way.
//   `null`     nothing was learned. `downloader()` for a router with no
//              downloader on it - an absence, and NOT logged. `sha256File()`
//              for a digest module that raised or answered something that is
//              not a digest - an error, and logged. And `download()`'s three
//              not-asked roads, below.
//
// WHAT CHANGED, AND IT IS A REASON SLUG DISAPPEARING FROM `download()`.
// `not-asked` used to be a refusal - the header said so in as many words, "§4's
// `null` reading, carried in an envelope because every other road out of this
// function is one too". Under api-answers that is exactly the shape a caller
// cannot act on: `run()` that did not complete, a NEGATIVE status (this
// timeout's own SIGKILL) and 255 (`execvp` failing on the downloader) are all
// "the system did not answer", and the answer to them is to try again - the
// opposite of the answer to a refusal. They are `null` now, and the `tool` and
// the `code` they used to carry go into the `err` line instead, where they are
// what an operator needs rather than what a controller branches on. A caller
// that used to read `.reason == 'not-asked'` reads `x === null`.
//
// `fetch-failed` STAYS A REFUSAL, and the two are worth holding apart. It is a
// status the tool chose after talking to the far end: the url did not
// download, retrying it downloads nothing again, and the `code` on the
// envelope is the tool's own. It is not this layer declining - which is what
// api-answers' second answer is about - and that it wears the same shape as
// one is a question for whoever owns §6a's write envelope, raised in the
// task's report rather than settled here.

import { exists, stat, unlink } from 'bm.api.fs';
import { run } from 'bm.api.shell';
import { fetch as fetchArgv } from 'bm.api.shell_argv';
import { ok, reasonOf, refusal } from 'bm.lib.errors';
import { err } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';
import * as digestModule from 'digest';

// `update.uc:133`, in its order: uclient-fetch is what OpenWrt ships and wget
// is what somebody installed afterwards.
const TOOLS = [ '/bin/uclient-fetch', '/usr/bin/uclient-fetch', '/usr/bin/wget', '/bin/wget' ];

// What `ca-bundle` installs, and the only path it installs it at:
// `cat .../*.crt >$(1)/etc/ssl/certs/ca-certificates.crt`
// (`openwrt-src/package/system/ca-certificates/Makefile:66-69`, which then
// links `/etc/ssl/cert.pem` at it).
const CA_BUNDLE = '/etc/ssl/certs/ca-certificates.crt';

// `update.uc:85` - two minutes, for a package over whatever uplink the router
// has.
const TIMEOUT_MS = 120000;

const HTTPS = /^https:/;

// 64 lowercase hex, which is the only shape `digest.sha256_file` answers in.
const DIGEST = /^[0-9a-f]{64}$/;

let digest = digestModule;

/**
 * One line, said once, for a road that answers `null`: nothing was learned,
 * the sentence is the only record of it, and the word "refused" is deliberately
 * NOT in it. api-answers logs a `null` that means an error - a downloader that
 * would not exec, a digest module that raised - and this file has no `null`
 * that means an absence except `downloader()`, which does not come through
 * here.
 *
 * This helper used to be called `refuse` and used to serve both roads. That
 * name on this shape is the whole confusion the anchor was written about.
 */
function unanswered(what, why) {
	err('fetch.' + what + ': ' + why);

	return null;
}

/**
 * And one for a road that answers a REFUSAL - `{ok:false, reason}` with a slug
 * `reason`, logged as well as returned, which is api-answers' second answer in
 * full. Declared here beside its twin and above both callers, because ucode
 * resolves a name when it compiles the function that mentions it.
 *
 * The log line carries `extra.detail` where there is one, because that is the
 * sentence written for a person; the slug is what a caller branches on.
 */
function refused(what, reason, extra) {
	let detail = (type(extra) == 'object' && type(extra.detail) == 'string') ? extra.detail : sprintf('%J', extra);

	err('fetch.' + what + ' refused: ' + reason + ' - ' + detail);

	return refusal(reason, extra);
}

/**
 * The digest module a probe injects, since the pinned check build has none.
 *
 * A shape without a callable `sha256_file` changes nothing and answers false -
 * the same rule `api/fs.attach` and `api/shell.attach` state: clearing the
 * module would put a probe that mis-attached back onto the real one without
 * saying so, and here "the real one" is a stub that answers null, so every
 * later assertion would read as a file that could not be hashed.
 */
export function attach(deps) {
	if (type(deps) != 'object' || type(deps.digest) != 'object' ||
	    type(deps.digest.sha256_file) != 'function') {
		err('fetch.attach refused: a digest is an object with a sha256_file(path) function');

		return false;
	}

	digest = deps.digest;

	return true;
};

/** Can this router verify an HTTPS certificate at all? `update.uc:157`'s test,
 * as its own question, because it is the answer to "why did that download
 * fail" often enough to be asked before the fork rather than after it. */
export function caBundlePresent() {
	return exists(CA_BUNDLE);
};

/** The first downloader `update.uc:132-138` looks for that is on this router,
 * or null. Exported because "no downloader" is a router fact a caller may want
 * to report without starting a download to find out.
 *
 * THE ONE `null` IN THIS FILE THAT IS NOT LOGGED, and deliberately: it is an
 * absence, not an error - a router without wget is a router, and a line saying
 * so on every call would hide the ones that matter (api-answers). `download()`
 * turns the same absence into a refusal, because there it stops a call. */
export function downloader() {
	for (let tool in TOOLS) {
		if (exists(tool))
			return tool;
	}

	return null;
};

/**
 * `<tool> -q -O <dest> <url>`, bounded by `ms`. `{ok:true, tool, bytes}` -
 * `bytes` is `dest`'s size as the read-back below found it, and `null` only
 * when `stat` answered without one - or a refusal whose `reason` is a slug
 * (`bm.lib.errors`) - `no-downloader`, `no-ca-bundle`, `bad-argv`, `no-file`
 * for a tool that exited 0 and left nothing behind, or `fetch-failed` with the
 * tool and the status - or `null` for the three roads where nothing was
 * learned about this url.
 *
 * THE THREE `null` ROADS WERE A `not-asked` REFUSAL and are the change
 * api-answers made to this function: a `run()` that did not complete at all
 * (null), a NEGATIVE status - this timeout's own SIGKILL (`ucode-src/
 * lib.c:4030`, read back as `-WTERMSIG` at `:4055-4056`) - and 255, `execvp`
 * failing on the downloader itself (`:4010-4011`). None of the three is the
 * far end saying no, and none of them is this layer declining: they are the
 * system not answering, they are worth trying again, and `null` is the value
 * that says so. The `tool` and the `code` they used to carry are in the `err`
 * line now.
 *
 * `fetch-failed` IS THE ONE A CALLER MAY READ AS "this url did not download":
 * a status the TOOL chose, with its `code` on the envelope.
 *
 * A FAILED DOWNLOAD DELETES `dest` (`update.uc:150`). `-O` has already created
 * and written it by the time the tool gives up, and a partial archive left
 * where a caller expects a whole one is how a hash check comes to be the thing
 * that catches a truncated download rather than the thing that catches a
 * tampered one. Said as `dest` rather than as "its part-file" deliberately:
 * `dest` is shape-checked as a PATH and nothing more, so a caller that names a
 * path this download did not create loses that file. Faithful to
 * `update.uc:149-150`, and the reason a caller should hand this function a
 * name inside its own working directory - the way `update.uc:88-90`'s
 * `SAFE_FILE` constrains the manifest's.
 */
export function download(url, dest, ms) {
	if (type(url) != 'string' || type(dest) != 'string')
		return refused('download', 'bad-argv', { detail: 'a url and a destination are strings' });

	let tool = downloader();

	if (tool === null)
		return refused('download', 'no-downloader', { detail: 'none of ' + join(', ', TOOLS) + ' is on this router, so nothing can be downloaded until one of them is installed - retrying this url will not put one there' });

	if (match(url, HTTPS) && !caBundlePresent())
		return refused('download', 'no-ca-bundle', { detail: 'there is no ' + CA_BUNDLE + ', so this router cannot verify an HTTPS certificate - install ca-bundle, and note that no argument here can waive the check' });

	let argv = fetchArgv(tool, url, dest);

	// NOT `=== null`. `bm.api.shell_argv.fetch` refuses with `{ok:false,
	// reason}` (`bm/api/shell_argv.uc:99-112`), so this test used to be
	// unreachable and the refusal OBJECT went on to `run()` as if it were an
	// argv - where it earned a `no-builder` refusal, fell through
	// `type(code) != 'int'` and came back out of here as `null` with `dest`
	// unlinked on the way. `type(argv) != 'array'` is the shape actually
	// wanted, and it catches both. The builder's own slug is carried in the
	// sentence: it says whether the tool, the url or the destination was the
	// word refused, which is the thing the caller has to change.
	if (type(argv) != 'array')
		return refused('download', 'bad-argv', { tool: tool, builder: reasonOf(argv),
			detail: 'bm.api.shell_argv.fetch would not render this call (' + reasonOf(argv) +
				') - a url is http:// or https:// and a destination is an absolute path of at least two characters' });

	let code = run(argv, (type(ms) == 'int' && ms > 0) ? ms : TIMEOUT_MS);

	// THE READ-BACK, and why a status of 0 was never the whole answer (O59,
	// closed at T44). §4's convention 3 as D152 words it: read back when the OS
	// has readable state, and here it has - the tool has exited, so `dest` is
	// `stat`-able in the same breath. A downloader that answers 0 having
	// written nothing is not a hypothetical: `-O` to a path whose directory
	// went away, a tool that resolved the url to a 204, and a fake that
	// answers a status without a store behind it all reach this line. Left
	// unread, `{ok:true}` says "the file is there" on the strength of somebody
	// else's exit code, and the first thing that notices is a hash comparison
	// three steps later, where the sentence an operator reads is about a
	// checksum instead of about a missing file.
	//
	// `size` RIDES ALONG BUT DECIDES NOTHING. Zero bytes is a real answer for
	// some url and this layer has no business ruling on it; the caller that
	// cares compares a digest (`bm/agent/ctl/update.uc`'s `sha256File` against
	// the signed manifest). What is refused here is only the case where there
	// is no file at all, because that is the one thing `ok:true` cannot mean.
	if (code === 0) {
		let landed = stat(dest);

		if (type(landed) != 'object') {
			err('fetch.download: ' + tool + ' answered 0 for ' + url + ' but left nothing at ' + dest);

			return refused('download', 'no-file', { tool: tool,
				detail: tool + ' exited 0 but there is no file at ' + dest + ' - the download reported success and produced nothing, so nothing was fetched whatever the status said' });
		}

		return ok({ tool: tool, bytes: (type(landed.size) == 'int') ? landed.size : null });
	}

	unlink(dest);

	// THE `null` ROADS. Everything from here to `fetch-failed` is "nothing was
	// learned about that url" and answers `null`, logged with the tool and the
	// status because those are what an operator reads and no longer what a
	// caller branches on.
	if (type(code) != 'int')
		return unanswered('download', tool + ' did not run, so nothing was learned about ' + url);

	if (code == 255)
		return unanswered('download', tool + ' would not exec (255), so nothing was learned about ' + url);

	if (code < 0)
		return unanswered('download', tool + ' was killed before it answered (' + code + '), so nothing was learned about ' + url);

	return refused('download', 'fetch-failed', { tool: tool, code: code });
};

/**
 * The SHA-256 of a file on disk, lowercase hex - or a REFUSAL for a path this
 * layer will not take, or `null` for a digest that did not answer.
 *
 * THE TWO USED TO BE ONE `null`. A path that is not a string is a call to fix;
 * a digest module that raised, or that answered something which is not a
 * digest - which is what the real module answers for a file it could not read
 * (`uc_digest_calc_file`, `digest.c:51-62`) - is a file question, and the
 * answer to it is to look at the file rather than at the call. Both are
 * logged; only the first is a refusal.
 *
 * A REFUSAL IS TRUTHY AND IS NOT A HEX STRING, which is the point: it cannot
 * compare equal to a manifest's `sha256`, and a caller that tests
 * `type(hex) == 'string'` - or compares, which is what this function is for -
 * is right on every road.
 *
 * The answer is SHAPE-CHECKED rather than passed straight on, and that is not
 * defensiveness about a C function: this string is compared against a hash out
 * of a signed manifest (`update.uc:404-405`), and the one outcome that must be
 * impossible is two non-hashes comparing equal. A module that answered `''`
 * for an unreadable file - or a stub that answered anything at all - would
 * make `sha256File(missing) == manifest.sha256` decidable by the manifest.
 */
export function sha256File(path) {
	if (type(path) != 'string')
		return refused('sha256File', 'not-a-path', { detail: 'a path is a string, not a ' + type(path) });

	let hex;

	try {
		hex = digest.sha256_file(path);
	}
	catch (e) {
		return unanswered('sha256File', 'the digest module did not answer for ' + path + ': ' + e);
	}

	if (type(hex) != 'string' || !match(hex, DIGEST))
		return unanswered('sha256File', sprintf('%J is not a sha256 of %s', hex, path));

	return hex;
};
