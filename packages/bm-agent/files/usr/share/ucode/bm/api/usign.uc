// Did the key this router trusts sign this file? §4.19, ported from
// `bm/signature.uc verify()` (`signature.uc:66-102`, since removed) with its trust decisions intact and
// its shape changed to one key per call.
//
// FAIL CLOSED IS THE WHOLE CONTRACT, and `null` is what it is spelled with.
// `signature.uc`'s header said it in words - "No key installed, no usign on
// the router, an unreadable signature, a verify that did not return zero - all
// of them are 'not verified', and the caller refuses" - and this file says it
// in a type: `bool|null`, where `false` is "usign read the signature and said
// no" and `null` is EVERY other outcome. A caller that treats `null` as
// anything but failure has undone the file. §4's second convention normally
// reserves `null` for "not read" and gives a policy refusal an `{ok:false}`
// envelope; this function is the deliberate exception, because the two
// readings a signature check must never blur are "verified" and "not
// verified", and an envelope invites a caller to test `ok` and forget `null`.
// `packages/docs/layers.md#anchor:api-answers`: this file's one export is that contract's documented `bool|null` exception, explained above.
//
// ONE KEY, WHERE `signature.uc` TOOK A DIRECTORY. `signature.uc:80-93` loops
// over every `.pub` in `/usr/share/bm/keys` and answers ok on the first that
// verifies - a key-rollover rule, and a policy decision about which keys this
// router trusts. Policy is not the api layer's (§1.2), so the loop moves to
// the caller and this file answers one question about one key. The directory
// itself is `api/bm_tree`'s to list.
//
// NO LOOP IS ASSUMED. §4.19 runs the three long-running externals through the
// injected step runner of §1.4 - `loop.task` from a daemon, `shell.run` from
// `bmctl` - so nothing here calls `uloop`, registers a callback or expects one
// to be running. `run()` below blocks its caller for as long as usign takes,
// which is correct inside `loop.task`'s forked child and correct in a CLI, and
// is why neither this file nor its two neighbours may be called straight from
// a daemon's own uloop thread.
//
// `/usr/bin/usign` AND NOT `/bin/usign`. OpenWrt's own package installs one
// path - `$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/bin/usign $(1)/usr/bin`
// (`openwrt-src/package/system/usign/Makefile:36-40`, which also symlinks
// `signify` beside it) - and `signature.uc:48`'s `/bin/usign` fallback is a
// path no OpenWrt package creates. `bm.api.shell_argv.usignVerify` already
// hardcodes the one path, so the constant here exists to be *looked for*, not
// to be passed on.

import { exists } from 'bm.api.fs';
import { run } from 'bm.api.shell';
import { usignVerify } from 'bm.api.shell_argv';
import { debug, err } from 'bm.lib.log';

const USIGN = '/usr/bin/usign';

// ed25519 over a manifest of a few kilobytes. Five seconds is not a budget,
// it is the ceiling past which the binary is wedged rather than working.
const TIMEOUT_MS = 5000;

/** One refusal, said once, in the only shape this file may answer with. */
function closed(why) {
	err('usign.verify could not verify: ' + why);

	return null;
}

/**
 * `usign -V -q -m <file> -p <key> -x <sig>` - true, false, or null.
 *
 * true  - usign exited 0: this key signed this file.
 * false - usign exited non-zero for a reason that is not "usign did not run":
 *         the signature is not this key's, or it is not a signature.
 * null  - nothing was asked, or the answer cannot be read as a verdict: no
 *         binary, no key, an unreadable file or signature, an argv the
 *         builder refused, a child this timeout killed (a NEGATIVE status,
 *         `ucode-src/lib.c:4030` and `:4055-4056`), or 255, which is `execvp`
 *         failing on `/usr/bin/usign` itself (`:4010-4011`) - a binary that is
 *         present but not executable lands here rather than reading as a
 *         failed signature.
 *
 * THE EXISTENCE CHECKS ARE NOT THE SECURITY, they are the sentence. Every one
 * of them would also come back as a non-zero status from usign, and mapping
 * that status to `false` is exactly what must not happen: "there is no key on
 * this router" and "this file was not signed by that key" are different
 * problems with different fixes (`signature.uc:70-83`), and a caller that
 * cannot tell them apart tells its user to retry a download six times.
 * `exists()` is `access(path)` - presence, not the `x` bit `signature.uc:48`
 * tested - and the difference is covered by 255 above.
 */
export function verify(file, sig, key) {
	if (type(file) != 'string' || type(sig) != 'string' || type(key) != 'string')
		return closed('a file, a signature and a key are each a path');

	if (!exists(USIGN))
		return closed('there is no ' + USIGN + ' on this router, so a signed release cannot be checked at all');

	if (!exists(key))
		return closed('no key at ' + key + ', so nothing fetched over the network can be trusted here');

	if (!exists(file) || !exists(sig))
		return closed('the file or its signature is missing: ' + file + ', ' + sig);

	let argv = usignVerify(file, key, sig);

	if (argv === null)
		return closed('the builder refused those paths');

	let code = run(argv, TIMEOUT_MS);

	if (code === 0) {
		debug('usign.verify: ' + file + ' verified against ' + key);

		return true;
	}

	if (type(code) != 'int' || code < 0 || code == 255)
		return closed('usign did not run to an answer (status ' + sprintf('%J', code) + ')');

	return false;
};
