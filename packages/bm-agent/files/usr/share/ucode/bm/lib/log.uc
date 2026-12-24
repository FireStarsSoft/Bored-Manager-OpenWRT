// One line, one prefix, one destination - with the prefix chosen per feature,
// and a way to read back what was said.
//
// Ported from `packages/bm-agent/files/usr/share/ucode/bm/log.uc:1-33`, whose
// reasoning stands unchanged and is repeated here because this file is the one
// that will be read from now on:
//
// Everything goes to stderr, which procd hands to syslog for a service and
// which is simply the terminal for `bmctl`. That is deliberately not the `log`
// ucode module: it would be a fourth dependency for something the router
// already does, and it would split the agent's output between syslog and the
// console depending on how it was started - so `logread` would show half of a
// story and the shell the other half.
//
// Two things are new.
//
// The prefix is per feature. The old file hard-coded `bm-agent: ` because it
// only ever ran inside one daemon; three daemons now share this module, and a
// wanbind line that announced itself as `bm-agent` would send whoever ran
// `logread -e bm-wanbind` away with nothing. `prefix()` is called once, at
// daemon start, before anything is logged.
//
// And `capture()`. `packages/ci/fakes/logcap.uc` exists because a sentence
// this module writes - several of them are the whole of what an operator gets
// when a write to flash fails - could not be asserted on at all, so it
// replaces `global.warn` to see them. That works, and it is a hijack of the
// interpreter's own builtin; this is the same reading without one. Both may
// run at once: a captured line is still written with `warn`, so logcap sees
// every line this collects and a failing probe's stderr is unchanged.
//
// One difference from logcap worth knowing before asserting on either:
// `captured()` holds the line as it was rendered, WITHOUT the newline that
// ends it on stderr, because the newline is a property of the destination
// rather than part of the sentence. `logcap.captured()` keeps whatever `warn`
// was handed, newline included.

import { matchText as match } from 'bm.lib.pattern';

const DEFAULT_TAG = 'bm-agent';

// A syslog tag, not a ucode module name. The three are `bm-agent`,
// `bm-wanbind` and `bm-pppoe`, and `logread -e bm-wanbind` is the whole filter
// anybody needs - so a hyphen is deliberate here, and refused everywhere a
// module basename is read (§1.2's naming rule - the dot-to-slash loop at
// `ucode-src/compiler.c:3473-3475`).
const TAG = /^[a-z][a-z0-9-]{0,31}$/;

// A capture nobody released would grow for as long as the process runs.
// Nothing but a probe ever calls `capture()` - but "nothing ever does" is the
// argument behind every unbounded buffer that later had to be found, so this
// one is bounded, and says so on the same stream rather than truncating
// quietly. A probe that hits it has written a loop, not a test.
const CAPTURE_MAX = 512;

let tag = DEFAULT_TAG;
let lines = null;
let told = false;

function emit(level, message) {
	let line = tag + ': ' + level + ' ' + message;

	if (lines !== null) {
		if (length(lines) < CAPTURE_MAX) {
			push(lines, line);
		}
		else if (!told) {
			told = true;
			warn(tag + ': error log capture stopped at ' + CAPTURE_MAX +
				' lines; nothing after this one is in captured()\n');
		}
	}

	warn(line + '\n');
}

/**
 * Whose lines these are. Answers the prefix in force, so a caller that got the
 * name wrong finds out from the return value rather than from syslog.
 *
 * A name outside the tag shape leaves the prefix alone: a daemon that names
 * itself badly should still be legible under the name it had, and refusing to
 * log at all because a tag would not parse is the worst of the three answers.
 */
export function prefix(name) {
	if (type(name) == 'string' && match(name, TAG))
		tag = name;

	return tag;
};

/**
 * The ordinary level - a line any operator is meant to be able to read,
 * written whatever the environment holds. What separates it from `err` below
 * is one word on the line and nothing else, which is that export's subject.
 *
 * One line, built by `emit` above as `<tag>: notice <message>` and written
 * with `warn`, which is stderr and nothing else (`bm/lib/log.uc:57-72`,
 * `ucode-src/lib.c:3886-3890`). `<tag>` is whatever `prefix()` holds and
 * `bm-agent` until a daemon sets one; `packages/ci/probes/lib-log.uc:36` pins
 * the whole rendered line as an anchored pattern and `:38-39` pins it again as
 * an exact string. The return is null, as it has been since this was `bm.log`
 * (`packages/bm-agent/files/usr/share/ucode/bm/log.uc:18-22`).
 *
 * Where an operator finds it depends on how the process was started, and that
 * is the whole of the difference between the two roads. Under procd the init
 * script asks for the stderr stream - `procd_set_param stderr 1` in all three
 * (`packages/bm-agent/files/etc/init.d/bm-agent:50`,
 * `packages/bm-wanbind/files/etc/init.d/bm-wanbind:50`,
 * `packages/bm-pppoe-pool/files/etc/init.d/bm-pppoe:41`) - and procd reads
 * that stream a line at a time into syslog
 * (`procd-src/service/instance.c:790-795` into `:722-738`), which is what
 * `logread` shows. Under `bmctl` it is simply the terminal, and it does not
 * mix into the command's answer: the command's default `io.out` is `print`
 * (`packages/bm-agent/files/usr/share/ucode/bm/agent/view/cli.uc:133`), which fwrites into
 * `vm->output` (`ucode-src/lib.c:290-292`), and that is stdout
 * (`ucode-src/vm.c:245`) - so redirecting stdout carries the answer away and
 * leaves these lines on screen.
 *
 * The reason the prefix is worth the trouble is visible on the syslog road.
 * All three daemons are `procd_set_param command /usr/bin/ucode -R -S ...`
 * (`packages/bm-agent/files/etc/init.d/bm-agent:43`,
 * `packages/bm-wanbind/files/etc/init.d/bm-wanbind:41`,
 * `packages/bm-pppoe-pool/files/etc/init.d/bm-pppoe:35`), and procd's syslog
 * ident is the basename of that command plus the pid
 * (`procd-src/service/instance.c:718-720`) - so every one of them appears as
 * `ucode[<pid>]` and the only thing on the line that says which daemon spoke
 * is the prefix this module put there.
 *
 * Ungated, unlike `debug` below: there is no environment variable in the way,
 * so a sentence written here is one an operator is promised. A running
 * `capture()` collects it as well, up to the ceiling above.
 */
export function notice(message) {
	emit('notice', message);
};

/**
 * The line for a failure that could not be papered over - the sentence that
 * says why an answer is missing. `packages/ci/probes/lib-log.uc:123-124` reads
 * the block at the head of this file as being about this level in particular:
 * the whole of what an operator gets when a write to flash fails. Same stream,
 * same prefix and the same absence of a gate as `notice` above.
 *
 * Two things about it are not what the name suggests.
 *
 * The word rendered on the line is `error`, not `err`. `emit` above drops the
 * level string into the line verbatim (`bm/lib/log.uc:57-58`) and the string
 * this export hands it is `error`, so a filter built from the export's name
 * does not match the line it writes; `^<tag>: error ` is the one that does,
 * and `packages/ci/probes/lib-log.uc:37` pins it. That probe also records why
 * this level had to be asserted on separately from `notice`: until the pair of
 * checks at `:127-129` was written the interop block exercised only a notice,
 * so an `err` that reached `capture()` but never reached stderr passed both
 * that file and `harness-logcap` (`packages/ci/probes/lib-log.uc:123-126`).
 *
 * And nothing routes on the level. procd hands its whole stderr stream to
 * syslog at one priority: `instance_stderr` passes LOG_ERR
 * (`procd-src/service/instance.c:790-795`), and every line split out of that
 * stream is logged at whatever it was passed, `notice` lines included
 * (`procd-src/service/instance.c:735`). So this is a word for a person to
 * read, never a severity anything can sort or filter on. Choosing between
 * `err` and `notice` addresses a reader, not a destination.
 */
export function err(message) {
	emit('error', message);
};

// For a failure that is expected often enough to be noise at `notice` but is
// still worth having when somebody goes looking - a config file that is not
// there yet, a feature descriptor that will not parse.
//
// Gated on BM_DEBUG, and `capture()` does not lift the gate: a sentence that is
// only visible under an environment variable is not one an operator is
// promised, so a probe must not be able to assert that one was said either.
// That is `logcap.uc:14-16`'s rule, kept.
/**
 * The same line as `notice`, on the same stream and with the same prefix,
 * written only when `BM_DEBUG` is set. The block above says which failures
 * belong at this level and why a probe may not lift the gate.
 *
 * The gate is presence and non-emptiness, never a value. `getenv` answers the
 * variable's string, or null when it is not in the environment
 * (`ucode-src/lib.c:855-883`), and ucode calls a string true whenever it has
 * any length at all (`ucode-src/types.c:2185-2186`). So `BM_DEBUG=` leaves
 * this silent while `BM_DEBUG=0` turns it ON - the opposite of what the value
 * reads like.
 *
 * Nothing in this repository sets it, and the probe runner is written not to
 * (`packages/ci/fakes/logcap.uc:14-16`). `packages/ci/probes/lib-log.uc:60-62`
 * asserts that a debug line written inside a `capture()` is collected zero
 * times - so a sentence put here is one no probe can assert was said and no
 * operator will see by default.
 *
 * That is the whole of the choice against `notice`, and the rule is written
 * down at
 * `packages/bm-agent/files/usr/share/ucode/bm/api/rtnl_links.uc:317-322`: a
 * caller asking a question the backend cannot answer gets a `notice`, because
 * a refusal nobody can read on a router is a null with no explanation; a
 * router condition that repeats gets this.
 */
export function debug(message) {
	if (getenv('BM_DEBUG'))
		emit('debug', message);
};

/** Start collecting. Safe to call twice; the second call only clears. */
export function capture() {
	lines = [];
	told = false;
};

/** Every line collected, in the order it was written. A copy, built by the loop
 * below rather than handed out: a caller that keeps it and pushes to it must
 * not be able to forge a line into what the daemon is said to have written.
 * Empty - not null - when nothing is being collected, so a probe that forgot
 * `capture()` reads "nothing was said" rather than crashing on null. */
export function captured() {
	let out = [];

	for (let one in (lines === null) ? [] : lines)
		push(out, one);

	return out;
};

/** The first line matching - the first, not the last - or null, which `says()`
 * reports as a failure.
 *
 * `pattern` is handed to `match()` and must be a **regexp**. `match(subject,
 * 'flash')` answers null on the pinned build rather than looking for a
 * substring (checked), so `find('flash')` is null on a line that contains the
 * word and `count('flash')` is 0 - which is what a "nothing was logged"
 * assertion wants to hear. `probes/lib-log.uc` records that. */
export function find(pattern) {
	for (let one in (lines === null) ? [] : lines) {
		if (match(one, pattern))
			return one;
	}

	return null;
};

/** How many lines match. A regexp, for the reason on `find` above. */
export function count(pattern) {
	let n = 0;

	for (let one in (lines === null) ? [] : lines) {
		if (match(one, pattern))
			n++;
	}

	return n;
};

/** Stop collecting and let go of what was collected. The prefix is untouched:
 * it belongs to the daemon, not to the capture. */
export function release() {
	lines = null;
	told = false;
};
