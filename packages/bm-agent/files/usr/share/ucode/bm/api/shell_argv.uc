// The builder allowlist: every argv this tree is allowed to spawn, and the
// register `api/shell.run` checks one against before spawning it. §4.1 [F18].
//
// A FILE OF ITS OWN: §4.1 describes one file at "≤200" and the two halves of
// it came to 419 lines, 119 over the api ceiling of
// `packages/docs/layers.md#table:layers`, so it is split the way that page
// says to split - "split by behaviour, don't cut comments", the same seam
// `bm/lib/shell_quote.uc` was cut along at T11. This file renders an argv and
// touches nothing outside the process; `api/shell.uc` is still the one place a
// shell is spawned, and its `run()` still refuses every argv but the ones
// registered here. `README.md` in this folder carries the arithmetic.
//
// FROZEN, in a language with no `freeze`. There is no `freeze` builtin -
// naming it is `Reference error: access to undeclared variable freeze` under
// the `-S` every check here runs with (`scripts/check-ucode.sh:179, 217, 253,
// 315`; without `-S` it reads as null) - and a string property assigned to an
// array is silently dropped (`a.name = 'idU'` leaves `a.name` null, proven).
// So a builder can neither seal its array nor tag it. Instead each builder
// registers what it hands back - by identity, `===` on two arrays being
// pointer equality (proven) - beside the `%J` rendering it had at that moment.
// `builderName()` finds the argv by identity and answers `''` when the
// rendering no longer matches, so an argv edited after its builder returned it
// is refused by `run()` as loudly as one nobody built.
//
// The register is a ring of `MEMORY` entries: a builder result is meant to be
// spawned at once, and the oldest is forgotten rather than kept for the life
// of a daemon. A caller that renders a batch and spawns it afterwards loses
// the head of the batch - refused rather than run, so it fails closed, but
// identity is all the register holds and `builderName()` cannot then say it
// was ever built. `run()`'s refusal names both readings rather than guess.
//
// `processRunning(name)` IS NOT A BUILDER HERE, though §4.1 lists it among
// them. That cell says why itself - "`/proc/*/comm` read by `api/proc`, not a
// shell - listed here only because it replaces `pidof`" - and §4.14 gives it
// to `api/proc.uc` as `processRunning(name) -> bool|null`. A builder here
// would be a `pidof` this tree has decided not to spawn.
//
// WHAT A BUILDER ANSWERS, in the three shapes `packages/docs/layers.md`
// ("What an api call answers, always") allows and in no fourth:
//
//   an ARRAY  - the argv, registered by identity in the ring below.
//   a REFUSAL - `{ok:false, reason, detail}` from `bm.lib.errors.refusal`
//               (`bm/lib/errors.uc:65`, recognised by `isRefusal` at `:102`):
//               an argument this allowlist will not render, a verb outside a
//               closed set, a count outside its bounds. Said TWICE - logged
//               through `bm.lib.log.err` as well as returned - so an operator
//               reads it in `logread` even when a caller drops the value.
//   `null`    - NEVER, from any builder in this file. Nothing here reads a
//               file, asks a bus or loads a package, so there is no road on
//               which "the system did not answer" is something that could
//               have happened. Every road out that is not an argv is this
//               layer declining, and declining is not null.
//
// THAT IS THE WHOLE POINT OF THE CHANGE: null told a caller to retry, and a
// refused argument refuses again forever. A refusal is never an argv with a
// field left empty, and it is never null - `run()` and `capture()` tell the
// two apart with `isRefusal`, and a caller above them may NOT write
// `if (!argv)` or `argv ?? something`, because a refusal object is TRUTHY.
//
// `builderName()` is the one export here that is not a builder, and its three
// answers - a name, `''`, null - are all VALUES: the register was read and it
// said what it holds. Its null is "no builder made this argv", which is an
// answer, not a silence, and `run()` turns it into a refusal of its own.
// `packages/docs/layers.md#anchor:api-answers`.

import { quote as quoteWord } from 'bm.lib.shell_quote';
import { refusal } from 'bm.lib.errors';
import { err } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

const MEMORY = 32;

const SERVICE = /^[a-z][a-z0-9_-]{0,31}$/;
const VERB = /^(start|stop|restart|reload|enable|disable|running|status)$/;
const PKG = /^[a-z][a-z0-9_]{0,31}$/;
const WORD = /^[A-Za-z0-9._+/-][A-Za-z0-9._+/=-]{0,120}$/;
// apk add can exclude a package in the same solver transaction as an install.
const APK_ADD_WORD = /^([A-Za-z0-9._+/-][A-Za-z0-9._+/=-]{0,120}|![A-Za-z0-9][A-Za-z0-9._+-]{0,120})$/;
const PATH = /^[/][A-Za-z0-9._+/-]{1,120}$/;

// A MOUNT POINT IS A PATH, OR IT IS THE ROOT. `PATH` above is a slash plus AT
// LEAST one more character, which is right for a file a download writes and for
// a file `usign` verifies - neither of those may ever be `/` - and wrong for the
// one argument that legitimately can be. `df('/')` refused for that reason, so
// §4.19's fallback "`df -k /overlay` then `/`" had a second half that could not
// be rendered at all: on a router with no `/overlay`, `api/apk.freeKb` answered
// null where `openwrt/main/probe/command.ts` reads the root. `api/apk_space.uc`
// measured this and wrote it down rather than working around it, naming this
// file as where the fix belongs; this is that fix. A separate shape rather than
// a wider `PATH`, because widening the shared one to suit one builder would let
// a download name `/` as its destination.
const MOUNT = /^[/]([A-Za-z0-9._+/-]{1,120})?$/;
const URL = /^https?:[/][/]([^[:space:]]+)$/;
const BINARY = /^[A-Za-z0-9._+/-]{1,64}$/;
const APK_VERB = /^(add|del|update|list)$/;
const BMCTL_VERB = /^(version|info|migrate|stash)$/;
const BMWAN_VERB = /^(flush)$/;
const LOG_PATTERN = /^(pppd|netifd)$/;

let built = [];

/**
 * One refusal, said twice: a sentence an operator finds in `logread`, and the
 * `{ok:false, reason}` the caller gets back.
 *
 * `reason` is a SLUG and `detail` the sentence (`bm/lib/errors.uc:59-63`), so
 * a view can render the finding without parsing English and an operator still
 * reads the English. The log line keeps the wording it had, because
 * `packages/ci/probes` reads several of these sentences by hand.
 */
function refuse(what, slug, why) {
	err('shell.' + what + ' refused: ' + why);

	return refusal(slug, { detail: why });
}

/**
 * A string argument against its shape: null when it fits, and the REFUSAL it
 * earned when it does not.
 *
 * Null-when-fine is the inversion of the `shaped()` this replaced, and it is
 * deliberate: a predicate answering true/false left every builder with only
 * two words - `keep(...)` or `null` - and null is now the one answer none of
 * them may give. Handing the refusal back up means the sentence is built once,
 * here, and travels to the caller instead of only to `logread`.
 */
function unshaped(what, value, pattern, is) {
	if (type(value) == 'string' && match(value, pattern))
		return null;

	return refuse(what, 'bad-argument',
		is + ' is ' + sprintf('%J', pattern) + ', not ' + sprintf('%J', value));
}

/** Register an argv as this builder's, and hand it back. */
function keep(name, argv) {
	push(built, { name: name, argv: argv, key: sprintf('%J', argv) });

	if (length(built) > MEMORY)
		shift(built);

	return argv;
}

/**
 * The builder that made this argv: its name; `''` when it made it and the argv
 * has been edited since; null when no builder here made it at all. The three
 * answers are different findings and `api/shell.run` reports them as such.
 *
 * ALL THREE ARE VALUES, including the null. The register was read and it said
 * what it holds, which is why this one null is not the "the system did not
 * answer" of the header above - nothing here can fail to answer. `run()` and
 * `capture()` are where the finding becomes a refusal.
 */
export function builderName(argv) {
	for (let one in built) {
		if (one.argv === argv)
			return (one.key == sprintf('%J', argv)) ? one.name : '';
	}

	return null;
};

/**
 * `command -v <binary>`, one operand, output discarded - only the status is
 * read, by `api/shell.available`, which is the only caller there will be.
 *
 * ONE OPERAND PER CALL. §4.1's reason is "BusyBox prints only the first", and
 * the consequence is worse than the wording: the second operand is not
 * reported at all. BusyBox's own C source is not vendored here, so this was
 * run against BusyBox v1.37.0 ash instead - `command -v cat nosuchxyz` prints
 * `/usr/bin/cat` and exits 0, where `command -v nosuchxyz` alone exits 127
 * (dash answers the same three ways), so a two-operand `available()` would
 * report a missing tool as present. That the builtin is there at all is
 * `BUSYBOX_DEFAULT_ASH_CMDCMD` = `y`
 * (`openwrt-src/package/utils/busybox/Config-defaults.in:3066-3068`,
 * `openwrt-src/package/utils/busybox/config/shell/Config.in:214-221`). The
 * one-operand rule is carried as construction rather than as an assertion: the
 * signature takes one name, and no caller can spell a second.
 */
export function commandV(binary) {
	let bad = unshaped('available', binary, BINARY, 'a binary name');

	if (bad !== null)
		return bad;

	return keep('commandV',
		[ '/bin/sh', '-c', 'command -v ' + quoteWord(binary) + ' >/dev/null 2>&1' ]);
};

/**
 * `/etc/init.d/<service> <verb>` - `guard.uc:47`'s argv and `restore.uc:272`,
 * `tune.uc:398`'s two shell strings, in one place. The verb SHAPE is checked
 * here; WHICH verb a given service may be handed is `api/procd`'s per-service
 * table (§4.13 [K7]: `firewall` gets `reload`, never `stop`, which is `fw4
 * flush`). Two doors, and this is the outer one.
 */
export function initd(service, verb) {
	// `||` short-circuits, so the verb is not examined once the service name
	// has been refused - the same one-sentence-per-call the `!shaped(a) ||
	// !shaped(b)` this replaced produced, and the first refusal is the one
	// that travels.
	let bad = unshaped('initd', service, SERVICE, 'a service name') ||
		unshaped('initd', verb, VERB, 'an init verb');

	if (bad !== null)
		return bad;

	return keep('initd', [ '/etc/init.d/' + service, verb ]);
};

/** `uci export <pkg>` (`snapshot.uc:253,333`). The six-package allowlist is
 * §4.6's, in `api/uci_text` (T15); this refuses a name uci could not name. */
export function uciExport(pkg) {
	let bad = unshaped('uciExport', pkg, PKG, 'a package name');

	if (bad !== null)
		return bad;

	return keep('uciExport', [ 'uci', 'export', pkg ]);
};

/** `uci import <pkg>` (`restore.uc:205-208`), whose write-mode `popen` is
 * `api/shell.uciImportWrite`. Never `-m`: the package is replaced wholesale,
 * which is what a restore means. */
export function uciImport(pkg) {
	let bad = unshaped('uciImport', pkg, PKG, 'a package name');

	if (bad !== null)
		return bad;

	return keep('uciImport', [ 'uci', 'import', pkg ]);
};

/** A head plus a verb-checked argument list - `apk`, `bmctl` and `bmwan` are
 * one shape three times. */
function words(name, head, verbs, args, pattern) {
	if (type(args) != 'array' || !length(args))
		return refuse(name, 'bad-argument', head + ' takes at least a verb, one of ' +
			sprintf('%J', verbs) + ', and was given ' + sprintf('%J', args));

	let badVerb = unshaped(name, args[0], verbs, 'a verb');

	if (badVerb !== null)
		return badVerb;

	let out = [ head ];

	for (let one in args) {
		let badWord = unshaped(name, one, pattern ?? WORD, 'an argument');

		if (badWord !== null)
			return badWord;

		push(out, one);
	}

	return keep(name, out);
}

/** `apk add --allow-untrusted <file>...` and the rest (`update.uc:429,530`). */
export function apk(args) {
	let pattern = (type(args) == 'array' && args[0] == 'add') ? APK_ADD_WORD : WORD;
	return words('apk', 'apk', APK_VERB, args, pattern);
};

/** `<tool> -q -O <dest> <url>` (`update.uc:147`), the tool one of the four
 * `update.uc:133` looks for. Certificates are never skipped, and there is no
 * argument here with which to skip them. */
export function fetch(tool, url, dest) {
	if (tool != '/bin/uclient-fetch' && tool != '/usr/bin/uclient-fetch' &&
	    tool != '/usr/bin/wget' && tool != '/bin/wget')
		return refuse('fetch', 'not-allowed', sprintf('%J', tool) +
			' is not one of update.uc:133 four downloaders - /bin/uclient-fetch, ' +
			'/usr/bin/uclient-fetch, /usr/bin/wget or /bin/wget, and nothing else may be spawned to fetch');

	let bad = unshaped('fetch', url, URL, 'a url') ||
		unshaped('fetch', dest, PATH, 'a destination');

	if (bad !== null)
		return bad;

	// musl rejects repetition bounds above 255 at module load. Keep the same
	// 1024-byte payload limit as an explicit check, after the shape check.
	if (length(match(url, URL)[1]) > 1024)
		return refuse('fetch', 'bad-argument', 'a url has at most 1024 bytes after its scheme');

	return keep('fetch', [ tool, '-q', '-O', dest, url ]);
};

/** `usign -V -q -m <msg> -p <key> -x <sig>` (`signature.uc:89`). The path is
 * where OpenWrt's own package puts it
 * (`openwrt-src/package/system/usign/Makefile:36-39`); the removed `signature.uc:48`'s
 * `/bin/usign` fallback was a path no OpenWrt package creates. */
export function usignVerify(msg, key, sig) {
	for (let one in [ msg, key, sig ]) {
		let bad = unshaped('usignVerify', one, PATH,
			'a message, key or signature path');

		if (bad !== null)
			return bad;
	}

	return keep('usignVerify',
		[ '/usr/bin/usign', '-V', '-q', '-m', msg, '-p', key, '-x', sig ]);
};

/** `df -k <mount>` (`facts.uc:436`), which `api/apk.freeKb` reads (§4.19). */
export function df(mount) {
	let bad = unshaped('df', mount, MOUNT, 'a mount point');

	if (bad !== null)
		return bad;

	return keep('df', [ 'df', '-k', mount ]);
};

/** `nft list tables inet` (`facts.uc:439`), whose output says whether fw4 has
 * actually loaded a ruleset. */
export function nftTablesInet() {
	return keep('nftTablesInet', [ 'nft', 'list', 'tables', 'inet' ]);
};

/**
 * The one compound shell string `bm.agent.ctl.hardware.shellFacts()` runs
 * (T66, ported from `bm/facts.uc:511-515` unchanged): a `df` of the overlay,
 * a sentinel, then whether fw4 is on the path and whether its ruleset is
 * loaded, in one fork. No operand takes any argument of its own, so there is
 * nothing here to shape-check - the whole point of the builder is that this
 * exact string is the only one `bm.api.shell.capture()` will ever be handed
 * for it.
 */
export function capacityFacts() {
	return keep('capacityFacts', [ '/bin/sh', '-c',
		'df -k /overlay 2>/dev/null || df -k / 2>/dev/null; ' +
		'echo bm-df-end; ' +
		'command -v fw4 >/dev/null 2>&1 && echo fw4here; ' +
		'nft list tables inet 2>/dev/null | grep -qxE "[[:space:]]*table[[:space:]]+inet[[:space:]]+fw4[[:space:]]*" && echo fw4run' ]);
};

/**
 * `logread -l <lines> [-e <pattern>]` (§4.18). `/sbin/logread` is the
 * ALTERNATIVES name ubox installs under
 * (`openwrt-src/package/system/ubox/Makefile:50,70`); neither ubox's nor
 * BusyBox's C source is vendored here, so the `-l`/`-e` spelling is carried
 * from §4.18 unverified - which is the other half of why the pattern is an
 * allowlist rather than a string: a router that reads the options differently
 * must not be able to take this argv's tail as a file name.
 */
export function logTail(lines, pattern) {
	if (type(lines) != 'int' || lines < 1 || lines > 1000)
		return refuse('logTail', 'bad-argument',
			'a line count is an int 1..1000, and this one is ' + sprintf('%J', lines));

	// A null pattern is ABSENCE, not failure: "the whole tail" is a thing a
	// caller may ask for, so it is neither refused nor logged.
	if (pattern === null)
		return keep('logTail', [ '/sbin/logread', '-l', lines ]);

	let bad = unshaped('logTail', pattern, LOG_PATTERN, 'a pattern');

	if (bad !== null)
		return bad;

	return keep('logTail', [ '/sbin/logread', '-l', lines, '-e', pattern ]);
};

/** `id -u`, the fallback `api/board.uid` uses when the bus is silent (§4.17). */
export function idU() {
	return keep('idU', [ 'id', '-u' ]);
};

/** `apk list --installed <name>` (§4.19), whose answer is verified on the
 * router because apk 3.0.5 keeps a binary ADB database. */
export function apkListInstalled(name) {
	let bad = unshaped('apkListInstalled', name, WORD, 'a package name');

	if (bad !== null)
		return bad;

	return keep('apkListInstalled', [ 'apk', 'list', '--installed', name ]);
};

/** The apk architecture identifier used in compiled package metadata. */
export function apkArchitecture() {
	return keep('apkArchitecture', [ 'apk', '--print-arch' ]);
};

/** `/usr/sbin/bmctl <verb> ...` - `version --json` (`update.uc:295`),
 * `migrate` (`update.uc:451`), `info --json` and `stash <dir>` (§4.1). */
export function bmctl(args) {
	return words('bmctl', '/usr/sbin/bmctl', BMCTL_VERB, args);
};

/** `/usr/sbin/bmwan flush` - the restore fallback (`restore.uc:259`), which
 * reads the configuration and the router rather than asking a daemon that may
 * not be answering. */
export function bmwan(args) {
	return words('bmwan', '/usr/sbin/bmwan', BMWAN_VERB, args);
};

/**
 * `sh -c 'sleep <sec>; /etc/init.d/<service> restart'` - what
 * `packages/bm-agent/Makefile:290` runs in postinst, as an argv.
 *
 * The full argv, `/bin/sh` included, because that is what `system()` takes and
 * what `run()` refuses without. `api/procd.deferRestart` (T17) hands this to
 * `uloop.process`, whose `args` are argv[1..] - it builds argv[0] out of its
 * own `executable` parameter (`ucode-src/lib/uloop.c:1031-1034`) - so that
 * caller passes `argv[0]` as the executable and `slice(argv, 1)` as the
 * arguments. Handing the whole array to `process('/bin/sh', ...)` would exec
 * `/bin/sh /bin/sh -c ...`.
 */
export function deferredRestart(service, sec) {
	let bad = unshaped('deferredRestart', service, SERVICE, 'a service name');

	if (bad !== null)
		return bad;

	if (type(sec) != 'int' || sec < 1 || sec > 600)
		return refuse('deferredRestart', 'bad-argument',
			'a delay is an int 1..600 seconds, and this one is ' + sprintf('%J', sec));

	return keep('deferredRestart',
		[ '/bin/sh', '-c', 'sleep ' + sec + '; /etc/init.d/' + service + ' restart' ]);
};
