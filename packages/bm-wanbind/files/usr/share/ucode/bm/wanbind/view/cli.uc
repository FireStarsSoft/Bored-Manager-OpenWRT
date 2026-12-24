// `bmwan`'s whole command line, as a `view` function rather than a top-level
// script: `main(argv, io)` decodes options, builds the `ctx` every verb
// function reads, and dispatches to whichever of `cli_instance.uc`,
// `cli_bind.uc`, `cli_seats.uc` or `cli_rules.uc` owns the command.
//
// PORTED FROM `packages/bm-wanbind/files/usr/share/bm/bmwan.uc` (2.5.0, 2177
// lines, read in full). Every verb keeps its arguments, its text, its
// `--json` shape and its exit code; USAGE gains the `events` line and the two
// paragraphs T64 adds and nothing else changes in it. The parser, `flag`,
// `counted` and `opposites` are 2.5.0's, unchanged, widened for the new flags
// below.
//
// WHY THIS IS A FUNCTION AND NOT A SCRIPT ANY MORE. 2.5.0's `bmwan.uc` was
// top-level code that read the global `ARGV`, held eight parser variables at
// module scope, and called the bare `exit()` from twenty sites - which made it
// impossible to `import` (`export` is only legal in a file ucode is loading AS
// a module) and impossible to drive twice in one process. `main(argv, io)`
// NEVER calls `exit()`; it returns the code, so
// `packages/bm-wanbind/files/usr/share/bm/bmwan.uc` (now a small shim that
// wires the bus connection and the firewall runner in, then hands ARGV here)
// is the only place `exit()` runs, and `run()` below holds every parser
// variable as a LOCAL - a probe driving several argvs in this one process must
// never see one run's `--set` list survive into the next.
//
// EVERY VERB FUNCTION TAKES `ctx` AND IMPORTS NOTHING FROM THIS FILE. `ctx` is
// the whole of what `cli_instance.uc`, `cli_bind.uc`, `cli_seats.uc` and
// `cli_rules.uc` are allowed to know about the command line: `io`, the parsed
// positional `args`, `--json`, the flag readers, and the five things a write
// needs to reach the daemon and settle a guard (`ask`, `running`, `call`,
// `guard`, `settle`). Closing them here rather than exporting them keeps
// 2.5.0's rule that CLI parser state is never module-level (see above) true
// for the verb files too - a plain function reference costs nothing per call,
// and a shared module-level parser would cost everything a probe needs.
//
// A REFUSAL IS A RAISE, NOT A RETURN. `fail(message)` never comes back - it
// `die()`s a string tagged `bmwan-refusal:` - so a verb calling `ctx.fail(...)`
// has nothing to unwind afterwards, the way 2.5.0's own `fail()` never came
// back either (it called the bare `exit(1)`). `main()` is the only place that
// tag is read: `run()` below is not wrapped in its own try, because a verb
// three functions deep raising `ctx.fail(...)` has to unwind through every one
// of them, and a `try` anywhere between there and `main()` would have to know
// to re-raise it. Anything that is NOT that tag is a bug rather than a
// refusal, and `main()` re-raises it after deciding it is not one - a `bmwan`
// that swallowed a programming error into a quiet exit code would be a `bmwan`
// a probe's teeth could not catch.
//
// LAYERING. This is a `view`: every import below is `ctl`, or another `view`
// file in this same feature. `packages/docs/layers.md#table:edges` refuses
// `view -> api` outright, which is why the bus lives in `ctl/daemon.uc` and
// not here, and why the firewall runner and the raw `ubus.connect` are wired
// by the shim into `ctl/offline.uc` rather than into this file.

import { prefix } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';
import { agentAnswers, ask, confirm, running } from 'bm.wanbind.ctl.daemon';

import { check, instance, instances, stats, status } from 'bm.wanbind.view.cli_instance';
import { bind, bindings, unbind } from 'bm.wanbind.view.cli_bind';
import { events, list, pin, reassign, unassignOrRelease, waiting } from 'bm.wanbind.view.cli_seats';
import { flush, layout, reconcile, rules, settings, verify, wans } from 'bm.wanbind.view.cli_rules';

/** What every refusal `fail()` raises is tagged with, so `main()` can tell one
 * from a bug that raised on its own. */
const REFUSAL_PREFIX = 'bmwan-refusal:';

// Every flag that takes a value after it. An unknown one is refused rather
// than read as a positional argument, which is the whole reason this list
// exists: `bmwan bind 10.0.0.5 wan2 --wen-down fallback` reading the typo as
// an address would write a binding that holds when its WAN goes down, having
// been asked for the opposite, and say nothing about it.
//
// T64 ADDS `offset`, `filter`, `sort` (the paging trio every list verb reads
// through `ctx.paging()`) AND `guard-id` (the snapshot id a write joins rather
// than arms). `limit` was already here for `waiting`/`rules`; every other list
// verb now reads it too.
const VALUE_FLAGS = [
	'instance', 'id', 'name', 'lan', 'when-down', 'pref', 'table', 'source',
	'limit', 'carrier', 'clients-per-wan', 'range', 'pref-base',
	'catch-all-pref', 'catch-all-table', 'warn-uptime', 'error-grace',
	'release-grace', 'offset', 'filter', 'sort', 'guard-id'
];

// And every flag that is a statement rather than a value.
//
// T64 ADDS `guard` AND `no-guard` - the two spellings of "arm one" and "run
// without one" alongside `--guard-id ID`, which joins an already-armed guard
// and so takes a value instead (`VALUE_FLAGS` above).
const STATEMENT_FLAGS = [
	'off', 'on', 'sticky', 'no-sticky', 'remap', 'no-remap',
	'raise-dhcp-limits', 'check', 'guard', 'no-guard',

	// Both in 2.5.0's usage text and read by their verbs, and both refused by
	// 2.5.0's own parser as flags nothing declared - so `bmwan waiting
	// --reserved` and `bmwan rules --no-reasons` never once ran. Declared
	// since T64.
	'reserved', 'no-reasons'
];

const USAGE = 'usage: bmwan <command> [--json] [--instance NAME]\n' +
	'\n' +
	'  status          instances, how many are bound, how many are waiting\n' +
	'  instances       every instance in the file, what it binds, and how it is\n' +
	'  list            every client and the WAN it is on\n' +
	'  waiting [--reserved]\n' +
	'                  every client that has none, and why\n' +
	'  wans            every uplink, its table, its zone, and who is on it\n' +
	'  layout          what this router reads each interface as, and why\n' +
	'  rules [--limit N] [--offset N] [--no-reasons]\n' +
	'                  every ip rule on this router, whose it is, and why\n' +
	'  verify          the rules that should be on this router and are not\n' +
	'  stats           memory, events handled, and the last pass time\n' +
	'  check           read the configuration and say what is wrong with it\n' +
	'  settings [k=v]  the numbers the daemon works to; with none, read them\n' +
	'  reconcile       run a full pass now\n' +
	'  pin MAC WAN     put one client on one WAN\n' +
	'  reassign MAC    move it to a different WAN, whichever one is free\n' +
	'  unassign MAC    take it off and keep it off\n' +
	'  release MAC     let it back into the pool\n' +
	'  events INSTANCE   the last seat changes of one instance, newest first\n' +
	'\n' +
	'The lists - list, waiting, wans, layout, bindings, rules, events - take\n' +
	'--offset N, --limit N, --filter TEXT and --sort KEY (or -KEY for descending)\n' +
	'and then say which rows of how many they showed.\n' +
	'\n' +
	'The writes a guard can put back - bind, unbind, instance add, set and delete,\n' +
	'settings key=value - take --guard to arm one first, --guard-id ID to run under\n' +
	'one already armed, or --no-guard to run without one. An armed guard is\n' +
	'confirmed here once the router still answers.\n' +
	'\n' +
	'A pool of WANs and the clients the router hands them out to:\n' +
	'\n' +
	'  instance check NAME [flags]\n' +
	'                  what the daemon would make of it; writes nothing\n' +
	'  instance add NAME [flags]\n' +
	'                  check it, and write it if the check passes\n' +
	'  instance set NAME [flags]\n' +
	'                  the same, on one that is already there\n' +
	'  instance delete NAME\n' +
	'                  take its rules off, then remove its section\n' +
	'\n' +
	'  --lan NAME             the LAN whose clients it hands WANs to\n' +
	'  --carrier NAME         the device its WANs are carried on\n' +
	'  --clients-per-wan N    1 is one client to a WAN, N is how many may share\n' +
	'                         one, and 0 is no limit at all\n' +
	'  --range FROM-TO        only the addresses between those two, which is\n' +
	'                         what lets two instances share a LAN; `--range\n' +
	'                         none` puts it back to the whole of it\n' +
	'  --no-sticky            stop giving a client the WAN it had last time\n' +
	'  --no-remap             stop moving a client when its WAN goes down\n' +
	'  --sticky, --remap      the other halves of those two\n' +
	'  --pref-base N          the priority its client rules start at\n' +
	'  --catch-all-pref N     the priority its catch-all sits at\n' +
	'  --catch-all-table N    the table that catch-all points into\n' +
	'  --warn-uptime S        how long a WAN must be up before a client goes on\n' +
	'  --error-grace S        how long it may be down before they are moved off\n' +
	'  --release-grace S      how long a client keeps its WAN after its lease\n' +
	'  --raise-dhcp-limits    raise the dnsmasq lease ceilings to fit the LAN\n' +
	'  --name TEXT            what to call it on a screen\n' +
	'  --off, --on            switch it off, or back on\n' +
	'  --check                on `add` or `set`, the same as `check`: say what\n' +
	'                         the daemon makes of it and write nothing\n' +
	'\n' +
	'`instance set` changes what you give it and leaves everything else as the\n' +
	'section already has it. A number you never give is one the router picks and\n' +
	'writes into the section, and `instance check` says which numbers those would\n' +
	'be before anything is written at all.\n' +
	'\n' +
	'One address nailed to one WAN, written into the configuration:\n' +
	'\n' +
	'  bindings [--id NAME] [--source manual|NAME]\n' +
	'                  every binding, and what the router is doing about it;\n' +
	'                  --source manual is the ones written into the file, and\n' +
	'                  an instance\'s name is the seats it is holding\n' +
	'  bind ADDR WAN   bind one IPv4 address, or one MAC, to one WAN\n' +
	'  unbind NAME     take a binding\'s rules off, then remove its section\n' +
	'\n' +
	'  flush           remove every rule this package wrote (no service needed)\n' +
	'  help            this text\n' +
	'\n' +
	'`bind` takes an address or a MAC and the UCI name of a WAN - the section in\n' +
	'/etc/config/network, so wan2 and not eth3 - and then:\n' +
	'\n' +
	'  --id NAME          the section name, which is the binding\'s identity\n' +
	'                     everywhere; made up from the address when not given\n' +
	'  --name TEXT        what to call it on a screen\n' +
	'  --lan NAME         the LAN it sits behind; on a new binding, worked out\n' +
	'                     from the address or the MAC\'s lease when not given,\n' +
	'                     and on an existing one the stored LAN is kept\n' +
	'  --when-down WORD   hold, so it has no way out at all while its WAN is\n' +
	'                     down, or fallback, so it leaves over whatever the\n' +
	'                     router would have used. hold is the default\n' +
	'  --pref N           the ip rule priority to write it at; one is taken from\n' +
	'                     the direct band when this is not given\n' +
	'  --table N          the WAN\'s routing table; read from netifd when not given\n' +
	'  --check            say what the daemon makes of it and write nothing\n' +
	'  --off              write it, or switch an existing one, off\n' +
	'  --on               switch an existing binding back on\n' +
	'\n' +
	'`bind` on a name that is already in the file edits that binding, and every\n' +
	'field you do not give keeps what the section already has - the name, the LAN,\n' +
	'the when-down word, the priority and the table alike. Empty one of the words\n' +
	'with uci: `uci delete bm_wanbind.NAME.lan; uci commit bm_wanbind`.\n' +
	'\n' +
	'`bind` is not `pin`. pin moves a client around one instance\'s pool of WANs\n' +
	'for as long as the daemon remembers it; bind writes a section that survives\n' +
	'a reboot, the app being uninstalled, and this daemon being stopped.\n' +
	'\n' +
	'The rules belong to the daemon, and it takes them off itself: switching an\n' +
	'instance off, deleting it, or moving its priorities or its LAN flushes what\n' +
	'is there before anything new is written. `bmwan flush --instance NAME` is\n' +
	'for the other case - the daemon stopped, or a section somebody edited with\n' +
	'uci behind its back, which leaves rules at priorities nothing on the router\n' +
	'will admit to any more. `bmwan verify` is what says that has happened.\n' +
	'\n' +
	'That one reads the named instance\'s LAN from netifd first, because two\n' +
	'instances may share a LAN with different address ranges and only the subnet\n' +
	'tells one\'s client rules from the other\'s. With netifd not answering it\n' +
	'removes nothing rather than removing both. Plain `bmwan flush` asks nothing\n' +
	'of anybody and takes every rule this package wrote off, which is the\n' +
	'uninstall and works with the service already stopped.\n';

/** Every refusal on the way to a dispatch: 2.5.0's bare `exit(1)` after a
 * message, now a raise `main()` unwinds back to. Never returns. */
function fail(message) {
	die(REFUSAL_PREFIX + message);
}

/**
 * `ctx.call`: 2.5.0's `call()`, unchanged. Two roads, both `fail()`, and both
 * read the daemon the strict way - `running()` is the STRICT reading of
 * `present()` (`ctl/daemon.uc`'s own header), and telling somebody to restart
 * a service because ubusd merely timed out is worse than saying nothing.
 */
function call(method, args) {
	if (!running())
		fail('bm.wanbind is not answering. Is /etc/init.d/bm-wanbind running? `bmwan flush` works without it.');

	let result = ask(method, args);

	if (result === null) {
		fail('bm.wanbind gave no answer to ' + method +
			'. A daemon older than 2.4.0 does not have that call; `bmwan status` prints its version.');
	}

	return result;
}

/**
 * Parse `argv`, build `ctx`, and dispatch. Every parser variable below is a
 * local of this call - see the header's "why this is a function" paragraph -
 * so two argvs driven through `main()` in one process never see each other's
 * flags.
 */
function run(argv, io) {
	let args = [];
	let opts = {};
	let asJson = false;
	let expect = null;

	// 2.5.0's parser, unchanged apart from the flags it now knows about.
	for (let arg in argv) {
		if (expect) {
			opts[expect] = arg;
			expect = null;
			continue;
		}

		if (arg == '--json') {
			asJson = true;
			continue;
		}

		if (arg == '-i') {
			expect = 'instance';
			continue;
		}

		// Read as the command below rather than refused as a flag nothing
		// declares.
		if (arg == '-h' || arg == '--help') {
			push(args, 'help');
			continue;
		}

		let paired = match(arg, /^--([a-z][a-z-]*)=(.*)$/);
		if (paired) {
			// `--json=1` is not how it is written, but somebody who writes it
			// that way meant the flag rather than a typo.
			if (paired[1] == 'json') {
				asJson = true;
				continue;
			}

			// `--off=0` is somebody saying the opposite of what the flag means,
			// and the one thing that must not happen is reading it as the flag
			// and switching off what they were asking to leave alone.
			if (paired[1] in STATEMENT_FLAGS)
				fail('--' + paired[1] + ' is a word on its own and takes no value; write it or leave it out');

			if (!(paired[1] in VALUE_FLAGS))
				fail('there is no --' + paired[1] + ' flag; `bmwan help` lists them');

			opts[paired[1]] = paired[2];
			continue;
		}

		let named = match(arg, /^--([a-z][a-z-]*)$/);
		if (named) {
			if (named[1] in STATEMENT_FLAGS) {
				opts[named[1]] = '1';
				continue;
			}

			if (!(named[1] in VALUE_FLAGS))
				fail('there is no --' + named[1] + ' flag; `bmwan help` lists them');

			expect = named[1];
			continue;
		}

		push(args, arg);
	}

	if (expect)
		fail('--' + expect + ' was given nothing to be');

	/** A flag's value, or '' - so that "not given" reads the same everywhere. */
	function flag(name) {
		return (type(opts[name]) == 'string') ? opts[name] : '';
	}

	/*
	 * A flag that has to be a number if it is there at all; null when it is
	 * not.
	 *
	 * Null rather than zero because zero is an answer now: `--limit 0` is not
	 * the same request as no `--limit` at all once paging reads presence and
	 * absence as two different things (the paging legacy rule).
	 */
	function counted(name, what) {
		if (!exists(opts, name))
			return null;

		let value = flag(name);

		if (!match(value, /^[0-9]+$/))
			fail('--' + name + ' takes a number, which is ' + what);

		return int(value);
	}

	/** Two flags that say opposite things: true, false, or null for neither. */
	function opposites(yes, no) {
		if (exists(opts, yes) && exists(opts, no))
			fail('--' + yes + ' and --' + no + ' are opposites; give one of them or neither');

		if (exists(opts, yes))
			return true;
		if (exists(opts, no))
			return false;

		return null;
	}

	/** Whether a flag was typed at all, regardless of its value. */
	function has(name) {
		return exists(opts, name);
	}

	let command = length(args) ? args[0] : 'help';

	/** Whether `command` (as typed) is one of the writes a guard can arm - the
	 * closed list USAGE documents, read off `args`/`opts` rather than
	 * duplicated as a second table anywhere else. */
	function armingCommand() {
		if (command == 'bind')
			return !has('check');

		if (command == 'unbind')
			return true;

		if (command == 'instance' && length(args) > 1 &&
		    (args[1] == 'add' || args[1] == 'set' || args[1] == 'delete'))
			return !has('check');

		if (command == 'settings')
			return length(args) > 1;

		return false;
	}

	// Help first, whatever else was typed: asking what the flags mean is not
	// a write, and refusing it for carrying one would be refusing the question.
	if (command == 'help' || command == '-h' || command == '--help') {
		io.out(USAGE);

		return 0;
	}

	let guardCount = (has('guard') ? 1 : 0) + (has('guard-id') ? 1 : 0) + (has('no-guard') ? 1 : 0);

	if (guardCount > 1)
		fail('--guard, --guard-id and --no-guard are three different answers; give one of them or none');

	if (guardCount == 1 && !armingCommand()) {
		fail('--guard, --guard-id and --no-guard are for the writes that can arm a guard - ' +
			'bind, unbind, instance add, set and delete, and settings key=value; this command never arms one');
	}

	if (has('guard-id') && !length(trim(flag('guard-id'))))
		fail('--guard-id takes the snapshot id of the guard to join, which bmctl config status prints');

	/** `ctx.paging()`: only the paging flags actually typed, so an absent one
	 * stays absent - `bm.model.paging.normalize` reads presence and absence as
	 * two different requests, not as a value and its default (the paging
	 * legacy rule is the whole reason this matters). */
	function paging() {
		let out = {};

		let offset = counted('offset', 'how many rows to skip');
		if (offset !== null)
			out.offset = offset;

		let limit = counted('limit', 'how many rows to show at most');
		if (limit !== null)
			out.limit = limit;

		if (has('filter'))
			out.filter = flag('filter');

		if (has('sort'))
			out.sort = flag('sort');

		return out;
	}

	/** Whether any of the four paging flags was typed - what tells a list verb
	 * to print `printPage`'s footer at all. */
	function pagingTyped() {
		return has('offset') || has('limit') || has('filter') || has('sort');
	}

	/** `ctx.guard(payload)`: add `payload.guard` from whichever of the three
	 * flags was typed, or leave `payload` untouched when none was - which is
	 * the `off`/`auto` policy's own call to make (`bm.api.guard.policy()`),
	 * not this CLI's. */
	function guard(payload) {
		let out = (type(payload) == 'object') ? payload : {};

		if (has('no-guard'))
			out.guard = 'off';
		else if (has('guard-id'))
			out.guard = flag('guard-id');
		else if (has('guard'))
			out.guard = 'arm';

		return out;
	}

	/**
	 * `ctx.settle(result, road)`: read the `guard` a write's reply carries and
	 * say, once, whether it armed, joined, or needs confirming - then confirm
	 * it. `road` tells this which door to ask "does the router still answer"
	 * through: `'bus'` asks `bm.wanbind` itself (this call already went over
	 * it), `'offline'` asks `bm.agent` (`ctl/offline.uc`'s writes never touch
	 * `bm.wanbind` at all).
	 *
	 * Every line here is text-only (`!asJson`) except the two failures, which
	 * print regardless: a verb calling this after its own `--json` reply has
	 * already printed the shape a script reads, and a failed confirmation is
	 * news that shape does not carry.
	 */
	function settle(result, road) {
		if (type(result) != 'object' || result.ok !== true)
			return 0;

		let g = (type(result.guard) == 'object') ? result.guard : null;

		if (g == null || g.armed !== true) {
			if ((has('guard') || has('guard-id')) && !asJson &&
			    g != null && type(g.reason) == 'string' && length(g.reason))
				io.out('no guard was armed: ' + g.reason + '\n');

			return 0;
		}

		if (g.joined === true) {
			if (!asJson)
				io.out(sprintf('ran under guard %s, which is still armed - confirm it where it was armed\n', g.snapshot));

			return 0;
		}

		let until = (type(g.deadline) == 'int') ? sprintf('%ds left', g.deadline - time()) : 'until its deadline';

		if (!asJson)
			io.out(sprintf('guard %s armed, %s; confirming once the router still answers\n', g.snapshot, until));

		let answered = (road == 'offline') ? agentAnswers() : (ask('info', {}) !== null);

		if (!answered) {
			io.err(sprintf(
				'bmwan: the change was applied but not confirmed, so this router will put snapshot %s back: nothing answered afterwards\n',
				g.snapshot));

			return 1;
		}

		let confirmed = confirm();

		if (type(confirmed) != 'object' || confirmed.ok !== true) {
			let reason = (type(confirmed) == 'object' && type(confirmed.reason) == 'string' && length(confirmed.reason))
				? confirmed.reason
				: 'bm.agent did not answer';

			io.err(sprintf(
				'bmwan: the change was applied but not confirmed, so this router will put snapshot %s back: %s\n',
				g.snapshot, reason));

			return 1;
		}

		if (!asJson)
			io.out('confirmed: the change stands\n');

		return 0;
	}

	let ctx = {
		io: io,
		args: args,
		asJson: asJson,
		instance: flag('instance'),
		flag: flag,
		has: has,
		counted: counted,
		opposites: opposites,
		fail: fail,
		ask: ask,
		running: running,
		call: call,
		paging: paging,
		pagingTyped: pagingTyped,
		guard: guard,
		settle: settle
	};

	// `bm.wanbind.view.cli_instance`.
	if (command == 'status') return status(ctx);
	if (command == 'stats') return stats(ctx);
	if (command == 'instances') return instances(ctx);
	if (command == 'check') return check(ctx);
	if (command == 'instance') return instance(ctx);

	// `bm.wanbind.view.cli_bind`.
	if (command == 'bindings') return bindings(ctx);
	if (command == 'bind') return bind(ctx);
	if (command == 'unbind') return unbind(ctx);

	// `bm.wanbind.view.cli_seats`.
	if (command == 'list') return list(ctx);
	if (command == 'waiting') return waiting(ctx);
	if (command == 'pin') return pin(ctx);
	if (command == 'reassign') return reassign(ctx);
	if (command == 'unassign' || command == 'release') return unassignOrRelease(ctx);
	if (command == 'events') return events(ctx);

	// `bm.wanbind.view.cli_rules`.
	if (command == 'wans') return wans(ctx);
	if (command == 'rules') return rules(ctx);
	if (command == 'verify') return verify(ctx);
	if (command == 'layout') return layout(ctx);
	if (command == 'settings') return settings(ctx);
	if (command == 'reconcile') return reconcile(ctx);
	if (command == 'flush') return flush(ctx);

	io.err('bmwan: unknown command "' + command + '"\n\n');
	io.err(USAGE);

	return 1;
}

/**
 * The whole command line. Never calls `exit()` - see the header - and never
 * lets a refusal escape as anything but the sentence `fail()` gave it: a
 * caught message tagged `bmwan-refusal:` is `io.err`'d and answers 1, and
 * anything else is a bug this file did not expect and is re-raised rather than
 * swallowed into a quiet exit code.
 */
export function main(argv, io) {
	// Before anything the offline road (`ctl/offline.uc` and what it calls)
	// might log - `bm.lib.log`'s own header is why a shared tag matters.
	prefix('bm-wanbind');

	io = (type(io) == 'object') ? io : { out: print, err: warn };

	try {
		return run(argv, io);
	}
	catch (e) {
		let message = (type(e) == 'object' && type(e.message) == 'string') ? e.message : null;

		if (message != null && index(message, REFUSAL_PREFIX) == 0) {
			io.err('bmwan: ' + substr(message, length(REFUSAL_PREFIX)) + '\n');

			return 1;
		}

		die(e.message);
	}
};
