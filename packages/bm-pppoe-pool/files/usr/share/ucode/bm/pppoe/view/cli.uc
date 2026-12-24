// `bmpppoe`'s whole command line, as a `view` function rather than a top-level
// script: `main(argv, io)` decodes options, asks the running daemon, and hands
// the answer to `cli_print.uc`.
//
// PORTED FROM `packages/bm-pppoe-pool/files/usr/share/bm/bmpppoe.uc` (2.5.0,
// 409 lines, read in full). Every verb keeps its arguments, its text, its
// `--json` shape and its exit code; the printing moved to `cli_print.uc` so this
// file stays a list of commands.
//
// WHY THIS IS A FUNCTION AND NOT A SCRIPT ANY MORE. `bmpppoe.uc` was top-level
// code that read the global `ARGV` and called the bare `exit()` from twenty
// sites - the two things that made it impossible to `import`, since `export` is
// only legal in a file ucode is loading AS a module. `main(argv, io)` NEVER
// calls `exit()`; it returns the code, and the shim
// `packages/bm-pppoe-pool/files/usr/share/bm/bmpppoe.uc` is the only place
// `exit()` is called at all. The eight parser variables are LOCALS of `main`
// for the same reason: as module-level `let`s they would carry one run's
// `--set` list into the next, and a probe drives two argvs in one process.
//
// AND IT STILL GOES OVER THE BUS, WHICH IS THE ONE THING IT DOES NOT COPY FROM
// `bmctl`. `bm/agent/view/cli.uc` calls its controllers in-process because most
// of what it prints can be read off the disk. Nothing here can: every session
// table is in the daemon's own memory, filled by a netifd subscription only
// that process holds, so a CLI calling `ctl/sessions.rows()` itself would read
// an empty router and print "no members" on a machine carrying five hundred
// sessions. 2.5.0's header said so and it is still true. `view -> api` is a
// refused edge, so the bus is reached through `bm.pppoe.ctl.daemon`.
//
// NO NEW FLAGS. `sessions` and `carriers` gained `limit`/`filter`/`sort` on the
// WIRE at T50, for LuCI and the app; this CLI sends none of them and keeps
// 2.5.0's arguments exactly, which is what "old args untouched" asks for. A
// `bmpppoe list --limit` is a thing to add when somebody wants it, in a task
// that can also say what it prints.

import { prefix } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';
import { ask, running } from 'bm.pppoe.ctl.daemon';
import {
	asJson as printJson, printAction, printCarriers, printCheck, printCreate,
	printDelete, printList, printSet, printSettings, printStatus
} from 'bm.pppoe.view.cli_print';

const USAGE = 'usage: bmpppoe <command> [--json] [--pool ID]\n' +
	'\n' +
	'  status                 every pool: mode, members, states, throughput\n' +
	'  list [--all]           every member row (--pool ID to narrow)\n' +
	'  carriers               devices a pool could dial over\n' +
	'  stats                  memory, events handled, redials\n' +
	'  reconcile              read netifd and the counters now\n' +
	'  up SECTION...          bring named members up\n' +
	'  down SECTION...        take them down\n' +
	'  redial SECTION...      down then up\n' +
	'  enable SECTION...      clear the Disable mark and dial\n' +
	'  disable SECTION...     stop and keep stopped across reboots\n' +
	'  check ID --from F      validate a pool spec, write nothing\n' +
	'  create ID --from F     create a pool from a JSON spec file\n' +
	'  set ID --from F        apply a spec (--force past a binding refusal)\n' +
	'  delete ID [--force]    remove a pool and everything it wrote\n' +
	'  settings [--set k=v]   read or change the daemon settings\n' +
	'  help                   this text\n' +
	'\n' +
	'The spec file is JSON, in /tmp, and is deleted as it is read - write it\n' +
	'with `umask 077` and never pass a password as an argument to anything:\n' +
	'  { "mode": "multi", "prefix": "fpt", "carrier": "eth1",\n' +
	'    "username": "user@isp", "password": "...", "table_base": 10000,\n' +
	'    "members": [ { "vlan": 101 }, { "vlan": 102 } ] }\n' +
	'mode "single" carries the account per member instead:\n' +
	'  "members": [ { "vlan": 101, "user": "a@isp", "pass": "..." } ]\n' +
	'"carrier_mode": "direct" dials the carrier itself, untagged, and the\n' +
	'member numbers become slots: mac_mode auto gives every slot its own\n' +
	'macvlan and MAC, mac_mode inherit shares the carrier MAC and derives a\n' +
	'Host-Uniq per slot instead.\n' +
	'`check` consumes the file too: write it again before create or set.\n';

/** 2.5.0's `fail()`, which wrote to stderr and exited 1. It RETURNS 1 now, so
 * every one of its call sites is a `return fail(...)` - a missed `return` would
 * carry on with a reply nobody has. */
function fail(io, message) {
	io.err('bmpppoe: ' + message + '\n');

	return 1;
};

/**
 * One method of the running daemon, or `null` with the sentence already
 * printed.
 *
 * Two roads, both 2.5.0's. `running()` is the object being on the bus, and it
 * is deliberately the STRICT reading - `bm.api.ubus.has` answers null when the
 * bus itself would not say, and telling somebody to restart a service because
 * ubusd timed out is worse than saying nothing. `ask()` answering null is every
 * other way there is no reply to show.
 */
function call(io, method, args) {
	if (!running()) {
		fail(io, 'bm.pppoe is not answering. Is /etc/init.d/bm-pppoe running?');

		return null;
	}

	let result = ask(method, args);

	if (result === null) {
		fail(io, 'bm.pppoe gave no answer to ' + method);

		return null;
	}

	return result;
};

/**
 * `bmpppoe`'s whole dispatch: parse `argv`, ask the running daemon over the
 * bus for whichever verb was named, hand the answer to `cli_print.uc`. Never
 * calls `exit()` - `usr/share/bm/bmpppoe.uc` is the two-line shim that does,
 * which is what lets a probe drive this with a fake argv and a capturing
 * `io` instead of isolating a script with `loadfile()`.
 */
export function main(argv, io) {
	// Before anything else runs in this process - `bm.lib.log`'s own header
	// is why a shared tag matters if any line this process writes ever goes
	// through it.
	prefix('bm-pppoe');

	io = (type(io) == 'object') ? io : { out: print, err: warn };

	let args = [];
	let asJson = false;
	let pool = '';
	let from = '';
	let all = false;
	let force = false;
	let sets = [];
	let expect = null;

	// 2.5.0's parser, unchanged - including the two things a rewrite would
	// "fix": a dangling `--pool` at the end of the line is silently ignored
	// (`expect` is simply never consumed), and `--pool --json` takes the flag
	// as the value. `bmctl`'s parser has the identical shape; changing either
	// here would change what an existing script does.
	for (let arg in argv) {
		if (expect) {
			if (expect == 'pool')
				pool = arg;
			else if (expect == 'set')
				push(sets, arg);
			else
				from = arg;
			expect = null;
			continue;
		}

		if (arg == '--json')
			asJson = true;
		else if (arg == '--all')
			all = true;
		else if (arg == '--force')
			force = true;
		else if (arg == '--pool' || arg == '-p')
			expect = 'pool';
		else if (arg == '--from' || arg == '-f')
			expect = 'from';
		else if (arg == '--set')
			expect = 'set';
		else {
			let paired = match(arg, /^--(pool|from|set)=(.*)$/);
			if (paired && paired[1] == 'pool')
				pool = paired[2];
			else if (paired && paired[1] == 'set')
				push(sets, paired[2]);
			else if (paired)
				from = paired[2];
			else
				push(args, arg);
		}
	}

	let command = length(args) ? args[0] : 'help';

	if (command == 'help' || command == '-h' || command == '--help') {
		io.out(USAGE);

		return 0;
	}

	if (command == 'status') {
		let result = call(io, 'info', {});
		if (result === null)
			return 1;

		if (asJson) {
			printJson(io, result);

			return 0;
		}

		// The second call 2.5.0 makes, for the pass block. A daemon that
		// answered `info` and not `stats` prints the table without it, which is
		// what the printer's own type test already does.
		return printStatus(io, result, call(io, 'stats', {}));
	}

	if (command == 'list') {
		let result = call(io, 'sessions', { id: pool, scope: all ? 'all' : '' });
		if (result === null)
			return 1;

		if (asJson) {
			printJson(io, result);

			return 0;
		}

		return printList(io, result);
	}

	if (command == 'carriers') {
		let result = call(io, 'carriers', {});
		if (result === null)
			return 1;

		// `--json` prints and leaves with 0 even when the verb REFUSED, and
		// that asymmetry is 2.5.0's: the JSON road answers before the `ok` test
		// below it. Kept, because a script reading `$?` off this has been
		// getting 0 since 2.4.0.
		if (asJson) {
			printJson(io, result);

			return 0;
		}

		if (!result.ok)
			return fail(io, result.reason);

		return printCarriers(io, result);
	}

	if (command == 'stats') {
		let result = call(io, 'stats', {});
		if (result === null)
			return 1;

		// `%J` whether or not `--json` was asked for: this verb has never had
		// another shape.
		printJson(io, result);

		return 0;
	}

	if (command == 'reconcile') {
		let result = call(io, 'reconcile', {});
		if (result === null)
			return 1;

		if (asJson)
			printJson(io, result);
		else
			io.out(sprintf('read %d pool(s)\n', result.pools));

		return 0;
	}

	if (command in [ 'up', 'down', 'redial', 'enable', 'disable' ]) {
		let names = slice(args, 1);
		if (!length(names))
			return fail(io, command + ' which sections? try `bmpppoe list`');

		let result = call(io, 'action', { action: command, sections: names });
		if (result === null)
			return 1;

		if (asJson) {
			printJson(io, result);

			return result.ok ? 0 : 1;
		}

		return printAction(io, command, result);
	}

	if (command == 'check') {
		if (length(args) < 2)
			return fail(io, 'check what? `bmpppoe check fpt1 --from /tmp/spec.json`');

		if (!length(from))
			return fail(io, '--from FILE is required, and the file has to be in /tmp - see `bmpppoe help`');

		let result = call(io, 'pool_check', { id: args[1], source: from });
		if (result === null)
			return 1;

		if (asJson) {
			printJson(io, result);

			return result.ok ? 0 : 1;
		}

		return printCheck(io, result);
	}

	if (command == 'create') {
		if (length(args) < 2)
			return fail(io, 'name the pool: `bmpppoe create fpt1 --from /tmp/spec.json`');

		if (!length(from))
			return fail(io, '--from FILE is required, and the file has to be in /tmp - see `bmpppoe help`');

		let result = call(io, 'pool_create', { id: args[1], source: from });
		if (result === null)
			return 1;

		if (asJson) {
			printJson(io, result);

			return result.ok ? 0 : 1;
		}

		return printCreate(io, result);
	}

	if (command == 'set') {
		if (length(args) < 2)
			return fail(io, 'set which pool? try `bmpppoe status`');

		if (!length(from))
			return fail(io, '--from FILE is required, and the file has to be in /tmp - see `bmpppoe help`');

		let result = call(io, 'pool_set', { id: args[1], source: from, force: force });
		if (result === null)
			return 1;

		if (asJson) {
			printJson(io, result);

			return result.ok ? 0 : 1;
		}

		return printSet(io, result);
	}

	if (command == 'delete') {
		if (length(args) < 2)
			return fail(io, 'delete which pool? try `bmpppoe status`');

		let result = call(io, 'pool_delete', { id: args[1], force: force });
		if (result === null)
			return 1;

		if (asJson) {
			printJson(io, result);

			return result.ok ? 0 : 1;
		}

		return printDelete(io, result);
	}

	if (command == 'settings') {
		if (!length(sets)) {
			let current = call(io, 'settings_get', {});
			if (current === null)
				return 1;

			// `%J` on the bare road whether or not `--json` was asked for,
			// which is what this verb has always printed.
			printJson(io, current);

			return 0;
		}

		let change = {};
		for (let one in sets) {
			let pair = match(one, /^(enabled|counter_interval|redial_after|redial_batch)=([0-9]+)$/);
			if (!pair)
				return fail(io, '--set takes enabled=0|1, counter_interval=N, redial_after=N or redial_batch=N, not "' + one + '"');

			change[pair[1]] = int(pair[2]);
		}

		let result = call(io, 'settings_set', change);
		if (result === null)
			return 1;

		if (asJson) {
			printJson(io, result);

			return result.ok ? 0 : 1;
		}

		return printSettings(io, result);
	}

	io.err('bmpppoe: unknown command "' + command + '"\n\n');
	io.err(USAGE);

	return 1;
};
