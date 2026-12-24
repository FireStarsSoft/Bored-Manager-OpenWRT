// `bmctl config ...`: the snapshot, restore and guard commands.
//
// Kept out of `cli.uc` so that the CLI's entry point stays a list of commands
// rather than a wall of printing. Everything here formats; the deciding is in
// `bm.agent.ctl.snapshot`, `bm.agent.ctl.restore` and `bm.agent.ctl.guard`,
// which the ubus object calls too - so there is one implementation of
// "restore this snapshot" and not a console one and an app one that disagree
// about what happened.
//
// It prints for a person by default and `--json` for a program. The two carry
// the same facts; the text form only chooses which of them are worth a line.
//
// PORTED FROM `packages/bm-agent/files/usr/share/ucode/bm/cliconfig.uc`
// (2.5.0, 300 lines, read in full). The only changes: the three imports move
// from the top-level `bm.snapshot`/`bm.restore`/`bm.guard` shims onto the
// `bm.agent.ctl.*` controllers directly - this is itself a `view` file and may
// not import a legacy shim it does not need to - and every `printf`/`print`/
// `warn` becomes `io.out`/`io.err` so a probe can capture what this prints
// without a real terminal. `opts.io` carries that pair down from `cli.uc`;
// when this file is driven on its own (a probe, or a future caller that has
// not been told about `io`), it falls back to the real builtins, which is
// what makes `run(args, opts)` safe to call exactly as `bmctl.uc` always did.
// Every command's arguments, text, `--json` shape and exit code are otherwise
// unchanged.

import { BASELINE, list, meta, remove, take } from 'bm.agent.ctl.snapshot';
import { diff, restore } from 'bm.agent.ctl.restore';
import { arm, cancel, confirm, expire, forget, status } from 'bm.agent.ctl.guard';

/**
 * `bmctl config help`'s text, and the second half of what `bmctl` itself
 * prints for an unrecognised top-level command (`bm/agent/view/cli.uc:343-345`,
 * imported there as `CONFIG_USAGE`). One line per command `run()` below
 * switches on, in the same order.
 */
export const USAGE = 'usage: bmctl config <command> [--json]\n' +
	'\n' +
	'  list                    every snapshot, newest first\n' +
	'  show <id>               what one snapshot holds\n' +
	'  diff <id>               what restoring it would change\n' +
	'  restore <id> [-n]       put it back    (-n / --dry-run: say, do nothing)\n' +
	'  snapshot [reason]       take one now\n' +
	'  delete <id>             remove one (never the baseline)\n' +
	'\n' +
	'  guard [--timeout N]     snapshot, then start a countdown\n' +
	'  confirm                 keep the change; stop the countdown\n' +
	'  cancel                  put it back now, without waiting\n' +
	'  forget                  drop the countdown without restoring anything\n' +
	'  status                  is a guard armed, and how long is left\n';

// `1690000000` as something a person can read without doing arithmetic. Not a
// locale-aware date: this runs on a router whose clock may not have been set
// since it booted, and an elapsed time is honest about that in a way a
// confidently wrong timestamp is not.
function ago(at) {
	if (type(at) != 'int' || at <= 0)
		return 'unknown';

	let delta = time() - at;

	if (delta < 0)
		return 'in the future (check the router clock)';
	if (delta < 90)
		return sprintf('%ds ago', delta);
	if (delta < 5400)
		return sprintf('%dm ago', delta / 60);
	if (delta < 172800)
		return sprintf('%dh ago', delta / 3600);

	return sprintf('%dd ago', delta / 86400);
}

function kb(bytes) {
	return sprintf('%d KB', (bytes + 1023) / 1024);
}

function need(args, what, io) {
	if (length(args) < 2 || !length(trim(args[1]))) {
		io.err(sprintf('bmctl config: %s\n', what));

		return null;
	}

	return args[1];
}

function report(result, asJson, line, io) {
	if (asJson) {
		io.out(sprintf('%J\n', result));

		return result.ok ? 0 : 1;
	}

	if (!result.ok) {
		io.out(sprintf('%s\n', result.reason));

		return 1;
	}

	if (line)
		io.out(sprintf('%s\n', line));

	return 0;
}

/**
 * `bmctl config <command>`'s whole dispatch: one `if` per line of `USAGE`
 * above, in the same order. This is what `cli.uc` calls for every `config`
 * invocation (`bm/agent/view/cli.uc:338-340`, imported as `configCommand`),
 * and it is the ONLY place these six verbs are wired to a terminal - the
 * ubus object reaches the same `bm.agent.ctl.snapshot`/`restore`/`guard`
 * controllers directly, through its own table, so a console user and an app
 * user are two doors onto one decision, never two decisions that can drift.
 * `expire` is dispatched here too but kept out of `USAGE`: it is
 * `/usr/share/bm/guard-timer.sh`'s own protocol with this binary, not a
 * command a person types, and its exit CODE is the whole of what it answers.
 */
export function run(args, opts) {
	let io = (type(opts.io) == 'object') ? opts.io : { out: print, err: warn };
	let command = length(args) ? args[0] : 'help';
	let asJson = opts.json === true;

	if (command == 'help') {
		io.out(USAGE);

		return 0;
	}

	if (command == 'list') {
		let entries = list();

		if (asJson) {
			io.out(sprintf('%J\n', entries));

			return 0;
		}

		if (!length(entries)) {
			io.out('no snapshots yet - one is taken automatically before anything is written\n');

			return 0;
		}

		io.out(sprintf('%-24s %-14s %-9s %s\n', 'ID', 'TAKEN', 'SIZE', 'REASON'));
		for (let entry in entries) {
			io.out(sprintf('%-24s %-14s %-9s %s%s\n',
				entry.id, ago(entry.at), kb(entry.size), entry.reason,
				entry.baseline ? '  [baseline, never pruned]' : ''));
		}

		return 0;
	}

	if (command == 'show') {
		let id = need(args, 'show which snapshot? try `bmctl config list`', io);
		if (!id)
			return 1;

		let entry = meta(id);
		if (!entry) {
			io.out(sprintf('no snapshot called %s\n', id));

			return 1;
		}

		if (asJson) {
			io.out(sprintf('%J\n', entry));

			return 0;
		}

		io.out(sprintf('id        %s%s\n', entry.id, (entry.id == BASELINE) ? '  [baseline]' : ''));
		io.out(sprintf('taken     %s\n', ago(entry.at)));
		io.out(sprintf('reason    %s\n', entry.reason));
		io.out(sprintf('release   %s (schema %d)\n', entry.release, entry.schema));
		io.out(sprintf('packages  %s\n', join(', ', entry.packages)));

		return 0;
	}

	if (command == 'diff') {
		let id = need(args, 'diff which snapshot? try `bmctl config list`', io);
		if (!id)
			return 1;

		let result = diff(id);

		if (asJson) {
			io.out(sprintf('%J\n', result));

			return result.ok ? 0 : 1;
		}

		if (!result.ok) {
			io.out(sprintf('%s\n', result.reason));

			return 1;
		}

		if (!result.changes) {
			io.out(sprintf('nothing has changed since %s was taken\n', id));

			return 0;
		}

		io.out(sprintf('%d line(s) differ from %s (%s)\n\n', result.changes, id, ago(result.at)));
		for (let one in result.packages) {
			io.out(sprintf('%s\n', one.package));
			// `+` is what restoring would put back and `-` is what it would take
			// away, which is the opposite of a diff read against the snapshot -
			// so both are spelled out rather than left to a convention.
			for (let line in one.restores)
				io.out(sprintf('  + %s\n', line));
			for (let line in one.discards)
				io.out(sprintf('  - %s\n', line));
			io.out('\n');
		}

		io.out('+ restoring puts back    - restoring takes away\n');

		return 0;
	}

	if (command == 'restore') {
		let id = need(args, 'restore which snapshot? try `bmctl config list`', io);
		if (!id)
			return 1;

		let result = restore(id, { dryRun: opts.dryRun === true });

		if (asJson) {
			io.out(sprintf('%J\n', result));

			return result.ok ? 0 : 1;
		}

		if (!result.ok) {
			io.out(sprintf('%s\n', result.reason));

			return 1;
		}

		if (result.dryRun) {
			io.out(sprintf('would restore %s: %d line(s) change. Run `bmctl config diff %s` to read them.\n',
				id, result.changes, id));

			return 0;
		}

		io.out(sprintf('restored %s: %s\n', id, join(', ', result.restored)));
		for (let one in result.reloaded)
			io.out(sprintf('  %-10s %s\n', one.service, one.ok ? 'reloaded' : 'reload FAILED'));

		return 0;
	}

	if (command == 'snapshot') {
		let reason = (length(args) > 1) ? args[1] : 'manual';
		let result = take(reason);

		return report(result, asJson, result.ok ? sprintf('snapshot %s', result.id) : null, io);
	}

	if (command == 'delete') {
		let id = need(args, 'delete which snapshot? try `bmctl config list`', io);
		if (!id)
			return 1;

		let result = remove(id);

		return report(result, asJson, sprintf('deleted %s', id), io);
	}

	if (command == 'guard') {
		let result = arm({ timeout: opts.timeout, reason: opts.reason });

		if (asJson) {
			io.out(sprintf('%J\n', result));

			return result.ok ? 0 : 1;
		}

		if (!result.ok) {
			io.out(sprintf('%s\n', result.reason));

			return 1;
		}

		io.out(sprintf('guard armed for %ds against snapshot %s.\n', result.timeout, result.snapshot));
		io.out('Run `bmctl config confirm` once you can still reach this router.\n');
		io.out('If nobody does, it restores that snapshot and reloads the network.\n');

		return 0;
	}

	if (command == 'confirm') {
		let result = confirm();

		return report(result, asJson, 'guard confirmed; the change stands', io);
	}

	if (command == 'cancel') {
		let result = cancel();

		return report(result, asJson, result.ok ? sprintf('restored %s', result.snapshot) : null, io);
	}

	// Neither confirm nor cancel: the countdown simply stops mattering. What
	// `prerm` needs when the packages are being removed - there is about to be
	// nothing left to expire the guard, and firing it on the way out would
	// reload somebody's network as a parting gift. The snapshot stays.
	if (command == 'forget') {
		let state = status();
		let result = forget();

		return report(result, asJson,
			state.armed
				? sprintf('guard on %s dropped; the snapshot is still there', state.snapshot)
				: 'no guard was armed',
			io);
	}

	if (command == 'status') {
		let state = status();

		if (asJson) {
			io.out(sprintf('%J\n', state));

			return 0;
		}

		if (!state.armed) {
			io.out('no guard is armed\n');

			return 0;
		}

		if (state.remaining <= 0)
			io.out(sprintf('guard on %s is overdue - it is restoring now\n', state.snapshot));
		else
			io.out(sprintf('guard on %s: %ds left (%s)\n', state.snapshot, state.remaining, state.reason));

		return 0;
	}

	// What `/usr/share/bm/guard-timer.sh` calls. Not in USAGE: it is a protocol
	// between two files in this package, and its exit code is the whole answer.
	if (command == 'expire') {
		let result = expire();

		if (asJson)
			io.out(sprintf('%J\n', result));

		return result.code;
	}

	io.err(sprintf('bmctl config: unknown command "%s"\n\n', command));
	io.err(USAGE);

	return 1;
};
