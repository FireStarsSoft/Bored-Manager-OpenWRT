// Every printed line `bmctl` produces, kept apart from `cli.uc`'s dispatch so
// that file stays a list of commands and this one stays a list of formats.
//
// PRINT HELPERS ONLY, NO DISPATCH (`packages/docs/layers.md#table:view-ceilings`'s split).
// Every function here takes the controller's own answer, an `asJson` flag and
// an `io` - `{out(text), err(text)}` - and writes through `io` only, never
// through the bare `print`/`warn` builtins: that is what lets
// `packages/ci/probes/cli/bmctl.uc` capture what a real terminal would have
// seen without spawning one. Most functions also RETURN the exit code, the
// same pairing `bm/cliconfig.uc`'s `report()` used, because the exit code is
// as much a fact about the reply as the text is and a caller should not have
// to re-derive it from the object a second time. `jsonExit` is the one line
// every `--json` road shares - print the whole answer, exit on its verdict -
// factored out because every verb below takes it.
//
// PORTED FROM `packages/bm-agent/files/usr/share/bm/bmctl.uc` (2.5.0, read in
// full before this file was written). Every 2.5.0 verb's text is reproduced
// to the same effect where the verb itself is unchanged; the ones from
// `printContract` on are new at T42 and have no 2.5.0 wording to match.
//
// ONE DEFECT FOUND ON THE WAY IN, FIXED HERE: 2.5.0's `capacity` branch calls
// `text(found.stability.level)` with no `text` ever imported into
// `bmctl.uc` - `bm.lib.uci_values.text` is imported here instead, which is
// what that line always needed. Every router where `capacity` answered
// `ok:true` in text mode (the common case) hit "access to undeclared
// variable: text" and crashed instead of printing a report; this import is
// the whole of the fix.

import { CONFIG_SCHEMA, RELEASE, API_VERSION } from 'bm.version';
import { text } from 'bm.lib.uci_values';
import { printSupport } from 'bm.agent.view.cli_support';
import { printNative } from 'bm.agent.view.cli_native';

/** The whole answer as one `%J` line, then the exit code the caller already
 * worked out for it. */
function jsonExit(value, code, io) {
	io.out(sprintf('%J\n', value));

	return code;
}

/** The plain `{ok:false, reason}` road every verb below takes the same way:
 * print the sentence, exit 1. */
function refusalExit(result, io) {
	io.out(sprintf('%s\n', result.reason));

	return 1;
}

/** The same road for the two verbs (`check-update`, `update`) whose refusal
 * may also carry a `hint` line. */
function refusalWithHintExit(result, io) {
	io.out(sprintf('%s\n', result.reason));

	if (result.hint)
		io.out(sprintf('%s\n', result.hint));

	return 1;
}

/** `bmctl version [--json]`. */
export function printVersion(asJson, io) {
	if (asJson)
		return jsonExit({ release: RELEASE, apiVersion: API_VERSION }, 0, io);

	io.out(sprintf('bm-agent %s (module API %d)\n', RELEASE, API_VERSION));

	return 0;
};

/** `bmctl info` / `bmctl stats`: an object's own keys, aligned, or `%J`. */
export function emitFields(value, asJson, io) {
	if (asJson) {
		io.out(sprintf('%J\n', value));

		return;
	}

	for (let key in value) {
		let item = value[key];
		let one = (type(item) == 'array' || type(item) == 'object') ? sprintf('%J', item) : sprintf('%s', item);

		io.out(sprintf('%-12s %s\n', key, one));
	}
};

/** `bmctl schema`. */
export function printSchema(compat, asJson, io) {
	let value = { build: CONFIG_SCHEMA, data: compat.fresh ? null : compat.schema, fresh: compat.fresh === true, ok: compat.ok };

	if (compat.reason)
		value.reason = compat.reason;

	if (asJson)
		return jsonExit(value, compat.ok ? 0 : 1, io);

	if (compat.fresh)
		io.out(sprintf('schema %d; nothing has been written on this router yet\n', CONFIG_SCHEMA));
	else if (!compat.ok) {
		io.out(sprintf('schema %d on disk, this build understands %d\n', compat.schema, CONFIG_SCHEMA));
		io.out(sprintf('%s\n', compat.reason));
	}
	else if (compat.pending > 0)
		io.out(sprintf('schema %d on disk, %d ahead in this build - run `bmctl migrate`\n', compat.schema, compat.pending));
	else
		io.out(sprintf('schema %d, up to date\n', CONFIG_SCHEMA));

	return compat.ok ? 0 : 1;
};

/** `bmctl migrate --dry-run`. */
export function printMigratePlan(intent, asJson, io) {
	if (asJson)
		return jsonExit(intent, intent.ok ? 0 : 1, io);

	if (!intent.ok)
		return refusalExit(intent, io);

	if (!length(intent.steps)) {
		io.out(sprintf('nothing to do: schema %d\n', intent.to));

		return 0;
	}

	io.out(sprintf('%d step(s), schema %d -> %d:\n', length(intent.steps), intent.from, intent.to));

	for (let step in intent.steps)
		io.out(sprintf('  %-28s %d -> %d  %s\n', step.file, step.from, step.to, step.describe));

	return 0;
};

/** `bmctl migrate`. */
export function printMigrateResult(result, asJson, io) {
	if (asJson)
		return jsonExit(result, result.ok ? 0 : 1, io);

	if (!result.ok) {
		io.out(sprintf('%s\n', result.reason));
		io.out(sprintf('%d step(s) applied before it stopped; the stamp is at the last one that finished\n', length(result.applied)));

		return 1;
	}

	if (!length(result.applied))
		io.out(sprintf('nothing to do: schema %d\n', result.to));
	else
		io.out(sprintf('schema %d -> %d, %d step(s)\n', result.from, result.to, length(result.applied)));

	return 0;
};

/** `bmctl check-update`. */
export function printCheckUpdate(found, asJson, io) {
	if (asJson)
		return jsonExit(found, found.ok ? 0 : 1, io);

	if (!found.ok)
		return refusalWithHintExit(found, io);

	io.out(sprintf('installed  %s\n', found.current));
	io.out(sprintf('published  %s\n', found.latest));
	io.out(sprintf('signed by  %s\n', found.key));

	if (found.newer === true)
		io.out('\nAn update is available. `bmctl update` takes it.\n');
	else if (found.newer === null)
		io.out('\nThose two versions cannot be compared, so this router will not act on it.\n');
	else
		io.out('\nNothing to do.\n');

	if (length(found.notes))
		io.out(sprintf('\n%s\n', found.notes));

	return 0;
};

/** `bmctl update`. */
export function printUpdateApply(result, asJson, io) {
	if (asJson)
		return jsonExit(result, result.ok ? 0 : 1, io);

	if (!result.ok)
		return refusalWithHintExit(result, io);

	if (result.dryRun) {
		io.out(sprintf('would update %s -> %s: %s\n', result.current, result.latest, join(', ', result.packages)));

		return 0;
	}

	io.out(sprintf('updated %s -> %s: %s\n', result.from, result.to, join(', ', result.packages)));

	if (!result.migrated)
		io.out('the migration did not finish - run `bmctl schema` to see why\n');

	if (result.guard) {
		io.out(sprintf('\nA guard is armed for %ds. Run `bmctl config confirm` to keep this,\n', result.guard.timeout));
		io.out(sprintf('or leave it and the router restores snapshot %s on its own.\n', result.guard.snapshot));
	}

	return 0;
};

/** `bmctl rollback`. */
export function printRollback(result, asJson, io) {
	if (asJson)
		return jsonExit(result, result.ok ? 0 : 1, io);

	if (!result.ok)
		return refusalExit(result, io);

	io.out(sprintf('rolled back to %s\n', join(', ', result.packages)));

	if (result.guard)
		io.out(sprintf('\nA guard is armed for %ds. Run `bmctl config confirm` to keep this.\n', result.guard.timeout));

	return 0;
};

/** `bmctl requirements`. */
export function printRequirements(found, asJson, io) {
	if (asJson)
		return jsonExit(found, 0, io);

	if (!found.asked) {
		io.out('the shell could not be asked, so nothing here is known\n');

		return 1;
	}

	for (let entry in found.rows) {
		let mark = entry.ok == null ? '?' : (entry.ok ? 'ok' : '!!');

		io.out(sprintf('%-3s %-32s %s\n', mark, entry.label, entry.detail));

		if (entry.ok == false && entry.group)
			io.out(sprintf('    fix: bmctl install-group %s\n', entry.group));
	}

	return 0;
};

/** `bmctl install-group`. */
export function printInstallGroup(result, asJson, io) {
	if (asJson)
		return jsonExit(result, result.ok ? 0 : 1, io);

	if (!result.ok)
		return refusalExit(result, io);

	if (result.dryRun) {
		io.out(sprintf('would install: %s\n', join(', ', result.packages)));

		return 0;
	}

	io.out(sprintf('installed %s\n', join(', ', result.packages)));
	io.out('run `bmctl requirements` to see what changed\n');

	return 0;
};

/** Observed counts shared by tuning and capacity; null is never an empty set. */
function sayInt(value) { return (value == null) ? 'unknown' : sprintf('%d', value); }

/** `bmctl tune`, bare (read the current state and the advice). Always exit 0:
 * this is a read, and there is nothing here to fail on. */
export function printTuneBare(state, carrying, advice, asJson, io) {
	if (asJson)
		return jsonExit(state, 0, io);

	for (let key in sort(keys(state.values))) {
		let value = state.values[key];

		io.out(sprintf('%-18s %s\n', key, value == null ? 'unknown' : sprintf('%s', value)));
	}

	io.out(sprintf('\npersisted in %s: %J\n', state.file, state.persisted));
	io.out(sprintf('\nfor %s client(s) and %s session(s) on this router:\n', sayInt(carrying.clients), sayInt(carrying.sessions)));
	if (carrying.clients === null || carrying.sessions === null)
		io.out('Load is incomplete; recommendations use known counts and the existing minimums.\n');
	io.out(sprintf('%-18s %d\n', 'conntrack_max', advice.conntrack_max));
	io.out(sprintf('%-18s %d\n', 'gc_thresh1', advice.gc_thresh1));
	io.out(sprintf('%-18s %d\n', 'gc_thresh2', advice.gc_thresh2));
	io.out(sprintf('%-18s %d\n', 'gc_thresh3', advice.gc_thresh3));

	if (advice.mem_capped) {
		io.out('\nconntrack_max is held down by this router-s memory: a full table at 320 bytes\n');
		io.out('an entry would be an eighth of its RAM.\n');
	}

	io.out(sprintf('\napply them with `bmctl tune conntrack_max=%d gc_thresh1=%d gc_thresh2=%d gc_thresh3=%d`\n',
		advice.conntrack_max, advice.gc_thresh1, advice.gc_thresh2, advice.gc_thresh3));

	return 0;
};

/** `bmctl tune key=value ...`. */
export function printTuneApply(result, asJson, io) {
	if (asJson)
		return jsonExit(result, result.ok ? 0 : 1, io);

	if (!result.ok)
		return refusalExit(result, io);

	io.out(sprintf('applied %J\n', result.applied));

	if (result.persisted)
		io.out(sprintf('persisted in %s, replayed at every boot\n', result.file));

	if (result.flowOffload != null) {
		io.out(sprintf('flow offload %s%s\n', result.flowOffload ? 'on' : 'off',
			result.reloaded ? ', firewall reloaded' : ' - reload the firewall to apply it'));
	}

	return 0;
};

/** Format capacity memory readings without inventing a measured zero. */
function sayMb(kb) { return (type(kb) != 'int') ? 'unknown' : sprintf('%d MB', kb / 1024); }

/** One requirement/issue row's severity mark. */
function capacityMark(level) {
	if (level == 'error') return '!!';
	if (level == 'warning') return '! ';
	if (level == 'pass') return 'ok';
	return '--';
}

/** One row's `fix` line, when it has one. */
function printCapacityFix(fix, io) {
	if (fix == null)
		return;

	if (fix.kind == 'tune_set') {
		let pairs = '';

		for (let key in sort(keys(fix.args))) {
			let value = fix.args[key];

			pairs += sprintf(' %s=%s', key, type(value) == 'bool' ? (value ? '1' : '0') : sprintf('%d', value));
		}

		io.out(sprintf('     fix: bmctl tune%s\n', pairs));
	}
	else if (fix.kind == 'wanbind_reconcile')
		io.out('     fix: bmwan reconcile\n');
	else if (fix.kind == 'wanbind_settings_set') {
		io.out((fix.args != null && fix.args.wan_table_base != null)
			? sprintf('     fix: bmwan settings wan_table_base=%d\n', int(fix.args.wan_table_base))
			: '     fix: bmwan settings lan_local=1\n');
	}
	else if (fix.kind == 'wanbind_instance_set')
		io.out(sprintf('     fix: bmwan instance set %s --raise-dhcp-limits\n', fix.args.id));
	else if (fix.kind == 'pool_reconcile')
		io.out('     fix: bmpppoe reconcile\n');
};

/** The `hardware`/`software`/`load` blocks of `bmctl capacity`'s text report,
 * split out of `printCapacity` only to keep any one function's body short -
 * the three are read top to bottom and never called from anywhere else. */
function printCapacityHardware(hw, io) {
	io.out('hardware\n');
	io.out(sprintf('  %-16s %s\n', 'board', length(hw.board) ? hw.board : 'unknown'));
	io.out(sprintf('  %-16s %s x %s (%s, %s)\n', 'cpu', sayInt(hw.cpus), length(hw.cpuModel) ? hw.cpuModel : 'unknown model', length(hw.arch) ? hw.arch : 'unknown arch', length(hw.target) ? hw.target : 'unknown target'));
	io.out(sprintf('  %-16s %s total, %s available%s\n', 'memory', sayMb(hw.memTotalKb), sayMb(hw.memAvailableKb), hw.memAvailableEstimated ? ' (estimated)' : ''));
	io.out(sprintf('  %-16s %s free of %s on %s\n', 'flash', sayMb(hw.flashFreeKb), sayMb(hw.flashTotalKb), length(hw.flashMount) ? hw.flashMount : 'unknown'));
	io.out(sprintf('  %-16s %s\n', 'ports', hw.nicsKnown ? sprintf('%d', hw.nicCount) : 'unknown'));
	io.out(sprintf('  %-16s %s, load %.2f %.2f %.2f\n', 'kernel', length(hw.kernel) ? hw.kernel : 'unknown', hw.load1, hw.load5, hw.load15));
}

function printCapacitySoftware(sw, io) {
	io.out('\nsoftware\n');
	io.out(sprintf('  %-16s OpenWrt %s\n', 'release', length(sw.release) ? sw.release : 'unknown'));
	io.out(sprintf('  %-16s agent %s, wanbind %s, pppoe %s, luci %s\n', 'packages', sw.packages.agent,
		sw.packages.wanbind == null ? 'not installed' : sw.packages.wanbind,
		sw.packages.pppoe == null ? 'not installed' : sw.packages.pppoe,
		sw.packages.luci == null ? 'not installed' : sw.packages.luci));
	io.out(sprintf('  %-16s %s, offload %s (kernel %s, hardware %s)\n', 'firewall', sw.fw4 === true ? 'fw4 present' : 'fw4 missing',
		sw.flowOffload == null ? 'unknown' : (sw.flowOffload ? 'on' : 'off'),
		sw.flowOffloadKernel == null ? 'unknown' : (sw.flowOffloadKernel ? 'has it' : 'has no module'), sw.hwOffload.capable));
	io.out(sprintf('  %-16s conntrack %s of %s, gc_thresh3 %s, dhcp leases %s%s\n', 'limits', sayInt(sw.conntrackCount),
		sayInt(sw.conntrackMax), sayInt(sw.gcThresh3), sayInt(sw.leaseMax), sw.leaseMaxDefault ? ' (default)' : ''));
}

function printCapacityLoad(load, io) {
	io.out('\nload\n');
	io.out(sprintf('  %-16s %d session(s) in %d pool(s), %d binding(s), %d instance(s)\n', 'configured',
		load.configured.members, length(load.configured.pools), load.configured.bindings, load.configured.instances));
	io.out(sprintf('  %-16s %s\n', 'pppoe', load.answered.pppoe ? sprintf('%d session(s) up', load.live.sessionsUp) : 'bm-pppoe-pool is not answering'));
	io.out(sprintf('  %-16s %s\n', 'wanbind', load.answered.wanbind
		? sprintf('%d bound, %d lease(s), %s ip rule(s)', load.live.bound, load.live.leases, sayInt(load.live.ipRules))
		: 'bm-wanbind is not answering'));
}

/** `bmctl capacity`. Exit 1 where the answer is unstable, unknown, or was not
 * read at all - the one verb whose exit code a monitor is meant to watch. */
export function printCapacity(found, asJson, io) {
	let verdict = (type(found.stability) == 'object') ? text(found.stability.level) : '';
	let bad = (!found.ok || verdict == 'unstable' || verdict == 'unknown');

	if (asJson)
		return jsonExit(found, bad ? 1 : 0, io);

	if (!found.ok)
		return refusalExit(found, io);

	printCapacityHardware(found.hardware, io);
	printCapacitySoftware(found.software, io);
	printCapacityLoad(found.load, io);
	printSupport(found.support, io);
	printNative(found.software?.native, io);

	let need = found.needed;
	let cap = found.ceiling;

	io.out(sprintf('\nneeds %s of memory, %d core(s), %s of flash, conntrack %d, gc_thresh3 %d, %d lease(s)\n',
		sayMb(need.memKb), need.cpus, sayMb(need.flashKb), need.conntrackMax, need.gcThresh3, need.leaseMax));
	io.out(sprintf('ceiling ~%s session(s)%s and ~%s binding(s)%s at this hardware and these\n', sayInt(cap.sessions),
		length(cap.limitedBy.sessions) ? sprintf(' (limited by %s)', cap.limitedBy.sessions) : '', sayInt(cap.bindings),
		length(cap.limitedBy.bindings) ? sprintf(' (limited by %s)', cap.limitedBy.bindings) : ''));
	io.out(sprintf('settings - an estimate, not a measurement%s\n', cap.basis.calibrated ? '' : ', from working numbers no rig has measured yet'));

	io.out(sprintf('\ntier   sessions %s\n', found.tiers.sessions.label));

	if (found.tiers.sessions.next != null)
		io.out(sprintf('       next at %d: %s\n', found.tiers.sessions.next.at, found.tiers.sessions.next.label));

	io.out(sprintf('       bindings %s\n', found.tiers.bindings.label));

	if (found.tiers.bindings.next != null)
		io.out(sprintf('       next at %d: %s\n', found.tiers.bindings.next.at, found.tiers.bindings.next.label));

	io.out(sprintf('\nstability %s - %s\n\n', found.stability.level, found.stability.reason));

	let rows = [];

	for (let one in found.requirements) push(rows, one);
	for (let one in found.issues) push(rows, one);

	for (let one in rows) {
		io.out(sprintf('%s %s\n', capacityMark(one.level), one.label));

		if (length(one.detail))
			io.out(sprintf('     %s\n', one.detail));

		printCapacityFix(one.fix, io);
	}

	return bad ? 1 : 0;
};

/** `bmctl contract [object]`. Always JSON, per §6c: the reply is meant for a
 * script or a person reading raw data, never a rendered table. */
export function printContract(result, object, io) {
	if (result == null) {
		io.err(sprintf('this router carries no contract for %s\n', object));

		return 1;
	}

	io.out(sprintf('%J\n', result));

	return 0;
};

/** One readiness row's mark: `bad`/`warn` share `!!` because a caller with a
 * fix to offer already sees the group in the row itself. */
function readinessMark(status) {
	if (status == 'ok') return 'ok';
	if (status == 'unknown') return '?';
	return '!!';
}

/** `bmctl readiness [--json]`. Exit 0 only when the whole router is ready. */
export function printReadiness(result, asJson, io) {
	let code = (result.state == 'ready') ? 0 : 1;

	if (asJson)
		return jsonExit(result, code, io);

	for (let row in result.rows)
		io.out(sprintf('%-3s %-14s %-32s - %s\n', readinessMark(row.status), row.key, row.title, row.detail));

	io.out(sprintf('state: %s\n', result.state));

	return code;
};

/** `bmctl dashboard [--json]`. */
export function printDashboard(result, asJson, io) {
	if (asJson)
		return jsonExit(result, 0, io);

	let view = result.overview;

	if (view == null) {
		io.out('no sample yet\n');

		return 0;
	}

	io.out(sprintf('uptime %s, load %.2f, memory %d/%d MB used\n', view.sys.uptimeLabel, view.sys.load1,
		int(view.sys.memUsed / 1024), int(view.sys.memTotal / 1024)));
	io.out(sprintf('interfaces %d (%d omitted), devices %d\n', view.counts.ifTotal, view.counts.ifOmitted, view.counts.devices));
	io.out(sprintf('pppoe %d up, %d error, %d dialing\n', view.counts.wanUp, view.counts.wanErr, view.counts.pppDial));

	if (!result.read)
		io.out('(this reading is incomplete)\n');

	return 0;
};

/** `bmctl selftest [--json]`. Exit 1 when anything raised or would not
 * resolve at all. */
export function printSelftest(result, asJson, io) {
	let bad = (result.raised > 0 || result.missing > 0);

	if (asJson)
		return jsonExit(result, bad ? 1 : 0, io);

	io.out(sprintf('%-16s %-16s %-4s %s\n', 'api', 'function', 'ok', 'shape'));

	for (let row in result.reads)
		io.out(sprintf('%-16s %-16s %-4s %s\n', row.api, row.function, row.ok ? 'ok' : 'FAIL', row.shape));

	io.out(sprintf('\n%d read(s), %d raised, %d missing%s\n', result.count, result.raised, result.missing, result.truncated ? ' (truncated)' : ''));

	return bad ? 1 : 0;
};

/** `bmctl install NAME [...]`. A dry run prints the plan's own steps (no
 * `ok`/`detail` yet, because none of them ran); a real run prints what each
 * step of the finished ring entry did. */
export function printInstallOne(result, asJson, io) {
	if (asJson)
		return jsonExit(result, result.ok ? 0 : 1, io);

	if (result.dryRun === true) {
		io.out(sprintf('would install %s (group %s):\n', result.name, result.group));

		for (let step in result.steps)
			io.out(sprintf('  %s\n', step.step));

		return 0;
	}

	if (type(result.steps) == 'array') {
		for (let step in result.steps)
			io.out(sprintf('%-8s %-4s %s\n', step.step, step.ok ? 'ok' : 'FAILED', step.detail));
	}

	if (!result.ok)
		return refusalExit(result, io);

	io.out(sprintf('installed %s\n', result.name));

	return 0;
};

/** The `a-b of total (filtered N)` line `devices` and `interfaces` share. */
function pageLabel(offset, count, total, filtered) {
	return count
		? sprintf('%d-%d of %d (filtered %d)', offset + 1, offset + count, total, filtered)
		: sprintf('0 of %d (filtered %d)', total, filtered);
}

/** `bmctl devices [...]`. */
export function printDevices(result, asJson, io) {
	if (asJson)
		return jsonExit(result, 0, io);

	io.out(sprintf('%-24s %-18s %-15s %-10s %-10s\n', 'HOST', 'MAC', 'IP', 'WAN', 'STATE'));

	for (let one in result.devices)
		io.out(sprintf('%-24s %-18s %-15s %-10s %-10s\n', one.host, one.mac, one.ip, one.wan, one.state));

	io.out(sprintf('%s\n', pageLabel(result.offset, length(result.devices), result.total, result.filtered)));

	if (!result.read)
		io.out('(this reading is incomplete)\n');

	return 0;
};

/** `bmctl interfaces [...]`. */
export function printInterfaces(result, asJson, io) {
	if (asJson)
		return jsonExit(result, 0, io);

	io.out(sprintf('%-16s %-8s %-14s %-5s %s\n', 'NAME', 'PROTO', 'DEVICE', 'UP', 'IPV4'));

	for (let one in result.interfaces)
		io.out(sprintf('%-16s %-8s %-14s %-5s %s\n', one.name, one.proto, one.device, one.up ? 'yes' : 'no', one.ipv4));

	io.out(sprintf('%s\n', pageLabel(result.offset, length(result.interfaces), result.total, result.filtered)));

	if (!result.read)
		io.out('(this reading is incomplete)\n');

	if (result.auditing)
		io.out(sprintf('auditing %d of %d\n', result.auditing.done, result.auditing.total));

	return 0;
};

/** `bmctl stash DIR`. */
export function printStash(result, asJson, io) {
	if (asJson)
		return jsonExit(result, result.ok ? 0 : 1, io);

	if (!result.ok)
		return refusalExit(result, io);

	io.out(sprintf('kept %d archive(s) for rollback%s\n', length(result.packages), result.rotated ? ' (rotated the previous set)' : ''));

	if (length(result.missed))
		io.out(sprintf('%d archive(s) did not copy\n', length(result.missed)));

	return 0;
};
