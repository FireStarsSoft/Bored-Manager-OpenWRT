// `bmctl`'s whole command line, as a `view` function rather than a top-level
// script: `main(argv, io)` decodes options, calls the controller each verb
// names, and hands the answer to `cli_print.uc`. It reads the same functions
// the ubus object does rather than going through ubus for everything, which
// matters more than it sounds: the moment somebody runs this is usually the
// moment the service is not answering, and a CLI that can only relay ubus is
// a CLI that goes quiet exactly when it is needed. Where the answer genuinely
// belongs to the running process - the counters in `stats` - it asks ubus
// (through `bm.agent.ctl.info.live`) and says so when it could not.
//
// PORTED FROM `packages/bm-agent/files/usr/share/bm/bmctl.uc` (2.5.0, 695
// lines, read in full) and `bm/cliconfig.uc` (moved whole into
// `cli_config.uc`). Every 2.5.0 verb keeps its arguments, its text, its
// `--json` shape and its exit code; the printing itself moved to
// `cli_print.uc` so this file stays a list of commands. §6c's new verbs
// (`contract`, `readiness`, `dashboard`, `selftest`, `install`, `devices`,
// `interfaces`, `stash`) are appended after the ported ones, in the design's
// own order.
//
// WHY THIS IS A FUNCTION AND NOT A SCRIPT ANY MORE. `bmctl.uc` (2.5.0) was
// top-level code that read the global `ARGV` and called the bare `exit()`
// builtin from inside every branch - the two things that made it possible to
// `import` this file into another module at all: `export` is only legal in a
// file ucode is loading AS a module. `main(argv, io)` NEVER calls `exit()` -
// it returns the code - so `packages/bm-agent/files/usr/share/bm/bmctl.uc`
// (now a small shim that wires three api doors and calls `exit(main(ARGV))`)
// is the only place `exit()` is called, and a probe can drive this file
// directly with a fake argv and a capturing `io` instead of
// `loadfile()`-isolating a script.
//
// EVERY BYTE THIS CLI WRITES GOES THROUGH `io.out`/`io.err`, never through the
// bare `print`/`warn` builtins - `io` defaults to them when the caller (the
// shim) does not supply one, so a real terminal sees exactly what it always
// did, and a probe supplying its own `io` sees nothing else.
//
// LAYERING. This is a `view`: every import below is `ctl`, `lib`, or another
// `view` file (`cli_print.uc`, `cli_config.uc`) in this same feature.
// `packages/docs/layers.md#table:edges` refuses `view -> api` and
// `view -> bm.api.*` outright - the door this file used to have to the router
// (a raw `ubus.connect()`, `bm.update`, `bm.migrate`, `bm.meta`, `bm.snapshot`,
// `bm.restore`, `bm.guard`) is gone, and every one of those calls now goes
// through the `bm.agent.ctl.*` controller that already existed for it.

import { contract as infoContract, info as infoInfo, live as infoLive } from 'bm.agent.ctl.info';
import { compute as capacityCompute, directCaller } from 'bm.agent.ctl.capacity';
import { compatibility as metaCompatibility } from 'bm.ctl.meta';
import { plan as migratePlan, run as migrateRun } from 'bm.agent.ctl.migrate';
import { group as installGroup, one as installOne } from 'bm.agent.ctl.install';
import { report as readinessReport, requirements as readinessRequirements } from 'bm.agent.ctl.readiness';
import { advice as tuneAdvice, apply as tuneApplyFn, current as tuneCurrent, load as tuneLoad } from 'bm.agent.ctl.tune';
import { apply as updateApply, check as updateCheck, last as updateLast, rollback as updateRollback } from 'bm.agent.ctl.update';
import { dashboard as metricsDashboard, devices as metricsDevices, interfaces as metricsInterfaces } from 'bm.agent.ctl.metrics';
import { fill as ifaceStoreFill } from 'bm.agent.ctl.iface_store';
import { run as selftestRun } from 'bm.agent.ctl.selftest';
import { fromDir as stashFromDir } from 'bm.agent.ctl.stash';

import { run as configCommand, USAGE as CONFIG_USAGE } from 'bm.agent.view.cli_config';
import {
	emitFields, printCapacity, printCheckUpdate, printContract, printDashboard,
	printDevices, printInstallGroup, printInstallOne, printInterfaces,
	printMigratePlan, printMigrateResult, printReadiness, printRequirements,
	printRollback, printSchema, printSelftest, printStash, printTuneApply,
	printTuneBare, printUpdateApply, printVersion
} from 'bm.agent.view.cli_print';
import { matchText as match } from 'bm.lib.pattern';

const USAGE = 'usage: bmctl <command> [--json] [--dry-run]\n' +
	'\n' +
	'  version         the installed release and the module API version\n' +
	'  info            the version handshake, as the module receives it\n' +
	'  stats           memory and request counters from the running service\n' +
	'  schema          what shape this router\'s data is in\n' +
	'  migrate         bring that data forward, one step at a time\n' +
	'                    --dry-run  list the steps and change nothing\n' +
	'  config          snapshots, restore, and the commit-confirm guard\n' +
	'                    bmctl config help  for the rest\n' +
	'  check-update    ask the release URL what is published (nothing else does)\n' +
	'  update          take it: guard, download, verify, install, migrate\n' +
	'                    --dry-run    check and stop\n' +
	'                    --no-guard   do not arm the countdown first\n' +
	'                    --guard      arm it explicitly (the default)\n' +
	'                    --timeout N  how long the countdown runs\n' +
	'  rollback        reinstall the package set this router had before\n' +
	'                    --no-guard / --guard / --timeout N, as above\n' +
	'  requirements    what this router has of what every feature needs\n' +
	'  install-group   close one gap: bmctl install-group pppoe|ipfull|dnsmasq\n' +
	'                    --dry-run  say which packages, install nothing\n' +
	'  install NAME    install one package this agent may reach, as a job\n' +
	'                    --force      pass --force-reinstall to apk\n' +
	'                    --dry-run    say what would run, install nothing\n' +
	'                    --no-update  do not refresh the package index first\n' +
	'  tune            the scale limits. Bare: read them. With key=value\n' +
	'                    pairs: apply and persist, e.g.\n' +
	'                    bmctl tune conntrack_max=262144 gc_thresh3=16384\n' +
	'                    keys: conntrack_max gc_thresh1 gc_thresh2 gc_thresh3\n' +
	'                          flow_offload (0/1, fw4 software offload)\n' +
	'  capacity        what this router has against what its configuration\n' +
	'                    needs, where it is estimated to stop, and what to do\n' +
	'                    about it. Exit 1 when the answer is unstable or\n' +
	'                    unknown, so a script can watch it\n' +
	'  contract [OBJ]  this router\'s self-description for OBJ (default\n' +
	'                    bm.agent), always printed as JSON\n' +
	'  readiness       a checklist of what this router has for every feature\n' +
	'                    exit 0 only when every row is ready\n' +
	'  dashboard       a short overview off the same sampler the app watches\n' +
	'  selftest        every api door this agent reads, asked once\n' +
	'                    exit 1 when anything raised or would not resolve\n' +
	'  devices         every DHCP lease, joined with what the binder knows\n' +
	'                    --offset N --limit N --filter TEXT --sort KEY\n' +
	'  interfaces      every interface this agent has read off netifd\n' +
	'                    --offset N --limit N --filter TEXT --sort KEY\n' +
	'  stash DIR       keep a /tmp/bm-stage.XXXXXX rollback set (a protocol\n' +
	'                    verb, not for interactive use)\n' +
	'  help            this text\n';

/** Only the paging flags actually given, so an absent one stays absent -
 * `bm.model.paging.normalize` reads presence and absence as two different
 * requests, not as a value and its default. */
function pagingArgs(opts) {
	let out = {};

	if (opts.offset != null) out.offset = opts.offset;
	if (opts.limit != null) out.limit = opts.limit;
	if (opts.filter != null) out.filter = opts.filter;
	if (opts.sort != null) out.sort = opts.sort;

	return out;
}

/** The whole command line: options may appear anywhere and in either
 * spelling (`--x N` or `--x=N`), unchanged from 2.5.0's own parser, widened
 * for the flags §6c adds. Returns the exit code; never calls `exit()`. */
export function main(argv, io) {
	io = (type(io) == 'object') ? io : { out: print, err: warn };

	let args = [];
	let opts = {
		json: false, dryRun: false, timeout: null, reason: null, guard: true,
		guardId: null, force: false, update: true, offset: null, limit: null,
		filter: null, sort: null
	};

	let expect = null;

	for (let arg in argv) {
		if (expect) {
			if (expect == 'timeout' || expect == 'offset' || expect == 'limit')
				opts[expect] = int(arg);
			else if (expect == 'guard-id')
				opts.guardId = arg;
			else
				opts[expect] = arg;

			expect = null;
			continue;
		}

		if (arg == '--json') opts.json = true;
		else if (arg == '--dry-run' || arg == '-n') opts.dryRun = true;
		else if (arg == '--no-guard') opts.guard = false;
		else if (arg == '--guard') opts.guard = true;
		else if (arg == '--force') opts.force = true;
		else if (arg == '--no-update') opts.update = false;
		else if (arg == '--guard-id') expect = 'guard-id';
		else if (arg == '--timeout' || arg == '--reason' || arg == '--offset' ||
		         arg == '--limit' || arg == '--filter' || arg == '--sort')
			expect = substr(arg, 2);
		else {
			let paired = match(arg, /^--(timeout|reason|guard-id|offset|limit|filter|sort)=(.*)$/);

			if (paired && (paired[1] == 'timeout' || paired[1] == 'offset' || paired[1] == 'limit'))
				opts[paired[1]] = int(paired[2]);
			else if (paired && paired[1] == 'guard-id')
				opts.guardId = paired[2];
			else if (paired)
				opts[paired[1]] = paired[2];
			else
				push(args, arg);
		}
	}

	// §6a policy 4: no `bm.agent` verb takes a guard id before 3.0.0
	// (apiVersion 4). Refused ahead of dispatch, so no verb below has to know
	// about it.
	if (opts.guardId != null) {
		io.err('bmctl: --guard-id joins an armed guard, which bm.agent verbs accept from 3.0.0 (apiVersion 4); nothing on this router takes one yet\n');

		return 2;
	}

	let command = length(args) ? args[0] : 'help';

	if (command == 'help' || command == '-h' || command == '--help') {
		io.out(USAGE);

		return 0;
	}

	if (command == 'version')
		return printVersion(opts.json, io);

	if (command == 'info') {
		let live = infoLive('info');
		let value = (type(live) == 'object')
			? { ...live, service: 'running' }
			: { ...infoInfo(), service: 'stopped', started: null, uptime: null };

		let previous = updateLast();
		if (previous)
			value.lastUpdate = previous;

		emitFields(value, opts.json, io);

		return 0;
	}

	if (command == 'stats') {
		let answer = infoLive('stats');

		if (type(answer) != 'object') {
			io.err('bm-agent is not running - no counters to report\n');

			return 1;
		}

		emitFields(answer, opts.json, io);

		return 0;
	}

	if (command == 'schema')
		return printSchema(metaCompatibility(), opts.json, io);

	if (command == 'migrate') {
		if (opts.dryRun)
			return printMigratePlan(migratePlan(), opts.json, io);

		return printMigrateResult(migrateRun(false), opts.json, io);
	}

	if (command == 'check-update')
		return printCheckUpdate(updateCheck({}), opts.json, io);

	if (command == 'update')
		return printUpdateApply(updateApply({ dryRun: opts.dryRun, guard: opts.guard, timeout: opts.timeout }), opts.json, io);

	if (command == 'rollback')
		return printRollback(updateRollback({ guard: opts.guard, timeout: opts.timeout }), opts.json, io);

	if (command == 'requirements')
		return printRequirements(readinessRequirements(), opts.json, io);

	if (command == 'install-group') {
		let group = (length(args) > 1) ? args[1] : '';

		return printInstallGroup(installGroup({ group: group, dry_run: opts.dryRun }, {}), opts.json, io);
	}

	if (command == 'install') {
		let name = (length(args) > 1) ? args[1] : '';
		let request = { name: name, force: opts.force, dry_run: opts.dryRun, update: opts.update };

		return printInstallOne(installOne(request, {}), opts.json, io);
	}

	if (command == 'tune') {
		// Pairs come as plain arguments (`tune conntrack_max=262144`), so the
		// option parser above stays untouched and word order stays free.
		let wanted = {};
		let bad = null;

		for (let raw in slice(args, 1)) {
			let pair = match(raw, /^([a-z0-9_]+)=([0-9]+)$/);

			if (!pair) {
				bad = raw;
				continue;
			}

			if (pair[1] == 'flow_offload')
				wanted.flow_offload = pair[2] != '0';
			else
				wanted[pair[1]] = int(pair[2]);
		}

		if (bad != null) {
			io.err(sprintf('bmctl tune: cannot read "%s" - expected key=value with a numeric value\n', bad));

			return 1;
		}

		if (!length(keys(wanted))) {
			let carrying = tuneLoad();

			return printTuneBare(tuneCurrent(), carrying, tuneAdvice(carrying), opts.json, io);
		}

		return printTuneApply(tuneApplyFn(wanted), opts.json, io);
	}

	if (command == 'capacity')
		return printCapacity(capacityCompute({ caller: directCaller() }), opts.json, io);

	if (command == 'contract') {
		let object = (length(args) > 1) ? args[1] : 'bm.agent';

		return printContract(infoContract(object), object, io);
	}

	if (command == 'readiness')
		return printReadiness(readinessReport({ caller: directCaller() }), opts.json, io);

	if (command == 'dashboard') {
		ifaceStoreFill({ atStart: true });

		return printDashboard(metricsDashboard({ watch: true, caller: directCaller() }), opts.json, io);
	}

	if (command == 'selftest')
		return printSelftest(selftestRun(), opts.json, io);

	if (command == 'devices')
		return printDevices(metricsDevices({ caller: directCaller(), args: pagingArgs(opts) }), opts.json, io);

	if (command == 'interfaces') {
		ifaceStoreFill({ atStart: true });

		return printInterfaces(metricsInterfaces({ args: pagingArgs(opts) }), opts.json, io);
	}

	if (command == 'stash') {
		let dir = (length(args) > 1) ? args[1] : '';

		return printStash(stashFromDir(dir), opts.json, io);
	}

	// Everything about snapshots, restore and the guard, in its own file - see
	// `cli_config.uc`'s own header for why.
	if (command == 'config') {
		return configCommand(slice(args, 1),
			{ json: opts.json, dryRun: opts.dryRun, timeout: opts.timeout, reason: opts.reason, io: io });
	}

	io.err(sprintf('bmctl: unknown command "%s"\n\n', command));
	io.err(USAGE);
	io.err(CONFIG_USAGE);

	return 1;
};
