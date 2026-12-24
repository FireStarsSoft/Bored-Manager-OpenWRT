// The 2.5.0 CLI baseline: the two `bmctl` shapes other software parses,
// pinned before any refactor is free to move them.
//
//   bmctl version --json   read by bm.update's own installedRelease()
//                           (update.uc:294-309): after an `apk add`, the
//                           daemon that ran the upgrade cannot trust its own
//                           idea of what is installed, because it compiled
//                           its modules from the files apk has just replaced
//                           - so it asks a NEW process, by popen()-ing this
//                           exact command, and reads `.release` off the
//                           reply. If that key ever moves, `bmctl update`
//                           starts reporting every install as unverified.
//
//   bmctl info --json      the module's own fallback when ubus does not
//                           answer (openwrt/main/probe/command.ts:184-189):
//                           "ubus first, because an agent that answers ubus
//                           is an agent that is actually running. `bmctl
//                           info --json` is the fallback for the case that
//                           matters most and is easiest to get wrong:
//                           installed, but its service is stopped or
//                           refusing to start. It reads the same files the
//                           daemon would and reports `service: stopped`, so
//                           the difference survives." That is also exactly
//                           the branch this probe's fake ubus stub forces
//                           (below), which makes it the honest baseline
//                           rather than an inconvenient one to route around.
//
// REPOINTED AT T42 (was: `loadfile(bmctl.uc, {raw_mode:true})`, with
// `global.exit`/`global.printf` shadowed to catch the top-level script's own
// `exit()` on the way out - `bmctl.uc` was a PROGRAM, not a module, and that
// was the only way in). `packages/bm-agent/files/usr/share/bm/bmctl.uc` is
// now a small shim that wires three api doors and calls `exit(main(ARGV))`;
// the whole of what it used to do lives in
// `bm.agent.view.cli.main(argv, io)`, an ordinary function that RETURNS its
// exit code and writes only through the `io` it is handed - so this probe
// calls it directly, with a capturing `io`, and needs none of the shadowing
// trick any more. What did NOT change: this still drives the two commands
// through the real dispatch (not a hand-built object), still reads nothing
// this probe did not seed itself, and still records only reply KEYS into the
// `cli-2.5.0` fixture, never values - `started`/`uptime` are wall-clock, so a
// baseline that kept values could not be byte-identical between two runs of
// this file, let alone between this run and 2.5.0's next.
//
// THE FOUR EXISTING CHECKS KEEP THEIR LABELS UNCHANGED. Only the two lines
// that produce `version`/`info` moved from a `loadfile()` capture to a
// `main()` call; what they assert has not moved.

import { info as agentInfo } from 'bm.agent.ctl.info';
import { last as lastUpdate } from 'bm.agent.ctl.update';
import { write as writeAgentState } from 'bm.api.state';
import { API_VERSION, RELEASE } from 'bm.version';

import * as apiUbus from 'bm.api.ubus';
import * as fakeBus from 'ubus';

import { main } from 'bm.agent.view.cli';

import { check, recordReply, report } from 'probe';

check('the fake bus attaches to api/ubus', apiUbus.attach({ ubus: fakeBus }), true);

/** Run `main()` with one argv and a capturing `io`, and hand back the value
 * its `--json` line parses to - the same thing `printf('%J\n', value)` used
 * to hand `global.printf`'s shadow, read back off `io.out` instead. */
function runBmctl(argv) {
	let captured = null;
	let io = { out: function(text) { captured = text; }, err: function(text) { captured = text; } };

	main(argv, io);

	if (type(captured) != 'string')
		return null;

	try {
		return json(captured);
	}
	catch (e) {
		return null;
	}
}

let version = runBmctl([ 'version', '--json' ]);

// The fake bus has no `bm.agent` object published - nothing is listening -
// which is `bm.agent.ctl.info.live()`'s "not running" road every time. That
// is not a gap in this harness; it is the one case
// `openwrt/main/probe/command.ts:184-189` names as the reason this fallback
// exists at all.
let info = runBmctl([ 'info', '--json' ]);

// `info`'s optional `lastUpdate` key (§6.2, "exactly as 2.5.0 adds it") only
// appears once something has called the update job's own state writer first,
// which neither command above does on its own. Built here over the same
// `bm.agent.ctl.info`/`bm.agent.ctl.update` functions `cli.uc` itself calls,
// rather than left unrecorded, so the baseline still carries every key a real
// reply can carry.
writeAgentState('update', {
	at: 1700000000, from: '2.4.0', to: '2.5.0', packages: [ 'bm-agent' ], migrated: true
});

let infoWithUpdate = agentInfo();
infoWithUpdate.service = 'stopped';

let previous = lastUpdate();
if (previous)
	infoWithUpdate.lastUpdate = previous;

check('version answers the release installedRelease() reads', version.release, RELEASE);
check('and the API version a caller compares against', version.apiVersion, API_VERSION);
check('a router this probe never armed answers with the daemon down', info.service, 'stopped');
check('the state this probe just wrote is what bmctl.uc\'s own info branch would read', previous != null, true);

recordReply('bmctl version --json', version);
recordReply('bmctl info --json', info);
recordReply('bmctl info --json', infoWithUpdate);

let table = recordReply(null);
check('both shapes this probe drives were recorded', join(',', sort(keys(table))),
	'bmctl info --json,bmctl version --json');

printf('bm-fixture cli-2.5.0 %J\n', table);

report();
