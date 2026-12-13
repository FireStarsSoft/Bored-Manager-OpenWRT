// The `requirements` and `install_packages` verbs, called the way the router
// calls their controllers, after T43 deleted the `bm.requirements` shim T40
// left behind.
//
// WHAT THIS FILE IS NOW. `bm/requirements.uc` was two one-line functions over
// `bm/agent/ctl/readiness.uc` and `bm/agent/ctl/install.uc`; deleting it moves
// nothing, because `requirements(null)` and `group(args, null)` are exactly
// what the shim called and exactly what stays true here. The full behaviour
// is proved in `packages/ci/probes/agent/ctl_readiness.uc` and
// `.../ctl_install.uc`, which attach every fake and drive every road. What is
// left here is the half those two cannot prove: that the 2.5.0 door still
// answers 2.5.0's shape - seven rows with the old ids, and four installable
// groups including the one the new table dropped.
//
// IT ATTACHES THE FAKES NOW, AND IT HAS TO. The old file read the router
// through one `popen`, and `packages/ci/fakes/fs.uc` answers `popen` with
// null, so "there is deliberately no shell here" was true by construction and
// the probe was deterministic without arming anything. The controller reads
// through `api/shell`, `api/fs`, `api/uci` and three netlink doors, and an
// UNATTACHED `api/shell` runs `command -v` against the machine the tests are
// running on - so an unarmed version of this file would answer differently on
// a workstation with `dnsmasq` installed than in CI. Two of its assertions
// were already answering off this machine before the fakes went in.
//
// TWO ASSERTIONS OF THE OLD FILE ARE GONE, and they are gone because they
// described the retired implementation rather than the promise:
//
//   `asked:false` used to mean "`popen()` returned null" - one answer for
//   thirteen questions. There is no such single signal any more: the facts
//   come from a dozen independent doors, each with its own null. The key is
//   frozen and still answered, and what it means now is "the tool list could
//   not be read", which is the one unread fact that makes most of these rows
//   unanswerable. Asserted below on a router where that is true.
//
//   "every row is unknown, none invented" was the same statement from the
//   other side. With per-door answers a router can now be PARTLY read - no
//   tools, but a readable filesystem - and a row that says `false` off a real
//   read is not an invention. What replaces it is the sharper count below:
//   six unknown because the tool list was unread, and exactly one `false`
//   because `api/fs.exists` looked and answered.

import { group as install } from 'bm.agent.ctl.install';
import { requirements } from 'bm.agent.ctl.readiness';

import * as fsApi from 'bm.api.fs';
import * as shellApi from 'bm.api.shell';
import * as uciApi from 'bm.api.uci';

import * as disk from 'fs';
import * as fakeShell from 'shell';
import * as fakeUci from 'uci';

import { check, report, resolves, says } from 'probe';

/** One key off an answer, or null - so a road that regressed to null reds at
 * the assertion that names it rather than raising one line above it. */
function keyOf(answer, key) {
	return (type(answer) == 'object' && exists(answer, key)) ? answer[key] : null;
}

function rowCount(answer, want) {
	let rows = keyOf(answer, 'rows');

	if (type(rows) != 'array')
		return -1;

	let seen = 0;

	for (let one in rows) {
		if (want == 'null' && one.ok == null)
			seen++;
		else if (want == 'false' && one.ok === false)
			seen++;
	}

	return seen;
}

check('the reads attach', fsApi.attach({ fs: disk }), true);
check('the shell recorder attaches', shellApi.attach(fakeShell), true);
check('the shared uci fake attaches', uciApi.attach({ uci: fakeUci }), true);

resolves('report()', () => requirements());
resolves('install({})', () => install({}));

// ------------------------------------------- a router that answered nothing
//
// No shell status armed, so every `command -v` is "not asked"; an empty fake
// filesystem, so every path read answers absent; no netlink attached.

disk.wipe();
fakeShell.setRun(null);

let told = requirements();

check('report answers ok', keyOf(told, 'ok'), true);
check('but says the tool list could not be read', keyOf(told, 'asked'), false);
check('and still lists every row', length(keyOf(told, 'rows')), 7);

// SIX UNKNOWN AND ONE FALSE, and the one is the whole of what T40 bought.
// Every row that rests on the tool list is `unknown`, because the tool list
// could not be read - which is the old promise, kept. `cabundle` is `false`
// because the FILESYSTEM answered: `api/fs.exists` looked and there is no
// bundle there. Under `FACTS_SCRIPT` a shell that would not run made all
// seven unknown together, so a router with a readable disk and no shell was
// reported as a router nothing was known about. Per-door answers are the
// point of the port, and this is the assertion that measures it.
check('six rows rest on the tool list and stay unknown', rowCount(told, 'null'), 6);
check('and the one the filesystem could answer says so', rowCount(told, 'false'), 1);

let bundle = null;

for (let one in keyOf(told, 'rows')) {
	if (one.id == 'cabundle')
		bundle = one;
}

check('and that one is the ca-bundle', keyOf(bundle, 'ok'), false);
says('which says what is missing', keyOf(bundle, 'detail'), /No ca-certificates bundle/);

// ------------------------------------------------- the ids are 2.5.0's ids
//
// LuCI 2.5.0 and module 3.5.0 switch on these, and `iprule` is the one that
// changed what it MEANS without changing its name: it carries the kernel's
// policy-routing capability now and offers no package, because no package
// changes it (R21).

let ids = [];

for (let one in keyOf(told, 'rows'))
	push(ids, one.id);

check('the row ids are the 2.5.0 seven, in order', join(' ', ids),
	'pppoe macvlan iprule dnsmasq fw4 signing cabundle');

// -------------------------------------------------------------- the installer

let junk = install({ group: 'curl' });
check('a package name is not a group', keyOf(junk, 'ok'), false);
says('and the refusal lists the groups', keyOf(junk, 'reason'), /dnsmasq, ipfull, macvlan, pppoe/);

let traversal = install({ group: '../etc' });
check('a path is not a group either', keyOf(traversal, 'ok'), false);

let planned = install({ group: 'pppoe', dry_run: true });
check('a dry run answers ok', keyOf(planned, 'ok'), true);
check('and changes nothing', keyOf(planned, 'dryRun'), true);
check('and names all three packages', join(' ', keyOf(planned, 'packages')), 'ppp ppp-mod-pppoe kmod-pppoe');

// THE COMPATIBILITY PROMISE THIS FILE IS NOW MOSTLY FOR. `ipfull` left the
// readiness table at T36 under R21, and `install_packages {group:'ipfull'}`
// is still a call a 3.5.0 module can make. It answers what it always did
// until the VERB retires at 3.0.0.
let ipfull = install({ group: 'ipfull', dry_run: true });
check('ipfull is still a group this verb answers for', keyOf(ipfull, 'ok'), true);
check('and it is one package', join(' ', keyOf(ipfull, 'packages')), 'ip-full');

let macvlan = install({ group: 'macvlan', dry_run: true });
check('macvlan is one package', join(' ', keyOf(macvlan, 'packages')), 'kmod-macvlan');

// A real run in this harness has no apk that answers - and must say that,
// not die. The SENTENCE changed with the door: `bm/requirements.uc` looked
// for an apk binary itself and said "no apk on this router"; `api/apk` runs
// an argv through `api/shell` and reports what the run did, which on an
// unarmed recorder is "nothing was learned".
let ran = install({ group: 'dnsmasq' });
check('a real run with no apk answering refuses', keyOf(ran, 'ok'), false);
check('and still names the group it was asked for', keyOf(ran, 'group'), 'dnsmasq');

report();
