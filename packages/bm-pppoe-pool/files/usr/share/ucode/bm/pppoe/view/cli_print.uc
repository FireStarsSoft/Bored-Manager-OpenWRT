// Everything `bmpppoe` writes, so `cli.uc` stays a list of commands.
//
// PORTED FROM `packages/bm-pppoe-pool/files/usr/share/bm/bmpppoe.uc` (2.5.0,
// 409 lines, read in full). Every format string below is that file's, byte for
// byte, including the column widths and the two sentences that wrap - a table a
// person has learned to read is a contract as much as a reply key is, and T50
// moved it rather than rewrote it.
//
// EVERY BYTE GOES THROUGH `io.out`/`io.err`, never through the bare
// `print`/`warn` builtins, so a probe supplying its own `io` sees exactly what a
// terminal would and nothing else.
//
// AND THE TWO STREAMS ARE NOT THE SAME STREAM. 2.5.0 writes every refusal a
// verb ANSWERED to stdout (`result.reason` printed with `printf`) and only
// `fail()`'s own sentences and the unknown-command road to stderr. That split
// is load-bearing for anything piping `bmpppoe list` into a file, so it is kept
// exactly, and `packages/ci/probes/cli/bmpppoe.uc` gives its `io` two separate
// arrays to prove which sentence landed where.
//
// A PRINTER RETURNS THE EXIT CODE. `cli.uc` returns what the printer returned,
// and the shim is the only place `exit()` is called at all.

/** `1234567` -> `1.2 Mbit/s`. Rates are read, not compared. */
export function bits(bytesPerSecond) {
	let b = bytesPerSecond * 8;

	if (b >= 1000000000)
		return sprintf('%d.%d Gbit/s', b / 1000000000, (b % 1000000000) / 100000000);
	if (b >= 1000000)
		return sprintf('%d.%d Mbit/s', b / 1000000, (b % 1000000) / 100000);
	if (b >= 1000)
		return sprintf('%d kbit/s', b / 1000);

	return sprintf('%d bit/s', b);
};

/** The validation gate's findings, one indented line per row - `level` and
 * `label` always, `detail` only when the row has one. Shared by `printCheck`,
 * `printCreate` and `printSet` below, the three verbs that can fail a spec
 * against the same gate. */
export function printFindings(io, findings) {
	for (let one in findings) {
		io.out(sprintf('  %-8s %s\n', uc(one.level), one.label));
		if (length(one.detail))
			io.out(sprintf('           %s\n', one.detail));
	}
};

/** `%J` and nothing else, which is what every `--json` road answers. */
export function asJson(io, value) {
	io.out(sprintf('%J\n', value));
};

/**
 * `status`.
 *
 * `numbers` is the separate `stats` reply 2.5.0 fetches for the pass block; it
 * is passed in rather than fetched here because a printer does not reach the
 * bus.
 */
export function printStatus(io, result, numbers) {
	io.out(sprintf('bm-pppoe-pool %s (module API %d), up %ds\n\n',
		result.release, result.apiVersion, result.uptime));

	if (!length(result.pools) && !length(result.legacy)) {
		io.out('No pools on this router yet.\n');
		io.out('Create one from the app, from LuCI, or with `bmpppoe create ID --from FILE`.\n');

		return 0;
	}

	if (length(result.pools)) {
		io.out(sprintf('%-12s %-7s %-10s %7s %4s %5s %5s %6s %5s %10s %10s\n',
			'POOL', 'MODE', 'CARRIER', 'MEMBERS', 'UP', 'DIAL', 'DOWN', 'ERROR', 'STOP', 'RX', 'TX'));

		for (let one in result.pools) {
			io.out(sprintf('%-12s %-7s %-10s %7d %4d %5d %5d %6d %5d %10s %10s\n',
				one.id, one.mode, one.carrier, one.members, one.up, one.dialing,
				one.down, one.error, one.stopped, bits(one.rate.rxBps), bits(one.rate.txBps)));

			if (one.unwritten)
				io.out(sprintf('  %d member(s) are recorded but not written - run `bmpppoe set %s --from FILE` or delete the pool\n',
					one.unwritten, one.id));
		}
	}

	// What the pass cost and what the router can carry, which is the half of
	// `status` somebody reads when the pools look fine and the router does not.
	if (type(numbers) == 'object' && type(numbers.pass) == 'object') {
		io.out(sprintf('\npass: config %d ms, dump %d ms, counters %d ms, watchdog %d ms (%d ms total)\n',
			numbers.pass.configMs, numbers.pass.dumpMs, numbers.pass.counterMs,
			numbers.pass.watchdogMs, numbers.pass.totalMs));
		io.out(sprintf('%d member(s) waiting to be redialled; rss %d MB\n',
			numbers.queueDepth, numbers.rssKb / 1024));
	}

	if (type(result.router) == 'object' && result.router.flowOffload === false) {
		io.out('\nflow offload: off - turn it on with `bmctl tune flow_offload=1` before growing a\n');
		io.out('pool past 64 sessions. Without it the kernel walks every routing rule for every\n');
		io.out('packet, and that walk is what caps the router.\n');
	}

	if (type(result.blind) == 'object' && result.blind) {
		io.out(sprintf('\nnetifd has not answered the interface dump for %ds (%d failure(s)) - the rows above\n',
			time() - result.blind.since, result.blind.failures));
		io.out('are what its events last said, and an address may be stale.\n');
	}

	if (length(result.legacy)) {
		io.out('\nPools from the old model - only delete works on these:\n');
		for (let one in result.legacy) {
			io.out(sprintf('  %-12s prefix %-5s carrier %-10s sessions %d (delete and recreate as a VLAN pool)\n',
				one.id, one.prefix, one.carrier, one.count));
		}
	}

	return 0;
};

/** `list`. */
export function printList(io, result) {
	if (!length(result.sessions)) {
		io.out('no members\n');

		return 0;
	}

	io.out(sprintf('%-12s %5s %-12s %-10s %-16s %-8s %s\n',
		'SECTION', 'VLAN', 'DEVICE', 'STATE', 'ADDRESS', 'TABLE', 'ERROR'));

	for (let one in result.sessions) {
		io.out(sprintf('%-12s %5d %-12s %-10s %-16s %-8d %s\n',
			one.section, one.vlan, one.device, one.status, one.ip, one.table, one.errorCode));
	}

	if (length(result.sessions) >= result.limit)
		io.out(sprintf('\n(%d shown, which is the cap - narrow it with --pool)\n', result.limit));

	return 0;
};

/** `carriers`. The refusal road here is `fail()`'s, not a printed reason -
 * which is why this one takes `fail` rather than printing the sentence. */
export function printCarriers(io, result) {
	io.out(sprintf('%-16s %-6s %s\n', 'DEVICE', 'UP', 'MAC'));

	for (let one in result.carriers)
		io.out(sprintf('%-16s %-6s %s\n', one.name, one.up ? 'up' : 'down', one.macaddr));

	return 0;
};

/** `up`/`down`/`redial`/`enable`/`disable`. */
export function printAction(io, command, result) {
	if (result.ok)
		io.out(sprintf('%s: %d member(s)\n', command, length(result.sections)));
	else
		io.out(sprintf('%s\n', result.reason));

	return result.ok ? 0 : 1;
};

/** `check`. */
export function printCheck(io, result) {
	if (type(result.findings) == 'array')
		printFindings(io, result.findings);
	else
		io.out(sprintf('%s\n', result.reason));

	io.out(result.ok
		? '\nThe spec passes. The file was consumed - write it again for create or set.\n'
		: '\nThe spec does not pass.\n');

	return result.ok ? 0 : 1;
};

/** `create`. */
export function printCreate(io, result) {
	if (result.ok)
		io.out(sprintf('created %s: %d interface(s), firewall included\n', result.id, result.created));
	else {
		io.out(sprintf('%s\n', result.reason));
		if (type(result.findings) == 'array')
			printFindings(io, result.findings);
	}

	return result.ok ? 0 : 1;
};

/** `set`. */
export function printSet(io, result) {
	if (result.ok)
		io.out(sprintf('set %s: %d added, %d removed, %d rewritten\n', result.id,
			length(result.changed.added), length(result.changed.removed), result.changed.rewritten));
	else {
		io.out(sprintf('%s\n', result.reason));
		if (type(result.findings) == 'array')
			printFindings(io, result.findings);
	}

	return result.ok ? 0 : 1;
};

/** `delete`. */
export function printDelete(io, result) {
	if (result.ok)
		io.out(sprintf('deleted %s: %d interface(s) removed\n', result.id, result.removed));
	else
		io.out(sprintf('%s\n', result.reason));

	return result.ok ? 0 : 1;
};

/** `settings --set k=v`. The bare `settings` road prints the reply as JSON
 * whether or not `--json` was given, which is 2.5.0's own shape. */
export function printSettings(io, result) {
	if (result.ok)
		io.out(sprintf('%J\n', result.settings));
	else
		io.out(sprintf('%s\n', result.reason));

	return result.ok ? 0 : 1;
};
