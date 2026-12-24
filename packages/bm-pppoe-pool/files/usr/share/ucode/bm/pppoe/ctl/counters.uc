// Throughput, per member and summed by pool, from one file.
//
// /proc/net/dev has a line per interface with sixteen counters on it. Reading
// it is one open and one read whatever the number of interfaces, so a pool of
// five hundred costs the same as a pool of five - which is the point, and why
// this is a whole-file read folded by name rather than a per-interface query.
//
// The arithmetic is not here. `bm.pppoe.model.counters` owns `zeros()`,
// `ownerOf()`, `fold()` and `rate()` - plain values in, plain values out, no
// clock and no file - and T46 moved them there. What is left is the read and
// the parse, which is what needs a router.
//
// WHY THE READ IS NOT `bm.api.proc.netdev()`, WHICH READS THE SAME FILE. T27
// compared the two and kept this one; T51 moved it here and kept it again, so
// the comparison is written down rather than left to be redone. `netdev()`
// differs in four edge cases and the first cannot be papered over by a caller:
//
//   1. File read, but no line parses as a device. Here that is
//      `model/counters.zeros(pools)` with an empty `devices`; `netdev()`
//      refuses with null (`api/proc.uc:561`, pinned by
//      `packages/ci/probes/api/proc.uc:323`). That null is the same value
//      `netdev()` gives for "could not read at all", so a caller cannot tell
//      the two apart and cannot rebuild this shape from the outside.
//   2. A device line carrying a non-numeric field. Here `int()` yields NaN and
//      the row is still counted into the pool (`model/counters.fold()`);
//      `netdev()` drops the whole line (`api/proc.uc:549-555`).
//   3. A body that fills the 4 MiB ceiling. Here the file is read whole;
//      `netdev()` refuses it as null (`api/proc.uc:177-189`). `api/fs.readText`
//      with a `limit` that is not an int passes no size to `readfile` at all,
//      which leaves the ceiling at the `-1` that means "all of it"
//      (`api/fs.uc:180-190`), so the port below keeps this.
//   4. `netdev()`'s refusal writes an `err()` line. This body writes nothing,
//      and `api/fs.readText` deliberately does not log its own null either
//      (its header says why), so the port keeps this too.
//
// THE PORT ITSELF (T51): `pppoe/counters.uc` read the file with `readfile`
// straight out of the `fs` C module. A flat file could; a `ctl` file may not
// (`scripts/check-layering.mjs:2627-2629`), so the read goes through `bm.api.fs` now.
// `readText(path, null)` is byte-for-byte the same call underneath - the four
// divergences above are all still divergences, and none of them moved.

import { readText } from 'bm.api.fs';
import * as model from 'bm.pppoe.model.counters';
import { splitText as split } from 'bm.lib.pattern';

/** The one file, named once. */
const NETDEV = '/proc/net/dev';

/**
 * Read and total. `pools` is the record list; the answer is
 *
 *   { pools:   { id: { rxBytes, txBytes, rxPackets, txPackets, interfaces } },
 *     devices: { section: { rxBytes, txBytes } } }
 *
 * Null when /proc/net/dev could not be read, which a caller must show as "no
 * reading" rather than as zero - a graph that drops to the floor because one
 * read failed is a support call.
 */
export function read(pools) {
	let raw = readText(NETDEV, null);

	if (type(raw) != 'string')
		return null;

	let out = model.zeros(pools);

	for (let line in split(raw, '\n')) {
		// `  pppoe-fpt101: 1234 56 0 0 ...`
		let parts = split(trim(line), ':');

		if (length(parts) < 2)
			continue;

		let name = trim(parts[0]);

		if (!length(name))
			continue;

		let owner = model.ownerOf(pools, name);

		if (owner === null)
			continue;

		// join() rather than parts[1], because an interface name cannot
		// contain a colon but this is parsing a file and being wrong here is
		// silent.
		let fields = split(trim(join(':', slice(parts, 1))), /[ \t]+/);

		if (length(fields) < 10)
			continue;

		model.fold(out, owner, {
			rx: int(fields[0]),
			rxPackets: int(fields[1]),
			tx: int(fields[8]),
			txPackets: int(fields[9])
		});
	}

	return out;
};

/**
 * Bytes per second between two `read()` results, pool by pool and device by
 * device. Shapes match `read()`: `{ pools: { id: rate }, devices: { section:
 * rate } }`, with zeroes wherever either side is missing.
 *
 * A one-line delegation, and deliberately still exported here: a caller that
 * took a reading from this file reads the rate between two of them from the
 * same file, rather than having to know that the arithmetic lives one layer
 * down.
 */
export function rate(previous, current, seconds) {
	return model.rate(previous, current, seconds);
};
