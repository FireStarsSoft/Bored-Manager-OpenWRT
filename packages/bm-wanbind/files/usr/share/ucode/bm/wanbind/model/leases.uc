// Which MAC addresses are real, and what one hotplug lease event says - the
// two dnsmasq readings that touch no file and open no socket to answer.
//
// T65 moves `normalizeMac` and `fromEvent` here out of `wanbind/leases.uc`:
// handed a string or an event payload, each gives back a string or an object
// and nothing more, which is what lets them live in the model layer -
// askable with a value written down, the same as `bm.wanbind.model.wans`'s
// arithmetic six. `validIp` moved with them and stays exported rather than
// private, because two callers still need it: `fromEvent` below, and the
// legacy `fromFile()` left behind in `wanbind/leases.uc`, which re-exports
// this name instead of importing `bm.lib.ipv4` a second time under a
// different one.
//
// WHAT DID NOT COME, AND WHY
//
//   `fromFile()` and the `LEASE_FILE` constant stayed in `wanbind/leases.uc`.
//   `fromFile` calls `fs.readfile` directly, and a model may import
//   `bm.lib.*` only - no `fs`, no `bm.api.*` - so it cannot follow. It is
//   also the one export in that file with no production caller left: the
//   daemon's own road to the lease file is `ctl/lan.leaseMap()`
//   (`wanbind/ctl/lan.uc:496`), which flattens `bm.api.dnsmasq.leases()`
//   instead of reading the file itself. `fromFile`/`LEASE_FILE` waited behind
//   in the flat file until T66 deleted it with the rest of it.
//
// BOTH MOVED FUNCTIONS DISAGREE WITH THEIR LIB TWIN ON PURPOSE
//
//   `normalizeMac` is narrower than `bm.lib.mac.normalizeMac`, and `fromEvent`
//   differs from `bm.api.dnsmasq_leases.leaseEvent` in the four ways its own
//   comment lists below. Both comments moved with their functions word for
//   word - T65 relocates the code, it does not re-decide why either one
//   disagrees with its lib twin.

import * as ipv4 from 'bm.lib.ipv4';
import { matchText as match } from 'bm.lib.pattern';

const MAC = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/;

/**
 * Lower case, or '' for anything that is not a MAC address.
 *
 * NOT shimmed to `bm.lib.mac.normalizeMac` (`lib/mac.uc:62-69`), which runs
 * `replace(value, /-/g, ':')` before matching: 'AA-BB-CC-DD-EE-01' comes back
 * 'aa:bb:cc:dd:ee:01' there and '' here. `lib/mac.uc:48-60` calls that widening
 * "the one behavioural change in this file" and expects it to land at T27,
 * while T27 also requires no behaviour change; both cannot hold, so the narrow
 * reading stays with the four callers that do not already `replace` first -
 * `ctl/seats.uc`'s `pin`, `reassign`, `unassign` and `release`, which T63 moved
 * out of service.uc without widening it. probes/lib-mac.uc:32-35 asserts the lib side accepts a dash, so this
 * is two functions disagreeing out loud, not a guess about them.
 */
export function normalizeMac(value) {
	if (type(value) != 'string')
		return '';

	let text = lc(trim(value));
	return match(text, MAC) ? text : '';
};

// `lib/ipv4.uc:40-51` is this function with the same IPV4 regex, the same
// `> 255` loop and the same `true`; its only textual difference is that the
// non-string guard is `text(value)` (`lib/uci_values.uc:46-48`), which turns a
// non-string into '' - and `match('', IPV4)` is null, so the verdict and the
// type of the verdict are identical for null, '', numbers, booleans, objects,
// a padded address, a 256 octet and '0001.2.3.4'. For a string, `text` is the
// `trim` this body called anyway.
export const validIp = ipv4.validIp;

/**
 * One lease event from the hook, normalised, or null if it is not usable.
 *
 * `remove` carries no address worth keeping - dnsmasq sends the one being
 * released - so it comes through as a MAC and an action and nothing else. What
 * happens next is the engine's decision, not this file's: a client that has
 * gone still holds its WAN for the release grace, because most of the time it
 * is a laptop closing its lid rather than one leaving for good.
 *
 * NOT shimmed to `bm.api.dnsmasq_leases.leaseEvent` (`api/dnsmasq_leases.uc:306`,
 * re-exported at `api/dnsmasq.uc:697-701`), which differs in four places rather
 * than one. Its `text(args.action)` trims (`lib/uci_values.uc:46-48`) so ' add '
 * is accepted, where the raw read below lets ' add ' miss the list and return
 * null; its `text(args.ip)` hands back a trimmed address where this returns
 * `args.ip` verbatim, spaces and all, because validIp only trims on the inside;
 * its MAC goes through the dash widening described above; and it returns the
 * keys as {action, mac, ip, host} against this file's {mac, ip, host, action},
 * which anything running `%J` over the whole object can see. Only `host` is
 * identical on both sides. The consumer is `ctl/lease_events.uc`'s `lease()`,
 * the hot path of /etc/hotplug.d/dhcp/30-bm-wanbind.
 */
export function fromEvent(args) {
	if (type(args) != 'object')
		return null;

	let mac = normalizeMac(args.mac);
	if (!length(mac))
		return null;

	let action = type(args.action) == 'string' ? args.action : '';
	if (!(action in [ 'add', 'update', 'remove' ]))
		return null;

	let ip = (type(args.ip) == 'string' && validIp(args.ip)) ? args.ip : '';

	// A hostname is whatever the client said it was, so it is cut to something
	// that cannot fill a log line or a table cell. Nothing is ever decided from
	// it; it is there so a person reading the table knows whose laptop this is.
	let host = type(args.host) == 'string' ? substr(trim(args.host), 0, 63) : '';

	return { mac: mac, ip: ip, host: host, action: action };
};
