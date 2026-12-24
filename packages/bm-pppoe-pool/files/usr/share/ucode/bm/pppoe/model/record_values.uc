// What a field of a pool record may contain, and what a credential may.
//
// The smallest of the record modules and the one every other one imports: the
// patterns a name is held to, the byte test a credential is held to, and the
// two spellings - a UCI list, a UCI boolean - that the record and the gate both
// have to read the same way.
//
// WHY IT IS ITS OWN FILE. `record.uc` composes the three `record_check_*`
// modules and all four need `validPoolId`, `safeValue` and the rest. Keeping
// them in `record.uc` would make every check module import the file that
// imports it, and ucode has no story for that: its loader resolves a module
// once and hands back what the module has exported SO FAR, so a cycle does not
// fail - it hands one side a half-built module and the missing name only shows
// up when a call reaches it at run time. That is the failure mode
// `name-resolution.uc` exists to catch and the one this tree has shipped twice
// (`memory: ucode-resolves-names-at-runtime`). A leaf with no imports of its
// own inside this feature cannot be in a cycle, so there is nothing to catch.
//
// Everything here is a question. Nothing reads the router, nothing writes, and
// nothing carries state between calls.

import { listOf as libListOf, text } from 'bm.lib.uci_values';
import { validIp } from 'bm.lib.ipv4';
import { matchText as match } from 'bm.lib.pattern';

// A prefix of 1-4 characters plus at most four VLAN digits keeps the section
// name inside 8 characters, and `pppoe-` in front of it inside Linux's
// IFNAMSIZ of 15 visible characters.
const PREFIX = /^[a-z][a-z0-9]{0,3}$/;
const POOL_ID = /^[a-z][a-z0-9_]{0,30}$/;

// fw3 capped zone names at 11 characters; fw4 does not, but a name both would
// take is a name that survives a downgrade nobody planned.
const ZONE = /^[a-zA-Z0-9_]{1,11}$/;

/** What Linux allows a network device to be called, in visible characters. */
export const IFNAMSIZ = 15;

/**
 * A UCI list read back: absent, one string, or an array. Always an array.
 *
 * `bm.lib.uci_values.listOf` since T51 - the body that stood here is the one
 * that moved, unchanged, so every caller's answer is the same. O98 is closed
 * for this package by this line; the agent's differently-spelled copy in
 * `agent/ctl/capacity.uc:102` is T65's, and the library's header says why the
 * two cannot simply be merged.
 */
export function listOf(value) {
	return libListOf(value);
};

/**
 * Whether a credential is safe to write into a config file.
 *
 * Byte by byte, and not by regex, for two separate reasons that both had to be
 * found by running it: ucode hands patterns straight to regcomp, which has no
 * \x escape and refuses the obvious spelling when the module is *loaded* - and
 * a subject reaches regexec as a NUL-terminated C string, so anything after a
 * NUL is invisible to any pattern at all. A loop over the bytes has neither
 * problem and costs nothing.
 */
export function safeValue(value) {
	if (type(value) != 'string' || length(value) < 1 || length(value) > 128)
		return false;

	for (let i = 0; i < length(value); i++) {
		// C0 controls and DEL: anything that could end a UCI line or a shell
		// word. Bytes above 127 are left alone - they are UTF-8 continuation
		// bytes, and a username with an accent in it is somebody's username.
		let byte = ord(value, i);
		if (byte < 32 || byte == 127)
			return false;
	}

	return true;
};

/** Whether `name` begins with `head`. */
export function startsWith(name, head) {
	return (length(name) >= length(head) && substr(name, 0, length(head)) == head);
};

/** Whether `value` is a legal pool-name prefix: lowercase, starting with a
 * letter, 1-4 characters - the `PREFIX` pattern above, sized so a section name
 * stays inside 8 characters and `pppoe-<prefix><vlan>` stays inside Linux's
 * 15-character IFNAMSIZ. False for anything that is not a string, or does not
 * match. */
export function validPrefix(value) {
	return type(value) == 'string' && match(value, PREFIX) ? true : false;
};

/** Whether `value` is a legal pool id: lowercase, starting with a letter, 1-31
 * characters, letters/digits/underscore after the first - the `POOL_ID`
 * pattern above. False for anything that is not a string, or does not match. */
export function validPoolId(value) {
	return type(value) == 'string' && match(value, POOL_ID) ? true : false;
};

/** Whether `value` is a legal firewall zone name: 1-11 letters, digits or
 * underscores - the `ZONE` pattern above, capped at 11 because fw3 capped
 * zone names there and a name both firewalls take is one that survives a
 * downgrade nobody planned. False for anything that is not a string, or does
 * not match. */
export function validZone(value) {
	return type(value) == 'string' && match(value, ZONE) ? true : false;
};

/** Whether fw4 reads a zone name `validZone` takes as a name: it refuses one
 * that starts with a digit (`ZONE_NAME` in `api/firewall.uc`), which is the one
 * thing `ZONE` lets through and fw4 does not. Not part of `validZone`, because
 * that one judges STORED records too, and a pool that an earlier release stored
 * with such a name would then be gone from the list. */
export function fw4Zone(value) {
	return !match(value, /^[0-9]/);
};

function isIp6(value) {
	// Hex groups and colons, at least one colon, no whitespace. Deliberately
	// permissive: the router's resolver is the authority, and refusing a legal
	// spelling would be worse than passing one dnsmasq then refuses loudly.
	if (!match(value, /^[0-9a-fA-F:.]{2,45}$/))
		return false;

	return index(value, ':') >= 0;
};

/**
 * Whether this is an address a resolver could be reached at.
 *
 * The IPv4 half is `bm.lib.ipv4.validIp`, which is `pppoe/config.uc:163-174`
 * moved to the library at T27 with one difference: it reads its argument
 * through `text()`, so a value with whitespace round it is trimmed rather than
 * refused. Nothing reaches here untrimmed - `listOf` above trims every entry -
 * so the two answer identically on every value this gate is asked about.
 */
export function validDns(value) {
	return validIp(value) || isIp6(value);
};

/**
 * Whether this is a MAC address, spelled the one way pppd takes it.
 *
 * DELIBERATELY NOT `bm.lib.mac.normalizeMac`, which also accepts `aa-bb-...`
 * and lowercases. That one exists to read a MAC somebody else wrote; this one
 * gates a MAC this package is about to WRITE into `option ac_mac`, and every
 * byte it accepts is a byte pppd has to take. Widening the write gate to the
 * read gate's spelling would let a dash-spelled address be committed to flash
 * and fail on the next dial, which is the shape of defect §4 convention 3
 * exists to stop.
 */
export function validMac(value) {
	return type(value) == 'string' &&
		match(value, /^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$/) ? true : false;
};

/** The option written for a boolean. UCI has no booleans, only spellings. */
export function bit(value) {
	return value ? '1' : '0';
};
