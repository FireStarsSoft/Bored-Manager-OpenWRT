// The address arithmetic every layer above shares, against golden vectors.
//
// `wanbind-range.uc` already asserts the same block lists through
// `bm.wanbind.wans`, and deliberately still does: until T27 retires that copy,
// two files compute the catch-all an instance writes, and the probe that would
// notice them drifting apart is one that asserts on both. The vectors below are
// the same ones for exactly that reason - if this file and that one ever
// disagree on a block list, one of the two copies has moved.
//
// One thing this file carries that the module could not. `bm/lib/ipv4.uc` is at
// exactly 200 of the 200-line lib ceiling (`packages/docs/layers.md#anchor:counting-lines`), a row
// no task may raise because that document's allowlist may not grow, so the
// widening the port introduced - every entry point reads its argument through
// `uci_values.text()`, which trims, where the `wans.uc` originals matched the
// raw string - is recorded here as assertions instead of there as a comment. An
// assertion is the stronger of the two anyway: a comment cannot go red.
//
// Why the sign bit gets a section of its own: ucode's bitwise operators are
// signed 64-bit, so a mask built by shifting makes every address from 128.0.0.0
// up compare as negative, and the first block of a range starting there comes
// back as 0.0.0.0/0 - a fail-closed catch-all over the entire internet, written
// by an instance somebody scoped to ten addresses. Nothing in `bm.lib.ipv4`
// shifts, and these are the cases that prove it.

import {
	validIp, ipToInt, intToIp, network, contains, rangeCidrs, inRange,
	hostAddress, prefixOf, bindableIp
} from 'bm.lib.ipv4';

import { check, report } from 'probe';

function blocks(from, to) {
	return join(' ', rangeCidrs(from, to));
}

// ---------------------------------------------------------------- validIp()

check('an address is one', validIp('192.168.1.1'), true);
check('the lowest is one', validIp('0.0.0.0'), true);
check('the highest is one', validIp('255.255.255.255'), true);
check('and the whitespace around one is ignored', validIp('  10.0.0.1 '), true);
check('an octet past 255 is not an address', validIp('10.0.0.256'), false);
check('three octets are not an address', validIp('10.0.0'), false);
check('five are not either', validIp('10.0.0.1.2'), false);
check('a four-digit octet is not an address - the {1,3} bound leases.uc has',
	validIp('0001.2.3.4'), false);
check('a word is not an address', validIp('ten.0.0.1'), false);
check('an empty string is not an address', validIp(''), false);
check('null is not an address', validIp(null), false);
check('a number is not an address', validIp(16777217), false);

// -------------------------------------------------------- ipToInt/intToIp()

check('the lowest address is nought', ipToInt('0.0.0.0'), 0);
check('and the highest is 2^32 - 1', ipToInt('255.255.255.255'), 4294967295);
check('a private address is its arithmetic value', ipToInt('192.168.1.1'), 3232235777);
check('the sign bit is just another bit', ipToInt('128.0.0.0'), 2147483648);
check('and the address above it', ipToInt('200.0.0.1'), 3355443201);
check('what is not an address is null, never nought', ipToInt('nope'), null);
check('and a four-digit octet agrees with validIp', ipToInt('0001.2.3.4'), null);

// `999` gets past the `{1,3}` bound, so the octet test inside `ipToInt` is the
// whole of the header's promise that `validIp(x)` and `ipToInt(x) !== null` are
// one question. Without it `10.0.0.256` reads as 167772416, `network` of it is
// 10.0.1.0/24, and a range ending there fences off a block in a neighbouring
// /24 that nobody scoped - while `validIp` goes on saying it is not an address.
check('and an octet past 255 agrees with validIp - one question, not two',
	ipToInt('10.0.0.256'), null);
check('a range whose end is not an address has no blocks at all',
	length(rangeCidrs('10.0.0.250', '10.0.0.256')), 0);
check('ipToInt answers an int when it answers at all',
	type(ipToInt('10.0.0.1')), 'int');

check('and back again', intToIp(3232235777), '192.168.1.1');
check('across the sign bit', intToIp(2147483648), '128.0.0.0');
check('at the very top', intToIp(4294967295), '255.255.255.255');
check('at the very bottom', intToIp(0), '0.0.0.0');
check('a number that is not an address is the empty string', intToIp(4294967296), '');
check('a negative one too', intToIp(-1), '');
check('and so is a string', intToIp('3232235777'), '');

// ---------------------------------------------------------------- network()

check('a host address plus a mask is its network', network('10.0.0.7', 24), '10.0.0.0/24');
check('a /32 is the address itself', network('10.0.0.7', 32), '10.0.0.7/32');
check('a /0 is the whole internet', network('10.0.0.7', 0), '0.0.0.0/0');
check('and a /0 above the sign bit is still the whole internet, not half of it',
	network('200.1.2.3', 0), '0.0.0.0/0');
check('a /1 above the sign bit is the top half', network('200.1.2.3', 1), '128.0.0.0/1');
check('a mask sent as text is read', network('10.0.0.7', '24'), '10.0.0.0/24');
check('and the prefix rendered is the parsed number, not the text handed in',
	network('10.0.0.7', ' 24 '), '10.0.0.0/24');
check('a mask past 32 is refused', network('10.0.0.7', 33), null);
check('a negative mask is refused', network('10.0.0.7', -1), null);
check('a mask that is not a number is refused', network('10.0.0.7', 'x'), null);
check('and an address that is not one', network('nope', 24), null);

// --------------------------------------------------------------- contains()

check('a host is inside its own network', contains('10.0.0.0/24', '10.0.0.7'), true);
check('the network address is inside it', contains('10.0.0.0/24', '10.0.0.0'), true);
check('the broadcast address is too', contains('10.0.0.0/24', '10.0.0.255'), true);
check('the address after it is not', contains('10.0.0.0/24', '10.0.1.0'), false);
check('a /0 contains everything, sign bit included',
	contains('0.0.0.0/0', '200.0.0.1'), true);
check('a cidr that is not one contains nothing', contains('10.0.0.0', '10.0.0.7'), false);
check('a prefix past 32 contains nothing', contains('10.0.0.0/33', '10.0.0.7'), false);
check('and the answer is a bool, not a length or a 1', type(contains('10.0.0.0/24', '10.0.0.7')),
	'bool');

// ------------------------------------------- the widening, recorded as a test
//
// `bm/wanbind/wans.uc:481` matches the cidr raw and `:500` the rule raw; every entry point
// here reads through `text()` first, which trims. The three below are false and
// null there, and are what they say here. No live caller passes an untrimmed
// value - `lanCidr` builds its cidr out of `network()`,
// `bm/wanbind/model/monitor_classify.uc:654` out of
// `int(parts[2])` - so nothing moves today, and T27's shims inherit a decision
// somebody wrote down rather than a difference somebody has to find.

check('a cidr with whitespace around it is read here, where wans.uc:382 refuses it',
	contains(' 10.0.0.0/24 ', '10.0.0.7'), true);
check('and an address with whitespace, where wans.uc:209 answers null',
	network('  10.0.0.7 ', 24), '10.0.0.0/24');
check('and a rule with whitespace, where wans.uc:397 answers null',
	hostAddress('  10.0.0.7/32'), '10.0.0.7');

// ------------------------------------------------------------- rangeCidrs()

check('an address is itself', blocks('10.0.0.7', '10.0.0.7'), '10.0.0.7/32');
check('a whole /24 is one block', blocks('192.168.1.0', '192.168.1.255'), '192.168.1.0/24');
check('an awkward range is the minimal cover', blocks('10.0.0.10', '10.0.0.20'),
	'10.0.0.10/31 10.0.0.12/30 10.0.0.16/30 10.0.0.20/32');
check('and a DHCP pool that starts at .100', blocks('192.168.1.100', '192.168.1.199'),
	'192.168.1.100/30 192.168.1.104/29 192.168.1.112/28 192.168.1.128/26 192.168.1.192/29');

// The sign-bit case the design names. A shifted mask makes 200.0.0.0 negative,
// and the widening loop then finds every prefix acceptable: the first block
// comes back as 0.0.0.0/0 and an instance scoped to four addresses has just
// written a catch-all over the internet.
check('the top half of the address space is not special',
	blocks('200.0.0.0', '200.0.0.3'), '200.0.0.0/30');
check('nor is a range that spans the sign bit', blocks('127.255.255.255', '128.0.0.0'),
	'127.255.255.255/32 128.0.0.0/32');
check('the whole address space is one block', blocks('0.0.0.0', '255.255.255.255'),
	'0.0.0.0/0');

// 0.0.0.1 - 255.255.255.254 is the worst case any IPv4 range has, and it is
// what the file's "at most 62 blocks" claim means. The guard loop stops at 64,
// so a range needing 63 would come back empty rather than partial.
check('the widest range that is not the whole space needs 62 blocks and no more',
	length(rangeCidrs('0.0.0.1', '255.255.255.254')), 62);

check('a range that runs backwards has no blocks',
	length(rangeCidrs('10.0.0.20', '10.0.0.10')), 0);
check('nor has one that is not addresses', length(rangeCidrs('10.0.0.x', '10.0.0.20')), 0);
check('nor one with no end', length(rangeCidrs('10.0.0.10', null)), 0);

// ----------------------------------------------------------------- inRange()

check('membership is inclusive at the bottom', inRange('10.0.0.10', '10.0.0.20', '10.0.0.10'), true);
check('and at the top', inRange('10.0.0.10', '10.0.0.20', '10.0.0.20'), true);
check('and excludes what is above', inRange('10.0.0.10', '10.0.0.20', '10.0.0.21'), false);
check('and what is below', inRange('10.0.0.10', '10.0.0.20', '10.0.0.9'), false);
check('a range across the sign bit still holds its own addresses',
	inRange('127.255.255.250', '128.0.0.5', '128.0.0.1'), true);
check('an address that is not one is in no range',
	inRange('10.0.0.10', '10.0.0.20', 'nope'), false);
check('and membership is a bool, not a 1', type(inRange('10.0.0.10', '10.0.0.20', '10.0.0.10')),
	'bool');
check('validIp answers a bool too', type(validIp('10.0.0.1')), 'bool');
check('and a bool when it says no', type(validIp('nope')), 'bool');

// --------------------------------------------- hostAddress/prefixOf/bindable

check('a client rule carries its address', hostAddress('10.0.0.7/32'), '10.0.0.7');
check('a subnet rule is not a client', hostAddress('10.0.0.0/24'), null);
check('and neither is a bare address', hostAddress('10.0.0.7'), null);

// Both anchors carry weight, and neither has a vector without these two.
// `hostAddress` is what turns a live nft rule back into a client address, so a
// leading anchor dropped would read one out of a whole rule line; a `prefixOf`
// without its `$` would read a prefix out of the middle of one.
check('a rule with anything before the address is not a client rule',
	hostAddress('ip saddr 10.0.0.7/32'), null);
check('a prefix that is not at the end is not the prefix',
	prefixOf('10.0.0.0/24 counter'), -1);

check('a prefix length is read off a cidr', prefixOf('10.0.0.0/24'), 24);
check('a /0 reads as nought, not as absent', prefixOf('0.0.0.0/0'), 0);
check('and something with no prefix reads as -1', prefixOf('10.0.0.0'), -1);
check('null reads as -1 too', prefixOf(null), -1);

check('an address a binding may follow', bindableIp('192.168.1.50'), true);
check('with whitespace around it', bindableIp(' 192.168.1.50 '), true);
check('the unspecified address names nobody', bindableIp('0.0.0.0'), false);
check('and neither does the broadcast address', bindableIp('255.255.255.255'), false);
check('nor does something that is not an address at all', bindableIp('nope'), false);
check('nor null', bindableIp(null), false);
check('bindableIp answers a bool, not the length of anything',
	type(bindableIp('nope')), 'bool');

// Recorded, not blessed. `bindableIp` compares the dotted **text** against
// '0.0.0.0', exactly as `bm/wanbind/config.uc:480-483` does, so every other spelling of
// the unspecified address passes both - and `readTarget` (`bm/wanbind/config.uc:516`)
// stores `trim(ipText)` verbatim, so the spelling reaches flash. The port is
// faithful and changing it would change what `bind_check` accepts, which is a
// decision for T27 and not for this file; the vector is here so that whoever
// takes it sees the answer move rather than discovers it on a router.
check('a second spelling of the unspecified address passes, here as in config.uc',
	bindableIp('00.0.0.0'), true);
check('and an octal-looking address is read as decimal, as ipToInt reads it',
	bindableIp('010.0.0.1'), true);

report();
