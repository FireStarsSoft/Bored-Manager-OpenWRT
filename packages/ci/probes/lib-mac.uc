// Normalising a device address, and the hash two pools depend on not moving.
//
// The dash spelling the design names is the whole reason `normalizeMac` is in
// lib rather than left where it was. `bm/wanbind/leases.uc:57` reads colons only, so
// `bm/wanbind/config.uc:497` and `bm/wanbind/service.uc:3298` each do the `replace(/-/g,
// ':')` by hand before calling it - and `bm/wanbind/config.uc:487-494` records what
// happened when only one of them did: `AA-BB-CC-DD-EE-01` is the spelling a
// Windows dialog hands out, `bind_check` refused it, and `bind` then made the
// binding anyway. A check that says no to a write that says yes is worse than
// either answer on its own.
//
// `fnv1a` gets golden values rather than properties, because it is not a hash
// of convenience: `pool_naming.macFor` derives the MAC a member dials with
// from it, deterministically and without storing it, so the same pool has to
// land on the same address after a reboot. A changed constant here is every
// member of every pool dialling from a new address at once.

import { normalizeMac, bindableMac, fnv1a } from 'bm.lib.mac';

import { check, report } from 'probe';

// ----------------------------------------------------------- normalizeMac()

check('a lower-case colon MAC is already the spelling', normalizeMac('aa:bb:cc:dd:ee:01'),
	'aa:bb:cc:dd:ee:01');
check('capitals are lowered', normalizeMac('AA:BB:CC:DD:EE:01'), 'aa:bb:cc:dd:ee:01');
check('whitespace around one is trimmed', normalizeMac('  aa:bb:cc:dd:ee:01 '),
	'aa:bb:cc:dd:ee:01');

// The vector the design names.
check('a dash-spelled MAC is read - the Windows dialog spelling',
	normalizeMac('AA-BB-CC-DD-EE-01'), 'aa:bb:cc:dd:ee:01');
check('and a lower-case dash spelling too', normalizeMac('aa-bb-cc-dd-ee-01'),
	'aa:bb:cc:dd:ee:01');
check('and one written with both separators', normalizeMac('AA-BB:CC-DD:EE:01'),
	'aa:bb:cc:dd:ee:01');

check('five pairs are not a MAC', normalizeMac('aa:bb:cc:dd:ee'), '');
check('seven are not either', normalizeMac('aa:bb:cc:dd:ee:01:02'), '');
check('a single hex digit in a pair is not a MAC', normalizeMac('a:bb:cc:dd:ee:01'), '');
check('nor is a non-hex letter', normalizeMac('gg:bb:cc:dd:ee:01'), '');
check('an unseparated string of hex is not a MAC', normalizeMac('aabbccddee01'), '');
check('an empty string is not a MAC', normalizeMac(''), '');
check('null is not a MAC', normalizeMac(null), '');
check('and a number is not a MAC', normalizeMac(112233), '');

// ------------------------------------------------------------ bindableMac()

check('a device this router may bind', bindableMac('aa:bb:cc:dd:ee:01'), true);
check('written with dashes, it is the same device', bindableMac('AA-BB-CC-DD-EE-01'), true);
check('the all-zero address names nobody', bindableMac('00:00:00:00:00:00'), false);
check('and neither does the broadcast address', bindableMac('ff:ff:ff:ff:ff:ff'), false);
check('in capitals it is still the broadcast address',
	bindableMac('FF:FF:FF:FF:FF:FF'), false);
check('something that is not a MAC is not bindable', bindableMac('nope'), false);
check('nor is null', bindableMac(null), false);
check('and the answer is a bool, not a length',
	type(bindableMac('aa:bb:cc:dd:ee:01')), 'bool');

// The half the type assertion above does not cover, and the half that moved:
// `config.uc:485-487` is `length(mac) && …`, so its falsy answer is the int 0.
// `probe.check` compares with `!=`, and `0 != false` is false on the pinned
// build, so every value assertion above passes either way - this is the only
// line that can tell them apart.
check('and a bool when it says no, where config.uc:485 answers the int 0',
	type(bindableMac('nope')), 'bool');
check('the same for an empty string', type(bindableMac('')), 'bool');

// ------------------------------------------------------------------ fnv1a()
//
// The offset basis is the answer for an empty input by definition, and the
// three below are the reference values for the strings FNV-1a is published
// with. A constant typed wrongly reds here rather than in a pool's MAC.

check('the empty string hashes to the offset basis', fnv1a(''), 2166136261);
check('the letter a hashes to its published value', fnv1a('a'), 3826002220);
check('and foobar hashes to its published value', fnv1a('foobar'), 3214735720);
check('the answer stays inside 32 bits', fnv1a('a much longer string than that one'),
	fnv1a('a much longer string than that one') & 0xffffffff);
check('and it is an int, never a double', type(fnv1a('foobar')), 'int');
// Pinned to the value rather than compared with itself: `fnv1a(x) == fnv1a(x)`
// is a pure function against itself with one input and cannot fail, so it was
// asserting nothing. This is the hash `pool_naming.macFor` derives the address
// of pool `fpt`, VLAN 101 from - a changed constant lands here.
check('the pool fpt|101 hashes to the value its members dial from',
	fnv1a('fpt|101'), 1626787577);
check('and two pools on one carrier differ',
	fnv1a('aa:bb:cc:dd:ee:01|poolone') != fnv1a('aa:bb:cc:dd:ee:01|pooltwo'), true);
check('a non-string hashes as the empty string rather than raising',
	fnv1a(null), 2166136261);

report();
