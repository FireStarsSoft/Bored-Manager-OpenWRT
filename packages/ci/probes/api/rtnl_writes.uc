// §4.9's four rule writes, the verify pass and `apply()`, against
// `packages/ci/fakes/rtnl.uc`. Split from `./rtnl.uc` for the buffering reason
// that file's header gives.
//
// THE WRITE DISCIPLINE IS WHAT THIS FILE IS ABOUT. `rtnl.request` answers
// `null` for a write the kernel TOOK and `false` for one it refused
// (`ucode-src/lib/rtnl.c:3554-3564`), so the natural `if (!ok)` reads every
// rule this package has ever written as a rule it could not write. The
// assertions below are the two halves of what separates them: the `=== false`
// branch, and a socket cleared before every send.
//
// WHAT IT IS NOT EVIDENCE FOR: there is no errno. The module answers a STRING
// built from `strerror()` (`rtnl.c:3358`) and exports no number at all, so
// `apply()`'s 17 below is this tree translating the sentence "File exists" -
// C-locale English - not the kernel handing over a number. And the refusal
// sentences the four writes log are at `debug`, which is gated on BM_DEBUG
// (`bm/lib/log.uc:96-105`) and which a probe may not assert around, so the
// kernel's own words are read here one layer lower instead.

import * as rtnl from 'bm.api.rtnl';
import * as log from 'bm.lib.log';

import * as kernel from 'rtnl';

import { check, says, report } from 'probe';

log.capture();

const C = kernel.const;

check('the fake kernel is attached', rtnl.attach({ rtnl: kernel }), true);

// ---------------------------------------------------------- the four writes

kernel.setRules([]);

check('an add lands', rtnl.add(100, '10.0.0.7/32', 201), true);
check('and the kernel is holding it afterwards', length(kernel.kernelRules()), 1);
check('with FR_ACT_TO_TBL on it, without which the kernel takes no rule at all',
	kernel.kernelRules()[0].action, C.FR_ACT_TO_TBL);

// What the api is about to be handed, read one layer lower: `request` really
// answers `false` for the duplicate and the socket really holds EEXIST.
check('THE KERNEL ANSWERS false FOR A DUPLICATE, which is the one road out of request() that is not null',
	kernel.request(C.RTM_NEWRULE, C.NLM_F_CREATE | C.NLM_F_EXCL,
		{ family: C.AF_INET, priority: 100, src: '10.0.0.7/32', table: 201, action: C.FR_ACT_TO_TBL }),
	false);
says('and the socket holds EEXIST in the kernel\'s own words', kernel.error(), /File exists/);

// Both halves of `complaint()` see this one: `request` answered `false` AND
// the socket holds the words. The road where only `=== false` can tell -
// STATE_ERROR with an empty slot - is `./rtnl_errors.uc`, because the fake
// kernel cannot be asked for it.
check('A SECOND ADD OF THE SAME RULE IS REFUSED', rtnl.add(100, '10.0.0.7/32', 201), false);

check('the rule is removed by the same four fields the add used',
	rtnl.remove(100, '10.0.0.7/32', 201), true);
check('and the kernel holds nothing', length(kernel.kernelRules()), 0);

// A delete carries the WHOLE selector, because the kernel matches a delete
// against what it is given: two rules at one priority is a state the kernel
// allows, and deleting by priority alone would take away whichever of them it
// found first. THE ORDER OF THE TWO IS THE POINT - the rule the delete names
// is seeded SECOND, so a delete carrying only the priority takes the other
// one. Seeded the other way round both roads remove the same rule and the
// assertions below cannot tell them apart (`fakes/rtnl.uc:258-260`
// `findByPriority` when neither selector is given).
kernel.setRules([
	{ priority: 100, src: '10.0.0.8/32', table: 201, action: C.FR_ACT_TO_TBL },
	{ priority: 100, src: '10.0.0.7/32', table: 201, action: C.FR_ACT_TO_TBL }
]);

check('one of two rules at one priority is removed', rtnl.remove(100, '10.0.0.7/32', 201), true);
check('AND THE OTHER ONE IS STILL THERE - a delete that named only the priority would have taken a rule somebody else put at that number',
	length(kernel.kernelRules()), 1);
check('and it is the one the delete did not name', kernel.kernelRules()[0].src, '10.0.0.8/32');

kernel.setRules([]);

// Why every write clears the socket first. `rtnl.error()` is one-shot, so a
// complaint nobody read stays there until somebody does - and the next write
// is the one that reads it. Staged on purpose: a delete of a rule that is not
// there, sent past the api so nothing consumes the message, then a good add.
kernel.request(C.RTM_DELRULE, 0,
	{ family: C.AF_INET, priority: 777, src: '10.0.0.77/32', table: 1, action: C.FR_ACT_TO_TBL });

check('A COMPLAINT NOBODY READ IS NOT THE NEXT WRITE\'S FAILURE - every write clears the socket before it sends',
	rtnl.add(102, '10.0.0.9/32', 201), true);
check('and the rule it reported really landed', length(kernel.kernelRules()), 1);
check('the staged rule comes back off', rtnl.remove(102, '10.0.0.9/32', 201), true);

// FRA_DST carries the mask. A rule written `to 203.0.113.10/24` asks the
// kernel to match the whole /24, and a reader expecting a host route gets that
// wrong in the one direction nothing notices.
check('a destination rule is written', rtnl.addDest(30000, '203.0.113.10/24', 202), true);
check('AND ITS MASK REACHES THE KERNEL AS GIVEN - FRA_DST is a prefix selector, not an address',
	kernel.kernelRules()[0].dst, '203.0.113.10/24');
check('with no source selector on it, which is what makes it a third shape',
	kernel.kernelRules()[0].src, '');
check('and it comes off again', rtnl.removeDest(30000, '203.0.113.10/24', 202), true);

// That a rule of this shape can be VERIFIED is `./rtnl_sets.uc`'s, beside the
// `diff()` it has to agree with.

// --------------------------------------------- the write that is not kept
//
// `setDropAdds` is the one thing a real kernel will not do on request: accept
// the write, report no error, and not hold the rule. It is what the verify
// pass was written for.

kernel.setRules([]);
kernel.setDropAdds(true);

check('an add the kernel accepts and does not keep still answers true - nothing in the return value can tell',
	rtnl.add(101, '10.0.0.8/32', 201), true);
check('and the kernel is holding nothing', length(kernel.kernelRules()), 0);

let verified = rtnl.verifyPresent([ { pref: 101, cidr: '10.0.0.8/32', table: 201 } ]);

check('verifyPresent is what notices, in one dump for the whole set', length(verified.missing), 1);
check('with nothing counted as present', length(verified.present), 0);
check('and read true, because the dump itself answered', verified.read, true);

kernel.setDropAdds(false);

// A dump that did not answer is not a router with no rules.
kernel.setRulesReadable(false);

check('a dump that failed answers null, never an empty list', rtnl.rules(), null);
check('usable() says so in one line at start-up', rtnl.usable(), false);
check('and verifyPresent answers read false rather than reporting every write as lost',
	rtnl.verifyPresent([ { pref: 1, cidr: '10.0.0.1/32', table: 1 } ]).read, false);
check('with nothing in missing, because a failed dump is evidence about no rule',
	length(rtnl.verifyPresent([ { pref: 1, cidr: '10.0.0.1/32', table: 1 } ]).missing), 0);

kernel.setRulesReadable(true);

// ------------------------------------------------------------------ apply
//
// The batch half of the seam: one answer per op, in the order they were given.

kernel.setRules([]);

let codes = rtnl.apply([
	[ 'add', 'src', 100, '10.0.0.7/32', 201 ],
	[ 'add', 'src', 100, '10.0.0.7/32', 201 ],
	[ 'add', 'dst', 30000, '203.0.113.0/24', 202 ],
	[ 'del', 'src', 100, '10.0.0.7/32', 201 ],
	[ 'nonsense' ]
]);

check('apply answers 0 for a write the kernel took', codes[0], 0);
check('EEXIST comes back as its errno, translated out of the sentence strerror wrote',
	codes[1], 17);
check('a destination op is the other payload builder, and lands', codes[2], 0);
check('the delete is taken', codes[3], 0);
check('and an op this file cannot read is -1 without a netlink round trip at all',
	codes[4], -1);
check('the kernel is left holding exactly the destination rule', length(kernel.kernelRules()), 1);

report();
