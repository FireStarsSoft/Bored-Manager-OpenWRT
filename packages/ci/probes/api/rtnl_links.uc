// §4.9's `RTM_GETLINK` and `RTM_GETADDR` dumps and the AddrSet handle, against
// `packages/ci/fakes/rtnl.uc` and the link/address storage it dispatches into
// (`packages/ci/fakes/rtnl_links.uc`).
//
// WHAT THIS PROBE IS NOT EVIDENCE FOR. `bm/api/rtnl_links.uc`'s header lists
// it; the two that shape this file:
//
//   1. THE FIXTURES ARE A TRANSCRIPTION, NOT A KERNEL. `linkEntry`/`addrEntry`
//      are built from `ucode-src/lib/rtnl.c:757-786` and `:1168-1181`'s
//      attribute tables by hand, so every field name below is this repository
//      agreeing with itself about what a dump carries.
//
//   2. THE FAKE ALWAYS ANSWERS `flags` AS AN INTEGER. A real change
//      notification can carry `[flags, mask]` instead (`rtnl.c:3220-3236`,
//      because `ifi_change` is non-zero on one), so that arm is reached below
//      by seeding an entry with the array shape directly rather than by any
//      route a probe could take through `emit()`.

import * as links from 'bm.api.rtnl_links';
import * as rtnl from 'bm.api.rtnl';
import * as log from 'bm.lib.log';

import * as kernel from 'rtnl';
import * as store from 'rtnl_links';

import { check, says, report } from 'probe';
import { isRefusal, reasonOf } from 'bm.lib.errors';

log.capture();

const C = kernel.const;

check('the facade attaches the link file with the other three', rtnl.attach({ rtnl: kernel }), true);

// ------------------------------------------------------------------- links
//
// `dev` and `ifname` both, because they come from different places: `dev` is
// `if_indextoname()` over `ifi_index` and `ifname` is the raw `IFLA_IFNAME`
// string. A device renamed between the two is a thing a reader is entitled to
// see rather than have chosen for it.

store.setLinks([
	store.linkEntry('br-lan', { address: '00:11:22:33:44:55' }),
	store.linkEntry('wan', { address: '00:11:22:33:44:66' }),
	store.linkEntry('wan2', { up: false })
]);

let seen = rtnl.dumpLinks();

check('every device the kernel holds comes back', length(seen), 3);
// AF_UNSPEC (0), not AF_INET. A family filter on a LINK dump answers only the
// devices carrying an address of that family, so asking AF_INET here would
// hide every device with no IPv4 on it - on a router, silently. The fake does
// not filter; it records what it was asked, which is the argument under test.
check('THE LINK DUMP ASKS FOR AF_UNSPEC - a family filter on a link dump hides every device carrying no address of that family',
	kernel.familyAsked('link'), 0);
check('the device name is kept', seen[0].dev, 'br-lan');
check('and so is IFLA_IFNAME beside it, because they are two different fields',
	seen[0].ifname, 'br-lan');
check('the MAC is read off IFLA_ADDRESS', seen[1].mac, '00:11:22:33:44:66');
check('an up device says so', seen[1].up, true);
check('and carries a carrier', seen[1].carrier, true);
check('A DEVICE THAT IS ADMINISTRATIVELY DOWN HAS NO CARRIER AND IS NOT up - two facts, not one',
	sprintf('%s/%s', seen[2].up, seen[2].carrier), 'false/false');

// Trap 1: `DT_FLAGS` answers an integer when `ifi_change` is zero - which is
// every dump - and `[flags, mask]` when it is not, which is a change
// notification. A reader doing `flags & IFF_UP` on the second would be masking
// an array.
store.setLinks([ {
	family: 0,
	type: 1,
	dev: 'wan',
	ifname: 'wan',
	flags: [ 65601, 65601 ],
	mtu: 1500,
	address: '00:11:22:33:44:66',
	operstate: 6
} ]);

let changed = rtnl.dumpLinks();

check('THE TWO-ELEMENT flags SHAPE IS READ AS ITS FIRST ELEMENT - a notify carries [flags, mask] where a dump carries an integer',
	changed[0].up, true);
check('and the carrier falls back to the IFF_LOWER_UP bit when IFLA_CARRIER was not sent',
	changed[0].carrier, true);

// --------------------------------------------------------------- addresses

store.setAddrs([
	store.addrEntry('br-lan', '10.0.0.1/24'),
	store.addrEntry('wan', '203.0.113.5/24'),
	store.addrEntry('wan', '198.51.100.9/32')
]);

let addrs = rtnl.dumpAddrs();

check('every address comes back', length(addrs), 3);
check('and the address dump asks for AF_INET, because this package is IPv4 throughout and cannot read a v6 cidr',
	kernel.familyAsked('addr'), C.AF_INET);
check('the address arrives carrying its mask in one string', addrs[0].cidr, '10.0.0.1/24');
check('AND ITS ADDRESS HALF IS SPLIT OUT HERE - a caller matching 10.0.0.1 against the raw field would match nothing on every router',
	addrs[0].ip, '10.0.0.1');
check('the device it sits on is kept', addrs[0].dev, 'br-lan');

let set = rtnl.addrs4();

check('the AddrSet holds them all', set.count(), 3);
check('byDev answers one device\'s addresses', length(set.byDev('wan')), 2);
check('and nothing for a device that has none', length(set.byDev('lan9')), 0);
check('byIp finds an address by its address half', length(set.byIp('203.0.113.5')), 1);
check('and finds the same one when the caller passes the whole cidr',
	length(set.byIp('203.0.113.5/24')), 1);
check('the snapshot is ordered by device then address, from a key and no comparator',
	sprintf('%s,%s,%s', set.all()[0].dev, set.all()[1].dev, set.all()[2].dev),
	'br-lan,wan,wan');

// Trap 2: there is no ifindex in either dump. `DT_NETDEV` answers
// `if_indextoname()` on the way out (`rtnl.c:3109-3116`), so an int is a
// question this backend cannot answer, however often it is asked - which is a
// REFUSAL and not a null (`packages/docs/layers.md#anchor:api-answers`). Three
// facts want three values here and the assertions below hold all three apart:
// "no addresses on that device" is `[]`, "the socket said nothing" is the
// `null` `addrs4()` itself answers further down, and "this backend can never
// answer that" is `{ok:false, reason:'no-ifindex'}`. A caller that tested for
// null used to catch all three.
let byIndex = set.byIfindex(2);

check('BY-IFINDEX WITH A NUMBER IS REFUSED - the ucode backend never sees an ifindex at all',
	isRefusal(byIndex), true);
says('AND THE REFUSAL IS NOT A null, so it is not the socket having said nothing',
	reasonOf(byIndex), /^no-ifindex$/);
check('and it carries the number back, so a caller can say which one it asked about',
	byIndex.asked, 2);
says('and says so where somebody looking for the empty list will find it',
	log.find(/byIfindex/), /if_indextoname/);
check('with a device name it answers properly, which is what the seam name means here',
	length(set.byIfindex('wan')), 2);

// ------------------------------------------------------- a dump that failed
//
// The fake's storage always answers an array, so the null road is reached by
// attaching a module whose `request` answers nothing - a busy socket. Null,
// never an empty list: "this router has no devices" is not a thing this
// package may conclude from a socket that did not reply.
check('a stand-in module attaches to the link file alone',
	links.attach({ rtnl: { request: function(a, b, c) { return null; }, error: function() { return 'Socket is busy'; } } }),
	true);

check('a link dump that did not answer is null, never an empty list', rtnl.dumpLinks(), null);
check('and so is an address dump', rtnl.dumpAddrs(), null);
check('and the AddrSet is null rather than an empty handle', rtnl.addrs4(), null);

check('the fake kernel goes back on', rtnl.attach({ rtnl: kernel }), true);
check('and the dumps answer again', length(rtnl.dumpAddrs()), 3);

report();
