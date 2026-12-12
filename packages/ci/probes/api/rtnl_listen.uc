// §4.9's `listen`, against `packages/ci/fakes/rtnl.uc`. Split from `./rtnl.uc`
// for the buffering reason that file's header gives - and this file is where
// the split matters most, because every assertion here is accompanied by an
// `err` line on the same pipe.
//
// THIS IS THE ONE C CALLBACK NOTHING IN THIS TREE GUARDS. `cb_listener_event`
// (`ucode-src/lib/rtnl.c:3693-3699`) calls `uloop_end()` outright when the
// callback raises, with no VM registry handler consulted - where
// `uc_uloop_vm_call` (`ucode-src/lib/uloop.c:127-129`) and `uc_ubus_vm_handle_exception`
// (`ucode-src/lib/ubus.c:604-624`) both look for one first. So `uloop.guard` and
// `ubus.guard` are not a floor here, and `api/rtnl.listen`'s try/catch is the
// whole of the protection.
//
// WHAT IT IS NOT EVIDENCE FOR: there is no loop. "The loop keeps running" is
// asserted below as "the exception never left `listen`, and the next listener
// on the same emission still ran". That this is what keeps a real daemon alive
// rests on the C above, quoted in `bm/api/rtnl.uc`'s header, not on anything
// here.

import * as rtnl from 'bm.api.rtnl';
import * as log from 'bm.lib.log';

import * as kernel from 'rtnl';

import { check, says, report } from 'probe';

log.capture();

const C = kernel.const;

check('the fake kernel is attached', rtnl.attach({ rtnl: kernel }), true);

let seen = [];
let handle = rtnl.listen([ C.RTNLGRP_LINK, C.RTNLGRP_IPV4_IFADDR ],
	[ C.RTM_NEWLINK, C.RTM_NEWADDR ], function(event) { push(seen, event.cmd); });

check('listen registers a listener', (handle != null), true);

kernel.emit(C.RTM_NEWLINK, { dev: 'wan' });
kernel.emit(C.RTM_NEWADDR, { dev: 'wan', address: '203.0.113.5/24' });

check('a link event is delivered', seen[0], C.RTM_NEWLINK);
check('and an address event is delivered too', seen[1], C.RTM_NEWADDR);

// The argument order. `uc_nl_listener` reads (cb, cmds, groups)
// (`rtnl.c:3807-3812`) and ucode does not check arity, so a swap compiles
// clean and delivers every command to every listener - silently.
let narrow = [];
let narrowHandle = rtnl.listen(null, [ C.RTM_NEWADDR ], function(event) { push(narrow, event.cmd); });

check('a second listener registers', (narrowHandle != null), true);

kernel.emit(C.RTM_NEWLINK, { dev: 'lan' });

check('THE COMMAND LIST REACHED THE cmds SLOT - a listener asking only for RTM_NEWADDR is not called for a link',
	length(narrow), 0);

kernel.emit(C.RTM_NEWADDR, { dev: 'lan', address: '10.0.0.1/24' });

check('and it is called for the address it asked for', length(narrow), 1);

// The fence. `fakes/rtnl_links.uc:280-286` calls a listener's callback with no
// `try` of its own, so an unwrapped callback would come straight back out of
// `emit()` - which is why the emission below is watched from inside a `try`
// rather than simply performed. On the router that same escape is
// `uloop_end()` and the daemon; here it is one boolean, and the boolean is
// what makes this assertion something a planted bug can be caught by rather
// than a probe that dies half way and reports nothing.
// Every earlier registration is forgotten first, so the counts below are
// deliveries to THESE two listeners and not to a pile of them.
kernel.resetListeners();

let after = [];
let reached = [];
let escaped = false;

rtnl.listen(null, null, function(event) { push(reached, event.cmd); die('the listener callback fell over'); });
rtnl.listen(null, null, function(event) { push(after, event.cmd); });

try {
	kernel.emit(C.RTM_NEWROUTE, { table: 254 });
}
catch (e) {
	escaped = true;
}

check('A CALLBACK THAT RAISES NEVER LEAVES api/rtnl.listen - nothing else in this tree covers an rtnl callback, so this fence is the only one there is',
	escaped, false);
check('and the next listener on the same emission still runs', length(after), 1);
says('with the reason and what it would otherwise have cost in the log',
	log.find(/the listener callback raised/), /ends uloop/);

// A SECOND, SEPARATE EMISSION, and this is the assertion the two above cannot
// make between them. A fence that contained the exception and then latched
// itself off passes both of them unchanged: `escaped` is still false, and the
// other listener is a different wrapper that was never asked to survive
// anything. Only a later delivery to the wrapper THAT RAISED can tell "the
// fence held and kept working" from "the fence held and switched off".
kernel.emit(C.RTM_NEWROUTE, { table: 253 });

check('A LATER EMISSION STILL REACHES THE WRAPPER THAT RAISED - the fence contains an exception without disarming itself',
	length(reached), 2);
check('and the listener beside it is still being called too', length(after), 2);

check('a listen with no callback is refused rather than registering nothing quietly',
	rtnl.listen(null, null, 'not a function'), null);

report();
