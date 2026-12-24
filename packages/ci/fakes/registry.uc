// One place that knows every fake's name, so a probe wiring a future `api/`
// file's `attach()` does not have to import all ten of them by hand.
//
// Every `api/*.uc` file the design doc describes takes its OS/router contact
// through one dependency-injection point - `attach(runner)` for `api/shell`
// (§4.1), `attach({bus})` for `api/uci` (§4.5), the same shape for the
// others - so a probe that wants to drive one for real needs to build the
// object the injection point expects and hand it in. That object is always a
// subset of the fakes in this directory, named the same as what `api/x.uc`
// itself would `import * as x from 'x'` on the router. `attach(target,
// names)` is that subset, built once here instead of once per probe.
//
// Static imports only, deliberately: `ucode-src/lib.c:2866-2873` names `require(` the
// one dynamic-import door this tree permits itself, and it is reserved for
// `api/fast`'s optional native seam (§4.10) - test scaffolding reaching for
// the same door to avoid ten import lines would be the thing that rule exists
// to prevent, not an exception to it. Every fake this file can hand out is
// therefore imported here, plainly, and `-L fakes/*.uc` being first on a
// probe's search path (`check-ucode.sh`) is what makes each of these names
// resolve to *this* directory rather than to a real module.

import * as fsFake from 'fs';
import * as uciFake from 'uci';
import * as ubusFake from 'ubus';
import * as uloopFake from 'uloop';
import * as rtnlFake from 'rtnl';
import * as netifdFake from 'netifd';
import * as shellFake from 'shell';
import * as procdFake from 'procd';
import * as dnsmasqFake from 'dnsmasq';
import * as procFake from 'proc';

const NAMED = {
	fs: fsFake,
	uci: uciFake,
	ubus: ubusFake,
	uloop: uloopFake,
	rtnl: rtnlFake,
	netifd: netifdFake,
	shell: shellFake,
	procd: procdFake,
	dnsmasq: dnsmasqFake,
	proc: procFake
};

/**
 * Build `{name: fake}` for the `names` asked for, and - when `target.attach`
 * is a function - call it with that object, the way every future `api/*.uc`
 * file's own injection point expects. Returns the object either way, so a
 * probe that only wants the fakes gathered (nothing to attach yet) can still
 * use this.
 *
 * A name this file does not know about comes back as `null` rather than
 * stopping the whole call - a probe naming a fake that does not exist yet is
 * a probe ahead of this file, and `null` is what its own `attach()` should
 * refuse loudly rather than this one guessing what was meant.
 */
export function attach(target, names) {
	let deps = {};

	for (let name in (type(names) == 'array') ? names : [])
		deps[name] = exists(NAMED, name) ? NAMED[name] : null;

	if (type(target) == 'object' && type(target.attach) == 'function')
		target.attach(deps);

	return deps;
};
