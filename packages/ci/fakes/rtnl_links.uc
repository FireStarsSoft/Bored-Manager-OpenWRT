// Link/address storage and netlink listener delivery, split out of
// `./rtnl.uc` because both together pushed that file past 450 lines - the
// design doc names exactly this combination as the split candidate
// (`packages/docs/architecture.md` section 11, the T07 task description: "rtnl.uc gains
// link/addr dumps and listener emission... split into rtnl_links.uc if it
// goes over 450"). `./rtnl.uc` re-exports `listener`/`emit` thinly, so every
// real caller still reaches them as `rtnl.listener(...)`; this module name is
// this fake's own internal seam and nothing under `packages/*/files` imports
// it directly.
//
// Storage follows `./rtnl.uc`'s own convention: `null` until a probe seeds it
// ("this router was never asked"), an array - possibly empty - once it has
// ("this router was asked and answered"). `RTM_GETLINK`/`RTM_GETADDR` are
// dispatched from `./rtnl.uc`'s `request()`, which is why this file exports
// `dumpLinks`/`dumpAddrs` rather than its own `request()` - one dispatcher,
// same as before T07.

const IFF_UP = 1;         // ucode-src/include/linux/if.h:83
const IFF_RUNNING = 64;   // ucode-src/include/linux/if.h:89
const IFF_LOWER_UP = 65536; // ucode-src/include/linux/if.h:101

// The two ranges `uc_nl_fill_cmds` validates against
// (`ucode-src/lib/rtnl.c:3629-3658`) - and validates *differently*: an array
// entry must be `< __RTM_MAX`, a bare int only `<= 255`, which is the real
// module's own inconsistency, not this file's. `__RTM_MAX` is 115
// (`ucode-src/include/linux/rtnetlink.h:181`, one past `RTM_GETVLAN`=114);
// `__RTNLGRP_MAX` is 34 (`rtnetlink.h:747`, one past `RTNLGRP_BRVLAN`=33) and
// gates `groups`, not `cmds` - see `groupsOk` below.
const RTM_ARRAY_MAX = 115;
const RTM_INT_MAX = 255;
const RTNLGRP_MAX = 34;

let links = null;
let addrs = null;

/** Seed the link table a `RTM_GETLINK` dump will answer with. */
export function setLinks(list) {
	links = (type(list) == 'array') ? list : null;
};

/** What the kernel's link table holds now. */
export function kernelLinks() {
	let out = [];
	for (let one in (type(links) == 'array') ? links : [])
		push(out, { ...one });
	return out;
};

/** Seed the address table a `RTM_GETADDR` dump will answer with. */
export function setAddrs(list) {
	addrs = (type(list) == 'array') ? list : null;
};

/** What the kernel's address table holds now. */
export function kernelAddrs() {
	let out = [];
	for (let one in (type(addrs) == 'array') ? addrs : [])
		push(out, { ...one });
	return out;
};

/**
 * One `RTM_GETLINK` entry, the fields the link attribute table exports under
 * (`ucode-src/lib/rtnl.c:757-786`): `dev`/`ifname` both carry the interface
 * name (`dev` is `DT_NETDEV` over the kernel ifindex, `ifname` the raw
 * `IFLA_IFNAME` string - a real dump carries both and this fake does too,
 * rather than making a probe guess which one a future reader will use),
 * `flags` is the standard `IFF_*` bitmask (`ucode-src/include/linux/if.h:83-101` - vendored in
 * this tree, unlike the rtnetlink flags rtnl.uc's own header cites), and
 * `address` is the MAC. `opts.up === false` clears `IFF_UP`/`RUNNING`/
 * `LOWER_UP` and turns `carrier` off - a link a probe wants "present but
 * down", which is what `api/netifd.devices()`'s `up`/`carrier` distinction
 * (§4.8) needs a fixture for.
 */
export function linkEntry(ifname, opts) {
	let o = (type(opts) == 'object') ? opts : {};
	let up = (o.up !== false);

	return {
		family: 0,
		type: 1, // ARPHRD_ETHER - every device this package names is an Ethernet-shaped one (a VLAN sub-interface, a pppoe-* l3 device)
		dev: ifname,
		ifname: ifname,
		flags: up ? (IFF_UP | IFF_RUNNING | IFF_LOWER_UP) : 0,
		mtu: (type(o.mtu) == 'int') ? o.mtu : 1500,
		address: (type(o.address) == 'string') ? o.address : '00:00:00:00:00:00',
		carrier: up,
		operstate: up ? 6 : 2
	};
};

/**
 * One `RTM_GETADDR` entry (`rtnl.c:1170-1181`): `address` carries the mask in
 * one string, `"a.b.c.d/n"` - `DF_STORE_MASK` on `IFA_ADDRESS`, the same
 * convention `./rtnl.uc`'s own route `dst` uses and `packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/netlink.uc:496, 545`
 * already depended on (`'0.0.0.0/0'` for a default route). `scope` defaults to
 * `RT_SCOPE_UNIVERSE` (0) - a global address - not a link-local one.
 */
export function addrEntry(ifname, cidr, opts) {
	let o = (type(opts) == 'object') ? opts : {};

	return {
		family: (type(o.family) == 'int') ? o.family : 2,
		flags: 0,
		scope: (type(o.scope) == 'int') ? o.scope : 0,
		dev: ifname,
		address: cidr
	};
};

/** Dispatched from `rtnl.request(RTM_GETLINK, ...)`. */
export function dumpLinks() {
	return kernelLinks();
};

/** Dispatched from `rtnl.request(RTM_GETADDR, ...)`. */
export function dumpAddrs() {
	return kernelAddrs();
};

// ---------------------------------------------------------------- listener

// Every live `rtnl.listener()`. `emit()` is what fires them; nothing here
// wires a route/rule/link/address write to an automatic emission, because the
// kernel's own notify traffic is not this package's business to invent - a
// probe that wants one drives `emit()` itself, the same way it drives
// `advance()` on `./uloop.uc`'s clock rather than trusting a timer to notice
// time passed.
let listeners = [];

/**
 * Probe control: forget every registration.
 *
 * Nothing but `close()` on a returned handle ever took a listener off the
 * list, so registrations accumulated for the life of a probe process and a
 * later section could not assert on a delivery COUNT - only on whether a fresh
 * array had grown. `resetRuleDumps` beside this is the same shape: a way to
 * start a section from a known state rather than reasoning about the last one.
 */
export function resetListeners() {
	listeners = [];
};

/**
 * `uc_nl_fill_cmds` (`rtnl.c:3629-3658`), for `listener()` and
 * `set_commands()` alike - they call the one C function. An array must hold
 * only values `< RTM_ARRAY_MAX`, refused whole on the first one that is not
 * (`errno || n < 0 || n >= __RTM_MAX` inside the loop, `return false`); a bare
 * int is a single-command filter and gets the C's *other* range, `<=
 * RTM_INT_MAX`; a genuinely absent `cmds` (`null`) is `!cmds`, every command.
 * Anything else - a string, a bool, an object - is not one of the branches
 * `uc_nl_fill_cmds` has and refuses too.
 *
 * Returns `null` in `.cmds` for "every command", matching what `listens()`
 * below already reads that way, or the normalised array to filter on -
 * always an array once this returns ok, even for a bare int (`[cmds]`), so
 * `listens()` does not need to know which spelling a caller used.
 */
function fillCmds(cmds) {
	if (cmds == null)
		return { ok: true, cmds: null };

	if (type(cmds) == 'array') {
		for (let one in cmds) {
			if (type(one) != 'int' || one < 0 || one >= RTM_ARRAY_MAX)
				return { ok: false };
		}

		return { ok: true, cmds: cmds };
	}

	if (type(cmds) == 'int') {
		if (cmds < 0 || cmds > RTM_INT_MAX)
			return { ok: false };

		return { ok: true, cmds: [cmds] };
	}

	return { ok: false };
}

/**
 * `groups` as `uc_nl_listener` itself reads it (`rtnl.c:3824-3832`): only an
 * **array** is validated at all - every entry must be `< RTNLGRP_MAX` or the
 * whole call refuses (`err_return(NLE_INVAL, NULL)` at `:3829`) - anything that
 * is not an array (`null` included) is not a refusal, it is the C's own
 * default, "join `RTNLGRP_LINK` and nothing else" - the `else` arm at
 * `:3833-3835`, which is a different branch from the refusal above it. A probe passing a
 * string or a number for `groups` is not testing this fake's validation, it
 * is testing the router's fallback, so this fake follows the same shape
 * rather than refusing a case the C does not.
 */
function groupsOk(groups) {
	if (type(groups) != 'array')
		return true;

	for (let one in groups) {
		if (type(one) != 'int' || one < 0 || one >= RTNLGRP_MAX)
			return false;
	}

	return true;
}

/**
 * `rtnl.listener(cb, cmds, groups)` - `ucode-src/lib/rtnl.c:3807-3812`. The
 * stub this replaced had `(callback, groups)`: a caller passing the real
 * three-argument form put its command list where `groups` belongs, and ucode
 * does not check arity - the mistake compiled clean and ran with `cmds`
 * always `undefined`, so every message of every command would have reached
 * every listener, silently.
 *
 * An invalid `cmds` or `groups` refuses the whole call and registers nothing
 * - `null`, no listener added - the way the C's own `uc_vm_raise_exception`
 * plus `free(l)` (`:3844-3849`) also leaves nothing registered; this fake
 * answers `null` rather than throwing because nothing in this package tree
 * wraps `rtnl.listener()` in a `try`, and a probe that gets `null` back can
 * still finish, where an uncaught exception here would take the whole probe
 * down with it.
 *
 * `groups` is otherwise kept on the returned handle only so a probe can pass
 * a realistic call; it does not filter delivery here. On the router a
 * multicast group decides whether a message reaches the listening socket *at
 * all*, and `cmds` then decides whether one particular listener on that
 * socket is called once it has (`cb_listener_event`, `rtnl.c:3660-3705`) -
 * two different gates. This fake has one virtual socket shared by every
 * listener, so only the second gate does anything; the first would need a
 * fake kernel that drops messages nobody joined the group for, which nothing
 * in this package currently reads closely enough to need.
 */
export function listener(cb, cmds, groups) {
	if (type(cb) != 'function')
		return null;

	if (!groupsOk(groups))
		return null;

	let filled = fillCmds(cmds);
	if (!filled.ok)
		return null;

	let l = {
		cb: cb,
		cmds: filled.cmds,
		groups: (type(groups) == 'array') ? groups : null,
		removed: false
	};

	push(listeners, l);

	return {
		/** `rtnl.listener#close` - `rtnl.c:3915-3932`. */
		close: function() {
			l.removed = true;
			return null;
		},

		/**
		 * `rtnl.listener#set_commands` - `rtnl.c:3885-3898`. Always answers
		 * `null` on the router (`return NULL;` at `:3897`, despite the doc
		 * comment above it claiming a boolean); an invalid list zeroes the
		 * bitmap and leaves it zero - matches nothing - rather than the
		 * "every command" a genuinely absent `cmds` means, so the fallback here
		 * on refusal is an empty array, not `null`.
		 */
		set_commands: function(newCmds) {
			let filled2 = fillCmds(newCmds);
			l.cmds = filled2.ok ? filled2.cmds : [];
			return null;
		}
	};
};

function listens(l, cmd) {
	if (l.cmds == null)
		return true;

	for (let one in l.cmds) {
		if (one == cmd)
			return true;
	}

	return false;
}

/**
 * Probe control, not part of the real module: fire a synthetic netlink
 * message at every live listener whose `cmds` names `cmd` (or names none,
 * meaning every command). The argument shape is `cb_listener_event`'s own
 * (`rtnl.c:3682-3701`) - one object, `{msg, cmd}` - with `head` left out,
 * because nothing this package's daemons read takes a raw header string
 * rather than the parsed attributes.
 */
export function emit(cmd, msg) {
	let event = { msg: (type(msg) == 'object') ? msg : {}, cmd: cmd };

	for (let l in listeners)
		if (!l.removed && listens(l, cmd))
			l.cb(event);
};
