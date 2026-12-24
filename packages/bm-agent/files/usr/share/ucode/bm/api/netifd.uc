// netifd, pinned to the source this tree vendors, and the two things the
// notify stream does not carry read back. §4.8.
//
// The pin is `openwrt-src/package/network/config/netifd/Makefile:9`,
// `PKG_SOURCE_VERSION:=cbb83a1857407a28a63dc09412a1f209195914ef`, and
// `netifd-src/` is that commit. Every claim below names the line to open; a
// sentence about netifd's behaviour with no file:line beside it is the defect
// class that has cost this project the most.
//
// ------------------------------------------------------- the field list
//
// `normalise()` is pinned to `netifd_dump_status` (`netifd-src/ubus.c:806-938`),
// which is the WHOLE of what a dump entry, a per-name status reply and a
// notify payload carry - `netifd_handle_dump` (`:955-975`),
// `netifd_handle_status` (`:940-952`) and `netifd_ubus_interface_notify`
// (`:1233-1242`) all call that one function.
//
// THE TABLE BELOW IS THE SUBSET `normalise` READS, and not the whole reply.
// `netifd_dump_status` writes about thirty fields; twelve are kept, and what
// is dropped is named under the table so a reader who lands between two cited
// lines knows there is something there rather than a gap. One line per field
// kept:
//
//   up          `:813`  `iface->state == IFS_UP`, unconditional
//   pending     `:814`  `iface->state == IFS_SETUP`, unconditional
//   available   `:815`  unconditional
//   autostart   `:816`  unconditional
//   uptime      `:821`  ONLY WHILE UP - inside `if (iface->state == IFS_UP)` (`:819`)
//   l3_device   `:822-823`  only while up, and only when `iface->l3_dev.dev` is set
//   proto       `:826-827`  only when a proto handler is bound
//   device      `:829-832`  FOUR conditions and not three: a main device, that
//                       device NOT hidden, A PROTO HANDLER AT ALL, and that
//                       handler carrying no `PROTO_FLAG_NODEV` - the conjuncts
//                       are all on `:830-831`. The third is the one §4.8 and
//                       this file both used to omit, and `proto` is the tell:
//                       `proto` is emitted under `if (iface->proto_handler)`
//                       alone (`:826`), so an interface whose `option proto`
//                       netifd does not recognise answers BOTH as null, while
//                       a hidden or NODEV device answers a `proto` and no
//                       `device`. `normalise` reports `device: null` for all
//                       three cases and `proto` is what separates them
//   ip4table    `:858-859`  TOP-LEVEL, and ONLY WHILE UP - it sits inside the
//                       second `if (iface->state == IFS_UP)` block (`:842`), and
//                       inside `if (iface->ip4table)`, so netifd omits it for 0
//   ipv4-address `:867-870` only while up. THE ARRAY IS TWO LISTS ONE AFTER THE
//                       OTHER, `config_ip` first and `proto_ip` second (`:868`,
//                       `:869`), so "the first usable address" is the
//                       CONFIGURED one on an interface carrying both - see
//                       `ipv4Of`. Each entry is built by
//                       `interface_ip_dump_address_list` (`:517-568`):
//                       `address` (`:541-543`), `mask` (`:545`), and
//                       `ptpaddress` only for a point-to-point address
//                       (`:547-551`) - which is the PPPoE peer
//   data.zone   `:927-930`  the `data` table is unconditional (`:927`), `zone`
//                       inside it only when the interface has one
//   errors      `:936-937`  only when the error list is not empty, built by
//                       `netifd_add_interface_errors` (`:492-515`): each entry
//                       is `subsystem` (`:503`), `code` (`:504`) and an
//                       optional `data` array (`:505-510`). netifd walks a
//                       LIST (`:500`), so more than one error is an ordinary
//                       shape and `errors` is the whole of it. Two single
//                       codes are read off it besides: `errorCode`, the FIRST
//                       entry's (what every caller of M1 reads, unchanged),
//                       and `errorLast`, the LAST - the newest, which is why
//                       the interface is failing NOW, since netifd appends
//                       and clears the list only on the arm of
//                       `interface_set_up` that does the work
//                       (`netifd-src/interface.c:1148`). The agent's interface store
//                       reads `errorLast` (O101), the way `bm/pppoe/ctl/live.uc`
//                       has read the last entry since T48
//
// WHAT IS DROPPED. `dynamic` (`:817`) is the one that will be wanted first: it
// is unconditional and sits in the middle of the four flags above, and it says
// netifd created this interface itself rather than reading it out of
// `/etc/config/network` - so a name LEAVING the dump is expected for a dynamic
// interface and is a fault for a configured one. Nothing in M1 reads it; the
// store that needs it adds a row here and a line in `normalise`. Also dropped:
// `jail`, `jail_device`, `tags` (`:834-840`), `updated` (`:843-856`),
// `ip6table`, `metric`, `dns_metric`, `delegation`, `ip6weight` (`:860-866`),
// every v6 list and `route`/`dns-server`/`dns-search`/`neighbors`
// (`:871-897`), and the whole `inactive` sub-table (`:899-924`), which carries
// an `ipv4-address` array of its own that this file must never read as the
// live one.
//
// THE REPLY DOES NOT ALWAYS NAME THE INTERFACE, and that is why `normalise`
// takes a name. The dump adds `interface` itself (`:966`) and so does the
// notify (`:1238`); the per-name status reply is `netifd_dump_status` alone
// (`:947-949`) and carries no name at all - the OBJECT it came from was the
// name. `status()` puts it back.
//
// `table` is `0` and not `null` for an interface with no routing table, which
// is the one place this file does not read absence as "not read" (§4's second
// convention). netifd itself cannot tell the two apart - it omits the field
// for a zero (`:858`) - and 0 is what the kernel-facing code means by it: no
// policy rules are written for that interface at all.
//
// **A citation correction, and it is the D-series shape.** An earlier draft of
// this paragraph said `set_ip_source_policy` writes no rule when the table is
// falsy and cited `netifd-src/interface-ip.c:149-154`. THAT IS NOT WHAT THOSE
// LINES SAY. They are `if (table) { rule.flags |= IPRULE_LOOKUP; rule.lookup =
// table; if (!rule.lookup) return 0; }` - the early return sits INSIDE the
// truthy arm, after `rule.lookup` has just been assigned `table`, so it can
// never fire; and with `table == 0` and `action == NULL` - which is exactly
// what `interface_add_addr_rules` passes on both of its calls (`:635-637` and
// `:638-640`, `NULL, NULL` each time) - control falls past both arms to
// `system_add_iprule(&rule)` at `:167` and a rule with neither LOOKUP nor
// ACTION IS written. The conclusion held; the evidence for it did not.
//
// The guard that makes the conclusion true is at the CALLERS, four of them,
// each `if (addr->policy_table)` around the `interface_add_addr_rules` call:
// `:710-711`, `:776-777`, `:1703-1704` and `:1724-1725`, over a
// `policy_table` assigned from `iface->ip4table` at `:744` and `:1681`. So a
// zero table means those four calls are never made and the pref 10000/20000
// pair is never written. `set_ip_lo_policy` is the one that really does refuse
// on its own (`:179-180`, `if (!rule.lookup) return 0;` over a `.lookup`
// initialised from `iface->ip4table` at `:175`), and that half of the old
// sentence was right.
//
// The legacy `data.ip4table` spelling is read as a fallback, because a proto
// handler can put one there through `notify_proto`.
//
// ------------------------- AN ip4table-ONLY RELOAD EMITS NO NOTIFY [N2]
//
// The heading is scoped on purpose, because the unscoped one - "reload() emits
// no notify" - is false and this file used to carry it. A `network reload` is
// one call over a whole config file, and which arm netifd takes is per
// interface: an `ip4table`-only change takes the silent one below, while a
// change to a `reload`-mapped field, or an interface leaving the config
// altogether, DOES emit. `interface_change_config`'s `if (reload)` arm calls
// `set_config_state(if_old, IFC_RELOAD)` (`netifd-src/interface.c:1382-1387`) and
// `interface_update`'s remove arm calls `set_config_state(if_old, IFC_REMOVE)`
// (`:1424-1426`); `set_config_state` (`:1228-1235`) hands an interface that is
// not IFS_DOWN to `__interface_set_down`, which emits `IFEV_DOWN` for one that
// was IFS_UP (`:336-337`) - a notify.
//
// WHICH IS WHY THE READ-BACK CONTRACT IS UNCONDITIONAL. The caller cannot know
// from `reload()`'s answer which arm any interface took, so it reads
// `status(name)` either way; a caller that waited for a notify is right some of
// the time, which is worse than never.
//
// An `ip4table`-only change is a SOFT re-apply and not a proto restart:
// `interface_change_config`'s `UPDATE(ip4table, reload_ip)`
// (`netifd-src/interface.c:1369`) sets `reload_ip` and not `reload`, so the
// `if (reload)` branch that would `set_config_state(…, IFC_RELOAD)`
// (`:1382-1388`) is not taken. What runs instead is `:1390-1398` - four
// `interface_ip_set_enabled()` calls that toggle the addresses off and on -
// followed by `interface_write_resolv_conf` and `interface_check_state`
// (`:1403-1405`). NOT ONE OF THOSE CALLS `interface_event()`. `IFEV_UPDATE`
// has exactly two call sites in the whole daemon, `netifd-src/interface.c:252` and
// `:763`, and the notify is emitted from `interface_queue_event`
// (`netifd-src/interface-event.c:129`) which only an `interface_event()` reaches. The
// rules are re-installed silently on the way past
// (`interface-ip.c:1756-1766`).
//
// So `reload()` returns "netifd took the call", never "the change is live",
// and its contract is: THE CALLER READS THE EFFECT BACK WITH `status(name)`
// BEFORE IT CONTINUES. `network reload` is the main object's method
// (`ubus.c:207`, handler at `:42-51`) into `netifd_reload()`
// (`netifd-src/main.c:276`) and `config_init_all()` (`netifd-src/config.c:786-826`),
// whose `vlist_flush(&interfaces)` (`:820`) is what drives
// `interface_change_config` above.
//
// A REDIAL IS `down(name)` THEN `up(name)`, in that order, and never `up`
// alone: `interface_set_up` sets `autostart` and then RETURNS AT ONCE for an
// interface that is not already IFS_DOWN (`netifd-src/interface.c:1142-1146`), so `up` on
// a live session touches nothing the proto can see and still answers success.
//
// **A citation correction.** §4.8 and T18 both give `netifd-src/interface.c:1136-1166`
// for "interface_set_up/down". That span is `interface_set_up` ALONE - it ends
// at its own closing brace on `:1166` - and `interface_set_down` is
// `:1168-1179`. The pair is `:1136-1179`, which is what this file cites. The
// behaviour the design describes is unchanged; the line range is not.
//
// ------------------------------------------------ the rule shape [N1]
//
// This file writes no rules and reads none - that is `api/rtnl`'s - but the
// shape is stated here because reading it backwards has already cost this
// project a release. netifd writes THREE rules per `ip4table` interface:
//
//   pref 10000  `from <addr>/32 lookup T`   - a SOURCE selector.
//               `interface_add_addr_rules` passes `src = true`
//               (`interface-ip.c:635-637`), so `set_ip_source_policy` takes
//               the `IPRULE_SRC` arm (`:138-141`).
//   pref 20000  `to <addr>/<the iface mask> lookup T` - a DESTINATION
//               selector. The same function passes `src = false` for
//               `IPRULE_PRIORITY_ADDR_MASK` (`:638-640`), so the rule is built
//               with `IPRULE_DEST`, `dest_addr` the address UNMASKED and
//               `dest_mask` the interface's own mask (`:142-146`). Over rtnl
//               it comes back under `dst` as `100.70.1.1/32` for a PPPoE peer
//               and `203.0.113.10/24` for an Ethernet uplink - never the
//               network address.
//   pref 90000+ifindex  `iif lo lookup T` and no other selector; the library
//               25.12 ships drops it (`set_ip_lo_policy`, `interface-ip.c:170-185`).
//
// The priorities are `netifd-src/iprule.h:20-23`. Reading the second as a SOURCE rule
// reported every wired uplink's own rule as a stranger's, and the shipping
// classifier records it at `packages/bm-wanbind/files/usr/share/ucode/bm/
// wanbind/model/monitor_classify.uc:391` with the whole story above its
// `to` branch (`:420-442`).
//
// ------------------------------------------------ one event source [F17, P6]
//
// `subscribe()` is the ONLY netifd event source in this design, and there is
// no `events()` export. The broadcast event is a strict subset of the notify
// and is deliberately not consumed: `netifd_ubus_interface_event`
// (`ubus.c:1225-1231`) sends `network.interface` carrying `action` and
// `interface` and nothing else, and only for IFEV_UP/IFEV_DOWN
// (`netifd-src/interface-event.c:126-127`), while `netifd_ubus_interface_notify`
// (`netifd-src/ubus.c:1233-1242`) sends the whole `netifd_dump_status` for every queued event
// (`netifd-src/interface-event.c:129`). A subscriber on the aggregate object
// `network.interface` (`ubus.c:1240`, the object at `:1116-1120`) therefore
// receives every notify for every interface on one registration.
//
// EVERY NOTIFY IS INGESTED. Filtering is the pass trigger's job, one layer up
// [P6]: this file drops only a notify whose type is neither
// `interface.update` nor `interface.down` (`:1236`) and one that carries no
// interface name.
//
// ------------------------------------- WHAT THE FAKE CANNOT PROVE (D47)
//
// Four claims above are settled by the vendored C and by nothing a probe of
// this file can run, because `packages/ci/fakes/netifd.uc` was written TO
// them and so agrees with them by construction:
//
//   1. That `reload()` emits no notify. The fake's `reload` applies the
//      pending `ip4table` and stays silent because that is what the source
//      says; the probe is evidence that THIS FILE'S caller reads the effect
//      back, never that netifd is silent.
//   2. That `network.interface dump` has NO SIZE POLICY of its own
//      (`ubus.c:955-975` walks every interface and replies). The `too-large`
//      refusal below is entirely this project's, and nothing on the router
//      enforces it.
//   3. That `up` arrives as a ucode boolean rather than a 1. netifd writes it
//      with `blobmsg_add_u8` and ucode maps that blob type with
//      `ucv_boolean_new` (`ucode-src/lib/ubus.c:328-329`), but libubox - which
//      decides the blob type that macro picks - is NOT VENDORED here, so
//      `flag()` accepts both spellings rather than this file betting on one.
//   4. `bytes` is the length of this process's own `%J` rendering of the
//      reply, not the blob's size on the wire. It is a scale signal for the
//      capacity model, not a measurement of ubus.
//   5. THAT `subscribe` PASSES `patterns` AT ALL. §4.7 requires the list to be
//      passed and this file passes `[AGGREGATE]`, but no probe of this file can
//      show it: `api/ubus.subscribe` substitutes `[ object ]` for an empty or
//      absent list (`api/ubus.uc:935`), and here the object and the pattern are
//      the same string - so passing `[]`, `null` or nothing at all produces a
//      handle byte-identical to this one. The assertion in the probe holds the
//      handle's shape, not this file's argument, and says so.

// ------------------------------- THE THREE ANSWERS THIS FILE GIVES [api-answers]
//
// `packages/docs/layers.md#anchor:api-answers`, applied here, so that which of
// the three a caller is holding is decidable without opening this file:
//
//   a value    the call was made and netifd answered - `dump`'s `{ok:true,
//              ifaces, dropped, bytes}`, `status`'s envelope, `devices`' table,
//              `normalise`'s record, `subscribe`'s handle, `audit`'s auditor.
//   a refusal  `{ok:false, reason}` built by `bm.lib.errors.refusal` and LOGGED
//              through `err` as well as returned - this file declining to make
//              the call. Four of them: `too-large` (the dump above `dump_max`,
//              from either side of the call), `not-a-name` (`status` handed
//              something that is not a section name), `no-callback` and
//              `no-bus` (`subscribe`). Retrying any of these refuses forever;
//              the fix is at the call.
//   `null`     netifd did not answer. `dump` and `devices` go down `blind()`,
//              which logs through `notice` and counts the read - never `[]`,
//              never `{}`, and never "there are no interfaces".
//
// TWO SHAPES ARE DELIBERATELY NOT ONE OF THE THREE, and both are named here
// rather than left to be found:
//
//   * `attach`, `up`, `down` and `reload` answer a BOOLEAN, which api-answers
//     allows for a call whose successful answer is already one. `false` there
//     is "netifd did not take it", and `up`'s own docblock lists the five roads
//     it does not separate.
//   * `status()` answers ONE envelope for three outcomes - `{ok, iface,
//     status}` - where `status` 4 is netifd ANSWERING "there is no such
//     object" (a value, not a refusal) and any other non-zero is netifd not
//     answering at all. The sweep below reads that number on every road, so
//     the second road is not `null` today. That is this file's one open
//     question against api-answers, and it is left open rather than guessed.
//
// ------------------------------------------------ why this is one file
//
// CEILING OVERRUN, ONE GROUP: one judgement about whether netifd answered at all runs through every read here, and the sweep that turns it into a store's completeness signal cannot be cut out without putting the meaning of an answer in a different file from the answer.
//
// Which is the sentence, and here is the argument behind it. `status()` is
// where "netifd says there is no such interface" and "nothing answered" are
// separated; `dump()` makes the same separation for the whole-router read; and
// the auditor turns that one distinction into `sweep`, the completeness signal
// F16 has a store fold its world from. Cutting the sweep into its own file
// would leave one file deciding what an answer IS and a second deciding what it
// MEANS - precisely the confusion the `missing`/`dark` split below was opened
// to repair, rebuilt as a file boundary.
//
// It is 27 lines over 300 and none of them are the auditor's alone: the sweep
// reads through `status`, counts through the same `counts` table the dump and
// the notify stream count through, and refuses names with the same `NAME` that
// keeps a caller's string out of a ubus object path. A split would export three
// of those to a second file - which is the api-layer seam §1.2 exists to keep
// shut, and the same argument `api/ubus.uc` makes for its connection handle.

import { refusal, reasonOf } from 'bm.lib.errors';
import { err, notice } from 'bm.lib.log';
import { STATUS_INVALID_ARGUMENT, STATUS_NOT_FOUND } from 'bm.api.ubus';
import * as uci from 'bm.api.uci';
import { text, number, intOr, flag, arrayOr, objectOr } from 'bm.lib.uci_values';
import { matchText as match } from 'bm.lib.pattern';

// A section name, and the only thing this file will ever put in an object
// path. `packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/wans.uc:236` reads the same pattern and for the same reason: a name
// that is not one would be a call to an object nobody meant.
const NAME = /^[A-Za-z0-9_]+$/;

// §4.8's code default for `bm_agent.main.dump_max` (§2.2 H3).
const DUMP_MAX = 1160;

// Names per tick. One tick per second on the runtime's `loop.rearming(1000)`,
// so 50 is 5,000 interfaces swept in about 100 seconds.
const AUDIT_BUDGET = 50;

const AGGREGATE = 'network.interface';
const PREFIX = 'network.interface.';

let bus = null;
let subscription = null;
let counts = { dumps: 0, statuses: 0, refusals: 0, blind: 0, notifies: 0, sweeps: 0 };

/** Whether this could be the bus. `null` detaches, the way §4.13's does. */
export function busUsable(candidate) {
	if (candidate === null)
		return true;

	return (type(candidate) == 'object' && type(candidate.call) == 'function' &&
	        type(candidate.subscribe) == 'function' && type(candidate.has) == 'function');
};

/**
 * LET GO OF A SUBSCRIPTION FOR REAL. Dropping it by assignment is not
 * disowning it: the handle `api/ubus.subscribe` hands back carries a real
 * `remove()` (`api/ubus.uc:973`, into `ucode-src/lib/ubus.c:2175-2189`), and a
 * subscriber left registered on a bus that is still alive keeps firing into
 * the old callback for the life of the process. That is open item O34's shape,
 * and there are TWO doors onto it here rather than one - swapping the bus, and
 * subscribing a second time - so it is one function both of them call.
 */
function dropSubscription(where) {
	if (subscription === null)
		return;

	try {
		subscription.remove();
	}
	catch (e) {
		err('netifd.' + where + ': removing the old network.interface subscription raised: ' + e);
	}

	subscription = null;
}

/** §4's fourth convention. Swapping the bus DROPS the subscription made on the
 * old one - see `dropSubscription`. */
export function attach(deps) {
	if (type(deps) != 'object' || !busUsable(deps.bus)) {
		err('netifd.attach refused: a bus is an object with call(object, method, args) and subscribe(object, cb), plus has(object)');

		return false;
	}

	if (bus !== deps.bus)
		dropSubscription('attach');

	bus = deps.bus;

	return true;
};

/**
 * The operational ceiling, in three sources tried in this order: the number the
 * CALLER handed over, then `bm_agent.main.dump_max`, then the code default. A
 * zero or a nonsense value at either of the first two is the next source down
 * and not "refuse everything".
 *
 * WHY A CALLER MAY OVERRIDE, WHEN THE WHOLE POINT OF THIS LAYER IS THAT IT
 * HOLDS NO POLICY. Reading a uci option is direct OpenWrt contact and belongs
 * here; deciding WHICH NUMBER TO USE is policy and belongs to a controller
 * (`packages/docs/layers.md`, and D86 in the plan's decision log). Both are
 * true at once, so both roads exist: the override is where a controller's
 * policy enters, and the uci read is the default that keeps this file usable
 * with no controller in the picture at all. That default is not a courtesy -
 * it is what lets `packages/ci/probes/api/selftest.uc` drive the whole api
 * surface without building one, and deleting the read (the other candidate
 * answer to O56) would have cost exactly that.
 *
 * AN UNUSABLE OVERRIDE IS NOT SILENT. `dumpMax` answers a number, so it has no
 * refusal shape to return, and falling through to the uci read is the only
 * answer that cannot change a router's behaviour by accident. But a caller who
 * passed `'eleven'` and got 1160 would never find out, so an override that is
 * PRESENT and unusable says so on the log before it is dropped. Absent is not
 * unusable and says nothing.
 */
export function dumpMax(override) {
	if (override != null) {
		let asked = number(override, 0);

		if (asked >= 1)
			return asked;

		notice('netifd.dumpMax: the ceiling handed over (' + override + ') is not a count of one or more, ' +
			'so bm_agent.main.dump_max is read instead');
	}

	let want = number(uci.get('bm_agent', 'main', 'dump_max'), DUMP_MAX);

	return (want >= 1) ? want : DUMP_MAX;
};

/** netifd did not answer: change nothing, log it, count it as blind (§4's
 * second convention - this is the `null` road, never the refusal road). */
function blind(where, why) {
	counts.blind++;
	notice('netifd: ' + where + ' was not answered (' + ((why != null) ? why : 'no reason given') +
		'); nothing is changed and this counts as blind');

	return null;
}

/**
 * The `too-large` refusal, from EITHER SIDE of the call, which is why it is a
 * function rather than a block inside `dump`. `where` is the word that says
 * which side - `known` for the caller's count before the call, `answered` for
 * the reply's after it - because those two are the same refusal to the store
 * and a different fact to whoever reads the log.
 *
 * THROUGH `bm.lib.errors.refusal` AND LOGGED THROUGH `err`, which is
 * api-answers' second answer in full: the keys are the ones §4.8 fixes -
 * `{ok:false, reason:'too-large', known, max}` - and the only thing that
 * changed when this file was brought under that anchor is that the object is
 * now built where every other refusal in the tree is built, and that the log
 * line is at the level an operator is promised rather than at `notice`. This
 * is the layer refusing, not netifd failing: `blind()` above is the other road
 * and it stays `null`.
 */
function tooLarge(where, known, max) {
	counts.refusals++;
	err(sprintf('netifd: the dump is refused by policy - %d interfaces %s, above dump_max %d; the audit is the road',
		known, where, max));

	return refusal('too-large', { known: known, max: max });
}

/** One call, in `api/ubus.call`'s own shape whatever happened - so a caller
 * that needs the ubus status number (4 is "no such object") always has one. */
function callBus(object, method, args) {
	if (bus === null)
		return { ok: false, status: 0, reason: 'no bus is attached' };

	try {
		let answer = bus.call(object, method, args);

		if (type(answer) == 'object')
			return answer;

		return { ok: false, status: 0, reason: 'the bus answered ' + type(answer) };
	}
	catch (e) {
		err('netifd: ' + object + ' ' + method + ' could not be called: ' + e);

		return { ok: false, status: 0, reason: '' + e };
	}
}

// Same bus door, callback-shaped. Never fall back to a blocking call inside a
// daemon. A refused start and an inline callback may both arrive: settle once.
function callBusAsync(object, method, args, cb) {
	let answered = false;
	let done = function(value) {
		if (answered)
			return;
		answered = true;
		cb(type(value) == 'object' ? value
			: { ok: false, reason: 'the asynchronous bus answered ' + type(value) });
	};
	if (bus === null || type(bus.callAsync) != 'function') {
		let no = { ok: false, reason: 'no asynchronous bus is attached' };
		done(no);
		return no;
	}
	try {
		let started = bus.callAsync(object, method, args, done);
		if (type(started) != 'object' || started.ok !== true) {
			let no = type(started) == 'object' ? started
				: { ok: false, reason: 'the asynchronous bus did not answer' };
			done(no);
			return no;
		}
		return started;
	}
	catch (e) {
		let no = { ok: false, reason: '' + e };
		done(no);
		return no;
	}
}

/**
 * The first usable v4 address - first in the order netifd built the array, and
 * that order is `config_ip` and then `proto_ip` (`ubus.c:867-870`, the two
 * `interface_ip_dump_address_list` calls at `:868` and `:869`). So "first" is
 * the CONFIGURED address on an interface that carries both a configured one and
 * a proto-assigned one, and `ptp` is then null.
 *
 * That is deliberate and not an oversight: §4.8's contract is the interface's
 * own address, and preferring an entry with a `ptpaddress` would answer a
 * different question - "which of these is a session" - on every interface that
 * has one. A caller that wants the PPPoE peer specifically reads `ptp` and
 * treats null as "no peer here", which is what a static uplink is. The PPPoE
 * case is unaffected in practice because a pppoe interface carries no
 * configured address for `config_ip` to contribute.
 *
 * `ptp` is the point-to-point peer (`ubus.c:547-551`), which for a PPPoE
 * session is the gateway. An entry with no `address` is skipped rather than
 * answered as a null address, and a missing `mask` is a host route, 32.
 */
function ipv4Of(entry) {
	for (let one in arrayOr(entry['ipv4-address'])) {
		if (type(one) != 'object')
			continue;

		let addr = text(one.address);

		if (!length(addr))
			continue;

		let ptp = text(one.ptpaddress);

		return { addr: addr, mask: number(one.mask, 32), ptp: length(ptp) ? ptp : null };
	}

	return null;
}

/** `netifd_add_interface_errors` (`ubus.c:492-515`), entry by entry. An entry
 * with no `code` is dropped: it is the one field a reader keys off. */
function errorsOf(entry) {
	let out = [];

	for (let one in arrayOr(entry.errors)) {
		if (type(one) != 'object')
			continue;

		let code = text(one.code);

		if (!length(code))
			continue;

		let data = [];

		for (let word in arrayOr(one.data))
			push(data, text(word));

		push(out, { subsystem: text(one.subsystem), code: code, data: data });
	}

	return out;
}

/**
 * The field list at the top of this file, as one flat object. `name` is for
 * the per-name status reply, which carries none; a dump entry and a notify
 * both name themselves and pass `null`.
 *
 * `null` HERE IS NOT A REFUSAL, and it is worth saying under api-answers
 * because the argument test looks like one. This function makes no call and
 * declines nothing: it reads one entry OUT OF an answer netifd already gave,
 * and `null` means "that entry is not an interface" - the reading `dump`
 * counts as `dropped` (`api/netifd.uc:649-654`), `status` turns into a blind read
 * (`api/netifd.uc:722-725`) and the notify stream logs and drops (`api/netifd.uc:884-890`). A refusal
 * object here would be a truthy value in three loops whose whole job is to
 * skip an unusable entry, and it would say this layer refused a caller when
 * the caller was netifd. Left as it is on purpose, and named in the task's
 * report as the one judgement call in this file that could go the other way.
 */
export function normalise(entry, name) {
	if (type(entry) != 'object')
		return null;

	let who = text((name != null) ? name : entry.interface);

	if (!length(who))
		return null;

	let data = objectOr(entry.data);
	let table = number(entry.ip4table, 0);

	if (!table)
		table = number(data.ip4table, 0);

	let errors = errorsOf(entry);
	let proto = text(entry.proto);
	let device = text(entry.device);
	let l3 = text(entry.l3_device);
	let zone = text(data.zone);

	return {
		name: who,
		proto: length(proto) ? proto : null,
		device: length(device) ? device : null,
		l3Device: length(l3) ? l3 : null,
		up: flag(entry.up, false),
		pending: flag(entry.pending, false),
		available: flag(entry.available, false),
		autostart: flag(entry.autostart, false),
		uptime: number(entry.uptime, 0),
		ipv4: ipv4Of(entry),
		errorCode: length(errors) ? errors[0].code : null,
		errorLast: length(errors) ? errors[length(errors) - 1].code : null,
		errors: errors,
		table: table,
		zone: length(zone) ? zone : null
	};
};

/**
 * Every interface at once. `{ok:true, ifaces, bytes}`, or the POLICY REFUSAL
 * `{ok:false, reason:'too-large', known, max}`, or `null` for "netifd did not
 * answer, change nothing".
 *
 * `opts.known` is the STORE's interface count and has to be passed in: the
 * store lives a layer up (§1.2 forbids `api -> ctl`), so this file cannot read
 * it and will not invent it. Configured interface sections provide another
 * lower bound, including at boot and rejoin. `atStart` no longer bypasses the
 * ceiling: an oversized reply disconnects netifd from ubusd, so testing the
 * reply after receiving it is too late to protect the bus. `opts.max` is the
 * ceiling for THIS call, handed straight to `dumpMax` above, which is where
 * the reasoning for it is written (O56/D86). Absent, the ceiling is read from
 * uci exactly as it always was, so no existing caller changes.
 *
 * THE CEILING IS APPLIED TWICE, and the second one is what gives `atStart` a
 * failure to have. The first test is a pre-flight on `opts.known`, a number the
 * CALLER supplied and the configured interface count. Runtime-only interfaces
 * can still exceed both counts, so the ANSWER is measured too, `atStart`
 * included, and a reply carrying more interfaces than `dump_max` is the same
 * `{ok:false, reason:'too-large'}` with `known` now the count that came back.
 *
 * `dropped` counts the entries the reply carried and this file could not use:
 * one `normalise` could not name, or a second entry for a name already taken.
 * Against real netifd it is always 0 - `netifd_handle_dump` writes `interface`
 * into every entry itself (`ubus.c:966`) and walks a vlist keyed by name, so it
 * emits neither shape - but a caller comparing `length(ifaces)` against a count
 * it holds must be able to tell a SHORT LIST from a shrinking router, and
 * without this it cannot. `ok:true` with a `dropped` above zero is a partial
 * read; §4's second convention makes that the store's business, not this
 * file's, and the number is how it learns.
 */
function dumpCeiling(opts) {
	let options = objectOr(opts);
	let known = number(options.known, 0);

	// `opts.max` is the controller's ceiling for THIS call and nothing wider:
	// it is handed to `dumpMax` per call rather than stored, so one caller's
	// policy cannot become another caller's default (D86, O56).
	let max = dumpMax(options.max);

	if (known > max)
		return tooLarge('known', known, max);

	let configured = uci.sectionsOfType('network', 'interface');
	if (type(configured) == 'array' && length(configured) > max)
		return tooLarge('configured', length(configured), max);

	return max;
}

function dumpAnswer(answer, max) {

	if (answer.ok !== true || type(answer.data) != 'object' || type(answer.data.interface) != 'array')
		return blind('network.interface dump', answer.reason);

	let ifaces = [];
	let seen = {};
	let dropped = 0;

	for (let entry in answer.data.interface) {
		let one = normalise(entry, null);

		if (one === null || seen[one.name] === true) {
			dropped++;
			continue;
		}

		seen[one.name] = true;
		push(ifaces, one);
	}

	// Before `%J`, and that is not only tidiness: `bytes` renders the whole
	// reply a second time, and the reply this refuses is the largest one this
	// file will ever be handed.
	if (length(ifaces) > max)
		return tooLarge('answered', length(ifaces), max);

	return { ok: true, ifaces: ifaces, dropped: dropped, bytes: length(sprintf('%J', answer.data)) };
}

/** The capped, normalized aggregate interface inventory. Unread replies are
 * null; size refusals stay explicit and dropped rows never count as absence. */
export function dump(opts) {
	let max = dumpCeiling(opts);
	if (type(max) != 'int' && type(max) != 'double')
		return max;
	counts.dumps++;
	return dumpAnswer(callBus(AGGREGATE, 'dump', {}), max);
};

/** The identical capped dump/normalisation, leaving ubus/uloop dispatch alive.
 * Start envelope {ok,reason?}; cb receives dump()'s value/refusal/null once.
 */
export function dumpAsync(opts, cb) {
	if (type(cb) != 'function')
		return { ok: false, reason: 'dumpAsync needs a callback' };
	let max = dumpCeiling(opts);
	if (type(max) != 'int' && type(max) != 'double') {
		cb(max);
		return { ok: false, reason: reasonOf(max) };
	}
	counts.dumps++;
	return callBusAsync(AGGREGATE, 'dump', {}, (answer) => cb(dumpAnswer(answer, max)));
};

/**
 * One interface, off its own object - and THE READ-BACK AFTER `reload()`.
 *
 * `status` is the ubus status: 0 for an answer, 4 for no such object
 * (`api/ubus.uc`'s `STATUS_NOT_FOUND`), 2 for a name this file refused before
 * building a path. The generic `network.interface status` is not used: it
 * needs `{interface}` and answers NOT_FOUND from `netifd_handle_iface`
 * (`ubus.c:1144-1150`) for the same miss, so the per-name object is the same
 * fact with one fewer argument to get wrong.
 *
 * THE `status` 2 ROAD IS A REFUSAL AND NOW SAYS SO IN ITS OWN SHAPE. It is
 * built by `bm.lib.errors.refusal` and carries `reason:'not-a-name'` beside
 * the `iface` and `status` keys it has always carried, so `isRefusal()` and
 * `reasonOf()` read it without this file's header - api-answers' second
 * answer. Nothing about the keys a caller already reads has changed.
 *
 * THE OTHER TWO ROADS ARE NOT REFUSALS AND THE ENVELOPE DOES NOT SEPARATE
 * THEM, which is this file's one open question against api-answers (header).
 * `status` 4 is netifd ANSWERING "there is no such object" - a value - and any
 * other non-zero is netifd not answering at all, which api-answers would have
 * as `null`. Both come back as `{ok:false, iface:null, status}` because the
 * sweep below reads `.status` on every road and a `null` there would be a
 * property read on null - the raise this file's own comment two screens down
 * says ends a daemon. Changing it is a design decision with a caller list
 * attached, not a repair to make in passing.
 */
export function status(name) {
	if (type(name) != 'string' || !match(name, NAME)) {
		err('netifd.status refused: ' + sprintf('%J', name) +
			' is not a section name - one is letters, digits and underscores only, and it is the uci section rather than the device');

		return refusal('not-a-name', { iface: null, status: STATUS_INVALID_ARGUMENT });
	}

	counts.statuses++;

	let answer = callBus(PREFIX + name, 'status', {});

	if (answer.ok !== true) {
		let code = intOr(answer.status, 0);

		if (code != STATUS_NOT_FOUND)
			blind(PREFIX + name + ' status', answer.reason);

		return { ok: false, iface: null, status: code };
	}

	// A REPLY THE BUS CARRIED IS NOT THE SAME AS AN INTERFACE. `ok:true` with
	// a null `iface` would be a lie the caller pays for on the next line:
	// reading a property off null raises on this build ("left-hand side
	// expression is null"), and a raise inside a ubus handler ends the daemon
	// (`api/ubus.uc`'s header). netifd itself always replies with a table
	// (`ubus.c:947-949`), so this is the bus answering something else.
	let iface = normalise(answer.data, name);

	if (iface === null)
		blind(PREFIX + name + ' status', 'the reply was not an interface');

	return { ok: (iface !== null), iface: iface, status: 0 };
};

/** `up` and `down` on the per-name object (`ubus.c:1099-1100`), into
 * `interface_set_up` (`netifd-src/interface.c:1136-1166`) and `interface_set_down`
 * (`:1168-1179`) - see the header on the range §4.8 gives for the pair. */
function verb(name, method) {
	if (type(name) != 'string' || !match(name, NAME)) {
		err('netifd.' + method + ' refused: ' + sprintf('%J', name) + ' is not a section name');

		return false;
	}

	let answer = callBus(PREFIX + name, method, {});

	if (answer.ok === true)
		return true;

	err('netifd.' + method + '(' + name + ') was not accepted: ' +
		((answer.reason != null) ? answer.reason : 'no reason given'));

	return false;
}

/**
 * `interface_set_up` on the per-name object, through `verb` (`api/netifd.uc:733-749`).
 * TRUE MEANS THE OBJECT TOOK THE CALL AND NOTHING MORE: `verb` returns true on
 * `answer.ok` alone (`:732-733`), and `netifd_handle_up` calls a `void`
 * `interface_set_up` and then `return 0` whatever happened
 * (`netifd-src/ubus.c:453-464`), so this reply carries no field for "it did not
 * come up" to arrive in.
 *
 * WHICH IS WHY THE FAILURE ROAD IS `status()` AND NOT THIS RETURN. A setup that
 * fails is written into the interface's ERROR LIST rather than the ubus status:
 * `interface_set_up` ends `if (error) interface_add_error(iface, "interface",
 * error, NULL, 0)` (`netifd-src/interface.c:1164-1165`) over `NO_DEVICE` (`:1162`),
 * `DEVICE_CLAIM_FAILED` (`:1155`) or `SETUP_FAILED` (`:1159`); that list is
 * dumped as `errors[].code` (`ubus.c:936-937` into `:504`) and reaches a caller
 * as `errorCode` on any interface `normalise` built (`:484`). After an `up`
 * that means `status(name).iface.errorCode` and only that: `dump()` (`api/netifd.uc:649`)
 * and a notify (`api/netifd.uc:884`) carry the same field but answer nobody's call.
 *
 * AND THE LIST IS CLEARED ONLY ON THE ARM THAT DOES THE WORK - the part the
 * redial rule in this file's header (`:154-157`) does not say. The early return
 * for an interface that is not IFS_DOWN is `netifd-src/interface.c:1145-1146`, and
 * `interface_clear_errors` is `:1148`, BELOW it. So an `up` that no-ops leaves
 * the previous attempt's code standing, and a caller that reads `errorCode`
 * after one is reading the OLD attempt; only after `down(name)` then `up(name)`
 * does `errorCode` describe the call just made.
 *
 * FALSE IS FIVE ROADS AND DOES NOT SEPARATE THEM, unlike `status()`, which
 * hands a status number back (`api/netifd.uc:713`, `:717`): this file refusing the name
 * before any path was built (`:724-728`), no bus attached (`api/netifd.uc:453-454`), the bus
 * raising (`:455-459`), the bus answering something that is not an object
 * (`:453`), and the bus answering a status - 4 when nobody holds that name
 * (`api/ubus.uc:302`). `verb` never reads `answer.status`, so the `err` line it
 * logs (`api/netifd.uc:745-746`) is the only thing that says which. It calls no `blind()`
 * either, so a bus that said nothing moves no counter and `stats().blind`
 * stays put.
 */
export function up(name) { return verb(name, 'up'); };

/**
 * `interface_set_down` on the per-name object, through the same `verb`
 * (`api/netifd.uc:733-749`), and the FIRST HALF OF A REDIAL. True is again "the object took
 * the call": `netifd_handle_down` calls a `void` `interface_set_down` and
 * returns 0 unconditionally (`netifd-src/ubus.c:466-477`).
 *
 * UNLIKE `up`, NOTHING GATES THE STATE MACHINE. `interface_set_up` returns for
 * anything that is not IFS_DOWN (`netifd-src/interface.c:1145-1146`); `interface_set_down`
 * has one test, `!iface` (`:1171`), and the per-name object always hands it an
 * interface (`container_of`, `ubus.c:473`), so the arm that would take EVERY
 * interface down (`netifd-src/interface.c:1172-1173`) cannot be reached from this file.
 * Every call runs `iface->autostart = false` (`:1175`) and then
 * `__interface_set_down(iface, false)` (`:1177`); the switch inside decides the
 * rest - IFS_UP and IFS_SETUP tear down (`:330-342`), IFS_DOWN only releases
 * the device (`:344-347`), IFS_TEARDOWN does nothing (`:348-350`).
 *
 * WHICH IS WHY THE NOTIFY IS NOT A RECEIPT FOR THIS CALL, AND COUNTING THEM IS
 * WORSE THAN USELESS. `__interface_set_down` emits `interface_event(iface,
 * IFEV_DOWN)` SYNCHRONOUSLY only where the state was IFS_UP (`:336-337`) - but
 * BOTH tearing arms first set IFS_TEARDOWN (`:332`), and when the proto later
 * reports IFPEV_DOWN, `mark_interface_down` (`:783`) emits IFEV_DOWN AGAIN for
 * exactly that state (`:294-304`). So one `down()` of a live interface can put
 * TWO `interface.down` notifies on the wire; one of an interface still setting
 * up puts none at this call's moment and one later; one already down puts none
 * at all. From `interface_event` outward the chain is the file header's
 * (`:139-142`, `:195-208`), reached through the `iface_all_users` registration
 * `netifd-src/interface-event.c:215-218` makes (`netifd-src/interface.c:505-507`, walked at
 * `:266-267`). No notify names the request that caused it, so the read-back is
 * `status(name)`, the same as after `reload()`.
 *
 * The `false` road is `up`'s, through the same `verb` and undivided the same
 * five ways; there is nothing about it particular to `down`.
 */
export function down(name) { return verb(name, 'down'); };

/** `network reload` (`ubus.c:207`). TRUE MEANS NETIFD TOOK THE CALL AND
 * NOTHING MORE - see the header: an `ip4table`-only change emits no notify, so
 * the caller reads the effect back with `status(name)` before it continues. */
export function reload() {
	let answer = callBus('network', 'reload', {});

	if (answer.ok === true)
		return true;

	err('netifd.reload was not accepted: ' +
		((answer.reason != null) ? answer.reason : 'no reason given'));

	return false;
};

/** Request the same reload without holding up this daemon's notification
 * consumer. {ok,reason?} says whether the call started, not whether network
 * changes are settled. cb({ok,status?,reason?}) reports the single reply;
 * a timeout is an unresolved request, not proof the server made no changes.
 */
export function reloadAsync(cb) {
	if (type(cb) != 'function')
		return { ok: false, reason: 'reloadAsync needs a callback' };
	return callBusAsync('network', 'reload', {}, function(answer) {
		if (answer.ok !== true)
			err('netifd.reload was not accepted: ' + text(answer.reason));
		cb(answer);
	});
};

/**
 * The only netifd event source. `cb({event:'update'|'down', iface})` for every
 * interface, off one subscription to the aggregate object.
 *
 * `onRemove` is optional and passed straight through: the object going away is
 * a netifd restart, and the runtime answers it by subscribing again and
 * calling the auditor's `reset()`.
 *
 * A SECOND `subscribe` DISOWNS THE FIRST, for the same reason `attach` does:
 * this file holds one subscription, and a caller re-subscribing after an
 * `onRemove` would otherwise leave the old registration firing into the old
 * callback on a bus that is still alive (O34).
 *
 * THREE ANSWERS, AND THEY WERE TWO. A handle is the value. `no-callback` and
 * `no-bus` are REFUSALS - `{ok:false, reason}`, logged as well as returned -
 * because both are this file declining to register: a caller that subscribes
 * with no callback, or before `attach`, will be refused again for as long as
 * it makes that call, and the fix is at the call. `null` is now one thing
 * only: `api/ubus.subscribe` did not hand a handle back, which is the bus
 * saying nothing and the one road worth trying again. Both refusals answered
 * `null` before this file came under api-answers, so a caller testing
 * `handle === null` used to catch all three and now catches only the last -
 * `isRefusal()` is what separates the other two. A refusal is an object, as a
 * handle is, and carries no `remove()`: calling one on it raises.
 */
export function subscribe(cb, onRemove) {
	if (type(cb) != 'function') {
		err('netifd.subscribe refused: a subscriber needs a callback function as its first argument, and was handed a ' + type(cb));

		return refusal('no-callback');
	}

	if (bus === null) {
		err('netifd.subscribe refused: no bus is attached - call netifd.attach({bus}) with a ubus that has call() and subscribe() before subscribing');

		return refusal('no-bus');
	}

	let onNotify = function(message) {
		let msg = objectOr(message);
		let kind = text(msg.type);

		if (kind != 'interface.update' && kind != 'interface.down')
			return;

		let one = normalise(msg.data, null);

		if (one === null) {
			err('netifd: an ' + kind + ' notify carried no interface name and was dropped');

			return;
		}

		counts.notifies++;
		cb({ event: (kind == 'interface.update') ? 'update' : 'down', iface: one });
	};

	dropSubscription('subscribe');

	let handle = bus.subscribe(AGGREGATE, onNotify,
		(type(onRemove) == 'function') ? onRemove : null, [ AGGREGATE ]);

	// NOT SILENT, because this is the road that means "the bus said nothing"
	// and a subscriber that never fires is otherwise indistinguishable from a
	// router where nothing changed (api-answers: a `null` that means an error
	// is logged).
	if (handle == null) {
		err('netifd.subscribe: api/ubus.subscribe handed back no handle for ' + AGGREGATE +
			'; no notify will arrive and nothing is subscribed');

		return null;
	}

	subscription = handle;

	return handle;
};

/**
 * `network.device status` with no name: one table per PRESENT device
 * (`netifd-src/device.c:1336-1345` skips the absent ones, so `present` is true
 * for every row here). `type` and `present` are unconditional (`:1349-1350`),
 * `up` and `carrier` are added only past the `!dev->present` return
 * (`:1352-1356`), and `macaddr` only for an ACTIVE device whose merged
 * settings carry `DEV_OPT_MACADDR` (`:1367, :1380-1381`).
 *
 * `null` is "netifd did not answer". The fallback for that is
 * `api/sysfs.netDevices()`; callers choose that fallback. With a name list,
 * each reply is bounded to one device and no aggregate status is sent.
 */
function deviceRow(one) {
	let mac = text(one.macaddr), kind = text(one.type);
	return {
		present: flag(one.present, false), up: flag(one.up, false),
		carrier: flag(one.carrier, false),
		macaddr: length(mac) ? mac : null, type: length(kind) ? kind : null
	};
}

function deviceFlag(value) {
	return type(value) == 'bool' || (type(value) == 'int' && (value == 0 || value == 1));
}

/** With names, read only those devices: no aggregate reply at any router size.
 * Netifd's named status returns INVALID_ARGUMENT for an unknown device
 * (netifd-src/ubus.c:242-245); other failures leave the whole read unknown. */
export function devices(names) {
	if (names != null) {
		if (type(names) != 'array' || length(names) > 512) {
			err('netifd.devices refused: named reads require at most 512 device names');
			return refusal('device-window');
		}
		let wanted = {};
		for (let name in names) {
			if (type(name) != 'string' || !match(name, /^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}$/)) {
				err('netifd.devices refused: invalid device name');
				return refusal('not-a-device-name');
			}
			wanted[name] = true;
		}
		let out = {};
		for (let name in wanted) {
			let answer = callBus('network.device', 'status', { name: name });
			if (answer.ok !== true && answer.status == STATUS_INVALID_ARGUMENT) continue;
			if (answer.ok !== true || type(answer.data) != 'object' || !deviceFlag(answer.data.present) ||
				(flag(answer.data.present, false) && !deviceFlag(answer.data.up)))
				return blind('network.device status ' + name, answer.reason ?? 'malformed reply');
			let row = deviceRow(answer.data);
			if (row.present) out[name] = row;
		}
		return out;
	}
	let answer = callBus('network.device', 'status', {});

	if (answer.ok !== true || type(answer.data) != 'object')
		return blind('network.device status', answer.reason);

	let out = {};

	for (let name in answer.data) {
		let one = objectOr(answer.data[name]);
		out[name] = deviceRow(one);
	}

	return out;
};

/** The names an auditor will address, filtered the way `status` filters its
 * own argument. Lifted out of `audit` because `names()` installs a new list
 * and must filter it identically - two spellings of this would be two answers
 * to "is that a section name". */
function validNames(names) {
	let out = [];

	for (let one in arrayOr(names)) {
		if (type(one) == 'string' && match(one, NAME))
			push(out, one);
	}

	return out;
}

/**
 * The sweep. `status()` for `budget` names per tick, remembering where it
 * stopped, and WRAPPING ROUND rather than stopping at the end - it is a
 * continuous correction channel, not only the initial fill [N4, P15].
 *
 * THE TIMER IS THE RUNTIME'S, not this file's: a daemon arms
 * `loop.rearming(1000, () => auditor.tick())` (§4.20, T17) so the budget is
 * names per second. This file owns the cursor and the sweep count, which is
 * the half a probe can drive without a loop at all.
 *
 * `done` counts THIS sweep and is put back to zero when the cursor wraps, so
 * `done == total` is true on the tick that finishes a sweep and on no other -
 * which is exactly the `complete:false` the store carries until `sweep >= 1`
 * [F16].
 *
 * A TICK ANSWERS THREE LISTS, NOT TWO, and the third is the whole reason this
 * function can be trusted as evidence. `status()` already separates the two
 * roads §4's second convention separates - status 4 is netifd ANSWERING "there
 * is no such object", anything else is netifd not answering at all - and an
 * auditor that folded them into one `missing` array would hand a store the
 * same shape for "these interfaces are gone" and "the bus was down for this
 * whole tick". So: `missing` is status 4 and `dark` is everything else.
 *
 * The one status that is neither is 2, this file refusing a name before it
 * built a path - and it cannot arrive here, because `validNames` below filters
 * the list with the same `NAME` `status()` checks against. It would land in
 * `dark`, which is the safe side: a sweep that could not read a name is not
 * evidence, whoever could not read it.
 *
 * AND A SWEEP IN WHICH ANY NAME WENT DARK DOES NOT COUNT AS A SWEEP. `sweep`
 * is the completeness signal F16 reads; a sweep that could not read part of
 * itself is not evidence that the store is complete, whatever `done == total`
 * says on the tick that finishes it. The cursor still wraps - the next sweep
 * starts from the first name - but the counter does not move until a whole
 * pass came back answered.
 *
 * `names(list)` installs a new list and is the correction channel's own
 * correction channel: above `dump_max` the dump is refused, so a new interface
 * name can only arrive from a notify, and an auditor built once at start-up
 * would sweep a list that can never learn it. It KEEPS THE CURSOR where the
 * name it was on is still present, so a router whose names churn is still swept
 * rather than restarted every time one arrives, and it puts `done` back to zero
 * because the sweep it belonged to no longer exists. It does NOT clear the dark
 * latch: the sweep it lands in the middle of is the same sweep, and a name that
 * went unread earlier in it went unread whatever the list did afterwards.
 *
 * `reset()` restarts from the first name AND PUTS `sweep` BACK TO ZERO. Its
 * documented caller is the runtime after `onRemove` - netifd went away and came
 * back - and every reading this auditor holds was taken from the daemon that
 * died. Leaving `sweep` at 1 there would let a store read "complete" off
 * evidence gathered from a process that no longer exists, which is the same
 * confusion `dark` exists to prevent, one level up.
 */
export function audit(names, budget) {
	let list = validNames(names);

	let step = number(budget, AUDIT_BUDGET);

	if (step < 1)
		step = AUDIT_BUDGET;

	let at = 0;
	let sweep = 0;
	let done = 0;

	// Did anything go dark since the cursor was last at the first name? Latched
	// across the ticks of one sweep, because a bus that was down for the second
	// tick of three spoils the sweep the third one finishes.
	let darkened = false;

	// Whether the EMPTY list has already been counted as a swept one. Without
	// it, a router with no interfaces counted a sweep on every tick, and the
	// runtime ticks this once a second on `loop.rearming(1000)` - so `sweeps`
	// climbed by 86,400 a day on the quietest router in the fleet and stopped
	// being a number anybody could read as "passes over the list". Found by a
	// T30 critic. An empty list is still a FINISHED sweep, which is why it is
	// counted once rather than not at all; `names()` clears the flag, because a
	// list that changed is a new thing to sweep.
	let emptySwept = false;

	let report = function() {
		return { done: done, total: length(list), sweep: sweep };
	};

	// A router with no interfaces sweeps in one tick and is COMPLETE, not
	// forever incomplete: an empty list is a finished sweep over nothing.
	let tick = function() {
		// After an oversized ubus reply or FD exhaustion, the aggregate may
		// reappear before netifd registers network and its per-name objects.
		// Their NOT_FOUND is not evidence that all configured interfaces went.
		let available = false;
		try { available = (bus !== null && bus.has('network') === true); }
		catch (e) { available = false; }
		if (!available) {
			at = 0;
			done = 0;
			sweep = 0;
			darkened = false;
			emptySwept = false;
			return { ...report(), available: false, ifaces: [], missing: [], dark: [] };
		}

		if (at == 0) {
			done = 0;
			darkened = false;
		}

		if (length(list) == 0) {
			if (!emptySwept) {
				emptySwept = true;
				sweep++;
				counts.sweeps++;
			}

			return { done: 0, total: 0, sweep: sweep, ifaces: [], missing: [], dark: [] };
		}

		emptySwept = false;

		let ifaces = [];
		let missing = [];
		let dark = [];
		let taken = 0;

		while (taken < step && at < length(list)) {
			let answer = status(list[at]);

			if (answer.ok === true && answer.iface !== null)
				push(ifaces, answer.iface);
			else if (answer.status == STATUS_NOT_FOUND)
				push(missing, list[at]);
			else {
				push(dark, list[at]);
				darkened = true;
			}

			at++;
			taken++;
			done++;
		}

		if (at >= length(list)) {
			at = 0;

			if (!darkened) {
				sweep++;
				counts.sweeps++;
			}
		}

		return { done: done, total: length(list), sweep: sweep, ifaces: ifaces,
			missing: missing, dark: dark };
	};

	return {
		tick: tick,
		report: report,
		budget: () => step,
		names: function(next) {
			let where = (at < length(list)) ? list[at] : null;

			list = validNames(next);
			at = (index(list, where) >= 0) ? index(list, where) : 0;
			done = 0;
			emptySwept = false;

			return report();
		},
		reset: function() {
			at = 0;
			done = 0;
			sweep = 0;
			darkened = false;
			emptySwept = false;

			return report();
		}
	};
};

/** What this file has done, for `selftest` and for a probe. */
export function stats() {
	return { ...counts };
};

/** Between blocks of a probe. The bus and the subscription stay. */
export function resetStats() {
	counts = { dumps: 0, statuses: 0, refusals: 0, blind: 0, notifies: 0, sweeps: 0 };
};
