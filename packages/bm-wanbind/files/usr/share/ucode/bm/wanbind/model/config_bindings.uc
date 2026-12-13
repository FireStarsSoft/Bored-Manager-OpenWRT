// `config direct` sections: one address nailed to one port by hand.
//
// An instance hands every client on a LAN whichever WAN is free at the time. A
// direct binding is the other thing people want out of a multi-WAN router: this
// address, that port, always, chosen by a person rather than by a pool.
//
// It is decided on the router rather than in the app because the router is the
// source of truth for it. The daemon reconciles these on boot and on netifd
// events with nothing attached to it, so a binding has to keep working when the
// app is uninstalled, when the laptop it ran on is shut, and when the router
// comes back up at three in the morning on its own.
//
// THE STAKES ARE HIGHER HERE THAN NEXT DOOR. An instance that is quietly
// dropped leaves a LAN behaving as it did before anybody configured anything. A
// binding that is quietly dropped leaves its owner believing one address is
// pinned to one port when it is taking whatever the router picked - which is
// the failure the whole feature exists to deny. So nothing here is corrected on
// the way past, and nothing is silently ignored: every refusal is a sentence,
// and a refused binding is still in the list with its sentence on it.
//
// TWO BANDS, AND WHY BOTH ARE REFUSED RATHER THAN MOVED. The binding band sits
// BELOW every instance's `rule_pref_base`, and that placement is the whole of
// how a hand-placed binding beats the pool: the kernel walks ip rules from the
// lowest preference upwards and the first match decides. Let the bands overlap
// and it is not merely a tie - the instance planner counts its free client
// preferences from its own base upwards, adopts a binding's rule as one of its
// own assignments, finds no lease that justifies it, and deletes it on the next
// pass, once per pass, with nothing anywhere saying why the address keeps
// losing its WAN. The LAN-local escape band sits below that again, for the
// reason `localFrom` gives. A band that cannot hold its own width falls back to
// the shipped default and says so; a band that reaches into somebody else's
// range does NOT move, because the app's stamped numbers and the router's
// disagreeing about where a binding lives is the one thing every number here is
// arranged to prevent.
//
// WHAT CHANGED AT T53, AND WHAT DID NOT. Until T53 these five readers lived in
// `bm/wanbind/config.uc` and each took a live uci cursor. They now take the
// SNAPSHOT `bm.api.uci.snapshot` produces and walk `snap.sections`, which
// `api/uci` has already sorted into file order - the same order `foreach`
// handed over, which is what keeps "first in file order keeps what it claimed"
// true. `uciName`, `bindableIp` and `bindableMac` are now `bm/lib/`'s, lifted
// there by T11 and NOT copied here: the check has to refuse exactly what the
// write refuses, and two spellings of a predicate is how that stops being true.
// No bound, no number and no sentence moved.
//
// Layer: model, feature wanbind (ceiling 500 code lines,
// `packages/docs/layers.md#table:layers`). Pure: no api import, no C module,
// no clock, no log.

import { flag, number, text, uciName } from 'bm.lib.uci_values';
import { bindableIp, validIp } from 'bm.lib.ipv4';
import { bindableMac, normalizeMac } from 'bm.lib.mac';

import * as bands from 'bm.model.bands';

import { optionsOf } from 'bm.wanbind.model.config_main';

// Where the priorities a binding may take start, and how many there are. 1000
// is DIRECT_PREF_SPAN in the module's records.ts and 19000 is its
// `directPrefBase` default; both halves have to agree about the width, or the
// app allocates a number the router then refuses.
const DIRECT_PREF_BASE = bands.DIRECT_PREF_BASE;
const DIRECT_PREF_SPAN = bands.DIRECT_PREF_SPAN;

// Where the LAN-local escape rules sit: one rule per LAN this router serves,
// `to <that LAN> lookup main`, every one of them read BEFORE any binding rule.
// A one-to-one binding sends everything from an address to its WAN's routing
// table, and that table knows only how to leave the building: with no escape, a
// bound machine reaches the internet and not the printer on the next desk.
// Sixty-four is the span because it is one rule per LAN and a router with
// sixty-four LANs is not a thing this package has ever seen; the width is
// checked against `direct_pref_base` rather than assumed to fit.
const LOCAL_PREF_BASE = bands.LOCAL_PREF_BASE;
const LOCAL_PREF_SPAN = bands.LOCAL_PREF_SPAN;

// The kernel's own ceiling for an ip rule priority, and for a table number.
const MAX_PREF = bands.MAX_PREF;
const MAX_TABLE = bands.MAX_TABLE;


/**
 * What this binding follows, or null when it cannot be read.
 *
 * Dashes are read as colons and letters are lower-cased on the way in, because
 * that is the spelling the lease file carries and somebody copying a MAC out of
 * a Windows dialog has still named the right device. `bm.lib.mac.normalizeMac`
 * does the dash reading itself since T11, so the `replace` this used to do by
 * hand in front of it is gone rather than duplicated.
 *
 * Null covers every way of getting this wrong; the sentence that explains which
 * way is `refuseDirect`'s job, because only that has both raw values in front
 * of it.
 */
export function readTarget(ipText, macText) {
	if (length(ipText) && length(macText))
		return null;

	if (length(ipText))
		return validIp(ipText) ? { kind: 'ip', ip: trim(ipText) } : null;

	if (length(macText)) {
		let mac = normalizeMac(macText);

		return length(mac) ? { kind: 'mac', mac: mac } : null;
	}

	return null;
};

/**
 * The band new bindings are numbered in, and whether it is safe to number in.
 *
 * `reason` is null when the band is usable and a sentence when it is not, for
 * the same reason every refusal in this file is a sentence: this one has to
 * reach somebody BEFORE a binding exists to be refused, because by then the
 * failure is an address that is not going where its owner was told it goes.
 *
 * `list` is the usable instances. Declared above its callers because ucode
 * resolves a name when it compiles the function that mentions it, so a callee
 * further down the file is a global load that raises the first time the line
 * runs.
 */
export function bandFrom(snap, list) {
	let options = optionsOf(snap, 'main');
	let base = number(options.direct_pref_base, DIRECT_PREF_BASE);
	let fallbackReason = null;

	if (base < 1 || base + DIRECT_PREF_SPAN - 1 > MAX_PREF) {
		fallbackReason = sprintf('direct_pref_base %d cannot hold %d ip rule priorities; using %d',
			base, DIRECT_PREF_SPAN, DIRECT_PREF_BASE);
		base = DIRECT_PREF_BASE;
	}

	let reason = null;

	for (let one in list) {
		if (base + DIRECT_PREF_SPAN > one.rulePrefBase) {
			reason = sprintf('direct_pref_base %d opens a band of %d that reaches %d, which is not below instance %s\'s rule_pref_base %d. A binding numbered up there is adopted by that instance as one of its own client assignments and deleted on the next pass. Lower direct_pref_base, or raise that instance\'s rule_pref_base',
				base, DIRECT_PREF_SPAN, base + DIRECT_PREF_SPAN - 1, one.id, one.rulePrefBase);
			break;
		}
	}

	return {
		base: base,
		span: DIRECT_PREF_SPAN,
		top: base + DIRECT_PREF_SPAN - 1,
		reason: reason,
		usable: (reason == null),
		fallbackReason: fallbackReason
	};
};

/**
 * Where the LAN-local escape rules may sit, and whether they may.
 *
 * Refused rather than corrected, for the reason the direct band is: a base that
 * reaches into the binding band would put an escape rule AFTER a binding's own
 * rule, which is the same as having no escape at all - and silently, on a
 * router where every page reads bound.
 */
export function localFrom(snap, band, list) {
	let options = optionsOf(snap, 'main');
	let enabled = flag(options.lan_local, true);
	let base = number(options.local_pref_base, LOCAL_PREF_BASE);

	let reason = null;

	if (base < 1 || base + LOCAL_PREF_SPAN - 1 > MAX_PREF) {
		reason = sprintf('local_pref_base %d cannot hold %d ip rule priorities', base, LOCAL_PREF_SPAN);
	}
	else if (base + LOCAL_PREF_SPAN > band.base) {
		reason = sprintf('local_pref_base %d opens a band of %d that reaches %d, which is not below direct_pref_base %d. The LAN-local rules have to be read before every binding, or a bound address is sent out of its WAN addressed to a network on the other side of this router. Lower local_pref_base, or raise direct_pref_base',
			base, LOCAL_PREF_SPAN, base + LOCAL_PREF_SPAN - 1, band.base);
	}
	else {
		for (let one in list) {
			if (base + LOCAL_PREF_SPAN > one.rulePrefBase) {
				reason = sprintf('local_pref_base %d opens a band of %d that reaches %d, which is not below instance %s\'s rule_pref_base %d. The LAN-local rules have to be read before every assignment, or a seated client is sent out of its WAN addressed to a network on the other side of this router. Lower local_pref_base, or raise that instance\'s rule_pref_base',
					base, LOCAL_PREF_SPAN, base + LOCAL_PREF_SPAN - 1, one.id, one.rulePrefBase);
				break;
			}
		}
	}

	return {
		enabled: enabled,
		base: base,
		span: LOCAL_PREF_SPAN,
		top: base + LOCAL_PREF_SPAN - 1,
		reason: reason,
		usable: (reason == null)
	};
};

/**
 * Why this binding cannot be used, or null.
 *
 * `live` carries the usable instances and the band, because half of what makes
 * a binding wrong is what the rest of the file says.
 */
export function refuseDirect(one, live) {
	if (length(one.ip) && length(one.mac)) {
		return 'both ip and mac are set, and a binding follows one thing: an address, or a device wherever its lease puts it. Delete whichever of the two was not meant';
	}

	if (!length(one.ip) && !length(one.mac))
		return 'neither ip nor mac is set, so there is nothing for this binding to follow';

	if (!one.target && length(one.ip))
		return sprintf('ip %s is not an IPv4 address', one.ip);

	if (!one.target)
		return sprintf('mac %s is not a MAC address; six hex pairs, separated by colons', one.mac);

	// Both of these parse and neither is a host. A rule written from 0.0.0.0
	// matches every source on the router, which is not a binding but a default
	// route with one address's name on it.
	if (one.targetKind == 'ip' && !bindableIp(one.target.ip))
		return sprintf('ip %s is not one host\'s address, so there is nothing here to bind', one.target.ip);

	if (one.targetKind == 'mac' && !bindableMac(one.target.mac))
		return sprintf('mac %s is not one device\'s address, so no lease will ever answer to it', one.target.mac);

	if (!length(one.wan))
		return 'no wan is set, so there is no port for this binding to leave through';

	if (!uciName(one.wan)) {
		return sprintf('wan %s is not a UCI interface name. This wants the name of the section in /etc/config/network - wan, wan2 - and not the device underneath it, which is what eth1.101 and br-lan are',
			one.wan);
	}

	if (length(one.lan) && !uciName(one.lan)) {
		return sprintf('lan %s is not a UCI interface name. This wants the section in /etc/config/network the address sits behind - lan, lan_guest - and not the bridge device, which is what br-lan is',
			one.lan);
	}

	if (!(one.whenDown in [ 'hold', 'fallback' ])) {
		return sprintf('when_down %s is neither hold nor fallback. hold parks the address on the unreachable table, so while its WAN is down it has no way out at all; fallback re-points it at the main table, so it leaves over whatever connection the router would have used anyway. There is no third answer - taking the rule away is fallback with nothing to say so',
			one.whenDown);
	}

	if (one.pref < 1) {
		return sprintf('no pref is set, or it is not a number. This is the ip rule priority this binding\'s rule is written at, and the daemon will not pick one: a number the app and the router had each chosen separately would be two rules for one address. Take a free one from %d-%d',
			live.base, live.top);
	}

	if (one.pref > MAX_PREF)
		return sprintf('pref %d is above %d, which is the highest ip rule priority the kernel takes', one.pref, MAX_PREF);

	// The first instance that would swallow it, rather than the lowest base on
	// the router: naming one of them is enough to act on, and every one of them
	// has the same fix.
	for (let ins in live.instances) {
		if (one.pref >= ins.rulePrefBase) {
			return sprintf('pref %d is not below instance %s\'s rule_pref_base %d. The lowest matching ip rule decides, so at or above that number this binding no longer outranks the WAN that instance would assign - and worse, that instance counts its own client priorities from there upwards, adopts this rule as one of its assignments, finds no lease behind it and removes it. Move this binding into %d-%d',
				one.pref, ins.id, ins.rulePrefBase, live.base, live.top);
		}
	}

	if (one.table < 1) {
		return 'no table is set, or it is not a number. This is the routing table the bound WAN puts its default route in - `option ip4table` on that interface in /etc/config/network';
	}

	if (one.table > MAX_TABLE)
		return sprintf('table %d is not a routing table number; the highest is %d', one.table, MAX_TABLE);

	if (one.table == bands.TABLE_MAIN) {
		return 'table 254 is the router\'s own main table. A rule pointing there sends this address out over whichever connection the router would have picked anyway, while every row on every surface reads bound - which is when_down fallback wearing the name of a binding. Use the WAN\'s own ip4table';
	}

	if (one.table == bands.TABLE_LOCAL)
		return 'table 255 is the local table, which holds the router\'s own addresses and no way off the router';

	// A WAN's table is never one of these, so this only ever fires on a typo -
	// and the typo is expensive, because the table it lands in holds nothing
	// but `unreachable default`.
	for (let ins in live.instances) {
		if (one.table == ins.catchAllTable) {
			return sprintf('table %d is instance %s\'s catch_all_table, which holds nothing but `unreachable default`. The rule would be written, the row would read bound, and every packet from %s would be dropped. Use the WAN\'s own ip4table',
				one.table, ins.id, one.label);
		}
	}

	return null;
};

/** One `config direct` section, read as this daemon means it. `pref` and
 * `table` are read AS WRITTEN and never re-derived: they are what the rule
 * already on the router was written against, so a binding whose numbers were
 * quietly recomputed from today's settings would send the next pass hunting in
 * the wrong band and leave the real rule behind, unowned and still steering
 * traffic. */
function bindingOf(section) {
	let options = (type(section.options) == 'object') ? section.options : {};

	let one = {
		id: text(section.name),
		name: text(options.name),
		enabled: flag(options.enabled, true),
		ip: text(options.ip),
		mac: text(options.mac),
		wan: text(options.wan),
		lan: text(options.lan),
		// Absent means hold, here and in the app's reader both. A binding whose
		// choice was lost has to fail closed rather than quietly start letting
		// the address out over the default connection - but a word that is
		// neither is refused above, because somebody typing `drop` asked for
		// something and would otherwise silently get the opposite of it.
		whenDown: lc(text(options.when_down)),
		pref: number(options.pref, 0),
		table: number(options.table, 0)
	};

	if (!length(one.name))
		one.name = one.id;

	if (!length(one.whenDown))
		one.whenDown = 'hold';

	one.target = readTarget(one.ip, one.mac);
	one.targetKind = one.target ? one.target.kind : '';
	one.label = one.target
		? (one.target.kind == 'ip' ? one.target.ip : one.target.mac)
		: (length(one.ip) ? one.ip : one.mac);

	// The section that took what this one was refused for, filled in by the
	// collision pass in `readDirect`. Empty for a section refused on its own
	// fields, which is every refusal `refuseDirect` makes.
	one.blame = '';
	one.claim = '';

	return one;
}

/**
 * One section, read and judged on its own fields.
 *
 * The per-section half of the reader, on its own so that a section nobody has
 * written yet can be asked the same questions as one in the file. That is what
 * `bm.wanbind.model.bind_plan` does with it: it builds the section `bind` would
 * write, reads it HERE, and so cannot answer a question about a binding
 * differently from the read-back that follows the write (T56).
 *
 * `blame` is empty for everything this decides: only the pass below can say
 * which other section took something.
 */
export function readOne(section, live) {
	let one = bindingOf(section);

	one.reason = refuseDirect(one, live);
	one.usable = (one.reason == null);

	return one;
};

/**
 * The collision pass, over a list of already-read sections, in file order.
 *
 * Split out of `readDirect` at T56 for one reason: `bind_plan` has to know
 * whether a write would bring a refused section back into force and take a
 * priority or an address off a binding that is reading now. `bind` has always
 * answered that by writing, committing, reading the file back and rolling the
 * write back when it did not like what it saw; `bind_check` could not answer it
 * at all and said so in a warning, because the only way to answer it was a
 * second copy of this loop - two readers of one file, which is the fault this
 * package has already paid for twice (the binding resurrection regression).
 *
 * There is no second copy. `bind_plan` splices the section it is about to write
 * into the list this file already read, hands it back HERE, and reads the
 * answer. Mutates in place and returns the same list, because that is what
 * `readDirect` above wants of it.
 */
export function settle(out) {
	// What no section can see on its own: the other sections.
	//
	// Two rules at one priority is not a tie the kernel breaks in any order
	// worth relying on, and two bindings following one address means the
	// lower-numbered rule decides while the other is never reached - one row
	// reading bound for something it is not doing. First in file order keeps
	// what it claimed, which is the only rule here that does not change when
	// somebody adds a section at the end.
	//
	// A disabled binding neither claims nor is checked: it writes no rule, so
	// it collides with nothing, and refusing it would mean the way to free a
	// priority was to delete a section rather than switch it off.
	let claimedPref = {};
	let claimedTarget = {};

	for (let one in out) {
		if (one.reason || !one.enabled)
			continue;

		let prefKey = sprintf('%d', one.pref);

		if (prefKey in claimedPref) {
			one.reason = sprintf('pref %d is already taken by binding %s, and two ip rules at one priority is not an order anything can rely on',
				one.pref, claimedPref[prefKey]);
			one.usable = false;
			// Which section took it, recorded rather than left to be re-derived
			// from the sentence or by scanning. A section can collide with one
			// binding on its priority and another on its address, and this loop
			// refuses it for the first of the two - so a reader that worked out
			// the claimant for itself could name the other one, and `bind_many`
			// then put back an entry that had taken nothing while the entry that
			// had taken the priority was reported as written.
			one.blame = claimedPref[prefKey];
			// Which of the two claims it lost, recorded for the same reason as
			// `blame`: `bind_check` used to work it out from which field the
			// caller had changed, which is a guess about a sentence this loop
			// already knows the answer to.
			one.claim = 'pref';
			continue;
		}

		let targetKey = one.targetKind + ' ' + one.label;

		if (targetKey in claimedTarget) {
			one.reason = sprintf('binding %s already follows %s. The lower-numbered rule decides and the other is never reached, so one of these two would do nothing while its row said otherwise',
				claimedTarget[targetKey], one.label);
			one.usable = false;
			one.blame = claimedTarget[targetKey];
			one.claim = 'target';
			continue;
		}

		// Both claims registered together, and only once the section has
		// survived both tests. Registering the priority on the way past the
		// first test, a section refused for its ADDRESS went on owning its
		// number against every later section - while writing no rule, because a
		// refused row has no desired rule at all. `bindCheck` skips a refused
		// section when it asks whether a priority somebody SENT is already
		// taken, exactly as it should, so the check said yes to a number the
		// read-back then refused: "pref 19200 is already taken by binding b",
		// naming a binding that is itself broken and steering nothing.
		// (Allocating a free one is the other way round on purpose: both this
		// file and `freePref` count a refused section's number as taken,
		// because the section is still in the file and still carries it.)
		claimedPref[prefKey] = one.id;
		claimedTarget[targetKey] = one.id;
	}

	return out;
};

/**
 * Every binding in the file, refused ones included, in file order.
 *
 * Same contract as `readInstances` next door, and for the same reason: a
 * section that has simply disappeared from every list is the hardest kind of
 * mistake to find. `id` is the UCI section name, so `config direct 'desk'` is
 * `desk` everywhere; `reason` is null when the binding is usable and the
 * refusal sentence when it is not, and it is the sentence syslog gets.
 */
export function readDirect(snap, live) {
	let out = [];

	if (type(snap) != 'object' || type(snap.sections) != 'array')
		return out;

	for (let section in snap.sections) {
		if (section.type != 'direct')
			continue;

		push(out, readOne(section, live));
	}

	return settle(out);
};
