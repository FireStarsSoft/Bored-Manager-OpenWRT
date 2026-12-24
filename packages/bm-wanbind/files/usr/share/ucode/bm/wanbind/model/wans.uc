// What netifd says an interface is, and whether it may take a client - as
// arithmetic, with nothing underneath it.
//
// The five names here were the model half of `wanbind/wans.uc`, sitting in the
// same file as `dump` and `status`, which are two ubus calls. Nothing forced
// them together: `normalise` is a reading of one reply, `state` is a reading of
// one normalised entry, and `pool`, `usable` and `carrierMatches` are readings
// of a list. Every one of them can be asked with a router written down, and the
// file they lived in could not be loaded without a bus.
//
// So this file imports no C module, contacts nothing and reads no clock. That
// is not tidiness: `state()` is the function that decides a WAN is in error and
// a client should be moved off it, and until now the only way to ask it a
// question was to stand up a fake ubus and hand it a dump. The probe beside
// this one hands it an object.
//
// WHAT DID NOT COME, AND WHY
//
//   `dump` and `status` stayed with the bus. They are `api/netifd`'s work and
//   T60 (`wanbind/ctl/wans`) rewrites their callers onto it; moving them here
//   would put a ubus call in a model, which is the one thing this layer does
//   not do.
//
//   `lanCidr`, `lanDevice` and the six arithmetic names - `network`, `ipToInt`,
//   `rangeCidrs`, `inRange`, `contains`, `hostAddress` - stayed too, and that
//   is a decision rather than an oversight. Each of the six has a twin in
//   `bm.lib.ipv4` that answers DIFFERENTLY on two documented inputs (a
//   four-digit octet, and leading or trailing whitespace -
//   `packages/ci/probes/lib-ipv4.uc:113-125` writes both down), and `lanCidr`
//   and `lanDevice` are one call to `network()` each. Lifting them here would
//   have meant either carrying a second copy of the arithmetic into the model
//   layer or changing two answers on the router inside a task whose subject is
//   neither. T65 moved them, unchanged, to `bm/wanbind/model/wans_net.uc` so
//   the flat file could go; whether they give way to `bm.lib.ipv4` is T66's.
//
// THE NUMBER AND TEXT READERS ARE THIS FILE'S OWN, DELIBERATELY
//
//   `bm.lib.uci_values` exists because eight private copies of `text()` and
//   `number()` had grown across the tree, and T53 moved `wanbind/config.uc`'s
//   readers onto it. These two are not moved, and the lib's own header says
//   why: it names `wans.uc:20-30` as the copy that does NOT trim and has no
//   `double` arm, so `text(' pppoe ')` is `' pppoe '` here and `'pppoe'`
//   there, and `number(1.9)` is 0 here and 1 there. Both differences are
//   reachable from this file - `normalise` puts `text(entry.proto)` in the
//   field `pool()` filters on, and `number(entry.ip4table)` in the field
//   `state()` calls a WAN unusable for lacking. These values come off ubus
//   rather than out of UCI, so the lib is not obviously right about them
//   either; changing two live readings on the router is a task with its own
//   evidence, not a side effect of a move. T66 is where the choice is made.
//
// THE FACTS STORE
//
//   `store()` and the four setters are new, and they are the wanbind half of
//   [F16]. A store that has not been read whole cannot tell "this WAN is not
//   there" from "nothing has looked yet", and the difference decides whether a
//   client gets moved off a line that is in fact up. The controller (T60) owns
//   saying when the store is complete - one `dump` that answered for every
//   interface, or one audit sweep that finished - and `usable()` refuses every
//   WAN until it does. Same shape, same words and the same division of labour
//   as `bm/pppoe/model/sessions.uc:199-201, 640-672`, which is the pool's half
//   of the same finding.

// T33: the `eth4m1` naming rule is the model's, because the same rule decides
// whether a pool member is on a carrier and whether an instance's carrier
// covers a WAN, and two spellings of it is how an instance handed out an empty
// pool on a router where every WAN was up.
import * as naming from 'bm.model.pool_naming';
import { matchText as match } from 'bm.lib.pattern';

// Interfaces that can carry a client. Anything else on the carrier - a bridge
// member, a relay, an unmanaged device - is not a WAN and is left alone.
const WAN_PROTOS = [ 'pppoe', 'dhcp', 'static' ];

// See the header: not `bm.lib.uci_values.text`, which trims.
function text(value) {
	return type(value) == 'string' ? value : '';
}

// See the header: not `bm.lib.uci_values.number`, which has a `double` arm and
// a caller-supplied fallback.
function number(value) {
	if (type(value) == 'int')
		return value;
	if (type(value) == 'string' && match(trim(value), /^[0-9]+$/))
		return int(trim(value));
	return 0;
}

/**
 * The most recent error netifd recorded, or ''.
 *
 * The last entry rather than the first: netifd appends, so the newest is the
 * one that describes why the interface is in the state it is in now.
 */
function errorCode(entry) {
	if (type(entry.errors) != 'array')
		return '';

	for (let i = length(entry.errors) - 1; i >= 0; i--) {
		let one = entry.errors[i];

		if (type(one) == 'string' && length(trim(one)))
			return trim(one);

		if (type(one) == 'object') {
			let code = text(one.code) || text(one.message);
			if (length(code))
				return code;
		}
	}

	return '';
}

function address(entry) {
	if (type(entry['ipv4-address']) != 'array')
		return null;

	for (let one in entry['ipv4-address']) {
		if (type(one) != 'object')
			continue;

		let addr = text(one.address);
		let mask = number(one.mask);
		if (length(addr) && mask >= 0 && mask <= 32)
			return { addr: addr, mask: mask };
	}

	return null;
}

/**
 * One netifd interface entry, as everything in this package reads it.
 *
 * Split out of the dump so that a question about one interface can be answered
 * by asking about one interface. Null when the entry has no name, which is not
 * an interface anything here can act on.
 */
export function normalise(entry, name) {
	if (type(entry) != 'object' || type(name) != 'string' || !length(name))
		return null;

	let table = number(entry.ip4table);

	if (!table && type(entry.data) == 'object')
		table = number(entry.data.ip4table);

	return {
		name: name,
		proto: text(entry.proto),
		device: text(entry.device),
		l3Device: text(entry.l3_device),
		up: entry.up === true,
		pending: entry.pending === true,
		ipv4: address(entry),
		uptime: number(entry.uptime),
		errorCode: errorCode(entry),
		table: table > 0 ? table : null
	};
};

/**
 * `eth1` matches `eth1` and every VLAN of it - and every macvlan slot on it.
 *
 * The tagged form is the one everybody thinks of, and it was the only one this
 * knew. A PPPoE pool in direct carrier mode rides one macvlan per member, named
 * `eth4m1`, `eth4m2` and so on - so an instance configured with `carrier eth4`
 * on such a pool matched not one of its sessions and handed out an empty pool,
 * on a router where every WAN was up and dialled. The suffix is checked for
 * digits rather than accepted whole, or `eth4mesh` would be a slot of `eth4`.
 *
 * One line, because the rule itself is `bm.model.pool_naming`'s and is shared
 * with the pool's own reader of the same names. It is kept as a name here
 * because `pool()` below reads better for it and because
 * `packages/ci/probes/wanbind-pools.uc:133-140` asks this package the question.
 */
export function carrierMatches(device, carrier) {
	return naming.carrierMatches(device, carrier);
};

/** Membership of one current WAN, shared by a pass and a named lease choice. */
export function poolMember(one, instance, excluded) {
	if (type(one) != 'object' || one.name == instance.lan || one.name == 'loopback')
		return false;
	if (!(one.proto in WAN_PROTOS))
		return false;
	if (type(excluded) == 'object' && excluded[one.name] === true)
		return false;
	return carrierMatches(one.device, instance.carrier) || carrierMatches(one.l3Device, instance.carrier);
};

/**
 * The WANs one instance owns, in netifd's order.
 *
 * `excluded` is the WANs a one-to-one binding has named. An instance hands its
 * clients whatever is free, and a binding says "this machine leaves by this
 * line and no other" - so a WAN in both is a line the instance keeps seating
 * strangers on while somebody believes they have it to themselves. Exclusivity
 * ran one way only: a bound *address* was taken away from an instance, and the
 * *WAN* never was.
 *
 * A list rather than a store, because every caller holds one and because the
 * completeness question is asked where a WAN becomes a seat - `usable()` below
 * - rather than twice.
 */
export function pool(list, instance, excluded) {
	if (type(list) != 'array')
		return [];

	let out = [];

	for (let one in list) {
		if (!poolMember(one, instance, excluded))
			continue;

		push(out, one);
	}

	return out;
};

/**
 * THE ROUTING TABLE OF ONE WAN, AS EITHER SHAPE SPELLS IT - `null` when it has
 * none. T60, and the reason this function exists at all.
 *
 * There were two normalisers and they disagreed about the absent case.
 * `normalise` above answers `table: null` for a WAN netifd gave no `ip4table`;
 * `api/netifd.uc:493` answers `table: 0`. Every reader here was written
 * against the first - `state()` below tested `wan.table === null` - so the
 * moment the facts store was filled through `api/netifd` a WAN with no routing
 * table read 'available' and was handed to a client, whose rule then pointed
 * at a table the kernel has never heard of. Nothing on any surface would have
 * said so: the row reads bound, the rule is in the dump, and the packets go
 * out of the default connection.
 *
 * So the question is asked in one place and both spellings answer it. That is
 * what "T60 makes the two shapes one" means in practice: not that one
 * normaliser was deleted - `api/netifd`'s is the only door to netifd now and
 * `normalise` above is what the legacy readers still use - but that no reader
 * in this package tests the field itself.
 */
export function tableOf(wan) {
	if (type(wan) != 'object')
		return null;

	let n = number(wan.table);

	return (n > 0) ? n : null;
};

/**
 * THE ERROR CODE OF ONE WAN, AS EITHER SHAPE SPELLS IT - '' when there is
 * none. The other half of `tableOf`'s split, and the more dangerous of the
 * two: `normalise` answers `errorCode: ''` and `api/netifd.uc:495` answers
 * `errorCode: null`, and `length(null)` is not an error in ucode - it is
 * falsy. So a WAN netifd has recorded an error on simply stopped reading
 * 'error' the moment the store was filled through the api, and `remap` stopped
 * moving anybody off a line that is down.
 */
export function errorOf(wan) {
	return (type(wan) == 'object') ? text(wan.errorCode) : '';
};

/**
 * What a surface should call this WAN.
 *
 * `dialing` is not an error and is deliberately its own answer: a pool of five
 * thousand PPPoE sessions has some of them dialling at any moment, and a page
 * that painted those red would be red permanently.
 *
 * It reads BOTH normalised shapes since T60 - `normalise` above and
 * `api/netifd.normalise` - through `tableOf` and `errorOf`, which are where
 * the two spellings of "no table" and "no error" are reconciled and where the
 * reasoning is written down.
 */
export function state(wan, warnUptime) {
	if (wan.pending)
		return 'dialing';
	if (!wan.up || length(errorOf(wan)))
		return 'error';
	if (!wan.ipv4 || tableOf(wan) === null || wan.uptime < warnUptime)
		return 'warning';
	return 'available';
};

/**
 * Whether this WAN may be handed to a client.
 *
 * Stricter than "up". A session that came up two seconds ago has an address and
 * a route and still drops the first packets through it, so `warnUptime` is what
 * stops a client being bound to a WAN that is not carrying traffic yet - which
 * looks exactly like a broken binding to the person using it.
 *
 * `facts` is the store this WAN was read out of, and passing it is how a caller
 * says so. A store that has not been read whole answers NO WAN AT ALL [F16]:
 * an incomplete store cannot tell an interface that is missing from one that
 * has not been looked at yet, and seating a client off a half-read store is
 * how a pass at boot moves every client onto the two lines that happened to be
 * read first. Absent - which is every caller in 2.5.0, and stays so until T60
 * rewrites them - it is the one-WAN answer this has always given.
 */
export function usable(wan, warnUptime, facts) {
	if (type(facts) == 'object' && facts.complete !== true)
		return false;

	return state(wan, warnUptime) == 'available';
};

/**
 * A fresh facts store: what netifd has said, and how completely it has said it.
 *
 * `list` is what `normalise` made of the last read, `source` is which read made
 * it (`'dump'` or `'audit'` - the api refuses a dump above `DUMP_MAX` and the
 * store records the audit that replaced it, which is not the same thing as
 * netifd going silent), `blind` is what the controller last saw of that
 * silence, and `auditing` is `{done, total}` while a sweep runs.
 *
 * `byName` lets a lease check its sticky WAN against current facts without
 * scanning the router. List replacement and individual folds keep it in step.
 */
export function store() {
	return {
		list: [],
		byName: {},
		complete: false,
		auditing: null,
		source: null,
		blind: null
	};
};

/**
 * The interfaces of the last read, and which read produced them.
 *
 * It does not set `complete`. Filling a store is not the same statement as
 * having read it whole - a bounded audit sweep sets this every tick and is
 * complete once, at the end - and the two were one flag until [F16] separated
 * them.
 */
export function setList(st, list, source) {
	st.list = (type(list) == 'array') ? list : [];
	st.byName = {};
	for (let one in st.list) {
		if (type(one) == 'object' && length(text(one.name)) && st.byName[one.name] === null)
			st.byName[one.name] = one;
	}
	st.source = (type(source) == 'string' && length(source)) ? source : null;
};

/** One current interface; absence is meaningful only when complete is true. */
export function entry(st, name) {
	return (type(st) == 'object' && type(st.byName) == 'object') ? st.byName[text(name)] : null;
};

/**
 * Whether this store has been read whole - one `dump` that answered for every
 * interface, or one audit sweep that finished. The controller's to set (T60);
 * this file only ever asks it. `setComplete(st, false)` is how a controller
 * says the store has gone dark again, and has to work exactly as well as
 * setting it true.
 */
export function setComplete(st, yes) {
	st.complete = (yes === true);
};

/** `{done, total}` while a sweep is under way, or null once the store is
 * complete or nothing is sweeping - the controller's own progress, carried
 * here on the terms `pppoe/model/sessions.uc:651-656` carries its. */
export function setAuditing(st, progress) {
	st.auditing = progress ? progress : null;
};

/** What the controller last saw of netifd's silence, or null while it is
 * answering. Carried, not interpreted - the shape a caller finds here is
 * whatever T60's controller puts there. */
export function setBlind(st, blind) {
	st.blind = blind ? blind : null;
};

/**
 * The read, as a caller has to see it. `read` is the §6a envelope's word for
 * `complete` and is spelled out here rather than left to the caller, so that
 * every door answers with the same word - the sentence `pppoe/model/
 * sessions.uc:672` says about its own store, plus the `source` that is this
 * package's to say.
 */
export function readState(st) {
	return {
		read: st.complete,
		complete: st.complete,
		auditing: st.auditing,
		source: st.source,
		blind: st.blind
	};
};

/**
 * One interface's facts, put back into a list that already holds the rest.
 *
 * T59, and the reason it is here rather than in the controller that needs it:
 * a `network reload` after an `ip4table` write emits no notify at all - the
 * `reload_ip` branch re-applies the addresses and the rules silently
 * (`netifd-src/interface.c:1390-1397`) - so the writer reads `status(name)`
 * back and has to put the answer somewhere [N2]. Where is a list the rest of
 * the pass is already walking, and "replace the entry with this name, or add
 * it" is arithmetic over that list rather than anything about the router.
 *
 * IN PLACE, AND THAT IS THE POINT. The caller's list is the one `pool()`,
 * `usable()` and `bind_check` read a moment later; handing back a copy would
 * leave every one of them on the entry from before the write - which is
 * `table: null`, which is the row reading "no table" on a WAN that was given
 * one two lines earlier.
 *
 * Answers whether anything was written, so a caller can tell a fold from a
 * list it was never handed. An entry with no name is not one: `normalise`
 * answers null for it, and null is what a status read that did not answer
 * looks like too.
 */
export function foldInto(list, one) {
	if (type(list) != 'array' || type(one) != 'object')
		return false;

	let name = text(one.name);

	if (!length(name))
		return false;

	for (let i = 0; i < length(list); i++) {
		if (type(list[i]) == 'object' && text(list[i].name) == name) {
			list[i] = one;
			return true;
		}
	}

	push(list, one);
	return true;
};

/** Fold the controller's one-interface read into both views of its store. */
export function fold(st, one) {
	if (type(st) != 'object' || !foldInto(st.list, one))
		return false;
	if (type(st.byName) != 'object')
		setList(st, st.list, st.source);
	st.byName[one.name] = one;
	return true;
};

/**
 * THE WIRE SPELLING OF A WAN'S ERROR - 2.5.0's `errorCode(entry)` answer, off
 * today's store row rather than off netifd's raw entry. T69-A.
 *
 * 2.5.0 walked `entry.errors` from the LAST index to the first and answered
 * the first non-empty trimmed string, or an object's `code` (else
 * `message`), or '' when there was none - `wans.uc:99-117` in the T43
 * historical source at `packages/bm-wanbind/files/usr/share/
 * ucode/bm/wanbind/wans.uc`; the preserved reply baseline documents
 * the externally visible error fields.
 *
 * `api/netifd.errorsOf` (`packages/bm-agent/files/usr/share/ucode/bm/api/
 * netifd.uc:510-531`) has already dropped every entry with no `code`, so
 * every entry left in `row.errors` carries a non-empty one - which is what
 * makes "the last entry's code" and "the first non-empty one found walking
 * backwards" the same answer here, without repeating the walk.
 */
export function wireError(row) {
	if (type(row) != 'object')
		return '';

	// A row with no list is `normalise` above's shape, whose `errorCode` is
	// already 2.5.0's answer ('' or the last error); the api's shape with no
	// error answers `errorCode: null`, which `text()` reads as ''.
	if (type(row.errors) != 'array' || !length(row.errors))
		return text(row.errorCode);

	let last = row.errors[length(row.errors) - 1];

	return (type(last) == 'object' && length(text(last.code))) ? text(last.code) : '';
};

/**
 * THE WIRE SPELLING OF A WAN'S ADDRESS - 2.5.0's `address(entry)` answer:
 * `{addr, mask}` or null, no `ptp`. T69-A.
 *
 * `api/netifd.ipv4Of` (`packages/bm-agent/files/usr/share/ucode/bm/api/
 * netifd.uc:490-506`) adds a `ptp` key 2.5.0 never carried on this row - the
 * point-to-point peer, which is real information and does not belong on this
 * wire without a task of its own naming it (D242 makes the same choice for
 * pppoe's `live.uc`). This takes the two keys 2.5.0 sent and drops the third.
 */
export function wireAddress(row) {
	if (type(row) != 'object' || type(row.ipv4) != 'object')
		return null;

	return { addr: row.ipv4.addr, mask: row.ipv4.mask };
};
