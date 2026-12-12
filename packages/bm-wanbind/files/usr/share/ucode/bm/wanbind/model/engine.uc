// One instance's memory, as a shape - with nothing that reads or writes.
//
// The structures are the whole performance argument of this package. Binding a
// client is a hash lookup, a pop off a free list and one netlink message - it
// does not depend on how many clients there are - so a lease event costs the
// same on a router with four clients and one with four thousand. That is what
// the module cannot do from the far end of an SSH connection, where the
// cheapest way to find out anything is to read the whole router back and work
// it out again.
//
// What lives here:
//
//   devices     mac -> what is known about it, bound or not
//   sticky      mac -> the WAN it had last, the half of the memory that
//               outlives the process
//   held        mac -> a hold, which is the ONE decision no rule on the router
//               records, because a hold IS the absence of a rule
//
// and, in the two files beside this one, the two structures the seating runs
// on: `model/engine_pool.uc` (free WANs and ip rule priorities) and
// `model/engine_queue.uc` (the arrival-order FIFO).
//
// WHAT IS NOT HERE, AND WHY IT IS NOT A SMALLER FILE THAN IT LOOKS
//
//   `bm.state` is not imported. It is a model requirement of this task and
//   not a style preference: `create()` used to READ the saved record itself,
//   so the shape of a fresh instance could not be asked for without a
//   filesystem under it, and every probe of the seating had to have one. The
//   read moved to `wanbind/model/engine.uc`, which hands what it read to
//   `remember()` below - the same move T53 made for the uci readers, for the
//   same reason.
//
//   `persist()` likewise split in two. The DECISION - has anything moved, and
//   has it been long enough - is `duePersist()` here; the write is the
//   caller's. A decision that can only be tested by watching for a file is a
//   decision nobody tests.
//
//   `netlink` is not imported either, which is why `bind`, `unbind` and
//   `readdress` stayed behind: each of them writes an ip rule, and a rule
//   write that fails is half of what they are about. T61 makes them a
//   controller.
//
//   `bm.log` is not imported, and that is deliberate too: `bm/log.uc` is a
//   legacy shim and a model importing one would be a layering edge nothing in
//   `packages/docs/layers.md#table:edges` allows. The one line `create()`
//   logged is said by the caller, which is the only place that knows whether
//   anything was read at all.

/**
 * State written to /etc/bm/state/ is versioned separately from the package.
 *
 * A file this build cannot read is discarded rather than guessed at: the cost
 * is every client's sticky WAN, which is one evening of drift, and the cost of
 * guessing wrong is rules pointing at tables that mean something else.
 */
const STATE_SCHEMA = 1;

// A state file is written when the sticky map or an assignment time changed,
// and no more often than this. Both change only when a client actually moves,
// so a settled router writes nothing at all - which matters on flash.
const PERSIST_INTERVAL = 60;

/** The `/etc/bm/state/` file name for one instance's saved state: `'wanbind-'
 * + instance.id`. Read by `bm.wanbind.ctl.engine` (which re-exports it under
 * the same name, for `readState()`/`writeState()` calls at load and at
 * persist) and by `bm.wanbind.ctl.instance_set` before a rename, so the old
 * file can be found. `instance.id` is a UCI section name
 * (`bm.lib.uci_values.uciName`'s alphabet), which is what lets `bm.api.state`
 * accept the `wanbind-`-prefixed result as a safe basename; nothing here
 * checks `instance` itself, so a caller handing `null` or a non-object gets
 * ucode's own RAISE on `.id` rather than a refusal string. */
export function stateName(instance) {
	return 'wanbind-' + instance.id;
};

/** Fresh, empty, for one instance. */
export function create(instance) {
	let st = {
		instance: instance,
		lanCidr: null,

		// Why this instance is not ready, in the words the pass itself used.
		// `ready` is a boolean, so every surface that refuses on it had to invent
		// a sentence - and the invented one was wrong for the whole family of
		// early returns that leave the seating intact: it told the operator there
		// were no rules on the router while the client was still bound, and that
		// the next pass would seat it while the next pass was about to take the
		// same exit.
		notReady: 'no pass has reached this instance yet',
		// A temporary inability to read WAN facts, separate from a failed seat.
		readReason: '',

		// Rebuilt by every pass and read by `waiting()` and `adopt`, which on a
		// state that has never passed were reading a key that was not there.
		reservedMacs: {},
		// The address blocks this instance fences, which is the whole LAN for an
		// unscoped one and exactly its range for a scoped one. Filled by the
		// pass, because it needs the LAN's subnet to know what "the whole LAN"
		// is; empty here rather than absent so nothing has to test for the key.
		scope: [],
		ready: false,

		devices: {},
		sticky: {},
		assignedAt: {},
		// wan -> { mac: true }, and wan -> how many. A set rather than a single
		// name because `clients_per_wan` may be more than one; the count is
		// carried beside it because "is there room" is asked far more often
		// than "who is on it", and counting keys every time would make the
		// hot path linear in the number of clients on a line.
		wanOwners: {},
		wanCount: {},

		freeWans: [],
		freePos: {},

		// Addresses a hand-placed binding already decides, mac -> ip, rebuilt
		// every pass. A device in here is never seated and never queued: the
		// binding's rule sits below this instance's whole range, so the kernel
		// reaches it first and a client rule for the same address would steer
		// nothing while holding a WAN open that nobody is using.
		reserved: {},
		reservedWans: {},

		waiting: {},
		waitOrder: [],
		waitHead: 0,
		nextOrder: 1,

		held: {},
		wanErrorSince: {},

		prefFree: [],
		prefNext: instance.rulePrefBase,

		// WAN name -> routing table, as the last full pass found them. The fast
		// path binds without reading the router, so this is how it knows which
		// table a free WAN owns.
		tables: {},
		// The stable WAN store, whose index changes on notify, audit and fill.
		// The free pool remains a pass cache; named choices are checked live.
		facts: null,
		allocationRefresh: false,

		// Which of those the last pass would actually hand out. `tables` carries
		// every pool WAN that has a routing table, taken or not and healthy or
		// not, because readdress and remap both need a number for a line this
		// pass did not hand out - so it is not a list of lines a client can be
		// put on, and the one surface that read it as one put clients onto lines
		// the daemon itself refuses.
		usableWans: {},

		// And whether a pass has ever filled it in. An empty `usableWans` means
		// two entirely different things - nothing has been recorded yet, and the
		// last pass found that NOTHING is usable - and `length()` cannot tell
		// them apart. Read that way, the pool's gate below disarmed itself on
		// exactly the pass where every line was dialling, which is the state it
		// exists for.
		usableKnown: false,

		dirty: false,
		persistedAt: 0,

		events: 0,
		assigns: 0,
		releases: 0,
		lastPassMs: 0,
		lastPassAt: 0,
		lastReason: ''
	};

	return st;
};

/**
 * Fold a saved record into a fresh state, and say whether there was one.
 *
 * The caller read the file; this decides what of it may be believed. A record
 * from a schema this build does not know is discarded rather than guessed at:
 * the cost is every client's sticky WAN, which is one evening of drift, and
 * the cost of guessing wrong is rules pointing at tables that mean something
 * else.
 */
export function remember(st, saved) {
	if (type(saved) == 'object' && saved.schema === STATE_SCHEMA) {
		if (type(saved.sticky) == 'object')
			st.sticky = saved.sticky;
		if (type(saved.assignedAt) == 'object')
			st.assignedAt = saved.assignedAt;
		// A hold is the one thing here that no rule on the router records: a
		// held client has no rule, which is the whole point of holding it. So
		// unlike everything else this cannot be read back from the router, and
		// without it in the file `bmwan unassign` lasted only until the next
		// restart - and a restart is routine, since procd restarts the daemon
		// whenever /etc/config/bm_wanbind changes.
		if (type(saved.held) == 'object')
			st.held = saved.held;
		return true;
	}

	return false;
};

/**
 * Everything a flush has just made untrue, dropped in one place.
 *
 * `flush` takes the rules off the router and clears `st.ready`, and used to leave
 * everything else exactly as the last pass built it - so every read-only surface
 * went on describing that pass as though it were now. `assignments` walks
 * `wanOwners` and answers each client's wan, pref and table; `summary` reports
 * bound and carrying; `verifyRules` compares `devices` and `scope` against a
 * kernel that is holding none of it and calls the difference missing. Worse,
 * `assignments` is the row source the pin, unassign and reassign buttons hang off
 * in both LuCI and the module, so a page that should have no rows offered actions
 * on rules that are gone.
 *
 * `sticky` and `held` stay. They are the two decisions no rule on the router
 * records - a hold is the absence of a rule, which is the whole point of it - so
 * they are exactly what a flush must not throw away.
 */
export function forgetAll(st) {
	st.devices = {};
	st.wanOwners = {};
	st.wanCount = {};

	st.freeWans = [];
	st.freePos = {};

	st.waiting = {};
	st.waitOrder = [];
	st.waitHead = 0;

	st.reserved = {};
	st.reservedWans = {};
	st.reservedMacs = {};

	// Said by the caller straight after this: only it knows which of the two
	// families this is - a flush, or a pass that could not finish.
	st.notReady = '';
	st.readReason = '';

	st.tables = {};
	st.facts = null;
	st.allocationRefresh = false;
	st.usableWans = {};
	st.usableKnown = false;

	// `scope` goes: it is what the catch-all was written AS, and a flush has
	// just taken that off, so `verifyRules` comparing against it would be
	// comparing against a promise nobody is keeping.
	//
	// `lanCidr` stays, and the difference is the whole of this comment. It is
	// not something the flush made untrue - it is the subnet the LAN hands
	// addresses out on, a fact about the router that `reconcile.run` re-derives
	// every pass. It is also the ONLY thing that tells one instance's rules from
	// another's: `ruleset.flush` hands it to `ownedClientRules`, which without it
	// keeps nothing but the priority range - and every instance this package
	// creates shares `rule_pref_base` 20000 and differs only in its catch-all.
	// Cleared here, the second flush of one instance was the wide flush that
	// `bmwan flush --instance` refuses to perform, and it took a sibling's
	// clients off the router while every page still showed their rows.
	st.scope = [];

	st.prefFree = [];
	st.prefNext = st.instance.rulePrefBase;
};

/**
 * Whether the remembered state is worth writing again, and what to write.
 *
 * Three questions, three functions, none of which touches a file: the caller
 * owns the write and this owns when and what.
 *
 * Three things are kept, and the third is the interesting one. The sticky map
 * and the assignment times are conveniences. The held set is not: a held client
 * has no rule on the router - that is what holding it means - so it is the only
 * decision here that cannot be re-derived from the rules on the next pass.
 *
 * Everything else - which client holds which WAN, at which ip rule priority -
 * is deliberately absent. It is written on the router itself, in the rules, and
 * read back from there; a second copy in a file would only be a chance for the
 * two to disagree.
 */
export function duePersist(st, now, force) {
	if (!st.dirty)
		return false;

	return force || (now - st.persistedAt >= PERSIST_INTERVAL);
};

/** What a caller writes out when `duePersist` said yes. */
export function persistRecord(st) {
	return {
		schema: STATE_SCHEMA,
		sticky: st.sticky,
		assignedAt: st.assignedAt,
		// A key added rather than a schema bumped: an older build reading this
		// file ignores what it does not know, which is the right answer - it
		// simply does not hold anybody.
		held: st.held
	};
};

/** Said by the caller once the write actually landed, and not before: a write
 * that failed has not made the state clean and must be tried again. */
export function persisted(st, now) {
	st.dirty = false;
	st.persistedAt = now;
};

/**
 * The device record for one client, made or updated.
 *
 * It is here rather than beside the seating because `devices` is part of the
 * shape above: a lease that says nothing new still has to move `lastSeenAt`,
 * and a client nothing has ever bound still has a record.
 */
export function seen(st, mac, ip, host, now) {
	let device = st.devices[mac];

	if (!device) {
		device = { mac: mac, ip: ip, host: host, lastSeenAt: now };
		st.devices[mac] = device;
		return device;
	}

	device.lastSeenAt = now;
	if (length(host))
		device.host = host;
	if (length(ip))
		device.ip = ip;

	return device;
};
