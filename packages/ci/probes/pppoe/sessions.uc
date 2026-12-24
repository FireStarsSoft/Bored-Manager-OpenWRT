// `bm.pppoe.model.sessions`: what every member is doing, and what asking costs.
//
// The table alone, with no daemon around it. `pool-lifecycle.uc` drives the
// status machine through `pppoe sessions` on a fake router and `pool-scale.uc`
// drives it at five hundred; both go through the shim in `pppoe/sessions.uc`,
// so between them they are the vector this port is checked against. What they
// cannot reach is the part T46 added: an index is invisible from outside except
// as a cost, and a cost is not something an end-to-end probe can name.
//
// SO THE COST IS ASSERTED WITH A COUNTER AND NEVER WITH A CLOCK. `st.cost`
// counts the sections a page looked at. A probe that timed the call instead
// would be measuring this laptop - it would pass on a fast one while the router
// the pool actually runs on walked five thousand members per page, and it would
// fail on a loaded CI box that had done nothing wrong. A count is the same
// number everywhere, and it is the number that matters: the walk is what costs,
// not the microseconds it took here.
//
// THE TWO CACHES HAVE TO AGREE WITH THE FUNCTIONS THEY CACHE. `rows()` reads
// `st.status[section]`, which `reindexSection` wrote, rather than calling
// `statusOf` per row; `tally()` reads `st.counts`; `queueDepth()` reads
// `st.waitingCount`. Each of those is a second copy of something derivable, and
// a second copy is a chance to disagree - so after every kind of transition
// below, the cached answer is asserted against the function that defines it.
// That is the assertion an index needs and the one an end-to-end probe never
// makes, because from outside a stale cache and a correct one look identical
// right up until the day they do not.

import {
	adopt, create, dueForRedial, event, matching, observe, observeWritten,
	queueDepth, readState, redialled, rows, setBlind, setComplete, statusOf,
	tally, traceLine, announceLine, counterDevice, owns
} from 'bm.pppoe.model.sessions';
import { fromSpec } from 'bm.pppoe.model.record';

import { check, says, report } from 'probe';

const NOW = 1757000000;

/** A record the way the daemon builds one, so no fixture here describes a pool
 * the pool code would never produce. */
function pool(id, prefix, vlans, extra) {
	let members = [];

	for (let vlan in vlans)
		push(members, { vlan: vlan });

	let spec = {
		mode: 'multi', prefix: prefix, carrier: 'eth1', table_base: 10000,
		username: 'u@isp', password: 'pw', members: members
	};

	for (let key in (type(extra) == 'object') ? extra : {})
		spec[key] = extra[key];

	return fromSpec(id, spec, NOW);
}

/** Every member's status, worked out fresh by the function that defines it -
 * never off the cache. The comparison target for everything the index says. */
function truth(st) {
	let out = {};

	for (let member in st.pool.members) {
		let section = sprintf('%s%d', st.pool.prefix, member.vlan);
		out[statusOf(st, section)] = (out[statusOf(st, section)] ? out[statusOf(st, section)] : 0) + 1;
	}

	return out;
}

/** `tally()` read as a sentence, so one assertion covers all six counts and a
 * disagreement names which. */
function tallyText(st) {
	let one = tally(st);
	return sprintf('%d/%d/%d/%d/%d/%d of %d',
		one.up, one.dialing, one.down, one.error, one.stopped, one.unwritten, one.members);
}

/** The same six counts, recomputed from `statusOf` rather than from the index. */
function truthText(st) {
	let seen = truth(st);
	let at = (name) => (seen[name] ? seen[name] : 0);

	return sprintf('%d/%d/%d/%d/%d/%d of %d',
		at('up'), at('dialing'), at('down'), at('error'), at('stopped'), at('unwritten'),
		length(st.pool.members));
}

/** How many sections a page looked at, measured across one call. */
function costOf(st, scope, offset, limit) {
	let before = st.cost.rowVisits;
	let page = rows(st, scope, offset, limit, null, NOW);

	return { visits: st.cost.rowVisits - before, rows: length(page), page: page };
}

// ===================================================================== a table

let small = pool('fpt1', 'fpt', [ 0, 101, 102 ]);
let st = create(small);

check('a fresh table knows its members', length(st.order), 3);
check('and names them in member order', join(',', st.order), 'fpt0,fpt101,fpt102');
check('every one of them is unwritten until /etc/config/network is read',
	tallyText(st), '0/0/0/0/0/3 of 3');
check('which is what the status machine says about each of them one at a time',
	truthText(st), tallyText(st));

check('nothing is waiting for the watchdog yet', queueDepth(st), 0);

// [F16]. A table nobody has read is not a table where nothing is wrong.
check('and it does not yet claim to have been read', readState(st).complete, false);
check('which is the same fact under the envelope-s own word', readState(st).read, false);

// --------------------------------------------------------------------- owns

check('a member section is owned', owns(st, 'fpt101'), true);
check('the untagged member too', owns(st, 'fpt0'), true);
check('a section of this prefix that is not a member is not', owns(st, 'fpt999'), false);
check('nor is another pool-s', owns(st, 'vnp201'), false);
check('nor a name that is not a section at all', owns(st, 'br-lan'), false);

// A leading zero is a second spelling of one VLAN, and the writer never
// produces one - so `fpt0101` is not fpt101 under another name.
check('nor a member name with a leading zero on its tail', owns(st, 'fpt0101'), false);

// ======================================================= what is written down

observeWritten(st, {
	written: { fpt0: { auto: true }, fpt101: { auto: true }, fpt102: { auto: false } },
	ghosts: []
});

check('a member /etc/config/network carries and netifd has not mentioned reads down',
	statusOf(st, 'fpt0'), 'down');
check('one somebody disabled reads stopped', statusOf(st, 'fpt102'), 'stopped');
check('the counts agree with the machine after a whole re-read',
	tallyText(st), truthText(st));
check('and say so themselves', tallyText(st), '0/0/2/0/1/0 of 3');

// A ghost is answered, not logged - the model has no log to write to, and the
// shim in `pppoe/sessions.uc` is what turns this list into an err() line.
let ghosts = observeWritten(st, {
	written: { fpt0: { auto: true }, fpt101: { auto: true }, fpt102: { auto: false } },
	ghosts: [ 'fpt900' ]
});

check('a ghost section is named once, as an answer rather than as a log line',
	join(',', ghosts), 'fpt900');

let again = observeWritten(st, {
	written: { fpt0: { auto: true }, fpt101: { auto: true }, fpt102: { auto: false } },
	ghosts: [ 'fpt900' ]
});

check('and not named again on the next pass', length(again), 0);

// ============================================================ netifd, folded in

observe(st, { name: 'fpt101', up: true, pending: false, autostart: true,
	uptime: 60, ipv4: { addr: '10.0.0.2', mask: 32 }, errorCode: '', table: 10101 }, NOW);

check('a member netifd says is up with an address reads up', statusOf(st, 'fpt101'), 'up');
check('and the index moved with it', tallyText(st), truthText(st));
check('to exactly here', tallyText(st), '1/0/1/0/1/0 of 3');

observe(st, { name: 'fpt0', up: false, pending: true, autostart: true,
	uptime: 0, ipv4: null, errorCode: '', table: 10000 }, NOW);

check('one netifd says is pending reads dialing', statusOf(st, 'fpt0'), 'dialing');
check('and a dialling session is not waiting to be redialled', queueDepth(st), 0);
check('the index still agrees', tallyText(st), truthText(st));

observe(st, { name: 'fpt0', up: false, pending: false, autostart: true,
	uptime: 0, ipv4: null, errorCode: 'NO_PADO', table: 10000 }, NOW);

check('one carrying an error code reads error', statusOf(st, 'fpt0'), 'error');
check('and is now waiting', queueDepth(st), 1);
check('the index agrees about that too', tallyText(st), truthText(st));

// An event, which carries the fact and the name and nothing else.
event(st, 'ifdown', 'fpt101', NOW + 10);

check('an ifdown takes a session down', statusOf(st, 'fpt101'), 'down');
check('and puts it on the queue', queueDepth(st), 2);
check('with the index still telling the truth', tallyText(st), truthText(st));

event(st, 'ifup', 'fpt101', NOW + 20);

// AN EVENT CARRIES NO ADDRESS, and the status machine needs one to say `up` -
// but the table still holds the address the last dump gave this session, so it
// reads up again immediately rather than waiting for the next dump. Both halves
// are asserted, because "an ifup makes it up" is true here and false on a
// session netifd has never described, and only one of those is obvious.
check('an ifup on a session that has an address from its last dump reads up',
	statusOf(st, 'fpt101'), 'up');
check('and it is off the queue', queueDepth(st), 1);
check('the index says the same', tallyText(st), truthText(st));

let unseen = create(pool('n', 'n', [ 1 ]));
observeWritten(unseen, { written: { n1: { auto: true } }, ghosts: [] });
event(unseen, 'ifup', 'n1', NOW);

check('while an ifup on one no dump has ever described has no address to be up with',
	statusOf(unseen, 'n1'), 'down');

// An event this table does not own changes nothing at all.
check('an event for somebody else-s section is refused', event(st, 'ifdown', 'vnp201', NOW), false);
check('and left the queue alone', queueDepth(st), 1);

// A member somebody disabled is never queued: the watchdog redialling one would
// undo the only per-member state a person can set. netifd is where `autostart`
// comes from, so this is a dump and not an event - which is also the only road
// a disabled member's session exists on at all, since netifd does not
// instantiate an `option auto '0'` interface to send events about.
observe(st, { name: 'fpt102', up: false, pending: false, autostart: false,
	uptime: 0, ipv4: null, errorCode: '', table: 10102 }, NOW + 30);

check('a member somebody disabled still reads stopped', statusOf(st, 'fpt102'), 'stopped');
check('and is not waiting for the watchdog', queueDepth(st), 1);

// ===================================================== complete, and the queue

// THE ASSERTION T46 EXISTS FOR [F16]. `fpt0` has been down since NOW and it is
// now well past the redial interval, so on a table that had been read whole it
// would be a candidate. The table has not been read whole.
check('a table that has not been read whole yields no redial candidate',
	length(dueForRedial(st, 60, 10, NOW + 600)), 0);
check('even though something really is down and really is overdue',
	queueDepth(st), 1);

setComplete(st, true);

check('and once the controller says it has been read, the same call answers',
	join(',', dueForRedial(st, 60, 10, NOW + 600)), 'fpt0');
check('which is the fact the envelope carries', readState(st).complete, true);

// Going dark again stops the watchdog again, which is the other half of the
// same rule: a table that was complete and is not any more must not go on
// redialling off a reading nobody is refreshing.
setComplete(st, false);
check('a table told it has gone dark again stops answering', length(dueForRedial(st, 60, 10, NOW + 600)), 0);
setComplete(st, true);

// The other refusals of `dueForRedial`, unchanged from 2.5.0.
check('an interval of zero is the watchdog switched off',
	length(dueForRedial(st, 0, 10, NOW + 600)), 0);
check('and one that has not been down long enough is not due',
	length(dueForRedial(st, 60, 10, NOW + 30)), 0);

redialled(st, 'fpt0', NOW + 600);

check('a redialled session goes back to the end of the queue',
	length(dueForRedial(st, 60, 10, NOW + 610)), 0);
check('and is due again one interval later',
	join(',', dueForRedial(st, 60, 10, NOW + 700)), 'fpt0');
check('the redial was counted on the table', st.redials, 1);
check('and on the session', st.sessions.fpt0.redials, 1);
check('while the queue is still one deep', queueDepth(st), 1);

// ------------------------------------------------ longest down first, and ties

let many = create(pool('big', 'big', [ 1, 2, 3, 4 ]));

setComplete(many, true);
observeWritten(many, {
	written: { big1: { auto: true }, big2: { auto: true }, big3: { auto: true }, big4: { auto: true } },
	ghosts: []
});

// Two of them go down at one moment and two at another, and they are fed in
// back to front so that "the order they were noticed in" and "member order"
// are different answers.
for (let one in [ [ 'big4', 100 ], [ 'big3', 50 ], [ 'big2', 100 ], [ 'big1', 50 ] ]) {
	observe(many, { name: one[0], up: false, pending: false, autostart: true,
		uptime: 0, ipv4: null, errorCode: '', table: 0 }, NOW + one[1]);
}

let batch = dueForRedial(many, 10, 10, NOW + 1000);

check('longest down first', join(',', batch), 'big1,big3,big2,big4');
check('and a batch is capped at the size asked for',
	join(',', dueForRedial(many, 10, 2, NOW + 1000)), 'big1,big3');

// ----------------------------------------------- the queue and the member list

// A member dropped from the record is no longer waiting to be redialled, and
// `queueDepth` now says so. 2.5.0 counted it: it walked every session it had
// ever seen, so a section that had left the pool went on being counted as
// waiting for a redial `dueForRedial` would never issue - it skips anything not
// in `written`, and `written` only ever holds members. The two answers
// disagreed and this is the one that matches what the watchdog will do.
check('four members are down', queueDepth(many), 4);

adopt(many, pool('big', 'big', [ 1, 2 ]));
observeWritten(many, { written: { big1: { auto: true }, big2: { auto: true } }, ghosts: [] });

check('and after two of them leave the pool, two are waiting', queueDepth(many), 2);
check('the table is two members wide now', length(many.order), 2);
check('the counts followed the record', tallyText(many), truthText(many));
check('and the watchdog offers only members', join(',', dueForRedial(many, 10, 10, NOW + 1000)), 'big1,big2');

// The session a dropped member left behind is still there - the last thing
// known about it is not this file-s to throw away - it is simply not indexed.
check('while what was last known about a dropped member is still held',
	many.sessions.big3 != null, true);
check('it is not a row any more', owns(many, 'big3'), false);

// ============================================================== rows and cost

let wide = pool('w', 'w', []);
let wideVlans = [];

for (let i = 0; i < 500; i++)
	push(wideVlans, 1 + i);

let five = create(pool('w', 'w', wideVlans));
let writtenFive = {};

for (let i = 0; i < 500; i++)
	writtenFive[sprintf('w%d', 1 + i)] = { auto: true };

observeWritten(five, { written: writtenFive, ghosts: [] });

let bigVlans = [];

for (let i = 0; i < 5000; i++)
	push(bigVlans, 1 + i);

let fiveK = create(pool('w', 'w', bigVlans));
let writtenK = {};

for (let i = 0; i < 5000; i++)
	writtenK[sprintf('w%d', 1 + i)] = { auto: true };

observeWritten(fiveK, { written: writtenK, ghosts: [] });

check('one pool has five hundred members', length(five.order), 500);
check('the other has five thousand', length(fiveK.order), 5000);

// THE PAGE COST. A page of a hundred costs a hundred visits on both, which is
// the whole claim: the pool got ten times bigger and the page did not get any
// more expensive. Before the index this walked every member of the pool to
// build a page of any size.
let firstOf500 = costOf(five, 'all', 0, 100);
let firstOf5000 = costOf(fiveK, 'all', 0, 100);

check('a page of a hundred is a hundred rows on the small pool', firstOf500.rows, 100);
check('and a hundred on the pool ten times its size', firstOf5000.rows, 100);
check('it cost a hundred visits there', firstOf500.visits, 100);
check('and a hundred here - flat from five hundred members to five thousand',
	firstOf5000.visits, firstOf500.visits);

// And the last page costs the same as the first, which is the half an offset
// buys: reaching row 4900 of 5000 is an array index, not a walk.
let lastOf5000 = costOf(fiveK, 'all', 4900, 100);

check('the last page of five thousand is a full page', lastOf5000.rows, 100);
check('and cost what the first one cost', lastOf5000.visits, firstOf5000.visits);
check('it really is the end of the list', lastOf5000.page[99].section, 'w5000');

let pastEnd = costOf(fiveK, 'all', 5000, 100);
check('an offset past the last member is an empty page', pastEnd.rows, 0);
check('and costs nothing at all', pastEnd.visits, 0);

check('a limit of zero is an empty page too', length(rows(fiveK, 'all', 0, 0, null, NOW)), 0);

// A filtered page off a pool where nothing matches costs nothing: the set is
// empty, so there is no walk to do. 2.5.0 walked all five thousand members and
// asked `statusOf` about each one to discover the same emptiness.
let noneFlagged = costOf(fiveK, 'attention', 0, 100);

check('nothing needs attention on a pool that is entirely written', noneFlagged.rows, 0);
check('and finding that out cost no visits at all', noneFlagged.visits, 0);
check('which the count knew without building a row', matching(fiveK, 'attention'), 0);

check('every member is a row under the default scope', matching(fiveK, 'all'), 5000);
check('every one of them is down, none of them up', matching(fiveK, 'down'), 5000);
check('and an unknown scope is the default rather than nothing',
	matching(fiveK, 'sideways'), 5000);

// ------------------------------------------------------------- the row itself

let shaped = create(pool('fpt1', 'fpt', [ 0, 101 ], { mac_mode: 'auto' }));

shaped.carrierMac = 'aa:bb:cc:dd:ee:ff';
observeWritten(shaped, { written: { fpt101: { auto: true } }, ghosts: [] });
observe(shaped, { name: 'fpt101', up: true, pending: false, autostart: true,
	uptime: 60, ipv4: { addr: '10.0.0.2', mask: 32 }, errorCode: '', table: 10101 }, NOW);

let row = rows(shaped, 'all', 0, 10, { fpt101: { rxBps: 11, txBps: 22 } }, NOW + 100)[1];

check('a row names its pool', row.pool, 'fpt1');
check('and its section', row.section, 'fpt101');
check('and its vlan', row.vlan, 101);
check('and the device it dials over', row.device, 'eth1.101');
check('and the table its routes go in', row.table, 10101);
check('and the MAC the pool derived for it', row.mac, '02:a6:65:b8:00:65');
check('and the address netifd gave it', row.ip, '10.0.0.2');
check('and how long it has been up, against the clock it was handed', row.uptime, 160);
check('and the rate that was measured for it', row.rxBps, 11);
check('and the other direction', row.txBps, 22);
check('and the status the index holds', row.status, 'up');
check('which is what the status machine says', row.status, statusOf(shaped, 'fpt101'));

// A row is never a password. The record carries one and the row builder has
// never had a key for it; this is the assertion that keeps it that way.
check('a row carries the account name', row.username, 'u@isp');
check('and no password under any key', exists(row, 'password'), false);
check('nor one hidden anywhere else in it', index(sprintf('%J', row), 'pw'), -1);

// The member /etc/config/network does not carry is still a row, which is the
// difference between a table somebody can act on and one that hides what needs
// acting on.
let missing = rows(shaped, 'all', 0, 10, null, NOW)[0];

check('a member with no section is a row saying unwritten', missing.status, 'unwritten');
check('that still knows its table', missing.table, 10000);
check('and reads as autostarting, because nothing said otherwise', missing.autostart, true);

// ------------------------------------------------------------ filtered scopes

let mixed = create(pool('m', 'm', [ 1, 2, 3, 4 ]));

observeWritten(mixed, {
	written: { m1: { auto: true }, m2: { auto: true }, m3: { auto: false } },
	ghosts: []
});
observe(mixed, { name: 'm1', up: true, pending: false, autostart: true,
	uptime: 1, ipv4: { addr: '10.0.0.1', mask: 32 }, errorCode: '', table: 0 }, NOW);
observe(mixed, { name: 'm2', up: false, pending: false, autostart: true,
	uptime: 0, ipv4: null, errorCode: 'PEER_AUTH_FAILED', table: 0 }, NOW);

function sectionsOf(page) {
	let out = [];

	for (let one in page)
		push(out, one.section);

	return join(',', out);
}

check('up is the one that is up', sectionsOf(rows(mixed, 'up', 0, 10, null, NOW)), 'm1');
check('down is everything that is not', sectionsOf(rows(mixed, 'down', 0, 10, null, NOW)), 'm2,m3,m4');
check('attention is the errors and the members nobody wrote',
	sectionsOf(rows(mixed, 'attention', 0, 10, null, NOW)), 'm2,m4');
check('and an empty scope is every member, in member order',
	sectionsOf(rows(mixed, '', 0, 10, null, NOW)), 'm1,m2,m3,m4');

// A FILTERED PAGE IS IN SET ORDER, NOT MEMBER ORDER, and the difference is
// pinned here rather than left to be discovered. `down` reads error, then
// stopped, then unwritten - the order `rows()` lists its sets in - so m2 (an
// error) comes before m3 (disabled) although m3 is the earlier member. 2.5.0
// walked the member list and would have said m3 first. Nothing in this tree
// asks for a filtered scope today - the LuCI view and the CLI both send `all`
// or an empty scope, which is read off the record in member order and is
// unchanged - so this is a difference that exists and reaches nobody, which is
// exactly the kind that goes unnoticed until it does.
check('and a filtered page is in set order, which is not member order',
	sectionsOf(rows(mixed, 'down', 0, 10, null, NOW)) != 'm3,m2,m4', true);

check('a filtered page can be offset too',
	sectionsOf(rows(mixed, 'down', 1, 10, null, NOW)), 'm3,m4');
check('and capped', sectionsOf(rows(mixed, 'down', 0, 1, null, NOW)), 'm2');

check('the counts say how many a filtered page would have', matching(mixed, 'down'), 3);
check('and how many need attention', matching(mixed, 'attention'), 2);
check('which is what the pages actually held',
	length(rows(mixed, 'attention', 0, 100, null, NOW)), matching(mixed, 'attention'));

// ============================================================= what gets said

check('the trace line is one sentence per pool',
	traceLine(mixed), 'pool m: 1 up, 0 dialing, 0 down, 1 error, 1 stopped, 1 unwritten');
check('the announce line names how many and which one first',
	announceLine(mixed, [ 'm2', 'm4' ]),
	'pool m: redialling 2 session(s) that have been down too long, starting with m2');
check('and there is nothing to announce when nothing was redialled',
	announceLine(mixed, []), null);

check('a member-s counters appear under its kernel device',
	counterDevice(mixed.pool, 2), 'pppoe-m2');

// ========================================================= the read envelope

setBlind(mixed, { since: NOW, failures: 3, loggedAt: 0 });

let envelope = readState(mixed);

check('the envelope carries what the controller last saw of netifd', envelope.blind.failures, 3);
check('and nothing is sweeping', envelope.auditing, null);

setBlind(mixed, null);
check('and netifd answering again clears it', readState(mixed).blind, null);

report();
