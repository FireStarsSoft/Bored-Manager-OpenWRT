// `bm.api.sysctl` driven against the fake store. §4.16.
//
// THE WRITE AND THE READ MEET THE SAME STORE, which is the arrangement the
// module is built on and the thing this file has to arm correctly: reads go
// through `bm.api.fs` (attached with `fs.attach({fs})`) and the one write
// goes through `sysctl.attach({fs})`, because `/proc/sys` cannot take
// `api/fs.writeAtomic`'s temporary-and-rename. Both attaches are handed the
// SAME fake, so `set()` writing and `get()` reading back are the same
// arrangement a router has.
//
// THE DISAGREEMENT IS THE ASSERTION THIS FILE EXISTS FOR. A kernel accepts a
// write and clamps the value, or has no `nf_conntrack` module and fails it
// outright; `packages/ci/fakes/fs.uc`'s `writefile` does neither - it always
// succeeds and stores exactly what it was given - so the disagreement is
// staged here with a writer of this probe's own that stores something else,
// the way `probes/api-board.uc` stages a shell that obeys a redirect. What is
// proved is that a disagreement is REPORTED; that this kernel disagrees is
// not proved by anything in CI and is not claimed.

import * as sysctl from 'bm.api.sysctl';
import * as fs from 'bm.api.fs';
import * as store from 'fs';
import * as faults from 'fs_faults';
import * as fixture from 'proc';
import * as log from 'bm.lib.log';

import { isRefusal, reasonOf } from 'bm.lib.errors';
import { check, says, report } from 'probe';

log.capture();

/** One key off whatever an api call answered, or null - so a road that
 * regressed to null reds AT the assertion that names it rather than raising
 * one line above it on `answer.key`. */
function keyOf(answer, key) {
	return (type(answer) == 'object' && exists(answer, key)) ? answer[key] : null;
}

const MAX_PATH = '/proc/sys/net/netfilter/nf_conntrack_max';
const COUNT_PATH = '/proc/sys/net/netfilter/nf_conntrack_count';
const GC1_PATH = '/proc/sys/net/ipv4/neigh/default/gc_thresh1';
const GC2_PATH = '/proc/sys/net/ipv4/neigh/default/gc_thresh2';
const GC3_PATH = '/proc/sys/net/ipv4/neigh/default/gc_thresh3';

check('the reads are attached', fs.attach({ fs: store }), true);
check('and so is the one write', sysctl.attach({ fs: store }), true);
check('an fs with no writefile is refused', sysctl.attach({ fs: {} }), false);
check('and so is a null deps', sysctl.attach(null), false);
says('the refusal names the shape', log.find(/attach refused/), /writefile\(path, data\) function/);

// A REFUSED ATTACH CHANGED NOTHING, which is the half a return value does not
// cover: `os` must still be the fake, or the next write in this probe lands
// on the `/proc/sys` of the machine the tests are running on.
store.wipe();
store.seed(MAX_PATH, fixture.sysctlText(65536));
check('the write seam still reaches the fake after two refused attaches',
	sysctl.set('nf_conntrack_max', 131072).ok, true);
check('and the store holds what was written', store.readfile(MAX_PATH, null), '131072\n');

// -------------------------------------------------------------- get
//
// THE ALLOWLIST IS CLOSED, and it is checked on the KEY before a path is
// built - so nothing a caller sends can become a path.

store.wipe();
store.seed(MAX_PATH, fixture.sysctlText(65536));

// THE TWO DECOYS ARE STILL THE ASSERTION, and the shapes have parted since
// they were written. A key outside the allowlist is now a REFUSAL and a path
// that found nothing is null, so the two are no longer one value - which is
// the defect `api/sysctl.uc`'s `get()` was reopened for, and is asserted
// below rather than left to the log. What the decoys add is the third
// possibility: a `get()` that ever reached `/proc/sys` with a caller's string
// in it would answer neither shape, it would answer 1 off a real file. Both
// spellings are seeded - the key appended whole, and the key with its dots
// turned into slashes, which is what a sysctl name looks like as a path.
store.seed('/proc/sys/net.ipv4.ip_forward', fixture.sysctlText(1));
store.seed('/proc/sys/net/ipv4/ip_forward', fixture.sysctlText(1));

let outside = sysctl.get('net.ipv4.ip_forward');
let escaping = sysctl.get('../../../etc/passwd');

check('an allowlisted key reads', sysctl.get('nf_conntrack_max'), 65536);
check('a key nobody spelled in the file is refused', isRefusal(outside), true);
says('and the reason is a closed door, not a read that failed', reasonOf(outside), /^not-allowed$/);
check('and the refusal hands back the four keys a caller may pass instead', length(keyOf(outside, 'keys')), 4);
check('and so is one built to escape the directory', isRefusal(escaping), true);
says('with the same closed-door reason', reasonOf(escaping), /^not-allowed$/);
check('AND NEITHER IS null - a caller can tell the closed door from an unreadable file',
	(outside === null || escaping === null), false);
check('NOR IS EITHER 1, which is what a get() that reached /proc/sys with the string in it reads off the decoys',
	(outside === 1 || escaping === 1), false);
says('the refusal lists what it would have taken', log.find(/get refused/), /gc_thresh1, gc_thresh2, gc_thresh3, nf_conntrack_max/);

store.wipe();
check('an absent file is null, never 0 - 0 is a table that tracks nothing', sysctl.get('nf_conntrack_max'), null);

store.seed(MAX_PATH, 'not a number\n');
check('and a body that is not a plain number is null rather than int()-guessed', sysctl.get('nf_conntrack_max'), null);

// THE CEILING STOPS THE READ AND DOES NOT TRIM IT, the same as every other
// read in this layer: a truncated run of digits is still a run of digits and
// is a DIFFERENT NUMBER. Without this the value flows on into the conntrack
// floor comparison as a NaN.
//
// AND IT IS THE THIRD ANSWER, NOT THE SECOND, which is asserted below beside
// the value: the KEY was allowed, so nothing the caller passed produced this
// and there is no call to change - it is the file that did not answer, and a
// caller may reasonably read it again.
let digits64 = '';

while (length(digits64) < 64)
	digits64 += '1234567890';

store.seed(MAX_PATH, substr(digits64, 0, 64));
check('a /proc/sys body that filled the ceiling answers null, not a number read out of its head', sysctl.get('nf_conntrack_max'), null);
check('AND IT IS null AND NOT A REFUSAL - the key was allowed, so it is the FILE that did not answer',
	isRefusal(sysctl.get('nf_conntrack_max')), false);
says('and the line an operator finds says which file and which ceiling', log.find(/sysctl\.read:/), /filled the whole 64-byte ceiling/);

// -------------------------------------------------------------- set
//
// Write, then read back THROUGH THE SAME READER (§4's third convention).

store.wipe();
store.seed(MAX_PATH, fixture.sysctlText(65536));
store.seed(COUNT_PATH, fixture.sysctlText(1200));

let ok = sysctl.set('nf_conntrack_max', 262144);
check('a good write says so', ok.ok, true);
check('and readBack is what the reader said afterwards, not the number passed in', ok.readBack, 262144);
check('the file holds the value and a newline', store.readfile(MAX_PATH, null), '262144\n');

check('a value below the range is refused', sysctl.set('nf_conntrack_max', 3).ok, false);
check('and one above it', sysctl.set('nf_conntrack_max', 2147483647).ok, false);

// THE TYPE CHECK, IN THE DIRECTION THAT MATTERS. A numeric STRING is refused
// by the range compare anyway, so it proves nothing about the type test; a
// FLOAT is inside the range, survives it, and would be written through
// `sprintf('%d')` as a different number - so the assertion is on the REASON
// and not on `.ok`.
let asString = sysctl.set('nf_conntrack_max', '262144');
check('and a value that is not an integer', asString.ok, false);
says('with the int reason, not the range one', asString.reason, /has to be an integer from/);

let asFloat = sysctl.set('nf_conntrack_max', 262144.7);
check('A FLOAT IS REFUSED TOO, though it sits inside the range', asFloat.ok, false);
says('and it is refused for being an integer it is not', asFloat.reason, /has to be an integer from/);
check('and nothing was written for it', store.readfile(MAX_PATH, null), '262144\n');

says('the refusal names the range', log.find(/has to be an integer from/), /16384 to 4194304/);

let refusedRead = sysctl.set('nf_conntrack_max', 3);
check('a refused write still reports what the value IS', refusedRead.readBack, 262144);
check('and the file was not touched', store.readfile(MAX_PATH, null), '262144\n');

check('a key outside the allowlist is a refusal object, never a null', sysctl.set('kernel.panic', 1).ok, false);

// THE CONNTRACK FLOOR. A table smaller than what is already in it drops live
// connections the moment it is written (`bm/tune.uc:340-345`).
store.wipe();
store.seed(MAX_PATH, fixture.sysctlText(262144));
store.seed(COUNT_PATH, fixture.sysctlText(90000));

let below = sysctl.set('nf_conntrack_max', 65536);
check('a max below the connections being tracked right now is refused', below.ok, false);
says('and the refusal says what would happen', below.reason, /would be dropped/);
check('the file still holds what it held', store.readfile(MAX_PATH, null), '262144\n');
check('a max above the count is allowed', sysctl.set('nf_conntrack_max', 524288).ok, true);

// THE ORDERING RULE. The kernel prunes at thresh1, gets aggressive at
// thresh2 and refuses at thresh3, so an inversion silently disables a stage
// (`bm/tune.uc:326-333`). One key at a time, so the siblings are read back.
store.wipe();
store.seed(GC1_PATH, fixture.sysctlText(1024));
store.seed(GC2_PATH, fixture.sysctlText(2048));
store.seed(GC3_PATH, fixture.sysctlText(4096));

check('a gc_thresh1 above the current gc_thresh2 is refused', sysctl.set('gc_thresh1', 3000).ok, false);
says('and it says which pair', log.find(/gc_thresh1 cannot be above/), /gc_thresh2/);
check('a gc_thresh2 above the current gc_thresh3 is refused', sysctl.set('gc_thresh2', 8192).ok, false);
check('an ordered value is taken', sysctl.set('gc_thresh1', 1500).ok, true);
check('and the file holds it', store.readfile(GC1_PATH, null), '1500\n');

// A sibling that could not be READ is not an objection: null there means
// "not read", and refusing on it would be inventing a disagreement.
store.wipe();
store.seed(GC1_PATH, fixture.sysctlText(1024));
check('an unreadable sibling does not refuse an otherwise sound write', sysctl.set('gc_thresh1', 900000).ok, true);

// ------------------------------------------------- the disagreement road
//
// A writer that stores a value the kernel clamped to, rather than the one it
// was handed. Nothing else in this repository can produce this shape.

store.wipe();
store.seed(MAX_PATH, fixture.sysctlText(65536));

let clamping = {
	writefile: function(path, data) {
		store.seed(path, fixture.sysctlText(65536));

		return length(data);
	}
};

check('the clamping writer is attached', sysctl.attach({ fs: clamping }), true);

let clamped = sysctl.set('nf_conntrack_max', 262144);
check('A WRITE THE KERNEL DID NOT TAKE IS NOT ok', clamped.ok, false);
check('and readBack carries what it reads NOW, not what was asked for', clamped.readBack, 65536);
says('and the reason names both numbers', clamped.reason, /written as 262144 and reads back as 65536/);

// A writer whose write fails outright - the kernel with no nf_conntrack
// module loaded, which is the one failure `bm/tune.uc:476-482` names. Its own
// writer rather than `fs_faults`' `short` arm, and the two are NOT the same
// seam: `arm('short', 0)` stores the bytes and under-reports them, this one
// reports nothing and stores nothing, and only the second road disagrees with
// the read-back.
let failing = { writefile: function(path, data) { return null; } };

check('the failing writer is attached', sysctl.attach({ fs: failing }), true);

let failed = sysctl.set('gc_thresh1', 2048);
check('a write the filesystem refused is not ok', failed.ok, false);
says('and the reason says what it usually means', failed.reason, /module that owns this table is not loaded/);
says('and it says what the write itself reported', failed.reason, /reported null of 5 bytes/);

check('the fake is put back', sysctl.attach({ fs: store }), true);

// A SHORT WRITE THE KERNEL NONETHELESS TOOK. The read-back is the contract
// (§4's third convention) and the write's own return value only WORDS the
// answer: this used to be refused before the read-back was consulted at all,
// which produced `{ok:false, reason:'…the kernel refused it…'}` beside a
// `readBack` proving it had not. `bm/tune.uc:463-466`, which this ports,
// consulted the read-back and nothing else.
log.capture();
store.wipe();
store.seed(GC1_PATH, fixture.sysctlText(1024));
faults.arm('short', 0);

let shortOk = sysctl.set('gc_thresh1', 2048);
check('A SHORT WRITE THE VALUE SURVIVED IS ok, because the read-back is what decides', shortOk.ok, true);
check('and readBack is the value that is really there now', shortOk.readBack, 2048);
check('with no reason, because nothing disagreed', shortOk.reason, '');
says('though the short count is said out loud rather than swallowed', log.find(/reported 0 of 5 bytes/), /the value is the one that was asked for/);

faults.arm('short', null);

// -------------------------------------------------- conntrack and the rest

store.wipe();
store.seed(MAX_PATH, fixture.sysctlText(262144));
store.seed(COUNT_PATH, fixture.sysctlText(1200));

let table = sysctl.conntrack();
check('conntrack() joins the ceiling', table.max, 262144);
check('and how full it is', table.count, 1200);

store.wipe();
store.seed(MAX_PATH, fixture.sysctlText(262144));
let half = sysctl.conntrack();
check('a count that could not be read is null and the max is still answered', half.count, null);
check('the max being the half that WAS read', half.max, 262144);

// `nf_conntrack_count` is reachable through `conntrack()` and through nothing
// else: it is read-only, and it is not a key. The door SAYS so - a refusal
// naming the four keys - rather than answering the null that would read as
// "this router could not tell you", which is what `conntrack()` two lines up
// legitimately answers for the same file.
let asKey = sysctl.get('nf_conntrack_count');

check('the count is not addressable as a key', isRefusal(asKey), true);
says('and the door says it is closed rather than that the read failed', reasonOf(asKey), /^not-allowed$/);
check('AND IT IS NOT null, which is what conntrack() answers for the same file it could not read',
	asKey === null, false);

// The allowlist as data: a COPY, because ucode has no freeze and an exported
// table is one any caller can grow.
let table1 = sysctl.tunables();
check('tunables() lists the four keys', length(table1), 4);
check('with the dotted sysctl name the drop-in needs', table1[3].sysctl, 'net.netfilter.nf_conntrack_max');
check('and the range a form needs', table1[3].min, 16384);
check('but NOT the path - a caller holding one is a second writer of these files', exists(table1[3], 'path'), false);

push(table1, { key: 'kernel.panic', sysctl: 'kernel.panic', min: 0, max: 1 });
check('growing the returned array does not grow the allowlist', length(sysctl.tunables()), 4);
check('and the grown copy is still refused by set()', sysctl.set('kernel.panic', 1).ok, false);

// PERSIST_FILE is a constant and nothing here opens it: the drop-in is
// `agent/ctl/tune`'s to write (§4.16).
check('PERSIST_FILE is where the drop-in goes', sysctl.PERSIST_FILE, '/etc/sysctl.d/60-bm-scale.conf');
check('AND NOTHING IN THIS FILE HAS WRITTEN IT', store.readfile(sysctl.PERSIST_FILE, null), null);

report();
