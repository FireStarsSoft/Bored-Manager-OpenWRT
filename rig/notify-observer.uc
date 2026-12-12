// DIAGNOSTIC ONLY: an extra real subscriber, not a product daemon hook.
// No source/broker timestamp or protocol identity is inferred from receipt.
import * as fs from 'fs';
import * as loop from 'uloop';
import * as ubus from 'ubus';

const LIMITS = { records: 8192, bytes: 8388608, recordBytes: 65536, seconds: 10 };
let run = getenv('BM_NOTIFY_RUN'), sha = getenv('BM_NOTIFY_SHA');
let seconds = getenv('BM_NOTIFY_SECONDS');
let requestedTarget = getenv('BM_NOTIFY_TARGET');
let target = requestedTarget === null ? 'bm-scale-s500' : requestedTarget;
if (!(target in [ 'bm-scale-s500', 'bm-upgrade-acceptance' ])) die('notify target refused');
if (!match(run || '', /^[0-9a-f]{32}$/) || !match(sha || '', /^[0-9a-f]{64}$/) ||
    !match(seconds || '', /^([1-9]|10)$/)) die('notify identity/limits');
seconds = int(seconds);
let boot = trim(fs.readfile('/proc/sys/kernel/random/boot_id', 64) || '');
let raw = fs.readfile('/proc/self/stat', 8192) || '', cut = rindex(raw, ') ');
let pid = int(split(raw, ' ')[0]), fields = cut >= 0 ? split(substr(raw, cut + 2), ' ') : [];
let start = fields[19];
if (trim(fs.readfile('/proc/sys/kernel/hostname', 128) || '') != target ||
    !match(boot, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/) ||
    pid < 1 || !match(start || '', /^[0-9]+$/)) die('notify generation unread');
if (!match(fs.readfile('/proc/self/status', 8192) || '', /\nUid:\s+0\s+0\s+0\s+0\n/)) die('notify owner');
let generation = { bootId: boot, pid: pid, startTicks: start };
let output = fs.open('/dev/stdout', 'w'), bus = null, sub = null;
if (!output) die('notify output');
let bytes = 0, attempted = 0, stored = 0, errors = [], reason = 'window-end';
function bounded(value) {
 let nodes = 0, size = 0;
 function walk(v, depth) {
  if (++nodes > 4096 || depth > 8 || size > LIMITS.recordBytes) return false;
  if (type(v) == 'string') size += 2 + length(v) * 6;
  else if (type(v) in [ 'array', 'object' ]) {
   size += 2;
   for (let k, one in v) {
    size++;
    if (type(v) == 'object') { if (!walk(k, depth + 1)) return false; size++; }
    if (!walk(one, depth + 1)) return false;
   }
  } else if (v === null || type(v) in [ 'int', 'double', 'bool' ]) size += 64;
  else return false;
  return size <= LIMITS.recordBytes;
 }
 return walk(value, 0);
}
function write(row) {
 if (!bounded(row)) die('notify record structure/size cap');
 let line = sprintf('%J\n', row);
 if (length(line) > LIMITS.recordBytes || bytes + length(line) > LIMITS.bytes)
  die('notify output cap');
 if (output.write(line) != length(line) || output.flush() !== true) die('notify write/flush');
 bytes += length(line);
}
function emit(kind, payload) {
 attempted++;
 if (attempted > LIMITS.records) die('notify record count cap');
 write({ kind: kind, sequence: attempted, mono: clock(true), payload: payload });
 stored++;
}
loop.init();
try {
 bus = ubus.connect();
 if (bus === null) die('notify ubus connection');
 sub = bus.subscriber(function(message) {
  try {
   if (type(message) != 'resource' || type(message.type) != 'string' || type(message.info) != 'object')
    die('notify callback resource unread');
   emit('observer-receive', { type: message.type, data: message.data, info: message.info });
  } catch (e) { push(errors, '' + e); reason = 'capture-error'; loop.end(); }
 }, function(id) {
  try { emit('object-remove', { id: id }); } catch (e) { push(errors, '' + e); }
  reason = 'object-removed'; loop.end(); // Never silently resubscribe/adopt.
 }); // Explicit one registration; no automatic subscription or adoption.
 if (sub === null || sub.subscribe('network.interface') !== true) die('notify aggregate subscription');
 let began = clock(true);
 let header = { kind: 'header', schema: 1, diagnostic: true, runId: run, sourceSha256: sha,
  generation: generation, object: 'network.interface', clock: 'CLOCK_MONOTONIC',
  mono: began, seconds: seconds, limits: LIMITS,
  scope: 'extra subscriber receipt; source/broker/product callback/fold unobserved' };
 if (target == 'bm-upgrade-acceptance' || (target=='bm-scale-s500'&&getenv('BM_NOTIFY_ORDINARY_SCALE')==='1')) header.target = target;
 write(header);
 // TIMER-GUARD-BEGIN: full declared monotonic window, including early millisecond expiry.
 let timer = null;
 timer = loop.timer(seconds * 1000, function() {
  try {
   let now = clock(true);
   let elapsed = (now[0] - began[0]) * 1000000000 + now[1] - began[1];
   if (elapsed < 0) die('notify timer clock reversed');
   if (elapsed < seconds * 1000000000) {
    if (timer.set(1) !== true) die('notify timer rearm refused');
    return;
   }
   loop.end();
  } catch (e) { push(errors, '' + e); reason = 'capture-error'; loop.end(); }
 });
 if (!timer) die('notify timer');
 // TIMER-GUARD-END
 loop.run();
} catch (e) { push(errors, '' + e); reason = 'capture-error'; }
try { if (sub && sub.remove() !== true) die('notify remove refused'); }
catch (e) { push(errors, '' + e); }
try { if (bus) bus.disconnect(); } catch (e) { push(errors, '' + e); }
loop.done();
let closingBoot = trim(fs.readfile('/proc/sys/kernel/random/boot_id', 64) || '');
if (closingBoot != boot) push(errors, 'notify boot changed');
write({ kind: 'footer', schema: 1, runId: run, generation: generation,
 mono: clock(true), attempted: attempted, stored: stored, reason: reason,
 complete: length(errors) == 0 && reason == 'window-end', errors: errors });
if (output.close() !== true) die('notify close refused');
exit(length(errors) == 0 && reason == 'window-end' ? 0 : 1);
