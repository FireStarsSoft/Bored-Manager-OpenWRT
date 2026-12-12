// Diagnostic only: two fixed, immediately exiting children and one 1s timer.
// The caller supplies stdin through the existing 18s timed owner command.
import * as fs from 'fs';
import * as loop from 'uloop';
function check(ok, why) { if (!ok) die('source signal probe ' + why); }
function text(path, cap) {
 let s = fs.readfile(path, cap + 1);
 check(type(s) == 'string' && length(s) <= cap, 'read ' + path);
 return s;
}
function stat(pid) {
 let s = text('/proc/' + pid + '/stat', 1024), c = rindex(s, ') ');
 check(c >= 0, 'stat grammar');
 let a = split(substr(s, c + 2), ' '), p = match(s, /^([1-9][0-9]*) /);
 check(p && length(a) >= 20 && match(a[19], /^[1-9][0-9]{0,19}$/), 'stat fields');
 return {pid: int(p[1]), parentPid: int(a[1]), startTicks: a[19], raw: s};
}
function snapshot() {
 return {mono: clock(true), stat: stat('self'),
         status: text('/proc/self/status', 8192), exe: fs.readlink('/proc/self/exe'),
         cwd: fs.readlink('/proc/self/cwd')};
}
check(length(ARGV) == 2 && match(ARGV[0], /^[a-f0-9]{32}$/) &&
      (ARGV[1] == 'direct' || ARGV[1] == 'trampoline'), 'arguments');
let host = trim(text('/proc/sys/kernel/hostname', 128));
check(host == 'bm-upgrade-acceptance', 'target');
let boot = trim(text('/proc/sys/kernel/random/boot_id', 128));
let out = fs.open('/dev/stdout', 'w'), written = 0;
check(out, 'stdout');
function emit(row) {
 let s = sprintf('%J\n', row); written += length(s);
 check(length(s) <= 49152 && written <= 65536 && out.write(s) == length(s) && out.flush() === true, 'output');
}
let before = snapshot();
check(before.exe == '/usr/bin/ucode', 'interpreter');
emit({schema: 1, kind: 'header', nonce: ARGV[0], variant: ARGV[1], hostname: host,
      bootId: boot, kernelRelease: trim(text('/proc/sys/kernel/osrelease', 128)),
      signalNumber: 17, beforeInit: before});
check(loop.init() === true, 'uloop init');
let initialized = snapshot(), callbacks = [], children = [], fired = false;
function callback(role, rc) { push(callbacks, {role: role, return: rc, mono: clock(true)}); }
let first = loop.process('/bin/true', [], {}, function(rc) { callback('true', rc); });
check(first, 'first child');
let p = first.pid(); push(children, {role: 'true', pid: p, stat: stat(p)});
let second = loop.process('/bin/sh', ['-c', 'exit 7'], {}, function(rc) { callback('exit7', rc); });
check(second, 'second child');
p = second.pid(); push(children, {role: 'exit7', pid: p, stat: stat(p)});
let timer = loop.timer(1000, function() { fired = true; loop.end(); });
check(timer, 'timer');
loop.run();
let after = snapshot();
loop.done();
emit({schema: 1, kind: 'footer', nonce: ARGV[0], variant: ARGV[1],
      afterInit: initialized, afterLoop: after, children: children,
      callbacks: callbacks, timerFired: fired});
check(out.close() === true, 'stdout close');
