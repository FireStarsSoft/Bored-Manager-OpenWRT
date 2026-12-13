#!/bin/sh
# Diagnostic only: one existing infrastructure process, no service restart.
set -eu
trap '' HUP
root="$1"
role="$2"
case "$root" in /tmp/bm-rig-transition-*) ;; *) exit 2;; esac
stamp="${root#/tmp/bm-rig-transition-}"
case "$stamp" in ''|*[!0-9]*) exit 2;; esac
case "$role" in netifd|ubusd) ;; *) exit 2;; esac
case "$(cat /proc/sys/kernel/hostname)" in bm-scale-s500|bm-upgrade-acceptance) ;; *) exit 2;; esac
[ "$(uname -m)" = x86_64 ]
expected=2f9e2f25b6849ebb1ef8189a9685b34b1277e34d47ef8e6c69076f7e495088ee
[ "$(sha256sum "$root/diagnostic-strace" | cut -d' ' -f1)" = "$expected" ]
target="$(pidof "$role")"
case "$target" in ''|*[!0-9]*) exit 2;; esac
[ "$(readlink /proc/$target/exe)" = "/sbin/$role" ]
[ ! -e "$root/$role.trace" ]
start="$(awk '{print $22}' /proc/$target/stat)"
ulimit -f 4096
printf 'role=%s\ntarget=%s\nstart=%s\n' "$role" "$target" "$start" > "$root/$role.meta"
"$root/diagnostic-strace" -qq -I 1 -ttt -T -s 0 -e raw=all \
  -e trace=read,write,readv,writev,recvmsg,sendmsg,recvfrom,sendto,poll,ppoll,epoll_wait,epoll_pwait,wait4,close,futex,restart_syscall,clock_nanosleep,nanosleep \
  -o "$root/$role.trace" -p "$target" > /dev/null 2> "$root/$role.stderr" &
tracer=$!
owned() { [ "$(readlink /proc/$tracer/exe 2>/dev/null || true)" = "$root/diagnostic-strace" ]; }
count=0
while owned && [ "$count" -lt 10 ]; do sleep 1; count=$((count + 1)); done
if owned; then kill -TERM "$tracer"; fi
count=0
while owned && [ "$count" -lt 5 ]; do sleep 1; count=$((count + 1)); done
forced=no
if owned; then forced=yes; kill -KILL "$tracer"; fi
set +e
wait "$tracer"
code=$?
set -e
printf 'exit=%s\nforced=%s\n' "$code" "$forced" >> "$root/$role.meta"
[ "$(readlink /proc/$target/exe)" = "/sbin/$role" ]
[ "$(awk '{print $22}' /proc/$target/stat)" = "$start" ]
grep -qE '^TracerPid:[[:space:]]+0$' "/proc/$target/status"
echo detached=yes >> "$root/$role.meta"
[ "$forced" = no ] && { [ "$code" = 0 ] || [ "$code" = 143 ]; }
