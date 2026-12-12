#!/bin/sh
# Read an owned bounded trace through the ucode codec already in firmware.
set -eu
root="$1"
name="$2"
case "$root" in /tmp/bm-rig-transition-*) ;; *) exit 2;; esac
stamp="${root#/tmp/bm-rig-transition-}"
case "$stamp" in ''|*[!0-9]*) exit 2;; esac
case "$name" in netifd.trace|netifd.meta|netifd.stderr|ubusd.trace|ubusd.meta|ubusd.stderr|diagnostic-file.sh) ;; *) exit 2;; esac
file="$root/$name"
[ -f "$file" ] && [ ! -L "$file" ]
echo BM_TRACE_FILE_BEGIN
sha256sum "$file" | cut -d' ' -f1
wc -c < "$file"
head -c 65536 "$file" | ucode -e 'import { readfile } from "fs"; print(b64enc(readfile("/dev/stdin")), "\n");'
echo BM_TRACE_FILE_END
