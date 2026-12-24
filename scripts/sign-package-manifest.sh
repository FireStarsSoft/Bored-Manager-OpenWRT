#!/bin/bash
# Sign only with a key trusted by the public keys shipped in the agent.
set -euo pipefail
manifest=${1:?manifest path required}
public_dir=${2:?public key directory required}
if [ -z "${SECKEY:-}" ]; then
  echo 'BM_RELEASE_SECKEY is required; refusing an unsigned release' >&2
  exit 1
fi
shopt -s nullglob
public_keys=("$public_dir"/*.pub)
if [ "${#public_keys[@]}" -eq 0 ]; then
  echo 'no shipped public key; refusing an unverifiable release' >&2
  exit 1
fi
key_dir=$(mktemp -d)
trap 'shred -u "$key_dir/release.sec" 2>/dev/null || true; rmdir "$key_dir"' EXIT
umask 077
printf '%s\n' "$SECKEY" > "$key_dir/release.sec"
unset SECKEY
signify-openbsd -S -s "$key_dir/release.sec" -m "$manifest" -x "$manifest.sig"
for public_key in "${public_keys[@]}"; do
  if signify-openbsd -V -p "$public_key" -m "$manifest" -x "$manifest.sig" >/dev/null 2>&1; then
    printf 'manifest signature verified against %s\n' "$public_key"
    exit 0
  fi
done
echo 'signature does not match any shipped public key; refusing release' >&2
exit 1
