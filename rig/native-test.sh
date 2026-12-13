#!/bin/sh
# Compile the actual C module and exercise writes in a fresh network namespace.
set -eu
REPO=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ "${1:-}" = --inside ]; then
    [ "$(readlink /proc/self/ns/net)" != "$BM_NATIVE_PARENT_NETNS" ] || {
        echo 'refusing native writes in the parent network namespace' >&2; exit 1;
    }
    ip link set lo up
    exec "$2" -L "$3/*.so" -L "${2%/*}/*.so" "$REPO/rig/native-smoke.uc"
fi
UCODE_WORK=${UCODE_WORK:-$HOME/bm-ucode}
NATIVE_WORK=${RIG_NATIVE_WORK:-$HOME/bm-native-test}
mkdir -p "$NATIVE_WORK"
NATIVE_FLAGS=''
if [ "${BM_NATIVE_SANITIZE:-0}" = 1 ]; then
    NATIVE_FLAGS='-fsanitize=address,undefined -fno-omit-frame-pointer -g'
fi
# The pinned ucode builds with -Werror, and newer glibc (ubuntu-26.04 runners)
# makes four upstream lines discarded-qualifiers errors; see the same flag in
# scripts/check-ucode.sh. Only the upstream runtime build gets it: the module
# compiles below keep every -Werror.
cmake -S "$UCODE_WORK" -B "$NATIVE_WORK/runtime" -DFS_SUPPORT=ON \
    -DCMAKE_C_FLAGS="$NATIVE_FLAGS -Wno-error=discarded-qualifiers" \
    -DUBUS_SUPPORT=OFF -DUCI_SUPPORT=OFF -DRTNL_SUPPORT=OFF -DNL80211_SUPPORT=OFF \
    -DULOOP_SUPPORT=OFF >/dev/null
cmake --build "$NATIVE_WORK/runtime" --target ucode fs_lib -j2 >/dev/null
cc -D_GNU_SOURCE -std=c11 -Wall -Wextra -Werror -Wno-unused-parameter \
    $NATIVE_FLAGS \
    -fPIC -shared -I"$UCODE_WORK/include" -I"$NATIVE_WORK/runtime" \
    -o "$NATIVE_WORK/bmfast.so" "$REPO/packages/bm-native/src/bmfast.c" \
    "$REPO/packages/bm-native/src/netlink.c" "$REPO/packages/bm-native/src/files.c" \
    -L"$NATIVE_WORK/runtime" -lucode
cc -D_GNU_SOURCE -std=c11 -Wall -Wextra -Werror -Wno-unused-parameter \
    $NATIVE_FLAGS -I"$UCODE_WORK/include" -I"$NATIVE_WORK/runtime" \
    -o "$NATIVE_WORK/netlink-test" "$REPO/rig/native-netlink-test.c" \
    "$REPO/packages/bm-native/src/bmfast.c" "$REPO/packages/bm-native/src/files.c" \
    -L"$NATIVE_WORK/runtime" -Wl,-rpath,"$NATIVE_WORK/runtime" -lucode
"$NATIVE_WORK/netlink-test"
BM_NATIVE_LEASES=$(mktemp "$NATIVE_WORK/leases.XXXXXX")
BM_NATIVE_PARENT_NETNS=$(readlink /proc/self/ns/net)
export BM_NATIVE_LEASES BM_NATIVE_PARENT_NETNS
trap 'rm -f "$BM_NATIVE_LEASES"' EXIT HUP INT TERM
unshare --net sh "$0" --inside "$NATIVE_WORK/runtime/ucode" "$NATIVE_WORK"
