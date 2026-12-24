#!/bin/bash
# Candidate only. This script never installs a shared object into a running VM.
. "$(dirname "$0")/lib.sh"
require_vm
if [ "$(id -u)" = 0 ]; then
    [ -n "${RIG_BUILD_USER:-}" ] || die "set RIG_BUILD_USER for the non-root SDK build"
    exec runuser -u "$RIG_BUILD_USER" -- env RIG_BUILD="$BUILD" RIG_WORK="$WORK" \
        RIG_OPENWRT="$OPENWRT_VERSION" bash "$0"
fi
SDK="$BUILD/sdk"
REPO="$(cd "$RIG_DIR/.." && pwd)"
python3 "$RIG_DIR/sdk-check.py" "$SDK" "$OPENWRT_VERSION" "$OPENWRT_TARGET"
mkdir -p "$BUILD/packages/bm-native"
rsync -a --delete "$REPO/packages/bm-native/" "$BUILD/packages/bm-native/"
(
    cd "$SDK"
    ./scripts/feeds update bm
    ./scripts/feeds install -p bm bm-native
    python3 "$RIG_DIR/sdk-config.py" "$SDK" bm-agent bm-wanbind bm-pppoe-pool bm-ui luci-app-bm bm-native
    make defconfig
    make package/bm-native/compile -j2 V=s
)
python3 "$RIG_DIR/collect-packages.py" "$SDK" "$REPO" "$RIG_DIR/out-native" bm-native
