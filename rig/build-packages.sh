#!/bin/bash
# Build the five portable packages against the VM SDK; install only on request.
#
# The steps are the ones `.github/workflows/packages.yml` runs, with the same
# SDK version as the image - which is the point of doing it here at all: a
# package built against a different release is a package whose ucode may not
# load, and the CI's own build is the thing being reproduced.

. "$(dirname "$0")/lib.sh"
require_vm
INSTALL_VM=0
for arg in "$@"; do
	case "$arg" in --install-vm) require_maintenance; INSTALL_VM=1 ;; *) die "unknown option: $arg" ;; esac
done

BUILD_DONE=0
if [ "$(id -u)" = 0 ]; then
	[ -n "${RIG_BUILD_USER:-}" ] || die "SDK build must run as a non-root user; set RIG_BUILD_USER"
	runuser -u "$RIG_BUILD_USER" -- env RIG_TARGET="$RIG_TARGET" RIG_MODE="$RIG_MODE" \
		RIG_BUILD="$BUILD" RIG_WORK="$WORK" RIG_SECRETS="$SECRETS" RIG_OPENWRT="$OPENWRT_VERSION" bash "$0"
	BUILD_DONE=1
fi

REPO="$(cd "$RIG_DIR/.." && pwd)"
SDK="$BUILD/sdk"

# The feed is a copy rather than a symlink into the repo, for the same reason
# the SDK is not under it: a `src-link` pointing at a Windows drive under
# /mnt/<drive> puts every package source back on the case-insensitive
# filesystem the build refuses to run on.
FEED="$BUILD/packages"

fetch_sdk() {
	mkdir -p "$BUILD" "$WORK/dl"
	if [ -d "$SDK" ]; then
		[ -f "$SDK/.config" ] || (cd "$SDK" && make defconfig >/dev/null)
		python3 "$RIG_DIR/sdk-check.py" "$SDK" "$OPENWRT_VERSION" "$OPENWRT_TARGET"
		return
	fi

	local tarball="$WORK/dl/${SDK_NAME}.tar.zst"

	if [ ! -s "$tarball" ]; then
		log "downloading the SDK (about 270 MB)"
		curl -fL --retry 3 -o "$tarball.part" "$MIRROR/${SDK_NAME}.tar.zst"
		mv "$tarball.part" "$tarball"
	fi
	curl -fL --retry 3 -o "$WORK/dl/sdk.sha256sums" "$MIRROR/sha256sums"
	( cd "$WORK/dl" && awk -v name="${SDK_NAME}.tar.zst" '$2 == name || $2 == "*" name' sdk.sha256sums | sha256sum -c - ) \
		|| die "the SDK does not match the published checksum"

	log "unpacking the SDK onto $BUILD"
	tar -I zstd -xf "$tarball" -C "$BUILD"
	mv "$BUILD/$SDK_NAME" "$SDK"
	[ -d "$SDK" ] || die "the SDK did not unpack to $SDK"
	(cd "$SDK" && make defconfig >/dev/null)
	python3 "$RIG_DIR/sdk-check.py" "$SDK" "$OPENWRT_VERSION" "$OPENWRT_TARGET"
}

# The sources the feed builds, copied out of the repo every time so a build is
# never against something stale. rsync rather than a symlink: see `FEED`.
sync_feed() {
	mkdir -p "$FEED"
	rsync -a --delete "$REPO/packages/" "$FEED/"
}

prepare_feeds() {
	sync_feed
	[ -f "$SDK/.bm-feeds" ] && return 0

	log "setting up the feeds"
	(
		cd "$SDK"
		cp feeds.conf.default feeds.conf
		echo "src-link bm $FEED" >> feeds.conf
		./scripts/feeds update -a >/dev/null 2>&1 || ./scripts/feeds update -a
		./scripts/feeds install -a -p bm >/dev/null 2>&1 || :
		./scripts/feeds install luci-base >/dev/null 2>&1 || :
		touch .bm-feeds
	)
}

build() {
	log "building the five packages (this is the slow step)"
	(
		cd "$SDK"
		[ -f "$BUILD/config-before-candidate" ] || cp .config "$BUILD/config-before-candidate"
		python3 "$RIG_DIR/sdk-config.py" "$SDK" bm-agent bm-wanbind bm-pppoe-pool bm-ui luci-app-bm

		make defconfig >/dev/null
		: > "$BUILD/build.log"
		for one in bm-agent bm-wanbind bm-pppoe-pool bm-ui luci-app-bm; do
			make "package/$one/compile" -j"$(nproc)" >> "$BUILD/build.log" 2>&1 \
				|| die "the $one build failed - see $BUILD/build.log"
		done
	)

	mkdir -p "$OUT"
	python3 "$RIG_DIR/collect-packages.py" "$SDK" "$REPO" "$OUT"

	log "built: $(ls "$OUT" | tr '\n' ' ')"
}

install_on_vm() {
	vm_up || die "the VM is not answering on ssh"
	ssh_vm 'ubus call system board' | python3 -c 'import json,sys; b=json.load(sys.stdin); sys.exit(0 if b.get("release",{}).get("target")=="x86/64" and "QEMU" in b.get("model","") else 1)' || die "not the isolated QEMU VM"
	local backup="$WORK/backups/$(date -u +%Y%m%dT%H%M%SZ)"
	mkdir -m 700 -p "$backup"
	ssh_vm 'sysupgrade -b /tmp/bmr-config-backup.tar.gz' || die "VM configuration backup failed"
	scp_vm root@127.0.0.1:/tmp/bmr-config-backup.tar.gz "$backup/config.tar.gz"
	ssh_vm 'apk info -v' > "$backup/packages.txt"
	# Preserve existing candidate bytes when present, before replacing /tmp.
	if ssh_vm 'ls /tmp/bm-*.apk >/dev/null 2>&1'; then
		scp_vm 'root@127.0.0.1:/tmp/bm-*.apk' "$backup/"
	fi
	if ssh_vm 'ls /tmp/luci-*.apk >/dev/null 2>&1'; then
		scp_vm 'root@127.0.0.1:/tmp/luci-*.apk' "$backup/"
	fi
	log "pre-install recovery inputs saved to $backup"

	log "installing ppp and the kernel module the pool needs"
	ssh_vm 'set -e; missing=""; for package in ppp ppp-mod-pppoe kmod-pppoe; do apk info -e "$package" >/dev/null 2>&1 || missing="$missing $package"; done; if [ -n "$missing" ]; then apk update; apk add $missing; fi' \
		|| die "VM PPPoE prerequisites are missing and could not be installed"

	log "copying the packages onto the VM"
	( cd "$OUT" && sha256sum ./*.apk > sha256sums.txt )
	ssh_vm 'rm -f /tmp/bm-*.apk /tmp/luci-*.apk'
	scp_vm "$OUT"/*.apk root@127.0.0.1:/tmp/
	scp_vm "$OUT/sha256sums.txt" root@127.0.0.1:/tmp/bmr-sha256sums.txt
	ssh_vm 'cd /tmp && sha256sum -c bmr-sha256sums.txt' || die "VM candidate checksum mismatch"

	# One `apk add`, because the two daemons declare a version dependency on
	# bm-agent and apk refuses a new daemon beside an old agent rather than
	# pulling one - the agent is in no repository.
	log "installing them, all in one command"
	ssh_vm 'apk add --allow-untrusted --force-reinstall /tmp/bm-*.apk /tmp/luci-*.apk' \
		|| die "apk refused the packages - the output above says why"

	ssh_vm 'set -e; service bm-agent restart; service bm-wanbind restart; service bm-pppoe restart; sleep 3; ubus -t 5 call bm.agent info >/dev/null; ubus -t 5 call bm.pppoe info >/dev/null; ubus -t 5 call bm.wanbind info >/dev/null' \
		|| die "candidate services did not restart and answer; inspect the VM before retrying"

	log "installed: $(ssh_vm 'ubus call bm.agent info 2>/dev/null | tr -d "\n" | head -c 200')"
}

if [ "$BUILD_DONE" = 0 ]; then
	fetch_sdk
	prepare_feeds
	build
fi
if [ "$INSTALL_VM" = 1 ]; then install_on_vm; fi
