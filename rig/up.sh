#!/bin/bash
# Stand the rig up: two bridges, 500 VLANs, a PPPoE server, 500 DHCP clients in
# their own namespaces, and an OpenWrt VM with the three packages on it.
#
# Everything it creates is named `bmr-`. It writes a baseline first, so
# `down.sh` can prove the machine was left as it was found.
#
#   rig/up.sh                 the whole thing
#   rig/up.sh --no-clients    the VM and the sessions, no DHCP clients
#   rig/up.sh --vm-only       just the VM
#
# Times, on a 28-core machine with the downloads already cached: apt 1 min, the
# image 1, accel-ppp 4, the SDK and the four packages 25, the VM boot 2, the
# sessions 3, the clients 3.

. "$(dirname "$0")/lib.sh"
require_maintenance
export RIG_TARGET RIG_MODE

WANT_CLIENTS=1
WANT_SESSIONS=1
CLIENTS_ONLY=0
SESSIONS_ONLY=0
RESUME_ONLY=0

for arg in "$@"; do
	case "$arg" in
		--no-clients) WANT_CLIENTS=0 ;;
		--vm-only) WANT_CLIENTS=0; WANT_SESSIONS=0 ;;
		--clients-only) CLIENTS_ONLY=1 ;;
		--sessions-only) SESSIONS_ONLY=1 ;;
		--resume-vm) RESUME_ONLY=1 ;;
		*) die "unknown option: $arg" ;;
	esac
done

mkdir -p "$WORK" "$OUT" "$SECRETS"
chmod 700 "$SECRETS"

[ -f "$WORK/baseline.links" ] || baseline

# --------------------------------------------------------------------- apt

APT_WANTED="qemu-system-x86 qemu-utils busybox-static iproute2 bridge-utils zstd \
build-essential cmake libpcre2-dev libssl-dev libnl-3-dev libnl-genl-3-dev \
gawk gettext unzip file python3 python3-setuptools rsync"

install_packages() {
	local missing=""

	for one in $APT_WANTED; do
		dpkg -s "$one" >/dev/null 2>&1 || missing="$missing $one"
	done

	if [ -z "$missing" ]; then
		log "every apt package the rig needs is already installed"
		: > "$WORK/installed.txt"
		return
	fi

	log "installing:$missing"
	as_root apt-get update -qq
	# shellcheck disable=SC2086
	as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $missing

	# What the rig added, so `down.sh --purge-apt` removes exactly that and
	# nothing that was already here.
	printf '%s\n' $missing > "$WORK/installed.txt"
}

# ------------------------------------------------------------------ downloads

fetch() {
	local url="$1" into="$2"

	[ -s "$into" ] && return 0
	log "downloading $(basename "$into")"
	curl -fL --retry 3 -o "$into.part" "$url"
	mv "$into.part" "$into"
}

fetch_image() {
	mkdir -p "$WORK/dl"
	fetch "$MIRROR/${IMAGE_NAME}.gz" "$WORK/dl/${IMAGE_NAME}.gz"
	fetch "$MIRROR/sha256sums" "$WORK/dl/sha256sums"

	( cd "$WORK/dl" && awk -v name="${IMAGE_NAME}.gz" '$2 == name || $2 == "*" name' sha256sums | sha256sum -c - ) \
		|| die "the image does not match the published sha256"

	if [ ! -s "$WORK/openwrt.img" ]; then
		gzip -dc "$WORK/dl/${IMAGE_NAME}.gz" > "$WORK/openwrt.img"
		qemu-img resize -f raw "$WORK/openwrt.img" +512M
	fi
}

# ------------------------------------------------------------------- accel-ppp

build_accel() {
	[ -x "$WORK/accel-ppp/build/accel-pppd/accel-pppd" ] && return 0

	log "building accel-ppp"
	mkdir -p "$WORK"
	[ -d "$WORK/accel-ppp/.git" ] || git clone -q --depth 1 --branch 1.14.0 \
		https://github.com/accel-ppp/accel-ppp.git "$WORK/accel-ppp"

	mkdir -p "$WORK/accel-ppp/build"
	( cd "$WORK/accel-ppp/build" && cmake -DBUILD_IPOE_DRIVER=FALSE \
		-DBUILD_VLAN_MON_DRIVER=FALSE -DRADIUS=FALSE -DSHAPER=FALSE \
		-DCMAKE_BUILD_TYPE=Release .. >/dev/null && make -j"$(nproc)" >/dev/null )

	[ -x "$WORK/accel-ppp/build/accel-pppd/accel-pppd" ] \
		|| die "accel-ppp did not build"
}

# -------------------------------------------------------------------- topology

make_bridges() {
	for br in "$LAN_BR" "$WAN_BR"; do
		guard_name "$br"
		ip link show "$br" >/dev/null 2>&1 && continue
		as_root ip link add name "$br" type bridge
		as_root ip link set "$br" up
	done

	log "bridges up: $LAN_BR, $WAN_BR"
}

make_vlans() {
	local made=0 vlan

	for i in $(seq 0 $((SESSIONS - 1))); do
		vlan=$((VLAN_FROM + i))
		guard_name "$WAN_BR.$vlan"
		ip link show "$WAN_BR.$vlan" >/dev/null 2>&1 && continue
		as_root ip link add link "$WAN_BR" name "$WAN_BR.$vlan" type vlan id "$vlan"
		as_root ip link set "$WAN_BR.$vlan" up
		made=$((made + 1))
	done

	log "carrier VLANs: $made created, $SESSIONS total"
}

make_taps() {
	local tap

	for pair in "bmr-tap0 $LAN_BR" "bmr-tap1 $WAN_BR"; do
		set -- $pair
		tap="$1"
		guard_name "$tap"
		ip link show "$tap" >/dev/null 2>&1 && continue
		as_root ip tuntap add dev "$tap" mode tap user "$(id -u -n)"
		as_root ip link set "$tap" master "$2"
		as_root ip link set "$tap" up
	done
}

client_bridge() {
	local group=$((($1 - 1) / 500 + 1))
	if [ "$group" -eq 1 ]; then printf '%s\n' "$LAN_BR"; else printf 'bmr-l%03d\n' "$group"; fi
}

make_client_bridges() {
	local group br first last i veth ns uplink downlink
	# Linux bridges have a finite port bitmap. Keep 500 clients per bridge and
	# one uplink per leaf; all clients still share the VM's isolated LAN.
	for group in $(seq 2 $(((CLIENTS + 499) / 500))); do
		br=$(printf 'bmr-l%03d' "$group")
		guard_name "$br"
		if ! ip link show "$br" >/dev/null 2>&1; then as_root ip link add "$br" type bridge; fi
		[ -d "/sys/class/net/$br/bridge" ] || die "$br is not a bridge"
		as_root ip link set "$br" up
		first=$(((group - 1) * 500 + 1))
		last=$((group * 500))
		[ "$last" -le "$CLIENTS" ] || last=$CLIENTS
		# Migrate an older flat topology BEFORE adding an uplink: its root
		# bridge may already have every port occupied after a failed expansion.
		for i in $(seq "$first" "$last"); do
			veth=$(printf 'bmr-v%03d' "$i")
			[ -e "/sys/class/net/$veth/ifindex" ] || continue
			ns=$(printf 'bmr-c%03d' "$i")
			[ -e "/var/run/netns/$ns" ] || die "$veth has no rig namespace"
			as_root ip link set "$veth" master "$br"
		done
		uplink=$(printf 'bmr-u%03da' "$group")
		downlink=$(printf 'bmr-u%03db' "$group")
		guard_name "$uplink"; guard_name "$downlink"
		if ! ip link show "$uplink" >/dev/null 2>&1; then
			as_root ip link add "$uplink" type veth peer name "$downlink"
		fi
		as_root ip link set "$uplink" master "$LAN_BR"
		as_root ip link set "$downlink" master "$br"
		as_root ip link set "$uplink" up
		as_root ip link set "$downlink" up
	done
}

make_clients() {
	local ns veth br made=0
	make_client_bridges

	for i in $(seq 1 "$CLIENTS"); do
		ns=$(printf 'bmr-c%03d' "$i")
		veth=$(printf 'bmr-v%03d' "$i")
		guard_name "$ns"
		guard_name "$veth"

		if [ ! -e "/var/run/netns/$ns" ]; then
			as_root ip netns add "$ns"
			made=$((made + 1))
		fi
		if ! ip link show "$veth" >/dev/null 2>&1; then
			as_root ip link add "$veth" type veth peer name eth0 netns "$ns"
		fi
		# Repair a partially created namespace too; its existence alone does
		# not prove the veth is attached or that eth0 was brought up.
		br=$(client_bridge "$i")
		as_root ip link set "$veth" master "$br"
		as_root ip link set "$veth" up
		as_root ip netns exec "$ns" ip link set lo up
		as_root ip netns exec "$ns" ip link set eth0 up

		# In batches, so five hundred DHCP DISCOVERs do not arrive in the same
		# millisecond - which is a test of dnsmasq's backlog rather than of
		# anything this release changed.
		if [ $((i % 50)) -eq 0 ]; then sleep 2; fi
	done

	log "client namespaces: $made created, $CLIENTS total"
}

dial_clients() {
	local ns pidfile
	mkdir -p "$WORK/clients"
	install -m 700 "$RIG_DIR/udhcpc-hook.sh" "$WORK/clients/udhcpc-hook.sh"

	log "asking $CLIENTS clients for a lease"

	for i in $(seq 1 "$CLIENTS"); do
		ns=$(printf 'bmr-c%03d' "$i")
		pidfile="$WORK/clients/$ns.pid"
		owned_pid "$pidfile" busybox "$pidfile" && continue
		as_root ip netns exec "$ns" env BM_RIG_CLIENT="$ns" \
			busybox udhcpc -i eth0 -b -t 1 -T 1 -p "$pidfile" \
			-s "$WORK/clients/udhcpc-hook.sh" -x "hostname:$(printf 'client%03d' "$i")" \
			< /dev/null > "$WORK/clients/$ns.log" 2>&1
		if [ $((i % 50)) -eq 0 ]; then sleep 2; fi
	done
}

# ------------------------------------------------------------------- accel-ppp

start_accel() {
	owned_pid "$WORK/accel-pppd.pid" accel-pppd "$WORK/accel-ppp.conf" && { log "accel-ppp is already running"; return; }
	as_root modprobe pppoe

	sed -e "s|@CHAP@|$WORK/chap-secrets|" -e "s|@WAN@|$WAN_BR|" \
		-e "s|@ACCEL@|$WORK/accel-ppp/build/accel-pppd|" -e "s|@WORK@|$WORK|" \
		"$RIG_DIR/accel-ppp.conf.tmpl" > "$WORK/accel-ppp.conf"

	printf 'rig\t*\trigpass\t*\n' > "$WORK/chap-secrets"
	chmod 600 "$WORK/chap-secrets"

	as_root "$WORK/accel-ppp/build/accel-pppd/accel-pppd" \
		-d -c "$WORK/accel-ppp.conf" -p "$WORK/accel-pppd.pid" \
		>> "$WORK/accel-pppd.log" 2>&1

	sleep 3
	owned_pid "$WORK/accel-pppd.pid" accel-pppd "$WORK/accel-ppp.conf" || die "accel-ppp did not start - see $WORK/accel-pppd.log"
	if timeout 5 "$WORK/accel-ppp/build/accel-cmd/accel-cmd" show ippool > "$WORK/ippool.txt"; then
		log "IP allocation inventory saved to $WORK/ippool.txt"
	else
		warn "PPPoE CLI did not answer; verify connected sessions before measuring"
	fi
	log "accel-ppp is listening on ${SESSIONS} VLANs of $WAN_BR"
}

# -------------------------------------------------------------------- the VM

make_keys() {
	[ -f "$SECRETS/id_rig" ] && return 0
	ssh-keygen -q -t ed25519 -N '' -C 'bm rig' -f "$SECRETS/id_rig"
	openssl rand -base64 18 > "$SECRETS/root-password"
	chmod 600 "$SECRETS/id_rig" "$SECRETS/root-password"
}

start_vm() {
	if [ -f "$WORK/qemu.pid" ] && kill -0 "$(cat "$WORK/qemu.pid")" 2>/dev/null; then
		owned_pid "$WORK/qemu.pid" qemu-system-x86_64 "file=$WORK/openwrt.img,if=virtio,format=raw" \
			|| die "the saved QEMU PID belongs to another process"
		log "the VM is already running"
		return
	fi

	log "starting the VM: ${VM_CPUS} vCPU, ${VM_MEM} MB"

	qemu-system-x86_64 -enable-kvm -cpu host -smp "$VM_CPUS" -m "$VM_MEM" \
		-drive file="$WORK/openwrt.img",if=virtio,format=raw \
		-netdev tap,id=lan,ifname=bmr-tap0,script=no,downscript=no \
		-device virtio-net-pci,netdev=lan \
		-netdev user,id=wan,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22,hostfwd=tcp:127.0.0.1:${HTTP_PORT}-:80 \
		-device virtio-net-pci,netdev=wan \
		-netdev tap,id=carrier,ifname=bmr-tap1,script=no,downscript=no \
		-device virtio-net-pci,netdev=carrier \
		-display none \
		-chardev "socket,id=rig-console,path=$WORK/console-control.sock,server=on,wait=off,logfile=$WORK/console.log,logappend=on" \
		-serial chardev:rig-console \
		-monitor "unix:$WORK/qemu.sock,server,nowait" \
		-pidfile "$WORK/qemu.pid" -daemonize

	sleep 20
}

pin_vm_host_key() {
	# First-use trust is restricted to the QEMU image this rig owns. A saved
	# pin is never refreshed from the network, even after a failed connection.
	[ -s "$SECRETS/known_hosts" ] && return
	owned_pid "$WORK/qemu.pid" qemu-system-x86_64 "file=$WORK/openwrt.img,if=virtio,format=raw" \
		|| die "cannot pin a host key without the owned QEMU process"
	local key_scan attempt
	key_scan=$(mktemp "$SECRETS/known-hosts.XXXXXX")
	chmod 600 "$key_scan"
	for attempt in $(seq 1 20); do
		ssh-keyscan -T 2 -p "$SSH_PORT" 127.0.0.1 > "$key_scan" 2>/dev/null || :
		[ -s "$key_scan" ] && break
		sleep 1
	done
	if [ ! -s "$key_scan" ]; then
		rm -f "$key_scan"
		die "the owned VM has not published a host key"
	fi
	# Hard-link creation refuses an existing path, preserving a concurrent pin.
	if ! ln "$key_scan" "$SECRETS/known_hosts"; then
		rm -f "$key_scan"
		die "known_hosts already exists; inspect it instead of replacing it"
	fi
	rm -f "$key_scan"
}

# ------------------------------------------------------------------- the parts

case "$CLIENTS" in ''|*[!0-9]*) die "RIG_CLIENTS must be an integer" ;; esac
[ "$CLIENTS" -ge 1 ] && [ "$CLIENTS" -le 5000 ] || die "RIG_CLIENTS must be 1..5000"
case "$SESSIONS" in ''|*[!0-9]*) die "RIG_SESSIONS must be an integer" ;; esac
[ "$SESSIONS" -ge 1 ] && [ $((VLAN_FROM + SESSIONS - 1)) -le 4094 ] || die "RIG_SESSIONS exceeds one carrier's VLAN capacity"
[ $((CLIENTS_ONLY + SESSIONS_ONLY)) -le 1 ] || die "choose either --clients-only or --sessions-only"
if [ "$RESUME_ONLY" -eq 1 ]; then
	[ "$#" -eq 1 ] || die "--resume-vm cannot be combined with other options"
	for cached in "$WORK/openwrt.img" "$WORK/.image-seeded" "$SECRETS/id_rig" "$SECRETS/known_hosts"; do
		[ -f "$cached" ] || die "cannot resume: missing $cached"
	done
	make_bridges
	make_taps
	start_vm
	# Preserve the image, installed packages, configuration and pinned host key.
	# Boot readiness at scale may take longer; the serial socket is independent.
	ssh -T -p "$SSH_PORT" -i "$SECRETS/id_rig" -o IdentitiesOnly=yes -o BatchMode=yes \
		-o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$SECRETS/known_hosts" \
		-o ConnectTimeout=8 root@127.0.0.1 true \
		|| die "VM started but SSH is not ready; inspect $WORK/console.log and the serial socket"
	log "resumed existing VM at 127.0.0.1:$SSH_PORT; packages and workload readiness were not changed or verified"
	exit 0
fi
if [ "$SESSIONS_ONLY" -eq 1 ]; then
	vm_up || die "the isolated VM must already be running"
	ssh_vm 'ubus call system board' | python3 -c 'import json,sys; b=json.load(sys.stdin); sys.exit(0 if b.get("release",{}).get("target")=="x86/64" and "QEMU" in b.get("model","") else 1)' || die "not the isolated QEMU VM"
	ip link show "$WAN_BR" >/dev/null || die "the isolated WAN bridge is missing"
	[ -x "$WORK/accel-ppp/build/accel-pppd/accel-pppd" ] || die "the cached PPPoE server is missing"
	if [ -s "$WORK/accel-pppd.pid" ] && kill -0 "$(cat "$WORK/accel-pppd.pid")" 2>/dev/null; then
		owned_pid "$WORK/accel-pppd.pid" accel-pppd "$WORK/accel-ppp.conf" || die "the saved PPPoE PID belongs to another process"
	fi
	make_vlans
	# accel-ppp 1.14's reload only calls load_config(), not load_interfaces().
	# Re-enumerate the regex by restarting our server. Existing test sessions
	# disconnect here; this path is restricted to VM maintenance above.
	if owned_pid "$WORK/accel-pppd.pid" accel-pppd "$WORK/accel-ppp.conf"; then
		log "restarting the owned PPPoE server to discover new carrier VLANs"
		accel_pid=$(cat "$WORK/accel-pppd.pid")
		as_root kill -TERM "$accel_pid"
		for attempt in $(seq 1 20); do
			kill -0 "$accel_pid" 2>/dev/null || break
			sleep 1
		done
		kill -0 "$accel_pid" 2>/dev/null && die "the old PPPoE server has not exited; no second server was started"
	fi
	start_accel
	exit 0
fi
if [ "$CLIENTS_ONLY" -eq 1 ]; then
	vm_up || die "the isolated VM must already be running"
	ssh_vm 'ubus call system board' | python3 -c 'import json,sys; b=json.load(sys.stdin); sys.exit(0 if b.get("release",{}).get("target")=="x86/64" and "QEMU" in b.get("model","") else 1)' || die "not the isolated QEMU VM"
	ip link show "$LAN_BR" >/dev/null || die "the isolated LAN bridge is missing"
	make_clients
	dial_clients
	exit 0
fi

install_packages
fetch_image
make_keys
# Before the VM starts: a fresh image has no root password and no key, and the
# only way in without one is to write into its filesystem while it is stopped.
"$RIG_DIR/vm-firstboot.sh"
make_bridges
make_taps
[ "$WANT_SESSIONS" -eq 1 ] && { make_vlans; build_accel; }
start_vm

log "waiting for the VM to answer on 127.0.0.1:${SSH_PORT}"
pin_vm_host_key
wait_for_vm 240 || die "the VM never answered on ssh - see $WORK/console.log"

if [ "$(id -u)" = 0 ] && [ -n "${RIG_BUILD_USER:-}" ]; then
	chown "$RIG_BUILD_USER" "$SECRETS" "$SECRETS/id_rig" "$SECRETS/known_hosts"
fi

log "the VM answers. Installing the packages."
"$RIG_DIR/build-packages.sh" --install-vm

[ "$WANT_SESSIONS" -eq 1 ] && start_accel
[ "$WANT_CLIENTS" -eq 1 ] && { make_clients; dial_clients; }

cat <<EOF

  The rig is up.

    LuCI      http://localhost:${HTTP_PORT}      password file: $SECRETS/root-password
    ssh       127.0.0.1 port ${SSH_PORT}, key $(wslpath -w "$SECRETS/id_rig" 2>/dev/null || echo "$SECRETS/id_rig")
    console   $WORK/console.log

  rig/verify.sh runs the matrix. rig/down.sh takes it all down and proves the
  machine is as it was found.

EOF
