#!/bin/sh
# BusyBox DHCP hook for a rig client namespace only. Never configure the host.
set -eu
case "${BM_RIG_CLIENT:-}" in bmr-c[0-9]*) ;; *) exit 1 ;; esac
[ "${interface:-}" = eth0 ] || exit 1
ip netns identify "$$" | grep -Fxq "$BM_RIG_CLIENT" || exit 1
case "${1:-}" in
    deconfig) ip -4 addr flush dev eth0 ;;
    bound|renew)
        [ -n "${ip:-}" ] && [ -n "${subnet:-}" ] || exit 1
        ip -4 addr replace "$ip/$subnet" dev eth0
        for gateway in ${router:-}; do
            ip -4 route replace default via "$gateway" dev eth0
            break
        done
        ;;
esac
