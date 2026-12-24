#!/bin/sh
# This is guest init only, not a host executable or deploy tool.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[ "$$" = 1 ] || exit 125
[ -f /xeo-disposable-gateway-vm ] || exit 125
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs none /dev
/bin/busybox mount -t tmpfs tmpfs /run
/bin/busybox mkdir -p /run/netns
# Every sysctl below is guarded by actual independently booted guest.
grep -qw 'xeo_gateway_disposable=1' /proc/cmdline
[ "$(cat /proc/sys/kernel/random/boot_id)" != "$(cat /xeo-runner-boot-id)" ]
[ "$(uname -r)" = "$(cat /xeo-expected-kernel)" ]
[ "$(ls /sys/class/net)" = lo ]
echo "XEO_VM_BOOT $(cat /proc/sys/kernel/random/boot_id) $(uname -r) $$ lo marker-verified"
fail() {
    status=$?
    echo "XEO_VM_FAILURE stage=${stage:-boot} status=$status"
    # Guest PID1 fallback if the separate synthetic traffic process failed
    # before its own finally. Only a previously verified pinned G identity
    # may be touched; zero-only known forwarding paths, exact readback.
    if [ -n "${gateway_token:-}" ] && [ -n "${outer_token:-}" ] &&
       [ "$gateway_token" != "$outer_token" ] && [ -e /run/netns/gateway ]; then
        if /usr/bin/nsenter --net=/run/netns/gateway -- /bin/sh -c '
            [ "$(readlink /proc/self/ns/net)" = "$1" ] || exit 125
            for path in /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv6/conf/all/forwarding; do
                [ "$(cat "$path")" = 0 ] || printf "0\n" > "$path" || exit 1
                [ "$(cat "$path")" = 0 ] || exit 1
            done' sh "$gateway_token"; then
            echo "XEO_VM_EMERGENCY_SHUTDOWN confirmed"
        else
            echo "XEO_VM_EMERGENCY_SHUTDOWN unconfirmed"
        fi
    fi
    sync
    /bin/busybox poweroff -f
    exit "$status"
}
trap fail EXIT
stage=guest-standard-input
# A minimal devtmpfs does not create the user-space /dev/stdin alias
# libnftables uses for -f -. Only the already independently booted guest
# is permitted to create this standard non-device symlink. Never overwrite.
[ -L /proc/self/fd/0 ]
if [ -e /dev/stdin ] || [ -L /dev/stdin ]; then
    [ -L /dev/stdin ]
    [ "$(readlink /dev/stdin)" = /proc/self/fd/0 ]
else
    /bin/busybox ln -s /proc/self/fd/0 /dev/stdin
fi
[ "$(readlink /dev/stdin)" = /proc/self/fd/0 ]
[ "$(printf 'xeo-guest-stdin-v1\n' | /bin/busybox cat /dev/stdin)" = xeo-guest-stdin-v1 ]
stage=guest-modules
# These are guest modules from the same verified official kernel package.
for mod in veth nf_tables nf_conntrack nf_nat nft_ct nft_masq nft_chain_nat nf_conntrack_netlink af_packet; do
    /usr/sbin/modprobe "$mod"
done
stage=guest-global-ceiling
base=/proc/sys/net/netfilter
[ -r "$base/nf_conntrack_max" ] && [ -r "$base/nf_conntrack_count" ]
[ "$(cat "$base/nf_conntrack_count")" = 0 ]
echo "XEO_VM_GUEST_GLOBAL_BEFORE $(cat "$base/nf_conntrack_max") $(cat "$base/nf_conntrack_buckets") $(cat "$base/nf_conntrack_expect_max")"
# THIS IS A TEST-ONLY GLOBAL WRITE INSIDE THE INDEPENDENT QEMU GUEST KERNEL.
# No actual host kernel or namespace shares this procfs.
printf '4096\n' > "$base/nf_conntrack_max"
[ "$(cat "$base/nf_conntrack_max")" = 4096 ]
echo "XEO_VM_GUEST_GLOBAL_CONFIGURED $(cat "$base/nf_conntrack_max") $(cat "$base/nf_conntrack_buckets") $(cat "$base/nf_conntrack_expect_max")"
stage=guest-fresh-namespace
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 0 ]
[ "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" = 0 ]
/usr/sbin/ip netns add gateway
/usr/sbin/ip netns add lan
/usr/sbin/ip netns add wan
# Retain the independently booted guest outer namespace identity.
exec 8</proc/self/ns/net
enter() { /usr/bin/nsenter --net=/run/netns/gateway -- "$@"; }
outer_token=$(readlink /proc/self/ns/net)
gateway_token=$(enter /bin/busybox readlink /proc/self/ns/net)
[ "$gateway_token" != "$outer_token" ]
[ "$(enter /usr/sbin/ip -o link show | wc -l)" = 1 ]
echo "XEO_VM_NETNS $outer_token $gateway_token"
[ "$(enter /bin/busybox cat /proc/sys/net/ipv4/ip_forward)" = 0 ]
[ "$(enter /bin/busybox cat /proc/sys/net/ipv6/conf/all/forwarding)" = 0 ]
for dev in lan0 wan0; do
    if [ "$dev" = lan0 ]; then peer=lan-peer; endpoint=lan
    else peer=wan-peer; endpoint=wan; fi
    /usr/sbin/ip link add "$peer" type veth peer name "$dev"
    /usr/sbin/ip link set "$dev" netns gateway
    /usr/sbin/ip link set "$peer" netns "$endpoint"
    # No IPv6 traffic on the two synthetic links.
    /usr/bin/nsenter --net="/run/netns/$endpoint" -- /bin/sh -c 'printf "1\n" > "/proc/sys/net/ipv6/conf/$1/disable_ipv6"' sh "$peer"
    enter /bin/sh -c 'printf "1\n" > "/proc/sys/net/ipv6/conf/$1/disable_ipv6"' sh "$dev"
    if [ "$dev" = lan0 ]; then addr=10.20.0.1/24; else addr=198.51.100.1/24; fi
    enter /usr/sbin/ip addr add "$addr" brd + dev "$dev"
    enter /usr/sbin/ip link set "$dev" up
    /usr/bin/nsenter --net="/run/netns/$endpoint" -- /usr/sbin/ip link set "$peer" up
done
# Only the isolated guest LAN/WAN peers get the fixed synthetic addresses.
lan() { /usr/bin/nsenter --net=/run/netns/lan -- "$@"; }
wan() { /usr/bin/nsenter --net=/run/netns/wan -- "$@"; }
[ "$(lan /bin/busybox readlink /proc/self/ns/net)" != "$outer_token" ]
[ "$(wan /bin/busybox readlink /proc/self/ns/net)" != "$outer_token" ]
lan /usr/sbin/ip link set lo up
wan /usr/sbin/ip link set lo up
lan /usr/sbin/ip addr add 10.20.0.2/24 brd + dev lan-peer
lan /usr/sbin/ip addr add 10.99.0.2/32 dev lan-peer
wan /usr/sbin/ip addr add 198.51.100.10/24 brd + dev wan-peer
wan /usr/sbin/ip addr add 192.0.2.53/32 dev wan-peer
wan /usr/sbin/ip addr add 203.0.113.10/32 dev wan-peer
wan /usr/sbin/ip addr add 10.20.0.99/32 dev wan-peer
lan /usr/sbin/ip route add default via 10.20.0.1 dev lan-peer
wan /usr/sbin/ip route add 10.20.0.0/24 via 198.51.100.1 dev wan-peer
enter /usr/sbin/ip link set lo up
enter /usr/sbin/ip route add default via 198.51.100.10 dev wan0
enter /bin/sh -c 'printf "0\n" > /proc/sys/net/netfilter/nf_conntrack_tcp_loose'
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 0 ]
[ "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" = 0 ]
stage=guest-inactive-apply
enter /bin/sh /guest-apply.sh
stage=guest-fixture-only-traffic
# Separate synthetic guest fixture, not a production activation command.
# No guest traffic was sent before the actual native inactive transaction.
if /usr/bin/python3 -B /fixture/guest-traffic.py >/run/guest-traffic.json; then
    echo "XEO_VM_BEGIN traffic"
    /bin/busybox cat /run/guest-traffic.json
    echo
    echo "XEO_VM_END traffic"
else
    result=$?
    echo "XEO_VM_BEGIN traffic.failure"
    /bin/busybox cat /run/guest-traffic.json
    echo
    echo "XEO_VM_END traffic.failure"
    exit "$result"
fi
stage=guest-final-readback
[ "$(enter /bin/busybox cat /proc/sys/net/ipv4/ip_forward)" = 0 ]
[ "$(enter /bin/busybox cat /proc/sys/net/ipv6/conf/all/forwarding)" = 0 ]
[ "$(cat "$base/nf_conntrack_max")" = 4096 ]
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 0 ]
[ "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" = 0 ]
echo "XEO_VM_GUEST_GLOBAL_AFTER $(cat "$base/nf_conntrack_max") $(cat "$base/nf_conntrack_buckets") $(cat "$base/nf_conntrack_expect_max")"
echo "XEO_VM_DONE"
trap - EXIT
sync
/bin/busybox poweroff -f
