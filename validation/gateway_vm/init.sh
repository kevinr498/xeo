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
for mod in veth nf_tables nf_conntrack nf_nat nft_ct nft_masq nft_chain_nat; do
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
    peer="${dev}-peer"
    /usr/sbin/ip link add "$peer" type veth peer name "$dev"
    /usr/sbin/ip link set "$dev" netns gateway
    # No IPv6 traffic on the two synthetic links.
    printf '1\n' > "/proc/sys/net/ipv6/conf/$peer/disable_ipv6"
    enter /bin/sh -c 'printf "1\n" > "/proc/sys/net/ipv6/conf/$1/disable_ipv6"' sh "$dev"
    if [ "$dev" = lan0 ]; then addr=10.20.0.1/24; else addr=198.51.100.1/24; fi
    enter /usr/sbin/ip addr add "$addr" brd + dev "$dev"
    enter /usr/sbin/ip link set "$dev" up
    /usr/sbin/ip link set "$peer" up
done
enter /usr/sbin/ip link set lo up
enter /usr/sbin/ip route add default via 198.51.100.10 dev wan0
enter /bin/sh -c 'printf "0\n" > /proc/sys/net/netfilter/nf_conntrack_tcp_loose'
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 0 ]
[ "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" = 0 ]
stage=guest-inactive-apply
enter /bin/sh /guest-apply.sh
stage=guest-final-readback
[ "$(cat "$base/nf_conntrack_max")" = 4096 ]
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 0 ]
[ "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" = 0 ]
echo "XEO_VM_GUEST_GLOBAL_AFTER $(cat "$base/nf_conntrack_max") $(cat "$base/nf_conntrack_buckets") $(cat "$base/nf_conntrack_expect_max")"
echo "XEO_VM_DONE"
trap - EXIT
sync
/bin/busybox poweroff -f
