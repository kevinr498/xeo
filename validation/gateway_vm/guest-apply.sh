#!/bin/sh
# Runs only inside the separately booted QEMU guest's isolated gateway.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[ -f /xeo-disposable-gateway-vm ]
grep -qw 'xeo_gateway_disposable=1' /proc/cmdline
[ "$(cat /proc/sys/kernel/random/boot_id)" != "$(cat /xeo-runner-boot-id)" ]
exec 7</proc/self/ns/net
[ "$(readlink /proc/self/fd/7)" != "$(readlink /proc/self/fd/8)" ]
umask 077
# Namespace-bound exclusive lease marker, guest-private filesystem.
printf 'xeo-gateway-lease-v1\nnamespace %s\n' "$(stat -Lc '%d:%i' /proc/self/ns/net)" > /run/xeo-gateway-lease
chmod 600 /run/xeo-gateway-lease
exec 9<>/run/xeo-gateway-lease
ingress=$(/usr/sbin/ip -o link show dev lan0 | cut -d: -f1)
egress=$(/usr/sbin/ip -o link show dev wan0 | cut -d: -f1)
approved=3e4040069281b8f76848ae07cb2946674932f47c7ae5374c172968509e79b464
provision=/usr/bin/xeo-gateway-provision
# Independently observe actual before/after complete state. Serial blocks
# are retained and compared by host Python, not trusted from candidate.
emit() {
    key=$1; shift
    echo "XEO_VM_BEGIN $key"
    if "$@"; then emit_code=0; else emit_code=$?; fi
    echo
    echo "XEO_VM_END $key"
    return "$emit_code"
}
snapshot() {
    tag=$1
    snapshot_code=0
    emit "$tag.links" /usr/sbin/ip -j link show || snapshot_code=1
    emit "$tag.addr4" /usr/sbin/ip -j -4 addr show || snapshot_code=1
    emit "$tag.addr6" /usr/sbin/ip -j -6 addr show || snapshot_code=1
    emit "$tag.route4" /usr/sbin/ip -j -4 route show table all || snapshot_code=1
    emit "$tag.route6" /usr/sbin/ip -j -6 route show table all || snapshot_code=1
    emit "$tag.rule4" /usr/sbin/ip -j -4 rule show || snapshot_code=1
    emit "$tag.rule6" /usr/sbin/ip -j -6 rule show || snapshot_code=1
    emit "$tag.nft" /usr/sbin/nft -j list ruleset || snapshot_code=1
    settings=""
    for control in /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv6/conf/all/forwarding \
        /proc/sys/net/netfilter/nf_conntrack_count /proc/sys/net/netfilter/nf_conntrack_tcp_loose \
        /proc/sys/net/netfilter/nf_conntrack_max /proc/sys/net/netfilter/nf_conntrack_buckets \
        /proc/sys/net/netfilter/nf_conntrack_expect_max; do
        if value=$(cat "$control"); then settings="$settings $value"; else snapshot_code=1; fi
    done
    echo "XEO_VM_SETTINGS $tag$settings"
    return "$snapshot_code"
}
apply() {
    "$provision" apply-inactive --policy /approved/policy.xgw --plan /approved/plan \
        --approve-sha256 "$approved" --namespace-fd 7 --outer-netns-fd 8 \
        --lan-address 10.20.0.1/24 --wan-address 198.51.100.1/24 \
        --wan-next-hop 198.51.100.10 --ingress-index "$ingress" --egress-index "$egress" --lease-fd 9
}
snapshot before
if apply >/run/apply-receipt.json 2>/run/apply.stderr; then
    emit apply /bin/busybox cat /run/apply-receipt.json
else
    code=$?
    echo "XEO_VM_APPLY_FAILURE_EXIT $code"
    emit apply /bin/busybox cat /run/apply-receipt.json
    emit apply.stderr /bin/busybox cat /run/apply.stderr
    # Read-only diagnostic snapshot after the failed actual attempt.
    # Never retry, activate or delete any possibly installed tables.
    snapshot failed || echo "XEO_VM_FAILED_SNAPSHOT_INCOMPLETE"
    exit "$code"
fi
snapshot installed
"$provision" verify-rules --policy /approved/policy.xgw --plan /approved/plan \
    --approve-sha256 "$approved" --namespace-fd 7 --outer-netns-fd 8 >/run/verify-receipt.json
emit verify /bin/busybox cat /run/verify-receipt.json
# Repeated actual apply must refuse before mutation; independently verify
# same exact installed rules/state afterward. No activation path.
if apply >/run/duplicate.stdout 2>/run/duplicate.stderr; then
    echo "XEO_VM_DUPLICATE_UNEXPECTED_SUCCESS"
    exit 126
else
    code=$?
    echo "XEO_VM_DUPLICATE_EXIT $code"
fi
emit duplicate.stdout /bin/busybox cat /run/duplicate.stdout
emit duplicate.stderr /bin/busybox cat /run/duplicate.stderr
snapshot duplicate
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 0 ]
[ "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" = 0 ]
