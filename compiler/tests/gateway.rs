use std::net::Ipv4Addr;
use xeo_compiler::gateway::{GatewayPolicy, Protocol, MAX_POLICY_BYTES, MAX_RULES};
const GOOD: &str = include_str!("../../examples/gateway_ipv4/policy.xgw");
fn prefix() -> String {
    GOOD.lines().take(6).collect::<Vec<_>>().join("\n") + "\n"
}
#[test]
fn exact_closed_gateway_policy_and_canonical_sorted_rules() {
    let p = GatewayPolicy::parse(GOOD).unwrap();
    assert_eq!(p.ingress(), "lan0");
    assert_eq!(p.egress(), "wan0");
    assert_eq!(p.lan().to_string(), "10.20.0.0/24");
    assert_eq!(p.conntrack_max(), 4096);
    assert_eq!(p.rules().len(), 2);
    assert_eq!(p.rules()[0].protocol(), Protocol::Tcp);
    assert_eq!(p.rules()[1].protocol(), Protocol::Udp);
    assert_eq!(p.canonical(), GOOD);
    let rev = prefix() + "allow udp 192.0.2.53/32 53-53\nallow tcp 198.51.100.0/24 443-443\n";
    let r = GatewayPolicy::parse(&rev).unwrap();
    assert_eq!(r, p);
    assert_eq!(r.canonical(), GOOD);
    assert_eq!(r.nft_rules(), p.nft_rules());
    let max = prefix()
        + &(0..MAX_RULES)
            .map(|i| format!("allow tcp 198.51.100.{i}/32 1-65535\n"))
            .collect::<String>();
    assert_eq!(GatewayPolicy::parse(&max).unwrap().rules().len(), MAX_RULES);
    assert!(GatewayPolicy::parse(&(max + "allow udp 203.0.113.5/32 53-53\n")).is_err());
    for (lo, hi) in [(1, 1), (1, 65535), (65535, 65535)] {
        let s = prefix() + &format!("allow udp 203.0.113.7/32 {lo}-{hi}\n");
        let r = GatewayPolicy::parse(&s).unwrap().rules()[0].ports();
        assert_eq!((r.first(), r.last()), (lo, hi));
    }
}
#[test]
fn strict_gateway_policy_rejects_unknown_ambiguous_or_injection_inputs() {
    for s in [
        GOOD.replace("xeo-gateway-v1", "xeo-gateway-v2"),
        GOOD.replace("ingress lan0", "ingress lo"),
        GOOD.replace("ingress lan0", "ingress Lan0"),
        GOOD.replace("ingress lan0", "ingress lan0;flush"),
        GOOD.replace("ingress lan0", "ingress lan0\""),
        GOOD.replace("ingress lan0", "ingress lan0*"),
        GOOD.replace("ingress lan0", "ingress a123456789012345"),
        GOOD.replace("ingress lan0", "ingress 0lan"),
        GOOD.replace("egress wan0", "egress lan0"),
        GOOD.replace("egress wan0", "egress wan0\n"),
        GOOD.replace("egress wan0", "egress wan0\nnonexistent directive"),
        GOOD.replace("egress wan0", "egress wan0\ningress lan1"),
        GOOD.replace("lan 10.20.0.0/24", "lan 10.20.0.1/24"),
        GOOD.replace("lan 10.20.0.0/24", "lan 10.20.00.0/24"),
        GOOD.replace("lan 10.20.0.0/24", "lan 10.0.0.0/8"),
        GOOD.replace("lan 10.20.0.0/24", "lan 10.20.0.0/15"),
        GOOD.replace("lan 10.20.0.0/24", "lan 10.20.0.0/31"),
        GOOD.replace("lan 10.20.0.0/24", "lan 192.0.2.0/24"),
        GOOD.replace("nat masquerade", "nat snat"),
        GOOD.replace("nat masquerade", "nat dnat"),
        GOOD.replace("conntrack-max 4096", "conntrack-max 63"),
        GOOD.replace("conntrack-max 4096", "conntrack-max 65537"),
        GOOD.replace("conntrack-max 4096", "conntrack-max 04096"),
        GOOD.replace("allow tcp", "allow icmp"),
        GOOD.replace("allow tcp", "allow TCP"),
        GOOD.replace("198.51.100.0/24", "198.51.100.1/24"),
        GOOD.replace("198.51.100.0/24", "198.51.100.000/24"),
        GOOD.replace("198.51.100.0/24", "198.51.100.0/024"),
        GOOD.replace("198.51.100.0/24", "0.0.0.0/0"),
        GOOD.replace("198.51.100.0/24", "0.0.0.0/8"),
        GOOD.replace("198.51.100.0/24", "127.0.0.1/32"),
        GOOD.replace("198.51.100.0/24", "169.254.0.0/16"),
        GOOD.replace("198.51.100.0/24", "224.0.0.0/4"),
        GOOD.replace("198.51.100.0/24", "240.0.0.0/4"),
        GOOD.replace("198.51.100.0/24", "255.255.255.255/32"),
        GOOD.replace("198.51.100.0/24", "128.0.0.0/1"),
        GOOD.replace("198.51.100.0/24", "10.20.0.0/24"),
        GOOD.replace("198.51.100.0/24", "10.20.0.0/16"),
        GOOD.replace("198.51.100.0/24", "::1/128"),
        GOOD.replace("198.51.100.0/24", "example.org/24"),
        GOOD.replace("443-443", "0-443"),
        GOOD.replace("443-443", "444-443"),
        GOOD.replace("443-443", "443"),
        GOOD.replace("443-443", "443-65536"),
        GOOD.replace("443-443", "0443-443"),
        GOOD.replace("443-443", "443-443;flush ruleset"),
        GOOD.replace("443-443", "443-443 # note"),
        GOOD.replace(" ", "\t"),
        GOOD.replace("\n", "\r\n"),
        GOOD.trim_end_matches('\n').into(),
        format!("{GOOD}\n"),
        format!("{GOOD}allow tcp 198.51.100.128/25 443-444\n"),
        format!("{GOOD}allow tcp 198.51.100.0/24 443-443\n"),
        format!("{GOOD}allow udp 192.0.2.53/32 1-65535\n"),
        format!("{GOOD}{}", "a".repeat(MAX_POLICY_BYTES)),
        prefix(),
    ] {
        assert!(GatewayPolicy::parse(&s).is_err(), "accepted {s:?}");
    }
    // Different protocols or disjoint address/port intervals are not ambiguous.
    let rules=prefix()+"allow tcp 198.51.100.0/24 80-80\nallow udp 198.51.100.0/24 80-80\nallow tcp 198.51.100.128/25 81-81\nallow tcp 198.51.101.0/24 80-80\n";
    assert_eq!(GatewayPolicy::parse(&rules).unwrap().rules().len(), 4);
}
#[test]
fn cidr_and_port_intervals_match_independent_integer_oracle() {
    let mut seed = 0x85d7_a933u32;
    for prefix_len in 1..=32 {
        // Use only documentation egress subnet to avoid prohibited overlap
        // while testing width arithmetic over all allowed sub-prefixes.
        // Broad prefixes below /24 use RFC1918 LAN containment only via
        // LAN fields, the explicit negative blocks are tested separately.
        if prefix_len < 24 {
            continue;
        }
        let mask = u32::MAX << (32 - prefix_len);
        for _ in 0..32 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let ip = u32::from(Ipv4Addr::new(198, 51, 100, (seed & 255) as u8)) & mask;
            let cidr = format!("{}/{}", Ipv4Addr::from(ip), prefix_len);
            let policy =
                GatewayPolicy::parse(&(prefix() + &format!("allow tcp {cidr} 100-200\n"))).unwrap();
            let rule = policy.rules()[0];
            let d = rule.destination();
            let count = 1u64 << (32 - prefix_len);
            let lo = u64::from(ip);
            let hi = lo + count - 1;
            assert_eq!(u64::from(u32::from(d.first())), lo);
            assert_eq!(u64::from(u32::from(d.last())), hi);
            for x in [lo.saturating_sub(1), lo, lo + count / 2, hi, hi + 1] {
                assert_eq!(d.contains(Ipv4Addr::from(x as u32)), lo <= x && x <= hi);
            }
            for port in [0, 99, 100, 101, 199, 200, 201, 65535] {
                assert_eq!(rule.ports().contains(port), (100..=200).contains(&port));
            }
        }
    }
}
#[test]
fn nft_artifact_has_only_exact_scoped_directional_rules() {
    let p = GatewayPolicy::parse(GOOD).unwrap();
    let nft = p.nft_rules();
    assert!(nft
        .contains("create table inet xeo_gateway_filter_v1\ncreate table ip xeo_gateway_nat_v1\n"));
    assert!(nft.contains("forward { type filter hook forward priority filter; policy drop; }"));
    for d in [
        "meta nfproto ipv6 drop",
        "ct state { invalid, untracked } drop",
        "ct status dnat drop",
        "iifname \"lan0\" ip saddr != 10.20.0.0/24 drop",
        "iifname \"lan0\" ip saddr 10.20.0.0 drop",
        "iifname \"lan0\" ip saddr 10.20.0.255 drop",
        "iifname \"wan0\" ip saddr 10.20.0.0/24 drop",
        "oifname \"lan0\" ip daddr 10.20.0.0 drop",
        "oifname \"lan0\" ip daddr 10.20.0.255 drop",
    ] {
        assert!(nft.contains(d), "{d}");
    }
    let filter = "add rule inet xeo_gateway_filter_v1 forward";
    let nat = "add rule ip xeo_gateway_nat_v1 postrouting";
    let mut expected = Vec::new();
    // Independently derive literal expected packet and conntrack restrictions,
    // not just a count or a search for 'accept'.
    for (p, d, port, syn) in [
        (
            "tcp",
            "198.51.100.0/24",
            "443",
            " tcp flags syn / syn,ack,fin,rst",
        ),
        ("udp", "192.0.2.53/32", "53", ""),
    ] {
        let tuple=format!("ct original ip saddr 10.20.0.0/24 ct original ip daddr {d} ct original protocol {p} ct original proto-dst {port}");
        let orig=format!("iifname \"lan0\" oifname \"wan0\" ip saddr 10.20.0.0/24 ip daddr {d} {p} dport {port} ct direction original {tuple}");
        let reply=format!("iifname \"wan0\" oifname \"lan0\" ip saddr {d} ip daddr 10.20.0.0/24 {p} sport {port} ct direction reply {tuple}");
        expected.extend([
            format!("{filter} {orig} ct state new{syn} accept"),
            format!("{filter} {orig} ct state established ct status snat accept"),
            format!("{filter} {reply} ct state established ct status snat accept"),
            format!("{nat} {orig} ct state new{syn} masquerade"),
        ]);
    }
    let accepted: Vec<_> = nft
        .lines()
        .filter(|l| l.ends_with(" accept") || l.ends_with(" masquerade"))
        .collect();
    assert_eq!(accepted, expected);
    assert!(!nft.lines().any(|l| l.starts_with("flush")
        || l.starts_with("delete")
        || l.starts_with("include")
        || l.contains("ct state related")));
}
