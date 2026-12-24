//! Sealed, deterministic offline IPv4 masquerade policy. No I/O, no netlink,
//! and no ability to accept raw nft syntax or execute the generated plan.
use std::{fmt, net::Ipv4Addr};

pub const MAX_POLICY_BYTES: usize = 4096;
pub const MAX_RULES: usize = 16;

fn err(message: &'static str) -> String {
    format!("error[GW-001]: {message}")
}
fn number(s: &str, min: u32, max: u32) -> Result<u32, String> {
    if s.is_empty()
        || s.len() > 10
        || !s.bytes().all(|b| b.is_ascii_digit())
        || s.len() > 1 && s.starts_with('0')
    {
        return Err(err("expected canonical decimal integer"));
    }
    s.parse::<u32>()
        .ok()
        .filter(|n| (min..=max).contains(n))
        .ok_or_else(|| err("number outside supported range"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cidr {
    address: u32,
    prefix: u8,
}
impl Cidr {
    fn parse(s: &str) -> Result<Self, String> {
        let (ip, prefix) = s
            .split_once('/')
            .ok_or_else(|| err("expected canonical IPv4 CIDR"))?;
        let prefix = number(prefix, 1, 32)? as u8;
        let mut address = 0u32;
        let mut octets = ip.split('.');
        for _ in 0..4 {
            address = (address << 8)
                | number(
                    octets
                        .next()
                        .ok_or_else(|| err("IPv4 address requires four octets"))?,
                    0,
                    255,
                )?;
        }
        if octets.next().is_some() {
            return Err(err("IPv4 address requires four octets"));
        }
        let cidr = Self { address, prefix };
        if address & !cidr.mask() != 0 {
            return Err(err("CIDR host bits must be zero"));
        }
        Ok(cidr)
    }
    fn mask(self) -> u32 {
        u32::MAX << (32 - self.prefix)
    }
    pub fn first(self) -> Ipv4Addr {
        self.address.into()
    }
    pub fn last(self) -> Ipv4Addr {
        (self.address | !self.mask()).into()
    }
    pub fn prefix(self) -> u8 {
        self.prefix
    }
    pub fn contains(self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == self.address
    }
    pub fn overlaps(self, other: Self) -> bool {
        self.contains(other.first()) || other.contains(self.first())
    }
    fn within(self, other: Self) -> bool {
        self.prefix >= other.prefix && other.contains(self.first())
    }
}
impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.first(), self.prefix)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protocol {
    Tcp,
    Udp,
}
impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        })
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PortRange {
    first: u16,
    last: u16,
}
impl PortRange {
    fn parse(s: &str) -> Result<Self, String> {
        let (a, b) = s
            .split_once('-')
            .ok_or_else(|| err("port range requires FIRST-LAST"))?;
        let first = number(a, 1, 65535)? as u16;
        let last = number(b, 1, 65535)? as u16;
        if first > last {
            return Err(err("reversed port range"));
        }
        Ok(Self { first, last })
    }
    pub fn first(self) -> u16 {
        self.first
    }
    pub fn last(self) -> u16 {
        self.last
    }
    pub fn contains(self, p: u16) -> bool {
        (self.first..=self.last).contains(&p)
    }
    fn overlaps(self, b: Self) -> bool {
        self.first <= b.last && b.first <= self.last
    }
    fn nft(self) -> String {
        if self.first == self.last {
            self.first.to_string()
        } else {
            self.to_string()
        }
    }
}
impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.first, self.last)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AllowRule {
    protocol: Protocol,
    destination: Cidr,
    ports: PortRange,
}
impl AllowRule {
    pub fn protocol(self) -> Protocol {
        self.protocol
    }
    pub fn destination(self) -> Cidr {
        self.destination
    }
    pub fn ports(self) -> PortRange {
        self.ports
    }
}
/// Private fields enforce the validated immutable policy authority boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayPolicy {
    ingress: String,
    egress: String,
    lan: Cidr,
    conntrack_max: u32,
    rules: Vec<AllowRule>,
}
fn interface(s: &str) -> Result<String, String> {
    if !(1..=15).contains(&s.len())
        || !s.as_bytes()[0].is_ascii_lowercase()
        || !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
        || s == "lo"
    {
        return Err(err(
            "interface must be a non-loopback lowercase ASCII name of 1..15 bytes",
        ));
    }
    Ok(s.into())
}
fn directive<'a>(line: Option<&'a str>, key: &str) -> Result<&'a str, String> {
    let (k, value) = line
        .and_then(|s| s.split_once(' '))
        .ok_or_else(|| err("missing ordered policy directive"))?;
    if k != key || value.is_empty() || value.contains(' ') {
        return Err(err("invalid ordered policy directive"));
    }
    Ok(value)
}
impl GatewayPolicy {
    pub fn parse(source: &str) -> Result<Self, String> {
        if source.len() > MAX_POLICY_BYTES
            || !source.ends_with('\n')
            || !source
                .bytes()
                .all(|b| b == b'\n' || b == b' ' || b.is_ascii_graphic())
        {
            return Err(err(
                "policy requires bounded printable ASCII, LF line terminators and final LF",
            ));
        }
        let mut lines = source
            .strip_suffix('\n')
            .expect("checked final LF")
            .split('\n');
        if lines.next() != Some("xeo-gateway-v1") {
            return Err(err("unsupported gateway policy version"));
        }
        let ingress = interface(directive(lines.next(), "ingress")?)?;
        let egress = interface(directive(lines.next(), "egress")?)?;
        if ingress == egress {
            return Err(err("ingress and egress must be distinct"));
        }
        let lan = Cidr::parse(directive(lines.next(), "lan")?)?;
        let private = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];
        if !(16..=30).contains(&lan.prefix)
            || !private
                .iter()
                .any(|s| lan.within(Cidr::parse(s).expect("constant CIDR")))
        {
            return Err(err("LAN requires canonical RFC1918 /16..30"));
        }
        if directive(lines.next(), "nat")? != "masquerade" {
            return Err(err("only explicit IPv4 masquerade is supported"));
        }
        let conntrack_max = number(directive(lines.next(), "conntrack-max")?, 64, 65536)?;
        let mut rules: Vec<AllowRule> = Vec::new();
        // This exact list intentionally does not claim global routability;
        // private and RFC5737 documentation peers are useful in isolated tests.
        let forbidden = ["0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3"];
        for line in lines {
            if rules.len() == MAX_RULES {
                return Err(err("too many allow rules"));
            }
            let fields: Vec<_> = line.split(' ').collect();
            if fields.len() != 4 || fields[0] != "allow" {
                return Err(err("expected exact allow PROTOCOL CIDR FIRST-LAST"));
            }
            let protocol = match fields[1] {
                "tcp" => Protocol::Tcp,
                "udp" => Protocol::Udp,
                _ => return Err(err("unsupported forwarding protocol")),
            };
            let destination = Cidr::parse(fields[2])?;
            if destination.overlaps(lan)
                || forbidden
                    .iter()
                    .any(|s| destination.overlaps(Cidr::parse(s).expect("constant CIDR")))
            {
                return Err(err("destination overlaps LAN or prohibited address block"));
            }
            let ports = PortRange::parse(fields[3])?;
            let rule = AllowRule {
                protocol,
                destination,
                ports,
            };
            if rules.iter().any(|r| {
                r.protocol == protocol
                    && r.destination.overlaps(destination)
                    && r.ports.overlaps(ports)
            }) {
                return Err(err("duplicate or ambiguous overlapping allow rule"));
            }
            rules.push(rule);
        }
        if rules.is_empty() {
            return Err(err("at least one explicit allow rule required"));
        }
        rules.sort_unstable();
        Ok(Self {
            ingress,
            egress,
            lan,
            conntrack_max,
            rules,
        })
    }
    pub fn ingress(&self) -> &str {
        &self.ingress
    }
    pub fn egress(&self) -> &str {
        &self.egress
    }
    pub fn lan(&self) -> Cidr {
        self.lan
    }
    pub fn conntrack_max(&self) -> u32 {
        self.conntrack_max
    }
    pub fn rules(&self) -> &[AllowRule] {
        &self.rules
    }
    pub fn canonical(&self) -> String {
        use std::fmt::Write;
        let mut out = format!(
            "xeo-gateway-v1\ningress {}\negress {}\nlan {}\nnat masquerade\nconntrack-max {}\n",
            self.ingress, self.egress, self.lan, self.conntrack_max
        );
        for r in &self.rules {
            writeln!(out, "allow {} {} {}", r.protocol, r.destination, r.ports).unwrap();
        }
        out
    }
    /// A new-table-only nft transaction artifact. No execution or kernel
    /// validation occurs. Deployment requires a separately privileged reviewed
    /// provisioner and an isolated namespace with verified preconditions.
    pub fn nft_rules(&self) -> String {
        use std::fmt::Write;
        let (i, e, lan) = (&self.ingress, &self.egress, self.lan);
        let mut out=String::from("# Xeo IPv4 masquerade offline plan v1; isolated namespace only.\n# Not executed or kernel-validated. Forwarding defaults to drop.\ncreate table inet xeo_gateway_filter_v1\ncreate table ip xeo_gateway_nat_v1\ncreate chain inet xeo_gateway_filter_v1 forward { type filter hook forward priority filter; policy drop; }\ncreate chain ip xeo_gateway_nat_v1 postrouting { type nat hook postrouting priority srcnat; policy accept; }\n");
        let filter = "add rule inet xeo_gateway_filter_v1 forward";
        let nat = "add rule ip xeo_gateway_nat_v1 postrouting";
        writeln!(out,"{filter} meta nfproto ipv6 drop\n{filter} ct state {{ invalid, untracked }} drop\n{filter} ct status dnat drop").unwrap();
        writeln!(out,"{filter} iifname \"{i}\" ip saddr != {lan} drop\n{filter} iifname \"{i}\" ip saddr {} drop\n{filter} iifname \"{i}\" ip saddr {} drop\n{filter} iifname \"{e}\" ip saddr {lan} drop",lan.first(),lan.last()).unwrap();
        // Explicitly exclude the LAN network and broadcast addresses as both
        // actual packet endpoints and original conntrack source.
        writeln!(
            out,
            "{filter} oifname \"{i}\" ip daddr {} drop\n{filter} oifname \"{i}\" ip daddr {} drop",
            lan.first(),
            lan.last()
        )
        .unwrap();
        for r in &self.rules {
            let (p, d, ports) = (r.protocol, r.destination, r.ports.nft());
            let tuple=format!("ct original ip saddr {lan} ct original ip daddr {d} ct original protocol {p} ct original proto-dst {ports}");
            let forward=format!("iifname \"{i}\" oifname \"{e}\" ip saddr {lan} ip daddr {d} {p} dport {ports} ct direction original {tuple}");
            let reply=format!("iifname \"{e}\" oifname \"{i}\" ip saddr {d} ip daddr {lan} {p} sport {ports} ct direction reply {tuple}");
            let syn = if p == Protocol::Tcp {
                " tcp flags syn / syn,ack,fin,rst"
            } else {
                ""
            };
            writeln!(out,"{filter} {forward} ct state new{syn} accept\n{filter} {forward} ct state established ct status snat accept\n{filter} {reply} ct state established ct status snat accept").unwrap();
            writeln!(out, "{nat} {forward} ct state new{syn} masquerade").unwrap();
        }
        out
    }
}
