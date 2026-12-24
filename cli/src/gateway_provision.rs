//! Separate administrator preflight and explicitly approved inactive apply.
//! No setns, route mutation, forwarding enable, deletion or replacement.
#[cfg(feature = "gateway-lease-ci-fixture")]
#[path = "gateway_guest_lease_fixture.rs"]
mod gateway_guest_lease_fixture;
#[path = "gateway_inactive_apply.rs"]
mod gateway_inactive_apply;
#[path = "gateway_nft_ast.rs"]
mod gateway_nft_ast;
#[path = "gateway_preflight_json.rs"]
mod gateway_preflight_json;
#[path = "gateway_report.rs"]
mod gateway_report;
#[cfg(feature = "gateway-lease-ci-fixture")]
pub(crate) fn guest_lease_fixture_entry() -> Result<(), &'static str> {
    gateway_guest_lease_fixture::run()
}
use gateway_preflight_json::{parse, Json};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CString, OsStr},
    fs::File,
    io::{Read, Write},
    net::Ipv4Addr,
    os::unix::{
        ffi::OsStrExt,
        fs::MetadataExt,
        io::{AsRawFd, FromRawFd},
    },
    path::{Component, Path},
    process::{Command, Stdio},
};
use xeo_compiler::gateway::{GatewayPolicy, MAX_POLICY_BYTES};
type R<T> = Result<T, &'static str>;
const MAX_OUTPUT: usize = 65536;
const IP: &str = "/usr/sbin/ip";
const NFT: &str = "/usr/sbin/nft";
const SHA: &str = "/usr/bin/sha256sum";
const O_DIRECTORY: i32 = 0o200000;
const O_NOFOLLOW: i32 = 0o400000;
const O_NONBLOCK: i32 = 0o4000;
const O_CLOEXEC: i32 = 0o2000000;
const F_DUPFD_CLOEXEC: i32 = 1030;
const F_SETFD: i32 = 2;
const FD_CLOEXEC: i32 = 1;
const NS_GET_NSTYPE: std::ffi::c_ulong = 0xb703;
const CLONE_NEWNET: i32 = 0x40000000;
extern "C" {
    fn geteuid() -> u32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn ioctl(fd: i32, req: std::ffi::c_ulong, ...) -> i32;
    fn openat(fd: i32, name: *const std::ffi::c_char, flags: i32, ...) -> i32;
}
fn req(ok: bool, msg: &'static str) -> R<()> {
    if ok {
        Ok(())
    } else {
        Err(msg)
    }
}
fn open_component(dir: &File, name: &OsStr, flags: i32) -> R<File> {
    let name = CString::new(name.as_bytes()).map_err(|_| "invalid artifact path")?;
    let fd = unsafe {
        openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | O_NOFOLLOW | O_CLOEXEC,
        )
    };
    req(fd >= 0, "inaccessible or symlink artifact path")?;
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn open_path(path: &Path, directory: bool) -> R<File> {
    req(path.is_absolute(), "artifact paths must be absolute")?;
    let components = path.components().collect::<Vec<_>>();
    req(components.len() > 1, "missing artifact path")?;
    let mut dir = File::open("/").map_err(|_| "cannot anchor artifact root")?;
    for (i, c) in components.iter().enumerate().skip(1) {
        let Component::Normal(name) = c else {
            return Err("artifact traversal unsupported");
        };
        dir = open_component(
            &dir,
            name,
            if i + 1 < components.len() || directory {
                O_DIRECTORY
            } else {
                O_NONBLOCK
            },
        )?;
    }
    Ok(dir)
}
fn stable_file(mut f: File, max: usize) -> R<Vec<u8>> {
    let a = f.metadata().map_err(|_| "artifact metadata unavailable")?;
    req(
        a.is_file() && a.nlink() == 1 && a.len() <= max as u64,
        "artifact must be bounded regular singly-linked file",
    )?;
    let mut v = Vec::new();
    (&mut f)
        .take((max + 1) as u64)
        .read_to_end(&mut v)
        .map_err(|_| "artifact read failed")?;
    let b = f.metadata().map_err(|_| "artifact recheck failed")?;
    req(
        v.len() as u64 == a.len()
            && b.is_file()
            && b.nlink() == 1
            && a.len() == b.len()
            && a.mtime() == b.mtime()
            && a.mtime_nsec() == b.mtime_nsec()
            && a.ctime() == b.ctime()
            && a.ctime_nsec() == b.ctime_nsec(),
        "artifact changed during read",
    )?;
    Ok(v)
}
fn tool(path: &str, args: &[&str], input: Option<&[u8]>) -> R<Vec<u8>> {
    tool_bounded(path, args, input, MAX_OUTPUT)
}
fn tool_bounded(path: &str, args: &[&str], input: Option<&[u8]>, limit: usize) -> R<Vec<u8>> {
    // Trusted standard tools in administrator-owned rootfs; no caller PATH,
    // LD_PRELOAD, locale, shell, custom executable or unrestricted arguments.
    let mut cmd = Command::new("/usr/bin/timeout");
    cmd.args(["--kill-after=1", "5", path])
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|_| "cannot start fixed trusted tool")?;
    if let Some(data) = input {
        let ok = child
            .stdin
            .take()
            .and_then(|mut s| s.write_all(data).ok())
            .is_some();
        if !ok {
            let _ = child.wait();
            return Err("tool input failed");
        }
    }
    let mut out = Vec::new();
    let read = child
        .stdout
        .take()
        .ok_or("missing tool output")?
        .take((limit + 1) as u64)
        .read_to_end(&mut out);
    if read.is_err() || out.len() > limit {
        // stdout has been closed; allow trusted timeout to reap/terminate
        // its own group rather than killing only the supervising process.
        let _ = child.wait();
        return Err("tool output exceeds bound or read failed");
    }
    let status = child.wait().map_err(|_| "tool wait failed")?;
    if !status.success() {
        use std::os::unix::process::ExitStatusExt;
        // Numeric status only, no raw external program stderr or arguments.
        eprintln!(
            "error[GW-003]: trusted tool exit_code={:?} signal={:?}",
            status.code(),
            status.signal()
        );
        return Err("fixed trusted tool failed or timed out");
    }
    Ok(out)
}
fn hash(v: &[u8]) -> Result<String, String> {
    let b = tool(SHA, &[], Some(v)).map_err(str::to_owned)?;
    let s = std::str::from_utf8(&b).map_err(|_| "invalid SHA output".to_owned())?;
    let h = s.strip_suffix("  -\n").ok_or("invalid SHA output")?;
    if !valid_sha(h) {
        return Err("invalid SHA output".into());
    }
    Ok(h.into())
}
fn valid_sha(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
struct Identity {
    target: File,
    outer: File,
}
fn namespace_fd(fd: i32) -> R<File> {
    req(fd >= 3, "namespace fd must be inherited and nonstandard")?;
    let owned = unsafe { fcntl(fd, F_DUPFD_CLOEXEC, 3) };
    req(owned >= 0, "namespace fd unavailable")?;
    let f = unsafe { File::from_raw_fd(owned) };
    req(
        unsafe { ioctl(f.as_raw_fd(), NS_GET_NSTYPE) } == CLONE_NEWNET,
        "fd is not Linux network namespace",
    )?;
    req(
        unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) } == 0,
        "cannot isolate inherited namespace fd",
    )?;
    Ok(f)
}
fn id(f: &File) -> R<(u64, u64)> {
    let m = f.metadata().map_err(|_| "namespace metadata unavailable")?;
    Ok((m.dev(), m.ino()))
}
impl Identity {
    fn new(target: i32, outer: i32) -> R<Self> {
        req(target != outer, "namespace descriptor aliases")?;
        let x = Self {
            target: namespace_fd(target)?,
            outer: namespace_fd(outer)?,
        };
        x.check()?;
        Ok(x)
    }
    fn check(&self) -> R<()> {
        let cur = File::open("/proc/self/ns/net").map_err(|_| "current namespace unavailable")?;
        req(
            id(&cur)? == id(&self.target)? && id(&cur)? != id(&self.outer)?,
            "wrong or outer network namespace",
        )
    }
    fn observe(&self, path: &str, args: &[&str]) -> R<Json> {
        self.check()?;
        let bytes = tool(path, args, None)?;
        self.check()?;
        parse(&bytes)
    }
    fn ruleset(&self) -> R<Json> {
        self.check()?;
        let bytes = tool_bounded(
            NFT,
            &["-j", "list", "ruleset"],
            None,
            gateway_preflight_json::MAX_RULESET_BYTES,
        )?;
        self.check()?;
        gateway_preflight_json::parse_ruleset(&bytes)
    }
    fn sys(&self, s: &str) -> R<u64> {
        self.check()?;
        // All paths below are fixed literals selected by the checker.
        let f = File::open(s).map_err(|_| "required kernel setting unavailable")?;
        let mut v = String::new();
        f.take(64)
            .read_to_string(&mut v)
            .map_err(|_| "kernel setting unreadable")?;
        self.check()?;
        decimal(v.trim_end_matches('\n'), 0, u64::MAX)
    }
}
fn decimal(s: &str, min: u64, max: u64) -> R<u64> {
    req(
        !s.is_empty()
            && s.len() <= 20
            && s.bytes().all(|b| b.is_ascii_digit())
            && (s == "0" || !s.starts_with('0')),
        "noncanonical decimal",
    )?;
    s.parse::<u64>()
        .ok()
        .filter(|n| (min..=max).contains(n))
        .ok_or("number outside approved range")
}
fn ipv4(s: &str) -> R<Ipv4Addr> {
    let ip = s.parse::<Ipv4Addr>().map_err(|_| "invalid IPv4 address")?;
    req(ip.to_string() == s, "noncanonical IPv4 address")?;
    Ok(ip)
}
#[derive(Debug, Clone, Copy)]
struct Address {
    ip: Ipv4Addr,
    prefix: u8,
}
impl Address {
    fn parse(s: &str) -> R<Self> {
        let (a, b) = s.split_once('/').ok_or("expected address/prefix")?;
        let x = Self {
            ip: ipv4(a)?,
            prefix: decimal(b, 16, 30)? as u8,
        };
        req(
            x.ip != x.first() && x.ip != x.last(),
            "network/broadcast address not allowed",
        )?;
        Ok(x)
    }
    fn mask(self) -> u32 {
        u32::MAX << (32 - self.prefix)
    }
    fn first(self) -> Ipv4Addr {
        (u32::from(self.ip) & self.mask()).into()
    }
    fn last(self) -> Ipv4Addr {
        (u32::from(self.first()) | !self.mask()).into()
    }
    fn network(self) -> String {
        format!("{}/{}", self.first(), self.prefix)
    }
    fn contains(self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == u32::from(self.first())
    }
}
struct Topology {
    lan: Address,
    wan: Address,
    hop: Ipv4Addr,
    ingress: u64,
    egress: u64,
}
impl Topology {
    fn check(&self, p: &GatewayPolicy) -> R<()> {
        req(
            self.ingress != self.egress && self.ingress > 1 && self.egress > 1,
            "invalid interface indexes",
        )?;
        req(
            self.lan.first() == p.lan().first() && self.lan.prefix == p.lan().prefix(),
            "LAN address does not match policy",
        )?;
        req(
            !self.wan.contains(self.lan.first()) && !self.lan.contains(self.wan.first()),
            "LAN/WAN overlap",
        )?;
        req(
            self.wan.contains(self.hop)
                && self.hop != self.wan.ip
                && self.hop != self.wan.first()
                && self.hop != self.wan.last(),
            "WAN next hop not a distinct on-link host",
        )?;
        req(
            self.wan.ip.octets()[0] != 0
                && self.wan.ip.octets()[0] < 224
                && !self.wan.ip.is_loopback()
                && !self.wan.ip.is_multicast()
                && !self.wan.ip.is_link_local()
                && !self.wan.ip.is_unspecified(),
            "invalid WAN address",
        )?;
        Ok(())
    }
}
fn fields<'a>(j: &'a Json, allowed: &[&str]) -> R<&'a BTreeMap<String, Json>> {
    let o = j.obj()?;
    req(
        o.keys().all(|k| allowed.contains(&k.as_str())),
        "unknown kernel JSON field",
    )?;
    Ok(o)
}
fn text<'a>(j: &'a Json, k: &str) -> R<&'a str> {
    j.get(k)?.str()
}
fn num(j: &Json, k: &str) -> R<u64> {
    j.get(k)?.num()
}
fn same(j: &Json, k: &str, v: &str) -> R<()> {
    req(text(j, k)? == v, "kernel JSON value mismatch")
}
fn only_flags(j: &Json, required: &[&str], allowed: &[&str]) -> R<()> {
    let flags = j
        .get("flags")?
        .array()?
        .iter()
        .map(Json::str)
        .collect::<R<BTreeSet<_>>>()?;
    req(
        required.iter().all(|x| flags.contains(x)) && flags.iter().all(|x| allowed.contains(x)),
        "unexpected link flags",
    )
}
fn links(j: &Json, p: &GatewayPolicy, t: &Topology) -> R<()> {
    let a = j.array()?;
    req(a.len() == 3, "unexpected interface count")?;
    let mut names = BTreeSet::new();
    for x in a {
        fields(
            x,
            &[
                "ifindex",
                "ifname",
                "flags",
                "mtu",
                "qdisc",
                "operstate",
                "linkmode",
                "group",
                "txqlen",
                "link_type",
                "address",
                "broadcast",
                "link_index",
                "link_netnsid",
                "altnames",
            ],
        )?;
        let name = text(x, "ifname")?;
        req(names.insert(name), "duplicate interface")?;
        if name == "lo" {
            req(num(x, "ifindex")? == 1, "wrong loopback index")?;
            same(x, "link_type", "loopback")?;
            only_flags(x, &["LOOPBACK"], &["LOOPBACK", "UP", "LOWER_UP"])?;
        } else {
            let ix = if name == p.ingress() {
                t.ingress
            } else if name == p.egress() {
                t.egress
            } else {
                return Err("unexpected interface");
            };
            req(num(x, "ifindex")? == ix, "interface index mismatch")?;
            same(x, "link_type", "ether")?;
            only_flags(
                x,
                &["UP", "BROADCAST", "MULTICAST", "LOWER_UP"],
                &["UP", "BROADCAST", "MULTICAST", "LOWER_UP"],
            )?;
        }
    }
    Ok(())
}
fn address_rows(j: &Json, p: &GatewayPolicy, t: &Topology, v6: bool) -> R<()> {
    // ip -j addr includes the same link rows; verify identity and reject
    // unrecognized address properties, aliases and dynamic address lifetimes.
    let mut seen = BTreeSet::new();
    for x in j.array()? {
        fields(
            x,
            &[
                "ifindex",
                "ifname",
                "flags",
                "mtu",
                "qdisc",
                "operstate",
                "linkmode",
                "group",
                "txqlen",
                "link_type",
                "address",
                "broadcast",
                "link_index",
                "link_netnsid",
                "altnames",
                "addr_info",
            ],
        )?;
        let name = text(x, "ifname")?;
        let (ix, expected) = if name == "lo" {
            (1, None)
        } else if name == p.ingress() {
            (t.ingress, Some(t.lan))
        } else if name == p.egress() {
            (t.egress, Some(t.wan))
        } else {
            return Err("unexpected address interface");
        };
        req(
            seen.insert(name) && num(x, "ifindex")? == ix,
            "address identity mismatch",
        )?;
        let rows = x.get("addr_info")?.array()?;
        if v6 && name != "lo" {
            req(rows.is_empty(), "nonloopback IPv6 address")?;
            continue;
        }
        req(rows.len() == 1, "address count mismatch")?;
        let r = &rows[0];
        fields(
            r,
            &[
                "family",
                "local",
                "prefixlen",
                "broadcast",
                "scope",
                "label",
                "valid_life_time",
                "preferred_life_time",
            ],
        )?;
        req(
            num(r, "valid_life_time")? == u32::MAX as u64
                && num(r, "preferred_life_time")? == u32::MAX as u64,
            "dynamic address lifetime",
        )?;
        match expected {
            Some(addr) => {
                same(r, "family", "inet")?;
                same(r, "local", &addr.ip.to_string())?;
                req(
                    num(r, "prefixlen")? == addr.prefix as u64,
                    "address prefix mismatch",
                )?;
                same(r, "scope", "global")?;
                same(r, "label", name)?;
                if let Some(b) = r.optional("broadcast") {
                    req(b.str()? == addr.last().to_string(), "broadcast mismatch")?;
                }
            }
            None if v6 => {
                same(r, "family", "inet6")?;
                same(r, "local", "::1")?;
                req(num(r, "prefixlen")? == 128, "loopback prefix mismatch")?;
                same(r, "scope", "host")?;
            }
            None => {
                same(r, "family", "inet")?;
                same(r, "local", "127.0.0.1")?;
                req(num(r, "prefixlen")? == 8, "loopback prefix mismatch")?;
                same(r, "scope", "host")?;
                same(r, "label", "lo")?;
            }
        }
    }
    // ip -4/-6 addr may omit interfaces without addresses; IPv6 must still
    // show lo only or empty other interfaces, IPv4 must show all three.
    req(
        if v6 {
            seen.contains("lo")
        } else {
            seen.len() == 3
        },
        "missing expected address interface",
    )
}
fn route_key(j: &Json) -> R<String> {
    fields(
        j,
        &[
            "dst", "gateway", "dev", "protocol", "scope", "prefsrc", "type", "table", "flags",
            "metric", "pref",
        ],
    )?;
    req(
        j.optional("flags")
            .map_or(Ok(true), |v| Ok(v.array()?.is_empty()))?,
        "unsupported route flags",
    )?;
    let mut normalized = String::new();
    for k in [
        "table", "type", "dst", "gateway", "dev", "protocol", "scope", "prefsrc", "metric", "pref",
    ] {
        let v = j.optional(k);
        let value = match v {
            None if k == "table" => "main".into(),
            None if k == "type" => "unicast".into(),
            None => String::new(),
            Some(Json::Num(n)) if k == "metric" => n.to_string(),
            Some(x) if k != "metric" => {
                let value = x.str()?;
                req(
                    !value.is_empty() && !value.contains('|'),
                    "invalid route field",
                )?;
                value.to_owned()
            }
            Some(_) => return Err("wrong route field type"),
        };
        normalized.push_str(&value);
        normalized.push('|');
    }
    Ok(normalized)
}
fn routes(j: &Json, p: &GatewayPolicy, t: &Topology, v6: bool) -> R<()> {
    // Narrow known static Linux route inventory. Exact normalized tuples,
    // no additional table, route, gateway, metric, multipath or policy rule.
    let actual = j.array()?.iter().map(route_key).collect::<R<Vec<_>>>()?;
    let mut want = Vec::new();
    if v6 {
        // Kernel's IPv6 local loopback entry: exact host route and no
        // global device, gateway or route policy.
        want.push("local|local|::1||lo|kernel|||0|medium|".to_owned());
    } else {
        want.push(format!(
            "main|unicast|default|{}|{}||||||",
            t.hop,
            p.egress()
        ));
        for (d, a) in [(p.ingress(), t.lan), (p.egress(), t.wan)] {
            want.push(format!(
                "main|unicast|{}||{}|kernel|link|{}|||",
                a.network(),
                d,
                a.ip
            ));
            want.push(format!(
                "local|local|{}||{}|kernel|host|{}|||",
                a.ip, d, a.ip
            ));
            want.push(format!(
                "local|broadcast|{}||{}|kernel|link|{}|||",
                a.last(),
                d,
                a.ip
            ));
        }
        want.push("local|local|127.0.0.0/8||lo|kernel|host|127.0.0.1|||".into());
        want.push("local|local|127.0.0.1||lo|kernel|host|127.0.0.1|||".into());
        want.push("local|broadcast|127.255.255.255||lo|kernel|link|127.0.0.1|||".into());
    }
    let actual_set = actual.iter().collect::<BTreeSet<_>>();
    let want_set = want.iter().collect::<BTreeSet<_>>();
    req(
        actual_set == want_set && actual.len() == want.len(),
        "unexpected or missing route inventory",
    )
}
fn rules(j: &Json, v6: bool) -> R<()> {
    let a = j.array()?;
    let expected = if v6 {
        vec![(0, "local"), (32766, "main")]
    } else {
        vec![(0, "local"), (32766, "main"), (32767, "default")]
    };
    req(
        a.len() == expected.len(),
        "unexpected policy routing rule count",
    )?;
    for (x, (prio, table)) in a.iter().zip(expected) {
        fields(x, &["priority", "src", "table"])?;
        req(
            num(x, "priority")? == prio,
            "unexpected policy rule priority",
        )?;
        same(x, "src", "all")?;
        same(x, "table", table)?;
    }
    Ok(())
}
fn empty_nft(j: &Json) -> R<()> {
    fields(j, &["nftables"])?;
    let a = j.get("nftables")?.array()?;
    req(
        a.len() == 1,
        "nonempty or unknown nftables rule-expression inventory",
    )?;
    fields(&a[0], &["metainfo"])?;
    let m = a[0].get("metainfo")?;
    fields(m, &["version", "release_name", "json_schema_version"])?;
    req(
        num(m, "json_schema_version")? == 1
            && !text(m, "version")?.is_empty()
            && !text(m, "release_name")?.is_empty(),
        "unexpected nft JSON schema",
    )
}
fn observe_network(ns: &Identity, p: &GatewayPolicy, t: &Topology) -> R<Vec<Json>> {
    let mut observed = Vec::new();
    let link = ns.observe(IP, &["-j", "link", "show"])?;
    links(&link, p, t)?;
    observed.push(link);
    for (family, v6) in [("-4", false), ("-6", true)] {
        let addr = ns.observe(IP, &["-j", family, "addr", "show"])?;
        address_rows(&addr, p, t, v6)?;
        observed.push(addr);
        let route = ns.observe(IP, &["-j", family, "route", "show", "table", "all"])?;
        routes(&route, p, t, v6)?;
        observed.push(route);
        let rule = ns.observe(IP, &["-j", family, "rule", "show"])?;
        rules(&rule, v6)?;
        observed.push(rule);
    }
    Ok(observed)
}
fn observe_topology(ns: &Identity, p: &GatewayPolicy, t: &Topology) -> R<Vec<Json>> {
    let mut observed = observe_network(ns, p, t)?;
    let nft = ns.observe(NFT, &["-j", "list", "ruleset"])?;
    empty_nft(&nft)?;
    observed.push(nft);
    Ok(observed)
}
const USAGE:&str="usage: xeo-gateway-provision preflight --policy ABS --plan ABS --approve-sha256 HEX --namespace-fd N --outer-netns-fd N --lan-address A/P --wan-address A/P --wan-next-hop A --ingress-index I --egress-index I | apply-inactive SAME-PREFLIGHT-ARGS --lease-fd N | verify-rules --policy ABS --plan ABS --approve-sha256 HEX --namespace-fd N --outer-netns-fd N";
fn verify_artifacts(
    policy_path: &Path,
    plan_path: &Path,
    approved: &str,
) -> R<(GatewayPolicy, String)> {
    let raw = stable_file(open_path(policy_path, false)?, MAX_POLICY_BYTES)?;
    let p = GatewayPolicy::parse(std::str::from_utf8(&raw).map_err(|_| "policy not UTF-8")?)
        .map_err(|_| "invalid sealed policy")?;
    let canonical = p.canonical();
    let nft = p.nft_rules();
    req(
        valid_sha(approved) && hash(canonical.as_bytes()).map_err(|_| "hash failed")? == approved,
        "canonical approval hash mismatch",
    )?;
    let plan = open_path(plan_path, true)?;
    let (report, plan_sha) = gateway_report::report(&p, &raw, &canonical, &nft, hash)
        .map_err(|_| "report recomputation failed")?;
    for (name, want) in [
        ("canonical.policy", canonical.as_bytes()),
        ("rules.nft", nft.as_bytes()),
        ("plan.json", report.as_bytes()),
    ] {
        req(
            stable_file(
                open_component(&plan, OsStr::new(name), O_NONBLOCK)?,
                MAX_OUTPUT,
            )? == want,
            "review artifact differs from sealed regeneration",
        )?;
    }
    Ok((p, plan_sha))
}
fn run() -> R<()> {
    req(
        cfg!(all(target_os = "linux", target_arch = "x86_64")),
        "unsupported host",
    )?;
    let a = std::env::args().skip(1).collect::<Vec<_>>();
    let mode = a.first().map(String::as_str).unwrap_or("");
    req(
        matches!(
            (mode, a.len()),
            ("preflight", 21) | ("apply-inactive", 23) | ("verify-rules", 11)
        ),
        USAGE,
    )?;

    let mut opts = BTreeMap::new();
    for pair in a[1..].chunks_exact(2) {
        req(
            opts.insert(pair[0].as_str(), pair[1].as_str()).is_none(),
            "duplicate option",
        )?;
    }
    let get = |k| opts.get(k).copied().ok_or(USAGE);
    // Authorize the actual inherited namespace and mark its descriptors
    // close-on-exec before starting any trusted hash/tool subprocess.
    req(
        unsafe { geteuid() } == 0,
        "requires separately authorized administrator in dedicated namespace",
    )?;
    let ns = Identity::new(
        decimal(get("--namespace-fd")?, 3, i32::MAX as u64)? as i32,
        decimal(get("--outer-netns-fd")?, 3, i32::MAX as u64)? as i32,
    )?;
    let lease = if mode == "apply-inactive" {
        Some(gateway_inactive_apply::Lease::new(
            decimal(get("--lease-fd")?, 3, i32::MAX as u64)? as i32,
            &ns,
        )?)
    } else {
        None
    };
    let approved = get("--approve-sha256")?;
    let (p, plan_sha) = verify_artifacts(
        Path::new(get("--policy")?),
        Path::new(get("--plan")?),
        approved,
    )?;
    if mode == "verify-rules" {
        let first = ns.ruleset()?;
        gateway_nft_ast::verify(&p, &first)?;
        let second = ns.ruleset()?;
        req(
            first == second,
            "nft rule inventory changed during verification",
        )?;
        gateway_nft_ast::verify(&p, &second)?;
        println!("{{\"format\":\"xeo-gateway-rule-verification-v1\",\"status\":\"rules-match\",\"approved_policy_sha256\":\"{}\",\"plan_sha256\":\"{}\",\"rules_checked_twice\":true,\"deployment_ready\":false,\"conntrack_limit_enforced\":false,\"forwarding_changed\":false}}",approved,plan_sha);
        return Ok(());
    }
    let t = Topology {
        lan: Address::parse(get("--lan-address")?)?,
        wan: Address::parse(get("--wan-address")?)?,
        hop: ipv4(get("--wan-next-hop")?)?,
        ingress: decimal(get("--ingress-index")?, 2, i32::MAX as u64)?,
        egress: decimal(get("--egress-index")?, 2, i32::MAX as u64)?,
    };
    t.check(&p)?;
    req(
        ns.sys("/proc/sys/net/ipv4/ip_forward")? == 0
            && ns.sys("/proc/sys/net/ipv6/conf/all/forwarding")? == 0,
        "forwarding not disabled; refusing observation-only preflight",
    )?;
    let observed = observe_topology(&ns, &p, &t)?;
    req(
        ns.sys("/proc/sys/net/netfilter/nf_conntrack_count")? == 0
            && ns.sys("/proc/sys/net/netfilter/nf_conntrack_tcp_loose")? == 0,
        "conntrack not empty or TCP tracking not strict",
    )?;
    let max = ns.sys("/proc/sys/net/netfilter/nf_conntrack_max")?;
    let buckets = ns.sys("/proc/sys/net/netfilter/nf_conntrack_buckets")?;
    let expect = ns.sys("/proc/sys/net/netfilter/nf_conntrack_expect_max")?;
    req(
        max > 0 && buckets > 0 && expect > 0,
        "invalid global conntrack observation",
    )?;
    req(
        ns.sys("/proc/sys/net/ipv4/ip_forward")? == 0
            && ns.sys("/proc/sys/net/ipv6/conf/all/forwarding")? == 0,
        "forwarding changed during preflight",
    )?;
    // A second complete snapshot catches persistent changes during this
    // preflight; it is not a lock against a concurrent privileged actor.
    req(
        observe_topology(&ns, &p, &t)? == observed,
        "topology or nftables changed during preflight",
    )?;
    req(
        ns.sys("/proc/sys/net/netfilter/nf_conntrack_count")? == 0
            && ns.sys("/proc/sys/net/netfilter/nf_conntrack_tcp_loose")? == 0
            && ns.sys("/proc/sys/net/netfilter/nf_conntrack_max")? == max
            && ns.sys("/proc/sys/net/netfilter/nf_conntrack_buckets")? == buckets
            && ns.sys("/proc/sys/net/netfilter/nf_conntrack_expect_max")? == expect
            && ns.sys("/proc/sys/net/ipv4/ip_forward")? == 0
            && ns.sys("/proc/sys/net/ipv6/conf/all/forwarding")? == 0,
        "kernel settings changed during preflight",
    )?;
    ns.check()?;
    let (ns_dev, ns_ino) = id(&ns.target)?;
    let ceiling_ok = max <= u64::from(p.conntrack_max());
    if let Some(lease) = lease {
        return gateway_inactive_apply::execute(
            &ns,
            lease,
            &p,
            &t,
            &observed,
            [max, buckets, expect],
            approved,
            &plan_sha,
        );
    }
    println!("{{\"format\":\"xeo-gateway-preflight-v1\",\"status\":\"{}\",\"approved_policy_sha256\":\"{}\",\"plan_sha256\":\"{}\",\"namespace_dev\":{},\"namespace_ino\":{},\"ingress_index\":{},\"egress_index\":{},\"topology_checked_twice\":true,\"observed_global_conntrack_max\":{},\"requested_conntrack_max\":{},\"observed_global_conntrack_buckets\":{},\"observed_global_expect_max\":{},\"conntrack_limit_enforced\":false,\"deployment_ready\":false,\"kernel_applied\":false,\"forwarding_enabled\":false,\"host_network_modified\":false}}",
        if ceiling_ok{"observed-prerequisites"}else{"refused-global-ceiling"},approved,plan_sha,ns_dev,ns_ino,t.ingress,t.egress,max,p.conntrack_max(),buckets,expect);
    req(
        ceiling_ok,
        "observed global conntrack max exceeds requested ceiling",
    )
}
fn main() {
    if let Err(e) = run() {
        eprintln!("error[GW-003]: {e}");
        std::process::exit(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> GatewayPolicy {
        GatewayPolicy::parse(include_str!("../../examples/gateway_ipv4/policy.xgw")).unwrap()
    }
    fn topo() -> Topology {
        Topology {
            lan: Address::parse("10.20.0.1/24").unwrap(),
            wan: Address::parse("198.51.100.1/24").unwrap(),
            hop: ipv4("198.51.100.10").unwrap(),
            ingress: 4,
            egress: 5,
        }
    }
    fn j(s: &str) -> Json {
        parse(s.as_bytes()).unwrap()
    }
    const LINKS: &str = r#"[
        {"ifindex":1,"ifname":"lo","link_type":"loopback","flags":["LOOPBACK","UP","LOWER_UP"]},
        {"ifindex":4,"ifname":"lan0","link_type":"ether","flags":["UP","BROADCAST","MULTICAST","LOWER_UP"]},
        {"ifindex":5,"ifname":"wan0","link_type":"ether","flags":["UP","BROADCAST","MULTICAST","LOWER_UP"]}
    ]"#;
    const ADDR4: &str = r#"[
        {"ifindex":1,"ifname":"lo","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host","label":"lo","valid_life_time":4294967295,"preferred_life_time":4294967295}]},
        {"ifindex":4,"ifname":"lan0","addr_info":[{"family":"inet","local":"10.20.0.1","prefixlen":24,"scope":"global","label":"lan0","broadcast":"10.20.0.255","valid_life_time":4294967295,"preferred_life_time":4294967295}]},
        {"ifindex":5,"ifname":"wan0","addr_info":[{"family":"inet","local":"198.51.100.1","prefixlen":24,"scope":"global","label":"wan0","broadcast":"198.51.100.255","valid_life_time":4294967295,"preferred_life_time":4294967295}]}
    ]"#;
    const ADDR6: &str = r#"[
        {"ifindex":1,"ifname":"lo","addr_info":[{"family":"inet6","local":"::1","prefixlen":128,"scope":"host","valid_life_time":4294967295,"preferred_life_time":4294967295}]},
        {"ifindex":4,"ifname":"lan0","addr_info":[]},
        {"ifindex":5,"ifname":"wan0","addr_info":[]}
    ]"#;
    const ROUTES4: &str = r#"[
        {"dst":"default","gateway":"198.51.100.10","dev":"wan0","flags":[]},
        {"dst":"10.20.0.0/24","dev":"lan0","protocol":"kernel","scope":"link","prefsrc":"10.20.0.1","flags":[]},
        {"dst":"198.51.100.0/24","dev":"wan0","protocol":"kernel","scope":"link","prefsrc":"198.51.100.1","flags":[]},
        {"type":"local","dst":"10.20.0.1","dev":"lan0","table":"local","protocol":"kernel","scope":"host","prefsrc":"10.20.0.1","flags":[]},
        {"type":"broadcast","dst":"10.20.0.255","dev":"lan0","table":"local","protocol":"kernel","scope":"link","prefsrc":"10.20.0.1","flags":[]},
        {"type":"local","dst":"198.51.100.1","dev":"wan0","table":"local","protocol":"kernel","scope":"host","prefsrc":"198.51.100.1","flags":[]},
        {"type":"broadcast","dst":"198.51.100.255","dev":"wan0","table":"local","protocol":"kernel","scope":"link","prefsrc":"198.51.100.1","flags":[]},
        {"type":"local","dst":"127.0.0.0/8","dev":"lo","table":"local","protocol":"kernel","scope":"host","prefsrc":"127.0.0.1","flags":[]},
        {"type":"local","dst":"127.0.0.1","dev":"lo","table":"local","protocol":"kernel","scope":"host","prefsrc":"127.0.0.1","flags":[]},
        {"type":"broadcast","dst":"127.255.255.255","dev":"lo","table":"local","protocol":"kernel","scope":"link","prefsrc":"127.0.0.1","flags":[]}
    ]"#;
    const ROUTES6: &str = r#"[{"type":"local","dst":"::1","dev":"lo","table":"local","protocol":"kernel","metric":0,"flags":[],"pref":"medium"}]"#;
    #[test]
    fn exact_topology_and_drift() {
        let p = policy();
        let t = topo();
        t.check(&p).unwrap();
        links(&j(LINKS), &p, &t).unwrap();
        address_rows(&j(ADDR4), &p, &t, false).unwrap();
        address_rows(&j(ADDR6), &p, &t, true).unwrap();
        routes(&j(ROUTES4), &p, &t, false).unwrap();
        routes(&j(ROUTES6), &p, &t, true).unwrap();
        assert!(links(&j(&LINKS.replace("\"ifindex\":4", "\"ifindex\":7")), &p, &t).is_err());
        assert!(links(
            &j(&LINKS.replace("\"ifname\":\"lan0\"", "\"ifname\":\"lo\"")),
            &p,
            &t
        )
        .is_err());
        assert!(links(
            &j(&LINKS.replace(
                "\"link_type\":\"ether\"",
                "\"master\":\"bridge0\",\"link_type\":\"ether\""
            )),
            &p,
            &t
        )
        .is_err());
        for (old, new) in [
            ("10.20.0.1", "10.20.0.9"),
            ("4294967295", "12"),
            ("\"prefixlen\":24", "\"prefixlen\":25"),
        ] {
            assert!(address_rows(&j(&ADDR4.replace(old, new)), &p, &t, false).is_err());
        }
        assert!(address_rows(
            &j(&ADDR6.replace("\"addr_info\":[]", "\"addr_info\":[{\"family\":\"inet6\"}]")),
            &p,
            &t,
            true
        )
        .is_err());
        for (old, new) in [
            ("198.51.100.10", "198.51.100.20"),
            ("\"table\":\"local\"", "\"table\":\"other\""),
            ("\"flags\":[]", "\"flags\":[\"onlink\"]"),
            ("\"protocol\":\"kernel\"", "\"protocol\":\"static\""),
        ] {
            assert!(routes(&j(&ROUTES4.replace(old, new)), &p, &t, false).is_err());
        }
        assert!(routes(&j("[]"), &p, &t, false).is_err());
        assert!(routes(&j(&ROUTES6.replace("::1", "fd00::/64")), &p, &t, true).is_err());
    }
    #[test]
    fn rules_nft_and_json_fail_closed() {
        let rule4 = r#"[{"priority":0,"src":"all","table":"local"},{"priority":32766,"src":"all","table":"main"},{"priority":32767,"src":"all","table":"default"}]"#;
        rules(&j(rule4), false).unwrap();
        assert!(rules(
            &j(&rule4.replace("\"src\":\"all\"", "\"src\":\"all\",\"fwmark\":1")),
            false
        )
        .is_err());
        let meta = r#"{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak","json_schema_version":1}}]}"#;
        empty_nft(&j(meta)).unwrap();
        for s in [
            meta.replace("1}}]}", "2}}]}"),
            meta.replace("}}]}", "}},{\"table\":{\"name\":\"extra\"}}]}"),
        ] {
            assert!(empty_nft(&j(&s)).is_err());
        }
        for raw in [
            r#"{"a":1,"a":2}"#,
            r#"{"a":"\u0061"}"#,
            "[01]",
            "[1.0]",
            "[18446744073709551616]",
            "{}[]",
            "[1,]",
            "-1",
        ] {
            assert!(parse(raw.as_bytes()).is_err(), "{raw}");
        }
    }
    #[test]
    fn sealed_artifact_recompute_and_tamper_denial() {
        use std::fs;
        use std::os::unix::fs::symlink;
        let tmp = std::env::temp_dir().join(format!("xeo-preflight-test-{}", std::process::id()));
        fs::create_dir(&tmp).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(tmp.clone());
        let raw = include_bytes!("../../examples/gateway_ipv4/policy.xgw");
        let p = policy();
        let c = p.canonical();
        let n = p.nft_rules();
        let h = hash(c.as_bytes()).unwrap();
        let (report, sha) = gateway_report::report(&p, raw, &c, &n, hash).unwrap();
        let source = tmp.join("source.xgw");
        fs::write(&source, raw).unwrap();
        let plan = tmp.join("plan");
        fs::create_dir(&plan).unwrap();
        for (k, v) in [
            ("canonical.policy", c.as_bytes()),
            ("rules.nft", n.as_bytes()),
            ("plan.json", report.as_bytes()),
        ] {
            fs::write(plan.join(k), v).unwrap()
        }
        assert_eq!(verify_artifacts(&source, &plan, &h).unwrap().1, sha);
        assert!(verify_artifacts(&source, &plan, &"0".repeat(64)).is_err());
        fs::write(plan.join("rules.nft"), format!("{n}\n")).unwrap();
        assert!(verify_artifacts(&source, &plan, &h).is_err());
        fs::write(plan.join("rules.nft"), &n).unwrap();
        fs::write(plan.join("plan.json"), report.replace("false", "true")).unwrap();
        assert!(verify_artifacts(&source, &plan, &h).is_err());
        fs::write(plan.join("plan.json"), &report).unwrap();
        fs::remove_file(plan.join("canonical.policy")).unwrap();
        symlink(&source, plan.join("canonical.policy")).unwrap();
        assert!(verify_artifacts(&source, &plan, &h).is_err());
        fs::remove_file(plan.join("canonical.policy")).unwrap();
        fs::hard_link(&source, plan.join("canonical.policy")).unwrap();
        assert!(verify_artifacts(&source, &plan, &h).is_err());
        fs::remove_file(plan.join("canonical.policy")).unwrap();
        fs::write(plan.join("canonical.policy"), &c).unwrap();
        assert_eq!(verify_artifacts(&source, &plan, &h).unwrap().1, sha);
    }
    #[test]
    fn artifact_and_namespace_validation() {
        assert_eq!(
            hash(b"abc").unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(namespace_fd(-1).is_err());
        let ordinary = File::open("/dev/null").unwrap();
        assert!(namespace_fd(ordinary.as_raw_fd()).is_err());
        // Actual nsfs descriptors may be opened without changing namespace.
        let a = File::open("/proc/self/ns/net").unwrap();
        let b = File::open("/proc/self/ns/net").unwrap();
        assert!(Identity::new(a.as_raw_fd(), b.as_raw_fd()).is_err());
        assert!(Identity::new(a.as_raw_fd(), a.as_raw_fd()).is_err());
    }
}
