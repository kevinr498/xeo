//! Test-only native arm/hold/revoke for the independently booted,
//! disconnected guest fixture. Never enables forwarding, renews, sets
//! routes, changes global sysctls, deletes tables or reads caller nft text.
use super::*;
use gateway_inactive_apply::Lease;
use std::os::unix::fs::FileTypeExt;
use std::time::{Duration, Instant};

const APPROVAL: &str = "3e4040069281b8f76848ae07cb2946674932f47c7ae5374c172968509e79b464";
const PLAN_SHA: &str = "5b3818b54eb75515eac0153e1a4958b2c1f1fc37bf05f5fad62500354e566b13";
const GATE: &str = "xeo_fixture_lease";
const ARM: &[u8] = b"create element inet xeo_fixture_lease live { ipv4 timeout 15s }\n";
const REVOKE: &[u8] = b"delete element inet xeo_fixture_lease live { ipv4 }\n";
const FWD4: &str = "/proc/sys/net/ipv4/ip_forward";
const FWD6: &str = "/proc/sys/net/ipv6/conf/all/forwarding";
const COUNT: &str = "/proc/sys/net/netfilter/nf_conntrack_count";
const LOOSE: &str = "/proc/sys/net/netfilter/nf_conntrack_tcp_loose";
const GLOBALS: [&str; 3] = [
    "/proc/sys/net/netfilter/nf_conntrack_max",
    "/proc/sys/net/netfilter/nf_conntrack_buckets",
    "/proc/sys/net/netfilter/nf_conntrack_expect_max",
];
const RP: [&str; 4] = [
    "/proc/sys/net/ipv4/conf/all/rp_filter",
    "/proc/sys/net/ipv4/conf/default/rp_filter",
    "/proc/sys/net/ipv4/conf/lan0/rp_filter",
    "/proc/sys/net/ipv4/conf/wan0/rp_filter",
];
const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const POLLIN: i16 = 1;
const POLLHUP: i16 = 16;
#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}
extern "C" {
    fn poll(fds: *mut PollFd, n: usize, ms: i32) -> i32;
}
const USAGE: &str = "fixture only: arm --policy ABS --plan ABS --approve-sha256 HEX --namespace-fd N --outer-netns-fd N --lease-fd N --control-fd N --ingress-index I --egress-index I";

fn bounded_text(path: &str, cap: usize) -> R<String> {
    let mut f = File::open(path).map_err(|_| "guest observation unavailable")?;
    let mut bytes = Vec::new();
    (&mut f)
        .take((cap + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "guest observation failed")?;
    req(bytes.len() <= cap, "guest observation exceeds bound")?;
    String::from_utf8(bytes).map_err(|_| "invalid guest observation UTF-8")
}
fn marker(path: &str) -> R<String> {
    let f = open_path(Path::new(path), false)?;
    let m = f
        .metadata()
        .map_err(|_| "guest marker metadata unavailable")?;
    req(
        m.uid() == 0 && m.mode() & 0o022 == 0,
        "guest marker is not trusted-root-owned",
    )?;
    String::from_utf8(stable_file(f, 256)?).map_err(|_| "guest marker not UTF-8")
}
fn boot_id(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}
fn guest_boot() -> R<String> {
    req(
        cfg!(all(target_os = "linux", target_arch = "x86_64"))
            && unsafe { geteuid() } == 0
            && std::process::id() != 1,
        "not root child of Linux x86-64 fixture guest",
    )?;
    req(
        marker("/xeo-disposable-gateway-vm")? == "xeo-disconnected-test-v1\n",
        "missing independent guest marker",
    )?;
    req(
        bounded_text("/proc/cmdline", 4096)?
            .split_ascii_whitespace()
            .any(|x| x == "xeo_gateway_disposable=1"),
        "missing guest boot marker",
    )?;
    let raw = bounded_text("/proc/sys/kernel/random/boot_id", 128)?;
    let boot = raw.strip_suffix('\n').ok_or("invalid guest boot id")?;
    let other = marker("/xeo-runner-boot-id")?;
    let runner = other
        .strip_suffix('\n')
        .ok_or("invalid runner boot id marker")?;
    req(
        boot_id(boot) && boot_id(runner) && boot != runner,
        "guest boot identity does not differ from runner",
    )?;
    req(
        bounded_text("/proc/sys/kernel/osrelease", 256)? == marker("/xeo-expected-kernel")?,
        "wrong guest kernel release",
    )?;
    // These trusted fixture markers and the supplied outer FD are not
    // cryptographic host isolation attestation; actual hosted QEMU gates
    // independently verify boot/no real NIC and unchanged runner state.
    Ok(boot.to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Composite {
    original: Json,
    objects: BTreeMap<String, Json>,
    expires: Option<u64>,
}
fn gate_row(kind: &str, j: &Json) -> R<bool> {
    let key = if kind == "table" { "name" } else { "table" };
    match j.optional(key) {
        Some(Json::Str(s)) => Ok(s == GATE),
        None if kind == "metainfo" => Ok(false),
        _ => Err("missing composite object identity"),
    }
}
fn expected_gate() -> R<Json> {
    gateway_preflight_json::parse_lease_ruleset(br#"{
        "table":{"family":"inet","name":"xeo_fixture_lease"},
        "set":{"family":"inet","table":"xeo_fixture_lease","name":"live","type":"nf_proto","flags":["timeout"],"size":1,"timeout":15},
        "chain":{"family":"inet","table":"xeo_fixture_lease","name":"gate","type":"filter","hook":"forward","prio":-10,"policy":"drop"},
        "rule":{"family":"inet","table":"xeo_fixture_lease","chain":"gate","expr":[{"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"@live"}},{"accept":null}]}
    }"#)
}
fn composite(p: &GatewayPolicy, actual: &Json) -> R<Composite> {
    req(actual.obj()?.len() == 1, "bad composite ruleset root")?;
    let original_rows = actual.get("nftables")?.array()?;
    let expected = expected_gate()?;
    let mut original = Vec::new();
    let mut objects = BTreeMap::new();
    let mut handles = BTreeSet::new();
    let mut expires = None;
    for row in original_rows {
        let map = row.obj()?;
        req(map.len() == 1, "bad composite row")?;
        let (kind, j) = map.iter().next().ok_or("missing composite row")?;
        if !gate_row(kind, j)? {
            original.push(row.clone());
            continue;
        }
        req(
            matches!(kind.as_str(), "table" | "set" | "chain" | "rule"),
            "unapproved fixture gate object",
        )?;
        let mut props = j.obj()?.clone();
        let handle = props.remove("handle").ok_or("missing gate handle")?;
        let h = handle.num()?;
        req(
            h > 0 && (kind == "table" || handles.insert(h)),
            "invalid duplicate gate handle",
        )?;
        if kind == "set" {
            if let Some(elem) = props.remove("elem") {
                let items = elem.array()?;
                req(items.len() <= 1, "extra fixture lease keys")?;
                if let Some(v) = items.first() {
                    req(v.obj()?.len() == 1, "unknown lease element")?;
                    let e = v.get("elem")?;
                    req(
                        e.obj()?.len() == 2 && text(e, "val")? == "ipv4",
                        "unexpected lease element key or metadata",
                    )?;
                    let n = num(e, "expires")?;
                    req(n <= 15, "unexpected fixture lease lifetime")?;
                    expires = Some(n);
                }
            }
        }
        req(
            Json::Obj(props.clone()) == *expected.get(kind)?,
            "unexpected exact fixture gate AST",
        )?;
        props.insert("handle".to_owned(), handle);
        req(
            objects.insert(kind.to_owned(), Json::Obj(props)).is_none(),
            "duplicate gate object",
        )?;
    }
    req(objects.len() == 4, "missing fixture gate object")?;
    let original = Json::Obj(BTreeMap::from([(
        "nftables".to_owned(),
        Json::Array(original),
    )]));
    // Independent expected native original rules derived from sealed policy,
    // not fixture sample, mutable report or Python's state.
    gateway_nft_ast::verify(p, &original)?;
    Ok(Composite {
        original,
        objects,
        expires,
    })
}
fn read_composite(ns: &Identity, p: &GatewayPolicy) -> R<Composite> {
    ns.check()?;
    let raw = tool_bounded(
        NFT,
        &["-j", "list", "ruleset"],
        None,
        gateway_preflight_json::MAX_RULESET_BYTES,
    )?;
    ns.check()?;
    composite(p, &gateway_preflight_json::parse_lease_ruleset(&raw)?)
}
fn same_structure(a: &Composite, b: &Composite) -> bool {
    a.original == b.original && a.objects == b.objects
}

struct Control(File);
impl Control {
    fn new(fd: i32) -> R<Self> {
        let n = unsafe { fcntl(fd, F_DUPFD_CLOEXEC, 3) };
        req(n >= 0, "control fd unavailable")?;
        let f = unsafe { File::from_raw_fd(n) };
        let m = f
            .metadata()
            .map_err(|_| "control fd metadata unavailable")?;
        let flags = unsafe { fcntl(n, F_GETFL) };
        req(
            m.file_type().is_fifo() && flags >= 0 && flags & 3 == 0,
            "control must be inherited read-only FIFO",
        )?;
        req(
            unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) } == 0
                && unsafe { fcntl(n, F_SETFL, flags | O_NONBLOCK) } == 0,
            "control descriptor isolation failed",
        )?;
        Ok(Self(f))
    }
    fn frame(&mut self, expected: &[u8]) -> R<()> {
        req(expected.len() <= 255, "control frame exceeds bound")?;
        let deadline = Instant::now() + Duration::from_secs(40);
        let mut bytes = Vec::new();
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or("control timeout")?;
            let mut ev = PollFd {
                fd: self.0.as_raw_fd(),
                events: POLLIN | POLLHUP,
                revents: 0,
            };
            let ms = remaining.as_millis().max(1).min(i32::MAX as u128) as i32;
            let n = unsafe { poll(&mut ev, 1, ms) };
            if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            req(
                n == 1 && ev.revents & (POLLIN | POLLHUP) != 0,
                "control timeout or poll failure",
            )?;
            let mut data = [0u8; 256];
            match self.0.read(&mut data) {
                Ok(0) => return Err("control closed without revoke"),
                Ok(k) => {
                    req(bytes.len() + k <= 255, "control frame exceeds bound")?;
                    bytes.extend_from_slice(&data[..k]);
                    req(
                        expected.starts_with(&bytes),
                        "invalid one-use revoke authorization",
                    )?;
                    if bytes == expected {
                        return Ok(());
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue
                }
                Err(_) => return Err("control read failed"),
            }
        }
    }
}
fn frame(boot: &str, dev: u64, ino: u64) -> String {
    format!("revoke-v1 {APPROVAL} {PLAN_SHA} {boot} {dev}:{ino} 1\n")
}
struct Actual<'a> {
    ns: &'a Identity,
    lease: Lease,
    p: &'a GatewayPolicy,
    t: &'a Topology,
    network: Vec<Json>,
    initial: Composite,
    globals: [u64; 3],
}
impl Actual<'_> {
    fn settings(&self, empty_count: bool) -> R<()> {
        self.lease.check(self.ns)?;
        req(
            self.ns.sys(FWD4)? == 1 && self.ns.sys(FWD6)? == 0 && self.ns.sys(LOOSE)? == 0,
            "fixture forwarding or strict tracking changed",
        )?;
        let n = self.ns.sys(COUNT)?;
        req(
            if empty_count {
                n == 0
            } else {
                n <= self.globals[0]
            },
            "fixture conntrack count prerequisite",
        )?;
        for (path, want) in GLOBALS.into_iter().zip(self.globals) {
            req(
                self.ns.sys(path)? == want,
                "fixture global observation changed",
            )?;
        }
        for path in RP {
            req(
                self.ns.sys(path)? == 0,
                "fixture reverse path setting changed",
            )?;
        }
        self.lease.check(self.ns)
    }
    fn observe(&self, empty_count: bool) -> R<Composite> {
        self.settings(empty_count)?;
        req(
            observe_network(self.ns, self.p, self.t)? == self.network,
            "fixture topology changed",
        )?;
        let c = read_composite(self.ns, self.p)?;
        req(
            same_structure(&c, &self.initial),
            "fixture gate or native rules changed",
        )?;
        self.settings(empty_count)?;
        Ok(c)
    }
    fn batch(&self, arm: bool, check: bool) -> R<()> {
        self.lease.check(self.ns)?;
        let args: &[&str] = if check {
            &["-c", "-f", "-"]
        } else {
            &["-f", "-"]
        };
        let r = tool(NFT, args, Some(if arm { ARM } else { REVOKE }))?;
        req(r.is_empty(), "unexpected fixture nft operation output")?;
        self.lease.check(self.ns)
    }
    fn zero_only(&self) -> bool {
        for path in [FWD4, FWD6] {
            if self.lease.check(self.ns).is_err() {
                return false;
            }
            if self.ns.sys(path) == Ok(0) {
                continue;
            }
            if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(path) {
                let _ = f.write_all(b"0\n");
            }
        }
        self.lease.check(self.ns).is_ok()
            && self.ns.sys(FWD4) == Ok(0)
            && self.ns.sys(FWD6) == Ok(0)
    }
}
fn receipt(status: &str, dev: u64, ino: u64, expires: Option<u64>, forwarding: &str) -> R<()> {
    let exp = expires
        .map(|n| n.to_string())
        .unwrap_or_else(|| "null".to_owned());
    println!("{{\"format\":\"xeo-gateway-lease-ci-fixture-v1\",\"status\":\"{status}\",\"approved_policy_sha256\":\"{APPROVAL}\",\"plan_sha256\":\"{PLAN_SHA}\",\"namespace_dev\":{dev},\"namespace_ino\":{ino},\"expires_seconds\":{exp},\"forwarding_enabled\":{forwarding},\"fixture_only\":true,\"deployment_ready\":false,\"conntrack_limit_enforced\":false,\"native_forwarding_enable\":false,\"renewal_attempted\":false}}");
    std::io::stdout()
        .flush()
        .map_err(|_| "fixture receipt output failed")
}
pub(super) fn run() -> R<()> {
    let boot = guest_boot()?;
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    req(
        args.len() == 19 && args.first().map(String::as_str) == Some("arm"),
        USAGE,
    )?;
    let mut opts = BTreeMap::new();
    for pair in args[1..].chunks_exact(2) {
        req(
            opts.insert(pair[0].as_str(), pair[1].as_str()).is_none(),
            "duplicate fixture option",
        )?;
    }
    let get = |k| opts.get(k).copied().ok_or(USAGE);
    let desc = |k| decimal(get(k)?, 3, i32::MAX as u64).map(|n| n as i32);
    let n = desc("--namespace-fd")?;
    let o = desc("--outer-netns-fd")?;
    let l = desc("--lease-fd")?;
    let c = desc("--control-fd")?;
    req(
        [n, o, l, c].into_iter().collect::<BTreeSet<_>>().len() == 4,
        "fixture fd aliases",
    )?;
    let ns = Identity::new(n, o)?;
    let lease = Lease::new(l, &ns)?;
    let mut control = Control::new(c)?;
    req(
        get("--approve-sha256")? == APPROVAL,
        "fixture policy approval mismatch",
    )?;
    let (p, plan) = verify_artifacts(
        Path::new(get("--policy")?),
        Path::new(get("--plan")?),
        APPROVAL,
    )?;
    req(
        plan == PLAN_SHA && p.conntrack_max() == 4096,
        "fixture plan approval mismatch",
    )?;
    let t = Topology {
        lan: Address::parse("10.20.0.1/24")?,
        wan: Address::parse("198.51.100.1/24")?,
        hop: ipv4("198.51.100.10")?,
        ingress: decimal(get("--ingress-index")?, 2, i32::MAX as u64)?,
        egress: decimal(get("--egress-index")?, 2, i32::MAX as u64)?,
    };
    t.check(&p)?;
    let globals = [
        ns.sys(GLOBALS[0])?,
        ns.sys(GLOBALS[1])?,
        ns.sys(GLOBALS[2])?,
    ];
    req(
        globals[0] == 4096 && globals[1] > 0 && globals[2] > 0,
        "fixture global observation mismatch",
    )?;
    let network = observe_network(&ns, &p, &t)?;
    let initial = read_composite(&ns, &p)?;
    req(
        initial.expires.is_none(),
        "fixture gate not initially empty",
    )?;
    let a = Actual {
        ns: &ns,
        lease,
        p: &p,
        t: &t,
        network,
        initial,
        globals,
    };
    let (dev, ino) = id(&ns.target)?;
    for _ in 0..2 {
        req(
            a.observe(true)?.expires.is_none(),
            "fixture gate changed before arm",
        )?;
    }
    a.batch(true, true)?;
    req(
        a.observe(true)?.expires.is_none(),
        "fixture gate changed after check",
    )?;
    // Mutation phase begins here; any failure gets a distinct zero-only
    // cleanup attempt, never retry or a success receipt.
    let result = (|| {
        a.batch(true, false)?;
        let armed = a.observe(true)?.expires.ok_or("actual lease arm missing")?;
        req(armed > 0, "actual lease arm time exhausted")?;
        receipt("armed", dev, ino, Some(armed), "true")?;
        // Control frame is explicit one-use. No automatic arm or renewal.
        control.frame(frame(&boot, dev, ino).as_bytes())?;
        let state = a.observe(false)?;
        if state.expires.is_none() {
            req(a.observe(false)?.expires.is_none(), "expired gate changed")?;
            return receipt("already-expired", dev, ino, None, "true");
        }
        req(
            state.expires.is_some_and(|v| v > 0),
            "revoke gate not positively live",
        )?;
        a.batch(false, true)?;
        req(
            a.observe(false)?.expires.is_some_and(|v| v > 0),
            "revoke admission expired before mutation",
        )?;
        a.batch(false, false)?;
        for _ in 0..2 {
            req(
                a.observe(false)?.expires.is_none(),
                "actual revocation unconfirmed",
            )?;
        }
        receipt("revoked", dev, ino, None, "true")
    })();
    if let Err(e) = result {
        let disabled = a.zero_only();
        let _ = receipt(
            "failed-or-unconfirmed",
            dev,
            ino,
            None,
            if disabled { "false" } else { "null" },
        );
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> GatewayPolicy {
        GatewayPolicy::parse(include_str!("../../examples/gateway_ipv4/policy.xgw")).unwrap()
    }
    #[test]
    fn observed_composite_and_exact_priority() {
        let p = policy();
        let mut base = gateway_preflight_json::parse_ruleset(include_bytes!(
            "../../validation/fixtures/gateway-nft-1.0.9-synthetic.json"
        ))
        .unwrap();
        let captured =
            include_bytes!("../../validation/fixtures/gateway-lease-nft-1.0.9-active.json");
        assert!(gateway_preflight_json::parse_ruleset(captured).is_err());
        let extra = gateway_preflight_json::parse_lease_ruleset(captured).unwrap();
        if let Json::Obj(ref mut m) = base {
            if let Json::Array(ref mut a) = m.get_mut("nftables").unwrap() {
                a.extend(
                    extra
                        .get("nftables")
                        .unwrap()
                        .array()
                        .unwrap()
                        .iter()
                        .cloned(),
                );
            }
        }
        let active = composite(&p, &base).unwrap();
        assert_eq!(active.expires, Some(14));
        let mut empty = base.clone();
        if let Json::Obj(ref mut m) = empty {
            if let Json::Array(ref mut a) = m.get_mut("nftables").unwrap() {
                for row in a {
                    if let Json::Obj(ref mut r) = row {
                        if let Some(Json::Obj(v)) = r.get_mut("set") {
                            v.remove("elem");
                        }
                    }
                }
            }
        }
        let gone = composite(&p, &empty).unwrap();
        assert!(gone.expires.is_none() && same_structure(&active, &gone));
        for malformed in [b"-1".as_slice(), b"-100", b"-10.0"] {
            assert!(gateway_preflight_json::parse_lease_ruleset(malformed).is_err());
        }
        let mut bad = base.clone();
        if let Json::Obj(ref mut m) = bad {
            if let Json::Array(ref mut a) = m.get_mut("nftables").unwrap() {
                for row in a {
                    if let Json::Obj(ref mut r) = row {
                        if let Some(Json::Obj(v)) = r.get_mut("chain") {
                            if v.get("table") == Some(&Json::Str(GATE.into())) {
                                v.insert("prio".into(), Json::Num(0));
                            }
                        }
                    }
                }
            }
        }
        assert!(composite(&p, &bad).is_err());
        fn object<'a>(j: &'a mut Json, kind: &str) -> &'a mut BTreeMap<String, Json> {
            if let Json::Obj(root) = j {
                if let Some(Json::Array(rows)) = root.get_mut("nftables") {
                    for row in rows {
                        if let Json::Obj(r) = row {
                            if let Some(Json::Obj(v)) = r.get_mut(kind) {
                                let gate = v.get(if kind == "table" { "name" } else { "table" })
                                    == Some(&Json::Str(GATE.into()));
                                if gate {
                                    return v;
                                }
                            }
                        }
                    }
                }
            }
            panic!("missing synthetic gate object")
        }
        for (kind,key,value) in [
            ("set","timeout",Json::Num(16)),("set","size",Json::Num(2)),
            ("set","flags",Json::Array(vec![Json::Str("timeout".into()),Json::Str("dynamic".into())])),
            ("set","type",Json::Str("integer".into())),
            ("table","flags",Json::Array(vec![Json::Str("dormant".into())])),
            ("chain","policy",Json::Str("accept".into())),
            ("rule","expr",Json::Array(vec![gateway_preflight_json::parse(br#"{"accept":null}"#).unwrap()])),
            ("set","elem",gateway_preflight_json::parse(br#"[{"elem":{"val":"ipv4","timeout":15,"expires":14}}]"#).unwrap()),
            ("set","elem",gateway_preflight_json::parse(br#"[{"elem":{"val":"ipv6","expires":14}}]"#).unwrap()),
            ("set","elem",gateway_preflight_json::parse(br#"[{"elem":{"val":"ipv4","expires":true}}]"#).unwrap()),
            ("set","elem",gateway_preflight_json::parse(br#"[{"elem":{"val":"ipv4","expires":16}}]"#).unwrap()),
            ("set","elem",gateway_preflight_json::parse(br#"[{"elem":{"val":"ipv4","expires":14}},{"elem":{"val":"ipv6","expires":14}}]"#).unwrap()),
        ]{
            let mut bad=base.clone();object(&mut bad,kind).insert(key.into(),value);
            assert!(composite(&p,&bad).is_err(),"{kind}.{key}");
        }
        let mut zero = base.clone();
        object(&mut zero, "set").insert(
            "elem".into(),
            gateway_preflight_json::parse(br#"[{"elem":{"val":"ipv4","expires":0}}]"#).unwrap(),
        );
        assert_eq!(composite(&p, &zero).unwrap().expires, Some(0));
        let mut moved = base.clone();
        object(&mut moved, "set").insert("handle".into(), Json::Num(999));
        assert!(!same_structure(&active, &composite(&p, &moved).unwrap()));
        // Negative priority is available only in the fixture parser and
        // its position is checked by the exact original/gate AST.
        for bad in [
            br#"{"a":-10,"a":-10}"#.as_slice(),
            br#"{"a":-11}"#,
            br#"{"a":-10.0}"#,
        ] {
            assert!(gateway_preflight_json::parse_lease_ruleset(bad).is_err());
        }
    }
    #[test]
    fn actual_local_nonnetwork_control_pipe() {
        extern "C" {
            fn pipe2(fds: *mut i32, flags: i32) -> i32;
        }
        fn pair() -> (File, File) {
            let mut fds = [-1; 2];
            assert_eq!(unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC) }, 0);
            unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) }
        }
        for (bytes, ok) in [
            (b"revoke-v1\n".as_slice(), true),
            (b"revoke-v1\nx", false),
            (b"wrong\n", false),
            (b"revoke", false),
        ] {
            let (read, mut write) = pair();
            assert!(Control::new(write.as_raw_fd()).is_err());
            let mut c = Control::new(read.as_raw_fd()).unwrap();
            write.write_all(bytes).unwrap();
            drop(write);
            assert_eq!(c.frame(b"revoke-v1\n").is_ok(), ok);
        }
    }
    #[test]
    fn fixed_control_and_boot_syntax() {
        assert!(boot_id("11111111-1111-1111-1111-111111111111"));
        assert!(!boot_id("11111111-1111-1111-1111-11111111111X"));
        let s = frame("11111111-1111-1111-1111-111111111111", 4, 42);
        assert!(s.ends_with(" 4:42 1\n") && s.len() < 255);
        assert_eq!(
            ARM,
            b"create element inet xeo_fixture_lease live { ipv4 timeout 15s }\n"
        );
        assert_eq!(
            REVOKE,
            b"delete element inet xeo_fixture_lease live { ipv4 }\n"
        );
    }
}
