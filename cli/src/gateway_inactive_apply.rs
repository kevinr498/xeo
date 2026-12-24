//! Exact apply-only state machine. No forwarding enable or nft deletion.
use super::*;
use std::os::unix::fs::FileExt;
const FWD4: &str = "/proc/sys/net/ipv4/ip_forward";
const FWD6: &str = "/proc/sys/net/ipv6/conf/all/forwarding";
const COUNT: &str = "/proc/sys/net/netfilter/nf_conntrack_count";
const LOOSE: &str = "/proc/sys/net/netfilter/nf_conntrack_tcp_loose";
const GLOBAL: [&str; 3] = [
    "/proc/sys/net/netfilter/nf_conntrack_max",
    "/proc/sys/net/netfilter/nf_conntrack_buckets",
    "/proc/sys/net/netfilter/nf_conntrack_expect_max",
];
extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}
pub(super) struct Lease {
    file: File,
    dev: u64,
    ino: u64,
    namespace: (u64, u64),
}
fn fresh_exclusive_ofd(inherited: &File) -> R<File> {
    let identity = id(inherited)?;
    let fresh = File::open(format!("/proc/self/fd/{}", inherited.as_raw_fd()))
        .map_err(|_| "cannot reopen namespace lease in trusted procfs")?;
    req(id(&fresh)? == identity, "lease inode changed across reopen")?;
    req(
        unsafe { flock(fresh.as_raw_fd(), 2 | 4) } == 0,
        "exclusive namespace lease unavailable",
    )?;
    Ok(fresh)
}
impl Lease {
    pub(super) fn new(fd: i32, ns: &Identity) -> R<Self> {
        ns.check()?;
        req(fd >= 3, "lease requires inherited nonstandard fd")?;
        let n = unsafe { fcntl(fd, F_DUPFD_CLOEXEC, 3) };
        req(n >= 0, "lease descriptor unavailable")?;
        let file = unsafe { File::from_raw_fd(n) };
        req(
            unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) } == 0,
            "cannot isolate lease descriptor",
        )?;
        let m = file.metadata().map_err(|_| "lease metadata unavailable")?;
        let namespace = id(&ns.target)?;
        // Validate the supplied file before reopening through trusted
        // procfs. Reopening (not dup) creates a distinct open file description:
        // contenders inherited from one supervisor FD must actually contend.
        let inherited = Self {
            file,
            dev: m.dev(),
            ino: m.ino(),
            namespace,
        };
        inherited.check(ns)?;
        let file = fresh_exclusive_ofd(&inherited.file)?;
        let l = Self {
            file,
            dev: inherited.dev,
            ino: inherited.ino,
            namespace,
        };
        l.check(ns)?;
        Ok(l)
    }
    pub(super) fn check(&self, ns: &Identity) -> R<()> {
        ns.check()?;
        req(id(&ns.target)? == self.namespace, "lease namespace changed")?;
        let m = self
            .file
            .metadata()
            .map_err(|_| "lease metadata unavailable")?;
        let expected = format!(
            "xeo-gateway-lease-v1\nnamespace {}:{}\n",
            self.namespace.0, self.namespace.1
        );
        req(
            m.is_file()
                && m.uid() == 0
                && m.nlink() == 1
                && m.mode() & 0o777 == 0o600
                && m.dev() == self.dev
                && m.ino() == self.ino
                && m.len() == expected.len() as u64,
            "lease must be root-owned private singly-linked namespace-bound file",
        )?;
        let mut bytes = vec![0; expected.len()];
        self.file
            .read_exact_at(&mut bytes, 0)
            .map_err(|_| "lease marker unavailable")?;
        req(
            bytes == expected.as_bytes(),
            "lease namespace marker differs",
        )
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    RefusedBeforeApply,
    NotAppliedConfirmed,
    InstalledInactive,
    ApplyUnconfirmedInactive,
    IndeterminateForwarding,
}
impl Outcome {
    fn status(self) -> &'static str {
        match self {
            Self::RefusedBeforeApply => "refused-before-apply",
            Self::NotAppliedConfirmed => "not-applied-confirmed",
            Self::InstalledInactive => "installed-inactive",
            Self::ApplyUnconfirmedInactive => "apply-unconfirmed-inactive",
            Self::IndeterminateForwarding => "indeterminate-forwarding",
        }
    }
}
trait Ops {
    fn syntax(&mut self) -> R<()>;
    fn fresh(&mut self) -> R<()>;
    fn apply(&mut self) -> R<()>;
    fn installed(&mut self) -> R<()>;
    fn ensure_disabled(&mut self) -> bool;
}
fn phase_failure(stage: &'static str, reason: &'static str) {
    // Both fields originate in the closed state machine/checked Rust error
    // strings, never raw nft stderr, policy bytes or external tool output.
    eprintln!("error[GW-003]: inactive apply stage={stage} reason={reason}");
}
fn transition(o: &mut impl Ops) -> Outcome {
    // No mutation on any prerequisite failure. Syntax check is nft check
    // mode only; fresh must re-observe identical initial state.
    if let Err(reason) = o.syntax() {
        phase_failure("syntax-check", reason);
        return Outcome::RefusedBeforeApply;
    }
    if let Err(reason) = o.fresh() {
        phase_failure("fresh-preapply-readback", reason);
        return Outcome::RefusedBeforeApply;
    }
    match o.apply() {
        Ok(()) => match o.installed() {
            Ok(()) => return Outcome::InstalledInactive,
            Err(reason) => phase_failure("installed-readback", reason),
        },
        Err(reason) => {
            phase_failure("atomic-apply-ack", reason);
            match o.fresh() {
                Ok(()) => return Outcome::NotAppliedConfirmed,
                Err(reason) => phase_failure("failed-apply-fresh-readback", reason),
            }
        }
    }
    if o.ensure_disabled() {
        Outcome::ApplyUnconfirmedInactive
    } else {
        phase_failure(
            "emergency-forwarding-readback",
            "both forwarding controls could not be confirmed off",
        );
        Outcome::IndeterminateForwarding
    }
}
struct Actual<'a> {
    ns: &'a Identity,
    lease: Lease,
    p: &'a GatewayPolicy,
    t: &'a Topology,
    baseline: &'a [Json],
    globals: [u64; 3],
    nft: String,
}
impl Actual<'_> {
    fn settings(&self) -> R<()> {
        self.lease.check(self.ns)?;
        req(
            self.ns.sys(FWD4)? == 0
                && self.ns.sys(FWD6)? == 0
                && self.ns.sys(COUNT)? == 0
                && self.ns.sys(LOOSE)? == 0,
            "forwarding, conntrack or strict TCP state changed",
        )?;
        for (path, v) in GLOBAL.into_iter().zip(self.globals) {
            req(
                self.ns.sys(path)? == v,
                "global conntrack observation changed",
            )?;
        }
        self.lease.check(self.ns)
    }
    fn batch(&self, check: bool) -> R<()> {
        self.lease.check(self.ns)?;
        let args: &[&str] = if check {
            &["-c", "-f", "-"]
        } else {
            &["-f", "-"]
        };
        // Only the sealed compiler-generated create-only batch ever reaches
        // this call; no artifact SQL/nft text or raw command path.
        let out = tool(NFT, args, Some(self.nft.as_bytes()))?;
        req(out.is_empty(), "unexpected nft transaction output")?;
        self.lease.check(self.ns)
    }
    fn forwarding_off(&self) -> bool {
        self.lease.check(self.ns).is_ok()
            && self.ns.sys(FWD4) == Ok(0)
            && self.ns.sys(FWD6) == Ok(0)
    }
    fn disable_one(&self, path: &str) -> R<()> {
        self.lease.check(self.ns)?;
        req(
            matches!(path, FWD4 | FWD6),
            "unknown emergency forwarding control",
        )?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|_| "forwarding disable unavailable")?;
        f.write_all(b"0\n")
            .map_err(|_| "forwarding disable write failed")?;
        self.lease.check(self.ns)?;
        req(self.ns.sys(path)? == 0, "forwarding disable unconfirmed")
    }
}
impl Ops for Actual<'_> {
    fn syntax(&mut self) -> R<()> {
        self.settings()?;
        self.batch(true)
    }
    fn fresh(&mut self) -> R<()> {
        self.settings()?;
        req(
            observe_topology(self.ns, self.p, self.t)? == self.baseline,
            "fresh namespace no longer matches approved snapshot",
        )?;
        self.settings()
    }
    fn apply(&mut self) -> R<()> {
        self.batch(false)
    }
    fn installed(&mut self) -> R<()> {
        // No activation whatsoever. Two exact actual installed ruleset and
        // topology observations, including state/cap/forwarding, while lease held.
        let mut observed = None;
        for _ in 0..2 {
            self.settings()?;
            req(
                observe_network(self.ns, self.p, self.t)?
                    == self.baseline[..self.baseline.len() - 1],
                "network topology changed during apply",
            )?;
            let actual = self.ns.ruleset()?;
            gateway_nft_ast::verify(self.p, &actual)?;
            if let Some(prev) = observed.as_ref() {
                req(
                    prev == &actual,
                    "installed ruleset changed between readbacks",
                )?;
            }
            observed = Some(actual);
            self.settings()?;
        }
        Ok(())
    }
    fn ensure_disabled(&mut self) -> bool {
        // Only after the admitted mutation phase. Never write to an unknown
        // namespace, never delete rules, never enable forwarding. If reads
        // already confirm both off, issue no sysctl write.
        if self.forwarding_off() {
            return true;
        }
        let _ = self.disable_one(FWD4);
        let _ = self.disable_one(FWD6);
        self.forwarding_off()
    }
}
pub(super) fn execute(
    ns: &Identity,
    lease: Lease,
    p: &GatewayPolicy,
    t: &Topology,
    baseline: &[Json],
    globals: [u64; 3],
    approved: &str,
    plan_sha: &str,
) -> R<()> {
    lease.check(ns)?;
    let max = globals[0];
    // The supported verifier shape must be sealed before any mutation.
    gateway_nft_ast::supported(p)?;
    gateway_nft_ast::supported_empty(baseline.last().ok_or("missing initial nft observation")?)?;
    let outcome = if max > u64::from(p.conntrack_max()) {
        None
    } else {
        let mut actual = Actual {
            ns,
            lease,
            p,
            t,
            baseline,
            globals,
            nft: p.nft_rules(),
        };
        Some(transition(&mut actual))
    };
    let status = outcome
        .map(Outcome::status)
        .unwrap_or("refused-global-ceiling");
    let kernel_applied = match outcome {
        Some(Outcome::InstalledInactive) => "true",
        Some(
            Outcome::ApplyUnconfirmedInactive
            | Outcome::IndeterminateForwarding
            | Outcome::RefusedBeforeApply,
        ) => "null",
        _ => "false",
    };
    let forwarding = if outcome == Some(Outcome::IndeterminateForwarding) {
        "null"
    } else if outcome == Some(Outcome::RefusedBeforeApply) {
        "null"
    } else {
        "false"
    };
    let attempted = matches!(
        outcome,
        Some(
            Outcome::InstalledInactive
                | Outcome::NotAppliedConfirmed
                | Outcome::ApplyUnconfirmedInactive
                | Outcome::IndeterminateForwarding
        )
    );
    println!("{{\"format\":\"xeo-gateway-inactive-apply-v1\",\"status\":\"{}\",\"approved_policy_sha256\":\"{}\",\"plan_sha256\":\"{}\",\"observed_global_conntrack_max\":{},\"requested_conntrack_max\":{},\"kernel_applied\":{},\"apply_attempted\":{},\"forwarding_enabled\":{},\"deployment_ready\":false,\"conntrack_limit_enforced\":false,\"replacement_attempted\":false,\"activation_attempted\":false}}",
        status,approved,plan_sha,max,p.conntrack_max(),kernel_applied,attempted,forwarding);
    req(
        outcome == Some(Outcome::InstalledInactive),
        "inactive gateway apply not confirmed",
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Mock {
        calls: Vec<&'static str>,
        syntax: bool,
        fresh: Vec<bool>,
        apply: bool,
        installed: bool,
        disabled: bool,
    }
    fn ok(b: bool) -> R<()> {
        req(b, "synthetic failure")
    }
    impl Ops for Mock {
        fn syntax(&mut self) -> R<()> {
            self.calls.push("syntax");
            ok(self.syntax)
        }
        fn fresh(&mut self) -> R<()> {
            self.calls.push("fresh");
            ok(self.fresh.remove(0))
        }
        fn apply(&mut self) -> R<()> {
            self.calls.push("apply");
            ok(self.apply)
        }
        fn installed(&mut self) -> R<()> {
            self.calls.push("installed");
            ok(self.installed)
        }
        fn ensure_disabled(&mut self) -> bool {
            self.calls.push("disable");
            self.disabled
        }
    }
    fn m() -> Mock {
        Mock {
            calls: vec![],
            syntax: true,
            fresh: vec![true, true],
            apply: true,
            installed: true,
            disabled: true,
        }
    }
    #[test]
    fn independent_ofd_flock_contention() {
        let path = std::env::temp_dir().join(format!("xeo-lease-lock-{}", std::process::id()));
        let inherited = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        {
            let first = fresh_exclusive_ofd(&inherited).unwrap();
            let duplicate = inherited.try_clone().unwrap();
            assert!(fresh_exclusive_ofd(&duplicate).is_err());
            drop(first); // supervisor's still-live OFD must not retain lock.
            assert!(fresh_exclusive_ofd(&duplicate).is_ok());
        }
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    #[ignore = "child-only probe invoked by independent_process_flock_contention"]
    fn lease_child_probe() {
        let fd = std::env::var("XEO_TEST_LEASE_FD")
            .unwrap()
            .parse::<i32>()
            .unwrap();
        let inherited = unsafe { File::from_raw_fd(fd) };
        let mode = std::env::var("XEO_TEST_LEASE_MODE").unwrap();
        if mode == "blocked" {
            assert!(fresh_exclusive_ofd(&inherited).is_err());
            println!("LEASE_CHILD_BLOCKED");
        } else {
            let fresh = fresh_exclusive_ofd(&inherited).unwrap();
            println!("LEASE_CHILD_LOCKED");
            std::io::stdout().flush().unwrap();
            if mode == "hold" {
                let mut byte = [0];
                std::io::stdin().read_exact(&mut byte).unwrap();
                assert_eq!(byte, [1]);
            }
            drop(fresh);
        }
    }
    #[test]
    fn independent_process_flock_contention() {
        use std::io::{BufRead, BufReader};
        let path =
            std::env::temp_dir().join(format!("xeo-lease-process-lock-{}", std::process::id()));
        let inherited = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        // Explicit test-only non-CLOEXEC duplicate, the same original OFD
        // passed to both independently exec'd Rust test children.
        let fd = unsafe { fcntl(inherited.as_raw_fd(), 0, 3) };
        assert!(fd >= 3);
        let shared = unsafe { File::from_raw_fd(fd) };
        let child = |mode: &str| {
            let mut c = Command::new(std::env::current_exe().unwrap());
            c.args([
                "--ignored",
                "--exact",
                &format!(
                    "{}::lease_child_probe",
                    module_path!().split_once("::").unwrap().1
                ),
                "--nocapture",
            ])
            .env("XEO_TEST_LEASE_FD", shared.as_raw_fd().to_string())
            .env("XEO_TEST_LEASE_MODE", mode);
            c
        };
        let mut first = child("hold")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut reader = BufReader::new(first.stdout.take().unwrap());
        let mut locked = false;
        for _ in 0..12 {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap() == 0 {
                break;
            }
            if line.contains("LEASE_CHILD_LOCKED") {
                locked = true;
                break;
            }
        }
        assert!(locked);
        let second = child("blocked").output().unwrap();
        assert!(
            second.status.success()
                && String::from_utf8_lossy(&second.stdout).contains("LEASE_CHILD_BLOCKED")
        );
        first.stdin.take().unwrap().write_all(&[1]).unwrap();
        assert!(first.wait().unwrap().success());
        let third = child("released").output().unwrap();
        assert!(
            third.status.success()
                && String::from_utf8_lossy(&third.stdout).contains("LEASE_CHILD_LOCKED")
        );
        drop(shared);
        drop(inherited);
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn transition_fail_closed() {
        let mut x = m();
        assert_eq!(transition(&mut x), Outcome::InstalledInactive);
        assert_eq!(x.calls, ["syntax", "fresh", "apply", "installed"]);
        let mut x = m();
        x.syntax = false;
        assert_eq!(transition(&mut x), Outcome::RefusedBeforeApply);
        assert_eq!(x.calls, ["syntax"]);
        let mut x = m();
        x.fresh[0] = false;
        assert_eq!(transition(&mut x), Outcome::RefusedBeforeApply);
        assert_eq!(x.calls, ["syntax", "fresh"]);
        let mut x = m();
        x.apply = false;
        assert_eq!(transition(&mut x), Outcome::NotAppliedConfirmed);
        assert_eq!(x.calls, ["syntax", "fresh", "apply", "fresh"]);
        let mut x = m();
        x.apply = false;
        x.fresh[1] = false;
        assert_eq!(transition(&mut x), Outcome::ApplyUnconfirmedInactive);
        assert_eq!(x.calls, ["syntax", "fresh", "apply", "fresh", "disable"]);
        let mut x = m();
        x.installed = false;
        assert_eq!(transition(&mut x), Outcome::ApplyUnconfirmedInactive);
        assert_eq!(
            x.calls,
            ["syntax", "fresh", "apply", "installed", "disable"]
        );
        let mut x = m();
        x.installed = false;
        x.disabled = false;
        assert_eq!(transition(&mut x), Outcome::IndeterminateForwarding);
    }
}
