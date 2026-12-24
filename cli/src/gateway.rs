//! Offline gateway plan writer. No kernel networking API, no nft process, no
//! mutation beyond a new artifact directory. Directory descriptors anchor
//! all path operations; the final publication is renameat2 NOREPLACE.
use std::{
    ffi::{CString, OsStr, OsString},
    fs::File,
    io::{self, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::MetadataExt,
        io::{AsRawFd, FromRawFd},
    },
    path::{Component, Path, PathBuf},
};
use xeo_compiler::gateway::{GatewayPolicy, MAX_POLICY_BYTES};

const O_RDONLY: i32 = 0;
const O_WRONLY: i32 = 1;
const O_CREAT: i32 = 0o100;
const O_EXCL: i32 = 0o200;
const O_NONBLOCK: i32 = 0o4000;
const O_DIRECTORY: i32 = 0o200000;
const O_NOFOLLOW: i32 = 0o400000;
const O_CLOEXEC: i32 = 0o2000000;
const AT_REMOVEDIR: i32 = 0x200;
const RENAME_NOREPLACE: u32 = 1;
const NAMES: [&str; 3] = ["canonical.policy", "rules.nft", "plan.json"];
extern "C" {
    fn openat(dirfd: i32, path: *const std::ffi::c_char, flags: i32, mode: u32) -> i32;
    fn mkdirat(dirfd: i32, path: *const std::ffi::c_char, mode: u32) -> i32;
    fn unlinkat(dirfd: i32, path: *const std::ffi::c_char, flags: i32) -> i32;
    fn renameat2(
        olddirfd: i32,
        oldpath: *const std::ffi::c_char,
        newdirfd: i32,
        newpath: *const std::ffi::c_char,
        flags: u32,
    ) -> i32;
    fn geteuid() -> u32;
}
fn fail(msg: &str) -> String {
    format!("error[GW-002]: {msg}")
}
fn cstring(name: &OsStr) -> Result<CString, String> {
    CString::new(name.as_bytes()).map_err(|_| fail("NUL in local path"))
}
fn open(dir: &File, name: &CString, flags: i32, mode: u32) -> io::Result<File> {
    // Safety: dir is a live owned directory fd, CString is NUL terminated.
    // Return fd is exclusively owned by us on success.
    let fd = unsafe {
        openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | O_CLOEXEC | O_NOFOLLOW,
            mode,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}
/// Anchor all parent components by no-follow directory descriptors. Never
/// follow symlink aliases or parent traversal. Relative paths are rooted at
/// the actual current directory. Same-UID hostile mutation is not a security
/// boundary; the final output parent is required to be caller-owned and
/// not writable by group or others.
fn parent(path: &Path) -> Result<(File, CString), String> {
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
    {
        return Err(fail("parent traversal unsupported"));
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| fail("cannot resolve current directory"))?
            .join(path)
    };
    let name = cstring(
        abs.file_name()
            .ok_or_else(|| fail("expected final path component"))?,
    )?;
    let base = abs
        .parent()
        .ok_or_else(|| fail("expected existing parent directory"))?;
    let mut dir = File::open("/").map_err(|_| fail("cannot open root directory"))?;
    for c in base.components() {
        match c {
            Component::RootDir | Component::CurDir => (),
            Component::Normal(n) => {
                dir = open(&dir, &cstring(n)?, O_RDONLY | O_DIRECTORY, 0)
                    .map_err(|_| fail("parent path is missing, inaccessible or symlink"))?
            }
            _ => return Err(fail("parent traversal unsupported")),
        }
    }
    Ok((dir, name))
}
fn read_policy(path: &Path) -> Result<Vec<u8>, String> {
    let (dir, name) = parent(path)?;
    let mut file = open(&dir, &name, O_RDONLY | O_NONBLOCK, 0)
        .map_err(|_| fail("cannot open policy without following symlinks"))?;
    let before = file.metadata().map_err(|_| fail("cannot inspect policy"))?;
    if !before.is_file() || before.nlink() != 1 || before.len() > MAX_POLICY_BYTES as u64 {
        return Err(fail(
            "policy must be one bounded regular singly-linked file",
        ));
    }
    let mut raw = Vec::new();
    (&mut file)
        .take((MAX_POLICY_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| fail("cannot read policy"))?;
    let after = file.metadata().map_err(|_| fail("cannot recheck policy"))?;
    if raw.len() > MAX_POLICY_BYTES
        || raw.len() as u64 != before.len()
        || !after.is_file()
        || after.nlink() != 1
        || before.len() != after.len()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
    {
        return Err(fail("policy changed while taking bounded snapshot"));
    }
    Ok(raw)
}
fn hash(bytes: &[u8]) -> Result<String, String> {
    // Existing trusted host build hashing utility; no shell, raw policy syntax,
    // executable artifact, nft or kernel networking action.
    super::digest_bytes(bytes).map_err(|_| fail("SHA-256 unavailable"))
}
fn report(
    policy: &GatewayPolicy,
    raw: &[u8],
    canonical: &str,
    nft: &str,
) -> Result<(String, String), String> {
    let rule_rows = policy
        .rules()
        .iter()
        .map(|r| {
            format!(
                "{{\"protocol\":\"{}\",\"destination\":\"{}\",\"ports\":\"{}\"}}",
                r.protocol(),
                r.destination(),
                r.ports()
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let base=format!(concat!(
      "{{\n  \"format\": \"xeo-gateway-offline-plan-v1\",\n",
      "  \"policy_version\": \"xeo-gateway-v1\",\n",
      "  \"compiler_version\": \"{}\",\n",
      "  \"source_sha256\": \"{}\",\n",
      "  \"canonical_policy_sha256\": \"{}\",\n",
      "  \"nft_rules_sha256\": \"{}\",\n",
      "  \"ingress\": \"{}\",\n  \"egress\": \"{}\",\n  \"lan\": \"{}\",\n",
      "  \"nat\": \"ipv4-masquerade-only\",\n  \"ipv6_forward\": \"deny\",\n",
      "  \"forward_default\": \"drop\",\n  \"allow\": [{}],\n",
      "  \"required_conntrack_max\": {},\n  \"conntrack_limit_enforced\": false,\n",
      "  \"kernel_validated\": false,\n  \"kernel_applied\": false,\n  \"host_network_modified\": false,\n",
      "  \"preconditions\": [\"dedicated isolated namespace, initially disabled forwarding and empty connection tracking\",",
      "\"verify exact interface identities, addresses, routes and no competing hooks, tables, flowtables, helpers or NAT mappings\",",
      "\"separately verified namespace conntrack bound, strict TCP tracking and reviewed timeout/resource limits\",",
      "\"separately authorized privileged provisioner validates kernel syntax and atomic new-table transaction; verify effective state before enabling forwarding\"],\n",
      "  \"limitations\": [\"offline artifact only; no actual kernel syntax, application, route, rollback, state or NAT data-plane proof\",",
      "\"IPv4 TCP/UDP outbound masquerade only; no static SNAT, DNAT, IPv6 forwarding, related traffic, general routing, or global routability claim\",",
      "\"new tables only; no update, delete or flush of existing rules; no ordinary application gateway authority\",",
      "\"artifact publication requires caller-owned stable output parent; no hostile same-UID or crash durability guarantee\"]\n}}\n"),
      env!("CARGO_PKG_VERSION"),hash(raw)?,hash(canonical.as_bytes())?,hash(nft.as_bytes())?,policy.ingress(),policy.egress(),policy.lan(),rule_rows,policy.conntrack_max());
    let plan_hash = hash(base.as_bytes())?;
    let report = format!(
        "{},\n  \"plan_sha256\": \"{plan_hash}\"\n}}\n",
        base.strip_suffix("\n}\n").expect("fixed report")
    );
    Ok((report, plan_hash))
}
struct Stage<'a> {
    parent: &'a File,
    dir: File,
    name: CString,
    published: bool,
}
impl<'a> Stage<'a> {
    fn new(parent: &'a File) -> Result<Self, String> {
        for n in 0..128 {
            let name = CString::new(format!(".xeo-gateway-{}-{n}", std::process::id())).unwrap();
            // Exclusive directory creation under anchored caller-owned parent.
            if unsafe { mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::AlreadyExists {
                    continue;
                }
                return Err(fail("cannot create private gateway staging directory"));
            }
            let dir = match open(parent, &name, O_RDONLY | O_DIRECTORY, 0) {
                Ok(dir) => dir,
                Err(_) => {
                    let _ = unsafe { unlinkat(parent.as_raw_fd(), name.as_ptr(), AT_REMOVEDIR) };
                    return Err(fail("cannot open gateway staging directory"));
                }
            };
            let stage = Self {
                parent,
                dir,
                name,
                published: false,
            };
            let m = stage
                .dir
                .metadata()
                .map_err(|_| fail("cannot inspect gateway staging directory"))?;
            if !m.is_dir() || m.uid() != unsafe { geteuid() } || m.mode() & 0o777 != 0o700 {
                return Err(fail("gateway staging directory is not private"));
            }
            return Ok(stage);
        }
        Err(fail("cannot allocate private gateway staging directory"))
    }
    fn write(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        let name = CString::new(name).unwrap();
        let mut f = open(&self.dir, &name, O_WRONLY | O_CREAT | O_EXCL, 0o600)
            .map_err(|_| fail("cannot exclusively create gateway artifact"))?;
        f.write_all(bytes)
            .and_then(|_| f.sync_all())
            .map_err(|_| fail("cannot write complete gateway artifact"))
    }
    fn publish(&mut self, name: &CString) -> Result<(), String> {
        self.dir
            .sync_all()
            .map_err(|_| fail("cannot sync complete staged artifacts"))?;
        // Atomic same-directory rename with kernel no-replace flag. A prior
        // final entry (including a symlink) or a concurrent winner is never
        // overwritten. On unsupported kernel/filesystem, refuse publication.
        if unsafe {
            renameat2(
                self.parent.as_raw_fd(),
                self.name.as_ptr(),
                self.parent.as_raw_fd(),
                name.as_ptr(),
                RENAME_NOREPLACE,
            )
        } != 0
        {
            return Err(fail(
                "cannot publish new gateway directory without replacing an existing entry",
            ));
        }
        self.published = true;
        // No assertion of crash/power-loss durability; publication is atomic
        // in the running filesystem, not an external policy transaction.
        Ok(())
    }
}
impl Drop for Stage<'_> {
    fn drop(&mut self) {
        if !self.published {
            for name in NAMES {
                let n = CString::new(name).unwrap();
                let _ = unsafe { unlinkat(self.dir.as_raw_fd(), n.as_ptr(), 0) };
            }
            let _ = unsafe { unlinkat(self.parent.as_raw_fd(), self.name.as_ptr(), AT_REMOVEDIR) };
        }
    }
}
pub(super) fn execute(args: &[OsString]) -> Result<i32, String> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err(fail("offline gateway planner requires Linux x86_64 host"));
    }
    let check = args.len() == 2 && args[0] == "check";
    let plan = args.len() == 4 && args[0] == "plan" && args[2] == "--output";
    if !(check || plan) {
        return Err(fail("usage: xeo gateway check POLICY | xeo gateway plan POLICY --output NEW_DIR (offline only)"));
    }
    let raw = read_policy(Path::new(&args[1]))?;
    let text = std::str::from_utf8(&raw).map_err(|_| fail("policy must be UTF-8 ASCII"))?;
    let policy = GatewayPolicy::parse(text)?;
    if check {
        println!(
            "Checked {} exact IPv4 masquerade allow rule(s); offline only; no kernel actions.",
            policy.rules().len()
        );
        return Ok(0);
    }
    let canonical = policy.canonical();
    let nft = policy.nft_rules();
    let (report, hash) = report(&policy, &raw, &canonical, &nft)?;
    let (parent, name) = parent(&PathBuf::from(&args[3]))?;
    let m = parent
        .metadata()
        .map_err(|_| fail("cannot inspect output parent"))?;
    if m.uid() != unsafe { geteuid() } || m.mode() & 0o022 != 0 {
        return Err(fail(
            "output parent must be caller-owned and not group/other writable",
        ));
    }
    let mut stage = Stage::new(&parent)?;
    for (name, bytes) in
        NAMES
            .into_iter()
            .zip([canonical.as_bytes(), nft.as_bytes(), report.as_bytes()])
    {
        stage.write(name, bytes)?;
    }
    stage.publish(&name)?;
    println!("Offline gateway plan published; plan_sha256={hash}; no kernel validation, application or host networking changes.");
    Ok(0)
}
