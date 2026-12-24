//! Host-side discovery and immutable policy evidence. No generated application
//! reads a xeo.toml or JSON report at runtime.
use std::{
    fs::{self, OpenOptions},
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
};
use xeo_compiler::manifest::{Manifest, MAX_MANIFEST_BYTES};

// Linux UAPI O_NOFOLLOW differs between x86 and AArch64. Keep the
// nonblocking regular-file/inode checks and use the actual native flags.
// AArch64: asm/fcntl.h O_NOFOLLOW 0x8000; 0x20000 is O_LARGEFILE.
// x86_64: asm-generic/fcntl.h O_NOFOLLOW 0x20000.
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub(crate) const SECURE_READ_FLAGS: i32 = 0x8000 | 0x800;
#[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
pub(crate) const SECURE_READ_FLAGS: i32 = 0x20000 | 0x800;

pub struct ManifestInput {
    pub path: PathBuf,
    pub manifest: Manifest,
    pub raw: Vec<u8>,
}
fn fail(msg: impl AsRef<str>) -> String {
    format!("error[SEC-004]: {}", msg.as_ref())
}

/// Reject symlink path components instead of silently looking for a policy
/// in a different physical directory. Ordinary relative paths are accepted.
pub fn canonical_source(path: &Path) -> Result<PathBuf, String> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| fail(e.to_string()))?
            .join(path)
    };
    let mut prefix = PathBuf::new();
    for component in absolute.components() {
        prefix.push(component.as_os_str());
        if matches!(component, Component::Normal(_)) {
            let meta = fs::symlink_metadata(&prefix)
                .map_err(|e| fail(format!("cannot inspect source path: {e}")))?;
            if meta.file_type().is_symlink() {
                return Err(fail("symlink source path components are unsupported"));
            }
        }
    }
    let canonical =
        fs::canonicalize(&absolute).map_err(|e| fail(format!("cannot resolve source: {e}")))?;
    let meta = fs::symlink_metadata(&canonical)
        .map_err(|e| fail(format!("cannot inspect source: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(fail("source must be a regular file"));
    }
    Ok(canonical)
}

pub fn discover_raw(source_dir: &Path) -> Result<Option<(PathBuf, Vec<u8>)>, String> {
    let mut immediate = None;
    for (depth, base) in source_dir.ancestors().enumerate() {
        let candidate = base.join("xeo.toml");
        match fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if depth != 0 {
                    return Err(fail("ancestor xeo.toml is outside the supported immediate source project directory; refusing ambiguous or inherited policy"));
                }
                if !meta.file_type().is_file() {
                    return Err(fail("xeo.toml must be a regular non-symlink file"));
                }
                immediate = Some((candidate, meta));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(fail(format!("cannot inspect xeo.toml: {e}"))),
        }
    }
    let Some((path, meta)) = immediate else {
        return Ok(None);
    };
    // Linux O_NOFOLLOW and O_NONBLOCK: never follow a swapped final symlink
    // or block reading a replaced FIFO. Verify opened inode and file type.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(SECURE_READ_FLAGS)
        .open(&path)
        .map_err(|e| fail(format!("cannot read xeo.toml: {e}")))?;
    let opened = file
        .metadata()
        .map_err(|e| fail(format!("cannot inspect opened xeo.toml: {e}")))?;
    if !opened.file_type().is_file() || opened.dev() != meta.dev() || opened.ino() != meta.ino() {
        return Err(fail(
            "xeo.toml changed while opening; retry with stable source",
        ));
    }
    let mut raw = Vec::new();
    file.take((MAX_MANIFEST_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| fail(format!("cannot read xeo.toml: {e}")))?;
    if raw.len() > MAX_MANIFEST_BYTES {
        return Err(fail("xeo.toml exceeds 16 KiB limit"));
    }
    Ok(Some((path, raw)))
}
pub fn discover(source_dir: &Path) -> Result<Option<ManifestInput>, String> {
    let Some((path, raw)) = discover_raw(source_dir)? else {
        return Ok(None);
    };
    let text = std::str::from_utf8(&raw).map_err(|_| fail("xeo.toml must be valid UTF-8"))?;
    let manifest = Manifest::parse(text).map_err(fail)?;
    Ok(Some(ManifestInput {
        path,
        manifest,
        raw,
    }))
}

/// Append exact canonical policy and its validated SHA-256 hex fingerprint to
/// a read-only loaded section (all assembly bytes are numeric constants).
pub fn embed(asm: &mut String, canonical: &[u8], hash: &str) -> Result<Vec<u8>, String> {
    if hash.len() != 64
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(fail("invalid canonical policy digest"));
    }
    let mut evidence = b"XEO_CAPABILITY_POLICY_V1\0".to_vec();
    evidence.extend_from_slice(canonical);
    evidence.push(0);
    evidence.extend_from_slice(hash.as_bytes());
    evidence.push(0);
    asm.push_str("\n.section .rodata\n.balign 8\n.Lxeo_capability_policy:\n");
    for chunk in evidence.chunks(32) {
        asm.push_str("  .byte ");
        asm.push_str(
            &chunk
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        );
        asm.push('\n');
    }
    Ok(evidence)
}

pub fn read_source(path: &Path) -> Result<String, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| fail(format!("cannot inspect source: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(fail("source must be regular non-symlink file"));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(SECURE_READ_FLAGS)
        .open(path)
        .map_err(|e| fail(format!("cannot read source: {e}")))?;
    let opened = file
        .metadata()
        .map_err(|e| fail(format!("cannot inspect opened source: {e}")))?;
    if !opened.file_type().is_file() || opened.dev() != meta.dev() || opened.ino() != meta.ino() {
        return Err(fail(
            "source changed while opening; retry with stable source",
        ));
    }
    let mut raw = Vec::new();
    file.take(256 * 1024 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| fail(format!("cannot read source: {e}")))?;
    if raw.len() > 256 * 1024 {
        return Err("error[LEX-004]: source exceeds 256 KiB MVP limit".into());
    }
    String::from_utf8(raw).map_err(|_| "error[CLI-002]: source must be valid UTF-8".into())
}

/// Read one explicitly validated sibling HTML file, not an arbitrary path.
/// As elsewhere in this bootstrap, the build tree must remain stable/trusted.
pub fn read_asset(source_dir: &Path, name: &str) -> Result<String, String> {
    if !xeo_compiler::valid_site_asset_name(name) {
        return Err("asset name is outside the supported literal basename grammar".into());
    }
    let path = source_dir.join(name);
    let meta =
        fs::symlink_metadata(&path).map_err(|e| format!("cannot inspect static asset: {e}"))?;
    if !meta.file_type().is_file() || meta.nlink() != 1 {
        return Err("static asset must be a regular non-symlink single-link file".into());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(SECURE_READ_FLAGS)
        .open(&path)
        .map_err(|e| format!("cannot open static asset: {e}"))?;
    let opened = file
        .metadata()
        .map_err(|e| format!("cannot inspect opened static asset: {e}"))?;
    if !opened.file_type().is_file()
        || opened.nlink() != 1
        || opened.dev() != meta.dev()
        || opened.ino() != meta.ino()
    {
        return Err("static asset changed while opening; retry with stable source".into());
    }
    let mut bytes = Vec::new();
    file.take((xeo_compiler::MAX_ASSET_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read static asset: {e}"))?;
    if bytes.is_empty() || bytes.len() > xeo_compiler::MAX_ASSET_BYTES {
        return Err("static asset requires 1..16384 UTF-8 bytes".into());
    }
    String::from_utf8(bytes).map_err(|_| "static asset must be valid UTF-8".into())
}

pub fn embed_asset(
    asm: &mut String,
    name: &str,
    len: usize,
    hash: &str,
) -> Result<Vec<u8>, String> {
    if !xeo_compiler::valid_site_asset_name(name)
        || !(1..=xeo_compiler::MAX_ASSET_BYTES).contains(&len)
        || hash.len() != 64
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err("error[ASSET-001]: invalid asset evidence".into());
    }
    let evidence = format!("XEO_EMBEDDED_ASSET_V1\0{name}\0{len}\0{hash}\0").into_bytes();
    asm.push_str("\n.section .rodata\n.balign 8\n");
    for chunk in evidence.chunks(32) {
        asm.push_str("  .byte ");
        asm.push_str(
            &chunk
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        );
        asm.push('\n');
    }
    Ok(evidence)
}

pub fn embed_site_manifest(
    asm: &mut String,
    canonical: &[u8],
    hash: &str,
) -> Result<Vec<u8>, String> {
    if hash.len() != 64
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err("error[ASSET-001]: invalid site manifest digest".into());
    }
    let mut evidence = b"XEO_EMBEDDED_SITE_V1\0".to_vec();
    evidence.extend_from_slice(canonical);
    evidence.push(0);
    evidence.extend_from_slice(hash.as_bytes());
    evidence.push(0);
    asm.push_str("\n.section .rodata\n.balign 8\n");
    for chunk in evidence.chunks(32) {
        asm.push_str("  .byte ");
        asm.push_str(
            &chunk
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        );
        asm.push('\n');
    }
    Ok(evidence)
}

pub fn embed_finite_proof(
    asm: &mut String,
    canonical: &[u8],
    hash: &str,
) -> Result<Vec<u8>, String> {
    if hash.len() != 64
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err("error[VERIFY-004]: invalid proof evidence digest".into());
    }
    let mut evidence = if canonical.starts_with(b"xeo-checked-contracts-v5\n") {
        b"XEO_CHECKED_CONTRACTS_V5\0".to_vec()
    } else if canonical.starts_with(b"xeo-checked-contracts-v4\n") {
        b"XEO_CHECKED_CONTRACTS_V4\0".to_vec()
    } else if canonical.starts_with(b"xeo-checked-contracts-v3\n") {
        b"XEO_CHECKED_CONTRACTS_V3\0".to_vec()
    } else if canonical.starts_with(b"xeo-finite-model-v2\n") {
        b"XEO_FINITE_PROOF_V2\0".to_vec()
    } else if canonical.starts_with(b"xeo-finite-model-v1\n") {
        b"XEO_FINITE_PROOF_V1\0".to_vec()
    } else {
        return Err("error[VERIFY-004]: unsupported proof evidence format".into());
    };
    evidence.extend_from_slice(canonical);
    evidence.push(0);
    evidence.extend_from_slice(hash.as_bytes());
    evidence.push(0);
    asm.push_str("\n.section .rodata\n.balign 8\n");
    for chunk in evidence.chunks(32) {
        asm.push_str("  .byte ");
        asm.push_str(
            &chunk
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        );
        asm.push('\n');
    }
    Ok(evidence)
}
