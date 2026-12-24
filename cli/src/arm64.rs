//! Host-side, explicitly selected Linux little-endian AArch64 build path.
//! Keep the legacy x86 linker and evidence path unchanged. Cross-build only on
//! Linux x86_64; execution never automatically invokes an emulator.
use std::{fs, path::Path, process::Command};

pub(crate) const fn native_host() -> bool {
    cfg!(all(
        target_os = "linux",
        target_arch = "aarch64",
        target_endian = "little"
    ))
}
pub(crate) const fn x86_host() -> bool {
    cfg!(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_endian = "little"
    ))
}

pub(crate) fn link(assembly: &Path, object: &Path, exe: &Path, stdout: bool) -> Result<(), String> {
    let (assembler, linker) = if native_host() {
        ("as", "ld")
    } else if x86_host() {
        ("aarch64-linux-gnu-as", "aarch64-linux-gnu-ld")
    } else {
        return Err(
            "error[TARGET-001]: ARM64 builds require little-endian Linux x86_64 or AArch64 host"
                .into(),
        );
    };
    super::tool(
        Command::new(assembler).arg("-o").arg(object).arg(assembly),
        "GNU AArch64 assembler (no fallback)",
    )?;
    super::tool(
        Command::new(linker)
            .args([
                "-m",
                "aarch64linux",
                "--build-id=none",
                "-static",
                "-z",
                "noexecstack",
                "-s",
                "-o",
            ])
            .arg(exe)
            .arg(object),
        "GNU AArch64 linker (no fallback)",
    )?;
    let bytes = fs::read(exe).map_err(|e| e.to_string())?;
    validate_elf_bytes(&bytes)?;
    validate_embedded_policy(&bytes, stdout)
}

/// Only ET_EXEC, ELF64 LE EM_AARCH64, actual entry within an executable
/// non-writable load segment, no interpreter or dynamic segment, no W+X,
/// explicit non-executable GNU_STACK. Validate program-header ranges before
/// indexing. This checks the output, not an assumption about executable names.
fn validate_elf_bytes(b: &[u8]) -> Result<(), String> {
    fn bad() -> String {
        "error[BUILD-004]: generated image is not a valid static little-endian AArch64 ELF".into()
    }
    fn get16(b: &[u8], off: usize) -> u16 {
        u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
    }
    fn get32(b: &[u8], off: usize) -> u32 {
        u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
    }
    fn get64(b: &[u8], off: usize) -> u64 {
        u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
    }
    if b.len() < 64
        || &b[..7] != b"\x7fELF\x02\x01\x01"
        || get16(b, 16) != 2
        || get16(b, 18) != 183
        || get32(b, 20) != 1
        || get16(b, 52) != 64
        || get16(b, 54) != 56
    {
        return Err(bad());
    }
    let entry = get64(b, 24);
    let phoff = usize::try_from(get64(b, 32)).map_err(|_| bad())?;
    let n = usize::from(get16(b, 56));
    if n == 0
        || phoff < 64
        || entry & 3 != 0
        || phoff
            .checked_add(n.checked_mul(56).ok_or_else(bad)?)
            .ok_or_else(bad)?
            > b.len()
    {
        return Err(bad());
    }
    let mut real_entry = false;
    let mut stack = false;
    let mut loads: Vec<(u64, u64)> = Vec::new();
    for j in 0..n {
        let off = phoff + 56 * j;
        let kind = get32(b, off);
        let flags = get32(b, off + 4);
        let fileoff = get64(b, off + 8);
        let vaddr = get64(b, off + 16);
        let filesz = get64(b, off + 32);
        let memsz = get64(b, off + 40);
        if kind == 2 || kind == 3 {
            return Err(bad()); // PT_DYNAMIC, PT_INTERP
        }
        if kind == 0x6474e551 {
            if stack || flags & 1 != 0 {
                return Err(bad());
            }
            stack = true;
        }
        if kind == 1 {
            if flags & 2 != 0
                || filesz > memsz
                || fileoff.checked_add(filesz).ok_or_else(bad)? > b.len() as u64
            {
                return Err(bad());
            }
            // The closed console model has no writable image data. Reject all
            // writable PT_LOAD segments, not merely W+X segments, avoiding
            // writable/executable page alias even on 16/64 KiB ARM kernels.
            // Entry must designate aligned, file-backed executable bytes,
            // not BSS or an unrelated memory-only region.
            let file_end = vaddr.checked_add(filesz).ok_or_else(bad)?;
            let mem_end = vaddr.checked_add(memsz).ok_or_else(bad)?;
            if memsz != 0 {
                if loads.iter().any(|&(a, z)| vaddr < z && a < mem_end) {
                    return Err(bad());
                }
                loads.push((vaddr, mem_end));
            }
            if flags & 1 != 0 && entry >= vaddr && entry.checked_add(4).ok_or_else(bad)? <= file_end
            {
                real_entry = true;
            }
        }
    }
    if !stack || !real_entry {
        return Err(bad());
    }
    Ok(())
}

/// Confirm the exact filter and its native sock_fprog descriptor are actually
/// loaded into a non-writable segment, and the pointer resolves to the filter.
/// Called only after the architecture/program-header validation succeeded.
fn validate_embedded_policy(b: &[u8], stdout: bool) -> Result<(), String> {
    let bad = || {
        "error[BUILD-004]: exact AArch64 seccomp filter or read-only sock_fprog missing from executable".to_owned()
    };
    let get64 = |off: usize| u64::from_le_bytes(b[off..off + 8].try_into().unwrap());
    let phoff = get64(32) as usize;
    let n = u16::from_le_bytes(b[56..58].try_into().unwrap()) as usize;
    let filter = xeo_compiler::aarch64::expected_filter_bytes(stdout);
    let mut matches = 0;
    for j in 0..n {
        let h = phoff + 56 * j;
        let kind = u32::from_le_bytes(b[h..h + 4].try_into().unwrap());
        let flags = u32::from_le_bytes(b[h + 4..h + 8].try_into().unwrap());
        if kind != 1 || flags & 2 != 0 || flags & 4 == 0 {
            continue;
        }
        let file_start = get64(h + 8) as usize;
        let len = get64(h + 32) as usize;
        let va = get64(h + 16);
        let segment = &b[file_start..file_start + len];
        for (i, candidate) in segment.windows(filter.len() + 16).enumerate() {
            if candidate[..filter.len()] != filter {
                continue;
            }
            let descriptor = &candidate[filter.len()..];
            let length = u16::from_le_bytes(descriptor[..2].try_into().unwrap());
            let pointer = u64::from_le_bytes(descriptor[8..16].try_into().unwrap());
            let filter_va = va.checked_add(i as u64).ok_or_else(bad)?;
            if length as usize == filter.len() / 8
                && descriptor[2..8] == [0; 6]
                && pointer == filter_va
                && pointer % 8 == 0
            {
                matches += 1;
            }
        }
    }
    if matches != 1 {
        return Err(bad());
    }
    Ok(())
}

pub(crate) fn security_report(
    sha: &str,
    mode: &str,
    approved_json: &str,
    raw_hash_json: &str,
    canonical_hash_json: &str,
    embedded: bool,
    stdout: bool,
) -> String {
    let syscalls = if stdout {
        r#"["write(fd=1)", "exit"]"#
    } else {
        r#"["exit"]"#
    };
    format!(
        r#"{{
  "profile": "console-bootstrap",
  "target": "linux-aarch64",
  "executable_sha256": "{sha}",
  "manifest_mode": "{mode}",
  "manifest_stdout_approved": {approved_json},
  "manifest_source_sha256": {raw_hash_json},
  "effective_manifest_sha256": {canonical_hash_json},
  "manifest_fingerprint_embedded": {embedded},
  "stdout_authorized": {stdout},
  "policy": "deny_by_default",
  "manifest_inbound_tcp_approved": null,
  "inbound_tcp_ports": [],
  "inbound_bind_address": null,
  "outbound": [],
  "filesystem_read": [],
  "filesystem_write": [],
  "environment_access": [],
  "subprocesses": false,
  "post_startup_syscalls": {syscalls},
  "enforcement": "Linux no_new_privs and seccomp-BPF, AUDIT_ARCH_AARCH64 check, exact syscall and full 64-bit stdout descriptor allowlist",
  "startup_failure_exit": 125,
  "policy_embedded_in_executable": true,
  "native_kernel_validation": "requires separate real Linux AArch64 acceptance",
  "limitations": ["Experimental immutable-value console subset only; no listener, database, escaping or local references, ownership, arena, heap, exception or contract backend", "Console stdout may be any inherited fd 1 authorized by the launcher", "No general resource limits or wall-clock scheduling guarantee", "No separate runtime self-verification of sidecar integrity"]
}}
"#
    )
}

pub(crate) fn verification_report(sha: &str) -> String {
    format!(
        r#"{{
  "target": "linux-aarch64",
  "executable_sha256": "{sha}",
  "static_checks_performed": ["lexer", "parser", "name_resolution", "concrete_type_checking", "integer_literal_range_check", "mutable_binding_check", "conservative_return_analysis", "console_import_check", "capability_manifest_check", "closed_AArch64_typed_IR_whitelist", "whole_value_frame_and_argument_slot_type_checks", "static_ELF_architecture_and_segment_validation"],
  "runtime_checks": ["fixed-width signed and unsigned checked arithmetic", "division by zero", "checked numeric conversions", "seccomp startup success"],
  "formal_verification": "unsupported in AArch64 subset",
  "proven_properties": [],
  "unsupported": ["full language native parity", "native contract proof or precondition evidence", "unsupported array forms and local/escaping references", "ownership, arenas and heap", "recoverable exceptions", "network and database profiles"],
  "native_kernel_validation": "requires separate real Linux AArch64 acceptance"
}}
"#
    )
}
pub(crate) fn sbom(sha: &str) -> String {
    format!(
        r#"{{
  "format": "xeo-bootstrap-inventory-v1",
  "target": "linux-aarch64",
  "executable_sha256": "{sha}",
  "components": [{{"name":"Xeo generated AArch64 machine code and console runtime","version":"{}"}}],
  "dynamically_linked_libraries": [],
  "note": "minimal native component inventory, not a full SPDX/CycloneDX package SBOM"
}}
"#,
        env!("CARGO_PKG_VERSION")
    )
}
pub(crate) fn provenance(
    sha: &str,
    source_hash: &str,
    mode: &str,
    raw_hash_json: &str,
    canonical_hash_json: &str,
) -> String {
    format!(
        r#"{{
  "format": "xeo-bootstrap-provenance-v1",
  "target": "linux-aarch64",
  "executable_sha256": "{sha}",
  "source_sha256": "{source_hash}",
  "manifest_mode": "{mode}",
  "manifest_source_sha256": {raw_hash_json},
  "effective_manifest_sha256": {canonical_hash_json},
  "compiler_version":"{}",
  "backend":"typed IR to AArch64 assembly, GNU AArch64 as and ld",
  "signed_attestation": false
}}
"#,
        env!("CARGO_PKG_VERSION")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put16(b: &mut [u8], off: usize, v: u16) {
        b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn sample() -> Vec<u8> {
        let mut b = vec![0u8; 256];
        b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        put16(&mut b, 16, 2);
        put16(&mut b, 18, 183);
        put32(&mut b, 20, 1);
        put64(&mut b, 24, 0x4000b0);
        put64(&mut b, 32, 64);
        put16(&mut b, 52, 64);
        put16(&mut b, 54, 56);
        put16(&mut b, 56, 2);
        put32(&mut b, 64, 1);
        put32(&mut b, 68, 5);
        put64(&mut b, 80, 0x400000);
        put64(&mut b, 96, 256);
        put64(&mut b, 104, 256);
        put32(&mut b, 120, 0x6474e551);
        put32(&mut b, 124, 6);
        b
    }
    #[test]
    fn rejects_wrong_machine_dynamic_wx_unbacked_entry_and_stack() {
        let b = sample();
        assert!(validate_elf_bytes(&b).is_ok());
        for (off, value, width) in [
            (18, 62, 2),
            (64, 3, 4),
            (64, 2, 4),
            (68, 7, 4),
            (68, 6, 4),
            (124, 7, 4),
            (120, 0, 4),
            (32, u64::MAX, 8),
            (24, 0x4000b1, 8),
            (24, 0x400100, 8),
            (96, 512, 8),
        ] {
            let mut mutated = b.clone();
            match width {
                2 => put16(&mut mutated, off, value as u16),
                4 => put32(&mut mutated, off, value as u32),
                _ => put64(&mut mutated, off, value),
            }
            assert!(
                validate_elf_bytes(&mutated).is_err(),
                "accepted mutated offset {off}"
            );
        }
    }
    #[test]
    fn linked_filter_bytes_and_descriptor_are_required() {
        for stdout in [false, true] {
            let mut b = sample();
            b.resize(512, 0);
            put64(&mut b, 96, 512);
            put64(&mut b, 104, 512);
            let filter = xeo_compiler::aarch64::expected_filter_bytes(stdout);
            let off = 256;
            b[off..off + filter.len()].copy_from_slice(&filter);
            let fp = off + filter.len();
            put16(&mut b, fp, (filter.len() / 8) as u16);
            put64(&mut b, fp + 8, 0x400000 + off as u64);
            validate_elf_bytes(&b).unwrap();
            validate_embedded_policy(&b, stdout).unwrap();
            assert!(validate_embedded_policy(&b, !stdout).is_err());
            let mut broken = b.clone();
            put64(&mut broken, fp + 8, 0x400000 + off as u64 + 8);
            assert!(validate_embedded_policy(&broken, stdout).is_err());
            let mut broken = b.clone();
            broken[off + 4] ^= 1;
            assert!(validate_embedded_policy(&broken, stdout).is_err());
            let mut broken = b.clone();
            broken[fp + 2] = 1;
            assert!(validate_embedded_policy(&broken, stdout).is_err());
        }
    }
}
