//! Conservative verifier of the exact generated Linux x86-64 static-link
//! profile, not a general-purpose ELF loader. No unchecked file/range math.
use std::{
    fs::{self, OpenOptions},
    io::Read,
    ops::Range,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
const PAGE: u64 = 4096;
const MAX_IMAGE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_MAPPED_BYTES: u64 = 64 * 1024 * 1024;
const USER_END: u64 = 0x0000_8000_0000_0000; // conservative LA48 user half
const R: u32 = 4;
const RX: u32 = 5;
const RW: u32 = 6;
const PT_LOAD: u32 = 1;
const PT_GNU_STACK: u32 = 0x6474e551;
fn bad(reason: &str) -> String {
    format!("error[BUILD-004]: generated static x86_64 ELF rejected: {reason}")
}
fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
fn up(n: u64) -> Result<u64, String> {
    n.checked_add(PAGE - 1)
        .map(|v| v & !(PAGE - 1))
        .ok_or_else(|| bad("page-rounded range overflow"))
}
fn overlap(a: &Range<u64>, b: &Range<u64>) -> bool {
    a.start < a.end && b.start < b.end && a.start < b.end && b.start < a.end
}
#[derive(Debug)]
pub(super) struct ValidatedImage {
    bytes: Vec<u8>,
    readonly: Vec<Range<usize>>,
}
impl ValidatedImage {
    /// Require the exact expected evidence wholly inside a file-backed R-only
    /// LOAD, not just somewhere in the file or an unloaded section.
    pub(super) fn contains_readonly(&self, evidence: &[u8]) -> bool {
        !evidence.is_empty()
            && self.readonly.iter().any(|r| {
                self.bytes[r.clone()]
                    .windows(evidence.len())
                    .any(|w| w == evidence)
            })
    }
}
pub(super) fn read_and_validate(p: &Path) -> Result<ValidatedImage, String> {
    let meta = fs::symlink_metadata(p).map_err(|_| bad("cannot inspect image"))?;
    if !meta.file_type().is_file() || meta.nlink() != 1 || meta.len() > MAX_IMAGE_BYTES {
        return Err(bad("image must be bounded regular single-link file"));
    }
    // Same stable private build-tree assumption as surrounding assembly/link.
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(0x20000 | 0x800)
        .open(p)
        .map_err(|_| bad("cannot open image"))?;
    let opened = f
        .metadata()
        .map_err(|_| bad("cannot inspect opened image"))?;
    if !opened.file_type().is_file()
        || opened.nlink() != 1
        || opened.dev() != meta.dev()
        || opened.ino() != meta.ino()
        || opened.len() != meta.len()
    {
        return Err(bad("image changed while opening"));
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    f.take(MAX_IMAGE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| bad("cannot read image"))?;
    if bytes.len() as u64 != opened.len() {
        return Err(bad("image changed while reading"));
    }
    let readonly = validate_layout(&bytes)?;
    Ok(ValidatedImage { bytes, readonly })
}
fn validate_layout(b: &[u8]) -> Result<Vec<Range<usize>>, String> {
    let size = u64::try_from(b.len()).map_err(|_| bad("image length overflow"))?;
    if !(64..=MAX_IMAGE_BYTES).contains(&size) {
        return Err(bad("image size outside generated profile"));
    }
    if &b[..7] != b"\x7fELF\x02\x01\x01"
        || !matches!(b[7], 0 | 3)
        || b[8..16].iter().any(|v| *v != 0)
        || u16_at(b, 16) != 2
        || u16_at(b, 18) != 62
        || u32_at(b, 20) != 1
        || u32_at(b, 48) != 0
        || u16_at(b, 52) != 64
        || u16_at(b, 54) != 56
    {
        return Err(bad(
            "ELF64 little-endian ET_EXEC x86-64 header/version/size mismatch",
        ));
    }
    let entry = u64_at(b, 24);
    let phoff = u64_at(b, 32);
    let phnum = u64::from(u16_at(b, 56));
    if phoff < 64 || phoff % 8 != 0 || !(2..=64).contains(&phnum) {
        return Err(bad("invalid/beyond-limit program header table"));
    }
    let ph_end = phoff
        .checked_add(
            phnum
                .checked_mul(56)
                .ok_or_else(|| bad("program header size overflow"))?,
        )
        .ok_or_else(|| bad("program header range overflow"))?;
    if ph_end > size {
        return Err(bad("program header table outside file"));
    }
    // Sections do not authorize memory. Also reject malformed section table
    // bounds; support a legitimately absent section table.
    let shoff = u64_at(b, 40);
    let shentsize = u16_at(b, 58);
    let shnum = u64::from(u16_at(b, 60));
    let shstr = u64::from(u16_at(b, 62));
    if shoff == 0 {
        if shnum != 0 || shstr != 0 || !matches!(shentsize, 0 | 64) {
            return Err(bad("inconsistent absent section table"));
        }
    } else {
        if shoff < 64
            || shoff % 8 != 0
            || shentsize != 64
            || !(1..=4096).contains(&shnum)
            || shstr >= shnum
        {
            return Err(bad("invalid/beyond-limit section table"));
        }
        if shoff
            .checked_add(
                shnum
                    .checked_mul(64)
                    .ok_or_else(|| bad("section header size overflow"))?,
            )
            .ok_or_else(|| bad("section header range overflow"))?
            > size
        {
            return Err(bad("section header table outside file"));
        }
    }
    let mut readonly = Vec::new();
    let mut file_ranges: Vec<(Range<u64>, Range<u64>, u32)> = Vec::new();
    let mut previous_va_end = 0;
    let mut first_va = None;
    let mut mapped = 0u64;
    let mut loads = 0;
    let mut stack = 0;
    let mut entry_hits = 0;
    let mut header_loaded = false;
    for i in 0..phnum {
        let n = usize::try_from(phoff + i * 56)
            .map_err(|_| bad("program header offset not representable"))?;
        let kind = u32_at(b, n);
        let flags = u32_at(b, n + 4);
        let off = u64_at(b, n + 8);
        let va = u64_at(b, n + 16);
        let pa = u64_at(b, n + 24);
        let filesz = u64_at(b, n + 32);
        let memsz = u64_at(b, n + 40);
        let align = u64_at(b, n + 48);
        if kind == PT_GNU_STACK {
            stack += 1;
            if stack != 1
                || flags != RW
                || off != 0
                || va != 0
                || pa != 0
                || filesz != 0
                || memsz != 0
                || align == 0
                || !align.is_power_of_two()
                || align > PAGE
            {
                return Err(bad("invalid/duplicate/non-RW GNU_STACK"));
            }
            continue;
        }
        // Closed generated profile; no PT_DYNAMIC, PT_INTERP, unexpected
        // segment type, or silently ignored mapping metadata.
        if kind != PT_LOAD {
            return Err(bad(
                "unsupported program header type (dynamic/interpreter not allowed)",
            ));
        }
        loads += 1;
        if !matches!(flags, R | RX | RW) {
            return Err(bad("LOAD permissions outside R/RX/RW; W+X forbidden"));
        }
        if va != pa
            || va < PAGE
            || va >= USER_END
            || memsz == 0
            || memsz < filesz
            || memsz > MAX_MAPPED_BYTES
        {
            return Err(bad("invalid LOAD virtual or size range"));
        }
        if flags == RX && (filesz == 0 || memsz != filesz) {
            return Err(bad("executable LOAD must be wholly file-backed"));
        }
        if align < PAGE
            || align > 2 * 1024 * 1024
            || !align.is_power_of_two()
            || off % align != va % align
            || off % PAGE != va % PAGE
        {
            return Err(bad("invalid LOAD alignment or page congruence"));
        }
        let file_end = off
            .checked_add(filesz)
            .ok_or_else(|| bad("LOAD file range overflow"))?;
        if off > size || file_end > size {
            return Err(bad("LOAD file range outside image"));
        }
        let va_end = va
            .checked_add(memsz)
            .ok_or_else(|| bad("LOAD virtual range overflow"))?;
        let page_start = va & !(PAGE - 1);
        let page_end = up(va_end)?;
        if va_end > USER_END || page_end > USER_END || page_start < previous_va_end {
            return Err(bad(
                "unordered or overlapping page-rounded LOAD virtual ranges",
            ));
        }
        let first = *first_va.get_or_insert(page_start);
        previous_va_end = page_end;
        mapped = mapped
            .checked_add(page_end - page_start)
            .ok_or_else(|| bad("LOAD mapping sum overflow"))?;
        if mapped > MAX_MAPPED_BYTES || page_end - first > MAX_MAPPED_BYTES {
            return Err(bad("LOAD memory span exceeds generated profile budget"));
        }
        // Unaligned BSS-only LOAD can still map the file-page prefix preceding
        // p_vaddr. Check even zero-file extents for executable page alias.
        let exact = off..file_end;
        let pages = (off & !(PAGE - 1))..up(file_end)?;
        if pages.start < pages.end {
            for (old_exact, old_pages, old_flags) in &file_ranges {
                if overlap(&exact, old_exact)
                    || ((flags == RX || *old_flags == RX) && overlap(&pages, old_pages))
                {
                    return Err(bad(
                        "overlapping LOAD file bytes or executable file-page alias",
                    ));
                }
            }
            // GNU ld may share a non-executable file page between adjacent
            // R and RW LOADs (disjoint bytes and virtual pages).
            file_ranges.push((exact, pages, flags));
        }
        if filesz > 0 {
            if flags == R {
                let start =
                    usize::try_from(off).map_err(|_| bad("LOAD file offset not representable"))?;
                let end = usize::try_from(file_end)
                    .map_err(|_| bad("LOAD file end not representable"))?;
                readonly.push(start..end);
                if off == 0 && file_end >= ph_end {
                    header_loaded = true;
                }
            }
            let backed_end = va
                .checked_add(filesz)
                .ok_or_else(|| bad("LOAD backed range overflow"))?;
            if flags == RX && entry >= va && entry < backed_end {
                entry_hits += 1;
            }
        }
    }
    if loads < 2 || stack != 1 || entry_hits != 1 || !header_loaded {
        return Err(bad("requires immutable loaded header, file-backed RX entry, and exactly one non-X GNU_STACK"));
    }
    Ok(readonly)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::symlink,
        process::Command,
        sync::atomic::{AtomicUsize, Ordering},
    };
    fn put16(b: &mut [u8], o: usize, v: u16) {
        b[o..o + 2].copy_from_slice(&v.to_le_bytes())
    }
    fn put32(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes())
    }
    fn put64(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_le_bytes())
    }
    fn ph(i: usize) -> usize {
        64 + i * 56
    }
    fn load(b: &mut [u8], i: usize, flags: u32, off: u64, va: u64, filesz: u64, memsz: u64) {
        let n = ph(i);
        put32(b, n, PT_LOAD);
        put32(b, n + 4, flags);
        put64(b, n + 8, off);
        put64(b, n + 16, va);
        put64(b, n + 24, va);
        put64(b, n + 32, filesz);
        put64(b, n + 40, memsz);
        put64(b, n + 48, PAGE);
    }
    fn stack(b: &mut [u8], i: usize) {
        let n = ph(i);
        b[n..n + 56].fill(0);
        put32(b, n, PT_GNU_STACK);
        put32(b, n + 4, RW);
        put64(b, n + 48, 16);
    }
    fn image() -> Vec<u8> {
        let mut b = vec![0; 0x4000];
        b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        put16(&mut b, 16, 2);
        put16(&mut b, 18, 62);
        put32(&mut b, 20, 1);
        put64(&mut b, 24, 0x401000);
        put64(&mut b, 32, 64);
        put16(&mut b, 52, 64);
        put16(&mut b, 54, 56);
        put16(&mut b, 56, 5);
        load(&mut b, 0, R, 0, 0x400000, 0x200, 0x200);
        load(&mut b, 1, RX, 0x1000, 0x401000, 0x100, 0x100);
        load(&mut b, 2, R, 0x2000, 0x402000, 0x100, 0x100);
        // Actual GNU ld raw-listener shape: benign non-executable file-page
        // sharing with adjacent R LOAD but separate VA pages and file bytes.
        load(&mut b, 3, RW, 0x2108, 0x403108, 8, 32);
        stack(&mut b, 4);
        b
    }
    #[test]
    fn exact_elf_header_program_bounds_and_entry() {
        assert!(validate_layout(&image()).is_ok());
        for (o, value) in [(4, 1), (5, 2), (6, 2), (7, 255), (8, 1), (15, 1)] {
            let mut b = image();
            b[o] = value;
            assert!(validate_layout(&b).is_err(), "ident {o}");
        }
        for (o, value) in [
            (16, 3),
            (18, 183),
            (52, 63),
            (54, 55),
            (56, 0),
            (56, 65),
            (56, 65535),
        ] {
            let mut b = image();
            put16(&mut b, o, value);
            assert!(validate_layout(&b).is_err(), "header {o} {value}");
        }
        for (o, value) in [(20, 0), (20, 2), (48, 1)] {
            let mut b = image();
            put32(&mut b, o, value);
            assert!(validate_layout(&b).is_err());
        }
        for (o, value) in [
            (24, 0),
            (24, 0x400040),
            (24, 0x401100),
            (24, 0x403108),
            (32, 63),
            (32, 65),
            (32, u64::MAX),
            (40, u64::MAX),
        ] {
            let mut b = image();
            put64(&mut b, o, value);
            assert!(validate_layout(&b).is_err(), "header {o} {value}");
        }
        let mut b = image();
        put64(&mut b, 40, 0x3ff0);
        put16(&mut b, 58, 64);
        put16(&mut b, 60, 1);
        assert!(validate_layout(&b).is_err());
        let mut b = image();
        put16(&mut b, 60, 1);
        assert!(validate_layout(&b).is_err());
        for n in [0, 1, 63, 64, ph(4) + 55] {
            let b = image();
            assert!(validate_layout(&b[..n]).is_err(), "truncated {n}");
        }
        let mut b = image();
        put64(&mut b, ph(0) + 32, 64);
        put64(&mut b, ph(0) + 40, 64);
        assert!(
            validate_layout(&b).is_err(),
            "header not wholly immutable loaded"
        );
    }
    #[test]
    fn rejects_load_permissions_mapping_aliases_sizes_and_bad_stack() {
        for flags in [0, 1, 2, 3, 7, 8, 13] {
            let mut b = image();
            put32(&mut b, ph(1) + 4, flags);
            assert!(validate_layout(&b).is_err(), "flags {flags}");
        }
        for kind in [2, 3, 4, 7, 0x6474e552] {
            let mut b = image();
            put32(&mut b, ph(2), kind);
            assert!(validate_layout(&b).is_err(), "type {kind}");
        }
        for align in [0, 1, 2048, 4097, 8191, 1u64 << 32] {
            let mut b = image();
            put64(&mut b, ph(1) + 48, align);
            assert!(validate_layout(&b).is_err(), "align {align}");
        }
        for (off, value) in [
            (8, u64::MAX),
            (8, 0x1001),
            (16, u64::MAX),
            (16, 0x401001),
            (24, 0),
            (32, u64::MAX),
            (40, 0),
            (40, 0x99),
            (40, 0x200),
        ] {
            let mut b = image();
            put64(&mut b, ph(1) + off, value);
            assert!(validate_layout(&b).is_err(), "LOAD {off} {value}");
        }
        for (off, va, fs, ms) in [
            (0x2108, 0x402108, 8, 32), // exact VA bytes disjoint, rounded pages overlap
            (0x2080, 0x403080, 8, 32), // overlapping file bytes
            (0x1108, 0x403108, 8, 32), // executable file-page alias
            (0x1108, 0x403108, 0, 32), // BSS-only unaligned executable file-page prefix
            (0x4008, 0x403008, 8, 32), // outside file
            (0x2108, 0x403108, 8, 0x10000000), // memory budget
            (0x2108, USER_END + 0x108, 8, 32), // noncanonical user range
            (0x2108, u64::MAX - 0xef7, 8, 32), // virtual overflow
        ] {
            let mut b = image();
            load(&mut b, 3, RW, off, va, fs, ms);
            assert!(
                validate_layout(&b).is_err(),
                "off={off:x} va={va:x} fs={fs} ms={ms}"
            );
        }
        let mut b = image();
        load(&mut b, 3, RW, 0x2108, 0x403108, 0, 32);
        assert!(
            validate_layout(&b).is_ok(),
            "benign nonexec zero-file prefix"
        );
        let mut b = image();
        put16(&mut b, 56, 4);
        assert!(validate_layout(&b).is_err(), "missing stack");
        let mut b = image();
        stack(&mut b, 3);
        assert!(validate_layout(&b).is_err(), "duplicate stack");
        for flags in [0, 4, 5, 7] {
            let mut b = image();
            put32(&mut b, ph(4) + 4, flags);
            assert!(validate_layout(&b).is_err(), "stack flags {flags}");
        }
        let mut b = image();
        put64(&mut b, ph(4) + 40, 4096);
        assert!(
            validate_layout(&b).is_err(),
            "unexpected stack memory declaration"
        );
    }
    #[test]
    fn immutable_file_backed_evidence_is_not_arbitrary_file_search() {
        let mut bytes = image();
        bytes[0x2020..0x2025].copy_from_slice(b"exact");
        bytes[0x1010..0x1015].copy_from_slice(b"code!");
        bytes[0x2108..0x210b].copy_from_slice(b"bad");
        bytes[0x3000..0x3007].copy_from_slice(b"unbound");
        bytes[0x20fe..0x2103].copy_from_slice(b"cross");
        let readonly = validate_layout(&bytes).unwrap();
        let v = ValidatedImage { bytes, readonly };
        assert!(v.contains_readonly(b"exact"));
        for e in [b"code!".as_slice(), b"bad", b"unbound", b"cross", b""] {
            assert!(!v.contains_readonly(e), "{e:?}");
        }
    }
    struct Temp(std::path::PathBuf);
    impl Temp {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let d = std::env::temp_dir().join(format!(
                "xeo-elf-validator-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&d).unwrap();
            Self(d)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn bounded_regular_image_path_and_actual_linked_all_emitters() {
        let dir = Temp::new();
        let p = dir.0.join("synthetic");
        fs::write(&p, image()).unwrap();
        assert!(read_and_validate(&p).is_ok());
        let link = dir.0.join("symlink");
        symlink(&p, &link).unwrap();
        assert!(read_and_validate(&link).is_err());
        let hard = dir.0.join("hardlink");
        fs::hard_link(&p, &hard).unwrap();
        assert!(read_and_validate(&p).is_err());
        fs::remove_file(hard).unwrap();
        let oversized = dir.0.join("oversized");
        fs::File::create(&oversized)
            .unwrap()
            .set_len(MAX_IMAGE_BYTES + 1)
            .unwrap();
        assert!(read_and_validate(&oversized).is_err());
        use xeo_compiler as x;
        let fp = [0xae; 32];
        let app = x::db::parse_application(include_str!(
            "../../examples/postgresql_native/assertion.xeo"
        ))
        .unwrap();
        let handler = x::db::parse_application(include_str!(
            "../../examples/postgresql_native_handler/apply.xeo"
        ))
        .unwrap();
        let write = x::db::parse_write_application(include_str!(
            "../../examples/postgresql_native_transaction/atomic.xeo"
        ))
        .unwrap();
        let catch = x::db::parse_write_application(include_str!(
            "../../examples/postgresql_native_rollback/catch.xeo"
        ))
        .unwrap();
        let staged = x::db::parse_write_application(include_str!(
            "../../examples/postgresql_native_staged/inner_catch.xeo"
        ))
        .unwrap();
        let mixed = x::db::parse_mixed_application(include_str!(
            "../../examples/postgresql_native_mixed/derived_invoice.xeo"
        ))
        .unwrap();
        let ordered = x::db::parse_ordered_application(include_str!(
            "../../examples/postgresql_native_plan/ledger.xeo"
        ))
        .unwrap();
        let nullable = x::db::parse_input_nullable_record_read_ordered_application(include_str!(
            "../../examples/postgresql_native_input_nullable_record_read/billing.xeo"
        ))
        .unwrap();
        let manifest =
            x::manifest::Manifest::parse(include_str!("../../examples/loopback/xeo.toml")).unwrap();
        let (_, listener) = x::assembly_with_manifest(
            include_str!("../../examples/loopback/serve.xeo"),
            Some(&manifest),
        )
        .unwrap();
        let (_, mut pure) = x::assembly("fn main(){}").unwrap();
        let evidence =
            crate::policy::embed(&mut pure, b"test-canonical-policy\n", &"a".repeat(64)).unwrap();
        for (label, asm) in [
            ("pure", pure),
            ("listener", listener),
            ("read", x::db_child::generate(&app, &fp)),
            ("handler", x::db_child::generate(&handler, &fp)),
            ("write", x::db_write_child::generate(&write, &fp)),
            ("catch", x::db_rollback_child::generate(&catch, &fp)),
            ("staged", x::db_staged_child::generate(&staged, &fp)),
            ("mixed", x::db_mixed_child::generate(&mixed, &fp)),
            ("ordered", x::db_ordered_child::generate(&ordered, &fp)),
            ("nullable", x::db_ordered_child::generate(&nullable, &fp)),
        ] {
            let a = dir.0.join("a.s");
            let o = dir.0.join("a.o");
            let exe = dir.0.join(label);
            fs::write(&a, asm).unwrap();
            let a = Command::new("as")
                .arg("--64")
                .arg("-o")
                .arg(&o)
                .arg(&a)
                .output()
                .unwrap();
            assert!(a.status.success(), "{label}: {a:?}");
            let l = Command::new("ld")
                .args([
                    "-m",
                    "elf_x86_64",
                    "--build-id=none",
                    "-static",
                    "-z",
                    "noexecstack",
                    "-s",
                    "-o",
                ])
                .arg(&exe)
                .arg(&o)
                .output()
                .unwrap();
            assert!(l.status.success(), "{label}: {l:?}");
            let actual = read_and_validate(&exe).unwrap_or_else(|e| panic!("{label}: {e}"));
            if label == "pure" {
                assert!(actual.contains_readonly(&evidence));
            }
        }
    }
}
