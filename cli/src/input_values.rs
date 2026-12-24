//! Closed externally supplied data only. Never produces SQL, identifiers,
//! logs, or deterministic input-value digests. Stable private host file
//! snapshot; typed values remain in process memory until use.
use super::{fail, value, Result};
use std::{
    fs,
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use xeo_compiler::db::{QueryParameter, Scalar};
use xeo_postgres::{TypedValue, Value};
const MAX_FILE: usize = 16 * 1024;
const MAX_STRING: usize = 4096;
const HEADER: &[u8] = b"xeo-db-inputs-v1\n";
struct Wipe(Vec<u8>);
impl Drop for Wipe {
    fn drop(&mut self) {
        for b in &mut self.0 {
            unsafe { std::ptr::write_volatile(b, 0) }
        }
    }
}
fn attributes(m: &fs::Metadata) -> bool {
    m.is_file()
        && m.nlink() == 1
        && m.len() > 0
        && m.len() <= MAX_FILE as u64
        && m.mode() & 0o077 == 0
        && m.uid() == unsafe { super::geteuid() }
}
fn same(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    attributes(a)
        && attributes(b)
        && a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.mode() == b.mode()
        && a.uid() == b.uid()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}
fn read_secure(path: &Path) -> Result<Wipe> {
    let rejected = || fail("invalid or unstable private input file");
    let path = crate::policy::canonical_source(path).map_err(|_| rejected())?;
    let a = fs::symlink_metadata(&path).map_err(|_| rejected())?;
    if !attributes(&a) {
        return Err(rejected());
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(crate::policy::SECURE_READ_FLAGS)
        .open(&path)
        .map_err(|_| rejected())?;
    let b = f.metadata().map_err(|_| rejected())?;
    if !same(&a, &b) {
        return Err(rejected());
    }
    let mut raw = Wipe(Vec::with_capacity(MAX_FILE + 1));
    (&f).take((MAX_FILE + 1) as u64)
        .read_to_end(&mut raw.0)
        .map_err(|_| rejected())?;
    let c = f.metadata().map_err(|_| rejected())?;
    let path_now = fs::symlink_metadata(&path).map_err(|_| rejected())?;
    if raw.0.len() != a.len() as usize
        || raw.0.len() > MAX_FILE
        || !same(&a, &c)
        || !same(&a, &path_now)
    {
        return Err(rejected());
    }
    Ok(raw)
}
fn canonical_uuid(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 36 || [8, 13, 18, 23].iter().any(|&i| b[i] != b'-') {
        return None;
    }
    let mut raw = [0u8; 16];
    let mut n = 0;
    for (i, &v) in b.iter().enumerate() {
        if [8, 13, 18, 23].contains(&i) {
            continue;
        }
        let nibble = match v {
            b'0'..=b'9' => v - b'0',
            b'a'..=b'f' => v - b'a' + 10,
            _ => return None,
        };
        if n % 2 == 0 {
            raw[n / 2] = nibble << 4
        } else {
            raw[n / 2] |= nibble
        }
        n += 1;
    }
    Some(raw)
}
fn typed(p: &QueryParameter, raw: &[u8]) -> Result<TypedValue> {
    let invalid = || fail("invalid typed input value");
    let text = std::str::from_utf8(raw).map_err(|_| invalid())?;
    if raw.contains(&0) {
        return Err(invalid());
    }
    let v = match p.ty.scalar {
        Scalar::String if raw.len() <= MAX_STRING => Value::Text(text.into()),
        Scalar::Bool if text == "true" => Value::Bool(true),
        Scalar::Bool if text == "false" => Value::Bool(false),
        Scalar::Uuid => Value::Uuid(canonical_uuid(text).ok_or_else(invalid)?),
        Scalar::Integer(i) => {
            let n = text.parse::<i128>().map_err(|_| invalid())?;
            if n.to_string() != text || !i.contains(n) {
                return Err(invalid());
            }
            return value(&p.ty, n).map_err(|_| invalid());
        }
        _ => return Err(invalid()),
    };
    TypedValue::new(&p.ty, v).map_err(|_| invalid())
}
pub(super) fn parse(raw: &[u8], signature: &[QueryParameter]) -> Result<Vec<TypedValue>> {
    let invalid = || fail("invalid exact ordered input frame");
    if !(1..=16).contains(&signature.len()) || raw.len() > MAX_FILE {
        return Err(invalid());
    }
    let mut rest = raw.strip_prefix(HEADER).ok_or_else(invalid)?;
    let mut values = Vec::with_capacity(signature.len());
    for p in signature {
        let end = rest.iter().position(|&b| b == b'\n').ok_or_else(invalid)?;
        let line = &rest[..end];
        let len = line
            .strip_prefix(p.name.as_bytes())
            .and_then(|l| l.strip_prefix(b"\t"))
            .ok_or_else(invalid)?;
        let length = std::str::from_utf8(len)
            .ok()
            .and_then(|s| s.parse::<usize>().ok().filter(|n| n.to_string() == s))
            .filter(|&n| n <= MAX_FILE)
            .ok_or_else(invalid)?;
        rest = &rest[end + 1..];
        if rest.len() <= length || rest[length] != b'\n' {
            return Err(invalid());
        }
        values.push(typed(p, &rest[..length])?);
        rest = &rest[length + 1..];
    }
    if !rest.is_empty() {
        return Err(invalid());
    }
    Ok(values)
}
pub(super) fn load(path: &Path, signature: &[QueryParameter]) -> Result<Vec<TypedValue>> {
    let raw = read_secure(path)?;
    parse(&raw.0, signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::{symlink, PermissionsExt};
    fn signature() -> Vec<QueryParameter> {
        xeo_compiler::db::parse_input_ordered_application(include_str!(
            "../../examples/postgresql_native_input/billing.xeo"
        ))
        .unwrap()
        .inputs()
        .to_vec()
    }
    fn frame(values: &[&[u8]]) -> Vec<u8> {
        let mut f = HEADER.to_vec();
        for (p, v) in signature().iter().zip(values) {
            write!(&mut f, "{}\t{}\n", p.name, v.len()).unwrap();
            f.extend_from_slice(v);
            f.push(b'\n');
        }
        f
    }
    const GOOD: [&[u8]; 7] = [
        b"07070707-0707-0707-0707-070707070707",
        b"08080808-0808-0808-0808-080808080808",
        b"18446744073709551615",
        "'; DROP TABLE invoices; --\n你好\tend".as_bytes(),
        b"true",
        b"255",
        b"-32768",
    ];
    #[test]
    fn external_frame_preserves_exact_data_and_rejects_noncanonical() {
        let s = signature();
        let f = frame(&GOOD);
        let v = parse(&f, &s).unwrap();
        assert_eq!(v.len(), 7);
        assert!(v.iter().zip(&s).all(|(v, p)| v.logical_type() == &p.ty));
        assert_eq!(v[2].value() == &Value::U64(u64::MAX), true);
        assert!(matches!(v[3].value(),Value::Text(t) if t.as_bytes()==GOOD[3]));
        assert!(matches!(v[4].value(), Value::Bool(true)));
        assert!(matches!(v[5].value(), Value::U8(255)));
        assert!(matches!(v[6].value(), Value::I16(-32768)));
        for (index, bad) in [
            (0, b"07070707-0707-0707-0707-07070707070A".as_slice()),
            (0, b"07070707070707070707070707070707"),
            (2, b"18446744073709551616"),
            (2, b"01"),
            (2, b"+1"),
            (2, b"-0"),
            (2, b"1.0"),
            (3, b"x\0y"),
            (3, b"\xff"),
            (4, b"TRUE"),
            (4, b"1"),
            (5, b"256"),
            (6, b"-32769"),
            (6, b"32768"),
        ] {
            let mut values = GOOD;
            values[index] = bad;
            assert!(parse(&frame(&values), &s).is_err());
        }
        let mut values = GOOD;
        values[3] = b"";
        assert!(parse(&frame(&values), &s).is_ok());
        let huge = vec![b'x'; 4097];
        values[3] = &huge;
        assert!(parse(&frame(&values), &s).is_err());
        let mut trailing = f.clone();
        trailing.push(b'\n');
        assert!(parse(&trailing, &s).is_err());
        assert!(parse(&f[..f.len() - 1], &s).is_err());
        let mut extra = f.clone();
        extra.extend_from_slice(b"unknown\t1\nx\n");
        assert!(parse(&extra, &s).is_err());
        let text = String::from_utf8(f).unwrap();
        for bad in [
            text.replace("invoice\t36", "invoice\t036"),
            text.replace("invoice\t36", "audit\t36"),
            text.replace("invoice\t36", "invoice\t+36"),
            text.replace("xeo-db-inputs-v1", "xeo-db-inputs-v2"),
            text.replacen("audit\t36", "invoice\t36", 1),
        ] {
            assert!(parse(bad.as_bytes(), &s).is_err());
        }
    }
    #[test]
    fn private_input_file_rejects_symlink_hardlink_and_public_mode() {
        let dir = std::env::temp_dir().join(format!("xeo-input-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("good");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(&frame(&GOOD)).unwrap();
        drop(file);
        assert!(load(&path, &signature()).is_ok());
        let link = dir.join("sym");
        symlink(&path, &link).unwrap();
        assert!(load(&link, &signature()).is_err());
        fs::remove_file(link).unwrap();
        let hard = dir.join("hard");
        fs::hard_link(&path, &hard).unwrap();
        assert!(load(&path, &signature()).is_err());
        fs::remove_file(hard).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load(&path, &signature()).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
