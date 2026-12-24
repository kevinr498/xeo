use std::os::unix::process::ExitStatusExt;
use std::{
    fs,
    io::{Read, Write},
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
};
use xeo_compiler::{db, db_child};
const SOURCE:&str="import std.db type RowId=distinct Int32 @table(\"native_rows\") model Row{@primary id:RowId rating:UInt8} query find(id:RowId){SELECT rating FROM Row WHERE id=:id} fn main(){db.expectOne(find,RowId(7),UInt8(42))}";
#[test]
fn checked_application_exact_literal_types_and_shape() {
    let a = db::parse_application(SOURCE).unwrap();
    assert_eq!(a.parameter(), 7);
    assert_eq!(a.expected(), 42);
    assert!(db::parse_schema(SOURCE).is_err());
    for (from, to) in [
        ("RowId(7)", "Int32(7)"),
        ("RowId(7)", "RowId(2147483648)"),
        ("UInt8(42)", "Int8(42)"),
        ("UInt8(42)", "UInt8(256)"),
        ("UInt8(42)", "UInt8(-1)"),
        ("find,RowId", "unknown,RowId"),
        ("SELECT rating", "SELECT rating,id"),
        ("rating:UInt8", "rating:Optional<UInt8>"),
        ("WHERE id=:id", "WHERE rating=:id"),
        ("fn main()", "fn main(x:Int)"),
        ("db.expectOne", "db.execute"),
        (
            "UInt8(42))}",
            "UInt8(42)) db.expectOne(find,RowId(7),UInt8(42))}",
        ),
    ] {
        assert!(
            db::parse_application(&SOURCE.replace(from, to)).is_err(),
            "accepted {from}->{to}"
        );
    }
    let signed = SOURCE.replace("RowId(7)", "RowId(-2147483648)");
    assert_eq!(
        db::parse_application(&signed).unwrap().parameter_word(),
        (-2147483648i64) as u64
    );
    let max = SOURCE
        .replace("rating:UInt8", "rating:UInt64")
        .replace("UInt8(42)", "UInt64(18446744073709551615)");
    assert_eq!(
        db::parse_application(&max).unwrap().expected_word(),
        u64::MAX
    );
    assert!(db::parse_application(&format!("{SOURCE} fn extra(){{}}")).is_err());
}
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "xeo-dbchild-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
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
fn compile(asm: &str) -> (Temp, PathBuf) {
    let d = Temp::new();
    let a = d.0.join("a.S");
    let o = d.0.join("a.o");
    let x = d.0.join("app");
    fs::write(&a, asm).unwrap();
    assert!(Command::new("as")
        .arg("--64")
        .arg("-o")
        .arg(&o)
        .arg(&a)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("ld")
        .args(["-m", "elf_x86_64", "-static", "-z", "noexecstack", "-o"])
        .arg(&x)
        .arg(&o)
        .status()
        .unwrap()
        .success());
    (d, x)
}
#[test]
fn actual_native_child_frame_eof_and_status() {
    let a = db::parse_application(SOURCE).unwrap();
    let hash = [0xa5; 32];
    let (_d, x) = compile(&db_child::generate(&a, &hash));
    let mut wrong = db_child::response(&[1; 32], 0, 42).to_vec();
    let mut trailing = db_child::response(&hash, 0, 42).to_vec();
    trailing.push(1);
    for (reply, code) in [
        (db_child::response(&hash, 0, 42).to_vec(), 0),
        (db_child::response(&hash, 0, 43).to_vec(), 82),
        (db_child::response(&hash, 0, 256).to_vec(), 81),
        (db_child::response(&hash, 1, 0).to_vec(), 79),
        (db_child::response(&hash, 2, 0).to_vec(), 80),
        (db_child::response(&hash, 1, 1).to_vec(), 81),
        (db_child::response(&hash, 9, 0).to_vec(), 81),
        (std::mem::take(&mut wrong), 81),
        (trailing, 81),
        (vec![0; 10], 81),
    ] {
        let mut child = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut request = Vec::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_end(&mut request)
            .unwrap();
        assert_eq!(request, db_child::request(&a, &hash));
        child.stdin.take().unwrap().write_all(&reply).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(code));
    }
    assert_eq!(
        Command::new(&x)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .status()
            .unwrap()
            .code(),
        Some(125)
    );
}
#[test]
fn native_child_seccomp_exact_syscall_and_arguments() {
    let a = db::parse_application(SOURCE).unwrap();
    let asm = db_child::generate(&a, &[0; 32]);
    for probe in [
        "mov eax,41\n mov edi,2\n mov esi,1\n xor edx,edx",
        "mov eax,257\n xor edi,edi",
        "mov eax,59\n xor edi,edi",
        "mov eax,39",
        "mov eax,0x40000001",
        "mov eax,1\n mov edi,2\n lea rsi,[rip+.Lrequest]\n mov edx,48",
        "mov eax,1\n mov edi,1\n lea rsi,[rip+.Lrequest+1]\n mov edx,48",
        "mov eax,1\n mov edi,1\n lea rsi,[rip+.Lrequest]\n mov edx,49",
        "mov eax,1\n movabs rdi,4294967297\n lea rsi,[rip+.Lrequest]\n mov edx,48",
        "mov eax,0\n mov edi,1\n lea rsi,[rip+.Lresponse]\n mov edx,56",
        "mov eax,0\n xor edi,edi\n lea rsi,[rip+.Lresponse+1]\n mov edx,56",
        "mov eax,0\n xor edi,edi\n lea rsi,[rip+.Lresponse]\n mov edx,57",
        "mov eax,3\n xor edi,edi",
        "mov eax,3\n movabs rdi,4294967297",
        "mov eax,7\n lea rdi,[rip+.Lpollfd+1]\n mov esi,1\n mov edx,30000",
        "mov eax,7\n lea rdi,[rip+.Lpollfd]\n mov esi,2\n mov edx,30000",
        "mov eax,7\n lea rdi,[rip+.Lpollfd]\n mov esi,1\n mov edx,1",
        "mov eax,7\n lea rdi,[rip+.Lpollfd]\n movabs rsi,4294967297\n mov edx,30000",
    ] {
        let modified = asm.replace(
            ".Lsandboxed:",
            &format!(".Lsandboxed:\n {probe}\n syscall\n ud2"),
        );
        assert_ne!(modified, asm);
        let (_d, x) = compile(&modified);
        let child = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let status = child.wait_with_output().unwrap().status;
        assert_eq!(status.signal(), Some(31), "probe {probe}: {status}");
    }
}

#[test]
fn native_child_wait_is_bounded_test_only_short_timeout() {
    let a = db::parse_application(SOURCE).unwrap();
    let asm = db_child::generate(&a, &[0; 32]).replace("30000", "10");
    let (_d, x) = compile(&asm);
    let mut child = Command::new(&x)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let input = child.stdin.take().unwrap();
    let mut request = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut request)
        .unwrap();
    assert_eq!(request, db_child::request(&a, &[0; 32]));
    assert_eq!(child.wait().unwrap().code(), Some(81));
    drop(input);
}
