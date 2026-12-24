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
    assert_eq!(a.expected(), Some(42));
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
        Some(u64::MAX)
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

const APPLY: &str = r#"import std.db
type RowId=distinct Int32
@table("native_rows") model Row{@primary id:RowId rating:UInt8}
query find(id:RowId){SELECT rating FROM Row WHERE id=:id}
fn handle(row:Optional<UInt8>)->Bool {
    match row {
        None => { return false }
        Some(v) => { let a:UInt16 = UInt16(v)+10 return a>50 }
    }
}
fn main(){db.applyOne(find,RowId(7),handle)}
"#;
#[test]
fn handler_ordinary_type_checks_and_closed_ir() {
    let a = db::parse_application(APPLY).unwrap();
    assert_eq!(a.handler().unwrap().name(), "handle");
    assert_eq!(a.expected(), None);
    for (old, new) in [
        ("Optional<UInt8>", "Optional<UInt16>"),
        ("->Bool", "->UInt8"),
        ("fn handle(", "fn handle<T>("),
        ("row:Optional", "row:&Optional"),
        ("None => { return false }", "None => { return 0 }"),
        ("None => { return false }", ""),
        ("let a:UInt16 = UInt16(v)+10", "let a:UInt16 = v+10"),
        (
            "let a:UInt16 = UInt16(v)+10",
            "let x=own(v) let a:UInt16=UInt16(take(x))+10",
        ),
        (
            "let a:UInt16 = UInt16(v)+10",
            "let x=allocate(v) let a:UInt16=UInt16(extract(x))+10",
        ),
        (
            "let a:UInt16 = UInt16(v)+10",
            "let x=\"secret\" let a:UInt16=UInt16(v)+10",
        ),
        (
            "let a:UInt16 = UInt16(v)+10",
            "let x=Result<UInt8,UInt8>.Ok(v) let a:UInt16=UInt16(v)+10",
        ),
        ("return a>50", "return handle(row)"),
        ("return a>50", "return true || handle(row)"),
        ("return a>50", "io.println(v) return true"),
        ("->Bool {", "->Bool ensures true {"),
        (
            "db.applyOne(find,RowId(7),handle)",
            "db.applyOne(find,RowId(7),wrong)",
        ),
        (
            "db.applyOne(find,RowId(7),handle)",
            "db.expectOne(find,RowId(7),UInt8(42))",
        ),
    ] {
        assert!(
            db::parse_application(&APPLY.replace(old, new)).is_err(),
            "accepted {old}->{new}"
        );
    }
}
fn run_handler(src: &str, reply_status: u64, value: u64) -> i32 {
    let app = db::parse_application(src).unwrap();
    let digest = [3; 32];
    let (_d, x) = compile(&db_child::generate(&app, &digest));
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
    assert_eq!(request, db_child::request(&app, &digest));
    assert_eq!(&request[..8], b"XEOQ0002");
    let response = db_child::response_for(&app, &digest, reply_status, value);
    assert_eq!(&response[..8], b"XEOR0002");
    child.stdin.take().unwrap().write_all(&response).unwrap();
    child.wait().unwrap().code().unwrap()
}
#[test]
fn actual_native_optional_handler_result_branches_arithmetic_and_nominal() {
    assert_eq!(run_handler(APPLY, 0, 42), 0);
    assert_eq!(run_handler(APPLY, 0, 40), 82);
    assert_eq!(run_handler(APPLY, 1, 0), 82);
    assert_eq!(run_handler(APPLY, 0, 256), 81);
    assert_eq!(run_handler(APPLY, 2, 0), 80);
    assert_eq!(
        run_handler(&APPLY.replace("return false", "return true"), 1, 0),
        0
    );
    // Ordinary checked UInt8 overflow, not a host evaluation.
    let trap = APPLY.replace(
        "let a:UInt16 = UInt16(v)+10 return a>50",
        "let a:UInt8=v+1 return a>0",
    );
    assert_eq!(run_handler(&trap, 0, 255), 70);
    assert_eq!(run_handler(&trap, 2, 0), 80);
    let loops=APPLY.replace("let a:UInt16 = UInt16(v)+10 return a>50","var x:UInt16=UInt16(v) var n:UInt16=0 while n<10 { x+=1 n+=1 } if x>50 {return true} else{return false}");
    assert_eq!(run_handler(&loops, 0, 42), 0);
    // Exact nominal payload remapped through the ordinary unwrap operation.
    let nominal = APPLY
        .replace(
            "type RowId=distinct Int32",
            "type RowId=distinct Int32 type Rating=distinct UInt8",
        )
        .replace("rating:UInt8", "rating:Rating")
        .replace("Optional<UInt8>", "Optional<Rating>")
        .replace("UInt16(v)", "UInt16(unwrap(v))");
    assert_eq!(run_handler(&nominal, 0, 42), 0);
    assert!(
        db::parse_application(&nominal.replace("Optional<Rating>", "Optional<UInt8>")).is_err()
    );
    let copy = APPLY.replace(
        "match row {",
        "let copied:Optional<UInt8>=row match copied {",
    );
    assert_eq!(run_handler(&copy, 0, 42), 0);
    let short = APPLY.replace(
        "let a:UInt16 = UInt16(v)+10 return a>50",
        "return true || (v+1)>0",
    );
    assert_eq!(run_handler(&short, 0, 255), 0);
    let signed = APPLY
        .replace("rating:UInt8", "rating:Int8")
        .replace("Optional<UInt8>", "Optional<Int8>")
        .replace(
            "let a:UInt16 = UInt16(v)+10 return a>50",
            "return v == -128",
        );
    assert_eq!(run_handler(&signed, 0, (-128i64) as u64), 0);
    assert_eq!(run_handler(&signed, 0, 128), 81);
    let ctor = APPLY.replace(
        "match row {",
        "let v:Optional<UInt8>=Optional<UInt8>.Some(value:42) match v {",
    );
    assert_eq!(run_handler(&ctor, 0, 0), 0);
}

const WRITE: &str = include_str!("../../examples/postgresql_native_transaction/atomic.xeo");
#[test]
fn source_transaction_exact_two_typed_insert_calls() {
    let app = db::parse_write_application(WRITE).unwrap();
    assert!(db::is_write_application(WRITE).unwrap());
    assert_eq!(app.plans()[0].name(), "add_customer");
    assert_eq!(app.plans()[1].name(), "add_invoice");
    assert_eq!(app.values()[0][0], db::WriteValue::Uuid([1; 16]));
    assert_eq!(
        app.values()[0][1],
        db::WriteValue::Text("x'; DROP TABLE customers; --".into())
    );
    assert_eq!(
        app.values()[1][2],
        db::WriteValue::Integer(u64::MAX as i128)
    );
    assert!(db::parse_application(WRITE).is_err());
    assert!(db::parse_schema(WRITE).is_err());
    for (old,new) in [
        ("transaction db {","transaction other {"),
        ("transaction db {","db {"),
        ("db.insert(add_customer","db.insert(add_invoice"),
        ("db.insert(add_invoice","db.insert(add_customer"),
        ("db.insert(add_invoice","db.insert(missing"),
        ("CustomerId(\"01010101","InvoiceId(\"01010101"),
        ("CustomerId(\"01010101","UUID(\"01010101"),
        ("01010101-0101-0101-0101-010101010101","AAAAAAAA-0101-0101-0101-010101010101"),
        ("01010101-0101-0101-0101-010101010101","01010101010101010101010101010101"),
        ("UInt64(18446744073709551615)","UInt64(18446744073709551616)"),
        ("UInt64(18446744073709551615)","UInt64(-1)"),
        ("UInt8(42)","UInt16(42)"),
        ("UInt8(42)","UInt8(256)"),
        ("UInt8(42)","42"),
        ("UInt8(42)","UInt8(1+1)"),
        ("UInt8(42)","Bool(true)"),
        ("UInt8(42)","UInt8(x)"),
        ("String(\"x'; DROP TABLE customers; --\")","String(\"bad\\0text\")"),
        ("String(\"x'; DROP TABLE customers; --\")","Optional<String>(\"x\")"),
        ("UInt8(42));","UInt8(42)); db.insert(add_customer,CustomerId(\"01010101-0101-0101-0101-010101010101\"),String(\"again\"));"),
        ("db.insert(add_customer","if true { db.insert(add_customer"),
    ]{
        assert!(db::parse_write_application(&WRITE.replace(old,new)).is_err(),"accepted {old}->{new}");
    }
    let no_read = WRITE.replace(
        "fn main()",
        "query read(id:CustomerId){SELECT id FROM Customer WHERE id=:id} fn main()",
    );
    assert!(db::parse_write_application(&no_read).is_err());
    let changed = db::parse_write_application(&WRITE.replace("UInt8(42)", "UInt8(43)")).unwrap();
    assert_ne!(app.canonical_arguments(), changed.canonical_arguments());
    let changed = db::parse_write_application(&WRITE.replace(
        "String(\"x'; DROP TABLE customers; --\")",
        "String(\"x'; DROP TABLE customers; --\\n\")",
    ))
    .unwrap();
    assert_ne!(app.canonical_arguments(), changed.canonical_arguments());
    let eq = db::parse_write_application(&WRITE.replace("UInt8(42)", "UInt8(042)"));
    if let Ok(eq) = eq {
        assert_eq!(app.canonical_arguments(), eq.canonical_arguments());
    }
    let large = WRITE.replace("x'; DROP TABLE customers; --", &"a".repeat(4097));
    assert!(db::parse_write_application(&large).is_err());
    let valid = WRITE.replace("x'; DROP TABLE customers; --", &"é".repeat(2048));
    assert!(db::parse_write_application(&valid).is_ok());
    let typed = r#"import std.db type Flag=distinct Bool type S=distinct String
@table("t") model T{@primary id:Int64 enabled:Flag label:S}
insert a(id:Int64,enabled:Flag,label:S){INSERT INTO T(id,enabled,label) VALUES(:id,:enabled,:label)}
insert b(id:Int64,enabled:Flag,label:S){INSERT INTO T(id,enabled,label) VALUES(:id,:enabled,:label)}
fn main(){transaction db {db.insert(a,Int(-9223372036854775808),Flag(true),S("")); db.insert(b,Int64(9223372036854775807),Flag(false),S("λ"))}}"#;
    let typed_app = db::parse_write_application(typed).unwrap();
    assert_eq!(
        typed_app.values()[0][0],
        db::WriteValue::Integer(i64::MIN as i128)
    );
    assert_eq!(typed_app.values()[0][1], db::WriteValue::Bool(true));
    assert_eq!(typed_app.values()[1][2], db::WriteValue::Text("λ".into()));
    assert!(db::parse_write_application(&typed.replace("Flag(true)", "Bool(true)")).is_err());
}
#[test]
fn actual_native_write_child_exact_outcomes_protocol_and_kernel_denial() {
    use xeo_compiler::db_write_child as w;
    let app = db::parse_write_application(WRITE).unwrap();
    let plan = [7; 32];
    let asm = w::generate(&app, &plan);
    let (_d, x) = compile(&asm);
    let mut cases = vec![];
    for outcome in [
        w::Outcome::Committed,
        w::Outcome::NoDispatch,
        w::Outcome::BeginFailed,
        w::Outcome::FirstRolledBack,
        w::Outcome::SecondRolledBack,
        w::Outcome::RollbackUnconfirmed,
        w::Outcome::CommitUnknown,
    ] {
        cases.push((w::response(&plan, outcome).to_vec(), outcome.exit_code()));
    }
    let mut bad = w::response(&plan, w::Outcome::Committed).to_vec();
    bad[40] = 7;
    cases.push((bad, 81));
    let mut bad = w::response(&plan, w::Outcome::Committed).to_vec();
    bad[47] = 1;
    cases.push((bad, 81));
    let mut bad = w::response(&plan, w::Outcome::Committed).to_vec();
    bad.push(1);
    cases.push((bad, 81));
    cases.push((w::response(&[0; 32], w::Outcome::Committed).to_vec(), 81));
    cases.push((db_child::response(&plan, 0, 0).to_vec(), 81));
    cases.push((vec![0; 10], 81));
    for (reply, want) in cases {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut req = Vec::new();
        c.stdout.take().unwrap().read_to_end(&mut req).unwrap();
        assert_eq!(req, w::request(&plan));
        c.stdin.take().unwrap().write_all(&reply).unwrap();
        assert_eq!(c.wait().unwrap().code(), Some(want));
    }
    // Actual kernel-denied syscalls use the production v3 filter, only
    // replacing the instructions executed after mandatory sandbox setup.
    for probe in [
        "mov eax,41\n mov edi,2\n mov esi,1\n xor edx,edx",
        "mov eax,257\n xor edi,edi",
        "mov eax,59\n xor edi,edi",
        "mov eax,39",
        "mov eax,0x40000001",
        "mov eax,1\n mov edi,2\n lea rsi,[rip+.Lrequest]\n mov edx,40",
        "mov eax,1\n mov edi,1\n lea rsi,[rip+.Lrequest+1]\n mov edx,40",
        "mov eax,1\n mov edi,1\n lea rsi,[rip+.Lrequest]\n mov edx,48",
        "mov eax,1\n movabs rdi,4294967297\n lea rsi,[rip+.Lrequest]\n mov edx,40",
        "mov eax,0\n mov edi,1\n lea rsi,[rip+.Lresponse]\n mov edx,48",
        "mov eax,0\n xor edi,edi\n lea rsi,[rip+.Lresponse+1]\n mov edx,48",
        "mov eax,0\n xor edi,edi\n lea rsi,[rip+.Lresponse]\n mov edx,56",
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
        let (_d, x) = compile(&modified);
        let c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        assert_eq!(
            c.wait_with_output().unwrap().status.signal(),
            Some(31),
            "probe {probe}"
        );
    }
    let (_d, x) = compile(&asm.replace("30000", "10"));
    let mut c = Command::new(&x)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let input = c.stdin.take().unwrap();
    let mut request = Vec::new();
    c.stdout.take().unwrap().read_to_end(&mut request).unwrap();
    assert_eq!(request, w::request(&plan));
    assert_eq!(c.wait().unwrap().code(), Some(81));
    drop(input);
}

const ROLLBACK: &str = include_str!("../../examples/postgresql_native_rollback/catch.xeo");
#[test]
fn rollback_handler_ordinary_nested_enum_checks_and_closed_effects() {
    let app = db::parse_write_application(ROLLBACK).unwrap();
    assert!(db::is_write_application(ROLLBACK).unwrap());
    assert_eq!(app.rollback_handler().unwrap().name(), "onRollback");
    assert!(db::parse_write_application(WRITE)
        .unwrap()
        .rollback_handler()
        .is_none());
    assert!(db::parse_schema(ROLLBACK).is_err());
    for (old, new) in [
        ("failure: DbRollback", "failure: DbWriteReason"),
        ("failure: DbRollback", "failure: &DbRollback"),
        ("-> Bool", "-> UInt8"),
        ("fn onRollback(", "fn onRollback<T>("),
        ("-> Bool {", "-> Bool ensures true {"),
        (
            "catch DbRollback => onRollback",
            "catch DbWriteReason => onRollback",
        ),
        (
            "catch DbRollback => onRollback",
            "catch DbRollback => missing",
        ),
        (
            "catch DbRollback => onRollback",
            "catch DbRollback as e => onRollback",
        ),
        (
            "catch DbRollback => onRollback",
            "catch DbRollback => onRollback catch DbRollback => onRollback",
        ),
        (
            "Unique => { return true }",
            "Unique => { return onRollback(failure) }",
        ),
        (
            "Unique => { return true }",
            "Unique => { return true || onRollback(failure) }",
        ),
        (
            "Unique => { return true }",
            "Unique => { let v=allocate(1) return extract(v)==1 }",
        ),
        (
            "Unique => { return true }",
            "Unique => { let v=own(1) return take(v)==1 }",
        ),
        (
            "Unique => { return true }",
            "Unique => { let v=DbWriteReason.Unique() return true }",
        ),
        (
            "Unique => { return true }",
            "Unique => { let s=\"x\" return true }",
        ),
        (
            "Unique => { return true }",
            "Unique => { let x=Optional<Int>.None() return true }",
        ),
        (
            "Unique => { return true }",
            "Unique => { io.println(true) return true }",
        ),
        ("Unique => { return true }", "Unique => { return 1 }"),
        (
            "Unique => { return true }",
            "Unique => { if false { let v=DbWriteReason.Unique() return false } return true }",
        ),
        (
            "Unique => { return true }",
            "Unique => { try { return true } finally {} }",
        ),
        (
            "Unique => { return true }",
            "Unique => { let v=DbRollback.First(reason) return true }",
        ),
        ("Unique => { return true }", ""),
        (
            "type CustomerId = distinct UUID",
            "type DbRollback = distinct Int type CustomerId = distinct UUID",
        ),
        (
            "type CustomerId = distinct UUID",
            "type DbWriteReason = distinct Int type CustomerId = distinct UUID",
        ),
        (
            "fn main() {\n    try {",
            "fn main() {\n    transaction db {",
        ),
    ] {
        let changed = ROLLBACK.replace(old, new);
        assert_ne!(changed, ROLLBACK, "test fixture missed {old}");
        assert!(
            db::parse_write_application(&changed).is_err(),
            "accepted {old}->{new}"
        );
    }
    // Old v3 accepts only no handler; removing catch still leaves invalid try.
    assert!(
        db::parse_write_application(&ROLLBACK.replace("catch DbRollback => onRollback", ""))
            .is_err()
    );
}
#[test]
fn actual_native_rollback_handler_stage_reason_and_nonrollback_bypass() {
    use xeo_compiler::{db_rollback_child as r, db_write_child::Outcome as O};
    let app = db::parse_write_application(ROLLBACK).unwrap();
    let plan = [0x29; 32];
    let asm = r::generate(&app, &plan);
    let (_d, x) = compile(&asm);
    let mut cases = Vec::new();
    for (i, reason) in [
        r::Reason::Unique,
        r::Reason::ForeignKey,
        r::Reason::Check,
        r::Reason::NotNull,
        r::Reason::PermissionDenied,
        r::Reason::Other,
        r::Reason::AffectedRows,
    ]
    .into_iter()
    .enumerate()
    {
        cases.push((
            r::response(&plan, O::FirstRolledBack, Some(reason)).to_vec(),
            if i == 0 { 90 } else { 85 },
        ));
        cases.push((
            r::response(&plan, O::SecondRolledBack, Some(reason)).to_vec(),
            if i == 1 { 90 } else { 86 },
        ));
    }
    for outcome in [
        O::Committed,
        O::NoDispatch,
        O::BeginFailed,
        O::RollbackUnconfirmed,
        O::CommitUnknown,
    ] {
        cases.push((
            r::response(&plan, outcome, None).to_vec(),
            outcome.exit_code(),
        ));
    }
    let mut bad = r::response(&plan, O::FirstRolledBack, Some(r::Reason::Unique)).to_vec();
    bad[48] = 7;
    cases.push((bad, 81));
    let mut bad = r::response(&plan, O::SecondRolledBack, Some(r::Reason::Unique)).to_vec();
    bad[55] = 1;
    cases.push((bad, 81));
    let mut bad = r::response(&plan, O::CommitUnknown, None).to_vec();
    bad[48] = 1;
    cases.push((bad, 81));
    let mut bad = r::response(&plan, O::Committed, None).to_vec();
    bad[40] = 7;
    cases.push((bad, 81));
    let mut bad = r::response(&plan, O::Committed, None).to_vec();
    bad.push(1);
    cases.push((bad, 81));
    cases.push((r::response(&[0; 32], O::Committed, None).to_vec(), 81));
    cases.push((
        xeo_compiler::db_write_child::response(&plan, O::Committed).to_vec(),
        81,
    ));
    cases.push((vec![0; 10], 81));
    for (reply, want) in cases {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut req = Vec::new();
        c.stdout.take().unwrap().read_to_end(&mut req).unwrap();
        assert_eq!(req, r::request(&plan));
        c.stdin.take().unwrap().write_all(&reply).unwrap();
        assert_eq!(c.wait().unwrap().code(), Some(want));
    }
    let trap = ROLLBACK.replace(
        "Unique => { return true }",
        "Unique => { let a:UInt8=255 let b:UInt8=a+1 return b>0 }",
    );
    let t = db::parse_write_application(&trap).unwrap();
    let (_d, x) = compile(&r::generate(&t, &plan));
    for (outcome, why, want) in [
        (O::FirstRolledBack, Some(r::Reason::Unique), 70),
        (O::Committed, None, 0),
        (O::CommitUnknown, None, 88),
        (O::RollbackUnconfirmed, None, 87),
        (O::NoDispatch, None, 83),
    ] {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut req = Vec::new();
        c.stdout.take().unwrap().read_to_end(&mut req).unwrap();
        assert_eq!(req, r::request(&plan));
        c.stdin
            .take()
            .unwrap()
            .write_all(&r::response(&plan, outcome, why))
            .unwrap();
        assert_eq!(c.wait().unwrap().code(), Some(want));
    }
    // Real kernel enforcement on the exact v4 profile.
    for probe in [
        "mov eax,41\n mov edi,2\n mov esi,1\n xor edx,edx",
        "mov eax,257\n xor edi,edi",
        "mov eax,59\n xor edi,edi",
        "mov eax,39",
        "mov eax,0x40000001",
        "mov eax,1\n mov edi,2\n lea rsi,[rip+.Lrequest]\n mov edx,40",
        "mov eax,1\n mov edi,1\n lea rsi,[rip+.Lrequest+1]\n mov edx,40",
        "mov eax,1\n mov edi,1\n lea rsi,[rip+.Lrequest]\n mov edx,48",
        "mov eax,1\n movabs rdi,4294967297\n lea rsi,[rip+.Lrequest]\n mov edx,40",
        "mov eax,0\n mov edi,1\n lea rsi,[rip+.Lresponse]\n mov edx,56",
        "mov eax,0\n xor edi,edi\n lea rsi,[rip+.Lresponse+1]\n mov edx,56",
        "mov eax,0\n xor edi,edi\n lea rsi,[rip+.Lresponse]\n mov edx,48",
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
        let (_d, x) = compile(&modified);
        let c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        assert_eq!(
            c.wait_with_output().unwrap().status.signal(),
            Some(31),
            "probe {probe}"
        );
    }
    let (_d, x) = compile(&asm.replace("30000", "10"));
    let mut c = Command::new(&x)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let input = c.stdin.take().unwrap();
    let mut req = Vec::new();
    c.stdout.take().unwrap().read_to_end(&mut req).unwrap();
    assert_eq!(req, r::request(&plan));
    assert_eq!(c.wait().unwrap().code(), Some(81));
    drop(input);
    let copied = ROLLBACK
        .replace(
            "match failure {",
            "let copy:DbRollback=failure match copy {",
        )
        .replace(
            "Unique => { return true }",
            "Unique => { var n:UInt8=0 while n<3 {n+=1} return n==3 }",
        );
    let copied = db::parse_write_application(&copied).unwrap();
    let (_d, x) = compile(&r::generate(&copied, &plan));
    let mut c = Command::new(&x)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut req = Vec::new();
    c.stdout.take().unwrap().read_to_end(&mut req).unwrap();
    assert_eq!(req, r::request(&plan));
    c.stdin
        .take()
        .unwrap()
        .write_all(&r::response(
            &plan,
            O::FirstRolledBack,
            Some(r::Reason::Unique),
        ))
        .unwrap();
    assert_eq!(c.wait().unwrap().code(), Some(90));
}

const STAGED: &str = include_str!("../../examples/postgresql_native_staged/inner_catch.xeo");
#[test]
fn staged_inner_catch_exact_scope_and_existing_checked_handler() {
    let app = db::parse_write_application(STAGED).unwrap();
    assert!(app.staged());
    assert!(db::is_write_application(STAGED).unwrap());
    assert_eq!(app.rollback_handler().unwrap().name(), "onRollback");
    assert!(!db::parse_write_application(ROLLBACK).unwrap().staged());
    assert!(!db::parse_write_application(WRITE).unwrap().staged());
    for (old,new) in [
        ("transaction db {","transaction other {"),
        ("try {\n            db.insert(add_invoice","try {\n            db.insert(add_customer"),
        ("try {\n            db.insert(add_invoice","try {\n            db.insert(add_invoice"),
        ("catch DbRollback => onRollback","catch DbRollback => missing"),
        ("catch DbRollback => onRollback","catch DbWriteReason => onRollback"),
        ("catch DbRollback => onRollback","catch DbRollback => onRollback db.insert(add_customer,CustomerId(\"01010101-0101-0101-0101-010101010101\"),String(\"extra\"));"),
        ("fn main() {","fn main() { try {"),
        ("Unique => { return true }","Unique => { return onRollback(failure) }"),
        ("Unique => { return true }","Unique => { return 0 }"),
    ]{
        if old==new{continue;}
        let changed=STAGED.replace(old,new);
        assert_ne!(changed,STAGED,"missing {old}");
        assert!(db::parse_write_application(&changed).is_err(),"accepted {old}->{new}");
    }
    assert!(db::parse_application(STAGED).is_err());
    assert!(db::parse_schema(STAGED).is_err());
}
#[test]
fn actual_native_staged_phases_and_scope_resolution() {
    use w::{Phase as P, Status as S};
    use xeo_compiler::{db_rollback_child::Reason as R, db_staged_child as w};
    let app = db::parse_write_application(STAGED).unwrap();
    let plan = [0x31; 32];
    let asm = w::generate(&app, &plan);
    let (_d, x) = compile(&asm);
    let ok = [(P::Begin, S::Ack, None), (P::First, S::Ack, None)];
    let healthy = [
        ok[0],
        ok[1],
        (P::Second, S::Ack, None),
        (P::Commit, S::Committed, None),
    ];
    let accepted = [
        ok[0],
        ok[1],
        (P::Second, S::SecondRolledBack, Some(R::ForeignKey)),
        (P::Commit, S::CommitRefused, Some(R::ForeignKey)),
    ];
    let declined = [
        ok[0],
        ok[1],
        (P::Second, S::SecondRolledBack, Some(R::Unique)),
        (P::Rollback, S::RollbackResolved, Some(R::Unique)),
    ];
    let first_failure = [ok[0], (P::First, S::FirstRolledBack, Some(R::Unique))];
    let begin_failure = [(P::Begin, S::BeginFailed, None)];
    let unconfirmed = [ok[0], ok[1], (P::Second, S::RollbackUnconfirmed, None)];
    let unknown = [
        ok[0],
        ok[1],
        (P::Second, S::Ack, None),
        (P::Commit, S::CommitUnknown, None),
    ];
    let bypass = [ok[0], ok[1], (P::Second, S::SecondBypass, None)];
    for (steps, want) in [
        (&healthy[..], 0),
        (&accepted[..], 90),
        (&declined[..], 86),
        (&first_failure[..], 85),
        (&begin_failure[..], 84),
        (&unconfirmed[..], 87),
        (&unknown[..], 88),
        (&bypass[..], 86),
    ] {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut output = c.stdout.take().unwrap();
        for (phase, status, reason) in steps {
            let mut req = [0; w::REQUEST_BYTES];
            output.read_exact(&mut req).unwrap();
            assert_eq!(req, w::request(&plan, *phase));
            if phase.terminal() {
                let mut byte = [0];
                assert_eq!(
                    output.read(&mut byte).unwrap(),
                    0,
                    "terminal request requires EOF before reply"
                );
            }
            input
                .write_all(&w::response(&plan, *phase, *status, *reason))
                .unwrap();
        }
        drop(input);
        let mut remaining = Vec::new();
        output.read_to_end(&mut remaining).unwrap();
        assert!(remaining.is_empty());
        assert_eq!(c.wait().unwrap().code(), Some(want));
    }
    // Wrong phase, digest, unrecognized status, reason for ACK, truncated reply.
    let mut bad = w::response(&plan, P::First, S::Ack, None).to_vec();
    let mut invalid = vec![
        std::mem::take(&mut bad),
        w::response(&[0; 32], P::Begin, S::Ack, None).to_vec(),
        vec![0; 12],
    ];
    let mut bad = w::response(&plan, P::Begin, S::Ack, None).to_vec();
    bad[48] = 11;
    invalid.push(bad);
    let mut bad = w::response(&plan, P::Begin, S::Ack, None).to_vec();
    bad[56] = 1;
    invalid.push(bad);
    for reply in invalid {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut req = [0; 48];
        c.stdout.take().unwrap().read_exact(&mut req).unwrap();
        c.stdin.take().unwrap().write_all(&reply).unwrap();
        assert_eq!(c.wait().unwrap().code(), Some(81));
    }
    // The ordinary handler arithmetic trap has no final COMMIT/ROLLBACK request.
    let trap = STAGED.replace(
        "ForeignKey => { return true }",
        "ForeignKey => { let a:UInt8=255 let b:UInt8=a+1 return b>0 }",
    );
    let trapped = db::parse_write_application(&trap).unwrap();
    let (_d, x) = compile(&w::generate(&trapped, &plan));
    let mut c = Command::new(&x)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = c.stdin.take().unwrap();
    let mut out = c.stdout.take().unwrap();
    for (phase, status, reason) in [
        ok[0],
        ok[1],
        (P::Second, S::SecondRolledBack, Some(R::ForeignKey)),
    ] {
        let mut req = [0; 48];
        out.read_exact(&mut req).unwrap();
        assert_eq!(req, w::request(&plan, phase));
        input
            .write_all(&w::response(&plan, phase, status, reason))
            .unwrap();
    }
    let mut remaining = Vec::new();
    out.read_to_end(&mut remaining).unwrap();
    assert!(remaining.is_empty());
    assert_eq!(c.wait().unwrap().code(), Some(70));
    drop(input);
    // Actual kernel denial, including a pointer between approved phase frames.
    for probe in [
        "mov eax,41\n mov edi,2\n mov esi,1\n xor edx,edx",
        "mov eax,257\n xor edi,edi",
        "mov eax,59\n xor edi,edi",
        "mov eax,39",
        "mov eax,0x40000001",
        "mov eax,1\n mov edi,2\n lea rsi,[rip+.Lrequest0]\n mov edx,48",
        "mov eax,1\n mov edi,1\n lea rsi,[rip+.Lrequest1+1]\n mov edx,48",
        "mov eax,1\n mov edi,1\n lea rsi,[rip+.Lrequest4]\n mov edx,40",
        "mov eax,1\n movabs rdi,4294967297\n lea rsi,[rip+.Lrequest3]\n mov edx,48",
        "mov eax,1\n mov edi,1\n lea rsi,[rip+.Lreply_prefix]\n mov edx,48",
        "mov eax,0\n mov edi,1\n lea rsi,[rip+.Lresponse]\n mov edx,64",
        "mov eax,0\n xor edi,edi\n lea rsi,[rip+.Lresponse+1]\n mov edx,64",
        "mov eax,0\n xor edi,edi\n lea rsi,[rip+.Lresponse]\n mov edx,56",
        "mov eax,3\n xor edi,edi",
        "mov eax,3\n movabs rdi,4294967297",
        "mov eax,7\n lea rdi,[rip+.Lpollfd+1]\n mov esi,1\n mov edx,30000",
        "mov eax,7\n lea rdi,[rip+.Lpollfd]\n mov esi,2\n mov edx,30000",
        "mov eax,7\n lea rdi,[rip+.Lpollfd]\n mov esi,1\n mov edx,1",
    ] {
        let modified = asm.replace(
            ".Lsandboxed:",
            &format!(".Lsandboxed:\n {probe}\n syscall\n ud2"),
        );
        let (_d, x) = compile(&modified);
        let c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        assert_eq!(
            c.wait_with_output().unwrap().status.signal(),
            Some(31),
            "probe {probe}"
        );
    }
}

const MIXED: &str = include_str!("../../examples/postgresql_native_mixed/derived_invoice.xeo");
#[test]
fn mixed_exact_native_calculation_and_scope() {
    let a = db::parse_mixed_application(MIXED).unwrap();
    assert_eq!(a.lookup().name(), "obtain_rate");
    assert_eq!(a.insert().name(), "add_invoice");
    assert_eq!(a.calculation().name(), "calculate");
    assert_eq!(a.insert_literals().len(), 2);
    assert!(db::is_mixed_application(MIXED).unwrap());
    assert!(db::parse_write_application(MIXED).is_err());
    assert!(db::parse_application(MIXED).is_err());
    assert!(db::parse_schema(MIXED).is_err());
    for (a, b) in [
        ("rate: Cents) -> Cents", "rate: UInt64) -> Cents"),
        ("rate: Cents) -> Cents", "rate: Cents) -> UInt64"),
        (
            "let total = calculate(rate)",
            "let total = calculate(total)",
        ),
        ("let total = calculate(rate)", "let rate = calculate(rate)"),
        (
            "let rate = db.lookupRequired",
            "var rate = db.lookupRequired",
        ),
        ("obtain_rate, RateId", "unknown, RateId"),
        ("obtain_rate, RateId", "obtain_rate, UUID"),
        ("add_invoice, InvoiceId", "add_invoice, RateId"),
        (", total)", ", Cents(42))"),
        (
            "return Cents(unwrap(rate) + unwrap(rate))",
            "if false { main() } return rate",
        ),
        (
            "return Cents(unwrap(rate) + unwrap(rate))",
            "let x=own(2) return rate",
        ),
        (
            "return Cents(unwrap(rate) + unwrap(rate))",
            "let x=allocate(2) return rate",
        ),
        (
            "return Cents(unwrap(rate) + unwrap(rate))",
            "let x=\"text\" return rate",
        ),
        (
            "return Cents(unwrap(rate) + unwrap(rate))",
            "return calculate(rate)",
        ),
        ("lookup obtain_rate", "query obtain_rate"),
        (
            "fn calculate(rate: Cents) -> Cents",
            "fn calculate(rate: Cents) -> Cents ensures true",
        ),
    ] {
        let replaced = MIXED.replace(a, b);
        assert_ne!(replaced, MIXED);
        assert!(
            db::parse_mixed_application(&replaced).is_err(),
            "accepted {a} -> {b}"
        )
    }
}
#[test]
fn native_mixed_wire_dataflow_and_fail_closed() {
    use w::{Phase as P, Status as S};
    use xeo_compiler::db_mixed_child as w;
    let plan = [0x73; 32];
    let a = db::parse_mixed_application(MIXED).unwrap();
    let asm = w::generate(&a, &plan);
    let (_d, x) = compile(&asm);
    let run = |x: &PathBuf, steps: &[(P, u64, S, u64)], want: i32| {
        let mut c = Command::new(x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut output = c.stdout.take().unwrap();
        for (phase, request_word, status, response_word) in steps {
            let mut req = [0; w::REQUEST_BYTES];
            output.read_exact(&mut req).unwrap();
            assert_eq!(req, w::request(&plan, *phase, *request_word));
            if *phase == P::Commit {
                let mut b = [0];
                assert_eq!(output.read(&mut b).unwrap(), 0);
            }
            input
                .write_all(&w::response(&plan, *phase, *status, *response_word))
                .unwrap();
        }
        drop(input);
        let mut tail = Vec::new();
        output.read_to_end(&mut tail).unwrap();
        assert!(tail.is_empty());
        assert_eq!(c.wait().unwrap().code(), Some(want));
    };
    let begin = (P::Begin, 0, S::Ack, 0);
    for v in [0, 1, 42, 1234, u64::MAX / 2] {
        run(
            &x,
            &[
                begin,
                (P::Lookup, 0, S::Ack, v),
                (P::Insert, v * 2, S::Ack, 0),
                (P::Commit, 0, S::Committed, 0),
            ],
            0,
        );
    }
    run(&x, &[begin, (P::Lookup, 0, S::Ack, u64::MAX)], 70);
    run(&x, &[begin, (P::Lookup, 0, S::Missing, 0)], 92);
    run(&x, &[begin, (P::Lookup, 0, S::LookupFailed, 0)], 85);
    run(
        &x,
        &[
            begin,
            (P::Lookup, 0, S::Ack, 42),
            (P::Insert, 84, S::Serialization, 0),
        ],
        91,
    );
    run(
        &x,
        &[
            begin,
            (P::Lookup, 0, S::Ack, 42),
            (P::Insert, 84, S::InsertFailed, 0),
        ],
        86,
    );
    run(
        &x,
        &[
            begin,
            (P::Lookup, 0, S::Ack, 42),
            (P::Insert, 84, S::Ack, 0),
            (P::Commit, 0, S::CommitUnknown, 0),
        ],
        88,
    );
    run(&x, &[(P::Begin, 0, S::NoDispatch, 0)], 83);
    run(&x, &[(P::Begin, 0, S::BeginFailed, 0)], 84);
    run(&x, &[begin, (P::Lookup, 0, S::RollbackUnconfirmed, 0)], 87);
    let narrow = MIXED.replace("distinct UInt64", "distinct Int8");
    let a = db::parse_mixed_application(&narrow).unwrap();
    let (_d, xn) = compile(&w::generate(&a, &plan));
    run(
        &xn,
        &[
            begin,
            (P::Lookup, 0, S::Ack, (-42i64) as u64),
            (P::Insert, (-84i64) as u64, S::Ack, 0),
            (P::Commit, 0, S::Committed, 0),
        ],
        0,
    );
    run(&xn, &[begin, (P::Lookup, 0, S::Ack, 214)], 81); // invalid zero-extended negative
    let narrow = MIXED.replace("distinct UInt64", "distinct UInt8");
    let a = db::parse_mixed_application(&narrow).unwrap();
    let (_d, xn) = compile(&w::generate(&a, &plan));
    run(&xn, &[begin, (P::Lookup, 0, S::Ack, 256)], 81);
    let mut bad = vec![
        w::response(&[0; 32], P::Begin, S::Ack, 0).to_vec(),
        w::response(&plan, P::Lookup, S::Ack, 0).to_vec(),
        vec![0; 12],
    ];
    let mut v = w::response(&plan, P::Begin, S::Ack, 0);
    v[56] = 1;
    bad.push(v.to_vec());
    let mut v = w::response(&plan, P::Begin, S::Ack, 0);
    v[54] = 1;
    bad.push(v.to_vec());
    let mut v = w::response(&plan, P::Begin, S::BeginFailed, 0).to_vec();
    v.push(1);
    bad.push(v);
    for reply in bad {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut req = [0; w::REQUEST_BYTES];
        c.stdout.take().unwrap().read_exact(&mut req).unwrap();
        c.stdin.take().unwrap().write_all(&reply).unwrap();
        assert_eq!(c.wait().unwrap().code(), Some(81));
    }
    for probe in [
        "mov eax,41",
        "mov eax,257",
        "mov eax,59",
        "mov eax,39",
        "mov eax,1\n mov edi,1\n lea rsi,[rip+.Lrequest2+1]\n mov edx,56",
        "mov eax,1\n mov edi,2\n lea rsi,[rip+.Lrequest2]\n mov edx,56",
        "mov eax,1\n movabs rdi,4294967297\n lea rsi,[rip+.Lrequest2]\n mov edx,56",
        "mov eax,1\n mov edi,1\n lea rsi,[rip+.Lrequest2]\n mov edx,48",
        "mov eax,0\n xor edi,edi\n lea rsi,[rip+.Lresponse+1]\n mov edx,64",
        "mov eax,3\n xor edi,edi",
        "mov eax,7\n lea rdi,[rip+.Lpollfd]\n mov esi,1\n mov edx,1",
    ] {
        let (_d, x) = compile(&asm.replace(
            ".Lsandboxed:",
            &format!(".Lsandboxed:\n {probe}\n syscall\n ud2"),
        ));
        let c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        assert_eq!(
            c.wait_with_output().unwrap().status.signal(),
            Some(31),
            "probe {probe}"
        );
    }
}

const ORDERED: &str = include_str!("../../examples/postgresql_native_plan/ledger.xeo");
#[test]
fn ordered_plan_immutable_slots_exact_types_and_bounds() {
    use db::{OrderedAction as Act, OrderedArgument as A, OrderedKind as K};
    let app = db::parse_ordered_application(ORDERED).unwrap();
    assert_eq!(app.steps().len(), 5);
    assert_eq!(app.actions().len(), 7);
    assert_eq!(app.slots().len(), 5);
    assert_eq!(
        app.steps().iter().map(|s| s.kind()).collect::<Vec<_>>(),
        [K::Lookup, K::Insert, K::Lookup, K::Insert, K::Lookup]
    );
    assert_eq!(app.steps()[1].arguments()[2], A::Slot(1));
    assert_eq!(app.steps()[3].arguments()[2], A::Slot(3));
    assert_eq!(
        app.actions()[1],
        Act::Calculate {
            function: 0,
            input: 0,
            second: None,
            output: 1
        }
    );
    assert!(db::is_ordered_application(ORDERED).unwrap());
    assert!(db::parse_mixed_application(ORDERED).is_err());
    assert!(db::parse_write_application(ORDERED).is_err());
    assert!(db::parse_schema(ORDERED).is_err());
    for (a, b) in [
        ("let rate =", "var rate ="),
        ("let total = double(rate)", "let total = double(billed)"),
        ("let journal = double(billed)", "let total = double(billed)"),
        ("let saved = db.lookupRequired", "db.lookupRequired"),
        ("db.insert(add_invoice", "let bad=db.insert(add_invoice"),
        ("let total = double(rate)", "let total = double(42)"),
        ("let total = double(rate)", "let total = unknown(rate)"),
        (
            "RateId(\"07070707-0707-0707-0707-070707070707\"), total",
            "RateId(\"07070707-0707-0707-0707-070707070707\"), billed",
        ),
        (
            "RateId(\"07070707-0707-0707-0707-070707070707\"), total",
            "rate, total",
        ),
        (
            "return Cents(unwrap(rate) + unwrap(rate))",
            "main() return rate",
        ),
        (
            "fn double(rate:Cents)->Cents",
            "fn double(rate:Cents)->Cents ensures true",
        ),
        (
            "fn double(rate:Cents)->Cents",
            "fn double(rate:UInt64)->Cents",
        ),
    ] {
        let s = ORDERED.replace(a, b);
        assert_ne!(s, ORDERED);
        assert!(
            db::parse_ordered_application(&s).is_err(),
            "accepted {a}->{b}"
        )
    }
    // Repeated same plan positions, exact 16 vs 17 DB steps.
    let mut many = ORDERED[..ORDERED.find("fn double").unwrap()].to_owned();
    many.push_str("fn main(){transaction db plan{");
    for i in 0..15 {
        many.push_str(&format!("let r{i}=db.lookupRequired(obtain_rate,RateId(\"07070707-0707-0707-0707-070707070707\"));"))
    }
    many.push_str("db.insert(add_invoice,InvoiceId(\"0b0b0b0b-0b0b-0b0b-0b0b-0b0b0b0b0b0b\"),RateId(\"07070707-0707-0707-0707-070707070707\"),r14)}}");
    assert_eq!(
        db::parse_ordered_application(&many).unwrap().steps().len(),
        16
    );
    assert!(db::parse_ordered_application(&many.replace("db.insert","let r15=db.lookupRequired(obtain_rate,RateId(\"07070707-0707-0707-0707-070707070707\")); db.insert")).is_err());
}
#[test]
fn ordered_native_generic_dynamic_word_frames_and_sandbox() {
    use w::Status as S;
    use xeo_compiler::db_ordered_child as w;
    let fp = [0x37; 32];
    let a = db::parse_ordered_application(ORDERED).unwrap();
    let asm = w::generate(&a, &fp);
    let (_d, x) = compile(&asm);
    let words = |value: u64| {
        let mut a = [0; w::WORDS];
        a[2] = value;
        a
    };
    let zero = [0; w::WORDS];
    let run = |x: &PathBuf, steps: &[(usize, [u64; w::WORDS], S, u64)], want: i32| {
        let mut c = Command::new(x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        for (step, request, status, reply) in steps {
            let mut req = [0; w::REQUEST_BYTES];
            out.read_exact(&mut req).unwrap();
            assert_eq!(req, w::request(&fp, *step, *request));
            if *step == 6 {
                let mut b = [0];
                assert_eq!(out.read(&mut b).unwrap(), 0)
            }
            input
                .write_all(&w::response(&fp, *step, *status, *reply))
                .unwrap();
        }
        drop(input);
        let mut tail = Vec::new();
        out.read_to_end(&mut tail).unwrap();
        assert!(tail.is_empty());
        assert_eq!(c.wait().unwrap().code(), Some(want));
    };
    let start = (0, zero, S::Ack, 0);
    let flow = [
        start,
        (1, zero, S::Ack, 42),
        (2, words(84), S::Ack, 0),
        (3, zero, S::Ack, 84),
        (4, words(168), S::Ack, 0),
        (5, zero, S::Ack, 168),
        (6, zero, S::Committed, 0),
    ];
    run(&x, &flow, 0);
    run(
        &x,
        &[flow[0], flow[1], flow[2], (3, zero, S::Ack, u64::MAX)],
        70,
    ); // late arithmetic trap after first write
    run(
        &x,
        &[
            flow[0],
            flow[1],
            flow[2],
            flow[3],
            flow[4],
            (5, zero, S::Missing, 0),
        ],
        92,
    ); // late failure after both writes
    run(
        &x,
        &[flow[0], flow[1], (2, words(84), S::Serialization, 0)],
        91,
    );
    run(
        &x,
        &[
            flow[0],
            flow[1],
            flow[2],
            flow[3],
            flow[4],
            flow[5],
            (6, zero, S::CommitUnknown, 0),
        ],
        88,
    );
    // Multiple independent functions and dynamic args in arbitrary positions.
    let variant = ORDERED
        .replace(
            "fn main()",
            "fn triple(rate:Cents)->Cents { return Cents(unwrap(rate)*UInt64(3)) } fn main()",
        )
        .replace(
            "let journal = double(billed)",
            "let journal = triple(billed)",
        );
    let app = db::parse_ordered_application(&variant).unwrap();
    assert_eq!(app.calculations().len(), 2);
    let (_d, x2) = compile(&w::generate(&app, &fp));
    run(
        &x2,
        &[
            flow[0],
            flow[1],
            flow[2],
            flow[3],
            (4, words(252), S::Ack, 0),
            (5, zero, S::Ack, 252),
            flow[6],
        ],
        0,
    );
    // Literal placeholders are always zero; two dynamic slots at distinct
    // positions reach the pipe from the checked native request frame.
    let variant = ORDERED
        .replace(
            "@references(Rate.id) rate: RateId\n    cents: Cents",
            "@references(Rate.id) rate: RateId\n    cents: Cents\n    tax: Cents",
        )
        .replace(
            "insert add_invoice(id: InvoiceId, rate: RateId, cents: Cents)",
            "insert add_invoice(cents: Cents, id: InvoiceId, rate: RateId, tax:Cents)",
        )
        .replace(
            "INSERT INTO Invoice (id, rate, cents) VALUES (:id, :rate, :cents)",
            "INSERT INTO Invoice (id, rate, cents, tax) VALUES (:id, :rate, :cents, :tax)",
        )
        .replace(
            "db.insert(add_invoice, InvoiceId",
            "db.insert(add_invoice, total, InvoiceId",
        )
        .replace(
            "RateId(\"07070707-0707-0707-0707-070707070707\"), total)",
            "RateId(\"07070707-0707-0707-0707-070707070707\"), rate)",
        );
    let app = db::parse_ordered_application(&variant).unwrap();
    let (_d, x4) = compile(&w::generate(&app, &fp));
    let mut dynamic = zero;
    dynamic[0] = 84;
    dynamic[3] = 42;
    run(
        &x4,
        &[
            flow[0],
            flow[1],
            (2, dynamic, S::Ack, 0),
            flow[3],
            flow[4],
            flow[5],
            flow[6],
        ],
        0,
    );
    // Max 16 real native exchanges, including explicit repeated same plan.
    let mut many = ORDERED[..ORDERED.find("fn double").unwrap()].to_owned();
    many.push_str("fn main(){transaction db plan{");
    for i in 0..15 {
        many.push_str(&format!("let r{i}=db.lookupRequired(obtain_rate,RateId(\"07070707-0707-0707-0707-070707070707\"));"))
    }
    many.push_str("db.insert(add_invoice,InvoiceId(\"0b0b0b0b-0b0b-0b0b-0b0b-0b0b0b0b0b0b\"),RateId(\"07070707-0707-0707-0707-070707070707\"),r14)}}");
    let app = db::parse_ordered_application(&many).unwrap();
    let (_d, x5) = compile(&w::generate(&app, &fp));
    let mut c = Command::new(&x5)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = c.stdin.take().unwrap();
    let mut out = c.stdout.take().unwrap();
    for i in 0..=17 {
        let mut b = [0; w::REQUEST_BYTES];
        out.read_exact(&mut b).unwrap();
        let expected = if i == 16 { words(15) } else { zero };
        assert_eq!(b, w::request(&fp, i, expected));
        if i == 17 {
            assert_eq!(out.read(&mut [0; 1]).unwrap(), 0)
        }
        input
            .write_all(&w::response(
                &fp,
                i,
                if i == 17 { S::Committed } else { S::Ack },
                if (1..=15).contains(&i) { i as u64 } else { 0 },
            ))
            .unwrap();
    }
    drop(input);
    assert_eq!(c.wait().unwrap().code(), Some(0));
    // Narrow canonical signed result validation.
    let narrow = ORDERED.replace("distinct UInt64", "distinct Int8");
    let app = db::parse_ordered_application(&narrow).unwrap();
    let (_d, x3) = compile(&w::generate(&app, &fp));
    run(&x3, &[start, (1, zero, S::Ack, 214)], 81);
    for probe in [
        "mov eax,41",
        "mov eax,257",
        "mov eax,59",
        "mov eax,39",
        "mov eax,0x40000001",
        "mov eax,1\n mov edi,1\n lea rsi,[rip+.Lrequest+1]\n mov edx,176",
        "mov eax,1\n mov edi,2\n lea rsi,[rip+.Lrequest]\n mov edx,176",
        "mov eax,1\n movabs rdi,4294967297\n lea rsi,[rip+.Lrequest]\n mov edx,176",
        "mov eax,1\n mov edi,1\n lea rsi,[rip+.Lrequest]\n mov edx,56",
        "mov eax,0\n xor edi,edi\n lea rsi,[rip+.Lresponse+1]\n mov edx,64",
        "mov eax,3\n xor edi,edi",
        "mov eax,7\n lea rdi,[rip+.Lpollfd]\n mov esi,1\n mov edx,1",
    ] {
        let (_d, p) = compile(&asm.replace(
            ".Lsandboxed:",
            &format!(".Lsandboxed:\n {probe}\n syscall\n ud2"),
        ));
        let c = Command::new(&p)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        assert_eq!(
            c.wait_with_output().unwrap().status.signal(),
            Some(31),
            "probe {probe}"
        )
    }
}

const NATIVE_TENANT: &str =
    include_str!("../../examples/postgresql_native_tenant/derived_invoice.xeo");
#[test]
fn native_tenant_marker_is_sealed_and_only_exact_position() {
    use db::{OrderedArgument as A, OrderedKind as K};
    let app = db::parse_tenant_ordered_application(NATIVE_TENANT).unwrap();
    assert!(app.is_tenant());
    assert_eq!(app.steps().len(), 3);
    assert!(app
        .steps()
        .iter()
        .all(|s| s.arguments()[0] == A::TenantAuthority));
    assert_eq!(app.steps()[1].arguments()[3], A::Slot(1));
    assert_eq!(app.steps()[1].kind(), K::Insert);
    assert!(db::is_tenant_ordered_application(NATIVE_TENANT).unwrap());
    assert!(!db::is_ordered_application(NATIVE_TENANT).unwrap());
    assert!(db::parse_ordered_application(NATIVE_TENANT).is_err());
    assert!(db::parse_mixed_application(NATIVE_TENANT).is_err());
    assert!(db::parse_write_application(NATIVE_TENANT).is_err());
    for (a, b) in [
        ("transaction db tenant plan", "transaction db plan"),
        (
            "authorizedTenant,InvoiceId",
            "TenantId(\"07070707-0707-0707-0707-070707070707\"),InvoiceId",
        ),
        ("authorizedTenant,InvoiceId", "seed,InvoiceId"),
        ("authorizedTenant,InvoiceId", "authorizedTenant(),InvoiceId"),
        ("authorizedTenant,InvoiceId", "InvoiceId"),
        (
            "CustomerId(\"07070707-0707-0707-0707-070707070707\")",
            "authorizedTenant",
        ),
        (
            "let total=double(seed)",
            "let authorizedTenant=double(seed)",
        ),
        ("double(seed)", "double(authorizedTenant)"),
        (
            "return cents+cents",
            "let authorizedTenant=1 return cents+cents",
        ),
        ("fn double(cents", "fn authorizedTenant(cents"),
        (
            "fn double(cents:UInt64)",
            "fn double(authorizedTenant:UInt64)",
        ),
        ("@tenantScoped ", ""),
    ] {
        let s = NATIVE_TENANT.replace(a, b);
        assert_ne!(s, NATIVE_TENANT);
        assert!(
            db::parse_tenant_ordered_application(&s).is_err(),
            "accepted {a}->{b}"
        )
    }
    let moved = NATIVE_TENANT
        .replace(
            "find_invoice(tenant:TenantId,id:InvoiceId)",
            "find_invoice(id:InvoiceId,tenant:TenantId)",
        )
        .replace(
            "find_invoice,authorizedTenant,InvoiceId(\"09090909-0909-0909-0909-090909090909\")",
            "find_invoice,InvoiceId(\"09090909-0909-0909-0909-090909090909\"),authorizedTenant",
        )
        .replace(
            "find_invoice,authorizedTenant,InvoiceId(\"0b0b0b0b-0b0b-0b0b-0b0b-0b0b0b0b0b0b\")",
            "find_invoice,InvoiceId(\"0b0b0b0b-0b0b-0b0b-0b0b-0b0b0b0b0b0b\"),authorizedTenant",
        );
    let moved = db::parse_tenant_ordered_application(&moved).unwrap();
    assert_eq!(moved.steps()[0].arguments()[1], A::TenantAuthority);
    assert_ne!(moved.canonical_arguments(), app.canonical_arguments());
}
#[test]
fn actual_native_tenant_v8_wire_authority_zero_and_catalog_refusal() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let fp = [0x48; 32];
    let app = db::parse_tenant_ordered_application(NATIVE_TENANT).unwrap();
    let asm = w::generate(&app, &fp);
    let (_d, x) = compile(&asm);
    let zero = [0; w::WORDS];
    let words = |value: u64| {
        let mut a = zero;
        a[3] = value;
        a
    };
    let run = |steps: &[(usize, [u64; w::WORDS], S, u64)], want: i32| {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut output = c.stdout.take().unwrap();
        for (step, req, status, reply) in steps {
            let mut b = [0; w::REQUEST_BYTES];
            output.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::Tenant, &fp, *step, *req));
            assert_eq!(&b[..8], b"XEOQ0008");
            if *step == 4 {
                assert_eq!(output.read(&mut [0; 1]).unwrap(), 0);
            }
            input
                .write_all(&w::response_for(P::Tenant, &fp, *step, *status, *reply))
                .unwrap();
        }
        drop(input);
        let mut tail = Vec::new();
        output.read_to_end(&mut tail).unwrap();
        assert!(tail.is_empty());
        assert_eq!(c.wait().unwrap().code(), Some(want));
    };
    let begin = (0, zero, S::Ack, 0);
    for seed in [42, 43] {
        run(
            &[
                begin,
                (1, zero, S::Ack, seed),
                (2, words(seed * 2), S::Ack, 0),
                (3, zero, S::Ack, seed * 2),
                (4, zero, S::Committed, 0),
            ],
            0,
        )
    }
    run(&[(0, zero, S::CatalogRefused, 0)], 93);
    run(&[(0, zero, S::RollbackUnconfirmed, 0)], 87);
    run(
        &[
            begin,
            (1, zero, S::Ack, 42),
            (2, words(84), S::TenantMismatch, 0),
        ],
        94,
    );
    run(
        &[
            begin,
            (1, zero, S::Ack, 42),
            (2, words(84), S::Ack, 0),
            (3, zero, S::Missing, 0),
        ],
        92,
    );
    run(&[begin, (1, zero, S::Ack, u64::MAX)], 70);
    let mut mask = [false; w::WORDS];
    mask[3] = true;
    assert_eq!(
        w::parse_request_for(
            P::Tenant,
            &fp,
            2,
            &w::request_for(P::Tenant, &fp, 2, words(84)),
            &mask
        ),
        Some(words(84))
    );
    let mut bad = words(84);
    bad[0] = 1;
    assert!(w::parse_request_for(
        P::Tenant,
        &fp,
        2,
        &w::request_for(P::Tenant, &fp, 2, bad),
        &mask
    )
    .is_none());
    assert!(
        w::parse_request(&fp, 2, &w::request_for(P::Tenant, &fp, 2, words(84)), &mask).is_none()
    );
    // V7 response magic cannot acknowledge v8 begin.
    let mut c = Command::new(&x)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut req = [0; w::REQUEST_BYTES];
    c.stdout.take().unwrap().read_exact(&mut req).unwrap();
    c.stdin
        .take()
        .unwrap()
        .write_all(&w::response(&fp, 0, S::Ack, 0))
        .unwrap();
    assert_eq!(c.wait().unwrap().code(), Some(81));
    // Same fixed kernel restrictions, even authority-position writes are only
    // a frame; no arbitrary filesystem, network, or alternate descriptors.
    for probe in [
        "mov eax,41",
        "mov eax,257",
        "mov eax,59",
        "mov eax,39",
        "mov eax,1\n mov edi,1\n lea rsi,[rip+.Lrequest+48]\n mov edx,176",
        "mov eax,1\n mov edi,2\n lea rsi,[rip+.Lrequest]\n mov edx,176",
        "mov eax,1\n movabs rdi,4294967297\n lea rsi,[rip+.Lrequest]\n mov edx,176",
        "mov eax,1\n mov edi,1\n lea rsi,[rip+.Lrequest]\n mov edx,56",
        "mov eax,0\n xor edi,edi\n lea rsi,[rip+.Lresponse+1]\n mov edx,64",
        "mov eax,3\n xor edi,edi",
    ] {
        let (_d, x) = compile(&asm.replace(
            ".Lsandboxed:",
            &format!(".Lsandboxed:\n {probe}\n syscall\n ud2"),
        ));
        let c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        assert_eq!(
            c.wait_with_output().unwrap().status.signal(),
            Some(31),
            "probe {probe}"
        );
    }
}

const NATIVE_OUTBOX: &str = include_str!("../../examples/postgresql_native_outbox/billing.xeo");
#[test]
fn outbox_native_exact_final_action_and_static_enqueue() {
    use db::{OrderedArgument as A, OrderedKind as K};
    let a = db::parse_outbox_ordered_application(NATIVE_OUTBOX).unwrap();
    assert!(a.is_outbox() && !a.is_tenant());
    assert!(a.schema().has_outbox() && !a.schema().has_delivery());
    assert_eq!(
        a.steps().iter().map(|s| s.kind()).collect::<Vec<_>>(),
        [K::Insert, K::Lookup, K::Insert, K::Enqueue]
    );
    assert_eq!(a.steps()[2].arguments()[1], A::Slot(1));
    assert!(a.steps()[3]
        .arguments()
        .iter()
        .all(|a| matches!(a, A::Literal(_))));
    assert!(a
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v3\0"));
    assert!(db::is_outbox_ordered_application(NATIVE_OUTBOX).unwrap());
    assert!(!db::is_ordered_application(NATIVE_OUTBOX).unwrap());
    assert!(db::parse_ordered_application(NATIVE_OUTBOX).is_err());
    assert!(db::parse_tenant_ordered_application(NATIVE_OUTBOX).is_err());
    let delivery = NATIVE_OUTBOX.replace("@outbox @table", "@outboxDelivery @outbox @table");
    assert!(db::parse_outbox_ordered_application(&delivery)
        .unwrap()
        .schema()
        .has_delivery());
    for (from,to) in [
        ("transaction db outbox plan","transaction db plan"),
        ("transaction db outbox plan","transaction db tenant plan"),
        ("db.enqueue(publish_invoice","db.insert(publish_invoice"),
        ("db.enqueue(publish_invoice","let e=db.enqueue(publish_invoice"),
        ("db.enqueue(publish_invoice","db.enqueue(add_invoice"),
        ("EventKey(\"1f1f1f1f","EventId(\"1f1f1f1f"),
        ("String(\"invoice.created\")","total"),
        ("EventId(\"15151515-1515-1515-1515-151515151515\")","InvoiceId(\"15151515-1515-1515-1515-151515151515\")"),
        ("DROP TABLE invoices; --\"))","DROP TABLE invoices; --\")) db.insert(add_invoice,InvoiceId(\"0d0d0d0d-0d0d-0d0d-0d0d-0d0d0d0d0d0d\"),UInt64(1))"),
    ]{
        let bad=NATIVE_OUTBOX.replace(from,to);assert_ne!(bad,NATIVE_OUTBOX);assert!(db::parse_outbox_ordered_application(&bad).is_err(),"accepted {from}->{to}");
    }
    let pair = NATIVE_OUTBOX[..NATIVE_OUTBOX.find("fn double").unwrap()].to_owned()
        + r#"fn main(){transaction db outbox plan{
        db.insert(add_invoice,InvoiceId("0b0b0b0b-0b0b-0b0b-0b0b-0b0b0b0b0b0b"),UInt64(42))
        db.enqueue(publish_invoice,EventId("15151515-1515-1515-1515-151515151515"),EventKey("1f1f1f1f-1f1f-1f1f-1f1f-1f1f1f1f1f1f"),String("invoice.created"),String("payload"))
    }}"#;
    assert_eq!(
        db::parse_outbox_ordered_application(&pair)
            .unwrap()
            .steps()
            .len(),
        2
    );
    let no_enqueue = pair[..pair.find("db.enqueue").unwrap()].to_owned() + "}}";
    assert!(db::parse_outbox_ordered_application(&no_enqueue).is_err());
}
#[test]
fn actual_native_outbox_v9_protocol_commit_failure_trap_and_sandbox() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let fp = [0x59; 32];
    let a = db::parse_outbox_ordered_application(NATIVE_OUTBOX).unwrap();
    let asm = w::generate(&a, &fp);
    assert!(!asm.contains("DROP TABLE"));
    let (_d, x) = compile(&asm);
    let z = [0; w::WORDS];
    let mut dynamic = z;
    dynamic[1] = 84;
    let flow = [
        (0, z, S::Ack, 0),
        (1, z, S::Ack, 0),
        (2, z, S::Ack, 42),
        (3, dynamic, S::Ack, 0),
        (4, z, S::Ack, 0),
        (5, z, S::Committed, 0),
    ];
    let run = |steps: &[(usize, [u64; w::WORDS], S, u64)], want: i32| {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        for (step, words, status, reply) in steps {
            let mut b = [0; w::REQUEST_BYTES];
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::Outbox, &fp, *step, *words));
            assert_eq!(&b[..8], b"XEOQ0009");
            if *step == 5 {
                assert_eq!(out.read(&mut [0]).unwrap(), 0)
            }
            input
                .write_all(&w::response_for(P::Outbox, &fp, *step, *status, *reply))
                .unwrap();
        }
        drop(input);
        let mut tail = Vec::new();
        out.read_to_end(&mut tail).unwrap();
        assert!(tail.is_empty());
        assert_eq!(c.wait().unwrap().code(), Some(want));
    };
    run(&flow, 0);
    run(
        &[
            flow[0],
            flow[1],
            flow[2],
            flow[3],
            (4, z, S::InsertFailed, 0),
        ],
        86,
    );
    run(&[flow[0], flow[1], (2, z, S::Ack, u64::MAX)], 70);
    run(
        &[
            flow[0],
            flow[1],
            flow[2],
            flow[3],
            (4, z, S::RollbackUnconfirmed, 0),
        ],
        87,
    );
    run(
        &[
            flow[0],
            flow[1],
            flow[2],
            flow[3],
            flow[4],
            (5, z, S::CommitUnknown, 0),
        ],
        88,
    );
    assert!(w::parse_request_for(
        P::Outbox,
        &fp,
        4,
        &w::request_for(P::Ordered, &fp, 4, z),
        &[false; w::WORDS]
    )
    .is_none());
    let mut invalid = z;
    invalid[3] = 1;
    assert!(w::parse_request_for(
        P::Outbox,
        &fp,
        4,
        &w::request_for(P::Outbox, &fp, 4, invalid),
        &[false; w::WORDS]
    )
    .is_none());
    let (_d, y) = compile(&asm.replace(
        ".Lsandboxed:",
        ".Lsandboxed:\n  mov eax,41\n  xor edi,edi\n  syscall",
    ));
    let c = Command::new(y)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    assert_eq!(c.wait_with_output().unwrap().status.signal(), Some(31));
}

const NATIVE_UPDATE: &str = include_str!("../../examples/postgresql_native_update/billing.xeo");
#[test]
fn native_update_exact_profile_types_and_order() {
    use db::{OrderedArgument as A, OrderedKind as K};
    let a = db::parse_update_ordered_application(NATIVE_UPDATE).unwrap();
    assert!(a.is_update() && !a.is_outbox() && !a.is_tenant());
    assert!(a.schema().has_updates());
    assert_eq!(
        a.steps().iter().map(|s| s.kind()).collect::<Vec<_>>(),
        [K::Lookup, K::Update, K::Lookup]
    );
    assert_eq!(a.steps()[1].arguments()[1], A::Slot(1));
    assert!(matches!(a.steps()[1].arguments()[0], A::Literal(_)));
    assert!(a
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v4\0"));
    assert!(db::is_update_ordered_application(NATIVE_UPDATE).unwrap());
    assert!(!db::is_ordered_application(NATIVE_UPDATE).unwrap());
    assert!(db::parse_ordered_application(NATIVE_UPDATE).is_err());
    assert!(db::parse_outbox_ordered_application(NATIVE_UPDATE).is_err());
    assert!(db::parse_tenant_ordered_application(NATIVE_UPDATE).is_err());
    for (from, to) in [
        ("transaction db update plan", "transaction db plan"),
        ("transaction db update plan", "transaction db tenant plan"),
        ("db.update(revise_invoice", "db.insert(revise_invoice"),
        ("db.update(revise_invoice", "let x=db.update(revise_invoice"),
        ("db.update(revise_invoice", "db.update(add_invoice"),
        (
            "db.update(revise_invoice,InvoiceId",
            "db.update(revise_invoice,UUID",
        ),
        ("070707070707\"),total", "070707070707\"),UInt8(1)"),
        ("070707070707\"),total", "070707070707\"),saved"),
        (
            "db.update(revise_invoice,InvoiceId(\"07070707-0707-0707-0707-070707070707\"),total)",
            "",
        ),
        ("let seed=db.lookupRequired", "let seed=db.execute"),
        ("return cents+cents", "return String(\"bad\")"),
    ] {
        let bad = NATIVE_UPDATE.replace(from, to);
        assert_ne!(bad, NATIVE_UPDATE);
        assert!(
            db::parse_update_ordered_application(&bad).is_err(),
            "accepted {from}->{to}"
        );
    }
    let prefix = &NATIVE_UPDATE[..NATIVE_UPDATE.find("fn double").unwrap()];
    let pair=format!("{prefix} fn main(){{transaction db update plan{{db.insert(add_invoice,InvoiceId(\"0b0b0b0b-0b0b-0b0b-0b0b-0b0b0b0b0b0b\"),UInt64(42),UInt8(1),UInt8(11));db.update(revise_invoice,InvoiceId(\"0b0b0b0b-0b0b-0b0b-0b0b-0b0b0b0b0b0b\"),UInt64(84))}}}}");
    assert_eq!(
        db::parse_update_ordered_application(&pair)
            .unwrap()
            .steps()
            .len(),
        2
    );
}
#[test]
fn actual_native_update_v10_dynamic_word_and_fail_closed() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let fp = [0x63; 32];
    let a = db::parse_update_ordered_application(NATIVE_UPDATE).unwrap();
    let asm = w::generate(&a, &fp);
    let (_d, x) = compile(&asm);
    let z = [0; w::WORDS];
    let mut dynword = z;
    dynword[1] = 84;
    let flow = [
        (0, z, S::Ack, 0),
        (1, z, S::Ack, 42),
        (2, dynword, S::Ack, 0),
        (3, z, S::Ack, 84),
        (4, z, S::Committed, 0),
    ];
    let run = |steps: &[(usize, [u64; w::WORDS], S, u64)], want: i32| {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        for (step, words, status, reply) in steps {
            let mut b = [0; w::REQUEST_BYTES];
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::Update, &fp, *step, *words));
            assert_eq!(&b[..8], b"XEOQ0010");
            if *step == 4 {
                assert_eq!(out.read(&mut [0]).unwrap(), 0)
            }
            input
                .write_all(&w::response_for(P::Update, &fp, *step, *status, *reply))
                .unwrap();
        }
        drop(input);
        let mut tail = Vec::new();
        out.read_to_end(&mut tail).unwrap();
        assert!(tail.is_empty());
        assert_eq!(c.wait().unwrap().code(), Some(want));
    };
    run(&flow, 0);
    run(&[flow[0], flow[1], (2, dynword, S::InsertFailed, 0)], 86);
    run(&[flow[0], flow[1], (2, dynword, S::Serialization, 0)], 91);
    run(&[flow[0], (1, z, S::Ack, u64::MAX)], 70);
    run(&[flow[0], flow[1], flow[2], (3, z, S::Missing, 0)], 92);
    run(
        &[
            flow[0],
            flow[1],
            flow[2],
            flow[3],
            (4, z, S::CommitUnknown, 0),
        ],
        88,
    );
    let mut mask = [false; w::WORDS];
    mask[1] = true;
    assert_eq!(
        w::parse_request_for(
            P::Update,
            &fp,
            2,
            &w::request_for(P::Update, &fp, 2, dynword),
            &mask
        ),
        Some(dynword)
    );
    for p in [P::Ordered, P::Tenant, P::Outbox] {
        assert!(w::parse_request_for(
            P::Update,
            &fp,
            2,
            &w::request_for(p, &fp, 2, dynword),
            &mask
        )
        .is_none());
    }
    let mut bad = dynword;
    bad[0] = 1;
    assert!(w::parse_request_for(
        P::Update,
        &fp,
        2,
        &w::request_for(P::Update, &fp, 2, bad),
        &mask
    )
    .is_none());
    let (_d, y) = compile(&asm.replace(
        ".Lsandboxed:",
        ".Lsandboxed:\n  mov eax,41\n  xor edi,edi\n  syscall",
    ));
    let c = Command::new(y)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    assert_eq!(c.wait_with_output().unwrap().status.signal(), Some(31));
}

const NATIVE_VERSION: &str = include_str!("../../examples/postgresql_native_version/billing.xeo");
#[test]
fn native_version_exact_profile_and_nominal_slot() {
    use db::{OrderedArgument as A, OrderedKind as K};
    let a = db::parse_version_ordered_application(NATIVE_VERSION).unwrap();
    assert!(a.is_version() && a.is_update() && !a.is_tenant() && !a.is_outbox());
    assert_eq!(
        a.steps().iter().map(|s| s.kind()).collect::<Vec<_>>(),
        [K::Lookup, K::Update, K::Lookup]
    );
    assert_eq!(a.steps()[1].arguments()[1], A::Slot(0));
    assert!(matches!(a.steps()[1].arguments()[2], A::Literal(_)));
    assert!(a
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v5\0"));
    assert!(db::is_version_ordered_application(NATIVE_VERSION).unwrap());
    assert!(db::parse_update_ordered_application(
        &NATIVE_VERSION.replace("db version plan", "db update plan")
    )
    .is_err());
    assert!(db::parse_version_ordered_application(
        &NATIVE_VERSION
            .replace("@version version", "version")
            .replace(
                "SET cents=:cents WHERE id=:id AND version=:expected",
                "SET cents=:cents, version=:expected WHERE id=:id"
            )
    )
    .is_err());
    for (a, b) in [
        ("),expected,UInt64(84)", "),UInt64(0),UInt64(84)"),
        ("),expected,UInt64(84)", "),saved,UInt64(84)"),
        ("),expected,UInt64(84)", "),expected,InvoiceVersion(84)"),
        (" AND version=:expected", ""),
        ("SET cents=:cents", "SET cents=:cents,version=:expected"),
        ("db.update(revise_invoice", "db.insert(revise_invoice"),
    ] {
        let bad = NATIVE_VERSION.replace(a, b);
        assert_ne!(bad, NATIVE_VERSION);
        assert!(
            db::parse_version_ordered_application(&bad).is_err(),
            "{a}->{b}"
        );
    }
}
#[test]
fn actual_native_version_v11_slot_and_conflict_receipt() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let fp = [0x65; 32];
    let a = db::parse_version_ordered_application(NATIVE_VERSION).unwrap();
    let asm = w::generate(&a, &fp);
    let (_d, x) = compile(&asm);
    let z = [0; w::WORDS];
    let mut dynamic = z;
    dynamic[1] = u64::MAX - 1;
    let flow = [
        (0, z, S::Ack, 0),
        (1, z, S::Ack, u64::MAX - 1),
        (2, dynamic, S::Ack, 0),
        (3, z, S::Ack, u64::MAX),
        (4, z, S::Committed, 0),
    ];
    let run = |steps: &[(usize, [u64; w::WORDS], S, u64)], want: i32| {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        for (step, words, status, reply) in steps {
            let mut b = [0; w::REQUEST_BYTES];
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::Version, &fp, *step, *words));
            assert_eq!(&b[..8], b"XEOQ0011");
            if *step == 4 {
                assert_eq!(out.read(&mut [0]).unwrap(), 0)
            }
            input
                .write_all(&w::response_for(P::Version, &fp, *step, *status, *reply))
                .unwrap();
        }
        drop(input);
        let mut tail = Vec::new();
        out.read_to_end(&mut tail).unwrap();
        assert!(tail.is_empty());
        assert_eq!(c.wait().unwrap().code(), Some(want));
    };
    run(&flow, 0);
    for (status, want) in [
        (S::VersionConflictOrMissing, 95),
        (S::InsertFailed, 86),
        (S::Serialization, 91),
        (S::RollbackUnconfirmed, 87),
    ] {
        run(&[flow[0], flow[1], (2, dynamic, status, 0)], want);
    }
    run(
        &[
            flow[0],
            flow[1],
            flow[2],
            flow[3],
            (4, z, S::CommitUnknown, 0),
        ],
        88,
    );
    let mut mask = [false; w::WORDS];
    mask[1] = true;
    assert_eq!(
        w::parse_request_for(
            P::Version,
            &fp,
            2,
            &w::request_for(P::Version, &fp, 2, dynamic),
            &mask
        ),
        Some(dynamic)
    );
    for p in [P::Ordered, P::Tenant, P::Outbox, P::Update] {
        assert!(w::parse_request_for(
            P::Version,
            &fp,
            2,
            &w::request_for(p, &fp, 2, dynamic),
            &mask
        )
        .is_none());
    }
    dynamic[0] = 1;
    assert!(w::parse_request_for(
        P::Version,
        &fp,
        2,
        &w::request_for(P::Version, &fp, 2, dynamic),
        &mask
    )
    .is_none());
}

const NATIVE_VERIFIED: &str = include_str!("../../examples/postgresql_native_verified/billing.xeo");
#[test]
fn native_verified_requires_every_calculation_and_exact_profile() {
    use db::OrderedKind as K;
    let a = db::parse_verified_ordered_application(NATIVE_VERIFIED).unwrap();
    assert!(a.is_verified() && !a.is_update() && !a.is_tenant() && !a.is_outbox());
    assert_eq!(
        a.steps().iter().map(|s| s.kind()).collect::<Vec<_>>(),
        [K::Insert, K::Lookup, K::Insert]
    );
    assert_eq!(a.calculations().len(), 1);
    let proof = a.calculations()[0].proof().unwrap();
    assert!(proof.has_requires);
    assert_eq!(
        proof.affine.as_ref().unwrap().result_range,
        (0, 18446744073709551614)
    );
    assert!(a
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v6\0"));
    let evidence = String::from_utf8(a.canonical_proofs().unwrap()).unwrap();
    assert!(evidence.contains("affine\tdouble\tcents:UInt64\tUInt64\ttrue\t0:9223372036854775807:9223372036854775808\t0:18446744073709551614"));
    assert!(a.phase_can_fail_precondition(3));
    for n in [0, 1, 2, 4, 5] {
        assert!(!a.phase_can_fail_precondition(n))
    }
    for (from, to) in [
        ("transaction db verified plan", "transaction db plan"),
        ("ensures result==cents+cents", ""),
        ("ensures result==cents+cents", "ensures result==cents"),
        ("cents<=9223372036854775807", "cents<=9223372036854775808"),
        ("cents<=9223372036854775807", "cents<0"),
        ("return cents+cents", "return cents*cents"),
        ("let total=double(seed)", "let total=double(missing)"),
    ] {
        let bad = NATIVE_VERIFIED.replace(from, to);
        assert_ne!(bad, NATIVE_VERIFIED);
        assert!(
            db::parse_verified_ordered_application(&bad).is_err(),
            "{from}->{to}"
        );
    }
    assert!(db::parse_ordered_application(
        &NATIVE_VERIFIED.replace("transaction db verified plan", "transaction db plan")
    )
    .is_err());
}
#[test]
fn actual_native_verified_v12_gate_and_request() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let fp = [0x66; 32];
    let a = db::parse_verified_ordered_application(NATIVE_VERIFIED).unwrap();
    let asm = w::generate(&a, &fp);
    assert!(asm.contains(".Lcontract_fail:"));
    let (_d, x) = compile(&asm);
    let z = [0; w::WORDS];
    let mut dynamic = z;
    dynamic[1] = 84;
    let run = |seed: u64, want: i32| {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        for (step, words, status, reply) in
            [(0, z, S::Ack, 0), (1, z, S::Ack, 0), (2, z, S::Ack, seed)]
        {
            let mut b = [0; w::REQUEST_BYTES];
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::Verified, &fp, step, words));
            input
                .write_all(&w::response_for(P::Verified, &fp, step, status, reply))
                .unwrap();
        }
        if want == 0 {
            let mut b = [0; w::REQUEST_BYTES];
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::Verified, &fp, 3, dynamic));
            input
                .write_all(&w::response_for(P::Verified, &fp, 3, S::Ack, 0))
                .unwrap();
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::Verified, &fp, 4, z));
            assert_eq!(out.read(&mut [0]).unwrap(), 0);
            input
                .write_all(&w::response_for(P::Verified, &fp, 4, S::Committed, 0))
                .unwrap();
        }
        drop(input);
        let mut tail = Vec::new();
        out.read_to_end(&mut tail).unwrap();
        assert!(tail.is_empty());
        assert_eq!(c.wait().unwrap().code(), Some(want));
    };
    run(42, 0);
    run(9223372036854775808, 78);
    assert!(w::parse_request_for(
        P::Verified,
        &fp,
        1,
        &w::request_for(P::Ordered, &fp, 1, z),
        &[false; w::WORDS]
    )
    .is_none());
}

const NATIVE_VERIFIED_PAIR: &str =
    include_str!("../../examples/postgresql_native_verified_pair/billing.xeo");
#[test]
fn verified_pair_exact_operands_boxes_and_domains() {
    use db::{OrderedAction as A, OrderedKind as K};
    let a = db::parse_verified_ordered_application(NATIVE_VERIFIED_PAIR).unwrap();
    assert!(a.is_verified_pair() && a.is_verified());
    assert_eq!(
        a.steps().iter().map(|s| s.kind()).collect::<Vec<_>>(),
        [K::Insert, K::Lookup, K::Lookup, K::Insert]
    );
    let p = a.calculations()[0].proof().unwrap();
    assert_eq!(p.parameters.len(), 2);
    assert_eq!(
        p.affine.as_ref().unwrap().intervals,
        [(0, 9223372036854775807); 2]
    );
    assert_eq!(
        p.affine.as_ref().unwrap().result_range,
        (0, 18446744073709551614)
    );
    assert!(a.actions().contains(&A::Calculate {
        function: 0,
        input: 0,
        second: Some(1),
        output: 2
    }));
    assert!(a
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v7\0"));
    let single = db::parse_verified_ordered_application(NATIVE_VERIFIED).unwrap();
    assert!(!single.is_verified_pair());
    assert!(single
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v6\0"));
    let swapped = db::parse_verified_ordered_application(
        &NATIVE_VERIFIED_PAIR.replace("sum(first,second)", "sum(second,first)"),
    )
    .unwrap();
    assert_ne!(a.canonical_arguments(), swapped.canonical_arguments());
    assert!(a.phase_can_fail_precondition(4));
    for n in [0, 1, 2, 3, 5] {
        assert!(!a.phase_can_fail_precondition(n));
    }
    for (from, to) in [
        ("sum(first,second)", "sum(first)"),
        ("sum(first,second)", "sum(first,second,first)"),
        ("sum(first,second)", "sum(first,missing)"),
        ("sum(first,second)", "sum(first,UInt64(2))"),
        ("second:UInt64", "second:UInt32"),
        (" && second<=9223372036854775807", ""),
        (
            "first<=9223372036854775807 && second<=9223372036854775807",
            "first<=second",
        ),
        ("ensures result==first+second", "ensures result==first"),
        ("transaction db verified plan", "transaction db plan"),
    ] {
        let bad = NATIVE_VERIFIED_PAIR.replace(from, to);
        assert_ne!(bad, NATIVE_VERIFIED_PAIR);
        assert!(
            db::parse_verified_ordered_application(&bad).is_err(),
            "{from}->{to}"
        );
    }
}
#[test]
fn actual_native_verified_pair_v13_two_registers_both_guards() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let fp = [0x67; 32];
    let a = db::parse_verified_ordered_application(NATIVE_VERIFIED_PAIR).unwrap();
    let asm = w::generate(&a, &fp);
    assert!(asm.contains("mov rsi,[rip+.Lslots+8]"));
    let (_d, x) = compile(&asm);
    let z = [0; w::WORDS];
    let run = |first: u64, second: u64, want: i32| {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        for (step, reply) in [(0, 0), (1, 0), (2, first), (3, second)] {
            let mut b = [0; w::REQUEST_BYTES];
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::VerifiedPair, &fp, step, z));
            input
                .write_all(&w::response_for(P::VerifiedPair, &fp, step, S::Ack, reply))
                .unwrap();
        }
        if want == 0 {
            let mut dynamic = z;
            dynamic[1] = first + second;
            let mut b = [0; w::REQUEST_BYTES];
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::VerifiedPair, &fp, 4, dynamic));
            input
                .write_all(&w::response_for(P::VerifiedPair, &fp, 4, S::Ack, 0))
                .unwrap();
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::VerifiedPair, &fp, 5, z));
            assert_eq!(out.read(&mut [0]).unwrap(), 0);
            input
                .write_all(&w::response_for(P::VerifiedPair, &fp, 5, S::Committed, 0))
                .unwrap();
        }
        drop(input);
        let mut tail = Vec::new();
        out.read_to_end(&mut tail).unwrap();
        assert!(tail.is_empty());
        assert_eq!(c.wait().unwrap().code(), Some(want));
    };
    run(42, 43, 0);
    run(u64::MAX / 2, u64::MAX / 2, 0);
    run(u64::MAX / 2 + 1, 1, 78);
    run(1, u64::MAX / 2 + 1, 78);
    assert!(w::parse_request_for(
        P::VerifiedPair,
        &fp,
        2,
        &w::request_for(P::Verified, &fp, 2, z),
        &[false; w::WORDS]
    )
    .is_none());
}

const NATIVE_VERIFIED_VERSION: &str =
    include_str!("../../examples/postgresql_native_verified_version/billing.xeo");
#[test]
fn verified_version_requires_actual_proved_cas_set_and_exact_profile() {
    use db::{OrderedArgument as A, OrderedKind as K};
    let a = db::parse_verified_version_ordered_application(NATIVE_VERIFIED_VERSION).unwrap();
    assert!(
        a.is_verified_version()
            && a.is_version()
            && a.is_update()
            && a.is_verified()
            && !a.is_tenant()
            && !a.is_outbox()
    );
    assert_eq!(
        a.steps().iter().map(|s| s.kind()).collect::<Vec<_>>(),
        [K::Insert, K::Lookup, K::Lookup, K::Update, K::Lookup]
    );
    assert_eq!(a.steps()[3].arguments()[1], A::Slot(1));
    assert_eq!(a.steps()[3].arguments()[2], A::Slot(2));
    let p = a.calculations()[0].proof().unwrap();
    assert_eq!(
        p.affine.as_ref().unwrap().intervals,
        [(10, u64::MAX as i128)]
    );
    assert_eq!(
        p.affine.as_ref().unwrap().result_range,
        (0, (u64::MAX - 10) as i128)
    );
    assert!(a
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v8\0"));
    assert!(a.phase_can_fail_precondition(4));
    for n in [0, 1, 2, 3, 5, 6] {
        assert!(!a.phase_can_fail_precondition(n))
    }
    for (from, to) in [
        (
            "transaction db verified version plan",
            "transaction db version plan",
        ),
        (
            "transaction db verified version plan",
            "transaction db verified plan",
        ),
        ("ensures result==cents-10", ""),
        ("ensures result==cents-10", "ensures result==cents"),
        ("requires cents>=10", "requires cents>=0"),
        ("),expected,total", "),expected,UInt64(32)"),
        ("),expected,total", "),expected,cents"),
        ("),expected,total", "),UInt64(0),total"),
        (" AND version=:expected", ""),
        ("SET cents=:cents", "SET cents=:cents,version=:expected"),
    ] {
        let bad = NATIVE_VERIFIED_VERSION.replace(from, to);
        assert_ne!(bad, NATIVE_VERIFIED_VERSION);
        assert!(
            db::parse_verified_version_ordered_application(&bad).is_err(),
            "{from}->{to}"
        );
    }
    assert!(
        db::parse_version_ordered_application(&NATIVE_VERIFIED_VERSION.replace(
            "transaction db verified version plan",
            "transaction db version plan"
        ))
        .is_err()
    );
}
#[test]
fn actual_native_verified_version_v14_gate_cas_and_commit_ambiguity() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let fp = [0x68; 32];
    let a = db::parse_verified_version_ordered_application(NATIVE_VERIFIED_VERSION).unwrap();
    let asm = w::generate(&a, &fp);
    let (_d, x) = compile(&asm);
    let z = [0; w::WORDS];
    let run = |cents: u64, version: u64, outcome: S, want: i32| {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        for (step, reply) in [(0, 0), (1, 0), (2, cents), (3, version)] {
            let mut b = [0; w::REQUEST_BYTES];
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::VerifiedVersion, &fp, step, z));
            input
                .write_all(&w::response_for(
                    P::VerifiedVersion,
                    &fp,
                    step,
                    S::Ack,
                    reply,
                ))
                .unwrap();
        }
        if want != 78 {
            let mut dynamic = z;
            dynamic[1] = version;
            dynamic[2] = cents - 10;
            let mut b = [0; w::REQUEST_BYTES];
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::VerifiedVersion, &fp, 4, dynamic));
            let status = if matches!(outcome, S::Committed | S::CommitUnknown) {
                S::Ack
            } else {
                outcome
            };
            input
                .write_all(&w::response_for(P::VerifiedVersion, &fp, 4, status, 0))
                .unwrap();
            if status == S::Ack {
                out.read_exact(&mut b).unwrap();
                assert_eq!(b, w::request_for(P::VerifiedVersion, &fp, 5, z));
                input
                    .write_all(&w::response_for(
                        P::VerifiedVersion,
                        &fp,
                        5,
                        S::Ack,
                        version + 1,
                    ))
                    .unwrap();
                out.read_exact(&mut b).unwrap();
                assert_eq!(b, w::request_for(P::VerifiedVersion, &fp, 6, z));
                assert_eq!(out.read(&mut [0]).unwrap(), 0);
                input
                    .write_all(&w::response_for(P::VerifiedVersion, &fp, 6, outcome, 0))
                    .unwrap();
            }
        }
        drop(input);
        let mut tail = Vec::new();
        out.read_to_end(&mut tail).unwrap();
        assert!(tail.is_empty());
        assert_eq!(c.wait().unwrap().code(), Some(want));
    };
    run(42, 0, S::Committed, 0);
    run(9, 0, S::Ack, 78);
    run(42, 0, S::VersionConflictOrMissing, 95);
    run(42, u64::MAX, S::InsertFailed, 86);
    run(42, 0, S::Serialization, 91);
    run(42, 0, S::CommitUnknown, 88);
    for profile in [P::Verified, P::VerifiedPair, P::Version] {
        assert!(w::parse_request_for(
            P::VerifiedVersion,
            &fp,
            2,
            &w::request_for(profile, &fp, 2, z),
            &[false; w::WORDS]
        )
        .is_none());
    }
}

const NATIVE_VERIFIED_ROW: &str =
    include_str!("../../examples/postgresql_native_verified_row/billing.xeo");
#[test]
fn strict_row_same_key_field_version_and_consumed_lineage() {
    const ID7: &str = "07070707-0707-0707-0707-070707070707";
    const ID8: &str = "08080808-0808-0808-0808-080808080808";
    let a = db::parse_verified_row_ordered_application(NATIVE_VERIFIED_ROW).unwrap();
    assert!(a.is_verified_row() && a.is_verified_version() && a.is_verified());
    assert!(a
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v9\0"));
    let evidence = String::from_utf8(a.canonical_proofs().unwrap()).unwrap();
    assert!(
        evidence.contains("row-cas\t4\tinvoices\tid\tInvoiceId\tversion\t3\t1\tcents\t2\tcents\n")
    );
    let change = |prefix: &str| {
        NATIVE_VERIFIED_ROW.replace(
            &format!("{prefix}InvoiceId(\"{ID7}\""),
            &format!("{prefix}InvoiceId(\"{ID8}\""),
        )
    };
    for bad in [
        change("let cents=db.lookupRequired(obtain_invoice,"),
        change("let expected=db.lookupRequired(obtain_version,"),
        change("db.update(revise_invoice,"),
        NATIVE_VERIFIED_ROW.replace("),expected,total", "),InvoiceVersion(0),total"),
        NATIVE_VERIFIED_ROW.replace("),expected,total", "),expected,cents"),
        NATIVE_VERIFIED_ROW.replace("),expected,total", "),expected,UInt64(32)"),
        NATIVE_VERIFIED_ROW
            .replace("return cents-10", "return 0")
            .replace("ensures result==cents-10", "ensures result==0"),
        NATIVE_VERIFIED_ROW.replace(
            "let total=debit(cents)",
            "let unused=debit(cents) let total=debit(cents)",
        ),
        NATIVE_VERIFIED_ROW.replace(
            "transaction db verified row plan",
            "transaction db verified version plan",
        ),
    ] {
        assert!(
            db::parse_verified_row_ordered_application(&bad).is_err(),
            "accepted {bad}"
        );
    }
    // Same row, but a different observed field is not provenance for cents.
    let wrong_field = NATIVE_VERIFIED_ROW
        .replace("    cents: UInt64", "    cents: UInt64\n    fee: UInt64")
        .replace("SELECT cents FROM Invoice", "SELECT fee FROM Invoice");
    assert!(db::parse_verified_row_ordered_application(&wrong_field).is_err());
    // Same row through a recursive proven calculation chain is allowed.
    let chain = NATIVE_VERIFIED_ROW.replace(
        "let total=debit(cents)",
        "let intermediate=debit(cents) let total=debit(intermediate)",
    );
    let c = db::parse_verified_row_ordered_application(&chain).unwrap();
    assert!(String::from_utf8(c.canonical_proofs().unwrap())
        .unwrap()
        .contains("row-cas\t4\tinvoices\tid\tInvoiceId\tversion\t3\t1\tcents\t3\tcents"));
    // Explicitly repeated CAS on same row, even with new lookup, is denied.
    let repeated=NATIVE_VERIFIED_ROW.replace("let saved=db.lookupRequired(obtain_version,InvoiceId(\"07070707-0707-0707-0707-070707070707\"))","let saved=db.lookupRequired(obtain_version,InvoiceId(\"07070707-0707-0707-0707-070707070707\")) db.update(revise_invoice,InvoiceId(\"07070707-0707-0707-0707-070707070707\"),saved,total)");
    assert!(db::parse_verified_row_ordered_application(&repeated)
        .err()
        .unwrap()
        .message
        .contains("at most one CAS"));
    // Same primitive integer key across canonical Int and Int64 constructors.
    let numeric = NATIVE_VERIFIED_ROW
        .replace(
            "type InvoiceId = distinct UUID",
            "type UnusedId = distinct UUID",
        )
        .replace("id: InvoiceId", "id: Int")
        .replace("id:InvoiceId", "id:Int")
        .replace(&format!("InvoiceId(\"{ID7}\")"), "Int(7)");
    assert!(db::parse_verified_row_ordered_application(
        &numeric.replace("obtain_version,Int(7)", "obtain_version,Int64(7)")
    )
    .is_ok());
    assert!(db::parse_verified_row_ordered_application(
        &numeric.replace("obtain_version,Int(7)", "obtain_version,Int64(8)")
    )
    .is_err());
}
#[test]
fn strict_row_pair_inputs_and_direct_return_dependencies() {
    let two=NATIVE_VERIFIED_ROW.replace("    cents: UInt64","    cents: UInt64\n    fee: UInt64")
        .replace("fn debit(cents:UInt64)->UInt64","lookup obtain_fee(id:InvoiceId){SELECT fee FROM Invoice WHERE id=:id}\nfn debit(cents:UInt64,fee:UInt64)->UInt64")
        .replace("requires cents>=10","requires cents>=10 && fee<=10")
        .replace("result==cents-10","result==cents-10+fee")
        .replace("return cents-10","return cents-10+fee")
        .replace("let total=debit(cents)","let fee=db.lookupRequired(obtain_fee,InvoiceId(\"07070707-0707-0707-0707-070707070707\")) let total=debit(cents,fee)");
    let a = db::parse_verified_row_ordered_application(&two).unwrap();
    assert!(a.is_verified_pair());
    assert!(String::from_utf8(a.canonical_proofs().unwrap())
        .unwrap()
        .contains("\tcents,fee\n"));
    let foreign = two.replace(
        "obtain_fee,InvoiceId(\"07070707-0707-0707-0707-070707070707\")",
        "obtain_fee,InvoiceId(\"08080808-0808-0808-0808-080808080808\")",
    );
    assert!(db::parse_verified_row_ordered_application(&foreign).is_err());
    // Parameter present and used in requires is not enough if only fee is
    // returned: the checked return expression must read the assigned cents.
    let unused = two
        .replace("result==cents-10+fee", "result==fee")
        .replace("return cents-10+fee", "return fee");
    assert!(db::parse_verified_row_ordered_application(&unused).is_err());
}

#[test]
fn actual_native_verified_row_v15_gate_cas_and_commit_ambiguity() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let fp = [0x68; 32];
    let a = db::parse_verified_row_ordered_application(NATIVE_VERIFIED_ROW).unwrap();
    let asm = w::generate(&a, &fp);
    let (_d, x) = compile(&asm);
    let z = [0; w::WORDS];
    let run = |cents: u64, version: u64, outcome: S, want: i32| {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        for (step, reply) in [(0, 0), (1, 0), (2, cents), (3, version)] {
            let mut b = [0; w::REQUEST_BYTES];
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::VerifiedRow, &fp, step, z));
            input
                .write_all(&w::response_for(P::VerifiedRow, &fp, step, S::Ack, reply))
                .unwrap();
        }
        if want != 78 {
            let mut dynamic = z;
            dynamic[1] = version;
            dynamic[2] = cents - 10;
            let mut b = [0; w::REQUEST_BYTES];
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::VerifiedRow, &fp, 4, dynamic));
            let status = if matches!(outcome, S::Committed | S::CommitUnknown) {
                S::Ack
            } else {
                outcome
            };
            input
                .write_all(&w::response_for(P::VerifiedRow, &fp, 4, status, 0))
                .unwrap();
            if status == S::Ack {
                out.read_exact(&mut b).unwrap();
                assert_eq!(b, w::request_for(P::VerifiedRow, &fp, 5, z));
                input
                    .write_all(&w::response_for(
                        P::VerifiedRow,
                        &fp,
                        5,
                        S::Ack,
                        version + 1,
                    ))
                    .unwrap();
                out.read_exact(&mut b).unwrap();
                assert_eq!(b, w::request_for(P::VerifiedRow, &fp, 6, z));
                assert_eq!(out.read(&mut [0]).unwrap(), 0);
                input
                    .write_all(&w::response_for(P::VerifiedRow, &fp, 6, outcome, 0))
                    .unwrap();
            }
        }
        drop(input);
        let mut tail = Vec::new();
        out.read_to_end(&mut tail).unwrap();
        assert!(tail.is_empty());
        assert_eq!(c.wait().unwrap().code(), Some(want));
    };
    run(42, 0, S::Committed, 0);
    run(9, 0, S::Ack, 78);
    run(42, 0, S::VersionConflictOrMissing, 95);
    run(42, u64::MAX, S::InsertFailed, 86);
    run(42, 0, S::Serialization, 91);
    run(42, 0, S::CommitUnknown, 88);
    for profile in [P::Verified, P::VerifiedPair, P::Version, P::VerifiedVersion] {
        assert!(w::parse_request_for(
            P::VerifiedRow,
            &fp,
            2,
            &w::request_for(profile, &fp, 2, z),
            &[false; w::WORDS]
        )
        .is_none());
    }
}

#[test]
fn strict_row_rejects_cross_table_unique_key_and_normalized_repeat() {
    let other=NATIVE_VERIFIED_ROW.replace("lookup obtain_invoice", "@table(\"other_invoices\") model OtherInvoice { @primary id:InvoiceId cents:UInt64 @version version:InvoiceVersion } lookup other_cents(id:InvoiceId){SELECT cents FROM OtherInvoice WHERE id=:id} lookup other_version(id:InvoiceId){SELECT version FROM OtherInvoice WHERE id=:id} lookup obtain_invoice");
    assert!(db::parse_verified_row_ordered_application(&other.replace(
        "let cents=db.lookupRequired(obtain_invoice,",
        "let cents=db.lookupRequired(other_cents,"
    ))
    .is_err());
    assert!(db::parse_verified_row_ordered_application(&other.replace(
        "let expected=db.lookupRequired(obtain_version,",
        "let expected=db.lookupRequired(other_version,"
    ))
    .is_err());
    let unique = NATIVE_VERIFIED_ROW
        .replace(
            "    cents: UInt64",
            "    cents: UInt64\n    @unique alias: InvoiceId",
        )
        .replace(
            "SELECT cents FROM Invoice WHERE id=:id",
            "SELECT cents FROM Invoice WHERE alias=:id",
        );
    assert!(db::parse_verified_row_ordered_application(&unique)
        .err()
        .unwrap()
        .message
        .contains("exact primary key"));
    let numeric = NATIVE_VERIFIED_ROW
        .replace(
            "type InvoiceId = distinct UUID",
            "type UnusedId = distinct UUID",
        )
        .replace("id: InvoiceId", "id: Int")
        .replace("id:InvoiceId", "id:Int")
        .replace(
            "InvoiceId(\"07070707-0707-0707-0707-070707070707\")",
            "Int(7)",
        );
    let repeated=numeric.replace("let saved=db.lookupRequired(obtain_version,Int(7))","let saved=db.lookupRequired(obtain_version,Int64(7)) db.update(revise_invoice,Int64(7),saved,total)");
    assert!(db::parse_verified_row_ordered_application(&repeated)
        .err()
        .unwrap()
        .message
        .contains("at most one CAS"));
}

const NATIVE_CONSERVATION: &str =
    include_str!("../../examples/postgresql_native_verified_conservation/billing.xeo");
#[test]
fn conservation_exact_composed_affine_and_order() {
    use db::OrderedKind as K;
    let a = db::parse_verified_conservation_ordered_application(NATIVE_CONSERVATION).unwrap();
    assert!(a.is_verified_conservation() && a.is_verified_row() && a.is_verified_version());
    assert_eq!(
        a.steps().iter().map(|s| s.kind()).collect::<Vec<_>>(),
        [
            K::Insert,
            K::Lookup,
            K::Lookup,
            K::Lookup,
            K::Lookup,
            K::Update,
            K::Update
        ]
    );
    assert!(a
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v10\0"));
    let proof = String::from_utf8(a.canonical_proofs().unwrap()).unwrap();
    assert!(proof.contains("conservation\tinvoices\tcents\t6\t7\tdebit\tcredit\t1:-10\t1:10\t10:18446744073709551615\t0:18446744073709551605\t0:0\n"));
    assert!(a.phase_can_fail_precondition(6) && a.phase_can_fail_precondition(7));
    for n in [0, 1, 2, 3, 4, 5, 8] {
        assert!(!a.phase_can_fail_precondition(n))
    }
    let no_audit = NATIVE_CONSERVATION
        .lines()
        .filter(|l| !l.contains("db.insert(add_audit"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        db::parse_verified_conservation_ordered_application(&no_audit)
            .unwrap()
            .steps()
            .len(),
        6
    );
    let wrong_delta = NATIVE_CONSERVATION
        .replace("result==cents+10", "result==cents+9")
        .replace("return cents+10", "return cents+9");
    assert!(
        db::parse_verified_conservation_ordered_application(&wrong_delta)
            .err()
            .unwrap()
            .message
            .contains("conservation proof failed")
    );
    // A singleton box can hide a coefficient !=1 in endpoint samples.
    // Exact coefficient check must still refuse a non-fixed delta.
    let wrong_coefficient = NATIVE_CONSERVATION
        .replace("cents<=18446744073709551605", "cents==0")
        .replace("result==cents+10", "result==cents*2+10")
        .replace("return cents+10", "return cents*2+10");
    assert!(
        db::parse_verified_conservation_ordered_application(&wrong_coefficient)
            .err()
            .unwrap()
            .message
            .contains("coefficients")
    );
    let zero = NATIVE_CONSERVATION
        .replace("cents-10", "cents-0")
        .replace("cents+10", "cents+0");
    assert!(db::parse_verified_conservation_ordered_application(&zero).is_err());
    let a_line = NATIVE_CONSERVATION
        .lines()
        .find(|l| l.contains("let newA="))
        .unwrap();
    let cas_a = NATIVE_CONSERVATION
        .lines()
        .find(|l| l.contains("versionA,newA"))
        .unwrap();
    let moved = NATIVE_CONSERVATION
        .replace(&format!("{a_line}\n{cas_a}\n"), "")
        .replace(
            "        let oldB=",
            &format!("{a_line}\n{cas_a}\n        let oldB="),
        );
    assert!(db::parse_verified_conservation_ordered_application(&moved).is_err());
    for (from, to) in [
        (
            "transaction db verified conservation plan",
            "transaction db verified row plan",
        ),
        (
            "08080808-0808-0808-0808-080808080808",
            "07070707-0707-0707-0707-070707070707",
        ),
        ("let newB=credit(oldB)", "let newB=credit(newA)"),
        (
            "let newB=credit(oldB)",
            "let tmp=credit(oldB) let newB=credit(tmp)",
        ),
        ("@table(\"audit\")", "@table(\"other\")"),
        ("),versionB,newB", "),versionB,UInt64(68)"),
        ("ensures result==cents+10", "ensures result==cents"),
    ] {
        let bad = NATIVE_CONSERVATION.replace(from, to);
        assert_ne!(bad, NATIVE_CONSERVATION);
        assert!(
            db::parse_verified_conservation_ordered_application(&bad).is_err(),
            "{from}->{to}"
        );
    }
}
#[test]
fn actual_native_conservation_v16_gate_after_first_cas() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let fp = [0x69; 32];
    let a = db::parse_verified_conservation_ordered_application(NATIVE_CONSERVATION).unwrap();
    let (_d, x) = compile(&w::generate(&a, &fp));
    let z = [0; w::WORDS];
    let run = |old_a: u64, old_b: u64, outcome: S, want: i32| {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        let mut exchange = |step: usize, words: [u64; w::WORDS], status: S, reply: u64| {
            let mut b = [0; w::REQUEST_BYTES];
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::VerifiedConservation, &fp, step, words));
            if step == 8 {
                assert_eq!(out.read(&mut [0]).unwrap(), 0)
            }
            input
                .write_all(&w::response_for(
                    P::VerifiedConservation,
                    &fp,
                    step,
                    status,
                    reply,
                ))
                .unwrap();
        };
        for (step, value) in [(0, 0), (1, 0), (2, old_a), (3, 0), (4, old_b), (5, 0)] {
            exchange(step, z, S::Ack, value)
        }
        if old_a >= 10 {
            let mut debit = z;
            debit[2] = old_a - 10;
            exchange(6, debit, S::Ack, 0);
            if old_b <= u64::MAX - 10 {
                let mut credit = z;
                credit[2] = old_b + 10;
                let second = if matches!(outcome, S::Committed | S::CommitUnknown) {
                    S::Ack
                } else {
                    outcome
                };
                exchange(7, credit, second, 0);
                if second == S::Ack {
                    exchange(8, z, outcome, 0);
                }
            }
        }
        drop(input);
        let mut tail = Vec::new();
        out.read_to_end(&mut tail).unwrap();
        assert!(tail.is_empty());
        assert_eq!(c.wait().unwrap().code(), Some(want));
    };
    run(42, 58, S::Committed, 0);
    run(9, 58, S::Ack, 78);
    run(42, u64::MAX, S::Ack, 78);
    run(42, 58, S::VersionConflictOrMissing, 95);
    run(42, 58, S::Serialization, 91);
    run(42, 58, S::CommitUnknown, 88);
    // Valid mathematical sum exceeds UInt64 maximum; proof remains exact.
    run(u64::MAX, u64::MAX - 10, S::Committed, 0);
    assert!(w::parse_request_for(
        P::VerifiedConservation,
        &fp,
        2,
        &w::request_for(P::VerifiedRow, &fp, 2, z),
        &[false; w::WORDS]
    )
    .is_none());
}

const NATIVE_CHECKED_CONSERVATION: &str =
    include_str!("../../examples/postgresql_native_verified_conservation_checked/billing.xeo");
#[test]
fn checked_conservation_exact_final_row_readback_and_sealed_positions() {
    let a =
        db::parse_checked_conservation_ordered_application(NATIVE_CHECKED_CONSERVATION).unwrap();
    assert!(a.is_checked_conservation() && a.is_verified_conservation());
    assert!(a
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v11\0"));
    let l = a.checked_conservation().unwrap().legs();
    assert_eq!(
        (
            l[0].old_balance_step(),
            l[0].old_version_step(),
            l[0].cas_step(),
            l[0].set_parameter(),
            l[0].version_parameter(),
            l[0].readback_step(),
            l[0].delta()
        ),
        (2, 3, 6, 2, 1, 8, -10)
    );
    assert_eq!(
        (
            l[1].old_balance_step(),
            l[1].old_version_step(),
            l[1].cas_step(),
            l[1].set_parameter(),
            l[1].version_parameter(),
            l[1].readback_step(),
            l[1].delta()
        ),
        (4, 5, 7, 2, 1, 9, 10)
    );
    let evidence = String::from_utf8(a.canonical_proofs().unwrap()).unwrap();
    assert!(
        evidence.contains("conservation-checked\t2\t3\t6\t3\t2\t8\t-10\t10:18446744073709551615")
    );
    let saved_a = NATIVE_CHECKED_CONSERVATION
        .lines()
        .find(|l| l.contains("let savedA="))
        .unwrap();
    let saved_b = NATIVE_CHECKED_CONSERVATION
        .lines()
        .find(|l| l.contains("let savedB="))
        .unwrap();
    for bad in [
        NATIVE_CHECKED_CONSERVATION.replace(saved_a,""),
        NATIVE_CHECKED_CONSERVATION.replace(saved_b,""),
        NATIVE_CHECKED_CONSERVATION.replace(saved_a,&saved_a.replace("07070707-0707-0707-0707-070707070707","08080808-0808-0808-0808-080808080808")),
        NATIVE_CHECKED_CONSERVATION.replace(saved_a,&saved_a.replace("obtain_invoice","obtain_version")),
        NATIVE_CHECKED_CONSERVATION.replace(saved_a,"").replace("        let newB=",&format!("{saved_a}\n        let newB=")),
        NATIVE_CHECKED_CONSERVATION.replace("transaction db verified conservation checked plan","transaction db verified conservation plan"),
        NATIVE_CHECKED_CONSERVATION.replace(saved_b,&format!("{saved_b}\n        let another=db.lookupRequired(obtain_invoice,InvoiceId(\"08080808-0808-0808-0808-080808080808\"))"))
    ] {assert!(db::parse_checked_conservation_ordered_application(&bad).is_err(),"accepted {bad}");}
}
#[test]
fn actual_native_checked_conservation_v17_readback_and_mismatch_receipts() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let fp = [0x70; 32];
    let a =
        db::parse_checked_conservation_ordered_application(NATIVE_CHECKED_CONSERVATION).unwrap();
    let (_d, x) = compile(&w::generate(&a, &fp));
    let z = [0; w::WORDS];
    let run = |mismatch_step: Option<usize>, want: i32| {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        for step in 0..=10 {
            let mut words = z;
            if step == 6 {
                words[1] = 3;
                words[2] = 32;
            }
            if step == 7 {
                words[1] = 4;
                words[2] = 68;
            }
            let mut b = [0; w::REQUEST_BYTES];
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::CheckedConservation, &fp, step, words));
            if step == 10 {
                assert_eq!(out.read(&mut [0]).unwrap(), 0);
            }
            if mismatch_step == Some(step) {
                input
                    .write_all(&w::response_for(
                        P::CheckedConservation,
                        &fp,
                        step,
                        S::RuntimeConservationMismatch,
                        0,
                    ))
                    .unwrap();
                break;
            }
            let reply = match step {
                2 => 42,
                3 => 3,
                4 => 58,
                5 => 4,
                8 => 32,
                9 => 68,
                _ => 0,
            };
            let status = if step == 10 { S::Committed } else { S::Ack };
            input
                .write_all(&w::response_for(
                    P::CheckedConservation,
                    &fp,
                    step,
                    status,
                    reply,
                ))
                .unwrap();
        }
        drop(input);
        let mut tail = Vec::new();
        out.read_to_end(&mut tail).unwrap();
        assert!(tail.is_empty());
        assert_eq!(c.wait().unwrap().code(), Some(want));
    };
    run(None, 0);
    run(Some(0), 81);
    run(Some(1), 81);
    for step in [2, 3, 4, 5, 6, 7, 8, 9, 10] {
        run(Some(step), 96);
    }
    assert!(w::parse_request_for(
        P::CheckedConservation,
        &fp,
        2,
        &w::request_for(P::VerifiedConservation, &fp, 2, z),
        &[false; w::WORDS]
    )
    .is_none());
}

const NATIVE_INPUT: &str = include_str!("../../examples/postgresql_native_input/billing.xeo");
#[test]
fn input_profile_exact_signature_use_and_type() {
    use db::OrderedArgument as A;
    let a = db::parse_input_ordered_application(NATIVE_INPUT).unwrap();
    assert!(a.is_input() && !a.is_verified() && !a.is_update() && !a.is_tenant() && !a.is_outbox());
    assert_eq!(
        a.inputs()
            .iter()
            .map(|p| format!("{}:{}", p.name, p.ty.name()))
            .collect::<Vec<_>>(),
        [
            "invoice:InvoiceId",
            "audit:AuditId",
            "amount:UInt64",
            "memo:String",
            "active:Bool",
            "installments:UInt8",
            "adjustment:Int16"
        ]
    );
    assert_eq!(
        a.steps()[0].arguments(),
        [
            A::Input(0),
            A::Input(2),
            A::Input(3),
            A::Input(4),
            A::Input(5),
            A::Input(6)
        ]
    );
    assert_eq!(a.steps()[1].arguments(), [A::Input(0)]);
    assert_eq!(
        a.steps()[2].arguments(),
        [A::Input(1), A::Input(0), A::Slot(0)]
    );
    assert!(a
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v12\0"));
    for (from, to) in [
        ("transaction db input plan", "transaction db plan"),
        ("input invoice:InvoiceId", "input invoice:AuditId"),
        ("input amount:UInt64", "input amount:UInt8"),
        ("input memo:String", "input memo:Optional<String>"),
        ("input audit:AuditId", "input invoice:AuditId"),
        ("input.memo", "String(\"literal\")"),
        ("input.active", "input.unknown"),
        ("input.amount", "input.installments"),
        ("input.invoice,input.amount", "input.audit,input.amount"),
        ("let observed=", "let input="),
    ] {
        let bad = NATIVE_INPUT.replace(from, to);
        assert_ne!(bad, NATIVE_INPUT);
        assert!(
            db::parse_input_ordered_application(&bad).is_err(),
            "{from}->{to}"
        );
    }
    assert!(db::parse_ordered_application(
        &NATIVE_INPUT.replace("transaction db input plan", "transaction db plan")
    )
    .is_err());
}
#[test]
fn actual_native_input_v18_host_only_words_and_prior_lookup() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let fp = [0x72; 32];
    let a = db::parse_input_ordered_application(NATIVE_INPUT).unwrap();
    let (_d, x) = compile(&w::generate(&a, &fp));
    let z = [0; w::WORDS];
    let mut expected = z;
    expected[2] = u64::MAX;
    let mut c = Command::new(&x)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = c.stdin.take().unwrap();
    let mut out = c.stdout.take().unwrap();
    for (step, words, status, reply) in [
        (0, z, S::Ack, 0),
        (1, z, S::Ack, 0),
        (2, z, S::Ack, u64::MAX),
        (3, expected, S::Ack, 0),
        (4, z, S::Committed, 0),
    ] {
        let mut b = [0; w::REQUEST_BYTES];
        out.read_exact(&mut b).unwrap();
        assert_eq!(b, w::request_for(P::Input, &fp, step, words));
        if step == 4 {
            assert_eq!(out.read(&mut [0]).unwrap(), 0)
        }
        input
            .write_all(&w::response_for(P::Input, &fp, step, status, reply))
            .unwrap();
    }
    drop(input);
    assert!(c.wait().unwrap().success());
    let mut bad = z;
    bad[1] = 42;
    assert!(w::parse_request_for(
        P::Input,
        &fp,
        1,
        &w::request_for(P::Input, &fp, 1, bad),
        &[false; w::WORDS]
    )
    .is_none());
    let mut mask = [false; w::WORDS];
    mask[2] = true;
    expected[0] = 1;
    assert!(w::parse_request_for(
        P::Input,
        &fp,
        3,
        &w::request_for(P::Input, &fp, 3, expected),
        &mask
    )
    .is_none());
    assert!(w::parse_request_for(
        P::Input,
        &fp,
        0,
        &w::request_for(P::Ordered, &fp, 0, z),
        &[false; w::WORDS]
    )
    .is_none());
}

const COMPUTED_INPUT: &str =
    include_str!("../../examples/postgresql_native_input_computed/billing.xeo");
#[test]
fn computed_input_seals_one_integer_and_calculation_use() {
    use db::OrderedArgument as A;
    let a = db::parse_input_computed_ordered_application(COMPUTED_INPUT).unwrap();
    assert_eq!(a.native_input(), Some(2));
    assert_eq!(
        a.steps()[2].arguments(),
        [A::Input(1), A::Input(0), A::Slot(2)]
    );
    assert!(a
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v13\0"));
    assert!(db::parse_input_ordered_application(COMPUTED_INPUT).is_err());
    assert!(db::parse_input_computed_ordered_application(NATIVE_INPUT).is_err());
    for (from, to) in [
        ("let raw=input.amount", "let raw=input.memo"),
        ("let raw=input.amount", "let raw=input.invoice"),
        ("let raw=input.amount", "let raw=input.active"),
        ("let raw=input.amount", "let raw=input.installments"),
        (
            "let raw=input.amount",
            "let raw=input.amount\nlet raw2=input.adjustment",
        ),
        ("let total=double(raw)", "let total=double(observed)"),
        ("input.invoice,total", "input.invoice,observed"),
        ("let raw=input.amount", "let input=input.amount"),
        ("let raw=input.amount", "let raw=input.unknown"),
    ] {
        assert!(
            db::parse_input_computed_ordered_application(&COMPUTED_INPUT.replace(from, to))
                .is_err(),
            "{from}->{to}"
        );
    }
}
#[test]
fn actual_native_computed_input_v19_checked_payload_and_result() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let fp = [0x29; 32];
    let z = [0; w::WORDS];
    for (source, raw, expected, exit) in [
        (COMPUTED_INPUT.to_owned(), 42, 84, 0),
        (
            COMPUTED_INPUT.to_owned(),
            u64::MAX / 2,
            (u64::MAX / 2) * 2,
            0,
        ),
        (COMPUTED_INPUT.to_owned(), u64::MAX, 0, 70),
        (COMPUTED_INPUT.replace("UInt64", "UInt8"), 128, 0, 70),
        (COMPUTED_INPUT.replace("UInt64", "UInt8"), 256, 0, 81),
        (
            COMPUTED_INPUT.replace("UInt64", "Int16"),
            (-4i64) as u64,
            (-8i64) as u64,
            0,
        ),
        (COMPUTED_INPUT.replace("UInt64", "Int16"), 65532, 0, 81),
    ] {
        let a = db::parse_input_computed_ordered_application(&source).unwrap();
        let (_d, x) = compile(&w::generate(&a, &fp));
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        let mut b = [0; w::REQUEST_BYTES];
        out.read_exact(&mut b).unwrap();
        assert_eq!(b, w::request_for(P::InputComputed, &fp, 0, z));
        input
            .write_all(&w::response_for(P::InputComputed, &fp, 0, S::Ack, raw))
            .unwrap();
        if exit != 81 {
            for (step, word) in [(1, 0), (2, 7)] {
                out.read_exact(&mut b).unwrap();
                assert_eq!(b, w::request_for(P::InputComputed, &fp, step, z));
                input
                    .write_all(&w::response_for(P::InputComputed, &fp, step, S::Ack, word))
                    .unwrap();
            }
        }
        if exit == 0 {
            let mut words = z;
            words[2] = expected;
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputComputed, &fp, 3, words));
            input
                .write_all(&w::response_for(P::InputComputed, &fp, 3, S::Ack, 0))
                .unwrap();
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputComputed, &fp, 4, z));
            assert_eq!(out.read(&mut [0]).unwrap(), 0);
            input
                .write_all(&w::response_for(P::InputComputed, &fp, 4, S::Committed, 0))
                .unwrap();
        }
        drop(input);
        assert_eq!(c.wait().unwrap().code(), Some(exit));
    }
    let mut bad = z;
    bad[1] = 7;
    assert!(w::parse_request_for(
        P::InputComputed,
        &fp,
        1,
        &w::request_for(P::InputComputed, &fp, 1, bad),
        &[false; w::WORDS]
    )
    .is_none());
    assert!(w::parse_request_for(
        P::InputComputed,
        &fp,
        0,
        &w::request_for(P::Input, &fp, 0, z),
        &[false; w::WORDS]
    )
    .is_none());
}

const VERIFIED_INPUT: &str =
    include_str!("../../examples/postgresql_native_input_verified/billing.xeo");
#[test]
fn verified_input_requires_proof_and_consumed_import_calculation() {
    let a = db::parse_input_verified_ordered_application(VERIFIED_INPUT).unwrap();
    assert!(a.is_verified() && a.is_input());
    assert_eq!(a.native_input(), Some(2));
    assert_eq!(a.calculations().len(), 1);
    assert!(a.calculations()[0].proof().unwrap().has_requires);
    assert!(a
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v14\0"));
    assert!(a.canonical_proofs().is_some());
    assert!(!a.phase_can_fail_precondition(0));
    assert!(!a.phase_can_fail_precondition(1));
    assert!(!a.phase_can_fail_precondition(2));
    assert!(a.phase_can_fail_precondition(3));
    assert!(!a.phase_can_fail_precondition(4));
    assert!(db::parse_input_computed_ordered_application(VERIFIED_INPUT).is_err());
    assert!(db::parse_input_verified_ordered_application(COMPUTED_INPUT).is_err());
    for (from, to) in [
        (
            "requires x <= 9223372036854775807 ensures result == x+x",
            "",
        ),
        ("requires x <= 9223372036854775807", ""),
        ("ensures result == x+x", "ensures result == x"),
        ("x <= 9223372036854775807", "x < 0"),
        ("return x+x", "return x*x"),
        ("double(raw)", "double(observed)"),
        ("input.invoice,total", "input.invoice,observed"),
        ("let raw=input.amount", "let raw=input.memo"),
        ("x: UInt64", "x: UInt64, y: UInt64"),
    ] {
        assert!(
            db::parse_input_verified_ordered_application(&VERIFIED_INPUT.replace(from, to))
                .is_err(),
            "{from}->{to}"
        );
    }
}
#[test]
fn actual_native_verified_input_v20_gates_excluded_integer_after_prior_steps() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let fp = [0x70; 32];
    let z = [0; w::WORDS];
    let a = db::parse_input_verified_ordered_application(VERIFIED_INPUT).unwrap();
    let (_d, x) = compile(&w::generate(&a, &fp));
    for (raw, ok) in [
        (0, true),
        (42, true),
        (u64::MAX / 2, true),
        (u64::MAX / 2 + 1, false),
        (u64::MAX, false),
    ] {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        let mut b = [0; w::REQUEST_BYTES];
        for (step, reply) in [(0, raw), (1, 0), (2, 7)] {
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputVerified, &fp, step, z));
            input
                .write_all(&w::response_for(P::InputVerified, &fp, step, S::Ack, reply))
                .unwrap();
        }
        if ok {
            let mut words = z;
            words[2] = raw * 2;
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputVerified, &fp, 3, words));
            input
                .write_all(&w::response_for(P::InputVerified, &fp, 3, S::Ack, 0))
                .unwrap();
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputVerified, &fp, 4, z));
            assert_eq!(out.read(&mut [0]).unwrap(), 0);
            input
                .write_all(&w::response_for(P::InputVerified, &fp, 4, S::Committed, 0))
                .unwrap();
        } else {
            assert_eq!(out.read(&mut [0]).unwrap(), 0);
        }
        drop(input);
        assert_eq!(c.wait().unwrap().code(), Some(if ok { 0 } else { 78 }));
    }
    assert!(w::parse_request_for(
        P::InputVerified,
        &fp,
        0,
        &w::request_for(P::InputComputed, &fp, 0, z),
        &[false; w::WORDS]
    )
    .is_none());
}

const VERIFIED_PAIR_INPUT: &str =
    include_str!("../../examples/postgresql_native_input_verified_pair/billing.xeo");
#[test]
fn verified_pair_input_requires_distinct_imports_and_direct_proved_binary_result() {
    let a = db::parse_input_verified_pair_ordered_application(VERIFIED_PAIR_INPUT).unwrap();
    assert_eq!(a.native_input(), Some(2));
    assert_eq!(a.second_native_input(), Some(7));
    assert_eq!(a.calculations()[0].proof().unwrap().parameters.len(), 2);
    assert!(a.is_verified_pair());
    assert!(a
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v15\0"));
    assert!(a.phase_can_fail_precondition(3));
    assert!(!a.phase_can_fail_precondition(256));
    assert!(db::parse_input_verified_ordered_application(VERIFIED_PAIR_INPUT).is_err());
    assert!(db::parse_input_verified_pair_ordered_application(VERIFIED_INPUT).is_err());
    for (from, to) in [
        ("let extra=input.surcharge", "let extra=input.amount"),
        ("let extra=input.surcharge", "let raw=input.surcharge"),
        ("let extra=input.surcharge", "let extra=input.memo"),
        ("sum(raw,extra)", "sum(raw,raw)"),
        ("sum(raw,extra)", "sum(extra,raw)"),
        ("sum(raw,extra)", "sum(raw,observed)"),
        ("input.invoice,total", "input.invoice,observed"),
        ("ensures result == x+y", "ensures result == x"),
        ("&& y <= 9223372036854775807", ""),
    ] {
        let s = VERIFIED_PAIR_INPUT.replace(from, to);
        assert!(
            db::parse_input_verified_pair_ordered_application(&s).is_err(),
            "{from}->{to}"
        );
    }
}
#[test]
fn actual_native_verified_pair_input_v21_distinct_phase_and_gate() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let fp = [0x81; 32];
    let z = [0; w::WORDS];
    let a = db::parse_input_verified_pair_ordered_application(VERIFIED_PAIR_INPUT).unwrap();
    let (_d, x) = compile(&w::generate(&a, &fp));
    for (raw, extra, phase, exit) in [
        (42, 19, 256, 0),
        (u64::MAX / 2, u64::MAX / 2, 256, 0),
        (u64::MAX, 1, 256, 78),
        (1, u64::MAX, 256, 78),
        (1, 2, 0, 81),
        (1, 2, 1, 81),
    ] {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        let mut b = [0; w::REQUEST_BYTES];
        for (step, response, word) in [(0, 0, raw), (256, phase, extra)] {
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputVerifiedPair, &fp, step, z));
            input
                .write_all(&w::response_for(
                    P::InputVerifiedPair,
                    &fp,
                    response,
                    S::Ack,
                    word,
                ))
                .unwrap();
        }
        if exit != 81 {
            for (step, word) in [(1, 0), (2, 7)] {
                out.read_exact(&mut b).unwrap();
                assert_eq!(b, w::request_for(P::InputVerifiedPair, &fp, step, z));
                input
                    .write_all(&w::response_for(
                        P::InputVerifiedPair,
                        &fp,
                        step,
                        S::Ack,
                        word,
                    ))
                    .unwrap();
            }
        }
        if exit == 0 {
            let mut words = z;
            words[2] = raw + extra;
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputVerifiedPair, &fp, 3, words));
            input
                .write_all(&w::response_for(P::InputVerifiedPair, &fp, 3, S::Ack, 0))
                .unwrap();
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputVerifiedPair, &fp, 4, z));
            assert_eq!(out.read(&mut [0]).unwrap(), 0);
            input
                .write_all(&w::response_for(
                    P::InputVerifiedPair,
                    &fp,
                    4,
                    S::Committed,
                    0,
                ))
                .unwrap();
        } else {
            assert_eq!(out.read(&mut [0]).unwrap(), 0);
        }
        drop(input);
        assert_eq!(c.wait().unwrap().code(), Some(exit));
    }
    let mut bad = z;
    bad[0] = 1;
    assert!(w::parse_request_for(
        P::InputVerifiedPair,
        &fp,
        256,
        &w::request_for(P::InputVerifiedPair, &fp, 256, bad),
        &[false; w::WORDS]
    )
    .is_none());
    assert!(w::parse_request_for(
        P::InputVerifiedPair,
        &fp,
        256,
        &w::request_for(P::InputVerified, &fp, 256, z),
        &[false; w::WORDS]
    )
    .is_none());
}

#[test]
fn paired_input_rejects_noncanonical_ack_on_either_import() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let source = VERIFIED_PAIR_INPUT
        .replace("UInt64", "UInt8")
        .replace("9223372036854775807", "127");
    let a = db::parse_input_verified_pair_ordered_application(&source).unwrap();
    let fp = [0x88; 32];
    let (_d, x) = compile(&w::generate(&a, &fp));
    for (first, second) in [(256, 0), (0, 256)] {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        let mut b = [0; w::REQUEST_BYTES];
        out.read_exact(&mut b).unwrap();
        assert_eq!(
            b,
            w::request_for(P::InputVerifiedPair, &fp, 0, [0; w::WORDS])
        );
        input
            .write_all(&w::response_for(
                P::InputVerifiedPair,
                &fp,
                0,
                S::Ack,
                first,
            ))
            .unwrap();
        if first == 0 {
            out.read_exact(&mut b).unwrap();
            assert_eq!(
                b,
                w::request_for(P::InputVerifiedPair, &fp, 256, [0; w::WORDS])
            );
            input
                .write_all(&w::response_for(
                    P::InputVerifiedPair,
                    &fp,
                    256,
                    S::Ack,
                    second,
                ))
                .unwrap();
        }
        drop(input);
        assert_eq!(out.read(&mut [0]).unwrap(), 0);
        assert_eq!(c.wait().unwrap().code(), Some(81));
    }
}

#[test]
fn relational_affine_symbolic_contracts_not_yet_enabled_for_database() {
    let source = VERIFIED_PAIR_INPUT
        .replace(
            "x <= 9223372036854775807 && y <= 9223372036854775807",
            "x >= y",
        )
        .replace("result == x+y", "result == x-y")
        .replace("return x+y", "return x-y");
    let d = db::parse_input_verified_pair_ordered_application(&source)
        .err()
        .expect("relational symbolic proof outside DB profile");
    assert!(
        d.message
            .contains("relational affine proof not yet supported"),
        "{d:?}"
    );
}

const RELATIONAL_INPUT: &str =
    include_str!("../../examples/postgresql_native_input_relational/billing.xeo");
#[test]
fn relational_input_requires_actual_relational_proved_insert_result() {
    let a = db::parse_input_relational_ordered_application(RELATIONAL_INPUT).unwrap();
    assert!(a.is_input_relational() && a.is_verified_pair());
    assert_eq!(a.native_input(), Some(2));
    assert_eq!(a.second_native_input(), Some(7));
    assert!(a
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v16\0"));
    let proof = String::from_utf8(a.canonical_proofs().unwrap()).unwrap();
    assert!(proof.starts_with("xeo-db-calculation-proofs-v2\n"));
    assert!(proof.contains("relational-affine\tdebit\tbalance:UInt64,amount:UInt64\tUInt64\ttrue\t0:18446744073709551615,1:18446744073709551615\t0:1:0\t1:1,18446744073709551615:1,18446744073709551615:18446744073709551615\t0:18446744073709551614"));
    assert!(db::parse_input_verified_pair_ordered_application(RELATIONAL_INPUT).is_err());
    assert!(db::parse_input_relational_ordered_application(VERIFIED_PAIR_INPUT).is_err());
    for (from, to) in [
        ("balance>=amount && amount>0", "balance>=10 && amount<=10"),
        ("balance>=amount && amount>0", "amount>0"),
        ("ensures result==balance-amount", "ensures result==balance"),
        ("debit(raw,extra)", "debit(raw,raw)"),
        ("debit(raw,extra)", "debit(raw,observed)"),
        ("input.invoice,total", "input.invoice,observed"),
    ] {
        assert!(
            db::parse_input_relational_ordered_application(&RELATIONAL_INPUT.replace(from, to))
                .is_err(),
            "{from}->{to}"
        );
    }
}
#[test]
fn actual_native_relational_input_v22_debit_and_gate_after_earlier_sql_request() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let fp = [0xa2; 32];
    let z = [0; w::WORDS];
    let a = db::parse_input_relational_ordered_application(RELATIONAL_INPUT).unwrap();
    let (_d, x) = compile(&w::generate(&a, &fp));
    for (balance, amount, want) in [
        (42, 10, Some(32)),
        (u64::MAX, 1, Some(u64::MAX - 1)),
        (u64::MAX, u64::MAX, Some(0)),
        (0, 1, None),
        (42, 0, None),
        (42, 43, None),
    ] {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        let mut b = [0; w::REQUEST_BYTES];
        for (step, word) in [(0, balance), (256, amount), (1, 0), (2, 7)] {
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputRelational, &fp, step, z));
            input
                .write_all(&w::response_for(
                    P::InputRelational,
                    &fp,
                    step,
                    S::Ack,
                    word,
                ))
                .unwrap();
        }
        if let Some(expected) = want {
            let mut words = z;
            words[2] = expected;
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputRelational, &fp, 3, words));
            input
                .write_all(&w::response_for(P::InputRelational, &fp, 3, S::Ack, 0))
                .unwrap();
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputRelational, &fp, 4, z));
            assert_eq!(out.read(&mut [0]).unwrap(), 0);
            input
                .write_all(&w::response_for(
                    P::InputRelational,
                    &fp,
                    4,
                    S::Committed,
                    0,
                ))
                .unwrap();
        } else {
            assert_eq!(out.read(&mut [0]).unwrap(), 0);
        }
        drop(input);
        assert_eq!(
            c.wait().unwrap().code(),
            Some(if want.is_some() { 0 } else { 78 })
        );
    }
    assert!(w::parse_request_for(
        P::InputRelational,
        &fp,
        256,
        &w::request_for(P::InputVerifiedPair, &fp, 256, z),
        &[false; w::WORDS]
    )
    .is_none());
}

const DEBIT_ROW: &str =
    include_str!("../../examples/postgresql_native_input_relational_row/billing.xeo");
#[test]
fn relational_input_row_seals_exact_dynamic_key_version_and_debit() {
    let a = db::parse_input_relational_row_ordered_application(DEBIT_ROW).unwrap();
    let r = a.input_debit().unwrap();
    assert_eq!(r.key_input(), 0);
    assert_eq!(r.amount_input(), 2);
    assert_eq!(r.key_parameter(), 0);
    assert_eq!(r.version_parameter(), 1);
    assert_eq!(r.set_parameter(), 2);
    assert!(a
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v17\0"));
    let p = String::from_utf8(a.canonical_proofs().unwrap()).unwrap();
    assert!(p.starts_with("xeo-db-calculation-proofs-v3\n"));
    assert!(p.contains(
        "input-row-debit\tinvoices\tid\tInvoiceId\t0\t2\tcents\tversion\t2\t3\t4\t1\t3\t2\t5"
    ));
    assert!(a.phase_can_fail_precondition(4));
    for (from, to) in [
        (
            "obtain_version,input.invoice",
            "obtain_version,InvoiceId(\"07070707-0707-0707-0707-070707070707\")",
        ),
        (
            "revise_invoice,input.invoice",
            "revise_invoice,InvoiceId(\"07070707-0707-0707-0707-070707070707\")",
        ),
        (
            "let saved=db.lookupRequired(obtain_invoice,input.invoice)",
            "let saved=db.lookupRequired(obtain_version,input.invoice)",
        ),
        ("debit(cents,raw)", "debit(raw,cents)"),
        ("expected,total", "expected,raw"),
        ("amount>0", "amount>=0"),
        ("ensures result==balance-amount", "ensures result==balance"),
        (
            "let saved=db.lookupRequired(obtain_invoice,input.invoice)",
            "",
        ),
        ("input relational row plan", "input relational plan"),
    ] {
        assert!(
            db::parse_input_relational_row_ordered_application(&DEBIT_ROW.replace(from, to))
                .is_err(),
            "{from}->{to}"
        );
    }
    let wrong = DEBIT_ROW
        .replace(
            "input invoice:InvoiceId",
            "input other:InvoiceId\ninput invoice:InvoiceId",
        )
        .replace("obtain_version,input.invoice", "obtain_version,input.other");
    assert!(db::parse_input_relational_row_ordered_application(&wrong).is_err());
}
#[test]
fn actual_native_relational_input_row_v23_debit_and_failure_status() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let a = db::parse_input_relational_row_ordered_application(DEBIT_ROW).unwrap();
    let fp = [0x33; 32];
    let z = [0; w::WORDS];
    let (_d, x) = compile(&w::generate(&a, &fp));
    for (balance, amount, mismatch_step, exit) in [
        (42, 10, None, 0),
        (u64::MAX, 1, None, 0),
        (42, 43, None, 78),
        (42, 0, None, 78),
        (42, 10, Some(4), 96),
        (42, 10, Some(5), 96),
        (42, 10, Some(6), 96),
        (42, 10, Some(1), 81),
    ] {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        let mut b = [0; w::REQUEST_BYTES];
        let mut terminal = false;
        for (step, mut word) in [
            (0, amount),
            (1, 0),
            (2, balance),
            (3, 5),
            (4, 0),
            (5, 0),
            (6, 0),
        ] {
            if step == 4 && exit == 78 {
                assert_eq!(out.read(&mut [0]).unwrap(), 0);
                break;
            }
            let mut words = z;
            if step == 4 {
                words[1] = 5;
                words[2] = balance - amount;
            }
            if step == 5 {
                word = balance - amount;
            }
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputRelationalRow, &fp, step, words));
            let status = if mismatch_step == Some(step) {
                S::RuntimeDebitMismatch
            } else if step == 6 {
                S::Committed
            } else {
                S::Ack
            };
            if step == 6 {
                assert_eq!(out.read(&mut [0]).unwrap(), 0);
            }
            input
                .write_all(&w::response_for(
                    P::InputRelationalRow,
                    &fp,
                    step,
                    status,
                    if status == S::Ack { word } else { 0 },
                ))
                .unwrap();
            if status != S::Ack {
                terminal = true;
                break;
            }
        }
        if terminal {
            drop(input);
            assert_eq!(out.read(&mut [0]).unwrap(), 0);
        } else {
            drop(input);
        }
        assert_eq!(c.wait().unwrap().code(), Some(exit));
    }
}

#[test]
fn sum_relational_symbolic_proofs_not_enabled_in_database_profiles() {
    let source = RELATIONAL_INPUT
        .replace(
            "balance>=amount && amount>0",
            "amount<=18446744073709551615-balance && amount>0",
        )
        .replace("result==balance-amount", "result==balance+amount")
        .replace("return balance-amount", "return balance+amount");
    let err = db::parse_input_relational_ordered_application(&source)
        .err()
        .unwrap();
    assert!(
        err.message
            .contains("sum relational affine proof not yet supported"),
        "{err:?}"
    );
    let source = DEBIT_ROW
        .replace(
            "balance>=amount && amount>0",
            "amount<=18446744073709551615-balance && amount>0",
        )
        .replace("result==balance-amount", "result==balance+amount")
        .replace("return balance-amount", "return balance+amount");
    let err = db::parse_input_relational_row_ordered_application(&source)
        .err()
        .unwrap();
    assert!(
        err.message
            .contains("sum relational affine proof not yet supported"),
        "{err:?}"
    );
}

const TRANSFER_INPUT: &str =
    include_str!("../../examples/postgresql_native_input_relational_transfer/billing.xeo");
#[test]
fn transfer_input_seals_two_distinct_keys_shared_amount_and_conservation() {
    let a = db::parse_input_relational_transfer_ordered_application(TRANSFER_INPUT).unwrap();
    let spec = a.input_transfer().unwrap();
    let [d, c] = spec.legs();
    assert_eq!(
        (
            d.key_input(),
            c.key_input(),
            d.amount_input(),
            c.amount_input()
        ),
        (0, 1, 3, 3)
    );
    assert_eq!(
        (
            d.old_balance_step(),
            d.old_version_step(),
            d.cas_step(),
            d.readback_step()
        ),
        (2, 3, 6, 8)
    );
    assert_eq!(
        (
            c.old_balance_step(),
            c.old_version_step(),
            c.cas_step(),
            c.readback_step()
        ),
        (4, 5, 7, 9)
    );
    assert!(!d.is_credit() && c.is_credit());
    assert!(a
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v18\0"));
    let p = String::from_utf8(a.canonical_proofs().unwrap()).unwrap();
    assert!(p.starts_with("xeo-db-calculation-proofs-v4\n"));
    assert!(p.contains("sum-relational-affine\tcredit"));
    assert!(p.contains("input-row-transfer-leg\tdebit\tinvoices\tid\tInvoiceId\t0\t3\tcents\tversion\t2\t3\t6\t1\t3\t2\t8"));
    assert!(p.contains("input-row-transfer-leg\tcredit\tinvoices\tid\tInvoiceId\t1\t3\tcents\tversion\t4\t5\t7\t1\t3\t2\t9"));
    assert!(p.contains("input-row-transfer-conservation\t0:0:0\t0"));
    assert!(a.phase_can_fail_precondition(6) && a.phase_can_fail_precondition(7));
    for (from, to) in [
        ("obtain_version,input.to", "obtain_version,input.from"),
        ("revise_invoice,input.to", "revise_invoice,input.from"),
        ("credit(centsB,raw)", "credit(centsA,raw)"),
        ("credit(centsB,raw)", "credit(centsB,centsA)"),
        ("debit(centsA,raw)", "debit(centsB,raw)"),
        ("versionB,credited", "versionA,credited"),
        (
            "let savedB=db.lookupRequired(obtain_invoice,input.to)",
            "let savedB=db.lookupRequired(obtain_invoice,input.from)",
        ),
        ("let savedB=db.lookupRequired(obtain_invoice,input.to)", ""),
        (
            "amount<=18446744073709551615-balance",
            "amount<18446744073709551615-balance",
        ),
        ("return balance+amount", "return balance"),
        (
            "input relational transfer plan",
            "input relational row plan",
        ),
    ] {
        assert!(
            db::parse_input_relational_transfer_ordered_application(
                &TRANSFER_INPUT.replace(from, to)
            )
            .is_err(),
            "{from}->{to}"
        );
    }
}
#[test]
fn actual_native_transfer_input_v24_late_credit_gate_and_status() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let a = db::parse_input_relational_transfer_ordered_application(TRANSFER_INPUT).unwrap();
    let fp = [0x85; 32];
    let z = [0; w::WORDS];
    let (_d, x) = compile(&w::generate(&a, &fp));
    for (a0, b0, amount, fail_step, exit) in [
        (42, 58, 10, None, 0),
        (u64::MAX, u64::MAX - 1, 1, None, 0),
        (42, 58, 43, Some(6), 78),
        (42, u64::MAX, 1, Some(7), 78),
        (42, 58, 0, Some(6), 78),
        (42, 58, 10, Some(7), 96),
        (42, 58, 10, Some(9), 96),
        (42, 58, 10, Some(10), 96),
        (42, 58, 10, Some(1), 81),
    ] {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        let mut b = [0; w::REQUEST_BYTES];
        for step in 0..=10 {
            if fail_step == Some(step) && exit == 78 {
                assert_eq!(out.read(&mut [0]).unwrap(), 0);
                break;
            }
            let mut words = z;
            let word = match step {
                0 => amount,
                1 => 0,
                2 => a0,
                3 => 5,
                4 => b0,
                5 => 6,
                6 => {
                    words[1] = 5;
                    words[2] = a0 - amount;
                    0
                }
                7 => {
                    words[1] = 6;
                    words[2] = b0 + amount;
                    0
                }
                8 => a0 - amount,
                9 => b0 + amount,
                _ => 0,
            };
            out.read_exact(&mut b).unwrap();
            assert_eq!(
                b,
                w::request_for(P::InputRelationalTransfer, &fp, step, words)
            );
            if step == 10 {
                assert_eq!(out.read(&mut [0]).unwrap(), 0);
            }
            input
                .write_all(&w::response_for(
                    P::InputRelationalTransfer,
                    &fp,
                    step,
                    if fail_step == Some(step) && exit != 78 {
                        S::RuntimeTransferMismatch
                    } else if step == 10 {
                        S::Committed
                    } else {
                        S::Ack
                    },
                    if fail_step == Some(step) && exit != 78 {
                        0
                    } else {
                        word
                    },
                ))
                .unwrap();
            if fail_step == Some(step) && exit != 78 {
                break;
            }
        }
        drop(input);
        assert_eq!(c.wait().unwrap().code(), Some(exit));
    }
}

const READ_INPUT: &str = include_str!("../../examples/postgresql_native_input_read/billing.xeo");
#[test]
fn read_input_compiler_seals_query_dependency_and_explicit_result() {
    use db::OrderedArgument as A;
    let a = db::parse_input_read_ordered_application(READ_INPUT).unwrap();
    assert_eq!(a.steps().len(), 2);
    assert_eq!(a.read_result(), Some(3));
    assert_eq!(a.steps()[0].arguments(), [A::Input(0)]);
    assert_eq!(a.steps()[1].arguments(), [A::Slot(1)]);
    assert!(a
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v19\0"));
    assert!(db::parse_input_ordered_application(READ_INPUT).is_err());
    for (from, to) in [
        (
            "transaction db input read plan",
            "transaction db input plan",
        ),
        ("db.readRequired", "db.lookupRequired"),
        (
            "db.returnScalar(UInt64,total)",
            "db.returnScalar(UInt8,total)",
        ),
        (
            "db.returnScalar(UInt64,total)",
            "db.returnScalar(UInt64,missing)",
        ),
        ("db.returnScalar(UInt64,total)", ""),
        (
            "db.returnScalar(UInt64,total)",
            "db.returnScalar(UInt64,total)\n db.returnScalar(UInt64,total)",
        ),
        (
            "SELECT cents FROM Rate WHERE id=:id",
            "SELECT id,cents FROM Rate WHERE id=:id",
        ),
        ("query rate_cents", "lookup rate_cents"),
        ("cents: UInt64", "cents: Optional<UInt64>"),
        (
            "input invoice:InvoiceId",
            "input invoice:InvoiceId\ninput unused:UInt64",
        ),
        ("rate_cents,key", "rate_cents,input.invoice"),
        (
            "let total=double(cents)",
            "let total=double(cents)\n db.insert(nope)",
        ),
    ] {
        assert!(
            db::parse_input_read_ordered_application(&READ_INPUT.replace(from, to)).is_err(),
            "{from}->{to}"
        );
    }
}
#[test]
fn actual_native_read_input_v25_dependent_query_and_scalar_final_frame() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let a = db::parse_input_read_ordered_application(READ_INPUT).unwrap();
    let fp = [0xa9; 32];
    let z = [0; w::WORDS];
    let (_d, x) = compile(&w::generate(&a, &fp));
    for (rate, cents, exit) in [(7, 42, 0), (0, 0, 0), (u64::MAX, 42, 70), (7, u64::MAX, 70)] {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        let mut b = [0; w::REQUEST_BYTES];
        for (step, word) in [(0, 0), (1, rate)] {
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputRead, &fp, step, z));
            input
                .write_all(&w::response_for(P::InputRead, &fp, step, S::Ack, word))
                .unwrap();
        }
        if rate != u64::MAX {
            let mut words = z;
            words[0] = rate + 1;
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputRead, &fp, 2, words));
            input
                .write_all(&w::response_for(P::InputRead, &fp, 2, S::Ack, cents))
                .unwrap();
        }
        if exit == 0 {
            let mut words = z;
            words[0] = cents * 2;
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputRead, &fp, 3, words));
            assert_eq!(out.read(&mut [0]).unwrap(), 0);
            input
                .write_all(&w::response_for(P::InputRead, &fp, 3, S::Committed, 0))
                .unwrap();
        } else {
            assert_eq!(out.read(&mut [0]).unwrap(), 0);
        }
        drop(input);
        assert_eq!(c.wait().unwrap().code(), Some(exit));
    }
}

const OPTIONAL_READ_INPUT: &str =
    include_str!("../../examples/postgresql_native_input_optional_read/billing.xeo");
#[test]
fn optional_read_input_sealed_cardinality_and_exhaustive_typed_handler() {
    let a = db::parse_input_optional_read_ordered_application(OPTIONAL_READ_INPUT).unwrap();
    assert!(a.is_optional_read());
    assert!(!a.read_step_optional(0));
    assert!(a.read_step_optional(1));
    assert!(a.optional_handler(1));
    assert_eq!(a.read_result(), Some(3));
    assert!(a
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v20\0"));
    assert!(db::parse_input_read_ordered_application(OPTIONAL_READ_INPUT).is_err());
    for (from,to) in [
 ("db.readOptional","db.readRequired"),
 ("let total=handle(row)","let total=handle(key)"),
 ("let total=handle(row)","let total=nextRate(row)"),
 ("db.returnScalar(UInt64,total)","db.returnScalar(UInt64,row)"),
 ("readOptional(rate_cents,key)","readOptional(rate_cents,row)"),
 ("Optional<UInt64>","Optional<UInt8>"),
 ("None=>{return 17}",""),
 ("match row {\n        Some(value)=>{return value+value}\n        None=>{return 17}\n    }","return 17"),
 ("cents: UInt64","cents: Optional<UInt64>"),
 ] {
 assert!(db::parse_input_optional_read_ordered_application(&OPTIONAL_READ_INPUT.replace(from,to)).is_err(),"{from}->{to}");
 }
}
#[test]
fn actual_native_optional_read_v26_some_zero_none_and_error_distinct() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let a = db::parse_input_optional_read_ordered_application(OPTIONAL_READ_INPUT).unwrap();
    let fp = [0xba; 32];
    let z = [0; w::WORDS];
    let (_d, x) = compile(&w::generate(&a, &fp));
    for (first, status, word, want, exit) in [
        (S::Ack, S::Ack, 42, Some(84), 0),
        (S::Ack, S::Ack, 0, Some(0), 0),
        (S::Ack, S::Absent, 0, Some(17), 0),
        (S::Ack, S::Absent, 8, None, 81),
        (S::Ack, S::Ack, u64::MAX, None, 70),
        (S::Absent, S::Ack, 0, None, 81),
        (S::Ack, S::LookupFailed, 0, None, 85),
        (S::Ack, S::Missing, 0, None, 92),
    ] {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        let mut b = [0; w::REQUEST_BYTES];
        for (step, reply, word) in [
            (0, S::Ack, 0),
            (1, first, if first == S::Ack { 7 } else { 0 }),
        ] {
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputOptionalRead, &fp, step, z));
            input
                .write_all(&w::response_for(
                    P::InputOptionalRead,
                    &fp,
                    step,
                    reply,
                    word,
                ))
                .unwrap();
        }
        if first == S::Ack {
            let mut words = z;
            words[0] = 8;
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputOptionalRead, &fp, 2, words));
            let mut frame = w::response_for(
                P::InputOptionalRead,
                &fp,
                2,
                status,
                if status == S::Ack { word } else { 0 },
            );
            frame[56..].copy_from_slice(&word.to_le_bytes());
            input.write_all(&frame).unwrap();
        }
        if let Some(n) = want {
            let mut words = z;
            words[0] = n;
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputOptionalRead, &fp, 3, words));
            assert_eq!(out.read(&mut [0]).unwrap(), 0);
            input
                .write_all(&w::response_for(
                    P::InputOptionalRead,
                    &fp,
                    3,
                    S::Committed,
                    0,
                ))
                .unwrap();
        } else {
            drop(input);
            assert_eq!(out.read(&mut [0]).unwrap(), 0);
            assert_eq!(c.wait().unwrap().code(), Some(exit));
            continue;
        }
        drop(input);
        assert_eq!(c.wait().unwrap().code(), Some(exit));
    }
}

const RECORD_READ_INPUT: &str =
    include_str!("../../examples/postgresql_native_input_record_read/billing.xeo");
#[test]
fn record_profile_typed_struct_and_exact_projection() {
    let a = db::parse_input_record_read_ordered_application(RECORD_READ_INPUT).unwrap();
    assert!(a.read_step_record(1));
    assert!(!a.read_step_record(0));
    assert!(a.record_handler(1));
    assert_eq!(a.read_result(), Some(3));
    assert_eq!(a.record_shape().unwrap().fields.len(), 2);
    assert!(a
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v21\0"));
    assert!(db::parse_input_read_ordered_application(RECORD_READ_INPUT).is_err());
    assert!(db::parse_input_optional_read_ordered_application(RECORD_READ_INPUT).is_err());
    for (from, to) in [
        ("SELECT cents,fee", "SELECT fee,cents"),
        ("SELECT cents,fee", "SELECT cents"),
        ("fee:UInt16", "fee:UInt32"),
        ("fee: UInt16", "fee: Optional<UInt16>"),
        ("fee:UInt16", "other:UInt16"),
        ("RateDetails,key", "Wrong,key"),
        ("let total=sum(row)", "let total=nextRate(row)"),
        ("let total=sum(row)", "let total=sum(key)"),
        (
            "db.returnScalar(UInt64,total)",
            "db.returnScalar(UInt64,row)",
        ),
        (
            "readRecord(rate_details,RateDetails,key)",
            "readRecord(rate_details,RateDetails,row)",
        ),
        (
            "readRecord(rate_details,RateDetails,key)",
            "readRequired(rate_details,key)",
        ),
        ("row.cents+UInt64(row.fee)", "nextRate(row.cents)"),
        ("row.cents+UInt64(row.fee)", "row.unknown"),
        ("row.cents+UInt64(row.fee)", "0"),
    ] {
        assert!(
            db::parse_input_record_read_ordered_application(&RECORD_READ_INPUT.replace(from, to))
                .is_err(),
            "{from}->{to}"
        );
    }
}
#[test]
fn actual_native_record_v27_exact_words_and_terminal_scalar() {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let a = db::parse_input_record_read_ordered_application(RECORD_READ_INPUT).unwrap();
    let fp = [0x27; 32];
    let z = [0; w::WORDS];
    let (_d, x) = compile(&w::generate(&a, &fp));
    for (status, words, want, exit) in [
        (S::Ack, [42, 3, 0, 0], Some(45), 0),
        (S::Ack, [0, 0, 0, 0], Some(0), 0),
        (S::Ack, [0, 65535, 0, 0], Some(65535), 0),
        (S::Ack, [u64::MAX, 1, 0, 0], None, 70),
        (S::Ack, [42, 65536, 0, 0], None, 81),
        (S::Ack, [42, 3, 1, 0], None, 81),
        (S::Ack, [42, 3, 0, 1], None, 81),
        (S::Missing, [0; 4], None, 92),
        (S::LookupFailed, [0; 4], None, 85),
        (S::Absent, [0; 4], None, 81),
        (S::Missing, [0, 1, 0, 0], None, 81),
    ] {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        let mut b = [0; w::REQUEST_BYTES];
        for (step, word) in [(0, 0), (1, 7)] {
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputRecordRead, &fp, step, z));
            input
                .write_all(&w::record_response(&fp, step, S::Ack, [word, 0, 0, 0]))
                .unwrap();
        }
        let mut req = z;
        req[0] = 8;
        out.read_exact(&mut b).unwrap();
        assert_eq!(b, w::request_for(P::InputRecordRead, &fp, 2, req));
        let mut frame = w::record_response(
            &fp,
            2,
            status,
            if status == S::Ack { words } else { [0; 4] },
        );
        for (i, v) in words.iter().enumerate() {
            frame[56 + i * 8..64 + i * 8].copy_from_slice(&v.to_le_bytes());
        }
        input.write_all(&frame).unwrap();
        if let Some(v) = want {
            req[0] = v;
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputRecordRead, &fp, 3, req));
            assert_eq!(out.read(&mut [0]).unwrap(), 0);
            input
                .write_all(&w::record_response(&fp, 3, S::Committed, [0; 4]))
                .unwrap();
        } else {
            assert_eq!(out.read(&mut [0]).unwrap(), 0);
        }
        drop(input);
        assert_eq!(c.wait().unwrap().code(), Some(exit));
    }
}

const NULLABLE_RECORD_READ_INPUT: &str =
    include_str!("../../examples/postgresql_native_input_nullable_record_read/billing.xeo");
#[test]
fn nullable_record_exact_match_tree() {
    let a = db::parse_input_nullable_record_read_ordered_application(NULLABLE_RECORD_READ_INPUT)
        .unwrap();
    assert!(a.is_nullable_record());
    assert!(a.read_step_record(1));
    assert_eq!(a.record_shape().unwrap().words(), 3);
    assert!(a
        .canonical_arguments()
        .starts_with(b"xeo-ordered-arguments-v22\0"));
    assert!(db::parse_input_record_read_ordered_application(NULLABLE_RECORD_READ_INPUT).is_err());
    for (from, to) in [
        ("fee:Optional<UInt16>", "fee:UInt16"),
        ("fee: Optional<UInt16>", "fee: UInt16"),
        (
            "Some(fee)=>{return row.cents+UInt64(fee)}",
            "Some(_)=>{return row.cents}",
        ),
        ("None=>{return row.cents+17}", ""),
        (
            "match row.fee {Some(fee)=>{return row.cents+UInt64(fee)} None=>{return row.cents+17}}",
            "return row.cents",
        ),
        ("SELECT cents,fee", "SELECT fee,cents"),
    ] {
        assert!(
            db::parse_input_nullable_record_read_ordered_application(
                &NULLABLE_RECORD_READ_INPUT.replace(from, to)
            )
            .is_err(),
            "{from}->{to}"
        );
    }
}

fn run_nullable_record_native(
    source: &str,
    cases: &[(
        xeo_compiler::db_ordered_child::Status,
        [u64; 6],
        Option<u64>,
        i32,
    )],
) {
    use w::{Profile as P, Status as S};
    use xeo_compiler::db_ordered_child as w;
    let a = db::parse_input_nullable_record_read_ordered_application(source).unwrap();
    let fp = [0x28; 32];
    let z = [0; w::WORDS];
    let (_d, x) = compile(&w::generate(&a, &fp));
    for &(status, words, want, exit) in cases {
        let mut c = Command::new(&x)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = c.stdin.take().unwrap();
        let mut out = c.stdout.take().unwrap();
        let mut b = [0; w::REQUEST_BYTES];
        for (step, word) in [(0, 0), (1, 7)] {
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputNullableRecordRead, &fp, step, z));
            input
                .write_all(&w::nullable_record_response(
                    &fp,
                    step,
                    S::Ack,
                    [word, 0, 0, 0, 0, 0],
                ))
                .unwrap();
        }
        let mut req = z;
        req[0] = 8;
        out.read_exact(&mut b).unwrap();
        assert_eq!(b, w::request_for(P::InputNullableRecordRead, &fp, 2, req));
        let mut frame = w::nullable_record_response(
            &fp,
            2,
            status,
            if status == S::Ack { words } else { [0; 6] },
        );
        for (i, v) in words.iter().enumerate() {
            frame[56 + i * 8..64 + i * 8].copy_from_slice(&v.to_le_bytes());
        }
        input.write_all(&frame).unwrap();
        if let Some(v) = want {
            req[0] = v;
            out.read_exact(&mut b).unwrap();
            assert_eq!(b, w::request_for(P::InputNullableRecordRead, &fp, 3, req));
            assert_eq!(out.read(&mut [0]).unwrap(), 0);
            input
                .write_all(&w::nullable_record_response(&fp, 3, S::Committed, [0; 6]))
                .unwrap();
        } else {
            assert_eq!(out.read(&mut [0]).unwrap(), 0);
        }
        drop(input);
        assert_eq!(c.wait().unwrap().code(), Some(exit));
    }
}
#[test]
fn actual_native_nullable_record_v28_tags_exact_words_and_result() {
    use xeo_compiler::db_ordered_child::Status as S;
    run_nullable_record_native(
        NULLABLE_RECORD_READ_INPUT,
        &[
            (S::Ack, [42, 1, 3, 0, 0, 0], Some(45), 0),
            (S::Ack, [42, 1, 0, 0, 0, 0], Some(42), 0),
            (S::Ack, [42, 0, 0, 0, 0, 0], Some(59), 0),
            (S::Ack, [u64::MAX, 1, 1, 0, 0, 0], None, 70),
            (S::Ack, [u64::MAX, 0, 0, 0, 0, 0], None, 70),
            (S::Ack, [42, 2, 0, 0, 0, 0], None, 81),
            (S::Ack, [42, 0, 1, 0, 0, 0], None, 81),
            (S::Ack, [42, 1, 65536, 0, 0, 0], None, 81),
            (S::Ack, [42, 1, 1, 9, 0, 0], None, 81),
            (S::Ack, [42, 1, 1, 0, 0, 9], None, 81),
            (S::Missing, [0; 6], None, 92),
            (S::LookupFailed, [0; 6], None, 85),
            (S::Absent, [0; 6], None, 81),
            (S::Missing, [0, 0, 1, 0, 0, 0], None, 81),
        ],
    );
}
#[test]
fn actual_native_nullable_record_two_optional_fields_full_aggregate() {
    use xeo_compiler::db_ordered_child::Status as S;
    let source=NULLABLE_RECORD_READ_INPUT
       .replace("fee: Optional<UInt16>","fee: Optional<UInt16>\n    tax: Optional<UInt8>\n    surcharge: UInt16")
       .replace("fee:Optional<UInt16>","fee:Optional<UInt16>\n    tax:Optional<UInt8>\n    surcharge:UInt16")
       .replace("SELECT cents,fee","SELECT cents,fee,tax,surcharge")
       .replace("Some(fee)=>{return row.cents+UInt64(fee)} None=>{return row.cents+17}","Some(fee)=>{match row.tax {Some(tax)=>{return row.cents+UInt64(fee)+UInt64(tax)+UInt64(row.surcharge)} None=>{return row.cents+UInt64(fee)+100+UInt64(row.surcharge)}}} None=>{match row.tax {Some(tax)=>{return row.cents+17+UInt64(tax)+UInt64(row.surcharge)} None=>{return row.cents+117+UInt64(row.surcharge)}}}");
    let a = db::parse_input_nullable_record_read_ordered_application(&source).unwrap();
    assert_eq!(a.record_shape().unwrap().words(), 6);
    run_nullable_record_native(
        &source,
        &[
            (S::Ack, [42, 1, 3, 1, 4, 5], Some(54), 0),
            (S::Ack, [42, 0, 0, 1, 0, 5], Some(64), 0),
            (S::Ack, [42, 1, 0, 0, 0, 5], Some(147), 0),
            (S::Ack, [42, 0, 0, 0, 0, 5], Some(164), 0),
            (S::Ack, [42, 1, 0, 1, 256, 5], None, 81),
        ],
    );
    assert!(db::parse_input_nullable_record_read_ordered_application(&source.replace("match row.tax {Some(tax)=>{return row.cents+17+UInt64(tax)+UInt64(row.surcharge)} None=>{return row.cents+117+UInt64(row.surcharge)}}","return row.cents")).is_err());
}
