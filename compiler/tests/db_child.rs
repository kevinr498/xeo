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
