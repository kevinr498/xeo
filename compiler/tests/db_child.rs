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
