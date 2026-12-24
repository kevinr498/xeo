use xeo_compiler::{assembly_with_manifest, check_with_manifest, manifest::Manifest};
fn manifest(pages: u8) -> Manifest {
    Manifest::parse(&format!(
        "[security]\ndefault=\"deny\"\n[console]\nstdout=true\n[memory.gc]\npages={pages}"
    ))
    .unwrap()
}
#[test]
fn exact_typed_root_identity_and_bounds() {
    let m = manifest(1);
    let good="import std.gc type A=distinct UInt8 type B=distinct UInt8 fn main(){let a:Gc<A>=gc.node(A(7)) let b:Gc<B>=gc.node(B(9)) let alias:Gc<A>=a gc.setLeft(a,alias) let n:A=gc.value(alias) let raw:UInt8=unwrap(n) let other:B=gc.value(b)}";
    let (ir, asm) = assembly_with_manifest(good, Some(&m)).unwrap();
    let layout = ir.gc_layout.unwrap();
    assert_eq!(
        layout
            .types
            .iter()
            .map(|t| t.0.as_str())
            .collect::<Vec<_>>(),
        ["A", "B"]
    );
    assert_eq!(&layout.roots[..4], &[1, 2, 1, 0]);
    assert!(asm.contains(".Lgc_root_types:\n"));
    assert!(asm.contains(".Lgc_descriptors:\n  .byte 0, 8, 8"));
    for body in [
        "let a:Gc<A>=gc.node(B(1))",
        "let a:Gc<A>=gc.node(UInt8(1))",
        "let a:Gc<UInt8>=gc.node(A(1))",
        "let a:Gc<UInt8>=gc.node(UInt16(1))",
        "let a:Gc<A>=gc.node(A(1)) let b:Gc<B>=a",
        "let a:Gc<A>=gc.node(A(1)) let b:Gc<B>=gc.left(a)",
        "let a:Gc<A>=gc.node(A(1)) let b:Gc<B>=gc.right(a)",
        "var a:Gc<A>=gc.node(A(1)) let b:Gc<B>=gc.node(B(2)) a=b",
        "var a:Gc<A>=gc.node(A(1)) a=gc.node(B(2))",
        "let a:Gc<A>=gc.node(A(1)) let b:Gc<B>=gc.node(B(1)) gc.setLeft(a,b)",
        "let a:Gc<A>=gc.node(A(1)) let b:Gc<UInt8>=gc.node(UInt8(1)) gc.setRight(a,b)",
        "let a:Gc<A>=gc.node(A(1)) let n:UInt8=gc.value(a)",
        "let a:Gc<A>=gc.node(A(1)) let n:B=gc.value(a)",
        "let a:Gc<A>=gc.node(A(1)) let b=a",
        "let a:Gc<A>=gc.node(A(1)) let b=gc.node(UInt64(1))",
        "let a:Gc<A>=gc.node(A(1)) let b:GcNode=gc.node(UInt64(1))",
        "let a:Gc<A>=gc.node(A(1)) let b:Gc<A>=UInt64(1)",
        "let a:Gc<A>=gc.node(A(1)) let p=&a",
        "let a:Gc<A>=gc.node(A(1)) let b:[Gc<A>;1]=[a]",
        "let a:Gc<String>=gc.node(\"data\")",
        "let a:Gc<Gc<A>>=gc.node(A(1))",
        "let a:Gc<A,B>=gc.node(A(1))",
        "let a:Gc<Unknown>=gc.node(UInt8(1))",
        "let a:Gc<A>=gc.node(A(1)) return a",
    ] {
        let s = format!(
            "import std.gc type A=distinct UInt8 type B=distinct UInt8 fn main(){{{body}}}"
        );
        assert!(
            check_with_manifest(&s, Some(&m)).is_err(),
            "unexpected acceptance: {s}"
        );
    }
    let roots = |n: usize| {
        format!(
            "import std.gc fn main(){{{}}}",
            (0..n)
                .map(|i| format!("let r{i}:Gc<Bool>=gc.node(true) "))
                .collect::<String>()
        )
    };
    assert!(check_with_manifest(&roots(64), Some(&m)).is_ok());
    assert!(check_with_manifest(&roots(65), Some(&m)).is_err());
    let types = |n: usize| {
        format!(
            "import std.gc {} fn main(){{{}}}",
            (0..n)
                .map(|i| format!("type D{i}=distinct UInt8 "))
                .collect::<String>(),
            (0..n)
                .map(|i| format!("let r{i}:Gc<D{i}>=gc.node(D{i}(1)) "))
                .collect::<String>()
        )
    };
    assert!(check_with_manifest(&types(16), Some(&m)).is_ok());
    assert!(check_with_manifest(&types(17), Some(&m)).is_err());
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod native {
    use super::*;
    use std::{
        fs,
        os::unix::process::ExitStatusExt,
        process::{Command, Output},
        sync::atomic::{AtomicUsize, Ordering},
    };
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    fn run(body: &str, decls: &str, pages: u8, probe: Option<&str>) -> Output {
        let s = format!("import std.io import std.gc {decls} fn main(){{{body}}}");
        let (_, mut asm) = assembly_with_manifest(&s, Some(&manifest(pages)))
            .unwrap_or_else(|e| panic!("{s}: {e:?}"));
        // Test-only generated assembly corruption probes, not a source escape.
        if let Some(probe) = probe {
            assert_eq!(asm.matches("  call .Lfn0\n").count(), 1);
            asm = asm.replace("  call .Lfn0\n", &format!("{probe}\n  call .Lfn0\n"));
        }
        let dir = std::env::temp_dir().join(format!(
            "xeo-typed-gc-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        struct Guard(std::path::PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _guard = Guard(dir.clone());
        fs::write(dir.join("main.s"), asm).unwrap();
        for (tool, args) in [
            ("as", vec!["--64", "-o", "main.o", "main.s"]),
            ("ld", vec!["-static", "-nostdlib", "-o", "main", "main.o"]),
        ] {
            let o = Command::new(tool)
                .args(args)
                .current_dir(&dir)
                .output()
                .unwrap();
            assert!(o.status.success(), "{o:?}")
        }
        Command::new(dir.join("main")).output().unwrap()
    }
    fn good(body: &str, decls: &str, pages: u8, expected: &str) {
        let o = run(body, decls, pages, None);
        assert!(o.status.success(), "{o:?}");
        assert_eq!(o.stdout, expected.as_bytes());
    }
    #[test]
    fn all_scalar_widths_and_distinct_boolean_native() {
        let values = [
            ("Int8", "-128", "127"),
            ("UInt8", "0", "255"),
            ("Int16", "-32768", "32767"),
            ("UInt16", "0", "65535"),
            ("Int32", "-2147483648", "2147483647"),
            ("UInt32", "0", "4294967295"),
            ("Int64", "-9223372036854775808", "9223372036854775807"),
            ("UInt64", "0", "18446744073709551615"),
        ];
        let mut body = String::new();
        let mut expected = String::new();
        for (i, (ty, min, max)) in values.iter().enumerate() {
            body.push_str(&format!("let a{i}:Gc<{ty}>=gc.node({ty}({min})) let b{i}:Gc<{ty}>=gc.node({ty}({max})) gc.setLeft(a{i},b{i}) gc.collect() let c{i}:Gc<{ty}>=gc.left(a{i}) let n{i}:{ty}=gc.value(c{i}) io.println(gc.value(a{i})) io.println(n{i}) "));
            expected.push_str(&format!("{min}\n{max}\n"))
        }
        body.push_str("let f:Gc<Bool>=gc.node(false) let t:Gc<Bool>=gc.node(true) gc.setRight(f,t) gc.collect() let yes:Gc<Bool>=gc.right(f) io.println(gc.value(f)) io.println(gc.value(yes)) let z:Gc<Flag>=gc.node(Flag(true)) io.println(unwrap(gc.value(z)))");
        expected.push_str("false\ntrue\ntrue\n");
        good(&body, "type Flag=distinct Bool", 1, &expected);
        good("let a:Gc<Int64>=gc.node(Int(42)) let b:Gc<Int>=a gc.setLeft(a,b) io.println(gc.value(b))","",1,"42\n");
    }
    #[test]
    fn multiple_homogeneous_types_cycles_pressure_and_scope() {
        let decls = "type A=distinct UInt16 type B=distinct UInt16";
        good("var a:Gc<A>=gc.node(A(42)) let b:Gc<B>=gc.node(B(99)) if true{let c:Gc<A>=gc.node(A(68)) gc.setLeft(a,c) gc.setRight(c,a)} let alias:Gc<A>=a a=gc.node(A(1)) var i:UInt64=0 while i<1000{let x:Gc<A>=gc.node(A(3)) let y:Gc<A>=gc.node(A(4)) gc.setLeft(x,y) gc.setRight(y,x) let p:Gc<B>=gc.node(B(7)) let q:Gc<B>=gc.node(B(8)) gc.setRight(p,q) gc.setLeft(q,p) i+=1} gc.collect() let child:Gc<A>=gc.left(alias) let back:Gc<A>=gc.right(child) io.println(unwrap(gc.value(child))) io.println(unwrap(gc.value(back))) io.println(unwrap(gc.value(b)))",decls,1,"68\n42\n99\n");
        good("let a:Gc<UInt8>=gc.node(UInt8(1)) var root:Gc<Bool>=gc.node(false) var n:UInt64=1 while n<63{let child:Gc<Bool>=gc.node(true) gc.setLeft(child,root) root=child n+=1} gc.collect() io.println(gc.value(root)) io.println(gc.value(a))","",1,"true\n1\n");
        let o=run("let a:Gc<UInt8>=gc.node(UInt8(1)) var root:Gc<Bool>=gc.node(false) var n:UInt64=1 while n<64{let child:Gc<Bool>=gc.node(true) gc.setLeft(child,root) root=child n+=1}","",1,None);
        assert_eq!(o.status.code(), Some(100));
        let o = run(
            "let a:Gc<UInt8>=gc.node(UInt8(1)) let b:Gc<UInt8>=gc.left(a)",
            "",
            1,
            None,
        );
        assert_eq!(o.status.code(), Some(99));
    }
    #[test]
    fn actual_runtime_rejects_cross_tags_and_noncanonical_words() {
        let body = "let a:Gc<A>=gc.node(A(1)) let b:Gc<B>=gc.node(B(2)) gc.collect()";
        let decls = "type A=distinct UInt8 type B=distinct UInt8";
        let setup="xor edi,edi\nmov esi,1\nmov edx,1\ncall .Lgc_create\nmov edi,1\nmov esi,2\nmov edx,2\ncall .Lgc_create";
        for probe in [
            // Different logical nominal tags, even with the same repr.
            "mov rax,QWORD PTR [rip+.Lgc_roots+8]\nmov QWORD PTR [rip+.Lgc_roots],rax\ncall .Lgc_collect",
            "mov rax,QWORD PTR [rip+.Lgc_base]\nmov rdx,QWORD PTR [rip+.Lgc_roots+8]\nmov QWORD PTR [rax+32],rdx\ncall .Lgc_collect",
            "xor edi,edi\nmov esi,1\ncall .Lgc_setLeft",
            "xor edi,edi\nmov esi,1\ncall .Lgc_alias",
            "xor edi,edi\nmov esi,2\ncall .Lgc_value",
            "mov rax,QWORD PTR [rip+.Lgc_base]\nmov QWORD PTR [rax+48],0\ncall .Lgc_collect",
            "mov rax,QWORD PTR [rip+.Lgc_base]\nmov QWORD PTR [rax+56],1\ncall .Lgc_collect",
            "mov rax,QWORD PTR [rip+.Lgc_base]\nmov QWORD PTR [rax+24],256\ncall .Lgc_collect",
            "mov rax,QWORD PTR [rip+.Lgc_roots]\nmov QWORD PTR [rip+.Lgc_roots+16],rax\ncall .Lgc_collect",
        ]{let o=run(body,decls,1,Some(&format!("{setup}\n{probe}")));assert_eq!(o.status.code(),Some(99),"{probe}: {o:?}")}
        for (ty, bad) in [
            ("Bool", "2"),
            ("UInt8", "256"),
            ("UInt16", "65536"),
            ("UInt32", "4294967296"),
            ("Int8", "255"),
            ("Int16", "65535"),
            ("Int32", "4294967295"),
        ] {
            let init = if ty == "Bool" {
                "false".into()
            } else {
                format!("{ty}(0)")
            };
            let body = format!("let a:Gc<{ty}>=gc.node({init}) gc.collect()");
            let o = run(
                &body,
                "",
                1,
                Some(&format!(
                    "xor edi,edi\nmov rsi,{bad}\nmov edx,1\ncall .Lgc_create"
                )),
            );
            assert_eq!(o.status.code(), Some(99), "{ty}: {o:?}");
        }
        // Retained root of new generation; direct old handle and stale edge
        // must reject, even when its tag still matches.
        let reuse="xor edi,edi\nmov esi,7\nmov edx,1\ncall .Lgc_create\nxor edi,edi\ncall .Lgc_clear\ncall .Lgc_collect\nxor edi,edi\nmov esi,8\nmov edx,1\ncall .Lgc_create";
        for probe in [
            "mov edi,2049\nmov edx,1\ncall .Lgc_lookup",
            "mov rax,QWORD PTR [rip+.Lgc_base]\nmov QWORD PTR [rax+32],2049\ncall .Lgc_collect",
        ] {
            let o = run(body, decls, 1, Some(&format!("{reuse}\n{probe}")));
            assert_eq!(o.status.code(), Some(99));
        }
        for nr in [9, 10, 11, 12, 135] {
            let o = run(
                body,
                decls,
                1,
                Some(&format!("mov eax,{nr}\nxor edi,edi\nsyscall")),
            );
            assert_eq!(o.status.signal(), Some(31), "syscall {nr}: {o:?}");
        }
    }
}
