use xeo_compiler::{assembly_with_manifest, check, check_with_manifest, manifest::Manifest};
fn manifest(pages: u8) -> Manifest {
    Manifest::parse(&format!(
        "[security]\ndefault=\"deny\"\n[console]\nstdout=true\n[memory.gc]\npages={pages}"
    ))
    .unwrap()
}
#[test]
fn managed_profile_authority_and_root_sealing() {
    let m = manifest(1);
    assert_eq!(m.gc_pages_approved(), Some(1));
    assert!(check("import std.gc fn main(){gc.collect()}").is_err());
    assert!(check_with_manifest("fn main(){gc.collect()}", Some(&m)).is_err());
    for v in ["0", "17", "01", "-1", "1.0", "true", "\"1\""] {
        assert!(Manifest::parse(&format!(
            "[security]\ndefault=\"deny\"\n[memory.gc]\npages={v}"
        ))
        .is_err())
    }
    for extra in [
        "",
        "pages=1\npages=1",
        "pages=1\n[memory.heap]\npages=1",
        "pages=1\n[network.inbound]\ntcp=[8080]",
        "pages=1\n[memory.gc]\npages=1",
    ] {
        assert!(Manifest::parse(&format!(
            "[security]\ndefault=\"deny\"\n[memory.gc]\n{extra}"
        ))
        .is_err())
    }
    let (_, asm) = assembly_with_manifest("import std.gc fn main(){let x=42}", Some(&m)).unwrap();
    assert!(!asm.contains(".Lgc_base"));
    let (ir,asm)=assembly_with_manifest("import std.gc fn main(){let a:GcNode=gc.node(UInt64(1)) let b=a gc.setLeft(a,b) gc.collect()}",Some(&m)).unwrap();
    assert_eq!(ir.gc_pages, Some(1));
    assert!(asm.contains(".Lgc_base"));
    assert!(asm.contains(".set .Lgc_count, 64"));
    for body in [
        "let a=gc.node(true)",
        "let a=gc.node(Int64(1))",
        "let a=gc.node(UInt64(1)) let n:UInt64=a",
        "let a=gc.node(UInt64(1)) let n=UInt64(a)",
        "let a=gc.node(UInt64(1)) let p=&a",
        "let a=gc.node(UInt64(1)) let b=[a]",
        "let a=gc.node(UInt64(1)) let b=gc.node(a)",
        "let a=gc.node(UInt64(1)) a=gc.node(UInt64(2))",
        "var a=gc.node(UInt64(1)) a=UInt64(2)",
        "let a=gc.node(UInt64(1)) gc.setLeft(a,UInt64(3))",
        "let a=gc.node(UInt64(1)) gc.setRight(a,gc.node(UInt64(3)))",
        "let a=gc.node(UInt64(1)) let b=gc.value(gc.left(a))",
        "gc.value(UInt64(1))",
        "gc.collect(UInt64(1))",
        "if true{let a=gc.node(UInt64(1))} let b=a",
        "let a=gc.node(UInt64(1)) if true{let a=gc.node(UInt64(2))}",
        "let a=gc.node(UInt64(1)) return a",
        "let a=allocate(UInt64(1))",
        "let a=own(UInt64(1))",
        "let a=heap.box(UInt64(1))",
        "$gc_create(UInt64(0),UInt64(42))",
        "let a=gc.node(UInt64(1)) gc.clear(a)",
    ] {
        let s = format!("import std.gc fn main(){{{body}}}");
        assert!(
            check_with_manifest(&s, Some(&m)).is_err(),
            "unexpected acceptance: {s}"
        );
    }
    for s in [
        "import std.gc import std.heap fn main(){}",
        "import std.gc import std.net fn main(){}",
        "import std.gc fn f(){} fn main(){}",
        "import std.gc struct S{node:GcNode} fn main(){}",
        "import std.gc fn main(){try{}finally{}}",
    ] {
        assert!(check_with_manifest(s, Some(&m)).is_err(), "{s}");
    }
    let roots = |n: usize| {
        format!(
            "import std.gc fn main(){{{}}}",
            (0..n)
                .map(|i| format!("let r{i}=gc.node(UInt64(1)) "))
                .collect::<String>()
        )
    };
    assert!(check_with_manifest(&roots(64), Some(&m)).is_ok());
    assert_eq!(
        check_with_manifest(&roots(65), Some(&m)).unwrap_err().code,
        "GC-001"
    );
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
    fn run(body: &str, pages: u8, injection: Option<&str>) -> Output {
        let source = format!("import std.io import std.gc fn main(){{{body}}}");
        let (_, mut asm) = assembly_with_manifest(&source, Some(&manifest(pages)))
            .unwrap_or_else(|e| panic!("{source}: {e:?}"));
        // Test-only instrumentation of generated assembly, never a source or CLI
        // escape hatch. Insert after seccomp, before checked main entry.
        if let Some(code) = injection {
            assert_eq!(asm.matches("  call .Lfn0\n").count(), 1);
            asm = asm.replace("  call .Lfn0\n", &format!("{code}\n  call .Lfn0\n"));
        }
        let dir = std::env::temp_dir().join(format!(
            "xeo-gc-native-{}-{}",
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
        let _g = Guard(dir.clone());
        fs::write(dir.join("a.s"), asm).unwrap();
        let o = Command::new("as")
            .args(["--64", "-o", "a.o", "a.s"])
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(o.status.success(), "{:?}", o);
        let o = Command::new("ld")
            .args(["-static", "-nostdlib", "-o", "a", "a.o"])
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(o.status.success(), "{:?}", o);
        Command::new(dir.join("a")).output().unwrap()
    }
    fn good(body: &str, expected: &str) {
        let o = run(body, 1, None);
        assert!(o.status.success(), "{o:?}");
        assert_eq!(String::from_utf8(o.stdout).unwrap(), expected)
    }
    #[test]
    fn graph_survives_edges_aliases_and_cycles() {
        good("var a=gc.node(UInt64(42)) if true{let b=gc.node(UInt64(68)) gc.setLeft(a,b) gc.setRight(b,a)} gc.collect() let alias=a a=gc.node(UInt64(99)) gc.collect() let child=gc.left(alias) let back=gc.right(child) io.println(gc.value(child)) io.println(gc.value(back)) io.println(gc.value(a))","68\n42\n99\n");
        good("let a=gc.node(UInt64(1)) if true{let b=gc.node(UInt64(2)) gc.setRight(a,b) gc.setLeft(b,a)} gc.collect() io.println(gc.hasLeft(a)) io.println(gc.hasRight(a)) gc.clearRight(a) gc.collect() io.println(gc.hasRight(a))","false\ntrue\nfalse\n");
        good("let a=gc.node(UInt64(1)) if true{let b=gc.node(UInt64(2)) gc.setLeft(a,b) return;} io.println(gc.value(a))","");
        good("let a=gc.node(UInt64(1)) if true{return;}else{return;}", "");
    }
    #[test]
    fn unreachable_cycles_reclaimed_on_pressure_and_scope() {
        good("var n:UInt64=0 while n<1000{let a=gc.node(n) let b=gc.node(n) gc.setLeft(a,b) gc.setRight(b,a) n+=1} gc.collect() let end=gc.node(n) io.println(gc.value(end))","1000\n");
        good("var a=gc.node(UInt64(0)) var n:UInt64=1 while n<1000{a=gc.node(n) n+=1} io.println(gc.value(a))","999\n");
        good("var a=gc.node(UInt64(0)) var n:UInt64=1 while n<64{let child=gc.node(n) gc.setLeft(child,a) a=child n+=1} gc.collect() io.println(gc.value(a))","63\n");
        let o=run("var a=gc.node(UInt64(0)) var n:UInt64=1 while n<65{let child=gc.node(n) gc.setLeft(child,a) a=child n+=1}",1,None);
        assert_eq!(o.status.code(), Some(100));
        let o = run("let a=gc.node(UInt64(1)) let b=gc.left(a)", 1, None);
        assert_eq!(o.status.code(), Some(99));
        let o=run("var a=gc.node(UInt64(0)) var n:UInt64=1 while n<1024{let child=gc.node(n) gc.setLeft(child,a) a=child n+=1} gc.collect() io.println(gc.value(a))",16,None);
        assert!(o.status.success());
        assert_eq!(o.stdout, b"1023\n");
    }
    #[test]
    fn corrupted_handle_and_retired_generation_fail_closed() {
        for word in [0u64, 2048, 2049, 4097, 3073, u64::MAX] {
            let o=run("gc.collect()",1,Some(&format!("mov rax,{word}\nmov QWORD PTR [rip+.Lgc_roots],rax\n mov edi,0\ncall .Lgc_root_handle")));
            assert_eq!(o.status.code(), Some(99), "word {word}");
        }
        // Actual allocate/sweep/reallocate: generation1 handle must not resolve
        // to generation2 node. Also reject stale reachable edge during tracing.
        let setup="xor edi,edi\nmov esi,7\ncall .Lgc_create\nxor edi,edi\ncall .Lgc_clear\ncall .Lgc_collect\nxor edi,edi\nmov esi,8\ncall .Lgc_create";
        let stale = run(
            "gc.collect()",
            1,
            Some(&format!("{setup}\nmov edi,2049\ncall .Lgc_lookup")),
        );
        assert_eq!(stale.status.code(), Some(99));
        let edge=run("gc.collect()",1,Some(&format!("{setup}\nmov rax,QWORD PTR [rip+.Lgc_base]\nmov QWORD PTR [rax+32],2049\ncall .Lgc_collect")));
        assert_eq!(edge.status.code(), Some(99));
        let o=run("let a=gc.node(UInt64(9)) io.println(gc.value(a))",1,Some("mov rax,QWORD PTR [rip+.Lgc_base]\nmov rdx,0x1fffffffffffff\nmov QWORD PTR [rax],rdx"));
        assert!(o.status.success());
        assert_eq!(o.stdout, b"9\n");
        let o=run("var a=gc.node(UInt64(0)) var n:UInt64=1 while n<64{let child=gc.node(n) gc.setLeft(child,a) a=child n+=1}",1,Some("mov rax,QWORD PTR [rip+.Lgc_base]\nmov rdx,0x1fffffffffffff\nmov QWORD PTR [rax],rdx"));
        assert_eq!(o.status.code(), Some(100));
        for nr in [9, 10, 11, 12, 135] {
            let o = run(
                "gc.collect()",
                1,
                Some(&format!("mov eax,{nr}\nxor edi,edi\nsyscall")),
            );
            assert_eq!(o.status.signal(), Some(31), "syscall {nr}: {o:?}");
        }
    }
}
