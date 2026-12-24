use xeo_compiler::{assembly_with_manifest, check_with_manifest, manifest::Manifest};
fn manifest(pages: u8) -> Manifest {
    Manifest::parse(&format!(
        "[security]\ndefault=\"deny\"\n[console]\nstdout=true\n[memory.heap]\npages={pages}"
    ))
    .unwrap()
}
#[test]
fn exact_affine_signatures_and_fail_closed_absent_allocation() {
    let m = manifest(1);
    let s="import std.heap fn f(b:HeapBox<UInt8>)->HeapBox<UInt8>{return b} fn main(){let a=f(heap.box(UInt8(1))) let x=heap.unbox(a)}";
    let (ir, asm) = assembly_with_manifest(s, Some(&m)).unwrap();
    assert!(ir.heap_transfer);
    assert_eq!(ir.heap_pages, Some(1));
    assert_eq!(ir.functions[0].heap_slots, vec![0]);
    assert!(asm.contains("mov QWORD PTR [rbp - 8], 0\n  mov QWORD PTR [rbp - 8], rdi"));
    assert!(asm.contains("call .Lheap_release"));
    let no = "import std.heap fn ignore(b:HeapBox<UInt8>){} fn main(){}";
    assert_eq!(
        check_with_manifest(no, Some(&m)).unwrap_err().code,
        "HEAP-001"
    );
    let no = "import std.heap fn pass(b:HeapBox<UInt8>)->HeapBox<UInt8>{return b} fn main(){}";
    assert_eq!(
        check_with_manifest(no, Some(&m)).unwrap_err().code,
        "HEAP-001"
    );
    let p = check_with_manifest("import std.heap fn main(){let x=heap.box(1)}", Some(&m)).unwrap();
    assert!(!p.heap_transfer);
    assert!(check_with_manifest(s, None).is_err());
    for body in [
      "fn take_it(b:HeapBox<UInt8>){} fn main(){let b=heap.box(UInt8(1)) take_it(b) take_it(b)}",
      "fn take_two(a:HeapBox<UInt8>,b:HeapBox<UInt8>){} fn main(){let b=heap.box(UInt8(1)) take_two(b,b)}",
      "fn pass(b:HeapBox<UInt8>)->HeapBox<UInt8>{return b} fn take_two(a:HeapBox<UInt8>,b:HeapBox<UInt8>){} fn main(){let b=heap.box(UInt8(1)) take_two(pass(b),b)}",
      "fn take_it(b:HeapBox<UInt8>){} fn main(){let b=heap.box(UInt16(1)) take_it(b)}",
      "type A=distinct UInt8 type B=distinct UInt8 fn take_it(b:HeapBox<A>){} fn main(){take_it(heap.box(B(1)))}",
      "fn take_it(b:HeapBox<UInt8>){} fn main(){let b=heap.box(UInt8(1)) if true{take_it(b)} take_it(b)}",
      "fn take_it(b:HeapBox<UInt8>){} fn main(){let b=heap.box(UInt8(1)) while true{take_it(b)}}",
      "fn take_it(b:&HeapBox<UInt8>){} fn main(){let b=heap.box(UInt8(1)) take_it(&b)}",
      "fn take_it(b:&mut HeapBox<UInt8>){} fn main(){var b=heap.box(UInt8(1)) take_it(&mut b)}",
      "fn bad(b:HeapBox<UInt8>)->UInt8{return b} fn main(){let b=heap.box(UInt8(1))}",
      "fn make()->HeapBox<UInt8>{return heap.box(UInt8(1))} fn main(){make()}",
      "fn bad(b:HeapBox<UInt8>){b=b} fn main(){bad(heap.box(UInt8(1)))}",
      "fn make()->HeapBox<UInt8>{return heap.box(UInt8(1))} fn main(){let b=make() let r=&b}",
      "struct Bad{x:HeapBox<UInt8>} fn main(){let b=heap.box(UInt8(1))}",
      "fn make()->HeapBox<UInt8>{return heap.box(UInt8(1))} fn main(){let a:Optional<HeapBox<UInt8>>=Optional<HeapBox<UInt8>>.Some(value:make())}",
      "fn make()->HeapBox<UInt8>{return heap.box(UInt8(1))} fn main(){let a:[HeapBox<UInt8>;1]=[make()]}",
      "fn make<T>(x:T)->HeapBox<T>{return heap.box(x)} fn main(){let a=make::<UInt8>(UInt8(1))}",
      "fn pass<T>(b:T)->T{return b} fn main(){let a=pass::<HeapBox<UInt8>>(heap.box(UInt8(1)))}",
      "type Fault=distinct UInt8 fn consume(b:HeapBox<UInt8>) throws Fault{throw Fault(1)} fn main(){try{consume(heap.box(UInt8(1)))}catch Fault{}}",
      "fn make()->HeapBox<UInt8>{return heap.box(UInt8(1))} fn main(){try{let a=make()}finally{}}",
      "fn make()->HeapBox<UInt8>{return heap.box(UInt8(1))} fn main(){let a=make() gc.collect()}",
      "fn bad(a:HeapBox<UInt8>,b:Int,c:Int,d:Int,e:Int,f:Int,g:Int){} fn main(){let b=heap.box(UInt8(1))}",
      "struct P{x:UInt8} fn bad(a:HeapBox<UInt8>,b:Int,c:Int,d:Int,e:Int,f:Int)->P{return P(x:heap.unbox(a))} fn main(){let b=heap.box(UInt8(1))}",
    ]{let source=format!("import std.heap {body}");assert!(check_with_manifest(&source,Some(&m)).is_err(),"unexpected acceptance: {source}");}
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
    fn run(body: &str, pages: u8, probe: Option<&str>) -> Output {
        let source = format!("import std.io import std.heap {body}");
        let (ir, mut asm) = assembly_with_manifest(&source, Some(&manifest(pages)))
            .unwrap_or_else(|e| panic!("{source}: {e:?}"));
        if let Some(probe) = probe {
            // Test-only mutation after seccomp and before main, never a source escape.
            let call = format!("  call .Lfn{}\n", ir.main);
            // Other functions may call main only if compiler bug; entry exact one.
            assert_eq!(asm.matches(&call).count(), 1);
            asm = asm.replace(&call, &format!("{probe}\n{call}"));
        }
        let dir = std::env::temp_dir().join(format!(
            "xeo-heap-transfer-{}-{}",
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
        for (cmd, args) in [
            ("as", vec!["--64", "-o", "main.o", "main.s"]),
            ("ld", vec!["-static", "-nostdlib", "-o", "main", "main.o"]),
        ] {
            let o = Command::new(cmd)
                .args(args)
                .current_dir(&dir)
                .output()
                .unwrap();
            assert!(o.status.success(), "{o:?}");
        }
        Command::new(dir.join("main")).output().unwrap()
    }
    fn good(source: &str, pages: u8, expected: &str) {
        let o = run(source, pages, None);
        assert!(o.status.success(), "{o:?}");
        assert_eq!(o.stdout, expected.as_bytes());
    }
    #[test]
    fn ignored_parameters_returned_bindings_and_recursive_transfers_reclaim() {
        good("fn make(x:UInt64)->HeapBox<UInt64>{return heap.box(x)} fn ignore(b:HeapBox<UInt64>){} fn pass(b:HeapBox<UInt64>)->HeapBox<UInt64>{let a=heap.box(UInt64(1)) let c=heap.box(UInt64(2)) let d=heap.box(UInt64(3)) return b} fn main(){var n:UInt64=0 while n<1000{ignore(pass(make(n))) let ignored=pass(make(n)) n+=1} var b=pass(make(UInt64(42))) b=b b=pass(b) io.println(heap.unbox(b)) io.println(heap.unbox(pass(make(n))))}",1,"42\n1000\n");
        good("fn recursive(b:HeapBox<UInt64>,n:UInt64)->HeapBox<UInt64>{if n==0{return b}else{let extra=heap.box(n) return recursive(b,n-1)}} fn main(){var i:UInt64=0 while i<1000{let b=recursive(heap.box(i),UInt64(3)) io.println(heap.unbox(b)) i+=1000} let b=recursive(heap.box(UInt64(68)),UInt64(3)) io.println(heap.unbox(b))}",1,"0\n68\n");
        let o=run("fn recursive(b:HeapBox<UInt64>,n:UInt64)->HeapBox<UInt64>{if n==0{return b}else{let extra=heap.box(n) return recursive(b,n-1)}} fn main(){let b=recursive(heap.box(UInt64(42)),UInt64(4))}",1,None);
        assert_eq!(o.status.code(), Some(98));
        good("enum E{A B} fn select(b:HeapBox<UInt64>,e:E)->HeapBox<UInt64>{match e{A=>{return b} B=>{return b}}} fn main(){let a=select(heap.box(UInt64(3)),E.A()) io.println(heap.unbox(a)) let b=select(heap.box(UInt64(4)),E.B()) io.println(heap.unbox(b))}",1,"3\n4\n");
    }
    #[test]
    fn exact_aggregate_and_six_register_native_abi() {
        good("struct P{x:UInt64 y:Int16} fn make(x:UInt64)->HeapBox<P>{return heap.box(P(x:x,y:Int16(-9)))} fn pass(b:HeapBox<P>)->HeapBox<P>{let other=heap.box(true) return b} fn unpack(a:UInt64,b:HeapBox<P>,c:UInt64,d:UInt64,e:UInt64)->P{let other=heap.box(a+c+d+e) return heap.unbox(b)} fn six(a:UInt64,b:UInt64,c:HeapBox<UInt64>,d:UInt64,e:HeapBox<UInt64>,f:UInt64)->UInt64{return a+b+heap.unbox(c)+d+heap.unbox(e)+f} fn main(){let p=unpack(UInt64(1),pass(make(UInt64(42))),UInt64(2),UInt64(3),UInt64(4)) io.println(p.x) io.println(p.y) io.println(six(UInt64(1),UInt64(2),heap.box(UInt64(3)),UInt64(4),heap.box(UInt64(5)),UInt64(6)))}",1,"42\n-9\n21\n");
        good("fn make(a:[UInt64;2])->HeapBox<[UInt64;2]>{return heap.box(a)} fn unpack(b:HeapBox<[UInt64;2]>)->[UInt64;2]{return heap.unbox(b)} fn main(){let a:[UInt64;2]=[42,68] let b=make(a) let c=unpack(b) io.println(c[UInt64(0)]) io.println(c[UInt64(1)])}",1,"42\n68\n");
        good("type A=distinct UInt8 fn make(n:A)->HeapBox<A>{return heap.box(n)} fn consume(b:HeapBox<A>)->A{return heap.unbox(b)} fn main(){io.println(unwrap(consume(make(A(255)))))}",1,"255\n");
        good("fn one(b:HeapBox<UInt64>)->UInt64{return heap.unbox(b)} fn both(a:UInt64,b:HeapBox<UInt64>)->UInt64{return a+heap.unbox(b)} fn main(){let value=both(one(heap.box(UInt64(7))),heap.box(UInt64(11))) io.println(value)}",1,"18\n");
    }
    #[test]
    fn native_invalid_and_stale_parameter_handles_and_oom() {
        let src = "fn ignore(b:HeapBox<UInt64>){} fn main(){ignore(heap.box(UInt64(42)))}";
        for h in [1u64, 129, 130, 128, u64::MAX] {
            let o = run(src, 1, Some(&format!("mov rdi,{h}\ncall .Lfn0")));
            assert_eq!(o.status.code(), Some(97), "invalid {h}: {o:?}");
        }
        // Zero is the compiler-owned empty-slot sentinel and a direct fake
        // zero unused param is outside the source contract. Probe a nonzero
        // handle genuinely allocated, dropped, reused at another generation.
        let setup="sub rsp,16\nmov QWORD PTR [rsp],7\nmov rdi,rsp\nmov esi,1\ncall .Lheap_allocate\nmov r12,rax\nmov rdi,rax\ncall .Lfn0\nmov rdi,rsp\nmov esi,1\ncall .Lheap_allocate\nmov rdi,r12\ncall .Lfn0";
        let o = run(src, 1, Some(setup));
        assert_eq!(o.status.code(), Some(97));
        let o=run("fn make()->HeapBox<UInt64>{return heap.box(UInt64(9))} fn main(){var a=make() let b=make() let c=make() let d=make() a=make()}",1,None);
        assert_eq!(o.status.code(), Some(98));
        for nr in [9, 10, 11, 12, 135] {
            let o = run(src, 1, Some(&format!("mov eax,{nr}\nxor edi,edi\nsyscall")));
            assert_eq!(o.status.signal(), Some(31));
        }
    }
}
