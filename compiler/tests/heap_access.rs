use xeo_compiler::{assembly_with_manifest, check_with_manifest, manifest::Manifest};
fn manifest(pages: u8) -> Manifest {
    Manifest::parse(&format!(
        "[security]\ndefault=\"deny\"\n[console]\nstdout=true\n[memory.heap]\npages={pages}"
    ))
    .unwrap()
}
#[test]
fn exact_lexical_owner_and_rhs_rules() {
    let m = manifest(1);
    let source="import std.heap fn f(b:HeapBox<UInt8>)->UInt8{return heap.peek(b)} fn main(){var h=heap.box(UInt8(1)) let n:UInt8=heap.peek(h) heap.replace(h,2) let z=f(h)}";
    let (ir, asm) = assembly_with_manifest(source, Some(&m)).unwrap();
    assert!(ir.heap_access && ir.heap_transfer);
    assert_eq!(ir.heap_pages, Some(1));
    assert!(asm.contains(".Lheap_peek:") && asm.contains(".Lheap_replace:"));
    let (ir, asm) = assembly_with_manifest(
        "import std.heap fn main(){let h=heap.box(1) let n=heap.unbox(h)}",
        Some(&m),
    )
    .unwrap();
    assert!(!ir.heap_access);
    assert!(!asm.contains(".Lheap_peek:") && !asm.contains(".Lheap_replace:"));
    assert!(check_with_manifest(source, None).is_err());
    for body in [
        "fn main(){let x=UInt8(1) let n=heap.peek(x)}",
        "fn main(){let n=heap.peek(heap.box(UInt8(1)))}",
        "fn main(){var h=heap.box(UInt8(1)) let n=heap.peek(&h)}",
        "fn main(){let h=heap.box(UInt8(1)) heap.replace(h,2)}",
        "fn mutate(h:HeapBox<UInt8>){heap.replace(h,2)} fn main(){mutate(heap.box(UInt8(1)))}",
        "fn main(){var h=heap.box(UInt8(1)) heap.replace(h,UInt16(2))}",
        "type A=distinct UInt8 type B=distinct UInt8 fn main(){var h=heap.box(A(1)) heap.replace(h,B(2))}",
        "type A=distinct UInt8 fn main(){var h=heap.box(A(1)) heap.replace(h,UInt8(2))}",
        "fn main(){var h=heap.box(UInt8(1)) heap.replace(h,256)}",
        "fn main(){var h=heap.box(UInt8(1)) heap.replace(h,heap.unbox(h))}",
        "fn consume(h:HeapBox<UInt8>)->UInt8{return heap.unbox(h)} fn main(){var h=heap.box(UInt8(1)) heap.replace(h,consume(h))}",
        "fn consume(h:HeapBox<Bool>)->Bool{return heap.unbox(h)} fn main(){var h=heap.box(true) heap.replace(h,false&&consume(h))}",
        "fn consume(h:HeapBox<Bool>)->Bool{return heap.unbox(h)} fn main(){var h=heap.box(true) heap.replace(h,true||consume(h))}",
        "fn main(){var h=heap.box(UInt8(1)) let x=heap.unbox(h) let y=heap.peek(h)}",
        "fn main(){var h=heap.box(UInt8(1)) let x=heap.unbox(h) heap.replace(h,2)}",
        "fn main(){var h=heap.box(UInt8(1)) let result=heap.replace(h,2)}",
        "fn main(){var h=heap.box(UInt8(1)) return heap.replace(h,2)}",
        "fn main(){var h=heap.box(UInt8(1)) let ref=&h}",
        "fn main(){var h=heap.box(UInt8(1)) heap.replace(heap.box(UInt8(1)),2)}",
        "fn main(){let a:[UInt8;2]=[1,2] var h=heap.box(a) heap.replace(h,[1])}",
        "fn main(){let a:[UInt8;2]=[1,2] var h=heap.box(a) heap.replace(h,[1,UInt16(2)])}",
        "fn main(){var h=heap.box(UInt8(1)) let x=heap.peek(h,h)}",
        "fn main(){var h=heap.box(UInt8(1)) heap.replace(h)}",
        "fn main(){var h=heap.box(UInt8(1)) heap.replace(h,2,3)}",
        "type Fault=distinct UInt8 fn main(){let h=heap.box(UInt8(1)) try{let x=heap.peek(h)}catch Fault{}}",
        "type Fault=distinct UInt8 fn f() throws Fault{throw Fault(1)} fn main(){var h=heap.box(UInt8(1)) heap.replace(h,2) try{f()}catch Fault{}}",
        "fn f<T>(x:T)->T{let h=heap.box(x) return heap.peek(h)} fn main(){let n=f::<UInt8>(UInt8(1))}",
        "fn main(){let b=heap.box(UInt8(1)) let n=heap.peek(b) gc.collect()}",
    ]{let s=format!("import std.heap {body}");assert!(check_with_manifest(&s,Some(&m)).is_err(),"unexpected acceptance: {s}");}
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
            // Test-only generated machine assembly insertion after seccomp,
            // never a source-level operation or CLI escape.
            let call = format!("  call .Lfn{}\n", ir.main);
            assert_eq!(asm.matches(&call).count(), 1);
            asm = asm.replace(&call, &format!("{probe}\n{call}"));
        }
        let dir = std::env::temp_dir().join(format!(
            "xeo-heap-access-{}-{}",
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
    fn full_capacity_replace_and_stable_snapshot_after_drop() {
        good("fn main(){var a=heap.box(UInt64(0)) let b=heap.box(UInt64(2)) let c=heap.box(UInt64(3)) let d=heap.box(UInt64(4)) var n:UInt64=0 while n<1000{heap.replace(a,heap.peek(a)+1) n+=1} let saved=heap.peek(a) heap.replace(a,heap.peek(a)) heap.replace(a,UInt64(18446744073709551615)) io.println(saved) io.println(heap.unbox(a)) io.println(heap.unbox(b)) io.println(heap.unbox(c)) io.println(heap.unbox(d))}",1,"1000\n18446744073709551615\n2\n3\n4\n");
        good("type A=distinct Int8 fn main(){var a=heap.box(A(-128)) let before=heap.peek(a) heap.replace(a,A(127)) let after=heap.peek(a) let released=heap.unbox(a) let same_slot=heap.box(A(0)) io.println(unwrap(before)) io.println(unwrap(after)) io.println(unwrap(released)) io.println(unwrap(heap.unbox(same_slot)))}",1,"-128\n127\n127\n0\n");
        good("fn f(x:HeapBox<UInt8>)->HeapBox<UInt8>{var b=x heap.replace(b,heap.peek(b)+1) return b} fn read(x:HeapBox<UInt8>)->UInt8{return heap.peek(x)} fn main(){let a=f(heap.box(UInt8(41))) io.println(heap.peek(a)) io.println(read(a)) var b=heap.box(UInt8(7)) let old=heap.unbox(b) b=heap.box(UInt8(8)) heap.replace(b,9) io.println(old) io.println(heap.peek(b))}",1,"42\n42\n7\n9\n");
        good("fn value(n:UInt8)->UInt8{io.println(n) return n} fn main(){var a=heap.box(UInt8(1)) heap.replace(a,value(heap.peek(a)+1)) io.println(heap.peek(a))}",1,"2\n2\n");
    }
    #[test]
    fn native_arrays_structs_exact_copy_through_64_words() {
        good("fn main(){let a:[UInt8;2]=[10,20] var h=heap.box(a) let before=heap.peek(h) heap.replace(h,[30,40]) let after=heap.peek(h) heap.replace(h,heap.peek(h)) let dropped=heap.unbox(h) io.println(before[UInt64(0)]) io.println(after[UInt64(1)]) io.println(dropped[UInt64(1)])}",1,"10\n40\n40\n");
        let first = (0..16)
            .map(|i| format!("Q(a:{},b:{},c:{},d:{})", i, i + 1, i + 2, i + 3))
            .collect::<Vec<_>>()
            .join(",");
        let second = (0..16)
            .map(|i| format!("Q(a:{},b:{},c:{},d:{})", i + 100, i + 101, i + 102, i + 103))
            .collect::<Vec<_>>()
            .join(",");
        let src=format!("struct Q{{a:UInt64 b:UInt64 c:UInt64 d:UInt64}} fn first()->[Q;16]{{return [{first}]}} fn second()->[Q;16]{{return [{second}]}} fn snap(b:HeapBox<[Q;16]>)->[Q;16]{{return heap.peek(b)}} fn main(){{var h=heap.box(first()) let old=heap.peek(h) heap.replace(h,second()) let new=heap.peek(h) heap.replace(h,heap.peek(h)) let result=snap(h) io.println(old[UInt64(15)].d) io.println(new[UInt64(0)].a) io.println(result[UInt64(15)].d)}}");
        good(&src, 1, "18\n100\n118\n");
    }
    #[test]
    fn native_access_validates_header_generation_size_and_clears_padding() {
        let src =
            "fn main(){var h=heap.box(UInt64(42)) heap.replace(h,43) io.println(heap.peek(h))}";
        let setup="sub rsp,16\nmov QWORD PTR [rsp],7\nmov rdi,rsp\nmov esi,1\ncall .Lheap_allocate\nmov r12,rax\nmov r13,QWORD PTR [rip+.Lheap_base]";
        for helper in [".Lheap_peek", ".Lheap_replace"] {
            for bad in [
                "mov rdi,0\nmov rsi,rsp\nmov edx,1",
                "mov rdi,128\nmov rsi,rsp\nmov edx,1",
                "mov rdi,133\nmov rsi,rsp\nmov edx,1",
                "mov rdi,257\nmov rsi,rsp\nmov edx,1",
                "mov rdi,r12\nxor esi,esi\nmov edx,1",
                "mov rdi,r12\nmov rsi,rsp\nxor edx,edx",
                "mov rdi,r12\nmov rsi,rsp\nmov edx,65",
                "mov rdi,r12\nmov rsi,rsp\nmov edx,2",
                "mov QWORD PTR [r13+8],0\nmov rdi,r12\nmov rsi,rsp\nmov edx,1",
                "mov QWORD PTR [r13+8],65\nmov rdi,r12\nmov rsi,rsp\nmov edx,1",
                "mov QWORD PTR [r13],0\nmov rdi,r12\nmov rsi,rsp\nmov edx,1",
            ] {
                let probe = format!("{setup}\n{bad}\ncall {helper}");
                let o = run(src, 1, Some(&probe));
                assert_eq!(o.status.code(), Some(97), "{helper} {bad}: {o:?}");
            }
            let stale=format!("{setup}\nmov rdi,r12\ncall .Lheap_release\nmov rdi,rsp\nmov esi,1\ncall .Lheap_allocate\nmov rdi,r12\nmov rsi,rsp\nmov edx,1\ncall {helper}");
            assert_eq!(run(src, 1, Some(&stale)).status.code(), Some(97));
        }
        // Fill every padding qword with test-only garbage; actual replace
        // clears all 63 while preserving the exact generation and word header.
        let pad=format!("{setup}\nlea rdi,[r13+24]\nmov rax,-1\nmov ecx,63\ncld\nrep stosq\nmov QWORD PTR [rsp],99\nmov rdi,r12\nmov rsi,rsp\nmov edx,1\ncall .Lheap_replace\ncmp QWORD PTR [r13],1\njne .Lheap_invalid\ncmp QWORD PTR [r13+8],1\njne .Lheap_invalid\ncmp QWORD PTR [r13+16],99\njne .Lheap_invalid\nlea rbx,[r13+24]\nmov ecx,63\n.Lprobe_padding:\ncmp QWORD PTR [rbx],0\njne .Lheap_invalid\nadd rbx,8\nloop .Lprobe_padding\nmov rdi,r12\nlea rsi,[rsp+8]\nmov edx,1\ncall .Lheap_peek\ncmp QWORD PTR [rsp+8],99\njne .Lheap_invalid\ncmp QWORD PTR [r13],1\njne .Lheap_invalid\ncmp QWORD PTR [r13+8],1\njne .Lheap_invalid\ncmp QWORD PTR [r13+16],99\njne .Lheap_invalid\nmov rdi,r12\ncall .Lheap_release\nadd rsp,16");
        let o = run(src, 1, Some(&pad));
        assert!(o.status.success(), "{o:?}");
        assert_eq!(o.stdout, b"43\n");
        for nr in [9, 10, 11, 12, 135] {
            let o = run(src, 1, Some(&format!("mov eax,{nr}\nxor edi,edi\nsyscall")));
            assert_eq!(o.status.signal(), Some(31));
        }
    }
}
