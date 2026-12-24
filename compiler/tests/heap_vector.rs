use xeo_compiler::{assembly_with_manifest, check_with_manifest, manifest::Manifest};
fn manifest(pages: u8) -> Manifest {
    Manifest::parse(&format!(
        "[security]\ndefault=\"deny\"\n[console]\nstdout=true\n[memory.heap]\npages={pages}"
    ))
    .unwrap()
}
#[test]
fn exact_contextual_affine_vector_and_unsupported_forms() {
    let m = manifest(1);
    let s="import std.heap fn main(){var v:HeapVec<UInt8>=heap.vec(8) heap.push(v,42) heap.set(v,0,43) let saved:UInt8=heap.at(v,0) let n:UInt64=heap.len(v) let c:UInt64=heap.capacity(v) let popped:UInt8=heap.pop(v)}";
    let (p, a) = assembly_with_manifest(s, Some(&m)).unwrap();
    assert!(p.heap_vec);
    assert!(!p.heap_access && !p.heap_transfer);
    assert_eq!(p.heap_pages, Some(1));
    assert_eq!(p.functions[0].heap_slots, vec![0]);
    assert!(a.contains(".Lheap_vec_validate:"));
    let (p, a) = assembly_with_manifest(
        "import std.heap fn main(){let b=heap.box(UInt8(1))}",
        Some(&m),
    )
    .unwrap();
    assert!(!p.heap_vec);
    assert!(!a.contains(".Lheap_vec_validate:"));
    assert!(check_with_manifest(s, None).is_err());
    assert!(check_with_manifest(&s.replace("import std.heap ", ""), Some(&m)).is_err());
    for cap in [
        "0",
        "62",
        "01",
        "1+1",
        "(1)",
        "-1",
        "UInt64(1)",
        "1,",
        "18446744073709551615",
    ] {
        let s = format!("import std.heap fn main(){{var v:HeapVec<UInt8>=heap.vec({cap})}}");
        assert!(check_with_manifest(&s, Some(&m)).is_err(), "{s}");
    }
    for body in [
      "fn main(){var v=heap.vec(1)}",
      "fn main(){var v:HeapVec<String>=heap.vec(1)}",
      "type S=distinct String fn main(){var v:HeapVec<S>=heap.vec(1)}",
      "struct Q{a:UInt8} fn main(){var v:HeapVec<Q>=heap.vec(1)}",
      "fn main(){var v:HeapVec<HeapVec<UInt8>>=heap.vec(1)}",
      "fn main(){var v:HeapVec<HeapBox<UInt8>>=heap.vec(1)}",
      "fn main(){var v:HeapVec<Optional<UInt8>>=heap.vec(1)}",
      "fn main(){var v:HeapVec<UInt8>=heap.vec(1) heap.push(v,UInt16(1))}",
      "fn main(){var v:HeapVec<UInt8>=heap.vec(1) heap.push(v,256)}",
      "fn main(){var v:HeapVec<UInt8>=heap.vec(1) let x=heap.at(v,UInt8(0))}",
      "fn main(){var v:HeapVec<UInt8>=heap.vec(1) heap.set(v,0,UInt16(1))}",
      "type A=distinct UInt8 type B=distinct UInt8 fn main(){var v:HeapVec<A>=heap.vec(1) heap.push(v,B(1))}",
      "type A=distinct UInt8 fn main(){var v:HeapVec<A>=heap.vec(1) heap.push(v,UInt8(1))}",
      "fn main(){let v:HeapVec<UInt8>=heap.vec(1) heap.push(v,1)}",
      "fn main(){let v:HeapVec<UInt8>=heap.vec(1) heap.set(v,0,1)}",
      "fn main(){let v:HeapVec<UInt8>=heap.vec(1) let x=heap.pop(v)}",
      "fn main(){var v:HeapVec<UInt8>=heap.vec(1) var b=v let x=heap.len(v)}",
      "fn main(){var v:HeapVec<UInt8>=heap.vec(1) var b=v var c=v}",
      "fn main(){var v:HeapVec<UInt8>=heap.vec(1) let r=&v}",
      "fn main(){var v:HeapVec<UInt8>=heap.vec(1) let r=&mut v}",
      "fn main(){var v:HeapVec<UInt8>=heap.vec(1) let b=heap.box(v)}",
      "fn main(){var v:HeapVec<UInt8>=heap.vec(1) let b=heap.unbox(v)}",
      "fn main(){var v:HeapVec<UInt8>=heap.vec(1) let b=heap.peek(v)}",
      "fn main(){var v:HeapVec<UInt8>=heap.vec(1) heap.replace(v,1)}",
      "fn main(){var v:HeapVec<UInt8>=heap.vec(1) let b=Optional<HeapVec<UInt8>>.Some(value:v)}",
      "struct Bad{v:HeapVec<UInt8>} fn main(){}",
      "fn f(v:HeapVec<UInt8>){} fn main(){var v:HeapVec<UInt8>=heap.vec(1) f(v)}",
      "fn f(v:&HeapVec<UInt8>){} fn main(){var v:HeapVec<UInt8>=heap.vec(1) f(&v)}",
      "fn f()->HeapVec<UInt8>{var v:HeapVec<UInt8>=heap.vec(1) return v} fn main(){}",
      "fn f<T>(n:T)->T{let v:HeapVec<UInt8>=heap.vec(1) return n} fn main(){let x=f::<UInt8>(UInt8(1))}",
      "fn f<T>(n:T)->T{return n} fn main(){var v:HeapVec<UInt8>=heap.vec(1) let x=f::<HeapVec<UInt8>>(v)}",
      "type Fault=distinct UInt8 fn main(){var v:HeapVec<UInt8>=heap.vec(1) try{}catch Fault{}}",
      "fn main(){var v:HeapVec<UInt8>=heap.vec(1) gc.collect()}",
      "fn main(){var v:HeapVec<UInt8>=heap.vec(1) let x=heap.push(v,1)}",
      "fn main(){var v:HeapVec<UInt8>=heap.vec(1) return heap.push(v,1)}",
      "fn main(){var v:HeapVec<UInt8>=heap.vec(1) return heap.set(v,0,1)}",
      "fn main(){let b=heap.box(UInt8(1)) let n=heap.len(b)}",
      "fn main(){var v:HeapVec<UInt8>=heap.vec(1) let n=heap.capacity(v,1)}",
      "fn main(){var v:HeapVec<UInt8>=heap.vec(1) heap.push(v)}",
      "fn f(b:HeapBox<UInt8>){} fn main(){var v:HeapVec<UInt8>=heap.vec(1)}",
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
            let call = format!("  call .Lfn{}\n", ir.main);
            assert_eq!(asm.matches(&call).count(), 1);
            asm = asm.replace(&call, &format!("{probe}\n{call}"));
        }
        let dir = std::env::temp_dir().join(format!(
            "xeo-heap-vector-{}-{}",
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
    fn good(body: &str, pages: u8, expected: &str) {
        let o = run(body, pages, None);
        assert!(o.status.success(), "{o:?}");
        assert_eq!(o.stdout, expected.as_bytes());
    }
    #[test]
    fn native_vector_exact_type_and_left_to_right_nested_pop() {
        let types = [
            ("Int8", "-128", "127"),
            ("UInt8", "0", "255"),
            ("Int16", "-32768", "32767"),
            ("UInt16", "0", "65535"),
            ("Int32", "-2147483648", "2147483647"),
            ("UInt32", "0", "4294967295"),
            ("Int64", "-9223372036854775808", "9223372036854775807"),
            ("UInt64", "0", "18446744073709551615"),
        ];
        let mut src = String::from("fn main(){");
        let mut expected = String::new();
        for (i, (ty, min, max)) in types.iter().enumerate() {
            src.push_str(&format!("if true{{var v{i}:HeapVec<{ty}>=heap.vec(2) heap.push(v{i},{ty}({min})) heap.push(v{i},{ty}({max})) let old{i}:{ty}=heap.at(v{i},0) let high{i}:{ty}=heap.pop(v{i}) heap.set(v{i},0,{ty}({max})) io.println(old{i}) io.println(high{i}) io.println(heap.at(v{i},0))}} "));
            expected.push_str(&format!("{min}\n{max}\n{max}\n"));
        }
        src.push_str("var yes:HeapVec<Bool>=heap.vec(2) heap.push(yes,true) heap.push(yes,false) io.println(heap.pop(yes)) io.println(heap.at(yes,0))}");
        expected.push_str("false\ntrue\n");
        good(&src, 1, &expected);
        good("type Flag=distinct Bool type Count=distinct UInt8 fn main(){var f:HeapVec<Flag>=heap.vec(2) heap.push(f,Flag(false)) heap.set(f,0,Flag(true)) io.println(unwrap(heap.pop(f))) var v:HeapVec<Count>=heap.vec(2) heap.push(v,Count(255)) let n:Count=heap.at(v,0) io.println(unwrap(n))}",1,"true\n255\n");
        good("fn idx()->UInt64{io.println(\"index\") return 0} fn value()->UInt64{io.println(\"value\") return 43} fn main(){var v:HeapVec<UInt64>=heap.vec(4) heap.push(v,42) heap.push(v,0) let first=heap.at(v,heap.pop(v)) heap.push(v,heap.pop(v)) heap.set(v,idx(),value()) io.println(first) io.println(heap.len(v)) io.println(heap.at(v,0))}",1,"index\nvalue\n42\n1\n43\n");
        good("fn main(){var a:HeapVec<UInt8>=heap.vec(1) heap.push(a,42) var b=a let saved=heap.at(b,0) b=b heap.set(b,0,43) let c=b io.println(heap.len(c)) io.println(saved) io.println(heap.at(c,0)) a=heap.vec(2) heap.push(a,68) io.println(heap.capacity(a)) io.println(heap.pop(a))}",1,"1\n42\n43\n2\n68\n");
    }
    #[test]
    fn capacity_bounds_full_width_and_deterministic_reclamation() {
        let mut body=String::from("fn main(){var v:HeapVec<UInt64>=heap.vec(61) var n:UInt64=0 while n<61{heap.push(v,n) n+=1} io.println(heap.len(v)) while heap.len(v)>0{io.println(heap.pop(v))} io.println(heap.len(v))}");
        let mut expected = "61\n".to_string();
        for i in (0..61).rev() {
            expected.push_str(&format!("{i}\n"));
        }
        expected.push_str("0\n");
        good(&body, 1, &expected);
        for (suffix, status) in [
            ("heap.push(v,1) heap.push(v,2)", 101),
            ("let n=heap.pop(v)", 101),
            (
                "heap.push(v,1) let n=heap.at(v,UInt64(18446744073709551615))",
                101,
            ),
            (
                "heap.push(v,1) heap.set(v,UInt64(18446744073709551615),2)",
                101,
            ),
            ("heap.push(v,1) let n=heap.at(v,1)", 101),
            ("heap.set(v,0,1)", 101),
            ("heap.push(v,0) heap.set(v,heap.len(v)-1,heap.pop(v))", 101),
        ] {
            let s = format!("fn main(){{var v:HeapVec<UInt64>=heap.vec(1) {suffix}}}");
            assert_eq!(run(&s, 1, None).status.code(), Some(status), "{s}");
        }
        for pages in [1u8, 2, 4, 8, 16] {
            let count = usize::from(pages) * 4;
            body = "fn main(){".into();
            for i in 0..count {
                body.push_str(&format!(
                    "var v{i}:HeapVec<UInt64>=heap.vec(1) heap.push(v{i},UInt64({i})) "
                ));
            }
            let full = body.clone() + "var extra:HeapVec<UInt64>=heap.vec(1)}";
            assert_eq!(run(&full, pages, None).status.code(), Some(98));
            for i in (0..count).rev() {
                body.push_str(&format!("io.println(heap.pop(v{i})) "));
            }
            body.push('}');
            let expected = (0..count)
                .rev()
                .map(|i| format!("{i}\n"))
                .collect::<String>();
            good(&body, pages, &expected);
        }
        good("fn main(){var n:UInt64=0 while n<1000{var v:HeapVec<UInt64>=heap.vec(61) heap.push(v,n) let saved=heap.pop(v) let h=heap.box(saved) let q=heap.unbox(h) n+=1} io.println(n) var a:HeapVec<UInt8>=heap.vec(1) heap.push(a,42) a=heap.vec(2) io.println(heap.capacity(a)) io.println(heap.len(a))}",1,"1000\n2\n0\n");
        // Three ordinary boxes and one vector fill all four blocks; vector
        // mutation itself never allocates.
        good("fn main(){let a=heap.box(UInt64(1)) let b=heap.box(UInt64(2)) let c=heap.box(UInt64(3)) var v:HeapVec<UInt8>=heap.vec(61) heap.push(v,42) heap.set(v,0,68) io.println(heap.pop(v)) io.println(heap.unbox(a)+heap.unbox(b)+heap.unbox(c))}",1,"68\n6\n");
    }
    #[test]
    fn native_forged_layout_canonical_values_stale_and_zeroed_pop() {
        let src =
            "fn main(){var v:HeapVec<UInt8>=heap.vec(2) heap.push(v,42) io.println(heap.at(v,0))}";
        let setup="sub rsp,48\nmov rax,0x58454f5645430008\nmov QWORD PTR [rsp],rax\nmov QWORD PTR [rsp+8],1\nmov QWORD PTR [rsp+16],2\nmov QWORD PTR [rsp+24],42\nmov QWORD PTR [rsp+32],0\nmov rdi,rsp\nmov esi,5\ncall .Lheap_allocate\nmov r12,rax\nmov r13,QWORD PTR [rip+.Lheap_base]";
        for bad in [
            "xor edi,edi\nmov ecx,8",
            "mov edi,128\nmov ecx,8",
            "mov edi,133\nmov ecx,8",
            "mov edi,257\nmov ecx,8",
            "mov rdi,r12\nmov ecx,9",
            "mov rdi,r12\nmov ecx,16",
            "mov rdi,r12\nmov ecx,264",
            "mov QWORD PTR [r13],0\nmov rdi,r12\nmov ecx,8",
            "mov QWORD PTR [r13+8],4\nmov rdi,r12\nmov ecx,8",
            "mov QWORD PTR [r13+8],0\nmov rdi,r12\nmov ecx,8",
            "mov QWORD PTR [r13+16],0\nmov rdi,r12\nmov ecx,8",
            "mov QWORD PTR [r13+24],3\nmov rdi,r12\nmov ecx,8",
            "mov QWORD PTR [r13+32],0\nmov rdi,r12\nmov ecx,8",
            "mov QWORD PTR [r13+32],62\nmov rdi,r12\nmov ecx,8",
        ] {
            let probe = format!("{setup}\n{bad}\ncall .Lheap_vec_len");
            assert_eq!(run(src, 1, Some(&probe)).status.code(), Some(97), "{bad}");
        }
        for bad in [
            "mov rdi,r12\nmov esi,256\nmov ecx,8\ncall .Lheap_vec_push",
            "mov rdi,r12\nxor esi,esi\nmov edx,256\nmov ecx,8\ncall .Lheap_vec_set",
            "mov QWORD PTR [r13+40],256\nmov rdi,r12\nxor esi,esi\nmov ecx,8\ncall .Lheap_vec_at",
            "mov QWORD PTR [r13+40],256\nmov rdi,r12\nmov ecx,8\ncall .Lheap_vec_pop",
        ] {
            let probe = format!("{setup}\n{bad}");
            assert_eq!(run(src, 1, Some(&probe)).status.code(), Some(97), "{bad}");
        }
        for (descriptor, bad) in [(1, 2), (136, 255), (144, 65535), (160, 4294967295u64)] {
            let setup = setup.replace(
                "0x58454f5645430008",
                &format!("{:#x}", 0x58454f5645430000u64 | descriptor),
            );
            let probe = format!(
                "{setup}\nmov rdi,r12\nmov rsi,{bad}\nmov ecx,{descriptor}\ncall .Lheap_vec_push"
            );
            assert_eq!(
                run(src, 1, Some(&probe)).status.code(),
                Some(97),
                "{descriptor}"
            );
        }
        let stale=format!("{setup}\nmov rdi,r12\ncall .Lheap_release\nmov rdi,rsp\nmov esi,5\ncall .Lheap_allocate\nmov rdi,r12\nmov ecx,8\ncall .Lheap_vec_len");
        assert_eq!(run(src, 1, Some(&stale)).status.code(), Some(97));
        let verify=format!("{setup}\nmov rdi,r12\nmov ecx,8\ncall .Lheap_vec_pop\ncmp rax,42\njne .Lheap_invalid\ncmp QWORD PTR [r13+24],0\njne .Lheap_invalid\ncmp QWORD PTR [r13+40],0\njne .Lheap_invalid\ncmp QWORD PTR [r13+48],0\njne .Lheap_invalid\nmov rdi,r12\nmov esi,99\nmov ecx,8\ncall .Lheap_vec_push\nmov rdi,r12\nxor esi,esi\nmov edx,68\nmov ecx,8\ncall .Lheap_vec_set\ncmp QWORD PTR [r13],1\njne .Lheap_invalid\ncmp QWORD PTR [r13+8],5\njne .Lheap_invalid\ncmp QWORD PTR [r13+24],1\njne .Lheap_invalid\ncmp QWORD PTR [r13+32],2\njne .Lheap_invalid\ncmp QWORD PTR [r13+40],68\njne .Lheap_invalid\ncmp QWORD PTR [r13+48],0\njne .Lheap_invalid\nmov rdi,r12\ncall .Lheap_release\nadd rsp,48");
        let o = run(src, 1, Some(&verify));
        assert!(o.status.success(), "{o:?}");
        assert_eq!(o.stdout, b"42\n");
        for nr in [9, 10, 11, 12, 135] {
            let o = run(src, 1, Some(&format!("mov eax,{nr}\nxor edi,edi\nsyscall")));
            assert_eq!(o.status.signal(), Some(31));
        }
    }
}

#[test]
fn ordinary_and_vector_deep_expression_frames_preserve_existing_budget() {
    // Standard Rust test threads have a bounded stack. These admitted depths
    // must remain safe without increasing RUST_MIN_STACK or proof budgets.
    let m = manifest(1);
    let chain = std::iter::repeat("true")
        .take(65)
        .collect::<Vec<_>>()
        .join(" && ");
    let source = format!("fn main(){{let b={chain}}}");
    check_with_manifest(&source, None).unwrap();

    let above = std::iter::repeat("true")
        .take(66)
        .collect::<Vec<_>>()
        .join(" && ");
    let source = format!("fn main(){{let b={above}}}");
    assert_eq!(
        check_with_manifest(&source, None).unwrap_err().code,
        "PAR-002"
    );
    let casts = (0..100).fold("0".to_owned(), |s, _| format!("UInt64({s})"));
    let source = format!("fn main(){{let n={casts}}}");
    check_with_manifest(&source, None).unwrap();
    // Prior user enum-qualified names retain their ordinary resolution.
    check_with_manifest("enum heap{len} fn main(){let v=heap.len()}", None).unwrap();
    let call = (0..100).fold("UInt64(0)".to_owned(), |s, _| format!("id({s})"));
    let source=format!("import std.heap fn id(x:UInt64)->UInt64{{return x}} fn main(){{var v:HeapVec<UInt64>=heap.vec(1) heap.push(v,{call})}}");
    check_with_manifest(&source, Some(&m)).unwrap();

    let nested = (0..100).fold("UInt64(0)".to_owned(), |s, _| format!("heap.at(v,{s})"));
    let source=format!("import std.heap fn main(){{var v:HeapVec<UInt64>=heap.vec(1) heap.push(v,0) let n={nested}}}");
    check_with_manifest(&source, Some(&m)).unwrap();
    let too_deep = (0..140).fold("UInt64(0)".to_owned(), |s, _| format!("id({s})"));
    let source = format!("fn id(x:UInt64)->UInt64{{return x}} fn main(){{let n={too_deep}}}");
    assert_eq!(
        check_with_manifest(&source, None).unwrap_err().code,
        "PAR-002"
    );
}
