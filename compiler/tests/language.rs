use xeo_compiler::{assembly, check};
#[test]
fn positive_type_programs() {
    for s in [
        "fn main() {}",
        "import std.io\nfn main(){ io.println(\"Hello, Xeo!\") }",
        "fn f(a: Int, b: Int) -> Int { return a+b } fn main(){ let n = f(2, 3) }",
        "fn f(a: Bool) -> Int { if a { return 1 } else { return 2 } } fn main(){ let n=f(true) }",
        "fn main(){ let x=1 if true { let x=false var y=x y=!y } }",
        "fn main(){ let x=-9223372036854775808 }",
        "fn main(){ var s: String=\"hello\" s=\"你好\" }",
        "fn main(){ return; }",
    ] {
        check(s).unwrap_or_else(|e| panic!("{s}: {}", e.render("test", s)));
    }
}
#[test]
fn negative_type_programs() {
    for (code, s) in [
        ("SEC-001", "import std.net fn main(){}"),
        ("SEC-002", "fn main(){io.println(\"secret\")}"),
        ("SEC-003", "fn main(){system.exec(\"program\")}"),
        ("TYPE-001", "fn main(){let x: Any = 1}"),
        ("TYPE-004", "fn main(){let x: Int = true}"),
        ("TYPE-005", "fn main(){let x=1 x=2}"),
        ("TYPE-004", "fn main(){var x=1 x=true}"),
        ("TYPE-004", "fn main(){if 1 {}}"),
        ("TYPE-004", "fn main(){while 1 {}}"),
        ("TYPE-004", "fn f(n:Int){} fn main(){f(true)}"),
        ("TYPE-003", "fn f(n:Int){} fn main(){f()}"),
        ("TYPE-006", "fn f()->Int { if true {return 1} } fn main(){}"),
        ("TYPE-008", "fn f()->Int{return 1} fn main(){f()}"),
        ("TYPE-002", "fn main(){let x=9223372036854775808}"),
        ("TYPE-009", "fn main(){let x=\"a\"==\"b\"}"),
        ("NAME-003", "fn main(){let x=1 let x=2}"),
        ("NAME-004", "fn main(){if true {let x=1} let y=x}"),
        ("NAME-002", "fn main(){} fn main(){}"),
        ("FLOW-001", "fn f()->Int{return 1 let x=2} fn main(){}"),
        ("PAR-001", "fn main(){let x: Int}"),
        ("PAR-001", "fn main(){unsafe {}}"),
        ("LEX-001", "fn main(){let α=1}"),
        ("LEX-002", "fn main(){let s=\"missing}"),
        ("TYPE-003", "fn main(x:Int){}"),
        ("TYPE-003", "fn main()->Int{return 0}"),
    ] {
        match check(s) {
            Ok(_) => panic!("unexpected acceptance: {s}"),
            Err(e) => assert_eq!(e.code, code, "{s}\n{}", e.render("test", s)),
        }
    }
}
#[test]
fn source_locations_utf8() {
    let source = "fn main(){\n  let s=\"天\"\n  let x: Int = true\n}";
    let err = check(source).unwrap_err().render("test.xeo", source);
    assert!(err.contains("test.xeo:3:16"), "{err}");
}
#[test]
fn code_generation_is_deterministic() {
    let s = "import std.io fn add(a:Int,b:Int)->Int{return a+b} fn main(){io.println(add(1,2))}";
    assert_eq!(assembly(s).unwrap().1, assembly(s).unwrap().1);
}
#[test]
fn pathological_syntax_is_rejected() {
    let chain = std::iter::repeat("1")
        .take(150)
        .collect::<Vec<_>>()
        .join(" + ");
    let s = format!("fn main(){{let n={chain}}}");
    assert_eq!(check(&s).unwrap_err().code, "PAR-002");
    let s = format!("fn main(){{let n={}1{}}}", "(".repeat(160), ")".repeat(160));
    assert_eq!(check(&s).unwrap_err().code, "PAR-002");
}

#[test]
fn nominal_types_and_widths_are_static() {
    for s in [
        "type CustomerId = distinct Int fn use(id:CustomerId){} fn main(){use(CustomerId(42))}",
        "fn f(id:CustomerId)->CustomerId{return id} type CustomerId=distinct UInt64 fn main(){let id=f(CustomerId(18446744073709551615)) let raw=unwrap(id)}",
        "type Active=distinct Bool type Name=distinct String fn main(){let a=Active(true) let n=Name(\"A\") let b=unwrap(a) let s=unwrap(n) let eq=a==Active(true)}",
        "fn f(a:UInt8)->UInt8{return a+1} fn main(){var n:UInt8=2 n+=3 n=f(1) n=0}",
        "fn f()->UInt64{return 18446744073709551615} fn main(){let x=Int64(3) let y:Int=x let z=f()}",
        "fn main(){let x:Int8=-128 let y=Int8(127) let z=UInt64(18446744073709551615)}",
        "fn main(){let x=UInt8(5) let y=1+x let z=x+1 let k=UInt8(x)}"
    ] { check(s).unwrap_or_else(|e| panic!("{s}: {}",e.render("test",s))); }
    for (code,s) in [
        ("TYPE-004","type CustomerId=distinct Int type InvoiceId=distinct Int fn charge(id:CustomerId){} fn main(){charge(InvoiceId(1))}"),
        ("TYPE-004","type CustomerId=distinct Int fn main(){let id:CustomerId=1}"),
        ("TYPE-004","type A=distinct Int type B=distinct Int fn main(){let a=A(B(1))}"),
        ("TYPE-004","type A=distinct Int type B=distinct Int fn main(){let same=A(1)==B(1)}"),
        ("TYPE-010","type A=distinct Int fn main(){let n=A(1)+A(2)}"),
        ("TYPE-010","type A=distinct Int fn main(){let n=Int(A(1))}"),
        ("TYPE-010","type A=distinct Int fn main(){let n=A(1)<A(2)}"),
        ("TYPE-009","type A=distinct String fn main(){let n=A(\"x\")==A(\"x\")}"),
        ("TYPE-003","import std.io type A=distinct Int fn main(){io.println(A(1))}"),
        ("TYPE-010","fn main(){let n=unwrap(1)}"),
        ("TYPE-010","type A=distinct Int type B=distinct A fn main(){}"),
        ("TYPE-010","type A=distinct Unit fn main(){}"),
        ("NAME-006","type Int8=distinct Int fn main(){}"),
        ("NAME-006","type A=distinct Int type A=distinct UInt8 fn main(){}"),
        ("NAME-006","type A=distinct Int fn A(){} fn main(){}"),
        ("NAME-006","fn unwrap(){} fn main(){}"),
        ("NAME-006","fn UInt64(){} fn main(){}"),
        ("TYPE-004","fn f(x:Int16){} fn main(){let x:Int8=1 f(x)}"),
        ("TYPE-004","fn main(){let x:UInt8=1 let y:Int8=x}"),
        ("TYPE-004","fn main(){let x=UInt8(1)+Int8(1)}"),
        ("TYPE-004","fn main(){let x:Int8=Int(1)}"),
        ("TYPE-002","fn main(){let x:UInt8=256}"),
        ("TYPE-002","fn main(){let x:Int8=-129}"),
        ("TYPE-002","fn main(){let x=Int8(128)}"),
        ("TYPE-002","fn main(){let x=UInt64(-1)}"),
        ("TYPE-002","fn main(){let x=UInt64(18446744073709551616)}"),
        ("TYPE-002","fn main(){let x=18446744073709551615}"),
        ("TYPE-010","fn main(){let x=UInt64(1) let y=-x}"),
        ("TYPE-002","fn f(x:UInt8){} fn main(){f(256)}"),
        ("TYPE-002","fn main(){var x:UInt8=1 x+=256}"),
        ("TYPE-004","type A=distinct Int fn main(){var x=A(1) x=2}"),
        ("TYPE-004","type A=distinct UInt8 fn main(){let n=A(Int8(1))}")
    ] {
        match check(s){Ok(_)=>panic!("unexpected acceptance: {s}"),Err(e)=>assert_eq!(e.code,code,"{s}\n{}",e.render("test",s))}
    }
}

#[test]
fn structs_are_checked_as_finite_nominal_values() {
    for s in [
        "struct P{x:Int y:Bool} fn main(){let p=P(y:true,x:1) let x=p.x}",
        "struct Outer{a:Inner,b:UInt8} struct Inner{x:String} fn main(){var o=Outer(a:Inner(x:\"a\"),b:255) let a=o.a o=Outer(a:Inner(x:\"z\"),b:0) let x=a.x}",
        "fn make()->P{return P(x:1)} struct P{x:UInt8} fn main(){let x=make().x}",
        "type Id=distinct Int struct P{id:Id} fn accept(x:P)->P{return x} fn main(){let v=accept(P(id:Id(1))) let id=unwrap(v.id)}",
        "struct Full{a:Int,b:Int,c:Int,d:Int,e:Int,f:Int,g:Int,h:Int} fn main(){let v=Full(a:1,b:2,c:3,d:4,e:5,f:6,g:7,h:8)}",
        "struct P{x:Int} fn f(a:P,b:P,c:P,d:P,e:P)->P{return a} fn main(){let p=P(x:1) let q=f(p,p,p,p,p)}"
    ] {check(s).unwrap_or_else(|e|panic!("{s}: {}",e.render("test",s)));}
    for (code,s) in [
        ("TYPE-012","struct P{x:Int y:Int} fn main(){let p=P(x:1)}"),
        ("TYPE-012","struct P{x:Int} fn main(){let p=P(x:1,x:2)}"),
        ("TYPE-012","struct P{x:Int} fn main(){let p=P(y:1)}"),
        ("TYPE-004","struct P{x:Int} fn main(){let p=P(x:true)}"),
        ("TYPE-002","struct P{x:UInt8} fn main(){let p=P(x:256)}"),
        ("TYPE-004","type Id=distinct Int struct P{x:Id} fn main(){let p=P(x:1)}"),
        ("TYPE-012","struct P{x:Int} fn main(){let p=P(1)}"),
        ("TYPE-012","struct P{x:Int} fn main(){let p=P()}"),
        ("TYPE-012","fn f(x:Int){} fn main(){f(x:1)}"),
        ("TYPE-013","struct P{x:Int} fn main(){let p=P(x:1) let x=p.y}"),
        ("TYPE-013","fn main(){let x=1 let a=x.field}"),
        ("TYPE-004","struct A{x:Int} struct B{x:Int} fn f(a:A){} fn main(){f(B(x:1))}"),
        ("TYPE-004","struct A{x:Int} struct B{x:Int} fn main(){var a=A(x:1) a=B(x:1)}"),
        ("TYPE-004","struct A{x:Int} struct B{x:Int} fn f()->A{return B(x:1)} fn main(){}"),
        ("TYPE-009","struct P{x:Int} fn main(){let eq=P(x:1)==P(x:1)}"),
        ("TYPE-003","import std.io struct P{x:Int} fn main(){io.println(P(x:1))}"),
        ("TYPE-010","struct P{x:Int} fn main(){let n=Int(P(x:1))}"),
        ("TYPE-010","struct P{x:Int} fn main(){let n=unwrap(P(x:1))}"),
        ("TYPE-011","struct P{} fn main(){}"),
        ("TYPE-011","struct P{x:Unit} fn main(){}"),
        ("TYPE-011","struct P{x:Int x:Int} fn main(){}"),
        ("TYPE-011","struct P{x:P} fn main(){}"),
        ("TYPE-011","struct A{x:B} struct B{x:A} fn main(){}"),
        ("TYPE-011","struct P{a:Int b:Int c:Int d:Int e:Int f:Int g:Int h:Int i:Int} fn main(){}"),
        ("TYPE-011","struct P{a:Int b:Int c:Int d:Int e:Int} struct Big{x:P y:P} fn main(){}"),
        ("TYPE-001","struct P{x:Missing} fn main(){}"),
        ("NAME-006","struct P{x:Int} struct P{y:Int} fn main(){}"),
        ("NAME-006","struct Int{x:Int} fn main(){}"),
        ("NAME-006","type P=distinct Int struct P{x:Int} fn main(){}"),
        ("NAME-006","struct P{x:Int} fn P(){} fn main(){}"),
        ("PAR-003","struct P{x:Int} fn main(){var p=P(x:1) p.x=2}"),
        ("TYPE-005","struct P{x:Int} fn main(){let p=P(x:1) p=P(x:2)}"),
        ("TYPE-003","struct P{x:Int} fn f(a:Int,b:Int,c:Int,d:Int,e:Int,f:Int)->P{return P(x:1)} fn main(){}"),
        ("LEX-001","struct P{x:&Int} fn main(){}"),
    ] {
        match check(s){Ok(_)=>panic!("unexpected acceptance: {s}"),Err(e)=>assert_eq!(e.code,code,"{s}\n{}",e.render("test",s))}
    }
}

#[test]
fn aggregate_nesting_budget_is_order_independent() {
    for reverse in [false, true] {
        let mut source = String::from("fn main(){}\n");
        // Sorted declaration names may resolve leaf-first or root-first.
        let name = |n: usize| {
            if reverse {
                format!("A{:03}", 64 - n)
            } else {
                format!("A{n:03}")
            }
        };
        source.push_str(&format!("struct {}{{v:Int}}\n", name(0)));
        for i in 1..65 {
            source.push_str(&format!("struct {}{{v:{}}}\n", name(i), name(i - 1)))
        }
        assert_eq!(check(&source).unwrap_err().code, "TYPE-011");
    }
}
#[test]
fn aggregate_frame_budget_counts_locals_and_temporaries() {
    let prefix="struct Full{a:Int b:Int c:Int d:Int e:Int f:Int g:Int h:Int} fn make()->Full{return Full(a:1,b:2,c:3,d:4,e:5,f:6,g:7,h:8)} fn main(){";
    let source = |count: usize| {
        let mut s = prefix.to_owned();
        for i in 0..count {
            s.push_str(&format!("let v{i}=make()\n"))
        }
        s.push('}');
        s
    };
    let ok = check(&source(256)).unwrap();
    let main = &ok.functions[ok.main];
    assert_eq!(main.locals, 2048);
    assert_eq!(main.scratch, 2048);
    assert_eq!(check(&source(257)).unwrap_err().code, "TYPE-007");
}
