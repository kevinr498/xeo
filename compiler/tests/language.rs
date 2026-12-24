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
        ("SEC-006", "import std.net fn main(){}"),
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
        ("PAR-001","struct P{x:&Int} fn main(){}"),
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

#[test]
fn tagged_enums_and_matches_are_statically_checked() {
    for s in [
        "enum S{A B(x:Int)} fn main(){let s=S.B(x:4) match s{B(n)=>{let x=n} A=>{}}}",
        "enum S{A() B(x:UInt8,y:Bool)} fn f(x:S)->UInt8{match x{S.A()=>{return 0} S.B(a,_)=>{return a}}} fn main(){let a=f(S.B(y:true,x:255))}",
        "struct Box{v:Value} enum Value{None Some(x:Int)} fn main(){let b=Box(v:Value.Some(x:0)) match b.v{Some(n)=>{} None=>{}}}",
        "enum Outer{Empty Full(inner:Inner)} enum Inner{A(x:Bool) B} fn main(){let v=Outer.Full(inner:Inner.B()) match v{Empty=>{} Full(inner)=>{match inner{A(v)=>{} B=>{}}}}}",
        "enum S{A B(x:Int,y:Int)} fn main(){match S.B(x:1,y:2){A=>{} B(_,_)=>{}}}",
        "enum R{Missing Found(p:P)} struct P{x:Int} fn f(r:R)->P{match r{Missing=>{return P(x:0)} Found(p)=>{return p}}} fn main(){let p=f(R.Found(p:P(x:3)))}",
    ]{check(s).unwrap_or_else(|e|panic!("{s}: {}",e.render("test",s)));}
    for (code, s) in [
        ("TYPE-014", "enum E{} fn main(){}"),
        ("TYPE-014", "enum E{A A} fn main(){}"),
        ("TYPE-014", "enum E{_} fn main(){}"),
        ("TYPE-011", "enum E{A(x:Int,x:String)} fn main(){}"),
        ("TYPE-011", "enum E{A(x:Unit)} fn main(){}"),
        (
            "TYPE-011",
            "enum E{A(a:Int,b:Int,c:Int,d:Int,e:Int,f:Int,g:Int,h:Int)} fn main(){}",
        ),
        ("TYPE-011", "enum E{A(v:E)} fn main(){}"),
        ("TYPE-011", "enum E{A B(v:P)} struct P{x:E} fn main(){}"),
        ("TYPE-011", "enum E{A(x:F)} enum F{B(x:E)} fn main(){}"),
        ("TYPE-001", "enum E{A(x:Missing)} fn main(){}"),
        ("TYPE-014", "enum E{A} fn main(){let e=E.B()}"),
        ("TYPE-014", "enum E{A} fn main(){let e=E()}"),
        ("TYPE-014", "enum E{A} fn main(){let e=E.A(1)}"),
        ("TYPE-014", "enum E{A} fn main(){let e=E.A(x:1)}"),
        ("TYPE-014", "enum E{A(x:Int)} fn main(){let e=E.A()}"),
        ("TYPE-014", "enum E{A(x:Int)} fn main(){let e=E.A(1)}"),
        (
            "TYPE-014",
            "enum E{A(x:Int,y:Int)} fn main(){let e=E.A(x:1)}",
        ),
        ("TYPE-014", "enum E{A(x:Int)} fn main(){let e=E.A(x:1,x:2)}"),
        ("TYPE-014", "enum E{A(x:Int)} fn main(){let e=E.A(y:1)}"),
        ("TYPE-004", "enum E{A(x:Int)} fn main(){let e=E.A(x:false)}"),
        ("TYPE-002", "enum E{A(x:UInt8)} fn main(){let e=E.A(x:256)}"),
        ("TYPE-004", "enum E{A} enum F{A} fn main(){let e:E=F.A()}"),
        (
            "TYPE-004",
            "enum E{A} enum F{A} fn f(e:E){} fn main(){f(F.A())}",
        ),
        ("TYPE-015", "fn main(){match 1 {A=>{}}}"),
        ("TYPE-015", "enum E{A B} fn main(){match E.A(){A=>{}}}"),
        (
            "TYPE-015",
            "enum E{A B} fn main(){match E.A(){A=>{} A=>{} B=>{}}}",
        ),
        (
            "TYPE-015",
            "enum E{A B} fn main(){match E.A(){A=>{} C=>{}}}",
        ),
        (
            "TYPE-015",
            "enum E{A} enum F{A} fn main(){match E.A(){F.A=>{}}}",
        ),
        ("TYPE-015", "enum E{A} fn main(){match E.A(){_=>{}}}"),
        ("TYPE-015", "enum E{A} fn main(){match E.A(){A(x)=>{}}}"),
        (
            "TYPE-015",
            "enum E{A(x:Int)} fn main(){match E.A(x:1){A=>{}}}",
        ),
        (
            "NAME-003",
            "enum E{A(x:Int,y:Int)} fn main(){match E.A(x:1,y:2){A(n,n)=>{}}}",
        ),
        (
            "NAME-004",
            "enum E{A(x:Int)} fn main(){match E.A(x:1){A(n)=>{}} let y=n}",
        ),
        (
            "NAME-004",
            "enum E{A(x:Int) B} fn main(){match E.B(){A(n)=>{} B=>{let y=n}}}",
        ),
        (
            "TYPE-005",
            "enum E{A(x:Int)} fn main(){match E.A(x:1){A(n)=>{n=2}}}",
        ),
        (
            "TYPE-006",
            "enum E{A B} fn f(e:E)->Int{match e{A=>{return 1} B=>{}}} fn main(){}",
        ),
        (
            "FLOW-001",
            "enum E{A B} fn f(e:E)->Int{match e{A=>{return 1} B=>{return 2}} let x=1} fn main(){}",
        ),
        (
            "TYPE-013",
            "enum E{A(x:Int)} fn main(){let e=E.A(x:1) let x=e.x}",
        ),
        ("TYPE-009", "enum E{A} fn main(){let eq=E.A()==E.A()}"),
        (
            "TYPE-003",
            "import std.io enum E{A} fn main(){io.println(E.A())}",
        ),
        ("TYPE-010", "enum E{A} fn main(){let x=Int(E.A())}"),
        ("TYPE-010", "enum E{A} fn main(){let x=unwrap(E.A())}"),
        ("NAME-006", "enum E{A} enum E{B} fn main(){}"),
        ("NAME-006", "struct E{x:Int} enum E{A} fn main(){}"),
        ("NAME-006", "type E=distinct Int enum E{A} fn main(){}"),
        ("NAME-006", "enum E{A} fn E(){} fn main(){}"),
        ("NAME-006", "enum io{println(x:Int)} fn main(){}"),
        (
            "TYPE-003",
            "enum E{A} fn f(a:Int,b:Int,c:Int,d:Int,e:Int,f:Int)->E{return E.A()} fn main(){}",
        ),
        ("PAR-001", "enum E{A} fn main(){let e=match E.A(){A=>{}}}"),
        (
            "PAR-001",
            "enum E{A(x:Int)} fn main(){match E.A(x:1){A(n(m))=>{}}}",
        ),
    ] {
        match check(s) {
            Ok(_) => panic!("unexpected acceptance: {s}"),
            Err(e) => assert_eq!(e.code, code, "{s}\n{}", e.render("test", s)),
        }
    }
}
#[test]
fn enum_variant_and_mixed_aggregate_limits() {
    let variants = (0..65)
        .map(|n| format!("V{n}"))
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        check(&format!("enum E{{{variants}}} fn main(){{}}"))
            .unwrap_err()
            .code,
        "TYPE-014"
    );
    let mut source = "enum E{A}\n".to_owned();
    for n in 0..64 {
        let child = if n == 0 {
            "E".into()
        } else {
            format!("S{:02}", n - 1)
        };
        source.push_str(&format!("struct S{n:02}{{value:{child}}}\n"));
    }
    source.push_str("fn main(){}");
    assert_eq!(check(&source).unwrap_err().code, "TYPE-011");
}

#[test]
fn closed_optional_result_specializations_are_static() {
    for src in [
        "fn main(){let x:Optional<Int>=Optional<Int64>.Some(value:7) match x{Optional<Int64>.Some(v)=>{let n:Int=v} None=>{}}}",
        "type Id=distinct UInt64 fn f(x:Optional<Id>)->Result<Id,String>{match x{Some(v)=>{return Result<Id,String>.Ok(value:v)} None=>{return Result<Id,String>.Err(error:\"missing\")}}} fn main(){let x=f(Optional<Id>.None()) match x{Ok(id)=>{let n=unwrap(id)} Err(e)=>{let s:String=e}}}",
        "struct Row{data:Result<Optional<Int>,Bool>} fn main(){let r=Row(data:Result<Optional<Int64>,Bool>.Ok(value:Optional<Int>.Some(value:1))) match r.data{Ok(o)=>{match o{Some(v)=>{} None=>{}}} Err(e)=>{}}}",
        "enum E{Wrapped(data:Optional<UInt8>)} fn main(){let v=E.Wrapped(data:Optional<UInt8>.Some(value:255)) match v{Wrapped(x)=>{match x{Some(n)=>{let b:UInt8=n} None=>{}}}}}",
        "fn main(){let x=1<2 let y=2>=1 let z=Optional<Optional<Int>>.None()}",
        "fn f(a:Optional<Int>,b:Result<Int,Bool>,c:Optional<Bool>,d:Bool,e:Int)->Result<Optional<Int>,Bool>{return Result<Optional<Int>,Bool>.Ok(value:a)} fn main(){}",
        "fn main(){let x:Optional<Int> = Optional < Int > . Some ( value: 4 ) match x { Optional < Int64 > . None=>{} Some(_)=>{} }}",
    ] {
        check(src).unwrap_or_else(|e| panic!("{src}: {}",e.render("test",src)));
    }
    for src in [
        "fn main(){let x:Optional=1}",
        "fn main(){let x:Optional<> = 1}",
        "fn main(){let x:Optional<Int,Bool> = 1}",
        "fn main(){let x:Result<Int> = 1}",
        "fn main(){let x:Result<Int,Bool,String> = 1}",
        "fn main(){let x:List<Int> = 1}",
        "fn main(){let x:Optional<Any> = Optional<Any>.None()}",
        "fn main(){let x:Result<Int,Missing> = Result<Int,Missing>.Ok(value:1)}",
        "fn main(){let x=Optional<Unit>.None()}",
        "fn main(){let x=Result<Unit,Bool>.Err(error:false)}",
        "fn main(){let x=Result<Int,Unit>.Ok(value:1)}",
        "struct A{child:Optional<A>} fn main(){}",
        "enum A{V(data:Result<Int,A>)} fn main(){}",
        "struct A{b:Optional<B>} enum B{X(v:Result<Bool,A>)} fn main(){}",
        "type Optional=distinct Int fn main(){}",
        "struct Result{v:Int} fn main(){}",
        "enum Optional{Some} fn main(){}",
        "fn Optional(){} fn main(){}",
        "fn main(){let Optional=1}",
        "fn f(Result:Int){} fn main(){}",
        "fn main(){let x=Optional<Int>.Some(1)}",
        "fn main(){let x=Optional<Int>.Some()}",
        "fn main(){let x=Optional<Int>.Some(value:true)}",
        "fn main(){let x=Optional<UInt8>.Some(value:256)}",
        "fn main(){let x=Optional<Int>.Some(value:1,value:2)}",
        "fn main(){let x=Optional<Int>.Some(wrong:1)}",
        "fn main(){let x=Optional<Int>.None(value:1)}",
        "fn main(){let x=Optional<Int>.Err()}",
        "fn main(){let x=Result<Int,Bool>.Err(value:false)}",
        "fn main(){let x=Result<Int,Bool>.Err(error:1)}",
        "fn main(){let x=Result<Int,Bool>.Ok(error:1)}",
        "fn main(){let x=Result<Int,Bool>.None()}",
        "fn main(){let x:Optional<Int> = Optional<Bool>.None()}",
        "fn main(){let x:Result<Int,Bool> = Result<Bool,Int>.Ok(value:true)}",
        "type A=distinct Int type B=distinct Int fn main(){let x:Optional<A> = Optional<B>.None()}",
        "type A=distinct Int fn main(){let x=Optional<A>.Some(value:1)}",
        "fn f(v:Optional<Int>){} fn main(){f(Optional<Bool>.None())}",
        "fn f()->Optional<Int>{return Optional<Bool>.None()} fn main(){}",
        "fn main(){var x=Optional<Int>.None() x=Optional<Bool>.None()}",
        "fn main(){let x=Optional<Int>.Some(value:1) let v=x.value}",
        "fn main(){let x=unwrap(Optional<Int>.Some(value:1))}",
        "fn main(){let x=Optional<Int>.None()==Optional<Int>.None()}",
        "fn main(){let x=Optional<Int>.None() match x{Some(v)=>{}}}",
        "fn main(){let x=Optional<Int>.None() match x{None=>{} None=>{} Some(v)=>{}}}",
        "fn main(){let x=Optional<Int>.None() match x{None=>{} Optional<Bool>.Some(v)=>{}}}",
        "fn main(){let x=Result<Int,Bool>.Ok(value:1) match x{Ok(v)=>{} Result<Bool,Int>.Err(e)=>{}}}",
        "fn main(){let x=Optional<Int>.None() match x{None=>{} Some()=>{}}}",
        "fn main(){let x=Optional<Int>.None() match x{None(v)=>{} Some(v)=>{}}}",
        "fn main(){let x=Optional<Int>.None() match x{None=>{} Some(v)=>{}} let y=v}",
        "fn main(){let x=Optional<Int>.None() match x{None=>{} Some(v)=>{v=2}}}",
        "fn main(){let x=Result<Int,Bool>.Ok(value:1) match x{Ok(v)=>{let b:Bool=v} Err(e)=>{}}}",
        "fn main(){let x=Result<Int,Bool>.Ok(value:1) match x{Err(e)=>{let n:Int=e} Ok(v)=>{}}}",
        "fn main(){let x=Optional<Int>.None() match x{None=>{} _=>{}}}",
        "fn f<T>(v:T)->T{return v} fn main(){}",
        "struct Box<T>{v:T} fn main(){}",
        "fn main(){let x=Optional<Int>}",
        "fn main(){let x=Optional.Some(value:1)}",
        "fn main(){let x=Result.Ok(value:1)}",
    ] {
        assert!(check(src).is_err(),"unexpected acceptance: {src}");
    }
}
#[test]
fn generic_layout_limits_are_not_bypassed_by_absent_payload() {
    let eight = format!("{}Int{}", "Optional<".repeat(7), ">".repeat(7));
    let nine = format!("{}Int{}", "Optional<".repeat(8), ">".repeat(8));
    let valid = format!("fn main(){{let x={eight}.None()}}");
    assert!(check(&valid).is_ok());
    let invalid = format!("fn main(){{let x={nine}.None()}}");
    assert_eq!(check(&invalid).unwrap_err().code, "TYPE-011");
    let invalid = format!("fn main(){{let x=Result<Int,{eight}>.Ok(value:1)}}");
    assert_eq!(check(&invalid).unwrap_err().code, "TYPE-011");
    let deeply_nested = format!(
        "fn main(){{let x={}Int{}.None()}}",
        "Optional<".repeat(180),
        ">".repeat(180)
    );
    assert_eq!(check(&deeply_nested).unwrap_err().code, "PAR-002");
}

#[test]
fn generic_functions_are_concretely_specialized_and_deduplicated() {
    let src = r#"
        type CustomerId=distinct UInt64
        type InvoiceId=distinct UInt64
        struct Row{id:CustomerId}
        enum State{Missing Found(row:Row)}
        fn id<T>(v:T)->T{return v}
        fn present<T>(v:T)->Optional<T>{return Optional<T>.Some(value:v)}
        fn right<A,B>(a:A,b:B)->B{return id::<B>(b)}
        fn inspect<T>(v:Optional<T>)->T {
            match v{Optional<T>.Some(x)=>{return x} None=>{return inspect::<T>(v)}}
        }
        fn main(){
            let a=id::<Int>(1)
            let b=id::<Int64>(2)
            let c=id::<CustomerId>(CustomerId(42))
            let d=id::<InvoiceId>(InvoiceId(3))
            let e=id::<Optional<Int>>(Optional<Int64>.None())
            let f=id::<Optional<Int64>>(Optional<Int>.None())
            let row=right::<Int,Row>(a,Row(id:c))
            let state=id::<State>(State.Found(row:row))
            let x=inspect::<CustomerId>(present::<CustomerId>(c))
            let y=id::<Int>(id::<Int64>(a))
            let less=1<2
            let more=2>=1
        }"#;
    let ir = check(src).unwrap_or_else(|e| panic!("{}", e.render("test", src)));
    let names = ir
        .functions
        .iter()
        .map(|f| f.name.as_str())
        .collect::<Vec<_>>();
    for n in [
        "id::<Int>",
        "id::<CustomerId>",
        "id::<InvoiceId>",
        "id::<Optional<Int>>",
        "id::<Row>",
        "id::<State>",
        "right::<Int,Row>",
        "present::<CustomerId>",
        "inspect::<CustomerId>",
    ] {
        assert_eq!(
            names.iter().filter(|&&x| x == n).count(),
            1,
            "{n}: {names:?}"
        );
    }
    assert_eq!(names.len(), 10);
    assert_eq!(assembly(src).unwrap().1, assembly(src).unwrap().1);
    let src = "fn f<T>(a:T,b:T)->T{return a+b} fn main(){let a=f::<Int8>(1,2)}";
    assert!(check(src).is_ok());
    let src="fn f<T>(a:T)->T{return a} fn marker<T>(){} fn main(){marker::<Bool>() let a=f::<Bool>(true)}";
    assert!(check(src).is_ok());
    let src="enum Choice{A B(v:Int)} fn pick<T>(T:T)->Int{match T{T.A=>{return 0} T.B(v)=>{return v}}} fn main(){let x=pick::<Choice>(Choice.B(v:42))}";
    check(src).unwrap_or_else(|e| panic!("{}", e.render("test", src)));
}
#[test]
fn generic_function_invalid_programs_fail_before_codegen() {
    for src in [
        "fn id<T>(v:T)->T{return v} fn main(){}",
        "fn id<T>(v:T)->T{return v} fn main(){let x=id(1)}",
        "fn id<T>(v:T)->T{return v} fn main(){let x=id<Int>(1)}",
        "fn id<T>(v:T)->T{return v} fn main(){let x=id::<Int,Bool>(1)}",
        "fn id<T,U>(v:T)->T{return v} fn main(){let x=id::<Int>(1)}",
        "fn id<T>(v:T)->T{return v} fn main(){let x=id::<Int>(true)}",
        "fn id<T>(v:T)->T{return v} fn main(){let x=id::<Int>()}",
        "fn id<T>(v:T)->T{return v} fn main(){let x=id::<Missing>(1)}",
        "fn id<T>(v:T)->T{return v} fn main(){let x=id::<Unit>(1)}",
        "fn f<T>(){} fn main(){f::<Optional<Unit>>()}",
        "fn f<T>(){} fn main(){f::<Optional<Any>>()}",
        "fn f<T>(){} fn main(){f::<Optional<Missing>>()}",
        "fn f<T>(){} fn main(){f::<Optional<Optional<Optional<Optional<Optional<Optional<Optional<Optional<Int>>>>>>>>>()}",
        "fn f<T,T>(v:T)->T{return v} fn main(){let a=f::<Int,Int>(1)}",
        "fn f<T,U,V,W,X>(){} fn main(){}",
        "fn f<T>(){} fn main(){f::<Int,Int,Int,Int,Int>()}",
        "fn f<> (){} fn main(){}",
        "fn f<T,>(){} fn main(){f::<Int>()}",
        "fn f<T>(){} fn main(){f::<>()}",
        "fn f<T>(){} fn main(){f::<Int,>()}",
        "fn f<T:Trait>(){} fn main(){}",
        "fn f<T>() where T:Trait {} fn main(){}",
        "fn f<Int>(){} fn main(){f::<Int>()}",
        "fn f<Optional>(){} fn main(){f::<Int>()}",
        "fn f<_>(){} fn main(){f::<Int>()}",
        "fn f<Result>(){} fn main(){f::<Int>()}",
        "type T=distinct Int fn f<T>(){} fn main(){f::<Int>()}",
        "struct T{v:Int} fn f<T>(){} fn main(){f::<Int>()}",
        "fn T(){} fn f<T>(){} fn main(){f::<Int>()}",
        "fn T<T>(){} fn main(){T::<Int>()}",
        "fn main<T>(){}",
        "fn Int<T>(){} fn main(){Int::<Int>()}",
        "type f=distinct Int fn f<T>(){} fn main(){f::<Int>()}",
        "fn f<T>(){} fn f(){} fn main(){f::<Int>()}",
        "fn f<T>(){} fn f<U>(){} fn main(){f::<Int>()}",
        "fn actual(x:Int){} fn main(){actual::<Int>(1)}",
        "fn main(){missing::<Int>()}",
        "fn main(){let x=Optional::<Int>()}",
        "fn main(){let x=Int::<Int>(1)}",
        "fn main(){let x=1 ::<Int>()}",
        "fn f<T>(x:T)->T{return x} fn main(){let x=f::<Int>}",
        "fn f<T>(x:T)->T{return x} fn main(){let x=f::<Int>(value:1)}",
        "fn f<T>(x:T)->T{return x} fn main(){let x=f::<Int>(1) let y:Bool=x}",
        "fn f<T>(x:T)->T{return true} fn main(){let x=f::<Int>(1)}",
        "fn f<T>(x:T)->Missing{return x} fn main(){let x=f::<Int>(1)}",
        "fn f<T>(x:T)->T{let y:Missing=x return x} fn main(){let x=f::<Int>(1)}",
        "fn f<T>(x:T)->T{return T(x)} fn main(){let x=f::<Int>(1)}",
        "fn f<T>(x:T)->T{return x+x} fn main(){let x=f::<Bool>(true)}",
        "fn f<T>(x:T)->T{return x+x} fn main(){if false{let x=f::<Bool>(true)} let x=f::<Int>(1)}",
        "fn f<T>(x:T)->T{return x} fn main(){if false{let x=f::<Missing>(1)}}",
        "type A=distinct Int type B=distinct Int fn f<T>(x:T)->T{return x} fn main(){let x=f::<A>(B(1))}",
        "type A=distinct Int type B=distinct Int fn f<T>(x:T)->T{return x} fn main(){let x: B=f::<A>(A(1))}",
        "fn f<T>(x:T)->Optional<T>{return Optional<Int>.None()} fn main(){let x=f::<Bool>(true)}",
        "fn f<T>(x:Optional<T>)->T{match x{Some(v)=>{return v}}} fn main(){let x=f::<Int>(Optional<Int>.None())}",
        "fn f<T>(x:T)->T{return x} fn main(){let x=f::<UInt8>(256)}",
        "fn f<T>(x:T,y:T)->T{return x} fn main(){let x=f::<Int8>(Int8(1),Int16(1))}",
        "fn f<T>(x:T)->T{return x} fn main(){let x=f::<Optional<Int>>(Optional<Bool>.None())}",
        "fn f<T>(a:T,b:T,c:T,d:T,e:T,f:T)->T{return a} fn main(){let a=Optional<Int>.None() let x=f::<Optional<Int>>(a,a,a,a,a,a)}",
        "struct Box<T>{v:T} fn main(){}",
        "enum Box<T>{V(value:T)} fn main(){}",
        "fn f<T>(){io.println(1)} fn main(){f::<Int>()}",
        "fn f<T>(v:T)->T{return v} fn unused<T>(){f::<T>(true)} fn main(){let x=f::<Int>(1)}",
        "fn f<T>(v:T)->T{return v} fn main(){let a=f::<Int>(1) let x=f::<Bool>(1)}",
        "fn f<T>(){if true{f::<Missing>()}} fn main(){f::<Int>()}",
        "fn f<T>(x:T)->T{return x} fn main(){let x=f::(1)}",
    ]{
        assert!(check(src).is_err(),"unexpected acceptance: {src}");
    }
}
#[test]
fn specialization_expansion_is_bounded_and_same_instance_recursion_deduplicates() {
    let recursive = r#"fn go<T>(n:Int,v:T)->T {if n==0{return v} return again::<T>(n-1,v)}
       fn again<T>(n:Int,v:T)->T{return go::<T>(n,v)}
       fn main(){let x=go::<Optional<Int>>(5,Optional<Int>.Some(value:1))}"#;
    let ir = check(recursive).unwrap();
    assert_eq!(ir.functions.len(), 3);
    let growing = "fn grow<T>(){grow::<Optional<T>>()} fn main(){grow::<Int>()}";
    let error = check(growing).unwrap_err();
    assert_eq!(error.code, "GEN-001");
    assert!(error.render("test", growing).contains("expansion exceeds"));
    let mut source = "fn marker<T>(){}".to_owned();
    for i in 0..129 {
        source.push_str(&format!("type Id{i}=distinct Int "));
    }
    source.push_str("fn main(){");
    for i in 0..129 {
        source.push_str(&format!("marker::<Id{i}>() "));
    }
    source.push('}');
    let valid = source.replace("marker::<Id128>() ", "");
    assert!(check(&valid).is_ok());
    let error = check(&source).unwrap_err();
    assert_eq!(error.code, "GEN-001");
    assert!(error.render("test", &source).contains("limit 128"));
    let key_growing = "fn grow<T>(){grow::<Result<T,T>>()} fn main(){grow::<Int>()}";
    let error = check(key_growing).unwrap_err();
    assert_eq!(error.code, "GEN-001");
    assert!(error.render("test", key_growing).contains("2048"));
}

#[test]
fn user_generic_aggregate_types_have_exact_canonical_identity() {
    let src = r#"
        type Id=distinct UInt64
        struct Box<T>{value:T}
        struct Pair<A,B>{first:A second:B}
        enum Choice<T,E>{Empty Value(value:T) Error(error:E)}
        struct Mixed{data:Choice<Pair<Box<Id>,Optional<Bool>>,String>}
        fn wrap<T>(value:T)->Box<T>{return Box::<T>(value:value)}
        fn get<T,E>(v:Choice<T,E>,fallback:T)->T{
            match v{Choice<T,E>.Value(value)=>{return value} Error(_)=>{return fallback} Empty=>{return fallback}}
        }
        fn main(){
            let v:Box<Int>=Box::<Int64>(value:42)
            let a=wrap::<Id>(Id(1))
            let b:Pair<Box<Id>,Optional<Bool>>=Pair::<Box<Id>,Optional<Bool>>(second:Optional<Bool>.None(),first:a)
            let m=Mixed(data:Choice::<Pair<Box<Id>,Optional<Bool>>,String>.Value(value:b))
            let f=get::<Pair<Box<Id>,Optional<Bool>>,String>(m.data,b)
            let raw=unwrap(f.first.value)
            let z:Box<Box<Int64>>=Box::<Box<Int>>(value:v)
            let n:Int=z.value.value
            let less=1<2
            let more=2>=1
        }"#;
    let ir = check(src).unwrap_or_else(|e| panic!("{}", e.render("test", src)));
    assert_eq!(ir.functions.len(), 3);
    assert_eq!(assembly(src).unwrap().1, assembly(src).unwrap().1);
    for src in [
        "struct EmptyTag<T>{flag:Bool} fn f<T>(v:EmptyTag<T>)->EmptyTag<T>{return v} fn main(){let a=f::<Int>(EmptyTag::<Int64>(flag:true))}",
        "struct Box<T>{v:T} fn f<T>(x:T)->T{return x} fn main(){let a=f::<Box<Int64>>(Box::<Int>(v:1))}",
        "enum E<T>{V(v:T) A} fn f<T>(v:T)->Int{match v{T.V(x)=>{return x} T.A=>{return 0}}} fn main(){let x=f::<E<Int>>(E::<Int>.V(v:1))}",
        "struct Box<A,B,C,D>{a:A b:B c:C d:D} fn main(){let x=Box::<Int,Bool,String,UInt8>(d:255,c:\"s\",a:1,b:true)}",
        "struct Marker<T>{flag:Bool} struct A{marker:Marker<A>} fn main(){let a=A(marker:Marker::<A>(flag:true))}",
        "enum E<T>{Empty} fn main(){let x:E<Int>=E::<Int64>.Empty() match x{E<Int>.Empty=>{}}}",
        "struct Box<T>{v:Optional<T>} fn main(){let x=Box::<Box<Int>>(v:Optional<Box<Int>>.None())}",
        "struct Box<T>{v:T} fn main(){let x:Box < Int > = Box :: < Int > ( v: 1 )}",
    ]{check(src).unwrap_or_else(|e|panic!("{src}: {}",e.render("test",src)));}
}

#[test]
fn user_generic_aggregate_invalid_programs_fail_before_codegen() {
    for src in [
        "struct Box<T>{v:T} fn main(){}",
        "enum E<T>{V(v:T)} fn main(){}",
        "struct Box<T>{v:T} fn main(){let x=Box(v:1)}",
        "struct Box<T>{v:T} fn main(){let x=Box::<Int>(1)}",
        "struct Box<T>{v:T} fn main(){let x=Box<Int>(v:1)}",
        "struct Box<T>{v:T} fn main(){let x:Box=Box::<Int>(v:1)}",
        "struct Box<T>{v:T} fn f(x:Box){} fn main(){}",
        "struct Box<T>{v:T} fn main(){let x=Box::<Int,Bool>(v:1)}",
        "struct Pair<A,B>{a:A b:B} fn main(){let x=Pair::<Int>(a:1,b:true)}",
        "struct Box<T>{v:T} fn main(){let x=Box::<>(v:1)}",
        "struct Box<T>{v:T} fn main(){let x=Box::<Int,>(v:1)}",
        "struct Box<T>{v:T} fn main(){let x=Box::<Int>(v:true)}",
        "struct Box<T>{v:T} fn main(){let x=Box::<Int>(wrong:1)}",
        "struct Box<T>{v:T} fn main(){let x=Box::<Int>(v:1,v:2)}",
        "struct Pair<A,B>{a:A b:B} fn main(){let x=Pair::<Int,Bool>(a:1)}",
        "struct Box<T>{v:T} fn main(){let x=Box::<Unit>(v:1)}",
        "struct Tag<T>{flag:Bool} fn main(){let x=Tag::<Missing>(flag:true)}",
        "struct Tag<T>{flag:Bool} fn main(){let x=Tag::<Any>(flag:true)}",
        "struct Tag<T>{flag:Bool} fn main(){let x=Tag::<Unit>(flag:true)}",
        "struct Tag<T>{flag:Bool} fn main(){let x=Tag::<Optional<Missing>>(flag:true)}",
        "struct Tag<T>{flag:Bool} fn main(){let a:Tag<Int>=Tag::<Bool>(flag:true)}",
        "struct A<T>{v:T} struct B<T>{v:T} fn main(){let a:A<Int>=B::<Int>(v:1)}",
        "type A=distinct Int type B=distinct Int struct Tag<T>{flag:Bool} fn main(){let a:Tag<A>=Tag::<B>(flag:true)}",
        "struct Box<T>{v:T} fn main(){let a:Box<Int>=Box::<Bool>(v:true)}",
        "struct Box<T>{v:T} fn main(){let a=Box::<Int>(v:1) let b=a.nope}",
        "struct Box<T>{v:T} fn main(){var a=Box::<Int>(v:1) a.v=2}",
        "struct Box<T>{v:T} fn main(){let a=Box::<Int>(v:1) let x=a==a}",
        "struct Box<T>{v:T} fn main(){let x=Box::<Int>.Missing()}",
        "struct Box<T>{v:T} fn main(){let x=Box::<Int>()}",
        "struct Box<T>{v:T} fn main(){let x=Optional<Box>.None()}",
        "struct Box<T>{v:T} fn main(){let x=Optional<Box<UInt8>>.Some(value:Box::<UInt16>(v:1))}",
        "enum E<T>{V(v:T) Empty} fn main(){let v=E.V(v:1)}",
        "enum E<T>{V(v:T) Empty} fn main(){let v=E::<Int>.V(1)}",
        "enum E<T>{V(v:T) Empty} fn main(){let v=E::<Int>.V(v:false)}",
        "enum E<T>{V(v:T) Empty} fn main(){let v=E::<Int>.Missing()}",
        "enum E<T>{V(v:T) Empty} fn main(){let v=E::<Int>.Empty(v:1)}",
        "enum E<T>{V(v:T) Empty} fn main(){let v=E::<Int>.V() }",
        "enum E<T>{V(v:T) Empty} fn main(){let v=E::<Int>.Empty() match v{Empty=>{}}}",
        "enum E<T>{V(v:T) Empty} fn main(){let v=E::<Int>.Empty() match v{E<Bool>.Empty=>{} V(x)=>{}}}",
        "enum E<T>{V(v:T) Empty} fn main(){let v=E::<Int>.Empty() match v{Empty=>{} V(x)=>{let b:Bool=x}}}",
        "enum E<T>{V(v:T) Empty} fn main(){let v=E::<Int>.Empty() let x=v.v}",
        "enum E<T>{V(v:T) Empty} fn main(){let v:E<Int>=E::<Bool>.Empty()}",
        "struct Box<T,T>{v:T} fn main(){let x=Box::<Int,Bool>(v:1)}",
        "struct Box<> {v:Int} fn main(){}",
        "struct Box<T,>{v:T} fn main(){}",
        "struct Box<T,U,V,W,X>{v:T} fn main(){}",
        "enum E<T:Trait>{V(v:T)} fn main(){}",
        "struct Box<Int>{v:Int} fn main(){let x=Box::<Bool>(v:1)}",
        "struct Box<_>{v:Int} fn main(){let x=Box::<Int>(v:1)}",
        "struct Box<T>{v:T} struct T{x:Int} fn main(){let x=Box::<Int>(v:1)}",
        "struct Box<T>{v:T} fn T(){} fn main(){let x=Box::<Int>(v:1)}",
        "struct Box<Box>{v:Box} fn main(){let x=Box::<Int>(v:1)}",
        "struct Optional<T>{v:T} fn main(){}",
        "enum Result<T>{V(v:T)} fn main(){}",
        "struct Box<T>{v:T} struct Box{n:Int} fn main(){}",
        "struct Box<T>{v:T} enum Box<T>{V(v:T)} fn main(){}",
        "struct Box<T>{v:T} fn Box(){} fn main(){let x=Box::<Int>(v:1)}",
        "struct Box<T>{v:T} fn Box<U>(x:U)->U{return x} fn main(){let x=Box::<Int>(v:1)}",
        "struct Box<T>{v:Missing} fn main(){let x=Box::<Int>(v:1)}",
        "struct Box<T>{v:U} fn main(){let x=Box::<Int>(v:1)}",
        "struct Box<T>{} fn main(){let x:Optional<Box<Int>>=Optional<Box<Int>>.None()}",
        "enum E<T>{} fn main(){let x=Optional<E<Int>>.None()}",
        "struct Box<T>{v:T v:Int} fn main(){let x=Optional<Box<Int>>.None()}",
        "enum E<T>{V(v:T) V} fn main(){let x=Optional<E<Int>>.None()}",
        "struct A<T>{child:A<T>} fn main(){let x=Optional<A<Int>>.None()}",
        "struct A<T>{child:Optional<A<T>>} fn main(){let x=Optional<A<Int>>.None()}",
        "enum E<T>{Empty V(child:E<T>)} fn main(){let x=E::<Int>.Empty()}",
        "struct A<T>{b:B<T>} enum B<T>{Empty V(a:A<T>)} fn main(){let x=B::<Int>.Empty()}",
        "struct A{b:B<Int>} struct B<T>{a:A} fn main(){}",
        "enum A<T>{E V(v:Result<T,A<T>>)} fn main(){let x=A::<Int>.E()}",
        "struct Box<T>{v:T} fn main(){let x=Optional<Box<Int,Bool>>.None()}",
        "struct Box{v:Int} fn main(){let x=Box::<Int>(v:1)}",
        "fn f<T>(v:T)->T{return v} fn main(){let x: f<Int>=1}",
        "struct Box<T>{v:T} type Alias=distinct Box<Int> fn main(){}",
        "struct Box<T>{v:T} fn f<T>(v:T)->T{return T(v)} fn main(){let x=f::<Box<Int>>(Box::<Int>(v:1))}",
        "struct Box<T>{v:T} fn main(){let x=Box::<Int>(v:1) if false{let y=Box::<Bool>(v:1)}}",
    ]{assert!(check(src).is_err(),"unexpected acceptance: {src}");}
}

#[test]
fn generic_aggregate_specializations_respect_finite_layout_and_expansion() {
    let valid="struct Pair<T>{a:T b:T} struct Quad<T>{a:Pair<T> b:Pair<T>} struct Eight<T>{a:Quad<T> b:Quad<T>} fn main(){let x:Eight<Int>=Eight::<Int>(a:Quad::<Int>(a:Pair::<Int>(a:1,b:2),b:Pair::<Int>(a:3,b:4)),b:Quad::<Int>(a:Pair::<Int>(a:5,b:6),b:Pair::<Int>(a:7,b:8)))}";
    check(valid).unwrap();
    let too_large="struct Pair<T>{a:T b:T} struct Quad<T>{a:Pair<T> b:Pair<T>} struct Eight<T>{a:Quad<T> b:Quad<T>} fn main(){let x=Optional<Eight<Int>>.None()}";
    assert_eq!(check(too_large).unwrap_err().code, "TYPE-011");
    let phantom="struct Tag<T>{flag:Bool} struct Pair<T>{a:T b:T} struct Quad<T>{a:Pair<T> b:Pair<T>} struct Eight<T>{a:Quad<T> b:Quad<T>} fn main(){let x=Tag::<Optional<Eight<Int>>>(flag:true)}";
    assert_eq!(check(phantom).unwrap_err().code, "TYPE-011");
    let phantom="struct Tag<T>{flag:Bool} struct Bad<T>{v:Missing} fn main(){let x=Tag::<Bad<Int>>(flag:true)}";
    assert_eq!(check(phantom).unwrap_err().code, "TYPE-001");
    let at_depth = format!(
        "struct Box<T>{{value:T}} fn marker<T>(){{}} fn main(){{marker::<{}Int{}>()}}",
        "Box<".repeat(64),
        ">".repeat(64)
    );
    check(&at_depth).unwrap();
    let past_depth = format!(
        "struct Box<T>{{value:T}} fn marker<T>(){{}} fn main(){{marker::<{}Int{}>()}}",
        "Box<".repeat(65),
        ">".repeat(65)
    );
    assert_eq!(check(&past_depth).unwrap_err().code, "TYPE-011");
    let cycle = "enum E<T>{Empty V(v:Optional<E<T>>)} fn main(){let x=E::<Int>.Empty()}";
    assert_eq!(check(cycle).unwrap_err().code, "TYPE-011");
    let grow =
        "struct Grow<T>{child:Grow<Optional<T>>} fn main(){let x=Optional<Grow<Int>>.None()}";
    let error = check(grow).unwrap_err();
    assert_eq!(error.code, "GEN-001");
    assert!(error.render("test", grow).contains("expansion exceeds"));
    let grow =
        "struct Grow<T>{child:Grow<Result<T,T>>} fn main(){let x=Optional<Grow<Int>>.None()}";
    let error = check(grow).unwrap_err();
    assert_eq!(error.code, "GEN-001");
    assert!(error.render("test", grow).contains("2048"));
    let mut src = "struct Tag<T>{flag:Bool}".to_owned();
    for i in 0..129 {
        src.push_str(&format!("type Id{i}=distinct Int "));
    }
    src.push_str("fn main(){");
    for i in 0..129 {
        src.push_str(&format!("let x{i}=Tag::<Id{i}>(flag:true) "));
    }
    src.push('}');
    let valid = src.replace("let x128=Tag::<Id128>(flag:true) ", "");
    assert!(check(&valid).is_ok());
    let e = check(&src).unwrap_err();
    assert_eq!(e.code, "GEN-001");
    assert!(e
        .render("test", &src)
        .contains("aggregate specializations (limit 128)"));
}

#[test]
fn bounded_reference_parameters_are_statically_checked() {
    for src in [
        "fn read(p:&Int)->Int{return *p} fn main(){let n=1 let a=read(&n)}",
        "fn bump(p:&mut Int){*p+=1} fn main(){var n=1 bump(&mut n) bump(&mut n)}",
        "fn both(a:&Int,b:&Int,c:Int)->Int{return *a+*b+c} fn main(){let n=2 let x=both(&n,&n,n)}",
        "fn update(a:&mut Int,b:&mut Int){*a=*b; *b=3} fn main(){var a=1 var b=2 update(&mut a,&mut b)}",
        "struct P{x:Int} fn copy(p:&P)->P{return *p} fn replace(p:&mut P,n:Int){*p=P(x:n)} fn main(){var p=P(x:1) let q=copy(&p) replace(&mut p,q.x)}",
        "fn copy<T>(p:&T)->T{return *p} fn set<T>(p:&mut T,v:T){*p=v} fn main(){var a=Optional<Int>.None() let b=copy::<Optional<Int>>(&a) set::<Optional<Int>>(&mut a,b)}",
        "fn read(p:&Int)->Int{return *p} fn use(n:Int)->Int{return read(&n)} fn main(){let n=use(1)}",
        "fn get(p:&mut Int)->Int{*p+=1 return *p} fn read(p:&Int)->Int{return *p} fn combine(a:Int,b:Int)->Int{return a+b} fn main(){var x=1 let a=combine(get(&mut x),read(&x))}",
        "fn get(p:&mut Int)->Int{*p+=1 return *p} fn both(a:&Int,b:Int)->Int{return *a+b} fn main(){let x=1 var y=1 let a=both(&x,get(&mut y))}",
        "fn read(p:&Int)->Int{return *p} fn f(p:&Int)->Int{let copy=*p return read(&copy)} fn main(){let x=1 let n=f(&x)}",
        "fn f(p:&Int)->Int{if true{let p=2 return p}else{return *p}} fn main(){let x=1 let y=f(&x)}",
        "fn main(){let x=1 let p=&x}",
        "fn main(){var x=1 let p=&mut x}",
    ] {check(src).unwrap_or_else(|e|panic!("{src}: {}",e.render("test",src)));}
    for src in [
        "fn f(p:&Int){} fn main(){f(1)}",
        "fn f(p:Int){} fn main(){let x=1 f(&x)}",
        "fn f(p:&mut Int){} fn main(){let x=1 f(&mut x)}",
        "fn f(p:&mut Int){} fn main(){var x=1 f(&x)}",
        "fn f(p:&Int){} fn main(){var x=1 f(&mut x)}",
        "fn f(p:&Int){} fn main(){let x=true f(&x)}",
        "fn f(p:&UInt8){} fn main(){let x:Int8=1 f(&x)}",
        "type A=distinct Int type B=distinct Int fn f(p:&A){} fn main(){let x=B(1) f(&x)}",
        "fn f(p:&Unit){} fn main(){}",
        "fn f(p:&&Int){} fn main(){}",
        "fn f(p:&mut &Int){} fn main(){}",
        "fn main(){let x=1 let p:&Int=&x}",
        "fn main(){let x=1 let y=*x}",
        "fn main(){var x=1; *x=2}",
        "fn f(p:&Int)->&Int{return p} fn main(){}",
        "fn f(p:&Int)->Int{return p} fn main(){}",
        "fn f(p:&Int){let q=p} fn main(){}",
        "fn f(p:&Int){let q=&p} fn main(){}",
        "fn f(p:&Int){*p=2} fn main(){}",
        "fn f(p:&Int){*p+=2} fn main(){}",
        "fn f(p:&mut Int){p=1} fn main(){}",
        "fn f(p:&mut Int){*p=false} fn main(){}",
        "fn f(p:&mut Bool){*p+=1} fn main(){}",
        "fn f(p:&mut UInt8){*p=256} fn main(){}",
        "fn f(p:&Int){let x=p==p} fn main(){}",
        "fn f(p:&Int){let x=Int(p)} fn main(){}",
        "fn f(p:&Int){let x=p+1} fn main(){}",
        "fn f(p:&Int){let x=*p+1} fn main(){f(&missing)}",
        "fn f(p:&Int){} fn g(p:&Int){f(p)} fn main(){}",
        "fn f(p:&Int){} fn g(p:&Int){f(&p)} fn main(){}",
        "fn f(p:&mut Int){} fn g(p:&mut Int){f(&mut p)} fn main(){}",
        "fn f(p:&mut Int){} fn g(p:Int){f(&mut p)} fn main(){}",
        "fn f(p:&Int){} fn g(p:&Int){f(&*p)} fn main(){}",
        "fn f(p:&Int){} fn main(){f(&1)}",
        "fn f(p:&Int){} fn g()->Int{return 1} fn main(){f(&g())}",
        "struct P{x:Int} fn f(p:&Int){} fn main(){let p=P(x:1) f(&p.x)}",
        "struct P{x:Int} fn f(p:&mut P){(*p).x=2} fn main(){}",
        "struct P{x:&Int} fn main(){}",
        "enum E{V(p:&Int)} fn main(){}",
        "struct P<T>{x:T} fn main(){let x=P::<&Int>(x:1)}",
        "fn f<T>(p:T){} fn main(){let x=1 f::<&Int>(&x)}",
        "fn f(p:Optional<&Int>){} fn main(){}",
        "fn f(p:&Int){let x=Optional<Int>.Some(value:p)} fn main(){}",
        "fn f(p:&Int){let x=1 match p{None=>{} Some(v)=>{}}} fn main(){}",
        "fn f(a:&mut Int,b:&mut Int){} fn main(){var x=1 f(&mut x,&mut x)}",
        "fn f(a:&Int,b:&mut Int){} fn main(){var x=1 f(&x,&mut x)}",
        "fn f(a:&mut Int,b:&Int){} fn main(){var x=1 f(&mut x,&x)}",
        "fn f(a:&mut Int,b:Int){} fn main(){var x=1 f(&mut x,x)}",
        "fn f(a:Int,b:&mut Int){} fn main(){var x=1 f(x,&mut x)}",
        "fn get(p:&mut Int)->Int{*p+=1 return *p} fn f(a:&Int,b:Int){} fn main(){var x=1 f(&x,get(&mut x))}",
        "fn get(p:&mut Int)->Int{*p+=1 return *p} fn f(a:Int,b:&Int){} fn main(){var x=1 f(get(&mut x),&x)}",
        "fn get(p:&Int)->Int{return *p} fn f(a:&mut Int,b:Int){} fn main(){var x=1 f(&mut x,get(&x))}",
        "fn get(p:&mut Int)->Int{*p+=1 return *p} fn f(a:&mut Int,b:Int){} fn main(){var x=1 f(&mut x,get(&mut x))}",
        "fn get(p:&mut Int)->Int{*p+=1 return *p} fn f(a:&Int,b:Bool){} fn main(){var x=1 f(&x,false && get(&mut x)>0)}",
        "struct P{x:Int} fn f(a:&mut P,b:Int){} fn main(){var p=P(x:1) f(&mut p,p.x)}",
        "struct P{x:Int} fn f(a:&mut Int,b:P){} fn main(){var x=1 f(&mut x,P(x:x))}",
        "fn f<T>(a:&mut T,b:T){} fn main(){var x=1 f::<Int>(&mut x,x)}",
    ] {assert!(check(src).is_err(),"unexpected acceptance: {src}");}
}

#[test]
fn affine_owned_values_are_consumed_and_joined() {
    for src in [
        "fn main(){let a=own(1) let b=a let n=take(b)}",
        "fn pass(v:Owned<Int>)->Owned<Int>{return v} fn main(){let a=own(1) let b=pass(a) let n=take(b)}",
        "fn pass<T>(v:Owned<T>)->Owned<T>{return v} fn main(){let a=own(UInt8(255)) let b=pass::<UInt8>(a) let n=take(b)}",
        "type Id=distinct UInt64 fn main(){let a:Owned<Id>=own(Id(1)) let n=unwrap(take(a))}",
        "fn main(){var a=own(1) let n=take(a) a=own(2) a=a let m=take(a)}",
        "fn main(){let a=own(1) if true{let n=take(a)}else{let n=take(a)}}",
        "fn f(flag:Bool)->Int{let a=own(1) if flag{return take(a)} return take(a)} fn main(){let n=f(false)}",
        "fn main(){var a=own(1) let n=take(a) if true{a=own(2)}else{a=own(3)} let m=take(a)}",
        "enum E{A B} fn f(e:E)->Int{let a=own(1) match e{A=>{return take(a)} B=>{}} return take(a)} fn main(){let n=f(E.A())}",
        "fn main(){var a=own(1) var i=0 while i<3{let v=take(a) a=own(v+1) i+=1} let n=take(a)}",
        "fn main(){var i=0 while i<3{let a=own(i) let n=take(a) i+=1}}",
        "fn f(flag:Bool)->Int{let a=own(1) while flag{return take(a)} return take(a)} fn main(){let n=f(false)}",
        "fn main(){var a=own(1) let n=take(a) while false{a=own(2) let m=take(a)} a=own(3) let k=take(a)}",
        "fn main(){let a=own(true) let b=false && take(a)}",
        "fn main(){let a=own(1) if true{let a=own(2) let n=take(a)} let m=take(a)}",
        "fn main(){let a=take(own(1)) let b=own(a) let c=take(b)}",
        "fn main(){let a:Owned<Int64>=own(1) let b=take(a)}",
    ]{check(src).unwrap_or_else(|e|panic!("{src}: {}",e.render("test",src)));}
    for src in [
        "fn main(){let a=own(1) let b=a let c=a}",
        "fn main(){let a=own(1) let b=take(a) let c=take(a)}",
        "fn f(a:Owned<Int>){} fn main(){let a=own(1) f(a) f(a)}",
        "fn f(a:Owned<Int>,b:Owned<Int>){} fn main(){let a=own(1) f(a,a)}",
        "fn f(a:Int,b:Int){} fn main(){let a=own(1) f(take(a),take(a))}",
        "fn f(a:Owned<Int>)->Owned<Int>{let x=a return a} fn main(){}",
        "fn main(){var a=own(1) let v=take(a) a=a}",
        "fn main(){let a=own(1) let n=take(a) a=own(2)}",
        "fn main(){var a=own(1) a+=own(1)}",
        "fn main(){let a=own(1) let x=take(a)+take(a)}",
        "fn main(){let a=own(1) if true{let n=take(a)} let m=take(a)}",
        "fn main(){let a=own(1) if false{let n=take(a)}else{} let m=take(a)}",
        "fn main(){var a=own(1) let n=take(a) if true{a=own(2)} let m=take(a)}",
        "fn main(){let a=own(true) let v=false && take(a) let x=take(a)}",
        "fn main(){let a=own(true) let v=true || take(a) let x=take(a)}",
        "fn main(){let a=own(true) let v=take(a) && take(a)}",
        "fn main(){let a=own(1) while false{let n=take(a)}}",
        "fn main(){let a=own(true) while take(a){}}",
        "fn main(){var a=own(1) let n=take(a) while false{a=own(2)} let m=take(a)}",
        "fn main(){var a=own(1) while true{let n=take(a) if false{a=own(2)}}}",
        "enum E{A B} fn main(){let a=own(1) match E.A(){A=>{let n=take(a)} B=>{}} let m=take(a)}",
        "enum E{A B} fn main(){var a=own(1) let n=take(a) match E.A(){A=>{a=own(2)} B=>{}} let m=take(a)}",
        "fn main(){let a=own(1) let b=own(a)}",
        "fn main(){let a=take(1)}",
        "fn main(){let a:Owned<Bool>=own(1)}",
        "fn main(){let a:Owned<UInt8>=own(255)}",
        "fn main(){let a=own(1) let b=Int(a)}",
        "fn main(){let a=own(1) let b=unwrap(a)}",
        "fn main(){let a=own(1) let b=a==a}",
        "import std.io fn main(){let a=own(1) io.println(a)}",
        "fn main(){let a=own(1) let b=a.value}",
        "struct P{x:Int} fn main(){let a=own(P(x:1))}",
        "struct P{x:Owned<Int>} fn main(){}",
        "enum E{V(v:Owned<Int>)} fn main(){}",
        "fn main(){let x=Optional<Owned<Int>>.None()}",
        "fn main(){let x=Result<Int,Owned<Int>>.Ok(value:1)}",
        "fn f<T>(){} fn main(){f::<Owned<Int>>()}",
        "struct Tag<T>{flag:Bool} fn main(){let a=Tag::<Owned<Int>>(flag:true)}",
        "fn f(a:Owned<Owned<Int>>){} fn main(){}",
        "fn f(a:Owned<Unit>){} fn main(){}",
        "fn f(a:Owned<Missing>){} fn main(){}",
        "fn f(a:&Owned<Int>){} fn main(){}",
        "fn f(a:&mut Owned<Int>){} fn main(){}",
        "fn f(a:&Int){} fn main(){let a=own(1) f(&a)}",
        "fn f(a:&Int){} fn main(){let a=own(1) let n=take(a) f(&a)}",
        "fn f(a:&mut Int){} fn main(){var a=own(1) let n=take(a) f(&mut a)}",
        "fn own(a:Int){} fn main(){}",
        "fn take(a:Int){} fn main(){}",
        "struct Owned{x:Int} fn main(){}",
        "fn f<T>(x:T)->T{return x} fn main(){let a=own(1) let b=f::<Int>(a)}",
    ]{assert!(check(src).is_err(),"unexpected acceptance: {src}");}
}

#[test]
fn arena_boxes_are_affine_and_cannot_escape_into_copy_types() {
    for src in [
        "fn main(){let a=allocate(42) let b=a let n=extract(b)}",
        "fn pass(a:ArenaBox<Int>)->ArenaBox<Int>{return a} fn main(){let a=pass(allocate(42)) drop(a)}",
        "fn f<T>(a:ArenaBox<T>)->T{return extract(a)} fn main(){let x=f::<UInt8>(allocate(UInt8(255)))}",
        "type Id=distinct UInt64 fn main(){let x:ArenaBox<Id>=allocate(Id(42)) let n=unwrap(extract(x))}",
        "fn main(){let a=allocate(42) if true{drop(a)}else{drop(a)}}",
        "fn f(flag:Bool,a:ArenaBox<Int>)->Int{if flag{return extract(a)} return 2} fn main(){let n=f(false,allocate(1))}",
        "fn main(){var a=allocate(1) a=allocate(2) a=a let n=extract(a) a=allocate(n) drop(a)}",
        "fn main(){var a=allocate(1) var n=0 while n<10{let x=extract(a) a=allocate(x+1) n+=1} drop(a)}",
        "fn main(){let n=extract(allocate(42)) drop(allocate(n))}",
        "enum E{A B} fn main(){match E.A(){A=>{let a=allocate(1)} B=>{let b=allocate(2)}}}",
        "fn main(){let a=allocate(\"string\") let s=extract(a)}",
    ]{check(src).unwrap_or_else(|e|panic!("{src}: {}",e.render("test",src)));}
    for src in [
        "fn main(){let a=allocate(1) let b=a let c=a}",
        "fn main(){let a=allocate(1) drop(a) drop(a)}",
        "fn main(){let a=allocate(1) let b=extract(a) let c=extract(a)}",
        "fn f(a:ArenaBox<Int>,b:ArenaBox<Int>){} fn main(){let a=allocate(1) f(a,a)}",
        "fn f(a:ArenaBox<Int>){} fn main(){let a=allocate(1) f(a) f(a)}",
        "fn f(a:ArenaBox<Int>)->ArenaBox<Int>{let b=a return a} fn main(){}",
        "fn main(){let a=allocate(1) if false{drop(a)} drop(a)}",
        "fn main(){let a=allocate(1) while true{drop(a)}}",
        "fn main(){let a=allocate(true) while extract(a){}}",
        "fn main(){let a=allocate(true) let b=false&&extract(a) drop(a)}",
        "enum E{A B} fn main(){let a=allocate(1) match E.A(){A=>{drop(a)} B=>{}} drop(a)}",
        "fn main(){var a=allocate(1) drop(a) a=a}",
        "fn main(){let a=allocate(1) a=allocate(2)}",
        "fn main(){let a:ArenaBox<Bool>=allocate(1)}",
        "fn main(){let a:ArenaBox<UInt8>=allocate(1)}",
        "fn main(){let a=extract(1)}",
        "fn main(){drop(1)}",
        "fn main(){let a=own(1) drop(a)}",
        "fn main(){let a=allocate(1) let b=take(a)}",
        "fn main(){let a=allocate(1) let b=own(a)}",
        "fn main(){let a=own(1) let b=allocate(a)}",
        "fn main(){let a=allocate(1) let b=allocate(a)}",
        "fn main(){let a=allocate(1) let b=Int(a)}",
        "fn main(){let a=allocate(1) let b=unwrap(a)}",
        "fn main(){let a=allocate(1) let c=a==a}",
        "fn main(){let a=allocate(1) let b=a.value}",
        "import std.io fn main(){let a=allocate(1) io.println(a)}",
        "fn main(){allocate(1)}",
        "struct P{x:Int} fn main(){let a=allocate(P(x:1))}",
        "struct P{x:ArenaBox<Int>} fn main(){}",
        "enum E{V(x:ArenaBox<Int>)} fn main(){}",
        "fn main(){let a=Optional<ArenaBox<Int>>.None()}",
        "fn main(){let a=Result<Int,ArenaBox<Int>>.Ok(value:1)}",
        "fn f<T>(){} fn main(){f::<ArenaBox<Int>>()}",
        "struct Tag<T>{v:Int} fn main(){let a=Tag::<ArenaBox<Int>>(v:1)}",
        "fn f(x:ArenaBox<ArenaBox<Int>>){} fn main(){}",
        "fn f(x:ArenaBox<Owned<Int>>){} fn main(){}",
        "fn f(x:Owned<ArenaBox<Int>>){} fn main(){}",
        "fn f(x:ArenaBox<Unit>){} fn main(){}",
        "fn f(x:ArenaBox<Missing>){} fn main(){}",
        "fn f(x:&ArenaBox<Int>){} fn main(){}",
        "fn f(x:&mut ArenaBox<Int>){} fn main(){}",
        "fn f(x:&Int){} fn main(){let a=allocate(1) f(&a)}",
        "fn f(x:&Int){} fn main(){let a=allocate(1) drop(a) f(&a)}",
        "fn allocate(x:Int){} fn main(){}",
        "fn extract(x:Int){} fn main(){}",
        "fn drop(x:Int){} fn main(){}",
        "struct ArenaBox{x:Int} fn main(){}",
    ] {
        assert!(check(src).is_err(), "unexpected acceptance: {src}");
    }
}

#[test]
fn typed_recoverable_effects_are_declared_handled_and_propagated() {
    for src in [
        "type E=distinct Int fn f()->Int throws E{throw E(1)} fn main(){try{let x=f()}catch E as e{let n=unwrap(e)}}",
        "type E=distinct Int fn f() throws E{} fn main(){try{f()}catch E{}}",
        "type E=distinct Int type F=distinct String fn f(flag:Bool)->Int throws E,F{if flag{throw E(1)}else{throw F(\"bad\")}} fn main(){try{let x=f(true)}catch E{} catch F as e{let s=unwrap(e)}}",
        "type E=distinct Int fn f() throws E{throw E(1)} fn g() throws E{f()} fn main(){try{g()}catch E{}}",
        "type E=distinct Int fn f() throws E{throw E(1)} fn main(){try{try{f()}catch E as e{throw e}}catch E{}}",
        "type E=distinct Int type F=distinct Bool fn f() throws E,F{throw E(1)} fn g() throws F{try{f()}catch E{}} fn main(){try{g()}catch F{}}",
        "type E=distinct Int fn f<T>(e:T) throws T{throw e} fn main(){try{f::<E>(E(2))}catch E{}}",
        "type E=distinct Int fn f<T>(e:T) throws T{throw e} fn g<T>(e:T){try{f::<T>(e)}catch T as v{}} fn main(){g::<E>(E(2))}",
        "type E=distinct Int fn f()->Int throws E{return 2} fn g()->Int{try{return f()}catch E{return 3}} fn main(){let n=g()}",
        "type E=distinct Int struct P{n:Int} fn f()->Int throws E{throw E(1)} fn g()->P{try{return P(n:f())}catch E{return P(n:1)}} fn main(){let x=g()}",
        "type E=distinct Int struct P{n:Int} fn f(p:P)->Int throws E{return p.n} fn main(){try{let n=f(P(n:1))}catch E{}}",
        "type E=distinct Int fn f()->Bool throws E{return true} fn main(){try{let n=false&&f()}catch E{}}",
    ]{check(src).unwrap_or_else(|e|panic!("{src}: {}",e.render("test",src)));}
    for src in [
        "type E=distinct Int fn main(){throw E(1)}",
        "type E=distinct Int fn f() throws E{throw E(1)} fn main(){f()}",
        "type E=distinct Int fn f() throws E{throw E(1)} fn g(){f()} fn main(){}",
        "type E=distinct Int type F=distinct Int fn f() throws E{throw F(1)} fn main(){}",
        "type E=distinct Int fn main() throws E{throw E(1)}",
        "fn f() throws Int{throw 1} fn main(){}",
        "fn f() throws Missing{} fn main(){}",
        "struct E{x:Int} fn f() throws E{throw E(x:1)} fn main(){}",
        "enum E{V} fn f() throws E{throw E.V()} fn main(){}",
        "type E=distinct Int fn f() throws E,E{} fn main(){}",
        "type E=distinct Int fn f() throws E,{} fn main(){}",
        "type E=distinct Int fn f() throws E{throw 1} fn main(){}",
        "type E=distinct Int fn f() throws E{throw} fn main(){}",
        "type E=distinct Int fn main(){try{throw E(1)}}",
        "type E=distinct Int fn main(){try{throw E(1)}catch E{}catch E{}}",
        "type E=distinct Int type F=distinct Int fn main(){try{throw E(1)}catch F{}}",
        "type E=distinct Int fn main(){try{}catch E{}}",
        "type E=distinct Int fn main(){try{throw E(1)}catch Int{}}",
        "type E=distinct Int fn main(){try{throw E(1)}catch _{}}",
        "type E=distinct Int fn main(){try{throw E(1)}catch E as e{let x:Int=e}}",
        "type E=distinct Int fn main(){try{throw E(1)}catch E as e{e=E(2)}}",
        "type E=distinct Int fn main(){try{throw E(1)}catch E as e{} let x=e}",
        "type E=distinct Int fn main(){try{throw E(1)}catch E as e{throw e}}",
        "type E=distinct Int type F=distinct Int fn f() throws E,F{throw E(1)} fn main(){try{f()}catch E{}}",
        "type E=distinct Int type F=distinct Int fn f() throws E,F{throw E(1)} fn main(){try{f()}catch E{throw F(1)} catch F{}}",
        "type E=distinct Int type F=distinct Int fn f() throws E{try{throw E(1)}catch E{throw F(1)}} fn main(){}",
        "type E=distinct Int fn f()->Int{try{throw E(1)}catch E{}} fn main(){}",
        "type E=distinct Int fn f()->Int throws E{if true{throw E(1)}} fn main(){}",
        "type E=distinct Int fn f() throws E{throw E(1) let x=1} fn main(){}",
        "type E=distinct Int fn f() throws E{} fn main(){try{f()}finally{}}",
        "type E=distinct Int fn f<T>(x:T) throws T{throw x} fn main(){try{f::<Int>(1)}catch E{}}",
        "type E=distinct Int struct P{x:Int} fn f()->P throws E{return P(x:1)} fn main(){}",
        "type E=distinct Int fn f(a:&Int) throws E{} fn main(){}",
        "type E=distinct Int fn f(a:&Int){} fn g() throws E{} fn main(){}",
        "type E=distinct Int fn f(a:Owned<Int>){} fn g() throws E{} fn main(){}",
        "type E=distinct Int fn f()->ArenaBox<Int>{return allocate(1)} fn g() throws E{} fn main(){}",
        "type E=distinct Int fn g()->Int throws E{throw E(1)} fn f(a:ArenaBox<Int>,b:Int){} fn main(){try{f(allocate(1),g())}catch E{}}",
        "type E=distinct Int fn f<T>(a:T) throws E{} fn main(){let a=own(1) try{f::<Int>(take(a))}catch E{}}",
        "type E=distinct Int fn f()->Unit throws E{throw E(1)} fn main(){let a=f()}",
    ]{assert!(check(src).is_err(),"unexpected acceptance: {src}");}
}

#[test]
fn finalizers_allow_only_non_escaping_completion() {
    for src in [
        "fn main(){try{}finally{}}",
        "type E=distinct Int fn main(){try{throw E(1)}catch E{}finally{}}",
        "type E=distinct Int fn f()->Int throws E{try{throw E(1)}finally{}} fn main(){try{let x=f()}catch E{}}",
        "fn f()->Int{try{return 4}finally{let x=1}} fn main(){let a=f()}",
        "type E=distinct Int fn f()->Int{try{throw E(1)}catch E{return 7}finally{}} fn main(){let a=f()}",
        "type E=distinct Int fn f() throws E{try{}finally{try{throw E(1)}catch E{}}} fn main(){try{f()}catch E{}}",
        "type E=distinct Int fn f() throws E{try{throw E(1)}finally{try{throw E(2)}catch E{}}} fn main(){try{f()}catch E{}}",
        "type E=distinct Int fn f<T>(e:T) throws T{try{throw e}finally{}} fn main(){try{f::<E>(E(1))}catch E{}}",
        "struct P{x:Int} fn f()->P{try{return P(x:42)}finally{let n=1}} fn main(){let p=f()}",
        "fn g()->Int{return 1} fn f()->Int{try{return 2}finally{let x=g()}} fn main(){let n=f()}",
        "fn main(){var n=0 while n<2{try{n+=1}finally{let x=n}}}",
        "type E=distinct Int fn main(){try{}finally{try{throw E(1)}catch E{}finally{}}}",
        "type E=distinct Int fn f() throws E{try{throw E(1)}catch E as e{throw e}finally{}} fn main(){try{f()}catch E{}}",
    ]{check(src).unwrap_or_else(|e|panic!("{src}: {}",e.render("test",src)));}
    for src in [
        "fn main(){try{}}",
        "fn main(){finally{}}",
        "fn main(){try{}finally{}finally{}}",
        "type E=distinct Int fn main(){try{}finally{}catch E{}}",
        "fn main(){try{}finally}",
        "fn main(){try{}finally{return;}}",
        "fn f()->Int{try{return 1}finally{return 2}} fn main(){}",
        "fn main(){try{}finally{if false{return;}}}",
        "fn main(){try{}finally{while false{return;}}}",
        "enum V{A} fn main(){try{}finally{match V.A(){A=>{return;}}}}",
        "type E=distinct Int fn main(){try{}finally{try{throw E(1)}catch E{return;}}}",
        "fn main(){try{}finally{try{return;}finally{}}}",
        "fn main(){try{}finally{try{}finally{return;}}}",
        "type E=distinct Int fn main(){try{}finally{throw E(1)}}",
        "type E=distinct Int fn f() throws E{try{}finally{throw E(1)}} fn main(){}",
        "type E=distinct Int fn main(){try{try{}finally{throw E(1)}}catch E{}}",
        "type E=distinct Int fn f() throws E{} fn main(){try{}finally{f()}}",
        "type E=distinct Int fn f() throws E{} fn g() throws E{try{}finally{if false{f()}}} fn main(){}",
        "type E=distinct Int fn main(){try{}finally{try{throw E(1)}catch E as e{throw e}}}",
        "type E=distinct Int type F=distinct Int fn f() throws E,F{} fn main(){try{}finally{try{f()}catch E{}}}",
        "type E=distinct Int fn main(){try{throw E(1)}finally{}}",
        "type E=distinct Int fn f()->Int{try{throw E(1)}catch E{}finally{}} fn main(){}",
        "fn f()->Int{try{}finally{}} fn main(){}",
        "fn f()->Int{try{return 1}finally{} let x=2} fn main(){}",
        "fn main(){try{let x=1}finally{let y=x}}",
        "type E=distinct Int fn main(){try{throw E(1)}catch E as e{}finally{let y=e}}",
        "type E=distinct Int fn main(){try{}catch E{}finally{}}",
        "type E=distinct Int fn main(){try{throw E(1)}catch E{}catch E{}finally{}}",
        "fn f(x:&Int){} fn main(){try{}finally{}}",
    ]{assert!(check(src).is_err(),"unexpected acceptance: {src}");}
}
#[test]
fn finalizer_pending_state_is_counted_in_frame_budget() {
    let mut src="struct Full{a:Int b:Int c:Int d:Int e:Int f:Int g:Int h:Int} fn make()->Full{return Full(a:1,b:2,c:3,d:4,e:5,f:6,g:7,h:8)} fn main(){".to_owned();
    for i in 0..255 {
        src.push_str(&format!("let v{i}=make() "));
    }
    for _ in 0..5 {
        src.push_str("try{}finally{} ");
    }
    src.push_str("let n=1}");
    let ir = check(&src).unwrap();
    let main = &ir.functions[ir.main];
    assert_eq!(main.locals + main.scratch, 4096);
    src.pop();
    src.push_str(" try{}finally{}}");
    assert_eq!(check(&src).unwrap_err().code, "TYPE-007");
}

#[test]
fn exceptional_resource_cleanup_restricts_unmodeled_affine_effect_paths() {
    for src in [
        "type E=distinct Int fn f() throws E{let a=allocate(1) throw E(2)} fn main(){try{f()}catch E{let a=allocate(3)}}",
        "type E=distinct Int fn f()->Int throws E{let a=allocate(1) return 42} fn main(){try{let x=f()}catch E{}}",
        "type E=distinct Int fn f() throws E{let a=allocate(1)} fn main(){try{f()}catch E{}}",
        "type E=distinct Int fn f()->Int throws E{let a=allocate(1) try{return 42}finally{let b=allocate(2)}} fn main(){try{let x=f()}catch E{}}",
        "type E=distinct Int fn main(){let a=allocate(1) try{throw E(2)}catch E{}finally{let b=allocate(3)} let n=extract(a)}",
        "type E=distinct Int fn main(){try{let a=allocate(1) throw E(extract(a))}catch E as e{let n=unwrap(e)}}",
        "type E=distinct Int fn fail()->Int throws E{throw E(1)} fn main(){try{let a=allocate(1) let x=fail()}catch E{}}",
        "type E=distinct Int fn main(){try{var a=allocate(1) a=allocate(2) drop(a) throw E(2)}catch E{let a=allocate(3) drop(a)}}",
        "type E=distinct Int fn main(){try{let a=allocate(1) if true{drop(a)} throw E(2)}catch E{}}",
        "type E=distinct Int fn main(){try{let x=own(1) let y=take(x) throw E(y)}catch E{}}",
        "type E=distinct Int fn main(){try{throw E(1)}catch E{}finally{let a=allocate(2) try{let b=allocate(3) throw E(4)}catch E{} let n=extract(a)}}",
        "type E=distinct Int fn local()->Int{let a=allocate(1) return extract(a)} fn f(n:Int) throws E{throw E(n)} fn main(){try{f(local())}catch E{}}",
        "type E=distinct Int fn main(){var a=allocate(1) try{}finally{} a=allocate(2) drop(a)}",
        "type E=distinct Int fn main(){let a=own(1) try{}finally{} let n=take(a)}",
    ]{check(src).unwrap_or_else(|e|panic!("{src}: {}",e.render("test",src)));}
    for src in [
        "type E=distinct Int fn f()->Int throws E{throw E(1)} fn main(){try{let a=allocate(f())}catch E{}}",
        "type E=distinct Int fn f()->Int throws E{throw E(1)} fn main(){try{let a=own(f())}catch E{}}",
        "type E=distinct Int fn f()->Int throws E{throw E(1)} fn g(a:Int,b:Int){} fn main(){try{g(extract(allocate(1)),f())}catch E{}}",
        "type E=distinct Int fn f()->Int throws E{throw E(1)} fn g(a:Int,b:Int){} fn main(){try{let a=allocate(1) g(f(),extract(a))}catch E{}}",
        "type E=distinct Int fn f()->Int throws E{throw E(1)} fn main(){try{let a=allocate(1) let n=extract(a)+f()}catch E{}}",
        "type E=distinct Int fn f()->Int throws E{throw E(1)} fn main(){try{let a=own(1) let n=f()+take(a)}catch E{}}",
        "type E=distinct Int fn f()->Bool throws E{throw E(1)} fn main(){try{let a=allocate(true) let n=false&&extract(a)&&f()}catch E{}}",
        "type E=distinct Int fn f()->Int throws E{throw E(1)} struct P{x:Int y:Int} fn main(){try{let a=P(x:extract(allocate(1)),y:f())}catch E{}}",
        "type E=distinct Int fn f()->Int throws E{throw E(1)} fn main(){try{let a=allocate(1) throw E(extract(a)+f())}catch E{}}",
        "type E=distinct Int fn f()->Int throws E{throw E(1)} fn main(){try{let a=allocate(1) try{let x=f()}finally{drop(a)}}catch E{}}",
        "type E=distinct Int fn main(){let a=allocate(1) try{drop(a)}finally{}}",
        "type E=distinct Int fn main(){let a=allocate(1) try{throw E(2)}catch E{drop(a)}}",
        "type E=distinct Int fn main(){let a=allocate(1) try{throw E(2)}catch E{}finally{drop(a)}}",
        "type E=distinct Int fn main(){var a=allocate(1) try{a=allocate(2)}finally{}}",
        "type E=distinct Int fn main(){var a=allocate(1) try{throw E(2)}catch E{a=allocate(3)}}",
        "type E=distinct Int fn main(){var a=allocate(1) try{}finally{a=allocate(3)}}",
        "type E=distinct Int fn main(){let a=own(1) try{let n=take(a)}finally{}}",
        "type E=distinct Int fn main(){try{let a=allocate(1) try{drop(a)}finally{}}finally{}}",
        "type E=distinct Int fn main(){try{throw E(1)}catch E{let a=allocate(2) try{drop(a)}finally{}}}",
        "type E=distinct Int fn main(){try{}finally{let a=allocate(2) try{drop(a)}finally{}}}",
        "type E=distinct Int fn f(a:ArenaBox<Int>){} fn g() throws E{} fn main(){}",
        "type E=distinct Int fn f(a:Owned<Int>){} fn g() throws E{} fn main(){}",
        "type E=distinct Int fn f()->ArenaBox<Int>{return allocate(1)} fn g() throws E{} fn main(){}",
        "type E=distinct Int fn f()->Owned<Int>{return own(1)} fn g() throws E{} fn main(){}",
        "type E=distinct Int fn f(a:&Int){} fn g() throws E{} fn main(){}",
        "type E=distinct Int fn f(a:&mut Int) throws E{} fn main(){}",
        "type E=distinct Int fn main(){try{let a=allocate(1) let b=a let c=extract(a)}finally{}}",
    ]{assert!(check(src).is_err(),"unexpected acceptance: {src}");}
}

#[test]
fn strict_manifest_parser_and_source_import_are_deny_by_default() {
    use xeo_compiler::{check_with_manifest, manifest::Manifest};
    for (source, approved) in [
        ("[security]\ndefault = \"deny\"", false),
        (
            "[security]\ndefault=\"deny\"\n[console]\nstdout = true\n",
            true,
        ),
        (
            "# comment\r\n[console] # ok\r\nstdout = false\r\n[security]\r\ndefault = \"deny\"\r\n",
            false,
        ),
        (
            " \t [security]\t\ndefault = \"deny\" # explicit\n[console]\n",
            false,
        ),
    ] {
        let m = Manifest::parse(source).unwrap();
        assert_eq!(m.stdout_approved(), approved);
        let no_import = check_with_manifest("fn main(){}", Some(&m)).unwrap();
        assert!(!no_import.stdout);
        let import = check_with_manifest("import std.io fn main(){io.println(1)}", Some(&m));
        if approved {
            assert!(import.unwrap().stdout)
        } else {
            assert_eq!(import.unwrap_err().code, "SEC-005")
        }
        assert!(check_with_manifest("fn main(){io.println(1)}", Some(&m)).is_err());
        assert!(check_with_manifest("import std.net fn main(){}", Some(&m)).is_err());
    }
    for source in [
        "",
        "# only",
        "[security]",
        "[console]\nstdout=true",
        "default=\"deny\"",
        "[security]\ndefault=\"allow\"",
        "[security]\ndefault=true",
        "[security]\ndefault='deny'",
        "[security]\ndefault=\"deny\" garbage",
        "[security]\ndefault=\"deny\"\ndefault=\"deny\"",
        "[security]\ndefault=\"deny\"\n[security]",
        "[security]\ndefault=\"deny\"\n[console]\nstdout=true\nstdout=true",
        "[security]\ndefault=\"deny\"\n[console]\nstdout=true\n[console]",
        "[security]\ndefault=\"deny\"\nstdout=true",
        "[security]\ndefault=\"deny\"\n[console]\ndefault=\"deny\"",
        "[security]\ndefault=\"deny\"\n[console]\nstdout=1",
        "[security]\ndefault=\"deny\"\n[console]\nstdout=\"true\"",
        "[security]\ndefault=\"deny\"\n[console]\nstdout=TRUE",
        "[security]\ndefault=\"deny\"\n[console]\nstdout=true false",
        "[security]\ndefault=\"deny\"\n[console]\nstdout = [true]",
        "[security]\ndefault=\"deny\"\n[console]\nstdout = {allow=true}",
        "[security]\ndefault=\"deny\"\n[network.outbound]\nsite=[443]",
        "[security]\ndefault=\"deny\"\n[filesystem]\nread=[]",
        "[security]\ndefault=\"deny\"\n[environment]\nallow=[]",
        "[security]\ndefault=\"deny\"\n[process]\nspawn=false",
        "[security]\ndefault=\"deny\"\n[package]\nname=\"demo\"",
        "[security]\ndefault=\"deny\"\n[security.default]",
        "[security]\ndefault=\"deny\"\n[[console]]",
        "[security]\ndefault = \"deny\"\nconsole.stdout=true",
        "[security]\ndefault = \"deny\"\n[console]\n\"stdout\"=true",
        "[security]\ndefault = \"deny\"\n[console]\nstdout\n=true",
        "[security]\ndefault = \"deny\"\n[console] trailing",
        "[security]\ndefault = \"deny\"\n[console]\nstdout=true\0",
        "\u{feff}[security]\ndefault=\"deny\"",
    ] {
        assert!(
            Manifest::parse(source).is_err(),
            "unexpected manifest acceptance: {source:?}"
        );
    }
    assert!(Manifest::parse(&"#".repeat(16 * 1024 + 1)).is_err());
}

#[test]
fn loopback_listener_requires_exact_manifest_and_unconditional_literal_entry() {
    use xeo_compiler::{check_with_manifest, manifest::Manifest};
    let m = Manifest::parse("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[8080]").unwrap();
    assert_eq!(m.tcp_port_approved(), Some(8080));
    let ir = check_with_manifest(
        "import std.net fn main(){net.serve(8080,\"hello\")}",
        Some(&m),
    )
    .unwrap();
    assert_eq!(ir.listener.unwrap().port, 8080);
    assert!(check_with_manifest("fn main(){}", Some(&m))
        .unwrap()
        .listener
        .is_none());
    let payload = "a".repeat(1024);
    assert!(check_with_manifest(
        &format!("import std.net fn main(){{net.serve(8080,\"{payload}\")}}"),
        Some(&m)
    )
    .is_ok());
    for src in [
        "import std.net fn main(){}",
        "fn main(){net.serve(8080,\"hi\")}",
        "import std.net fn main(){net.serve(8081,\"hi\")}",
        "import std.net fn main(){net.serve(0,\"hi\")}",
        "import std.net fn main(){net.serve(-8080,\"hi\")}",
        "import std.net fn main(){net.serve(8080+0,\"hi\")}",
        "import std.net fn main(){let p=8080 net.serve(p,\"hi\")}",
        "import std.net fn main(){net.serve(UInt16(8080),\"hi\")}",
        "import std.net fn main(){net.serve(8080,\"\")}",
        "import std.net fn main(){net.serve(8080,1)}",
        "import std.net fn main(){net.serve(8080,\"hi\",\"more\")}",
        "import std.net fn main(){net.serve(8080)}",
        "import std.net fn main(){if true{net.serve(8080,\"hi\")}}",
        "import std.net fn main(){net.serve(8080,\"hi\") net.serve(8080,\"again\")}",
        "import std.net fn main(){net.serve(8080,\"hi\") return;}",
        "import std.net fn extra(){} fn main(){net.serve(8080,\"hi\")}",
        "import std.net struct X{v:Int} fn main(){net.serve(8080,\"hi\")}",
        "import std.net enum E{V} fn main(){net.serve(8080,\"hi\")}",
        "import std.net type Id=distinct Int fn main(){net.serve(8080,\"hi\")}",
        "import std.net fn main(x:Int){net.serve(8080,\"hi\")}",
        "import std.net fn main()->Int{net.serve(8080,\"hi\")}",
        "import std.net import std.io fn main(){net.serve(8080,\"hi\")}",
        "import std.net import std.net fn main(){net.serve(8080,\"hi\")}",
        "import std.net fn main(){net.connect(8080,\"hi\")}",
        "import std.net fn main(){net.serve(port:8080,payload:\"hi\")}",
    ] {
        assert!(
            check_with_manifest(src, Some(&m)).is_err(),
            "unexpected acceptance: {src}"
        );
    }
    let payload = "é".repeat(513);
    assert!(check_with_manifest(
        &format!("import std.net fn main(){{net.serve(8080,\"{payload}\")}}"),
        Some(&m)
    )
    .is_err());
    assert!(check_with_manifest("import std.net fn main(){net.serve(8080,\"hi\")}", None).is_err());
    let denied = Manifest::parse("[security]\ndefault=\"deny\"").unwrap();
    assert!(check_with_manifest(
        "import std.net fn main(){net.serve(8080,\"hi\")}",
        Some(&denied)
    )
    .is_err());
    for port in [
        "[]",
        "[0]",
        "[65536]",
        "[-1]",
        "[+1]",
        "[08080]",
        "[8080,8081]",
        "[8080,]",
        "8080",
        "[\"8080\"]",
        "[0x1F90]",
        "[1_000]",
        "[1.0]",
    ] {
        let src = format!("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp={port}");
        assert!(Manifest::parse(&src).is_err(), "{src}");
    }
    for src in [
        "[security]\ndefault=\"deny\"\n[network.inbound]",
        "[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[1]\ntcp=[2]",
        "[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[1]\n[network.inbound]",
        "[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[1]\nudp=[1]",
        "[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[1]\nbind=\"0.0.0.0\"",
        "[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[1]\n[network.outbound]\ntcp=[2]",
    ] {
        assert!(Manifest::parse(src).is_err(), "{src}");
    }
}

#[test]
fn http_entry_is_closed_and_exactly_authorized() {
    use xeo_compiler::{check_with_manifest, manifest::Manifest};
    let m = Manifest::parse("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[8080]").unwrap();
    let valid = "import std.web fn main(){web.serve(8080,\"café\")}";
    let listener = check_with_manifest(valid, Some(&m))
        .unwrap()
        .listener
        .unwrap();
    assert!(listener.http);
    assert_eq!(listener.port, 8080);
    assert_eq!(listener.payload, "café");
    assert!(check_with_manifest(valid, None).is_err());
    assert_ne!(
        m.canonical_policy_with_http(8080),
        m.canonical_policy_with_listener(false, Some(8080))
    );
    for src in [
        "import std.web fn main(){}",
        "fn main(){web.serve(8080,\"hi\")}",
        "import std.web fn main(){web.serve(8081,\"hi\")}",
        "import std.web fn main(){web.serve(8080+0,\"hi\")}",
        "import std.web fn main(){web.serve(8080,\"\")}",
        "import std.web fn main(){web.serve(8080,1)}",
        "import std.web fn main(){net.serve(8080,\"hi\")}",
        "import std.net fn main(){web.serve(8080,\"hi\")}",
        "import std.web import std.net fn main(){web.serve(8080,\"hi\")}",
        "import std.web import std.io fn main(){web.serve(8080,\"hi\")}",
        "import std.web fn main(){if true{web.serve(8080,\"hi\")}}",
        "import std.web fn main(){web.serve(8080,\"hi\") return;}",
        "import std.web fn main(){web.serve(8080,\"hi\")} fn extra(){}",
    ] {
        assert!(check_with_manifest(src, Some(&m)).is_err(), "{src}");
    }
    let over = "é".repeat(513);
    assert!(check_with_manifest(
        &format!("import std.web fn main(){{web.serve(8080,\"{over}\")}}"),
        Some(&m)
    )
    .is_err());
}

#[test]
fn embedded_asset_loader_is_explicit_and_only_runs_after_authorization() {
    use xeo_compiler::{
        check_with_asset_loader, check_with_manifest, manifest::Manifest, valid_asset_name,
        MAX_ASSET_BYTES,
    };
    let m = Manifest::parse("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[8080]").unwrap();
    let good = "import std.web fn main(){web.serveAsset(8080,\"index.html\")}";
    assert!(check_with_manifest(good, Some(&m)).is_err());
    assert!(
        check_with_asset_loader(good, None, |_| panic!("unauthorized loader invoked")).is_err()
    );
    for bad in [
        "../index.html",
        "a/index.html",
        "/index.html",
        ".html",
        ".hidden.html",
        "a..html",
        "index.htm",
        "a HTML.html",
        "a.HTML",
        "a\\\\b.html",
        "é.html",
        "a:foo.html",
    ] {
        let src = format!("import std.web fn main(){{web.serveAsset(8080,\"{bad}\")}}");
        assert!(check_with_asset_loader(&src, Some(&m), |_| panic!(
            "unsafe loader invoked: {bad}"
        ))
        .is_err());
    }
    for bad in [
        "import std.web fn main(){web.serveAsset(8081,\"index.html\")}",
        "import std.net fn main(){web.serveAsset(8080,\"index.html\")}",
        "import std.web import std.io fn main(){web.serveAsset(8080,\"index.html\")}",
        "import std.web fn main(){let f=\"index.html\" web.serveAsset(8080,f)}",
        "import std.web fn main(){web.serveAsset(8080,\"index.html\") return;}",
    ] {
        assert!(check_with_asset_loader(bad, Some(&m), |_| panic!(
            "invalid profile loader invoked"
        ))
        .is_err());
    }
    assert!(valid_asset_name(&format!("{}.html", "a".repeat(59))));
    assert!(!valid_asset_name(&format!("{}.html", "a".repeat(60))));
    let payload = "é".repeat(MAX_ASSET_BYTES / 2);
    let ir = check_with_asset_loader(good, Some(&m), |name| {
        assert_eq!(name, "index.html");
        Ok(payload.clone())
    })
    .unwrap();
    let l = ir.listener.unwrap();
    assert_eq!(l.asset_name.as_deref(), Some("index.html"));
    assert_eq!(l.payload, payload);
    assert!(l.http);
    assert!(
        check_with_asset_loader(good, Some(&m), |_| Ok("x".repeat(MAX_ASSET_BYTES + 1))).is_err()
    );
    assert!(check_with_asset_loader(good, Some(&m), |_| Ok(String::new())).is_err());
    assert!(check_with_asset_loader(good, Some(&m), |_| Err("missing".into())).is_err());
    assert_ne!(
        m.canonical_policy_with_html_asset(8080),
        m.canonical_policy_with_http(8080)
    );
    assert!(check_with_asset_loader(
        "import std.web fn main(){web.serve(8080,\"hello\")}",
        Some(&m),
        |_| panic!("literal invoked loader")
    )
    .is_ok());
}

#[test]
fn sequential_asset_count_is_static_bounded_and_checked_before_loading() {
    use xeo_compiler::{check_with_asset_loader, manifest::Manifest};
    let m = Manifest::parse("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[8080]").unwrap();
    for count in [1, 16] {
        let src =
            format!("import std.web fn main(){{web.serveAssetMany(8080,\"index.html\",{count})}}");
        let ir = check_with_asset_loader(&src, Some(&m), |n| {
            assert_eq!(n, "index.html");
            Ok("<p>ok</p>".into())
        })
        .unwrap();
        let l = ir.listener.unwrap();
        assert_eq!(l.connection_budget, Some(count));
        assert!(l.http);
        assert_eq!(l.asset_name.as_deref(), Some("index.html"));
    }
    for bad in ["0", "17", "-1", "1+1", "UInt8(1)", "true", "\"2\"", "count"] {
        let src =
            format!("import std.web fn main(){{web.serveAssetMany(8080,\"index.html\",{bad})}}");
        assert!(
            check_with_asset_loader(&src, Some(&m), |_| panic!("invalid count loaded asset"))
                .is_err(),
            "{bad}"
        );
    }
    for src in [
        "import std.web fn main(){web.serveAssetMany(8080,\"index.html\")}",
        "import std.web fn main(){web.serveAssetMany(8080,\"index.html\",2,3)}",
        "import std.web fn main(){web.serveAssetMany(8081,\"index.html\",2)}",
        "import std.web fn main(){web.serveAssetMany(8080,\"../index.html\",2)}",
        "import std.net fn main(){web.serveAssetMany(8080,\"index.html\",2)}",
        "import std.web import std.io fn main(){web.serveAssetMany(8080,\"index.html\",2)}",
        "import std.web fn main(){if true{web.serveAssetMany(8080,\"index.html\",2)}}",
    ] {
        assert!(
            check_with_asset_loader(src, Some(&m), |_| panic!("invalid profile loaded asset"))
                .is_err(),
            "{src}"
        );
    }
    assert_ne!(
        m.canonical_policy_with_html_asset_many(8080, 1),
        m.canonical_policy_with_html_asset(8080)
    );
    assert_ne!(
        m.canonical_policy_with_html_asset_many(8080, 1),
        m.canonical_policy_with_html_asset_many(8080, 2)
    );
}

#[test]
fn site_validates_every_literal_before_loading_and_orders_routes() {
    use xeo_compiler::{check_with_asset_loader, manifest::Manifest};
    let m = Manifest::parse("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[8080]").unwrap();
    let src =
        "import std.web fn main(){web.serveSite(8080,3,\"home.html\",\"site.css\",\"script.js\")}";
    let mut loaded = Vec::new();
    let ir = check_with_asset_loader(src, Some(&m), |name| {
        loaded.push(name.to_owned());
        Ok(format!("data:{name}"))
    })
    .unwrap();
    assert_eq!(loaded, ["home.html", "site.css", "script.js"]);
    let l = ir.listener.unwrap();
    assert_eq!(l.connection_budget, Some(3));
    assert_eq!(l.site_assets.len(), 3);
    for (i, (name, route, mime)) in [
        ("home.html", "/", "text/html; charset=utf-8"),
        ("site.css", "/site.css", "text/css; charset=utf-8"),
        ("script.js", "/script.js", "text/javascript; charset=utf-8"),
    ]
    .iter()
    .enumerate()
    {
        let a = &l.site_assets[i];
        assert_eq!((&a.name[..], &a.route[..], a.mime), (*name, *route, *mime));
        assert_eq!(a.payload, format!("data:{name}"));
    }
    for bad in [
        "import std.web fn main(){web.serveSite(8080,3,\"home.html\",\"site.css\",\"../script.js\")}",
        "import std.web fn main(){web.serveSite(8080,3,\"home.html\",\"site.CSS\",\"script.js\")}",
        "import std.web fn main(){web.serveSite(8080,3,\"home.css\",\"site.css\",\"script.js\")}",
        "import std.web fn main(){web.serveSite(8080,3,\"home.html\",\"site.css\",\"site.css\")}",
        "import std.web fn main(){web.serveSite(8080,3,\"home.html\",\"site.css\",\"a.b.js\")}",
        "import std.web fn main(){web.serveSite(8080,3,\"home.html\",\"site.css\",false)}",
        "import std.web fn main(){web.serveSite(8080,3,\"home.html\",\"site.css\")}",
        "import std.web fn main(){web.serveSite(8080,17,\"home.html\",\"site.css\",\"script.js\")}",
        "import std.web fn main(){web.serveSite(8080,0,\"home.html\",\"site.css\",\"script.js\")}",
        "import std.web fn main(){web.serveSite(8080,1+2,\"home.html\",\"site.css\",\"script.js\")}",
        "import std.web fn main(){web.serveSite(8081,3,\"home.html\",\"site.css\",\"script.js\")}",
        "import std.net fn main(){web.serveSite(8080,3,\"home.html\",\"site.css\",\"script.js\")}",
        "import std.web import std.io fn main(){web.serveSite(8080,3,\"home.html\",\"site.css\",\"script.js\")}",
        "import std.web fn main(){if true{web.serveSite(8080,3,\"home.html\",\"site.css\",\"script.js\")}}",
    ] {assert!(check_with_asset_loader(bad,Some(&m),|_|panic!("invalid site invoked loader")).is_err(),"{bad}");}
    assert!(check_with_asset_loader(src, None, |_| panic!("unauthorized loader")).is_err());
    for bad in ["home.html", "site.css", "script.js"] {
        assert!(
            check_with_asset_loader(src, Some(&m), |name| Ok(if name == bad {
                "x".repeat(16385)
            } else {
                "ok".into()
            }))
            .is_err()
        );
        assert!(
            check_with_asset_loader(src, Some(&m), |name| Ok(if name == bad {
                String::new()
            } else {
                "ok".into()
            }))
            .is_err()
        );
    }
    assert_ne!(
        m.canonical_policy_with_site(8080, 3),
        m.canonical_policy_with_html_asset_many(8080, 3)
    );
}

#[test]
fn finite_postconditions_exhaust_full_domains_and_count_real_nodes() {
    let src = r#"
        fn constant()->Bool ensures result {return true}
        fn flip(x:Bool)->Bool ensures result != x {return !x}
        fn identity(x:UInt8)->UInt8 ensures result == x {return x}
        fn signed(x:Int8)->Int8 ensures result == x {return x}
        fn mixed(x:UInt8,b:Bool)->Bool ensures result == (x==0 && b) {return x==0 && b}
        fn fits(a:UInt8,b:UInt8)->Bool ensures result == (UInt16(a)+UInt16(b)<=255) {return a<=255-b}
        fn guarded(x:UInt8)->Bool ensures result {return x==0 || 255/x>0}
        fn main(){}
    "#;
    let ir = xeo_compiler::check(src).unwrap();
    let counts = ir.proofs.iter().map(|p| p.valuations).collect::<Vec<_>>();
    assert_eq!(counts, [1, 2, 256, 256, 512, 65536, 256]);
    for p in &ir.proofs {
        assert!(p.evaluated_nodes > 0);
        assert!(p.evaluated_nodes <= p.valuations * p.expression_nodes);
    }
    let guard = ir.proofs.last().unwrap();
    assert!(guard.evaluated_nodes < guard.valuations * guard.expression_nodes); // one zero skips divide
    assert_eq!(ir.functions[0].locals, 0);
    assert_eq!(ir.functions[2].locals, 1);
    assert_eq!(ir.functions[5].locals, 2); // result scope is proof-only
    assert!(
        xeo_compiler::check("fn ordinary(result:UInt8)->UInt8{return result} fn main(){}")
            .unwrap()
            .proofs
            .is_empty()
    );
}
#[test]
fn finite_postconditions_reject_counterexamples_runtime_traps_and_unsupported_paths() {
    let cases=[
        ("fn f(x:UInt8)->UInt8 ensures result != 255 {return x} fn main(){}","x=255","postcondition is false"),
        ("fn f(x:UInt8)->UInt8 ensures true {return x+1} fn main(){}","x=255","body traps"),
        ("fn f(x:UInt8)->UInt8 ensures result/x >= 0 {return x} fn main(){}","x=0","postcondition traps"),
        ("fn f(x:Int8)->Int8 ensures true {return x % -1} fn main(){}","x=-128","body traps"),
        ("fn f(x:Int8)->Int8 ensures true {return x / -1} fn main(){}","x=-128","body traps"),
        ("fn f(x:Int8)->Int8 ensures true {return -x} fn main(){}","x=-128","body traps"),
        ("fn f(x:Int8)->UInt8 ensures true {return UInt8(x)} fn main(){}","x=-128","body traps"),
        ("fn f()->Bool ensures true {return UInt64(18446744073709551615)*UInt64(18446744073709551615)==0} fn main(){}","counterexample","body traps"),
        ("fn f(a:UInt8,b:UInt8)->Bool ensures result {return a!=255 || b!=255} fn main(){}","a=255, b=255","postcondition is false"),
    ];
    for (src, input, reason) in cases {
        let d = xeo_compiler::check(src).unwrap_err();
        assert_eq!(d.code, "VERIFY-002", "{src}: {d:?}");
        assert!(
            d.message.contains(input) && d.message.contains(reason),
            "{src}: {d:?}"
        );
    }
    for src in [
        "fn f(x:Int)->Int ensures true{return x} fn main(){}",
        "fn f(a:UInt8,b:UInt8,c:UInt8)->UInt8 ensures true{return a} fn main(){}",
        "fn f(x:&UInt8)->UInt8 ensures true{return *x} fn main(){}",
        "fn f(result:UInt8)->UInt8 ensures true{return result} fn main(){}",
        "fn f(x:UInt8)->UInt8 ensures true{return result} fn main(){}",
        "fn f(x:UInt8)->UInt8 ensures result{return x} fn main(){}",
        "fn f(x:UInt8)->UInt8 ensures true ensures true{return x} fn main(){}",
        "fn f(x:UInt8)->UInt8 ensures true{let y=x return y} fn main(){}",
        "fn f(x:UInt8)->UInt8 ensures true{if x==0{return 0}else{return x}} fn main(){}",
        "fn f(x:UInt8)->UInt8 ensures true{while true{} return x} fn main(){}",
        "fn helper()->Bool{return true} fn f()->Bool ensures true{return true || helper()} fn main(){}",
        "fn helper()->Bool{return true} fn f()->Bool ensures true || helper(){return true} fn main(){}",
        "fn g<T>(x:T)->T{return x} fn f(x:UInt8)->UInt8 ensures g::<UInt8>(x)==result{return x} fn main(){}",
        "fn f<T>(x:T)->T ensures true{return x} fn main(){let y=f::<UInt8>(1)}",
        "fn main() ensures true{}",
        "type Err=distinct Int fn f()->Bool throws Err ensures true{return true} fn main(){}",
        "type ID=distinct UInt8 fn f(x:UInt8)->UInt8 ensures true{return unwrap(ID(x))} fn main(){}",
        "fn f(x:UInt8)->Bool ensures true{return x < UInt16(255)} fn main(){}",
        "fn f(x:UInt8)->UInt8 requires x>0{return x} fn main(){}",
    ] {assert!(xeo_compiler::check(src).is_err(),"unsupported accepted: {src}");}
    let m = xeo_compiler::manifest::Manifest::parse(
        "[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[8080]",
    )
    .unwrap();
    assert!(xeo_compiler::check_with_manifest(
        "import std.net fn main() ensures true{net.serve(8080,\"x\")}",
        Some(&m)
    )
    .is_err());
}
#[test]
fn finite_postcondition_budget_is_conservative_and_fail_closed() {
    let make = |n| {
        (0..n)
            .map(|i| format!("fn f{i}()->Bool ensures result{{return true}} "))
            .collect::<String>()
            + "fn main(){}"
    };
    assert_eq!(xeo_compiler::check(&make(32)).unwrap().proofs.len(), 32);
    assert_eq!(
        xeo_compiler::check(&make(33)).unwrap_err().code,
        "VERIFY-003"
    );
    let dead = vec!["true"; 60].join(" && ");
    let src = (0..3)
        .map(|i| {
            format!("fn f{i}(a:UInt8,b:UInt8)->Bool ensures true || ({dead}) {{return true}} ")
        })
        .collect::<String>()
        + "fn main(){}";
    assert_eq!(xeo_compiler::check(&src).unwrap_err().code, "VERIFY-003");
}

#[test]
fn finite_requires_total_domain_nonvacuous_conditional_counts() {
    let src = r#"fn increment(x:UInt8)->UInt8 requires x<255 ensures result>x {return x+1}
        fn divide(a:UInt8,b:UInt8)->UInt8 requires b!=0 ensures result<=a {return a/b}
        fn guard(x:UInt8)->UInt8 requires x!=0 && 255/x>0 ensures result>0 {return 255/x}
        fn signed(x:Int8)->Int8 requires x != -128 ensures result == -x {return -x}
        fn constant()->Bool requires true ensures result {return true}
        fn ordinary(x:Bool)->Bool ensures result==x {return x}
        fn main(){}"#;
    let ir = xeo_compiler::check(src).unwrap();
    let counts = ir
        .proofs
        .iter()
        .map(|p| (p.valuations, p.admitted, p.excluded, p.has_requires))
        .collect::<Vec<_>>();
    assert_eq!(
        counts,
        [
            (256, 255, 1, true),
            (65536, 65280, 256, true),
            (256, 255, 1, true),
            (256, 255, 1, true),
            (1, 1, 0, true),
            (2, 2, 0, false)
        ]
    );
    assert_eq!(ir.proofs[0].requires_evaluated_nodes, 768);
    assert_eq!(ir.proofs[1].requires_evaluated_nodes, 196608);
    assert!(ir.proofs[2].requires_evaluated_nodes < 256 * 9);
    assert_eq!(ir.proofs[5].requires_evaluated_nodes, 0);
    for p in &ir.proofs {
        assert_eq!(p.admitted + p.excluded, p.valuations);
        assert!(p.evaluated_nodes <= p.valuations * p.expression_nodes);
    }
    assert!(ir.functions[0].requires.is_some());
    assert_eq!(ir.functions[0].locals, 1);
    assert!(ir.functions[5].requires.is_none());
}
#[test]
fn finite_requires_rejects_traps_vacuity_and_unsupported_syntax() {
    for (src, reason, input) in [
        (
            "fn f(x:UInt8)->UInt8 requires x<255 || x+1>0 ensures true{return x} fn main(){}",
            "precondition traps",
            "x=255",
        ),
        (
            "fn f(x:UInt8)->UInt8 requires x/0>0 ensures true{return x} fn main(){}",
            "precondition traps",
            "x=0",
        ),
        (
            "fn f(x:UInt8)->UInt8 requires x>255 ensures true{return x} fn main(){}",
            "vacuous proof rejected",
            "admits no finite input",
        ),
        (
            "fn f()->Bool requires false ensures true{return true} fn main(){}",
            "vacuous proof rejected",
            "admits no finite input",
        ),
        (
            "fn f(x:UInt8)->UInt8 requires x>0 ensures result!=255{return x} fn main(){}",
            "postcondition is false",
            "x=255",
        ),
        (
            "fn f(x:UInt8)->UInt8 requires x>0 ensures true{return x+1} fn main(){}",
            "body traps",
            "x=255",
        ),
        (
            "fn f(x:UInt8)->UInt8 requires x>0 ensures result/(x-1)>0{return x} fn main(){}",
            "postcondition traps",
            "x=1",
        ),
        (
            "fn f(x:Int8)->Int8 requires x%-1==0 ensures true{return x} fn main(){}",
            "precondition traps",
            "x=-128",
        ),
    ] {
        let d = xeo_compiler::check(src).unwrap_err();
        assert_eq!(d.code, "VERIFY-002", "{d:?}");
        assert!(
            d.message.contains(reason) && d.message.contains(input),
            "{d:?}"
        );
    }
    for src in [
        "fn f(x:UInt8)->UInt8 requires x>0{return x} fn main(){}",
        "fn f(x:UInt8)->UInt8 ensures true requires x>0{return x} fn main(){}",
        "fn f(x:UInt8)->UInt8 requires true requires true ensures true{return x} fn main(){}",
        "fn f(x:UInt8)->UInt8 requires x ensures true{return x} fn main(){}",
        "fn f(x:UInt8)->UInt8 requires result>0 ensures true{return x} fn main(){}",
        "fn f(result:UInt8)->UInt8 requires true ensures true{return result} fn main(){}",
        "fn f(a:UInt8,b:UInt8,c:UInt8)->UInt8 requires true ensures true{return a} fn main(){}",
        "fn f(x:Int)->Int requires true ensures true{return x} fn main(){}",
        "fn f<T>(x:T)->T requires true ensures true{return x} fn main(){let z=f::<UInt8>(1)}",
        "fn main() requires true ensures true{}",
        "type E=distinct Int fn f(x:UInt8)->UInt8 throws E requires true ensures true{return x} fn main(){}",
        "fn helper()->Bool{return true} fn f(x:UInt8)->UInt8 requires true || helper() ensures true{return x} fn main(){}",
        "fn helper()->UInt8{return 1} fn f(x:UInt8)->UInt8 requires x==0 ensures true{return helper()} fn main(){}",
        "fn f(x:UInt8)->UInt8 requires true ensures true{let y=x return y} fn main(){}",
    ]{assert!(xeo_compiler::check(src).is_err(),"unsupported accepted: {src}");}
    let m = xeo_compiler::manifest::Manifest::parse(
        "[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[8080]",
    )
    .unwrap();
    assert!(xeo_compiler::check_with_manifest(
        "import std.web fn main() requires true ensures true{web.serve(8080,\"x\")}",
        Some(&m)
    )
    .is_err());
}
#[test]
fn finite_requires_budget_charges_all_inputs_even_if_almost_all_excluded() {
    let dead = vec!["true"; 60].join(" && ");
    let src=(0..3).map(|i|format!("fn f{i}(a:UInt8,b:UInt8)->Bool requires a==0 && b==0 ensures true || ({dead}) {{return true}} ")).collect::<String>()+"fn main(){}";
    assert_eq!(xeo_compiler::check(&src).unwrap_err().code, "VERIFY-003");
}

#[test]
fn fixed_arrays_exact_types_and_bounded_layout() {
    use xeo_compiler::types::Type;
    let p = check(include_str!("../../examples/fixed_arrays.xeo")).unwrap();
    assert!(matches!(p.functions[0].result, Type::Array { len: 2, .. }));
    assert_eq!(p.functions[0].result.words(), 4);
    for source in [
        "fn main(){let a:[UInt64;0]=[]}",
        "fn main(){let a:[UInt64;17]=[]}",
        "fn main(){let a:[UInt64;01]=[1]}",
        "fn main(){let a:[UInt64;2]=[1]}",
        "fn main(){let a:[UInt64;2]=[1,2,3]}",
        "fn main(){let a:[UInt8;2]=[1,256]}",
        "fn main(){let a=[1,2]}",
        "fn main(){let a:[UInt8;2]=[UInt16(1),2]}",
        "type A=distinct UInt64 type B=distinct UInt64 fn main(){let a:[A;1]=[B(1)]}",
        "fn main(){let a:[UInt64;2]=[1,2] let v=a[2]}",
        "fn main(){let a:[UInt64;2]=[1,2] let v=a[-1]}",
        "fn main(){let a:[UInt64;2]=[1,2] let i:Int=1 let v=a[i]}",
        "fn main(){let a:[UInt64;2]=[1,2] let i:UInt8=1 let v=a[i]}",
        "fn main(){let a:[UInt64;2]=[1,2] let i:Bool=true let v=a[i]}",
        "fn main(){let a=1 let v=a[0]}",
        "fn main(){let a:[UInt64;2]=[1,2] let v=a.capacity}",
        "fn main(){let a:[UInt64;2]=[1,2] let b:[UInt64;1]=a}",
        "fn main(){let a:[UInt64;2]=[1,2] let b:[UInt8;2]=a}",
        "fn main(){var a:[UInt64;2]=[1,2] a[0]=3}",
        "fn main(){let a:[String;1]=[\"x\"]}",
        "fn main(){let a:[Owned<UInt64>;1]=[own(1)]}",
        "fn main(){let a:[[UInt64;2];2]=[[1,2],[3,4]]}",
        "struct X {a:[UInt64;2]} fn main(){}",
        "fn f(a:&[UInt64;2]){} fn main(){}",
        "struct Large {a:Int b:Int c:Int d:Int e:Int} fn main(){let a:[Large;16]=[]}",
        "fn f(a:[UInt8;2])->UInt8 ensures result==0{return a[0]} fn main(){}",
    ] {
        assert!(check(source).is_err(), "unexpected acceptance: {source}");
    }
}

#[test]
fn fixed_array_recursive_syntax_budget_and_effect_loan_hardening() {
    for source in [
        format!(
            "fn f(x:Int)->Int{{return x}} fn main(){{let n={}1{}}}",
            "f(".repeat(160),
            ")".repeat(160)
        ),
        format!("fn main(){{let a={}1{}}}", "[".repeat(160), "]".repeat(160)),
        format!(
            "fn main(){{let n={}0{}}}",
            "a[".repeat(160),
            "]".repeat(160)
        ),
        format!("fn main(){{let n={}true}}", "!".repeat(160)),
    ] {
        assert_eq!(check(&source).unwrap_err().code, "PAR-002");
    }
    let s="fn index(n:&mut UInt64)->UInt64{return *n} fn f(n:&mut UInt64,x:UInt64){} fn main(){var n:UInt64=0 let a:[UInt64;1]=[7] f(&mut n,a[index(&mut n)])}";
    assert_eq!(check(s).unwrap_err().code, "BORROW-003");
    let s="type Fault=distinct UInt64 fn f()->UInt64 throws Fault{throw Fault(1)} fn main(){try{let x=own(UInt64(7)) let a:[UInt64;2]=[take(x),f()]}catch Fault{}}";
    assert_eq!(check(s).unwrap_err().code, "EXC-006");
    let s="type Fault=distinct UInt64 fn f()->UInt64 throws Fault{throw Fault(1)} fn make(x:UInt64)->[UInt64;1]{return [x]} fn main(){let x=make(f()).len}";
    assert_eq!(check(s).unwrap_err().code, "EXC-002");
}

#[test]
fn owned_heap_capability_and_local_affine_restrictions() {
    use xeo_compiler::{check_with_manifest, manifest::Manifest};
    let m = Manifest::parse("[security]\ndefault=\"deny\"\n[memory.heap]\npages=1").unwrap();
    assert_eq!(m.heap_pages_approved(), Some(1));
    for bad in ["0", "17", "01", "1.0", "-1", "\"1\"", "true"] {
        assert!(Manifest::parse(&format!(
            "[security]\ndefault=\"deny\"\n[memory.heap]\npages={bad}"
        ))
        .is_err());
    }
    for bad in [
        "[security]\ndefault=\"deny\"\n[memory.heap]",
        "[security]\ndefault=\"deny\"\n[memory.heap]\npages=1\npages=2",
        "[security]\ndefault=\"deny\"\n[memory.heap]\npages=1\n[memory.heap]\npages=1",
        "[security]\ndefault=\"deny\"\n[memory.heap]\npages=1\n[network.inbound]\ntcp=[8080]",
    ] {
        assert!(Manifest::parse(bad).is_err());
    }
    assert!(check("import std.heap fn main(){let b=heap.box(1)}").is_err());
    assert!(check_with_manifest("fn main(){let b=heap.box(1)}", Some(&m)).is_err());
    let p = check_with_manifest("import std.heap fn main(){}", Some(&m)).unwrap();
    assert_eq!(p.heap_pages, None);
    let p=check_with_manifest("import std.heap fn main(){let a:[UInt64;2]=[1,2] let b:HeapBox<[UInt64;2]>=heap.box(a) let v=heap.unbox(b)}",Some(&m)).unwrap();
    assert_eq!(p.heap_pages, Some(1));
    for bad in [
        "fn main(){let b=heap.box(1) let c=b let x=heap.unbox(b)}",
        "fn main(){let b=heap.box(1) let x=heap.unbox(b) let y=heap.unbox(b)}",
        "fn main(){let b=heap.box(1) let x=heap.box(b)}",
        "fn main(){let b=heap.box(1) drop(b)}",
        "fn main(){let b=heap.box(1) let p=&b}",
        "fn f(b:HeapBox<Int>){} fn main(){}",
        "fn f(b:&HeapBox<Int>){} fn main(){}",
        "fn f()->HeapBox<Int>{return heap.box(true)} fn main(){}",
        "struct Bad{box:HeapBox<Int>} fn main(){}",
        "fn main(){let b:Optional<HeapBox<Int>>=Optional<HeapBox<Int>>.None()}",
        "fn main(){let b:[HeapBox<Int>;2]=[heap.box(1),heap.box(2)]}",
        "fn main(){let b=heap.box(own(1))}",
        "fn main(){let b=heap.unbox(allocate(1))}",
        "fn main(){let b=heap.box(1) let x=extract(b)}",
        "fn main(){let b=heap.box(1) let x=heap.unbox(UInt64(129))}",
        "fn main(){let b=heap.box(1) let x=heap.box(heap.box(2))}",
        "type Fault=distinct Int fn err()->Int throws Fault{throw Fault(1)} fn main(){try{let b=heap.box(err())}catch Fault{}}",
    ]{let source=format!("import std.heap {bad}");assert!(check_with_manifest(&source,Some(&m)).is_err(),"unexpected acceptance: {source}");}
}

#[test]
fn inferred_local_loans_exact_root_and_last_use() {
    for source in [
        "fn main(){var x=1 let r=&x let n=*r x=2}",
        "fn main(){var x=1 let r=&mut x; *r+=1 let n=*r let result=x}",
        "fn main(){var x=1 let a=&x let b=&x let n=*a+*b x+=1}",
        "fn main(){var x=1 let a=&mut x; *a=2 let b=&mut x; *b=3 let y=x}",
        "fn main(){var x=1 let outer=&mut x if true{var x=9 let inner=&mut x; *inner=7 let n=x} let n=*outer let y=x}",
        "fn main(){var x=1 let r=&x if true{let n=*r}else{x=2}}",
        "fn main(){var x=1 let r=&x if true{let n=*r}else{let n=*r} x=2}",
        "fn main(){var x=0 while x<3{let r=&x let n=*r x+=1}}",
        "fn main(){var x=1 var n=0 let r=&x while n<3{let y=*r n+=1} x=2}",
        "fn bump(v:&mut Int){*v+=1} fn main(){var x=1 let r=&x let n=*r bump(&mut x)}",
        "fn read(v:&Int)->Int{return *v} fn main(){let x=1 let r=&x let y=read(&x) let n=*r}",
        "enum E{A B} fn main(){var e=E.A() let r=&mut e; *r=E.B() match *r{A=>{} B=>{}} let y=e}",
        "struct P{x:Int} fn main(){var p=P(x:1) let r=&mut p; *r=P(x:2) let n=(*r).x let y=p.x}",
        "type Fault=distinct Int fn f() throws Fault{throw Fault(1)} fn main(){var x=1 let r=&x try{f()}catch Fault{let y=*r}finally{let y=*r} x=2}",
        "type Fault=distinct Int fn f() throws Fault{throw Fault(1)} fn main(){var x=1 try{let r=&mut x; *r=2 f()}catch Fault{x=3}}",
    ]{assert!(check(source).is_ok(),"{source}: {:?}",check(source));}
    for source in [
        "fn main(){var x=1 let r=&x x=2 let n=*r}",
        "fn main(){var x=1 let r=&mut x let n=x let y=*r}",
        "fn main(){var x=1 let r=&mut x x=2 let y=*r}",
        "fn main(){var x=1 let a=&mut x let b=&x let n=*a+*b}",
        "fn main(){var x=1 let a=&x let b=&mut x let n=*a+*b}",
        "fn main(){var x=1 let a=&mut x let b=&mut x let n=*a+*b}",
        "fn main(){var x=1 let a=&mut x let b=&x let n=*a}",
        "fn main(){var x=1 let r=&x if true{x=2}else{let n=*r} let y=*r}",
        "fn main(){var x=1 let r=&x if true{x=2}else{} let n=*r}",
        "fn main(){var x=1 let r=&x var n=0 while n<2{let y=*r x=2 n+=1}}",
        "fn main(){var x=1 let r=&x var n=0 while n<2{x=2 let y=*r n+=1}}",
        "fn bump(v:&mut Int){} fn main(){var x=1 let r=&x bump(&mut x) let n=*r}",
        "fn read(v:&Int)->Int{return *v} fn main(){var x=1 let r=&mut x let a=read(&x) let n=*r}",
        "fn main(){var x=1 let r=&x x=*r}",
        "type Fault=distinct Int fn f() throws Fault{throw Fault(1)} fn main(){var x=1 let r=&x try{x=2 f()}catch Fault{let y=*r}}",
        "type Fault=distinct Int fn f() throws Fault{throw Fault(1)} fn main(){var x=1 let r=&x try{f()}catch Fault{x=2}finally{let y=*r}}",
        "type Fault=distinct Int fn f() throws Fault{throw Fault(1)} fn main(){var x=1 let r=&x try{x=2 f()}catch Fault{}finally{let y=*r}}",
        "fn f()->Int{var x=1 let r=&x try{x=2 return 3}finally{let y=*r}} fn main(){let n=f()}",
    ]{assert_eq!(check(source).unwrap_err().code,"BORROW-004","{source}");}
    for source in [
        "fn main(){let x=1 let r=&mut x}",
        "fn main(){var x=1 var r=&x}",
        "fn main(){let x=1 let r=&x let c=r}",
        "fn main(){let x=1 let r=&x let c=&r}",
        "fn main(){var x=1 let r=&mut x let c=&mut r}",
        "fn main(){let x=1 let r=&x; *r=2}",
        "fn main(){var x=1 let r=&x r=&x}",
        "fn main(){let a:[UInt64;1]=[1] let r=&a}",
        "fn main(){let a=own(1) let r=&a}",
        "fn main(){let a=allocate(1) let r=&a}",
        "fn f(v:&Int){} fn main(){let x=1 let r=&x f(r)}",
        "fn f()->Int{let x=1 let r=&x return r} fn main(){}",
        "struct P{x:Int} fn main(){let p=P(x:1) let r=&p.x}",
        "struct P{x:Int} fn main(){var p=P(x:1) let r=&mut p (*r).x=2}",
        "fn main(){let x=1 let r=&x let a:[Int;1]=[r]}",
        "fn main(){let x=1 let r=&x let a=Optional<Int>.Some(value:r)}",
    ] {
        assert!(check(source).is_err(), "unexpected acceptance: {source}");
    }
}

#[test]
fn inferred_local_loans_bounded_budget_and_owner_denial() {
    let source = |n: usize| {
        format!(
            "fn main(){{let x=1 {} let result=x}}",
            (0..n).map(|i| format!("let r{i}=&x ")).collect::<String>()
        )
    };
    assert!(check(&source(64)).is_ok());
    assert_eq!(check(&source(65)).unwrap_err().code, "BORROW-004");
    let s = "fn main(){var x=0 let r=&mut x while *r<3{*r+=1} let end=x}";
    assert!(check(s).is_ok());
    let s = "fn main(){var x=1 let r=&x if *r==1{x=2}else{x=3}}";
    assert!(check(s).is_ok());
    let s = "enum E{A B} fn main(){var e=E.A() let r=&e match *r{A=>{e=E.B()} B=>{e=E.A()}}}";
    assert!(check(s).is_ok());
    let m = xeo_compiler::manifest::Manifest::parse(
        "[security]\ndefault=\"deny\"\n[memory.heap]\npages=1",
    )
    .unwrap();
    assert_eq!(
        xeo_compiler::check_with_manifest(
            "import std.heap fn main(){let h=heap.box(1) let view=&h}",
            Some(&m)
        )
        .unwrap_err()
        .code,
        "BORROW-004"
    );
    let s="type Fault=distinct Int fn f() throws Fault{throw Fault(1)} fn main(){var x=1 let r=&x try{try{x=2 f()}finally{let y=*r}}catch Fault{let y=*r}}";
    assert_eq!(check(s).unwrap_err().code, "BORROW-004");
}
