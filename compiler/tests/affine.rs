use xeo_compiler::check;
#[test]
fn symbolic_exact_boxes_and_result_extrema() {
    let src = include_str!("../../examples/affine_proof/verified.xeo");
    let ir = check(src).unwrap();
    let a = ir
        .proofs
        .iter()
        .find(|p| p.function == "double")
        .unwrap()
        .affine
        .as_ref()
        .unwrap();
    assert_eq!(a.intervals, [(0, 9223372036854775807)]);
    assert_eq!(a.result_range, (0, 18446744073709551614));
    let a = ir
        .proofs
        .iter()
        .find(|p| p.function == "difference")
        .unwrap()
        .affine
        .as_ref()
        .unwrap();
    assert_eq!(a.intervals, [(-100000, 100000), (-100000, 100000)]);
    assert_eq!(a.result_range, (-200000, 200000));
    let ir = check("fn full(x:UInt64,y:UInt64)->UInt64 ensures result==x{return x} fn main(){}")
        .unwrap();
    let p = &ir.proofs[0];
    assert_eq!(p.valuations, 0);
    let a = p.affine.as_ref().unwrap();
    assert_eq!(a.intervals, [(0, u64::MAX as i128); 2]);
    assert_eq!(a.result_range, (0, u64::MAX as i128));
    let ir=check("fn narrow(x:UInt64)->UInt16 requires 5<=x && x<65536 ensures UInt64(result)==x{return UInt16(x)} fn main(){}").unwrap();
    assert_eq!(
        ir.proofs[0].affine.as_ref().unwrap().result_range,
        (5, 65535)
    );
    let ir = check("fn cancel(x:Int64)->Int64 ensures result==0{return x-x} fn main(){}").unwrap();
    assert_eq!(ir.proofs[0].affine.as_ref().unwrap().result_range, (0, 0));
    let ir=check("fn negate(x:Int64)->Int64 requires x > -9223372036854775808 ensures result == -x{return -x} fn main(){}").unwrap();
    assert_eq!(
        ir.proofs[0].affine.as_ref().unwrap().result_range,
        (-9223372036854775807, 9223372036854775807)
    );
    let ir=check("fn scale(x:Int32)->Int32 requires x>=-100 && x<=100 ensures result==x+x+x{return x*3} fn main(){}").unwrap();
    assert_eq!(
        ir.proofs[0].affine.as_ref().unwrap().result_range,
        (-300, 300)
    );
}
#[test]
fn symbolic_refuses_false_or_unsupported_proofs() {
    for (source,needle) in [
        ("fn f(x:UInt64)->UInt64 ensures result==x{return (x+1)-1} fn main(){}", "body traps"),
        ("fn f(x:UInt64)->UInt64 ensures result==x+1{return x} fn main(){}", "postcondition is false"),
        ("fn f(x:UInt64)->UInt64 ensures result==x+1-x+result{return x} fn main(){}", "postcondition"),
        ("fn f(x:Int64)->Int64 ensures result==-x{return -x} fn main(){}", "body traps"),
        ("fn f(x:UInt64)->UInt16 ensures UInt64(result)==x{return UInt16(x)} fn main(){}", "body traps"),
        ("fn f(x:UInt64)->UInt64 requires x>10 && x<10 ensures result==x{return x} fn main(){}", "vacuous"),
        ("fn f(x:UInt64,y:UInt64)->UInt64 requires x<3 && y<3 ensures result==0{return x*y} fn main(){}", "nonlinear"),
        ("fn f(x:UInt64)->UInt64 requires x+1<9 ensures result==x{return x} fn main(){}", "precondition"),
        ("fn f(x:UInt64)->UInt64 requires x<1 || x>5 ensures result==x{return x} fn main(){}", "requires"),
        ("fn f(x:UInt64)->UInt64 requires x>0 ensures result==x{return x/1} fn main(){}", "unsupported affine"),
    ] {
        let d=check(source).unwrap_err();
        assert!(d.message.contains(needle),"{source}: {d:?}");
    }
    // Discrete nonzero proof is conservative: an affine interval crossing
    // zero does not prove !=, even if the actual strided values include no zero.
    let d = check(
        "fn f(x:Int32)->Int32 requires x>=-1 && x<=1 ensures result!=0{return x*2+1} fn main(){}",
    )
    .unwrap_err();
    assert!(!d.message.contains("counterexample"));
}
