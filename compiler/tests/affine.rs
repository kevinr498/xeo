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

#[test]
fn relational_affine_exact_order_polytope_and_reverse_strict() {
    let ir = check(include_str!("../../examples/relational_proof/verified.xeo")).unwrap();
    let a = ir.proofs[0].affine.as_ref().unwrap();
    let max = u64::MAX as i128;
    assert_eq!(a.intervals, [(0, max), (1, max)]);
    assert_eq!(a.result_range, (0, max - 1));
    let r = a.relation.as_ref().unwrap();
    assert_eq!(
        (
            r.greater_parameter,
            r.lesser_parameter,
            r.minimum_difference
        ),
        (0, 1, 0)
    );
    assert_eq!(r.vertices, [[1, 1], [max, 1], [max, max]]);
    let ir=check("fn f(y:Int64,x:Int64)->Int64 requires y<x && x<=9 && y>=-8 ensures result==x-y{return x-y} fn main(){}").unwrap();
    let a = ir.proofs[0].affine.as_ref().unwrap();
    let r = a.relation.as_ref().unwrap();
    assert_eq!(
        (
            r.greater_parameter,
            r.lesser_parameter,
            r.minimum_difference
        ),
        (1, 0, 1)
    );
    assert_eq!(a.result_range, (1, 17));
    assert_eq!(r.vertices, [[-8, -7], [-8, 9], [8, 9]]);
    let ir=check("fn f(x:UInt64,y:UInt64)->UInt64 requires x<=5 && y>=5 && x>=y ensures result==0{return x-y} fn main(){}").unwrap();
    let a = ir.proofs[0].affine.as_ref().unwrap();
    assert_eq!(a.relation.as_ref().unwrap().vertices, [[5, 5]]);
    assert_eq!(a.result_range, (0, 0));
    let ir=check("fn f(x:UInt64,y:UInt64)->UInt16 requires x>=y && x<=65535 ensures UInt64(result)==x-y{return UInt16(x-y)} fn main(){}").unwrap();
    assert_eq!(
        ir.proofs[0].affine.as_ref().unwrap().result_range,
        (0, 65535)
    );
}
#[test]
fn relational_affine_denies_empty_bad_relation_and_intermediate_traps() {
    for (src,needle) in [
        ("fn f(x:UInt64,y:UInt64)->UInt64 requires x<=5 && y>=5 && x>y ensures result==0{return x-y} fn main(){}","vacuous"),
        ("fn f(x:Int64,y:Int64)->Int64 requires x>=y ensures result==x-y{return x-y} fn main(){}","body traps"),
        ("fn f(x:UInt64,y:UInt64)->UInt64 requires x>=y ensures result==x{return (x+1)-1} fn main(){}","body traps"),
        ("fn f(x:UInt64,y:UInt64)->UInt64 requires x>=y ensures result==x-y+1{return x-y} fn main(){}","postcondition"),
        ("fn f(x:UInt64,y:UInt64)->UInt64 requires x>=y && y>=x ensures result==0{return x-y} fn main(){}","one direct comparison"),
        ("fn f(x:UInt64,y:UInt64)->UInt64 requires x==y ensures result==0{return x-y} fn main(){}","one direct comparison"),
        ("fn f(x:UInt64,y:UInt64)->UInt64 requires x>=x ensures result==0{return x-y} fn main(){}","one direct comparison"),
        ("fn f(x:UInt64,y:UInt64)->UInt64 requires x>=y || x==0 ensures result==0{return x-y} fn main(){}","requires"),
        ("fn f(x:UInt64,y:UInt64)->UInt64 requires x>=y+1 ensures result==0{return x-y} fn main(){}","literal"),
    ]{
        let d=check(src).unwrap_err();
        assert!(d.message.contains(needle),"{src}: {d:?}");
    }
}

#[test]
fn sum_relational_affine_exact_unsigned_domain_and_strict_cap() {
    let ir = check(include_str!(
        "../../examples/sum_relational_proof/verified.xeo"
    ))
    .unwrap();
    let a = ir.proofs[0].affine.as_ref().unwrap();
    let max = u64::MAX as i128;
    assert!(a.relation.is_none());
    assert_eq!(a.intervals, [(0, max), (1, max)]);
    assert_eq!(a.result_range, (1, max));
    let sum = a.sum_relation.as_ref().unwrap();
    assert_eq!(sum.maximum_sum, max);
    assert_eq!(sum.vertices, [[0, 1], [0, max], [max - 1, 1]]);
    let ir=check("fn f(x:UInt32,y:UInt32)->UInt32 requires x<4294967295-y && x>=10 && y>=20 ensures result==x+y{return x+y} fn main(){}").unwrap();
    let a = ir.proofs[0].affine.as_ref().unwrap();
    let cap = u32::MAX as i128 - 1;
    assert_eq!(a.sum_relation.as_ref().unwrap().maximum_sum, cap);
    assert_eq!(
        a.sum_relation.as_ref().unwrap().vertices,
        [[10, 20], [10, cap - 10], [cap - 20, 20]]
    );
    assert_eq!(a.result_range, (30, cap));
    let ir=check("fn f(x:UInt16,y:UInt16)->UInt16 requires x<=65535-y && x>=20 && y>=65515 ensures result==65535{return x+y} fn main(){}").unwrap();
    assert_eq!(
        ir.proofs[0]
            .affine
            .as_ref()
            .unwrap()
            .sum_relation
            .as_ref()
            .unwrap()
            .vertices,
        [[20, 65515]]
    );
}
#[test]
fn sum_relational_affine_rejects_unsafe_guards_and_intermediate_traps() {
    for (source,needle) in [
 ("fn f(x:UInt64,y:UInt64)->UInt64 requires x<=18446744073709551614-y ensures result==x+y{return x+y} fn main(){}","exact unsigned maximum"),
 ("fn f(x:Int64,y:Int64)->Int64 requires x<=9223372036854775807-y ensures result==x+y{return x+y} fn main(){}","unsigned primitive"),
 ("fn f(x:UInt64,y:UInt64)->UInt64 requires x<=18446744073709551615-x ensures result==x+y{return x+y} fn main(){}","distinct parameter"),
 ("fn f(x:UInt64,y:UInt64)->UInt64 requires x<=18446744073709551615-y && x>=y ensures result==x+y{return x+y} fn main(){}","one direct"),
 ("fn f(x:UInt64,y:UInt64)->UInt64 requires x<=18446744073709551615-y && y<=18446744073709551615-x ensures result==x+y{return x+y} fn main(){}","one direct"),
 ("fn f(x:UInt64,y:UInt64)->UInt64 requires x<=18446744073709551615-y && x>=18446744073709551615 && y>0 ensures result==x+y{return x+y} fn main(){}","vacuous"),
 ("fn f(x:UInt64,y:UInt64)->UInt64 requires x<=18446744073709551615-y ensures result==x+y{return (x+y+1)-1} fn main(){}","body traps"),
 ("fn f(x:UInt64,y:UInt64)->UInt64 requires x<=18446744073709551615-y ensures result==x+y+1{return x+y} fn main(){}","postcondition"),
 ("fn f(x:UInt64,y:UInt64)->UInt64 requires x<=18446744073709551615-y || x==0 ensures result==x+y{return x+y} fn main(){}","requires"),
 ("fn f(x:UInt64,y:UInt64)->UInt64 requires x<=18446744073709551615-y ensures result==x*y{return x*y} fn main(){}","nonlinear"),
 ] {
  let d=check(source).unwrap_err();assert!(d.message.contains(needle),"{source}: {d:?}");
 }
}
