//! Exact affine range reasoning on checked typed IR. All coefficient and
//! endpoint arithmetic is checked i128; insufficient representability is a
//! proof refusal, never an approximation or a claim of a counterexample.
use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffineEvidence {
    /// Closed admitted integer box, in declared parameter order.
    pub intervals: Vec<(i128, i128)>,
    /// Exact extrema of the returned affine expression over that box.
    pub result_range: (i128, i128),
    /// Optional exact order-clipped integer box, not an independent domain.
    pub relation: Option<RelationEvidence>,
    /// Optional exact unsigned sum-clipped box.
    pub sum_relation: Option<SumRelationEvidence>,
    // Exact normalized return from checked IR, never parsed evidence text.
    pub(crate) return_constant: i128,
    pub(crate) return_coefficients: [i128; 2],
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationEvidence {
    /// a-b >= minimum_difference, indices in declaration order.
    pub greater_parameter: usize,
    pub lesser_parameter: usize,
    pub minimum_difference: i128,
    /// All feasible corner and boundary/box intersections, sorted.
    pub vertices: Vec<[i128; 2]>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SumRelationEvidence {
    /// x + y <= maximum_sum, in declaration order.
    pub maximum_sum: i128,
    pub vertices: Vec<[i128; 2]>,
}
fn sum_vertices(domain: &[Bounds], cap: i128) -> AResult<Vec<[i128; 2]>> {
    if domain.len() != 2 {
        return Err("sum affine proof requires two unsigned primitive integer parameters");
    }
    let mut candidates = Vec::new();
    for x in [domain[0].0, domain[0].1] {
        for y in [domain[1].0, domain[1].1] {
            candidates.push([x, y]);
        }
        candidates.push([x, cap.checked_sub(x).ok_or(OVERFLOW)?]);
    }
    for y in [domain[1].0, domain[1].1] {
        candidates.push([cap.checked_sub(y).ok_or(OVERFLOW)?, y]);
    }
    let mut feasible = Vec::new();
    for p in candidates {
        if p.iter().zip(domain).all(|(v, (l, h))| l <= v && v <= h)
            && p[0].checked_add(p[1]).ok_or(OVERFLOW)? <= cap
        {
            feasible.push(p);
        }
    }
    feasible.sort_unstable();
    feasible.dedup();
    Ok(feasible)
}
#[derive(Clone, Copy, Debug)]
struct Order {
    greater: usize,
    lesser: usize,
    difference: i128,
}
fn vertices(domain: &[Bounds], order: Order) -> AResult<Vec<[i128; 2]>> {
    if domain.len() != 2 {
        return Err("relational affine proof requires two equal primitive integer parameters");
    }
    let mut candidates = Vec::new();
    for a in [domain[0].0, domain[0].1] {
        for b in [domain[1].0, domain[1].1] {
            candidates.push([a, b]);
        }
    }
    for a in [domain[order.greater].0, domain[order.greater].1] {
        let mut point = [0; 2];
        point[order.greater] = a;
        point[order.lesser] = a.checked_sub(order.difference).ok_or(OVERFLOW)?;
        candidates.push(point);
    }
    for b in [domain[order.lesser].0, domain[order.lesser].1] {
        let mut point = [0; 2];
        point[order.lesser] = b;
        point[order.greater] = b.checked_add(order.difference).ok_or(OVERFLOW)?;
        candidates.push(point);
    }
    let mut feasible = Vec::new();
    for p in candidates {
        if p.iter().zip(domain).all(|(v, (l, h))| l <= v && v <= h)
            && p[order.greater]
                .checked_sub(p[order.lesser])
                .ok_or(OVERFLOW)?
                >= order.difference
        {
            feasible.push(p);
        }
    }
    feasible.sort_unstable();
    feasible.dedup();
    Ok(feasible)
}
struct Domain<'a> {
    bounds: &'a [Bounds],
    vertices: Option<&'a [[i128; 2]]>,
}
type Bounds = (i128, i128);
type AResult<T> = std::result::Result<T, &'static str>;
const OVERFLOW: &str = "symbolic i128 coefficient or endpoint overflow; proof refused";
#[derive(Clone, Copy, Debug)]
struct Affine {
    constant: i128,
    coefficients: [i128; 2],
}
impl Affine {
    fn constant(n: i128) -> Self {
        Self {
            constant: n,
            coefficients: [0; 2],
        }
    }
    fn variable(i: usize) -> Self {
        let mut a = Self::constant(0);
        a.coefficients[i] = 1;
        a
    }
    fn combine(self, rhs: Self, subtract: bool) -> AResult<Self> {
        let op = |a: i128, b: i128| {
            if subtract {
                a.checked_sub(b)
            } else {
                a.checked_add(b)
            }
        };
        Ok(Self {
            constant: op(self.constant, rhs.constant).ok_or(OVERFLOW)?,
            coefficients: [
                op(self.coefficients[0], rhs.coefficients[0]).ok_or(OVERFLOW)?,
                op(self.coefficients[1], rhs.coefficients[1]).ok_or(OVERFLOW)?,
            ],
        })
    }
    fn scale(self, factor: i128) -> AResult<Self> {
        Ok(Self {
            constant: self.constant.checked_mul(factor).ok_or(OVERFLOW)?,
            coefficients: [
                self.coefficients[0].checked_mul(factor).ok_or(OVERFLOW)?,
                self.coefficients[1].checked_mul(factor).ok_or(OVERFLOW)?,
            ],
        })
    }
    fn range(self, domain: &Domain<'_>) -> AResult<Bounds> {
        if let Some(points) = domain.vertices {
            let mut lo = i128::MAX;
            let mut hi = i128::MIN;
            for point in points {
                let n = self
                    .constant
                    .checked_add(self.coefficients[0].checked_mul(point[0]).ok_or(OVERFLOW)?)
                    .ok_or(OVERFLOW)?
                    .checked_add(self.coefficients[1].checked_mul(point[1]).ok_or(OVERFLOW)?)
                    .ok_or(OVERFLOW)?;
                lo = lo.min(n);
                hi = hi.max(n);
            }
            return Ok((lo, hi));
        }
        let mut lo = self.constant;
        let mut hi = self.constant;
        for (&c, &(a, b)) in self.coefficients.iter().zip(domain.bounds) {
            let (l, h) = if c >= 0 { (a, b) } else { (b, a) };
            lo = lo
                .checked_add(c.checked_mul(l).ok_or(OVERFLOW)?)
                .ok_or(OVERFLOW)?;
            hi = hi
                .checked_add(c.checked_mul(h).ok_or(OVERFLOW)?)
                .ok_or(OVERFLOW)?;
        }
        Ok((lo, hi))
    }
    fn as_constant(self) -> Option<i128> {
        (self.coefficients == [0, 0]).then_some(self.constant)
    }
}
fn in_width(a: Affine, ty: &Type, domain: &Domain<'_>) -> AResult<Affine> {
    if !matches!(ty, Type::Primitive(Primitive::Integer(_))) {
        return Err("affine expressions require primitive integer types");
    }
    let i = ty
        .integer()
        .ok_or("affine expressions require primitive integer types")?;
    let (lo, hi) = a.range(domain)?;
    if !i.contains(lo) || !i.contains(hi) {
        return Err("checked intermediate integer width not proved");
    }
    Ok(a)
}
fn literal(e: &ir::Expr) -> AResult<i128> {
    use ir::ExprKind as E;
    let i =
        e.ty.integer()
            .ok_or("precondition requires an integer literal")?;
    let n = match &e.kind {
        E::Int(raw) => {
            if i.signed {
                (*raw as i64) as i128
            } else {
                *raw as i128
            }
        }
        E::Convert { value, .. } => literal(value)?,
        E::Unary(Unary::Neg, value) => literal(value)?.checked_neg().ok_or(OVERFLOW)?,
        _ => return Err("precondition requires a direct typed integer literal"),
    };
    if !i.contains(n) {
        return Err("precondition literal conversion is not total");
    }
    Ok(n)
}
fn expr(e: &ir::Expr, locals: &[Affine], domain: &Domain<'_>) -> AResult<Affine> {
    use ir::ExprKind as E;
    let a = match &e.kind {
        E::Int(_) => Affine::constant(literal(e)?),
        E::Local(slot) => *locals
            .get(*slot)
            .ok_or("affine local is not a parameter or result")?,
        E::Convert { value, .. } => expr(value, locals, domain)?,
        E::Unary(Unary::Neg, value) => expr(value, locals, domain)?.scale(-1)?,
        E::Binary(op, l, r) => {
            let l = expr(l, locals, domain)?;
            let r = expr(r, locals, domain)?;
            match op {
                Bin::Add => l.combine(r, false)?,
                Bin::Sub => l.combine(r, true)?,
                Bin::Mul => {
                    if let Some(k) = l.as_constant() {
                        r.scale(k)?
                    } else if let Some(k) = r.as_constant() {
                        l.scale(k)?
                    } else {
                        return Err("nonlinear variable product unsupported");
                    }
                }
                _ => return Err("unsupported affine integer operator"),
            }
        }
        _ => return Err("unsupported affine integer expression"),
    };
    // Validate at every node BEFORE its parent is combined or simplified.
    in_width(a, &e.ty, domain)
}
fn reverse(op: Bin) -> Bin {
    match op {
        Bin::Lt => Bin::Gt,
        Bin::Le => Bin::Ge,
        Bin::Gt => Bin::Lt,
        Bin::Ge => Bin::Le,
        x => x,
    }
}
fn precondition(
    e: &ir::Expr,
    domain: &mut [Bounds],
    order: &mut Option<Order>,
    equal_types: bool,
    sum: &mut Option<i128>,
    unsigned_max: Option<i128>,
) -> AResult<()> {
    use ir::ExprKind as E;
    match &e.kind {
        E::Binary(Bin::And, a, b) => {
            precondition(a, domain, order, equal_types, sum, unsigned_max)?;
            precondition(b, domain, order, equal_types, sum, unsigned_max)
        }
        E::Binary(op, a, b) if matches!(op, Bin::Eq | Bin::Lt | Bin::Le | Bin::Gt | Bin::Ge) => {
            if let (E::Local(left), E::Local(right)) = (&a.kind, &b.kind) {
                if !equal_types
                    || *left == *right
                    || *left >= 2
                    || *right >= 2
                    || order.is_some()
                    || sum.is_some()
                    || !matches!(op, Bin::Lt | Bin::Le | Bin::Gt | Bin::Ge)
                {
                    return Err("relational affine requires one direct comparison of two distinct equal primitive integer parameters");
                }
                let (greater, lesser) = if matches!(op, Bin::Gt | Bin::Ge) {
                    (*left, *right)
                } else {
                    (*right, *left)
                };
                *order = Some(Order {
                    greater,
                    lesser,
                    difference: i128::from(matches!(op, Bin::Lt | Bin::Gt)),
                });
                return Ok(());
            }
            // Recognize only a total original typed subtraction of the exact
            // unsigned primitive maximum minus the other parameter. This
            // preserves the checked bool guard's semantics on the full type.
            if let (E::Local(left), E::Binary(Bin::Sub, max, right)) = (&a.kind, &b.kind) {
                if let E::Local(other) = right.kind {
                    let cap = unsigned_max.ok_or(
                        "sum affine requires two equal unsigned primitive integer parameters",
                    )?;
                    if *left == other
                        || *left >= 2
                        || other >= 2
                        || order.is_some()
                        || sum.is_some()
                        || !matches!(op, Bin::Le | Bin::Lt)
                        || a.ty != b.ty
                        || max.ty != a.ty
                        || right.ty != a.ty
                        || literal(max)? != cap
                    {
                        return Err("sum affine requires one direct parameter <= exact unsigned maximum minus the other distinct parameter");
                    }
                    *sum = Some(
                        cap.checked_sub(i128::from(matches!(op, Bin::Lt)))
                            .ok_or(OVERFLOW)?,
                    );
                    return Ok(());
                }
            }
            let (slot, value, op) = if let E::Local(slot) = a.kind {
                (slot, literal(b)?, op.clone())
            } else if let E::Local(slot) = b.kind {
                (slot, literal(a)?, reverse(op.clone()))
            } else {
                return Err("precondition must compare a direct parameter and typed literal");
            };
            let (lo, hi) = domain
                .get_mut(slot)
                .ok_or("invalid precondition parameter")?;
            match op {
                Bin::Eq => {
                    *lo = (*lo).max(value);
                    *hi = (*hi).min(value);
                }
                Bin::Lt => *hi = (*hi).min(value.checked_sub(1).ok_or(OVERFLOW)?),
                Bin::Le => *hi = (*hi).min(value),
                Bin::Gt => *lo = (*lo).max(value.checked_add(1).ok_or(OVERFLOW)?),
                Bin::Ge => *lo = (*lo).max(value),
                _ => unreachable!(),
            }
            Ok(())
        }
        _ => {
            Err("affine requires must be a conjunction of direct parameter/literal interval bounds")
        }
    }
}
fn postcondition(e: &ir::Expr, locals: &[Affine], domain: &Domain<'_>) -> AResult<()> {
    use ir::ExprKind as E;
    match &e.kind {
        E::Binary(Bin::And, a, b) => {
            postcondition(a, locals, domain)?;
            postcondition(b, locals, domain)
        }
        E::Binary(op, a, b)
            if matches!(
                op,
                Bin::Eq | Bin::Ne | Bin::Lt | Bin::Le | Bin::Gt | Bin::Ge
            ) =>
        {
            let l = expr(a, locals, domain)?;
            let r = expr(b, locals, domain)?;
            // The difference is a mathematical proof expression, not a Xeo
            // arithmetic operation. Its range needs i128 representability,
            // but not the operand's fixed-width range.
            let (lo, hi) = l.combine(r, true)?.range(domain)?;
            let proven = match op {
                Bin::Eq => lo == 0 && hi == 0,
                Bin::Ne => lo > 0 || hi < 0,
                Bin::Lt => hi < 0,
                Bin::Le => hi <= 0,
                Bin::Gt => lo > 0,
                Bin::Ge => lo >= 0,
                _ => unreachable!(),
            };
            if proven {
                Ok(())
            } else {
                Err("affine comparison not proved over admitted domain")
            }
        }
        _ => Err("affine ensures must be a conjunction of integer comparisons"),
    }
}
/// A failed symbolic proof is not itself evidence of a violation. Check
/// concrete admitted corners with existing typed evaluation; report a
/// counterexample only if a real trap/false result is witnessed.
fn modeled_trap(message: &str) -> bool {
    matches!(
        message,
        "checked integer overflow or out-of-range conversion"
            | "division or remainder by zero"
            | "signed minimum divided or reduced by -1"
    )
}
fn failure(
    f: &ast::Function,
    body: &ir::Expr,
    pre: Option<&ir::Expr>,
    post: &ir::Expr,
    domain: &Domain<'_>,
    reason: &str,
) -> Diagnostic {
    if reason != "checked intermediate integer width not proved"
        && reason != "affine comparison not proved over admitted domain"
    {
        return unsupported(f, reason);
    }
    let points = if let Some(points) = domain.vertices {
        points
            .iter()
            .map(|p| p.iter().copied().map(Value::Int).collect::<Vec<_>>())
            .collect::<Vec<_>>()
    } else {
        (0..(1usize << domain.bounds.len()))
            .map(|mask| {
                domain
                    .bounds
                    .iter()
                    .enumerate()
                    .map(|(i, &(lo, hi))| Value::Int(if mask & (1 << i) == 0 { lo } else { hi }))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
    };
    for mut values in points {
        let mut steps = 0;
        if pre.is_some_and(|p| eval(p, &values, &mut steps) != Ok(Value::Bool(true))) {
            continue;
        }
        let input = f
            .args
            .iter()
            .zip(&values)
            .map(|(p, v)| format!("{}={v}", p.name))
            .collect::<Vec<_>>()
            .join(", ");
        let v = match eval(body, &values, &mut steps) {
            Ok(v) => v,
            Err(e) if modeled_trap(e) => {
                return Diagnostic::new(
                    "VERIFY-002",
                    format!("{} counterexample ({input}): body traps: {e}", f.name),
                    f.span.clone(),
                )
            }
            Err(_) => continue,
        };
        values.push(v);
        match eval(post, &values, &mut steps) {
            Ok(Value::Bool(false)) => {
                return Diagnostic::new(
                    "VERIFY-002",
                    format!(
                        "{} counterexample ({input}), result={v}: postcondition is false",
                        f.name
                    ),
                    f.ensures.as_ref().unwrap().span.clone(),
                )
            }
            Err(e) if modeled_trap(e) => {
                return Diagnostic::new(
                    "VERIFY-002",
                    format!(
                        "{} counterexample ({input}), result={v}: postcondition traps: {e}",
                        f.name
                    ),
                    f.ensures.as_ref().unwrap().span.clone(),
                )
            }
            _ => {}
        }
    }
    unsupported(f, reason)
}
pub(super) fn verify(
    f: &ast::Function,
    args: &[Type],
    ret: &Type,
    body: &ir::Expr,
    pre: Option<&ir::Expr>,
    post: &ir::Expr,
    budget: &mut Budget,
) -> Result<Proof> {
    let mut types = args.to_vec();
    types.push(ret.clone());
    let n = shape(body, args)
        .and_then(|a| {
            shape(post, &types).and_then(|b| {
                pre.map(|p| shape(p, args))
                    .transpose()
                    .map(|p| a + b + p.unwrap_or(0))
            })
        })
        .map_err(|e| unsupported(f, e))?;
    // Budget accounts for symbolic tree traversal and bounded corner
    // diagnostics (at most four concrete evaluations), not domain size.
    let work = n
        .checked_mul(8)
        .ok_or_else(|| unsupported(f, "affine proof work overflow"))?;
    if budget.obligations >= MAX_OBLIGATIONS || work > MAX_MODEL_NODES.saturating_sub(budget.nodes)
    {
        return Err(Diagnostic::new(
            "VERIFY-003",
            "symbolic proof work budget exhausted",
            f.span.clone(),
        ));
    }
    budget.obligations += 1;
    budget.nodes += work;
    let mut domain = args
        .iter()
        .map(|t| {
            let i = t.integer().unwrap();
            (i.min(), i.max())
        })
        .collect::<Vec<_>>();
    let mut order = None;
    let mut sum = None;
    let equal = args.len() == 2 && args[0] == args[1];
    let unsigned_max = if equal {
        args[0].integer().filter(|i| !i.signed).map(|i| i.max())
    } else {
        None
    };
    if let Some(p) = pre {
        precondition(p, &mut domain, &mut order, equal, &mut sum, unsigned_max)
            .map_err(|e| unsupported(f, e))?;
    }
    if domain.iter().any(|(l, h)| l > h) {
        return Err(Diagnostic::new(
            "VERIFY-002",
            "affine precondition admits no input; vacuous proof rejected",
            f.span.clone(),
        ));
    }
    let relation = order
        .map(|order| {
            vertices(&domain, order).map(|vertices| RelationEvidence {
                greater_parameter: order.greater,
                lesser_parameter: order.lesser,
                minimum_difference: order.difference,
                vertices,
            })
        })
        .transpose()
        .map_err(|e| unsupported(f, e))?;
    let sum_relation = sum
        .map(|maximum_sum| {
            sum_vertices(&domain, maximum_sum).map(|vertices| SumRelationEvidence {
                maximum_sum,
                vertices,
            })
        })
        .transpose()
        .map_err(|e| unsupported(f, e))?;
    if relation.as_ref().is_some_and(|r| r.vertices.is_empty())
        || sum_relation.as_ref().is_some_and(|r| r.vertices.is_empty())
    {
        return Err(Diagnostic::new(
            "VERIFY-002",
            "affine precondition admits no input; vacuous proof rejected",
            f.span.clone(),
        ));
    }
    let clipped = Domain {
        bounds: &domain,
        vertices: relation
            .as_ref()
            .map(|r| r.vertices.as_slice())
            .or_else(|| sum_relation.as_ref().map(|r| r.vertices.as_slice())),
    };
    let mut locals = (0..args.len()).map(Affine::variable).collect::<Vec<_>>();
    let fail = |e| failure(f, body, pre, post, &clipped, e);
    let result = expr(body, &locals, &clipped).map_err(fail)?;
    let result_range = result.range(&clipped).map_err(fail)?;
    locals.push(result);
    postcondition(post, &locals, &clipped).map_err(fail)?;
    Ok(Proof {
        function: f.name.clone(),
        parameters: f
            .args
            .iter()
            .zip(args)
            .map(|(p, t)| (p.name.clone(), t.clone()))
            .collect(),
        return_type: ret.clone(),
        valuations: 0,
        admitted: 0,
        excluded: 0,
        has_requires: pre.is_some(),
        requires_evaluated_nodes: 0,
        expression_nodes: n,
        evaluated_nodes: 0,
        finite_postcondition: None,
        affine: Some(AffineEvidence {
            intervals: domain,
            result_range,
            relation,
            sum_relation,
            return_constant: result.constant,
            return_coefficients: result.coefficients,
        }),
    })
}

#[cfg(test)]
mod relation_tests {
    use super::*;
    #[test]
    fn exact_integral_vertices_match_exhaustive_small_clipped_boxes() {
        for lo0 in -3..=3 {
            for hi0 in lo0..=3 {
                for lo1 in -3..=3 {
                    for hi1 in lo1..=3 {
                        let bounds = [(lo0, hi0), (lo1, hi1)];
                        for greater in 0..2 {
                            for difference in 0..=1 {
                                let lesser = 1 - greater;
                                let points = vertices(
                                    &bounds,
                                    Order {
                                        greater,
                                        lesser,
                                        difference,
                                    },
                                )
                                .unwrap();
                                let exhaustive = (lo0..=hi0)
                                    .flat_map(|x| (lo1..=hi1).map(move |y| [x, y]))
                                    .filter(|p| p[greater] - p[lesser] >= difference)
                                    .collect::<Vec<_>>();
                                assert_eq!(points.is_empty(), exhaustive.is_empty());
                                if points.is_empty() {
                                    continue;
                                }
                                let domain = Domain {
                                    bounds: &bounds,
                                    vertices: Some(&points),
                                };
                                assert!(points.iter().all(|p| exhaustive.contains(p)));
                                for c0 in -2..=2 {
                                    for c1 in -2..=2 {
                                        let vals = exhaustive
                                            .iter()
                                            .map(|p| 5 + c0 * p[0] + c1 * p[1])
                                            .collect::<Vec<_>>();
                                        assert_eq!(
                                            Affine {
                                                constant: 5,
                                                coefficients: [c0, c1]
                                            }
                                            .range(&domain)
                                            .unwrap(),
                                            (
                                                *vals.iter().min().unwrap(),
                                                *vals.iter().max().unwrap()
                                            )
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod sum_relation_tests {
    use super::*;
    #[test]
    fn sum_clipped_integral_vertices_match_exhaustive_affine_extrema() {
        for lo0 in 0..=5 {
            for hi0 in lo0..=5 {
                for lo1 in 0..=5 {
                    for hi1 in lo1..=5 {
                        let bounds = [(lo0, hi0), (lo1, hi1)];
                        for cap in 0..=10 {
                            let points = sum_vertices(&bounds, cap).unwrap();
                            let exhaustive = (lo0..=hi0)
                                .flat_map(|x| (lo1..=hi1).map(move |y| [x, y]))
                                .filter(|p| p[0] + p[1] <= cap)
                                .collect::<Vec<_>>();
                            assert_eq!(points.is_empty(), exhaustive.is_empty());
                            if points.is_empty() {
                                continue;
                            }
                            assert!(points.iter().all(|p| exhaustive.contains(p)));
                            let d = Domain {
                                bounds: &bounds,
                                vertices: Some(&points),
                            };
                            for c0 in -2..=2 {
                                for c1 in -2..=2 {
                                    let values = exhaustive
                                        .iter()
                                        .map(|p| 5 + c0 * p[0] + c1 * p[1])
                                        .collect::<Vec<_>>();
                                    assert_eq!(
                                        Affine {
                                            constant: 5,
                                            coefficients: [c0, c1]
                                        }
                                        .range(&d)
                                        .unwrap(),
                                        (
                                            *values.iter().min().unwrap(),
                                            *values.iter().max().unwrap()
                                        )
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
