//! Closed HTTP handler validation over ordinary checked IR, not a source
//! interpreter. A sealed function carries the exact by-value primitive ABI.
use crate::{
    ast,
    diag::{Diagnostic, Result},
    ir,
    types::{Integer, Primitive, Type},
};
#[derive(Debug, Clone)]
pub(crate) struct CheckedHandler {
    function: ir::Function,
    graph: Option<CheckedGraph>,
}
impl CheckedHandler {
    pub(crate) fn graph(&self) -> Option<&CheckedGraph> {
        self.graph.as_ref()
    }
    pub(crate) fn function(&self) -> &ir::Function {
        &self.function
    }
}
fn scalar(t: &Type) -> bool {
    matches!(t, Type::Primitive(Primitive::Bool | Primitive::Integer(_)))
}
fn spend(budget: &mut usize) -> bool {
    if *budget == 0 {
        false
    } else {
        *budget -= 1;
        true
    }
}
fn expr(e: &ir::Expr, budget: &mut usize) -> bool {
    use ir::ExprKind as E;
    if !spend(budget) || !scalar(&e.ty) {
        return false;
    }
    match &e.kind {
        E::Int(_) | E::Bool(_) | E::Local(_) => true,
        E::Convert { value, .. } | E::Unary(_, value) => expr(value, budget),
        E::Binary(_, a, b) => expr(a, budget) && expr(b, budget),
        _ => false,
    }
}
fn body(stmts: &[ir::Stmt], budget: &mut usize) -> bool {
    use ir::Stmt as S;
    stmts.iter().all(|s| {
        spend(budget)
            && match s {
                S::Store(_, e) | S::Return(Some(e)) => expr(e, budget),
                S::If(c, a, b) => expr(c, budget) && body(a, budget) && body(b, budget),
                _ => false,
            }
    })
}
pub(crate) fn check(f: ast::Function) -> Result<CheckedHandler> {
    check_leaf(f, false)
}
pub(crate) fn check_pair(f: ast::Function) -> Result<CheckedHandler> {
    check_leaf(f, true)
}
fn check_leaf(f: ast::Function, pair: bool) -> Result<CheckedHandler> {
    let span = f.span.clone();
    let invalid = || {
        Diagnostic::new(
            "HTTP-001",
            if pair {
                "HTTP JSON pair handler requires ordered left:UInt64,right:UInt64 by-value parameters and UInt64 return, bounded pure scalar native IR, no loops, calls, effects, references, contracts or resources"
            } else {
                "HTTP uint handler requires one exact by-value UInt64 parameter and UInt64 return, bounded pure scalar native IR, no loops, calls, effects, references, contracts or resources"
            },
            span.clone(),
        )
    };
    if f.name == "main"
        || f.args.len() != if pair { 2 } else { 1 }
        || f.args
            .iter()
            .any(|a| a.borrow.is_some() || a.ty.name != "UInt64")
        || pair && (f.args[0].name != "left" || f.args[1].name != "right")
        || f.result.name != "UInt64"
        || !f.type_params.is_empty()
        || !f.throws.is_empty()
        || f.requires.is_some()
        || f.ensures.is_some()
    {
        return Err(invalid());
    }
    let p = ast::Program {
        stdout: false,
        network: false,
        web: false,
        heap: false,
        gc: false,
        input: false,
        secret: false,
        html_text: false,
        distinct: vec![],
        structs: vec![],
        enums: vec![],
        generic_instances: vec![],
        functions: vec![
            f,
            ast::Function {
                name: "main".into(),
                type_params: vec![],
                args: vec![],
                result: ast::TypeRef {
                    name: "Unit".into(),
                    span: span.clone(),
                },
                throws: vec![],
                requires: None,
                ensures: None,
                body: vec![],
                span: span.clone(),
            },
        ],
    };
    let p = crate::sema::lower(&crate::specialize::expand(p)?)?;
    if p.stdout
        || p.listener.is_some()
        || p.heap_pages.is_some()
        || p.gc_pages.is_some()
        || !p.proofs.is_empty()
        || p.functions.len() != 2
        || p.main != 1
    {
        return Err(invalid());
    }
    let f = &p.functions[0];
    let t = Type::Primitive(Primitive::Integer(Integer {
        signed: false,
        bits: 64,
    }));
    if f.args != vec![t.clone(); if pair { 2 } else { 1 }]
        || f.result != t
        || !f.throws.is_empty()
        || f.requires.is_some()
        || !f.arena_slots.is_empty()
        || !f.heap_slots.is_empty()
        || !f.locals.checked_add(f.scratch).is_some_and(|n| n <= 256)
        || !body(&f.body, &mut 512)
    {
        return Err(invalid());
    }
    Ok(CheckedHandler {
        function: f.clone(),
        graph: None,
    })
}

// Graph certificates are compiler-owned, derived only from checked IR. Call
// occurrences (including all branch arms) are counted separately for work.
#[derive(Debug, Clone)]
pub(crate) struct CheckedGraph {
    pub(crate) functions: Vec<ir::Function>,
    calls: Vec<Vec<usize>>,
    structural_nodes: usize,
    expanded_nodes: usize,
    depth: usize,
    stack_qwords: usize,
}
impl CheckedGraph {
    pub(crate) fn policy(&self) -> String {
        let mut s = format!("web.uint_query.graph.functions={}\nweb.uint_query.graph.structural_nodes={}\nweb.uint_query.graph.expanded_nodes={}\nweb.uint_query.graph.activation_depth={}\nweb.uint_query.graph.stack_qwords={}\n",self.functions.len(),self.structural_nodes,self.expanded_nodes,self.depth,self.stack_qwords);
        for (i, f) in self.functions.iter().enumerate() {
            let args = f
                .args
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let calls = self.calls[i]
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(",");
            s.push_str(&format!("web.uint_query.graph.function.{i}={}({args})->{}\nweb.uint_query.graph.calls.{i}={calls}\n",f.name,f.result));
        }
        s
    }
}
fn graph_expr(
    e: &ir::Expr,
    fs: &[ir::Function],
    calls: &mut Vec<usize>,
    budget: &mut usize,
) -> bool {
    use ir::ExprKind as E;
    if !spend(budget) || !scalar(&e.ty) {
        return false;
    }
    match &e.kind {
        E::Int(_) | E::Bool(_) | E::Local(_) => true,
        E::Convert { value, .. } | E::Unary(_, value) => graph_expr(value, fs, calls, budget),
        E::Binary(_, a, b) => graph_expr(a, fs, calls, budget) && graph_expr(b, fs, calls, budget),
        E::Call(id, args) => {
            let Some(f) = fs.get(*id) else {
                return false;
            };
            if e.ty != f.result
                || args.len() != f.args.len()
                || !args.iter().zip(&f.args).all(|(a, t)| a.ty == *t)
            {
                return false;
            }
            calls.push(*id);
            args.iter().all(|a| graph_expr(a, fs, calls, budget))
        }
        _ => false,
    }
}
fn graph_body(
    stmts: &[ir::Stmt],
    fs: &[ir::Function],
    calls: &mut Vec<usize>,
    budget: &mut usize,
) -> bool {
    use ir::Stmt as S;
    stmts.iter().all(|s| {
        spend(budget)
            && match s {
                S::Store(_, e) | S::Return(Some(e)) => graph_expr(e, fs, calls, budget),
                S::If(c, a, b) => {
                    graph_expr(c, fs, calls, budget)
                        && graph_body(a, fs, calls, budget)
                        && graph_body(b, fs, calls, budget)
                }
                _ => false,
            }
    })
}
#[derive(Debug, Clone, Copy)]
struct Cost {
    work: usize,
    depth: usize,
    stack: usize,
}
fn graph_cost(
    i: usize,
    calls: &[Vec<usize>],
    nodes: &[usize],
    frames: &[usize],
    active: &mut [bool],
    memo: &mut [Option<Cost>],
) -> Option<Cost> {
    if active[i] {
        return None;
    }
    if let Some(c) = memo[i] {
        return Some(c);
    }
    active[i] = true;
    let mut work = nodes[i];
    let mut child_depth = 0;
    let mut child_stack = 0;
    for &j in &calls[i] {
        let c = graph_cost(j, calls, nodes, frames, active, memo)?;
        work = work.checked_add(c.work)?;
        child_depth = child_depth.max(c.depth);
        child_stack = child_stack.max(c.stack);
    }
    // Generator rounds frame words to a multiple of 2. One saved RBP,
    // one incoming return address, at most one outgoing alignment pad, and
    // at most one outstanding temporary push per scalar expression node
    // (conservatively include all statement nodes too). All frames along
    // the worst syntactic call chain are summed.
    let own = frames[i].checked_add(1)? & !1;
    let own = own.checked_add(3)?.checked_add(nodes[i])?;
    let c = Cost {
        work,
        depth: 1usize.checked_add(child_depth)?,
        stack: own.checked_add(child_stack)?,
    };
    if c.work > 4096 || c.depth > 4 || c.stack > 2048 {
        return None;
    }
    active[i] = false;
    memo[i] = Some(c);
    Some(c)
}
pub(crate) fn check_graph(mut functions: Vec<ast::Function>) -> Result<CheckedHandler> {
    let span = functions[0].span.clone();
    let invalid = || {
        Diagnostic::new("HTTP-002","HTTP uint graph requires exact pure scalar signatures, reachable acyclic closed native IR, at most 8 functions, 6 arguments, 256 frame qwords per function, 1024 structural nodes, 4 activations, 2048 stack qwords and 4096 expanded nodes",span.clone())
    };
    if !(2..=8).contains(&functions.len()) {
        return Err(invalid());
    }
    let primitive = |name: &str| {
        matches!(
            Primitive::from_name(name),
            Some(Primitive::Bool | Primitive::Integer(_))
        )
    };
    for f in &functions {
        if f.name == "main"
            || !(1..=6).contains(&f.args.len())
            || f.args
                .iter()
                .any(|a| a.borrow.is_some() || !primitive(&a.ty.name))
            || !primitive(&f.result.name)
            || !f.type_params.is_empty()
            || !f.throws.is_empty()
            || f.requires.is_some()
            || f.ensures.is_some()
        {
            return Err(invalid());
        }
    }
    if functions[0].args.len() != 1
        || functions[0].args[0].ty.name != "UInt64"
        || functions[0].result.name != "UInt64"
    {
        return Err(invalid());
    }
    let count = functions.len();
    functions.push(ast::Function {
        name: "main".into(),
        type_params: vec![],
        args: vec![],
        result: ast::TypeRef {
            name: "Unit".into(),
            span: span.clone(),
        },
        throws: vec![],
        requires: None,
        ensures: None,
        body: vec![],
        span: span.clone(),
    });
    let p = ast::Program {
        stdout: false,
        network: false,
        web: false,
        heap: false,
        gc: false,
        input: false,
        secret: false,
        html_text: false,
        distinct: vec![],
        structs: vec![],
        enums: vec![],
        generic_instances: vec![],
        functions,
    };
    let p = crate::sema::lower(&crate::specialize::expand(p)?)?;
    if p.stdout
        || p.listener.is_some()
        || p.heap_pages.is_some()
        || p.gc_pages.is_some()
        || !p.proofs.is_empty()
        || p.functions.len() != count + 1
        || p.main != count
    {
        return Err(invalid());
    }
    let fs = &p.functions[..count];
    let mut calls = vec![vec![]; count];
    let mut nodes = vec![];
    let mut frames = vec![];
    let mut budget = 1024;
    for (i, f) in fs.iter().enumerate() {
        if !(1..=6).contains(&f.args.len())
            || !f.args.iter().all(scalar)
            || !scalar(&f.result)
            || !f.throws.is_empty()
            || f.requires.is_some()
            || !f.arena_slots.is_empty()
            || !f.heap_slots.is_empty()
        {
            return Err(invalid());
        }
        let frame = f
            .locals
            .checked_add(f.scratch)
            .filter(|n| *n <= 256)
            .ok_or_else(&invalid)?;
        let before = budget;
        if !graph_body(&f.body, fs, &mut calls[i], &mut budget) {
            return Err(invalid());
        }
        nodes.push(before - budget);
        frames.push(frame);
    }
    let mut memo = vec![None; count];
    let cost = graph_cost(
        0,
        &calls,
        &nodes,
        &frames,
        &mut vec![false; count],
        &mut memo,
    )
    .ok_or_else(&invalid)?;
    if memo.iter().any(Option::is_none) {
        return Err(invalid());
    }
    Ok(CheckedHandler {
        function: fs[0].clone(),
        graph: Some(CheckedGraph {
            functions: fs.to_vec(),
            calls,
            structural_nodes: 1024 - budget,
            expanded_nodes: cost.work,
            depth: cost.depth,
            stack_qwords: cost.stack,
        }),
    })
}
