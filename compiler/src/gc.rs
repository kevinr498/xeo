//! Closed compiler-managed graph profile. Source handles are lexical root names,
//! never ordinary numbers. The private lowered scalar calls contain only compiler
//! assigned root indices, and ordinary sema/codegen checks all scalar operands.
use crate::{
    ast::{self, Expr, ExprKind as E, Stmt, StmtKind as S},
    diag::{Diagnostic, Result},
    ir,
    types::Primitive,
};
use std::collections::{BTreeMap, BTreeSet};

const OPS: &[(&str, &str, &[&str], &str)] = &[
    ("$gc_create", ".Lgc_create", &["UInt64", "UInt64"], "Unit"),
    ("$gc_alias", ".Lgc_alias", &["UInt64", "UInt64"], "Unit"),
    ("$gc_left", ".Lgc_left", &["UInt64", "UInt64"], "Unit"),
    ("$gc_right", ".Lgc_right", &["UInt64", "UInt64"], "Unit"),
    ("$gc_setLeft", ".Lgc_setLeft", &["UInt64", "UInt64"], "Unit"),
    (
        "$gc_setRight",
        ".Lgc_setRight",
        &["UInt64", "UInt64"],
        "Unit",
    ),
    ("$gc_clearLeft", ".Lgc_clearLeft", &["UInt64"], "Unit"),
    ("$gc_clearRight", ".Lgc_clearRight", &["UInt64"], "Unit"),
    ("$gc_value", ".Lgc_value", &["UInt64"], "UInt64"),
    ("$gc_hasLeft", ".Lgc_hasLeft", &["UInt64"], "Bool"),
    ("$gc_hasRight", ".Lgc_hasRight", &["UInt64"], "Bool"),
    ("$gc_clear", ".Lgc_clear", &["UInt64"], "Unit"),
    ("$gc_collect", ".Lgc_collect", &[], "Unit"),
];
pub(crate) fn intrinsic(name: &str) -> Option<&'static str> {
    OPS.iter().find(|o| o.0 == name).map(|o| o.1)
}
fn err(span: ast::Span, msg: &str) -> Diagnostic {
    Diagnostic::new("GC-001", msg, span)
}
fn tr(name: &str) -> ast::TypeRef {
    ast::TypeRef {
        name: name.into(),
        span: 0..0,
    }
}
fn expr(kind: E, span: ast::Span) -> Expr {
    Expr { kind, span }
}
fn index(i: u8, span: ast::Span) -> Expr {
    expr(
        E::Call("UInt64".into(), vec![expr(E::Int(i.into()), span.clone())]),
        span,
    )
}
fn statement(e: Expr) -> Stmt {
    Stmt {
        span: e.span.clone(),
        kind: S::Expr(e),
    }
}
#[derive(Clone, Copy)]
enum Local {
    Scalar,
    Root { index: u8, mutable: bool },
}
struct Lower {
    locals: BTreeMap<String, Local>,
    used: BTreeSet<String>,
    ops: BTreeSet<&'static str>,
    next: u8,
}
impl Lower {
    fn invoke(&mut self, name: &str, args: Vec<Expr>, span: ast::Span) -> Expr {
        let op = OPS
            .iter()
            .find(|o| o.0 == name)
            .expect("compiler-owned operation")
            .0;
        self.ops.insert(op);
        expr(E::Call(op.into(), args), span)
    }
    fn root(&self, e: &Expr) -> Result<u8> {
        if let E::Name(name) = &e.kind {
            if let Some(Local::Root { index, .. }) = self.locals.get(name) {
                return Ok(*index);
            }
        }
        Err(err(
            e.span.clone(),
            "GC operation requires an initialized lexical GcNode root",
        ))
    }
    fn scalar(&mut self, e: Expr) -> Result<Expr> {
        let span = e.span;
        let kind=match e.kind{
   E::Int(v)=>E::Int(v), E::Bool(v)=>E::Bool(v), E::String(v)=>E::String(v),
   E::Name(n) if matches!(self.locals.get(&n),Some(Local::Scalar))=>E::Name(n),
   E::Binary(op,a,b)=>E::Binary(op,Box::new(self.scalar(*a)?),Box::new(self.scalar(*b)?)),
   E::Unary(op,a)=>E::Unary(op,Box::new(self.scalar(*a)?)),
   E::Call(name,args) if matches!(name.as_str(),"gc.value"|"gc.hasLeft"|"gc.hasRight")=>{
    if args.len()!=1{return Err(err(span,"GC query requires exactly one root"))}
    let idx=self.root(&args[0])?;
    let op=match name.as_str(){"gc.value"=>"$gc_value","gc.hasLeft"=>"$gc_hasLeft",_=>"$gc_hasRight"};
    return Ok(self.invoke(op,vec![index(idx,span.clone())],span))
   }
   E::Call(name,args) if Primitive::from_name(&name).is_some() || name=="io.println" => E::Call(name,args.into_iter().map(|a|self.scalar(a)).collect::<Result<Vec<_>>>()?),
   _=>return Err(err(span,"managed profile scalar expressions cannot contain handles, references, aggregate values, user calls or other capabilities"))
  };
        Ok(expr(kind, span))
    }
    fn root_init(&mut self, dest: u8, init: Expr) -> Result<Expr> {
        let span = init.span.clone();
        let (op,arg)=match init.kind{
    E::Name(n)=>("$gc_alias",index(self.root(&expr(E::Name(n),span.clone()))?,span.clone())),
    E::Call(n,mut a) if matches!(n.as_str(),"gc.node"|"gc.left"|"gc.right")&&a.len()==1=>{
      let a=a.pop().unwrap();
      if n=="gc.node" { ("$gc_create",self.scalar(a)?) } else {
       let i=self.root(&a)?;
       (if n=="gc.left"{"$gc_left"}else{"$gc_right"},index(i,span.clone()))
      }
    }
    _=>return Err(err(span,"GcNode initializer must be gc.node(UInt64), alias, gc.left(root) or gc.right(root)"))
  };
        Ok(self.invoke(op, vec![index(dest, span.clone()), arg], span))
    }
    fn is_root_init(&self, e: &Expr) -> bool {
        match &e.kind {
            E::Name(n) => matches!(self.locals.get(n), Some(Local::Root { .. })),
            E::Call(n, _) => matches!(n.as_str(), "gc.node" | "gc.left" | "gc.right"),
            _ => false,
        }
    }
    fn block(&mut self, body: Vec<Stmt>) -> Result<Vec<Stmt>> {
        fn terminal(b: &[Stmt]) -> bool {
            b.last().is_some_and(|s| match &s.kind {
                S::Return(None) => true,
                S::If { yes, no, .. } => terminal(yes) && terminal(no),
                _ => false,
            })
        }
        let ends = terminal(&body);
        let prior = self.locals.clone();
        let mut roots = Vec::new();
        let mut out = Vec::new();
        for stmt in body {
            let span = stmt.span.clone();
            let kind=match stmt.kind{
    S::Bind{name,mutable,annotation,init}=>{
     if !self.used.insert(name.clone())||name=="GcNode"||Primitive::from_name(&name).is_some(){return Err(err(span,"managed profile requires distinct non-reserved local names (no shadowing)"))}
     if self.is_root_init(&init) || annotation.as_ref().is_some_and(|a|a.name=="GcNode"){
      if annotation.as_ref().is_some_and(|a|a.name!="GcNode"){return Err(err(span,"managed root annotation must be GcNode"))}
      if self.next==64{return Err(err(span,"managed profile permits at most 64 lexical root declarations"))}
      let id=self.next;self.next+=1;
      let init=self.root_init(id,init)?;
      self.locals.insert(name,Local::Root{index:id,mutable});
      roots.push(id);
      S::Expr(init)
     }else{
      if annotation.as_ref().is_some_and(|a|Primitive::from_name(&a.name).is_none()){return Err(err(span,"managed profile ordinary local types must be primitive"))}
      let init=self.scalar(init)?;
      self.locals.insert(name.clone(),Local::Scalar);
      S::Bind{name,mutable,annotation,init}
     }
    }
    S::Assign{name,dereference:false,compound,value}=>{
     match self.locals.get(&name).copied(){
      Some(Local::Root{index,mutable:true}) if compound.is_none()=>S::Expr(self.root_init(index,value)?),
      Some(Local::Scalar)=>S::Assign{name,dereference:false,compound,value:self.scalar(value)?},
      _=>return Err(err(span,"invalid managed root assignment (requires mutable whole root)"))
     }
    }
    S::Expr(e)=>{
     if let E::Call(n,args)=&e.kind{
      let op=match n.as_str(){"gc.setLeft"=>Some(("$gc_setLeft",2)),"gc.setRight"=>Some(("$gc_setRight",2)),"gc.clearLeft"=>Some(("$gc_clearLeft",1)),"gc.clearRight"=>Some(("$gc_clearRight",1)),"gc.collect"=>Some(("$gc_collect",0)),_=>None};
      if let Some((op,arity))=op{
       if args.len()!=arity{return Err(err(span,"wrong managed operation arity"))}
       let args=args.iter().map(|a|self.root(a).map(|i|index(i,a.span.clone()))).collect::<Result<Vec<_>>>()?;
       S::Expr(self.invoke(op,args,span.clone()))
      }else{S::Expr(self.scalar(e)?)}
     }else{S::Expr(self.scalar(e)?)}
    }
    S::If{condition,yes,no}=>S::If{condition:self.scalar(condition)?,yes:self.block(yes)?,no:self.block(no)?},
    S::While{condition,body}=>S::While{condition:self.scalar(condition)?,body:self.block(body)?},
    S::Return(None)=>{
     let roots=self.locals.values().filter_map(|l|match l{Local::Root{index,..}=>Some(*index),_=>None}).collect::<Vec<_>>();
     for id in roots{out.push(statement(self.invoke("$gc_clear",vec![index(id,span.clone())],span.clone())))}
     S::Return(None)
    }
    _=>return Err(err(span,"managed profile supports primitive locals, root bindings, if/while, graph operations and bare main return only"))
   };
            out.push(Stmt { kind, span });
        }
        if !ends {
            for id in roots.into_iter().rev() {
                out.push(statement(self.invoke(
                    "$gc_clear",
                    vec![index(id, 0..0)],
                    0..0,
                )))
            }
        }
        self.locals = prior;
        Ok(out)
    }
}
pub(crate) fn check(mut p: ast::Program, pages: Option<u8>) -> Result<ir::Program> {
    if !pages.is_some_and(|n| (1..=16).contains(&n)) {
        return Err(Diagnostic::new(
            "SEC-005",
            "import std.gc requires explicit memory.gc.pages=1..16",
            0..0,
        ));
    }
    if p.heap
        || p.network
        || p.web
        || !p.distinct.is_empty()
        || !p.structs.is_empty()
        || !p.enums.is_empty()
        || !p.generic_instances.is_empty()
        || p.functions.len() != 1
    {
        return Err(err(0..0,"managed graph profile is isolated main-only; no heap, arena, network, user types/functions, exceptions or generics"));
    }
    let f = &mut p.functions[0];
    if f.name != "main"
        || !f.args.is_empty()
        || f.result.name != "Unit"
        || !f.type_params.is_empty()
        || !f.throws.is_empty()
        || f.requires.is_some()
        || f.ensures.is_some()
    {
        return Err(err(
            f.span.clone(),
            "managed graph profile requires plain fn main()",
        ));
    }
    let mut lower = Lower {
        locals: BTreeMap::new(),
        used: BTreeSet::new(),
        ops: BTreeSet::new(),
        next: 0,
    };
    f.body = lower.block(std::mem::take(&mut f.body))?;
    // The compiler-only symbols contain '$', rejected by lexer for source names.
    // Ordinary sema checks argument types and emits ordinary native ABI calls.
    // Backend replaces these exact sealed function bodies with trusted routines.
    for (name, _, args, ret) in OPS.iter().filter(|o| lower.ops.contains(o.0)) {
        let body = if *ret == "Unit" {
            vec![]
        } else {
            vec![Stmt {
                kind: S::Return(Some(expr(
                    if *ret == "Bool" {
                        E::Bool(false)
                    } else {
                        index(0, 0..0).kind
                    },
                    0..0,
                ))),
                span: 0..0,
            }]
        };
        p.functions.push(ast::Function {
            name: (*name).into(),
            type_params: vec![],
            args: args
                .iter()
                .enumerate()
                .map(|(i, t)| ast::Param {
                    name: format!("arg{i}"),
                    borrow: None,
                    ty: tr(t),
                    span: 0..0,
                })
                .collect(),
            result: tr(ret),
            throws: vec![],
            requires: None,
            ensures: None,
            body,
            span: 0..0,
        });
    }
    p.gc = false;
    let mut ir = crate::sema::lower(&p)?;
    ir.gc_pages = if lower.ops.is_empty() { None } else { pages };
    Ok(ir)
}
