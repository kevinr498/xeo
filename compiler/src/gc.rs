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
    typed: Option<ir::GcLayout>,
    typed_ops: BTreeSet<(u8, bool)>,
    nominals: BTreeMap<String, Primitive>,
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
    fn tag(&self, root: u8) -> u8 {
        self.typed
            .as_ref()
            .map(|l| l.roots[usize::from(root)])
            .unwrap_or(0)
    }
    fn exact_root(&self, expected: u8, actual: u8, span: ast::Span) -> Result<()> {
        if self.tag(expected) != self.tag(actual) {
            return Err(err(
                span,
                "managed graph operations require identical logical payload types",
            ));
        }
        Ok(())
    }
    fn typed_invoke(&mut self, root: u8, create: bool, args: Vec<Expr>, span: ast::Span) -> Expr {
        if self.typed.is_none() {
            return self.invoke(if create { "$gc_create" } else { "$gc_value" }, args, span);
        }
        let tag = self.tag(root);
        assert!(tag > 0);
        self.typed_ops.insert((tag, create));
        expr(
            E::Call(
                format!("$gc_{}_{tag}", if create { "create" } else { "value" }),
                args,
            ),
            span,
        )
    }
    fn bind_root_type(
        &mut self,
        id: u8,
        annotation: Option<&ast::TypeRef>,
        span: ast::Span,
    ) -> Result<()> {
        if let Some(layout) = self.typed.as_mut() {
            let name=annotation.and_then(|a|a.name.strip_prefix("Gc<")?.strip_suffix('>')).ok_or_else(||err(span.clone(),"typed managed roots require explicit Gc<T> annotation; GcNode/inference cannot mix"))?;
            let tag = layout
                .types
                .iter()
                .position(|(n, _)| n == name)
                .ok_or_else(|| err(span.clone(), "unsupported logical Gc<T> type"))?
                + 1;
            layout.roots[usize::from(id)] = tag as u8;
        } else if annotation.is_some_and(|a| a.name != "GcNode") {
            return Err(err(span, "managed root annotation must be GcNode"));
        }
        Ok(())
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
    if name=="gc.value" {return Ok(self.typed_invoke(idx,false,vec![index(idx,span.clone())],span))}
    let op=if name=="gc.hasLeft"{"$gc_hasLeft"}else{"$gc_hasRight"};
    return Ok(self.invoke(op,vec![index(idx,span.clone())],span))
   }
   E::Call(name,args) if Primitive::from_name(&name).is_some() || name=="io.println" || (self.typed.is_some() && (name=="unwrap" || self.nominals.contains_key(&name))) => E::Call(name,args.into_iter().map(|a|self.scalar(a)).collect::<Result<Vec<_>>>()?),
   _=>return Err(err(span,"managed profile scalar expressions cannot contain handles, references, aggregate values, user calls or other capabilities"))
  };
        Ok(expr(kind, span))
    }
    fn root_init(&mut self, dest: u8, init: Expr) -> Result<Expr> {
        let span = init.span.clone();
        let (op,arg)=match init.kind{
    E::Name(n)=>{let src=self.root(&expr(E::Name(n),span.clone()))?;self.exact_root(dest,src,span.clone())?;("$gc_alias",index(src,span.clone()))},
    E::Call(n,mut a) if matches!(n.as_str(),"gc.node"|"gc.left"|"gc.right")&&a.len()==1=>{
      let a=a.pop().unwrap();
      if n=="gc.node" { let value=self.scalar(a)?;return Ok(self.typed_invoke(dest,true,vec![index(dest,span.clone()),value],span)) } else {
       let i=self.root(&a)?;self.exact_root(dest,i,span.clone())?;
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
     if self.is_root_init(&init) || annotation.as_ref().is_some_and(|a|a.name=="GcNode"||a.name.starts_with("Gc<")){
      if self.next==64{return Err(err(span,"managed profile permits at most 64 lexical root declarations"))}
      let id=self.next;self.next+=1;
      self.bind_root_type(id,annotation.as_ref(),span.clone())?;
      let init=self.root_init(id,init)?;
      self.locals.insert(name,Local::Root{index:id,mutable});
      roots.push(id);
      S::Expr(init)
     }else{
      if annotation.as_ref().is_some_and(|a|Primitive::from_name(&a.name).is_none()&&!self.nominals.contains_key(&a.name)){return Err(err(span,"managed profile ordinary local types must be primitive or admitted distinct scalar"))}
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
       if arity==2 {self.exact_root(self.root(&args[0])?,self.root(&args[1])?,span.clone())?;}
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
    let typed_mode = p.generic_instances.iter().any(|i| i.base == "Gc");
    let mut nominals = BTreeMap::new();
    let typed = if typed_mode {
        for d in &p.distinct {
            let repr = Primitive::from_name(&d.base.name)
                .filter(|p| p.comparable())
                .ok_or_else(|| err(d.span.clone(), "typed Gc admits distinct Bool/integer only"))?;
            if d.name == "Gc"
                || d.name == "GcNode"
                || nominals.insert(d.name.clone(), repr).is_some()
            {
                return Err(err(
                    d.span.clone(),
                    "duplicate or reserved managed nominal type",
                ));
            }
        }
        let mut types = BTreeMap::new();
        for i in &p.generic_instances {
            if i.base != "Gc" || i.args.len() != 1 {
                return Err(err(
                    i.span.clone(),
                    "typed managed profile permits only Gc<T> generic annotations",
                ));
            }
            let name = &i.args[0].name;
            let repr = Primitive::from_name(name)
                .or_else(|| nominals.get(name).copied())
                .filter(|p| p.comparable())
                .ok_or_else(|| {
                    err(
                        i.span.clone(),
                        "Gc<T> requires primitive or distinct Bool/integer payload",
                    )
                })?;
            types.insert(name.clone(), repr);
        }
        if types.is_empty() || types.len() > 16 {
            return Err(err(
                0..0,
                "typed managed profile requires 1..16 canonical payload types",
            ));
        }
        p.generic_instances.clear();
        Some(ir::GcLayout {
            types: types.into_iter().collect(),
            roots: [0; 64],
        })
    } else {
        None
    };
    if p.heap
        || p.network
        || p.web
        || (!typed_mode && !p.distinct.is_empty())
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
        typed,
        typed_ops: BTreeSet::new(),
        nominals,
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
    if let Some(layout) = &lower.typed {
        for &(tag, create) in &lower.typed_ops {
            let (name, repr) = &layout.types[usize::from(tag) - 1];
            let args = if create {
                vec!["UInt64", name.as_str()]
            } else {
                vec!["UInt64"]
            };
            let ret = if create { "Unit" } else { name.as_str() };
            let value = if *repr == Primitive::Bool {
                expr(E::Bool(false), 0..0)
            } else {
                expr(E::Call(repr.to_string(), vec![expr(E::Int(0), 0..0)]), 0..0)
            };
            let value = if lower.nominals.contains_key(name) {
                expr(E::Call(name.clone(), vec![value]), 0..0)
            } else {
                value
            };
            let body = if create {
                vec![]
            } else {
                vec![Stmt {
                    kind: S::Return(Some(value)),
                    span: 0..0,
                }]
            };
            p.functions.push(ast::Function {
                name: format!("$gc_{}_{tag}", if create { "create" } else { "value" }),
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
    }
    p.gc = false;
    let mut ir = crate::sema::lower(&p)?;
    ir.gc_pages = if lower.ops.is_empty() && lower.typed_ops.is_empty() {
        None
    } else {
        pages
    };
    ir.gc_layout = lower.typed;
    Ok(ir)
}
