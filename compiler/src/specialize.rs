//! Closed, deterministic AST specialization. No generic values reach typed IR.
//! Every concrete clone is subsequently checked by ordinary semantic analysis.
//! Templates carry no universal proof or runtime type erasure.
use crate::{
    ast::*,
    diag::{Diagnostic, Result},
    types::Primitive,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_SPECIALIZATIONS: usize = 128;
const MAX_AGGREGATE_SPECIALIZATIONS: usize = 128;
const MAX_EXPANSION_DEPTH: usize = 32;
const MAX_TYPE_KEY: usize = 2048;
const MAX_CONCRETE_GENERIC_TYPES: usize = 512;

fn err(msg: impl Into<String>, span: &Span) -> Diagnostic {
    Diagnostic::new("GEN-001", msg, span.clone())
}
fn reserved(name: &str) -> bool {
    Primitive::from_name(name).is_some()
        || matches!(
            name,
            "Unit"
                | "Optional"
                | "Result"
                | "Owned"
                | "ArenaBox"
                | "HeapBox"
                | "HeapVec"
                | "allocate"
                | "extract"
                | "drop"
                | "own"
                | "take"
                | "unwrap"
                | "any"
                | "Any"
                | "main"
                | "io"
                | "_"
        )
}
type Substitution = BTreeMap<String, String>;
#[derive(Clone)]
enum AggregateTemplate {
    Struct(StructDecl),
    Enum(EnumDecl),
}
impl AggregateTemplate {
    fn params(&self) -> &[(String, Span)] {
        match self {
            Self::Struct(d) => &d.type_params,
            Self::Enum(d) => &d.type_params,
        }
    }
    fn span(&self) -> &Span {
        match self {
            Self::Struct(d) => &d.span,
            Self::Enum(d) => &d.span,
        }
    }
}
struct Job {
    aggregate: bool,
    key: String,
    template: String,
    substitution: Substitution,
    depth: usize,
}
struct Expander {
    templates: BTreeMap<String, Function>,
    aggregate_templates: BTreeMap<String, AggregateTemplate>,
    known_types: BTreeSet<String>,
    parsed_types: BTreeMap<String, GenericInstance>,
    concrete_types: BTreeMap<String, GenericInstance>,
    scheduled: BTreeSet<String>,
    scheduled_aggregates: BTreeSet<String>,
    used_aggregate_templates: BTreeSet<String>,
    used_templates: BTreeSet<String>,
    jobs: VecDeque<Job>,
}
impl Expander {
    fn type_name(
        &mut self,
        name: &str,
        span: &Span,
        subst: &Substitution,
        depth: usize,
    ) -> Result<String> {
        if let Some((element, len)) = name
            .strip_prefix('[')
            .and_then(|n| n.strip_suffix(']'))
            .and_then(|n| n.split_once(';'))
        {
            // Arrays are fixed concrete value types, not user specializations.
            let element = self.type_name(element, span, subst, depth)?;
            return Ok(format!("[{element};{len}]"));
        }
        if let Some(v) = subst.get(name) {
            return Ok(v.clone());
        }
        if let Some(generic) = self.parsed_types.get(name).cloned() {
            let mut args = Vec::with_capacity(generic.args.len());
            for arg in generic.args {
                let name = self.type_name(&arg.name, &arg.span, subst, depth)?;
                args.push(TypeRef {
                    name,
                    span: arg.span,
                });
            }
            let key = format!(
                "{}<{}>",
                generic.base,
                args.iter()
                    .map(|t| t.name.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            );
            if key.len() > MAX_TYPE_KEY {
                return Err(err(
                    "concrete type specialization key exceeds 2048 characters",
                    span,
                ));
            }
            if !matches!(
                generic.base.as_str(),
                "Optional" | "Result" | "Owned" | "ArenaBox" | "HeapBox" | "HeapVec"
            ) {
                self.request_aggregate(&generic.base, &key, &args, span, depth + 1)?;
                return Ok(key);
            }
            if !self.concrete_types.contains_key(&key) {
                if self.concrete_types.len() >= MAX_CONCRETE_GENERIC_TYPES {
                    return Err(err(
                        "too many concrete Optional/Result specializations (limit 512)",
                        span,
                    ));
                }
                self.concrete_types.insert(
                    key.clone(),
                    GenericInstance {
                        name: key.clone(),
                        base: generic.base,
                        args,
                        span: span.clone(),
                    },
                );
            }
            return Ok(key);
        }
        if self.aggregate_templates.contains_key(name) {
            return Err(err(
                format!("generic aggregate '{name}' requires explicit type arguments"),
                span,
            ));
        }
        Ok(name.to_owned())
    }
    fn ty(&mut self, ty: &mut TypeRef, subst: &Substitution, depth: usize) -> Result<()> {
        ty.name = self.type_name(&ty.name, &ty.span, subst, depth)?;
        Ok(())
    }
    fn qualified(
        &mut self,
        name: &mut String,
        span: &Span,
        subst: &Substitution,
        depth: usize,
    ) -> Result<()> {
        if let Some((base, variant)) = name.split_once('.') {
            if self.parsed_types.contains_key(base) {
                let base = self.type_name(base, span, subst, depth)?;
                *name = format!("{base}.{variant}");
            } else if self.aggregate_templates.contains_key(base) {
                return Err(err(
                    format!("generic aggregate '{base}' requires explicit ::<type arguments>"),
                    span,
                ));
            }
        } else if self.parsed_types.contains_key(name) {
            *name = self.type_name(name, span, subst, depth)?;
        } else if self.aggregate_templates.contains_key(name) {
            return Err(err(
                format!("generic aggregate '{name}' requires explicit ::<type arguments>"),
                span,
            ));
        }
        Ok(())
    }
    fn request_aggregate(
        &mut self,
        base: &str,
        key: &str,
        args: &[TypeRef],
        span: &Span,
        depth: usize,
    ) -> Result<()> {
        let params = self
            .aggregate_templates
            .get(base)
            .ok_or_else(|| err(format!("'{base}' is not a generic struct or enum"), span))?
            .params()
            .to_vec();
        if params.len() != args.len() {
            return Err(err(
                format!(
                    "'{base}' expects {} type arguments, got {}",
                    params.len(),
                    args.len()
                ),
                span,
            ));
        }
        for ty in args {
            self.validate_arg(ty)?;
        }
        if !self.scheduled_aggregates.contains(key) {
            if depth > MAX_EXPANSION_DEPTH {
                return Err(err("generic expansion exceeds 32 specialization levels (possibly expanding recursion)",span));
            }
            if self.scheduled_aggregates.len() >= MAX_AGGREGATE_SPECIALIZATIONS {
                return Err(err(
                    "too many generic aggregate specializations (limit 128)",
                    span,
                ));
            }
            self.scheduled_aggregates.insert(key.to_owned());
            self.used_aggregate_templates.insert(base.to_owned());
            let substitution = params
                .iter()
                .zip(args.iter())
                .map(|((n, _), t)| (n.clone(), t.name.clone()))
                .collect();
            self.jobs.push_back(Job {
                aggregate: true,
                key: key.to_owned(),
                template: base.to_owned(),
                substitution,
                depth,
            });
        }
        Ok(())
    }
    fn validate_arg(&self, ty: &TypeRef) -> Result<()> {
        if ty.name.starts_with("Owned<")
            || ty.name.starts_with("ArenaBox<")
            || ty.name.starts_with("HeapBox<")
            || ty.name.starts_with("HeapVec<")
        {
            return Err(err(
                "affine values are not explicit generic type arguments in this milestone",
                &ty.span,
            ));
        }
        if ty.name == "Unit" {
            return Err(err(
                "Unit is not a generic type argument in this milestone",
                &ty.span,
            ));
        }
        if Primitive::from_name(&ty.name).is_some()
            || self.known_types.contains(&ty.name)
            || self.concrete_types.contains_key(&ty.name)
            || self.scheduled_aggregates.contains(&ty.name)
        {
            Ok(())
        } else {
            Err(err(
                format!("unknown or unsupported generic type argument '{}'", ty.name),
                &ty.span,
            ))
        }
    }
    fn request(
        &mut self,
        name: &str,
        args: &mut [TypeRef],
        span: &Span,
        subst: &Substitution,
        depth: usize,
    ) -> Result<String> {
        let template = self
            .templates
            .get(name)
            .ok_or_else(|| err(format!("'{name}' is not a generic function"), span))?;
        let params = template.type_params.clone();
        if params.len() != args.len() {
            return Err(err(
                format!(
                    "'{name}' expects {} type arguments, got {}",
                    params.len(),
                    args.len()
                ),
                span,
            ));
        }
        for ty in &mut *args {
            self.ty(ty, subst, depth)?;
            self.validate_arg(ty)?;
        }
        let key = format!(
            "{name}::<{}>",
            args.iter()
                .map(|t| t.name.as_str())
                .collect::<Vec<_>>()
                .join(",")
        );
        if key.len() > MAX_TYPE_KEY {
            return Err(err(
                "function specialization key exceeds 2048 characters",
                span,
            ));
        }
        if !self.scheduled.contains(&key) {
            if depth > MAX_EXPANSION_DEPTH {
                return Err(err("generic expansion exceeds 32 specialization levels (possibly expanding recursion)",span));
            }
            if self.scheduled.len() >= MAX_SPECIALIZATIONS {
                return Err(err(
                    "too many generic function specializations (limit 128)",
                    span,
                ));
            }
            self.scheduled.insert(key.clone());
            self.used_templates.insert(name.to_owned());
            let substitution = params
                .iter()
                .zip(args.iter())
                .map(|((n, _), t)| (n.clone(), t.name.clone()))
                .collect();
            self.jobs.push_back(Job {
                aggregate: false,
                key: key.clone(),
                template: name.to_owned(),
                substitution,
                depth,
            });
        }
        Ok(key)
    }
    fn expression(&mut self, e: &mut Expr, subst: &Substitution, depth: usize) -> Result<()> {
        match &mut e.kind {
            ExprKind::GenericCall(name, types, args) => {
                let key = self.request(name, types, &e.span, subst, depth + 1)?;
                for value in args.iter_mut() {
                    self.expression(value, subst, depth)?;
                }
                e.kind = ExprKind::Call(key, std::mem::take(args));
            }
            ExprKind::Call(name, args) => {
                if self.templates.contains_key(name) {
                    return Err(err(
                        format!("generic function '{name}' requires explicit ::<type arguments>"),
                        &e.span,
                    ));
                }
                if subst.contains_key(name) {
                    return Err(err(
                        format!("type parameter '{name}' is not a callable constructor"),
                        &e.span,
                    ));
                }
                self.qualified(name, &e.span, subst, depth)?;
                for value in args {
                    self.expression(value, subst, depth)?;
                }
            }
            ExprKind::Construct(name, fields) => {
                if subst.contains_key(name) {
                    return Err(err(
                        format!("type parameter '{name}' is not a concrete constructor"),
                        &e.span,
                    ));
                }
                self.qualified(name, &e.span, subst, depth)?;
                for field in fields {
                    self.expression(&mut field.value, subst, depth)?;
                }
            }
            ExprKind::ArrayLiteral(values) => {
                for v in values {
                    self.expression(v, subst, depth)?;
                }
            }
            ExprKind::Unary(_, v) | ExprKind::Field(v, _, _) => self.expression(v, subst, depth)?,
            ExprKind::Binary(_, a, b) | ExprKind::Index(a, b) => {
                self.expression(a, subst, depth)?;
                self.expression(b, subst, depth)?;
            }
            ExprKind::Int(_)
            | ExprKind::Bool(_)
            | ExprKind::String(_)
            | ExprKind::Name(_)
            | ExprKind::Borrow { .. }
            | ExprKind::Deref(_) => {}
        }
        Ok(())
    }
    fn statements(&mut self, stmts: &mut [Stmt], subst: &Substitution, depth: usize) -> Result<()> {
        for s in stmts {
            match &mut s.kind {
                StmtKind::Bind {
                    annotation, init, ..
                } => {
                    if let Some(ty) = annotation {
                        self.ty(ty, subst, depth)?;
                    }
                    self.expression(init, subst, depth)?;
                }
                StmtKind::Throw(value) | StmtKind::Assign { value, .. } | StmtKind::Expr(value) => {
                    self.expression(value, subst, depth)?
                }
                StmtKind::Try {
                    body,
                    catches,
                    finally,
                } => {
                    self.statements(body, subst, depth)?;
                    for catch in catches {
                        self.ty(&mut catch.error, subst, depth)?;
                        self.statements(&mut catch.body, subst, depth)?;
                    }
                    if let Some(finally) = finally {
                        self.statements(finally, subst, depth)?;
                    }
                }
                StmtKind::Return(value) => {
                    if let Some(v) = value {
                        self.expression(v, subst, depth)?;
                    }
                }
                StmtKind::If { condition, yes, no } => {
                    self.expression(condition, subst, depth)?;
                    self.statements(yes, subst, depth)?;
                    self.statements(no, subst, depth)?;
                }
                StmtKind::While { condition, body } => {
                    self.expression(condition, subst, depth)?;
                    self.statements(body, subst, depth)?;
                }
                StmtKind::Match { value, arms } => {
                    self.expression(value, subst, depth)?;
                    for arm in arms {
                        if let Some(q) = &mut arm.qualifier {
                            *q = self.type_name(q, &arm.span, subst, depth)?;
                        }
                        self.statements(&mut arm.body, subst, depth)?;
                    }
                }
            }
        }
        Ok(())
    }
    fn function(&mut self, f: &mut Function, subst: &Substitution, depth: usize) -> Result<()> {
        for arg in &mut f.args {
            self.ty(&mut arg.ty, subst, depth)?;
        }
        self.ty(&mut f.result, subst, depth)?;
        for error in &mut f.throws {
            self.ty(error, subst, depth)?;
        }
        if let Some(requires) = &mut f.requires {
            self.expression(requires, subst, depth)?;
        }
        if let Some(ensures) = &mut f.ensures {
            self.expression(ensures, subst, depth)?;
        }
        self.statements(&mut f.body, subst, depth)
    }
}
fn validate_params(
    params: &[(String, Span)],
    types: &BTreeSet<String>,
    functions: &BTreeSet<String>,
) -> Result<()> {
    let mut seen = BTreeSet::new();
    for (n, span) in params {
        if reserved(n) || types.contains(n) || functions.contains(n) || !seen.insert(n.clone()) {
            return Err(err(
                format!("duplicate or conflicting generic type parameter '{n}'"),
                span,
            ));
        }
    }
    Ok(())
}
pub fn expand(mut p: Program) -> Result<Program> {
    let mut all_types = BTreeSet::new();
    for (n, span) in p
        .distinct
        .iter()
        .map(|d| (&d.name, &d.span))
        .chain(p.structs.iter().map(|d| (&d.name, &d.span)))
        .chain(p.enums.iter().map(|d| (&d.name, &d.span)))
    {
        if !all_types.insert(n.clone()) {
            return Err(Diagnostic::new(
                "NAME-006",
                format!("duplicate type declaration '{n}'"),
                span.clone(),
            ));
        }
    }
    let mut function_names = BTreeSet::new();
    for f in &p.functions {
        if !function_names.insert(f.name.clone()) {
            return Err(Diagnostic::new(
                "NAME-002",
                format!("duplicate function '{}'", f.name),
                f.span.clone(),
            ));
        }
    }
    let mut templates = BTreeMap::new();
    let mut functions = Vec::new();
    for f in std::mem::take(&mut p.functions) {
        if f.type_params.is_empty() {
            functions.push(f);
            continue;
        }
        if reserved(&f.name) || all_types.contains(&f.name) {
            return Err(err(
                format!("invalid or conflicting generic function name '{}'", f.name),
                &f.span,
            ));
        }
        validate_params(&f.type_params, &all_types, &function_names)?;
        templates.insert(f.name.clone(), f);
    }
    let mut aggregate_templates = BTreeMap::new();
    let mut known_types = all_types.clone();
    let mut structs = Vec::new();
    let mut enums = Vec::new();
    for d in std::mem::take(&mut p.structs) {
        if d.type_params.is_empty() {
            structs.push(d);
            continue;
        }
        if reserved(&d.name) || function_names.contains(&d.name) {
            return Err(err(
                format!("invalid or conflicting generic struct name '{}'", d.name),
                &d.span,
            ));
        }
        validate_params(&d.type_params, &all_types, &function_names)?;
        known_types.remove(&d.name);
        aggregate_templates.insert(d.name.clone(), AggregateTemplate::Struct(d));
    }
    for d in std::mem::take(&mut p.enums) {
        if d.type_params.is_empty() {
            enums.push(d);
            continue;
        }
        if reserved(&d.name) || function_names.contains(&d.name) {
            return Err(err(
                format!("invalid or conflicting generic enum name '{}'", d.name),
                &d.span,
            ));
        }
        validate_params(&d.type_params, &all_types, &function_names)?;
        known_types.remove(&d.name);
        aggregate_templates.insert(d.name.clone(), AggregateTemplate::Enum(d));
    }
    let parsed_types = std::mem::take(&mut p.generic_instances)
        .into_iter()
        .map(|t| (t.name.clone(), t))
        .collect();
    let mut e = Expander {
        templates,
        aggregate_templates,
        known_types,
        parsed_types,
        concrete_types: BTreeMap::new(),
        scheduled: BTreeSet::new(),
        scheduled_aggregates: BTreeSet::new(),
        used_templates: BTreeSet::new(),
        used_aggregate_templates: BTreeSet::new(),
        jobs: VecDeque::new(),
    };
    let empty = Substitution::new();
    for d in &mut p.distinct {
        e.ty(&mut d.base, &empty, 0)?;
    }
    for d in &mut structs {
        for f in &mut d.fields {
            e.ty(&mut f.ty, &empty, 0)?;
        }
    }
    for d in &mut enums {
        for v in &mut d.variants {
            for f in &mut v.fields {
                e.ty(&mut f.ty, &empty, 0)?;
            }
        }
    }
    for f in &mut functions {
        e.function(f, &empty, 0)?;
    }
    while let Some(job) = e.jobs.pop_front() {
        if job.aggregate {
            match e
                .aggregate_templates
                .get(&job.template)
                .expect("scheduled aggregate template")
                .clone()
            {
                AggregateTemplate::Struct(mut d) => {
                    d.name = job.key;
                    d.type_params.clear();
                    for f in &mut d.fields {
                        e.ty(&mut f.ty, &job.substitution, job.depth)?;
                    }
                    structs.push(d);
                }
                AggregateTemplate::Enum(mut d) => {
                    d.name = job.key;
                    d.type_params.clear();
                    for v in &mut d.variants {
                        for f in &mut v.fields {
                            e.ty(&mut f.ty, &job.substitution, job.depth)?;
                        }
                    }
                    enums.push(d);
                }
            }
        } else {
            let mut f = e
                .templates
                .get(&job.template)
                .expect("scheduled function template")
                .clone();
            f.name = job.key;
            f.type_params.clear();
            e.function(&mut f, &job.substitution, job.depth)?;
            functions.push(f);
        }
    }
    for (name, f) in &e.templates {
        if !e.used_templates.contains(name) {
            return Err(err(format!("generic function '{name}' has no checked concrete specialization; instantiate it explicitly"),&f.span));
        }
    }
    for (name, d) in &e.aggregate_templates {
        if !e.used_aggregate_templates.contains(name) {
            return Err(err(format!("generic aggregate '{name}' has no checked concrete specialization; instantiate it explicitly"),d.span()));
        }
    }
    p.functions = functions;
    p.structs = structs;
    p.enums = enums;
    p.generic_instances = e.concrete_types.into_values().collect();
    Ok(p)
}
