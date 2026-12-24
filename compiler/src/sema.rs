use crate::{
    ast::{self, Bin, Unary},
    diag::{Diagnostic, Result},
    ir,
    types::{Integer, Primitive, Type},
};
use std::collections::{BTreeMap, BTreeSet, HashMap};

type Nominals = BTreeMap<String, Primitive>;
type Layouts = BTreeMap<String, Layout>;
#[derive(Debug, Clone)]
struct Layout {
    words: usize,
    depth: usize,
    fields: Vec<FieldLayout>,
    // None for structs; Some for an enum with declaration-order tags.
    variants: Option<Vec<VariantLayout>>,
}
#[derive(Debug, Clone)]
struct VariantLayout {
    name: String,
    tag: usize,
    fields: Vec<FieldLayout>,
}
#[derive(Clone, Copy)]
enum Decl<'a> {
    Struct(&'a ast::StructDecl),
    Enum(&'a ast::EnumDecl),
}
impl Decl<'_> {
    fn span(self) -> ast::Span {
        match self {
            Self::Struct(d) => d.span.clone(),
            Self::Enum(d) => d.span.clone(),
        }
    }
}
#[derive(Debug, Clone)]
struct FieldLayout {
    name: String,
    ty: Type,
    offset: usize,
}

#[derive(Clone)]
struct Signature {
    index: usize,
    args: Vec<Type>,
    ret: Type,
    throws: Vec<usize>,
}
#[derive(Clone)]
struct Local {
    slot: usize,
    ty: Type,
    mutable: bool,
}

fn builtin(name: &str) -> bool {
    Primitive::from_name(name).is_some()
        || matches!(
            name,
            "Unit"
                | "unwrap"
                | "any"
                | "Any"
                | "Optional"
                | "Result"
                | "Owned"
                | "own"
                | "take"
                | "ArenaBox"
                | "HeapBox"
                | "HeapVec"
                | "allocate"
                | "extract"
                | "drop"
        )
}
fn heap_payload(ty: &Type) -> bool {
    matches!(
        ty,
        Type::Primitive(_) | Type::Nominal { .. } | Type::Struct { .. } | Type::Array { .. }
    ) && (1..=64).contains(&ty.words())
}
fn resolve_type(ty: &ast::TypeRef, nominals: &Nominals, layouts: &Layouts) -> Result<Type> {
    if let Some(inner) = ty
        .name
        .strip_prefix("HeapVec<")
        .and_then(|n| n.strip_suffix('>'))
    {
        let base = if let Some(p) = Primitive::from_name(inner) {
            Type::Primitive(p)
        } else if let Some(repr) = nominals.get(inner) {
            Type::Nominal {
                name: inner.into(),
                repr: *repr,
            }
        } else {
            return Err(Diagnostic::new(
                "HEAP-002",
                "HeapVec requires exact primitive or distinct integer/Bool payload",
                ty.span.clone(),
            ));
        };
        if base.heap_vec_descriptor().is_none() {
            return Err(Diagnostic::new(
                "HEAP-002",
                "HeapVec requires exact primitive or distinct integer/Bool payload",
                ty.span.clone(),
            ));
        }
        return Ok(Type::HeapVec(Box::new(base)));
    }
    if let Some(inner) = ty
        .name
        .strip_prefix("HeapBox<")
        .and_then(|n| n.strip_suffix('>'))
    {
        // Resolve the exact by-value payload through the ordinary type system.
        // A nested owner/reference is never accepted.
        if inner.starts_with("HeapBox<") {
            return Err(Diagnostic::new(
                "HEAP-001",
                "nested heap owners are not supported",
                ty.span.clone(),
            ));
        }
        let inner = resolve_type(
            &ast::TypeRef {
                name: inner.into(),
                span: ty.span.clone(),
            },
            nominals,
            layouts,
        )?;
        if !heap_payload(&inner) {
            return Err(Diagnostic::new("HEAP-001","HeapBox requires an initialized copy-safe scalar, ordinary struct or fixed array up to 64 qwords",ty.span.clone()));
        }
        return Ok(Type::HeapBox(Box::new(inner)));
    }
    if let Some((element, len)) = ty
        .name
        .strip_prefix('[')
        .and_then(|n| n.strip_suffix(']'))
        .and_then(|n| n.split_once(';'))
    {
        let bad = || {
            Diagnostic::new("TYPE-016","fixed array requires 1..16 copy-safe integer, Bool, nominal integer or ordinary struct elements within 64 qwords",ty.span.clone())
        };
        let len = len
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=16).contains(n))
            .ok_or_else(bad)?;
        // No nested arrays, generic container elements or affine/reference
        // representations. Ordinary struct layouts are already finite and
        // checked to exclude affine and reference fields.
        if !element
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(bad());
        }
        let element = resolve_type(
            &ast::TypeRef {
                name: element.into(),
                span: ty.span.clone(),
            },
            nominals,
            layouts,
        )?;
        if !matches!(
            element,
            Type::Primitive(Primitive::Integer(_) | Primitive::Bool)
                | Type::Nominal {
                    repr: Primitive::Integer(_),
                    ..
                }
                | Type::Struct { .. }
        ) || element.words().checked_mul(len).map_or(true, |n| n > 64)
        {
            return Err(bad());
        }
        return Ok(Type::Array {
            element: Box::new(element),
            len,
        });
    }
    if let Some(inner) = ty
        .name
        .strip_prefix("Owned<")
        .or_else(|| ty.name.strip_prefix("ArenaBox<"))
        .and_then(|n| n.strip_suffix('>'))
    {
        let base = if let Some(p) = Primitive::from_name(inner) {
            Type::Primitive(p)
        } else if let Some(repr) = nominals.get(inner) {
            Type::Nominal {
                name: inner.into(),
                repr: *repr,
            }
        } else {
            return Err(Diagnostic::new(
                "MOVE-001",
                "affine wrapper requires a primitive or distinct scalar payload",
                ty.span.clone(),
            ));
        };
        return Ok(if ty.name.starts_with("ArenaBox<") {
            Type::ArenaBox(Box::new(base))
        } else {
            Type::Owned(Box::new(base))
        });
    }
    if ty.name == "Unit" {
        return Ok(Type::Unit);
    }
    if let Some(p) = Primitive::from_name(&ty.name) {
        return Ok(Type::Primitive(p));
    }
    if let Some(repr) = nominals.get(&ty.name) {
        return Ok(Type::Nominal {
            name: ty.name.clone(),
            repr: *repr,
        });
    }
    if let Some(layout) = layouts.get(&ty.name) {
        return Ok(if layout.variants.is_some() {
            Type::Enum {
                name: ty.name.clone(),
                words: layout.words,
            }
        } else {
            Type::Struct {
                name: ty.name.clone(),
                words: layout.words,
            }
        });
    }
    Err(Diagnostic::new(
        "TYPE-001",
        format!(
            "unknown or unsupported type '{}' (use a primitive, distinct type, struct, or enum)",
            ty.name
        ),
        ty.span.clone(),
    ))
}
/// Build finite declaration-ordered flattened layouts. The single
/// dependency graph includes struct fields AND every enum variant payload,
/// regardless of whether a variant is constructed in reachable code.
fn resolve_layout(
    name: &str,
    decls: &BTreeMap<String, Decl<'_>>,
    nominals: &Nominals,
    layouts: &mut Layouts,
    visiting: &mut BTreeSet<String>,
    depth: usize,
) -> Result<()> {
    if layouts.contains_key(name) {
        return Ok(());
    }
    let d = *decls.get(name).expect("known declaration");
    if depth > 64 || !visiting.insert(name.to_owned()) {
        return Err(Diagnostic::new(
            "TYPE-011",
            format!("cyclic or too deeply nested aggregate layout '{name}' (maximum nesting 64)"),
            d.span(),
        ));
    }
    let layout = match d {
        Decl::Struct(d) => {
            if d.fields.is_empty() {
                return Err(Diagnostic::new(
                    "TYPE-011",
                    "struct must contain at least one field",
                    d.span.clone(),
                ));
            }
            let (words, layout_depth, fields) = resolve_fields(
                name, &d.fields, 0, decls, nominals, layouts, visiting, depth,
            )?;
            Layout {
                words,
                depth: layout_depth,
                fields,
                variants: None,
            }
        }
        Decl::Enum(d) => {
            if d.variants.is_empty() || d.variants.len() > 64 {
                return Err(Diagnostic::new(
                    "TYPE-014",
                    "enum requires one to 64 variants",
                    d.span.clone(),
                ));
            }
            let mut seen = BTreeSet::new();
            let mut variants = Vec::new();
            let mut words = 1usize;
            let mut max_depth = 1usize;
            for (tag, variant) in d.variants.iter().enumerate() {
                if variant.name == "_" || !seen.insert(variant.name.clone()) {
                    return Err(Diagnostic::new(
                        "TYPE-014",
                        format!("duplicate or reserved variant '{name}.{}'", variant.name),
                        variant.span.clone(),
                    ));
                }
                let (w, d, fields) = resolve_fields(
                    &format!("{name}.{}", variant.name),
                    &variant.fields,
                    1,
                    decls,
                    nominals,
                    layouts,
                    visiting,
                    depth,
                )?;
                words = words.max(w);
                max_depth = max_depth.max(d);
                variants.push(VariantLayout {
                    name: variant.name.clone(),
                    tag,
                    fields,
                });
            }
            Layout {
                words,
                depth: max_depth,
                fields: vec![],
                variants: Some(variants),
            }
        }
    };
    visiting.remove(name);
    layouts.insert(name.to_owned(), layout);
    Ok(())
}
/// 'start' is zero for a struct and one for an enum payload (the tag is
/// word zero). Payload offsets are relative to the whole tagged value.
fn resolve_fields(
    name: &str,
    source: &[ast::FieldDecl],
    start: usize,
    decls: &BTreeMap<String, Decl<'_>>,
    nominals: &Nominals,
    layouts: &mut Layouts,
    visiting: &mut BTreeSet<String>,
    depth: usize,
) -> Result<(usize, usize, Vec<FieldLayout>)> {
    let mut names = BTreeSet::new();
    let mut words = start;
    let mut fields = Vec::new();
    let mut layout_depth = 1usize;
    for field in source {
        if !names.insert(field.name.clone()) {
            return Err(Diagnostic::new(
                "TYPE-011",
                format!("duplicate field '{}' in aggregate '{name}'", field.name),
                field.span.clone(),
            ));
        }
        if field.ty.name.starts_with('[') {
            return Err(Diagnostic::new("TYPE-016","fixed arrays may be local/parameter/return values, not aggregate fields or variant payloads",field.span.clone()));
        }
        if decls.contains_key(&field.ty.name) {
            resolve_layout(
                &field.ty.name,
                decls,
                nominals,
                layouts,
                visiting,
                depth + 1,
            )?;
            let child = layouts.get(&field.ty.name).expect("resolved child").depth;
            layout_depth = layout_depth.max(child + 1);
            if layout_depth > 64 {
                return Err(Diagnostic::new(
                    "TYPE-011",
                    "aggregate nesting exceeds 64 declarations",
                    field.span.clone(),
                ));
            }
        }
        let ty = resolve_type(&field.ty, nominals, layouts)?;
        if ty.affine() {
            return Err(Diagnostic::new(
                "MOVE-001",
                "affine values cannot be stored in aggregate fields or variant payloads",
                field.span.clone(),
            ));
        }
        if ty == Type::Unit {
            return Err(Diagnostic::new(
                "TYPE-011",
                "aggregate fields cannot have Unit type (unit variants have no fields)",
                field.span.clone(),
            ));
        }
        let offset = words;
        words += ty.words();
        if words > 8 {
            return Err(Diagnostic::new(
                "TYPE-011",
                format!(
                    "aggregate '{name}' exceeds eight flattened 64-bit slots including enum tag"
                ),
                field.span.clone(),
            ));
        }
        fields.push(FieldLayout {
            name: field.name.clone(),
            ty,
            offset,
        });
    }
    Ok((words, layout_depth, fields))
}
fn uses_exceptions(stmts: &[ast::Stmt]) -> bool {
    use ast::StmtKind as S;
    stmts.iter().any(|s| match &s.kind {
        S::Try { .. } | S::Throw(_) => true,
        S::If { yes, no, .. } => uses_exceptions(yes) || uses_exceptions(no),
        S::While { body, .. } => uses_exceptions(body),
        S::Match { arms, .. } => arms.iter().any(|a| uses_exceptions(&a.body)),
        _ => false,
    })
}
pub fn lower(p: &ast::Program) -> Result<ir::Program> {
    lower_with_heap(p, None)
}
pub fn lower_with_heap(p: &ast::Program, approved_pages: Option<u8>) -> Result<ir::Program> {
    let heap_capability = p.heap && approved_pages.is_some_and(|n| (1..=16).contains(&n));
    if p.heap && !heap_capability {
        return Err(Diagnostic::new(
            "SEC-005",
            "heap import lacks explicit page budget",
            0..0,
        ));
    }
    let mut heap_used = false;
    let mut heap_access = false;
    let mut heap_vec = false;
    let mut heap_vec_alloc = false;

    let mut nominals = Nominals::new();
    for d in &p.distinct {
        if builtin(&d.name) || d.name == "main" {
            return Err(Diagnostic::new(
                "NAME-006",
                format!("'{}' is reserved and cannot name a distinct type", d.name),
                d.span.clone(),
            ));
        }
        let Some(base) = Primitive::from_name(&d.base.name) else {
            return Err(Diagnostic::new("TYPE-010","distinct types require an existing primitive Int/UInt width, Bool, or String; nested nominal types and aliases are not supported",d.base.span.clone()));
        };
        if nominals.insert(d.name.clone(), base).is_some() {
            return Err(Diagnostic::new(
                "NAME-006",
                format!("duplicate distinct type '{}'", d.name),
                d.span.clone(),
            ));
        }
    }
    let mut decls = BTreeMap::new();
    for d in &p.structs {
        if builtin(&d.name)
            || d.name == "main"
            || nominals.contains_key(&d.name)
            || decls.insert(d.name.clone(), Decl::Struct(d)).is_some()
        {
            return Err(Diagnostic::new(
                "NAME-006",
                format!("duplicate or reserved struct name '{}'", d.name),
                d.span.clone(),
            ));
        }
    }
    for d in &p.enums {
        // The console qualifier is reserved for std.io, never shadowed by a variant.
        if builtin(&d.name)
            || matches!(d.name.as_str(), "main" | "io")
            || nominals.contains_key(&d.name)
            || decls.insert(d.name.clone(), Decl::Enum(d)).is_some()
        {
            return Err(Diagnostic::new(
                "NAME-006",
                format!("duplicate or reserved enum name '{}'", d.name),
                d.span.clone(),
            ));
        }
    }
    // Each explicit specialization is a compiler-owned finite enum. Its
    // canonical key contains delimiters impossible in user declaration names.
    // Include every specialization in the same dependency graph, so recursion
    // via Optional/Result fields cannot bypass finite-layout checks.
    for instance in &p.generic_instances {
        if matches!(instance.base.as_str(), "Owned" | "ArenaBox") {
            resolve_type(
                &ast::TypeRef {
                    name: instance.name.clone(),
                    span: instance.span.clone(),
                },
                &nominals,
                &Layouts::new(),
            )?;
        }
    }
    let generic_decls: Vec<_> = p
        .generic_instances
        .iter()
        .filter(|instance| {
            !matches!(
                instance.base.as_str(),
                "Owned" | "ArenaBox" | "HeapBox" | "HeapVec"
            )
        })
        .map(|instance| {
            let variant = |name: &str, payload: Option<(&str, &ast::TypeRef)>| ast::VariantDecl {
                name: name.into(),
                fields: payload
                    .into_iter()
                    .map(|(name, ty)| ast::FieldDecl {
                        name: name.into(),
                        ty: ty.clone(),
                        span: ty.span.clone(),
                    })
                    .collect(),
                span: instance.span.clone(),
            };
            let variants = match instance.base.as_str() {
                "Optional" => vec![
                    variant("None", None),
                    variant("Some", Some(("value", &instance.args[0]))),
                ],
                "Result" => vec![
                    variant("Ok", Some(("value", &instance.args[0]))),
                    variant("Err", Some(("error", &instance.args[1]))),
                ],
                _ => unreachable!("parser restricts compiler-owned generic type names"),
            };
            ast::EnumDecl {
                name: instance.name.clone(),
                type_params: vec![],
                variants,
                span: instance.span.clone(),
            }
        })
        .collect();
    for d in &generic_decls {
        assert!(
            decls.insert(d.name.clone(), Decl::Enum(d)).is_none(),
            "canonical specialization key collision"
        );
    }
    let mut layouts = Layouts::new();
    for name in decls.keys() {
        resolve_layout(
            name,
            &decls,
            &nominals,
            &mut layouts,
            &mut BTreeSet::new(),
            1,
        )?;
    }
    for instance in &p.generic_instances {
        if matches!(instance.base.as_str(), "HeapBox" | "HeapVec") {
            if !heap_capability {
                return Err(Diagnostic::new(
                    "SEC-005",
                    if instance.base == "HeapVec" {
                        "HeapVec requires approved std.heap capability"
                    } else {
                        "HeapBox requires approved std.heap capability"
                    },
                    instance.span.clone(),
                ));
            }
            resolve_type(
                &ast::TypeRef {
                    name: instance.name.clone(),
                    span: instance.span.clone(),
                },
                &nominals,
                &layouts,
            )?;
        }
    }
    let exception_mode = p
        .functions
        .iter()
        .any(|f| !f.throws.is_empty() || uses_exceptions(&f.body));
    let error_tags: BTreeMap<String, usize> = nominals
        .keys()
        .enumerate()
        .map(|(i, n)| (n.clone(), i + 1))
        .collect();
    let mut signatures = BTreeMap::new();
    let mut heap_transfer = false;
    for (index, f) in p.functions.iter().enumerate() {
        if f.args.len() > 6 {
            return Err(Diagnostic::new(
                "TYPE-003",
                "initial native ABI supports at most six parameters",
                f.span.clone(),
            ));
        }
        if builtin(&f.name) || nominals.contains_key(&f.name) || layouts.contains_key(&f.name) {
            return Err(Diagnostic::new(
                "NAME-006",
                format!(
                    "function '{}' conflicts with a reserved type or intrinsic name",
                    f.name
                ),
                f.span.clone(),
            ));
        }
        let args: Vec<_> = f
            .args
            .iter()
            .map(|x| {
                let ty = resolve_type(&x.ty, &nominals, &layouts)?;
                if matches!(ty,Type::HeapVec(_)){return Err(Diagnostic::new("HEAP-002","HeapVec is local-only; cannot be function parameters",x.span.clone()));}
                if ty.heap() && (!heap_capability || x.borrow.is_some()) {
                    return Err(Diagnostic::new(
                        "HEAP-001",
                        "HeapBox parameter requires approved std.heap and by-value affine transfer; references are forbidden",
                        x.span.clone(),
                    ));
                }
                if let Some(mutable) = x.borrow {
                    if matches!(ty, Type::Array { .. }) {
                        return Err(Diagnostic::new(
                            "TYPE-016",
                            "array references are not supported; use by-value arrays",
                            x.span.clone(),
                        ));
                    }
                    if ty.affine() {
                        return Err(Diagnostic::new(
                            "MOVE-001",
                            "affine reference parameters are unsupported",
                            x.span.clone(),
                        ));
                    }
                    if ty == Type::Unit {
                        return Err(Diagnostic::new(
                            "BORROW-001",
                            "cannot borrow Unit",
                            x.span.clone(),
                        ));
                    }
                    Ok(Type::Reference {
                        mutable,
                        pointee: Box::new(ty),
                    })
                } else {
                    Ok(ty)
                }
            })
            .collect::<Result<_>>()?;
        if args.contains(&Type::Unit) {
            return Err(Diagnostic::new(
                "TYPE-003",
                "Unit is a return-only type in this milestone",
                f.span.clone(),
            ));
        }
        let ret = resolve_type(&f.result, &nominals, &layouts)?;
        if matches!(ret, Type::HeapVec(_)) {
            return Err(Diagnostic::new(
                "HEAP-002",
                "HeapVec is local-only; cannot escape via return",
                f.result.span.clone(),
            ));
        }
        let owns_heap = ret.heap() || args.iter().any(Type::heap);
        if owns_heap {
            if !heap_capability {
                return Err(Diagnostic::new(
                    "HEAP-001",
                    "HeapBox function transfer requires approved std.heap",
                    f.span.clone(),
                ));
            }
            if f.name.contains("::<") || !f.type_params.is_empty() {
                return Err(Diagnostic::new(
                    "HEAP-001",
                    "HeapBox function transfer requires concrete nongeneric function signatures",
                    f.span.clone(),
                ));
            }
            heap_transfer = true;
        }
        if exception_mode
            && (ret.affine()
                || args
                    .iter()
                    .any(|t| t.affine() || matches!(t, Type::Reference { .. })))
        {
            return Err(Diagnostic::new("EXC-004","exception-enabled source cannot use affine arguments/results or reference parameters in this milestone",f.span.clone()));
        }
        let mut throws = Vec::new();
        for error in &f.throws {
            let tag = *error_tags.get(&error.name).ok_or_else(|| {
                Diagnostic::new(
                    "EXC-001",
                    format!(
                        "declared error '{}' must be a distinct scalar nominal type",
                        error.name
                    ),
                    error.span.clone(),
                )
            })?;
            if throws.contains(&tag) {
                return Err(Diagnostic::new(
                    "EXC-001",
                    "duplicate declared error",
                    error.span.clone(),
                ));
            }
            throws.push(tag);
        }
        if !throws.is_empty() && ret.aggregate() {
            return Err(Diagnostic::new(
                "EXC-004",
                "throwing functions currently require a scalar or Unit result",
                f.span.clone(),
            ));
        }
        if f.name == "main" && !throws.is_empty() {
            return Err(Diagnostic::new(
                "EXC-001",
                "main must handle all recoverable exceptions",
                f.span.clone(),
            ));
        }
        if ret.aggregate() && args.len() > 5 {
            return Err(Diagnostic::new("TYPE-003","aggregate-returning functions support at most five explicit parameters (hidden result register)",f.span.clone()));
        }
        let signature = Signature {
            index,
            args,
            ret,
            throws,
        };
        if signatures.insert(f.name.clone(), signature).is_some() {
            return Err(Diagnostic::new(
                "NAME-002",
                format!("duplicate function '{}'", f.name),
                f.span.clone(),
            ));
        }
    }
    let Some(main) = signatures.get("main") else {
        return Err(Diagnostic::new(
            "TYPE-003",
            "program must have fn main() with no parameters and Unit result",
            0..0,
        ));
    };
    if !main.args.is_empty() || main.ret != Type::Unit {
        return Err(Diagnostic::new(
            "TYPE-003",
            "main requires no parameters and Unit result",
            p.functions[main.index].span.clone(),
        ));
    }
    let main = main.index;
    let throwing_ids = signatures
        .values()
        .filter(|s| !s.throws.is_empty())
        .map(|s| s.index)
        .collect::<BTreeSet<_>>();
    let mut functions = vec![];
    let mut proof_budget = crate::verifier::Budget::default();
    let mut proofs = Vec::new();
    for f in &p.functions {
        let sig = signatures.get(&f.name).expect("checked signature");
        let mut checker = Checker {
            signatures: &signatures,
            nominals: &nominals,
            layouts: &layouts,
            stdout: p.stdout,
            scopes: vec![HashMap::new()],
            moved: BTreeSet::new(),
            arena_slots: Vec::new(),
            heap_slots: Vec::new(),
            heap_capability,
            heap_used: false,
            heap_access: false,
            heap_vec: false,
            heap_vec_alloc: false,
            loans: Vec::new(),
            slots: 0,
            ret: sig.ret.clone(),
            exception_mode,
            error_tags: &error_tags,
            effects: BTreeSet::new(),
            in_finally: 0,
            protected_floors: Vec::new(),
            throwing_ids: &throwing_ids,
        };
        for (param, ty) in f.args.iter().zip(&sig.args) {
            checker.declare(&param.name, ty.clone(), false, &param.span)?;
        }
        if let Some(contract) = &f.ensures {
            crate::verifier::validate_signature(f, &sig.args, &sig.ret)?;
            if !matches!(
                f.body.as_slice(),
                [ast::Stmt {
                    kind: ast::StmtKind::Return(Some(_)),
                    ..
                }]
            ) {
                return Err(Diagnostic::new(
                    "VERIFY-001",
                    "finite ensures currently requires exactly one direct return expression",
                    contract.span.clone(),
                ));
            }
        }
        // Lower from original immutable parameter scope; result does not exist
        // yet. The exact typed expression is both proved and emitted as gate.
        let requires = if let Some(pre) = &f.requires {
            let predicate = checker.expr(pre)?;
            checker.same(&Type::BOOL, &predicate.ty, &pre.span)?;
            Some(predicate)
        } else {
            None
        };
        let (body, returns) = checker.block(&f.body, false)?;
        crate::loans::check(&body, &checker.loans, f.span.clone())?;
        let native_slots = checker.slots;
        if let Some(contract) = &f.ensures {
            let [ir::Stmt::Return(Some(returned))] = body.as_slice() else {
                return Err(Diagnostic::new(
                    "VERIFY-001",
                    "unsupported finite verified body IR",
                    f.span.clone(),
                ));
            };
            let result_slot = checker.declare("result", sig.ret.clone(), false, &contract.span)?;
            if result_slot != sig.args.len() {
                return Err(Diagnostic::new(
                    "VERIFY-001",
                    "unsupported contract binding layout",
                    contract.span.clone(),
                ));
            }
            let post = checker.expr(contract)?;
            checker.same(&Type::BOOL, &post.ty, &contract.span)?;
            let evidence = crate::verifier::verify(
                f,
                &sig.args,
                &sig.ret,
                returned,
                requires.as_ref(),
                &post,
                &mut proof_budget,
            )?;
            proofs.push(evidence);
        }
        let unhandled = checker
            .effects
            .iter()
            .filter(|tag| !sig.throws.contains(tag))
            .copied()
            .collect::<Vec<_>>();
        if !unhandled.is_empty() {
            let names = error_tags
                .iter()
                .filter(|(_, tag)| unhandled.contains(tag))
                .map(|(n, _)| n.as_str())
                .collect::<Vec<_>>();
            return Err(Diagnostic::new(
                "EXC-002",
                format!(
                    "function '{}' has undeclared recoverable error(s): {}",
                    f.name,
                    names.join(", ")
                ),
                f.span.clone(),
            ));
        }
        if sig.ret != Type::Unit && !returns {
            return Err(Diagnostic::new(
                "TYPE-006",
                format!(
                    "function '{}' can finish without returning {}",
                    f.name, sig.ret
                ),
                f.span.clone(),
            ));
        }
        let scratch = ir::scratch_words(&body);
        if native_slots + scratch + usize::from(sig.ret.aggregate()) > 4096 {
            return Err(Diagnostic::new("TYPE-007","function frame exceeds 4096 qwords including aggregate temporaries and hidden return pointer",f.span.clone()));
        }
        if checker.heap_access && (f.name.contains("::<") || !f.type_params.is_empty()) {
            return Err(Diagnostic::new(
                "HEAP-001",
                "heap.peek/replace currently require concrete nongeneric functions",
                f.span.clone(),
            ));
        }
        if checker.heap_vec && (f.name.contains("::<") || !f.type_params.is_empty()) {
            return Err(Diagnostic::new(
                "HEAP-002",
                "HeapVec requires concrete nongeneric functions",
                f.span.clone(),
            ));
        }
        heap_used |= checker.heap_used;
        heap_access |= checker.heap_access;
        heap_vec |= checker.heap_vec;
        heap_vec_alloc |= checker.heap_vec_alloc;
        functions.push(ir::Function {
            name: f.name.clone(),
            args: sig.args.clone(),
            result: sig.ret.clone(),
            throws: sig.throws.clone(),
            requires,
            locals: native_slots,
            scratch,
            arena_slots: checker.arena_slots,
            heap_slots: checker.heap_slots,
            body,
        });
    }
    // Every emitted function is linked, including unused functions with owning
    // parameter cleanup. Do not emit a release call without the actual checked
    // allocation site that selects the bounded heap startup/runtime.
    if (heap_transfer || heap_access) && !heap_used {
        return Err(Diagnostic::new(
            "HEAP-001",
            if heap_access {
                "HeapBox access requires a checked heap.box allocation expression in this source unit"
            } else {
                "HeapBox function transfer requires a checked heap.box allocation expression in this source unit"
            },
            0..0,
        ));
    }
    if heap_vec && !heap_vec_alloc {
        return Err(Diagnostic::new(
            "HEAP-002",
            "HeapVec requires checked vector allocation expression",
            0..0,
        ));
    }
    Ok(ir::Program {
        stdout: p.stdout,
        heap_transfer,
        heap_access,
        heap_vec,
        heap_pages: if heap_used || heap_vec_alloc {
            approved_pages
        } else {
            None
        },
        gc_pages: None,
        gc_layout: None,
        listener: None,
        functions,
        main,
        proofs,
        error_types: nominals.iter().map(|(name, repr)| Type::Nominal {
            name: name.clone(), repr: *repr
        }).collect(),
    })
}
struct Checker<'a> {
    signatures: &'a BTreeMap<String, Signature>,
    nominals: &'a Nominals,
    layouts: &'a Layouts,
    stdout: bool,
    scopes: Vec<HashMap<String, Local>>,
    moved: BTreeSet<usize>,
    arena_slots: Vec<usize>,
    heap_slots: Vec<usize>,
    heap_capability: bool,
    heap_used: bool,
    heap_access: bool,
    heap_vec: bool,
    heap_vec_alloc: bool,
    loans: Vec<crate::loans::Loan>,
    slots: usize,
    ret: Type,
    exception_mode: bool,
    error_tags: &'a BTreeMap<String, usize>,
    effects: BTreeSet<usize>,
    in_finally: usize,
    protected_floors: Vec<usize>,
    throwing_ids: &'a BTreeSet<usize>,
}
impl Checker<'_> {
    fn declare(&mut self, name: &str, ty: Type, mutable: bool, span: &ast::Span) -> Result<usize> {
        self.declare_kind(name, ty, mutable, span, false)
    }
    fn declare_kind(
        &mut self,
        name: &str,
        ty: Type,
        mutable: bool,
        span: &ast::Span,
        local_loan: bool,
    ) -> Result<usize> {
        if self.exception_mode && matches!(ty, Type::Reference { .. }) && !local_loan {
            return Err(Diagnostic::new(
                "EXC-004",
                "references are unsupported in exception-enabled source",
                span.clone(),
            ));
        }
        if matches!(
            name,
            "Optional"
                | "Result"
                | "Owned"
                | "own"
                | "take"
                | "ArenaBox"
                | "HeapBox"
                | "HeapVec"
                | "allocate"
                | "extract"
                | "drop"
        ) {
            return Err(Diagnostic::new(
                "NAME-006",
                format!("'{name}' is a reserved generic type name"),
                span.clone(),
            ));
        }
        let scope = self.scopes.last_mut().unwrap();
        if scope.contains_key(name) {
            return Err(Diagnostic::new(
                "NAME-003",
                format!("duplicate local '{name}' in this scope"),
                span.clone(),
            ));
        }
        if ty == Type::Unit {
            return Err(Diagnostic::new(
                "TYPE-003",
                "cannot store Unit in a variable",
                span.clone(),
            ));
        }
        if self.slots + ty.words() > 4096 {
            return Err(Diagnostic::new(
                "TYPE-007",
                "too many local qwords in one function (limit 4096)",
                span.clone(),
            ));
        }
        let slot = self.slots;
        self.slots += ty.words();
        if ty.arena() {
            self.arena_slots.push(slot);
        }
        if ty.heap() {
            self.heap_slots.push(slot);
        }
        scope.insert(name.to_owned(), Local { slot, ty, mutable });
        Ok(slot)
    }
    fn lookup(&self, name: &str, span: &ast::Span) -> Result<Local> {
        self.scopes
            .iter()
            .rev()
            .find_map(|scope| scope.get(name).cloned())
            .ok_or_else(|| {
                Diagnostic::new(
                    "NAME-004",
                    format!("unknown variable '{name}'"),
                    span.clone(),
                )
            })
    }
    fn same(&self, expected: &Type, actual: &Type, span: &ast::Span) -> Result<()> {
        if expected == actual {
            Ok(())
        } else {
            let extra = if matches!(expected, Type::Nominal { .. })
                || matches!(actual, Type::Nominal { .. })
            {
                " (distinct types require an explicit constructor or unwrap)"
            } else if expected.integer().is_some() && actual.integer().is_some() {
                " (integer width or signedness differs; use an explicit checked conversion)"
            } else {
                ""
            };
            Err(Diagnostic::new(
                "TYPE-004",
                format!("incompatible types: expected {expected}, received {actual}{extra}"),
                span.clone(),
            ))
        }
    }
    fn require_integer(&self, ty: &Type, span: &ast::Span) -> Result<Integer> {
        ty.integer().ok_or_else(||Diagnostic::new("TYPE-010",format!("operation requires a primitive integer, received {ty}; explicitly unwrap a distinct value before arithmetic"),span.clone()))
    }
    fn block(&mut self, body: &[ast::Stmt], nested: bool) -> Result<(Vec<ir::Stmt>, bool)> {
        if nested {
            self.scopes.push(HashMap::new())
        }
        let mut result = vec![];
        let mut returns = false;
        for stmt in body {
            if returns {
                return Err(Diagnostic::new(
                    "FLOW-001",
                    "unreachable statement after guaranteed return",
                    stmt.span.clone(),
                ));
            }
            let (s, terminal) = self.stmt(stmt)?;
            result.push(s);
            returns = terminal;
        }
        if nested {
            let drops = self.pop_scope_arena();
            if !returns && !drops.is_empty() {
                result.push(ir::Stmt::DropArenaSlots(drops));
            }
        }
        Ok((result, returns))
    }
    fn pop_scope_arena(&mut self) -> Vec<usize> {
        let scope = self.scopes.pop().expect("nested scope");
        let mut slots = scope
            .values()
            .filter(|local| local.ty.arena() || local.ty.heap())
            .map(|local| local.slot)
            .collect::<Vec<_>>();
        slots.sort_unstable_by(|a, b| b.cmp(a));
        slots
    }
    fn protect_affine(&self, local: &Local, span: &ast::Span) -> Result<()> {
        if local.ty.affine()
            && self
                .protected_floors
                .last()
                .is_some_and(|floor| local.slot < *floor)
        {
            return Err(Diagnostic::new("EXC-006","cannot move or rebind an affine owner declared outside the innermost try/catch/finally region",span.clone()));
        }
        Ok(())
    }
    fn stmt(&mut self, s: &ast::Stmt) -> Result<(ir::Stmt, bool)> {
        use ast::StmtKind as S;
        use ir::Stmt as I;
        Ok(match &s.kind {
            S::Throw(value) => {
                let v = self.expr(value)?;
                let Type::Nominal { name, .. } = &v.ty else {
                    return Err(Diagnostic::new(
                        "EXC-001",
                        "throw requires a distinct scalar nominal error value",
                        value.span.clone(),
                    ));
                };
                let tag = self.error_tags[name];
                self.effects.insert(tag);
                (I::Throw(tag, v), true)
            }
            S::Try {
                body,
                catches,
                finally,
            } => {
                let unwind_start = self.slots;
                let incoming_moved = self.moved.clone();
                self.protected_floors.push(unwind_start);
                let outer = std::mem::take(&mut self.effects);
                let (protected, body_terminal) = self.block(body, true)?;
                let protected_effects = std::mem::replace(&mut self.effects, outer);
                let mut caught = BTreeSet::new();
                let mut handlers = Vec::new();
                let mut terminal = body_terminal;
                for catch in catches {
                    self.moved = incoming_moved.clone();
                    let tag = *self.error_tags.get(&catch.error.name).ok_or_else(|| {
                        Diagnostic::new(
                            "EXC-001",
                            "catch requires a distinct scalar nominal error type",
                            catch.error.span.clone(),
                        )
                    })?;
                    if !caught.insert(tag) {
                        return Err(Diagnostic::new(
                            "EXC-003",
                            "duplicate typed catch",
                            catch.span.clone(),
                        ));
                    }
                    if !protected_effects.contains(&tag) {
                        return Err(Diagnostic::new(
                            "EXC-003",
                            format!(
                                "catch for '{}' cannot occur in protected block",
                                catch.error.name
                            ),
                            catch.span.clone(),
                        ));
                    }
                    self.scopes.push(HashMap::new());
                    let binding = if let Some((name, span)) = &catch.binding {
                        let ty = resolve_type(&catch.error, self.nominals, self.layouts)?;
                        Some(self.declare(name, ty, false, span)?)
                    } else {
                        None
                    };
                    let (mut handler, returns) = self.block(&catch.body, false)?;
                    let drops = self.pop_scope_arena();
                    if !returns && !drops.is_empty() {
                        handler.push(I::DropArenaSlots(drops));
                    }
                    terminal &= returns;
                    handlers.push(ir::CatchArm {
                        tag,
                        binding,
                        body: handler,
                    });
                }
                self.effects
                    .extend(protected_effects.difference(&caught).copied());
                let unwind_range = unwind_start..self.slots;
                self.moved = incoming_moved.clone();
                let finalizer = if let Some(finally) = finally {
                    if self.slots + 3 > 4096 {
                        return Err(Diagnostic::new(
                            "TYPE-007",
                            "finally pending-state slots exceed frame limit",
                            s.span.clone(),
                        ));
                    }
                    let kind_slot = self.slots;
                    self.slots += 3;
                    let saved = std::mem::take(&mut self.effects);
                    self.in_finally += 1;
                    let (body, final_terminal) = self.block(finally, true)?;
                    self.in_finally -= 1;
                    if final_terminal || !self.effects.is_empty() {
                        return Err(Diagnostic::new(
                            "EXC-005",
                            "finally must complete normally; no escaping recoverable errors",
                            s.span.clone(),
                        ));
                    }
                    self.effects = saved;
                    Some(ir::Finalizer {
                        kind_slot,
                        payload_slot: kind_slot + 1,
                        tag_slot: kind_slot + 2,
                        body,
                    })
                } else {
                    None
                };
                self.protected_floors.pop();
                self.moved = incoming_moved;
                (
                    I::Try(protected, handlers, finalizer, unwind_range),
                    terminal,
                )
            }
            S::Bind {
                name,
                mutable,
                annotation,
                init,
            } => {
                if let ast::ExprKind::Borrow {
                    name: root_name,
                    mutable: exclusive,
                } = &init.kind
                {
                    if *mutable || annotation.is_some() {
                        return Err(Diagnostic::new("BORROW-004","local borrow requires immutable let binding with inferred reference type",s.span.clone()));
                    }
                    let root = self.lookup(root_name, &init.span)?;
                    if !matches!(
                        root.ty,
                        Type::Primitive(_)
                            | Type::Nominal { .. }
                            | Type::Struct { .. }
                            | Type::Enum { .. }
                    ) {
                        return Err(Diagnostic::new("BORROW-004","local loans require an exact copy-safe scalar, struct or enum root; arrays, references and affine owners are unsupported",init.span.clone()));
                    }
                    if *exclusive && !root.mutable {
                        return Err(Diagnostic::new(
                            "BORROW-002",
                            format!("cannot exclusively borrow immutable local '{root_name}'"),
                            init.span.clone(),
                        ));
                    }
                    if self.loans.len() >= crate::loans::MAX_LOANS {
                        return Err(Diagnostic::new(
                            "BORROW-004",
                            "maximum 64 local loan bindings per function",
                            s.span.clone(),
                        ));
                    }
                    let ty = Type::Reference {
                        mutable: *exclusive,
                        pointee: Box::new(root.ty),
                    };
                    let slot = self.declare_kind(name, ty.clone(), false, &s.span, true)?;
                    self.loans.push(crate::loans::Loan {
                        slot,
                        root: root.slot,
                        mutable: *exclusive,
                        name: name.clone(),
                        root_name: root_name.clone(),
                        span: init.span.clone(),
                    });
                    return Ok((
                        I::Store(
                            slot,
                            ir::Expr {
                                ty,
                                kind: ir::ExprKind::Borrow {
                                    slot: root.slot,
                                    mutable: *exclusive,
                                },
                            },
                        ),
                        false,
                    ));
                }
                let annotation = annotation
                    .as_ref()
                    .map(|t| resolve_type(t, self.nominals, self.layouts))
                    .transpose()?;
                let value = self.expr_expected(init, annotation.as_ref())?;
                if let Some(ty) = &annotation {
                    self.same(ty, &value.ty, &init.span)?
                }
                let slot = self.declare(name, value.ty.clone(), *mutable, &s.span)?;
                (I::Store(slot, value), false)
            }
            S::Assign {
                name,
                dereference,
                compound,
                value,
            } => {
                let local = self.lookup(name, &s.span)?;
                self.protect_affine(&local, &s.span)?;
                let target = if *dereference {
                    match &local.ty {
                        Type::Reference {
                            mutable: true,
                            pointee,
                        } => pointee.as_ref().clone(),
                        Type::Reference { mutable: false, .. } => {
                            return Err(Diagnostic::new(
                                "BORROW-002",
                                "cannot assign through a shared reference",
                                s.span.clone(),
                            ))
                        }
                        _ => {
                            return Err(Diagnostic::new(
                                "BORROW-001",
                                "dereference requires a local reference or reference parameter",
                                s.span.clone(),
                            ))
                        }
                    }
                } else {
                    if !local.mutable {
                        return Err(Diagnostic::new(
                            "TYPE-005",
                            format!("'{name}' is immutable; declare it with var to assign to it"),
                            s.span.clone(),
                        ));
                    }
                    local.ty.clone()
                };
                let value_ir = self.expr_expected(value, Some(&target))?;
                self.same(&target, &value_ir.ty, &value.span)?;
                let value_ir = if let Some(op) = compound {
                    self.require_integer(&target, &s.span)?;
                    ir::Expr {
                        ty: target.clone(),
                        kind: ir::ExprKind::Binary(
                            op.clone(),
                            Box::new(ir::Expr {
                                ty: target,
                                kind: if *dereference {
                                    ir::ExprKind::Deref(local.slot)
                                } else {
                                    ir::ExprKind::Local(local.slot)
                                },
                            }),
                            Box::new(value_ir),
                        ),
                    }
                } else {
                    value_ir
                };
                if local.ty.affine() {
                    self.moved.remove(&local.slot);
                }
                (
                    if *dereference {
                        I::StoreRef(local.slot, value_ir)
                    } else {
                        I::Store(local.slot, value_ir)
                    },
                    false,
                )
            }
            S::Expr(expr) => {
                let v = self.expr(expr)?;
                if v.ty != Type::Unit {
                    return Err(Diagnostic::new(
                        "TYPE-008",
                        format!("unused {} value; assign or return it", v.ty),
                        expr.span.clone(),
                    ));
                }
                (I::Expr(v), false)
            }
            S::Return(value) => {
                if value.as_ref().is_some_and(|v|matches!(&v.kind,ast::ExprKind::Call(name,_) if matches!(name.as_str(),"heap.push"|"heap.set"))){
                    return Err(Diagnostic::new("HEAP-002","heap.push/set are standalone Unit statements",s.span.clone()));
                }
                // Unit-returning ordinary calls are generally allowed as a
                // return expression. Keep this mutation a standalone action.
                if value.as_ref().is_some_and(
                    |v| matches!(&v.kind,ast::ExprKind::Call(name,_) if name=="heap.replace"),
                ) {
                    return Err(Diagnostic::new(
                        "HEAP-001",
                        "heap.replace is a standalone Unit statement, not a return expression",
                        s.span.clone(),
                    ));
                }
                if self.in_finally > 0 {
                    return Err(Diagnostic::new(
                        "EXC-005",
                        "return is not permitted inside finally",
                        s.span.clone(),
                    ));
                }
                let v = if let Some(e) = value {
                    let ret = self.ret.clone();
                    let v = self.expr_expected(e, Some(&ret))?;
                    self.same(&self.ret, &v.ty, &e.span)?;
                    Some(v)
                } else {
                    self.same(&self.ret, &Type::Unit, &s.span)?;
                    None
                };
                (I::Return(v), true)
            }
            S::If { condition, yes, no } => {
                let c = self.expr(condition)?;
                self.same(&Type::BOOL, &c.ty, &condition.span)?;
                let incoming = self.moved.clone();
                let (a, ra) = self.block(yes, true)?;
                let am = self.moved.clone();
                self.moved = incoming;
                let (b, rb) = self.block(no, true)?;
                self.moved = match (ra, rb) {
                    (true, false) => self.moved.clone(),
                    (false, true) => am,
                    (false, false) => am.union(&self.moved).copied().collect(),
                    (true, true) => BTreeSet::new(),
                };
                (I::If(c, a, b), ra && rb)
            }
            S::While { condition, body } => {
                let incoming = self.moved.clone();
                let slots = self.slots;
                let c = self.expr(condition)?;
                self.same(&Type::BOOL, &c.ty, &condition.span)?;
                if self.moved != incoming {
                    return Err(Diagnostic::new(
                        "MOVE-003",
                        "loop condition must preserve affine availability",
                        condition.span.clone(),
                    ));
                }
                let (b, terminal) = self.block(body, true)?;
                if !terminal
                    && self
                        .moved
                        .iter()
                        .filter(|&&x| x < slots)
                        .copied()
                        .collect::<BTreeSet<_>>()
                        != incoming
                            .iter()
                            .filter(|&&x| x < slots)
                            .copied()
                            .collect::<BTreeSet<_>>()
                {
                    return Err(Diagnostic::new(
                        "MOVE-003",
                        "loop backedge must preserve availability of preexisting Owned values",
                        s.span.clone(),
                    ));
                }
                self.moved = incoming;
                (I::While(c, b), false)
            }
            S::Match { value, arms } => {
                let v = self.expr(value)?;
                let Type::Enum { name, .. } = &v.ty else {
                    return Err(Diagnostic::new(
                        "TYPE-015",
                        format!("match requires an enum, received {}", v.ty),
                        value.span.clone(),
                    ));
                };
                let variants = self
                    .layouts
                    .get(name)
                    .and_then(|l| l.variants.clone())
                    .expect("resolved enum");
                let mut seen = BTreeSet::new();
                let mut bodies = Vec::new();
                let mut terminal = true;
                let incoming = self.moved.clone();
                let mut joined = BTreeSet::new();
                for arm in arms {
                    self.moved = incoming.clone();
                    if let Some(qualifier) = &arm.qualifier {
                        if qualifier != name {
                            return Err(Diagnostic::new(
                                "TYPE-015",
                                format!(
                                    "foreign enum pattern '{qualifier}.{}' while matching {name}",
                                    arm.variant
                                ),
                                arm.span.clone(),
                            ));
                        }
                    }
                    let variant=variants.iter().find(|t|t.name==arm.variant).ok_or_else(||Diagnostic::new("TYPE-015",format!("unknown variant '{name}.{}'; match requires explicit exhaustive variants",arm.variant),arm.span.clone()))?;
                    if !seen.insert(variant.tag) {
                        return Err(Diagnostic::new(
                            "TYPE-015",
                            format!("duplicate match arm '{name}.{}'", arm.variant),
                            arm.span.clone(),
                        ));
                    }
                    if arm.bindings.len() != variant.fields.len() {
                        return Err(Diagnostic::new(
                            "TYPE-015",
                            format!(
                                "pattern '{name}.{}' requires {} payload bindings, got {}",
                                arm.variant,
                                variant.fields.len(),
                                arm.bindings.len()
                            ),
                            arm.span.clone(),
                        ));
                    }
                    self.scopes.push(HashMap::new());
                    let mut binds = Vec::new();
                    for ((binding, span), field) in arm.bindings.iter().zip(&variant.fields) {
                        if binding == "_" {
                            continue;
                        }
                        let slot = self.declare(binding, field.ty.clone(), false, span)?;
                        binds.push(ir::PayloadBind {
                            slot,
                            offset: field.offset,
                            ty: field.ty.clone(),
                        });
                    }
                    let (mut body, returns) = self.block(&arm.body, false)?;
                    let drops = self.pop_scope_arena();
                    if !returns && !drops.is_empty() {
                        body.push(I::DropArenaSlots(drops));
                    }
                    terminal &= returns;
                    if !returns {
                        joined.extend(self.moved.iter().copied());
                    }
                    bodies.push(ir::MatchArm {
                        tag: variant.tag,
                        binds,
                        body,
                    });
                }
                let missing = variants
                    .iter()
                    .filter(|t| !seen.contains(&t.tag))
                    .map(|t| t.name.as_str())
                    .collect::<Vec<_>>();
                if !missing.is_empty() {
                    return Err(Diagnostic::new(
                        "TYPE-015",
                        format!(
                            "non-exhaustive match on {name}: missing {}",
                            missing.join(", ")
                        ),
                        s.span.clone(),
                    ));
                }
                self.moved = joined;
                (I::Match(v, bodies), terminal)
            }
        })
    }
    fn int_literal(&self, value: i128, ty: Integer, span: &ast::Span) -> Result<ir::Expr> {
        if !ty.contains(value) {
            return Err(Diagnostic::new(
                "TYPE-002",
                format!(
                    "integer literal {value} outside {ty} range {}..={}",
                    ty.min(),
                    ty.max()
                ),
                span.clone(),
            ));
        }
        Ok(ir::Expr {
            ty: Type::Primitive(Primitive::Integer(ty)),
            kind: ir::ExprKind::Int(value as u64),
        })
    }
    #[inline(never)]
    fn heap_vec_construct(
        &mut self,
        expr: &ast::Expr,
        args: &[ast::Expr],
        expected: Option<&Type>,
    ) -> Result<ir::Expr> {
        if !self.heap_capability {
            return Err(Diagnostic::new(
                "SEC-005",
                "heap.vec requires approved import std.heap",
                expr.span.clone(),
            ));
        }
        if self.exception_mode {
            return Err(Diagnostic::new(
                "HEAP-002",
                "HeapVec cannot mix with recoverable exception-enabled source",
                expr.span.clone(),
            ));
        }
        let Some(ty @ Type::HeapVec(element)) = expected else {
            return Err(Diagnostic::new(
                "HEAP-002",
                "heap.vec requires explicit/contextual HeapVec<T> owner type",
                expr.span.clone(),
            ));
        };
        let [ast::Expr {
            kind: ast::ExprKind::Int(cap),
            ..
        }] = args
        else {
            return Err(Diagnostic::new(
                "HEAP-002",
                "heap.vec capacity requires canonical literal 1..61",
                expr.span.clone(),
            ));
        };
        if !(1..=61).contains(cap) {
            return Err(Diagnostic::new(
                "HEAP-002",
                "heap.vec capacity requires canonical literal 1..61",
                expr.span.clone(),
            ));
        }
        let descriptor = element
            .heap_vec_descriptor()
            .expect("sealed vector payload");
        self.heap_vec = true;
        self.heap_vec_alloc = true;
        return Ok(ir::Expr {
            ty: ty.clone(),
            kind: ir::ExprKind::HeapVecAllocate {
                capacity: *cap as u8,
                descriptor,
            },
        });
    }
    #[inline(never)]
    fn array_expr_expected(
        &mut self,
        expr: &ast::Expr,
        values: &[ast::Expr],
        expected: Option<&Type>,
    ) -> Result<ir::Expr> {
        let Some(ty @ Type::Array { element, len }) = expected else {
            return Err(Diagnostic::new(
                "TYPE-016",
                "array literal requires exact contextual [T;N] type",
                expr.span.clone(),
            ));
        };
        if values.len() != *len {
            return Err(Diagnostic::new(
                "TYPE-016",
                format!(
                    "array literal requires exactly {len} initialized elements, received {}",
                    values.len()
                ),
                expr.span.clone(),
            ));
        }
        let mut fields = Vec::with_capacity(*len);
        for (i, v) in values.iter().enumerate() {
            let value = self.expr_expected(v, Some(element))?;
            self.same(element, &value.ty, &v.span)?;
            fields.push((i * element.words(), value));
        }
        let value = ir::Expr {
            ty: ty.clone(),
            kind: ir::ExprKind::Construct(fields),
        };
        if self.exception_mode {
            let (affine, effect) = ir::expression_flags(&value, self.throwing_ids);
            if affine && effect {
                return Err(Diagnostic::new("EXC-006","one array expression cannot combine affine owner activity with a recoverable throwing call",expr.span.clone()));
            }
        }
        return Ok(value);
    }
    /// Only raw integer literals may adopt an expected primitive width.
    /// Existing typed values are not converted, nor are nominals inferred.
    fn expr_expected(&mut self, expr: &ast::Expr, expected: Option<&Type>) -> Result<ir::Expr> {
        if let ast::ExprKind::Call(name, args) = &expr.kind {
            if name == "heap.vec" {
                return self.heap_vec_construct(expr, args, expected);
            }
        }
        if let ast::ExprKind::ArrayLiteral(values) = &expr.kind {
            return self.array_expr_expected(expr, values, expected);
        }
        if let ast::ExprKind::Int(value) = &expr.kind {
            return self.int_literal(
                *value,
                expected.and_then(Type::integer).unwrap_or(Integer::INT),
                &expr.span,
            );
        }
        self.expr(expr)
    }
    fn expr(&mut self, expr: &ast::Expr) -> Result<ir::Expr> {
        let result = match &expr.kind {
            ast::ExprKind::Call(name, args)
                if !self.layouts.contains_key("heap")
                    && matches!(
                        name.as_str(),
                        "heap.len"
                            | "heap.capacity"
                            | "heap.at"
                            | "heap.push"
                            | "heap.set"
                            | "heap.pop"
                    ) =>
            {
                self.heap_vec_operation(expr, name, args)?
            }
            ast::ExprKind::Call(name, args) if self.signatures.contains_key(name) => {
                self.user_call_expr(expr, name, args)?
            }
            ast::ExprKind::Call(name, args) => self.call_expr(expr, name, args)?,
            _ => self.expr_inner(expr)?,
        };
        if self.exception_mode {
            let (affine, effect) = ir::expression_flags(&result, self.throwing_ids);
            if affine && effect {
                return Err(Diagnostic::new("EXC-006","one expression cannot combine affine owner activity with a recoverable throwing call; separate the statements",expr.span.clone()));
            }
        }
        Ok(result)
    }
    fn expr_inner(&mut self, expr: &ast::Expr) -> Result<ir::Expr> {
        use ast::ExprKind as A;
        use ir::ExprKind as I;
        let (ty, kind) = match &expr.kind {
            A::Int(v) => return self.int_literal(*v, Integer::INT, &expr.span),
            A::Bool(v) => (Type::BOOL, I::Bool(*v)),
            A::String(v) => (Type::STRING, I::String(v.clone())),
            A::Name(n) => {
                let local = self.lookup(n, &expr.span)?;
                if matches!(local.ty,Type::Reference{..}){
                    return Err(Diagnostic::new("BORROW-001","references are not first-class values; read their value using '*' (forwarding is unsupported)",expr.span.clone()));
                }
                if local.ty.affine(){
                    self.protect_affine(&local,&expr.span)?;
                    if !self.moved.insert(local.slot){return Err(Diagnostic::new("MOVE-002",format!("use of moved affine value '{n}'"),expr.span.clone()));}
                    (local.ty,I::MoveLocal(local.slot))
                }else{(local.ty, I::Local(local.slot))}
            }
            A::Borrow{..}=>return Err(Diagnostic::new("BORROW-001","borrow is only permitted as an inferred immutable local loan or direct whole-local argument to a reference parameter",expr.span.clone())),
            A::Deref(name)=>{
                let local=self.lookup(name,&expr.span)?;
                let Type::Reference{pointee,..}=local.ty else{return Err(Diagnostic::new("BORROW-001","dereference requires a local reference or reference parameter",expr.span.clone()));};
                (*pointee,I::Deref(local.slot))
            }
            A::Unary(op, v) => {
                let v_ir = self.expr(v)?;
                let ty = match op {
                    Unary::Neg => {
                        let i = self.require_integer(&v_ir.ty, &v.span)?;
                        if !i.signed {
                            return Err(Diagnostic::new(
                                "TYPE-010",
                                "negation requires a signed primitive integer",
                                expr.span.clone(),
                            ));
                        }
                        v_ir.ty.clone()
                    }
                    Unary::Not => {
                        self.same(&Type::BOOL, &v_ir.ty, &v.span)?;
                        Type::BOOL
                    }
                };
                (ty, I::Unary(op.clone(), Box::new(v_ir)))
            }
            A::Binary(op, a, b) => {
                // Resolve the nonliteral first if needed to form the raw
                // literal at the known width. Runtime order stays left-to-right.
                let (lhs, rhs) = if matches!(&a.kind, A::Int(_)) && !matches!(&b.kind, A::Int(_)) {
                    let rhs = self.expr(b)?;
                    let lhs = self.expr_expected(a, Some(&rhs.ty))?;
                    (lhs, rhs)
                } else {
                    let lhs = self.expr(a)?;
                    let before_rhs=self.moved.clone();
                    let rhs = self.expr_expected(b, Some(&lhs.ty))?;
                    if matches!(op,Bin::And|Bin::Or){self.moved.extend(before_rhs);}
                    (lhs, rhs)
                };
                let ty = match op {
                    Bin::Add | Bin::Sub | Bin::Mul | Bin::Div | Bin::Rem => {
                        self.require_integer(&lhs.ty, &a.span)?;
                        self.same(&lhs.ty, &rhs.ty, &b.span)?;
                        lhs.ty.clone()
                    }
                    Bin::Lt | Bin::Le | Bin::Gt | Bin::Ge => {
                        self.require_integer(&lhs.ty, &a.span)?;
                        self.same(&lhs.ty, &rhs.ty, &b.span)?;
                        Type::BOOL
                    }
                    Bin::Eq | Bin::Ne => {
                        if !lhs.ty.comparable() {
                            return Err(Diagnostic::new("TYPE-009","equality is currently supported only for integer or Bool representations",expr.span.clone()));
                        }
                        self.same(&lhs.ty, &rhs.ty, &b.span)?;
                        Type::BOOL
                    }
                    Bin::And | Bin::Or => {
                        self.same(&Type::BOOL, &lhs.ty, &a.span)?;
                        self.same(&Type::BOOL, &rhs.ty, &b.span)?;
                        Type::BOOL
                    }
                };
                (ty, I::Binary(op.clone(), Box::new(lhs), Box::new(rhs)))
            }
            A::Construct(name, fields) => {
                if let Some((enum_name, layout, variant)) = self.enum_variant(name, &expr.span)?.map(|(n,l,v)|(n.to_owned(),l.clone(),v.clone())) {
                    let fields = self.initialize_fields(
                        name,
                        &variant.fields,
                        fields,
                        &expr.span,
                        "TYPE-014",
                    )?;
                    (
                        Type::Enum {
                            name: enum_name.into(),
                            words: layout.words,
                        },
                        I::EnumConstruct {
                            tag: variant.tag,
                            fields,
                        },
                    )
                } else {
                    if name.contains('.') {
                        return Err(Diagnostic::new(
                            "SEC-003",
                            format!("unknown or unsupported external operation '{name}'"),
                            expr.span.clone(),
                        ));
                    }
                    let layout = self.layouts.get(name).cloned().ok_or_else(|| {
                        Diagnostic::new(
                            "TYPE-012",
                            format!("'{name}' is not a struct constructor"),
                            expr.span.clone(),
                        )
                    })?;
                    if layout.variants.is_some() {
                        return Err(Diagnostic::new(
                            "TYPE-014",
                            format!("enum '{name}' requires qualified variant constructor"),
                            expr.span.clone(),
                        ));
                    }
                    let fields = self.initialize_fields(
                        name,
                        &layout.fields,
                        fields,
                        &expr.span,
                        "TYPE-012",
                    )?;
                    (
                        Type::Struct {
                            name: name.clone(),
                            words: layout.words,
                        },
                        I::Construct(fields),
                    )
                }
            }
            A::ArrayLiteral(_)=>return Err(Diagnostic::new("TYPE-016","array literal requires exact contextual [T;N] type",expr.span.clone())),
            A::Index(base,index)=>{
                let base=self.expr(base)?;
                let Type::Array{element,len}=&base.ty else{return Err(Diagnostic::new("TYPE-016","indexing requires a fixed array value",expr.span.clone()));};
                if matches!(index.kind,ast::ExprKind::Int(n) if n<0||n>=*len as i128){return Err(Diagnostic::new("TYPE-016","constant array index outside fixed length",index.span.clone()));}
                let unsigned=Type::Primitive(Primitive::Integer(Integer{signed:false,bits:64}));
                let ix=self.expr_expected(index,Some(&unsigned))?;
                self.same(&unsigned,&ix.ty,&index.span)?;
                (element.as_ref().clone(),I::Index{base:Box::new(base),index:Box::new(ix)})
            }
            A::Field(base, field, span) => {
                let v = self.expr(base)?;
                if matches!(v.ty,Type::Array{..}){
                    if field!="len"{return Err(Diagnostic::new("TYPE-016","fixed arrays expose only .len",span.clone()));}
                    return Ok(ir::Expr{ty:Type::Primitive(Primitive::Integer(Integer{signed:false,bits:64})),kind:I::ArrayLength(Box::new(v))});
                }
                let Type::Struct { name, .. } = &v.ty else {
                    return Err(Diagnostic::new(
                        "TYPE-013",
                        format!("field access requires a struct, received {}", v.ty),
                        span.clone(),
                    ));
                };
                let layout = self.layouts.get(name).expect("resolved layout");
                let field = layout
                    .fields
                    .iter()
                    .find(|f| f.name == *field)
                    .ok_or_else(|| {
                        Diagnostic::new(
                            "TYPE-013",
                            format!("unknown field '{name}.{field}'"),
                            span.clone(),
                        )
                    })?;
                (field.ty.clone(), I::Field(Box::new(v), field.offset))
            }
            A::GenericCall(_, _, _) => {
                unreachable!("generic calls must be specialized before semantic analysis")
            }
            A::Call(_,_)=>unreachable!("calls dispatched at expression entry"),

        };
        Ok(ir::Expr { ty, kind })
    }
    // Keep call resolution out of recursive ordinary expression frames.
    // This preserves parser/sema depth budgets on debug and release builds.
    #[inline(never)]
    fn call_expr(
        &mut self,
        expr: &ast::Expr,
        name: &String,
        args: &Vec<ast::Expr>,
    ) -> Result<ir::Expr> {
        use ast::ExprKind as A;
        use ir::ExprKind as I;
        let (ty, kind) = {
            if let Some((enum_name, layout, variant)) = self
                .enum_variant(name, &expr.span)?
                .map(|(n, l, v)| (n.to_owned(), l.clone(), v.clone()))
            {
                if !variant.fields.is_empty() || !args.is_empty() {
                    return Err(Diagnostic::new("TYPE-014",format!("variant '{name}' requires named payload initialization, or no arguments for a unit variant"),expr.span.clone()));
                }
                return Ok(ir::Expr {
                    ty: Type::Enum {
                        name: enum_name.into(),
                        words: layout.words,
                    },
                    kind: I::EnumConstruct {
                        tag: variant.tag,
                        fields: vec![],
                    },
                });
            }
            if let Some(layout) = self.layouts.get(name) {
                let (code, msg) = if layout.variants.is_some() {
                    (
                        "TYPE-014",
                        format!("enum '{name}' requires qualified variant constructor"),
                    )
                } else {
                    (
                        "TYPE-012",
                        format!("struct '{name}' requires named field initialization"),
                    )
                };
                return Err(Diagnostic::new(code, msg, expr.span.clone()));
            }
            if name == "io.println" {
                if !self.stdout {
                    return Err(Diagnostic::new(
                        "SEC-002",
                        "io.println requires explicit 'import std.io'",
                        expr.span.clone(),
                    ));
                }
                let arg = self.one_arg(name, args, &expr.span)?;
                let arg = self.expr(arg)?;
                if !matches!(arg.ty, Type::Primitive(_)) {
                    return Err(Diagnostic::new("TYPE-003","cannot print Unit, a whole aggregate, or a distinct value; select a scalar field, match an enum, or explicitly unwrap a distinct value",expr.span.clone()));
                }
                (Type::Unit, I::Print(Box::new(arg)))
            } else if name == "heap.box" {
                if !self.heap_capability {
                    return Err(Diagnostic::new(
                        "SEC-005",
                        "heap.box requires approved import std.heap",
                        expr.span.clone(),
                    ));
                }
                let value = self.expr(self.one_arg(name, args, &expr.span)?)?;
                if !heap_payload(&value.ty) {
                    return Err(Diagnostic::new(
                        "HEAP-001",
                        "heap.box requires initialized copy-safe payload up to 64 qwords",
                        expr.span.clone(),
                    ));
                }
                self.heap_used = true;
                (
                    Type::HeapBox(Box::new(value.ty.clone())),
                    I::HeapAllocate(Box::new(value)),
                )
            } else if name == "heap.vec" {
                return Err(Diagnostic::new(
                    "HEAP-002",
                    "heap.vec requires explicit/contextual HeapVec<T> owner type",
                    expr.span.clone(),
                ));
            } else if matches!(
                name.as_str(),
                "heap.len" | "heap.capacity" | "heap.at" | "heap.push" | "heap.set" | "heap.pop"
            ) {
                return self.heap_vec_operation(expr, name, args);
            } else if name == "heap.peek" || name == "heap.replace" {
                if !self.heap_capability {
                    return Err(Diagnostic::new(
                        "SEC-005",
                        "heap access requires approved import std.heap",
                        expr.span.clone(),
                    ));
                }
                if self.exception_mode {
                    return Err(Diagnostic::new(
                        "HEAP-001",
                        "heap.peek/replace cannot mix with recoverable exception-enabled source",
                        expr.span.clone(),
                    ));
                }
                let replace = name == "heap.replace";
                if args.len() != if replace { 2 } else { 1 } {
                    return Err(Diagnostic::new("HEAP-001","heap.peek requires one bare owner; heap.replace requires bare mutable owner and exact payload",expr.span.clone()));
                }
                let A::Name(root) = &args[0].kind else {
                    return Err(Diagnostic::new("HEAP-001","heap access requires bare lexical HeapBox owner, not a temporary/reference",args[0].span.clone()));
                };
                let local = self.lookup(root, &args[0].span)?;
                let Type::HeapBox(inner) = &local.ty else {
                    return Err(Diagnostic::new(
                        "HEAP-001",
                        "heap access requires an exact HeapBox owner",
                        args[0].span.clone(),
                    ));
                };
                if self.moved.contains(&local.slot) {
                    return Err(Diagnostic::new(
                        "MOVE-002",
                        "heap access cannot use moved owner",
                        args[0].span.clone(),
                    ));
                }
                if replace && !local.mutable {
                    return Err(Diagnostic::new(
                        "HEAP-001",
                        "heap.replace requires mutable var owner",
                        args[0].span.clone(),
                    ));
                }
                self.heap_access = true;
                if replace {
                    let value = self.expr_expected(&args[1], Some(inner))?;
                    self.same(inner, &value.ty, &args[1].span)?;
                    if self.moved.contains(&local.slot) {
                        return Err(Diagnostic::new(
                            "MOVE-002",
                            "heap.replace RHS consumed its target owner",
                            args[1].span.clone(),
                        ));
                    }
                    (
                        Type::Unit,
                        I::HeapReplace {
                            slot: local.slot,
                            value: Box::new(value),
                        },
                    )
                } else {
                    (inner.as_ref().clone(), I::HeapPeek(local.slot))
                }
            } else if name == "heap.unbox" {
                if !self.heap_capability {
                    return Err(Diagnostic::new(
                        "SEC-005",
                        "heap.unbox requires approved import std.heap",
                        expr.span.clone(),
                    ));
                }
                let value = self.expr(self.one_arg(name, args, &expr.span)?)?;
                let Type::HeapBox(inner) = &value.ty else {
                    return Err(Diagnostic::new(
                        "HEAP-001",
                        "heap.unbox consumes an exact HeapBox owner",
                        expr.span.clone(),
                    ));
                };
                (inner.as_ref().clone(), I::HeapUnbox(Box::new(value)))
            } else if name == "allocate" {
                let value = self.expr(self.one_arg(name, args, &expr.span)?)?;
                if !matches!(value.ty, Type::Primitive(_) | Type::Nominal { .. }) {
                    return Err(Diagnostic::new(
                        "MOVE-001",
                        "allocate requires a primitive or distinct scalar payload",
                        expr.span.clone(),
                    ));
                }
                (
                    Type::ArenaBox(Box::new(value.ty.clone())),
                    I::ArenaAllocate(Box::new(value)),
                )
            } else if name == "extract" || name == "drop" {
                let value = self.expr(self.one_arg(name, args, &expr.span)?)?;
                let Type::ArenaBox(inner) = &value.ty else {
                    return Err(Diagnostic::new(
                        "MOVE-001",
                        "extract/drop requires an ArenaBox value",
                        expr.span.clone(),
                    ));
                };
                if name == "extract" {
                    (inner.as_ref().clone(), I::ArenaExtract(Box::new(value)))
                } else {
                    (Type::Unit, I::ArenaDrop(Box::new(value)))
                }
            } else if name == "own" {
                let value = self.expr(self.one_arg(name, args, &expr.span)?)?;
                if !matches!(value.ty, Type::Primitive(_) | Type::Nominal { .. }) {
                    return Err(Diagnostic::new(
                        "MOVE-001",
                        "own requires a primitive or distinct scalar payload",
                        expr.span.clone(),
                    ));
                }
                (
                    Type::Owned(Box::new(value.ty.clone())),
                    I::NominalWrap(Box::new(value)),
                )
            } else if name == "take" {
                let value = self.expr(self.one_arg(name, args, &expr.span)?)?;
                let Type::Owned(inner) = &value.ty else {
                    return Err(Diagnostic::new(
                        "MOVE-001",
                        "take requires an Owned value",
                        expr.span.clone(),
                    ));
                };
                (inner.as_ref().clone(), I::NominalUnwrap(Box::new(value)))
            } else if name == "unwrap" {
                let arg = self.expr(self.one_arg(name, args, &expr.span)?)?;
                let Type::Nominal { repr, .. } = &arg.ty else {
                    return Err(Diagnostic::new(
                        "TYPE-010",
                        "unwrap requires a distinct value",
                        expr.span.clone(),
                    ));
                };
                (Type::Primitive(*repr), I::NominalUnwrap(Box::new(arg)))
            } else if let Some(repr) = self.nominals.get(name).copied() {
                let arg = self.one_arg(name, args, &expr.span)?;
                let base = Type::Primitive(repr);
                let v = self.expr_expected(arg, Some(&base))?;
                self.same(&base, &v.ty, &arg.span)?;
                (
                    Type::Nominal {
                        name: name.clone(),
                        repr,
                    },
                    I::NominalWrap(Box::new(v)),
                )
            } else if let Some(to) = Integer::from_name(name) {
                let arg = self.one_arg(name, args, &expr.span)?;
                let target = Type::Primitive(Primitive::Integer(to));
                if let A::Int(v) = &arg.kind {
                    return self.int_literal(*v, to, &arg.span);
                }
                let value = self.expr(arg)?;
                let from = self.require_integer(&value.ty, &arg.span)?;
                (
                    target,
                    I::Convert {
                        from,
                        to,
                        value: Box::new(value),
                    },
                )
            } else {
                return self.user_call_expr(expr, name, args);
            }
        };
        Ok(ir::Expr { ty, kind })
    }
    #[inline(never)]
    fn user_call_expr(
        &mut self,
        expr: &ast::Expr,
        name: &String,
        args: &Vec<ast::Expr>,
    ) -> Result<ir::Expr> {
        use ast::ExprKind as A;
        use ir::ExprKind as I;
        let (ty, kind) = {
            if name.contains('.') {
                return Err(Diagnostic::new(
                    "SEC-003",
                    format!("unknown or unsupported external operation '{name}'"),
                    expr.span.clone(),
                ));
            }
            let sig = self.signatures.get(name).cloned().ok_or_else(|| {
                Diagnostic::new(
                    "NAME-005",
                    format!("unknown function '{name}'"),
                    expr.span.clone(),
                )
            })?;
            if name == "main" {
                return Err(Diagnostic::new(
                    "TYPE-003",
                    "cannot call entry-point main",
                    expr.span.clone(),
                ));
            }
            if args.len() != sig.args.len() {
                return Err(Diagnostic::new(
                    "TYPE-003",
                    format!(
                        "'{}' expects {} arguments, got {}",
                        name,
                        sig.args.len(),
                        args.len()
                    ),
                    expr.span.clone(),
                ));
            }
            let mut values = vec![];
            for (arg, expected) in args.iter().zip(&sig.args) {
                let v = if let Type::Reference { mutable, pointee } = expected {
                    let A::Borrow {
                        name,
                        mutable: actual,
                    } = &arg.kind
                    else {
                        return Err(Diagnostic::new("BORROW-001","reference parameter requires explicit &local or &mut local; reference forwarding and subobject borrows are unsupported",arg.span.clone()));
                    };
                    let local = self.lookup(name, &arg.span)?;
                    if matches!(local.ty, Type::Reference { .. }) {
                        return Err(Diagnostic::new(
                            "BORROW-001",
                            "references cannot be reborrowed or forwarded",
                            arg.span.clone(),
                        ));
                    }
                    if actual != mutable {
                        return Err(Diagnostic::new(
                            "BORROW-002",
                            format!("borrow mutability does not match expected {expected}"),
                            arg.span.clone(),
                        ));
                    }
                    if *mutable && !local.mutable {
                        return Err(Diagnostic::new("BORROW-002",format!("cannot exclusively borrow immutable local '{name}'; declare it with var"),arg.span.clone()));
                    }
                    self.same(pointee, &local.ty, &arg.span)?;
                    ir::Expr {
                        ty: expected.clone(),
                        kind: I::Borrow {
                            slot: local.slot,
                            mutable: *mutable,
                        },
                    }
                } else {
                    let v = self.expr_expected(arg, Some(expected))?;
                    self.same(expected, &v.ty, &arg.span)?;
                    v
                };
                values.push(v)
            }
            // Exclusivity is conservatively enforced across the entire
            // argument list (not just after its evaluation point).
            // Inspect nested calls and all expression paths as well.
            for (i, v) in values.iter().enumerate() {
                if let I::Borrow { slot, mutable } = v.kind {
                    for (j, other) in values.iter().enumerate() {
                        if i != j && ir::conflicts_with_loan(other, slot, mutable) {
                            return Err(Diagnostic::new("BORROW-003","overlapping argument access conflicts with a whole-call reference loan",args[j].span.clone()));
                        }
                    }
                }
            }
            self.effects.extend(sig.throws.iter().copied());
            (sig.ret.clone(), I::Call(sig.index, values))
        };
        Ok(ir::Expr { ty, kind })
    }
    #[inline(never)]
    fn heap_vec_operation(
        &mut self,
        expr: &ast::Expr,
        name: &str,
        args: &[ast::Expr],
    ) -> Result<ir::Expr> {
        use ast::ExprKind as A;
        use ir::ExprKind as I;
        let (ty, kind) = {
            if !self.heap_capability {
                return Err(Diagnostic::new(
                    "SEC-005",
                    "heap vector access requires approved import std.heap",
                    expr.span.clone(),
                ));
            }
            if self.exception_mode {
                return Err(Diagnostic::new(
                    "HEAP-002",
                    "HeapVec cannot mix with recoverable exception-enabled source",
                    expr.span.clone(),
                ));
            }
            use ir::VecOp as V;
            let op = match name {
                "heap.len" => V::Len,
                "heap.capacity" => V::Capacity,
                "heap.at" => V::At,
                "heap.push" => V::Push,
                "heap.set" => V::Set,
                _ => V::Pop,
            };
            let arity = match op {
                V::Len | V::Capacity | V::Pop => 1,
                V::At | V::Push => 2,
                V::Set => 3,
            };
            if args.len() != arity {
                return Err(Diagnostic::new(
                    "HEAP-002",
                    "wrong heap vector operation arity",
                    expr.span.clone(),
                ));
            }
            let A::Name(root) = &args[0].kind else {
                return Err(Diagnostic::new(
                    "HEAP-002",
                    "heap vector operation requires bare lexical HeapVec owner",
                    args[0].span.clone(),
                ));
            };
            let local = self.lookup(root, &args[0].span)?;
            let Type::HeapVec(element) = &local.ty else {
                return Err(Diagnostic::new(
                    "HEAP-002",
                    "heap vector operation requires exact HeapVec owner",
                    args[0].span.clone(),
                ));
            };
            if self.moved.contains(&local.slot) {
                return Err(Diagnostic::new(
                    "MOVE-002",
                    "heap vector operation cannot use moved owner",
                    args[0].span.clone(),
                ));
            }
            if op.mutates() && !local.mutable {
                return Err(Diagnostic::new(
                    "HEAP-002",
                    "heap.push/set/pop require mutable var vector",
                    args[0].span.clone(),
                ));
            }
            let index_type = Type::Primitive(Primitive::Integer(Integer {
                signed: false,
                bits: 64,
            }));
            let mut operands = Vec::new();
            // Evaluate index then value exactly once. Preserve the
            // target's affine availability after each operand.
            for (i, arg) in args.iter().skip(1).enumerate() {
                let expected = if i == 0 && matches!(op, V::At | V::Set) {
                    &index_type
                } else {
                    element.as_ref()
                };
                let v = self.expr_expected(arg, Some(expected))?;
                self.same(expected, &v.ty, &arg.span)?;
                if self.moved.contains(&local.slot) {
                    return Err(Diagnostic::new(
                        "MOVE-002",
                        "heap vector operand consumed target owner",
                        arg.span.clone(),
                    ));
                }
                operands.push(v);
            }
            self.heap_vec = true;
            let ty = match op {
                V::Len | V::Capacity => index_type,
                V::At | V::Pop => element.as_ref().clone(),
                V::Push | V::Set => Type::Unit,
            };
            (
                ty,
                I::HeapVecOp {
                    slot: local.slot,
                    descriptor: element
                        .heap_vec_descriptor()
                        .expect("sealed vector element"),
                    op,
                    operands,
                },
            )
        };
        Ok(ir::Expr { ty, kind })
    }
    fn enum_variant<'b>(
        &'b self,
        full: &'b str,
        span: &ast::Span,
    ) -> Result<Option<(&'b str, &'b Layout, &'b VariantLayout)>> {
        let Some((name, variant)) = full.split_once('.') else {
            return Ok(None);
        };
        let Some(layout) = self.layouts.get(name) else {
            return Ok(None);
        };
        let Some(variants) = layout.variants.as_ref() else {
            return Ok(None);
        };
        let v = variants.iter().find(|v| v.name == variant).ok_or_else(|| {
            Diagnostic::new(
                "TYPE-014",
                format!("unknown variant '{full}'"),
                span.clone(),
            )
        })?;
        Ok(Some((name, layout, v)))
    }
    /// Preserve source evaluation order; offsets follow declaration order.
    fn initialize_fields(
        &mut self,
        name: &str,
        layout: &[FieldLayout],
        fields: &[ast::FieldInit],
        span: &ast::Span,
        code: &'static str,
    ) -> Result<Vec<(usize, ir::Expr)>> {
        let mut seen = BTreeSet::new();
        let mut ir_fields = Vec::new();
        for field in fields {
            if !seen.insert(field.name.clone()) {
                return Err(Diagnostic::new(
                    code,
                    format!("duplicate initialization of '{name}.{}'", field.name),
                    field.span.clone(),
                ));
            }
            let slot = layout
                .iter()
                .find(|f| f.name == field.name)
                .ok_or_else(|| {
                    Diagnostic::new(
                        code,
                        format!("unknown field '{name}.{}'", field.name),
                        field.span.clone(),
                    )
                })?;
            let value = self.expr_expected(&field.value, Some(&slot.ty))?;
            self.same(&slot.ty, &value.ty, &field.value.span)?;
            ir_fields.push((slot.offset, value));
        }
        let missing = layout
            .iter()
            .filter(|f| !seen.contains(&f.name))
            .map(|f| f.name.as_str())
            .collect::<Vec<_>>();
        if !missing.is_empty() {
            return Err(Diagnostic::new(
                code,
                format!(
                    "missing fields in '{name}' constructor: {}",
                    missing.join(", ")
                ),
                span.clone(),
            ));
        }
        Ok(ir_fields)
    }
    fn one_arg<'a>(
        &self,
        name: &str,
        args: &'a [ast::Expr],
        span: &ast::Span,
    ) -> Result<&'a ast::Expr> {
        if args.len() != 1 {
            Err(Diagnostic::new(
                "TYPE-003",
                format!("'{name}' expects one argument, got {}", args.len()),
                span.clone(),
            ))
        } else {
            Ok(&args[0])
        }
    }
}
