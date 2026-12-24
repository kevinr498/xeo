//! Experimental, deliberately closed Linux AArch64 immutable-value console backend.
//! GNU AArch64 as/ld encode and link real native instructions. The frontend
//! must produce resolved typed IR; an additional target-specific whitelist
//! rejects every unsupported type, expression, effect and runtime profile.
//! No implicit fallback to x86, libc, dynamic linking or a broad sandbox.
use crate::{
    ast::{Bin, Unary},
    diag::{Diagnostic, Result},
    ir::{self, Expr, ExprKind as E, Stmt as S},
    types::{Integer, Primitive, Type},
};
use std::{collections::BTreeSet, fmt::Write};

const ABI_ARGS: usize = 6; // preserve the existing language's scalar limit
const MAX_SLOTS: usize = 4096;
pub const ARENA_CELLS: usize = 128;
pub const ARENA_BYTES: usize = ARENA_CELLS * 9;
pub const HEAP_BASE_BYTES:u64=8;
pub const HEAP_METADATA_MAGIC:[u8;16]=[255,0,88,69,79,45,65,54,52,45,72,69,65,80,254,1];
const AUDIT_ARCH_AARCH64: u32 = 0xc00000b7;
const SYS_WRITE: u32 = 64;
const SYS_EXIT: u32 = 93;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x80000000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff0000;

fn unsupported(message: impl Into<String>) -> Diagnostic {
    Diagnostic::new(
        "TARGET-002",
        format!(
            "linux-aarch64 experimental console subset: {}",
            message.into()
        ),
        0..0,
    )
}
fn require(ok: bool, why: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(unsupported(why)) }
}
fn integer_ok(i: Integer) -> bool {
    matches!(i.bits, 8 | 16 | 32 | 64)
}
fn primitive(p: &Primitive) -> bool {
    match p {
        Primitive::Integer(i) => integer_ok(*i),
        Primitive::Bool | Primitive::String => true,
    }
}
fn scalar(t: &Type) -> bool {
    matches!(t, Type::Primitive(p) if primitive(p))
}
fn copy_value(t: &Type) -> bool {
    match t {
        Type::Primitive(p) | Type::Nominal { repr: p, .. } => primitive(p),
        Type::Struct { words, .. } | Type::Enum { words, .. } => (1..=8).contains(words),
        Type::Array { element, len } => {
            // Mirror the exact reviewed frontend subset, rejecting nested,
            // affine, reference, enum and direct string elements before
            // calling Type::words() on an untrusted/unsupported layout.
            (1..=16).contains(len)
                && match element.as_ref() {
                    Type::Primitive(Primitive::Integer(i))
                    | Type::Nominal {
                        repr: Primitive::Integer(i),
                        ..
                    } => integer_ok(*i),
                    Type::Primitive(Primitive::Bool) => true,
                    Type::Struct { words, .. } => (1..=8).contains(words),
                    _ => false,
                }
                && element.words().checked_mul(*len).is_some_and(|n| n <= 64)
        }
        _ => false,
    }
}

// Logical affine scalar wrapper: still exactly one qword, never a
// resource handle or borrowed pointer. Copyable payload identity is exact.
fn owned_value(t: &Type) -> bool {
    matches!(t, Type::Owned(inner)
        if matches!(inner.as_ref(), Type::Primitive(p) | Type::Nominal {repr:p,..} if primitive(p)))
}
fn arena_value(t: &Type) -> bool {
    matches!(t, Type::ArenaBox(inner)
        if matches!(inner.as_ref(), Type::Primitive(p) | Type::Nominal {repr:p,..} if primitive(p)))
}
fn heap_payload(t:&Type)->bool {
    copy_value(t) && !matches!(t,Type::Enum{..}) && (1..=64).contains(&t.words())
}
fn heap_box_value(t:&Type)->bool {
    matches!(t,Type::HeapBox(inner) if heap_payload(inner))
}
fn vec_descriptor(t:&Type)->Option<u8>{
    match t{
        Type::Primitive(Primitive::Bool)|Type::Nominal{repr:Primitive::Bool,..}=>Some(1),
        Type::Primitive(Primitive::Integer(i))|Type::Nominal{repr:Primitive::Integer(i),..}
             if integer_ok(*i)=>Some(i.bits+if i.signed{128}else{0}),
        _=>None,
    }
}
fn heap_vec_value(t:&Type)->bool{
    matches!(t,Type::HeapVec(inner) if vec_descriptor(inner).is_some())
}
fn heap_value(t:&Type)->bool {heap_box_value(t)||heap_vec_value(t)}
fn resource_value(t:&Type)->bool {arena_value(t)||heap_value(t)}
fn owner_value(t: &Type) -> bool {
    owned_value(t) || resource_value(t)
}
fn value(t: &Type) -> bool {
    copy_value(t) || owner_value(t)
}

// References are not values. Only an exact one-word parameter slot can
// hold a compiler-generated call-scoped address; no arrays, owners, other
// references or Unit pointees are admitted in this historical source subset.
fn reference_type(t: &Type) -> bool {
    matches!(t, Type::Reference { pointee, .. }
        if copy_value(pointee) && !matches!(pointee.as_ref(), Type::Array { .. }))
}
fn parameter(t: &Type) -> bool {
    value(t) || reference_type(t)
}

// Every initialized word records its whole-value root and exact type. A
// reference to an interior word cannot masquerade as a different local.
// Availability is separate from stored representation identity: an unavailable
// Owned slot can be reinitialized with exactly its original type, not reused
// as a different object. Ordinary values and pointer parameters stay live.
type Slots = Vec<Option<(usize, Type, bool)>>;
fn slot_range(slot: usize, ty: &Type, limit: usize) -> Result<std::ops::Range<usize>> {
    require(parameter(ty), "unsupported local representation")?;
    let end = slot
        .checked_add(ty.words())
        .ok_or_else(|| unsupported("frame range overflow"))?;
    require(end <= limit, "frame range outside activation")?;
    Ok(slot..end)
}
fn set_slot(slots: &mut Slots, slot: usize, ty: &Type, fresh: bool) -> Result<()> {
    let range = slot_range(slot, ty, slots.len())?;
    let entry = (slot, ty.clone(), true);
    require(
        range.clone().all(|i| {
            slots[i].is_none()
                || (!fresh
                    && slots[i]
                        .as_ref()
                        .is_some_and(|(root, actual, _)| *root == slot && actual == ty))
        }),
        "overlapping or mistyped local storage",
    )?;
    for i in range {
        slots[i] = Some(entry.clone());
    }
    Ok(())
}
fn read_slot(slots: &Slots, slot: usize, ty: &Type) -> Result<()> {
    let mut range = slot_range(slot, ty, slots.len())?;
    require(
        range.all(|i| {
            slots[i]
                .as_ref()
                .is_some_and(|(root, actual, live)| *root == slot && actual == ty && *live)
        }),
        "unavailable or mistyped local",
    )
}
fn read_reference(slots: &Slots, slot: usize, expected: &Type, write: bool) -> Result<()> {
    let ty = slots
        .get(slot)
        .and_then(Option::as_ref)
        .map(|(_, t, _)| t)
        .ok_or_else(|| unsupported("unavailable reference parameter"))?;
    require(
        reference_type(ty),
        "dereference requires a reference parameter",
    )?;
    read_slot(slots, slot, ty)?;
    require(
        matches!(ty, Type::Reference { mutable, pointee }
        if pointee.as_ref() == expected && (!write || *mutable)),
        "reference pointee type or mutability mismatch",
    )
}
fn merge_slots(dst: &mut Slots, other: &Slots) {
    for (a, b) in dst.iter_mut().zip(other) {
        match (a.as_mut(), b.as_ref()) {
            (Some((ar, at, live)), Some((br, bt, other_live))) if ar == br && at == bt => {
                *live &= *other_live;
            }
            _ => *a = None,
        }
    }
}
// The incoming lexical roots remain addressable; branch-local declarations
// cannot become fresh outer roots. Reinitialization on all continuing paths
// may restore a previously moved owner (unlike an availability intersection
// with the prebranch state).
fn retain_outer(slots: &mut Slots, continuing: &Slots) {
    for (before, after) in slots.iter_mut().zip(continuing) {
        if let Some((root, ty, _)) = before {
            *before = after.clone().filter(|(r, t, _)| r == root && t == ty);
        }
    }
}
fn owners_preserved(before: &Slots, after: &Slots) -> bool {
    before
        .iter()
        .zip(after)
        .all(|(b, a)| !b.as_ref().is_some_and(|(_, t, _)| owner_value(t)) || b == a)
}
// Arena cleanup must never interpret another kind of frame slot as a
// handle, even if malformed IR attempts a disjoint-branch type overlap.
fn frame_value(f: &ir::Function, slot: usize, ty: &Type, catches: &BTreeSet<usize>) -> Result<()> {
    let range = slot_range(slot, ty, f.locals)?;
    require(
        !catches.range(range.clone()).next().is_some(),
        "ordinary frame storage overlaps reserved catch/finalizer slot",
    )?;
    for (is_owner,slots) in [(arena_value(ty),&f.arena_slots),(heap_value(ty),&f.heap_slots)] {
        if is_owner{require(slots.binary_search(&slot).is_ok(),"resource owner missing cleanup metadata")?;}
        else {require(!slots.iter().any(|a|range.contains(a)),"nonowner value overlaps resource cleanup slot")?;}
    }
    Ok(())
}
fn declared_resource_slots(f:&ir::Function, is_owner:fn(&Type)->bool)->Vec<usize> {
    fn visit(body:&[S],out:&mut Vec<usize>,is_owner:fn(&Type)->bool){
        for stmt in body {
            match stmt {
                S::Store(slot,e) if is_owner(&e.ty)=>out.push(*slot),
                S::If(_,a,b)=>{visit(a,out,is_owner);visit(b,out,is_owner);}
                S::While(_,b)=>visit(b,out,is_owner),
                S::Match(_,arms)=>{for a in arms{visit(&a.body,out,is_owner);}}
                S::Try(b,catches,finally,_)=>{
                    visit(b,out,is_owner);
                    for c in catches{visit(&c.body,out,is_owner);}
                    if let Some(f)=finally{visit(&f.body,out,is_owner);}
                }
                _=>{}
            }
        }
    }
    let mut slots=Vec::new();let mut arg_slot=0;
    for ty in &f.args {
        if is_owner(ty){slots.push(arg_slot);}
        arg_slot+=ty.words();
    }
    visit(&f.body,&mut slots,is_owner);
    slots.sort_unstable();slots.dedup();slots
}
fn new_arenas_cleaned(before: &Slots, after: &Slots) -> bool {
    before.iter().zip(after).all(|(b, a)| {
        b.is_some()
            || !a
                .as_ref()
                .is_some_and(|(_, ty, live)| *live && resource_value(ty))
    })
}
fn aggregate_range(
    offset: usize,
    ty: &Type,
    words: usize,
    minimum: usize,
) -> Result<std::ops::Range<usize>> {
    require(
        copy_value(ty) && offset >= minimum,
        "invalid aggregate subvalue",
    )?;
    slot_range(offset, ty, words)
}

/// Detect the entire historical exception-mode source, including retained
/// unused functions and handled-only Try bodies. No effect inference.
pub fn uses_exceptions(p: &ir::Program) -> bool {
    fn stmt(s: &S) -> bool {
        match s {
            S::Throw(..) | S::Try(..) => true,
            S::If(_, a, b) => a.iter().any(stmt) || b.iter().any(stmt),
            S::While(_, b) => b.iter().any(stmt),
            S::Match(_, arms) => arms.iter().any(|a| a.body.iter().any(stmt)),
            _ => false,
        }
    }
    p.functions
        .iter()
        .any(|f| !f.throws.is_empty() || f.body.iter().any(stmt))
}
pub fn uses_finally(p: &ir::Program) -> bool {
    fn stmt(s: &S) -> bool {
        match s {
            S::Try(body, catches, finally, _) => finally.is_some()
                || body.iter().any(stmt) || catches.iter().any(|c| c.body.iter().any(stmt)),
            S::If(_, a, b) => a.iter().any(stmt) || b.iter().any(stmt),
            S::While(_, b) => b.iter().any(stmt),
            S::Match(_, arms) => arms.iter().any(|a| a.body.iter().any(stmt)),
            _ => false,
        }
    }
    p.functions.iter().any(|f| f.body.iter().any(stmt))
}
fn has_return(body: &[S]) -> bool {
    body.iter().any(|s| match s {
        S::Return(_) => true,
        S::Try(b, catches, finally, _) => has_return(b)
            || catches.iter().any(|c| has_return(&c.body))
            || finally.as_ref().is_some_and(|f| has_return(&f.body)),
        S::If(_, a, b) => has_return(a) || has_return(b),
        S::While(_, b) => has_return(b),
        S::Match(_, arms) => arms.iter().any(|a| has_return(&a.body)),
        _ => false,
    })
}
fn error_type(p: &ir::Program, tag: usize) -> Result<&Type> {
    tag.checked_sub(1)
        .and_then(|i| p.error_types.get(i))
        .ok_or_else(|| unsupported("invalid nominal error tag"))
}
fn valid_error_table(p: &ir::Program) -> Result<()> {
    let mut prev: Option<&str> = None;
    for t in &p.error_types {
        let Type::Nominal { name, repr } = t else {
            return Err(unsupported("non-nominal error type table entry"));
        };
        require(
            !name.is_empty() && primitive(repr) && prev.is_none_or(|n| n < name.as_str()),
            "invalid or duplicate nominal error identity",
        )?;
        prev = Some(name);
    }
    Ok(())
}
// Independently repeat the frontend's no-affine-temporary/throwing-call
// combination rule on every complete typed statement expression.
fn exception_value(p: &ir::Program, e: &Expr, effects: &mut BTreeSet<usize>) -> Result<()> {
    let mut local = BTreeSet::new();
    exception_effect_expr(p, e, &mut local)?;
    let (affine, _) = ir::expression_flags(e, &BTreeSet::new());
    require(!affine || local.is_empty(), "resource activity and recoverable throwing call in one expression")?;
    effects.extend(local);
    Ok(())
}
fn exception_effect_expr(p: &ir::Program, e: &Expr, effects: &mut BTreeSet<usize>) -> Result<()> {
    require(
        copy_value(&e.ty) || resource_value(&e.ty) || e.ty == Type::Unit || (reference_type(&e.ty) && matches!(e.kind,E::Borrow{..})),
        "exception-enabled expressions require copy value or local approved resource",
    )?;
    match &e.kind {
        E::Call(id, args) => {
            let callee = p
                .functions
                .get(*id)
                .ok_or_else(|| unsupported("invalid effect call ID"))?;
            for arg in args {
                exception_effect_expr(p, arg, effects)?;
            }
            effects.extend(callee.throws.iter().copied());
        }
        E::Construct(fields) | E::EnumConstruct { fields, .. } => {
            for (_, v) in fields {
                exception_effect_expr(p, v, effects)?;
            }
        }
        E::ArenaAllocate(v) | E::ArenaExtract(v) | E::ArenaDrop(v)
        | E::HeapAllocate(v) | E::HeapUnbox(v)
        | E::Field(v, _)
        | E::ArrayLength(v)
        | E::Print(v)
        | E::NominalWrap(v)
        | E::NominalUnwrap(v)
        | E::Convert { value: v, .. }
        | E::Unary(_, v) => exception_effect_expr(p, v, effects)?,
        E::Index { base, index } | E::Binary(_, base, index) => {
            exception_effect_expr(p, base, effects)?;
            exception_effect_expr(p, index, effects)?;
        }
        E::MoveLocal(_) if resource_value(&e.ty) => {}
        E::Int(_) | E::Bool(_) | E::String(_) | E::Local(_) | E::Borrow{..} | E::Deref(_) => {}
        _ => {
            return Err(unsupported(
                "owner, reference, arena or heap expression in exception-enabled source",
            ));
        }
    }
    Ok(())
}
fn exception_effects(p: &ir::Program, body: &[S]) -> Result<BTreeSet<usize>> {
    let mut effects = BTreeSet::new();
    for s in body {
        match s {
            S::Store(_, e) | S::StoreRef(_,e) => exception_value(p, e, &mut effects)?,
            S::Expr(e) => {
                require(e.ty == Type::Unit, "cannot discard a non-Unit expression")?;
                exception_value(p, e, &mut effects)?;
            }
            S::DropArenaSlots(_) => {}
            S::Return(Some(e)) => exception_value(p, e, &mut effects)?,
            S::Return(None) => {}
            S::Throw(tag, e) => {
                exception_value(p, e, &mut effects)?;
                require(
                    &e.ty == error_type(p, *tag)?,
                    "throw payload does not match nominal error tag",
                )?;
                effects.insert(*tag);
            }
            S::If(c, a, b) => {
                exception_value(p, c, &mut effects)?;
                effects.extend(exception_effects(p, a)?);
                effects.extend(exception_effects(p, b)?);
            }
            S::While(c, b) => {
                exception_value(p, c, &mut effects)?;
                effects.extend(exception_effects(p, b)?);
            }
            S::Match(e, arms) => {
                exception_value(p, e, &mut effects)?;
                for arm in arms {
                    effects.extend(exception_effects(p, &arm.body)?);
                }
            }
            S::Try(body, catches, finally, _) => {
                require(
                    catches.len() <= 16 && (finally.is_some() || !catches.is_empty()),
                    "invalid catch count or absent finalizer",
                )?;
                let mut protected = exception_effects(p, body)?;
                for catch in catches {
                    error_type(p, catch.tag)?;
                    require(
                        protected.remove(&catch.tag),
                        "duplicate or impossible catch tag",
                    )?;
                    // Handler errors escape to the outer context, never to
                    // another catch in this same try.
                    effects.extend(exception_effects(p, &catch.body)?);
                }
                effects.extend(protected);
                if let Some(finalizer) = finally {
                    require(!has_return(&finalizer.body)
                        && exception_effects(p, &finalizer.body)?.is_empty(),
                        "finally cannot return or let a recoverable error escape")?;
                }
            }
        }
    }
    Ok(effects)
}
fn resource_activity(body: &[S], roots: &mut BTreeSet<usize>) {
    fn expr(e: &Expr, roots: &mut BTreeSet<usize>) {
        match &e.kind {
            E::MoveLocal(slot) if resource_value(&e.ty) => { roots.insert(*slot); }
            E::Call(_, args) => { for a in args { expr(a, roots); } }
            E::Construct(fields) | E::EnumConstruct { fields, .. } => {
                for (_, v) in fields { expr(v, roots); }
            }
            E::ArenaAllocate(v) | E::ArenaExtract(v) | E::ArenaDrop(v)
            | E::HeapAllocate(v) | E::HeapUnbox(v)
            | E::Field(v, _) | E::ArrayLength(v) | E::Print(v)
            | E::NominalWrap(v) | E::NominalUnwrap(v)
            | E::Convert {value:v,..} | E::Unary(_,v) => expr(v,roots),
            E::Index {base,index} | E::Binary(_,base,index) => {
                expr(base,roots); expr(index,roots);
            }
            _ => {}
        }
    }
    for s in body {
        match s {
            S::Store(slot,e) => {
                if resource_value(&e.ty) { roots.insert(*slot); }
                expr(e,roots);
            }
            S::DropArenaSlots(slots) => roots.extend(slots),
            S::Expr(e) | S::Throw(_,e) | S::Return(Some(e)) => expr(e,roots),
            S::Try(b,catches,finally,_) => {
                resource_activity(b,roots);
                for c in catches { resource_activity(&c.body,roots); }
                if let Some(f)=finally { resource_activity(&f.body,roots); }
            }
            S::If(c,a,b) => {expr(c,roots);resource_activity(a,roots);resource_activity(b,roots);}
            S::While(c,b) => {expr(c,roots);resource_activity(b,roots);}
            S::Match(e,arms) => {
                expr(e,roots);
                for arm in arms {resource_activity(&arm.body,roots);}
            }
            _=>{}
        }
    }
}
fn catch_slots(f: &ir::Function) -> Result<BTreeSet<usize>> {
    fn walk(body: &[S], limit: usize, slots: &mut BTreeSet<usize>) -> Result<()> {
        for stmt in body {
            match stmt {
                S::Try(body, catches, finally, range) => {
                    require(
                        range.start <= range.end && range.end <= limit,
                        "invalid protected frame range",
                    )?;
                    walk(body, limit, slots)?;
                    for catch in catches {
                        if let Some(slot) = catch.binding {
                            require(
                                range.contains(&slot) && slots.insert(slot),
                                "catch binding overlaps or escapes protected frame",
                            )?;
                        }
                        walk(&catch.body, limit, slots)?;
                    }
                    if let Some(f) = finally {
                        require(range.end.checked_add(3).is_some_and(|end| end <= limit)
                            && f.kind_slot == range.end
                            && f.payload_slot == range.end + 1
                            && f.tag_slot == range.end + 2,
                            "invalid finalizer pending slots")?;
                        for slot in [f.kind_slot, f.payload_slot, f.tag_slot] {
                            require(slots.insert(slot), "overlapping pending/catch slot")?;
                        }
                        walk(&f.body, limit, slots)?;
                    }
                }
                S::If(_, a, b) => {
                    walk(a, limit, slots)?;
                    walk(b, limit, slots)?;
                }
                S::While(_, b) => walk(b, limit, slots)?,
                S::Match(_, arms) => {
                    for arm in arms {
                        walk(&arm.body, limit, slots)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
    let mut slots = BTreeSet::new();
    walk(&f.body, f.locals, &mut slots)?;
    Ok(slots)
}
/// Recover the only permitted local pointer definitions directly from typed
/// stores. No user-provided loan metadata is accepted. The frontend proves
/// source mutability; target admission replays its bounded alias/liveness model.
fn local_loans(f:&ir::Function)->Result<Vec<crate::loans::Loan>> {
    fn walk(body:&[S],out:&mut Vec<crate::loans::Loan>)->Result<()> {
        for s in body {
            match s {
                S::Store(slot,e) if matches!(e.ty,Type::Reference{..})=>{
                    let E::Borrow{slot:root,mutable}=e.kind else{return Err(unsupported("local reference must bind an exact whole-root borrow"));};
                    require(reference_type(&e.ty)&&matches!(&e.ty,Type::Reference{mutable:m,..} if *m==mutable),"invalid local loan reference type")?;
                    require(out.len()<crate::loans::MAX_LOANS && out.iter().all(|l|l.slot!=*slot),"duplicate or excessive local loan definition")?;
                    out.push(crate::loans::Loan{slot:*slot,root,mutable,name:format!("slot{slot}"),root_name:format!("slot{root}"),span:0..0});
                }
                S::If(_,a,b)=>{walk(a,out)?;walk(b,out)?;}
                S::While(_,b)=>walk(b,out)?,
                S::Match(_,arms)=>{for a in arms{walk(&a.body,out)?;}}
                S::Try(b,cs,fin,_)=>{walk(b,out)?;for c in cs{walk(&c.body,out)?;}if let Some(f)=fin{walk(&f.body,out)?;}}
                _=>{}
            }
        }
        Ok(())
    }
    let mut out=Vec::new();
    walk(&f.body,&mut out)?;
    Ok(out)
}
pub fn uses_local_loans(p:&ir::Program)->bool {
    fn walk(body:&[S])->bool {body.iter().any(|s|match s {
        S::Store(_,e)=>matches!(e.ty,Type::Reference{..}),
        S::If(_,a,b)=>walk(a)||walk(b),S::While(_,b)=>walk(b),
        S::Match(_,arms)=>arms.iter().any(|a|walk(&a.body)),
        S::Try(b,cs,f,_)=>walk(b)||cs.iter().any(|c|walk(&c.body))||f.as_ref().is_some_and(|f|walk(&f.body)),
        _=>false
    })}
    p.functions.iter().any(|f|walk(&f.body))
}
fn no_affine_in_loan_profile(body:&[S])->bool {
    fn expr(e:&Expr)->bool{!ir::expression_flags(e,&BTreeSet::new()).0}
    body.iter().all(|s|match s{
        S::Store(_,e)|S::StoreRef(_,e)|S::Expr(e)|S::Throw(_,e)=>expr(e),
        S::Return(e)=>e.as_ref().is_none_or(expr),
        S::If(e,a,b)=>expr(e)&&no_affine_in_loan_profile(a)&&no_affine_in_loan_profile(b),
        S::While(e,b)=>expr(e)&&no_affine_in_loan_profile(b),
        S::Match(e,arms)=>expr(e)&&arms.iter().all(|a|no_affine_in_loan_profile(&a.body)),
        S::Try(b,cs,f,_)=>no_affine_in_loan_profile(b)&&cs.iter().all(|c|no_affine_in_loan_profile(&c.body))&&f.as_ref().is_none_or(|f|no_affine_in_loan_profile(&f.body)),
        S::DropArenaSlots(_)=>false,
    })
}
/// The trusted frontend establishes declaration-specific layout/type identity.
/// This target also checks every emitted memory range, exact local/call type,
/// tag range, nonoverlapping fields and complete struct construction, scratch
/// plan, and definite local availability before native lowering. Uncalled
/// functions are not exempt. No unsupported type or effect is admitted.
pub fn validate(p: &ir::Program) -> Result<()> {
    if p.gc_pages.is_some(){crate::aarch64_gc::validate(p)?;}
    else{require(p.gc_layout.is_none()&&p.functions.iter().all(|f|!f.name.starts_with("$gc_")),"sealed managed intrinsic without active budget")?;}
    if p.listener.is_some() {return crate::aarch64_listener::validate(p);}
    let heap=p.heap_pages.is_some();
    let access=p.functions.iter().any(|f|heap_access_stmts(&f.body));
    let vectors=p.functions.iter().any(|f|heap_vec_stmts(&f.body,false));
    let vector_alloc=p.functions.iter().any(|f|heap_vec_stmts(&f.body,true));
    require(p.heap_vec==vectors && (!vectors||vector_alloc),"exact vector metadata requires actual checked vector allocation")?;
    require(p.heap_access==access,"exact heap access metadata must match actual checked operations")?;
    let transfer=p.functions.iter().any(|f| f.args.iter().any(|t|matches!(t,Type::HeapBox(_)))||matches!(&f.result,Type::HeapBox(_)));
    require(p.heap_transfer==transfer,"exact heap function transfer metadata must match owning signatures")?;
    let box_alloc=uses_heap(p);
    require(!(access||transfer)||box_alloc,"heap box access/transfer requires actual checked box allocation")?;
    require(p.heap_pages.is_none_or(|n|(1..=16).contains(&n)) && heap==(box_alloc||vector_alloc),
        "exact bounded heap grant must match actual heap allocation")?;
    require(
        p.listener.is_none(),
        "network and web profiles are unsupported",
    )?;
    let finite=!p.proofs.is_empty();
    let loan_mode=uses_local_loans(p);
    if loan_mode {require(!heap && !finite && !uses_arena(p),"local loans cannot mix with heap, arena or proof profiles")?;}
    let exception = uses_exceptions(p);
    if transfer || access || vectors {
        require(heap && !exception && !loan_mode && !finite && p.gc_pages.is_none() && !uses_arena(p),
            "heap function transfer/access/vector requires isolated ordinary bounded heap")?;
    }
    if heap {
        require(!finite && !uses_arena(p),"owned heap cannot mix with finite proofs or arena")?;
    }
    if finite {
        require(!exception && !uses_arena(p),"finite verification requires copy-only ordinary console")?;
        require(p.proofs.len()<=crate::verifier::MAX_OBLIGATIONS && p.proofs.iter().all(|proof|proof.affine.is_none()),"only bounded exhaustive finite proofs are admitted; affine proofs unsupported")?;
    }
    valid_error_table(p)?;
    let main = p
        .functions
        .get(p.main)
        .ok_or_else(|| unsupported("invalid entry ID"))?;
    require(
        main.args.is_empty() && main.result == Type::Unit && main.throws.is_empty(),
        "entry must take no arguments and return Unit",
    )?;
    for f in &p.functions {
        require(!f.args.iter().any(|t|matches!(t,Type::HeapVec(_))) && !matches!(&f.result,Type::HeapVec(_)),"HeapVec is local-only; no function parameters or results")?;
        if heap_access_stmts(&f.body)||heap_vec_stmts(&f.body,false) {
            require(!f.name.contains("::<"),"heap access/vector requires concrete nongeneric function")?;
        }
        if loan_mode {require(f.args.iter().all(|t|copy_value(t)||reference_type(t)) && (f.result==Type::Unit||copy_value(&f.result)) && no_affine_in_loan_profile(&f.body),"local loans require copy-safe values, no affine owners")?;}
        require(
            f.throws.len() <= 16
                && f.throws.iter().copied().collect::<BTreeSet<_>>().len() == f.throws.len(),
            "invalid declared error set",
        )?;
        for tag in &f.throws {
            error_type(p, *tag)?;
        }
        if exception {
            require(
                f.args.iter().all(copy_value)
                    && (f.result == Type::Unit || copy_value(&f.result)),
                "exception-enabled signatures must be copy-only",
            )?;
            require(
                f.throws.is_empty() || !f.result.aggregate(),
                "throwing aggregate result is unsupported",
            )?;
        }
        if finite {
            require(f.args.iter().all(copy_value) && (f.result==Type::Unit || copy_value(&f.result)),
                "finite verification profile forbids owner and reference signatures")?;
        }
        require(f.requires.is_none() || finite,"native precondition requires finite proof metadata")?;
        if heap {
            let admitted=|t:&Type|copy_value(t)||(transfer&&heap_box_value(t));
            require(f.args.iter().all(admitted) && (f.result==Type::Unit||admitted(&f.result)),
                "owned heap profile requires copy values or concrete by-value HeapBox transfer, no references or other owners")?;
            if f.args.iter().any(Type::heap)||f.result.heap(){
                require(!f.name.contains("::<"),"heap function transfer requires concrete nongeneric signature")?;
            }
        }else{require(f.heap_slots.is_empty() && !f.args.iter().any(heap_value) && !heap_value(&f.result),"heap owner without actual approved allocation")?;}
        require(
            f.args.len() <= ABI_ARGS && f.args.iter().all(parameter),
            "only up to six supported value or reference arguments are admitted",
        )?;
        require(
            f.result == Type::Unit || value(&f.result),
            "unsupported result representation",
        )?;
        // Retain existing frontend aggregate-result arity restriction.
        require(
            !f.result.aggregate() || f.args.len() < ABI_ARGS,
            "aggregate result has too many arguments",
        )?;
        let arg_words = f.args.iter().map(Type::words).sum::<usize>();
        require(
            f.locals >= arg_words
                && f.locals
                    .checked_add(f.scratch)
                    .and_then(|n| n.checked_add(usize::from(f.result.aggregate())))
                    .is_some_and(|n| n <= MAX_SLOTS),
            "invalid or excessive activation frame size",
        )?;
        require(
            f.arena_slots.iter().all(|slot| *slot < f.locals)
                && f.arena_slots == declared_resource_slots(f,arena_value),
            "invalid arena cleanup slot metadata",
        )?;
        require(f.heap_slots.iter().all(|slot|*slot<f.locals) && f.heap_slots==declared_resource_slots(f,heap_value),
            "invalid heap cleanup slot metadata")?;
    }
    for f in &p.functions {
        if exception {
            let effects = exception_effects(p, &f.body)?;
            require(
                effects.iter().all(|tag| f.throws.contains(tag)),
                "undeclared recoverable effects",
            )?;
        }
        let catches = catch_slots(f)?;
        let loans=local_loans(f)?;
        let loan_slots=loans.iter().map(|l|l.slot).collect::<BTreeSet<_>>();
        let arg_words=f.args.iter().map(Type::words).sum::<usize>();
        for l in &loans {
            require(l.slot>=arg_words && l.slot<f.locals && l.root<l.slot && !catches.contains(&l.slot),"local loan slot overlaps reserved storage or cannot reference a prior root")?;
        }
        crate::loans::check(&f.body,&loans,0..0).map_err(|_|unsupported("bounded local loan liveness replay rejected IR"))?;
        let mut reserved=catches.clone();
        reserved.extend(&loan_slots);
        let mut slots = vec![None; f.locals];
        let mut next = 0;
        for ty in &f.args {
            frame_value(f, next, ty, &reserved)?;
            set_slot(&mut slots, next, ty, true)?;
            next += ty.words();
        }
        let terminal = validate_stmts(p, f, &mut slots, &f.body, &catches,&reserved)?;
        require(
            f.result == Type::Unit || terminal,
            "missing guaranteed return",
        )?;
        require(
            ir::scratch_words(&f.body) == f.scratch,
            "invalid aggregate scratch plan",
        )?;
    }
    if finite {
        let mut budget=crate::verifier::Budget::default();
        let mut names=BTreeSet::new();
        for proof in &p.proofs {
            require(names.insert(&proof.function),"duplicate proof identity")?;
            let mut matches=p.functions.iter().filter(|f|f.name==proof.function);
            let f=matches.next().ok_or_else(||unsupported("proof has no matching function"))?;
            require(matches.next().is_none() && f.name!="main","ambiguous or entry proof identity")?;
            let [S::Return(Some(body))]=f.body.as_slice() else{return Err(unsupported("verified function requires a direct return"))};
            let mut slots=vec![None;f.args.len()+1];
            for (i,t) in f.args.iter().enumerate(){
                require(matches!(t,Type::Primitive(Primitive::Bool | Primitive::Integer(Integer{bits:8,..}))),"unsupported finite parameter")?;
                set_slot(&mut slots,i,t,true)?;
            }
            require(matches!(f.result,Type::Primitive(Primitive::Bool | Primitive::Integer(Integer{bits:8,..}))),"unsupported finite result")?;
            if let Some(pre)=&f.requires {
                require(pre.ty==Type::BOOL,"invalid finite precondition result")?;
                validate_expr(p,&mut slots,pre)?;
            }
            validate_expr(p,&mut slots,body)?;
            set_slot(&mut slots,f.args.len(),&f.result,true)?;
            let post=proof.finite_postcondition.as_ref().ok_or_else(||unsupported("missing retained finite postcondition"))?;
            require(post.ty==Type::BOOL,"invalid finite postcondition result")?;
            validate_expr(p,&mut slots,post)?;
            crate::verifier::recheck_finite(f,proof,&mut budget)?;
        }
        for f in &p.functions{
            require(f.requires.is_none()||names.contains(&f.name),"unguarded or unmatched finite proof metadata")?;
        }
    }
    Ok(())
}

fn validate_fields(
    p: &ir::Program,
    slots: &mut Slots,
    ty: &Type,
    tag: Option<usize>,
    fields: &[(usize, Expr)],
) -> Result<()> {
    if let Type::Array { element, len } = ty {
        require(
            tag.is_none() && value(ty) && fields.len() == *len,
            "invalid fixed array initializer",
        )?;
        for (i, (offset, field)) in fields.iter().enumerate() {
            require(
                *offset == i * element.words() && &field.ty == element.as_ref(),
                "invalid fixed array element offset or type",
            )?;
            validate_expr(p, slots, field)?;
        }
        return Ok(());
    }
    require(
        match (tag, ty) {
            (None, Type::Struct { .. }) => true,
            (Some(t), Type::Enum { .. }) => t < 64,
            _ => false,
        },
        "invalid aggregate construction or enum tag",
    )?;
    let mut filled = vec![false; ty.words()];
    let minimum = usize::from(tag.is_some());
    if minimum != 0 {
        filled[0] = true;
    }
    for (offset, field) in fields {
        validate_expr(p, slots, field)?;
        require(
            !matches!(field.ty, Type::Array { .. }),
            "arrays cannot be aggregate fields or variant payloads",
        )?;
        let range = aggregate_range(*offset, &field.ty, ty.words(), minimum)?;
        require(
            range.clone().all(|i| !filled[i]),
            "overlapping aggregate fields",
        )?;
        for i in range {
            filled[i] = true;
        }
    }
    // Enum padding is initialized to zero at construction; a struct is fully
    // covered by explicit fields, with no unread initialized-by-assumption gap.
    require(
        tag.is_some() || filled.iter().all(|v| *v),
        "incomplete struct construction",
    )
}

fn validate_vec_op(p:&ir::Program,slots:&mut Slots,e:&Expr,statement:bool)->Result<()>{
    use ir::VecOp as V;
    let E::HeapVecOp{slot,descriptor,op,operands}=&e.kind else{return Err(unsupported("invalid vector operation"))};
    require(p.heap_vec&&p.heap_pages.is_some(),"vector operation without approved allocation")?;
    let Some((root,owner,true))=slots.get(*slot).and_then(Option::as_ref) else{return Err(unsupported("vector operation requires available whole owner"))};
    require(*root==*slot,"vector operation requires whole owner root")?;
    let Type::HeapVec(element)=owner.clone() else{return Err(unsupported("vector operation requires exact HeapVec owner"))};
    require(vec_descriptor(&element)==Some(*descriptor),"vector representation descriptor mismatch")?;
    let owner=Type::HeapVec(element.clone());
    let index=Type::Primitive(Primitive::Integer(crate::types::Integer{signed:false,bits:64}));
    let (arity,result)=match op{
        V::Len|V::Capacity=>(0,index.clone()),
        V::At=>(1,element.as_ref().clone()),
        V::Pop=>(0,element.as_ref().clone()),
        V::Push=>(1,Type::Unit),
        V::Set=>(2,Type::Unit),
    };
    require(operands.len()==arity && e.ty==result && (statement==(result==Type::Unit)),
        "vector operation arity/result or standalone Unit mutation mismatch")?;
    read_slot(slots,*slot,&owner)?;
    for (i,v) in operands.iter().enumerate(){
        let expected=if i==0&&matches!(op,V::At|V::Set){&index}else{element.as_ref()};
        require(&v.ty==expected,"vector operand exact type mismatch")?;
        validate_expr(p,slots,v)?;
        read_slot(slots,*slot,&owner)?;
    }
    Ok(())
}

fn validate_expr(p: &ir::Program, slots: &mut Slots, e: &Expr) -> Result<()> {
    require(
        value(&e.ty) || e.ty == Type::Unit,
        "unsupported expression representation",
    )?;
    if !p.proofs.is_empty(){require(copy_value(&e.ty)||e.ty==Type::Unit,"finite verification profile forbids owner and reference expressions")?;}
    if p.heap_pages.is_some(){require(copy_value(&e.ty)||heap_value(&e.ty)||e.ty==Type::Unit,"heap profile forbids other owner and reference expressions")?;}
    else{require(!heap_value(&e.ty),"heap expression without exact approved allocation")?;}
    match &e.kind {
        E::Int(n) => {
            let i =
                e.ty.integer()
                    .ok_or_else(|| unsupported("non-integer literal"))?;
            require(
                i.contains(if i.signed {
                    *n as i64 as i128
                } else {
                    *n as i128
                }),
                "noncanonical integer literal",
            )
        }
        E::Bool(_) => require(e.ty == Type::BOOL, "invalid Bool literal"),
        E::String(_) => require(e.ty == Type::STRING, "invalid String literal"),
        E::Local(slot) => {
            require(copy_value(&e.ty), "affine local must be moved, not copied")?;
            read_slot(slots, *slot, &e.ty)
        }
        E::MoveLocal(slot) => {
            require(owner_value(&e.ty), "only scalar affine values can move")?;
            read_slot(slots, *slot, &e.ty)?;
            slots[*slot].as_mut().expect("validated live owner").2 = false;
            Ok(())
        }
        E::Call(id, args) => {
            let f = p
                .functions
                .get(*id)
                .ok_or_else(|| unsupported("invalid function ID"))?;
            require(
                args.len() == f.args.len() && e.ty == f.result,
                "invalid call ABI",
            )?;
            for (arg, ty) in args.iter().zip(&f.args) {
                require(&arg.ty == ty, "invalid argument type")?;
                if let Type::Reference { mutable, pointee } = ty {
                    // Borrow is admitted only here, never as a first-class
                    // expression. The frontend also checks var mutability
                    // (not retained in resolved local-slot IR).
                    let E::Borrow {
                        slot,
                        mutable: actual,
                    } = arg.kind
                    else {
                        return Err(unsupported(
                            "reference requires direct whole-local borrow argument",
                        ));
                    };
                    require(
                        actual == *mutable && reference_type(ty),
                        "invalid borrow mutability or pointee",
                    )?;
                    read_slot(slots, slot, pointee)?;
                } else {
                    validate_expr(p, slots, arg)?;
                }
            }
            // Repeat whole-call loan checks at target admission. References
            // are never forwarded: a dereferenced parameter points into an
            // older activation and cannot alias a current activation root.
            for (i, arg) in args.iter().enumerate() {
                if let E::Borrow { slot, mutable } = arg.kind {
                    for (j, sibling) in args.iter().enumerate() {
                        if i != j {
                            require(
                                !ir::conflicts_with_loan(sibling, slot, mutable),
                                "overlapping whole-call reference loan",
                            )?;
                        }
                    }
                }
            }
            Ok(())
        }
        E::HeapAllocate(v)=>{
            validate_expr(p,slots,v)?;
            require(p.heap_pages.is_some() && heap_payload(&v.ty) && matches!(&e.ty,Type::HeapBox(inner) if inner.as_ref()==&v.ty),"invalid exact heap allocation payload")
        }
        E::HeapUnbox(v)=>{
            validate_expr(p,slots,v)?;
            require(p.heap_pages.is_some() && heap_payload(&e.ty) && matches!(&v.ty,Type::HeapBox(inner) if inner.as_ref()==&e.ty),"invalid exact heap consume payload")
        }
        E::HeapPeek(slot)=>{
            require(p.heap_access && p.heap_pages.is_some() && heap_payload(&e.ty),"invalid exact heap peek payload")?;
            read_slot(slots,*slot,&Type::HeapBox(Box::new(e.ty.clone())))
        }
        E::HeapVecAllocate{capacity,descriptor}=>{
            require(p.heap_vec && p.heap_pages.is_some() && (1..=61).contains(capacity)
                && matches!(&e.ty,Type::HeapVec(inner) if vec_descriptor(inner)==Some(*descriptor)),
                "invalid exact vector capacity or descriptor")
        }
        E::HeapVecOp{..}=>validate_vec_op(p,slots,e,false),
        E::HeapReplace{..}=>Err(unsupported("heap.replace must be a standalone Unit statement")),
        E::ArenaAllocate(v) => {
            validate_expr(p, slots, v)?;
            require(
                arena_value(&e.ty)
                    && matches!(&e.ty, Type::ArenaBox(inner) if inner.as_ref()==&v.ty),
                "invalid exact arena allocation payload",
            )
        }
        E::ArenaExtract(v) | E::ArenaDrop(v) => {
            validate_expr(p, slots, v)?;
            require(
                arena_value(&v.ty)
                    && match &e.kind {
                        E::ArenaExtract(_) => {
                            matches!(&v.ty,Type::ArenaBox(inner) if inner.as_ref()==&e.ty)
                        }
                        E::ArenaDrop(_) => e.ty == Type::Unit,
                        _ => false,
                    },
                "invalid arena consume operation",
            )
        }
        E::Deref(slot) => read_reference(slots, *slot, &e.ty, false),
        E::Construct(fields) => validate_fields(p, slots, &e.ty, None, fields),
        E::EnumConstruct { tag, fields } => validate_fields(p, slots, &e.ty, Some(*tag), fields),
        E::Field(base, offset) => {
            validate_expr(p, slots, base)?;
            require(
                matches!(base.ty, Type::Struct { .. }),
                "field base must be a struct",
            )?;
            require(
                !matches!(e.ty, Type::Array { .. }),
                "array fields are unsupported",
            )?;
            aggregate_range(*offset, &e.ty, base.ty.words(), 0)?;
            Ok(())
        }
        E::Index { base, index } => {
            validate_expr(p, slots, base)?;
            validate_expr(p, slots, index)?;
            require(
                matches!(&base.ty, Type::Array { element, .. } if element.as_ref() == &e.ty),
                "invalid array index element type",
            )?;
            require(
                index.ty
                    == Type::Primitive(Primitive::Integer(Integer {
                        signed: false,
                        bits: 64,
                    })),
                "array index must be UInt64",
            )
        }
        E::ArrayLength(base) => {
            validate_expr(p, slots, base)?;
            require(
                matches!(base.ty, Type::Array { .. })
                    && e.ty
                        == Type::Primitive(Primitive::Integer(Integer {
                            signed: false,
                            bits: 64,
                        })),
                "invalid array length operand or result",
            )
        }
        E::NominalWrap(v) | E::NominalUnwrap(v) => {
            validate_expr(p, slots, v)?;
            let (nominal, repr) = if matches!(&e.kind, E::NominalWrap(_)) {
                (&e.ty, &v.ty)
            } else {
                (&v.ty, &e.ty)
            };
            require(
                matches!(nominal, Type::Nominal { repr: p, .. } if *repr == Type::Primitive(*p))
                    || (owned_value(nominal)
                        && matches!(nominal,Type::Owned(inner) if inner.as_ref() == repr)),
                "invalid nominal or Owned representation conversion",
            )
        }
        E::Print(arg) => {
            validate_expr(p, slots, arg)?;
            require(
                p.stdout && scalar(&arg.ty) && e.ty == Type::Unit,
                "stdout not authorized or invalid print",
            )
        }
        E::Convert { from, to, value } => {
            validate_expr(p, slots, value)?;
            require(
                integer_ok(*from)
                    && integer_ok(*to)
                    && value.ty.integer() == Some(*from)
                    && e.ty.integer() == Some(*to),
                "invalid checked integer conversion",
            )
        }
        E::Unary(op, arg) => {
            validate_expr(p, slots, arg)?;
            match op {
                Unary::Neg => require(
                    arg.ty.integer().is_some_and(|i| i.signed) && e.ty == arg.ty,
                    "invalid signed negation",
                ),
                Unary::Not => require(
                    arg.ty == Type::BOOL && e.ty == Type::BOOL,
                    "invalid Bool negation",
                ),
            }
        }
        E::Binary(op, a, b) => {
            validate_expr(p, slots, a)?;
            if matches!(op, Bin::And | Bin::Or) {
                let mut rhs = slots.clone();
                validate_expr(p, &mut rhs, b)?;
                merge_slots(slots, &rhs);
            } else {
                validate_expr(p, slots, b)?;
            }
            require(a.ty == b.ty, "invalid binary operand types")?;
            match op {
                Bin::Add | Bin::Sub | Bin::Mul | Bin::Div | Bin::Rem => require(
                    a.ty.integer().is_some() && e.ty == a.ty,
                    "invalid integer arithmetic",
                ),
                Bin::Eq | Bin::Ne => {
                    require(a.ty.comparable() && e.ty == Type::BOOL, "invalid equality")
                }
                Bin::Lt | Bin::Le | Bin::Gt | Bin::Ge => require(
                    a.ty.integer().is_some() && e.ty == Type::BOOL,
                    "invalid integer comparison",
                ),
                Bin::And | Bin::Or => require(
                    a.ty == Type::BOOL && e.ty == Type::BOOL,
                    "invalid short-circuit Bool operation",
                ),
            }
        }
        _ => Err(unsupported(
            "unsupported expression (escaping reference, arena, heap or other expression)",
        )),
    }
}

fn validate_stmts(
    p: &ir::Program,
    f: &ir::Function,
    slots: &mut Slots,
    body: &[ir::Stmt],
    catch_bindings: &BTreeSet<usize>,
    reserved: &BTreeSet<usize>,
) -> Result<bool> {
    let mut terminal = false;
    let heap_scope=p.heap_pages.map(|_|slots.iter().map(Option::is_some).collect::<Vec<_>>());
    for (index,stmt) in body.iter().enumerate() {
        require(
            !terminal,
            "unreachable IR statement after guaranteed return",
        )?;
        match stmt {
            S::Store(slot, e) => {
                if let Type::Reference{mutable,pointee}=&e.ty {
                    let E::Borrow{slot:root,mutable:actual}=e.kind else{return Err(unsupported("local loan must directly borrow a prior root"));};
                    require(actual==*mutable && reference_type(&e.ty) && root<*slot && reserved.contains(slot) && !catch_bindings.contains(slot),"invalid local loan slot, root or mutability")?;
                    read_slot(slots,root,pointee)?;
                    frame_value(f,*slot,&e.ty,catch_bindings)?;
                    set_slot(slots,*slot,&e.ty,true)?;
                } else {
                    validate_expr(p, slots, e)?;
                    require(value(&e.ty), "only by-value local storage is supported")?;
                    frame_value(f, *slot, &e.ty, reserved)?;
                    if p.heap_transfer && heap_value(&e.ty) {
                        let mut arg_slot=0;
                        for arg in &f.args {
                            require(arg_slot!=*slot || !heap_value(arg),"owning parameter bindings are immutable")?;
                            arg_slot+=arg.words();
                        }
                    }
                    set_slot(slots, *slot, &e.ty, false)?;
                }
            }
            S::DropArenaSlots(drops) => {
                if let Some(incoming)=&heap_scope{
                    let expected=slots.iter().enumerate().rev().filter_map(|(i,entry)|{
                        (!incoming[i]&&entry.as_ref().is_some_and(|(root,ty,_)|*root==i&&heap_value(ty))).then_some(i)
                    }).collect::<Vec<_>>();
                    require(index+1==body.len() && *drops==expected,"heap cleanup must be exact final lexical resource roots, excluding enclosing owners")?;
                }
                require(
                    !drops.is_empty() && drops.windows(2).all(|w| w[0] > w[1]),
                    "invalid arena scope cleanup order",
                )?;
                for slot in drops {
                    require(
                        f.arena_slots.binary_search(slot).is_ok() || f.heap_slots.binary_search(slot).is_ok(),
                        "unregistered resource cleanup slot",
                    )?;
                    let entry = slots
                        .get_mut(*slot)
                        .and_then(Option::as_mut)
                        .ok_or_else(|| {
                            unsupported("arena cleanup requires initialized root slot")
                        })?;
                    require(
                        entry.0 == *slot && resource_value(&entry.1),
                        "resource cleanup of nonowner",
                    )?;
                    // A moved value has a runtime zero sentinel. A maybe-moved
                    // value may still need runtime release on the live path.
                    entry.2 = false;
                }
            }
            S::StoreRef(slot, e) => {
                validate_expr(p, slots, e)?;
                require(
                    copy_value(&e.ty),
                    "reference store requires by-value pointee",
                )?;
                read_reference(slots, *slot, &e.ty, true)?;
            }
            S::Expr(e) => {
                if let E::HeapReplace{slot,value}=&e.kind {
                    require(p.heap_access && p.heap_pages.is_some() && e.ty==Type::Unit && heap_payload(&value.ty),
                        "heap.replace requires standalone Unit and exact copy-safe payload")?;
                    let owner=Type::HeapBox(Box::new(value.ty.clone()));
                    read_slot(slots,*slot,&owner)?;
                    let mut arg_slot=0;
                    for arg in &f.args {
                        require(arg_slot!=*slot || !heap_value(arg),"owning parameter bindings are immutable")?;
                        arg_slot+=arg.words();
                    }
                    validate_expr(p,slots,value)?;
                    read_slot(slots,*slot,&owner)?;
                } else if matches!(&e.kind,E::HeapVecOp{..}) {
                    validate_vec_op(p,slots,e,true)?;
                } else {
                    validate_expr(p,slots,e)?;
                    require(!heap_value(&e.ty),"discarded heap owner expression")?;
                }
            }
            S::Return(e) => {
                if let Some(e) = e {
                    validate_expr(p, slots, e)?;
                    require(e.ty == f.result, "invalid return type")?;
                } else {
                    require(f.result == Type::Unit, "missing return value")?;
                }
                terminal = true;
            }
            S::Throw(tag, e) => {
                validate_expr(p, slots, e)?;
                require(&e.ty == error_type(p, *tag)?, "throw payload tag mismatch")?;
                terminal = true;
            }
            S::Try(body, catches, finally, range) => {
                require(
                    catches.len() <= 16
                        && (finally.is_some() || !catches.is_empty())
                        && range.start <= range.end
                        && range.end <= f.locals,
                    "unsupported try/finally shape",
                )?;
                let mut roots = BTreeSet::new();
                resource_activity(body, &mut roots);
                for c in catches { resource_activity(&c.body, &mut roots); }
                let expected: BTreeSet<_> = f.arena_slots.iter().chain(&f.heap_slots).copied().filter(|s|range.contains(s)).collect();
                require(roots == expected && roots.iter().all(|s| slots[*s].is_none()),
                    "arena activity must match protected region and exclude enclosing owners")?;
                let mut protected = slots.clone();
                let body_returns = validate_stmts(p, f, &mut protected, body, catch_bindings,reserved)?;
                require(body_returns || new_arenas_cleaned(slots,&protected),
                    "missing normal protected-region arena cleanup")?;
                let mut continuing = if body_returns { None } else { Some(protected) };
                let mut seen = BTreeSet::new();
                for catch in catches {
                    require(seen.insert(catch.tag), "duplicate catch tag")?;
                    let ty = error_type(p, catch.tag)?;
                    // The handler sees only incoming lexical roots and its
                    // newly initialized, immutable exact nominal payload.
                    let mut handler = slots.clone();
                    if let Some(slot) = catch.binding {
                        require(
                            range.contains(&slot) && catch_bindings.contains(&slot),
                            "catch binding out of range",
                        )?;
                        set_slot(&mut handler, slot, ty, true)?;
                    }
                    let returns = validate_stmts(p, f, &mut handler, &catch.body, catch_bindings,reserved)?;
                    require(returns || new_arenas_cleaned(slots,&handler),
                        "missing normal catch-region arena cleanup")?;
                    if !returns {
                        if let Some(join) = &mut continuing {
                            merge_slots(join, &handler);
                        } else {
                            continuing = Some(handler);
                        }
                    }
                }
                if let Some(finalizer) = finally {
                    let mut final_roots = BTreeSet::new();
                    resource_activity(&finalizer.body,&mut final_roots);
                    require(final_roots.iter().all(|s| *s > finalizer.tag_slot
                        && (f.arena_slots.binary_search(s).is_ok() || f.heap_slots.binary_search(s).is_ok()) && slots[*s].is_none()),
                        "finalizer arena activity must be local to finalizer")?;
                    let mut local = slots.clone();
                    require(!has_return(&finalizer.body)
                        && !validate_stmts(p, f, &mut local, &finalizer.body, catch_bindings,reserved)?,
                        "finally must complete normally")?;
                    require(new_arenas_cleaned(slots,&local),
                        "missing normal finalizer arena cleanup")?;
                    // No new branch-local owner can flow out.
                }
                if let Some(join) = continuing {
                    retain_outer(slots, &join);
                } else {
                    terminal = true;
                }
            }
            S::If(c, yes, no) => {
                validate_expr(p, slots, c)?;
                require(c.ty == Type::BOOL, "non-Bool condition")?;
                let mut a = slots.clone();
                let mut b = slots.clone();
                let ra = validate_stmts(p, f, &mut a, yes, catch_bindings,reserved)?;
                let rb = validate_stmts(p, f, &mut b, no, catch_bindings,reserved)?;
                require(
                    (ra || new_arenas_cleaned(slots, &a)) && (rb || new_arenas_cleaned(slots, &b)),
                    "missing arena scope cleanup on continuing branch",
                )?;
                match (ra, rb) {
                    (true, true) => terminal = true,
                    (true, false) => retain_outer(slots, &b),
                    (false, true) => retain_outer(slots, &a),
                    (false, false) => {
                        merge_slots(&mut a, &b);
                        retain_outer(slots, &a);
                    }
                }
            }
            S::While(c, block) => {
                let before = slots.clone();
                validate_expr(p, slots, c)?;
                require(c.ty == Type::BOOL, "non-Bool loop condition")?;
                require(
                    owners_preserved(&before, slots),
                    "loop condition changes affine availability",
                )?;
                let mut loop_slots = slots.clone();
                let returns = validate_stmts(p, f, &mut loop_slots, block, catch_bindings,reserved)?;
                require(
                    returns
                        || (owners_preserved(&before, &loop_slots)
                            && new_arenas_cleaned(&before, &loop_slots)),
                    "loop backedge changes affine availability",
                )?;
                *slots = before;
            }
            S::Match(e, arms) => {
                validate_expr(p, slots, e)?;
                require(
                    matches!(e.ty, Type::Enum { .. }) && (1..=64).contains(&arms.len()),
                    "invalid enum match",
                )?;
                let mut seen = vec![false; arms.len()];
                let mut merged: Option<Slots> = None;
                for arm in arms {
                    require(
                        arm.tag < seen.len() && !seen[arm.tag],
                        "duplicate or missing enum match tag",
                    )?;
                    seen[arm.tag] = true;
                    let mut local = slots.clone();
                    let mut payload = vec![false; e.ty.words()];
                    for bind in &arm.binds {
                        require(
                            !matches!(bind.ty, Type::Array { .. }),
                            "array variant payloads are unsupported",
                        )?;
                        let range = aggregate_range(bind.offset, &bind.ty, e.ty.words(), 1)?;
                        require(
                            range.clone().all(|i| !payload[i]),
                            "overlapping enum payload bindings",
                        )?;
                        for i in range {
                            payload[i] = true;
                        }
                        frame_value(f, bind.slot, &bind.ty, reserved)?;
                        set_slot(&mut local, bind.slot, &bind.ty, true)?;
                    }
                    let returns = validate_stmts(p, f, &mut local, &arm.body, catch_bindings,reserved)?;
                    if !returns {
                        require(
                            new_arenas_cleaned(slots, &local),
                            "missing arena scope cleanup on continuing match arm",
                        )?;
                        if let Some(merged) = &mut merged {
                            merge_slots(merged, &local);
                        } else {
                            merged = Some(local);
                        }
                    }
                }
                // Payload bindings belong only to their arms; preserve only
                // preexisting outer locals across the match.
                if let Some(continuing) = merged {
                    retain_outer(slots, &continuing);
                } else {
                    terminal = true;
                }
            }
        }
    }
    Ok(terminal)
}

/// Exact arena runtime presence derived from already validated typed IR.
pub fn uses_arena(p: &ir::Program) -> bool {
    fn expr(e: &Expr) -> bool {
        match &e.kind {
            E::ArenaAllocate(_) | E::ArenaExtract(_) | E::ArenaDrop(_) => true,
            E::HeapReplace{value:v,..}|E::HeapAllocate(v)|E::HeapUnbox(v)=>expr(v),
            E::HeapVecOp{operands,..}=>operands.iter().any(expr),
            E::Call(_, args) => args.iter().any(expr),
            E::Construct(fields) | E::EnumConstruct { fields, .. } => {
                fields.iter().any(|(_, v)| expr(v))
            }
            E::Field(v, _)
            | E::ArrayLength(v)
            | E::Print(v)
            | E::NominalWrap(v)
            | E::NominalUnwrap(v)
            | E::Convert { value: v, .. }
            | E::Unary(_, v) => expr(v),
            E::Index { base, index } => expr(base) || expr(index),
            E::Binary(_, a, b) => expr(a) || expr(b),
            _ => false,
        }
    }
    fn stmts(body: &[S]) -> bool {
        body.iter().any(|s| match s {
            S::Store(_, v) | S::StoreRef(_, v) | S::Expr(v) => expr(v),
            S::DropArenaSlots(_) => false,
            S::Return(v) => v.as_ref().is_some_and(expr),
            S::Throw(_,v) => expr(v),
            S::Try(b,catches,finally,_) => stmts(b)
                || catches.iter().any(|c|stmts(&c.body))
                || finally.as_ref().is_some_and(|f|stmts(&f.body)),
            S::If(c, a, b) => expr(c) || stmts(a) || stmts(b),
            S::While(c, b) => expr(c) || stmts(b),
            S::Match(v, arms) => expr(v) || arms.iter().any(|a| stmts(&a.body)),
        })
    }
    p.functions
        .iter()
        .any(|f| !f.arena_slots.is_empty() || stmts(&f.body))
}

// Exact access presence across retained code, including nested RHS and unused functions.
fn heap_access_stmts(b:&[S])->bool{
    fn expr(e:&Expr)->bool{match &e.kind{
        E::HeapPeek(_)|E::HeapReplace{..}=>true,
        E::HeapVecOp{operands,..}=>operands.iter().any(expr),
        E::Call(_,args)=>args.iter().any(expr),
        E::Construct(fields)|E::EnumConstruct{fields,..}=>fields.iter().any(|(_,v)|expr(v)),
        E::HeapAllocate(v)|E::HeapUnbox(v)|E::ArenaAllocate(v)|E::ArenaExtract(v)|E::ArenaDrop(v)|E::Field(v,_)|E::ArrayLength(v)|E::Print(v)|E::NominalWrap(v)|E::NominalUnwrap(v)|E::Convert{value:v,..}|E::Unary(_,v)=>expr(v),
        E::Index{base,index}|E::Binary(_,base,index)=>expr(base)||expr(index),
        _=>false
    }}
    b.iter().any(|s|match s{
        S::Store(_,v)|S::StoreRef(_,v)|S::Expr(v)|S::Throw(_,v)=>expr(v),
        S::Return(v)=>v.as_ref().is_some_and(expr),
        S::If(c,a,b)=>expr(c)||heap_access_stmts(a)||heap_access_stmts(b),
        S::While(c,b)=>expr(c)||heap_access_stmts(b),
        S::Try(b,cs,f,_)=>heap_access_stmts(b)||cs.iter().any(|c|heap_access_stmts(&c.body))||f.as_ref().is_some_and(|f|heap_access_stmts(&f.body)),
        S::Match(v,arms)=>expr(v)||arms.iter().any(|a|heap_access_stmts(&a.body)),_=>false
    })
}

// Distinguish the actual vector allocation from other retained heap operations.
fn heap_vec_stmts(b:&[S],alloc_only:bool)->bool{
    fn expr(e:&Expr,alloc_only:bool)->bool{match &e.kind{
        E::HeapVecAllocate{..}=>true,
        E::HeapVecOp{operands,..}=>!alloc_only||operands.iter().any(|v|expr(v,alloc_only)),
        E::Call(_,args)=>args.iter().any(|v|expr(v,alloc_only)),
        E::Construct(fields)|E::EnumConstruct{fields,..}=>fields.iter().any(|(_,v)|expr(v,alloc_only)),
        E::HeapReplace{value:v,..}|E::HeapAllocate(v)|E::HeapUnbox(v)|E::ArenaAllocate(v)|E::ArenaExtract(v)|E::ArenaDrop(v)|E::Field(v,_)|E::ArrayLength(v)|E::Print(v)|E::NominalWrap(v)|E::NominalUnwrap(v)|E::Convert{value:v,..}|E::Unary(_,v)=>expr(v,alloc_only),
        E::Index{base,index}|E::Binary(_,base,index)=>expr(base,alloc_only)||expr(index,alloc_only),
        _=>false
    }}
    b.iter().any(|s|match s{
        S::Store(_,v)|S::StoreRef(_,v)|S::Expr(v)|S::Throw(_,v)=>expr(v,alloc_only),
        S::Return(v)=>v.as_ref().is_some_and(|v|expr(v,alloc_only)),
        S::If(c,a,b)=>expr(c,alloc_only)||heap_vec_stmts(a,alloc_only)||heap_vec_stmts(b,alloc_only),
        S::While(c,b)=>expr(c,alloc_only)||heap_vec_stmts(b,alloc_only),
        S::Try(b,cs,f,_)=>heap_vec_stmts(b,alloc_only)||cs.iter().any(|c|heap_vec_stmts(&c.body,alloc_only))||f.as_ref().is_some_and(|f|heap_vec_stmts(&f.body,alloc_only)),
        S::Match(v,arms)=>expr(v,alloc_only)||arms.iter().any(|a|heap_vec_stmts(&a.body,alloc_only)),_=>false
    })
}

// Exact heap box allocation presence; a heap owner signature alone cannot
// authorize a mapping. Walk all retained executable IR, including unused functions.
fn uses_heap(p:&ir::Program)->bool{
    fn expr(e:&Expr)->bool{match &e.kind{
        E::HeapAllocate(_)=>true,
        E::HeapReplace{value,..}=>expr(value),
        E::HeapVecOp{operands,..}=>operands.iter().any(expr),
        E::Call(_,args)=>args.iter().any(expr),
        E::Construct(fields)|E::EnumConstruct{fields,..}=>fields.iter().any(|(_,v)|expr(v)),
        E::HeapUnbox(v)|E::ArenaAllocate(v)|E::ArenaExtract(v)|E::ArenaDrop(v)|E::Field(v,_)|E::ArrayLength(v)|E::Print(v)|E::NominalWrap(v)|E::NominalUnwrap(v)|E::Convert{value:v,..}|E::Unary(_,v)=>expr(v),
        E::Index{base,index}|E::Binary(_,base,index)=>expr(base)||expr(index),
        _=>false
    }}
    fn stmts(b:&[S])->bool{b.iter().any(|s|match s{
        S::Store(_,v)|S::StoreRef(_,v)|S::Expr(v)|S::Throw(_,v)=>expr(v),
        S::Return(v)=>v.as_ref().is_some_and(expr),
        S::If(c,a,b)=>expr(c)||stmts(a)||stmts(b),S::While(c,b)=>expr(c)||stmts(b),
        S::Try(b,cs,f,_)=>stmts(b)||cs.iter().any(|c|stmts(&c.body))||f.as_ref().is_some_and(|f|stmts(&f.body)),
        S::Match(v,arms)=>expr(v)||arms.iter().any(|a|stmts(&a.body)),_=>false
    })}
    p.functions.iter().any(|f|stmts(&f.body))
}

type FilterInsn = (u16, u8, u8, u32);
/// Exact classic BPF: seccomp_data.arch at byte 4 then nr at byte 0.
/// Stdout requires BOTH dwords of 64-bit arg0 to be exactly fd 1.
/// Architecture mismatch, all other syscalls and noncanonical descriptors
/// kill the process, not return an ignorable errno.
fn console_filter(stdout: bool) -> Vec<FilterInsn> {
    let mut bpf = vec![
        (0x20, 0, 0, 4),
        (0x15, 1, 0, AUDIT_ARCH_AARCH64),
        (0x06, 0, 0, SECCOMP_RET_KILL_PROCESS),
        (0x20, 0, 0, 0),
    ];
    if stdout {
        bpf.extend([
            (0x15, 8, 0, SYS_EXIT),
            (0x15, 1, 0, SYS_WRITE),
            (0x06, 0, 0, SECCOMP_RET_KILL_PROCESS),
            (0x20, 0, 0, 20),
            (0x15, 1, 0, 0),
            (0x06, 0, 0, SECCOMP_RET_KILL_PROCESS),
            (0x20, 0, 0, 16),
            (0x15, 1, 0, 1),
            (0x06, 0, 0, SECCOMP_RET_KILL_PROCESS),
            (0x06, 0, 0, SECCOMP_RET_ALLOW),
        ]);
    } else {
        bpf.extend([
            (0x15, 1, 0, SYS_EXIT),
            (0x06, 0, 0, SECCOMP_RET_KILL_PROCESS),
            (0x06, 0, 0, SECCOMP_RET_ALLOW),
        ]);
    }
    bpf
}

/// Canonical little-endian filter bytes for host-side executable evidence.
pub fn expected_filter_bytes(stdout: bool) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (code, jt, jf, k) in console_filter(stdout) {
        bytes.extend_from_slice(&code.to_le_bytes());
        bytes.extend_from_slice(&[jt, jf]);
        bytes.extend_from_slice(&k.to_le_bytes());
    }
    bytes
}

pub fn generate(p: &ir::Program) -> Result<String> {
    validate(p)?;
    if let Some(l)=&p.listener {return Ok(if l.http {crate::aarch64_http::generate(l)} else {crate::aarch64_listener::generate(l)});}
    let arena = uses_arena(p);
    let mut startup = String::from(STARTUP_HEAD);
    if arena || p.heap_pages.is_some() || p.gc_pages.is_some() {startup.push_str(ARENA_STARTUP_GUARD);}
    if let Some(pages)=p.heap_pages{
        writeln!(startup,".set .Lheap_bytes, {}\n.set .Lheap_block_count, {}",usize::from(pages)*4096,usize::from(pages)*4).unwrap();
        startup.push_str(HEAP_STARTUP);
    }
    if let Some(pages)=p.gc_pages{
        writeln!(startup,".set .Lgc_bytes, {}\n.set .Lgc_count, {}",usize::from(pages)*4096,usize::from(pages)*64).unwrap();
        // Same exact guarded mmap ABI as ordinary heap; only distinct
        // private state and logical count differ.
        startup.push_str(&HEAP_STARTUP.replace(".Lheap_bytes",".Lgc_bytes").replace(".Lheap_base",".Lgc_base"));
    }
    startup.push_str(STARTUP_FILTER);
    let mut g = Generator {
        out: startup,
        strings: Vec::new(),
        labels: 0,
        end: String::new(),
        depth: 0,
        hidden_return: None,
        scratch_next: 0,
        scratch_end: 0,
        throwing: p.functions.iter().map(|f| f.throws.clone()).collect(),
        exception_target: None,
        return_target: None,
        frame_arena_slots: Vec::new(),
        frame_heap_slots: Vec::new(),
        current_throws: false,
    };
    writeln!(g.out, "  bl .Lfn{}\n  mov x0, #0\n  b .Lexit", p.main).unwrap();
    g.out.push_str(FAILURES);
    if p.functions.iter().any(|f| f.requires.is_some()){
        g.out.push_str("\n.Lcontract_fail:\n  mov x0, #78\n  b .Lexit\n");
    }
    for (id, f) in p.functions.iter().enumerate() {
        if let Some((create,tag))=p.gc_layout.as_ref().and_then(|_|crate::aarch64_gc::typed_intrinsic(&f.name)){
            writeln!(g.out,".Lfn{id}:\n  mov {},#{tag}\n  b {}",if create{"x2"}else{"x1"},if create{".Lgc_create"}else{".Lgc_value"}).unwrap();
        }else if p.gc_pages.is_some() && crate::gc::intrinsic(&f.name).is_some() {
            writeln!(g.out,".Lfn{id}:\n  b {}",crate::gc::intrinsic(&f.name).unwrap()).unwrap();
        }else{g.function(id, f);}
    }
    if p.stdout {
        g.out.push_str(IO_RUNTIME);
    }
    if arena {g.out.push_str(ARENA_RUNTIME);}
    if p.heap_pages.is_some(){
        g.out.push_str(include_str!("aarch64_heap.S"));
        if p.heap_access {g.out.push_str(include_str!("aarch64_heap_access.S"));}
        if p.heap_vec {g.out.push_str(include_str!("aarch64_heap_vec.S"));}
    }
    if p.gc_pages.is_some(){
        if let Some(layout)=&p.gc_layout{
            writeln!(g.out,".set .Lgc_type_count, {}",layout.types.len()).unwrap();
            g.out.push_str(include_str!("aarch64_gc_typed.S"));
        }else{g.out.push_str(include_str!("aarch64_gc.S"));}
    }
    g.out
        .push_str("\n.section .rodata\n.balign 8\n.Lseccomp_filter:\n");
    let bpf = console_filter(p.stdout);
    for (code, jt, jf, k) in &bpf {
        writeln!(g.out, "  .short {code}\n  .byte {jt}, {jf}\n  .long {k}").unwrap();
    }
    writeln!(
        g.out,
        ".balign 8\n.Lseccomp_program:\n  .short {}\n  .zero 6\n  .quad .Lseccomp_filter",
        bpf.len()
    )
    .unwrap();
    if p.stdout {
        g.out.push_str(".Lnewline:\n  .byte 10\n.Ltrue:\n  .byte 116, 114, 117, 101, 10\n.Lfalse:\n  .byte 102, 97, 108, 115, 101, 10\n");
    }
    for (i, s) in g.strings.iter().enumerate() {
        writeln!(g.out, ".balign 8\n.Lstr{i}:\n  .quad {}", s.len()).unwrap();
        for chunk in s.as_bytes().chunks(32) {
            let nums = chunk
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(g.out, "  .byte {nums}").unwrap();
        }
    }
    if arena {
        writeln!(g.out,".section .bss,\"aw\",%nobits\n.balign 65536\n.Larena_data:\n  .zero {}\n.Larena_occupied:\n  .zero {}", ARENA_CELLS*8, ARENA_CELLS).unwrap();
    }
    if let Some(pages)=p.heap_pages {
        g.out.push_str(".section .rodata\n.balign 8\n.Lheap_metadata:\n");
        writeln!(g.out,"  .byte {}",HEAP_METADATA_MAGIC.iter().map(u8::to_string).collect::<Vec<_>>().join(", ")).unwrap();
        writeln!(g.out,"  .quad .Lheap_base, {pages}\n.section .bss,\"aw\",%nobits\n.balign 65536\n.Lheap_base:\n  .zero 8").unwrap();
    }
    if let Some(pages)=p.gc_pages{
        g.out.push_str(".section .rodata\n.balign 8\n.Lgc_metadata:\n");
        if let Some(layout)=&p.gc_layout{
            writeln!(g.out,"  .byte {}",crate::aarch64_gc::TYPED_METADATA_MAGIC.iter().map(u8::to_string).collect::<Vec<_>>().join(", ")).unwrap();
            writeln!(g.out,"  .quad .Lgc_base, .Lgc_roots, {pages}, .Lgc_count, .Lgc_root_types, .Lgc_descriptors, .Lgc_type_count\n.Lgc_root_types:\n  .byte {}",layout.roots.iter().map(u8::to_string).collect::<Vec<_>>().join(", ")).unwrap();
            writeln!(g.out,".Lgc_descriptors:\n  .byte 0, {}",layout.types.iter().map(|(_,p)|crate::aarch64_gc::descriptor(*p).unwrap().to_string()).collect::<Vec<_>>().join(", ")).unwrap();
        }else{
            writeln!(g.out,"  .byte {}",crate::aarch64_gc::METADATA_MAGIC.iter().map(u8::to_string).collect::<Vec<_>>().join(", ")).unwrap();
            writeln!(g.out,"  .quad .Lgc_base, .Lgc_roots, {pages}, .Lgc_count").unwrap();
        }
        g.out.push_str(".section .bss,\"aw\",%nobits\n.balign 65536\n.Lgc_base:\n  .zero 8\n.Lgc_roots:\n  .zero 512\n");
    }
    g.out.push_str(".section .note.GNU-stack,\"\",%progbits\n");
    Ok(g.out)
}

const STARTUP_HEAD: &str = r#".arch armv8-a
.section .text
.global _start
.type _start, %function
_start:
  mov x9, sp
  tst x9, #15
  b.ne .Lstartup_fail
  // asm-generic syscall numbers for Linux AArch64, not x86.
  // prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0).
  mov x0, #38
  mov x1, #1
  mov x2, xzr
  mov x3, xzr
  mov x4, xzr
  mov x8, #167
  svc #0
  cbnz x0, .Lstartup_fail
"#;
// Query only: inherited READ_IMPLIES_EXEC weakens NX on some Linux
// configurations. Never enable or change personality. No personality syscall
// after seccomp. Refuse unexpected/error/unsafe results before language entry.
const ARENA_STARTUP_GUARD: &str = r#"  mov w0, #-1
  mov x8, #92
  svc #0
  tbnz x0, #63, .Lstartup_fail
  tbnz x0, #22, .Lstartup_fail
"#;
const HEAP_STARTUP:&str=r#"  // Single bounded anonymous private non-executable mapping before seccomp.
  mov x0,xzr
  mov x1,#.Lheap_bytes
  mov x2,#3
  mov x3,#0x22
  mov x4,#-1
  mov x5,xzr
  mov x8,#222
  svc #0
  cmp x0,#0
  b.le .Lstartup_fail
  tst x0,#4095
  b.ne .Lstartup_fail
  mov x9,#.Lheap_bytes
  adds x9,x0,x9
  b.cs .Lstartup_fail
  adrp x9,.Lheap_base
  add x9,x9,:lo12:.Lheap_base
  str x0,[x9]
"#;
const STARTUP_FILTER: &str = r#"  // prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &sock_fprog, 0, 0).
  mov x0, #22
  mov x1, #2
  adrp x2, .Lseccomp_program
  add x2, x2, :lo12:.Lseccomp_program
  mov x3, xzr
  mov x4, xzr
  mov x8, #167
  svc #0
  cbnz x0, .Lstartup_fail
"#;
const FAILURES: &str = r#"
.Lstartup_fail:
  mov x0, #125
  b .Lexit
.Larithmetic_fail:
  mov x0, #70
  b .Lexit
.Lio_fail:
  mov x0, #74
.Lexit:
  mov x8, #93
  svc #0
  brk #0
"#;

#[derive(Clone)]
struct UnwindTarget {
    label: String,
    slots: std::ops::Range<usize>,
}
struct Generator {
    out: String,
    strings: Vec<String>,
    labels: usize,
    end: String,
    depth: usize,
    hidden_return: Option<usize>,
    scratch_next: usize,
    scratch_end: usize,
    throwing: Vec<Vec<usize>>,
    exception_target: Option<UnwindTarget>,
    return_target: Option<UnwindTarget>,
    frame_arena_slots: Vec<usize>,
    frame_heap_slots: Vec<usize>,
    current_throws: bool,
}
impl Generator {
    fn emit(&mut self, s: impl AsRef<str>) {
        writeln!(self.out, "  {}", s.as_ref()).unwrap();
    }
    fn mark(&mut self, label: &str) {
        writeln!(self.out, "{label}:").unwrap();
    }
    fn label(&mut self) -> String {
        let n = self.labels;
        self.labels += 1;
        format!(".Lbody{n}")
    }
    fn imm(&mut self, reg: &str, n: u64) {
        // Do not rely on pseudo-mov encoding a multi-instruction constant.
        self.emit(format!("movz {reg}, #{}", n & 0xffff));
        for shift in [16, 32, 48] {
            let part = (n >> shift) & 0xffff;
            if part != 0 {
                self.emit(format!("movk {reg}, #{part}, lsl #{shift}"));
            }
        }
    }
    fn address(&mut self, reg: &str, label: &str) {
        self.emit(format!("adrp {reg}, {label}"));
        self.emit(format!("add {reg}, {reg}, :lo12:{label}"));
    }
    fn slot_address(&mut self, slot: usize) {
        self.frame_address("x9", slot, 1, 0);
    }
    // The logical frame grows downward, but each whole aggregate is stored
    // contiguously from its lowest address, field offsets increasing upward.
    fn frame_address(&mut self, reg: &str, slot: usize, words: usize, offset: usize) {
        assert!(offset < words);
        self.imm(reg, (8 * (slot + words - offset)) as u64);
        self.emit(format!("sub {reg}, x29, {reg}"));
    }
    fn copy_to_frame(&mut self, src: &str, slot: usize, words: usize, offset: usize, count: usize) {
        assert!(offset + count <= words);
        assert!(!matches!(src, "x9" | "x10"));
        for i in 0..count {
            self.emit(format!("ldr x10, [{src}, #{}]", i * 8));
            self.frame_address("x9", slot, words, offset + i);
            self.emit("str x10, [x9]");
        }
    }
    fn store_value(&mut self, ty: &Type, slot: usize, words: usize, offset: usize) {
        if ty.aggregate() {
            self.copy_to_frame("x0", slot, words, offset, ty.words());
        } else {
            self.frame_address("x9", slot, words, offset);
            self.emit("str x0, [x9]");
        }
    }
    fn scratch(&mut self, words: usize) -> usize {
        let slot = self.scratch_next;
        self.scratch_next += words;
        assert!(
            self.scratch_next <= self.scratch_end,
            "checked scratch plan underestimated"
        );
        slot
    }
    fn push(&mut self) {
        // 16-byte stack cells preserve AAPCS64 alignment at every call.
        self.emit("str x0, [sp, #-16]!");
        self.depth += 1;
    }
    fn pop(&mut self, reg: &str) {
        self.emit(format!("ldr {reg}, [sp], #16"));
        self.depth -= 1;
    }
    fn function(&mut self, id: usize, f: &ir::Function) {
        self.depth = 0;
        self.end = self.label();
        self.current_throws = !f.throws.is_empty();
        // Do not consume a label on a prior ordinary function: pure
        // artifacts retain identical generated assembly and evidence.
        let exception_exit = if self.current_throws {
            Some(self.label())
        } else {
            None
        };
        self.exception_target = exception_exit.clone().map(|label| UnwindTarget {label,slots:0..f.locals});
        self.return_target = None;
        self.frame_arena_slots = f.arena_slots.clone();
        self.frame_heap_slots = f.heap_slots.clone();
        let mut resource_slots=f.arena_slots.clone();resource_slots.extend(&f.heap_slots);resource_slots.sort_unstable();
        self.mark(&format!(".Lfn{id}"));
        self.emit("stp x29, x30, [sp, #-16]!");
        self.emit("mov x29, sp");
        self.hidden_return = f.result.aggregate().then_some(f.locals);
        self.scratch_next = f.locals + usize::from(self.hidden_return.is_some());
        self.scratch_end = self.scratch_next + f.scratch;
        let frame = (8 * self.scratch_end + 15) & !15;
        if frame != 0 {
            self.imm("x9", frame as u64);
            self.emit("sub sp, sp, x9");
        }
        for slot in &resource_slots {
            self.slot_address(*slot);
            self.emit("str xzr, [x9]");
        }
        if let Some(slot) = self.hidden_return {
            // Private Xeo ABI uses x8 as the caller-owned result address.
            // Preserve before nested calls or stdout syscalls clobber x8.
            self.slot_address(slot);
            self.emit("str x8, [x9]");
        }
        let mut slot = 0;
        for (i, ty) in f.args.iter().enumerate() {
            if ty.aggregate() {
                self.copy_to_frame(&format!("x{i}"), slot, ty.words(), 0, ty.words());
            } else {
                self.slot_address(slot);
                self.emit(format!("str x{i}, [x9]"));
            }
            slot += ty.words();
        }
        if let Some(predicate)=&f.requires {
            self.expr(predicate);
            self.emit("cbz x0, .Lcontract_fail");
        }
        self.stmts(&f.body);
        if f.result == Type::Unit {
            self.emit("mov x0, xzr");
            if self.current_throws {
                self.emit("mov x1, xzr");
            }
        } else {
            // Valid typed frontend IR has a guaranteed scalar return.
            self.emit("brk #0");
        }
        self.mark(&self.end.clone());
        if !resource_slots.is_empty() {
            if self.current_throws {
                self.unwind_slots(&(0..f.locals));
            } else {
                self.push();
                for slot in resource_slots.iter().rev() {
                    self.drop_arena_slot(*slot);
                }
                self.pop("x0");
            }
        }
        self.emit("mov sp, x29");
        self.emit("ldp x29, x30, [sp], #16");
        self.emit("ret");
        if let Some(label) = exception_exit {
            self.mark(&label);
            self.check_error_tag(&f.throws);
            // Local resource owners have already been released by the
            // exception target's range. Status/payload survive teardown.
            self.emit("mov sp, x29");
            self.emit("ldp x29, x30, [sp], #16");
            self.emit("ret");
        }
        assert_eq!(self.depth, 0, "unbalanced internal expression stack");
        assert_eq!(
            self.scratch_next, self.scratch_end,
            "checked scratch plan must match lowering"
        );
    }
    fn check_error_tag(&mut self, tags: &[usize]) {
        assert!(!tags.is_empty());
        let good = self.label();
        for tag in tags {
            self.imm("x9", *tag as u64);
            self.emit("cmp x1, x9");
            self.emit(format!("b.eq {good}"));
        }
        self.emit("brk #0");
        self.mark(&good);
    }
    fn exception_jump(&mut self) {
        // x0 exact nominal payload, x1 nonzero tag. Each transient
        // evaluation cell is 16 bytes, including partially evaluated call
        // arguments and left operands. Real error path restores the
        // pinned frame SP without changing compile-time normal-path depth.
        if self.depth != 0 {
            self.imm("x9", (self.depth * 16) as u64);
            self.emit("add sp, sp, x9");
        }
        if let Some(target) = self.exception_target.clone() {
            self.unwind_slots(&target.slots);
            self.emit(format!("b {}",target.label));
        } else {
            self.emit("brk #0");
        }
    }
    fn return_jump(&mut self) {
        assert_eq!(self.depth, 0);
        if self.current_throws {
            self.emit("mov x1, xzr");
        }
        if let Some(target)=self.return_target.clone() {
            self.unwind_slots(&target.slots);
            self.emit(format!("b {}",target.label));
        } else {
            self.emit(format!("b {}",self.end));
        }
    }
    fn unwind_slots(&mut self, range:&std::ops::Range<usize>) {
        let mut slots:Vec<_>=self.frame_arena_slots.iter().chain(&self.frame_heap_slots).copied().filter(|s|range.contains(s)).collect();
        slots.sort_unstable_by(|a,b|b.cmp(a));
        if !slots.is_empty() {
            // Called on statement-level SP after transient expression cells
            // have been abandoned. Both status and payload are preserved.
            self.emit("stp x0, x1, [sp, #-16]!");
            for slot in slots { self.drop_arena_slot(slot); }
            self.emit("ldp x0, x1, [sp], #16");
        }
    }
    fn pending_kind(&mut self, slot: usize, value: u64) {
        self.slot_address(slot);
        self.imm("x10", value);
        self.emit("str x10, [x9]");
    }
    fn try_finally(&mut self, body: &[S], catches: &[ir::CatchArm], f: &ir::Finalizer, range:&std::ops::Range<usize>) {
        assert_eq!(self.depth, 0);
        let dispatch = self.label();
        let end = self.label();
        let run = self.label();
        let on_return = self.label();
        let on_error = self.label();
        let resume_return = self.label();
        let resume_error = self.label();
        let outer_exception = self.exception_target.replace(UnwindTarget{label:dispatch.clone(),slots:range.clone()});
        let outer_return = self.return_target.replace(UnwindTarget{label:on_return.clone(),slots:range.clone()});
        self.stmts(body);
        self.pending_kind(f.kind_slot, 0);
        self.emit(format!("b {run}"));
        self.mark(&dispatch);
        let labels: Vec<_> = catches.iter().map(|_| self.label()).collect();
        for (catch, label) in catches.iter().zip(&labels) {
            self.imm("x9", catch.tag as u64);
            self.emit("cmp x1, x9");
            self.emit(format!("b.eq {label}"));
        }
        self.emit(format!("b {on_error}"));
        self.exception_target = Some(UnwindTarget{label:on_error.clone(),slots:range.clone()});
        for (catch, label) in catches.iter().zip(&labels) {
            self.mark(label);
            if let Some(slot) = catch.binding {
                self.slot_address(slot);
                self.emit("str x0, [x9]");
            }
            self.stmts(&catch.body);
            self.pending_kind(f.kind_slot, 0);
            self.emit(format!("b {run}"));
        }
        self.mark(&on_return);
        self.slot_address(f.payload_slot);
        self.emit("str x0, [x9]");
        self.pending_kind(f.kind_slot, 1);
        self.emit(format!("b {run}"));
        self.mark(&on_error);
        self.slot_address(f.payload_slot);
        self.emit("str x0, [x9]");
        self.slot_address(f.tag_slot);
        self.emit("str x1, [x9]");
        self.pending_kind(f.kind_slot, 2);
        self.mark(&run);
        // Local nested catches remain available; an escaping unexpected
        // status traps rather than replacing the saved completion.
        self.exception_target = None;
        self.return_target = None;
        self.stmts(&f.body);
        self.exception_target = outer_exception;
        self.return_target = outer_return;
        self.slot_address(f.kind_slot);
        self.emit("ldr x10, [x9]");
        self.emit(format!("cbz x10, {end}"));
        self.emit("cmp x10, #1");
        self.emit(format!("b.eq {resume_return}"));
        self.emit("cmp x10, #2");
        self.emit(format!("b.eq {resume_error}"));
        self.emit("brk #0");
        self.mark(&resume_return);
        self.slot_address(f.payload_slot);
        self.emit("ldr x0, [x9]");
        self.return_jump();
        self.mark(&resume_error);
        self.slot_address(f.payload_slot);
        self.emit("ldr x0, [x9]");
        self.slot_address(f.tag_slot);
        self.emit("ldr x1, [x9]");
        self.exception_jump();
        self.mark(&end);
    }
    fn drop_arena_slot(&mut self, slot: usize) {
        let skip = self.label();
        self.slot_address(slot);
        self.emit("ldr x0, [x9]");
        self.emit(format!("cbz x0, {skip}"));
        self.emit("str xzr, [x9]");
        self.emit(if self.frame_heap_slots.binary_search(&slot).is_ok(){"bl .Lheap_release"}else{"bl .Larena_extract"});
        self.mark(&skip);
    }
    fn stmts(&mut self, body: &[ir::Stmt]) {
        for stmt in body {
            match stmt {
                S::Throw(tag, value) => {
                    // A throwing operand can propagate before this exact
                    // nominal tag is emitted.
                    self.expr(value);
                    self.imm("x1", *tag as u64);
                    self.exception_jump();
                }
                S::Try(body, catches, Some(f), range) => self.try_finally(body, catches, f, range),
                S::Try(body, catches, None, range) => {
                    assert_eq!(self.depth, 0, "try starts at statement depth");
                    let dispatch = self.label();
                    let end = self.label();
                    let outer = self.exception_target.replace(UnwindTarget{label:dispatch.clone(),slots:range.clone()});
                    self.stmts(body);
                    self.emit(format!("b {end}"));
                    self.exception_target = outer;
                    self.mark(&dispatch);
                    let labels: Vec<_> = catches.iter().map(|_| self.label()).collect();
                    for (catch, label) in catches.iter().zip(&labels) {
                        self.imm("x9", catch.tag as u64);
                        self.emit("cmp x1, x9");
                        self.emit(format!("b.eq {label}"));
                    }
                    self.exception_jump();
                    for (catch, label) in catches.iter().zip(&labels) {
                        self.mark(label);
                        if let Some(slot) = catch.binding {
                            self.slot_address(slot);
                            self.emit("str x0, [x9]");
                        }
                        // Current handler uses outer context, not its own
                        // try's sibling handlers.
                        self.stmts(&catch.body);
                        self.emit(format!("b {end}"));
                    }
                    self.mark(&end);
                }
                S::Store(slot, e) => {
                    self.expr(e);
                    if e.ty.arena() || e.ty.heap() {
                        self.push(); // preserve new owner while dropping prior one
                        self.drop_arena_slot(*slot);
                        self.pop("x0");
                    }
                    self.store_value(&e.ty, *slot, e.ty.words(), 0);
                }
                S::DropArenaSlots(slots) => {
                    for slot in slots {
                        self.drop_arena_slot(*slot);
                    }
                }
                S::StoreRef(slot, e) => {
                    // Evaluate the RHS first; only then load the immutable
                    // pointer parameter. Nested calls cannot rebind it.
                    self.expr(e);
                    self.slot_address(*slot);
                    self.emit("ldr x11, [x9]");
                    if e.ty.aggregate() {
                        // The source is a checked by-value expression in
                        // this activation (deref copies to private scratch).
                        for i in 0..e.ty.words() {
                            self.emit(format!("ldr x10, [x0, #{}]", i * 8));
                            self.emit(format!("str x10, [x11, #{}]", i * 8));
                        }
                    } else {
                        self.emit("str x0, [x11]");
                    }
                }
                S::Expr(e) => self.expr(e),
                S::Return(e) => {
                    if let Some(e) = e {
                        self.expr(e);
                        if e.ty.aggregate() {
                            self.slot_address(
                                self.hidden_return.expect("validated aggregate result"),
                            );
                            self.emit("ldr x11, [x9]");
                            for i in 0..e.ty.words() {
                                self.emit(format!("ldr x10, [x0, #{}]", i * 8));
                                self.emit(format!("str x10, [x11, #{}]", i * 8));
                            }
                            self.emit("mov x0, xzr");
                        }
                    } else {
                        self.emit("mov x0, xzr");
                    }
                    self.return_jump();
                }
                S::If(c, a, b) => {
                    let other = self.label();
                    let end = self.label();
                    self.expr(c);
                    self.emit(format!("cbz x0, {other}"));
                    self.stmts(a);
                    self.emit(format!("b {end}"));
                    self.mark(&other);
                    self.stmts(b);
                    self.mark(&end);
                }
                S::While(c, body) => {
                    let start = self.label();
                    let end = self.label();
                    self.mark(&start);
                    self.expr(c);
                    self.emit(format!("cbz x0, {end}"));
                    self.stmts(body);
                    self.emit(format!("b {start}"));
                    self.mark(&end);
                }
                S::Match(e, arms) => {
                    self.expr(e);
                    self.emit("ldr x10, [x0]");
                    let end = self.label();
                    let labels: Vec<_> = arms.iter().map(|_| self.label()).collect();
                    for (arm, label) in arms.iter().zip(&labels) {
                        self.emit(format!("cmp x10, #{}", arm.tag));
                        self.emit(format!("b.eq {label}"));
                    }
                    // Impossible under checked source; do not access payload
                    // if no tag matches.
                    self.emit("brk #0");
                    for (arm, label) in arms.iter().zip(&labels) {
                        self.mark(label);
                        // Source x0 is preserved until all payloads have been
                        // snapshotted. No arm can mutate its source first.
                        for bind in &arm.binds {
                            if bind.ty.aggregate() {
                                self.emit(format!("add x11, x0, #{}", bind.offset * 8));
                                self.copy_to_frame(
                                    "x11",
                                    bind.slot,
                                    bind.ty.words(),
                                    0,
                                    bind.ty.words(),
                                );
                            } else {
                                self.emit(format!("ldr x10, [x0, #{}]", bind.offset * 8));
                                self.slot_address(bind.slot);
                                self.emit("str x10, [x9]");
                            }
                        }
                        self.stmts(&arm.body);
                        self.emit(format!("b {end}"));
                    }
                    self.mark(&end);
                }
            }
            assert_eq!(self.depth, 0, "statement left expression stack values");
        }
    }
    fn range(&mut self, i: Integer) {
        if i.bits == 64 {
            return;
        }
        if i.signed {
            self.imm("x2", i.min() as u64);
            self.emit("cmp x0, x2");
            self.emit("b.lt .Larithmetic_fail");
            self.imm("x2", i.max() as u64);
            self.emit("cmp x0, x2");
            self.emit("b.gt .Larithmetic_fail");
        } else {
            self.imm("x2", i.max() as u64);
            self.emit("cmp x0, x2");
            self.emit("b.hi .Larithmetic_fail");
        }
    }
    fn convert(&mut self, from: Integer, to: Integer) {
        match (from.signed, to.signed) {
            (true, true) | (false, false) => {
                if to.bits < from.bits {
                    self.range(to);
                }
            }
            (true, false) => {
                self.emit("cmp x0, #0");
                self.emit("b.lt .Larithmetic_fail");
                self.range(to);
            }
            (false, true) => {
                self.imm("x2", to.max() as u64);
                self.emit("cmp x0, x2");
                self.emit("b.hi .Larithmetic_fail");
            }
        }
    }
    fn expr(&mut self, e: &ir::Expr) {
        match &e.kind {
            E::Int(n) => self.imm("x0", *n),
            E::Bool(v) => self.emit(if *v { "mov x0, #1" } else { "mov x0, xzr" }),
            E::String(s) => {
                let i = if let Some(i) = self.strings.iter().position(|t| t == s) {
                    i
                } else {
                    let i = self.strings.len();
                    self.strings.push(s.clone());
                    i
                };
                self.address("x0", &format!(".Lstr{i}"));
            }
            E::Local(slot) => {
                if e.ty.aggregate() {
                    self.frame_address("x0", *slot, e.ty.words(), 0);
                } else {
                    self.slot_address(*slot);
                    self.emit("ldr x0, [x9]");
                }
            }
            E::HeapAllocate(v)=>{
                self.expr(v);
                if !v.ty.aggregate(){
                    let temp=self.scratch(1);self.slot_address(temp);self.emit("str x0,[x9]");self.emit("mov x0,x9");
                }
                self.imm("x1",v.ty.words() as u64);
                self.emit("bl .Lheap_allocate");
            }
            E::HeapUnbox(v)=>{
                self.expr(v);
                let words=e.ty.words();let temp=self.scratch(words);
                self.frame_address("x1",temp,words,0);
                self.imm("x2",words as u64);
                self.emit("bl .Lheap_consume");
                self.frame_address("x0",temp,words,0);
                if !e.ty.aggregate(){self.emit("ldr x0,[x0]");}
            }
            E::HeapVecAllocate{capacity,descriptor}=>{
                let words=usize::from(*capacity)+3;
                let temp=self.scratch(words);
                self.frame_address("x9",temp,words,0);
                for i in 0..words{self.emit(format!("str xzr,[x9,#{}]",i*8));}
                self.imm("x10",0x58454f5645430000u64|u64::from(*descriptor));
                self.emit("str x10,[x9]");
                self.imm("x10",u64::from(*capacity));
                self.emit("str x10,[x9,#16]");
                self.emit("mov x0,x9");self.imm("x1",words as u64);
                self.emit("bl .Lheap_allocate");
            }
            E::HeapVecOp{slot,descriptor,op,operands}=>{
                use ir::VecOp as V;
                for v in operands{self.expr(v);self.push();}
                for i in (0..operands.len()).rev(){self.pop(&format!("x{}",i+1));}
                self.slot_address(*slot);self.emit("ldr x0,[x9]");
                self.imm("x3",u64::from(*descriptor));
                self.emit(format!("bl {}",match op{
                    V::Len=>".Lheap_vec_len",V::Capacity=>".Lheap_vec_capacity",
                    V::At=>".Lheap_vec_at",V::Push=>".Lheap_vec_push",
                    V::Set=>".Lheap_vec_set",V::Pop=>".Lheap_vec_pop",
                }));
            }
            E::HeapPeek(slot)=>{
                let words=e.ty.words();let temp=self.scratch(words);
                self.slot_address(*slot);self.emit("ldr x0,[x9]");
                self.frame_address("x1",temp,words,0);
                self.imm("x2",words as u64);
                self.emit("bl .Lheap_peek");
                self.frame_address("x0",temp,words,0);
                if !e.ty.aggregate(){self.emit("ldr x0,[x0]");}
            }
            E::HeapReplace{slot,value}=>{
                // Exact RHS snapshot first, then the still-live target handle.
                self.expr(value);
                if !value.ty.aggregate(){
                    let temp=self.scratch(1);self.slot_address(temp);self.emit("str x0,[x9]");self.emit("mov x0,x9");
                }
                self.emit("mov x1,x0");
                self.slot_address(*slot);self.emit("ldr x0,[x9]");
                self.imm("x2",value.ty.words() as u64);
                self.emit("bl .Lheap_replace");
                self.emit("mov x0,xzr");
            }
            E::ArenaAllocate(v) => {
                self.expr(v);
                self.emit("bl .Larena_allocate");
            }
            E::ArenaExtract(v) | E::ArenaDrop(v) => {
                self.expr(v);
                self.emit("bl .Larena_extract");
                if matches!(e.kind, E::ArenaDrop(_)) {
                    self.emit("mov x0, xzr");
                }
            }
            E::MoveLocal(slot) => {
                // Compiler-checked logical transfer. Clearing the source is
                // defensive; it is not a destructor or secure memory erase.
                self.slot_address(*slot);
                self.emit("ldr x0, [x9]");
                self.emit("str xzr, [x9]");
            }
            E::Borrow { slot, .. } => {
                let Type::Reference { pointee, .. } = &e.ty else {
                    unreachable!("validated whole-local borrow")
                };
                self.frame_address("x0", *slot, pointee.words(), 0);
            }
            E::Deref(slot) => {
                self.slot_address(*slot);
                self.emit("ldr x0, [x9]");
                if e.ty.aggregate() {
                    // Never return the caller's pointer as a user value.
                    // Aggregate deref captures a whole-value local snapshot.
                    let temp = self.scratch(e.ty.words());
                    self.copy_to_frame("x0", temp, e.ty.words(), 0, e.ty.words());
                    self.frame_address("x0", temp, e.ty.words(), 0);
                } else {
                    self.emit("ldr x0, [x0]");
                }
            }
            E::Construct(fields) | E::EnumConstruct { fields, .. } => {
                let words = e.ty.words();
                let slot = self.scratch(words);
                if let E::EnumConstruct { tag, .. } = &e.kind {
                    // Inactive payload slots are always initialized and
                    // cannot be projected before the corresponding tag check.
                    for i in 0..words {
                        self.frame_address("x9", slot, words, i);
                        self.emit("str xzr, [x9]");
                    }
                    self.imm("x0", *tag as u64);
                    self.frame_address("x9", slot, words, 0);
                    self.emit("str x0, [x9]");
                }
                for (offset, v) in fields {
                    self.expr(v);
                    self.store_value(&v.ty, slot, words, *offset);
                }
                self.frame_address("x0", slot, words, 0);
            }
            E::Index { base, index } => {
                let Type::Array { element, len } = &base.ty else {
                    unreachable!("checked array base")
                };
                let words = base.ty.words();
                // Snapshot before evaluating the index, which may call code
                // and clobber scratch registers. The frame destination is
                // unique to this expression and lives for this activation.
                let slot = self.scratch(words);
                self.expr(base);
                self.copy_to_frame("x0", slot, words, 0, words);
                self.expr(index);
                // Full unsigned UInt64 check; even u64::MAX is rejected
                // before multiplication, address computation or payload load.
                self.emit(format!("cmp x0, #{}", len));
                self.emit("b.hs .Larithmetic_fail");
                self.imm("x10", (element.words() * 8) as u64);
                self.emit("mul x0, x0, x10");
                self.frame_address("x9", slot, words, 0);
                self.emit("add x0, x9, x0");
                if !e.ty.aggregate() {
                    self.emit("ldr x0, [x0]");
                }
            }
            E::ArrayLength(base) => {
                let Type::Array { len, .. } = &base.ty else {
                    unreachable!("checked array base")
                };
                self.expr(base); // evaluate exactly once, including effects and traps
                self.imm("x0", *len as u64);
            }
            E::Field(base, offset) => {
                self.expr(base);
                if e.ty.aggregate() {
                    self.emit(format!("add x0, x0, #{}", offset * 8));
                } else {
                    self.emit(format!("ldr x0, [x0, #{}]", offset * 8));
                }
            }
            E::Call(id, args) => {
                let result = if e.ty.aggregate() {
                    Some(self.scratch(e.ty.words()))
                } else {
                    None
                };
                for a in args {
                    self.expr(a);
                    if a.ty.aggregate() {
                        let slot = self.scratch(a.ty.words());
                        self.copy_to_frame("x0", slot, a.ty.words(), 0, a.ty.words());
                        self.frame_address("x0", slot, a.ty.words(), 0);
                    }
                    self.push();
                }
                for n in (0..args.len()).rev() {
                    self.pop(&format!("x{n}"));
                }
                if let Some(slot) = result {
                    self.frame_address("x8", slot, e.ty.words(), 0);
                }
                self.emit(format!("bl .Lfn{id}"));
                let tags = self.throwing[*id].clone();
                if !tags.is_empty() {
                    let success = self.label();
                    self.emit(format!("cbz x1, {success}"));
                    // An unexpected returned status may not bind another
                    // nominal error in a surrounding handler.
                    self.check_error_tag(&tags);
                    self.exception_jump();
                    self.mark(&success);
                }
                if let Some(slot) = result {
                    self.frame_address("x0", slot, e.ty.words(), 0);
                }
            }
            E::NominalWrap(v) | E::NominalUnwrap(v) => self.expr(v),
            E::Print(arg) => {
                self.expr(arg);
                let routine = match &arg.ty {
                    Type::Primitive(Primitive::Integer(i)) if i.signed => ".Lprint_int",
                    Type::Primitive(Primitive::Integer(_)) => ".Lprint_uint",
                    Type::Primitive(Primitive::Bool) => ".Lprint_bool",
                    Type::Primitive(Primitive::String) => ".Lprint_string",
                    _ => unreachable!("validated print type"),
                };
                self.emit(format!("bl {routine}"));
                self.emit("mov x0, xzr");
            }
            E::Convert { from, to, value } => {
                self.expr(value);
                self.convert(*from, *to);
            }
            E::Unary(op, v) => {
                self.expr(v);
                match op {
                    Unary::Neg => {
                        self.emit("negs x0, x0");
                        self.emit("b.vs .Larithmetic_fail");
                        self.range(v.ty.integer().unwrap());
                    }
                    Unary::Not => self.emit("eor x0, x0, #1"),
                }
            }
            E::Binary(Bin::And, a, b) => {
                let end = self.label();
                self.expr(a);
                self.emit(format!("cbz x0, {end}"));
                self.expr(b);
                self.mark(&end);
            }
            E::Binary(Bin::Or, a, b) => {
                let end = self.label();
                self.expr(a);
                self.emit(format!("cbnz x0, {end}"));
                self.expr(b);
                self.mark(&end);
            }
            E::Binary(op, a, b) => {
                self.expr(a);
                self.push();
                self.expr(b);
                self.pop("x1"); // lhs=x1, rhs=x0
                let i = a.ty.integer();
                match op {
                    Bin::Add | Bin::Sub | Bin::Mul => {
                        let i = i.unwrap();
                        match op {
                            Bin::Add => {
                                self.emit("adds x0, x1, x0");
                                self.emit(if i.signed {
                                    "b.vs .Larithmetic_fail"
                                } else {
                                    "b.cs .Larithmetic_fail"
                                });
                            }
                            Bin::Sub => {
                                self.emit("subs x0, x1, x0");
                                self.emit(if i.signed {
                                    "b.vs .Larithmetic_fail"
                                } else {
                                    "b.cc .Larithmetic_fail"
                                });
                            }
                            Bin::Mul => {
                                // Full 128-bit multiplication, compare high
                                // limb to sign-extension (signed) or zero.
                                self.emit("mul x2, x1, x0");
                                if i.signed {
                                    self.emit("smulh x3, x1, x0");
                                    self.emit("asr x4, x2, #63");
                                    self.emit("cmp x3, x4");
                                    self.emit("b.ne .Larithmetic_fail");
                                } else {
                                    self.emit("umulh x3, x1, x0");
                                    self.emit("cbnz x3, .Larithmetic_fail");
                                }
                                self.emit("mov x0, x2");
                            }
                            _ => unreachable!(),
                        }
                        self.range(i);
                    }
                    Bin::Div | Bin::Rem => {
                        let i = i.unwrap();
                        // AArch64 division does NOT trap zero or MIN/-1.
                        // Explicitly trap both, including remainder.
                        self.emit("cbz x0, .Larithmetic_fail");
                        if i.signed {
                            let safe = self.label();
                            self.emit("cmn x0, #1");
                            self.emit(format!("b.ne {safe}"));
                            self.imm("x2", i.min() as u64);
                            self.emit("cmp x1, x2");
                            self.emit("b.eq .Larithmetic_fail");
                            self.mark(&safe);
                            self.emit("sdiv x2, x1, x0");
                        } else {
                            self.emit("udiv x2, x1, x0");
                        }
                        if *op == Bin::Rem {
                            self.emit("msub x0, x2, x0, x1");
                        } else {
                            self.emit("mov x0, x2");
                        }
                        self.range(i);
                    }
                    Bin::Eq | Bin::Ne | Bin::Lt | Bin::Le | Bin::Gt | Bin::Ge => {
                        let signed = i.map(|t| t.signed).unwrap_or(true);
                        let cond = match op {
                            Bin::Eq => "eq",
                            Bin::Ne => "ne",
                            Bin::Lt => {
                                if signed {
                                    "lt"
                                } else {
                                    "lo"
                                }
                            }
                            Bin::Le => {
                                if signed {
                                    "le"
                                } else {
                                    "ls"
                                }
                            }
                            Bin::Gt => {
                                if signed {
                                    "gt"
                                } else {
                                    "hi"
                                }
                            }
                            Bin::Ge => {
                                if signed {
                                    "ge"
                                } else {
                                    "hs"
                                }
                            }
                            _ => unreachable!(),
                        };
                        self.emit("cmp x1, x0");
                        self.emit(format!("cset x0, {cond}"));
                    }
                    Bin::And | Bin::Or => unreachable!(),
                }
            }
        }
    }
}

// Private single-threaded 128-cell arena. No system allocator or syscall.
// Only 1..128 handles are valid; the compiler's zero sentinel is never
// accepted at explicit extraction. Historical handles do not have generations.
const ARENA_RUNTIME: &str = r#"
.Larena_allocate:
  mov x10, xzr
  adrp x9, .Larena_occupied
  add x9, x9, :lo12:.Larena_occupied
.Larena_scan:
  cmp x10, #128
  b.hs .Larena_exhausted
  ldrb w11, [x9, x10]
  cbz w11, .Larena_found
  cmp w11, #1
  b.ne .Larena_invalid
  add x10, x10, #1
  b .Larena_scan
.Larena_found:
  adrp x11, .Larena_data
  add x11, x11, :lo12:.Larena_data
  str x0, [x11, x10, lsl #3]
  mov w12, #1
  strb w12, [x9, x10]
  add x0, x10, #1
  ret
.Larena_extract:
  cbz x0, .Larena_invalid
  cmp x0, #128
  b.hi .Larena_invalid
  sub x10, x0, #1
  adrp x9, .Larena_occupied
  add x9, x9, :lo12:.Larena_occupied
  ldrb w11, [x9, x10]
  cmp w11, #1
  b.ne .Larena_invalid
  adrp x11, .Larena_data
  add x11, x11, :lo12:.Larena_data
  ldr x0, [x11, x10, lsl #3]
  str xzr, [x11, x10, lsl #3]
  strb wzr, [x9, x10]
  ret
.Larena_invalid:
  mov x0, #71
  b .Lexit
.Larena_exhausted:
  mov x0, #72
  b .Lexit
"#;

// Linux AArch64 syscall ABI: x8 syscall, x0..x5 arguments, x0 result.
// Only this routine calls write, always on literal fd 1. AArch64 LE
// immutable strings are [u64 length][UTF-8 bytes], like the x86 representation.
const IO_RUNTIME: &str = r#"
.Lwrite_stdout:
  cbz x2, .Lwrite_done
.Lwrite_again:
  mov x0, #1
  mov x8, #64
  svc #0
  cmn x0, #4
  b.eq .Lwrite_again
  cmp x0, #0
  b.le .Lio_fail
  cmp x0, x2
  b.hi .Lio_fail
  add x1, x1, x0
  sub x2, x2, x0
  cbnz x2, .Lwrite_again
.Lwrite_done:
  ret

.Lprint_string:
  stp x29, x30, [sp, #-16]!
  mov x29, sp
  ldr x2, [x0]
  add x1, x0, #8
  bl .Lwrite_stdout
  adrp x1, .Lnewline
  add x1, x1, :lo12:.Lnewline
  mov x2, #1
  bl .Lwrite_stdout
  ldp x29, x30, [sp], #16
  ret

.Lprint_bool:
  cbz x0, .Lprint_false
  adrp x1, .Ltrue
  add x1, x1, :lo12:.Ltrue
  mov x2, #5
  b .Lwrite_stdout
.Lprint_false:
  adrp x1, .Lfalse
  add x1, x1, :lo12:.Lfalse
  mov x2, #6
  b .Lwrite_stdout

.Lprint_int:
  stp x29, x30, [sp, #-16]!
  mov x29, sp
  sub sp, sp, #32
  mov x3, x0
  mov x4, xzr
  cmp x3, #0
  b.ge .Lprint_digits
  mov x4, #1
  // MIN magnitude wraps to 2^63 as an unsigned value; intentional.
  neg x3, x3
  b .Lprint_digits

.Lprint_uint:
  stp x29, x30, [sp, #-16]!
  mov x29, sp
  sub sp, sp, #32
  mov x3, x0
  mov x4, xzr

.Lprint_digits:
  add x1, sp, #31
  mov w5, #10
  strb w5, [x1]
  mov x6, #10
.Ldigit:
  udiv x7, x3, x6
  msub x5, x7, x6, x3
  add w5, w5, #48
  strb w5, [x1, #-1]!
  mov x3, x7
  cbnz x3, .Ldigit
  cbz x4, .Ldigits_done
  mov w5, #45
  strb w5, [x1, #-1]!
.Ldigits_done:
  add x2, sp, #32
  sub x2, x2, x1
  bl .Lwrite_stdout
  mov sp, x29
  ldp x29, x30, [sp], #16
  ret
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heap_access_target_rejects_forged_root_payload_and_rhs(){
        let manifest=crate::manifest::Manifest::parse("[security]\ndefault=\"deny\"\n[memory.heap]\npages=1\n").unwrap();
        let parse=|src|crate::check_with_manifest(src,Some(&manifest)).unwrap();
        let base=parse("import std.heap fn main(){var h=heap.box(1) let before=heap.peek(h) heap.replace(h,2) let after=heap.peek(h) let n=heap.unbox(h)}");
        assert!(base.heap_access && generate(&base).is_ok());
        let owner=Type::HeapBox(Box::new(Type::INT));
        for i in 0..13{
            let mut p=base.clone();
            let f=&mut p.functions[p.main];
            let replacement=f.body[2].clone();
            match i {
                0=>p.heap_access=false,
                1=>p.heap_pages=None,
                2=>{let S::Store(_,e)=&mut f.body[1] else{panic!()};e.kind=E::HeapPeek(usize::MAX);},
                3=>{let S::Store(_,e)=&mut f.body[1] else{panic!()};e.ty=Type::BOOL;},
                4=>{let S::Store(_,e)=&mut f.body[1] else{panic!()};e.kind=E::HeapPeek(1);},
                5=>{let S::Expr(e)=&mut f.body[2] else{panic!()};let E::HeapReplace{slot,..}=&mut e.kind else{panic!()};*slot=1;},
                6=>{let S::Expr(e)=&mut f.body[2] else{panic!()};let E::HeapReplace{value,..}=&mut e.kind else{panic!()};**value=Expr{ty:Type::BOOL,kind:E::Bool(true)};},
                7=>{let S::Expr(e)=&mut f.body[2] else{panic!()};let E::HeapReplace{value,..}=&mut e.kind else{panic!()};**value=Expr{ty:Type::INT,kind:E::HeapUnbox(Box::new(Expr{ty:owner.clone(),kind:E::MoveLocal(0)}))};},
                8=>{let S::Expr(e)=replacement else{panic!()};f.body[2]=S::Return(Some(e));f.body.truncate(3);},
                9=>{f.body.swap(2,4);},
                10=>{let S::Expr(e)=&mut f.body[2] else{panic!()};e.ty=Type::INT;},
                11=>{f.name="main::<Int>".into();},
                12=>p.gc_pages=Some(1),
                _=>unreachable!()
            }
            f.scratch=ir::scratch_words(&f.body);
            assert!(generate(&p).is_err(),"heap access mutation {i}");
        }
        let mut p=parse("import std.heap fn main(){let h=heap.box(1)}");
        p.heap_access=true;assert!(generate(&p).is_err());
        let mut p=parse("import std.heap fn peek(h:HeapBox<Int>)->Int{return heap.peek(h)} fn main(){let x=heap.box(1) let y=peek(x)}");
        let f=p.functions.iter_mut().find(|f|f.name=="peek").unwrap();
        f.body.insert(0,S::Expr(Expr{ty:Type::Unit,kind:E::HeapReplace{slot:0,value:Box::new(Expr{ty:Type::INT,kind:E::Int(9)})}}));
        f.scratch=ir::scratch_words(&f.body);
        assert!(generate(&p).is_err(),"replacement of immutable incoming owner");
        let mut p=parse("import std.heap fn main(){var a=heap.box(true) heap.replace(a,false)}");
        let f=&mut p.functions[p.main];
        let S::Expr(e)=&mut f.body[1] else{panic!()};let E::HeapReplace{value,..}=&mut e.kind else{panic!()};
        **value=Expr{ty:Type::BOOL,kind:E::Binary(crate::ast::Bin::Or,Box::new(Expr{ty:Type::BOOL,kind:E::Bool(true)}),Box::new(Expr{ty:Type::BOOL,kind:E::HeapUnbox(Box::new(Expr{ty:Type::HeapBox(Box::new(Type::BOOL)),kind:E::MoveLocal(0)}))}))};
        f.scratch=ir::scratch_words(&f.body);
        assert!(generate(&p).is_err(),"conditional RHS consumption");
    }

    #[test]
    fn heap_transfer_target_rejects_forged_signature_move_and_cleanup(){
        let manifest=crate::manifest::Manifest::parse("[security]\ndefault=\"deny\"\n[memory.heap]\npages=1\n").unwrap();
        let parse=|src|crate::check_with_manifest(src,Some(&manifest)).unwrap();
        let base=parse("import std.heap fn pass(h:HeapBox<Int>)->HeapBox<Int>{let other=heap.box(9) return h} fn main(){let x=heap.box(1) let y=pass(x) let v=heap.unbox(y)}");
        assert!(base.heap_transfer && generate(&base).is_ok());
        let id=base.functions.iter().position(|f|f.name=="pass").unwrap();
        for i in 0..12{
            let mut p=base.clone();
            let f=&mut p.functions[id];
            match i {
                0=>p.heap_transfer=false,
                1=>p.heap_pages=None,
                2=>{f.heap_slots.remove(0);},
                3=>{f.name="pass::<Int>".into();},
                4=>{let S::Return(Some(e))=f.body.last_mut().unwrap() else{panic!()};e.kind=E::Local(0);},
                5=>{let S::Store(_,e)=f.body[0].clone() else{panic!()};f.body.insert(0,S::Store(0,e));},
                6=>{f.body.insert(1,S::DropArenaSlots(vec![0]));},
                7=>{f.args[0]=Type::HeapBox(Box::new(Type::BOOL));},
                8=>{f.result=Type::HeapBox(Box::new(Type::BOOL));},
                9=>{p.gc_pages=Some(1);},
                10=>{let S::Store(_,e)=&mut p.functions[p.main].body[1] else{panic!()};let E::Call(_,args)=&mut e.kind else{panic!()};args[0].kind=E::Local(0);},
                11=>{let S::Store(_,e)=&p.functions[p.main].body[1] else{panic!()};let e=e.clone();p.functions[p.main].body.insert(2,S::Expr(e));},
                _=>unreachable!()
            }
            assert!(generate(&p).is_err(),"heap transfer mutation {i}");
        }
        let mut p=parse("import std.heap fn main(){let x=heap.box(1)}");
        p.heap_transfer=true;
        assert!(generate(&p).is_err());
    }

    #[test]
    fn owned_heap_target_rejects_bad_metadata_width_scope_and_local_owner_signature(){
        let manifest=crate::manifest::Manifest::parse("[security]\ndefault=\"deny\"\n[memory.heap]\npages=1\n").unwrap();
        let parse=|src|crate::check_with_manifest(src,Some(&manifest)).unwrap();
        let initial=parse("import std.heap fn main(){let outer=heap.box(1) if true{let inner=heap.box(2)} let x=heap.unbox(outer)}");
        assert!(uses_heap(&initial)&&!uses_arena(&initial));
        assert!(generate(&initial).is_ok());
        for i in 0..14{
            let mut p=initial.clone();let f=&mut p.functions[p.main];
            match i{
                0=>p.heap_pages=None,
                1=>p.heap_pages=Some(0),
                2=>p.heap_pages=Some(17),
                3=>f.heap_slots.clear(),
                4=>f.heap_slots.push(f.heap_slots[0]),
                5=>f.heap_slots.push(usize::MAX),
                6=>{let S::If(_,yes,_)=&mut f.body[1] else{panic!()};yes.pop();},
                7=>{let S::If(_,yes,_)=&mut f.body[1] else{panic!()};let S::DropArenaSlots(drops)=yes.last_mut().unwrap() else{panic!()};drops.push(0);},
                8=>{let S::If(_,yes,_)=&mut f.body[1] else{panic!()};yes.push(S::Expr(Expr{ty:Type::INT,kind:E::Int(2)}));},
                9=>{let S::Store(_,e)=&mut f.body[0] else{panic!()};e.ty=Type::HeapBox(Box::new(Type::BOOL));},
                10=>{let S::Store(_,e)=&mut f.body[2] else{panic!()};e.ty=Type::BOOL;},
                11=>{let S::Store(_,e)=&f.body[0] else{panic!()};f.body[0]=S::Expr(e.clone());},
                12=>{let S::Store(_,e)=&mut f.body[0] else{panic!()};e.ty=Type::HeapBox(Box::new(Type::Enum{name:"Invalid".into(),words:1}));},
                13=>f.scratch=0,
                _=>unreachable!()
            }
            assert!(generate(&p).is_err(),"heap mutation {i}");
        }
        let original=parse("import std.heap fn f(x:Int)->Int{return x} fn main(){let h=heap.box(1)}");
        let id=original.functions.iter().position(|f|f.name=="f").unwrap();
        let mut p=original.clone();p.functions[id].args[0]=Type::HeapBox(Box::new(Type::INT));
        assert!(generate(&p).is_err());
        let mut p=original.clone();p.functions[id].result=Type::HeapBox(Box::new(Type::INT));
        assert!(generate(&p).is_err());
        for source in [
            "import std.heap fn main(){let h=heap.box(1) let a=allocate(1)}",
            "import std.heap fn main(){let h=heap.box(1) let a=own(1)}",
            "import std.heap fn f(x:&Int){} fn main(){let h=heap.box(1) let x=1 f(&x)}",
            "import std.heap fn f(x:Bool)->Bool ensures result==x{return x} fn main(){let h=heap.box(1)}",
        ]{
            let p=parse(source);assert!(generate(&p).is_err(),"{source}");
        }
    }

    #[test]
    fn finite_target_replays_metadata_and_rejects_mutated_model(){
        let src="fn inc(x:UInt8)->UInt8 requires x<255 ensures result>x{return x+1} fn main(){let y=inc(UInt8(254))}";
        let original=crate::check(src).unwrap();
        let f=original.functions.iter().position(|f|f.name=="inc").unwrap();
        assert!(generate(&original).unwrap().contains("cbz x0, .Lcontract_fail"));
        for mutation in 0..17 {
            let mut p=original.clone();
            match mutation {
                0=>p.proofs.clear(),
                1=>p.proofs.push(p.proofs[0].clone()),
                2=>p.proofs[0].function="missing".into(),
                3=>p.proofs[0].return_type=Type::BOOL,
                4=>p.proofs[0].parameters[0].1=Type::BOOL,
                5=>p.proofs[0].valuations+=1,
                6=>p.proofs[0].admitted-=1,
                7=>p.proofs[0].excluded+=1,
                8=>p.proofs[0].requires_evaluated_nodes+=1,
                9=>p.proofs[0].expression_nodes+=1,
                10=>p.proofs[0].evaluated_nodes-=1,
                11=>p.proofs[0].finite_postcondition=None,
                12=>p.proofs[0].finite_postcondition=Some(Expr{ty:Type::BOOL,kind:E::Bool(false)}),
                13=>p.functions[f].requires=None,
                14=>p.functions[f].requires=Some(Expr{ty:Type::BOOL,kind:E::Bool(true)}),
                15=>p.functions[f].requires=Some(Expr{ty:Type::BOOL,kind:E::Local(1)}),
                16=>{let S::Return(Some(e))=&mut p.functions[f].body[0] else{panic!()};e.kind=E::Local(0);},
                _=>unreachable!()
            }
            assert!(generate(&p).is_err(),"mutated model {mutation}");
        }
        for src in [
            "fn v(x:UInt8)->UInt8 ensures result==x{return x} fn main(){let y=take(own(1))}",
            "fn v(x:UInt8)->UInt8 ensures result==x{return x} fn main(){let y=extract(allocate(1))}",
            "fn v(x:UInt8)->UInt8 ensures result==x{return x} fn unused(x:&Int)->Int{return *x} fn main(){}",
            "fn v(x:UInt8)->UInt8 ensures result==x{return x} type E=distinct Int fn main(){try{throw E(1)}catch E{}}",
            "fn v(x:UInt64)->UInt64 requires x<5 ensures result==x{return x} fn main(){}",
        ]{
            let p=crate::check(src).unwrap();assert!(generate(&p).is_err(),"{src}");
        }
    }

    #[test]
    fn exception_target_rejects_invalid_nominal_effects_and_binding_ir() {
        fn rejected(p: &ir::Program) {
            assert!(validate(p).is_err());
            assert!(generate(p).is_err());
        }
        let original=crate::check("type A=distinct Int type B=distinct Int fn fail() throws A{throw A(1)} fn main(){let outer=0 try{fail()}catch A as e{let n=unwrap(e)}}").unwrap();
        assert!(uses_exceptions(&original));
        assert!(generate(&original).is_ok());
        assert_eq!(original.error_types.len(), 2);
        let main = original.main;
        let fail = original
            .functions
            .iter()
            .position(|f| f.name == "fail")
            .unwrap();
        for mutation in 0..10 {
            let mut p = original.clone();
            match mutation {
                0 => p.error_types.swap(0, 1),
                1 => p.error_types[0] = Type::INT,
                2 => p.functions[fail].throws.clear(), // undeclared actual effect
                3 => p.functions[fail].throws.push(1), // duplicate
                4 => p.functions[fail].throws[0] = 0,
                5 => {
                    let S::Throw(tag, _) = &mut p.functions[fail].body[0] else {
                        panic!()
                    };
                    *tag = 2;
                }
                6..=9 => {
                    let S::Try(_, catches, _, range) = &mut p.functions[main].body[1] else {
                        panic!()
                    };
                    match mutation {
                        6 => catches[0].tag = 2, // impossible catch
                        7 => catches.push(catches[0].clone()),
                        8 => range.end = usize::MAX,
                        9 => catches[0].binding = Some(0), // out-of-range outer slot
                        _ => unreachable!(),
                    }
                }
                _ => unreachable!(),
            }
            rejected(&p);
        }
        // A nominal catch binding is exact one-word immutable storage.
        let mut p = original.clone();
        let S::Try(_, catches, _, _) = &mut p.functions[main].body[1] else {
            panic!()
        };
        let slot = catches[0].binding.unwrap();
        let S::Store(dst, _) = &mut catches[0].body[0] else {
            panic!()
        };
        *dst = slot;
        rejected(&p);

        // Declared-but-unraised error remains an exact valid catch Type.
        let p=crate::check("type A=distinct UInt64 fn ok()->Int throws A{return 1} fn main(){try{let n=ok()}catch A as e{let v=unwrap(e)}}").unwrap();
        assert!(generate(&p).is_ok());
        let mut p = original.clone();
        let S::Try(_, catches, _, _) = &p.functions[main].body[1] else {
            panic!()
        };
        let slot = catches[0].binding.unwrap();
        p.functions[main].body.push(S::Expr(Expr {
            ty: p.error_types[0].clone(),
            kind: E::Local(slot),
        }));
        rejected(&p); // catch-local root cannot escape lexical handler.

        let p = crate::check(
            "type A=distinct Int fn main(){let a=take(own(1)) try{throw A(1)}catch A{}}",
        )
        .unwrap();
        rejected(&p);
        let p = crate::check(
            "type A=distinct Int fn main(){let a=extract(allocate(1)) try{throw A(1)}catch A{}}",
        )
        .unwrap();
        assert!(generate(&p).is_ok());
        let p = crate::check("type A=distinct Int fn main(){try{throw A(1)}catch A{} finally{}}")
            .unwrap();
        assert!(uses_finally(&p));
        assert!(generate(&p).is_ok());

        let pure = crate::check("type A=distinct Int fn main(){let a=A(7)}").unwrap();
        assert!(!uses_exceptions(&pure));
        assert!(generate(&pure).is_ok());
    }

    #[test]
    fn finalizer_target_rejects_bad_pending_metadata_and_escaping_control() {
        fn rejected(p: &ir::Program) {
            assert!(validate(p).is_err());
            assert!(generate(p).is_err());
        }
        let original = crate::check(
            "type E=distinct Int fn main(){var n=1 try{throw E(2)}catch E as e{n=unwrap(e)}finally{n+=1}}"
        ).unwrap();
        assert!(uses_finally(&original));
        assert!(generate(&original).is_ok());
        let main = original.main;
        for mutation in 0..9 {
            let mut p = original.clone();
            let f = &mut p.functions[main];
            let S::Try(body, catches, Some(finalizer), range) = &mut f.body[1] else { panic!() };
            match mutation {
                0 => finalizer.kind_slot = usize::MAX,
                1 => finalizer.payload_slot = finalizer.kind_slot,
                2 => finalizer.tag_slot = f.locals,
                3 => catches[0].binding = Some(finalizer.kind_slot),
                4 => { let S::Store(_, e) = &finalizer.body[0] else { panic!() };
                       body.insert(0, S::Store(finalizer.payload_slot,e.clone())); },
                5 => finalizer.body.push(S::Return(None)),
                6 => finalizer.body.push(S::If(Expr {ty: Type::BOOL, kind:E::Bool(false)},vec![S::Return(None)],vec![])),
                7 => { let S::Throw(tag,e) = &body[0] else {panic!()};
                       finalizer.body.push(S::Throw(*tag,e.clone())); },
                8 => { range.end=0; finalizer.kind_slot=0; finalizer.payload_slot=1; finalizer.tag_slot=2; catches.clear(); },
                _ => unreachable!(),
            }
            rejected(&p);
        }
        let mut p = crate::check("fn main(){try{}finally{}}").unwrap();
        let S::Try(_, _, finalizer, _) = &mut p.functions[p.main].body[0] else {panic!()};
        *finalizer=None;
        rejected(&p);
    }

    #[test]
    fn exceptional_heap_rejects_inexact_region_and_affine_temporary_ir() {
        fn reject(p:&ir::Program) {
            assert!(validate(p).is_err());
            assert!(generate(p).is_err());
        }
        let manifest=crate::manifest::Manifest::parse("[security]\ndefault=\"deny\"\n[memory.heap]\npages=1\n").unwrap();
        let initial=crate::check_with_manifest("import std.heap type E=distinct Int fn boom()->Int throws E{throw E(7)} fn main(){let outer=heap.box(1) try{let a=heap.box(2) let n=boom()}catch E{let b=heap.box(3)}finally{let c=heap.box(4)} let z=heap.unbox(outer)}",Some(&manifest)).unwrap();
        assert!(uses_heap(&initial) && !uses_arena(&initial) && uses_finally(&initial));
        assert!(generate(&initial).is_ok());
        let main=initial.main;
        for mutation in 0..9 {
            let mut p=initial.clone();
            let f=&mut p.functions[main];
            let S::Store(outer,owner)=&f.body[0] else {panic!()};
            let outer=*outer;let owner=owner.clone();
            let S::Try(body,catches,Some(finalizer),range)=&mut f.body[1] else {panic!()};
            match mutation {
                0=>range.start=outer,
                1=>range.start+=1,
                2=> {let S::Store(_,value)=&body[0] else {panic!()};body.insert(0,S::Expr(value.clone()));},
                3=> {let S::Store(_,value)=&mut body[0] else {panic!()};let E::HeapAllocate(v)=&mut value.kind else {panic!()};v.kind=E::Call(0,vec![]);},
                4=> {assert!(matches!(catches[0].body.pop(),Some(S::DropArenaSlots(_))));},
                5=> {assert!(matches!(finalizer.body.pop(),Some(S::DropArenaSlots(_))));},
                6=> {body.insert(0,S::DropArenaSlots(vec![outer]));},
                7=> {finalizer.body.insert(0,S::Store(outer,owner));},
                8=> {let S::Store(slot,_)=&body[0] else {panic!()};let slot=*slot;
                    finalizer.body.insert(0,S::DropArenaSlots(vec![slot]));},
                _=>unreachable!(),
            }
            reject(&p);
        }
        let p=crate::check_with_manifest("import std.heap fn main(){try{let x=heap.unbox(heap.box(1))}finally{let y=heap.unbox(heap.box(2))}}",Some(&manifest)).unwrap();
        assert!(uses_heap(&p));
        assert!(generate(&p).is_ok());
    }

    #[test]
    fn exceptional_arena_rejects_inexact_region_and_affine_temporary_ir() {
        fn reject(p:&ir::Program) {
            assert!(validate(p).is_err());
            assert!(generate(p).is_err());
        }
        let initial=crate::check("type E=distinct Int fn boom()->Int throws E{throw E(7)} fn main(){let outer=allocate(1) try{let a=allocate(2) let n=boom()}catch E{let b=allocate(3)}finally{let c=allocate(4)} drop(outer)}").unwrap();
        assert!(uses_arena(&initial) && uses_finally(&initial));
        assert!(generate(&initial).is_ok());
        let main=initial.main;
        for mutation in 0..9 {
            let mut p=initial.clone();
            let f=&mut p.functions[main];
            let S::Store(outer,owner)=&f.body[0] else {panic!()};
            let outer=*outer;let owner=owner.clone();
            let S::Try(body,catches,Some(finalizer),range)=&mut f.body[1] else {panic!()};
            match mutation {
                0=>range.start=outer,
                1=>range.start+=1,
                2=> {let S::Store(_,value)=&body[0] else {panic!()};body.insert(0,S::Expr(value.clone()));},
                3=> {let S::Store(_,value)=&mut body[0] else {panic!()};let E::ArenaAllocate(v)=&mut value.kind else {panic!()};v.kind=E::Call(0,vec![]);},
                4=> {assert!(matches!(catches[0].body.pop(),Some(S::DropArenaSlots(_))));},
                5=> {assert!(matches!(finalizer.body.pop(),Some(S::DropArenaSlots(_))));},
                6=> {body.insert(0,S::DropArenaSlots(vec![outer]));},
                7=> {finalizer.body.insert(0,S::Store(outer,owner));},
                8=> {let S::Store(slot,_)=&body[0] else {panic!()};let slot=*slot;
                    finalizer.body.insert(0,S::DropArenaSlots(vec![slot]));},
                _=>unreachable!(),
            }
            reject(&p);
        }
        let p=crate::check("fn main(){try{drop(allocate(1))}finally{drop(allocate(2))}}").unwrap();
        assert!(uses_arena(&p));
        assert!(generate(&p).is_ok());
    }

    #[test]
    fn arena_target_rejects_bad_owner_metadata_and_scope_cleanup() {
        fn rejected(p: &ir::Program) {
            assert!(validate(p).is_err());
            assert!(generate(p).is_err());
        }
        let original =
            crate::check("fn main(){var n=allocate(1) let a=extract(n) n=allocate(2) drop(n)}")
                .unwrap();
        assert!(uses_arena(&original));
        assert!(generate(&original).is_ok());
        let main = original.main;
        for mutation in 0..5 {
            let mut p = original.clone();
            let f = &mut p.functions[main];
            match mutation {
                0 => f.arena_slots.clear(),
                1 => f.arena_slots.push(f.arena_slots[0]),
                2 => f.arena_slots.push(usize::MAX),
                3 => f.arena_slots.push(1), // ordinary scalar slot
                4 => {
                    let S::Store(_, e) = &mut f.body[0] else {
                        panic!()
                    };
                    let E::ArenaAllocate(v) = &mut e.kind else {
                        panic!()
                    };
                    **v = Expr {
                        ty: Type::BOOL,
                        kind: E::Bool(true),
                    };
                }
                _ => unreachable!(),
            }
            rejected(&p);
        }
        let mut p = crate::check("fn main(){if true{let a=allocate(1)}else{let b=2}}").unwrap();
        assert!(generate(&p).is_ok());
        let S::If(_, yes, no) = &mut p.functions[p.main].body[0] else {
            panic!()
        };
        let S::Store(arena_slot, _) = yes[0] else {
            panic!()
        };
        let S::Store(slot, _) = &mut no[0] else {
            panic!()
        };
        *slot = arena_slot; // mutually exclusive paths may not alias cleanup metadata
        rejected(&p);

        let mut p = crate::check("fn main(){var i=0 while i<3{let a=allocate(i) i+=1}}").unwrap();
        assert!(generate(&p).is_ok());
        let S::While(_, body) = &mut p.functions[p.main].body[1] else {
            panic!()
        };
        assert!(matches!(body.last(), Some(S::DropArenaSlots(_))));
        body.pop();
        rejected(&p);

        let mut p = crate::check("fn main(){let b=0 if true{let a=allocate(1)}}").unwrap();
        let S::If(_, yes, _) = &mut p.functions[p.main].body[1] else {
            panic!()
        };
        let S::DropArenaSlots(slots) = yes.last_mut().unwrap() else {
            panic!()
        };
        slots[0] = 0; // non-arena scalar
        rejected(&p);

        let pure = crate::check("fn main(){let x=own(42) let n=take(x)}").unwrap();
        assert!(!uses_arena(&pure));
        let asm = generate(&pure).unwrap();
        assert!(!asm.contains(".Larena_data:") && !asm.contains("mov x8, #92"));
        let temporary = crate::check("fn main(){let a=extract(allocate(42))}").unwrap();
        assert!(uses_arena(&temporary));
        let asm = generate(&temporary).unwrap();
        assert!(asm.contains(".Larena_data:") && asm.contains("mov x8, #92"));
    }

    #[test]
    fn affine_owner_target_gate_rejects_copy_reuse_and_invalid_flow() {
        fn rejected(p: &ir::Program) {
            assert!(validate(p).is_err());
            assert!(generate(p).is_err());
        }
        let original = crate::check("fn main(){let a=own(7) let b=a let n=take(b)}").unwrap();
        assert!(generate(&original).is_ok());
        let main = original.main;
        for mutation in 0..4 {
            let mut p = original.clone();
            match mutation {
                0 => {
                    let S::Store(_, expr) = &mut p.functions[main].body[1] else {
                        panic!()
                    };
                    expr.kind = E::Local(0);
                }
                1 => {
                    let S::Store(_, expr) = &mut p.functions[main].body[2] else {
                        panic!()
                    };
                    let E::NominalUnwrap(child) = &mut expr.kind else {
                        panic!()
                    };
                    child.kind = E::MoveLocal(0); // the original owner was moved
                }
                2 => {
                    let S::Store(_, expr) = &mut p.functions[main].body[0] else {
                        panic!()
                    };
                    expr.ty = Type::Owned(Box::new(Type::BOOL));
                }
                3 => {
                    let S::Store(_, expr) = &mut p.functions[main].body[1] else {
                        panic!()
                    };
                    expr.ty = Type::INT;
                }
                _ => unreachable!(),
            }
            rejected(&p);
        }
        let mut p =
            crate::check("fn main(){var a=own(1) if true{let v=take(a) a=own(2)} let n=take(a)}")
                .unwrap();
        assert!(generate(&p).is_ok());
        let S::If(_, yes, _) = &mut p.functions[p.main].body[1] else {
            panic!()
        };
        yes.pop(); // one continuing path no longer reinitializes
        rejected(&p);

        let mut p = crate::check(
            "fn main(){var a=own(1) while false{let v=take(a) a=own(2)} let n=take(a)}",
        )
        .unwrap();
        assert!(generate(&p).is_ok());
        let S::While(_, body) = &mut p.functions[p.main].body[1] else {
            panic!()
        };
        body.pop();
        rejected(&p);

        let mut p = crate::check("fn main(){let a=own(true) while false{} let n=take(a)}").unwrap();
        let S::While(condition, _) = &mut p.functions[p.main].body[1] else {
            panic!()
        };
        condition.kind = E::NominalUnwrap(Box::new(Expr {
            ty: Type::Owned(Box::new(Type::BOOL)),
            kind: E::MoveLocal(0),
        }));
        rejected(&p);

        let mut p =
            crate::check("fn main(){let a=own(true) let b=false && take(own(true)) let n=take(a)}")
                .unwrap();
        let S::Store(_, expr) = &mut p.functions[p.main].body[1] else {
            panic!()
        };
        let E::Binary(_, _, rhs) = &mut expr.kind else {
            panic!()
        };
        let E::NominalUnwrap(owner) = &mut rhs.kind else {
            panic!()
        };
        owner.kind = E::MoveLocal(0);
        rejected(&p);

        let mut p=crate::check("enum E{A B} fn main(){var a=own(1) match E.A(){A=>{let n=take(a) a=own(2)} B=>{}} let v=take(a)}").unwrap();
        assert!(generate(&p).is_ok());
        let S::Match(_, arms) = &mut p.functions[p.main].body[1] else {
            panic!()
        };
        arms[0].body.pop();
        rejected(&p);

        let mut p = crate::check("struct P{x:Int} fn main(){let p=P(x:1)}").unwrap();
        let S::Store(_, expr) = &mut p.functions[p.main].body[0] else {
            panic!()
        };
        let E::Construct(fields) = &mut expr.kind else {
            panic!()
        };
        let payload = fields[0].1.clone();
        fields[0].1 = Expr {
            ty: Type::Owned(Box::new(Type::INT)),
            kind: E::NominalWrap(Box::new(payload)),
        };
        rejected(&p);

        let mut p =
            crate::check("fn read(a:&Int)->Int{return *a} fn main(){let a=1 let b=read(&a)}")
                .unwrap();
        let f = p.functions.iter_mut().find(|f| f.name == "read").unwrap();
        f.args[0] = Type::Reference {
            mutable: false,
            pointee: Box::new(Type::Owned(Box::new(Type::INT))),
        };
        rejected(&p);
    }

    #[test]
    fn local_loans_target_reconstructs_exact_roots_and_replays_liveness(){
        let original=crate::check("fn main(){var x=1 var y=2 let r=&mut x; *r=3 let n=*r x=4 let s=&y let m=*s}").unwrap();
        assert!(uses_local_loans(&original));assert!(generate(&original).is_ok());
        for mutation in 0..12 {
            let mut p=original.clone();let f=&mut p.functions[p.main];
            let S::Store(root,_)=f.body[0] else{panic!()};let S::Store(r,ref loan)=f.body[2] else{panic!()};
            let loan=loan.clone();
            match mutation{
                0=>{let S::Store(_,e)=&mut f.body[2] else{panic!()};e.kind=E::Borrow{slot:usize::MAX,mutable:true};}
                1=>{let S::Store(_,e)=&mut f.body[2] else{panic!()};e.kind=E::Borrow{slot:root,mutable:false};}
                2=>{let S::Store(_,e)=&mut f.body[2] else{panic!()};e.kind=E::Local(root);}
                3=>{let S::Store(slot,_)=&mut f.body[2] else{panic!()};*slot=root;}
                4=>{f.body.insert(3,S::Store(r,loan));}
                5=>{let S::Store(_,e)=&f.body[0] else{panic!()};f.body.insert(3,S::Store(root,e.clone()));}
                6=>{f.body.insert(3,S::Store(f.locals-1,Expr{ty:Type::INT,kind:E::Local(root)}));}
                7=>{let S::Store(_,e)=&mut f.body[4] else{panic!()};e.kind=E::Deref(usize::MAX);}
                8=>{let S::Store(_,e)=&mut f.body[6] else{panic!()};e.kind=E::Borrow{slot:r,mutable:false};}
                9=>{let S::Store(_,e)=&f.body[0] else{panic!()};f.body.insert(3,S::Store(r,e.clone()));}
                10=>{let S::Store(_,e)=&mut f.body[2] else{panic!()};e.ty=Type::Reference{mutable:true,pointee:Box::new(Type::BOOL)};}
                11=>{let S::Store(slot,_)=&mut f.body[2] else{panic!()};*slot=usize::MAX;}
                _=>unreachable!()
            }
            assert!(generate(&p).is_err(),"accepted loan mutation {mutation}");
        }
        let valid=crate::check("struct P{a:Int b:Int} fn main(){var p=P(a:1,b:2) let x=3 let r=&x let n=*r}").unwrap();
        let mut p=valid.clone();let S::Store(_,e)=&mut p.functions[p.main].body[2] else{panic!()};e.kind=E::Borrow{slot:1,mutable:false};
        assert!(generate(&p).is_err());
        let valid=crate::check("type E=distinct Int fn main(){var x=1 let r=&x try{throw E(1)}catch E as e{let n=*r}finally{let m=*r}}").unwrap();
        assert!(generate(&valid).is_ok());
        let mut p=valid.clone();let S::Try(_,cs,_,_)=&mut p.functions[p.main].body[2] else{panic!()};cs[0].binding=Some(1);
        assert!(generate(&p).is_err());
        let mut p=valid.clone();let S::Try(_,_,Some(fin),_)=&mut p.functions[p.main].body[2] else{panic!()};fin.kind_slot=1;
        assert!(generate(&p).is_err());
        let valid=crate::check("fn main(){var x=1 let r=&x let y=*r}").unwrap();
        let mut p=valid.clone();let f=&mut p.functions[p.main];let S::Store(_,e)=&f.body[1] else{panic!()};let e=e.clone();
        for i in 0..64{f.body.push(S::Store(f.locals+i,e.clone()));}
        f.locals+=64;assert!(generate(&p).is_err());
    }

    #[test]
    fn call_scoped_borrow_target_gate_rejects_malformed_reference_ir() {
        fn rejected(p: &ir::Program) {
            assert!(validate(p).is_err());
            assert!(generate(p).is_err());
        }
        let original = crate::check(
            "fn update(a:&mut Int,b:&Int){*a=*b} fn main(){var a=1 let b=2 update(&mut a,&b)}",
        )
        .unwrap();
        assert!(generate(&original).is_ok());
        let main = original.main;
        let update = original
            .functions
            .iter()
            .position(|f| f.name == "update")
            .unwrap();
        for mutation in 0..10 {
            let mut p = original.clone();
            match mutation {
                0..=4 => {
                    let S::Expr(expr) = &mut p.functions[main].body[2] else {
                        panic!()
                    };
                    let E::Call(_, args) = &mut expr.kind else {
                        panic!()
                    };
                    let E::Borrow { slot: root, .. } = args[0].kind else {
                        panic!()
                    };
                    match mutation {
                        0 => {
                            args[1].kind = E::Borrow {
                                slot: root,
                                mutable: false,
                            }
                        }
                        1 => {
                            args[0].kind = E::Borrow {
                                slot: root,
                                mutable: false,
                            }
                        }
                        2 => {
                            args[0].kind = E::Borrow {
                                slot: usize::MAX,
                                mutable: true,
                            }
                        }
                        3 => args[0].kind = E::Local(root),
                        4 => p.functions[main].body[2] = S::Store(2, args[0].clone()),
                        _ => unreachable!(),
                    }
                }
                5..=8 => {
                    let S::StoreRef(slot, expr) = &mut p.functions[update].body[0] else {
                        panic!()
                    };
                    match mutation {
                        5 => *slot = 1, // shared parameter
                        6 => {
                            expr.ty = Type::BOOL;
                            expr.kind = E::Bool(true);
                        }
                        7 => expr.kind = E::Deref(usize::MAX),
                        8 => p.functions[update].body[0] = S::Store(0, expr.clone()),
                        _ => unreachable!(),
                    }
                }
                9 => p.functions[update].result = p.functions[update].args[0].clone(),
                _ => unreachable!(),
            }
            rejected(&p);
        }
        // Direct source root cannot be replaced with an interior word of a
        // multiword aggregate; a local does not gain a new scalar identity.
        let mut p=crate::check("struct Pair{a:Int b:Int} fn read(a:&Int)->Int{return *a} fn main(){let p=Pair(a:1,b:2) let n=3 let m=read(&n)}").unwrap();
        let S::Store(_, expr) = &mut p.functions[p.main].body[2] else {
            panic!()
        };
        let E::Call(_, args) = &mut expr.kind else {
            panic!()
        };
        args[0].kind = E::Borrow {
            slot: 1,
            mutable: false,
        };
        rejected(&p);

        // A nested sibling borrow is valid only when roots are disjoint.
        // Mutating the resolved IR to borrow the exclusive outer root must
        // be caught by the target's independent whole-call comparison.
        let mut p=crate::check("fn get(a:&Int)->Int{return *a} fn set(a:&mut Int,b:Int){*a=b} fn main(){var a=1 let b=2 set(&mut a,get(&b))}").unwrap();
        assert!(generate(&p).is_ok());
        let S::Expr(expr) = &mut p.functions[p.main].body[2] else {
            panic!()
        };
        let E::Call(_, args) = &mut expr.kind else {
            panic!()
        };
        let E::Borrow { slot: root, .. } = args[0].kind else {
            panic!()
        };
        let E::Call(_, nested) = &mut args[1].kind else {
            panic!()
        };
        nested[0].kind = E::Borrow {
            slot: root,
            mutable: false,
        };
        rejected(&p);

        let mut p =
            crate::check("fn read(a:&Int)->Int{return *a} fn main(){let a=1 let b=read(&a)}")
                .unwrap();
        let f = p.functions.iter_mut().find(|f| f.name == "read").unwrap();
        f.args[0] = Type::Reference {
            mutable: false,
            pointee: Box::new(Type::Array {
                element: Box::new(Type::INT),
                len: 2,
            }),
        };
        rejected(&p);
    }

    #[test]
    fn fixed_array_whitelist_checks_exact_shape_and_index_type() {
        fn rejected(p: &ir::Program) {
            assert!(validate(p).is_err());
            assert!(generate(p).is_err());
        }
        let original = crate::check(
            "fn index()->UInt64{return 1} fn main(){let a:[UInt64;2]=[5,6] let v=a[index()] let n=a.len}"
        ).unwrap();
        assert!(validate(&original).is_ok());
        let main = original.main;
        for mutation in 0..10 {
            let mut p = original.clone();
            match mutation {
                0 | 1 | 2 | 3 | 4 => {
                    let S::Store(_, expr) = &mut p.functions[main].body[0] else {
                        panic!()
                    };
                    let E::Construct(fields) = &mut expr.kind else {
                        panic!()
                    };
                    let Type::Array { element, len } = &mut expr.ty else {
                        panic!()
                    };
                    match mutation {
                        0 => *len = 0,
                        1 => *len = usize::MAX,
                        2 => {
                            *element = Box::new(Type::Array {
                                element: Box::new(Type::INT),
                                len: 2,
                            })
                        }
                        3 => fields[1].0 = 0,
                        4 => fields[0].1.ty = Type::INT,
                        _ => unreachable!(),
                    }
                }
                5 | 6 | 7 => {
                    let S::Store(_, expr) = &mut p.functions[main].body[1] else {
                        panic!()
                    };
                    let E::Index { base, index } = &mut expr.kind else {
                        panic!()
                    };
                    match mutation {
                        5 => index.ty = Type::INT,
                        6 => expr.ty = Type::STRING,
                        7 => base.ty = Type::INT,
                        _ => unreachable!(),
                    }
                }
                8 => {
                    let S::Store(_, expr) = &mut p.functions[main].body[2] else {
                        panic!()
                    };
                    expr.ty = Type::INT;
                }
                9 => p.functions[main].scratch -= 1,
                _ => unreachable!(),
            }
            rejected(&p);
        }
        // Guard must use unsigned full-width compare before multiplying a
        // potentially hostile runtime index or adding it to the frame base.
        let asm = generate(&original).unwrap();
        let guard = "  cmp x0, #2\n  b.hs .Larithmetic_fail\n";
        assert_eq!(asm.matches(guard).count(), 1);
        let after = asm.split_once(guard).unwrap().1;
        assert!(after.starts_with("  movz x10, #8\n  mul x0, x0, x10\n"));
        assert!(after.find("add x0, x9, x0").unwrap() < after.find("ldr x0, [x0]").unwrap());
    }

    #[test]
    fn malformed_aggregate_ir_rejected_before_assembly() {
        fn rejected(p: &ir::Program) {
            assert!(validate(p).is_err());
            assert!(generate(p).is_err());
        }
        let source = "struct Pair{a:Int b:Int} fn main(){let p=Pair(a:1,b:2) let n=p.b}";
        let p = crate::check(source).unwrap();
        assert!(generate(&p).is_ok());
        let f = p.main;
        for mutation in 0..7 {
            let mut bad = p.clone();
            match mutation {
                0 => bad.functions[f].scratch -= 1,
                1 => bad.functions[f].scratch += 1,
                2 => bad.functions[f].locals = 1,
                3 | 4 => {
                    let S::Store(_, e) = &mut bad.functions[f].body[0] else {
                        panic!()
                    };
                    let E::Construct(fields) = &mut e.kind else {
                        panic!()
                    };
                    if mutation == 3 {
                        fields[1].0 = fields[0].0;
                    } else {
                        fields.pop();
                    }
                }
                5 => {
                    let S::Store(_, e) = &mut bad.functions[f].body[1] else {
                        panic!()
                    };
                    let E::Field(_, offset) = &mut e.kind else {
                        panic!()
                    };
                    *offset = usize::MAX;
                }
                6 => {
                    let S::Store(_, e) = &mut bad.functions[f].body[1] else {
                        panic!()
                    };
                    let E::Field(base, _) = &mut e.kind else {
                        panic!()
                    };
                    base.kind = E::Local(1); // interior word, not a root
                }
                _ => unreachable!(),
            }
            rejected(&bad);
        }

        let p =
            crate::check("enum E{A B(n:Int)} fn main(){match E.B(n:1){A=>{} B(n)=>{}}}").unwrap();
        assert!(generate(&p).is_ok());
        let f = p.main;
        for mutation in 0..5 {
            let mut bad = p.clone();
            let S::Match(e, arms) = &mut bad.functions[f].body[0] else {
                panic!()
            };
            match mutation {
                0 => {
                    let E::EnumConstruct { tag, .. } = &mut e.kind else {
                        panic!()
                    };
                    *tag = 64;
                }
                1 => {
                    arms[1].tag = arms[0].tag;
                }
                2 => {
                    arms[1].binds[0].offset = 0;
                }
                3 => {
                    arms[1].binds[0].slot = usize::MAX;
                }
                4 => {
                    arms[1].binds[0].offset = usize::MAX;
                }
                _ => unreachable!(),
            }
            rejected(&bad);
        }
        let mut p = crate::check("type A=distinct UInt64 type B=distinct UInt64 fn id(a:A)->A{return a} fn main(){let a=id(A(1))}").unwrap();
        let S::Store(_, e) = &mut p.functions[p.main].body[0] else {
            panic!()
        };
        let E::Call(_, args) = &mut e.kind else {
            panic!()
        };
        args[0].ty = Type::Nominal {
            name: "B".into(),
            repr: Primitive::Integer(Integer {
                signed: false,
                bits: 64,
            }),
        };
        rejected(&p);
    }

    // Independent interpreter for exactly the classic BPF instruction subset
    // we emit. This checks branch arithmetic, not actual kernel behavior.
    fn evaluate(bpf: &[FilterInsn], arch: u32, nr: u32, fd: u64) -> u32 {
        let mut pc = 0usize;
        let mut acc = 0u32;
        loop {
            let (op, yes, no, k) = bpf[pc];
            match op {
                0x20 => {
                    acc = match k {
                        0 => nr,
                        4 => arch,
                        16 => fd as u32,
                        20 => (fd >> 32) as u32,
                        _ => panic!("unexpected offset"),
                    };
                    pc += 1;
                }
                0x15 => pc += 1 + if acc == k { yes } else { no } as usize,
                0x06 => return k,
                _ => panic!("unexpected BPF instruction"),
            }
        }
    }
    #[test]
    fn arm_filter_exact_arch_syscall_and_full_fd() {
        for stdout in [false, true] {
            let bpf = console_filter(stdout);
            for arch in [AUDIT_ARCH_AARCH64, 0xc000003e, 0x40000028, 0x800000b7, 0] {
                for nr in 0..=1024 {
                    for fd in [0, 1, 2, 3, u64::MAX, 0x1_0000_0001] {
                        let allowed = arch == AUDIT_ARCH_AARCH64
                            && (nr == SYS_EXIT || stdout && nr == SYS_WRITE && fd == 1);
                        assert_eq!(
                            evaluate(&bpf, arch, nr, fd),
                            if allowed {
                                SECCOMP_RET_ALLOW
                            } else {
                                SECCOMP_RET_KILL_PROCESS
                            }
                        );
                    }
                }
            }
            assert_eq!(
                evaluate(&bpf, AUDIT_ARCH_AARCH64, 0x4000_0040, 1),
                SECCOMP_RET_KILL_PROCESS
            );
        }
    }
}
