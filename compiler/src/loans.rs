//! Bounded nonescaping local loans over checked IR. Liveness is conservative
//! at whole expression / statement boundaries; no runtime lifetime state,
//! reference forwarding, or alias search. Reference slots are activation
//! unique and the only references analyzed here are compiler-created direct
//! immutable local bindings of exact prior local roots.
use crate::{
    ast::Span,
    diag::{Diagnostic, Result},
    ir::{Expr, ExprKind as E, Stmt as S},
    types::Type,
};
use std::collections::BTreeMap;

pub(crate) const MAX_LOANS: usize = 64;
const MAX_VISITS: usize = 200_000;
type Live = u64;

#[derive(Debug, Clone)]
pub(crate) struct Loan {
    pub slot: usize,
    pub root: usize,
    pub mutable: bool,
    pub name: String,
    pub root_name: String,
    pub span: Span,
}

#[derive(Clone, Copy, Default)]
struct Exits {
    // Conservative successor sets for a recoverable throw and return. A
    // finally may enrich both; protected statements include all potentially
    // matching catch successors (not a claimed exception-tag proof).
    throw: Live,
    ret: Live,
}
#[derive(Clone, Copy)]
enum Access {
    Read(usize),
    Write(usize),
    Borrow(usize, bool),
}
#[derive(Default)]
struct Facts {
    uses: Live,
    accesses: Vec<Access>,
}
struct Analysis<'a> {
    loans: &'a [Loan],
    indices: BTreeMap<usize, usize>,
    visits: usize,
    span: Span,
}

/// No local loans means no changed policy or generated code in old profiles.
pub(crate) fn check(body: &[S], loans: &[Loan], span: Span) -> Result<()> {
    if loans.is_empty() {
        return Ok(());
    }
    let indices: BTreeMap<_, _> = loans.iter().enumerate().map(|(i, l)| (l.slot, i)).collect();
    if loans.len() > MAX_LOANS || indices.len() != loans.len() {
        return Err(Diagnostic::new(
            "BORROW-004",
            "local loan count exceeds bounded analysis limit",
            span,
        ));
    }
    let mut a = Analysis {
        loans,
        indices,
        visits: 0,
        span,
    };
    let entry = a.block(body, 0, Exits::default(), true)?;
    if entry != 0 {
        return Err(a.invalid("local reference may be used before its own binding"));
    }
    Ok(())
}
impl Analysis<'_> {
    fn invalid(&self, message: &str) -> Diagnostic {
        Diagnostic::new("BORROW-004", message, self.span.clone())
    }
    fn tick(&mut self) -> Result<()> {
        self.visits += 1;
        if self.visits > MAX_VISITS {
            return Err(
                self.invalid("local loan analysis work budget exceeded; split the function")
            );
        }
        Ok(())
    }
    fn bit(&self, slot: usize) -> Live {
        self.indices.get(&slot).map(|i| 1u64 << i).unwrap_or(0)
    }
    fn use_ref(&self, slot: usize, facts: &mut Facts) {
        facts.uses |= self.bit(slot);
    }
    fn access(&self, slot: usize, kind: Access, facts: &mut Facts) -> Result<()> {
        if self.indices.contains_key(&slot) {
            return Err(
                self.invalid("a local reference cannot be copied, forwarded, moved or reborrowed")
            );
        }
        facts.accesses.push(kind);
        Ok(())
    }
    fn expression(&mut self, e: &Expr, f: &mut Facts) -> Result<()> {
        self.tick()?;
        match &e.kind {
            E::Int(_) | E::Bool(_) | E::String(_) => {}
            E::Local(slot) | E::HeapPeek(slot) => self.access(*slot, Access::Read(*slot), f)?,
            E::HeapVecAllocate { .. } => {}
            E::HeapVecOp {
                slot, op, operands, ..
            } => {
                for v in operands {
                    self.expression(v, f)?;
                }
                self.access(
                    *slot,
                    if op.mutates() {
                        Access::Write(*slot)
                    } else {
                        Access::Read(*slot)
                    },
                    f,
                )?;
            }
            E::HeapReplace { slot, value } => {
                self.expression(value, f)?;
                self.access(*slot, Access::Write(*slot), f)?;
            }
            E::MoveLocal(slot) => self.access(*slot, Access::Write(*slot), f)?,
            E::Borrow { slot, mutable } => {
                self.access(*slot, Access::Borrow(*slot, *mutable), f)?
            }
            E::Deref(slot) => self.use_ref(*slot, f),
            E::Call(_, args) => {
                for arg in args {
                    self.expression(arg, f)?;
                }
            }
            E::Construct(fields) | E::EnumConstruct { fields, .. } => {
                for (_, value) in fields {
                    self.expression(value, f)?;
                }
            }
            E::ArenaAllocate(v)
            | E::ArenaExtract(v)
            | E::ArenaDrop(v)
            | E::HeapAllocate(v)
            | E::HeapUnbox(v)
            | E::Field(v, _)
            | E::ArrayLength(v)
            | E::Print(v)
            | E::NominalWrap(v)
            | E::NominalUnwrap(v)
            | E::Convert { value: v, .. }
            | E::Unary(_, v) => self.expression(v, f)?,
            E::Index { base, index } | E::Binary(_, base, index) => {
                self.expression(base, f)?;
                self.expression(index, f)?;
            }
        }
        Ok(())
    }
    fn facts(&mut self, e: &Expr) -> Result<Facts> {
        let mut f = Facts::default();
        self.expression(e, &mut f)?;
        Ok(f)
    }
    fn validate_accesses(&mut self, live: Live, facts: &Facts, validate: bool) -> Result<()> {
        if !validate {
            return Ok(());
        }
        for access in &facts.accesses {
            self.tick()?;
            let (root, kind) = match *access {
                Access::Read(s) => (s, "read"),
                Access::Write(s) => (s, "write or move"),
                Access::Borrow(s, false) => (s, "shared borrow"),
                Access::Borrow(s, true) => (s, "exclusive borrow"),
            };
            for (i, l) in self.loans.iter().enumerate() {
                let conflicts = match *access {
                    Access::Read(_) | Access::Borrow(_, false) => l.mutable,
                    Access::Write(_) | Access::Borrow(_, true) => true,
                };
                if live & (1u64 << i) != 0 && l.root == root && conflicts {
                    let mode = if l.mutable { "exclusive" } else { "shared" };
                    return Err(Diagnostic::new(
                        "BORROW-004",
                        format!(
                            "cannot {kind} '{}' while local {mode} loan '{}' may still be used",
                            l.root_name, l.name
                        ),
                        l.span.clone(),
                    ));
                }
            }
        }
        Ok(())
    }
    fn expr_live(&mut self, e: &Expr, next: Live, exits: Exits, validate: bool) -> Result<Live> {
        let f = self.facts(e)?;
        let live = next | exits.throw | f.uses;
        self.validate_accesses(live, &f, validate)?;
        Ok(live)
    }
    fn block(&mut self, body: &[S], mut next: Live, exits: Exits, validate: bool) -> Result<Live> {
        self.tick()?;
        for s in body.iter().rev() {
            self.tick()?;
            next = self.statement(s, next, exits, validate)?;
        }
        Ok(next)
    }
    fn statement(&mut self, s: &S, next: Live, exits: Exits, validate: bool) -> Result<Live> {
        match s {
            S::Store(slot, e) => {
                let mut f = self.facts(e)?;
                let bit = self.bit(*slot);
                if bit != 0 {
                    let l = &self.loans[self.indices[slot]];
                    if !matches!(e.kind,E::Borrow{slot,mutable} if slot==l.root&&mutable==l.mutable)
                        || !matches!(e.ty,Type::Reference{mutable,..} if mutable==l.mutable)
                    {
                        return Err(self.invalid("invalid local loan definition in checked IR"));
                    }
                    // New loan does not exist before evaluating its binding.
                    // Kill even on loop backedges; creation conflicts with
                    // any older loan still live, even if this new loan is unused.
                    let live = (next | exits.throw | f.uses) & !bit;
                    self.validate_accesses(live, &f, validate)?;
                    Ok(live)
                } else {
                    f.accesses.push(Access::Write(*slot));
                    let live = next | exits.throw | f.uses;
                    self.validate_accesses(live, &f, validate)?;
                    Ok(live)
                }
            }
            S::StoreRef(slot, e) => {
                let mut f = self.facts(e)?;
                if let Some(i) = self.indices.get(slot) {
                    if !self.loans[*i].mutable {
                        return Err(self.invalid("shared local loan cannot be written through"));
                    }
                    f.uses |= 1u64 << i;
                }
                let live = next | exits.throw | f.uses;
                self.validate_accesses(live, &f, validate)?;
                Ok(live)
            }
            S::Expr(e) => self.expr_live(e, next, exits, validate),
            S::Throw(_, e) => self.expr_live(e, exits.throw, exits, validate),
            S::Return(Some(e)) => self.expr_live(e, exits.ret, exits, validate),
            S::Return(None) => Ok(exits.ret),
            S::DropArenaSlots(slots) => {
                // Copy-safe roots cannot themselves be owners, but keep the
                // root write model exhaustive over cleanup IR.
                let f = Facts {
                    uses: 0,
                    accesses: slots.iter().map(|s| Access::Write(*s)).collect(),
                };
                let live = next | exits.throw;
                self.validate_accesses(live, &f, validate)?;
                Ok(live)
            }
            S::If(cond, yes, no) => {
                let y = self.block(yes, next, exits, validate)?;
                let n = self.block(no, next, exits, validate)?;
                self.expr_live(cond, y | n, exits, validate)
            }
            S::Match(e, arms) => {
                let mut live = 0;
                for arm in arms {
                    live |= self.block(&arm.body, next, exits, validate)?;
                }
                self.expr_live(e, live, exits, validate)
            }
            S::While(cond, body) => {
                // Monotone finite fixed point across the condition, zero
                // iterations, normal exit and body backedge. Each distinct
                // increase adds at least one of at most 64 loan bits.
                let f = self.facts(cond)?;
                let base = next | exits.throw | f.uses;
                let mut header = base;
                loop {
                    let incoming = self.block(body, header, exits, false)?;
                    let larger = base | incoming;
                    if larger == header {
                        break;
                    }
                    if larger & header != header {
                        return Err(self.invalid("nonmonotone local loan loop analysis"));
                    }
                    header = larger;
                }
                if validate {
                    self.block(body, header, exits, true)?;
                }
                self.validate_accesses(header, &f, validate)?;
                Ok(header)
            }
            S::Try(body, catches, finally, _) => {
                // A finally is shared by normal, handled and unhandled
                // exception and return paths. Union all continuations
                // conservatively, then propagate its incoming loan uses into
                // every protected/catch exit. Catch types are not used to
                // prune; all potentially matching handlers remain live.
                let (normal, after) = if let Some(fin) = finally {
                    let incoming =
                        self.block(&fin.body, next | exits.throw | exits.ret, exits, validate)?;
                    (
                        incoming,
                        Exits {
                            throw: incoming | exits.throw,
                            ret: incoming | exits.ret,
                        },
                    )
                } else {
                    (next, exits)
                };
                let mut catch_in = after.throw;
                for handler in catches {
                    catch_in |= self.block(&handler.body, normal, after, validate)?;
                }
                self.block(
                    body,
                    normal,
                    Exits {
                        throw: catch_in,
                        ret: after.ret,
                    },
                    validate,
                )
            }
        }
    }
}
