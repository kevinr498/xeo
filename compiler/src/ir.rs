//! Typed, resolved IR. Every value has a concrete type; locals and function
//! references have numeric IDs. Only these operations can reach the backend.
use crate::{
    ast::{Bin, Unary},
    types::{Integer, Type},
};

#[derive(Debug, Clone)]
pub struct Program {
    pub stdout: bool,
    pub input_decimal: bool,
    pub secret_equal: bool,
    pub html_text: bool,
    /// Exact approved pages if the checked program actually allocates heap storage.
    pub heap_pages: Option<u8>,
    /// At least one checked concrete function has an affine HeapBox parameter/result.
    pub heap_transfer: bool,
    /// Checked whole-owner copy/read or in-place replacement is used.
    pub heap_access: bool,
    pub heap_vec: bool,
    pub gc_pages: Option<u8>,
    pub gc_layout: Option<GcLayout>,
    pub listener: Option<Listener>,
    pub functions: Vec<Function>,
    pub main: usize,
    pub proofs: Vec<crate::verifier::Proof>,
}
#[derive(Debug, Clone)]
pub struct GcLayout {
    /// Sorted canonical logical types; tag 1 through len, zero is never a node.
    pub types: Vec<(String, crate::types::Primitive)>,
    /// Compiler-owned exact expected tag of each lexical root; zero unused.
    pub roots: [u8; 64],
}
impl GcLayout {
    pub fn canonical_policy(&self) -> String {
        let types = self
            .types
            .iter()
            .map(|(n, p)| format!("{n}:{p}"))
            .collect::<Vec<_>>()
            .join(",");
        let roots = self
            .roots
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(",");
        format!("memory.gc.profile=typed-homogeneous-v1\nmemory.gc.types={types}\nmemory.gc.root_types={roots}\n")
    }
}
#[derive(Debug, Clone)]
pub struct Listener {
    pub port: u16,
    pub payload: String,
    pub http: bool,
    pub text_query: bool,
    pub uint_json: bool,
    pub uint_json_pair: bool,
    pub(crate) uint_query_handler: Option<crate::http_uint::CheckedHandler>,
    pub asset_name: Option<String>,
    pub connection_budget: Option<u8>,
    pub site_assets: Vec<SiteAsset>,
}
impl Listener {
    pub fn uint_query(&self) -> bool {
        self.uint_query_handler.is_some()
    }
    pub fn uint_graph_policy(&self) -> Option<String> {
        self.uint_query_handler
            .as_ref()?
            .graph()
            .map(|g| g.policy())
    }
    pub fn uint_handler_name(&self) -> Option<&str> {
        self.uint_query_handler
            .as_ref()
            .map(|h| h.function().name.as_str())
    }
}
#[derive(Debug, Clone)]
pub struct SiteAsset {
    pub name: String,
    pub route: String,
    pub mime: &'static str,
    pub payload: String,
}
#[derive(Debug, Clone)]
pub struct Function {
    pub name: String,
    pub args: Vec<Type>,
    pub result: Type,
    pub throws: Vec<usize>,
    /// Verified total predicate evaluated at every native callee entry.
    pub requires: Option<Expr>,
    // Total qword count, not variable count.
    pub locals: usize,
    pub scratch: usize,
    pub arena_slots: Vec<usize>,
    pub heap_slots: Vec<usize>,
    pub body: Vec<Stmt>,
}
#[derive(Debug, Clone)]
pub struct Expr {
    pub ty: Type,
    pub kind: ExprKind,
}
#[derive(Debug, Clone)]
pub enum ExprKind {
    Int(u64),
    Bool(bool),
    String(String),
    Local(usize),
    MoveLocal(usize),
    ArenaAllocate(Box<Expr>),
    ArenaExtract(Box<Expr>),
    ArenaDrop(Box<Expr>),
    HeapAllocate(Box<Expr>),
    HeapUnbox(Box<Expr>),
    HeapPeek(usize),
    HeapVecAllocate {
        capacity: u8,
        descriptor: u8,
    },
    HeapVecOp {
        slot: usize,
        descriptor: u8,
        op: VecOp,
        operands: Vec<Expr>,
    },
    HeapReplace {
        slot: usize,
        value: Box<Expr>,
    },
    Borrow {
        slot: usize,
        mutable: bool,
    },
    Deref(usize),
    Call(usize, Vec<Expr>),
    Construct(Vec<(usize, Expr)>),
    EnumConstruct {
        tag: usize,
        fields: Vec<(usize, Expr)>,
    },
    Field(Box<Expr>, usize),
    Index {
        base: Box<Expr>,
        index: Box<Expr>,
    },
    ArrayLength(Box<Expr>),
    Print(Box<Expr>),
    Convert {
        from: Integer,
        to: Integer,
        value: Box<Expr>,
    },
    NominalWrap(Box<Expr>),
    NominalUnwrap(Box<Expr>),
    Binary(Bin, Box<Expr>, Box<Expr>),
    Unary(Unary, Box<Expr>),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VecOp {
    Len,
    Capacity,
    At,
    Push,
    Set,
    Pop,
}
impl VecOp {
    pub fn mutates(self) -> bool {
        matches!(self, Self::Push | Self::Set | Self::Pop)
    }
}
#[derive(Debug, Clone)]
pub enum Stmt {
    Throw(usize, Expr),
    Try(
        Vec<Stmt>,
        Vec<CatchArm>,
        Option<Finalizer>,
        std::ops::Range<usize>,
    ),
    Store(usize, Expr),
    StoreRef(usize, Expr),
    DropArenaSlots(Vec<usize>),
    Expr(Expr),
    Return(Option<Expr>),
    If(Expr, Vec<Stmt>, Vec<Stmt>),
    While(Expr, Vec<Stmt>),
    Match(Expr, Vec<MatchArm>),
}

#[derive(Debug, Clone)]
pub struct Finalizer {
    pub kind_slot: usize,
    pub payload_slot: usize,
    pub tag_slot: usize,
    pub body: Vec<Stmt>,
}
#[derive(Debug, Clone)]
pub struct CatchArm {
    pub tag: usize,
    pub binding: Option<usize>,
    pub body: Vec<Stmt>,
}
#[derive(Debug, Clone)]
pub struct PayloadBind {
    pub slot: usize,
    pub offset: usize,
    pub ty: Type,
}
#[derive(Debug, Clone)]
pub struct MatchArm {
    pub tag: usize,
    pub binds: Vec<PayloadBind>,
    pub body: Vec<Stmt>,
}

/// Number of caller-frame temporary qwords needed by immutable aggregate
/// expressions. Values originating from locals/fields need no scratch area.
pub fn scratch_words(body: &[Stmt]) -> usize {
    fn expr(e: &Expr) -> usize {
        match &e.kind {
            ExprKind::Call(_, args) => {
                e.ty.aggregate().then(|| e.ty.words()).unwrap_or(0)
                    + args
                        .iter()
                        .map(|arg| {
                            expr(arg)
                                + if arg.ty.aggregate() {
                                    arg.ty.words()
                                } else {
                                    0
                                }
                        })
                        .sum::<usize>()
            }
            ExprKind::Deref(_) => {
                if e.ty.aggregate() {
                    e.ty.words()
                } else {
                    0
                }
            }
            ExprKind::Construct(fields) | ExprKind::EnumConstruct { fields, .. } => {
                e.ty.words() + fields.iter().map(|(_, v)| expr(v)).sum::<usize>()
            }
            ExprKind::HeapAllocate(v) => expr(v) + usize::from(!v.ty.aggregate()),
            ExprKind::HeapUnbox(v) => expr(v) + e.ty.words(),
            ExprKind::HeapPeek(_) => e.ty.words(),
            ExprKind::HeapVecAllocate { capacity, .. } => usize::from(*capacity) + 3,
            ExprKind::HeapVecOp { operands, .. } => operands.iter().map(expr).sum(),
            ExprKind::HeapReplace { value, .. } => expr(value) + usize::from(!value.ty.aggregate()),
            ExprKind::Index { base, index } => base.ty.words() + expr(base) + expr(index),
            ExprKind::ArrayLength(v) => expr(v),
            ExprKind::ArenaAllocate(v)
            | ExprKind::ArenaExtract(v)
            | ExprKind::ArenaDrop(v)
            | ExprKind::Field(v, _)
            | ExprKind::Print(v)
            | ExprKind::NominalWrap(v)
            | ExprKind::NominalUnwrap(v)
            | ExprKind::Convert { value: v, .. }
            | ExprKind::Unary(_, v) => expr(v),
            ExprKind::Binary(_, a, b) => expr(a) + expr(b),
            _ => 0,
        }
    }
    body.iter()
        .map(|s| match s {
            Stmt::Store(_, e) | Stmt::StoreRef(_, e) | Stmt::Expr(e) => expr(e),
            Stmt::DropArenaSlots(_) => 0,
            Stmt::Throw(_, e) => expr(e),
            Stmt::Try(body, catches, finally, _) => {
                scratch_words(body)
                    + catches
                        .iter()
                        .map(|c| scratch_words(&c.body))
                        .sum::<usize>()
                    + finally
                        .as_ref()
                        .map(|f| scratch_words(&f.body))
                        .unwrap_or(0)
            }
            Stmt::Return(e) => e.as_ref().map(expr).unwrap_or(0),
            Stmt::If(c, a, b) => expr(c) + scratch_words(a) + scratch_words(b),
            Stmt::While(c, b) => expr(c) + scratch_words(b),
            Stmt::Match(v, arms) => {
                expr(v) + arms.iter().map(|a| scratch_words(&a.body)).sum::<usize>()
            }
        })
        .sum()
}

/// Is there an overlapping use of the root of an outer call loan? Local
/// slots are activation-unique; dereferenced parameter roots cannot be
/// reborrowed and therefore cannot alias any borrowable local slot.
pub fn conflicts_with_loan(e: &Expr, root: usize, exclusive: bool) -> bool {
    match &e.kind {
        ExprKind::Local(slot) | ExprKind::MoveLocal(slot) | ExprKind::HeapPeek(slot) => {
            *slot == root && exclusive
        }
        ExprKind::HeapVecOp {
            slot, op, operands, ..
        } => {
            (*slot == root && (exclusive || op.mutates()))
                || operands
                    .iter()
                    .any(|v| conflicts_with_loan(v, root, exclusive))
        }
        ExprKind::HeapReplace { slot, value } => {
            *slot == root || conflicts_with_loan(value, root, exclusive)
        }
        ExprKind::Borrow { slot, mutable } => *slot == root && (exclusive || *mutable),
        ExprKind::Call(_, args) => args.iter().any(|v| conflicts_with_loan(v, root, exclusive)),
        ExprKind::Construct(fields) | ExprKind::EnumConstruct { fields, .. } => fields
            .iter()
            .any(|(_, v)| conflicts_with_loan(v, root, exclusive)),
        ExprKind::HeapAllocate(v)
        | ExprKind::HeapUnbox(v)
        | ExprKind::ArenaAllocate(v)
        | ExprKind::ArenaExtract(v)
        | ExprKind::ArenaDrop(v)
        | ExprKind::Field(v, _)
        | ExprKind::Print(v)
        | ExprKind::NominalWrap(v)
        | ExprKind::NominalUnwrap(v)
        | ExprKind::Convert { value: v, .. }
        | ExprKind::Unary(_, v) => conflicts_with_loan(v, root, exclusive),
        ExprKind::Index { base, index } => {
            conflicts_with_loan(base, root, exclusive)
                || conflicts_with_loan(index, root, exclusive)
        }
        ExprKind::ArrayLength(v) => conflicts_with_loan(v, root, exclusive),
        ExprKind::Binary(_, a, b) => {
            conflicts_with_loan(a, root, exclusive) || conflicts_with_loan(b, root, exclusive)
        }
        _ => false,
    }
}

/// Effects of an expression whose evaluation might leave transient owners.
/// No affine expression may also contain a call declaring recoverable errors.
pub fn expression_flags(e: &Expr, throwing: &std::collections::BTreeSet<usize>) -> (bool, bool) {
    let mut affine = e.ty.affine();
    let mut effect = false;
    let mut visit = |v: &Expr| {
        let (a, t) = expression_flags(v, throwing);
        affine |= a;
        effect |= t;
    };
    match &e.kind {
        ExprKind::Call(id, args) => {
            for a in args {
                visit(a);
            }
            effect |= throwing.contains(id);
        }
        ExprKind::MoveLocal(_) | ExprKind::HeapPeek(_) | ExprKind::HeapVecAllocate { .. } => {
            affine = true
        }
        ExprKind::HeapVecOp { operands, .. } => {
            for v in operands {
                visit(v);
            }
            affine = true;
        }
        ExprKind::HeapReplace { value, .. } => {
            visit(value);
            affine = true;
        }
        ExprKind::HeapAllocate(v)
        | ExprKind::HeapUnbox(v)
        | ExprKind::ArenaAllocate(v)
        | ExprKind::ArenaExtract(v)
        | ExprKind::ArenaDrop(v) => {
            visit(v);
            affine = true;
        }
        ExprKind::Construct(fields) | ExprKind::EnumConstruct { fields, .. } => {
            for (_, v) in fields {
                visit(v);
            }
        }
        ExprKind::ArrayLength(v)
        | ExprKind::Field(v, _)
        | ExprKind::Print(v)
        | ExprKind::NominalWrap(v)
        | ExprKind::NominalUnwrap(v)
        | ExprKind::Convert { value: v, .. }
        | ExprKind::Unary(_, v) => visit(v),
        ExprKind::Index { base, index } => {
            visit(base);
            visit(index);
        }
        ExprKind::Binary(_, a, b) => {
            visit(a);
            visit(b);
        }
        _ => {}
    }
    (affine, effect)
}
