pub type Span = std::ops::Range<usize>;

/// Syntactic type reference; names are resolved before typed IR exists.
#[derive(Debug, Clone)]
pub struct TypeRef {
    pub name: String,
    pub span: Span,
}
/// Explicit specialization of a compiler-owned or user-defined generic value type.
#[derive(Debug, Clone)]
pub struct GenericInstance {
    pub name: String,
    pub base: String,
    pub args: Vec<TypeRef>,
    pub span: Span,
}
#[derive(Debug, Clone)]
pub struct DistinctDecl {
    pub name: String,
    pub base: TypeRef,
    pub span: Span,
}
#[derive(Debug, Clone)]
pub struct StructDecl {
    pub name: String,
    pub type_params: Vec<(String, Span)>,
    pub fields: Vec<FieldDecl>,
    pub span: Span,
}
#[derive(Debug, Clone)]
pub struct FieldDecl {
    pub name: String,
    pub ty: TypeRef,
    pub span: Span,
}
#[derive(Debug, Clone)]
pub struct FieldInit {
    pub name: String,
    pub value: Expr,
    pub span: Span,
}
#[derive(Debug, Clone)]
pub struct EnumDecl {
    pub name: String,
    pub type_params: Vec<(String, Span)>,
    pub variants: Vec<VariantDecl>,
    pub span: Span,
}
#[derive(Debug, Clone)]
pub struct VariantDecl {
    pub name: String,
    pub fields: Vec<FieldDecl>,
    pub span: Span,
}
#[derive(Debug, Clone)]
pub struct MatchArm {
    pub qualifier: Option<String>,
    pub variant: String,
    pub bindings: Vec<(String, Span)>,
    pub body: Vec<Stmt>,
    pub span: Span,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bin {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unary {
    Neg,
    Not,
}
#[derive(Debug, Clone)]
pub struct Expr {
    pub kind: ExprKind,
    pub span: Span,
}
#[derive(Debug, Clone)]
pub enum ExprKind {
    Int(i128),
    Bool(bool),
    String(String),
    Name(String),
    Borrow { name: String, mutable: bool },
    Deref(String),
    Call(String, Vec<Expr>),
    GenericCall(String, Vec<TypeRef>, Vec<Expr>),
    Construct(String, Vec<FieldInit>),
    Field(Box<Expr>, String, Span),
    ArrayLiteral(Vec<Expr>),
    Index(Box<Expr>, Box<Expr>),
    Binary(Bin, Box<Expr>, Box<Expr>),
    Unary(Unary, Box<Expr>),
}
#[derive(Debug, Clone)]
pub struct Stmt {
    pub kind: StmtKind,
    pub span: Span,
}
#[derive(Debug, Clone)]
pub enum StmtKind {
    Throw(Expr),
    Try {
        body: Vec<Stmt>,
        catches: Vec<CatchArm>,
        finally: Option<Vec<Stmt>>,
    },
    Bind {
        name: String,
        mutable: bool,
        annotation: Option<TypeRef>,
        init: Expr,
    },
    Assign {
        name: String,
        dereference: bool,
        compound: Option<Bin>,
        value: Expr,
    },
    Expr(Expr),
    Return(Option<Expr>),
    If {
        condition: Expr,
        yes: Vec<Stmt>,
        no: Vec<Stmt>,
    },
    While {
        condition: Expr,
        body: Vec<Stmt>,
    },
    Match {
        value: Expr,
        arms: Vec<MatchArm>,
    },
}
#[derive(Debug, Clone)]
pub struct CatchArm {
    pub error: TypeRef,
    pub binding: Option<(String, Span)>,
    pub body: Vec<Stmt>,
    pub span: Span,
}
#[derive(Debug, Clone)]
pub struct Param {
    pub name: String,
    // None is by-value; Some(false) is shared, Some(true) exclusive.
    pub borrow: Option<bool>,
    pub ty: TypeRef,
    pub span: Span,
}
#[derive(Debug, Clone)]
pub struct Function {
    pub name: String,
    pub type_params: Vec<(String, Span)>,
    pub args: Vec<Param>,
    pub result: TypeRef,
    pub throws: Vec<TypeRef>,
    pub requires: Option<Expr>,
    pub ensures: Option<Expr>,
    pub body: Vec<Stmt>,
    pub span: Span,
}
#[derive(Debug, Clone)]
pub struct Program {
    pub stdout: bool,
    pub network: bool,
    pub web: bool,
    pub heap: bool,
    pub gc: bool,
    pub input: bool,
    pub secret: bool,
    pub html_text: bool,
    pub distinct: Vec<DistinctDecl>,
    pub structs: Vec<StructDecl>,
    pub enums: Vec<EnumDecl>,
    pub generic_instances: Vec<GenericInstance>,
    pub functions: Vec<Function>,
}
