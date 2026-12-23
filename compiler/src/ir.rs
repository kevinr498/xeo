//! Typed, resolved IR. Every value has a concrete type; locals and function
//! references have numeric IDs. Only these operations can reach the backend.
use crate::{
    ast::{Bin, Unary},
    types::{Integer, Type},
};

#[derive(Debug, Clone)]
pub struct Program {
    pub stdout: bool,
    pub functions: Vec<Function>,
    pub main: usize,
}
#[derive(Debug, Clone)]
pub struct Function {
    pub name: String,
    pub args: Vec<Type>,
    pub result: Type,
    pub locals: usize,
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
    Call(usize, Vec<Expr>),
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
#[derive(Debug, Clone)]
pub enum Stmt {
    Store(usize, Expr),
    Expr(Expr),
    Return(Option<Expr>),
    If(Expr, Vec<Stmt>, Vec<Stmt>),
    While(Expr, Vec<Stmt>),
}
