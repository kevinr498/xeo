use crate::{
    ast::*,
    diag::{Diagnostic, Result},
    lexer::{Token, TokenKind as T},
};
use std::collections::BTreeMap;
pub fn parse(tokens: Vec<Token>) -> Result<Program> {
    Parser {
        tokens,
        i: 0,
        depth: 0,
        generic_instances: BTreeMap::new(),
    }
    .program()
}
/// Parse one ordinary function at its original source token position. Used by
/// the closed database profile; no alternate function grammar or evaluator.
pub(crate) fn parse_function_at(
    tokens: Vec<Token>,
    i: usize,
) -> Result<(Function, Vec<GenericInstance>, usize)> {
    let mut p = Parser {
        tokens,
        i,
        depth: 0,
        generic_instances: BTreeMap::new(),
    };
    let f = p.function()?;
    Ok((f, p.generic_instances.into_values().collect(), p.i))
}
pub(crate) fn parse_struct_at(
    tokens: Vec<Token>,
    i: usize,
) -> Result<(StructDecl, Vec<GenericInstance>, usize)> {
    let mut p = Parser {
        tokens,
        i,
        depth: 0,
        generic_instances: BTreeMap::new(),
    };
    p.expect(&T::Struct, "struct")?;
    let d = p.struct_after_keyword()?;
    p.eat(&T::Semi);
    Ok((d, p.generic_instances.into_values().collect(), p.i))
}
struct Parser {
    tokens: Vec<Token>,
    i: usize,
    depth: usize,
    generic_instances: BTreeMap<String, GenericInstance>,
}
impl Parser {
    fn struct_after_keyword(&mut self) -> Result<StructDecl> {
        let start = self.tokens[self.i - 1].span.start;
        let (name, _) = self.name()?;
        let type_params = self.type_params()?;
        self.expect(&T::LBrace, "'{'")?;
        let mut fields = Vec::new();
        while !self.at(&T::RBrace) {
            let (name, span) = self.name()?;
            self.expect(&T::Colon, "':'")?;
            let ty = self.ty()?;
            let end = ty.span.end;
            fields.push(FieldDecl {
                name,
                ty,
                span: span.start..end,
            });
            self.eat(&T::Comma);
            self.eat(&T::Semi);
        }
        let end = self.expect(&T::RBrace, "'}'")?.span.end;
        Ok(StructDecl {
            name,
            type_params,
            fields,
            span: start..end,
        })
    }

    fn cur(&self) -> &Token {
        &self.tokens[self.i]
    }
    fn at(&self, k: &T) -> bool {
        std::mem::discriminant(&self.cur().kind) == std::mem::discriminant(k)
    }
    fn bump(&mut self) -> Token {
        let t = self.cur().clone();
        if !self.at(&T::Eof) {
            self.i += 1
        }
        t
    }
    fn eat(&mut self, k: &T) -> bool {
        if self.at(k) {
            self.bump();
            true
        } else {
            false
        }
    }
    fn expect(&mut self, k: &T, desc: &str) -> Result<Token> {
        if self.at(k) {
            Ok(self.bump())
        } else {
            Err(self.err(
                "PAR-001",
                format!("expected {desc}, found {:?}", self.cur().kind),
            ))
        }
    }
    fn err(&self, code: &'static str, msg: impl Into<String>) -> Diagnostic {
        Diagnostic::new(code, msg, self.cur().span.clone())
    }
    fn name(&mut self) -> Result<(String, Span)> {
        let t = self.expect(&T::Ident(String::new()), "identifier")?;
        if let T::Ident(n) = t.kind {
            Ok((n, t.span))
        } else {
            unreachable!()
        }
    }
    fn ty(&mut self) -> Result<TypeRef> {
        if self.eat(&T::LBracket) {
            let start = self.tokens[self.i - 1].span.start;
            let (name, _) = self.name()?;
            self.expect(&T::Semi, "';' after array element type")?;
            let n = self.expect(&T::Number(String::new()), "literal fixed array length")?;
            let T::Number(raw) = n.kind else {
                unreachable!()
            };
            let len = raw
                .parse::<usize>()
                .ok()
                .filter(|n| (1..=16).contains(n) && n.to_string() == raw)
                .ok_or_else(|| {
                    Diagnostic::new(
                        "TYPE-016",
                        "fixed array length must be canonical literal 1..16",
                        n.span,
                    )
                })?;
            let end = self.expect(&T::RBracket, "']'")?.span.end;
            let name = if name == "Int64" { "Int".into() } else { name };
            return Ok(TypeRef {
                name: format!("[{name};{len}]"),
                span: start..end,
            });
        }
        let (name, span) = self.name()?;
        self.type_after_name(name, span)
    }
    fn type_after_name(&mut self, name: String, span: Span) -> Result<TypeRef> {
        let builtin_arity = match name.as_str() {
            "Optional" | "Owned" | "ArenaBox" | "HeapBox" | "HeapVec" => Some(1),
            "Result" => Some(2),
            _ => None,
        };
        if builtin_arity.is_none() && !self.at(&T::Lt) {
            return Ok(TypeRef {
                name: if name == "Int64" { "Int".into() } else { name },
                span,
            });
        }
        self.depth += 1;
        if self.depth > 128 {
            return Err(self.err("PAR-002", "generic syntax nested too deeply (limit 128)"));
        }
        self.expect(&T::Lt, "'<' and explicit type arguments")?;
        let mut args = Vec::new();
        loop {
            args.push(self.ty()?);
            if args.len() > 4 {
                return Err(self.err(
                    "GEN-001",
                    "generic type supports at most four type arguments",
                ));
            }
            if !self.eat(&T::Comma) {
                break;
            }
        }
        if let Some(arity) = builtin_arity {
            if args.len() != arity {
                return Err(self.err(
                    "GEN-001",
                    format!(
                        "'{name}' expects {arity} type arguments, got {}",
                        args.len()
                    ),
                ));
            }
        }
        // A type close followed by assignment may be lexed >=; split only here.
        let end = if self.at(&T::Ge) {
            let end = self.cur().span.start + 1;
            self.tokens[self.i].kind = T::Eq;
            self.tokens[self.i].span.start = end;
            end
        } else {
            self.expect(&T::Gt, "'>' after type arguments")?.span.end
        };
        self.depth -= 1;
        Ok(self.register_type(name, args, span.start..end))
    }
    fn register_type(&mut self, name: String, args: Vec<TypeRef>, span: Span) -> TypeRef {
        let key = format!(
            "{}<{}>",
            name,
            args.iter()
                .map(|t| t.name.as_str())
                .collect::<Vec<_>>()
                .join(",")
        );
        self.generic_instances
            .entry(key.clone())
            .or_insert_with(|| GenericInstance {
                name: key.clone(),
                base: name,
                args,
                span: span.clone(),
            });
        TypeRef { name: key, span }
    }
    fn type_params(&mut self) -> Result<Vec<(String, Span)>> {
        let mut params = Vec::new();
        if self.eat(&T::Lt) {
            loop {
                params.push(self.name()?);
                if params.len() > 4 {
                    return Err(self.err(
                        "GEN-001",
                        "generic declaration supports at most four type parameters",
                    ));
                }
                if !self.eat(&T::Comma) {
                    break;
                }
            }
            self.expect(&T::Gt, "'>' after type parameters")?;
        }
        Ok(params)
    }
    fn program(&mut self) -> Result<Program> {
        let mut stdout = false;
        let mut network = false;
        let mut web = false;
        let mut heap = false;
        let mut gc = false;
        let mut input = false;
        let mut secret = false;
        let mut html_text = false;
        while self.eat(&T::Import) {
            let (a, span) = self.name()?;
            self.expect(&T::Dot, "'.'")?;
            let (b, end) = self.name()?;
            let grant = match (a.as_str(), b.as_str()) {
                ("std", "io") => &mut stdout,
                ("std", "net") => &mut network,
                ("std", "web") => &mut web,
                ("std", "heap") => &mut heap,
                ("std", "gc") => &mut gc,
                ("std", "input") => &mut input,
                ("std", "secret") => &mut secret,
                ("std", "html") => &mut html_text,
                _ => {
                    return Err(Diagnostic::new(
                        "SEC-001",
                        format!("module '{a}.{b}' has no supported capability implementation"),
                        span.start..end.end,
                    ))
                }
            };
            if *grant {
                return Err(Diagnostic::new(
                    "NAME-001",
                    format!("duplicate import {a}.{b}"),
                    span.start..end.end,
                ));
            }
            *grant = true;
            self.eat(&T::Semi);
        }
        let mut functions = Vec::new();
        let mut distinct = Vec::new();
        let mut structs = Vec::new();
        let mut enums = Vec::new();
        while !self.at(&T::Eof) {
            if self.eat(&T::Type) {
                let start = self.tokens[self.i - 1].span.start;
                let (name, _) = self.name()?;
                self.expect(&T::Eq, "'='")?;
                self.expect(
                    &T::Distinct,
                    "'distinct' (ordinary aliases are not supported)",
                )?;
                let base = self.ty()?;
                let end = base.span.end;
                distinct.push(DistinctDecl {
                    name,
                    base,
                    span: start..end,
                });
                self.eat(&T::Semi);
            } else if self.eat(&T::Struct) {
                structs.push(self.struct_after_keyword()?);
                self.eat(&T::Semi);
            } else if self.eat(&T::Enum) {
                let start = self.tokens[self.i - 1].span.start;
                let (name, _) = self.name()?;
                let type_params = self.type_params()?;
                self.expect(&T::LBrace, "'{'")?;
                let mut variants = Vec::new();
                while !self.at(&T::RBrace) {
                    let (name, span) = self.name()?;
                    let mut fields = Vec::new();
                    let mut end = span.end;
                    if self.eat(&T::LParen) {
                        if !self.at(&T::RParen) {
                            loop {
                                let (field, field_span) = self.name()?;
                                self.expect(&T::Colon, "':'")?;
                                let ty = self.ty()?;
                                let end = ty.span.end;
                                fields.push(FieldDecl {
                                    name: field,
                                    ty,
                                    span: field_span.start..end,
                                });
                                if !self.eat(&T::Comma) || self.at(&T::RParen) {
                                    break;
                                }
                            }
                        }
                        end = self.expect(&T::RParen, "')'")?.span.end;
                    }
                    variants.push(VariantDecl {
                        name,
                        fields,
                        span: span.start..end,
                    });
                    self.eat(&T::Comma);
                    self.eat(&T::Semi);
                }
                let end = self.expect(&T::RBrace, "'}'")?.span.end;
                enums.push(EnumDecl {
                    name,
                    type_params,
                    variants,
                    span: start..end,
                });
                self.eat(&T::Semi);
            } else {
                functions.push(self.function()?);
            }
        }
        Ok(Program {
            stdout,
            network,
            web,
            heap,
            gc,
            input,
            secret,
            html_text,
            distinct,
            structs,
            enums,
            generic_instances: std::mem::take(&mut self.generic_instances)
                .into_values()
                .collect(),
            functions,
        })
    }
    fn function(&mut self) -> Result<Function> {
        let start = self
            .expect(&T::Fn, "'fn' (unsupported top-level syntax)")?
            .span
            .start;
        let (name, _) = self.name()?;
        let type_params = self.type_params()?;
        self.expect(&T::LParen, "'('")?;
        let mut args = Vec::new();
        if !self.at(&T::RParen) {
            loop {
                let (n, span) = self.name()?;
                self.expect(&T::Colon, "':'")?;
                let borrow = if self.eat(&T::Amp) {
                    Some(self.eat(&T::Mut))
                } else {
                    None
                };
                args.push(Param {
                    name: n,
                    borrow,
                    ty: self.ty()?,
                    span,
                });
                if !self.eat(&T::Comma) {
                    break;
                }
                if self.at(&T::RParen) {
                    break;
                }
            }
        }
        self.expect(&T::RParen, "')'")?;
        let result = if self.eat(&T::Arrow) {
            self.ty()?
        } else {
            TypeRef {
                name: "Unit".into(),
                span: start..start,
            }
        };
        let mut throws = Vec::new();
        if self.eat(&T::Throws) {
            loop {
                throws.push(self.ty()?);
                if throws.len() > 16 {
                    return Err(self.err("EXC-001", "at most 16 declared error types"));
                }
                if !self.eat(&T::Comma) {
                    break;
                }
            }
        }
        let requires = if self.eat(&T::Requires) {
            Some(self.expression(0)?)
        } else {
            None
        };
        let ensures = if self.eat(&T::Ensures) {
            Some(self.expression(0)?)
        } else {
            None
        };
        let body = self.block()?;
        let end = self.tokens[self.i - 1].span.end;
        Ok(Function {
            name,
            type_params,
            args,
            result,
            throws,
            requires,
            ensures,
            body,
            span: start..end,
        })
    }
    fn block(&mut self) -> Result<Vec<Stmt>> {
        self.depth += 1;
        if self.depth > 128 {
            return Err(self.err("PAR-002", "syntax nested too deeply (limit 128)"));
        }
        self.expect(&T::LBrace, "'{'")?;
        let mut stmts = Vec::new();
        while !self.at(&T::RBrace) {
            if self.at(&T::Eof) {
                return Err(self.err("PAR-001", "expected '}' before end of file"));
            }
            if self.eat(&T::Semi) {
                continue;
            }
            stmts.push(self.stmt()?);
            self.eat(&T::Semi);
        }
        self.bump();
        self.depth -= 1;
        Ok(stmts)
    }
    fn stmt(&mut self) -> Result<Stmt> {
        self.depth += 1;
        if self.depth > 128 {
            return Err(self.err("PAR-002", "syntax nested too deeply (limit 128)"));
        }
        let start = self.cur().span.start;
        let kind = if self.at(&T::Let) || self.at(&T::Var) {
            let mutable = self.eat(&T::Var);
            if !mutable {
                self.bump();
            }
            let (name, _) = self.name()?;
            let annotation = if self.eat(&T::Colon) {
                Some(self.ty()?)
            } else {
                None
            };
            self.expect(
                &T::Eq,
                "'=' and an initializer (uninitialized variables are not supported)",
            )?;
            let init = self.expression(0)?;
            StmtKind::Bind {
                name,
                mutable,
                annotation,
                init,
            }
        } else if self.eat(&T::Throw) {
            StmtKind::Throw(self.expression(0)?)
        } else if self.eat(&T::Try) {
            let body = self.block()?;
            let mut catches = Vec::new();
            while self.eat(&T::Catch) {
                let error = self.ty()?;
                let start = error.span.start;
                let binding = if self.eat(&T::As) {
                    Some(self.name()?)
                } else {
                    None
                };
                let body = self.block()?;
                let end = self.tokens[self.i - 1].span.end;
                catches.push(CatchArm {
                    error,
                    binding,
                    body,
                    span: start..end,
                });
                if catches.len() > 16 {
                    return Err(self.err("EXC-001", "at most 16 catch arms"));
                }
            }
            let finally = if self.eat(&T::Finally) {
                Some(self.block()?)
            } else {
                None
            };
            if catches.is_empty() && finally.is_none() {
                return Err(self.err(
                    "EXC-001",
                    "try requires at least one typed catch or finally",
                ));
            }
            StmtKind::Try {
                body,
                catches,
                finally,
            }
        } else if self.eat(&T::Return) {
            // Bare return must be followed by a closing brace or semicolon.
            let value = if self.at(&T::RBrace) || self.at(&T::Semi) {
                None
            } else {
                Some(self.expression(0)?)
            };
            StmtKind::Return(value)
        } else if self.eat(&T::If) {
            let condition = self.expression(0)?;
            let yes = self.block()?;
            let no = if self.eat(&T::Else) {
                if self.at(&T::If) {
                    vec![self.stmt()?]
                } else {
                    self.block()?
                }
            } else {
                vec![]
            };
            StmtKind::If { condition, yes, no }
        } else if self.eat(&T::While) {
            let condition = self.expression(0)?;
            let body = self.block()?;
            StmtKind::While { condition, body }
        } else if self.eat(&T::Match) {
            let value = self.expression(0)?;
            self.expect(&T::LBrace, "'{'")?;
            let mut arms = Vec::new();
            while !self.at(&T::RBrace) {
                let (mut first, span) = self.name()?;
                let generic = matches!(first.as_str(), "Optional" | "Result") || self.at(&T::Lt);
                if generic {
                    first = self.type_after_name(first, span.clone())?.name;
                    if !self.at(&T::Dot) {
                        return Err(self.err(
                            "PAR-001",
                            "generic match qualifier requires a variant after '.'",
                        ));
                    }
                }
                let (qualifier, variant) = if self.eat(&T::Dot) {
                    let (v, _) = self.name()?;
                    (Some(first), v)
                } else {
                    (None, first)
                };
                let mut bindings = Vec::new();
                if self.eat(&T::LParen) {
                    if !self.at(&T::RParen) {
                        loop {
                            bindings.push(self.name()?);
                            if !self.eat(&T::Comma) || self.at(&T::RParen) {
                                break;
                            }
                        }
                    }
                    self.expect(&T::RParen, "')'")?;
                }
                self.expect(&T::FatArrow, "'=>'")?;
                let body = self.block()?;
                let end = self.tokens[self.i - 1].span.end;
                arms.push(MatchArm {
                    qualifier,
                    variant,
                    bindings,
                    body,
                    span: span.start..end,
                });
                self.eat(&T::Comma);
                self.eat(&T::Semi);
            }
            self.expect(&T::RBrace, "'}'")?;
            StmtKind::Match { value, arms }
        } else {
            let expr = self.expression(0)?;
            let compound = match self.cur().kind {
                T::Eq => Some(None),
                T::PlusEq => Some(Some(Bin::Add)),
                T::MinusEq => Some(Some(Bin::Sub)),
                T::StarEq => Some(Some(Bin::Mul)),
                T::SlashEq => Some(Some(Bin::Div)),
                T::PercentEq => Some(Some(Bin::Rem)),
                _ => None,
            };
            if let Some(compound) = compound {
                self.bump();
                let (name,dereference)=match expr.kind {
                    ExprKind::Name(name)=>(name,false),
                    ExprKind::Deref(name)=>(name,true),
                    _=>return Err(Diagnostic::new("PAR-003","assignment target must be a whole variable or dereferenced exclusive parameter",expr.span)),
                };
                let value = self.expression(0)?;
                StmtKind::Assign {
                    name,
                    dereference,
                    compound,
                    value,
                }
            } else {
                StmtKind::Expr(expr)
            }
        };
        self.depth -= 1;
        Ok(Stmt {
            kind,
            span: start..self.tokens[self.i - 1].span.end,
        })
    }
    fn precedence(k: &T) -> Option<(u8, Bin)> {
        Some(match k {
            T::Or => (1, Bin::Or),
            T::And => (2, Bin::And),
            T::EqEq => (3, Bin::Eq),
            T::Ne => (3, Bin::Ne),
            T::Lt => (4, Bin::Lt),
            T::Le => (4, Bin::Le),
            T::Gt => (4, Bin::Gt),
            T::Ge => (4, Bin::Ge),
            T::Plus => (5, Bin::Add),
            T::Minus => (5, Bin::Sub),
            T::Star => (6, Bin::Mul),
            T::Slash => (6, Bin::Div),
            T::Percent => (6, Bin::Rem),
            _ => return None,
        })
    }
    fn expression(&mut self, min: u8) -> Result<Expr> {
        self.depth += 1;
        if self.depth > 128 {
            return Err(self.err("PAR-002", "syntax nested too deeply (limit 128)"));
        }
        let mut lhs = self.prefix()?;
        let mut chain = 0;
        while let Some((prec, op)) = Self::precedence(&self.cur().kind) {
            if prec < min {
                break;
            }
            chain += 1;
            if chain > 64 {
                return Err(self.err("PAR-002", "expression operator chain exceeds limit 64"));
            }
            self.bump();
            let rhs = self.expression(prec + 1)?;
            let span = lhs.span.start..rhs.span.end;
            lhs = Expr {
                kind: ExprKind::Binary(op, Box::new(lhs), Box::new(rhs)),
                span,
            };
            self.validate_expr_depth(&lhs)?;
        }
        self.depth -= 1;
        Ok(lhs)
    }
    fn validate_expr_depth(&self, expr: &Expr) -> Result<()> {
        let mut pending = vec![(expr, 1usize)];
        while let Some((e, depth)) = pending.pop() {
            if depth > 128 {
                return Err(Diagnostic::new(
                    "PAR-002",
                    "expression tree exceeds depth 128",
                    e.span.clone(),
                ));
            }
            match &e.kind {
                ExprKind::Unary(_, v) => pending.push((v, depth + 1)),
                ExprKind::Binary(_, a, b) | ExprKind::Index(a, b) => {
                    pending.push((a, depth + 1));
                    pending.push((b, depth + 1));
                }
                ExprKind::Call(_, args)
                | ExprKind::GenericCall(_, _, args)
                | ExprKind::ArrayLiteral(args) => {
                    for v in args {
                        pending.push((v, depth + 1));
                    }
                }
                ExprKind::Construct(_, fields) => {
                    for field in fields {
                        pending.push((&field.value, depth + 1));
                    }
                }
                ExprKind::Field(base, _, _) => pending.push((base, depth + 1)),
                _ => {}
            }
        }
        Ok(())
    }
    fn prefix(&mut self) -> Result<Expr> {
        let expr = self.primary()?;
        self.postfix(expr)
    }
    #[inline(never)]
    fn postfix(&mut self, mut expr: Expr) -> Result<Expr> {
        loop {
            if self.eat(&T::Dot) {
                let (name, field_span) = self.name()?;
                let span = expr.span.start..field_span.end;
                expr = Expr {
                    kind: ExprKind::Field(Box::new(expr), name, field_span),
                    span,
                };
            } else if self.eat(&T::LBracket) {
                expr = self.index_expression(expr)?;
            } else {
                break;
            }
            self.validate_expr_depth(&expr)?;
        }
        Ok(expr)
    }
    #[inline(never)]
    fn index_expression(&mut self, expr: Expr) -> Result<Expr> {
        let index = self.expression(0)?;
        let end = self.expect(&T::RBracket, "']' after array index")?.span.end;
        let span = expr.span.start..end;
        Ok(Expr {
            kind: ExprKind::Index(Box::new(expr), Box::new(index)),
            span,
        })
    }
    #[inline(never)]
    fn array_literal(&mut self, start: usize) -> Result<Expr> {
        let mut values = Vec::new();
        if !self.at(&T::RBracket) {
            loop {
                values.push(self.expression(0)?);
                if values.len() > 16 {
                    return Err(self.err("TYPE-016", "maximum sixteen initialized array elements"));
                }
                if !self.eat(&T::Comma) || self.at(&T::RBracket) {
                    break;
                }
            }
        }
        let end = self
            .expect(&T::RBracket, "']' after array literal")?
            .span
            .end;
        Ok(Expr {
            kind: ExprKind::ArrayLiteral(values),
            span: start..end,
        })
    }
    #[inline(never)]
    fn heap_vec_capacity_literal(&mut self, n: String, start: usize) -> Result<Expr> {
        let tok = self.expect(
            &T::Number(String::new()),
            "canonical literal heap vector capacity 1..61",
        )?;
        let T::Number(raw) = tok.kind else {
            unreachable!()
        };
        let capacity = raw
            .parse::<u8>()
            .ok()
            .filter(|c| (1..=61).contains(c) && c.to_string() == raw)
            .ok_or_else(|| {
                Diagnostic::new(
                    "HEAP-002",
                    "heap.vec capacity requires canonical literal 1..61",
                    tok.span.clone(),
                )
            })?;
        let end = self
            .expect(&T::RParen, "')' after exact heap vector capacity")?
            .span
            .end;
        return Ok(Expr {
            kind: ExprKind::Call(
                n,
                vec![Expr {
                    kind: ExprKind::Int(i128::from(capacity)),
                    span: tok.span,
                }],
            ),
            span: start..end,
        });
    }
    #[inline(never)]
    fn identifier_primary(&mut self, mut n: String, span: Span) -> Result<Expr> {
        let start = span.start;
        let end = span.end;
        // Double colon unambiguously separates explicit type arguments
        // from ordinary arithmetic and relational expressions.
        if self.at(&T::Colon)
            && matches!(self.tokens.get(self.i + 1).map(|t| &t.kind), Some(T::Colon))
        {
            self.bump();
            self.bump();
            self.expect(&T::Lt, "'<' after '::'")?;
            let mut types = Vec::new();
            loop {
                types.push(self.ty()?);
                if types.len() > 4 {
                    return Err(self.err(
                        "GEN-001",
                        "generic call supports at most four type arguments",
                    ));
                }
                if !self.eat(&T::Comma) {
                    break;
                }
            }
            let type_end = self.expect(&T::Gt, "'>' after type arguments")?.span.end;
            let named = self.at(&T::LParen)
                && matches!(
                    self.tokens.get(self.i + 1).map(|t| &t.kind),
                    Some(T::Ident(_))
                )
                && matches!(self.tokens.get(self.i + 2).map(|t| &t.kind), Some(T::Colon))
                && !matches!(self.tokens.get(self.i + 3).map(|t| &t.kind), Some(T::Colon));
            if self.at(&T::Dot) || named {
                if matches!(n.as_str(), "Optional" | "Result") {
                    return Err(self.err(
                        "PAR-001",
                        "built-in value constructors use Type<...>.Variant(...) syntax",
                    ));
                }
                n = self.register_type(n, types, start..type_end).name;
            } else {
                self.expect(&T::LParen, "'(' after type arguments")?;
                let mut args = Vec::new();
                if !self.at(&T::RParen) {
                    loop {
                        args.push(self.expression(0)?);
                        if !self.eat(&T::Comma) || self.at(&T::RParen) {
                            break;
                        }
                    }
                }
                let end = self.expect(&T::RParen, "')'")?.span.end;
                let result = Expr {
                    kind: ExprKind::GenericCall(n, types, args),
                    span: start..end,
                };
                self.validate_expr_depth(&result)?;
                return Ok(result);
            }
        }
        let generic = matches!(n.as_str(), "Optional" | "Result");
        if generic {
            n = self.type_after_name(n, span.clone())?.name;
        }
        // Preserve existing qualified external-call parsing, including
        // rejection of unknown external calls. A bare dot is a field.
        let qualified_call = matches!(self.tokens.get(self.i).map(|t| &t.kind), Some(T::Dot))
            && matches!(
                self.tokens.get(self.i + 1).map(|t| &t.kind),
                Some(T::Ident(_))
            )
            && matches!(
                self.tokens.get(self.i + 2).map(|t| &t.kind),
                Some(T::LParen)
            );
        if generic && !qualified_call {
            return Err(self.err(
                "PAR-001",
                "generic value requires an explicit qualified variant constructor",
            ));
        }
        if qualified_call {
            self.bump();
            let (part, _) = self.name()?;
            n.push('.');
            n.push_str(&part);
        }
        if self.eat(&T::LParen) {
            if n == "heap.vec" {
                return self.heap_vec_capacity_literal(n, start);
            }
            let named = matches!(self.tokens.get(self.i).map(|t| &t.kind), Some(T::Ident(_)))
                && matches!(self.tokens.get(self.i + 1).map(|t| &t.kind), Some(T::Colon))
                && !matches!(self.tokens.get(self.i + 2).map(|t| &t.kind), Some(T::Colon));
            let kind = if named {
                let mut fields = Vec::new();
                loop {
                    let (name, field_span) = self.name()?;
                    self.expect(&T::Colon, "':'")?;
                    let value = self.expression(0)?;
                    let end = value.span.end;
                    fields.push(FieldInit {
                        name,
                        value,
                        span: field_span.start..end,
                    });
                    if !self.eat(&T::Comma) || self.at(&T::RParen) {
                        break;
                    }
                }
                ExprKind::Construct(n, fields)
            } else {
                let mut args = Vec::new();
                if !self.at(&T::RParen) {
                    loop {
                        args.push(self.expression(0)?);
                        if !self.eat(&T::Comma) || self.at(&T::RParen) {
                            break;
                        }
                    }
                }
                ExprKind::Call(n, args)
            };
            let e = self.expect(&T::RParen, "')'")?.span.end;
            let result = Expr {
                kind,
                span: start..e,
            };
            self.validate_expr_depth(&result)?;
            return Ok(result);
        }
        Ok(Expr {
            kind: ExprKind::Name(n),
            span: start..end,
        })
    }
    fn primary(&mut self) -> Result<Expr> {
        let token = self.bump();
        let start = token.span.start;
        let end = token.span.end;
        let kind = match token.kind {
            T::Number(n) => ExprKind::Int(n.parse::<u64>().map_err(|_| {
                Diagnostic::new(
                    "TYPE-002",
                    "integer literal magnitude outside unsigned 64-bit range",
                    token.span.clone(),
                )
            })? as i128),
            T::Str(s) => ExprKind::String(s),
            T::True => ExprKind::Bool(true),
            T::False => ExprKind::Bool(false),
            T::Amp | T::Star => {
                let kind = if token.kind == T::Amp {
                    let mutable = self.eat(&T::Mut);
                    let (name, _) = self.name()?;
                    ExprKind::Borrow { name, mutable }
                } else {
                    let (name, _) = self.name()?;
                    ExprKind::Deref(name)
                };
                return Ok(Expr {
                    kind,
                    span: start..self.tokens[self.i - 1].span.end,
                });
            }
            T::Minus | T::Not => {
                let op = if token.kind == T::Minus {
                    Unary::Neg
                } else {
                    Unary::Not
                };
                // Preserve sign+literal until semantic width inference.
                if op == Unary::Neg {
                    if let T::Number(n) = &self.cur().kind {
                        let magnitude = n.parse::<u64>().map_err(|_| {
                            Diagnostic::new(
                                "TYPE-002",
                                "integer literal magnitude outside unsigned 64-bit range",
                                self.cur().span.clone(),
                            )
                        })?;
                        let e = self.bump().span.end;
                        return Ok(Expr {
                            kind: ExprKind::Int(-(magnitude as i128)),
                            span: start..e,
                        });
                    }
                }
                let expr = self.expression(7)?;
                let end = expr.span.end;
                let result = Expr {
                    kind: ExprKind::Unary(op, Box::new(expr)),
                    span: start..end,
                };
                self.validate_expr_depth(&result)?;
                return Ok(result);
            }
            T::LBracket => return self.array_literal(start),
            T::LParen => {
                let mut expr = self.expression(0)?;
                let e = self.expect(&T::RParen, "')'")?.span.end;
                expr.span = start..e;
                return Ok(expr);
            }
            T::Ident(n) => return self.identifier_primary(n, token.span),
            _ => {
                return Err(Diagnostic::new(
                    "PAR-001",
                    format!("expected expression, found {:?}", token.kind),
                    token.span,
                ))
            }
        };
        Ok(Expr {
            kind,
            span: start..end,
        })
    }
}
