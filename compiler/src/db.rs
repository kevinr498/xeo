//! Closed, offline PostgreSQL schema compiler. Uses the Xeo lexer and scalar
//! integer semantics. No database connection, SQL execution or raw SQL input.
use crate::{
    ast::Span,
    diag::{Diagnostic, Result},
    lexer::{self, Token, TokenKind as T},
    types::Integer,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

#[path = "db_migration.rs"]
pub mod migration;

pub const MAX_TABLES: usize = 32;
pub const MAX_FIELDS: usize = 64;
pub const MAX_NOMINALS: usize = 128;
pub const MAX_QUERIES: usize = 64;
pub const MAX_PARAMS: usize = 16;
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scalar {
    Integer(Integer),
    Bool,
    String,
    Uuid,
}
impl Scalar {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "Bool" => Some(Self::Bool),
            "String" => Some(Self::String),
            "UUID" => Some(Self::Uuid),
            _ => Integer::from_name(name).map(Self::Integer),
        }
    }
    pub fn logical_name(&self) -> String {
        match self {
            Self::Integer(i) => {
                if i.signed && i.bits == 64 {
                    "Int64".into()
                } else {
                    i.to_string()
                }
            }
            Self::Bool => "Bool".into(),
            Self::String => "String".into(),
            Self::Uuid => "UUID".into(),
        }
    }
    pub fn postgres_type(&self) -> &'static str {
        match self {
            Self::Bool => "BOOLEAN",
            Self::String => "TEXT",
            Self::Uuid => "UUID",
            Self::Integer(Integer {
                signed: true,
                bits: 8 | 16,
            })
            | Self::Integer(Integer {
                signed: false,
                bits: 8,
            }) => "SMALLINT",
            Self::Integer(Integer {
                signed: true,
                bits: 32,
            })
            | Self::Integer(Integer {
                signed: false,
                bits: 16,
            }) => "INTEGER",
            Self::Integer(Integer {
                signed: true,
                bits: 64,
            })
            | Self::Integer(Integer {
                signed: false,
                bits: 32,
            }) => "BIGINT",
            Self::Integer(Integer {
                signed: false,
                bits: 64,
            }) => "NUMERIC",
            _ => unreachable!("validated integer width"),
        }
    }
    pub fn postgres_oid(&self) -> u32 {
        match self.postgres_type() {
            "BOOLEAN" => 16,
            "TEXT" => 25,
            "UUID" => 2950,
            "SMALLINT" => 21,
            "INTEGER" => 23,
            "BIGINT" => 20,
            "NUMERIC" => 1700,
            _ => unreachable!("validated scalar"),
        }
    }
    fn constraint(&self, column: &str) -> Option<String> {
        match self {
            Self::Integer(i) if !i.signed && i.bits == 64 => Some(format!(
                "{column} = pg_catalog.trunc({column}) AND {column} >= 0 AND {column} <= {}",
                i.max()
            )),
            Self::Integer(i) if !i.signed || i.bits == 8 => Some(format!(
                "{column} >= {} AND {column} <= {}",
                i.min(),
                i.max()
            )),
            _ => None,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogicalType {
    pub nominal: Option<String>,
    pub scalar: Scalar,
}
impl LogicalType {
    pub fn name(&self) -> String {
        self.nominal
            .clone()
            .unwrap_or_else(|| self.scalar.logical_name())
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub ty: LogicalType,
    pub nullable: bool,
    pub primary: bool,
    pub unique: bool,
    pub index: bool,
    pub reference: Option<Reference>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    pub model: String,
    pub table: String,
    pub field: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Model {
    pub name: String,
    pub table: String,
    pub fields: Vec<Field>,
    /// Present only in compiler-checked tenant-scoped schema units.
    pub tenant_key: Option<String>,
    pub version_key: Option<String>,
    pub outbox: bool,
    pub delivery: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schema {
    nominals: BTreeMap<String, Scalar>,
    models: Vec<Model>,
    queries: Vec<Query>,
    inserts: Vec<Insert>,
    lookups: Vec<Lookup>,
    enqueues: Vec<Enqueue>,
    updates: Vec<Update>,
    tenant_nominal: Option<String>,
}
/// Immutable, compiler-validated INSERT plan. No public constructor or
/// mutation of approved names, fields, parameters or SQL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Insert {
    name: String,
    model: String,
    table: String,
    parameters: Vec<QueryParameter>,
    bindings: Vec<(String, usize)>,
    tenant_parameter: Option<usize>,
}
impl Insert {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn model(&self) -> &str {
        &self.model
    }
    pub fn table(&self) -> &str {
        &self.table
    }
    pub fn parameters(&self) -> &[QueryParameter] {
        &self.parameters
    }
    /// Zero-based exact tenant-key bind position, only in tenant schema plans.
    pub fn tenant_parameter(&self) -> Option<usize> {
        self.tenant_parameter
    }
    pub fn bindings(&self) -> &[(String, usize)] {
        &self.bindings
    }
    pub fn sql(&self) -> String {
        format!(
            "INSERT INTO {} ({}) VALUES ({})",
            qtable(&self.table),
            self.bindings
                .iter()
                .map(|(f, _)| quote(f))
                .collect::<Vec<_>>()
                .join(", "),
            self.bindings
                .iter()
                .map(|(_, p)| format!("${p}"))
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}
/// Sealed outbox-only capability; no conversion to ordinary Insert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enqueue(Insert);
impl Enqueue {
    pub fn name(&self) -> &str {
        self.0.name()
    }
    pub fn model(&self) -> &str {
        self.0.model()
    }
    pub fn table(&self) -> &str {
        self.0.table()
    }
    pub fn parameters(&self) -> &[QueryParameter] {
        self.0.parameters()
    }
    pub fn bindings(&self) -> &[(String, usize)] {
        self.0.bindings()
    }
    pub fn sql(&self) -> String {
        self.0.sql()
    }
}
/// Sealed, exact primary-key-bound UPDATE; no arbitrary SQL or conversion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    name: String,
    model: String,
    table: String,
    parameters: Vec<QueryParameter>,
    assignments: Vec<(String, usize)>,
    predicate: (String, usize),
    version_predicate: Option<(String, usize)>,
}
impl Update {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn model(&self) -> &str {
        &self.model
    }
    pub fn table(&self) -> &str {
        &self.table
    }
    pub fn parameters(&self) -> &[QueryParameter] {
        &self.parameters
    }
    pub fn assignments(&self) -> &[(String, usize)] {
        &self.assignments
    }
    pub fn predicate(&self) -> &(String, usize) {
        &self.predicate
    }
    pub fn version_predicate(&self) -> Option<&(String, usize)> {
        self.version_predicate.as_ref()
    }
    pub fn sql(&self) -> String {
        let mut sets = self
            .assignments
            .iter()
            .map(|(f, p)| format!("{} = ${p}", quote(f)))
            .collect::<Vec<_>>()
            .join(", ");
        let mut condition = String::new();
        if let Some((field, parameter)) = &self.version_predicate {
            let q = quote(field);
            sets.push_str(&format!(
                ", {q} = {q} OPERATOR(pg_catalog.+) 1::pg_catalog.numeric"
            ));
            condition = format!(" AND {q} OPERATOR(pg_catalog.=) ${parameter}");
        }
        format!(
            "UPDATE {} SET {sets} WHERE {} OPERATOR(pg_catalog.=) ${}{condition}",
            qtable(&self.table),
            quote(&self.predicate.0),
            self.predicate.1
        )
    }
}
#[derive(Debug)]
struct RawUpdate {
    name: String,
    params: Vec<(String, String)>,
    model: String,
    assignments: Vec<(String, String)>,
    predicate: (String, String),
    version_predicate: Option<(String, String)>,
    span: Span,
}
#[derive(Debug)]
struct RawInsert {
    enqueue: bool,
    name: String,
    params: Vec<(String, String)>,
    model: String,
    fields: Vec<String>,
    values: Vec<String>,
    span: Span,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryParameter {
    pub name: String,
    pub ty: LogicalType,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub name: String,
    pub model: String,
    pub table: String,
    pub parameters: Vec<QueryParameter>,
    pub projection: Vec<Field>,
    pub predicates: Vec<(String, usize)>,
    pub at_most_one: bool,
}
impl Query {
    pub fn sql(&self) -> String {
        let mut sql = format!(
            "SELECT {} FROM {}",
            self.projection
                .iter()
                .map(|f| quote(&f.name))
                .collect::<Vec<_>>()
                .join(", "),
            qtable(&self.table)
        );
        if !self.predicates.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(
                &self
                    .predicates
                    .iter()
                    .map(|(f, p)| format!("{} OPERATOR(pg_catalog.=) ${}", quote(f), p))
                    .collect::<Vec<_>>()
                    .join(" AND "),
            );
        }
        sql
    }
}
/// A sealed SELECT plan authorized only in a mixed read-write transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lookup(Query, Option<usize>);
impl Lookup {
    /// Zero-based exact tenant-key predicate bind position.
    pub fn tenant_parameter(&self) -> Option<usize> {
        self.1
    }
    pub fn name(&self) -> &str {
        &self.0.name
    }
    pub fn sql(&self) -> String {
        self.0.sql()
    }
    pub fn parameters(&self) -> &[QueryParameter] {
        &self.0.parameters
    }
    pub fn projection(&self) -> &[Field] {
        &self.0.projection
    }
    pub fn predicates(&self) -> &[(String, usize)] {
        &self.0.predicates
    }
    pub fn model(&self) -> &str {
        &self.0.model
    }
    pub fn table(&self) -> &str {
        &self.0.table
    }
}
#[derive(Debug)]
struct RawQuery {
    lookup: bool,
    name: String,
    params: Vec<(String, String)>,
    projection: Vec<String>,
    model: String,
    predicates: Vec<(String, String)>,
    span: Span,
}
#[derive(Debug)]
struct RawField {
    tenant_key: bool,
    version: bool,
    name: String,
    ty: String,
    nullable: bool,
    primary: bool,
    unique: bool,
    index: bool,
    reference: Option<(String, String)>,
    span: Span,
}
#[derive(Debug)]
struct RawModel {
    outbox: bool,
    delivery: bool,
    tenant_scoped: bool,
    name: String,
    table: String,
    fields: Vec<RawField>,
    span: Span,
}
#[derive(Debug)]
struct RawNominal {
    name: String,
    base: String,
    span: Span,
}
fn err(code: &'static str, msg: impl Into<String>, span: Span) -> Diagnostic {
    Diagnostic::new(code, msg, span)
}
fn logical_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 63
        && (n.as_bytes()[0].is_ascii_alphabetic() || n.as_bytes()[0] == b'_')
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && n != "_"
        && !matches!(
            n,
            "Unit"
                | "Optional"
                | "Result"
                | "Owned"
                | "ArenaBox"
                | "any"
                | "Any"
                | "main"
                | "io"
                | "db"
                | "unwrap"
                | "own"
                | "take"
                | "allocate"
                | "extract"
                | "drop"
        )
        && Scalar::from_name(n).is_none()
}
fn physical_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 63
        && n != "_"
        && !n.starts_with("__xeo_")
        && (n.as_bytes()[0].is_ascii_lowercase() || n.as_bytes()[0] == b'_')
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}
pub(crate) fn schema_tokens(tokens: &[Token]) -> bool {
    matches!(tokens,[Token{kind:T::Import,..},Token{kind:T::Ident(a),..},Token{kind:T::Dot,..},Token{kind:T::Ident(b),..},..] if a=="std"&&b=="db")
}
fn lex_bounded(source: &str) -> Result<Vec<Token>> {
    if source.len() > 256 * 1024 {
        return Err(err("LEX-004", "source exceeds 256 KiB MVP limit", 0..0));
    }
    let tokens = lexer::lex(source)?;
    if tokens.len() > 8192 {
        return Err(err("LEX-004", "source exceeds 8192-token MVP limit", 0..0));
    }
    Ok(tokens)
}
pub fn is_schema_source(source: &str) -> Result<bool> {
    Ok(schema_tokens(&lex_bounded(source)?))
}
pub fn parse_schema(source: &str) -> Result<Schema> {
    let tokens = lex_bounded(source)?;
    if !schema_tokens(&tokens) {
        return Err(err(
            "DB-001",
            "schema source must begin with import std.db",
            0..0,
        ));
    }
    let mut parser = Parser { tokens, i: 4 };
    parser.parse(false, false).map(|(schema, _, _)| schema)
}
struct Parser {
    tokens: Vec<Token>,
    i: usize,
}
impl Parser {
    fn current(&self) -> &Token {
        &self.tokens[self.i]
    }
    fn eat(&mut self, kind: &T) -> bool {
        if &self.current().kind == kind {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn expect(&mut self, kind: &T, description: &str) -> Result<()> {
        if self.eat(kind) {
            Ok(())
        } else {
            Err(err(
                "DB-002",
                format!("expected {description} in schema-only source"),
                self.current().span.clone(),
            ))
        }
    }
    fn ident(&mut self) -> Result<(String, Span)> {
        let t = self.current().clone();
        if let T::Ident(n) = t.kind {
            self.i += 1;
            Ok((n, t.span))
        } else {
            Err(err("DB-002", "expected an identifier in schema", t.span))
        }
    }
    fn keyword(&mut self, name: &str) -> Result<Span> {
        let (n, span) = self.ident()?;
        if n != name {
            Err(err("DB-002", format!("expected '{name}' in schema"), span))
        } else {
            Ok(span)
        }
    }
    fn parse(
        &mut self,
        application: bool,
        write: bool,
    ) -> Result<(Schema, Option<RawInvocation>, Option<RawWriteInvocation>)> {
        self.eat(&T::Semi);
        let mut models = Vec::new();
        let mut nominals = Vec::new();
        let mut queries = Vec::new();
        let mut inserts = Vec::new();
        let mut updates = Vec::new();
        let mut invocation = None;
        let mut write_invocation = None;
        let mut handler = None;
        while self.current().kind != T::Eof {
            if self.eat(&T::Type) {
                let (name, span) = self.ident()?;
                self.expect(&T::Eq, "'='")?;
                self.expect(&T::Distinct, "'distinct'")?;
                let (base, _) = self.ident()?;
                nominals.push(RawNominal { name, base, span });
                if nominals.len() > MAX_NOMINALS {
                    return Err(err(
                        "DB-002",
                        "schema exceeds 128 nominal types",
                        self.current().span.clone(),
                    ));
                }
                self.eat(&T::Semi);
            } else if self.eat(&T::At) {
                let tenant_scoped = matches!(&self.current().kind,T::Ident(n) if n=="tenantScoped");
                if tenant_scoped {
                    self.keyword("tenantScoped")?;
                    self.expect(&T::At, "'@table' after @tenantScoped")?;
                    if application || write {
                        return Err(err(
                            "DB-018",
                            "tenant schemas are offline only; no native application execution",
                            self.current().span.clone(),
                        ));
                    }
                }
                let delivery = matches!(&self.current().kind,T::Ident(n) if n=="outboxDelivery");
                if delivery {
                    self.keyword("outboxDelivery")?;
                    self.expect(&T::At, "'@outbox' after @outboxDelivery")?;
                    if !matches!(&self.current().kind,T::Ident(n) if n=="outbox") {
                        return Err(err(
                            "DB-020",
                            "@outboxDelivery requires @outbox",
                            self.current().span.clone(),
                        ));
                    }
                }
                let outbox = matches!(&self.current().kind,T::Ident(n) if n=="outbox");
                if outbox {
                    self.keyword("outbox")?;
                    self.expect(&T::At, "'@table' after @outbox")?;
                    if tenant_scoped || application || write {
                        return Err(err(
                            "DB-019",
                            "outbox is only supported in ordinary schema and trusted host plans",
                            self.current().span.clone(),
                        ));
                    }
                }
                let span = self.keyword("table")?;
                self.expect(&T::LParen, "'('")?;
                let token = self.current().clone();
                let T::Str(table) = token.kind else {
                    return Err(err(
                        "DB-002",
                        "@table requires a literal physical table identifier",
                        token.span,
                    ));
                };
                self.i += 1;
                self.expect(&T::RParen, "')'")?;
                self.keyword("model")?;
                let (name, _) = self.ident()?;
                self.expect(&T::LBrace, "'{'")?;
                let mut fields = Vec::new();
                while !self.eat(&T::RBrace) {
                    fields.push(self.field()?);
                    if fields.len() > MAX_FIELDS {
                        return Err(err(
                            "DB-002",
                            "model exceeds 64 columns",
                            self.current().span.clone(),
                        ));
                    }
                    if !self.eat(&T::Comma) {
                        self.eat(&T::Semi);
                    }
                }
                models.push(RawModel {
                    outbox,
                    delivery,
                    tenant_scoped,
                    name,
                    table,
                    fields,
                    span,
                });
                if models.len() > MAX_TABLES {
                    return Err(err(
                        "DB-002",
                        "schema exceeds 32 tables",
                        self.current().span.clone(),
                    ));
                }
                self.eat(&T::Semi);
            } else if matches!(&self.current().kind, T::Ident(n) if n == "query" || n == "lookup") {
                if (write || application)
                    && matches!(&self.current().kind,T::Ident(n) if n=="lookup")
                {
                    return Err(err(
                        "DB-015",
                        "lookup declarations are schema-only in this release",
                        self.current().span.clone(),
                    ));
                }
                if write {
                    return Err(err(
                        "DB-012",
                        "write transaction profile forbids read query declarations",
                        self.current().span.clone(),
                    ));
                }
                queries.push(self.query()?);
                if queries.len() + inserts.len() + updates.len() > MAX_QUERIES {
                    return Err(err(
                        "DB-007",
                        "schema exceeds 64 queries",
                        self.current().span.clone(),
                    ));
                }
                self.eat(&T::Semi);
            } else if matches!(&self.current().kind,T::Ident(n) if n=="insert"||n=="enqueue") {
                if (application || write)
                    && matches!(&self.current().kind,T::Ident(n) if n=="enqueue")
                {
                    return Err(err(
                        "DB-019",
                        "enqueue declarations are trusted host schema-only",
                        self.current().span.clone(),
                    ));
                }
                if application {
                    return Err(err(
                        "DB-011",
                        "INSERT declarations require the separate native write transaction profile",
                        self.current().span.clone(),
                    ));
                }
                inserts.push(self.insert()?);
                if queries.len() + inserts.len() + updates.len() > MAX_QUERIES {
                    return Err(err(
                        "DB-011",
                        "schema exceeds 64 combined query/insert plans",
                        self.current().span.clone(),
                    ));
                }
                self.eat(&T::Semi);
            } else if matches!(&self.current().kind,T::Ident(n) if n=="update") {
                if application || write {
                    return Err(err(
                        "DB-021",
                        "UPDATE declarations are trusted host schema-only",
                        self.current().span.clone(),
                    ));
                }
                updates.push(self.update()?);
                if queries.len() + inserts.len() + updates.len() > MAX_QUERIES {
                    return Err(err(
                        "DB-021",
                        "schema exceeds 64 combined plans",
                        self.current().span.clone(),
                    ));
                }
                self.eat(&T::Semi);
            } else if write && self.current().kind == T::Fn {
                if matches!(self.tokens.get(self.i+1).map(|t|&t.kind),Some(T::Ident(n)) if n=="main")
                {
                    self.eat(&T::Fn);
                    let mut entry = self.write_invocation()?;
                    entry.handler = handler.take();
                    write_invocation = Some(entry);
                    self.expect(&T::Eof, "end of source after sole transaction entry")?;
                    break;
                }
                if handler.is_some() {
                    return Err(err(
                        "DB-013",
                        "only one rollback handler is supported",
                        self.current().span.clone(),
                    ));
                }
                let (f, instances, end) =
                    crate::parser::parse_function_at(self.tokens.clone(), self.i)?;
                handler = Some((f, instances));
                self.i = end;
                self.eat(&T::Semi);
                if self.current().kind != T::Fn
                    || !matches!(self.tokens.get(self.i+1).map(|t|&t.kind),Some(T::Ident(n)) if n=="main")
                {
                    return Err(err(
                        "DB-013",
                        "rollback handler must be immediately followed by terminal fn main",
                        self.current().span.clone(),
                    ));
                }
            } else if application && self.current().kind == T::Fn {
                if matches!(self.tokens.get(self.i+1).map(|t|&t.kind),Some(T::Ident(n)) if n=="main")
                {
                    self.eat(&T::Fn);
                    let mut entry = self.invocation()?;
                    entry.handler = handler.take();
                    invocation = Some(entry);
                    self.expect(&T::Eof, "end of source after sole database entry")?;
                    break;
                }
                if handler.is_some() {
                    return Err(err(
                        "DB-010",
                        "only one ordinary handler is supported",
                        self.current().span.clone(),
                    ));
                }
                let (f, instances, end) =
                    crate::parser::parse_function_at(self.tokens.clone(), self.i)?;
                handler = Some((f, instances));
                self.i = end;
                self.eat(&T::Semi);
                if self.current().kind != T::Fn
                    || !matches!(self.tokens.get(self.i+1).map(|t|&t.kind),Some(T::Ident(n)) if n=="main")
                {
                    return Err(err(
                        "DB-010",
                        "handler must be immediately followed by terminal fn main",
                        self.current().span.clone(),
                    ));
                }
            } else {
                return Err(err("DB-002","schema-only source supports distinct scalar types, @table models, and static query and INSERT declarations; no executable code or other imports",self.current().span.clone()));
            }
        }
        Ok((
            resolve(nominals, models, queries, inserts, updates)?,
            invocation,
            write_invocation,
        ))
    }
    fn write_invocation(&mut self) -> Result<RawWriteInvocation> {
        let span = self.keyword("main")?;
        self.expect(&T::LParen, "'('")?;
        self.expect(&T::RParen, "')'")?;
        self.expect(&T::LBrace, "'{'")?;
        let caught = self.eat(&T::Try);
        if caught {
            self.expect(&T::LBrace, "'{' after try")?;
        }
        self.keyword("transaction")?;
        self.keyword("db")?;
        self.expect(&T::LBrace, "'{'")?;
        let first = self.write_call()?;
        self.eat(&T::Semi);
        let staged = self.eat(&T::Try);
        if staged {
            if caught {
                return Err(err(
                    "DB-014",
                    "cannot combine outer and inner rollback catches",
                    span,
                ));
            }
            self.expect(&T::LBrace, "'{' before second INSERT")?;
        }
        let second = self.write_call()?;
        self.eat(&T::Semi);
        let catch_name = if staged {
            self.expect(&T::RBrace, "'}' after second INSERT")?;
            self.expect(&T::Catch, "'catch' after second INSERT")?;
            self.keyword("DbRollback")?;
            self.expect(&T::FatArrow, "'=>' before rollback handler")?;
            let name = self.ident()?.0;
            self.expect(&T::RBrace, "'}' after transaction scope")?;
            Some(name)
        } else {
            self.expect(&T::RBrace, "'}' after exactly two INSERT calls")?;
            if caught {
                self.expect(&T::RBrace, "'}' after try transaction")?;
                self.expect(&T::Catch, "'catch' after try transaction")?;
                self.keyword("DbRollback")?;
                self.expect(&T::FatArrow, "'=>' before rollback handler")?;
                Some(self.ident()?.0)
            } else {
                None
            }
        };
        self.expect(&T::RBrace, "'}' after transaction")?;
        Ok(RawWriteInvocation {
            first,
            second,
            span,
            catch_name,
            handler: None,
            staged,
        })
    }
    fn write_call(&mut self) -> Result<RawWriteCall> {
        self.keyword("db")?;
        self.expect(&T::Dot, "'.'")?;
        self.keyword("insert")?;
        self.expect(&T::LParen, "'('")?;
        let (name, span) = self.ident()?;
        let mut values = Vec::new();
        while self.eat(&T::Comma) {
            let (ty, at) = self.ident()?;
            self.expect(&T::LParen, "'('")?;
            let negative = self.eat(&T::Minus);
            let token = self.current().clone();
            let value = match token.kind {
                T::Number(n) => {
                    let n = n
                        .parse::<i128>()
                        .map_err(|_| err("DB-012", "invalid typed integer literal", at.clone()))?;
                    RawWriteValue::Integer(if negative { -n } else { n })
                }
                T::True if !negative => RawWriteValue::Bool(true),
                T::False if !negative => RawWriteValue::Bool(false),
                T::Str(v) if !negative => RawWriteValue::Text(v),
                _ => {
                    return Err(err(
                        "DB-012",
                        "only explicitly typed scalar literals are supported in transaction",
                        token.span,
                    ))
                }
            };
            self.i += 1;
            self.expect(&T::RParen, "')'")?;
            values.push((ty, value));
            if values.len() > MAX_PARAMS {
                return Err(err(
                    "DB-012",
                    "transaction INSERT exceeds 16 parameters",
                    span,
                ));
            }
        }
        self.expect(&T::RParen, "')'")?;
        Ok(RawWriteCall { name, values, span })
    }
    fn mixed_value(&mut self) -> Result<(String, RawWriteValue)> {
        let (ty, at) = self.ident()?;
        self.expect(&T::LParen, "'('")?;
        let negative = self.eat(&T::Minus);
        let token = self.current().clone();
        let value = match token.kind {
            T::Number(n) => {
                let n = n
                    .parse::<i128>()
                    .map_err(|_| err("DB-016", "invalid integer literal", at.clone()))?;
                RawWriteValue::Integer(if negative { -n } else { n })
            }
            T::True if !negative => RawWriteValue::Bool(true),
            T::False if !negative => RawWriteValue::Bool(false),
            T::Str(t) if !negative => RawWriteValue::Text(t),
            _ => {
                return Err(err(
                    "DB-016",
                    "explicit typed scalar literal required",
                    token.span,
                ))
            }
        };
        self.i += 1;
        self.expect(&T::RParen, "')'")?;
        Ok((ty, value))
    }
    fn literal(&mut self) -> Result<(String, i128)> {
        let (ty, span) = self.ident()?;
        self.expect(&T::LParen, "'('")?;
        let negative = self.eat(&T::Minus);
        let tok = self.current().clone();
        let T::Number(digits) = tok.kind else {
            return Err(err(
                "DB-008",
                "expected one typed decimal integer literal",
                tok.span,
            ));
        };
        self.i += 1;
        let value = digits
            .parse::<i128>()
            .map_err(|_| err("DB-008", "invalid integer literal", span.clone()))?;
        self.expect(&T::RParen, "')'")?;
        Ok((ty, if negative { -value } else { value }))
    }
    fn invocation(&mut self) -> Result<RawInvocation> {
        let span = self.keyword("main")?;
        self.expect(&T::LParen, "'('")?;
        self.expect(&T::RParen, "')'")?;
        self.expect(&T::LBrace, "'{'")?;
        self.keyword("db")?;
        self.expect(&T::Dot, "'.'")?;
        let (method, method_span) = self.ident()?;
        if !matches!(method.as_str(), "expectOne" | "applyOne") {
            return Err(err(
                "DB-008",
                "unsupported database entry method",
                method_span,
            ));
        }
        self.expect(&T::LParen, "'('")?;
        let (query, _) = self.ident()?;
        self.expect(&T::Comma, "','")?;
        let param = self.literal()?;
        self.expect(&T::Comma, "','")?;
        let (expected, handler_name) = if method == "expectOne" {
            (Some(self.literal()?), None)
        } else {
            (None, Some(self.ident()?.0))
        };
        self.expect(&T::RParen, "')'")?;
        self.eat(&T::Semi);
        self.expect(&T::RBrace, "'}'")?;
        Ok(RawInvocation {
            query,
            param,
            expected,
            handler_name,
            handler: None,
            span,
        })
    }
    fn insert(&mut self) -> Result<RawInsert> {
        let enqueue = matches!(&self.current().kind,T::Ident(n) if n=="enqueue");
        let span = self.keyword(if enqueue { "enqueue" } else { "insert" })?;
        let name = self.ident()?.0;
        self.expect(&T::LParen, "'('")?;
        let mut params = Vec::new();
        loop {
            let p = self.ident()?.0;
            self.expect(&T::Colon, "':'")?;
            let ty = self.ident()?.0;
            params.push((p, ty));
            if params.len() > MAX_PARAMS {
                return Err(err("DB-011", "INSERT exceeds 16 parameters", span));
            }
            if self.eat(&T::RParen) {
                break;
            }
            self.expect(&T::Comma, "','")?;
        }
        self.expect(&T::LBrace, "'{'")?;
        self.keyword("INSERT")?;
        self.keyword("INTO")?;
        let model = self.ident()?.0;
        self.expect(&T::LParen, "'('")?;
        let mut fields = Vec::new();
        loop {
            fields.push(self.ident()?.0);
            if fields.len() > MAX_PARAMS {
                return Err(err("DB-011", "INSERT exceeds 16 target fields", span));
            }
            if self.eat(&T::RParen) {
                break;
            }
            self.expect(&T::Comma, "','")?;
        }
        self.keyword("VALUES")?;
        self.expect(&T::LParen, "'('")?;
        let mut values = Vec::new();
        loop {
            self.expect(&T::Colon, "':'")?;
            values.push(self.ident()?.0);
            if values.len() > MAX_PARAMS {
                return Err(err("DB-011", "INSERT exceeds 16 values", span));
            }
            if self.eat(&T::RParen) {
                break;
            }
            self.expect(&T::Comma, "','")?;
        }
        self.expect(&T::RBrace, "'}'")?;
        Ok(RawInsert {
            enqueue,
            name,
            params,
            model,
            fields,
            values,
            span,
        })
    }
    fn update(&mut self) -> Result<RawUpdate> {
        let span = self.keyword("update")?;
        let name = self.ident()?.0;
        self.expect(&T::LParen, "'('")?;
        let mut params = Vec::new();
        loop {
            let p = self.ident()?.0;
            self.expect(&T::Colon, "':'")?;
            let ty = self.ident()?.0;
            params.push((p, ty));
            if params.len() > MAX_PARAMS {
                return Err(err("DB-021", "UPDATE exceeds 16 parameters", span));
            }
            if self.eat(&T::RParen) {
                break;
            }
            self.expect(&T::Comma, "','")?;
        }
        self.expect(&T::LBrace, "'{'")?;
        self.keyword("UPDATE")?;
        let model = self.ident()?.0;
        self.keyword("SET")?;
        let binding = |p: &mut Self| -> Result<(String, String)> {
            let field = p.ident()?.0;
            p.expect(&T::Eq, "'='")?;
            p.expect(&T::Colon, "':'")?;
            let param = p.ident()?.0;
            Ok((field, param))
        };
        let mut assignments = vec![binding(self)?];
        while self.eat(&T::Comma) {
            assignments.push(binding(self)?);
            if assignments.len() > 15 {
                return Err(err("DB-021", "UPDATE exceeds 15 SET fields", span));
            }
        }
        self.keyword("WHERE")?;
        let predicate = binding(self)?;
        let version_predicate = if matches!(&self.current().kind,T::Ident(n) if n == "AND") {
            self.keyword("AND")?;
            Some(binding(self)?)
        } else {
            None
        };
        self.expect(&T::RBrace, "'}'")?;
        Ok(RawUpdate {
            name,
            params,
            model,
            assignments,
            predicate,
            version_predicate,
            span,
        })
    }
    fn query(&mut self) -> Result<RawQuery> {
        let lookup = matches!(&self.current().kind,T::Ident(n) if n=="lookup");
        let span = self.keyword(if lookup { "lookup" } else { "query" })?;
        let (name, _) = self.ident()?;
        self.expect(&T::LParen, "'('")?;
        let mut params = Vec::new();
        if !self.eat(&T::RParen) {
            loop {
                let (name, _) = self.ident()?;
                self.expect(&T::Colon, "':'")?;
                let (ty, _) = self.ident()?;
                params.push((name, ty));
                if params.len() > MAX_PARAMS {
                    return Err(err("DB-007", "query exceeds 16 parameters", span));
                }
                if self.eat(&T::RParen) {
                    break;
                }
                self.expect(&T::Comma, "','")?;
            }
        }
        self.expect(&T::LBrace, "'{'")?;
        self.keyword("SELECT")?;
        let mut projection = vec![self.ident()?.0];
        while self.eat(&T::Comma) {
            projection.push(self.ident()?.0);
            if projection.len() > MAX_FIELDS {
                return Err(err("DB-007", "query exceeds 64 projected fields", span));
            }
        }
        self.keyword("FROM")?;
        let (model, _) = self.ident()?;
        let mut predicates = Vec::new();
        if matches!(&self.current().kind, T::Ident(n) if n == "WHERE") {
            self.keyword("WHERE")?;
            loop {
                let field = self.ident()?.0;
                self.expect(&T::Eq, "'='")?;
                self.expect(&T::Colon, "':'")?;
                let param = self.ident()?.0;
                predicates.push((field, param));
                if predicates.len() > MAX_PARAMS {
                    return Err(err("DB-007", "query exceeds 16 equality predicates", span));
                }
                if !matches!(&self.current().kind, T::Ident(n) if n == "AND") {
                    break;
                }
                self.keyword("AND")?;
            }
        }
        self.expect(&T::RBrace, "'}'")?;
        Ok(RawQuery {
            lookup,
            name,
            params,
            projection,
            model,
            predicates,
            span,
        })
    }
    fn field(&mut self) -> Result<RawField> {
        let span = self.current().span.clone();
        let mut annotations = BTreeSet::new();
        let mut reference = None;
        while self.eat(&T::At) {
            let (a, where_at) = self.ident()?;
            if !annotations.insert(a.clone()) {
                return Err(err(
                    "DB-003",
                    format!("duplicate field annotation @{a}"),
                    where_at,
                ));
            }
            match a.as_str() {
                "primary" | "unique" | "index" | "tenantKey" | "version" => {}
                "references" => {
                    self.expect(&T::LParen, "'('")?;
                    let (target, _) = self.ident()?;
                    self.expect(&T::Dot, "'.'")?;
                    let (field, _) = self.ident()?;
                    self.expect(&T::RParen, "')'")?;
                    reference = Some((target, field));
                }
                _ => {
                    return Err(err(
                        "DB-003",
                        format!("unsupported schema annotation @{a}"),
                        where_at,
                    ))
                }
            }
        }
        let (name, _) = self.ident()?;
        self.expect(&T::Colon, "':'")?;
        let (mut ty, _) = self.ident()?;
        let nullable = ty == "Optional";
        if nullable {
            self.expect(&T::Lt, "'<'")?;
            ty = self.ident()?.0;
            self.expect(&T::Gt, "'>'")?;
        }
        Ok(RawField {
            tenant_key: annotations.contains("tenantKey"),
            version: annotations.contains("version"),
            name,
            ty,
            nullable,
            primary: annotations.contains("primary"),
            unique: annotations.contains("unique"),
            index: annotations.contains("index"),
            reference,
            span,
        })
    }
}
fn resolve(
    nominal_decls: Vec<RawNominal>,
    raw: Vec<RawModel>,
    raw_queries: Vec<RawQuery>,
    raw_inserts: Vec<RawInsert>,
    raw_updates: Vec<RawUpdate>,
) -> Result<Schema> {
    let mut nominals = BTreeMap::new();
    let mut names = BTreeSet::new();
    let mut tables = BTreeSet::new();
    for n in nominal_decls {
        if !logical_name(&n.name) || !names.insert(n.name.clone()) {
            return Err(err(
                "DB-003",
                format!("invalid or duplicate nominal type '{}'", n.name),
                n.span,
            ));
        }
        let base = Scalar::from_name(&n.base).ok_or_else(|| {
            err(
                "DB-004",
                format!(
                    "distinct schema type '{}' must directly wrap a supported scalar",
                    n.name
                ),
                n.span.clone(),
            )
        })?;
        nominals.insert(n.name, base);
    }
    if raw.is_empty() {
        return Err(err("DB-002", "schema requires at least one model", 0..0));
    }
    for m in &raw {
        if !logical_name(&m.name) || !names.insert(m.name.clone()) {
            return Err(err(
                "DB-003",
                format!("invalid or duplicate logical model '{}'", m.name),
                m.span.clone(),
            ));
        }
        if !physical_name(&m.table) || !tables.insert(m.table.clone()) {
            return Err(err(
                "DB-003",
                format!("invalid or duplicate physical table '{}'", m.table),
                m.span.clone(),
            ));
        }
    }
    let tenant_scoped = raw.iter().any(|m| m.tenant_scoped);
    let outboxes = raw.iter().filter(|m| m.outbox).count();
    if outboxes > 1
        || (outboxes > 0 && tenant_scoped)
        || raw.iter().any(|m| {
            m.outbox != (m.table == "outbox_events")
                || m.table == "outbox_delivery"
                || m.delivery && !m.outbox
        })
    {
        return Err(err("DB-019","exactly one optional ordinary @outbox must use reserved physical table outbox_events; tenant or unmarked mappings forbidden",0..0));
    }

    if tenant_scoped {
        if raw.iter().any(|m| !m.tenant_scoped) {
            return Err(err(
                "DB-018",
                "cannot mix tenant-scoped and global models",
                0..0,
            ));
        }
        if raw_queries.iter().any(|q| !q.lookup) {
            return Err(err(
                "DB-018",
                "tenant schemas permit only scoped lookup and INSERT declarations, not read-only queries",
                0..0,
            ));
        }
    }
    if !raw_updates.is_empty() && (tenant_scoped || outboxes > 0) {
        return Err(err(
            "DB-021",
            "UPDATE plans are ordinary-only in this release",
            0..0,
        ));
    }
    let mut tenant_nominal: Option<String> = None;
    let mut models = Vec::new();
    for m in &raw {
        let mut seen = BTreeSet::new();
        let mut fields = Vec::new();
        let mut pk = 0;
        let mut tenant_key = None;
        let mut version_key = None;
        for f in &m.fields {
            if !physical_name(&f.name)
                || matches!(
                    f.name.as_str(),
                    "ctid" | "xmin" | "xmax" | "cmin" | "cmax" | "tableoid" | "oid"
                )
                || !seen.insert(f.name.clone())
            {
                return Err(err(
                    "DB-003",
                    format!("invalid or duplicate physical field '{}'", f.name),
                    f.span.clone(),
                ));
            }
            let ty = if let Some(s) = Scalar::from_name(&f.ty) {
                LogicalType {
                    nominal: None,
                    scalar: s,
                }
            } else if let Some(s) = nominals.get(&f.ty) {
                LogicalType {
                    nominal: Some(f.ty.clone()),
                    scalar: s.clone(),
                }
            } else {
                return Err(err(
                    "DB-004",
                    format!("unknown or unsupported scalar type '{}'", f.ty),
                    f.span.clone(),
                ));
            };
            if f.version {
                if tenant_scoped
                    || outboxes > 0
                    || version_key.is_some()
                    || f.nullable
                    || f.primary
                    || f.unique
                    || f.index
                    || f.reference.is_some()
                    || f.tenant_key
                    || ty.nominal.is_none()
                    || ty.scalar != Scalar::from_name("UInt64").unwrap()
                {
                    return Err(err("DB-021", "@version requires one ordinary nonnullable distinct UInt64 field without other annotations", f.span.clone()));
                }
                version_key = Some(f.name.clone());
            }
            if f.tenant_key {
                if !tenant_scoped
                    || tenant_key.is_some()
                    || f.nullable
                    || f.primary
                    || f.unique
                    || f.index
                    || f.reference.is_some()
                {
                    return Err(err("DB-018","tenant key requires exactly one unannotated nonnullable nominal UUID field in each scoped model",f.span.clone()));
                }
                let Some(nominal) = ty.nominal.as_ref().filter(|_| ty.scalar == Scalar::Uuid)
                else {
                    return Err(err(
                        "DB-018",
                        "tenant key must be a declared distinct UUID nominal",
                        f.span.clone(),
                    ));
                };
                if tenant_nominal.as_ref().is_some_and(|n| n != nominal) {
                    return Err(err(
                        "DB-018",
                        "all tenant keys must use the same exact nominal UUID type",
                        f.span.clone(),
                    ));
                }
                tenant_nominal = Some(nominal.clone());
                tenant_key = Some(f.name.clone());
            }
            if f.primary {
                pk += 1;
                if f.nullable {
                    return Err(err(
                        "DB-003",
                        "primary key cannot be Optional",
                        f.span.clone(),
                    ));
                }
            }
            if (f.primary && (f.unique || f.index)) || (f.unique && f.index) {
                return Err(err(
                    "DB-003",
                    "primary/unique already create indexes; redundant annotations are rejected",
                    f.span.clone(),
                ));
            }
            fields.push(Field {
                name: f.name.clone(),
                ty,
                nullable: f.nullable,
                primary: f.primary,
                unique: f.unique,
                index: f.index,
                reference: f.reference.as_ref().map(|(model, field)| Reference {
                    model: model.clone(),
                    table: String::new(),
                    field: field.clone(),
                }),
            });
        }
        if pk != 1 {
            return Err(err(
                "DB-003",
                format!(
                    "model '{}' requires exactly one nonnullable @primary field",
                    m.name
                ),
                m.span.clone(),
            ));
        }
        if tenant_scoped && tenant_key.is_none() {
            return Err(err(
                "DB-018",
                "each tenant-scoped model requires exactly one @tenantKey",
                m.span.clone(),
            ));
        }
        if m.outbox {
            let valid = fields.len() == 4
                && fields.iter().map(|f| f.name.as_str()).eq([
                    "id",
                    "idempotency_key",
                    "topic",
                    "payload",
                ])
                && fields
                    .iter()
                    .all(|f| !f.nullable && !f.index && f.reference.is_none())
                && fields[0].primary
                && !fields[0].unique
                && fields[0].ty.scalar == Scalar::Uuid
                && fields[0].ty.nominal.is_some()
                && !fields[1].primary
                && fields[1].unique
                && fields[1].ty.scalar == Scalar::Uuid
                && fields[1].ty.nominal.is_some()
                && fields[0].ty.nominal != fields[1].ty.nominal
                && fields[2..].iter().all(|f| {
                    !f.primary
                        && !f.unique
                        && f.ty.scalar == Scalar::String
                        && f.ty.nominal.is_none()
                });
            if !valid {
                return Err(err("DB-019","outbox requires exact id primary and idempotency_key unique distinct UUID nominals, topic and payload String; no other fields or annotations",m.span.clone()));
            }
        }
        models.push(Model {
            outbox: m.outbox,
            delivery: m.delivery,
            name: m.name.clone(),
            table: m.table.clone(),
            fields,
            tenant_key,
            version_key,
        });
    }
    if let Some(nominal) = tenant_nominal.as_ref() {
        for (model, decl) in models.iter().zip(&raw) {
            for (field, raw_field) in model.fields.iter().zip(&decl.fields) {
                if field.ty.nominal.as_ref() == Some(nominal)
                    && model.tenant_key.as_deref() != Some(field.name.as_str())
                {
                    return Err(err("DB-018","tenant-key nominal is reserved for @tenantKey fields, not entity or reference fields",raw_field.span.clone()));
                }
            }
        }
    }
    if let Some(outbox) = models.iter().find(|m| m.outbox) {
        if models
            .iter()
            .flat_map(|m| m.fields.iter())
            .any(|f| f.reference.as_ref().is_some_and(|r| r.model == outbox.name))
        {
            return Err(err(
                "DB-019",
                "foreign keys to the outbox are unsupported",
                0..0,
            ));
        }
    }
    // Resolve all references against the complete closed schema, then emit
    // foreign keys after table creation so self/cyclic references are sound.
    let lookup: BTreeMap<_, _> = models
        .iter()
        .map(|m| (m.name.clone(), (m.table.clone(), m.fields.clone())))
        .collect();
    for (model, decl) in models.iter_mut().zip(&raw) {
        for (field, raw_field) in model.fields.iter_mut().zip(&decl.fields) {
            if let Some(reference) = &mut field.reference {
                let (table, target_fields) = lookup.get(&reference.model).ok_or_else(|| {
                    err(
                        "DB-005",
                        format!("unknown referenced model '{}'", reference.model),
                        raw_field.span.clone(),
                    )
                })?;
                let target = target_fields
                    .iter()
                    .find(|f| f.name == reference.field)
                    .ok_or_else(|| {
                        err(
                            "DB-005",
                            format!(
                                "unknown referenced field '{}.{}'",
                                reference.model, reference.field
                            ),
                            raw_field.span.clone(),
                        )
                    })?;
                if target.nullable || !(target.primary || target.unique) {
                    return Err(err(
                        "DB-005",
                        "foreign key target must be a nonnullable primary or unique field",
                        raw_field.span.clone(),
                    ));
                }
                if field.ty != target.ty {
                    return Err(err("DB-005",format!("foreign key logical type mismatch: {} vs {} (nominal identities must match)",field.ty.name(),target.ty.name()),raw_field.span.clone()));
                }
                reference.table = table.clone();
            }
        }
    }
    models.sort_by(|a, b| a.table.cmp(&b.table));
    let mut queries = Vec::new();
    let mut lookups = Vec::new();
    for raw in raw_queries {
        let fail = |message: String| err("DB-007", message, raw.span.clone());
        if !logical_name(&raw.name) || !names.insert(raw.name.clone()) {
            return Err(fail(format!(
                "invalid or duplicate query name '{}'",
                raw.name
            )));
        }
        let model = models
            .iter()
            .find(|m| m.name == raw.model)
            .ok_or_else(|| fail(format!("unknown query model '{}'", raw.model)))?;
        if model.outbox {
            return Err(fail(
                "outbox has no ordinary query or lookup authority".into(),
            ));
        }
        let mut parameters = Vec::new();
        let mut param_names = BTreeSet::new();
        for (name, ty) in &raw.params {
            if !logical_name(name) || !param_names.insert(name.clone()) {
                return Err(fail(format!(
                    "invalid or duplicate query parameter '{name}'"
                )));
            }
            let ty = if let Some(scalar) = Scalar::from_name(ty) {
                LogicalType {
                    nominal: None,
                    scalar,
                }
            } else if let Some(scalar) = nominals.get(ty) {
                LogicalType {
                    nominal: Some(ty.clone()),
                    scalar: scalar.clone(),
                }
            } else {
                return Err(fail(format!(
                    "unknown or unsupported nonnullable query parameter type '{ty}'"
                )));
            };
            parameters.push(QueryParameter {
                name: name.clone(),
                ty,
            });
        }
        let field = |name: &str| {
            model
                .fields
                .iter()
                .find(|f| f.name == name)
                .ok_or_else(|| fail(format!("unknown query field '{}.{name}'", model.name)))
        };
        let mut projected = BTreeSet::new();
        let mut projection = Vec::new();
        for name in &raw.projection {
            if !projected.insert(name) {
                return Err(fail(format!("duplicate projected field '{name}'")));
            }
            projection.push(field(name)?.clone());
        }
        let mut predicates = Vec::new();
        let mut filtered = BTreeSet::new();
        let mut used = BTreeSet::new();
        let mut at_most_one = false;
        for (name, param) in &raw.predicates {
            if !filtered.insert(name) {
                return Err(fail(format!("duplicate predicate field '{name}'")));
            }
            let f = field(name)?;
            let p = parameters
                .iter()
                .position(|p| p.name == *param)
                .ok_or_else(|| fail(format!("unknown query parameter '{param}'")))?;
            if f.nullable || f.ty != parameters[p].ty {
                return Err(fail(format!("query predicate requires exact nonnullable logical type: '{}.{}' vs parameter '{}'",model.name,name,param)));
            }
            at_most_one |= f.primary || f.unique;
            used.insert(p);
            predicates.push((name.clone(), p + 1));
        }
        if used.len() != parameters.len() {
            return Err(fail("every declared query parameter must be used".into()));
        }
        let tenant_parameter = if let Some(key) = &model.tenant_key {
            Some(
                predicates
                    .iter()
                    .find(|(field, _)| field == key)
                    .ok_or_else(|| {
                        fail("tenant lookup must explicitly bind its tenant key".into())
                    })?
                    .1
                    - 1,
            )
        } else {
            None
        };
        if raw.lookup
            && (parameters.len() != if tenant_parameter.is_some() { 2 } else { 1 }
                || projection.len() != 1
                || projection[0].nullable
                || !at_most_one)
        {
            return Err(fail(if tenant_scoped {
                "tenant lookup requires exact tenant and entity key parameters, one nonnullable projection and at-most-one cardinality".into()
            } else {
                "lookup requires exactly one nonnullable parameter and scalar projection and at-most-one cardinality".into()
            }));
        }
        let query = Query {
            name: raw.name,
            model: model.name.clone(),
            table: model.table.clone(),
            parameters,
            projection,
            predicates,
            at_most_one,
        };
        if raw.lookup {
            lookups.push(Lookup(query, tenant_parameter));
        } else {
            queries.push(query);
        }
    }
    queries.sort_by(|a, b| a.name.cmp(&b.name));
    lookups.sort_by(|a, b| a.name().cmp(b.name()));
    let mut inserts = Vec::new();
    let mut enqueues = Vec::new();
    for raw in raw_inserts {
        let fail = |message: String| err("DB-011", message, raw.span.clone());
        if !logical_name(&raw.name) || !names.insert(raw.name.clone()) {
            return Err(fail(format!(
                "invalid or duplicate INSERT name '{}'",
                raw.name
            )));
        }
        let model = models
            .iter()
            .find(|m| m.name == raw.model)
            .ok_or_else(|| fail(format!("unknown INSERT model '{}'", raw.model)))?;
        if model.outbox != raw.enqueue {
            return Err(fail(
                "outbox requires enqueue; enqueue requires marked outbox".into(),
            ));
        }
        let mut parameters = Vec::new();
        let mut param_names = BTreeSet::new();
        for (name, ty) in &raw.params {
            if !logical_name(name) || !param_names.insert(name.clone()) {
                return Err(fail(format!(
                    "invalid or duplicate INSERT parameter '{name}'"
                )));
            }
            let ty = if let Some(scalar) = Scalar::from_name(ty) {
                LogicalType {
                    nominal: None,
                    scalar,
                }
            } else if let Some(scalar) = nominals.get(ty) {
                LogicalType {
                    nominal: Some(ty.clone()),
                    scalar: scalar.clone(),
                }
            } else {
                return Err(fail(format!(
                    "unknown or unsupported nonnullable INSERT parameter type '{ty}'"
                )));
            };
            parameters.push(QueryParameter {
                name: name.clone(),
                ty,
            });
        }
        if raw.fields.len() != raw.values.len() {
            return Err(fail("INSERT target and value counts differ".into()));
        }
        let mut columns = BTreeSet::new();
        let mut used = BTreeSet::new();
        let mut bindings = Vec::new();
        for (name, param) in raw.fields.iter().zip(&raw.values) {
            if !columns.insert(name.clone()) {
                return Err(fail(format!("duplicate INSERT target '{name}'")));
            }
            let f = model
                .fields
                .iter()
                .find(|f| f.name == *name)
                .ok_or_else(|| fail(format!("unknown INSERT field '{}.{name}'", model.name)))?;
            if f.nullable {
                return Err(fail(format!(
                    "nullable INSERT field '{name}' must be omitted in this profile"
                )));
            }
            let p = parameters
                .iter()
                .position(|p| p.name == *param)
                .ok_or_else(|| fail(format!("unknown INSERT parameter '{param}'")))?;
            if f.ty != parameters[p].ty {
                return Err(fail(format!("INSERT field '{name}' requires exact nonnullable logical type of parameter '{param}'")));
            }
            used.insert(p);
            bindings.push((name.clone(), p + 1));
        }
        if used.len() != parameters.len() {
            return Err(fail("every INSERT parameter must be used".into()));
        }
        if model
            .fields
            .iter()
            .any(|f| !f.nullable && !columns.contains(&f.name))
        {
            return Err(fail(
                "every nonnullable model field must appear exactly once in INSERT".into(),
            ));
        }
        let tenant_parameter = if let Some(key) = &model.tenant_key {
            Some(
                bindings
                    .iter()
                    .find(|(field, _)| field == key)
                    .ok_or_else(|| {
                        fail("tenant INSERT must explicitly bind its tenant key".into())
                    })?
                    .1
                    - 1,
            )
        } else {
            None
        };
        if raw.enqueue && (parameters.len() != 4 || bindings.len() != 4 || used.len() != 4) {
            return Err(fail(
                "enqueue requires four distinct explicit typed parameters".into(),
            ));
        }
        let insert = Insert {
            name: raw.name,
            model: model.name.clone(),
            table: model.table.clone(),
            parameters,
            bindings,
            tenant_parameter,
        };
        if raw.enqueue {
            enqueues.push(Enqueue(insert));
        } else {
            inserts.push(insert);
        }
    }
    enqueues.sort_by(|a, b| a.name().cmp(b.name()));
    if outboxes > 0 && enqueues.is_empty() {
        return Err(err(
            "DB-019",
            "marked outbox requires at least one sealed enqueue declaration",
            0..0,
        ));
    }
    inserts.sort_by(|a, b| a.name.cmp(&b.name));

    let versioned = models.iter().any(|m| m.version_key.is_some());
    if versioned
        && (raw_updates.is_empty()
            || inserts.iter().any(|p| {
                models
                    .iter()
                    .any(|m| m.name == p.model && m.version_key.is_some())
            })
            || !queries.is_empty())
    {
        return Err(err("DB-021", "versioned schema requires CAS updates, forbids read-only queries and INSERT into versioned models", 0..0));
    }
    let mut updates = Vec::new();
    for raw in raw_updates {
        let fail = |s: String| err("DB-021", s, raw.span.clone());
        if !logical_name(&raw.name) || !names.insert(raw.name.clone()) {
            return Err(fail("invalid or duplicate UPDATE plan name".into()));
        }
        let model = models
            .iter()
            .find(|m| m.name == raw.model)
            .ok_or_else(|| fail("unknown UPDATE model".into()))?;
        let mut parameters = Vec::new();
        let mut seen = BTreeSet::new();
        for (name, ty) in &raw.params {
            if !logical_name(name) || !seen.insert(name.clone()) {
                return Err(fail("invalid or duplicate UPDATE parameter".into()));
            }
            let ty = if let Some(scalar) = Scalar::from_name(ty) {
                LogicalType {
                    nominal: None,
                    scalar,
                }
            } else if let Some(scalar) = nominals.get(ty) {
                LogicalType {
                    nominal: Some(ty.clone()),
                    scalar: scalar.clone(),
                }
            } else {
                return Err(fail(
                    "unknown or unsupported nonnullable UPDATE parameter type".into(),
                ));
            };
            parameters.push(QueryParameter {
                name: name.clone(),
                ty,
            });
        }
        let mut used = BTreeSet::new();
        let mut fields = BTreeSet::new();
        let mut bind =
            |(name, param): &(String, String), primary: bool| -> Result<(String, usize)> {
                let field = model
                    .fields
                    .iter()
                    .find(|f| f.name == *name)
                    .ok_or_else(|| fail("unknown UPDATE field".into()))?;
                if field.nullable || field.primary != primary {
                    return Err(fail(if primary {
                        "UPDATE WHERE must bind the nonnullable primary key".into()
                    } else {
                        "UPDATE SET requires nonnullable non-primary field".into()
                    }));
                }
                let i = parameters
                    .iter()
                    .position(|p| p.name == *param)
                    .ok_or_else(|| fail("unknown UPDATE parameter".into()))?;
                if field.ty != parameters[i].ty {
                    return Err(fail(
                        "UPDATE binding must have exact logical type and nominal identity".into(),
                    ));
                }
                used.insert(i);
                Ok((name.clone(), i + 1))
            };
        if versioned && model.version_key.is_none() {
            return Err(fail(
                "versioned schema supports only version-checked updates".into(),
            ));
        }
        let mut assignments = Vec::new();
        for a in &raw.assignments {
            if model.version_key.as_ref() == Some(&a.0) {
                return Err(fail("version field cannot be caller assigned".into()));
            }
            if !fields.insert(&a.0) {
                return Err(fail("duplicate UPDATE SET target".into()));
            }
            assignments.push(bind(a, false)?);
        }
        let predicate = bind(&raw.predicate, true)?;
        let version_predicate =
            match (&model.version_key, &raw.version_predicate) {
                (Some(key), Some(v)) if key == &v.0 => Some(bind(v, false)?),
                (None, None) => None,
                _ => return Err(fail(
                    "versioned UPDATE requires exact second predicate on declared version field"
                        .into(),
                )),
            };
        if used.len() != parameters.len() {
            return Err(fail("every UPDATE parameter must be used".into()));
        }
        updates.push(Update {
            name: raw.name,
            model: model.name.clone(),
            table: model.table.clone(),
            parameters,
            assignments,
            predicate,
            version_predicate,
        });
    }
    updates.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(Schema {
        nominals,
        models,
        queries,
        inserts,
        lookups,
        enqueues,
        updates,
        tenant_nominal,
    })
}
fn quote(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}
fn qtable(table: &str) -> String {
    format!("\"public\".{}", quote(table))
}
fn generated(kind: &str, t: usize, f: usize) -> String {
    quote(&format!("__xeo_{kind}_{t}_{f}"))
}
fn scoped_columns(key: Option<&str>, field: &str) -> String {
    match key {
        Some(k) => format!("{}, {}", quote(k), quote(field)),
        None => quote(field),
    }
}
fn tenant_predicate(key: &str) -> String {
    // Text equality is explicitly C-collated, independent of the database's
    // default collation. The role name is based on the canonical UUID text,
    // not a caller-changeable custom GUC or query parameter.
    format!("(CURRENT_USER::pg_catalog.text COLLATE pg_catalog.\"C\") OPERATOR(pg_catalog.=) (('xeo_tenant_'::pg_catalog.text OPERATOR(pg_catalog.||) pg_catalog.replace(({}::pg_catalog.text COLLATE pg_catalog.\"C\"), '-'::pg_catalog.text, ''::pg_catalog.text)) COLLATE pg_catalog.\"C\")",quote(key))
}
const DELIVERY_DDL:&str=concat!(
    "CREATE TABLE \"public\".\"outbox_delivery\" (\n",
    "  \"event_id\" UUID NOT NULL,\n",
    "  \"attempt\" INTEGER NOT NULL,\n",
    "  \"lease_token\" UUID NOT NULL,\n",
    "  \"claimed_at\" TIMESTAMPTZ NOT NULL,\n",
    "  \"lease_until\" TIMESTAMPTZ NOT NULL,\n",
    "  \"acked_at\" TIMESTAMPTZ,\n",
    "  CONSTRAINT \"__xeo_delivery_pk\" PRIMARY KEY (\"event_id\"),\n",
    "  CONSTRAINT \"__xeo_delivery_uq\" UNIQUE (\"lease_token\"),\n",
    "  CONSTRAINT \"__xeo_delivery_fk\" FOREIGN KEY (\"event_id\") REFERENCES \"public\".\"outbox_events\" (\"id\") ON UPDATE RESTRICT ON DELETE RESTRICT NOT DEFERRABLE,\n",
    "  CONSTRAINT \"__xeo_delivery_attempt\" CHECK (\"attempt\" >= 1 AND \"attempt\" <= 5),\n",
    "  CONSTRAINT \"__xeo_delivery_lease\" CHECK (\"lease_until\" > \"claimed_at\"),\n",
    "  CONSTRAINT \"__xeo_delivery_ack\" CHECK (\"acked_at\" IS NULL OR (\"acked_at\" >= \"claimed_at\" AND \"acked_at\" < \"lease_until\"))\n",
    ");\n"
);
impl Schema {
    pub fn tenant_nominal(&self) -> Option<&str> {
        self.tenant_nominal.as_deref()
    }
    pub fn has_versions(&self) -> bool {
        self.models.iter().any(|m| m.version_key.is_some())
    }
    pub fn has_updates(&self) -> bool {
        !self.updates.is_empty()
    }
    pub fn updates(&self) -> &[Update] {
        &self.updates
    }
    pub fn has_delivery(&self) -> bool {
        self.models.iter().any(|m| m.delivery)
    }
    pub fn has_outbox(&self) -> bool {
        self.models.iter().any(|m| m.outbox)
    }
    pub fn enqueues(&self) -> &[Enqueue] {
        &self.enqueues
    }
    pub fn is_tenant_scoped(&self) -> bool {
        self.tenant_nominal.is_some()
    }
    pub fn models(&self) -> &[Model] {
        &self.models
    }
    pub fn nominals(&self) -> &BTreeMap<String, Scalar> {
        &self.nominals
    }
    pub fn queries(&self) -> &[Query] {
        &self.queries
    }
    pub fn lookups(&self) -> &[Lookup] {
        &self.lookups
    }
    pub fn inserts(&self) -> &[Insert] {
        &self.inserts
    }
    pub fn ddl(&self) -> String {
        let mut sql = String::from(
            "-- Xeo generated PostgreSQL schema v1; review before applying.\nBEGIN;\nSET LOCAL search_path = pg_catalog, pg_temp;\n",
        );
        for (t, m) in self.models.iter().enumerate() {
            writeln!(sql, "CREATE TABLE {} (", qtable(&m.table)).unwrap();
            let mut parts = Vec::new();
            for (f, col) in m.fields.iter().enumerate() {
                let name = quote(&col.name);
                parts.push(format!(
                    "  {name} {}{}",
                    col.ty.scalar.postgres_type(),
                    if col.nullable { "" } else { " NOT NULL" }
                ));
                if col.primary {
                    parts.push(format!(
                        "  CONSTRAINT {} PRIMARY KEY ({})",
                        generated("pk", t, f),
                        scoped_columns(m.tenant_key.as_deref(), &col.name)
                    ));
                }
                if col.unique {
                    parts.push(format!(
                        "  CONSTRAINT {} UNIQUE ({})",
                        generated("uq", t, f),
                        scoped_columns(m.tenant_key.as_deref(), &col.name)
                    ));
                }
                if let Some(check) = col.ty.scalar.constraint(&name) {
                    parts.push(format!(
                        "  CONSTRAINT {} CHECK ({check})",
                        generated(
                            if m.version_key.as_ref() == Some(&col.name) {
                                "version"
                            } else {
                                "ck"
                            },
                            t,
                            f
                        )
                    ));
                }
            }
            sql.push_str(&parts.join(",\n"));
            sql.push_str("\n);\n");
        }
        for (t, m) in self.models.iter().enumerate() {
            for (f, col) in m.fields.iter().enumerate() {
                if col.index {
                    writeln!(
                        sql,
                        "CREATE INDEX {} ON {} ({});",
                        generated("ix", t, f),
                        qtable(&m.table),
                        scoped_columns(m.tenant_key.as_deref(), &col.name)
                    )
                    .unwrap();
                }
            }
        }
        for (t, m) in self.models.iter().enumerate() {
            for (f, col) in m.fields.iter().enumerate() {
                if let Some(r) = &col.reference {
                    let target = self
                        .models
                        .iter()
                        .find(|m| m.table == r.table)
                        .expect("checked reference");
                    writeln!(sql,"ALTER TABLE {} ADD CONSTRAINT {} FOREIGN KEY ({}) REFERENCES {} ({}) ON UPDATE RESTRICT ON DELETE RESTRICT NOT DEFERRABLE;",qtable(&m.table),generated("fk",t,f),scoped_columns(m.tenant_key.as_deref(),&col.name),qtable(&r.table),scoped_columns(target.tenant_key.as_deref(),&r.field)).unwrap();
                }
            }
        }
        if self.is_tenant_scoped() {
            for (t, m) in self.models.iter().enumerate() {
                let key = m.tenant_key.as_deref().expect("checked tenant key");
                let table = qtable(&m.table);
                let predicate = tenant_predicate(key);
                writeln!(sql, "ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;").unwrap();
                writeln!(sql, "ALTER TABLE {table} FORCE ROW LEVEL SECURITY;").unwrap();
                for (name, mode) in [
                    ("tenant_allow", "PERMISSIVE"),
                    ("tenant_guard", "RESTRICTIVE"),
                ] {
                    writeln!(sql,"CREATE POLICY {} ON {table} AS {mode} FOR ALL TO PUBLIC USING ({predicate}) WITH CHECK ({predicate});",generated(name,t,0)).unwrap();
                }
            }
        }
        if self.has_delivery() {
            sql.push_str(DELIVERY_DDL);
        }
        sql.push_str("COMMIT;\n");
        sql
    }
    pub fn snapshot_json(&self) -> String {
        let mut json=String::from("{\n  \"format\": \"xeo-postgresql-schema-v1\",\n  \"database_schema\": \"public\",\n  \"nominal_types\": [");
        let nominal_rows = self
            .nominals
            .iter()
            .map(|(n, s)| {
                format!(
                    "{{\"name\": \"{n}\", \"underlying\": \"{}\", \"postgres_type\": \"{}\"}}",
                    s.logical_name(),
                    s.postgres_type()
                )
            })
            .collect::<Vec<_>>();
        json.push_str(&nominal_rows.join(", "));
        json.push_str("],\n  \"models\": [\n");
        let mut model_rows = Vec::new();
        for m in &self.models {
            let mut fields = Vec::new();
            for f in &m.fields {
                let r = if let Some(r) = &f.reference {
                    format!("{{\"model\": \"{}\", \"table\": \"{}\", \"field\": \"{}\", \"on_update\": \"RESTRICT\", \"on_delete\": \"RESTRICT\"}}",r.model,r.table,r.field)
                } else {
                    "null".into()
                };
                let nominal =
                    f.ty.nominal
                        .as_ref()
                        .map(|n| format!("\"{n}\""))
                        .unwrap_or("null".into());
                let bounds = if let Scalar::Integer(i) = f.ty.scalar {
                    format!("{{\"min\": \"{}\", \"max\": \"{}\", \"integral_check\": {}, \"explicit_check\": {}}}",i.min(),i.max(),!i.signed&&i.bits==64,!i.signed||i.bits==8)
                } else {
                    "null".into()
                };
                fields.push(format!("      {{\"name\": \"{}\", \"type\": \"{}\", \"nominal\": {nominal}, \"underlying\": \"{}\", \"postgres_type\": \"{}\", \"integer_bounds\": {bounds}, \"nullable\": {}, \"primary\": {}, \"unique\": {}, \"index\": {}, \"reference\": {r}}}",f.name,f.ty.name(),f.ty.scalar.logical_name(),f.ty.scalar.postgres_type(),f.nullable,f.primary,f.unique,f.index));
            }
            let tenant_metadata = if let Some(key) = &m.tenant_key {
                format!(", \"tenant_scoped\": true, \"tenant_key\": \"{key}\"")
            } else if let Some(key) = &m.version_key {
                format!(", \"version_key\": \"{key}\"")
            } else if m.delivery {
                ", \"outbox\": true, \"outbox_delivery\": true".into()
            } else if m.outbox {
                ", \"outbox\": true".into()
            } else {
                String::new()
            };
            model_rows.push(format!(
                "    {{\"name\": \"{}\", \"table\": \"{}\"{tenant_metadata}, \"fields\": [\n{}\n    ]}}",
                m.name,
                m.table,
                fields.join(",\n")
            ));
        }
        json.push_str(&model_rows.join(",\n"));
        json.push_str("\n  ]");
        let query_json = |q: &Query| {
            let ty_json = |ty: &LogicalType| {
                let nominal = ty
                    .nominal
                    .as_ref()
                    .map(|n| format!("\"{n}\""))
                    .unwrap_or("null".into());
                let bounds = if let Scalar::Integer(i) = ty.scalar {
                    format!(
                        "{{\"min\": \"{}\", \"max\": \"{}\", \"integral\": true}}",
                        i.min(),
                        i.max()
                    )
                } else {
                    "null".into()
                };
                format!("\"type\": \"{}\", \"nominal\": {nominal}, \"underlying\": \"{}\", \"postgres_type\": \"{}\", \"postgres_oid\": {}, \"integer_bounds\": {bounds}",ty.name(),ty.scalar.logical_name(),ty.scalar.postgres_type(),ty.scalar.postgres_oid())
            };
            let params = q
                .parameters
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    format!(
                        "{{\"name\": \"{}\", \"position\": {}, {}, \"nullable\": false}}",
                        p.name,
                        i + 1,
                        ty_json(&p.ty)
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            let projection = q
                .projection
                .iter()
                .enumerate()
                .map(|(i, f)| {
                    format!(
                        "{{\"name\": \"{}\", \"position\": {}, {}, \"nullable\": {}}}",
                        f.name,
                        i + 1,
                        ty_json(&f.ty),
                        f.nullable
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            let predicates = q
                .predicates
                .iter()
                .map(|(f, p)| format!("{{\"field\": \"{f}\", \"parameter_position\": {p}}}"))
                .collect::<Vec<_>>()
                .join(", ");
            let sql = q.sql().replace('\\', "\\\\").replace('"', "\\\"");
            format!("    {{\"name\": \"{}\", \"model\": \"{}\", \"table\": \"{}\", \"sql\": \"{sql}\", \"parameters\": [{params}], \"projection\": [{projection}], \"predicates\": [{predicates}], \"cardinality\": \"{}\", \"requires_transaction\": true, \"read_only_transaction_required\": true, \"required_capability\": \"Read\", \"execution_supported\": false}}",q.name,q.model,q.table,if q.at_most_one {"at_most_one"} else {"many"})
        };
        if !self.queries.is_empty() {
            json = json.replacen("xeo-postgresql-schema-v1", "xeo-postgresql-schema-v2", 1);
            json.push_str(",\n  \"queries\": [\n");
            let rows = self.queries.iter().map(query_json).collect::<Vec<_>>();
            json.push_str(&rows.join(",\n"));
            json.push_str("\n  ]");
        }
        if !self.inserts.is_empty() {
            json = json.replacen(
                if self.queries.is_empty() {
                    "xeo-postgresql-schema-v1"
                } else {
                    "xeo-postgresql-schema-v2"
                },
                "xeo-postgresql-schema-v3",
                1,
            );
            json.push_str(",\n  \"inserts\": [\n");
            let rows=self.inserts.iter().map(|q|{
                let params=q.parameters.iter().enumerate().map(|(i,p)|{
                    let nominal=p.ty.nominal.as_ref().map(|n|format!("\"{n}\"")).unwrap_or("null".into());
                    let bounds=if let Scalar::Integer(n)=p.ty.scalar{format!("{{\"min\": \"{}\", \"max\": \"{}\", \"integral\": true}}",n.min(),n.max())}else{"null".into()};
                    format!("{{\"name\": \"{}\", \"position\": {}, \"type\": \"{}\", \"nominal\": {nominal}, \"underlying\": \"{}\", \"postgres_type\": \"{}\", \"postgres_oid\": {}, \"integer_bounds\": {bounds}, \"nullable\": false}}",p.name,i+1,p.ty.name(),p.ty.scalar.logical_name(),p.ty.scalar.postgres_type(),p.ty.scalar.postgres_oid())
                }).collect::<Vec<_>>().join(", ");
                let bindings=q.bindings.iter().map(|(f,p)|format!("{{\"field\": \"{f}\", \"parameter_position\": {p}}}")).collect::<Vec<_>>().join(", ");
                let sql=q.sql().replace('\\',"\\\\").replace('"',"\\\"");
                let (cap,tenant)=if let Some(i)=q.tenant_parameter(){("TenantInsert",format!(", \"tenant_parameter_position\": {}",i+1))}else{("Insert",String::new())};
                format!("    {{\"name\": \"{}\", \"model\": \"{}\", \"table\": \"{}\", \"sql\": \"{sql}\", \"parameters\": [{params}], \"bindings\": [{bindings}], \"expected_affected_rows\": 1, \"requires_transaction\": true, \"read_write_transaction_required\": true, \"required_capability\": \"{cap}\", \"execution_supported\": false{tenant}}}",q.name,q.model,q.table)
            }).collect::<Vec<_>>();
            json.push_str(&rows.join(",\n"));
            json.push_str("\n  ]");
        }
        if !self.lookups.is_empty() {
            for old in [
                "xeo-postgresql-schema-v1",
                "xeo-postgresql-schema-v2",
                "xeo-postgresql-schema-v3",
            ] {
                json = json.replacen(old, "xeo-postgresql-schema-v4", 1);
            }
            json.push_str(",\n  \"lookups\": [\n");
            let rows=self.lookups.iter().map(|p|{
              let mut row=query_json(&p.0).replace("\"read_only_transaction_required\": true","\"read_only_transaction_required\": false, \"read_write_transaction_required\": true")
              .replace("\"required_capability\": \"Read\"","\"required_capability\": \"Lookup\"");
              if let Some(i)=p.tenant_parameter(){row=row.replace("\"required_capability\": \"Lookup\"","\"required_capability\": \"TenantLookup\"");row.pop();write!(row,", \"tenant_parameter_position\": {}}}",i+1).unwrap();}
              row
            }).collect::<Vec<_>>();
            json.push_str(&rows.join(",\n"));
            json.push_str("\n  ]");
        }
        if let Some(nominal) = self.tenant_nominal() {
            if self.lookups.is_empty() && self.inserts.is_empty() {
                json = json.replacen("xeo-postgresql-schema-v1", "xeo-postgresql-schema-v5", 1);
            } else {
                for old in ["xeo-postgresql-schema-v3", "xeo-postgresql-schema-v4"] {
                    json = json.replacen(old, "xeo-postgresql-schema-v6", 1);
                }
            }
            json.push_str(",\n  \"tenant_security\": {\n");
            writeln!(json,"    \"tenant_nominal\": \"{nominal}\", \"role_prefix\": \"xeo_tenant_\", \"role_encoding\": \"canonical_lowercase_uuid_hex_no_hyphens\", \"identity\": \"CURRENT_USER\", \"rls_enabled\": true, \"rls_forced\": true, \"execution_supported\": false, \"roles_and_grants_generated\": false,").unwrap();
            json.push_str("    \"models\": [\n");
            let mut rows = Vec::new();
            for (t, m) in self.models.iter().enumerate() {
                let key = m.tenant_key.as_deref().expect("checked tenant key");
                let mut primary = String::new();
                let mut unique = Vec::new();
                let mut indexes = Vec::new();
                let mut refs = Vec::new();
                for (f, col) in m.fields.iter().enumerate() {
                    let columns = format!("[\"{key}\", \"{}\"]", col.name);
                    if col.primary {
                        primary =
                            format!("{{\"name\": \"__xeo_pk_{t}_{f}\", \"columns\": {columns}}}")
                    }
                    if col.unique {
                        unique.push(format!(
                            "{{\"name\": \"__xeo_uq_{t}_{f}\", \"columns\": {columns}}}"
                        ))
                    }
                    if col.index {
                        indexes.push(format!(
                            "{{\"name\": \"__xeo_ix_{t}_{f}\", \"columns\": {columns}}}"
                        ))
                    }
                    if let Some(r) = &col.reference {
                        let target = self
                            .models
                            .iter()
                            .find(|m| m.table == r.table)
                            .expect("checked reference");
                        let target_key = target
                            .tenant_key
                            .as_deref()
                            .expect("checked target tenant key");
                        refs.push(format!("{{\"name\": \"__xeo_fk_{t}_{f}\", \"columns\": {columns}, \"target_table\": \"{}\", \"target_columns\": [\"{target_key}\", \"{}\"], \"on_update\": \"RESTRICT\", \"on_delete\": \"RESTRICT\", \"deferrable\": false}}",r.table,r.field));
                    }
                }
                let predicate = tenant_predicate(key)
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"");
                rows.push(format!("      {{\"model\": \"{}\", \"table\": \"{}\", \"tenant_scoped\": true, \"tenant_key\": \"{key}\", \"primary_key\": {primary}, \"unique_keys\": [{}], \"indexes\": [{}], \"foreign_keys\": [{}], \"policies\": [{{\"name\": \"__xeo_tenant_allow_{t}_0\", \"mode\": \"PERMISSIVE\", \"command\": \"ALL\", \"role\": \"PUBLIC\", \"using\": \"{predicate}\", \"with_check\": \"{predicate}\"}}, {{\"name\": \"__xeo_tenant_guard_{t}_0\", \"mode\": \"RESTRICTIVE\", \"command\": \"ALL\", \"role\": \"PUBLIC\", \"using\": \"{predicate}\", \"with_check\": \"{predicate}\"}}]}}",m.name,m.table,unique.join(", "),indexes.join(", "),refs.join(", ")));
            }
            json.push_str(&rows.join(",\n"));
            json.push_str("\n    ]\n  }");
        }
        if self.has_outbox() {
            for old in [
                "xeo-postgresql-schema-v1",
                "xeo-postgresql-schema-v2",
                "xeo-postgresql-schema-v3",
                "xeo-postgresql-schema-v4",
            ] {
                json = json.replacen(old, "xeo-postgresql-schema-v7", 1);
            }
            json.push_str(",\n  \"outbox\": {\"table\": \"outbox_events\", \"id\": \"id\", \"idempotency_key\": \"idempotency_key\", \"duplicate_behavior\": \"rollback_transaction\", \"external_dispatch_supported\": false},\n  \"enqueues\": [\n");
            let rows=self.enqueues.iter().map(|q|{
                let params=q.parameters().iter().enumerate().map(|(i,p)|{
                    let nominal=p.ty.nominal.as_ref().map(|n|format!("\"{n}\"")).unwrap_or("null".into());
                    format!("{{\"name\":\"{}\",\"position\":{},\"type\":\"{}\",\"nominal\":{nominal},\"underlying\":\"{}\",\"postgres_type\":\"{}\",\"postgres_oid\":{},\"nullable\":false}}",p.name,i+1,p.ty.name(),p.ty.scalar.logical_name(),p.ty.scalar.postgres_type(),p.ty.scalar.postgres_oid())
                }).collect::<Vec<_>>().join(",");
                let bindings=q.bindings().iter().map(|(f,p)|format!("{{\"field\":\"{f}\",\"parameter_position\":{p}}}")).collect::<Vec<_>>().join(",");
                let sql=q.sql().replace('"',"\\\"");
                format!("    {{\"name\":\"{}\",\"model\":\"{}\",\"table\":\"{}\",\"sql\":\"{sql}\",\"parameters\":[{params}],\"bindings\":[{bindings}],\"expected_affected_rows\":1,\"requires_transaction\":true,\"read_write_transaction_required\":true,\"required_capability\":\"Enqueue\",\"execution_supported\":false}}",q.name(),q.model(),q.table())
            }).collect::<Vec<_>>();
            json.push_str(&rows.join(",\n"));
            json.push_str("\n  ]");
        }
        if self.has_delivery() {
            json = json.replacen("xeo-postgresql-schema-v7", "xeo-postgresql-schema-v8", 1);
            json.push_str(",\n  \"delivery\": {\"table\":\"outbox_delivery\",\"generated\":true,\"event_table\":\"outbox_events\",\"event_fk\":\"__xeo_delivery_fk\",\"event_id\":\"UUID primary key\",\"attempt\":\"INTEGER 1..5\",\"lease_token\":\"UUID unique\",\"claimed_at\":\"TIMESTAMPTZ\",\"lease_until\":\"TIMESTAMPTZ\",\"acked_at\":\"Optional<TIMESTAMPTZ>\",\"max_attempts\":5,\"lease_seconds\":{\"min\":1,\"max\":300},\"clock\":\"PostgreSQL statement_timestamp for claim; clock_timestamp for final freshness and acknowledgement\",\"external_dispatch_supported\":false,\"native_execution_supported\":false}");
        }
        if self.has_updates() {
            for old in [
                "xeo-postgresql-schema-v1",
                "xeo-postgresql-schema-v2",
                "xeo-postgresql-schema-v3",
                "xeo-postgresql-schema-v4",
            ] {
                json = json.replacen(old, "xeo-postgresql-schema-v9", 1);
            }
            json.push_str(",\n  \"updates\": [\n");
            let rows=self.updates.iter().map(|q|{
                let params=q.parameters().iter().enumerate().map(|(i,p)|{
                    let nominal=p.ty.nominal.as_ref().map(|n|format!("\"{n}\"")).unwrap_or("null".into());
                    let bounds=if let Scalar::Integer(n)=p.ty.scalar{format!("{{\"min\":\"{}\",\"max\":\"{}\",\"integral\":true}}",n.min(),n.max())}else{"null".into()};
                    format!("{{\"name\":\"{}\",\"position\":{},\"type\":\"{}\",\"nominal\":{nominal},\"underlying\":\"{}\",\"postgres_type\":\"{}\",\"postgres_oid\":{},\"integer_bounds\":{bounds},\"nullable\":false}}",p.name,i+1,p.ty.name(),p.ty.scalar.logical_name(),p.ty.scalar.postgres_type(),p.ty.scalar.postgres_oid())
                }).collect::<Vec<_>>().join(",");
                let bindings=q.assignments().iter().map(|(f,p)|format!("{{\"field\":\"{f}\",\"parameter_position\":{p}}}")).collect::<Vec<_>>().join(",");
                let (field,pos)=q.predicate();let version=q.version_predicate().map(|(f,p)|format!(r#", "version_predicate":{{"field":"{f}","parameter_position":{p}}},"version_increment":1,"zero_rows":"VersionConflictOrMissing""#)).unwrap_or_default();let sql=q.sql().replace('"',"\\\"");
                format!("    {{\"name\":\"{}\",\"model\":\"{}\",\"table\":\"{}\",\"sql\":\"{sql}\",\"parameters\":[{params}],\"assignments\":[{bindings}],\"primary_predicate\":{{\"field\":\"{field}\",\"parameter_position\":{pos}}}{version},\"expected_affected_rows\":1,\"requires_transaction\":true,\"read_write_transaction_required\":true,\"required_capability\":\"Update\",\"execution_supported\":false}}",q.name(),q.model(),q.table())
            }).collect::<Vec<_>>();
            json.push_str(&rows.join(",\n"));
            json.push_str("\n  ]");
        }
        if self.has_versions() {
            json = json.replacen("xeo-postgresql-schema-v9", "xeo-postgresql-schema-v10", 1);
        }
        json.push_str("\n}\n");
        json
    }
}

/// Finite native database application: the sole checked query and two literal
/// values. The host broker owns connection authority; the child owns none.
struct RawInvocation {
    query: String,
    param: (String, i128),
    expected: Option<(String, i128)>,
    handler_name: Option<String>,
    handler: Option<(crate::ast::Function, Vec<crate::ast::GenericInstance>)>,
    span: Span,
}
pub struct CheckedHandler {
    function: crate::ir::Function,
    proof: Option<crate::verifier::Proof>,
}
impl CheckedHandler {
    pub fn name(&self) -> &str {
        &self.function.name
    }
    pub fn proof(&self) -> Option<&crate::verifier::Proof> {
        self.proof.as_ref()
    }
    pub(crate) fn function(&self) -> &crate::ir::Function {
        &self.function
    }
}
pub struct Application {
    schema: Schema,
    query: String,
    parameter: i128,
    expected: Option<i128>,
    handler: Option<CheckedHandler>,
}
impl Application {
    pub fn schema(&self) -> &Schema {
        &self.schema
    }
    pub fn query(&self) -> &Query {
        self.schema
            .queries
            .iter()
            .find(|q| q.name == self.query)
            .expect("checked query")
    }
    pub fn parameter(&self) -> i128 {
        self.parameter
    }
    pub fn expected(&self) -> Option<i128> {
        self.expected
    }
    pub fn handler(&self) -> Option<&CheckedHandler> {
        self.handler.as_ref()
    }
    pub fn parameter_word(&self) -> u64 {
        self.parameter as u64
    }
    pub fn expected_word(&self) -> Option<u64> {
        self.expected.map(|v| v as u64)
    }
}
pub fn parse_application(source: &str) -> Result<Application> {
    let tokens = lex_bounded(source)?;
    if !schema_tokens(&tokens) {
        return Err(err(
            "DB-008",
            "database application must begin with import std.db",
            0..0,
        ));
    }
    let (schema, invocation, _) = Parser { tokens, i: 4 }.parse(true, false)?;
    let raw = invocation.ok_or_else(|| {
        err(
            "DB-008",
            "database application requires one terminal fn main db.expectOne or db.applyOne entry",
            0..0,
        )
    })?;
    let fail = |msg: &str| err("DB-008", msg, raw.span.clone());
    let q = schema
        .queries
        .iter()
        .find(|q| q.name == raw.query)
        .ok_or_else(|| fail("unknown database entry query"))?;
    if q.parameters.len() != 1
        || q.projection.len() != 1
        || q.projection[0].nullable
        || !q.at_most_one
    {
        return Err(fail("database entry requires one parameter, one nonnullable projection, and an at_most_one query"));
    }
    let validate = |(name, value): &(String, i128), ty: &LogicalType| {
        let Scalar::Integer(i) = ty.scalar else {
            return Err(fail(
                "native database entry only supports integer scalar types",
            ));
        };
        let name_matches = if let Some(n) = &ty.nominal {
            n == name
        } else {
            Integer::from_name(name) == Some(i)
        };
        if !name_matches || !i.contains(*value) {
            return Err(fail(
                "db.expectOne literal has wrong exact logical type or integer range",
            ));
        }
        Ok(*value)
    };
    let parameter = validate(&raw.param, &q.parameters[0].ty)?;
    let (expected, handler) =
        match (
            raw.expected.as_ref(),
            raw.handler_name.as_deref(),
            raw.handler,
        ) {
            (Some(expected), None, None) => (Some(validate(expected, &q.projection[0].ty)?), None),
            (None, Some(name), Some((f, instances))) => {
                if f.name != name {
                    return Err(fail("db.applyOne names the sole declared handler"));
                }
                (
                    None,
                    Some(check_handler(
                        &schema,
                        &q.projection[0].ty,
                        f,
                        instances,
                        None,
                    )?),
                )
            }
            _ => return Err(fail(
                "db.expectOne forbids handlers; db.applyOne requires exactly one ordinary handler",
            )),
        };
    Ok(Application {
        schema,
        query: raw.query,
        parameter,
        expected,
        handler,
    })
}

fn check_handler(
    schema: &Schema,
    projection: &LogicalType,
    f: crate::ast::Function,
    instances: Vec<crate::ast::GenericInstance>,
    integer_result: Option<&LogicalType>,
) -> Result<CheckedHandler> {
    use crate::{
        ast, ir,
        types::{Primitive, Type},
    };
    let fail = |msg: &str| err("DB-010", msg, f.span.clone());
    let Scalar::Integer(integer) = projection.scalar else {
        return Err(fail("handler projection must be integer"));
    };
    let payload = if let Some(name) = &projection.nominal {
        Type::Nominal {
            name: name.clone(),
            repr: Primitive::Integer(integer),
        }
    } else {
        Type::Primitive(Primitive::Integer(integer))
    };
    let optional = Type::Enum {
        name: format!("Optional<{}>", payload),
        words: 2,
    };
    let result = if let Some(t) = integer_result {
        let Scalar::Integer(i) = t.scalar else {
            return Err(fail("optional read handler requires exact integer result"));
        };
        if let Some(n) = &t.nominal {
            Type::Nominal {
                name: n.clone(),
                repr: Primitive::Integer(i),
            }
        } else {
            Type::Primitive(Primitive::Integer(i))
        }
    } else {
        Type::BOOL
    };
    if !logical_name(&f.name)
        || schema.nominals.contains_key(&f.name)
        || schema.models.iter().any(|m| m.name == f.name)
        || schema.queries.iter().any(|q| q.name == f.name)
        || f.args.len() != 1
        || f.args[0].borrow.is_some()
        || f.args[0].ty.name != optional.to_string()
        || f.result.name != result.to_string()
        || !f.type_params.is_empty()
        || !f.throws.is_empty()
        || f.requires.is_some()
        || f.ensures.is_some()
    {
        return Err(fail("db.applyOne requires a non-generic by-value Optional<exact projection type> -> Bool handler, without exceptions/contracts"));
    }
    let span = f.span.clone();
    let distinct = schema
        .nominals
        .iter()
        .filter_map(|(name, s)| {
            if let Scalar::Integer(i) = s {
                Some(ast::DistinctDecl {
                    name: name.clone(),
                    base: ast::TypeRef {
                        name: i.to_string(),
                        span: span.clone(),
                    },
                    span: span.clone(),
                })
            } else {
                None
            }
        })
        .collect();
    let ast = ast::Program {
        stdout: false,
        network: false,
        web: false,
        heap: false,
        gc: false,
        input: false,
        secret: false,
        html_text: false,
        distinct,
        structs: vec![],
        enums: vec![],
        generic_instances: instances,
        functions: vec![
            f,
            ast::Function {
                name: "main".into(),
                type_params: vec![],
                args: vec![],
                result: ast::TypeRef {
                    name: "Unit".into(),
                    span: span.clone(),
                },
                throws: vec![],
                requires: None,
                ensures: None,
                body: vec![],
                span: span.clone(),
            },
        ],
    };
    let program = crate::sema::lower(&crate::specialize::expand(ast)?)?;
    let invalid = || {
        err(
            "DB-010",
            "unsupported effect, type or operation in native database handler",
            span.clone(),
        )
    };
    if program.stdout
        || program.listener.is_some()
        || !program.proofs.is_empty()
        || program.functions.len() != 2
        || program.main != 1
    {
        return Err(invalid());
    }
    let f = &program.functions[0];
    if f.args != [optional.clone()]
        || f.result != result
        || !f.throws.is_empty()
        || f.requires.is_some()
        || !f.arena_slots.is_empty()
    {
        return Err(invalid());
    }
    fn ty(t: &Type, opt: &Type) -> bool {
        matches!(
            t,
            Type::Primitive(Primitive::Integer(_) | Primitive::Bool)
                | Type::Nominal {
                    repr: Primitive::Integer(_),
                    ..
                }
        ) || t == opt
    }
    fn expr(e: &ir::Expr, opt: &Type, payload: &Type) -> bool {
        use ir::ExprKind as E;
        if !ty(&e.ty, opt) {
            return false;
        }
        match &e.kind {
            E::Int(_) | E::Bool(_) | E::Local(_) => true,
            E::Convert { value, .. }
            | E::NominalWrap(value)
            | E::NominalUnwrap(value)
            | E::Unary(_, value) => expr(value, opt, payload),
            E::Binary(_, a, b) => expr(a, opt, payload) && expr(b, opt, payload),
            E::EnumConstruct { tag, fields } => {
                e.ty == *opt
                    && match (*tag, fields.as_slice()) {
                        (0, []) => true,
                        (1, [(1, v)]) => v.ty == *payload && expr(v, opt, payload),
                        _ => false,
                    }
            }
            _ => false,
        }
    }
    fn body(stmts: &[ir::Stmt], opt: &Type, payload: &Type) -> bool {
        use ir::Stmt as S;
        stmts.iter().all(|s| match s {
            S::Store(_, e) | S::Return(Some(e)) => expr(e, opt, payload),
            S::If(c, a, b) => {
                expr(c, opt, payload) && body(a, opt, payload) && body(b, opt, payload)
            }
            S::While(c, b) => expr(c, opt, payload) && body(b, opt, payload),
            S::Match(e, arms) => {
                e.ty == *opt
                    && expr(e, opt, payload)
                    && arms.iter().all(|arm| match arm.tag {
                        0 => arm.binds.is_empty() && body(&arm.body, opt, payload),
                        1 => {
                            arm.binds.iter().all(|b| b.ty == *payload && b.offset == 1)
                                && body(&arm.body, opt, payload)
                        }
                        _ => false,
                    })
            }
            _ => false,
        })
    }
    if integer_result.is_some()
        && !matches!(f.body.as_slice(),[ir::Stmt::Match(e,arms)] if matches!(e.kind,ir::ExprKind::Local(0)) && arms.len()==2 && arms.iter().any(|a|a.tag==0) && arms.iter().any(|a|a.tag==1))
    {
        return Err(err(
            "DB-010",
            "optional read handler must explicitly exhaustively match its argument",
            span.clone(),
        ));
    }
    if !body(&f.body, &optional, &payload) {
        return Err(invalid());
    }
    Ok(CheckedHandler {
        function: f.clone(),
        proof: None,
    })
}

enum RawWriteValue {
    Integer(i128),
    Bool(bool),
    Text(String),
}
struct RawWriteCall {
    name: String,
    values: Vec<(String, RawWriteValue)>,
    span: Span,
}
struct RawWriteInvocation {
    staged: bool,
    first: RawWriteCall,
    second: RawWriteCall,
    span: Span,
    catch_name: Option<String>,
    handler: Option<(crate::ast::Function, Vec<crate::ast::GenericInstance>)>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteValue {
    Integer(i128),
    Bool(bool),
    Text(String),
    Uuid([u8; 16]),
}
/// Sealed, typed transaction source. Exactly two resolved immutable plans and
/// their checked literal values, no dynamic SQL or transaction escape.
pub struct WriteApplication {
    schema: Schema,
    names: [String; 2],
    values: [Vec<WriteValue>; 2],
    rollback_handler: Option<CheckedHandler>,
    staged: bool,
}
impl WriteApplication {
    pub fn schema(&self) -> &Schema {
        &self.schema
    }
    pub fn plans(&self) -> [&Insert; 2] {
        [&self.names[0], &self.names[1]].map(|name| {
            self.schema
                .inserts
                .iter()
                .find(|p| p.name() == name)
                .expect("checked plan")
        })
    }
    pub fn staged(&self) -> bool {
        self.staged
    }
    pub fn rollback_handler(&self) -> Option<&CheckedHandler> {
        self.rollback_handler.as_ref()
    }
    pub fn values(&self) -> [&[WriteValue]; 2] {
        [&self.values[0], &self.values[1]]
    }
    /// Binary length-framed identity of the ordered logical types and values.
    pub fn canonical_arguments(&self) -> Vec<u8> {
        fn field(out: &mut Vec<u8>, b: &[u8]) {
            out.extend_from_slice(&(b.len() as u32).to_le_bytes());
            out.extend_from_slice(b);
        }
        let mut out = b"xeo-write-arguments-v1\0".to_vec();
        for (plan, values) in self.plans().into_iter().zip(self.values()) {
            field(&mut out, plan.name().as_bytes());
            out.extend_from_slice(&(values.len() as u32).to_le_bytes());
            for (p, v) in plan.parameters().iter().zip(values) {
                field(&mut out, p.ty.name().as_bytes());
                field(&mut out, p.ty.scalar.logical_name().as_bytes());
                match v {
                    WriteValue::Integer(n) => {
                        out.push(0);
                        field(&mut out, &n.to_le_bytes());
                    }
                    WriteValue::Bool(b) => {
                        out.push(1);
                        field(&mut out, &[u8::from(*b)]);
                    }
                    WriteValue::Text(t) => {
                        out.push(2);
                        field(&mut out, t.as_bytes());
                    }
                    WriteValue::Uuid(id) => {
                        out.push(3);
                        field(&mut out, id);
                    }
                }
            }
        }
        out
    }
}
/// Select the closed write grammar by its exact terminal main prefix, never
/// by retrying another grammar or inspecting executable SQL strings.
pub fn is_write_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    let direct=tokens.windows(7).any(|w|matches!(w,[Token{kind:T::Fn,..},Token{kind:T::Ident(a),..},Token{kind:T::LParen,..},Token{kind:T::RParen,..},Token{kind:T::LBrace,..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..}] if a=="main"&&b=="transaction"&&c=="db"));
    let caught=tokens.windows(9).any(|w|matches!(w,[Token{kind:T::Fn,..},Token{kind:T::Ident(a),..},Token{kind:T::LParen,..},Token{kind:T::RParen,..},Token{kind:T::LBrace,..},Token{kind:T::Try,..},Token{kind:T::LBrace,..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..}] if a=="main"&&b=="transaction"&&c=="db"));
    Ok(schema_tokens(&tokens) && (direct || caught))
}
fn canonical_uuid(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 36 || [8, 13, 18, 23].iter().any(|&p| b[p] != b'-') {
        return None;
    }
    let hex = |x: u8| match x {
        b'0'..=b'9' => Some(x - b'0'),
        b'a'..=b'f' => Some(x - b'a' + 10),
        _ => None,
    };
    let mut id = [0; 16];
    let mut p = 0;
    for (i, byte) in id.iter_mut().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            p += 1;
        }
        *byte = hex(b[p])? * 16 + hex(b[p + 1])?;
        p += 2;
    }
    Some(id)
}
pub fn parse_write_application(source: &str) -> Result<WriteApplication> {
    let tokens = lex_bounded(source)?;
    if !schema_tokens(&tokens) {
        return Err(err(
            "DB-012",
            "write transaction application must begin with import std.db",
            0..0,
        ));
    }
    let (schema, _, raw) = Parser { tokens, i: 4 }.parse(false, true)?;
    let raw = raw.ok_or_else(|| {
        err(
            "DB-012",
            "write application requires exactly one terminal transaction db entry",
            0..0,
        )
    })?;
    if raw.first.name == raw.second.name {
        return Err(err(
            "DB-012",
            "write transaction requires two distinct INSERT plans",
            raw.span,
        ));
    }
    let rollback_handler = match (raw.catch_name.as_deref(), raw.handler) {
        (None, None) => None,
        (Some(name), Some((f, instances))) if f.name == name => {
            Some(check_rollback_handler(&schema, f, instances)?)
        }
        _ => {
            return Err(err(
                "DB-013",
                "closed catch DbRollback requires exactly its sole declared rollback handler",
                raw.span.clone(),
            ))
        }
    };
    let mut total = 0usize;
    let mut checked = [Vec::new(), Vec::new()];
    let names = [raw.first.name.clone(), raw.second.name.clone()];
    for (call, values) in [raw.first, raw.second].into_iter().zip(&mut checked) {
        let fail = |msg: &str| err("DB-012", msg, call.span.clone());
        let plan = schema
            .inserts
            .iter()
            .find(|p| p.name() == call.name)
            .ok_or_else(|| fail("unknown INSERT plan in transaction"))?;
        if call.values.len() != plan.parameters.len() {
            return Err(fail(
                "INSERT literal parameter count differs from checked declaration",
            ));
        }
        for ((name, v), param) in call.values.into_iter().zip(&plan.parameters) {
            let matches = if let Some(n) = &param.ty.nominal {
                *n == name
            } else {
                Scalar::from_name(&name).as_ref() == Some(&param.ty.scalar)
            };
            if !matches {
                return Err(fail(
                    "INSERT literal constructor requires exact logical parameter type",
                ));
            }
            let (v, size) = match (&param.ty.scalar, v) {
                (Scalar::Integer(i), RawWriteValue::Integer(n)) if i.contains(n) => {
                    (WriteValue::Integer(n), 16)
                }
                (Scalar::Bool, RawWriteValue::Bool(b)) => (WriteValue::Bool(b), 1),
                (Scalar::String, RawWriteValue::Text(t))
                    if t.len() <= 4096 && !t.as_bytes().contains(&0) =>
                {
                    let n = t.len();
                    (WriteValue::Text(t), n)
                }
                (Scalar::Uuid, RawWriteValue::Text(t)) => (
                    WriteValue::Uuid(canonical_uuid(&t).ok_or_else(|| {
                        fail("UUID literal requires canonical lowercase hyphenated hexadecimal")
                    })?),
                    16,
                ),
                _ => {
                    return Err(fail(
                        "invalid scalar literal, width, String byte limit or embedded NUL",
                    ))
                }
            };
            total += size;
            if total > 16 * 1024 {
                return Err(fail("transaction typed literal payload exceeds 16 KiB"));
            }
            values.push(v);
        }
    }
    Ok(WriteApplication {
        schema,
        names,
        values: checked,
        rollback_handler,
        staged: raw.staged,
    })
}

/// Exact compiler-owned reason variant order shared with the v4 wire profile.
pub const DB_WRITE_REASONS: [&str; 7] = [
    "Unique",
    "ForeignKey",
    "Check",
    "NotNull",
    "PermissionDenied",
    "Other",
    "AffectedRows",
];
fn check_rollback_handler(
    schema: &Schema,
    f: crate::ast::Function,
    instances: Vec<crate::ast::GenericInstance>,
) -> Result<CheckedHandler> {
    use crate::{
        ast, ir,
        types::{Primitive, Type},
    };
    let fail = |msg: &str| err("DB-013", msg, f.span.clone());
    let reserved = |name: &str| matches!(name, "DbRollback" | "DbWriteReason");
    if schema.nominals.keys().any(|n| reserved(n))
        || schema.models.iter().any(|m| reserved(&m.name))
        || schema.inserts.iter().any(|p| reserved(p.name()))
    {
        return Err(fail(
            "DbRollback and DbWriteReason are reserved compiler-owned catch types",
        ));
    }
    if !logical_name(&f.name)
        || reserved(&f.name)
        || schema.nominals.contains_key(&f.name)
        || schema.models.iter().any(|m| m.name == f.name)
        || schema.inserts.iter().any(|p| p.name() == f.name)
        || f.args.len() != 1
        || f.args[0].borrow.is_some()
        || f.args[0].ty.name != "DbRollback"
        || f.result.name != "Bool"
        || !f.type_params.is_empty()
        || !f.throws.is_empty()
        || f.requires.is_some()
        || f.ensures.is_some()
    {
        return Err(fail("rollback handler must be sole by-value DbRollback -> Bool function without generics, effects or contracts"));
    }
    let span = f.span.clone();
    let reason = Type::Enum {
        name: "DbWriteReason".into(),
        words: 1,
    };
    let rollback = Type::Enum {
        name: "DbRollback".into(),
        words: 2,
    };
    let distinct = schema
        .nominals
        .iter()
        .filter_map(|(name, s)| {
            if let Scalar::Integer(i) = s {
                Some(ast::DistinctDecl {
                    name: name.clone(),
                    base: ast::TypeRef {
                        name: i.to_string(),
                        span: span.clone(),
                    },
                    span: span.clone(),
                })
            } else {
                None
            }
        })
        .collect();
    let reason_enum = ast::EnumDecl {
        name: "DbWriteReason".into(),
        type_params: vec![],
        variants: DB_WRITE_REASONS
            .iter()
            .map(|n| ast::VariantDecl {
                name: (*n).into(),
                fields: vec![],
                span: span.clone(),
            })
            .collect(),
        span: span.clone(),
    };
    let rollback_enum = ast::EnumDecl {
        name: "DbRollback".into(),
        type_params: vec![],
        variants: ["First", "Second"]
            .iter()
            .map(|n| ast::VariantDecl {
                name: (*n).into(),
                fields: vec![ast::FieldDecl {
                    name: "reason".into(),
                    ty: ast::TypeRef {
                        name: "DbWriteReason".into(),
                        span: span.clone(),
                    },
                    span: span.clone(),
                }],
                span: span.clone(),
            })
            .collect(),
        span: span.clone(),
    };
    let ast = ast::Program {
        stdout: false,
        network: false,
        web: false,
        heap: false,
        gc: false,
        input: false,
        secret: false,
        html_text: false,
        distinct,
        structs: vec![],
        enums: vec![reason_enum, rollback_enum],
        generic_instances: instances,
        functions: vec![
            f,
            ast::Function {
                name: "main".into(),
                type_params: vec![],
                args: vec![],
                result: ast::TypeRef {
                    name: "Unit".into(),
                    span: span.clone(),
                },
                throws: vec![],
                requires: None,
                ensures: None,
                body: vec![],
                span: span.clone(),
            },
        ],
    };
    let program = crate::sema::lower(&crate::specialize::expand(ast)?)?;
    let invalid = || {
        err(
            "DB-013",
            "unsupported effect, type or operation in rollback handler",
            span.clone(),
        )
    };
    if program.stdout
        || program.listener.is_some()
        || !program.proofs.is_empty()
        || program.functions.len() != 2
        || program.main != 1
    {
        return Err(invalid());
    }
    let f = &program.functions[0];
    if f.args != [rollback.clone()]
        || f.result != Type::BOOL
        || !f.throws.is_empty()
        || f.requires.is_some()
        || !f.arena_slots.is_empty()
    {
        return Err(invalid());
    }
    fn ty(t: &Type, rollback: &Type, reason: &Type) -> bool {
        matches!(
            t,
            Type::Primitive(Primitive::Integer(_) | Primitive::Bool)
                | Type::Nominal {
                    repr: Primitive::Integer(_),
                    ..
                }
        ) || t == rollback
            || t == reason
    }
    fn expr(e: &ir::Expr, rollback: &Type, reason: &Type) -> bool {
        use ir::ExprKind as E;
        if !ty(&e.ty, rollback, reason) {
            return false;
        }
        match &e.kind {
            E::Int(_) | E::Bool(_) | E::Local(_) => true,
            E::Convert { value, .. }
            | E::NominalWrap(value)
            | E::NominalUnwrap(value)
            | E::Unary(_, value) => expr(value, rollback, reason),
            E::Binary(_, a, b) => expr(a, rollback, reason) && expr(b, rollback, reason),
            // No synthetic rollback/reason construction in user handler;
            // only broker-provided typed values can be matched or copied.
            _ => false,
        }
    }
    fn body(stmts: &[ir::Stmt], rollback: &Type, reason: &Type) -> bool {
        use ir::Stmt as S;
        stmts.iter().all(|s| match s {
            S::Store(_, e) | S::Return(Some(e)) => expr(e, rollback, reason),
            S::If(c, a, b) => {
                expr(c, rollback, reason) && body(a, rollback, reason) && body(b, rollback, reason)
            }
            S::While(c, b) => expr(c, rollback, reason) && body(b, rollback, reason),
            S::Match(e, arms) => {
                expr(e, rollback, reason)
                    && arms.iter().all(|arm| {
                        let shape = if e.ty == *rollback {
                            arm.tag <= 1
                                && arm.binds.iter().all(|b| b.ty == *reason && b.offset == 1)
                        } else if e.ty == *reason {
                            arm.tag < DB_WRITE_REASONS.len() && arm.binds.is_empty()
                        } else {
                            false
                        };
                        shape && body(&arm.body, rollback, reason)
                    })
            }
            _ => false,
        })
    }
    if !body(&f.body, &rollback, &reason) {
        return Err(invalid());
    }
    Ok(CheckedHandler {
        function: f.clone(),
        proof: None,
    })
}

/// Sealed native mixed read/compute/insert source profile.
pub struct MixedApplication {
    schema: Schema,
    lookup_arg: WriteValue,
    insert_literals: Vec<WriteValue>,
    calculation: CheckedHandler,
}
impl MixedApplication {
    pub fn schema(&self) -> &Schema {
        &self.schema
    }
    pub fn lookup(&self) -> &Lookup {
        &self.schema.lookups[0]
    }
    pub fn insert(&self) -> &Insert {
        &self.schema.inserts[0]
    }
    pub fn lookup_arg(&self) -> &WriteValue {
        &self.lookup_arg
    }
    pub fn insert_literals(&self) -> &[WriteValue] {
        &self.insert_literals
    }
    /// Deterministic identity of exact fixed typed arguments, excluding the
    /// final runtime-derived word. Every field is length framed.
    pub fn canonical_arguments(&self) -> Vec<u8> {
        fn field(out: &mut Vec<u8>, bytes: &[u8]) {
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(bytes);
        }
        fn typed(out: &mut Vec<u8>, ty: &LogicalType, v: &WriteValue) {
            field(out, ty.name().as_bytes());
            field(out, ty.scalar.logical_name().as_bytes());
            match v {
                WriteValue::Integer(n) => {
                    out.push(0);
                    field(out, &n.to_le_bytes())
                }
                WriteValue::Bool(b) => {
                    out.push(1);
                    field(out, &[u8::from(*b)])
                }
                WriteValue::Text(t) => {
                    out.push(2);
                    field(out, t.as_bytes())
                }
                WriteValue::Uuid(u) => {
                    out.push(3);
                    field(out, u)
                }
            }
        }
        let mut out = b"xeo-mixed-arguments-v1\0".to_vec();
        field(&mut out, self.lookup().name().as_bytes());
        typed(
            &mut out,
            &self.lookup().parameters()[0].ty,
            &self.lookup_arg,
        );
        field(&mut out, self.insert().name().as_bytes());
        out.extend_from_slice(&(self.insert_literals.len() as u32).to_le_bytes());
        for (p, v) in self.insert().parameters().iter().zip(&self.insert_literals) {
            typed(&mut out, &p.ty, v);
        }
        let dynamic = &self.insert().parameters().last().unwrap().ty;
        field(&mut out, dynamic.name().as_bytes());
        field(&mut out, dynamic.scalar.logical_name().as_bytes());
        out
    }
    pub fn calculation(&self) -> &CheckedHandler {
        &self.calculation
    }
}
pub fn is_mixed_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(3).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Dot,..},Token{kind:T::Ident(b),..}] if a=="db"&&b=="lookupRequired")))
}
pub fn parse_mixed_application(source: &str) -> Result<MixedApplication> {
    let tokens = lex_bounded(source)?;
    let bad = |m: &str| err("DB-016", m, 0..0);
    if !schema_tokens(&tokens) {
        return Err(bad("mixed application must begin with import std.db"));
    }
    let first = tokens
        .iter()
        .position(|t| t.kind == T::Fn)
        .ok_or_else(|| bad("mixed application requires a calculation and terminal main"))?;
    let mut schema_tokens = tokens[..first].to_vec();
    schema_tokens.push(tokens.last().unwrap().clone());
    let (schema, _, _) = Parser {
        tokens: schema_tokens,
        i: 4,
    }
    .parse(false, false)?;
    if schema.is_tenant_scoped() || schema.has_outbox() || schema.has_updates() {
        return Err(bad(
            "tenant or outbox native execution is not supported in this profile",
        ));
    }
    if schema.lookups.len() != 1 || schema.inserts.len() != 1 || !schema.queries.is_empty() {
        return Err(bad(
            "exactly one lookup and one INSERT, no read-only queries required",
        ));
    }
    let (calc, instances, end) = crate::parser::parse_function_at(tokens.clone(), first)?;
    let mut p = Parser { tokens, i: end };
    p.eat(&T::Semi);
    p.expect(&T::Fn, "'fn'")?;
    p.keyword("main")?;
    p.expect(&T::LParen, "'('")?;
    p.expect(&T::RParen, "')'")?;
    p.expect(&T::LBrace, "'{'")?;
    p.keyword("transaction")?;
    p.keyword("db")?;
    p.expect(&T::LBrace, "'{'")?;
    p.expect(&T::Let, "'let'")?;
    let binding = p.ident()?.0;
    p.expect(&T::Eq, "'='")?;
    p.keyword("db")?;
    p.expect(&T::Dot, "'.'")?;
    p.keyword("lookupRequired")?;
    p.expect(&T::LParen, "'('")?;
    let lookup = p.ident()?.0;
    p.expect(&T::Comma, "','")?;
    let arg = p.mixed_value()?;
    p.expect(&T::RParen, "')'")?;
    p.eat(&T::Semi);
    p.expect(&T::Let, "'let'")?;
    let derived = p.ident()?.0;
    p.expect(&T::Eq, "'='")?;
    let function = p.ident()?.0;
    p.expect(&T::LParen, "'('")?;
    let argument = p.ident()?.0;
    p.expect(&T::RParen, "')'")?;
    p.eat(&T::Semi);
    p.keyword("db")?;
    p.expect(&T::Dot, "'.'")?;
    p.keyword("insert")?;
    p.expect(&T::LParen, "'('")?;
    let insert = p.ident()?.0;
    let mut raw = Vec::new();
    let plan = &schema.inserts[0];
    let q = &schema.lookups[0];
    if plan.name() != insert
        || q.name() != lookup
        || function != calc.name
        || binding != argument
        || binding == derived
        || !logical_name(&binding)
        || !logical_name(&derived)
    {
        return Err(bad(
            "mixed plan, calculation or exact local binding mismatch",
        ));
    }
    for _ in 0..plan.parameters().len() - 1 {
        p.expect(&T::Comma, "','")?;
        raw.push(p.mixed_value()?);
    }
    p.expect(&T::Comma, "','")?;
    if p.ident()?.0 != derived {
        return Err(bad(
            "final INSERT argument must be the exact calculated local",
        ));
    }
    p.expect(&T::RParen, "')'")?;
    p.eat(&T::Semi);
    p.expect(&T::RBrace, "'}'")?;
    p.expect(&T::RBrace, "'}'")?;
    p.expect(&T::Eof, "end of source")?;
    let mut total = 0usize;
    let mut checked =
        |((name, v), ty): ((String, RawWriteValue), &LogicalType)| -> Result<WriteValue> {
            let matches = if let Some(n) = &ty.nominal {
                *n == name
            } else {
                Scalar::from_name(&name).as_ref() == Some(&ty.scalar)
            };
            if !matches {
                return Err(bad("literal exact logical type mismatch"));
            }
            let (v, size) = match (&ty.scalar, v) {
                (Scalar::Integer(i), RawWriteValue::Integer(n)) if i.contains(n) => {
                    (WriteValue::Integer(n), 16)
                }
                (Scalar::Bool, RawWriteValue::Bool(b)) => (WriteValue::Bool(b), 1),
                (Scalar::String, RawWriteValue::Text(t))
                    if t.len() <= 4096 && !t.as_bytes().contains(&0) =>
                {
                    let n = t.len();
                    (WriteValue::Text(t), n)
                }
                (Scalar::Uuid, RawWriteValue::Text(t)) => (
                    WriteValue::Uuid(
                        canonical_uuid(&t).ok_or_else(|| bad("canonical UUID required"))?,
                    ),
                    16,
                ),
                _ => return Err(bad("invalid typed literal or literal bound")),
            };
            total += size;
            if total > 16 * 1024 {
                return Err(bad("typed literal payload exceeds 16 KiB"));
            }
            Ok(v)
        };
    let lookup_arg = checked((arg, &q.parameters()[0].ty))?;
    let insert_literals = raw
        .into_iter()
        .zip(plan.parameters())
        .map(|(v, p)| checked((v, &p.ty)))
        .collect::<Result<Vec<_>>>()?;
    let calculation = check_calculation(
        &schema,
        std::slice::from_ref(&q.projection()[0].ty),
        &plan.parameters().last().unwrap().ty,
        calc,
        instances,
        false,
        false,
        false,
    )?;
    Ok(MixedApplication {
        schema,
        lookup_arg,
        insert_literals,
        calculation,
    })
}
fn check_calculation(
    schema: &Schema,
    inputs: &[LogicalType],
    output: &LogicalType,
    f: crate::ast::Function,
    instances: Vec<crate::ast::GenericInstance>,
    verified: bool,
    allow_relation: bool,
    allow_sum: bool,
) -> Result<CheckedHandler> {
    use crate::{
        ast, ir,
        types::{Primitive, Type},
    };
    let span = f.span.clone();
    let invalid = || {
        err("DB-016","calculation must be exact integer-to-integer, by-value, effect-free ordinary typed native code",span.clone())
    };
    let convert = |t: &LogicalType| -> Result<Type> {
        let Scalar::Integer(i) = t.scalar else {
            return Err(invalid());
        };
        Ok(if let Some(name) = &t.nominal {
            Type::Nominal {
                name: name.clone(),
                repr: Primitive::Integer(i),
            }
        } else {
            Type::Primitive(Primitive::Integer(i))
        })
    };
    let inputs = inputs.iter().map(convert).collect::<Result<Vec<_>>>()?;
    let output = convert(output)?;
    if !logical_name(&f.name)
        || schema.nominals.contains_key(&f.name)
        || schema.models.iter().any(|m| m.name == f.name)
        || schema.lookups.iter().any(|q| q.name() == f.name)
        || schema.inserts.iter().any(|q| q.name() == f.name)
        || schema.enqueues.iter().any(|q| q.name() == f.name)
        || schema.updates.iter().any(|q| q.name() == f.name)
        || f.args.len() != inputs.len()
        || !(1..=if verified { 2 } else { 1 }).contains(&f.args.len())
        || f.args.iter().any(|p| p.borrow.is_some())
        || !f.type_params.is_empty()
        || !f.throws.is_empty()
        || (verified
            && (f.ensures.is_none()
                || inputs
                    .iter()
                    .any(|p| !matches!(p, Type::Primitive(Primitive::Integer(_))))
                || !matches!(output, Type::Primitive(Primitive::Integer(_)))))
        || (!verified && (f.requires.is_some() || f.ensures.is_some()))
    {
        return Err(invalid());
    }
    let distinct = schema
        .nominals
        .iter()
        .filter_map(|(name, s)| {
            if let Scalar::Integer(i) = s {
                Some(ast::DistinctDecl {
                    name: name.clone(),
                    base: ast::TypeRef {
                        name: i.to_string(),
                        span: span.clone(),
                    },
                    span: span.clone(),
                })
            } else {
                None
            }
        })
        .collect();
    let ast = ast::Program {
        stdout: false,
        network: false,
        web: false,
        heap: false,
        gc: false,
        input: false,
        secret: false,
        html_text: false,
        distinct,
        structs: vec![],
        enums: vec![],
        generic_instances: instances,
        functions: vec![
            f,
            ast::Function {
                name: "main".into(),
                type_params: vec![],
                args: vec![],
                result: ast::TypeRef {
                    name: "Unit".into(),
                    span: span.clone(),
                },
                throws: vec![],
                requires: None,
                ensures: None,
                body: vec![],
                span: span.clone(),
            },
        ],
    };
    let program = crate::sema::lower(&crate::specialize::expand(ast)?)?;
    if program.stdout
        || program.listener.is_some()
        || program.proofs.len() != usize::from(verified)
        || program.functions.len() != 2
        || program.main != 1
    {
        return Err(invalid());
    }
    let f = &program.functions[0];
    if f.args != inputs
        || f.result != output
        || !f.throws.is_empty()
        || (!verified && f.requires.is_some())
        || !f.arena_slots.is_empty()
    {
        return Err(invalid());
    }
    fn expr(e: &ir::Expr) -> bool {
        if !matches!(
            e.ty,
            Type::Primitive(Primitive::Integer(_) | Primitive::Bool)
                | Type::Nominal {
                    repr: Primitive::Integer(_),
                    ..
                }
        ) {
            return false;
        }
        use ir::ExprKind as E;
        match &e.kind {
            E::Int(_) | E::Bool(_) | E::Local(_) => true,
            E::Convert { value, .. }
            | E::NominalWrap(value)
            | E::NominalUnwrap(value)
            | E::Unary(_, value) => expr(value),
            E::Binary(_, a, b) => expr(a) && expr(b),
            _ => false,
        }
    }
    fn body(s: &[ir::Stmt]) -> bool {
        use ir::Stmt as S;
        s.iter().all(|s| match s {
            S::Store(_, e) | S::Return(Some(e)) => expr(e),
            S::If(c, a, b) => expr(c) && body(a) && body(b),
            S::While(c, b) => expr(c) && body(b),
            _ => false,
        })
    }
    if !body(&f.body) {
        return Err(invalid());
    }
    let proof = program.proofs.first().cloned();
    if let Some(p) = &proof {
        if !allow_sum && p.affine.as_ref().is_some_and(|a| a.sum_relation.is_some()) {
            return Err(err(
                "DB-016",
                "sum relational affine proof not yet supported in database calculation profiles",
                span.clone(),
            ));
        }
        if !allow_relation && p.affine.as_ref().is_some_and(|a| a.relation.is_some()) {
            return Err(err(
                "DB-016",
                "relational affine proof not yet supported in database calculation profiles",
                span.clone(),
            ));
        }
        if p.function != f.name
            || p.parameters.len() != f.args.len()
            || p.parameters
                .iter()
                .zip(&f.args)
                .any(|((_, ty), actual)| ty != actual)
            || p.return_type != f.result
            || p.has_requires != f.requires.is_some()
        {
            return Err(invalid());
        }
    }
    Ok(CheckedHandler {
        function: f.clone(),
        proof,
    })
}

fn check_record_handler(
    schema: &Schema,
    decl: crate::ast::StructDecl,
    shape: &RecordShape,
    output: &LogicalType,
    f: crate::ast::Function,
    instances: Vec<crate::ast::GenericInstance>,
    struct_instances: Vec<crate::ast::GenericInstance>,
) -> Result<CheckedHandler> {
    use crate::{
        ast, ir,
        types::{Primitive, Type},
    };
    let span = f.span.clone();
    let bad = || {
        err(
            "DB-016",
            "record handler requires pure ordinary native struct-to-integer direct return",
            span.clone(),
        )
    };
    if f.args.len() != 1
        || f.args[0].borrow.is_some()
        || !f.type_params.is_empty()
        || !f.throws.is_empty()
        || f.requires.is_some()
        || f.ensures.is_some()
        || !instances.is_empty()
        || schema.nominals.contains_key(&f.name)
        || schema.models.iter().any(|m| m.name == f.name)
        || schema.queries.iter().any(|q| q.name == f.name)
        || f.name == shape.name
    {
        return Err(bad());
    }
    let distinct = schema
        .nominals
        .iter()
        .filter_map(|(name, s)| {
            if let Scalar::Integer(i) = s {
                Some(ast::DistinctDecl {
                    name: name.clone(),
                    base: ast::TypeRef {
                        name: i.to_string(),
                        span: span.clone(),
                    },
                    span: span.clone(),
                })
            } else {
                None
            }
        })
        .collect();
    let program = crate::sema::lower(&crate::specialize::expand(ast::Program {
        stdout: false,
        network: false,
        web: false,
        heap: false,
        gc: false,
        input: false,
        secret: false,
        html_text: false,
        distinct,
        structs: vec![decl],
        enums: vec![],
        generic_instances: struct_instances,
        functions: vec![
            f,
            ast::Function {
                name: "main".into(),
                type_params: vec![],
                args: vec![],
                result: ast::TypeRef {
                    name: "Unit".into(),
                    span: span.clone(),
                },
                throws: vec![],
                requires: None,
                ensures: None,
                body: vec![],
                span: span.clone(),
            },
        ],
    })?)?;
    let record = Type::Struct {
        name: shape.name.clone(),
        words: shape.words(),
    };
    let Scalar::Integer(i) = output.scalar else {
        return Err(bad());
    };
    let result = if let Some(n) = &output.nominal {
        Type::Nominal {
            name: n.clone(),
            repr: Primitive::Integer(i),
        }
    } else {
        Type::Primitive(Primitive::Integer(i))
    };
    if program.functions.len() != 2
        || program.main != 1
        || program.stdout
        || program.listener.is_some()
        || !program.proofs.is_empty()
    {
        return Err(bad());
    }
    let f = &program.functions[0];
    if f.args != [record.clone()]
        || f.result != result
        || !f.arena_slots.is_empty()
        || !f.throws.is_empty()
        || f.requires.is_some()
    {
        return Err(bad());
    }
    fn expr(e: &ir::Expr, record: &Type) -> bool {
        use ir::ExprKind as E;
        if !matches!(
            e.ty,
            Type::Primitive(Primitive::Integer(_) | Primitive::Bool)
                | Type::Nominal {
                    repr: Primitive::Integer(_),
                    ..
                }
        ) {
            return false;
        }
        match &e.kind {
            E::Int(_) | E::Bool(_) => true,
            E::Field(v, _) => v.ty == *record && matches!(v.kind, E::Local(0)),
            E::Convert { value, .. }
            | E::NominalWrap(value)
            | E::NominalUnwrap(value)
            | E::Unary(_, value) => expr(value, record),
            E::Binary(_, a, b) => expr(a, record) && expr(b, record),
            _ => false,
        }
    }
    fn reads_field(e: &ir::Expr) -> bool {
        use ir::ExprKind as E;
        match &e.kind {
            E::Field(_, _) => true,
            E::Convert { value, .. }
            | E::NominalWrap(value)
            | E::NominalUnwrap(value)
            | E::Unary(_, value) => reads_field(value),
            E::Binary(_, a, b) => reads_field(a) || reads_field(b),
            _ => false,
        }
    }
    // Exact aggregate layout from ordinary sema. For the nullable profile, each
    // returning branch must have explicitly and exhaustively matched every
    // nullable field exactly once. Only actual Some payload bindings can be
    // referenced as scalar locals; no fabricated Optional or borrowed record.
    if shape.nullable() {
        fn scalar(t: &LogicalType) -> Type {
            let Scalar::Integer(i) = t.scalar else {
                unreachable!()
            };
            if let Some(n) = &t.nominal {
                Type::Nominal {
                    name: n.clone(),
                    repr: Primitive::Integer(i),
                }
            } else {
                Type::Primitive(Primitive::Integer(i))
            }
        }
        let mut offset = 0;
        let mut fields = BTreeMap::new();
        for f in &shape.fields {
            fields.insert(offset, (scalar(&f.ty), f.nullable));
            offset += if f.nullable { 2 } else { 1 };
        }
        fn field(e: &ir::Expr, record: &Type) -> Option<usize> {
            if let ir::ExprKind::Field(v, offset) = &e.kind {
                if v.ty == *record && matches!(v.kind, ir::ExprKind::Local(0)) {
                    return Some(*offset);
                }
            }
            None
        }
        fn value(
            e: &ir::Expr,
            record: &Type,
            fields: &BTreeMap<usize, (Type, bool)>,
            locals: &BTreeMap<usize, Type>,
        ) -> bool {
            use ir::ExprKind as E;
            if !matches!(
                e.ty,
                Type::Primitive(Primitive::Integer(_) | Primitive::Bool)
                    | Type::Nominal {
                        repr: Primitive::Integer(_),
                        ..
                    }
            ) {
                return false;
            }
            match &e.kind {
                E::Int(_) | E::Bool(_) => true,
                E::Local(slot) => locals.get(slot) == Some(&e.ty),
                E::Field(_, _) => field(e, record)
                    .and_then(|i| fields.get(&i))
                    .is_some_and(|(t, n)| !n && *t == e.ty),
                E::Convert { value: v, .. }
                | E::NominalWrap(v)
                | E::NominalUnwrap(v)
                | E::Unary(_, v) => value(v, record, fields, locals),
                E::Binary(_, a, b) => {
                    value(a, record, fields, locals) && value(b, record, fields, locals)
                }
                _ => false,
            }
        }
        fn tree(
            stmts: &[ir::Stmt],
            record: &Type,
            fields: &BTreeMap<usize, (Type, bool)>,
            seen: &BTreeSet<usize>,
            locals: &BTreeMap<usize, Type>,
        ) -> bool {
            match stmts {
                [ir::Stmt::Return(Some(e))] => {
                    seen.len() == fields.values().filter(|(_, n)| *n).count()
                        && value(e, record, fields, locals)
                }
                [ir::Stmt::Match(e, arms)] => {
                    let Some(i) = field(e, record) else {
                        return false;
                    };
                    let Some((payload, true)) = fields.get(&i) else {
                        return false;
                    };
                    if seen.contains(&i)
                        || e.ty
                            != (Type::Enum {
                                name: format!("Optional<{payload}>"),
                                words: 2,
                            })
                        || arms.len() != 2
                        || !arms.iter().any(|a| a.tag == 0)
                        || !arms.iter().any(|a| a.tag == 1)
                    {
                        return false;
                    }
                    let mut next = seen.clone();
                    next.insert(i);
                    arms.iter().all(|arm| {
                        let mut binds = locals.clone();
                        match (arm.tag, arm.binds.as_slice()) {
                            (0, []) => {}
                            (1, [b])
                                if b.offset == 1
                                    && b.ty == *payload
                                    && b.slot >= record.words()
                                    && !binds.contains_key(&b.slot) =>
                            {
                                binds.insert(b.slot, b.ty.clone());
                            }
                            _ => return false,
                        }
                        tree(&arm.body, record, fields, &next, &binds)
                    })
                }
                _ => false,
            }
        }
        if !tree(
            &f.body,
            &record,
            &fields,
            &BTreeSet::new(),
            &BTreeMap::new(),
        ) {
            return Err(err("DB-016","nullable record handler must exhaustively match each exact nullable field on every return path",span.clone()));
        }
    } else {
        if !matches!(&f.body[..],[ir::Stmt::Return(Some(e))] if expr(e,&record)&&reads_field(e)) {
            return Err(bad());
        }
    }
    Ok(CheckedHandler {
        function: f.clone(),
        proof: None,
    })
}
/// Closed, linear native transaction orchestration. All SQL, parameter types,
/// slot indices and calculation identities are fixed by checked source.
pub const MAX_ORDERED_DB_STEPS: usize = 16;
pub const MAX_ORDERED_ACTIONS: usize = 32;
pub const MAX_ORDERED_FUNCTIONS: usize = 4;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderedKind {
    Lookup,
    Insert,
    Enqueue,
    Update,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrderedArgument {
    /// Host-only tenant authorization; no runtime child value.
    TenantAuthority,
    /// Host-only external typed input; never received from native words.
    Input(usize),
    Literal(WriteValue),
    Slot(usize),
}
pub struct OrderedStep {
    kind: OrderedKind,
    name: String,
    parameters: Vec<QueryParameter>,
    arguments: Vec<OrderedArgument>,
    result_slot: Option<usize>,
}
impl OrderedStep {
    pub fn kind(&self) -> OrderedKind {
        self.kind
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn parameters(&self) -> &[QueryParameter] {
        &self.parameters
    }
    pub fn arguments(&self) -> &[OrderedArgument] {
        &self.arguments
    }
    pub fn result_slot(&self) -> Option<usize> {
        self.result_slot
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderedAction {
    Database(usize),
    Calculate {
        function: usize,
        input: usize,
        second: Option<usize>,
        output: usize,
    },
}
mod row;
pub use row::{CheckedConservationLeg, CheckedConservationSpec};
#[derive(Debug, Clone)]
pub struct RecordShape {
    pub name: String,
    pub fields: Vec<RecordField>,
}
#[derive(Debug, Clone)]
pub struct RecordField {
    pub name: String,
    pub ty: LogicalType,
    pub nullable: bool,
}
impl RecordShape {
    pub fn words(&self) -> usize {
        self.fields
            .iter()
            .map(|f| if f.nullable { 2 } else { 1 })
            .sum()
    }
    pub fn nullable(&self) -> bool {
        self.fields.iter().any(|f| f.nullable)
    }
}

pub struct OrderedApplication {
    tenant: bool,
    outbox: bool,
    update: bool,
    version: bool,
    verified: bool,
    row_evidence: Vec<row::Evidence>,
    conservation: Option<row::ConservationEvidence>,
    inputs: Vec<QueryParameter>,
    native_input: Option<usize>,
    second_native_input: Option<usize>,
    relational: bool,
    input_row: Option<InputDebitSpec>,
    input_transfer: Option<InputTransferSpec>,
    read_result: Option<usize>,
    record: Option<RecordShape>,
    record_slots: BTreeSet<usize>,
    record_handlers: BTreeSet<usize>,
    optional_slots: BTreeSet<usize>,
    optional_handlers: BTreeSet<usize>,
    schema: Schema,
    steps: Vec<OrderedStep>,
    actions: Vec<OrderedAction>,
    slots: Vec<LogicalType>,
    calculations: Vec<CheckedHandler>,
}
impl OrderedApplication {
    pub fn is_input(&self) -> bool {
        !self.inputs.is_empty()
    }
    /// Index of the sole primitive input explicitly exposed to slot zero.
    pub fn native_input(&self) -> Option<usize> {
        self.native_input
    }
    /// Explicit native scalar result slot for the dedicated read-only plan.
    pub fn is_nullable_record(&self) -> bool {
        self.record.as_ref().is_some_and(|r| r.nullable())
    }
    pub fn record_shape(&self) -> Option<&RecordShape> {
        self.record.as_ref()
    }
    pub fn read_step_record(&self, i: usize) -> bool {
        self.steps[i]
            .result_slot
            .is_some_and(|s| self.record_slots.contains(&s))
    }
    pub fn record_handler(&self, i: usize) -> bool {
        self.record_handlers.contains(&i)
    }
    pub fn is_optional_read(&self) -> bool {
        !self.optional_slots.is_empty()
    }
    pub fn optional_slot(&self, slot: usize) -> bool {
        self.optional_slots.contains(&slot)
    }
    pub fn optional_handler(&self, index: usize) -> bool {
        self.optional_handlers.contains(&index)
    }
    pub fn read_step_optional(&self, index: usize) -> bool {
        self.steps[index]
            .result_slot
            .is_some_and(|slot| self.optional_slot(slot))
    }
    pub fn read_result(&self) -> Option<usize> {
        self.read_result
    }
    pub fn input_transfer(&self) -> Option<&InputTransferSpec> {
        self.input_transfer.as_ref()
    }
    pub fn input_debit(&self) -> Option<&InputDebitSpec> {
        self.input_row.as_ref()
    }
    pub fn is_input_relational(&self) -> bool {
        self.relational
    }
    pub fn second_native_input(&self) -> Option<usize> {
        self.second_native_input
    }
    pub fn inputs(&self) -> &[QueryParameter] {
        &self.inputs
    }
    pub fn is_tenant(&self) -> bool {
        self.tenant
    }
    pub fn is_outbox(&self) -> bool {
        self.outbox
    }
    pub fn is_update(&self) -> bool {
        self.update
    }
    pub fn is_version(&self) -> bool {
        self.version
    }
    pub fn is_verified(&self) -> bool {
        self.verified
    }
    pub fn checked_conservation(&self) -> Option<&CheckedConservationSpec> {
        self.conservation.as_ref().and_then(|c| c.checked())
    }
    pub fn is_checked_conservation(&self) -> bool {
        self.checked_conservation().is_some()
    }
    pub fn is_verified_conservation(&self) -> bool {
        self.conservation.is_some()
    }
    pub fn is_verified_row(&self) -> bool {
        !self.row_evidence.is_empty()
    }
    pub fn is_verified_version(&self) -> bool {
        self.verified && self.version
    }
    pub fn is_verified_pair(&self) -> bool {
        self.verified
            && self
                .calculations
                .iter()
                .any(|f| f.function().args.len() == 2)
    }
    /// Evidence from the same immutable typed-IR verification used for native
    /// generation. Host binds this canonical byte sequence to exact source.
    pub fn canonical_proofs(&self) -> Option<Vec<u8>> {
        if !self.verified {
            return None;
        }
        let mut text = String::from(if self.input_transfer().is_some() {
            "xeo-db-calculation-proofs-v4\nmodel=checked-typed-ir\n"
        } else if self.input_debit().is_some() {
            "xeo-db-calculation-proofs-v3\nmodel=checked-typed-ir\n"
        } else if self.relational {
            "xeo-db-calculation-proofs-v2\nmodel=checked-typed-ir\n"
        } else {
            "xeo-db-calculation-proofs-v1\nmodel=checked-typed-ir\n"
        });
        use std::fmt::Write;
        for handler in &self.calculations {
            let p = handler.proof().expect("sealed verified calculation proof");
            let param = p
                .parameters
                .iter()
                .map(|(n, t)| format!("{n}:{t}"))
                .collect::<Vec<_>>()
                .join(",");
            if let Some(a) = &p.affine {
                if let Some(r) = &a.sum_relation {
                    let bounds = a
                        .intervals
                        .iter()
                        .map(|(lo, hi)| format!("{lo}:{hi}"))
                        .collect::<Vec<_>>()
                        .join(",");
                    let points = r
                        .vertices
                        .iter()
                        .map(|p| format!("{}:{}", p[0], p[1]))
                        .collect::<Vec<_>>()
                        .join(",");
                    writeln!(
                        text,
                        "sum-relational-affine\t{}\t{}\t{}\t{}\t{}\t1:1:{}\t{}\t{}:{}\t{}",
                        p.function,
                        param,
                        p.return_type,
                        p.has_requires,
                        bounds,
                        r.maximum_sum,
                        points,
                        a.result_range.0,
                        a.result_range.1,
                        p.expression_nodes
                    )
                    .unwrap();
                    continue;
                }
                if let Some(r) = &a.relation {
                    let bounds = a
                        .intervals
                        .iter()
                        .map(|(lo, hi)| format!("{lo}:{hi}"))
                        .collect::<Vec<_>>()
                        .join(",");
                    let points = r
                        .vertices
                        .iter()
                        .map(|p| format!("{}:{}", p[0], p[1]))
                        .collect::<Vec<_>>()
                        .join(",");
                    writeln!(
                        text,
                        "relational-affine\t{}\t{}\t{}\t{}\t{}\t{}:{}:{}\t{}\t{}:{}\t{}",
                        p.function,
                        param,
                        p.return_type,
                        p.has_requires,
                        bounds,
                        r.greater_parameter,
                        r.lesser_parameter,
                        r.minimum_difference,
                        points,
                        a.result_range.0,
                        a.result_range.1,
                        p.expression_nodes
                    )
                    .unwrap();
                    continue;
                }
                let bounds = a
                    .intervals
                    .iter()
                    .map(|(lo, hi)| format!("{lo}:{hi}:{}", hi - lo + 1))
                    .collect::<Vec<_>>()
                    .join(",");
                writeln!(
                    text,
                    "affine\t{}\t{}\t{}\t{}\t{}\t{}:{}\t{}",
                    p.function,
                    param,
                    p.return_type,
                    p.has_requires,
                    bounds,
                    a.result_range.0,
                    a.result_range.1,
                    p.expression_nodes
                )
                .unwrap();
            } else {
                writeln!(
                    text,
                    "finite\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    p.function,
                    param,
                    p.return_type,
                    p.has_requires,
                    p.valuations,
                    p.admitted,
                    p.excluded,
                    p.requires_evaluated_nodes,
                    p.expression_nodes,
                    p.evaluated_nodes
                )
                .unwrap();
            }
        }
        if let Some(t) = &self.input_transfer {
            text.push_str(&t.canonical());
        }
        if let Some(row) = &self.input_row {
            text.push_str(&row.canonical());
        }
        for row in &self.row_evidence {
            text.push_str(&row.canonical());
        }
        if let Some(proof) = &self.conservation {
            text.push_str(&proof.canonical());
        }
        Some(text.into_bytes())
    }
    /// A failed native requires gate can occur only between two DB phases,
    /// after an actual calculation with a checked precondition.
    pub fn phase_can_fail_precondition(&self, step: usize) -> bool {
        if !self.verified {
            return false;
        }
        let mut possible = false;
        for action in &self.actions {
            match *action {
                OrderedAction::Database(i) => {
                    if i + 1 == step {
                        return possible;
                    }
                    possible = false;
                }
                OrderedAction::Calculate { function, .. } => {
                    possible |= self.calculations[function]
                        .proof()
                        .is_some_and(|p| p.has_requires);
                }
            }
        }
        step == self.steps.len() + 1 && possible
    }
    pub fn schema(&self) -> &Schema {
        &self.schema
    }
    pub fn steps(&self) -> &[OrderedStep] {
        &self.steps
    }
    pub fn actions(&self) -> &[OrderedAction] {
        &self.actions
    }
    pub fn slots(&self) -> &[LogicalType] {
        &self.slots
    }
    pub fn calculations(&self) -> &[CheckedHandler] {
        &self.calculations
    }
    pub fn canonical_arguments(&self) -> Vec<u8> {
        fn field(o: &mut Vec<u8>, b: &[u8]) {
            o.extend_from_slice(&(b.len() as u32).to_le_bytes());
            o.extend_from_slice(b)
        }
        fn number(o: &mut Vec<u8>, n: usize) {
            o.extend_from_slice(&(n as u32).to_le_bytes())
        }
        fn ty(o: &mut Vec<u8>, t: &LogicalType) {
            field(o, t.name().as_bytes());
            field(o, t.scalar.logical_name().as_bytes());
        }
        let mut o = if self.is_nullable_record() {
            b"xeo-ordered-arguments-v22\0".to_vec()
        } else if self.record.is_some() {
            b"xeo-ordered-arguments-v21\0".to_vec()
        } else if self.is_optional_read() {
            b"xeo-ordered-arguments-v20\0".to_vec()
        } else if self.read_result().is_some() {
            b"xeo-ordered-arguments-v19\0".to_vec()
        } else if self.input_transfer().is_some() {
            b"xeo-ordered-arguments-v18\0".to_vec()
        } else if self.input_debit().is_some() {
            b"xeo-ordered-arguments-v17\0".to_vec()
        } else if self.relational {
            b"xeo-ordered-arguments-v16\0".to_vec()
        } else if self.second_native_input().is_some() {
            b"xeo-ordered-arguments-v15\0".to_vec()
        } else if self.native_input().is_some() && self.verified {
            b"xeo-ordered-arguments-v14\0".to_vec()
        } else if self.native_input().is_some() {
            b"xeo-ordered-arguments-v13\0".to_vec()
        } else if self.is_input() {
            b"xeo-ordered-arguments-v12\0".to_vec()
        } else if self.is_checked_conservation() {
            b"xeo-ordered-arguments-v11\0".to_vec()
        } else if self.is_verified_conservation() {
            b"xeo-ordered-arguments-v10\0".to_vec()
        } else if self.is_verified_row() {
            b"xeo-ordered-arguments-v9\0".to_vec()
        } else if self.is_verified_version() {
            b"xeo-ordered-arguments-v8\0".to_vec()
        } else if self.is_verified_pair() {
            b"xeo-ordered-arguments-v7\0".to_vec()
        } else if self.verified {
            b"xeo-ordered-arguments-v6\0".to_vec()
        } else if self.version {
            b"xeo-ordered-arguments-v5\0".to_vec()
        } else if self.update {
            b"xeo-ordered-arguments-v4\0".to_vec()
        } else if self.outbox {
            b"xeo-ordered-arguments-v3\0".to_vec()
        } else if self.tenant {
            b"xeo-ordered-arguments-v2\0".to_vec()
        } else {
            b"xeo-ordered-arguments-v1\0".to_vec()
        };
        if self.is_input() {
            number(&mut o, self.inputs.len());
            for parameter in &self.inputs {
                field(&mut o, parameter.name.as_bytes());
                ty(&mut o, &parameter.ty);
            }
        }
        if let Some(index) = self.native_input {
            number(&mut o, index);
        }
        if let Some(index) = self.second_native_input {
            number(&mut o, index);
        }
        if let Some(slot) = self.read_result() {
            number(&mut o, slot);
        }
        if let Some(r) = &self.record {
            field(&mut o, r.name.as_bytes());
            number(&mut o, r.fields.len());
            for f in &r.fields {
                field(&mut o, f.name.as_bytes());
                ty(&mut o, &f.ty);
                if r.nullable() {
                    o.push(u8::from(f.nullable));
                }
            }
            number(&mut o, self.record_slots.len());
            for n in &self.record_slots {
                number(&mut o, *n);
            }
            number(&mut o, self.record_handlers.len());
            for n in &self.record_handlers {
                number(&mut o, *n);
            }
        }
        if self.is_optional_read() {
            number(&mut o, self.optional_slots.len());
            for slot in &self.optional_slots {
                number(&mut o, *slot);
            }
            number(&mut o, self.optional_handlers.len());
            for index in &self.optional_handlers {
                number(&mut o, *index);
            }
        }
        number(&mut o, self.slots.len());
        for t in &self.slots {
            ty(&mut o, t)
        }
        number(&mut o, self.calculations.len());
        for f in &self.calculations {
            field(&mut o, f.name().as_bytes())
        }
        number(&mut o, self.steps.len());
        for step in &self.steps {
            o.push(match step.kind {
                OrderedKind::Lookup => 0,
                OrderedKind::Insert => 1,
                OrderedKind::Enqueue => 2,
                OrderedKind::Update => 3,
            });
            field(&mut o, step.name.as_bytes());
            number(&mut o, step.result_slot.unwrap_or(u32::MAX as usize));
            number(&mut o, step.arguments.len());
            for (parameter, arg) in step.parameters.iter().zip(&step.arguments) {
                ty(&mut o, &parameter.ty);
                match arg {
                    OrderedArgument::TenantAuthority => o.push(5),
                    OrderedArgument::Input(index) => {
                        o.push(6);
                        number(&mut o, *index);
                    }
                    OrderedArgument::Slot(n) => {
                        o.push(4);
                        number(&mut o, *n)
                    }
                    OrderedArgument::Literal(v) => match v {
                        WriteValue::Integer(n) => {
                            o.push(0);
                            field(&mut o, &n.to_le_bytes())
                        }
                        WriteValue::Bool(b) => {
                            o.push(1);
                            field(&mut o, &[u8::from(*b)])
                        }
                        WriteValue::Text(t) => {
                            o.push(2);
                            field(&mut o, t.as_bytes())
                        }
                        WriteValue::Uuid(u) => {
                            o.push(3);
                            field(&mut o, u)
                        }
                    },
                }
            }
        }
        number(&mut o, self.actions.len());
        for a in &self.actions {
            match *a {
                OrderedAction::Database(n) => {
                    o.push(0);
                    number(&mut o, n)
                }
                OrderedAction::Calculate {
                    function,
                    input,
                    second,
                    output,
                } => {
                    o.push(1);
                    number(&mut o, function);
                    number(&mut o, input);
                    if self.is_verified_version() || self.is_verified_pair() {
                        number(&mut o, second.unwrap_or(u32::MAX as usize));
                    }
                    number(&mut o, output)
                }
            }
        }
        o
    }
}
pub fn is_input_nullable_record_read_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(7).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..},Token{kind:T::Ident(d),..},Token{kind:T::Ident(e),..},Token{kind:T::Ident(f),..},Token{kind:T::Ident(g),..}]if a=="transaction"&&b=="db"&&c=="input"&&d=="nullable"&&e=="record"&&f=="read"&&g=="plan")))
}
pub fn is_input_record_read_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(6).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..},Token{kind:T::Ident(d),..},Token{kind:T::Ident(e),..},Token{kind:T::Ident(f),..}]if a=="transaction"&&b=="db"&&c=="input"&&d=="record"&&e=="read"&&f=="plan")))
}
pub fn is_input_optional_read_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(6).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..},Token{kind:T::Ident(d),..},Token{kind:T::Ident(e),..},Token{kind:T::Ident(f),..}]if a=="transaction"&&b=="db"&&c=="input"&&d=="optional"&&e=="read"&&f=="plan")))
}
pub fn is_input_read_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(5).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..},Token{kind:T::Ident(d),..},Token{kind:T::Ident(e),..}]if a=="transaction"&&b=="db"&&c=="input"&&d=="read"&&e=="plan")))
}
pub fn is_input_relational_transfer_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(6).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..},Token{kind:T::Ident(d),..},Token{kind:T::Ident(e),..},Token{kind:T::Ident(f),..}]if a=="transaction"&&b=="db"&&c=="input"&&d=="relational"&&e=="transfer"&&f=="plan")))
}
pub fn is_input_relational_row_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(6).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..},Token{kind:T::Ident(d),..},Token{kind:T::Ident(e),..},Token{kind:T::Ident(f),..}]if a=="transaction"&&b=="db"&&c=="input"&&d=="relational"&&e=="row"&&f=="plan")))
}
pub fn is_input_relational_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(5).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..},Token{kind:T::Ident(d),..},Token{kind:T::Ident(e),..}]if a=="transaction"&&b=="db"&&c=="input"&&d=="relational"&&e=="plan")))
}
pub fn is_input_verified_pair_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(6).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..},Token{kind:T::Ident(d),..},Token{kind:T::Ident(e),..},Token{kind:T::Ident(f),..}]if a=="transaction"&&b=="db"&&c=="input"&&d=="verified"&&e=="pair"&&f=="plan")))
}
pub fn is_input_verified_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(5).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..},Token{kind:T::Ident(d),..},Token{kind:T::Ident(e),..}]if a=="transaction"&&b=="db"&&c=="input"&&d=="verified"&&e=="plan")))
}
pub fn is_input_computed_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(5).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..},Token{kind:T::Ident(d),..},Token{kind:T::Ident(e),..}]if a=="transaction"&&b=="db"&&c=="input"&&d=="computed"&&e=="plan")))
}
pub fn is_input_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(4).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..},Token{kind:T::Ident(d),..}]if a=="transaction"&&b=="db"&&c=="input"&&d=="plan")))
}
pub fn is_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(3).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..}] if a=="transaction"&&b=="db"&&c=="plan")))
}
pub fn is_tenant_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(4).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..},Token{kind:T::Ident(d),..}] if a=="transaction"&&b=="db"&&c=="tenant"&&d=="plan")))
}
pub fn is_outbox_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(4).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..},Token{kind:T::Ident(d),..}] if a=="transaction"&&b=="db"&&c=="outbox"&&d=="plan")))
}
pub fn is_update_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(4).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..},Token{kind:T::Ident(d),..}] if a=="transaction"&&b=="db"&&c=="update"&&d=="plan")))
}
pub fn is_version_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(4).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..},Token{kind:T::Ident(d),..}] if a=="transaction"&&b=="db"&&c=="version"&&d=="plan")))
}
pub fn is_verified_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(4).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..},Token{kind:T::Ident(d),..}] if a=="transaction"&&b=="db"&&c=="verified"&&d=="plan")))
}
pub fn is_verified_version_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(5).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..},Token{kind:T::Ident(d),..},Token{kind:T::Ident(e),..}]if a=="transaction"&&b=="db"&&c=="verified"&&d=="version"&&e=="plan")))
}
pub fn is_verified_row_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(5).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..},Token{kind:T::Ident(d),..},Token{kind:T::Ident(e),..}]if a=="transaction"&&b=="db"&&c=="verified"&&d=="row"&&e=="plan")))
}
pub fn is_verified_conservation_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(5).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..},Token{kind:T::Ident(d),..},Token{kind:T::Ident(e),..}]if a=="transaction"&&b=="db"&&c=="verified"&&d=="conservation"&&e=="plan")))
}
pub fn is_checked_conservation_ordered_application(source: &str) -> Result<bool> {
    let tokens = lex_bounded(source)?;
    Ok(schema_tokens(&tokens)&&tokens.windows(6).any(|w|matches!(w,[Token{kind:T::Ident(a),..},Token{kind:T::Ident(b),..},Token{kind:T::Ident(c),..},Token{kind:T::Ident(d),..},Token{kind:T::Ident(e),..},Token{kind:T::Ident(f),..}]if a=="transaction"&&b=="db"&&c=="verified"&&d=="conservation"&&e=="checked"&&f=="plan")))
}
fn ordered_literal(
    (name, v): (String, RawWriteValue),
    ty: &LogicalType,
    total: &mut usize,
) -> Result<WriteValue> {
    let bad = |m: &str| err("DB-017", m, 0..0);
    let matches = if let Some(n) = &ty.nominal {
        *n == name
    } else {
        Scalar::from_name(&name).as_ref() == Some(&ty.scalar)
    };
    if !matches {
        return Err(bad("literal exact logical parameter type mismatch"));
    }
    let (v, size) = match (&ty.scalar, v) {
        (Scalar::Integer(i), RawWriteValue::Integer(n)) if i.contains(n) => {
            (WriteValue::Integer(n), 16)
        }
        (Scalar::Bool, RawWriteValue::Bool(b)) => (WriteValue::Bool(b), 1),
        (Scalar::String, RawWriteValue::Text(t))
            if t.len() <= 4096 && !t.as_bytes().contains(&0) =>
        {
            let n = t.len();
            (WriteValue::Text(t), n)
        }
        (Scalar::Uuid, RawWriteValue::Text(t)) => (
            WriteValue::Uuid(canonical_uuid(&t).ok_or_else(|| bad("canonical UUID required"))?),
            16,
        ),
        _ => return Err(bad("invalid typed literal or literal bound")),
    };
    *total += size;
    if *total > 16 * 1024 {
        return Err(bad("ordered typed literal payload exceeds 16 KiB"));
    }
    Ok(v)
}
pub fn parse_ordered_application(source: &str) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, false, false, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false,
    )
}
pub fn parse_tenant_ordered_application(source: &str) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, true, false, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false,
    )
}
pub fn parse_outbox_ordered_application(source: &str) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, false, true, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false,
    )
}
pub fn parse_update_ordered_application(source: &str) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, false, false, true, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false,
    )
}
pub fn parse_version_ordered_application(source: &str) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, false, false, true, true, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false,
    )
}
pub fn parse_verified_ordered_application(source: &str) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, false, false, false, false, true, false, false, false, false, false, false, false,
        false, false, false, false, false, false,
    )
}
pub fn parse_verified_version_ordered_application(source: &str) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, false, false, true, true, true, false, false, false, false, false, false, false,
        false, false, false, false, false, false,
    )
}
pub fn parse_verified_row_ordered_application(source: &str) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, false, false, true, true, true, true, false, false, false, false, false, false,
        false, false, false, false, false, false,
    )
}
pub fn parse_verified_conservation_ordered_application(source: &str) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, false, false, true, true, true, true, true, false, false, false, false, false,
        false, false, false, false, false, false,
    )
}
pub fn parse_checked_conservation_ordered_application(source: &str) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, false, false, true, true, true, true, true, true, false, false, false, false,
        false, false, false, false, false, false,
    )
}
pub fn parse_input_ordered_application(source: &str) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, false, false, false, false, false, false, false, false, true, false, false, false,
        false, false, false, false, false, false,
    )
}
pub fn parse_input_verified_ordered_application(source: &str) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, false, false, false, false, true, false, false, false, true, true, false, false,
        false, false, false, false, false, false,
    )
}
pub fn parse_input_computed_ordered_application(source: &str) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, false, false, false, false, false, false, false, false, true, true, false, false,
        false, false, false, false, false, false,
    )
}
pub fn parse_input_verified_pair_ordered_application(source: &str) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, false, false, false, false, true, false, false, false, true, true, true, false,
        false, false, false, false, false, false,
    )
}
pub fn parse_input_relational_ordered_application(source: &str) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, false, false, false, false, true, false, false, false, true, true, true, true,
        false, false, false, false, false, false,
    )
}
pub fn parse_input_relational_row_ordered_application(source: &str) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, false, false, true, true, true, false, false, false, true, true, false, true, true,
        false, false, false, false, false,
    )
}
pub fn parse_input_relational_transfer_ordered_application(
    source: &str,
) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, false, false, true, true, true, false, false, false, true, true, false, true, true,
        true, false, false, false, false,
    )
}
pub fn parse_input_read_ordered_application(source: &str) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, false, false, false, false, false, false, false, false, true, false, false, false,
        false, false, true, false, false, false,
    )
}
pub fn parse_input_optional_read_ordered_application(source: &str) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, false, false, false, false, false, false, false, false, true, false, false, false,
        false, false, true, true, false, false,
    )
}
pub fn parse_input_record_read_ordered_application(source: &str) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, false, false, false, false, false, false, false, false, true, false, false, false,
        false, false, true, false, true, false,
    )
}
pub fn parse_input_nullable_record_read_ordered_application(
    source: &str,
) -> Result<OrderedApplication> {
    parse_ordered_profile(
        source, false, false, false, false, false, false, false, false, true, false, false, false,
        false, false, true, false, true, true,
    )
}
/// Sealed mapping for one checked dynamic-row debit. All steps 1-based,
/// parameter and input indices 0-based in public accessors.
#[derive(Debug)]
pub struct InputDebitSpec {
    key_input: usize,
    amount_input: usize,
    set_parameter: usize,
    version_parameter: usize,
    key_parameter: usize,
    table: String,
    key_field: String,
    key_type: String,
    balance_field: String,
    version_field: String,
    phases: [usize; 4],
    credit: bool,
}
impl InputDebitSpec {
    pub fn key_input(&self) -> usize {
        self.key_input
    }
    pub fn amount_input(&self) -> usize {
        self.amount_input
    }
    pub fn set_parameter(&self) -> usize {
        self.set_parameter
    }
    pub fn version_parameter(&self) -> usize {
        self.version_parameter
    }
    pub fn key_parameter(&self) -> usize {
        self.key_parameter
    }
    pub fn old_balance_step(&self) -> usize {
        self.phases[0]
    }
    pub fn old_version_step(&self) -> usize {
        self.phases[1]
    }
    pub fn cas_step(&self) -> usize {
        self.phases[2]
    }
    pub fn readback_step(&self) -> usize {
        self.phases[3]
    }
    pub fn is_credit(&self) -> bool {
        self.credit
    }
    fn canonical(&self) -> String {
        format!(
            "input-row-debit\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t2\t3\t4\t{}\t{}\t{}\t5\n",
            self.table,
            self.key_field,
            self.key_type,
            self.key_input,
            self.amount_input,
            self.balance_field,
            self.version_field,
            self.key_parameter + 1,
            self.set_parameter + 1,
            self.version_parameter + 1
        )
    }
}
fn check_input_debit(
    schema: &Schema,
    inputs: &[QueryParameter],
    native_input: Option<usize>,
    steps: &[OrderedStep],
    actions: &[OrderedAction],
    slots: &[LogicalType],
    functions: &[(CheckedHandler, Vec<LogicalType>, LogicalType)],
) -> Result<InputDebitSpec> {
    let bad = || {
        err("DB-017","input relational row plan requires one exact proved debit of the same input-index versioned row, prior audit and final balance readback",0..0)
    };
    let [audit, old, version, cas, readback] = steps else {
        return Err(bad());
    };
    let [OrderedAction::Database(0), OrderedAction::Database(1), OrderedAction::Database(2), OrderedAction::Calculate {
        function: 0,
        input: balance_slot,
        second: Some(0),
        output,
    }, OrderedAction::Database(3), OrderedAction::Database(4)] = actions
    else {
        return Err(bad());
    };
    let [handler] = functions else {
        return Err(bad());
    };
    check_input_leg(
        schema,
        inputs,
        native_input,
        audit,
        old,
        version,
        cas,
        readback,
        *balance_slot,
        *output,
        slots,
        handler,
        [2, 3, 4, 5],
        false,
    )
}
fn check_input_leg(
    schema: &Schema,
    inputs: &[QueryParameter],
    native_input: Option<usize>,
    audit: &OrderedStep,
    old: &OrderedStep,
    version: &OrderedStep,
    cas: &OrderedStep,
    readback: &OrderedStep,
    balance_slot: usize,
    output: usize,
    slots: &[LogicalType],
    handler: &(CheckedHandler, Vec<LogicalType>, LogicalType),
    phases: [usize; 4],
    credit: bool,
) -> Result<InputDebitSpec> {
    let bad = || {
        err("DB-017","input relational row plan requires exact proved same-row debit/credit, prior audit and final balance readback",0..0)
    };
    let amount_input = native_input.ok_or_else(bad)?;
    let primitive_u64 = |t: &LogicalType| {
        t.nominal.is_none() && matches!(t.scalar,Scalar::Integer(i) if i.bits==64 && !i.signed)
    };
    if !primitive_u64(&inputs[amount_input].ty)
        || old.result_slot != Some(balance_slot)
        || !primitive_u64(&slots[balance_slot])
        || !primitive_u64(&slots[output])
    {
        return Err(bad());
    }
    let proof = handler
        .0
        .proof()
        .and_then(|p| p.affine.as_ref())
        .ok_or_else(bad)?;
    let relation_ok = if credit {
        proof.return_coefficients == [1, 1]
            && proof
                .sum_relation
                .as_ref()
                .is_some_and(|r| r.maximum_sum == u64::MAX as i128)
            && proof.relation.is_none()
    } else {
        proof.return_coefficients == [1, -1]
            && proof.relation.as_ref().is_some_and(|r| {
                (
                    r.greater_parameter,
                    r.lesser_parameter,
                    r.minimum_difference,
                ) == (0, 1, 0)
            })
            && proof.sum_relation.is_none()
    };
    if proof.return_constant != 0
        || proof.intervals != [(0, u64::MAX as i128), (1, u64::MAX as i128)]
        || !relation_ok
    {
        return Err(bad());
    }
    if [audit.kind, old.kind, version.kind, cas.kind, readback.kind]
        != [
            OrderedKind::Insert,
            OrderedKind::Lookup,
            OrderedKind::Lookup,
            OrderedKind::Update,
            OrderedKind::Lookup,
        ]
    {
        return Err(bad());
    }
    let mutation = schema
        .updates
        .iter()
        .find(|p| p.name() == cas.name)
        .ok_or_else(bad)?;
    let model = schema
        .models
        .iter()
        .find(|m| m.table == mutation.table())
        .ok_or_else(bad)?;
    let audit_plan = schema
        .inserts
        .iter()
        .find(|p| p.name() == audit.name)
        .ok_or_else(bad)?;
    if audit_plan.table() != "audit"
        || audit_plan.table() == model.table
        || schema.models.len() != 2
    {
        return Err(bad());
    }
    let key = model.fields.iter().find(|f| f.primary).ok_or_else(bad)?;
    if key.ty.nominal.is_none() || key.ty.scalar != Scalar::Uuid {
        return Err(bad());
    }
    let version_field = model.version_key.as_ref().ok_or_else(bad)?;
    let (pk, key_pos) = mutation.predicate();
    let (vp, vpos) = mutation.version_predicate().ok_or_else(bad)?;
    let [(set, spos)] = mutation.assignments() else {
        return Err(bad());
    };
    if pk != &key.name || vp != version_field || set == version_field {
        return Err(bad());
    }
    let key_parameter = *key_pos - 1;
    let version_parameter = *vpos - 1;
    let set_parameter = *spos - 1;
    let Some(OrderedArgument::Input(key_input)) = cas.arguments.get(key_parameter) else {
        return Err(bad());
    };
    if inputs[*key_input].ty != key.ty
        || cas.arguments.get(version_parameter)
            != Some(&OrderedArgument::Slot(version.result_slot.ok_or_else(bad)?))
        || cas.arguments.get(set_parameter) != Some(&OrderedArgument::Slot(output))
        || cas.arguments.len() != 3
    {
        return Err(bad());
    }
    for (s, field) in [(old, set), (version, version_field), (readback, set)] {
        let q = schema
            .lookups
            .iter()
            .find(|q| q.name() == s.name)
            .ok_or_else(bad)?;
        if q.table() != model.table
            || q.predicates() != [(key.name.clone(), 1)]
            || q.projection().len() != 1
            || q.projection()[0].name != *field
            || s.arguments != [OrderedArgument::Input(*key_input)]
        {
            return Err(bad());
        }
    }
    Ok(InputDebitSpec {
        key_input: *key_input,
        amount_input,
        set_parameter,
        version_parameter,
        key_parameter,
        table: model.table.clone(),
        key_field: key.name.clone(),
        key_type: key.ty.name(),
        balance_field: set.clone(),
        version_field: version_field.clone(),
        phases,
        credit,
    })
}

#[derive(Debug)]
pub struct InputTransferSpec {
    legs: [InputDebitSpec; 2],
}
impl InputTransferSpec {
    pub fn legs(&self) -> &[InputDebitSpec; 2] {
        &self.legs
    }
    fn canonical(&self) -> String {
        let mut out = String::new();
        for l in &self.legs {
            use std::fmt::Write;
            writeln!(out,"input-row-transfer-leg\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",if l.credit{"credit"}else{"debit"},l.table,l.key_field,l.key_type,l.key_input,l.amount_input,l.balance_field,l.version_field,l.phases[0],l.phases[1],l.phases[2],l.key_parameter+1,l.set_parameter+1,l.version_parameter+1,l.phases[3]).unwrap();
        }
        out.push_str("input-row-transfer-conservation\t0:0:0\t0\n");
        out
    }
}
fn check_input_transfer(
    schema: &Schema,
    inputs: &[QueryParameter],
    native_input: Option<usize>,
    steps: &[OrderedStep],
    actions: &[OrderedAction],
    slots: &[LogicalType],
    functions: &[(CheckedHandler, Vec<LogicalType>, LogicalType)],
) -> Result<InputTransferSpec> {
    let bad = || {
        err("DB-017","input relational transfer requires two distinct same-table input-index rows, exact debit and credit with shared amount, prior audit and final readbacks",0..0)
    };
    let [audit, old_a, version_a, old_b, version_b, cas_a, cas_b, read_a, read_b] = steps else {
        return Err(bad());
    };
    let [OrderedAction::Database(0), OrderedAction::Database(1), OrderedAction::Database(2), OrderedAction::Database(3), OrderedAction::Database(4), OrderedAction::Calculate {
        function: fa,
        input: ba,
        second: Some(0),
        output: oa,
    }, OrderedAction::Database(5), OrderedAction::Calculate {
        function: fb,
        input: bb,
        second: Some(0),
        output: ob,
    }, OrderedAction::Database(6), OrderedAction::Database(7), OrderedAction::Database(8)] =
        actions
    else {
        return Err(bad());
    };
    if functions.len() != 2 || fa == fb {
        return Err(bad());
    }
    let debit = check_input_leg(
        schema,
        inputs,
        native_input,
        audit,
        old_a,
        version_a,
        cas_a,
        read_a,
        *ba,
        *oa,
        slots,
        &functions[*fa],
        [2, 3, 6, 8],
        false,
    )?;
    let credit = check_input_leg(
        schema,
        inputs,
        native_input,
        audit,
        old_b,
        version_b,
        cas_b,
        read_b,
        *bb,
        *ob,
        slots,
        &functions[*fb],
        [4, 5, 7, 9],
        true,
    )?;
    if debit.key_input == credit.key_input
        || debit.table != credit.table
        || debit.key_field != credit.key_field
        || debit.key_type != credit.key_type
        || debit.balance_field != credit.balance_field
        || debit.version_field != credit.version_field
        || debit.amount_input != credit.amount_input
    {
        return Err(bad());
    }
    // Actual normalized checked IR return forms: coefficients on independent
    // (oldA,oldB,amount) of newA+newB-oldA-oldB are mathematically all zero.
    let a = functions[*fa]
        .0
        .proof()
        .and_then(|p| p.affine.as_ref())
        .ok_or_else(bad)?;
    let b = functions[*fb]
        .0
        .proof()
        .and_then(|p| p.affine.as_ref())
        .ok_or_else(bad)?;
    if a.return_coefficients[0].checked_sub(1) != Some(0)
        || b.return_coefficients[0].checked_sub(1) != Some(0)
        || a.return_coefficients[1].checked_add(b.return_coefficients[1]) != Some(0)
        || a.return_constant.checked_add(b.return_constant) != Some(0)
    {
        return Err(bad());
    }
    Ok(InputTransferSpec {
        legs: [debit, credit],
    })
}
fn parse_ordered_profile(
    source: &str,
    tenant: bool,
    outbox: bool,
    update: bool,
    version: bool,
    verified: bool,
    strict_row: bool,
    conservation: bool,
    checked: bool,
    input_profile: bool,
    computed: bool,
    input_pair: bool,
    relational: bool,
    input_row: bool,
    transfer: bool,
    read_only: bool,
    optional_read: bool,
    record_read: bool,
    nullable_record: bool,
) -> Result<OrderedApplication> {
    let tokens = lex_bounded(source)?;
    let bad = |m: &str| err("DB-017", m, 0..0);
    if !schema_tokens(&tokens) {
        return Err(bad("ordered application must begin with import std.db"));
    }
    let first = tokens
        .iter()
        .position(|t| t.kind == T::Fn)
        .ok_or_else(|| bad("terminal main required"))?;
    let marker = |t: &Token| matches!(&t.kind,T::Ident(n) if n=="authorizedTenant");
    if tenant && tokens[..first].iter().any(marker) {
        return Err(bad(
            "authorizedTenant is reserved for exact tenant plan bind positions",
        ));
    }
    // Input declarations are a closed suffix of offline schema declarations,
    // not part of schema generation or an arbitrary runtime global namespace.
    let mut input_start = first;
    if input_profile {
        let mut depth = 0usize;
        for i in 4..first {
            match tokens[i].kind {
                T::LBrace | T::LParen => depth += 1,
                T::RBrace | T::RParen => depth = depth.saturating_sub(1),
                _ => {}
            }
            if depth == 0
                && matches!(&tokens[i].kind,T::Ident(n) if n=="input")
                && matches!(tokens.get(i + 1).map(|t| &t.kind), Some(T::Ident(_)))
                && matches!(tokens.get(i + 2).map(|t| &t.kind), Some(T::Colon))
            {
                input_start = i;
                break;
            }
        }
        if input_start == first {
            return Err(bad(
                "input profile requires explicit typed input declarations after schema",
            ));
        }
    }
    let mut schema_end = input_start;
    let mut record_decl = None;
    let mut record_instances = Vec::new();
    if record_read {
        schema_end = tokens[..input_start]
            .iter()
            .position(|t| t.kind == T::Struct)
            .ok_or_else(|| bad("record read requires an ordinary struct declaration"))?;
        let (d, instances, end) = crate::parser::parse_struct_at(tokens.clone(), schema_end)?;
        record_instances = instances;
        if end != input_start || !d.type_params.is_empty() || !(2..=4).contains(&d.fields.len()) {
            return Err(bad("exact one nongeneric 2..4 field struct required"));
        }
        record_decl = Some(d);
    }
    let mut st = tokens[..schema_end].to_vec();
    st.push(tokens.last().unwrap().clone());
    let (schema, _, _) = Parser { tokens: st, i: 4 }.parse(false, false)?;
    if schema.has_versions() != version
        || schema.has_updates() != update
        || schema.has_outbox() != outbox
        || schema.is_tenant_scoped() != tenant
    {
        return Err(bad(
            "schema requires matching explicit tenant, outbox, update or ordinary plan",
        ));
    }
    if read_only {
        if !schema.lookups.is_empty()
            || !schema.inserts.is_empty()
            || !schema.updates.is_empty()
            || !schema.enqueues.is_empty()
            || schema.is_tenant_scoped()
            || schema.has_versions()
            || schema.has_outbox()
            || schema.queries.is_empty()
            || schema.queries.iter().any(|q| {
                !q.at_most_one
                    || !(1..=if record_read { 4 } else { 1 }).contains(&q.projection.len())
                    || q.projection.iter().any(|p| {
                        (!nullable_record && p.nullable)
                            || !matches!(p.ty.scalar, Scalar::Integer(_))
                    })
            })
        {
            return Err(bad("read-only plan requires only at-most-one ordinary queries with one nonnullable integer projection"));
        }
    } else if !schema.queries.is_empty() {
        return Err(bad(
            "read-only query declarations forbidden in ordered mixed application",
        ));
    }
    let mut inputs = Vec::<QueryParameter>::new();
    if input_profile {
        let mut declarations = Parser {
            tokens: tokens.clone(),
            i: input_start,
        };
        let mut seen = BTreeSet::new();
        while declarations.i < first {
            declarations.keyword("input")?;
            let name = declarations.ident()?.0;
            if !logical_name(&name) || !seen.insert(name.clone()) || inputs.len() >= MAX_PARAMS {
                return Err(bad(
                    "invalid, duplicate, or excessive typed input declaration",
                ));
            }
            declarations.expect(&T::Colon, "':'")?;
            let name_type = declarations.ident()?.0;
            let ty = if let Some(scalar) = Scalar::from_name(&name_type) {
                LogicalType {
                    nominal: None,
                    scalar,
                }
            } else if let Some(scalar) = schema.nominals.get(&name_type) {
                LogicalType {
                    nominal: Some(name_type),
                    scalar: scalar.clone(),
                }
            } else {
                return Err(bad(
                    "input must use an exact declared nonnullable scalar type",
                ));
            };
            inputs.push(QueryParameter { name, ty });
            declarations.eat(&T::Semi);
        }
        if declarations.i != first || inputs.is_empty() {
            return Err(bad("invalid typed input declaration section"));
        }
    }
    let resolve_integer = |n: &str| -> Result<LogicalType> {
        let ty = if let Some(scalar) = Scalar::from_name(n) {
            LogicalType {
                nominal: None,
                scalar,
            }
        } else if let Some(scalar) = schema.nominals.get(n) {
            LogicalType {
                nominal: Some(n.into()),
                scalar: scalar.clone(),
            }
        } else {
            return Err(bad("unknown calculation type"));
        };
        if !matches!(ty.scalar, Scalar::Integer(_)) {
            return Err(bad("integer/nominal integer calculation required"));
        }
        Ok(ty)
    };
    let record = record_decl
        .as_ref()
        .map(|d| {
            let mut seen = BTreeSet::new();
            if !logical_name(&d.name)
                || Scalar::from_name(&d.name).is_some()
                || schema.nominals.contains_key(&d.name)
                || schema.models.iter().any(|m| m.name == d.name)
                || schema.queries.iter().any(|q| q.name == d.name)
            {
                return Err(bad("record name collision"));
            }
            let fields = d
                .fields
                .iter()
                .map(|f| {
                    if !logical_name(&f.name) || !seen.insert(&f.name) {
                        return Err(bad("invalid duplicate record field"));
                    }
                    let inner=f.ty.name.strip_prefix("Optional<").and_then(|n|n.strip_suffix('>'));
                    if inner.is_some()&&!nullable_record{return Err(bad("nullable fields require explicit nullable record profile"));}
                    Ok(RecordField{name:f.name.clone(),ty:resolve_integer(inner.unwrap_or(&f.ty.name))?,nullable:inner.is_some()})
                })
                .collect::<Result<Vec<_>>>()?;
            let nullable=fields.iter().filter(|f|f.nullable).count();
            if nullable_record && (!(1..=2).contains(&nullable)||nullable==fields.len()){return Err(bad("nullable record requires 1..2 nullable fields and at least one nonnullable field"));}
            Ok(RecordShape {
                name: d.name.clone(),
                fields,
            })
        })
        .transpose()?;
    let mut record_handlers = BTreeSet::new();
    let mut p = Parser { tokens, i: first };
    let mut functions = Vec::<(CheckedHandler, Vec<LogicalType>, LogicalType)>::new();
    let mut optional_handlers = BTreeSet::new();
    while p.current().kind == T::Fn
        && !matches!(p.tokens.get(p.i+1).map(|t|&t.kind),Some(T::Ident(n)) if n=="main")
    {
        if functions.len() == MAX_ORDERED_FUNCTIONS {
            return Err(bad("maximum four calculation functions"));
        }
        let (f, instances, end) = crate::parser::parse_function_at(p.tokens.clone(), p.i)?;
        if tenant && p.tokens[p.i..end].iter().any(marker) {
            return Err(bad(
                "authorizedTenant cannot occur in a calculation declaration or body",
            ));
        }
        if !(1..=if verified && (!input_profile || input_pair || input_row) {
            2
        } else {
            1
        })
            .contains(&f.args.len())
            || functions.iter().any(|(h, _, _)| h.name() == f.name)
        {
            return Err(bad(
                "unique calculation with supported parameter arity required",
            ));
        }
        let optional_payload = if optional_read && f.args.len() == 1 {
            f.args[0]
                .ty
                .name
                .strip_prefix("Optional<")
                .and_then(|n| n.strip_suffix('>'))
                .map(resolve_integer)
                .transpose()?
        } else {
            None
        };
        let output = resolve_integer(&f.result.name)?;
        let (calculation, input) = if record.as_ref().is_some_and(|r| f.args[0].ty.name == r.name) {
            let r = record.as_ref().unwrap();
            record_handlers.insert(functions.len());
            (
                check_record_handler(
                    &schema,
                    record_decl.clone().unwrap(),
                    r,
                    &output,
                    f,
                    instances,
                    record_instances.clone(),
                )?,
                vec![r.fields[0].ty.clone()],
            )
        } else if let Some(payload) = optional_payload {
            optional_handlers.insert(functions.len());
            (
                check_handler(&schema, &payload, f, instances, Some(&output))?,
                vec![payload],
            )
        } else {
            let input = f
                .args
                .iter()
                .map(|p| resolve_integer(&p.ty.name))
                .collect::<Result<Vec<_>>>()?;
            (
                check_calculation(
                    &schema, &input, &output, f, instances, verified, relational, transfer,
                )?,
                input,
            )
        };
        functions.push((calculation, input, output));
        p.i = end;
        p.eat(&T::Semi);
    }
    p.expect(&T::Fn, "'fn'")?;
    p.keyword("main")?;
    p.expect(&T::LParen, "'('")?;
    p.expect(&T::RParen, "')'")?;
    p.expect(&T::LBrace, "'{'")?;
    p.keyword("transaction")?;
    p.keyword("db")?;
    if input_profile {
        p.keyword("input")?;
        if read_only {
            if optional_read {
                p.keyword("optional")?;
            } else if record_read {
                if nullable_record {
                    p.keyword("nullable")?;
                }
                p.keyword("record")?;
            }
            p.keyword("read")?;
        }
        if computed {
            p.keyword(if relational {
                "relational"
            } else if verified {
                "verified"
            } else {
                "computed"
            })?;
            if input_row {
                p.keyword(if transfer { "transfer" } else { "row" })?;
            }
            if input_pair && !relational {
                p.keyword("pair")?;
            }
        }
    } else if tenant {
        p.keyword("tenant")?;
    } else if outbox {
        p.keyword("outbox")?;
    } else if verified {
        p.keyword("verified")?;
        if conservation {
            p.keyword("conservation")?;
            if checked {
                p.keyword("checked")?;
            }
        } else if strict_row {
            p.keyword("row")?;
        } else if version {
            p.keyword("version")?;
        }
    } else if version {
        p.keyword("version")?;
    } else if update {
        p.keyword("update")?;
    }
    p.keyword("plan")?;
    p.expect(&T::LBrace, "'{'")?;
    let mut steps = Vec::new();
    let mut actions = Vec::new();
    let mut slots = Vec::<LogicalType>::new();
    let mut names = BTreeMap::<String, usize>::new();
    let mut used = BTreeSet::new();
    let mut used_inputs = BTreeSet::new();
    let mut native_indices = Vec::new();
    for slot in 0..if input_pair {
        2
    } else if computed {
        1
    } else {
        0
    } {
        p.expect(&T::Let, "'let'")?;
        let binding = p.ident()?.0;
        if !logical_name(&binding) || binding == "input" || names.contains_key(&binding) {
            return Err(bad("invalid native input slot name"));
        }
        p.expect(&T::Eq, "'='")?;
        p.keyword("input")?;
        p.expect(&T::Dot, "'.'")?;
        let name = p.ident()?.0;
        let index = inputs
            .iter()
            .position(|i| i.name == name)
            .ok_or_else(|| bad("unknown native input"))?;
        let ty = &inputs[index].ty;
        if ty.nominal.is_some() || !matches!(ty.scalar, Scalar::Integer(_)) {
            return Err(bad("native input requires primitive integer"));
        }
        if native_indices.contains(&index) {
            return Err(bad("duplicate native input import"));
        }
        native_indices.push(index);
        slots.push(ty.clone());
        names.insert(binding, slot);
        used_inputs.insert(index);
        p.eat(&T::Semi);
    }
    let native_input = native_indices.first().copied();
    let second_native_input = native_indices.get(1).copied();
    let mut total = 0usize;
    let mut found_lookup = false;
    let mut found_insert = false;
    let mut found_enqueue = false;
    let mut found_update = false;
    let mut read_result = None;
    let mut record_slots = BTreeSet::new();
    let mut consumed_record = BTreeSet::new();
    let mut optional_slots = BTreeSet::new();
    let mut consumed_optional = BTreeSet::new();
    while !p.eat(&T::RBrace) {
        if read_result.is_some() {
            return Err(bad("returnScalar must be the final read-only action"));
        }
        if found_enqueue {
            return Err(bad("enqueue must be the exact final outbox action"));
        }
        if actions.len() >= MAX_ORDERED_ACTIONS {
            return Err(bad("maximum 32 ordered actions"));
        }
        let binding = if p.eat(&T::Let) {
            let n = p.ident()?.0;
            if !logical_name(&n)
                || names.contains_key(&n)
                || (tenant && n == "authorizedTenant")
                || (input_profile && n == "input")
            {
                return Err(bad("unique immutable slot name required"));
            }
            p.expect(&T::Eq, "'='")?;
            Some(n)
        } else {
            None
        };
        let op = p.ident()?.0;
        if op == "db" {
            p.expect(&T::Dot, "'.'")?;
            let method = p.ident()?.0;
            p.expect(&T::LParen, "'('")?;
            if read_only && method == "returnScalar" {
                if binding.is_some() {
                    return Err(bad("returnScalar cannot bind another slot"));
                }
                let ty = resolve_integer(&p.ident()?.0)?;
                p.expect(&T::Comma, "','")?;
                let name = p.ident()?.0;
                let slot = *names
                    .get(&name)
                    .ok_or_else(|| bad("returnScalar requires prior immutable slot"))?;
                if record_slots.contains(&slot)
                    || optional_slots.contains(&slot)
                    || slots[slot] != ty
                {
                    return Err(bad("returnScalar exact declared logical type mismatch"));
                }
                p.expect(&T::RParen, "')'")?;
                p.eat(&T::Semi);
                read_result = Some(slot);
                continue;
            }
            let name = p.ident()?.0;
            let (kind, parameters, result, tenant_parameter) =
                match (method.as_str(), binding.as_ref()) {
                    ("readRequired",Some(_)) if read_only=>{
                        let q=schema.queries.iter().find(|q|q.name==name).ok_or_else(||bad("unknown sealed read query"))?;
                        if q.projection.len()!=1||q.projection[0].nullable{return Err(bad("readRequired requires nonnullable scalar projection"));}
                        found_lookup=true;
                        (OrderedKind::Lookup,q.parameters.clone(),Some(q.projection[0].ty.clone()),None)
                    }
                    ("readRecord",Some(_)) if record_read=>{
                        let q=schema.queries.iter().find(|q|q.name==name).ok_or_else(||bad("unknown sealed record query"))?;
                        let r=record.as_ref().unwrap();
                        p.expect(&T::Comma,",")?;
                        if p.ident()?.0!=r.name || q.projection.len()!=r.fields.len() || !q.projection.iter().zip(&r.fields).all(|(a,b)|a.name==b.name && a.ty==b.ty && a.nullable==b.nullable){return Err(bad("record projection must match exact named ordered nonnullable field types"));}
                        found_lookup=true;
                        (OrderedKind::Lookup,q.parameters.clone(),Some(r.fields[0].ty.clone()),None)
                    }
                    ("readOptional",Some(_)) if optional_read=>{
                        let q=schema.queries.iter().find(|q|q.name==name).ok_or_else(||bad("unknown sealed optional read query"))?;
                        found_lookup=true;
                        (OrderedKind::Lookup,q.parameters.clone(),Some(q.projection[0].ty.clone()),None)
                    }
                    ("lookupRequired", Some(_)) if !read_only => {
                        let q = schema
                            .lookups
                            .iter()
                            .find(|q| q.name() == name)
                            .ok_or_else(|| bad("unknown lookup plan"))?;
                        let ty = q.projection()[0].ty.clone();
                        if !matches!(ty.scalar, Scalar::Integer(_)) {
                            return Err(bad(
                                "native lookup result must be integer or nominal integer",
                            ));
                        }
                        found_lookup = true;
                        (
                            OrderedKind::Lookup,
                            q.parameters().to_vec(),
                            Some(ty),
                            q.tenant_parameter(),
                        )
                    }
                    ("insert", None) => {
                        let q = schema
                            .inserts
                            .iter()
                            .find(|q| q.name() == name)
                            .ok_or_else(|| bad("unknown INSERT plan"))?;
                        found_insert = true;
                        (
                            OrderedKind::Insert,
                            q.parameters().to_vec(),
                            None,
                            q.tenant_parameter(),
                        )
                    }
                    ("update",None) if update=>{
                        let q=schema.updates.iter().find(|q|q.name()==name).ok_or_else(||bad("unknown sealed UPDATE plan"))?;
                        found_update=true;
                        (OrderedKind::Update,q.parameters().to_vec(),None,None)
                    }
                    ("enqueue",None) if outbox=>{
                        let q=schema.enqueues.iter().find(|q|q.name()==name).ok_or_else(||bad("unknown sealed enqueue plan"))?;
                        found_enqueue=true;
                        (OrderedKind::Enqueue,q.parameters().to_vec(),None,None)
                    }
                    _ => {
                        return Err(bad(
                            "lookup must bind a slot, INSERT or approved enqueue must be a standalone ordered action",
                        ))
                    }
                };
            if steps.len() >= MAX_ORDERED_DB_STEPS {
                return Err(bad("maximum sixteen database steps"));
            }
            if tenant_parameter.is_some() != tenant {
                return Err(bad("plan lacks exact tenant authority position"));
            }
            let mut arguments = Vec::new();
            for (index, param) in parameters.iter().enumerate() {
                p.expect(&T::Comma, "','")?;
                if tenant_parameter == Some(index) {
                    p.keyword("authorizedTenant")?;
                    arguments.push(OrderedArgument::TenantAuthority);
                } else {
                    if tenant && marker(p.current()) {
                        return Err(bad("authorizedTenant only allowed at compiler-recorded tenant bind position"));
                    }
                    if input_profile
                        && matches!(&p.current().kind,T::Ident(n) if n=="input")
                        && matches!(p.tokens.get(p.i + 1).map(|t| &t.kind), Some(T::Dot))
                    {
                        p.keyword("input")?;
                        p.expect(&T::Dot, "'.'")?;
                        let name = p.ident()?.0;
                        let i = inputs
                            .iter()
                            .position(|p| p.name == name)
                            .ok_or_else(|| bad("unknown typed input name"))?;
                        if inputs[i].ty != param.ty {
                            return Err(bad("input exact logical parameter type mismatch"));
                        }
                        used_inputs.insert(i);
                        arguments.push(OrderedArgument::Input(i));
                    } else if matches!(p.tokens.get(p.i + 1).map(|t| &t.kind), Some(T::LParen)) {
                        arguments.push(OrderedArgument::Literal(ordered_literal(
                            p.mixed_value()?,
                            &param.ty,
                            &mut total,
                        )?));
                    } else {
                        let n = p.ident()?.0;
                        let slot = *names
                            .get(&n)
                            .ok_or_else(|| bad("undefined prior immutable slot"))?;
                        if record_slots.contains(&slot)
                            || optional_slots.contains(&slot)
                            || slots[slot] != param.ty
                        {
                            return Err(bad("slot exact logical parameter type mismatch"));
                        }
                        arguments.push(OrderedArgument::Slot(slot));
                    }
                }
            }
            p.expect(&T::RParen, "')'")?;
            let result_slot = if let Some(ty) = result {
                let i = slots.len();
                if method == "readRecord" {
                    record_slots.insert(i);
                }
                if method == "readOptional" {
                    optional_slots.insert(i);
                }
                slots.push(ty);
                names.insert(binding.unwrap(), i);
                Some(i)
            } else {
                None
            };
            let i = steps.len();
            steps.push(OrderedStep {
                kind,
                name,
                parameters,
                arguments,
                result_slot,
            });
            actions.push(OrderedAction::Database(i));
        } else {
            let binding =
                binding.ok_or_else(|| bad("calculation must bind a new immutable slot"))?;
            let index = functions
                .iter()
                .position(|(f, _, _)| f.name() == op)
                .ok_or_else(|| bad("unknown sealed calculation"))?;
            p.expect(&T::LParen, "'('")?;
            let name = p.ident()?.0;
            let second_name = if functions[index].1.len() == 2 {
                p.expect(&T::Comma, "','")?;
                Some(p.ident()?.0)
            } else {
                None
            };
            p.expect(&T::RParen, "')'")?;
            let input = *names
                .get(&name)
                .ok_or_else(|| bad("undefined calculation input slot"))?;
            if record_slots.contains(&input) != record_handlers.contains(&index)
                || optional_slots.contains(&input) != optional_handlers.contains(&index)
                || slots[input] != functions[index].1[0]
            {
                return Err(bad("calculation exact input nominal type mismatch"));
            }
            if record_slots.contains(&input) {
                consumed_record.insert(input);
            }
            if optional_slots.contains(&input) {
                consumed_optional.insert(input);
            }
            let second = if let Some(name) = second_name {
                let slot = *names
                    .get(&name)
                    .ok_or_else(|| bad("undefined second calculation input slot"))?;
                if record_slots.contains(&slot)
                    || optional_slots.contains(&slot)
                    || slots[slot] != functions[index].1[1]
                {
                    return Err(bad("second calculation exact input type mismatch"));
                }
                Some(slot)
            } else {
                None
            };
            let output = slots.len();
            slots.push(functions[index].2.clone());
            names.insert(binding, output);
            actions.push(OrderedAction::Calculate {
                function: index,
                input,
                second,
                output,
            });
            used.insert(index);
        }
        p.eat(&T::Semi);
    }
    p.expect(&T::RBrace, "'}'")?;
    p.expect(&T::Eof, "end of source")?;
    let valid = if read_only {
        found_lookup && !found_insert && !found_update && !found_enqueue && read_result.is_some()
    } else if update {
        found_update && (found_lookup || found_insert) && !found_enqueue
    } else if outbox {
        found_insert && found_enqueue && !found_update
    } else {
        found_lookup && found_insert && !found_enqueue && !found_update
    };
    if record_read && (record_slots.is_empty() || record_slots != consumed_record) {
        return Err(bad("every record requires exact native struct handler"));
    }
    if optional_read && (optional_slots.is_empty() || consumed_optional != optional_slots) {
        return Err(bad(
            "optional read requires every optional slot to be consumed by an exact typed handler",
        ));
    }
    if steps.len() < 2 || !valid {
        return Err(bad(if update {
            "update plan requires UPDATE and another Lookup/INSERT"
        } else if outbox {
            "outbox plan requires business INSERT and exactly one final enqueue"
        } else {
            "ordered plan requires both lookup and INSERT"
        }));
    }
    if input_profile && used_inputs.len() != inputs.len() {
        return Err(bad(
            "every typed input must be used in an approved bind position",
        ));
    }
    if computed && !input_row {
        let outputs = actions
            .iter()
            .filter_map(|a| match a {
                OrderedAction::Calculate {
                    input: 0,
                    second,
                    output,
                    function,
                } if (!input_pair || *second == Some(1))
                    && (!relational
                        || functions[*function]
                            .0
                            .proof()
                            .and_then(|p| p.affine.as_ref())
                            .is_some_and(|a| a.relation.is_some())) =>
                {
                    Some(*output)
                }
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        if !steps
            .iter()
            .filter(|s| s.kind == OrderedKind::Insert)
            .any(|s| {
                s.arguments
                    .iter()
                    .any(|a| matches!(a,OrderedArgument::Slot(i) if outputs.contains(i)))
            })
        {
            return Err(bad("native input calculation must feed an approved INSERT"));
        }
    }
    if verified && functions.is_empty() {
        return Err(bad(
            "verified plan requires at least one proved calculation",
        ));
    }
    if used.len() != functions.len() {
        return Err(bad("unused calculation declaration"));
    }
    if verified && version {
        let calculated = actions
            .iter()
            .filter_map(|a| match a {
                OrderedAction::Calculate { output, .. } => Some(*output),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        let uses_verified_set=steps.iter().filter(|s|s.kind()==OrderedKind::Update).any(|s|{
            let p=schema.updates.iter().find(|p|p.name()==s.name()).expect("checked UPDATE");
            p.assignments().iter().any(|(_,position)|matches!(s.arguments().get(position-1),Some(OrderedArgument::Slot(slot)) if calculated.contains(slot)))
        });
        if !uses_verified_set {
            return Err(bad("verified version plan requires a verified calculation output slot consumed by a CAS SET binding"));
        }
    }
    let input_transfer = if transfer {
        Some(check_input_transfer(
            &schema,
            &inputs,
            native_input,
            &steps,
            &actions,
            &slots,
            &functions,
        )?)
    } else {
        None
    };
    let input_debit = if input_row && !transfer {
        Some(check_input_debit(
            &schema,
            &inputs,
            native_input,
            &steps,
            &actions,
            &slots,
            &functions,
        )?)
    } else {
        None
    };
    let row_evidence = if strict_row {
        row::check(&schema, &steps, &actions, &slots, &functions)?
    } else {
        Vec::new()
    };
    let conservation_evidence = if conservation {
        Some(row::conservation(
            &schema,
            &steps,
            &actions,
            &functions,
            &row_evidence,
            checked,
        )?)
    } else {
        None
    };
    Ok(OrderedApplication {
        tenant,
        outbox,
        update,
        version,
        verified,
        row_evidence,
        conservation: conservation_evidence,
        inputs,
        native_input,
        second_native_input,
        relational,
        input_row: input_debit,
        input_transfer,
        read_result,
        record,
        record_slots,
        record_handlers,
        optional_slots,
        optional_handlers,
        schema,
        steps,
        actions,
        slots,
        calculations: functions.into_iter().map(|(f, _, _)| f).collect(),
    })
}
