# Grammar and syntax

Status: draft for target language. The grammar below is a **design direction**, not a claim that all productions are implemented. The [0.1 bootstrap reference](bootstrap.md), [0.2 numeric/nominal grammar delta](numeric-nominal.md), [0.3 struct grammar delta](structs.md), [0.4 enum/match grammar delta](enums-match.md), [0.5 Optional/Result grammar delta](optional-result.md), [0.6 explicit generic-function grammar delta](generic-functions.md), [0.7 generic-aggregate grammar delta](generic-aggregates.md), [0.8 borrow grammar delta](stack-borrows.md), [0.9 affine value grammar delta](affine-values.md), [0.10 native arena grammar delta](native-arena.md), [0.11 typed-exception grammar delta](typed-exceptions.md), [0.12 finally grammar delta](finally.md), and feature matrix identify the accepted subset. Bootstrap whitespace is not layout-sensitive; the target line-termination design below is explicitly prospective. Unknown syntax must be rejected at a precise span. File encoding UTF-8, normalized line breaks; invalid UTF-8 is an error. Identifiers in the bootstrap may be ASCII only; Unicode identifiers are a future decision, including confusable handling.

## Lexical rules

Keywords reserved in target release: `import fn let var struct enum type distinct where match if else while for return break continue true false throws throw try catch finally requires ensures assert old ghost pure async await parallel transaction model component state view test`. Primitive names are reserved type identifiers per type environment. An IDENT is initially ASCII letter/underscore followed by ASCII letters/digits/underscores. Numeric literal forms are explicit: base 10 integer, future exponent/fixed-decimal syntax (not implicit float conversion). String literals are delimited by double quotes; define approved escapes (newline, tab, backslash, quote, Unicode escape) per release and reject unknown escapes. Comments `//` to end of line; block comments and nested block comments require separate grammar and parser tests.

End of line terminates statements in the initial design, except where an unclosed grouping or operator explicitly continues the expression; block braces can delimit the last statement. Semicolon is an optional statement delimiter only where explicitly implemented. No automatic token insertion that changes the interpretation of an otherwise invalid expression. A source formatter MUST preserve meaning. Future postfix/generic syntax must resolve '<' ambiguity through explicit grammar/context rather than guessing types during lexing.

## Target grammar skeleton (EBNF)

Terminals are quoted. Brackets denote optional components and braces repetition, except quoted punctuation. Exact layout-sensitive termination and parser precedence require grammar conformance tests. This skeleton specifies parse structure rather than all future tokens.

```ebnf
module       = { import_decl | declaration } EOF ;
import_decl  = "import" path [ "with" capability_mapping ] terminator ;
path         = IDENT { "." IDENT } ;
declaration  = { annotation } (function | type_decl | struct_decl | enum_decl
                | model_decl | component_decl | test_decl) ;
function     = [ "async" ] [ "transaction" ] [ "pure" ] "fn" IDENT
               [ type_params ] "(" [ params ] ")" [ "->" type_expr ]
               [ "throws" type_expr { "," type_expr } ] { contract } block ;
params       = param { "," param } ;
param        = IDENT ":" type_expr ;
contract     = ("requires" | "ensures") expression ;
type_decl    = "type" IDENT [ type_params ] "=" [ "distinct" ]
               type_expr [ "where" expression ] terminator ;
type_expr    = [ "&" [ "mut" ] ] path [ "<" type_expr { "," type_expr } ">" ]
               | "[" type_expr ";" CONST_INT "]"
               | "(" [ type_expr { "," type_expr } ] ")" ;
struct_decl  = "struct" IDENT [ type_params ] "{" { field_decl } "}" ;
enum_decl    = "enum" IDENT [ type_params ] "{" { variant_decl } "}" ;
model_decl   = "model" IDENT "{" { field_decl } "}" ;
field_decl   = { annotation } IDENT ":" type_expr [ "=" expression ] terminator ;
variant_decl = IDENT [ "(" [ params ] ")" ] terminator ;
annotation   = "@" path [ "(" [ arguments ] ")" ] ;
block        = "{" { statement } "}" ;
statement    = binding | assignment | return_stmt | if_stmt
               | while_stmt | match_stmt | try_stmt | throw_stmt
               | "assert" expression terminator
               | transaction_stmt | parallel_stmt | expression terminator ;
binding      = ("let" | "var") IDENT [ ":" type_expr ] "=" expression terminator ;
return_stmt  = "return" [ expression ] terminator ;
assignment   = place ("=" | "+=" | "-=") expression terminator ;
if_stmt      = "if" expression block [ "else" (block | if_stmt) ] ;
while_stmt   = "while" expression { loop_contract } block ;
try_stmt     = "try" block { catch_clause } [ "finally" block ] ;
catch_clause = "catch" type_expr [ "as" IDENT ] block ;
throw_stmt   = "throw" expression terminator ;
transaction_stmt = "transaction" path [ "(" [ arguments ] ")" ] block ;
parallel_stmt = "parallel" block ;
match_stmt   = "match" expression "{" { pattern "=>" (expression | block) } "}" ;
expression   = parsed by precedence below ;
primary      = literal | path | "(" expression ")" | constructor
             | "sql" "<" type_expr ">" "{" sql_token_stream "}" ;
postfix      = primary { "(" [ arguments ] ")" | "." IDENT | "[" expression "]" } ;
arguments    = argument { "," argument } ;
argument     = [ IDENT ":" ] expression ;
unary        = [ "!" | "-" | "&" [ "mut" ] | "await" ] postfix ;
terminator   = NEWLINE | ";" | implicit end-before-close-brace ;
```

Operator precedence descending: postfix access, unary, multiplication/division/remainder, addition/subtraction, ordered comparison, equality, logical AND, logical OR. Logical AND/OR short circuit; comparison chains disallowed unless explicitly supported. Assignment is a statement, not an expression. All operands evaluated left-to-right unless explicitly short-circuiting. Numeric operators are checked or produce typed arithmetic failure. A compile-time constant overflow is a diagnostic.

## Examples (target, not all executable in bootstrap)

```xeo
import std.io
fn main() {
    let message = "Hello, Xeo!"
    io.println(message)
}
```

```xeo
fn add(a: Int, b: Int) -> Int {
    return a + b
}
type CustomerId = distinct UUID
type InvoiceId = distinct UUID
type Port = UInt16 where value > 0
```

```xeo
fn findCustomer(id: CustomerId) -> Customer throws NotFoundError, DatabaseError {
    return database.customers.find(id)
}
```

A model, component, or SQL token stream has its own grammar selected by the leading keyword. Do not accidentally parse arbitrary SQL text as a Xeo expression or allow runtime interpolation. Declarative component syntax requires lifecycle semantics before implementation. No grammar production admits an unsafe block, unchecked cast, dynamic any, or raw FFI.

**0.15 implementation update:** The earlier console-only profile remains available. [One-shot IPv4 loopback listener](loopback-listener.md) adds a separate restricted source entry with one exact approved manifest port, checked literal payload, trusted startup descriptor isolation and exact kernel filter. No general networking, HTTP or public service; prior console-only limitations describe historical milestones. TCP port approval alone does not bind or change firewall rules.

**0.16 implementation update:** A separate [bounded native HTTP root-response profile](http-loopback.md) adds exact std.web literal entry, strict 4096-byte request parser, bounded reads/sends and protocol-specific canonical policy fingerprint (network.inbound.protocol=http-one-shot-v1). Console and raw one-shot TCP remain unchanged; no general-purpose web server, TLS, public service or full browser compatibility claim. Earlier no-HTTP wording refers to the 0.15 raw TCP milestone.

**0.17 implementation update:** [One compile-time embedded HTML asset](embedded-html.md) adds explicit source-parent sibling snapshot with safe basename and bounded read, immutable response, separate content SHA256 and effective protocol discriminator http-asset-one-shot-v1. No runtime filesystem access or full frontend/asset directory integration; trusted stable build filesystem and content. Prior console/raw/literal HTTP behavior is preserved.

**0.18 implementation update:** [Bounded sequential HTML connections](sequential-html.md) adds distinct literal count1–16 profile, exact close(fd4) only and trusted state reset, count-specific canonical policy. One listener and one client at a time, every accepted connection counts, no concurrent/long-running public server. Previous one-shot profiles remain unchanged.

**0.19 implementation update:** [Fixed three-asset site](embedded-site.md) adds explicit HTML/CSS/JS sibling snapshots, exact three-route dispatch, deterministic executable-bound content manifest and bounded sequential lifecycle, no runtime filesystem. No full frontend compiler, browser interoperability, arbitrary routes, public server or TLS. Earlier narrower profiles remain unchanged.

**0.20 implementation update:** [Exhaustive finite typed-IR postconditions](finite-postconditions.md) introduces one explicit ensures on restricted pure functions with up to two finite Bool/Int8/UInt8 parameters. Actual total correctness under modeled checked IR, complete finite enumeration and counterexamples; no requires, SMT, proof certificate or machine-code proof. Prior no-proof milestones remain historical.

**0.21 implementation update:** [Total finite preconditions and native guard](finite-preconditions.md) adds optional requires checked for every finite input, nonempty admitted domain, conditional postcondition and actual mandatory native entry guard exit78. Prior no-requires model remains unchanged. No static caller proof, SMT, machine-code proof or database contract claim.

**0.22 implementation update:** [Offline PostgreSQL schema generation](postgresql-schema.md) implements strict scalar/nominal model, explicit constraints and deterministic reviewable DDL/schema/report. Actual PostgreSQL 17.12 tests validate stored-value constraints; no Xeo runtime query, typed binding, connectivity, transaction ownership, automatic migrations or tenant RLS yet.

**0.23 implementation update:** [Offline compiler-typed PostgreSQL reads](postgresql-queries.md) adds a closed static SELECT query declaration, exact logical column/parameter types, immutable emitted quoted SQL with bound slots and typed result/transaction requirement metadata. Actual external PostgreSQL/libpq test proves generated artifacts and separate value binding, not a shipped Xeo connector, runtime transaction, TLS or tenant/security guarantee.
