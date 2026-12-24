use crate::{
    ast::Span,
    diag::{Diagnostic, Result},
};
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Ident(String),
    Number(String),
    Str(String),
    Import,
    Type,
    Distinct,
    Struct,
    Enum,
    Match,
    Fn,
    Let,
    Var,
    Mut,
    Return,
    Throws,
    Ensures,
    Requires,
    Throw,
    Try,
    Catch,
    As,
    Finally,
    If,
    Else,
    While,
    True,
    False,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Colon,
    Comma,
    Dot,
    At,
    Semi,
    Arrow,
    FatArrow,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Eq,
    EqEq,
    Not,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Amp,
    And,
    Or,
    PlusEq,
    MinusEq,
    StarEq,
    SlashEq,
    PercentEq,
    Eof,
}
#[derive(Debug, Clone)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}
pub fn lex(source: &str) -> Result<Vec<Token>> {
    use TokenKind::*;
    let mut out = Vec::new();
    let b = source.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let start = i;
        let ch = source[i..].chars().next().unwrap();
        if ch.is_whitespace() {
            i += ch.len_utf8();
            continue;
        }
        if b[i] == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1
            }
            continue;
        }
        let kind = if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            i += 1;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1
            }
            match &source[start..i] {
                "import" => Import,
                "type" => Type,
                "distinct" => Distinct,
                "struct" => Struct,
                "enum" => Enum,
                "match" => Match,
                "fn" => Fn,
                "let" => Let,
                "var" => Var,
                "mut" => Mut,
                "return" => Return,
                "throws" => Throws,
                "ensures" => Ensures,
                "requires" => Requires,
                "throw" => Throw,
                "try" => Try,
                "catch" => Catch,
                "as" => As,
                "finally" => Finally,
                "if" => If,
                "else" => Else,
                "while" => While,
                "true" => True,
                "false" => False,
                x => Ident(x.to_owned()),
            }
        } else if b[i].is_ascii_digit() {
            i += 1;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1
            }
            Number(source[start..i].to_owned())
        } else if b[i] == b'"' {
            i += 1;
            let mut s = String::new();
            loop {
                if i == b.len() {
                    return Err(Diagnostic::new(
                        "LEX-002",
                        "unterminated string literal",
                        start..i,
                    ));
                }
                let c = source[i..].chars().next().unwrap();
                i += c.len_utf8();
                match c {
                    '"' => break,
                    '\n' | '\r' => {
                        return Err(Diagnostic::new(
                            "LEX-002",
                            "newline inside string literal",
                            start..i,
                        ))
                    }
                    '\\' => {
                        if i >= b.len() {
                            return Err(Diagnostic::new(
                                "LEX-002",
                                "unterminated escape",
                                start..i,
                            ));
                        }
                        let e = source[i..].chars().next().unwrap();
                        i += e.len_utf8();
                        s.push(match e {
                            'n' => '\n',
                            'r' => '\r',
                            't' => '\t',
                            '\\' => '\\',
                            '"' => '"',
                            '0' => '\0',
                            _ => {
                                return Err(Diagnostic::new(
                                    "LEX-003",
                                    "unsupported string escape",
                                    i - e.len_utf8() - 1..i,
                                ))
                            }
                        });
                    }
                    c => s.push(c),
                }
            }
            Str(s)
        } else {
            i += ch.len_utf8();
            let next = b.get(i).copied();
            let two = match (ch, next) {
                ('-', Some(b'>')) => Some(Arrow),
                ('=', Some(b'>')) => Some(FatArrow),
                ('=', Some(b'=')) => Some(EqEq),
                ('!', Some(b'=')) => Some(Ne),
                ('<', Some(b'=')) => Some(Le),
                ('>', Some(b'=')) => Some(Ge),
                ('&', Some(b'&')) => Some(And),
                ('|', Some(b'|')) => Some(Or),
                ('+', Some(b'=')) => Some(PlusEq),
                ('-', Some(b'=')) => Some(MinusEq),
                ('*', Some(b'=')) => Some(StarEq),
                ('/', Some(b'=')) => Some(SlashEq),
                ('%', Some(b'=')) => Some(PercentEq),
                _ => None,
            };
            if let Some(k) = two {
                i += 1;
                k
            } else {
                match ch {
                    '(' => LParen,
                    ')' => RParen,
                    '{' => LBrace,
                    '}' => RBrace,
                    '[' => LBracket,
                    ']' => RBracket,
                    ':' => Colon,
                    ',' => Comma,
                    '.' => Dot,
                    '@' => At,
                    ';' => Semi,
                    '+' => Plus,
                    '-' => Minus,
                    '*' => Star,
                    '/' => Slash,
                    '%' => Percent,
                    '=' => Eq,
                    '!' => Not,
                    '&' => Amp,
                    '<' => Lt,
                    '>' => Gt,
                    _ => {
                        return Err(Diagnostic::new(
                            "LEX-001",
                            format!("unsupported character {ch:?}"),
                            start..i,
                        ))
                    }
                }
            }
        };
        out.push(Token {
            kind,
            span: start..i,
        });
    }
    out.push(Token {
        kind: Eof,
        span: source.len()..source.len(),
    });
    Ok(out)
}
