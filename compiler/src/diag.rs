use crate::ast::Span;
#[derive(Debug, Clone)]
pub struct Diagnostic {
    pub code: &'static str,
    pub message: String,
    pub span: Span,
}
impl Diagnostic {
    pub fn new(code: &'static str, message: impl Into<String>, span: Span) -> Self {
        Self {
            code,
            message: message.into(),
            span,
        }
    }
    pub fn render(&self, path: &str, source: &str) -> String {
        // Lexer and parser produce valid UTF-8 byte offsets; be defensive when
        // rendering a synthetic diagnostic.
        let mut start = self.span.start.min(source.len());
        while !source.is_char_boundary(start) {
            start -= 1;
        }
        let line = source[..start].bytes().filter(|&b| b == b'\n').count() + 1;
        let ls = source[..start].rfind('\n').map(|n| n + 1).unwrap_or(0);
        let le = source[start..]
            .find('\n')
            .map(|n| start + n)
            .unwrap_or(source.len());
        let col = source[ls..start].chars().count() + 1;
        let mut end = self.span.end.min(le).max(start);
        while !source.is_char_boundary(end) {
            end -= 1;
        }
        let width = source[start..end].chars().count().max(1);
        format!(
            "error[{}]: {}\n  {}:{}:{}\n  {}\n  {}{}",
            self.code,
            self.message,
            path,
            line,
            col,
            &source[ls..le],
            " ".repeat(col - 1),
            "^".repeat(width)
        )
    }
}
pub type Result<T> = std::result::Result<T, Diagnostic>;
