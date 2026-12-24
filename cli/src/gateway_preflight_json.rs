//! Bounded closed JSON reader for trusted ip/nft observation. No escaping,
//! floats, duplicate keys, unbounded nesting, or permissive coercion.
use std::collections::BTreeMap;
type R<T> = Result<T, &'static str>;
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Json {
    Obj(BTreeMap<String, Json>),
    Array(Vec<Json>),
    Str(String),
    Num(u64),
    #[cfg(feature = "gateway-lease-ci-fixture")]
    LeasePriority,
    Bool(bool),
    Null,
}
impl Json {
    pub(crate) fn obj(&self) -> R<&BTreeMap<String, Json>> {
        if let Self::Obj(x) = self {
            Ok(x)
        } else {
            Err("expected JSON object")
        }
    }
    pub(crate) fn array(&self) -> R<&[Json]> {
        if let Self::Array(x) = self {
            Ok(x)
        } else {
            Err("expected JSON array")
        }
    }
    pub(crate) fn str(&self) -> R<&str> {
        if let Self::Str(x) = self {
            Ok(x)
        } else {
            Err("expected JSON string")
        }
    }
    pub(crate) fn num(&self) -> R<u64> {
        if let Self::Num(x) = self {
            Ok(*x)
        } else {
            Err("expected JSON unsigned integer")
        }
    }
    pub(crate) fn optional(&self, k: &str) -> Option<&Json> {
        self.obj().ok()?.get(k)
    }
    pub(crate) fn get(&self, k: &str) -> R<&Json> {
        self.obj()?.get(k).ok_or("missing kernel JSON field")
    }
}
struct Reader<'a> {
    b: &'a [u8],
    i: usize,
    n: usize,
    max_nodes: usize,
    #[cfg(feature = "gateway-lease-ci-fixture")]
    lease_priority: bool,
}
impl Reader<'_> {
    fn ws(&mut self) {
        while self
            .b
            .get(self.i)
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        {
            self.i += 1
        }
    }
    fn eat(&mut self, b: u8) -> bool {
        self.ws();
        if self.b.get(self.i) == Some(&b) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn expect(&mut self, b: u8) -> R<()> {
        if self.eat(b) {
            Ok(())
        } else {
            Err("malformed JSON delimiter")
        }
    }
    fn string(&mut self) -> R<String> {
        self.expect(b'"')?;
        let start = self.i;
        while let Some(&b) = self.b.get(self.i) {
            if b == b'"' {
                let s = std::str::from_utf8(&self.b[start..self.i])
                    .map_err(|_| "invalid JSON UTF-8")?
                    .to_owned();
                self.i += 1;
                return Ok(s);
            }
            if !(32..=126).contains(&b) || b == b'\\' || self.i - start >= 512 {
                return Err("unsupported JSON string");
            }
            self.i += 1;
        }
        Err("unterminated JSON string")
    }
    fn word(&mut self, s: &[u8], v: Json) -> R<Json> {
        if self.b[self.i..].starts_with(s) {
            self.i += s.len();
            Ok(v)
        } else {
            Err("invalid JSON literal")
        }
    }
    fn value(&mut self, depth: usize) -> R<Json> {
        self.n += 1;
        if depth > 16 || self.n > self.max_nodes {
            return Err("JSON structure exceeds bound");
        }
        self.ws();
        match self.b.get(self.i) {
            Some(b'{') => {
                self.i += 1;
                let mut o = BTreeMap::new();
                if self.eat(b'}') {
                    return Ok(Json::Obj(o));
                }
                loop {
                    let k = self.string()?;
                    self.expect(b':')?;
                    let v = self.value(depth + 1)?;
                    if o.insert(k, v).is_some() {
                        return Err("duplicate JSON key");
                    }
                    if self.eat(b'}') {
                        break;
                    }
                    self.expect(b',')?;
                }
                Ok(Json::Obj(o))
            }
            Some(b'[') => {
                self.i += 1;
                let mut a = Vec::new();
                if self.eat(b']') {
                    return Ok(Json::Array(a));
                }
                loop {
                    if a.len() >= 256 {
                        return Err("JSON array exceeds bound");
                    }
                    a.push(self.value(depth + 1)?);
                    if self.eat(b']') {
                        break;
                    }
                    self.expect(b',')?;
                }
                Ok(Json::Array(a))
            }
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') => self.word(b"true", Json::Bool(true)),
            Some(b'f') => self.word(b"false", Json::Bool(false)),
            Some(b'n') => self.word(b"null", Json::Null),
            #[cfg(feature = "gateway-lease-ci-fixture")]
            Some(b'-') if self.lease_priority => self.word(b"-10", Json::LeasePriority),
            Some(b'0'..=b'9') => {
                let start = self.i;
                while self.b.get(self.i).is_some_and(u8::is_ascii_digit) {
                    self.i += 1
                }
                let s = std::str::from_utf8(&self.b[start..self.i])
                    .map_err(|_| "invalid JSON integer")?;
                if s.len() > 20 || s.len() > 1 && s.starts_with('0') {
                    return Err("noncanonical JSON integer");
                }
                Ok(Json::Num(s.parse().map_err(|_| "JSON integer too wide")?))
            }
            _ => Err("unsupported JSON value"),
        }
    }
}
pub(crate) const MAX_RULESET_BYTES: usize = 262144;
pub(crate) fn parse(bytes: &[u8]) -> R<Json> {
    parse_bounded(bytes, 65536, 4096)
}
pub(crate) fn parse_ruleset(bytes: &[u8]) -> R<Json> {
    parse_bounded(bytes, MAX_RULESET_BYTES, 32768)
}
#[cfg(feature = "gateway-lease-ci-fixture")]
pub(crate) fn parse_lease_ruleset(bytes: &[u8]) -> R<Json> {
    parse_inner(bytes, MAX_RULESET_BYTES, 32768, true)
}
fn parse_bounded(bytes: &[u8], max_bytes: usize, max_nodes: usize) -> R<Json> {
    parse_inner(bytes, max_bytes, max_nodes, false)
}
fn parse_inner(bytes: &[u8], max_bytes: usize, max_nodes: usize, _lease_priority: bool) -> R<Json> {
    if bytes.len() > max_bytes {
        return Err("JSON byte bound exceeded");
    }
    let mut r = Reader {
        b: bytes,
        i: 0,
        n: 0,
        max_nodes,
        #[cfg(feature = "gateway-lease-ci-fixture")]
        lease_priority: _lease_priority,
    };
    let v = r.value(0)?;
    r.ws();
    if r.i != bytes.len() {
        return Err("trailing JSON bytes");
    }
    Ok(v)
}
