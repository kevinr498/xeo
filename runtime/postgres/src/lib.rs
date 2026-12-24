//! Experimental trusted-host PostgreSQL foundation. Not an Xeo application
//! capability. The optional libpq feature is the sole database execution path.
use std::{
    fmt,
    path::{Path, PathBuf},
};
use xeo_compiler::db::{LogicalType, Scalar};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Configuration,
    Secret,
    UnknownQuery,
    ParameterType,
    ParameterCount,
    ParameterValue,
    Connect,
    Begin,
    Query,
    Decode,
    ResultLimit,
    RollbackFailed,
    CommitUnknown,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PostgreSQL operation failed: {:?}", self)
    }
}
impl std::error::Error for Error {}
type Result<T> = std::result::Result<T, Error>;

/// Trusted host authorization, not a source-level Xeo capability. Endpoint
/// is always 127.0.0.1, verified certificate name localhost.
#[cfg_attr(not(feature = "libpq"), allow(dead_code))]
pub struct ApprovedLoopback {
    port: u16,
    database: String,
    role: String,
    ca: PathBuf,
}
impl ApprovedLoopback {
    pub fn new(port: u16, database: &str, role: &str, ca: &Path) -> Result<Self> {
        fn name(s: &str) -> bool {
            !s.is_empty()
                && s.len() <= 63
                && s.as_bytes()[0].is_ascii_lowercase()
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        }
        if port == 0
            || !name(database)
            || !name(role)
            || role == "postgres"
            || ca.to_str().is_none()
        {
            return Err(Error::Configuration);
        }
        let canonical = ca.canonicalize().map_err(|_| Error::Configuration)?;
        let md = std::fs::symlink_metadata(&canonical).map_err(|_| Error::Configuration)?;
        if canonical != ca || !md.is_file() || md.len() == 0 || md.len() > 256 * 1024 {
            return Err(Error::Configuration);
        }
        Ok(Self {
            port,
            database: database.into(),
            role: role.into(),
            ca: canonical,
        })
    }
}
/// Explicit trusted-host approval of two already checked immutable INSERT
/// plans. Read approvals cannot be converted; no later schema/name substitution.
///
/// ```compile_fail
/// use xeo_postgres::{ApprovedLoopback,ApprovedWritePair};
/// fn escalate(read:ApprovedLoopback)->ApprovedWritePair { read.into() }
/// ```
#[cfg_attr(not(feature = "libpq"), allow(dead_code))]
pub struct ApprovedWritePair {
    endpoint: ApprovedLoopback,
    first: xeo_compiler::db::Insert,
    second: xeo_compiler::db::Insert,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteStage {
    Begin,
    First,
    Second,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteReason {
    Unique,
    ForeignKey,
    Check,
    NotNull,
    PermissionDenied,
    AffectedRows,
    Other,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteError {
    Approval,
    Preflight {
        stage: WriteStage,
        error: Error,
    },
    Connect(Error),
    Begin,
    Statement {
        stage: WriteStage,
        reason: WriteReason,
    },
    RollbackFailed {
        stage: WriteStage,
    },
    CommitUnknown,
}
impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PostgreSQL atomic write failed: {:?}", self)
    }
}
impl std::error::Error for WriteError {}
/// Sticky outcome of attempting to resolve an owned failed transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackCertainty {
    Confirmed,
    Unconfirmed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionFailure {
    Binding {
        stage: WriteStage,
        error: Error,
    },
    Statement {
        stage: WriteStage,
        reason: WriteReason,
    },
    ExtraOperation,
    InvalidState,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionError {
    Connect(Error),
    Begin {
        cleanup_confirmed: bool,
    },
    Operation {
        failure: TransactionFailure,
        rollback: RollbackCertainty,
    },
    RollbackOnly {
        failure: TransactionFailure,
        rollback: RollbackCertainty,
    },
    Incomplete {
        completed: usize,
        rollback: RollbackCertainty,
    },
    ExplicitRollbackFailed,
    CommitUnknown,
}
impl fmt::Display for TransactionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PostgreSQL owned transaction failed: {:?}", self)
    }
}
impl std::error::Error for TransactionError {}
/// A real explicit rollback acknowledgement, not a statement failure guess.
pub struct RollbackReceipt {
    _confirmed: (),
}
impl RollbackReceipt {
    pub fn confirmed(&self) -> bool {
        true
    }
}
pub struct WriteReceipt {
    affected_rows: [u64; 2],
}
impl WriteReceipt {
    pub fn affected_rows(&self) -> [u64; 2] {
        self.affected_rows
    }
}
impl ApprovedWritePair {
    pub fn new(
        port: u16,
        database: &str,
        role: &str,
        ca: &Path,
        schema: &xeo_compiler::db::Schema,
        first: &str,
        second: &str,
    ) -> std::result::Result<Self, WriteError> {
        if first == second {
            return Err(WriteError::Approval);
        }
        let first = schema
            .inserts()
            .iter()
            .find(|p| p.name() == first)
            .ok_or(WriteError::Approval)?
            .clone();
        let second = schema
            .inserts()
            .iter()
            .find(|p| p.name() == second)
            .ok_or(WriteError::Approval)?
            .clone();
        let endpoint =
            ApprovedLoopback::new(port, database, role, ca).map_err(|_| WriteError::Approval)?;
        Ok(Self {
            endpoint,
            first,
            second,
        })
    }
}
/// Separate trusted-host approval of one sealed lookup and one INSERT.
#[cfg_attr(not(feature = "libpq"), allow(dead_code))]
pub struct ApprovedReadInsert {
    endpoint: ApprovedLoopback,
    lookup: xeo_compiler::db::Lookup,
    insert: xeo_compiler::db::Insert,
}
impl ApprovedReadInsert {
    pub fn new(
        port: u16,
        database: &str,
        role: &str,
        ca: &Path,
        schema: &xeo_compiler::db::Schema,
        lookup: &str,
        insert: &str,
    ) -> Result<Self> {
        let lookup = schema
            .lookups()
            .iter()
            .find(|p| p.name() == lookup)
            .ok_or(Error::UnknownQuery)?
            .clone();
        let insert = schema
            .inserts()
            .iter()
            .find(|p| p.name() == insert)
            .ok_or(Error::UnknownQuery)?
            .clone();
        Ok(Self {
            endpoint: ApprovedLoopback::new(port, database, role, ca)?,
            lookup,
            insert,
        })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MixedFailure {
    LookupBinding(Error),
    LookupResult(Error),
    RequiredRowMissing,
    InsertBinding(Error),
    InsertStatement(WriteReason),
    SerializationFailure,
    OutOfOrder,
    InvalidState,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MixedError {
    Connect(Error),
    Begin {
        cleanup_confirmed: bool,
    },
    Operation {
        failure: MixedFailure,
        rollback: RollbackCertainty,
    },
    RollbackOnly {
        failure: MixedFailure,
        rollback: RollbackCertainty,
    },
    Incomplete {
        completed: usize,
        rollback: RollbackCertainty,
    },
    ExplicitRollbackFailed,
    CommitUnknown,
}
impl fmt::Display for MixedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PostgreSQL mixed transaction failed: {:?}", self)
    }
}
impl std::error::Error for MixedError {}
pub struct MixedReceipt {
    _confirmed: (),
}
impl MixedReceipt {
    pub fn affected_rows(&self) -> u64 {
        1
    }
}
/// No Debug/Display or plaintext getter. Host must supply an approved secret.
pub struct Password(Vec<u8>);
impl Password {
    pub fn new(value: &[u8]) -> Result<Self> {
        if value.is_empty() || value.len() > 4096 || value.contains(&0) {
            return Err(Error::Secret);
        }
        let mut bytes = Vec::with_capacity(value.len() + 1);
        bytes.extend_from_slice(value);
        bytes.push(0);
        Ok(Self(bytes))
    }
}
impl Drop for Password {
    fn drop(&mut self) {
        // Best effort only; caller, libpq and OS may hold other copies.
        for byte in &mut self.0 {
            unsafe {
                std::ptr::write_volatile(byte, 0);
            }
        }
    }
}
#[derive(Clone, PartialEq, Eq)]
pub enum Value {
    Bool(bool),
    Text(String),
    Uuid([u8; 16]),
    I8(i8),
    I16(i16),
    I32(i32),
    I64(i64),
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
}
impl Value {
    fn fits(&self, ty: &LogicalType) -> bool {
        use Value::*;
        match (&ty.scalar, self) {
            (Scalar::Bool, Bool(_)) | (Scalar::Uuid, Uuid(_)) => true,
            (Scalar::String, Text(t)) => t.len() <= 65536 && !t.as_bytes().contains(&0),
            (Scalar::Integer(i), v) => matches!(
                (i.signed, i.bits, v),
                (true, 8, I8(_))
                    | (true, 16, I16(_))
                    | (true, 32, I32(_))
                    | (true, 64, I64(_))
                    | (false, 8, U8(_))
                    | (false, 16, U16(_))
                    | (false, 32, U32(_))
                    | (false, 64, U64(_))
            ),
            _ => false,
        }
    }
    #[cfg(feature = "libpq")]
    fn encoded(&self) -> String {
        match self {
            Self::Bool(v) => {
                if *v {
                    "true".into()
                } else {
                    "false".into()
                }
            }
            Self::Text(v) => v.clone(),
            Self::Uuid(v) => format_uuid(v),
            Self::I8(v) => v.to_string(),
            Self::I16(v) => v.to_string(),
            Self::I32(v) => v.to_string(),
            Self::I64(v) => v.to_string(),
            Self::U8(v) => v.to_string(),
            Self::U16(v) => v.to_string(),
            Self::U32(v) => v.to_string(),
            Self::U64(v) => v.to_string(),
        }
    }
}
/// A checked value labeled with its exact schema logical type. Host Rust is
/// trusted to assign the correct nominal identities; runtime rechecks each bind.
pub struct TypedValue {
    ty: LogicalType,
    value: Value,
}
impl TypedValue {
    pub fn new(ty: &LogicalType, value: Value) -> Result<Self> {
        if !value.fits(ty) {
            return Err(Error::ParameterValue);
        }
        Ok(Self {
            ty: ty.clone(),
            value,
        })
    }
    pub fn logical_type(&self) -> &LogicalType {
        &self.ty
    }
    pub fn value(&self) -> &Value {
        &self.value
    }
}
pub struct Cell {
    ty: LogicalType,
    value: Option<Value>,
}
impl Cell {
    pub fn logical_type(&self) -> &LogicalType {
        &self.ty
    }
    pub fn value(&self) -> Option<&Value> {
        self.value.as_ref()
    }
}
pub type Row = Vec<Cell>;

#[cfg(feature = "libpq")]
fn format_uuid(v: &[u8; 16]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(36);
    for (i, b) in v.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        write!(s, "{b:02x}").unwrap();
    }
    s
}
#[cfg(feature = "libpq")]
fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 36 || [8, 13, 18, 23].iter().any(|&i| b[i] != b'-') {
        return None;
    }
    let mut out = [0; 16];
    let mut pos = 0;
    for (i, o) in out.iter_mut().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            pos += 1;
        }
        let h = |x: u8| match x {
            b'0'..=b'9' => Some(x - b'0'),
            b'a'..=b'f' => Some(x - b'a' + 10),
            _ => None,
        };
        *o = h(b[pos])? * 16 + h(b[pos + 1])?;
        pos += 2;
    }
    Some(out)
}
#[cfg(feature = "libpq")]
fn decode(ty: &LogicalType, s: &str) -> Result<Value> {
    let invalid = || Error::Decode;
    let v = match &ty.scalar {
        Scalar::Bool => match s {
            "t" => Value::Bool(true),
            "f" => Value::Bool(false),
            _ => return Err(invalid()),
        },
        Scalar::String => Value::Text(s.to_owned()),
        Scalar::Uuid => Value::Uuid(parse_uuid(s).ok_or_else(invalid)?),
        Scalar::Integer(i) => {
            let numeric = if !i.signed && i.bits == 64 {
                if let Some((whole, fraction)) = s.split_once('.') {
                    if fraction.is_empty() || !fraction.bytes().all(|x| x == b'0') {
                        return Err(invalid());
                    }
                    whole
                } else {
                    s
                }
            } else {
                s
            };
            let n = numeric.parse::<i128>().map_err(|_| invalid())?;
            if n.to_string() != numeric || !i.contains(n) {
                return Err(invalid());
            }
            match (i.signed, i.bits) {
                (true, 8) => Value::I8(n as i8),
                (true, 16) => Value::I16(n as i16),
                (true, 32) => Value::I32(n as i32),
                (true, 64) => Value::I64(n as i64),
                (false, 8) => Value::U8(n as u8),
                (false, 16) => Value::U16(n as u16),
                (false, 32) => Value::U32(n as u32),
                (false, 64) => Value::U64(n as u64),
                _ => return Err(invalid()),
            }
        }
    };
    if !v.fits(ty) {
        return Err(invalid());
    }
    Ok(v)
}

#[cfg(feature = "libpq")]
mod native;
#[cfg(feature = "libpq")]
pub use native::{
    begin_read_insert, begin_write, read, write_pair, ReadInsertTransaction, WriteTransaction,
};

#[cfg(test)]
mod tests {
    use super::*;
    use xeo_compiler::db::parse_schema;
    fn schema() -> xeo_compiler::db::Schema {
        parse_schema("import std.db type Id=distinct UUID @table(\"t\") model T{@primary id:Id v:UInt8 n:UInt64 text:String flag:Bool}").unwrap()
    }
    #[test]
    fn exact_typed_values_and_secret_validation() {
        let schema = schema();
        let f = &schema.models()[0].fields;
        assert!(TypedValue::new(&f[0].ty, Value::Uuid([0; 16])).is_ok());
        assert!(TypedValue::new(&f[1].ty, Value::U8(255)).is_ok());
        assert!(TypedValue::new(&f[1].ty, Value::U16(255)).is_err());
        assert!(TypedValue::new(&f[1].ty, Value::I8(1)).is_err());
        assert!(TypedValue::new(&f[2].ty, Value::U64(u64::MAX)).is_ok());
        assert!(TypedValue::new(&f[3].ty, Value::Text("x';--".into())).is_ok());
        assert!(TypedValue::new(&f[3].ty, Value::Text("x\0y".into())).is_err());
        assert!(TypedValue::new(&f[3].ty, Value::Text("x".repeat(65537))).is_err());
        assert!(Password::new(b"").is_err());
        assert!(Password::new(b"abc\0").is_err());
        assert!(Password::new(&vec![b'x'; 4097]).is_err());
        assert!(Password::new(b"test").is_ok());
    }
    #[cfg(feature = "libpq")]
    #[test]
    fn exact_scalar_decoder() {
        let schema = schema();
        let f = &schema.models()[0].fields;
        assert!(matches!(decode(&f[1].ty, "255"), Ok(Value::U8(255))));
        for s in ["256", "-1", "01", "+1", "1.0"] {
            assert!(decode(&f[1].ty, s).is_err());
        }
        assert!(matches!(
            decode(&f[2].ty, "18446744073709551615.000"),
            Ok(Value::U64(u64::MAX))
        ));
        assert!(matches!(decode(&f[2].ty, "1.000"), Ok(Value::U64(1))));
        for s in [
            "18446744073709551616",
            "1.1",
            "NaN",
            "Infinity",
            "-Infinity",
            "-1",
            "1e2",
            "1.",
        ] {
            assert!(decode(&f[2].ty, s).is_err());
        }
        assert!(matches!(decode(&f[4].ty, "t"), Ok(Value::Bool(true))));
        assert!(decode(&f[4].ty, "true").is_err());
        let uuid = [0xab; 16];
        assert_eq!(parse_uuid(&format_uuid(&uuid)), Some(uuid));
        assert!(decode(&f[0].ty, "not uuid").is_err());
        assert!(decode(&f[3].ty, "x\0y").is_err());
    }
}
