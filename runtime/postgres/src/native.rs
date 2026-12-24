//! Private audited libpq interface, no exported SQL/connection handle.
use super::*;
use std::os::unix::ffi::OsStrExt;
use std::{
    ffi::{c_char, c_int, c_uint, c_void, CStr, CString},
    ptr::{self, NonNull},
    time::{Duration, Instant},
};
use xeo_compiler::db::{Insert, Query, Schema};

#[repr(C)]
struct PgConn {
    _opaque: [u8; 0],
}
#[repr(C)]
struct PgResult {
    _opaque: [u8; 0],
}
#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}
type Notice = Option<unsafe extern "C" fn(*mut c_void, *const c_char)>;
#[link(name = "libpq.so.5", kind = "dylib", modifiers = "+verbatim")]
extern "C" {
    fn PQlibVersion() -> c_int;
    fn PQisthreadsafe() -> c_int;
    fn PQbackendPID(c: *const PgConn) -> c_int;
    fn PQconnectStartParams(
        keys: *const *const c_char,
        vals: *const *const c_char,
        expand: c_int,
    ) -> *mut PgConn;
    fn PQconnectPoll(c: *mut PgConn) -> c_int;
    fn PQsocket(c: *const PgConn) -> c_int;
    fn PQstatus(c: *const PgConn) -> c_int;
    fn PQfinish(c: *mut PgConn);
    fn PQsetNoticeProcessor(c: *mut PgConn, processor: Notice, arg: *mut c_void) -> Notice;
    fn PQsslInUse(c: *mut PgConn) -> c_int;
    fn PQsslAttribute(c: *mut PgConn, name: *const c_char) -> *const c_char;
    fn PQconnectionUsedPassword(c: *const PgConn) -> c_int;
    fn PQdb(c: *const PgConn) -> *const c_char;
    fn PQuser(c: *const PgConn) -> *const c_char;
    fn PQhostaddr(c: *const PgConn) -> *const c_char;
    fn PQport(c: *const PgConn) -> *const c_char;
    fn PQparameterStatus(c: *const PgConn, name: *const c_char) -> *const c_char;
    fn PQtransactionStatus(c: *const PgConn) -> c_int;
    fn PQexec(c: *mut PgConn, sql: *const c_char) -> *mut PgResult;
    fn PQexecParams(
        c: *mut PgConn,
        sql: *const c_char,
        count: c_int,
        types: *const c_uint,
        vals: *const *const c_char,
        lens: *const c_int,
        formats: *const c_int,
        result_format: c_int,
    ) -> *mut PgResult;
    fn PQresultStatus(r: *const PgResult) -> c_int;
    fn PQcmdStatus(r: *mut PgResult) -> *const c_char;
    fn PQcmdTuples(r: *mut PgResult) -> *const c_char;
    fn PQresultErrorField(r: *const PgResult, code: c_int) -> *const c_char;
    fn PQntuples(r: *const PgResult) -> c_int;
    fn PQnfields(r: *const PgResult) -> c_int;
    fn PQfname(r: *const PgResult, col: c_int) -> *const c_char;
    fn PQftype(r: *const PgResult, col: c_int) -> c_uint;
    fn PQfformat(r: *const PgResult, col: c_int) -> c_int;
    fn PQgetisnull(r: *const PgResult, row: c_int, col: c_int) -> c_int;
    fn PQgetlength(r: *const PgResult, row: c_int, col: c_int) -> c_int;
    fn PQgetvalue(r: *const PgResult, row: c_int, col: c_int) -> *mut c_char;
    fn PQclear(r: *mut PgResult);
}
extern "C" {
    fn poll(fds: *mut PollFd, nfds: usize, timeout: c_int) -> c_int;
}
const PGRES_COMMAND_OK: c_int = 1;
const PGRES_TUPLES_OK: c_int = 2;
const PQTRANS_IDLE: c_int = 0;
const PQTRANS_INTRANS: c_int = 2;
const PQTRANS_INERROR: c_int = 3;
const MAX_ROWS: usize = 256;
const MAX_CELL: usize = 65536;
const MAX_BYTES: usize = 1024 * 1024;
struct Connection(NonNull<PgConn>);
// SAFETY: every constructor verifies libpq >=17 and PQisthreadsafe()=1.
// The private PGconn is uniquely owned, non-Clone and never accessed by two
// threads concurrently. Moving exclusive ownership between threads is
// supported by libpq; no Sync implementation and no exposed C pointer.
// As before, host PG* environment/configuration must remain stable.
unsafe impl Send for Connection {}

impl Drop for Connection {
    fn drop(&mut self) {
        unsafe { PQfinish(self.0.as_ptr()) }
    }
}
struct Reply(NonNull<PgResult>);
impl Drop for Reply {
    fn drop(&mut self) {
        unsafe { PQclear(self.0.as_ptr()) }
    }
}
unsafe extern "C" fn ignore_notice(_: *mut c_void, _: *const c_char) {}
fn equal(p: *const c_char, value: &[u8]) -> bool {
    !p.is_null() && unsafe { CStr::from_ptr(p).to_bytes() == value }
}
fn cstr(s: &str) -> Result<CString> {
    CString::new(s).map_err(|_| Error::Configuration)
}
impl Connection {
    fn ptr(&self) -> *mut PgConn {
        self.0.as_ptr()
    }
    fn status(&self) -> c_int {
        unsafe { PQtransactionStatus(self.ptr()) }
    }
    fn connect(approved: &ApprovedLoopback, password: &Password) -> Result<Self> {
        Self::connect_mode(approved, password, "xeo-experimental-read")
    }
    fn connect_mode(
        approved: &ApprovedLoopback,
        password: &Password,
        app_name: &str,
    ) -> Result<Self> {
        Self::connect_mode_until(
            approved,
            password,
            app_name,
            Instant::now() + Duration::from_secs(3),
        )
    }
    fn connect_mode_until(
        approved: &ApprovedLoopback,
        password: &Password,
        app_name: &str,
        deadline: Instant,
    ) -> Result<Self> {
        let deadline = deadline.min(Instant::now() + Duration::from_secs(3));
        if Instant::now() >= deadline {
            return Err(Error::Connect);
        }
        // Fixed settings, no ambient PG* variables or service file selection.
        // Host process configuration must remain stable throughout this call.
        if unsafe { PQlibVersion() } < 170000
            || unsafe { PQisthreadsafe() } != 1
            || std::env::vars_os().any(|(k, _)| k.as_bytes().starts_with(b"PG"))
        {
            return Err(Error::Configuration);
        }
        let port = approved.port.to_string();
        let ca = approved.ca.to_str().ok_or(Error::Configuration)?;
        let options=[
            ("host","localhost"),("hostaddr","127.0.0.1"),("port",port.as_str()),
            ("dbname",approved.database.as_str()),("user",approved.role.as_str()),
            ("sslmode","verify-full"),("sslrootcert",ca),("ssl_min_protocol_version","TLSv1.2"),
            ("sslcertmode","disable"),("gssencmode","disable"),("channel_binding","require"),("require_auth","scram-sha-256"),
            ("passfile","/dev/null"),("client_encoding","UTF8"),("target_session_attrs","any"),
            ("application_name",app_name),
            ("options","-c search_path=pg_catalog,pg_temp -c statement_timeout=5000 -c lock_timeout=2000 -c idle_in_transaction_session_timeout=10000"),
            ("connect_timeout","3"),("replication","false"),
        ];
        let mut keys = options
            .iter()
            .map(|(k, _)| cstr(k))
            .collect::<Result<Vec<_>>>()?;
        let vals = options
            .iter()
            .map(|(_, v)| cstr(v))
            .collect::<Result<Vec<_>>>()?;
        keys.push(cstr("password")?);
        let mut kp = keys.iter().map(|v| v.as_ptr()).collect::<Vec<_>>();
        let mut vp = vals.iter().map(|v| v.as_ptr()).collect::<Vec<_>>();
        vp.push(password.0.as_ptr().cast());
        kp.push(ptr::null());
        vp.push(ptr::null());
        let c = Self(
            NonNull::new(unsafe { PQconnectStartParams(kp.as_ptr(), vp.as_ptr(), 0) })
                .ok_or(Error::Connect)?,
        );
        unsafe {
            PQsetNoticeProcessor(c.ptr(), Some(ignore_notice), ptr::null_mut());
        }
        loop {
            if Instant::now() >= deadline {
                return Err(Error::Connect);
            }
            let event = match unsafe { PQconnectPoll(c.ptr()) } {
                3 => break,
                1 => 1,
                2 => 4,
                _ => return Err(Error::Connect),
            };
            let fd = unsafe { PQsocket(c.ptr()) };
            if fd < 0 {
                return Err(Error::Connect);
            }
            let ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(3000) as c_int;
            let mut p = PollFd {
                fd,
                events: event,
                revents: 0,
            };
            if ms == 0 || unsafe { poll(&mut p, 1, ms) } != 1 {
                return Err(Error::Connect);
            }
        }
        c.secure_idle_identity(approved)?;
        Ok(c)
    }
    fn secure_idle_identity(&self, approved: &ApprovedLoopback) -> Result<()> {
        let p = self.ptr();
        let port = approved.port.to_string();
        let ssl = unsafe { PQsslAttribute(p, b"protocol\0".as_ptr().cast()) };
        if unsafe { PQstatus(p) } != 0
            || unsafe { PQsslInUse(p) } != 1
            || !(equal(ssl, b"TLSv1.2") || equal(ssl, b"TLSv1.3"))
            || unsafe { PQconnectionUsedPassword(p) } != 1
            || !equal(unsafe { PQhostaddr(p) }, b"127.0.0.1")
            || !equal(unsafe { PQport(p) }, port.as_bytes())
            || !equal(unsafe { PQdb(p) }, approved.database.as_bytes())
            || !equal(unsafe { PQuser(p) }, approved.role.as_bytes())
            || !equal(
                unsafe { PQparameterStatus(p, b"client_encoding\0".as_ptr().cast()) },
                b"UTF8",
            )
            || !equal(
                unsafe { PQparameterStatus(p, b"server_encoding\0".as_ptr().cast()) },
                b"UTF8",
            )
            || self.status() != PQTRANS_IDLE
        {
            return Err(Error::Connect);
        }

        Ok(())
    }
    fn command(&self, sql: &'static [u8], tag: &'static [u8]) -> Result<()> {
        let r = Reply(
            NonNull::new(unsafe { PQexec(self.ptr(), sql.as_ptr().cast()) }).ok_or(Error::Query)?,
        );
        if unsafe { PQresultStatus(r.0.as_ptr()) } != PGRES_COMMAND_OK
            || !equal(unsafe { PQcmdStatus(r.0.as_ptr()) }, tag)
        {
            return Err(Error::Query);
        }
        Ok(())
    }
    fn rollback(&self, must_exist: bool) -> Result<()> {
        if self.status() == PQTRANS_IDLE {
            return if must_exist {
                Err(Error::RollbackFailed)
            } else {
                Ok(())
            };
        }
        if !matches!(self.status(), PQTRANS_INTRANS | PQTRANS_INERROR)
            || self.command(b"ROLLBACK\0", b"ROLLBACK").is_err()
            || self.status() != PQTRANS_IDLE
        {
            return Err(Error::RollbackFailed);
        }
        Ok(())
    }
    fn read_only(&self) -> Result<()> {
        self.transaction_mode(b"on")
    }
    fn transaction_mode(&self, expected: &[u8]) -> Result<()> {
        self.check_setting(b"SHOW transaction_read_only\0", expected)
    }
    fn check_setting(&self, sql: &[u8], expected: &[u8]) -> Result<()> {
        self.check_setting_at(sql, expected, PQTRANS_INTRANS)
    }
    fn check_setting_at(&self, sql: &[u8], expected: &[u8], status: c_int) -> Result<()> {
        // Fixed private query inside the transaction, not arbitrary application SQL.
        let r = Reply(
            NonNull::new(unsafe { PQexec(self.ptr(), sql.as_ptr().cast()) }).ok_or(Error::Begin)?,
        );
        let p = r.0.as_ptr();
        if unsafe { PQresultStatus(p) } != PGRES_TUPLES_OK
            || unsafe { PQntuples(p) } != 1
            || unsafe { PQnfields(p) } != 1
            || unsafe { PQgetisnull(p, 0, 0) } != 0
            || unsafe { PQgetlength(p, 0, 0) } != expected.len() as c_int
            || !equal(unsafe { PQgetvalue(p, 0, 0) }, expected)
            || self.status() != status
        {
            return Err(Error::Begin);
        }
        Ok(())
    }
    fn restricted_role(&self, approved: &ApprovedLoopback) -> Result<()> {
        self.restricted_role_at(approved, PQTRANS_INTRANS)
    }
    fn restricted_role_at(&self, approved: &ApprovedLoopback, status: c_int) -> Result<()> {
        let r=Reply(NonNull::new(unsafe{PQexec(self.ptr(),b"SELECT rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, rolreplication, current_user::text, session_user::text, current_database() FROM pg_catalog.pg_roles WHERE rolname = current_user\0".as_ptr().cast())}).ok_or(Error::Begin)?);
        let p = r.0.as_ptr();
        if unsafe { PQresultStatus(p) } != PGRES_TUPLES_OK
            || unsafe { PQntuples(p) } != 1
            || unsafe { PQnfields(p) } != 8
        {
            return Err(Error::Begin);
        }
        for col in 0..5 {
            if unsafe { PQftype(p, col) } != 16
                || unsafe { PQgetisnull(p, 0, col) } != 0
                || !equal(unsafe { PQgetvalue(p, 0, col) }, b"f")
            {
                return Err(Error::Begin);
            }
        }
        for (col, want) in [
            (5, approved.role.as_bytes()),
            (6, approved.role.as_bytes()),
            (7, approved.database.as_bytes()),
        ] {
            if unsafe { PQgetisnull(p, 0, col) } != 0
                || !equal(unsafe { PQgetvalue(p, 0, col) }, want)
            {
                return Err(Error::Begin);
            }
        }
        if self.status() != status {
            return Err(Error::Begin);
        }
        Ok(())
    }
    // Ordinary application roles have no DDL/ownership authority. This is
    // not a complete grant inventory or proof of hostile-admin resistance;
    // exact declared statements still come from sealed compiler plans.
    fn application_role(
        &self,
        approved: &ApprovedLoopback,
        outbox: bool,
        delivery: bool,
    ) -> Result<()> {
        self.restricted_role(approved)?;
        application_role::verify(self, approved, outbox, delivery)
    }
    fn insert(&self, bound: &BoundInsert) -> std::result::Result<(), WriteReason> {
        self.insert_mixed(bound).map_err(|e| match e {
            MixedFailure::InsertStatement(r) => r,
            _ => WriteReason::Other,
        })
    }
    fn insert_mixed(&self, bound: &BoundInsert) -> std::result::Result<(), MixedFailure> {
        if self.status() != PQTRANS_INTRANS {
            return Err(MixedFailure::InsertStatement(WriteReason::Other));
        }
        let vals = bound.values.iter().map(|v| v.as_ptr()).collect::<Vec<_>>();
        let r = Reply(
            NonNull::new(unsafe {
                PQexecParams(
                    self.ptr(),
                    bound.sql.as_ptr(),
                    bound.oids.len() as c_int,
                    bound.oids.as_ptr(),
                    vals.as_ptr(),
                    ptr::null(),
                    ptr::null(),
                    0,
                )
            })
            .ok_or(MixedFailure::InsertStatement(WriteReason::Other))?,
        );
        let p = r.0.as_ptr();
        if unsafe { PQresultStatus(p) } != PGRES_COMMAND_OK {
            // Never expose server error messages, details or data values.
            let sqlstate = unsafe { PQresultErrorField(p, b'C' as c_int) };
            return Err(if equal(sqlstate, b"40001") {
                MixedFailure::SerializationFailure
            } else {
                MixedFailure::InsertStatement(classify_sqlstate(sqlstate))
            });
        }
        if !equal(unsafe { PQcmdStatus(p) }, b"INSERT 0 1")
            || !equal(unsafe { PQcmdTuples(p) }, b"1")
        {
            return Err(MixedFailure::InsertStatement(WriteReason::AffectedRows));
        }
        if self.status() != PQTRANS_INTRANS {
            return Err(MixedFailure::InsertStatement(WriteReason::Other));
        }
        Ok(())
    }
    fn update_mixed(
        &self,
        bound: &BoundInsert,
        versioned: bool,
    ) -> std::result::Result<(), MixedFailure> {
        if self.status() != PQTRANS_INTRANS {
            return Err(MixedFailure::UpdateStatement(WriteReason::Other));
        }
        let vals = bound.values.iter().map(|v| v.as_ptr()).collect::<Vec<_>>();
        let r = Reply(
            NonNull::new(unsafe {
                PQexecParams(
                    self.ptr(),
                    bound.sql.as_ptr(),
                    bound.oids.len() as c_int,
                    bound.oids.as_ptr(),
                    vals.as_ptr(),
                    ptr::null(),
                    ptr::null(),
                    0,
                )
            })
            .ok_or(MixedFailure::UpdateStatement(WriteReason::Other))?,
        );
        let p = r.0.as_ptr();
        if unsafe { PQresultStatus(p) } != PGRES_COMMAND_OK {
            // Never expose server error messages, details or data values.
            let sqlstate = unsafe { PQresultErrorField(p, b'C' as c_int) };
            return Err(if equal(sqlstate, b"40001") {
                MixedFailure::SerializationFailure
            } else {
                MixedFailure::UpdateStatement(classify_sqlstate(sqlstate))
            });
        }
        if versioned
            && equal(unsafe { PQcmdStatus(p) }, b"UPDATE 0")
            && equal(unsafe { PQcmdTuples(p) }, b"0")
        {
            return Err(MixedFailure::VersionConflictOrMissing);
        }
        if !equal(unsafe { PQcmdStatus(p) }, b"UPDATE 1") || !equal(unsafe { PQcmdTuples(p) }, b"1")
        {
            return Err(MixedFailure::UpdateStatement(WriteReason::AffectedRows));
        }
        if self.status() != PQTRANS_INTRANS {
            return Err(MixedFailure::UpdateStatement(WriteReason::Other));
        }
        Ok(())
    }
    fn query(&self, q: &Query, params: &[TypedValue]) -> Result<Vec<Row>> {
        self.query_mixed(
            &q.sql(),
            &q.parameters,
            &q.projection,
            q.at_most_one,
            params,
        )
        .map_err(|f| match f {
            MixedFailure::LookupResult(e) => e,
            _ => Error::Query,
        })
    }
    fn query_mixed(
        &self,
        sql_text: &str,
        parameters: &[xeo_compiler::db::QueryParameter],
        projection: &[xeo_compiler::db::Field],
        at_most_one: bool,
        params: &[TypedValue],
    ) -> std::result::Result<Vec<Row>, MixedFailure> {
        let sql = cstr(sql_text).map_err(|_| Error::Query)?;
        let encoded = params
            .iter()
            .map(|p| CString::new(p.value.encoded()).map_err(|_| Error::ParameterValue))
            .collect::<Result<Vec<_>>>()?;
        let ptrs = encoded.iter().map(|x| x.as_ptr()).collect::<Vec<_>>();
        let oids = parameters
            .iter()
            .map(|p| p.ty.scalar.postgres_oid())
            .collect::<Vec<_>>();
        let r = Reply(
            NonNull::new(unsafe {
                PQexecParams(
                    self.ptr(),
                    sql.as_ptr(),
                    oids.len() as c_int,
                    oids.as_ptr(),
                    ptrs.as_ptr(),
                    ptr::null(),
                    ptr::null(),
                    0,
                )
            })
            .ok_or(Error::Query)?,
        );
        let p = r.0.as_ptr();
        if unsafe { PQresultStatus(p) } != PGRES_TUPLES_OK || self.status() != PQTRANS_INTRANS {
            return Err(
                if equal(unsafe { PQresultErrorField(p, b'C' as c_int) }, b"40001") {
                    MixedFailure::SerializationFailure
                } else {
                    MixedFailure::LookupResult(Error::Query)
                },
            );
        }
        let n = unsafe { PQntuples(p) };
        if n < 0 || n as usize > MAX_ROWS {
            return Err(MixedFailure::LookupResult(Error::ResultLimit));
        }
        if at_most_one && n > 1 {
            return Err(MixedFailure::LookupResult(Error::Decode));
        }
        if unsafe { PQnfields(p) } != projection.len() as c_int {
            return Err(MixedFailure::LookupResult(Error::Decode));
        }
        for (j, f) in projection.iter().enumerate() {
            let col = j as c_int;
            if !equal(unsafe { PQfname(p, col) }, f.name.as_bytes())
                || unsafe { PQftype(p, col) } != f.ty.scalar.postgres_oid()
                || unsafe { PQfformat(p, col) } != 0
            {
                return Err(MixedFailure::LookupResult(Error::Decode));
            }
        }
        let mut total = 0usize;
        let mut rows = Vec::with_capacity(n as usize);
        for i in 0..n {
            let mut row = Vec::with_capacity(projection.len());
            for (j, f) in projection.iter().enumerate() {
                let col = j as c_int;
                let value = match unsafe { PQgetisnull(p, i, col) } {
                    1 if f.nullable => None,
                    0 => {
                        let len = unsafe { PQgetlength(p, i, col) };
                        if len < 0 || len as usize > MAX_CELL {
                            return Err(MixedFailure::LookupResult(Error::ResultLimit));
                        }
                        total = total.checked_add(len as usize).ok_or(Error::ResultLimit)?;
                        if total > MAX_BYTES {
                            return Err(MixedFailure::LookupResult(Error::ResultLimit));
                        }
                        let ptr = unsafe { PQgetvalue(p, i, col) };
                        if ptr.is_null() {
                            return Err(MixedFailure::LookupResult(Error::Decode));
                        }
                        let raw =
                            unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len as usize) };
                        Some(decode(
                            &f.ty,
                            std::str::from_utf8(raw).map_err(|_| Error::Decode)?,
                        )?)
                    }
                    _ => return Err(MixedFailure::LookupResult(Error::Decode)),
                };
                row.push(Cell {
                    ty: f.ty.clone(),
                    value,
                });
            }
            rows.push(row);
        }
        Ok(rows)
    }
}
/// Read an immutable compiler-validated query from the supplied schema.
/// This trusted host API has no raw SQL entrypoint. A fresh connection is
/// consumed by one read-only transaction and never returned to a pool.
pub fn read(
    approved: &ApprovedLoopback,
    password: &Password,
    schema: &Schema,
    query_name: &str,
    params: &[TypedValue],
) -> Result<Vec<Row>> {
    if schema.is_tenant_scoped() || schema.has_outbox() || schema.has_updates() {
        return Err(Error::Configuration);
    }
    let q = schema
        .queries()
        .iter()
        .find(|q| q.name == query_name)
        .ok_or(Error::UnknownQuery)?;
    if params.len() != q.parameters.len() {
        return Err(Error::ParameterCount);
    }
    for (p, want) in params.iter().zip(&q.parameters) {
        if p.ty != want.ty {
            return Err(Error::ParameterType);
        }
        if !p.value.fits(&want.ty) {
            return Err(Error::ParameterValue);
        }
    }
    let c = Connection::connect(approved, password)?;
    let mut begun = false;
    let work = (|| {
        c.command(
            b"BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY\0",
            b"BEGIN",
        )
        .map_err(|_| Error::Begin)?;
        begun = true;
        if c.status() != PQTRANS_INTRANS {
            return Err(Error::Begin);
        }
        c.read_only()?;
        c.application_role(approved, false, false)?;
        c.query(q, params)
    })();
    match work {
        Err(e) => {
            c.rollback(begun)?;
            Err(e)
        }
        Ok(rows) => {
            if c.status() != PQTRANS_INTRANS
                || c.command(b"COMMIT\0", b"COMMIT").is_err()
                || c.status() != PQTRANS_IDLE
            {
                // Outcome is not known; never reuse or automatically retry.
                // Attempt cleanup if the server still reports an open transaction.
                let _ = c.rollback(false);
                return Err(Error::CommitUnknown);
            }
            Ok(rows)
        }
    }
}

// Only fixed allowlisted SQLSTATE categories cross the trusted-host boundary.
fn classify_sqlstate(p: *const c_char) -> WriteReason {
    for (code, reason) in [
        (b"23505", WriteReason::Unique),
        (b"23503", WriteReason::ForeignKey),
        (b"23514", WriteReason::Check),
        (b"23502", WriteReason::NotNull),
        (b"42501", WriteReason::PermissionDenied),
    ] {
        if equal(p, code) {
            return reason;
        }
    }
    WriteReason::Other
}
struct BoundInsert {
    sql: CString,
    oids: Vec<c_uint>,
    values: Vec<CString>,
}
fn bind_insert(plan: &Insert, params: &[TypedValue]) -> Result<BoundInsert> {
    bind_sealed_insert(plan.parameters(), plan.sql(), params)
}
fn bind_sealed_insert(
    parameters: &[xeo_compiler::db::QueryParameter],
    sql: String,
    params: &[TypedValue],
) -> Result<BoundInsert> {
    if params.len() != parameters.len() {
        return Err(Error::ParameterCount);
    }
    let mut values = Vec::with_capacity(params.len());
    let mut oids = Vec::with_capacity(params.len());
    for (p, want) in params.iter().zip(parameters) {
        if p.ty != want.ty {
            return Err(Error::ParameterType);
        }
        if !p.value.fits(&want.ty) {
            return Err(Error::ParameterValue);
        }
        values.push(CString::new(p.value.encoded()).map_err(|_| Error::ParameterValue)?);
        oids.push(want.ty.scalar.postgres_oid());
    }
    let sql = cstr(&sql).map_err(|_| Error::ParameterValue)?;
    Ok(BoundInsert { sql, oids, values })
}
/// Exactly two approved INSERTs, no raw SQL or later plan selection. Both
/// parameter lists fully prepared before any network access. One owned
/// read-write transaction; failure is returned only after confirmed rollback
/// or a distinct cleanup/unknown-commit error. No retry or connection reuse.
pub fn write_pair(
    approved: &ApprovedWritePair,
    password: &Password,
    first: &[TypedValue],
    second: &[TypedValue],
) -> std::result::Result<WriteReceipt, WriteError> {
    let first = bind_insert(&approved.first, first).map_err(|error| WriteError::Preflight {
        stage: WriteStage::First,
        error,
    })?;
    let second = bind_insert(&approved.second, second).map_err(|error| WriteError::Preflight {
        stage: WriteStage::Second,
        error,
    })?;
    let c = Connection::connect_mode(&approved.endpoint, password, "xeo-experimental-write-pair")
        .map_err(WriteError::Connect)?;
    let mut begun = false;
    let mut stage = WriteStage::Begin;
    let work = (|| {
        c.command(
            b"BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE\0",
            b"BEGIN",
        )
        .map_err(|_| WriteError::Begin)?;
        begun = true;
        if c.status() != PQTRANS_INTRANS {
            return Err(WriteError::Begin);
        }
        c.transaction_mode(b"off").map_err(|_| WriteError::Begin)?;
        c.application_role(&approved.endpoint, false, false)
            .map_err(|_| WriteError::Begin)?;
        stage = WriteStage::First;
        c.insert(&first)
            .map_err(|reason| WriteError::Statement { stage, reason })?;
        stage = WriteStage::Second;
        c.insert(&second)
            .map_err(|reason| WriteError::Statement { stage, reason })?;
        Ok(())
    })();
    if let Err(error) = work {
        c.rollback(begun)
            .map_err(|_| WriteError::RollbackFailed { stage })?;
        return Err(error);
    }
    if c.status() != PQTRANS_INTRANS
        || c.command(b"COMMIT\0", b"COMMIT").is_err()
        || c.status() != PQTRANS_IDLE
    {
        let _ = c.rollback(false);
        return Err(WriteError::CommitUnknown);
    }
    Ok(WriteReceipt {
        affected_rows: [1, 1],
    })
}
// The staged owned transaction API is separate from the earlier atomic pair.
// Dropping Active owns exactly one Connection; its Drop closes it (PQfinish),
// never silently commits or claims an acknowledged rollback.
enum TransactionState {
    Active {
        connection: Connection,
        completed: usize,
    },
    Failed {
        completed: usize,
        failure: TransactionFailure,
        rollback: RollbackCertainty,
    },
}
type TxResult<T> = std::result::Result<T, TransactionError>;
/// Move-only trusted-host transaction handle. No arbitrary SQL, connection,
/// plan selection or capability escalation. The first failure immediately
/// attempts rollback, discards the connection and permanently poisons it.
///
/// ```compile_fail
/// use xeo_postgres::WriteTransaction;
/// fn duplicate(t:&WriteTransaction)->WriteTransaction { t.clone() }
/// ```
/// ```compile_fail
/// use xeo_postgres::WriteTransaction;
/// fn use_after_commit(t:WriteTransaction) { let _=t.commit(); let _=t.completed(); }
/// ```
/// ```compile_fail
/// use xeo_postgres::WriteTransaction;
/// fn use_after_rollback(mut t:WriteTransaction) { let _=t.rollback(); let _=t.insert_next(&[]); }
/// ```
pub struct WriteTransaction {
    plans: [Insert; 2],
    state: TransactionState,
}
fn confirmed_rollback(connection: &Connection) -> RollbackCertainty {
    if connection.rollback(true).is_ok() {
        RollbackCertainty::Confirmed
    } else {
        RollbackCertainty::Unconfirmed
    }
}
/// Acquire a fresh verified TLS connection and establish a real, authorized
/// read-write transaction. Both exact INSERT plans are cloned from approval:
/// the caller can never substitute a later plan or schema.
pub fn begin_write(
    approved: &ApprovedWritePair,
    password: &Password,
) -> TxResult<WriteTransaction> {
    let plans = [approved.first.clone(), approved.second.clone()];
    let c = Connection::connect_mode(&approved.endpoint, password, "xeo-experimental-owned-write")
        .map_err(TransactionError::Connect)?;
    let mut begun = false;
    let result = (|| {
        c.command(
            b"BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE\0",
            b"BEGIN",
        )?;
        begun = true;
        if c.status() != PQTRANS_INTRANS {
            return Err(Error::Begin);
        }
        c.transaction_mode(b"off")?;
        c.application_role(&approved.endpoint, false, false)?;
        Ok(())
    })();
    if result.is_err() {
        return Err(TransactionError::Begin {
            cleanup_confirmed: c.rollback(begun).is_ok(),
        });
    }
    Ok(WriteTransaction {
        plans,
        state: TransactionState::Active {
            connection: c,
            completed: 0,
        },
    })
}
impl WriteTransaction {
    /// Statements that returned success so far. Not a count of committed rows:
    /// on failure this preserves the historical count before rollback.
    pub fn completed(&self) -> usize {
        match &self.state {
            TransactionState::Active { completed, .. }
            | TransactionState::Failed { completed, .. } => *completed,
        }
    }
    /// Present only when an earlier INSERT attempt irrevocably poisoned this
    /// handle. Certainty is sticky and never silently upgraded.
    pub fn rollback_status(&self) -> Option<RollbackCertainty> {
        match &self.state {
            TransactionState::Active { .. } => None,
            TransactionState::Failed { rollback, .. } => Some(*rollback),
        }
    }
    fn poison(&mut self, failure: TransactionFailure) -> TransactionError {
        let completed = self.completed();
        // Publish irreversible poisoned state before any rollback attempt. No
        // connection remains reachable from the handle on this error path.
        let old = std::mem::replace(
            &mut self.state,
            TransactionState::Failed {
                completed,
                failure,
                rollback: RollbackCertainty::Unconfirmed,
            },
        );
        let rollback = match old {
            TransactionState::Active { connection, .. } => confirmed_rollback(&connection),
            TransactionState::Failed {
                failure, rollback, ..
            } => {
                self.state = TransactionState::Failed {
                    completed,
                    failure,
                    rollback,
                };
                return TransactionError::RollbackOnly { failure, rollback };
            }
        };
        self.state = TransactionState::Failed {
            completed,
            failure,
            rollback,
        };
        TransactionError::Operation { failure, rollback }
    }
    /// Perform only the next approved INSERT. Every error, including an
    /// invalid binding or an extra third attempt, poisons the active handle,
    /// attempts actual rollback and discards its connection before returning.
    pub fn insert_next(&mut self, params: &[TypedValue]) -> TxResult<()> {
        let result = match &self.state {
            TransactionState::Failed {
                failure, rollback, ..
            } => {
                return Err(TransactionError::RollbackOnly {
                    failure: *failure,
                    rollback: *rollback,
                })
            }
            TransactionState::Active {
                connection,
                completed,
            } => {
                if *completed >= 2 {
                    Err(TransactionFailure::ExtraOperation)
                } else if connection.status() != PQTRANS_INTRANS {
                    Err(TransactionFailure::InvalidState)
                } else {
                    let stage = if *completed == 0 {
                        WriteStage::First
                    } else {
                        WriteStage::Second
                    };
                    bind_insert(&self.plans[*completed], params)
                        .map_err(|error| TransactionFailure::Binding { stage, error })
                        .and_then(|bound| {
                            connection
                                .insert(&bound)
                                .map_err(|reason| TransactionFailure::Statement { stage, reason })
                        })
                }
            }
        };
        match result {
            Err(failure) => Err(self.poison(failure)),
            Ok(()) => {
                if let TransactionState::Active { completed, .. } = &mut self.state {
                    *completed += 1;
                    Ok(())
                } else {
                    unreachable!("successful operation cannot poison private state")
                }
            }
        }
    }
    /// Consume the handle. Only two successful ordered INSERTs with a live
    /// INTRANS connection may issue COMMIT. Incomplete or poisoned handles can
    /// never commit, even if user code caught a prior error.
    pub fn commit(self) -> TxResult<WriteReceipt> {
        match self.state {
            TransactionState::Failed {
                failure, rollback, ..
            } => Err(TransactionError::RollbackOnly { failure, rollback }),
            TransactionState::Active {
                connection,
                completed,
            } => {
                if completed != 2 {
                    return Err(TransactionError::Incomplete {
                        completed,
                        rollback: confirmed_rollback(&connection),
                    });
                }
                if connection.status() != PQTRANS_INTRANS {
                    return Err(TransactionError::Operation {
                        failure: TransactionFailure::InvalidState,
                        rollback: confirmed_rollback(&connection),
                    });
                }
                if connection.command(b"COMMIT\0", b"COMMIT").is_err()
                    || connection.status() != PQTRANS_IDLE
                {
                    let _ = connection.rollback(false);
                    return Err(TransactionError::CommitUnknown);
                }
                Ok(WriteReceipt {
                    affected_rows: [1, 1],
                })
            }
        }
    }
    /// Explicit consuming rollback. A poisoned handle returns its original
    /// sticky failure/certainty without sending any additional statement.
    pub fn rollback(self) -> TxResult<RollbackReceipt> {
        match self.state {
            TransactionState::Failed {
                failure, rollback, ..
            } => Err(TransactionError::RollbackOnly { failure, rollback }),
            TransactionState::Active { connection, .. } => {
                if confirmed_rollback(&connection) == RollbackCertainty::Confirmed {
                    Ok(RollbackReceipt { _confirmed: () })
                } else {
                    Err(TransactionError::ExplicitRollbackFailed)
                }
            }
        }
    }
}
impl From<Error> for MixedFailure {
    fn from(e: Error) -> Self {
        Self::LookupResult(e)
    }
}
fn required_lookup(
    connection: &Connection,
    lookup: &xeo_compiler::db::Lookup,
    params: &[TypedValue],
) -> std::result::Result<TypedValue, MixedFailure> {
    let want = lookup.parameters();
    if params.len() != want.len() {
        return Err(MixedFailure::LookupBinding(Error::ParameterCount));
    }
    for (p, w) in params.iter().zip(want) {
        if p.ty != w.ty {
            return Err(MixedFailure::LookupBinding(Error::ParameterType));
        }
        if !p.value.fits(&w.ty) {
            return Err(MixedFailure::LookupBinding(Error::ParameterValue));
        }
    }
    let mut rows =
        connection.query_mixed(&lookup.sql(), want, lookup.projection(), true, params)?;
    let row = rows.pop().ok_or(MixedFailure::RequiredRowMissing)?;
    let cell = row
        .into_iter()
        .next()
        .ok_or(MixedFailure::LookupResult(Error::Decode))?;
    let value = cell
        .value
        .ok_or(MixedFailure::LookupResult(Error::Decode))?;
    TypedValue::new(&cell.ty, value).map_err(MixedFailure::LookupResult)
}
type MixedResult<T> = std::result::Result<T, MixedError>;
enum MixedState {
    Active {
        connection: Connection,
        completed: usize,
    },
    Failed {
        completed: usize,
        failure: MixedFailure,
        rollback: RollbackCertainty,
    },
}
/// Owns one SERIALIZABLE read-write transaction. Neither the connection nor
/// arbitrary SQL is exposed. This handle cannot be cloned or used after commit.
/// ```compile_fail
/// use xeo_postgres::ReadInsertTransaction;
/// fn duplicate(t:&ReadInsertTransaction)->ReadInsertTransaction {t.clone()}
/// ```
/// ```compile_fail
/// use xeo_postgres::ReadInsertTransaction;
/// fn consumed(t:ReadInsertTransaction) {let _=t.commit();let _=t.completed();}
/// ```
pub struct ReadInsertTransaction {
    lookup: xeo_compiler::db::Lookup,
    insert: Insert,
    state: MixedState,
}
fn begin_serializable(
    endpoint: &ApprovedLoopback,
    password: &Password,
    application_name: &str,
    ordinary_application: bool,
    outbox: bool,
    delivery: bool,
) -> MixedResult<Connection> {
    let c = Connection::connect_mode(endpoint, password, application_name)
        .map_err(MixedError::Connect)?;
    begin_serializable_on(&c, endpoint, ordinary_application, outbox, delivery)?;
    Ok(c)
}
fn begin_serializable_on(
    c: &Connection,
    endpoint: &ApprovedLoopback,
    ordinary_application: bool,
    outbox: bool,
    delivery: bool,
) -> MixedResult<()> {
    let mut begun = false;
    let result = (|| {
        c.command(b"BEGIN ISOLATION LEVEL SERIALIZABLE READ WRITE\0", b"BEGIN")?;
        begun = true;
        if c.status() != PQTRANS_INTRANS {
            return Err(Error::Begin);
        }
        c.transaction_mode(b"off")?;
        c.check_setting(b"SHOW transaction_isolation\0", b"serializable")?;
        if ordinary_application {
            c.application_role(endpoint, outbox, delivery)
        } else {
            c.restricted_role(endpoint)
        }
    })();
    if result.is_err() {
        return Err(MixedError::Begin {
            cleanup_confirmed: c.rollback(begun).is_ok(),
        });
    }

    Ok(())
}
pub fn begin_read_insert(
    approved: &ApprovedReadInsert,
    password: &Password,
) -> MixedResult<ReadInsertTransaction> {
    let c = begin_serializable(
        &approved.endpoint,
        password,
        "xeo-experimental-read-insert",
        true,
        false,
        false,
    )?;
    Ok(ReadInsertTransaction {
        lookup: approved.lookup.clone(),
        insert: approved.insert.clone(),
        state: MixedState::Active {
            connection: c,
            completed: 0,
        },
    })
}
impl ReadInsertTransaction {
    pub fn completed(&self) -> usize {
        match &self.state {
            MixedState::Active { completed, .. } | MixedState::Failed { completed, .. } => {
                *completed
            }
        }
    }
    pub fn rollback_status(&self) -> Option<RollbackCertainty> {
        match &self.state {
            MixedState::Active { .. } => None,
            MixedState::Failed { rollback, .. } => Some(*rollback),
        }
    }
    fn poison(&mut self, failure: MixedFailure) -> MixedError {
        let completed = self.completed();
        let old = std::mem::replace(
            &mut self.state,
            MixedState::Failed {
                completed,
                failure,
                rollback: RollbackCertainty::Unconfirmed,
            },
        );
        let rollback = match old {
            MixedState::Active { connection, .. } => confirmed_rollback(&connection),
            MixedState::Failed {
                failure, rollback, ..
            } => {
                self.state = MixedState::Failed {
                    completed,
                    failure,
                    rollback,
                };
                return MixedError::RollbackOnly { failure, rollback };
            }
        };
        self.state = MixedState::Failed {
            completed,
            failure,
            rollback,
        };
        MixedError::Operation { failure, rollback }
    }
    pub fn lookup_required(&mut self, params: &[TypedValue]) -> MixedResult<TypedValue> {
        let result = match &self.state {
            MixedState::Failed {
                failure, rollback, ..
            } => {
                return Err(MixedError::RollbackOnly {
                    failure: *failure,
                    rollback: *rollback,
                })
            }
            MixedState::Active {
                connection,
                completed,
            } => (|| {
                if *completed != 0 {
                    return Err(MixedFailure::OutOfOrder);
                }
                if connection.status() != PQTRANS_INTRANS {
                    return Err(MixedFailure::InvalidState);
                }
                required_lookup(connection, &self.lookup, params)
            })(),
        };
        match result {
            Ok(value) => {
                if let MixedState::Active { completed, .. } = &mut self.state {
                    *completed = 1;
                }
                Ok(value)
            }
            Err(f) => Err(self.poison(f)),
        }
    }
    pub fn insert_next(&mut self, params: &[TypedValue]) -> MixedResult<()> {
        let result = match &self.state {
            MixedState::Failed {
                failure, rollback, ..
            } => {
                return Err(MixedError::RollbackOnly {
                    failure: *failure,
                    rollback: *rollback,
                })
            }
            MixedState::Active {
                connection,
                completed,
            } => {
                if *completed != 1 {
                    Err(MixedFailure::OutOfOrder)
                } else if connection.status() != PQTRANS_INTRANS {
                    Err(MixedFailure::InvalidState)
                } else {
                    bind_insert(&self.insert, params)
                        .map_err(MixedFailure::InsertBinding)
                        .and_then(|bound| connection.insert_mixed(&bound))
                }
            }
        };
        match result {
            Ok(()) => {
                if let MixedState::Active { completed, .. } = &mut self.state {
                    *completed = 2;
                }
                Ok(())
            }
            Err(f) => Err(self.poison(f)),
        }
    }
    pub fn commit(self) -> MixedResult<MixedReceipt> {
        match self.state {
            MixedState::Failed {
                failure, rollback, ..
            } => Err(MixedError::RollbackOnly { failure, rollback }),
            MixedState::Active {
                connection,
                completed,
            } => {
                if completed != 2 {
                    return Err(MixedError::Incomplete {
                        completed,
                        rollback: confirmed_rollback(&connection),
                    });
                }
                if connection.status() != PQTRANS_INTRANS {
                    return Err(MixedError::Operation {
                        failure: MixedFailure::InvalidState,
                        rollback: confirmed_rollback(&connection),
                    });
                }
                if connection.command(b"COMMIT\0", b"COMMIT").is_err()
                    || connection.status() != PQTRANS_IDLE
                {
                    let _ = connection.rollback(false);
                    return Err(MixedError::CommitUnknown);
                }
                Ok(MixedReceipt { _confirmed: () })
            }
        }
    }
    pub fn rollback(self) -> MixedResult<RollbackReceipt> {
        match self.state {
            MixedState::Failed {
                failure, rollback, ..
            } => Err(MixedError::RollbackOnly { failure, rollback }),
            MixedState::Active { connection, .. } => {
                if confirmed_rollback(&connection) == RollbackCertainty::Confirmed {
                    Ok(RollbackReceipt { _confirmed: () })
                } else {
                    Err(MixedError::ExplicitRollbackFailed)
                }
            }
        }
    }
}
type PlanResult<T> = std::result::Result<T, PlanError>;
enum PlanConnection {
    Direct(Connection),
    Pooled(tenant_pool::PoolLease),
}
impl std::ops::Deref for PlanConnection {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        match self {
            Self::Direct(c) => c,
            Self::Pooled(c) => c.connection(),
        }
    }
}
impl PlanConnection {
    fn finish_committed(self) -> bool {
        match self {
            Self::Direct(_) => false,
            Self::Pooled(lease) => lease.recycle(),
        }
    }
}
enum PlanState {
    Active {
        connection: PlanConnection,
        completed: usize,
    },
    Failed {
        completed: usize,
        failure: PlanFailure,
        rollback: RollbackCertainty,
    },
}
/// Move-only owner of a single actual serializable transaction. No cloning,
/// arbitrary queries, skipped steps or revived failed connection.
/// ```compile_fail
/// use xeo_postgres::OwnedTransactionPlan;
/// fn duplicate(t:&OwnedTransactionPlan)->OwnedTransactionPlan{t.clone()}
/// ```
/// ```compile_fail
/// use xeo_postgres::OwnedTransactionPlan;
/// fn consumed(t:OwnedTransactionPlan){let _=t.commit();let _=t.completed();}
/// ```
/// ```compile_fail
/// use xeo_postgres::OwnedTransactionPlan;
/// fn consumed(mut t:OwnedTransactionPlan){let _=t.rollback();let _=t.lookup_next(&[]);}
/// ```
pub struct OwnedTransactionPlan {
    steps: Vec<PlanStep>,
    tenant: Option<[u8; 16]>,
    state: PlanState,
}
// Only a sealed compiler model can supply this name. No public raw SQL
// or caller-chosen lock mode. Quote redundantly for the host boundary.
fn lock_outbox_target(c: &Connection, table: &str, write: bool) -> Result<()> {
    let sql = CString::new(format!(
        "LOCK TABLE \"public\".\"{}\" IN {} MODE",
        table.replace('"', "\"\""),
        if write {
            "ROW EXCLUSIVE"
        } else {
            "ACCESS SHARE"
        }
    ))
    .map_err(|_| Error::Begin)?;
    if c.status() != PQTRANS_INTRANS {
        return Err(Error::Begin);
    }
    let r = Reply(NonNull::new(unsafe { PQexec(c.ptr(), sql.as_ptr()) }).ok_or(Error::Begin)?);
    if unsafe { PQresultStatus(r.0.as_ptr()) } != PGRES_COMMAND_OK
        || !equal(unsafe { PQcmdStatus(r.0.as_ptr()) }, b"LOCK TABLE")
        || c.status() != PQTRANS_INTRANS
    {
        return Err(Error::Begin);
    }
    Ok(())
}
pub fn begin_transaction_plan(
    approved: &ApprovedTransactionPlan,
    password: &Password,
) -> PlanResult<OwnedTransactionPlan> {
    let c = begin_serializable(
        &approved.endpoint,
        password,
        "xeo-experimental-transaction-plan",
        true,
        approved.outbox_schema.is_some(),
        approved
            .outbox_schema
            .as_ref()
            .is_some_and(Schema::has_delivery),
    )
    .map_err(|e| match e {
        MixedError::Connect(e) => PlanError::Connect(e),
        MixedError::Begin { cleanup_confirmed } => PlanError::Begin { cleanup_confirmed },
        _ => unreachable!("private begin returns only connection or begin errors"),
    })?;
    if let Some(schema) = &approved.outbox_schema {
        let guard = (|| {
            use tenant_catalog::CatalogMode;
            // Lock each approved target in deterministic physical table order
            // before catalog checks or business statements. A read-only
            // target needs only ACCESS SHARE; writes need ROW EXCLUSIVE.
            for (t, m) in schema.models().iter().enumerate() {
                let select = approved
                    .steps
                    .iter()
                    .any(|s| matches!(s,PlanStep::Lookup(p)if p.table()==m.table));
                let insert = approved
                    .steps
                    .iter()
                    .any(|s| matches!(s,PlanStep::Insert(p)if p.table()==m.table));
                let enqueue = approved
                    .steps
                    .iter()
                    .any(|s| matches!(s,PlanStep::Enqueue(p)if p.table()==m.table));
                if !(select || insert || enqueue) {
                    continue;
                }
                lock_outbox_target(&c, &m.table, insert || enqueue)?;
                let mode = if enqueue {
                    CatalogMode::OutboxEnqueue
                } else {
                    CatalogMode::OutboxBusiness
                };
                tenant_catalog::verify_table(&c, schema, t, m, select, insert || enqueue, mode)
                    .map_err(|_| Error::Begin)?;
            }
            if schema.has_delivery() {
                delivery::verify_ledger(&c, schema, false).map_err(|_| Error::Begin)?;
            }
            Ok::<(), Error>(())
        })();
        if guard.is_err() {
            return Err(PlanError::Begin {
                cleanup_confirmed: c.rollback(true).is_ok(),
            });
        }
    }
    Ok(OwnedTransactionPlan {
        steps: approved.steps.clone(),
        tenant: None,
        state: PlanState::Active {
            connection: PlanConnection::Direct(c),
            completed: 0,
        },
    })
}
/// Move-only owned read-only scope, no mutation or general SQL methods.
pub struct ReadTransactionPlan(OwnedTransactionPlan);
impl ReadTransactionPlan {
    pub fn read_next(&mut self, params: &[TypedValue]) -> PlanResult<TypedValue> {
        self.0.checked_step(StepKind::Lookup, |c, step| match step {
            PlanStep::Read(q) => required_read_query(c, q, params),
            _ => Err(MixedFailure::OutOfOrder),
        })
    }
    pub fn read_optional_next(&mut self, params: &[TypedValue]) -> PlanResult<Option<TypedValue>> {
        self.0.checked_step(StepKind::Lookup, |c, step| match step {
            PlanStep::ReadOptional(q) => optional_read_query(c, q, params),
            _ => Err(MixedFailure::OutOfOrder),
        })
    }
    pub fn read_record_next(
        &mut self,
        params: &[TypedValue],
    ) -> PlanResult<Vec<(String, TypedValue)>> {
        self.0.checked_step(StepKind::Lookup, |c, step| match step {
            PlanStep::ReadRecord(q) => required_record_query(c, q, params),
            _ => Err(MixedFailure::OutOfOrder),
        })
    }
    /// Required single row; each nullable field alone may contain SQL NULL.
    pub fn read_nullable_record_next(
        &mut self,
        params: &[TypedValue],
    ) -> PlanResult<Vec<(String, Option<TypedValue>)>> {
        self.0.checked_step(StepKind::Lookup, |c, step| match step {
            PlanStep::ReadNullableRecord(q) => required_nullable_record_query(c, q, params),
            _ => Err(MixedFailure::OutOfOrder),
        })
    }
    pub fn completed(&self) -> usize {
        self.0.completed()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn rollback_status(&self) -> Option<RollbackCertainty> {
        self.0.rollback_status()
    }
    pub fn commit(self) -> PlanResult<PlanReceipt> {
        self.0.commit()
    }
    pub fn rollback(self) -> PlanResult<RollbackReceipt> {
        self.0.rollback()
    }
}
fn required_read_query(
    c: &Connection,
    q: &Query,
    params: &[TypedValue],
) -> std::result::Result<TypedValue, MixedFailure> {
    optional_read_query(c, q, params)?.ok_or(MixedFailure::RequiredRowMissing)
}
fn required_record_query(
    c: &Connection,
    q: &Query,
    params: &[TypedValue],
) -> std::result::Result<Vec<(String, TypedValue)>, MixedFailure> {
    if params.len() != q.parameters.len() {
        return Err(MixedFailure::LookupBinding(Error::ParameterCount));
    }
    for (p, w) in params.iter().zip(&q.parameters) {
        if p.ty != w.ty {
            return Err(MixedFailure::LookupBinding(Error::ParameterType));
        }
        if !p.value.fits(&w.ty) {
            return Err(MixedFailure::LookupBinding(Error::ParameterValue));
        }
    }
    let mut rows = c.query_mixed(&q.sql(), &q.parameters, &q.projection, true, params)?;
    let row = rows.pop().ok_or(MixedFailure::RequiredRowMissing)?;
    if row.len() != q.projection.len() {
        return Err(MixedFailure::LookupResult(Error::Decode));
    }
    row.into_iter()
        .zip(&q.projection)
        .map(|(c, p)| {
            let v = c.value.ok_or(MixedFailure::LookupResult(Error::Decode))?;
            Ok((
                p.name.clone(),
                TypedValue::new(&c.ty, v).map_err(MixedFailure::LookupResult)?,
            ))
        })
        .collect()
}
fn required_nullable_record_query(
    c: &Connection,
    q: &Query,
    params: &[TypedValue],
) -> std::result::Result<Vec<(String, Option<TypedValue>)>, MixedFailure> {
    if params.len() != q.parameters.len() {
        return Err(MixedFailure::LookupBinding(Error::ParameterCount));
    }
    for (p, w) in params.iter().zip(&q.parameters) {
        if p.ty != w.ty {
            return Err(MixedFailure::LookupBinding(Error::ParameterType));
        }
        if !p.value.fits(&w.ty) {
            return Err(MixedFailure::LookupBinding(Error::ParameterValue));
        }
    }
    let mut rows = c.query_mixed(&q.sql(), &q.parameters, &q.projection, true, params)?;
    let row = rows.pop().ok_or(MixedFailure::RequiredRowMissing)?;
    if row.len() != q.projection.len() {
        return Err(MixedFailure::LookupResult(Error::Decode));
    }
    row.into_iter()
        .zip(&q.projection)
        .map(|(c, p)| {
            let v = match c.value {
                Some(v) => Some(TypedValue::new(&c.ty, v).map_err(MixedFailure::LookupResult)?),
                None if p.nullable => None,
                None => return Err(MixedFailure::LookupResult(Error::Decode)),
            };
            Ok((p.name.clone(), v))
        })
        .collect()
}
fn optional_read_query(
    c: &Connection,
    q: &Query,
    params: &[TypedValue],
) -> std::result::Result<Option<TypedValue>, MixedFailure> {
    if params.len() != q.parameters.len() {
        return Err(MixedFailure::LookupBinding(Error::ParameterCount));
    }
    for (p, w) in params.iter().zip(&q.parameters) {
        if p.ty != w.ty {
            return Err(MixedFailure::LookupBinding(Error::ParameterType));
        }
        if !p.value.fits(&w.ty) {
            return Err(MixedFailure::LookupBinding(Error::ParameterValue));
        }
    }
    let mut rows = c.query_mixed(&q.sql(), &q.parameters, &q.projection, true, params)?;
    let Some(row) = rows.pop() else {
        return Ok(None);
    };
    let cell = row
        .into_iter()
        .next()
        .ok_or(MixedFailure::LookupResult(Error::Decode))?;
    let value = cell
        .value
        .ok_or(MixedFailure::LookupResult(Error::Decode))?;
    TypedValue::new(&cell.ty, value)
        .map(Some)
        .map_err(MixedFailure::LookupResult)
}
pub fn begin_read_plan(
    approved: &ApprovedReadPlan,
    password: &Password,
) -> PlanResult<ReadTransactionPlan> {
    let c = Connection::connect_mode(&approved.endpoint, password, "xeo-experimental-read-plan")
        .map_err(PlanError::Connect)?;
    let mut begun = false;
    let guard = (|| {
        c.command(
            b"BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY\0",
            b"BEGIN",
        )?;
        begun = true;
        if c.status() != PQTRANS_INTRANS {
            return Err(Error::Begin);
        }
        c.transaction_mode(b"on")?;
        c.check_setting(b"SHOW transaction_isolation\0", b"repeatable read")?;
        application_role::verify_read(&c, &approved.endpoint)?;
        for (t, m) in approved.schema.models().iter().enumerate() {
            if !approved.steps.iter().any(
                |s| matches!(s,PlanStep::Read(q)|PlanStep::ReadOptional(q)|PlanStep::ReadRecord(q)|PlanStep::ReadNullableRecord(q) if q.table==m.table),
            ) {
                continue;
            }
            lock_outbox_target(&c, &m.table, false)?;
            tenant_catalog::verify_table(
                &c,
                &approved.schema,
                t,
                m,
                true,
                false,
                tenant_catalog::CatalogMode::ReadBusiness,
            )
            .map_err(|_| Error::Begin)?;
        }
        Ok::<(), Error>(())
    })();
    if guard.is_err() {
        return Err(PlanError::Begin {
            cleanup_confirmed: c.rollback(begun).is_ok(),
        });
    }
    Ok(ReadTransactionPlan(OwnedTransactionPlan {
        steps: approved.steps.clone(),
        tenant: None,
        state: PlanState::Active {
            connection: PlanConnection::Direct(c),
            completed: 0,
        },
    }))
}
/// Separate ordinary UPDATE authority; actual Serializable transaction and
/// exact live column grants/catalog before exposing a mutable handle.
pub fn begin_update_plan(
    approved: &ApprovedUpdatePlan,
    password: &Password,
) -> PlanResult<OwnedTransactionPlan> {
    let c = begin_serializable(
        &approved.endpoint,
        password,
        "xeo-experimental-update-plan",
        false,
        false,
        false,
    )
    .map_err(|e| match e {
        MixedError::Connect(e) => PlanError::Connect(e),
        MixedError::Begin { cleanup_confirmed } => PlanError::Begin { cleanup_confirmed },
        _ => unreachable!("private begin errors"),
    })?;
    let guard = (|| {
        application_role::verify_update(
            &c,
            &approved.endpoint,
            &approved.update_columns,
            &approved.schema,
        )?;
        for (t, m) in approved.schema.models().iter().enumerate() {
            let select = approved
                .steps
                .iter()
                .any(|s| matches!(s,PlanStep::Lookup(p) if p.table()==m.table));
            let insert = approved
                .steps
                .iter()
                .any(|s| matches!(s,PlanStep::Insert(p) if p.table()==m.table));
            let update = approved
                .steps
                .iter()
                .any(|s| matches!(s,PlanStep::Update(p) if p.table()==m.table));
            if !(select || insert || update) {
                continue;
            }
            // Narrow column UPDATE does not grant explicit table-wide write
            // lock authority; ACCESS SHARE for update-only targets.
            lock_outbox_target(&c, &m.table, insert)?;
            tenant_catalog::verify_table(
                &c,
                &approved.schema,
                t,
                m,
                select,
                insert,
                tenant_catalog::CatalogMode::UpdateBusiness,
            )
            .map_err(|_| Error::Begin)?;
        }
        Ok::<(), Error>(())
    })();
    if guard.is_err() {
        return Err(PlanError::Begin {
            cleanup_confirmed: c.rollback(true).is_ok(),
        });
    }
    Ok(OwnedTransactionPlan {
        steps: approved.steps.clone(),
        tenant: None,
        state: PlanState::Active {
            connection: PlanConnection::Direct(c),
            completed: 0,
        },
    })
}
impl OwnedTransactionPlan {
    pub fn completed(&self) -> usize {
        match &self.state {
            PlanState::Active { completed, .. } | PlanState::Failed { completed, .. } => *completed,
        }
    }
    pub fn len(&self) -> usize {
        self.steps.len()
    }
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }
    pub fn rollback_status(&self) -> Option<RollbackCertainty> {
        match &self.state {
            PlanState::Active { .. } => None,
            PlanState::Failed { rollback, .. } => Some(*rollback),
        }
    }
    fn failure(&self, attempted: StepKind, reason: MixedFailure) -> PlanFailure {
        let completed = self.completed();
        PlanFailure {
            step: completed + 1,
            expected: self.steps.get(completed).map(PlanStep::kind),
            attempted: Some(attempted),
            reason,
        }
    }
    fn poison(&mut self, failure: PlanFailure) -> PlanError {
        let completed = self.completed();
        let old = std::mem::replace(
            &mut self.state,
            PlanState::Failed {
                completed,
                failure,
                rollback: RollbackCertainty::Unconfirmed,
            },
        );
        let rollback = match old {
            PlanState::Active { connection, .. } => confirmed_rollback(&connection),
            PlanState::Failed {
                failure, rollback, ..
            } => {
                self.state = PlanState::Failed {
                    completed,
                    failure,
                    rollback,
                };
                return PlanError::RollbackOnly { failure, rollback };
            }
        };
        self.state = PlanState::Failed {
            completed,
            failure,
            rollback,
        };
        PlanError::Operation { failure, rollback }
    }
    fn checked_step<T>(
        &mut self,
        kind: StepKind,
        work: impl FnOnce(&Connection, &PlanStep) -> std::result::Result<T, MixedFailure>,
    ) -> PlanResult<T> {
        let r = match &self.state {
            PlanState::Failed {
                failure, rollback, ..
            } => {
                return Err(PlanError::RollbackOnly {
                    failure: *failure,
                    rollback: *rollback,
                })
            }
            PlanState::Active {
                connection,
                completed,
            } => match self.steps.get(*completed) {
                Some(step) if step.kind() == kind => {
                    if connection.status() == PQTRANS_INTRANS {
                        work(connection, step)
                    } else {
                        Err(MixedFailure::InvalidState)
                    }
                }
                _ => Err(MixedFailure::OutOfOrder),
            },
        };
        match r {
            Ok(v) => {
                if let PlanState::Active { completed, .. } = &mut self.state {
                    *completed += 1
                }
                Ok(v)
            }
            Err(reason) => {
                let failure = self.failure(kind, reason);
                Err(self.poison(failure))
            }
        }
    }
    pub fn lookup_next(&mut self, params: &[TypedValue]) -> PlanResult<TypedValue> {
        let tenant = self.tenant;
        self.checked_step(StepKind::Lookup, |c, step| match step {
            PlanStep::Lookup(p) => {
                tenant_binding(
                    tenant,
                    p.tenant_parameter(),
                    p.parameters(),
                    params,
                    StepKind::Lookup,
                )?;
                required_lookup(c, p, params)
            }
            _ => Err(MixedFailure::OutOfOrder),
        })
    }
    pub fn insert_next(&mut self, params: &[TypedValue]) -> PlanResult<()> {
        let tenant = self.tenant;
        self.checked_step(StepKind::Insert, |c, step| match step {
            PlanStep::Insert(p) => {
                tenant_binding(
                    tenant,
                    p.tenant_parameter(),
                    p.parameters(),
                    params,
                    StepKind::Insert,
                )?;
                bind_insert(p, params)
                    .map_err(MixedFailure::InsertBinding)
                    .and_then(|b| c.insert_mixed(&b))
            }
            _ => Err(MixedFailure::OutOfOrder),
        })
    }
    /// The approved final outbox insertion. Duplicate identity/key is a
    /// normal PostgreSQL unique violation and irreversibly poisons the scope.
    pub fn enqueue_next(&mut self, params: &[TypedValue]) -> PlanResult<()> {
        self.checked_step(StepKind::Enqueue, |c, step| match step {
            PlanStep::Enqueue(p) => bind_sealed_insert(p.parameters(), p.sql(), params)
                .map_err(MixedFailure::InsertBinding)
                .and_then(|b| c.insert_mixed(&b)),
            _ => Err(MixedFailure::OutOfOrder),
        })
    }
    pub fn update_next(&mut self, params: &[TypedValue]) -> PlanResult<()> {
        self.checked_step(StepKind::Update, |c, step| match step {
            PlanStep::Update(p) => bind_sealed_insert(p.parameters(), p.sql(), params)
                .map_err(MixedFailure::UpdateBinding)
                .and_then(|b| c.update_mixed(&b, p.version_predicate().is_some())),
            _ => Err(MixedFailure::OutOfOrder),
        })
    }
    pub fn commit(self) -> PlanResult<PlanReceipt> {
        match self.state {
            PlanState::Failed {
                failure, rollback, ..
            } => Err(PlanError::RollbackOnly { failure, rollback }),
            PlanState::Active {
                connection,
                completed,
            } => {
                if completed != self.steps.len() {
                    return Err(PlanError::Incomplete {
                        completed,
                        expected: self.steps.len(),
                        rollback: confirmed_rollback(&connection),
                    });
                }
                if connection.status() != PQTRANS_INTRANS {
                    return Err(PlanError::Operation {
                        failure: PlanFailure {
                            step: completed + 1,
                            expected: None,
                            attempted: None,
                            reason: MixedFailure::InvalidState,
                        },
                        rollback: confirmed_rollback(&connection),
                    });
                }
                if connection.command(b"COMMIT\0", b"COMMIT").is_err()
                    || connection.status() != PQTRANS_IDLE
                {
                    let _ = connection.rollback(false);
                    return Err(PlanError::CommitUnknown);
                }
                let lookups = self
                    .steps
                    .iter()
                    .filter(|s| s.kind() == StepKind::Lookup)
                    .count();
                let enqueues = self
                    .steps
                    .iter()
                    .filter(|s| s.kind() == StepKind::Enqueue)
                    .count();
                let updates = self
                    .steps
                    .iter()
                    .filter(|s| s.kind() == StepKind::Update)
                    .count();
                let recycled = connection.finish_committed();
                Ok(PlanReceipt {
                    lookups,
                    inserts: completed - lookups - enqueues - updates,
                    enqueues,
                    updates,
                    recycled,
                })
            }
        }
    }
    pub fn rollback(self) -> PlanResult<RollbackReceipt> {
        match self.state {
            PlanState::Failed {
                failure, rollback, ..
            } => Err(PlanError::RollbackOnly { failure, rollback }),
            PlanState::Active { connection, .. } => {
                if confirmed_rollback(&connection) == RollbackCertainty::Confirmed {
                    Ok(RollbackReceipt { _confirmed: () })
                } else {
                    Err(PlanError::ExplicitRollbackFailed)
                }
            }
        }
    }
}
fn tenant_binding(
    tenant: Option<[u8; 16]>,
    position: Option<usize>,
    expected: &[xeo_compiler::db::QueryParameter],
    params: &[TypedValue],
    kind: StepKind,
) -> std::result::Result<(), MixedFailure> {
    match (tenant, position) {
        (None, None) => Ok(()),
        (Some(uuid), Some(i)) => {
            let error = |e| {
                if kind == StepKind::Lookup {
                    MixedFailure::LookupBinding(e)
                } else {
                    MixedFailure::InsertBinding(e)
                }
            };
            if params.len() != expected.len() {
                return Err(error(Error::ParameterCount));
            }
            let a = params.get(i).ok_or(MixedFailure::InvalidState)?;
            let e = expected.get(i).ok_or(MixedFailure::InvalidState)?;
            if a.ty != e.ty {
                return Err(error(Error::ParameterType));
            }
            if !matches!(&a.value,Value::Uuid(v) if *v==uuid) {
                return Err(MixedFailure::TenantMismatch);
            }
            Ok(())
        }
        _ => Err(MixedFailure::InvalidState),
    }
}
/// Same owned transaction state machine with mandatory tenant authorization
/// and a catalog gate before any application work.
/// ```compile_fail
/// use xeo_postgres::TenantTransactionPlan;
/// fn clone_tx(t:&TenantTransactionPlan)->TenantTransactionPlan{t.clone()}
/// ```
/// ```compile_fail
/// use xeo_postgres::TenantTransactionPlan;
/// fn consumed(t:TenantTransactionPlan){let _=t.commit();let _=t.completed();}
/// ```
pub struct TenantTransactionPlan(OwnedTransactionPlan);
impl TenantTransactionPlan {
    pub fn completed(&self) -> usize {
        self.0.completed()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn rollback_status(&self) -> Option<RollbackCertainty> {
        self.0.rollback_status()
    }
    /// Trusted host diagnostic PID of the currently owned backend, if active.
    /// Not exposed to native Xeo or usable as an operation capability.
    pub fn backend_pid(&self) -> Option<i32> {
        match &self.0.state {
            PlanState::Active { connection, .. } => {
                let pid = unsafe { PQbackendPID(connection.ptr()) };
                (pid > 0).then_some(pid)
            }
            PlanState::Failed { .. } => None,
        }
    }
    pub fn lookup_next(&mut self, p: &[TypedValue]) -> PlanResult<TypedValue> {
        self.0.lookup_next(p)
    }
    pub fn insert_next(&mut self, p: &[TypedValue]) -> PlanResult<()> {
        self.0.insert_next(p)
    }
    pub fn commit(self) -> PlanResult<PlanReceipt> {
        self.0.commit()
    }
    pub fn rollback(self) -> PlanResult<RollbackReceipt> {
        self.0.rollback()
    }
}
pub fn begin_tenant_plan(
    approved: &ApprovedTenantPlan,
    password: &Password,
) -> PlanResult<TenantTransactionPlan> {
    let c = begin_serializable(
        &approved.endpoint,
        password,
        "xeo-experimental-tenant-plan",
        false,
        false,
        false,
    )
    .map_err(|e| match e {
        MixedError::Connect(e) => PlanError::Connect(e),
        MixedError::Begin { cleanup_confirmed } => PlanError::Begin { cleanup_confirmed },
        _ => unreachable!(),
    })?;
    finish_tenant_begin(PlanConnection::Direct(c), approved)
}
fn finish_tenant_begin(
    c: PlanConnection,
    approved: &ApprovedTenantPlan,
) -> PlanResult<TenantTransactionPlan> {
    if let Err(reason) = tenant_catalog::verify(&c, approved) {
        return Err(PlanError::TenantCatalog {
            reason,
            rollback: confirmed_rollback(&c),
        });
    }
    Ok(TenantTransactionPlan(OwnedTransactionPlan {
        steps: approved.steps.clone(),
        tenant: Some(approved.uuid),
        state: PlanState::Active {
            connection: c,
            completed: 0,
        },
    }))
}
#[path = "tenant_pool.rs"]
mod tenant_pool;
pub use tenant_pool::TenantPool;
#[path = "tenant_catalog.rs"]
mod tenant_catalog;
#[cfg(test)]
mod write_tests {
    use super::*;
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    fn ca() -> Temp {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "xeo-write-ca-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        // Deliberately NOT a certificate: any connection attempted would fail.
        fs::write(&p, "not a certificate").unwrap();
        Temp(p.canonicalize().unwrap())
    }
    #[test]
    fn immutable_approval_and_full_preflight_before_network() {
        let schema = xeo_compiler::db::parse_schema(include_str!(
            "../../../examples/postgresql_atomic_writes/billing.xeo"
        ))
        .unwrap();
        let ca = ca();
        let pass = Password::new(b"not a fixture secret").unwrap();
        assert!(matches!(
            ApprovedWritePair::new(
                1,
                "db",
                "postgres",
                &ca.0,
                &schema,
                "add_customer",
                "add_invoice"
            ),
            Err(WriteError::Approval)
        ));
        assert!(matches!(
            ApprovedWritePair::new(
                1,
                "db",
                "reader",
                &ca.0,
                &schema,
                "add_customer",
                "add_customer"
            ),
            Err(WriteError::Approval)
        ));
        assert!(matches!(
            ApprovedWritePair::new(1, "db", "reader", &ca.0, &schema, "add_customer", "missing"),
            Err(WriteError::Approval)
        ));
        let approved = ApprovedWritePair::new(
            1,
            "db",
            "reader",
            &ca.0,
            &schema,
            "add_customer",
            "add_invoice",
        )
        .unwrap();
        let a = schema.inserts()[0].parameters();
        let b = schema.inserts()[1].parameters();
        let first = vec![
            TypedValue::new(&a[0].ty, Value::Uuid([1; 16])).unwrap(),
            TypedValue::new(&a[1].ty, Value::Text("x'; --".into())).unwrap(),
        ];
        let second = vec![
            TypedValue::new(&b[0].ty, Value::Uuid([2; 16])).unwrap(),
            TypedValue::new(&b[1].ty, Value::Uuid([1; 16])).unwrap(),
            TypedValue::new(&b[2].ty, Value::U64(u64::MAX)).unwrap(),
            TypedValue::new(&b[3].ty, Value::U8(255)).unwrap(),
        ];
        assert!(matches!(
            write_pair(&approved, &pass, &[], &second),
            Err(WriteError::Preflight {
                stage: WriteStage::First,
                error: Error::ParameterCount
            })
        ));
        assert!(matches!(
            write_pair(&approved, &pass, &first, &[]),
            Err(WriteError::Preflight {
                stage: WriteStage::Second,
                error: Error::ParameterCount
            })
        ));
        let wrong = vec![
            TypedValue::new(&a[0].ty, Value::Uuid([2; 16])).unwrap(),
            TypedValue::new(&b[1].ty, Value::Uuid([1; 16])).unwrap(),
            TypedValue::new(&b[2].ty, Value::U64(1)).unwrap(),
            TypedValue::new(&b[3].ty, Value::U8(1)).unwrap(),
        ];
        assert!(matches!(
            write_pair(&approved, &pass, &first, &wrong),
            Err(WriteError::Preflight {
                stage: WriteStage::Second,
                error: Error::ParameterType
            })
        ));
        let bound = bind_insert(&approved.first, &first).unwrap();
        assert_eq!(bound.oids, [2950, 25]);
        assert_eq!(bound.values[1].to_bytes(), b"x'; --");
        assert!(!bound.sql.to_bytes().windows(6).any(|w| w == b"x'; --"));
        let replacement = xeo_compiler::db::parse_schema(
            &include_str!("../../../examples/postgresql_atomic_writes/billing.xeo")
                .replace("\"customers\"", "\"different\""),
        )
        .unwrap();
        assert_eq!(replacement.inserts()[0].table(), "different");
        assert_eq!(approved.first.table(), "customers");
        assert_eq!(approved.second.table(), "invoices");
    }
    #[test]
    fn sqlstate_classification_never_exposes_server_text() {
        for (state, reason) in [
            (b"23505\0", WriteReason::Unique),
            (b"23503\0", WriteReason::ForeignKey),
            (b"23514\0", WriteReason::Check),
            (b"23502\0", WriteReason::NotNull),
            (b"42501\0", WriteReason::PermissionDenied),
            (b"XXXXX\0", WriteReason::Other),
        ] {
            assert_eq!(classify_sqlstate(state.as_ptr().cast()), reason);
        }
        assert_eq!(classify_sqlstate(ptr::null()), WriteReason::Other);
    }
    #[test]
    fn poisoned_handle_never_needs_connection_and_preserves_original_failure() {
        let schema = xeo_compiler::db::parse_schema(include_str!(
            "../../../examples/postgresql_atomic_writes/billing.xeo"
        ))
        .unwrap();
        let plans = [schema.inserts()[0].clone(), schema.inserts()[1].clone()];
        for rollback in [RollbackCertainty::Confirmed, RollbackCertainty::Unconfirmed] {
            for failure in [
                TransactionFailure::Binding {
                    stage: WriteStage::Second,
                    error: Error::ParameterType,
                },
                TransactionFailure::Statement {
                    stage: WriteStage::Second,
                    reason: WriteReason::ForeignKey,
                },
                TransactionFailure::ExtraOperation,
                TransactionFailure::InvalidState,
            ] {
                let make = || WriteTransaction {
                    plans: plans.clone(),
                    state: TransactionState::Failed {
                        completed: 1,
                        failure,
                        rollback,
                    },
                };
                let mut tx = make();
                assert_eq!(tx.completed(), 1);
                assert_eq!(tx.rollback_status(), Some(rollback));
                assert_eq!(
                    tx.insert_next(&[]),
                    Err(TransactionError::RollbackOnly { failure, rollback })
                );
                assert_eq!(
                    tx.insert_next(&[]),
                    Err(TransactionError::RollbackOnly { failure, rollback })
                );
                assert!(
                    matches!(tx.commit(),Err(TransactionError::RollbackOnly{failure:f,rollback:r}) if f==failure&&r==rollback)
                );
                assert!(
                    matches!(make().rollback(),Err(TransactionError::RollbackOnly{failure:f,rollback:r}) if f==failure&&r==rollback)
                );
            }
        }
    }
}
#[path = "migration.rs"]
mod migration;
pub use migration::{
    migrate, migration_status, ApprovedMigration, MigrationError, MigrationFailure,
    MigrationReceipt,
};

#[path = "application_role.rs"]
mod application_role;

#[path = "delivery.rs"]
mod delivery;
pub use delivery::{
    acknowledge, claim, ApprovedDispatcher, Claim, ClaimOutcome, DeliveryError, DeliveryFailure,
    DeliveryReceipt,
};
