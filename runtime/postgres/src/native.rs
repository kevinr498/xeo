//! Private audited libpq interface, no exported SQL/connection handle.
use super::*;
use std::os::unix::ffi::OsStrExt;
use std::{
    ffi::{c_char, c_int, c_uint, c_void, CStr, CString},
    ptr::{self, NonNull},
    time::{Duration, Instant},
};
use xeo_compiler::db::{Query, Schema};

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
        // Fixed settings, no ambient PG* variables or service file selection.
        // Host process configuration must remain stable throughout this call.
        if unsafe { PQlibVersion() } < 170000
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
            ("application_name","xeo-experimental-read"),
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
        let deadline = Instant::now() + Duration::from_secs(3);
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
        let p = c.ptr();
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
            || c.status() != PQTRANS_IDLE
        {
            return Err(Error::Connect);
        }
        // Blocking command API expects blocking mode; connection startup does not
        // change libpq's default synchronous mode.
        Ok(c)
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
        // Fixed private query inside the transaction, not arbitrary application SQL.
        let r = Reply(
            NonNull::new(unsafe {
                PQexec(self.ptr(), b"SHOW transaction_read_only\0".as_ptr().cast())
            })
            .ok_or(Error::Begin)?,
        );
        let p = r.0.as_ptr();
        if unsafe { PQresultStatus(p) } != PGRES_TUPLES_OK
            || unsafe { PQntuples(p) } != 1
            || unsafe { PQnfields(p) } != 1
            || unsafe { PQgetisnull(p, 0, 0) } != 0
            || unsafe { PQgetlength(p, 0, 0) } != 2
            || !equal(unsafe { PQgetvalue(p, 0, 0) }, b"on")
            || self.status() != PQTRANS_INTRANS
        {
            return Err(Error::Begin);
        }
        Ok(())
    }
    fn restricted_role(&self, approved: &ApprovedLoopback) -> Result<()> {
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
        if self.status() != PQTRANS_INTRANS {
            return Err(Error::Begin);
        }
        Ok(())
    }
    fn query(&self, q: &Query, params: &[TypedValue]) -> Result<Vec<Row>> {
        let sql = cstr(&q.sql()).map_err(|_| Error::Query)?;
        let encoded = params
            .iter()
            .map(|p| CString::new(p.value.encoded()).map_err(|_| Error::ParameterValue))
            .collect::<Result<Vec<_>>>()?;
        let ptrs = encoded.iter().map(|x| x.as_ptr()).collect::<Vec<_>>();
        let oids = q
            .parameters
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
            return Err(Error::Query);
        }
        let n = unsafe { PQntuples(p) };
        if n < 0 || n as usize > MAX_ROWS {
            return Err(Error::ResultLimit);
        }
        if q.at_most_one && n > 1 {
            return Err(Error::Decode);
        }
        if unsafe { PQnfields(p) } != q.projection.len() as c_int {
            return Err(Error::Decode);
        }
        for (j, f) in q.projection.iter().enumerate() {
            let col = j as c_int;
            if !equal(unsafe { PQfname(p, col) }, f.name.as_bytes())
                || unsafe { PQftype(p, col) } != f.ty.scalar.postgres_oid()
                || unsafe { PQfformat(p, col) } != 0
            {
                return Err(Error::Decode);
            }
        }
        let mut total = 0usize;
        let mut rows = Vec::with_capacity(n as usize);
        for i in 0..n {
            let mut row = Vec::with_capacity(q.projection.len());
            for (j, f) in q.projection.iter().enumerate() {
                let col = j as c_int;
                let value = match unsafe { PQgetisnull(p, i, col) } {
                    1 if f.nullable => None,
                    0 => {
                        let len = unsafe { PQgetlength(p, i, col) };
                        if len < 0 || len as usize > MAX_CELL {
                            return Err(Error::ResultLimit);
                        }
                        total = total.checked_add(len as usize).ok_or(Error::ResultLimit)?;
                        if total > MAX_BYTES {
                            return Err(Error::ResultLimit);
                        }
                        let ptr = unsafe { PQgetvalue(p, i, col) };
                        if ptr.is_null() {
                            return Err(Error::Decode);
                        }
                        let raw =
                            unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len as usize) };
                        Some(decode(
                            &f.ty,
                            std::str::from_utf8(raw).map_err(|_| Error::Decode)?,
                        )?)
                    }
                    _ => return Err(Error::Decode),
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
        c.restricted_role(approved)?;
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
