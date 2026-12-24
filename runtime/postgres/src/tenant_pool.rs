//! Bounded, synchronous local pool for one immutable tenant/plan authority.
//! Exclusive connections only. No async transport, raw SQL, cross-role reuse,
//! implicit retry or fleet-wide resource guarantee.
use super::*;
use std::{
    collections::VecDeque,
    sync::{Arc, Condvar, Mutex, MutexGuard},
};
type PResult<T> = std::result::Result<T, PoolError>;
struct Idle {
    connection: Connection,
    born: Instant,
    returned: Instant,
}
struct State {
    idle: VecDeque<Idle>,
    leased: usize,
    connecting: usize,
    closing: usize,
    waiting: VecDeque<u64>,
    next_ticket: u64,
    closed: bool,
}
impl State {
    fn total(&self) -> usize {
        self.idle.len() + self.leased + self.connecting + self.closing
    }
    fn unqueue(&mut self, ticket: Option<u64>) {
        if let Some(ticket) = ticket {
            if let Some(i) = self.waiting.iter().position(|t| *t == ticket) {
                self.waiting.remove(i);
            }
        }
    }
}
struct Inner {
    approved: ApprovedTenantPlan,
    password: Password,
    config: PoolConfig,
    state: Mutex<State>,
    changed: Condvar,
}
impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(g) => g,
            Err(e) => {
                let mut g = e.into_inner();
                g.closed = true;
                self.changed.notify_all();
                g
            }
        }
    }
    fn wait<'a>(&self, g: MutexGuard<'a, State>, deadline: Instant) -> MutexGuard<'a, State> {
        let (mut g, _) = match self
            .changed
            .wait_timeout(g, deadline.saturating_duration_since(Instant::now()))
        {
            Ok(v) => return v.0,
            Err(e) => e.into_inner(),
        };
        g.closed = true;
        self.changed.notify_all();
        g
    }
    fn stats(&self) -> PoolStats {
        let s = self.lock();
        PoolStats {
            total: s.total(),
            idle: s.idle.len(),
            leased: s.leased,
            connecting: s.connecting,
            closing: s.closing,
            pending: s.waiting.len(),
            closed: s.closed,
        }
    }
}
/// Shared local pool, bound forever to the exact approved tenant role, schema,
/// ordered plan and password supplied to its constructor. A cloned pool is a
/// reference to the same bounded queue, not another connection budget.
#[derive(Clone)]
pub struct TenantPool(Arc<Inner>);
impl TenantPool {
    /// Lazy construction. No connection is opened until an acquire.
    pub fn new(
        approved: ApprovedTenantPlan,
        password: Password,
        config: PoolConfig,
    ) -> PResult<Self> {
        if unsafe { PQlibVersion() } < 170000 || unsafe { PQisthreadsafe() } != 1 {
            return Err(PoolError::Configuration);
        }
        Ok(Self(Arc::new(Inner {
            approved,
            password,
            config,
            state: Mutex::new(State {
                idle: VecDeque::new(),
                leased: 0,
                connecting: 0,
                closing: 0,
                waiting: VecDeque::new(),
                next_ticket: 0,
                closed: false,
            }),
            changed: Condvar::new(),
        })))
    }
    pub fn stats(&self) -> PoolStats {
        self.0.stats()
    }
    /// Refuse all future checkouts; close idle connections. Active leases can
    /// resolve normally, but are never recycled after shutdown.
    pub fn shutdown(&self) {
        let idle = {
            let mut s = self.0.lock();
            s.closed = true;
            let idle = std::mem::take(&mut s.idle);
            s.closing += idle.len();
            self.0.changed.notify_all();
            idle
        };
        let n = idle.len();
        drop(idle); // actual PQfinish before releasing reservations
        let mut s = self.0.lock();
        s.closing -= n;
        self.0.changed.notify_all();
    }
    /// Queue/connection-poll deadline, not a hard synchronous SQL/catalog
    /// wall-clock bound. Every lease begins a new actual transaction and
    /// repeats the complete tenant catalog gate.
    pub fn acquire(&self) -> PResult<TenantTransactionPlan> {
        let lease = self.acquire_connection()?;
        // Revalidate the actual transport identity and IDLE status on each
        // checkout, including idle reuse. No stale lease is implicitly
        // replaced/retried if the check (or subsequent real BEGIN) fails.
        lease
            .connection()
            .secure_idle_identity(&self.0.approved.endpoint)
            .map_err(|e| PoolError::Transaction(PlanError::Connect(e)))?;

        begin_serializable_on(lease.connection(), &self.0.approved.endpoint, false).map_err(
            |e| {
                PoolError::Transaction(match e {
                    MixedError::Connect(e) => PlanError::Connect(e),
                    MixedError::Begin { cleanup_confirmed } => {
                        PlanError::Begin { cleanup_confirmed }
                    }
                    _ => unreachable!("private begin error"),
                })
            },
        )?;
        finish_tenant_begin(PlanConnection::Pooled(lease), &self.0.approved)
            .map_err(PoolError::Transaction)
    }
    fn acquire_connection(&self) -> PResult<PoolLease> {
        let inner = &self.0;
        let deadline = Instant::now() + inner.config.acquire_timeout;
        let mut s = inner.lock();
        let mut ticket = None;
        loop {
            if s.closed {
                s.unqueue(ticket);
                inner.changed.notify_all();
                return Err(PoolError::Closed);
            }
            if Instant::now() >= deadline {
                s.unqueue(ticket);
                inner.changed.notify_all();
                return Err(PoolError::Timeout);
            }
            let first = match ticket {
                Some(t) => s.waiting.front() == Some(&t),
                None => s.waiting.is_empty(),
            };
            if first && (!s.idle.is_empty() || s.total() < inner.config.max_connections) {
                s.unqueue(ticket);
                let idle = match s.idle.pop_front() {
                    Some(idle)
                        if idle.returned.elapsed() < inner.config.idle_timeout
                            && idle.born.elapsed() < inner.config.max_lifetime =>
                    {
                        s.leased += 1;
                        inner.changed.notify_all();
                        drop(s);
                        return Ok(PoolLease {
                            inner: inner.clone(),
                            connection: Some(idle.connection),
                            born: idle.born,
                        });
                    }
                    other => other,
                };
                // Expired idle replaces its own reservation; fresh opening
                // reserves an additional slot BEFORE releasing the mutex.
                s.connecting += 1;
                inner.changed.notify_all();
                drop(s);
                let reservation = Connecting {
                    inner: inner.clone(),
                    armed: true,
                };
                drop(idle); // close expired connection before opening replacement
                if Instant::now() >= deadline {
                    return Err(PoolError::Timeout);
                }
                if inner.lock().closed {
                    return Err(PoolError::Closed);
                }
                let c = match Connection::connect_mode_until(
                    &inner.approved.endpoint,
                    &inner.password,
                    "xeo-experimental-tenant-pool",
                    deadline,
                ) {
                    Ok(c) => c,
                    Err(e) => {
                        return Err(if Instant::now() >= deadline {
                            PoolError::Timeout
                        } else {
                            PoolError::Transaction(PlanError::Connect(e))
                        })
                    }
                };
                if Instant::now() >= deadline {
                    drop(c);
                    return Err(PoolError::Timeout);
                }
                return reservation.install(c);
            }
            if ticket.is_none() {
                if s.waiting.len() >= inner.config.max_pending {
                    return Err(PoolError::QueueFull);
                }
                let n = s.next_ticket;
                let Some(next) = n.checked_add(1) else {
                    s.closed = true;
                    inner.changed.notify_all();
                    return Err(PoolError::Closed);
                };
                s.next_ticket = next;
                s.waiting.push_back(n);
                ticket = Some(n);
            }
            s = inner.wait(s, deadline);
        }
    }
}
/// A reserved opening counts against the pool bound even when the connection
/// is not yet installed. All failures release it by Drop after any PGconn
/// has already been closed.
struct Connecting {
    inner: Arc<Inner>,
    armed: bool,
}
impl Connecting {
    fn install(mut self, c: Connection) -> PResult<PoolLease> {
        let mut s = self.inner.lock();
        if s.closed {
            drop(s);
            drop(c);
            return Err(PoolError::Closed);
        }
        s.connecting -= 1;
        s.leased += 1;
        self.armed = false;
        self.inner.changed.notify_all();
        drop(s);
        Ok(PoolLease {
            inner: self.inner.clone(),
            connection: Some(c),
            born: Instant::now(),
        })
    }
}
impl Drop for Connecting {
    fn drop(&mut self) {
        if self.armed {
            let mut s = self.inner.lock();
            s.connecting -= 1;
            self.inner.changed.notify_all();
        }
    }
}
/// Non-cloneable lease of exactly one reserved PGconn. Dropping a transaction
/// (including failure, rollback and uncertain commit) closes it and releases
/// the reservation. Only an exact successful commit path calls recycle.
pub(super) struct PoolLease {
    inner: Arc<Inner>,
    connection: Option<Connection>,
    born: Instant,
}
impl PoolLease {
    pub(super) fn connection(&self) -> &Connection {
        self.connection
            .as_ref()
            .expect("active exclusive pool lease")
    }
    pub(super) fn recycle(mut self) -> bool {
        if self.born.elapsed() >= self.inner.config.max_lifetime || self.inner.lock().closed {
            return false;
        }
        if !reset(self.connection(), &self.inner.approved.endpoint) {
            return false;
        }
        let mut s = self.inner.lock();
        if s.closed || self.born.elapsed() >= self.inner.config.max_lifetime {
            return false;
        }
        let connection = self.connection.take().expect("exclusive committed lease");
        s.leased -= 1;
        s.idle.push_back(Idle {
            connection,
            born: self.born,
            returned: Instant::now(),
        });
        self.inner.changed.notify_all();
        true
    }
}
impl Drop for PoolLease {
    fn drop(&mut self) {
        if let Some(connection) = self.connection.take() {
            drop(connection); // actual PQfinish BEFORE the slot becomes reusable
            let mut s = self.inner.lock();
            s.leased -= 1;
            self.inner.changed.notify_all();
        }
    }
}
/// Never invoked until exact COMMIT and actual IDLE. DISCARD ALL is a fixed
/// trusted command, not caller SQL. Known commit outcome is independent of
/// successful reset: any reset failure closes the connection.
fn reset(c: &Connection, a: &ApprovedLoopback) -> bool {
    if c.secure_idle_identity(a).is_err() {
        return false;
    }
    if c.command(b"DISCARD ALL\0", b"DISCARD ALL").is_err() || c.status() != PQTRANS_IDLE {
        return false;
    }
    for sql in [
        b"SET search_path TO pg_catalog, pg_temp\0".as_slice(),
        b"SET statement_timeout TO '5s'\0".as_slice(),
        b"SET lock_timeout TO '2s'\0".as_slice(),
        b"SET idle_in_transaction_session_timeout TO '10s'\0".as_slice(),
        b"SET application_name TO 'xeo-experimental-tenant-pool'\0".as_slice(),
        b"SET client_encoding TO 'UTF8'\0".as_slice(),
    ] {
        if c.command(sql, b"SET").is_err() || c.status() != PQTRANS_IDLE {
            return false;
        }
    }
    if c.secure_idle_identity(a).is_err() || c.restricted_role_at(a, PQTRANS_IDLE).is_err() {
        return false;
    }
    for (sql, expected) in [
        (
            b"SHOW search_path\0".as_slice(),
            b"pg_catalog, pg_temp".as_slice(),
        ),
        (b"SHOW statement_timeout\0".as_slice(), b"5s".as_slice()),
        (b"SHOW lock_timeout\0".as_slice(), b"2s".as_slice()),
        (
            b"SHOW idle_in_transaction_session_timeout\0".as_slice(),
            b"10s".as_slice(),
        ),
        (
            b"SHOW application_name\0".as_slice(),
            b"xeo-experimental-tenant-pool".as_slice(),
        ),
        (b"SHOW client_encoding\0".as_slice(), b"UTF8".as_slice()),
        (b"SHOW row_security\0".as_slice(), b"on".as_slice()),
        (
            b"SHOW session_replication_role\0".as_slice(),
            b"origin".as_slice(),
        ),
    ] {
        if c.check_setting_at(sql, expected, PQTRANS_IDLE).is_err() {
            return false;
        }
    }
    true
}
