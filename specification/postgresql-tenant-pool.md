# 0.39 bounded synchronous tenant PostgreSQL connection pool

The optional PostgreSQL runtime provides a real local reusable connection pool tied to one exact [ApprovedTenantPlan](postgresql-tenant-runtime.md) and password. This is a trusted-host Rust API; no native Xeo pool syntax, arbitrary pool SQL, async or external fleet-wide service is claimed.

```rust
let config = PoolConfig::new(
    2,  // max_connections
    8,  // max_pending
    Duration::from_secs(2),
    Duration::from_secs(30),
    Duration::from_secs(1800),
)?;
let pool = TenantPool::new(approved_tenant_plan, password, config)?;
let mut transaction = pool.acquire()?;
// approved ordered typed lookup/insert operations
let receipt = transaction.commit()?;
let recycled = receipt.connection_recycled();
```

The policy is lazy (minimum idle zero), with explicit maximum 1–8 owned connection reservations, pending queue capacity 0–64, monotonic acquisition timeout 1 ms–30 s, explicit idle timeout and maximum lifetime 1 ms–24 h, idle timeout no greater than lifetime. Invalid policy fails. Clones share the same pool and immutable approval/tenant/endpoint/secret identity. No API changes an existing pool's tenant or switches role; distinct pools never exchange connections. Password remains the existing redacted/owned secret with best-effort zeroization limits.

## Ownership, bounds and cleanup

The pool uses mutex and condition variable; reservations for connecting, idle, leased and closing resources are counted before outside-lock networking, and closing/discarding does not free the slot until PQfinish. Waiters use a bounded FIFO reservation queue, QueueFull and Timeout distinct, timeout removal wakes waiters. FIFO means reservation order, not guaranteed handshake completion order. No network, catalog check or reset is performed holding the pool mutex. Exclusive move-only libpq connection ownership with actual libpq >=17 and PQisthreadsafe=1 checked is required for the narrow Send integration; no simultaneous use or shared native pointer access. Acquisition deadline covers pool wait and connection polling, not every synchronous catalog query, disk read or application SQL execution. Local cap does not bound a fleet or instantaneous server-side disconnect handling.

Each returned lease verifies secure idle transport metadata (existing verified TLS session, endpoint/database/role, encoding, password auth and idle state; not a new TLS handshake), then begins a fresh actual SERIALIZABLE READ WRITE transaction and reruns full tenant role/catalog drift guard. Cached libpq metadata cannot instantly detect remote idle socket closure; actual BEGIN/call errors fail closed and discard. No catalog check skipped because connection previously healthy.

Only successful exact COMMIT plus actual idle state can recycle. The trusted host invokes fixed DISCARD ALL outside the transaction, checks exact command tag and idle state, reapplies approved fixed session settings (qualified search path, statement/lock/idle transaction timeouts, UTF8, pool application name), verifies idle identity, role and settings incl row_security=on and origin replication. No arbitrary caller reset SQL. Any failure, expiry or shutdown discards. Confirmed commit receipt remains confirmed with connection_recycled=false if cleanup/recycle fails; no implicit write retry, reconnect or downgrade to rollback. Rollback, exception/failed operation, unknown commit, incomplete scope and unresolved Drop always dispose. backend_pid is trusted-host diagnostic only.

Idle expiry checked lazily on checkout and lifetime on checkout/return. Shutdown closes idle and prevents new leases; already checked-out transaction may complete and confirmed commit remains success, but disposed on return. Pool stats distinguish local total, idle, leased, connecting, closing, pending and closed.

This is synchronous, threads-compatible local pool for one approved tenant and plan. Not asynchronous acquisition, credential rotation, fleet-wide/serverless brokerage, multiplexing, automatic retries or generic pool authority. Existing tenant catalog trust assumptions remain; no cross-tenant recycling, hostile-admin guarantees, historical data audit or universal performance claim.
