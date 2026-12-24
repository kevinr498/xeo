# Phase 0.30 — owned write transaction, permanent rollback-only state

Extends the [0.27 atomic write pair](postgresql-write-pair.md) with an **optional trusted-host Rust** move-only transaction handle. This verifies that a caller catching a statement or binding error cannot later commit partial work. It is not yet a general native Xeo language Transaction type, a general SQL interface or an application callback executing within an open transaction. The existing 0.27 write_pair and 0.28/0.29 source profiles are unchanged.

## Ownership, capability and API

Use existing ApprovedWritePair with exact two distinct, ordered immutable compiler-checked INSERT plans, approved endpoint and role, trusted Password. No mutable SQL, schema or later plan name substitution, no arbitrary raw connection, no Clone. The optional libpq API:

- begin_write(&ApprovedWritePair, &Password) -> Result<WriteTransaction, TransactionError>
- insert_next(&mut self, &[TypedValue]) -> Result<(), TransactionError>
- completed(&self) -> usize (successful statements seen historically, not committed rows)
- rollback_status(&self) -> Option<RollbackCertainty> (None active, Some sticky poisoned outcome)
- commit(self) -> Result<WriteReceipt, TransactionError>
- rollback(self) -> Result<RollbackReceipt, TransactionError>

The consuming commit/rollback cannot be called twice or used after resolution in checked Rust code; compile-fail tests verify this and no owned duplication with Clone. Approval is trusted host scope, not a new unforgeable Xeo source capability. Only the next ordered existing approved plan can execute. No general read/query or savepoint inside this handle. The host may open a fresh connection only via explicit approved pair and password. No retry built into this API.

## Real begin and private state

begin_write clones exact immutable plans and establishes one new secure fixed-loopback libpq17+ TLS/SCRAM/channel-binding connection using prior verified settings and actual writer role identity checks. Dedicated application_name xeo-experimental-owned-write. Fixed BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE requires actual successful command and INTRANS; actual transaction_read_only off, restricted current/session role and database checks. Begin failures attempt checked cleanup and report Begin{cleanup_confirmed}; true means no open transaction or confirmed cleanup, not necessarily a rollback occurred if BEGIN did not start. Connect failures distinct. Only confirmed healthy state returns owning handle.

Private state is Active{sole Connection, completed} or Failed{historical completed, original TransactionFailure, rollback certainty}. No raw connection or SQL accessible through handle. Each insert_next requires Active, next index below2, actual INTRANS, exact immutable plan and separate typed bound parameters with existing OID/width/nominal/NUL/encoding checks. Only exact PostgreSQL INSERT 0 1, affected count1, INTRANS advances the private count. Any error AFTER BEGIN, including wrong count/type/nominal binding before SQL, invalid status, statement failure or extra third operation, poisons the handle even though caller could catch that error in Rust.

## Irreversible rollback-only

On any failed operation, replace Active with Failed/Unconfirmed immediately **before** attempting rollback; move sole owned connection out of handle, execute checked actual ROLLBACK and require exact command tag+IDLE for Confirmed, then discard connection before error return. If actual rollback cannot be acknowledged, remain Unconfirmed; never silently promote. Operation{failure,rollback} preserves exact original binding/statement stage reason (or ExtraOperation/InvalidState) and certainty. Failed state has no connection. Every later insert_next returns RollbackOnly carrying original failure+certainty, sends no DB operation and cannot clear the poisoned state. A consuming commit or explicit rollback on Failed returns the same sticky RollbackOnly; neither connects nor sends COMMIT/ROLLBACK again. A caught error can never become a committed partial transaction through this API.

On active commit:
- Completed zero or one: actually roll back, return Incomplete{completed,rollback}; do not send COMMIT.
- Two successful operations but not INTRANS: attempt checked rollback, return Operation{InvalidState,rollback}; do not send COMMIT.
- Active exactly two successful operations and INTRANS: one exact COMMIT command; only exact acknowledgement and IDLE yield WriteReceipt [1,1]. Otherwise CommitUnknown, best-effort cleanup and discard, never claim definite rollback or retry.

Explicit consuming rollback on active handle returns a private RollbackReceipt (confirmed()==true) only after actual exact rollback acknowledgement; otherwise ExplicitRollbackFailed. An unresolved dropped handle closes via private Connection RAII PQfinish, not an explicit rollback acknowledgement. PostgreSQL aborts an uncommitted transaction on session loss under its transaction semantics; Drop does not claim immediate confirmed cleanup, and a leaked handle or malicious trusted host is outside the guarantee. No automatic retry, pooling, unbounded connections claim, or hard synchronous transport deadline. TransactionFailure allowed Binding{stage,error}, Statement{stage,reason}, ExtraOperation, InvalidState; TransactionError includes Connect, Begin, Operation, RollbackOnly, Incomplete, ExplicitRollbackFailed, CommitUnknown. Nothing returns a partial-success receipt. PostgreSQL external writers, triggers with external effects, actual schema/role drift and broader concurrency assumptions remain explicit; not a proof of all business invariants.

See [0.30 validation](../validation/milestone-0.30.md) for actual isolated PostgreSQL tests. Future native Xeo owned transaction handles, catches inside an active write scope, broader typed DML/reads/savepoints/retries/outbox/pooling/RLS and production qualification remain planned.
