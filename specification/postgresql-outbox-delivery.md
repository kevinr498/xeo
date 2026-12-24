# Opt-in transactional outbox claim and acknowledgement (0.45)

A new explicit ordinary-only marker opts into a compiler-generated separate durable delivery ledger while keeping the immutable event model unchanged:

```xeo
@outboxDelivery @outbox @table("outbox_events")
model Event {
    @primary id: EventId
    @unique idempotency_key: EventKey
    topic: String
    payload: String
}
```

The sealed v8 schema generates `public.outbox_delivery` with event UUID primary key and nondeferrable RESTRICT foreign key, attempts INTEGER 1–5, unique UUID lease token, claimed/lease-until PostgreSQL TIMESTAMPTZ and nullable acknowledgement timestamp, validated timestamp and attempt constraints. The physical ledger name is reserved, not an ordinary model or query target. Unmarked and v7 schemas retain their exact artifacts; no live outbox migration or auto-provisioning. Review and explicitly create fresh schema artifacts in this experimental slice.

The ordinary application remains INSERT-only on the event table, no ledger privileges, and independently validates its actual generated ledger catalog before approved work. The application cannot lock the ledger with no rights; event-side locks and exact catalog checks rely on trusted stable administration. Legacy outbox v7 or ordinary profiles cannot treat live delivery ledger as an unmarked schema.

## Separate dispatcher identity

The optional trusted host uses an explicitly approved `ApprovedDispatcher` for the exact v8 schema, verified loopback PostgreSQL 17 TLS endpoint and separate restricted role. The role must have event table SELECT only and ledger SELECT plus narrowly scoped column privileges, not event INSERT/UPDATE/DELETE, ledger table-wide mutation or unrelated business permissions. No role inheritance, membership, elevated flags, object ownership, DDL, TEMP, replication override or non-system sequence authority.

Provision under a separate trusted administrator, using appropriate role names:

```sql
GRANT SELECT ON public.outbox_events, public.outbox_delivery TO dispatcher;
GRANT INSERT (event_id, attempt, lease_token, claimed_at, lease_until)
  ON public.outbox_delivery TO dispatcher;
GRANT UPDATE (attempt, lease_token, claimed_at, lease_until, acked_at)
  ON public.outbox_delivery TO dispatcher;
```

No ledger event ID update permission, no direct external effect authority, no arbitrary SQL execution. Each dispatcher operation opens an actual checked READ COMMITTED read-write transaction, locks both relations ACCESS SHARE for the exact catalog and privilege gate, and uses fixed bound statements that acquire PostgreSQL row mutation locks. Exact event/ledger columns, checks, PK/UQ/FK, indices, enabled FK trigger inventory and no RLS/rules/custom triggers or inheritance are required. Trusted admin and stable catalog assumptions remain explicit.

## Claim lifecycle

```rust
let dispatcher = ApprovedDispatcher::new(port, database, role, ca, &schema)?;
match claim(&dispatcher, &password, 30)? {
    ClaimOutcome::None => { /* no eligible event */ }
    ClaimOutcome::Contended => { /* another atomic claim won */ }
    ClaimOutcome::Claimed(event) => {
        // Committed claim only. No external operation is included here.
        let _id = event.event_id();
        let _key = event.idempotency_key();
        let _topic = event.topic();
        let _payload = event.payload();
        let _deadline = event.lease_deadline_utc();
        // After the responsible caller has completed its separate work:
        acknowledge(&dispatcher, &password, event)?;
    }
}
```

The actual candidate query reads only committed events, ordering by event UUID and selecting at most one absent or eligible expired ledger row. Existing row lock establishes fresh timing before the atomic conflict-controlled ledger INSERT/update, increments attempt only when unacknowledged expired and below five. PostgreSQL generates the unique token and timestamps; explicit lease duration 1–300 seconds. Decode exact typed returned fields and bound text; final fixed query checks exact token and actual fresh database clock before COMMIT. A claim is returned only after confirmed exact COMMIT and idle state; no claim returned if expired at final check or commit unconfirmed. None/Contended is a confirmed no-claim completion, not an automatic retry. Claim timing depends on database clock; network or commit can consume the remaining lease, so the returned deadline is not a guarantee the claim remains unexpired by use.

The move-only Claim has private token and private identity binding to the exact approval object; no Clone or Debug of payload/token. Acknowledge consumes the claim, locks the exact event/token ledger row and uses a fresh materialized database-clock predicate to update only an unacknowledged unexpired matching lease. Exactly one returned row and confirmed COMMIT are required. A mismatched approval, expired or replaced token, error or ambiguous commit cannot be reported as acknowledged. A discarded claim remains unacknowledged; after expiry the same committed event may be claimed again, with new token and attempt. At five attempts the exhausted event remains recorded for review; there is no automatic retry/reset or silent delete.

This is durable bounded one-event-at-a-time claim/ack and recovery semantics, not a delivery worker or external effect implementation. No emails, payment charges, webhooks, queues or any external network dispatch. A future external consumer should honor current deadline, use stable idempotency keys and persist its own completion; crash after effect before acknowledgement can yield duplicate delivery. No exactly-once or two-system atomicity guarantee. No migration or native/tenant dispatcher in this release, no historical/privileged admin proof, no scheduler or arbitrary custom event handler. Actual migration owner, ordinary app and dispatcher have separate authority.

See [actual independent gate](../validation/milestone-0.45.md).
