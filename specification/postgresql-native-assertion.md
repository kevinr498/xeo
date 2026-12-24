# Phase 0.25 — brokered native PostgreSQL integer assertion

Experimental first executable Xeo database application subset. A deliberately narrow native machine-code child asks a separate trusted host broker to execute exactly one compiler-checked, scoped SELECT and compares the returned integer. No interpreter, ordinary-source raw SQL, external query string, general-purpose database authority, credential-bearing application child, or production claim. Ordinary 0.1–0.24 native standalone ELF profiles remain unchanged. This database subset uses an **optional trusted broker at execution**, not yet standalone single-binary database deployment.

## Closed source and static checks

```xeo
import std.db
type RowId = distinct Int32
@table("native_rows") model Row {
    @primary id: RowId
    rating: UInt8
}
query find(id: RowId) {
    SELECT rating FROM Row WHERE id = :id
}
fn main() {
    db.expectOne(find, RowId(7), UInt8(42))
}
```

This is a closed 0.23 schema-and-query unit followed by exactly one terminal zero-argument main containing only db.expectOne with query identifier, parameter constructor and expected result constructor. The schema parser must succeed and selected query must have exactly one declared formally nonnullable integer parameter, exactly one nonnullable integer projection, and at_most_one metadata. Integer types supported by schema grammar (signed and unsigned widths 8/16/32/64, canonical Int alias) and declared distinct integer nominal types are supported with exact constructor and range, no coercion. Decimal integer literal may have unary minus; no general expressions, variables, dynamic argument/identifier/query, raw strings, additional statements/functions or implicit SQL. No Bool/String/UUID bridge yet. Query plan is immutable compiler product; expected value does not enter SQL. No result variable, general transaction API or multiple queries per scope yet.

`xeo db run SOURCE.xeo --ca FILE --secret-file FILE` is enabled only by building CLI with `cargo build --offline --locked -p xeo-cli --features libpq` (Linux x86-64, libpq17+). Default CLI refuses this execution; ordinary check/build/run/verify/xeoc and offline db generate do not accept executable DB apps. No persistent DB app executable, runtime report or deployment artifact generated yet. The broker compiles transient native ELF with trusted GNU assembler/linker in private staging and validates the ELF. No general web/runtime authority added.

## Mandatory explicit host approval

The immediate source-parent `xeo.toml` must be physically valid using the existing discovery constraints, at most 16 KiB. Database-only strict ASCII subset:

```toml
[security]
default = "deny"
[database.primary]
port = 55433
database = "approved_test_database"
role = "xeo_test_reader"
ca_sha256 = "<actual 64 lowercase hexadecimal SHA-256 of approved CA bytes>"
query = "find"
```

Use the actual CA hash, not the placeholder. Fixed address 127.0.0.1 and certificate DNS identity localhost; approved exact port, DB, role and one query required. DB connection config further checked by `ApprovedLoopback` (see [0.24 runtime](postgresql-runtime.md)). No broad outbound capability, privilege inheritance or mixed console/network/FS/process manifest. Duplicate or unknown fields, invalid/missing values, wrong query/digest fail closed. Host receives explicit file paths; stable trusted filesystem/process assumptions. It snapshots regular physical single-link CA <=256 KiB and credential files with O_NOFOLLOW | NONBLOCK and matching checked device/inode, checks exact CA hash and uses staged CA snapshot, requires password file ownership by effective uid and rejects modes with any group/other permissions, reads at most 4098 password-file bytes, trims all trailing CR/LF, then requires a nonempty <=4096-byte NUL-free Password. Password content is only used by host Password and best-effort wiped from host-owned byte buffer; never transmitted to child, plan or native code. Host itself remains trusted, including caller's credential authorization and external build tools. No native Xeo secret capability yet. No malicious host/loader/parent defense claim.

The broker creates a private 0700 immediate-source-parent staging directory. It derives canonical semantic plan SHA-256 from xeo-db-broker-v1 LF, fixed host, port, database, role, CA digest, selected query, mathematical decimal parameter/expected values (one named field per line), then the full checked schema v2 snapshot JSON. The logical nominal types are in the schema and selected query; signed values encoded as two's-complement qword, unsigned full range. Plan identity is semantic, not exact source-text/manifest hash. It never trusts mutable external reports or requests to choose query or values. RAII removes staging on checked exit (not a crash cleanup guarantee); hostile filesystem/concurrent host changes outside this profile's trusted assumptions.

## Private protocol and transaction boundary

Broker launches a native static child in private staging with env_clear, piped stdin/stdout, stderr null, no secret env/handle. Child verifies fd0 is a blocking read-only FIFO and fd1 a blocking write-only FIFO, and closes inherited descriptors 2+, establishes no_new_privs and mandatory architecture-checked seccomp before protocol. Request exactly 48 bytes, ASCII XEOQ0001 + 32-byte plan SHA + one little-endian 64-bit parameter. Child writes fixed frame and closes stdout. Broker requires exact full request and EOF under a monotonic 3-second IPC wait, compares entire frame to independently constructed expected request and checks child has not already exited; data from child is not parsed as SQL or authority. Then invokes one 0.24 trusted libpq read, fresh encrypted verified TLS/SCRAM read-only transaction with restricted role, bound separate parameter and checked result. No automatic retries or writes. Exactly one typed row only on confirmed commit; zero row/error otherwise.

Reply exactly 56 bytes: ASCII XEOR0001 + same 32-byte plan SHA + 8-byte status (0 one row, 1 absent, 2 database failure) + 8-byte integer payload (zero for absent/error). Child waits up to 30 seconds in each of two fixed poll calls (response and trailing EOF), verifies exact frame and EOF, identity/status and canonical integer width/sign extension, then compares the returned qword natively to immutable expected qword. Child exits 0 only on exact valid match; 79 no row, 80 DB error, 81 malformed protocol, 82 value mismatch, 125 setup failure. Parent checks status against response and expected result; success reported by host only when native process exit agrees and actual transaction committed. No returned result or data printed; host reports plan SHA and confirmed assertion. Fixed messages omit credentials and server error details. Native code cannot open network/files or execute subprocesses: exact filter only permits write fd1/fixed request pointer/48, close fd1, read fd0/fixed response pointer/56, poll fixed record/count1/30000, and exit. Filter checks architecture, syscall numbers and argument high/low words; fixed poll record contents and protocol sequence are trusted child code, not verified by BPF. No general-purpose IPC or public broker socket, no arbitrary FFI. Fixed trusted machine code enforces protocol state; seccomp cannot prove pipe history. Not authentication against hostile parents.

Broker initial-request and post-reply process finish use 3-second deadlines; guard kills/waits on failure. 0.24 synchronous libpq remains subject to server-side/connect bounds but no hard overall wall time or result-materialization memory bound. No pool, mutation, multiple-query transaction, rollback-only language handles, tenant isolation, outbox or formal DB proof yet. See [0.25 actual validation](../validation/milestone-0.25.md).

**0.26 status:** [Native typed Optional result handler](postgresql-native-handler.md) passes the actual committed scalar or absence to an ordinary checked native Xeo function behind the existing broker; no host evaluator or new application authority. No general DB query expressions, writes, owned transaction scopes, pooling or tenant isolation yet.
