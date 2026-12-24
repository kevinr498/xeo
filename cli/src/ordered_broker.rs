//! Trusted host for one checked native ordered transaction. No evaluator,
//! arbitrary SQL, or query-selection authority is exposed to the child.
use super::{fail, poll, wait_input, ChildGuard, PollFd, Result};
use std::{
    io::{Read, Write},
    os::unix::io::AsRawFd,
    process::{ChildStdin, ChildStdout},
    time::{Duration, Instant},
};
use xeo_compiler::{
    db::{OrderedApplication, OrderedArgument, OrderedKind, Scalar},
    db_ordered_child::{self as wire, Status},
};
use xeo_postgres::{
    begin_read_plan, begin_tenant_plan, begin_transaction_plan, begin_update_plan,
    ApprovedReadPlan, ApprovedTenantPlan, ApprovedTransactionPlan, ApprovedUpdatePlan,
    MixedFailure as F, OwnedTransactionPlan, Password, PlanError as E, PlanReceipt,
    ReadTransactionPlan, RollbackCertainty as R, RollbackReceipt, TenantTransactionPlan,
    TypedValue,
};
enum ReceiveError {
    Eof,
    Invalid,
}
struct Pipes {
    profile: wire::Profile,
    input: Option<ChildStdin>,
    output: ChildStdout,
}
impl Pipes {
    #[cfg(test)]
    fn new(child: &mut ChildGuard) -> Result<Self> {
        Self::new_for(child, wire::Profile::Ordered)
    }
    fn new_for(child: &mut ChildGuard, profile: wire::Profile) -> Result<Self> {
        Ok(Self {
            profile,
            input: Some(
                child
                    .0
                    .stdin
                    .take()
                    .ok_or_else(|| fail("missing staged child input"))?,
            ),
            output: child
                .0
                .stdout
                .take()
                .ok_or_else(|| fail("missing staged child output"))?,
        })
    }
    fn receive(
        &mut self,
        child: &mut ChildGuard,
        plan: &[u8; 32],
        step: usize,
        dynamic: &[bool; wire::WORDS],
        terminal: bool,
    ) -> std::result::Result<[u64; wire::WORDS], ReceiveError> {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut data = [0u8; wire::REQUEST_BYTES + 1];
        let mut n = 0;
        while n < wire::REQUEST_BYTES {
            wait_input(self.output.as_raw_fd(), deadline).map_err(|_| ReceiveError::Invalid)?;
            let k = self
                .output
                .read(&mut data[n..])
                .map_err(|_| ReceiveError::Invalid)?;
            if k == 0 {
                return Err(if n == 0 {
                    ReceiveError::Eof
                } else {
                    ReceiveError::Invalid
                });
            }
            n += k;
            if n > wire::REQUEST_BYTES {
                return Err(ReceiveError::Invalid);
            }
        }
        let word = wire::parse_request_for(self.profile, plan, step, &data[..n], dynamic)
            .ok_or(ReceiveError::Invalid)?;
        if terminal {
            // No COMMIT until exact final phase frame AND request EOF.
            wait_input(self.output.as_raw_fd(), deadline).map_err(|_| ReceiveError::Invalid)?;
            if self
                .output
                .read(&mut data[..1])
                .map_err(|_| ReceiveError::Invalid)?
                != 0
            {
                return Err(ReceiveError::Invalid);
            }
        } else {
            // A genuine child waits for its reply before emitting the next
            // frame. Reject queued bytes, early EOF, or other pipe state.
            let mut p = PollFd {
                fd: self.output.as_raw_fd(),
                events: 1,
                revents: 0,
            };
            if unsafe { poll(&mut p, 1, 0) } != 0 {
                return Err(ReceiveError::Invalid);
            }
        }
        if child
            .0
            .try_wait()
            .map_err(|_| ReceiveError::Invalid)?
            .is_some()
        {
            return Err(ReceiveError::Invalid);
        }
        Ok(word)
    }
    fn send(
        &mut self,
        plan: &[u8; 32],
        step: usize,
        status: Status,
        word: u64,
        terminal: bool,
    ) -> Result<()> {
        let input = self
            .input
            .as_mut()
            .ok_or_else(|| fail("missing staged child response pipe"))?;
        input
            .write_all(&if self.profile == wire::Profile::InputNullableRecordRead {
                wire::nullable_record_response(plan, step, status, [word, 0, 0, 0, 0, 0]).to_vec()
            } else if self.profile == wire::Profile::InputRecordRead {
                wire::record_response(plan, step, status, [word, 0, 0, 0]).to_vec()
            } else {
                wire::response_for(self.profile, plan, step, status, word).to_vec()
            })
            .map_err(|_| fail("staged child response pipe failed"))?;
        if terminal {
            self.input.take();
        }
        Ok(())
    }
    fn send_record(&mut self, plan: &[u8; 32], step: usize, words: [u64; 4]) -> Result<()> {
        if self.profile != wire::Profile::InputRecordRead {
            return Err(fail("wrong record response profile"));
        }
        self.input
            .as_mut()
            .ok_or_else(|| fail("missing record response pipe"))?
            .write_all(&wire::record_response(plan, step, Status::Ack, words))
            .map_err(|_| fail("record response pipe failed"))
    }
    fn send_nullable_record(
        &mut self,
        plan: &[u8; 32],
        step: usize,
        words: [u64; 6],
    ) -> Result<()> {
        if self.profile != wire::Profile::InputNullableRecordRead {
            return Err(fail("wrong nullable record response profile"));
        }
        self.input
            .as_mut()
            .ok_or_else(|| fail("missing nullable record response pipe"))?
            .write_all(&wire::nullable_record_response(
                plan,
                step,
                Status::Ack,
                words,
            ))
            .map_err(|_| fail("nullable record response pipe failed"))
    }
    fn eof(&mut self) -> Result<()> {
        wait_input(
            self.output.as_raw_fd(),
            Instant::now() + Duration::from_secs(3),
        )?;
        let mut b = [0; 1];
        if self
            .output
            .read(&mut b)
            .map_err(|_| fail("staged child EOF failed"))?
            != 0
        {
            return Err(fail("extra staged child bytes"));
        }
        Ok(())
    }
}
fn wait_exit(child: &mut ChildGuard) -> Result<i32> {
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        if let Some(s) = child
            .0
            .try_wait()
            .map_err(|_| fail("staged child wait failed"))?
        {
            return s.code().ok_or_else(|| fail("staged child terminated"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err(fail("staged child did not finish"))
}

fn lost(status: Status) -> i32 {
    eprintln!("error[DB-017]: database outcome: {}; native phase/receipt failed; do not retry automatically",status.description());
    89
}
fn terminal(
    p: &mut Pipes,
    child: &mut ChildGuard,
    fp: &[u8; 32],
    hash: &str,
    step: usize,
    status: Status,
    counts: Option<(usize, usize, usize, usize, usize)>,
) -> i32 {
    let result = (|| {
        p.send(fp, step, status, 0, true)?;
        p.eof()?;
        let exit = wait_exit(child)?;
        if Some(exit) != status.exit_code() {
            return Err(fail("ordered native receipt mismatch"));
        }
        Ok(exit)
    })();
    let Ok(exit) = result else {
        return lost(status);
    };
    if status == Status::Committed {
        let (lookups, inserts, business, enqueued, updated) = counts.expect("confirmed receipt");
        if p.profile == wire::Profile::InputNullableRecordRead {
            println!("Native nullable record read-only DB transaction confirmed committed (plan SHA-256 {hash}; reads {lookups}; repeatable read snapshot; affected rows {inserts}).");
        } else if p.profile == wire::Profile::InputRecordRead {
            println!("Native record read-only DB transaction confirmed committed (plan SHA-256 {hash}; reads {lookups}; repeatable read snapshot; affected rows {inserts}).");
        } else if p.profile == wire::Profile::InputOptionalRead {
            println!("Native optional read-only DB transaction confirmed committed (plan SHA-256 {hash}; reads {lookups}; repeatable read snapshot; affected rows {inserts}).");
        } else if p.profile == wire::Profile::InputRead {
            println!("Native read-only DB transaction confirmed committed (plan SHA-256 {hash}; reads {lookups}; repeatable read snapshot; affected rows {inserts}).");
        } else if p.profile == wire::Profile::InputRelationalTransfer {
            println!("Native relational transfer DB transaction confirmed committed (plan SHA-256 {hash}; lookups {lookups}; affected rows {inserts}; business inserts {business}; updated rows {updated}; proved shared-amount conservation and actual keys, versions, SETs, balance readbacks and mathematical total cross-checked).")
        } else if p.profile == wire::Profile::InputRelationalRow {
            println!("Native relational row debit DB transaction confirmed committed (plan SHA-256 {hash}; lookups {lookups}; affected rows {inserts}; business inserts {business}; updated rows {updated}; proved debit and actual version bind, SET and balance readback cross-checked).")
        } else if p.profile == wire::Profile::InputRelational {
            println!("Native relational verified input DB transaction confirmed committed (plan SHA-256 {hash}; lookups {lookups}; affected rows {inserts}; checked typed IR relational calculation contracts; two validated native integer inputs).")
        } else if p.profile == wire::Profile::InputVerifiedPair {
            println!("Native verified paired input DB transaction confirmed committed (plan SHA-256 {hash}; lookups {lookups}; affected rows {inserts}; checked typed IR calculation contracts; two validated native integer inputs).")
        } else if p.profile == wire::Profile::InputVerified {
            println!("Native verified input DB transaction confirmed committed (plan SHA-256 {hash}; lookups {lookups}; affected rows {inserts}; checked typed IR calculation contracts; one validated native integer input).")
        } else if p.profile == wire::Profile::InputComputed {
            println!("Native computed input DB transaction confirmed committed (plan SHA-256 {hash}; lookups {lookups}; affected rows {inserts}; one validated native integer input).")
        } else if p.profile == wire::Profile::Input {
            println!("Native input DB transaction confirmed committed (plan SHA-256 {hash}; lookups {lookups}; affected rows {inserts}; host-only validated typed input bindings).")
        } else if p.profile == wire::Profile::CheckedConservation {
            println!("Native runtime-checked conservation DB transaction confirmed committed (plan SHA-256 {hash}; lookups {lookups}; affected rows {inserts}; business inserts {business}; updated rows {updated}; actual balances, version binds and final mathematical total cross-checked).")
        } else if p.profile == wire::Profile::VerifiedConservation {
            println!("Native verified conservation DB transaction confirmed committed (plan SHA-256 {hash}; lookups {lookups}; affected rows {inserts}; business inserts {business}; updated rows {updated}; two-row mathematical conservation proved over checked typed IR and strict row model only).")
        } else if p.profile == wire::Profile::VerifiedRow {
            println!("Native verified row DB transaction confirmed committed (plan SHA-256 {hash}; lookups {lookups}; affected rows {inserts}; business inserts {business}; updated rows {updated}; calculation contracts and structural row provenance checked over typed IR only).")
        } else if p.profile == wire::Profile::VerifiedVersion {
            println!("Native verified version DB transaction confirmed committed (plan SHA-256 {hash}; lookups {lookups}; affected rows {inserts}; business inserts {business}; updated rows {updated}; calculation contracts proved over typed IR only).")
        } else if matches!(
            p.profile,
            wire::Profile::Verified | wire::Profile::VerifiedPair
        ) {
            println!("Native verified DB transaction confirmed committed (plan SHA-256 {hash}; lookups {lookups}; affected rows {inserts}; calculation contracts proved over typed IR only).")
        } else if p.profile == wire::Profile::Version {
            println!("Native version DB transaction confirmed committed (plan SHA-256 {hash}; lookups {lookups}; affected rows {inserts}; business inserts {business}; updated rows {updated}).")
        } else if p.profile == wire::Profile::Update {
            println!("Native update DB transaction confirmed committed (plan SHA-256 {hash}; lookups {lookups}; affected rows {inserts}; business inserts {business}; updated rows {updated}).")
        } else if p.profile == wire::Profile::Outbox {
            println!("Native outbox DB transaction confirmed committed (plan SHA-256 {hash}; lookups {lookups}; affected rows {inserts}; business inserts {business}; enqueued {enqueued}).")
        } else {
            println!("Native ordered DB transaction confirmed committed (plan SHA-256 {hash}; lookups {lookups}; affected rows {inserts}).")
        }
    } else {
        eprintln!(
            "error[DB-017]: database outcome: {} (native status {exit}; no automatic retry)",
            status.description()
        )
    }
    exit
}
fn operation_status(e: E, kind: Option<OrderedKind>) -> Status {
    eprintln!("error[DB-017]: {e}");
    match e {
        E::Connect(_) => Status::NoDispatch,
        E::Begin {
            cleanup_confirmed: true,
        } => Status::BeginFailed,
        E::CommitUnknown => Status::CommitUnknown,
        E::TenantCatalog {
            rollback: R::Confirmed,
            ..
        } => Status::CatalogRefused,
        E::Operation {
            failure,
            rollback: R::Confirmed,
        } if failure.reason == F::TenantMismatch => Status::TenantMismatch,
        E::Operation {
            failure,
            rollback: R::Confirmed,
        } if failure.reason == F::SerializationFailure => Status::Serialization,
        E::Operation {
            failure,
            rollback: R::Confirmed,
        } if failure.reason == F::RequiredRowMissing => Status::Missing,
        E::Operation {
            failure,
            rollback: R::Confirmed,
        } if failure.reason == F::VersionConflictOrMissing => Status::VersionConflictOrMissing,
        E::Operation {
            rollback: R::Confirmed,
            ..
        }
        | E::RollbackOnly {
            rollback: R::Confirmed,
            ..
        }
        | E::Incomplete {
            rollback: R::Confirmed,
            ..
        } => {
            if kind == Some(OrderedKind::Lookup) {
                Status::LookupFailed
            } else {
                Status::InsertFailed
            }
        }
        _ => Status::RollbackUnconfirmed,
    }
}
/// Shared generic/tenant broker state machine; no separate transaction
/// implementation, and no way to convert between the two authority kinds.
pub(super) enum Approval {
    Ordinary(ApprovedTransactionPlan),
    Input(ApprovedTransactionPlan, bool),
    InputVerified(ApprovedTransactionPlan),
    InputVerifiedPair(ApprovedTransactionPlan),
    InputRelational(ApprovedTransactionPlan),
    InputRelationalRow(ApprovedUpdatePlan),
    InputRelationalTransfer(ApprovedUpdatePlan),
    InputRead(ApprovedReadPlan),
    InputOptionalRead(ApprovedReadPlan),
    InputRecordRead(ApprovedReadPlan),
    InputNullableRecordRead(ApprovedReadPlan),
    Verified(ApprovedTransactionPlan, bool),
    VerifiedVersion(ApprovedUpdatePlan),
    VerifiedRow(ApprovedUpdatePlan),
    VerifiedConservation(ApprovedUpdatePlan),
    CheckedConservation(ApprovedUpdatePlan),
    Outbox(ApprovedTransactionPlan),
    Update(ApprovedUpdatePlan),
    Tenant(ApprovedTenantPlan),
}
enum Transaction {
    Read(ReadTransactionPlan),
    Ordinary(OwnedTransactionPlan),
    Outbox(OwnedTransactionPlan),
    Update(OwnedTransactionPlan),
    Tenant(TenantTransactionPlan),
}
impl Approval {
    fn begin(&self, password: &Password) -> std::result::Result<Transaction, E> {
        match self {
            Self::InputRead(a)
            | Self::InputOptionalRead(a)
            | Self::InputRecordRead(a)
            | Self::InputNullableRecordRead(a) => {
                begin_read_plan(a, password).map(Transaction::Read)
            }
            Self::Ordinary(a)
            | Self::Input(a, _)
            | Self::InputVerified(a)
            | Self::InputVerifiedPair(a)
            | Self::InputRelational(a)
            | Self::Verified(a, _) => {
                begin_transaction_plan(a, password).map(Transaction::Ordinary)
            }
            Self::Outbox(a) => begin_transaction_plan(a, password).map(Transaction::Outbox),
            Self::Update(a)
            | Self::InputRelationalRow(a)
            | Self::InputRelationalTransfer(a)
            | Self::VerifiedVersion(a)
            | Self::VerifiedRow(a)
            | Self::VerifiedConservation(a)
            | Self::CheckedConservation(a) => {
                begin_update_plan(a, password).map(Transaction::Update)
            }
            Self::Tenant(a) => begin_tenant_plan(a, password).map(Transaction::Tenant),
        }
    }
    fn valid_profile(&self) -> bool {
        match self {
            Self::InputRead(_)
            | Self::InputOptionalRead(_)
            | Self::InputRecordRead(_)
            | Self::InputNullableRecordRead(_) => true,
            Self::Ordinary(a)
            | Self::Input(a, _)
            | Self::InputVerified(a)
            | Self::InputVerifiedPair(a)
            | Self::InputRelational(a)
            | Self::Verified(a, _) => !a.is_outbox(),
            Self::Outbox(a) => a.is_outbox(),
            Self::Update(_) => true,
            Self::InputRelationalRow(a)
            | Self::InputRelationalTransfer(a)
            | Self::VerifiedVersion(a)
            | Self::VerifiedRow(a)
            | Self::VerifiedConservation(a)
            | Self::CheckedConservation(a) => a.is_versioned(),
            Self::Tenant(_) => true,
        }
    }
    fn profile(&self) -> wire::Profile {
        match self {
            Self::Ordinary(_) => wire::Profile::Ordered,
            Self::InputVerified(_) => wire::Profile::InputVerified,
            Self::InputVerifiedPair(_) => wire::Profile::InputVerifiedPair,
            Self::InputRelational(_) => wire::Profile::InputRelational,
            Self::InputRelationalRow(_) => wire::Profile::InputRelationalRow,
            Self::InputRelationalTransfer(_) => wire::Profile::InputRelationalTransfer,
            Self::InputRead(_) => wire::Profile::InputRead,
            Self::InputOptionalRead(_) => wire::Profile::InputOptionalRead,
            Self::InputRecordRead(_) => wire::Profile::InputRecordRead,
            Self::InputNullableRecordRead(_) => wire::Profile::InputNullableRecordRead,
            Self::Input(_, true) => wire::Profile::InputComputed,
            Self::Input(_, false) => wire::Profile::Input,
            Self::VerifiedVersion(_) => wire::Profile::VerifiedVersion,
            Self::VerifiedRow(_) => wire::Profile::VerifiedRow,
            Self::VerifiedConservation(_) => wire::Profile::VerifiedConservation,
            Self::CheckedConservation(_) => wire::Profile::CheckedConservation,
            Self::Verified(_, pair) => {
                if *pair {
                    wire::Profile::VerifiedPair
                } else {
                    wire::Profile::Verified
                }
            }
            Self::Outbox(_) => wire::Profile::Outbox,
            Self::Update(a) => {
                if a.is_versioned() {
                    wire::Profile::Version
                } else {
                    wire::Profile::Update
                }
            }
            Self::Tenant(_) => wire::Profile::Tenant,
        }
    }
}
impl Transaction {
    fn lookup_next(&mut self, p: &[TypedValue]) -> std::result::Result<TypedValue, E> {
        match self {
            Self::Ordinary(t) | Self::Outbox(t) | Self::Update(t) => t.lookup_next(p),
            Self::Tenant(t) => t.lookup_next(p),
            Self::Read(t) => t.read_next(p),
        }
    }
    fn insert_next(&mut self, p: &[TypedValue]) -> std::result::Result<(), E> {
        match self {
            Self::Ordinary(t) | Self::Outbox(t) | Self::Update(t) => t.insert_next(p),
            Self::Tenant(t) => t.insert_next(p),
            Self::Read(t) => {
                let _ = t;
                Err(E::Begin {
                    cleanup_confirmed: false,
                })
            }
        }
    }
    fn commit(self) -> std::result::Result<PlanReceipt, E> {
        match self {
            Self::Ordinary(t) | Self::Outbox(t) | Self::Update(t) => t.commit(),
            Self::Tenant(t) => t.commit(),
            Self::Read(t) => t.commit(),
        }
    }
    fn rollback(self) -> std::result::Result<RollbackReceipt, E> {
        match self {
            Self::Ordinary(t) | Self::Outbox(t) | Self::Update(t) => t.rollback(),
            Self::Tenant(t) => t.rollback(),
            Self::Read(t) => t.rollback(),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChildFailure {
    Arithmetic,
    Precondition,
    Other,
}
fn cleanup(tx: Transaction, trap: ChildFailure) -> i32 {
    if tx.rollback().is_ok() {
        if trap == ChildFailure::Precondition {
            eprintln!("error[DB-017]: verified native calculation precondition rejected; rollback confirmed before any COMMIT (status 78; no automatic retry)");
            78
        } else if trap == ChildFailure::Arithmetic {
            eprintln!("error[DB-017]: native calculation arithmetic failure; rollback confirmed before any COMMIT (status 70; no automatic retry)");
            70
        } else {
            eprintln!("error[DB-017]: native phase/receipt failed; rollback confirmed before any COMMIT; do not retry automatically");
            89
        }
    } else {
        eprintln!("error[DB-017]: native phase/receipt failed; rollback unconfirmed; connection discarded; no COMMIT sent; do not retry automatically");
        89
    }
}
fn receive_or_cleanup(
    p: &mut Pipes,
    child: &mut ChildGuard,
    fp: &[u8; 32],
    step: usize,
    mask: &[bool; wire::WORDS],
    terminal: bool,
    allow_precondition: bool,
) -> std::result::Result<[u64; wire::WORDS], ChildFailure> {
    match p.receive(child, fp, step, mask, terminal) {
        Ok(w) => Ok(w),
        Err(ReceiveError::Eof) => Err(match wait_exit(child).ok() {
            Some(70) => ChildFailure::Arithmetic,
            Some(78)
                if allow_precondition
                    && matches!(
                        p.profile,
                        wire::Profile::Verified
                            | wire::Profile::VerifiedPair
                            | wire::Profile::VerifiedVersion
                            | wire::Profile::VerifiedRow
                            | wire::Profile::VerifiedConservation
                            | wire::Profile::CheckedConservation
                            | wire::Profile::InputVerified
                            | wire::Profile::InputVerifiedPair
                            | wire::Profile::InputRelational
                            | wire::Profile::InputRelationalRow
                            | wire::Profile::InputRelationalTransfer
                    ) =>
            {
                ChildFailure::Precondition
            }
            _ => ChildFailure::Other,
        }),
        Err(ReceiveError::Invalid) => Err(ChildFailure::Other),
    }
}
#[path = "conservation_checker.rs"]
mod conservation_checker;
use conservation_checker::RuntimeConservation;
#[path = "debit_checker.rs"]
mod debit_checker;
use debit_checker::{RuntimeDebit, RuntimeTransfer};
enum RuntimeCheck<'a> {
    Conservation(RuntimeConservation<'a>),
    Debit(RuntimeDebit<'a>),
    Transfer(RuntimeTransfer<'a>),
}
impl RuntimeCheck<'_> {
    fn observe(&mut self, step: usize, v: &TypedValue) -> std::result::Result<(), ()> {
        match self {
            Self::Conservation(r) => r.observe(step, v),
            Self::Debit(r) => r.observe(step, v),
            Self::Transfer(r) => r.observe(step, v),
        }
    }
    fn validate_cas(&mut self, step: usize, args: &[TypedValue]) -> std::result::Result<(), ()> {
        match self {
            Self::Conservation(r) => r.validate_cas(step, args),
            Self::Debit(r) => r.validate_cas(step, args),
            Self::Transfer(r) => r.validate_cas(step, args),
        }
    }
    fn applied(&mut self, step: usize) -> std::result::Result<(), ()> {
        match self {
            Self::Conservation(r) => r.applied(step),
            Self::Debit(r) => r.applied(step),
            Self::Transfer(r) => r.applied(step),
        }
    }
    fn complete(&self) -> bool {
        match self {
            Self::Conservation(r) => r.complete(),
            Self::Debit(r) => r.complete(),
            Self::Transfer(r) => r.complete(),
        }
    }
}

fn mismatch(
    tx: Transaction,
    p: &mut Pipes,
    child: &mut ChildGuard,
    fp: &[u8; 32],
    hash: &str,
    step: usize,
) -> i32 {
    let status = if tx.rollback().is_ok() {
        if p.profile == wire::Profile::InputRelationalTransfer {
            Status::RuntimeTransferMismatch
        } else if p.profile == wire::Profile::InputRelationalRow {
            Status::RuntimeDebitMismatch
        } else {
            Status::RuntimeConservationMismatch
        }
    } else {
        Status::RollbackUnconfirmed
    };
    terminal(p, child, fp, hash, step, status, None)
}
pub(super) fn run(
    child: &mut ChildGuard,
    fp: &[u8; 32],
    hash: &str,
    approved: &Approval,
    password: &Password,
    app: &OrderedApplication,
    static_args: Vec<Vec<Option<TypedValue>>>,
    native_input: Option<u64>,
    second_native_input: Option<u64>,
    debit_key: Option<TypedValue>,
    transfer_keys: Option<[TypedValue; 2]>,
) -> Result<i32> {
    let profile = wire::Profile::for_app(app);
    if profile != approved.profile() || !approved.valid_profile() {
        return Err(fail(
            "ordered authority/profile mismatch; no transaction dispatched",
        ));
    }
    if matches!(
        profile,
        wire::Profile::InputRead
            | wire::Profile::InputOptionalRead
            | wire::Profile::InputRecordRead
            | wire::Profile::InputNullableRecordRead
    ) && app.steps().iter().any(|s| s.kind() != OrderedKind::Lookup)
    {
        return Err(fail("read-only authority forbids mutations"));
    }
    if static_args.len() != app.steps().len()
        || static_args.iter().zip(app.steps()).any(|(args, step)| {
            args.len() != step.arguments().len()
                || args
                    .iter()
                    .zip(step.arguments())
                    .any(|(v, a)| v.is_some() == matches!(a, OrderedArgument::Slot(_)))
        })
    {
        return Err(fail(
            "ordered argument mask mismatch; no transaction dispatched",
        ));
    }
    for (index, word) in [
        (app.native_input(), native_input),
        (app.second_native_input(), second_native_input),
    ] {
        match (index, word) {
            (Some(i), Some(w)) => {
                let Scalar::Integer(ty) = app.inputs()[i].ty.scalar else {
                    return Err(fail("invalid native input type"));
                };
                if wire::integer_word(ty, w).is_none() {
                    return Err(fail("invalid native input word"));
                }
            }
            (None, None) => {}
            _ => return Err(fail("native input authority mismatch")),
        }
    }
    let mut runtime = match (
        app.input_transfer(),
        transfer_keys,
        app.input_debit(),
        debit_key,
    ) {
        (Some(spec), Some(keys), None, None) => Some(RuntimeCheck::Transfer(
            RuntimeTransfer::new(
                spec,
                keys,
                native_input.ok_or_else(|| fail("missing transfer amount"))?,
            )
            .map_err(|_| fail("transfer input row keys must be distinct"))?,
        )),
        (None, None, Some(spec), Some(key)) => Some(RuntimeCheck::Debit(RuntimeDebit::new(
            spec,
            key,
            native_input.ok_or_else(|| fail("missing debit amount"))?,
        ))),
        (None, None, None, None) => app
            .checked_conservation()
            .map(RuntimeConservation::new)
            .map(RuntimeCheck::Conservation),
        _ => return Err(fail("debit key authority mismatch")),
    };
    let mut p = Pipes::new_for(child, profile)?;
    if p.receive(child, fp, 0, &[false; wire::WORDS], false)
        .is_err()
    {
        return Err(fail(
            "invalid ordered begin request; no transaction dispatched",
        ));
    }
    let mut tx = match approved.begin(password) {
        Ok(t) => t,
        Err(e) => {
            return Ok(terminal(
                &mut p,
                child,
                fp,
                hash,
                0,
                operation_status(e, None),
                None,
            ))
        }
    };
    if p.send(fp, 0, Status::Ack, native_input.unwrap_or(0), false)
        .is_err()
    {
        return Ok(cleanup(tx, ChildFailure::Other));
    }
    if let Some(word) = second_native_input {
        if p.receive(child, fp, 256, &[false; wire::WORDS], false)
            .is_err()
            || p.send(fp, 256, Status::Ack, word, false).is_err()
        {
            return Ok(cleanup(tx, ChildFailure::Other));
        }
    }
    for (i, (step, statics)) in app.steps().iter().zip(static_args).enumerate() {
        let number = i + 1;
        let mut mask = [false; wire::WORDS];
        for (j, arg) in step.arguments().iter().enumerate() {
            mask[j] = matches!(arg, OrderedArgument::Slot(_))
        }
        let words = match receive_or_cleanup(
            &mut p,
            child,
            fp,
            number,
            &mask,
            false,
            app.phase_can_fail_precondition(number),
        ) {
            Ok(w) => w,
            Err(trap) => return Ok(cleanup(tx, trap)),
        };
        let mut args = Vec::with_capacity(step.parameters().len());
        for (j, (param, literal)) in step.parameters().iter().zip(statics).enumerate() {
            if let Some(v) = literal {
                args.push(v)
            } else {
                let Scalar::Integer(ty) = param.ty.scalar else {
                    return Ok(cleanup(tx, ChildFailure::Other));
                };
                let Some(value) = wire::integer_word(ty, words[j]) else {
                    return Ok(cleanup(tx, ChildFailure::Other));
                };
                let Ok(value) = super::value(&param.ty, value) else {
                    return Ok(cleanup(tx, ChildFailure::Other));
                };
                args.push(value)
            }
        }
        if runtime.as_ref().is_some_and(|r| match r {
            RuntimeCheck::Debit(r) => r.validate_key(number, &args).is_err(),
            RuntimeCheck::Transfer(r) => r.validate_key(number, &args).is_err(),
            _ => false,
        }) {
            {
                return Ok(mismatch(tx, &mut p, child, fp, hash, number));
            }
        }
        if app.is_nullable_record() && app.read_step_record(i) {
            let Transaction::Read(t) = &mut tx else {
                return Ok(cleanup(tx, ChildFailure::Other));
            };
            match t.read_nullable_record_next(&args) {
                Ok(row) => {
                    let shape = app.record_shape().expect("sealed nullable record");
                    let mut payload = [0; 6];
                    let mut n = 0;
                    if row.len() != shape.fields.len() {
                        return Ok(cleanup(tx, ChildFailure::Other));
                    }
                    for ((name, v), f) in row.iter().zip(&shape.fields) {
                        let Scalar::Integer(integer) = f.ty.scalar else {
                            return Ok(cleanup(tx, ChildFailure::Other));
                        };
                        if name != &f.name {
                            return Ok(cleanup(tx, ChildFailure::Other));
                        }
                        if f.nullable {
                            payload[n] = u64::from(v.is_some());
                            n += 1;
                        }
                        payload[n] = match v {
                            Some(v) => {
                                let Some(w) = super::word(v.value()).filter(|w| {
                                    wire::integer_word(integer, *w).is_some()
                                        && v.logical_type() == &f.ty
                                }) else {
                                    return Ok(cleanup(tx, ChildFailure::Other));
                                };
                                w
                            }
                            None if f.nullable => 0,
                            None => return Ok(cleanup(tx, ChildFailure::Other)),
                        };
                        n += 1;
                    }
                    if p.send_nullable_record(fp, number, payload).is_err() {
                        return Ok(cleanup(tx, ChildFailure::Other));
                    }
                    continue;
                }
                Err(e) => {
                    return Ok(terminal(
                        &mut p,
                        child,
                        fp,
                        hash,
                        number,
                        operation_status(e, Some(step.kind())),
                        None,
                    ))
                }
            }
        }
        if app.read_step_record(i) {
            let Transaction::Read(t) = &mut tx else {
                return Ok(cleanup(tx, ChildFailure::Other));
            };
            match t.read_record_next(&args) {
                Ok(row) => {
                    let shape = app.record_shape().expect("sealed record");
                    let mut payload = [0; 4];
                    if row.len() != shape.fields.len() {
                        return Ok(cleanup(tx, ChildFailure::Other));
                    }
                    for (j, ((name, v), f)) in row.iter().zip(&shape.fields).enumerate() {
                        let Scalar::Integer(integer) = f.ty.scalar else {
                            return Ok(cleanup(tx, ChildFailure::Other));
                        };
                        let Some(w) = super::word(v.value()).filter(|w| {
                            wire::integer_word(integer, *w).is_some()
                                && v.logical_type() == &f.ty
                                && name == &f.name
                        }) else {
                            return Ok(cleanup(tx, ChildFailure::Other));
                        };
                        payload[j] = w;
                    }
                    if p.send_record(fp, number, payload).is_err() {
                        return Ok(cleanup(tx, ChildFailure::Other));
                    }
                    continue;
                }
                Err(e) => {
                    return Ok(terminal(
                        &mut p,
                        child,
                        fp,
                        hash,
                        number,
                        operation_status(e, Some(step.kind())),
                        None,
                    ))
                }
            }
        }
        let payload = match step.kind() {
            OrderedKind::Lookup => match if app.read_step_optional(i) {
                if let Transaction::Read(t) = &mut tx {
                    t.read_optional_next(&args)
                } else {
                    return Ok(cleanup(tx, ChildFailure::Other));
                }
            } else {
                tx.lookup_next(&args).map(Some)
            } {
                Ok(None) => {
                    if !app.read_step_optional(i) {
                        return Ok(cleanup(tx, ChildFailure::Other));
                    }
                    if p.send(fp, number, Status::Absent, 0, false).is_err() {
                        return Ok(cleanup(tx, ChildFailure::Other));
                    }
                    continue;
                }
                Ok(Some(v)) => {
                    if runtime
                        .as_mut()
                        .is_some_and(|checker| checker.observe(number, &v).is_err())
                    {
                        return Ok(mismatch(tx, &mut p, child, fp, hash, number));
                    }
                    let ty = &app.slots()[step.result_slot().unwrap()];
                    let Scalar::Integer(integer) = ty.scalar else {
                        return Ok(cleanup(tx, ChildFailure::Other));
                    };
                    let Some(word) = super::word(v.value()).filter(|w| {
                        wire::integer_word(integer, *w).is_some() && v.logical_type() == ty
                    }) else {
                        return Ok(cleanup(tx, ChildFailure::Other));
                    };
                    word
                }
                Err(e) => {
                    return Ok(terminal(
                        &mut p,
                        child,
                        fp,
                        hash,
                        number,
                        operation_status(e, Some(step.kind())),
                        None,
                    ))
                }
            },
            OrderedKind::Insert => match tx.insert_next(&args) {
                Ok(()) => 0,
                Err(e) => {
                    return Ok(terminal(
                        &mut p,
                        child,
                        fp,
                        hash,
                        number,
                        operation_status(e, Some(step.kind())),
                        None,
                    ))
                }
            },
            OrderedKind::Enqueue => {
                let Transaction::Outbox(t) = &mut tx else {
                    return Ok(cleanup(tx, ChildFailure::Other));
                };
                match t.enqueue_next(&args) {
                    Ok(()) => 0,
                    Err(e) => {
                        return Ok(terminal(
                            &mut p,
                            child,
                            fp,
                            hash,
                            number,
                            operation_status(e, Some(step.kind())),
                            None,
                        ))
                    }
                }
            }
            OrderedKind::Update => {
                if runtime
                    .as_mut()
                    .is_some_and(|checker| checker.validate_cas(number, &args).is_err())
                {
                    return Ok(mismatch(tx, &mut p, child, fp, hash, number));
                }
                let Transaction::Update(t) = &mut tx else {
                    return Ok(cleanup(tx, ChildFailure::Other));
                };
                match t.update_next(&args) {
                    Ok(()) => {
                        if runtime
                            .as_mut()
                            .is_some_and(|checker| checker.applied(number).is_err())
                        {
                            return Ok(mismatch(tx, &mut p, child, fp, hash, number));
                        }
                        0
                    }
                    Err(e) => {
                        return Ok(terminal(
                            &mut p,
                            child,
                            fp,
                            hash,
                            number,
                            operation_status(e, Some(step.kind())),
                            None,
                        ))
                    }
                }
            }
        };
        if p.send(fp, number, Status::Ack, payload, false).is_err() {
            return Ok(cleanup(tx, ChildFailure::Other));
        }
    }
    let end = app.steps().len() + 1;
    let mut final_mask = [false; wire::WORDS];
    final_mask[0] = app.read_result().is_some();
    let final_words = match receive_or_cleanup(
        &mut p,
        child,
        fp,
        end,
        &final_mask,
        true,
        app.phase_can_fail_precondition(end),
    ) {
        Ok(w) => w,
        Err(trap) => return Ok(cleanup(tx, trap)),
    };
    let result = if let Some(slot) = app.read_result() {
        let ty = &app.slots()[slot];
        let Scalar::Integer(i) = ty.scalar else {
            return Ok(cleanup(tx, ChildFailure::Other));
        };
        let Some(n) = wire::integer_word(i, final_words[0]) else {
            return Ok(cleanup(tx, ChildFailure::Other));
        };
        Some((ty.name(), n))
    } else {
        None
    };
    if runtime.as_ref().is_some_and(|checker| !checker.complete()) {
        return Ok(mismatch(tx, &mut p, child, fp, hash, end));
    }
    let (status, counts) = match tx.commit() {
        Ok(r) => (
            Status::Committed,
            Some((
                r.lookups(),
                r.affected_rows(),
                r.business_inserts(),
                r.enqueued(),
                r.updated_rows(),
            )),
        ),
        Err(e) => (operation_status(e, None), None),
    };
    let exit = terminal(&mut p, child, fp, hash, end, status, counts);
    if exit == 0 && status == Status::Committed {
        if let Some((ty, n)) = result {
            println!("Read result {ty}: {n}");
        }
    }
    Ok(exit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    fn standin(bytes: &[u8], close: bool) -> ChildGuard {
        let literal = bytes
            .iter()
            .map(|b| format!("\\{:03o}", b))
            .collect::<String>();
        let script = format!(
            "printf '{literal}'; {} exec sleep 5",
            if close { "exec 1>&-;" } else { "" }
        );
        let child = ChildGuard(
            Command::new("sh")
                .args(["-c", &script])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        // When simulating premature EOF, establish that the peer really
        // closed its writing end before testing the protocol. Otherwise
        // the receiver may legitimately observe the complete frame before
        // the shell executes close, and the negative test is a race.
        if close {
            let fd = child.0.stdout.as_ref().unwrap().as_raw_fd();
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let mut p = PollFd {
                    fd,
                    events: 1,
                    revents: 0,
                };
                assert!(unsafe { poll(&mut p, 1, 0) } >= 0);
                if p.revents & 0x10 != 0 {
                    // POLLHUP
                    break;
                }
                assert!(Instant::now() < deadline, "test peer did not close stdout");
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        child
    }
    #[test]
    fn ordered_request_masks_exact_indices_and_commit_eof() {
        let fp = [8; 32];
        let zero = [0; wire::WORDS];
        let none = [false; wire::WORDS];
        let mut mask = none;
        mask[0] = true;
        mask[15] = true;
        let mut words = zero;
        words[0] = 7;
        words[15] = u64::MAX;
        for (step, w, m, terminal) in [
            (0, zero, none, false),
            (4, words, mask, false),
            (17, zero, none, true),
        ] {
            let mut c = standin(&wire::request(&fp, step, w), terminal);
            let mut p = Pipes::new(&mut c).unwrap();
            assert_eq!(p.receive(&mut c, &fp, step, &m, terminal).ok(), Some(w))
        }
        let mut extra = wire::request(&fp, 17, zero).to_vec();
        extra.push(1);
        let mut unused = words;
        unused[1] = 1;
        for (bytes, step, m, terminal, close) in [
            (wire::request(&fp, 5, words).to_vec(), 4, mask, false, false),
            (
                wire::request(&fp, 4, unused).to_vec(),
                4,
                mask,
                false,
                false,
            ),
            (wire::request(&fp, 4, words).to_vec(), 4, none, false, false),
            (
                wire::request(&[0; 32], 4, words).to_vec(),
                4,
                mask,
                false,
                false,
            ),
            (wire::request(&fp, 17, zero).to_vec(), 17, none, true, false),
            (wire::request(&fp, 4, words).to_vec(), 4, mask, false, true),
            (extra, 17, none, true, true),
            (vec![0; 12], 0, none, false, true),
        ] {
            let mut c = standin(&bytes, close);
            let mut p = Pipes::new(&mut c).unwrap();
            assert!(p.receive(&mut c, &fp, step, &m, terminal).is_err());
        }
    }
    #[test]
    fn tenant_frame_authority_and_unused_words_are_zero_and_profile_bound() {
        let fp = [9; 32];
        let zero = [0; wire::WORDS];
        let mut mask = [false; wire::WORDS];
        mask[3] = true;
        let mut dynamic = zero;
        dynamic[3] = 84;
        let mut c = standin(
            &wire::request_for(wire::Profile::Tenant, &fp, 2, dynamic),
            false,
        );
        let mut p = Pipes::new_for(&mut c, wire::Profile::Tenant).unwrap();
        assert_eq!(p.receive(&mut c, &fp, 2, &mask, false).ok(), Some(dynamic));
        let mut bad = dynamic;
        bad[0] = 1;
        let mut extra = wire::request_for(wire::Profile::Tenant, &fp, 4, zero).to_vec();
        extra.push(1);
        for (bytes, step, m, terminal, close) in [
            (
                wire::request_for(wire::Profile::Tenant, &fp, 2, bad).to_vec(),
                2,
                mask,
                false,
                false,
            ),
            (
                wire::request(&fp, 2, dynamic).to_vec(),
                2,
                mask,
                false,
                false,
            ),
            (
                wire::request_for(wire::Profile::Tenant, &fp, 3, dynamic).to_vec(),
                2,
                mask,
                false,
                false,
            ),
            (
                wire::request_for(wire::Profile::Tenant, &fp, 4, zero).to_vec(),
                4,
                [false; wire::WORDS],
                true,
                false,
            ),
            (extra, 4, [false; wire::WORDS], true, true),
        ] {
            let mut c = standin(&bytes, close);
            let mut p = Pipes::new_for(&mut c, wire::Profile::Tenant).unwrap();
            assert!(p.receive(&mut c, &fp, step, &m, terminal).is_err());
        }
        let e = E::TenantCatalog {
            reason: xeo_postgres::TenantCatalogError::Policy,
            rollback: R::Confirmed,
        };
        assert_eq!(operation_status(e, None), Status::CatalogRefused);
        let e = E::TenantCatalog {
            reason: xeo_postgres::TenantCatalogError::Policy,
            rollback: R::Unconfirmed,
        };
        assert_eq!(operation_status(e, None), Status::RollbackUnconfirmed);
    }
    #[test]
    fn ordered_status_protects_confirmed_vs_unknown() {
        use xeo_postgres::{PlanFailure, StepKind};
        let failure = PlanFailure {
            step: 4,
            expected: Some(StepKind::Insert),
            attempted: Some(StepKind::Insert),
            reason: F::SerializationFailure,
        };
        assert_eq!(
            operation_status(
                E::Operation {
                    failure,
                    rollback: R::Confirmed
                },
                Some(OrderedKind::Insert)
            ),
            Status::Serialization
        );
        assert_eq!(
            operation_status(
                E::Operation {
                    failure,
                    rollback: R::Unconfirmed
                },
                Some(OrderedKind::Insert)
            ),
            Status::RollbackUnconfirmed
        );
        assert_eq!(
            operation_status(E::CommitUnknown, None),
            Status::CommitUnknown
        );
    }
}

#[cfg(test)]
mod verified_exit_tests {
    use super::*;
    #[test]
    fn native_precondition_exit_is_recognized_only_in_verified_expected_phase() {
        for (profile, allowed, want) in [
            (wire::Profile::Verified, true, ChildFailure::Precondition),
            (
                wire::Profile::InputRelational,
                true,
                ChildFailure::Precondition,
            ),
            (wire::Profile::InputRelational, false, ChildFailure::Other),
            (
                wire::Profile::InputVerifiedPair,
                true,
                ChildFailure::Precondition,
            ),
            (wire::Profile::InputVerifiedPair, false, ChildFailure::Other),
            (
                wire::Profile::InputVerified,
                true,
                ChildFailure::Precondition,
            ),
            (wire::Profile::InputVerified, false, ChildFailure::Other),
            (wire::Profile::InputComputed, true, ChildFailure::Other),
            (
                wire::Profile::VerifiedPair,
                true,
                ChildFailure::Precondition,
            ),
            (wire::Profile::VerifiedPair, false, ChildFailure::Other),
            (
                wire::Profile::VerifiedVersion,
                true,
                ChildFailure::Precondition,
            ),
            (wire::Profile::VerifiedVersion, false, ChildFailure::Other),
            (wire::Profile::VerifiedRow, true, ChildFailure::Precondition),
            (wire::Profile::VerifiedRow, false, ChildFailure::Other),
            (
                wire::Profile::CheckedConservation,
                true,
                ChildFailure::Precondition,
            ),
            (
                wire::Profile::CheckedConservation,
                false,
                ChildFailure::Other,
            ),
            (
                wire::Profile::VerifiedConservation,
                true,
                ChildFailure::Precondition,
            ),
            (
                wire::Profile::VerifiedConservation,
                false,
                ChildFailure::Other,
            ),
            (wire::Profile::Verified, false, ChildFailure::Other),
            (wire::Profile::Ordered, true, ChildFailure::Other),
        ] {
            let mut child = ChildGuard(
                std::process::Command::new("sh")
                    .args(["-c", "exit 78"])
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .unwrap(),
            );
            let mut pipes = Pipes::new_for(&mut child, profile).unwrap();
            assert_eq!(
                receive_or_cleanup(
                    &mut pipes,
                    &mut child,
                    &[0; 32],
                    3,
                    &[false; wire::WORDS],
                    false,
                    allowed
                ),
                Err(want)
            );
        }
    }
}
