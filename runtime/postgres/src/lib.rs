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
        if schema.is_tenant_scoped() || schema.has_outbox() || schema.has_updates() {
            return Err(WriteError::Approval);
        }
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
        if schema.is_tenant_scoped() || schema.has_outbox() || schema.has_updates() {
            return Err(Error::Configuration);
        }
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
    UpdateBinding(Error),
    UpdateStatement(WriteReason),
    VersionConflictOrMissing,
    SerializationFailure,
    TenantMismatch,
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
/// Explicit operation kind in one position of an approved ordered plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepKind {
    Lookup,
    Insert,
    Enqueue,
    Update,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepSpec<'a> {
    Lookup(&'a str),
    Insert(&'a str),
    Enqueue(&'a str),
    Update(&'a str),
}
pub const MAX_TRANSACTION_STEPS: usize = 16;
#[derive(Clone)]
#[cfg_attr(not(feature = "libpq"), allow(dead_code))]
enum PlanStep {
    Read(xeo_compiler::db::Query),
    ReadOptional(xeo_compiler::db::Query),
    ReadRecord(xeo_compiler::db::Query),
    ReadNullableRecord(xeo_compiler::db::Query),
    Lookup(xeo_compiler::db::Lookup),
    Insert(xeo_compiler::db::Insert),
    Enqueue(xeo_compiler::db::Enqueue),
    Update(xeo_compiler::db::Update),
}
impl PlanStep {
    fn kind(&self) -> StepKind {
        match self {
            Self::Lookup(_)
            | Self::Read(_)
            | Self::ReadOptional(_)
            | Self::ReadRecord(_)
            | Self::ReadNullableRecord(_) => StepKind::Lookup,
            Self::Insert(_) => StepKind::Insert,
            Self::Enqueue(_) => StepKind::Enqueue,
            Self::Update(_) => StepKind::Update,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanApprovalError {
    Length,
    RequiresMixedKinds,
    RequiresFinalEnqueue,
    RequiresUpdateAndOther,
    UnknownStep { step: usize, kind: StepKind },
    Configuration,
}
/// Immutable ordered authority for 2..=16 checked plans; repeated names
/// are authorized only by their explicit positions. No arbitrary SQL or
/// later plan selection; not a source-level capability.
#[cfg_attr(not(feature = "libpq"), allow(dead_code))]
pub struct ApprovedTransactionPlan {
    endpoint: ApprovedLoopback,
    steps: Vec<PlanStep>,
    outbox_schema: Option<xeo_compiler::db::Schema>,
}
impl ApprovedTransactionPlan {
    pub fn new(
        port: u16,
        database: &str,
        role: &str,
        ca: &Path,
        schema: &xeo_compiler::db::Schema,
        specs: &[StepSpec<'_>],
    ) -> std::result::Result<Self, PlanApprovalError> {
        if schema.is_tenant_scoped() || schema.has_updates() {
            return Err(PlanApprovalError::Configuration);
        }
        let steps = resolve_plan_steps(schema, specs)?;
        let endpoint = ApprovedLoopback::new(port, database, role, ca)
            .map_err(|_| PlanApprovalError::Configuration)?;
        Ok(Self {
            endpoint,
            steps,
            outbox_schema: schema.has_outbox().then(|| schema.clone()),
        })
    }
    /// True only for a checked plan with a dedicated final enqueue.
    pub fn is_outbox(&self) -> bool {
        self.outbox_schema.is_some()
    }
    pub fn len(&self) -> usize {
        self.steps.len()
    }
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }
    /// 0-based review accessor; no mutation or arbitrary execution.
    pub fn step_kind(&self, index: usize) -> Option<StepKind> {
        self.steps.get(index).map(PlanStep::kind)
    }
}
fn resolve_plan_steps(
    schema: &xeo_compiler::db::Schema,
    specs: &[StepSpec<'_>],
) -> std::result::Result<Vec<PlanStep>, PlanApprovalError> {
    if !(2..=MAX_TRANSACTION_STEPS).contains(&specs.len()) {
        return Err(PlanApprovalError::Length);
    }
    let mut steps = Vec::with_capacity(specs.len());
    let mut lookup = false;
    let mut insert = false;
    let mut enqueue = 0;
    for (i, s) in specs.iter().enumerate() {
        let step = match *s {
            StepSpec::Lookup(name) => {
                lookup = true;
                PlanStep::Lookup(
                    schema
                        .lookups()
                        .iter()
                        .find(|p| p.name() == name)
                        .ok_or(PlanApprovalError::UnknownStep {
                            step: i + 1,
                            kind: StepKind::Lookup,
                        })?
                        .clone(),
                )
            }
            StepSpec::Insert(name) => {
                insert = true;
                PlanStep::Insert(
                    schema
                        .inserts()
                        .iter()
                        .find(|p| p.name() == name)
                        .ok_or(PlanApprovalError::UnknownStep {
                            step: i + 1,
                            kind: StepKind::Insert,
                        })?
                        .clone(),
                )
            }
            StepSpec::Enqueue(name) => {
                enqueue += 1;
                PlanStep::Enqueue(
                    schema
                        .enqueues()
                        .iter()
                        .find(|p| p.name() == name)
                        .ok_or(PlanApprovalError::UnknownStep {
                            step: i + 1,
                            kind: StepKind::Enqueue,
                        })?
                        .clone(),
                )
            }
            StepSpec::Update(_) => return Err(PlanApprovalError::Configuration),
        };
        steps.push(step);
    }
    if schema.has_outbox() {
        if !insert || enqueue != 1 || steps.last().map(PlanStep::kind) != Some(StepKind::Enqueue) {
            return Err(PlanApprovalError::RequiresFinalEnqueue);
        }
    } else if !lookup || !insert || enqueue != 0 {
        return Err(PlanApprovalError::RequiresMixedKinds);
    }

    Ok(steps)
}
/// Explicit immutable ordinary read-only authority. The public wrapper
/// exposes no mutation methods or generic transaction handle.
#[cfg_attr(not(feature = "libpq"), allow(dead_code))]
pub struct ApprovedReadPlan {
    endpoint: ApprovedLoopback,
    schema: xeo_compiler::db::Schema,
    steps: Vec<PlanStep>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadStepSpec<'a> {
    Required(&'a str),
    Optional(&'a str),
    Record(&'a str),
    NullableRecord(&'a str),
}
impl ApprovedReadPlan {
    pub fn new(
        port: u16,
        database: &str,
        role: &str,
        ca: &Path,
        schema: &xeo_compiler::db::Schema,
        names: &[&str],
    ) -> std::result::Result<Self, PlanApprovalError> {
        let specs = names
            .iter()
            .map(|n| ReadStepSpec::Required(n))
            .collect::<Vec<_>>();
        Self::with_cardinality(port, database, role, ca, schema, &specs)
    }
    pub fn with_cardinality(
        port: u16,
        database: &str,
        role: &str,
        ca: &Path,
        schema: &xeo_compiler::db::Schema,
        specs: &[ReadStepSpec<'_>],
    ) -> std::result::Result<Self, PlanApprovalError> {
        Self::read_mode(port, database, role, ca, schema, specs, false, false)
    }
    pub fn with_records(
        port: u16,
        database: &str,
        role: &str,
        ca: &Path,
        schema: &xeo_compiler::db::Schema,
        specs: &[ReadStepSpec<'_>],
    ) -> std::result::Result<Self, PlanApprovalError> {
        Self::read_mode(port, database, role, ca, schema, specs, true, false)
    }
    pub fn with_nullable_records(
        port: u16,
        database: &str,
        role: &str,
        ca: &Path,
        schema: &xeo_compiler::db::Schema,
        specs: &[ReadStepSpec<'_>],
    ) -> std::result::Result<Self, PlanApprovalError> {
        Self::read_mode(port, database, role, ca, schema, specs, true, true)
    }
    fn read_mode(
        port: u16,
        database: &str,
        role: &str,
        ca: &Path,
        schema: &xeo_compiler::db::Schema,
        specs: &[ReadStepSpec<'_>],
        records: bool,
        nullable: bool,
    ) -> std::result::Result<Self, PlanApprovalError> {
        if records
            && !specs.iter().any(|s| {
                if nullable {
                    matches!(s, ReadStepSpec::NullableRecord(_))
                } else {
                    matches!(s, ReadStepSpec::Record(_))
                }
            })
        {
            return Err(PlanApprovalError::Configuration);
        }
        if schema.is_tenant_scoped()
            || schema.has_outbox()
            || schema.has_versions()
            || schema.has_updates()
            || !schema.lookups().is_empty()
            || !schema.inserts().is_empty()
            || !schema.enqueues().is_empty()
            || schema.queries().is_empty()
            || schema.queries().iter().any(|q| {
                !q.at_most_one
                    || !(1..=if records { 4 } else { 1 }).contains(&q.projection.len())
                    || q.projection.iter().any(|p| {
                        (!nullable && p.nullable)
                            || !matches!(p.ty.scalar, xeo_compiler::db::Scalar::Integer(_))
                    })
            })
        {
            return Err(PlanApprovalError::Configuration);
        }
        if !(2..=MAX_TRANSACTION_STEPS).contains(&specs.len()) {
            return Err(PlanApprovalError::Length);
        }
        let mut steps = Vec::new();
        for (i, spec) in specs.iter().enumerate() {
            let (name, mode) = match spec {
                ReadStepSpec::Required(n) => (*n, 0),
                ReadStepSpec::Optional(n) if !records => (*n, 1),
                ReadStepSpec::Record(n) if records && !nullable => (*n, 2),
                ReadStepSpec::NullableRecord(n) if nullable => (*n, 3),
                _ => return Err(PlanApprovalError::Configuration),
            };
            let q = schema.queries().iter().find(|q| q.name == name).ok_or(
                PlanApprovalError::UnknownStep {
                    step: i + 1,
                    kind: StepKind::Lookup,
                },
            )?;
            let nulls = q.projection.iter().filter(|p| p.nullable).count();
            if (mode >= 2) != (q.projection.len() > 1)
                || if mode == 3 {
                    !(1..=2).contains(&nulls) || nulls == q.projection.len()
                } else {
                    nulls != 0
                }
            {
                return Err(PlanApprovalError::Configuration);
            }
            steps.push(if mode == 3 {
                PlanStep::ReadNullableRecord(q.clone())
            } else if mode == 2 {
                PlanStep::ReadRecord(q.clone())
            } else if mode == 1 {
                PlanStep::ReadOptional(q.clone())
            } else {
                PlanStep::Read(q.clone())
            });
        }
        let endpoint = ApprovedLoopback::new(port, database, role, ca)
            .map_err(|_| PlanApprovalError::Configuration)?;
        Ok(Self {
            endpoint,
            schema: schema.clone(),
            steps,
        })
    }
    pub fn len(&self) -> usize {
        self.steps.len()
    }
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }
}
/// Explicit separate authority for fixed ordinary UPDATE-bearing plans.
#[cfg_attr(not(feature = "libpq"), allow(dead_code))]
pub struct ApprovedUpdatePlan {
    endpoint: ApprovedLoopback,
    schema: xeo_compiler::db::Schema,
    steps: Vec<PlanStep>,
    update_columns: std::collections::BTreeSet<(String, String)>,
}
impl ApprovedUpdatePlan {
    pub fn new(
        port: u16,
        database: &str,
        role: &str,
        ca: &Path,
        schema: &xeo_compiler::db::Schema,
        specs: &[StepSpec<'_>],
    ) -> std::result::Result<Self, PlanApprovalError> {
        if !schema.has_updates() || schema.has_outbox() || schema.is_tenant_scoped() {
            return Err(PlanApprovalError::Configuration);
        }
        if !(2..=MAX_TRANSACTION_STEPS).contains(&specs.len()) {
            return Err(PlanApprovalError::Length);
        }
        let mut steps = Vec::new();
        let mut columns = std::collections::BTreeSet::new();
        let mut other = false;
        for (i, spec) in specs.iter().enumerate() {
            let missing = |kind| PlanApprovalError::UnknownStep { step: i + 1, kind };
            let step = match *spec {
                StepSpec::Lookup(name) => {
                    other = true;
                    PlanStep::Lookup(
                        schema
                            .lookups()
                            .iter()
                            .find(|p| p.name() == name)
                            .ok_or_else(|| missing(StepKind::Lookup))?
                            .clone(),
                    )
                }
                StepSpec::Insert(name) => {
                    other = true;
                    PlanStep::Insert(
                        schema
                            .inserts()
                            .iter()
                            .find(|p| p.name() == name)
                            .ok_or_else(|| missing(StepKind::Insert))?
                            .clone(),
                    )
                }
                StepSpec::Update(name) => {
                    let p = schema
                        .updates()
                        .iter()
                        .find(|p| p.name() == name)
                        .ok_or_else(|| missing(StepKind::Update))?;
                    for (field, _) in p.assignments() {
                        columns.insert((p.table().to_owned(), field.clone()));
                    }
                    if let Some((field, _)) = p.version_predicate() {
                        columns.insert((p.table().to_owned(), field.clone()));
                    }
                    PlanStep::Update(p.clone())
                }
                StepSpec::Enqueue(_) => return Err(PlanApprovalError::Configuration),
            };
            steps.push(step);
        }
        if !other || columns.is_empty() {
            return Err(PlanApprovalError::RequiresUpdateAndOther);
        }
        let endpoint = ApprovedLoopback::new(port, database, role, ca)
            .map_err(|_| PlanApprovalError::Configuration)?;
        Ok(Self {
            endpoint,
            schema: schema.clone(),
            steps,
            update_columns: columns,
        })
    }
    pub fn is_versioned(&self) -> bool {
        self.schema.has_versions()
    }
    pub fn len(&self) -> usize {
        self.steps.len()
    }
    pub fn step_kind(&self, index: usize) -> Option<StepKind> {
        self.steps.get(index).map(PlanStep::kind)
    }
}
/// Explicit trusted host assertion that the caller has authorized this UUID.
/// This constructor does not authenticate an application user.
pub struct AuthorizedTenant {
    uuid: [u8; 16],
}
impl AuthorizedTenant {
    pub fn new(uuid: [u8; 16]) -> Self {
        Self { uuid }
    }
    pub fn role_name(&self) -> String {
        use std::fmt::Write;
        let mut role = String::from("xeo_tenant_");
        for b in self.uuid {
            write!(role, "{b:02x}").unwrap()
        }
        role
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantCatalogError {
    ServerVersion,
    Role,
    Privilege,
    Table,
    Column,
    Policy,
    Constraint,
    Index,
    CatalogQuery,
}
/// Trusted host approval of a tenant-only exact ordered plan. The database
/// role is always derived from this authorized UUID; no override is accepted.
#[cfg_attr(not(feature = "libpq"), allow(dead_code))]
pub struct ApprovedTenantPlan {
    endpoint: ApprovedLoopback,
    uuid: [u8; 16],
    schema: xeo_compiler::db::Schema,
    steps: Vec<PlanStep>,
}
impl ApprovedTenantPlan {
    pub fn new(
        port: u16,
        database: &str,
        ca: &Path,
        tenant: &AuthorizedTenant,
        schema: &xeo_compiler::db::Schema,
        specs: &[StepSpec<'_>],
    ) -> std::result::Result<Self, PlanApprovalError> {
        if !schema.is_tenant_scoped() || schema.has_outbox() || schema.has_updates() {
            return Err(PlanApprovalError::Configuration);
        }
        let steps = resolve_plan_steps(schema, specs)?;
        if steps.iter().any(|p| match p {
            PlanStep::Lookup(q) => q.tenant_parameter().is_none(),
            PlanStep::Insert(q) => q.tenant_parameter().is_none(),
            PlanStep::Enqueue(_)
            | PlanStep::Update(_)
            | PlanStep::Read(_)
            | PlanStep::ReadOptional(_)
            | PlanStep::ReadRecord(_)
            | PlanStep::ReadNullableRecord(_) => true,
        }) {
            return Err(PlanApprovalError::Configuration);
        }
        let endpoint = ApprovedLoopback::new(port, database, &tenant.role_name(), ca)
            .map_err(|_| PlanApprovalError::Configuration)?;
        Ok(Self {
            endpoint,
            uuid: tenant.uuid,
            schema: schema.clone(),
            steps,
        })
    }
    pub fn len(&self) -> usize {
        self.steps.len()
    }
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }
    pub fn step_kind(&self, i: usize) -> Option<StepKind> {
        self.steps.get(i).map(PlanStep::kind)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanFailure {
    /// One-based failing operation position. An extra operation is len+1.
    pub step: usize,
    pub expected: Option<StepKind>,
    /// None identifies a resolution-time integrity error.
    pub attempted: Option<StepKind>,
    pub reason: MixedFailure,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanError {
    Connect(Error),
    Begin {
        cleanup_confirmed: bool,
    },
    Operation {
        failure: PlanFailure,
        rollback: RollbackCertainty,
    },
    RollbackOnly {
        failure: PlanFailure,
        rollback: RollbackCertainty,
    },
    Incomplete {
        completed: usize,
        expected: usize,
        rollback: RollbackCertainty,
    },
    TenantCatalog {
        reason: TenantCatalogError,
        rollback: RollbackCertainty,
    },
    ExplicitRollbackFailed,
    CommitUnknown,
}
impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PostgreSQL ordered transaction failed: {:?}", self)
    }
}
impl std::error::Error for PlanError {}
/// Receipt issued only after actual successful COMMIT acknowledgement.
pub struct PlanReceipt {
    lookups: usize,
    inserts: usize,
    enqueues: usize,
    updates: usize,
    recycled: bool,
}
impl PlanReceipt {
    pub fn lookups(&self) -> usize {
        self.lookups
    }
    /// Total successful row mutations, including committed enqueue and UPDATE rows.
    pub fn affected_rows(&self) -> usize {
        self.inserts + self.enqueues + self.updates
    }
    pub fn business_inserts(&self) -> usize {
        self.inserts
    }
    pub fn enqueued(&self) -> usize {
        self.enqueues
    }
    pub fn updated_rows(&self) -> usize {
        self.updates
    }

    /// True only if the already confirmed transaction's connection passed
    /// the pool reset gate and was returned to the idle queue.
    pub fn connection_recycled(&self) -> bool {
        self.recycled
    }
    pub fn completed(&self) -> usize {
        self.lookups + self.inserts + self.enqueues + self.updates
    }
}
/// Bounded local synchronous pool policy. No minimum idle connections or
/// automatic retry. All durations are monotonic, finite and explicit.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(not(feature = "libpq"), allow(dead_code))]
pub struct PoolConfig {
    max_connections: usize,
    max_pending: usize,
    acquire_timeout: std::time::Duration,
    idle_timeout: std::time::Duration,
    max_lifetime: std::time::Duration,
}
impl PoolConfig {
    pub fn new(
        max_connections: usize,
        max_pending: usize,
        acquire_timeout: std::time::Duration,
        idle_timeout: std::time::Duration,
        max_lifetime: std::time::Duration,
    ) -> std::result::Result<Self, PoolError> {
        use std::time::Duration;
        let minimum = Duration::from_millis(1);
        let max = Duration::from_secs(24 * 60 * 60);
        if !(1..=8).contains(&max_connections)
            || max_pending > 64
            || acquire_timeout < minimum
            || acquire_timeout > Duration::from_secs(30)
            || idle_timeout < minimum
            || max_lifetime < minimum
            || idle_timeout > max_lifetime
            || max_lifetime > max
        {
            return Err(PoolError::Configuration);
        }
        Ok(Self {
            max_connections,
            max_pending,
            acquire_timeout,
            idle_timeout,
            max_lifetime,
        })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolError {
    Configuration,
    Closed,
    QueueFull,
    Timeout,
    Transaction(PlanError),
}
impl fmt::Display for PoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PostgreSQL tenant pool failed: {:?}", self)
    }
}
impl std::error::Error for PoolError {}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolStats {
    pub total: usize,
    pub idle: usize,
    pub leased: usize,
    pub connecting: usize,
    pub closing: usize,
    pub pending: usize,
    pub closed: bool,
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
    begin_read_insert, begin_read_plan, begin_tenant_plan, begin_transaction_plan,
    begin_update_plan, begin_write, migrate, migration_status, read, write_pair, ApprovedMigration,
    MigrationError, MigrationFailure, MigrationReceipt, OwnedTransactionPlan,
    ReadInsertTransaction, ReadTransactionPlan, TenantPool, TenantTransactionPlan,
    WriteTransaction,
};

#[cfg(feature = "libpq")]
pub use native::{
    acknowledge, claim, ApprovedDispatcher, Claim, ClaimOutcome, DeliveryError, DeliveryFailure,
    DeliveryReceipt,
};
#[cfg(test)]
mod tests {
    use super::*;
    use xeo_compiler::db::parse_schema;
    fn schema() -> xeo_compiler::db::Schema {
        parse_schema("import std.db type Id=distinct UUID @table(\"t\") model T{@primary id:Id v:UInt8 n:UInt64 text:String flag:Bool}").unwrap()
    }
    #[test]
    fn pool_configuration_is_bounded_and_finite() {
        use std::time::Duration as D;
        let valid = |m, p, a, i, l| {
            PoolConfig::new(
                m,
                p,
                D::from_millis(a),
                D::from_millis(i),
                D::from_millis(l),
            )
        };
        assert!(valid(1, 0, 1, 1, 1).is_ok());
        assert!(valid(8, 64, 30000, 86400000, 86400000).is_ok());
        for (m, p, a, i, l) in [
            (0, 1, 1, 1, 1),
            (9, 1, 1, 1, 1),
            (1, 65, 1, 1, 1),
            (1, 1, 0, 1, 1),
            (1, 1, 30001, 1, 1),
            (1, 1, 1, 0, 1),
            (1, 1, 1, 2, 1),
            (1, 1, 1, 1, 86400001),
        ] {
            assert!(matches!(
                valid(m, p, a, i, l),
                Err(PoolError::Configuration)
            ))
        }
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
    #[test]
    fn ordered_approval_bounds_kind_identity_and_snapshot() {
        use PlanApprovalError as A;
        use StepSpec::*;
        let source = include_str!("../../../examples/postgresql_transaction_plan/ledger.xeo");
        let schema = parse_schema(source).unwrap();
        // Only approval metadata inspected: no certificate parsing or network.
        let folder = std::env::temp_dir().join(format!("xeo-plan-approval-{}", std::process::id()));
        std::fs::create_dir(&folder).unwrap();
        let path = folder.join("ca");
        std::fs::write(&path, b"not a real CA; approval-only test").unwrap();
        let path = path.canonicalize().unwrap();
        let approve = |steps: &[StepSpec<'_>]| {
            ApprovedTransactionPlan::new(55433, "fixture", "writer", &path, &schema, steps)
        };
        assert!(matches!(approve(&[]), Err(A::Length)));
        assert!(matches!(approve(&[Lookup("obtain_rate")]), Err(A::Length)));
        assert!(matches!(
            approve(&[Lookup("obtain_rate"); 17]),
            Err(A::Length)
        ));
        assert!(matches!(
            approve(&[Lookup("obtain_rate"), Lookup("obtain_rate")]),
            Err(A::RequiresMixedKinds)
        ));
        assert!(matches!(
            approve(&[Insert("add_invoice"), Insert("add_journal")]),
            Err(A::RequiresMixedKinds)
        ));
        assert!(matches!(
            approve(&[Lookup("add_invoice"), Insert("add_journal")]),
            Err(A::UnknownStep {
                step: 1,
                kind: StepKind::Lookup
            })
        ));
        assert!(matches!(
            approve(&[Lookup("obtain_rate"), Insert("obtain_invoice")]),
            Err(A::UnknownStep {
                step: 2,
                kind: StepKind::Insert
            })
        ));
        let mut specs = vec![Lookup("obtain_rate"); 15];
        specs.push(Insert("add_invoice"));
        let p = approve(&specs).unwrap();
        assert_eq!(p.len(), 16);
        assert!(!p.is_empty());
        assert_eq!(p.step_kind(0), Some(StepKind::Lookup));
        assert_eq!(p.step_kind(15), Some(StepKind::Insert));
        assert_eq!(p.step_kind(16), None);
        // Names and plan positions are frozen irrespective of caller changes.
        specs[0] = Insert("add_journal");
        assert_eq!(p.step_kind(0), Some(StepKind::Lookup));
        // Prove exact private plan snapshots, including repeated positions.
        match (&p.steps[0], &p.steps[14], &p.steps[15]) {
            (PlanStep::Lookup(a), PlanStep::Lookup(b), PlanStep::Insert(c)) => {
                assert_eq!(a.name(), "obtain_rate");
                assert_eq!(a.sql(), b.sql());
                assert_eq!(c.name(), "add_invoice")
            }
            _ => panic!("wrong ordered snapshot"),
        }
        drop(schema);
        assert_eq!(p.step_kind(15), Some(StepKind::Insert));
        std::fs::remove_dir_all(folder).unwrap();
    }
    #[test]
    fn tenant_schema_denied_by_all_generic_mutation_approvals() {
        let s = parse_schema(include_str!(
            "../../../examples/postgresql_tenant_schema/billing.xeo"
        ))
        .unwrap();
        // Fail before opening CA or network; schema-only tenant definitions
        // cannot be converted into an ordinary generic transaction approval.
        let unusable = Path::new("/nonexistent-xeo-tenant-ca");
        assert!(matches!(
            ApprovedWritePair::new(55433, "fixture", "writer", unusable, &s, "first", "second"),
            Err(WriteError::Approval)
        ));
        assert!(matches!(
            ApprovedReadInsert::new(55433, "fixture", "writer", unusable, &s, "lookup", "insert"),
            Err(Error::Configuration)
        ));
        assert!(matches!(
            ApprovedTransactionPlan::new(
                55433,
                "fixture",
                "writer",
                unusable,
                &s,
                &[StepSpec::Lookup("lookup"), StepSpec::Insert("insert")]
            ),
            Err(PlanApprovalError::Configuration)
        ));
    }
    #[test]
    fn tenant_runtime_approval_exact_authorized_role_and_distinct_generic_denial() {
        let s = parse_schema(include_str!(
            "../../../examples/postgresql_tenant_runtime/billing.xeo"
        ))
        .unwrap();
        let tenant = AuthorizedTenant::new([0xab; 16]);
        assert_eq!(
            tenant.role_name(),
            format!("xeo_tenant_{}", "ab".repeat(16))
        );
        let path = std::env::temp_dir().join(format!("xeo-tenant-approval-{}", std::process::id()));
        std::fs::write(&path, b"not CA; approval-only").unwrap();
        let ca = path.canonicalize().unwrap();
        let specs = [
            StepSpec::Lookup("find_customer"),
            StepSpec::Insert("add_customer"),
        ];
        let a = ApprovedTenantPlan::new(55433, "fixture", &ca, &tenant, &s, &specs).unwrap();
        assert_eq!(a.endpoint.role, tenant.role_name());
        assert_eq!(a.len(), 2);
        assert_eq!(a.step_kind(0), Some(StepKind::Lookup));
        assert_eq!(a.step_kind(1), Some(StepKind::Insert));
        assert!(matches!(
            ApprovedTransactionPlan::new(55433, "fixture", "writer", &ca, &s, &specs),
            Err(PlanApprovalError::Configuration)
        ));
        assert!(matches!(
            ApprovedReadInsert::new(
                55433,
                "fixture",
                "writer",
                &ca,
                &s,
                "find_customer",
                "add_customer"
            ),
            Err(Error::Configuration)
        ));
        assert!(matches!(
            ApprovedWritePair::new(
                55433,
                "fixture",
                "writer",
                &ca,
                &s,
                "add_customer",
                "add_invoice"
            ),
            Err(WriteError::Approval)
        ));
        assert!(matches!(
            ApprovedTenantPlan::new(
                55433,
                "fixture",
                &ca,
                &tenant,
                &s,
                &[
                    StepSpec::Lookup("find_customer"),
                    StepSpec::Insert("unknown")
                ]
            ),
            Err(PlanApprovalError::UnknownStep {
                step: 2,
                kind: StepKind::Insert
            })
        ));
        let old = parse_schema(include_str!(
            "../../../examples/postgresql_mixed_transaction/rates.xeo"
        ))
        .unwrap();
        assert!(matches!(
            ApprovedTenantPlan::new(
                55433,
                "fixture",
                &ca,
                &tenant,
                &old,
                &[
                    StepSpec::Lookup("obtain_rate"),
                    StepSpec::Insert("add_invoice")
                ]
            ),
            Err(PlanApprovalError::Configuration)
        ));
        std::fs::remove_file(ca).unwrap();
    }
    #[cfg(feature = "libpq")]
    #[test]
    fn tenant_schema_generic_read_denied_before_connection() {
        let s = parse_schema(include_str!(
            "../../../examples/postgresql_tenant_schema/billing.xeo"
        ))
        .unwrap();
        // The generic endpoint approval alone confers no tenant privileges;
        // no network can be reached because schema is rejected first.
        let ca = std::env::temp_dir().join(format!("xeo-tenant-no-ca-{}", std::process::id()));
        std::fs::write(&ca, b"not a CA; before-connect rejection").unwrap();
        let ca = ca.canonicalize().unwrap();
        let approved = ApprovedLoopback::new(1, "fixture", "writer", &ca).unwrap();
        let pass = Password::new(b"fixture").unwrap();
        assert!(matches!(
            read(&approved, &pass, &s, "lookup", &[]),
            Err(Error::Configuration)
        ));
        std::fs::remove_file(ca).unwrap();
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

#[cfg(test)]
mod outbox_approval_tests {
    use super::*;
    use xeo_compiler::db::parse_schema;
    #[test]
    fn outbox_approval_requires_business_insert_and_exact_final_enqueue() {
        use StepSpec::*;
        let schema = parse_schema(include_str!(
            "../../../examples/postgresql_outbox/billing.xeo"
        ))
        .unwrap();
        let ca =
            std::env::temp_dir().join(format!("xeo-outbox-approval-ca-{}", std::process::id()));
        std::fs::write(&ca, "fixture").unwrap();
        let approve = |steps: &[StepSpec<'_>]| {
            ApprovedTransactionPlan::new(1, "testdb", "outbox_writer", &ca, &schema, steps)
        };
        let a = approve(&[Insert("add_invoice"), Enqueue("publish_invoice")]).unwrap();
        assert_eq!(a.step_kind(0), Some(StepKind::Insert));
        assert_eq!(a.step_kind(1), Some(StepKind::Enqueue));
        assert!(a.outbox_schema.is_some());
        assert!(approve(&[
            Insert("add_invoice"),
            Lookup("obtain_invoice"),
            Enqueue("publish_invoice")
        ])
        .is_ok());
        for steps in [
            vec![Lookup("obtain_invoice"), Enqueue("publish_invoice")],
            vec![Enqueue("publish_invoice"), Insert("add_invoice")],
            vec![Insert("add_invoice"), Lookup("obtain_invoice")],
            vec![
                Insert("add_invoice"),
                Enqueue("publish_invoice"),
                Enqueue("publish_invoice"),
            ],
            vec![Insert("add_invoice"), Insert("publish_invoice")],
            vec![Insert("add_invoice"), Enqueue("add_invoice")],
        ] {
            assert!(approve(&steps).is_err(), "{steps:?}");
        }
        assert!(matches!(
            ApprovedWritePair::new(
                1,
                "testdb",
                "outbox_writer",
                &ca,
                &schema,
                "add_invoice",
                "publish_invoice"
            ),
            Err(WriteError::Approval)
        ));
        assert!(matches!(
            ApprovedReadInsert::new(
                1,
                "testdb",
                "outbox_writer",
                &ca,
                &schema,
                "obtain_invoice",
                "add_invoice"
            ),
            Err(Error::Configuration)
        ));
        assert!(matches!(
            ApprovedTenantPlan::new(
                1,
                "testdb",
                &ca,
                &AuthorizedTenant::new([0; 16]),
                &schema,
                &[Insert("add_invoice"), Enqueue("publish_invoice")]
            ),
            Err(PlanApprovalError::Configuration)
        ));
        let mut steps = vec![Insert("add_invoice"); 15];
        steps.push(Enqueue("publish_invoice"));
        assert!(approve(&steps).is_ok());
        steps.insert(0, Insert("add_invoice"));
        assert!(matches!(approve(&steps), Err(PlanApprovalError::Length)));
        std::fs::remove_file(ca).unwrap();
    }
}

#[cfg(test)]
mod update_approval_tests {
    use super::*;
    use StepSpec::*;
    #[test]
    fn separate_update_authority_and_exact_approved_set_union() {
        let s = xeo_compiler::db::parse_schema(include_str!(
            "../../../examples/postgresql_update/billing.xeo"
        ))
        .unwrap();
        let ca = std::env::temp_dir().join(format!("xeo-update-approval-{}", std::process::id()));
        std::fs::write(&ca, "fixture").unwrap();
        let approve = |steps: &[StepSpec<'_>]| {
            ApprovedUpdatePlan::new(1, "testdb", "updater", &ca, &s, steps)
        };
        let a = approve(&[
            Lookup("obtain_invoice"),
            Update("revise_invoice"),
            Update("revise_number"),
        ])
        .unwrap();
        assert_eq!(a.len(), 3);
        assert_eq!(a.step_kind(1), Some(StepKind::Update));
        assert_eq!(
            a.update_columns.iter().cloned().collect::<Vec<_>>(),
            [
                ("invoices".into(), "cents".into()),
                ("invoices".into(), "number".into())
            ]
        );
        let a = approve(&[
            Update("revise_invoice"),
            Update("revise_invoice"),
            Lookup("obtain_invoice"),
        ])
        .unwrap();
        assert_eq!(a.update_columns.len(), 1);
        for steps in [
            vec![Lookup("obtain_invoice"), Insert("add_invoice")],
            vec![Update("revise_invoice"), Update("revise_number")],
            vec![Update("add_invoice"), Lookup("obtain_invoice")],
            vec![Insert("add_invoice"), Enqueue("revise_invoice")],
        ] {
            assert!(approve(&steps).is_err());
        }
        assert!(matches!(
            ApprovedTransactionPlan::new(
                1,
                "testdb",
                "updater",
                &ca,
                &s,
                &[Lookup("obtain_invoice"), Update("revise_invoice")]
            ),
            Err(PlanApprovalError::Configuration)
        ));
        assert!(matches!(
            ApprovedWritePair::new(
                1,
                "testdb",
                "updater",
                &ca,
                &s,
                "add_invoice",
                "revise_invoice"
            ),
            Err(WriteError::Approval)
        ));
        assert!(matches!(
            ApprovedReadInsert::new(
                1,
                "testdb",
                "updater",
                &ca,
                &s,
                "obtain_invoice",
                "add_invoice"
            ),
            Err(Error::Configuration)
        ));
        let mut many = vec![Update("revise_invoice"); 15];
        many.push(Lookup("obtain_invoice"));
        assert!(approve(&many).is_ok());
        many.push(Lookup("obtain_invoice"));
        assert!(matches!(approve(&many), Err(PlanApprovalError::Length)));
        std::fs::remove_file(ca).unwrap();
    }
}
