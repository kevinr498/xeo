//! Explicit ordinary or tenant-scoped PostgreSQL migration; never application authority.
//! A trusted host approves compiler-sealed schemas and exact reviewed digests.
use super::*;
use tenant_catalog::{one, rows};
use xeo_compiler::db::{migration::compare, Schema};
type C = TenantCatalogError;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationFailure {
    Begin,
    Busy,
    Catalog(C),
    History,
    Stale,
    Statement,
    HistoryAppend,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationError {
    Approval,
    Connect(Error),
    Failed {
        reason: MigrationFailure,
        rollback: RollbackCertainty,
    },
    CommitUnknown,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationReceipt {
    Applied,
    AlreadyApplied,
    Ready,
}
/// Separate explicit host approval. SQL is derived only from sealed schemas.
pub struct ApprovedMigration {
    endpoint: ApprovedLoopback,
    old: Schema,
    new: Schema,
    old_hash: String,
    new_hash: String,
    plan_hash: String,
    sql_hash: String,
    statements: Vec<CString>,
}
fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
// Same established host sha256sum utility used by offline artifact generation.
// This is a trusted CLI/runtime operation, never an application capability.
fn hash(data: &[u8]) -> std::result::Result<String, MigrationError> {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let mut child = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| MigrationError::Approval)?;
    let write = child
        .stdin
        .take()
        .ok_or(MigrationError::Approval)?
        .write_all(data);
    let output = child
        .wait_with_output()
        .map_err(|_| MigrationError::Approval)?;
    write.map_err(|_| MigrationError::Approval)?;
    let hash = std::str::from_utf8(&output.stdout)
        .ok()
        .and_then(|s| s.split_whitespace().next())
        .ok_or(MigrationError::Approval)?;
    if !output.status.success() || !digest(hash) {
        return Err(MigrationError::Approval);
    }
    Ok(hash.to_owned())
}
impl ApprovedMigration {
    pub fn new(
        port: u16,
        database: &str,
        role: &str,
        ca: &Path,
        old: &Schema,
        new: &Schema,
        old_hash: &str,
        new_hash: &str,
        plan_hash: &str,
        sql_hash: &str,
    ) -> std::result::Result<Self, MigrationError> {
        if old.has_updates()
            || new.has_updates()
            || old.has_outbox()
            || new.has_outbox()
            || old.is_tenant_scoped() != new.is_tenant_scoped()
            || role.starts_with("xeo_tenant_")
            || old_hash == new_hash
            || ![old_hash, new_hash, plan_hash, sql_hash]
                .into_iter()
                .all(digest)
        {
            return Err(MigrationError::Approval);
        }
        let diff = compare(old, new);
        let sql = diff.sql().ok_or(MigrationError::Approval)?;
        if hash(old.snapshot_json().as_bytes())? != old_hash
            || hash(new.snapshot_json().as_bytes())? != new_hash
            || hash(sql.as_bytes())? != sql_hash
            || plan_hash == "0".repeat(64)
        {
            return Err(MigrationError::Approval);
        }

        // The private compiler generator emits one statement per line.
        let statements = sql
            .lines()
            .filter(|s| s.starts_with("ALTER TABLE "))
            .map(|s| CString::new(s).map_err(|_| MigrationError::Approval))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let lines = sql.lines().count();
        if statements.is_empty() || lines != statements.len() + 4 {
            return Err(MigrationError::Approval);
        }
        let endpoint = ApprovedLoopback::new(port, database, role, ca)
            .map_err(|_| MigrationError::Approval)?;
        Ok(Self {
            endpoint,
            old: old.clone(),
            new: new.clone(),
            old_hash: old_hash.into(),
            new_hash: new_hash.into(),
            plan_hash: plan_hash.into(),
            sql_hash: sql_hash.into(),
            statements,
        })
    }
}
fn command(c: &Connection, sql: &CStr, tag: &[u8]) -> std::result::Result<(), MigrationFailure> {
    if c.status() != PQTRANS_INTRANS {
        return Err(MigrationFailure::Statement);
    }
    let r = Reply(
        NonNull::new(unsafe { PQexec(c.ptr(), sql.as_ptr()) })
            .ok_or(MigrationFailure::Statement)?,
    );
    if unsafe { PQresultStatus(r.0.as_ptr()) } != PGRES_COMMAND_OK
        || !equal(unsafe { PQcmdStatus(r.0.as_ptr()) }, tag)
        || c.status() != PQTRANS_INTRANS
    {
        return Err(MigrationFailure::Statement);
    }
    Ok(())
}
fn lock(c: &Connection, table: &str, read_only: bool) -> std::result::Result<(), MigrationFailure> {
    let sql = CString::new(format!(
        "LOCK TABLE {table} IN {} MODE",
        if read_only {
            "ACCESS SHARE"
        } else {
            "ACCESS EXCLUSIVE"
        }
    ))
    .map_err(|_| MigrationFailure::Statement)?;
    command(c, &sql, b"LOCK TABLE")
}
fn table_name(s: &str) -> String {
    format!("\"public\".\"{}\"", s.replace('"', "\"\""))
}
fn catalog(
    c: &Connection,
    a: &ApprovedMigration,
    schema: &Schema,
) -> std::result::Result<(), MigrationFailure> {
    let result = (|| {
        let v = rows(
            c,
            b"SELECT pg_catalog.current_setting('server_version_num')\0",
            &[],
        )?;
        if v.len() != 1
            || v[0].len() != 1
            || !v[0][0]
                .parse::<u32>()
                .ok()
                .is_some_and(|n| (170000..180000).contains(&n))
        {
            return Err(C::ServerVersion);
        }
        let search = rows(
            c,
            b"SELECT pg_catalog.current_setting('search_path')\0",
            &[],
        )?;
        if search.len() != 1
            || search[0].len() != 1
            || !matches!(
                search[0][0].as_str(),
                "pg_catalog,pg_temp" | "pg_catalog, pg_temp"
            )
        {
            return Err(C::CatalogQuery);
        }
        one(
            c,
            b"SELECT pg_catalog.current_setting('session_replication_role')\0",
            &[],
            &["origin"],
            C::Privilege,
        )?;
        one(c,b"SELECT pg_catalog.current_setting('row_security'),NOT pg_catalog.has_parameter_privilege(CURRENT_USER,'session_replication_role','SET')\0",&[],&["on","t"],C::Privilege)?;
        one(
            c,
            b"SELECT NOT EXISTS(SELECT 1 FROM pg_catalog.pg_event_trigger WHERE evtenabled<>'D')\0",
            &[],
            &["t"],
            C::Table,
        )?;
        one(c,b"SELECT r.rolcanlogin, NOT r.rolinherit, NOT r.rolsuper, NOT r.rolcreatedb, NOT r.rolcreaterole, NOT r.rolreplication, NOT r.rolbypassrls, NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid) FROM pg_catalog.pg_roles r WHERE r.rolname=CURRENT_USER AND CURRENT_USER::text=$1 AND SESSION_USER::text=$1\0",&[&a.endpoint.role],&["t";8],C::Role)?;
        one(c,b"SELECT NOT pg_catalog.has_database_privilege(CURRENT_USER,pg_catalog.current_database(),'CREATE'), NOT pg_catalog.has_database_privilege(CURRENT_USER,pg_catalog.current_database(),'TEMP'), NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d JOIN pg_catalog.pg_roles r ON r.oid=d.datdba WHERE d.datname=pg_catalog.current_database() AND r.rolname=CURRENT_USER), pg_catalog.has_schema_privilege(CURRENT_USER,'public','USAGE'), pg_catalog.has_schema_privilege(CURRENT_USER,'xeo_migrations','USAGE'), NOT EXISTS(SELECT 1 FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_roles r ON r.oid=n.nspowner WHERE pg_catalog.left(n.nspname::text,3)<>'pg_' AND n.nspname<>'information_schema' AND r.rolname=CURRENT_USER), NOT EXISTS(SELECT 1 FROM pg_catalog.pg_namespace n WHERE pg_catalog.left(n.nspname::text,3)<>'pg_' AND n.nspname<>'information_schema' AND (pg_catalog.has_schema_privilege(CURRENT_USER,n.oid,'CREATE') OR (n.nspname NOT IN('public','xeo_migrations') AND pg_catalog.has_schema_privilege(CURRENT_USER,n.oid,'USAGE'))))\0",&[],&["t";7],C::Privilege)?;
        let actual=rows(c,b"SELECT c.relname::text FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','f','S') ORDER BY c.relname::text COLLATE \"C\"\0",&[])?;
        let expected = schema
            .models()
            .iter()
            .map(|m| vec![m.table.clone()])
            .collect::<Vec<_>>();
        if actual != expected {
            return Err(C::Table);
        }
        for (i, m) in schema.models().iter().enumerate() {
            tenant_catalog::verify_table(
                c,
                schema,
                i,
                m,
                false,
                false,
                tenant_catalog::CatalogMode::MigrationOwner,
            )?;
        }
        Ok(())
    })();
    result.map_err(MigrationFailure::Catalog)
}
const MAX_HISTORY: usize = 256;
fn history(c: &Connection) -> std::result::Result<Vec<Vec<String>>, MigrationFailure> {
    let result=(||{
        one(c,b"SELECT c.relname::text FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='xeo_migrations' AND c.relkind IN ('r','p','v','m','f','S')\0",&[],&["history"],C::Table)?;
        one(c,b"SELECT c.relkind::text,c.relpersistence::text,NOT c.relrowsecurity,NOT c.relforcerowsecurity,NOT c.relispartition,r.rolname=CURRENT_USER,NOT EXISTS(SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhrelid=c.oid OR i.inhparent=c.oid),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_trigger g WHERE g.tgrelid=c.oid),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_rewrite w WHERE w.ev_class=c.oid),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_policy p WHERE p.polrelid=c.oid),NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(COALESCE(c.relacl,pg_catalog.acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace JOIN pg_catalog.pg_roles r ON r.oid=c.relowner WHERE n.nspname='xeo_migrations' AND c.relname='history'\0",&[],&["r","p","t","t","t","t","t","t","t","t","t"],C::Table)?;
        let cols=rows(c,b"SELECT a.attname::text,a.atttypid::text,a.attnotnull,a.atttypmod::text,a.atthasdef,a.attidentity::text,a.attgenerated::text,a.attisdropped,CASE WHEN a.atttypid=25 THEN a.attcollation=(SELECT oid FROM pg_catalog.pg_collation WHERE collname='default' AND collnamespace='pg_catalog'::pg_catalog.regnamespace) ELSE a.attcollation=0 END,NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(a.attacl) x WHERE x.grantee<>c.relowner) FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='xeo_migrations' AND c.relname='history' AND a.attnum>0 ORDER BY a.attnum\0",&[])?;
        let expect=["sequence","previous_schema_sha256","schema_sha256","plan_sha256","sql_sha256"].iter().enumerate().map(|(i,n)|vec![*n,if i==0{"20"}else{"25"},"t","-1","f","","","f","t","t"]).collect::<Vec<_>>();
        if cols!=expect{return Err(C::Column)}
        let constraints=rows(c,b"SELECT x.conname::text,x.contype::text,pg_catalog.pg_get_constraintdef(x.oid,false),x.convalidated,x.condeferrable,x.condeferred,x.conislocal,x.coninhcount::text,x.conparentid::text FROM pg_catalog.pg_constraint x JOIN pg_catalog.pg_class c ON c.oid=x.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='xeo_migrations' AND c.relname='history' ORDER BY x.conname::text COLLATE \"C\"\0",&[])?;
        if constraints!=[vec!["history_pkey","p","PRIMARY KEY (sequence)","t","f","f","t","0","0"],vec!["history_plan_sha256_key","u","UNIQUE (plan_sha256)","t","f","f","t","0","0"]]{return Err(C::Constraint)}
        let ix=rows(c,b"SELECT x.relname::text,pg_catalog.pg_get_indexdef(i.indexrelid,0,false),i.indisunique,i.indisprimary,i.indnullsnotdistinct,i.indisvalid,i.indisready,i.indislive,i.indimmediate,i.indpred IS NULL,i.indexprs IS NULL FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indrelid JOIN pg_catalog.pg_class x ON x.oid=i.indexrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='xeo_migrations' AND c.relname='history' ORDER BY x.relname::text COLLATE \"C\"\0",&[])?;
        if ix!=[vec!["history_pkey","CREATE UNIQUE INDEX history_pkey ON xeo_migrations.history USING btree (sequence)","t","t","f","t","t","t","t","t","t"],vec!["history_plan_sha256_key","CREATE UNIQUE INDEX history_plan_sha256_key ON xeo_migrations.history USING btree (plan_sha256)","t","f","f","t","t","t","t","t","t"]]{return Err(C::Index)}
        rows(c,b"SELECT sequence::text,previous_schema_sha256,schema_sha256,plan_sha256,sql_sha256 FROM xeo_migrations.history ORDER BY sequence LIMIT 257\0",&[])
    })().map_err(|_|MigrationFailure::History)?;
    let zero = "0".repeat(64);
    let mut seen = std::collections::BTreeSet::new();
    if result.is_empty() || result.len() > MAX_HISTORY {
        return Err(MigrationFailure::History);
    }
    for (i, r) in result.iter().enumerate() {
        if r.len() != 5
            || r[0] != i.to_string()
            || !r[1..].iter().all(|h| digest(h))
            || !seen.insert(r[3].clone())
            || if i == 0 {
                r[1] != r[2] || r[3] != zero || r[4] != zero
            } else {
                r[1] != result[i - 1][2] || r[1] == r[2] || r[3] == zero || r[4] == zero
            }
        {
            return Err(MigrationFailure::History);
        }
    }
    Ok(result)
}
fn append(
    c: &Connection,
    a: &ApprovedMigration,
    index: usize,
) -> std::result::Result<(), MigrationFailure> {
    let seq = index.to_string();
    let params = [
        seq.as_str(),
        &a.old_hash,
        &a.new_hash,
        &a.plan_hash,
        &a.sql_hash,
    ]
    .map(|s| CString::new(s).expect("validated history value"));
    let ptrs = params.each_ref().map(|p| p.as_ptr());
    let oids = [20u32, 25, 25, 25, 25];
    let r=Reply(NonNull::new(unsafe{PQexecParams(c.ptr(),b"INSERT INTO xeo_migrations.history(sequence,previous_schema_sha256,schema_sha256,plan_sha256,sql_sha256) VALUES($1,$2,$3,$4,$5)\0".as_ptr().cast(),5,oids.as_ptr(),ptrs.as_ptr(),ptr::null(),ptr::null(),0)}).ok_or(MigrationFailure::HistoryAppend)?);
    if unsafe { PQresultStatus(r.0.as_ptr()) } != PGRES_COMMAND_OK
        || !equal(unsafe { PQcmdStatus(r.0.as_ptr()) }, b"INSERT 0 1")
        || !equal(unsafe { PQcmdTuples(r.0.as_ptr()) }, b"1")
        || c.status() != PQTRANS_INTRANS
    {
        return Err(MigrationFailure::HistoryAppend);
    }
    Ok(())
}
pub fn migrate(
    a: &ApprovedMigration,
    p: &Password,
) -> std::result::Result<MigrationReceipt, MigrationError> {
    resolve(a, p, false)
}
pub fn migration_status(
    a: &ApprovedMigration,
    p: &Password,
) -> std::result::Result<MigrationReceipt, MigrationError> {
    resolve(a, p, true)
}
fn resolve(
    a: &ApprovedMigration,
    p: &Password,
    read_only: bool,
) -> std::result::Result<MigrationReceipt, MigrationError> {
    let c = Connection::connect_mode(
        &a.endpoint,
        p,
        if read_only {
            "xeo-experimental-migration-status"
        } else {
            "xeo-experimental-migration"
        },
    )
    .map_err(MigrationError::Connect)?;
    let begin = c.command(
        if read_only {
            b"BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY\0"
        } else {
            b"BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE\0"
        },
        b"BEGIN",
    );
    let began = begin.is_ok() && c.status() == PQTRANS_INTRANS;
    let work = (|| {
        if !began {
            return Err(MigrationFailure::Begin);
        }
        c.transaction_mode(if read_only { b"on" } else { b"off" })
            .map_err(|_| MigrationFailure::Begin)?;
        c.restricted_role(&a.endpoint)
            .map_err(|_| MigrationFailure::Begin)?;
        let got = rows(
            &c,
            b"SELECT pg_catalog.pg_try_advisory_xact_lock(4996834185087549441::bigint)\0",
            &[],
        )
        .map_err(MigrationFailure::Catalog)?;
        if got != [vec!["t"]] {
            return Err(MigrationFailure::Busy);
        }
        lock(&c, "\"xeo_migrations\".\"history\"", read_only)?;
        for m in a.old.models() {
            lock(&c, &table_name(&m.table), read_only)?;
        }
        let h = history(&c)?;
        let last = h.last().ok_or(MigrationFailure::History)?;
        if last[2] == a.new_hash
            && last[1] == a.old_hash
            && last[3] == a.plan_hash
            && last[4] == a.sql_hash
        {
            catalog(&c, a, &a.new)?;
            return Ok(MigrationReceipt::AlreadyApplied);
        }
        if last[2] != a.old_hash || h.iter().any(|r| r[3] == a.plan_hash) || h.len() >= MAX_HISTORY
        {
            return Err(MigrationFailure::Stale);
        }
        catalog(&c, a, &a.old)?;
        if read_only {
            return Ok(MigrationReceipt::Ready);
        }
        for statement in &a.statements {
            command(&c, statement, b"ALTER TABLE")?;
        }
        catalog(&c, a, &a.new)?;
        append(&c, a, h.len())?;
        Ok(MigrationReceipt::Applied)
    })();
    match work {
        Err(reason) => Err(MigrationError::Failed {
            reason,
            rollback: if c.rollback(began).is_ok() {
                RollbackCertainty::Confirmed
            } else {
                RollbackCertainty::Unconfirmed
            },
        }),
        Ok(receipt) => {
            if c.status() != PQTRANS_INTRANS
                || c.command(b"COMMIT\0", b"COMMIT").is_err()
                || c.status() != PQTRANS_IDLE
            {
                let _ = c.rollback(false);
                return Err(MigrationError::CommitUnknown);
            }
            Ok(receipt)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn approval_recomputes_exact_sealed_schema_and_sql_hashes() {
        let old = xeo_compiler::db::parse_schema(
            "import std.db @table(\"rows\") model Row{@primary id:UInt8}",
        )
        .unwrap();
        let new = xeo_compiler::db::parse_schema(
            "import std.db @table(\"rows\") model Row{@primary id:UInt8 note:Optional<UInt8>}",
        )
        .unwrap();
        let oh = hash(old.snapshot_json().as_bytes()).unwrap();
        let nh = hash(new.snapshot_json().as_bytes()).unwrap();
        let sh = hash(compare(&old, &new).sql().unwrap().as_bytes()).unwrap();
        let ca = std::env::temp_dir().join(format!("xeo-migration-test-ca-{}", std::process::id()));
        // Configuration-only fixture, never connected; cert contents irrelevant.
        std::fs::write(&ca, "fixture").unwrap();
        let plan = "a".repeat(64);
        let approval = |old_hash: &str, new_hash: &str, plan_hash: &str, sql_hash: &str| {
            ApprovedMigration::new(
                1,
                "testdb",
                "migration_owner",
                &ca,
                &old,
                &new,
                old_hash,
                new_hash,
                plan_hash,
                sql_hash,
            )
        };
        let a = approval(&oh, &nh, &plan, &sh).unwrap();
        assert_eq!(a.statements.len(), 2);
        assert!(a
            .statements
            .iter()
            .all(|x| x.to_bytes().starts_with(b"ALTER TABLE ")));
        for hashes in [
            (&plan, &nh, &plan, &sh),
            (&oh, &plan, &plan, &sh),
            (&oh, &nh, &plan, &plan),
            (&oh, &nh, &"0".repeat(64), &sh),
        ] {
            assert!(matches!(
                approval(hashes.0, hashes.1, hashes.2, hashes.3),
                Err(MigrationError::Approval)
            ));
        }
        std::fs::remove_file(ca).unwrap();
    }

    #[test]
    fn tenant_migration_approval_is_same_scope_and_never_tenant_role() {
        use xeo_compiler::db::parse_schema;
        let old = parse_schema(include_str!(
            "../../../examples/postgresql_tenant_migration/old.xeo"
        ))
        .unwrap();
        let new = parse_schema(include_str!(
            "../../../examples/postgresql_tenant_migration/new.xeo"
        ))
        .unwrap();
        let ordinary = parse_schema(include_str!(
            "../../../examples/postgresql_migration/new.xeo"
        ))
        .unwrap();
        let oh = hash(old.snapshot_json().as_bytes()).unwrap();
        let nh = hash(new.snapshot_json().as_bytes()).unwrap();
        let sh = hash(compare(&old, &new).sql().unwrap().as_bytes()).unwrap();
        let ordinary_hash = hash(ordinary.snapshot_json().as_bytes()).unwrap();
        let ca = std::env::temp_dir().join(format!(
            "xeo-tenant-migration-test-ca-{}",
            std::process::id()
        ));
        std::fs::write(&ca, "fixture").unwrap();
        let plan = "b".repeat(64);
        let a = ApprovedMigration::new(
            1,
            "testdb",
            "migration_owner",
            &ca,
            &old,
            &new,
            &oh,
            &nh,
            &plan,
            &sh,
        )
        .unwrap();
        assert!(a.old.is_tenant_scoped() && a.new.is_tenant_scoped());
        assert_eq!(a.statements.len(), 3);
        assert!(a
            .statements
            .iter()
            .all(|x| x.to_bytes().starts_with(b"ALTER TABLE ")
                && !x.to_str().unwrap().contains("POLICY")
                && !x.to_str().unwrap().contains("DISABLE")
                && !x.to_str().unwrap().contains("GRANT")));
        assert!(matches!(
            ApprovedMigration::new(
                1,
                "testdb",
                "xeo_tenant_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                &ca,
                &old,
                &new,
                &oh,
                &nh,
                &plan,
                &sh
            ),
            Err(MigrationError::Approval)
        ));
        assert!(matches!(
            ApprovedMigration::new(
                1,
                "testdb",
                "migration_owner",
                &ca,
                &old,
                &ordinary,
                &oh,
                &ordinary_hash,
                &plan,
                &sh
            ),
            Err(MigrationError::Approval)
        ));
        assert!(matches!(
            ApprovedMigration::new(
                1,
                "testdb",
                "migration_owner",
                &ca,
                &new,
                &old,
                &nh,
                &oh,
                &plan,
                &sh
            ),
            Err(MigrationError::Approval)
        ));
        std::fs::remove_file(ca).unwrap();
    }
}
