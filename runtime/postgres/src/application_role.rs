//! Ordinary application role-only gate (PostgreSQL 17). Connection has already
//! been verified and BEGIN has happened. All SQL is fixed, private; no user
//! input except one bound approved role name. Missing needed SELECT/INSERT
//! is intentionally left to the actual compiler-sealed statement.
use super::*;
use tenant_catalog::rows;

const ROLE:&[u8]=b"SELECT r.rolcanlogin,NOT r.rolinherit,NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_shdepend d WHERE d.refclassid='pg_catalog.pg_authid'::pg_catalog.regclass AND d.refobjid=r.oid AND d.deptype='o' AND (d.dbid=0 OR d.dbid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database()))),NOT pg_catalog.has_database_privilege(CURRENT_USER,pg_catalog.current_database(),'CREATE,TEMP,CONNECT WITH GRANT OPTION'),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_namespace n WHERE pg_catalog.has_schema_privilege(CURRENT_USER,n.oid,'CREATE,USAGE WITH GRANT OPTION')),NOT pg_catalog.has_parameter_privilege(CURRENT_USER,'session_replication_role','SET'),pg_catalog.current_setting('session_replication_role')='origin',pg_catalog.current_setting('row_security')='on' FROM pg_catalog.pg_roles r WHERE r.rolname=CURRENT_USER AND SESSION_USER::text=$1 AND CURRENT_USER::text=$1\0";
const TABLE:&[u8]=b"SELECT NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN('r','p','v','m','f') AND pg_catalog.left(n.nspname::text,3)<>'pg_' AND n.nspname<>'information_schema' AND pg_catalog.has_table_privilege(CURRENT_USER,c.oid,'UPDATE,DELETE,REFERENCES,TRIGGER,TRUNCATE,MAINTAIN,SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION')),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN('r','p','v','m','f') AND a.attnum>0 AND NOT a.attisdropped AND pg_catalog.left(n.nspname::text,3)<>'pg_' AND n.nspname<>'information_schema' AND pg_catalog.has_column_privilege(CURRENT_USER,c.oid,a.attnum,'UPDATE,REFERENCES,SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION')),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind='S' AND pg_catalog.left(n.nspname::text,3)<>'pg_' AND n.nspname<>'information_schema' AND pg_catalog.has_sequence_privilege(CURRENT_USER,c.oid,'USAGE,UPDATE,SELECT WITH GRANT OPTION')),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE pg_catalog.left(n.nspname::text,3)<>'pg_' AND n.nspname<>'information_schema' AND (c.relrowsecurity OR c.relforcerowsecurity OR EXISTS(SELECT 1 FROM pg_catalog.pg_policy p WHERE p.polrelid=c.oid)))\0";
const UPDATE_TABLE:&[u8]=b"SELECT NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN('r','p','v','m','f') AND pg_catalog.left(n.nspname::text,3)<>'pg_' AND n.nspname<>'information_schema' AND pg_catalog.has_table_privilege(CURRENT_USER,c.oid,'UPDATE,DELETE,REFERENCES,TRIGGER,TRUNCATE,MAINTAIN,SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION')),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN('r','p','v','m','f') AND a.attnum>0 AND NOT a.attisdropped AND pg_catalog.left(n.nspname::text,3)<>'pg_' AND n.nspname<>'information_schema' AND pg_catalog.has_column_privilege(CURRENT_USER,c.oid,a.attnum,'REFERENCES,SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION,UPDATE WITH GRANT OPTION')),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind='S' AND pg_catalog.left(n.nspname::text,3)<>'pg_' AND n.nspname<>'information_schema' AND pg_catalog.has_sequence_privilege(CURRENT_USER,c.oid,'USAGE,UPDATE,SELECT WITH GRANT OPTION')),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE pg_catalog.left(n.nspname::text,3)<>'pg_' AND n.nspname<>'information_schema' AND (c.relrowsecurity OR c.relforcerowsecurity OR EXISTS(SELECT 1 FROM pg_catalog.pg_policy p WHERE p.polrelid=c.oid)))\0";
fn all_true(actual: Vec<Vec<String>>, count: usize) -> Result<()> {
    if actual.len() != 1 || actual[0].len() != count || !actual[0].iter().all(|v| v == "t") {
        return Err(Error::Begin);
    }
    Ok(())
}
pub(super) fn verify_base(c: &Connection, a: &ApprovedLoopback) -> Result<()> {
    // An ordinary unmarked source cannot reuse a derived tenant identity,
    // even before a live RLS/policy catalog check. Tenant-specific entry
    // points do not call this guard and retain their stronger typed gate.
    if a.role.starts_with("xeo_tenant_") {
        return Err(Error::Begin);
    }

    // MAINTAIN and the catalog/ownership dependencies used here are scoped
    // to the verified PostgreSQL 17 generation, not all compatible servers.
    let version = rows(
        c,
        b"SELECT pg_catalog.current_setting('server_version_num')\0",
        &[],
    )
    .map_err(|_| Error::Begin)?;
    if version.len() != 1
        || version[0].len() != 1
        || !version[0][0]
            .parse::<u32>()
            .ok()
            .is_some_and(|v| (170000..180000).contains(&v))
    {
        return Err(Error::Begin);
    }
    all_true(rows(c, ROLE, &[&a.role]).map_err(|_| Error::Begin)?, 9)?;
    Ok(())
}
pub(super) fn verify(
    c: &Connection,
    a: &ApprovedLoopback,
    outbox: bool,
    delivery: bool,
) -> Result<()> {
    verify_base(c, a)?;
    all_true(rows(c, TABLE, &[]).map_err(|_| Error::Begin)?, 4)?;
    verify_reservations(c, outbox, delivery)?;
    verify_version_markers(c, None)
}
/// More restrictive ordinary read-only authority, not just READ ONLY mode.
pub(super) fn verify_read(c: &Connection, a: &ApprovedLoopback) -> Result<()> {
    verify(c, a, false, false)?;
    let checks=rows(c,b"SELECT NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN('r','p','v','m','f') AND pg_catalog.left(n.nspname::text,3)<>'pg_' AND n.nspname<>'information_schema' AND pg_catalog.has_table_privilege(CURRENT_USER,c.oid,'INSERT')),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN('r','p','v','m','f') AND a.attnum>0 AND NOT a.attisdropped AND pg_catalog.left(n.nspname::text,3)<>'pg_' AND n.nspname<>'information_schema' AND pg_catalog.has_column_privilege(CURRENT_USER,c.oid,a.attnum,'INSERT'))\0",&[]).map_err(|_|Error::Begin)?;
    all_true(checks, 2)
}
fn verify_reservations(c: &Connection, outbox: bool, delivery: bool) -> Result<()> {
    let reserved=rows(c,b"SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname='outbox_events')\0",&[]).map_err(|_|Error::Begin)?;
    if reserved != [vec![if outbox { "t" } else { "f" }]] {
        return Err(Error::Begin);
    }

    let ledger=rows(c,b"SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname='outbox_delivery')\0",&[]).map_err(|_|Error::Begin)?;
    if ledger != [vec![if delivery { "t" } else { "f" }]] {
        return Err(Error::Begin);
    }
    Ok(())
}
/// Reserved persisted version marker inventory. Only the sealed exact
/// versioned approval may name corresponding public constraints. Existing
/// target catalog verification separately checks each constraint's definition.
pub(super) fn verify_version_markers(
    c: &Connection,
    schema: Option<&xeo_compiler::db::Schema>,
) -> Result<()> {
    let actual=rows(c,b"SELECT n.nspname::text,r.relname::text,x.conname::text FROM pg_catalog.pg_constraint x JOIN pg_catalog.pg_class r ON r.oid=x.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=r.relnamespace WHERE n.nspname='public' AND pg_catalog.left(x.conname::text,14)='__xeo_version_' ORDER BY n.nspname::text COLLATE \"C\",r.relname::text COLLATE \"C\",x.conname::text COLLATE \"C\"\0",&[]).map_err(|_|Error::Begin)?;
    let mut expected = Vec::new();
    if let Some(s) = schema {
        for (t, m) in s.models().iter().enumerate() {
            if let Some(key) = &m.version_key {
                let f = m
                    .fields
                    .iter()
                    .position(|col| &col.name == key)
                    .ok_or(Error::Begin)?;
                expected.push(vec![
                    "public".to_owned(),
                    m.table.clone(),
                    format!("__xeo_version_{t}_{f}"),
                ]);
            }
        }
    }
    expected.sort();
    if actual != expected {
        return Err(Error::Begin);
    }
    Ok(())
}
pub(super) fn verify_update(
    c: &Connection,
    a: &ApprovedLoopback,
    expected: &std::collections::BTreeSet<(String, String)>,
    schema: &xeo_compiler::db::Schema,
) -> Result<()> {
    verify_base(c, a)?;
    all_true(rows(c, UPDATE_TABLE, &[]).map_err(|_| Error::Begin)?, 4)?;
    verify_reservations(c, false, false)?;
    verify_version_markers(c, Some(schema))?;
    let actual=rows(c,b"SELECT n.nspname::text,c.relname::text,x.attname::text FROM pg_catalog.pg_attribute x JOIN pg_catalog.pg_class c ON c.oid=x.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN('r','p','v','m','f') AND x.attnum>0 AND NOT x.attisdropped AND pg_catalog.left(n.nspname::text,3)<>'pg_' AND n.nspname<>'information_schema' AND pg_catalog.has_column_privilege(CURRENT_USER,c.oid,x.attnum,'UPDATE') ORDER BY n.nspname::text COLLATE \"C\",c.relname::text COLLATE \"C\",x.attname::text COLLATE \"C\"\0",&[]).map_err(|_|Error::Begin)?;
    let expected = expected
        .iter()
        .map(|(t, f)| vec!["public".into(), t.clone(), f.clone()])
        .collect::<Vec<Vec<String>>>();
    if actual != expected {
        return Err(Error::Begin);
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn role_gate_requires_exact_nonempty_true_vector() {
        assert!(all_true(vec![vec!["t".into(); 9]], 9).is_ok());
        for i in 0..9 {
            let mut r = vec![vec!["t".into(); 9]];
            r[0][i] = "f".into();
            assert_eq!(all_true(r, 9), Err(Error::Begin));
        }
        assert_eq!(all_true(vec![], 9), Err(Error::Begin));
        assert_eq!(all_true(vec![vec!["t".into(); 8]], 9), Err(Error::Begin));
        assert_eq!(
            all_true(vec![vec!["t".into(); 9], vec!["t".into(); 9]], 9),
            Err(Error::Begin)
        );
    }
}
