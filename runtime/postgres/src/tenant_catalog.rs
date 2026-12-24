//! Private fixed PostgreSQL 17 catalog checks. Every identifier is a bound
//! text value; no caller-supplied SQL is accepted. Stable trusted admin and
//! no concurrent DDL are required. This is a narrow drift gate, not a proof
//! of PostgreSQL's implementation or hostile-server resistance.
use super::*;
use std::collections::BTreeMap;
use xeo_compiler::db::{Model, Scalar};
type CResult<T> = std::result::Result<T, TenantCatalogError>;
use TenantCatalogError as E;

pub(super) fn rows(
    c: &Connection,
    sql: &'static [u8],
    params: &[&str],
) -> CResult<Vec<Vec<String>>> {
    if c.status() != PQTRANS_INTRANS {
        return Err(E::CatalogQuery);
    }
    let encoded = params
        .iter()
        .map(|p| CString::new(*p).map_err(|_| E::CatalogQuery))
        .collect::<CResult<Vec<_>>>()?;
    let vals = encoded.iter().map(|v| v.as_ptr()).collect::<Vec<_>>();
    let oids = vec![25u32; params.len()];
    let result = Reply(
        NonNull::new(unsafe {
            PQexecParams(
                c.ptr(),
                sql.as_ptr().cast(),
                params.len() as c_int,
                oids.as_ptr(),
                vals.as_ptr(),
                ptr::null(),
                ptr::null(),
                0,
            )
        })
        .ok_or(E::CatalogQuery)?,
    );
    let p = result.0.as_ptr();
    if unsafe { PQresultStatus(p) } != PGRES_TUPLES_OK || c.status() != PQTRANS_INTRANS {
        return Err(E::CatalogQuery);
    }
    let n = unsafe { PQntuples(p) };
    let m = unsafe { PQnfields(p) };
    if !(0..=512).contains(&n) || !(1..=32).contains(&m) {
        return Err(E::CatalogQuery);
    }
    let mut out = Vec::with_capacity(n as usize);
    let mut total = 0usize;
    for i in 0..n {
        let mut row = Vec::with_capacity(m as usize);
        for j in 0..m {
            if unsafe { PQgetisnull(p, i, j) } != 0 || unsafe { PQfformat(p, j) } != 0 {
                return Err(E::CatalogQuery);
            }
            let l = unsafe { PQgetlength(p, i, j) };
            if !(0..=16384).contains(&l) {
                return Err(E::CatalogQuery);
            }
            total = total.checked_add(l as usize).ok_or(E::CatalogQuery)?;
            if total > 1024 * 1024 {
                return Err(E::CatalogQuery);
            }
            let bytes = unsafe { PQgetvalue(p, i, j) };
            if bytes.is_null() {
                return Err(E::CatalogQuery);
            }
            let raw = unsafe { std::slice::from_raw_parts(bytes.cast::<u8>(), l as usize) };
            let text = std::str::from_utf8(raw).map_err(|_| E::CatalogQuery)?;
            if text.as_bytes().contains(&0) {
                return Err(E::CatalogQuery);
            }
            row.push(text.to_owned());
        }
        out.push(row)
    }
    Ok(out)
}
pub(super) fn one(
    c: &Connection,
    sql: &'static [u8],
    params: &[&str],
    expected: &[&str],
    reason: E,
) -> CResult<()> {
    let actual = rows(c, sql, params)?;
    if actual.len() != 1 || actual[0].iter().map(String::as_str).collect::<Vec<_>>() != expected {
        return Err(reason);
    }
    Ok(())
}
pub(super) fn quote(c: &Connection, s: &str) -> CResult<String> {
    let mut r = rows(c, b"SELECT pg_catalog.quote_ident($1)\0", &[s])?;
    if r.len() != 1 || r[0].len() != 1 {
        return Err(E::CatalogQuery);
    }
    Ok(r.pop().unwrap().pop().unwrap())
}
fn b(v: bool) -> &'static str {
    if v {
        "t"
    } else {
        "f"
    }
}

pub(super) fn verify(c: &Connection, a: &ApprovedTenantPlan) -> CResult<()> {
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
        return Err(E::ServerVersion);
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
        return Err(E::CatalogQuery);
    }
    one(
        c,
        b"SELECT pg_catalog.current_setting('row_security')\0",
        &[],
        &["on"],
        E::Privilege,
    )?;
    one(
        c,
        b"SELECT pg_catalog.current_setting('session_replication_role')\0",
        &[],
        &["origin"],
        E::Privilege,
    )?;
    // begin_serializable already checked actual current/session identity and
    // elevated flags. Add LOGIN, NOINHERIT and no membership in either direction.
    one(c,b"SELECT r.rolcanlogin, NOT r.rolinherit, NOT r.rolsuper, NOT r.rolcreatedb, NOT r.rolcreaterole, NOT r.rolreplication, NOT r.rolbypassrls, NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid) FROM pg_catalog.pg_roles r WHERE r.rolname=CURRENT_USER AND CURRENT_USER::text=$1 AND SESSION_USER::text=$1\0",&[&a.endpoint.role],&["t";8],E::Role)?;
    one(c,b"SELECT NOT pg_catalog.has_database_privilege(CURRENT_USER,pg_catalog.current_database(),'CREATE'), NOT pg_catalog.has_database_privilege(CURRENT_USER,pg_catalog.current_database(),'TEMP'), NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d JOIN pg_catalog.pg_roles r ON r.oid=d.datdba WHERE d.datname=pg_catalog.current_database() AND r.rolname=CURRENT_USER), pg_catalog.has_schema_privilege(CURRENT_USER,'public','USAGE'), NOT pg_catalog.has_schema_privilege(CURRENT_USER,'public','CREATE'), NOT EXISTS(SELECT 1 FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_roles r ON r.oid=n.nspowner WHERE pg_catalog.left(n.nspname::text,3)<>'pg_' AND n.nspname<>'information_schema' AND r.rolname=CURRENT_USER), NOT EXISTS(SELECT 1 FROM pg_catalog.pg_namespace n WHERE pg_catalog.left(n.nspname::text,3)<>'pg_' AND n.nspname NOT IN('information_schema','public') AND (pg_catalog.has_schema_privilege(CURRENT_USER,n.oid,'CREATE') OR pg_catalog.has_schema_privilege(CURRENT_USER,n.oid,'USAGE')))\0",&[],&["t";7],E::Privilege)?;
    let actual=rows(c,b"SELECT c.relname::text FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','f','S') ORDER BY c.relname::text COLLATE \"C\"\0",&[])?;
    let expected = a
        .schema
        .models()
        .iter()
        .map(|m| vec![m.table.clone()])
        .collect::<Vec<_>>();
    if actual != expected {
        return Err(E::Table);
    }
    for (index, m) in a.schema.models().iter().enumerate() {
        let select = a
            .steps
            .iter()
            .any(|s| matches!(s,PlanStep::Lookup(q) if q.table()==m.table));
        let insert = a
            .steps
            .iter()
            .any(|s| matches!(s,PlanStep::Insert(q) if q.table()==m.table));
        verify_table(
            c,
            &a.schema,
            index,
            m,
            select,
            insert,
            CatalogMode::TenantApp,
        )?;
    }
    Ok(())
}
// Tenant shape and migration ownership are independent. A tenant application
// must never own its tables; a migration owner must retain the same live
// ENABLE/FORCE flags, policy and constraint shape as its sealed schema.
fn relation_expectation(tenant: bool, migration_owner: bool) -> [&'static str; 9] {
    [
        "r",
        "p",
        b(tenant),
        b(tenant),
        "t",
        b(!migration_owner),
        "t",
        "t",
        "t",
    ]
}
#[derive(Clone, Copy)]
pub(super) enum CatalogMode {
    TenantApp,
    MigrationOwner,
    OutboxEnqueue,
    OutboxDispatchEvent,
    OutboxBusiness,
    UpdateBusiness,
    ReadBusiness,
}
pub(super) fn verify_table(
    c: &Connection,
    schema: &Schema,
    t: usize,
    m: &Model,
    select: bool,
    insert: bool,
    mode: CatalogMode,
) -> CResult<()> {
    let table = &m.table;
    let key = m.tenant_key.as_deref();
    let migration_owner = matches!(mode, CatalogMode::MigrationOwner);
    let exact_app_grants = matches!(
        mode,
        CatalogMode::TenantApp
            | CatalogMode::OutboxEnqueue
            | CatalogMode::OutboxDispatchEvent
            | CatalogMode::ReadBusiness
    );
    let valid = match mode {
        CatalogMode::TenantApp => key.is_some() && !m.outbox,
        CatalogMode::MigrationOwner => !m.outbox,
        CatalogMode::OutboxEnqueue => schema.has_outbox() && m.outbox && key.is_none(),
        CatalogMode::OutboxDispatchEvent => schema.has_delivery() && m.outbox && key.is_none(),
        CatalogMode::OutboxBusiness => schema.has_outbox() && !m.outbox && key.is_none(),
        CatalogMode::UpdateBusiness => schema.has_updates() && !m.outbox && key.is_none(),
        CatalogMode::ReadBusiness => {
            !schema.has_updates()
                && !schema.has_versions()
                && !schema.has_outbox()
                && key.is_none()
                && select
                && !insert
        }
    };
    if !valid || schema.is_tenant_scoped() != key.is_some() {
        return Err(E::Table);
    }
    one(c,b"SELECT c.relkind::text,c.relpersistence::text,c.relrowsecurity,c.relforcerowsecurity,NOT c.relispartition,NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.oid=c.relowner AND r.rolname=CURRENT_USER),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhrelid=c.oid OR i.inhparent=c.oid),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_trigger g WHERE g.tgrelid=c.oid AND NOT g.tgisinternal),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_rewrite w WHERE w.ev_class=c.oid) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname=$1\0",&[table],&relation_expectation(key.is_some(),migration_owner),E::Table)?;
    if exact_app_grants {
        one(c,b"SELECT pg_catalog.has_table_privilege(CURRENT_USER,c.oid,'SELECT'),pg_catalog.has_table_privilege(CURRENT_USER,c.oid,'INSERT'),pg_catalog.has_table_privilege(CURRENT_USER,c.oid,'UPDATE'),pg_catalog.has_table_privilege(CURRENT_USER,c.oid,'DELETE'),pg_catalog.has_table_privilege(CURRENT_USER,c.oid,'TRUNCATE'),pg_catalog.has_table_privilege(CURRENT_USER,c.oid,'REFERENCES'),pg_catalog.has_table_privilege(CURRENT_USER,c.oid,'TRIGGER'),pg_catalog.has_table_privilege(CURRENT_USER,c.oid,'MAINTAIN'),pg_catalog.has_table_privilege(CURRENT_USER,c.oid,'SELECT WITH GRANT OPTION'),pg_catalog.has_table_privilege(CURRENT_USER,c.oid,'INSERT WITH GRANT OPTION') FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname=$1\0",&[table],&[b(select),b(insert),"f","f","f","f","f","f","f","f"],E::Privilege)?;
    }
    let columns=rows(c,b"SELECT a.attname::text,a.attnum::text,a.atttypid::text,a.attnotnull,a.atttypmod::text,a.atthasdef,a.attidentity::text,a.attgenerated::text,a.attisdropped,a.attcollation::text FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname=$1 AND a.attnum>0 ORDER BY a.attnum\0",&[table])?;
    let mut collation=rows(c,b"SELECT c.oid::text FROM pg_catalog.pg_collation c JOIN pg_catalog.pg_namespace n ON n.oid=c.collnamespace WHERE n.nspname='pg_catalog' AND c.collname='default'\0",&[])?;
    if collation.len() != 1 || collation[0].len() != 1 {
        return Err(E::CatalogQuery);
    }
    let collation = collation.pop().unwrap().pop().unwrap();
    let expected = m
        .fields
        .iter()
        .enumerate()
        .map(|(i, f)| {
            vec![
                f.name.clone(),
                (i + 1).to_string(),
                f.ty.scalar.postgres_oid().to_string(),
                b(!f.nullable).into(),
                "-1".into(),
                "f".into(),
                String::new(),
                String::new(),
                "f".into(),
                if f.ty.scalar == Scalar::String {
                    collation.clone()
                } else {
                    "0".into()
                },
            ]
        })
        .collect::<Vec<_>>();
    if columns != expected {
        return Err(E::Column);
    }
    if exact_app_grants {
        let privileges=rows(c,b"SELECT a.attname::text,pg_catalog.has_column_privilege(CURRENT_USER,c.oid,a.attnum,'SELECT'),pg_catalog.has_column_privilege(CURRENT_USER,c.oid,a.attnum,'INSERT'),pg_catalog.has_column_privilege(CURRENT_USER,c.oid,a.attnum,'UPDATE'),pg_catalog.has_column_privilege(CURRENT_USER,c.oid,a.attnum,'REFERENCES'),pg_catalog.has_column_privilege(CURRENT_USER,c.oid,a.attnum,'SELECT WITH GRANT OPTION'),pg_catalog.has_column_privilege(CURRENT_USER,c.oid,a.attnum,'INSERT WITH GRANT OPTION') FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname=$1 AND a.attnum>0 ORDER BY a.attnum\0",&[table])?;
        let expected = m
            .fields
            .iter()
            .map(|f| {
                vec![
                    f.name.clone(),
                    b(select).into(),
                    b(insert).into(),
                    "f".into(),
                    "f".into(),
                    "f".into(),
                    "f".into(),
                ]
            })
            .collect::<Vec<_>>();
        if privileges != expected {
            return Err(E::Privilege);
        }
    }
    let key_sql = key.map(|key| quote(c, key)).transpose()?;
    if let Some(key_sql) = &key_sql {
        let predicate=format!("(((CURRENT_USER)::text COLLATE \"C\") = (('xeo_tenant_'::text || replace((({key_sql})::text COLLATE \"C\"), '-'::text, ''::text)) COLLATE \"C\"))");
        let actual=rows(c,b"SELECT p.polname::text,p.polpermissive,p.polcmd::text,p.polroles::text,pg_catalog.pg_get_expr(p.polqual,p.polrelid,false),pg_catalog.pg_get_expr(p.polwithcheck,p.polrelid,false) FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_class c ON c.oid=p.polrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname=$1 ORDER BY p.polname::text COLLATE \"C\"\0",&[table])?;
        let expected = vec![
            vec![
                format!("__xeo_tenant_allow_{t}_0"),
                "t".into(),
                "*".into(),
                "{0}".into(),
                predicate.clone(),
                predicate.clone(),
            ],
            vec![
                format!("__xeo_tenant_guard_{t}_0"),
                "f".into(),
                "*".into(),
                "{0}".into(),
                predicate.clone(),
                predicate,
            ],
        ];
        if actual != expected {
            return Err(E::Policy);
        }
    } else {
        let policies=rows(c,b"SELECT p.polname::text FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_class c ON c.oid=p.polrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname=$1\0",&[table])?;
        if !policies.is_empty() {
            return Err(E::Policy);
        }
    }
    let table_sql = quote(c, table)?;
    let mut constraints = BTreeMap::<String, (String, String)>::new();
    let mut indexes = BTreeMap::<String, (String, bool, bool)>::new();
    for (f, col) in m.fields.iter().enumerate() {
        let field_sql = quote(c, &col.name)?;
        let keys = match &key_sql {
            Some(key) => format!("{key}, {field_sql}"),
            None => field_sql.clone(),
        };
        if col.primary || col.unique {
            let (prefix, kind, verb) = if col.primary {
                ("pk", "p", "PRIMARY KEY")
            } else {
                ("uq", "u", "UNIQUE")
            };
            let name = format!("__xeo_{prefix}_{t}_{f}");
            constraints.insert(name.clone(), (kind.into(), format!("{verb} ({keys})")));
            indexes.insert(
                name.clone(),
                (
                    format!(
                        "CREATE UNIQUE INDEX {name} ON public.{table_sql} USING btree ({keys})"
                    ),
                    true,
                    col.primary,
                ),
            );
        }
        if col.index {
            let name = format!("__xeo_ix_{t}_{f}");
            indexes.insert(
                name.clone(),
                (
                    format!("CREATE INDEX {name} ON public.{table_sql} USING btree ({keys})"),
                    false,
                    false,
                ),
            );
        }
        if let Some(r) = &col.reference {
            let target = schema
                .models()
                .iter()
                .find(|x| x.table == r.table)
                .ok_or(E::Constraint)?;
            let target_key = target
                .tenant_key
                .as_deref()
                .map(|key| quote(c, key))
                .transpose()?;
            let target_table = quote(c, &r.table)?;
            let target_field = quote(c, &r.field)?;
            let target_keys = match target_key {
                Some(k) => format!("{k}, {target_field}"),
                None => target_field,
            };
            constraints.insert(format!("__xeo_fk_{t}_{f}"),("f".into(),format!("FOREIGN KEY ({keys}) REFERENCES public.{target_table}({target_keys}) ON UPDATE RESTRICT ON DELETE RESTRICT")));
        }
        if let Scalar::Integer(i) = col.ty.scalar {
            let check=match (i.signed,i.bits){
                (true,8)=>Some(format!("CHECK ((({field_sql} >= '-128'::integer) AND ({field_sql} <= 127)))")),
                (false,8)=>Some(format!("CHECK ((({field_sql} >= 0) AND ({field_sql} <= 255)))")),
                (false,16)=>Some(format!("CHECK ((({field_sql} >= 0) AND ({field_sql} <= 65535)))")),
                (false,32)=>Some(format!("CHECK ((({field_sql} >= 0) AND ({field_sql} <= '4294967295'::bigint)))")),
                (false,64)=>Some(format!("CHECK ((({field_sql} = trunc({field_sql})) AND ({field_sql} >= (0)::numeric) AND ({field_sql} <= '18446744073709551615'::numeric)))")),
                _=>None
            };
            if let Some(check) = check {
                let kind = if m.version_key.as_ref() == Some(&col.name) {
                    "version"
                } else {
                    "ck"
                };
                constraints.insert(format!("__xeo_{kind}_{t}_{f}"), ("c".into(), check));
            }
        }
    }
    let actual=rows(c,b"SELECT x.conname::text,x.contype::text,pg_catalog.pg_get_constraintdef(x.oid,false),x.convalidated,x.condeferrable,x.condeferred,x.conislocal,x.coninhcount::text,x.conparentid::text FROM pg_catalog.pg_constraint x JOIN pg_catalog.pg_class c ON c.oid=x.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname=$1 ORDER BY x.conname::text COLLATE \"C\"\0",&[table])?;
    let expected = constraints
        .into_iter()
        .map(|(name, (kind, def))| {
            vec![
                name,
                kind,
                def,
                "t".into(),
                "f".into(),
                "f".into(),
                "t".into(),
                "0".into(),
                "0".into(),
            ]
        })
        .collect::<Vec<_>>();
    if actual != expected {
        return Err(E::Constraint);
    }
    verify_fk_triggers(c, schema, m)?;
    let actual=rows(c,b"SELECT x.relname::text,pg_catalog.pg_get_indexdef(i.indexrelid,0,false),i.indisunique,i.indisprimary,i.indnullsnotdistinct,i.indisvalid,i.indisready,i.indislive,i.indimmediate, i.indpred IS NULL,i.indexprs IS NULL FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indrelid JOIN pg_catalog.pg_class x ON x.oid=i.indexrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname=$1 ORDER BY x.relname::text COLLATE \"C\"\0",&[table])?;
    let expected = indexes
        .into_iter()
        .map(|(name, (def, unique, primary))| {
            vec![
                name,
                def,
                b(unique).into(),
                b(primary).into(),
                "f".into(),
                "t".into(),
                "t".into(),
                "t".into(),
                "t".into(),
                "t".into(),
                "t".into(),
            ]
        })
        .collect::<Vec<_>>();
    if actual != expected {
        return Err(E::Index);
    }
    Ok(())
}

// PostgreSQL 17 ordinary, nondeferrable RESTRICT FK creates two check triggers
// on the referring table and two action triggers on the referenced table.
// Validate the inventory and actual enabled state, not just convalidated:
// DISABLE TRIGGER ALL can leave the pg_constraint row unchanged.
pub(super) fn delivery_fk_row(other: &str, fun: &str, kind: &str, index: &str) -> Vec<String> {
    vec![
        "__xeo_delivery_fk",
        "outbox_delivery",
        "public",
        other,
        "public",
        "pg_catalog",
        fun,
        kind,
        "O",
        "t",
        "f",
        "f",
        "0",
        "t",
        "",
        index,
        "public",
        "0",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}
pub(super) fn fk_trigger_rows(c: &Connection, table: &str) -> CResult<Vec<Vec<String>>> {
    rows(c,b"SELECT COALESCE(k.conname::text,''), COALESCE(src.relname::text,''), COALESCE(sn.nspname::text,''), COALESCE(other.relname::text,''), COALESCE(onsp.nspname::text,''), fnn.nspname::text,p.proname::text,g.tgtype::text,g.tgenabled::text,g.tgisinternal,g.tgdeferrable,g.tginitdeferred,g.tgnargs::text,g.tgqual IS NULL,g.tgattr::text,COALESCE(ix.relname::text,''),COALESCE(ixn.nspname::text,''),g.tgparentid::text FROM pg_catalog.pg_trigger g JOIN pg_catalog.pg_class c ON c.oid=g.tgrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace JOIN pg_catalog.pg_proc p ON p.oid=g.tgfoid JOIN pg_catalog.pg_namespace fnn ON fnn.oid=p.pronamespace LEFT JOIN pg_catalog.pg_constraint k ON k.oid=g.tgconstraint LEFT JOIN pg_catalog.pg_class src ON src.oid=k.conrelid LEFT JOIN pg_catalog.pg_namespace sn ON sn.oid=src.relnamespace LEFT JOIN pg_catalog.pg_class other ON other.oid=g.tgconstrrelid LEFT JOIN pg_catalog.pg_namespace onsp ON onsp.oid=other.relnamespace LEFT JOIN pg_catalog.pg_class ix ON ix.oid=g.tgconstrindid LEFT JOIN pg_catalog.pg_namespace ixn ON ixn.oid=ix.relnamespace WHERE n.nspname='public' AND c.relname=$1\0",&[table])
}
fn verify_fk_triggers(c: &Connection, schema: &Schema, m: &Model) -> CResult<()> {
    let mut actual = fk_trigger_rows(c, &m.table)?;
    let mut expected = Vec::new();
    for (t, source) in schema.models().iter().enumerate() {
        for (f, field) in source.fields.iter().enumerate() {
            if let Some(r) = &field.reference {
                let name = format!("__xeo_fk_{t}_{f}");
                let (target_index, target) = schema
                    .models()
                    .iter()
                    .enumerate()
                    .find(|(_, m)| m.table == r.table)
                    .ok_or(E::Constraint)?;
                let (target_field, column) = target
                    .fields
                    .iter()
                    .enumerate()
                    .find(|(_, f)| f.name == r.field)
                    .ok_or(E::Constraint)?;
                let target_index_name = format!(
                    "__xeo_{}_{target_index}_{target_field}",
                    if column.primary { "pk" } else { "uq" }
                );
                let mut add = |other: &str, fun: &str, kind: &str| {
                    expected.push(vec![
                        name.clone(),
                        source.table.clone(),
                        "public".into(),
                        other.into(),
                        "public".into(),
                        "pg_catalog".into(),
                        fun.into(),
                        kind.into(),
                        "O".into(),
                        "t".into(),
                        "f".into(),
                        "f".into(),
                        "0".into(),
                        "t".into(),
                        String::new(),
                        target_index_name.clone(),
                        "public".into(),
                        "0".into(),
                    ]);
                };
                if source.table == m.table {
                    add(&r.table, "RI_FKey_check_ins", "5");
                    add(&r.table, "RI_FKey_check_upd", "17");
                }
                if r.table == m.table {
                    add(&source.table, "RI_FKey_restrict_del", "9");
                    add(&source.table, "RI_FKey_restrict_upd", "17");
                }
            }
        }
    }
    if schema.has_delivery() && m.outbox {
        let t = schema
            .models()
            .iter()
            .position(|x| x.outbox)
            .ok_or(E::Constraint)?;
        for (fun, kind) in [
            ("RI_FKey_restrict_del", "9"),
            ("RI_FKey_restrict_upd", "17"),
        ] {
            expected.push(delivery_fk_row(
                "outbox_delivery",
                fun,
                kind,
                &format!("__xeo_pk_{t}_0"),
            ));
        }
    }
    actual.sort();
    expected.sort();
    if actual != expected {
        return Err(E::Constraint);
    }
    Ok(())
}

#[cfg(test)]
mod shape_tests {
    use super::*;
    #[test]
    fn migration_owner_does_not_change_tenant_rls_shape() {
        assert_eq!(
            relation_expectation(true, false),
            ["r", "p", "t", "t", "t", "t", "t", "t", "t"]
        );
        assert_eq!(
            relation_expectation(true, true),
            ["r", "p", "t", "t", "t", "f", "t", "t", "t"]
        );
        assert_eq!(
            relation_expectation(false, true),
            ["r", "p", "f", "f", "t", "f", "t", "t", "t"]
        );
    }
}
