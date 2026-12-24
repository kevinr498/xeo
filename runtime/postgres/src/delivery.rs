//! Fixed, trusted PostgreSQL outbox delivery ledger. No external effect,
//! application SQL, arbitrary events or lease token from the caller.
use super::*;
use std::sync::Arc;
use tenant_catalog::{one, rows, CatalogMode};
type C = TenantCatalogError;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryFailure {
    Catalog(C),
    Query,
    Decode,
    Stale,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryError {
    Approval,
    Connect(Error),
    Begin {
        cleanup_confirmed: bool,
    },
    Operation {
        reason: DeliveryFailure,
        rollback: RollbackCertainty,
    },
    CommitUnknown,
}
pub struct ApprovedDispatcher {
    endpoint: ApprovedLoopback,
    schema: Schema,
    identity: Arc<()>,
}
impl ApprovedDispatcher {
    pub fn new(
        port: u16,
        database: &str,
        role: &str,
        ca: &Path,
        schema: &Schema,
    ) -> std::result::Result<Self, DeliveryError> {
        if !schema.has_delivery() || schema.is_tenant_scoped() || role.starts_with("xeo_tenant_") {
            return Err(DeliveryError::Approval);
        }
        let endpoint =
            ApprovedLoopback::new(port, database, role, ca).map_err(|_| DeliveryError::Approval)?;
        Ok(Self {
            endpoint,
            schema: schema.clone(),
            identity: Arc::new(()),
        })
    }
}
/// Move-only committed lease handle. Token and approval binding are private.
/// No Debug implementation: payload and lease identity are not diagnostics.
pub struct Claim {
    identity: Arc<()>,
    event: [u8; 16],
    key: [u8; 16],
    token: [u8; 16],
    attempt: u8,
    deadline: String,
    topic: String,
    payload: String,
}
impl Claim {
    pub fn event_id(&self) -> [u8; 16] {
        self.event
    }
    pub fn idempotency_key(&self) -> [u8; 16] {
        self.key
    }
    pub fn attempt(&self) -> u8 {
        self.attempt
    }
    pub fn lease_deadline_utc(&self) -> &str {
        &self.deadline
    }
    pub fn topic(&self) -> &str {
        &self.topic
    }
    pub fn payload(&self) -> &str {
        &self.payload
    }
}
pub enum ClaimOutcome {
    None,
    Contended,
    Claimed(Claim),
}
pub struct DeliveryReceipt {
    _confirmed: (),
}
impl DeliveryReceipt {
    pub fn confirmed(&self) -> bool {
        true
    }
}

pub(super) fn verify_ledger(
    c: &Connection,
    schema: &Schema,
    dispatcher: bool,
) -> std::result::Result<(), C> {
    if !schema.has_delivery() {
        return Err(C::Table);
    }
    one(c,b"SELECT c.relkind::text,c.relpersistence::text,NOT c.relrowsecurity,NOT c.relforcerowsecurity,NOT c.relispartition,NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.oid=c.relowner AND r.rolname=CURRENT_USER),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhrelid=c.oid OR i.inhparent=c.oid),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_trigger g WHERE g.tgrelid=c.oid AND NOT g.tgisinternal),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_rewrite w WHERE w.ev_class=c.oid),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_policy p WHERE p.polrelid=c.oid) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname='outbox_delivery'\0",&[],&["r","p","t","t","t","t","t","t","t","t"],C::Table)?;
    let actual=rows(c,b"SELECT a.attname::text,a.attnum::text,a.atttypid::text,a.attnotnull,a.atttypmod::text,a.atthasdef,a.attidentity::text,a.attgenerated::text,a.attisdropped,a.attcollation::text FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname='outbox_delivery' AND a.attnum>0 ORDER BY a.attnum\0",&[])?;
    let cols = [
        ("event_id", "1", "2950", "t"),
        ("attempt", "2", "23", "t"),
        ("lease_token", "3", "2950", "t"),
        ("claimed_at", "4", "1184", "t"),
        ("lease_until", "5", "1184", "t"),
        ("acked_at", "6", "1184", "f"),
    ];
    let expected = cols
        .iter()
        .map(|(n, i, t, v)| vec![*n, *i, *t, *v, "-1", "f", "", "", "f", "0"])
        .collect::<Vec<_>>();
    if actual != expected {
        return Err(C::Column);
    }
    let actual=rows(c,b"SELECT x.conname::text,x.contype::text,pg_catalog.pg_get_constraintdef(x.oid,false),x.convalidated,x.condeferrable,x.condeferred,x.conislocal,x.coninhcount::text,x.conparentid::text FROM pg_catalog.pg_constraint x JOIN pg_catalog.pg_class c ON c.oid=x.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname='outbox_delivery' ORDER BY x.conname::text COLLATE \"C\"\0",&[])?;
    let expected=[
        ("__xeo_delivery_ack","c","CHECK (((acked_at IS NULL) OR ((acked_at >= claimed_at) AND (acked_at < lease_until))))"),
        ("__xeo_delivery_attempt","c","CHECK (((attempt >= 1) AND (attempt <= 5)))"),
        ("__xeo_delivery_fk","f","FOREIGN KEY (event_id) REFERENCES public.outbox_events(id) ON UPDATE RESTRICT ON DELETE RESTRICT"),
        ("__xeo_delivery_lease","c","CHECK ((lease_until > claimed_at))"),
        ("__xeo_delivery_pk","p","PRIMARY KEY (event_id)"),
        ("__xeo_delivery_uq","u","UNIQUE (lease_token)"),
    ].into_iter().map(|(n,k,d)|vec![n,k,d,"t","f","f","t","0","0"]).collect::<Vec<_>>();
    if actual != expected {
        return Err(C::Constraint);
    }
    let mut actual = tenant_catalog::fk_trigger_rows(c, "outbox_delivery")?;
    let t = schema
        .models()
        .iter()
        .position(|m| m.outbox)
        .ok_or(C::Constraint)?;
    let pk = format!("__xeo_pk_{t}_0");
    let mut expected = vec![
        tenant_catalog::delivery_fk_row("outbox_events", "RI_FKey_check_ins", "5", &pk),
        tenant_catalog::delivery_fk_row("outbox_events", "RI_FKey_check_upd", "17", &pk),
    ];
    actual.sort();
    expected.sort();
    if actual != expected {
        return Err(C::Constraint);
    }
    let actual=rows(c,b"SELECT x.relname::text,pg_catalog.pg_get_indexdef(i.indexrelid,0,false),i.indisunique,i.indisprimary,i.indnullsnotdistinct,i.indisvalid,i.indisready,i.indislive,i.indimmediate,i.indpred IS NULL,i.indexprs IS NULL FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indrelid JOIN pg_catalog.pg_class x ON x.oid=i.indexrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname='outbox_delivery' ORDER BY x.relname::text COLLATE \"C\"\0",&[])?;
    let expected=[vec!["__xeo_delivery_pk","CREATE UNIQUE INDEX __xeo_delivery_pk ON public.outbox_delivery USING btree (event_id)","t","t","f","t","t","t","t","t","t"],vec!["__xeo_delivery_uq","CREATE UNIQUE INDEX __xeo_delivery_uq ON public.outbox_delivery USING btree (lease_token)","t","f","f","t","t","t","t","t","t"]];
    if actual != expected {
        return Err(C::Index);
    }
    let b = |x| if x { "t" } else { "f" };
    one(c,b"SELECT pg_catalog.has_table_privilege(CURRENT_USER,c.oid,'SELECT'),pg_catalog.has_table_privilege(CURRENT_USER,c.oid,'INSERT,UPDATE,DELETE,REFERENCES,TRIGGER,TRUNCATE,MAINTAIN,SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION,UPDATE WITH GRANT OPTION') FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname='outbox_delivery'\0",&[],&[b(dispatcher),"f"],C::Privilege)?;
    let actual=rows(c,b"SELECT a.attname::text,pg_catalog.has_column_privilege(CURRENT_USER,c.oid,a.attnum,'SELECT'),pg_catalog.has_column_privilege(CURRENT_USER,c.oid,a.attnum,'INSERT'),pg_catalog.has_column_privilege(CURRENT_USER,c.oid,a.attnum,'UPDATE'),pg_catalog.has_column_privilege(CURRENT_USER,c.oid,a.attnum,'REFERENCES,SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION,UPDATE WITH GRANT OPTION') FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname='outbox_delivery' AND a.attnum>0 ORDER BY a.attnum\0",&[])?;
    let expected = cols
        .iter()
        .map(|(n, _, _, _)| {
            vec![
                *n,
                b(dispatcher),
                b(dispatcher && *n != "acked_at"),
                b(dispatcher && *n != "event_id"),
                "f",
            ]
        })
        .collect::<Vec<_>>();
    if actual != expected {
        return Err(C::Privilege);
    }
    Ok(())
}
fn dispatcher_gate(
    c: &Connection,
    a: &ApprovedDispatcher,
) -> std::result::Result<(), DeliveryFailure> {
    application_role::verify_base(c, &a.endpoint).map_err(|_| DeliveryFailure::Catalog(C::Role))?;
    application_role::verify_version_markers(c, None)
        .map_err(|_| DeliveryFailure::Catalog(C::Role))?;
    // Deny any effective relation or sequence authority outside the two
    // reserved tables. Their exact table/column privileges are checked below.
    one(c,b"SELECT NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN('r','p','v','m','f') AND pg_catalog.left(n.nspname::text,3)<>'pg_' AND n.nspname<>'information_schema' AND NOT(n.nspname='public' AND c.relname IN('outbox_events','outbox_delivery')) AND pg_catalog.has_table_privilege(CURRENT_USER,c.oid,'SELECT,INSERT,UPDATE,DELETE,REFERENCES,TRIGGER,TRUNCATE,MAINTAIN,SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION,UPDATE WITH GRANT OPTION')),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute x JOIN pg_catalog.pg_class c ON c.oid=x.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN('r','p','v','m','f') AND x.attnum>0 AND NOT x.attisdropped AND pg_catalog.left(n.nspname::text,3)<>'pg_' AND n.nspname<>'information_schema' AND NOT(n.nspname='public' AND c.relname IN('outbox_events','outbox_delivery')) AND pg_catalog.has_column_privilege(CURRENT_USER,c.oid,x.attnum,'SELECT,INSERT,UPDATE,REFERENCES,SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION,UPDATE WITH GRANT OPTION')),NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind='S' AND pg_catalog.left(n.nspname::text,3)<>'pg_' AND n.nspname<>'information_schema' AND pg_catalog.has_sequence_privilege(CURRENT_USER,c.oid,'SELECT,USAGE,UPDATE'))\0",&[],&["t","t","t"],C::Privilege).map_err(DeliveryFailure::Catalog)?;
    lock_outbox_target(c, "outbox_delivery", false).map_err(|_| DeliveryFailure::Query)?;
    lock_outbox_target(c, "outbox_events", false).map_err(|_| DeliveryFailure::Query)?;
    let (t, m) = a
        .schema
        .models()
        .iter()
        .enumerate()
        .find(|(_, m)| m.outbox)
        .ok_or(DeliveryFailure::Catalog(C::Table))?;
    tenant_catalog::verify_table(
        c,
        &a.schema,
        t,
        m,
        true,
        false,
        CatalogMode::OutboxDispatchEvent,
    )
    .map_err(DeliveryFailure::Catalog)?;
    verify_ledger(c, &a.schema, true).map_err(DeliveryFailure::Catalog)
}

fn run<T>(
    a: &ApprovedDispatcher,
    p: &Password,
    work: impl FnOnce(&Connection) -> std::result::Result<T, DeliveryFailure>,
) -> std::result::Result<T, DeliveryError> {
    let c = Connection::connect_mode(&a.endpoint, p, "xeo-experimental-outbox-dispatcher")
        .map_err(DeliveryError::Connect)?;
    let begun = c
        .command(
            b"BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE\0",
            b"BEGIN",
        )
        .is_ok()
        && c.status() == PQTRANS_INTRANS;
    if !begun
        || c.transaction_mode(b"off").is_err()
        || c.check_setting(b"SHOW transaction_isolation\0", b"read committed")
            .is_err()
        || c.restricted_role(&a.endpoint).is_err()
    {
        return Err(DeliveryError::Begin {
            cleanup_confirmed: c.rollback(begun).is_ok(),
        });
    }
    let result = dispatcher_gate(&c, a).and_then(|_| work(&c));
    match result {
        Err(reason) => Err(DeliveryError::Operation {
            reason,
            rollback: confirmed_rollback(&c),
        }),
        Ok(v) => {
            if c.status() != PQTRANS_INTRANS
                || c.command(b"COMMIT\0", b"COMMIT").is_err()
                || c.status() != PQTRANS_IDLE
            {
                let _ = c.rollback(false);
                return Err(DeliveryError::CommitUnknown);
            }
            Ok(v)
        }
    }
}
fn text_rows(
    c: &Connection,
    sql: &'static [u8],
    params: &[(&str, u32)],
    oids: &[u32],
) -> std::result::Result<Vec<Vec<String>>, DeliveryFailure> {
    use DeliveryFailure::{Decode, Query};
    if c.status() != PQTRANS_INTRANS {
        return Err(Query);
    }
    let values = params
        .iter()
        .map(|(v, _)| CString::new(*v).map_err(|_| Decode))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let ptrs = values.iter().map(|v| v.as_ptr()).collect::<Vec<_>>();
    let types = params.iter().map(|(_, o)| *o).collect::<Vec<_>>();
    let r = Reply(
        NonNull::new(unsafe {
            PQexecParams(
                c.ptr(),
                sql.as_ptr().cast(),
                params.len() as c_int,
                types.as_ptr(),
                ptrs.as_ptr(),
                ptr::null(),
                ptr::null(),
                0,
            )
        })
        .ok_or(Query)?,
    );
    let r = r.0.as_ptr();
    if unsafe { PQresultStatus(r) } != PGRES_TUPLES_OK || c.status() != PQTRANS_INTRANS {
        return Err(Query);
    }
    let n = unsafe { PQntuples(r) };
    if !(0..=1).contains(&n) || unsafe { PQnfields(r) } != oids.len() as c_int {
        return Err(Decode);
    }
    for (i, o) in oids.iter().enumerate() {
        if unsafe { PQftype(r, i as c_int) } != *o || unsafe { PQfformat(r, i as c_int) } != 0 {
            return Err(Decode);
        }
    }
    let mut out = Vec::new();
    for i in 0..n {
        let mut row = Vec::new();
        for j in 0..oids.len() as c_int {
            if unsafe { PQgetisnull(r, i, j) } != 0 {
                return Err(Decode);
            }
            let len = unsafe { PQgetlength(r, i, j) };
            if !(0..=65536).contains(&len) {
                return Err(Decode);
            }
            let p = unsafe { PQgetvalue(r, i, j) };
            if p.is_null() {
                return Err(Decode);
            }
            let bytes = unsafe { std::slice::from_raw_parts(p.cast::<u8>(), len as usize) };
            if bytes.contains(&0) {
                return Err(Decode);
            }
            row.push(std::str::from_utf8(bytes).map_err(|_| Decode)?.to_owned());
        }
        out.push(row)
    }
    Ok(out)
}
fn uuid(s: &str) -> std::result::Result<[u8; 16], DeliveryFailure> {
    let b = s.as_bytes();
    if b.len() != 36 || [8, 13, 18, 23].iter().any(|i| b[*i] != b'-') {
        return Err(DeliveryFailure::Decode);
    }
    let digits = b.iter().copied().filter(|b| *b != b'-').collect::<Vec<_>>();
    if digits.len() != 32
        || !digits
            .iter()
            .all(|b| b.is_ascii_digit() || matches!(*b, b'a'..=b'f'))
    {
        return Err(DeliveryFailure::Decode);
    }
    let mut out = [0; 16];
    for (i, v) in out.iter_mut().enumerate() {
        *v = u8::from_str_radix(
            std::str::from_utf8(&digits[2 * i..2 * i + 2]).map_err(|_| DeliveryFailure::Decode)?,
            16,
        )
        .map_err(|_| DeliveryFailure::Decode)?
    }
    Ok(out)
}
fn deadline(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 27 {
        return false;
    }
    bytes.iter().enumerate().all(|(i, b)| match i {
        4 | 7 => *b == b'-',
        10 => *b == b'T',
        13 | 16 => *b == b':',
        19 => *b == b'.',
        26 => *b == b'Z',
        _ => b.is_ascii_digit(),
    })
}
const CANDIDATE:&[u8]=b"SELECT e.id FROM public.outbox_events e LEFT JOIN public.outbox_delivery d ON d.event_id=e.id WHERE d.event_id IS NULL OR (d.acked_at IS NULL AND d.lease_until<=pg_catalog.statement_timestamp() AND d.attempt<5) ORDER BY e.id LIMIT 1\0";
// If a ledger row already exists, acquire its row lock before the
// upsert's statement timestamp; a concurrent first insert may still race.
const CLAIM_LOCK: &[u8] =
    b"SELECT event_id FROM public.outbox_delivery WHERE event_id=$1 FOR UPDATE\0";
const CLAIM_FRESH:&[u8]=b"SELECT event_id FROM public.outbox_delivery WHERE event_id=$1 AND lease_token=$2 AND acked_at IS NULL AND lease_until>pg_catalog.clock_timestamp()\0";
const CLAIM:&[u8]=b"INSERT INTO public.outbox_delivery AS d(event_id,attempt,lease_token,claimed_at,lease_until) VALUES($1,1,pg_catalog.gen_random_uuid(),pg_catalog.statement_timestamp(),pg_catalog.statement_timestamp()+pg_catalog.make_interval(secs=>$2)) ON CONFLICT(event_id) DO UPDATE SET attempt=d.attempt+1,lease_token=excluded.lease_token,claimed_at=excluded.claimed_at,lease_until=excluded.lease_until WHERE d.acked_at IS NULL AND d.lease_until<=pg_catalog.statement_timestamp() AND d.attempt<5 RETURNING event_id,lease_token,attempt,pg_catalog.to_char(lease_until AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')\0";
const EVENT: &[u8] =
    b"SELECT id,idempotency_key,topic,payload FROM public.outbox_events WHERE id=$1\0";
// Lock the exact current token before evaluating expiry with a fresh
// database timestamp. Column UPDATE permission suffices for this row lock.
const ACK_LOCK:&[u8]=b"SELECT event_id FROM public.outbox_delivery WHERE event_id=$1 AND lease_token=$2 FOR UPDATE\0";
const ACK:&[u8]=b"WITH tick AS MATERIALIZED (SELECT pg_catalog.clock_timestamp() AS now) UPDATE public.outbox_delivery d SET acked_at=tick.now FROM tick WHERE d.event_id=$1 AND d.lease_token=$2 AND d.acked_at IS NULL AND d.lease_until>tick.now RETURNING d.event_id\0";
pub fn claim(
    a: &ApprovedDispatcher,
    p: &Password,
    lease_seconds: u16,
) -> std::result::Result<ClaimOutcome, DeliveryError> {
    if !(1..=300).contains(&lease_seconds) {
        return Err(DeliveryError::Approval);
    }
    run(a, p, |c| {
        let candidates = text_rows(c, CANDIDATE, &[], &[2950])?;
        let Some(row) = candidates.first() else {
            return Ok(ClaimOutcome::None);
        };
        let event = uuid(&row[0])?;
        let locked = text_rows(c, CLAIM_LOCK, &[(&row[0], 2950)], &[2950])?;
        if let Some(locked) = locked.first() {
            if uuid(&locked[0])? != event {
                return Err(DeliveryFailure::Decode);
            }
        }
        let seconds = lease_seconds.to_string();
        let claimed = text_rows(
            c,
            CLAIM,
            &[(&row[0], 2950), (&seconds, 23)],
            &[2950, 2950, 23, 25],
        )?;
        let Some(claimed) = claimed.first() else {
            return Ok(ClaimOutcome::Contended);
        };
        if uuid(&claimed[0])? != event {
            return Err(DeliveryFailure::Decode);
        }
        let token = uuid(&claimed[1])?;
        let attempt = claimed[2]
            .parse::<u8>()
            .map_err(|_| DeliveryFailure::Decode)?;
        if !(1..=5).contains(&attempt) || !deadline(&claimed[3]) {
            return Err(DeliveryFailure::Decode);
        }
        let events = text_rows(c, EVENT, &[(&row[0], 2950)], &[2950, 2950, 25, 25])?;
        let row = events.first().ok_or(DeliveryFailure::Decode)?;
        if uuid(&row[0])? != event {
            return Err(DeliveryFailure::Decode);
        }
        // The first-insert conflict may have waited and payload decode
        // consumes time. Never expose a claim already known expired.
        let event_param = Value::Uuid(event).encoded();
        let token_param = Value::Uuid(token).encoded();
        let fresh = text_rows(
            c,
            CLAIM_FRESH,
            &[(&event_param, 2950), (&token_param, 2950)],
            &[2950],
        )?;
        let Some(fresh) = fresh.first() else {
            return Err(DeliveryFailure::Stale);
        };
        if uuid(&fresh[0])? != event {
            return Err(DeliveryFailure::Decode);
        }
        Ok(ClaimOutcome::Claimed(Claim {
            identity: a.identity.clone(),
            event,
            key: uuid(&row[1])?,
            token,
            attempt,
            deadline: claimed[3].clone(),
            topic: row[2].clone(),
            payload: row[3].clone(),
        }))
    })
}
pub fn acknowledge(
    a: &ApprovedDispatcher,
    p: &Password,
    claim: Claim,
) -> std::result::Result<DeliveryReceipt, DeliveryError> {
    if !Arc::ptr_eq(&a.identity, &claim.identity) {
        return Err(DeliveryError::Approval);
    }
    let event = Value::Uuid(claim.event).encoded();
    let token = Value::Uuid(claim.token).encoded();
    run(a, p, |c| {
        let locked = text_rows(c, ACK_LOCK, &[(&event, 2950), (&token, 2950)], &[2950])?;
        if locked.first().map(|r| uuid(&r[0])).transpose()? != Some(claim.event) {
            return Err(DeliveryFailure::Stale);
        }
        let rows = text_rows(c, ACK, &[(&event, 2950), (&token, 2950)], &[2950])?;
        let Some(row) = rows.first() else {
            return Err(DeliveryFailure::Stale);
        };
        if uuid(&row[0])? != claim.event {
            return Err(DeliveryFailure::Decode);
        }
        Ok(DeliveryReceipt { _confirmed: () })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn delivery_approval_and_decode_limits_fail_closed() {
        let old = xeo_compiler::db::parse_schema(include_str!(
            "../../../examples/postgresql_outbox/billing.xeo"
        ))
        .unwrap();
        let new = xeo_compiler::db::parse_schema(include_str!(
            "../../../examples/postgresql_outbox_delivery/billing.xeo"
        ))
        .unwrap();
        let ca = std::env::temp_dir().join(format!("xeo-delivery-approval-{}", std::process::id()));
        std::fs::write(&ca, "fixture").unwrap();
        assert!(matches!(
            ApprovedDispatcher::new(1, "testdb", "dispatcher", &ca, &old),
            Err(DeliveryError::Approval)
        ));
        assert!(matches!(
            ApprovedDispatcher::new(
                1,
                "testdb",
                "xeo_tenant_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                &ca,
                &new
            ),
            Err(DeliveryError::Approval)
        ));
        let a = ApprovedDispatcher::new(1, "testdb", "dispatcher", &ca, &new).unwrap();
        let p = Password::new(b"test").unwrap();
        for seconds in [0, 301, u16::MAX] {
            assert!(matches!(
                claim(&a, &p, seconds),
                Err(DeliveryError::Approval)
            ));
        }
        assert_eq!(uuid("01010101-0101-0101-0101-010101010101"), Ok([1; 16]));
        for bad in [
            "01010101010101010101010101010101",
            "01010101-0101-0101-0101-01010101010A",
            "00000000-0000-0000-0000-0000000000000",
            "-1010101-0101-0101-0101-010101010101",
        ] {
            assert!(uuid(bad).is_err());
        }
        assert!(deadline("2026-12-24T00:00:00.000000Z"));
        assert!(!deadline("2026-12-24 00:00:00+00"));
        std::fs::remove_file(ca).unwrap();
    }
}
