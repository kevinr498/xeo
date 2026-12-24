#!/usr/bin/env python3
"""Actual distinct-role transactional outbox claim/ack/expiry, no external messages."""
import argparse,os,pathlib,re,secrets,subprocess,tempfile,time,uuid,select,json
ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True);ap.add_argument("--report",type=pathlib.Path,required=True);a=ap.parse_args()
root=pathlib.Path(__file__).resolve().parents[1];cli=a.compiler.resolve();results=[]
def record(label,cond):
    results.append({"test":label,"passed":bool(cond)});print("PASS" if cond else "FAIL",label,flush=True)
    if not cond:raise RuntimeError(label)
if os.environ.get("XEO_TEST_PG_TLS_DISPOSABLE")!="1":raise SystemExit("local disposable TLS fixture required")
psql=pathlib.Path(os.environ["XEO_TEST_PSQL"]).resolve(strict=True);ca=pathlib.Path(os.environ["XEO_TEST_PG_TLS_CA"]).resolve(strict=True);pf=pathlib.Path(os.environ["XEO_TEST_PG_TLS_ADMIN_PGPASS"]).resolve(strict=True)
port=int(os.environ.get("XEO_TEST_PG_MIGRATION_PORT","55433"));assert port in (55433,55434)
clean={k:v for k,v in os.environ.items() if not k.startswith("PG")}
admin=dict(clean,PGPASSFILE=str(pf),PGSSLMODE="verify-full",PGSSLROOTCERT=str(ca),PGCHANNELBINDING="require",PGREQUIREAUTH="scram-sha-256")
def run(args,env=clean,stdin=None,timeout=90):
    return subprocess.run([str(x) for x in args],cwd=root,env=env,input=stdin,capture_output=True,timeout=timeout)
def pg(db,sql=None,file=None,stdin=None,role="xeo_test_admin",env=admin):
    args=[psql,"-X","-w","-h","localhost","-p",str(port),"-U",role,"-d",db,"-v","ON_ERROR_STOP=1","-Atq"]
    return run(args+(["-f",file] if file else ["-c",sql] if sql else []),env,stdin,timeout=20)
def ok(db,sql):
    r=pg(db,sql)
    if r.returncode:raise RuntimeError("fixture SQL failed:"+r.stderr.decode(errors="replace")[-300:])
    return r.stdout
def uid(x):return str(uuid.UUID(bytes=bytes([x])*16))
db="xeo_delivery_"+secrets.token_hex(6)
app="xeo_outbox_app_"+secrets.token_hex(6);dispatcher="xeo_outbox_dispatch_"+secrets.token_hex(6)
roles=[];made_db=False
try:
    record("real-PG17-TLS",re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\n",ok("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")) is not None)
    with tempfile.TemporaryDirectory(prefix="xeo-delivery-") as tmp:
        stage=pathlib.Path(tmp);src=stage/"billing.xeo";src.write_bytes((root/"examples/postgresql_outbox_delivery/billing.xeo").read_bytes());target=stage/"cargo"
        r=run([cli,"db","generate",src]);record("compiler-generates-reviewed-v8-ledger",r.returncode==0)
        ddl=stage/"build/billing.schema.sql";metadata=stage/"build/billing.schema.json"
        record("actual-generated-ledger-FK-attempt-and-lease-check",all(x in ddl.read_bytes() for x in [b'CREATE TABLE "public"."outbox_delivery"',b"__xeo_delivery_pk",b"__xeo_delivery_uq",b"__xeo_delivery_fk",b"__xeo_delivery_attempt",b"__xeo_delivery_lease",b"__xeo_delivery_ack"]))
        record("opt-in-v8-delivery-schema",b"xeo-postgresql-schema-v8" in metadata.read_bytes() and b"outbox_delivery" in metadata.read_bytes())
        made_db=pg("postgres","CREATE DATABASE "+db).returncode==0;record("new-disposable-db",made_db)
        record("actual-generated-ledger-DDL-applied",pg(db,file=ddl).returncode==0)
        secure={};psql_env={}
        for role in (app,dispatcher):
            pw=secrets.token_hex(32);secret=stage/(role+".secret");fd=os.open(secret,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,"w") as f:f.write(pw+"\n")
            pp=stage/(role+".pgpass");fd=os.open(pp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,"w") as f:f.write(f"localhost:{port}:{db}:{role}:{pw}\n")
            d=pg("postgres",stdin=f"CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode())
            if d.returncode==0:roles.append(role)
            record("dedicated-"+("app" if role==app else "dispatcher")+"-role",d.returncode==0)
            secure[role]=secret;psql_env[role]=dict(admin,PGPASSFILE=str(pp))
        ok(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CONNECT ON DATABASE {db} TO {app},{dispatcher}; GRANT USAGE ON SCHEMA public TO {app},{dispatcher}; GRANT SELECT,INSERT ON public.invoices TO {app}; GRANT INSERT ON public.outbox_events TO {app}; GRANT SELECT ON public.outbox_events,public.outbox_delivery TO {dispatcher}; GRANT INSERT(event_id,attempt,lease_token,claimed_at,lease_until) ON public.outbox_delivery TO {dispatcher}; GRANT UPDATE(attempt,lease_token,claimed_at,lease_until,acked_at) ON public.outbox_delivery TO {dispatcher}")
        record("actual-app-no-ledger-or-event-read",ok(db,f"SELECT has_table_privilege('{app}','public.outbox_events','INSERT'),has_table_privilege('{app}','public.outbox_events','SELECT'),has_table_privilege('{app}','public.outbox_delivery','SELECT'),has_any_column_privilege('{app}','public.outbox_delivery','INSERT,UPDATE')").strip()==b"t|f|f|f")
        record("actual-dispatcher-events-read-only-ledger-column-mutation-only",ok(db,f"SELECT has_table_privilege('{dispatcher}','public.outbox_events','SELECT'),has_table_privilege('{dispatcher}','public.outbox_events','INSERT,UPDATE,DELETE'),has_table_privilege('{dispatcher}','public.outbox_delivery','INSERT,UPDATE'),has_column_privilege('{dispatcher}','public.outbox_delivery','event_id','UPDATE'),has_column_privilege('{dispatcher}','public.outbox_delivery','lease_token','UPDATE'),has_table_privilege('{dispatcher}','public.invoices','SELECT,INSERT,UPDATE')").strip()==b"t|f|f|f|t|f")
        env=dict(clean,XEO_PG_TEST_DB=db,XEO_PG_TEST_CA=str(ca),XEO_PG_DELIVERY_PORT=str(port),XEO_PG_OUTBOX_ROLE=app,XEO_PG_OUTBOX_PASSWORD_FILE=str(secure[app]),XEO_PG_DISPATCH_ROLE=dispatcher,XEO_PG_DISPATCH_PASSWORD_FILE=str(secure[dispatcher]))
        build=run(["cargo","test","--offline","--locked","-p","xeo-postgres","--features","libpq","--target-dir",target,"--test","outbox_delivery_live","--no-run"],env,timeout=180)
        if build.returncode:print(build.stderr.decode(errors="replace")[-1400:])
        record("optional-delivery-live-fixture-built",build.returncode==0)
        matches=re.findall(rb"Executable tests/outbox_delivery_live\.rs \(([^)]+)\)",build.stdout+build.stderr)
        if len(matches)!=1:print((build.stdout+build.stderr).decode(errors="replace")[-1200:])
        record("exact-one-built-live-test-binary",len(matches)==1)
        test_binary=pathlib.Path(os.fsdecode(matches[0]))
        if not test_binary.is_absolute():test_binary=root/test_binary
        record("actual-test-binary-in-isolated-target",test_binary.is_file() and os.access(test_binary,os.X_OK) and target.resolve() in test_binary.resolve().parents)
        def cmd(name):return [str(test_binary),name,"--ignored","--exact","--nocapture","--test-threads=1"]
        def trial(name):
            r=run(cmd(name),env,timeout=65)
            if r.returncode:print((r.stdout+r.stderr).decode(errors="replace")[-1200:])
            record("actual-"+name,r.returncode==0 and b"1 passed; 0 failed" in r.stdout)
        def counts():return ok(db,"SELECT (SELECT count(*) FROM public.invoices),(SELECT count(*) FROM public.outbox_events),(SELECT count(*) FROM public.outbox_delivery)").strip()
        def sessions():return ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename IN ('{app}','{dispatcher}')").strip()
        def observe(name,marker,callback):
            process=subprocess.Popen(cmd(name),cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            output=b"";observed=False;end=time.monotonic()+30
            try:
                while time.monotonic()<end:
                    ready,_,_=select.select([process.stdout],[],[],.1)
                    if ready:
                        c=os.read(process.stdout.fileno(),4096)
                        if not c:break
                        output+=c
                        if not observed and marker in output:
                            observed=True;callback()
                    elif process.poll() is not None:break
                if process.poll() is None:process.wait(timeout=10)
                if process.returncode:print(output.decode(errors="replace")[-1500:])
                record("actual-"+name,process.returncode==0 and observed and b"1 passed; 0 failed" in output)
            finally:
                if process.poll() is None:process.kill();process.wait()
        def before_enqueue_commit():
            record("independent-observer-sees-no-uncommitted-invoice-event-or-ledger",counts()==b"0|0|0")
            record("actual-one-open-app-transaction-before-commit",ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{app}' AND state='idle in transaction'").strip()==b"1")
            trial("delivery_claim_none")
            record("dispatcher-claim-none-while-business-transaction-open",counts()==b"0|0|0")
        observe("delivery_enqueue_visibility",b"DELIVERY_ENQUEUE_UNCOMMITTED",before_enqueue_commit)
        record("actual-event-and-business-committed-ledger-empty",counts()==b"1|1|0")
        def claimed_before_ack():
            q=ok(db,f"SELECT event_id,attempt,acked_at IS NULL,lease_until>clock_timestamp(),lease_until>claimed_at FROM public.outbox_delivery")
            record("one-actual-committed-claim-ledger-row-before-ack",q.strip()==f"{uid(21)}|1|t|t|t".encode())
            record("claim-returned-with-no-unresolved-dispatcher-transaction",ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{dispatcher}' AND xact_start IS NOT NULL").strip()==b"0")
        observe("delivery_concurrent_claim_and_ack",b"DELIVERY_CLAIM_COMMITTED",claimed_before_ack)
        record("actual-acknowledged-exact-first-event",ok(db,f"SELECT event_id,attempt,acked_at IS NOT NULL,acked_at>=claimed_at,acked_at<lease_until FROM public.outbox_delivery").strip()==f"{uid(21)}|1|t|t|t".encode())
        trial("delivery_expiry_reclaim_stale_ack")
        record("actual-expired-lease-reclaimed-once-old-token-cannot-ack",ok(db,f"SELECT attempt,acked_at IS NOT NULL FROM public.outbox_delivery WHERE event_id='{uid(22)}'").strip()==b"2|t")
        trial("delivery_attempt_cap_and_expired_ack")
        record("actual-five-attempt-cap-retains-exhausted-unacked-event",ok(db,f"SELECT attempt,acked_at IS NULL,lease_until<=clock_timestamp() FROM public.outbox_delivery WHERE event_id='{uid(23)}'").strip()==b"5|t|t")
        trial("delivery_wrong_approval_consumes_without_ack")
        record("actual-wrong-approval-never-acks-recovery-claim-succeeds",ok(db,f"SELECT attempt,acked_at IS NOT NULL FROM public.outbox_delivery WHERE event_id='{uid(24)}'").strip()==b"2|t")
        record("exact-invoice-event-and-ledger-counts",counts()==b"4|4|4")
        record("actual-unique-lease-tokens-and-valid-attempts",ok(db,"SELECT count(DISTINCT lease_token),sum(attempt),count(acked_at) FROM public.outbox_delivery").strip()==b"4|10|3")
        record("actual-payload-remains-unchanged-immutable-event-data",ok(db,"SELECT count(*) FROM public.outbox_events WHERE topic='invoice.created' AND payload=$$invoice y'; DROP TABLE invoices; --$$").strip()==b"4")
        data_before=ok(db,"SELECT event_id,attempt,lease_token,claimed_at,lease_until,acked_at FROM public.outbox_delivery ORDER BY event_id")
        def drift(label,sql,restore,kind):
            ok(db,sql)
            try:
                trial("delivery_dispatcher_denied" if kind=="dispatch" else "delivery_app_denied")
                record(label+"-no-event-or-ledger-mutation",counts()==b"4|4|4" and ok(db,"SELECT event_id,attempt,lease_token,claimed_at,lease_until,acked_at FROM public.outbox_delivery ORDER BY event_id")==data_before and sessions()==b"0")
            finally:ok(db,restore)
        drift("app-extra-ledger-SELECT",f"GRANT SELECT ON public.outbox_delivery TO {app}",f"REVOKE SELECT ON public.outbox_delivery FROM {app}","app")
        drift("app-extra-ledger-UPDATE-column",f"GRANT UPDATE(acked_at) ON public.outbox_delivery TO {app}",f"REVOKE UPDATE(acked_at) ON public.outbox_delivery FROM {app}","app")
        drift("dispatcher-extra-event-INSERT",f"GRANT INSERT ON public.outbox_events TO {dispatcher}",f"REVOKE INSERT ON public.outbox_events FROM {dispatcher}","dispatch")
        drift("dispatcher-extra-business-SELECT",f"GRANT SELECT ON public.invoices TO {dispatcher}",f"REVOKE SELECT ON public.invoices FROM {dispatcher}","dispatch")
        drift("dispatcher-extra-ledger-event-id-UPDATE",f"GRANT UPDATE(event_id) ON public.outbox_delivery TO {dispatcher}",f"REVOKE UPDATE(event_id) ON public.outbox_delivery FROM {dispatcher}","dispatch")
        drift("dispatcher-missing-ledger-ack-update",f"REVOKE UPDATE(acked_at) ON public.outbox_delivery FROM {dispatcher}",f"GRANT UPDATE(acked_at) ON public.outbox_delivery TO {dispatcher}","dispatch")
        drift("dispatcher-ledger-table-wide-UPDATE",f"GRANT UPDATE ON public.outbox_delivery TO {dispatcher}",f"REVOKE UPDATE ON public.outbox_delivery FROM {dispatcher}","dispatch")
        # Table-wide REVOKE removes only table ACL; restore intended column grants if required.
        ok(db,f"GRANT UPDATE(attempt,lease_token,claimed_at,lease_until,acked_at) ON public.outbox_delivery TO {dispatcher}")
        drift("disabled-ledger-FK-trigger-dispatch", "ALTER TABLE public.outbox_delivery DISABLE TRIGGER ALL","ALTER TABLE public.outbox_delivery ENABLE TRIGGER ALL","dispatch")
        drift("disabled-event-FK-trigger-app","ALTER TABLE public.outbox_events DISABLE TRIGGER ALL","ALTER TABLE public.outbox_events ENABLE TRIGGER ALL","app")
        drift("unapproved-ledger-index","CREATE INDEX rogue_delivery_index ON public.outbox_delivery(attempt)","DROP INDEX public.rogue_delivery_index","dispatch")
        trial("delivery_claim_none")
        record("restored-dispatcher-sees-no-eligible-events",counts()==b"4|4|4" and sessions()==b"0")
        # Admin-only fault fixture for the lock-wait edge: seed one expired
        # ledger row and hold it long enough that a 1s lease calculated too
        # early would have expired. All earlier event enqueue tests use the app.
        ok(db,f"INSERT INTO public.invoices(id,cents) VALUES('{uid(15)}',84); INSERT INTO public.outbox_events(id,idempotency_key,topic,payload) VALUES('{uid(25)}','{uid(35)}','invoice.created',$$invoice y'; DROP TABLE invoices; --$$); INSERT INTO public.outbox_delivery(event_id,attempt,lease_token,claimed_at,lease_until) VALUES('{uid(25)}',1,gen_random_uuid(),clock_timestamp()-interval '1 min',clock_timestamp()-interval '30 seconds')")
        before=ok(db,f"SELECT event_id,attempt,lease_token,claimed_at,lease_until,acked_at FROM public.outbox_delivery WHERE event_id='{uid(25)}'")
        args=[psql,"-X","-w","-h","localhost","-p",str(port),"-U","xeo_test_admin","-d",db,"-v","ON_ERROR_STOP=1","-Atq","-c",f"BEGIN; SELECT event_id FROM public.outbox_delivery WHERE event_id='{uid(25)}' FOR UPDATE; SELECT pg_sleep(1.5); COMMIT"]
        held_start=ok(db,"SELECT extract(epoch FROM clock_timestamp())").strip().decode()
        assert re.fullmatch(r"[0-9]+[.][0-9]+",held_start)
        holder=subprocess.Popen([str(x) for x in args],cwd=root,env=admin,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            limit=time.monotonic()+3
            while time.monotonic()<limit:
                held=ok(db,"SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND wait_event='PgSleep' AND xact_start IS NOT NULL").strip()
                if held==b"1":break
                time.sleep(.03)
            record("actual-expired-ledger-row-lock-held",held==b"1")
            start=time.monotonic()
            q=run(cmd("delivery_claim_after_locked_expiry"),env,timeout=10)
            elapsed=time.monotonic()-start
            if q.returncode:print((q.stdout+q.stderr).decode(errors="replace")[-1000:])
            record("locked-candidate-claim-safe-outcome",q.returncode==0 and b"1 passed; 0 failed" in q.stdout and elapsed>.7)
            if b"DELIVERY_LOCKED_CLAIM_FRESH" in q.stdout:
                row=ok(db,f"SELECT attempt,acked_at IS NULL,lease_until-claimed_at=interval '1 second',extract(epoch FROM claimed_at)>={held_start}::numeric+0.8 FROM public.outbox_delivery WHERE event_id='{uid(25)}'").strip()
                record("actual-lock-wait-lease-recomputed-after-lock",row==b"2|t|t|t")
            elif b"DELIVERY_LOCKED_CLAIM_STALE_ROLLBACK" in q.stdout:
                record("actual-expired-claim-rolled-back-no-receipt",ok(db,f"SELECT event_id,attempt,lease_token,claimed_at,lease_until,acked_at FROM public.outbox_delivery WHERE event_id='{uid(25)}'")==before)
            else:record("explicit-safe-lock-outcome-marker",False)
        finally:
            holder.wait(timeout=5)
        record("final-no-residual-app-or-dispatcher-sessions",sessions()==b"0")

        # Raw PostgreSQL independently rejects unapproved role operations.
        for label,r,sql in [
            ("app-read-events",app,"SELECT * FROM public.outbox_events"),
            ("app-read-ledger",app,"SELECT * FROM public.outbox_delivery"),
            ("app-write-ledger",app,"INSERT INTO public.outbox_delivery(event_id,attempt,lease_token,claimed_at,lease_until) VALUES(gen_random_uuid(),1,gen_random_uuid(),now(),now()+interval '1 min')"),
            ("dispatcher-update-event",dispatcher,"UPDATE public.outbox_events SET topic='x'"),
            ("dispatcher-delete-event",dispatcher,"DELETE FROM public.outbox_events"),
            ("dispatcher-business-read",dispatcher,"SELECT * FROM public.invoices"),
            ("dispatcher-ledger-event-id-update",dispatcher,"UPDATE public.outbox_delivery SET event_id=gen_random_uuid()"),
        ]:
            r0=pg(db,sql,role=r,env=psql_env[r]);record("actual-PG-denies-"+label,r0.returncode!=0)
finally:
    if made_db:record("disposable-DB-dropped",pg("postgres","DROP DATABASE "+db+" WITH (FORCE)").returncode==0)
    for r in roles:record("disposable-role-dropped-"+("app" if r==app else "dispatcher"),pg("postgres","DROP ROLE "+r).returncode==0)
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps({"total":len(results),"passed":sum(x["passed"] for x in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} delivery checks passed")
