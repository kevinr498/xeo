#!/usr/bin/env python3
"""Actual atomic compiler-sealed transactional outbox enqueue, no external dispatch."""
import argparse,hashlib,json,os,pathlib,re,secrets,select,subprocess,tempfile,time,uuid
ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True);ap.add_argument("--report",type=pathlib.Path,required=True);a=ap.parse_args()
root=pathlib.Path(__file__).resolve().parents[1];cli=a.compiler.resolve();results=[]
def record(label,cond):
    results.append({"test":label,"passed":bool(cond)});print("PASS" if cond else "FAIL",label,flush=True)
    if not cond:raise RuntimeError(label)
if os.environ.get("XEO_TEST_PG_TLS_DISPOSABLE")!="1":raise SystemExit("isolated PostgreSQL TLS fixture required")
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
    if r.returncode:raise RuntimeError("fixture SQL failure:"+r.stderr.decode(errors="replace")[-300:])
    return r.stdout
def uid(x):return str(uuid.UUID(bytes=bytes([x])*16))
db="xeo_outbox_"+secrets.token_hex(6);role="xeo_outbox_app_"+secrets.token_hex(6)
made_db=made_role=False
try:
    probe=pg("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")
    record("real-PG17-TLS",probe.returncode==0 and re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\n",probe.stdout) is not None)
    with tempfile.TemporaryDirectory(prefix="xeo-outbox-") as tmp:
        stage=pathlib.Path(tmp);src=stage/"billing.xeo";src.write_bytes((root/"examples/postgresql_outbox/billing.xeo").read_bytes());target=stage/"cargo"
        record("compile-actual-sealed-outbox-source",run([cli,"db","generate",src]).returncode==0)
        ddl=stage/"build/billing.schema.sql";schema=stage/"build/billing.schema.json"
        record("actual-DDL-reserves-one-outbox-table-and-two-unique-identities",b'CREATE TABLE "public"."outbox_events"' in ddl.read_bytes() and b'__xeo_pk_1_0' in ddl.read_bytes() and b'__xeo_uq_1_1' in ddl.read_bytes())
        record("outbox-metadata-present",b"outbox" in schema.read_bytes() and b"publish_invoice" in schema.read_bytes())
        made_db=pg("postgres","CREATE DATABASE "+db).returncode==0
        record("disposable-DB-created",made_db)
        record("actual-generated-DDL-applied",pg(db,file=ddl).returncode==0)
        pw=secrets.token_hex(32);secret=stage/"secret";fd=os.open(secret,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:f.write(pw+"\n")
        r=pg("postgres",stdin=f"CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode());made_role=r.returncode==0
        record("separate-least-privilege-role-created",made_role)
        ok(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CONNECT ON DATABASE {db} TO {role}; GRANT USAGE ON SCHEMA public TO {role}; GRANT SELECT,INSERT ON public.invoices TO {role}; GRANT INSERT ON public.outbox_events TO {role}")
        rolepriv=ok(db,f"SELECT has_table_privilege('{role}','public.outbox_events','INSERT'),has_table_privilege('{role}','public.outbox_events','SELECT'),has_table_privilege('{role}','public.outbox_events','UPDATE'),has_table_privilege('{role}','public.outbox_events','DELETE')")
        record("actual-outbox-app-INSERT-only-grant",rolepriv.strip()==b"t|f|f|f")
        env=dict(clean,XEO_PG_TEST_DB=db,XEO_PG_TEST_CA=str(ca),XEO_PG_OUTBOX_ROLE=role,XEO_PG_OUTBOX_PASSWORD_FILE=str(secret),XEO_PG_OUTBOX_PORT=str(port))
        built=run(["cargo","test","--offline","--locked","-p","xeo-postgres","--features","libpq","--target-dir",target,"--test","outbox_live","--no-run"],env,timeout=180)
        if built.returncode:print(built.stderr.decode(errors="replace")[-800:])
        record("actual-optional-outbox-test-binary-built",built.returncode==0)
        def cmd(name):return ["cargo","test","--offline","--locked","-p","xeo-postgres","--features","libpq","--target-dir",target,"--test","outbox_live","--",name,"--ignored","--exact","--nocapture","--test-threads=1"]
        def states():return ok(db,"SELECT (SELECT count(*) FROM public.invoices),(SELECT count(*) FROM public.outbox_events)").strip()
        def sessions():return int(ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}'").strip())
        def trial(name):
            r=run(cmd(name),env=env,timeout=60)
            if r.returncode:print((r.stdout+r.stderr).decode(errors="replace")[-1000:])
            record("actual-"+name,r.returncode==0 and b"1 passed; 0 failed" in r.stdout)
        def observe(name,token,times,observer):
            # Binary stdout is read by line to establish the actual phase;
            # then a separate verified-TLS administrator connection observes it.
            process=subprocess.Popen(cmd(name),cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            output=b"";seen=0;end=time.monotonic()+45
            try:
                while time.monotonic()<end:
                    ready,_,_=select.select([process.stdout],[],[],.1)
                    if ready:
                        chunk=os.read(process.stdout.fileno(),4096)
                        if not chunk:break
                        output+=chunk
                        while output.count(token)>seen:
                            seen+=1;observer(seen)
                    elif process.poll() is not None:break
                if process.poll() is None:process.wait(timeout=10)
                if process.returncode:print(output.decode(errors="replace")[-1200:])
                record("actual-"+name,process.returncode==0 and b"1 passed; 0 failed" in output and seen==times)
            finally:
                if process.poll() is None:process.kill();process.wait()
        def before_commit(i):
            record("actual-independent-observer-sees-neither-row-before-commit",states()==b"0|0")
            q=ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}' AND xact_start IS NOT NULL AND state='idle in transaction'")
            record("actual-one-open-transaction-at-completed-enqueue",q.strip()==b"1")
        observe("outbox_commit_and_visibility",b"OUTBOX_BEFORE_COMMIT",1,before_commit)
        record("actual-business-and-outbox-rows-commit-together",states()==b"1|1")
        actual=ok(db,f"SELECT id,cents FROM public.invoices WHERE id='{uid(11)}'; SELECT id,idempotency_key,topic,payload FROM public.outbox_events WHERE id='{uid(21)}'")
        expect=f"{uid(11)}|84\n{uid(21)}|{uid(31)}|invoice.created|invoice x'; DROP TABLE invoices; --\n".encode()
        record("exact-bound-malicious-looking-payload-is-data",actual==expect)
        def poisoned(i):record(f"actual-duplicate-attempt-{i}-no-visible-business-row-and-no-session",states()==b"1|1" and sessions()==0)
        observe("outbox_duplicate_id_and_key_roll_back",b"OUTBOX_POISON_CONFIRMED",2,poisoned)
        record("both-duplicate-ID-and-key-roll-back-entire-business-work",states()==b"1|1")
        trial("outbox_rollback_drop_and_reuse_key")
        record("explicit-rollback-and-Drop-release-key-before-reuse",states()==b"2|2")
        trial("outbox_wrong_order_nominal_incomplete_and_extra")
        record("wrong-typed-order-incomplete-extra-no-rows",states()==b"2|2")
        exact_rows=ok(db,"SELECT id,cents FROM public.invoices ORDER BY id; SELECT id,idempotency_key,topic,payload FROM public.outbox_events ORDER BY id")
        expected_rows=(f"{uid(11)}|84\n{uid(16)}|84\n"+f"{uid(21)}|{uid(31)}|invoice.created|invoice x'; DROP TABLE invoices; --\n"+f"{uid(25)}|{uid(33)}|invoice.created|invoice x'; DROP TABLE invoices; --\n").encode()
        record("exact-final-business-and-event-identities-and-payload",exact_rows==expected_rows)
        def drift(label,sql,restore):
            ok(db,sql)
            try:
                trial("outbox_catalog_denied_before_business")
                record(label+"-no-application-rows-or-sessions",states()==b"2|2" and sessions()==0)
            finally:ok(db,restore)
        drift("missing-idempotency-unique-constraint","ALTER TABLE public.outbox_events DROP CONSTRAINT __xeo_uq_1_1","ALTER TABLE public.outbox_events ADD CONSTRAINT __xeo_uq_1_1 UNIQUE(idempotency_key)")
        drift("missing-primary-event-constraint","ALTER TABLE public.outbox_events DROP CONSTRAINT __xeo_pk_1_0","ALTER TABLE public.outbox_events ADD CONSTRAINT __xeo_pk_1_0 PRIMARY KEY(id)")
        drift("unapproved-extra-index","CREATE INDEX rogue_outbox_index ON public.outbox_events(topic)","DROP INDEX public.rogue_outbox_index")
        drift("unexpected-outbox-SELECT-grant",f"GRANT SELECT ON public.outbox_events TO {role}",f"REVOKE SELECT ON public.outbox_events FROM {role}")
        drift("missing-outbox-INSERT-grant",f"REVOKE INSERT ON public.outbox_events FROM {role}",f"GRANT INSERT ON public.outbox_events TO {role}")
        drift("unexpected-outbox-RLS","ALTER TABLE public.outbox_events ENABLE ROW LEVEL SECURITY","ALTER TABLE public.outbox_events DISABLE ROW LEVEL SECURITY")
        ok(db,"CREATE FUNCTION public.outbox_probe() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$")
        drift("unexpected-outbox-trigger","CREATE TRIGGER outbox_probe BEFORE INSERT ON public.outbox_events FOR EACH ROW EXECUTE FUNCTION public.outbox_probe()","DROP TRIGGER outbox_probe ON public.outbox_events")
        drift("unexpected-business-trigger","CREATE TRIGGER invoice_probe BEFORE INSERT ON public.invoices FOR EACH ROW EXECUTE FUNCTION public.outbox_probe()","DROP TRIGGER invoice_probe ON public.invoices")
        ok(db,"DROP FUNCTION public.outbox_probe()")
        drift("unexpected-business-index","CREATE INDEX rogue_invoice_index ON public.invoices(cents)","DROP INDEX public.rogue_invoice_index")
        # Writable view drift remains operational-looking, but it cannot replace a sealed business table.
        ok(db,f"ALTER TABLE public.invoices RENAME TO invoices_hold; CREATE VIEW public.invoices AS SELECT * FROM public.invoices_hold; GRANT SELECT,INSERT ON public.invoices TO {role}")
        try:
            trial("outbox_catalog_denied_before_business")
            record("writable-view-business-drift-refused-before-application",states()==b"2|2" and sessions()==0)
        finally:ok(db,"DROP VIEW public.invoices; ALTER TABLE public.invoices_hold RENAME TO invoices")
        trial("outbox_unmarked_generic_denied")
        record("generic-unmarked-plans-no-mutation",states()==b"2|2" and sessions()==0)
        # The ordinary role itself cannot select, mutate or dispatch outbox rows.
        pp=stage/"app.pgpass";fd=os.open(pp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:f.write(f"localhost:{port}:{db}:{role}:{pw}\n")
        ae=dict(admin,PGPASSFILE=str(pp))
        for statement in ("SELECT * FROM public.outbox_events","UPDATE public.outbox_events SET topic='x'","DELETE FROM public.outbox_events"):
            q=pg(db,statement,role=role,env=ae)
            record("actual-PG-role-refuses-"+statement.split()[0].lower(),q.returncode!=0)
        record("all-original-rows-intact",ok(db,"SELECT id,cents FROM public.invoices ORDER BY id; SELECT id,idempotency_key,topic,payload FROM public.outbox_events ORDER BY id")==expected_rows)
        record("no-residual-sessions",sessions()==0)
finally:
    if made_db:record("disposable-DB-removed",pg("postgres","DROP DATABASE "+db+" WITH (FORCE)").returncode==0)
    if made_role:record("disposable-role-removed",pg("postgres","DROP ROLE "+role).returncode==0)
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps({"total":len(results),"passed":sum(x["passed"] for x in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} outbox checks passed")
