#!/usr/bin/env python3
"""Actual sealed ordinary PostgreSQL UPDATE role and transaction checks."""
import argparse,json,os,pathlib,re,secrets,subprocess,tempfile,time,uuid,select
ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True);ap.add_argument("--report",type=pathlib.Path,required=True);a=ap.parse_args()
root=pathlib.Path(__file__).resolve().parents[1];cli=a.compiler.resolve();results=[]
def record(label,cond):
    results.append({"test":label,"passed":bool(cond)});print("PASS" if cond else "FAIL",label,flush=True)
    if not cond:raise RuntimeError(label)
if os.environ.get("XEO_TEST_PG_TLS_DISPOSABLE")!="1":raise SystemExit("explicit isolated TLS PostgreSQL fixture required")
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
    q=pg(db,sql)
    if q.returncode:raise RuntimeError("fixture SQL failed:"+q.stderr.decode(errors="replace")[-300:])
    return q.stdout
def uid(x):return str(uuid.UUID(bytes=bytes([x])*16))
db="xeo_update_"+secrets.token_hex(6);role="xeo_update_app_"+secrets.token_hex(6);made_db=made_role=False
try:
    record("actual-PG17-TLS",re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\n",ok("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")) is not None)
    with tempfile.TemporaryDirectory(prefix="xeo-typed-update-") as tmp:
        stage=pathlib.Path(tmp);src=stage/"billing.xeo";src.write_bytes((root/"examples/postgresql_update/billing.xeo").read_bytes());target=stage/"cargo"
        r=run([cli,"db","generate",src]);record("compile-sealed-UPDATE-schema",r.returncode==0)
        ddl=stage/"build/billing.schema.sql";metadata=stage/"build/billing.schema.json"
        record("metadata-declares-bound-update",b"update" in metadata.read_bytes() and b"revise_invoice" in metadata.read_bytes())
        made_db=pg("postgres","CREATE DATABASE "+db).returncode==0;record("new-disposable-DB",made_db)
        record("actual-compiler-DDL-applied",pg(db,file=ddl).returncode==0)
        pw=secrets.token_hex(32);secret=stage/"secret";fd=os.open(secret,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:f.write(pw+"\n")
        r=pg("postgres",stdin=f"CREATE ROLE {role} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode());made_role=r.returncode==0;record("dedicated-scoped-update-role",made_role)
        ok(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CONNECT ON DATABASE {db} TO {role}; GRANT USAGE ON SCHEMA public TO {role}; GRANT SELECT,INSERT ON public.invoices TO {role}; GRANT UPDATE(cents) ON public.invoices TO {role}; INSERT INTO public.invoices(id,cents,installments,number) VALUES('{uid(7)}',42,1,7),('{uid(8)}',43,2,8)")
        record("actual-column-only-update-no-table-or-PK-mutation",ok(db,f"SELECT has_table_privilege('{role}','public.invoices','UPDATE'),has_column_privilege('{role}','public.invoices','cents','UPDATE'),has_column_privilege('{role}','public.invoices','id','UPDATE'),has_column_privilege('{role}','public.invoices','installments','UPDATE')").strip()==b"f|t|f|f")
        invalid=pg(db,"UPDATE public.invoices SET installments=256")
        record("actual-generated-width-check-enforces-UInt8",invalid.returncode!=0)
        env=dict(clean,XEO_PG_TEST_DB=db,XEO_PG_TEST_CA=str(ca),XEO_PG_UPDATE_PORT=str(port),XEO_PG_UPDATE_ROLE=role,XEO_PG_UPDATE_PASSWORD_FILE=str(secret))
        b=run(["cargo","test","--offline","--locked","-p","xeo-postgres","--features","libpq","--target-dir",target,"--test","update_live","--no-run"],env,timeout=180)
        if b.returncode:print(b.stderr.decode(errors="replace")[-1200:])
        record("actual-update-live-test-binary-built",b.returncode==0)
        matches=re.findall(rb"Executable tests/update_live\.rs \(([^)]+)\)",b.stdout+b.stderr)
        record("exact-built-test-path",len(matches)==1)
        binary=pathlib.Path(os.fsdecode(matches[0]))
        if not binary.is_absolute():binary=root/binary
        record("actual-test-binary-in-isolated-target",binary.is_file() and os.access(binary,os.X_OK) and target.resolve() in binary.resolve().parents)
        def cmd(name):return [str(binary),name,"--ignored","--exact","--nocapture","--test-threads=1"]
        def trial(name):
            q=run(cmd(name),env,timeout=50)
            if q.returncode:print((q.stdout+q.stderr).decode(errors="replace")[-1200:])
            record("actual-"+name,q.returncode==0 and b"1 passed; 0 failed" in q.stdout)
        def data():return ok(db,"SELECT id,cents,installments,number FROM public.invoices ORDER BY id")
        def sessions():return ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}'").strip()
        def observe(name,marker,callback):
            proc=subprocess.Popen(cmd(name),cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            output=b"";seen=False;limit=time.monotonic()+30
            try:
                while time.monotonic()<limit:
                    ready,_,_=select.select([proc.stdout],[],[],.1)
                    if ready:
                        chunk=os.read(proc.stdout.fileno(),4096)
                        if not chunk:break
                        output+=chunk
                        if not seen and marker in output:
                            seen=True;callback()
                    elif proc.poll() is not None:break
                if proc.poll() is None:proc.wait(timeout=5)
                if proc.returncode:print(output.decode(errors="replace")[-1200:])
                record("actual-"+name,seen and proc.returncode==0 and b"1 passed; 0 failed" in output)
            finally:
                if proc.poll() is None:proc.kill();proc.wait()
        seed=data()
        record("ordinary-UPDATE-exact-two-seed-rows",seed==f"{uid(7)}|42|1|7\n{uid(8)}|43|2|8\n".encode())
        def before_commit():
            record("independent-observer-sees-old-42-prior-UPDATE-COMMIT",data()==seed)
            record("actual-open-owned-update-transaction",ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}' AND state='idle in transaction' AND xact_start IS NOT NULL").strip()==b"1")
        observe("update_read_own_write_and_visibility",b"UPDATE_BEFORE_COMMIT",before_commit)
        baseline=f"{uid(7)}|84|1|7\n{uid(8)}|43|2|8\n".encode()
        record("actual-committed-exactly-one-UPDATE",data()==baseline and sessions()==b"0")
        def failed_handle():
            record("actual-zero-row-UPDATE-rollback-prior-insert-before-consuming-handle",data()==baseline and sessions()==b"0")
        observe("update_missing_pk_rolls_prior_insert_back",b"UPDATE_FAILED_HANDLE_OBSERVED",failed_handle)
        ok(db,f"GRANT UPDATE(number) ON public.invoices TO {role}")
        try:
            trial("update_second_unique_failure_rolls_back_first")
            record("actual-second-UPDATE-unique-failure-rolls-back-first",data()==baseline and sessions()==b"0")
        finally:ok(db,f"REVOKE UPDATE(number) ON public.invoices FROM {role}")
        trial("update_wrong_order_type_extra_incomplete")
        record("wrong-nominal-type/order/extra/incomplete-unchanged",data()==baseline and sessions()==b"0")
        trial("update_role_cannot_use_ordinary_plan")
        record("narrow-update-role-refused-by-generic-app-approval",data()==baseline and sessions()==b"0")
        def drift(label,sql,restore,database=db):
            ok(database,sql)
            try:
                trial("update_catalog_or_role_denied_before_work")
                record(label+"-no-committed-mutation-or-session",data()==baseline and sessions()==b"0")
            finally:ok(database,restore)
        drift("table-wide-UPDATE",f"GRANT UPDATE ON public.invoices TO {role}",f"REVOKE UPDATE ON public.invoices FROM {role}")
        ok(db,f"GRANT UPDATE(cents) ON public.invoices TO {role}")
        drift("unapproved-PK-column-UPDATE",f"GRANT UPDATE(id) ON public.invoices TO {role}",f"REVOKE UPDATE(id) ON public.invoices FROM {role}")
        drift("unapproved-installments-column-UPDATE",f"GRANT UPDATE(installments) ON public.invoices TO {role}",f"REVOKE UPDATE(installments) ON public.invoices FROM {role}")
        drift("unapproved-number-column-UPDATE",f"GRANT UPDATE(number) ON public.invoices TO {role}",f"REVOKE UPDATE(number) ON public.invoices FROM {role}")
        drift("missing-required-UPDATE-column",f"REVOKE UPDATE(cents) ON public.invoices FROM {role}",f"GRANT UPDATE(cents) ON public.invoices TO {role}")
        drift("approved-column-with-grant-option",f"GRANT UPDATE(cents) ON public.invoices TO {role} WITH GRANT OPTION",f"REVOKE GRANT OPTION FOR UPDATE(cents) ON public.invoices FROM {role}")
        drift("extra-DELETE",f"GRANT DELETE ON public.invoices TO {role}",f"REVOKE DELETE ON public.invoices FROM {role}")
        drift("extra-TEMP",f"GRANT TEMP ON DATABASE {db} TO {role}",f"REVOKE TEMP ON DATABASE {db} FROM {role}")
        drift("role-owner-of-model",f"ALTER TABLE public.invoices OWNER TO {role}","ALTER TABLE public.invoices OWNER TO xeo_test_admin")
        ok(db,f"GRANT SELECT,INSERT ON public.invoices TO {role}; GRANT UPDATE(cents) ON public.invoices TO {role}")
        ok(db,"CREATE TABLE public.unrelated(id integer)")
        drift("unrelated-column-UPDATE",f"GRANT UPDATE(id) ON public.unrelated TO {role}",f"REVOKE UPDATE(id) ON public.unrelated FROM {role}")
        drift("extra-model-index","CREATE INDEX rogue_update_ix ON public.invoices(cents)","DROP INDEX public.rogue_update_ix")
        ok(db,"CREATE FUNCTION public.update_probe() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$")
        drift("unexpected-update-trigger","CREATE TRIGGER update_probe BEFORE UPDATE ON public.invoices FOR EACH ROW EXECUTE FUNCTION public.update_probe()","DROP TRIGGER update_probe ON public.invoices")
        ok(db,"DROP FUNCTION public.update_probe()")
        drift("unapproved-RLS","ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY","ALTER TABLE public.invoices DISABLE ROW LEVEL SECURITY")
        def conflict():
            record("actual-serializable-lookup-open-before-other-write",ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}' AND state='idle in transaction' AND xact_start IS NOT NULL").strip()==b"1")
            record("independent-real-concurrent-write-committed",pg(db,f"BEGIN ISOLATION LEVEL SERIALIZABLE; UPDATE public.invoices SET cents=85 WHERE id='{uid(7)}'; COMMIT").returncode==0)
        observe("update_serializable_conflict",b"UPDATE_BEFORE_CONFLICT",conflict)
        record("actual-serialization-failure-kept-only-independent-commit",data()==f"{uid(7)}|85|1|7\n{uid(8)}|43|2|8\n".encode() and sessions()==b"0")
        pp=stage/"app.pgpass";fd=os.open(pp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:f.write(f"localhost:{port}:{db}:{role}:{pw}\n")
        ae=dict(admin,PGPASSFILE=str(pp))
        for label,sql in [("table-DDL","ALTER TABLE public.invoices ADD COLUMN forbidden TEXT"),("PK-update","UPDATE public.invoices SET id=gen_random_uuid()"),("unapproved-column-update","UPDATE public.invoices SET installments=2"),("delete","DELETE FROM public.invoices")]:
            q=pg(db,sql,role=role,env=ae);record("real-PostgreSQL-scoped-role-denies-"+label,q.returncode!=0)
        record("exact-final-data-and-no-session",data()==f"{uid(7)}|85|1|7\n{uid(8)}|43|2|8\n".encode() and sessions()==b"0")
finally:
    if made_db:record("disposable-db-dropped",pg("postgres","DROP DATABASE "+db+" WITH (FORCE)").returncode==0)
    if made_role:record("disposable-role-dropped",pg("postgres","DROP ROLE "+role).returncode==0)
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps({"total":len(results),"passed":sum(x["passed"] for x in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} validated UPDATE checks passed")
