#!/usr/bin/env python3
"""Actual optimistic version-aware CAS and checked PostgreSQL update rollback."""
import argparse,json,os,pathlib,re,secrets,subprocess,tempfile,time,uuid,select
ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True);ap.add_argument("--report",type=pathlib.Path,required=True);a=ap.parse_args()
root=pathlib.Path(__file__).resolve().parents[1];cli=a.compiler.resolve();results=[]
def record(label,cond):
    results.append({"test":label,"passed":bool(cond)});print("PASS" if cond else "FAIL",label,flush=True)
    if not cond:raise RuntimeError(label)
if os.environ.get("XEO_TEST_PG_TLS_DISPOSABLE")!="1":raise SystemExit("explicit isolated local PG17 TLS fixture required")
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
db="xeo_version_"+secrets.token_hex(6);role="xeo_version_app_"+secrets.token_hex(6);made_db=made_role=False
try:
    record("actual-PG17-TLS",re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\n",ok("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")) is not None)
    with tempfile.TemporaryDirectory(prefix="xeo-optimistic-version-") as tmp:
        stage=pathlib.Path(tmp);src=stage/"billing.xeo";src.write_bytes((root/"examples/postgresql_version/billing.xeo").read_bytes());target=stage/"cargo"
        r=run([cli,"db","generate",src]);record("compile-exact-versioned-update-schema",r.returncode==0)
        ddl=stage/"build/billing.schema.sql";meta=stage/"build/billing.schema.json"
        record("v10-explicit-versioned-typed-CAS-metadata",b"xeo-postgresql-schema-v10" in meta.read_bytes() and b"VersionConflictOrMissing" in meta.read_bytes())
        record("generated-persisted-version-constraint-marker",b"__xeo_version_" in ddl.read_bytes())
        made_db=pg("postgres","CREATE DATABASE "+db).returncode==0;record("disposable-db-created",made_db)
        record("actual-compiler-schema-DDL-applied",pg(db,file=ddl).returncode==0)
        record("actual-persisted-version-marker-in-catalog",ok(db,"SELECT count(*) FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid WHERE c.relname='invoices' AND left(k.conname::text,14)='__xeo_version_' AND k.convalidated").strip()==b"1")
        pw=secrets.token_hex(32);secret=stage/"secret";fd=os.open(secret,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:f.write(pw+"\n")
        q=pg("postgres",stdin=f"CREATE ROLE {role} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode());made_role=q.returncode==0;record("dedicated-version-role",made_role)
        mx=(2**64)-1
        ok(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CONNECT ON DATABASE {db} TO {role}; GRANT USAGE ON SCHEMA public TO {role}; GRANT SELECT ON public.invoices TO {role}; GRANT UPDATE(cents,version) ON public.invoices TO {role}; GRANT INSERT ON public.audit TO {role}; INSERT INTO public.invoices(id,cents,version) VALUES('{uid(7)}',42,0),('{uid(8)}',43,{mx-1}),('{uid(9)}',44,0)")
        record("actual-narrow-CAS-role-grants",ok(db,f"SELECT has_table_privilege('{role}','public.invoices','UPDATE'),has_column_privilege('{role}','public.invoices','cents','UPDATE'),has_column_privilege('{role}','public.invoices','version','UPDATE'),has_column_privilege('{role}','public.invoices','id','UPDATE'),has_table_privilege('{role}','public.audit','INSERT')").strip()==b"f|t|t|f|t")
        env=dict(clean,XEO_PG_TEST_DB=db,XEO_PG_TEST_CA=str(ca),XEO_PG_VERSION_PORT=str(port),XEO_PG_VERSION_ROLE=role,XEO_PG_VERSION_PASSWORD_FILE=str(secret))
        b=run(["cargo","test","--offline","--locked","-p","xeo-postgres","--features","libpq","--target-dir",target,"--test","version_live","--no-run"],env,timeout=180)
        if b.returncode:print(b.stderr.decode(errors="replace")[-1200:])
        record("actual-versioned-live-test-binary-built",b.returncode==0)
        matches=re.findall(rb"Executable tests/version_live\.rs \(([^)]+)\)",b.stdout+b.stderr)
        record("exact-built-test-path",len(matches)==1)
        binary=pathlib.Path(os.fsdecode(matches[0]))
        if not binary.is_absolute():binary=root/binary
        record("actual-test-binary-isolated-target",binary.is_file() and os.access(binary,os.X_OK) and target.resolve() in binary.resolve().parents)
        def cmd(name):return [str(binary),name,"--ignored","--exact","--nocapture","--test-threads=1"]
        def trial(name):
            q=run(cmd(name),env,timeout=60)
            if q.returncode:print((q.stdout+q.stderr).decode(errors="replace")[-1200:])
            record("actual-"+name,q.returncode==0 and b"1 passed; 0 failed" in q.stdout)
        def observe(name,marker,callback,count=1):
            proc=subprocess.Popen(cmd(name),cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT);output=b"";seen=0;limit=time.monotonic()+30
            try:
                while time.monotonic()<limit:
                    ready,_,_=select.select([proc.stdout],[],[],.1)
                    if ready:
                        chunk=os.read(proc.stdout.fileno(),4096)
                        if not chunk:break
                        output+=chunk
                        while output.count(marker)>seen:
                            seen+=1;callback()
                    elif proc.poll() is not None:break
                if proc.poll() is None:proc.wait(timeout=6)
                if proc.returncode:print(output.decode(errors="replace")[-1500:])
                record("actual-"+name,seen==count and proc.returncode==0 and b"1 passed; 0 failed" in output)
            finally:
                if proc.poll() is None:proc.kill();proc.wait()
        def data():return ok(db,"SELECT id,cents,version FROM public.invoices ORDER BY id")
        def audit():return ok(db,"SELECT count(*) FROM public.audit").strip()
        def sessions():return ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}'").strip()
        initial=f"{uid(7)}|42|0\n{uid(8)}|43|{mx-1}\n{uid(9)}|44|0\n".encode()
        record("exact-versioned-fixture-seed",data()==initial and audit()==b"0")
        def precommit():
            record("actual-CAS-observer-sees-version0-value42-before-commit",data()==initial and audit()==b"0")
            record("one-actual-open-CAS-transaction",ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}' AND state='idle in transaction'").strip()==b"1")
        observe("version_cas_success",b"VERSION_BEFORE_COMMIT",precommit)
        baseline=f"{uid(7)}|84|1\n{uid(8)}|43|{mx-1}\n{uid(9)}|44|0\n".encode()
        record("actual-committed-CAS-value84-version1",data()==baseline and audit()==b"0" and sessions()==b"0")
        trial("version_unmarked_plan_denied")
        record("actual-unmarked-blind-update-cannot-bypass-version-marker",data()==baseline and audit()==b"0" and sessions()==b"0")
        # Observe both stale and missing cases on one test process. Failed
        # handle remains alive after confirmed rollback, no audit row visible.
        def failed_before_resolution():record("actual-CAS-conflict-before-consuming-handle-no-audit-or-session",data()==baseline and audit()==b"0" and sessions()==b"0")
        observe("version_stale_and_missing_roll_back_prior_insert",b"VERSION_CONFLICT_ROLLED_BACK",failed_before_resolution,2)
        record("actual-stale-and-missing-CAS-roll-back-all-prior-audit-inserts",data()==baseline and audit()==b"0" and sessions()==b"0")
        trial("version_max_and_overflow")
        max_base=f"{uid(7)}|84|1\n{uid(8)}|101|{mx}\n{uid(9)}|44|0\n".encode()
        record("actual-max-version-increment-once-then-overflow-check-rollback",data()==max_base and audit()==b"0" and sessions()==b"0")
        def drift(label,sql,restore,database=db):
            ok(database,sql)
            try:
                trial("version_gate_denies")
                record(label+"-no-mutation-or-session",data()==max_base and audit()==b"0" and sessions()==b"0")
            finally:ok(database,restore)
        drift("missing-required-version-UPDATE",f"REVOKE UPDATE(version) ON public.invoices FROM {role}",f"GRANT UPDATE(version) ON public.invoices TO {role}")
        drift("missing-required-cents-UPDATE",f"REVOKE UPDATE(cents) ON public.invoices FROM {role}",f"GRANT UPDATE(cents) ON public.invoices TO {role}")
        drift("PK-UPDATE-grant",f"GRANT UPDATE(id) ON public.invoices TO {role}",f"REVOKE UPDATE(id) ON public.invoices FROM {role}")
        drift("tablewide-UPDATE",f"GRANT UPDATE ON public.invoices TO {role}",f"REVOKE UPDATE ON public.invoices FROM {role}")
        ok(db,f"GRANT UPDATE(cents,version) ON public.invoices TO {role}")
        drift("version-with-grant-option",f"GRANT UPDATE(version) ON public.invoices TO {role} WITH GRANT OPTION",f"REVOKE GRANT OPTION FOR UPDATE(version) ON public.invoices FROM {role}")
        drift("unrelated-audit-UPDATE",f"GRANT UPDATE(message) ON public.audit TO {role}",f"REVOKE UPDATE(message) ON public.audit FROM {role}")
        marker_name="__xeo_version_1_2"
        exact_marker=ok(db,f"SET search_path=pg_catalog,pg_temp; SELECT pg_get_constraintdef(oid,false) FROM pg_constraint WHERE conrelid='public.invoices'::regclass AND conname='{marker_name}'").strip().decode()
        assert exact_marker.startswith("CHECK (") and "version" in exact_marker
        drift("version-marker-same-name-wrong-constraint",f"ALTER TABLE public.invoices DROP CONSTRAINT {marker_name}; ALTER TABLE public.invoices ADD CONSTRAINT {marker_name} CHECK(true)",f"ALTER TABLE public.invoices DROP CONSTRAINT {marker_name}; ALTER TABLE public.invoices ADD CONSTRAINT {marker_name} {exact_marker}")
        drift("extra-version-model-index","CREATE INDEX rogue_version_index ON public.invoices(version)","DROP INDEX public.rogue_version_index")
        ok(db,"CREATE FUNCTION public.version_probe() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$")
        drift("unexpected-version-trigger","CREATE TRIGGER version_probe BEFORE UPDATE ON public.invoices FOR EACH ROW EXECUTE FUNCTION public.version_probe()","DROP TRIGGER version_probe ON public.invoices")
        ok(db,"DROP FUNCTION public.version_probe()")
        drift("unapproved-RLS","ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY","ALTER TABLE public.invoices DISABLE ROW LEVEL SECURITY")
        def conflict():
            record("actual-CAS-serializable-read-open",ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}' AND state='idle in transaction' AND xact_start IS NOT NULL").strip()==b"1")
            record("independent-serializable-version-writer-committed",pg(db,f"BEGIN ISOLATION LEVEL SERIALIZABLE; UPDATE public.invoices SET cents=45,version=1 WHERE id='{uid(9)}'; COMMIT").returncode==0)
        observe("version_serialization_conflict",b"VERSION_SERIALIZATION_AFTER_LOOKUP",conflict)
        final=f"{uid(7)}|84|1\n{uid(8)}|101|{mx}\n{uid(9)}|45|1\n".encode()
        record("actual-40001-keeps-only-other-versioned-commit",data()==final and audit()==b"0" and sessions()==b"0")
finally:
    if made_db:record("disposable-db-dropped",pg("postgres","DROP DATABASE "+db+" WITH (FORCE)").returncode==0)
    if made_role:record("disposable-role-dropped",pg("postgres","DROP ROLE "+role).returncode==0)
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps({"total":len(results),"passed":sum(x["passed"] for x in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} versioned UPDATE checks passed")
