#!/usr/bin/env python3
"""Actual ordinary PostgreSQL application role rejection before native reads/writes."""
import argparse, hashlib, json, os, pathlib, re, secrets, subprocess, tempfile
ap=argparse.ArgumentParser()
ap.add_argument("--compiler",type=pathlib.Path,required=True)
ap.add_argument("--report",type=pathlib.Path,required=True)
a=ap.parse_args()
root=pathlib.Path(__file__).resolve().parents[1]
cli=a.compiler.resolve()
results=[]
def record(label,condition):
    results.append({"test":label,"passed":bool(condition)})
    print("PASS" if condition else "FAIL",label,flush=True)
    if not condition: raise RuntimeError(label)
if os.environ.get("XEO_TEST_PG_TLS_DISPOSABLE")!="1":raise SystemExit("isolated disposable TLS fixture required")
psql=pathlib.Path(os.environ["XEO_TEST_PSQL"]).resolve(strict=True)
ca=pathlib.Path(os.environ["XEO_TEST_PG_TLS_CA"]).resolve(strict=True)
pf=pathlib.Path(os.environ["XEO_TEST_PG_TLS_ADMIN_PGPASS"]).resolve(strict=True)
port=int(os.environ.get("XEO_TEST_PG_MIGRATION_PORT","55433"));assert port in (55433,55434)
clean={k:v for k,v in os.environ.items() if not k.startswith("PG")}
admin=dict(clean,PGPASSFILE=str(pf),PGSSLMODE="verify-full",PGSSLROOTCERT=str(ca),PGCHANNELBINDING="require",PGREQUIREAUTH="scram-sha-256")
def run(args,env=clean,data=None,timeout=50):
    return subprocess.run([str(x) for x in args],cwd=root,env=env,input=data,capture_output=True,timeout=timeout)
def pg(db,sql=None,file=None,stdin=None):
    args=[psql,"-X","-w","-h","localhost","-p",str(port),"-U","xeo_test_admin","-d",db,"-v","ON_ERROR_STOP=1","-Atq"]
    return run(args+(["-f",file] if file else ["-c",sql] if sql else []),admin,stdin)
def ok(db,sql):
    q=pg(db,sql)
    if q.returncode:raise RuntimeError("fixture SQL: "+q.stderr.decode(errors="replace")[-400:])
    return q.stdout
db="xeo_appguard_"+secrets.token_hex(6)
role="xeo_app_"+secrets.token_hex(6)
helper="xeo_app_helper_"+secrets.token_hex(6)
made_db=made_role=made_helper=False
try:
    p=pg("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")
    record("actual-local-PG17-TLS",p.returncode==0 and re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\n",p.stdout) is not None)
    with tempfile.TemporaryDirectory(prefix="xeo-app-guard-") as tmp:
        stage=pathlib.Path(tmp)
        target=stage/"feature-build"
        b=run(["cargo","build","--release","--offline","--locked","-p","xeo-cli","--features","libpq","--target-dir",target],timeout=180)
        if b.returncode: print(b.stderr.decode(errors="replace")[-1000:])
        record("actual-optional-CLI-built",b.returncode==0)
        binary=target/"release/xeo"
        schema=stage/"billing.xeo"
        schema.write_bytes((root/"examples/postgresql_atomic_writes/billing.xeo").read_bytes())
        record("actual-write-schema-generated",run([cli,"db","generate",schema]).returncode==0)
        pw=secrets.token_hex(32);secret=stage/"secret"
        fd=os.open(secret,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:f.write(pw+"\n")
        other=pg("postgres",stdin=f"CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode());made_role=other.returncode==0
        record("dedicated-app-role",made_role)
        made_helper=pg("postgres","CREATE ROLE "+helper+" NOLOGIN NOINHERIT").returncode==0
        record("fixture-membership-helper-role",made_helper)
        made_db=pg("postgres","CREATE DATABASE "+db).returncode==0
        record("new-disposable-DB",made_db)
        record("exact-generated-DDL",pg(db,file=stage/"build/billing.schema.sql").returncode==0)
        ok(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CONNECT ON DATABASE {db} TO {role}; GRANT USAGE ON SCHEMA public TO {role}; CREATE TABLE public.native_rows(id int PRIMARY KEY,rating smallint NOT NULL); INSERT INTO public.native_rows VALUES(7,42); CREATE TABLE public.unrelated(id int); CREATE TABLE public.app_rows(id int PRIMARY KEY,value smallint NOT NULL CHECK(value>=0 AND value<=255)); INSERT INTO public.app_rows VALUES(1,42); GRANT SELECT,INSERT ON public.app_rows TO {role}; GRANT SELECT ON public.native_rows TO {role}; GRANT INSERT ON public.customers,public.invoices TO {role}")
        read_dir=stage/"read";read_dir.mkdir();read=read_dir/"main.xeo"
        read.write_text('import std.db\ntype RowId=distinct Int32\n@table("native_rows") model Row{@primary id:RowId rating:UInt8}\nquery find(id:RowId){SELECT rating FROM Row WHERE id=:id}\nfn main(){db.expectOne(find,RowId(7),UInt8(42))}\n')
        write_dir=stage/"write";write_dir.mkdir();write=write_dir/"main.xeo"
        write.write_bytes((root/"examples/postgresql_native_transaction/atomic.xeo").read_bytes())
        base=f'[security]\ndefault="deny"\n'
        common=f'port={port}\ndatabase="{db}"\nrole="{role}"\nca_sha256="{hashlib.sha256(ca.read_bytes()).hexdigest()}"\n'
        (read_dir/"xeo.toml").write_text(base+"[database.primary]\n"+common+'query="find"\n')
        (write_dir/"xeo.toml").write_text(base+"[database.writer]\n"+common+'first="add_customer"\nsecond="add_invoice"\n')
        def invoke(src):return run([binary,"db","run",src,"--ca",ca,"--secret-file",secret])
        def rows():return ok(db,"SELECT (SELECT count(*) FROM public.customers),(SELECT count(*) FROM public.invoices)").strip()
        def idle():return ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}'").strip()==b"0"
        direct_env=dict(clean,XEO_PG_TEST_DB=db,XEO_PG_TEST_CA=str(ca),XEO_PG_APP_ROLE=role,XEO_PG_APP_PASSWORD_FILE=str(secret),XEO_PG_APP_PORT=str(port))
        def direct(name):
            return run(["cargo","test","--offline","--locked","-p","xeo-postgres","--features","libpq","--target-dir",target,"--test","application_role_live","--",name,"--ignored","--exact","--test-threads=1"],direct_env,timeout=180)
        q=direct("application_role_allowed_all_entrypoints")
        if q.returncode:print((q.stdout+q.stderr).decode(errors="replace")[-1000:])
        record("direct-host-all-five-entrypoints-positive",q.returncode==0 and b"1 passed; 0 failed" in q.stdout)
        def actual_direct_rows():return ok(db,"SELECT id,value FROM public.app_rows ORDER BY id").strip()
        direct_baseline=actual_direct_rows()
        record("direct-host-actual-two-writes-and-three-rollbacks",direct_baseline==b"1|42\n100|7\n101|7")
        def fail(label):
            r=invoke(read);w=invoke(write)
            if r.returncode==0 or w.returncode==0: print("unexpected success",r.returncode,w.returncode)
            record(label+"-read-refused",r.returncode!=0 and b"Native DB assertion passed" not in r.stdout)
            record(label+"-write-refused-before-mutation",w.returncode!=0 and rows()==b"0|0")
            q=direct("application_role_denied_all_entrypoints")
            if q.returncode: print((q.stdout+q.stderr).decode(errors="replace")[-800:])
            record(label+"-all-five-direct-entrypoints-denied",q.returncode==0 and b"1 passed; 0 failed" in q.stdout and actual_direct_rows()==direct_baseline)
            record(label+"-no-residual-role-sessions",idle())
        def drift(label,sql,restore,database=db):
            ok(database,sql)
            try:fail(label)
            finally:ok(database,restore)
        r=invoke(read)
        if r.returncode:print(r.stderr.decode(errors="replace")[-500:])
        record("ordinary-read-valid-role",r.returncode==0 and b"Native DB assertion passed" in r.stdout and rows()==b"0|0")
        drift("unrelated-RLS-enabled","ALTER TABLE public.unrelated ENABLE ROW LEVEL SECURITY","ALTER TABLE public.unrelated DISABLE ROW LEVEL SECURITY")
        drift("unrelated-RLS-forced","ALTER TABLE public.unrelated FORCE ROW LEVEL SECURITY","ALTER TABLE public.unrelated NO FORCE ROW LEVEL SECURITY")
        drift("unrelated-policy-even-with-RLS-disabled","CREATE POLICY unused ON public.unrelated USING (true)","DROP POLICY unused ON public.unrelated")
        old_role=role
        tenant_role="xeo_tenant_"+secrets.token_hex(16)
        ok("postgres",f"ALTER ROLE {old_role} RENAME TO {tenant_role}")
        try:
            role=tenant_role
            for m in (read_dir/"xeo.toml",write_dir/"xeo.toml"):m.write_text(m.read_text().replace(old_role,role))
            direct_env["XEO_PG_APP_ROLE"]=role
            fail("reserved-tenant-login-in-generic-profile")
        finally:
            ok("postgres",f"ALTER ROLE {tenant_role} RENAME TO {old_role}")
            role=old_role
            for m in (read_dir/"xeo.toml",write_dir/"xeo.toml"):m.write_text(m.read_text().replace(tenant_role,role))
            direct_env["XEO_PG_APP_ROLE"]=role
        drift("role-INHERIT",f"ALTER ROLE {role} INHERIT",f"ALTER ROLE {role} NOINHERIT","postgres")
        drift("role-membership",f"GRANT {helper} TO {role}",f"REVOKE {helper} FROM {role}","postgres")
        drift("role-inbound-membership",f"GRANT {role} TO {helper}",f"REVOKE {role} FROM {helper}","postgres")
        drift("database-TEMP",f"GRANT TEMP ON DATABASE {db} TO {role}",f"REVOKE TEMP ON DATABASE {db} FROM {role}")
        drift("database-CREATE",f"GRANT CREATE ON DATABASE {db} TO {role}",f"REVOKE CREATE ON DATABASE {db} FROM {role}")
        drift("schema-CREATE",f"GRANT CREATE ON SCHEMA public TO {role}",f"REVOKE CREATE ON SCHEMA public FROM {role}")
        drift("database-owner",f"ALTER DATABASE {db} OWNER TO {role}",f"ALTER DATABASE {db} OWNER TO xeo_test_admin","postgres")
        drift("schema-owner",f"ALTER SCHEMA public OWNER TO {role}","ALTER SCHEMA public OWNER TO pg_database_owner")
        drift("unrelated-table-owner",f"ALTER TABLE public.unrelated OWNER TO {role}","ALTER TABLE public.unrelated OWNER TO xeo_test_admin")
        ok(db,"CREATE FUNCTION public.unrelated_function() RETURNS integer LANGUAGE sql AS $$ SELECT 1 $$; CREATE TYPE public.unrelated_type AS ENUM ('a','b')")
        drift("unrelated-function-owner",f"ALTER FUNCTION public.unrelated_function() OWNER TO {role}","ALTER FUNCTION public.unrelated_function() OWNER TO xeo_test_admin")
        drift("unrelated-type-owner",f"ALTER TYPE public.unrelated_type OWNER TO {role}","ALTER TYPE public.unrelated_type OWNER TO xeo_test_admin")
        drift("application-model-owner",f"ALTER TABLE public.customers OWNER TO {role}","ALTER TABLE public.customers OWNER TO xeo_test_admin")
        drift("extra-table-update",f"GRANT UPDATE ON public.unrelated TO {role}",f"REVOKE UPDATE ON public.unrelated FROM {role}")
        drift("extra-column-update",f"GRANT UPDATE(id) ON public.unrelated TO {role}",f"REVOKE UPDATE(id) ON public.unrelated FROM {role}")
        for privilege in ("DELETE","REFERENCES","TRUNCATE","TRIGGER","MAINTAIN"):
            drift("extra-"+privilege.lower(),f"GRANT {privilege} ON public.unrelated TO {role}",f"REVOKE {privilege} ON public.unrelated FROM {role}")
        drift("column-reference",f"GRANT REFERENCES(id) ON public.unrelated TO {role}",f"REVOKE REFERENCES(id) ON public.unrelated FROM {role}")
        drift("column-select-grant-option",f"GRANT SELECT(id) ON public.unrelated TO {role} WITH GRANT OPTION",f"REVOKE SELECT(id) ON public.unrelated FROM {role}")
        drift("session-replication-role-SET",f"GRANT SET ON PARAMETER session_replication_role TO {role}",f"REVOKE SET ON PARAMETER session_replication_role FROM {role}","postgres")
        ok(db,"CREATE SEQUENCE public.unrelated_seq")
        drift("sequence-USAGE",f"GRANT USAGE ON SEQUENCE public.unrelated_seq TO {role}",f"REVOKE USAGE ON SEQUENCE public.unrelated_seq FROM {role}")
        drift("sequence-UPDATE",f"GRANT UPDATE ON SEQUENCE public.unrelated_seq TO {role}",f"REVOKE UPDATE ON SEQUENCE public.unrelated_seq FROM {role}")
        drift("select-grant-option",f"GRANT SELECT ON public.unrelated TO {role} WITH GRANT OPTION",f"REVOKE SELECT ON public.unrelated FROM {role}")
        drift("insert-grant-option",f"GRANT INSERT ON public.unrelated TO {role} WITH GRANT OPTION",f"REVOKE INSERT ON public.unrelated FROM {role}")
        # Separately prove PostgreSQL itself denies direct DDL for the ordinary role.
        pp=stage/"apppass";fd=os.open(pp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:f.write(f"localhost:{port}:{db}:{role}:{pw}\n")
        ae=dict(admin,PGPASSFILE=str(pp))
        q=run([psql,"-X","-w","-h","localhost","-p",port,"-U",role,"-d",db,"-v","ON_ERROR_STOP=1","-Atq","-c","ALTER TABLE public.customers ADD COLUMN forbidden TEXT"],ae)
        record("PostgreSQL-actual-application-DDL-denied",q.returncode!=0)
        ok(db,f"GRANT INSERT ON public.customers,public.invoices TO {role}")
        record("restored-valid-native-read",invoke(read).returncode==0)
        w=invoke(write)
        if w.returncode:print(w.stderr.decode(errors="replace")[-500:])
        record("restored-valid-native-write-commit",w.returncode==0 and rows()==b"1|1")
        record("all-ordinary-app-sessions-disposed",idle())
finally:
    if made_db:record("disposable-db-removed",pg("postgres","DROP DATABASE "+db+" WITH (FORCE)").returncode==0)
    if made_role:record("disposable-app-role-removed",pg("postgres","DROP ROLE "+role).returncode==0)
    if made_helper:record("disposable-helper-role-removed",pg("postgres","DROP ROLE "+helper).returncode==0)
    a.report.parent.mkdir(parents=True,exist_ok=True)
    a.report.write_text(json.dumps({"total":len(results),"passed":sum(x["passed"] for x in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} application-role checks passed")
