#!/usr/bin/env python3
"""Independent actual PostgreSQL 17 TLS explicit migration approval and history tests."""
import argparse, hashlib, json, os, pathlib, re, secrets, subprocess, tempfile, time
a=argparse.ArgumentParser()
a.add_argument("--compiler",type=pathlib.Path,required=True)
a.add_argument("--report",type=pathlib.Path,required=True)
a=a.parse_args()
root=pathlib.Path(__file__).resolve().parents[1]
cli=a.compiler.resolve()
results=[]
def record(label,condition):
    results.append({"test":label,"passed":bool(condition)})
    print("PASS" if condition else "FAIL",label,flush=True)
    if not condition: raise RuntimeError(label)
if os.environ.get("XEO_TEST_PG_TLS_DISPOSABLE")!="1": raise SystemExit("disposable local TLS fixture required")
psql=pathlib.Path(os.environ["XEO_TEST_PSQL"]).resolve(strict=True)
ca=pathlib.Path(os.environ["XEO_TEST_PG_TLS_CA"]).resolve(strict=True)
wrong_ca=pathlib.Path(os.environ["XEO_TEST_PG_TLS_WRONG_CA"]).resolve(strict=True)
pf=pathlib.Path(os.environ["XEO_TEST_PG_TLS_ADMIN_PGPASS"]).resolve(strict=True)
port=int(os.environ.get("XEO_TEST_PG_MIGRATION_PORT","55433"))
assert port in (55433,55434)
clean={k:v for k,v in os.environ.items() if not k.startswith("PG")}
admin=dict(clean,PGPASSFILE=str(pf),PGSSLMODE="verify-full",PGSSLROOTCERT=str(ca),PGCHANNELBINDING="require",PGREQUIREAUTH="scram-sha-256")
def run(args,env=clean,data=None,timeout=40):
    return subprocess.run([str(x) for x in args],cwd=root,env=env,input=data,capture_output=True,timeout=timeout)
def pgargs(db): return [psql,"-X","-w","-h","localhost","-p",str(port),"-U","xeo_test_admin","-d",db,"-v","ON_ERROR_STOP=1","-Atq"]
def pg(db,sql=None,file=None,stdin=None):
    return run(pgargs(db)+(["-f",file] if file else ["-c",sql] if sql else []),admin,stdin)
def ok(db,sql):
    q=pg(db,sql)
    if q.returncode: raise RuntimeError("fixture SQL failed: "+q.stderr.decode(errors="replace")[-300:])
    return q.stdout
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def uid(n): return "-".join([f"{n:02x}"*4,f"{n:02x}"*2,f"{n:02x}"*2,f"{n:02x}"*2,f"{n:02x}"*6])
db="xeo_migrate_"+secrets.token_hex(6)
role="xeo_migration_"+secrets.token_hex(6)
app_role="xeo_migrate_app_"+secrets.token_hex(6)
made_db=made_role=made_app=False
try:
    probe=pg("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")
    record("actual-disposable-PG17-TLS",probe.returncode==0 and re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\n",probe.stdout) is not None)
    with tempfile.TemporaryDirectory(prefix="xeo-approved-migration-") as tmp:
        stage=pathlib.Path(tmp)
        build=run(["cargo","build","--release","--offline","--locked","-p","xeo-cli","--features","libpq","--target-dir",stage/"feature-build"],timeout=180)
        if build.returncode: print(build.stderr.decode(errors="replace")[-1200:])
        record("pristine-optional-libpq-CLI-build",build.returncode==0)
        cli=stage/"feature-build/release/xeo"
        old=stage/"old.xeo"; new=stage/"new.xeo"
        example=root/"examples/postgresql_migration"
        old.write_bytes((example/"old.xeo").read_bytes()); new.write_bytes((example/"new.xeo").read_bytes())
        for f in [old,new]:
            record("generate-"+f.stem,run([cli,"db","generate",f]).returncode==0)
        d=run([cli,"db","plan",old,new])
        record("exact-reviewed-plan",d.returncode==0)
        plan=json.loads(d.stdout); h=plan["plan_sha256"]; oh=plan["old"]["schema_sha256"]; nh=plan["new"]["schema_sha256"]; sh=plan["sql_sha256"]; zero="0"*64
        record("exact-schema-digests",oh==sha(stage/"build/old.schema.json") and nh==sha(stage/"build/new.schema.json"))
        sql=stage/"build"/f"new.migration.{h}.sql"
        record("exact-SQL-digest",sha(sql)==sh)
        password_file=stage/"password"; pw=secrets.token_hex(32)
        fd=os.open(password_file,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w") as f: f.write(pw+"\n")
        cfg=stage/"migration.toml"
        def config(r=role,c=ca):
            cfg.write_text(f'[database.migration]\nport={port}\ndatabase="{db}"\nrole="{r}"\nca_sha256="{sha(c)}"\n')
        config()
        def invoke(kind="migrate",digest=h,source_old=old,source_new=new,cert=ca,secret=password_file,config_file=cfg):
            return run([cli,"db",kind,source_old,source_new,"--plan-sha256",digest,"--migration-config",config_file,"--ca",cert,"--secret-file",secret])
        r=pg("postgres","CREATE DATABASE "+db); made_db=r.returncode==0
        record("disposable-database-created",made_db)
        r=pg("postgres",stdin=f"CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode()); made_role=r.returncode==0
        record("dedicated-restricted-migration-role",made_role)
        app_password_file=stage/"app-password"; app_pw=secrets.token_hex(32)
        fd=os.open(app_password_file,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w") as f: f.write(app_pw+"\n")
        r=pg("postgres",stdin=f"CREATE ROLE {app_role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{app_pw}';\n".encode()); made_app=r.returncode==0
        record("distinct-application-role-created",made_app)
        record("old-DDL-applied-by-fixture-administrator",pg(db,file=stage/"build/old.schema.sql").returncode==0)
        ok(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CONNECT ON DATABASE {db} TO {role}; GRANT USAGE ON SCHEMA public TO {role}; CREATE SCHEMA xeo_migrations; GRANT USAGE ON SCHEMA xeo_migrations TO {role}; CREATE TABLE xeo_migrations.history (sequence BIGINT PRIMARY KEY, previous_schema_sha256 TEXT NOT NULL, schema_sha256 TEXT NOT NULL, plan_sha256 TEXT NOT NULL UNIQUE, sql_sha256 TEXT NOT NULL); INSERT INTO xeo_migrations.history VALUES (0,'{oh}','{oh}','{zero}','{zero}'); ALTER TABLE public.customers OWNER TO {role}; ALTER TABLE public.invoices OWNER TO {role}; ALTER TABLE xeo_migrations.history OWNER TO {role}")
        ok(db,f"INSERT INTO public.customers(id,email) VALUES ('{uid(7)}','seed@example.invalid'); INSERT INTO public.invoices(id,customer_id,cents) VALUES ('{uid(9)}','{uid(7)}',42)")
        def history(): return ok(db,"SELECT sequence,previous_schema_sha256,schema_sha256,plan_sha256,sql_sha256 FROM xeo_migrations.history ORDER BY sequence")
        def data(): return ok(db,"SELECT id,email FROM public.customers ORDER BY id; SELECT id,customer_id,cents FROM public.invoices ORDER BY id")
        def columns(): return ok(db,"SELECT c.relname,a.attname,a.atttypid,a.attnum,a.attnotnull FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_attribute a ON a.attrelid=c.oid WHERE n.nspname='public' AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped ORDER BY c.relname,a.attnum")
        ok(db,f"GRANT CONNECT ON DATABASE {db} TO {app_role}; GRANT USAGE ON SCHEMA public TO {app_role}; GRANT SELECT,INSERT ON public.customers,public.invoices TO {app_role}")
        baseline=(history(),data(),columns())
        def unchanged():return (history(),data(),columns())==baseline
        def refuse(label,r,check=True):
            if r.returncode!=1: print("unexpected outcome",r.returncode,r.stdout.decode(errors="replace")[-250:],r.stderr.decode(errors="replace")[-250:])
            record(label,r.returncode==1 and (not check or unchanged()))
        record("wrong-plan-preflight-no-network",invoke(digest="a"*64,config_file=stage/"nonexistent").returncode==1 and unchanged())
        refuse("wrong-CA-fingerprint",invoke(cert=wrong_ca))
        config(c=wrong_ca);refuse("untrusted-TLS-certificate",invoke(cert=wrong_ca));config()
        config(r=app_role)
        refuse("application-role-cannot-migrate",invoke(secret=app_password_file));config()
        password_file.chmod(0o644);refuse("insecure-secret-file-mode-refused",invoke());password_file.chmod(0o600)
        ready=invoke("status")
        if ready.returncode: print(ready.stderr.decode(errors="replace")[-400:])
        record("actual-read-only-status-ready",ready.returncode==0 and b"Ready;" in ready.stdout and unchanged())
        ok(db,"ALTER TABLE public.customers ADD COLUMN rogue TEXT")
        refuse("live-catalog-unapproved-column",invoke(),False)
        ok(db,"ALTER TABLE public.customers DROP COLUMN rogue")
        # PostgreSQL retains dropped attnums, which this exact catalog gate rejects.
        # Recreate fixture table schema from baseline in a clean separate database
        # instead of using an irreversible column drift test on the main fixture.
        record("dropped-column-physical-drift-still-refused",invoke("status").returncode==1)
        # Restore the complete original fixture in this otherwise-empty test DB.
        ok(db,"DROP TABLE public.invoices; DROP TABLE public.customers")
        record("restore-old-exact-model-schema",pg(db,file=stage/"build/old.schema.sql").returncode==0)
        ok(db,f"ALTER TABLE public.customers OWNER TO {role}; ALTER TABLE public.invoices OWNER TO {role}; INSERT INTO public.customers(id,email) VALUES ('{uid(7)}','seed@example.invalid'); INSERT INTO public.invoices(id,customer_id,cents) VALUES ('{uid(9)}','{uid(7)}',42)")
        record("restore-baseline",unchanged())
        ok(db,f"UPDATE xeo_migrations.history SET schema_sha256='{'a'*64}' WHERE sequence=0")
        refuse("malformed-history-chain-rejected",invoke(),False)
        ok(db,f"UPDATE xeo_migrations.history SET schema_sha256='{oh}' WHERE sequence=0")
        record("history-restored",unchanged())
        stale="b"*64
        ok(db,f"UPDATE xeo_migrations.history SET previous_schema_sha256='{stale}',schema_sha256='{stale}' WHERE sequence=0")
        r=invoke();record("well-formed-but-stale-history-head-refused",r.returncode==1 and b"Stale" in r.stderr)
        ok(db,f"UPDATE xeo_migrations.history SET previous_schema_sha256='{oh}',schema_sha256='{oh}' WHERE sequence=0")
        record("stale-head-restored",unchanged())
        ok(db,f"ALTER ROLE {role} INHERIT")
        refuse("inherit-role-drift-rejected",invoke());ok(db,f"ALTER ROLE {role} NOINHERIT")
        ok(db,f"GRANT TEMP ON DATABASE {db} TO {role}")
        refuse("extra-temp-authority-refused",invoke());ok(db,f"REVOKE TEMP ON DATABASE {db} FROM {role}")
        ok(db,"ALTER TABLE public.invoices DISABLE TRIGGER ALL")
        refuse("disabled-FK-trigger-refused",invoke());ok(db,"ALTER TABLE public.invoices ENABLE TRIGGER ALL")
        ok(db,"CREATE FUNCTION xeo_migrations.probe_event() RETURNS event_trigger LANGUAGE plpgsql AS $$ BEGIN NULL; END $$; CREATE EVENT TRIGGER xeo_migration_probe ON ddl_command_end EXECUTE FUNCTION xeo_migrations.probe_event()")
        refuse("enabled-database-DDL-event-trigger-refused",invoke())
        ok(db,"DROP EVENT TRIGGER xeo_migration_probe; DROP FUNCTION xeo_migrations.probe_event()")
        ok(db,"CREATE TABLE xeo_migrations.extra (id INTEGER)")
        refuse("unexpected-history-schema-relation-refused",invoke())
        ok(db,"DROP TABLE xeo_migrations.extra")
        ok(db,"CREATE INDEX extra_index ON public.customers(email)")
        refuse("extra-index-refused",invoke());ok(db,"DROP INDEX public.extra_index")
        # Hold the exact advisory lock in an independent session. Wait for the
        # server to observe the lock before testing the no-retry refusal.
        blocker=subprocess.Popen([str(x) for x in pgargs(db)+["-c","SELECT pg_advisory_lock(4996834185087549441); SELECT pg_sleep(8)"]],env=admin,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            t=time.monotonic()+4
            while time.monotonic()<t:
                if ok(db,"SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND granted").strip()!=b"0": break
                time.sleep(.05)
            record("actual-advisory-lock-held",ok(db,"SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND granted").strip()==b"1")
            r=invoke();record("busy-migration-refused-without-retry",r.returncode==1 and b"Busy" in r.stderr and unchanged())
        finally:
            blocker.terminate(); blocker.wait(timeout=10)
            # Terminating a local psql frontend may not cancel pg_sleep.
            ok(db,"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND query LIKE '%pg_advisory_lock(4996834185087549441)%'")
        record("ready-after-drift-and-lock-cleared",invoke("status").returncode==0 and unchanged())
        # Artifact is not executable authority; the tool recomputes from source.
        sql.write_text("DROP TABLE public.invoices;\n")
        r=invoke()
        if r.returncode: print(r.stderr.decode(errors="replace")[-600:])
        record("actual-approved-migration-committed",r.returncode==0 and b"Migration committed" in r.stdout)
        record("exact-bound-history-row",history()==baseline[0]+f"1|{oh}|{nh}|{h}|{sh}\n".encode())
        record("old-data-preserved-new-null-fields",data()==baseline[1] and ok(db,"SELECT (SELECT count(*) FROM public.customers WHERE note IS NOT NULL),(SELECT count(*) FROM public.invoices WHERE adjustment IS NOT NULL)").strip()==b"0|0")
        invalid=pg(db,"UPDATE public.invoices SET adjustment=256")
        record("actual-new-width-constraint",invalid.returncode!=0)
        ok(db,"UPDATE public.invoices SET adjustment=255")
        after=(history(),data(),columns())
        r=invoke("status");record("actual-status-already-applied",r.returncode==0 and b"Already applied" in r.stdout)
        r=invoke();record("actual-replay-no-DDL-or-history-append",r.returncode==0 and b"Already applied" in r.stdout and (history(),data(),columns())==after)
        record("no-residual-migration-sessions",ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}'").strip()==b"0")
finally:
    if made_db: record("disposable-database-cleaned",pg("postgres","DROP DATABASE "+db+" WITH (FORCE)").returncode==0)
    if made_role: record("disposable-role-cleaned",pg("postgres","DROP ROLE "+role).returncode==0)
    if made_app: record("application-role-cleaned",pg("postgres","DROP ROLE "+app_role).returncode==0)
    a.report.parent.mkdir(parents=True,exist_ok=True)
    a.report.write_text(json.dumps({"total":len(results),"passed":sum(r["passed"] for r in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} approved migration checks passed")
