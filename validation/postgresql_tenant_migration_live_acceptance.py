#!/usr/bin/env python3
"""Actual reviewed tenant migration, unchanged FORCE RLS and isolated post-migration runtime."""
import argparse,hashlib,json,os,pathlib,re,secrets,subprocess,tempfile,uuid
ap=argparse.ArgumentParser()
ap.add_argument("--compiler",type=pathlib.Path,required=True)
ap.add_argument("--report",type=pathlib.Path,required=True)
a=ap.parse_args()
root=pathlib.Path(__file__).resolve().parents[1]
cli=a.compiler.resolve()
results=[]
def record(label,cond):
    results.append({"test":label,"passed":bool(cond)})
    print("PASS" if cond else "FAIL",label,flush=True)
    if not cond:raise RuntimeError(label)
if os.environ.get("XEO_TEST_PG_TLS_DISPOSABLE")!="1":raise SystemExit("disposable local TLS fixture required")
psql=pathlib.Path(os.environ["XEO_TEST_PSQL"]).resolve(strict=True)
ca=pathlib.Path(os.environ["XEO_TEST_PG_TLS_CA"]).resolve(strict=True)
pf=pathlib.Path(os.environ["XEO_TEST_PG_TLS_ADMIN_PGPASS"]).resolve(strict=True)
port=int(os.environ.get("XEO_TEST_PG_MIGRATION_PORT","55433"));assert port in (55433,55434)
clean={k:v for k,v in os.environ.items() if not k.startswith("PG")}
admin=dict(clean,PGPASSFILE=str(pf),PGSSLMODE="verify-full",PGSSLROOTCERT=str(ca),PGCHANNELBINDING="require",PGREQUIREAUTH="scram-sha-256")
def run(args,env=clean,stdin=None,timeout=90):
    return subprocess.run([str(x) for x in args],cwd=root,env=env,input=stdin,capture_output=True,timeout=timeout)
def pg(db,sql=None,file=None,stdin=None,role="xeo_test_admin",env=admin):
    args=[psql,"-X","-w","-h","localhost","-p",str(port),"-U",role,"-d",db,"-v","ON_ERROR_STOP=1","-Atq"]
    return run(args+(["-f",file] if file else ["-c",sql] if sql else []),env,stdin)
def ok(db,sql):
    r=pg(db,sql)
    if r.returncode:raise RuntimeError("fixture query failure:"+r.stderr.decode(errors="replace")[-350:])
    return r.stdout
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def uid(n):return str(uuid.UUID(bytes=bytes([n])*16))
db="xeo_tenant_migrate_"+secrets.token_hex(6)
ua,ub=uuid.uuid4(),uuid.uuid4()
ra,rb="xeo_tenant_"+ua.hex,"xeo_tenant_"+ub.hex
owner="xeo_migrate_"+secrets.token_hex(6)
roles=[]
made_db=False
try:
    probe=pg("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")
    record("real-PG17-TLS-fixture",probe.returncode==0 and re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\n",probe.stdout) is not None)
    with tempfile.TemporaryDirectory(prefix="xeo-tenant-migrate-") as tmp:
        stage=pathlib.Path(tmp);target=stage/"cargo"
        b=run(["cargo","build","--release","--offline","--locked","-p","xeo-cli","--features","libpq","--target-dir",target],timeout=180)
        if b.returncode:print(b.stderr.decode(errors="replace")[-800:])
        record("optional-migration-CLI-built",b.returncode==0)
        executable=target/"release/xeo"
        old=stage/"old.xeo";new=stage/"new.xeo";example=root/"examples/postgresql_tenant_migration"
        old.write_bytes((example/"old.xeo").read_bytes());new.write_bytes((example/"new.xeo").read_bytes())
        for p in (old,new):
            record("compile-tenant-"+p.stem,run([cli,"db","generate",p]).returncode==0)
        r=run([executable,"db","plan",old,new])
        record("exact-reviewed-tenant-plan-produced",r.returncode==0)
        plan=json.loads(r.stdout);h=plan["plan_sha256"];oh=plan["old"]["schema_sha256"];nh=plan["new"]["schema_sha256"];sh=plan["sql_sha256"]
        z="0"*64
        sql=stage/"build"/f"new.migration.{h}.sql"
        record("approved-exact-source-schema-SQL-hashes",oh==sha(stage/"build/old.schema.json") and nh==sha(stage/"build/new.schema.json") and sh==sha(sql) and plan["old"]["source_sha256"]==sha(old) and plan["new"]["source_sha256"]==sha(new))
        record("tenant-plan-has-no-RLS-disable-or-grants",b"ALTER TABLE" in sql.read_bytes() and not re.search(rb"\b(DISABLE|NO FORCE|GRANT|REVOKE|DROP|TRUNCATE|DELETE|UPDATE)\b",sql.read_bytes()))
        made_db=pg("postgres","CREATE DATABASE "+db).returncode==0
        record("new-disposable-tenant-db",made_db)
        record("exact-original-tenant-DDL",pg(db,file=stage/"build/old.schema.sql").returncode==0)
        passports={};envs={}
        for role in (owner,ra,rb):
            pw=secrets.token_hex(32);secret=stage/(role+".secret")
            fd=os.open(secret,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,"w") as f:f.write(pw+"\n")
            pp=stage/(role+".pgpass")
            fd=os.open(pp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,"w") as f:f.write(f"localhost:{port}:{db}:{role}:{pw}\n")
            r=pg("postgres",stdin=f"CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode())
            if r.returncode==0:roles.append(role)
            record("dedicated-role-created-"+("owner" if role==owner else "A" if role==ra else "B"),r.returncode==0)
            passports[role]=secret;envs[role]=dict(admin,PGPASSFILE=str(pp))
        ok(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; CREATE SCHEMA xeo_migrations; GRANT CONNECT ON DATABASE {db} TO {owner},{ra},{rb}; GRANT USAGE ON SCHEMA public TO {owner},{ra},{rb}; GRANT USAGE ON SCHEMA xeo_migrations TO {owner}; CREATE TABLE xeo_migrations.history(sequence BIGINT PRIMARY KEY,previous_schema_sha256 TEXT NOT NULL,schema_sha256 TEXT NOT NULL,plan_sha256 TEXT NOT NULL UNIQUE,sql_sha256 TEXT NOT NULL); INSERT INTO xeo_migrations.history VALUES(0,'{oh}','{oh}','{z}','{z}');")
        ok(db,f"INSERT INTO public.customers(tenant_id,id,email) VALUES('{ua}','{uid(7)}','seed-a@example.invalid'),('{ub}','{uid(7)}','seed-b@example.invalid'); INSERT INTO public.invoices(tenant_id,id,customer_id,cents) VALUES('{ua}','{uid(9)}','{uid(7)}',42),('{ub}','{uid(9)}','{uid(7)}',43); ALTER TABLE public.customers OWNER TO {owner}; ALTER TABLE public.invoices OWNER TO {owner}; ALTER TABLE xeo_migrations.history OWNER TO {owner}; GRANT SELECT,INSERT ON public.customers,public.invoices TO {ra},{rb}")
        cfg=stage/"migration.toml"
        def config(r=owner):cfg.write_text(f'[database.migration]\nport={port}\ndatabase="{db}"\nrole="{r}"\nca_sha256="{sha(ca)}"\n')
        config()
        def invoke(kind="migrate",digest=h,source_old=old,source_new=new,r=owner):
            config(r)
            return run([executable,"db",kind,source_old,source_new,"--plan-sha256",digest,"--migration-config",cfg,"--ca",ca,"--secret-file",passports[r]])
        def hist():return ok(db,"SELECT sequence,previous_schema_sha256,schema_sha256,plan_sha256,sql_sha256 FROM xeo_migrations.history ORDER BY sequence")
        def data():return ok(db,"SELECT tenant_id,id,email FROM public.customers ORDER BY tenant_id,id; SELECT tenant_id,id,customer_id,cents FROM public.invoices ORDER BY tenant_id,id")
        def security():
            return ok(db,"SET search_path=pg_catalog,pg_temp; SELECT c.relname,c.relrowsecurity,c.relforcerowsecurity,r.rolname,c.relacl::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_roles r ON r.oid=c.relowner WHERE n.nspname='public' AND c.relkind='r' ORDER BY c.relname; SELECT c.relname,p.polname,p.polpermissive,p.polcmd,p.polroles::text,pg_get_expr(p.polqual,p.polrelid,false),pg_get_expr(p.polwithcheck,p.polrelid,false) FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' ORDER BY c.relname,p.polname; SELECT c.relname,g.tgname,g.tgenabled,g.tgisinternal FROM pg_trigger g JOIN pg_class c ON c.oid=g.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' ORDER BY c.relname,g.tgname")
        def rows_for(r):
            v=pg(db,"SELECT count(*) FROM public.customers;SELECT cents FROM public.invoices ORDER BY id",role=r,env=envs[r])
            if v.returncode:raise RuntimeError("scoped SQL failed")
            return v.stdout
        initial_hist,initial_data,initial_security=hist(),data(),security()
        record("actual-FORCE-RLS-migration-owner-cannot-read-tenant-rows",rows_for(owner)==b"0\n")
        record("actual-A-and-B-same-ID-different-own-meter-value",rows_for(ra)==b"1\n42\n" and rows_for(rb)==b"1\n43\n")
        def fail(label,r,expected_history=None):
            if r.returncode!=1:print("unexpected",r.returncode,r.stderr.decode(errors="replace")[-400:])
            record(label,r.returncode==1 and hist()==(initial_hist if expected_history is None else expected_history) and data()==initial_data)
        def drift(label,sql,restore):
            ok(db,sql)
            try:
                prior=hist()
                fail(label,invoke(),prior)
            finally:ok(db,restore)
        fail("reserved-derived-tenant-A-cannot-act-as-migrator",invoke(r=ra))
        fail("wrong-plan-digest",invoke(digest="a"*64))
        s=invoke("status")
        if s.returncode:print(s.stderr.decode(errors="replace")[-600:])
        record("actual-tenant-status-ready-read-only",s.returncode==0 and b"Ready;" in s.stdout and hist()==initial_hist and data()==initial_data)
        drift("force-RLS-disabled-refused","ALTER TABLE public.customers NO FORCE ROW LEVEL SECURITY","ALTER TABLE public.customers FORCE ROW LEVEL SECURITY")
        drift("RLS-disabled-refused","ALTER TABLE public.customers DISABLE ROW LEVEL SECURITY","ALTER TABLE public.customers ENABLE ROW LEVEL SECURITY")
        drift("extra-tenant-policy-refused","CREATE POLICY rogue ON public.customers USING(true)","DROP POLICY rogue ON public.customers")
        drift("disabled-FK-trigger-refused","ALTER TABLE public.invoices DISABLE TRIGGER ALL","ALTER TABLE public.invoices ENABLE TRIGGER ALL")
        drift("history-malformed-baseline-refused",f"UPDATE xeo_migrations.history SET schema_sha256='{'b'*64}' WHERE sequence=0",f"UPDATE xeo_migrations.history SET schema_sha256='{oh}' WHERE sequence=0")
        drift("migration-owner-row-security-off",f"ALTER ROLE {owner} SET row_security=off",f"ALTER ROLE {owner} RESET row_security")
        drift("migration-owner-SET-replication-role",f"GRANT SET ON PARAMETER session_replication_role TO {owner}",f"REVOKE SET ON PARAMETER session_replication_role FROM {owner}")
        record("exact-original-security-restored",security()==initial_security)
        r=invoke()
        if r.returncode:print(r.stderr.decode(errors="replace")[-600:])
        record("actual-reviewed-tenant-migration-committed",r.returncode==0 and b"Migration committed" in r.stdout)
        record("exact-bound-history-row",hist()==initial_hist+f"1|{oh}|{nh}|{h}|{sh}\n".encode())
        record("unchanged-original-data",data()==initial_data)
        record("actual-RLS-policies-role-grants-and-FK-trigger-state-unchanged",security()==initial_security)
        record("migration-owner-still-cannot-see-tenant-rows",rows_for(owner)==b"0\n")
        record("A-and-B-original-values-isolated-after-migration",rows_for(ra)==b"1\n42\n" and rows_for(rb)==b"1\n43\n")
        q=ok(db,"SELECT (SELECT count(*) FROM public.customers WHERE note IS NOT NULL),(SELECT count(*) FROM public.invoices WHERE adjustment IS NOT NULL)")
        record("new-fields-initially-NULL",q.strip()==b"0|0")
        bad=pg(db,"UPDATE public.invoices SET adjustment=256")
        record("new-physical-width-CHECK-enforced",bad.returncode!=0)
        ok(db,"UPDATE public.invoices SET adjustment=255")
        record("new-field-valid-value-allowed",ok(db,"SELECT count(*) FROM public.invoices WHERE adjustment=255").strip()==b"2")
        # Direct tenant role attempt to access another tenant's unique account.
        ok(db,f"INSERT INTO public.customers(tenant_id,id,email) VALUES('{ub}','{uid(19)}','b-only@example.invalid')")
        bad=pg(db,f"INSERT INTO public.invoices(tenant_id,id,customer_id,cents) VALUES('{ua}','{uid(20)}','{uid(19)}',1)",role=ra,env=envs[ra])
        record("actual-cross-tenant-only-FK-refused",bad.returncode!=0)
        q=pg(db,f"SELECT count(*) FROM public.customers WHERE tenant_id='{ub}'",role=ra,env=envs[ra])
        record("actual-cross-tenant-read-undisclosed",q.returncode==0 and q.stdout.strip()==b"0")
        bad=pg(db,f"INSERT INTO public.customers(tenant_id,id,email) VALUES('{ub}','{uid(21)}','forged@example.invalid')",role=ra,env=envs[ra])
        record("actual-cross-tenant-insert-refused",bad.returncode!=0)
        rust_env=dict(clean,XEO_PG_TEST_DB=db,XEO_PG_TEST_CA=str(ca),XEO_PG_TENANT_A_HEX=ua.hex,XEO_PG_TENANT_B_HEX=ub.hex,XEO_PG_TENANT_A_PASSWORD_FILE=str(passports[ra]),XEO_PG_TENANT_B_PASSWORD_FILE=str(passports[rb]),XEO_PG_TENANT_PORT=str(port))
        for name in ("migration_old_tenant_runtime_rejects_added_columns","migration_new_tenant_runtime_accepts","migration_old_tenant_runtime_rejects_added_columns_b","migration_new_tenant_runtime_accepts_b"):
            t=run(["cargo","test","--offline","--locked","-p","xeo-postgres","--features","libpq","--target-dir",target,"--test","tenant_live","--",name,"--ignored","--exact","--test-threads=1"],rust_env,timeout=180)
            if t.returncode:print((t.stdout+t.stderr).decode(errors="replace")[-1000:])
            record("actual-"+name,t.returncode==0 and b"1 passed; 0 failed" in t.stdout)
        record("same-new-IDs-in-both-tenants",ok(db,f"SELECT (SELECT count(*) FROM public.customers WHERE id='{uid(11)}'),(SELECT count(*) FROM public.invoices WHERE id='{uid(12)}')").strip()==b"2|2")
        after=(hist(),data(),security())
        s=invoke("status");record("tenant-status-already-applied",s.returncode==0 and b"Already applied" in s.stdout)
        s=invoke();record("tenant-migration-exact-idempotent-replay",s.returncode==0 and b"Already applied" in s.stdout and (hist(),data(),security())==after)
        record("no-residual-owner-or-tenant-sessions",ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename IN ('{owner}','{ra}','{rb}')").strip()==b"0")
finally:
    if made_db:record("disposable-DB-cleaned",pg("postgres","DROP DATABASE "+db+" WITH (FORCE)").returncode==0)
    for r in roles:record("disposable-role-cleaned-"+("owner" if r==owner else "A" if r==ra else "B"),pg("postgres","DROP ROLE "+r).returncode==0)
    a.report.parent.mkdir(parents=True,exist_ok=True)
    a.report.write_text(json.dumps({"total":len(results),"passed":sum(x["passed"] for x in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} tenant migration checks passed")
