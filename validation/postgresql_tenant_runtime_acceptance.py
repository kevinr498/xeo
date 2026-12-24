#!/usr/bin/env python3
"""Actual trusted-host tenant approval, catalog drift and RLS."""
import argparse,json,os,pathlib,re,secrets,subprocess,tempfile,uuid
ap=argparse.ArgumentParser()
ap.add_argument("--compiler",type=pathlib.Path,required=True)
ap.add_argument("--report",type=pathlib.Path,required=True)
a=ap.parse_args()
root=pathlib.Path(__file__).resolve().parents[1]
cli=a.compiler.resolve()
results=[]
def record(label,ok):
    results.append(dict(test=label,passed=bool(ok)))
    print("PASS" if ok else "FAIL",label,flush=True)
    if not ok:raise RuntimeError(label)
def run(args,env=None,timeout=120,input_data=None):
    return subprocess.run([str(x) for x in args],cwd=root,env=env,capture_output=True,timeout=timeout,input=input_data)
if os.environ.get("XEO_TEST_PG_TLS_DISPOSABLE")!="1":
    raise SystemExit("explicit isolated local TLS fixture required")
psql=pathlib.Path(os.environ["XEO_TEST_PSQL"]).resolve(strict=True)
ca=pathlib.Path(os.environ["XEO_TEST_PG_TLS_CA"]).resolve(strict=True)
passfile=pathlib.Path(os.environ["XEO_TEST_PG_TLS_ADMIN_PGPASS"]).resolve(strict=True)
clean={k:v for k,v in os.environ.items() if not k.startswith("PG")}
admin=dict(clean,PGPASSFILE=str(passfile),PGSSLMODE="verify-full",PGSSLROOTCERT=str(ca),PGCHANNELBINDING="require",PGREQUIREAUTH="scram-sha-256")
def pg(db,sql=None,file=None,stdin=None):
    args=[psql,"-X","-w","-h","localhost","-p","55433","-U","xeo_test_admin","-d",db,"-v","ON_ERROR_STOP=1","-v","VERBOSITY=verbose","-At"]
    if file is not None:args+=["-f",file]
    elif sql is not None:args+=["-c",sql]
    return run(args,env=admin,timeout=20,input_data=stdin)
def uid(n):
    h=f"{n:02x}"*16
    return "-".join((h[:8],h[8:12],h[12:16],h[16:20],h[20:]))
probe=pg("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl,version FROM pg_stat_ssl WHERE pid=pg_backend_pid()")
record("tenant-runtime-isolated-TLS17",probe.returncode==0 and re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\|TLSv1\.[23]\n",probe.stdout) is not None)
db="xeo_tenant_runtime_"+secrets.token_hex(6)
assert re.fullmatch(r"xeo_tenant_runtime_[0-9a-f]{12}",db)
ua,ub=uuid.uuid4(),uuid.uuid4()
ra,rb="xeo_tenant_"+ua.hex,"xeo_tenant_"+ub.hex
roles=(ra,rb)
created=[]
record("tenant-runtime-disposable-db-created",pg("postgres","CREATE DATABASE "+db).returncode==0)
try:
    with tempfile.TemporaryDirectory(prefix="xeo-tenant-runtime-") as tmp:
        stage=pathlib.Path(tmp)
        source=stage/"billing.xeo"
        source.write_bytes((root/"examples/postgresql_tenant_runtime/billing.xeo").read_bytes())
        record("tenant-runtime-compile-offline-schema",run([cli,"db","generate",source],env=clean).returncode==0)
        schema=json.loads((stage/"build/billing.schema.json").read_text())
        record("tenant-runtime-schema-v6-plans",schema.get("format")=="xeo-postgresql-schema-v6" and len(schema.get("lookups",[]))==2 and len(schema.get("inserts",[]))==2)
        record("tenant-runtime-actual-generated-DDL",pg(db,file=stage/"build/billing.schema.sql").returncode==0)
        passwords={}
        for i,r in enumerate(roles):
            letter="A" if i==0 else "B"
            pw=secrets.token_hex(32)
            p=stage/f"tenant-{letter}-password"
            fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as f:f.write(pw+"\n")
            made=pg("postgres",stdin=f"CREATE ROLE {r} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode())
            if made.returncode==0:created.append(r)
            record("tenant-runtime-create-disposable-role-"+letter,made.returncode==0)
            passwords[letter]=p
        grants="; ".join(f"GRANT CONNECT ON DATABASE {db} TO {r}; GRANT USAGE ON SCHEMA public TO {r}; GRANT SELECT,INSERT ON public.customers,public.invoices TO {r}" for r in roles)
        record("tenant-runtime-explicit-restricted-grants",pg(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; "+grants).returncode==0)
        record("tenant-runtime-actual-seed-per-tenant",pg(db,f"INSERT INTO public.customers(tenant_id,id,email) VALUES ('{ua}','{uid(7)}','seed-a@example.invalid'),('{ub}','{uid(7)}','seed-b@example.invalid'),('{ub}','{uid(8)}','b-only@example.invalid')").returncode==0)
        env=dict(clean,XEO_PG_TEST_DB=db,XEO_PG_TEST_CA=str(ca),XEO_PG_TENANT_A_HEX=ua.hex,XEO_PG_TENANT_B_HEX=ub.hex,XEO_PG_TENANT_A_PASSWORD_FILE=str(passwords["A"]),XEO_PG_TENANT_B_PASSWORD_FILE=str(passwords["B"]))
        target=stage/"cargo"
        test_base=["cargo","test","-p","xeo-postgres","--offline","--locked","--features","libpq","--target-dir",target,"--test","tenant_live","--"]
        def test(name):
            r=run(test_base+[name,"--ignored","--exact","--test-threads=1","--nocapture"],env=env)
            if r.returncode:print((r.stdout+r.stderr).decode(errors="replace")[-1400:])
            record("actual-"+name,r.returncode==0 and b"1 passed; 0 failed" in r.stdout)
        def intact(label,counts="5|2|0"):
            q=pg(db,f"SELECT (SELECT count(*) FROM public.customers),(SELECT count(*) FROM public.invoices),(SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename IN ('{ra}','{rb}'))")
            record(label,q.returncode==0 and q.stdout.strip()==counts.encode())
        test("tenant_success_a")
        intact("tenant-runtime-A-success-actual-rows","4|1|0")
        test("tenant_success_b")
        intact("tenant-runtime-A-and-B-success-actual-rows")
        records=pg(db,f"SELECT CASE tenant_id WHEN '{ua}' THEN 'A' WHEN '{ub}' THEN 'B' ELSE 'wrong' END,id::text,customer_id::text,cents::text FROM public.invoices ORDER BY 1")
        expected=f"A|{uid(12)}|{uid(11)}|84\nB|{uid(12)}|{uid(11)}|84"
        record("tenant-runtime-real-isolated-same-composite-IDs",records.returncode==0 and records.stdout.strip()==expected.encode())
        for name in ("tenant_cross_lookup_missing","tenant_wrong_lookup_uuid","tenant_wrong_insert_uuid","tenant_cross_fk_rolls_back"):
            test(name)
            intact(name+"-no-partial-mutation-or-reconnect")
        # Every drift check deliberately alters only the isolated schema or
        # exact created role, then restores it even on a failed test.
        def drift(label,action,restore,test_name):
            record(label+"-installed",pg(db,action).returncode==0)
            try:
                test(test_name)
                intact(label+"-before-app-mutation-no-writer-left")
            finally:
                record(label+"-restored",pg(db,restore).returncode==0)
        drift("tenant-runtime-INHERIT-drift",f"ALTER ROLE {ra} INHERIT",f"ALTER ROLE {ra} NOINHERIT","tenant_drift_role")
        drift("tenant-runtime-outbound-membership-drift",f"GRANT {rb} TO {ra}",f"REVOKE {rb} FROM {ra}","tenant_drift_role")
        drift("tenant-runtime-inbound-membership-drift",f"GRANT {ra} TO {rb}",f"REVOKE {ra} FROM {rb}","tenant_drift_role")
        drift("tenant-runtime-elevated-role-drift",f"ALTER ROLE {ra} CREATEDB",f"ALTER ROLE {ra} NOCREATEDB","tenant_drift_elevated")
        drift("tenant-runtime-effective-row-security-off",f"ALTER ROLE {ra} SET row_security=off",f"ALTER ROLE {ra} RESET row_security","tenant_drift_row_security")
        drift("tenant-runtime-effective-replication-role-replica",f"ALTER ROLE {ra} SET session_replication_role=replica",f"ALTER ROLE {ra} RESET session_replication_role","tenant_drift_replication_role")
        drift("tenant-runtime-TEMP-privilege-drift",f"GRANT TEMP ON DATABASE {db} TO {ra}",f"REVOKE TEMP ON DATABASE {db} FROM {ra}","tenant_drift_privilege")
        drift("tenant-runtime-schema-CREATE-drift",f"GRANT CREATE ON SCHEMA public TO {ra}",f"REVOKE CREATE ON SCHEMA public FROM {ra}","tenant_drift_privilege")
        drift("tenant-runtime-extra-UPDATE-table-drift",f"GRANT UPDATE ON public.customers TO {ra}",f"REVOKE UPDATE ON public.customers FROM {ra}","tenant_drift_privilege")
        drift("tenant-runtime-extra-column-UPDATE-drift",f"GRANT UPDATE(email) ON public.customers TO {ra}",f"REVOKE UPDATE(email) ON public.customers FROM {ra}","tenant_drift_privilege")
        drift("tenant-runtime-missing-INSERT-drift",f"REVOKE INSERT ON public.invoices FROM {ra}",f"GRANT INSERT ON public.invoices TO {ra}","tenant_drift_privilege")
        drift("tenant-runtime-RLS-FORCE-off-drift","ALTER TABLE public.customers NO FORCE ROW LEVEL SECURITY","ALTER TABLE public.customers FORCE ROW LEVEL SECURITY","tenant_drift_table")
        drift("tenant-runtime-RLS-enable-off-drift","ALTER TABLE public.invoices DISABLE ROW LEVEL SECURITY","ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY","tenant_drift_table")
        drift("tenant-runtime-extra-table-drift","CREATE TABLE public.unexpected (id int)","DROP TABLE public.unexpected","tenant_drift_table")
        drift("tenant-runtime-user-trigger-drift","CREATE FUNCTION public.test_trigger() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RETURN NEW; END;$$; CREATE TRIGGER test_trigger BEFORE INSERT ON public.invoices FOR EACH ROW EXECUTE FUNCTION public.test_trigger()","DROP TRIGGER test_trigger ON public.invoices; DROP FUNCTION public.test_trigger()","tenant_drift_table")
        drift("tenant-runtime-column-storage-drift","ALTER TABLE public.customers ALTER COLUMN email TYPE varchar USING email::varchar","ALTER TABLE public.customers ALTER COLUMN email TYPE text USING email::text","tenant_drift_column")
        drift("tenant-runtime-text-collation-drift",'ALTER TABLE public.customers ALTER COLUMN email TYPE text COLLATE "C"','ALTER TABLE public.customers ALTER COLUMN email TYPE text COLLATE "default"',"tenant_drift_collation")
        drift("tenant-runtime-extra-permissive-policy-drift","CREATE POLICY test_extra_allow ON public.customers AS PERMISSIVE FOR ALL TO PUBLIC USING (true) WITH CHECK (true)","DROP POLICY test_extra_allow ON public.customers","tenant_drift_policy")
        pol=schema["tenant_security"]["models"][0]["policies"][1]
        guard=pol["name"];predicate=pol["using"]
        assert re.fullmatch(r"__xeo_tenant_guard_0_0",guard)
        drift("tenant-runtime-altered-guard-predicate-drift",f"ALTER POLICY {guard} ON public.customers USING (true) WITH CHECK (true)",f"ALTER POLICY {guard} ON public.customers USING ({predicate}) WITH CHECK ({predicate})","tenant_drift_policy")
        drift("tenant-runtime-disabled-referencing-FK-triggers","ALTER TABLE public.invoices DISABLE TRIGGER ALL","ALTER TABLE public.invoices ENABLE TRIGGER ALL","tenant_drift_fk_trigger")
        drift("tenant-runtime-disabled-referenced-FK-triggers","ALTER TABLE public.customers DISABLE TRIGGER ALL","ALTER TABLE public.customers ENABLE TRIGGER ALL","tenant_drift_fk_trigger")
        drift("tenant-runtime-composite-FK-drift","ALTER TABLE public.invoices DROP CONSTRAINT __xeo_fk_1_2","ALTER TABLE public.invoices ADD CONSTRAINT __xeo_fk_1_2 FOREIGN KEY (tenant_id,customer_id) REFERENCES public.customers(tenant_id,id) ON UPDATE RESTRICT ON DELETE RESTRICT NOT DEFERRABLE","tenant_drift_constraint")
        drift("tenant-runtime-extra-global-unique-index-drift",f"CREATE UNIQUE INDEX unexpected_global ON public.customers(id) WHERE id='{uid(8)}'","DROP INDEX public.unexpected_global","tenant_drift_index")
        drift("tenant-runtime-missing-tenant-first-index-drift","DROP INDEX public.__xeo_ix_1_2","CREATE INDEX __xeo_ix_1_2 ON public.invoices(tenant_id,customer_id)","tenant_drift_index")
        intact("tenant-runtime-final-rows-unchanged-after-all-drift-tests")
        test("tenant_recovered_after_drift")
        intact("tenant-runtime-recovered-after-all-drift-restored","6|3|0")
        q=pg(db,f"SELECT c.email,i.cents FROM public.customers c JOIN public.invoices i ON c.tenant_id=i.tenant_id AND c.id=i.customer_id WHERE c.tenant_id='{ua}' AND c.id='{uid(31)}'")
        record("tenant-runtime-recovered-actual-tenant-linked-rows",q.returncode==0 and q.stdout.strip()==b"recovered@example.invalid|84")
finally:
    record("tenant-runtime-disposable-db-dropped",pg("postgres","DROP DATABASE "+db).returncode==0)
    for r in reversed(created):
        record("tenant-runtime-disposable-role-dropped-"+("A" if r==ra else "B"),pg("postgres","DROP ROLE "+r).returncode==0)
summary=dict(total=len(results),passed=sum(x["passed"] for x in results),results=results)
a.report.parent.mkdir(parents=True,exist_ok=True)
a.report.write_text(json.dumps(summary,indent=2))
print(summary["passed"],"/",summary["total"])
