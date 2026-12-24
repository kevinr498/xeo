#!/usr/bin/env python3
"""Actual role-bound PostgreSQL tenant schema and RLS, isolated credentials."""
import argparse, json, os, pathlib, re, secrets, subprocess, tempfile, uuid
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
def pg(db,sql=None,file=None,role="xeo_test_admin",env=admin,stdin=None):
    args=[psql,"-X","-w","-h","localhost","-p","55433","-U",role,"-d",db,"-v","ON_ERROR_STOP=1","-v","VERBOSITY=verbose","-At"]
    if file is not None:args+=["-f",file]
    elif sql is not None:args+=["-c",sql]
    return run(args,env=env,timeout=20,input_data=stdin)
def uid(n):
    h=f"{n:02x}"*16
    return "-".join((h[:8],h[8:12],h[12:16],h[16:20],h[20:]))
probe=pg("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl,version FROM pg_stat_ssl WHERE pid=pg_backend_pid()")
record("tenant-isolated-TLS17",probe.returncode==0 and re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\|TLSv1\.[23]\n",probe.stdout) is not None)
db="xeo_tenant_test_"+secrets.token_hex(6)
assert re.fullmatch(r"xeo_tenant_test_[0-9a-f]{12}",db)
tenant_a,tenant_b=uuid.uuid4(),uuid.uuid4()
role_a,role_b="xeo_tenant_"+tenant_a.hex,"xeo_tenant_"+tenant_b.hex
wrong="xeo_wrong_"+secrets.token_hex(16)
roles=(role_a,role_b,wrong)
assert all(re.fullmatch(r"xeo_(tenant|wrong)_[0-9a-f]{32}",r) for r in roles)
created=[]
record("tenant-disposable-db-created",pg("postgres","CREATE DATABASE "+db).returncode==0)
try:
    with tempfile.TemporaryDirectory(prefix="xeo-tenant-schema-") as tmp:
        stage=pathlib.Path(tmp)
        source=stage/"billing.xeo"
        example=(root/"examples/postgresql_tenant_schema/billing.xeo").read_text()
        source.write_text(example)
        record("tenant-compile-offline-schema",run([cli,"db","generate",source],env=clean).returncode==0)
        schema=json.loads((stage/"build/billing.schema.json").read_text())
        record("tenant-schema-v5",schema.get("format")=="xeo-postgresql-schema-v5")
        record("tenant-schema-distinct-security-metadata",bool(schema.get("tenant_security")))
        record("tenant-apply-exact-generated-DDL",pg(db,file=stage/"build/billing.schema.sql").returncode==0)
        # Fresh synthetic dedicated credentials; never pass password as argv,
        # log, report or archive. The private passfile is scoped to this fixture.
        user_pass=stage/"fixture.pgpass"
        fd=os.open(user_pass,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w") as out:
            for r in roles:
                pw=secrets.token_hex(32)
                stmt=f"CREATE ROLE {r} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n"
                made=pg("postgres",stdin=stmt.encode())
                if made.returncode==0:created.append(r)
                record("tenant-create-disposable-role-"+("A" if r==role_a else "B" if r==role_b else "wrong"),made.returncode==0)
                out.write(f"127.0.0.1:55433:{db}:{r}:{pw}\nlocalhost:55433:{db}:{r}:{pw}\n")
        client_env=dict(clean,PGPASSFILE=str(user_pass),PGSSLMODE="verify-full",PGSSLROOTCERT=str(ca),PGCHANNELBINDING="require",PGREQUIREAUTH="scram-sha-256")
        def user(r,sql):
            return pg(db,sql,role=r,env=client_env)
        def success(label,r,sql,want=None):
            q=user(r,sql)
            if q.returncode!=0:print(q.stderr.decode(errors="replace")[:700])
            record(label,q.returncode==0 and (want is None or q.stdout.strip()==want.encode()))
        def denied(label,r,sql,code):
            q=user(r,sql)
            record(label,q.returncode!=0 and code.encode() in q.stderr)
        grants="; ".join(f"GRANT CONNECT ON DATABASE {db} TO {r}; GRANT USAGE ON SCHEMA public TO {r}; GRANT SELECT,INSERT ON public.customers,public.invoices TO {r}" for r in roles)
        record("tenant-explicit-separate-least-privilege-grants",pg(db,"REVOKE CREATE ON SCHEMA public FROM PUBLIC; "+grants).returncode==0)
        # Inspect actual database identities rather than assuming generated DDL.
        flags=pg(db,"SELECT relname,relrowsecurity,relforcerowsecurity FROM pg_class WHERE oid IN ('public.customers'::regclass,'public.invoices'::regclass) ORDER BY relname")
        record("tenant-actual-ENABLE-and-FORCE-RLS",flags.returncode==0 and flags.stdout.strip()==b"customers|t|t\ninvoices|t|t")
        pol=pg(db,"SELECT json_agg(json_build_array(c.relname,p.polpermissive,p.polcmd,pg_get_expr(p.polqual,p.polrelid),pg_get_expr(p.polwithcheck,p.polrelid)) ORDER BY c.relname,p.polpermissive) FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid WHERE c.oid IN ('public.customers'::regclass,'public.invoices'::regclass)")
        policies=json.loads(pol.stdout) if pol.returncode==0 else []
        record("tenant-actual-paired-permissive-restrictive-identical-using-check",pol.returncode==0 and len(policies)==4 and all(len(x)==5 and x[2]=="*" and x[3]==x[4] and "CURRENT_USER" in x[3] and "xeo_tenant_" in x[3] for x in policies) and [(x[0],x[1]) for x in policies]==[("customers",False),("customers",True),("invoices",False),("invoices",True)])
        record("tenant-policy-explicit-C-collation-for-normalization-and-equality",all("COLLATE" in x[3] and x[3].count("COLLATE")>=3 and "replace(" in x[3] for x in policies))
        constraints=pg(db,"SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid IN ('public.customers'::regclass,'public.invoices'::regclass)")
        txt=constraints.stdout.decode()
        record("tenant-actual-composite-PK-unique-FK",constraints.returncode==0 and txt.count("PRIMARY KEY (tenant_id, id)")==2 and "UNIQUE (tenant_id, email)" in txt and "FOREIGN KEY (tenant_id, customer_id) REFERENCES customers(tenant_id, id)" in txt)
        indexes=pg(db,"SELECT indexdef FROM pg_indexes WHERE schemaname='public' AND tablename='invoices'")
        record("tenant-actual-tenant-first-index",indexes.returncode==0 and b"(tenant_id, customer_id)" in indexes.stdout)
        for r in roles:
            q=pg(db,f"SELECT NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolinherit OR rolreplication OR rolbypassrls),NOT EXISTS(SELECT FROM pg_auth_members WHERE member=pg_roles.oid) FROM pg_roles WHERE rolname='{r}'")
            record("tenant-role-no-elevation-or-membership-"+("A" if r==role_a else "B" if r==role_b else "wrong"),q.returncode==0 and q.stdout.strip()==b"t|t")
        t_a,t_b=str(tenant_a),str(tenant_b)
        success("tenant-A-verified-TLS-role",role_a,"SELECT current_user,session_user,ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()",f"{role_a}|{role_a}|t")
        success("tenant-B-verified-TLS-role",role_b,"SELECT current_user,session_user,ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()",f"{role_b}|{role_b}|t")
        # Same entity IDs and emails legal across tenant namespaces.
        success("tenant-A-insert-own",role_a,f"INSERT INTO public.customers(tenant_id,id,email) VALUES ('{t_a}','{uid(1)}','same@example.invalid'),('{t_a}','{uid(3)}','a-only@example.invalid')")
        success("tenant-B-same-id-and-email-allowed",role_b,f"INSERT INTO public.customers(tenant_id,id,email) VALUES ('{t_b}','{uid(1)}','same@example.invalid'),('{t_b}','{uid(4)}','b-only@example.invalid')")
        denied("tenant-A-duplicate-id-within-tenant",role_a,f"INSERT INTO public.customers VALUES ('{t_a}','{uid(1)}','different@example.invalid')","23505")
        denied("tenant-A-duplicate-email-within-tenant",role_a,f"INSERT INTO public.customers VALUES ('{t_a}','{uid(5)}','same@example.invalid')","23505")
        success("tenant-A-only-own-client-visible",role_a,"SELECT count(*) FROM public.customers","2")
        success("tenant-B-only-own-client-visible",role_b,"SELECT count(*) FROM public.customers","2")
        success("tenant-A-cross-tenant-guess-filter-no-row",role_a,f"SELECT count(*) FROM public.customers WHERE tenant_id='{t_b}' OR id='{uid(4)}'","0")
        success("tenant-B-cross-tenant-guess-filter-no-row",role_b,f"SELECT count(*) FROM public.customers WHERE tenant_id='{t_a}' OR id='{uid(3)}'","0")
        success("tenant-wrong-role-no-data",wrong,"SELECT count(*) FROM public.customers","0")
        denied("tenant-A-WITH-CHECK-rejects-B-tenant-id",role_a,f"INSERT INTO public.customers VALUES ('{t_b}','{uid(6)}','wrong@example.invalid')","42501")
        denied("tenant-wrong-role-cannot-insert-tenant-A",wrong,f"INSERT INTO public.customers VALUES ('{t_a}','{uid(6)}','wrong@example.invalid')","42501")
        success("tenant-A-invoice-own-composite-FK",role_a,f"INSERT INTO public.invoices(tenant_id,id,customer_id,cents) VALUES ('{t_a}','{uid(11)}','{uid(3)}',84)")
        success("tenant-B-same-invoice-id-own-FK",role_b,f"INSERT INTO public.invoices(tenant_id,id,customer_id,cents) VALUES ('{t_b}','{uid(11)}','{uid(4)}',168)")
        denied("tenant-A-FK-cannot-reference-B-only-customer",role_a,f"INSERT INTO public.invoices(tenant_id,id,customer_id,cents) VALUES ('{t_a}','{uid(12)}','{uid(4)}',1)","23503")
        denied("tenant-A-invoice-cannot-assign-B-tenant",role_a,f"INSERT INTO public.invoices(tenant_id,id,customer_id,cents) VALUES ('{t_b}','{uid(12)}','{uid(4)}',1)","42501")
        success("tenant-A-invoice-only-own",role_a,"SELECT cents::text FROM public.invoices","84")
        success("tenant-B-invoice-only-own",role_b,"SELECT cents::text FROM public.invoices","168")
        success("tenant-A-join-cannot-see-B-data",role_a,"SELECT count(*) FROM public.invoices i JOIN public.customers c ON i.customer_id=c.id AND i.tenant_id=c.tenant_id","1")
        success("tenant-arbitrary-user-GUC-does-not-change-identity",role_a,f"SET app.tenant_id='{t_b}'; SELECT cents::text FROM public.invoices","SET\n84")
        denied("tenant-A-cannot-assume-B-role",role_a,f"SET ROLE {role_b}","42501")
        denied("tenant-A-cannot-set-session-auth-B",role_a,f"SET SESSION AUTHORIZATION {role_b}","42501")
        denied("tenant-A-row-security-off-not-bypass",role_a,"SET row_security=off; SELECT * FROM public.customers","42501")
        denied("tenant-A-cannot-disable-RLS",role_a,"ALTER TABLE public.customers DISABLE ROW LEVEL SECURITY","42501")
        denied("tenant-A-cannot-TRUNCATE",role_a,"TRUNCATE TABLE public.invoices","42501")
        denied("tenant-A-no-unapproved-update",role_a,"UPDATE public.invoices SET cents=0","42501")
        denied("tenant-A-no-unapproved-delete",role_a,"DELETE FROM public.invoices","42501")
        # A newly granted permissive policy cannot OR away the restrictive
        # guard while that guard remains intact. Privileged admin changes
        # beyond this controlled test remain outside the guarantee.
        record("tenant-extra-permissive-policy-installed",pg(db,"CREATE POLICY test_extra_allow ON public.customers AS PERMISSIVE FOR ALL TO PUBLIC USING (true) WITH CHECK (true)").returncode==0)
        try:
            success("tenant-extra-permissive-policy-does-not-widen-read",role_a,"SELECT count(*) FROM public.customers","2")
            denied("tenant-extra-permissive-policy-does-not-widen-write",role_a,f"INSERT INTO public.customers VALUES ('{t_b}','{uid(6)}','wrong@example.invalid')","42501")
            success("tenant-wrong-role-remains-no-data-with-extra-policy",wrong,"SELECT count(*) FROM public.customers","0")
        finally:
            record("tenant-test-extra-policy-removed",pg(db,"DROP POLICY test_extra_allow ON public.customers").returncode==0)
        # Privileged admin intentionally sees all rows. This is not a claim
        # of protection from a compromised administrator or policy owner.
        all_rows=pg(db,"SELECT (SELECT count(*) FROM public.customers),(SELECT count(*) FROM public.invoices)")
        record("tenant-admin-independent-final-row-count",all_rows.returncode==0 and all_rows.stdout.strip()==b"4|2")
        # Compiler rejects tenant schema execution declarations for this release.
        source.write_text(example+'\nlookup invalid(id:CustomerId){SELECT email FROM Customer WHERE id=:id}\n')
        record("tenant-no-generic-lookup-declaration",run([cli,"db","generate",source],env=clean).returncode!=0)
        source.write_text(example.replace("@tenantKey tenant_id: TenantId","tenant_id: TenantId",1))
        record("tenant-missing-key-compile-denied",run([cli,"db","generate",source],env=clean).returncode!=0)
        source.write_text(example.replace("@primary id: CustomerId","@primary id: TenantId",1))
        record("tenant-key-nominal-for-nontenant-entity-rejected",run([cli,"db","generate",source],env=clean).returncode!=0)
        source.write_text(example.replace("@tenantScoped","",1))
        record("tenant-mixed-global-scope-compile-denied",run([cli,"db","generate",source],env=clean).returncode!=0)
finally:
    record("tenant-disposable-db-dropped",pg("postgres","DROP DATABASE "+db).returncode==0)
    for r in reversed(created):
        record("tenant-disposable-role-dropped-"+("A" if r==role_a else "B" if r==role_b else "wrong"),pg("postgres","DROP ROLE "+r).returncode==0)
summary=dict(total=len(results),passed=sum(x["passed"] for x in results),results=results)
a.report.parent.mkdir(parents=True,exist_ok=True)
a.report.write_text(json.dumps(summary,indent=2))
print(summary["passed"],"/",summary["total"])
