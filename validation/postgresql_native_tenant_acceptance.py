#!/usr/bin/env python3
"""Actual same native Xeo source under separately authorized tenant identities."""
import argparse,hashlib,json,os,pathlib,re,secrets,signal,subprocess,tempfile,time,uuid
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
wrong_ca=pathlib.Path(os.environ["XEO_TEST_PG_TLS_WRONG_CA"]).resolve(strict=True)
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
record("native-tenant-isolated-TLS17",probe.returncode==0 and re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\|TLSv1\.[23]\n",probe.stdout) is not None)
db="xeo_native_tenant_"+secrets.token_hex(6)
assert re.fullmatch(r"xeo_native_tenant_[0-9a-f]{12}",db)
ua,ub=uuid.uuid4(),uuid.uuid4()
ra,rb="xeo_tenant_"+ua.hex,"xeo_tenant_"+ub.hex
roles=(ra,rb);created=[]
record("native-tenant-disposable-db-created",pg("postgres","CREATE DATABASE "+db).returncode==0)
try:
    with tempfile.TemporaryDirectory(prefix="xeo-native-tenant-") as tmp:
        stage=pathlib.Path(tmp)
        defs=(root/"examples/postgresql_tenant_runtime/billing.xeo").read_text()
        schema=stage/"billing.xeo";schema.write_text(defs)
        record("native-tenant-compile-schema",run([cli,"db","generate",schema],env=clean).returncode==0)
        meta=json.loads((stage/"build/billing.schema.json").read_text())
        record("native-tenant-apply-generated-DDL",pg(db,file=stage/"build/billing.schema.sql").returncode==0)
        passwords={}
        for i,r in enumerate(roles):
            letter="A" if i==0 else "B"
            pw=secrets.token_hex(32);p=stage/f"tenant-{letter}-password"
            fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as f:f.write(pw+"\n")
            made=pg("postgres",stdin=f"CREATE ROLE {r} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode())
            if made.returncode==0:created.append(r)
            record("native-tenant-create-disposable-role-"+letter,made.returncode==0)
            passwords[letter]=p
        grants="; ".join(f"GRANT CONNECT ON DATABASE {db} TO {r}; GRANT USAGE ON SCHEMA public TO {r}; GRANT SELECT,INSERT ON public.invoices TO {r}" for r in roles)
        record("native-tenant-exact-approval-grants",pg(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; "+grants).returncode==0)
        record("native-tenant-actual-seed-different-rates-same-ID",pg(db,f"INSERT INTO public.customers(tenant_id,id,email) VALUES ('{ua}','{uid(7)}','seed-a@example.invalid'),('{ub}','{uid(7)}','seed-b@example.invalid'),('{ub}','{uid(8)}','b-only@example.invalid'); INSERT INTO public.invoices(tenant_id,id,customer_id,cents) VALUES ('{ua}','{uid(9)}','{uid(7)}',42),('{ub}','{uid(9)}','{uid(7)}',43)").returncode==0)
        target=stage/"cargo"
        record("native-tenant-optional-broker-build",run(["cargo","build","--offline","--locked","-p","xeo-cli","--features","libpq","--target-dir",target],env=clean).returncode==0)
        exe=target/"debug/xeo";app=stage/"app";app.mkdir()
        src=app/"tenant.xeo";manifest=app/"xeo.toml"
        base=(root/"examples/postgresql_native_tenant/derived_invoice.xeo").read_text()
        steps=["lookup:find_invoice","insert:add_invoice","lookup:find_invoice"]
        def source(invoice,last=None,late="",body="return cents+cents"):
            last=invoice if last is None else last
            return defs+f"""
fn double(cents:UInt64)->UInt64{{{body}}}
fn main(){{transaction db tenant plan {{
 let seed=db.lookupRequired(find_invoice,authorizedTenant,InvoiceId("{uid(9)}"))
 let total=double(seed)
 db.insert(add_invoice,authorizedTenant,InvoiceId("{uid(invoice)}"),CustomerId("{uid(7)}"),total)
 let saved=db.lookupRequired(find_invoice,authorizedTenant,InvoiceId("{uid(last)}"))
 {late}
}}}}
"""
        def policy(which="A",cert=ca,ordered=None):
            tenant=ua if which=="A" else ub
            return f"""[security]
default="deny"
[database.tenant_plan]
port=55433
database="{db}"
ca_sha256="{hashlib.sha256(cert.read_bytes()).hexdigest()}"
tenant_id="{tenant}"
steps={json.dumps(steps if ordered is None else ordered)}
"""
        def prepare(text,which="A",pol=None,cert=ca,secret=None,bin=exe):
            src.write_text(text);manifest.write_text(policy(which) if pol is None else pol)
            return [bin,"db","run",src,"--ca",cert,"--secret-file",secret or passwords[which]]
        def expect(label,text,status,which="A",pol=None,cert=ca,secret=None,bin=exe):
            r=run(prepare(text,which,pol,cert,secret,bin),env=clean,timeout=60)
            if r.returncode!=status:print(f"status {r.returncode} expected {status}: {r.stderr.decode(errors='replace')[:1200]}")
            record(label,r.returncode==status)
            return r
        def reject(label,text,pol=None,secret=None,bin=exe):
            r=run(prepare(text,pol=pol,secret=secret,bin=bin),env=clean,timeout=60)
            record(label,r.returncode!=0)
        def intact(label,n=4):
            q=pg(db,f"SELECT (SELECT count(*) FROM public.invoices),(SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename IN ('{ra}','{rb}'))")
            record(label,q.returncode==0 and q.stdout.strip()==f"{n}|0".encode())
        # Exact same source, different trusted authorization/credential pair.
        r_a=expect("native-tenant-A-exact-tracked-source",base,0,which="A")
        r_b=expect("native-tenant-B-same-exact-source",base,0,which="B")
        sha_pattern=rb"SHA-256 ([0-9a-f]{64})"
        ha=re.search(sha_pattern,r_a.stdout);hb=re.search(sha_pattern,r_b.stdout)
        record("native-tenant-distinct-digest-bound-to-trusted-tenant",ha is not None and hb is not None and ha.group(1)!=hb.group(1))
        q=pg(db,f"SELECT CASE tenant_id WHEN '{ua}' THEN 'A' WHEN '{ub}' THEN 'B' ELSE 'wrong' END,cents FROM public.invoices WHERE id='{uid(11)}' ORDER BY 1")
        record("native-tenant-A42-to84-B43-to86-real-isolated-values",q.returncode==0 and q.stdout.strip()==b"A|84\nB|86")
        intact("native-tenant-exact-two-new-rows")
        expect("native-tenant-wrong-role-password-no-dispatch",source(12),83,secret=passwords["B"])
        expect("native-tenant-wrong-verified-CA",source(12),83,pol=policy(cert=wrong_ca),cert=wrong_ca)
        reject("native-tenant-role-override-not-permitted",source(12),pol=policy()+f'role="{rb}"\n')
        reject("native-tenant-noncanonical-UUID-denied",source(12),pol=policy().replace(str(ua),str(ua).upper()))
        reject("native-tenant-generic-plan-authority-denied",source(12),pol=policy().replace("[database.tenant_plan]","[database.plan]"))
        reject("native-tenant-wrong-plan-order",source(12),pol=policy(ordered=steps[::-1][:-1]+["lookup:find_customer"]))
        reject("native-tenant-forged-tenant-literal-denied",source(12).replace("authorizedTenant",f'TenantId("{ub}")',1))
        reject("native-tenant-missing-authority-marker-denied",source(12).replace("authorizedTenant,","",1))
        reject("native-tenant-authority-marker-for-entity-denied",source(12).replace(f'CustomerId("{uid(7)}")',"authorizedTenant",1))
        reject("native-tenant-local-authority-shadow-denied",source(12).replace("let seed=","let authorizedTenant=",1))
        reject("native-tenant-no-libpq-default",source(12),bin=cli)
        reject("native-tenant-extra-network-authority",source(12),pol=policy()+"[network.inbound]\ntcp=[8080]\n")
        intact("native-tenant-all-authority-denials-no-mutating")
        r=expect("native-tenant-late-missing-lookup-rollback",source(13,last=99),92)
        record("native-tenant-late-missing-exact-step",b"step: 3" in r.stderr)
        intact("native-tenant-late-missing-no-partial")
        cross=source(14,late=f'db.insert(add_invoice,authorizedTenant,InvoiceId("{uid(15)}"),CustomerId("{uid(8)}"),saved)')
        r=expect("native-tenant-FK-to-other-only-customer-rolls-back-earlier-insert",cross,86,pol=policy(ordered=steps+["insert:add_invoice"]))
        record("native-tenant-actual-cross-tenant-FK-error-exact-step",b"ForeignKey" in r.stderr and b"step: 4" in r.stderr)
        intact("native-tenant-FK-failure-entire-plan-rolled-back")
        record("native-tenant-set-late-overflow-seed",pg(db,f"UPDATE public.invoices SET cents=4611686018427387904 WHERE tenant_id='{ua}' AND id='{uid(9)}'").returncode==0)
        r=expect("native-tenant-late-native-overflow-rolls-back-prior-insert",source(16,late="let bad=double(saved)"),70)
        record("native-tenant-late-overflow-confirmed-rollback",b"rollback confirmed before any COMMIT" in r.stderr)
        intact("native-tenant-late-overflow-no-partial")
        record("native-tenant-reset-synthetic-seed",pg(db,f"UPDATE public.invoices SET cents=42 WHERE tenant_id='{ua}' AND id='{uid(9)}'").returncode==0)
        def drift(label,action,restore):
            record(label+"-installed",pg(db,action).returncode==0)
            try:
                r=expect(label+"-confirmed-catalog-rejection",source(17),93)
                record(label+"-typed-catalog-diagnostic",b"TenantCatalog" in r.stderr)
                intact(label+"-before-app-no-mutation")
            finally:
                record(label+"-restored",pg(db,restore).returncode==0)
        drift("native-tenant-extra-policy-drift","CREATE POLICY test_extra_allow ON public.invoices AS PERMISSIVE FOR ALL TO PUBLIC USING (true) WITH CHECK(true)","DROP POLICY test_extra_allow ON public.invoices")
        drift("native-tenant-FORCE-off-drift","ALTER TABLE public.invoices NO FORCE ROW LEVEL SECURITY","ALTER TABLE public.invoices FORCE ROW LEVEL SECURITY")
        drift("native-tenant-FK-trigger-drift","ALTER TABLE public.invoices DISABLE TRIGGER ALL","ALTER TABLE public.invoices ENABLE TRIGGER ALL")
        drift("native-tenant-unapproved-extra-grant",f"GRANT SELECT ON public.customers TO {ra}",f"REVOKE SELECT ON public.customers FROM {ra}")
        drift("native-tenant-role-membership-drift",f"GRANT {rb} TO {ra}",f"REVOKE {rb} FROM {ra}")
        drift("native-tenant-effective-row-security-off",f"ALTER ROLE {ra} SET row_security=off",f"ALTER ROLE {ra} RESET row_security")
        # Controlled live backend observation while a pure native computation
        # holds a tenant transaction after a SELECT. No test trigger is added
        # because the actual tenant catalog guard correctly rejects triggers.
        def own_child(proc):
            table=run(["ps","-eo","pid=,ppid="],env=clean,timeout=3)
            exact=[]
            for line in table.stdout.decode().splitlines():
                fields=line.split()
                if len(fields)!=2 or fields[1]!=str(proc.pid):continue
                try:
                    path=pathlib.Path(os.readlink(f"/proc/{int(fields[0])}/exe"))
                    if path.name=="child" and path.parent.name.startswith(".xeo-db-stage-") and path.parent.parent==app:exact.append(int(fields[0]))
                except(OSError,ValueError):pass
            if len(exact)!=1:raise RuntimeError("exact own native child unavailable")
            return exact[0]
        loop="var i:UInt64=0 while i<UInt64(350000000) { i+=1 } return cents+cents"
        proc=subprocess.Popen([str(x) for x in prepare(source(18,body=loop))],cwd=root,env=clean,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        stopped=None
        try:
            deadline=time.monotonic()+20;observed=False
            while time.monotonic()<deadline and proc.poll() is None:
                q=pg(db,f"SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='{ra}' AND application_name='xeo-experimental-tenant-plan' AND state='idle in transaction' AND query LIKE 'SELECT %invoices%'")
                if q.returncode==0 and q.stdout.strip()==b"1":
                    observed=True;stopped=own_child(proc);os.kill(stopped,signal.SIGSTOP);break
                time.sleep(.015)
            record("native-tenant-real-lookup-open-before-SSI",observed)
            other=pg(db,f"BEGIN ISOLATION LEVEL SERIALIZABLE; SELECT count(*) FROM public.invoices WHERE tenant_id='{ua}' AND id='{uid(18)}'; UPDATE public.invoices SET cents=43 WHERE tenant_id='{ua}' AND id='{uid(9)}'; COMMIT")
            record("native-tenant-other-serializable-writer-committed",other.returncode==0 and b"COMMIT" in other.stdout)
            os.kill(stopped,signal.SIGCONT);stopped=None
            out,err=proc.communicate(timeout=15)
            record("native-tenant-real-SSI-typed-40001",proc.returncode==91 and b"SerializationFailure" in err and b"step: 2" in err)
            intact("native-tenant-SSI-no-partial")
            record("native-tenant-other-rate-committed",pg(db,f"SELECT cents FROM public.invoices WHERE tenant_id='{ua}' AND id='{uid(9)}'").stdout.strip()==b"43")
            record("native-tenant-restore-seed",pg(db,f"UPDATE public.invoices SET cents=42 WHERE tenant_id='{ua}' AND id='{uid(9)}'").returncode==0)
        finally:
            if stopped is not None:
                try:os.kill(stopped,signal.SIGCONT)
                except ProcessLookupError:pass
            if proc.poll() is None:proc.kill();proc.communicate()
        # Kill only our own child while it computes after an actual earlier
        # INSERT and subsequent lookup in the same owned transaction. The
        # exact backend holds RowExclusiveLock on invoices at observation.
        late=source(19,late="let pause=slow(saved)").replace("fn double(cents:UInt64)->UInt64{return cents+cents}",f"fn double(cents:UInt64)->UInt64{{return cents+cents}}\nfn slow(cents:UInt64)->UInt64{{{loop}}}")
        proc=subprocess.Popen([str(x) for x in prepare(late)],cwd=root,env=clean,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            deadline=time.monotonic()+20;observed=False
            while time.monotonic()<deadline and proc.poll() is None:
                q=pg(db,f"SELECT count(*) FROM pg_stat_activity a WHERE datname=current_database() AND usename='{ra}' AND application_name='xeo-experimental-tenant-plan' AND state='idle in transaction' AND query LIKE 'SELECT %invoices%' AND EXISTS(SELECT FROM pg_locks l WHERE l.pid=a.pid AND l.relation='public.invoices'::regclass AND l.mode='RowExclusiveLock' AND l.granted)")
                if q.returncode==0 and q.stdout.strip()==b"1":observed=True;break
                time.sleep(.015)
            record("native-tenant-prior-insert-active-before-native-child-loss",observed)
            q=pg(db,f"SELECT count(*) FROM public.invoices WHERE tenant_id='{ua}' AND id='{uid(19)}'")
            record("native-tenant-uncommitted-insert-invisible-to-observer",q.returncode==0 and q.stdout.strip()==b"0")
            os.kill(own_child(proc),signal.SIGKILL)
            out,err=proc.communicate(timeout=15)
            record("native-tenant-native-child-loss-confirmed-precommit-rollback",proc.returncode==89 and b"rollback confirmed before any COMMIT" in err)
            intact("native-tenant-child-loss-no-partial")
        finally:
            if proc.poll() is None:proc.kill();proc.communicate()
        expect("native-tenant-fresh-recovery-after-all-drift-and-rollbacks",source(20),0)
        intact("native-tenant-final-actual-committed-rows",5)
        record("native-tenant-no-stage-or-secret-artifacts",sorted(p.name for p in app.iterdir())==["tenant.xeo","xeo.toml"])
finally:
    record("native-tenant-disposable-db-dropped",pg("postgres","DROP DATABASE "+db).returncode==0)
    for r in reversed(created):
        record("native-tenant-disposable-role-dropped-"+("A" if r==ra else "B"),pg("postgres","DROP ROLE "+r).returncode==0)
summary=dict(total=len(results),passed=sum(x["passed"] for x in results),results=results)
a.report.parent.mkdir(parents=True,exist_ok=True)
a.report.write_text(json.dumps(summary,indent=2))
print(summary["passed"],"/",summary["total"])
