#!/usr/bin/env python3
"""Independent actual bounded tenant pool reuse and isolation checks."""
import argparse,json,os,pathlib,re,secrets,subprocess,tempfile,time,uuid
ap=argparse.ArgumentParser()
ap.add_argument("--compiler",type=pathlib.Path,required=True)
ap.add_argument("--report",type=pathlib.Path,required=True)
a=ap.parse_args()
root=pathlib.Path(__file__).resolve().parents[1]
cli=a.compiler.resolve();results=[]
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
record("pool-isolated-TLS17",probe.returncode==0 and re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\|TLSv1\.[23]\n",probe.stdout) is not None)
db="xeo_pool_test_"+secrets.token_hex(6)
assert re.fullmatch(r"xeo_pool_test_[0-9a-f]{12}",db)
ua,ub=uuid.uuid4(),uuid.uuid4();ra,rb="xeo_tenant_"+ua.hex,"xeo_tenant_"+ub.hex
roles=(ra,rb);created=[]
record("pool-disposable-db-created",pg("postgres","CREATE DATABASE "+db).returncode==0)
try:
    with tempfile.TemporaryDirectory(prefix="xeo-pool-") as tmp:
        stage=pathlib.Path(tmp);schema=stage/"billing.xeo"
        schema.write_bytes((root/"examples/postgresql_tenant_runtime/billing.xeo").read_bytes())
        record("pool-compile-offline-schema",run([cli,"db","generate",schema],env=clean).returncode==0)
        meta=json.loads((stage/"build/billing.schema.json").read_text())
        record("pool-actual-DDL",pg(db,file=stage/"build/billing.schema.sql").returncode==0)
        passwords={}
        for i,r in enumerate(roles):
            letter="A" if i==0 else "B"
            p=stage/f"tenant-{letter}-password";pw=secrets.token_hex(32)
            fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as f:f.write(pw+"\n")
            made=pg("postgres",stdin=f"CREATE ROLE {r} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode())
            if made.returncode==0:created.append(r)
            record("pool-create-disposable-role-"+letter,made.returncode==0)
            passwords[letter]=p
        grants="; ".join(f"GRANT CONNECT ON DATABASE {db} TO {r}; GRANT USAGE ON SCHEMA public TO {r}; GRANT SELECT,INSERT ON public.customers,public.invoices TO {r}" for r in roles)
        record("pool-exact-restricted-grants",pg(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; "+grants).returncode==0)
        record("pool-seed-two-tenant-role-isolation",pg(db,f"INSERT INTO public.customers(tenant_id,id,email) VALUES ('{ua}','{uid(7)}','seed-a@example.invalid'),('{ub}','{uid(7)}','seed-b@example.invalid')").returncode==0)
        env=dict(clean,XEO_PG_TEST_DB=db,XEO_PG_TEST_CA=str(ca),XEO_PG_TENANT_A_HEX=ua.hex,XEO_PG_TENANT_B_HEX=ub.hex,XEO_PG_TENANT_A_PASSWORD_FILE=str(passwords["A"]),XEO_PG_TENANT_B_PASSWORD_FILE=str(passwords["B"]))
        target=stage/"cargo"
        test_base=["cargo","test","-p","xeo-postgres","--offline","--locked","--features","libpq","--target-dir",target,"--test","pool_live","--"]
        def test(name):
            r=run(test_base+[name,"--ignored","--exact","--test-threads=1","--nocapture"],env=env)
            if r.returncode:print((r.stdout+r.stderr).decode(errors="replace")[-1600:])
            record("actual-"+name,r.returncode==0 and b"1 passed; 0 failed" in r.stdout)
        def spawn(name,log):
            return subprocess.Popen([str(x) for x in test_base+[name,"--ignored","--exact","--test-threads=1","--nocapture"]],cwd=root,env=env,stdout=log,stderr=subprocess.STDOUT)
        def await_marker(proc,log,pattern):
            deadline=time.monotonic()+40
            while time.monotonic()<deadline and proc.poll() is None:
                match=re.search(pattern,log.read_bytes())
                if match:return match
                time.sleep(.025)
            return None
        def no_sessions(label,customers,invoices):
            q=pg(db,f"SELECT (SELECT count(*) FROM public.customers),(SELECT count(*) FROM public.invoices),(SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename IN ('{ra}','{rb}'))")
            record(label,q.returncode==0 and q.stdout.strip()==f"{customers}|{invoices}|0".encode())
        # Pool is still live after first actual COMMIT and reset. Observe
        # actual backend idle, secure TLS, no in-progress transaction.
        log=stage/"reuse.log"
        with log.open("wb") as out:
            proc=spawn("pool_reuses_confirmed_commits",out)
            try:
                marker=await_marker(proc,log,rb"POOL_IDLE_AFTER_COMMIT ([0-9]+)")
                record("pool-actual-idle-lease-return-marker",marker is not None)
                pid=int(marker.group(1))
                q=pg(db,f"SELECT a.state,a.xact_start IS NULL,s.ssl FROM pg_stat_activity a JOIN pg_stat_ssl s ON s.pid=a.pid WHERE a.pid={pid} AND a.datname=current_database() AND a.usename='{ra}' AND a.application_name='xeo-experimental-tenant-pool'")
                record("pool-real-idle-TLS-backend-no-open-transaction",q.returncode==0 and q.stdout.strip()==b"idle|t|t")
                proc.wait(timeout=30)
                detail=log.read_bytes()
                record("pool-second-confirmed-transaction-reuses-exact-backend",proc.returncode==0 and b"1 passed; 0 failed" in detail and f"POOL_REUSED {pid}".encode() in detail)
            finally:
                if proc.poll() is None:proc.kill();proc.wait()
        no_sessions("pool-two-actual-commits-and-dropped-pool-no-session",4,2)
        # Observe actual two role-bound concurrent leases and their backend
        # count while test queues contenders, enforcing FIFO and overflow.
        log=stage/"bounds.log"
        with log.open("wb") as out:
            proc=spawn("pool_bounds_fifo_overflow",out)
            try:
                marker=await_marker(proc,log,rb"POOL_TWO_LEASES ([0-9]+) ([0-9]+)")
                record("pool-two-active-leases-observed",marker is not None)
                p1,p2=map(int,marker.groups())
                record("pool-two-exclusive-distinct-PIDs",p1!=p2)
                q=pg(db,f"SELECT count(*) FILTER (WHERE pid IN ({p1},{p2})),count(*),count(*) FILTER (WHERE xact_start IS NOT NULL) FROM pg_stat_activity WHERE datname=current_database() AND usename='{ra}' AND application_name='xeo-experimental-tenant-pool'")
                record("pool-actual-backend-cap-two-and-both-active",q.returncode==0 and q.stdout.strip()==b"2|2|2")
                proc.wait(timeout=30)
                record("pool-real-FIFO-overflow-and-reservation-test",proc.returncode==0 and b"1 passed; 0 failed" in log.read_bytes())
            finally:
                if proc.poll() is None:proc.kill();proc.wait()
        no_sessions("pool-concurrency-control-no-extra-rows-or-sessions",4,2)
        for name in ("pool_queue_timeout_and_shutdown","pool_discard_rollback_drop_poison"):
            test(name)
            no_sessions(name+"-no-partial-rows-or-session",4,2)
        test("pool_idle_and_lifetime_expiry")
        no_sessions("pool-expiry-actual-commits-new-backends",6,4)
        test("pool_shutdown_active_commit")
        no_sessions("pool-shutdown-active-commit-still-retained",7,5)
        test("pool_isolated_tenants")
        no_sessions("pool-distinct-tenant-pools-actual-rows",9,7)
        data=pg(db,f"SELECT count(DISTINCT tenant_id),count(*) FROM public.invoices WHERE id='{uid(52)}'")
        record("pool-separate-same-entity-ID-isolated-A-B",data.returncode==0 and data.stdout.strip()==b"2|2")
        log=stage/"drift.log"
        pol=meta["tenant_security"]["models"][0]["policies"][1]
        name=pol["name"];predicate=pol["using"]
        assert name=="__xeo_tenant_guard_0_0"
        changed=False
        with log.open("wb") as out:
            proc=spawn("pool_catalog_drift_per_checkout",out)
            try:
                marker=await_marker(proc,log,rb"POOL_DRIFT_READY ([0-9]+)")
                record("pool-confirmed-commit-before-catalog-drift",marker is not None)
                pid=int(marker.group(1))
                q=pg(db,f"SELECT state FROM pg_stat_activity WHERE pid={pid} AND datname=current_database() AND usename='{ra}'")
                record("pool-catalog-drift-in-real-idle-backend",q.returncode==0 and q.stdout.strip()==b"idle")
                changed=pg(db,f"ALTER POLICY {name} ON public.customers USING (true) WITH CHECK (true)").returncode==0
                record("pool-actual-policy-drift-between-leases-installed",changed)
                proc.wait(timeout=30)
                record("pool-reused-session-fresh-catalog-gate-denies-drift",proc.returncode==0 and b"1 passed; 0 failed" in log.read_bytes())
                no_sessions("pool-drift-rejected-before-app-work-no-session",10,8)
            finally:
                if proc.poll() is None:proc.kill();proc.wait()
                if changed:record("pool-policy-drift-restored",pg(db,f"ALTER POLICY {name} ON public.customers USING ({predicate}) WITH CHECK ({predicate})").returncode==0)
        log=stage/"loss.log"
        with log.open("wb") as out:
            proc=spawn("pool_backend_loss_discards",out)
            try:
                marker=await_marker(proc,log,rb"POOL_KILL_BACKEND ([0-9]+)")
                record("pool-exact-active-backend-loss-marker",marker is not None)
                pid=int(marker.group(1))
                q=pg(db,f"SELECT pg_terminate_backend({pid}) FROM pg_stat_activity WHERE pid={pid} AND datname=current_database() AND usename='{ra}' AND application_name='xeo-experimental-tenant-pool' AND xact_start IS NOT NULL")
                record("pool-controlled-disposable-backend-terminated",q.returncode==0 and q.stdout.strip()==b"t")
                proc.wait(timeout=30)
                record("pool-backend-loss-discards-and-reconnects-new-lease",proc.returncode==0 and b"1 passed; 0 failed" in log.read_bytes())
            finally:
                if proc.poll() is None:proc.kill();proc.wait()
        no_sessions("pool-active-loss-no-partial-or-session",10,8)
        log=stage/"idle-loss.log"
        with log.open("wb") as out:
            proc=spawn("pool_idle_backend_loss_discards",out)
            try:
                marker=await_marker(proc,log,rb"POOL_KILL_IDLE ([0-9]+)")
                record("pool-exact-idle-backend-loss-marker",marker is not None)
                pid=int(marker.group(1))
                q=pg(db,f"SELECT pg_terminate_backend({pid}) FROM pg_stat_activity WHERE pid={pid} AND datname=current_database() AND usename='{ra}' AND application_name='xeo-experimental-tenant-pool' AND state='idle' AND xact_start IS NULL")
                record("pool-controlled-idle-disposable-backend-terminated",q.returncode==0 and q.stdout.strip()==b"t")
                proc.wait(timeout=30)
                record("pool-stale-idle-checkout-discarded-new-lease",proc.returncode==0 and b"1 passed; 0 failed" in log.read_bytes())
            finally:
                if proc.poll() is None:proc.kill();proc.wait()
        no_sessions("pool-final-actual-committed-rows-no-session-leak",11,9)
finally:
    record("pool-disposable-db-dropped",pg("postgres","DROP DATABASE "+db).returncode==0)
    for r in reversed(created):
        record("pool-disposable-role-dropped-"+("A" if r==ra else "B"),pg("postgres","DROP ROLE "+r).returncode==0)
summary=dict(total=len(results),passed=sum(x["passed"] for x in results),results=results)
a.report.parent.mkdir(parents=True,exist_ok=True)
a.report.write_text(json.dumps(summary,indent=2))
print(summary["passed"],"/",summary["total"])
