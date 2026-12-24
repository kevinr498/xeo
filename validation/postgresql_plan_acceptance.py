#!/usr/bin/env python3
"""Independent actual PostgreSQL, generalized bounded ordered transaction plan."""
import argparse, json, os, pathlib, re, secrets, subprocess, tempfile, time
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
def run(args,env=None,timeout=120):
    return subprocess.run([str(x) for x in args],cwd=root,env=env,capture_output=True,timeout=timeout)
if os.environ.get("XEO_TEST_PG_TLS_DISPOSABLE")!="1":
    raise SystemExit("explicit isolated local TLS fixture required")
psql=pathlib.Path(os.environ["XEO_TEST_PSQL"]).resolve(strict=True)
ca=pathlib.Path(os.environ["XEO_TEST_PG_TLS_CA"]).resolve(strict=True)
password=pathlib.Path(os.environ["XEO_TEST_PG_TLS_WRITER_PASSWORD_FILE"]).resolve(strict=True)
passfile=pathlib.Path(os.environ["XEO_TEST_PG_TLS_ADMIN_PGPASS"]).resolve(strict=True)
clean={k:v for k,v in os.environ.items() if not k.startswith("PG")}
admin=dict(clean,PGPASSFILE=str(passfile),PGSSLMODE="verify-full",PGSSLROOTCERT=str(ca),PGCHANNELBINDING="require",PGREQUIREAUTH="scram-sha-256")
def pg(db,sql=None,file=None):
    args=[psql,"-X","-w","-h","localhost","-p","55433","-U","xeo_test_admin","-d",db,"-v","ON_ERROR_STOP=1","-At"]
    args+=["-f",file] if file is not None else ["-c",sql]
    return run(args,env=admin,timeout=20)
def uid(n):
    h=f"{n:02x}"*16
    return "-".join((h[:8],h[8:12],h[12:16],h[16:20],h[20:]))
probe=pg("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl,version FROM pg_stat_ssl WHERE pid=pg_backend_pid()")
record("plan-isolated-TLS17",probe.returncode==0 and re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\|TLSv1\.[23]\n",probe.stdout) is not None)
role=pg("postgres","SELECT NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolinherit OR rolreplication OR rolbypassrls) FROM pg_roles WHERE rolname='xeo_test_writer'")
record("plan-writer-role-restricted",role.returncode==0 and role.stdout.strip()==b"t")
db="xeo_plan_test_"+secrets.token_hex(6)
assert re.fullmatch(r"xeo_plan_test_[0-9a-f]{12}",db)
record("plan-disposable-db-created",pg("postgres","CREATE DATABASE "+db).returncode==0)
try:
    record("plan-ordinary-application-public-TEMP-revoked",pg(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC").returncode==0)
    with tempfile.TemporaryDirectory(prefix="xeo-plan-") as tmp:
        stage=pathlib.Path(tmp)
        source=stage/"ledger.xeo"
        source.write_bytes((root/"examples/postgresql_transaction_plan/ledger.xeo").read_bytes())
        record("plan-compile-offline-schema",run([cli,"db","generate",source],env=clean).returncode==0)
        artifact=json.loads((stage/"build/ledger.schema.json").read_text())
        record("plan-schema-three-lookups-two-inserts",len(artifact["lookups"])==3 and len(artifact["inserts"])==2)
        record("plan-apply-exact-generated-DDL",pg(db,file=stage/"build/ledger.schema.sql").returncode==0)
        record("plan-seed-rate-and-least-privilege-grants",pg(db,f"INSERT INTO public.rates(id,cents) VALUES ('{uid(7)}',42); REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT USAGE ON SCHEMA public TO xeo_test_writer; GRANT SELECT ON public.rates,public.invoices,public.journals TO xeo_test_writer; GRANT INSERT ON public.invoices,public.journals TO xeo_test_writer").returncode==0)
        perms=pg(db,"SELECT has_table_privilege('xeo_test_writer','public.rates','SELECT'),has_table_privilege('xeo_test_writer','public.rates','UPDATE'),has_table_privilege('xeo_test_writer','public.invoices','INSERT'),has_table_privilege('xeo_test_writer','public.invoices','DELETE'),has_table_privilege('xeo_test_writer','public.journals','INSERT'),has_table_privilege('xeo_test_writer','public.journals','UPDATE')")
        record("plan-least-privilege-actual-grant-check",perms.returncode==0 and perms.stdout.strip()==b"t|f|t|f|t|f")
        env=dict(clean,XEO_PG_TEST_DB=db,XEO_PG_TEST_CA=str(ca),XEO_PG_TEST_WRITER_PASSWORD_FILE=str(password))
        target=stage/"cargo"
        docs=run(["cargo","test","-p","xeo-postgres","--offline","--locked","--features","libpq","--target-dir",target,"--doc"],env=clean)
        record("plan-actual-ownership-compile-fail",docs.returncode==0 and b"11 passed; 0 failed" in docs.stdout)
        test_base=["cargo","test","-p","xeo-postgres","--offline","--locked","--features","libpq","--target-dir",target,"--test","plan_live","--"]
        def test(name):
            r=run(test_base+[name,"--ignored","--exact","--test-threads=1","--nocapture"],env=env)
            if r.returncode:print(r.stdout.decode(errors="replace")[-1200:])
            record("actual-"+name,r.returncode==0 and b"1 passed; 0 failed" in r.stdout)
        def intact(label,counts="1|1|0"):
            z=pg(db,"SELECT (SELECT count(*) FROM public.invoices),(SELECT count(*) FROM public.journals),(SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_writer')")
            record(label,z.returncode==0 and z.stdout.strip()==counts.encode())
        def spawn(name,log):
            return subprocess.Popen([str(x) for x in test_base+[name,"--ignored","--exact","--test-threads=1","--nocapture"]],cwd=root,env=env,stdout=log,stderr=subprocess.STDOUT)
        def marker(proc,log,wanted):
            deadline=time.monotonic()+30
            while time.monotonic()<deadline and proc.poll() is None:
                if wanted in log.read_bytes():return True
                time.sleep(.025)
            return False
        # Client actually read its own uncommitted invoice and journal, then
        # pauses before commit. Observe independent connection isolation.
        log=stage/"success.log"
        with log.open("wb") as out:
            proc=spawn("plan_success",out)
            try:
                record("plan-five-operations-actual-client-read-own-writes",marker(proc,log,b"PLAN_BEFORE_COMMIT"))
                intact("plan-other-connection-cannot-see-uncommitted-invoice-journal","0|0|1")
                record("plan-success-handle-still-live",proc.poll() is None)
                proc.wait(timeout=15)
                record("plan-actual-commit-receipt-five-steps",proc.returncode==0 and b"1 passed; 0 failed" in log.read_bytes())
            finally:
                if proc.poll() is None:proc.kill();proc.wait()
        intact("plan-both-rows-committed")
        data=pg(db,"SELECT i.id::text,i.cents::text,j.id::text,j.cents::text FROM public.invoices i JOIN public.journals j ON j.invoice=i.id")
        record("plan-real-dependent-42-84-168-data",data.returncode==0 and data.stdout.strip()==f"{uid(11)}|84|{uid(12)}|168".encode())
        log=stage/"failure.log"
        with log.open("wb") as out:
            proc=spawn("plan_late_wrong_nominal",out)
            try:
                record("plan-late-step-five-typed-error-after-two-writes",marker(proc,log,b"PLAN_FAILED_HANDLE_OBSERVED"))
                intact("plan-both-writes-rolled-back-and-connection-gone-before-catch-resolution")
                record("plan-held-failed-handle-before-commit-still-live",proc.poll() is None)
                proc.wait(timeout=15)
                record("plan-sticky-original-step-error-refuses-consuming-commit",proc.returncode==0 and b"1 passed; 0 failed" in log.read_bytes())
            finally:
                if proc.poll() is None:proc.kill();proc.wait()
        for name in ("plan_late_missing","plan_extra","plan_wrong_kind","plan_explicit_rollback","plan_drop","plan_incomplete"):
            test(name)
            intact(name+"-no-partial-or-reconnect")
        test("plan_repeat_maximum")
        intact("plan-explicit-sixteen-step-repeats-commit","2|1|0")
        data=pg(db,f"SELECT cents FROM public.invoices WHERE id='{uid(33)}'")
        record("plan-sixteen-step-real-repeated-lookup-invoice",data.returncode==0 and data.stdout.strip()==b"84")
        log=stage/"ssi.log"
        with log.open("wb") as out:
            proc=spawn("plan_serializable_conflict",out)
            try:
                record("plan-actual-first-lookup-observed",marker(proc,log,b"PLAN_LOOKUP_OBSERVED"))
                observer=pg(db,"SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_writer' AND application_name='xeo-experimental-transaction-plan' AND state='idle in transaction' AND xact_start IS NOT NULL")
                record("plan-actual-serializable-transaction-active",observer.returncode==0 and observer.stdout.strip()==b"1")
                concurrent=pg(db,f"BEGIN ISOLATION LEVEL SERIALIZABLE; SELECT count(*) FROM public.invoices WHERE id='{uid(41)}'; UPDATE public.rates SET cents=43 WHERE id='{uid(7)}'; COMMIT")
                record("plan-concurrent-serializable-writer-committed",concurrent.returncode==0 and b"COMMIT" in concurrent.stdout)
                proc.wait(timeout=15)
                record("plan-real-statement-SSI-40001-at-step-two",proc.returncode==0 and b"PLAN_SERIALIZATION_STATEMENT_CONFIRMED" in log.read_bytes())
                intact("plan-SSI-no-prospective-invoice-journal","2|1|0")
                record("plan-concurrent-committed-value-retained",pg(db,"SELECT cents FROM public.rates").stdout.strip()==b"43")
                record("plan-restore-synthetic-rate",pg(db,"UPDATE public.rates SET cents=42").returncode==0)
            finally:
                if proc.poll() is None:proc.kill();proc.wait()
        record("plan-test-COMMIT-pause-installed",pg(db,"CREATE FUNCTION public.test_commit_pause() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_catalog.pg_sleep(3); RETURN NULL; END; $$; CREATE CONSTRAINT TRIGGER test_commit_pause AFTER INSERT ON public.journals DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.test_commit_pause()").returncode==0)
        proc=None
        try:
            proc=subprocess.Popen([str(x) for x in test_base+["plan_commit_disconnect","--ignored","--exact","--test-threads=1","--nocapture"]],cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            deadline=time.monotonic()+30;pid=""
            while time.monotonic()<deadline and proc.poll() is None:
                observed=pg(db,"SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_writer' AND application_name='xeo-experimental-transaction-plan' AND query='COMMIT' AND wait_event='PgSleep'")
                pid=observed.stdout.decode().strip()
                if observed.returncode==0 and re.fullmatch(r"[0-9]+",pid):break
                time.sleep(.04)
            record("plan-actual-COMMIT-observed",re.fullmatch(r"[0-9]+",pid) is not None)
            killed=pg(db,f"SELECT pg_terminate_backend({int(pid)}) FROM pg_stat_activity WHERE pid={int(pid)} AND datname=current_database() AND usename='xeo_test_writer' AND application_name='xeo-experimental-transaction-plan' AND query='COMMIT' AND wait_event='PgSleep'")
            record("plan-exact-disposable-COMMIT-backend-terminated",killed.returncode==0 and killed.stdout.strip()==b"t")
            out,err=proc.communicate(timeout=15)
            record("plan-actual-commit-unknown",proc.returncode==0 and b"1 passed; 0 failed" in out)
            intact("plan-controlled-precommit-disconnect-no-partial-invoice-journal","2|1|0")
        finally:
            if proc is not None and proc.poll() is None:proc.kill();proc.communicate()
            record("plan-test-commit-pause-removed",pg(db,"DROP TRIGGER test_commit_pause ON public.journals; DROP FUNCTION public.test_commit_pause()").returncode==0)
finally:
    record("plan-disposable-db-dropped",pg("postgres","DROP DATABASE "+db).returncode==0)
summary=dict(total=len(results),passed=sum(x["passed"] for x in results),results=results)
a.report.parent.mkdir(parents=True,exist_ok=True)
a.report.write_text(json.dumps(summary,indent=2))
print(summary["passed"],"/",summary["total"])
