#!/usr/bin/env python3
"""Independent actual TLS PostgreSQL mixed serializable read/insert fixtures."""
import argparse
import json
import os
import pathlib
import re
import secrets
import subprocess
import tempfile
import time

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
admin=dict(clean,PGPASSFILE=str(passfile),PGSSLMODE="verify-full",PGSSLROOTCERT=str(ca),
           PGCHANNELBINDING="require",PGREQUIREAUTH="scram-sha-256")
def pg(db,sql=None,file=None):
    args=[psql,"-X","-w","-h","localhost","-p","55433","-U","xeo_test_admin","-d",db,"-v","ON_ERROR_STOP=1","-At"]
    args+=["-f",file] if file is not None else ["-c",sql]
    return run(args,env=admin,timeout=20)
def uid(n):
    h=f"{n:02x}"*16
    return "-".join((h[:8],h[8:12],h[12:16],h[16:20],h[20:]))
probe=pg("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl,version FROM pg_stat_ssl WHERE pid=pg_backend_pid()")
record("mixed-isolated-TLS17",probe.returncode==0 and re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\|TLSv1\.[23]\n",probe.stdout) is not None)
role=pg("postgres","SELECT NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolinherit OR rolreplication OR rolbypassrls) FROM pg_roles WHERE rolname='xeo_test_writer'")
record("mixed-writer-role-restricted",role.returncode==0 and role.stdout.strip()==b"t")
db="xeo_mixed_test_"+secrets.token_hex(6)
assert re.fullmatch(r"xeo_mixed_test_[0-9a-f]{12}",db)
record("mixed-disposable-db-created",pg("postgres","CREATE DATABASE "+db).returncode==0)
try:
    record("mixed-ordinary-application-public-TEMP-revoked",pg(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC").returncode==0)
    with tempfile.TemporaryDirectory(prefix="xeo-mixed-") as tmp:
        stage=pathlib.Path(tmp)
        source=stage/"rates.xeo"
        source.write_bytes((root/"examples/postgresql_mixed_transaction/rates.xeo").read_bytes())
        record("mixed-compile-offline-schema",run([cli,"db","generate",source],env=clean).returncode==0)
        artifact=json.loads((stage/"build/rates.schema.json").read_text())
        record("mixed-v4-distinct-lookup",len(artifact.get("lookups",[]))==1 and len(artifact.get("inserts",[]))==1 and not artifact.get("queries"))
        plan=artifact["lookups"][0]
        record("mixed-lookup-capability-not-ordinary-read",plan.get("required_capability")=="Lookup" and plan.get("read_write_transaction_required") is True and plan.get("read_only_transaction_required") is False)
        record("mixed-lookup-fixed-bound-parameter",re.search(r"\$1\b",plan["sql"]) is not None and plan["parameters"][0]["nominal"]=="RateId")
        record("mixed-apply-exact-DDL",pg(db,file=stage/"build/rates.schema.sql").returncode==0)
        record("mixed-seed-rate-and-exact-grants",pg(db,f"INSERT INTO public.rates(id,cents) VALUES ('{uid(7)}',42); REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT USAGE ON SCHEMA public TO xeo_test_writer; GRANT SELECT ON public.rates TO xeo_test_writer; GRANT INSERT ON public.invoices TO xeo_test_writer").returncode==0)
        perms=pg(db,"SELECT has_table_privilege('xeo_test_writer','public.rates','SELECT'),has_table_privilege('xeo_test_writer','public.rates','UPDATE'),has_table_privilege('xeo_test_writer','public.invoices','INSERT'),has_table_privilege('xeo_test_writer','public.invoices','SELECT'),has_table_privilege('xeo_test_writer','public.invoices','DELETE')")
        record("mixed-writer-least-privilege",perms.returncode==0 and perms.stdout.strip()==b"t|f|t|f|f")
        env=dict(clean,XEO_PG_TEST_DB=db,XEO_PG_TEST_CA=str(ca),XEO_PG_TEST_WRITER_PASSWORD_FILE=str(password))
        target=stage/"cargo"
        docs=run(["cargo","test","-p","xeo-postgres","--offline","--locked","--features","libpq","--target-dir",target,"--doc"],env=clean)
        record("mixed-actual-ownership-compile-fail",docs.returncode==0 and b"11 passed; 0 failed" in docs.stdout)
        test_base=["cargo","test","-p","xeo-postgres","--offline","--locked","--features","libpq","--target-dir",target,"--test","mixed_live","--"]
        def test(name):
            result=run(test_base+[name,"--ignored","--exact","--test-threads=1","--nocapture"],env=env)
            if result.returncode:print(result.stdout.decode(errors="replace")[-1200:])
            record("actual-"+name,result.returncode==0 and b"1 passed; 0 failed" in result.stdout)
        def intact(label):
            z=pg(db,"SELECT (SELECT count(*) FROM public.invoices),(SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_writer')")
            record(label,z.returncode==0 and z.stdout.strip()==b"1|0")
        def spawn(name,log):
            return subprocess.Popen([str(x) for x in test_base+[name,"--ignored","--exact","--test-threads=1","--nocapture"]],cwd=root,env=env,stdout=log,stderr=subprocess.STDOUT)
        def await_marker(proc,log,marker):
            deadline=time.monotonic()+30
            while time.monotonic()<deadline and proc.poll() is None:
                if marker in log.read_bytes():return True
                time.sleep(.025)
            return False
        test("mixed_success")
        data=pg(db,"SELECT id::text,rate::text,cents::text FROM public.invoices")
        record("mixed-real-nominal-read-derived-insert",data.returncode==0 and data.stdout.strip()==f"{uid(11)}|{uid(7)}|84".encode())
        for name in ("mixed_missing","mixed_wrong_nominal","mixed_out_of_order","mixed_incomplete","mixed_rollback","mixed_insert_failure","mixed_duplicate_lookup","mixed_extra_insert"):
            test(name)
            intact(name+"-no-partial-rows-or-writer-connection")
        test("mixed_lookup_invalid_nominal_and_count")
        intact("mixed-dynamic-lookup-nominal-and-count-denial-no-mutation")
        record("mixed-revoke-exact-lookup-permission",pg(db,"REVOKE SELECT ON public.rates FROM xeo_test_writer").returncode==0)
        try:
            test("mixed_lookup_permission_denied")
            intact("mixed-revoked-lookup-no-mutation")
        finally:
            record("mixed-restore-lookup-permission",pg(db,"GRANT SELECT ON public.rates TO xeo_test_writer").returncode==0)
        record("mixed-revoke-exact-insert-permission",pg(db,"REVOKE INSERT ON public.invoices FROM xeo_test_writer").returncode==0)
        try:
            test("mixed_insert_permission_denied")
            intact("mixed-revoked-insert-no-mutation")
        finally:
            record("mixed-restore-insert-permission",pg(db,"GRANT INSERT ON public.invoices TO xeo_test_writer").returncode==0)
        record("mixed-introduce-actual-projection-OID-drift",pg(db,"ALTER TABLE public.rates ALTER COLUMN cents TYPE bigint USING cents::bigint").returncode==0)
        try:
            test("mixed_projection_oid_drift")
            intact("mixed-OID-drift-rollback-no-mutation")
        finally:
            record("mixed-restore-numeric-projection",pg(db,"ALTER TABLE public.rates ALTER COLUMN cents TYPE numeric USING cents::numeric").returncode==0)
        marker_file=stage/"failed.log"
        with marker_file.open("wb") as out:
            proc=spawn("mixed_failed_handle_releases_connection",out)
            try:
                record("mixed-held-failed-handle-observed",await_marker(proc,marker_file,b"MIXED_FAILED_HANDLE_OBSERVED"))
                intact("mixed-failed-handle-already-discarded-connection-before-commit")
                record("mixed-failed-handle-still-live-during-observer",proc.poll() is None)
                proc.wait(timeout=15)
                record("mixed-held-failed-handle-consuming-commit-refused",proc.returncode==0 and b"1 passed; 0 failed" in marker_file.read_bytes())
            finally:
                if proc.poll() is None:proc.kill();proc.wait()
        intact("mixed-failed-handle-did-not-reconnect")
        # Ensure the transaction is truly active upon reading, use a separate
        # SERIALIZABLE transaction to create a real read/write dependency cycle.
        marker_file=stage/"ssi.log"
        with marker_file.open("wb") as out:
            proc=spawn("mixed_serializable_conflict",out)
            try:
                record("mixed-live-lookup-marker-before-dependent-write",await_marker(proc,marker_file,b"MIXED_LOOKUP_OBSERVED"))
                observer=pg(db,"SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_writer' AND application_name='xeo-experimental-read-insert' AND state='idle in transaction' AND xact_start IS NOT NULL")
                record("mixed-read-holds-actual-transaction-active",observer.returncode==0 and observer.stdout.strip()==b"1")
                concurrent=pg(db,f"BEGIN ISOLATION LEVEL SERIALIZABLE; SELECT count(*) FROM public.invoices WHERE id='{uid(19)}'; UPDATE public.rates SET cents=43 WHERE id='{uid(7)}'; COMMIT")
                record("mixed-other-serializable-transaction-committed",concurrent.returncode==0 and b"COMMIT" in concurrent.stdout)
                proc.wait(timeout=20)
                details=marker_file.read_bytes()
                record("mixed-real-SSI-statement-40001-confirmed",proc.returncode==0 and b"1 passed; 0 failed" in details and b"MIXED_SERIALIZATION_STATEMENT_CONFIRMED" in details)
                intact("mixed-SSI-abort-no-prospective-invoice")
                rate=pg(db,"SELECT cents FROM public.rates")
                record("mixed-concurrent-committed-rate-retained",rate.returncode==0 and rate.stdout.strip()==b"43")
            finally:
                if proc.poll() is None:proc.kill();proc.wait()
        record("mixed-commit-pause-installed",pg(db,"CREATE FUNCTION public.test_commit_pause() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_catalog.pg_sleep(3); RETURN NULL; END; $$; CREATE CONSTRAINT TRIGGER test_commit_pause AFTER INSERT ON public.invoices DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.test_commit_pause()").returncode==0)
        child=None
        try:
            child=subprocess.Popen([str(x) for x in test_base+["mixed_commit_disconnect","--ignored","--exact","--test-threads=1","--nocapture"]],cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            deadline=time.monotonic()+30
            pid=""
            while time.monotonic()<deadline and child.poll() is None:
                observed=pg(db,"SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_writer' AND application_name='xeo-experimental-read-insert' AND query='COMMIT' AND wait_event='PgSleep'")
                pid=observed.stdout.decode().strip()
                if observed.returncode==0 and re.fullmatch(r"[0-9]+",pid):break
                time.sleep(.05)
            record("mixed-actual-COMMIT-observed",re.fullmatch(r"[0-9]+",pid) is not None)
            killed=pg(db,f"SELECT pg_terminate_backend({int(pid)}) FROM pg_stat_activity WHERE pid={int(pid)} AND datname=current_database() AND usename='xeo_test_writer' AND application_name='xeo-experimental-read-insert' AND query='COMMIT' AND wait_event='PgSleep'")
            record("mixed-exact-disposable-COMMIT-backend-terminated",killed.returncode==0 and killed.stdout.strip()==b"t")
            out,err=child.communicate(timeout=15)
            record("mixed-actual-COMMIT-outcome-unknown",child.returncode==0 and b"1 passed; 0 failed" in out)
            intact("mixed-controlled-precommit-disconnect-no-partial")
        finally:
            if child is not None and child.poll() is None:child.kill();child.communicate()
            record("mixed-test-commit-pause-removed",pg(db,"DROP TRIGGER test_commit_pause ON public.invoices; DROP FUNCTION public.test_commit_pause()").returncode==0)
finally:
    record("mixed-disposable-db-dropped",pg("postgres","DROP DATABASE "+db).returncode==0)
summary=dict(total=len(results),passed=sum(x["passed"] for x in results),results=results)
a.report.parent.mkdir(parents=True,exist_ok=True)
a.report.write_text(json.dumps(summary,indent=2))
print(summary["passed"],"/",summary["total"])
