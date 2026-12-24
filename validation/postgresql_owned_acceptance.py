#!/usr/bin/env python3
"""Actual ownership-managed write transaction and irreversible rollback-only proof."""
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
probe=pg("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl,version FROM pg_stat_ssl WHERE pid=pg_backend_pid()")
record("owned-isolated-TLS17",probe.returncode==0 and re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\|TLSv1\.[23]\n",probe.stdout) is not None)
role=pg("postgres","SELECT NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolinherit OR rolreplication OR rolbypassrls) FROM pg_roles WHERE rolname='xeo_test_writer'")
record("owned-writer-role-restricted",role.returncode==0 and role.stdout.strip()==b"t")
db="xeo_owned_test_"+secrets.token_hex(6)
assert re.fullmatch(r"xeo_owned_test_[0-9a-f]{12}",db)
record("owned-disposable-db-created",pg("postgres","CREATE DATABASE "+db).returncode==0)
try:
    record("owned-ordinary-application-public-TEMP-revoked",pg(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC").returncode==0)
    with tempfile.TemporaryDirectory(prefix="xeo-owned-write-") as tmp:
        stage=pathlib.Path(tmp)
        source=stage/"billing.xeo"
        source.write_bytes((root/"examples/postgresql_atomic_writes/billing.xeo").read_bytes())
        record("owned-compile-offline-schema",run([cli,"db","generate",source],env=clean).returncode==0)
        record("owned-apply-exact-DDL",pg(db,file=stage/"build/billing.schema.sql").returncode==0)
        record("owned-writer-exact-grants",pg(db,"ALTER TABLE public.invoices ADD CHECK (installments<=100); REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT USAGE ON SCHEMA public TO xeo_test_writer; GRANT INSERT ON public.customers,public.invoices TO xeo_test_writer").returncode==0)
        env=dict(clean,XEO_PG_TEST_DB=db,XEO_PG_TEST_CA=str(ca),XEO_PG_TEST_WRITER_PASSWORD_FILE=str(password))
        target=stage/"cargo"
        docs=run(["cargo","test","-p","xeo-postgres","--offline","--locked","--features","libpq","--target-dir",target,"--doc"],env=clean)
        record("owned-actual-compile-fail-ownership-tests",docs.returncode==0 and b"11 passed; 0 failed" in docs.stdout)
        test_base=["cargo","test","-p","xeo-postgres","--offline","--locked","--features","libpq","--target-dir",target,"--test","owned_live","--"]
        def test(name):
            result=run(test_base+[name,"--ignored","--exact","--test-threads=1","--nocapture"],env=env)
            record("runtime-"+name,result.returncode==0 and b"1 passed; 0 failed" in result.stdout)
        def intact(label):
            z=pg(db,"SELECT (SELECT count(*) FROM public.customers),(SELECT count(*) FROM public.invoices),(SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_writer')")
            record(label,z.returncode==0 and z.stdout.strip()==b"1|1|0")
        test("owned_transaction_success_and_sticky_failures")
        intact("owned-healthy-two-committed-all-caught-failures-no-partial-rows")
        data=pg(db,"SELECT (SELECT id::text FROM public.customers),(SELECT id::text FROM public.invoices)")
        record("only-exact-approved-successful-pair-retained",data.returncode==0 and data.stdout.strip()==b"01010101-0101-0101-0101-010101010101|02020202-0202-0202-0202-020202020202")
        # Observe externally while caught-failed handle still exists and before
        # the caller attempts its impossible consuming commit.
        marker_file=stage/"observe.log"
        with marker_file.open("wb") as out:
            proc=subprocess.Popen([str(x) for x in test_base+["owned_failed_handle_releases_connection_before_commit","--ignored","--exact","--test-threads=1","--nocapture"]],cwd=root,env=env,stdout=out,stderr=subprocess.STDOUT)
            try:
                deadline=time.monotonic()+30
                marker=b"OWNED_STICKY_FAILURE_OBSERVED"
                while time.monotonic()<deadline and proc.poll() is None:
                    if marker in marker_file.read_bytes():break
                    time.sleep(.03)
                record("caught-operation-error-observed-held-failed-handle",marker in marker_file.read_bytes() and proc.poll() is None)
                intact("confirmed-rollback-and-connection-gone-before-caller-commit-attempt")
                record("failed-handle-still-live-at-independent-check",proc.poll() is None)
                proc.wait(timeout=15)
                record("runtime-sticky-failed-handle-commit-refused",proc.returncode==0 and b"1 passed; 0 failed" in marker_file.read_bytes())
            finally:
                if proc.poll() is None:proc.kill();proc.wait()
        intact("sticky-refusal-did-not-reconnect-or-mutate")
        record("owned-revoke-second-table",pg(db,"REVOKE INSERT ON public.invoices FROM xeo_test_writer").returncode==0)
        try:
            test("owned_second_permission_denied")
            intact("owned-caught-permission-failure-no-partial-data")
        finally:
            record("owned-restore-second-table",pg(db,"GRANT INSERT ON public.invoices TO xeo_test_writer").returncode==0)
        record("owned-isolated-writer-elevation",pg("postgres","ALTER ROLE xeo_test_writer CREATEDB").returncode==0)
        try:
            test("owned_begin_role_rejected")
            intact("owned-BEGIN-role-rejection-no-work")
        finally:
            record("owned-isolated-writer-restored",pg("postgres","ALTER ROLE xeo_test_writer NOCREATEDB").returncode==0)
        record("owned-test-disconnect-trigger-installed",pg(db,"CREATE FUNCTION public.test_disconnect() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_catalog.pg_terminate_backend(pg_catalog.pg_backend_pid()); RETURN NEW; END; $$; CREATE TRIGGER test_disconnect BEFORE INSERT ON public.invoices FOR EACH ROW EXECUTE FUNCTION public.test_disconnect()").returncode==0)
        try:
            test("owned_second_disconnect_sticky_unconfirmed")
            intact("owned-unconfirmed-sticky-server-abort-no-partial")
        finally:
            record("owned-test-disconnect-trigger-removed",pg(db,"DROP TRIGGER test_disconnect ON public.invoices; DROP FUNCTION public.test_disconnect()").returncode==0)
        fk=pg(db,"SELECT conname FROM pg_constraint WHERE conrelid='public.invoices'::regclass AND contype='f'")
        name=fk.stdout.decode().strip()
        record("owned-existing-FK-name",fk.returncode==0 and re.fullmatch(r"[a-z_0-9]+",name) is not None)
        record("owned-defer-test-FK",pg(db,f'ALTER TABLE public.invoices ALTER CONSTRAINT "{name}" DEFERRABLE INITIALLY DEFERRED').returncode==0)
        try:
            test("owned_commit_deferred_failure_unknown")
            intact("owned-deferred-commit-failure-no-partial")
        finally:
            record("owned-restore-immediate-FK",pg(db,f'ALTER TABLE public.invoices ALTER CONSTRAINT "{name}" NOT DEFERRABLE INITIALLY IMMEDIATE').returncode==0)
        record("owned-test-commit-pause-installed",pg(db,"CREATE FUNCTION public.test_commit_pause() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_catalog.pg_sleep(3); RETURN NULL; END; $$; CREATE CONSTRAINT TRIGGER test_commit_pause AFTER INSERT ON public.invoices DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.test_commit_pause()").returncode==0)
        child=None
        try:
            child=subprocess.Popen([str(x) for x in test_base+["owned_commit_disconnect_unknown","--ignored","--exact","--test-threads=1","--nocapture"]],cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            deadline=time.monotonic()+30
            pid=""
            while time.monotonic()<deadline and child.poll() is None:
                observed=pg(db,"SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_writer' AND application_name='xeo-experimental-owned-write' AND query='COMMIT' AND wait_event='PgSleep'")
                pid=observed.stdout.decode().strip()
                if observed.returncode==0 and re.fullmatch(r"[0-9]+",pid):break
                time.sleep(.05)
            record("owned-actual-COMMIT-observed",re.fullmatch(r"[0-9]+",pid) is not None)
            termination=pg(db,f"SELECT pg_terminate_backend({int(pid)}) FROM pg_stat_activity WHERE pid={int(pid)} AND datname=current_database() AND usename='xeo_test_writer' AND application_name='xeo-experimental-owned-write' AND query='COMMIT' AND wait_event='PgSleep'")
            record("owned-exact-COMMIT-backend-terminated",termination.returncode==0 and termination.stdout.strip()==b"t")
            out,err=child.communicate(timeout=15)
            record("owned-actual-COMMIT-disconnect-unknown",child.returncode==0 and b"1 passed; 0 failed" in out)
            intact("owned-controlled-precommit-termination-no-partial-data")
        finally:
            if child is not None and child.poll() is None:child.kill();child.communicate()
            record("owned-test-commit-pause-removed",pg(db,"DROP TRIGGER test_commit_pause ON public.invoices; DROP FUNCTION public.test_commit_pause()").returncode==0)
finally:
    record("owned-disposable-db-dropped",pg("postgres","DROP DATABASE "+db).returncode==0)
summary=dict(total=len(results),passed=sum(x["passed"] for x in results),results=results)
a.report.parent.mkdir(parents=True,exist_ok=True)
a.report.write_text(json.dumps(summary,indent=2))
print(summary["passed"],"/",summary["total"])
