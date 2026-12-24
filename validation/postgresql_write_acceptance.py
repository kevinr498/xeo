#!/usr/bin/env python3
"""Real disposable PostgreSQL TLS atomic-write pair and fault acceptance."""
import argparse
import json
import os
import pathlib
import re
import secrets
import subprocess
import tempfile
import time

p=argparse.ArgumentParser()
p.add_argument("--compiler",type=pathlib.Path,required=True)
p.add_argument("--report",type=pathlib.Path,required=True)
a=p.parse_args()
root=pathlib.Path(__file__).resolve().parents[1]
cli=a.compiler.resolve()
results=[]
def record(label,ok):
    results.append(dict(test=label,passed=bool(ok)))
    print("PASS" if ok else "FAIL",label,flush=True)
    if not ok:raise RuntimeError(label)

def run(args,env=None,timeout=90):
    return subprocess.run([str(x) for x in args],cwd=root,env=env,capture_output=True,timeout=timeout)
if os.environ.get("XEO_TEST_PG_TLS_DISPOSABLE")!="1":
    raise SystemExit("explicit isolated local TLS fixture required")
psql=pathlib.Path(os.environ["XEO_TEST_PSQL"]).resolve(strict=True)
ca=pathlib.Path(os.environ["XEO_TEST_PG_TLS_CA"]).resolve(strict=True)
wrong_ca=pathlib.Path(os.environ["XEO_TEST_PG_TLS_WRONG_CA"]).resolve(strict=True)
secret=pathlib.Path(os.environ["XEO_TEST_PG_TLS_WRITER_PASSWORD_FILE"]).resolve(strict=True)
writer_pass=pathlib.Path(os.environ["XEO_TEST_PG_TLS_WRITER_PGPASS"]).resolve(strict=True)
reader_pass=pathlib.Path(os.environ["XEO_TEST_PG_TLS_ADMIN_PGPASS"]).resolve(strict=True)
clean={k:v for k,v in os.environ.items() if not k.startswith("PG")}
admin=dict(clean,PGPASSFILE=str(reader_pass),PGSSLMODE="verify-full",PGSSLROOTCERT=str(ca),
           PGCHANNELBINDING="require",PGREQUIREAUTH="scram-sha-256")
writer=dict(admin,PGPASSFILE=str(writer_pass))
def pg(db,sql=None,file=None,role="xeo_test_admin",env=admin):
    args=[psql,"-X","-w","-h","localhost","-p","55433","-U",role,"-d",db,"-v","ON_ERROR_STOP=1","-At"]
    args+=["-f",file] if file is not None else ["-c",sql]
    return run(args,env=env,timeout=20)
probe=pg("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl,version FROM pg_stat_ssl WHERE pid=pg_backend_pid()")
record("writer-test-actual-isolated-TLS17",probe.returncode==0 and re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\|TLSv1\.[23]\n",probe.stdout) is not None)
role=pg("postgres","SELECT NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolinherit OR rolreplication OR rolbypassrls) FROM pg_roles WHERE rolname='xeo_test_writer'")
record("writer-role-restricted",role.returncode==0 and role.stdout.strip()==b"t")
db="xeo_write_test_"+secrets.token_hex(6)
assert re.fullmatch(r"xeo_write_test_[0-9a-f]{12}",db)
record("writer-disposable-db-created",pg("postgres","CREATE DATABASE "+db).returncode==0)
try:
    record("write-ordinary-application-public-TEMP-revoked",pg(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC").returncode==0)
    with tempfile.TemporaryDirectory(prefix="xeo-write-") as tmp:
        stage=pathlib.Path(tmp)
        source=stage/"billing.xeo"
        source.write_bytes((root/"examples/postgresql_atomic_writes/billing.xeo").read_bytes())
        compiled=run([cli,"db","generate",source],env=clean)
        record("atomic-writes-compile-offline",compiled.returncode==0)
        snapshot_path=stage/"build/billing.schema.json"
        ddl=stage/"build/billing.schema.sql"
        snapshot=json.loads(snapshot_path.read_text())
        record("v3-closed-insert-plans",snapshot.get("format")=="xeo-postgresql-schema-v3" and len(snapshot.get("inserts",[]))==2 and all("$1" in x["sql"] and x["requires_transaction"] and x["required_capability"]=="Insert" for x in snapshot["inserts"]))
        plans={x["name"]:x for x in snapshot["inserts"]}
        record("exact-insert-SQL-and-bound-OIDs",plans["add_customer"]["sql"]=='INSERT INTO "public"."customers" ("id", "email") VALUES ($1, $2)' and [x["postgres_oid"] for x in plans["add_invoice"]["parameters"]]==[2950,2950,1700,21] and all(x["read_write_transaction_required"] and not x["execution_supported"] and x["expected_affected_rows"]==1 for x in plans.values()))
        prior=source.read_text()
        artifacts={p:p.read_bytes() for p in [snapshot_path,ddl,stage/"build/billing.database.json"]}
        negatives=[
            ("literal-value",":id, :email",':id, "injection"'),
            ("wrong-nominal","customer: CustomerId","customer: InvoiceId"),
            ("wrong-width","installments: UInt8","installments: UInt16"),
            ("missing-required","(id, email) VALUES (:id, :email)","(id) VALUES (:id)"),
            ("repeat-target","(id, email) VALUES","(id, id) VALUES"),
            ("optional-field","(id, email) VALUES","(id, note) VALUES"),
            ("raw-returning","VALUES (:id, :email)","VALUES (:id, :email) RETURNING id"),
            ("arbitrary-dynamic-identifier","INSERT INTO Customer","INSERT INTO :id"),
        ]
        for name,old,new in negatives:
            assert old in prior
            source.write_text(prior.replace(old,new,1))
            rejected=run([cli,"db","generate",source],env=clean)
            record("compiler-rejects-"+name,rejected.returncode!=0 and all(p.read_bytes()==b for p,b in artifacts.items()))
        source.write_text(prior)
        record("generated-write-schema-applies",pg(db,file=ddl).returncode==0)
        seed="""ALTER TABLE public.invoices ADD CHECK (installments<=100);
        REVOKE CREATE ON SCHEMA public FROM PUBLIC;
        GRANT USAGE ON SCHEMA public TO xeo_test_writer,xeo_test_reader;
        GRANT INSERT ON public.customers,public.invoices TO xeo_test_writer;
        GRANT SELECT ON public.customers,public.invoices TO xeo_test_reader;"""
        record("precise-writer-and-reader-grants",pg(db,seed).returncode==0)
        probe=pg(db,"SELECT current_user",role="xeo_test_writer",env=writer)
        record("writer-actually-authenticates",probe.returncode==0 and probe.stdout.strip()==b"xeo_test_writer")
        probe=pg(db,"SELECT current_user,count(*) FROM public.customers",role="xeo_test_reader",env=admin)
        record("reader-actually-authenticates-and-can-read",probe.returncode==0 and probe.stdout.strip()==b"xeo_test_reader|0")
        for sql in ["SELECT id FROM public.customers","UPDATE public.customers SET email='x'","DELETE FROM public.customers","CREATE TABLE public.forbidden(id int)"]:
            v=pg(db,sql,role="xeo_test_writer",env=writer)
            record("writer-grant-denies-"+sql.split()[0].lower(),v.returncode!=0)
        v=pg(db,"INSERT INTO public.customers(id,email) VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','forbidden')",role="xeo_test_reader",env=admin)
        record("reader-grant-denies-insert",v.returncode!=0)
        env=dict(clean,XEO_PG_TEST_DB=db,XEO_PG_TEST_CA=str(ca),XEO_PG_TEST_WRONG_CA=str(wrong_ca),
                 XEO_PG_TEST_WRITER_PASSWORD_FILE=str(secret))
        target=stage/"cargo"
        test_base=["cargo","test","-p","xeo-postgres","--offline","--locked","--features","libpq","--target-dir",target,"--test","write_live","--"]
        def test(name):
            r=run(test_base+[name,"--ignored","--exact","--test-threads=1"],env=env)
            record("runtime-"+name,r.returncode==0 and b"1 passed; 0 failed" in r.stdout)
        def intact(label):
            actual=pg(db,"SELECT (SELECT count(*) FROM public.customers),(SELECT count(*) FROM public.invoices),(SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_writer')")
            record(label,actual.returncode==0 and actual.stdout.strip()==b"1|1|0")
        test("atomic_write_pair_success_and_rollback")
        intact("all-failed-pairs-rolled-back")
        values=pg(db,"SELECT id::text,email,COALESCE(note,'NULL') FROM public.customers")
        record("injection-shaped-string-stored-exact-and-note-null",values.returncode==0 and values.stdout.strip()==b"01010101-0101-0101-0101-010101010101|x'; DROP TABLE customers; --|NULL")
        values=pg(db,"SELECT id::text,customer_id::text,amount_cents::text,installments FROM public.invoices")
        record("exact-committed-uuid-and-uint64-values",values.returncode==0 and values.stdout.strip()==b"02020202-0202-0202-0202-020202020202|01010101-0101-0101-0101-010101010101|18446744073709551615|42")
        record("revoke-second-table",pg(db,"REVOKE INSERT ON public.invoices FROM xeo_test_writer").returncode==0)
        try:
            test("second_insert_permission_denied")
            intact("second-permission-failure-rolled-back-first")
        finally:
            record("restore-second-table-grant",pg(db,"GRANT INSERT ON public.invoices TO xeo_test_writer").returncode==0)
        fk=pg(db,"SELECT conname FROM pg_constraint WHERE conrelid='public.invoices'::regclass AND contype='f'")
        name=fk.stdout.decode().strip()
        record("generated-fk-found",fk.returncode==0 and re.fullmatch(r"[a-z_0-9]+",name) is not None)
        record("defer-test-fk",pg(db,f'ALTER TABLE public.invoices ALTER CONSTRAINT "{name}" DEFERRABLE INITIALLY DEFERRED').returncode==0)
        try:
            test("commit_failure_is_unknown")
            intact("deferred-commit-failure-no-partial-data")
        finally:
            record("restore-immediate-fk",pg(db,f'ALTER TABLE public.invoices ALTER CONSTRAINT "{name}" NOT DEFERRABLE INITIALLY IMMEDIATE').returncode==0)
        # Suppressed INSERT is an actual INSERT 0 0, never a successful pair.
        record("test-zero-row-trigger-installed",pg(db,"CREATE FUNCTION public.test_suppress() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END; $$; CREATE TRIGGER test_suppress BEFORE INSERT ON public.invoices FOR EACH ROW EXECUTE FUNCTION public.test_suppress()").returncode==0)
        try:
            test("second_insert_zero_rows_rolls_back")
            intact("zero-row-second-insert-rolled-back-first")
        finally:
            record("test-zero-row-trigger-removed",pg(db,"DROP TRIGGER test_suppress ON public.invoices; DROP FUNCTION public.test_suppress()").returncode==0)
        # Exercise transport loss while the transaction is actively executing.
        record("test-disconnect-trigger-installed",pg(db,"CREATE FUNCTION public.test_disconnect() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_catalog.pg_terminate_backend(pg_catalog.pg_backend_pid()); RETURN NEW; END; $$; CREATE TRIGGER test_disconnect BEFORE INSERT ON public.invoices FOR EACH ROW EXECUTE FUNCTION public.test_disconnect()").returncode==0)
        try:
            test("second_insert_disconnect_is_unconfirmed_rollback")
            intact("disconnect-server-aborts-and-no-writer-connection")
        finally:
            record("test-disconnect-trigger-removed",pg(db,"DROP TRIGGER test_disconnect ON public.invoices; DROP FUNCTION public.test_disconnect()").returncode==0)
        # Actual loss during COMMIT, controlled pre-commit termination, not a
        # claim that a successfully committed transaction lost its ACK.
        record("test-deferred-commit-pause-installed",pg(db,"CREATE FUNCTION public.test_commit_pause() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_catalog.pg_sleep(3); RETURN NULL; END; $$; CREATE CONSTRAINT TRIGGER test_commit_pause AFTER INSERT ON public.invoices DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.test_commit_pause()").returncode==0)
        child=None
        try:
            child=subprocess.Popen([str(x) for x in test_base+["commit_disconnect_is_unknown","--ignored","--exact","--test-threads=1"]],cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            deadline=time.monotonic()+30
            pid=""
            while time.monotonic()<deadline and child.poll() is None:
                observed=pg(db,"SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_writer' AND application_name='xeo-experimental-write-pair' AND query='COMMIT' AND wait_event='PgSleep'")
                pid=observed.stdout.decode().strip()
                if observed.returncode==0 and re.fullmatch(r"[0-9]+",pid):break
                time.sleep(.05)
            record("actual-writer-observed-in-COMMIT",re.fullmatch(r"[0-9]+",pid) is not None)
            terminated=pg(db,f"SELECT pg_terminate_backend({int(pid)}) FROM pg_stat_activity WHERE pid={int(pid)} AND datname=current_database() AND usename='xeo_test_writer' AND query='COMMIT' AND wait_event='PgSleep'")
            record("controlled-COMMIT-connection-terminated",terminated.returncode==0 and terminated.stdout.strip()==b"t")
            out,err=child.communicate(timeout=15)
            record("runtime-CommitUnknown-on-actual-COMMIT-disconnect",child.returncode==0 and b"1 passed; 0 failed" in out)
            intact("controlled-precommit-disconnect-no-partial-data")
        finally:
            if child is not None and child.poll() is None:
                child.kill()
                child.communicate()
            record("test-deferred-commit-pause-removed",pg(db,"DROP TRIGGER test_commit_pause ON public.invoices; DROP FUNCTION public.test_commit_pause()").returncode==0)
finally:
    record("writer-disposable-db-dropped",pg("postgres","DROP DATABASE "+db).returncode==0)
summary=dict(total=len(results),passed=sum(x["passed"] for x in results),results=results)
a.report.parent.mkdir(parents=True,exist_ok=True)
a.report.write_text(json.dumps(summary,indent=2))
print(summary["passed"],"/",summary["total"])
