#!/usr/bin/env python3
"""Actual native derived value in one approved serializable lookup/insert."""
import argparse, hashlib, json, os, pathlib, re, secrets, signal, subprocess, tempfile, time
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
wrong_ca=pathlib.Path(os.environ["XEO_TEST_PG_TLS_WRONG_CA"]).resolve(strict=True)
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
record("native-mixed-isolated-TLS17",probe.returncode==0 and re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\|TLSv1\.[23]\n",probe.stdout) is not None)
role=pg("postgres","SELECT NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolinherit OR rolreplication OR rolbypassrls) FROM pg_roles WHERE rolname='xeo_test_writer'")
record("native-mixed-restricted-writer",role.returncode==0 and role.stdout.strip()==b"t")
db="xeo_native_mixed_"+secrets.token_hex(6)
assert re.fullmatch(r"xeo_native_mixed_[0-9a-f]{12}",db)
record("native-mixed-disposable-db-created",pg("postgres","CREATE DATABASE "+db).returncode==0)
try:
    record("native_mixed-ordinary-application-public-TEMP-revoked",pg(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC").returncode==0)
    with tempfile.TemporaryDirectory(prefix="xeo-native-mixed-") as tmp:
        stage=pathlib.Path(tmp)
        schema=stage/"rates.xeo"
        schema.write_bytes((root/"examples/postgresql_mixed_transaction/rates.xeo").read_bytes())
        record("native-mixed-compile-offline-schema",run([cli,"db","generate",schema],env=clean).returncode==0)
        record("native-mixed-apply-exact-DDL",pg(db,file=stage/"build/rates.schema.sql").returncode==0)
        record("native-mixed-seed-and-grants",pg(db,f"INSERT INTO public.rates(id,cents) VALUES ('{uid(7)}',42); REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT USAGE ON SCHEMA public TO xeo_test_writer; GRANT SELECT ON public.rates TO xeo_test_writer; GRANT INSERT ON public.invoices TO xeo_test_writer").returncode==0)
        target=stage/"cargo"
        record("native-mixed-optional-broker-build",run(["cargo","build","--offline","--locked","-p","xeo-cli","--features","libpq","--target-dir",target],env=clean).returncode==0)
        exe=target/"debug/xeo"
        app=stage/"app";app.mkdir()
        src=app/"calc.xeo";manifest=app/"xeo.toml"
        base=(root/"examples/postgresql_native_mixed/derived_invoice.xeo").read_text()
        defs=(root/"examples/postgresql_mixed_transaction/rates.xeo").read_text()
        def source(n,rate=7,body="return Cents(unwrap(rate)+unwrap(rate))"):
            return defs+f"""
fn calculate(rate:Cents)->Cents{{{body}}}
fn main(){{transaction db{{let rate=db.lookupRequired(obtain_rate,RateId("{uid(rate)}"));let total=calculate(rate);db.insert(add_invoice,InvoiceId("{uid(n)}"),RateId("{uid(rate)}"),total);}}}}
"""
        def policy(cert=ca,lookup="obtain_rate",insert="add_invoice"):
            return f"""[security]
default="deny"
[database.mixed]
port=55433
database="{db}"
role="xeo_test_writer"
ca_sha256="{hashlib.sha256(cert.read_bytes()).hexdigest()}"
lookup="{lookup}"
insert="{insert}"
"""
        def prepare(text,pol=None,cert=ca,bin=exe):
            src.write_text(text);manifest.write_text(policy() if pol is None else pol)
            return [bin,"db","run",src,"--ca",cert,"--secret-file",password]
        def expect(label,text,status,pol=None,cert=ca,bin=exe):
            r=run(prepare(text,pol,cert,bin),env=clean,timeout=60)
            if r.returncode!=status:print(f"status {r.returncode} expected {status}: {r.stderr.decode(errors='replace')[:1000]}")
            record(label,r.returncode==status)
            return r
        def reject(label,text,pol=None,cert=ca,bin=exe):
            r=run(prepare(text,pol,cert,bin),env=clean,timeout=60)
            record(label,r.returncode!=0)
        def intact(label,n):
            z=pg(db,"SELECT (SELECT count(*) FROM public.invoices),(SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_writer')")
            record(label,z.returncode==0 and z.stdout.strip()==f"{n}|0".encode())
        def set_rate(v):
            return pg(db,f"UPDATE public.rates SET cents={v} WHERE id='{uid(7)}'").returncode==0
        r=expect("native-mixed-exact-tracked-source",base,0)
        record("native-mixed-actual-commit-receipt",b"Native mixed DB transaction confirmed committed" in r.stdout)
        data=pg(db,"SELECT id::text,rate::text,cents::text FROM public.invoices")
        record("native-mixed-real-42-to-84",data.returncode==0 and data.stdout.strip()==f"{uid(11)}|{uid(7)}|84".encode())
        record("native-mixed-changed-database-input",set_rate(43))
        expect("native-mixed-recomputes-dynamic-value",source(12),0)
        data=pg(db,f"SELECT cents FROM public.invoices WHERE id='{uid(12)}'")
        record("native-mixed-real-43-to-86",data.returncode==0 and data.stdout.strip()==b"86")
        record("native-mixed-set-largest-nonoverflowing-input",set_rate(9223372036854775807))
        expect("native-mixed-UInt64-high-bit-dynamic-result",source(20),0)
        data=pg(db,f"SELECT cents::text FROM public.invoices WHERE id='{uid(20)}'")
        record("native-mixed-real-UInt64-high-bit-exact",data.returncode==0 and data.stdout.strip()==b"18446744073709551614")
        record("native-mixed-set-overflow-input",set_rate(9223372036854775808))
        r=expect("native-mixed-arithmetic-overflow-native-trap",source(13),70)
        record("native-overflow-explicit-rollback-confirmed",b"rollback confirmed before any COMMIT" in r.stderr)
        intact("native-overflow-no-mutation",3)
        record("native-mixed-restore-rate",set_rate(42))
        expect("native-mixed-required-lookup-missing",source(14,rate=8),92)
        expect("native-mixed-duplicate-invoice",source(11),86)
        intact("native-mixed-failed-lookup-and-duplicate-no-mutation",3)
        expect("native-mixed-TLS-verification-failure",source(15),83,pol=policy(wrong_ca),cert=wrong_ca)
        reject("native-mixed-CA-hash-mismatch",source(15),cert=wrong_ca)
        reject("native-mixed-wrong-approved-lookup",source(15),pol=policy(lookup="other"))
        reject("native-mixed-wrong-approved-insert",source(15),pol=policy(insert="other"))
        reject("native-mixed-writer-manifest-not-approval",source(15),pol=policy().replace("[database.mixed]","[database.writer]"))
        reject("native-mixed-extra-network-authority",source(15),pol=policy()+"[network.inbound]\ntcp=[8080]\n")
        reject("native-mixed-no-libpq-default",source(15),bin=cli)
        reject("native-mixed-wrong-lookup-nominal",source(15).replace("obtain_rate,RateId(","obtain_rate,InvoiceId(",1))
        reject("native-mixed-dynamic-wrong-return-nominal",source(15).replace("->Cents{","->UInt64{",1))
        reject("native-mixed-raw-SQL-string",source(15).replace("obtain_rate,",' "SELECT cents FROM rates",',1))
        reject("native-mixed-effectful-native-computation",source(15,body='io.println(unwrap(rate)) return rate'))
        reject("native-mixed-recursive-computation",source(15,body='return calculate(rate)'))
        reject("native-mixed-bypass-derived-value",source(15).replace(",total);",",Cents(1));"))
        intact("native-mixed-type-capability-denials-no-mutation",3)
        record("native-mixed-revoke-SELECT",pg(db,"REVOKE SELECT ON public.rates FROM xeo_test_writer").returncode==0)
        try:
            expect("native-mixed-actual-SELECT-denied",source(15),85)
            intact("native-mixed-denied-lookup-no-mutation",3)
        finally:
            record("native-mixed-restore-SELECT",pg(db,"GRANT SELECT ON public.rates TO xeo_test_writer").returncode==0)
        record("native-mixed-revoke-INSERT",pg(db,"REVOKE INSERT ON public.invoices FROM xeo_test_writer").returncode==0)
        try:
            expect("native-mixed-actual-INSERT-denied",source(15),86)
            intact("native-mixed-denied-insert-no-mutation",3)
        finally:
            record("native-mixed-restore-INSERT",pg(db,"GRANT INSERT ON public.invoices TO xeo_test_writer").returncode==0)
        record("native-mixed-projection-OID-drift",pg(db,"ALTER TABLE public.rates ALTER COLUMN cents TYPE bigint USING cents::bigint").returncode==0)
        try:
            expect("native-mixed-actual-drift-rejected",source(15),85)
            intact("native-mixed-drift-no-mutation",3)
        finally:
            record("native-mixed-restore-numeric",pg(db,"ALTER TABLE public.rates ALTER COLUMN cents TYPE numeric USING cents::numeric").returncode==0)
        def child_pid(proc):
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
        # Actual serializable rw cycle, with a finite native computation
        # providing a test-only scheduling window. Pause only our exact child
        # after observing the actual lookup's open transaction.
        loop_body="var i:UInt64=0 while i<UInt64(350000000) { i+=1 } return Cents(unwrap(rate)+unwrap(rate))"
        proc=subprocess.Popen([str(x) for x in prepare(source(19,body=loop_body))],cwd=root,env=clean,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        stopped=None
        try:
            deadline=time.monotonic()+20;observed=False
            while time.monotonic()<deadline and proc.poll() is None:
                r=pg(db,"SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_writer' AND application_name='xeo-experimental-read-insert' AND state='idle in transaction' AND query LIKE 'SELECT %rates%'")
                if r.returncode==0 and r.stdout.strip()==b"1":
                    observed=True;stopped=child_pid(proc);os.kill(stopped,signal.SIGSTOP);break
                time.sleep(.015)
            record("native-mixed-actual-lookup-open-transaction-observed",observed)
            concurrent=pg(db,f"BEGIN ISOLATION LEVEL SERIALIZABLE; SELECT count(*) FROM public.invoices WHERE id='{uid(19)}'; UPDATE public.rates SET cents=43 WHERE id='{uid(7)}'; COMMIT")
            record("native-mixed-concurrent-serializable-writer-committed",concurrent.returncode==0 and b"COMMIT" in concurrent.stdout)
            os.kill(stopped,signal.SIGCONT);stopped=None
            out,err=proc.communicate(timeout=15)
            record("native-mixed-actual-SSI-statement-40001",proc.returncode==91 and b"SerializationFailure" in err and b"serialization failure; rollback confirmed" in err)
            intact("native-mixed-SSI-no-phantom-invoice",3)
            record("native-mixed-other-transaction-value-retained",pg(db,"SELECT cents FROM public.rates").stdout.strip()==b"43")
            record("native-mixed-reset-synthetic-rate",set_rate(42))
        finally:
            if stopped is not None:
                try:os.kill(stopped,signal.SIGCONT)
                except ProcessLookupError:pass
            if proc.poll() is None:proc.kill();proc.communicate()
        def pause_case(text,kill_backend=False,before_commit=False):
            proc=subprocess.Popen([str(x) for x in prepare(text)],cwd=root,env=clean,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                query="query LIKE 'INSERT INTO %'" if before_commit else "query='COMMIT'"
                deadline=time.monotonic()+20;pid=""
                while time.monotonic()<deadline and proc.poll() is None:
                    r=pg(db,"SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_writer' AND application_name='xeo-experimental-read-insert' AND "+query+" AND wait_event='PgSleep'")
                    pid=r.stdout.decode().strip()
                    if r.returncode==0 and re.fullmatch(r"[0-9]+",pid):break
                    time.sleep(.03)
                record("native-mixed-observed-exact-"+("insert" if before_commit else "commit")+"-"+str(kill_backend),re.fullmatch(r"[0-9]+",pid) is not None)
                if kill_backend:
                    x=pg(db,f"SELECT pg_terminate_backend({pid}) FROM pg_stat_activity WHERE pid={pid} AND datname=current_database() AND usename='xeo_test_writer' AND query='COMMIT' AND wait_event='PgSleep'")
                    record("native-mixed-exact-disposable-backend-killed",x.returncode==0 and x.stdout.strip()==b"t")
                else:
                    os.kill(child_pid(proc),signal.SIGKILL)
                out,err=proc.communicate(timeout=20)
                return proc.returncode,out,err
            finally:
                if proc.poll() is None:proc.kill();proc.communicate()
        record("native-mixed-test-slow-insert-installed",pg(db,"CREATE FUNCTION public.test_slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_catalog.pg_sleep(3); RETURN NEW; END; $$; CREATE TRIGGER test_slow BEFORE INSERT ON public.invoices FOR EACH ROW EXECUTE FUNCTION public.test_slow()").returncode==0)
        try:
            code,out,err=pause_case(source(16),before_commit=True)
            record("native-mixed-child-loss-before-COMMIT-rollback",code==89 and b"rollback confirmed before any COMMIT" in err)
            intact("native-mixed-precommit-child-loss-no-mutation",3)
        finally:
            record("native-mixed-test-slow-insert-removed",pg(db,"DROP TRIGGER test_slow ON public.invoices; DROP FUNCTION public.test_slow()").returncode==0)
        record("native-mixed-test-commit-pause-installed",pg(db,"CREATE FUNCTION public.test_commit_pause() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_catalog.pg_sleep(3); RETURN NULL; END; $$; CREATE CONSTRAINT TRIGGER test_commit_pause AFTER INSERT ON public.invoices DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.test_commit_pause()").returncode==0)
        try:
            code,out,err=pause_case(source(17),kill_backend=True)
            record("native-mixed-actual-COMMIT-unknown",code==88 and b"commit outcome unknown" in err)
            intact("native-mixed-controlled-unconfirmed-commit-no-rows",3)
            code,out,err=pause_case(source(18))
            record("native-mixed-postcommit-native-receipt-loss",code==89 and b"confirmed committed" in err)
            intact("native-mixed-postcommit-actual-row-retained",4)
        finally:
            record("native-mixed-test-commit-pause-removed",pg(db,"DROP TRIGGER test_commit_pause ON public.invoices; DROP FUNCTION public.test_commit_pause()").returncode==0)
        record("native-mixed-no-persistent-stage-secret",sorted(p.name for p in app.iterdir())==["calc.xeo","xeo.toml"])
finally:
    record("native-mixed-disposable-db-dropped",pg("postgres","DROP DATABASE "+db).returncode==0)
summary=dict(total=len(results),passed=sum(x["passed"] for x in results),results=results)
a.report.parent.mkdir(parents=True,exist_ok=True)
a.report.write_text(json.dumps(summary,indent=2))
print(summary["passed"],"/",summary["total"])
