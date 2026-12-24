#!/usr/bin/env python3
"""Native source write transaction, strict manifest, actual PostgreSQL TLS."""
import argparse
import hashlib
import json
import os
import pathlib
import re
import secrets
import signal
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
wrong_ca=pathlib.Path(os.environ["XEO_TEST_PG_TLS_WRONG_CA"]).resolve(strict=True)
secret=pathlib.Path(os.environ["XEO_TEST_PG_TLS_WRITER_PASSWORD_FILE"]).resolve(strict=True)
reader_secret=pathlib.Path(os.environ["XEO_TEST_PG_TLS_PASSWORD_FILE"]).resolve(strict=True)
passfile=pathlib.Path(os.environ["XEO_TEST_PG_TLS_ADMIN_PGPASS"]).resolve(strict=True)
clean={k:v for k,v in os.environ.items() if not k.startswith("PG")}
admin=dict(clean,PGPASSFILE=str(passfile),PGSSLMODE="verify-full",PGSSLROOTCERT=str(ca),
           PGCHANNELBINDING="require",PGREQUIREAUTH="scram-sha-256")
def pg(db,sql=None,file=None):
    args=[psql,"-X","-w","-h","localhost","-p","55433","-U","xeo_test_admin","-d",db,"-v","ON_ERROR_STOP=1","-At"]
    args+=["-f",file] if file is not None else ["-c",sql]
    return run(args,env=admin,timeout=20)
probe=pg("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl,version FROM pg_stat_ssl WHERE pid=pg_backend_pid()")
record("native-write-isolated-TLS17",probe.returncode==0 and re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\|TLSv1\.[23]\n",probe.stdout) is not None)
role=pg("postgres","SELECT NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolinherit OR rolreplication OR rolbypassrls) FROM pg_roles WHERE rolname='xeo_test_writer'")
record("writer-role-restricted",role.returncode==0 and role.stdout.strip()==b"t")
db="xeo_native_write_"+secrets.token_hex(6)
assert re.fullmatch(r"xeo_native_write_[0-9a-f]{12}",db)
record("disposable-native-write-db-created",pg("postgres","CREATE DATABASE "+db).returncode==0)
try:
    record("native_write-ordinary-application-public-TEMP-revoked",pg(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC").returncode==0)
    with tempfile.TemporaryDirectory(prefix="xeo-native-write-") as tmp:
        stage=pathlib.Path(tmp)
        schema=stage/"billing.xeo"
        schema.write_bytes((root/"examples/postgresql_atomic_writes/billing.xeo").read_bytes())
        record("compile-offline-schema",run([cli,"db","generate",schema],env=clean).returncode==0)
        record("apply-exact-generated-DDL",pg(db,file=stage/"build/billing.schema.sql").returncode==0)
        record("restrict-writer-grants",pg(db,"ALTER TABLE public.invoices ADD CHECK (installments<=100); REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT USAGE ON SCHEMA public TO xeo_test_writer,xeo_test_reader; GRANT INSERT ON public.customers,public.invoices TO xeo_test_writer; GRANT SELECT ON public.customers,public.invoices TO xeo_test_reader").returncode==0)
        target=stage/"cargo"
        record("optional-broker-build",run(["cargo","build","--offline","--locked","-p","xeo-cli","--features","libpq","--target-dir",target],env=clean).returncode==0)
        exe=target/"debug/xeo"
        default_link=run(["readelf","-d",cli],env=clean)
        record("standard-cli-no-libpq-link",default_link.returncode==0 and b"libpq" not in default_link.stdout)
        app=stage/"app";app.mkdir()
        src=app/"atomic.xeo";manifest=app/"xeo.toml"
        base=(root/"examples/postgresql_native_transaction/atomic.xeo").read_text()
        defs=(root/"examples/postgresql_atomic_writes/billing.xeo").read_text()
        def uid(n):
            h=f"{n:02x}"*16
            return "-".join((h[:8],h[8:12],h[12:16],h[16:20],h[20:]))
        def source(c,i,fk,email="valid",installments=42):
            # Fixed typed literals; this is test generation, not an executable SQL string.
            return defs+f'''\nfn main(){{transaction db {{
              db.insert(add_customer,CustomerId("{uid(c)}"),String({json.dumps(email)}));
              db.insert(add_invoice,InvoiceId("{uid(i)}"),CustomerId("{uid(fk)}"),UInt64(18446744073709551615),UInt8({installments}));
            }}}}\n'''
        def policy(cert=ca,role="xeo_test_writer",first="add_customer",second="add_invoice"):
            return f'''[security]
default="deny"
[database.writer]
port=55433
database="{db}"
role="{role}"
ca_sha256="{hashlib.sha256(cert.read_bytes()).hexdigest()}"
first="{first}"
second="{second}"
'''
        def prepare(text,pol=None,cert=ca,pw=secret,bin=exe):
            src.write_text(text);manifest.write_text(policy() if pol is None else pol)
            return [bin,"db","run",src,"--ca",cert,"--secret-file",pw]
        def execute(text,pol=None,cert=ca,pw=secret,bin=exe):
            return run(prepare(text,pol,cert,pw,bin),env=clean,timeout=60)
        def expect(label,text,status,pol=None,cert=ca,pw=secret,bin=exe):
            result=execute(text,pol,cert,pw,bin)
            if result.returncode!=status:
                print(f"Unexpected exit {result.returncode}; expected {status}; stderr: {result.stderr.decode(errors='replace')[:1200]}",flush=True)
            record(label,result.returncode==status)
            return result
        def reject(label,text,pol=None,cert=ca,pw=secret,bin=exe):
            result=execute(text,pol,cert,pw,bin)
            record(label,result.returncode!=0)
            return result
        def intact(label,n):
            z=pg(db,"SELECT (SELECT count(*) FROM public.customers),(SELECT count(*) FROM public.invoices),(SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_writer')")
            record(label,z.returncode==0 and z.stdout.strip()==f"{n}|{n}|0".encode())
        success=expect("actual-native-source-atomic-commit",base,0)
        record("native-confirmed-commit-receipt",re.fullmatch(rb"Native DB transaction confirmed committed \(plan SHA-256 [a-f0-9]{64}; affected rows \[1, 1\]\)\.\n",success.stdout) is not None)
        intact("atomic-source-both-rows-committed",1)
        values=pg(db,"SELECT id::text,email,COALESCE(note,'NULL') FROM public.customers")
        record("literal-SQL-shaped-data-not-executed",values.returncode==0 and values.stdout.strip()==b"01010101-0101-0101-0101-010101010101|x'; DROP TABLE customers; --|NULL")
        values=pg(db,"SELECT id::text,customer_id::text,amount_cents::text,installments FROM public.invoices")
        record("actual-committed-nominal-UUID-and-UInt64-max",values.returncode==0 and values.stdout.strip()==b"02020202-0202-0202-0202-020202020202|01010101-0101-0101-0101-010101010101|18446744073709551615|42")
        expect("native-first-duplicate-confirmed-rollback",source(1,3,1,"first-duplicate"),85)
        expect("native-second-FK-confirmed-rollback",source(4,5,99,"fk"),86)
        expect("native-second-unique-confirmed-rollback",source(6,2,6,"duplicate"),86)
        expect("native-second-check-confirmed-rollback",source(7,8,7,"check",200),86)
        intact("failed-native-pairs-leave-no-partial-rows",1)
        record("revoke-second-table",pg(db,"REVOKE INSERT ON public.invoices FROM xeo_test_writer").returncode==0)
        try:
            expect("native-second-permission-confirmed-rollback",source(9,10,9,"permission"),86)
            intact("permission-failure-rolled-back-first",1)
        finally:
            record("restore-second-table",pg(db,"GRANT INSERT ON public.invoices TO xeo_test_writer").returncode==0)
        reject("native-writer-wrong-CA-hash",source(11,12,11),cert=wrong_ca)
        expect("native-writer-verified-CA-failure-no-dispatch",source(11,12,11),83,pol=policy(wrong_ca),cert=wrong_ca)
        expect("reader-credentials-cannot-insert-through-writer-broker",source(11,12,11),85,pol=policy(role="xeo_test_reader"),pw=reader_secret)
        reject("native-writer-order-not-authorized",source(11,12,11),pol=policy(first="add_invoice",second="add_customer"))
        reject("native-writer-read-manifest-not-authority",source(11,12,11),pol=policy().replace("[database.writer]","[database.primary]"))
        reject("native-writer-mixed-network-authority",source(11,12,11),pol=policy()+"[network.inbound]\ntcp=[8080]\n")
        reject("native-writer-outside-transaction",source(11,12,11).replace("transaction db {","").replace("}}","}"))
        reject("native-writer-wrong-nominal",source(11,12,11).replace("CustomerId(","InvoiceId(",1))
        reject("native-writer-noncanonical-UUID",source(11,12,11).replace(uid(11),"ABABABAB-ABAB-ABAB-ABAB-ABABABABABAB",1))
        reject("native-writer-wrong-width",source(11,12,11).replace("UInt8(42)","UInt16(42)"))
        reject("native-writer-overflow",source(11,12,11).replace("UInt8(42)","UInt8(256)"))
        reject("native-writer-SQL-as-operation",source(11,12,11).replace("db.insert(add_customer",'db.insert("INSERT INTO customers"'))
        reject("native-writer-offline-mode-disabled",source(11,12,11),bin=cli)
        # Strict existing commands cannot execute an application transaction.
        src.write_text(source(11,12,11));manifest.write_text(policy())
        for command in (["check"],["build"],["run"],["verify"],["db","generate"]):
            v=run([exe,*command,src],env=clean,timeout=20)
            record("ordinary-mode-denies-native-write-"+"-".join(command),v.returncode!=0)
        intact("all-source-and-capability-denials-no-partial-rows",1)
        # Actual disconnect during COMMIT: same delegated runtime outcome must
        # survive native acknowledgement failure. Only the exact disposable
        # writer session and its own native child may be terminated.
        record("deferred-COMMIT-pause-installed",pg(db,"CREATE FUNCTION public.test_commit_pause() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_catalog.pg_sleep(3); RETURN NULL; END; $$; CREATE CONSTRAINT TRIGGER test_commit_pause AFTER INSERT ON public.invoices DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.test_commit_pause()").returncode==0)
        def during_commit(text,kill_db=False,kill_child=False,statement=False,case="v3",app_name="xeo-experimental-write-pair"):
            proc=subprocess.Popen([str(x) for x in prepare(text)],cwd=root,env=clean,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                deadline=time.monotonic()+15
                pid=""
                while time.monotonic()<deadline and proc.poll() is None:
                    phase="query LIKE 'INSERT INTO %'" if statement else "query='COMMIT'"
                    v=pg(db,"SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_writer' AND application_name='"+app_name+"' AND "+phase+" AND wait_event='PgSleep'")
                    pid=v.stdout.decode().strip()
                    if v.returncode==0 and re.fullmatch(r"[0-9]+",pid):break
                    time.sleep(.05)
                record(case+"-writer-in-"+("statement" if statement else "COMMIT")+"-"+str(kill_db)+"-"+str(kill_child),re.fullmatch(r"[0-9]+",pid) is not None)
                if kill_child:
                    # Some Linux kernels do not expose task/*/children. Use the
                    # process table and check exact parent plus executable path.
                    table=run(["ps","-eo","pid=,ppid="],env=clean,timeout=3)
                    children=[line.split()[0] for line in table.stdout.decode().splitlines()
                              if len(line.split())==2 and line.split()[1]==str(proc.pid)]
                    exact=[]
                    for child in children:
                        try:
                            path=pathlib.Path(os.readlink(f"/proc/{int(child)}/exe"))
                            if path.name=="child" and path.parent.name.startswith(".xeo-db-stage-") and path.parent.parent==app:
                                exact.append(int(child))
                        except (OSError,ValueError):pass
                    record(case+"-exact-own-native-child-identified-"+str(kill_db),len(exact)==1)
                    os.kill(exact[0],signal.SIGKILL)
                if kill_db:
                    t=pg(db,f"SELECT pg_terminate_backend({int(pid)}) FROM pg_stat_activity WHERE pid={int(pid)} AND datname=current_database() AND usename='xeo_test_writer' AND query='COMMIT' AND wait_event='PgSleep'")
                    record(case+"-controlled-write-commit-killed-"+str(kill_child),t.returncode==0 and t.stdout.strip()==b"t")
                out,err=proc.communicate(timeout=20)
                return proc.returncode,out,err
            finally:
                if proc.poll() is None:proc.kill();proc.communicate()
        try:
            status,out,err=during_commit(source(13,14,13,"unknown"),kill_db=True)
            record("native-actual-COMMIT-disconnect-unknown",status==88)
            intact("unknown-precommit-disconnect-no-partial-rows",1)
            status,out,err=during_commit(source(15,16,15,"committed-receipt-lost"),kill_child=True)
            record("confirmed-commit-native-receipt-loss-not-rollback",status==89 and b"confirmed committed" in err and b"do not retry" in err)
            intact("commit-actually-retained-despite-native-receipt-loss",2)
            status,out,err=during_commit(source(17,18,17,"unknown-receipt-lost"),kill_db=True,kill_child=True)
            record("unknown-commit-native-receipt-loss-not-rollback",status==89 and b"unknown" in err.lower() and b"do not retry" in err)
            intact("controlled-unknown-receipt-loss-no-partial-rows",2)
        finally:
            record("deferred-COMMIT-pause-removed",pg(db,"DROP TRIGGER test_commit_pause ON public.invoices; DROP FUNCTION public.test_commit_pause()").returncode==0)
        record("test-disconnect-trigger-installed",pg(db,"CREATE FUNCTION public.test_disconnect() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_catalog.pg_terminate_backend(pg_catalog.pg_backend_pid()); RETURN NEW; END; $$; CREATE TRIGGER test_disconnect BEFORE INSERT ON public.invoices FOR EACH ROW EXECUTE FUNCTION public.test_disconnect()").returncode==0)
        try:
            expect("native-unconfirmed-rollback-distinct",source(19,20,19,"disconnect"),87)
            intact("server-aborted-disconnected-write",2)
        finally:
            record("test-disconnect-trigger-removed",pg(db,"DROP TRIGGER test_disconnect ON public.invoices; DROP FUNCTION public.test_disconnect()").returncode==0)
        # 0.29: the typed handler is invoked only after the host confirms
        # rollback. Both stage and exact allowlisted reason originate in PG.
        reasons=("Unique","ForeignKey","Check","NotNull","PermissionDenied","Other","AffectedRows")
        def catch_source(c,i,fk,want_stage,want_reason,email="catch",installments=42,handler_body=None):
            if handler_body is None:
                stages=[]
                for stage_name in ("First","Second"):
                    arms=" ".join(f"{r} => {{ return {'true' if stage_name==want_stage and r==want_reason else 'false'} }}" for r in reasons)
                    stages.append(f"{stage_name}(reason) => {{ match reason {{ {arms} }} }}")
                handler_body="match failure { "+" ".join(stages)+" }"
            plain=source(c,i,fk,email,installments)
            invocation=plain[len(defs):].strip().replace("fn main(){transaction db {","fn main(){try {transaction db {",1)
            assert invocation.endswith("}}")
            invocation=invocation[:-1]+"} catch DbRollback => onRollback }"
            return defs+"\nfn onRollback(failure:DbRollback)->Bool {"+handler_body+"}\n"+invocation+"\n"
        exact_catch=(root/"examples/postgresql_native_rollback/catch.xeo").read_text()
        r=expect("catch-exact-tracked-example-with-real-unique",exact_catch,90)
        record("catch-exact-reason-diagnostic",b"rollback confirmed; reason Unique; typed rollback handler accepted" in r.stderr)
        true_first=catch_source(1,21,1,"First","Unique","first-expected")
        expect("catch-actual-first-unique-handled-nonzero",true_first,90)
        expect("catch-first-unique-wrong-stage-not-handled",catch_source(1,21,1,"Second","Unique","first-wrong"),85)
        expect("catch-second-fk-handled-nonzero",catch_source(21,22,99,"Second","ForeignKey","fk-expected"),90)
        expect("catch-second-fk-wrong-reason-not-handled",catch_source(21,22,99,"Second","Unique","fk-wrong"),86)
        expect("catch-second-unique-exact-reason",catch_source(23,2,23,"Second","Unique","unique-expected"),90)
        expect("catch-second-check-exact-reason",catch_source(24,25,24,"Second","Check","check-expected",200),90)
        intact("typed-handled-rollback-is-not-commit-no-partial-data",2)
        record("catch-revoke-second-table",pg(db,"REVOKE INSERT ON public.invoices FROM xeo_test_writer").returncode==0)
        try:
            expect("catch-second-permission-exact-reason",catch_source(26,27,26,"Second","PermissionDenied","permission-expected"),90)
            intact("catch-permission-no-partial-data",2)
        finally:
            record("catch-restore-second-table",pg(db,"GRANT INSERT ON public.invoices TO xeo_test_writer").returncode==0)
        record("catch-extra-required-field-drift",pg(db,"ALTER TABLE public.invoices ADD COLUMN required_extra int NOT NULL DEFAULT 0; ALTER TABLE public.invoices ALTER COLUMN required_extra DROP DEFAULT").returncode==0)
        try:
            expect("catch-second-not-null-exact-reason",catch_source(28,29,28,"Second","NotNull","not-null-expected"),90)
            intact("catch-not-null-no-partial-data",2)
        finally:
            record("catch-extra-field-removed",pg(db,"ALTER TABLE public.invoices DROP COLUMN required_extra").returncode==0)
        record("catch-test-other-error-trigger-installed",pg(db,"CREATE FUNCTION public.test_other() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture error'; END; $$; CREATE TRIGGER test_other BEFORE INSERT ON public.invoices FOR EACH ROW EXECUTE FUNCTION public.test_other()").returncode==0)
        try:
            expect("catch-second-other-exact-reason",catch_source(30,31,30,"Second","Other","other-expected"),90)
            intact("catch-other-no-partial-data",2)
        finally:
            record("catch-test-other-error-trigger-removed",pg(db,"DROP TRIGGER test_other ON public.invoices; DROP FUNCTION public.test_other()").returncode==0)
        record("catch-test-zero-row-trigger-installed",pg(db,"CREATE FUNCTION public.test_suppress() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END; $$; CREATE TRIGGER test_suppress BEFORE INSERT ON public.invoices FOR EACH ROW EXECUTE FUNCTION public.test_suppress()").returncode==0)
        try:
            expect("catch-second-affected-rows-exact-reason",catch_source(32,33,32,"Second","AffectedRows","zero-expected"),90)
            intact("catch-affected-rows-no-partial-data",2)
        finally:
            record("catch-test-zero-row-trigger-removed",pg(db,"DROP TRIGGER test_suppress ON public.invoices; DROP FUNCTION public.test_suppress()").returncode==0)
        trap="let n:UInt8=255 let bad:UInt8=n+1 return bad>0"
        expect("catch-native-arithmetic-trap-after-confirmed-rollback",catch_source(34,35,99,"Second","ForeignKey","trap",handler_body=trap),70)
        intact("catch-arithmetic-failure-does-not-undo-rollback",2)
        stalled=expect("catch-nonterminating-watchdog-preserves-rollback",catch_source(34,35,99,"Second","ForeignKey","catch-loop",handler_body="while true { } return true"),89)
        record("catch-watchdog-authoritative-confirmed-rollback",b"rollback confirmed" in stalled.stderr and b"do not retry" in stalled.stderr)
        intact("catch-watchdog-no-partial-data",2)
        expect("catch-handler-bypassed-on-confirmed-commit",catch_source(34,35,34,"Second","ForeignKey","commit-bypass",handler_body=trap),0)
        intact("commit-not-caught",3)
        expect("catch-handler-bypassed-on-preflight-connect-error",catch_source(36,37,36,"Second","ForeignKey",handler_body=trap),83,pol=policy(wrong_ca),cert=wrong_ca)
        intact("connect-failure-not-caught",3)
        record("catch-isolated-writer-role-elevation",pg("postgres","ALTER ROLE xeo_test_writer CREATEDB").returncode==0)
        try:
            expect("catch-handler-bypassed-on-begin-role-rejection",catch_source(36,37,36,"Second","ForeignKey","begin-role",handler_body=trap),84)
            intact("begin-failure-not-caught",3)
        finally:
            record("catch-isolated-writer-role-restored",pg("postgres","ALTER ROLE xeo_test_writer NOCREATEDB").returncode==0)
        record("catch-test-disconnect-trigger-installed",pg(db,"CREATE FUNCTION public.test_disconnect() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_catalog.pg_terminate_backend(pg_catalog.pg_backend_pid()); RETURN NEW; END; $$; CREATE TRIGGER test_disconnect BEFORE INSERT ON public.invoices FOR EACH ROW EXECUTE FUNCTION public.test_disconnect()").returncode==0)
        try:
            expect("catch-handler-bypassed-on-unconfirmed-rollback",catch_source(36,37,36,"Second","ForeignKey","rollback-unknown",handler_body=trap),87)
            intact("unconfirmed-rollback-not-caught",3)
        finally:
            record("catch-test-disconnect-trigger-removed",pg(db,"DROP TRIGGER test_disconnect ON public.invoices; DROP FUNCTION public.test_disconnect()").returncode==0)
        record("catch-deferred-COMMIT-pause-installed",pg(db,"CREATE FUNCTION public.test_commit_pause() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_catalog.pg_sleep(3); RETURN NULL; END; $$; CREATE CONSTRAINT TRIGGER test_commit_pause AFTER INSERT ON public.invoices DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.test_commit_pause()").returncode==0)
        try:
            status,out,err=during_commit(catch_source(38,39,38,"Second","ForeignKey","commit-unknown",handler_body=trap),kill_db=True,case="v4")
            record("catch-handler-bypassed-on-actual-unknown-commit",status==88)
            intact("unknown-commit-not-caught",3)
            status,out,err=during_commit(catch_source(40,41,40,"Second","ForeignKey","commit-receipt-loss",handler_body=trap),kill_child=True,case="v4")
            record("catch-mode-confirmed-commit-receipt-loss-safe-outcome",status==89 and b"confirmed committed" in err and b"do not retry" in err)
            intact("catch-mode-confirmed-commit-retained",4)
        finally:
            record("catch-deferred-COMMIT-pause-removed",pg(db,"DROP TRIGGER test_commit_pause ON public.invoices; DROP FUNCTION public.test_commit_pause()").returncode==0)
        # Lose the *native* receipt while second statement sleeps and then
        # fails; broker still knows confirmed rollback, not commit.
        record("catch-deferred-failing-statement-installed",pg(db,"CREATE FUNCTION public.test_slow_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_catalog.pg_sleep(3); RAISE EXCEPTION 'fixture error'; END; $$; CREATE TRIGGER test_slow_fail BEFORE INSERT ON public.invoices FOR EACH ROW EXECUTE FUNCTION public.test_slow_fail()").returncode==0)
        try:
            status,out,err=during_commit(catch_source(42,43,42,"Second","Other","receipt-loss-rollback"),kill_child=True,statement=True,case="v4-statement")
            record("catch-mode-rollback-receipt-loss-preserves-rollback",status==89 and b"rollback confirmed" in err and b"do not retry" in err)
            intact("catch-mode-rollback-receipt-loss-no-partial-data",4)
        finally:
            record("catch-deferred-failing-statement-removed",pg(db,"DROP TRIGGER test_slow_fail ON public.invoices; DROP FUNCTION public.test_slow_fail()").returncode==0)
        invalid=catch_source(44,45,44,"Second","Other")
        reject("catch-reserved-type-collision",invalid.replace("type CustomerId", "type DbRollback = distinct UInt8\ntype CustomerId",1))
        reject("catch-handler-wrong-typed-argument",invalid.replace("failure:DbRollback","failure:UInt8",1))
        reject("catch-handler-constructor-forgery",catch_source(44,45,44,"Second","Other",handler_body="let forged=DbWriteReason.Unique return true"))
        reject("catch-handler-effect-denied",catch_source(44,45,44,"Second","Other",handler_body="io.println(1) return true"))
        reject("catch-handler-db-operation-denied",catch_source(44,45,44,"Second","Other",handler_body="db.insert(add_customer,CustomerId(1),String(1)) return true"))
        reject("catch-handler-recursion",catch_source(44,45,44,"Second","Other",handler_body="return onRollback(failure)"))
        reject("catch-handler-dead-branch-recursion",catch_source(44,45,44,"Second","Other",handler_body="return true || onRollback(failure)"))
        reject("catch-handler-nonexhaustive",catch_source(44,45,44,"Second","Other",handler_body="match failure {First(reason)=>{return true}}"))
        reject("catch-handler-wrong-name",invalid.replace("catch DbRollback => onRollback","catch DbRollback => noSuch"))
        reject("catch-ordinary-inner-catch-not-supported",invalid.replace("try {transaction db {","transaction db {try {",1))
        intact("catch-invalid-sources-no-inserts",4)
        # 0.31: actual phase-controlled owned runtime, with a catch *inside*
        # the transaction. A handled error cannot authorize commit.
        def inner_source(c,i,fk,want_reason,email=None,installments=42,handler_body=None):
            outer=catch_source(c,i,fk,"Second",want_reason,email or f"inner-{c}",installments,handler_body)
            head,body=outer.split("fn main(){try {transaction db {",1)
            first,second=body.split("db.insert(add_invoice,",1)
            second=second.replace("}} catch DbRollback => onRollback }","} catch DbRollback => onRollback }}",1)
            return head+"fn main(){transaction db {"+first+"try {db.insert(add_invoice,"+second
        owned_name="xeo-experimental-owned-write"
        exact_staged=(root/"examples/postgresql_native_staged/inner_catch.xeo").read_text()
        expect("staged-exact-tracked-example-first-error-bypasses-inner-catch",exact_staged,85)
        accepted=expect("staged-inner-catch-real-FK",inner_source(50,51,99,"ForeignKey"),90)
        record("staged-actual-poisoned-consuming-commit-refused",b"consuming commit returned RollbackOnly" in accepted.stderr and b"ForeignKey" in accepted.stderr)
        intact("staged-caught-error-cannot-commit-first-write",4)
        declined=expect("staged-inner-catch-declined",inner_source(50,51,99,"Unique"),86)
        record("staged-actual-poisoned-consuming-rollback",b"consuming rollback returned RollbackOnly" in declined.stderr)
        expect("staged-first-failure-not-caught",inner_source(1,51,1,"Unique",handler_body=trap),85)
        expect("staged-handler-trap-after-rollback",inner_source(50,51,99,"ForeignKey",handler_body=trap),70)
        stalled=expect("staged-handler-timeout-no-commit",inner_source(50,51,99,"ForeignKey",handler_body="while true { } return true"),89)
        record("staged-handler-timeout-reports-rollback",b"rollback confirmed" in stalled.stderr and b"do not retry" in stalled.stderr)
        intact("staged-declined-trapped-and-timeout-no-partial-data",4)
        healthy=expect("staged-healthy-two-writes-explicit-final-commit",inner_source(52,53,52,"ForeignKey",handler_body=trap),0)
        record("staged-healthy-confirmed-commit",b"Native staged DB transaction confirmed committed" in healthy.stdout)
        intact("staged-healthy-pair-committed",5)
        expect("staged-verified-CA-failure-bypasses-handler",inner_source(54,55,54,"ForeignKey",handler_body=trap),83,pol=policy(wrong_ca),cert=wrong_ca)
        record("staged-test-second-disconnect-installed",pg(db,"CREATE FUNCTION public.test_disconnect() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_catalog.pg_terminate_backend(pg_catalog.pg_backend_pid()); RETURN NEW; END; $$; CREATE TRIGGER test_disconnect BEFORE INSERT ON public.invoices FOR EACH ROW EXECUTE FUNCTION public.test_disconnect()").returncode==0)
        try:
            expect("staged-unconfirmed-rollback-bypasses-handler",inner_source(54,55,54,"ForeignKey",handler_body=trap),87)
            intact("staged-disconnect-no-partial-data",5)
        finally:
            record("staged-test-second-disconnect-removed",pg(db,"DROP TRIGGER test_disconnect ON public.invoices; DROP FUNCTION public.test_disconnect()").returncode==0)
        record("staged-second-success-pause-installed",pg(db,"CREATE FUNCTION public.test_slow_success() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_catalog.pg_sleep(3); RETURN NEW; END; $$; CREATE TRIGGER test_slow_success BEFORE INSERT ON public.invoices FOR EACH ROW EXECUTE FUNCTION public.test_slow_success()").returncode==0)
        try:
            status,out,err=during_commit(inner_source(56,57,56,"ForeignKey"),kill_child=True,statement=True,case="v5-precommit",app_name=owned_name)
            record("staged-native-loss-before-commit-rolls-back-even-after-successful-second-insert",status==89 and b"rollback confirmed before any COMMIT" in err)
            intact("staged-before-commit-child-loss-no-partial-data",5)
        finally:
            record("staged-second-success-pause-removed",pg(db,"DROP TRIGGER test_slow_success ON public.invoices; DROP FUNCTION public.test_slow_success()").returncode==0)
        record("staged-commit-pause-installed",pg(db,"CREATE FUNCTION public.test_commit_pause() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_catalog.pg_sleep(3); RETURN NULL; END; $$; CREATE CONSTRAINT TRIGGER test_commit_pause AFTER INSERT ON public.invoices DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.test_commit_pause()").returncode==0)
        try:
            status,out,err=during_commit(inner_source(58,59,58,"ForeignKey",handler_body=trap),kill_db=True,case="v5-unknown",app_name=owned_name)
            record("staged-actual-commit-disconnect-unknown",status==88)
            intact("staged-unknown-precommit-disconnect-no-partial-data",5)
            status,out,err=during_commit(inner_source(60,61,60,"ForeignKey",handler_body=trap),kill_child=True,case="v5-receipt",app_name=owned_name)
            record("staged-postdispatch-native-loss-preserves-actual-commit",status==89 and b"confirmed committed" in err)
            intact("staged-confirmed-commit-retained",6)
        finally:
            record("staged-commit-pause-removed",pg(db,"DROP TRIGGER test_commit_pause ON public.invoices; DROP FUNCTION public.test_commit_pause()").returncode==0)
        reject("staged-cannot-execute-raw-sql",inner_source(62,63,62,"ForeignKey").replace("db.insert(add_invoice,", 'db.insert("INSERT INTO invoices",'))
        reject("staged-handler-cannot-issue-more-writes",inner_source(62,63,62,"ForeignKey",handler_body="db.insert(add_customer,CustomerId(1),String(1)) return true"))
        intact("staged-negative-syntax-no-writes",6)
        record("no-persistent-stage-or-credential-copy",sorted(p.name for p in app.iterdir())==["atomic.xeo","xeo.toml"])

finally:
    record("native-write-disposable-db-dropped",pg("postgres","DROP DATABASE "+db).returncode==0)
summary=dict(total=len(results),passed=sum(x["passed"] for x in results),results=results)
a.report.parent.mkdir(parents=True,exist_ok=True)
a.report.write_text(json.dumps(summary,indent=2))
print(summary["passed"],"/",summary["total"])
