#!/usr/bin/env python3
"""Independent actual native multi-operation PostgreSQL transaction plan."""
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
record("native-plan-isolated-TLS17",probe.returncode==0 and re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\|TLSv1\.[23]\n",probe.stdout) is not None)
role=pg("postgres","SELECT NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolinherit OR rolreplication OR rolbypassrls) FROM pg_roles WHERE rolname='xeo_test_writer'")
record("native-plan-restricted-role",role.returncode==0 and role.stdout.strip()==b"t")
db="xeo_native_plan_"+secrets.token_hex(6)
assert re.fullmatch(r"xeo_native_plan_[0-9a-f]{12}",db)
record("native-plan-disposable-db-created",pg("postgres","CREATE DATABASE "+db).returncode==0)
try:
    record("native_plan-ordinary-application-public-TEMP-revoked",pg(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC").returncode==0)
    with tempfile.TemporaryDirectory(prefix="xeo-native-plan-") as tmp:
        stage=pathlib.Path(tmp);schema=stage/"ledger.xeo"
        defs=(root/"examples/postgresql_transaction_plan/ledger.xeo").read_text()
        sample_defs='''
@table("samples") model Sample { @primary id:Cents amount:Cents }
lookup get_sample(id:Cents){SELECT amount FROM Sample WHERE id=:id}
insert add_sample(id:Cents,amount:Cents){INSERT INTO Sample (id,amount) VALUES (:id,:amount)}
'''
        schema.write_text(defs+sample_defs)
        record("native-plan-offline-schema",run([cli,"db","generate",schema],env=clean).returncode==0)
        record("native-plan-actual-DDL",pg(db,file=stage/"build/ledger.schema.sql").returncode==0)
        record("native-plan-seed-and-grants",pg(db,f"INSERT INTO public.rates(id,cents) VALUES ('{uid(7)}',42); REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT USAGE ON SCHEMA public TO xeo_test_writer; GRANT SELECT ON public.rates,public.invoices,public.journals,public.samples TO xeo_test_writer; GRANT INSERT ON public.invoices,public.journals,public.samples TO xeo_test_writer").returncode==0)
        target=stage/"cargo"
        record("native-plan-optional-broker-build",run(["cargo","build","--offline","--locked","-p","xeo-cli","--features","libpq","--target-dir",target],env=clean).returncode==0)
        exe=target/"debug/xeo";app=stage/"app";app.mkdir()
        src=app/"ledger.xeo";manifest=app/"xeo.toml"
        base=(root/"examples/postgresql_native_plan/ledger.xeo").read_text()
        steps=["lookup:obtain_rate","insert:add_invoice","lookup:obtain_invoice","insert:add_journal","lookup:obtain_journal"]
        def source(invoice,journal,last=None,late="",body="return Cents(unwrap(rate)+unwrap(rate))"):
            last=journal if last is None else last
            return defs+f"""
fn double(rate:Cents)->Cents{{{body}}}
fn main(){{transaction db plan {{
 let rate=db.lookupRequired(obtain_rate,RateId("{uid(7)}"))
 let total=double(rate)
 db.insert(add_invoice,InvoiceId("{uid(invoice)}"),RateId("{uid(7)}"),total)
 let billed=db.lookupRequired(obtain_invoice,InvoiceId("{uid(invoice)}"))
 let journal=double(billed)
 db.insert(add_journal,JournalId("{uid(journal)}"),InvoiceId("{uid(invoice)}"),journal)
 let saved=db.lookupRequired(obtain_journal,JournalId("{uid(last)}"))
 {late}
}}}}
"""
        def policy(cert=ca,ordered=None):
            return f"""[security]
default="deny"
[database.plan]
port=55433
database="{db}"
role="xeo_test_writer"
ca_sha256="{hashlib.sha256(cert.read_bytes()).hexdigest()}"
steps={json.dumps(steps if ordered is None else ordered)}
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
        def intact(label,n,m,k=0):
            r=pg(db,"SELECT (SELECT count(*) FROM public.invoices),(SELECT count(*) FROM public.journals),(SELECT count(*) FROM public.samples),(SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_writer')")
            record(label,r.returncode==0 and r.stdout.strip()==f"{n}|{m}|{k}|0".encode())
        def rate(v):
            return pg(db,f"UPDATE public.rates SET cents={v} WHERE id='{uid(7)}'").returncode==0
        r=expect("native-plan-exact-five-step-source",base,0)
        record("native-plan-real-five-step-receipt",b"lookups 3; affected rows 2" in r.stdout)
        data=pg(db,"SELECT i.id::text,i.cents::text,j.id::text,j.cents::text FROM public.invoices i JOIN public.journals j ON j.invoice=i.id")
        record("native-plan-real-native-42-84-168",data.returncode==0 and data.stdout.strip()==f"{uid(11)}|84|{uid(12)}|168".encode())
        record("native-plan-update-source-value",rate(43))
        expect("native-plan-recompute-real-changed-database-value",source(13,14),0)
        result=pg(db,f"SELECT i.cents,j.cents FROM public.invoices i JOIN public.journals j ON j.invoice=i.id WHERE i.id='{uid(13)}'")
        record("native-plan-real-43-86-172",result.returncode==0 and result.stdout.strip()==b"86|172")
        record("native-plan-set-late-overflow-input",rate(2305843009213693952))
        r=expect("native-plan-overflow-after-two-successful-inserts",source(15,16,late="let bad = double(saved)"),70)
        record("native-plan-late-native-trap-confirmed-rollback",b"rollback confirmed before any COMMIT" in r.stderr)
        intact("native-plan-late-native-trap-rolls-back-both",2,2)
        record("native-plan-restore-test-rate",rate(42))
        r=expect("native-plan-late-required-lookup-missing",source(17,18,last=99),92)
        record("native-plan-late-missing-exact-step-five",b"step: 5" in r.stderr)
        intact("native-plan-late-missing-rolls-back-both",2,2)
        # Multiple pure funcs, both first and last dynamic INSERT bind args,
        # dynamic lookup key and read-your-own-write on newly inserted sample.
        sample=defs+sample_defs+f"""
fn double(rate:Cents)->Cents{{return Cents(unwrap(rate)+unwrap(rate))}}
fn triple(rate:Cents)->Cents{{return Cents(unwrap(rate)+unwrap(rate)+unwrap(rate))}}
fn main(){{transaction db plan {{
 let rate=db.lookupRequired(obtain_rate,RateId("{uid(7)}"))
 let key=double(rate)
 let amount=triple(rate)
 db.insert(add_sample,key,amount)
 let saved=db.lookupRequired(get_sample,key)
 db.insert(add_invoice,InvoiceId("{uid(20)}"),RateId("{uid(7)}"),saved)
}}}}
"""
        sample_steps=["lookup:obtain_rate","insert:add_sample","lookup:get_sample","insert:add_invoice"]
        expect("native-plan-arbitrary-dynamic-arg-position-and-lookup-key",sample,0,pol=policy(ordered=sample_steps))
        data=pg(db,f"SELECT (SELECT amount FROM public.samples WHERE id=84),(SELECT cents FROM public.invoices WHERE id='{uid(20)}')")
        record("native-plan-real-two-native-functions-and-dynamic-key",data.returncode==0 and data.stdout.strip()==b"126|126")
        intact("native-plan-dynamic-multiple-bind-success",3,2,1)
        # 16 actual database steps, 15 repeated approved lookups + INSERT.
        repeat=defs+f"fn double(rate:Cents)->Cents{{return Cents(unwrap(rate)+unwrap(rate))}}\nfn main(){{transaction db plan {{\n"+ "\n".join(f'let r{i}=db.lookupRequired(obtain_rate,RateId("{uid(7)}"))' for i in range(15))+f'\nlet total=double(r14)\ndb.insert(add_invoice,InvoiceId("{uid(21)}"),RateId("{uid(7)}"),total)\n}}}}\n'
        repeat_steps=["lookup:obtain_rate"]*15+["insert:add_invoice"]
        r=expect("native-plan-real-max16-ordered-repeats",repeat,0,pol=policy(ordered=repeat_steps))
        record("native-plan-exact-max16-receipt",b"lookups 15; affected rows 1" in r.stdout)
        intact("native-plan-repeat-real-row-committed",4,2,1)
        invalid=source(22,23)
        reject("native-plan-wrong-manifest-order",invalid,pol=policy(ordered=steps[::-1]))
        reject("native-plan-missing-approved-step",invalid,pol=policy(ordered=steps[:-1]))
        reject("native-plan-wrong-old-approval",invalid,pol=policy().replace("[database.plan]","[database.mixed]"))
        reject("native-plan-raw-SQL",invalid.replace("obtain_rate,",'"SELECT cents FROM rates",',1))
        reject("native-plan-no-libpq-default",invalid,bin=cli)
        reject("native-plan-wrong-nominal",invalid.replace("obtain_rate,RateId(","obtain_rate,InvoiceId(",1))
        reject("native-plan-forward-slot-reference",invalid.replace("let total=double(rate)","let total=double(billed)",1))
        reject("native-plan-duplicate-slot",invalid.replace("let billed=","let rate=",1))
        reject("native-plan-extra-authority",invalid,pol=policy()+"[network.inbound]\ntcp=[8080]\n")
        reject("native-plan-effects-in-calc",source(22,23,body="io.println(unwrap(rate)) return rate"))
        reject("native-plan-17-steps-denied",repeat.replace("let total=double(r14)",f'let extra=db.lookupRequired(obtain_rate,RateId("{uid(7)}"))\nlet total=double(r14)'),pol=policy(ordered=["lookup:obtain_rate"]*16+["insert:add_invoice"]))
        expect("native-plan-verified-TLS-CA-failure",invalid,83,pol=policy(wrong_ca),cert=wrong_ca)
        intact("native-plan-type-capability-rejections-no-writes",4,2,1)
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
        # Actual SSI cycle between first native lookup and first mutation.
        loop="var i:UInt64=0 while i<UInt64(350000000) { i+=1 } return Cents(unwrap(rate)+unwrap(rate))"
        proc=subprocess.Popen([str(x) for x in prepare(source(24,25,body=loop))],cwd=root,env=clean,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        stopped=None
        try:
            deadline=time.monotonic()+20;observed=False
            while time.monotonic()<deadline and proc.poll() is None:
                r=pg(db,"SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_writer' AND application_name='xeo-experimental-transaction-plan' AND state='idle in transaction' AND query LIKE 'SELECT %rates%'")
                if r.returncode==0 and r.stdout.strip()==b"1":
                    observed=True;stopped=own_child(proc);os.kill(stopped,signal.SIGSTOP);break
                time.sleep(.01)
            record("native-plan-actual-lookup-active-before-SSI",observed)
            concurrent=pg(db,f"BEGIN ISOLATION LEVEL SERIALIZABLE; SELECT count(*) FROM public.invoices WHERE id='{uid(24)}'; UPDATE public.rates SET cents=43 WHERE id='{uid(7)}'; COMMIT")
            record("native-plan-other-serializable-writer-committed",concurrent.returncode==0 and b"COMMIT" in concurrent.stdout)
            os.kill(stopped,signal.SIGCONT);stopped=None
            out,err=proc.communicate(timeout=20)
            record("native-plan-real-SSI-typed-step-two-40001",proc.returncode==91 and b"SerializationFailure" in err and b"step: 2" in err)
            intact("native-plan-SSI-no-partial-writes",4,2,1)
            record("native-plan-other-rate-committed",pg(db,"SELECT cents FROM public.rates").stdout.strip()==b"43")
            record("native-plan-reset-test-rate",rate(42))
        finally:
            if stopped is not None:
                try:os.kill(stopped,signal.SIGCONT)
                except ProcessLookupError:pass
            if proc.poll() is None:proc.kill();proc.communicate()
        def pause_case(text,kill_backend=False,before_commit=False):
            proc=subprocess.Popen([str(x) for x in prepare(text)],cwd=root,env=clean,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                query="query LIKE 'INSERT INTO %journals%'" if before_commit else "query='COMMIT'"
                deadline=time.monotonic()+20;pid=""
                while time.monotonic()<deadline and proc.poll() is None:
                    r=pg(db,"SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_writer' AND application_name='xeo-experimental-transaction-plan' AND "+query+" AND wait_event='PgSleep'")
                    pid=r.stdout.decode().strip()
                    if r.returncode==0 and re.fullmatch(r"[0-9]+",pid):break
                    time.sleep(.03)
                record("native-plan-observed-exact-"+("journal-insert" if before_commit else "commit")+"-"+str(kill_backend),re.fullmatch(r"[0-9]+",pid) is not None)
                visibility=pg(db,"SELECT (SELECT count(*) FROM public.invoices),(SELECT count(*) FROM public.journals),(SELECT count(*) FROM public.samples),(SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_writer')")
                record("native-plan-other-connection-uncommitted-writes-invisible-"+("journal-insert" if before_commit else "commit")+"-"+str(kill_backend),visibility.returncode==0 and visibility.stdout.strip()==b"4|2|1|1")
                if kill_backend:
                    x=pg(db,f"SELECT pg_terminate_backend({pid}) FROM pg_stat_activity WHERE pid={pid} AND datname=current_database() AND usename='xeo_test_writer' AND query='COMMIT' AND wait_event='PgSleep'")
                    record("native-plan-exact-disposable-backend-killed",x.returncode==0 and x.stdout.strip()==b"t")
                else:os.kill(own_child(proc),signal.SIGKILL)
                out,err=proc.communicate(timeout=20)
                return proc.returncode,out,err
            finally:
                if proc.poll() is None:proc.kill();proc.communicate()
        record("native-plan-test-slow-journal-installed",pg(db,"CREATE FUNCTION public.test_slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_catalog.pg_sleep(3); RETURN NEW; END; $$; CREATE TRIGGER test_slow BEFORE INSERT ON public.journals FOR EACH ROW EXECUTE FUNCTION public.test_slow()").returncode==0)
        try:
            code,out,err=pause_case(source(26,27),before_commit=True)
            record("native-plan-child-loss-before-COMMIT-confirmed-rollback",code==89 and b"rollback confirmed before any COMMIT" in err)
            intact("native-plan-precommit-child-loss-rolls-two-mutations-back",4,2,1)
        finally:
            record("native-plan-test-slow-journal-removed",pg(db,"DROP TRIGGER test_slow ON public.journals; DROP FUNCTION public.test_slow()").returncode==0)
        record("native-plan-test-COMMIT-pause-installed",pg(db,"CREATE FUNCTION public.test_commit_pause() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_catalog.pg_sleep(3); RETURN NULL; END; $$; CREATE CONSTRAINT TRIGGER test_commit_pause AFTER INSERT ON public.journals DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.test_commit_pause()").returncode==0)
        try:
            code,out,err=pause_case(source(28,29),kill_backend=True)
            record("native-plan-actual-COMMIT-unknown",code==88 and b"commit outcome unknown" in err)
            intact("native-plan-controlled-precommit-disconnect-no-rows",4,2,1)
            code,out,err=pause_case(source(30,31))
            record("native-plan-postcommit-native-receipt-loss-authoritative",code==89 and b"confirmed committed" in err)
            intact("native-plan-confirmed-both-rows-retained",5,3,1)
        finally:
            record("native-plan-test-COMMIT-pause-removed",pg(db,"DROP TRIGGER test_commit_pause ON public.journals; DROP FUNCTION public.test_commit_pause()").returncode==0)
        record("native-plan-no-persistent-stage-or-secret",sorted(p.name for p in app.iterdir())==["ledger.xeo","xeo.toml"])
finally:
    record("native-plan-disposable-db-dropped",pg("postgres","DROP DATABASE "+db).returncode==0)
summary=dict(total=len(results),passed=sum(x["passed"] for x in results),results=results)
a.report.parent.mkdir(parents=True,exist_ok=True)
a.report.write_text(json.dumps(summary,indent=2))
print(summary["passed"],"/",summary["total"])
