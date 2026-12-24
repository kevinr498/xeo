#!/usr/bin/env python3
"""Actual native typed UPDATE plans, exact column grants and rollback."""
import argparse,hashlib,json,os,pathlib,re,secrets,signal,subprocess,tempfile,time,uuid
ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True);ap.add_argument("--report",type=pathlib.Path,required=True);a=ap.parse_args()
root=pathlib.Path(__file__).resolve().parents[1];cli=a.compiler.resolve();results=[]
def record(label,cond):
    results.append({"test":label,"passed":bool(cond)});print("PASS" if cond else "FAIL",label,flush=True)
    if not cond:raise RuntimeError(label)
if os.environ.get("XEO_TEST_PG_TLS_DISPOSABLE")!="1":raise SystemExit("explicit isolated PostgreSQL TLS fixture required")
psql=pathlib.Path(os.environ["XEO_TEST_PSQL"]).resolve(strict=True);ca=pathlib.Path(os.environ["XEO_TEST_PG_TLS_CA"]).resolve(strict=True);wrong=pathlib.Path(os.environ["XEO_TEST_PG_TLS_WRONG_CA"]).resolve(strict=True);pf=pathlib.Path(os.environ["XEO_TEST_PG_TLS_ADMIN_PGPASS"]).resolve(strict=True)
port=int(os.environ.get("XEO_TEST_PG_MIGRATION_PORT","55433"));assert port in (55433,55434)
clean={k:v for k,v in os.environ.items() if not k.startswith("PG")}
admin=dict(clean,PGPASSFILE=str(pf),PGSSLMODE="verify-full",PGSSLROOTCERT=str(ca),PGCHANNELBINDING="require",PGREQUIREAUTH="scram-sha-256")
def run(args,env=clean,stdin=None,timeout=90):
    return subprocess.run([str(x) for x in args],cwd=root,env=env,input=stdin,capture_output=True,timeout=timeout)
def pg(db,sql=None,file=None,stdin=None):
    args=[psql,"-X","-w","-h","localhost","-p",str(port),"-U","xeo_test_admin","-d",db,"-v","ON_ERROR_STOP=1","-Atq"]
    return run(args+(["-f",file] if file else ["-c",sql] if sql else []),admin,stdin,timeout=20)
def ok(db,sql):
    q=pg(db,sql)
    if q.returncode:raise RuntimeError("fixture query failed:"+q.stderr.decode(errors="replace")[-300:])
    return q.stdout
def uid(x):return str(uuid.UUID(bytes=bytes([x])*16))
db="xeo_native_update_"+secrets.token_hex(6);role="xeo_native_update_role_"+secrets.token_hex(6);made_db=made_role=False
try:
    record("actual-PG17-TLS",re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\n",ok("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")) is not None)
    with tempfile.TemporaryDirectory(prefix="xeo-native-update-") as tmp:
        stage=pathlib.Path(tmp);schema=stage/"billing.xeo";defs=(root/"examples/postgresql_update/billing.xeo").read_text();schema.write_text(defs)
        record("compile-exact-typed-update-schema",run([cli,"db","generate",schema]).returncode==0)
        made_db=pg("postgres","CREATE DATABASE "+db).returncode==0;record("new-disposable-DB",made_db)
        record("actual-compiler-DDL",pg(db,file=stage/"build/billing.schema.sql").returncode==0)
        pw=secrets.token_hex(32);secret=stage/"secret";fd=os.open(secret,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:f.write(pw+"\n")
        q=pg("postgres",stdin=f"CREATE ROLE {role} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode());made_role=q.returncode==0;record("separate-native-update-role",made_role)
        ok(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CONNECT ON DATABASE {db} TO {role}; GRANT USAGE ON SCHEMA public TO {role}; GRANT SELECT,INSERT ON public.invoices TO {role}; GRANT UPDATE(cents) ON public.invoices TO {role}; INSERT INTO public.invoices VALUES('{uid(7)}',42,1,7),('{uid(8)}',43,2,8)")
        target=stage/"cargo";b=run(["cargo","build","--release","--offline","--locked","-p","xeo-cli","--features","libpq","--target-dir",target],timeout=180)
        if b.returncode:print(b.stderr.decode(errors="replace")[-1000:])
        record("optional-native-update-broker-built",b.returncode==0)
        binary=target/"release/xeo";app=stage/"app";app.mkdir();src=app/"main.xeo";manifest=app/"xeo.toml"
        tracked_steps=["lookup:obtain_invoice","update:revise_invoice","lookup:obtain_invoice"]
        def policy(steps=tracked_steps,cert=ca,name="update_plan"):
            return f'[security]\ndefault="deny"\n[database.{name}]\nport={port}\ndatabase="{db}"\nrole="{role}"\nca_sha256="{hashlib.sha256(cert.read_bytes()).hexdigest()}"\nsteps={json.dumps(steps)}\n'
        def prepare(text,pol=None,cert=ca,exe=binary):
            src.write_text(text);manifest.write_text(policy() if pol is None else pol);return [str(x) for x in (exe,"db","run",src,"--ca",cert,"--secret-file",secret)]
        def expect(label,text,status=None,pol=None,cert=ca,exe=binary):
            r=run(prepare(text,pol,cert,exe),timeout=65)
            if (status is not None and r.returncode!=status) or (status is None and r.returncode==0):print("unexpected",r.returncode,r.stdout.decode(errors="replace")[-250:],r.stderr.decode(errors="replace")[-800:])
            record(label,r.returncode==status if status is not None else r.returncode!=0)
            return r
        def source(actions,func="",profile="update"):
            return defs+f"\n{func}\nfn main(){{transaction db {profile} plan {{\n{actions}\n}}}}\n"
        def lookup(i=7,name="readback"):return f'let {name}=db.lookupRequired(obtain_invoice,InvoiceId("{uid(i)}"))'
        def update(i=7,v="UInt64(99)"):return f'db.update(revise_invoice,InvoiceId("{uid(i)}"),{v})'
        def insert(i=11):return f'db.insert(add_invoice,InvoiceId("{uid(i)}"),UInt64(55),UInt8(1),UInt8({i}))'
        def data():return ok(db,"SELECT id,cents,installments,number FROM public.invoices ORDER BY id")
        def baseline(v):return f"{uid(7)}|{v}|1|7\n{uid(8)}|43|2|8\n".encode()
        def sessions():return ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}'").strip()
        tracked=(root/"examples/postgresql_native_update/billing.xeo").read_text()
        r=expect("actual-tracked-native-UPDATE-read-compute-write-read",tracked,0)
        record("actual-native-receipt-one-updated-row",b"updated rows 1" in r.stdout)
        record("native-actual-source-42-to-84-no-extra-rows",data()==baseline(84) and sessions()==b"0")
        r=expect("actual-native-zero-row-UPDATE-rolls-back-prior-INSERT",source(insert()+"\n"+update(99)),86,policy(["insert:add_invoice","update:revise_invoice"]))
        record("actual-UPDATE-zero-typed-failure-and-no-extra-row",b"AffectedRows" in r.stderr and data()==baseline(84) and sessions()==b"0")
        ok(db,f"GRANT UPDATE(number) ON public.invoices TO {role}")
        try:
            text=source(update(7,"UInt64(999)")+f'\ndb.update(revise_number,InvoiceId("{uid(7)}"),UInt8(8))\n'+lookup())
            r=expect("actual-native-second-UPDATE-unique-violation",text,86,policy(["update:revise_invoice","update:revise_number","lookup:obtain_invoice"]))
            record("actual-unique-failure-rolls-back-first-UPDATE",b"Unique" in r.stderr and data()==baseline(84) and sessions()==b"0")
        finally:ok(db,f"REVOKE UPDATE(number) ON public.invoices FROM {role}")
        # Real checked native trap after update+lookup, before commit.
        text=source(update(7,"UInt64(9223372036854775808)")+"\n"+lookup()+"\nlet trap=twice(readback)","fn twice(n:UInt64)->UInt64{return n+n}")
        r=expect("actual-native-late-overflow-before-commit",text,70,policy(["update:revise_invoice","lookup:obtain_invoice"]))
        record("late-native-overflow-confirmed-UPDATE-rollback",b"rollback confirmed before any COMMIT" in r.stderr and data()==baseline(84) and sessions()==b"0")
        valid=source(lookup()+"\n"+update()+"\n"+lookup(name="after"))
        expect("wrong-ordinary-approval-profile-refused",valid,pol=policy(name="plan"))
        expect("wrong-native-profile-refused",valid.replace("transaction db update plan","transaction db plan"))
        expect("manifest-order-mismatch",valid,pol=policy(tracked_steps[::-1][:-1]+["insert:add_invoice"]))
        expect("manifest-update-missing",valid,pol=policy(["lookup:obtain_invoice","lookup:obtain_invoice"]))
        expect("wrong-nominal-key",valid.replace("db.update(revise_invoice,InvoiceId(","db.update(revise_invoice,UUID("))
        expect("raw-SQL-update-denied",valid.replace("revise_invoice,",'"UPDATE invoices",'))
        expect("update-plan-used-as-insert-refused",valid.replace("db.update","db.insert"))
        expect("native-source-without-UPDATE-refused",source(lookup()+"\n"+insert()),pol=policy(["lookup:obtain_invoice","insert:add_invoice"]))
        expect("default-no-libpq-cannot-run-update",valid,exe=cli)
        expect("wrong-TLS-CA-refused",valid,pol=policy(cert=wrong),cert=wrong)
        record("compile/approval-denials-no-mutation",data()==baseline(84) and sessions()==b"0")
        def own_child(proc):
            q=run(["ps","-eo","pid=,ppid="],timeout=3);matches=[]
            for line in q.stdout.decode().splitlines():
                fields=line.split()
                if len(fields)!=2 or fields[1]!=str(proc.pid):continue
                try:
                    path=pathlib.Path(os.readlink(f"/proc/{int(fields[0])}/exe"))
                    if path.name=="child" and path.parent.name.startswith(".xeo-db-stage-") and path.parent.parent==app:matches.append(int(fields[0]))
                except (OSError,ValueError):pass
            if len(matches)!=1:raise RuntimeError("exact owned native child unavailable")
            return matches[0]
        hold="fn hold(n:UInt64)->UInt64 { var i:UInt64=0 while i<UInt64(350000000) { i+=1 } return n }"
        def pause(label,text,steps,callback,status):
            proc=subprocess.Popen(prepare(text,policy(steps)),cwd=root,env=clean,stdout=subprocess.PIPE,stderr=subprocess.PIPE);stopped=None
            try:
                limit=time.monotonic()+25
                while time.monotonic()<limit and proc.poll() is None:
                    q=ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}' AND state='idle in transaction' AND query LIKE 'SELECT %invoices%'").strip()
                    if q==b"1":stopped=own_child(proc);os.kill(stopped,signal.SIGSTOP);break
                    time.sleep(.01)
                record(label+"-native-child-held-during-actual-transaction",stopped is not None)
                sig=callback()
                os.kill(stopped,sig);stopped=None
                out,err=proc.communicate(timeout=25)
                if proc.returncode!=status:print(err.decode(errors="replace")[-1000:])
                record(label+"-actual-outcome",proc.returncode==status)
                return out,err
            finally:
                if stopped is not None:
                    try:os.kill(stopped,signal.SIGCONT)
                    except ProcessLookupError:pass
                if proc.poll() is None:proc.kill();proc.communicate()
        text=source(update(7,"UInt64(99)")+"\n"+lookup()+"\nlet paused=hold(readback)",hold)
        def before_commit():
            record("independent-observer-sees-old-84-after-native-update-and-lookup",data()==baseline(84))
            return signal.SIGKILL
        _,err=pause("actual-native-child-loss-after-update",text,["update:revise_invoice","lookup:obtain_invoice"],before_commit,89)
        record("actual-native-child-loss-confirmed-rollback",b"rollback confirmed before any COMMIT" in err and data()==baseline(84) and sessions()==b"0")
        text=source(lookup()+"\nlet waited=hold(readback)\n"+update(7,"waited"),hold)
        def conflict():
            record("actual-native-serializable-before-other-writer",data()==baseline(84))
            record("other-serializable-transaction-commits",pg(db,f"BEGIN ISOLATION LEVEL SERIALIZABLE; UPDATE public.invoices SET cents=85 WHERE id='{uid(7)}'; COMMIT").returncode==0)
            return signal.SIGCONT
        _,err=pause("actual-native-serialization-conflict",text,["lookup:obtain_invoice","update:revise_invoice"],conflict,91)
        record("actual-native-40001-rollback-keeps-only-other-commit",b"SerializationFailure" in err and data()==baseline(85) and sessions()==b"0")
        def drift(label,sql,restore):
            ok(db,sql)
            try:
                expect(label+"-native-prefight-denied",valid,84)
                record(label+"-unchanged-data-no-sessions",data()==baseline(85) and sessions()==b"0")
            finally:ok(db,restore)
        drift("excess-PK-UPDATE",f"GRANT UPDATE(id) ON public.invoices TO {role}",f"REVOKE UPDATE(id) ON public.invoices FROM {role}")
        drift("table-wide-UPDATE",f"GRANT UPDATE ON public.invoices TO {role}",f"REVOKE UPDATE ON public.invoices FROM {role}")
        ok(db,f"GRANT UPDATE(cents) ON public.invoices TO {role}")
        drift("missing-approved-column",f"REVOKE UPDATE(cents) ON public.invoices FROM {role}",f"GRANT UPDATE(cents) ON public.invoices TO {role}")
        ok(db,"CREATE FUNCTION public.native_update_probe() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$")
        drift("unexpected-live-update-trigger","CREATE TRIGGER native_update_probe BEFORE UPDATE ON public.invoices FOR EACH ROW EXECUTE FUNCTION public.native_update_probe()","DROP TRIGGER native_update_probe ON public.invoices")
        ok(db,"DROP FUNCTION public.native_update_probe()")
        expect("restored-native-update-role-commits-again",valid,0)
        record("final-exact-native-updated-row-and-no-sessions",data()==baseline(99) and sessions()==b"0")
finally:
    if made_db:record("disposable-db-dropped",pg("postgres","DROP DATABASE "+db+" WITH (FORCE)").returncode==0)
    if made_role:record("disposable-role-dropped",pg("postgres","DROP ROLE "+role).returncode==0)
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps({"total":len(results),"passed":sum(x["passed"] for x in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} native UPDATE checks passed")
