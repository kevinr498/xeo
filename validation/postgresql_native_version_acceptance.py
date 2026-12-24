#!/usr/bin/env python3
"""Actual native optimistic version CAS after typed lookup, rollback and SSI."""
import argparse,hashlib,json,os,pathlib,re,secrets,signal,subprocess,tempfile,time,uuid
ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True);ap.add_argument("--report",type=pathlib.Path,required=True);a=ap.parse_args()
root=pathlib.Path(__file__).resolve().parents[1];cli=a.compiler.resolve();results=[]
def record(label,cond):
    results.append({"test":label,"passed":bool(cond)});print("PASS" if cond else "FAIL",label,flush=True)
    if not cond:raise RuntimeError(label)
if os.environ.get("XEO_TEST_PG_TLS_DISPOSABLE")!="1":raise SystemExit("explicit local disposable PG17 TLS fixture required")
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
db="xeo_native_version_"+secrets.token_hex(6);role="xeo_native_version_role_"+secrets.token_hex(6);made_db=made_role=False
try:
    record("actual-PG17-TLS",re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\n",ok("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")) is not None)
    with tempfile.TemporaryDirectory(prefix="xeo-native-version-") as tmp:
        stage=pathlib.Path(tmp);schema=stage/"billing.xeo";defs=(root/"examples/postgresql_version/billing.xeo").read_text();schema.write_text(defs)
        record("compile-sealed-version-schema",run([cli,"db","generate",schema]).returncode==0)
        made_db=pg("postgres","CREATE DATABASE "+db).returncode==0;record("new-disposable-DB",made_db)
        record("actual-compiler-DDL",pg(db,file=stage/"build/billing.schema.sql").returncode==0)
        pw=secrets.token_hex(32);secret=stage/"secret";fd=os.open(secret,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:f.write(pw+"\n")
        q=pg("postgres",stdin=f"CREATE ROLE {role} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode());made_role=q.returncode==0;record("dedicated-scoped-version-role",made_role)
        mx=2**64-1
        ok(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CONNECT ON DATABASE {db} TO {role}; GRANT USAGE ON SCHEMA public TO {role}; GRANT SELECT ON public.invoices TO {role}; GRANT UPDATE(cents,version) ON public.invoices TO {role}; GRANT INSERT ON public.audit TO {role}; INSERT INTO public.invoices(id,cents,version) VALUES('{uid(7)}',42,0),('{uid(8)}',43,{mx-1}),('{uid(9)}',44,0)")
        target=stage/"cargo";b=run(["cargo","build","--release","--offline","--locked","-p","xeo-cli","--features","libpq","--target-dir",target],timeout=180)
        if b.returncode:print(b.stderr.decode(errors="replace")[-1000:])
        record("optional-native-version-broker-built",b.returncode==0)
        binary=target/"release/xeo";app=stage/"app";app.mkdir();src=app/"main.xeo";manifest=app/"xeo.toml"
        lookup_steps=["lookup:obtain_version","update:revise_invoice","lookup:obtain_version"]
        def policy(steps=lookup_steps,cert=ca,name="version_plan"):
            return f'[security]\ndefault="deny"\n[database.{name}]\nport={port}\ndatabase="{db}"\nrole="{role}"\nca_sha256="{hashlib.sha256(cert.read_bytes()).hexdigest()}"\nsteps={json.dumps(steps)}\n'
        def prepare(text,pol=None,cert=ca,exe=binary):
            src.write_text(text);manifest.write_text(policy() if pol is None else pol);return [str(x) for x in (exe,"db","run",src,"--ca",cert,"--secret-file",secret)]
        def expect(label,text,status=None,pol=None,cert=ca,exe=binary):
            q=run(prepare(text,pol,cert,exe),timeout=65)
            if (status is not None and q.returncode!=status) or (status is None and q.returncode==0):print("unexpected status",q.returncode,q.stdout.decode(errors="replace")[-250:],q.stderr.decode(errors="replace")[-800:])
            record(label,q.returncode==status if status is not None else q.returncode!=0)
            return q
        def source(actions,func="",profile="version",definitions=defs):
            return definitions+f"\n{func}\nfn main(){{transaction db {profile} plan {{\n{actions}\n}}}}\n"
        def lookup(i=7,name="readback"):return f'let {name}=db.lookupRequired(obtain_version,InvoiceId("{uid(i)}"))'
        def update(i=7,v="InvoiceVersion(0)",c="UInt64(84)"):return f'db.update(revise_invoice,InvoiceId("{uid(i)}"),{v},{c})'
        def insert(i=11):return f'db.insert(add_audit,AuditId("{uid(i)}"),String("audit"))'
        def data():return ok(db,"SELECT id,cents,version FROM public.invoices ORDER BY id")
        def audit():return ok(db,"SELECT count(*) FROM public.audit").strip()
        def sessions():return ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}'").strip()
        def baseline(v7,c7,v8,c8,v9=0,c9=44):return f"{uid(7)}|{c7}|{v7}\n{uid(8)}|{c8}|{v8}\n{uid(9)}|{c9}|{v9}\n".encode()
        tracked=(root/"examples/postgresql_native_version/billing.xeo").read_text()
        r=expect("actual-native-version-tracked-lookup-CAS-lookup",tracked,0)
        record("actual-native-version-increment-cents84-version1",data()==baseline(1,84,mx-1,43) and audit()==b"0" and sessions()==b"0")
        for i,au in [(7,11),(99,12)]:
            r=expect("actual-native-version-conflict-"+str(i),source(insert(au)+"\n"+update(i)),95,policy(["insert:add_audit","update:revise_invoice"]))
            record("typed-stale-or-missing-CAS-rolls-prior-audit-"+str(i),(b"VersionConflictOrMissing" in r.stderr or b"version conflict or missing row" in r.stderr) and data()==baseline(1,84,mx-1,43) and audit()==b"0" and sessions()==b"0")
        text=source(lookup(8)+"\n"+update(8,"readback","UInt64(101)")+"\n"+lookup(8,"after"))
        expect("actual-native-max-minus-one-increment",text,0)
        record("actual-native-maximum-version-no-wrap",data()==baseline(1,84,mx,101))
        r=expect("actual-native-max-version-CHECK-rolls-prior-audit",source(insert(13)+"\n"+update(8,f"InvoiceVersion({mx})","UInt64(102)")),86,policy(["insert:add_audit","update:revise_invoice"]))
        record("actual-CHECK-not-conflict-no-overflow-or-audit",b"Check" in r.stderr and data()==baseline(1,84,mx,101) and audit()==b"0" and sessions()==b"0")
        valid=source(lookup()+"\n"+update(7,"readback","UInt64(99)")+"\n"+lookup(7,"after"))
        expect("old-native-update-profile-refuses-marked-schema",valid.replace("transaction db version plan","transaction db update plan"),pol=policy(name="update_plan"))
        expect("wrong-native-version-manifest",valid,pol=policy(name="update_plan"))
        expect("wrong-version-nominal-rejected",source(lookup()+"\n"+update(7,"UInt64(1)")+"\n"+lookup(7,"after")))
        expect("raw-SQL-version-update-rejected",valid.replace("revise_invoice,",'"UPDATE invoices",'))
        expect("native-version-plan-with-no-update-rejected",source(lookup()+"\n"+insert(),profile="version"),pol=policy(["lookup:obtain_version","insert:add_audit"]))
        expect("default-CLI-no-libpq-no-native-version",valid,exe=cli)
        expect("wrong-TLS-no-native-version",valid,cert=wrong,pol=policy(cert=wrong))
        record("all-version-approval-and-type-denials-unchanged",data()==baseline(1,84,mx,101) and audit()==b"0")
        # A separately compiled unmarked schema with a blind direct assignment
        # must still be refused by the actual persisted live version marker.
        plain=defs.replace("@version version","version").replace("expected:InvoiceVersion","new_version:InvoiceVersion").replace("UPDATE Invoice SET cents=:cents WHERE id=:id AND version=:expected","UPDATE Invoice SET cents=:cents,version=:new_version WHERE id=:id")
        blind=source(lookup()+"\n"+update(7,"InvoiceVersion(0)","UInt64(999)")+"\n"+lookup(7,"after"),profile="update",definitions=plain)
        expect("native-unmarked-blind-plan-refused-live-version-marker",blind,84,policy(name="update_plan"))
        record("actual-live-version-marker-prevents-unmarked-mutation",data()==baseline(1,84,mx,101))
        def own_child(proc):
            q=run(["ps","-eo","pid=,ppid="],timeout=3);matches=[]
            for line in q.stdout.decode().splitlines():
                fields=line.split()
                if len(fields)!=2 or fields[1]!=str(proc.pid):continue
                try:
                    path=pathlib.Path(os.readlink(f"/proc/{int(fields[0])}/exe"))
                    if path.name=="child" and path.parent.name.startswith(".xeo-db-stage-") and path.parent.parent==app:matches.append(int(fields[0]))
                except (OSError,ValueError):pass
            if len(matches)!=1:raise RuntimeError("exact own native child unavailable")
            return matches[0]
        hold="fn hold(n:InvoiceVersion)->InvoiceVersion { var i:UInt64=0 while i<UInt64(350000000) { i+=1 } return n }"
        def pause(label,text,steps,callback,status):
            proc=subprocess.Popen(prepare(text,policy(steps)),cwd=root,env=clean,stdout=subprocess.PIPE,stderr=subprocess.PIPE);stopped=None
            try:
                limit=time.monotonic()+25
                while time.monotonic()<limit and proc.poll() is None:
                    q=ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}' AND state='idle in transaction' AND query LIKE 'SELECT %invoices%'").strip()
                    if q==b"1":stopped=own_child(proc);os.kill(stopped,signal.SIGSTOP);break
                    time.sleep(.01)
                record(label+"-native-child-held-during-real-transaction",stopped is not None)
                os.kill(stopped,callback());stopped=None
                out,err=proc.communicate(timeout=25)
                if proc.returncode!=status:print(err.decode(errors="replace")[-1000:])
                record(label+"-actual-outcome",proc.returncode==status)
                return out,err
            finally:
                if stopped is not None:
                    try:os.kill(stopped,signal.SIGCONT)
                    except ProcessLookupError:pass
                if proc.poll() is None:proc.kill();proc.communicate()
        text=source(update(7,"InvoiceVersion(1)","UInt64(99)")+"\n"+lookup()+"\nlet held=hold(readback)",hold)
        def before_kill():
            record("actual-observer-old-version1-after-native-CAS2-before-COMMIT",data()==baseline(1,84,mx,101))
            return signal.SIGKILL
        _,err=pause("actual-native-child-loss-after-version-update",text,["update:revise_invoice","lookup:obtain_version"],before_kill,89)
        record("actual-native-version-child-loss-confirmed-rollback",b"rollback confirmed before any COMMIT" in err and data()==baseline(1,84,mx,101) and sessions()==b"0")
        text=source(lookup(9)+"\nlet waited=hold(readback)\n"+update(9,"waited","UInt64(99)"),hold)
        def conflict():
            record("actual-native-serializable-version-lookup-open",data()==baseline(1,84,mx,101))
            record("independent-serializable-version-update-committed",pg(db,f"BEGIN ISOLATION LEVEL SERIALIZABLE; UPDATE public.invoices SET cents=45,version=1 WHERE id='{uid(9)}'; COMMIT").returncode==0)
            return signal.SIGCONT
        _,err=pause("actual-native-version-serialization-conflict",text,["lookup:obtain_version","update:revise_invoice"],conflict,91)
        final=baseline(1,84,mx,101,1,45)
        record("actual-native-version-40001-retains-only-other-commit",b"SerializationFailure" in err and data()==final and audit()==b"0" and sessions()==b"0")
        ok(db,f"REVOKE UPDATE(version) ON public.invoices FROM {role}")
        try:expect("native-version-missing-version-grant-refused",valid,84)
        finally:ok(db,f"GRANT UPDATE(version) ON public.invoices TO {role}")
        record("actual-grant-refusal-no-mutation",data()==final)
        expect("actual-restored-native-version-CAS-commits",valid,0)
        record("actual-final-version2-cents99-no-audits-or-sessions",data()==baseline(2,99,mx,101,1,45) and audit()==b"0" and sessions()==b"0")
finally:
    if made_db:record("disposable-DB-dropped",pg("postgres","DROP DATABASE "+db+" WITH (FORCE)").returncode==0)
    if made_role:record("disposable-role-dropped",pg("postgres","DROP ROLE "+role).returncode==0)
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps({"total":len(results),"passed":sum(x["passed"] for x in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} native version CAS checks passed")
