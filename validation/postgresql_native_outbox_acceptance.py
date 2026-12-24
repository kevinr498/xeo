#!/usr/bin/env python3
"""Actual native outbox producer; separate host broker, no external effects."""
import argparse,hashlib,json,os,pathlib,re,secrets,signal,subprocess,tempfile,time,uuid
ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True);ap.add_argument("--report",type=pathlib.Path,required=True);a=ap.parse_args()
root=pathlib.Path(__file__).resolve().parents[1];cli=a.compiler.resolve();results=[]
def record(label,cond):
    results.append({"test":label,"passed":bool(cond)});print("PASS" if cond else "FAIL",label,flush=True)
    if not cond:raise RuntimeError(label)
if os.environ.get("XEO_TEST_PG_TLS_DISPOSABLE")!="1":raise SystemExit("explicit disposable local PostgreSQL TLS fixture required")
psql=pathlib.Path(os.environ["XEO_TEST_PSQL"]).resolve(strict=True);ca=pathlib.Path(os.environ["XEO_TEST_PG_TLS_CA"]).resolve(strict=True);wrong_ca=pathlib.Path(os.environ["XEO_TEST_PG_TLS_WRONG_CA"]).resolve(strict=True);pf=pathlib.Path(os.environ["XEO_TEST_PG_TLS_ADMIN_PGPASS"]).resolve(strict=True)
port=int(os.environ.get("XEO_TEST_PG_MIGRATION_PORT","55433"));assert port in (55433,55434)
clean={k:v for k,v in os.environ.items() if not k.startswith("PG")}
admin=dict(clean,PGPASSFILE=str(pf),PGSSLMODE="verify-full",PGSSLROOTCERT=str(ca),PGCHANNELBINDING="require",PGREQUIREAUTH="scram-sha-256")
def run(args,env=clean,stdin=None,timeout=90):
    return subprocess.run([str(x) for x in args],cwd=root,env=env,input=stdin,capture_output=True,timeout=timeout)
def pg(db,sql=None,file=None,stdin=None,role="xeo_test_admin",env=admin):
    args=[psql,"-X","-w","-h","localhost","-p",str(port),"-U",role,"-d",db,"-v","ON_ERROR_STOP=1","-Atq"]
    return run(args+(["-f",file] if file else ["-c",sql] if sql else []),env,stdin,timeout=20)
def ok(db,sql):
    q=pg(db,sql)
    if q.returncode:raise RuntimeError("fixture query error:"+q.stderr.decode(errors="replace")[-300:])
    return q.stdout
def uid(n):return str(uuid.UUID(bytes=bytes([n])*16))
db="xeo_native_outbox_"+secrets.token_hex(6);role="xeo_native_outbox_app_"+secrets.token_hex(6);made_db=made_role=made_v8_db=False
v8_db="xeo_native_delivery_"+secrets.token_hex(6)
try:
    record("actual-PG17-TLS",re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\n",ok("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")) is not None)
    with tempfile.TemporaryDirectory(prefix="xeo-native-outbox-") as tmp:
        stage=pathlib.Path(tmp);schema=stage/"billing.xeo";defs=(root/"examples/postgresql_outbox/billing.xeo").read_text();schema.write_text(defs)
        record("compile-schema-only-outbox",run([cli,"db","generate",schema]).returncode==0)
        made_db=pg("postgres","CREATE DATABASE "+db).returncode==0;record("disposable-db-created",made_db)
        record("actual-compiler-DDL-applied",pg(db,file=stage/"build/billing.schema.sql").returncode==0)
        pw=secrets.token_hex(32);secret=stage/"secret";fd=os.open(secret,os.O_APPEND|os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:f.write(pw+"\n")
        rr=pg("postgres",stdin=f"CREATE ROLE {role} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode());made_role=rr.returncode==0;record("dedicated-producer-role",made_role)
        ok(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CONNECT ON DATABASE {db} TO {role}; GRANT USAGE ON SCHEMA public TO {role}; GRANT SELECT,INSERT ON public.invoices TO {role}; GRANT INSERT ON public.outbox_events TO {role}")
        target=stage/"cargo";b=run(["cargo","build","--release","--offline","--locked","-p","xeo-cli","--features","libpq","--target-dir",target],timeout=180)
        if b.returncode:print(b.stderr.decode(errors="replace")[-1000:])
        record("actual-native-broker-built",b.returncode==0)
        binary=target/"release/xeo";app=stage/"app";app.mkdir();src=app/"main.xeo";manifest=app/"xeo.toml"
        payload="invoice z'; DROP TABLE invoices; --"
        def source(invoice,event,key,cents=84,extra="",calc="",defs_text=defs,profile="outbox"):
            return defs_text+f'''\n{calc}\nfn main(){{transaction db {profile} plan {{
                db.insert(add_invoice,InvoiceId("{uid(invoice)}"),UInt64({cents}))
                {extra}
                db.enqueue(publish_invoice,EventId("{uid(event)}"),EventKey("{uid(key)}"),String("invoice.created"),String({json.dumps(payload)}))
            }}}}\n'''
        steps=["insert:add_invoice","enqueue:publish_invoice"]
        with_lookup=["insert:add_invoice","lookup:obtain_invoice","enqueue:publish_invoice"]
        def policy(ordered=steps,cert=ca,name="outbox_plan"):
            return f'[security]\ndefault="deny"\n[database.{name}]\nport={port}\ndatabase="{db}"\nrole="{role}"\nca_sha256="{hashlib.sha256(cert.read_bytes()).hexdigest()}"\nsteps={json.dumps(ordered)}\n'
        def prepare(text,pol=None,cert=ca,exe=binary):
            src.write_text(text);manifest.write_text(policy() if pol is None else pol);return [str(x) for x in (exe,"db","run",src,"--ca",cert,"--secret-file",secret)]
        def expected(label,text,status=None,pol=None,cert=ca,exe=binary):
            r=run(prepare(text,pol,cert,exe),timeout=60)
            if (status is not None and r.returncode!=status) or (status is None and r.returncode==0):print("unexpected native status",r.returncode,r.stdout.decode(errors="replace")[-250:],r.stderr.decode(errors="replace")[-700:])
            record(label,r.returncode==status if status is not None else r.returncode!=0)
            return r
        def counts():return ok(db,"SELECT (SELECT count(*) FROM public.invoices),(SELECT count(*) FROM public.outbox_events)").strip()
        def sessions():return ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}'").strip()
        tracked=(root/"examples/postgresql_native_outbox/billing.xeo").read_text()
        tracked_steps=["insert:add_invoice","lookup:obtain_invoice","insert:add_invoice","enqueue:publish_invoice"]
        r=expected("actual-native-v9-tracked-source-commits-business-and-outbox",tracked,0,policy(tracked_steps))
        record("native-receipt-explicit-business-and-enqueue-count",b"business inserts 2" in r.stdout and b"enqueued 1" in r.stdout and b"lookups 1" in r.stdout)
        record("native-actual-read-own-write-and-computed-second-business-row",ok(db,"SELECT cents FROM public.invoices ORDER BY id").strip()==b"42\n84")
        record("exact-bound-payload-and-three-actual-rows",counts()==b"2|1" and ok(db,f"SELECT id,idempotency_key,topic,payload FROM public.outbox_events WHERE id='{uid(21)}'").strip()==f"{uid(21)}|{uid(31)}|invoice.created|invoice x'; DROP TABLE invoices; --".encode())
        r=expected("native-duplicate-event-id-rollback",source(13,21,32),86);record("event-ID-unique-failure-is-enqueue-stage",b"Unique" in r.stderr and b"Enqueue" in r.stderr)
        r=expected("native-duplicate-idempotency-key-rollback",source(14,22,31),86);record("event-key-unique-failure-is-enqueue-stage",b"Unique" in r.stderr and b"Enqueue" in r.stderr)
        record("duplicate-attempts-no-business-rows",counts()==b"2|1" and sessions()==b"0")
        invalid=source(14,23,33)
        expected("old-ordinary-profile-refused",invalid,pol=policy(name="plan"))
        expected("marked-schema-unmarked-transaction-denied",invalid.replace("transaction db outbox plan","transaction db plan"))
        expected("manifest-missing-enqueue-denied",invalid,pol=policy(["insert:add_invoice"]))
        expected("manifest-wrong-order-denied",invalid,pol=policy(steps[::-1]))
        expected("without-final-enqueue-denied",invalid[:invalid.index("db.enqueue")]+ " } }")
        expected("wrong-nominal-event-key-type-denied",invalid.replace("EventKey(","EventId("))
        expected("raw-SQL-enqueue-denied",invalid.replace("publish_invoice,",'"INSERT INTO outbox_events",'))
        expected("ordinary-db-insert-of-enqueue-denied",invalid.replace("db.enqueue","db.insert"))
        line=next(l for l in invalid.splitlines() if "db.enqueue" in l)
        expected("extra-final-enqueue-denied",invalid.replace(line,line+"\n"+line))
        expected("extra-action-after-enqueue-denied",invalid.replace(line,line+f'\n db.insert(add_invoice,InvoiceId("{uid(70)}"),UInt64(1))'))
        expected("default-no-libpq-cannot-execute-native-outbox",invalid,exe=cli)
        expected("wrong-TLS-CA-no-application-work",invalid,cert=wrong_ca,pol=policy(cert=wrong_ca))
        record("all-compile/manifest/CA-denials-no-mutation",counts()==b"2|1" and sessions()==b"0")
        # Actual native arithmetic trap after a real successful insert but before final enqueue.
        calc="fn twice(n:UInt64)->UInt64 { return n+n }"
        extra=f'let read_back=db.lookupRequired(obtain_invoice,InvoiceId("{uid(15)}"))\n let trap=twice(read_back)'
        r=expected("late-native-overflow-before-enqueue-rollback",source(15,24,34,2**63,extra,calc),70,policy(with_lookup))
        record("native-overflow-confirmed-rollback",b"rollback confirmed before any COMMIT" in r.stderr and counts()==b"2|1" and sessions()==b"0")
        def own_child(proc):
            p=run(["ps","-eo","pid=,ppid="],timeout=3)
            matches=[]
            for ln in p.stdout.decode().splitlines():
                fields=ln.split()
                if len(fields)!=2 or fields[1]!=str(proc.pid):continue
                try:
                    path=pathlib.Path(os.readlink(f"/proc/{int(fields[0])}/exe"))
                    if path.name=="child" and path.parent.name.startswith(".xeo-db-stage-") and path.parent.parent==app:matches.append(int(fields[0]))
                except (OSError,ValueError):pass
            if len(matches)!=1:raise RuntimeError("exact owned native child unavailable")
            return matches[0]
        def pause_case(i,e,k,kill,n,m):
            calc="fn hold(n:UInt64)->UInt64 { var i:UInt64=0 while i<UInt64(350000000) { i+=1 } return n }"
            extra=f'let read_back=db.lookupRequired(obtain_invoice,InvoiceId("{uid(i)}"))\n let paused=hold(read_back)'
            proc=subprocess.Popen(prepare(source(i,e,k,84,extra,calc),policy(with_lookup)),cwd=root,env=clean,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            stopped=None
            try:
                limit=time.monotonic()+20
                while time.monotonic()<limit and proc.poll() is None:
                    active=ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}' AND application_name='xeo-experimental-transaction-plan' AND state='idle in transaction' AND query LIKE 'SELECT %invoices%'").strip()
                    if active==b"1":
                        stopped=own_child(proc);os.kill(stopped,signal.SIGSTOP);break
                    time.sleep(.01)
                record("actual-native-child-paused-before-final-enqueue-"+str(kill),stopped is not None)
                record("independent-observer-uncommitted-native-write-hidden-"+str(kill),counts()==f"{n}|{m}".encode())
                os.kill(stopped,signal.SIGKILL if kill else signal.SIGCONT);stopped=None
                out,err=proc.communicate(timeout=25)
                record("actual-native-child-outcome-"+str(kill),proc.returncode==(89 if kill else 0))
                if kill:record("native-child-loss-confirmed-before-commit",b"rollback confirmed before any COMMIT" in err)
            finally:
                if stopped is not None:
                    try:os.kill(stopped,signal.SIGCONT)
                    except ProcessLookupError:pass
                if proc.poll() is None:proc.kill();proc.communicate()
        pause_case(16,25,35,False,2,1)
        record("actual-resumed-native-scope-commits-both",counts()==b"3|2")
        pause_case(17,26,36,True,3,2)
        record("actual-native-child-loss-leaves-no-business-or-event-row",counts()==b"3|2" and sessions()==b"0")
        # Hold a conflicting outbox identity in a separate *uncommitted*
        # trusted admin transaction. Pause exact native child while its broker
        # waits on final INSERT; release admin transaction, let broker finish
        # both statements, then kill child before it can request COMMIT.
        cmd=[str(x) for x in (psql,"-X","-w","-h","localhost","-p",port,"-U","xeo_test_admin","-d",db,"-v","ON_ERROR_STOP=1","-Atq")]
        blocker=subprocess.Popen(cmd,cwd=root,env=admin,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        native=None;child=None
        try:
            blocker.stdin.write(f"BEGIN; INSERT INTO public.outbox_events(id,idempotency_key,topic,payload) VALUES('{uid(29)}','{uid(99)}','fixture-lock','temporary');\n".encode());blocker.stdin.flush()
            limit=time.monotonic()+4;held=False
            while time.monotonic()<limit:
                q=ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='xeo_test_admin' AND pid<>pg_backend_pid() AND state='idle in transaction' AND query LIKE '%fixture-lock%'").strip()
                if q==b"1":held=True;break
                time.sleep(.03)
            record("actual-conflicting-uncommitted-event-held-by-observer",held)
            native=subprocess.Popen(prepare(source(29,29,39)),cwd=root,env=clean,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            limit=time.monotonic()+10;waiting=False
            while time.monotonic()<limit and native.poll() is None:
                q=ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}' AND application_name='xeo-experimental-transaction-plan' AND wait_event_type='Lock' AND query LIKE 'INSERT INTO %outbox_events%'").strip()
                if q==b"1":waiting=True;child=own_child(native);os.kill(child,signal.SIGSTOP);break
                time.sleep(.02)
            record("actual-native-final-enqueue-blocked-on-conflicting-event",waiting)
            blocker.stdin.write(b"ROLLBACK;\n\\q\n");blocker.stdin.flush();blocker.communicate(timeout=5)
            limit=time.monotonic()+5;both=False
            while time.monotonic()<limit and native.poll() is None:
                q=ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}' AND application_name='xeo-experimental-transaction-plan' AND state='idle in transaction' AND query LIKE 'INSERT INTO %outbox_events%'").strip()
                if q==b"1":both=True;break
                time.sleep(.02)
            record("actual-native-broker-final-enqueue-completed-before-COMMIT",both)
            record("independent-observer-sees-neither-new-business-nor-event-row",counts()==b"3|2")
            os.kill(child,signal.SIGKILL);child=None
            out,err=native.communicate(timeout=20)
            record("actual-native-loss-after-both-statements-confirmed-rollback",native.returncode==89 and b"rollback confirmed before any COMMIT" in err and counts()==b"3|2" and sessions()==b"0")
            expected("actual-native-explicit-key-reuse-after-child-loss",source(29,29,39),0)
            record("actual-recovery-commits-business-and-event-once",counts()==b"4|3")
        finally:
            if child is not None:
                try:os.kill(child,signal.SIGCONT)
                except ProcessLookupError:pass
            if native is not None and native.poll() is None:native.kill();native.communicate()
            if blocker.poll() is None:
                blocker.kill();blocker.communicate()
        record("no-residual-native-producer-sessions",sessions()==b"0")
        # Compiler marked v8 is still producer-only. Fresh separate database;
        # no ledger rights or native dispatcher capability.
        old_db=db
        v8=stage/"billing-v8.xeo";v8defs=(root/"examples/postgresql_outbox_delivery/billing.xeo").read_text();v8.write_text(v8defs)
        record("compile-v8-delivery-schema",run([cli,"db","generate",v8]).returncode==0)
        made_v8_db=pg("postgres","CREATE DATABASE "+v8_db).returncode==0
        record("separate-v8-fixture-created",made_v8_db)
        db=v8_db
        try:
            record("actual-v8-generated-DDL-applied",pg(db,file=stage/"build/billing-v8.schema.sql").returncode==0)
            ok(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CONNECT ON DATABASE {db} TO {role}; GRANT USAGE ON SCHEMA public TO {role}; GRANT SELECT,INSERT ON public.invoices TO {role}; GRANT INSERT ON public.outbox_events TO {role}")
            expected("v7-native-producer-refuses-live-v8-ledger",source(18,27,37),84)
            record("v7-cannot-operate-on-unapproved-live-ledger",counts()==b"0|0")
            expected("actual-native-v9-opted-in-v8-producer-commits",source(19,28,38,defs_text=v8defs),0)
            record("native-v8-producer-does-not-claim-or-dispatch",counts()==b"1|1" and ok(db,"SELECT count(*) FROM public.outbox_delivery").strip()==b"0" and sessions()==b"0")
        finally:db=old_db

finally:
    if made_v8_db:record("disposable-v8-db-dropped",pg("postgres","DROP DATABASE "+v8_db+" WITH (FORCE)").returncode==0)
    if made_db:record("disposable-db-dropped",pg("postgres","DROP DATABASE "+db+" WITH (FORCE)").returncode==0)
    if made_role:record("disposable-role-dropped",pg("postgres","DROP ROLE "+role).returncode==0)
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps({"total":len(results),"passed":sum(x["passed"] for x in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} native outbox checks passed")
