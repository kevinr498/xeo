#!/usr/bin/env python3
"""Actual verified two-input native calculation and both operand rollback guards."""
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
db="xeo_native_verified_pair_"+secrets.token_hex(6);role="xeo_native_verified_pair_role_"+secrets.token_hex(6);made_db=made_role=False
try:
    record("actual-PG17-TLS",re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\n",ok("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")) is not None)
    with tempfile.TemporaryDirectory(prefix="xeo-native-verified-pair-") as tmp:
        stage=pathlib.Path(tmp);schema=stage/"billing.xeo";tracked=(root/"examples/postgresql_native_verified_pair/billing.xeo").read_text()
        schema.write_text(tracked.split("fn sum(")[0])
        record("compile-sealed-schema",run([cli,"db","generate",schema]).returncode==0)
        made_db=pg("postgres","CREATE DATABASE "+db).returncode==0;record("new-disposable-DB",made_db)
        record("actual-compiler-DDL",pg(db,file=stage/"build/billing.schema.sql").returncode==0)
        pw=secrets.token_hex(32);secret=stage/"secret";fd=os.open(secret,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:f.write(pw+"\n")
        q=pg("postgres",stdin=f"CREATE ROLE {role} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode());made_role=q.returncode==0;record("dedicated-scoped-role",made_role)
        ok(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CONNECT ON DATABASE {db} TO {role}; GRANT USAGE ON SCHEMA public TO {role}; GRANT SELECT ON public.rates,public.invoices TO {role}; GRANT INSERT ON public.invoices TO {role}; INSERT INTO public.rates(id,cents) VALUES('{uid(7)}',42),('{uid(8)}',43)")
        target=stage/"cargo";b=run(["cargo","build","--release","--offline","--locked","-p","xeo-cli","--features","libpq","--target-dir",target],timeout=180)
        if b.returncode:print(b.stderr.decode(errors="replace")[-1000:])
        record("optional-native-broker-built",b.returncode==0)
        binary=target/"release/xeo";app=stage/"app";app.mkdir();src=app/"main.xeo";manifest=app/"xeo.toml"
        steps=["insert:add_invoice","lookup:obtain_rate","lookup:obtain_rate","insert:add_invoice"]
        def policy(order=steps,cert=ca,name="verified_plan"):
            return f'[security]\ndefault="deny"\n[database.{name}]\nport={port}\ndatabase="{db}"\nrole="{role}"\nca_sha256="{hashlib.sha256(cert.read_bytes()).hexdigest()}"\nsteps={json.dumps(order)}\n'
        def prepare(text,pol=None,cert=ca,exe=binary,sec=secret):
            src.write_text(text);manifest.write_text(policy() if pol is None else pol);return [str(x) for x in (exe,"db","run",src,"--ca",cert,"--secret-file",sec)]
        def expect(label,text,status=None,pol=None,cert=ca,exe=binary,sec=secret):
            r=run(prepare(text,pol,cert,exe,sec),timeout=65)
            if (status is not None and r.returncode!=status) or (status is None and r.returncode==0):print("unexpected status",r.returncode,r.stderr.decode(errors="replace")[-800:])
            record(label,r.returncode==status if status is not None else r.returncode!=0)
            return r
        def evidence(label,text,exe=cli):
            src.write_text(text);r=run([exe,"db","verify-plan",src]);record(label+"-offline-pass",r.returncode==0)
            head,sep,body=r.stdout.partition(b"xeo-db-calculation-proofs-v1\n");canonical=sep+body
            h=hashlib.sha256(canonical).hexdigest();source=hashlib.sha256(text.encode()).hexdigest()
            record(label+"-exact-source-and-evidence-sha",bool(sep) and f"Source SHA-256: {source}".encode() in head and f"Proof evidence SHA-256: {h}".encode() in head and f"source.sha256={source}\n".encode() in canonical)
            record(label+"-explicit-typed-IR-boundary",b"model=checked-typed-ir" in canonical and b"no database connection or native compiler correctness proof" in head)
            return h,canonical
        h,proof=evidence("tracked",tracked)
        h2,proof2=evidence("optional",tracked,binary);record("default-and-optional-identical-evidence",h==h2 and proof==proof2)
        h3,_=evidence("changed-source",tracked+"\n");record("source-change-invalidates-evidence-digest",h!=h3)
        def data():return ok(db,"SELECT id,cents FROM public.invoices ORDER BY id")
        def sessions():return ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}'").strip()
        baseline=f"{uid(11)}|1\n{uid(12)}|85\n".encode()
        r=expect("actual-verified-native-plan-commits",tracked,0)
        record("broker-evidence-matches-offline-and-actual-native-result",h.encode() in r.stderr and data()==baseline and sessions()==b"0")
        # Independently check the exact two-input affine admitted box and output.
        record("two-operand-proof-domain-and-result-extrema",b"first:UInt64,second:UInt64" in proof and proof.count(b"0:9223372036854775807:9223372036854775808")==2 and b"0:18446744073709551614" in proof)
        psql_args=[psql,"-X","-w","-h","localhost","-p",str(port),"-U","xeo_test_admin","-d",db,"-v","ON_ERROR_STOP=1","-Atq"]
        def gate(which,first,second):
            excluded=tracked.replace(uid(11),uid(first)).replace(uid(12),uid(second))
            ok(db,f"UPDATE public.rates SET cents=CASE WHEN id='{uid(which)}' THEN {2**63} ELSE 42 END")
            locker=subprocess.Popen(psql_args,cwd=root,env=admin,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE);proc=None
            try:
                locker.stdin.write(b"BEGIN; LOCK TABLE public.rates IN ACCESS EXCLUSIVE MODE; SELECT 'held';\n");locker.stdin.flush()
                record("admin-lock-held-"+str(which),locker.stdout.readline()==b"held\n")
                proc=subprocess.Popen(prepare(excluded),cwd=root,env=clean,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                waited=False;limit=time.monotonic()+15
                while time.monotonic()<limit and proc.poll() is None:
                    q=ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}' AND state='active' AND wait_event_type='Lock' AND query LIKE 'SELECT %rates%'").strip()
                    if q==b"1":waited=True;break
                    time.sleep(.03)
                record("actual-lookup-wait-after-prior-insert-"+str(which),waited)
                record("independent-observer-no-uncommitted-invoice-"+str(which),data()==baseline)
                locker.stdin.write(b"ROLLBACK;\n\\q\n");locker.stdin.flush();locker.communicate(timeout=10)
                out,err=proc.communicate(timeout=30)
                if proc.returncode!=78:print(err.decode(errors="replace")[-1000:])
                record("real-excluded-operand-precondition-status78-"+str(which),proc.returncode==78)
                record("confirmed-rollback-no-retry-"+str(which),b"rollback confirmed before any COMMIT" in err and b"no automatic retry" in err and data()==baseline and sessions()==b"0")
            finally:
                if locker.poll() is None:locker.kill();locker.communicate()
                if proc is not None and proc.poll() is None:proc.kill();proc.communicate()
            return excluded
        excluded1=gate(7,13,14)
        excluded2=gate(8,15,16)
        ok(db,f"UPDATE public.rates SET cents={2**63-1}")
        expect("actual-admitted-maximum-both-operands-native-commit",excluded1,0)
        final=baseline+f"{uid(13)}|1\n{uid(14)}|{2**64-2}\n".encode()
        record("exact-max-domain-result-and-reuse-of-rolled-back-IDs",data()==final and sessions()==b"0")
        ok(db,f"UPDATE public.rates SET cents=CASE WHEN id='{uid(7)}' THEN 7 ELSE 11 END")
        expect("actual-distinct-two-operand-data-flow",excluded2,0)
        final+=f"{uid(15)}|1\n{uid(16)}|18\n".encode()
        record("both-distinct-inputs-used-and-no-sessions",data()==final and sessions()==b"0")
        # Invalid contracts must fail before even attempting secret acquisition.
        unchecked=tracked.replace("    ensures result==first+second\n","")
        false=tracked.replace("ensures result==first+second","ensures result==first")
        vacuous=tracked.replace("requires first<=9223372036854775807 && second<=9223372036854775807","requires first<0")
        unsupported=tracked.replace("return first+second","return first*second")
        unused=tracked.replace("let total=sum(first,second)","let total=first")
        old=tracked.replace("transaction db verified plan","transaction db plan")
        for label,bad in [("unchecked",unchecked),("false",false),("vacuous",vacuous),("unsupported",unsupported),("unused",unused),("legacy-profile",old)]:
            src.write_text(bad);report=run([cli,"db","verify-plan",src])
            record(label+"-offline-denial",report.returncode!=0 and b"Proof evidence SHA-256:" not in report.stdout)
            expect(label+"-broker-denial",bad,sec=stage/"nonexistent")
        expect("wrong-profile-manifest",tracked,pol=policy(name="plan"))
        expect("wrong-order-manifest",tracked,pol=policy(order=steps[::-1][:2]+steps[:1]+["lookup:obtain_rate"]))
        expect("default-CLI-no-libpq",tracked,exe=cli)
        expect("wrong-TLS-CA",tracked,cert=wrong,pol=policy(cert=wrong))
        record("all-denials-no-data-mutation-no-sessions",data()==final and sessions()==b"0")
finally:
    if made_db:record("disposable-DB-dropped",pg("postgres","DROP DATABASE "+db+" WITH (FORCE)").returncode==0)
    if made_role:record("disposable-role-dropped",pg("postgres","DROP ROLE "+role).returncode==0)
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps({"total":len(results),"passed":sum(x["passed"] for x in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} verified pair calculation checks passed")
