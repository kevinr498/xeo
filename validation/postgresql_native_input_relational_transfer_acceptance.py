#!/usr/bin/env python3
"""Actual dynamic two-row conservation with verified debit/credit and runtime crosschecks."""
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
db="xeo_dynamic_transfer_"+secrets.token_hex(6);role="xeo_dynamic_transfer_role_"+secrets.token_hex(6);made_db=made_role=False
try:
    record("actual-PG17-TLS",re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\n",ok("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")) is not None)
    with tempfile.TemporaryDirectory(prefix="xeo-native-dynamic-transfer-") as tmp:
        stage=pathlib.Path(tmp);schema=stage/"billing.xeo";tracked=(root/"examples/postgresql_native_input_relational_transfer/billing.xeo").read_text();schema.write_text(re.split(r"(?m)^input\s+from\s*:",tracked,maxsplit=1)[0])
        record("compile-sealed-version-schema",run([cli,"db","generate",schema]).returncode==0)
        made_db=pg("postgres","CREATE DATABASE "+db).returncode==0;record("new-disposable-DB",made_db)
        record("actual-compiler-DDL",pg(db,file=stage/"build/billing.schema.sql").returncode==0)
        pw=secrets.token_hex(32);secret=stage/"secret";fd=os.open(secret,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:f.write(pw+"\n")
        q=pg("postgres",stdin=f"CREATE ROLE {role} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode());made_role=q.returncode==0;record("dedicated-scoped-version-role",made_role)
        mx=2**64-1
        rows={7:(42,0),8:(58,0),9:(42,0),10:(mx,0),13:(mx-5,0),14:(20,0),17:(42,0),18:(58,0),19:(42,0),20:(58,mx),25:(9,0),26:(58,0)}
        vals=",".join(f"('{uid(i)}',{c},{v})" for i,(c,v) in rows.items())
        ok(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CONNECT ON DATABASE {db} TO {role}; GRANT USAGE ON SCHEMA public TO {role}; GRANT SELECT ON public.invoices TO {role}; GRANT UPDATE(cents,version) ON public.invoices TO {role}; GRANT INSERT ON public.audit TO {role}; INSERT INTO public.invoices(id,cents,version) VALUES "+vals)
        target=stage/"cargo";b=run(["cargo","build","--release","--offline","--locked","-p","xeo-cli","--features","libpq","--target-dir",target],timeout=180)
        if b.returncode:print(b.stderr.decode(errors="replace")[-1000:])
        record("optional-native-broker-built",b.returncode==0)
        binary=target/"release/xeo";app=stage/"app";app.mkdir();src=app/"main.xeo";manifest=app/"xeo.toml";inputs=stage/"inputs"
        steps=["insert:add_audit","lookup:obtain_invoice","lookup:obtain_version","lookup:obtain_invoice","lookup:obtain_version","update:revise_invoice","update:revise_invoice","lookup:obtain_invoice","lookup:obtain_invoice"]
        signature=["from:InvoiceId","to:InvoiceId","audit:AuditId","amount:UInt64","message:String"]
        def policy(order=steps,cert=ca,name="input_relational_transfer_plan",sig=signature,native="amount:UInt64"):
            return f'[security]\ndefault="deny"\n[database.{name}]\nport={port}\ndatabase="{db}"\nrole="{role}"\nca_sha256="{hashlib.sha256(cert.read_bytes()).hexdigest()}"\nsteps={json.dumps(order)}\ninputs={json.dumps(sig)}\nnative_input="{native}"\n'
        def frame(a,b,au,amount,msg="actual transfer"):
            out=b"xeo-db-inputs-v1\n"
            for name,v in zip(("from","to","audit","amount","message"),(uid(a),uid(b),uid(au),str(amount),msg)):
                vv=v.encode();out+=name.encode()+b"\t"+str(len(vv)).encode()+b"\n"+vv+b"\n"
            inputs.write_bytes(out);inputs.chmod(0o600)
        def prepare(text=tracked,pol=None,cert=ca,exe=binary,sec=secret):
            src.write_text(text);manifest.write_text(policy() if pol is None else pol);return [str(x) for x in (exe,"db","run",src,"--ca",cert,"--secret-file",sec,"--inputs",inputs)]
        def expect(label,status=None,**kw):
            r=run(prepare(**kw),timeout=65)
            if (status is not None and r.returncode!=status) or (status is None and r.returncode==0):print("unexpected status",r.returncode,r.stderr.decode(errors="replace")[-600:])
            record(label,r.returncode==status if status is not None else r.returncode!=0)
            return r
        src.write_text(tracked);q=run([cli,"db","verify-plan",src]);record("offline-proof-without-input-file",q.returncode==0 and not inputs.exists())
        head,sep,body=q.stdout.partition(b"xeo-db-calculation-proofs-v4\n");proof=sep+body;h=hashlib.sha256(proof).hexdigest()
        record("structural-source-proof-digest-and-composed-evidence",bool(sep) and f"Source SHA-256: {hashlib.sha256(tracked.encode()).hexdigest()}".encode() in head and f"Proof evidence SHA-256: {h}".encode() in head and b"relational-affine\tdebit" in proof and b"sum-relational-affine\tcredit" in proof and b"input-row-transfer-leg\tdebit\tinvoices\tid\tInvoiceId\t0\t3\tcents\tversion\t2\t3\t6\t1\t3\t2\t8\n" in proof and b"input-row-transfer-leg\tcredit\tinvoices\tid\tInvoiceId\t1\t3\tcents\tversion\t4\t5\t7\t1\t3\t2\t9\n" in proof and b"input-row-transfer-conservation\t0:0:0\t0\n" in proof)
        def data():return ok(db,"SELECT id,cents,version FROM public.invoices ORDER BY id")
        def audits():return ok(db,"SELECT id FROM public.audit ORDER BY id")
        def sessions():return ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}'").strip()
        auds=set()
        def expect_rows():return "".join(f"{uid(i)}|{c}|{v}\n" for i,(c,v) in sorted(rows.items())).encode()
        def expect_audits():return "".join(uid(i)+"\n" for i in sorted(auds)).encode()
        def consistent():return data()==expect_rows() and audits()==expect_audits() and sessions()==b"0"
        frame(7,8,11,10,"xeo-dynamic-transfer-private-message-736; '); DROP TABLE invoices; --");q=expect("actual-dynamic-stored-row-transfer",0)
        rows[7]=(32,1);rows[8]=(68,1);auds.add(11)
        record("actual-balance-conservation-both-versions-audit",h.encode() in q.stderr and consistent() and rows[7][0]+rows[8][0]==100)
        record("external-message-not-in-receipt",b"xeo-dynamic-transfer-private-message-736" not in q.stdout+q.stderr)
        first_plan=re.search(rb"plan SHA-256 ([0-9a-f]{64})",q.stdout+q.stderr);record("structural-plan-digest",first_plan is not None)
        frame(9,10,21,10);q=expect("late-credit-overflow-native-gate",78)
        record("late-second-gate-rollback-first-debit-and-audit",b"rollback confirmed before any COMMIT" in q.stderr and consistent())
        frame(25,26,22,10);q=expect("first-debit-insufficient-gate",78)
        record("insufficient-first-gate-no-mutation",b"rollback confirmed before any COMMIT" in q.stderr and consistent())
        frame(7,8,22,0);q=expect("zero-amount-gate",78)
        record("zero-debit-rejected-and-audit-rollback",b"rollback confirmed before any COMMIT" in q.stderr and consistent())
        frame(19,20,23,10);q=expect("second-max-version-constraint-rollback",86)
        record("second-constraint-rolls-back-earlier-debit",b"Check" in q.stderr and consistent())
        frame(13,14,24,10);q=expect("actual-dynamic-aggregate-above-UInt64",0)
        rows[13]=(mx-15,1);rows[14]=(30,1);auds.add(24)
        m=re.search(rb"plan SHA-256 ([0-9a-f]{64})",q.stdout+q.stderr)
        record("actual-wide-total-equality-same-structural-proof",consistent() and rows[13][0]+rows[14][0]==mx+15 and m is not None and m.group(1)==first_plan.group(1) and h.encode() in q.stderr)
        frame(7,7,28,1);q=expect("same-actual-key-rejected-before-secret",1,sec=stage/"no-secret")
        record("explicit-same-key-redacted-preflight-denial",b"transfer input row keys must be distinct" in q.stderr and consistent())
        psql_args=[psql,"-X","-w","-h","localhost","-p",str(port),"-U","xeo_test_admin","-d",db,"-v","ON_ERROR_STOP=1","-Atq"]
        locker=subprocess.Popen(psql_args,cwd=root,env=admin,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE);proc=None
        try:
            locker.stdin.write(f"BEGIN ISOLATION LEVEL SERIALIZABLE; UPDATE public.invoices SET cents=59,version=1 WHERE id='{uid(18)}'; SELECT 'held';\n".encode());locker.stdin.flush();record("actual-competing-recipient-lock",locker.stdout.readline()==b"held\n")
            frame(17,18,27,10);proc=subprocess.Popen(prepare(),cwd=root,env=clean,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            waited=False;limit=time.monotonic()+20
            while time.monotonic()<limit and proc.poll() is None:
                q=ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}' AND state='active' AND wait_event_type='Lock' AND query LIKE 'UPDATE %invoices%'").strip()
                if q==b"1":waited=True;break
                time.sleep(.03)
            record("actual-second-CAS-waits-after-first-debit",waited)
            record("observer-no-partial-debit-or-audit",data()==expect_rows() and audits()==expect_audits())
            locker.stdin.write(b"COMMIT;\n\\q\n");locker.stdin.flush();locker.communicate(timeout=10)
            _,err=proc.communicate(timeout=30)
            if proc.returncode!=91:print(err.decode(errors="replace")[-1000:])
            record("actual-second-CAS-serialization-failure",proc.returncode==91 and b"SerializationFailure" in err)
        finally:
            if locker.poll() is None:locker.kill();locker.communicate()
            if proc is not None and proc.poll() is None:proc.kill();proc.communicate()
        rows[18]=(59,1);record("only-competing-writer-commit-first-debit-rolled-back",consistent())
        frame(17,18,27,10);expect("explicit-reobserved-retry",0);rows[17]=(32,1);rows[18]=(69,2);auds.add(27)
        record("actual-recovery-conserves-new-total",consistent() and rows[17][0]+rows[18][0]==101)
        frame(7,8,28,1)
        invalids=[("wrong-version-key",tracked.replace("obtain_version,input.to","obtain_version,input.from")),("wrong-final-readback",tracked.replace("let savedB=db.lookupRequired(obtain_invoice,input.to)","let savedB=db.lookupRequired(obtain_invoice,input.from)")),("nonconserving-credit",tracked.replace("balance+amount","balance+amount-1")),("old-profile",tracked.replace("transaction db input relational transfer plan","transaction db input relational row plan"))]
        for label,bad in invalids:
            record(label+"-source-changed",bad!=tracked)
            src.write_text(bad);q=run([cli,"db","verify-plan",src]);record(label+"-offline-denial",q.returncode!=0)
            expect(label+"-broker-denial",text=bad,sec=stage/"no-secret")
        expect("wrong-native-import-signature",pol=policy(native="from:InvoiceId"))
        expect("wrong-TLS",cert=wrong,pol=policy(cert=wrong))
        ok(db,f"REVOKE UPDATE(version) ON public.invoices FROM {role}")
        try:expect("missing-version-column-right-denied",84)
        finally:ok(db,f"GRANT UPDATE(version) ON public.invoices TO {role}")
        record("all-denials-unchanged",consistent())
finally:
    if made_db:record("disposable-DB-dropped",pg("postgres","DROP DATABASE "+db+" WITH (FORCE)").returncode==0)
    if made_role:record("disposable-role-dropped",pg("postgres","DROP ROLE "+role).returncode==0)
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps({"total":len(results),"passed":sum(x["passed"] for x in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} verified dynamic transfer checks passed")
