#!/usr/bin/env python3
"""Actual dynamic same-row relational debit with strict runtime bind/readback checks."""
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
db="xeo_relational_row_"+secrets.token_hex(6);role="xeo_relational_row_role_"+secrets.token_hex(6);made_db=made_role=False
try:
    record("actual-PG17-TLS",re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\n",ok("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")) is not None)
    with tempfile.TemporaryDirectory(prefix="xeo-native-relational-row-") as tmp:
        stage=pathlib.Path(tmp);schema=stage/"billing.xeo";tracked=(root/"examples/postgresql_native_input_relational_row/billing.xeo").read_text();schema.write_text(re.split(r"(?m)^input\s+invoice\s*:",tracked,maxsplit=1)[0])
        record("compile-sealed-version-schema",run([cli,"db","generate",schema]).returncode==0)
        made_db=pg("postgres","CREATE DATABASE "+db).returncode==0;record("new-disposable-DB",made_db)
        record("actual-compiler-DDL",pg(db,file=stage/"build/billing.schema.sql").returncode==0)
        pw=secrets.token_hex(32);secret=stage/"secret";fd=os.open(secret,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:f.write(pw+"\n")
        q=pg("postgres",stdin=f"CREATE ROLE {role} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode());made_role=q.returncode==0;record("dedicated-scoped-version-role",made_role)
        mx=2**64-1
        rows={7:(42,0),8:(9,0),9:(44,mx),10:(31,0),13:(mx,0)}
        vals=",".join(f"('{uid(i)}',{c},{v})" for i,(c,v) in rows.items())
        ok(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CONNECT ON DATABASE {db} TO {role}; GRANT USAGE ON SCHEMA public TO {role}; GRANT SELECT ON public.invoices TO {role}; GRANT UPDATE(cents,version) ON public.invoices TO {role}; GRANT INSERT ON public.audit TO {role}; INSERT INTO public.invoices(id,cents,version) VALUES "+vals)
        target=stage/"cargo";b=run(["cargo","build","--release","--offline","--locked","-p","xeo-cli","--features","libpq","--target-dir",target],timeout=180)
        if b.returncode:print(b.stderr.decode(errors="replace")[-1000:])
        record("optional-native-broker-built",b.returncode==0)
        binary=target/"release/xeo";app=stage/"app";app.mkdir();src=app/"main.xeo";manifest=app/"xeo.toml";inputs=stage/"inputs"
        steps=["insert:add_audit","lookup:obtain_invoice","lookup:obtain_version","update:revise_invoice","lookup:obtain_invoice"]
        signature=["invoice:InvoiceId","audit:AuditId","amount:UInt64","message:String"]
        def policy(order=steps,cert=ca,name="input_relational_row_plan",sig=signature,native="amount:UInt64"):
            return f'[security]\ndefault="deny"\n[database.{name}]\nport={port}\ndatabase="{db}"\nrole="{role}"\nca_sha256="{hashlib.sha256(cert.read_bytes()).hexdigest()}"\nsteps={json.dumps(order)}\ninputs={json.dumps(sig)}\nnative_input="{native}"\n'
        def frame(invoice,audit,amount,msg="actual debit"):
            values=[uid(invoice),uid(audit),str(amount),msg]
            out=b"xeo-db-inputs-v1\n"
            for name,v in zip(("invoice","audit","amount","message"),values):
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
        head,sep,body=q.stdout.partition(b"xeo-db-calculation-proofs-v3\n");proof=sep+body;h=hashlib.sha256(proof).hexdigest()
        record("structural-source-proof-hash",sep and f"Source SHA-256: {hashlib.sha256(tracked.encode()).hexdigest()}".encode() in head and f"Proof evidence SHA-256: {h}".encode() in head and b"relational-affine" in proof and b"debit" in proof and b"input-row-debit\tinvoices\tid\tInvoiceId\t0\t2\tcents\tversion\t2\t3\t4\t1\t3\t2\t5" in proof)
        def data():return ok(db,"SELECT id,cents,version FROM public.invoices ORDER BY id")
        def audits():return ok(db,"SELECT id FROM public.audit ORDER BY id")
        def sessions():return ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}'").strip()
        auds=set()
        def expect_rows():return "".join(f"{uid(i)}|{c}|{v}\n" for i,(c,v) in sorted(rows.items())).encode()
        def expect_audits():return "".join(uid(i)+"\n" for i in sorted(auds)).encode()
        def consistent():return data()==expect_rows() and audits()==expect_audits() and sessions()==b"0"
        frame(7,11,10,"xeo-input-row-private-message-736; '); DROP TABLE invoices; --");q=expect("actual-dynamic-row-relational-debit",0)
        rows[7]=(32,1);auds.add(11)
        record("actual-stored-balance-debit-version-and-audit",h.encode() in q.stderr and b"actual version bind, SET and balance readback cross-checked" in q.stdout and consistent())
        record("external-message-not-in-receipt",b"xeo-input-row-private-message-736" not in q.stdout+q.stderr)
        first_plan=re.search(rb"plan SHA-256 ([0-9a-f]{64})",q.stdout+q.stderr);record("structural-plan-digest",first_plan is not None)
        for invoice,au,amount in ((8,12,10),(7,12,0)):
            frame(invoice,au,amount);q=expect("excluded-balance-or-zero-"+str(invoice),78)
            record("excluded-native-precondition-no-audit-"+str(invoice),b"rollback confirmed before any COMMIT" in q.stderr and consistent())
        frame(9,14,10);q=expect("actual-max-version-constraint-failure",86)
        record("max-version-confirmed-rollback-no-wrap",b"Check" in q.stderr and consistent())
        frame(13,12,mx);q=expect("equal-max-dynamic-debit-reuses-rolled-back-id",0)
        rows[13]=(0,1);auds.add(12)
        m=re.search(rb"plan SHA-256 ([0-9a-f]{64})",q.stdout+q.stderr)
        record("actual-equal-max-zero-and-same-structural-proof",consistent() and m is not None and m.group(1)==first_plan.group(1) and h.encode() in q.stderr)
        psql_args=[psql,"-X","-w","-h","localhost","-p",str(port),"-U","xeo_test_admin","-d",db,"-v","ON_ERROR_STOP=1","-Atq"]
        locker=subprocess.Popen(psql_args,cwd=root,env=admin,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE);proc=None
        try:
            locker.stdin.write(f"BEGIN ISOLATION LEVEL SERIALIZABLE; UPDATE public.invoices SET cents=33,version=1 WHERE id='{uid(10)}'; SELECT 'held';\n".encode());locker.stdin.flush();record("actual-competing-row-lock",locker.stdout.readline()==b"held\n")
            frame(10,15,10);proc=subprocess.Popen(prepare(),cwd=root,env=clean,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            waited=False;limit=time.monotonic()+20
            while time.monotonic()<limit and proc.poll() is None:
                q=ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}' AND state='active' AND wait_event_type='Lock' AND query LIKE 'UPDATE %invoices%'").strip()
                if q==b"1":waited=True;break
                time.sleep(.03)
            record("actual-dynamic-native-CAS-waits-after-old-observation",waited)
            record("observer-sees-no-uncommitted-debit-or-audit",data()==expect_rows() and audits()==expect_audits())
            locker.stdin.write(b"COMMIT;\n\\q\n");locker.stdin.flush();locker.communicate(timeout=10)
            _,err=proc.communicate(timeout=30)
            if proc.returncode!=91:print(err.decode(errors="replace")[-1000:])
            record("actual-serialization-conflict",proc.returncode==91 and b"SerializationFailure" in err)
        finally:
            if locker.poll() is None:locker.kill();locker.communicate()
            if proc is not None and proc.poll() is None:proc.kill();proc.communicate()
        rows[10]=(33,1);record("SSI-only-competing-commit-and-no-audit",consistent())
        frame(10,15,10);expect("explicit-reobserved-retry",0);rows[10]=(23,2);auds.add(15)
        record("actual-recovery-preserves-exact-debit",consistent())
        frame(7,16,1)
        wrong_source=tracked.replace("input invoice:InvoiceId","input invoice:InvoiceId\ninput other:InvoiceId").replace("obtain_version,input.invoice","obtain_version,input.other")
        ornamental=tracked.replace(",expected,total)",",expected,UInt64(1))")
        legacy=tracked.replace("transaction db input relational row plan","transaction db input relational plan")
        for label,bad in (("different-key-input-index",wrong_source),("ornamental-proof",ornamental),("old-relational-profile",legacy)):
            record(label+"-source-changed",bad!=tracked)
            src.write_text(bad);q=run([cli,"db","verify-plan",src]);record(label+"-offline-denial",q.returncode!=0)
            expect(label+"-broker-denial",text=bad)
        expect("wrong-native-input-signature",pol=policy(native="invoice:InvoiceId"))
        expect("wrong-TLS",cert=wrong,pol=policy(cert=wrong))
        ok(db,f"REVOKE UPDATE(version) ON public.invoices FROM {role}")
        try:expect("missing-version-column-right-denied",84)
        finally:ok(db,f"GRANT UPDATE(version) ON public.invoices TO {role}")
        record("all-denials-unchanged",consistent())
finally:
    if made_db:record("disposable-DB-dropped",pg("postgres","DROP DATABASE "+db+" WITH (FORCE)").returncode==0)
    if made_role:record("disposable-role-dropped",pg("postgres","DROP ROLE "+role).returncode==0)
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps({"total":len(results),"passed":sum(x["passed"] for x in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} native dynamic relational row checks passed")
