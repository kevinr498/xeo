#!/usr/bin/env python3
"""Actual strict same-row provenance verified CAS with rollback and SSI."""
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
db="xeo_verified_row_"+secrets.token_hex(6);role="xeo_verified_row_role_"+secrets.token_hex(6);made_db=made_role=False
try:
    record("actual-PG17-TLS",re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\n",ok("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")) is not None)
    with tempfile.TemporaryDirectory(prefix="xeo-verified-row-") as tmp:
        stage=pathlib.Path(tmp);schema=stage/"billing.xeo";defs=(root/"examples/postgresql_version/billing.xeo").read_text();schema.write_text(defs)
        record("compile-sealed-version-schema",run([cli,"db","generate",schema]).returncode==0)
        made_db=pg("postgres","CREATE DATABASE "+db).returncode==0;record("new-disposable-DB",made_db)
        record("actual-compiler-DDL",pg(db,file=stage/"build/billing.schema.sql").returncode==0)
        pw=secrets.token_hex(32);secret=stage/"secret";fd=os.open(secret,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:f.write(pw+"\n")
        q=pg("postgres",stdin=f"CREATE ROLE {role} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode());made_role=q.returncode==0;record("dedicated-scoped-version-role",made_role)
        mx=2**64-1
        ok(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CONNECT ON DATABASE {db} TO {role}; GRANT USAGE ON SCHEMA public TO {role}; GRANT SELECT ON public.invoices TO {role}; GRANT UPDATE(cents,version) ON public.invoices TO {role}; GRANT INSERT ON public.audit TO {role}; INSERT INTO public.invoices(id,cents,version) VALUES('{uid(7)}',42,0),('{uid(8)}',9,0),('{uid(9)}',44,{mx}),('{uid(10)}',31,0)")
        target=stage/"cargo";b=run(["cargo","build","--release","--offline","--locked","-p","xeo-cli","--features","libpq","--target-dir",target],timeout=180)
        if b.returncode:print(b.stderr.decode(errors="replace")[-1000:])
        record("optional-native-version-broker-built",b.returncode==0)
        binary=target/"release/xeo";app=stage/"app";app.mkdir();src=app/"main.xeo";manifest=app/"xeo.toml"
        steps=["insert:add_audit","lookup:obtain_invoice","lookup:obtain_version","update:revise_invoice","lookup:obtain_version"]
        def policy(order=steps,cert=ca,name="verified_row_plan"):
            return f'[security]\ndefault="deny"\n[database.{name}]\nport={port}\ndatabase="{db}"\nrole="{role}"\nca_sha256="{hashlib.sha256(cert.read_bytes()).hexdigest()}"\nsteps={json.dumps(order)}\n'
        def prepare(text,pol=None,cert=ca,exe=binary):
            src.write_text(text);manifest.write_text(policy() if pol is None else pol);return [str(x) for x in (exe,"db","run",src,"--ca",cert,"--secret-file",secret)]
        def expect(label,text,status=None,pol=None,cert=ca,exe=binary):
            q=run(prepare(text,pol,cert,exe),timeout=65)
            if (status is not None and q.returncode!=status) or (status is None and q.returncode==0):print("unexpected status",q.returncode,q.stderr.decode(errors="replace")[-800:])
            record(label,q.returncode==status if status is not None else q.returncode!=0)
            return q
        tracked=(root/"examples/postgresql_native_verified_row/billing.xeo").read_text()
        # Exact source-derived proof and same broker digest, without any
        # separate certificate authority or editable proof report.
        src.write_text(tracked);r=run([cli,"db","verify-plan",src]);record("offline-verification-actual-source",r.returncode==0)
        head,sep,body=r.stdout.partition(b"xeo-db-calculation-proofs-v1\n");proof=sep+body;h=hashlib.sha256(proof).hexdigest();source_sha=hashlib.sha256(tracked.encode()).hexdigest()
        record("offline-independent-proof-and-source-digests",bool(sep) and f"Source SHA-256: {source_sha}".encode() in head and f"Proof evidence SHA-256: {h}".encode() in head and b"debit" in proof and b"10:18446744073709551615:18446744073709551606" in proof)
        record("canonical-row-CAS-provenance",b"row-cas\t4\tinvoices\tid\tInvoiceId\tversion\t3\t1\tcents\t2\tcents\n" in proof)
        def data():return ok(db,"SELECT id,cents,version FROM public.invoices ORDER BY id")
        def audit():return ok(db,"SELECT id FROM public.audit ORDER BY id")
        def sessions():return ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}'").strip()
        def expected(rows):return "".join(f"{uid(i)}|{c}|{v}\n" for i,c,v in rows).encode()
        rows=[(7,32,1),(8,9,0),(9,44,mx),(10,31,0)]
        r=expect("actual-verified-CAS-tracked-commits",tracked,0)
        record("proof-digest-native-debit-version-increment",h.encode() in r.stderr and data()==expected(rows) and audit()==(uid(11)+"\n").encode() and sessions()==b"0")
        def variant(invoice,au):return tracked.replace(uid(7),uid(invoice)).replace(uid(11),uid(au))
        r=expect("excluded-balance-native-precondition",variant(8,12),78)
        record("gate78-rollback-before-commit-and-no-audit",b"rollback confirmed before any COMMIT" in r.stderr and data()==expected(rows) and audit()==(uid(11)+"\n").encode() and sessions()==b"0")
        stale=variant(7,13).replace(",expected,total)",",InvoiceVersion(0),total)")
        src.write_text(stale);q=run([cli,"db","verify-plan",src]);record("strict-literal-version-offline-denial",q.returncode!=0)
        expect("strict-literal-version-broker-denial",stale)
        record("literal-denial-no-audit-or-mutation",data()==expected(rows) and audit()==(uid(11)+"\n").encode() and sessions()==b"0")
        other_version=variant(7,13).replace(f'let expected=db.lookupRequired(obtain_version,InvoiceId("{uid(7)}"))',f'let expected=db.lookupRequired(obtain_version,InvoiceId("{uid(8)}"))')
        other_value=variant(7,13).replace(f'let cents=db.lookupRequired(obtain_invoice,InvoiceId("{uid(7)}"))',f'let cents=db.lookupRequired(obtain_invoice,InvoiceId("{uid(8)}"))')
        other_target=variant(7,13).replace(f'db.update(revise_invoice,InvoiceId("{uid(7)}")',f'db.update(revise_invoice,InvoiceId("{uid(8)}")')
        constant=variant(7,13).replace("ensures result==cents-10","ensures result==10").replace("return cents-10","return UInt64(10)")
        repeated=variant(7,13).replace("let saved=db.lookupRequired",f'db.update(revise_invoice,InvoiceId("{uid(7)}"),expected,total)\n        let saved=db.lookupRequired')
        other_field=variant(7,13).replace("    cents: UInt64\n","    cents: UInt64\n    other: UInt64\n",1).replace("SELECT cents FROM Invoice","SELECT other FROM Invoice",1)
        for label,bad in [("wrong-field",other_field),("wrong-row-version",other_version),("wrong-row-value",other_value),("wrong-row-target",other_target),("constant-ornamental",constant),("repeat-same-row-CAS",repeated)]:
            record(label+"-actual-source-changed",bad!=variant(7,13))
            src.write_text(bad);q=run([cli,"db","verify-plan",src]);record(label+"-offline-denial",q.returncode!=0)
            expect(label+"-broker-denial",bad)
        record("all-row-mismatch-denials-no-mutation",data()==expected(rows) and audit()==(uid(11)+"\n").encode() and sessions()==b"0")
        r=expect("max-version-CHECK",variant(9,14),86)
        record("max-version-check-rolls-audit-no-wrap",b"Check" in r.stderr and data()==expected(rows) and audit()==(uid(11)+"\n").encode() and sessions()==b"0")
        # Real concurrent transaction holds a row lock while application's
        # earlier read takes its serializable snapshot, then commits.
        psql_args=[psql,"-X","-w","-h","localhost","-p",str(port),"-U","xeo_test_admin","-d",db,"-v","ON_ERROR_STOP=1","-Atq"]
        locker=subprocess.Popen(psql_args,cwd=root,env=admin,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE);proc=None
        try:
            locker.stdin.write(f"BEGIN ISOLATION LEVEL SERIALIZABLE; UPDATE public.invoices SET cents=33,version=1 WHERE id='{uid(10)}'; SELECT 'held';\n".encode());locker.stdin.flush();record("actual-competing-writer-holds-row",locker.stdout.readline()==b"held\n")
            proc=subprocess.Popen(prepare(variant(10,15)),cwd=root,env=clean,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            waited=False;limit=time.monotonic()+20
            while time.monotonic()<limit and proc.poll() is None:
                q=ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}' AND state='active' AND wait_event_type='Lock' AND query LIKE 'UPDATE %invoices%'").strip()
                if q==b"1":waited=True;break
                time.sleep(.03)
            record("application-actual-CAS-waits-after-proof-and-audit",waited)
            record("observer-only-committed-values",data()==expected(rows) and audit()==(uid(11)+"\n").encode())
            locker.stdin.write(b"COMMIT;\n\\q\n");locker.stdin.flush();locker.communicate(timeout=10)
            _,err=proc.communicate(timeout=30)
            if proc.returncode!=91:print(err.decode(errors="replace")[-1000:])
            record("actual-verified-CAS-serialization-conflict",proc.returncode==91 and b"SerializationFailure" in err)
        finally:
            if locker.poll() is None:locker.kill();locker.communicate()
            if proc is not None and proc.poll() is None:proc.kill();proc.communicate()
        rows[-1]=(10,33,1)
        record("only-competing-writer-committed-audit-rolled-back",data()==expected(rows) and audit()==(uid(11)+"\n").encode() and sessions()==b"0")
        expect("recover-explicit-same-audit-ID-on-new-version",variant(10,15),0)
        rows[-1]=(10,23,2);auds=(uid(11)+"\n"+uid(15)+"\n").encode()
        record("actual-recovery-verified-debit-and-version",data()==expected(rows) and audit()==auds and sessions()==b"0")
        invalids=[("unchecked",tracked.replace("    ensures result==cents-10\n","")),("false",tracked.replace("ensures result==cents-10","ensures result==cents")),("ornamental-proof",tracked.replace(",expected,total)",",expected,UInt64(10))")),("wrong-nominal",tracked.replace(",expected,total)",",UInt64(1),total)")),("unverified-legacy",tracked.replace("transaction db verified row plan","transaction db version plan"))]
        for label,bad in invalids:
            src.write_text(bad);q=run([cli,"db","verify-plan",src]);record(label+"-offline-denial",q.returncode!=0)
            expect(label+"-broker-denial",bad)
        expect("wrong-manifest",tracked,pol=policy(name="version_plan"))
        expect("wrong-TLS",tracked,cert=wrong,pol=policy(cert=wrong))
        ok(db,f"REVOKE UPDATE(version) ON public.invoices FROM {role}")
        try:expect("missing-version-column-right-denied",variant(7,16),84)
        finally:ok(db,f"GRANT UPDATE(version) ON public.invoices TO {role}")
        record("all-denials-unchanged",data()==expected(rows) and audit()==auds and sessions()==b"0")
finally:
    if made_db:record("disposable-DB-dropped",pg("postgres","DROP DATABASE "+db+" WITH (FORCE)").returncode==0)
    if made_role:record("disposable-role-dropped",pg("postgres","DROP ROLE "+role).returncode==0)
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps({"total":len(results),"passed":sum(x["passed"] for x in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} verified row CAS checks passed")
