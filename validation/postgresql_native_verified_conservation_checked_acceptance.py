#!/usr/bin/env python3
"""Actual mathematical conservation and separately checked native binds/readbacks against PostgreSQL."""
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
db="xeo_conservation_checked_"+secrets.token_hex(6);role="xeo_conservation_checked_role_"+secrets.token_hex(6);made_db=made_role=False
try:
    record("actual-PG17-TLS",re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\n",ok("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")) is not None)
    with tempfile.TemporaryDirectory(prefix="xeo-verified-conservation-checked-") as tmp:
        stage=pathlib.Path(tmp);schema=stage/"billing.xeo";defs=(root/"examples/postgresql_version/billing.xeo").read_text();schema.write_text(defs)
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
        binary=target/"release/xeo";app=stage/"app";app.mkdir();src=app/"main.xeo";manifest=app/"xeo.toml"
        steps=["insert:add_audit","lookup:obtain_invoice","lookup:obtain_version","lookup:obtain_invoice","lookup:obtain_version","update:revise_invoice","update:revise_invoice","lookup:obtain_invoice","lookup:obtain_invoice"]
        def policy(order=steps,cert=ca,name="verified_conservation_checked_plan"):
            return f'[security]\ndefault="deny"\n[database.{name}]\nport={port}\ndatabase="{db}"\nrole="{role}"\nca_sha256="{hashlib.sha256(cert.read_bytes()).hexdigest()}"\nsteps={json.dumps(order)}\n'
        def prepare(text,pol=None,cert=ca,exe=binary):
            src.write_text(text);manifest.write_text(policy() if pol is None else pol);return [str(x) for x in (exe,"db","run",src,"--ca",cert,"--secret-file",secret)]
        def expect(label,text,status=None,pol=None,cert=ca,exe=binary):
            q=run(prepare(text,pol,cert,exe),timeout=65)
            if (status is not None and q.returncode!=status) or (status is None and q.returncode==0):print("unexpected status",q.returncode,q.stderr.decode(errors="replace")[-800:])
            record(label,q.returncode==status if status is not None else q.returncode!=0)
            return q
        tracked=(root/"examples/postgresql_native_verified_conservation_checked/billing.xeo").read_text()
        src.write_text(tracked);r=run([cli,"db","verify-plan",src]);record("offline-verified-conservation-source",r.returncode==0)
        head,sep,body=r.stdout.partition(b"xeo-db-calculation-proofs-v1\n");proof=sep+body;h=hashlib.sha256(proof).hexdigest();source_sha=hashlib.sha256(tracked.encode()).hexdigest()
        record("offline-independent-proof-and-source-digests",bool(sep) and f"Source SHA-256: {source_sha}".encode() in head and f"Proof evidence SHA-256: {h}".encode() in head and b"debit" in proof and b"credit" in proof)
        line=next(x for x in proof.decode().splitlines() if x.startswith("conservation\t")).split("\t")
        record("canonical-conservation-exact-row-and-coefficients",line==["conservation","invoices","cents","6","7","debit","credit","1:-10","1:10","10:18446744073709551615","0:18446744073709551605","0:0"])
        caa,daa=map(int,line[7].split(":"));cbb,dbb=map(int,line[8].split(":"));alo,ahi=map(int,line[9].split(":"));blo,bhi=map(int,line[10].split(":"))
        different=[caa*a+daa+cbb*b+dbb-a-b for a in (alo,ahi) for b in (blo,bhi)]
        record("independent-mathematical-conservation-extrema",min(different)==max(different)==0 and ahi+bhi>2**64-1)
        record("canonical-runtime-crosscheck-mapping",b"conservation-checked\t2\t3\t6\t3\t2\t8\t-10\t10:18446744073709551615\n" in proof and b"conservation-checked\t4\t5\t7\t3\t2\t9\t10\t0:18446744073709551605\n" in proof)
        def data():return ok(db,"SELECT id,cents,version FROM public.invoices ORDER BY id")
        def audit():return ok(db,"SELECT id FROM public.audit ORDER BY id")
        def sessions():return ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}'").strip()
        def expected():return "".join(f"{uid(i)}|{c}|{v}\n" for i,(c,v) in sorted(rows.items())).encode()
        auds={11}
        def expected_audit():return "".join(uid(i)+"\n" for i in sorted(auds)).encode()
        def variant(a,b,au):return tracked.replace(uid(7),uid(a)).replace(uid(8),uid(b)).replace(uid(11),uid(au))
        def consistent():return data()==expected() and audit()==expected_audit() and sessions()==b"0"
        r=expect("actual-verified-two-row-transfer",tracked,0)
        rows[7]=(32,1);rows[8]=(68,1)
        record("actual-both-updates-conservation-and-versions",h.encode() in r.stderr and b"actual balances, version binds and final mathematical total cross-checked" in r.stdout and b"lookups 6" in r.stdout and consistent() and rows[7][0]+rows[8][0]==100)
        # The second credit's precondition sees UINT64_MAX and fails after
        # the first CAS has completed; both original rows remain unchanged.
        r=expect("late-credit-precondition-rejects",variant(9,10,21),78)
        record("confirmed-rollback-after-first-CAS-and-audit",b"rollback confirmed before any COMMIT" in r.stderr and consistent())
        r=expect("first-debit-insufficient-rejects",variant(25,26,22),78)
        record("confirmed-insufficient-rollback",b"rollback confirmed before any COMMIT" in r.stderr and consistent())
        r=expect("second-max-version-constraint-failure",variant(19,20,23),86)
        record("second-constraint-failure-rollback-of-first",b"Check" in r.stderr and consistent())
        expect("actual-two-row-sum-above-UInt64",variant(13,14,24),0)
        rows[13]=(mx-15,1);rows[14]=(30,1);auds.add(24)
        record("mathematical-sum-conserved-above-native-width",consistent() and rows[13][0]+rows[14][0]==mx+15)
        # Real conflicting recipient writer holds a row lock. The debit's
        # independent target is available, so the observed UPDATE wait is
        # the second CAS. Observer sees only the old balances.
        psql_args=[psql,"-X","-w","-h","localhost","-p",str(port),"-U","xeo_test_admin","-d",db,"-v","ON_ERROR_STOP=1","-Atq"]
        locker=subprocess.Popen(psql_args,cwd=root,env=admin,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE);proc=None
        try:
            locker.stdin.write(f"BEGIN ISOLATION LEVEL SERIALIZABLE; UPDATE public.invoices SET cents=59,version=1 WHERE id='{uid(18)}'; SELECT 'held';\n".encode());locker.stdin.flush();record("actual-competing-recipient-writer-holds-row",locker.stdout.readline()==b"held\n")
            proc=subprocess.Popen(prepare(variant(17,18,27)),cwd=root,env=clean,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            waited=False;limit=time.monotonic()+20
            while time.monotonic()<limit and proc.poll() is None:
                q=ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}' AND state='active' AND wait_event_type='Lock' AND query LIKE 'UPDATE %invoices%'").strip()
                if q==b"1":waited=True;break
                time.sleep(.03)
            record("actual-second-CAS-waits-after-first-write",waited)
            record("independent-observer-no-partial-debit-or-audit",data()==expected() and audit()==expected_audit())
            locker.stdin.write(b"COMMIT;\n\\q\n");locker.stdin.flush();locker.communicate(timeout=10)
            _,err=proc.communicate(timeout=30)
            if proc.returncode!=91:print(err.decode(errors="replace")[-1000:])
            record("actual-second-CAS-serialization-failure",proc.returncode==91 and b"SerializationFailure" in err)
        finally:
            if locker.poll() is None:locker.kill();locker.communicate()
            if proc is not None and proc.poll() is None:proc.kill();proc.communicate()
        rows[18]=(59,1)
        record("SSI-rollback-first-debit-and-audit-only-other-commit",consistent())
        expect("explicit-retry-reobserves-both-rows",variant(17,18,27),0)
        rows[17]=(32,1);rows[18]=(69,2);auds.add(27)
        record("actual-recovery-conservation",consistent() and rows[17][0]+rows[18][0]==101)
        # Both changed functions remain individually provable. A mismatched
        # delta must fail the transaction-level mathematics, not just a
        # function proof. Same-row and legacy variants also fail offline.
        missing_final=re.sub(r"(?m)^.*let savedB=.*\n","",tracked)
        wrong_final=tracked.replace(f'let savedB=db.lookupRequired(obtain_invoice,InvoiceId("{uid(8)}"))',f'let savedB=db.lookupRequired(obtain_invoice,InvoiceId("{uid(7)}"))')
        invalids=[("missing-readback",missing_final),("wrong-row-readback",wrong_final),("mismatched-credit",tracked.replace("cents+10","cents+9")),("duplicate-row",tracked.replace(uid(8),uid(7))),("unverified-legacy",tracked.replace("transaction db verified conservation checked plan","transaction db version plan"))]
        for label,bad in invalids:
            record(label+"-actual-source-changed",bad!=tracked)
            src.write_text(bad);q=run([cli,"db","verify-plan",src]);record(label+"-offline-denial",q.returncode!=0)
            expect(label+"-broker-denial",bad)
        expect("wrong-manifest",tracked,pol=policy(name="verified_conservation_plan"))
        expect("wrong-TLS",tracked,cert=wrong,pol=policy(cert=wrong))
        ok(db,f"REVOKE UPDATE(version) ON public.invoices FROM {role}")
        try:expect("missing-version-column-right-denied",variant(7,8,28),84)
        finally:ok(db,f"GRANT UPDATE(version) ON public.invoices TO {role}")
        record("all-denials-unchanged",consistent())
finally:
    if made_db:record("disposable-DB-dropped",pg("postgres","DROP DATABASE "+db+" WITH (FORCE)").returncode==0)
    if made_role:record("disposable-role-dropped",pg("postgres","DROP ROLE "+role).returncode==0)
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps({"total":len(results),"passed":sum(x["passed"] for x in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} runtime-checked verified conservation checks passed")
