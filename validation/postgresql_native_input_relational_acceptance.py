#!/usr/bin/env python3
"""Actual relational verified native input proof with parameter-only SQL."""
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
db="xeo_input_relational_"+secrets.token_hex(6);role="xeo_input_relational_role_"+secrets.token_hex(6);made_db=made_role=False
try:
    record("actual-PG17-TLS",re.fullmatch(rb"xeo_test_admin\|127\.0\.0\.1\|17[0-9]{4}\|t\n",ok("postgres","SELECT current_user,host(inet_server_addr()),current_setting('server_version_num'),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")) is not None)
    with tempfile.TemporaryDirectory(prefix="xeo-native-input-relational-") as tmp:
        stage=pathlib.Path(tmp);schema=stage/"billing.xeo";tracked=(root/"examples/postgresql_native_input_relational/billing.xeo").read_text()
        schema.write_text(re.split(r"(?m)^input\s+invoice\s*:",tracked,maxsplit=1)[0])
        record("compile-sealed-input-schema",run([cli,"db","generate",schema]).returncode==0)
        made_db=pg("postgres","CREATE DATABASE "+db).returncode==0;record("new-disposable-DB",made_db)
        record("actual-compiler-DDL",pg(db,file=stage/"build/billing.schema.sql").returncode==0)
        pw=secrets.token_hex(32);secret=stage/"secret";fd=os.open(secret,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:f.write(pw+"\n")
        q=pg("postgres",stdin=f"CREATE ROLE {role} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{pw}';\n".encode());made_role=q.returncode==0;record("dedicated-scoped-role",made_role)
        ok(db,f"REVOKE TEMP ON DATABASE {db} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CONNECT ON DATABASE {db} TO {role}; GRANT USAGE ON SCHEMA public TO {role}; GRANT SELECT,INSERT ON public.invoices,public.audit TO {role}")
        target=stage/"cargo";b=run(["cargo","build","--release","--offline","--locked","-p","xeo-cli","--features","libpq","--target-dir",target],timeout=180)
        if b.returncode:print(b.stderr.decode(errors="replace")[-1000:])
        record("optional-native-input-broker-built",b.returncode==0)
        binary=target/"release/xeo";app=stage/"app";app.mkdir();src=app/"main.xeo";manifest=app/"xeo.toml";input_file=stage/"inputs"
        steps=["insert:add_invoice","lookup:obtain_invoice","insert:add_audit"]
        signature=["invoice:InvoiceId","audit:AuditId","amount:UInt64","memo:String","active:Bool","installments:UInt8","adjustment:Int16","surcharge:UInt64"]
        names=[x.split(":")[0] for x in signature]
        def policy(order=steps,cert=ca,name="input_relational_plan",sig=signature,native=["amount:UInt64","surcharge:UInt64"]):
            return f'[security]\ndefault="deny"\n[database.{name}]\nport={port}\ndatabase="{db}"\nrole="{role}"\nca_sha256="{hashlib.sha256(cert.read_bytes()).hexdigest()}"\nsteps={json.dumps(order)}\ninputs={json.dumps(sig)}\nnative_inputs={json.dumps(native)}\n'
        def frame(values,name_order=names):
            out=b"xeo-db-inputs-v1\n"
            for name,v in zip(name_order,values):
                if isinstance(v,str):v=v.encode()
                out+=name.encode()+b"\t"+str(len(v)).encode()+b"\n"+v+b"\n"
            return out
        def save(data,mode=0o600,path=input_file):
            path.write_bytes(data);path.chmod(mode);return path
        def prepare(text=tracked,pol=None,cert=ca,exe=binary,sec=secret,path=input_file):
            src.write_text(text);manifest.write_text(policy() if pol is None else pol);return [str(x) for x in (exe,"db","run",src,"--ca",cert,"--secret-file",sec,"--inputs",path)]
        def expect(label,status=None,**kw):
            q=run(prepare(**kw),timeout=65)
            if (status is not None and q.returncode!=status) or (status is None and q.returncode==0):print("unexpected status",q.returncode,q.stderr.decode(errors="replace")[-400:])
            record(label,q.returncode==status if status is not None else q.returncode!=0)
            return q
        payload="xeo-private-memo-marker-736; '); DROP TABLE invoices; --\n雪\tsecond line"
        max64=2**64-1
        first=[uid(7),uid(11),"42",payload,"true","17","-22","3"]
        second=[uid(8),uid(12),str(max64),"","false","255","-32768","1"]
        def row(v):return f"{v[0]}|{v[2]}|{v[3].encode().hex()}|{'t' if v[4]=='true' else 'f'}|{v[5]}|{v[6]}\n".encode()
        def audit(v):return f"{v[1]}|{v[0]}|{int(v[2])-int(v[7])}\n".encode()
        def data():return ok(db,"SELECT id,amount,encode(convert_to(memo,'UTF8'),'hex'),active,installments,adjustment FROM public.invoices ORDER BY id")
        def audits():return ok(db,"SELECT id,invoice_id,amount FROM public.audit ORDER BY id")
        def sessions():return ok(db,f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}'").strip()
        src.write_text(tracked);offline=run([cli,"db","verify-plan",src]);record("offline-source-verification-without-input-file",offline.returncode==0 and not input_file.exists())
        head,sep,body=offline.stdout.partition(b"xeo-db-calculation-proofs-v2\n");proof=sep+body;digest=hashlib.sha256(proof).hexdigest();source_sha=hashlib.sha256(tracked.encode()).hexdigest()
        record("offline-exact-proof-and-source-digests",bool(sep) and f"Source SHA-256: {source_sha}".encode() in head and f"Proof evidence SHA-256: {digest}".encode() in head and b"relational-affine\tdebit\tbalance:UInt64,amount:UInt64" in proof and b"0:18446744073709551615,1:18446744073709551615\t0:1:0\t1:1,18446744073709551615:1,18446744073709551615:18446744073709551615\t0:18446744073709551614" in proof)
        save(frame(first));q=expect("actual-typed-external-input-commit",0)
        record("actual-broker-proof-digest-matches-offline",digest.encode() in q.stderr)
        record("SQL-looking-UTF8-memo-exact-data-and-read-own-write",data()==row(first) and audits()==audit(first) and sessions()==b"0" and b"two validated native integer inputs" in q.stdout)
        record("no-input-value-in-receipt",b"xeo-private-memo-marker-736" not in q.stdout+q.stderr and uid(7).encode() not in q.stdout+q.stderr)
        m=re.search(rb"plan SHA-256 ([0-9a-f]{64})",q.stdout+q.stderr);record("structural-plan-hash-receipt",m is not None)
        save(frame(second));q=expect("same-compiled-source-different-actual-inputs",0)
        record("actual-max-relational-debit-uint8-signed-min-bool-empty-string",data()==row(first)+row(second) and audits()==audit(first)+audit(second) and sessions()==b"0")
        m2=re.search(rb"plan SHA-256 ([0-9a-f]{64})",q.stdout+q.stderr);record("same-structural-plan-and-proof-no-input-content-digest",m2 is not None and m2.group(1)==m.group(1) and digest.encode() in q.stderr)
        third=[uid(9),uid(12),"77","late duplicate","true","0","32767","4"]
        save(frame(third));q=expect("actual-duplicate-audit-rolls-back-earlier-invoice",86)
        record("unique-confirmed-rollback-no-orphan-invoice",b"Unique" in q.stderr and data()==row(first)+row(second) and audits()==audit(first)+audit(second) and sessions()==b"0")
        overflow=[uid(10),uid(13),"9","insufficient candidate","true","1","0","10"]
        save(frame(overflow));q=expect("external-integer-excluded-precondition-after-invoice-insert",78)
        record("actual-verified-precondition-confirmed-full-rollback",b"rollback confirmed before any COMMIT" in q.stderr and data()==row(first)+row(second) and audits()==audit(first)+audit(second) and sessions()==b"0")
        overflow2=[uid(10),uid(13),"42","zero amount candidate","true","1","0","0"]
        save(frame(overflow2));q=expect("zero-amount-excluded-native-gate",78)
        record("zero-amount-confirmed-full-rollback",b"rollback confirmed before any COMMIT" in q.stderr and data()==row(first)+row(second) and audits()==audit(first)+audit(second) and sessions()==b"0")
        def badval(i,v):a=first.copy();a[i]=v;return frame(a)
        malformed=[("short-header",frame(first)[1:]),("unknown-field",frame(first,["other"]+names[1:])),("reordered-field",frame(first,[names[1],names[0]]+names[2:])),("duplicate-field",frame(first,[names[0],names[0]]+names[2:])),("missing-field",frame(first[:-1])),("extra-byte",frame(first)+b"x"),("wrong-length",frame(first).replace(b"invoice\t36\n",b"invoice\t35\n",1)),("noncanonical-length",frame(first).replace(b"invoice\t36\n",b"invoice\t036\n",1)),("bad-uuid",badval(0,"not-a-uuid")),("upper-uuid",badval(0,"AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA")),("unsigned-negative",badval(2,"-1")),("uint64-overflow",badval(2,str(max64+1))),("leading-zero-uint",badval(2,"042")),("uint8-overflow",badval(5,"256")),("int16-underflow",badval(6,"-32769")),("int16-overflow",badval(6,"32768")),("signed-negative-zero",badval(6,"-0")),("wrong-bool",badval(4,"True")),("nul-string",badval(3,b"x\x00y")),("bad-utf8",badval(3,b"\xff")),("overwide-string",badval(3,b"x"*4097)),("oversize-file",b"x"*16385)]
        def assert_input_error(label,q):
            record(label+"-input-error-not-secret-error",any(x in q.stderr for x in (b"invalid exact ordered input frame",b"invalid typed input value",b"invalid or unstable private input file")) and b"xeo-private-memo-marker-736" not in q.stdout+q.stderr)
        for label,raw in malformed:
            save(raw);q=expect(label+"-reject-before-secret",1,sec=stage/"no-secret");assert_input_error(label,q)
        save(frame(first),0o644);assert_input_error("mode",expect("insecure-input-mode-denied",1,sec=stage/"no-secret"))
        save(frame(first));alias=stage/"alias";alias.symlink_to(input_file)
        assert_input_error("symlink",expect("symlink-input-denied",1,path=alias,sec=stage/"no-secret"));alias.unlink()
        os.link(input_file,alias);assert_input_error("hardlink",expect("hardlink-input-denied",1,path=alias,sec=stage/"no-secret"));alias.unlink()
        assert_input_error("directory",expect("directory-input-denied",1,path=stage,sec=stage/"no-secret"))
        assert_input_error("missing",expect("missing-input-file-denied",1,path=stage/"missing",sec=stage/"no-secret"))
        save(frame(first));q=expect("wrong-input-signature-denied",1,pol=policy(sig=signature[::-1]),sec=stage/"no-secret");record("signature-diagnostic",b"input signature differs from explicit approval" in q.stderr)
        expect("ordinary-manifest-denies-input-profile",pol=policy(name="input_plan"))
        expect("wrong-native-import-signature-denied",pol=policy(native=["surcharge:UInt64","amount:UInt64"]))
        expect("missing-native-import-signature-denied",pol=policy().replace('native_inputs=["amount:UInt64", "surcharge:UInt64"]\n',""))
        expect("wrong-TLS-denied",cert=wrong,pol=policy(cert=wrong))
        expect("default-binary-no-input-broker",exe=cli)
        bad=tracked.replace("input.invoice","input.audit",1);record("nominal-negative-changed-source",bad!=tracked);expect("nominal-input-mismatch-denied",text=bad)
        bad=tracked.replace("add_invoice,input.invoice",'"INSERT INTO invoices",input.invoice');record("raw-query-negative-changed-source",bad!=tracked);expect("raw-string-query-denied",text=bad)
        invalid_proofs=[("unchecked",re.sub(r"\s+ensures\s+result\s*==\s*[^{}]+(?=\{)"," ",tracked)),("false",re.sub(r"ensures\s+result\s*==\s*balance\s*-\s*amount","ensures result==balance",tracked)),("unsupported",re.sub(r"return\s+balance\s*-\s*amount","return balance*amount",tracked)),("legacy-pair-proof-relational-denied",tracked.replace("transaction db input relational plan","transaction db input verified pair plan"))]
        for label,src_bad in invalid_proofs:
            record(label+"-source-modified",src_bad!=tracked)
            src.write_text(src_bad);q=run([cli,"db","verify-plan",src]);record(label+"-offline-denial",q.returncode!=0)
            expect(label+"-broker-denial",text=src_bad,sec=stage/"no-secret")
        record("all-denials-unchanged",data()==row(first)+row(second) and audits()==audit(first)+audit(second) and sessions()==b"0")
        eq=[uid(10),uid(13),str(max64),"equal admitted boundary","true","1","0",str(max64)]
        save(frame(eq));q=expect("equal-max-balance-and-amount-admitted",0)
        record("actual-max-equality-result-zero-and-reuse-of-rolled-back-ids",data()==row(first)+row(second)+row(eq) and audits()==audit(first)+audit(second)+audit(eq) and sessions()==b"0" and digest.encode() in q.stderr)
finally:
    if made_db:record("disposable-DB-dropped",pg("postgres","DROP DATABASE "+db+" WITH (FORCE)").returncode==0)
    if made_role:record("disposable-role-dropped",pg("postgres","DROP ROLE "+role).returncode==0)
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps({"total":len(results),"passed":sum(x["passed"] for x in results),"results":results},indent=2)+"\n")
print(f"{len(results)}/{len(results)} native relational verified input checks passed")
